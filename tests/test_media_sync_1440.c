/*
 * Regression tests for B13-MEDIA-SINK-AVSYNC (WAS-3, PLY-2, PLY-1, DL-7, TE-1, ME-4):
 *   was3    - MF audio renderer tracks IAudioClock without drift gaps (fast/slow/high-latency mock)
 *   ply2    - MF sinks released/shut down in DLL_PROCESS_DETACH do not hang for dead presenter threads
 *   ply1    - DirectShow & MF waits do not answer sent messages (except IMediaControl::GetState);
 *             IMediaEvent::WaitForCompletion returns VFW_E_WRONG_STATE on a cueing graph
 *   dl7     - MFCreateSourceReaderFromURL & CreateObjectFromURL(MEDIASOURCE) share modes (sweep176)
 *   te1_me4 - UnwindUndo/CallRefs on guest callback exceptions + TerminateThread under locks
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <dshow.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mfreadwrite.h>
#include <mmdeviceapi.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass, g_fail;
static const char *g_part = "";
#define CHECK(c, ...) do { if (c) g_pass++; else { g_fail++; printf("FAIL %s:%d: ", g_part, __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static BYTE *g_bad;
static __thread volatile LONG t_armed;
static __thread jmp_buf t_jmp;
static LONG CALLBACK on_fault(PEXCEPTION_POINTERS ep)
{
    if (t_armed && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        t_armed = 0;
        longjmp(t_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#define RAISES(call) do { \
    volatile int raised_ = 0; \
    t_armed = 1; \
    if (!setjmp(t_jmp)) { (void)(call); t_armed = 0; } else raised_ = 1; \
    CHECK(raised_, "expected exception: %s", #call); \
} while (0)

/* ---- helper: minimal valid 48 kHz 16-bit mono WAV in memory / on disk ---- */
static void make_wav(BYTE *buf, DWORD *out_len, DWORD pcm_bytes)
{
    DWORD riff_sz = 36 + pcm_bytes;
    WORD fmt_tag = 1, ch = 1, ba = 2, bits = 16;
    DWORD rate = 48000, avg = 96000, fmt_sz = 16;
    memcpy(buf + 0, "RIFF", 4); memcpy(buf + 4, &riff_sz, 4); memcpy(buf + 8, "WAVE", 4);
    memcpy(buf + 12, "fmt ", 4); memcpy(buf + 16, &fmt_sz, 4);
    memcpy(buf + 20, &fmt_tag, 2); memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &rate, 4); memcpy(buf + 28, &avg, 4);
    memcpy(buf + 32, &ba, 2); memcpy(buf + 34, &bits, 2);
    memcpy(buf + 36, "data", 4); memcpy(buf + 40, &pcm_bytes, 4);
    memset(buf + 44, 0, pcm_bytes);
    *out_len = 44 + pcm_bytes;
}

static BOOL write_wav_file(const WCHAR *path, DWORD pcm_bytes)
{
    BYTE *buf = (BYTE *)malloc(44 + pcm_bytes);
    DWORD len = 0, wr = 0;
    if (!buf) return FALSE;
    make_wav(buf, &len, pcm_bytes);
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    BOOL ok = h != INVALID_HANDLE_VALUE && WriteFile(h, buf, len, &wr, NULL) && wr == len;
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    free(buf);
    return ok;
}

/* ---- helper: window message probe ---- */
static volatile LONG g_msg_answered;
static LRESULT CALLBACK probe_wndproc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_APP + 1) {
        InterlockedIncrement(&g_msg_answered);
        return 42;
    }
    return DefWindowProcW(hw, msg, wp, lp);
}
static HWND make_probe_window(void)
{
    static ATOM atom;
    if (!atom) {
        WNDCLASSW wc = { 0 };
        wc.lpfnWndProc = probe_wndproc;
        wc.lpszClassName = L"MediaSync1440ProbeWnd";
        atom = RegisterClassW(&wc);
    }
    return CreateWindowW(L"MediaSync1440ProbeWnd", L"", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL);
}

typedef struct { HWND hw; HANDLE ready; DWORD timeout_ms; DWORD_PTR res; BOOL ok; } SendArg;
static DWORD WINAPI sender_thread(void *p)
{
    SendArg *a = (SendArg *)p;
    Sleep(30);
    SetEvent(a->ready);
    a->ok = SendMessageTimeoutW(a->hw, WM_APP + 1, 0, 0, SMTO_NORMAL, a->timeout_ms, &a->res) != 0;
    return 0;
}

/* ================================================================== WAS-3 */
static IMFMediaType *make_float_audio_type(UINT32 rate, UINT32 ch)
{
    IMFMediaType *mt = NULL;
    if (FAILED(MFCreateMediaType(&mt))) return NULL;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_Float);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, ch);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, rate);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 32);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, ch * 4);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, rate * ch * 4);
    IMFMediaType_SetUINT32(mt, &MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
    return mt;
}

static IMFSample *make_audio_sample(LONGLONG ts, LONGLONG dur, DWORD bytes)
{
    IMFSample *s = NULL;
    IMFMediaBuffer *b = NULL;
    BYTE *p = NULL;
    if (FAILED(MFCreateSample(&s)) || FAILED(MFCreateMemoryBuffer(bytes, &b))) {
        if (s) IMFSample_Release(s);
        return NULL;
    }
    IMFMediaBuffer_Lock(b, &p, NULL, NULL);
    memset(p, 0, bytes);
    IMFMediaBuffer_Unlock(b);
    IMFMediaBuffer_SetCurrentLength(b, bytes);
    IMFSample_AddBuffer(s, b);
    IMFMediaBuffer_Release(b);
    IMFSample_SetSampleTime(s, ts);
    IMFSample_SetSampleDuration(s, dur);
    return s;
}

static void run_was3_case(LONGLONG (WINAPI *hook)(int), int speed_pm, int latency_frames, int n_samples,
                          BOOL check_rate, BOOL check_pause_seek)
{
    enum { VIRT = 0x30000, STEP = 0x40000, LATENCY = 0x60000, SPEED = 0x70000, VNOW = 17, STEADY_GAP = 12 };
    hook(VIRT | 1);
    hook(LATENCY | latency_frames);
    hook(SPEED | speed_pm);

    IMFMediaSink *sink = NULL;
    IMFStreamSink *ss = NULL;
    IMFMediaTypeHandler *th = NULL;
    IMFMediaType *mt = NULL;
    IMFPresentationClock *clk = NULL;
    IMFPresentationTimeSource *ts = NULL;

    HRESULT hr = MFCreateAudioRenderer(NULL, &sink);
    CHECK(hr == S_OK && sink, "MFCreateAudioRenderer %#lx", hr);
    if (!sink) { hook(VIRT | 0); return; }

    CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK && ss, "GetStreamSinkByIndex");
    CHECK(IMFStreamSink_GetMediaTypeHandler(ss, &th) == S_OK && th, "GetMediaTypeHandler");
    mt = make_float_audio_type(48000, 2);
    CHECK(IMFMediaTypeHandler_SetCurrentMediaType(th, mt) == S_OK, "SetCurrentMediaType");
    IMFMediaType_Release(mt);
    IMFMediaTypeHandler_Release(th);

    CHECK(MFCreatePresentationClock(&clk) == S_OK && clk, "MFCreatePresentationClock");
    CHECK(IMFMediaSink_QueryInterface(sink, &IID_IMFPresentationTimeSource, (void **)&ts) == S_OK && ts, "QI TimeSource");
    CHECK(IMFPresentationClock_SetTimeSource(clk, ts) == S_OK, "SetTimeSource");
    CHECK(IMFMediaSink_SetPresentationClock(sink, clk) == S_OK, "SetPresentationClock");
    CHECK(IMFPresentationClock_Start(clk, 0) == S_OK, "Start");

    /* Feed 20 ms samples (960 frames * 8 bytes = 7680 bytes) while advancing virtual clock in 10 ms steps */
    const LONGLONG dur = 200000; /* 20 ms in 100ns */
    const DWORD bytes = 960 * 8;
    int sent = 0;
    ULONGLONG t0_wall = GetTickCount64();
    LONGLONG clk_start = 0, clk_end = 0;
    LONGLONG v_start = 0, v_end = 0;
    LONGLONG last_t = -1;
    int backwards = 0;

    while (sent < n_samples) {
        IMFMediaEvent *ev = NULL;
        hr = IMFStreamSink_GetEvent(ss, MF_EVENT_FLAG_NO_WAIT, &ev);
        if (hr == S_OK && ev) {
            MediaEventType met = 0;
            IMFMediaEvent_GetType(ev, &met);
            IMFMediaEvent_Release(ev);
            if (met == MEStreamSinkRequestSample) {
                IMFSample *smp = make_audio_sample((LONGLONG)sent * dur, dur, bytes);
                hr = IMFStreamSink_ProcessSample(ss, smp);
                IMFSample_Release(smp);
                CHECK(hr == S_OK, "ProcessSample(%d) %#lx", sent, hr);
                sent++;
                if (sent == 52) {
                    IMFPresentationClock_GetTime(clk, &clk_start);
                    v_start = hook(VNOW);
                }
                if (sent == n_samples) {
                    IMFPresentationClock_GetTime(clk, &clk_end);
                    v_end = hook(VNOW);
                }
                LONGLONG cur = 0;
                if (IMFPresentationClock_GetTime(clk, &cur) == S_OK) {
                    if (last_t >= 0 && cur < last_t) backwards++;
                    last_t = cur;
                }
            }
        } else {
            /* Let presenter thread render queued samples, then advance virtual clock by 10 ms */
            Sleep(1);
            hook(STEP | 10000);
        }
        if (GetTickCount64() - t0_wall > 4000) { CHECK(0, "timed out feeding samples at %d/%d", sent, n_samples); break; }
    }

    /* Step virtual clock 500 ms further while steady playback runs */
    if (check_rate && sent == n_samples) {
        for (int i = 0; i < 50; i++) hook(STEP | 10000);
        IMFPresentationClock_GetTime(clk, &clk_end);
        v_end = hook(VNOW);
    }

    LONGLONG gaps = hook(STEADY_GAP);
    printf("was3: speed=%d lat=%d sent=%d gaps=%lld back=%d\n", speed_pm, latency_frames, sent, gaps, backwards);
    CHECK(sent == n_samples, "only sent %d/%d samples", sent, n_samples);
    CHECK(gaps == 0, "speed=%d lat=%d produced %lld underrun frames", speed_pm, latency_frames, gaps);
    CHECK(backwards == 0, "presentation clock went backwards %d times", backwards);

    if (check_rate && v_end > v_start + 500000000LL) {
        double ratio = (double)(clk_end - clk_start) * 100.0 / (double)(v_end - v_start);
        double want = (double)speed_pm / 1000.0;
        printf("was3: speed=%d clock/virt ratio=%.4f (want ~%.3f)\n", speed_pm, ratio, want);
        CHECK(ratio > want - 0.03 && ratio < want + 0.03,
              "speed=%d clock did not track IAudioClock (ratio=%.4f, want %.3f)", speed_pm, ratio, want);
    }

    if (check_pause_seek) {
        CHECK(IMFPresentationClock_Pause(clk) == S_OK, "Pause");
        LONGLONG p1 = 0, p2 = 0, r1 = 0;
        IMFPresentationClock_GetTime(clk, &p1);
        /* Stream is stopped (not in wait_event), so STEP hits 5s settled() timeout; advance via late_quantum + wall time */
        CHECK(hook(0x80000 | 50000) == 0, "late_quantum while paused");
        Sleep(30);
        IMFPresentationClock_GetTime(clk, &p2);
        CHECK(p1 == p2, "paused clock moved: %lld -> %lld", p1, p2);
        CHECK(IMFPresentationClock_Start(clk, 0x7fffffffffffffffLL) == S_OK, "Restart");
        IMFPresentationClock_GetTime(clk, &r1);
        CHECK(r1 >= p1, "clock jumped backwards on restart: %lld -> %lld", p1, r1);
        CHECK(IMFPresentationClock_Start(clk, 50000000LL) == S_OK, "Seek to 5s");
        LONGLONG s1 = 0;
        IMFPresentationClock_GetTime(clk, &s1);
        CHECK(s1 >= 50000000LL, "clock after seek to 5s: %lld", s1);
    }

    IMFMediaSink_Shutdown(sink);
    IMFPresentationClock_Release(clk);
    IMFPresentationTimeSource_Release(ts);
    IMFStreamSink_Release(ss);
    IMFMediaSink_Release(sink);
    hook(LATENCY | 0);
    hook(SPEED | 1000);
    hook(VIRT | 0);
}

static void part_was3(void)
{
    HMODULE m = LoadLibraryA("mmdevapi.dll");
    LONGLONG (WINAPI *hook)(int) = m ? (LONGLONG (WINAPI *)(int))(void *)GetProcAddress(m, "TitaniaAudioTest") : NULL;
    CHECK(hook && hook(10) != -3, "TitaniaAudioTest hook unavailable (need TITANIA_TEST_AUDIO_MOCK=1 TITANIA_TEST_HOOKS=1)");
    if (!hook || hook(10) == -3) return;

    /* 1. Fast card (+8%): virtual clock drives card 8% faster -> 0 underruns and clock tracks 1.080x */
    run_was3_case(hook, 1080, 0, 110, TRUE, FALSE);
    /* 2. Slow card (-8%): virtual clock drives card 8% slower -> 0 underruns and clock tracks 0.920x */
    run_was3_case(hook, 920, 0, 100, TRUE, FALSE);
    /* 3. High latency (100 ms): 0 underruns, monotonic across Pause/Restart/Seek */
    run_was3_case(hook, 1000, 4800, 75, FALSE, TRUE);
}

/* ================================================================== PLY-2 */
typedef struct {
    IMFSampleGrabberSinkCallback cb;
    LONG refs;
    HANDLE entered;
    HWND target_hw;
    DWORD send_timeout;
} GrabCb;
static HRESULT WINAPI grab_qi(IMFSampleGrabberSinkCallback *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFClockStateSink) ||
        IsEqualIID(riid, &IID_IMFSampleGrabberSinkCallback)) {
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI grab_addref(IMFSampleGrabberSinkCallback *self) { return InterlockedIncrement(&((GrabCb *)self)->refs); }
static ULONG WINAPI grab_release(IMFSampleGrabberSinkCallback *self) { return InterlockedDecrement(&((GrabCb *)self)->refs); }
static HRESULT WINAPI grab_start(IMFSampleGrabberSinkCallback *self, MFTIME t, LONGLONG o) { (void)self; (void)t; (void)o; return S_OK; }
static HRESULT WINAPI grab_stop(IMFSampleGrabberSinkCallback *self, MFTIME t) { (void)self; (void)t; return S_OK; }
static HRESULT WINAPI grab_pause(IMFSampleGrabberSinkCallback *self, MFTIME t) { (void)self; (void)t; return S_OK; }
static HRESULT WINAPI grab_restart(IMFSampleGrabberSinkCallback *self, MFTIME t) { (void)self; (void)t; return S_OK; }
static HRESULT WINAPI grab_rate(IMFSampleGrabberSinkCallback *self, MFTIME t, float r) { (void)self; (void)t; (void)r; return S_OK; }
static HRESULT WINAPI grab_set_clock(IMFSampleGrabberSinkCallback *self, IMFPresentationClock *c) { (void)self; (void)c; return S_OK; }
static HRESULT WINAPI grab_sample(IMFSampleGrabberSinkCallback *self, REFGUID m, DWORD f, LONGLONG t, LONGLONG d, const BYTE *b, DWORD sz)
{
    GrabCb *g = (GrabCb *)self;
    (void)m; (void)f; (void)t; (void)d; (void)b; (void)sz;
    if (g->entered) SetEvent(g->entered);
    if (g->target_hw) {
        DWORD_PTR res = 0;
        SendMessageTimeoutW(g->target_hw, WM_APP + 1, 0, 0, SMTO_NORMAL, g->send_timeout, &res);
    }
    return S_OK;
}
static HRESULT WINAPI grab_shutdown(IMFSampleGrabberSinkCallback *self) { (void)self; return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl g_grab_vtbl = {
    grab_qi, grab_addref, grab_release,
    grab_start, grab_stop, grab_pause, grab_restart, grab_rate,
    grab_set_clock, grab_sample, grab_shutdown
};

static IMFMediaSink *g_detach_sink;
static void NTAPI ply2_tls_detach(void *m, DWORD why, void *p)
{
    (void)m; (void)p;
    if (why != DLL_PROCESS_DETACH || !g_detach_sink) return;
    IMFMediaSink_Shutdown(g_detach_sink);
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, "media_sync_1440_ply2_detached");
    if (ev) { SetEvent(ev); CloseHandle(ev); }
}
__attribute__((section(".CRT$XLB"), used)) static PIMAGE_TLS_CALLBACK ply2_tls_entry = ply2_tls_detach;

static void ply2_child(int which)
{
    static GrabCb cb;
    cb.cb.lpVtbl = &g_grab_vtbl;
    cb.refs = 1;
    IMFMediaSink *sink = NULL;
    IMFStreamSink *ss = NULL;
    IMFMediaTypeHandler *th = NULL;
    IMFMediaType *mt = make_float_audio_type(48000, 2);
    IMFPresentationClock *clk = NULL;
    IMFPresentationTimeSource *ts = NULL;

    if (which == 0) {
        MFCreateAudioRenderer(NULL, &sink);
        if (sink) IMFMediaSink_QueryInterface(sink, &IID_IMFPresentationTimeSource, (void **)&ts);
    } else {
        IMFActivate *act = NULL;
        MFCreateSampleGrabberSinkActivate(mt, &cb.cb, &act);
        if (act) {
            IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink);
            IMFActivate_Release(act);
        }
        MFCreateSystemTimeSource(&ts);
    }
    if (sink && ts) {
        IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss);
        if (ss) {
            IMFStreamSink_GetMediaTypeHandler(ss, &th);
            if (th) { IMFMediaTypeHandler_SetCurrentMediaType(th, mt); IMFMediaTypeHandler_Release(th); }
        }
        MFCreatePresentationClock(&clk);
        if (clk) {
            IMFPresentationClock_SetTimeSource(clk, ts);
            IMFMediaSink_SetPresentationClock(sink, clk);
            IMFPresentationClock_Start(clk, 0);
        }
        /* Give presenter thread a moment to enter its wait loop */
        Sleep(20);
        g_detach_sink = sink;
    }
    ExitProcess(0);
}

static void part_ply2(void)
{
    static const char *const names[] = { "AudioRenderer", "SampleGrabberSink" };
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, "media_sync_1440_ply2_detached");
    CHECK(ev != NULL, "CreateEventA");
    for (int i = 0; i < 2; i++) {
        ResetEvent(ev);
        char me[MAX_PATH], cmd[MAX_PATH + 32];
        STARTUPINFOA si = { .cb = sizeof si };
        PROCESS_INFORMATION pi;
        GetModuleFileNameA(NULL, me, MAX_PATH);
        snprintf(cmd, sizeof cmd, "\"%s\" ply2_child %d", me, i);
        ULONGLONG t0 = GetTickCount64();
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "%s: CreateProcess %lu", names[i], GetLastError());
        if (!ok) continue;
        DWORD w = WaitForSingleObject(pi.hProcess, 8000);
        ULONGLONG dt = GetTickCount64() - t0;
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        BOOL ran = WaitForSingleObject(ev, 0) == WAIT_OBJECT_0;
        printf("ply2 %s: dt=%llu ms code=%#lx detached=%d\n", names[i], dt, code, ran);
        CHECK(w == WAIT_OBJECT_0 && code == 0, "%s: exit wait=%lu code=%#lx", names[i], w, code);
        CHECK(ran, "%s: DLL_PROCESS_DETACH hung in Shutdown (post-Shutdown code did not run)", names[i]);
        CHECK(dt < 3000, "%s: exit took %llu ms (watchdog hang)", names[i], dt);
    }
    CloseHandle(ev);
}

/* ================================================================== PLY-1 */
/* Minimal never-ready DirectShow filter: Pause() returns S_FALSE, GetState() returns VFW_S_STATE_INTERMEDIATE */
typedef struct {
    IBaseFilter f;
    LONG refs;
    FILTER_STATE state;
    IFilterGraph *graph;
} CueFilter;
static HRESULT WINAPI cf_qi(IBaseFilter *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist) ||
        IsEqualIID(riid, &IID_IMediaFilter) || IsEqualIID(riid, &IID_IBaseFilter)) {
        *out = self;
        IBaseFilter_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IBaseFilter *self) { return InterlockedIncrement(&((CueFilter *)self)->refs); }
static ULONG WINAPI cf_release(IBaseFilter *self) { return InterlockedDecrement(&((CueFilter *)self)->refs); }
static HRESULT WINAPI cf_clsid(IBaseFilter *self, CLSID *c) { (void)self; memset(c, 0, sizeof *c); return S_OK; }
static HRESULT WINAPI cf_stop(IBaseFilter *self) { ((CueFilter *)self)->state = State_Stopped; return S_OK; }
static HRESULT WINAPI cf_pause(IBaseFilter *self) { ((CueFilter *)self)->state = State_Paused; return S_FALSE; }
static HRESULT WINAPI cf_run(IBaseFilter *self, REFERENCE_TIME s) { (void)s; ((CueFilter *)self)->state = State_Running; return S_OK; }
static HRESULT WINAPI cf_getstate(IBaseFilter *self, DWORD ms, FILTER_STATE *st)
{
    CueFilter *c = (CueFilter *)self;
    *st = c->state;
    if (c->state == State_Paused) {
        if (ms && ms != INFINITE) Sleep(ms > 20 ? 20 : ms);
        return VFW_S_STATE_INTERMEDIATE;
    }
    return S_OK;
}
static HRESULT WINAPI cf_setsync(IBaseFilter *self, IReferenceClock *clk) { (void)self; (void)clk; return S_OK; }
static HRESULT WINAPI cf_getsync(IBaseFilter *self, IReferenceClock **clk) { (void)self; *clk = NULL; return S_OK; }
static HRESULT WINAPI cf_enumpins(IBaseFilter *self, IEnumPins **ep) { (void)self; *ep = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cf_findpin(IBaseFilter *self, LPCWSTR id, IPin **p) { (void)self; (void)id; *p = NULL; return VFW_E_NOT_FOUND; }
static HRESULT WINAPI cf_info(IBaseFilter *self, FILTER_INFO *i)
{
    CueFilter *c = (CueFilter *)self;
    wcscpy(i->achName, L"Cue");
    i->pGraph = c->graph;
    if (i->pGraph) IFilterGraph_AddRef(i->pGraph);
    return S_OK;
}
static HRESULT WINAPI cf_join(IBaseFilter *self, IFilterGraph *g, LPCWSTR n) { (void)n; ((CueFilter *)self)->graph = g; return S_OK; }
static HRESULT WINAPI cf_vendor(IBaseFilter *self, LPWSTR *v) { (void)self; *v = NULL; return E_NOTIMPL; }
static IBaseFilterVtbl g_cf_vtbl = {
    cf_qi, cf_addref, cf_release, cf_clsid,
    cf_stop, cf_pause, cf_run, cf_getstate, cf_setsync, cf_getsync,
    cf_enumpins, cf_findpin, cf_info, cf_join, cf_vendor
};

static void pump_messages_briefly(void)
{
    MSG m;
    for (int i = 0; i < 20; i++) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        if (g_msg_answered) break;
        Sleep(5);
    }
}

static void part_ply1(void)
{
    HWND hw = make_probe_window();
    CHECK(hw != NULL, "CreateWindowW");
    if (!hw) return;

    IGraphBuilder *g = NULL;
    IMediaControl *mc = NULL;
    IMediaEvent *ev = NULL;
    CHECK(CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g) == S_OK && g, "FilterGraph");
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IGraphBuilder_QueryInterface(g, &IID_IMediaEvent, (void **)&ev);

    /* 1. IMediaEvent::GetEvent(150) must NOT answer sent messages (Win11 sweep171: sent=0) */
    {
        g_msg_answered = 0;
        SendArg sa = { hw, CreateEventA(NULL, FALSE, FALSE, NULL), 400, 0, FALSE };
        HANDLE th = CreateThread(NULL, 0, sender_thread, &sa, 0, NULL);
        LONG code = 0; LONG_PTR p1 = 0, p2 = 0;
        HRESULT hr = IMediaEvent_GetEvent(ev, &code, &p1, &p2, 150);
        LONG during = g_msg_answered;
        pump_messages_briefly();
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        CloseHandle(sa.ready);
        CHECK(hr == E_ABORT && during == 0 && g_msg_answered == 1,
              "GetEvent: hr=%#lx during=%ld after=%ld", hr, during, g_msg_answered);
    }

    /* 2. IMediaEvent::WaitForCompletion(150) on running empty graph must NOT answer sent messages */
    {
        CHECK(IMediaControl_Run(mc) == S_OK, "Run empty");
        g_msg_answered = 0;
        SendArg sa = { hw, CreateEventA(NULL, FALSE, FALSE, NULL), 400, 0, FALSE };
        HANDLE th = CreateThread(NULL, 0, sender_thread, &sa, 0, NULL);
        LONG code = 0;
        HRESULT hr = IMediaEvent_WaitForCompletion(ev, 150, &code);
        LONG during = g_msg_answered;
        pump_messages_briefly();
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        CloseHandle(sa.ready);
        IMediaControl_Stop(mc);
        CHECK(hr == E_ABORT && during == 0 && g_msg_answered == 1,
              "WaitForCompletion(empty): hr=%#lx during=%ld after=%ld", hr, during, g_msg_answered);
    }

    /* 3. Cueing graph: WaitForCompletion returns VFW_E_WRONG_STATE at once (Win11 sweep171: 0x80040227, waited=no);
     *    IMediaControl::GetState DOES answer sent messages (Win11 sweep171: 0x00040237, sent=1). */
    {
        static CueFilter cf;
        cf.f.lpVtbl = &g_cf_vtbl;
        cf.refs = 1;
        cf.state = State_Stopped;
        cf.graph = NULL;
        CHECK(IGraphBuilder_AddFilter(g, &cf.f, L"Cue") == S_OK, "AddFilter");
        HRESULT rhr = IMediaControl_Run(mc);
        CHECK(rhr == S_FALSE, "Run(cueing) %#lx", rhr);

        LONG code = 0;
        ULONGLONG t0 = GetTickCount64();
        HRESULT whr = IMediaEvent_WaitForCompletion(ev, 900, &code);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(whr == VFW_E_WRONG_STATE && dt < 300,
              "WaitForCompletion(cueing): hr=%#lx dt=%llu ms (want VFW_E_WRONG_STATE at once)", whr, dt);

        g_msg_answered = 0;
        SendArg sa = { hw, CreateEventA(NULL, FALSE, FALSE, NULL), 400, 0, FALSE };
        HANDLE th = CreateThread(NULL, 0, sender_thread, &sa, 0, NULL);
        OAFilterState st = State_Stopped;
        HRESULT ghr = IMediaControl_GetState(mc, 150, &st);
        LONG during = g_msg_answered;
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        CloseHandle(sa.ready);
        CHECK(ghr == VFW_S_STATE_INTERMEDIATE && during == 1,
              "GetState(cueing): hr=%#lx during=%ld (want VFW_S_STATE_INTERMEDIATE, sent=1)", ghr, during);

        IMediaControl_Stop(mc);
        IGraphBuilder_RemoveFilter(g, &cf.f);
    }

    IMediaEvent_Release(ev);
    IMediaControl_Release(mc);
    IGraphBuilder_Release(g);

    /* 4. MF SampleGrabberSink::Shutdown during OnProcessSample must NOT answer sent messages (Win11 sweep170: sent=0) */
    {
        static GrabCb cb;
        cb.cb.lpVtbl = &g_grab_vtbl;
        cb.refs = 1;
        cb.entered = CreateEventA(NULL, FALSE, FALSE, NULL);
        cb.target_hw = hw;
        cb.send_timeout = 150;
        g_msg_answered = 0;

        IMFMediaType *mt = make_float_audio_type(48000, 2);
        IMFActivate *act = NULL;
        IMFMediaSink *sink = NULL;
        IMFStreamSink *ss = NULL;
        IMFPresentationClock *clk = NULL;
        IMFPresentationTimeSource *ts = NULL;

        CHECK(MFCreateSampleGrabberSinkActivate(mt, &cb.cb, &act) == S_OK && act, "SampleGrabberActivate");
        CHECK(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink) == S_OK && sink, "ActivateObject");
        IMFActivate_Release(act);
        IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss);
        MFCreatePresentationClock(&clk);
        MFCreateSystemTimeSource(&ts);
        IMFPresentationClock_SetTimeSource(clk, ts);
        IMFMediaSink_SetPresentationClock(sink, clk);
        IMFPresentationClock_Start(clk, 0);

        IMFSample *smp = make_audio_sample(0, 100000, 64);
        CHECK(IMFStreamSink_ProcessSample(ss, smp) == S_OK, "ProcessSample");
        IMFSample_Release(smp);
        CHECK(WaitForSingleObject(cb.entered, 2000) == WAIT_OBJECT_0, "OnProcessSample entered");
        HRESULT shr = IMFMediaSink_Shutdown(sink);
        LONG during = g_msg_answered;
        CHECK(shr == S_OK && during == 0, "SampleGrabber::Shutdown: hr=%#lx during=%ld (want S_OK, sent=0)", shr, during);

        IMFPresentationClock_Release(clk);
        IMFPresentationTimeSource_Release(ts);
        IMFStreamSink_Release(ss);
        IMFMediaSink_Release(sink);
        IMFMediaType_Release(mt);
        CloseHandle(cb.entered);
    }

    DestroyWindow(hw);
}

/* ================================================================== DL-7 */
static void part_dl7(void)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(path, MAX_PATH, L"%smedia_sync_1440_dl7_%lu.wav", dir, GetCurrentProcessId());
    CHECK(write_wav_file(path, 1920), "write_wav_file");

    IMFSourceResolver *res = NULL;
    CHECK(MFCreateSourceResolver(&res) == S_OK && res, "MFCreateSourceResolver");

    struct { const char *name; DWORD acc, share; HRESULT want; } cases[] = {
        { "read/share_0",      GENERIC_READ,  0,                                              (HRESULT)0x80070020 },
        { "write/share_0",     GENERIC_WRITE, 0,                                              (HRESULT)0x80070020 },
        { "write/share_all",   GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, (HRESULT)0xC00D36C4 },
        { "write/share_read",  GENERIC_WRITE, FILE_SHARE_READ,                                (HRESULT)0xC00D36C4 },
        { "read/share_read",   GENERIC_READ,  FILE_SHARE_READ,                                S_OK },
    };

    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        HANDLE h = CreateFileW(path, cases[i].acc, cases[i].share, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "holder %s failed %lu", cases[i].name, GetLastError());
        if (h == INVALID_HANDLE_VALUE) continue;

        IMFSourceReader *sr = NULL;
        HRESULT hr1 = MFCreateSourceReaderFromURL(path, NULL, &sr);
        if (sr) IMFSourceReader_Release(sr);
        CHECK(hr1 == cases[i].want, "MFCreateSourceReaderFromURL(%s): %#lx, want %#lx", cases[i].name, hr1, cases[i].want);

        MF_OBJECT_TYPE ot = MF_OBJECT_INVALID;
        IUnknown *unk = NULL;
        HRESULT hr2 = IMFSourceResolver_CreateObjectFromURL(res, path, MF_RESOLUTION_MEDIASOURCE, NULL, &ot, &unk);
        if (unk) {
            IMFMediaSource *ms = NULL;
            if (IUnknown_QueryInterface(unk, &IID_IMFMediaSource, (void **)&ms) == S_OK && ms) {
                IMFMediaSource_Shutdown(ms);
                IMFMediaSource_Release(ms);
            }
            IUnknown_Release(unk);
        }
        CHECK(hr2 == cases[i].want, "CreateObjectFromURL(MEDIASOURCE, %s): %#lx, want %#lx", cases[i].name, hr2, cases[i].want);
        CloseHandle(h);
    }

    /* While MFCreateSourceReaderFromURL holds the file: others can read (with share_read) or delete, NOT write or share_0 */
    {
        IMFSourceReader *sr = NULL;
        CHECK(MFCreateSourceReaderFromURL(path, NULL, &sr) == S_OK && sr, "open reader nobody");
        if (sr) {
            HANDLE h_rr = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(h_rr != INVALID_HANDLE_VALUE, "read/share_read while reader open failed %lu", GetLastError());
            if (h_rr != INVALID_HANDLE_VALUE) CloseHandle(h_rr);

            HANDLE h_r0 = CreateFileW(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(h_r0 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION, "read/share_0 while reader open: %p err=%lu", h_r0, GetLastError());
            if (h_r0 != INVALID_HANDLE_VALUE) CloseHandle(h_r0);

            HANDLE h_w7 = CreateFileW(path, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(h_w7 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION, "write/7 while reader open: %p err=%lu", h_w7, GetLastError());
            if (h_w7 != INVALID_HANDLE_VALUE) CloseHandle(h_w7);

            HANDLE h_d7 = CreateFileW(path, DELETE, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(h_d7 != INVALID_HANDLE_VALUE, "delete/7 while reader open failed %lu", GetLastError());
            if (h_d7 != INVALID_HANDLE_VALUE) CloseHandle(h_d7);

            IMFSourceReader_Release(sr);
            HANDLE h_after = CreateFileW(path, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(h_after != INVALID_HANDLE_VALUE, "write/7 after reader release failed %lu", GetLastError());
            if (h_after != INVALID_HANDLE_VALUE) CloseHandle(h_after);
        }
    }

    if (res) IMFSourceResolver_Release(res);
    DeleteFileW(path);
}

/* ================================================================== TE-1 + ME-4 */
typedef struct {
    IMFByteStream bs;
    LONG refs;
    BYTE *data;
    DWORD len;
    QWORD pos;
    volatile LONG fault_on_seek;
    volatile LONG lj_on_io;
    volatile LONG lj_fired;
    jmp_buf *lj_env;
    volatile LONG block_on_read;
    volatile DWORD reader_tid;
    HANDLE blocked_ev;
} FaultByteStream;

static HRESULT WINAPI fbs_qi(IMFByteStream *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFByteStream)) {
        *out = self;
        IMFByteStream_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fbs_addref(IMFByteStream *self) { return InterlockedIncrement(&((FaultByteStream *)self)->refs); }
static ULONG WINAPI fbs_release(IMFByteStream *self) { return InterlockedDecrement(&((FaultByteStream *)self)->refs); }
static HRESULT WINAPI fbs_caps(IMFByteStream *self, DWORD *c) { (void)self; *c = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE; return S_OK; }
static HRESULT WINAPI fbs_len(IMFByteStream *self, QWORD *l)
{
    FaultByteStream *s = (FaultByteStream *)self;
    if (s->lj_on_io && s->lj_env) { s->lj_on_io = 0; s->lj_fired = 1; longjmp(*s->lj_env, 1); }
    *l = s->len;
    return S_OK;
}
static HRESULT WINAPI fbs_setlen(IMFByteStream *self, QWORD l) { (void)self; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI fbs_getpos(IMFByteStream *self, QWORD *p) { *p = ((FaultByteStream *)self)->pos; return S_OK; }
static HRESULT WINAPI fbs_setpos(IMFByteStream *self, QWORD p)
{
    FaultByteStream *s = (FaultByteStream *)self;
    if (s->lj_on_io && s->lj_env) { s->lj_on_io = 0; s->lj_fired = 1; longjmp(*s->lj_env, 1); }
    if (s->fault_on_seek) *(volatile BYTE *)g_bad = 1;
    s->pos = p > s->len ? s->len : p;
    return S_OK;
}
static HRESULT WINAPI fbs_eos(IMFByteStream *self, BOOL *e) { FaultByteStream *s = (FaultByteStream *)self; *e = s->pos >= s->len; return S_OK; }
static HRESULT WINAPI fbs_read(IMFByteStream *self, BYTE *b, ULONG cb, ULONG *got)
{
    FaultByteStream *s = (FaultByteStream *)self;
    if (s->lj_on_io && s->lj_env) { s->lj_on_io = 0; s->lj_fired = 1; longjmp(*s->lj_env, 1); }
    if (s->block_on_read) {
        s->reader_tid = GetCurrentThreadId();
        if (s->blocked_ev) SetEvent(s->blocked_ev);
        Sleep(INFINITE);
    }
    QWORD rem = s->pos < s->len ? s->len - s->pos : 0;
    ULONG n = cb < rem ? cb : (ULONG)rem;
    if (n) memcpy(b, s->data + s->pos, n);
    s->pos += n;
    *got = n;
    return S_OK;
}
static HRESULT WINAPI fbs_bread(IMFByteStream *s, BYTE *b, ULONG c, IMFAsyncCallback *cb, IUnknown *st) { (void)s; (void)b; (void)c; (void)cb; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI fbs_eread(IMFByteStream *s, IMFAsyncResult *r, ULONG *g) { (void)s; (void)r; (void)g; return E_NOTIMPL; }
static HRESULT WINAPI fbs_write(IMFByteStream *s, const BYTE *b, ULONG c, ULONG *w) { (void)s; (void)b; (void)c; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI fbs_bwrite(IMFByteStream *s, const BYTE *b, ULONG c, IMFAsyncCallback *cb, IUnknown *st) { (void)s; (void)b; (void)c; (void)cb; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI fbs_ewrite(IMFByteStream *s, IMFAsyncResult *r, ULONG *w) { (void)s; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI fbs_seek(IMFByteStream *self, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD f, QWORD *np)
{
    FaultByteStream *s = (FaultByteStream *)self;
    (void)f;
    LONGLONG base = (o == msoCurrent) ? (LONGLONG)s->pos : 0;
    LONGLONG p = base + off;
    if (p < 0) p = 0;
    if ((QWORD)p > s->len) p = s->len;
    s->pos = (QWORD)p;
    if (np) *np = s->pos;
    return S_OK;
}
static HRESULT WINAPI fbs_flush(IMFByteStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI fbs_close(IMFByteStream *s) { (void)s; return S_OK; }
static IMFByteStreamVtbl g_fbs_vtbl = {
    fbs_qi, fbs_addref, fbs_release, fbs_caps, fbs_len, fbs_setlen,
    fbs_getpos, fbs_setpos, fbs_eos, fbs_read, fbs_bread, fbs_eread,
    fbs_write, fbs_bwrite, fbs_ewrite, fbs_seek, fbs_flush, fbs_close
};

/* Custom IEnumMediaTypes + IPin to test ME-4 leak in quartz.cpp Graph::Connect */
typedef struct { IEnumMediaTypes e; LONG refs; } CountEnum;
static HRESULT WINAPI ce_qi(IEnumMediaTypes *s, REFIID r, void **o) { (void)r; *o = s; IEnumMediaTypes_AddRef(s); return S_OK; }
static ULONG WINAPI ce_addref(IEnumMediaTypes *s) { return InterlockedIncrement(&((CountEnum *)s)->refs); }
static ULONG WINAPI ce_release(IEnumMediaTypes *s) { return InterlockedDecrement(&((CountEnum *)s)->refs); }
static HRESULT WINAPI ce_next(IEnumMediaTypes *s, ULONG c, AM_MEDIA_TYPE **m, ULONG *f) { (void)s; (void)c; (void)m; if (f) *f = 0; return S_FALSE; }
static HRESULT WINAPI ce_skip(IEnumMediaTypes *s, ULONG c) { (void)s; (void)c; return S_FALSE; }
static HRESULT WINAPI ce_reset(IEnumMediaTypes *s) { (void)s; return S_OK; }
static HRESULT WINAPI ce_clone(IEnumMediaTypes *s, IEnumMediaTypes **o) { (void)s; *o = NULL; return E_NOTIMPL; }
static IEnumMediaTypesVtbl g_ce_vtbl = { ce_qi, ce_addref, ce_release, ce_next, ce_skip, ce_reset, ce_clone };

typedef struct {
    IPin p;
    LONG refs;
    PIN_DIRECTION dir;
    CountEnum *en;
    BOOL fault_on_second_enum;
    int enum_calls;
} FaultPin;
static HRESULT WINAPI fp_qi(IPin *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPin)) { *o = s; IPin_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fp_addref(IPin *s) { return InterlockedIncrement(&((FaultPin *)s)->refs); }
static ULONG WINAPI fp_release(IPin *s) { return InterlockedDecrement(&((FaultPin *)s)->refs); }
static HRESULT WINAPI fp_connect(IPin *s, IPin *r, const AM_MEDIA_TYPE *m) { (void)s; (void)r; (void)m; return VFW_E_CANNOT_CONNECT; }
static HRESULT WINAPI fp_recvconn(IPin *s, IPin *c, const AM_MEDIA_TYPE *m) { (void)s; (void)c; (void)m; return VFW_E_CANNOT_CONNECT; }
static HRESULT WINAPI fp_disc(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_connto(IPin *s, IPin **p) { (void)s; *p = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI fp_connmt(IPin *s, AM_MEDIA_TYPE *m) { (void)s; (void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI fp_info(IPin *s, PIN_INFO *i)
{
    FaultPin *p = (FaultPin *)s;
    i->pFilter = NULL; i->dir = p->dir; wcscpy(i->achName, L"P");
    return S_OK;
}
static HRESULT WINAPI fp_dir(IPin *s, PIN_DIRECTION *d) { *d = ((FaultPin *)s)->dir; return S_OK; }
static HRESULT WINAPI fp_id(IPin *s, LPWSTR *id) { (void)s; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fp_qaccept(IPin *s, const AM_MEDIA_TYPE *m) { (void)s; (void)m; return S_FALSE; }
static HRESULT WINAPI fp_enummt(IPin *s, IEnumMediaTypes **o)
{
    FaultPin *p = (FaultPin *)s;
    p->enum_calls++;
    if (p->fault_on_second_enum && p->enum_calls >= 2) *(volatile BYTE *)g_bad = 1;
    *o = &p->en->e;
    IEnumMediaTypes_AddRef(*o);
    return S_OK;
}
static HRESULT WINAPI fp_qic(IPin *s, IPin **a, ULONG *n) { (void)s; (void)a; *n = 0; return S_OK; }
static HRESULT WINAPI fp_eos(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_bflush(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_eflush(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_newseg(IPin *s, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }
static IPinVtbl g_fp_vtbl = {
    fp_qi, fp_addref, fp_release, fp_connect, fp_recvconn, fp_disc, fp_connto, fp_connmt,
    fp_info, fp_dir, fp_id, fp_qaccept, fp_enummt, fp_qic, fp_eos, fp_bflush, fp_eflush, fp_newseg
};

static DWORD WINAPI reader_block_thread(void *p)
{
    IMFSourceReader *sr = (IMFSourceReader *)p;
    for (int i = 0; i < 64; i++) {
        DWORD idx = 0, flags = 0;
        LONGLONG ts = 0;
        IMFSample *smp = NULL;
        HRESULT hr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &idx, &flags, &ts, &smp);
        if (smp) IMFSample_Release(smp);
        if (FAILED(hr) || (flags & MF_SOURCE_READERF_ENDOFSTREAM)) break;
    }
    return 0;
}

static DWORD WINAPI reader_probe_thread(void *p)
{
    IMFSourceReader *sr = (IMFSourceReader *)p;
    IMFMediaType *mt = NULL;
    HRESULT hr = IMFSourceReader_GetCurrentMediaType(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM, &mt);
    if (mt) IMFMediaType_Release(mt);
    return (DWORD)hr;
}

static HRESULT WINAPI fpd_get_count(IMFPresentationDescriptor *s, DWORD *n) { (void)s; *n = 2; return S_OK; }
static IMFStreamDescriptor *g_fpd_sd0;
static HRESULT WINAPI fpd_get_by_idx(IMFPresentationDescriptor *s, DWORD i, BOOL *sel, IMFStreamDescriptor **out)
{
    (void)s;
    if (i == 0) {
        *sel = TRUE;
        *out = g_fpd_sd0;
        IMFStreamDescriptor_AddRef(g_fpd_sd0);
        return S_OK;
    }
    *(volatile BYTE *)g_bad = 1;
    return E_FAIL;
}

/* Minimal CBR MPEG-1 Layer 3 (128 kbps, 44100 Hz, stereo): 417 bytes/frame, 1152 samples/frame */
static void make_mp3(BYTE *buf, DWORD *out_len, DWORD frames)
{
    DWORD sz = frames * 417;
    memset(buf, 0, sz);
    for (DWORD i = 0; i < frames; i++) {
        BYTE *f = buf + i * 417;
        f[0] = 0xFF; f[1] = 0xFB; f[2] = 0x90; f[3] = 0x00;
    }
    *out_len = sz;
}

static void part_te1_me4(void)
{
    DWORD wav_len = 0;
    BYTE *wav = (BYTE *)malloc(44 + 600 * 1024);
    make_wav(wav, &wav_len, 600 * 1024);

    /* 1. ME-4 (mfsource.cpp): exception in custom IMFPresentationDescriptor during MediaSource::Start
     *    must unwind lock_ AND release previously collected IMFStreamDescriptor refs (CallRefs). */
    {
        static FaultByteStream fbs;
        memset(&fbs, 0, sizeof fbs);
        fbs.bs.lpVtbl = &g_fbs_vtbl;
        fbs.refs = 1;
        fbs.data = wav;
        fbs.len = wav_len;

        IMFSourceResolver *res = NULL;
        IMFMediaSource *ms = NULL;
        IMFPresentationDescriptor *real_pd = NULL;
        MF_OBJECT_TYPE ot = MF_OBJECT_INVALID;
        IUnknown *unk = NULL;

        CHECK(MFCreateSourceResolver(&res) == S_OK && res, "MFCreateSourceResolver");
        HRESULT hr = IMFSourceResolver_CreateObjectFromByteStream(res, &fbs.bs, L"x.wav", MF_RESOLUTION_MEDIASOURCE, NULL, &ot, &unk);
        CHECK(hr == S_OK && unk, "CreateObjectFromByteStream %#lx", hr);
        if (unk) {
            IUnknown_QueryInterface(unk, &IID_IMFMediaSource, (void **)&ms);
            IUnknown_Release(unk);
        }
        if (ms) {
            CHECK(IMFMediaSource_CreatePresentationDescriptor(ms, &real_pd) == S_OK && real_pd, "CreatePD");
            /* Wrap real_pd's GetStreamDescriptorByIndex so index 0 returns real sd (AddRef'd) and index 1 faults */
            IMFStreamDescriptor *sd0 = NULL;
            BOOL sel0 = FALSE;
            CHECK(IMFPresentationDescriptor_GetStreamDescriptorByIndex(real_pd, 0, &sel0, &sd0) == S_OK && sd0, "GetSD(0)");
            if (sd0) {
                ULONG base_refs = IMFStreamDescriptor_AddRef(sd0) - 1;
                IMFStreamDescriptor_Release(sd0);

                IMFPresentationDescriptorVtbl vtbl = *real_pd->lpVtbl;
                vtbl.GetStreamDescriptorCount = fpd_get_count;
                vtbl.GetStreamDescriptorByIndex = fpd_get_by_idx;
                IMFPresentationDescriptor fpd = { &vtbl };
                g_fpd_sd0 = sd0;
                static const GUID kNullGuid = { 0 };
                PROPVARIANT pos;
                PropVariantInit(&pos);
                RAISES(IMFMediaSource_Start(ms, &fpd, &kNullGuid, &pos));
                g_fpd_sd0 = NULL;

                ULONG after_refs = IMFStreamDescriptor_AddRef(sd0) - 1;
                IMFStreamDescriptor_Release(sd0);
                CHECK(after_refs == base_refs, "ME-4 mfsource: Start leaked IMFStreamDescriptor (refs %lu -> %lu)", base_refs, after_refs);
                IMFStreamDescriptor_Release(sd0);
            }
            /* 1b. ME-4 (mfsource.cpp): longjmp out of MediaSource::seek() -> av_seek_frame -> bs->SetCurrentPosition/Read
             *     must unwind lock_ AND io_tids_ without touching dead stack locals (UnwindUndo obj != stack). */
            {
                DWORD mp3_len = 0;
                BYTE *mp3 = (BYTE *)malloc(2000 * 417);
                make_mp3(mp3, &mp3_len, 2000);
                static FaultByteStream mfbs;
                memset(&mfbs, 0, sizeof mfbs);
                mfbs.bs.lpVtbl = &g_fbs_vtbl;
                mfbs.refs = 1;
                mfbs.data = mp3;
                mfbs.len = mp3_len;

                IMFMediaSource *mms = NULL;
                IMFPresentationDescriptor *mpd = NULL;
                MF_OBJECT_TYPE mot = MF_OBJECT_INVALID;
                IUnknown *munk = NULL;
                HRESULT mhr = IMFSourceResolver_CreateObjectFromByteStream(res, &mfbs.bs, L"x.mp3", MF_RESOLUTION_MEDIASOURCE, NULL, &mot, &munk);
                CHECK(mhr == S_OK && munk, "CreateObjectFromByteStream(mp3) %#lx", mhr);
                if (munk) { IUnknown_QueryInterface(munk, &IID_IMFMediaSource, (void **)&mms); IUnknown_Release(munk); }
                if (mms && IMFMediaSource_CreatePresentationDescriptor(mms, &mpd) == S_OK && mpd) {
                    static const GUID kNullGuid = { 0 };
                    PROPVARIANT pos;
                    PropVariantInit(&pos);
                    pos.vt = VT_I8;
                    pos.hVal.QuadPart = 250000000LL; /* 25s -> ~400 KB offset (past 256 KB AvIo cache) */
                    jmp_buf lj;
                    mfbs.lj_env = &lj;
                    mfbs.lj_fired = 0;
                    if (!setjmp(lj)) {
                        mfbs.lj_on_io = 1;
                        IMFMediaSource_Start(mms, mpd, &kNullGuid, &pos);
                        mfbs.lj_on_io = 0;
                    }
                    mfbs.lj_env = NULL;
                    CHECK(mfbs.lj_fired == 1, "seek longjmp did not fire on FaultByteStream (fired=%ld)", mfbs.lj_fired);
                    DWORD caps = 0;
                    CHECK(IMFMediaSource_GetCharacteristics(mms, &caps) == S_OK, "GetCharacteristics after seek longjmp");
                    CHECK(IMFMediaSource_Shutdown(mms) == S_OK, "Shutdown after seek longjmp");
                    IMFPresentationDescriptor_Release(mpd);
                    IMFMediaSource_Release(mms);
                    CHECK(mfbs.refs == 1, "ME-4 mfsource: seek longjmp leaked bytes_ (refs=%ld, want 1)", mfbs.refs);
                }
                free(mp3);
            }
            CHECK(IMFMediaSource_Shutdown(ms) == S_OK, "Shutdown");
            IMFPresentationDescriptor_Release(real_pd);
            IMFMediaSource_Release(ms);
            CHECK(fbs.refs == 1, "ME-4 mfsource: bytes_ ref leak (refs=%ld, want 1)", fbs.refs);
        }
        if (res) IMFSourceResolver_Release(res);
    }

    /* 2. ME-4 (quartz.cpp): exception inside Graph::Connect after EnumMediaTypes must not leak IEnumMediaTypes,
     *    and a normal failed splitter connect must not double-release the temporary splitter filter. */
    {
        static CountEnum ce;
        ce.e.lpVtbl = &g_ce_vtbl;
        ce.refs = 1;
        static FaultPin outp, inp;
        memset(&outp, 0, sizeof outp);
        memset(&inp, 0, sizeof inp);
        outp.p.lpVtbl = &g_fp_vtbl; outp.refs = 1; outp.dir = PINDIR_OUTPUT; outp.en = &ce; outp.fault_on_second_enum = TRUE;
        inp.p.lpVtbl = &g_fp_vtbl; inp.refs = 1; inp.dir = PINDIR_INPUT; inp.en = &ce;

        IGraphBuilder *g = NULL;
        CHECK(CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g) == S_OK && g, "FilterGraph");
        if (g) {
            RAISES(IGraphBuilder_Connect(g, &outp.p, &inp.p));
            CHECK(ce.refs == 1, "ME-4 quartz: Graph::Connect leaked IEnumMediaTypes (refs=%ld, want 1)", ce.refs);
            /* Normal failed connect through temporary FFmpeg splitter: must fail cleanly without UAF/double-release */
            outp.fault_on_second_enum = FALSE;
            outp.enum_calls = 0;
            for (int k = 0; k < 8; k++) {
                HRESULT chr = IGraphBuilder_Connect(g, &outp.p, &inp.p);
                CHECK(chr == VFW_E_CANNOT_CONNECT, "failed splitter Connect(%d): %#lx", k, chr);
            }
            IGraphBuilder_Release(g);
            CHECK(ce.refs == 1, "quartz failed splitter Connect leaked IEnumMediaTypes (refs=%ld, want 1)", ce.refs);
        }
    }

    /* 2b. TE-1/ME-4 (mfsource.cpp): TerminateThread on MediaSource::worker while blocked inside demux() -> bs->Read
     *     must unlock src->lock_ (UnwindLock), unwind io_tids_ (at_end=true), and clear worker_ so GetCharacteristics
     *     does not deadlock and Shutdown() releases bytes_. */
    {
        static FaultByteStream fbs;
        memset(&fbs, 0, sizeof fbs);
        fbs.bs.lpVtbl = &g_fbs_vtbl;
        fbs.refs = 1;
        fbs.data = wav;
        fbs.len = wav_len;
        fbs.blocked_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

        IMFSourceResolver *res = NULL;
        IMFMediaSource *ms = NULL;
        IMFPresentationDescriptor *pd = NULL;
        MF_OBJECT_TYPE ot = MF_OBJECT_INVALID;
        IUnknown *unk = NULL;

        CHECK(MFCreateSourceResolver(&res) == S_OK && res, "MFCreateSourceResolver(2b)");
        HRESULT hr = IMFSourceResolver_CreateObjectFromByteStream(res, &fbs.bs, L"y.wav", MF_RESOLUTION_MEDIASOURCE, NULL, &ot, &unk);
        CHECK(hr == S_OK && unk, "CreateObjectFromByteStream(2b) %#lx", hr);
        if (unk) { IUnknown_QueryInterface(unk, &IID_IMFMediaSource, (void **)&ms); IUnknown_Release(unk); }
        if (ms && IMFMediaSource_CreatePresentationDescriptor(ms, &pd) == S_OK && pd) {
            static const GUID kNullGuid = { 0 };
            PROPVARIANT pos;
            PropVariantInit(&pos);
            CHECK(IMFMediaSource_Start(ms, pd, &kNullGuid, &pos) == S_OK, "MediaSource::Start(2b)");
            /* Pull MENewStream event to get IMFMediaStream */
            IMFMediaStream *stream = NULL;
            for (int k = 0; k < 4 && !stream; k++) {
                IMFMediaEvent *ev = NULL;
                if (IMFMediaSource_GetEvent(ms, 0, &ev) != S_OK || !ev) break;
                MediaEventType met = 0;
                IMFMediaEvent_GetType(ev, &met);
                if (met == MENewStream) {
                    PROPVARIANT v;
                    PropVariantInit(&v);
                    if (IMFMediaEvent_GetValue(ev, &v) == S_OK && v.vt == VT_UNKNOWN && v.punkVal) {
                        IUnknown_QueryInterface(v.punkVal, &IID_IMFMediaStream, (void **)&stream);
                        IUnknown_Release(v.punkVal);
                    }
                }
                IMFMediaEvent_Release(ev);
            }
            CHECK(stream != NULL, "got MENewStream");
            if (stream) {
                /* Request samples past the 256 KB AvIo block cache so worker->demux->fbs_read blocks */
                fbs.block_on_read = 1;
                for (int k = 0; k < 120; k++) IMFMediaStream_RequestSample(stream, NULL);
                CHECK(WaitForSingleObject(fbs.blocked_ev, 2000) == WAIT_OBJECT_0 && fbs.reader_tid != 0,
                      "MediaSource worker did not enter blocked fbs_read (tid=%lu)", fbs.reader_tid);
                if (fbs.reader_tid) {
                    typedef LONG (WINAPI *NtTermThrFn)(HANDLE, LONG);
                    NtTermThrFn pNtTerminateThread = (NtTermThrFn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtTerminateThread");
                    HANDLE wt = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, fbs.reader_tid);
                    CHECK(wt != NULL && pNtTerminateThread != NULL, "OpenThread(worker %lu) err=%lu", fbs.reader_tid, GetLastError());
                    if (wt && pNtTerminateThread) {
                        CHECK(pNtTerminateThread(wt, 0) == 0, "NtTerminateThread(worker)");
                        CHECK(WaitForSingleObject(wt, 2000) == WAIT_OBJECT_0, "MediaSource worker did not exit");
                        CloseHandle(wt);
                    }
                }
                fbs.block_on_read = 0;
                /* Must not deadlock on src->lock_ (deadlocks on fc9711b93 where worker held ScopedLock!) */
                DWORD caps = 0;
                CHECK(IMFMediaSource_GetCharacteristics(ms, &caps) == S_OK, "GetCharacteristics after terminated worker");
                CHECK(IMFMediaSource_Shutdown(ms) == S_OK, "Shutdown after terminated worker");
                IMFMediaStream_Release(stream);
            }
            IMFPresentationDescriptor_Release(pd);
            IMFMediaSource_Release(ms);
            CHECK(fbs.refs == 1, "ME-4/TE-1 mfsource: terminated worker leaked bytes_ (refs=%ld, want 1)", fbs.refs);
        }
        if (res) IMFSourceResolver_Release(res);
        CloseHandle(fbs.blocked_ev);
    }

    /* 3. TE-1 (mfreader.cpp): TerminateThread while ReadSample is blocked inside guest IMFByteStream::Read
     *    must terminate promptly and leave SourceReader::lock_ unlocked for other threads. */
    {
        static FaultByteStream fbs;
        memset(&fbs, 0, sizeof fbs);
        fbs.bs.lpVtbl = &g_fbs_vtbl;
        fbs.refs = 1;
        fbs.data = wav;
        fbs.len = wav_len;
        fbs.blocked_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

        IMFSourceReader *sr = NULL;
        HRESULT hr = MFCreateSourceReaderFromByteStream(&fbs.bs, NULL, &sr);
        CHECK(hr == S_OK && sr, "MFCreateSourceReaderFromByteStream %#lx", hr);
        if (sr) {
            /* Drain any buffered packets until Read hits our custom IMFByteStream */
            fbs.block_on_read = 1;
            HANDLE w = CreateThread(NULL, 0, reader_block_thread, sr, 0, NULL);
            if (WaitForSingleObject(fbs.blocked_ev, 2000) == WAIT_OBJECT_0) {
                CHECK(TerminateThread(w, 0), "TerminateThread");
                CHECK(WaitForSingleObject(w, 2000) == WAIT_OBJECT_0, "terminated reader thread did not exit");
            } else {
                /* First read may have been served from probe cache; loop once more if needed */
                WaitForSingleObject(w, 1000);
                CloseHandle(w);
                w = CreateThread(NULL, 0, reader_block_thread, sr, 0, NULL);
                CHECK(WaitForSingleObject(fbs.blocked_ev, 2000) == WAIT_OBJECT_0, "ReadSample never called blocked Read");
                CHECK(TerminateThread(w, 0), "TerminateThread(2)");
                CHECK(WaitForSingleObject(w, 2000) == WAIT_OBJECT_0, "terminated reader thread(2) did not exit");
            }
            CloseHandle(w);
            fbs.block_on_read = 0;

            HANDLE probe = CreateThread(NULL, 0, reader_probe_thread, sr, 0, NULL);
            DWORD pw = WaitForSingleObject(probe, 2000);
            CHECK(pw == WAIT_OBJECT_0, "TE-1 mfreader: GetCurrentMediaType deadlocked after TerminateThread");
            if (pw != WAIT_OBJECT_0) TerminateThread(probe, 1);
            CloseHandle(probe);
            IMFSourceReader_Release(sr);
        }
        CloseHandle(fbs.blocked_ev);
    }

    free(wav);
}

int main(int argc, char **argv)
{
    g_bad = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    AddVectoredExceptionHandler(1, on_fault);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    if (argc > 2 && !strcmp(argv[1], "ply2_child")) ply2_child(atoi(argv[2]));

    static const struct { const char *name; void (*fn)(void); } parts[] = {
        { "was3", part_was3 },
        { "ply2", part_ply2 },
        { "ply1", part_ply1 },
        { "dl7", part_dl7 },
        { "te1_me4", part_te1_me4 },
    };
    for (size_t i = 0; i < sizeof parts / sizeof *parts; i++) {
        if (argc < 2 || !strcmp(argv[1], parts[i].name)) {
            g_part = parts[i].name;
            ULONGLONG t0 = GetTickCount64();
            parts[i].fn();
            printf("part %s: %llu ms\n", parts[i].name, GetTickCount64() - t0);
            fflush(stdout);
        }
    }

    MFShutdown();
    CoUninitialize();
    if (!g_fail) printf("TEST_MEDIA_SYNC_1440 OK (%d checks)\n", g_pass);
    else printf("TEST_MEDIA_SYNC_1440 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
    return g_fail ? 1 : 0;
}
