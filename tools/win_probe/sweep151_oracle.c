/*
 * sweep151_oracle.c - suite "q1440media5": the end of a media session, clocks, MFPlay callbacks and MP3 through the ACM
 * (questions 139, 115, 110, 99). Frame and output: see q1440.h. The runner has no sound device: every sink is a sample grabber.
 *   session  a WAV of 2 s: the presentation clock and its state, polled until after MESessionEnded; Stop, Pause and rates
 *   clock    a presentation clock with the system time source over Pause, SetRate and Start
 *   answer   does a thread that waits inside a Media Foundation call answer sent messages
 *   mfplay   on which thread the callback of MFPCreateMediaPlayer runs
 *   mp3      cbSrcLengthUsed and cbDstLengthUsed for pieces of an MP3 stream
 */
#include "q1440.h"
#include <initguid.h>
#include <math.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mfplay.h>
#ifndef PRESENTATION_CURRENT_POSITION
#define PRESENTATION_CURRENT_POSITION 0x7FFFFFFFFFFFFFFFLL
#endif
#ifdef _MSC_VER
#pragma comment(lib, "mf.lib")
#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfuuid.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "msacm32.lib")
#endif
DEFINE_GUID(T_NULL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
DEFINE_GUID(T_RATE, 0x866fa297, 0xb802, 0x4bf8, 0x9d, 0xc9, 0x5e, 0x3b, 0x6a, 0x9f, 0x53, 0xc9);     /* MF_RATE_CONTROL_SERVICE */

static WCHAR g_wav[MAX_PATH];
static void wav(int ms)
{
    DWORD n = 44100u * 2 * (DWORD)ms / 1000, i, w;
    BYTE *b = malloc(n + 44);
    HANDLE h;
    static const BYTE head[44] = { 'R','I','F','F',0,0,0,0,'W','A','V','E','f','m','t',' ',16,0,0,0,1,0,1,0,0x44,0xAC,0,0,0x88,0x58,1,0,2,0,16,0,'d','a','t','a',0,0,0,0 };
    memcpy(b, head, 44); w = n + 36; memcpy(b + 4, &w, 4); memcpy(b + 40, &n, 4);
    for (i = 0; i < n / 2; i++) ((SHORT *)(b + 44))[i] = (SHORT)(8000 * sin(i * 0.0627));
    path_in(g_wav, L"tone.wav");
    h = CreateFileW(g_wav, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, b, n + 44, &w, NULL); CloseHandle(h);
    free(b);
}
static HRESULT mf(void) { static HRESULT hr = 1; if (hr == 1) { CoInitializeEx(NULL, COINIT_MULTITHREADED); hr = MFStartup(MF_VERSION, MFSTARTUP_FULL); wav(2000); } return hr; }

/* the callback of the grabber */
static volatile LONG gb_samples, gb_stops; static volatile LONGLONG gb_last;
static HRESULT WINAPI gb_qi(IMFSampleGrabberSinkCallback *i, REFIID r, void **o) 
{   /* no newer interface: the table ends after OnShutdown */
    *o = NULL;
    if (!IsEqualGUID(r, &IID_IUnknown) && !IsEqualGUID(r, &IID_IMFClockStateSink) && !IsEqualGUID(r, &IID_IMFSampleGrabberSinkCallback)) return E_NOINTERFACE;
    *o = i; return S_OK;
}
static ULONG WINAPI gb_ref(IMFSampleGrabberSinkCallback *i) { (void)i; return 2; }
static HRESULT WINAPI gb_start(IMFSampleGrabberSinkCallback *i, MFTIME s, LONGLONG o) { (void)i; (void)s; (void)o; return S_OK; }
static HRESULT WINAPI gb_stop(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; gb_stops++; return S_OK; }
static HRESULT WINAPI gb_time(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI gb_rate(IMFSampleGrabberSinkCallback *i, MFTIME s, float r) { (void)i; (void)s; (void)r; return S_OK; }
static HRESULT WINAPI gb_clock(IMFSampleGrabberSinkCallback *i, IMFPresentationClock *c) { (void)i; (void)c; return S_OK; }
static HRESULT WINAPI gb_sample(IMFSampleGrabberSinkCallback *i, REFGUID m, DWORD f, LONGLONG t, LONGLONG d, const BYTE *b, DWORD n) { (void)i; (void)m; (void)f; (void)b; (void)n; gb_samples++; gb_last = t + d; return S_OK; }
static HRESULT WINAPI gb_down(IMFSampleGrabberSinkCallback *i) { (void)i; return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl gb_vt = { gb_qi, gb_ref, gb_ref, gb_start, gb_stop, gb_time, gb_time, gb_rate, gb_clock, gb_sample, gb_down };
static IMFSampleGrabberSinkCallback g_gb = { &gb_vt };

static const char *evname(MediaEventType t)
{
    static char b[8][16]; static int k; char *s;
    switch (t) {
    case MESessionTopologySet: return "TopologySet"; case MESessionTopologyStatus: return "TopologyStatus"; case MESessionStarted: return "Started"; case MESessionPaused: return "Paused"; case MESessionStopped: return "Stopped"; case MESessionEnded: return "SessionEnded";
    case MEEndOfPresentation: return "EndOfPresentation"; case MESessionCapabilitiesChanged: return "Capabilities"; case MESessionNotifyPresentationTime: return "NotifyTime"; case MESessionRateChanged: return "RateChanged"; case MESessionClosed: return "Closed"; case MEError: return "Error"; case MESessionScrubSampleComplete: return "Scrub";
    }
    s = b[k++ & 7]; sprintf(s, "%lu", (unsigned long)t); return s;
}
static LONGLONG qpc_ms(void) { LARGE_INTEGER q, f; QueryPerformanceCounter(&q); QueryPerformanceFrequency(&f); return q.QuadPart * 1000 / f.QuadPart; }
static void grp_session(int arg)
{
    static const char *const n[] = { "to_the_end", "to_the_end.ignore_clock", "Stop_in_the_middle", "Pause_in_the_middle", "rate_2_then_1", "Start_again_after_the_end" };
    static const char *const st[] = { "invalid", "running", "stopped", "paused" };
    int k;
    (void)arg;
    for (k = 0; k < 6; k++) {
        IMFSourceResolver *rs = NULL; MF_OBJECT_TYPE ty; IUnknown *u = NULL; IMFMediaSource *src = NULL;
        IMFPresentationDescriptor *pd = NULL; IMFStreamDescriptor *sd = NULL; BOOL sel;
        IMFTopology *tp = NULL; IMFTopologyNode *sn = NULL, *on = NULL;
        IMFMediaType *mt = NULL; IMFActivate *ac = NULL; IMFMediaSession *s = NULL; IMFClock *ck = NULL; IMFPresentationClock *pc = NULL; IMFRateControl *rc = NULL;
        PROPVARIANT pv;
        HRESULT hr;
        char o[2500] = "";
        LONGLONG t0, t_end = 0, now, prev = -1;
        int state = -1, done = 0, phase = 0, back = 0;
        if (!CASE("%s", n[k])) continue;
        hr = mf();
        if (SUCCEEDED(hr)) hr = MFCreateSourceResolver(&rs);
        if (SUCCEEDED(hr)) hr = IMFSourceResolver_CreateObjectFromURL(rs, g_wav, MF_RESOLUTION_MEDIASOURCE, NULL, &ty, &u);
        if (SUCCEEDED(hr)) hr = IUnknown_QueryInterface(u, &IID_IMFMediaSource, (void **)&src);
        if (SUCCEEDED(hr)) hr = IMFMediaSource_CreatePresentationDescriptor(src, &pd);
        if (SUCCEEDED(hr)) hr = IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 0, &sel, &sd);
        if (FAILED(hr)) { CALL(hr); g_err = SEED; ROWST("no source"); NEXT_PROCESS(); }
        MFCreateMediaType(&mt);
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio); IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        MFCreateSampleGrabberSinkActivate(mt, &g_gb, &ac);
        if (k == 1) IMFActivate_SetUINT32(ac, &MF_SAMPLEGRABBERSINK_IGNORE_CLOCK, TRUE);
        MFCreateTopology(&tp);
        MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)src); IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd); IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
        MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &on); IMFTopologyNode_SetObject(on, (IUnknown *)ac);
        IMFTopology_AddNode(tp, sn); IMFTopology_AddNode(tp, on); IMFTopologyNode_ConnectOutput(sn, 0, on, 0);
        hr = MFCreateMediaSession(NULL, &s);
        if (SUCCEEDED(hr)) hr = IMFMediaSession_SetTopology(s, 0, tp);
        if (SUCCEEDED(hr) && SUCCEEDED(IMFMediaSession_GetClock(s, &ck))) IMFClock_QueryInterface(ck, &IID_IMFPresentationClock, (void **)&pc);
        memset(&pv, 0, sizeof pv);
        if (SUCCEEDED(hr)) hr = IMFMediaSession_Start(s, &T_NULL, &pv);
        t0 = qpc_ms();
        while (qpc_ms() - t0 < 5000 && !(t_end && qpc_ms() - t_end > 400)) {
            IMFMediaEvent *e = NULL;
            MFTIME ct = -1, sys = 0;
            MFCLOCK_STATE cs = MFCLOCK_STATE_INVALID;
            while (IMFMediaSession_GetEvent(s, MF_EVENT_FLAG_NO_WAIT, &e) == S_OK) {
                MediaEventType et = 0; HRESULT es = 0;
                IMFMediaEvent_GetType(e, &et); IMFMediaEvent_GetStatus(e, &es); IMFMediaEvent_Release(e); e = NULL;
                if (et == MESessionTopologyStatus || et == MESessionCapabilitiesChanged) continue;
                if (pc) { IMFPresentationClock_GetCorrelatedTime(pc, 0, &ct, &sys); IMFPresentationClock_GetState(pc, 0, &cs); }
                sprintf(o + strlen(o), " %s%s(clock %s %lld00 ms)", evname(et), es ? "!" : "", st[cs & 3], (ct / 10000 + 50) / 100);
                if (et == MESessionStarted && phase == 0) phase = 1;
                if (et == MESessionEnded && k == 5 && !done) { done = 1; IMFMediaSession_Start(s, &T_NULL, &pv); prev = -1; state = -1; continue; }
                if (et == MESessionEnded || et == MEError || (k == 2 && et == MESessionStopped) || (k == 3 && et == MESessionPaused)) t_end = qpc_ms();
            }
            if (!pc) { Sleep(2); continue; }
            IMFPresentationClock_GetState(pc, 0, &cs); ct = -1;
            hr = IMFPresentationClock_GetCorrelatedTime(pc, 0, &ct, &sys);
            if ((int)cs != state) { state = cs; if (strlen(o) < 2000) sprintf(o + strlen(o), " [%s, %lld00 ms, %08lX]", st[cs & 3], (ct / 10000 + 50) / 100, hr); }
            if (cs == MFCLOCK_STATE_RUNNING) { if (prev >= 0 && ct < prev) back++; prev = ct; }
            now = qpc_ms() - t0;
            if (phase == 1 && ct > 7000000) {
                phase = 2;
                if (k == 2) IMFMediaSession_Stop(s);
                if (k == 3) IMFMediaSession_Pause(s);
                if (k == 4) { hr = MFGetService((IUnknown *)s, &T_RATE, &IID_IMFRateControl, (void **)&rc); if (rc) hr = IMFRateControl_SetRate(rc, FALSE, 2.0f); sprintf(o + strlen(o), " SetRate(2)=%08lX", hr); }
            }
            if (phase == 2 && k == 4 && rc && ct > 13000000) { phase = 3; hr = IMFRateControl_SetRate(rc, FALSE, 1.0f); sprintf(o + strlen(o), " SetRate(1)=%08lX", hr); }
            (void)now;
            Sleep(1);
        }
        { MFTIME ct = -1, sys; if (pc) IMFPresentationClock_GetCorrelatedTime(pc, 0, &ct, &sys);
        CALL(0); g_err = SEED;
        ROWST("in this order, [..] is a change of the clock's state:%s; 0.4 s later the clock reads %lld00 ms; went_back=%d samples_up_to=%lld00 ms", o, (ct / 10000 + 50) / 100, back, (gb_last / 10000 + 50) / 100); }
        IMFMediaSession_Shutdown(s);
        NEXT_PROCESS();
    }
}
static LONGLONG ct_of(IMFPresentationClock *c) { MFTIME t = -1, s; IMFPresentationClock_GetCorrelatedTime(c, 0, &t, &s); return (t / 10000 + 25) / 50 * 50; }
static void grp_clock(int arg)
{
    static const char *const n[] = { "rate_2_then_1", "Pause_SetRate_Start", "Stop_reads", "Pause_Pause", "Start_while_running", "SetRate_0", "SetRate_minus_1" };
    int k;
    (void)arg;
    for (k = 0; k < 7; k++) {
        IMFPresentationClock *c = NULL; IMFPresentationTimeSource *ts = NULL; IMFRateControl *rc = NULL;
        HRESULT h[4] = { 1, 1, 1, 1 };
        LONGLONG t[6] = { -1, -1, -1, -1, -1, -1 };
        MFCLOCK_STATE st = 0;
        if (!CASE("system_time_source.%s", n[k])) continue;
        mf();
        MFCreatePresentationClock(&c); MFCreateSystemTimeSource(&ts); IMFPresentationClock_SetTimeSource(c, ts);
        IMFPresentationClock_QueryInterface(c, &IID_IMFRateControl, (void **)&rc);
        CALL(IMFPresentationClock_Start(c, 0)); g_err = SEED; Sleep(300); t[0] = ct_of(c);
        switch (k) {
        case 0: h[0] = IMFRateControl_SetRate(rc, FALSE, 2); t[1] = ct_of(c); Sleep(300); t[2] = ct_of(c); h[1] = IMFRateControl_SetRate(rc, FALSE, 1); t[3] = ct_of(c); Sleep(300); t[4] = ct_of(c); break;
        case 1: h[0] = IMFPresentationClock_Pause(c); t[1] = ct_of(c); h[1] = IMFRateControl_SetRate(rc, FALSE, 2); t[2] = ct_of(c); Sleep(200); h[2] = IMFPresentationClock_Start(c, PRESENTATION_CURRENT_POSITION); t[3] = ct_of(c); Sleep(300); t[4] = ct_of(c); break;
        case 2: h[0] = IMFPresentationClock_Stop(c); t[1] = ct_of(c); h[1] = IMFPresentationClock_Start(c, PRESENTATION_CURRENT_POSITION); Sleep(200); t[2] = ct_of(c); break;
        case 3: h[0] = IMFPresentationClock_Pause(c); h[1] = IMFPresentationClock_Pause(c); h[2] = IMFPresentationClock_Stop(c); h[3] = IMFPresentationClock_Pause(c); t[1] = ct_of(c); break;
        case 4: h[0] = IMFPresentationClock_Start(c, 50000000); t[1] = ct_of(c); h[1] = IMFPresentationClock_Start(c, PRESENTATION_CURRENT_POSITION); t[2] = ct_of(c); break;
        case 5: h[0] = IMFRateControl_SetRate(rc, FALSE, 0); Sleep(200); t[1] = ct_of(c); break;
        case 6: h[0] = IMFRateControl_SetRate(rc, FALSE, -1); Sleep(200); t[1] = ct_of(c); break;
        }
        IMFPresentationClock_GetState(c, 0, &st);
        ROWST("results=%08lX,%08lX,%08lX,%08lX clock_ms (to 50)=%lld,%lld,%lld,%lld,%lld state=%d", h[0], h[1], h[2], h[3], t[0], t[1], t[2], t[3], t[4], st);
        IMFPresentationClock_Stop(c);
    }
}

static HWND g_w; static volatile LONG g_got;
static LRESULT CALLBACK wproc(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_USER + 3) { g_got++; return 77; } return DefWindowProcW(h, m, w, l); }
static HWND window(void) { WNDCLASSW c; memset(&c, 0, sizeof c); c.lpfnWndProc = wproc; c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"q1440msg"; RegisterClassW(&c); return CreateWindowExW(0, L"q1440msg", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, c.hInstance, NULL); }
static IMFMediaEventQueue *g_q; static volatile LONG g_sent; static DWORD g_after;
static DWORD WINAPI knock(void *p)
{
    DWORD_PTR r = 0; LRESULT ok;
    Sleep(200);
    ok = SendMessageTimeoutW(g_w, WM_USER + 3, 0, 0, SMTO_NORMAL, 700, &r);
    g_sent = ok && r == 77 ? 1 : 2;
    if (p) { Sleep(100); IMFMediaEventQueue_QueueEventParamVar(g_q, MEUnknown + 5, &T_NULL, S_OK, NULL); }
    return 0;
}
typedef struct { IMFAsyncCallbackVtbl *v; int ms; DWORD tid; } Acb;
static HRESULT WINAPI a_qi(IMFAsyncCallback *i, REFIID r, void **o) { (void)r; *o = i; return S_OK; }
static ULONG WINAPI a_ref(IMFAsyncCallback *i) { (void)i; return 2; }
static HRESULT WINAPI a_par(IMFAsyncCallback *i, DWORD *f, DWORD *q) { (void)i; (void)f; (void)q; return E_NOTIMPL; }
static HRESULT WINAPI a_inv(IMFAsyncCallback *i, IMFAsyncResult *r) { Acb *a = (Acb *)i; (void)r; a->tid = GetCurrentThreadId(); Sleep((DWORD)a->ms); g_after = 1; return S_OK; }
static IMFAsyncCallbackVtbl a_vt = { a_qi, a_ref, a_ref, a_par, a_inv };
static void grp_answer(int arg)
{
    static const char *const n[] = { "IMFMediaEventQueue_GetEvent", "MFShutdown_while_a_work_item_runs", "MFUnlockWorkQueue_while_a_work_item_runs", "IMFMediaEventQueue_Shutdown", "WaitForSingleObject" };
    int k, sta;
    (void)arg;
    for (sta = 0; sta < 2; sta++) for (k = 0; k < 5; k++) {
        static Acb a = { &a_vt, 1200, 0 };
        IMFMediaEvent *e = NULL;
        DWORD t0, wq = 0;
        LONGLONG r;
        if (!CASE("%s.%s", n[k], sta ? "STA" : "MTA")) continue;
        CoInitializeEx(NULL, sta ? COINIT_APARTMENTTHREADED : COINIT_MULTITHREADED);
        MFStartup(MF_VERSION, MFSTARTUP_FULL);
        g_w = window(); g_after = 0;
        MFCreateEventQueue(&g_q);
        if (k == 1) { MFPutWorkItem(MFASYNC_CALLBACK_QUEUE_STANDARD, (IMFAsyncCallback *)&a, NULL); Sleep(100); }
        if (k == 2) { MFAllocateWorkQueue(&wq); MFPutWorkItem(wq, (IMFAsyncCallback *)&a, NULL); Sleep(100); }
        CloseHandle(CreateThread(NULL, 0, knock, (void *)(INT_PTR)(k == 0), 0, NULL));
        t0 = GetTickCount();
        switch (k) {
        case 0: CALL(IMFMediaEventQueue_GetEvent(g_q, 0, &e)); break;
        case 1: CALL(MFShutdown()); break;
        case 2: CALL(MFUnlockWorkQueue(wq)); break;
        case 3: CALL(IMFMediaEventQueue_Shutdown(g_q)); break;
        case 4: { HANDLE h = CreateEventW(NULL, 0, 0, NULL); CALL(WaitForSingleObject(h, 1200)); break; }
        }
        r = g_ret; g_err = SEED; t0 = GetTickCount() - t0;
        { int in_call = g_sent == 1; int done = g_after; MSG m; DWORD t1 = GetTickCount(); while (GetTickCount() - t1 < 300) { PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); Sleep(5); }
        g_ret = r;
        ROWST("message_answered_during_the_call=%d work_item_had_ended=%d the_call_took_about_%lu_ms", in_call, done, (t0 + 100) / 300 * 300); }
        NEXT_PROCESS();
    }
}

static DWORD g_tid; static volatile LONG p_calls, p_same; static volatile DWORD p_first; static DWORD p_t0; static char p_log[600];
static HRESULT WINAPI p_qi(IMFPMediaPlayerCallback *i, REFIID r, void **o) { (void)r; *o = i; return S_OK; }
static ULONG WINAPI p_ref(IMFPMediaPlayerCallback *i) { (void)i; return 2; }
static void WINAPI p_event(IMFPMediaPlayerCallback *i, MFP_EVENT_HEADER *h) { (void)i; if (!p_calls++) p_first = GetTickCount() - p_t0; if (GetCurrentThreadId() == g_tid) p_same++; if (strlen(p_log) < 500) sprintf(p_log + strlen(p_log), " %d:%08lX", h->eEventType, h->hrEvent); }
static IMFPMediaPlayerCallbackVtbl p_vt = { p_qi, p_ref, p_ref, p_event };
static IMFPMediaPlayerCallback g_pcb = { &p_vt };
static void grp_mfplay(int arg)
{
    int sta, fl;
    (void)arg;
    for (sta = 0; sta < 2; sta++) for (fl = 0; fl < 2; fl++) {
        PF(HRESULT, (WINAPI *mk))(LPCWSTR, BOOL, MFP_CREATION_OPTIONS, IMFPMediaPlayerCallback *, HWND, IMFPMediaPlayer **) = GET(LoadLibraryW(L"mfplay.dll"), "MFPCreateMediaPlayer");
        IMFPMediaPlayer *p = NULL; IMFPMediaItem *it = NULL;
        LONG c1, s1; DWORD f1;
        HRESULT hr;
        MSG m;
        DWORD t;
        if (!CASE("callback.%s.%s", sta ? "STA" : "MTA", fl ? "FREE_THREADED_CALLBACK" : "no_option")) continue;
        if (!mk) { SKIPROW("no_mfplay"); continue; }
        CoInitializeEx(NULL, sta ? COINIT_APARTMENTTHREADED : COINIT_MULTITHREADED);
        wav(1000); g_tid = GetCurrentThreadId(); p_t0 = GetTickCount();
        CALL(mk(NULL, FALSE, fl ? MFP_OPTION_FREE_THREADED_CALLBACK : 0, &g_pcb, NULL, &p)); g_err = SEED;
        hr = p ? IMFPMediaPlayer_CreateMediaItemFromURL(p, g_wav, FALSE, 0, NULL) : E_FAIL;
        Sleep(1200); c1 = p_calls; s1 = p_same; f1 = p_first;
        t = GetTickCount(); while (GetTickCount() - t < 1000) { if (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); else Sleep(5); }
        (void)it; (void)f1;
        ROWST("CreateMediaItemFromURL=%08lX without_a_message_loop: called=%d on_the_creating_thread=%d; with_a_loop: called=%d on_the_creating_thread=%d events:%s", hr, c1 > 0, s1 > 0, p_calls > c1, p_same > s1, p_log);
        NEXT_PROCESS();
    }
}

static void grp_mp3(int arg)
{
    static const int in[] = { 100, 417, 418, 500, 834, 1000, 1251, 4170, 9000 };
    static const struct { const char *n; DWORD f; } fl[] = { { "no_flag", 0 }, { "START", ACM_STREAMCONVERTF_START }, { "BLOCKALIGN", ACM_STREAMCONVERTF_BLOCKALIGN }, { "START_BLOCKALIGN", ACM_STREAMCONVERTF_START | ACM_STREAMCONVERTF_BLOCKALIGN }, { "END", ACM_STREAMCONVERTF_END }, { "BLOCKALIGN_END", ACM_STREAMCONVERTF_BLOCKALIGN | ACM_STREAMCONVERTF_END } };
    static BYTE src[20000], dst[200000];
    int i, k, j;
    (void)arg;
    for (i = 0; i + 417 < (int)sizeof src; i += 417) { src[i] = 0xFF; src[i + 1] = 0xFB; src[i + 2] = 0x90; src[i + 3] = 0xC4; }      /* silent frames of 128 kbit/s, 44100 Hz, mono, 417 bytes */
    for (k = 0; k < 6; k++) for (i = 0; i < 9; i++) {
        MPEGLAYER3WAVEFORMAT m;
        WAVEFORMATEX w;
        HACMSTREAM h = NULL;
        ACMSTREAMHEADER a;
        MMRESULT r0, r1, r2 = 99;
        char o[500] = "";
        int off = 0;
        if (!CASE("acmStreamConvert.%s.pieces_of_%d", fl[k].n, in[i])) continue;
        memset(&m, 0, sizeof m); m.wfx.wFormatTag = WAVE_FORMAT_MPEGLAYER3; m.wfx.nChannels = 1; m.wfx.nSamplesPerSec = 44100; m.wfx.nAvgBytesPerSec = 16000; m.wfx.nBlockAlign = 1; m.wfx.cbSize = MPEGLAYER3_WFX_EXTRA_BYTES; m.wID = MPEGLAYER3_ID_MPEG; m.fdwFlags = MPEGLAYER3_FLAG_PADDING_OFF; m.nBlockSize = 417; m.nFramesPerBlock = 1; m.nCodecDelay = 1393;
        memset(&w, 0, sizeof w); w.wFormatTag = WAVE_FORMAT_PCM; w.nChannels = 1; w.nSamplesPerSec = 44100; w.wBitsPerSample = 16; w.nBlockAlign = 2; w.nAvgBytesPerSec = 88200;
        CALL(r0 = acmStreamOpen(&h, NULL, &m.wfx, &w, NULL, 0, 0, 0)); g_err = SEED;
        if (r0) { ROW("(acmStreamOpen)"); continue; }
        memset(&a, 0, sizeof a); a.cbStruct = sizeof a; a.pbSrc = src; a.cbSrcLength = (DWORD)in[i]; a.pbDst = dst; a.cbDstLength = sizeof dst;
        r1 = acmStreamPrepareHeader(h, &a, 0);
        for (j = 0; j < 4 && off + in[i] <= (int)sizeof src; j++) {
            memmove(dst, src, 0); a.pbSrc = src; a.cbSrcLength = (DWORD)in[i]; a.cbSrcLengthUsed = a.cbDstLengthUsed = 0xDEAD;
            r2 = acmStreamConvert(h, &a, j && (fl[k].f & ACM_STREAMCONVERTF_START) ? fl[k].f & ~ACM_STREAMCONVERTF_START : fl[k].f);
            sprintf(o + strlen(o), " %u:%lu->%lu", r2, a.cbSrcLengthUsed, a.cbDstLengthUsed);
            off += in[i];
        }
        ROW("(acmStreamOpen) prepare=%u; four times result:used->written:%s", r1, o);
        acmStreamUnprepareHeader(h, &a, 0); acmStreamClose(h, 0);
    }
}
static const Group groups[] = {
    { "media5_env", grp_env, 0, 0, 5000 },
    { "session", grp_session, 0, 0, 35000 },
    { "clock", grp_clock, 0, 0, 12000 },
    { "answer", grp_answer, 0, 0, 25000 },
    { "mfplay", grp_mfplay, 0, 0, 15000 },
    { "mp3", grp_mp3, 0, 0, 10000 },
};
int main(int argc, char **argv) { (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440media5"); }
