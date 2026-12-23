/*
 * sweep122_oracle.c - suite "q1440media": tests/wave_1440_media_lock_faults.c on Windows. Frame and output: see q1440.h.
 * The parts of the test are used unchanged (media_lock_faults.inc); only its three macros are replaced here, so that each
 * check gives a row: RAISES the result or the exception of the call, THROUGH whether another thread gets through
 * afterwards, CHECK the outcome (1 or 0) with the values of its message. L<number> is the line in the test.
 * Added: graph.* - do GetState, Stop and Pause of a filter graph handle sent messages while a filter's Run is running?
 */
#define COBJMACROS
#include "q1440.h"
#include <initguid.h>
#include <dshow.h>
#include <d3d9.h>
#include <vmr9.h>
#include <evr.h>
#include <shlwapi.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mfreadwrite.h>
#if defined(__has_include)
#if __has_include(<qedit.h>)
#include <qedit.h>
#define HAVE_QEDIT
#endif
#endif
#ifndef HAVE_QEDIT      /* the header is no longer part of the Windows SDK */
typedef struct ISampleGrabber ISampleGrabber;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISampleGrabber *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ISampleGrabber *);
    ULONG (WINAPI *Release)(ISampleGrabber *);
    HRESULT (WINAPI *SetOneShot)(ISampleGrabber *, BOOL);
    HRESULT (WINAPI *SetMediaType)(ISampleGrabber *, const AM_MEDIA_TYPE *);
    HRESULT (WINAPI *GetConnectedMediaType)(ISampleGrabber *, AM_MEDIA_TYPE *);
    HRESULT (WINAPI *SetBufferSamples)(ISampleGrabber *, BOOL);
    HRESULT (WINAPI *GetCurrentBuffer)(ISampleGrabber *, LONG *, LONG *);
    HRESULT (WINAPI *GetCurrentSample)(ISampleGrabber *, IMediaSample **);
    HRESULT (WINAPI *SetCallback)(ISampleGrabber *, void *, LONG);
} ISampleGrabberVtbl;
struct ISampleGrabber { ISampleGrabberVtbl *lpVtbl; };
#define ISampleGrabber_Release(p) (p)->lpVtbl->Release(p)
#define ISampleGrabber_SetMediaType(p, a) (p)->lpVtbl->SetMediaType(p, a)
#define ISampleGrabber_GetConnectedMediaType(p, a) (p)->lpVtbl->GetConnectedMediaType(p, a)
#define ISampleGrabber_SetBufferSamples(p, a) (p)->lpVtbl->SetBufferSamples(p, a)
#define ISampleGrabber_GetCurrentBuffer(p, a, b) (p)->lpVtbl->GetCurrentBuffer(p, a, b)
DEFINE_GUID(IID_ISampleGrabber, 0x6b652fff, 0x11fe, 0x4fce, 0x92, 0xad, 0x02, 0x66, 0xb5, 0xd7, 0xc7, 0x8f);
DEFINE_GUID(CLSID_SampleGrabber, 0xc1f400a0, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
#endif
#ifdef _MSC_VER
#pragma comment(lib, "strmiids.lib")
#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mf.lib")
#pragma comment(lib, "mfreadwrite.lib")
#pragma comment(lib, "mfuuid.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "user32.lib")
#endif
STDAPI MFCreateMFByteStreamOnStream(IStream *stream, IMFByteStream **out);
DEFINE_GUID(T_CLSID_EVR, 0xfa10746c, 0x9b63, 0x4b6c, 0xbc, 0x49, 0xfc, 0x30, 0x0e, 0xa5, 0xf2, 0x56);

/* the text of a call as a part of the key */
static const char *short_text(const char *s)
{
    static char b[110];
    snprintf(b, sizeof b, "%s", s);
    return b;
}
#define RAISES(call) do { \
    if (CASE("L%d.RAISES.%s", __LINE__, short_text(#call))) { CALL(call); ROWST(g_exc ? "access=%s" : "-", g_xp[0] ? "write" : "read"); } } while (0)
#define CHECK(c, ...) do { int on_ = CASE("L%d.CHECK", __LINE__); g_ret = (c) ? 1 : 0; g_err = SEED; g_exc = 0; if (on_) ROW(__VA_ARGS__); } while (0)

static BYTE *g_bad;   /* a page without access */
#define BAD(type) ((type *)g_bad)

/* ---- the call on another thread, which must come back ---- */
typedef struct { HRESULT (*fn)(void *); void *arg; HRESULT hr; } Other;
static DWORD WINAPI other_main(void *p) { Other *o = p; CoInitializeEx(NULL, COINIT_MULTITHREADED); o->hr = o->fn(o->arg); return 0; }
static BOOL other_thread(HRESULT (*fn)(void *), void *arg, HRESULT *hr)
{
    Other *o = calloc(1, sizeof *o);   /* stays valid when the thread never comes back */
    HANDLE h;
    BOOL ok;
    o->fn = fn; o->arg = arg; o->hr = E_FAIL;
    h = CreateThread(NULL, 0, other_main, o, 0, NULL);
    ok = WaitForSingleObject(h, 2000) == WAIT_OBJECT_0;
    CloseHandle(h);
    *hr = o->hr;
    return ok;
}
#define THROUGH(fn, arg) do { HRESULT hr_ = 0; int on_ = CASE("L%d.THROUGH.%s", __LINE__, #fn); BOOL ok_ = other_thread(fn, arg, &hr_); \
    g_ret = ok_; g_err = SEED; g_exc = 0; if (on_) ROW("%s hr=%08lX", ok_ ? "came_back" : "HANGS", hr_); } while (0)

#include "media_lock_faults.inc"
#line 107 "sweep122_oracle.c"

static void (*const g_parts[])(void) = {
    part_filter, part_vmr_config, part_vmr_size, part_vmr_position, part_evr, part_video_samples, part_audio_samples, part_grabber, part_async_reader,
    part_graph_names, part_run_stop, part_run_pause, part_run_stop_inside, part_run_stop_window,
    part_queue_alloc, part_queue_serial, part_queue_shared, part_queue_mmcss, part_queue_timer, part_queue_periodic,
    part_stream_raises, part_file_stream, part_reader, part_source_raises, part_grabber_sink_raises, part_sink_events, part_sink_events_reenter, part_file_sink_raises };

static void media_start(void)
{
    HRESULT hr;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    INFO("setup", "MFStartup=%08lX", hr);
    g_bad = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
}
static void media_end(void) { g_sh->done = 1; TerminateProcess(GetCurrentProcess(), 0); }     /* a thread that hangs must not hold the exit */
static void grp_part(int arg) { media_start(); g_parts[arg](); media_end(); }

/* ==== sent messages while a filter's Run is running ==== */
static volatile LONG g_answer_ms[2], g_sends;
static HRESULT WINAPI fl_run_send(IBaseFilter *f, REFERENCE_TIME t)
{
    Filter *m = (Filter *)f;
    DWORD_PTR res = 0;
    DWORD t0 = GetTickCount();
    LONG n = InterlockedIncrement(&g_sends) - 1;
    LRESULT ok;
    (void)t;
    InterlockedIncrement(&m->runs);
    SetEvent(m->in_run);
    ok = SendMessageTimeoutW(m->send_in_run, WM_APP, 0, 0, SMTO_NORMAL, 1500, &res);      /* a plain SendMessage could wait for ever */
    if (n < 2) g_answer_ms[n] = ok ? (LONG)(GetTickCount() - t0) : -1;
    InterlockedExchange(&m->state, State_Running);
    return S_OK;
}
static void grp_graph(int arg)
{
    static const char *const on[] = { "GetState.infinite", "GetState.2000", "GetState.100", "GetState.0", "Stop", "Pause", "StopWhenReady", "Release", "Sleep", "message_loop" };
    static IBaseFilterVtbl vt;
    WNDCLASSW c;
    int o, sync;
    (void)arg;
    media_start();
    memset(&c, 0, sizeof c);
    c.lpfnWndProc = DefWindowProcW; c.lpszClassName = L"tt1440graph"; c.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&c);
    vt = g_fl_vtbl;
    vt.Run = fl_run_send;
    for (sync = 0; sync < 2; sync++) for (o = 0; o < 10; o++) {
        static RunTest t;
        HANDLE ev[2];
        OAFilterState st = -1;
        LONG r;
        HWND h;
        HRESULT hr_run;
        DWORD t0, ms;
        int i, in_worker;
        /* cueing: Run returns S_FALSE and a worker starts the filters; not_cueing: Run starts them on this thread */
        if (sync && o != 8) continue;
        if (!CASE("%s.%s", sync ? "not_cueing" : "cueing", on[o])) continue;
        h = CreateWindowExW(0, L"tt1440graph", L"", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, c.hInstance, NULL);
        memset(&t, 0, sizeof t);
        CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&t.g);
        IGraphBuilder_QueryInterface(t.g, &IID_IMediaControl, (void **)&t.mc);
        g_sends = 0; g_answer_ms[0] = g_answer_ms[1] = -2;
        for (i = 0; i < 2; i++) {
            t.f[i].f.lpVtbl = &vt; t.f[i].send_in_run = h; t.f[i].cueing = !sync;
            ev[i] = t.f[i].in_run = CreateEventW(NULL, TRUE, FALSE, NULL);
            IGraphBuilder_AddFilter(t.g, &t.f[i].f, i ? L"b" : L"a");
        }
        hr_run = IMediaControl_Run(t.mc);
        r = t.f[0].runs + t.f[1].runs;
        for (i = 0; i < 2; i++) t.f[i].cueing = 0;
        in_worker = WaitForMultipleObjects(2, ev, FALSE, 3000) < WAIT_OBJECT_0 + 2;
        t0 = GetTickCount();
        switch (o) {
        case 0: CALL(IMediaControl_GetState(t.mc, INFINITE, &st)); break;
        case 1: CALL(IMediaControl_GetState(t.mc, 2000, &st)); break;
        case 2: CALL(IMediaControl_GetState(t.mc, 100, &st)); break;
        case 3: CALL(IMediaControl_GetState(t.mc, 0, &st)); break;
        case 4: CALL(IMediaControl_Stop(t.mc)); break;
        case 5: CALL(IMediaControl_Pause(t.mc)); break;
        case 6: CALL(IMediaControl_StopWhenReady(t.mc)); break;
        case 7: IMediaControl_Release(t.mc); t.mc = NULL; CALL(IGraphBuilder_Release(t.g)); t.g = NULL; break;
        case 8: Sleep(400); g_ret = 0; g_exc = 0; break;
        case 9: { MSG m; while (GetTickCount() - t0 < 400) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(5); } g_ret = 0; g_exc = 0; break; }
        }
        ms = GetTickCount() - t0;
        i = g_answer_ms[0];
        ROWST("run=%08lX runs_when_Run_returned=%ld runs_from_worker=%d took=%s state=%ld first_message=%s", hr_run, r, in_worker, ms < 90 ? "<90ms" : ms < 700 ? "90-700ms" : ms < 1400 ? "700-1400ms" : ">1400ms", st,
              i == -2 ? "not_answered_when_the_call_returned" : i == -1 ? "never_answered(1500ms)" : i < 700 ? "answered" : "answered_late");
        { MSG m; t0 = GetTickCount(); while (GetTickCount() - t0 < 300) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(5); } }
        if (t.mc) { IMediaControl_Stop(t.mc); IMediaControl_Release(t.mc); }
        if (t.g) IGraphBuilder_Release(t.g);
        DestroyWindow(h);
    }
    media_end();
}

#define G(n, i) { n, grp_part, i, 0, 12000 }
static const Group groups[] = {
    { "media_env", grp_env, 0, 0, 5000 },
    { "graph", grp_graph, 0, 0, 25000 },
    G("filter", 0), G("vmr_config", 1), G("vmr_size", 2), G("vmr_position", 3), G("evr", 4), G("video_samples", 5), G("audio_samples", 6), G("grabber", 7), G("async_reader", 8), G("graph_names", 9), G("run_stop", 10), G("run_pause", 11),
    G("run_stop_inside", 12), G("run_stop_window", 13), G("queue_alloc", 14), G("queue_serial", 15), G("queue_shared", 16), G("queue_mmcss", 17), G("queue_timer", 18), G("queue_periodic", 19), G("stream_raises", 20), G("file_stream", 21),
    G("reader", 22), G("source_raises", 23), G("grabber_sink_raises", 24), G("sink_events", 25), G("sink_events_reenter", 26), G("file_sink_raises", 27),
};
int main(int argc, char **argv) { (void)SKIPROW; (void)ROWST; return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440media"); }
