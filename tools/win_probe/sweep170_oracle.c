/*
 * sweep170_oracle.c - suite "q1440wait" (question 179): which waits of Media Foundation, Windows Media and DirectShow answer sent
 * messages while they wait; and ExtTextOutW with a bad rectangle once more. Frame and output: see q1440.h.
 * Every call gets a slow part of ours (clock sink, byte stream, class factory, callback, filter: 900 ms), so that it has to wait.
 *   sent=1     a message that another thread sent was answered during the call
 *   com=1      a COM call of another apartment to an object of this STA was answered during the call (STA rows only; 2: it ran on
 *              the calling thread, which is no answer of the STA)
 *   posted=1   a posted message was dispatched during the call
 *   slow_part  the thread on which the slow part ran: own (the caller itself was busy, no wait to judge), other, none
 * PART 1 (this file) clock, session, quality, activate, reader, eto; PART 2 (sweep171) writer, graph; PART 3 (sweep172) wm, streams;
 * PART 4 (sweep184) MFPlay, PART 5 (sweep185) media engine: Shutdown and the last Release while a callback is busy.
 */
#ifndef PART
#define PART 1
#endif
#define main main151
#define groups groups151
#include "sweep151_oracle.c"
#undef main
#undef groups
#include <mfreadwrite.h>
#include <dshow.h>
#ifdef _MSC_VER
#pragma comment(lib, "mfreadwrite.lib")
#pragma comment(lib, "gdi32.lib")
#endif
STDAPI MFCreateMFByteStreamOnStream(IStream *stream, IMFByteStream **out);
STDAPI MFCreateStandardQualityManager(IMFQualityManager **m);
/* names of our own: strmiids.lib defines things that initguid.h defines here too, and only one SDK defines these in the header */
DEFINE_GUID(T_IBaseFilter, 0x56a86895, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IPin, 0x56a86891, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IMediaFilter, 0x56a86899, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IEnumPins, 0x56a86892, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IGraphBuilder, 0x56a868a9, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IMediaControl, 0x56a868b1, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IMediaEvent, 0x56a868b6, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
#define SLOW 900
/* a method by its place in the table: the headers of these interfaces are not in every SDK */
#define VT(p, n, ...) ((HRESULT (WINAPI *)(void *, ##__VA_ARGS__))(*(void ***)(p))[n])
#define REL(p) do { if (p) ((ULONG (WINAPI *)(void *))(*(void ***)(p))[2])(p); } while (0)
#define QI(p, iid, out) VT(p, 0, const GUID *, void **)(p, iid, (void **)(out))

/* ---- the watcher ---- */
static HWND q_w; static DWORD q_main; static volatile LONG q_in, q_sent, q_com, q_posted, q_own, q_other; static DWORD q_cookie; static HANDLE q_ev;
static IGlobalInterfaceTable *q_git; static int q_sta;
static LRESULT CALLBACK q_proc(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_USER + 3) { if (q_in) q_sent = 1; return 77; } if (m == WM_USER + 4) { if (q_in) q_posted = 1; return 0; } return DefWindowProcW(h, m, w, l); }
static HRESULT WINAPI ps_qi(IPersist *i, REFIID r, void **o) { *o = NULL; if (!IsEqualGUID(r, &IID_IUnknown) && !IsEqualGUID(r, &IID_IPersist)) return E_NOINTERFACE; *o = i; return S_OK; }
static ULONG WINAPI ps_ref(IPersist *i) { (void)i; return 2; }
static HRESULT WINAPI ps_id(IPersist *i, CLSID *c) { (void)i; memset(c, 7, sizeof *c); if (q_in && q_com != 1) q_com = GetCurrentThreadId() == q_main ? 1 : 2; return S_OK; }
static IPersistVtbl ps_vt = { ps_qi, ps_ref, ps_ref, ps_id }; static IPersist q_obj = { &ps_vt };
static void ran(void) { if (GetCurrentThreadId() == q_main) q_own = 1; else q_other = 1; }
static void slow(DWORD ms) { if (q_in || ms < SLOW) ran(); Sleep(ms); }
static DWORD WINAPI q_knock(void *p)
{
    DWORD_PTR r; (void)p;
    while (!q_in) Sleep(10);
    Sleep(80); PostMessageW(q_w, WM_USER + 4, 0, 0);
    while (q_w) { SendMessageTimeoutW(q_w, WM_USER + 3, 0, 0, SMTO_NORMAL, 5000, &r); Sleep(60); }
    return 0;
}
static DWORD WINAPI q_call(void *p)
{
    IPersist *o = NULL; CLSID c; (void)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IGlobalInterfaceTable_GetInterfaceFromGlobal(q_git, q_cookie, &IID_IPersist, (void **)&o);
    SetEvent(q_ev);
    while (!q_in) Sleep(10);
    Sleep(80); if (o) IPersist_GetClassID(o, &c);
    return 0;
}
static DWORD q_t;
#define TIMED(expr) do { q_t = GetTickCount(); q_in = 1; CALL(expr); q_in = 0; q_t = GetTickCount() - q_t; } while (0)
static void begin(int sta)
{
    WNDCLASSW c; MSG m; DWORD t;
    q_sta = sta; q_main = GetCurrentThreadId(); q_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CoInitializeEx(NULL, sta ? COINIT_APARTMENTTHREADED : COINIT_MULTITHREADED);
    memset(&c, 0, sizeof c); c.lpfnWndProc = q_proc; c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"q1440wait"; RegisterClassW(&c);
    q_w = CreateWindowExW(0, L"q1440wait", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, c.hInstance, NULL);
    if (sta) {
        CoCreateInstance(&CLSID_StdGlobalInterfaceTable, NULL, CLSCTX_INPROC_SERVER, &IID_IGlobalInterfaceTable, (void **)&q_git);
        IGlobalInterfaceTable_RegisterInterfaceInGlobal(q_git, (IUnknown *)&q_obj, &IID_IPersist, &q_cookie);
        CloseHandle(CreateThread(NULL, 0, q_call, NULL, 0, NULL));
        for (t = GetTickCount(); GetTickCount() - t < 3000; ) if (MsgWaitForMultipleObjects(1, &q_ev, FALSE, 100, QS_ALLINPUT) == WAIT_OBJECT_0) break; else while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
    CloseHandle(CreateThread(NULL, 0, q_knock, NULL, 0, NULL));
}
static void drain(DWORD ms) { MSG m; DWORD t = GetTickCount(); do { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(5); } while (GetTickCount() - t < ms); }
static void out(HRESULT setup, int called)
{
    const char *part = q_own && q_other ? "own_and_other" : q_own ? "own" : q_other ? "other" : "none";
    if (!called) { g_ret = setup; g_exc = 0; g_err = SEED; ROWST("NOT_REACHED (the setup's result)"); }
    else if (q_sta) ROWST("sent=%d com=%d posted=%d slow_part=%s waited=%s", (int)q_sent, (int)q_com, (int)q_posted, part, q_t >= 400 ? "yes" : "no");
    else ROWST("sent=%d posted=%d slow_part=%s waited=%s", (int)q_sent, (int)q_posted, part, q_t >= 400 ? "yes" : "no");
    NEXT_PROCESS();
}
#define EACH(names) static const char *const *const nm_ = names; int k, sta, done = 0; HRESULT hr = S_OK; (void)arg; \
    for (k = 0; k < (int)(sizeof names / sizeof *names); k++) for (sta = 1; sta >= 0; sta--) if (CASE("%s.%s", nm_[k], sta ? "STA" : "MTA"))
#define DO(expr) do { TIMED(expr); done = 1; } while (0)

/* ---- a slow IStream in memory; free-threaded ---- */
typedef struct { IStreamVtbl *v; BYTE *b; ULONG n, cap; ULONGLONG pos; volatile LONG rd, wr, left; IUnknown *ftm; CRITICAL_SECTION cs; } Str;
static HRESULT WINAPI s_qi(IStream *i, REFIID r, void **o)
{
    Str *s = (Str *)i; *o = NULL;
    if (IsEqualGUID(r, &IID_IMarshal) && s->ftm) return IUnknown_QueryInterface(s->ftm, r, o);
    if (!IsEqualGUID(r, &IID_IUnknown) && !IsEqualGUID(r, &IID_ISequentialStream) && !IsEqualGUID(r, &IID_IStream)) return E_NOINTERFACE;
    *o = i; return S_OK;
}
static ULONG WINAPI s_ref(IStream *i) { (void)i; return 2; }
static HRESULT WINAPI s_read(IStream *i, void *p, ULONG n, ULONG *d)
{
    Str *s = (Str *)i; ULONG k;
    if (s->rd) slow((DWORD)s->rd);
    EnterCriticalSection(&s->cs); k = s->pos >= s->n ? 0 : (ULONG)min((ULONGLONG)n, s->n - s->pos); memcpy(p, s->b + s->pos, k); s->pos += k; LeaveCriticalSection(&s->cs);
    if (d) *d = k;
    return k == n ? S_OK : S_FALSE;
}
static HRESULT WINAPI s_write(IStream *i, const void *p, ULONG n, ULONG *d)
{
    Str *s = (Str *)i;
    if (s->wr && InterlockedDecrement(&s->left) >= 0) slow((DWORD)s->wr);        /* only so many writes are slow */
    EnterCriticalSection(&s->cs);
    if (s->pos + n <= s->cap) { memcpy(s->b + s->pos, p, n); s->pos += n; if (s->pos > s->n) s->n = (ULONG)s->pos; }
    LeaveCriticalSection(&s->cs);
    if (d) *d = n;
    return S_OK;
}
static HRESULT WINAPI s_seek(IStream *i, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *p)
{
    Str *s = (Str *)i;
    EnterCriticalSection(&s->cs); s->pos = (ULONGLONG)(m.QuadPart + (o == STREAM_SEEK_SET ? 0 : o == STREAM_SEEK_CUR ? (LONGLONG)s->pos : (LONGLONG)s->n)); if (p) p->QuadPart = s->pos; LeaveCriticalSection(&s->cs);
    return S_OK;
}
static HRESULT WINAPI s_size(IStream *i, ULARGE_INTEGER n) { Str *s = (Str *)i; if (n.QuadPart <= s->cap) s->n = (ULONG)n.QuadPart; return S_OK; }
static HRESULT WINAPI s_copy(IStream *i, IStream *t, ULARGE_INTEGER n, ULARGE_INTEGER *a, ULARGE_INTEGER *b) { (void)i; (void)t; (void)n; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI s_commit(IStream *i, DWORD f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI s_revert(IStream *i) { (void)i; return S_OK; }
static HRESULT WINAPI s_lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)i; (void)o; (void)n; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI s_stat(IStream *i, STATSTG *t, DWORD f) { Str *s = (Str *)i; (void)f; memset(t, 0, sizeof *t); t->type = STGTY_STREAM; t->cbSize.QuadPart = s->n; t->grfMode = STGM_READWRITE; return S_OK; }
static HRESULT WINAPI s_clone(IStream *i, IStream **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static IStreamVtbl s_vt = { s_qi, s_ref, s_ref, s_read, s_write, s_seek, s_size, s_copy, s_commit, s_revert, s_lock, s_lock, s_stat, s_clone };
static Str *str(const WCHAR *file)      /* the bytes of a file, or empty */
{
    Str *s = calloc(1, sizeof *s); HANDLE h; DWORD n = 0;
    s->v = &s_vt; s->left = 1 << 20; s->cap = 8 << 20; s->b = VirtualAlloc(NULL, s->cap, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); InitializeCriticalSection(&s->cs); CoCreateFreeThreadedMarshaler(NULL, &s->ftm);
    if (file && (h = CreateFileW(file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE) { ReadFile(h, s->b, s->cap, &n, NULL); CloseHandle(h); s->n = n; }
    return s;
}
static HRESULT mfs(void) { HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_FULL); wav(2000); return hr; }

#if PART == 1
/* ==== control rows and clock ==== */
static volatile LONG k_start, k_stop, k_pause;
static HRESULT WINAPI cs_qi(IMFClockStateSink *i, REFIID r, void **o) { *o = NULL; if (!IsEqualGUID(r, &IID_IUnknown) && !IsEqualGUID(r, &IID_IMFClockStateSink)) return E_NOINTERFACE; *o = i; return S_OK; }
static ULONG WINAPI cs_ref(IMFClockStateSink *i) { (void)i; return 2; }
static HRESULT WINAPI cs_start(IMFClockStateSink *i, MFTIME t, LONGLONG o) { (void)i; (void)t; (void)o; if (k_start) slow(SLOW); return S_OK; }
static HRESULT WINAPI cs_stop(IMFClockStateSink *i, MFTIME t) { (void)i; (void)t; if (k_stop) slow(SLOW); return S_OK; }
static HRESULT WINAPI cs_pause(IMFClockStateSink *i, MFTIME t) { (void)i; (void)t; if (k_pause) slow(SLOW); return S_OK; }
static HRESULT WINAPI cs_restart(IMFClockStateSink *i, MFTIME t) { (void)i; (void)t; return S_OK; }
static HRESULT WINAPI cs_rate(IMFClockStateSink *i, MFTIME t, float r) { (void)i; (void)t; (void)r; return S_OK; }
static IMFClockStateSinkVtbl cs_vt = { cs_qi, cs_ref, cs_ref, cs_start, cs_stop, cs_pause, cs_restart, cs_rate }; static IMFClockStateSink g_cs = { &cs_vt };
static void grp_clock2(int arg)
{
    static const char *const n[] = { "control.WaitForSingleObject", "control.CoWaitForMultipleHandles", "control.message_loop", "IMFPresentationClock_Start.slow_sink", "IMFPresentationClock_Stop.slow_sink", "IMFPresentationClock_Pause.slow_sink",
        "IMFPresentationClock_Shutdown.while_the_sink_stops", "IMFPresentationClock_Shutdown.while_the_sink_starts", "IMFPresentationClock_RemoveClockStateSink.while_the_sink_stops" };
    EACH(n) {
        IMFPresentationClock *c = NULL; IMFPresentationTimeSource *ts = NULL; IMFShutdown *sh = NULL; HANDLE h = CreateEventW(NULL, FALSE, FALSE, NULL); DWORD x;
        begin(sta);
        if (k == 0) DO(WaitForSingleObject(h, SLOW));
        else if (k == 1) DO(CoWaitForMultipleHandles(0, SLOW, 1, &h, &x));
        else if (k == 2) { q_in = 1; drain(SLOW); q_in = 0; q_t = SLOW; done = 1; g_ret = 0; g_exc = 0; }
        else {
            hr = mfs();
            if (SUCCEEDED(hr)) hr = MFCreatePresentationClock(&c);
            if (SUCCEEDED(hr)) hr = MFCreateSystemTimeSource(&ts);
            if (SUCCEEDED(hr)) hr = IMFPresentationClock_SetTimeSource(c, ts);
            if (SUCCEEDED(hr)) hr = IMFPresentationClock_AddClockStateSink(c, &g_cs);
            if (SUCCEEDED(hr)) hr = IMFPresentationClock_QueryInterface(c, &IID_IMFShutdown, (void **)&sh);
            k_start = k == 3 || k == 7; k_stop = k == 4 || k == 6 || k == 8; k_pause = k == 5;
            if (SUCCEEDED(hr) && k != 3 && k != 7) { hr = IMFPresentationClock_Start(c, 0); Sleep(100); }
            if (SUCCEEDED(hr)) switch (k) {
            case 3: DO(IMFPresentationClock_Start(c, 0)); break;
            case 4: DO(IMFPresentationClock_Stop(c)); break;
            case 5: DO(IMFPresentationClock_Pause(c)); break;
            case 6: hr = IMFPresentationClock_Stop(c); DO(IMFShutdown_Shutdown(sh)); break;
            case 7: hr = IMFPresentationClock_Start(c, 0); DO(IMFShutdown_Shutdown(sh)); break;
            case 8: hr = IMFPresentationClock_Stop(c); DO(IMFPresentationClock_RemoveClockStateSink(c, &g_cs)); break;
            }
        }
        out(hr, done);
    }
}

/* ==== media session with a sample grabber ==== */
static volatile LONG g_ssample, g_sdown, g_sstop, g_insample;
static HRESULT WINAPI sg_sample(IMFSampleGrabberSinkCallback *i, REFGUID m, DWORD f, LONGLONG t, LONGLONG d, const BYTE *b, DWORD n) { (void)i; (void)m; (void)f; (void)t; (void)d; (void)b; (void)n; g_insample = 1; if (g_ssample) { ran(); Sleep(SLOW); } return S_OK; }
static HRESULT WINAPI sg_down(IMFSampleGrabberSinkCallback *i) { (void)i; if (g_sdown) slow(SLOW); return S_OK; }
static HRESULT WINAPI sg_stop(IMFSampleGrabberSinkCallback *i, MFTIME t) { (void)i; (void)t; if (g_sstop) slow(SLOW); return S_OK; }
static HRESULT grab(IMFActivate **ac)
{
    IMFMediaType *mt = NULL; static IMFSampleGrabberSinkCallbackVtbl v; static IMFSampleGrabberSinkCallback cb;
    v = gb_vt; v.OnProcessSample = sg_sample; v.OnShutdown = sg_down; v.OnClockStop = sg_stop; cb.lpVtbl = &v;
    MFCreateMediaType(&mt); IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio); IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    return MFCreateSampleGrabberSinkActivate(mt, &cb, ac);
}
static HRESULT session(IMFMediaSession **s)
{
    IMFSourceResolver *rs = NULL; MF_OBJECT_TYPE ty; IUnknown *u = NULL; IMFMediaSource *src = NULL; IMFPresentationDescriptor *pd = NULL; IMFStreamDescriptor *sd = NULL; BOOL sel;
    IMFTopology *tp = NULL; IMFTopologyNode *sn = NULL, *on = NULL; IMFActivate *ac = NULL; PROPVARIANT pv; HRESULT hr = MFCreateSourceResolver(&rs);
    if (SUCCEEDED(hr)) hr = IMFSourceResolver_CreateObjectFromURL(rs, g_wav, MF_RESOLUTION_MEDIASOURCE, NULL, &ty, &u);
    if (SUCCEEDED(hr)) hr = IUnknown_QueryInterface(u, &IID_IMFMediaSource, (void **)&src);
    if (SUCCEEDED(hr)) hr = IMFMediaSource_CreatePresentationDescriptor(src, &pd);
    if (SUCCEEDED(hr)) hr = IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 0, &sel, &sd);
    if (SUCCEEDED(hr)) hr = grab(&ac);
    if (FAILED(hr)) return hr;
    MFCreateTopology(&tp); MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
    IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)src); IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd); IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &on); IMFTopologyNode_SetObject(on, (IUnknown *)ac);
    IMFTopology_AddNode(tp, sn); IMFTopology_AddNode(tp, on); IMFTopologyNode_ConnectOutput(sn, 0, on, 0);
    hr = MFCreateMediaSession(NULL, s);
    if (SUCCEEDED(hr)) hr = IMFMediaSession_SetTopology(*s, 0, tp);
    memset(&pv, 0, sizeof pv);
    if (SUCCEEDED(hr)) hr = IMFMediaSession_Start(*s, &T_NULL, &pv);
    return hr;
}
static void grp_session2(int arg)
{
    static const char *const n[] = { "IMFMediaSession_Shutdown.idle", "IMFMediaSession_Shutdown.slow_OnShutdown", "IMFMediaSession_Shutdown.during_OnProcessSample", "IMFMediaSession_Shutdown.slow_OnClockStop", "IMFMediaSession_Shutdown.while_Close_waits_for_the_sink" };
    EACH(n) {
        IMFMediaSession *s = NULL; DWORD t;
        begin(sta); hr = mfs();
        if (SUCCEEDED(hr)) hr = k ? session(&s) : MFCreateMediaSession(NULL, &s);
        g_ssample = k == 2;
        if (SUCCEEDED(hr) && k) { for (t = GetTickCount(); !g_insample && GetTickCount() - t < 4000; ) drain(5); if (!g_insample) hr = HRESULT_FROM_WIN32(ERROR_TIMEOUT); }
        g_sdown = k == 1 || k == 4; g_sstop = k == 3;
        if (SUCCEEDED(hr) && k == 4) { hr = IMFMediaSession_Close(s); Sleep(50); }
        if (SUCCEEDED(hr)) DO(IMFMediaSession_Shutdown(s));
        out(hr, done);
    }
}

/* ==== quality manager with a slow clock ==== */
static HRESULT WINAPI fc_qi(IMFPresentationClock *i, REFIID r, void **o) { *o = NULL; if (!IsEqualGUID(r, &IID_IUnknown) && !IsEqualGUID(r, &IID_IMFClock) && !IsEqualGUID(r, &IID_IMFPresentationClock)) return E_NOINTERFACE; *o = i; return S_OK; }
static ULONG WINAPI fc_ref(IMFPresentationClock *i) { (void)i; return 2; }
static HRESULT WINAPI fc_char(IMFPresentationClock *i, DWORD *p) { (void)i; *p = 0; return S_OK; }
static HRESULT WINAPI fc_corr(IMFPresentationClock *i, DWORD r, LONGLONG *a, MFTIME *b) { (void)i; (void)r; *a = 0; *b = 0; return S_OK; }
static HRESULT WINAPI fc_key(IMFPresentationClock *i, DWORD *p) { (void)i; *p = 0; return S_OK; }
static HRESULT WINAPI fc_state(IMFPresentationClock *i, DWORD r, MFCLOCK_STATE *p) { (void)i; (void)r; *p = MFCLOCK_STATE_STOPPED; return S_OK; }
static HRESULT WINAPI fc_prop(IMFPresentationClock *i, MFCLOCK_PROPERTIES *p) { (void)i; memset(p, 0, sizeof *p); return S_OK; }
static HRESULT WINAPI fc_set(IMFPresentationClock *i, IMFPresentationTimeSource *p) { (void)i; (void)p; return S_OK; }
static HRESULT WINAPI fc_get(IMFPresentationClock *i, IMFPresentationTimeSource **p) { (void)i; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fc_time(IMFPresentationClock *i, MFTIME *p) { (void)i; *p = 0; return S_OK; }
static HRESULT WINAPI fc_sink(IMFPresentationClock *i, IMFClockStateSink *p) { (void)i; (void)p; if (q_in) slow(SLOW); return S_OK; }
static HRESULT WINAPI fc_start(IMFPresentationClock *i, LONGLONG t) { (void)i; (void)t; return S_OK; }
static HRESULT WINAPI fc_stop(IMFPresentationClock *i) { (void)i; return S_OK; }
static IMFPresentationClockVtbl fc_vt = { fc_qi, fc_ref, fc_ref, fc_char, fc_corr, fc_key, fc_state, fc_prop, fc_set, fc_get, fc_time, fc_sink, fc_sink, fc_start, fc_stop, fc_stop }; static IMFPresentationClock g_fc = { &fc_vt };
static void grp_quality(int arg)
{
    static const char *const n[] = { "IMFQualityManager_NotifyPresentationClock.slow_clock", "IMFQualityManager_Shutdown.slow_clock" };
    EACH(n) {
        IMFQualityManager *q = NULL;
        begin(sta); hr = mfs();
        if (SUCCEEDED(hr)) hr = MFCreateStandardQualityManager(&q);
        if (SUCCEEDED(hr) && k) hr = VT(q, 4, IMFPresentationClock *)(q, &g_fc);
        if (SUCCEEDED(hr) && k == 0) DO(VT(q, 4, IMFPresentationClock *)(q, &g_fc)); else if (SUCCEEDED(hr)) DO(VT(q, 8)(q));
        out(hr, done);
    }
}

/* ==== activation objects ==== */
static HRESULT WINAPI cf_qi(IClassFactory *i, REFIID r, void **o) { *o = NULL; if (!IsEqualGUID(r, &IID_IUnknown) && !IsEqualGUID(r, &IID_IClassFactory)) return E_NOINTERFACE; *o = i; return S_OK; }
static ULONG WINAPI cf_ref(IClassFactory *i) { (void)i; return 2; }
static HRESULT WINAPI cf_make(IClassFactory *i, IUnknown *u, REFIID r, void **o) { (void)i; (void)u; (void)r; *o = NULL; slow(SLOW); return E_NOINTERFACE; }
static HRESULT WINAPI cf_lock(IClassFactory *i, BOOL l) { (void)i; (void)l; return S_OK; }
static IClassFactoryVtbl cf_vt = { cf_qi, cf_ref, cf_ref, cf_make, cf_lock }; static IClassFactory g_cf = { &cf_vt };
static void grp_activate(int arg)
{
    static const char *const n[] = { "IMFActivate_ActivateObject.MFT_with_a_slow_factory", "IMFActivate_ShutdownObject.sample_grabber_slow_OnShutdown", "IMFMediaSink_Shutdown.sample_grabber_slow_OnShutdown", "IMFActivate_ActivateObject.audio_renderer", "IMFActivate_ActivateObject.video_renderer", "IMFActivate_ShutdownObject.video_renderer" };
    EACH(n) {
        IMFActivate *ac = NULL, **l = NULL; UINT32 c = 0; void *o = NULL;
        begin(sta); hr = mfs();
        if (SUCCEEDED(hr)) switch (k) {
        case 0:
            hr = MFTRegisterLocal(&g_cf, &MFT_CATEGORY_AUDIO_EFFECT, L"q1440 slow", 0, 0, NULL, 0, NULL);
            if (SUCCEEDED(hr)) hr = MFTEnumEx(MFT_CATEGORY_AUDIO_EFFECT, MFT_ENUM_FLAG_LOCALMFT, NULL, NULL, &l, &c);
            if (SUCCEEDED(hr)) { if (c) DO(IMFActivate_ActivateObject(l[0], &IID_IMFTransform, &o)); else hr = E_FAIL; }
            break;
        case 1: hr = grab(&ac); if (SUCCEEDED(hr)) hr = IMFActivate_ActivateObject(ac, &IID_IMFMediaSink, &o); g_sdown = 1; if (SUCCEEDED(hr)) DO(IMFActivate_ShutdownObject(ac)); break;
        case 2: hr = grab(&ac); if (SUCCEEDED(hr)) hr = IMFActivate_ActivateObject(ac, &IID_IMFMediaSink, &o); g_sdown = 1; if (SUCCEEDED(hr)) DO(IMFMediaSink_Shutdown((IMFMediaSink *)o)); break;
        case 3: hr = MFCreateAudioRendererActivate(&ac); if (SUCCEEDED(hr)) DO(IMFActivate_ActivateObject(ac, &IID_IMFMediaSink, &o)); break;
        case 4: hr = MFCreateVideoRendererActivate(q_w, &ac); if (SUCCEEDED(hr)) DO(IMFActivate_ActivateObject(ac, &IID_IMFMediaSink, &o)); break;
        case 5: hr = MFCreateVideoRendererActivate(q_w, &ac); if (SUCCEEDED(hr)) hr = IMFActivate_ActivateObject(ac, &IID_IMFMediaSink, &o); if (SUCCEEDED(hr)) DO(IMFActivate_ShutdownObject(ac)); break;
        }
        out(hr, done);
    }
}

/* ==== source reader ==== */
static void grp_reader2(int arg)
{
    static const char *const n[] = { "MFCreateSourceReaderFromByteStream.slow_stream", "IMFSourceReader_ReadSample.slow_stream", "IMFSourceReader_Flush.while_the_stream_reads", "IMFSourceResolver_CreateObjectFromByteStream.slow_stream" };
    EACH(n) {
        Str *s; IMFByteStream *bs = NULL; IMFSourceReader *r = NULL; DWORD a, b; LONGLONG t; IMFSample *sm = NULL; IMFSourceResolver *rs = NULL; MF_OBJECT_TYPE ty; IUnknown *u = NULL;
        begin(sta); hr = mfs(); s = str(g_wav);
        if (SUCCEEDED(hr)) hr = MFCreateMFByteStreamOnStream((IStream *)s, &bs);
        if (k == 0 || k == 3) s->rd = 300;
        if (SUCCEEDED(hr) && k == 3) hr = MFCreateSourceResolver(&rs);
        if (FAILED(hr)) ;
        else if (k == 0) DO(MFCreateSourceReaderFromByteStream(bs, NULL, &r));
        else if (k == 3) DO(IMFSourceResolver_CreateObjectFromByteStream(rs, bs, L"x.wav", MF_RESOLUTION_MEDIASOURCE, NULL, &ty, &u));
        else {
            hr = MFCreateSourceReaderFromByteStream(bs, NULL, &r);
            if (SUCCEEDED(hr)) hr = IMFSourceReader_ReadSample(r, 0, 0, &a, &b, &t, &sm);
            s->rd = SLOW;
            /* some samples may have been read ahead */
            if (SUCCEEDED(hr) && k == 1) { int i; for (i = 0; i < 12; i++) { q_sent = q_com = q_posted = 0; DO(IMFSourceReader_ReadSample(r, 0, 0, &a, &b, &t, &sm)); if (q_t >= 400) break; } }
            if (SUCCEEDED(hr) && k == 2) DO(IMFSourceReader_Flush(r, (DWORD)MF_SOURCE_READER_ALL_STREAMS));
        }
        out(hr, done);
    }
}

/* ==== ExtTextOutW with a bad rectangle: sweep112 gives 0, sweep144 raises, for the same flags ==== */
static void grp_eto(int arg)
{
    static const char *const dn[] = { "memory_DIB_section", "memory_CreateBitmap_32", "memory_compatible_with_the_screen", "memory_with_its_first_bitmap", "screen", "window", "metafile" };
    static const char *const pn[] = { "whole_page_no_access", "freed_page", "4_bytes_readable", "8_bytes_readable", "12_bytes_readable", "address_8" };
    static const char *const fn[] = { "OPAQUE", "CLIPPED", "OPAQUE_CLIPPED", "none" }; static const UINT fl[] = { ETO_OPAQUE, ETO_CLIPPED, ETO_OPAQUE | ETO_CLIPPED, 0 };
    static const int len[] = { 0, 1, 3, 16, 64, 300 }; static const char *const bn[] = { "after_GdiFlush", "after_PatBlt" };
    WCHAR *s = calloc(400, 2); BYTE *na = NULL, *p = guarded(0x1000, 0x10000, &na), *gone = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    HDC scr = GetDC(NULL), dc = NULL; HWND w = CreateWindowExW(0, L"Static", L"", WS_POPUP | WS_VISIBLE, 0, 0, 80, 80, NULL, NULL, NULL, NULL); int d, f, l, k, b; void *bits;
    BITMAPINFO bi; (void)arg; (void)p;
    memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = 64; bi.bmiHeader.biHeight = -64; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    VirtualFree(gone, 0, MEM_RELEASE); for (k = 0; k < 399; k++) s[k] = 'H';
    for (d = 0; d < 7; d++) {
        if (d < 4) { dc = CreateCompatibleDC(NULL); if (d < 3) SelectObject(dc, d == 0 ? CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0) : d == 1 ? CreateBitmap(64, 64, 1, 32, NULL) : CreateCompatibleBitmap(scr, 64, 64)); }
        else dc = d == 4 ? scr : d == 5 ? GetDC(w) : CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        for (f = 0; f < 4; f++) for (l = 0; l < 6; l++) for (k = 0; k < 6; k++) for (b = 0; b < 2; b++) {
            static const RECT good = { 0, 0, 40, 40 }; int keep = k == 2 ? 4 : k == 3 ? 8 : 12; BYTE *q = k == 0 ? na : k == 1 ? gone : k == 5 ? (BYTE *)8 : na - keep;
            if (f == 3 && (l != 2 || k)) continue;
            if (!CASE("ExtTextOutW.rect.%s.%s.%d_characters.%s.%s", dn[d], fn[f], len[l], pn[k], bn[b])) continue;
            if (k >= 2 && k <= 4) memcpy(q, &good, (size_t)keep);
            SetBkColor(dc, 0xFFFFFF);
            if (b) PatBlt(dc, 0, 0, 4, 4, BLACKNESS); else GdiFlush();
            CALL(ExtTextOutW(dc, 0, 0, fl[f], (RECT *)q, s, (UINT)len[l], NULL));
            ROW(NULL);
        }
    }
}
static const Group groups[] = { { "wait", grp_clock2, 0, 0, 45000 }, { "wait", grp_session2, 0, 0, 40000 }, { "wait", grp_quality, 0, 0, 20000 }, { "wait", grp_activate, 0, 0, 30000 }, { "wait", grp_reader2, 0, 0, 30000 }, { "eto", grp_eto, 0, 0, 20000 } };
#define SUITE "q1440wait"
#endif

#if PART == 2 || PART == 3
/* ==== sink writer ==== */
static HRESULT writer(int c, Str *s, IMFSinkWriter **w, DWORD *id)
{
    static const GUID *const ct[] = { &MFTranscodeContainerType_WAVE, &MFTranscodeContainerType_ASF, &MFTranscodeContainerType_MPEG4 };
    IMFAttributes *at = NULL; IMFByteStream *bs = NULL; IMFMediaType *in = NULL, *ot = NULL; IMFCollection *l = NULL; DWORD i, n = 0; UINT32 v; HRESULT hr;
    MFCreateAttributes(&at, 2); IMFAttributes_SetGUID(at, &MF_TRANSCODE_CONTAINERTYPE, ct[c]);
    hr = MFCreateMFByteStreamOnStream((IStream *)s, &bs);
    if (SUCCEEDED(hr)) hr = MFCreateSinkWriterFromURL(NULL, bs, at, w);
    MFCreateMediaType(&in); IMFMediaType_SetGUID(in, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio); IMFMediaType_SetGUID(in, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(in, &MF_MT_AUDIO_NUM_CHANNELS, 2); IMFMediaType_SetUINT32(in, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100); IMFMediaType_SetUINT32(in, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(in, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4); IMFMediaType_SetUINT32(in, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400); IMFMediaType_SetUINT32(in, &MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
    if (c == 0) ot = in;
    else if (SUCCEEDED(hr)) {
        hr = MFTranscodeGetAudioOutputAvailableTypes(c == 1 ? &MFAudioFormat_WMAudioV8 : &MFAudioFormat_AAC, MFT_ENUM_FLAG_ALL, NULL, &l);
        if (SUCCEEDED(hr)) IMFCollection_GetElementCount(l, &n);
        for (i = 0; i < n && !ot; i++) {
            IUnknown *u = NULL; IMFMediaType *t = NULL; UINT32 ch = 0, r = 0;
            IMFCollection_GetElement(l, i, &u); IUnknown_QueryInterface(u, &IID_IMFMediaType, (void **)&t);
            IMFMediaType_GetUINT32(t, &MF_MT_AUDIO_NUM_CHANNELS, &ch); IMFMediaType_GetUINT32(t, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &r);
            if (ch == 2 && r == 44100 && !(c == 2 && SUCCEEDED(IMFMediaType_GetUINT32(t, &MF_MT_AAC_PAYLOAD_TYPE, &v)) && v)) ot = t;
        }
        if (SUCCEEDED(hr) && !ot) hr = MF_E_NOT_FOUND;
    }
    if (SUCCEEDED(hr)) hr = IMFSinkWriter_AddStream(*w, ot, id);
    if (SUCCEEDED(hr)) hr = IMFSinkWriter_SetInputMediaType(*w, *id, in, NULL);
    if (SUCCEEDED(hr)) hr = IMFSinkWriter_BeginWriting(*w);
    return hr;
}
static HRESULT feed(IMFSinkWriter *w, DWORD id, int i)       /* 100 ms of sound */
{
    IMFSample *s = NULL; IMFMediaBuffer *b = NULL; BYTE *p; HRESULT hr; int k;
    MFCreateSample(&s); MFCreateMemoryBuffer(17640, &b); IMFMediaBuffer_Lock(b, &p, NULL, NULL); for (k = 0; k < 8820; k++) ((SHORT *)p)[k] = (SHORT)((k * 37 + i * 11) & 0xFFF); IMFMediaBuffer_Unlock(b); IMFMediaBuffer_SetCurrentLength(b, 17640);
    IMFSample_AddBuffer(s, b); IMFSample_SetSampleTime(s, i * 1000000LL); IMFSample_SetSampleDuration(s, 1000000);
    hr = IMFSinkWriter_WriteSample(w, id, s); IMFMediaBuffer_Release(b); IMFSample_Release(s); return hr;
}
#endif

#if PART == 2
static HRESULT put_many(IMFSinkWriter *w, DWORD id) { HRESULT hr = S_OK; int i; DWORD t = GetTickCount(); for (i = 0; i < 400 && SUCCEEDED(hr) && GetTickCount() - t < 1500; i++) hr = feed(w, id, i); return hr; }
static void grp_writer2(int arg)
{
    static const char *const n[] = { "IMFSinkWriter_WriteSample.WAVE.slow_stream", "IMFSinkWriter_WriteSample.ASF.slow_stream", "IMFSinkWriter_WriteSample.MPEG4.slow_stream", "IMFSinkWriter_Finalize.WAVE.slow_stream", "IMFSinkWriter_Finalize.ASF.slow_stream", "IMFSinkWriter_Finalize.MPEG4.slow_stream",
        "IMFMediaSink_Shutdown.WAVE.while_the_stream_writes", "IMFMediaSink_Shutdown.ASF.while_the_stream_writes", "IMFMediaSink_Shutdown.MPEG4.while_the_stream_writes" };
    EACH(n) {
        IMFSinkWriter *w = NULL; Str *s; DWORD id = 0; int i; IMFMediaSink *ms = NULL;
        begin(sta); hr = mfs(); s = str(NULL);
        if (SUCCEEDED(hr)) hr = writer(k % 3, s, &w, &id);
        if (SUCCEEDED(hr) && k < 3) { s->wr = 150; DO(put_many(w, id)); }
        else if (SUCCEEDED(hr)) {
            for (i = 0; i < 20 && SUCCEEDED(hr); i++) { if (i == 10) { s->left = 5; s->wr = 350; } hr = feed(w, id, i); }
            if (SUCCEEDED(hr) && k >= 6) hr = IMFSinkWriter_GetServiceForStream(w, (DWORD)MF_SINK_WRITER_MEDIASINK, &T_NULL, &IID_IMFMediaSink, (void **)&ms);
            q_own = q_other = 0;
            if (SUCCEEDED(hr) && k < 6) DO(IMFSinkWriter_Finalize(w)); else if (SUCCEEDED(hr)) DO(IMFMediaSink_Shutdown(ms));
        }
        out(hr, done);
    }
}
#endif

#if PART == 2 || PART == 3
/* ---- a filter of ours with one output pin ---- */
typedef struct { IBaseFilterVtbl *v; IPinVtbl *pv; IFilterGraph *g; IPin *to; AM_MEDIA_TYPE mt; volatile LONG st, run, pause, stop, mode; } Flt;
static Flt f1; static WAVEFORMATEX f_wfx = { WAVE_FORMAT_PCM, 1, 44100, 88200, 2, 16, 0 };
#define PIN ((IPin *)&f1.pv)
typedef struct { IEnumPinsVtbl *v; ULONG i; } Enp;
static const char *volatile f_last = "none";     /* which of our methods the other side called last */
#define HERE (f_last = __func__)
static HRESULT WINAPI ep_qi(IEnumPins *i, REFIID r, void **o) { HERE; *o = NULL; if (!IsEqualGUID(r, &IID_IUnknown) && !IsEqualGUID(r, &T_IEnumPins)) return E_NOINTERFACE; *o = i; return S_OK; }
static ULONG WINAPI ep_ref(IEnumPins *i) { HERE; (void)i; return 2; }
static HRESULT WINAPI ep_next(IEnumPins *i, ULONG n, IPin **p, ULONG *d) { HERE; Enp *e = (Enp *)i; ULONG k = 0; if (n && !e->i) { p[0] = PIN; e->i = 1; k = 1; } if (d) *d = k; return k == n ? S_OK : S_FALSE; }
static HRESULT WINAPI ep_skip(IEnumPins *i, ULONG n) { HERE; ((Enp *)i)->i += n; return S_OK; }
static HRESULT WINAPI ep_reset(IEnumPins *i) { HERE; ((Enp *)i)->i = 0; return S_OK; }
static HRESULT WINAPI ep_clone(IEnumPins *i, IEnumPins **o) { HERE; (void)i; *o = NULL; return E_NOTIMPL; }
static IEnumPinsVtbl ep_vt = { ep_qi, ep_ref, ep_ref, ep_next, ep_skip, ep_reset, ep_clone };
static HRESULT WINAPI f_qi(IBaseFilter *i, REFIID r, void **o) { HERE; *o = NULL; if (!IsEqualGUID(r, &IID_IUnknown) && !IsEqualGUID(r, &IID_IPersist) && !IsEqualGUID(r, &T_IMediaFilter) && !IsEqualGUID(r, &T_IBaseFilter)) return E_NOINTERFACE; *o = i; return S_OK; }
static ULONG WINAPI f_ref(IBaseFilter *i) { HERE; (void)i; return 2; }
static HRESULT WINAPI f_id(IBaseFilter *i, CLSID *c) { HERE; (void)i; memset(c, 0x44, sizeof *c); return S_OK; }
static HRESULT WINAPI f_stop(IBaseFilter *i) { HERE; (void)i; if (f1.stop) slow(SLOW); f1.st = State_Stopped; return S_OK; }
static HRESULT WINAPI f_pause(IBaseFilter *i) { HERE; (void)i; if (f1.pause) slow(SLOW); f1.st = State_Paused; return f1.mode ? S_FALSE : S_OK; }
static HRESULT WINAPI f_run(IBaseFilter *i, REFERENCE_TIME t) { HERE; (void)i; (void)t; if (f1.run) slow(SLOW); f1.st = State_Running; return S_OK; }
static HRESULT WINAPI f_state(IBaseFilter *i, DWORD ms, FILTER_STATE *s) { HERE; (void)i; *s = (FILTER_STATE)f1.st; if (f1.mode == 1) return VFW_S_STATE_INTERMEDIATE; if (f1.mode == 2) { slow(ms < SLOW ? ms : SLOW); return VFW_S_STATE_INTERMEDIATE; } return S_OK; }
static HRESULT WINAPI f_setc(IBaseFilter *i, IReferenceClock *c) { HERE; (void)i; (void)c; return S_OK; }
static HRESULT WINAPI f_getc(IBaseFilter *i, IReferenceClock **c) { HERE; (void)i; *c = NULL; return S_OK; }
static HRESULT WINAPI f_enum(IBaseFilter *i, IEnumPins **o) { HERE; Enp *e = calloc(1, sizeof *e); (void)i; e->v = &ep_vt; *o = (IEnumPins *)e; return S_OK; }
static HRESULT WINAPI f_find(IBaseFilter *i, LPCWSTR n, IPin **o) { HERE; (void)i; (void)n; *o = NULL; return VFW_E_NOT_FOUND; }
static HRESULT WINAPI f_info(IBaseFilter *i, FILTER_INFO *f) { HERE; (void)i; memset(f, 0, sizeof *f); wcscpy(f->achName, L"q1440"); f->pGraph = f1.g; if (f1.g) IFilterGraph_AddRef(f1.g); return S_OK; }
static HRESULT WINAPI f_join(IBaseFilter *i, IFilterGraph *g, LPCWSTR n) { HERE; (void)i; (void)n; f1.g = g; return S_OK; }
static HRESULT WINAPI f_vend(IBaseFilter *i, LPWSTR *s) { HERE; (void)i; (void)s; return E_NOTIMPL; }
static IBaseFilterVtbl f_vt = { f_qi, f_ref, f_ref, f_id, f_stop, f_pause, f_run, f_state, f_setc, f_getc, f_enum, f_find, f_info, f_join, f_vend };
static HRESULT WINAPI pn_qi(IPin *i, REFIID r, void **o) { HERE; *o = NULL; if (!IsEqualGUID(r, &IID_IUnknown) && !IsEqualGUID(r, &T_IPin)) return E_NOINTERFACE; *o = i; return S_OK; }
static ULONG WINAPI pn_ref(IPin *i) { HERE; (void)i; return 2; }
static void f_alloc(IPin *to)       /* every output pin settles the allocator; without one amstream's pin ends in an access violation at RUN */
{
    static const GUID mip = { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } }; void *m = NULL, *a = NULL; LONG want[4] = { 4, 8820, 1, 0 }, got[4];
    if (SUCCEEDED(IPin_QueryInterface(to, &mip, &m)) && SUCCEEDED(VT(m, 3, void **)(m, &a)) && a) { VT(a, 3, LONG *, LONG *)(a, want, got); VT(m, 4, void *, BOOL)(m, a, FALSE); }
    REL(a); REL(m);
}
static HRESULT WINAPI pn_conn(IPin *i, IPin *to, const AM_MEDIA_TYPE *mt) { HERE; HRESULT hr; (void)mt; f1.to = to; hr = IPin_ReceiveConnection(to, i, &f1.mt); if (FAILED(hr)) f1.to = NULL; else { IPin_AddRef(to); f_alloc(to); } return hr; }
static HRESULT WINAPI pn_recv(IPin *i, IPin *from, const AM_MEDIA_TYPE *mt) { HERE; (void)i; (void)from; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI pn_disc(IPin *i) { HERE; (void)i; f1.to = NULL; return S_OK; }
static HRESULT WINAPI pn_to(IPin *i, IPin **o) { HERE; (void)i; *o = f1.to; if (f1.to) IPin_AddRef(f1.to); return f1.to ? S_OK : VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI pn_mt(IPin *i, AM_MEDIA_TYPE *mt) { HERE; (void)i; *mt = f1.mt; mt->pbFormat = CoTaskMemAlloc(sizeof f_wfx); memcpy(mt->pbFormat, &f_wfx, sizeof f_wfx); return S_OK; }
static HRESULT WINAPI pn_info(IPin *i, PIN_INFO *f) { HERE; (void)i; memset(f, 0, sizeof *f); f->pFilter = (IBaseFilter *)&f1; f->dir = PINDIR_OUTPUT; wcscpy(f->achName, L"Out"); return S_OK; }
static HRESULT WINAPI pn_dir(IPin *i, PIN_DIRECTION *d) { HERE; (void)i; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI pn_id(IPin *i, LPWSTR *s) { HERE; (void)i; *s = CoTaskMemAlloc(8); wcscpy(*s, L"Out"); return S_OK; }
static HRESULT WINAPI pn_acc(IPin *i, const AM_MEDIA_TYPE *mt) { HERE; (void)i; (void)mt; return S_OK; }
static HRESULT WINAPI pn_types(IPin *i, IEnumMediaTypes **o) { HERE; (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI pn_inner(IPin *i, IPin **o, ULONG *n) { HERE; (void)i; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI pn_none(IPin *i) { HERE; (void)i; return E_UNEXPECTED; }
static HRESULT WINAPI pn_seg(IPin *i, REFERENCE_TIME a, REFERENCE_TIME b, double r) { HERE; (void)i; (void)a; (void)b; (void)r; return S_OK; }
static IPinVtbl pn_vt = { pn_qi, pn_ref, pn_ref, pn_conn, pn_recv, pn_disc, pn_to, pn_mt, pn_info, pn_dir, pn_id, pn_acc, pn_types, pn_inner, pn_none, pn_none, pn_none, pn_seg };
static void filter(void) { memset(&f1, 0, sizeof f1); f1.v = &f_vt; f1.pv = &pn_vt; f1.mt.majortype = MEDIATYPE_Audio; f1.mt.subtype = MEDIASUBTYPE_PCM; f1.mt.bFixedSizeSamples = TRUE; f1.mt.lSampleSize = 2; f1.mt.formattype = FORMAT_WaveFormatEx; f1.mt.cbFormat = sizeof f_wfx; f1.mt.pbFormat = (BYTE *)&f_wfx; }
#endif

#if PART == 2
/* ==== the filter graph ==== */
static void grp_graph2(int arg)
{
    static const char *const n[] = { "IMediaEvent_GetEvent.900", "IMediaEvent_WaitForCompletion.900", "IMediaControl_Run.slow_filter", "IMediaControl_Pause.slow_filter", "IMediaControl_Stop.slow_filter", "IMediaControl_GetState_900.filter_is_never_ready", "IMediaControl_GetState_900.filter_waits_itself", "IMediaControl_StopWhenReady.slow_filter" };
    EACH(n) {
        {
            IGraphBuilder *g = NULL; IMediaControl *mc = NULL; IMediaEvent *me = NULL; LONG_PTR a, b; LONG c; OAFilterState st;
            begin(sta); filter();
            hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &T_IGraphBuilder, (void **)&g);
            if (SUCCEEDED(hr)) hr = IGraphBuilder_QueryInterface(g, &T_IMediaControl, (void **)&mc);
            if (SUCCEEDED(hr)) hr = IGraphBuilder_QueryInterface(g, &T_IMediaEvent, (void **)&me);
            if (SUCCEEDED(hr)) hr = IGraphBuilder_AddFilter(g, (IBaseFilter *)&f1, L"q1440");
            if (SUCCEEDED(hr)) switch (k) {
            case 0: while (IMediaEvent_GetEvent(me, &c, &a, &b, 0) == S_OK) ; DO(IMediaEvent_GetEvent(me, &c, &a, &b, SLOW)); break;
            case 1: IMediaControl_Run(mc); DO(IMediaEvent_WaitForCompletion(me, SLOW, &c)); break;
            case 2: f1.run = 1; DO(IMediaControl_Run(mc)); break;
            case 3: f1.pause = 1; DO(IMediaControl_Pause(mc)); break;
            case 4: IMediaControl_Run(mc); Sleep(50); f1.stop = 1; DO(IMediaControl_Stop(mc)); break;
            case 5: f1.mode = 1; IMediaControl_Pause(mc); DO(IMediaControl_GetState(mc, SLOW, &st)); break;
            case 6: f1.mode = 2; IMediaControl_Pause(mc); q_own = q_other = 0; DO(IMediaControl_GetState(mc, SLOW, &st)); break;
            case 7: IMediaControl_Run(mc); Sleep(50); f1.stop = 1; DO(IMediaControl_StopWhenReady(mc)); break;
            }
            out(hr, done);
        }
    }
}
static const Group groups[] = { { "wait", grp_writer2, 0, 0, 60000 }, { "wait", grp_graph2, 0, 0, 40000 } };
#define SUITE "q1440waitb"
#endif

#if PART == 3
/* ==== Windows Media Format ==== */
static volatile LONG w_status, w_sample, w_in; static HANDLE w_opened;
static HRESULT WINAPI wc_qi(void *i, const GUID *r, void **o)
{   /* IWMReaderCallback, IWMStatusCallback */
    static const GUID a = { 0x96406bd8, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } }, b = { 0x6d7cdc70, 0x9888, 0x11d3, { 0x8e, 0xdc, 0x00, 0xc0, 0x4f, 0x61, 0x09, 0xcf } };
    *o = NULL; if (!IsEqualGUID(r, &IID_IUnknown) && !IsEqualGUID(r, &a) && !IsEqualGUID(r, &b)) return E_NOINTERFACE;
    *o = i; return S_OK;
}
static ULONG WINAPI wc_ref(void *i) { (void)i; return 2; }
static HRESULT WINAPI wc_status(void *i, int st, HRESULT hr, int ty, BYTE *v, void *x) { (void)i; (void)hr; (void)ty; (void)v; (void)x; if (st == 1) { SetEvent(w_opened); if (w_status) { w_in = 1; ran(); Sleep(SLOW); } } return S_OK; }
static HRESULT WINAPI wc_sample(void *i, DWORD o, ULONGLONG t, ULONGLONG d, DWORD f, void *b, void *x) { (void)i; (void)o; (void)t; (void)d; (void)f; (void)b; (void)x; if (w_sample) { w_in = 1; ran(); Sleep(SLOW); } return S_OK; }
static void *const wc_vt[] = { (void *)wc_qi, (void *)wc_ref, (void *)wc_ref, (void *)wc_status, (void *)wc_sample }; static struct { void *const *v; } g_wc = { wc_vt };
static HRESULT asf(WCHAR *path)     /* 2 s of sound as a file, written once */
{
    Str *s; IMFSinkWriter *w = NULL; DWORD id = 0, n; HRESULT hr; HANDLE h; int i;
    path_in(path, L"tone.wma");
    if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) return S_OK;
    hr = mfs(); s = str(NULL);
    if (SUCCEEDED(hr)) hr = writer(1, s, &w, &id);
    for (i = 0; i < 20 && SUCCEEDED(hr); i++) hr = feed(w, id, i);
    if (SUCCEEDED(hr)) hr = IMFSinkWriter_Finalize(w);
    if (SUCCEEDED(hr)) { h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL); WriteFile(h, s->b, s->n, &n, NULL); CloseHandle(h); }
    return hr;
}
static BOOL w_wait(volatile LONG *p) { DWORD t = GetTickCount(); while (!*p && GetTickCount() - t < 4000) drain(5); return *p != 0; }
static void grp_wm(int arg)
{
    static const char *const n[] = { "IWMSyncReader_OpenStream.slow_stream", "IWMSyncReader_GetNextSample.slow_stream", "IWMReader_Close.during_OnStatus", "IWMReader_Stop.during_OnSample", "IWMReader_Close.during_OnSample", "IWMReader_Open" };
    EACH(n) {
        PF(HRESULT, (WINAPI *mk))(IUnknown *, DWORD, void **) = GET(LoadLibraryW(L"wmvcore.dll"), k < 2 ? "WMCreateSyncReader" : "WMCreateReader");
        WCHAR path[MAX_PATH]; void *r = NULL, *b = NULL; Str *s; ULONGLONG t, d; DWORD f, o; WORD st; int i;
        begin(sta); hr = asf(path); w_opened = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (SUCCEEDED(hr)) hr = mk ? mk(NULL, 1, &r) : HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND);
        s = str(path); q_own = q_other = 0;
        if (FAILED(hr)) ;
        else if (k == 0) { s->rd = 200; DO(VT(r, 23, IStream *)(r, (IStream *)s)); }
        else if (k == 1) {
            hr = VT(r, 23, IStream *)(r, (IStream *)s); s->rd = SLOW;
            if (SUCCEEDED(hr)) for (i = 0; i < 40; i++) { q_sent = q_com = q_posted = 0; DO(VT(r, 7, WORD, void **, ULONGLONG *, ULONGLONG *, DWORD *, DWORD *, WORD *)(r, 0, &b, &t, &d, &f, &o, &st)); if (q_t >= 400 || (HRESULT)g_ret < 0) break; REL(b); b = NULL; }
        } else if (k == 5) DO(VT(r, 3, LPCWSTR, void *, void *)(r, path, (void *)&g_wc, NULL));
        else {
            w_status = k == 2; hr = VT(r, 3, LPCWSTR, void *, void *)(r, path, (void *)&g_wc, NULL);
            if (SUCCEEDED(hr) && k == 2 && !w_wait(&w_in)) hr = HRESULT_FROM_WIN32(ERROR_TIMEOUT);
            if (SUCCEEDED(hr) && k > 2) { WaitForSingleObject(w_opened, 3000); w_sample = 1; hr = VT(r, 10, ULONGLONG, ULONGLONG, float, void *)(r, 0, 0, 1.0f, NULL); if (SUCCEEDED(hr) && !w_wait(&w_in)) hr = HRESULT_FROM_WIN32(ERROR_TIMEOUT); }
            if (SUCCEEDED(hr) && k == 3) DO(VT(r, 11)(r)); else if (SUCCEEDED(hr)) DO(VT(r, 4)(r));
        }
        out(hr, done);
    }
}

/* ==== multimedia streams: a sample waits for sound that our filter does not send ==== */
DEFINE_GUID(T_IAMMMS, 0xbebe595c, 0x9a6f, 0x11d0, 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d); DEFINE_GUID(T_AMMMS, 0x49c47ce5, 0x9ba4, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
DEFINE_GUID(T_AMAudioData, 0xf2468580, 0xaf8a, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45); DEFINE_GUID(T_IAudioMediaStream, 0xf7537560, 0xa3be, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
DEFINE_GUID(T_IAudioData, 0x54c719c0, 0xaf60, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45); DEFINE_GUID(T_PrimaryAudio, 0xa35ff56b, 0x9fda, 0x11d0, 0x8f, 0xdf, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
static IPin *a_pin; static void *a_mm; static volatile LONG a_how;
static DWORD WINAPI a_end(void *p) { (void)p; CoInitializeEx(NULL, COINIT_MULTITHREADED); while (!q_in) Sleep(5); Sleep(SLOW); q_other = 1; if (a_how == 1) IPin_EndOfStream(a_pin); else VT(a_mm, 7, int)(a_mm, 0); return 0; }
static char a_where[80] = "-";
static LONG CALLBACK a_veh(EXCEPTION_POINTERS *x)
{
    HMODULE m = NULL; char f[MAX_PATH] = "", *b; if (x->ExceptionRecord->ExceptionCode != STATUS_ACCESS_VIOLATION || a_where[0] != '-') return EXCEPTION_CONTINUE_SEARCH;
    GetModuleHandleExW(6, (LPCWSTR)x->ExceptionRecord->ExceptionAddress, &m); if (m) GetModuleFileNameA(m, f, MAX_PATH); b = strrchr(f, '\\');
    snprintf(a_where, sizeof a_where, "in=%s+%lX", b ? b + 1 : "no_module", m ? (unsigned long)((char *)x->ExceptionRecord->ExceptionAddress - (char *)m) : 0ul); return EXCEPTION_CONTINUE_SEARCH;
}
static void grp_streams(int arg)
{
    static const char *const n[] = { "IStreamSample_CompletionStatus_WAIT_900", "IStreamSample_Update.until_EndOfStream", "IStreamSample_Update.until_SetState_STOP", "IStreamSample_CompletionStatus_WAIT_ABORT_900", "IMultiMediaStream_SetState_STOP.slow_filter", "IMultiMediaStream_SetState_RUN.slow_filter" };
    static const char *step = "";
    EACH(n) {
        void *mm = NULL, *st = NULL, *as = NULL, *ad = NULL, *sm = NULL; IGraphBuilder *g = NULL; static BYTE buf[88200];
        begin(sta); filter(); AddVectoredExceptionHandler(1, a_veh);
#define STEP(name, expr) if (SUCCEEDED(hr)) { step = name; hr = (expr); }
        STEP("CoCreateInstance", CoCreateInstance(&T_AMMMS, NULL, CLSCTX_INPROC_SERVER, &T_IAMMMS, &mm)); a_mm = mm;
        STEP("Initialize", VT(mm, 12, int, DWORD, void *)(mm, 0, 0, NULL));
        STEP("AddMediaStream", VT(mm, 15, IUnknown *, const GUID *, DWORD, void **)(mm, NULL, &T_PrimaryAudio, 0, &st));
        STEP("IPin", QI(st, &T_IPin, &a_pin));
        STEP("IAudioMediaStream", QI(st, &T_IAudioMediaStream, &as));
        STEP("GetFilterGraph", VT(mm, 13, void **)(mm, (void **)&g));
        STEP("AddFilter", g ? IGraphBuilder_AddFilter(g, (IBaseFilter *)&f1, L"q1440") : E_POINTER);
        STEP("ConnectDirect", IGraphBuilder_ConnectDirect(g, PIN, a_pin, &f1.mt));
        STEP("AMAudioData", CoCreateInstance(&T_AMAudioData, NULL, CLSCTX_INPROC_SERVER, &T_IAudioData, &ad));
        STEP("SetBuffer", VT(ad, 3, DWORD, BYTE *, DWORD)(ad, sizeof buf, buf, 0));
        STEP("SetFormat", VT(ad, 7, const WAVEFORMATEX *)(ad, &f_wfx));
        STEP("CreateSample", VT(as, 11, void *, DWORD, void **)(as, ad, 0, &sm));
        if (k == 5) f1.run = f1.pause = 1;
        if (SUCCEEDED(hr) && k == 5) DO(VT(mm, 7, int)(mm, 1));
        else if (SUCCEEDED(hr)) { step = "SetState_RUN"; CALL(VT(mm, 7, int)(mm, 1)); hr = (HRESULT)g_ret; if (g_exc) { ROWST("SetState_RUN %s last_called=%s", a_where, f_last); NEXT_PROCESS(); } }
        if (k == 1 || k == 2) { a_how = k; CloseHandle(CreateThread(NULL, 0, a_end, NULL, 0, NULL)); }
        if (SUCCEEDED(hr) && (k == 0 || k == 3)) { STEP("Update_ASYNC", VT(sm, 6, DWORD, HANDLE, void *, DWORD_PTR)(sm, 1, NULL, NULL, 0)); if (SUCCEEDED(hr)) DO(VT(sm, 7, DWORD, DWORD)(sm, k ? 6 : 2, SLOW)); }
        else if (SUCCEEDED(hr) && k < 3) DO(VT(sm, 6, DWORD, HANDLE, void *, DWORD_PTR)(sm, 0, NULL, NULL, 0));
        else if (SUCCEEDED(hr) && k == 4) { f1.stop = 1; DO(VT(mm, 7, int)(mm, 0)); }
        if (!done) { g_ret = hr; g_exc = 0; g_err = SEED; ROWST("NOT_REACHED step=%s", step); NEXT_PROCESS(); }
        out(hr, done);
    }
}
static const Group groups[] = { { "wait", grp_wm, 0, 0, 40000 }, { "wait", grp_streams, 0, 0, 40000 } };
#define SUITE "q1440waitc"
#endif

#if PART == 4 || PART == 5
/* ==== MFPlay and media engine: Shutdown and the last Release while a callback of the program is busy ====
 * callback=creator|other thread; message: what a callback that sends one to the creating thread got (answered, not in 3 s);
 * during, after: a further callback began while the call ran, or within 0.7 s after it; let_go: the callback object has only our
 * reference left when the call returns, 0.7 s later, and at the end (3 s more after a last Release of the engine) */
static int e_free, e_cls; static void *volatile e_p; static volatile LONG e_mode, e_in, e_type, e_own, e_other, e_msg, e_after, e_late, e_during, e_ref = 1; static HANDLE e_done;
enum { M_COUNT, M_SLOW, M_SEND, M_CALL };
static LONGLONG e_op(int release) { void *p = e_p; if (release) return ((ULONG (WINAPI *)(void *))(*(void ***)p)[2])(p); return e_cls ? VT(p, 42)(p) : VT(p, 38)(p); }
static volatile LONG e_release;
static void e_event(int type)
{   /* the engine sends its first event (1001) inside SetSource: only an event on a thread of its own is the busy one */
    int own = GetCurrentThreadId() == q_main; DWORD_PTR r;
    if (own) e_own = 1; else e_other = 1;
    if (e_after) e_late = 1; else if (q_in) e_during = 1;
    if (e_mode == M_COUNT || (e_cls && own) || InterlockedCompareExchange(&e_in, 1, 0)) return;
    e_type = type; ran();
    if (e_mode == M_SLOW) Sleep(SLOW);
    else if (e_mode == M_SEND) { Sleep(300); e_msg = SendMessageTimeoutW(q_w, WM_USER + 5, 0, 0, SMTO_NORMAL, 3000, &r) ? 1 : 2; }
    else { TIMED(e_op(e_release)); e_after = 1; }
    SetEvent(e_done);
}
static HRESULT WINAPI ec_qi(void *i, const GUID *r, void **o)
{
    static const GUID a = { 0x766c8ffb, 0x5fdb, 0x4fea, { 0xa2, 0x8d, 0xb9, 0x12, 0x99, 0x6f, 0x51, 0xbd } }, b = { 0xfee7c112, 0xe776, 0x42b5, { 0x9b, 0xbf, 0x00, 0x48, 0x52, 0x4e, 0x2b, 0xd5 } };
    *o = NULL; if (!IsEqualGUID(r, &IID_IUnknown) && !IsEqualGUID(r, e_cls ? &b : &a)) return E_NOINTERFACE;
    InterlockedIncrement(&e_ref); *o = i; return S_OK;
}
static ULONG WINAPI ec_add(void *i) { (void)i; return (ULONG)InterlockedIncrement(&e_ref); }
static ULONG WINAPI ec_rel(void *i) { (void)i; return (ULONG)InterlockedDecrement(&e_ref); }
static void WINAPI ec_player(void *i, const int *h) { (void)i; e_event(*h); }
static HRESULT WINAPI ec_engine(void *i, DWORD ev, DWORD_PTR a, DWORD b) { (void)i; (void)a; (void)b; e_event((int)ev); return S_OK; }
static void *const ec_vt4[] = { (void *)ec_qi, (void *)ec_add, (void *)ec_rel, (void *)ec_player }, *const ec_vt5[] = { (void *)ec_qi, (void *)ec_add, (void *)ec_rel, (void *)ec_engine };
static struct { void *const *v; } e_cb;
static HRESULT e_make(void **o)
{
    if (!e_cls) {
        PF(HRESULT, (WINAPI *mk))(LPCWSTR, BOOL, int, void *, HWND, void **) = GET(LoadLibraryW(L"mfplay.dll"), "MFPCreateMediaPlayer");
        e_cb.v = ec_vt4; return mk ? mk(NULL, FALSE, e_free, &e_cb, NULL, o) : HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND);
    } else {
        static const GUID cl = { 0xb44392da, 0x499b, 0x446b, { 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5 } }, ii = { 0x4d645ace, 0x26aa, 0x4688, { 0x9b, 0xe1, 0xdf, 0x35, 0x16, 0x99, 0x0b, 0x93 } }, key = { 0xc60381b8, 0x83a4, 0x41f8, { 0xa3, 0xd0, 0xde, 0x05, 0x07, 0x68, 0x49, 0xa9 } };
        void *f = NULL; IMFAttributes *a = NULL; HRESULT hr = CoCreateInstance(&cl, NULL, CLSCTX_INPROC_SERVER, &ii, &f);
        e_cb.v = ec_vt5; if (SUCCEEDED(hr)) hr = MFCreateAttributes(&a, 1); if (SUCCEEDED(hr)) hr = IMFAttributes_SetUnknown(a, &key, (IUnknown *)&e_cb);
        if (SUCCEEDED(hr)) hr = VT(f, 3, DWORD, IMFAttributes *, void **)(f, 1 /* AUDIOONLY */, a, o);
        if (a) IMFAttributes_Release(a); REL(f); return hr;
    }
}
static HRESULT e_start(void *p) { WCHAR path[MAX_PATH]; wcscpy(path, g_wav); if (e_cls) { BSTR b = SysAllocString(path); HRESULT hr = VT(p, 6, BSTR)(p, b); SysFreeString(b); return hr; } return VT(p, 14, LPCWSTR, BOOL, DWORD_PTR, void **)(p, path, FALSE, 0, NULL); }
static DWORD WINAPI e_thread(void *p) { (void)p; CoInitializeEx(NULL, COINIT_MULTITHREADED); while (!e_in) Sleep(5); Sleep(100); TIMED(e_op(e_release)); e_after = 1; SetEvent(e_done); return 0; }
static void grp_busy(int arg)
{
    static const char *const n[] = { "slow_callback", "callback_sends_a_message", "idle", "from_the_callback", "from_another_thread_during_a_slow_callback", "events_not_fetched" };
    static const char *const m[] = { "slow_callback_on_its_thread", "callback_on_its_thread_sends_a_message", "", "from_the_callback_on_its_thread", "from_another_thread_during_a_slow_callback_on_its_thread" };
    int k, sta, rel; e_cls = arg == 2; e_free = arg == 1;
    for (k = 0; k < 6 - e_cls; k++) for (rel = 0; rel < 2; rel++) for (sta = 1; sta >= 0; sta--) {
        HRESULT hr; void *p = NULL; DWORD t; int ok = 1, left, later; LONG ref; LONGLONG rest = 0;
        if (!CASE("%s.%s.%s.%s", e_cls ? "IMFMediaEngine" : arg ? "IMFPMediaPlayer.FREE_THREADED_CALLBACK" : "IMFPMediaPlayer.no_flag", rel ? "last_Release" : "Shutdown", e_cls && k != 2 ? m[k] : n[k], sta ? "STA" : "MTA")) continue;
        begin(sta); hr = mfs(); e_release = rel; e_done = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (SUCCEEDED(hr)) hr = e_make(&p);
        e_p = p; e_mode = k == 0 || k == 4 ? M_SLOW : k == 1 ? M_SEND : k == 3 ? M_CALL : M_COUNT;
        if (k == 4) CloseHandle(CreateThread(NULL, 0, e_thread, NULL, 0, NULL));
        if (SUCCEEDED(hr)) hr = e_start(p);
        if (FAILED(hr)) { out(hr, 0); }
        if (k == 5) Sleep(700); else if (k == 2) drain(700);
        else for (t = GetTickCount(); !e_in && GetTickCount() - t < 5000;) drain(5);
        if (k != 2 && k != 5 && !e_in) ok = 0;
        if (ok && k != 3 && k != 4) { TIMED(e_op(rel)); e_after = 1; } else if (ok) { for (t = GetTickCount(); WaitForSingleObject(e_done, 0) && GetTickCount() - t < 6000;) drain(5); while (k == 4 && !e_after && GetTickCount() - t < 6000) drain(5); if (!e_after) ok = 0; }
        ref = e_ref; left = e_mode == M_SEND && e_msg == 0;
        if (!ok) { g_ret = 0; g_exc = 0; g_err = SEED; ROW("NOT_REACHED callback=%s", e_in ? "the call did not come back in 6 s" : "none"); NEXT_PROCESS(); }
        drain(left ? 3400 : 700); later = e_ref == 1;
        if (e_cls && rel) drain(3000); else if (e_cls) rest = e_op(1);
        ROWST("callback=%s event=%ld waited=%s sent=%ld com=%ld posted=%ld message=%s during=%ld after=%ld let_go=%d,%d,%d the Release after Shutdown=%ld", e_own && e_other ? "both" : e_own ? "creator" : e_other ? "other" : "none", (long)e_type, q_t >= (e_mode == M_SEND ? 200u : 400u) ? "yes" : "no", (long)q_sent, (long)q_com, (long)q_posted, e_msg == 0 ? "-" : e_msg == 1 ? "answered" : "not_in_3_s", (long)e_during, (long)e_late, ref == 1, later, e_ref == 1, (long)rest);
        NEXT_PROCESS();
    }
}
#if PART == 4
static const Group groups[] = { { "busy", grp_busy, 0, 0, 44000 }, { "busy", grp_busy, 1, 0, 44000 } };
#define SUITE "q1440player"
#else
static const Group groups[] = { { "busy", grp_busy, 2, 0, 75000 } };
#define SUITE "q1440engine"
#endif
#endif
int main(int argc, char **argv) { (void)main151; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, SUITE); }
