/*
 * DirectShow and Media Foundation calls that meet a bad pointer or a raising object of the program while Titania works
 * on them: the exception reaches the program (it used to end the process, when one of Titania's locks was held), no
 * lock and no "in progress" mark stays behind (a second thread still gets through), and Pause or Stop wins over an
 * IMediaControl::Run that is still cueing or starting its filters. A call that waits for another thread answers the
 * messages which the program's object on that thread sends to a window of the waiting thread. The audio renderer's
 * clock never runs backwards or stands, and an MFPlay callback arrives on the thread that made the player. A thread that
 * TerminateThread ends inside the program's object runs no Release and leaves nothing that others wait for.
 *
 * "wave_1440_media_lock_faults.exe <part>" runs one part only, <group> (g_groups) a group of them; each group has an entry in
 * run_tests.sh.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <dshow.h>
#include <mediaobj.h>
#include <d3d9.h>
#include <vmr9.h>
#include <evr.h>
#include <qedit.h>
#include <shlwapi.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mfreadwrite.h>
#include <mfplay.h>
#include <mfmediaengine.h>
#pragma GCC diagnostic error "-Wunused-function"   /* a part that is missing in g_parts */
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

STDAPI MFCreateMFByteStreamOnStream(IStream *stream, IMFByteStream **out);
DEFINE_GUID(T_IID_IMFByteStreamHandler, 0xbb420aa4, 0x765b, 0x4a1f, 0x91, 0xfe, 0xd6, 0xa8, 0xa1, 0x43, 0x92, 0x4c);
DEFINE_GUID(T_CLSID_EVR, 0xfa10746c, 0x9b63, 0x4b6c, 0xbc, 0x49, 0xfc, 0x30, 0x0e, 0xa5, 0xf2, 0x56);

static int g_pass, g_fail;
#define CHECK(c, ...) do { if (c) g_pass++; else { g_fail++; printf("FAIL %s:%d: ", g_part, __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
static const char *g_part = "";

/* ---- an access violation on this thread, caught ---- */
static __thread volatile LONG t_armed;
static __thread jmp_buf t_jmp;
static LONG CALLBACK on_fault(PEXCEPTION_POINTERS ep)
{
    if (t_armed && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) { t_armed = 0; longjmp(t_jmp, 1); }
    return EXCEPTION_CONTINUE_SEARCH;
}
#define RAISES(call) do { \
    volatile int raised_ = 0; \
    t_armed = 1; \
    if (!setjmp(t_jmp)) { (void)(call); t_armed = 0; } else raised_ = 1; \
    CHECK(raised_, "no exception: %s", #call); \
} while (0)

static BYTE *g_bad;   /* a page without access */
#define BAD(type) ((type *)g_bad)
static volatile LONG g_hold;   /* the object that would raise does not come back instead (part_ended) */
static HANDLE g_held;
static IMFMediaSink *g_hold_sink;   /* shut down first, from inside the call */
static void raise_now(void)
{
    if (g_hold && g_hold_sink) IMFMediaSink_Shutdown(g_hold_sink);
    if (InterlockedExchange(&g_hold, 0)) { SetEvent(g_held); Sleep(INFINITE); }
    *(volatile BYTE *)g_bad = 1;
}

/* ---- the call on another thread, which must come back ---- */
typedef struct { HRESULT (*fn)(void *); void *arg; HRESULT hr; } Other;
static DWORD WINAPI other_main(void *p) { Other *o = p; CoInitializeEx(NULL, COINIT_MULTITHREADED); o->hr = o->fn(o->arg); return 0; }
static BOOL other_thread(HRESULT (*fn)(void *), void *arg, HRESULT *hr)
{
    static Other o;   /* stays valid when the thread never comes back */
    o.fn = fn; o.arg = arg; o.hr = E_FAIL;
    HANDLE h = CreateThread(NULL, 0, other_main, &o, 0, NULL);
    BOOL ok = WaitForSingleObject(h, 3000) == WAIT_OBJECT_0;
    CloseHandle(h);
    *hr = o.hr;
    return ok;
}
/* ---- a wait against SendMessage ----
 * `op` runs on its own thread; an object of the program calls send_once() in it, which sends a message to the window of
 * the thread that calls `wait` meanwhile. Both must come back. */
static HWND g_hwnd;
static HANDLE g_sending;
static volatile LONG g_send, g_answered;
static void (*g_on_message)(void);   /* what the window procedure does, once */
static DWORD g_send_timeout;
static void send_once(void)
{
    if (!InterlockedExchange(&g_send, 0)) return;
    SetEvent(g_sending);
    if (g_send_timeout) {
        DWORD_PTR res = 0;
        if (SendMessageTimeoutW(g_hwnd, WM_APP, 0, 0, SMTO_NORMAL, g_send_timeout, &res) && res == 77) InterlockedIncrement(&g_answered);
    } else if (SendMessageW(g_hwnd, WM_APP, 0, 0) == 77) InterlockedIncrement(&g_answered);
}
static LRESULT CALLBACK answer_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m != WM_APP) return DefWindowProcW(h, m, w, l);
    void (*act)(void) = g_on_message;
    g_on_message = NULL;
    if (act) act();
    return 77;
}
static HWND answer_window(void)
{
    WNDCLASSW c = { .lpfnWndProc = answer_proc, .lpszClassName = L"tt1440answer", .hInstance = GetModuleHandleW(NULL) };
    RegisterClassW(&c);
    return CreateWindowExW(0, c.lpszClassName, L"", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, c.hInstance, NULL);
}
typedef struct { HRESULT (*op)(void *); void *oparg; HRESULT (*wait)(void *); void *warg; HRESULT ophr; BOOL sent, op_back; } Answer;
static DWORD WINAPI answer_op(void *p) { Answer *a = p; CoInitializeEx(NULL, COINIT_MULTITHREADED); a->ophr = a->op(a->oparg); return 0; }
static HRESULT answer_wait(void *p)
{
    Answer *a = p;
    g_hwnd = answer_window();
    g_answered = 0;
    ResetEvent(g_sending);
    g_send = 1;
    HANDLE h = CreateThread(NULL, 0, answer_op, a, 0, NULL);
    a->sent = WaitForSingleObject(g_sending, 3000) == WAIT_OBJECT_0;
    HRESULT hr = a->wait(a->warg);
    a->op_back = WaitForSingleObject(h, 1000) == WAIT_OBJECT_0;
    CloseHandle(h);
    DestroyWindow(g_hwnd);
    return hr;
}
/* true: `wait` came back with *hr */
static BOOL answered(HRESULT (*op)(void *), void *oparg, HRESULT (*wait)(void *), void *warg, const char *what, HRESULT *hr)
{
    static Answer a;
    a = (Answer){ op, oparg, wait, warg, E_FAIL, FALSE, FALSE };
    BOOL ok = other_thread(answer_wait, &a, hr);
    CHECK(a.sent, "%s: the program's object was not called", what);
    CHECK(ok, "%s hangs while the program's object sends a message to that thread", what);
    if (ok) CHECK(a.op_back && g_answered == 1, "%s: the other thread is %sback, %ld answers", what, a.op_back ? "" : "not ", g_answered);
    return ok;
}
#define ANSWERED(op, oarg, wait, warg) do { HRESULT hr_; answered(op, oarg, wait, warg, #wait, &hr_); } while (0)
/* Waits that do NOT answer sent messages on Windows 11 (run16 sweep170/sweep171, RUN16-ANSWERS.md N: sent=0) */
static BOOL not_answered(HRESULT (*op)(void *), void *oparg, HRESULT (*wait)(void *), void *warg, const char *what, HRESULT *hr)
{
    static Answer a;
    a = (Answer){ op, oparg, wait, warg, E_FAIL, FALSE, FALSE };
    g_send_timeout = 150;
    BOOL ok = other_thread(answer_wait, &a, hr);
    g_send_timeout = 0;
    CHECK(a.sent, "%s: the program's object was not called", what);
    CHECK(ok, "%s hangs while the program's object sends a message to that thread", what);
    if (ok) CHECK(a.op_back && g_answered == 0, "%s: the other thread is %sback, %ld answers (want 0)", what, a.op_back ? "" : "not ", g_answered);
    return ok;
}
#define NOT_ANSWERED(op, oarg, wait, warg) do { HRESULT hr_; not_answered(op, oarg, wait, warg, #wait, &hr_); } while (0)

/* No lock stays behind after an exception. STRICTER is Titania's own promise, not a recorded answer: Windows
 * 10.0.26100 (run7 sweep122, sweep123) keeps its lock in these calls and the second thread hangs. The same holds for
 * Read and Write in stream_raises (L715, L719) and Shutdown in grabber_sink_raises (L934). "L..." = row of these runs.
 * Not recorded: audio_samples, reader, source_raises, grabber after its first call, and the parts from render_window
 * on; of those, sweep122 "graph" has recorded what run_state_window checks. */
#define STRICTER(fn, arg) THROUGH(fn, arg)
#define THROUGH(fn, arg) do { HRESULT hr_; CHECK(other_thread(fn, arg, &hr_), "%s: another thread hangs", #fn); } while (0)

/* ---- the program's objects ---- */
static ULONG WINAPI one_ref(void *s) { (void)s; return 1; }
static HRESULT WINAPI no_iface(void *s, REFIID iid, void **out) { (void)s; (void)iid; *out = NULL; return E_NOINTERFACE; }

/* an output pin */
static HRESULT WINAPI pin_dir(IPin *p, PIN_DIRECTION *d) { (void)p; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI pin_ok(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI pin_info(IPin *p, PIN_INFO *i) { (void)p; memset(i, 0, sizeof *i); i->dir = PINDIR_OUTPUT; return S_OK; }
static IPinVtbl g_pin_vtbl = {
    .QueryInterface = (void *)no_iface, .AddRef = (void *)one_ref, .Release = (void *)one_ref,
    .QueryDirection = pin_dir, .Disconnect = pin_ok, .QueryPinInfo = pin_info };
static IPin g_pin = { &g_pin_vtbl };

/* a media sample with the buffer `data` */
typedef struct { IMediaSample s; BYTE *data; LONG len; BOOL raise_pointer; LONG pointer_calls; BOOL send; HANDLE entered, until; } Sample;   /* `until`: GetPointer sets `entered` and waits for it */
static HRESULT WINAPI smp_pointer(IMediaSample *s, BYTE **p)
{
    Sample *m = (Sample *)s;
    InterlockedIncrement(&m->pointer_calls);
    if (m->raise_pointer) *(volatile BYTE *)g_bad = 1;
    if (m->send) send_once();
    if (m->until) { SetEvent(m->entered); WaitForSingleObject(m->until, 5000); }
    *p = m->data;
    return S_OK;
}
static LONG WINAPI smp_len(IMediaSample *s) { return ((Sample *)s)->len; }
static HRESULT WINAPI smp_time(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)s; *a = 0; *b = 10000; return S_OK; }
static HRESULT WINAPI smp_false(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI smp_type(IMediaSample *s, AM_MEDIA_TYPE **t) { (void)s; *t = NULL; return S_FALSE; }
static HRESULT WINAPI smp_mtime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return VFW_E_MEDIA_TIME_NOT_SET; }
static IMediaSampleVtbl g_smp_vtbl = {
    .QueryInterface = (void *)no_iface, .AddRef = (void *)one_ref, .Release = (void *)one_ref,
    .GetPointer = smp_pointer, .GetSize = smp_len, .GetTime = smp_time, .IsSyncPoint = smp_false, .IsPreroll = smp_false,
    .GetActualDataLength = smp_len, .GetMediaType = smp_type, .IsDiscontinuity = smp_false, .GetMediaTime = smp_mtime };

/* a stream that raises in Read or Write as told */
typedef struct { IStream s; volatile BOOL raise; ULONGLONG size; ULONGLONG pos; const BYTE *head; volatile LONG refs; } Stream;   /* `head`: the first 44 bytes */
static HRESULT WINAPI st_qi(IStream *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_ISequentialStream) || IsEqualGUID(iid, &IID_IStream)) { *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI st_addref(IStream *s) { return InterlockedIncrement(&((Stream *)s)->refs) + 1; }
static ULONG WINAPI st_release(IStream *s) { return InterlockedDecrement(&((Stream *)s)->refs) + 1; }
static HRESULT WINAPI st_read(IStream *s, void *p, ULONG n, ULONG *got)
{
    Stream *m = (Stream *)s;
    if (m->raise) raise_now();
    if (m->pos >= m->size) n = 0;
    memset(p, 0, n);
    for (ULONGLONG i = m->pos; m->head && i < 44 && i < m->pos + n; i++) ((BYTE *)p)[i - m->pos] = m->head[i];
    m->pos += n;
    if (got) *got = n;
    return S_OK;
}
static HRESULT WINAPI st_write(IStream *s, const void *p, ULONG n, ULONG *put)
{
    Stream *m = (Stream *)s;
    (void)p;
    send_once();
    if (m->raise) raise_now();
    m->pos += n;
    if (put) *put = n;
    return S_OK;
}
static HRESULT WINAPI st_seek(IStream *s, LARGE_INTEGER off, DWORD how, ULARGE_INTEGER *now)
{
    Stream *m = (Stream *)s;
    m->pos = (how == STREAM_SEEK_SET ? 0 : how == STREAM_SEEK_CUR ? m->pos : m->size) + off.QuadPart;
    if (now) now->QuadPart = m->pos;
    return S_OK;
}
static HRESULT WINAPI st_setsize(IStream *s, ULARGE_INTEGER n) { ((Stream *)s)->size = n.QuadPart; return S_OK; }
static HRESULT WINAPI st_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI st_stat(IStream *s, STATSTG *st, DWORD f)
{
    (void)f;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = ((Stream *)s)->size;
    st->grfMode = STGM_READWRITE;
    return S_OK;
}
static HRESULT WINAPI st_copy(IStream *s, IStream *to, ULARGE_INTEGER n, ULARGE_INTEGER *a, ULARGE_INTEGER *b) { (void)s; (void)to; (void)n; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI st_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI st_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER n, DWORD t) { (void)s; (void)a; (void)n; (void)t; return STG_E_INVALIDFUNCTION; }
static HRESULT WINAPI st_clone(IStream *s, IStream **out) { (void)s; *out = NULL; return E_NOTIMPL; }
static IStreamVtbl g_st_vtbl = {
    .QueryInterface = st_qi, .AddRef = st_addref, .Release = st_release,
    .Read = st_read, .Write = st_write, .Seek = st_seek, .SetSize = st_setsize, .Commit = st_commit, .Stat = st_stat,
    .CopyTo = st_copy, .Revert = st_revert, .LockRegion = st_lock, .UnlockRegion = st_lock, .Clone = st_clone };

/* ================================================================== DirectShow */
static HRESULT get_state(void *f) { FILTER_STATE st; return IBaseFilter_GetState((IBaseFilter *)f, 0, &st); }
static HRESULT stop_filter(void *f) { return IBaseFilter_Stop((IBaseFilter *)f); }
static HRESULT find_nothing(void *f) { IPin *p; return IBaseFilter_FindPin((IBaseFilter *)f, L"no such pin", &p); }

static IBaseFilter *make_filter(const CLSID *clsid)
{
    IBaseFilter *f = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&f);
    CHECK(hr == S_OK && f, "CoCreateInstance: %#lx", hr);
    return f;
}
static IPin *first_pin(IBaseFilter *f)
{
    IEnumPins *e = NULL;
    IPin *p = NULL;
    IBaseFilter_EnumPins(f, &e);
    if (e) { IEnumPins_Next(e, 1, &p, NULL); IEnumPins_Release(e); }
    return p;
}

enum { W = 32, H = 16 };
static HRESULT connect_video(IPin *in)
{
    static VIDEOINFOHEADER vih;
    AM_MEDIA_TYPE mt = { 0 };
    vih.AvgTimePerFrame = 400000;
    vih.bmiHeader.biSize = sizeof vih.bmiHeader;
    vih.bmiHeader.biWidth = W; vih.bmiHeader.biHeight = H; vih.bmiHeader.biPlanes = 1; vih.bmiHeader.biBitCount = 32;
    vih.bmiHeader.biSizeImage = W * H * 4;
    mt.majortype = MEDIATYPE_Video; mt.subtype = MEDIASUBTYPE_RGB32; mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = W * H * 4; mt.formattype = FORMAT_VideoInfo; mt.cbFormat = sizeof vih; mt.pbFormat = (BYTE *)&vih;
    return IPin_ReceiveConnection(in, &g_pin, &mt);
}

static void part_filter(void)
{
    IBaseFilter *f = make_filter(&CLSID_VideoRenderer);
    IPin *pin;
    RAISES(IBaseFilter_FindPin(f, BAD(WCHAR), &pin));
    THROUGH(find_nothing, f);
    RAISES(IBaseFilter_QueryFilterInfo(f, BAD(FILTER_INFO)));
    THROUGH(get_state, f);
    RAISES(IBaseFilter_JoinFilterGraph(f, NULL, BAD(WCHAR)));
    THROUGH(get_state, f);
    IBaseFilter_Release(f);
}

static HRESULT vmr_streams(void *c) { DWORD n; return IVMRFilterConfig9_GetNumberOfStreams((IVMRFilterConfig9 *)c, &n); }
static HRESULT vmr_size(void *c) { LONG w, h; return IVMRWindowlessControl9_GetNativeVideoSize((IVMRWindowlessControl9 *)c, &w, &h, NULL, NULL); }
static IBaseFilter *windowless(IVMRFilterConfig9 **cfg, IVMRWindowlessControl9 **wl)
{
    IBaseFilter *f = make_filter(&CLSID_VideoMixingRenderer9);
    IBaseFilter_QueryInterface(f, &IID_IVMRFilterConfig9, (void **)cfg);
    CHECK(IVMRFilterConfig9_SetRenderingMode(*cfg, VMR9Mode_Windowless) == S_OK, "windowless mode");
    IBaseFilter_QueryInterface(f, &IID_IVMRWindowlessControl9, (void **)wl);
    CHECK(*wl != NULL, "no IVMRWindowlessControl9");
    return f;
}
static void part_vmr_config(void)
{
    IVMRFilterConfig9 *cfg = NULL;
    IVMRWindowlessControl9 *wl = NULL;
    HRESULT hr;
    IBaseFilter *f = windowless(&cfg, &wl);
    CHECK((hr = IVMRFilterConfig9_GetNumberOfStreams(cfg, BAD(DWORD))) == VFW_E_VMR_NOT_IN_MIXER_MODE, "GetNumberOfStreams before the pointer: %#lx", hr);   /* L218 */
    THROUGH(vmr_streams, cfg);
    RAISES(IVMRFilterConfig9_GetRenderingPrefs(cfg, BAD(DWORD)));
    STRICTER(vmr_streams, cfg);
    RAISES(IVMRFilterConfig9_GetRenderingMode(cfg, BAD(DWORD)));
    STRICTER(vmr_streams, cfg);
    IVMRWindowlessControl9_Release(wl);
    IVMRFilterConfig9_Release(cfg);
    IBaseFilter_Release(f);
}
static void part_vmr_size(void)
{
    IVMRFilterConfig9 *cfg = NULL;
    IVMRWindowlessControl9 *wl = NULL;
    IBaseFilter *f = windowless(&cfg, &wl);
    LONG a;
    RECT rc;
    RAISES(IVMRWindowlessControl9_GetNativeVideoSize(wl, &a, BAD(LONG), NULL, NULL));
    STRICTER(vmr_size, wl);
    RAISES(IVMRWindowlessControl9_GetMinIdealVideoSize(wl, BAD(LONG), &a));
    RAISES(IVMRWindowlessControl9_GetAspectRatioMode(wl, BAD(DWORD)));
    RAISES(IVMRWindowlessControl9_GetVideoPosition(wl, &rc, BAD(RECT)));
    STRICTER(vmr_size, wl);
    IVMRWindowlessControl9_Release(wl);
    IVMRFilterConfig9_Release(cfg);
    IBaseFilter_Release(f);
}
static void part_vmr_position(void)
{
    IVMRFilterConfig9 *cfg = NULL;
    IVMRWindowlessControl9 *wl = NULL;
    IBaseFilter *f = windowless(&cfg, &wl);
    RECT src = { 1, 2, 3, 4 }, dst = { 5, 6, 70, 80 }, rs = { 0 }, rd = { 0 };
    CHECK(IVMRWindowlessControl9_SetVideoPosition(wl, &src, &dst) == S_OK, "SetVideoPosition");
    RAISES(IVMRWindowlessControl9_SetVideoPosition(wl, &dst, BAD(RECT)));
    STRICTER(vmr_size, wl);
    CHECK(IVMRWindowlessControl9_GetVideoPosition(wl, &rs, &rd) == S_OK && !memcmp(&rs, &src, sizeof rs) && !memcmp(&rd, &dst, sizeof rd),
          "a call that raised changed the position");
    IVMRWindowlessControl9_Release(wl);
    IVMRFilterConfig9_Release(cfg);
    IBaseFilter_Release(f);
}

static HRESULT evr_size(void *d) { SIZE s; return IMFVideoDisplayControl_GetNativeVideoSize((IMFVideoDisplayControl *)d, &s, NULL); }
static void part_evr(void)
{
    static const GUID render_service = { 0x1092a86c, 0xab1a, 0x459a, { 0xa3, 0x36, 0x83, 0x1f, 0xbc, 0x4d, 0x11, 0xff } };
    IBaseFilter *f = make_filter(&T_CLSID_EVR);
    IMFGetService *gs = NULL;
    IMFVideoDisplayControl *d = NULL;
    MFVideoNormalizedRect n;
    HRESULT hr;
    IBaseFilter_QueryInterface(f, &IID_IMFGetService, (void **)&gs);
    if (gs) IMFGetService_GetService(gs, &render_service, &IID_IMFVideoDisplayControl, (void **)&d);
    CHECK(d != NULL, "no IMFVideoDisplayControl");
    if (!d) return;
    RAISES(IMFVideoDisplayControl_GetNativeVideoSize(d, BAD(SIZE), NULL));
    STRICTER(evr_size, d);
    RAISES(IMFVideoDisplayControl_GetVideoPosition(d, &n, BAD(RECT)));
    CHECK((hr = IMFVideoDisplayControl_SetVideoPosition(d, NULL, BAD(RECT))) == E_POINTER, "SetVideoPosition with a bad pointer: %#lx", hr);   /* L276 */
    STRICTER(evr_size, d);
    IMFVideoDisplayControl_Release(d);
    IMFGetService_Release(gs);
    IBaseFilter_Release(f);
}

static HRESULT video_size(void *bv) { LONG w, h; return IBasicVideo_GetVideoSize((IBasicVideo *)bv, &w, &h); }
static HRESULT dest_pos(void *bv) { LONG a, b, c, d; return IBasicVideo_GetDestinationPosition((IBasicVideo *)bv, &a, &b, &c, &d); }
static DWORD g_image[10 + W * H];
/* the renderer copies the program's samples and its picture into the program's buffer */
static void part_video_samples(void)
{
    IBaseFilter *f = make_filter(&CLSID_VideoRenderer);
    IPin *in = first_pin(f);
    IMemInputPin *mem = NULL;
    IBasicVideo *bv = NULL;
    Sample good = { { &g_smp_vtbl }, malloc(W * H * 4), W * H * 4, FALSE, 0 }, bad = { { &g_smp_vtbl }, g_bad, W * H * 4, FALSE, 0 };
    LONG a, b, c, size = sizeof g_image;
    HRESULT hr;
    for (int i = 0; i < W * H; i++) ((DWORD *)good.data)[i] = 0x10000u * i + 7;
    hr = connect_video(in);
    CHECK(hr == S_OK, "ReceiveConnection %#lx", hr);
    IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&mem);
    IBaseFilter_QueryInterface(f, &IID_IBasicVideo, (void **)&bv);
    CHECK(mem && bv, "interfaces");
    RAISES(IBasicVideo_GetSourcePosition(bv, &a, &b, &c, BAD(LONG)));
    RAISES(IBasicVideo_GetDestinationPosition(bv, &a, &b, &c, BAD(LONG)));
    STRICTER(dest_pos, bv);
    IBaseFilter_Run(f, 0);
    CHECK((hr = IMemInputPin_Receive(mem, &good.s)) == S_OK, "Receive %#lx", hr);
    CHECK((hr = IMemInputPin_Receive(mem, &bad.s)) == S_OK, "Receive of a sample without readable data: %#lx", hr);   /* L307 */
    STRICTER(video_size, bv);
    STRICTER(dest_pos, bv);
    CHECK((hr = IMemInputPin_Receive(mem, &good.s)) == S_OK, "Receive after the bad sample %#lx", hr);
    STRICTER(stop_filter, f);
    IBaseFilter_Run(f, 0);
    CHECK((hr = IMemInputPin_Receive(mem, &good.s)) == S_OK, "Receive after Stop %#lx", hr);
    IBaseFilter_Pause(f);
    CHECK(IBasicVideo_GetCurrentImage(bv, &size, BAD(LONG)) == E_POINTER, "a bad pointer");
    STRICTER(dest_pos, bv);
    size = sizeof g_image;
    hr = IBasicVideo_GetCurrentImage(bv, &size, (LONG *)g_image);
    CHECK(hr == S_OK && !memcmp(g_image + 10, good.data, W * H * 4), "GetCurrentImage %#lx: the picture differs", hr);
    IBaseFilter_Stop(f);
    IBasicVideo_Release(bv);
    IMemInputPin_Release(mem);
    IPin_Disconnect(in);
    IPin_Release(in);
    IBaseFilter_Release(f);
    free(good.data);
}

/* the sound renderer reads the sample while the filter counts as rendering; Stop waits for that */
static void part_audio_samples(void)
{
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 44100, 44100 * 4, 4, 16, 0 };
    AM_MEDIA_TYPE mt = { 0 };
    IBaseFilter *f = make_filter(&CLSID_AudioRender);
    IPin *in = first_pin(f);
    IMemInputPin *mem = NULL;
    Sample s = { { &g_smp_vtbl }, g_bad, 4096, FALSE, 0 };
    HRESULT hr;
    mt.majortype = MEDIATYPE_Audio; mt.subtype = MEDIASUBTYPE_PCM; mt.bFixedSizeSamples = TRUE; mt.lSampleSize = 4;
    mt.formattype = FORMAT_WaveFormatEx; mt.cbFormat = sizeof wf; mt.pbFormat = (BYTE *)&wf;
    hr = IPin_ReceiveConnection(in, &g_pin, &mt);
    CHECK(hr == S_OK, "ReceiveConnection %#lx", hr);
    IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&mem);
    IBaseFilter_Run(f, 0);
    CHECK((hr = IMemInputPin_Receive(mem, &s.s)) == S_OK, "bad sample buffer %#lx", hr);
    THROUGH(stop_filter, f);
    IBaseFilter_Run(f, 0);
    s.raise_pointer = TRUE;
    RAISES(IMemInputPin_Receive(mem, &s.s));
    THROUGH(stop_filter, f);
    IMemInputPin_Release(mem);
    IPin_Disconnect(in);
    IPin_Release(in);
    IBaseFilter_Release(f);
}

/* Stop, and GetState of a paused renderer */
static HRESULT receive(void *p) { void **a = p; return IMemInputPin_Receive((IMemInputPin *)a[0], (IMediaSample *)a[1]); }
static HRESULT send_then_receive(void *p) { send_once(); return receive(p); }
static HRESULT get_state_forever(void *f) { FILTER_STATE st; HRESULT hr = IBaseFilter_GetState((IBaseFilter *)f, INFINITE, &st); IBaseFilter_Stop((IBaseFilter *)f); return hr; }
static void part_render_window(void)
{
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 44100, 44100 * 4, 4, 16, 0 };
    AM_MEDIA_TYPE mt = { 0 };
    static BYTE data[W * H * 4];
    Sample s = { { &g_smp_vtbl }, data, sizeof data, FALSE, 0, TRUE };
    IBaseFilter *f = make_filter(&CLSID_AudioRender);
    IPin *in = first_pin(f);
    void *arg[2] = { NULL, &s };
    HRESULT hr;
    mt.majortype = MEDIATYPE_Audio; mt.subtype = MEDIASUBTYPE_PCM; mt.bFixedSizeSamples = TRUE; mt.lSampleSize = 4;
    mt.formattype = FORMAT_WaveFormatEx; mt.cbFormat = sizeof wf; mt.pbFormat = (BYTE *)&wf;
    CHECK((hr = IPin_ReceiveConnection(in, &g_pin, &mt)) == S_OK, "ReceiveConnection %#lx", hr);
    IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&arg[0]);
    IBaseFilter_Run(f, 0);
    ANSWERED(receive, arg, stop_filter, f);
    IMemInputPin_Release((IMemInputPin *)arg[0]);
    IPin_Release(in);
    IBaseFilter_Release(f);
}
/* Stop inside Stop: while a Stop waits for the sample that is being rendered it answers a message, whose handler stops and
 * pauses the renderer. The outer Stop still keeps samples out (bug: the inner one let the next in, and the outer waited for it). */
static Sample g_first, g_second;
static IBaseFilter *g_renderer;
static void *g_second_arg[2];
static HANDLE g_second_thread;
static DWORD WINAPI receive_main(void *p) { return (DWORD)receive(p); }
static HRESULT send_only(void *p) { (void)p; send_once(); return S_OK; }
static void stop_and_pause(void)
{
    SetEvent(g_first.until);
    IBaseFilter_Stop(g_renderer);
    IBaseFilter_Pause(g_renderer);
    g_second_thread = CreateThread(NULL, 0, receive_main, g_second_arg, 0, NULL);
    HANDLE any[2] = { g_second.entered, g_second_thread };
    CHECK(WaitForMultipleObjects(2, any, FALSE, 3000) != WAIT_TIMEOUT, "Receive hangs");
}
static void part_stop_inside_stop(void)
{
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 44100, 44100 * 4, 4, 16, 0 };
    AM_MEDIA_TYPE mt = { .majortype = MEDIATYPE_Audio, .subtype = MEDIASUBTYPE_PCM, .bFixedSizeSamples = TRUE, .lSampleSize = 4,
                         .formattype = FORMAT_WaveFormatEx, .cbFormat = sizeof wf, .pbFormat = (BYTE *)&wf };
    static BYTE data[W * H * 4];
    IBaseFilter *f = g_renderer = make_filter(&CLSID_AudioRender);
    IPin *in = first_pin(f);
    IMemInputPin *mem = NULL;
    FILTER_STATE st = -1;
    HRESULT hr;
    CHECK((hr = IPin_ReceiveConnection(in, &g_pin, &mt)) == S_OK, "ReceiveConnection %#lx", hr);
    IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&mem);
    g_first = g_second = (Sample){ .s = { &g_smp_vtbl }, .data = data, .len = sizeof data };
    g_first.entered = CreateEventW(NULL, TRUE, FALSE, NULL); g_first.until = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_second.entered = CreateEventW(NULL, TRUE, FALSE, NULL); g_second.until = CreateEventW(NULL, TRUE, FALSE, NULL);
    void *arg[2] = { mem, &g_first };
    g_second_arg[0] = mem; g_second_arg[1] = &g_second;
    IBaseFilter_Pause(f);
    HANDLE first = CreateThread(NULL, 0, receive_main, arg, 0, NULL);
    CHECK(WaitForSingleObject(g_first.entered, 3000) == WAIT_OBJECT_0, "the sample is not rendered");
    g_on_message = stop_and_pause;
    if (answered(send_only, NULL, stop_filter, f, "Stop with a Stop inside", &hr)) CHECK(hr == S_OK, "Stop %#lx", hr);
    CHECK(!g_second.pointer_calls, "a sample gets in while Stop waits");
    SetEvent(g_second.until);
    HANDLE both[2] = { first, g_second_thread };
    CHECK(WaitForMultipleObjects(2, both, TRUE, 3000) == WAIT_OBJECT_0, "Receive hangs");
    CHECK((hr = IBaseFilter_GetState(f, 3000, &st)) == S_OK && st == State_Stopped, "GetState %#lx, state %d", hr, st);
    CloseHandle(first); CloseHandle(g_second_thread);
    CloseHandle(g_first.entered); CloseHandle(g_first.until); CloseHandle(g_second.entered); CloseHandle(g_second.until);
    IMemInputPin_Release(mem);
    IPin_Release(in);
    IBaseFilter_Release(f);
}
static void part_paused_state_window(void)
{
    static BYTE data[W * H * 4];
    Sample s = { { &g_smp_vtbl }, data, sizeof data, FALSE, 0, FALSE };
    IBaseFilter *f = make_filter(&CLSID_VideoRenderer);
    IPin *in = first_pin(f);
    void *arg[2] = { NULL, &s };
    HRESULT hr;
    CHECK((hr = connect_video(in)) == S_OK, "ReceiveConnection %#lx", hr);
    IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&arg[0]);
    CHECK((hr = IBaseFilter_Pause(f)) == S_FALSE, "Pause %#lx", hr);
    if (answered(send_then_receive, arg, get_state_forever, f, "GetState(INFINITE) of the renderer", &hr)) CHECK(hr == S_OK, "GetState %#lx", hr);
    IMemInputPin_Release((IMemInputPin *)arg[0]);
    IPin_Release(in);
    IBaseFilter_Release(f);
}

/* the end of the stream asks the program's clock */
typedef struct { IReferenceClock c; volatile LONG raise; } Clock;
static HRESULT WINAPI ck_qi(IReferenceClock *c, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IReferenceClock)) { *out = c; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI ck_time(IReferenceClock *c, REFERENCE_TIME *t)
{
    if (((Clock *)c)->raise) *(volatile BYTE *)g_bad = 1;
    *t = (REFERENCE_TIME)GetTickCount() * 10000;
    return S_OK;
}
static HRESULT WINAPI ck_advise(IReferenceClock *c, REFERENCE_TIME a, REFERENCE_TIME b, HEVENT e, DWORD_PTR *k) { (void)c; (void)a; (void)b; SetEvent((HANDLE)e); *k = 1; return S_OK; }
static HRESULT WINAPI ck_periodic(IReferenceClock *c, REFERENCE_TIME a, REFERENCE_TIME b, HSEMAPHORE e, DWORD_PTR *k) { (void)c; (void)a; (void)b; (void)e; *k = 1; return S_OK; }
static HRESULT WINAPI ck_unadvise(IReferenceClock *c, DWORD_PTR k) { (void)c; (void)k; return S_OK; }
static IReferenceClockVtbl g_ck_vtbl = { ck_qi, (void *)one_ref, (void *)one_ref, ck_time, ck_advise, ck_periodic, ck_unadvise };
static void part_eos_clock_raises(void)
{
    static BYTE data[W * H * 4];
    Sample s = { { &g_smp_vtbl }, data, sizeof data, FALSE, 0, FALSE };
    static Clock clock = { { &g_ck_vtbl }, 0 };
    IBaseFilter *f = make_filter(&CLSID_VideoRenderer);
    IPin *in = first_pin(f);
    IMemInputPin *mem = NULL;
    HRESULT hr;
    CHECK((hr = connect_video(in)) == S_OK, "ReceiveConnection %#lx", hr);
    IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&mem);
    IBaseFilter_SetSyncSource(f, &clock.c);
    IBaseFilter_Run(f, (REFERENCE_TIME)GetTickCount() * 10000);
    CHECK((hr = IMemInputPin_Receive(mem, &s.s)) == S_OK, "Receive %#lx", hr);
    clock.raise = 1;
    RAISES(IPin_EndOfStream(in));
    clock.raise = 0;
    THROUGH(get_state, f);
    THROUGH(stop_filter, f);
    IBaseFilter_SetSyncSource(f, NULL);
    IMemInputPin_Release(mem);
    IPin_Release(in);
    IBaseFilter_Release(f);
}

static HRESULT grabber_size(void *g) { LONG n = 0; return ISampleGrabber_GetCurrentBuffer((ISampleGrabber *)g, &n, NULL); }
static void part_grabber(void)
{
    IBaseFilter *f = make_filter(&CLSID_SampleGrabber);
    ISampleGrabber *g = NULL;
    IMemInputPin *mem = NULL;
    IPin *in = first_pin(f);
    static BYTE data[W * H * 4];
    Sample good = { { &g_smp_vtbl }, data, sizeof data, FALSE, 0 }, bad = { { &g_smp_vtbl }, g_bad, sizeof data, FALSE, 0 };
    LONG n = sizeof data;
    HRESULT hr;
    IBaseFilter_QueryInterface(f, &IID_ISampleGrabber, (void **)&g);
    CHECK(g != NULL, "no ISampleGrabber");
    RAISES(ISampleGrabber_SetMediaType(g, BAD(AM_MEDIA_TYPE)));   /* L370 */
    THROUGH(grabber_size, g);
    ISampleGrabber_SetBufferSamples(g, TRUE);
    hr = connect_video(in);
    CHECK(hr == S_OK, "ReceiveConnection %#lx", hr);
    CHECK(FAILED(ISampleGrabber_GetConnectedMediaType(g, BAD(AM_MEDIA_TYPE))), "GetConnectedMediaType");
    THROUGH(grabber_size, g);
    IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&mem);
    IBaseFilter_Run(f, 0);
    RAISES(IMemInputPin_Receive(mem, &bad.s));
    THROUGH(grabber_size, g);
    CHECK((hr = IMemInputPin_Receive(mem, &good.s)) == S_OK, "Receive %#lx", hr);
    RAISES(ISampleGrabber_GetCurrentBuffer(g, &n, BAD(LONG)));
    THROUGH(grabber_size, g);
    RAISES(ISampleGrabber_GetCurrentBuffer(g, BAD(LONG), NULL));
    THROUGH(grabber_size, g);
    IBaseFilter_Stop(f);
    IMemInputPin_Release(mem);
    IPin_Disconnect(in);
    IPin_Release(in);
    ISampleGrabber_Release(g);
    IBaseFilter_Release(f);
}

static HRESULT reader_length(void *r) { LONGLONG a, b; return IAsyncReader_Length((IAsyncReader *)r, &a, &b); }
static void part_async_reader(void)
{
    WCHAR path[MAX_PATH];
    char mem[4096] = "not a media file";
    DWORD n;
    IBaseFilter *f = make_filter(&CLSID_AsyncReader);
    IFileSourceFilter *src = NULL;
    IAsyncReader *r = NULL;
    IPin *out;
    LONGLONG len;
    GetTempPathW(MAX_PATH, path);
    lstrcatW(path, L"tt_1440_reader.bin");
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(h, mem, sizeof mem, &n, NULL);
    CloseHandle(h);
    IBaseFilter_QueryInterface(f, &IID_IFileSourceFilter, (void **)&src);
    HRESULT hr = IFileSourceFilter_Load(src, path, NULL);
    CHECK(hr == S_OK, "Load %#lx", hr);
    out = first_pin(f);
    IPin_QueryInterface(out, &IID_IAsyncReader, (void **)&r);
    CHECK(r != NULL, "no IAsyncReader");
    CHECK(IAsyncReader_Length(r, &len, BAD(LONGLONG)) == E_POINTER, "bad pointer");
    THROUGH(reader_length, r);
    IAsyncReader_Release(r);
    IPin_Release(out);
    IFileSourceFilter_Release(src);
    IBaseFilter_Release(f);
    DeleteFileW(path);
}

static HRESULT graph_find(void *g) { IBaseFilter *f; return IGraphBuilder_FindFilterByName((IGraphBuilder *)g, L"nothing", &f); }
static void part_graph_names(void)
{
    IGraphBuilder *g = NULL;
    IBaseFilter *f = make_filter(&CLSID_VideoRenderer), *found;
    CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g);
    CHECK(IGraphBuilder_AddFilter(g, f, L"r") == S_OK, "AddFilter");
    RAISES(IGraphBuilder_FindFilterByName(g, BAD(WCHAR), &found));
    STRICTER(graph_find, g);
    IGraphBuilder_Release(g);
    IBaseFilter_Release(f);
}

static void part_render_file(void)
{
    IGraphBuilder *g = NULL;
    CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g);
    RAISES(IGraphBuilder_RenderFile(g, BAD(WCHAR), NULL));
    THROUGH(graph_find, g);
    IGraphBuilder_Release(g);
}

/* the graph's events */
static HRESULT send_then_abort(void *sink) { send_once(); return IMediaEventSink_Notify((IMediaEventSink *)sink, EC_USERABORT, 0, 0); }
static HRESULT get_event(void *e)
{
    LONG code = 0;
    LONG_PTR a, b;
    HRESULT hr;
    do hr = IMediaEvent_GetEvent((IMediaEvent *)e, &code, &a, &b, INFINITE); while (hr == S_OK && code != EC_USERABORT);
    return hr;
}
static HRESULT wait_complete(void *e) { LONG code = 0; HRESULT hr = IMediaEvent_WaitForCompletion((IMediaEvent *)e, INFINITE, &code); return hr == S_OK && code != EC_USERABORT ? E_FAIL : hr; }
static void part_event_window(void)
{
    IMediaControl *mc = NULL;
    IMediaEvent *ev = NULL;
    IMediaEventSink *sink = NULL;
    HRESULT hr;
    CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaControl, (void **)&mc);
    IMediaControl_QueryInterface(mc, &IID_IMediaEvent, (void **)&ev);
    IMediaControl_QueryInterface(mc, &IID_IMediaEventSink, (void **)&sink);
    /* Windows 11 (sweep171 q1440.wait.IMediaEvent_{GetEvent,WaitForCompletion}.900, RUN16-ANSWERS.md N): sent=0 */
    if (not_answered(send_then_abort, sink, get_event, ev, "GetEvent(INFINITE)", &hr)) CHECK(hr == S_OK, "GetEvent %#lx", hr);
    IMediaControl_Run(mc);
    if (not_answered(send_then_abort, sink, wait_complete, ev, "WaitForCompletion(INFINITE)", &hr)) CHECK(hr == S_OK, "WaitForCompletion %#lx", hr);
    IMediaControl_Stop(mc);
    IMediaEventSink_Release(sink);
    IMediaEvent_Release(ev);
    IMediaControl_Release(mc);
}

/* a splitter's threads, joined by Stop and a new position, call the program's sample callback */
static HRESULT WINAPI gcb_qi(ISampleGrabberCB *c, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_ISampleGrabberCB)) { *out = c; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static volatile LONG g_samples;
static HRESULT WINAPI gcb_sample(ISampleGrabberCB *c, double t, IMediaSample *s) { (void)c; (void)t; (void)s; InterlockedIncrement(&g_samples); send_once(); return S_OK; }
static HRESULT WINAPI gcb_buffer(ISampleGrabberCB *c, double t, BYTE *b, LONG n) { (void)c; (void)t; (void)b; (void)n; return S_OK; }
static ISampleGrabberCBVtbl g_gcb_vtbl = { gcb_qi, (void *)one_ref, (void *)one_ref, gcb_sample, gcb_buffer };
static ISampleGrabberCB g_gcb = { &g_gcb_vtbl };
static void make_wave(BYTE *b, DWORD total);
static HRESULT graph_run_op(void *mc) { HRESULT hr = IMediaControl_Run((IMediaControl *)mc); return hr; }
/* the message comes from the first sample after the filters have started: a seek then pauses the graph and runs it again */
static HRESULT graph_running_op(void *mc)
{
    OAFilterState st;
    InterlockedExchange(&g_send, 0);
    IMediaControl_Run((IMediaControl *)mc);
    HRESULT hr = IMediaControl_GetState((IMediaControl *)mc, 3000, &st);
    InterlockedExchange(&g_send, 1);
    return hr;
}
static HRESULT graph_stop(void *mc) { return IMediaControl_Stop((IMediaControl *)mc); }
static LONGLONG g_seek_to = 100000;
static HRESULT graph_seek(void *mc)
{
    IMediaSeeking *ms = NULL;
    LONGLONG pos = g_seek_to;
    IMediaControl_QueryInterface((IMediaControl *)mc, &IID_IMediaSeeking, (void **)&ms);
    HRESULT hr = IMediaSeeking_SetPositions(ms, &pos, AM_SEEKING_AbsolutePositioning, NULL, AM_SEEKING_NoPositioning);
    IMediaSeeking_Release(ms);
    return hr;
}
static IMediaControl *g_stream_mc;
static void stop_again(void) { IMediaControl_Stop(g_stream_mc); }
static void run_again(void) { IMediaControl_Run(g_stream_mc); }
static DWORD WINAPI pause_op(void *mc) { return (DWORD)IMediaControl_Pause((IMediaControl *)mc); }
static HANDLE g_pauser;
static void pause_elsewhere(void) { g_pauser = CreateThread(NULL, 0, pause_op, g_stream_mc, 0, NULL); WaitForSingleObject(g_pauser, 100); }
/* a graph that plays a wave file through a sample grabber, whose callback calls send_once(); its control: g_stream_mc */
static IGraphBuilder *open_stream_graph(WCHAR *path, IBaseFilter *grab)
{
    static BYTE wav[44 + 20 * 176400];   /* longer than the renderer's queue: samples still come once the graph runs */
    DWORD n;
    IGraphBuilder *g = NULL;
    ISampleGrabber *sg = NULL;
    AM_MEDIA_TYPE mt = { .majortype = MEDIATYPE_Audio, .subtype = MEDIASUBTYPE_PCM };
    HRESULT hr;
    make_wave(wav, sizeof wav);
    GetTempPathW(MAX_PATH, path);
    lstrcatW(path, L"tt_1440_window.wav");
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(h, wav, sizeof wav, &n, NULL);
    CloseHandle(h);
    CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g);
    IGraphBuilder_AddFilter(g, grab, L"grabber");
    IBaseFilter_QueryInterface(grab, &IID_ISampleGrabber, (void **)&sg);
    ISampleGrabber_SetMediaType(sg, &mt);
    ISampleGrabber_SetCallback(sg, &g_gcb, 0);
    CHECK((hr = IGraphBuilder_RenderFile(g, path, NULL)) == S_OK, "RenderFile %#lx", hr);
    CHECK((hr = ISampleGrabber_GetConnectedMediaType(sg, &mt)) == S_OK, "the grabber is not connected: %#lx", hr);
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&g_stream_mc);
    ISampleGrabber_Release(sg);
    return g;
}
static void part_stream_thread_window(void)
{
    WCHAR path[MAX_PATH];
    IBaseFilter *grab = make_filter(&CLSID_SampleGrabber);
    IGraphBuilder *g = open_stream_graph(path, grab);
    HRESULT hr;
    ANSWERED(graph_run_op, g_stream_mc, graph_stop, g_stream_mc);
    ANSWERED(graph_run_op, g_stream_mc, graph_seek, g_stream_mc);
    IMediaControl_Stop(g_stream_mc);
    g_on_message = stop_again;
    ANSWERED(graph_run_op, g_stream_mc, graph_stop, g_stream_mc);
    g_on_message = run_again;
    ANSWERED(graph_run_op, g_stream_mc, graph_stop, g_stream_mc);
    IMediaControl_Stop(g_stream_mc);
    g_on_message = stop_again;   /* the seek does not start the graph again */
    g_seek_to = 200000;
    ANSWERED(graph_run_op, g_stream_mc, graph_seek, g_stream_mc);
    OAFilterState st = -1;
    CHECK((hr = IMediaControl_GetState(g_stream_mc, 1000, &st)) == S_OK && st == State_Stopped, "Stop during a seek: GetState %#lx, state %ld", hr, st);
    ANSWERED(graph_run_op, g_stream_mc, graph_stop, g_stream_mc);   /* and the next Run delivers samples again */
    IMediaControl_Stop(g_stream_mc);
    g_on_message = pause_elsewhere;   /* a third thread's Pause during the seek comes after it (bug: it was lost) */
    g_seek_to = 300000;
    ANSWERED(graph_running_op, g_stream_mc, graph_seek, g_stream_mc);
    CHECK(WaitForSingleObject(g_pauser, 3000) == WAIT_OBJECT_0, "Pause on another thread hangs");
    CloseHandle(g_pauser);
    CHECK((hr = IMediaControl_GetState(g_stream_mc, 1000, &st)) == S_OK && st == State_Paused, "Pause during a seek: GetState %#lx, state %ld", hr, st);
    IMediaControl_Stop(g_stream_mc);
    IMediaControl_Release(g_stream_mc);
    IGraphBuilder_Release(g);
    IBaseFilter_Release(grab);
    DeleteFileW(path);
}
/* Stop of a paused graph while the audio renderer waits for room in its buffer: the sample after the one that Stop ends
 * does not get in (bug: Stop then waited for that one, for good). On one processor the stream's thread goes on before
 * the thread in Stop. */
static void part_stop_full_renderer(void)
{
    WCHAR path[MAX_PATH];
    DWORD_PTR was, all;
    HRESULT hr;
    BOOL back = TRUE;
    IBaseFilter *grab = make_filter(&CLSID_SampleGrabber);
    IGraphBuilder *g = open_stream_graph(path, grab);
    GetProcessAffinityMask(GetCurrentProcess(), &was, &all);
    SetProcessAffinityMask(GetCurrentProcess(), was & (~was + 1));
    for (int i = 0; i < 10 && back; i++) {
        const LONG before = g_samples;
        LONG n = before;
        IMediaControl_Pause(g_stream_mc);
        for (int k = 0; k < 150 && (n == before || n != g_samples); k++) { n = g_samples; Sleep(20); }   /* until the buffer is full */
        CHECK(n != before && n == g_samples, "%ld samples, then %ld: the buffer does not fill up", n - before, g_samples - before);
        back = other_thread(graph_stop, g_stream_mc, &hr);
        CHECK(back, "Stop %d hangs while the renderer waits for room", i);
        if (back) CHECK(hr == S_OK, "Stop %#lx", hr);
    }
    SetProcessAffinityMask(GetCurrentProcess(), was);
    if (!back) return;
    IMediaControl_Release(g_stream_mc);
    IGraphBuilder_Release(g);
    IBaseFilter_Release(grab);
    DeleteFileW(path);
}
/* the handler of a message in SetPositions and SetRate releases the graph: it goes when the call is over */
static IGraphBuilder *g_last_graph;
static IMediaSeeking *g_last_seek;
static IBaseFilter *g_last_grab;
static BOOL in_graph(IBaseFilter *f)
{
    FILTER_INFO i = { .pGraph = NULL };
    IBaseFilter_QueryFilterInfo(f, &i);
    if (i.pGraph) IFilterGraph_Release(i.pGraph);
    return i.pGraph != NULL;
}
static void release_graph(void)
{
    IMediaSeeking_Release(g_last_seek);
    IMediaControl_Release(g_stream_mc);
    IGraphBuilder_Release(g_last_graph);
    CHECK(in_graph(g_last_grab), "the graph is gone while a call to it goes on");
}
static HRESULT last_seek(void *to) { return IMediaSeeking_SetPositions(g_last_seek, (LONGLONG *)to, AM_SEEKING_AbsolutePositioning, NULL, AM_SEEKING_NoPositioning); }
static HRESULT last_rate(void *rate) { return IMediaSeeking_SetRate(g_last_seek, *(double *)rate); }
static void part_seek_last_release(void)
{
    for (int rate = 0; rate < 2; rate++) {
        WCHAR path[MAX_PATH];
        LONGLONG to = 100000;
        double twice = 2.0;
        HRESULT hr = E_FAIL;
        g_last_grab = make_filter(&CLSID_SampleGrabber);
        g_last_graph = open_stream_graph(path, g_last_grab);
        IGraphBuilder_QueryInterface(g_last_graph, &IID_IMediaSeeking, (void **)&g_last_seek);
        g_on_message = release_graph;
        if (answered(graph_running_op, g_stream_mc, rate ? last_rate : last_seek, rate ? (void *)&twice : (void *)&to, rate ? "SetRate" : "SetPositions", &hr)) {
            CHECK(hr == S_OK, "%s: %#lx", rate ? "SetRate" : "SetPositions", hr);
            for (int i = 0; i < 100 && in_graph(g_last_grab); i++) Sleep(10);
            CHECK(!in_graph(g_last_grab), "the graph lives after its last Release");
        }
        IBaseFilter_Release(g_last_grab);
        DeleteFileW(path);
    }
}


/* the sink of the program's graph, told by the allocator notify of a VMR-9 */
static IMediaEventSink g_sink;
static HRESULT WINAPI fg_qi(IFilterGraph *g, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IFilterGraph)) { *out = g; return S_OK; }
    if (IsEqualGUID(iid, &IID_IMediaEventSink)) { *out = &g_sink; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static IFilterGraphVtbl g_fg_vtbl = { .QueryInterface = fg_qi, .AddRef = (void *)one_ref, .Release = (void *)one_ref };
static IFilterGraph g_graph = { &g_fg_vtbl };
static HRESULT WINAPI sk_notify(IMediaEventSink *s, LONG c, LONG_PTR a, LONG_PTR b) { (void)s; (void)c; (void)a; (void)b; send_once(); return S_OK; }
static IMediaEventSinkVtbl g_sk_vtbl = { (void *)no_iface, (void *)one_ref, (void *)one_ref, sk_notify };
static IMediaEventSink g_sink = { &g_sk_vtbl };
static HRESULT vmr_notify(void *n) { return IVMRSurfaceAllocatorNotify9_NotifyEvent((IVMRSurfaceAllocatorNotify9 *)n, EC_USERABORT, 0, 0); }
static HRESULT release_filter(void *f) { IBaseFilter_Release((IBaseFilter *)f); return S_OK; }
static void part_notify_window(void)
{
    IBaseFilter *f = make_filter(&CLSID_VideoMixingRenderer9);
    IVMRFilterConfig9 *cfg = NULL;
    IVMRSurfaceAllocatorNotify9 *n = NULL;
    IBaseFilter_QueryInterface(f, &IID_IVMRFilterConfig9, (void **)&cfg);
    IVMRFilterConfig9_SetRenderingMode(cfg, VMR9Mode_Renderless);
    IVMRFilterConfig9_Release(cfg);
    IBaseFilter_QueryInterface(f, &IID_IVMRSurfaceAllocatorNotify9, (void **)&n);
    CHECK(n != NULL, "no IVMRSurfaceAllocatorNotify9");
    if (!n) return;
    IBaseFilter_JoinFilterGraph(f, &g_graph, L"vmr");
    ANSWERED(vmr_notify, n, release_filter, f);
    IVMRSurfaceAllocatorNotify9_Release(n);
}

/* ---- Run against Pause and Stop ---- */
typedef struct {
    IBaseFilter f;
    IMediaSeeking seek;            /* with `seeks` only */
    volatile LONG state;           /* what the last call asked for */
    volatile LONG cueing;          /* GetState: VFW_S_STATE_INTERMEDIATE */
    volatile LONG runs;
    HANDLE in_run;                 /* set when Run is called */
    DWORD run_ms;                  /* Run takes this long */
    IMediaControl *stop_in_run;    /* Run calls Stop of the graph */
    HANDLE stopped;                /* set after that; Run then takes 100 ms more */
    HWND send_in_run;              /* Run sends a message to this window */
    volatile LONG answered;
    volatile LONG busy, overlaps;  /* Run called while another Run of this filter goes on */
    REFERENCE_TIME start;          /* of the Run that was over last */
    BOOL seeks;
    HANDLE *cue_for;               /* once, in the query for IAMFilterMiscFlags or in SetPositions: cued, and a wait of 200 ms for these two events */
    BOOL started_in;               /* one of them came */
    HANDLE in_pause, pause_until;  /* Pause sets the first and waits for the second, not longer than pause_ms */
    DWORD pause_ms;
    IFilterGraph *graph;
    BOOL asks;                     /* Stop and JoinFilterGraph(NULL) take an interface of the graph and give it back */
    int left;                      /* calls of JoinFilterGraph(NULL) */
    WCHAR name[32];
} Filter;
static void ask_graph(const Filter *m, IFilterGraph *g)
{
    IMediaControl *mc = NULL;
    if (m->asks && g && IFilterGraph_QueryInterface(g, &IID_IMediaControl, (void **)&mc) == S_OK) IMediaControl_Release(mc);
}
static void cue_now(Filter *m)
{
    HANDLE *runs = InterlockedExchangePointer((void **)&m->cue_for, NULL);
    if (!runs) return;
    InterlockedExchange(&m->cueing, 0);
    m->started_in = WaitForMultipleObjects(2, runs, FALSE, 200) != WAIT_TIMEOUT;
}
static HRESULT WINAPI fl_qi(IBaseFilter *f, REFIID iid, void **out)
{
    Filter *m = (Filter *)f;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IPersist) || IsEqualGUID(iid, &IID_IMediaFilter) || IsEqualGUID(iid, &IID_IBaseFilter)) { *out = f; return S_OK; }
    if (IsEqualGUID(iid, &IID_IMediaSeeking) && m->seeks) { *out = &m->seek; return S_OK; }
    if (IsEqualGUID(iid, &IID_IAMFilterMiscFlags) && !m->seeks) cue_now(m);
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI fl_clsid(IBaseFilter *f, CLSID *c) { (void)f; memset(c, 1, sizeof *c); return S_OK; }
static HRESULT WINAPI fl_stop(IBaseFilter *f) { InterlockedExchange(&((Filter *)f)->state, State_Stopped); ask_graph((Filter *)f, ((Filter *)f)->graph); return S_OK; }
static HRESULT WINAPI fl_pause(IBaseFilter *f)
{
    Filter *m = (Filter *)f;
    if (m->in_pause) { SetEvent(m->in_pause); WaitForSingleObject(m->pause_until, m->pause_ms); }
    InterlockedExchange(&m->state, State_Paused);
    return m->cueing ? S_FALSE : S_OK;
}
static HRESULT WINAPI fl_run(IBaseFilter *f, REFERENCE_TIME t)
{
    Filter *m = (Filter *)f;
    if (InterlockedIncrement(&m->busy) > 1) InterlockedIncrement(&m->overlaps);
    InterlockedIncrement(&m->runs);
    SetEvent(m->in_run);
    if (m->run_ms) Sleep(m->run_ms);
    if (m->send_in_run) InterlockedExchange(&m->answered, (LONG)SendMessageW(m->send_in_run, WM_APP, 0, 0));
    if (m->stop_in_run) {
        IMediaControl_Stop(m->stop_in_run);
        if (m->stopped) { SetEvent(m->stopped); Sleep(100); }
    }
    InterlockedExchange(&m->state, State_Running);
    m->start = t;
    InterlockedDecrement(&m->busy);
    return S_OK;
}
static HRESULT WINAPI fl_state(IBaseFilter *f, DWORD ms, FILTER_STATE *st) { (void)ms; *st = ((Filter *)f)->state; return ((Filter *)f)->cueing ? VFW_S_STATE_INTERMEDIATE : S_OK; }
static HRESULT WINAPI fl_setclock(IBaseFilter *f, IReferenceClock *c) { (void)f; (void)c; return S_OK; }
static HRESULT WINAPI fl_getclock(IBaseFilter *f, IReferenceClock **c) { (void)f; *c = NULL; return S_OK; }
static HRESULT WINAPI ep_next(IEnumPins *e, ULONG n, IPin **p, ULONG *got) { (void)e; (void)n; (void)p; if (got) *got = 0; return S_FALSE; }
static HRESULT WINAPI ep_skip(IEnumPins *e, ULONG n) { (void)e; (void)n; return S_FALSE; }
static HRESULT WINAPI ep_reset(IEnumPins *e) { (void)e; return S_OK; }
static HRESULT WINAPI ep_clone(IEnumPins *e, IEnumPins **out) { *out = e; return S_OK; }
static IEnumPinsVtbl g_ep_vtbl = { (void *)no_iface, (void *)one_ref, (void *)one_ref, ep_next, ep_skip, ep_reset, ep_clone };
static IEnumPins g_no_pins = { &g_ep_vtbl };
static HRESULT WINAPI fl_pins(IBaseFilter *f, IEnumPins **e) { (void)f; *e = &g_no_pins; return S_OK; }
static HRESULT WINAPI fl_find(IBaseFilter *f, LPCWSTR id, IPin **p) { (void)f; (void)id; *p = NULL; return VFW_E_NOT_FOUND; }
static HRESULT WINAPI fl_info(IBaseFilter *f, FILTER_INFO *i)
{
    lstrcpyW(i->achName, ((Filter *)f)->name);
    i->pGraph = ((Filter *)f)->graph;
    if (i->pGraph) IFilterGraph_AddRef(i->pGraph);
    return S_OK;
}
static HRESULT WINAPI fl_join(IBaseFilter *f, IFilterGraph *g, LPCWSTR n)
{
    Filter *m = (Filter *)f;
    IFilterGraph *was = m->graph;
    m->graph = g;
    lstrcpynW(m->name, n ? n : L"", 32);
    if (!g) { m->left++; ask_graph(m, was); }
    return S_OK;
}
static HRESULT WINAPI fl_vendor(IBaseFilter *f, LPWSTR *v) { (void)f; (void)v; return E_NOTIMPL; }
static IBaseFilterVtbl g_fl_vtbl = { fl_qi, (void *)one_ref, (void *)one_ref, fl_clsid, fl_stop, fl_pause, fl_run, fl_state,
                                     fl_setclock, fl_getclock, fl_pins, fl_find, fl_info, fl_join, fl_vendor };

/* the seeking interface of a filter with `seeks`: after SetPositions it cues again */
static HRESULT WINAPI fs_qi(IMediaSeeking *s, REFIID iid, void **out) { return fl_qi(&CONTAINING_RECORD(s, Filter, seek)->f, iid, out); }
static HRESULT WINAPI fs_caps(IMediaSeeking *s, DWORD *c) { (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fs_format(IMediaSeeking *s, const GUID *f) { (void)s; return IsEqualGUID(f, &TIME_FORMAT_MEDIA_TIME) ? S_OK : S_FALSE; }
static HRESULT WINAPI fs_get_format(IMediaSeeking *s, GUID *f) { (void)s; *f = TIME_FORMAT_MEDIA_TIME; return S_OK; }
static HRESULT WINAPI fs_time(IMediaSeeking *s, LONGLONG *t) { (void)s; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI fs_convert(IMediaSeeking *s, LONGLONG *to, const GUID *tf, LONGLONG from, const GUID *ff) { (void)s; (void)to; (void)tf; (void)from; (void)ff; return E_NOTIMPL; }
static HRESULT WINAPI fs_set(IMediaSeeking *s, LONGLONG *c, DWORD cf, LONGLONG *e, DWORD ef)
{
    Filter *m = CONTAINING_RECORD(s, Filter, seek);
    (void)c; (void)cf; (void)e; (void)ef;
    if (m->cue_for) { cue_now(m); InterlockedExchange(&m->cueing, 1); }
    return S_OK;
}
static HRESULT WINAPI fs_get(IMediaSeeking *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI fs_set_rate(IMediaSeeking *s, double r) { (void)s; (void)r; return S_OK; }
static HRESULT WINAPI fs_rate(IMediaSeeking *s, double *r) { (void)s; *r = 1; return S_OK; }
static IMediaSeekingVtbl g_fs_vtbl = { fs_qi, (void *)one_ref, (void *)one_ref, fs_caps, fs_caps, fs_format, fs_get_format, fs_get_format, fs_format,
                                       fs_format, fs_time, fs_time, fs_time, fs_convert, fs_set, fs_get, fs_get, fs_set_rate, fs_rate, fs_time };

typedef struct { IGraphBuilder *g; IMediaControl *mc; Filter f[2]; } RunTest;
static void run_test_open(RunTest *t)
{
    memset(t, 0, sizeof *t);
    CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&t->g);
    IGraphBuilder_QueryInterface(t->g, &IID_IMediaControl, (void **)&t->mc);
    for (int i = 0; i < 2; i++) {
        t->f[i].f.lpVtbl = &g_fl_vtbl;
        t->f[i].seek.lpVtbl = &g_fs_vtbl;
        t->f[i].in_run = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(IGraphBuilder_AddFilter(t->g, &t->f[i].f, i ? L"b" : L"a") == S_OK, "AddFilter");
    }
}
static void run_test_close(RunTest *t)
{
    IMediaControl_Stop(t->mc);
    IMediaControl_Release(t->mc);
    IGraphBuilder_Release(t->g);
    for (int i = 0; i < 2; i++) CloseHandle(t->f[i].in_run);
}
/* Run while the filters cue; the worker starts them when they are ready. True: one of the Run calls has begun. */
static BOOL start_from_worker(RunTest *t)
{
    HANDLE ev[2] = { t->f[0].in_run, t->f[1].in_run };
    HRESULT hr;
    for (int i = 0; i < 2; i++) t->f[i].cueing = 1;
    hr = IMediaControl_Run(t->mc);
    CHECK(hr == S_FALSE && !t->f[0].runs && !t->f[1].runs, "Run while cueing: %#lx, %ld %ld runs", hr, t->f[0].runs, t->f[1].runs);
    for (int i = 0; i < 2; i++) t->f[i].cueing = 0;
    return WaitForMultipleObjects(2, ev, FALSE, 3000) < WAIT_OBJECT_0 + 2;
}
static void both_in(RunTest *t, LONG want, const char *what)
{
    Sleep(150);   /* a start that goes on would run the other filter now */
    CHECK(t->f[0].state == want && t->f[1].state == want, "%s: the filters are in state %ld and %ld, not %ld", what, t->f[0].state, t->f[1].state, want);
}
static HRESULT run_and_stop(void *p) { (void)p; return IMediaControl_Stop((IMediaControl *)p); }
static DWORD WINAPI run_op(void *mc) { return (DWORD)IMediaControl_Run((IMediaControl *)mc); }

static void part_run_stop(void)
{
    RunTest t;
    OAFilterState st;
    run_test_open(&t);
    t.f[0].run_ms = t.f[1].run_ms = 100;
    CHECK(start_from_worker(&t), "the worker did not run the filters");
    CHECK(IMediaControl_Stop(t.mc) == S_OK, "Stop");
    CHECK(t.f[0].state == State_Stopped && t.f[1].state == State_Stopped, "Stop returned with filters in state %ld and %ld", t.f[0].state, t.f[1].state);
    both_in(&t, State_Stopped, "Stop during the start");
    CHECK(IMediaControl_GetState(t.mc, 0, &st) == S_OK && st == State_Stopped, "graph state %ld", st);
    /* the next Run is a new one */
    t.f[0].runs = t.f[1].runs = 0;
    ResetEvent(t.f[0].in_run); ResetEvent(t.f[1].in_run);
    CHECK(start_from_worker(&t), "the second Run did not run the filters");
    CHECK(IMediaControl_GetState(t.mc, 3000, &st) == S_OK && st == State_Running, "graph state %ld after the second Run", st);
    both_in(&t, State_Running, "the second Run");
    CHECK(t.f[0].runs == 1 && t.f[1].runs == 1, "the second Run: %ld and %ld runs", t.f[0].runs, t.f[1].runs);
    run_test_close(&t);
}
/* another thread's Stop while Run is still pausing the filters comes after that Run (Windows holds the graph's lock) */
static void part_run_stop_pausing(void)
{
    for (int stuck = 0; stuck < 2; stuck++) {
        RunTest t;
        OAFilterState st = -1;
        HANDLE e[2] = { CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
        run_test_open(&t);
        t.f[0].in_pause = t.f[1].in_pause = e[0];
        t.f[0].pause_until = t.f[1].pause_until = e[1];
        t.f[0].pause_ms = t.f[1].pause_ms = stuck ? 3000 : 50;
        HANDLE h = CreateThread(NULL, 0, run_op, t.mc, 0, NULL);
        CHECK(WaitForSingleObject(e[0], 3000) == WAIT_OBJECT_0, "Run did not pause a filter");
        DWORD t0 = GetTickCount();
        CHECK(IMediaControl_Stop(t.mc) == S_OK, "Stop");
        /* Titania's own promise: a filter that waits for this very thread does not hold Stop for ever */
        CHECK(GetTickCount() - t0 < 2500, "Stop took %lu ms", GetTickCount() - t0);
        SetEvent(e[1]);
        CHECK(WaitForSingleObject(h, 3000) == WAIT_OBJECT_0, "Run hangs");
        both_in(&t, State_Stopped, stuck ? "Stop while Run waits in a filter's Pause for the thread that stops" : "Stop while Run pauses the filters");
        CHECK(IMediaControl_GetState(t.mc, 0, &st) == S_OK && st == State_Stopped, "graph state %ld", st);
        t.f[0].in_pause = t.f[1].in_pause = NULL;
        run_test_close(&t);
        for (int i = 0; i < 2; i++) CloseHandle(e[i]);
        CloseHandle(h);
    }
}

/* and Run while another thread pauses the filters comes after that Pause (bug: it was lost) */
static void part_pause_run_pausing(void)
{
    for (int filter = 0; filter < 2; filter++) {
        RunTest t;
        IMediaFilter *mf = NULL;
        OAFilterState st = -1;
        HRESULT hr;
        HANDLE e[2] = { CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
        run_test_open(&t);
        IGraphBuilder_QueryInterface(t.g, &IID_IMediaFilter, (void **)&mf);
        CHECK((hr = IMediaControl_Run(t.mc)) == S_OK, "Run %#lx", hr);
        t.f[0].in_pause = t.f[1].in_pause = e[0];
        t.f[0].pause_until = t.f[1].pause_until = e[1];
        t.f[0].pause_ms = t.f[1].pause_ms = 50;
        HANDLE h = CreateThread(NULL, 0, pause_op, t.mc, 0, NULL);
        CHECK(WaitForSingleObject(e[0], 3000) == WAIT_OBJECT_0, "Pause did not pause a filter");
        CHECK((hr = filter ? IMediaFilter_Run(mf, 5) : IMediaControl_Run(t.mc)) == S_OK, "Run during Pause %#lx", hr);
        CHECK(WaitForSingleObject(h, 3000) == WAIT_OBJECT_0, "Pause hangs");
        both_in(&t, State_Running, filter ? "IMediaFilter::Run during Pause" : "Run during Pause");
        CHECK(IMediaControl_GetState(t.mc, 0, &st) == S_OK && st == State_Running, "graph state %ld", st);
        t.f[0].in_pause = t.f[1].in_pause = NULL;
        IMediaFilter_Release(mf);
        run_test_close(&t);
        for (int i = 0; i < 2; i++) CloseHandle(e[i]);
        CloseHandle(h);
    }
}
/* the filters ask the graph for an interface while its last Release stops and leaves them (bug: it was deleted twice) */
static void part_graph_last_release(void)
{
    RunTest t;
    run_test_open(&t);
    t.f[0].asks = t.f[1].asks = TRUE;
    CHECK(IMediaControl_Run(t.mc) == S_OK, "Run");
    IMediaControl_Release(t.mc);
    CHECK(IGraphBuilder_Release(t.g) == 0, "the last Release");
    CHECK(t.f[0].left == 1 && t.f[1].left == 1, "JoinFilterGraph(NULL) was called %d and %d times", t.f[0].left, t.f[1].left);
    CHECK(t.f[0].state == State_Stopped && t.f[1].state == State_Stopped, "the filters are in state %ld and %ld", t.f[0].state, t.f[1].state);
    for (int i = 0; i < 2; i++) CloseHandle(t.f[i].in_run);
}

static void part_run_pause(void)
{
    RunTest t;
    run_test_open(&t);
    t.f[0].run_ms = t.f[1].run_ms = 100;
    CHECK(start_from_worker(&t), "the worker did not run the filters");
    CHECK(IMediaControl_Pause(t.mc) >= 0, "Pause");
    both_in(&t, State_Paused, "Pause during the start");
    run_test_close(&t);
}
/* Stop from a filter's own Run, and from another thread while that filter runs */
static void part_run_stop_inside(void)
{
    RunTest t;
    run_test_open(&t);
    t.f[0].stop_in_run = t.f[1].stop_in_run = t.mc;
    CHECK(start_from_worker(&t), "the worker did not run the filters");
    /* L529, L571: that Stop does not end the start it comes from */
    both_in(&t, State_Running, "Stop from a filter's Run");
    CHECK(t.f[0].runs == 1 && t.f[1].runs == 1, "Stop from a filter's Run: %ld and %ld runs", t.f[0].runs, t.f[1].runs);
    THROUGH(run_and_stop, t.mc);
    t.f[0].stop_in_run = t.f[1].stop_in_run = NULL;
    run_test_close(&t);
}
/* Stop on a window's thread while a filter's Run sends that window a message */
static void part_run_stop_window(void)
{
    static const WNDCLASSW wc = { .lpfnWndProc = DefWindowProcW, .lpszClassName = L"tt1440stop" };
    RunTest t;
    HWND h;
    DWORD t0;
    WNDCLASSW c = wc;
    c.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&c);
    h = CreateWindowExW(0, L"tt1440stop", L"", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, c.hInstance, NULL);
    CHECK(h != NULL, "CreateWindow %lu", GetLastError());
    run_test_open(&t);
    t.f[0].send_in_run = t.f[1].send_in_run = h;
    t.f[0].answered = t.f[1].answered = -1;
    CHECK(start_from_worker(&t), "the worker did not run the filters");
    t0 = GetTickCount();
    CHECK(IMediaControl_Stop(t.mc) == S_OK, "Stop");
    CHECK(GetTickCount() - t0 < 900, "Stop took %lu ms: the message was not answered", GetTickCount() - t0);
    both_in(&t, State_Stopped, "Stop on the window's thread");
    CHECK(!t.f[0].answered || !t.f[1].answered, "the filter's SendMessage did not come back");
    run_test_close(&t);
    DestroyWindow(h);
}

/* GetState on that thread; the message's handler does something with the graph */
static RunTest g_rt;
static LONG g_wait_ms;
static HRESULT g_inner;
static DWORD g_took;
static void msg_stop(void) { g_inner = IMediaControl_Stop(g_rt.mc); }
static void msg_run(void) { g_inner = IMediaControl_Run(g_rt.mc); }
static void msg_state(void) { OAFilterState st; g_inner = IMediaControl_GetState(g_rt.mc, INFINITE, &st); }
static void msg_release(void) { IGraphBuilder_Release(g_rt.g); g_inner = IMediaControl_Release(g_rt.mc); }
static HRESULT run_and_state(void *want)
{
    OAFilterState st = -1;
    HRESULT hr;
    DWORD t0;
    HWND h = answer_window();
    g_rt.f[0].send_in_run = g_rt.f[1].send_in_run = h;
    CHECK(start_from_worker(&g_rt), "the worker did not run the filters");
    t0 = GetTickCount();
    hr = IMediaControl_GetState(g_rt.mc, g_wait_ms, &st);
    g_took = GetTickCount() - t0;
    CHECK(st == *(LONG *)want, "GetState: state %ld, not %ld", st, *(LONG *)want);
    DestroyWindow(h);
    return hr;
}
static void state_window(LONG ms, void (*act)(void), LONG want, const char *what)
{
    HRESULT hr;
    g_wait_ms = ms;
    g_inner = E_FAIL;
    g_on_message = act;
    run_test_open(&g_rt);
    BOOL ok = other_thread(run_and_state, &want, &hr);
    CHECK(ok, "GetState hangs while a filter's Run sends that thread a message (%s)", what);
    if (!ok) return;
    CHECK(hr == S_OK, "GetState (%s): %#lx", what, hr);
    if (act != msg_stop) CHECK(g_took < 900, "GetState (%s) took %lu ms: the message was not answered", what, g_took);
    CHECK(!act || SUCCEEDED(g_inner), "%s in the message's handler: %#lx", what, g_inner);
    if (act != msg_release) { both_in(&g_rt, want, what); run_test_close(&g_rt); return; }
    CHECK(!g_rt.f[0].graph && !g_rt.f[1].graph, "the graph lives after its last Release");
    for (int i = 0; i < 2; i++) CloseHandle(g_rt.f[i].in_run);
}
static void part_run_state_window(void)
{
    state_window(INFINITE, NULL, State_Running, "INFINITE");
    state_window(2000, NULL, State_Running, "2000 ms");
    state_window(100, NULL, State_Running, "100 ms");
    state_window(0, NULL, State_Running, "0 ms");
}
static void part_run_state_reenter(void)
{
    state_window(INFINITE, msg_stop, State_Stopped, "Stop");
    state_window(INFINITE, msg_run, State_Running, "Run");
    state_window(INFINITE, msg_state, State_Running, "GetState");
    state_window(INFINITE, msg_release, State_Running, "Release");
}
/* the graph is gone when GetState is back, whichever thread had its last reference (bug: sometimes it went later). On one
 * processor the thread in GetState can go on before the one that ran the filters. */
static void part_run_release_now(void)
{
    DWORD_PTR was, all;
    GetProcessAffinityMask(GetCurrentProcess(), &was, &all);
    SetProcessAffinityMask(GetCurrentProcess(), was & (~was + 1));
    for (int i = 0; i < 80 && !g_fail; i++) state_window(INFINITE, msg_release, State_Running, "Release, again");
    SetProcessAffinityMask(GetCurrentProcess(), was);
}
/* the same Release in the program's own message loop */
static HRESULT run_and_dispatch(void *p)
{
    MSG m;
    (void)p;
    HWND h = answer_window();
    g_rt.f[0].send_in_run = g_rt.f[1].send_in_run = h;
    g_rt.f[0].answered = g_rt.f[1].answered = 0;
    CHECK(start_from_worker(&g_rt), "the worker did not run the filters");
    for (int i = 0; i < 100 && !g_rt.f[0].answered && !g_rt.f[1].answered; i++) { PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE); Sleep(10); }
    DestroyWindow(h);
    return g_inner;
}
static void part_run_release_loop(void)
{
    HRESULT hr;
    g_inner = -1;
    g_on_message = msg_release;
    run_test_open(&g_rt);
    BOOL ok = other_thread(run_and_dispatch, NULL, &hr);
    CHECK(ok, "the last Release hangs in the handler of a message that a filter's Run sent");
    if (!ok) return;
    CHECK(hr == 0, "the last Release returned %ld", hr);
    for (int i = 0; i < 100 && (g_rt.f[0].graph || g_rt.f[1].graph); i++) Sleep(10);
    CHECK(!g_rt.f[0].graph && !g_rt.f[1].graph, "the graph lives after its last Release");
    CHECK(g_rt.f[0].state == State_Stopped && g_rt.f[1].state == State_Stopped, "the filters are in state %ld and %ld", g_rt.f[0].state, g_rt.f[1].state);
}
/* IMediaFilter::Run while a filter is still in the Run of a start that was cancelled: the filter gets the new one last */
static void part_filter_run_order(void)
{
    RunTest t;
    IMediaFilter *mf = NULL;
    HRESULT hr;
    run_test_open(&t);
    IGraphBuilder_QueryInterface(t.g, &IID_IMediaFilter, (void **)&mf);
    t.f[0].stop_in_run = t.f[1].stop_in_run = t.mc;
    t.f[0].stopped = t.f[1].stopped = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(start_from_worker(&t), "the worker did not run the filters");
    CHECK(WaitForSingleObject(t.f[0].stopped, 3000) == WAIT_OBJECT_0, "no Stop from the filter's Run");
    t.f[0].stop_in_run = t.f[1].stop_in_run = NULL;
    CHECK((hr = IMediaFilter_Run(mf, 5)) == S_OK, "Run %#lx", hr);
    CHECK(!t.f[0].overlaps && !t.f[1].overlaps, "Run was called while the filter was in the Run before (%ld, %ld)", t.f[0].overlaps, t.f[1].overlaps);
    both_in(&t, State_Running, "the new Run");
    CloseHandle(t.f[0].stopped);
    IMediaFilter_Release(mf);
    run_test_close(&t);
}

/* IMediaFilter::Run while the filters still cue after Run, and they are ready in the middle of it: they run once, with the new
 * start time (bug: the thread that waits for the cueing told the same filter to run at the same time) */
static void part_filter_run_cueing(void)
{
    RunTest t;
    IMediaFilter *mf = NULL;
    HRESULT hr;
    run_test_open(&t);
    HANDLE runs[2] = { t.f[0].in_run, t.f[1].in_run };
    IGraphBuilder_QueryInterface(t.g, &IID_IMediaFilter, (void **)&mf);
    t.f[0].cueing = 1;
    CHECK((hr = IMediaControl_Run(t.mc)) == S_FALSE, "Run while cueing: %#lx", hr);
    t.f[0].run_ms = t.f[1].run_ms = 100;
    t.f[0].cue_for = runs;
    CHECK((hr = IMediaFilter_Run(mf, 5)) == S_OK, "Run %#lx", hr);
    CHECK(!t.f[0].cue_for, "the filter was not asked for IAMFilterMiscFlags");
    both_in(&t, State_Running, "IMediaFilter::Run while the filters cue");
    CHECK(!t.f[0].overlaps && !t.f[1].overlaps, "Run was called while the filter was in the Run before (%ld, %ld)", t.f[0].overlaps, t.f[1].overlaps);
    CHECK(t.f[0].runs == 1 && t.f[1].runs == 1, "%ld and %ld runs", t.f[0].runs, t.f[1].runs);
    CHECK(t.f[0].start == 5 && t.f[1].start == 5, "the filters run from %lld and %lld", (long long)t.f[0].start, (long long)t.f[1].start);
    IMediaFilter_Release(mf);
    run_test_close(&t);
}
/* a seek while the filters still cue after Run: they start after it, once they have cued again (bug: in the middle of it) */
static void part_seek_cueing(void)
{
    RunTest t;
    IMediaSeeking *ms = NULL;
    LONGLONG to = 100000;
    HRESULT hr;
    run_test_open(&t);
    HANDLE runs[2] = { t.f[0].in_run, t.f[1].in_run };
    IGraphBuilder_QueryInterface(t.g, &IID_IMediaSeeking, (void **)&ms);
    t.f[0].seeks = TRUE;
    t.f[0].cueing = 1;
    CHECK((hr = IMediaControl_Run(t.mc)) == S_FALSE, "Run while cueing: %#lx", hr);
    t.f[0].cue_for = runs;
    CHECK((hr = IMediaSeeking_SetPositions(ms, &to, AM_SEEKING_AbsolutePositioning, NULL, AM_SEEKING_NoPositioning)) == S_OK, "SetPositions %#lx", hr);
    CHECK(!t.f[0].cue_for && !t.f[0].started_in, "the filters start in the middle of the seek");
    CHECK(WaitForMultipleObjects(2, runs, FALSE, 100) == WAIT_TIMEOUT && !t.f[0].runs && !t.f[1].runs, "the filters start while they cue after the seek");
    t.f[0].cueing = 0;
    CHECK(WaitForMultipleObjects(2, runs, TRUE, 3000) == WAIT_OBJECT_0, "the filters do not start after the seek");
    CHECK(t.f[0].runs == 1 && t.f[1].runs == 1, "%ld and %ld runs", t.f[0].runs, t.f[1].runs);
    IMediaSeeking_Release(ms);
    run_test_close(&t);
}

/* ================================================================== Media Foundation */
typedef struct { IMFAsyncCallback cb; volatile LONG raise; volatile LONG calls; HANDLE done; IMFMediaSink *ask; BOOL send; } Callback;
static HRESULT WINAPI cb_qi(IMFAsyncCallback *c, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFAsyncCallback)) { *out = c; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI cb_params(IMFAsyncCallback *c, DWORD *flags, DWORD *queue)
{
    Callback *m = (Callback *)c;
    DWORD n;
    (void)flags; (void)queue;
    if (m->ask) IMFMediaSink_GetStreamSinkCount(m->ask, &n);
    if (InterlockedExchange(&m->raise, 0)) *(volatile BYTE *)g_bad = 1;
    return E_NOTIMPL;
}
static HRESULT WINAPI cb_invoke(IMFAsyncCallback *c, IMFAsyncResult *r)
{
    (void)r;
    if (((Callback *)c)->send) send_once();
    InterlockedIncrement(&((Callback *)c)->calls);
    SetEvent(((Callback *)c)->done);
    return S_OK;
}
static IMFAsyncCallbackVtbl g_cb_vtbl = { cb_qi, (void *)one_ref, (void *)one_ref, cb_params, cb_invoke };
static Callback g_cb = { { &g_cb_vtbl }, 0, 0, NULL, NULL, FALSE };

static HRESULT queue_ok(void *p) { DWORD q; (void)p; HRESULT hr = MFAllocateWorkQueue(&q); if (hr == S_OK) MFUnlockWorkQueue(q); return hr; }
static void part_queue_alloc(void)
{
    RAISES(MFAllocateWorkQueue(BAD(DWORD)));
    STRICTER(queue_ok, NULL);
}
static void part_queue_serial(void)
{
    RAISES(MFAllocateSerialWorkQueue(MFASYNC_CALLBACK_QUEUE_STANDARD, BAD(DWORD)));
    STRICTER(queue_ok, NULL);
}
static void part_queue_shared(void)
{
    DWORD q = 0, q2 = 0, task = 0, task2 = 0;
    RAISES(MFLockSharedWorkQueue(BAD(WCHAR), 0, &task, &q));
    STRICTER(queue_ok, NULL);
    RAISES(MFLockSharedWorkQueue(L"Games", 0, BAD(DWORD), &q));
    RAISES(MFLockSharedWorkQueue(L"Games", 0, &task, BAD(DWORD)));
    STRICTER(queue_ok, NULL);
    task = 0;
    CHECK(MFLockSharedWorkQueue(L"Games", 0, &task, &q) == S_OK && q && task, "shared queue %lx task %lu", q, task);
    CHECK(MFLockSharedWorkQueue(L"gameS", 0, &task2, &q2) == S_OK && q2 == q && task2 == task, "the second lock: queue %lx task %lu", q2, task2);
    MFUnlockWorkQueue(q);
    MFUnlockWorkQueue(q);
}
static void part_queue_mmcss(void)
{
    DWORD q = 0, task = 0;
    MFAllocateWorkQueue(&q);
    RAISES(MFGetWorkQueueMMCSSPriority(q, BAD(LONG)));
    STRICTER(queue_ok, NULL);
    RAISES(MFBeginRegisterWorkQueueWithMMCSS(q, BAD(WCHAR), 0, &g_cb.cb, NULL));
    STRICTER(queue_ok, NULL);
    RAISES(MFRegisterPlatformWithMMCSS(BAD(WCHAR), &task, 0));
    STRICTER(queue_ok, NULL);
    CHECK(MFRegisterPlatformWithMMCSS(L"Games", &task, 0) == S_OK && task, "MFRegisterPlatformWithMMCSS");
    RAISES(MFGetWorkQueueMMCSSTaskId(MFASYNC_CALLBACK_QUEUE_STANDARD, BAD(DWORD)));
    STRICTER(queue_ok, NULL);
    MFUnregisterPlatformFromMMCSS();
    MFUnlockWorkQueue(q);
}
static HRESULT timer_ok(void *p)
{
    MFWORKITEM_KEY key = 0;
    (void)p;
    HRESULT hr = MFScheduleWorkItem(&g_cb.cb, NULL, -60000, &key);
    if (hr == S_OK) hr = MFCancelWorkItem(key);
    return hr;
}
static void part_queue_timer(void)
{
    IMFAsyncResult *r = NULL;
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);   /* set */
    MFCreateAsyncResult(NULL, &g_cb.cb, NULL, &r);
    g_cb.calls = 0;
    RAISES(MFScheduleWorkItemEx(r, -1, BAD(MFWORKITEM_KEY)));
    THROUGH(timer_ok, NULL);
    RAISES(MFPutWaitingWorkItem(ev, 0, r, BAD(MFWORKITEM_KEY)));
    THROUGH(timer_ok, NULL);
    Sleep(30);
    CHECK(!g_cb.calls, "an item whose call raised was queued (%ld calls)", g_cb.calls);
    IMFAsyncResult_Release(r);
    CloseHandle(ev);
}
/* (mingw-w64 leaves CALLBACK out of MFPERIODICCALLBACK) */
static HANDLE g_ticked;
static volatile LONG g_sound, g_sound_before = -1;   /* calls of a callback added after it; how many came before its first one */
static void CALLBACK sound(IUnknown *p) { (void)p; InterlockedIncrement(&g_sound); }
static void CALLBACK periodic(IUnknown *p) { (void)p; InterlockedCompareExchange(&g_sound_before, g_sound, -1); InterlockedIncrement(&g_cb.calls); SetEvent(g_ticked); }
static void part_queue_periodic(void)
{
    g_cb.calls = 0;
    g_ticked = CreateEventW(NULL, FALSE, FALSE, NULL);
    RAISES(MFAddPeriodicCallback((MFPERIODICCALLBACK)(void *)periodic, NULL, BAD(DWORD)));
    THROUGH(timer_ok, NULL);
    DWORD key = 0;
    CHECK(MFAddPeriodicCallback((MFPERIODICCALLBACK)(void *)sound, NULL, &key) == S_OK, "MFAddPeriodicCallback");
    CHECK(WaitForSingleObject(g_ticked, 10000) == WAIT_OBJECT_0 && g_cb.calls, "a periodic callback whose call raised does not run");   /* L700 */
    CHECK(g_sound_before >= 0 && g_sound_before < 3, "a periodic callback whose call raised runs late: after %ld calls of one added after it", g_sound_before);
    CHECK(MFRemovePeriodicCallback(key) == S_OK, "MFRemovePeriodicCallback");
}

/* a call that raises keeps nothing: the item, its result, the context of a periodic callback */
typedef struct { IUnknown u; volatile LONG refs; } Ref;
static HRESULT WINAPI ref_qi(IUnknown *u, REFIID iid, void **out)
{
    *out = NULL;
    if (!IsEqualGUID(iid, &IID_IUnknown)) return E_NOINTERFACE;
    InterlockedIncrement(&((Ref *)u)->refs);
    *out = u;
    return S_OK;
}
static ULONG WINAPI ref_add(IUnknown *u) { return InterlockedIncrement(&((Ref *)u)->refs); }
static ULONG WINAPI ref_drop(IUnknown *u) { return InterlockedDecrement(&((Ref *)u)->refs); }
static IUnknownVtbl g_ref_vtbl = { ref_qi, ref_add, ref_drop };
static void part_queue_leaks(void)
{
    static Ref ctx = { { &g_ref_vtbl }, 1 };
    IMFAsyncResult *r = NULL;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ULONG n;
    MFCreateAsyncResult(NULL, &g_cb.cb, NULL, &r);
    RAISES(MFScheduleWorkItemEx(r, -60000, BAD(MFWORKITEM_KEY)));
    IMFAsyncResult_AddRef(r);
    CHECK((n = IMFAsyncResult_Release(r)) == 1, "MFScheduleWorkItemEx keeps %lu references", n - 1);
    RAISES(MFPutWaitingWorkItem(ev, 0, r, BAD(MFWORKITEM_KEY)));
    CHECK((n = IMFAsyncResult_Release(r)) == 0, "MFPutWaitingWorkItem keeps %lu references", n);
    RAISES(MFAddPeriodicCallback((MFPERIODICCALLBACK)(void *)periodic, &ctx.u, BAD(DWORD)));
    CHECK(MFShutdown() == S_OK, "MFShutdown");   /* that callback runs (queue_periodic); its context goes with the platform */
    CHECK(ctx.refs == 1, "MFAddPeriodicCallback keeps %ld references", ctx.refs - 1);
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK, "MFStartup");
    CloseHandle(ev);
}
/* MFShutdown waits for the callbacks that are running: a work item, a periodic callback */
static HRESULT queue_put(void *q) { HRESULT hr = MFPutWorkItem(*(DWORD *)q, &g_cb.cb, NULL); WaitForSingleObject(g_cb.done, 3000); return hr; }
static void CALLBACK periodic_send(IUnknown *p) { send_once(); SetEvent((HANDLE)p); }
static HRESULT periodic_wait(void *ev) { return WaitForSingleObject((HANDLE)ev, 3000) == WAIT_OBJECT_0 ? S_OK : E_FAIL; }
static HRESULT mf_shutdown(void *p) { (void)p; return MFShutdown(); }
static HANDLE g_periodic_done;
static void CALLBACK periodic_once(IUnknown *p) { (void)p; periodic_send((IUnknown *)g_periodic_done); }
static void part_queue_window(void)
{
    DWORD q = 0, key = 0;
    HRESULT hr;
    g_cb.done = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_cb.send = TRUE;
    MFAllocateWorkQueue(&q);
    ANSWERED(queue_put, &q, mf_shutdown, NULL);
    CHECK((hr = MFStartup(MF_VERSION, MFSTARTUP_FULL)) == S_OK, "MFStartup %#lx", hr);
    g_cb.send = FALSE;
    g_periodic_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK((hr = MFAddPeriodicCallback((MFPERIODICCALLBACK)(void *)periodic_once, NULL, &key)) == S_OK, "MFAddPeriodicCallback %#lx", hr);
    ANSWERED(periodic_wait, g_periodic_done, mf_shutdown, NULL);
    CHECK((hr = MFStartup(MF_VERSION, MFSTARTUP_FULL)) == S_OK, "MFStartup %#lx", hr);
}

/* a byte stream over the program's IStream */
static HRESULT bs_read(void *p) { BYTE b[8]; ULONG n; return IMFByteStream_Read((IMFByteStream *)p, b, sizeof b, &n); }
static HRESULT bs_write(void *p) { BYTE b[8] = { 0 }; ULONG n; return IMFByteStream_Write((IMFByteStream *)p, b, sizeof b, &n); }
static void part_stream_raises(void)
{
    Stream st = { { &g_st_vtbl }, FALSE, 4096, 0 };
    IMFByteStream *bs = NULL;
    HRESULT hr = MFCreateMFByteStreamOnStream(&st.s, &bs);
    CHECK(hr == S_OK && bs, "MFCreateMFByteStreamOnStream %#lx", hr);
    st.raise = TRUE;
    RAISES(bs_read(bs));
    st.raise = FALSE;
    CHECK(other_thread(bs_read, bs, &hr) && hr == S_OK, "Read on another thread after an exception: %#lx", hr);
    st.raise = TRUE;
    RAISES(bs_write(bs));
    st.raise = FALSE;
    CHECK(other_thread(bs_write, bs, &hr) && hr == S_OK, "Write on another thread after an exception: %#lx", hr);
    IMFByteStream_Release(bs);
}

static HRESULT file_pos(void *p) { QWORD q; return IMFByteStream_GetCurrentPosition((IMFByteStream *)p, &q); }
static void part_file_stream(void)
{
    IMFByteStream *bs = NULL;
    HRESULT hr = MFCreateTempFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, MF_FILEFLAGS_NONE, &bs);
    BYTE b[16] = { 1 };
    ULONG n = 0;
    QWORD pos = 0;
    CHECK(hr == S_OK && bs, "MFCreateTempFile %#lx", hr);
    if (!bs) return;
    RAISES(IMFByteStream_Seek(bs, msoBegin, 5, 0, BAD(QWORD)));
    THROUGH(file_pos, bs);
    IMFByteStream_SetCurrentPosition(bs, 0);
    CHECK(IMFByteStream_Write(bs, b, sizeof b, &n) == S_OK && n == sizeof b, "Write");
    CHECK(IMFByteStream_GetCurrentPosition(bs, &pos) == S_OK && pos == sizeof b, "position %I64u", pos);
    IMFByteStream_Close(bs);
    IMFByteStream_Release(bs);
}

/* readers of a small wave file */
static void make_wave(BYTE *b, DWORD total)
{
    static const DWORD h[] = { 0x46464952, 0, 0x45564157, 0x20746d66, 16, 0x00020001, 44100, 176400, 0x00100004, 0x61746164, 0 };
    memset(b, 0, total);
    memcpy(b, h, sizeof h);
    *(DWORD *)(b + 4) = total - 8;
    *(DWORD *)(b + 40) = total - 44;
}
static HRESULT reader_type(void *p)
{
    IMFMediaType *t = NULL;
    HRESULT hr = IMFSourceReader_GetCurrentMediaType((IMFSourceReader *)p, 0, &t);
    if (t) IMFMediaType_Release(t);
    return hr;
}
static void part_reader(void)
{
    static BYTE wav[44 + 44100];
    IMFByteStream *bs = NULL;
    IMFSourceReader *r = NULL;
    IMFSample *s = NULL;
    DWORD idx = 0, fl = 0;
    LONGLONG ts = 0;
    HRESULT hr;
    make_wave(wav, sizeof wav);
    IStream *mem = SHCreateMemStream(wav, sizeof wav);
    MFCreateMFByteStreamOnStream(mem, &bs);
    hr = MFCreateSourceReaderFromByteStream(bs, NULL, &r);
    CHECK(hr == S_OK && r, "MFCreateSourceReaderFromByteStream %#lx", hr);
    if (!r) return;
    RAISES(IMFSourceReader_GetStreamSelection(r, 0, BAD(BOOL)));   /* L773, L851 */
    THROUGH(reader_type, r);
    CHECK(IMFSourceReader_GetNativeMediaType(r, 0, 0, BAD(IMFMediaType *)) == E_POINTER, "a bad pointer");
    CHECK(IMFSourceReader_GetCurrentMediaType(r, 0, BAD(IMFMediaType *)) == E_POINTER, "a bad pointer");
    THROUGH(reader_type, r);
    RAISES(IMFSourceReader_ReadSample(r, 0, 0, BAD(DWORD), &fl, &ts, &s));
    THROUGH(reader_type, r);
    RAISES(IMFSourceReader_ReadSample(r, 0, 0, &idx, &fl, &ts, BAD(IMFSample *)));
    THROUGH(reader_type, r);
    hr = IMFSourceReader_ReadSample(r, 0, 0, &idx, &fl, &ts, &s);
    CHECK(hr == S_OK && s, "ReadSample %#lx flags %#lx", hr, fl);
    if (s) IMFSample_Release(s);
    IMFSourceReader_Release(r);
    IMFByteStream_Release(bs);
    IStream_Release(mem);
}

static HRESULT read_one(void *p);
/* the byte stream raises after the reader was made */
static void part_reader_raises(void)
{
    static BYTE head[44];
    static Stream st = { { &g_st_vtbl }, FALSE, 3000044, 0, head, 0 };
    IMFByteStream *bs = NULL;
    IMFSourceReader *r = NULL;
    volatile int raised = 0;
    DWORD idx, fl;
    LONGLONG ts;
    HRESULT hr;
    make_wave(head, 44);
    *(DWORD *)(head + 4) = 3000036;
    *(DWORD *)(head + 40) = 3000000;
    MFCreateMFByteStreamOnStream(&st.s, &bs);
    hr = MFCreateSourceReaderFromByteStream(bs, NULL, &r);
    CHECK(hr == S_OK && r, "MFCreateSourceReaderFromByteStream %#lx", hr);
    if (!r) return;
    st.raise = TRUE;
    for (volatile int i = 0; i < 2000 && !raised; i++) {
        IMFSample *s = NULL;
        t_armed = 1;
        if (!setjmp(t_jmp)) { IMFSourceReader_ReadSample(r, 0, 0, &idx, &fl, &ts, &s); t_armed = 0; } else raised = 1;
        if (!raised && s) IMFSample_Release(s);
    }
    CHECK(raised, "ReadSample did not read the byte stream");
    st.raise = FALSE;
    THROUGH(reader_type, r);
    THROUGH(read_one, r);
    IMFSourceReader_Release(r);
    IMFByteStream_Release(bs);
}

/* Pause and Stop of a media source, whose events ask the program's callback for its work queue */
static HRESULT source_caps(void *p) { DWORD c; return IMFMediaSource_GetCharacteristics((IMFMediaSource *)p, &c); }
static void source_events(BOOL stop)
{
    static BYTE wav[44 + 176400];
    IMFByteStream *bs = NULL;
    IMFSourceResolver *res = NULL;
    IMFMediaSource *src = NULL;
    IMFPresentationDescriptor *pd = NULL;
    IMFMediaEvent *e;
    IUnknown *obj = NULL;
    MF_OBJECT_TYPE type;
    MediaEventType got = MEUnknown;
    PROPVARIANT v = { 0 };
    HRESULT hr;
    make_wave(wav, sizeof wav);
    IStream *mem = SHCreateMemStream(wav, sizeof wav);
    MFCreateMFByteStreamOnStream(mem, &bs);
    MFCreateSourceResolver(&res);
    hr = IMFSourceResolver_CreateObjectFromByteStream(res, bs, L"a.wav", MF_RESOLUTION_MEDIASOURCE, NULL, &type, &obj);
    CHECK(hr == S_OK && obj, "CreateObjectFromByteStream %#lx", hr);
    if (!obj) return;
    IUnknown_QueryInterface(obj, &IID_IMFMediaSource, (void **)&src);
    IMFMediaSource_CreatePresentationDescriptor(src, &pd);
    CHECK((hr = IMFMediaSource_Start(src, pd, NULL, &v)) == S_OK, "Start %#lx", hr);
    while (IMFMediaSource_GetEvent(src, MF_EVENT_FLAG_NO_WAIT, &e) == S_OK) { IMFMediaEvent_GetType(e, &got); IMFMediaEvent_Release(e); }
    CHECK(got == MESourceStarted, "last event %lu", got);
    CHECK((hr = IMFMediaSource_BeginGetEvent(src, &g_cb.cb, NULL)) == S_OK, "BeginGetEvent %#lx", hr);
    g_cb.raise = 1;
    if (stop) RAISES(IMFMediaSource_Stop(src)); else RAISES(IMFMediaSource_Pause(src));
    g_cb.raise = 0;
    THROUGH(source_caps, src);
}
static void part_source_pause_raises(void) { source_events(FALSE); }
static void part_source_stop_raises(void) { source_events(TRUE); }

/* the program's media source, which raises in Start */
typedef struct { IMFMediaSource s; volatile LONG raise; LONG starts; IMFMediaEventQueue *q; BOOL send; LONGLONG pos; } Source;
static HRESULT WINAPI src_qi(IMFMediaSource *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFMediaEventGenerator) || IsEqualGUID(iid, &IID_IMFMediaSource)) { *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
#define SRCQ(s) (((Source *)(s))->q)
static HRESULT WINAPI src_getevent(IMFMediaSource *s, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(SRCQ(s), f, e); }
static HRESULT WINAPI src_begin(IMFMediaSource *s, IMFAsyncCallback *c, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(SRCQ(s), c, st); }
static HRESULT WINAPI src_end(IMFMediaSource *s, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(SRCQ(s), r, e); }
static HRESULT WINAPI src_queue(IMFMediaSource *s, MediaEventType t, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(SRCQ(s), t, g, hr, v); }
static HRESULT WINAPI src_caps(IMFMediaSource *s, DWORD *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI src_pd(IMFMediaSource *s, IMFPresentationDescriptor **out)
{
    IMFMediaType *t = NULL;
    IMFStreamDescriptor *sd = NULL;
    (void)s;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);
    MFCreateStreamDescriptor(0, 1, &t, &sd);
    HRESULT hr = MFCreatePresentationDescriptor(1, &sd, out);
    if (hr == S_OK) IMFPresentationDescriptor_SelectStream(*out, 0);
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(t);
    return hr;
}
static HRESULT WINAPI src_start(IMFMediaSource *s, IMFPresentationDescriptor *pd, const GUID *f, const PROPVARIANT *v)
{
    Source *m = (Source *)s;
    (void)pd; (void)f;
    InterlockedIncrement(&m->starts);
    m->pos = v && v->vt == VT_I8 ? v->hVal.QuadPart : -1;
    if (m->send) send_once();
    if (m->raise) *(volatile BYTE *)g_bad = 1;
    return MF_E_INVALIDREQUEST;
}
static HRESULT WINAPI src_ok(IMFMediaSource *s) { (void)s; return S_OK; }
static IMFMediaSourceVtbl g_src_vtbl = { src_qi, (void *)one_ref, (void *)one_ref, src_getevent, src_begin, src_end, src_queue,
                                         src_caps, src_pd, src_start, src_ok, src_ok, src_ok };
static HRESULT read_one(void *p)
{
    DWORD idx, fl;
    LONGLONG ts;
    IMFSample *s = NULL;
    return IMFSourceReader_ReadSample((IMFSourceReader *)p, 0, 0, &idx, &fl, &ts, &s);
}
static void part_source_raises(void)
{
    static Source src = { { &g_src_vtbl }, 1, 0, NULL };
    IMFSourceReader *r = NULL;
    HRESULT hr;
    MFCreateEventQueue(&src.q);
    hr = MFCreateSourceReaderFromMediaSource(&src.s, NULL, &r);
    CHECK(hr == S_OK && r, "MFCreateSourceReaderFromMediaSource %#lx", hr);
    if (!r) return;
    RAISES(IMFSourceReader_GetStreamSelection(r, 0, BAD(BOOL)));   /* L773, L851 */
    THROUGH(reader_type, r);
    RAISES(read_one(r));
    src.raise = 0;
    CHECK(src.starts == 1, "%ld starts", src.starts);
    CHECK(other_thread(read_one, r, &hr), "ReadSample hangs after the source raised in Start");
    CHECK(src.starts == 2, "%ld starts after the second ReadSample (%#lx)", src.starts, hr);
}

/* the position of a start that raised or failed is not lost; a ReadSample that waits for another one's start */
static void part_source_position(void)
{
    static Source src = { { &g_src_vtbl }, 0, 0, NULL, FALSE, 0 };
    IMFSourceReader *r = NULL;
    static const GUID no_format;
    PROPVARIANT v = { 0 };
    HRESULT hr;
    MFCreateEventQueue(&src.q);
    hr = MFCreateSourceReaderFromMediaSource(&src.s, NULL, &r);
    CHECK(hr == S_OK && r, "MFCreateSourceReaderFromMediaSource %#lx", hr);
    if (!r) return;
    v.vt = VT_I8;
    v.hVal.QuadPart = 12345;
    CHECK((hr = IMFSourceReader_SetCurrentPosition(r, &no_format, &v)) == S_OK, "SetCurrentPosition %#lx", hr);
    read_one(r);
    CHECK(src.starts == 1 && src.pos == 12345, "start %ld from %I64d", src.starts, src.pos);
    src.raise = 1;
    src.pos = 0;
    RAISES(read_one(r));
    CHECK(src.starts == 2 && src.pos == 12345, "start %ld, after one that failed, from %I64d", src.starts, src.pos);
    src.raise = 0;
    src.pos = 0;
    read_one(r);
    CHECK(src.starts == 3 && src.pos == 12345, "start %ld, after one that raised, from %I64d", src.starts, src.pos);
}
static void part_source_window(void)
{
    static Source src = { { &g_src_vtbl }, 0, 0, NULL, TRUE, 0 };
    IMFSourceReader *r = NULL;
    HRESULT hr;
    MFCreateEventQueue(&src.q);
    hr = MFCreateSourceReaderFromMediaSource(&src.s, NULL, &r);
    CHECK(hr == S_OK && r, "MFCreateSourceReaderFromMediaSource %#lx", hr);
    /* Windows 11 (sweep170 q1440.wait.IMFSourceReader_ReadSample.slow_stream, RUN16-ANSWERS.md N): sent=0 */
    if (r) NOT_ANSWERED(read_one, r, read_one, r);
}

/* a byte stream handler of the program, whose work ends on another thread */
typedef struct ByteHandler { const struct ByteHandlerVtbl *v; } ByteHandler;   /* (not in mingw-w64's headers) */
static HRESULT WINAPI bh_qi(ByteHandler *h, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_IMFByteStreamHandler)) { *out = h; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static DWORD WINAPI bh_work(void *p)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    send_once();
    MFInvokeCallback((IMFAsyncResult *)p);
    IMFAsyncResult_Release((IMFAsyncResult *)p);
    return 0;
}
static HRESULT WINAPI bh_begin(ByteHandler *h, IMFByteStream *bs, LPCWSTR url, DWORD fl, IPropertyStore *ps, IUnknown **cancel, IMFAsyncCallback *cb, IUnknown *state)
{
    IMFAsyncResult *r = NULL;
    (void)h; (void)bs; (void)url; (void)fl; (void)ps;
    if (cancel) *cancel = NULL;
    HRESULT hr = MFCreateAsyncResult(NULL, cb, state, &r);
    if (hr == S_OK) CloseHandle(CreateThread(NULL, 0, bh_work, r, 0, NULL));
    return hr;
}
static HRESULT WINAPI bh_end(ByteHandler *h, IMFAsyncResult *r, MF_OBJECT_TYPE *type, IUnknown **obj)
{
    (void)h; (void)r;
    *type = MF_OBJECT_MEDIASOURCE;
    *obj = NULL;
    return MF_E_INVALIDREQUEST;
}
static HRESULT WINAPI bh_cancel(ByteHandler *h, IUnknown *c) { (void)h; (void)c; return S_OK; }
static HRESULT WINAPI bh_max(ByteHandler *h, QWORD *n) { (void)h; *n = 16; return S_OK; }
typedef struct ByteHandlerVtbl {
    HRESULT (WINAPI *qi)(ByteHandler *, REFIID, void **);
    void *addref, *release;
    HRESULT (WINAPI *begin)(ByteHandler *, IMFByteStream *, LPCWSTR, DWORD, IPropertyStore *, IUnknown **, IMFAsyncCallback *, IUnknown *);
    HRESULT (WINAPI *end)(ByteHandler *, IMFAsyncResult *, MF_OBJECT_TYPE *, IUnknown **);
    HRESULT (WINAPI *cancel)(ByteHandler *, IUnknown *);
    HRESULT (WINAPI *max)(ByteHandler *, QWORD *);
} ByteHandlerVtbl;
static const ByteHandlerVtbl g_bh_vtbl = { bh_qi, (void *)one_ref, (void *)one_ref, bh_begin, bh_end, bh_cancel, bh_max };
static ByteHandler g_handler = { &g_bh_vtbl };
static HRESULT WINAPI ac_qi(IMFActivate *a, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFAttributes) || IsEqualGUID(iid, &IID_IMFActivate)) { *out = a; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI ac_activate(IMFActivate *a, REFIID iid, void **out) { (void)a; return bh_qi(&g_handler, iid, out); }
static IMFActivateVtbl g_ac_vtbl = { .QueryInterface = ac_qi, .AddRef = (void *)one_ref, .Release = (void *)one_ref, .ActivateObject = ac_activate };
static IMFActivate g_activate = { &g_ac_vtbl };
static HRESULT resolve(void *p)
{
    IMFSourceResolver *res = NULL;
    MF_OBJECT_TYPE type;
    IUnknown *obj = NULL;
    MFCreateSourceResolver(&res);
    HRESULT hr = IMFSourceResolver_CreateObjectFromByteStream(res, (IMFByteStream *)p, L"a.tt1440", MF_RESOLUTION_MEDIASOURCE, NULL, &type, &obj);
    if (obj) IUnknown_Release(obj);
    IMFSourceResolver_Release(res);
    return hr;
}
static HRESULT resolve_on_window(void *p)
{
    g_hwnd = answer_window();
    g_answered = 0;
    g_send = 1;
    HRESULT hr = resolve(p);
    DestroyWindow(g_hwnd);
    return hr;
}
static void part_resolver_window(void)
{
    static Stream st = { { &g_st_vtbl }, FALSE, 4096, 0, NULL, 0 };
    IMFByteStream *bs = NULL;
    HRESULT hr;
    MFCreateMFByteStreamOnStream(&st.s, &bs);
    CHECK((hr = MFRegisterLocalByteStreamHandler(L".tt1440", L"video/tt1440", &g_activate)) == S_OK, "MFRegisterLocalByteStreamHandler %#lx", hr);
    /* Windows 11 (sweep170 q1440.wait.IMFSourceResolver_CreateObjectFromByteStream.slow_stream, RUN16-ANSWERS.md N): sent=0 */
    g_send_timeout = 150;
    CHECK(other_thread(resolve_on_window, bs, &hr), "the resolver hangs while the program's handler sends a message to that thread");
    g_send_timeout = 0;
    CHECK(g_answered == 0, "%ld answers (want 0)", g_answered);
}

/* ---- the sample grabber sink ---- */
typedef struct { IMFSampleGrabberSinkCallback cb; volatile LONG raise, samples; BOOL send; } GrabCb;
static HRESULT WINAPI gc_qi(IMFSampleGrabberSinkCallback *c, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFClockStateSink) || IsEqualGUID(iid, &IID_IMFSampleGrabberSinkCallback)) { *out = c; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI gc_start(IMFSampleGrabberSinkCallback *c, MFTIME a, LONGLONG b) { (void)c; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI gc_time(IMFSampleGrabberSinkCallback *c, MFTIME a) { (void)c; (void)a; return S_OK; }
static HRESULT WINAPI gc_rate(IMFSampleGrabberSinkCallback *c, MFTIME a, float r) { (void)c; (void)a; (void)r; return S_OK; }
static HRESULT WINAPI gc_clock(IMFSampleGrabberSinkCallback *c, IMFPresentationClock *k) { (void)c; (void)k; return S_OK; }
static HRESULT WINAPI gc_sample(IMFSampleGrabberSinkCallback *c, REFGUID m, DWORD f, LONGLONG t, LONGLONG d, const BYTE *p, DWORD n)
{
    GrabCb *g = (GrabCb *)c;
    (void)m; (void)f; (void)t; (void)d; (void)p; (void)n;
    InterlockedIncrement(&g->samples);
    if (g->send) send_once();
    if (g->raise) *(volatile BYTE *)g_bad = 1;
    return S_OK;
}
static HRESULT WINAPI gc_shutdown(IMFSampleGrabberSinkCallback *c) { (void)c; return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl g_gc_vtbl = { gc_qi, (void *)one_ref, (void *)one_ref, gc_start, gc_time, gc_time, gc_time, gc_rate, gc_clock, gc_sample, gc_shutdown };
static GrabCb g_grab = { { &g_gc_vtbl }, 0, 0, FALSE };

static IMFMediaSink *make_grabber(IMFStreamSink **stream, IMFClockStateSink **clk)
{
    IMFMediaType *t = NULL;
    IMFActivate *act = NULL;
    IMFMediaSink *sink = NULL;
    HRESULT hr;
    *stream = NULL; *clk = NULL;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    MFCreateSampleGrabberSinkActivate(t, &g_grab.cb, &act);
    IMFActivate_SetUINT32(act, &MF_SAMPLEGRABBERSINK_IGNORE_CLOCK, TRUE);
    hr = IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink);
    CHECK(hr == S_OK && sink, "ActivateObject %#lx", hr);
    IMFMediaSink_GetStreamSinkByIndex(sink, 0, stream);
    IMFMediaSink_QueryInterface(sink, &IID_IMFClockStateSink, (void **)clk);
    CHECK(*stream && *clk, "stream sink, clock state sink");
    IMFActivate_Release(act);
    IMFMediaType_Release(t);
    return sink;
}
static IMFSample *make_sample(DWORD len)
{
    IMFSample *s = NULL;
    IMFMediaBuffer *b = NULL;
    MFCreateSample(&s);
    MFCreateMemoryBuffer(len, &b);
    IMFMediaBuffer_SetCurrentLength(b, len);
    IMFSample_AddBuffer(s, b);
    IMFSample_SetSampleTime(s, 0);
    IMFSample_SetSampleDuration(s, 100000);
    IMFMediaBuffer_Release(b);
    return s;
}
static HRESULT sink_shutdown(void *p) { return IMFMediaSink_Shutdown((IMFMediaSink *)p); }
static HRESULT sink_count(void *p) { DWORD n; return IMFMediaSink_GetStreamSinkCount((IMFMediaSink *)p, &n); }
static HRESULT place_marker(void *p) { return IMFStreamSink_PlaceMarker((IMFStreamSink *)p, MFSTREAMSINK_MARKER_DEFAULT, NULL, NULL); }

static void part_grabber_sink_raises(void)
{
    IMFStreamSink *ss;
    IMFClockStateSink *clk;
    IMFMediaSink *sink = make_grabber(&ss, &clk);
    IMFSample *s = make_sample(64);
    HRESULT hr;
    CHECK(IMFClockStateSink_OnClockStart(clk, 0, 0) == S_OK, "OnClockStart");
    g_grab.raise = 1;
    RAISES(IMFStreamSink_ProcessSample(ss, s));
    g_grab.raise = 0;
    CHECK((hr = IMFStreamSink_ProcessSample(ss, s)) == S_OK && g_grab.samples == 2, "ProcessSample after an exception: %#lx, %ld samples", hr, g_grab.samples);
    CHECK(other_thread(sink_shutdown, sink, &hr) && hr == S_OK, "Shutdown after a raising callback: %#lx", hr);
    IMFSample_Release(s);
    IMFStreamSink_Release(ss);
    IMFClockStateSink_Release(clk);
    IMFMediaSink_Release(sink);
}
static HRESULT process_sample(void *p) { void **a = p; return IMFStreamSink_ProcessSample((IMFStreamSink *)a[0], (IMFSample *)a[1]); }
static void part_grabber_sink_window(void)
{
    IMFStreamSink *ss;
    IMFClockStateSink *clk;
    IMFMediaSink *sink = make_grabber(&ss, &clk);
    void *arg[2] = { ss, make_sample(64) };
    CHECK(IMFClockStateSink_OnClockStart(clk, 0, 0) == S_OK, "OnClockStart");
    g_grab.send = TRUE;
    /* Windows 11 (sweep170 q1440.wait.IMFMediaSink_Shutdown.sample_grabber_slow_OnShutdown, RUN16-ANSWERS.md N): sent=0 */
    NOT_ANSWERED(process_sample, arg, sink_shutdown, sink);
    g_grab.send = FALSE;
}
/* a sink's event asks the program's callback for its work queue */
static void part_sink_events(void)
{
    IMFStreamSink *ss;
    IMFClockStateSink *clk;
    IMFMediaSink *sink = make_grabber(&ss, &clk);
    HRESULT hr;
    g_cb.done = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK((hr = IMFStreamSink_BeginGetEvent(ss, &g_cb.cb, NULL)) == S_OK, "BeginGetEvent %#lx", hr);
    g_cb.raise = 1;
    RAISES(place_marker(ss));
    g_cb.raise = 0;
    THROUGH(sink_count, sink);
    IMFStreamSink_Release(ss);
    IMFClockStateSink_Release(clk);
    IMFMediaSink_Shutdown(sink);
    IMFMediaSink_Release(sink);
}
static void part_sink_events_reenter(void)
{
    IMFStreamSink *ss;
    IMFClockStateSink *clk;
    IMFMediaSink *sink = make_grabber(&ss, &clk);
    HRESULT hr;
    g_cb.done = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_cb.ask = sink;
    CHECK((hr = IMFStreamSink_BeginGetEvent(ss, &g_cb.cb, NULL)) == S_OK, "BeginGetEvent %#lx", hr);
    CHECK(other_thread(place_marker, ss, &hr) && hr == S_OK, "PlaceMarker with a callback that calls the sink: %#lx", hr);
    CHECK(WaitForSingleObject(g_cb.done, 3000) == WAIT_OBJECT_0, "the event did not come");
    g_cb.ask = NULL;
    IMFStreamSink_Release(ss);
    IMFClockStateSink_Release(clk);
    IMFMediaSink_Shutdown(sink);
    IMFMediaSink_Release(sink);
}

/* a file sink over the program's stream */
static void part_file_sink_raises(void)
{
    static Stream st = { { &g_st_vtbl }, FALSE, 0, 0 };
    IMFByteStream *bs = NULL;
    IMFMediaSink *sink = NULL;
    IMFStreamSink *ss = NULL;
    IMFClockStateSink *clk = NULL;
    IMFSample *s = make_sample(64);
    HRESULT hr;
    MFCreateMFByteStreamOnStream(&st.s, &bs);
    hr = MFCreateMP3MediaSink(bs, &sink);
    CHECK(hr == S_OK && sink, "MFCreateMP3MediaSink %#lx", hr);
    if (!sink) return;
    IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss);
    IMFMediaSink_QueryInterface(sink, &IID_IMFClockStateSink, (void **)&clk);
    IMFMediaTypeHandler *th = NULL;
    IMFMediaType *t = NULL;
    IMFStreamSink_GetMediaTypeHandler(ss, &th);
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, &MFAudioFormat_MP3);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
    hr = IMFMediaTypeHandler_SetCurrentMediaType(th, t);
    CHECK(hr == S_OK, "SetCurrentMediaType %#lx", hr);
    CHECK(IMFClockStateSink_OnClockStart(clk, 0, 0) == S_OK, "OnClockStart");
    st.raise = TRUE;
    RAISES(IMFStreamSink_ProcessSample(ss, s));   /* (L1005: Windows returns S_OK, it does not write in this call; Titania does, open) */
    st.raise = FALSE;
    CHECK(other_thread(sink_shutdown, sink, &hr) && hr == S_OK, "Shutdown after a raising byte stream: %#lx", hr);
    IMFMediaType_Release(t);
    IMFMediaTypeHandler_Release(th);
    IMFSample_Release(s);
    IMFClockStateSink_Release(clk);
    IMFStreamSink_Release(ss);
    IMFMediaSink_Release(sink);
    IMFByteStream_Release(bs);
}

/* the same sink: what a write that raised leaves behind, and calls that wait for a write */
static IMFMediaSink *make_mp3_sink(Stream *st, IMFByteStream **bs, IMFStreamSink **ss)
{
    IMFMediaSink *sink = NULL;
    IMFMediaTypeHandler *th = NULL;
    IMFMediaType *t = NULL;
    IMFClockStateSink *clk = NULL;
    MFCreateMFByteStreamOnStream(&st->s, bs);
    HRESULT hr = MFCreateMP3MediaSink(*bs, &sink);
    CHECK(hr == S_OK && sink, "MFCreateMP3MediaSink %#lx", hr);
    IMFMediaSink_GetStreamSinkByIndex(sink, 0, ss);
    IMFMediaSink_QueryInterface(sink, &IID_IMFClockStateSink, (void **)&clk);
    IMFStreamSink_GetMediaTypeHandler(*ss, &th);
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, &MFAudioFormat_MP3);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
    CHECK((hr = IMFMediaTypeHandler_SetCurrentMediaType(th, t)) == S_OK, "SetCurrentMediaType %#lx", hr);
    CHECK((hr = IMFClockStateSink_OnClockStart(clk, 0, 0)) == S_OK, "OnClockStart %#lx", hr);
    IMFMediaType_Release(t);
    IMFMediaTypeHandler_Release(th);
    IMFClockStateSink_Release(clk);
    return sink;
}
static void part_file_sink_leaks(void)
{
    static Stream st = { { &g_st_vtbl }, FALSE, 0, 0, NULL, 0 };
    IMFByteStream *bs = NULL;
    IMFStreamSink *ss = NULL;
    IMFMediaSink *sink = make_mp3_sink(&st, &bs, &ss);
    IMFSample *s = make_sample(64);
    st.raise = TRUE;
    RAISES(IMFStreamSink_ProcessSample(ss, s));
    st.raise = FALSE;
    IMFMediaSink_Shutdown(sink);
    IMFSample_Release(s);
    IMFStreamSink_Release(ss);
    IMFMediaSink_Release(sink);
    IMFByteStream_Release(bs);
    CHECK(st.refs == 0, "the byte stream lives after a write that raised: %ld references to its IStream", st.refs);
}
static HRESULT begin_finalize(void *p)
{
    IMFFinalizableMediaSink *f = NULL;
    IMFMediaSink_QueryInterface((IMFMediaSink *)p, &IID_IMFFinalizableMediaSink, (void **)&f);
    HRESULT hr = IMFFinalizableMediaSink_BeginFinalize(f, &g_cb.cb, NULL);
    IMFFinalizableMediaSink_Release(f);
    return hr;
}
static void part_file_sink_window(void)
{
    g_cb.done = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int i = 0; i < 3; i++) {
        static Stream st[3] = { { { &g_st_vtbl }, FALSE, 0, 0, NULL, 0 }, { { &g_st_vtbl }, FALSE, 0, 0, NULL, 0 }, { { &g_st_vtbl }, FALSE, 0, 0, NULL, 0 } };
        IMFByteStream *bs = NULL;
        IMFStreamSink *ss = NULL;
        IMFMediaSink *sink = make_mp3_sink(&st[i], &bs, &ss);
        static void *arg[2];
        arg[0] = ss; arg[1] = make_sample(64);
        /* Windows 11 (sweep171 q1440.wait.IMFMediaSink_Shutdown.*.while_the_stream_writes, IMFSinkWriter_{WriteSample,Finalize}): sent=0 */
        if (i == 0) NOT_ANSWERED(process_sample, arg, sink_shutdown, sink);
        else if (i == 1) NOT_ANSWERED(process_sample, arg, process_sample, arg);
        else NOT_ANSWERED(process_sample, arg, begin_finalize, sink);
    }
}

/* the last Release of a sink is its end: the program's media type is free when it returns, not a moment later */
static void part_sink_last_release(void)
{
    int late = 0;
    for (int i = 0; i < 3000; i++) {
        IMFActivate *act = NULL;
        IMFMediaSink *sink = NULL;
        IMFMediaType *mt = NULL;
        MFCreateMediaType(&mt);
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        MFCreateSampleGrabberSinkActivate(mt, &g_grab.cb, &act);
        if (act) IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink);
        if (sink) { IMFMediaSink_Shutdown(sink); IMFMediaSink_Release(sink); }
        else CHECK(FALSE, "no sink");
        if (act) { IMFActivate_ShutdownObject(act); IMFActivate_Release(act); }
        late += IMFMediaType_Release(mt) != 0;
    }
    CHECK(!late, "%d of 3000 sinks lived on after their last Release", late);
}

/* the same for a presentation clock with the program's time source */
typedef struct { IMFPresentationTimeSource t; volatile LONG refs; volatile LONG polls; HANDLE polled; } TimeSource;
static HRESULT WINAPI ts_qi(IMFPresentationTimeSource *t, REFIID iid, void **out)
{
    if (!IsEqualGUID(iid, &IID_IUnknown) && !IsEqualGUID(iid, &IID_IMFClock) && !IsEqualGUID(iid, &IID_IMFPresentationTimeSource)) { *out = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&((TimeSource *)t)->refs);
    *out = t;
    return S_OK;
}
static ULONG WINAPI ts_addref(IMFPresentationTimeSource *t) { return InterlockedIncrement(&((TimeSource *)t)->refs); }
static ULONG WINAPI ts_release(IMFPresentationTimeSource *t) { return InterlockedDecrement(&((TimeSource *)t)->refs); }
static HRESULT WINAPI ts_caps(IMFPresentationTimeSource *t, DWORD *c) { (void)t; *c = MFCLOCK_CHARACTERISTICS_FLAG_FREQUENCY_10MHZ; return S_OK; }
static HRESULT WINAPI ts_time(IMFPresentationTimeSource *t, DWORD r, LONGLONG *c, MFTIME *sys)
{
    TimeSource *s = (TimeSource *)t;
    (void)r;
    InterlockedIncrement(&s->polls);
    if (s->polled) SetEvent(s->polled);
    *c = *sys = 0;
    return S_OK;
}
static HRESULT WINAPI ts_key(IMFPresentationTimeSource *t, DWORD *k) { (void)t; *k = 0; return S_OK; }
static HRESULT WINAPI ts_state(IMFPresentationTimeSource *t, DWORD r, MFCLOCK_STATE *s) { (void)t; (void)r; *s = MFCLOCK_STATE_RUNNING; return S_OK; }
static HRESULT WINAPI ts_props(IMFPresentationTimeSource *t, MFCLOCK_PROPERTIES *p) { (void)t; memset(p, 0, sizeof *p); p->qwClockFrequency = 10000000; return S_OK; }
static HRESULT WINAPI ts_under(IMFPresentationTimeSource *t, IMFClock **c) { (void)t; *c = NULL; return E_NOINTERFACE; }
static IMFPresentationTimeSourceVtbl g_ts_vtbl = { ts_qi, ts_addref, ts_release, ts_caps, ts_time, ts_key, ts_state, ts_props, ts_under };
static void part_clock_last_release(void)
{
    static TimeSource src = { { &g_ts_vtbl }, 0, 0, NULL };
    static Callback tcb = { { &g_cb_vtbl }, 0, 0, NULL, NULL, FALSE };
    int late = 0;
    src.polls = 0;
    src.polled = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 3000; i++) {
        IMFPresentationClock *c = NULL;
        IMFTimer *tmr = NULL;
        MFCreatePresentationClock(&c);
        HRESULT hr = c ? IMFPresentationClock_SetTimeSource(c, &src.t) : E_FAIL;
        if (hr == S_OK) hr = IMFPresentationClock_Start(c, 0);
        if (hr == S_OK) hr = IMFPresentationClock_QueryInterface(c, &IID_IMFTimer, (void **)&tmr);
        if (hr == S_OK) hr = IMFTimer_SetTimer(tmr, 0, 100000000LL, &tcb.cb, NULL, NULL);
        if (tmr) IMFTimer_Release(tmr);
        if (hr != S_OK) CHECK(FALSE, "clock: %#lx", hr);
        if (i == 0 && src.polled) CHECK(WaitForSingleObject(src.polled, 5000) == WAIT_OBJECT_0, "poll_proc did not poll time source");
        else if ((i & 63) == 0) SwitchToThread();
        if (c) IMFPresentationClock_Release(c);
        if (src.refs) { late++; Sleep(1); }
    }
    if (src.polled) { CloseHandle(src.polled); src.polled = NULL; }
    CHECK(src.polls > 0, "poll_proc never polled time source");
    CHECK(!late, "%d of 3000 clocks lived on after their last Release", late);
}

/* ---- the audio renderer: its state and its clock change together ---- */
typedef struct { IMFMediaSink *sink; IMFStreamSink *ss; IMFPresentationClock *clock; UINT32 rate, align; } Audio;
/* a buffer of silence that reports Unlock (the presenter has rendered it) and runs `gone` at its last Release */
typedef struct { IMFMediaBuffer b; volatile LONG refs; DWORD len; HANDLE rendered; void (*gone)(void); } Silence;
static BYTE g_silence[2 * 48000 * 8];
static Audio g_audio;
static Silence g_next;
static HRESULT WINAPI sl_qi(IMFMediaBuffer *b, REFIID iid, void **out)
{
    if (!IsEqualGUID(iid, &IID_IUnknown) && !IsEqualGUID(iid, &IID_IMFMediaBuffer)) { *out = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&((Silence *)b)->refs);
    *out = b;
    return S_OK;
}
static ULONG WINAPI sl_addref(IMFMediaBuffer *b) { return InterlockedIncrement(&((Silence *)b)->refs); }
static ULONG WINAPI sl_release(IMFMediaBuffer *b)
{
    ULONG n = InterlockedDecrement(&((Silence *)b)->refs);
    if (!n && ((Silence *)b)->gone) ((Silence *)b)->gone();
    return n;
}
static HRESULT WINAPI sl_lock(IMFMediaBuffer *b, BYTE **p, DWORD *max, DWORD *len)
{
    Silence *s = (Silence *)b;
    *p = g_silence;
    if (max) *max = s->len;
    if (len) *len = s->len;
    return S_OK;
}
static HRESULT WINAPI sl_unlock(IMFMediaBuffer *b) { if (((Silence *)b)->rendered) SetEvent(((Silence *)b)->rendered); return S_OK; }
static HRESULT WINAPI sl_len(IMFMediaBuffer *b, DWORD *n) { *n = ((Silence *)b)->len; return S_OK; }
static HRESULT WINAPI sl_setlen(IMFMediaBuffer *b, DWORD n) { (void)b; (void)n; return E_NOTIMPL; }
static IMFMediaBufferVtbl g_sl_vtbl = { sl_qi, sl_addref, sl_release, sl_lock, sl_unlock, sl_len, sl_setlen, sl_len };

static void audio_sample(Silence *b, int at_ms, int ms)
{
    IMFSample *s = NULL;
    b->b.lpVtbl = &g_sl_vtbl;
    b->refs = 1;
    b->len = g_audio.rate / 1000 * ms * g_audio.align;
    MFCreateSample(&s);
    IMFSample_AddBuffer(s, &b->b);
    IMFMediaBuffer_Release(&b->b);
    IMFSample_SetSampleTime(s, at_ms * 10000LL);
    IMFSample_SetSampleDuration(s, ms * 10000LL);
    HRESULT hr = IMFStreamSink_ProcessSample(g_audio.ss, s);
    CHECK(hr == S_OK, "ProcessSample(%d ms) %#lx", at_ms, hr);
    IMFSample_Release(s);
}
static BOOL audio_open(void)
{
    IMFMediaTypeHandler *h = NULL;
    IMFMediaType *mt = NULL;
    IMFPresentationTimeSource *ts = NULL;
    memset(&g_audio, 0, sizeof g_audio);
    HRESULT hr = MFCreateAudioRenderer(NULL, &g_audio.sink);
    CHECK(hr == S_OK && g_audio.sink, "MFCreateAudioRenderer %#lx", hr);
    if (!g_audio.sink) return FALSE;
    IMFMediaSink_GetStreamSinkByIndex(g_audio.sink, 0, &g_audio.ss);
    IMFStreamSink_GetMediaTypeHandler(g_audio.ss, &h);
    IMFMediaTypeHandler_GetMediaTypeByIndex(h, 0, &mt);
    hr = IMFMediaTypeHandler_SetCurrentMediaType(h, mt);
    CHECK(hr == S_OK, "SetCurrentMediaType %#lx", hr);
    IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, &g_audio.align);
    IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &g_audio.rate);
    IMFMediaType_Release(mt);
    IMFMediaTypeHandler_Release(h);
    MFCreatePresentationClock(&g_audio.clock);
    IMFMediaSink_QueryInterface(g_audio.sink, &IID_IMFPresentationTimeSource, (void **)&ts);
    hr = IMFPresentationClock_SetTimeSource(g_audio.clock, ts);
    CHECK(hr == S_OK, "SetTimeSource %#lx", hr);
    IMFPresentationTimeSource_Release(ts);
    hr = IMFMediaSink_SetPresentationClock(g_audio.sink, g_audio.clock);
    CHECK(hr == S_OK, "SetPresentationClock %#lx", hr);
    CHECK(g_audio.rate <= 48000 && g_audio.align <= 8, "%u Hz, %u bytes", g_audio.rate, g_audio.align);
    return g_audio.rate <= 48000 && g_audio.align <= 8;
}
static void audio_close(void)
{
    if (g_audio.sink) IMFMediaSink_Shutdown(g_audio.sink);
    if (g_audio.ss) IMFStreamSink_Release(g_audio.ss);
    if (g_audio.sink) IMFMediaSink_Release(g_audio.sink);
    if (g_audio.clock) IMFPresentationClock_Release(g_audio.clock);
}
/* everything before a marker was played `least` and 3000 ms from `t0` */
static void audio_marker(ULONGLONG t0, int least)
{
    HRESULT hr = IMFStreamSink_PlaceMarker(g_audio.ss, MFSTREAMSINK_MARKER_ENDOFSEGMENT, NULL, NULL);
    CHECK(hr == S_OK, "PlaceMarker %#lx", hr);
    for (MediaEventType type = 0; type != MEStreamSinkMarker;) {
        IMFMediaEvent *e = NULL;
        if (IMFStreamSink_GetEvent(g_audio.ss, MF_EVENT_FLAG_NO_WAIT, &e) == S_OK) { IMFMediaEvent_GetType(e, &type); IMFMediaEvent_Release(e); }
        else if (GetTickCount64() - t0 > 3000) { CHECK(FALSE, "the end marker never comes"); return; }
        else Sleep(5);
    }
    int ms = (int)(GetTickCount64() - t0);
    CHECK(ms >= least, "the end marker comes after %d ms, not %d", ms, least);
}
static void render_next(void)
{
    audio_sample(&g_next, 0, 200);
    CHECK(WaitForSingleObject(g_next.rendered, 3000) == WAIT_OBJECT_0, "the first sample after the start is not rendered");
}
/* a sample is rendered while OnClockStart is still at work (here: in the Release of a sample from before): the renderer's
 * clock has started by then. It used to be reset afterwards, the sound was lost and playback hung. */
static void part_audio_start_order(void)
{
    static Silence old, more;
    for (int i = 0; i < 2; i++) {
        if (audio_open()) {
            IMFPresentationClock_Start(g_audio.clock, 0);
            old = (Silence){ .gone = render_next };
            g_next = (Silence){ .rendered = CreateEventW(NULL, FALSE, FALSE, NULL) };
            audio_sample(&old, 60000, 100);
            ULONGLONG t0 = GetTickCount64();
            HRESULT hr = IMFPresentationClock_Start(g_audio.clock, 0);
            CHECK(hr == S_OK && old.refs == 0, "Start %#lx, %ld references to the old sample", hr, old.refs);
            if (i) audio_sample(&more, 200, 100);
            audio_marker(t0, i ? 280 : 180);
            CloseHandle(g_next.rendered);
        }
        audio_close();
    }
}
/* no audio for a while: the clock goes on through the silence */
static void part_audio_gap(void)
{
    static Silence a, b;
    if (audio_open()) {
        ULONGLONG t0 = GetTickCount64();
        IMFPresentationClock_Start(g_audio.clock, 0);
        audio_sample(&a, 0, 100);
        audio_sample(&b, 500, 100);
        audio_marker(t0, 580);
    }
    audio_close();
}
/* a pause in the middle of a sample longer than the device's buffer: the rest is played after it */
static void part_audio_pause_inside(void)
{
    static Silence a;
    if (audio_open()) {
        ULONGLONG t0 = GetTickCount64();
        IMFPresentationClock_Start(g_audio.clock, 0);
        audio_sample(&a, 0, 1500);
        Sleep(200);
        HRESULT hr = IMFPresentationClock_Pause(g_audio.clock);
        CHECK(hr == S_OK, "Pause %#lx", hr);
        Sleep(300);
        hr = IMFPresentationClock_Start(g_audio.clock, 0x7fffffffffffffffLL);
        CHECK(hr == S_OK, "Start %#lx", hr);
        audio_marker(t0, 1700);
    }
    audio_close();
}

/* ---- the DMO wrapper filter between the program's DMO and pins ---- */
DEFINE_GUID(T_CLSID_DMOWrapperFilter, 0x94297043, 0xbd82, 0x4dfd, 0xb0, 0xde, 0x81, 0x77, 0x73, 0x9c, 0x6d, 0x20);
DEFINE_GUID(T_IID_IDMOWrapperFilter, 0x52d6f586, 0x9f0f, 0x4824, 0x8f, 0xc8, 0xe3, 0x2c, 0xa0, 0x49, 0x30, 0xc2);
DEFINE_GUID(T_IID_IMediaObject, 0xd8ad0f58, 0x5494, 0x4102, 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4);
DEFINE_GUID(T_CLSID_Dmo, 0x14401440, 0x1440, 0x4440, 0x81, 0x11, 1, 2, 3, 4, 5, 6);
typedef struct { struct { HRESULT (WINAPI *qi)(void *, REFIID, void **); ULONG (WINAPI *addref)(void *), (WINAPI *release)(void *);
                          HRESULT (WINAPI *Init)(void *, REFCLSID, REFCLSID); } *v; } DmoWrapper;

/* which method of the program raises, once */
enum { AT_NOTHING, AT_INPUT, AT_OUTPUT, AT_FLUSH, AT_RECEIVE, AT_EOS, AT_CONNECT, AT_NOTIFY, AT_DIRECTION };
static volatile LONG g_raise_at;
static void raise_at(int where) { if (InterlockedCompareExchange(&g_raise_at, AT_NOTHING, where) == where) raise_now(); }

#define RAISES_AT(where, call) do { g_raise_at = (where); RAISES(call); CHECK(g_raise_at == AT_NOTHING, "%s raised elsewhere", #call); } while (0)

static volatile LONG g_dmo_refs;
static BOOL g_dmo_data;
static HRESULT WINAPI dm_qi(IMediaObject *m, REFIID iid, void **out)
{
    if (!IsEqualGUID(iid, &IID_IUnknown) && !IsEqualGUID(iid, &T_IID_IMediaObject)) { *out = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&g_dmo_refs);
    *out = m;
    return S_OK;
}
static ULONG WINAPI dm_addref(IMediaObject *m) { (void)m; return InterlockedIncrement(&g_dmo_refs); }
static ULONG WINAPI dm_release(IMediaObject *m) { (void)m; return InterlockedDecrement(&g_dmo_refs); }
static HRESULT WINAPI dm_count(IMediaObject *m, DWORD *in, DWORD *out) { (void)m; *in = *out = 1; return S_OK; }
static HRESULT WINAPI dm_info(IMediaObject *m, DWORD i, DWORD *f) { (void)m; (void)i; *f = 0; return S_OK; }
static void audio_type(DMO_MEDIA_TYPE *t)
{
    memset(t, 0, sizeof *t);
    t->majortype = MEDIATYPE_Audio; t->subtype = MEDIASUBTYPE_PCM; t->bFixedSizeSamples = TRUE; t->lSampleSize = 64;
}
static HRESULT WINAPI dm_type(IMediaObject *m, DWORD i, DWORD n, DMO_MEDIA_TYPE *t) { (void)m; (void)i; if (n) return 0x80040206 /* DMO_E_NO_MORE_ITEMS */; audio_type(t); return S_OK; }
static HRESULT WINAPI dm_settype(IMediaObject *m, DWORD i, const DMO_MEDIA_TYPE *t, DWORD f) { (void)m; (void)i; (void)t; (void)f; return S_OK; }
static HRESULT WINAPI dm_curtype(IMediaObject *m, DWORD i, DMO_MEDIA_TYPE *t) { return dm_type(m, i, 0, t); }
static HRESULT WINAPI dm_insize(IMediaObject *m, DWORD i, DWORD *s, DWORD *la, DWORD *al) { (void)m; (void)i; *s = 64; *la = 0; *al = 1; return S_OK; }
static HRESULT WINAPI dm_outsize(IMediaObject *m, DWORD i, DWORD *s, DWORD *al) { (void)m; (void)i; *s = 64; *al = 1; return S_OK; }
static HRESULT WINAPI dm_ok(IMediaObject *m) { (void)m; return S_OK; }
static HRESULT WINAPI dm_ok1(IMediaObject *m, DWORD i) { (void)m; (void)i; return S_OK; }
static HRESULT WINAPI dm_flush(IMediaObject *m) { (void)m; g_dmo_data = FALSE; raise_at(AT_FLUSH); return S_OK; }
static HRESULT WINAPI dm_input(IMediaObject *m, DWORD i, IMediaBuffer *b, DWORD f, REFERENCE_TIME t, REFERENCE_TIME d)
{
    (void)m; (void)i; (void)b; (void)f; (void)t; (void)d;
    raise_at(AT_INPUT);
    g_dmo_data = TRUE;
    return S_OK;
}
static HRESULT WINAPI dm_output(IMediaObject *m, DWORD f, DWORD n, DMO_OUTPUT_DATA_BUFFER *b, DWORD *st)
{
    (void)m; (void)f; (void)n;
    *st = 0;
    raise_at(AT_OUTPUT);
    if (!g_dmo_data || !b->pBuffer) return S_FALSE;
    g_dmo_data = FALSE;
    return IMediaBuffer_SetLength(b->pBuffer, 16);
}
static IMediaObjectVtbl g_dm_vtbl = {
    .QueryInterface = dm_qi, .AddRef = dm_addref, .Release = dm_release, .GetStreamCount = dm_count,
    .GetInputStreamInfo = dm_info, .GetOutputStreamInfo = dm_info, .GetInputType = dm_type, .GetOutputType = dm_type,
    .SetInputType = dm_settype, .SetOutputType = dm_settype, .GetInputCurrentType = dm_curtype, .GetOutputCurrentType = dm_curtype,
    .GetInputSizeInfo = dm_insize, .GetOutputSizeInfo = dm_outsize, .Flush = dm_flush, .Discontinuity = dm_ok1,
    .AllocateStreamingResources = dm_ok, .FreeStreamingResources = dm_ok, .GetInputStatus = dm_info,
    .ProcessInput = dm_input, .ProcessOutput = dm_output };
static IMediaObject g_dmo = { &g_dm_vtbl };
static HRESULT WINAPI dcf_qi(IClassFactory *f, REFIID iid, void **out) { (void)iid; *out = f; return S_OK; }
static HRESULT WINAPI dcf_create(IClassFactory *f, IUnknown *outer, REFIID iid, void **out) { (void)f; return outer ? CLASS_E_NOAGGREGATION : dm_qi(&g_dmo, iid, out); }
static HRESULT WINAPI dcf_lock(IClassFactory *f, BOOL l) { (void)f; (void)l; return S_OK; }
static IClassFactoryVtbl g_dcf_vtbl = { dcf_qi, (void *)one_ref, (void *)one_ref, dcf_create, dcf_lock };
static IClassFactory g_dcf = { &g_dcf_vtbl };

/* the program's pin on either side; the references of both interfaces are counted together */
typedef struct { IPin p; IMemInputPin m; PIN_DIRECTION dir; volatile LONG refs, received; HANDLE entered, go_on; } DPin;
#define DPIN_M(i) CONTAINING_RECORD(i, DPin, m)
static HRESULT WINAPI dp_qi(IPin *p, REFIID iid, void **out)
{
    DPin *d = (DPin *)p;
    *out = IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IPin) ? (void *)&d->p :
           IsEqualGUID(iid, &IID_IMemInputPin) && d->dir == PINDIR_INPUT ? (void *)&d->m : NULL;
    if (!*out) return E_NOINTERFACE;
    InterlockedIncrement(&d->refs);
    return S_OK;
}
static ULONG WINAPI dp_addref(IPin *p) { return InterlockedIncrement(&((DPin *)p)->refs); }
static ULONG WINAPI dp_release(IPin *p) { return InterlockedDecrement(&((DPin *)p)->refs); }
static HRESULT WINAPI dp_receive_connection(IPin *p, IPin *c, const AM_MEDIA_TYPE *t) { (void)p; (void)c; (void)t; raise_at(AT_CONNECT); return S_OK; }
static HRESULT WINAPI dp_direction(IPin *p, PIN_DIRECTION *d) { *d = ((DPin *)p)->dir; if (*d == PINDIR_OUTPUT) raise_at(AT_DIRECTION); return S_OK; }
static HRESULT WINAPI dp_info(IPin *p, PIN_INFO *i) { memset(i, 0, sizeof *i); i->dir = ((DPin *)p)->dir; return S_OK; }
static HRESULT WINAPI dp_eos(IPin *p) { (void)p; raise_at(AT_EOS); return S_OK; }
static HRESULT WINAPI dp_types(IPin *p, IEnumMediaTypes **e) { (void)p; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dp_segment(IPin *p, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)p; (void)a; (void)b; (void)r; return S_OK; }
static IPinVtbl g_dp_vtbl = {
    .QueryInterface = dp_qi, .AddRef = dp_addref, .Release = dp_release, .ReceiveConnection = dp_receive_connection, .Disconnect = pin_ok,
    .QueryPinInfo = dp_info, .QueryDirection = dp_direction, .EnumMediaTypes = dp_types, .EndOfStream = dp_eos, .BeginFlush = pin_ok, .EndFlush = pin_ok, .NewSegment = dp_segment };
static HRESULT WINAPI dpm_qi(IMemInputPin *m, REFIID iid, void **out) { return dp_qi(&DPIN_M(m)->p, iid, out); }
static ULONG WINAPI dpm_addref(IMemInputPin *m) { return dp_addref(&DPIN_M(m)->p); }
static ULONG WINAPI dpm_release(IMemInputPin *m) { return dp_release(&DPIN_M(m)->p); }
static HRESULT WINAPI dpm_get(IMemInputPin *m, IMemAllocator **a) { (void)m; *a = NULL; return VFW_E_NO_ALLOCATOR; }
static HRESULT WINAPI dpm_notify(IMemInputPin *m, IMemAllocator *a, BOOL ro) { (void)m; (void)a; (void)ro; raise_at(AT_NOTIFY); return S_OK; }
static HRESULT WINAPI dpm_need(IMemInputPin *m, ALLOCATOR_PROPERTIES *p) { (void)m; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI dpm_receive(IMemInputPin *m, IMediaSample *s)
{
    DPin *d = DPIN_M(m);
    (void)s;
    raise_at(AT_RECEIVE);
    InterlockedIncrement(&d->received);
    if (d->entered) { SetEvent(d->entered); WaitForSingleObject(d->go_on, 10000); }
    return S_OK;
}
static HRESULT WINAPI dpm_block(IMemInputPin *m) { (void)m; return S_OK; }
static IMemInputPinVtbl g_dpm_vtbl = { dpm_qi, dpm_addref, dpm_release, dpm_get, dpm_notify, dpm_need, dpm_receive, NULL, dpm_block };

typedef struct { DWORD cookie; IBaseFilter *f; IPin *in, *out; IMemInputPin *mi; DPin up, down; BYTE data[64]; Sample s; void *recv[2]; } DmoTest;
static BOOL dmo_open(DmoTest *t)
{
    static const GUID no_category;
    DmoWrapper *w = NULL;
    IEnumPins *e = NULL;
    memset(t, 0, sizeof *t);
    g_dmo_refs = 0;
    g_dmo_data = FALSE;
    t->up = (DPin){ { &g_dp_vtbl }, { &g_dpm_vtbl }, PINDIR_OUTPUT };
    t->down = (DPin){ { &g_dp_vtbl }, { &g_dpm_vtbl }, PINDIR_INPUT };
    t->s = (Sample){ { &g_smp_vtbl }, t->data, sizeof t->data };
    HRESULT hr = CoRegisterClassObject(&T_CLSID_Dmo, (IUnknown *)&g_dcf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &t->cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject %#lx", hr);
    t->f = make_filter(&T_CLSID_DMOWrapperFilter);
    if (!t->f) return FALSE;
    hr = IBaseFilter_QueryInterface(t->f, &T_IID_IDMOWrapperFilter, (void **)&w);
    if (hr == S_OK) { hr = w->v->Init(w, &T_CLSID_Dmo, &no_category); w->v->release(w); }
    CHECK(hr == S_OK, "IDMOWrapperFilter %#lx", hr);
    IBaseFilter_EnumPins(t->f, &e);
    for (IPin *p; e && IEnumPins_Next(e, 1, &p, NULL) == S_OK;) {
        PIN_DIRECTION d;
        IPin_QueryDirection(p, &d);
        *(d == PINDIR_INPUT ? &t->in : &t->out) = p;
    }
    if (e) IEnumPins_Release(e);
    CHECK(t->in && t->out, "pins of the DMO wrapper");
    if (!t->in || !t->out) return FALSE;
    IPin_QueryInterface(t->in, &IID_IMemInputPin, (void **)&t->mi);
    t->recv[0] = t->mi; t->recv[1] = &t->s;
    return TRUE;
}
static BOOL dmo_connect(DmoTest *t)
{
    AM_MEDIA_TYPE mt;
    audio_type((DMO_MEDIA_TYPE *)&mt);
    HRESULT a = IPin_ReceiveConnection(t->in, &t->up.p, &mt), b = IPin_Connect(t->out, &t->down.p, &mt);
    CHECK(a == S_OK && b == S_OK, "connect: %#lx %#lx", a, b);
    return a == S_OK && b == S_OK;
}
/* everything the filter held is given back */
static void dmo_close(DmoTest *t)
{
    if (t->f) IBaseFilter_Stop(t->f);
    if (t->mi) IMemInputPin_Release(t->mi);
    if (t->in) { IPin_Disconnect(t->in); IPin_Release(t->in); }
    if (t->out) { IPin_Disconnect(t->out); IPin_Release(t->out); }
    ULONG n = t->f ? IBaseFilter_Release(t->f) : 0;
    CoRevokeClassObject(t->cookie);
    CHECK(!n && !t->up.refs && !t->down.refs && !g_dmo_refs, "references left: filter %lu, upstream pin %ld, downstream pin %ld, DMO %ld",
          n, t->up.refs, t->down.refs, g_dmo_refs);
}
static HRESULT end_of_stream(void *p) { return IPin_EndOfStream((IPin *)p); }
static HRESULT end_flush(void *p) { return IPin_EndFlush((IPin *)p); }

/* an exception in Receive: the next samples still get through, and Stop on another thread does not wait for this call */
static void part_dmo_receive_raises(void)
{
    static const int at[] = { AT_INPUT, AT_OUTPUT, AT_RECEIVE };
    for (int i = 0; i < 3; i++) {
        static DmoTest t;
        BOOL stopped = FALSE;
        if (dmo_open(&t) && dmo_connect(&t)) {
            HRESULT hr = IBaseFilter_Run(t.f, 0);
            CHECK(hr == S_OK, "Run %#lx", hr);
            RAISES_AT(at[i], receive(t.recv));
            LONG before = t.down.received;
            hr = receive(t.recv);
            CHECK(hr == S_OK && t.down.received == before + 1, "case %d: next Receive %#lx, %ld samples", i, hr, t.down.received - before);
            stopped = other_thread(stop_filter, t.f, &hr);
            CHECK(stopped && hr == S_OK, "case %d: Stop on another thread %s %#lx", i, stopped ? "gives" : "hangs", hr);
            if (!stopped) return;
        }
        dmo_close(&t);
    }
}
/* an exception in Stop: the filter is stopped and can be started again */
static void part_dmo_stop_raises(void)
{
    static DmoTest t;
    if (dmo_open(&t) && dmo_connect(&t)) {
        FILTER_STATE st = State_Running;
        IBaseFilter_Run(t.f, 0);
        RAISES_AT(AT_FLUSH, IBaseFilter_Stop(t.f));
        IBaseFilter_GetState(t.f, 0, &st);
        CHECK(st == State_Stopped, "state %d after a raising Stop", st);
        HRESULT hr = receive(t.recv);
        CHECK(hr == VFW_E_WRONG_STATE, "Receive after Stop %#lx", hr);
        hr = IBaseFilter_Run(t.f, 0);
        CHECK(hr == S_OK, "Run %#lx", hr);
        hr = receive(t.recv);
        CHECK(hr == S_OK && t.down.received == 1, "Receive after the next Run %#lx, %ld samples", hr, t.down.received);
        STRICTER(stop_filter, t.f);
    }
    dmo_close(&t);
}
/* an exception in EndFlush or EndOfStream: the stream goes on */
static void part_dmo_flush_raises(void)
{
    static DmoTest t;
    if (dmo_open(&t) && dmo_connect(&t)) {
        IBaseFilter_Run(t.f, 0);
        HRESULT hr = IPin_BeginFlush(t.in);
        CHECK(hr == S_OK, "BeginFlush %#lx", hr);
        hr = receive(t.recv);
        CHECK(hr == S_FALSE, "Receive while flushing %#lx", hr);
        RAISES_AT(AT_FLUSH, end_flush(t.in));
        hr = receive(t.recv);
        CHECK(hr == S_OK && t.down.received == 1, "Receive after a raising EndFlush %#lx, %ld samples", hr, t.down.received);
        RAISES_AT(AT_EOS, end_of_stream(t.in));
        hr = receive(t.recv);
        CHECK(hr == S_OK && t.down.received == 2, "Receive after a raising EndOfStream %#lx, %ld samples", hr, t.down.received);
        hr = end_of_stream(t.in);
        CHECK(hr == S_OK, "EndOfStream %#lx", hr);
        hr = receive(t.recv);
        CHECK(hr == VFW_E_SAMPLE_REJECTED_EOS, "Receive after EndOfStream %#lx", hr);
    }
    dmo_close(&t);
}
/* Stop does not wait for a Receive downstream that waits for this Stop; the old Receive does not go on after a new Run */
static void part_dmo_stop_receive(void)
{
    static DmoTest t;
    static Other o;
    if (dmo_open(&t) && dmo_connect(&t)) {
        t.down.entered = CreateEventW(NULL, FALSE, FALSE, NULL);
        t.down.go_on = CreateEventW(NULL, TRUE, FALSE, NULL);
        IBaseFilter_Run(t.f, 0);
        o = (Other){ receive, t.recv, E_FAIL };
        HANDLE h = CreateThread(NULL, 0, other_main, &o, 0, NULL);
        CHECK(WaitForSingleObject(t.down.entered, 3000) == WAIT_OBJECT_0, "the sample did not arrive");
        HRESULT hr;
        BOOL stopped = other_thread(stop_filter, t.f, &hr);
        CHECK(stopped && hr == S_OK && WaitForSingleObject(h, 0) == WAIT_TIMEOUT, "Stop %#lx waits for the Receive downstream", hr);
        if (!stopped) return;
        hr = IBaseFilter_Run(t.f, 0);
        CHECK(hr == S_OK, "Run %#lx", hr);
        SetEvent(t.down.go_on);
        CHECK(WaitForSingleObject(h, 3000) == WAIT_OBJECT_0, "Receive hangs");
        CloseHandle(h);
        hr = receive(t.recv);
        CHECK(hr == S_OK && t.down.received == 2, "Receive after the next Run %#lx, %ld samples", hr, t.down.received);
        CloseHandle(t.down.entered);
        CloseHandle(t.down.go_on);
    }
    dmo_close(&t);
}
/* an exception of the other pin while connecting: the pin is not connected, keeps no reference and connects later */
static void part_pin_connect_raises(void)
{
    static DmoTest t;
    AM_MEDIA_TYPE mt;
    IPin *peer = NULL;
    audio_type((DMO_MEDIA_TYPE *)&mt);
    if (dmo_open(&t)) {
        for (int at = AT_CONNECT; at <= AT_NOTIFY; at++) {
            RAISES_AT(at, IPin_Connect(t.out, &t.down.p, &mt));
            HRESULT hr = IPin_ConnectedTo(t.out, &peer);
            CHECK(hr == VFW_E_NOT_CONNECTED, "case %d: ConnectedTo %#lx", at, hr);
            CHECK(!t.down.refs, "case %d: %ld references to the downstream pin", at, t.down.refs);
        }
        RAISES_AT(AT_DIRECTION, IPin_ReceiveConnection(t.in, &t.up.p, &mt));
        CHECK(!t.up.refs, "%ld references to the upstream pin", t.up.refs);
        if (dmo_connect(&t)) {
            IBaseFilter_Run(t.f, 0);
            HRESULT hr = receive(t.recv);
            CHECK(hr == S_OK && t.down.received == 1, "Receive %#lx, %ld samples", hr, t.down.received);
        }
    }
    dmo_close(&t);
}

/* A thread that TerminateThread ends inside the program's object: none of the program's code runs on it any more, not even a
 * Release of what the call holds, and nobody waits for it. `last`: released meanwhile, so that the call has the last reference */
static void ended(HRESULT (*fn)(void *), void *arg, volatile LONG *refs, IMFByteStream *last, const char *what)
{
    Other o = { fn, arg, E_FAIL };
    ResetEvent(g_held);
    g_hold = 1;
    HANDLE h = CreateThread(NULL, 0, other_main, &o, 0, NULL);
    CHECK(WaitForSingleObject(g_held, 3000) == WAIT_OBJECT_0, "%s: the program's object was not called", what);
    g_hold = 0;
    if (last) IMFByteStream_Release(last);
    LONG n = *refs;
    CHECK(TerminateThread(h, 1) && WaitForSingleObject(h, 3000) == WAIT_OBJECT_0, "%s: TerminateThread", what);
    CHECK(*refs == n, "%s: the ended thread called Release: %ld references, %ld before", what, *refs, n);
    CloseHandle(h);
}
typedef struct { IPin *pin, *peer; AM_MEDIA_TYPE mt; } ConnectArg;
static HRESULT pin_connect(void *p) { ConnectArg *a = p; return IPin_Connect(a->pin, a->peer, &a->mt); }
static HRESULT pin_receive_connection(void *p) { ConnectArg *a = p; return IPin_ReceiveConnection(a->pin, a->peer, &a->mt); }
static HRESULT filter_state(void *f) { FILTER_STATE s; return IBaseFilter_GetState((IBaseFilter *)f, 0, &s); }
static void part_ended(void)
{
    static Stream st = { { &g_st_vtbl }, FALSE, 4096, 0 }, out = { { &g_st_vtbl }, FALSE, 0, 0 };
    static DmoTest t[4];
    static ConnectArg c;
    IMFByteStream *bs = NULL;
    HRESULT hr = MFCreateMFByteStreamOnStream(&st.s, &bs);
    g_held = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(hr == S_OK && bs, "MFCreateMFByteStreamOnStream %#lx", hr);
    for (int i = 0; i < 3; i++) {
        st.raise = TRUE;
        ended(i == 1 ? bs_write : bs_read, bs, &st.refs, i == 2 ? bs : NULL, i == 1 ? "IStream::Write" : i ? "IStream::Read, last reference" : "IStream::Read");
        st.raise = FALSE;
        if (i < 2) CHECK(other_thread(bs_read, bs, &hr) && hr == S_OK, "Read after a thread was ended in the stream: %#lx", hr);
    }

    IMFStreamSink *ss = NULL;
    IMFMediaSink *sink = make_mp3_sink(&out, &bs, &ss);
    void *sample[2] = { ss, make_sample(64) };
    out.raise = TRUE;
    ended(process_sample, sample, &out.refs, NULL, "ProcessSample of a file sink");
    out.raise = FALSE;
    ULONGLONG at = out.pos;
    CHECK(other_thread(process_sample, sample, &hr) && hr == S_OK && out.pos - at >= 64, "the next sample: %#lx, %llu bytes", hr, out.pos - at);
    CHECK(other_thread(sink_shutdown, sink, &hr) && hr == S_OK, "Shutdown of the file sink: %#lx", hr);
    /* the program's Write shuts the sink down: the write has the last reference to the byte stream */
    sink = make_mp3_sink(&out, &bs, &ss);
    IMFByteStream_Release(bs);
    sample[0] = ss;
    out.raise = TRUE;
    g_hold_sink = sink;
    ended(process_sample, sample, &out.refs, NULL, "ProcessSample of a file sink that was shut down");
    g_hold_sink = NULL;
    out.raise = FALSE;

    int n = 0;
    audio_type((DMO_MEDIA_TYPE *)&c.mt);
    for (int where = AT_CONNECT; where <= AT_NOTIFY; where++, n++) {
        if (!dmo_open(&t[n])) return;
        c.pin = t[n].out; c.peer = &t[n].down.p;
        g_raise_at = where;
        ended(pin_connect, &c, &t[n].down.refs, NULL, "IPin::Connect");
        CHECK(other_thread(filter_state, t[n].f, &hr), "GetState after Connect");
        CoRevokeClassObject(t[n].cookie);
    }
    if (!dmo_open(&t[n])) return;
    c.pin = t[n].in; c.peer = &t[n].up.p;
    g_raise_at = AT_DIRECTION;
    ended(pin_receive_connection, &c, &t[n].up.refs, NULL, "IPin::ReceiveConnection");
    CoRevokeClassObject(t[n++].cookie);
    if (!dmo_open(&t[n]) || !dmo_connect(&t[n])) return;
    IBaseFilter_Run(t[n].f, 0);
    g_raise_at = AT_INPUT;
    ended(receive, t[n].recv, &g_dmo_refs, NULL, "IMediaObject::ProcessInput");
    CHECK(other_thread(receive, t[n].recv, &hr) && hr == S_OK && t[n].down.received == 1, "Receive after a thread was ended in the DMO: %#lx, %ld samples", hr, t[n].down.received);
    CoRevokeClassObject(t[n].cookie);
}

/* ---- waits of other calls, and what is left after the last Release ---- */
typedef HRESULT (WINAPI *mfp_create_t)(LPCWSTR, BOOL, MFP_CREATION_OPTIONS, IMFPMediaPlayerCallback *, HWND, IMFPMediaPlayer **);
static mfp_create_t mfp_create(void) { return (mfp_create_t)(void *)GetProcAddress(LoadLibraryA("mfplay.dll"), "MFPCreateMediaPlayer"); }
/* counts its events by thread; `act` is what it does in the next one */
typedef struct { IMFPMediaPlayerCallback c; volatile LONG refs, events, elsewhere; DWORD thread; IMFPMediaPlayer *act_on; void (*act)(IMFPMediaPlayer *); DWORD_PTR last; LONG depth, reentered; } PlayCb;
static HRESULT WINAPI pc_qi(IMFPMediaPlayerCallback *c, REFIID iid, void **out)
{
    if (!IsEqualGUID(iid, &IID_IUnknown) && !IsEqualGUID(iid, &IID_IMFPMediaPlayerCallback)) { *out = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&((PlayCb *)c)->refs);
    *out = c;
    return S_OK;
}
static ULONG WINAPI pc_addref(IMFPMediaPlayerCallback *c) { return InterlockedIncrement(&((PlayCb *)c)->refs); }
static ULONG WINAPI pc_release(IMFPMediaPlayerCallback *c) { return InterlockedDecrement(&((PlayCb *)c)->refs); }
static void WINAPI pc_event(IMFPMediaPlayerCallback *c, MFP_EVENT_HEADER *e)
{
    PlayCb *p = (PlayCb *)c;
    if (p->thread && GetCurrentThreadId() != p->thread) InterlockedIncrement(&p->elsewhere);
    if (e->eEventType == MFP_EVENT_TYPE_MEDIAITEM_CREATED) {
        DWORD_PTR user = MFP_GET_MEDIAITEM_CREATED_EVENT(e)->dwUserData;
        CHECK(!p->last || user == p->last + 1, "item %Iu created after %Iu", user, p->last);
        p->last = user;
    }
    void (*act)(IMFPMediaPlayer *) = p->act;
    p->act = NULL;
    if (InterlockedIncrement(&p->depth) > 1) p->reentered++;
    if (act) act(p->act_on);
    send_once();
    InterlockedDecrement(&p->depth);
    InterlockedIncrement(&p->events);
}
static IMFPMediaPlayerCallbackVtbl g_pc_vtbl = { pc_qi, pc_addref, pc_release, pc_event };
/* an asynchronous item: its event always comes (the file does not exist) */
static HRESULT play_item(IMFPMediaPlayer *p, DWORD_PTR user) { return IMFPMediaPlayer_CreateMediaItemFromURL(p, L"Z:\\no\\such\\file.wav", FALSE, user, NULL); }
static HRESULT play_event(void *p) { return play_item((IMFPMediaPlayer *)p, 1); }
static HRESULT play_shutdown(void *p) { return IMFPMediaPlayer_Shutdown((IMFPMediaPlayer *)p); }
/* `wait` on a thread while the program's callback sends that thread a message: the message stays unanswered until `wait` is back;
 * then the thread's loop answers it */
typedef struct { HRESULT (*op)(void *); HRESULT (*wait)(void *); void *arg; HRESULT hr; LONG early, late; BOOL sent; } Unanswered;
static HRESULT unanswered_wait(void *p)
{
    Unanswered *a = p;
    g_hwnd = answer_window();
    g_answered = 0;
    ResetEvent(g_sending);
    g_send = 1;
    a->op(a->arg);
    MSG m;
    a->sent = WaitForSingleObject(g_sending, 3000) == WAIT_OBJECT_0;
    a->hr = a->wait(a->arg);
    a->early = g_answered;
    for (int i = 0; i < 300 && !g_answered; i++, Sleep(10)) while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    a->late = g_answered;
    DestroyWindow(g_hwnd);
    return S_OK;
}
#define UNANSWERED(op, wait, arg, ok) do { static Unanswered a_; HRESULT hr_; a_ = (Unanswered){ op, wait, arg }; \
    CHECK(other_thread(unanswered_wait, &a_, &hr_), "%s hangs while a callback sends a message to that thread", #wait); \
    CHECK(a_.sent, "%s: the callback was not called", #wait); \
    CHECK((ok) && !a_.early && a_.late == 1, "%s: %#lx, answered meanwhile: %ld, by the loop after it: %ld", #wait, a_.hr, a_.early, a_.late - a_.early); } while (0)
typedef struct { PlayCb *cb; IMFPMediaPlayer *p; HANDLE ready; } LoopPlayer;
static BOOL pump(PlayCb *cb, LONG events);
static DWORD WINAPI loop_player(void *arg)
{
    LoopPlayer *lp = arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    lp->cb->thread = GetCurrentThreadId();
    mfp_create()(NULL, FALSE, MFP_OPTION_NONE, &lp->cb->c, NULL, &lp->p);
    SetEvent(lp->ready);
    pump(lp->cb, 1);
    return 0;
}
static HRESULT play_release(void *p) { return (HRESULT)IMFPMediaPlayer_Release((IMFPMediaPlayer *)p); }
/* Shutdown and the last Release while a callback sends a message to that thread: they wait for nothing (recorded: sweep184
 * busy.IMFPMediaPlayer.FREE_THREADED_CALLBACK.{Shutdown,last_Release}.*, answer Y; x64 = x86). Without the flag the callback
 * always comes on the creating thread (part mfplay_sta) */
static void part_mfplay_window(void)
{
    static PlayCb cb[2];
    for (int i = 0; i < 2; i++) {
        IMFPMediaPlayer *p = NULL;
        cb[i].c.lpVtbl = &g_pc_vtbl;
        HRESULT hr = mfp_create()(NULL, FALSE, MFP_OPTION_FREE_THREADED_CALLBACK, &cb[i].c, NULL, &p);
        CHECK(hr == S_OK && p, "MFPCreateMediaPlayer %#lx", hr);
        if (!p) return;
        if (i) UNANSWERED(play_event, play_release, p, TRUE);
        else { UNANSWERED(play_event, play_shutdown, p, a_.hr == S_OK); IMFPMediaPlayer_Release(p); }
    }
    /* without the flag: the callback runs on the creating thread, in the MTA too, and another thread's Shutdown does not wait */
    static PlayCb own;
    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    LoopPlayer lp = { &own, NULL, ready };
    own.c.lpVtbl = &g_pc_vtbl;
    HANDLE h = CreateThread(NULL, 0, loop_player, &lp, 0, NULL);
    CHECK(WaitForSingleObject(ready, 3000) == WAIT_OBJECT_0 && lp.p, "MFPCreateMediaPlayer");
    if (lp.p) UNANSWERED(play_event, play_shutdown, lp.p, a_.hr == S_OK);
    CHECK(WaitForSingleObject(h, 12000) == WAIT_OBJECT_0, "the creating thread hangs");
    CHECK(own.events == 1 && !own.elsewhere, "%ld events, %ld of them on another thread than the creating one", own.events, own.elsewhere);
    CloseHandle(h);
    if (lp.p) IMFPMediaPlayer_Release(lp.p);
}
static BOOL pump(PlayCb *cb, LONG events)
{
    for (ULONGLONG t0 = GetTickCount64(); cb->events < events; Sleep(1)) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        if (GetTickCount64() - t0 > 10000) return FALSE;
    }
    return TRUE;
}
static void act_shutdown(IMFPMediaPlayer *p) { HRESULT hr = IMFPMediaPlayer_Shutdown(p); CHECK(hr == S_OK, "Shutdown in the callback %#lx", hr); }
static void act_release(IMFPMediaPlayer *p) { IMFPMediaPlayer_Release(p); }
/* a message box in the callback */
static void act_modal(IMFPMediaPlayer *p)
{
    MSG m;
    (void)p;
    for (int i = 0; i < 30; i++, Sleep(10)) while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
}
static void act_modal_shutdown(IMFPMediaPlayer *p) { act_modal(p); act_shutdown(p); act_modal(p); }
static void act_modal_release(IMFPMediaPlayer *p) { act_modal(p); act_release(p); act_modal(p); }
static void act_modal_raise(IMFPMediaPlayer *p) { act_modal(p); *(volatile BYTE *)g_bad = 1; }
/* "MFPlay is guaranteed not to reenter the OnMediaPlayerEvent method" (Microsoft's documentation) */
static HRESULT mfplay_modal(void *arg)
{
    static void (*const acts[4])(IMFPMediaPlayer *) = { act_modal, act_modal_shutdown, act_modal_release, act_modal_raise };
    static PlayCb cbs[4];
    (void)arg;
    CoUninitialize();
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (int i = 0; i < 4; i++) {
        PlayCb *cb = &cbs[i];
        IMFPMediaPlayer *p = NULL;
        cb->c.lpVtbl = &g_pc_vtbl;
        cb->thread = GetCurrentThreadId();
        HRESULT hr = mfp_create()(NULL, FALSE, MFP_OPTION_NONE, &cb->c, NULL, &p);
        CHECK(hr == S_OK && p, "MFPCreateMediaPlayer %#lx", hr);
        if (!p) return E_FAIL;
        cb->act_on = p;
        cb->act = acts[i];
        for (int n = 1; n <= 5; n++) play_item(p, n);
        if (i == 3) {
            RAISES(pump(cb, 1));
            CHECK(!cb->events && cb->last == 1, "%ld events before the exception, item %Iu", cb->events, cb->last);
            cb->depth = 0;
            cb->events = 1;
        }
        CHECK(pump(cb, i == 1 || i == 2 ? 1 : 5), "case %d: %ld events", i, cb->events);
        act_modal(p);
        LONG want = i == 1 || i == 2 ? 1 : 5;
        CHECK(cb->events == want && cb->last == (DWORD_PTR)want, "case %d: %ld events, the last is item %Iu", i, cb->events, cb->last);
        CHECK(!cb->reentered, "case %d: the callback was reentered %ld times", i, cb->reentered);
        CHECK(!cb->elsewhere, "case %d: %ld events on other threads", i, cb->elsewhere);
        if (i != 2) { ULONG n = IMFPMediaPlayer_Release(p); CHECK(!n, "case %d: %lu references to the player", i, n); }
        CHECK(!cb->refs, "case %d: %ld references to the callback", i, cb->refs);
    }
    CoUninitialize();
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    return S_OK;
}
static void part_mfplay_modal(void)
{
    static Other o = { mfplay_modal, NULL, E_FAIL };
    HANDLE h = CreateThread(NULL, 0, other_main, &o, 0, NULL);
    CHECK(WaitForSingleObject(h, 30000) == WAIT_OBJECT_0 && o.hr == S_OK, "the thread hangs, or %#lx", o.hr);
    CloseHandle(h);
}
static HRESULT mfplay_sta(void *arg)
{
    static PlayCb cb;
    IMFPMediaPlayer *p = NULL;
    MSG m;
    (void)arg;
    CoUninitialize();
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(hr == S_OK, "CoInitializeEx %#lx", hr);
    /* the events come through this thread's message loop, in order, on this thread */
    cb.c.lpVtbl = &g_pc_vtbl;
    cb.thread = GetCurrentThreadId();
    hr = mfp_create()(NULL, FALSE, MFP_OPTION_NONE, &cb.c, NULL, &p);
    CHECK(hr == S_OK && p, "MFPCreateMediaPlayer %#lx", hr);
    if (!p) return E_FAIL;
    for (int i = 1; i <= 5; i++) CHECK((hr = play_item(p, i)) == S_OK, "CreateMediaItemFromURL %#lx", hr);
    Sleep(100);
    CHECK(!cb.events, "%ld events without a message loop", cb.events);
    CHECK(pump(&cb, 5), "%ld events, not 5", cb.events);
    /* Shutdown throws away what is still on its way */
    for (int i = 0; i < 3; i++) play_item(p, 6 + i);
    Sleep(50);
    CHECK((hr = IMFPMediaPlayer_Shutdown(p)) == S_OK, "Shutdown %#lx", hr);
    CHECK(!cb.refs, "%ld references to the callback after Shutdown", cb.refs);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    CHECK(cb.events == 5, "%ld events after Shutdown", cb.events - 5);
    IMFPMediaPlayer_Release(p);
    /* Shutdown and the last Release inside a callback, and the last Release with a message on its way */
    for (int i = 0; i < 3; i++) {
        cb.events = cb.last = 0;
        CHECK((hr = mfp_create()(NULL, FALSE, MFP_OPTION_NONE, &cb.c, NULL, &p)) == S_OK, "MFPCreateMediaPlayer %#lx", hr);
        cb.act_on = p;
        cb.act = i == 0 ? act_shutdown : i == 1 ? act_release : NULL;
        play_item(p, 1);
        play_item(p, 2);
        if (i < 2) CHECK(pump(&cb, 1), "no event");
        if (i != 1) IMFPMediaPlayer_Release(p);
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        CHECK(cb.events == (i < 2) && !cb.refs, "case %d: %ld events, %ld references", i, cb.events, cb.refs);
    }
    /* the free-threaded option: no message loop */
    cb = (PlayCb){ .c.lpVtbl = &g_pc_vtbl };
    CHECK((hr = mfp_create()(NULL, FALSE, MFP_OPTION_FREE_THREADED_CALLBACK, &cb.c, NULL, &p)) == S_OK, "MFPCreateMediaPlayer %#lx", hr);
    play_item(p, 1);
    for (int i = 0; i < 1000 && !cb.events; i++) Sleep(10);
    CHECK(cb.events == 1, "no event for a free-threaded callback");
    IMFPMediaPlayer_Release(p);
    CHECK(!cb.elsewhere, "%ld events on other threads", cb.elsewhere);
    /* the caller goes on with this player after the end of this thread */
    static PlayCb gone;
    gone.c.lpVtbl = &g_pc_vtbl;
    gone.thread = GetCurrentThreadId();
    CHECK((hr = mfp_create()(NULL, FALSE, MFP_OPTION_NONE, &gone.c, NULL, (IMFPMediaPlayer **)arg)) == S_OK, "MFPCreateMediaPlayer %#lx", hr);
    gone.act_on = NULL;
    CoUninitialize();
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    return gone.elsewhere;
}
static HRESULT play_item_release(void *p)
{
    HRESULT hr = play_event(p);
    Sleep(50);
    IMFPMediaPlayer_Release((IMFPMediaPlayer *)p);
    return hr;
}
/* without MFP_OPTION_FREE_THREADED_CALLBACK the creating thread gets the events (recorded: sweep151 q1440.mfplay.callback.*, sweep184, answer Y) */
static void part_mfplay_sta(void)
{
    static IMFPMediaPlayer *p;
    HANDLE h;
    static Other o = { mfplay_sta, &p, E_FAIL };
    h = CreateThread(NULL, 0, other_main, &o, 0, NULL);
    CHECK(WaitForSingleObject(h, 30000) == WAIT_OBJECT_0, "the thread hangs");
    CloseHandle(h);
    HRESULT hr = E_FAIL;
    if (p) CHECK(other_thread(play_item_release, p, &hr) && hr == S_OK, "a player whose thread has ended: %#lx", hr);
}

/* the media engine */
typedef struct { IMFMediaEngineNotify n; volatile LONG refs, events; UINT timeout; } EngineCb;   /* timeout: ms its message waits; 0: for good */
static HRESULT WINAPI ec_qi(IMFMediaEngineNotify *c, REFIID iid, void **out)
{
    if (!IsEqualGUID(iid, &IID_IUnknown) && !IsEqualGUID(iid, &IID_IMFMediaEngineNotify)) { *out = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&((EngineCb *)c)->refs);
    *out = c;
    return S_OK;
}
static ULONG WINAPI ec_addref(IMFMediaEngineNotify *c) { return InterlockedIncrement(&((EngineCb *)c)->refs); }
static ULONG WINAPI ec_release(IMFMediaEngineNotify *c) { return InterlockedDecrement(&((EngineCb *)c)->refs); }
static HRESULT WINAPI ec_event(IMFMediaEngineNotify *c, DWORD e, DWORD_PTR a, DWORD b)
{
    EngineCb *p = (EngineCb *)c;
    DWORD_PTR r;
    (void)e; (void)a; (void)b;
    if (!p->timeout) send_once();
    else if (InterlockedExchange(&g_send, 0)) {
        SetEvent(g_sending);
        if (SendMessageTimeoutW(g_hwnd, WM_APP, 0, 0, SMTO_NORMAL, p->timeout, &r)) InterlockedIncrement(&g_answered);
    }
    InterlockedIncrement(&p->events);
    return S_OK;
}
static IMFMediaEngineNotifyVtbl g_ec_vtbl = { ec_qi, ec_addref, ec_release, ec_event };
static IMFMediaEngine *make_engine(EngineCb *cb)
{
    IMFMediaEngineClassFactory *f = NULL;
    IMFAttributes *a = NULL;
    IMFMediaEngine *e = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IMFMediaEngineClassFactory, (void **)&f);
    if (!f) { CHECK(FALSE, "class factory %#lx", hr); return NULL; }
    MFCreateAttributes(&a, 1);
    IMFAttributes_SetUnknown(a, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&cb->n);
    hr = IMFMediaEngineClassFactory_CreateInstance(f, MF_MEDIA_ENGINE_AUDIOONLY, a, &e);
    if (hr != S_OK) CHECK(FALSE, "CreateInstance %#lx", hr);
    IMFAttributes_Release(a);
    IMFMediaEngineClassFactory_Release(f);
    return e;
}
static HRESULT engine_event(void *e) { return IMFMediaEngine_SetVolume((IMFMediaEngine *)e, 0.5); }   /* VOLUMECHANGE */
static HRESULT engine_shutdown(void *e) { return IMFMediaEngine_Shutdown((IMFMediaEngine *)e); }
static HRESULT engine_release(void *e) { return IMFMediaEngine_Release((IMFMediaEngine *)e); }
/* the last Release waits for nothing and does not end the engine; Shutdown waits for the callback and answers nothing, so the
 * callback's message has to give up (recorded: sweep185 busy.IMFMediaEngine.{Shutdown,last_Release}.*, answer AL; x64 = x86) */
typedef struct { IMFMediaEngine *e; EngineCb *cb; } EngineWait;
static HRESULT engine_wait(void *p)
{
    EngineWait *w = p;
    g_hwnd = answer_window();
    g_answered = 0;
    ResetEvent(g_sending);
    w->cb->timeout = 300;
    g_send = 1;
    engine_event(w->e);
    CHECK(WaitForSingleObject(g_sending, 3000) == WAIT_OBJECT_0, "the engine's callback was not called");
    HRESULT hr = engine_shutdown(w->e);
    CHECK(w->cb->events > 0, "Shutdown did not wait for the callback");
    CHECK(!g_answered, "Shutdown answered a sent message");
    DestroyWindow(g_hwnd);
    return hr;
}
static void part_engine_window(void)
{
    static EngineCb cb[2] = { { { &g_ec_vtbl }, 0 }, { { &g_ec_vtbl }, 0 } };
    static EngineWait w;
    HRESULT hr;
    IMFMediaEngine *e = make_engine(&cb[0]);
    if (!e) return;
    w = (EngineWait){ e, &cb[0] };
    CHECK(other_thread(engine_wait, &w, &hr) && hr == S_OK, "Shutdown while a callback sends a message to that thread: hangs, or %#lx", hr);
    CHECK(engine_release(e) == 0 && !cb[0].refs, "after Shutdown and Release: %ld references to the callback", cb[0].refs);
    e = make_engine(&cb[1]);
    if (!e) return;
    UNANSWERED(engine_event, engine_release, e, a_.hr > 0);
    CHECK(cb[1].refs > 0, "the last Release without a Shutdown ended the engine");
    CHECK(other_thread(engine_shutdown, e, &hr) && hr == S_OK && !cb[1].refs, "Shutdown after it: %#lx, %ld references to the callback", hr, cb[1].refs);
}
static void part_engine_last_release(void)
{
    static EngineCb cb = { { &g_ec_vtbl }, 0 };
    int late = 0, ended = 0;
    DWORD_PTR all, sys;
    GetProcessAffinityMask(GetCurrentProcess(), &all, &sys);
    SetProcessAffinityMask(GetCurrentProcess(), all & -all);   /* one processor: this thread often runs before the engine's has ended */
    for (int i = 0; i < 1000; i++) {
        IMFMediaEngine *e = make_engine(&cb);
        if (!e) return;
        if (i & 1) IMFMediaEngine_Shutdown(e);
        ULONG left = IMFMediaEngine_Release(e);
        if (!(i & 1)) {   /* without a Shutdown it lives on, holds its callback, and Shutdown ends it (recorded: sweep185, answer AL) */
            if (!left || cb.refs <= 0) ended++;
            if (IMFMediaEngine_Shutdown(e) != S_OK) ended++;
        }
        if (cb.refs) { late++; Sleep(1); }
    }
    SetProcessAffinityMask(GetCurrentProcess(), all);
    CHECK(!late, "%d of 1000 engines lived on after their last Release", late);
    CHECK(!ended, "%d of 500 engines ended with a last Release without Shutdown", ended);
}

/* an event queue: GetEvent answers no sent messages while it waits (run14 sweep151
 * q1440.answer.IMFMediaEventQueue_GetEvent.{MTA,STA}, x64 = x86) */
static const GUID g_no_guid;
static HRESULT queue_event(void *q)
{
    DWORD_PTR r;
    SetEvent(g_sending);
    if (SendMessageTimeoutW(g_hwnd, WM_APP, 0, 0, SMTO_NORMAL, 300, &r)) InterlockedIncrement(&g_answered);
    return IMFMediaEventQueue_QueueEventParamVar((IMFMediaEventQueue *)q, MEUnknown, &g_no_guid, S_OK, NULL);
}
static HRESULT queue_get(void *q)
{
    IMFMediaEvent *e = NULL;
    HRESULT hr = IMFMediaEventQueue_GetEvent((IMFMediaEventQueue *)q, 0, &e);
    if (e) IMFMediaEvent_Release(e);
    return hr;
}
static void part_event_queue_window(void)
{
    static Answer a;
    IMFMediaEventQueue *q = NULL;
    HRESULT hr;
    MFCreateEventQueue(&q);
    a = (Answer){ queue_event, q, queue_get, q, E_FAIL, FALSE, FALSE };
    CHECK(other_thread(answer_wait, &a, &hr) && hr == S_OK && a.sent && a.op_back, "GetEvent does not come back with the event");
    CHECK(!g_answered, "GetEvent answered a sent message");
}

/* the picture in a smaller window: lines are left out, not ANDed into the next */
static void part_render_small(void)
{
    static BYTE data[W * H * 4];
    static LONG image[sizeof(BITMAPINFOHEADER) / 4 + W * H];
    Sample s = { { &g_smp_vtbl }, data, sizeof data, FALSE, 0, FALSE };
    for (int y = 0; y < H; y++) for (int x = 0; x < W; x++) ((DWORD *)data)[y * W + x] = y & 1 ? 0xFF0000 : 0x00FFFF;
    IBaseFilter *f = make_filter(&CLSID_VideoRenderer);
    IPin *in = first_pin(f);
    IMemInputPin *mem = NULL;
    IVideoWindow *vw = NULL;
    IBasicVideo *bv = NULL;
    HRESULT hr;
    CHECK((hr = connect_video(in)) == S_OK, "ReceiveConnection %#lx", hr);
    IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&mem);
    IBaseFilter_QueryInterface(f, &IID_IVideoWindow, (void **)&vw);
    IBaseFilter_QueryInterface(f, &IID_IBasicVideo, (void **)&bv);
    IVideoWindow_put_Caption(vw, (BSTR)L"tt1440small");
    HWND h = FindWindowW(NULL, L"tt1440small");
    CHECK(h != NULL, "no window");
    IBasicVideo_SetDestinationPosition(bv, 0, 0, W, H / 2);
    IBaseFilter_Run(f, 0);
    CHECK((hr = IMemInputPin_Receive(mem, &s.s)) == S_OK, "Receive %#lx", hr);
    HDC dc = GetDC(h);
    int whole = 0;
    for (int y = 0; y < H / 2; y++) { COLORREF c = GetPixel(dc, 5, y); whole += c == RGB(255, 0, 0) || c == RGB(0, 255, 255); }
    CHECK(whole == H / 2, "%d of %d lines have a color of the picture, the first is %#lx", whole, H / 2, GetPixel(dc, 5, 0));
    ReleaseDC(h, dc);
    /* the picture as it came, bottom-up */
    IBaseFilter_Pause(f);
    LONG size = sizeof image;
    CHECK((hr = IBasicVideo_GetCurrentImage(bv, &size, image)) == S_OK && size == sizeof image, "GetCurrentImage %#lx, %ld bytes", hr, size);
    CHECK(((BITMAPINFOHEADER *)image)->biHeight == H && !memcmp((BYTE *)image + sizeof(BITMAPINFOHEADER), data, sizeof data), "another picture");
    IBaseFilter_Stop(f);
    IVideoWindow_Release(vw);
    IBasicVideo_Release(bv);
    IMemInputPin_Release(mem);
    IPin_Release(in);
    IBaseFilter_Release(f);
}

/* the same for the Media Foundation video renderer */
static void part_mf_render_small(void)
{
    WNDCLASSW wc = { .lpfnWndProc = DefWindowProcW, .lpszClassName = L"tt1440video" };
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP | WS_VISIBLE, 0, 0, 64, 32, NULL, NULL, NULL, NULL);
    IMFActivate *act = NULL;
    IMFMediaSink *sink = NULL;
    IMFStreamSink *ss = NULL;
    IMFMediaTypeHandler *th = NULL;
    IMFMediaType *t = NULL;
    IMFPresentationClock *clock = NULL;
    IMFPresentationTimeSource *ts = NULL;
    IMFVideoDisplayControl *vdc = NULL;
    IMFSample *smp = make_sample(64 * 64 * 4);
    IMFMediaBuffer *b = NULL;
    DWORD *p = NULL;
    MFCreateVideoRendererActivate(h, &act);
    HRESULT hr = IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink);
    CHECK(hr == S_OK && sink, "ActivateObject %#lx", hr);
    if (!sink) return;
    IMFSample_GetBufferByIndex(smp, 0, &b);
    IMFMediaBuffer_Lock(b, (BYTE **)&p, NULL, NULL);
    for (int i = 0; i < 64 * 64; i++) p[i] = i / 64 & 1 ? 0xFF0000 : 0x00FFFF;
    IMFMediaBuffer_Unlock(b);
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    IMFMediaType_SetUINT64(t, &MF_MT_FRAME_SIZE, 64ull << 32 | 64);
    IMFMediaType_SetUINT32(t, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss);
    IMFStreamSink_GetMediaTypeHandler(ss, &th);
    CHECK((hr = IMFMediaTypeHandler_SetCurrentMediaType(th, t)) == S_OK, "SetCurrentMediaType %#lx", hr);
    MFGetService((IUnknown *)sink, &MR_VIDEO_RENDER_SERVICE, &IID_IMFVideoDisplayControl, (void **)&vdc);
    CHECK(vdc != NULL, "no IMFVideoDisplayControl");
    if (vdc) { IMFVideoDisplayControl_SetAspectRatioMode(vdc, MFVideoARMode_None); IMFVideoDisplayControl_Release(vdc); }
    MFCreatePresentationClock(&clock);
    MFCreateSystemTimeSource(&ts);
    IMFPresentationClock_SetTimeSource(clock, ts);
    IMFMediaSink_SetPresentationClock(sink, clock);
    IMFPresentationClock_Start(clock, 0);
    HDC dc = GetDC(h);
    PatBlt(dc, 0, 0, 64, 32, WHITENESS);
    CHECK((hr = IMFStreamSink_ProcessSample(ss, smp)) == S_OK, "ProcessSample %#lx", hr);
    for (int i = 0; i < 300 && GetPixel(dc, 5, 31) == RGB(255, 255, 255); i++) Sleep(10);
    int whole = 0;
    for (int y = 0; y < 32; y++) { COLORREF c = GetPixel(dc, 5, y); whole += c == RGB(255, 0, 0) || c == RGB(0, 255, 255); }
    CHECK(whole == 32, "%d of 32 lines have a color of the picture, the first is %#lx", whole, GetPixel(dc, 5, 0));
    ReleaseDC(h, dc);
    IMFMediaSink_Shutdown(sink);
    DestroyWindow(h);
}

/* the renderer's clock never runs backwards or stands: another rate plays past the audio written so far */
static LONGLONG audio_time(void)
{
    LONGLONG t = -1;
    HRESULT hr = IMFPresentationClock_GetTime(g_audio.clock, &t);
    CHECK(hr == S_OK, "GetTime %#lx", hr);
    return t / 10000;
}
static void part_audio_rate(void)
{
    static Silence a, b;
    for (int paused = 0; paused < 2; paused++) {
        IMFRateControl *rc = NULL;
        if (audio_open() && IMFPresentationClock_QueryInterface(g_audio.clock, &IID_IMFRateControl, (void **)&rc) == S_OK) {
            HRESULT hr;
            IMFPresentationClock_Start(g_audio.clock, 0);
            audio_sample(&a, 0, 100);
            Sleep(50);
            CHECK((hr = IMFRateControl_SetRate(rc, FALSE, 2.0f)) == S_OK, "SetRate(2) %#lx", hr);
            Sleep(300);
            if (paused) IMFPresentationClock_Pause(g_audio.clock);
            LONGLONG t1 = audio_time();
            CHECK(t1 >= 500, "%lld ms after 300 ms at rate 2", t1);
            CHECK((hr = IMFRateControl_SetRate(rc, FALSE, 1.0f)) == S_OK, "SetRate(1) %#lx", hr);
            if (paused) IMFPresentationClock_Start(g_audio.clock, 0x7fffffffffffffffLL);
            LONGLONG t2 = audio_time();
            CHECK(t2 >= t1, "back at rate 1%s: the clock goes from %lld to %lld ms", paused ? " in a pause" : "", t1, t2);
            /* audio in the future: the clock gets there */
            audio_sample(&b, (int)t2 + 300, 100);
            for (int i = 0; i < 300 && audio_time() < t2 + 300; i++) Sleep(10);
            LONGLONG t3 = audio_time();
            CHECK(t3 >= t2 + 300, "the clock stands at %lld ms", t3);
        } else CHECK(FALSE, "no rate control");
        if (rc) IMFRateControl_Release(rc);
        audio_close();
    }
}
/* no audio at all for 300 ms, at the start and later: the clock waits for it, and the sound that starts then is heard to
 * its end (inferred: not recorded on Windows) */
static void part_audio_late(void)
{
    static Silence a, b;
    for (int later = 0; later < 2; later++) {
        if (audio_open()) {
            ULONGLONG t0 = GetTickCount64();
            IMFPresentationClock_Start(g_audio.clock, 0);
            if (later) audio_sample(&a, 0, 100);
            Sleep(later ? 400 : 300);
            LONGLONG t = audio_time();
            CHECK(t <= 100, "the clock is at %lld ms without audio", t);
            audio_sample(&b, later ? 100 : 0, 500);
            audio_marker(t0, later ? 880 : 780);
        }
        audio_close();
    }
}

/* sound in small pieces with gaps: the clock stands and goes on, and no reader sees it go back or below 0 */
typedef struct { LONG reads, back, below; LONGLONG most; } ClockReader;
static volatile LONG g_reading;
static DWORD WINAPI clock_reader(void *p)
{
    ClockReader *r = p;
    LONGLONG last = 0, t, sys;
    while (g_reading) {
        if (IMFPresentationClock_GetCorrelatedTime(g_audio.clock, 0, &t, &sys) != S_OK) continue;
        r->reads++;
        if (t < 0) r->below++;
        if (t < last) { r->back++; if (last - t > r->most) r->most = last - t; }
        last = t;
    }
    return 0;
}
static void part_audio_readers(void)
{
    static Silence b[150];
    static ClockReader r[3];
    HANDLE h[3];
    if (audio_open()) {
        IMFPresentationClock_Start(g_audio.clock, 0);
        g_reading = 1;
        for (int i = 0; i < 3; i++) h[i] = CreateThread(NULL, 0, clock_reader, &r[i], 0, NULL);
        for (int i = 0; i < 150; i++, Sleep(12)) audio_sample(&b[i], i * 5, 5);
        g_reading = 0;
        CHECK(WaitForMultipleObjects(3, h, TRUE, 3000) == WAIT_OBJECT_0, "the readers hang");
        for (int i = 0; i < 3; i++) {
            CHECK(r[i].reads > 0 && !r[i].back && !r[i].below, "%ld reads: %ld steps back (up to %lld us), %ld below 0", r[i].reads, r[i].back, r[i].most / 10, r[i].below);
            CloseHandle(h[i]);
        }
    }
    audio_close();
}
/* the end marker a while after the last sound: the clock goes on from where it stood */
static void part_audio_late_marker(void)
{
    static Silence a;
    if (audio_open()) {
        IMFPresentationClock_Start(g_audio.clock, 0);
        audio_sample(&a, 0, 100);
        Sleep(600);
        ULONGLONG t0 = GetTickCount64();
        LONGLONG before = audio_time();
        audio_marker(t0, 0);
        LONGLONG after = audio_time(), passed = (LONGLONG)(GetTickCount64() - t0);
        CHECK(before <= 100 && after >= before && after - before <= passed + 20, "the clock goes from %lld to %lld ms in %lld ms", before, after, passed);
    }
    audio_close();
}

/* The parts, each in one half. "wave_1440_media_lock_faults.exe directshow" and "... mediafoundation" run one half each, for two
 * run lines side by side; without an argument all of them run. */
static const char *const g_groups[] = { "directshow", "run", "state", "mediafoundation", "mfwindow", "mfclock", "mfaudio", "mfplay", "clock", "rate" };
static const struct { const char *name; void (*fn)(void); const char *group; } g_parts[] = {
#define DS(x) { #x, part_##x, "directshow" }
#define RUN(x) { #x, part_##x, "run" }
#define STATE(x) { #x, part_##x, "state" }
#define MF(x) { #x, part_##x, "mediafoundation" }
#define MFWIN(x) { #x, part_##x, "mfwindow" }
#define MFCLOCK(x) { #x, part_##x, "mfclock" }
#define MFAUDIO(x) { #x, part_##x, "mfaudio" }
#define PLAY(x) { #x, part_##x, "mfplay" }
#define CLOCK(x) { #x, part_##x, "clock" }
#define RATE(x) { #x, part_##x, "rate" }
    DS(filter), DS(vmr_config), DS(vmr_size), DS(vmr_position), DS(evr), DS(video_samples), DS(audio_samples), DS(grabber), DS(async_reader),
    DS(graph_names), RUN(run_stop), RUN(run_stop_pausing), RUN(pause_run_pausing), RUN(graph_last_release), RUN(run_pause), RUN(run_stop_inside), RUN(run_stop_window),
    DS(render_window), DS(stop_inside_stop), DS(paused_state_window), DS(eos_clock_raises), DS(render_file), DS(event_window), DS(stream_thread_window), DS(stop_full_renderer), DS(seek_last_release), DS(notify_window),
    STATE(run_state_window), STATE(run_state_reenter), STATE(run_release_now), STATE(run_release_loop), DS(filter_run_order), DS(filter_run_cueing), DS(seek_cueing),
    MF(queue_alloc), MF(queue_serial), MF(queue_shared), MF(queue_mmcss), MF(queue_timer), MF(queue_periodic), MF(queue_leaks), MF(queue_window),
    MF(stream_raises), MF(file_stream), MF(reader), MF(source_raises), MF(grabber_sink_raises), MF(sink_events), MF(sink_events_reenter), MF(file_sink_raises),
    MF(reader_raises), MF(source_pause_raises), MF(source_stop_raises), MF(source_position), MFWIN(source_window), MFWIN(resolver_window), MFWIN(grabber_sink_window), MF(file_sink_leaks), MFWIN(file_sink_window),
    MFCLOCK(sink_last_release), MFCLOCK(clock_last_release), MFAUDIO(audio_start_order), MFAUDIO(audio_gap), CLOCK(audio_pause_inside), DS(dmo_receive_raises), DS(dmo_stop_raises), DS(dmo_flush_raises), DS(dmo_stop_receive), DS(pin_connect_raises),
    MF(ended), PLAY(mfplay_window), PLAY(mfplay_sta), PLAY(mfplay_modal), MFWIN(engine_window), MFCLOCK(engine_last_release), MFWIN(event_queue_window), DS(render_small), MF(mf_render_small), RATE(audio_rate), RATE(audio_late), CLOCK(audio_readers), RATE(audio_late_marker),
};

int main(int argc, char **argv)
{
    HRESULT hr;
    const char *only = argc > 1 ? argv[1] : NULL;
    const char *group = NULL;
    for (size_t k = 0; only && k < sizeof g_groups / sizeof *g_groups; k++) if (!strcmp(only, g_groups[k])) group = g_groups[k];
    if (group) only = NULL;
    for (size_t i = 0; i < sizeof g_parts / sizeof *g_parts; i++) {   /* a part in no group would be lost, one twice in the table runs twice */
        int groups = 0;
        for (size_t k = 0; k < sizeof g_groups / sizeof *g_groups; k++) groups += !strcmp(g_groups[k], g_parts[i].group);
        for (size_t k = 0; k < i; k++) groups += !strcmp(g_parts[k].name, g_parts[i].name);
        if (groups != 1) { g_fail++; printf("FAIL: part %s is in %d groups\n", g_parts[i].name, groups); }
    }
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    if (!group || !strcmp(group, "mediafoundation") || hr != S_OK) CHECK(hr == S_OK, "MFStartup %#lx", hr);   /* counted in one group */
    g_bad = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    AddVectoredExceptionHandler(1, on_fault);
    g_sending = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (size_t i = 0; i < sizeof g_parts / sizeof *g_parts; i++) {
        if ((only && strcmp(only, g_parts[i].name)) || (group && strcmp(group, g_parts[i].group))) continue;
        g_part = g_parts[i].name;
        g_parts[i].fn();
    }
    if (!group || !strcmp(group, "directshow") || !*g_part) CHECK(*g_part, "no part '%s'", only ? only : "");
    printf("%d passed, %d failed\n", g_pass, g_fail);
    if (!g_fail) printf("wave_1440_media_lock_faults OK\n");
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), g_fail != 0);   /* a thread that hangs in a failing run must not hold the exit */
    return 0;
}
