/*
 * DirectShow and Media Foundation calls that meet a bad pointer or a raising object of the program while Titania works
 * on them: the exception reaches the program (it used to end the process, when one of Titania's locks was held), no
 * lock and no "in progress" mark stays behind (a second thread still gets through), and Pause or Stop wins over an
 * IMediaControl::Run that is still cueing or starting its filters.
 *
 * "wave_1440_media_lock_faults.exe <part>" runs one part only.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <dshow.h>
#include <d3d9.h>
#include <vmr9.h>
#include <evr.h>
#include <qedit.h>
#include <shlwapi.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mfreadwrite.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

STDAPI MFCreateMFByteStreamOnStream(IStream *stream, IMFByteStream **out);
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
typedef struct { IMediaSample s; BYTE *data; LONG len; BOOL raise_pointer; LONG pointer_calls; } Sample;
static HRESULT WINAPI smp_pointer(IMediaSample *s, BYTE **p)
{
    Sample *m = (Sample *)s;
    InterlockedIncrement(&m->pointer_calls);
    if (m->raise_pointer) *(volatile BYTE *)g_bad = 1;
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
typedef struct { IStream s; volatile BOOL raise; ULONGLONG size; ULONGLONG pos; } Stream;
static HRESULT WINAPI st_qi(IStream *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_ISequentialStream) || IsEqualGUID(iid, &IID_IStream)) { *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI st_read(IStream *s, void *p, ULONG n, ULONG *got)
{
    Stream *m = (Stream *)s;
    if (m->raise) *(volatile BYTE *)g_bad = 1;
    if (m->pos >= m->size) n = 0;
    memset(p, 0, n);
    m->pos += n;
    if (got) *got = n;
    return S_OK;
}
static HRESULT WINAPI st_write(IStream *s, const void *p, ULONG n, ULONG *put)
{
    Stream *m = (Stream *)s;
    (void)p;
    if (m->raise) *(volatile BYTE *)g_bad = 1;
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
    .QueryInterface = st_qi, .AddRef = (void *)one_ref, .Release = (void *)one_ref,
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
    IBaseFilter *f = windowless(&cfg, &wl);
    RAISES(IVMRFilterConfig9_GetNumberOfStreams(cfg, BAD(DWORD)));
    THROUGH(vmr_streams, cfg);
    RAISES(IVMRFilterConfig9_GetRenderingPrefs(cfg, BAD(DWORD)));
    THROUGH(vmr_streams, cfg);
    RAISES(IVMRFilterConfig9_GetRenderingMode(cfg, BAD(DWORD)));
    THROUGH(vmr_streams, cfg);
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
    THROUGH(vmr_size, wl);
    RAISES(IVMRWindowlessControl9_GetMinIdealVideoSize(wl, BAD(LONG), &a));
    RAISES(IVMRWindowlessControl9_GetAspectRatioMode(wl, BAD(DWORD)));
    RAISES(IVMRWindowlessControl9_GetVideoPosition(wl, &rc, BAD(RECT)));
    THROUGH(vmr_size, wl);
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
    THROUGH(vmr_size, wl);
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
    IBaseFilter_QueryInterface(f, &IID_IMFGetService, (void **)&gs);
    if (gs) IMFGetService_GetService(gs, &render_service, &IID_IMFVideoDisplayControl, (void **)&d);
    CHECK(d != NULL, "no IMFVideoDisplayControl");
    if (!d) return;
    RAISES(IMFVideoDisplayControl_GetNativeVideoSize(d, BAD(SIZE), NULL));
    THROUGH(evr_size, d);
    RAISES(IMFVideoDisplayControl_GetVideoPosition(d, &n, BAD(RECT)));
    RAISES(IMFVideoDisplayControl_SetVideoPosition(d, NULL, BAD(RECT)));
    THROUGH(evr_size, d);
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
    THROUGH(dest_pos, bv);
    IBaseFilter_Run(f, 0);
    CHECK((hr = IMemInputPin_Receive(mem, &good.s)) == S_OK, "Receive %#lx", hr);
    RAISES(IMemInputPin_Receive(mem, &bad.s));
    THROUGH(video_size, bv);
    THROUGH(dest_pos, bv);
    CHECK((hr = IMemInputPin_Receive(mem, &good.s)) == S_OK, "Receive after the bad sample %#lx", hr);
    THROUGH(stop_filter, f);
    IBaseFilter_Run(f, 0);
    CHECK((hr = IMemInputPin_Receive(mem, &good.s)) == S_OK, "Receive after Stop %#lx", hr);
    IBaseFilter_Pause(f);
    CHECK(IBasicVideo_GetCurrentImage(bv, &size, BAD(LONG)) == E_POINTER, "a bad pointer");
    THROUGH(dest_pos, bv);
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
    RAISES(IMemInputPin_Receive(mem, &s.s));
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
    CHECK(FAILED(ISampleGrabber_SetMediaType(g, BAD(AM_MEDIA_TYPE))), "SetMediaType");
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
    RAISES(IAsyncReader_Length(r, &len, BAD(LONGLONG)));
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
    THROUGH(graph_find, g);
    IGraphBuilder_Release(g);
    IBaseFilter_Release(f);
}

/* ---- Run against Pause and Stop ---- */
typedef struct {
    IBaseFilter f;
    volatile LONG state;           /* what the last call asked for */
    volatile LONG cueing;          /* GetState: VFW_S_STATE_INTERMEDIATE */
    volatile LONG runs;
    HANDLE in_run;                 /* set when Run is called */
    DWORD run_ms;                  /* Run takes this long */
    IMediaControl *stop_in_run;    /* Run calls Stop of the graph */
    HWND send_in_run;              /* Run sends a message to this window */
    volatile LONG answered;
    IFilterGraph *graph;
    WCHAR name[32];
} Filter;
static HRESULT WINAPI fl_qi(IBaseFilter *f, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IPersist) || IsEqualGUID(iid, &IID_IMediaFilter) || IsEqualGUID(iid, &IID_IBaseFilter)) { *out = f; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI fl_clsid(IBaseFilter *f, CLSID *c) { (void)f; memset(c, 1, sizeof *c); return S_OK; }
static HRESULT WINAPI fl_stop(IBaseFilter *f) { InterlockedExchange(&((Filter *)f)->state, State_Stopped); return S_OK; }
static HRESULT WINAPI fl_pause(IBaseFilter *f) { InterlockedExchange(&((Filter *)f)->state, State_Paused); return ((Filter *)f)->cueing ? S_FALSE : S_OK; }
static HRESULT WINAPI fl_run(IBaseFilter *f, REFERENCE_TIME t)
{
    Filter *m = (Filter *)f;
    (void)t;
    InterlockedIncrement(&m->runs);
    SetEvent(m->in_run);
    if (m->run_ms) Sleep(m->run_ms);
    if (m->send_in_run) InterlockedExchange(&m->answered, (LONG)SendMessageW(m->send_in_run, WM_APP, 0, 0));
    if (m->stop_in_run) IMediaControl_Stop(m->stop_in_run);
    InterlockedExchange(&m->state, State_Running);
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
static HRESULT WINAPI fl_join(IBaseFilter *f, IFilterGraph *g, LPCWSTR n) { ((Filter *)f)->graph = g; lstrcpynW(((Filter *)f)->name, n ? n : L"", 32); return S_OK; }
static HRESULT WINAPI fl_vendor(IBaseFilter *f, LPWSTR *v) { (void)f; (void)v; return E_NOTIMPL; }
static IBaseFilterVtbl g_fl_vtbl = { fl_qi, (void *)one_ref, (void *)one_ref, fl_clsid, fl_stop, fl_pause, fl_run, fl_state,
                                     fl_setclock, fl_getclock, fl_pins, fl_find, fl_info, fl_join, fl_vendor };

typedef struct { IGraphBuilder *g; IMediaControl *mc; Filter f[2]; } RunTest;
static void run_test_open(RunTest *t)
{
    memset(t, 0, sizeof *t);
    CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&t->g);
    IGraphBuilder_QueryInterface(t->g, &IID_IMediaControl, (void **)&t->mc);
    for (int i = 0; i < 2; i++) {
        t->f[i].f.lpVtbl = &g_fl_vtbl;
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
    both_in(&t, State_Stopped, "Stop from a filter's Run");
    CHECK(t.f[0].runs + t.f[1].runs == 1, "filters started after the Stop: %ld and %ld runs", t.f[0].runs, t.f[1].runs);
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

/* ================================================================== Media Foundation */
typedef struct { IMFAsyncCallback cb; volatile LONG raise; volatile LONG calls; HANDLE done; IMFMediaSink *ask; } Callback;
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
    InterlockedIncrement(&((Callback *)c)->calls);
    SetEvent(((Callback *)c)->done);
    return S_OK;
}
static IMFAsyncCallbackVtbl g_cb_vtbl = { cb_qi, (void *)one_ref, (void *)one_ref, cb_params, cb_invoke };
static Callback g_cb = { { &g_cb_vtbl }, 0, 0, NULL, NULL };

static HRESULT queue_ok(void *p) { DWORD q; (void)p; HRESULT hr = MFAllocateWorkQueue(&q); if (hr == S_OK) MFUnlockWorkQueue(q); return hr; }
static void part_queue_alloc(void)
{
    RAISES(MFAllocateWorkQueue(BAD(DWORD)));
    THROUGH(queue_ok, NULL);
}
static void part_queue_serial(void)
{
    RAISES(MFAllocateSerialWorkQueue(MFASYNC_CALLBACK_QUEUE_STANDARD, BAD(DWORD)));
    THROUGH(queue_ok, NULL);
}
static void part_queue_shared(void)
{
    DWORD q = 0, q2 = 0, task = 0, task2 = 0;
    RAISES(MFLockSharedWorkQueue(BAD(WCHAR), 0, &task, &q));
    THROUGH(queue_ok, NULL);
    RAISES(MFLockSharedWorkQueue(L"Games", 0, BAD(DWORD), &q));
    RAISES(MFLockSharedWorkQueue(L"Games", 0, &task, BAD(DWORD)));
    THROUGH(queue_ok, NULL);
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
    THROUGH(queue_ok, NULL);
    RAISES(MFBeginRegisterWorkQueueWithMMCSS(q, BAD(WCHAR), 0, &g_cb.cb, NULL));
    THROUGH(queue_ok, NULL);
    RAISES(MFRegisterPlatformWithMMCSS(BAD(WCHAR), &task, 0));
    THROUGH(queue_ok, NULL);
    CHECK(MFRegisterPlatformWithMMCSS(L"Games", &task, 0) == S_OK && task, "MFRegisterPlatformWithMMCSS");
    RAISES(MFGetWorkQueueMMCSSTaskId(MFASYNC_CALLBACK_QUEUE_STANDARD, BAD(DWORD)));
    THROUGH(queue_ok, NULL);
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
static void CALLBACK periodic(IUnknown *p) { (void)p; InterlockedIncrement(&g_cb.calls); }
static void part_queue_periodic(void)
{
    g_cb.calls = 0;
    RAISES(MFAddPeriodicCallback((MFPERIODICCALLBACK)(void *)periodic, NULL, BAD(DWORD)));
    THROUGH(timer_ok, NULL);
    Sleep(30);
    CHECK(!g_cb.calls, "a periodic callback whose call raised runs");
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
    CHECK(IMFSourceReader_GetStreamSelection(r, 0, BAD(BOOL)) == E_POINTER, "a bad pointer");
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

/* the program's media source, which raises in Start */
typedef struct { IMFMediaSource s; volatile LONG raise; LONG starts; IMFMediaEventQueue *q; } Source;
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
    (void)pd; (void)f; (void)v;
    InterlockedIncrement(&m->starts);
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
    CHECK(IMFSourceReader_GetStreamSelection(r, 0, BAD(BOOL)) == E_POINTER, "a bad pointer");
    THROUGH(reader_type, r);
    RAISES(read_one(r));
    src.raise = 0;
    CHECK(src.starts == 1, "%ld starts", src.starts);
    CHECK(other_thread(read_one, r, &hr), "ReadSample hangs after the source raised in Start");
    CHECK(src.starts == 2, "%ld starts after the second ReadSample (%#lx)", src.starts, hr);
}

/* ---- the sample grabber sink ---- */
typedef struct { IMFSampleGrabberSinkCallback cb; volatile LONG raise, samples; } GrabCb;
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
    if (g->raise) *(volatile BYTE *)g_bad = 1;
    return S_OK;
}
static HRESULT WINAPI gc_shutdown(IMFSampleGrabberSinkCallback *c) { (void)c; return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl g_gc_vtbl = { gc_qi, (void *)one_ref, (void *)one_ref, gc_start, gc_time, gc_time, gc_time, gc_rate, gc_clock, gc_sample, gc_shutdown };
static GrabCb g_grab = { { &g_gc_vtbl }, 0, 0 };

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
    RAISES(IMFStreamSink_ProcessSample(ss, s));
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

static const struct { const char *name; void (*fn)(void); } g_parts[] = {
#define P(x) { #x, part_##x }
    P(filter), P(vmr_config), P(vmr_size), P(vmr_position), P(evr), P(video_samples), P(audio_samples), P(grabber), P(async_reader),
    P(graph_names), P(run_stop), P(run_pause), P(run_stop_inside), P(run_stop_window),
    P(queue_alloc), P(queue_serial), P(queue_shared), P(queue_mmcss), P(queue_timer), P(queue_periodic),
    P(stream_raises), P(file_stream), P(reader), P(source_raises), P(grabber_sink_raises), P(sink_events), P(sink_events_reenter), P(file_sink_raises),
};

int main(int argc, char **argv)
{
    HRESULT hr;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(hr == S_OK, "MFStartup %#lx", hr);
    g_bad = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    AddVectoredExceptionHandler(1, on_fault);
    for (size_t i = 0; i < sizeof g_parts / sizeof *g_parts; i++) {
        if (argc > 1 && strcmp(argv[1], g_parts[i].name)) continue;
        g_part = g_parts[i].name;
        g_parts[i].fn();
    }
    printf("%d passed, %d failed\n", g_pass, g_fail);
    if (!g_fail) printf("wave_1440_media_lock_faults OK\n");
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), g_fail != 0);   /* a thread that hangs in a failing run must not hold the exit */
    return 0;
}
