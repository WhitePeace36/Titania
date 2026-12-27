/*
 * Wave 908 regression test: DirectShow (quartz + qcap) Win11 10.0.26100 conformance & Matrix OK->EXC zero-kill.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <dshow.h>
#include <vfwmsgs.h>
#include <stdio.h>
#include <stddef.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); \
        g_fails++; \
    } \
} while (0)

#define CHECK_HR(expr, exp) do { \
    HRESULT _hr = (expr); \
    if (_hr != (exp)) { \
        fprintf(stderr, "FAIL %s:%d: %s -> 0x%08lx (expected 0x%08lx)\n", \
                __FILE__, __LINE__, #expr, (unsigned long)_hr, (unsigned long)(exp)); \
        g_fails++; \
    } \
} while (0)

static const GUID kIID_IAMDirectSound        = { 0x546f4260, 0xd53e, 0x11cf, { 0xb3, 0xf0, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5 } };
static const GUID kIID_IDirectSound3DBuffer  = { 0x279afa86, 0x4981, 0x11ce, { 0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60 } };
static const GUID kIID_IDirectDrawVideo      = { 0x36d39eb0, 0xdd75, 0x11ce, { 0xbf, 0x0e, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID kIID_IQualProp             = { 0x1bd0ecb0, 0xf8e2, 0x11ce, { 0xaa, 0xc6, 0x00, 0x20, 0xaf, 0x0b, 0x99, 0xa3 } };
static const GUID kIID_IMpegAudioDecoder     = { 0xb45dd570, 0x3c77, 0x11d1, { 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75 } };
static const GUID kIID_IAMStreamControl      = { 0x36b73881, 0xc2c8, 0x11cf, { 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60 } };
static const GUID kIID_IAMStreamSelect       = { 0xc1960960, 0x17f5, 0x11d1, { 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75 } };
static const GUID kCLSID_MPEGLayer3Decoder   = { 0x38be3000, 0xdbf4, 0x11d0, { 0x86, 0x0e, 0x00, 0xa0, 0x24, 0xcf, 0xef, 0x6d } };
static const GUID kCLSID_WAVEParser          = { 0xd51bd5a1, 0x7548, 0x11cf, { 0xa5, 0x20, 0x00, 0x80, 0xc7, 0x7e, 0xf5, 0x8a } };

/* Minimal mock pin supporting optional IAsyncReader (for WAVEParser) and IMemInputPin (for SmartTee) */
typedef struct MockPin {
    IPin pin;
    IAsyncReader reader;
    IMemInputPin memin;
    PIN_DIRECTION dir;
    IPin *peer;
    IMemAllocator *alloc;
    const BYTE *data;
    ULONG data_len;
    LONG received;
} MockPin;

static MockPin *mp_from_reader(IAsyncReader *r) { return (MockPin *)((char *)r - offsetof(MockPin, reader)); }
static MockPin *mp_from_memin(IMemInputPin *m)  { return (MockPin *)((char *)m - offsetof(MockPin, memin)); }

static HRESULT WINAPI mp_qi(IPin *iface, REFIID iid, void **out)
{
    MockPin *p = (MockPin *)iface;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) { *out = &p->pin; return S_OK; }
    if (p->data && IsEqualIID(iid, &IID_IAsyncReader)) { *out = &p->reader; return S_OK; }
    if (p->dir == PINDIR_INPUT && IsEqualIID(iid, &IID_IMemInputPin)) { *out = &p->memin; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mp_addref(IPin *iface) { (void)iface; return 2; }
static ULONG WINAPI mp_release(IPin *iface) { (void)iface; return 1; }
static HRESULT WINAPI mp_connect(IPin *iface, IPin *recv, const AM_MEDIA_TYPE *mt) { (void)iface; (void)recv; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI mp_recv_conn(IPin *iface, IPin *conn, const AM_MEDIA_TYPE *mt)
{
    MockPin *p = (MockPin *)iface;
    (void)mt;
    p->peer = conn;
    return S_OK;
}
static HRESULT WINAPI mp_disconnect(IPin *iface) { ((MockPin *)iface)->peer = NULL; return S_OK; }
static HRESULT WINAPI mp_connected_to(IPin *iface, IPin **out)
{
    MockPin *p = (MockPin *)iface;
    if (!p->peer) { *out = NULL; return VFW_E_NOT_CONNECTED; }
    *out = p->peer;
    IPin_AddRef(p->peer);
    return S_OK;
}
static HRESULT WINAPI mp_conn_mt(IPin *iface, AM_MEDIA_TYPE *mt) { (void)iface; memset(mt, 0, sizeof(*mt)); return S_OK; }
static HRESULT WINAPI mp_pin_info(IPin *iface, PIN_INFO *info)
{
    MockPin *p = (MockPin *)iface;
    memset(info, 0, sizeof(*info));
    info->dir = p->dir;
    return S_OK;
}
static HRESULT WINAPI mp_dir(IPin *iface, PIN_DIRECTION *d) { *d = ((MockPin *)iface)->dir; return S_OK; }
static HRESULT WINAPI mp_id(IPin *iface, LPWSTR *id) { (void)iface; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mp_accept(IPin *iface, const AM_MEDIA_TYPE *mt) { (void)iface; (void)mt; return S_OK; }
static HRESULT WINAPI mp_enum_mt(IPin *iface, IEnumMediaTypes **e) { (void)iface; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mp_int_conn(IPin *iface, IPin **pins, ULONG *n) { (void)iface; (void)pins; *n = 0; return E_NOTIMPL; }
static HRESULT WINAPI mp_eos(IPin *iface) { (void)iface; return S_OK; }
static HRESULT WINAPI mp_bf(IPin *iface) { (void)iface; return S_OK; }
static HRESULT WINAPI mp_ef(IPin *iface) { (void)iface; return S_OK; }
static HRESULT WINAPI mp_ns(IPin *iface, REFERENCE_TIME t0, REFERENCE_TIME t1, double r) { (void)iface; (void)t0; (void)t1; (void)r; return S_OK; }

static IPinVtbl g_mp_pin_vtbl = {
    mp_qi, mp_addref, mp_release, mp_connect, mp_recv_conn, mp_disconnect,
    mp_connected_to, mp_conn_mt, mp_pin_info, mp_dir, mp_id, mp_accept,
    mp_enum_mt, mp_int_conn, mp_eos, mp_bf, mp_ef, mp_ns
};

static HRESULT WINAPI mr_qi(IAsyncReader *iface, REFIID iid, void **out) { return mp_qi(&mp_from_reader(iface)->pin, iid, out); }
static ULONG WINAPI mr_addref(IAsyncReader *iface) { (void)iface; return 2; }
static ULONG WINAPI mr_release(IAsyncReader *iface) { (void)iface; return 1; }
static HRESULT WINAPI mr_req_alloc(IAsyncReader *iface, IMemAllocator *p, ALLOCATOR_PROPERTIES *pr, IMemAllocator **out) { (void)iface; (void)p; (void)pr; *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mr_req(IAsyncReader *iface, IMediaSample *s, DWORD_PTR u) { (void)iface; (void)s; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI mr_wait(IAsyncReader *iface, DWORD t, IMediaSample **s, DWORD_PTR *u) { (void)iface; (void)t; *s = NULL; *u = 0; return E_NOTIMPL; }
static HRESULT WINAPI mr_sync_aligned(IAsyncReader *iface, IMediaSample *s) { (void)iface; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mr_sync(IAsyncReader *iface, LONGLONG pos, LONG len, BYTE *buf)
{
    MockPin *p = mp_from_reader(iface);
    if (pos < 0 || len < 0 || (ULONG)pos > p->data_len) return E_FAIL;
    ULONG avail = p->data_len - (ULONG)pos;
    ULONG n = (ULONG)len < avail ? (ULONG)len : avail;
    if (n) memcpy(buf, p->data + pos, n);
    return n == (ULONG)len ? S_OK : S_FALSE;
}
static HRESULT WINAPI mr_len(IAsyncReader *iface, LONGLONG *tot, LONGLONG *avail)
{
    MockPin *p = mp_from_reader(iface);
    if (tot) *tot = p->data_len;
    if (avail) *avail = p->data_len;
    return S_OK;
}
static HRESULT WINAPI mr_bf(IAsyncReader *iface) { (void)iface; return S_OK; }
static HRESULT WINAPI mr_ef(IAsyncReader *iface) { (void)iface; return S_OK; }

static IAsyncReaderVtbl g_mp_reader_vtbl = {
    mr_qi, mr_addref, mr_release, mr_req_alloc, mr_req, mr_wait,
    mr_sync_aligned, mr_sync, mr_len, mr_bf, mr_ef
};

static HRESULT WINAPI mm_qi(IMemInputPin *iface, REFIID iid, void **out) { return mp_qi(&mp_from_memin(iface)->pin, iid, out); }
static ULONG WINAPI mm_addref(IMemInputPin *iface) { (void)iface; return 2; }
static ULONG WINAPI mm_release(IMemInputPin *iface) { (void)iface; return 1; }
static HRESULT WINAPI mm_get_alloc(IMemInputPin *iface, IMemAllocator **out)
{
    MockPin *p = mp_from_memin(iface);
    if (!p->alloc) return VFW_E_NO_ALLOCATOR;
    *out = p->alloc;
    IMemAllocator_AddRef(p->alloc);
    return S_OK;
}
static HRESULT WINAPI mm_notify_alloc(IMemInputPin *iface, IMemAllocator *a, BOOL ro)
{
    MockPin *p = mp_from_memin(iface);
    (void)ro;
    if (p->alloc) IMemAllocator_Release(p->alloc);
    p->alloc = a;
    if (a) IMemAllocator_AddRef(a);
    return S_OK;
}
static HRESULT WINAPI mm_get_req(IMemInputPin *iface, ALLOCATOR_PROPERTIES *pr) { (void)iface; memset(pr, 0, sizeof(*pr)); return S_OK; }
static HRESULT WINAPI mm_receive(IMemInputPin *iface, IMediaSample *s)
{
    (void)s;
    mp_from_memin(iface)->received++;
    return S_OK;
}
static HRESULT WINAPI mm_receive_multi(IMemInputPin *iface, IMediaSample **s, LONG n, LONG *done)
{
    (void)iface; (void)s; (void)n;
    if (done) *done = 0;
    return S_OK;
}
static HRESULT WINAPI mm_can_block(IMemInputPin *iface) { (void)iface; return S_FALSE; }

static IMemInputPinVtbl g_mp_memin_vtbl = {
    mm_qi, mm_addref, mm_release, mm_get_alloc, mm_notify_alloc, mm_get_req,
    mm_receive, mm_receive_multi, mm_can_block
};

static void mp_init(MockPin *p, PIN_DIRECTION dir, const BYTE *data, ULONG data_len)
{
    memset(p, 0, sizeof(*p));
    p->pin.lpVtbl = &g_mp_pin_vtbl;
    p->reader.lpVtbl = &g_mp_reader_vtbl;
    p->memin.lpVtbl = &g_mp_memin_vtbl;
    p->dir = dir;
    p->data = data;
    p->data_len = data_len;
}

/* Stack-allocated IQualityControl sink to verify weak-pointer semantics (no AddRef/Release UAF) */
typedef struct {
    IQualityControl iface;
    LONG notified;
} StackQC;

static HRESULT WINAPI sqc_qi(IQualityControl *iface, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IQualityControl)) {
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sqc_addref(IQualityControl *iface) { (void)iface; return 2; }
static ULONG WINAPI sqc_release(IQualityControl *iface) { (void)iface; return 1; }
static HRESULT WINAPI sqc_notify(IQualityControl *iface, IBaseFilter *sender, Quality q)
{
    StackQC *s = (StackQC *)iface;
    (void)sender; (void)q;
    s->notified++;
    return S_OK;
}
static HRESULT WINAPI sqc_setsink(IQualityControl *iface, IQualityControl *sink)
{
    (void)iface; (void)sink;
    return S_OK;
}
static IQualityControlVtbl g_sqc_vtbl = {
    sqc_qi, sqc_addref, sqc_release, sqc_notify, sqc_setsink
};

static void test_matrix_probes(void)
{
    HMODULE qz = LoadLibraryA("quartz.dll");
    HMODULE qc = LoadLibraryA("qcap.dll");
    CHECK(qz != NULL);
    CHECK(qc != NULL);
    if (qz) {
        typedef DWORD (WINAPI *am_text_a_t)(HRESULT, char *, DWORD);
        typedef DWORD (WINAPI *am_text_w_t)(HRESULT, WCHAR *, DWORD);
        typedef HRESULT (WINAPI *gco_t)(REFCLSID, REFIID, void **);
        am_text_a_t fnA = (am_text_a_t)GetProcAddress(qz, "AMGetErrorTextA");
        am_text_w_t fnW = (am_text_w_t)GetProcAddress(qz, "AMGetErrorTextW");
        gco_t fnGco = (gco_t)GetProcAddress(qz, "DllGetClassObject");
        CHECK(fnA && fnW && fnGco);
        if (fnA) {
            char buf[256];
            CHECK(fnA(VFW_E_NOT_CONNECTED, buf, 256) > 0);
            CHECK(fnA(VFW_E_NOT_CONNECTED, NULL, 256) == 0);
            CHECK(fnA(VFW_E_NOT_CONNECTED, (char *)(uintptr_t)0x40, 256) == 0);
        }
        if (fnW) {
            WCHAR wbuf[256];
            CHECK(fnW(VFW_E_NOT_CONNECTED, wbuf, 256) > 0);
            CHECK(fnW(VFW_E_NOT_CONNECTED, NULL, 256) == 0);
            CHECK(fnW(VFW_E_NOT_CONNECTED, (WCHAR *)(uintptr_t)0x40, 256) == 0);
        }
        if (fnGco) {
            void *p = NULL;
            CHECK(FAILED(fnGco((REFCLSID)(uintptr_t)0x40, &IID_IClassFactory, &p)));
            CHECK(FAILED(fnGco(&CLSID_FilterGraph, (REFIID)(uintptr_t)0x40, &p)));
            CHECK(FAILED(fnGco(&CLSID_FilterGraph, &IID_IClassFactory, (void **)(uintptr_t)0x40)));
        }
        FreeLibrary(qz);
    }
    if (qc) {
        typedef HRESULT (WINAPI *gco_t)(REFCLSID, REFIID, void **);
        gco_t fnGco = (gco_t)GetProcAddress(qc, "DllGetClassObject");
        CHECK(fnGco != NULL);
        if (fnGco) {
            void *p = NULL;
            CHECK(FAILED(fnGco((REFCLSID)(uintptr_t)0x40, &IID_IClassFactory, &p)));
            CHECK(FAILED(fnGco(&CLSID_SmartTee, (REFIID)(uintptr_t)0x40, &p)));
            CHECK(FAILED(fnGco(&CLSID_SmartTee, &IID_IClassFactory, (void **)(uintptr_t)0x40)));
        }
        FreeLibrary(qc);
    }
}

static void test_qcap_filters(void)
{
    /* SmartTee: VFW_S_CANT_CUE when paused, EnumMediaTypes -> VFW_E_NOT_CONNECTED, IAMStreamControl */
    IBaseFilter *st = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_SmartTee, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&st), S_OK);
    if (st) {
        IPin *cap = NULL;
        CHECK_HR(IBaseFilter_FindPin(st, L"Capture", &cap), S_OK);
        if (cap) {
            IEnumMediaTypes *em = NULL;
            IUnknown *u = NULL;
            CHECK_HR(IPin_EnumMediaTypes(cap, &em), VFW_E_NOT_CONNECTED);
            CHECK_HR(IPin_QueryInterface(cap, &kIID_IAMStreamControl, (void **)&u), S_OK);
            if (u) IUnknown_Release(u);
            CHECK_HR(IPin_QueryInterface(cap, &IID_IMediaSeeking, (void **)&u), E_NOINTERFACE);
            CHECK_HR(IPin_QueryInterface(cap, &IID_IMediaPosition, (void **)&u), E_NOINTERFACE);
            IPin_Release(cap);
        }
        CHECK_HR(IBaseFilter_Pause(st), S_OK);
        FILTER_STATE fs = State_Stopped;
        CHECK_HR(IBaseFilter_GetState(st, 0, &fs), VFW_S_CANT_CUE);
        CHECK(fs == State_Paused);
        CHECK_HR(IBaseFilter_Stop(st), S_OK);
        CHECK(IBaseFilter_Release(st) == 0);
    }

    /* CaptureGraphBuilder2: FindInterface E_FAIL vs E_NOINTERFACE & bad category */
    ICaptureGraphBuilder2 *cgb = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_CaptureGraphBuilder2, NULL, CLSCTX_INPROC_SERVER, &IID_ICaptureGraphBuilder2, (void **)&cgb), S_OK);
    if (cgb) {
        IGraphBuilder *gb = NULL;
        CHECK_HR(CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&gb), S_OK);
        if (gb) {
            CHECK_HR(ICaptureGraphBuilder2_SetFiltergraph(cgb, gb), S_OK);
            IBaseFilter *mux = NULL;
            CHECK_HR(CoCreateInstance(&CLSID_AviDest, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&mux), S_OK);
            if (mux) {
                CHECK_HR(IGraphBuilder_AddFilter(gb, mux, L"Mux"), S_OK);
                void *out = NULL;
                CHECK_HR(ICaptureGraphBuilder2_FindInterface(cgb, NULL, NULL, mux, &IID_IBaseFilter, &out), S_OK);
                if (out) IUnknown_Release((IUnknown *)out);
                CHECK_HR(ICaptureGraphBuilder2_FindInterface(cgb, NULL, NULL, mux, &IID_IVideoWindow, &out), E_FAIL);
                CHECK_HR(ICaptureGraphBuilder2_RenderStream(cgb, &IID_IUnknown, NULL, (IUnknown *)mux, NULL, NULL), E_INVALIDARG);
                IBaseFilter_Release(mux);
            }
            IGraphBuilder_Release(gb);
        }
        CHECK(ICaptureGraphBuilder2_Release(cgb) == 0);
    }
}

static void test_renderers_and_graph(void)
{
    /* DSoundRender interfaces & default media type */
    IBaseFilter *dsr = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&dsr), S_OK);
    if (dsr) {
        IUnknown *u = NULL;
        CHECK_HR(IBaseFilter_QueryInterface(dsr, &kIID_IAMDirectSound, (void **)&u), S_OK); if (u) IUnknown_Release(u);
        CHECK_HR(IBaseFilter_QueryInterface(dsr, &kIID_IDirectSound3DBuffer, (void **)&u), S_OK); if (u) IUnknown_Release(u);
        CHECK_HR(IBaseFilter_QueryInterface(dsr, &IID_IPersistPropertyBag, (void **)&u), S_OK); if (u) IUnknown_Release(u);
        CHECK_HR(IBaseFilter_QueryInterface(dsr, &IID_IReferenceClock, (void **)&u), S_OK); if (u) IUnknown_Release(u);
        CHECK(IBaseFilter_Release(dsr) == 0);
    }

    /* VideoRenderer Win11 parity: unconnected IVideoWindow -> VFW_E_NOT_CONNECTED, no IAMFilterMiscFlags, VFW_E_NOT_PAUSED */
    IBaseFilter *vr = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr), S_OK);
    if (vr) {
        IUnknown *u = NULL;
        IVideoWindow *vw = NULL;
        IBasicVideo *bv = NULL;
        CHECK_HR(IBaseFilter_QueryInterface(vr, &IID_IAMFilterMiscFlags, (void **)&u), E_NOINTERFACE);
        CHECK_HR(IBaseFilter_QueryInterface(vr, &IID_IVideoWindow, (void **)&vw), S_OK);
        if (vw) {
            LONG v = 0;
            CHECK_HR(IVideoWindow_get_Visible(vw, &v), VFW_E_NOT_CONNECTED);
            CHECK_HR(IVideoWindow_put_FullScreenMode(vw, OATRUE), E_NOTIMPL);
            CHECK_HR(IVideoWindow_get_FullScreenMode(vw, &v), VFW_E_NOT_CONNECTED);
            IVideoWindow_Release(vw);
        }
        CHECK_HR(IBaseFilter_QueryInterface(vr, &IID_IBasicVideo, (void **)&bv), S_OK);
        if (bv) {
            LONG sz = 0;
            CHECK_HR(IBasicVideo_GetCurrentImage(bv, &sz, NULL), VFW_E_NOT_CONNECTED);
            IBasicVideo_Release(bv);
        }

        /* FilterGraph IVideoWindow fullscreen defaults */
        IFilterGraph2 *fg = NULL;
        CHECK_HR(CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph2, (void **)&fg), S_OK);
        if (fg) {
            CHECK_HR(IFilterGraph2_AddFilter(fg, vr, L"VR"), S_OK);
            IVideoWindow *gvw = NULL;
            CHECK_HR(IFilterGraph2_QueryInterface(fg, &IID_IVideoWindow, (void **)&gvw), S_OK);
            if (gvw) {
                LONG fs = 99;
                CHECK_HR(IVideoWindow_get_FullScreenMode(gvw, &fs), S_OK);
                CHECK(fs == OAFALSE);
                CHECK_HR(IVideoWindow_put_FullScreenMode(gvw, OAFALSE), S_FALSE);
                IVideoWindow_Release(gvw);
            }
            IFilterGraph2_Release(fg);
        }
        CHECK(IBaseFilter_Release(vr) == 0);
    }

    /* VMR7 EnumPins snapshot & Reset after SetNumberOfStreams(2) */
    IBaseFilter *vmr7 = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_VideoMixingRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vmr7), S_OK);
    if (vmr7) {
        IEnumPins *ep = NULL;
        IVMRFilterConfig *cfg = NULL;
        CHECK_HR(IBaseFilter_EnumPins(vmr7, &ep), S_OK);
        CHECK_HR(IBaseFilter_QueryInterface(vmr7, &IID_IVMRFilterConfig, (void **)&cfg), S_OK);
        if (ep && cfg) {
            IPin *pins[3] = { NULL, NULL, NULL };
            ULONG got = 0;
            CHECK_HR(IVMRFilterConfig_SetNumberOfStreams(cfg, 2), S_OK);
            /* Snapshot taken before SetNumberOfStreams still has 1 pin until Reset */
            CHECK_HR(IEnumPins_Next(ep, 2, pins, &got), S_FALSE);
            CHECK(got == 1);
            if (pins[0]) IPin_Release(pins[0]);
            /* Reset re-snapshots to 2 pins */
            CHECK_HR(IEnumPins_Reset(ep), S_OK);
            CHECK_HR(IEnumPins_Next(ep, 2, pins, &got), S_OK);
            CHECK(got == 2);
            if (pins[0]) IPin_Release(pins[0]);
            if (pins[1]) IPin_Release(pins[1]);
        }
        if (cfg) IVMRFilterConfig_Release(cfg);
        if (ep) IEnumPins_Release(ep);
        CHECK(IBaseFilter_Release(vmr7) == 0);
    }
}

static void test_splitters_and_decoders(void)
{
    /* MPEG1Splitter: input exposes IMemInputPin, filter exposes IAMStreamSelect */
    IBaseFilter *ms = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_MPEG1Splitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&ms), S_OK);
    if (ms) {
        IUnknown *u = NULL;
        IPin *in = NULL;
        CHECK_HR(IBaseFilter_QueryInterface(ms, &kIID_IAMStreamSelect, (void **)&u), S_OK);
        if (u) IUnknown_Release(u);
        CHECK_HR(IBaseFilter_FindPin(ms, L"Input", &in), S_OK);
        if (in) {
            CHECK_HR(IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&u), S_OK);
            if (u) IUnknown_Release(u);
            IPin_Release(in);
        }
        CHECK(IBaseFilter_Release(ms) == 0);
    }

    /* CLSID_Colour: In pin name is "Input", Out EnumMediaTypes empty until In connected */
    IBaseFilter *cc = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_Colour, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&cc), S_OK);
    if (cc) {
        IPin *in = NULL, *out = NULL;
        CHECK_HR(IBaseFilter_FindPin(cc, L"In", &in), S_OK);
        if (in) {
            PIN_INFO pi;
            CHECK_HR(IPin_QueryPinInfo(in, &pi), S_OK);
            CHECK(wcscmp(pi.achName, L"Input") == 0);
            if (pi.pFilter) IBaseFilter_Release(pi.pFilter);
            IPin_Release(in);
        }
        CHECK_HR(IBaseFilter_FindPin(cc, L"Out", &out), S_OK);
        if (out) {
            IEnumMediaTypes *em = NULL;
            AM_MEDIA_TYPE *mt = NULL;
            ULONG got = 99;
            CHECK_HR(IPin_EnumMediaTypes(out, &em), S_OK);
            if (em) {
                CHECK_HR(IEnumMediaTypes_Next(em, 1, &mt, &got), S_FALSE);
                CHECK(got == 0);
                IEnumMediaTypes_Release(em);
            }
            IPin_Release(out);
        }
        CHECK(IBaseFilter_Release(cc) == 0);
    }

    /* CMpegAudioCodec: exposes IMpegAudioDecoder */
    IBaseFilter *ma = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_CMpegAudioCodec, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&ma), S_OK);
    if (ma) {
        IUnknown *u = NULL;
        CHECK_HR(IBaseFilter_QueryInterface(ma, &kIID_IMpegAudioDecoder, (void **)&u), S_OK);
        if (u) IUnknown_Release(u);
        CHECK(IBaseFilter_Release(ma) == 0);
    }

    /* CMpegVideoCodec: SetSink weak-pointer safety + Output Notify -> S_OK */
    IBaseFilter *mv = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_CMpegVideoCodec, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&mv), S_OK);
    if (mv) {
        IPin *in = NULL, *out = NULL;
        CHECK_HR(IBaseFilter_FindPin(mv, L"In", &in), S_OK);
        CHECK_HR(IBaseFilter_FindPin(mv, L"Out", &out), S_OK);
        if (in && out) {
            IQualityControl *iqc = NULL, *oqc = NULL;
            CHECK_HR(IPin_QueryInterface(in, &IID_IQualityControl, (void **)&iqc), S_OK);
            CHECK_HR(IPin_QueryInterface(out, &IID_IQualityControl, (void **)&oqc), S_OK);
            if (iqc && oqc) {
                /* Stack sink intentionally left registered when stack frame exits to prove SetSink does not Release it */
                {
                    StackQC sqc = { { &g_sqc_vtbl }, 0 };
                    CHECK_HR(IQualityControl_SetSink(iqc, &sqc.iface), S_OK);
                    Quality q = { Famine, 1000, 0, 0 };
                    CHECK_HR(IQualityControl_Notify(oqc, mv, q), S_OK);
                    CHECK(sqc.notified == 0);
                }
            }
            if (oqc) IQualityControl_Release(oqc);
            if (iqc) IQualityControl_Release(iqc);
        }
        if (out) IPin_Release(out);
        if (in) IPin_Release(in);
        CHECK(IBaseFilter_Release(mv) == 0);
    }

    /* MPEGLayer3Decoder: Out EnumMediaTypes empty when unconnected */
    IBaseFilter *mp3 = NULL;
    CHECK_HR(CoCreateInstance(&kCLSID_MPEGLayer3Decoder, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&mp3), S_OK);
    if (mp3) {
        IPin *out = NULL;
        CHECK_HR(IBaseFilter_FindPin(mp3, L"Out", &out), S_OK);
        if (out) {
            IEnumMediaTypes *em = NULL;
            AM_MEDIA_TYPE *mt = NULL;
            CHECK_HR(IPin_EnumMediaTypes(out, &em), S_OK);
            if (em) {
                CHECK_HR(IEnumMediaTypes_Next(em, 1, &mt, NULL), S_FALSE);
                IEnumMediaTypes_Release(em);
            }
            IPin_Release(out);
        }
        CHECK(IBaseFilter_Release(mp3) == 0);
    }
}

static void test_review_regressions(void)
{
    /* #1: IMediaPosition on WAVEParser PullSplitterOutPin must NOT dereference NULL seeking_ */
    static const BYTE kTinyWav[48] = {
        'R','I','F','F', 40,0,0,0, 'W','A','V','E',
        'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x44,0xac,0,0, 0x88,0x58,1,0, 2,0, 16,0,
        'd','a','t','a', 4,0,0,0, 0,0,0,0
    };
    IBaseFilter *wp = NULL;
    CHECK_HR(CoCreateInstance(&kCLSID_WAVEParser, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&wp), S_OK);
    if (wp) {
        IPin *in = NULL, *out = NULL;
        CHECK_HR(IBaseFilter_FindPin(wp, L"input pin", &in), S_OK);
        if (in) {
            MockPin src;
            mp_init(&src, PINDIR_OUTPUT, kTinyWav, sizeof(kTinyWav));
            AM_MEDIA_TYPE mt;
            memset(&mt, 0, sizeof(mt));
            mt.majortype = MEDIATYPE_Stream;
            mt.subtype = MEDIASUBTYPE_WAVE;
            CHECK_HR(IPin_ReceiveConnection(in, &src.pin, &mt), S_OK);
            CHECK_HR(IBaseFilter_FindPin(wp, L"output", &out), S_OK);
            if (out) {
                IMediaPosition *pos = NULL;
                CHECK_HR(IPin_QueryInterface(out, &IID_IMediaPosition, (void **)&pos), S_OK);
                if (pos) {
                    REFTIME dur = -1.0;
                    double rate = 0.0;
                    LONG can_fwd = 0;
                    CHECK_HR(IMediaPosition_get_Duration(pos, &dur), S_OK);
                    CHECK(dur >= 0.0);
                    CHECK_HR(IMediaPosition_get_Rate(pos, &rate), S_OK);
                    CHECK(rate == 1.0);
                    CHECK_HR(IMediaPosition_CanSeekForward(pos, &can_fwd), S_OK);
                    IMediaPosition_Release(pos);
                }
                IPin_Release(out);
            }
            IPin_Disconnect(in);
            IPin_Release(in);
        }
        CHECK(IBaseFilter_Release(wp) == 0);
    }

    /* #2: Typed vtable methods on IMpegAudioDecoder + renderer interfaces (x64 & i386 __stdcall stack check) */
    {
        volatile DWORD canary = 0x5A5A1234u;
        IBaseFilter *ma = NULL;
        CHECK_HR(CoCreateInstance(&CLSID_CMpegAudioCodec, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&ma), S_OK);
        if (ma) {
            IUnknown *mad = NULL;
            CHECK_HR(IBaseFilter_QueryInterface(ma, &kIID_IMpegAudioDecoder, (void **)&mad), S_OK);
            if (mad) {
                void **vt = *(void ***)mad;
                typedef HRESULT (WINAPI *get_ul_t)(void *, ULONG *);
                typedef HRESULT (WINAPI *get_fmt_t)(void *, void *);
                ULONG v = 0;
                BYTE fmt_buf[64];
                /* slot 3 = get_FrequencyDivider, slot 13 = get_DualMode (Win11 26100, run7 sweep123 slots.573/574,
                 * commit d45f4f736), slot 15 = get_AudioFormat (VFW_E_NOT_CONNECTED when unconnected) */
                CHECK_HR(((get_ul_t)vt[3])(mad, &v), S_OK);
                CHECK(v == 1);
                v = 0x5555;
                CHECK_HR(((get_ul_t)vt[13])(mad, &v), S_OK);
                CHECK(v == 0);
                memset(fmt_buf, 0, sizeof fmt_buf);
                CHECK_HR(((get_fmt_t)vt[15])(mad, fmt_buf), VFW_E_NOT_CONNECTED);
                IUnknown_Release(mad);
            }
            CHECK(IBaseFilter_Release(ma) == 0);
        }

        IBaseFilter *vr = NULL;
        CHECK_HR(CoCreateInstance(&CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr), S_OK);
        if (vr) {
            IUnknown *qp = NULL, *ddv = NULL;
            CHECK_HR(IBaseFilter_QueryInterface(vr, &kIID_IQualProp, (void **)&qp), S_OK);
            if (qp) {
                void **vt = *(void ***)qp;
                typedef HRESULT (WINAPI *get_int_t)(void *, int *);
                int n = 0x5555;
                /* slot 3 = get_FramesDroppedInRenderer, slot 8 = get_DevSyncOffset (Win11 26100, sweep123 slots.590, 591) */
                CHECK_HR(((get_int_t)vt[3])(qp, &n), S_OK);
                CHECK(n == 0);
                n = 0x5555;
                CHECK_HR(((get_int_t)vt[8])(qp, &n), S_OK);
                CHECK(n == 0);
                IUnknown_Release(qp);
            }
            CHECK_HR(IBaseFilter_QueryInterface(vr, &kIID_IDirectDrawVideo, (void **)&ddv), S_OK);
            if (ddv) {
                void **vt = *(void ***)ddv;
                typedef HRESULT (WINAPI *get_dw_t)(void *, DWORD *);
                typedef HRESULT (WINAPI *set_dw_t)(void *, DWORD);
                typedef HRESULT (WINAPI *set_def_t)(void *);
                DWORD sw = 0;
                /* slot 3 = GetSwitches, slot 4 = SetSwitches, slot 12 = SetDefault (19-slot amvideo.h vtable;
                 * Win11 26100 run7 sweep123 slots.601, commit d45f4f736) */
                CHECK_HR(((get_dw_t)vt[3])(ddv, &sw), S_OK);
                CHECK(sw == 0xFF);
                CHECK_HR(((set_dw_t)vt[4])(ddv, 0), S_OK);
                CHECK_HR(((set_def_t)vt[12])(ddv), S_OK);
                sw = 0;
                CHECK_HR(((get_dw_t)vt[3])(ddv, &sw), S_OK);
                CHECK(sw == 0xFF);
                IUnknown_Release(ddv);
            }
            CHECK(IBaseFilter_Release(vr) == 0);
        }

        IBaseFilter *dsr = NULL;
        CHECK_HR(CoCreateInstance(&CLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&dsr), S_OK);
        if (dsr) {
            IUnknown *ds3d = NULL;
            CHECK_HR(IBaseFilter_QueryInterface(dsr, &kIID_IDirectSound3DBuffer, (void **)&ds3d), S_OK);
            if (ds3d) {
                void **vt = *(void ***)ds3d;
                typedef HRESULT (WINAPI *get_pos_t)(void *, float *);
                typedef HRESULT (WINAPI *set_pos_t)(void *, float, float, float, DWORD);
                float pos[3] = { 0.0f, 0.0f, 0.0f };
                /* slot 10 = GetPosition, slot 19 = SetPosition(x,y,z,apply) — 20 bytes of args on i386 __stdcall
                 * (dsound.h vtable, commit d45f4f736) */
                CHECK_HR(((set_pos_t)vt[19])(ds3d, 1.0f, 2.0f, 3.0f, 0), S_OK);
                CHECK_HR(((get_pos_t)vt[10])(ds3d, pos), S_OK);
                CHECK(pos[0] == 1.0f && pos[1] == 2.0f && pos[2] == 3.0f);
                IUnknown_Release(ds3d);
            }
            CHECK(IBaseFilter_Release(dsr) == 0);
        }
        CHECK(canary == 0x5A5A1234u);
    }

    /* #3: SmartTee 1-buffer shared allocator must NOT self-deadlock on Receive() */
    IBaseFilter *st = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_SmartTee, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&st), S_OK);
    if (st) {
        IPin *in = NULL, *cap = NULL, *prv = NULL;
        CHECK_HR(IBaseFilter_FindPin(st, L"Input", &in), S_OK);
        CHECK_HR(IBaseFilter_FindPin(st, L"Capture", &cap), S_OK);
        CHECK_HR(IBaseFilter_FindPin(st, L"Preview", &prv), S_OK);
        if (in && cap && prv) {
            MockPin up, sink_cap, sink_prv;
            mp_init(&up, PINDIR_OUTPUT, NULL, 0);
            mp_init(&sink_cap, PINDIR_INPUT, NULL, 0);
            mp_init(&sink_prv, PINDIR_INPUT, NULL, 0);

            AM_MEDIA_TYPE mt;
            memset(&mt, 0, sizeof(mt));
            mt.majortype = MEDIATYPE_Audio;
            mt.subtype = MEDIASUBTYPE_PCM;
            mt.bFixedSizeSamples = TRUE;
            mt.lSampleSize = 64;

            CHECK_HR(IPin_ReceiveConnection(in, &up.pin, &mt), S_OK);
            CHECK_HR(IPin_Connect(cap, &sink_cap.pin, &mt), S_OK);
            CHECK_HR(IPin_Connect(prv, &sink_prv.pin, &mt), S_OK);

            IMemInputPin *mip = NULL;
            IMemAllocator *alloc = NULL;
            CHECK_HR(IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&mip), S_OK);
            CHECK_HR(CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&alloc), S_OK);
            if (mip && alloc) {
                ALLOCATOR_PROPERTIES req = { 1, 64, 1, 0 }, act = { 0 };
                CHECK_HR(IMemAllocator_SetProperties(alloc, &req, &act), S_OK);
                CHECK(act.cBuffers == 1);
                CHECK_HR(IMemInputPin_NotifyAllocator(mip, alloc, FALSE), S_OK);
                CHECK_HR(IMemAllocator_Commit(alloc), S_OK);
                CHECK_HR(IBaseFilter_Pause(st), S_OK);

                IMediaSample *s = NULL;
                CHECK_HR(IMemAllocator_GetBuffer(alloc, &s, NULL, NULL, 0), S_OK);
                if (s) {
                    CHECK_HR(IMediaSample_SetActualDataLength(s, 16), S_OK);
                    /* Must NOT deadlock even though the single buffer in alloc is held by s! */
                    CHECK_HR(IMemInputPin_Receive(mip, s), S_OK);
                    CHECK(sink_cap.received == 1);
                    CHECK(sink_prv.received == 1);
                    IMediaSample_Release(s);
                }
                CHECK_HR(IBaseFilter_Stop(st), S_OK);
                CHECK_HR(IMemAllocator_Decommit(alloc), S_OK);
            }
            if (alloc) IMemAllocator_Release(alloc);
            if (mip) IMemInputPin_Release(mip);
            IPin_Disconnect(prv);
            IPin_Disconnect(cap);
            IPin_Disconnect(in);
            if (sink_cap.alloc) IMemAllocator_Release(sink_cap.alloc);
            if (sink_prv.alloc) IMemAllocator_Release(sink_prv.alloc);
        }
        if (prv) IPin_Release(prv);
        if (cap) IPin_Release(cap);
        if (in) IPin_Release(in);
        CHECK(IBaseFilter_Release(st) == 0);
    }

    /* #5: CLSID_Colour rejects huge/negative RGB dimensions (no 32-bit signed overflow / huge memset) */
    IBaseFilter *cc = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_Colour, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&cc), S_OK);
    if (cc) {
        IPin *in = NULL;
        CHECK_HR(IBaseFilter_FindPin(cc, L"In", &in), S_OK);
        if (in) {
            VIDEOINFOHEADER vih;
            AM_MEDIA_TYPE mt;
            memset(&vih, 0, sizeof(vih));
            memset(&mt, 0, sizeof(mt));
            mt.majortype = MEDIATYPE_Video;
            mt.subtype = MEDIASUBTYPE_RGB24;
            mt.formattype = FORMAT_VideoInfo;
            mt.cbFormat = sizeof(vih);
            mt.pbFormat = (BYTE *)&vih;
            vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            vih.bmiHeader.biPlanes = 1;
            vih.bmiHeader.biBitCount = 24;
            vih.bmiHeader.biCompression = BI_RGB;

            vih.bmiHeader.biWidth = 32768;
            vih.bmiHeader.biHeight = 32768;
            CHECK_HR(IPin_QueryAccept(in, &mt), S_FALSE);
            MockPin up;
            mp_init(&up, PINDIR_OUTPUT, NULL, 0);
            CHECK_HR(IPin_ReceiveConnection(in, &up.pin, &mt), VFW_E_INVALIDMEDIATYPE);

            vih.bmiHeader.biWidth = -16;
            vih.bmiHeader.biHeight = 16;
            CHECK_HR(IPin_QueryAccept(in, &mt), S_FALSE);

            vih.bmiHeader.biWidth = 16;
            vih.bmiHeader.biHeight = (LONG)0x80000000UL;
            CHECK_HR(IPin_QueryAccept(in, &mt), S_FALSE);

            vih.bmiHeader.biWidth = 16;
            vih.bmiHeader.biHeight = -16;
            CHECK_HR(IPin_QueryAccept(in, &mt), S_OK);

            IPin_Release(in);
        }
        CHECK(IBaseFilter_Release(cc) == 0);
    }
}

int main(void)
{
    CHECK_HR(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED), S_OK);
    test_matrix_probes();
    test_qcap_filters();
    test_renderers_and_graph();
    test_splitters_and_decoders();
    test_review_regressions();
    CoUninitialize();
    if (g_fails == 0) {
        printf("WAVE_908 OK\n");
        return 0;
    }
    fprintf(stderr, "WAVE_908 FAILED (%d failures)\n", g_fails);
    return 1;
}
