/*
 * Bug Hunt 30 regression test (H30-GUM-01 mfsession, H30-GUM-02 dshow_base, H30-GUM-04 d2d1_ink):
 *   1. H30-GUM-01: MF SessionServices::GetService pins this/Session across guest sink
 *      QueryInterface/GetService AppCalls so reentrant Release() cannot UAF s->ext_ / this.
 *   2. H30-GUM-02: DirectShow OutputPin::Connect/try_connect/on_connect, BasePin::qc_notify,
 *      BaseFilter::GetState (WndProc dispatch), InputPin::EndOfStream, Renderer::Run, and
 *      Renderer::deliver_eos pin FilterPin/this across guest AppCalls & message dispatch.
 *   3. H30-GUM-04: D2D1 ImageSource::ensure() & ~ImageSource() never invoke guest WIC
 *      src->Release() while FLock is held (proven via cross-thread FLock probe + SEH unwind).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0301440u

static jmp_buf g_jb;
static volatile LONG g_armed;
static DWORD g_main_tid;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == TEST_EXC_CODE &&
        GetCurrentThreadId() == g_main_tid &&
        InterlockedExchange(&g_armed, 0)) {
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CATCH_EXC(stmt) __extension__({ \
    volatile int caught_ = 1; \
    InterlockedExchange(&g_armed, 1); \
    if (!setjmp(g_jb)) { stmt; caught_ = 0; InterlockedExchange(&g_armed, 0); } \
    caught_; \
})

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }
static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_addref(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 1))(p) : 0; }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }
static HRESULT com_qi(void *p, const GUID *iid, void **out)
{
    return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(p, 0))(p, iid, out);
}

/* ---------------- GUIDs ---------------- */
static const GUID T_IID_IUnknown                   = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID T_MF_MT_MAJOR_TYPE               = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID T_MFMediaType_Video              = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID T_IID_IMFMediaSource             = { 0x279a808d, 0xaec7, 0x40c8, { 0x9c, 0x6b, 0xa6, 0xb4, 0x92, 0xc7, 0x8a, 0x66 } };
static const GUID T_IID_IMFGetService              = { 0xfa993888, 0x4383, 0x415a, { 0xa9, 0x30, 0xdd, 0x47, 0x2a, 0x8c, 0xf6, 0xf7 } };
static const GUID T_IID_IMFTopologyServiceLookup   = { 0xfa993889, 0x4383, 0x415a, { 0xa9, 0x30, 0xdd, 0x47, 0x2a, 0x8c, 0xf6, 0xf7 } };
static const GUID T_IID_IMFMediaSink               = { 0x6ef2a660, 0x47c0, 0x4666, { 0xb1, 0x3d, 0xcb, 0xb7, 0x17, 0xf2, 0xfa, 0x2c } };
static const GUID T_IID_IMFStreamSink              = { 0x0a97b3cf, 0x8e7c, 0x4a3d, { 0x8f, 0x8c, 0x0c, 0x84, 0x3d, 0xc2, 0x47, 0xfb } };
static const GUID T_MF_TOPONODE_SOURCE             = { 0x835c58ec, 0xe075, 0x4bc7, { 0xbc, 0xba, 0x4d, 0xe0, 0x00, 0xdf, 0x9a, 0xe6 } };
static const GUID T_MF_TOPONODE_PD                 = { 0x835c58ed, 0xe075, 0x4bc7, { 0xbc, 0xba, 0x4d, 0xe0, 0x00, 0xdf, 0x9a, 0xe6 } };
static const GUID T_MF_TOPONODE_SD                 = { 0x835c58ee, 0xe075, 0x4bc7, { 0xbc, 0xba, 0x4d, 0xe0, 0x00, 0xdf, 0x9a, 0xe6 } };
static const GUID T_MR_VIDEO_RENDER_SERVICE        = { 0x1092a86c, 0xab1a, 0x459a, { 0xa3, 0x36, 0x83, 0x1f, 0xbc, 0x4d, 0x11, 0xff } };

static const GUID T_CLSID_NullRenderer             = { 0xc1f400a4, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const GUID T_CLSID_SampleGrabber            = { 0xc1f400a0, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const GUID T_CLSID_AsyncReader              = { 0xe436ebb5, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_IID_IPin                       = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_IID_IBaseFilter                = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_IID_IReferenceClock            = { 0x56a86897, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_IID_IMemInputPin               = { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_IID_IQualityControl            = { 0x56a868a5, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_IID_IFileSourceFilter          = { 0x56a868a6, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_MEDIATYPE_Video                = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID T_MEDIASUBTYPE_RGB32             = { 0xe436eb7e, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_FORMAT_None                    = { 0x0f6417d6, 0xc318, 0x11d0, { 0xa4, 0x3f, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96 } };

static const GUID T_IID_ID2D1Factory1              = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID T_IID_ID2D1DeviceContext2        = { 0x394ea6a3, 0x0c34, 0x4321, { 0x95, 0x0b, 0x6c, 0xa2, 0x0f, 0x0b, 0xe6, 0xc7 } };
static const GUID T_IID_ID3D11Device               = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID T_IID_ID3D11Device1              = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID T_IID_ID3D11DeviceContext1       = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID T_IID_IDXGIDevice                = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID T_IID_ID3D11Texture2D            = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };
static const GUID T_IID_IDXGISurface               = { 0xcafcb56c, 0x6ac3, 0x4889, { 0xbf, 0x47, 0x9e, 0x23, 0xbb, 0xd2, 0x60, 0xec } };
static const GUID T_WICPixelFormat32bppPBGRA       = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10 } };

/* ============================================================================
 * 1. H30-GUM-01: MF SessionServices::GetService reentrant Release() pin
 * ============================================================================ */
typedef struct {
    void **vt;
    LONG ref;
} MfStubObj;

static HRESULT WINAPI mf_stub_ret_notimpl(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mf_stub_ret_ok(void *s) { (void)s; return S_OK; }

static ULONG WINAPI mf_stub_addref(MfStubObj *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG WINAPI mf_stub_release(MfStubObj *o) { return (ULONG)InterlockedDecrement(&o->ref); }

static HRESULT WINAPI mf_src_qi(MfStubObj *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &T_IID_IUnknown) || guid_eq(iid, &T_IID_IMFMediaSource)) {
        InterlockedIncrement(&o->ref);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

typedef struct {
    void **vt;
    LONG ref;
    int mode;         /* 0 = drop sv in QI (return E_NOINTERFACE); 1 = return gs, drop sv in GetService */
    void *sv_to_drop; /* IMFGetService* */
    int fired;
    void *gs_obj;
} MfMediaSinkStub;

typedef struct {
    void **vt;
    LONG ref;
    MfMediaSinkStub *owner;
} MfGetSvcStub;

static HRESULT WINAPI mf_gs_qi(MfGetSvcStub *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &T_IID_IUnknown) || guid_eq(iid, &T_IID_IMFGetService)) {
        InterlockedIncrement(&o->ref);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mf_gs_addref(MfGetSvcStub *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG WINAPI mf_gs_release(MfGetSvcStub *o) { return (ULONG)InterlockedDecrement(&o->ref); }
static HRESULT WINAPI mf_gs_getservice(MfGetSvcStub *o, const GUID *svc, const GUID *iid, void **out)
{
    (void)svc; (void)iid;
    if (out) *out = NULL;
    if (o->owner && o->owner->mode == 1 && o->owner->sv_to_drop) {
        void *drop = o->owner->sv_to_drop;
        o->owner->sv_to_drop = NULL;
        o->owner->fired++;
        com_rel(drop);
    }
    return (HRESULT)0xC00D36BA; /* MF_E_UNSUPPORTED_SERVICE */
}

static HRESULT WINAPI mf_sink_qi(MfMediaSinkStub *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &T_IID_IUnknown) || guid_eq(iid, &T_IID_IMFMediaSink)) {
        InterlockedIncrement(&o->ref);
        *out = o;
        return S_OK;
    }
    if (guid_eq(iid, &T_IID_IMFGetService)) {
        if (o->mode == 0 && o->sv_to_drop) {
            void *drop = o->sv_to_drop;
            o->sv_to_drop = NULL;
            o->fired++;
            com_rel(drop);
            *out = NULL;
            return E_NOINTERFACE;
        }
        if (o->mode == 1 && o->gs_obj) {
            com_addref(o->gs_obj);
            *out = o->gs_obj;
            return S_OK;
        }
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mf_sink_addref(MfMediaSinkStub *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG WINAPI mf_sink_release(MfMediaSinkStub *o) { return (ULONG)InterlockedDecrement(&o->ref); }

typedef struct {
    void **vt;
    LONG ref;
    MfMediaSinkStub *ms;
} MfStreamSinkStub;

static HRESULT WINAPI mf_ss_qi(MfStreamSinkStub *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &T_IID_IUnknown) || guid_eq(iid, &T_IID_IMFStreamSink)) {
        InterlockedIncrement(&o->ref);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mf_ss_addref(MfStreamSinkStub *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG WINAPI mf_ss_release(MfStreamSinkStub *o) { return (ULONG)InterlockedDecrement(&o->ref); }
static HRESULT WINAPI mf_ss_get_ms(MfStreamSinkStub *o, void **out)
{
    if (!out) return E_POINTER;
    com_addref(o->ms);
    *out = o->ms;
    return S_OK;
}
static HRESULT WINAPI mf_ss_get_id(MfStreamSinkStub *o, DWORD *id) { (void)o; if (id) *id = 0; return S_OK; }

static void test_h30_mf_session_getservice_reentrant_release(void)
{
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    HMODULE mf = LoadLibraryA("mf.dll");
    CHECK(mfplat && mf, "load mfplat/mf");
    if (!mfplat || !mf) return;

    typedef HRESULT (WINAPI *p_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *p_MFShutdown)(void);
    typedef HRESULT (WINAPI *p_MFCreateMediaType)(void **);
    typedef HRESULT (WINAPI *p_MFCreateStreamDescriptor)(DWORD, DWORD, void **, void **);
    typedef HRESULT (WINAPI *p_MFCreatePresentationDescriptor)(DWORD, void **, void **);
    typedef HRESULT (WINAPI *p_MFCreateTopology)(void **);
    typedef HRESULT (WINAPI *p_MFCreateTopologyNode)(DWORD, void **);
    typedef HRESULT (WINAPI *p_MFCreateMediaSession)(void *, void **);

    p_MFStartup fnStartup = (p_MFStartup)GetProcAddress(mfplat, "MFStartup");
    p_MFShutdown fnShutdown = (p_MFShutdown)GetProcAddress(mfplat, "MFShutdown");
    p_MFCreateMediaType fnCreateMT = (p_MFCreateMediaType)GetProcAddress(mfplat, "MFCreateMediaType");
    p_MFCreateStreamDescriptor fnCreateSD = (p_MFCreateStreamDescriptor)GetProcAddress(mfplat, "MFCreateStreamDescriptor");
    p_MFCreatePresentationDescriptor fnCreatePD = (p_MFCreatePresentationDescriptor)GetProcAddress(mfplat, "MFCreatePresentationDescriptor");
    p_MFCreateTopology fnCreateTopo = (p_MFCreateTopology)GetProcAddress(mf, "MFCreateTopology");
    p_MFCreateTopologyNode fnCreateNode = (p_MFCreateTopologyNode)GetProcAddress(mf, "MFCreateTopologyNode");
    p_MFCreateMediaSession fnCreateSess = (p_MFCreateMediaSession)GetProcAddress(mf, "MFCreateMediaSession");
    CHECK(fnStartup && fnShutdown && fnCreateMT && fnCreateSD && fnCreatePD && fnCreateTopo && fnCreateNode && fnCreateSess,
          "mf exports");
    if (!fnStartup || !fnShutdown || !fnCreateMT || !fnCreateSD || !fnCreatePD || !fnCreateTopo || !fnCreateNode || !fnCreateSess) return;

    CHECK(SUCCEEDED(fnStartup(0x00020070, 0)), "MFStartup");

    void *src_vt[16];
    for (int i = 0; i < 16; i++) src_vt[i] = (void *)mf_stub_ret_ok;
    src_vt[0] = (void *)mf_src_qi;
    src_vt[1] = (void *)mf_stub_addref;
    src_vt[2] = (void *)mf_stub_release;

    void *gs_vt[4] = { (void *)mf_gs_qi, (void *)mf_gs_addref, (void *)mf_gs_release, (void *)mf_gs_getservice };

    void *ms_vt[14];
    for (int i = 0; i < 14; i++) ms_vt[i] = (void *)mf_stub_ret_ok;
    ms_vt[0] = (void *)mf_sink_qi;
    ms_vt[1] = (void *)mf_sink_addref;
    ms_vt[2] = (void *)mf_sink_release;

    void *ss_vt[14];
    for (int i = 0; i < 14; i++) ss_vt[i] = (void *)mf_stub_ret_notimpl;
    ss_vt[0] = (void *)mf_ss_qi;
    ss_vt[1] = (void *)mf_ss_addref;
    ss_vt[2] = (void *)mf_ss_release;
    ss_vt[7] = (void *)mf_ss_get_ms;
    ss_vt[8] = (void *)mf_ss_get_id;

    for (int mode = 0; mode < 2; mode++) {
        MfStubObj msrc = { src_vt, 1 };
        MfGetSvcStub mgs = { gs_vt, 1, NULL };
        MfMediaSinkStub msink = { ms_vt, 1, mode, NULL, 0, &mgs };
        mgs.owner = &msink;
        MfStreamSinkStub mss = { ss_vt, 1, &msink };

        void *mt = NULL, *sd = NULL, *pd = NULL, *topo = NULL, *n_src = NULL, *n_out = NULL, *sess = NULL;
        CHECK(SUCCEEDED(fnCreateMT(&mt)), "CreateMT");
        ((HRESULT (WINAPI *)(void *, const GUID *, const GUID *))vt_slot(mt, 24))(mt, &T_MF_MT_MAJOR_TYPE, &T_MFMediaType_Video);
        CHECK(SUCCEEDED(fnCreateSD(0, 1, &mt, &sd)), "CreateSD");
        CHECK(SUCCEEDED(fnCreatePD(1, &sd, &pd)), "CreatePD");
        /* IMFPresentationDescriptor::SelectStream(0) (slot 35) */
        CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, DWORD))vt_slot(pd, 35))(pd, 0)), "SelectStream(0)");
        CHECK(SUCCEEDED(fnCreateTopo(&topo)), "CreateTopo");
        CHECK(SUCCEEDED(fnCreateNode(1 /* SOURCESTREAM */, &n_src)), "CreateSrcNode");
        CHECK(SUCCEEDED(fnCreateNode(0 /* OUTPUT */, &n_out)), "CreateOutNode");

        ((HRESULT (WINAPI *)(void *, const GUID *, void *))vt_slot(n_src, 27))(n_src, &T_MF_TOPONODE_SOURCE, &msrc);
        ((HRESULT (WINAPI *)(void *, const GUID *, void *))vt_slot(n_src, 27))(n_src, &T_MF_TOPONODE_PD, pd);
        ((HRESULT (WINAPI *)(void *, const GUID *, void *))vt_slot(n_src, 27))(n_src, &T_MF_TOPONODE_SD, sd);
        ((HRESULT (WINAPI *)(void *, void *))vt_slot(n_out, 33))(n_out, &mss);
        ((HRESULT (WINAPI *)(void *, DWORD, void *, DWORD))vt_slot(n_src, 40))(n_src, 0, n_out, 0);
        ((HRESULT (WINAPI *)(void *, void *))vt_slot(topo, 34))(topo, n_src);
        ((HRESULT (WINAPI *)(void *, void *))vt_slot(topo, 34))(topo, n_out);

        CHECK(SUCCEEDED(fnCreateSess(NULL, &sess)) && sess != NULL, "CreateMediaSession mode=%d", mode);
        HRESULT hr = ((HRESULT (WINAPI *)(void *, DWORD, void *))vt_slot(sess, 7))(sess, 2 /* NORESOLUTION */, topo);
        CHECK(SUCCEEDED(hr), "SetTopology hr=%#lx mode=%d", (unsigned long)hr, mode);

        /* Wait for MESessionTopologyStatus (111) so s->sinks_ is populated. */
        int ready = 0;
        if (SUCCEEDED(hr)) {
            for (int tries = 0; tries < 20; tries++) {
                void *ev = NULL;
                hr = ((HRESULT (WINAPI *)(void *, DWORD, void **))vt_slot(sess, 3))(sess, 0, &ev);
                if (FAILED(hr) || !ev) break;
                DWORD et = 0;
                ((HRESULT (WINAPI *)(void *, DWORD *))vt_slot(ev, 33))(ev, &et);
                com_rel(ev);
                if (et == 111 /* MESessionTopologyStatus */) { ready = 1; break; }
            }
        }
        CHECK(ready == 1, "topology ready mode=%d", mode);

        void *sv = NULL;
        CHECK(SUCCEEDED(com_qi(sess, &T_IID_IMFGetService, &sv)) && sv != NULL, "QI IMFGetService mode=%d", mode);
        /* Drop sess so sv is the sole reference keeping Session alive. */
        com_rel(sess);
        sess = NULL;

        msink.sv_to_drop = sv;
        void *lookup = NULL;
        /* Request MR_VIDEO_RENDER_SERVICE + IID_IMFTopologyServiceLookup:
         * sink returns E_NOINTERFACE / MF_E_UNSUPPORTED_SERVICE AFTER releasing sv,
         * then SessionServices::GetService calls session_ext_get_service(s->ext_, this, ...). */
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, const GUID *, void **))vt_slot(sv, 3))(
            sv, &T_MR_VIDEO_RENDER_SERVICE, &T_IID_IMFTopologyServiceLookup, &lookup);
        CHECK(msink.fired == 1, "sink reentrant Release fired mode=%d (fired=%d)", mode, msink.fired);
        CHECK(SUCCEEDED(hr) && lookup != NULL, "GetService after reentrant Release mode=%d hr=%#lx", mode, (unsigned long)hr);
        if (lookup) com_rel(lookup);

        com_rel(n_src);
        com_rel(n_out);
        com_rel(topo);
        com_rel(pd);
        com_rel(sd);
        com_rel(mt);
    }
    fnShutdown();
}

/* ============================================================================
 * 2. H30-GUM-02: DirectShow BasePin/OutputPin/BaseFilter/Renderer FilterPin
 * ============================================================================ */
typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    void *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} T_AM_MEDIA_TYPE;

typedef struct {
    int Type;
    LONG Proportion;
    LONGLONG Late;
    LONGLONG TimeStamp;
} T_Quality;

typedef struct {
    void **vt;
    LONG ref;
    int mode;        /* 0=drop in QueryDirection, 1=drop in ReceiveConnection, 2=drop in QI(IMemInputPin), 3=drop in QI(IQualityControl) */
    void *drop_obj;
    int fired;
    int qc_notified;
    void *qc_obj;
    int dir;         /* 0=INPUT, 1=OUTPUT */
} MockPin;

typedef struct {
    void **vt;
    LONG ref;
    MockPin *owner;
} MockQC;

static HRESULT WINAPI mqc_qi(MockQC *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &T_IID_IUnknown) || guid_eq(iid, &T_IID_IQualityControl)) {
        InterlockedIncrement(&o->ref);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mqc_addref(MockQC *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG WINAPI mqc_release(MockQC *o) { return (ULONG)InterlockedDecrement(&o->ref); }
static HRESULT WINAPI mqc_notify(MockQC *o, void *sender, T_Quality q)
{
    (void)q;
    if (sender) o->owner->qc_notified++;
    return S_OK;
}
static HRESULT WINAPI mqc_setsink(MockQC *o, void *s) { (void)o; (void)s; return S_OK; }

static HRESULT WINAPI mpin_qi(MockPin *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &T_IID_IUnknown) || guid_eq(iid, &T_IID_IPin)) {
        InterlockedIncrement(&o->ref);
        *out = o;
        return S_OK;
    }
    if (guid_eq(iid, &T_IID_IMemInputPin) && o->mode == 2 && o->drop_obj) {
        void *d = o->drop_obj; o->drop_obj = NULL; o->fired++;
        com_rel(d);
        *out = NULL;
        return E_NOINTERFACE;
    }
    if (guid_eq(iid, &T_IID_IQualityControl) && o->mode == 3) {
        if (o->drop_obj) {
            void *d = o->drop_obj; o->drop_obj = NULL; o->fired++;
            com_rel(d);
        }
        if (o->qc_obj) { com_addref(o->qc_obj); *out = o->qc_obj; return S_OK; }
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mpin_addref(MockPin *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG WINAPI mpin_release(MockPin *o) { return (ULONG)InterlockedDecrement(&o->ref); }
static HRESULT WINAPI mpin_ret_notimpl(void *o) { (void)o; return E_NOTIMPL; }
static HRESULT WINAPI mpin_ret_ok(void *o) { (void)o; return S_OK; }
static HRESULT WINAPI mpin_recv_conn(MockPin *o, void *peer, const T_AM_MEDIA_TYPE *mt)
{
    (void)peer; (void)mt;
    if (o->mode == 1 && o->drop_obj) {
        void *d = o->drop_obj; o->drop_obj = NULL; o->fired++;
        com_rel(d);
        return E_FAIL;
    }
    return S_OK;
}
static HRESULT WINAPI mpin_query_dir(MockPin *o, int *dir)
{
    if (o->mode == 0 && o->drop_obj) {
        void *d = o->drop_obj; o->drop_obj = NULL; o->fired++;
        com_rel(d);
    }
    if (dir) *dir = o->dir;
    return S_OK;
}

typedef struct {
    void **vt;
    LONG ref;
    void *drop_obj;
    int fired;
} MockClock;

static HRESULT WINAPI mclk_qi(MockClock *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &T_IID_IUnknown) || guid_eq(iid, &T_IID_IReferenceClock)) {
        InterlockedIncrement(&o->ref);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mclk_addref(MockClock *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG WINAPI mclk_release(MockClock *o) { return (ULONG)InterlockedDecrement(&o->ref); }
static HRESULT WINAPI mclk_gettime(MockClock *o, LONGLONG *t)
{
    if (o->drop_obj) {
        void *d = o->drop_obj; o->drop_obj = NULL; o->fired++;
        com_rel(d);
    }
    if (t) *t = 10000000;
    return S_OK;
}

typedef struct {
    void **vt;
    LONG ref;
    BYTE buf[16];
} MockSample;

static HRESULT WINAPI msamp_qi(MockSample *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &T_IID_IUnknown)) { InterlockedIncrement(&o->ref); *out = o; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msamp_addref(MockSample *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG WINAPI msamp_release(MockSample *o) { return (ULONG)InterlockedDecrement(&o->ref); }
static HRESULT WINAPI msamp_get_ptr(MockSample *o, BYTE **p) { if (p) *p = o->buf; return S_OK; }
static LONG WINAPI msamp_get_size(MockSample *o) { (void)o; return 16; }
static HRESULT WINAPI msamp_get_time(MockSample *o, LONGLONG *s, LONGLONG *e)
{ (void)o; if (s) *s = 0; if (e) *e = 5000000; return S_OK; }
static LONG WINAPI msamp_get_actual(MockSample *o) { (void)o; return 16; }

/* GetState WndProc reentrant Release test */
static void *g_getstate_filter_to_drop = NULL;
static volatile LONG g_getstate_wndproc_fired = 0;

static LRESULT CALLBACK getstate_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_APP + 77) {
        void *f = g_getstate_filter_to_drop;
        g_getstate_filter_to_drop = NULL;
        if (f) {
            InterlockedIncrement(&g_getstate_wndproc_fired);
            com_rel(f);
        }
        return 123;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static DWORD WINAPI send_msg_thread(void *arg)
{
    HWND hwnd = (HWND)arg;
    Sleep(15);
    SendMessageW(hwnd, WM_APP + 77, 0, 0);
    return 0;
}

static void test_h30_dshow_base_pins(void)
{
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    CHECK(ole32 != NULL, "load ole32");
    if (!ole32) return;
    typedef HRESULT (WINAPI *p_CoInitEx)(void *, DWORD);
    typedef void (WINAPI *p_CoUninit)(void);
    typedef HRESULT (WINAPI *p_CoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
    p_CoInitEx fnCoInit = (p_CoInitEx)GetProcAddress(ole32, "CoInitializeEx");
    p_CoUninit fnCoUninit = (p_CoUninit)GetProcAddress(ole32, "CoUninitialize");
    p_CoCreate fnCoCreate = (p_CoCreate)GetProcAddress(ole32, "CoCreateInstance");
    CHECK(fnCoInit && fnCoUninit && fnCoCreate, "ole32 exports");
    if (!fnCoInit || !fnCoUninit || !fnCoCreate) return;

    HRESULT cohr = fnCoInit(NULL, 0 /* COINIT_MULTITHREADED */);

    void *pin_vt[18];
    for (int i = 0; i < 18; i++) pin_vt[i] = (void *)mpin_ret_notimpl;
    pin_vt[0] = (void *)mpin_qi;
    pin_vt[1] = (void *)mpin_addref;
    pin_vt[2] = (void *)mpin_release;
    pin_vt[4] = (void *)mpin_recv_conn;
    pin_vt[5] = (void *)mpin_ret_ok; /* Disconnect */
    pin_vt[9] = (void *)mpin_query_dir;
    pin_vt[11] = (void *)mpin_ret_ok; /* QueryAccept */

    void *samp_vt[19];
    for (int i = 0; i < 19; i++) samp_vt[i] = (void *)mpin_ret_notimpl;
    samp_vt[0] = (void *)msamp_qi;
    samp_vt[1] = (void *)msamp_addref;
    samp_vt[2] = (void *)msamp_release;
    samp_vt[3] = (void *)msamp_get_ptr;
    samp_vt[4] = (void *)msamp_get_size;
    samp_vt[5] = (void *)msamp_get_time;
    samp_vt[11] = (void *)msamp_get_actual;

    void *qc_vt[5] = { (void *)mqc_qi, (void *)mqc_addref, (void *)mqc_release, (void *)mqc_notify, (void *)mqc_setsink };

    void *clk_vt[7];
    for (int i = 0; i < 7; i++) clk_vt[i] = (void *)mpin_ret_notimpl;
    clk_vt[0] = (void *)mclk_qi;
    clk_vt[1] = (void *)mclk_addref;
    clk_vt[2] = (void *)mclk_release;
    clk_vt[3] = (void *)mclk_gettime;

    T_AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof(mt));
    mt.majortype = T_MEDIATYPE_Video;
    mt.subtype = T_MEDIASUBTYPE_RGB32;
    mt.formattype = T_FORMAT_None;

    /* 2a: OutputPin::Connect (mode 0), try_connect (mode 1), on_connect (mode 2) */
    for (int mode = 0; mode < 3; mode++) {
        void *flt = NULL;
        HRESULT hr = fnCoCreate(&T_CLSID_SampleGrabber, NULL, 1, &T_IID_IBaseFilter, &flt);
        CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreate SampleGrabber mode=%d hr=%#lx", mode, (unsigned long)hr);
        if (!flt) continue;
        void *in_pin = NULL, *out_pin = NULL;
        hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, void **))vt_slot(flt, 11))(flt, L"In", &in_pin);
        CHECK(SUCCEEDED(hr) && in_pin, "FindPin In mode=%d", mode);
        hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, void **))vt_slot(flt, 11))(flt, L"Out", &out_pin);
        CHECK(SUCCEEDED(hr) && out_pin, "FindPin Out mode=%d", mode);

        /* Connect SampleGrabber's InputPin first so GrabOut accepts the media type. */
        MockPin up = { pin_vt, 1, 99, NULL, 0, 0, NULL, 1 /* OUTPUT */ };
        hr = ((HRESULT (WINAPI *)(void *, void *, const T_AM_MEDIA_TYPE *))vt_slot(in_pin, 4))(in_pin, &up, &mt);
        CHECK(SUCCEEDED(hr), "GrabIn ReceiveConnection mode=%d hr=%#lx", mode, (unsigned long)hr);
        com_rel(in_pin);
        com_rel(flt);
        /* Now out_pin is the ONLY reference keeping SampleGrabber alive! */

        MockPin down = { pin_vt, 1, mode, out_pin, 0, 0, NULL, 0 /* INPUT */ };
        hr = ((HRESULT (WINAPI *)(void *, void *, const T_AM_MEDIA_TYPE *))vt_slot(out_pin, 3))(out_pin, &down, &mt);
        CHECK(down.fired == 1, "OutputPin Connect/try_connect/on_connect drop fired mode=%d (fired=%d hr=%#lx)",
              mode, down.fired, (unsigned long)hr);
    }

    /* 2a-extra: Base OutputPin::Connect directly via AsyncReader's Output pin */
    {
        WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp_dir);
        GetTempFileNameW(tmp_dir, L"h30", 0, tmp_file);
        HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE dummy[64];
            DWORD nw = 0;
            memset(dummy, 0, sizeof(dummy));
            WriteFile(hf, dummy, sizeof(dummy), &nw, NULL);
            CloseHandle(hf);
        }
        void *flt = NULL;
        HRESULT hr = fnCoCreate(&T_CLSID_AsyncReader, NULL, 1, &T_IID_IBaseFilter, &flt);
        CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreate AsyncReader hr=%#lx", (unsigned long)hr);
        if (flt) {
            void *fs = NULL;
            if (SUCCEEDED(com_qi(flt, &T_IID_IFileSourceFilter, &fs)) && fs) {
                hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, const void *))vt_slot(fs, 3))(fs, tmp_file, NULL);
                CHECK(SUCCEEDED(hr), "AsyncReader::Load hr=%#lx", (unsigned long)hr);
                com_rel(fs);
            }
            void *out_pin = NULL;
            hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, void **))vt_slot(flt, 11))(flt, L"Output", &out_pin);
            CHECK(SUCCEEDED(hr) && out_pin != NULL, "FindPin Output on AsyncReader hr=%#lx", (unsigned long)hr);
            com_rel(flt);
            if (out_pin) {
                MockPin down = { pin_vt, 1, 0, out_pin, 0, 0, NULL, 0 /* INPUT */ };
                (void)((HRESULT (WINAPI *)(void *, void *, const T_AM_MEDIA_TYPE *))vt_slot(out_pin, 3))(out_pin, &down, NULL);
                CHECK(down.fired == 1, "Base OutputPin::Connect (AsyncReader) drop fired (%d)", down.fired);
            }
        }
        DeleteFileW(tmp_file);
    }

    /* 2b: BasePin::qc_notify reentrant Release inside peer->QueryInterface(IID_IQualityControl) */
    {
        void *flt = NULL;
        HRESULT hr = fnCoCreate(&T_CLSID_SampleGrabber, NULL, 1, &T_IID_IBaseFilter, &flt);
        CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreate SampleGrabber qc");
        if (flt) {
            void *in_pin = NULL, *out_pin = NULL, *qc = NULL;
            ((HRESULT (WINAPI *)(void *, const WCHAR *, void **))vt_slot(flt, 11))(flt, L"In", &in_pin);
            ((HRESULT (WINAPI *)(void *, const WCHAR *, void **))vt_slot(flt, 11))(flt, L"Out", &out_pin);
            MockQC mqc = { qc_vt, 1, NULL };
            MockPin up = { pin_vt, 1, 3, NULL, 0, 0, &mqc, 1 /* OUTPUT */ };
            mqc.owner = &up;
            hr = ((HRESULT (WINAPI *)(void *, void *, const T_AM_MEDIA_TYPE *))vt_slot(in_pin, 4))(in_pin, &up, &mt);
            CHECK(SUCCEEDED(hr), "GrabIn ReceiveConnection qc");
            hr = com_qi(out_pin, &T_IID_IQualityControl, &qc);
            CHECK(SUCCEEDED(hr) && qc != NULL, "QI IQualityControl on GrabOut");
            com_rel(in_pin);
            com_rel(out_pin);
            com_rel(flt);
            /* Only qc holds SampleGrabber alive! */
            up.drop_obj = qc;
            T_Quality q = { 0, 1000, 0, 0 };
            hr = ((HRESULT (WINAPI *)(void *, void *, T_Quality))vt_slot(qc, 3))(qc, NULL, q);
            CHECK(up.fired == 1 && up.qc_notified == 1 && SUCCEEDED(hr),
                  "BasePin::qc_notify survived reentrant Release (fired=%d notified=%d hr=%#lx)",
                  up.fired, up.qc_notified, (unsigned long)hr);
        }
    }

    /* 2c: BaseFilter::GetState reentrant Release during cond_wait_answering WndProc dispatch */
    {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = getstate_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"TtH30GetStateWnd";
        RegisterClassW(&wc);
        HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 1, 1, NULL, NULL, wc.hInstance, NULL);
        CHECK(hwnd != NULL, "CreateWindowExW for GetState");

        void *flt = NULL;
        HRESULT hr = fnCoCreate(&T_CLSID_NullRenderer, NULL, 1, &T_IID_IBaseFilter, &flt);
        CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreate NullRenderer GetState");
        if (flt && hwnd) {
            void *in_pin = NULL;
            ((HRESULT (WINAPI *)(void *, const WCHAR *, void **))vt_slot(flt, 11))(flt, L"In", &in_pin);
            MockPin up = { pin_vt, 1, 99, NULL, 0, 0, NULL, 1 };
            ((HRESULT (WINAPI *)(void *, void *, const T_AM_MEDIA_TYPE *))vt_slot(in_pin, 4))(in_pin, &up, &mt);
            com_rel(in_pin);
            /* Pause with connected input and no sample -> VFW_S_STATE_INTERMEDIATE -> GetState waits answering messages! */
            ((HRESULT (WINAPI *)(void *))vt_slot(flt, 5))(flt);
            g_getstate_filter_to_drop = flt;
            g_getstate_wndproc_fired = 0;
            HANDLE th = CreateThread(NULL, 0, send_msg_thread, hwnd, 0, NULL);
            int st = -1;
            hr = ((HRESULT (WINAPI *)(void *, DWORD, int *))vt_slot(flt, 7))(flt, 120, &st);
            if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
            CHECK(g_getstate_wndproc_fired == 1, "GetState WndProc reentrant Release fired (%ld)",
                  (long)g_getstate_wndproc_fired);
            CHECK(st == 1 /* State_Paused */, "GetState state=%d hr=%#lx", st, (unsigned long)hr);
        }
        if (hwnd) DestroyWindow(hwnd);
    }

    /* 2d-1: InputPin::EndOfStream -> Renderer::end_of_stream -> Renderer::deliver_eos reentrant Release */
    {
        void *flt = NULL;
        HRESULT hr = fnCoCreate(&T_CLSID_NullRenderer, NULL, 1, &T_IID_IBaseFilter, &flt);
        CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreate NullRenderer EOS");
        if (flt) {
            void *in_pin = NULL;
            ((HRESULT (WINAPI *)(void *, const WCHAR *, void **))vt_slot(flt, 11))(flt, L"In", &in_pin);
            MockPin up = { pin_vt, 1, 99, NULL, 0, 0, NULL, 1 };
            ((HRESULT (WINAPI *)(void *, void *, const T_AM_MEDIA_TYPE *))vt_slot(in_pin, 4))(in_pin, &up, &mt);
            MockClock clk = { clk_vt, 1, NULL, 0 };
            ((HRESULT (WINAPI *)(void *, void *))vt_slot(flt, 8))(flt, &clk);
            ((HRESULT (WINAPI *)(void *, LONGLONG))vt_slot(flt, 6))(flt, 0); /* Run(0) */
            /* Deliver one timed sample (0..500ms) so eos_due_time() > 0 -> deliver_eos calls clock->GetTime! */
            void *mem_in = NULL;
            if (SUCCEEDED(com_qi(in_pin, &T_IID_IMemInputPin, &mem_in)) && mem_in) {
                MockSample samp = { samp_vt, 1, { 0 } };
                ((HRESULT (WINAPI *)(void *, void *))vt_slot(mem_in, 6))(mem_in, &samp);
                com_rel(mem_in);
            }
            com_rel(flt);
            /* Only in_pin holds NullRenderer alive! */
            clk.drop_obj = in_pin;
            hr = ((HRESULT (WINAPI *)(void *))vt_slot(in_pin, 14))(in_pin); /* EndOfStream */
            CHECK(SUCCEEDED(hr) && clk.fired == 1, "EndOfStream/deliver_eos survived reentrant Release (fired=%d hr=%#lx)",
                  clk.fired, (unsigned long)hr);
        }
    }

    /* 2d-2: Renderer::Run -> Renderer::deliver_eos reentrant Release */
    {
        void *flt = NULL;
        HRESULT hr = fnCoCreate(&T_CLSID_NullRenderer, NULL, 1, &T_IID_IBaseFilter, &flt);
        CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreate NullRenderer Run");
        if (flt) {
            void *in_pin = NULL;
            ((HRESULT (WINAPI *)(void *, const WCHAR *, void **))vt_slot(flt, 11))(flt, L"In", &in_pin);
            MockPin up = { pin_vt, 1, 99, NULL, 0, 0, NULL, 1 };
            ((HRESULT (WINAPI *)(void *, void *, const T_AM_MEDIA_TYPE *))vt_slot(in_pin, 4))(in_pin, &up, &mt);
            MockClock clk = { clk_vt, 1, NULL, 0 };
            ((HRESULT (WINAPI *)(void *, void *))vt_slot(flt, 8))(flt, &clk);
            ((HRESULT (WINAPI *)(void *, LONGLONG))vt_slot(flt, 6))(flt, 0); /* Run(0) so Receive does not block */
            void *mem_in = NULL;
            if (SUCCEEDED(com_qi(in_pin, &T_IID_IMemInputPin, &mem_in)) && mem_in) {
                MockSample samp = { samp_vt, 1, { 0 } };
                ((HRESULT (WINAPI *)(void *, void *))vt_slot(mem_in, 6))(mem_in, &samp);
                com_rel(mem_in);
            }
            ((HRESULT (WINAPI *)(void *))vt_slot(flt, 5))(flt); /* Pause */
            ((HRESULT (WINAPI *)(void *))vt_slot(in_pin, 14))(in_pin); /* EndOfStream while paused */
            com_rel(in_pin);
            /* Only flt holds NullRenderer alive! */
            clk.drop_obj = flt;
            hr = ((HRESULT (WINAPI *)(void *, LONGLONG))vt_slot(flt, 6))(flt, 0); /* Run(0) -> deliver_eos */
            CHECK(SUCCEEDED(hr) && clk.fired == 1, "Renderer::Run/deliver_eos survived reentrant Release (fired=%d hr=%#lx)",
                  clk.fired, (unsigned long)hr);
        }
    }

    if (SUCCEEDED(cohr)) fnCoUninit();
}

/* ============================================================================
 * 3. H30-GUM-04: D2D1 ImageSource::ensure() & ~ImageSource() off-FLock WIC Release
 * ============================================================================ */
typedef struct { UINT32 format, alphaMode; } D2D_PF;
typedef struct { UINT32 width, height; } D2D_SIZE_U;
typedef struct { float left, top, right, bottom; } D2D_RECT_F;
typedef struct { D2D_PF pixelFormat; float dpiX, dpiY; UINT32 bitmapOptions; void *colorContext; } D2D_BMP_PROPS1;
typedef struct { D2D_RECT_F sourceRectangle; UINT32 extendModeX, extendModeY, interpolationMode; } D2D_IMG_BRUSH_PROPS;
typedef struct { UINT w, h, mips, arr, fmt, sc, sq, usage, bind, cpu, misc; } MockTexDesc;
typedef struct { void *pData; UINT RowPitch; UINT DepthPitch; } MockMapped;

typedef struct MockD3D {
    void **vt;
    LONG ref;
    struct MockD3D *dev;
    MockTexDesc td;
    BYTE *pixels;
} MockD3D;

static void *g_d3d_dev_vt[56], *g_d3d_ctx_vt[140], *g_d3d_tex_vt[16], *g_d3d_res_vt[16];

static MockD3D *md3d_new(void **vt, MockD3D *dev)
{
    MockD3D *o = (MockD3D *)calloc(1, sizeof(MockD3D));
    o->vt = vt; o->ref = 1; o->dev = dev;
    if (dev) InterlockedIncrement(&dev->ref);
    return o;
}
static ULONG WINAPI md3d_addref(MockD3D *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG WINAPI md3d_release(MockD3D *o)
{
    LONG r = InterlockedDecrement(&o->ref);
    if (r == 0) {
        MockD3D *d = o->dev;
        free(o->pixels);
        free(o);
        if (d && d != o) md3d_release(d);
    }
    return (ULONG)r;
}
static HRESULT WINAPI md3d_qi(MockD3D *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &T_IID_IUnknown) || guid_eq(iid, &T_IID_ID3D11Device) || guid_eq(iid, &T_IID_ID3D11Device1) ||
        guid_eq(iid, &T_IID_IDXGIDevice) || guid_eq(iid, &T_IID_ID3D11DeviceContext1) ||
        guid_eq(iid, &T_IID_ID3D11Texture2D) || guid_eq(iid, &T_IID_IDXGISurface)) {
        md3d_addref(o);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI md3d_noop_hr(void *o) { (void)o; return S_OK; }
static void WINAPI md3d_noop_void(void *o) { (void)o; }
static HRESULT WINAPI md3d_create_buf(MockD3D *d, const void *desc, const void *init, void **out)
{
    (void)desc; (void)init;
    MockD3D *b = md3d_new(g_d3d_res_vt, d);
    b->pixels = (BYTE *)calloc(1, 65536);
    *out = b;
    return S_OK;
}
static HRESULT WINAPI md3d_create_tex2d(MockD3D *d, const MockTexDesc *td, const void *init, void **out)
{
    (void)init;
    MockD3D *t = md3d_new(g_d3d_tex_vt, d);
    t->td = *td;
    size_t sz = (size_t)(td->w ? td->w : 1) * (size_t)(td->h ? td->h : 1) * 16u;
    if (sz > 1024 * 1024) sz = 1024 * 1024;
    t->pixels = (BYTE *)calloc(1, sz);
    *out = t;
    return S_OK;
}
static HRESULT WINAPI md3d_create_view(MockD3D *d, void *r, const void *desc, void **out)
{ (void)r; (void)desc; *out = md3d_new(g_d3d_res_vt, d); return S_OK; }
static HRESULT WINAPI md3d_create_shader(MockD3D *d, const void *c, SIZE_T n, void *cl, void **out)
{ (void)c; (void)n; (void)cl; *out = md3d_new(g_d3d_res_vt, d); return S_OK; }
static HRESULT WINAPI md3d_create_state(MockD3D *d, const void *desc, void **out)
{ (void)desc; *out = md3d_new(g_d3d_res_vt, d); return S_OK; }
static UINT WINAPI md3d_fl(MockD3D *d) { (void)d; return 0xb000; }
static void WINAPI md3d_imm_ctx(MockD3D *d, void **out) { *out = md3d_new(g_d3d_ctx_vt, d); }
static HRESULT WINAPI md3d_create_ctx_state(MockD3D *d, UINT f, const UINT *fl, UINT n, UINT sdk, const GUID *iid, UINT *ch, void **out)
{ (void)f; (void)fl; (void)n; (void)sdk; (void)iid; if (ch) *ch = 0xb000; *out = md3d_new(g_d3d_res_vt, d); return S_OK; }
static void WINAPI md3d_get_dev(MockD3D *o, void **out) { md3d_addref(o->dev); *out = o->dev; }
static void WINAPI md3d_tex_desc(MockD3D *o, MockTexDesc *out) { *out = o->td; }
static HRESULT WINAPI md3d_ctx_map(void *c, MockD3D *res, UINT sub, UINT ty, UINT fl, MockMapped *m)
{ (void)c; (void)sub; (void)ty; (void)fl; m->pData = res->pixels; m->RowPitch = (res->td.w ? res->td.w : 1) * 4u; m->DepthPitch = m->RowPitch * (res->td.h ? res->td.h : 1); return S_OK; }

static void init_mock_d3d(void)
{
    for (int i = 0; i < 56; i++) g_d3d_dev_vt[i] = (void *)md3d_noop_hr;
    g_d3d_dev_vt[0] = (void *)md3d_qi; g_d3d_dev_vt[1] = (void *)md3d_addref; g_d3d_dev_vt[2] = (void *)md3d_release;
    g_d3d_dev_vt[3] = (void *)md3d_create_buf; g_d3d_dev_vt[5] = (void *)md3d_create_tex2d;
    g_d3d_dev_vt[7] = (void *)md3d_create_view; g_d3d_dev_vt[9] = (void *)md3d_create_view;
    g_d3d_dev_vt[11] = (void *)md3d_create_state; g_d3d_dev_vt[12] = (void *)md3d_create_shader;
    g_d3d_dev_vt[15] = (void *)md3d_create_shader; g_d3d_dev_vt[20] = (void *)md3d_create_state;
    g_d3d_dev_vt[22] = (void *)md3d_create_state; g_d3d_dev_vt[23] = (void *)md3d_create_state;
    g_d3d_dev_vt[37] = (void *)md3d_fl; g_d3d_dev_vt[40] = (void *)md3d_imm_ctx;
    g_d3d_dev_vt[44] = (void *)md3d_create_ctx_state;

    for (int i = 0; i < 16; i++) { g_d3d_res_vt[i] = (void *)md3d_noop_void; g_d3d_tex_vt[i] = (void *)md3d_noop_void; }
    g_d3d_res_vt[0] = (void *)md3d_qi; g_d3d_res_vt[1] = (void *)md3d_addref; g_d3d_res_vt[2] = (void *)md3d_release;
    g_d3d_res_vt[3] = (void *)md3d_get_dev;
    g_d3d_tex_vt[0] = (void *)md3d_qi; g_d3d_tex_vt[1] = (void *)md3d_addref; g_d3d_tex_vt[2] = (void *)md3d_release;
    g_d3d_tex_vt[3] = (void *)md3d_get_dev; g_d3d_tex_vt[10] = (void *)md3d_tex_desc;

    for (int i = 0; i < 140; i++) g_d3d_ctx_vt[i] = (void *)md3d_noop_void;
    g_d3d_ctx_vt[0] = (void *)md3d_qi; g_d3d_ctx_vt[1] = (void *)md3d_addref; g_d3d_ctx_vt[2] = (void *)md3d_release;
    g_d3d_ctx_vt[3] = (void *)md3d_get_dev; g_d3d_ctx_vt[14] = (void *)md3d_ctx_map;
}

/* Cross-thread FLock probe */
static void *g_probe_dev = NULL;
static HANDLE g_probe_go, g_probe_done, g_probe_stop;
static volatile LONG g_probe_ok = 0;

static DWORD WINAPI flock_probe_thread(void *arg)
{
    (void)arg;
    HANDLE hs[2] = { g_probe_go, g_probe_stop };
    for (;;) {
        if (WaitForMultipleObjects(2, hs, FALSE, INFINITE) != WAIT_OBJECT_0) break;
        if (g_probe_dev) {
            /* ID2D1Device::GetMaximumTextureMemory (slot 7) acquires FLock! */
            (void)((UINT64 (WINAPI *)(void *))vt_slot(g_probe_dev, 7))(g_probe_dev);
            InterlockedIncrement(&g_probe_ok);
        }
        SetEvent(g_probe_done);
    }
    return 0;
}

static void assert_flock_free(const char *where)
{
    if (!g_probe_dev || GetCurrentThreadId() != g_main_tid) return;
    LONG before = InterlockedCompareExchange(&g_probe_ok, 0, 0);
    ResetEvent(g_probe_done);
    SetEvent(g_probe_go);
    DWORD w = WaitForSingleObject(g_probe_done, 2000);
    CHECK(w == WAIT_OBJECT_0 && InterlockedCompareExchange(&g_probe_ok, 0, 0) == before + 1,
          "FLock held during %s (wait=%lu)", where, (unsigned long)w);
}

typedef struct {
    void **vt;
    LONG ref;
    void *brush_to_clear;
    void *imgsrc_to_drop;
    int throw_in_copy;
    int throw_in_get_size;
    int copy_called;
    int get_size_called;
    int release_checked;
} MockWicSrc;

static HRESULT WINAPI mwic_qi(MockWicSrc *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &T_IID_IUnknown)) { InterlockedIncrement(&o->ref); *out = o; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mwic_addref(MockWicSrc *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG WINAPI mwic_release(MockWicSrc *o)
{
    assert_flock_free("MockWicSrc::Release");
    o->release_checked++;
    return (ULONG)InterlockedDecrement(&o->ref);
}
static HRESULT WINAPI mwic_get_size(MockWicSrc *o, UINT *w, UINT *h)
{
    o->get_size_called++;
    if (o->imgsrc_to_drop) {
        void *s = o->imgsrc_to_drop; o->imgsrc_to_drop = NULL;
        com_rel(s);
    }
    if (o->throw_in_get_size) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (w) *w = 4;
    if (h) *h = 4;
    return S_OK;
}
static HRESULT WINAPI mwic_get_pf(MockWicSrc *o, GUID *pf)
{ (void)o; if (pf) *pf = T_WICPixelFormat32bppPBGRA; return S_OK; }
static HRESULT WINAPI mwic_get_res(MockWicSrc *o, double *x, double *y)
{ (void)o; if (x) *x = 96.0; if (y) *y = 96.0; return S_OK; }
static HRESULT WINAPI mwic_copy_pal(MockWicSrc *o, void *p) { (void)o; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mwic_copy_pixels(MockWicSrc *o, const void *rc, UINT stride, UINT cb, BYTE *buf)
{
    (void)rc; (void)stride;
    assert_flock_free("MockWicSrc::CopyPixels");
    o->copy_called++;
    if (buf && cb) memset(buf, 0xFF, cb);
    if (o->brush_to_clear) {
        void *b = o->brush_to_clear; o->brush_to_clear = NULL;
        /* ID2D1ImageBrush::SetImage(NULL) (slot 8) drops the brush's ref on ImageSource! */
        ((void (WINAPI *)(void *, void *))vt_slot(b, 8))(b, NULL);
    }
    if (o->imgsrc_to_drop) {
        void *s = o->imgsrc_to_drop; o->imgsrc_to_drop = NULL;
        com_rel(s);
    }
    if (o->throw_in_copy) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}

static void test_h30_d2d1_imagesource_flock(void)
{
    init_mock_d3d();
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "load d2d1.dll");
    if (!d2d) return;
    typedef HRESULT (WINAPI *p_D2D1CreateFactory)(UINT32, const GUID *, const void *, void **);
    p_D2D1CreateFactory fnFac = (p_D2D1CreateFactory)GetProcAddress(d2d, "D2D1CreateFactory");
    CHECK(fnFac != NULL, "D2D1CreateFactory");
    if (!fnFac) return;

    void *fac = NULL;
    HRESULT hr = fnFac(1 /* MULTI_THREADED */, &T_IID_ID2D1Factory1, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory(MT) hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    MockD3D *mdev = md3d_new(g_d3d_dev_vt, NULL);
    mdev->dev = mdev;
    void *dev = NULL, *dc = NULL, *dc2 = NULL, *tgt = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void *, void **))vt_slot(fac, 17))(fac, mdev, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "CreateDevice hr=%#lx", (unsigned long)hr);
    if (!dev) { md3d_release(mdev); com_rel(fac); return; }

    g_probe_dev = dev;
    g_probe_go = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_probe_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_probe_stop = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, flock_probe_thread, NULL, 0, NULL);
    CHECK(th != NULL, "flock_probe_thread");

    hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(dev, 4))(dev, 0, &dc);
    CHECK(SUCCEEDED(hr) && dc != NULL, "CreateDeviceContext hr=%#lx", (unsigned long)hr);
    hr = com_qi(dc, &T_IID_ID2D1DeviceContext2, &dc2);
    CHECK(SUCCEEDED(hr) && dc2 != NULL, "QI ID2D1DeviceContext2 hr=%#lx", (unsigned long)hr);

    D2D_BMP_PROPS1 tp = { { 87 /* BGRA8 */, 1 /* PREMUL */ }, 96.f, 96.f, 1u /* TARGET */, NULL };
    D2D_SIZE_U sz = { 16, 16 };
    hr = ((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))vt_slot(dc, 57))(
        dc, sz, NULL, 0, &tp, &tgt);
    CHECK(SUCCEEDED(hr) && tgt != NULL, "CreateBitmap1 target hr=%#lx", (unsigned long)hr);
    ((void (WINAPI *)(void *, void *))vt_slot(dc, 74))(dc, tgt);

    void *wic_vt[8] = {
        (void *)mwic_qi, (void *)mwic_addref, (void *)mwic_release,
        (void *)mwic_get_size, (void *)mwic_get_pf, (void *)mwic_get_res,
        (void *)mwic_copy_pal, (void *)mwic_copy_pixels
    };

    /* 3a: Draw with ImageBrush whose ImageSource is CACHE_ON_DEMAND; CopyPixels drops last external
     * refs while FillRectangle holds FLock -> ~ImageSource() must NOT run src->Release() under FLock! */
    {
        MockWicSrc mwic = { wic_vt, 1, NULL, NULL, 0, 0, 0, 0, 0 };
        void *imgsrc = NULL;
        hr = ((HRESULT (WINAPI *)(void *, void *, UINT32, UINT32, void **))vt_slot(dc2, 98))(
            dc2, &mwic, 2 /* CACHE_ON_DEMAND */, 1 /* PREMULTIPLIED */, &imgsrc);
        CHECK(SUCCEEDED(hr) && imgsrc != NULL, "CreateImageSourceFromWic(3a) hr=%#lx", (unsigned long)hr);

        D2D_IMG_BRUSH_PROPS ibp = { { 0.f, 0.f, 4.f, 4.f }, 0, 0, 1 };
        void *brush = NULL;
        hr = ((HRESULT (WINAPI *)(void *, void *, const D2D_IMG_BRUSH_PROPS *, const void *, void **))vt_slot(dc, 65))(
            dc, imgsrc, &ibp, NULL, &brush);
        CHECK(SUCCEEDED(hr) && brush != NULL, "CreateImageBrush hr=%#lx", (unsigned long)hr);
        com_rel(imgsrc); /* brush now holds the sole external ref on imgsrc */
        mwic.brush_to_clear = brush;

        ((void (WINAPI *)(void *))vt_slot(dc, 48))(dc); /* BeginDraw */
        D2D_RECT_F rc = { 0.f, 0.f, 4.f, 4.f };
        ((void (WINAPI *)(void *, const D2D_RECT_F *, void *))vt_slot(dc, 17))(dc, &rc, brush); /* FillRectangle */
        hr = ((HRESULT (WINAPI *)(void *, UINT64 *, UINT64 *))vt_slot(dc, 49))(dc, NULL, NULL); /* EndDraw */
        CHECK(SUCCEEDED(hr), "EndDraw(3a) hr=%#lx", (unsigned long)hr);
        CHECK(mwic.copy_called == 1 && mwic.release_checked >= 1 && mwic.ref == 1,
              "3a off-FLock WIC release (copy=%d rel_chk=%d ref=%ld)",
              mwic.copy_called, mwic.release_checked, (long)mwic.ref);
        com_rel(brush);
    }

    /* 3b: SEH unwind from CopyPixels after dropping caller's ImageSource ref while FLock was dropped via FUnlock */
    {
        MockWicSrc mwic = { wic_vt, 1, NULL, NULL, 1, 0, 0, 0, 0 };
        void *imgsrc = NULL;
        hr = ((HRESULT (WINAPI *)(void *, void *, UINT32, UINT32, void **))vt_slot(dc2, 98))(
            dc2, &mwic, 2 /* CACHE_ON_DEMAND */, 1 /* PREMULTIPLIED */, &imgsrc);
        CHECK(SUCCEEDED(hr) && imgsrc != NULL, "CreateImageSourceFromWic(3b) hr=%#lx", (unsigned long)hr);

        D2D_IMG_BRUSH_PROPS ibp = { { 0.f, 0.f, 4.f, 4.f }, 0, 0, 1 };
        void *brush = NULL;
        hr = ((HRESULT (WINAPI *)(void *, void *, const D2D_IMG_BRUSH_PROPS *, const void *, void **))vt_slot(dc, 65))(
            dc, imgsrc, &ibp, NULL, &brush);
        CHECK(SUCCEEDED(hr) && brush != NULL, "CreateImageBrush(3b) hr=%#lx", (unsigned long)hr);
        com_rel(imgsrc);
        mwic.brush_to_clear = brush;

        ((void (WINAPI *)(void *))vt_slot(dc, 48))(dc); /* BeginDraw */
        D2D_RECT_F rc = { 0.f, 0.f, 4.f, 4.f };
        int caught = CATCH_EXC(((void (WINAPI *)(void *, const D2D_RECT_F *, void *))vt_slot(dc, 17))(dc, &rc, brush));
        CHECK(caught == 1, "3b SEH caught from CopyPixels");
        /* FLock must NOT be leaked or corrupted after SEH unwind! */
        assert_flock_free("post-3b-SEH-unwind");
        ((HRESULT (WINAPI *)(void *, UINT64 *, UINT64 *))vt_slot(dc, 49))(dc, NULL, NULL); /* EndDraw */
        CHECK(mwic.copy_called == 1 && mwic.release_checked >= 1 && mwic.ref == 1,
              "3b SEH unwind cleaned up ImageSource & WIC off-FLock (copy=%d rel_chk=%d ref=%ld)",
              mwic.copy_called, mwic.release_checked, (long)mwic.ref);
        com_rel(brush);
    }

    /* 3c: SEH unwind from WIC::GetSize inside CreateTransformedImageSource after dropping caller's ImageSource ref
     * (Pin<ImageSource> already owns the unwind release; no double-release UAF!) */
    {
        MockWicSrc mwic = { wic_vt, 1, NULL, NULL, 0, 1, 0, 0, 0 };
        void *imgsrc = NULL;
        hr = ((HRESULT (WINAPI *)(void *, void *, UINT32, UINT32, void **))vt_slot(dc2, 98))(
            dc2, &mwic, 2 /* CACHE_ON_DEMAND */, 1 /* PREMULTIPLIED */, &imgsrc);
        CHECK(SUCCEEDED(hr) && imgsrc != NULL, "CreateImageSourceFromWic(3c) hr=%#lx", (unsigned long)hr);
        mwic.imgsrc_to_drop = imgsrc;
        struct { UINT32 orientation; float scaleX, scaleY; UINT32 interp; UINT32 options; } xprops = { 1, 1.f, 1.f, 0, 0 };
        void *xf_out = NULL;
        int caught = CATCH_EXC(((HRESULT (WINAPI *)(void *, void *, const void *, void **))vt_slot(dc2, 105))(
            dc2, imgsrc, &xprops, &xf_out));
        CHECK(caught == 1 && xf_out == NULL, "3c SEH caught from CreateTransformedImageSource::GetSize");
        assert_flock_free("post-3c-SEH-unwind");
        CHECK(mwic.get_size_called == 1 && mwic.release_checked >= 1 && mwic.ref == 1,
              "3c SEH unwind released ImageSource once (get_size=%d rel_chk=%d ref=%ld)",
              mwic.get_size_called, mwic.release_checked, (long)mwic.ref);
    }

    SetEvent(g_probe_stop);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    CloseHandle(g_probe_go); CloseHandle(g_probe_done); CloseHandle(g_probe_stop);
    g_probe_dev = NULL;

    ((void (WINAPI *)(void *, void *))vt_slot(dc, 74))(dc, NULL);
    com_rel(tgt); com_rel(dc2); com_rel(dc); com_rel(dev);
    md3d_release(mdev);
    com_rel(fac);
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);

    test_h30_mf_session_getservice_reentrant_release();
    test_h30_dshow_base_pins();
    test_h30_d2d1_imagesource_flock();

    if (veh) RemoveVectoredExceptionHandler(veh);
    printf("checks=%d fails=%d\n", g_checks, g_fails);
    if (g_fails == 0) printf("TEST_H30_DSHOW_MF_BASE_1440 OK\n");
    return g_fails ? 1 : 0;
}
