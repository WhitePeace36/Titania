#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* Minimal MF/EVR/DMO COM vtable definitions (mingw-headers-independent) */
#define MF_E_ATTRIBUTENOTFOUND_        ((HRESULT)0xC00D36E6u)
#define MF_E_NOT_FOUND_                ((HRESULT)0xC00D36D5u)
#define MF_E_INVALIDREQUEST_           ((HRESULT)0xC00D36B2u)
#define MF_E_INVALIDSTREAMNUMBER_      ((HRESULT)0xC00D36B3u)
#define MF_E_INVALIDMEDIATYPE_         ((HRESULT)0xC00D36B4u)
#define MF_E_NOT_INITIALIZED_          ((HRESULT)0xC00D36B6u)
#define MF_E_TRANSFORM_TYPE_NOT_SET_   ((HRESULT)0xC00D6D60u)
#define CO_E_NOTINITIALIZED_           ((HRESULT)0x800401F0u)

static const GUID IID_IUnknown_ = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IMFMediaBuffer_ = { 0x045fa593, 0x8799, 0x42b8, { 0xbc, 0x8d, 0x89, 0x68, 0xc6, 0x45, 0x35, 0x07 } };
static const GUID IID_IMF2DBuffer_ = { 0x7dc9d5f9, 0x9ed9, 0x44ec, { 0x9b, 0xbf, 0x06, 0x00, 0xbb, 0x58, 0x9f, 0xbb } };
static const GUID IID_IMediaBuffer_ = { 0x59eff8b9, 0x938c, 0x4a26, { 0x82, 0xf2, 0x95, 0xcb, 0x84, 0xcd, 0xc8, 0x37 } };
static const GUID IID_IMFGetService_ = { 0xfa993888, 0x4383, 0x415a, { 0xa9, 0x30, 0xdd, 0x47, 0x2a, 0x8c, 0xf6, 0xf7 } };
static const GUID IID_IMFTransform_ = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d } };
static const GUID IID_IMFVideoPresenter_ = { 0x29aff080, 0x182a, 0x4a5d, { 0xaf, 0x3b, 0x44, 0x8f, 0x3a, 0x63, 0x46, 0xcb } };
static const GUID IID_IMFVideoDisplayControl_ = { 0xa490b1e4, 0xab84, 0x4d31, { 0xa1, 0xb2, 0x18, 0x1e, 0x03, 0xb1, 0x07, 0x7a } };
static const GUID IID_IMFClockStateSink_ = { 0xf6696e82, 0x74f7, 0x4f3d, { 0xa1, 0x78, 0x8a, 0x5e, 0x09, 0xc3, 0x65, 0x9f } };
static const GUID IID_IMFMediaSource_ = { 0x279a808d, 0xaec7, 0x40c8, { 0x9c, 0x6b, 0xa6, 0xb4, 0x92, 0xc7, 0x8a, 0x66 } };
static const GUID IID_IDirect3DDevice9_ = { 0xd0223b96, 0xbf7a, 0x43fd, { 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb } };
static const GUID IID_IDirect3DDeviceManager9_ = { 0xa0cade0f, 0x06d5, 0x4cf4, { 0xa1, 0xc7, 0xf3, 0xcd, 0xd7, 0x25, 0xaa, 0x75 } };
static const GUID MR_VIDEO_ACCELERATION_SERVICE_ = { 0xefef5175, 0x5c7d, 0x4ce2, { 0xbb, 0xbd, 0x34, 0xff, 0x8b, 0xca, 0x65, 0x54 } };

static const GUID CLSID_VideoProcessorMFT_ = { 0x88753b26, 0x5b24, 0x49bd, { 0xb2, 0xe7, 0x0c, 0x44, 0x5c, 0x78, 0xc9, 0x82 } };
static const GUID CLSID_CColorConvertDMO_ = { 0x98230571, 0x0087, 0x4204, { 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3 } };

static const GUID MFMediaType_Audio_ = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MFMediaType_Video_ = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MFVideoFormat_RGB32_ = { 22, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MFVideoFormat_RGB1_ = { 118, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MFVideoFormat_RGB4_ = { 0x78785034, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MEDIASUBTYPE_RGB1_ = { 0xe436eb78, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID MEDIASUBTYPE_RGB4_ = { 0xe436eb79, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID FORMAT_VideoInfo_ = { 0x05589f80, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };

static const GUID MF_MT_MAJOR_TYPE_ = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID MF_MT_SUBTYPE_ = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID MF_MT_ALL_SAMPLES_INDEPENDENT_ = { 0xc9173739, 0x5e56, 0x461c, { 0xb7, 0x13, 0x46, 0xfb, 0x99, 0x5c, 0xb9, 0x5f } };
static const GUID MF_MT_FIXED_SIZE_SAMPLES_ = { 0xb8ebefaf, 0xb718, 0x4e04, { 0xb0, 0xa9, 0x11, 0x67, 0x75, 0xe3, 0x32, 0x1b } };
static const GUID MF_MT_COMPRESSED_ = { 0x3afd0cee, 0x18f2, 0x4ba5, { 0xa1, 0x10, 0x8b, 0xea, 0x50, 0x2e, 0x1f, 0x92 } };
static const GUID MF_MT_FRAME_SIZE_ = { 0x1652c33d, 0xd6b2, 0x4012, { 0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d } };
static const GUID MF_MT_PIXEL_ASPECT_RATIO_ = { 0xc6376a1e, 0x8d0a, 0x4027, { 0xbe, 0x45, 0x6d, 0x9a, 0x0a, 0xd3, 0x9b, 0xb6 } };
static const GUID MF_MT_INTERLACE_MODE_ = { 0xe2724bb8, 0xe676, 0x4806, { 0xb4, 0xb2, 0xa8, 0xd6, 0xef, 0xb4, 0x4c, 0xcd } };
static const GUID MF_MT_GEOMETRIC_APERTURE_ = { 0x66758743, 0x7e5f, 0x400d, { 0x98, 0x0a, 0xaa, 0x85, 0x96, 0xc8, 0x56, 0x96 } };
static const GUID MF_MT_MINIMUM_DISPLAY_APERTURE_ = { 0xd7388766, 0x18fe, 0x48c6, { 0xa1, 0x77, 0xee, 0x89, 0x48, 0x67, 0xc8, 0xc4 } };
static const GUID MF_MT_AUDIO_BLOCK_ALIGNMENT_ = { 0x322de230, 0x9eeb, 0x43bd, { 0xab, 0x7a, 0xff, 0x41, 0x22, 0x51, 0x54, 0x1d } };
static const GUID MF_MT_AUDIO_AVG_BYTES_PER_SECOND_ = { 0x1aab75c8, 0xcfef, 0x451c, { 0xab, 0x95, 0xac, 0x03, 0x4b, 0x8e, 0x17, 0x31 } };
static const GUID MF_MT_DEFAULT_STRIDE_ = { 0x644b4e48, 0x1e02, 0x4516, { 0xb0, 0xeb, 0xc0, 0x1c, 0xa9, 0xd4, 0x9a, 0xc6 } };
static const GUID MF_TOPONODE_PRIMARYOUTPUT_ = { 0x6304ef99, 0x16b2, 0x4ebe, { 0x9d, 0x67, 0xe4, 0xc5, 0x39, 0xb3, 0xa2, 0xea } };
static const GUID GUID_NULL_ = { 0, 0, 0, { 0 } };

typedef struct { void **lpVtbl; } ComObj;
#define VT_CALL(o, idx, ty, ...) (((ty)((ComObj *)(o))->lpVtbl[(idx)])((o), ##__VA_ARGS__))
static ULONG com_release(void *o) { return VT_CALL(o, 2, ULONG (WINAPI *)(void *)); }
static HRESULT com_qi(void *o, const GUID *iid, void **out) { return VT_CALL(o, 0, HRESULT (WINAPI *)(void *, const GUID *, void **), iid, out); }

/* Fake IMFMediaBuffer to verify LegacyBuffer Lock/Unlock contract */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int locks, unlocks;
    int saw_max_ptr, saw_len_ptr;
} TestBuf;
static HRESULT WINAPI tb_qi(void *o, const GUID *iid, void **out) {
    if (IsEqualGUID(iid, &IID_IUnknown_) || IsEqualGUID(iid, &IID_IMFMediaBuffer_)) {
        ((TestBuf *)o)->refs++; *out = o; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tb_addref(void *o) { return (ULONG)InterlockedIncrement(&((TestBuf *)o)->refs); }
static ULONG WINAPI tb_release(void *o) { return (ULONG)InterlockedDecrement(&((TestBuf *)o)->refs); }
static HRESULT WINAPI tb_lock(void *o, BYTE **data, DWORD *maxl, DWORD *cur) {
    TestBuf *b = (TestBuf *)o;
    b->locks++;
    if (maxl) b->saw_max_ptr = 1;
    if (cur) b->saw_len_ptr = 1;
    *data = (BYTE *)0x12340000;
    return S_OK;
}
static HRESULT WINAPI tb_unlock(void *o) { ((TestBuf *)o)->unlocks++; return S_OK; }
static HRESULT WINAPI tb_getcur(void *o, DWORD *l) { (void)o; *l = 12; return S_OK; }
static HRESULT WINAPI tb_setcur(void *o, DWORD l) { (void)o; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI tb_getmax(void *o, DWORD *l) { (void)o; *l = 64; return S_OK; }
static void *g_tb_vtbl[] = { tb_qi, tb_addref, tb_release, tb_lock, tb_unlock, tb_getcur, tb_setcur, tb_getmax };

/* Fake IUnknown for MFGetService forwarding check */
typedef struct { void **lpVtbl; } FakeSvc;
static HRESULT WINAPI fs_qi(void *o, const GUID *iid, void **out) {
    (void)o; (void)iid; (void)out;
    return (HRESULT)0x82eddead;
}
static ULONG WINAPI fs_ar(void *o) { (void)o; return 1; }
static void *g_fs_vtbl[] = { fs_qi, fs_ar, fs_ar };

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    void *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MT;

typedef struct {
    RECT src, dst;
    DWORD bitrate, err;
    LONGLONG avg;
    DWORD il, cp, px, py, cf, r2;
    BITMAPINFOHEADER bmi;
} VIH2;

static void test_matrix_ok_exc(void)
{
    HMODULE h_evr = LoadLibraryA("evr.dll");
    HMODULE h_plat = LoadLibraryA("mfplat.dll");
    HMODULE h_rw = LoadLibraryA("mfreadwrite.dll");
    CHECK(h_evr && h_plat && h_rw, "LoadLibrary MF DLLs failed");
    if (!h_evr || !h_plat || !h_rw) return;

    typedef HRESULT (WINAPI *evr_mp_t)(void *, void *, const GUID *, void **, const GUID *, void **);
    typedef HRESULT (WINAPI *init_wfx_t)(void *, const void *, UINT);
    typedef HRESULT (WINAPI *sr_ms_t)(void *, void *, void **);
    evr_mp_t pMP = (evr_mp_t)GetProcAddress(h_evr, "MFCreateVideoMixerAndPresenter");
    init_wfx_t pWfx = (init_wfx_t)GetProcAddress(h_plat, "MFInitMediaTypeFromWaveFormatEx");
    sr_ms_t pSR = (sr_ms_t)GetProcAddress(h_rw, "MFCreateSourceReaderFromMediaSource");
    CHECK(pMP && pWfx && pSR, "GetProcAddress failed");

    void *bad = (void *)(uintptr_t)0xdead0001;
    void *out1 = NULL, *out2 = NULL;

    /* Before CoInitializeEx / MFStartup: must return CO_E_NOTINITIALIZED, never crash */
    CHECK(pMP(NULL, NULL, NULL, NULL, NULL, NULL) == E_POINTER, "MFCreateVideoMixerAndPresenter(zero_all)");
    CHECK(pMP(bad, bad, (const GUID *)bad, (void **)bad, (const GUID *)bad, (void **)bad) == CO_E_NOTINITIALIZED_,
          "MFCreateVideoMixerAndPresenter(unmapped_ptr)");
    CHECK(pMP(NULL, NULL, &IID_IMFTransform_, &out1, &IID_IMFVideoPresenter_, &out2) == CO_E_NOTINITIALIZED_,
          "MFCreateVideoMixerAndPresenter(no COM)");

    CHECK(pWfx(NULL, NULL, 0) == E_POINTER, "MFInitMediaTypeFromWaveFormatEx(zero_all)");
    CHECK(pWfx(bad, bad, 64) == E_INVALIDARG, "MFInitMediaTypeFromWaveFormatEx(unmapped_ptr)");

    CHECK(pSR(NULL, NULL, NULL) == E_INVALIDARG, "MFCreateSourceReaderFromMediaSource(zero_all)");
    CHECK(pSR(bad, NULL, (void **)bad) == E_POINTER, "MFCreateSourceReaderFromMediaSource(unmapped out)");
    CHECK(pSR(bad, NULL, &out1) == CO_E_NOTINITIALIZED_, "MFCreateSourceReaderFromMediaSource(no COM)");
}

static void test_mf_topology_and_types(void)
{
    HMODULE h_plat = LoadLibraryA("mfplat.dll");
    HMODULE h_mf = LoadLibraryA("mf.dll");
    HMODULE h_evr = LoadLibraryA("evr.dll");
    HMODULE h_rw = LoadLibraryA("mfreadwrite.dll");

    typedef HRESULT (WINAPI *startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *shutdown_t)(void);
    typedef HRESULT (WINAPI *create_mt_t)(void **);
    typedef HRESULT (WINAPI *create_2d_t)(DWORD, DWORD, DWORD, BOOL, void **);
    typedef HRESULT (WINAPI *create_mb_mt_t)(void *, LONGLONG, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *create_leg_t)(void *, void *, DWORD, void **);
    typedef HRESULT (WINAPI *init_vih2_t)(void *, const void *, UINT, const GUID *);
    typedef HRESULT (WINAPI *init_am_t)(void *, GUID, AM_MT *);
    typedef HRESULT (WINAPI *from_am_t)(void *, const AM_MT *);
    typedef HRESULT (WINAPI *create_topo_t)(void **);
    typedef HRESULT (WINAPI *create_node_t)(DWORD, void **);
    typedef HRESULT (WINAPI *get_topo_cur_t)(void *, DWORD, BOOL, void **);
    typedef HRESULT (WINAPI *create_sts_t)(void **);
    typedef HRESULT (WINAPI *get_svc_t)(void *, const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *create_mix_t)(void *, const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *create_pres_t)(void *, const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *create_bs_t)(DWORD, DWORD, DWORD, const WCHAR *, void **);
    typedef HRESULT (WINAPI *create_sr_bs_t)(void *, void *, void **);

    startup_t pStartup = (startup_t)GetProcAddress(h_plat, "MFStartup");
    shutdown_t pShutdown = (shutdown_t)GetProcAddress(h_plat, "MFShutdown");
    create_mt_t pCreateMT = (create_mt_t)GetProcAddress(h_plat, "MFCreateMediaType");
    create_2d_t pCreate2D = (create_2d_t)GetProcAddress(h_plat, "MFCreate2DMediaBuffer");
    create_mb_mt_t pCreateMBMT = (create_mb_mt_t)GetProcAddress(h_plat, "MFCreateMediaBufferFromMediaType");
    create_leg_t pCreateLeg = (create_leg_t)GetProcAddress(h_plat, "MFCreateLegacyMediaBufferOnMFMediaBuffer");
    init_vih2_t pInitVIH2 = (init_vih2_t)GetProcAddress(h_plat, "MFInitMediaTypeFromVideoInfoHeader2");
    init_am_t pInitAM = (init_am_t)GetProcAddress(h_plat, "MFInitAMMediaTypeFromMFMediaType");
    from_am_t pFromAM = (from_am_t)GetProcAddress(h_plat, "MFInitMediaTypeFromAMMediaType");
    create_bs_t pCreateFile = (create_bs_t)GetProcAddress(h_plat, "MFCreateFile");
    create_topo_t pCreateTopo = (create_topo_t)GetProcAddress(h_mf, "MFCreateTopology");
    create_node_t pCreateNode = (create_node_t)GetProcAddress(h_mf, "MFCreateTopologyNode");
    get_topo_cur_t pGetCurType = (get_topo_cur_t)GetProcAddress(h_mf, "MFGetTopoNodeCurrentType");
    create_sts_t pCreateSTS = (create_sts_t)GetProcAddress(LoadLibraryA("mfplat.dll"), "MFCreateSystemTimeSource");   /* mf.dll has none */
    get_svc_t pGetSvc = (get_svc_t)GetProcAddress(h_mf, "MFGetService");
    create_mix_t pCreateMixer = (create_mix_t)GetProcAddress(h_evr, "MFCreateVideoMixer");
    create_pres_t pCreatePres = (create_pres_t)GetProcAddress(h_evr, "MFCreateVideoPresenter");
    create_sr_bs_t pCreateSRBS = (create_sr_bs_t)GetProcAddress(h_rw, "MFCreateSourceReaderFromByteStream");

    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");
    CHECK(pStartup(0x20070, 0) == S_OK, "MFStartup");

    /* 1. Topology IDs, Node IDs, CloneFrom preserving pref types, RemoveNode + GetOutput */
    void *t1 = NULL, *t2 = NULL, *n1 = NULL, *n2 = NULL, *n3 = NULL, *mt = NULL, *mt2 = NULL;
    CHECK(pCreateTopo(&t1) == S_OK && pCreateTopo(&t2) == S_OK, "MFCreateTopology");
    UINT64 id1 = 0, id2 = 0, nid = 0;
    CHECK(VT_CALL(t1, 33, HRESULT (WINAPI *)(void *, UINT64 *), &id1) == S_OK && id1 == 1, "topo1 id=%llu", (unsigned long long)id1);
    CHECK(VT_CALL(t2, 33, HRESULT (WINAPI *)(void *, UINT64 *), &id2) == S_OK && id2 == 2, "topo2 id=%llu", (unsigned long long)id2);

    CHECK(pCreateNode(1 /* SOURCESTREAM */, &n1) == S_OK, "CreateNode src");
    CHECK(pCreateNode(0 /* OUTPUT */, &n2) == S_OK, "CreateNode out");
    CHECK(VT_CALL(n1, 36, HRESULT (WINAPI *)(void *, UINT64 *), &nid) == S_OK, "GetTopoNodeID");
    CHECK((DWORD)(nid >> 32) == GetCurrentProcessId() && (nid & 0xffff) != 0, "node id pid mismatch: %#llx pid=%lu",
          (unsigned long long)nid, (unsigned long)GetCurrentProcessId());

    CHECK(VT_CALL(t1, 34, HRESULT (WINAPI *)(void *, void *), n1) == S_OK, "AddNode n1");
    CHECK(VT_CALL(t1, 34, HRESULT (WINAPI *)(void *, void *), n2) == S_OK, "AddNode n2");
    CHECK(VT_CALL(n1, 40, HRESULT (WINAPI *)(void *, DWORD, void *, DWORD), 0, n2, 1) == S_OK, "ConnectOutput");
    CHECK(VT_CALL(t1, 35, HRESULT (WINAPI *)(void *, void *), n1) == S_OK, "RemoveNode");
    DWORD idx = 99;
    CHECK(VT_CALL(n1, 43, HRESULT (WINAPI *)(void *, DWORD, void **, DWORD *), 0, &n3, &idx) == MF_E_NOT_FOUND_,
          "GetOutput after RemoveNode expected MF_E_NOT_FOUND");

    /* CloneFrom must not clear existing preferred types */
    CHECK(pCreateMT(&mt) == S_OK, "MFCreateMediaType");
    CHECK(VT_CALL(n1, 44, HRESULT (WINAPI *)(void *, DWORD, void *), 0, mt) == S_OK, "SetOutputPrefType");
    CHECK(pCreateNode(1 /* SOURCESTREAM */, &n3) == S_OK, "CreateNode src2");
    CHECK(VT_CALL(n1, 48, HRESULT (WINAPI *)(void *, void *), n3) == S_OK, "CloneFrom empty");
    DWORD oc = 0;
    CHECK(VT_CALL(n1, 39, HRESULT (WINAPI *)(void *, DWORD *), &oc) == S_OK && oc == 1, "GetOutputCount=%lu", (unsigned long)oc);
    CHECK(VT_CALL(n1, 45, HRESULT (WINAPI *)(void *, DWORD, void **), 0, &mt2) == S_OK && mt2 == mt, "GetOutputPrefType preserved");
    if (mt2) com_release(mt2);
    com_release(n3);

    /* MFGetTopoNodeCurrentType fixes */
    void *cur = NULL;
    CHECK(pGetCurType(n1, 0, TRUE, &cur) == MF_E_ATTRIBUTENOTFOUND_, "Source node missing descriptor -> MF_E_ATTRIBUTENOTFOUND");
    CHECK(pGetCurType(n2, 1, FALSE, &cur) == MF_E_INVALIDSTREAMNUMBER_, "Output node stream 1 -> MF_E_INVALIDSTREAMNUMBER");
    CHECK(pGetCurType(n2, 0, TRUE, &cur) == MF_E_INVALIDSTREAMNUMBER_, "Output node output=TRUE -> MF_E_INVALIDSTREAMNUMBER");
    void *tee = NULL, *mt_in = NULL, *mt_out = NULL;
    CHECK(pCreateNode(3 /* TEE */, &tee) == S_OK && pCreateMT(&mt_in) == S_OK && pCreateMT(&mt_out) == S_OK, "Tee node");
    CHECK(VT_CALL(tee, 44, HRESULT (WINAPI *)(void *, DWORD, void *), 1, mt_out) == S_OK, "Tee SetOutputPrefType(1)");
    CHECK(VT_CALL(tee, 21, HRESULT (WINAPI *)(void *, const GUID *, UINT32), &MF_TOPONODE_PRIMARYOUTPUT_, 1) == S_OK, "Tee PRIMARYOUTPUT");
    CHECK(VT_CALL(tee, 46, HRESULT (WINAPI *)(void *, DWORD, void *), 0, mt_in) == S_OK, "Tee SetInputPrefType(0)");
    CHECK(pGetCurType(tee, 0, TRUE, &cur) == S_OK && cur == mt_in, "Tee prefers input pref type");
    if (cur) com_release(cur);
    com_release(mt_in); com_release(mt_out); com_release(tee);
    com_release(n1); com_release(n2); com_release(t1); com_release(t2); com_release(mt);

    /* 2. MediaType IsCompressedFormat + IsEqual */
    void *m1 = NULL, *m2 = NULL;
    CHECK(pCreateMT(&m1) == S_OK && pCreateMT(&m2) == S_OK, "CreateMT x2");
    BOOL comp = FALSE;
    CHECK(VT_CALL(m1, 21, HRESULT (WINAPI *)(void *, const GUID *, UINT32), &MF_MT_COMPRESSED_, 0) == S_OK, "Set COMPRESSED=0");
    CHECK(VT_CALL(m1, 34, HRESULT (WINAPI *)(void *, BOOL *), &comp) == S_OK && comp == TRUE, "IsCompressedFormat ignores MF_MT_COMPRESSED=0");
    CHECK(VT_CALL(m1, 21, HRESULT (WINAPI *)(void *, const GUID *, UINT32), &MF_MT_ALL_SAMPLES_INDEPENDENT_, 1) == S_OK, "Set INDEPENDENT=1");
    CHECK(VT_CALL(m1, 21, HRESULT (WINAPI *)(void *, const GUID *, UINT32), &MF_MT_COMPRESSED_, 1) == S_OK, "Set COMPRESSED=1");
    CHECK(VT_CALL(m1, 34, HRESULT (WINAPI *)(void *, BOOL *), &comp) == S_OK && comp == FALSE, "IsCompressedFormat ignores MF_MT_COMPRESSED=1");
    CHECK(VT_CALL(m1, 19, HRESULT (WINAPI *)(void *, const GUID *), &MF_MT_COMPRESSED_) == S_OK, "Delete COMPRESSED");
    CHECK(VT_CALL(m1, 24, HRESULT (WINAPI *)(void *, const GUID *, const GUID *), &MF_MT_MAJOR_TYPE_, &MFMediaType_Video_) == S_OK, "m1 Video");
    CHECK(VT_CALL(m2, 24, HRESULT (WINAPI *)(void *, const GUID *, const GUID *), &MF_MT_MAJOR_TYPE_, &MFMediaType_Video_) == S_OK, "m2 Video");
    DWORD eqf = 0;
    CHECK(VT_CALL(m1, 35, HRESULT (WINAPI *)(void *, void *, DWORD *), m2, &eqf) == S_OK && eqf == 0xF, "IsEqual flags=%#lx", (unsigned long)eqf);
    com_release(m1); com_release(m2);

    /* 3. Buffer2D::IsContiguousFormat + MFCreateMediaBufferFromMediaType audio formula + LegacyBuffer */
    void *b2d = NULL, *i2d = NULL;
    CHECK(pCreate2D(320, 240, 22 /* RGB32 */, FALSE, &b2d) == S_OK, "MFCreate2DMediaBuffer");
    CHECK(com_qi(b2d, &IID_IMF2DBuffer_, &i2d) == S_OK, "QI IMF2DBuffer");
    BOOL contig = TRUE;
    CHECK(VT_CALL(i2d, 6, HRESULT (WINAPI *)(void *, BOOL *), &contig) == S_OK && contig == FALSE, "IsContiguousFormat=FALSE");
    com_release(i2d); com_release(b2d);

    void *amt = NULL, *amb = NULL;
    CHECK(pCreateMT(&amt) == S_OK, "CreateMT audio");
    CHECK(VT_CALL(amt, 24, HRESULT (WINAPI *)(void *, const GUID *, const GUID *), &MF_MT_MAJOR_TYPE_, &GUID_NULL_) == S_OK, "GUID_NULL major");
    CHECK(pCreateMBMT(amt, 0, 0, 0, &amb) == E_INVALIDARG, "unknown major min_length=0 -> E_INVALIDARG");
    CHECK(pCreateMBMT(amt, 0, 16, 0, &amb) == S_OK, "unknown major min_length=16 -> S_OK");
    if (amb) com_release(amb);
    CHECK(VT_CALL(amt, 24, HRESULT (WINAPI *)(void *, const GUID *, const GUID *), &MF_MT_MAJOR_TYPE_, &MFMediaType_Audio_) == S_OK, "Audio major");
    CHECK(VT_CALL(amt, 21, HRESULT (WINAPI *)(void *, const GUID *, UINT32), &MF_MT_AUDIO_BLOCK_ALIGNMENT_, 4) == S_OK, "block=4");
    CHECK(VT_CALL(amt, 21, HRESULT (WINAPI *)(void *, const GUID *, UINT32), &MF_MT_AUDIO_AVG_BYTES_PER_SECOND_, 16) == S_OK, "bps=16");
    CHECK(pCreateMBMT(amt, 2LL * 10000000LL, 0, 128, &amb) == S_OK, "CreateMBMT audio");
    DWORD maxl = 0;
    CHECK(VT_CALL(amb, 7, HRESULT (WINAPI *)(void *, DWORD *), &maxl) == S_OK && maxl == 132, "audio len=%lu expected 132", (unsigned long)maxl);
    com_release(amb); com_release(amt);

    TestBuf tb = { g_tb_vtbl, 1, 0, 0, 0, 0 };
    void *leg = NULL, *qtmp = NULL;
    CHECK(pCreateLeg(NULL, &tb, 0, &leg) == S_OK, "MFCreateLegacyMediaBufferOnMFMediaBuffer");
    CHECK(com_qi(leg, &IID_IMFMediaBuffer_, &qtmp) == E_NOINTERFACE, "LegacyBuffer must not expose IMFMediaBuffer");
    BYTE *p = NULL; DWORD l = 0;
    CHECK(VT_CALL(leg, 5, HRESULT (WINAPI *)(void *, BYTE **, DWORD *), &p, &l) == S_OK && l == 12, "GetBufferAndLength #1");
    CHECK(tb.locks == 1 && !tb.saw_max_ptr && !tb.saw_len_ptr, "Lock called once with NULL max/len");
    CHECK(VT_CALL(leg, 5, HRESULT (WINAPI *)(void *, BYTE **, DWORD *), &p, &l) == S_OK && tb.locks == 1, "GetBufferAndLength #2 no relock");
    com_release(leg);
    CHECK(tb.unlocks == 1, "Unlock called on Release");

    /* 4. SystemTimeSource state transitions */
    void *sts = NULL, *css = NULL;
    CHECK(pCreateSTS(&sts) == S_OK && com_qi(sts, &IID_IMFClockStateSink_, &css) == S_OK, "SystemTimeSource");
    DWORD cstate = 99;
    CHECK(VT_CALL(css, 4, HRESULT (WINAPI *)(void *, LONGLONG), 0LL) == S_OK, "INVALID+Stop=S_OK");
    CHECK(VT_CALL(sts, 6, HRESULT (WINAPI *)(void *, DWORD, DWORD *), 0, &cstate) == S_OK && cstate == 0, "stays INVALID");
    CHECK(VT_CALL(css, 6, HRESULT (WINAPI *)(void *, LONGLONG), 0LL) == MF_E_INVALIDREQUEST_, "INVALID+Restart=INVALIDREQUEST");
    CHECK(VT_CALL(css, 5, HRESULT (WINAPI *)(void *, LONGLONG), 0LL) == S_OK, "INVALID+Pause=S_OK");
    CHECK(VT_CALL(css, 5, HRESULT (WINAPI *)(void *, LONGLONG), 0LL) == MF_E_INVALIDREQUEST_, "PAUSED+Pause=INVALIDREQUEST");
    CHECK(VT_CALL(css, 6, HRESULT (WINAPI *)(void *, LONGLONG), 0LL) == S_OK, "PAUSED+Restart=S_OK");
    CHECK(VT_CALL(css, 6, HRESULT (WINAPI *)(void *, LONGLONG), 0LL) == MF_E_INVALIDREQUEST_, "RUNNING+Restart=INVALIDREQUEST");
    com_release(css); com_release(sts);

    /* 5. VideoInfoHeader2 RGB1/RGB4 + AM subtype round-trip */
    void *vmt = NULL;
    CHECK(pCreateMT(&vmt) == S_OK, "CreateMT video");
    VIH2 vih;
    memset(&vih, 0, sizeof vih);
    vih.bmi.biSize = sizeof(BITMAPINFOHEADER);
    vih.bmi.biWidth = 16; vih.bmi.biHeight = -32; vih.bmi.biPlanes = 1; vih.bmi.biBitCount = 1;
    CHECK(pInitVIH2(vmt, &vih, sizeof vih, NULL) == S_OK, "VIH2 1bpp");
    GUID gotg = GUID_NULL_;
    CHECK(VT_CALL(vmt, 10, HRESULT (WINAPI *)(void *, const GUID *, GUID *), &MF_MT_SUBTYPE_, &gotg) == S_OK &&
          IsEqualGUID(&gotg, &MFVideoFormat_RGB1_), "1bpp -> MFVideoFormat_RGB1");
    AM_MT am;
    memset(&am, 0, sizeof am);
    CHECK(pInitAM(vmt, FORMAT_VideoInfo_, &am) == S_OK && IsEqualGUID(&am.subtype, &MEDIASUBTYPE_RGB1_), "AM subtype RGB1");
    CoTaskMemFree(am.pbFormat);
    vih.bmi.biBitCount = 4;
    CHECK(pInitVIH2(vmt, &vih, sizeof vih, NULL) == S_OK, "VIH2 4bpp");
    CHECK(VT_CALL(vmt, 10, HRESULT (WINAPI *)(void *, const GUID *, GUID *), &MF_MT_SUBTYPE_, &gotg) == S_OK &&
          IsEqualGUID(&gotg, &MFVideoFormat_RGB4_), "4bpp -> MFVideoFormat_RGB4");
    memset(&am, 0, sizeof am);
    CHECK(pInitAM(vmt, FORMAT_VideoInfo_, &am) == S_OK && IsEqualGUID(&am.subtype, &MEDIASUBTYPE_RGB4_), "AM subtype RGB4");
    CHECK(pFromAM(vmt, &am) == S_OK, "FromAM RGB4");
    CHECK(VT_CALL(vmt, 10, HRESULT (WINAPI *)(void *, const GUID *, GUID *), &MF_MT_SUBTYPE_, &gotg) == S_OK &&
          IsEqualGUID(&gotg, &MFVideoFormat_RGB4_), "FromAM -> MFVideoFormat_RGB4");
    CoTaskMemFree(am.pbFormat);
    com_release(vmt);

    /* 6. EVR mixer GetOutputAvailableType + presenter checks + MFGetService */
    void *mixer = NULL, *pres = NULL, *vdc = NULL, *dm9 = NULL, *imt = NULL, *omt = NULL;
    CHECK(pCreatePres(NULL, &IID_IDirect3DDevice9_, &IID_IMFVideoPresenter_, &pres) == S_OK, "MFCreateVideoPresenter");
    CHECK(VT_CALL(pres, 8, HRESULT (WINAPI *)(void *, DWORD, ULONG_PTR), 1 /* INVALIDATEMEDIATYPE */, 0) == MF_E_INVALIDREQUEST_,
          "Presenter INVALIDATEMEDIATYPE without mixer");
    void *svc_probe = (void *)(uintptr_t)0xdeadbeef;
    CHECK(pGetSvc(pres, NULL, NULL, &svc_probe) == E_INVALIDARG && svc_probe == NULL, "MFGetService(pres, NULL, NULL, &out) -> E_INVALIDARG");
    CHECK(com_qi(pres, &IID_IMFVideoDisplayControl_, &vdc) == S_OK, "QI IMFVideoDisplayControl");
    RECT drc = { 0, 0, 10, 10 }, bad_drc = { 20, 20, 10, 10 };
    struct { float l, t, r, b; } good_src = { 0.0f, 0.0f, 1.0f, 1.0f };
    CHECK(VT_CALL(vdc, 5, HRESULT (WINAPI *)(void *, const void *, const RECT *), NULL, &drc) == E_POINTER,
          "SetVideoPosition(NULL, &rc) before SetVideoWindow");
    CHECK(VT_CALL(vdc, 5, HRESULT (WINAPI *)(void *, const void *, const RECT *), &good_src, &bad_drc) == E_POINTER,
          "SetVideoPosition(&src, &bad_dst) before SetVideoWindow checks hwnd first");
    com_release(vdc);

    CHECK(pCreateMixer(NULL, &IID_IDirect3DDevice9_, &IID_IMFTransform_, &mixer) == S_OK, "MFCreateVideoMixer");
    CHECK(VT_CALL(mixer, 14, HRESULT (WINAPI *)(void *, DWORD, DWORD, void **), 0, 0, &omt) == MF_E_TRANSFORM_TYPE_NOT_SET_,
          "Mixer GetOutputAvailableType before SetInputType");
    CHECK(pCreateMT(&imt) == S_OK, "CreateMT mixer in");
    CHECK(VT_CALL(imt, 24, HRESULT (WINAPI *)(void *, const GUID *, const GUID *), &MF_MT_MAJOR_TYPE_, &MFMediaType_Video_) == S_OK, "in Video");
    CHECK(VT_CALL(imt, 24, HRESULT (WINAPI *)(void *, const GUID *, const GUID *), &MF_MT_SUBTYPE_, &MFVideoFormat_RGB32_) == S_OK, "in RGB32");
    CHECK(VT_CALL(imt, 22, HRESULT (WINAPI *)(void *, const GUID *, UINT64), &MF_MT_FRAME_SIZE_, ((UINT64)640 << 32) | 480) == S_OK, "in 640x480");
    struct { int16_t fx, x, fy, y; LONG cx, cy; } ap = { 0, 0, 0, 0, 100, 200 };
    CHECK(VT_CALL(imt, 26, HRESULT (WINAPI *)(void *, const GUID *, const BYTE *, UINT32), &MF_MT_GEOMETRIC_APERTURE_, (const BYTE *)&ap, sizeof ap) == S_OK, "in aperture");
    CHECK(VT_CALL(mixer, 15, HRESULT (WINAPI *)(void *, DWORD, void *, DWORD), 0, imt, 0) == MF_E_NOT_INITIALIZED_,
          "Mixer SetInputType before MFT_MESSAGE_SET_D3D_MANAGER");
    CHECK(pGetSvc(pres, &MR_VIDEO_ACCELERATION_SERVICE_, &IID_IDirect3DDeviceManager9_, &dm9) == S_OK && dm9,
          "Presenter GetService IDirect3DDeviceManager9");
    if (dm9) {
        CHECK(VT_CALL(mixer, 23, HRESULT (WINAPI *)(void *, DWORD, ULONG_PTR), 2 /* MFT_MESSAGE_SET_D3D_MANAGER */, (ULONG_PTR)dm9) == S_OK,
              "Mixer MFT_MESSAGE_SET_D3D_MANAGER");
        com_release(dm9);
    }
    CHECK(VT_CALL(mixer, 15, HRESULT (WINAPI *)(void *, DWORD, void *, DWORD), 0, imt, 0) == MF_E_INVALIDMEDIATYPE_,
          "Mixer SetInputType without MF_MT_ALL_SAMPLES_INDEPENDENT");
    CHECK(VT_CALL(imt, 21, HRESULT (WINAPI *)(void *, const GUID *, UINT32), &MF_MT_ALL_SAMPLES_INDEPENDENT_, 1) == S_OK, "in ALL_SAMPLES_INDEPENDENT");
    CHECK(VT_CALL(mixer, 15, HRESULT (WINAPI *)(void *, DWORD, void *, DWORD), 0, imt, 0) == S_OK, "Mixer SetInputType");
    CHECK(VT_CALL(mixer, 14, HRESULT (WINAPI *)(void *, DWORD, DWORD, void **), 0, 0, &omt) == S_OK && omt, "Mixer GetOutputAvailableType");
    if (omt) {
        UINT64 ofs = 0, opar = 0;
        UINT32 oind = 0, oil = 0;
        CHECK(VT_CALL(omt, 8, HRESULT (WINAPI *)(void *, const GUID *, UINT64 *), &MF_MT_FRAME_SIZE_, &ofs) == S_OK &&
              ofs == (((UINT64)100 << 32) | 200), "Mixer output frame size=%#llx", (unsigned long long)ofs);
        CHECK(VT_CALL(omt, 8, HRESULT (WINAPI *)(void *, const GUID *, UINT64 *), &MF_MT_PIXEL_ASPECT_RATIO_, &opar) == S_OK &&
              opar == (((UINT64)1 << 32) | 1), "Mixer output PAR");
        CHECK(VT_CALL(omt, 7, HRESULT (WINAPI *)(void *, const GUID *, UINT32 *), &MF_MT_ALL_SAMPLES_INDEPENDENT_, &oind) == S_OK && oind == 1, "Mixer ALL_SAMPLES_INDEPENDENT");
        CHECK(VT_CALL(omt, 7, HRESULT (WINAPI *)(void *, const GUID *, UINT32 *), &MF_MT_INTERLACE_MODE_, &oil) == S_OK && oil == 2, "Mixer INTERLACE_MODE");
        com_release(omt);
    }
    svc_probe = (void *)(uintptr_t)0xdeadbeef;
    CHECK(pGetSvc(mixer, NULL, NULL, NULL) == E_POINTER, "MFGetService(mixer, NULL, NULL, NULL) -> E_POINTER");
    CHECK(pGetSvc(mixer, NULL, NULL, &svc_probe) == E_INVALIDARG && svc_probe == NULL, "MFGetService(mixer, NULL, NULL, &out) -> E_INVALIDARG");
    com_release(imt); com_release(mixer); com_release(pres);

    void *svc_out = (void *)(uintptr_t)0xdeadbeef;
    CHECK(pGetSvc(NULL, NULL, NULL, &svc_out) == E_POINTER && svc_out == (void *)(uintptr_t)0xdeadbeef, "MFGetService(NULL) preserves out");
    FakeSvc fsvc = { g_fs_vtbl };
    CHECK(pGetSvc(&fsvc, NULL, NULL, NULL) == (HRESULT)0x82eddead, "MFGetService forwards QI hr");

    /* 7. Dual-arch (no-FFmpeg-safe) uncompressed MFTs + WAV SourceReader */
    void *vp = NULL, *cc = NULL;
    CHECK(CoCreateInstance(&CLSID_VideoProcessorMFT_, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform_, &vp) == S_OK && vp,
          "VideoProcessorMFT dual-arch");
    CHECK(CoCreateInstance(&CLSID_CColorConvertDMO_, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform_, &cc) == S_OK && cc,
          "CColorConvertDMO dual-arch");
    if (vp) com_release(vp);
    if (cc) com_release(cc);

    /* Minimal valid 16-bit mono 8000 Hz PCM WAV in temp file -> MFCreateSourceReaderFromByteStream */
    WCHAR tmpdir[MAX_PATH], wavpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"w92", 0, wavpath);
    BYTE wav[44 + 320];
    memset(wav, 0, sizeof wav);
    memcpy(wav + 0, "RIFF", 4); *(DWORD *)(wav + 4) = 36 + 320;
    memcpy(wav + 8, "WAVEfmt ", 8); *(DWORD *)(wav + 16) = 16;
    *(WORD *)(wav + 20) = 1; *(WORD *)(wav + 22) = 1; *(DWORD *)(wav + 24) = 8000;
    *(DWORD *)(wav + 28) = 16000; *(WORD *)(wav + 32) = 2; *(WORD *)(wav + 34) = 16;
    memcpy(wav + 36, "data", 4); *(DWORD *)(wav + 40) = 320;
    HANDLE hf = CreateFileW(wavpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, wav, sizeof wav, &wr, NULL); CloseHandle(hf); }
    void *bs = NULL, *sr = NULL, *ms = NULL;
    CHECK(pCreateFile(1 /* READ */, 0, 0, wavpath, &bs) == S_OK && bs, "MFCreateFile wav");
    if (bs) {
        CHECK(pCreateSRBS(bs, NULL, &sr) == S_OK && sr, "MFCreateSourceReaderFromByteStream wav");
        if (sr) {
            CHECK(VT_CALL(sr, 11, HRESULT (WINAPI *)(void *, DWORD, const GUID *, const GUID *, void **),
                          0xFFFFFFFFu /* MEDIASOURCE */, &GUID_NULL_, &IID_IMFMediaSource_, &ms) == S_OK && ms,
                  "WavSourceReader GetServiceForStream(MEDIASOURCE)");
            if (ms) com_release(ms);
            DWORD actual = 0, sflags = 0; LONGLONG ts = 0; void *smp = NULL;
            CHECK(VT_CALL(sr, 9, HRESULT (WINAPI *)(void *, DWORD, DWORD, DWORD *, DWORD *, LONGLONG *, void **),
                          0xFFFFFFFCu /* FIRST_VIDEO */, 0, &actual, &sflags, &ts, &smp) == MF_E_INVALIDSTREAMNUMBER_ &&
                  actual == 0xFFFFFFFCu && sflags == 1 /* ERROR */, "ReadSample invalid stream sets actual & ERROR");
            CHECK(VT_CALL(sr, 9, HRESULT (WINAPI *)(void *, DWORD, DWORD, DWORD *, DWORD *, LONGLONG *, void **),
                          0xFFFFFFFDu /* FIRST_AUDIO */, 0, &actual, &sflags, &ts, &smp) == S_OK && smp,
                  "WavSourceReader ReadSample");
            if (smp) com_release(smp);
            PROPVARIANT bigpos;
            memset(&bigpos, 0, sizeof bigpos);
            bigpos.vt = VT_I8;
            bigpos.hVal.QuadPart = 0x3FFFFFFFFFFFFFFFLL;
            CHECK(VT_CALL(sr, 8, HRESULT (WINAPI *)(void *, const GUID *, const PROPVARIANT *), &GUID_NULL_, &bigpos) == S_OK,
                  "WavSourceReader SetCurrentPosition huge clamp");
            com_release(sr);
        }
        com_release(bs);
    }
    DeleteFileW(wavpath);

    CHECK(pShutdown() == S_OK, "MFShutdown");
    CoUninitialize();
}

int main(void)
{
    test_matrix_ok_exc();
    test_mf_topology_and_types();
    if (g_fail) {
        fprintf(stderr, "WAVE_920 FAILED (%d)\n", g_fail);
        return 1;
    }
    puts("WAVE_920 OK");
    return 0;
}
