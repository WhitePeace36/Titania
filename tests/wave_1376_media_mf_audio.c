/*
 * Wave 1376 regression test: Media, Audio, MF, DShow, WMVCore, WinMM, DMusic,
 * DSound, DXVA2, WGI & DPlay Pass-2/Hunt-2/Pass-3D fixes.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <mmsystem.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do {                                              \
    if (!(cond)) {                                                              \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++;                                                               \
    }                                                                           \
} while (0)

/* ---- an access violation, caught ---- */
static volatile LONG t_armed;
static jmp_buf t_jmp;
static LONG CALLBACK on_fault(PEXCEPTION_POINTERS ep)
{
    if (t_armed && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) { t_armed = 0; longjmp(t_jmp, 1); }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- Generic COM helper ---- */
typedef struct ComObj { void **vtbl; } ComObj;
static ULONG com_release(void *p)
{
    if (!p) return 0;
    ComObj *o = (ComObj *)p;
    typedef ULONG (WINAPI *rel_t)(void *);
    return ((rel_t)o->vtbl[2])(p);
}
static HRESULT com_qi(void *p, const GUID *iid, void **out)
{
    ComObj *o = (ComObj *)p;
    typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
    return ((qi_t)o->vtbl[0])(p, iid, out);
}

static void *g_noaccess = NULL;

/* ---- GUIDs ---- */
static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IAudioClient = { 0x1cb9ad4c, 0xdbfa, 0x4c32, { 0xb1, 0x78, 0xc2, 0xf5, 0x68, 0xa7, 0x03, 0xb2 } };
static const GUID kIID_IActivateHandler = { 0x41d949ab, 0x9862, 0x444a, { 0x80, 0xf6, 0xc2, 0x61, 0x33, 0x4d, 0xa5, 0xeb } };
static const GUID kCLSID_MMDevEnum = { 0xbcde0395, 0xe52f, 0x467c, { 0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e } };
static const GUID kIID_IMMDevEnum = { 0xa95664d2, 0x9614, 0x4f35, { 0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6 } };
static const GUID kIID_IAudioEndpointVolume = { 0x5cdf2c82, 0x841e, 0x4546, { 0x97, 0x22, 0x0c, 0xf7, 0x40, 0x78, 0x22, 0x9a } };
static const GUID kIID_IMFVideoSampleAllocatorCallback = { 0x992388b4, 0x3372, 0x4f67, { 0x8b, 0x6f, 0xc8, 0x4c, 0x07, 0x1f, 0x47, 0x51 } };
static const GUID kIID_IMF2DBuffer = { 0x7dc9d5f9, 0x9ed9, 0x44ec, { 0x9b, 0xbf, 0x06, 0x00, 0xbb, 0x58, 0x9f, 0xbb } };
static const GUID kIID_IMFTransform = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d } };
static const GUID kIID_IMediaObject = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4 } };
static const GUID kCLSID_VideoProc = { 0x88753b26, 0x5b24, 0x49bd, { 0xb2, 0xe7, 0x0c, 0x44, 0x5c, 0x78, 0xc9, 0x82 } };
static const GUID kCLSID_WMVDec = { 0x82d353df, 0x90bd, 0x4382, { 0x8b, 0xc2, 0x3f, 0x61, 0x92, 0xb7, 0x6e, 0x34 } };
static const GUID kCLSID_MP3Dec = { 0xbbeea841, 0x0a63, 0x4f52, { 0xa7, 0xab, 0xa9, 0xb3, 0xa8, 0x4e, 0xd3, 0x8a } };
static const GUID kMFMediaType_Video = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMFMediaType_Audio = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMFVideoFormat_RGB32 = { 22, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMFVideoFormat_NV12 = { 0x3231564e, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMFVideoFormat_WMV3 = { 0x33564d57, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMFAudioFormat_PCM = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMFAudioFormat_MP3 = { 0x00000055, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMF_MT_MAJOR_TYPE = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID kMF_MT_SUBTYPE = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID kMF_MT_FRAME_SIZE = { 0x1652c33d, 0xd6b2, 0x4012, { 0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d } };
static const GUID kMF_MT_AUDIO_NUM_CHANNELS = { 0x37e48bf5, 0x645e, 0x4c5b, { 0x89, 0xde, 0xad, 0xa9, 0xe2, 0x9b, 0x69, 0x6a } };
static const GUID kMF_MT_AUDIO_SAMPLES_PER_SECOND = { 0x5faeeae7, 0x0290, 0x4c31, { 0x9e, 0x8a, 0xc5, 0x34, 0xf6, 0x8d, 0x9d, 0xba } };
static const GUID kMF_MT_AUDIO_BITS_PER_SAMPLE = { 0xf2deb57f, 0x40fa, 0x4764, { 0xaa, 0x33, 0xed, 0x4f, 0x2d, 0x1f, 0xf6, 0x69 } };
static const GUID kMF_MT_AUDIO_BLOCK_ALIGNMENT = { 0x322de230, 0x9eeb, 0x43bd, { 0xab, 0x7a, 0xff, 0x41, 0x22, 0x51, 0x54, 0x1d } };
static const GUID kMF_MT_AUDIO_AVG_BYTES_PER_SECOND = { 0x1aab75c8, 0xcfef, 0x451c, { 0xab, 0x95, 0xac, 0x03, 0x4b, 0x8e, 0x17, 0x31 } };
static const GUID kFORMAT_VideoInfo = { 0x05589f80, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID kFORMAT_WaveFormatEx = { 0x05589f81, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID kCLSID_DirectMusic = { 0x636b9f10, 0x0c7d, 0x11d1, { 0x95, 0xb2, 0x00, 0x20, 0xaf, 0xdc, 0x74, 0x21 } };
static const GUID kIID_IDirectMusic = { 0x6536115a, 0x7b2d, 0x11d2, { 0xba, 0x18, 0x00, 0x00, 0xf8, 0x75, 0xac, 0x12 } };
static const GUID kIID_IWMProfile = { 0x96406bdb, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID kIID_IWMHeaderInfo = { 0x96406bda, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID kIID_IWMReaderAdvanced = { 0x96406bea, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID kIID_IDirectSound3DBuffer = { 0x279afa86, 0x4981, 0x11ce, { 0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60 } };
static const GUID kIID_IDirectSound3DListener = { 0x279afa84, 0x4981, 0x11ce, { 0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60 } };
static const GUID kCLSID_FilterGraph = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IFilterGraph = { 0x56a8689f, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kCLSID_AsyncReader = { 0xe436ebb5, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IBaseFilter = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

/* ---- 1. mmdevapi ActivateAudioInterfaceAsync TOCTOU ---- */
typedef struct TestActHandler {
    void **vtbl;
    LONG refs;
    HANDLE ev;
} TestActHandler;

static HRESULT WINAPI act_qi(void *self, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IActivateHandler)) {
        *out = self;
        InterlockedIncrement(&((TestActHandler *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI act_addref(void *self) { return (ULONG)InterlockedIncrement(&((TestActHandler *)self)->refs); }
static ULONG WINAPI act_release(void *self) { return (ULONG)InterlockedDecrement(&((TestActHandler *)self)->refs); }
static HRESULT WINAPI act_completed(void *self, void *op)
{
    (void)op;
    TestActHandler *h = (TestActHandler *)self;
    if (h->ev) SetEvent(h->ev);
    return S_OK;
}
static void *g_act_vtbl[4] = { (void *)act_qi, (void *)act_addref, (void *)act_release, (void *)act_completed };

typedef struct PvMutCtx {
    PROPVARIANT *pv;
    BYTE *good_buf;
    volatile LONG stop;
} PvMutCtx;

static DWORD WINAPI pv_mutator(void *arg)
{
    PvMutCtx *c = (PvMutCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (i++ & 1) {
            c->pv->vt = VT_BLOB;
            c->pv->blob.cbSize = 16;
            c->pv->blob.pBlobData = c->good_buf;
        } else {
            c->pv->vt = VT_UI4;
            c->pv->blob.cbSize = 0x100000;
            c->pv->blob.pBlobData = (BYTE *)g_noaccess;
        }
    }
    return 0;
}

static void test_mmdevapi_toctou(void)
{
    HMODULE mod = LoadLibraryA("mmdevapi.dll");
    CHECK(mod != NULL, "load mmdevapi.dll");
    if (!mod) return;
    typedef HRESULT (WINAPI *act_fn)(const WCHAR *, const GUID *, PROPVARIANT *, void *, void **);
    act_fn fn = (act_fn)GetProcAddress(mod, "ActivateAudioInterfaceAsync");
    CHECK(fn != NULL, "ActivateAudioInterfaceAsync export");
    if (!fn) return;

    static TestActHandler h;   /* the activation may still release it after its answer */
    h = (TestActHandler){ g_act_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL) };
    BYTE blob_data[16] = { 1, 2, 3, 4 };
    PROPVARIANT pv;
    memset(&pv, 0, sizeof(pv));
    pv.vt = VT_BLOB;
    pv.blob.cbSize = 16;
    pv.blob.pBlobData = (BYTE *)g_noaccess;
    void *op = NULL;
    HRESULT hr = fn(L"{0.0.0.00000000}.{00000000-0000-0000-0000-000000000000}", &kIID_IAudioClient, &pv, &h, &op);
    CHECK(hr == E_POINTER && op == NULL, "bad VT_BLOB pBlobData -> E_POINTER (got 0x%08lx)", (unsigned long)hr);

    pv.vt = VT_BLOB;
    pv.blob.cbSize = 16;
    pv.blob.pBlobData = blob_data;
    PvMutCtx mc = { &pv, blob_data, 0 };
    HANDLE th = CreateThread(NULL, 0, pv_mutator, &mc, 0, NULL);
    for (int i = 0; i < 40; i++) {
        ResetEvent(h.ev);
        op = NULL;
        hr = fn(L"{0.0.0.00000000}.{00000000-0000-0000-0000-000000000000}", &kIID_IAudioClient, &pv, &h, &op);
        if (SUCCEEDED(hr) && op) {
            WaitForSingleObject(h.ev, 2000);
            com_release(op);
        } else {
            CHECK(hr == E_POINTER || hr == E_OUTOFMEMORY, "unexpected hr=0x%08lx during TOCTOU", (unsigned long)hr);
        }
    }
    InterlockedExchange(&mc.stop, 1);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    CloseHandle(h.ev);
}

/* ---- 2. mfsession SystemTimeSource coherent clock + ScopedLock probes ---- */
static void test_mfsession(void)
{
    HMODULE mf = LoadLibraryA("mf.dll");
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    CHECK(mf && mfplat, "load mf/mfplat");
    if (!mf || !mfplat) return;

    typedef HRESULT (WINAPI *startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *create_sts_t)(void **);
    typedef HRESULT (WINAPI *create_pc_t)(void **);
    typedef HRESULT (WINAPI *create_topo_t)(void **);
    typedef HRESULT (WINAPI *create_node_t)(DWORD, void **);
    typedef HRESULT (WINAPI *create_seq_t)(void *, void **);
    startup_t pStartup = (startup_t)GetProcAddress(mfplat, "MFStartup");
    create_sts_t pSTS = (create_sts_t)GetProcAddress(LoadLibraryA("mfplat.dll"), "MFCreateSystemTimeSource");   /* mf.dll has none */
    create_pc_t pPC = (create_pc_t)GetProcAddress(mf, "MFCreatePresentationClock");
    create_topo_t pTopo = (create_topo_t)GetProcAddress(mf, "MFCreateTopology");
    create_node_t pNode = (create_node_t)GetProcAddress(mf, "MFCreateTopologyNode");
    create_seq_t pSeq = (create_seq_t)GetProcAddress(mf, "MFCreateSequencerSource");
    if (pStartup) pStartup(0x00020070, 0);

    void *sts = NULL, *pc = NULL;
    CHECK(pSTS && SUCCEEDED(pSTS(&sts)) && sts, "MFCreateSystemTimeSource");
    CHECK(pPC && SUCCEEDED(pPC(&pc)) && pc, "MFCreatePresentationClock");
    if (sts && pc) {
        typedef HRESULT (WINAPI *set_ts_t)(void *, void *);
        typedef HRESULT (WINAPI *start_t)(void *, LONGLONG);
        typedef HRESULT (WINAPI *corr_t)(void *, DWORD, LONGLONG *, LONGLONG *);
        ComObj *pco = (ComObj *)pc;
        ComObj *stso = (ComObj *)sts;
        CHECK(SUCCEEDED(((set_ts_t)pco->vtbl[8])(pc, sts)), "SetTimeSource");
        CHECK(SUCCEEDED(((start_t)pco->vtbl[13])(pc, 0)), "PresentationClock::Start");
        LONGLONG prev_c = -1, prev_s = -1;
        int mono_ok = 1;
        for (int i = 0; i < 64; i++) {
            LONGLONG c = 0, s = 0;
            HRESULT hr = ((corr_t)stso->vtbl[4])(sts, 0, &c, &s);
            if (FAILED(hr) || c < 0 || (prev_c >= 0 && c < prev_c) || (prev_s >= 0 && s < prev_s)) {
                mono_ok = 0;
                break;
            }
            prev_c = c; prev_s = s;
        }
        CHECK(mono_ok, "SystemTimeSource::GetCorrelatedTime monotonic & non-negative");
        LONGLONG dummy = 0;
        CHECK(((corr_t)stso->vtbl[4])(sts, 0, (LONGLONG *)g_noaccess, &dummy) == E_POINTER, "GetCorrelatedTime bad clock ptr");
        CHECK(((corr_t)stso->vtbl[4])(sts, 0, &dummy, (LONGLONG *)g_noaccess) == E_POINTER, "GetCorrelatedTime bad sys ptr");
    }
    if (pc) com_release(pc);
    if (sts) com_release(sts);

    void *topo = NULL, *node = NULL, *seq = NULL;
    if (pTopo && SUCCEEDED(pTopo(&topo)) && topo) {
        ComObj *to = (ComObj *)topo;
        typedef HRESULT (WINAPI *get_u64_t)(void *, ULONGLONG *);
        typedef HRESULT (WINAPI *get_w_t)(void *, WORD *);
        typedef HRESULT (WINAPI *get_n_t)(void *, WORD, void **);
        CHECK(((get_u64_t)to->vtbl[33])(topo, (ULONGLONG *)g_noaccess) == E_POINTER, "Topology::GetTopologyID bad ptr");
        CHECK(((get_w_t)to->vtbl[36])(topo, (WORD *)g_noaccess) == E_POINTER, "Topology::GetNodeCount bad ptr");
        CHECK(((get_n_t)to->vtbl[37])(topo, 0, (void **)g_noaccess) == E_POINTER, "Topology::GetNode bad ptr");
        com_release(topo);
    }
    if (pNode && SUCCEEDED(pNode(1, &node)) && node) {
        ComObj *no = (ComObj *)node;
        typedef HRESULT (WINAPI *get_u64_t)(void *, ULONGLONG *);
        typedef HRESULT (WINAPI *get_dw_t)(void *, DWORD *);
        CHECK(((get_u64_t)no->vtbl[36])(node, (ULONGLONG *)g_noaccess) == E_POINTER, "Node::GetTopoNodeID bad ptr");
        CHECK(((get_dw_t)no->vtbl[38])(node, (DWORD *)g_noaccess) == E_POINTER, "Node::GetInputCount bad ptr");
        CHECK(((get_dw_t)no->vtbl[39])(node, (DWORD *)g_noaccess) == E_POINTER, "Node::GetOutputCount bad ptr");
        com_release(node);
    }
    if (pSeq && SUCCEEDED(pSeq(NULL, &seq)) && seq) {
        void *ms = NULL;
        static const GUID kIID_IMFMediaSource = { 0x279a808d, 0xaec7, 0x40c8, { 0x9c, 0x6b, 0xa6, 0xb4, 0x92, 0xc7, 0x8a, 0x66 } };
        if (SUCCEEDED(com_qi(seq, &kIID_IMFMediaSource, &ms)) && ms) {
            ComObj *mso = (ComObj *)ms;
            typedef HRESULT (WINAPI *get_dw_t)(void *, DWORD *);
            CHECK(((get_dw_t)mso->vtbl[7])(ms, (DWORD *)g_noaccess) == E_POINTER, "SequencerSource::GetCharacteristics bad ptr");
            com_release(ms);
        }
        com_release(seq);
    }
}

/* ---- 3. mfbuffer SampleAllocator self-assign + QI + bad ptrs, mfplat/mfsource QI & probes ---- */
static void *make_video_mt(HMODULE mfplat, const GUID *sub, UINT32 w, UINT32 h)
{
    typedef HRESULT (WINAPI *cmt_t)(void **);
    cmt_t pCMT = (cmt_t)GetProcAddress(mfplat, "MFCreateMediaType");
    CHECK(pCMT != NULL, "GetProcAddress(MFCreateMediaType)");
    if (!pCMT) return NULL;
    void *mt = NULL;
    if (FAILED(pCMT(&mt)) || !mt) return NULL;
    ComObj *o = (ComObj *)mt;
    typedef HRESULT (WINAPI *set_guid_t)(void *, const GUID *, const GUID *);
    typedef HRESULT (WINAPI *set_u64_t)(void *, const GUID *, UINT64);
    ((set_guid_t)o->vtbl[24])(mt, &kMF_MT_MAJOR_TYPE, &kMFMediaType_Video);
    ((set_guid_t)o->vtbl[24])(mt, &kMF_MT_SUBTYPE, sub);
    ((set_u64_t)o->vtbl[22])(mt, &kMF_MT_FRAME_SIZE, ((UINT64)w << 32) | h);
    return mt;
}

static void test_mfbuffer_plat_source(void)
{
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    CHECK(mfplat != NULL, "load mfplat");
    if (!mfplat) return;

    typedef HRESULT (WINAPI *create_vsa_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *create_2d_t)(DWORD, DWORD, DWORD, BOOL, void **);
    typedef HRESULT (WINAPI *create_smp_t)(void **);
    typedef HRESULT (WINAPI *create_col_t)(void **);
    typedef HRESULT (WINAPI *create_sd_t)(DWORD, DWORD, void **, void **);
    typedef HRESULT (WINAPI *create_pd_t)(DWORD, void **, void **);
    typedef HRESULT (WINAPI *create_vmt_t)(const void *, void **);

    static const GUID kIID_VSA = { 0x8c0142a1, 0x35e5, 0x4a55, { 0x9b, 0x05, 0x3b, 0x8d, 0x2f, 0x62, 0x34, 0x0a } };
    /* IMFVideoSampleAllocator = {86cbc910-e533-4751-8e3b-f19b5b806a03} */
    static const GUID kIID_IMFVideoSampleAllocator = { 0x86cbc910, 0xe533, 0x4751, { 0x8e, 0x3b, 0xf1, 0x9b, 0x5b, 0x80, 0x6a, 0x03 } };
    (void)kIID_VSA;

    create_vsa_t pVSA = (create_vsa_t)GetProcAddress(mfplat, "MFCreateVideoSampleAllocator");
    void *vsa = NULL;
    if (pVSA && SUCCEEDED(pVSA(&kIID_IMFVideoSampleAllocator, &vsa)) && vsa) {
        void *out = NULL;
        CHECK(com_qi(vsa, (const GUID *)g_noaccess, &out) == E_INVALIDARG, "SampleAllocator::QI bad iid");
        CHECK(com_qi(vsa, &kIID_IUnknown, (void **)g_noaccess) == E_POINTER, "SampleAllocator::QI bad out");

        void *mt = make_video_mt(mfplat, &kMFVideoFormat_RGB32, 32, 32);
        CHECK(mt != NULL, "make_video_mt");
        if (mt) {
            ComObj *vo = (ComObj *)vsa;
            typedef HRESULT (WINAPI *init_t)(void *, DWORD, void *);
            typedef HRESULT (WINAPI *alloc_t)(void *, void **);
            CHECK(SUCCEEDED(((init_t)vo->vtbl[5])(vsa, 2, mt)), "InitializeSampleAllocator #1");
            /* Re-initialize with the SAME IMFMediaType* (self-assignment UAF test!) */
            CHECK(SUCCEEDED(((init_t)vo->vtbl[5])(vsa, 2, mt)), "InitializeSampleAllocator #2 same mt");
            void *smp = NULL;
            CHECK(SUCCEEDED(((alloc_t)vo->vtbl[6])(vsa, &smp)) && smp, "AllocateSample after self-reassign");
            if (smp) com_release(smp);
            com_release(mt);
        }
        void *cb = NULL;
        if (SUCCEEDED(com_qi(vsa, &kIID_IMFVideoSampleAllocatorCallback, &cb)) && cb) {
            ComObj *cbo = (ComObj *)cb;
            typedef HRESULT (WINAPI *get_free_t)(void *, LONG *);
            CHECK(((get_free_t)cbo->vtbl[4])(cb, (LONG *)g_noaccess) == E_POINTER, "GetFreeSampleCount bad ptr");
            com_release(cb);
        }
        com_release(vsa);
    }

    create_2d_t p2D = (create_2d_t)GetProcAddress(mfplat, "MFCreate2DMediaBuffer");
    void *buf2d = NULL;
    if (p2D && SUCCEEDED(p2D(16, 16, 22 /* RGB32 */, FALSE, &buf2d)) && buf2d) {
        void *out = NULL;
        CHECK(com_qi(buf2d, (const GUID *)g_noaccess, &out) == E_INVALIDARG, "Buffer2D::QI bad iid");
        CHECK(com_qi(buf2d, &kIID_IUnknown, (void **)g_noaccess) == E_POINTER, "Buffer2D::QI bad out");
        ComObj *bo = (ComObj *)buf2d;
        typedef HRESULT (WINAPI *lock_t)(void *, BYTE **, DWORD *, DWORD *);
        CHECK(((lock_t)bo->vtbl[3])(buf2d, (BYTE **)g_noaccess, NULL, NULL) == E_POINTER, "Buffer2D::Lock bad ptr");
        void *twod = NULL;
        if (SUCCEEDED(com_qi(buf2d, &kIID_IMF2DBuffer, &twod)) && twod) {
            ComObj *to = (ComObj *)twod;
            typedef HRESULT (WINAPI *scan_t)(void *, BYTE **, LONG *);
            BYTE *p = NULL;
            CHECK(((scan_t)to->vtbl[5])(twod, (BYTE **)g_noaccess, (LONG *)g_noaccess) == E_POINTER, "TwoD::GetScanline0AndPitch bad ptr");
            CHECK(((scan_t)to->vtbl[3])(twod, &p, (LONG *)g_noaccess) == E_POINTER, "TwoD::Lock2D bad pitch ptr");
            com_release(twod);
        }
        com_release(buf2d);
    }

    create_smp_t pSmp = (create_smp_t)GetProcAddress(mfplat, "MFCreateSample");
    void *smp = NULL;
    if (pSmp && SUCCEEDED(pSmp(&smp)) && smp) {
        void *out = NULL;
        CHECK(com_qi(smp, (const GUID *)g_noaccess, &out) == E_INVALIDARG, "Sample::QI bad iid");
        CHECK(com_qi(smp, &kIID_IUnknown, (void **)g_noaccess) == E_POINTER, "Sample::QI bad out");
        ComObj *so = (ComObj *)smp;
        typedef HRESULT (WINAPI *gbc_t)(void *, DWORD *);
        CHECK(((gbc_t)so->vtbl[39])(smp, (DWORD *)g_noaccess) == E_POINTER, "Sample::GetBufferCount bad ptr");
        com_release(smp);
    }

    create_col_t pCol = (create_col_t)GetProcAddress(mfplat, "MFCreateCollection");
    void *col = NULL;
    if (pCol && SUCCEEDED(pCol(&col)) && col) {
        ComObj *co = (ComObj *)col;
        typedef HRESULT (WINAPI *gec_t)(void *, DWORD *);
        CHECK(((gec_t)co->vtbl[3])(col, (DWORD *)g_noaccess) == E_POINTER, "Collection::GetElementCount bad ptr");
        com_release(col);
    }

    create_sd_t pSD = (create_sd_t)GetProcAddress(mfplat, "MFCreateStreamDescriptor");
    create_pd_t pPD = (create_pd_t)GetProcAddress(mfplat, "MFCreatePresentationDescriptor");
    void *mt = make_video_mt(mfplat, &kMFVideoFormat_RGB32, 16, 16);
    if (mt && pSD && pPD) {
        void *sd = NULL, *pd = NULL;
        if (SUCCEEDED(pSD(0, 1, &mt, &sd)) && sd) {
            ComObj *sdo = (ComObj *)sd;
            typedef HRESULT (WINAPI *gmth_t)(void *, void **);
            void *mth = NULL;
            if (SUCCEEDED(((gmth_t)sdo->vtbl[34])(sd, &mth)) && mth) {
                ComObj *mo = (ComObj *)mth;
                typedef HRESULT (WINAPI *gmc_t)(void *, DWORD *);
                CHECK(((gmc_t)mo->vtbl[4])(mth, (DWORD *)g_noaccess) == E_POINTER, "TypeHandler::GetMediaTypeCount bad ptr");
                com_release(mth);
            }
            if (SUCCEEDED(pPD(1, &sd, &pd)) && pd) {
                ComObj *pdo = (ComObj *)pd;
                typedef HRESULT (WINAPI *gsdi_t)(void *, DWORD, BOOL *, void **);
                typedef HRESULT (WINAPI *clone_t)(void *, void **);
                void *out_sd = NULL;
                CHECK(((gsdi_t)pdo->vtbl[34])(pd, 0, (BOOL *)g_noaccess, &out_sd) == E_POINTER, "PD::GetStreamDescriptorByIndex bad ptr");
                CHECK(((clone_t)pdo->vtbl[37])(pd, (void **)g_noaccess) == E_POINTER, "PD::Clone bad ptr");
                com_release(pd);
            }
            com_release(sd);
        }
        com_release(mt);
    }

    /* MFCreateVideoMediaType TOCTOU / invalid size */
    create_vmt_t pVMT = (create_vmt_t)GetProcAddress(mfplat, "MFCreateVideoMediaType");
    if (pVMT) {
        DWORD bad_fmt[2] = { 0x10000000u, 0 };
        void *out_mt = NULL;
        CHECK(pVMT(bad_fmt, &out_mt) == E_INVALIDARG && !out_mt, "MFCreateVideoMediaType oversized fails cleanly");
        CHECK(pVMT(g_noaccess, &out_mt) == E_INVALIDARG && !out_mt, "MFCreateVideoMediaType unreadable fails cleanly");
    }

    /* IMFByteStream (StreamByteStream + ByteStreamWrapper QI) + IMFSourceReader bad ptr probes */
    HMODULE shlwapi = LoadLibraryA("shlwapi.dll");
    HMODULE mfrw = LoadLibraryA("mfreadwrite.dll");
    if (shlwapi && mfrw) {
        typedef void *(WINAPI *shm_t)(const BYTE *, UINT);
        typedef HRESULT (WINAPI *bsos_t)(void *, void **);
        typedef HRESULT (WINAPI *bsw_t)(void *, void **);
        typedef HRESULT (WINAPI *srbs_t)(void *, void *, void **);
        shm_t pSHM = (shm_t)GetProcAddress(shlwapi, "SHCreateMemStream");
        bsos_t pBSOS = (bsos_t)GetProcAddress(mfplat, "MFCreateMFByteStreamOnStream");
        bsw_t pBSW = (bsw_t)GetProcAddress(mfplat, "MFCreateMFByteStreamWrapper");
        srbs_t pSRBS = (srbs_t)GetProcAddress(mfrw, "MFCreateSourceReaderFromByteStream");
        /* Minimal valid 44+4 byte 8kHz mono 16-bit PCM WAV */
        BYTE wav[48] = {
            'R','I','F','F', 40,0,0,0, 'W','A','V','E',
            'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x40,0x1f,0,0, 0x80,0x3e,0,0, 2,0, 16,0,
            'd','a','t','a', 4,0,0,0, 0,0,0,0
        };
        void *istm = pSHM ? pSHM(wav, sizeof(wav)) : NULL;
        void *bs = NULL;
        if (istm && pBSOS && SUCCEEDED(pBSOS(istm, &bs)) && bs) {
            ComObj *bso = (ComObj *)bs;
            typedef HRESULT (WINAPI *gcp_t)(void *, ULONGLONG *);
            typedef HRESULT (WINAPI *ieos_t)(void *, BOOL *);
            CHECK(((gcp_t)bso->vtbl[6])(bs, (ULONGLONG *)g_noaccess) == E_POINTER, "StreamByteStream::GetCurrentPosition bad ptr");
            CHECK(((ieos_t)bso->vtbl[8])(bs, (BOOL *)g_noaccess) == E_POINTER, "StreamByteStream::IsEndOfStream bad ptr");
            void *wrap = NULL;
            if (pBSW && SUCCEEDED(pBSW(bs, &wrap)) && wrap) {
                void *out = NULL;
                CHECK(com_qi(wrap, (const GUID *)g_noaccess, &out) == E_INVALIDARG, "ByteStreamWrapper::QI bad iid");
                CHECK(com_qi(wrap, &kIID_IUnknown, (void **)g_noaccess) == E_POINTER, "ByteStreamWrapper::QI bad out");
                com_release(wrap);
            }
            void *sr = NULL;
            if (pSRBS && SUCCEEDED(pSRBS(bs, NULL, &sr)) && sr) {
                ComObj *sro = (ComObj *)sr;
                void *out = NULL;
                CHECK(com_qi(sr, (const GUID *)g_noaccess, &out) == E_INVALIDARG, "SourceReader::QI bad iid");
                CHECK(com_qi(sr, &kIID_IUnknown, (void **)g_noaccess) == E_POINTER, "SourceReader::QI bad out");
                typedef HRESULT (WINAPI *gss_t)(void *, DWORD, BOOL *);
                typedef HRESULT (WINAPI *gnmt_t)(void *, DWORD, DWORD, void **);
                typedef HRESULT (WINAPI *gcmt_t)(void *, DWORD, void **);
                typedef HRESULT (WINAPI *scp_t)(void *, const GUID *, const PROPVARIANT *);
                static const GUID zguid = { 0 };
                /* Windows 10.0.26100 raises (run7 sweep123 reader.L773) */
                PVOID veh = AddVectoredExceptionHandler(1, on_fault);
                t_armed = 1;
                if (!setjmp(t_jmp)) ((gss_t)sro->vtbl[3])(sr, 0, (BOOL *)g_noaccess);
                CHECK(!t_armed, "SourceReader::GetStreamSelection bad ptr: no exception");
                t_armed = 0;
                RemoveVectoredExceptionHandler(veh);
                CHECK(((gnmt_t)sro->vtbl[5])(sr, 0, 0, (void **)g_noaccess) == E_POINTER, "SourceReader::GetNativeMediaType bad ptr");
                CHECK(((gcmt_t)sro->vtbl[6])(sr, 0, (void **)g_noaccess) == E_POINTER, "SourceReader::GetCurrentMediaType bad ptr");
                CHECK(((scp_t)sro->vtbl[8])(sr, &zguid, (const PROPVARIANT *)g_noaccess) == E_POINTER, "SourceReader::SetCurrentPosition bad pos");
                com_release(sr);
            }
            com_release(bs);
        }
        if (istm) com_release(istm);
    }
}

/* ---- 4. mfwriter AddStream re-entrancy + QI bad ptrs ---- */
typedef struct ReentSink {
    void **vtbl;
    LONG refs;
    void *writer;
    int reentered;
    DWORD seen_ids[2];
    int seen_count;
} ReentSink;

static HRESULT WINAPI rs_qi(void *self, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = self;
    InterlockedIncrement(&((ReentSink *)self)->refs);
    (void)iid;
    return S_OK;
}
static ULONG WINAPI rs_addref(void *self) { return (ULONG)InterlockedIncrement(&((ReentSink *)self)->refs); }
static ULONG WINAPI rs_release(void *self) { return (ULONG)InterlockedDecrement(&((ReentSink *)self)->refs); }
static HRESULT WINAPI rs_getchars(void *self, DWORD *c) { (void)self; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI rs_addstream(void *self, DWORD id, void *mt, void **out)
{
    ReentSink *s = (ReentSink *)self;
    if (s->seen_count < 2) s->seen_ids[s->seen_count++] = id;
    if (s->writer && !s->reentered) {
        s->reentered = 1;
        /* Re-enter IMFSinkWriter::GetStatistics and AddStream while inside AddStream!
         * Would deadlock if lock_ were held, and would reuse stream_id without next_stream_id_! */
        ComObj *wo = (ComObj *)s->writer;
        BYTE stats[128] = { 0 };
        typedef HRESULT (WINAPI *gs_t)(void *, DWORD, void *);
        typedef HRESULT (WINAPI *add_t)(void *, void *, DWORD *);
        ((gs_t)wo->vtbl[13])(s->writer, 0, stats);
        DWORD nested_idx = 0;
        ((add_t)wo->vtbl[3])(s->writer, mt, &nested_idx);
    }
    if (out) *out = NULL;
    return E_FAIL;   /* return cleanly without needing a full IMFStreamSink implementation */
}
static HRESULT WINAPI rs_stub(void *self) { (void)self; return E_NOTIMPL; }
static void *g_rs_vtbl[12] = {
    (void *)rs_qi, (void *)rs_addref, (void *)rs_release, (void *)rs_getchars,
    (void *)rs_addstream, (void *)rs_stub, (void *)rs_stub, (void *)rs_stub,
    (void *)rs_stub, (void *)rs_stub, (void *)rs_stub, (void *)rs_stub
};

static void test_mfwriter(void)
{
    HMODULE mfrw = LoadLibraryA("mfreadwrite.dll");
    CHECK(mfrw != NULL, "LoadLibraryA(mfreadwrite.dll) gle=%lu", (unsigned long)GetLastError());
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    CHECK(mfplat != NULL, "LoadLibraryA(mfplat.dll) gle=%lu", (unsigned long)GetLastError());
    if (!mfrw || !mfplat) return;
    typedef HRESULT (WINAPI *from_sink_t)(void *, void *, void **);
    from_sink_t pFromSink = (from_sink_t)GetProcAddress(mfrw, "MFCreateSinkWriterFromMediaSink");
    CHECK(pFromSink != NULL, "MFCreateSinkWriterFromMediaSink");
    if (!pFromSink) return;

    ReentSink sink = { g_rs_vtbl, 1, NULL, 0, { 0, 0 }, 0 };
    void *writer = NULL;
    HRESULT hr = pFromSink(&sink, NULL, &writer);
    CHECK(SUCCEEDED(hr) && writer, "MFCreateSinkWriterFromMediaSink hr=0x%08lx", (unsigned long)hr);
    if (!writer) return;
    sink.writer = writer;

    void *out = NULL;
    CHECK(com_qi(writer, (const GUID *)g_noaccess, &out) == E_INVALIDARG, "Writer::QI bad iid");
    CHECK(com_qi(writer, &kIID_IUnknown, (void **)g_noaccess) == E_POINTER, "Writer::QI bad out");

    void *mt = make_video_mt(mfplat, &kMFVideoFormat_RGB32, 32, 32);
    if (mt) {
        ComObj *wo = (ComObj *)writer;
        typedef HRESULT (WINAPI *add_t)(void *, void *, DWORD *);
        DWORD idx = 0;
        CHECK(((add_t)wo->vtbl[3])(writer, mt, (DWORD *)g_noaccess) == E_POINTER, "Writer::AddStream bad index ptr");
        hr = ((add_t)wo->vtbl[3])(writer, mt, &idx);
        CHECK(hr == E_FAIL && sink.reentered == 1 && sink.seen_count == 2 && sink.seen_ids[0] == 1 && sink.seen_ids[1] == 2,
              "Writer::AddStream re-entered without deadlock and reserved unique stream_ids (%lu, %lu)",
              (unsigned long)sink.seen_ids[0], (unsigned long)sink.seen_ids[1]);
        com_release(mt);
    }
    com_release(writer);
}

/* ---- 5. mftransform ProcessOutput off-lock re-entrancy + DMO SetInputType TOCTOU + probes ---- */
typedef struct ReentBuf2D {
    void **vtbl;
    LONG refs;
    void *mft;
    int reentered;
    BYTE pixels[16 * 16 * 4];
} ReentBuf2D;

static HRESULT WINAPI rb_qi(void *self, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IMF2DBuffer)) {
        *out = self;
        InterlockedIncrement(&((ReentBuf2D *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rb_addref(void *self) { return (ULONG)InterlockedIncrement(&((ReentBuf2D *)self)->refs); }
static ULONG WINAPI rb_release(void *self) { return (ULONG)InterlockedDecrement(&((ReentBuf2D *)self)->refs); }
static HRESULT WINAPI rb_lock2d(void *self, BYTE **scan0, LONG *pitch)
{
    ReentBuf2D *b = (ReentBuf2D *)self;
    if (b->mft && !b->reentered) {
        b->reentered = 1;
        /* Re-enter IMFTransform::GetOutputStatus inside Lock2D! Would deadlock if lock_ were held! */
        ComObj *mo = (ComObj *)b->mft;
        DWORD fl = 0;
        typedef HRESULT (WINAPI *gos_t)(void *, DWORD *);
        ((gos_t)mo->vtbl[20])(b->mft, &fl);
    }
    if (scan0) *scan0 = b->pixels;
    if (pitch) *pitch = 16 * 4;
    return S_OK;
}
static HRESULT WINAPI rb_unlock2d(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI rb_getlen(void *self, DWORD *len) { (void)self; if (len) *len = 16 * 16 * 4; return S_OK; }
static HRESULT WINAPI rb_setlen(void *self, DWORD len) { (void)self; (void)len; return S_OK; }
static HRESULT WINAPI rb_stub(void *self) { (void)self; return E_NOTIMPL; }
static void *g_rb_vtbl[10] = {
    (void *)rb_qi, (void *)rb_addref, (void *)rb_release,
    (void *)rb_lock2d, (void *)rb_unlock2d, (void *)rb_stub,
    (void *)rb_stub, (void *)rb_getlen, (void *)rb_stub, (void *)rb_stub
};

typedef struct ReentSample {
    void **vtbl;
    LONG refs;
    ReentBuf2D *buf;
} ReentSample;

static HRESULT WINAPI rsmp_qi(void *self, const GUID *iid, void **out) { (void)iid; *out = self; InterlockedIncrement(&((ReentSample *)self)->refs); return S_OK; }
static ULONG WINAPI rsmp_addref(void *self) { return (ULONG)InterlockedIncrement(&((ReentSample *)self)->refs); }
static ULONG WINAPI rsmp_release(void *self) { return (ULONG)InterlockedDecrement(&((ReentSample *)self)->refs); }
static HRESULT WINAPI rsmp_getbuf(void *self, DWORD idx, void **out)
{
    if (idx != 0 || !out) return E_INVALIDARG;
    ReentSample *s = (ReentSample *)self;
    *out = s->buf;
    InterlockedIncrement(&s->buf->refs);
    return S_OK;
}
static HRESULT WINAPI rsmp_ok(void *self) { (void)self; return S_OK; }
static void *g_rsmp_vtbl[47];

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
} DMO_MT;

typedef struct DmoMutCtx {
    DMO_MT *dmt;
    BYTE *good_fmt;
    ULONG good_cb;
    volatile LONG stop;
} DmoMutCtx;

static DWORD WINAPI dmo_mutator(void *arg)
{
    DmoMutCtx *c = (DmoMutCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (i++ & 1) {
            c->dmt->cbFormat = c->good_cb;
            c->dmt->pbFormat = c->good_fmt;
        } else {
            c->dmt->cbFormat = 4;   /* underflow cbFormat - 18 / cbFormat - sizeof(WFX_) if re-read! */
            c->dmt->pbFormat = (BYTE *)g_noaccess;
        }
    }
    return 0;
}

static void test_mftransform(void)
{
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    CHECK(mfplat != NULL, "LoadLibraryA(mfplat.dll) gle=%lu", (unsigned long)GetLastError());
    if (!mfplat) return;

    void *mft = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_VideoProc, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFTransform, &mft);
    CHECK(SUCCEEDED(hr) && mft, "CoCreateInstance VideoProcessorMFT hr=0x%08lx", (unsigned long)hr);
    if (mft) {
        ComObj *mo = (ComObj *)mft;
        typedef HRESULT (WINAPI *info_t)(void *, DWORD, void *);
        typedef HRESULT (WINAPI *st_t)(void *, DWORD, DWORD *);
        typedef HRESULT (WINAPI *ost_t)(void *, DWORD *);
        typedef HRESULT (WINAPI *set_t)(void *, DWORD, void *, DWORD);
        typedef HRESULT (WINAPI *po_t)(void *, DWORD, DWORD, void *, DWORD *);

        CHECK(((info_t)mo->vtbl[6])(mft, 0, g_noaccess) == E_POINTER, "MFT::GetInputStreamInfo bad ptr");
        CHECK(((info_t)mo->vtbl[7])(mft, 0, g_noaccess) == E_POINTER, "MFT::GetOutputStreamInfo bad ptr");
        CHECK(((st_t)mo->vtbl[19])(mft, 0, (DWORD *)g_noaccess) == E_POINTER, "MFT::GetInputStatus bad ptr");
        CHECK(((ost_t)mo->vtbl[20])(mft, (DWORD *)g_noaccess) == E_POINTER, "MFT::GetOutputStatus bad ptr");
        DWORD status = 0;
        CHECK(((po_t)mo->vtbl[25])(mft, 0, 1, g_noaccess, &status) == E_POINTER, "MFT::ProcessOutput bad bufs ptr");

        /* Video ProcessOutput BEFORE SetInputType must return MF_E_TRANSFORM_TYPE_NOT_SET without touching dst! */
        {
            struct { DWORD id; void *smp; DWORD st; void *ev; } bad_odb = { 0, g_noaccess, 0, NULL };
            status = 0;
            HRESULT hr_unset = ((po_t)mo->vtbl[25])(mft, 0, 1, &bad_odb, &status);
            CHECK(hr_unset == (HRESULT)0xC00D6D60u, "MFT::ProcessOutput before SetInputType ignores bad dst (got 0x%08lx)", (unsigned long)hr_unset);
        }

        /* Configure input & output type, then call ProcessOutput with re-entrant guest sample/2D buffer */
        void *mt = make_video_mt(mfplat, &kMFVideoFormat_RGB32, 16, 16);
        if (mt) {
            ((set_t)mo->vtbl[15])(mft, 0, mt, 0);
            ((set_t)mo->vtbl[16])(mft, 0, mt, 0);
            for (int i = 0; i < 47; i++) g_rsmp_vtbl[i] = (void *)rsmp_ok;
            g_rsmp_vtbl[0] = (void *)rsmp_qi;
            g_rsmp_vtbl[1] = (void *)rsmp_addref;
            g_rsmp_vtbl[2] = (void *)rsmp_release;
            g_rsmp_vtbl[40] = (void *)rsmp_getbuf;
            ReentBuf2D rb;
            memset(&rb, 0, sizeof(rb));
            rb.vtbl = g_rb_vtbl; rb.refs = 1; rb.mft = mft;
            ReentSample rs = { g_rsmp_vtbl, 1, &rb };
            struct { DWORD id; void *smp; DWORD st; void *ev; } odb = { 0, &rs, 0, NULL };
            status = 0;
            hr = ((po_t)mo->vtbl[25])(mft, 0, 1, &odb, &status);
            CHECK(rb.reentered == 1, "MFT::ProcessOutput re-entered via Lock2D without deadlock (hr=0x%08lx)", (unsigned long)hr);
            com_release(mt);
        }
        com_release(mft);
    }

    /* DMO SetInputType TOCTOU on MP3 decoder */
    void *dmo = NULL;
    hr = CoCreateInstance(&kCLSID_MP3Dec, NULL, CLSCTX_INPROC_SERVER, &kIID_IMediaObject, &dmo);
    if (SUCCEEDED(hr) && dmo) {
        ComObj *d = (ComObj *)dmo;
        typedef HRESULT (WINAPI *set_in_t)(void *, DWORD, const DMO_MT *, DWORD);
        BYTE wfx[30];
        memset(wfx, 0, sizeof(wfx));
        *(WORD *)(wfx + 0) = 0x55;     /* WAVE_FORMAT_MPEGLAYER3 */
        *(WORD *)(wfx + 2) = 2;        /* channels */
        *(DWORD *)(wfx + 4) = 44100;   /* sample rate */
        *(DWORD *)(wfx + 8) = 16000;   /* avg bytes/sec */
        *(WORD *)(wfx + 12) = 1;       /* block align */
        *(WORD *)(wfx + 14) = 0;       /* bits */
        *(WORD *)(wfx + 16) = 12;      /* cbSize */
        DMO_MT dmt;
        memset(&dmt, 0, sizeof(dmt));
        dmt.majortype = kMFMediaType_Audio;
        dmt.subtype = kMFAudioFormat_MP3;
        dmt.formattype = kFORMAT_WaveFormatEx;
        dmt.cbFormat = sizeof(wfx);
        dmt.pbFormat = wfx;
        DmoMutCtx mc = { &dmt, wfx, sizeof(wfx), 0 };
        HANDLE th = CreateThread(NULL, 0, dmo_mutator, &mc, 0, NULL);
        for (int i = 0; i < 500; i++)
            ((set_in_t)d->vtbl[8])(dmo, 0, &dmt, 1 /* DMO_SET_TYPEF_TEST_ONLY */);
        InterlockedExchange(&mc.stop, 1);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
        CHECK(1, "DMO SetInputType TOCTOU survived cleanly");
        com_release(dmo);
    }
}

/* ---- 6. audio EndpointVolume concurrent change + dmusic IReferenceClock QPC ---- */
typedef struct VolThreadCtx {
    void *epv;
    int idx;
    int ok;
} VolThreadCtx;

static DWORD WINAPI vol_worker(void *arg)
{
    VolThreadCtx *c = (VolThreadCtx *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    ComObj *vo = (ComObj *)c->epv;
    typedef HRESULT (WINAPI *set_v_t)(void *, float, const GUID *);
    typedef HRESULT (WINAPI *set_m_t)(void *, BOOL, const GUID *);
    c->ok = 1;
    for (int i = 0; i < 10; i++) {
        float v = (c->idx == 0 ? 0.25f : 0.75f) + (i & 1) * 0.05f;
        if (FAILED(((set_v_t)vo->vtbl[7])(c->epv, v, NULL))) c->ok = 0;
        if (FAILED(((set_m_t)vo->vtbl[14])(c->epv, (i & 1) ? TRUE : FALSE, NULL))) c->ok = 0;
    }
    CoUninitialize();
    return 0;
}

static void test_audio_and_dmusic(void)
{
    void *en = NULL;
    if (SUCCEEDED(CoCreateInstance(&kCLSID_MMDevEnum, NULL, CLSCTX_ALL, &kIID_IMMDevEnum, &en)) && en) {
        ComObj *eo = (ComObj *)en;
        typedef HRESULT (WINAPI *get_def_t)(void *, int, int, void **);
        void *dev = NULL;
        if (SUCCEEDED(((get_def_t)eo->vtbl[4])(en, 0 /* eRender */, 0 /* eConsole */, &dev)) && dev) {
            ComObj *devo = (ComObj *)dev;
            typedef HRESULT (WINAPI *act_t)(void *, const GUID *, DWORD, PROPVARIANT *, void **);
            void *epv = NULL;
            if (SUCCEEDED(((act_t)devo->vtbl[3])(dev, &kIID_IAudioEndpointVolume, CLSCTX_ALL, NULL, &epv)) && epv) {
                VolThreadCtx c0 = { epv, 0, 0 }, c1 = { epv, 1, 0 };
                HANDLE t0 = CreateThread(NULL, 0, vol_worker, &c0, 0, NULL);
                HANDLE t1 = CreateThread(NULL, 0, vol_worker, &c1, 0, NULL);
                if (t0) { WaitForSingleObject(t0, 5000); CloseHandle(t0); }
                if (t1) { WaitForSingleObject(t1, 5000); CloseHandle(t1); }
                CHECK(c0.ok && c1.ok, "EndpointVolume concurrent changes succeeded without global lock stall");
                com_release(epv);
            }
            com_release(dev);
        }
        com_release(en);
    }

    void *dm = NULL;
    if (SUCCEEDED(CoCreateInstance(&kCLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusic, &dm)) && dm) {
        ComObj *dmo = (ComObj *)dm;
        typedef HRESULT (WINAPI *gmc_t)(void *, GUID *, void **);
        GUID g = { 0 };
        void *clk = NULL;
        if (SUCCEEDED(((gmc_t)dmo->vtbl[7])(dm, &g, &clk)) && clk) {
            ComObj *co = (ComObj *)clk;
            typedef HRESULT (WINAPI *gt_t)(void *, LONGLONG *);
            LARGE_INTEGER freq, q0, q1;
            QueryPerformanceFrequency(&freq);
            QueryPerformanceCounter(&q0);
            LONGLONG t0 = 0, t1 = 0;
            CHECK(SUCCEEDED(((gt_t)co->vtbl[3])(clk, &t0)), "dmusic IReferenceClock::GetTime #1");
            Sleep(20);
            CHECK(SUCCEEDED(((gt_t)co->vtbl[3])(clk, &t1)), "dmusic IReferenceClock::GetTime #2");
            QueryPerformanceCounter(&q1);
            LONGLONG dt_clk = t1 - t0;
            LONGLONG dt_qpc = (LONGLONG)((double)(q1.QuadPart - q0.QuadPart) * 1e7 / (double)freq.QuadPart);
            CHECK(t0 > 0 && dt_clk >= 100000 && dt_clk <= dt_qpc + 500000,
                  "dmusic IReferenceClock tracks QPC (t0=%lld, dt_clk=%lld, dt_qpc=%lld)",
                  (long long)t0, (long long)dt_clk, (long long)dt_qpc);
            com_release(clk);
        }
        com_release(dm);
    }
}

/* ---- 7. winmm driver/mixer/joy + dxva2 + wmvcore + dsound + quartz + dshow_source ---- */
typedef struct MixMutCtx {
    MIXERCONTROLDETAILS *mcd;
    DWORD *good_buf;
    volatile LONG stop;
} MixMutCtx;

static DWORD WINAPI mixer_mutator(void *arg)
{
    MixMutCtx *c = (MixMutCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (i++ & 1) {
            c->mcd->cChannels = 1;
            c->mcd->cbDetails = sizeof(DWORD);
            c->mcd->paDetails = c->good_buf;
        } else {
            c->mcd->cChannels = 64;
            c->mcd->cbDetails = 4096;
            c->mcd->paDetails = g_noaccess;
        }
    }
    return 0;
}

static void test_winmm_dxva2_wmv_dsound_dshow(void)
{
    /* winmm_driver: OpenDriver off-lock FreeLibrary on missing/non-driver DLL */
    HMODULE winmm = LoadLibraryA("winmm.dll");
    if (winmm) {
        typedef HANDLE (WINAPI *od_t)(const WCHAR *, const WCHAR *, LPARAM);
        od_t pOD = (od_t)GetProcAddress(winmm, "OpenDriver");
        if (pOD) {
            HANDLE hd = pOD(L"kernel32.dll", NULL, 0);
            CHECK(hd == NULL, "OpenDriver(kernel32.dll) fails cleanly without holding seq over FreeLibrary");
        }
    }

    /* winmm_wave: mixerOpen/mixerClose + mixerGetControlDetailsW TOCTOU */
    if (mixerGetNumDevs() > 0) {
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        for (int i = 0; i < 8; i++) {
            HMIXER hm = NULL;
            MMRESULT mr = mixerOpen(&hm, 0, (DWORD_PTR)ev, 0, CALLBACK_EVENT);
            if (mr == MMSYSERR_NOERROR && hm) mixerClose(hm);
        }
        CloseHandle(ev);

        DWORD val = 0;
        MIXERCONTROLDETAILS mcd;
        memset(&mcd, 0, sizeof(mcd));
        mcd.cbStruct = sizeof(mcd);
        mcd.dwControlID = 0;
        mcd.cChannels = 1;
        mcd.cbDetails = sizeof(DWORD);
        mcd.paDetails = &val;
        MixMutCtx mm = { &mcd, &val, 0 };
        HANDLE th = CreateThread(NULL, 0, mixer_mutator, &mm, 0, NULL);
        for (int i = 0; i < 300; i++)
            mixerGetControlDetailsW((HMIXEROBJ)0, &mcd, MIXER_OBJECTF_MIXER | MIXER_GETCONTROLDETAILSF_VALUE);
        InterlockedExchange(&mm.stop, 1);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
        CHECK(1, "mixerGetControlDetailsW TOCTOU survived cleanly");
    }

    /* winmm_joy: joySetCapture invalid/unplugged sanity */
    {
        UINT jr = joySetCapture((HWND)(uintptr_t)0x1, 0, 50, FALSE);
        CHECK(jr == JOYERR_PARMS || jr == JOYERR_UNPLUGGED || jr == JOYERR_NOCANDO, "joySetCapture invalid hwnd");
    }

    /* dxva2: DXVA2CreateVideoService bad riid / bad out */
    HMODULE dxva2 = LoadLibraryA("dxva2.dll");
    if (dxva2) {
        typedef HRESULT (WINAPI *cvs_t)(void *, const GUID *, void **);
        cvs_t pCVS = (cvs_t)GetProcAddress(dxva2, "DXVA2CreateVideoService");
        if (pCVS) {
            void *out = NULL;
            CHECK(pCVS((void *)(uintptr_t)0x1000, (const GUID *)g_noaccess, &out) == E_INVALIDARG ||
                  pCVS((void *)(uintptr_t)0x1000, (const GUID *)g_noaccess, &out) == E_POINTER,
                  "DXVA2CreateVideoService bad riid");
            CHECK(pCVS((void *)(uintptr_t)0x1000, &kIID_IUnknown, (void **)g_noaccess) == E_POINTER,
                  "DXVA2CreateVideoService bad out");
        }
    }

    /* wmvcore: bad pointers under ScopedLock */
    HMODULE wmv = LoadLibraryA("wmvcore.dll");
    if (wmv) {
        typedef HRESULT (WINAPI *wsr_t)(void *, DWORD, void **);
        typedef HRESULT (WINAPI *wr_t)(void *, DWORD, void **);
        wsr_t pWSR = (wsr_t)GetProcAddress(wmv, "WMCreateSyncReader");
        wr_t pWR = (wr_t)GetProcAddress(wmv, "WMCreateReader");
        void *sr = NULL;
        if (pWSR && SUCCEEDED(pWSR(NULL, 0, &sr)) && sr) {
            ComObj *sro = (ComObj *)sr;
            typedef HRESULT (WINAPI *gdw_t)(void *, DWORD *);
            typedef HRESULT (WINAPI *gwo_t)(void *, DWORD, WORD *);
            typedef HRESULT (WINAPI *gno_t)(void *, WORD, DWORD *);
            CHECK(((gdw_t)sro->vtbl[14])(sr, (DWORD *)g_noaccess) == E_POINTER, "SyncReader::GetOutputCount bad ptr");
            CHECK(((gno_t)sro->vtbl[19])(sr, 1, (DWORD *)g_noaccess) == E_POINTER, "SyncReader::GetOutputNumberForStream bad ptr");
            CHECK(((gwo_t)sro->vtbl[20])(sr, 0, (WORD *)g_noaccess) == E_POINTER, "SyncReader::GetStreamNumberForOutput bad ptr");

            void *prof = NULL;
            if (SUCCEEDED(com_qi(sr, &kIID_IWMProfile, &prof)) && prof) {
                ComObj *po = (ComObj *)prof;
                CHECK(((gdw_t)po->vtbl[8])(prof, (DWORD *)g_noaccess) == E_POINTER, "Profile::GetStreamCount bad ptr");
                com_release(prof);
            }
            void *hi = NULL;
            if (SUCCEEDED(com_qi(sr, &kIID_IWMHeaderInfo, &hi)) && hi) {
                ComObj *ho = (ComObj *)hi;
                typedef HRESULT (WINAPI *gac_t)(void *, WORD, WORD *);
                typedef HRESULT (WINAPI *gmc_t)(void *, WORD *);
                CHECK(((gac_t)ho->vtbl[3])(hi, 0, (WORD *)g_noaccess) == E_POINTER, "HeaderInfo::GetAttributeCount bad ptr");
                CHECK(((gmc_t)ho->vtbl[7])(hi, (WORD *)g_noaccess) == E_POINTER, "HeaderInfo::GetMarkerCount bad ptr");
                com_release(hi);
            }
            com_release(sr);
        }
        void *ar = NULL;
        if (pWR && SUCCEEDED(pWR(NULL, 0, &ar)) && ar) {
            void *adv = NULL;
            if (SUCCEEDED(com_qi(ar, &kIID_IWMReaderAdvanced, &adv)) && adv) {
                ComObj *ao = (ComObj *)adv;
                typedef HRESULT (WINAPI *guc_t)(void *, BOOL *);
                typedef HRESULT (WINAPI *gao_t)(void *, DWORD, BOOL *);
                typedef HRESULT (WINAPI *gas_t)(void *, WORD, BOOL *);
                CHECK(((guc_t)ao->vtbl[4])(adv, (BOOL *)g_noaccess) == E_POINTER, "ReaderAdvanced::GetUserProvidedClock bad ptr");
                CHECK(((gao_t)ao->vtbl[15])(adv, 0, (BOOL *)g_noaccess) == E_POINTER, "ReaderAdvanced::GetAllocateForOutput bad ptr");
                CHECK(((gas_t)ao->vtbl[17])(adv, 1, (BOOL *)g_noaccess) == E_POINTER, "ReaderAdvanced::GetAllocateForStream bad ptr");
                com_release(adv);
            }
            com_release(ar);
        }
    }

    /* dsound_ds: 3D buffer & listener bad ptr probes */
    HMODULE ds = LoadLibraryA("dsound.dll");
    if (ds) {
        typedef HRESULT (WINAPI *dsc8_t)(const GUID *, void **, void *);
        dsc8_t pDSC8 = (dsc8_t)GetProcAddress(ds, "DirectSoundCreate8");
        void *ds8 = NULL;
        if (pDSC8 && SUCCEEDED(pDSC8(NULL, &ds8, NULL)) && ds8) {
            ComObj *dso = (ComObj *)ds8;
            typedef HRESULT (WINAPI *scl_t)(void *, HWND, DWORD);
            typedef HRESULT (WINAPI *csb_t)(void *, const void *, void **, void *);
            ((scl_t)dso->vtbl[6])(ds8, GetDesktopWindow(), 2 /* DSSCL_PRIORITY */);
            /* Primary buffer for 3DListener */
            struct { DWORD sz, flags, bytes, res; void *wfx; GUID alg; } desc;
            memset(&desc, 0, sizeof(desc));
            desc.sz = 36; /* sizeof(DSBUFFERDESC) on x64 is 40, on x86 is 36! Use exact sizeof! */
            desc.sz = (DWORD)sizeof(desc);
            desc.flags = 0x1 /* DSBCAPS_PRIMARYBUFFER */ | 0x10 /* DSBCAPS_CTRL3D */;
            void *pbuf = NULL;
            if (SUCCEEDED(((csb_t)dso->vtbl[3])(ds8, &desc, &pbuf, NULL)) && pbuf) {
                void *lis = NULL;
                if (SUCCEEDED(com_qi(pbuf, &kIID_IDirectSound3DListener, &lis)) && lis) {
                    ComObj *lo = (ComObj *)lis;
                    typedef HRESULT (WINAPI *gp_t)(void *, void *);
                    CHECK(((gp_t)lo->vtbl[3])(lis, g_noaccess) == E_INVALIDARG, "Listener3D::GetAllParameters bad ptr");
                    CHECK(((gp_t)lo->vtbl[4])(lis, g_noaccess) == E_INVALIDARG, "Listener3D::GetDistanceFactor bad ptr");
                    CHECK(((gp_t)lo->vtbl[7])(lis, g_noaccess) == E_INVALIDARG, "Listener3D::GetPosition bad ptr");
                    com_release(lis);
                }
                com_release(pbuf);
            }
            /* Secondary 3D buffer */
            WAVEFORMATEX wfx;
            memset(&wfx, 0, sizeof(wfx));
            wfx.wFormatTag = 1; wfx.nChannels = 1; wfx.nSamplesPerSec = 44100;
            wfx.wBitsPerSample = 16; wfx.nBlockAlign = 2; wfx.nAvgBytesPerSec = 88200;
            memset(&desc, 0, sizeof(desc));
            desc.sz = (DWORD)sizeof(desc);
            desc.flags = 0x10 /* DSBCAPS_CTRL3D */;
            desc.bytes = 4096;
            desc.wfx = &wfx;
            void *sbuf = NULL;
            if (SUCCEEDED(((csb_t)dso->vtbl[3])(ds8, &desc, &sbuf, NULL)) && sbuf) {
                void *b3d = NULL;
                if (SUCCEEDED(com_qi(sbuf, &kIID_IDirectSound3DBuffer, &b3d)) && b3d) {
                    ComObj *bo = (ComObj *)b3d;
                    typedef HRESULT (WINAPI *gp_t)(void *, void *);
                    typedef HRESULT (WINAPI *gca_t)(void *, DWORD *, DWORD *);
                    CHECK(((gp_t)bo->vtbl[3])(b3d, g_noaccess) == E_INVALIDARG, "Buffer3D::GetAllParameters bad ptr");
                    CHECK(((gca_t)bo->vtbl[4])(b3d, (DWORD *)g_noaccess, NULL) == E_INVALIDARG, "Buffer3D::GetConeAngles bad ptr");
                    CHECK(((gp_t)bo->vtbl[10])(b3d, g_noaccess) == E_INVALIDARG, "Buffer3D::GetPosition bad ptr");
                    com_release(b3d);
                }
                com_release(sbuf);
            }
            com_release(ds8);
        }
    }

    /* quartz FilterGraph::AddFilter bad name ptr + dshow_source AsyncPin::Connect bad receiver */
    void *fg = NULL, *ar = NULL;
    if (SUCCEEDED(CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph, &fg)) && fg &&
        SUCCEEDED(CoCreateInstance(&kCLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, &ar)) && ar) {
        ComObj *fgo = (ComObj *)fg;
        typedef HRESULT (WINAPI *af_t)(void *, void *, const WCHAR *);
        CHECK(((af_t)fgo->vtbl[3])(fg, ar, (const WCHAR *)g_noaccess) == E_POINTER, "FilterGraph::AddFilter bad name ptr");

        ComObj *aro = (ComObj *)ar;
        typedef HRESULT (WINAPI *fp_t)(void *, const WCHAR *, void **);
        void *pin = NULL;
        if (SUCCEEDED(((fp_t)aro->vtbl[11])(ar, L"Output", &pin)) && pin) {
            ComObj *po = (ComObj *)pin;
            typedef HRESULT (WINAPI *conn_t)(void *, void *, const DMO_MT *);
            DMO_MT amt;
            memset(&amt, 0, sizeof(amt));
            amt.majortype = kMFMediaType_Video;
            amt.formattype = kFORMAT_VideoInfo;
            CHECK(((conn_t)po->vtbl[3])(pin, g_noaccess, &amt) == E_POINTER, "AsyncPin::Connect bad receiver ptr");
            CHECK(((conn_t)po->vtbl[3])(pin, pin, (const DMO_MT *)g_noaccess) == E_POINTER, "AsyncPin::Connect bad mt ptr");
            com_release(pin);
        }
    }
    if (ar) com_release(ar);
    if (fg) com_release(fg);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!g_noaccess) return 1;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_mmdevapi_toctou();
    test_mfsession();
    test_mfbuffer_plat_source();
    test_mfwriter();
    test_mftransform();
    test_audio_and_dmusic();
    test_winmm_dxva2_wmv_dsound_dshow();

    CoUninitialize();
    VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "WAVE_1376_MEDIA_MF_AUDIO FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1376_MEDIA_MF_AUDIO OK\n");
    return 0;
}
