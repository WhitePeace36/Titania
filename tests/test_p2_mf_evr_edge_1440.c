/*
 * Phase 2 Wave 2W (1440): Dual-arch regression tests for EVR / MF / Vulkan lavapipe edge fixes.
 *
 * Pins:
 *  1. EVR D3D9 NV12 -> RGB32 mixer/presenter pipeline + teardown (lavapipe vkCmdCopyImageToBuffer2
 *     multiplanar filter & CPU-ICD vkDestroyPipeline wait-idle drain).
 *  2. MFCreateVideoSampleFromSurface / IMFDesiredSample (MF_E_NOT_AVAILABLE, Clear(), E_NOTIMPL on
 *     ConvertToContiguousBuffer/CopyToBuffer/Lock/Unlock/GetMaxLength, MR_BUFFER_SERVICE).
 *  3. EVR VideoMixer & VideoPresenter Win11 parity (DeleteInputStream(0) MF_E_INVALIDSTREAMNUMBER,
 *     SetInputType MF_E_NOT_INITIALIZED / DXVA2_E_NOT_INITIALIZED / MF_E_INVALIDMEDIATYPE,
 *     GetInputAvailableType/GetOutputStreamAttributes E_NOTIMPL, SetStreamZOrder MF_E_INVALIDREQUEST,
 *     GetNativeVideoSize GCD 4:3 aspect ratio, AR mode default, QualityAdvise/IQualProp, shutdown).
 *  4. EVR D3D9 MFCreateVideoSampleAllocator SetDirectXManager(IDirect3DDeviceManager9) +
 *     GetFreeSampleCount(NULL) non-Ex vs Ex parity.
 *  5. PresentationClock Stop() from INVALID -> STOPPED; MediaSession GetService unknown vs known
 *     service HRESULT; Close() does NOT shut down sinks while Shutdown() does.
 *  6. SampleGrabberSink GetMediaTypeHandler preserves out-param on MF_E_STREAMSINK_REMOVED.
 *  7. MFCreateMPEG4MediaSink E_POINTER + out-param preservation, MEDIASINK_RATELESS, dynamic
 *     AddStreamSink / RemoveStreamSink (MF_E_STREAMSINK_EXISTS, MF_E_STREAMSINK_REMOVED,
 *     MF_E_INVALIDSTREAMNUMBER), GetStreamSinkByIndex/ById out-param preservation.
 *  8. IMFSourceResolver::CreateObjectFromURL HTTP bytestream resolution (loopback 200 OK with
 *     Effective-URL / Content-Type / Last-Modified + body read, 404 -> NS_E_FILE_NOT_FOUND,
 *     unreachable host -> NS_E_SERVER_NOT_FOUND).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <evr.h>
#include <d3d9.h>
#include <dxva2api.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

#ifndef MF_E_NOT_AVAILABLE
#define MF_E_NOT_AVAILABLE ((HRESULT)0xC00D36D6L)
#endif
#ifndef MF_E_STREAMSINK_EXISTS
#define MF_E_STREAMSINK_EXISTS ((HRESULT)0xC00D4A3CL)
#endif
#ifndef MF_E_NO_MORE_DROP_MODES
#define MF_E_NO_MORE_DROP_MODES ((HRESULT)0xC00DA028L)
#endif
#ifndef MF_E_NO_MORE_QUALITY_LEVELS
#define MF_E_NO_MORE_QUALITY_LEVELS ((HRESULT)0xC00DA029L)
#endif
#ifndef DXVA2_E_NOT_INITIALIZED
#define DXVA2_E_NOT_INITIALIZED ((HRESULT)0x80041002L)
#endif
#ifndef NS_E_FILE_NOT_FOUND
#define NS_E_FILE_NOT_FOUND ((HRESULT)0xC00D001AL)
#endif
#ifndef NS_E_SERVER_NOT_FOUND
#define NS_E_SERVER_NOT_FOUND ((HRESULT)0xC00D0035L)
#endif
#ifndef MFT_MESSAGE_SET_D3D_MANAGER
#define MFT_MESSAGE_SET_D3D_MANAGER 2
#endif

static const GUID kIID_IDirect3DDevice9       = {0xd0223b96,0xbf7a,0x43fd,{0x92,0xbd,0xa4,0x3b,0x0d,0x82,0xb9,0xeb}};
static const GUID kIID_IDirect3DSurface9      = {0x0cfbaf3a,0x9ff6,0x429a,{0x99,0xb3,0xa2,0x79,0x6a,0xf8,0xb8,0x9b}};
static const GUID kIID_IDirect3DDeviceMgr9    = {0xa0cade0f,0x06d5,0x4cf4,{0xa1,0xc7,0xf3,0xcd,0xd7,0x25,0xaa,0x75}};
static const GUID kIID_IMFDesiredSample       = {0x56c294d0,0x753e,0x4260,{0x8d,0x61,0xa3,0xd8,0x82,0x0b,0x1d,0x54}};
static const GUID kIID_IMFVideoDisplayControl = {0xa490b1e4,0xab84,0x4d31,{0xa1,0xb2,0x18,0x1e,0x03,0xb1,0x07,0x7a}};
static const GUID kIID_IMFVideoMixerControl   = {0xa5c6c53f,0xc202,0x4aa5,{0x96,0x95,0x17,0x5b,0xa8,0xc5,0x08,0xa5}};
static const GUID kIID_IMFTopoSvcLookupClient = {0xfa99388a,0x4383,0x415a,{0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7}};
static const GUID kIID_IMFTopoSvcLookup       = {0xfa993889,0x4383,0x415a,{0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7}};
static const GUID kIID_IMFQualityAdvise       = {0xec15e2e9,0xe36b,0x4f7c,{0x87,0x58,0x77,0xd4,0x52,0xef,0x4c,0xe7}};
static const GUID kIID_IQualProp              = {0x1bd0ecb0,0xf8e2,0x11ce,{0xaa,0xc6,0x00,0x20,0xaf,0x0b,0x99,0xa3}};
static const GUID kIID_IMFVideoSampleAlloc    = {0x86cbc910,0xe533,0x4751,{0x8e,0x3b,0xf1,0x9b,0x5b,0x80,0x6a,0x03}};
static const GUID kIID_IMFVideoSampleAllocCB  = {0x992388b4,0x3372,0x4f67,{0x8b,0x6f,0xc8,0x4c,0x07,0x1f,0x47,0x51}};
static const GUID kMR_VIDEO_RENDER_SERVICE    = {0x1092a86c,0xab1a,0x459a,{0xa3,0x36,0x83,0x1f,0xbc,0x4d,0x11,0xff}};
static const GUID kMR_VIDEO_MIXER_SERVICE     = {0x073cd2fc,0x6cf4,0x40b7,{0x88,0x59,0xe8,0x95,0x52,0xc8,0x41,0xf8}};
static const GUID kMR_VIDEO_ACCEL_SERVICE     = {0xefef5175,0x5c7d,0x4ce2,{0xbb,0xbd,0x34,0xff,0x8b,0xca,0x65,0x54}};
static const GUID kMR_BUFFER_SERVICE          = {0xa562248c,0x9ac6,0x4ffc,{0x9f,0xba,0x3a,0xf8,0xf8,0xad,0x1a,0x4d}};
static const GUID kUnknownServiceGuid         = {0x11223344,0x5566,0x7788,{0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01}};
static const GUID kMF_BYTESTREAM_EFFECTIVE_URL     = {0x9afa0209,0x89d1,0x42af,{0x84,0x56,0x1d,0xe6,0xb5,0x62,0xd6,0x91}};
static const GUID kMF_BYTESTREAM_CONTENT_TYPE      = {0xfc358289,0x3cb6,0x460c,{0xa4,0x24,0xb6,0x68,0x12,0x60,0x37,0x5a}};
static const GUID kMF_BYTESTREAM_LAST_MODIFIED_TIME = {0xfc35828b,0x3cb6,0x460c,{0xa4,0x24,0xb6,0x68,0x12,0x60,0x37,0x5a}};

static HRESULT WINAPI dummy_notimpl(void) { return E_NOTIMPL; }

/* ---- Minimal Fake IDirect3DSurface9 for ProcessOutput pitch / pBits probe tests ---- */
typedef struct FakeSurface9 {
    IDirect3DSurface9 iface;
    LONG refs;
    D3DSURFACE_DESC desc;
    void *bits;
    INT pitch;
} FakeSurface9;

static HRESULT WINAPI fs9_qi(IDirect3DSurface9 *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IDirect3DSurface9)) {
        *out = self;
        IDirect3DSurface9_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fs9_addref(IDirect3DSurface9 *self) { return InterlockedIncrement(&((FakeSurface9 *)self)->refs); }
static ULONG WINAPI fs9_release(IDirect3DSurface9 *self) { return InterlockedDecrement(&((FakeSurface9 *)self)->refs); }
static HRESULT WINAPI fs9_getdesc(IDirect3DSurface9 *self, D3DSURFACE_DESC *d)
{
    if (!d) return E_POINTER;
    *d = ((FakeSurface9 *)self)->desc;
    return S_OK;
}
static HRESULT WINAPI fs9_lock(IDirect3DSurface9 *self, D3DLOCKED_RECT *lr, const RECT *r, DWORD f)
{
    (void)r; (void)f;
    if (!lr) return E_POINTER;
    FakeSurface9 *s = (FakeSurface9 *)self;
    lr->pBits = s->bits;
    lr->Pitch = s->pitch;
    return S_OK;
}
static HRESULT WINAPI fs9_unlock(IDirect3DSurface9 *self) { (void)self; return S_OK; }

static IDirect3DSurface9Vtbl g_fs9_vtbl;
static void init_fs9_vtbl(void)
{
    void **slots = (void **)&g_fs9_vtbl;
    for (size_t i = 0; i < sizeof(g_fs9_vtbl) / sizeof(void *); i++) slots[i] = (void *)dummy_notimpl;
    g_fs9_vtbl.QueryInterface = fs9_qi;
    g_fs9_vtbl.AddRef = fs9_addref;
    g_fs9_vtbl.Release = fs9_release;
    g_fs9_vtbl.GetDesc = fs9_getdesc;
    g_fs9_vtbl.LockRect = fs9_lock;
    g_fs9_vtbl.UnlockRect = fs9_unlock;
}

/* ---- Minimal Re-entrant IMFMediaType for MPEG4MediaSink::AddStreamSink off-lock test ---- */
typedef struct ReentrantMT {
    IMFMediaType iface;
    LONG refs;
    IMFMediaType *inner;
    IMFMediaSink *sink;
    LONG reentered;
} ReentrantMT;

static HRESULT WINAPI rmt_qi(IMFMediaType *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMFAttributes) || IsEqualGUID(riid, &IID_IMFMediaType)) {
        *out = self;
        IMFMediaType_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rmt_addref(IMFMediaType *self) { return InterlockedIncrement(&((ReentrantMT *)self)->refs); }
static ULONG WINAPI rmt_release(IMFMediaType *self) { return InterlockedDecrement(&((ReentrantMT *)self)->refs); }
static HRESULT WINAPI rmt_get_guid(IMFMediaType *self, REFGUID k, GUID *v)
{
    return IMFMediaType_GetGUID(((ReentrantMT *)self)->inner, k, v);
}
static HRESULT WINAPI rmt_get_u32(IMFMediaType *self, REFGUID k, UINT32 *v)
{
    return IMFMediaType_GetUINT32(((ReentrantMT *)self)->inner, k, v);
}
static HRESULT WINAPI rmt_get_u64(IMFMediaType *self, REFGUID k, UINT64 *v)
{
    return IMFMediaType_GetUINT64(((ReentrantMT *)self)->inner, k, v);
}
static HRESULT WINAPI rmt_get_major(IMFMediaType *self, GUID *v)
{
    return IMFMediaType_GetMajorType(((ReentrantMT *)self)->inner, v);
}
static HRESULT WINAPI rmt_copy_all(IMFMediaType *self, IMFAttributes *dst)
{
    ReentrantMT *r = (ReentrantMT *)self;
    /* Re-enter the same ArchiveMediaSink while AddStreamSink is cloning our media type!
     * Would deadlock if ArchiveMediaSink::lock_ were held across CopyAllItems. */
    DWORD cnt = 0;
    if (r->sink && SUCCEEDED(IMFMediaSink_GetStreamSinkCount(r->sink, &cnt)))
        InterlockedExchange(&r->reentered, 1);
    return IMFMediaType_CopyAllItems(r->inner, dst);
}

static IMFMediaTypeVtbl g_rmt_vtbl;
static void init_rmt_vtbl(void)
{
    void **slots = (void **)&g_rmt_vtbl;
    for (size_t i = 0; i < sizeof(g_rmt_vtbl) / sizeof(void *); i++) slots[i] = (void *)dummy_notimpl;
    g_rmt_vtbl.QueryInterface = rmt_qi;
    g_rmt_vtbl.AddRef = rmt_addref;
    g_rmt_vtbl.Release = rmt_release;
    g_rmt_vtbl.GetGUID = rmt_get_guid;
    g_rmt_vtbl.GetUINT32 = rmt_get_u32;
    g_rmt_vtbl.GetUINT64 = rmt_get_u64;
    g_rmt_vtbl.CopyAllItems = rmt_copy_all;
    g_rmt_vtbl.GetMajorType = rmt_get_major;
}

/* ---- Minimal IMFTopologyServiceLookup host connecting mixer & presenter ---- */
typedef struct TestLookup {
    IMFTopologyServiceLookup iface;
    LONG refs;
    IMFTransform *mixer;
} TestLookup;
/* the host's IMediaEventSink (one object without a count) */
static const GUID kIID_IMediaEventSink = { 0x56a868a2, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static HRESULT WINAPI te_qi(void *self, REFIID riid, void **out) { (void)riid; *out = self; return S_OK; }
static ULONG WINAPI te_ref(void *self) { (void)self; return 2; }
static HRESULT WINAPI te_notify(void *self, LONG code, LONG_PTR a, LONG_PTR b) { (void)self; (void)code; (void)a; (void)b; return S_OK; }
static void *g_te_vtbl[4] = { te_qi, te_ref, te_ref, te_notify };
static void *g_event_sink = g_te_vtbl;

static HRESULT WINAPI tl_qi(IMFTopologyServiceLookup *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IMFTopoSvcLookup)) {
        *out = self;
        IMFTopologyServiceLookup_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tl_addref(IMFTopologyServiceLookup *self) { return InterlockedIncrement(&((TestLookup *)self)->refs); }
static ULONG WINAPI tl_release(IMFTopologyServiceLookup *self) { return InterlockedDecrement(&((TestLookup *)self)->refs); }
static HRESULT WINAPI tl_lookup(IMFTopologyServiceLookup *self, MF_SERVICE_LOOKUP_TYPE type, DWORD idx,
                                REFGUID svc, REFIID riid, LPVOID *objs, DWORD *n)
{
    TestLookup *tl = (TestLookup *)self;
    (void)type; (void)idx;
    if (!objs || !n || *n < 1) return E_INVALIDARG;
    if (IsEqualGUID(svc, &kMR_VIDEO_MIXER_SERVICE) && tl->mixer) {
        HRESULT hr = IMFTransform_QueryInterface(tl->mixer, riid, objs);
        if (SUCCEEDED(hr)) *n = 1;
        return hr;
    }
    if (IsEqualGUID(svc, &kMR_VIDEO_RENDER_SERVICE) && IsEqualGUID(riid, &kIID_IMediaEventSink)) {
        objs[0] = &g_event_sink; *n = 1;
        return S_OK;
    }
    *n = 0;
    return MF_E_UNSUPPORTED_SERVICE;
}
static IMFTopologyServiceLookupVtbl g_tl_vtbl = { tl_qi, tl_addref, tl_release, tl_lookup };

/* ---- Test 1 & 2 & 3 & 4: EVR NV12 pipeline, lavapipe teardown, mixer/presenter/allocator edge cases ---- */
static void test_evr_nv12_and_edges(void)
{
    HMODULE hevr = LoadLibraryW(L"evr.dll");
    HMODULE hdxva2 = LoadLibraryW(L"dxva2.dll");
    HMODULE hmfplat = LoadLibraryW(L"mfplat.dll");
    CHECK(hevr && hdxva2 && hmfplat, "LoadLibrary evr/dxva2/mfplat");
    if (!hevr || !hdxva2 || !hmfplat) return;

    typedef HRESULT (WINAPI *fn_create_mixer)(IUnknown *, REFIID, REFIID, void **);
    typedef HRESULT (WINAPI *fn_create_pres)(IUnknown *, REFIID, REFIID, void **);
    typedef HRESULT (WINAPI *fn_sample_surf)(IUnknown *, IMFSample **);
    typedef HRESULT (WINAPI *fn_alloc)(REFIID, void **);
    typedef HRESULT (WINAPI *fn_alloc_ex)(REFIID, void **);
    typedef HRESULT (WINAPI *fn_dm9)(UINT *, IDirect3DDeviceManager9 **);

    fn_create_mixer pCreateMixer = (fn_create_mixer)GetProcAddress(hevr, "MFCreateVideoMixer");
    fn_create_pres  pCreatePres  = (fn_create_pres)GetProcAddress(hevr, "MFCreateVideoPresenter");
    fn_sample_surf  pSampleSurf  = (fn_sample_surf)GetProcAddress(hevr, "MFCreateVideoSampleFromSurface");
    fn_alloc        pAlloc       = (fn_alloc)GetProcAddress(hevr, "MFCreateVideoSampleAllocator");
    fn_alloc_ex     pAllocEx     = (fn_alloc_ex)GetProcAddress(hmfplat, "MFCreateVideoSampleAllocatorEx");
    fn_dm9          pCreateDM9   = (fn_dm9)GetProcAddress(hdxva2, "DXVA2CreateDirect3DDeviceManager9");
    CHECK(pCreateMixer && pCreatePres && pSampleSurf && pAlloc && pAllocEx && pCreateDM9, "EVR/DXVA2 exports");
    if (!pCreateMixer || !pCreatePres || !pSampleSurf || !pAlloc || !pAllocEx || !pCreateDM9) return;

    /* 1. Mixer pre-D3D-manager & edge checks */
    IMFTransform *mixer = NULL;
    IMFVideoPresenter *pres = NULL;
    CHECK(pCreateMixer(NULL, &kIID_IDirect3DDevice9, &IID_IMFTransform, (void **)&mixer) == S_OK && mixer, "CreateMixer");
    CHECK(pCreatePres(NULL, &kIID_IDirect3DDevice9, &IID_IMFVideoPresenter, (void **)&pres) == S_OK && pres, "CreatePres");
    if (!mixer || !pres) return;

    IMFMediaType *mt = NULL;
    IMFAttributes *out_attr = (IMFAttributes *)(uintptr_t)0xdeadbeef;
    CHECK(IMFTransform_GetInputAvailableType(mixer, 0, 0, &mt) == E_NOTIMPL && mt == NULL, "Mixer GetInputAvailableType E_NOTIMPL");
    CHECK(IMFTransform_GetOutputStreamAttributes(mixer, 0, &out_attr) == E_NOTIMPL && out_attr == (IMFAttributes *)(uintptr_t)0xdeadbeef,
          "Mixer GetOutputStreamAttributes E_NOTIMPL, the pointer untouched");
    CHECK(IMFTransform_DeleteInputStream(mixer, 0) == MF_E_INVALIDSTREAMNUMBER, "DeleteInputStream(0) == MF_E_INVALIDSTREAMNUMBER");

    /* Stream Z-order edge: non-zero stream -> z=0 returns MF_E_INVALIDREQUEST */
    DWORD s1 = 1;
    CHECK(IMFTransform_AddInputStreams(mixer, 1, &s1) == S_OK, "AddInputStreams(1)");
    IMFVideoMixerControl *mc = NULL;
    CHECK(IMFTransform_QueryInterface(mixer, &kIID_IMFVideoMixerControl, (void **)&mc) == S_OK && mc, "QI IMFVideoMixerControl");
    if (mc) {
        CHECK(IMFVideoMixerControl_SetStreamZOrder(mc, 1, 0) == MF_E_INVALIDREQUEST, "SetStreamZOrder(1, 0) == MF_E_INVALIDREQUEST");
        IMFVideoMixerControl_Release(mc);
    }
    CHECK(IMFTransform_DeleteInputStream(mixer, 1) == S_OK, "DeleteInputStream(1)");

    /* SetInputType before D3D manager -> MF_E_NOT_INITIALIZED; NULL+0 -> S_OK; NULL+TEST_ONLY -> E_INVALIDARG */
    IMFMediaType *nv12_mt = NULL;
    CHECK(MFCreateMediaType(&nv12_mt) == S_OK, "MFCreateMediaType");
    IMFMediaType_SetGUID(nv12_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(nv12_mt, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
    CHECK(IMFTransform_SetInputType(mixer, 0, nv12_mt, 0) == MF_E_NOT_INITIALIZED, "SetInputType pre-DM == MF_E_NOT_INITIALIZED");
    CHECK(IMFTransform_SetInputType(mixer, 0, nv12_mt, MFT_SET_TYPE_TEST_ONLY) == MF_E_NOT_INITIALIZED, "SetInputType TEST_ONLY pre-DM == MF_E_NOT_INITIALIZED");
    CHECK(IMFTransform_SetInputType(mixer, 0, NULL, 0) == S_OK, "SetInputType(NULL, 0) == S_OK");
    CHECK(IMFTransform_SetInputType(mixer, 0, NULL, MFT_SET_TYPE_TEST_ONLY) == E_INVALIDARG, "SetInputType(NULL, TEST_ONLY) == E_INVALIDARG");

    /* Uninitialized DM9 -> DXVA2_E_NOT_INITIALIZED */
    UINT tok = 0;
    IDirect3DDeviceManager9 *uninit_dm = NULL;
    CHECK(pCreateDM9(&tok, &uninit_dm) == S_OK && uninit_dm, "DXVA2CreateDirect3DDeviceManager9");
    if (uninit_dm) {
        CHECK(IMFTransform_ProcessMessage(mixer, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)uninit_dm) == S_OK, "Set uninit DM");
        CHECK(IMFTransform_SetInputType(mixer, 0, nv12_mt, 0) == DXVA2_E_NOT_INITIALIZED, "SetInputType uninit DM == DXVA2_E_NOT_INITIALIZED");
        IDirect3DDeviceManager9_Release(uninit_dm);
    }

    /* Connect presenter & get its initialized D3D9 device manager */
    TestLookup lookup = { { &g_tl_vtbl }, 1, mixer };
    IMFTopologyServiceLookupClient *tlc = NULL;
    CHECK(IMFVideoPresenter_QueryInterface(pres, &kIID_IMFTopoSvcLookupClient, (void **)&tlc) == S_OK && tlc, "QI TopoSvcLookupClient");
    if (tlc) {
        CHECK(IMFTopologyServiceLookupClient_InitServicePointers(tlc, &lookup.iface) == S_OK, "InitServicePointers");
    }

    IMFGetService *pgs = NULL;
    IDirect3DDeviceManager9 *dm9 = NULL;
    CHECK(IMFVideoPresenter_QueryInterface(pres, &IID_IMFGetService, (void **)&pgs) == S_OK && pgs, "Pres QI IMFGetService");
    if (pgs) {
        CHECK(IMFGetService_GetService(pgs, &kMR_VIDEO_ACCEL_SERVICE, &kIID_IDirect3DDeviceMgr9, (void **)&dm9) == S_OK && dm9, "Pres GetService DM9");
    }
    CHECK(dm9 != NULL, "Have presenter DM9");
    if (dm9) {
        CHECK(IMFTransform_ProcessMessage(mixer, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)dm9) == S_OK, "Set valid DM9");

        /* Incomplete type (no frame size) -> MF_E_INVALIDMEDIATYPE */
        CHECK(IMFTransform_SetInputType(mixer, 0, nv12_mt, 0) == MF_E_INVALIDMEDIATYPE, "SetInputType missing frame size");
        IMFMediaType_SetUINT64(nv12_mt, &MF_MT_FRAME_SIZE, ((UINT64)96 << 32) | 96);
        /* Missing ALL_SAMPLES_INDEPENDENT -> MF_E_INVALIDMEDIATYPE */
        CHECK(IMFTransform_SetInputType(mixer, 0, nv12_mt, 0) == MF_E_INVALIDMEDIATYPE, "SetInputType missing ALL_SAMPLES_INDEPENDENT");
        IMFMediaType_SetUINT32(nv12_mt, &MF_MT_ALL_SAMPLES_INDEPENDENT, TRUE);
        CHECK(IMFTransform_SetInputType(mixer, 0, nv12_mt, 0) == S_OK, "SetInputType NV12 96x96");

        IMFMediaType *rgb_mt = NULL;
        CHECK(MFCreateMediaType(&rgb_mt) == S_OK, "Create RGB32 type");
        IMFMediaType_SetGUID(rgb_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(rgb_mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
        IMFMediaType_SetUINT64(rgb_mt, &MF_MT_FRAME_SIZE, ((UINT64)96 << 32) | 96);
        IMFMediaType_SetUINT32(rgb_mt, &MF_MT_ALL_SAMPLES_INDEPENDENT, TRUE);
        CHECK(IMFTransform_SetOutputType(mixer, 0, rgb_mt, 0) == S_OK, "SetOutputType RGB32 96x96");
        IMFMediaType_Release(rgb_mt);

        /* Presenter native video size GCD aspect ratio (96x96 -> 1x1, 640x480 -> 4x3) */
        CHECK(IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_INVALIDATEMEDIATYPE, 0) == S_OK, "INVALIDATEMEDIATYPE");
        IMFVideoDisplayControl *dc = NULL;
        if (pgs && SUCCEEDED(IMFGetService_GetService(pgs, &kMR_VIDEO_RENDER_SERVICE, &kIID_IMFVideoDisplayControl, (void **)&dc)) && dc) {
            SIZE nat = {0}, ar = {0};
            DWORD ar_mode = 0;
            CHECK(IMFVideoDisplayControl_GetAspectRatioMode(dc, &ar_mode) == S_OK && ar_mode == 3, "AR mode default == 3 (got %lu)", (unsigned long)ar_mode);
            CHECK(IMFVideoDisplayControl_GetNativeVideoSize(dc, &nat, &ar) == S_OK && nat.cx == 96 && nat.cy == 96 && ar.cx == 1 && ar.cy == 1,
                  "Native size 96x96 -> AR 1x1 (got %ldx%ld, %ldx%ld)", nat.cx, nat.cy, ar.cx, ar.cy);

            /* Switch to 640x480 and check 4x3 GCD */
            IMFMediaType_SetUINT64(nv12_mt, &MF_MT_FRAME_SIZE, ((UINT64)640 << 32) | 480);
            CHECK(IMFTransform_SetInputType(mixer, 0, nv12_mt, 0) == S_OK, "SetInputType 640x480");
            CHECK(IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_INVALIDATEMEDIATYPE, 0) == S_OK, "INVALIDATEMEDIATYPE 640x480");
            CHECK(IMFVideoDisplayControl_GetNativeVideoSize(dc, &nat, &ar) == S_OK && nat.cx == 640 && nat.cy == 480 && ar.cx == 4 && ar.cy == 3,
                  "Native size 640x480 -> AR 4x3 (got %ldx%ld, %ldx%ld)", nat.cx, nat.cy, ar.cx, ar.cy);

            /* Restore 96x96 for NV12 render + lavapipe crash regression */
            IMFMediaType_SetUINT64(nv12_mt, &MF_MT_FRAME_SIZE, ((UINT64)96 << 32) | 96);
            CHECK(IMFTransform_SetInputType(mixer, 0, nv12_mt, 0) == S_OK, "Restore NV12 96x96");
            CHECK(IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_INVALIDATEMEDIATYPE, 0) == S_OK, "Restore INVALIDATEMEDIATYPE");
            CHECK(IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_BEGINSTREAMING, 0) == S_OK, "BEGINSTREAMING");

            /* Create D3D9 NV12 offscreen surface, fill solid Y=235,U=128,V=128 (white), feed to mixer+presenter */
            HANDLE hdev = NULL;
            IDirect3DDevice9 *dev9 = NULL;
            CHECK(IDirect3DDeviceManager9_OpenDeviceHandle(dm9, &hdev) == S_OK && hdev, "OpenDeviceHandle");
            if (hdev && SUCCEEDED(IDirect3DDeviceManager9_LockDevice(dm9, hdev, &dev9, TRUE)) && dev9) {
                IDirect3DSurface9 *surf = NULL;
                HRESULT shr = IDirect3DDevice9_CreateOffscreenPlainSurface(dev9, 96, 96, MAKEFOURCC('N','V','1','2'), D3DPOOL_DEFAULT, &surf, NULL);
                CHECK(shr == S_OK && surf, "CreateOffscreenPlainSurface NV12 hr=0x%08lx", (unsigned long)shr);
                if (surf) {
                    D3DLOCKED_RECT lr = {0};
                    CHECK(IDirect3DSurface9_LockRect(surf, &lr, NULL, 0) == S_OK && lr.pBits && lr.Pitch >= 96, "NV12 LockRect");
                    if (lr.pBits && lr.Pitch >= 96) {
                        for (int y = 0; y < 96; y++) memset((BYTE *)lr.pBits + y * lr.Pitch, 235, 96);
                        for (int y = 0; y < 48; y++) memset((BYTE *)lr.pBits + (96 + y) * lr.Pitch, 128, 96);
                        CHECK(IDirect3DSurface9_UnlockRect(surf) == S_OK, "NV12 UnlockRect");
                    }

                    /* Test MFCreateVideoSampleFromSurface + IMFDesiredSample + VideoSurfaceBuffer */
                    IMFSample *samp = NULL;
                    CHECK(pSampleSurf((IUnknown *)surf, &samp) == S_OK && samp, "MFCreateVideoSampleFromSurface");
                    if (samp) {
                        IMFDesiredSample *des = NULL;
                        CHECK(IMFSample_QueryInterface(samp, &kIID_IMFDesiredSample, (void **)&des) == S_OK && des, "QI IMFDesiredSample");
                        if (des) {
                            LONGLONG dt = 0, dd = 0;
                            CHECK(IMFDesiredSample_GetDesiredSampleTimeAndDuration(des, &dt, &dd) == MF_E_NOT_AVAILABLE, "DesiredSample unset == MF_E_NOT_AVAILABLE");
                            IMFDesiredSample_SetDesiredSampleTimeAndDuration(des, 100, 200);
                            CHECK(IMFDesiredSample_GetDesiredSampleTimeAndDuration(des, &dt, &dd) == S_OK && dt == 100 && dd == 200, "DesiredSample get");
                            IMFSample_SetSampleTime(samp, 555);
                            IMFSample_SetSampleFlags(samp, 7);
                            IMFDesiredSample_Clear(des);
                            CHECK(IMFDesiredSample_GetDesiredSampleTimeAndDuration(des, &dt, &dd) == MF_E_NOT_AVAILABLE, "DesiredSample after Clear == MF_E_NOT_AVAILABLE");
                            LONGLONG st = 0;
                            DWORD sf = 99;
                            CHECK(IMFSample_GetSampleTime(samp, &st) == MF_E_NO_SAMPLE_TIMESTAMP, "Clear cleared sample time");
                            CHECK(IMFSample_GetSampleFlags(samp, &sf) == S_OK && sf == 0, "Clear cleared sample flags");
                            IMFDesiredSample_Release(des);
                        }
                        IMFMediaBuffer *c = NULL;
                        CHECK(IMFSample_ConvertToContiguousBuffer(samp, &c) == E_NOTIMPL, "SurfaceSample ConvertToContiguousBuffer == E_NOTIMPL");
                        IMFMediaBuffer *mb = NULL;
                        CHECK(IMFSample_GetBufferByIndex(samp, 0, &mb) == S_OK && mb, "SurfaceSample GetBufferByIndex");
                        if (mb) {
                            BYTE *p = NULL; DWORD mx = 0, cur = 0;
                            CHECK(IMFMediaBuffer_Lock(mb, &p, &mx, &cur) == E_NOTIMPL, "VideoSurfaceBuffer Lock == E_NOTIMPL");
                            CHECK(IMFMediaBuffer_Unlock(mb) == E_NOTIMPL, "VideoSurfaceBuffer Unlock == E_NOTIMPL");
                            CHECK(IMFMediaBuffer_GetMaxLength(mb, &mx) == E_NOTIMPL, "VideoSurfaceBuffer GetMaxLength == E_NOTIMPL");
                            CHECK(IMFMediaBuffer_SetCurrentLength(mb, 1234) == S_OK, "VideoSurfaceBuffer SetCurrentLength");
                            CHECK(IMFMediaBuffer_GetCurrentLength(mb, &cur) == S_OK && cur == 1234, "VideoSurfaceBuffer GetCurrentLength == 1234");
                            IMFGetService *bgs = NULL;
                            IDirect3DSurface9 *got_surf = NULL;
                            CHECK(IMFMediaBuffer_QueryInterface(mb, &IID_IMFGetService, (void **)&bgs) == S_OK && bgs, "VideoSurfaceBuffer QI IMFGetService");
                            if (bgs) {
                                CHECK(IMFGetService_GetService(bgs, &kMR_BUFFER_SERVICE, &kIID_IDirect3DSurface9, (void **)&got_surf) == S_OK && got_surf == surf,
                                      "VideoSurfaceBuffer MR_BUFFER_SERVICE returns exact surface");
                                if (got_surf) IDirect3DSurface9_Release(got_surf);
                                IMFGetService_Release(bgs);
                            }
                            IMFMediaBuffer_Release(mb);
                        }

                        /* Feed NV12 surface sample through EVR mixer -> presenter (triggers lavapipe NV12 upload/readback) */
                        CHECK(IMFTransform_ProcessInput(mixer, 0, samp, 0) == S_OK, "Mixer ProcessInput NV12");
                        CHECK(IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_PROCESSINPUTNOTIFY, 0) == S_OK, "Presenter PROCESSINPUTNOTIFY NV12");

                        BITMAPINFOHEADER bih = {0};
                        bih.biSize = sizeof(bih);
                        BYTE *dib = NULL;
                        DWORD dib_sz = 0;
                        LONGLONG ts = 0;
                        CHECK(IMFVideoDisplayControl_GetCurrentImage(dc, &bih, &dib, &dib_sz, &ts) == S_OK && dib && dib_sz == 96 * 96 * 4,
                              "GetCurrentImage NV12->RGB32 96x96");
                        if (dib) {
                            /* Y=235, U=128, V=128 -> near-white RGB (~255,255,255) */
                            CHECK(dib[0] >= 240 && dib[1] >= 240 && dib[2] >= 240,
                                  "NV12->RGB32 pixel white (%u,%u,%u)", dib[0], dib[1], dib[2]);
                            CoTaskMemFree(dib);
                        }
                        IMFSample_Release(samp);
                    }
                    IDirect3DSurface9_Release(surf);
                }
                IDirect3DDevice9_Release(dev9);
                IDirect3DDeviceManager9_UnlockDevice(dm9, hdev, FALSE);
                IDirect3DDeviceManager9_CloseDeviceHandle(dm9, hdev);
            }

            /* Fix 4 regression: EvrVideoMixer::ProcessOutput odd-width NV12 tight pitch + unmapped pBits probe */
            {
                init_fs9_vtbl();
                /* (a) Odd-width 95x96 NV12 with tight Pitch=95 (< aligned 96) -> safely skipped, no OOB read */
                BYTE *tight_nv12 = (BYTE *)calloc(1, 95 * 144);
                CHECK(tight_nv12 != NULL, "Alloc tight 95x96 NV12");
                if (tight_nv12) {
                    FakeSurface9 odd_surf;
                    memset(&odd_surf, 0, sizeof(odd_surf));
                    odd_surf.iface.lpVtbl = &g_fs9_vtbl;
                    odd_surf.refs = 1;
                    odd_surf.desc.Format = MAKEFOURCC('N','V','1','2');
                    odd_surf.desc.Width = 95;
                    odd_surf.desc.Height = 96;
                    odd_surf.bits = tight_nv12;
                    odd_surf.pitch = 95;

                    IMFSample *in_s = NULL, *out_s = NULL;
                    IMFMediaBuffer *out_mb = NULL;
                    CHECK(pSampleSurf((IUnknown *)&odd_surf.iface, &in_s) == S_OK && in_s, "Odd NV12 FakeSurface sample");
                    CHECK(MFCreateSample(&out_s) == S_OK && MFCreateMemoryBuffer(96 * 96 * 4, &out_mb) == S_OK, "Create output RGB32 sample");
                    if (in_s && out_s && out_mb) {
                        IMFSample_AddBuffer(out_s, out_mb);
                        IMFMediaBuffer_SetCurrentLength(out_mb, 0);
                        MFT_OUTPUT_DATA_BUFFER odb = { 0, out_s, 0, NULL };
                        DWORD st = 0;
                        CHECK(IMFTransform_ProcessInput(mixer, 0, in_s, 0) == S_OK, "Mixer ProcessInput odd NV12");
                        CHECK(IMFTransform_ProcessOutput(mixer, 0, 1, &odb, &st) == S_OK, "Mixer ProcessOutput odd NV12 safe");
                        DWORD cur_len = 999;
                        CHECK(IMFMediaBuffer_GetCurrentLength(out_mb, &cur_len) == S_OK && cur_len == 0,
                              "Odd NV12 tight pitch skipped cleanly (len=%lu)", (unsigned long)cur_len);

                        /* (b) Unmapped input pBits (0x1000) -> probed safely via tt_mem_readable, no crash */
                        FakeSurface9 bad_in;
                        memset(&bad_in, 0, sizeof(bad_in));
                        bad_in.iface.lpVtbl = &g_fs9_vtbl;
                        bad_in.refs = 1;
                        bad_in.desc.Format = MAKEFOURCC('N','V','1','2');
                        bad_in.desc.Width = 96;
                        bad_in.desc.Height = 96;
                        bad_in.bits = (void *)(uintptr_t)0x1000;
                        bad_in.pitch = 96;
                        IMFSample *bad_in_s = NULL;
                        if (SUCCEEDED(pSampleSurf((IUnknown *)&bad_in.iface, &bad_in_s)) && bad_in_s) {
                            IMFMediaBuffer_SetCurrentLength(out_mb, 0);
                            CHECK(IMFTransform_ProcessInput(mixer, 0, bad_in_s, 0) == S_OK, "Mixer ProcessInput bad pBits");
                            CHECK(IMFTransform_ProcessOutput(mixer, 0, 1, &odb, &st) == S_OK, "Mixer ProcessOutput bad pBits no crash");
                            cur_len = 999;
                            CHECK(IMFMediaBuffer_GetCurrentLength(out_mb, &cur_len) == S_OK && cur_len == 0,
                                  "Bad pBits input skipped cleanly (len=%lu)", (unsigned long)cur_len);
                            IMFSample_Release(bad_in_s);
                        }

                        /* (c) Unmapped output pBits (0x1000) on black-fill desired sample path -> probed safely via tt_mem_writable */
                        FakeSurface9 bad_out;
                        memset(&bad_out, 0, sizeof(bad_out));
                        bad_out.iface.lpVtbl = &g_fs9_vtbl;
                        bad_out.refs = 1;
                        bad_out.desc.Format = D3DFMT_X8R8G8B8;
                        bad_out.desc.Width = 96;
                        bad_out.desc.Height = 96;
                        bad_out.bits = (void *)(uintptr_t)0x1000;
                        bad_out.pitch = 96 * 4;
                        IMFSample *bad_out_s = NULL;
                        if (SUCCEEDED(pSampleSurf((IUnknown *)&bad_out.iface, &bad_out_s)) && bad_out_s) {
                            IMFDesiredSample *des = NULL;
                            if (SUCCEEDED(IMFSample_QueryInterface(bad_out_s, &kIID_IMFDesiredSample, (void **)&des)) && des) {
                                IMFDesiredSample_SetDesiredSampleTimeAndDuration(des, 0, 1000);
                                IMFDesiredSample_Release(des);
                            }
                            MFT_OUTPUT_DATA_BUFFER odb2 = { 0, bad_out_s, 0, NULL };
                            DWORD st2 = 0;
                            CHECK(IMFTransform_ProcessOutput(mixer, 0, 1, &odb2, &st2) == S_OK,
                                  "Mixer black-fill ProcessOutput bad output pBits no crash");
                            IMFSample_Release(bad_out_s);
                        }
                    }
                    if (out_mb) IMFMediaBuffer_Release(out_mb);
                    if (out_s) IMFSample_Release(out_s);
                    if (in_s) IMFSample_Release(in_s);
                    free(tight_nv12);
                }
            }

            /* EVR D3D9 VideoSampleAllocator */
            IMFVideoSampleAllocator *alloc = NULL;
            IMFVideoSampleAllocator *alloc_ex = NULL;
            CHECK(pAlloc(&kIID_IMFVideoSampleAlloc, (void **)&alloc) == S_OK && alloc, "MFCreateVideoSampleAllocator");
            CHECK(pAllocEx(&kIID_IMFVideoSampleAlloc, (void **)&alloc_ex) == S_OK && alloc_ex, "MFCreateVideoSampleAllocatorEx");
            if (alloc) {
                CHECK(IMFVideoSampleAllocator_SetDirectXManager(alloc, (IUnknown *)dm9) == S_OK, "Alloc SetDirectXManager(DM9)");
                IMFVideoSampleAllocatorCallback *cb = NULL;
                CHECK(IMFVideoSampleAllocator_QueryInterface(alloc, &kIID_IMFVideoSampleAllocCB, (void **)&cb) == S_OK && cb, "Alloc QI Callback");
                if (cb) {
                    CHECK(IMFVideoSampleAllocatorCallback_GetFreeSampleCount(cb, NULL) == S_OK, "Non-Ex GetFreeSampleCount(NULL) == S_OK");
                    IMFVideoSampleAllocatorCallback_Release(cb);
                }
                IMFVideoSampleAllocator_Release(alloc);
            }
            if (alloc_ex) {
                IMFVideoSampleAllocatorCallback *cb = NULL;
                if (SUCCEEDED(IMFVideoSampleAllocator_QueryInterface(alloc_ex, &kIID_IMFVideoSampleAllocCB, (void **)&cb)) && cb) {
                    CHECK(IMFVideoSampleAllocatorCallback_GetFreeSampleCount(cb, NULL) == E_POINTER, "Ex GetFreeSampleCount(NULL) == E_POINTER");
                    IMFVideoSampleAllocatorCallback_Release(cb);
                }
                IMFVideoSampleAllocator_Release(alloc_ex);
            }

            /* QualityAdvise & IQualProp */
            IUnknown *qa = NULL;
            if (SUCCEEDED(IMFVideoPresenter_QueryInterface(pres, &kIID_IMFQualityAdvise, (void **)&qa)) && qa) {
                typedef HRESULT (WINAPI *set_dw_fn)(void *, DWORD);
                void **vtbl = *(void ***)qa;
                CHECK(((set_dw_fn)vtbl[3])(qa, 1) == MF_E_NO_MORE_DROP_MODES, "SetDropMode(1) == MF_E_NO_MORE_DROP_MODES");
                CHECK(((set_dw_fn)vtbl[4])(qa, 1) == MF_E_NO_MORE_QUALITY_LEVELS, "SetQualityLevel(1) == MF_E_NO_MORE_QUALITY_LEVELS");
                IUnknown_Release(qa);
            }
            IUnknown *qp_unk = NULL;
            if (SUCCEEDED(IMFVideoPresenter_QueryInterface(pres, &kIID_IQualProp, (void **)&qp_unk)) && qp_unk) {
                typedef HRESULT (WINAPI *get_int_fn)(void *, int *);
                void **vtbl = *(void ***)qp_unk;
                int val = 0;
                CHECK(((get_int_fn)vtbl[4])(qp_unk, &val) == E_NOTIMPL, "IQualProp::get_FramesDrawn == E_NOTIMPL");
                IUnknown_Release(qp_unk);
            }

            CHECK(IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_ENDSTREAMING, 0) == S_OK, "ENDSTREAMING");

            /* ReleaseServicePointers -> shutdown state */
            if (tlc) {
                CHECK(IMFTopologyServiceLookupClient_ReleaseServicePointers(tlc) == S_OK, "ReleaseServicePointers");
                SIZE s2 = {0};
                CHECK(IMFVideoDisplayControl_GetNativeVideoSize(dc, &s2, NULL) == MF_E_SHUTDOWN, "Post-shutdown GetNativeVideoSize == MF_E_SHUTDOWN");
                CHECK(IMFVideoDisplayControl_RepaintVideo(dc) == MF_E_SHUTDOWN, "Post-shutdown RepaintVideo == MF_E_SHUTDOWN");
                CHECK(IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_INVALIDATEMEDIATYPE, 0) == MF_E_SHUTDOWN, "Post-shutdown INVALIDATEMEDIATYPE == MF_E_SHUTDOWN");
            }
            IMFVideoDisplayControl_Release(dc);
        }
        IDirect3DDeviceManager9_Release(dm9);
    }

    /* Fix 3 regression: second concurrent EVR presenter/D3D9 device stays functional across first device teardown */
    IMFTransform *mixer2 = NULL;
    IMFVideoPresenter *pres2 = NULL;
    CHECK(pCreateMixer(NULL, &kIID_IDirect3DDevice9, &IID_IMFTransform, (void **)&mixer2) == S_OK && mixer2, "CreateMixer2");
    CHECK(pCreatePres(NULL, &kIID_IDirect3DDevice9, &IID_IMFVideoPresenter, (void **)&pres2) == S_OK && pres2, "CreatePres2");
    TestLookup lookup2 = { { &g_tl_vtbl }, 1, mixer2 };
    IMFTopologyServiceLookupClient *tlc2 = NULL;
    IMFGetService *pgs2 = NULL;
    IDirect3DDeviceManager9 *dm9_2 = NULL;
    if (pres2 && mixer2) {
        if (SUCCEEDED(IMFVideoPresenter_QueryInterface(pres2, &kIID_IMFTopoSvcLookupClient, (void **)&tlc2)) && tlc2)
            CHECK(IMFTopologyServiceLookupClient_InitServicePointers(tlc2, &lookup2.iface) == S_OK, "InitServicePointers2");
        if (SUCCEEDED(IMFVideoPresenter_QueryInterface(pres2, &IID_IMFGetService, (void **)&pgs2)) && pgs2)
            CHECK(IMFGetService_GetService(pgs2, &kMR_VIDEO_ACCEL_SERVICE, &kIID_IDirect3DDeviceMgr9, (void **)&dm9_2) == S_OK && dm9_2, "Pres2 DM9");
    }

    if (pgs) IMFGetService_Release(pgs);
    if (tlc) IMFTopologyServiceLookupClient_Release(tlc);
    /* Releasing presenter 1 destroys D3D9 device 1 & triggers multiplanar_device_destroyed + vkDestroyPipeline drain */
    IMFTransform_Release(mixer);
    IMFVideoPresenter_Release(pres);
    CHECK(1, "EVR NV12 device 1 teardown completed without lavapipe crash");

    /* Now exercise NV12 upload/readback and teardown on device 2 after device 1 is gone */
    if (mixer2 && pres2 && dm9_2) {
        IMFTransform_ProcessMessage(mixer2, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)dm9_2);
        IMFTransform_SetInputType(mixer2, 0, nv12_mt, 0);
        IMFMediaType *rgb2 = NULL;
        if (SUCCEEDED(MFCreateMediaType(&rgb2)) && rgb2) {
            IMFMediaType_SetGUID(rgb2, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFMediaType_SetGUID(rgb2, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
            IMFMediaType_SetUINT64(rgb2, &MF_MT_FRAME_SIZE, ((UINT64)96 << 32) | 96);
            IMFMediaType_SetUINT32(rgb2, &MF_MT_ALL_SAMPLES_INDEPENDENT, TRUE);
            IMFTransform_SetOutputType(mixer2, 0, rgb2, 0);
            IMFMediaType_Release(rgb2);
        }
        IMFVideoPresenter_ProcessMessage(pres2, MFVP_MESSAGE_INVALIDATEMEDIATYPE, 0);
        IMFVideoPresenter_ProcessMessage(pres2, MFVP_MESSAGE_BEGINSTREAMING, 0);
        HANDLE hdev2 = NULL;
        IDirect3DDevice9 *dev9_2 = NULL;
        if (SUCCEEDED(IDirect3DDeviceManager9_OpenDeviceHandle(dm9_2, &hdev2)) && hdev2) {
            if (SUCCEEDED(IDirect3DDeviceManager9_LockDevice(dm9_2, hdev2, &dev9_2, TRUE)) && dev9_2) {
                IDirect3DSurface9 *s2 = NULL;
                if (SUCCEEDED(IDirect3DDevice9_CreateOffscreenPlainSurface(dev9_2, 96, 96, MAKEFOURCC('N','V','1','2'), D3DPOOL_DEFAULT, &s2, NULL)) && s2) {
                    D3DLOCKED_RECT lr2 = {0};
                    if (SUCCEEDED(IDirect3DSurface9_LockRect(s2, &lr2, NULL, 0)) && lr2.pBits && lr2.Pitch >= 96) {
                        for (int y = 0; y < 96; y++) memset((BYTE *)lr2.pBits + y * lr2.Pitch, 235, 96);
                        for (int y = 0; y < 48; y++) memset((BYTE *)lr2.pBits + (96 + y) * lr2.Pitch, 128, 96);
                        IDirect3DSurface9_UnlockRect(s2);
                    }
                    IMFSample *samp2 = NULL;
                    if (SUCCEEDED(pSampleSurf((IUnknown *)s2, &samp2)) && samp2) {
                        CHECK(IMFTransform_ProcessInput(mixer2, 0, samp2, 0) == S_OK, "Device2 ProcessInput NV12");
                        CHECK(IMFVideoPresenter_ProcessMessage(pres2, MFVP_MESSAGE_PROCESSINPUTNOTIFY, 0) == S_OK, "Device2 PROCESSINPUTNOTIFY NV12");
                        IMFSample_Release(samp2);
                    }
                    IDirect3DSurface9_Release(s2);
                }
                IDirect3DDevice9_Release(dev9_2);
                IDirect3DDeviceManager9_UnlockDevice(dm9_2, hdev2, FALSE);
            }
            IDirect3DDeviceManager9_CloseDeviceHandle(dm9_2, hdev2);
        }
        IMFVideoPresenter_ProcessMessage(pres2, MFVP_MESSAGE_ENDSTREAMING, 0);
        if (tlc2) IMFTopologyServiceLookupClient_ReleaseServicePointers(tlc2);
    }
    if (dm9_2) IDirect3DDeviceManager9_Release(dm9_2);
    if (pgs2) IMFGetService_Release(pgs2);
    if (tlc2) IMFTopologyServiceLookupClient_Release(tlc2);
    if (mixer2) IMFTransform_Release(mixer2);
    if (pres2) IMFVideoPresenter_Release(pres2);
    IMFMediaType_Release(nv12_mt);
    CHECK(1, "EVR NV12 device 2 render & teardown completed cleanly after device 1 destroy");
}

/* ---- Test 5, 6, 7: PresentationClock, MediaSession Close vs Shutdown, SampleGrabberSink, MPEG4MediaSink ---- */
typedef struct GrabberCB {
    IMFSampleGrabberSinkCallback iface;
    LONG refs;
    LONG shutdown_called;
} GrabberCB;

static HRESULT WINAPI gcb_qi(IMFSampleGrabberSinkCallback *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMFClockStateSink) ||
        IsEqualGUID(riid, &IID_IMFSampleGrabberSinkCallback)) {
        *out = s;
        IMFSampleGrabberSinkCallback_AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gcb_addref(IMFSampleGrabberSinkCallback *s) { return InterlockedIncrement(&((GrabberCB *)s)->refs); }
static ULONG WINAPI gcb_release(IMFSampleGrabberSinkCallback *s) { return InterlockedDecrement(&((GrabberCB *)s)->refs); }
static HRESULT WINAPI gcb_start(IMFSampleGrabberSinkCallback *s, MFTIME t, LONGLONG o) { (void)s;(void)t;(void)o; return S_OK; }
static HRESULT WINAPI gcb_stop(IMFSampleGrabberSinkCallback *s, MFTIME t) { (void)s;(void)t; return S_OK; }
static HRESULT WINAPI gcb_pause(IMFSampleGrabberSinkCallback *s, MFTIME t) { (void)s;(void)t; return S_OK; }
static HRESULT WINAPI gcb_restart(IMFSampleGrabberSinkCallback *s, MFTIME t) { (void)s;(void)t; return S_OK; }
static HRESULT WINAPI gcb_rate(IMFSampleGrabberSinkCallback *s, MFTIME t, float r) { (void)s;(void)t;(void)r; return S_OK; }
static HRESULT WINAPI gcb_setclk(IMFSampleGrabberSinkCallback *s, IMFPresentationClock *c) { (void)s;(void)c; return S_OK; }
static HRESULT WINAPI gcb_sample(IMFSampleGrabberSinkCallback *s, REFGUID m, DWORD f, LONGLONG t, LONGLONG d, const BYTE *b, DWORD sz) { (void)s;(void)m;(void)f;(void)t;(void)d;(void)b;(void)sz; return S_OK; }
static HRESULT WINAPI gcb_shutdown(IMFSampleGrabberSinkCallback *s) { InterlockedExchange(&((GrabberCB *)s)->shutdown_called, 1); return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl g_gcb_vtbl = {
    gcb_qi, gcb_addref, gcb_release, gcb_start, gcb_stop, gcb_pause, gcb_restart, gcb_rate,
    gcb_setclk, gcb_sample, gcb_shutdown
};

static void test_mf_clock_session_sinks(void)
{
    /* PresentationClock::Stop from INVALID -> STOPPED */
    IMFPresentationClock *clk = NULL;
    IMFPresentationTimeSource *ts = NULL;
    CHECK(MFCreatePresentationClock(&clk) == S_OK && clk, "MFCreatePresentationClock");
    CHECK(MFCreateSystemTimeSource(&ts) == S_OK && ts, "MFCreateSystemTimeSource");
    if (clk && ts) {
        CHECK(IMFPresentationClock_SetTimeSource(clk, ts) == S_OK, "SetTimeSource");
        MFCLOCK_STATE st = (MFCLOCK_STATE)99;
        CHECK(IMFPresentationClock_GetState(clk, 0, &st) == S_OK && st == MFCLOCK_STATE_INVALID, "Initial clock state INVALID");
        CHECK(IMFPresentationClock_Stop(clk) == S_OK, "Clock Stop from INVALID");
        CHECK(IMFPresentationClock_GetState(clk, 0, &st) == S_OK && st == MFCLOCK_STATE_STOPPED, "Clock state after Stop == STOPPED (got %d)", (int)st);
        IMFPresentationTimeSource_Release(ts);
        IMFPresentationClock_Release(clk);
    }

    /* MediaSession::GetService unknown vs known service */
    IMFMediaSession *sess = NULL;
    CHECK(MFCreateMediaSession(NULL, &sess) == S_OK && sess, "MFCreateMediaSession");
    if (sess) {
        IMFGetService *sgs = NULL;
        CHECK(IMFMediaSession_QueryInterface(sess, &IID_IMFGetService, (void **)&sgs) == S_OK && sgs, "Session QI IMFGetService");
        if (sgs) {
            void *p = (void *)(uintptr_t)0xdeadbeef;
            CHECK(IMFGetService_GetService(sgs, &kUnknownServiceGuid, &IID_IUnknown, &p) == E_NOINTERFACE && p == NULL,
                  "Session GetService unknown GUID == E_NOINTERFACE");
            p = (void *)(uintptr_t)0xdeadbeef;
            CHECK(IMFGetService_GetService(sgs, &kMR_VIDEO_RENDER_SERVICE, &IID_IUnknown, &p) == MF_E_UNSUPPORTED_SERVICE && p == NULL,
                  "Session GetService known MR_VIDEO_RENDER_SERVICE == MF_E_UNSUPPORTED_SERVICE");
            IMFGetService_Release(sgs);
        }
        CHECK(IMFMediaSession_Close(sess) == S_OK, "Session Close");
        CHECK(IMFMediaSession_Shutdown(sess) == S_OK, "Session Shutdown");
        IMFMediaSession_Release(sess);
    }

    /* MediaSession::Close vs Shutdown with real topology + sample grabber sink:
     * Close() must NOT call sink Shutdown(); Shutdown() MUST call sink Shutdown(). */
    {
        WCHAR tmp_dir[MAX_PATH] = {0}, wav_path[MAX_PATH] = {0};
        DWORD dlen = GetTempPathW(MAX_PATH, tmp_dir);
        CHECK(dlen > 0 && dlen < MAX_PATH - 32, "GetTempPathW");
        if (dlen > 0 && dlen < MAX_PATH - 32) {
            swprintf(wav_path, MAX_PATH, L"%ls\\titania_p2_close_test_%lu.wav", tmp_dir, (unsigned long)GetCurrentProcessId());
            HANDLE hf = CreateFileW(wav_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "Create temp WAV");
            if (hf != INVALID_HANDLE_VALUE) {
                /* 44-byte RIFF/WAVE PCM 1ch 8000Hz 16-bit + 1600 bytes silence (0.1s) */
                const uint32_t data_sz = 1600, riff_sz = 36 + data_sz;
                BYTE hdr[44] = {
                    'R','I','F','F', 0,0,0,0, 'W','A','V','E',
                    'f','m','t',' ', 16,0,0,0, 1,0, 1,0,
                    0x40,0x1f,0,0, 0x80,0x3e,0,0, 2,0, 16,0,
                    'd','a','t','a', 0,0,0,0
                };
                memcpy(hdr + 4, &riff_sz, 4);
                memcpy(hdr + 40, &data_sz, 4);
                BYTE pcm[1600];
                memset(pcm, 0, sizeof(pcm));
                DWORD wr = 0;
                WriteFile(hf, hdr, sizeof(hdr), &wr, NULL);
                WriteFile(hf, pcm, sizeof(pcm), &wr, NULL);
                CloseHandle(hf);

                IMFSourceResolver *sres = NULL;
                IMFMediaSource *src = NULL;
                MF_OBJECT_TYPE ot = MF_OBJECT_INVALID;
                if (SUCCEEDED(MFCreateSourceResolver(&sres)) && sres) {
                    IUnknown *u = NULL;
                    HRESULT rhr = IMFSourceResolver_CreateObjectFromURL(sres, wav_path, MF_RESOLUTION_MEDIASOURCE, NULL, &ot, &u);
                    CHECK(rhr == S_OK && ot == MF_OBJECT_MEDIASOURCE && u != NULL, "Resolve temp WAV source (hr=0x%08lx)", (unsigned long)rhr);
                    if (u) {
                        IUnknown_QueryInterface(u, &IID_IMFMediaSource, (void **)&src);
                        IUnknown_Release(u);
                    }
                    IMFSourceResolver_Release(sres);
                }

                if (src) {
                    IMFPresentationDescriptor *pd = NULL;
                    IMFStreamDescriptor *sd = NULL;
                    BOOL sel = FALSE;
                    IMFMediaSession *tsess = NULL;
                    IMFTopology *topo = NULL;
                    IMFTopologyNode *src_node = NULL, *out_node = NULL;
                    IMFMediaType *amt_g = NULL;
                    IMFActivate *gact2 = NULL;
                    GrabberCB cb2 = { { &g_gcb_vtbl }, 1, 0 };

                    if (SUCCEEDED(MFCreateMediaSession(NULL, &tsess)) &&
                        SUCCEEDED(IMFMediaSource_CreatePresentationDescriptor(src, &pd)) &&
                        SUCCEEDED(IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 0, &sel, &sd)) &&
                        SUCCEEDED(MFCreateTopology(&topo)) &&
                        SUCCEEDED(MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &src_node)) &&
                        SUCCEEDED(MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &out_node)) &&
                        SUCCEEDED(MFCreateMediaType(&amt_g))) {
                        IMFMediaType_SetGUID(amt_g, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
                        IMFMediaType_SetGUID(amt_g, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
                        if (SUCCEEDED(MFCreateSampleGrabberSinkActivate(amt_g, &cb2.iface, &gact2)) && gact2) {
                            IMFTopologyNode_SetUnknown(src_node, &MF_TOPONODE_SOURCE, (IUnknown *)src);
                            IMFTopologyNode_SetUnknown(src_node, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
                            IMFTopologyNode_SetUnknown(src_node, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
                            IMFTopologyNode_SetObject(out_node, (IUnknown *)gact2);
                            IMFTopology_AddNode(topo, src_node);
                            IMFTopology_AddNode(topo, out_node);
                            IMFTopologyNode_ConnectOutput(src_node, 0, out_node, 0);

                            CHECK(IMFMediaSession_SetTopology(tsess, 0, topo) == S_OK, "Topo SetTopology");
                            BOOL got_ready = FALSE, got_closed = FALSE;
                            for (int i = 0; i < 16 && !got_ready; i++) {
                                IMFMediaEvent *ev = NULL;
                                if (FAILED(IMFMediaSession_GetEvent(tsess, 0, &ev)) || !ev) break;
                                MediaEventType met = 0;
                                IMFMediaEvent_GetType(ev, &met);
                                if (met == MESessionTopologyStatus) {
                                    UINT32 st = 0;
                                    if (SUCCEEDED(IMFMediaEvent_GetUINT32(ev, &MF_EVENT_TOPOLOGY_STATUS, &st)) && st == MF_TOPOSTATUS_READY)
                                        got_ready = TRUE;
                                }
                                IMFMediaEvent_Release(ev);
                            }
                            CHECK(got_ready, "Topo reached MF_TOPOSTATUS_READY");

                            CHECK(IMFMediaSession_Close(tsess) == S_OK, "Topo Session Close");
                            for (int i = 0; i < 16 && !got_closed; i++) {
                                IMFMediaEvent *ev = NULL;
                                if (FAILED(IMFMediaSession_GetEvent(tsess, 0, &ev)) || !ev) break;
                                MediaEventType met = 0;
                                IMFMediaEvent_GetType(ev, &met);
                                if (met == MESessionClosed) got_closed = TRUE;
                                IMFMediaEvent_Release(ev);
                            }
                            CHECK(got_closed, "Topo Session emitted MESessionClosed");
                            CHECK(cb2.shutdown_called == 0, "Session Close() did NOT call sink Shutdown()");

                            CHECK(IMFMediaSession_Shutdown(tsess) == S_OK, "Topo Session Shutdown");
                            CHECK(cb2.shutdown_called == 1, "Session Shutdown() called sink Shutdown()");
                            IMFActivate_Release(gact2);
                        }
                    }
                    if (amt_g) IMFMediaType_Release(amt_g);
                    if (out_node) IMFTopologyNode_Release(out_node);
                    if (src_node) IMFTopologyNode_Release(src_node);
                    if (topo) IMFTopology_Release(topo);
                    if (sd) IMFStreamDescriptor_Release(sd);
                    if (pd) IMFPresentationDescriptor_Release(pd);
                    if (tsess) IMFMediaSession_Release(tsess);
                    IMFMediaSource_Shutdown(src);
                    IMFMediaSource_Release(src);
                }
                DeleteFileW(wav_path);
            }
        }
    }

    /* SampleGrabberSink: GetMediaTypeHandler preserves out-param on MF_E_STREAMSINK_REMOVED */
    GrabberCB cb = { { &g_gcb_vtbl }, 1, 0 };
    IMFMediaType *gmt = NULL;
    IMFActivate *gact = NULL;
    IMFMediaSink *gsink = NULL;
    IMFStreamSink *gstr = NULL;
    CHECK(MFCreateMediaType(&gmt) == S_OK, "Create grabber MT");
    IMFMediaType_SetGUID(gmt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(gmt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    CHECK(MFCreateSampleGrabberSinkActivate(gmt, &cb.iface, &gact) == S_OK && gact, "MFCreateSampleGrabberSinkActivate");
    if (gact) {
        CHECK(IMFActivate_ActivateObject(gact, &IID_IMFMediaSink, (void **)&gsink) == S_OK && gsink, "Activate grabber sink");
        if (gsink) {
            CHECK(IMFMediaSink_GetStreamSinkByIndex(gsink, 0, &gstr) == S_OK && gstr, "Grabber GetStreamSinkByIndex");
            CHECK(IMFMediaSink_Shutdown(gsink) == S_OK, "Grabber Shutdown");
            CHECK(cb.shutdown_called == 1, "Grabber callback OnShutdown called");
            if (gstr) {
                IMFMediaTypeHandler *sentinel = (IMFMediaTypeHandler *)(uintptr_t)0xdeadbeef;
                CHECK(IMFStreamSink_GetMediaTypeHandler(gstr, &sentinel) == MF_E_STREAMSINK_REMOVED &&
                      sentinel == (IMFMediaTypeHandler *)(uintptr_t)0xdeadbeef,
                      "Grabber GetMediaTypeHandler after Shutdown leaves out-param untouched");
                IMFStreamSink_Release(gstr);
            }
            IMFMediaSink_Release(gsink);
        }
        IMFActivate_Release(gact);
    }
    IMFMediaType_Release(gmt);

    /* MPEG4MediaSink: NULL bs -> E_POINTER + out-param untouched, MEDIASINK_RATELESS, dynamic Add/RemoveStreamSink */
    HMODULE hmf = LoadLibraryW(L"mf.dll");
    typedef HRESULT (WINAPI *fn_mp4)(IMFByteStream *, IMFMediaType *, IMFMediaType *, IMFMediaSink **);
    fn_mp4 pCreateMP4 = hmf ? (fn_mp4)GetProcAddress(hmf, "MFCreateMPEG4MediaSink") : NULL;
    CHECK(pCreateMP4 != NULL, "GetProcAddress MFCreateMPEG4MediaSink");
    if (pCreateMP4) {
        IMFMediaSink *sentinel = (IMFMediaSink *)(uintptr_t)0xdeadbeef;
        CHECK(pCreateMP4(NULL, NULL, NULL, &sentinel) == E_POINTER && sentinel == (IMFMediaSink *)(uintptr_t)0xdeadbeef,
              "MFCreateMPEG4MediaSink(NULL bs) == E_POINTER and preserves out-param");

        IMFByteStream *bs = NULL;
        IMFMediaType *vmt = NULL, *amt = NULL;
        CHECK(MFCreateTempFile(MF_ACCESSMODE_WRITE, MF_OPENMODE_DELETE_IF_EXIST, 0, &bs) == S_OK && bs, "MFCreateTempFile");
        CHECK(MFCreateMediaType(&vmt) == S_OK && MFCreateMediaType(&amt) == S_OK, "Create MP4 MTs");
        IMFMediaType_SetGUID(vmt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(vmt, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
        IMFMediaType_SetUINT64(vmt, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64);
        IMFMediaType_SetGUID(amt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(amt, &MF_MT_SUBTYPE, &MFAudioFormat_AAC);
        IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);

        IMFMediaSink *mp4 = NULL;
        CHECK(pCreateMP4(bs, vmt, amt, &mp4) == S_OK && mp4, "MFCreateMPEG4MediaSink");
        if (mp4) {
            DWORD flags = 0;
            CHECK(IMFMediaSink_GetCharacteristics(mp4, &flags) == S_OK && flags == MEDIASINK_RATELESS,
                  "MPEG4MediaSink characteristics == MEDIASINK_RATELESS (got 0x%lx)", (unsigned long)flags);

            IMFStreamSink *ss = (IMFStreamSink *)(uintptr_t)0xdeadbeef;
            CHECK(IMFMediaSink_GetStreamSinkByIndex(mp4, 9, &ss) == MF_E_INVALIDINDEX &&
                  ss == (IMFStreamSink *)(uintptr_t)0xdeadbeef, "MP4 GetStreamSinkByIndex bad idx preserves out-param");
            ss = (IMFStreamSink *)(uintptr_t)0xdeadbeef;
            CHECK(IMFMediaSink_GetStreamSinkById(mp4, 99, &ss) == MF_E_INVALIDSTREAMNUMBER &&
                  ss == (IMFStreamSink *)(uintptr_t)0xdeadbeef, "MP4 GetStreamSinkById bad id preserves out-param");

            /* Dynamic AddStreamSink / RemoveStreamSink + Fix 1 (off-lock CopyAllItems) + Fix 2 (TypeHandler post-remove) */
            IMFStreamSink *added = NULL;
            IMFMediaTypeHandler *added_mth = NULL;
            CHECK(IMFMediaSink_AddStreamSink(mp4, 123, vmt, &added) == S_OK && added, "MP4 AddStreamSink(123)");
            if (added) {
                DWORD sid = 0;
                CHECK(IMFStreamSink_GetIdentifier(added, &sid) == S_OK && sid == 123, "Added stream id == 123");
                CHECK(IMFStreamSink_GetMediaTypeHandler(added, &added_mth) == S_OK && added_mth, "Added stream GetMediaTypeHandler");
            }
            /* Fix 1: re-entrant custom IMFMediaType calling GetStreamSinkCount inside CopyAllItems must not deadlock */
            init_rmt_vtbl();
            ReentrantMT rmt = { { &g_rmt_vtbl }, 1, vmt, mp4, 0 };
            IMFStreamSink *added_re = NULL;
            CHECK(IMFMediaSink_AddStreamSink(mp4, 124, &rmt.iface, &added_re) == S_OK && added_re && rmt.reentered == 1,
                  "MP4 AddStreamSink re-entrant CopyAllItems off-lock (reentered=%ld)", (long)rmt.reentered);
            if (added_re) {
                IMFMediaSink_RemoveStreamSink(mp4, 124);
                IMFStreamSink_Release(added_re);
            }

            IMFStreamSink *dup = (IMFStreamSink *)(uintptr_t)0xdeadbeef;
            CHECK(IMFMediaSink_AddStreamSink(mp4, 1, amt, &dup) == MF_E_STREAMSINK_EXISTS && dup == NULL,
                  "MP4 AddStreamSink duplicate == MF_E_STREAMSINK_EXISTS and zeroes out-param");

            CHECK(IMFMediaSink_RemoveStreamSink(mp4, 123) == S_OK, "MP4 RemoveStreamSink(123)");
            CHECK(IMFMediaSink_RemoveStreamSink(mp4, 123) == MF_E_INVALIDSTREAMNUMBER, "MP4 double RemoveStreamSink(123)");
            if (added_mth) {
                /* Fix 2: all 6 IMFMediaTypeHandler methods must return MF_E_STREAMSINK_REMOVED */
                DWORD mcnt = 99;
                IMFMediaType *mt_out = (IMFMediaType *)(uintptr_t)0xdeadbeef;
                GUID maj = {0};
                CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(added_mth, vmt, NULL) == MF_E_STREAMSINK_REMOVED,
                      "Removed MTH IsMediaTypeSupported == MF_E_STREAMSINK_REMOVED");
                CHECK(IMFMediaTypeHandler_GetMediaTypeCount(added_mth, &mcnt) == MF_E_STREAMSINK_REMOVED,
                      "Removed MTH GetMediaTypeCount == MF_E_STREAMSINK_REMOVED");
                CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(added_mth, 0, &mt_out) == MF_E_STREAMSINK_REMOVED && mt_out == NULL,
                      "Removed MTH GetMediaTypeByIndex == MF_E_STREAMSINK_REMOVED");
                CHECK(IMFMediaTypeHandler_SetCurrentMediaType(added_mth, vmt) == MF_E_STREAMSINK_REMOVED,
                      "Removed MTH SetCurrentMediaType == MF_E_STREAMSINK_REMOVED");
                mt_out = (IMFMediaType *)(uintptr_t)0xdeadbeef;
                CHECK(IMFMediaTypeHandler_GetCurrentMediaType(added_mth, &mt_out) == MF_E_STREAMSINK_REMOVED && mt_out == NULL,
                      "Removed MTH GetCurrentMediaType == MF_E_STREAMSINK_REMOVED");
                CHECK(IMFMediaTypeHandler_GetMajorType(added_mth, &maj) == MF_E_STREAMSINK_REMOVED,
                      "Removed MTH GetMajorType == MF_E_STREAMSINK_REMOVED");
                IMFMediaTypeHandler_Release(added_mth);
            }
            if (added) {
                DWORD sid = 0;
                CHECK(IMFStreamSink_GetIdentifier(added, &sid) == MF_E_STREAMSINK_REMOVED, "Removed stream GetIdentifier == MF_E_STREAMSINK_REMOVED");
                IMFStreamSink_Release(added);
            }
            CHECK(IMFMediaSink_Shutdown(mp4) == S_OK, "MP4 Shutdown");
            IMFMediaSink_Release(mp4);
        }
        if (vmt) IMFMediaType_Release(vmt);
        if (amt) IMFMediaType_Release(amt);
        if (bs) IMFByteStream_Release(bs);
    }
}

/* ---- Test 8: IMFSourceResolver HTTP bytestream resolution against real loopback server ---- */
typedef struct HttpSrvCtx {
    SOCKET lsock;
    HANDLE ready_ev;
    int max_reqs;
} HttpSrvCtx;

static DWORD WINAPI http_server_thread(LPVOID arg)
{
    HttpSrvCtx *ctx = (HttpSrvCtx *)arg;
    SetEvent(ctx->ready_ev);
    for (int i = 0; i < ctx->max_reqs; i++) {
        SOCKET c = accept(ctx->lsock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char req[1024] = {0};
        int n = recv(c, req, sizeof(req) - 1, 0);
        if (n > 0) {
            if (strstr(req, "GET /missing.mp3 ")) {
                const char *r404 = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send(c, r404, (int)strlen(r404), 0);
            } else if (strstr(req, "GET /frag.mp3 ")) {
                const char *rfrag = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nFRAG";
                send(c, rfrag, (int)strlen(rfrag), 0);
            } else if (strstr(req, "GET /?q=1 ")) {
                const char *rq = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nQUERY";
                send(c, rq, (int)strlen(rq), 0);
            } else if (strstr(req, "GET /trunc.mp3 ")) {
                const char *rtr = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nSHORT";
                send(c, rtr, (int)strlen(rtr), 0);
            } else if (strstr(req, "GET /test.mp3 ")) {
                const char *r200 =
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: audio/mpeg\r\n"
                    "Last-Modified: Tue, 15 Nov 1994 12:45:26 GMT\r\n"
                    "Content-Length: 12\r\n"
                    "Connection: close\r\n\r\n"
                    "TITANIA_MP3!";
                send(c, r200, (int)strlen(r200), 0);
            } else {
                const char *r400 = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send(c, r400, (int)strlen(r400), 0);
            }
        }
        closesocket(c);
    }
    return 0;
}

static void test_http_source_resolver(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    IMFSourceResolver *res = NULL;
    CHECK(MFCreateSourceResolver(&res) == S_OK && res, "MFCreateSourceResolver");
    if (!res) { WSACleanup(); return; }

    /* Non-existent server & Fix 5 malformed/CRLF-injection URLs -> NS_E_SERVER_NOT_FOUND */
    static const WCHAR *bad_urls[] = {
        L"http://nonexistent.invalid/test.mp3",
        L"http://127.0.0.1:80/a\r\nX-Injected: 1",
        L"http://[::1]junk/x",
        L"http://127.0.0.1:99999/x",
        L"http://127.0.0.1:0/x",
    };
    for (size_t i = 0; i < sizeof(bad_urls) / sizeof(bad_urls[0]); i++) {
        MF_OBJECT_TYPE otype = MF_OBJECT_MEDIASOURCE;
        IUnknown *obj = NULL;
        HRESULT hr = IMFSourceResolver_CreateObjectFromURL(res, bad_urls[i], MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
        CHECK(hr == NS_E_SERVER_NOT_FOUND && otype == MF_OBJECT_INVALID && obj == NULL,
              "HTTP bad URL[%zu] -> NS_E_SERVER_NOT_FOUND (hr=0x%08lx type=%d)", i, (unsigned long)hr, (int)otype);
    }

    /* Real loopback HTTP server on 127.0.0.1 */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 8) == 0) {
        int slen = sizeof(sa);
        getsockname(ls, (struct sockaddr *)&sa, &slen);
        unsigned short port = ntohs(sa.sin_port);

        HttpSrvCtx ctx = { ls, CreateEventW(NULL, TRUE, FALSE, NULL), 5 };
        HANDLE th = CreateThread(NULL, 0, http_server_thread, &ctx, 0, NULL);
        WaitForSingleObject(ctx.ready_ev, 2000);

        WCHAR url404[128], url200[128], expect_eff[128], url_frag[128], url_q[128], url_trunc[128];
        swprintf(url404, 128, L"http://127.0.0.1:%u/missing.mp3", port);
        swprintf(url200, 128, L"http://127.0.0.1:%u/test.mp3", port);
        swprintf(expect_eff, 128, L"http://127.0.0.1:%u/test.mp3", port);
        swprintf(url_frag, 128, L"http://127.0.0.1:%u/frag.mp3#ignored", port);
        swprintf(url_q, 128, L"http://127.0.0.1:%u?q=1", port);
        swprintf(url_trunc, 128, L"http://127.0.0.1:%u/trunc.mp3", port);

        MF_OBJECT_TYPE otype = MF_OBJECT_MEDIASOURCE;
        IUnknown *obj = NULL;
        HRESULT hr = IMFSourceResolver_CreateObjectFromURL(res, url404, MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
        CHECK(hr == NS_E_FILE_NOT_FOUND && otype == MF_OBJECT_INVALID && obj == NULL,
              "HTTP 404 -> NS_E_FILE_NOT_FOUND (hr=0x%08lx)", (unsigned long)hr);

        otype = MF_OBJECT_INVALID;
        obj = NULL;
        hr = IMFSourceResolver_CreateObjectFromURL(res, url200, MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
        CHECK(hr == S_OK && otype == MF_OBJECT_BYTESTREAM && obj != NULL,
              "HTTP 200 -> S_OK + BYTESTREAM (hr=0x%08lx type=%d)", (unsigned long)hr, (int)otype);
        if (obj) {
            IMFAttributes *attrs = NULL;
            CHECK(IUnknown_QueryInterface(obj, &IID_IMFAttributes, (void **)&attrs) == S_OK && attrs, "HTTP BS QI IMFAttributes");
            if (attrs) {
                WCHAR val[128] = {0};
                UINT32 len = 0;
                CHECK(IMFAttributes_GetString(attrs, &kMF_BYTESTREAM_EFFECTIVE_URL, val, 128, &len) == S_OK &&
                      wcscmp(val, expect_eff) == 0, "Effective URL matches");
                memset(val, 0, sizeof(val));
                CHECK(IMFAttributes_GetString(attrs, &kMF_BYTESTREAM_CONTENT_TYPE, val, 128, &len) == S_OK &&
                      wcscmp(val, L"audio/mpeg") == 0, "Content-Type == audio/mpeg");
                uint64_t ft = 0;
                const uint64_t expect_ft = (784903526ULL + 11644473600ULL) * 10000000ULL;
                UINT32 blen = 0;
                CHECK(IMFAttributes_GetBlob(attrs, &kMF_BYTESTREAM_LAST_MODIFIED_TIME, (UINT8 *)&ft, sizeof(ft), &blen) == S_OK &&
                      blen == 8 && ft == expect_ft, "Last-Modified FILETIME exact UTC match (got=%llu exp=%llu)",
                      (unsigned long long)ft, (unsigned long long)expect_ft);
                IMFAttributes_Release(attrs);
            }
            IMFByteStream *bs = NULL;
            CHECK(IUnknown_QueryInterface(obj, &IID_IMFByteStream, (void **)&bs) == S_OK && bs, "HTTP BS QI IMFByteStream");
            if (bs) {
                BYTE body[32] = {0};
                ULONG got = 0;
                CHECK(IMFByteStream_Read(bs, body, 12, &got) == S_OK && got == 12 && memcmp(body, "TITANIA_MP3!", 12) == 0,
                      "HTTP BS body read == TITANIA_MP3! (got=%lu)", (unsigned long)got);
                IMFByteStream_Release(bs);
            }
            IUnknown_Release(obj);
        }

        /* Fix 5: #fragment stripped before wire request */
        otype = MF_OBJECT_INVALID; obj = NULL;
        hr = IMFSourceResolver_CreateObjectFromURL(res, url_frag, MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
        CHECK(hr == S_OK && otype == MF_OBJECT_BYTESTREAM && obj != NULL, "HTTP #fragment stripped -> S_OK (hr=0x%08lx)", (unsigned long)hr);
        if (obj) {
            IMFByteStream *bs = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(obj, &IID_IMFByteStream, (void **)&bs)) && bs) {
                BYTE b[8] = {0}; ULONG got = 0;
                CHECK(IMFByteStream_Read(bs, b, 4, &got) == S_OK && got == 4 && memcmp(b, "FRAG", 4) == 0, "HTTP #fragment body == FRAG");
                IMFByteStream_Release(bs);
            }
            IUnknown_Release(obj);
        }

        /* Fix 5: ?query without leading / normalized to /?q=1 */
        otype = MF_OBJECT_INVALID; obj = NULL;
        hr = IMFSourceResolver_CreateObjectFromURL(res, url_q, MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
        CHECK(hr == S_OK && otype == MF_OBJECT_BYTESTREAM && obj != NULL, "HTTP ?query without / -> S_OK (hr=0x%08lx)", (unsigned long)hr);
        if (obj) {
            IMFByteStream *bs = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(obj, &IID_IMFByteStream, (void **)&bs)) && bs) {
                BYTE b[8] = {0}; ULONG got = 0;
                CHECK(IMFByteStream_Read(bs, b, 5, &got) == S_OK && got == 5 && memcmp(b, "QUERY", 5) == 0, "HTTP ?query body == QUERY");
                IMFByteStream_Release(bs);
            }
            IUnknown_Release(obj);
        }

        /* Fix 5: Truncated body (Content-Length: 100, server closes after 5 bytes) -> NS_E_SERVER_NOT_FOUND */
        otype = MF_OBJECT_MEDIASOURCE; obj = NULL;
        hr = IMFSourceResolver_CreateObjectFromURL(res, url_trunc, MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
        CHECK(hr == NS_E_SERVER_NOT_FOUND && otype == MF_OBJECT_INVALID && obj == NULL,
              "HTTP truncated body rejected -> NS_E_SERVER_NOT_FOUND (hr=0x%08lx)", (unsigned long)hr);

        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CloseHandle(ctx.ready_ev);
    } else {
        CHECK(0, "Loopback HTTP test socket setup failed");
    }
    if (ls != INVALID_SOCKET) closesocket(ls);

    /* Fix 5: IPv6 loopback [::1] retains brackets in Host header & Effective URL */
    SOCKET ls6 = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in6 sa6;
    memset(&sa6, 0, sizeof(sa6));
    sa6.sin6_family = AF_INET6;
    sa6.sin6_addr = in6addr_loopback;
    sa6.sin6_port = 0;
    if (ls6 != INVALID_SOCKET && bind(ls6, (struct sockaddr *)&sa6, sizeof(sa6)) == 0 && listen(ls6, 4) == 0) {
        int slen6 = sizeof(sa6);
        getsockname(ls6, (struct sockaddr *)&sa6, &slen6);
        unsigned short port6 = ntohs(sa6.sin6_port);
        HttpSrvCtx ctx6 = { ls6, CreateEventW(NULL, TRUE, FALSE, NULL), 1 };
        HANDLE th6 = CreateThread(NULL, 0, http_server_thread, &ctx6, 0, NULL);
        WaitForSingleObject(ctx6.ready_ev, 2000);

        WCHAR url6[128];
        swprintf(url6, 128, L"http://[::1]:%u/test.mp3", port6);
        MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
        IUnknown *obj = NULL;
        HRESULT hr = IMFSourceResolver_CreateObjectFromURL(res, url6, MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
        CHECK(hr == S_OK && otype == MF_OBJECT_BYTESTREAM && obj != NULL, "HTTP IPv6 [::1] -> S_OK (hr=0x%08lx)", (unsigned long)hr);
        if (obj) {
            IMFAttributes *attrs = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(obj, &IID_IMFAttributes, (void **)&attrs)) && attrs) {
                WCHAR val[128] = {0}; UINT32 len = 0;
                CHECK(IMFAttributes_GetString(attrs, &kMF_BYTESTREAM_EFFECTIVE_URL, val, 128, &len) == S_OK &&
                      wcscmp(val, url6) == 0, "HTTP IPv6 Effective URL keeps brackets");
                IMFAttributes_Release(attrs);
            }
            IUnknown_Release(obj);
        }
        WaitForSingleObject(th6, 3000);
        CloseHandle(th6);
        CloseHandle(ctx6.ready_ev);
    }
    if (ls6 != INVALID_SOCKET) closesocket(ls6);

    IMFSourceResolver_Release(res);
    WSACleanup();
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");
    hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(hr == S_OK, "MFStartup");

    test_evr_nv12_and_edges();
    test_mf_clock_session_sinks();
    test_http_source_resolver();

    MFShutdown();
    CoUninitialize();

    printf("test_p2_mf_evr_edge_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_P2_MF_EVR_EDGE_1440 OK\n");
    return g_fail ? 1 : 0;
}
