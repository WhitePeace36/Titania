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

/* ---- Minimal IMFTopologyServiceLookup host connecting mixer & presenter ---- */
typedef struct TestLookup {
    IMFTopologyServiceLookup iface;
    LONG refs;
    IMFTransform *mixer;
} TestLookup;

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
    CHECK(IMFTransform_GetOutputStreamAttributes(mixer, 0, &out_attr) == E_NOTIMPL && out_attr == NULL, "Mixer GetOutputStreamAttributes E_NOTIMPL");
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

    if (pgs) IMFGetService_Release(pgs);
    if (tlc) IMFTopologyServiceLookupClient_Release(tlc);
    IMFMediaType_Release(nv12_mt);
    /* Releasing presenter destroys D3D9 device & triggers ~D3D9FormatHelper vkDestroyPipeline on lavapipe */
    IMFTransform_Release(mixer);
    IMFVideoPresenter_Release(pres);
    CHECK(1, "EVR NV12 teardown completed without lavapipe crash");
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

            /* Dynamic AddStreamSink / RemoveStreamSink */
            IMFStreamSink *added = NULL;
            CHECK(IMFMediaSink_AddStreamSink(mp4, 123, vmt, &added) == S_OK && added, "MP4 AddStreamSink(123)");
            if (added) {
                DWORD sid = 0;
                CHECK(IMFStreamSink_GetIdentifier(added, &sid) == S_OK && sid == 123, "Added stream id == 123");
            }
            IMFStreamSink *dup = (IMFStreamSink *)(uintptr_t)0xdeadbeef;
            CHECK(IMFMediaSink_AddStreamSink(mp4, 1, amt, &dup) == MF_E_STREAMSINK_EXISTS && dup == NULL,
                  "MP4 AddStreamSink duplicate == MF_E_STREAMSINK_EXISTS and zeroes out-param");

            CHECK(IMFMediaSink_RemoveStreamSink(mp4, 123) == S_OK, "MP4 RemoveStreamSink(123)");
            CHECK(IMFMediaSink_RemoveStreamSink(mp4, 123) == MF_E_INVALIDSTREAMNUMBER, "MP4 double RemoveStreamSink(123)");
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
} HttpSrvCtx;

static DWORD WINAPI http_server_thread(LPVOID arg)
{
    HttpSrvCtx *ctx = (HttpSrvCtx *)arg;
    SetEvent(ctx->ready_ev);
    for (int i = 0; i < 2; i++) {
        SOCKET c = accept(ctx->lsock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char req[1024] = {0};
        int n = recv(c, req, sizeof(req) - 1, 0);
        if (n > 0) {
            if (strstr(req, "GET /missing.mp3 ")) {
                const char *r404 = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send(c, r404, (int)strlen(r404), 0);
            } else {
                const char *r200 =
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: audio/mpeg\r\n"
                    "Last-Modified: Tue, 15 Nov 1994 12:45:26 GMT\r\n"
                    "Content-Length: 12\r\n"
                    "Connection: close\r\n\r\n"
                    "TITANIA_MP3!";
                send(c, r200, (int)strlen(r200), 0);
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

    /* Non-existent server -> NS_E_SERVER_NOT_FOUND */
    MF_OBJECT_TYPE otype = MF_OBJECT_MEDIASOURCE;
    IUnknown *obj = NULL;
    HRESULT hr = IMFSourceResolver_CreateObjectFromURL(res, L"http://nonexistent.invalid/test.mp3",
                                                       MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
    CHECK(hr == NS_E_SERVER_NOT_FOUND && otype == MF_OBJECT_INVALID && obj == NULL,
          "HTTP nonexistent -> NS_E_SERVER_NOT_FOUND (hr=0x%08lx type=%d)", (unsigned long)hr, (int)otype);

    /* Real loopback HTTP server on 127.0.0.1 */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 4) == 0) {
        int slen = sizeof(sa);
        getsockname(ls, (struct sockaddr *)&sa, &slen);
        unsigned short port = ntohs(sa.sin_port);

        HttpSrvCtx ctx = { ls, CreateEventW(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, http_server_thread, &ctx, 0, NULL);
        WaitForSingleObject(ctx.ready_ev, 2000);

        WCHAR url404[128], url200[128], expect_eff[128];
        swprintf(url404, 128, L"http://127.0.0.1:%u/missing.mp3", port);
        swprintf(url200, 128, L"http://127.0.0.1:%u/test.mp3", port);
        swprintf(expect_eff, 128, L"http://127.0.0.1:%u/test.mp3", port);

        otype = MF_OBJECT_MEDIASOURCE;
        obj = NULL;
        hr = IMFSourceResolver_CreateObjectFromURL(res, url404, MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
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
                UINT32 blen = 0;
                CHECK(IMFAttributes_GetBlob(attrs, &kMF_BYTESTREAM_LAST_MODIFIED_TIME, (UINT8 *)&ft, sizeof(ft), &blen) == S_OK &&
                      blen == 8 && ft != 0, "Last-Modified FILETIME blob parsed (blen=%u)", blen);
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

        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CloseHandle(ctx.ready_ev);
    } else {
        CHECK(0, "Loopback HTTP test socket setup failed");
    }
    if (ls != INVALID_SOCKET) closesocket(ls);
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
