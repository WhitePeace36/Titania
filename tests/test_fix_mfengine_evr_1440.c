/*
 * Dual-arch regression test for EVR VideoPresenter software D3D9 fallback when
 * d3d9.dll is unavailable (TITANIA_BUNDLED=0 TITANIA_PROTON=0), while preserving
 * Win11 DXVA2_E_NOT_INITIALIZED parity for explicitly uninitialized DM9 objects.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <initguid.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <evr.h>
#include <d3d9.h>
#include <dxva2api.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

#ifndef DXVA2_E_NOT_INITIALIZED
#define DXVA2_E_NOT_INITIALIZED ((HRESULT)0x80041000L)
#endif
#ifndef MFT_MESSAGE_SET_D3D_MANAGER
#define MFT_MESSAGE_SET_D3D_MANAGER 2
#endif

static const GUID kIID_IDirect3DDevice9       = {0xd0223b96,0xbf7a,0x43fd,{0x92,0xbd,0xa4,0x3b,0x0d,0x82,0xb9,0xeb}};
static const GUID kIID_IDirect3DResource9     = {0x05eec05d,0x8f7d,0x4362,{0xb9,0x99,0xd1,0xba,0xf3,0x57,0xc7,0x04}};
static const GUID kIID_IDirect3DSurface9      = {0x0cfbaf3a,0x9ff6,0x429a,{0x99,0xb3,0xa2,0x79,0x6a,0xf8,0xb8,0x9b}};
static const GUID kIID_IDirect3DDeviceMgr9    = {0xa0cade0f,0x06d5,0x4cf4,{0xa1,0xc7,0xf3,0xcd,0xd7,0x25,0xaa,0x75}};
static const GUID kIID_IMFVideoDisplayControl = {0xa490b1e4,0xab84,0x4d31,{0xa1,0xb2,0x18,0x1e,0x03,0xb1,0x07,0x7a}};
static const GUID kIID_IMFVideoPositionMapper = {0x1f6a9f17,0xe70b,0x4e24,{0x8a,0xe4,0x0b,0x2c,0x3b,0xa7,0xa4,0xae}};
static const GUID kIID_IMFTopoSvcLookupClient = {0xfa99388a,0x4383,0x415a,{0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7}};
static const GUID kIID_IMFTopoSvcLookup       = {0xfa993889,0x4383,0x415a,{0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7}};
static const GUID kIID_IMFVideoSampleAlloc    = {0x86cbc910,0xe533,0x4751,{0x8e,0x3b,0xf1,0x9b,0x5b,0x80,0x6a,0x03}};
static const GUID kIID_IMediaEventSink        = {0x56a868a2,0x0ad4,0x11ce,{0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kMR_VIDEO_RENDER_SERVICE    = {0x1092a86c,0xab1a,0x459a,{0xa3,0x36,0x83,0x1f,0xbc,0x4d,0x11,0xff}};
static const GUID kMR_VIDEO_MIXER_SERVICE     = {0x073cd2fc,0x6cf4,0x40b7,{0x88,0x59,0xe8,0x95,0x52,0xc8,0x41,0xf8}};
static const GUID kMR_VIDEO_ACCEL_SERVICE     = {0xefef5175,0x5c7d,0x4ce2,{0xbb,0xbd,0x34,0xff,0x8b,0xca,0x65,0x54}};

static HRESULT WINAPI ev_qi(void *self, REFIID riid, void **out) { (void)riid; *out = self; return S_OK; }
static ULONG WINAPI ev_ref(void *self) { (void)self; return 2; }
static HRESULT WINAPI ev_notify(void *self, LONG code, LONG_PTR a, LONG_PTR b) { (void)self; (void)code; (void)a; (void)b; return S_OK; }
static void *g_ev_vtbl[4] = { (void *)ev_qi, (void *)ev_ref, (void *)ev_ref, (void *)ev_notify };
static void *g_ev_sink = g_ev_vtbl;

typedef struct LookupHost {
    IMFTopologyServiceLookup iface;
    LONG refs;
    IMFTransform *mixer;
} LookupHost;

static HRESULT WINAPI lh_qi(IMFTopologyServiceLookup *self, REFIID riid, void **out)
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
static ULONG WINAPI lh_addref(IMFTopologyServiceLookup *self) { return InterlockedIncrement(&((LookupHost *)self)->refs); }
static ULONG WINAPI lh_release(IMFTopologyServiceLookup *self) { return InterlockedDecrement(&((LookupHost *)self)->refs); }
static HRESULT WINAPI lh_lookup(IMFTopologyServiceLookup *self, MF_SERVICE_LOOKUP_TYPE type, DWORD idx,
                                REFGUID svc, REFIID riid, LPVOID *objs, DWORD *n)
{
    LookupHost *lh = (LookupHost *)self;
    (void)type; (void)idx;
    if (!objs || !n || *n < 1) return E_INVALIDARG;
    if (IsEqualGUID(svc, &kMR_VIDEO_MIXER_SERVICE) && lh->mixer) {
        HRESULT hr = IMFTransform_QueryInterface(lh->mixer, riid, objs);
        if (SUCCEEDED(hr)) *n = 1;
        return hr;
    }
    if (IsEqualGUID(svc, &kMR_VIDEO_RENDER_SERVICE) && IsEqualGUID(riid, &kIID_IMediaEventSink)) {
        objs[0] = &g_ev_sink;
        *n = 1;
        return S_OK;
    }
    *n = 0;
    return MF_E_UNSUPPORTED_SERVICE;
}
static IMFTopologyServiceLookupVtbl g_lh_vtbl = { lh_qi, lh_addref, lh_release, lh_lookup };

int main(void)
{
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET) == S_OK, "MFStartup");

    /* Confirm d3d9.dll is absent in this test environment so the EVR software fallback is exercised */
    HMODULE hd3d9 = LoadLibraryA("d3d9.dll");
    CHECK(hd3d9 == NULL, "d3d9.dll should be absent under TITANIA_BUNDLED=0 TITANIA_PROTON=0");
    if (hd3d9) FreeLibrary(hd3d9);

    HMODULE hevr = LoadLibraryW(L"evr.dll");
    HMODULE hdxva2 = LoadLibraryW(L"dxva2.dll");
    CHECK(hevr && hdxva2, "LoadLibrary evr/dxva2");
    if (!hevr || !hdxva2) return 1;

    typedef HRESULT (WINAPI *fn_both)(IUnknown *, IUnknown *, REFIID, void **, REFIID, void **);
    typedef HRESULT (WINAPI *fn_sample_surf)(IUnknown *, IMFSample **);
    typedef HRESULT (WINAPI *fn_alloc)(REFIID, void **);
    typedef HRESULT (WINAPI *fn_dm9)(UINT *, IDirect3DDeviceManager9 **);
    fn_both pCreateBoth = (fn_both)GetProcAddress(hevr, "MFCreateVideoMixerAndPresenter");
    fn_sample_surf pSampleSurf = (fn_sample_surf)GetProcAddress(hevr, "MFCreateVideoSampleFromSurface");
    fn_alloc pAlloc = (fn_alloc)GetProcAddress(hevr, "MFCreateVideoSampleAllocator");
    fn_dm9 pCreateDM9 = (fn_dm9)GetProcAddress(hdxva2, "DXVA2CreateDirect3DDeviceManager9");
    CHECK(pCreateBoth && pSampleSurf && pAlloc && pCreateDM9, "EVR/DXVA2 exports");
    if (!pCreateBoth || !pSampleSurf || !pAlloc || !pCreateDM9) return 1;

    IMFTransform *mixer = NULL;
    IMFVideoPresenter *pres = NULL;
    CHECK(pCreateBoth(NULL, NULL, &IID_IMFTransform, (void **)&mixer, &IID_IMFVideoPresenter, (void **)&pres) == S_OK && mixer && pres,
          "MFCreateVideoMixerAndPresenter");

    IMFMediaType *mt = NULL;
    CHECK(MFCreateMediaType(&mt) == S_OK, "MFCreateMediaType");
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64);
    IMFMediaType_SetUINT32(mt, &MF_MT_ALL_SAMPLES_INDEPENDENT, TRUE);

    /* 1. Win11 parity: explicitly uninitialized DM9 still returns DXVA2_E_NOT_INITIALIZED (0x80041000) */
    UINT tok = 0;
    IDirect3DDeviceManager9 *uninit_dm = NULL;
    CHECK(pCreateDM9(&tok, &uninit_dm) == S_OK && uninit_dm, "Create uninit DM9");
    if (uninit_dm) {
        CHECK(IMFTransform_ProcessMessage(mixer, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)uninit_dm) == S_OK, "Set uninit DM9");
        HRESULT hr_uninit = IMFTransform_SetInputType(mixer, 0, mt, 0);
        CHECK(hr_uninit == DXVA2_E_NOT_INITIALIZED, "Uninit DM9 SetInputType == 0x80041000 (got 0x%08lx)", (unsigned long)hr_uninit);
        IDirect3DDeviceManager9_Release(uninit_dm);
    }

    /* 2. Presenter's DM9 initializes via software D3D9 fallback without d3d9.dll */
    IMFGetService *pgs = NULL;
    IDirect3DDeviceManager9 *dm9 = NULL;
    CHECK(IMFVideoPresenter_QueryInterface(pres, &IID_IMFGetService, (void **)&pgs) == S_OK && pgs, "Pres QI IMFGetService");
    if (pgs) {
        CHECK(IMFGetService_GetService(pgs, &kMR_VIDEO_ACCEL_SERVICE, &kIID_IDirect3DDeviceMgr9, (void **)&dm9) == S_OK && dm9,
              "Pres GetService DM9");
    }
    if (dm9) {
        CHECK(IMFTransform_ProcessMessage(mixer, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)dm9) == S_OK, "Mixer SET_D3D_MANAGER");
        HRESULT hr_in = IMFTransform_SetInputType(mixer, 0, mt, 0);
        CHECK(hr_in == S_OK, "Mixer SetInputType NV12 with presenter fallback DM9 (hr=0x%08lx)", (unsigned long)hr_in);

        LookupHost lh = { { &g_lh_vtbl }, 1, mixer };
        IMFTopologyServiceLookupClient *tlc = NULL;
        CHECK(IMFVideoPresenter_QueryInterface(pres, &kIID_IMFTopoSvcLookupClient, (void **)&tlc) == S_OK && tlc, "QI LookupClient");
        if (tlc) {
            CHECK(IMFTopologyServiceLookupClient_InitServicePointers(tlc, &lh.iface) == S_OK, "InitServicePointers");
            CHECK(IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_INVALIDATEMEDIATYPE, 0) == S_OK, "INVALIDATEMEDIATYPE");
            CHECK(IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_BEGINSTREAMING, 0) == S_OK, "BEGINSTREAMING");
        }

        IMFVideoPositionMapper *pm = NULL;
        float xin = 0.0f, yin = 0.0f;
        CHECK(IMFTransform_QueryInterface(mixer, &kIID_IMFVideoPositionMapper, (void **)&pm) == S_OK && pm, "QI PosMapper");
        if (pm) {
            CHECK(IMFVideoPositionMapper_MapOutputCoordinateToInputStream(pm, 0.5f, 0.5f, 0, 0, &xin, &yin) == S_OK, "MapCoord");
            CHECK(fabsf(xin - 0.5f) < 0.001f && fabsf(yin - 0.5f) < 0.001f, "MapCoord 0.5,0.5");
            IMFVideoPositionMapper_Release(pm);
        }

        /* 3. LockDevice + software D3D9 surface creation, LockRect (full & sub-rect), NV12->RGB32 presenter readback */
        HANDLE hdev = NULL;
        IDirect3DDevice9 *dev9 = NULL;
        CHECK(IDirect3DDeviceManager9_OpenDeviceHandle(dm9, &hdev) == S_OK && hdev, "OpenDeviceHandle");
        if (hdev) {
            CHECK(IDirect3DDeviceManager9_LockDevice(dm9, hdev, &dev9, TRUE) == S_OK && dev9, "LockDevice");
            if (dev9) {
                CHECK(IDirect3DDevice9_TestCooperativeLevel(dev9) == S_OK, "TestCooperativeLevel");
                IDirect3DSurface9 *bad = (IDirect3DSurface9 *)(uintptr_t)0xdeadbeef;
                CHECK(IDirect3DDevice9_CreateOffscreenPlainSurface(dev9, 0, 64, MAKEFOURCC('N','V','1','2'), D3DPOOL_DEFAULT, &bad, NULL) == D3DERR_INVALIDCALL && bad == NULL,
                      "0-width surface rejected and out-param zeroed");
                bad = (IDirect3DSurface9 *)(uintptr_t)0xdeadbeef;
                CHECK(IDirect3DDevice9_CreateOffscreenPlainSurface(dev9, 64, 64, 0x12345678u, D3DPOOL_DEFAULT, &bad, NULL) == D3DERR_INVALIDCALL && bad == NULL,
                      "Unknown format rejected and out-param zeroed");

                /* Render target surface + GetDevice/QI/sub-rect LockRect checks */
                IDirect3DSurface9 *rt = NULL;
                CHECK(IDirect3DDevice9_CreateRenderTarget(dev9, 32, 16, D3DFMT_X8R8G8B8, D3DMULTISAMPLE_NONE, 0, TRUE, &rt, NULL) == S_OK && rt,
                      "CreateRenderTarget X8R8G8B8");
                if (rt) {
                    IUnknown *res_u = NULL;
                    CHECK(IDirect3DSurface9_QueryInterface(rt, &kIID_IDirect3DResource9, (void **)&res_u) == S_OK && res_u, "Surface QI Resource9");
                    if (res_u) IUnknown_Release(res_u);
                    CHECK(IDirect3DSurface9_GetType(rt) == D3DRTYPE_SURFACE, "Surface GetType == D3DRTYPE_SURFACE");
                    IDirect3DDevice9 *got_dev = NULL;
                    CHECK(IDirect3DSurface9_GetDevice(rt, &got_dev) == S_OK && got_dev == dev9, "Surface GetDevice");
                    if (got_dev) IDirect3DDevice9_Release(got_dev);
                    D3DSURFACE_DESC rtd = {0};
                    CHECK(IDirect3DSurface9_GetDesc(rt, &rtd) == S_OK && rtd.Width == 32 && rtd.Height == 16 && rtd.Format == D3DFMT_X8R8G8B8, "RT GetDesc");
                    D3DLOCKED_RECT lr0 = {0}, lr1 = {0};
                    RECT sub = { 4, 2, 12, 8 }, bad_rc = { 10, 0, 5, 5 };
                    CHECK(IDirect3DSurface9_LockRect(rt, &lr0, NULL, 0) == S_OK && lr0.pBits && lr0.Pitch >= 32 * 4, "RT LockRect full");
                    /* Pixel buffer must come from guest heap (visible to VirtualQuery and in user-space range) */
                    MEMORY_BASIC_INFORMATION mbi;
                    memset(&mbi, 0, sizeof(mbi));
                    CHECK(VirtualQuery(lr0.pBits, &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.State == MEM_COMMIT,
                          "RT LockRect pBits is committed guest memory (pBits=%p)", lr0.pBits);
#ifndef _WIN64
                    CHECK((uintptr_t)lr0.pBits <= 0x7FFEFFFFu, "i386 non-LAA LockRect pBits in low 2GiB (%p)", lr0.pBits);
#endif
                    CHECK(IDirect3DSurface9_LockRect(rt, &lr1, &sub, 0) == S_OK && lr1.pBits == (BYTE *)lr0.pBits + 2 * lr0.Pitch + 4 * 4, "RT LockRect sub-rect offset");
                    CHECK(IDirect3DSurface9_LockRect(rt, &lr1, &bad_rc, 0) == D3DERR_INVALIDCALL, "RT LockRect invalid rect");
                    CHECK(IDirect3DSurface9_UnlockRect(rt) == S_OK, "RT UnlockRect");
                    IDirect3DSurface9_Release(rt);
                }

                /* Odd-width P010 & NV11 chroma row alignment (no under-allocation on last UV row) */
                IDirect3DSurface9 *p010 = NULL;
                CHECK(IDirect3DDevice9_CreateOffscreenPlainSurface(dev9, 3, 2, MAKEFOURCC('P','0','1','0'), D3DPOOL_DEFAULT, &p010, NULL) == S_OK && p010,
                      "CreateOffscreenPlainSurface odd-width P010 3x2");
                if (p010) {
                    D3DLOCKED_RECT lr = {0};
                    CHECK(IDirect3DSurface9_LockRect(p010, &lr, NULL, 0) == S_OK && lr.pBits && lr.Pitch >= 8,
                          "Odd P010 3x2 pitch >= 8 (got %d)", lr.Pitch);
                    if (lr.pBits && lr.Pitch >= 8) {
                        /* Write full Y (2 rows) + UV (1 row of 8 bytes) to verify backing buffer covers full aligned chroma */
                        memset(lr.pBits, 0x5A, (size_t)lr.Pitch * 3u);
                        CHECK(IDirect3DSurface9_UnlockRect(p010) == S_OK, "Odd P010 UnlockRect");
                    }
                    IDirect3DSurface9_Release(p010);
                }
                IDirect3DSurface9 *nv11 = NULL;
                CHECK(IDirect3DDevice9_CreateOffscreenPlainSurface(dev9, 5, 2, MAKEFOURCC('N','V','1','1'), D3DPOOL_DEFAULT, &nv11, NULL) == S_OK && nv11,
                      "CreateOffscreenPlainSurface odd-width NV11 5x2");
                if (nv11) {
                    D3DLOCKED_RECT lr = {0};
                    CHECK(IDirect3DSurface9_LockRect(nv11, &lr, NULL, 0) == S_OK && lr.pBits && lr.Pitch >= 8,
                          "Odd NV11 5x2 pitch >= 8 (got %d)", lr.Pitch);
                    if (lr.pBits && lr.Pitch >= 8) {
                        memset(lr.pBits, 0xA5, (size_t)lr.Pitch * 3u);
                        CHECK(IDirect3DSurface9_UnlockRect(nv11) == S_OK, "Odd NV11 UnlockRect");
                    }
                    IDirect3DSurface9_Release(nv11);
                }

                /* NV12 offscreen surface -> MFCreateVideoSampleFromSurface -> EVR mixer/presenter GetCurrentImage */
                IDirect3DSurface9 *nv12 = NULL;
                CHECK(IDirect3DDevice9_CreateOffscreenPlainSurface(dev9, 64, 64, MAKEFOURCC('N','V','1','2'), D3DPOOL_DEFAULT, &nv12, NULL) == S_OK && nv12,
                      "CreateOffscreenPlainSurface NV12");
                if (nv12) {
                    D3DLOCKED_RECT lr = {0};
                    CHECK(IDirect3DSurface9_LockRect(nv12, &lr, NULL, 0) == S_OK && lr.pBits && lr.Pitch >= 64, "NV12 LockRect");
                    if (lr.pBits && lr.Pitch >= 64) {
                        for (int y = 0; y < 64; y++) memset((BYTE *)lr.pBits + y * lr.Pitch, 235, 64);
                        for (int y = 0; y < 32; y++) memset((BYTE *)lr.pBits + (64 + y) * lr.Pitch, 128, 64);
                        CHECK(IDirect3DSurface9_UnlockRect(nv12) == S_OK, "NV12 UnlockRect");
                    }
                    IMFSample *samp = NULL;
                    CHECK(pSampleSurf((IUnknown *)nv12, &samp) == S_OK && samp, "MFCreateVideoSampleFromSurface");
                    if (samp) {
                        CHECK(IMFTransform_ProcessInput(mixer, 0, samp, 0) == S_OK, "ProcessInput NV12");
                        CHECK(IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_PROCESSINPUTNOTIFY, 0) == S_OK, "PROCESSINPUTNOTIFY");
                        IMFVideoDisplayControl *dc = NULL;
                        if (pgs && SUCCEEDED(IMFGetService_GetService(pgs, &kMR_VIDEO_RENDER_SERVICE, &kIID_IMFVideoDisplayControl, (void **)&dc)) && dc) {
                            BITMAPINFOHEADER bih = {0};
                            bih.biSize = sizeof(bih);
                            BYTE *dib = NULL;
                            DWORD dib_sz = 0;
                            LONGLONG ts = 0;
                            CHECK(IMFVideoDisplayControl_GetCurrentImage(dc, &bih, &dib, &dib_sz, &ts) == S_OK && dib && dib_sz == 64 * 64 * 4,
                                  "GetCurrentImage 64x64 RGB32");
                            if (dib) {
                                CHECK(dib[0] >= 240 && dib[1] >= 240 && dib[2] >= 240, "NV12->RGB32 white (%u,%u,%u)", dib[0], dib[1], dib[2]);
                                CoTaskMemFree(dib);
                            }
                            IMFVideoDisplayControl_Release(dc);
                        }
                        IMFSample_Release(samp);
                    }
                    IDirect3DSurface9_Release(nv12);
                }
                IDirect3DDevice9_Release(dev9);
            }
            /* save_state=TRUE exercises IDirect3DDevice9::CreateStateBlock (slot 59) gracefully */
            CHECK(IDirect3DDeviceManager9_UnlockDevice(dm9, hdev, TRUE) == S_OK, "UnlockDevice(save_state=TRUE)");
            CHECK(IDirect3DDeviceManager9_CloseDeviceHandle(dm9, hdev) == S_OK, "CloseDeviceHandle");
        }

        /* 4. VideoSampleAllocator backed by fallback DM9 allocates D3D9 surface samples cleanly */
        IMFVideoSampleAllocator *alloc = NULL;
        CHECK(pAlloc(&kIID_IMFVideoSampleAlloc, (void **)&alloc) == S_OK && alloc, "MFCreateVideoSampleAllocator");
        if (alloc) {
            CHECK(IMFVideoSampleAllocator_SetDirectXManager(alloc, (IUnknown *)dm9) == S_OK, "Alloc SetDirectXManager");
            CHECK(IMFVideoSampleAllocator_InitializeSampleAllocator(alloc, 2, mt) == S_OK, "Alloc InitializeSampleAllocator");
            IMFSample *asamp = NULL;
            CHECK(IMFVideoSampleAllocator_AllocateSample(alloc, &asamp) == S_OK && asamp, "Alloc AllocateSample");
            if (asamp) IMFSample_Release(asamp);
            CHECK(IMFVideoSampleAllocator_UninitializeSampleAllocator(alloc) == S_OK, "Alloc Uninitialize");
            IMFVideoSampleAllocator_Release(alloc);
        }

        if (tlc) {
            CHECK(IMFTopologyServiceLookupClient_ReleaseServicePointers(tlc) == S_OK, "ReleaseServicePointers");
            IMFTopologyServiceLookupClient_Release(tlc);
        }
        IDirect3DDeviceManager9_Release(dm9);
    }

    if (pgs) IMFGetService_Release(pgs);
    if (mt) IMFMediaType_Release(mt);
    if (pres) IMFVideoPresenter_Release(pres);
    if (mixer) IMFTransform_Release(mixer);
    FreeLibrary(hdxva2);
    FreeLibrary(hevr);
    MFShutdown();

    printf("test_fix_mfengine_evr_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail) return 1;
    puts("TEST_FIX_MFENGINE_EVR_1440 OK");
    return 0;
}
