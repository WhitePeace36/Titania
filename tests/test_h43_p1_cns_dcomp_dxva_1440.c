/* Dual-arch regression test for Hunt 43 P1/P2 (dcomp / dxva2 / iocp):
 *   1. H43-CNS-01: dxva2 VideoDecoder::GetBuffer returns guest-low (< 2 GiB on i386) tt_heap_alloc memory;
 *      dcomp qi() passes guest-low GUID & out-ptr args into guest COM QueryInterface.
 *   2. H43-CNS-06: dxva2 VideoDecoder::GetCreationParameters post-AppCall RW->RO partial clobber +
 *      SEH unwind during free_arr element Release; DeviceManager9::GetVideoService post-AppCall *piid unmap TOCTOU;
 *      EndFrame/Execute/LockDevice RO/NOACCESS pointer checks.
 *   3. H43-CNS-03: dcomp Visual::AddVisual/SetTransformParent/Commit, FilterEffect::SetInput (normal + cycle),
 *      and iocp NtCreateIoCompletion/NtOpenIoCompletion/NtCreateWaitCompletionPacket named CI sanity.
 *   4. H43-CNS-11: iocp GetQueuedCompletionStatus & NtRemoveIoCompletion post-wait RW->RO partial clobber prevention.
 *   5. H43-CNS-12: iocp tt::KeepErrno preservation across timeouts, limited ports, and NtQueryIoCompletion.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <errno.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static const GUID IID_IUnknown_t                     = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IDirect3DDevice9_t             = { 0xd0223b96, 0xbf7a, 0x43fd, { 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb } };
static const GUID IID_IDirectXVideoDecoderService_t  = { 0xfc51a551, 0xd5e7, 0x11d9, { 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02 } };
static const GUID IID_IDirectXVideoDecoder_t         = { 0xf2b0810a, 0xfd00, 0x43c9, { 0x91, 0x8c, 0xdf, 0x94, 0xe2, 0xd8, 0xef, 0x7d } };
static const GUID IID_IDCompositionDevice_t          = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
static const GUID IID_IDCompositionDevice3_t         = { 0x0987cb06, 0xf916, 0x48bf, { 0x8d, 0x35, 0xce, 0x76, 0x41, 0x78, 0x1b, 0xd9 } };
static const GUID IID_ID3D11Device_t                 = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };

/* ================================================================== 1 & 2. DXVA2 */

typedef struct {
    UINT SampleWidth, SampleHeight, SampleFormat, Format;
    UINT InputSampleFreqNum, InputSampleFreqDen;
    UINT OutputFrameFreqNum, OutputFrameFreqDen;
    UINT UABProtectionLevel, Reserved;
} DXVA2_VideoDesc_t;

typedef struct {
    GUID guidConfigBitstreamEncryption, guidConfigMBcontrolEncryption, guidConfigResidDiffEncryption;
    UINT ConfigBitstreamRaw, ConfigMBcontrolRasterOrder, ConfigResidDiffHost;
    UINT ConfigSpatialResid8, ConfigResid8Subtraction, ConfigSpatialHost8or9Clipping;
    UINT ConfigSpatialResidInterleaved, ConfigIntraResidUnsigned, ConfigResidDiffAccelerator;
    UINT ConfigHostInverseScan, ConfigSpecificIDCT, Config4GroupedCoefs;
    USHORT ConfigMinRenderTargetBuffCount, ConfigDecoderSpecific;
} DXVA2_ConfigPictureDecode_t;

typedef struct {
    UINT NumCompBuffers;
    void *pCompressedBuffers;
    void *pExtensionData;
} DXVA2_DecodeExecuteParams_t;

typedef struct IDirectXVideoDecoder_t IDirectXVideoDecoder_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDirectXVideoDecoder_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDirectXVideoDecoder_t *);
    ULONG   (WINAPI *Release)(IDirectXVideoDecoder_t *);
    HRESULT (WINAPI *GetVideoDecoderService)(IDirectXVideoDecoder_t *, void **);
    HRESULT (WINAPI *GetCreationParameters)(IDirectXVideoDecoder_t *, GUID *, DXVA2_VideoDesc_t *,
                                            DXVA2_ConfigPictureDecode_t *, void ***, UINT *);
    HRESULT (WINAPI *GetBuffer)(IDirectXVideoDecoder_t *, UINT, void **, UINT *);
    HRESULT (WINAPI *ReleaseBuffer)(IDirectXVideoDecoder_t *, UINT);
    HRESULT (WINAPI *BeginFrame)(IDirectXVideoDecoder_t *, void *, void *);
    HRESULT (WINAPI *EndFrame)(IDirectXVideoDecoder_t *, HANDLE *);
    HRESULT (WINAPI *Execute)(IDirectXVideoDecoder_t *, const DXVA2_DecodeExecuteParams_t *);
} IDirectXVideoDecoderV_t;
struct IDirectXVideoDecoder_t { const IDirectXVideoDecoderV_t *vtbl; };

typedef struct IDirectXVideoDecoderService_t IDirectXVideoDecoderService_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDirectXVideoDecoderService_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDirectXVideoDecoderService_t *);
    ULONG   (WINAPI *Release)(IDirectXVideoDecoderService_t *);
    HRESULT (WINAPI *CreateSurface)(IDirectXVideoDecoderService_t *, UINT, UINT, UINT, UINT, UINT, DWORD, DWORD, void **, HANDLE *);
    HRESULT (WINAPI *GetDecoderDeviceGuids)(IDirectXVideoDecoderService_t *, UINT *, GUID **);
    HRESULT (WINAPI *GetDecoderRenderTargets)(IDirectXVideoDecoderService_t *, const GUID *, UINT *, UINT **);
    HRESULT (WINAPI *GetDecoderConfigurations)(IDirectXVideoDecoderService_t *, const GUID *, const void *, void *, UINT *, void **);
    HRESULT (WINAPI *CreateVideoDecoder)(IDirectXVideoDecoderService_t *, const GUID *, const void *, const void *, void **, UINT, IDirectXVideoDecoder_t **);
} IDirectXVideoDecoderServiceV_t;
struct IDirectXVideoDecoderService_t { const IDirectXVideoDecoderServiceV_t *vtbl; };

typedef struct IDirect3DDeviceManager9_t IDirect3DDeviceManager9_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDirect3DDeviceManager9_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDirect3DDeviceManager9_t *);
    ULONG   (WINAPI *Release)(IDirect3DDeviceManager9_t *);
    HRESULT (WINAPI *ResetDevice)(IDirect3DDeviceManager9_t *, void *, UINT);
    HRESULT (WINAPI *OpenDeviceHandle)(IDirect3DDeviceManager9_t *, HANDLE *);
    HRESULT (WINAPI *CloseDeviceHandle)(IDirect3DDeviceManager9_t *, HANDLE);
    HRESULT (WINAPI *TestDevice)(IDirect3DDeviceManager9_t *, HANDLE);
    HRESULT (WINAPI *LockDevice)(IDirect3DDeviceManager9_t *, HANDLE, void **, BOOL);
    HRESULT (WINAPI *UnlockDevice)(IDirect3DDeviceManager9_t *, HANDLE, BOOL);
    HRESULT (WINAPI *GetVideoService)(IDirect3DDeviceManager9_t *, HANDLE, const GUID *, void **);
} IDirect3DDeviceManager9V_t;
struct IDirect3DDeviceManager9_t { const IDirect3DDeviceManager9V_t *vtbl; };

typedef struct { const void *vtbl; LONG refs; int id; } MockObj;

static void *g_protect_ro_page = NULL;
static void *g_unmap_iid_page = NULL;
static int g_throw_on_release_id = -1;
static jmp_buf g_seh_jmp;
static volatile int g_seh_caught = 0;
static const DWORD TEST_SEH_CODE = 0xE0434301u;

static LONG CALLBACK veh_handler(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE) {
        g_seh_caught = 1;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static HRESULT WINAPI mock_d3d9_qi(void *self, const GUID *riid, void **out)
{
    MockObj *m = (MockObj *)self;
    if (IsEqualGUID(riid, &IID_IUnknown_t) || IsEqualGUID(riid, &IID_IDirect3DDevice9_t)) {
        InterlockedIncrement(&m->refs);
        *out = m;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_d3d9_addref(void *self)
{
    MockObj *m = (MockObj *)self;
    if (g_unmap_iid_page) {
        void *p = g_unmap_iid_page;
        g_unmap_iid_page = NULL;
        VirtualFree(p, 0, MEM_RELEASE);
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mock_d3d9_release(void *self)
{
    return (ULONG)InterlockedDecrement(&((MockObj *)self)->refs);
}
static const void *g_d3d9_vtbl[64] = {
    (const void *)mock_d3d9_qi,
    (const void *)mock_d3d9_addref,
    (const void *)mock_d3d9_release,
};

static HRESULT WINAPI mock_surf_qi(void *self, const GUID *riid, void **out)
{
    (void)riid;
    InterlockedIncrement(&((MockObj *)self)->refs);
    *out = self;
    return S_OK;
}
static ULONG WINAPI mock_surf_addref(void *self)
{
    MockObj *m = (MockObj *)self;
    ULONG r = (ULONG)InterlockedIncrement(&m->refs);
    if (g_protect_ro_page && m->id == 2) {
        DWORD old = 0;
        void *p = g_protect_ro_page;
        g_protect_ro_page = NULL;
        VirtualProtect(p, 4096, PAGE_READONLY, &old);
    }
    return r;
}
static ULONG WINAPI mock_surf_release(void *self)
{
    MockObj *m = (MockObj *)self;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (g_throw_on_release_id == m->id) {
        g_throw_on_release_id = -1;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static const void *g_surf_vtbl[4] = {
    (const void *)mock_surf_qi,
    (const void *)mock_surf_addref,
    (const void *)mock_surf_release,
};

static void test_dxva2(void)
{
    HMODULE hdx = LoadLibraryA("dxva2.dll");
    CHECK(hdx != NULL, "LoadLibrary(dxva2.dll) failed");
    if (!hdx) return;

    typedef HRESULT (WINAPI *create_vs_t)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *create_dm_t)(UINT *, IDirect3DDeviceManager9_t **);
    create_vs_t pCreateVS = (create_vs_t)GetProcAddress(hdx, "DXVA2CreateVideoService");
    create_dm_t pCreateDM = (create_dm_t)GetProcAddress(hdx, "DXVA2CreateDirect3DDeviceManager9");
    CHECK(pCreateVS && pCreateDM, "dxva2 exports missing");
    if (!pCreateVS || !pCreateDM) return;

    MockObj dev = { g_d3d9_vtbl, 1, 0 };
    IDirectXVideoDecoderService_t *svc = NULL;
    HRESULT hr = pCreateVS(&dev, &IID_IDirectXVideoDecoderService_t, (void **)&svc);
    CHECK(hr == S_OK && svc != NULL, "DXVA2CreateVideoService hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !svc) return;

    MockObj s[3] = {
        { g_surf_vtbl, 1, 0 },
        { g_surf_vtbl, 1, 1 },
        { g_surf_vtbl, 1, 2 },
    };
    void *rts_in[3] = { &s[0], &s[1], &s[2] };
    GUID dev_guid = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    DXVA2_VideoDesc_t desc;
    memset(&desc, 0, sizeof(desc));
    desc.SampleWidth = 1280;
    desc.SampleHeight = 720;
    desc.Format = 0x3231564eu; /* NV12 */
    DXVA2_ConfigPictureDecode_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.ConfigBitstreamRaw = 1;

    IDirectXVideoDecoder_t *dec = NULL;
    hr = svc->vtbl->CreateVideoDecoder(svc, &dev_guid, &desc, &cfg, rts_in, 3, &dec);
    CHECK(hr == S_OK && dec != NULL, "CreateVideoDecoder hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !dec) { svc->vtbl->Release(svc); return; }

    /* H43-CNS-01: VideoDecoder::GetBuffer must return guest-low (< 2 GiB on i386) memory */
    hr = dec->vtbl->BeginFrame(dec, &s[0], NULL);
    CHECK(hr == S_OK, "BeginFrame hr=0x%lx", (unsigned long)hr);
    void *buf0 = NULL, *buf5 = NULL;
    UINT sz0 = 0, sz5 = 0;
    hr = dec->vtbl->GetBuffer(dec, 0, &buf0, &sz0);
    CHECK(hr == S_OK && buf0 != NULL && sz0 >= 4096u, "GetBuffer(0) hr=0x%lx ptr=%p sz=%u", (unsigned long)hr, buf0, sz0);
    hr = dec->vtbl->GetBuffer(dec, 5, &buf5, &sz5);
    CHECK(hr == S_OK && buf5 != NULL && sz5 >= 65536u, "GetBuffer(5) hr=0x%lx ptr=%p sz=%u", (unsigned long)hr, buf5, sz5);
    if (buf0 && buf5) {
        if (sizeof(void *) == 4) {
            CHECK((uintptr_t)buf0 < 0x80000000u, "i386 GetBuffer(0) > 2 GiB: %p", buf0);
            CHECK((uintptr_t)buf5 < 0x80000000u, "i386 GetBuffer(5) > 2 GiB: %p", buf5);
        }
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(buf0, &mbi, sizeof(mbi)) != 0, "VirtualQuery(buf0) failed");
        CHECK(IsBadWritePtr(buf0, sz0) == 0, "IsBadWritePtr(buf0) failed");
        CHECK(IsBadWritePtr(buf5, sz5) == 0, "IsBadWritePtr(buf5) failed");
        memset(buf0, 0x5A, sz0);
        memset(buf5, 0xA5, sz5);
    }
    CHECK(dec->vtbl->ReleaseBuffer(dec, 0) == S_OK, "ReleaseBuffer(0)");
    CHECK(dec->vtbl->ReleaseBuffer(dec, 5) == S_OK, "ReleaseBuffer(5)");

    /* H43-CNS-06: EndFrame / Execute RO & NOACCESS pointer checks */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page && na_page, "VirtualAlloc ro/na failed");
    CHECK(dec->vtbl->EndFrame(dec, (HANDLE *)ro_page) == E_POINTER, "EndFrame(RO) != E_POINTER");
    CHECK(dec->vtbl->Execute(dec, (const DXVA2_DecodeExecuteParams_t *)na_page) == E_POINTER, "Execute(NOACCESS) != E_POINTER");
    CHECK(dec->vtbl->EndFrame(dec, NULL) == S_OK, "EndFrame(NULL)");

    /* H43-CNS-06: GetCreationParameters post-AppCall RW->RO partial clobber prevention */
    void *rw_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *flip_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rw_page && flip_page, "VirtualAlloc rw/flip failed");
    GUID *out_guid = (GUID *)rw_page;
    DXVA2_VideoDesc_t *out_desc = (DXVA2_VideoDesc_t *)((char *)rw_page + 64);
    DXVA2_ConfigPictureDecode_t *out_cfg = (DXVA2_ConfigPictureDecode_t *)((char *)rw_page + 256);
    void **out_rts = NULL;
    UINT *out_num = (UINT *)flip_page;
    memset(out_guid, 0xAA, sizeof(*out_guid));
    memset(out_desc, 0xBB, sizeof(*out_desc));
    memset(out_cfg, 0xCC, sizeof(*out_cfg));
    LONG base0 = s[0].refs, base1 = s[1].refs, base2 = s[2].refs;

    g_protect_ro_page = flip_page;
    hr = dec->vtbl->GetCreationParameters(dec, out_guid, out_desc, out_cfg, &out_rts, out_num);
    CHECK(hr == E_POINTER, "GetCreationParameters post-AppCall RO expected E_POINTER got 0x%lx", (unsigned long)hr);
    CHECK(((unsigned char *)out_guid)[0] == 0xAA && ((unsigned char *)out_guid)[15] == 0xAA,
          "GetCreationParameters clobbered RW pDeviceGuid on RO pNumSurfaces");
    CHECK(((unsigned char *)out_desc)[0] == 0xBB && ((unsigned char *)out_cfg)[0] == 0xCC,
          "GetCreationParameters clobbered RW pVideoDesc/pConfig on RO pNumSurfaces");
    CHECK(s[0].refs == base0 && s[1].refs == base1 && s[2].refs == base2,
          "GetCreationParameters leaked surface refs on RO fault: %ld %ld %ld vs %ld %ld %ld",
          s[0].refs, s[1].refs, s[2].refs, base0, base1, base2);

    /* H43-CNS-06: SEH unwind during free_arr element Release must drain remaining surfaces */
    DWORD oldp = 0;
    VirtualProtect(flip_page, 4096, PAGE_READWRITE, &oldp);
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    g_seh_caught = 0;
    g_protect_ro_page = flip_page;
    g_throw_on_release_id = 1; /* arr drains s[2], then s[1] throws SEH -> UnwindUndo must still release s[0]! */
    if (setjmp(g_seh_jmp) == 0) {
        (void)dec->vtbl->GetCreationParameters(dec, out_guid, out_desc, out_cfg, &out_rts, out_num);
    }
    RemoveVectoredExceptionHandler(veh);
    CHECK(g_seh_caught == 1, "SEH unwind was not triggered in free_arr");
    CHECK(s[0].refs == base0 && s[1].refs == base1 && s[2].refs == base2,
          "SEH unwind in free_arr leaked surface refs: %ld %ld %ld vs %ld %ld %ld",
          s[0].refs, s[1].refs, s[2].refs, base0, base1, base2);

    dec->vtbl->Release(dec);
    svc->vtbl->Release(svc);
    VirtualFree(rw_page, 0, MEM_RELEASE);
    VirtualFree(flip_page, 0, MEM_RELEASE);

    /* H43-CNS-06: DeviceManager9::GetVideoService post-AppCall *piid unmap TOCTOU + LockDevice RO */
    UINT token = 0;
    IDirect3DDeviceManager9_t *dm = NULL;
    hr = pCreateDM(&token, &dm);
    CHECK(hr == S_OK && dm != NULL, "DXVA2CreateDirect3DDeviceManager9 hr=0x%lx", (unsigned long)hr);
    if (hr == S_OK && dm) {
        hr = dm->vtbl->ResetDevice(dm, &dev, token);
        CHECK(hr == S_OK, "ResetDevice hr=0x%lx", (unsigned long)hr);
        HANDLE dh = NULL;
        hr = dm->vtbl->OpenDeviceHandle(dm, &dh);
        CHECK(hr == S_OK && dh != NULL, "OpenDeviceHandle hr=0x%lx", (unsigned long)hr);
        CHECK(dm->vtbl->LockDevice(dm, dh, (void **)ro_page, FALSE) == E_POINTER, "LockDevice(RO) != E_POINTER");

        GUID *iid_page = (GUID *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(iid_page != NULL, "VirtualAlloc iid_page failed");
        if (iid_page) {
            *iid_page = IID_IDirectXVideoDecoderService_t;
            g_unmap_iid_page = iid_page; /* freed inside dev->AddRef() during h_.device()! */
            void *vs_out = NULL;
            hr = dm->vtbl->GetVideoService(dm, dh, iid_page, &vs_out);
            CHECK(hr == S_OK && vs_out != NULL, "GetVideoService after *piid unmap hr=0x%lx", (unsigned long)hr);
            if (vs_out) {
                IDirectXVideoDecoderService_t *ds = (IDirectXVideoDecoderService_t *)vs_out;
                ds->vtbl->Release(ds);
            }
            if (g_unmap_iid_page) {
                VirtualFree(g_unmap_iid_page, 0, MEM_RELEASE);
                g_unmap_iid_page = NULL;
            }
        }
        dm->vtbl->CloseDeviceHandle(dm, dh);
        dm->vtbl->Release(dm);
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);
}

/* ================================================================== 3. DCOMP */

static int g_dcomp_qi_calls = 0;
static int g_dcomp_qi_high_ptr = 0;

static HRESULT WINAPI mock_dcomp_dev_qi(void *self, const GUID *riid, void **out)
{
    (void)self;
    g_dcomp_qi_calls++;
    if (sizeof(void *) == 4) {
        if ((uintptr_t)riid >= 0x80000000u || (uintptr_t)out >= 0x80000000u)
            g_dcomp_qi_high_ptr++;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_dcomp_dev_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI mock_dcomp_dev_release(void *self) { (void)self; return 1; }
static const void *g_mock_dcomp_dev_vtbl[4] = {
    (const void *)mock_dcomp_dev_qi,
    (const void *)mock_dcomp_dev_addref,
    (const void *)mock_dcomp_dev_release,
};

typedef struct IDCompVisual_t IDCompVisual_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDCompVisual_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDCompVisual_t *);
    ULONG   (WINAPI *Release)(IDCompVisual_t *);
    HRESULT (WINAPI *SetOffsetXA)(IDCompVisual_t *, void *);
    HRESULT (WINAPI *SetOffsetX)(IDCompVisual_t *, float);
    HRESULT (WINAPI *SetOffsetYA)(IDCompVisual_t *, void *);
    HRESULT (WINAPI *SetOffsetY)(IDCompVisual_t *, float);
    HRESULT (WINAPI *SetTransformA)(IDCompVisual_t *, void *);
    HRESULT (WINAPI *SetTransform)(IDCompVisual_t *, const void *);
    HRESULT (WINAPI *SetTransformParent)(IDCompVisual_t *, IDCompVisual_t *);
    HRESULT (WINAPI *SetEffect)(IDCompVisual_t *, void *);
    HRESULT (WINAPI *SetBitmapInterpolationMode)(IDCompVisual_t *, UINT);
    HRESULT (WINAPI *SetBorderMode)(IDCompVisual_t *, UINT);
    HRESULT (WINAPI *SetClipA)(IDCompVisual_t *, void *);
    HRESULT (WINAPI *SetClip)(IDCompVisual_t *, const void *);
    HRESULT (WINAPI *SetContent)(IDCompVisual_t *, void *);
    HRESULT (WINAPI *AddVisual)(IDCompVisual_t *, IDCompVisual_t *, BOOL, IDCompVisual_t *);
    HRESULT (WINAPI *RemoveVisual)(IDCompVisual_t *, IDCompVisual_t *);
    HRESULT (WINAPI *RemoveAllVisuals)(IDCompVisual_t *);
} IDCompVisualV_t;
struct IDCompVisual_t { const IDCompVisualV_t *vtbl; };

typedef struct IDCompFilterEffect_t IDCompFilterEffect_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDCompFilterEffect_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDCompFilterEffect_t *);
    ULONG   (WINAPI *Release)(IDCompFilterEffect_t *);
    HRESULT (WINAPI *SetInput)(IDCompFilterEffect_t *, UINT, void *, UINT);
} IDCompFilterEffectV_t;
struct IDCompFilterEffect_t { const IDCompFilterEffectV_t *vtbl; };

typedef struct IDCompDevice3_t IDCompDevice3_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDCompDevice3_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDCompDevice3_t *);
    ULONG   (WINAPI *Release)(IDCompDevice3_t *);
    HRESULT (WINAPI *Commit)(IDCompDevice3_t *);
    HRESULT (WINAPI *WaitForCommitCompletion)(IDCompDevice3_t *);
    HRESULT (WINAPI *GetFrameStatistics)(IDCompDevice3_t *, void *);
    HRESULT (WINAPI *CreateVisual)(IDCompDevice3_t *, IDCompVisual_t **);
    void *pad[17];
    HRESULT (WINAPI *CreateGaussianBlurEffect)(IDCompDevice3_t *, IDCompFilterEffect_t **);
} IDCompDevice3V_t;
struct IDCompDevice3_t { const IDCompDevice3V_t *vtbl; };

static void test_dcomp(void)
{
    HMODULE hdc = LoadLibraryA("dcomp.dll");
    CHECK(hdc != NULL, "LoadLibrary(dcomp.dll) failed");
    if (!hdc) return;

    typedef HRESULT (WINAPI *dcomp_create_t)(void *, const GUID *, void **);
    dcomp_create_t pCreate1 = (dcomp_create_t)GetProcAddress(hdc, "DCompositionCreateDevice");
    dcomp_create_t pCreate3 = (dcomp_create_t)GetProcAddress(hdc, "DCompositionCreateDevice3");
    CHECK(pCreate1 && pCreate3, "dcomp exports missing");
    if (!pCreate1 || !pCreate3) return;

    /* H43-CNS-01: qi() in dcomp.cpp must pass guest-low (< 2 GiB on i386) riid and ppv */
    MockObj mock_dev = { g_mock_dcomp_dev_vtbl, 1, 0 };
    void *out_dev = NULL;
    g_dcomp_qi_calls = 0;
    g_dcomp_qi_high_ptr = 0;
    HRESULT hr = pCreate1(&mock_dev, &IID_IDCompositionDevice_t, &out_dev);
    CHECK(hr == E_INVALIDARG && out_dev == NULL, "DCompositionCreateDevice(mock) hr=0x%lx", (unsigned long)hr);
    CHECK(g_dcomp_qi_calls > 0 && g_dcomp_qi_high_ptr == 0,
          "dcomp qi() passed high (>2 GiB) ptrs on i386: calls=%d high=%d", g_dcomp_qi_calls, g_dcomp_qi_high_ptr);

    /* H43-CNS-03: Visual AddVisual / SetTransformParent / Commit + FilterEffect SetInput (normal + cycle) */
    IDCompDevice3_t *dev1 = NULL, *dev3 = NULL;
    hr = pCreate1(NULL, &IID_IDCompositionDevice_t, (void **)&dev1);
    CHECK(hr == S_OK && dev1 != NULL, "DCompositionCreateDevice(NULL) hr=0x%lx", (unsigned long)hr);
    if (hr == S_OK && dev1) {
        hr = dev1->vtbl->QueryInterface(dev1, &IID_IDCompositionDevice3_t, (void **)&dev3);
        dev1->vtbl->Release(dev1);
    }
    CHECK(hr == S_OK && dev3 != NULL, "QI IDCompositionDevice3 hr=0x%lx", (unsigned long)hr);
    if (hr == S_OK && dev3) {
        IDCompVisual_t *v1 = NULL, *v2 = NULL;
        CHECK(dev3->vtbl->CreateVisual(dev3, &v1) == S_OK && v1, "CreateVisual 1");
        CHECK(dev3->vtbl->CreateVisual(dev3, &v2) == S_OK && v2, "CreateVisual 2");
        if (v1 && v2) {
            CHECK(v1->vtbl->AddVisual(v1, v2, TRUE, NULL) == S_OK, "AddVisual");
            CHECK(v2->vtbl->SetTransformParent(v2, v1) == S_OK, "SetTransformParent");
            CHECK(dev3->vtbl->Commit(dev3) == S_OK, "Commit");
            CHECK(v1->vtbl->RemoveVisual(v1, v2) == S_OK, "RemoveVisual");
            v2->vtbl->Release(v2);
            v1->vtbl->Release(v1);
        }
        IDCompFilterEffect_t *fe1 = NULL, *fe2 = NULL;
        CHECK(dev3->vtbl->CreateGaussianBlurEffect(dev3, &fe1) == S_OK && fe1, "CreateGaussianBlurEffect 1");
        CHECK(dev3->vtbl->CreateGaussianBlurEffect(dev3, &fe2) == S_OK && fe2, "CreateGaussianBlurEffect 2");
        if (fe1 && fe2) {
            CHECK(fe1->vtbl->SetInput(fe1, 0, fe2, 0) == S_OK, "Filter SetInput normal");
            CHECK(fe2->vtbl->SetInput(fe2, 0, fe1, 0) == S_OK, "Filter SetInput cycle");
            fe2->vtbl->Release(fe2);
            fe1->vtbl->Release(fe1);
        }
        dev3->vtbl->Release(dev3);
    }
}

/* ================================================================== 4 & 5. IOCP */

typedef struct {
    union { LONG Status; void *Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_t;

typedef struct {
    USHORT Length, MaximumLength;
    WCHAR *Buffer;
} UNICODE_STRING_t;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_t *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OBJECT_ATTRIBUTES_t;

typedef LONG (WINAPI *nt_remove_iocp_t)(HANDLE, ULONG_PTR *, void **, IO_STATUS_BLOCK_t *, LONGLONG *);
typedef LONG (WINAPI *nt_remove_iocp_ex_t)(HANDLE, void *, ULONG, ULONG *, LONGLONG *, BOOLEAN);
typedef LONG (WINAPI *nt_query_iocp_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG (WINAPI *nt_create_iocp_t)(HANDLE *, DWORD, OBJECT_ATTRIBUTES_t *, ULONG);
typedef LONG (WINAPI *nt_open_iocp_t)(HANDLE *, DWORD, OBJECT_ATTRIBUTES_t *);
typedef LONG (WINAPI *nt_create_wcp_t)(HANDLE *, DWORD, OBJECT_ATTRIBUTES_t *);

typedef struct {
    ULONG_PTR CompletionKey;
    ULONG_PTR CompletionValue;
    IO_STATUS_BLOCK_t IoStatusBlock;
} FIOCI_t;

typedef struct {
    HANDLE port;
    HANDLE ready_ev;
    OVERLAPPED_ENTRY *entries;
    ULONG *removed;
    BOOL ok;
    DWORD gle;
} GqcsExArgs;

static DWORD WINAPI gqcs_ex_waiter(void *arg)
{
    GqcsExArgs *a = (GqcsExArgs *)arg;
    SetEvent(a->ready_ev);
    a->ok = GetQueuedCompletionStatusEx(a->port, a->entries, 2, a->removed, 5000, FALSE);
    a->gle = GetLastError();
    return 0;
}

typedef struct {
    nt_remove_iocp_ex_t fn;
    HANDLE port;
    HANDLE ready_ev;
    FIOCI_t *info;
    ULONG *written;
    LONG st;
} NtRemoveExArgs;

static DWORD WINAPI nt_remove_ex_waiter(void *arg)
{
    NtRemoveExArgs *a = (NtRemoveExArgs *)arg;
    LONGLONG to = -50000000LL;
    SetEvent(a->ready_ev);
    a->st = a->fn(a->port, a->info, 2, a->written, &to, FALSE);
    return 0;
}

typedef struct {
    HANDLE port;
    HANDLE ready_ev;
    DWORD *pBytes;
    ULONG_PTR *pKey;
    OVERLAPPED **pOv;
    BOOL ok;
    DWORD gle;
} GqcsArgs;

static DWORD WINAPI gqcs_waiter(void *arg)
{
    GqcsArgs *a = (GqcsArgs *)arg;
    SetEvent(a->ready_ev);
    a->ok = GetQueuedCompletionStatus(a->port, a->pBytes, a->pKey, a->pOv, 5000);
    a->gle = GetLastError();
    return 0;
}

typedef struct {
    nt_remove_iocp_t fn;
    HANDLE port;
    HANDLE ready_ev;
    ULONG_PTR *pKey;
    void **pCtx;
    IO_STATUS_BLOCK_t *pIosb;
    LONG st;
} NtRemoveArgs;

static DWORD WINAPI nt_remove_waiter(void *arg)
{
    NtRemoveArgs *a = (NtRemoveArgs *)arg;
    LONGLONG to = -50000000LL; /* 5 s */
    SetEvent(a->ready_ev);
    a->st = a->fn(a->port, a->pKey, a->pCtx, a->pIosb, &to);
    return 0;
}

static void test_iocp(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    nt_remove_iocp_t pNtRemove = (nt_remove_iocp_t)GetProcAddress(hnt, "NtRemoveIoCompletion");
    nt_remove_iocp_ex_t pNtRemoveEx = (nt_remove_iocp_ex_t)GetProcAddress(hnt, "NtRemoveIoCompletionEx");
    nt_query_iocp_t pNtQuery = (nt_query_iocp_t)GetProcAddress(hnt, "NtQueryIoCompletion");
    nt_create_iocp_t pNtCreate = (nt_create_iocp_t)GetProcAddress(hnt, "NtCreateIoCompletion");
    nt_open_iocp_t pNtOpen = (nt_open_iocp_t)GetProcAddress(hnt, "NtOpenIoCompletion");
    nt_create_wcp_t pNtCreateWcp = (nt_create_wcp_t)GetProcAddress(hnt, "NtCreateWaitCompletionPacket");
    CHECK(pNtRemove && pNtRemoveEx && pNtQuery && pNtCreate && pNtOpen && pNtCreateWcp, "ntdll iocp exports missing");
    if (!pNtRemove || !pNtRemoveEx || !pNtQuery || !pNtCreate || !pNtOpen || !pNtCreateWcp) return;

    /* H43-CNS-11: GetQueuedCompletionStatus post-wait RW->RO partial clobber */
    {
        HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        DWORD *pBytes = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        ULONG_PTR *pKey = (ULONG_PTR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        OVERLAPPED **pOv = (OVERLAPPED **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(port && ev && pBytes && pKey && pOv, "GQCS setup failed");
        if (port && ev && pBytes && pKey && pOv) {
            *pBytes = 0x11223344u;
            *pKey = (ULONG_PTR)0x55667788u;
            *pOv = (OVERLAPPED *)(uintptr_t)0x1234;
            GqcsArgs a = { port, ev, pBytes, pKey, pOv, TRUE, 0 };
            HANDLE th = CreateThread(NULL, 0, gqcs_waiter, &a, 0, NULL);
            WaitForSingleObject(ev, 2000);
            Sleep(40);
            DWORD old = 0;
            VirtualProtect(pOv, 4096, PAGE_READONLY, &old);
            PostQueuedCompletionStatus(port, 99, 0xCAFE, (LPOVERLAPPED)(uintptr_t)0xABCD);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(a.ok == FALSE && a.gle == ERROR_NOACCESS,
                  "GQCS post-wait RO expected FALSE/998 got %d/%lu", a.ok, (unsigned long)a.gle);
            CHECK(*pBytes == 0x11223344u && *pKey == (ULONG_PTR)0x55667788u,
                  "GQCS clobbered RW bytes/key on RO ov: bytes=0x%lx key=0x%lx",
                  (unsigned long)*pBytes, (unsigned long)*pKey);
        }
        if (pBytes) VirtualFree(pBytes, 0, MEM_RELEASE);
        if (pKey) VirtualFree(pKey, 0, MEM_RELEASE);
        if (pOv) VirtualFree(pOv, 0, MEM_RELEASE);
        if (ev) CloseHandle(ev);
        if (port) CloseHandle(port);
    }

    /* H43-CNS-11: NtRemoveIoCompletion post-wait RW->RO partial clobber */
    {
        HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        ULONG_PTR *pKey = (ULONG_PTR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        void **pCtx = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        IO_STATUS_BLOCK_t *pIosb = (IO_STATUS_BLOCK_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(port && ev && pKey && pCtx && pIosb, "NtRemove setup failed");
        if (port && ev && pKey && pCtx && pIosb) {
            *pKey = (ULONG_PTR)0x22334455u;
            *pCtx = (void *)(uintptr_t)0x66778899u;
            NtRemoveArgs a = { pNtRemove, port, ev, pKey, pCtx, pIosb, 0 };
            HANDLE th = CreateThread(NULL, 0, nt_remove_waiter, &a, 0, NULL);
            WaitForSingleObject(ev, 2000);
            Sleep(40);
            DWORD old = 0;
            VirtualProtect(pIosb, 4096, PAGE_READONLY, &old);
            PostQueuedCompletionStatus(port, 77, 0xBEEF, (LPOVERLAPPED)(uintptr_t)0x4321);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK((ULONG)a.st == 0xC0000005u, "NtRemove post-wait RO expected 0xC0000005 got 0x%lx", (unsigned long)a.st);
            CHECK(*pKey == (ULONG_PTR)0x22334455u && *pCtx == (void *)(uintptr_t)0x66778899u,
                  "NtRemove clobbered RW key/ctx on RO iosb: key=0x%lx ctx=%p",
                  (unsigned long)*pKey, *pCtx);
        }
        if (pKey) VirtualFree(pKey, 0, MEM_RELEASE);
        if (pCtx) VirtualFree(pCtx, 0, MEM_RELEASE);
        if (pIosb) VirtualFree(pIosb, 0, MEM_RELEASE);
        if (ev) CloseHandle(ev);
        if (port) CloseHandle(port);
    }

    /* H43-CNS-11 sibling: GetQueuedCompletionStatusEx post-wait RW->RO partial clobber */
    {
        HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        OVERLAPPED_ENTRY *entries = (OVERLAPPED_ENTRY *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        ULONG *removed = (ULONG *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(port && ev && entries && removed, "GQCSEx setup failed");
        if (port && ev && entries && removed) {
            entries[0].lpCompletionKey = (ULONG_PTR)0x33445566u;
            *removed = 0x99u;
            GqcsExArgs a = { port, ev, entries, removed, TRUE, 0 };
            HANDLE th = CreateThread(NULL, 0, gqcs_ex_waiter, &a, 0, NULL);
            WaitForSingleObject(ev, 2000);
            Sleep(40);
            DWORD old = 0;
            VirtualProtect(removed, 4096, PAGE_READONLY, &old);
            PostQueuedCompletionStatus(port, 42, 0xFACE, (LPOVERLAPPED)(uintptr_t)0x1111);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(a.ok == FALSE && a.gle == ERROR_NOACCESS,
                  "GQCSEx post-wait RO expected FALSE/998 got %d/%lu", a.ok, (unsigned long)a.gle);
            CHECK(entries[0].lpCompletionKey == (ULONG_PTR)0x33445566u,
                  "GQCSEx clobbered RW entries[0] on RO removed: key=0x%lx", (unsigned long)entries[0].lpCompletionKey);
        }
        if (entries) VirtualFree(entries, 0, MEM_RELEASE);
        if (removed) VirtualFree(removed, 0, MEM_RELEASE);
        if (ev) CloseHandle(ev);
        if (port) CloseHandle(port);
    }

    /* H43-CNS-11 sibling: NtRemoveIoCompletionEx post-wait RW->RO partial clobber */
    {
        HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        FIOCI_t *info = (FIOCI_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        ULONG *written = (ULONG *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(port && ev && info && written, "NtRemoveEx setup failed");
        if (port && ev && info && written) {
            *written = 0x778899AAu;
            NtRemoveExArgs a = { pNtRemoveEx, port, ev, info, written, 0 };
            HANDLE th = CreateThread(NULL, 0, nt_remove_ex_waiter, &a, 0, NULL);
            WaitForSingleObject(ev, 2000);
            Sleep(40);
            DWORD old = 0;
            VirtualProtect(info, 4096, PAGE_READONLY, &old);
            PostQueuedCompletionStatus(port, 55, 0xDEAD, (LPOVERLAPPED)(uintptr_t)0x2222);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK((ULONG)a.st == 0xC0000005u, "NtRemoveEx post-wait RO expected 0xC0000005 got 0x%lx", (unsigned long)a.st);
            CHECK(*written == 0x778899AAu, "NtRemoveEx clobbered RW written on RO info: written=0x%lx", (unsigned long)*written);
        }
        if (info) VirtualFree(info, 0, MEM_RELEASE);
        if (written) VirtualFree(written, 0, MEM_RELEASE);
        if (ev) CloseHandle(ev);
        if (port) CloseHandle(port);
    }

    /* H43-CNS-12: tt::KeepErrno across IOCP timeout, limited port, and NtQueryIoCompletion */
    {
        HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        CHECK(port != NULL, "CreateIoCompletionPort failed");
        if (port) {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            OVERLAPPED *ov = NULL;
            errno = 77;
            BOOL ok = GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1);
            CHECK(!ok && GetLastError() == WAIT_TIMEOUT, "GQCS timeout expected");
            CHECK(errno == 77, "GQCS timeout clobbered errno: got %d expected 77", errno);

            ULONG_PTR nkey = 0;
            void *nctx = NULL;
            IO_STATUS_BLOCK_t iosb = { { 0 }, 0 };
            LONGLONG to = -10000LL; /* 1 ms */
            errno = 77;
            LONG st = pNtRemove(port, &nkey, &nctx, &iosb, &to);
            CHECK(st == 0x102, "NtRemove timeout expected 0x102 got 0x%lx", (unsigned long)st);
            CHECK(errno == 77, "NtRemove timeout clobbered errno: got %d expected 77", errno);

            ULONG depth = 0, ret_len = 0;
            errno = 77;
            st = pNtQuery(port, 0, &depth, sizeof(depth), &ret_len);
            CHECK(st == 0 && depth == 0 && ret_len == sizeof(depth), "NtQueryIoCompletion st=0x%lx", (unsigned long)st);
            CHECK(errno == 77, "NtQueryIoCompletion clobbered errno: got %d expected 77", errno);
            CloseHandle(port);
        }
    }

    /* H43-CNS-03: Named IOCP & WCP creation/open (OBJ_CASE_INSENSITIVE zero-alloc iocp_name_eq) */
    {
        WCHAR nm1[] = L"\\BaseNamedObjects\\H43CnsTestIocpName";
        WCHAR nm2[] = L"\\BaseNamedObjects\\h43cnstestiocpname";
        UNICODE_STRING_t us1 = { (USHORT)(sizeof(nm1) - sizeof(WCHAR)), (USHORT)sizeof(nm1), nm1 };
        UNICODE_STRING_t us2 = { (USHORT)(sizeof(nm2) - sizeof(WCHAR)), (USHORT)sizeof(nm2), nm2 };
        OBJECT_ATTRIBUTES_t oa1 = { sizeof(oa1), NULL, &us1, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
        OBJECT_ATTRIBUTES_t oa2 = { sizeof(oa2), NULL, &us2, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
        HANDLE h1 = NULL, h2 = NULL;
        LONG st = pNtCreate(&h1, 0x001F0003u, &oa1, 1);
        CHECK(st == 0 && h1 != NULL, "NtCreateIoCompletion named st=0x%lx", (unsigned long)st);
        if (st == 0 && h1) {
            st = pNtOpen(&h2, 0x001F0003u, &oa2);
            CHECK(st == 0 && h2 != NULL, "NtOpenIoCompletion CI st=0x%lx", (unsigned long)st);
            if (h2) CloseHandle(h2);
            CloseHandle(h1);
        }

        WCHAR wnm1[] = L"\\BaseNamedObjects\\H43CnsTestWcpName";
        UNICODE_STRING_t wus1 = { (USHORT)(sizeof(wnm1) - sizeof(WCHAR)), (USHORT)sizeof(wnm1), wnm1 };
        OBJECT_ATTRIBUTES_t woa1 = { sizeof(woa1), NULL, &wus1, 0x40, NULL, NULL };
        HANDLE wh1 = NULL;
        st = pNtCreateWcp(&wh1, 0x001F0003u, &woa1);
        CHECK(st == 0 && wh1 != NULL, "NtCreateWaitCompletionPacket named st=0x%lx", (unsigned long)st);
        if (wh1) CloseHandle(wh1);
    }
}

int main(void)
{
    test_dxva2();
    test_dcomp();
    test_iocp();
    if (g_fails) {
        printf("TEST_H43_P1_CNS_DCOMP_DXVA_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H43_P1_CNS_DCOMP_DXVA_1440 OK\n");
    return 0;
}
