/* Regression test for Bug Hunt 40 P0/P1 batch:
 *   1. H40-GPU-02 [P0] src/dxva2.cpp: DxvahdDevice::GetVideoProcessor* (all 6) and
 *      DxvahdVideoProcessor::GetVideoProcess{Blt,Stream}State PRIVATE SelfPin across re-entrant
 *      last-ref Release, DeviceManager9::CloseDeviceHandle SelfPin, and RO out-pointer safety.
 *   2. H40-WSI-04 [P1] src/dcomp.cpp: fault-safe guest out-pointer pokes and DComp device/effect/
 *      target/clip/visual RO & NOACCESS probes.
 *   3. H40-GPU-05 [P1] src/gdiplus_region.cpp: gp_obj_valid handle validation (bogus, deleted,
 *      wrong-kind), guest input/output probes outside GP_LOCK(g), GdipCreateRegionRgnData staging,
 *      GdipGetRegionHRgn safety, and GdipSetClipGraphics invalid-src status.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static void *g_ro = NULL;
static void *g_na = NULL;

/* ================================================================== 1. DXVA2 (H40-GPU-02) */

static const GUID IID_IDirect3DDevice9_t   = { 0xd0223b96, 0xbf7a, 0x43fd, { 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb } };
static const GUID IID_IDirect3DDevice9Ex_t = { 0xb18b10ce, 0x2649, 0x405a, { 0x87, 0x0f, 0x95, 0xf7, 0x77, 0xd4, 0x31, 0x3a } };
static const GUID TEST_SW_VP_GUID = { 0x40021122, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x02 } };

typedef struct { UINT Numerator, Denominator; } DXVAHD_RATIONAL_t;
typedef struct {
    UINT InputFrameFormat;
    DXVAHD_RATIONAL_t InputFrameRate;
    UINT InputWidth, InputHeight;
    DXVAHD_RATIONAL_t OutputFrameRate;
    UINT OutputWidth, OutputHeight;
} DXVAHD_CONTENT_DESC_t;
typedef struct {
    UINT DeviceType, DeviceCaps, FeatureCaps, FilterCaps, InputFormatCaps, InputPool;
    UINT OutputFormatCount, InputFormatCount, VideoProcessorCount, MaxInputStreams, MaxStreamStates;
} DXVAHD_VPDEVCAPS_t;
typedef struct { GUID VPGuid; UINT PastFrames, FutureFrames, ProcessorCaps, ITelecineCaps, CustomRateCount; } DXVAHD_VPCAPS_t;
typedef struct { DXVAHD_RATIONAL_t CustomRate; UINT OutputFrames; BOOL InputInterlaced; UINT InputFramesOrFields; } DXVAHD_CUSTOM_RATE_t;
typedef struct { INT Minimum, Maximum, Default; float Multiplier; } DXVAHD_FILTER_RANGE_t;
typedef struct { GUID Guid; UINT DataSize; void *pData; } DXVAHD_PRIVATE_DATA_t;

typedef struct IDXVAHD_VideoProcessor_t IDXVAHD_VideoProcessor_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDXVAHD_VideoProcessor_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDXVAHD_VideoProcessor_t *);
    ULONG   (WINAPI *Release)(IDXVAHD_VideoProcessor_t *);
    HRESULT (WINAPI *SetVideoProcessBltState)(IDXVAHD_VideoProcessor_t *, UINT, UINT, const void *);
    HRESULT (WINAPI *GetVideoProcessBltState)(IDXVAHD_VideoProcessor_t *, UINT, UINT, void *);
    HRESULT (WINAPI *SetVideoProcessStreamState)(IDXVAHD_VideoProcessor_t *, UINT, UINT, UINT, const void *);
    HRESULT (WINAPI *GetVideoProcessStreamState)(IDXVAHD_VideoProcessor_t *, UINT, UINT, UINT, void *);
    HRESULT (WINAPI *VideoProcessBltHD)(IDXVAHD_VideoProcessor_t *, void *, UINT, UINT, const void *);
} IDXVAHD_VideoProcessorV_t;
struct IDXVAHD_VideoProcessor_t { const IDXVAHD_VideoProcessorV_t *vtbl; };

typedef struct IDXVAHD_Device_t IDXVAHD_Device_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDXVAHD_Device_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDXVAHD_Device_t *);
    ULONG   (WINAPI *Release)(IDXVAHD_Device_t *);
    HRESULT (WINAPI *CreateVideoSurface)(IDXVAHD_Device_t *, UINT, UINT, UINT, UINT, DWORD, UINT, UINT, void **, HANDLE *);
    HRESULT (WINAPI *GetVideoProcessorDeviceCaps)(IDXVAHD_Device_t *, DXVAHD_VPDEVCAPS_t *);
    HRESULT (WINAPI *GetVideoProcessorOutputFormats)(IDXVAHD_Device_t *, UINT, UINT *);
    HRESULT (WINAPI *GetVideoProcessorInputFormats)(IDXVAHD_Device_t *, UINT, UINT *);
    HRESULT (WINAPI *GetVideoProcessorCaps)(IDXVAHD_Device_t *, UINT, DXVAHD_VPCAPS_t *);
    HRESULT (WINAPI *GetVideoProcessorCustomRates)(IDXVAHD_Device_t *, const GUID *, UINT, DXVAHD_CUSTOM_RATE_t *);
    HRESULT (WINAPI *GetVideoProcessorFilterRange)(IDXVAHD_Device_t *, UINT, DXVAHD_FILTER_RANGE_t *);
    HRESULT (WINAPI *CreateVideoProcessor)(IDXVAHD_Device_t *, const GUID *, IDXVAHD_VideoProcessor_t **);
} IDXVAHD_DeviceV_t;
struct IDXVAHD_Device_t { const IDXVAHD_DeviceV_t *vtbl; };

typedef struct {
    HRESULT (WINAPI *CreateDevice)(void *, HANDLE *);
    HRESULT (WINAPI *ProposeVideoPrivateFormat)(HANDLE, UINT *);
    HRESULT (WINAPI *GetVideoProcessorDeviceCaps)(HANDLE, const DXVAHD_CONTENT_DESC_t *, UINT, DXVAHD_VPDEVCAPS_t *);
    HRESULT (WINAPI *GetVideoProcessorOutputFormats)(HANDLE, const DXVAHD_CONTENT_DESC_t *, UINT, UINT, UINT *);
    HRESULT (WINAPI *GetVideoProcessorInputFormats)(HANDLE, const DXVAHD_CONTENT_DESC_t *, UINT, UINT, UINT *);
    HRESULT (WINAPI *GetVideoProcessorCaps)(HANDLE, const DXVAHD_CONTENT_DESC_t *, UINT, UINT, DXVAHD_VPCAPS_t *);
    HRESULT (WINAPI *GetVideoProcessorCustomRates)(HANDLE, const GUID *, UINT, DXVAHD_CUSTOM_RATE_t *);
    HRESULT (WINAPI *GetVideoProcessorFilterRange)(HANDLE, UINT, DXVAHD_FILTER_RANGE_t *);
    HRESULT (WINAPI *DestroyDevice)(HANDLE);
    HRESULT (WINAPI *CreateVideoProcessor)(HANDLE, const GUID *, HANDLE *);
    HRESULT (WINAPI *SetVideoProcessBltState)(HANDLE, UINT, UINT, const void *);
    HRESULT (WINAPI *GetVideoProcessBltStatePrivate)(HANDLE, DXVAHD_PRIVATE_DATA_t *);
    HRESULT (WINAPI *SetVideoProcessStreamState)(HANDLE, UINT, UINT, UINT, const void *);
    HRESULT (WINAPI *GetVideoProcessStreamStatePrivate)(HANDLE, UINT, DXVAHD_PRIVATE_DATA_t *);
    HRESULT (WINAPI *VideoProcessBltHD)(HANDLE, void *, UINT, UINT, const void *);
    HRESULT (WINAPI *DestroyVideoProcessor)(HANDLE);
} DXVAHDSW_CALLBACKS_t;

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

typedef struct { const void *vtbl; LONG refs; } MockD3D9;
static HRESULT WINAPI mock_d3d9_qi(void *self, const GUID *riid, void **out)
{
    MockD3D9 *m = (MockD3D9 *)self;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDirect3DDevice9_t) || IsEqualGUID(riid, &IID_IDirect3DDevice9Ex_t)) {
        InterlockedIncrement(&m->refs);
        *out = m;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_d3d9_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD3D9 *)self)->refs); }
static ULONG WINAPI mock_d3d9_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD3D9 *)self)->refs); }

/* Mock IDirect3DStateBlock9 whose Release() drops the last ref on DeviceManager9 */
static IDirect3DDeviceManager9_t *g_drop_dm9 = NULL;
static volatile LONG g_sb_released = 0;
typedef struct { const void *vtbl; LONG refs; } MockSB;
static HRESULT WINAPI sb_qi(void *s, const GUID *r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI sb_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockSB *)s)->refs); }
static ULONG WINAPI sb_release(void *s)
{
    ULONG r = (ULONG)InterlockedDecrement(&((MockSB *)s)->refs);
    InterlockedIncrement(&g_sb_released);
    if (g_drop_dm9) {
        IDirect3DDeviceManager9_t *dm = g_drop_dm9;
        g_drop_dm9 = NULL;
        dm->vtbl->Release(dm);
    }
    return r;
}
static HRESULT WINAPI sb_dummy(void *s) { (void)s; return S_OK; }
static const void *g_sb_vtbl[8] = {
    (const void *)sb_qi, (const void *)sb_addref, (const void *)sb_release,
    (const void *)sb_dummy, (const void *)sb_dummy, (const void *)sb_dummy,
    (const void *)sb_dummy, (const void *)sb_dummy
};
static MockSB g_mock_sb = { g_sb_vtbl, 1 };

static HRESULT WINAPI mock_d3d9_create_sb(void *self, UINT type, void **sb)
{
    (void)self; (void)type;
    InterlockedIncrement(&g_mock_sb.refs);
    *sb = &g_mock_sb;
    return S_OK;
}
static const void *g_d3d9_vtbl[64];

static IDXVAHD_Device_t *g_drop_dev = NULL;
static IDXVAHD_VideoProcessor_t *g_drop_vp = NULL;
static volatile LONG g_dev_destroyed = 0;
static volatile LONG g_vp_destroyed = 0;
static volatile LONG g_cb_premature = 0;
static volatile LONG g_desc_bad = 0;

static void check_desc_and_drop_dev(const DXVAHD_CONTENT_DESC_t *desc)
{
    if (g_drop_dev) {
        IDXVAHD_Device_t *d = g_drop_dev;
        g_drop_dev = NULL;
        d->vtbl->Release(d);
    }
    if (g_dev_destroyed) InterlockedIncrement(&g_cb_premature);
    if (desc && (desc->InputWidth != 1920 || desc->InputHeight != 1080))
        InterlockedIncrement(&g_desc_bad);
}

static HRESULT WINAPI sw_create_dev(void *d3d, HANDLE *h) { (void)d3d; *h = (HANDLE)(uintptr_t)0x101; return S_OK; }
static HRESULT WINAPI sw_destroy_dev(HANDLE h) { (void)h; InterlockedIncrement(&g_dev_destroyed); return S_OK; }
static HRESULT WINAPI sw_get_dev_caps(HANDLE h, const DXVAHD_CONTENT_DESC_t *d, UINT u, DXVAHD_VPDEVCAPS_t *c)
{
    (void)h; (void)u;
    check_desc_and_drop_dev(d);
    memset(c, 0, sizeof(*c));
    c->MaxStreamStates = 4;
    c->OutputFormatCount = 1;
    c->InputFormatCount = 1;
    c->VideoProcessorCount = 1;
    return S_OK;
}
static HRESULT WINAPI sw_get_out_fmts(HANDLE h, const DXVAHD_CONTENT_DESC_t *d, UINT u, UINT n, UINT *f)
{
    (void)h; (void)u;
    check_desc_and_drop_dev(d);
    if (n) f[0] = 22;
    return S_OK;
}
static HRESULT WINAPI sw_get_in_fmts(HANDLE h, const DXVAHD_CONTENT_DESC_t *d, UINT u, UINT n, UINT *f)
{
    (void)h; (void)u;
    check_desc_and_drop_dev(d);
    if (n) f[0] = 22;
    return S_OK;
}
static HRESULT WINAPI sw_get_vp_caps(HANDLE h, const DXVAHD_CONTENT_DESC_t *d, UINT u, UINT n, DXVAHD_VPCAPS_t *c)
{
    (void)h; (void)u;
    check_desc_and_drop_dev(d);
    if (n) { memset(c, 0, sizeof(*c)); c[0].VPGuid = TEST_SW_VP_GUID; }
    return S_OK;
}
static HRESULT WINAPI sw_get_custom_rates(HANDLE h, const GUID *g, UINT n, DXVAHD_CUSTOM_RATE_t *r)
{
    (void)h; (void)g;
    check_desc_and_drop_dev(NULL);
    if (n) { memset(r, 0, sizeof(*r)); r[0].OutputFrames = 2; }
    return S_OK;
}
static HRESULT WINAPI sw_get_filter_range(HANDLE h, UINT flt, DXVAHD_FILTER_RANGE_t *r)
{
    (void)h; (void)flt;
    check_desc_and_drop_dev(NULL);
    r->Minimum = -10; r->Maximum = 10; r->Default = 0; r->Multiplier = 1.0f;
    return S_OK;
}
static HRESULT WINAPI sw_create_vp(HANDLE h, const GUID *g, HANDLE *vp) { (void)h; (void)g; *vp = (HANDLE)(uintptr_t)0x202; return S_OK; }
static HRESULT WINAPI sw_destroy_vp(HANDLE h) { (void)h; InterlockedIncrement(&g_vp_destroyed); return S_OK; }
static HRESULT WINAPI sw_set_blt(HANDLE h, UINT s, UINT sz, const void *d) { (void)h; (void)s; (void)sz; (void)d; return S_OK; }
static HRESULT WINAPI sw_get_blt_priv(HANDLE h, DXVAHD_PRIVATE_DATA_t *d)
{
    (void)h; (void)d;
    if (g_drop_vp) { IDXVAHD_VideoProcessor_t *v = g_drop_vp; g_drop_vp = NULL; v->vtbl->Release(v); }
    if (g_vp_destroyed) InterlockedIncrement(&g_cb_premature);
    return S_OK;
}
static HRESULT WINAPI sw_set_stream(HANDLE h, UINT st, UINT s, UINT sz, const void *d) { (void)h; (void)st; (void)s; (void)sz; (void)d; return S_OK; }
static HRESULT WINAPI sw_get_stream_priv(HANDLE h, UINT st, DXVAHD_PRIVATE_DATA_t *d)
{
    (void)h; (void)st; (void)d;
    if (g_drop_vp) { IDXVAHD_VideoProcessor_t *v = g_drop_vp; g_drop_vp = NULL; v->vtbl->Release(v); }
    if (g_vp_destroyed) InterlockedIncrement(&g_cb_premature);
    return S_OK;
}
static HRESULT WINAPI sw_blt_hd(HANDLE h, void *o, UINT f, UINT n, const void *s) { (void)h; (void)o; (void)f; (void)n; (void)s; return S_OK; }

static HRESULT WINAPI test_sw_plugin(UINT size, void *out)
{
    if (size < sizeof(DXVAHDSW_CALLBACKS_t)) return E_INVALIDARG;
    DXVAHDSW_CALLBACKS_t *cb = (DXVAHDSW_CALLBACKS_t *)out;
    memset(cb, 0, sizeof(*cb));
    cb->CreateDevice = sw_create_dev;
    cb->GetVideoProcessorDeviceCaps = sw_get_dev_caps;
    cb->GetVideoProcessorOutputFormats = sw_get_out_fmts;
    cb->GetVideoProcessorInputFormats = sw_get_in_fmts;
    cb->GetVideoProcessorCaps = sw_get_vp_caps;
    cb->GetVideoProcessorCustomRates = sw_get_custom_rates;
    cb->GetVideoProcessorFilterRange = sw_get_filter_range;
    cb->DestroyDevice = sw_destroy_dev;
    cb->CreateVideoProcessor = sw_create_vp;
    cb->SetVideoProcessBltState = sw_set_blt;
    cb->GetVideoProcessBltStatePrivate = sw_get_blt_priv;
    cb->SetVideoProcessStreamState = sw_set_stream;
    cb->GetVideoProcessStreamStatePrivate = sw_get_stream_priv;
    cb->VideoProcessBltHD = sw_blt_hd;
    cb->DestroyVideoProcessor = sw_destroy_vp;
    return S_OK;
}

static void test_dxva2_h40(void)
{
    HMODULE mod = LoadLibraryA("dxva2.dll");
    CHECK(mod != NULL, "LoadLibrary(dxva2.dll) failed");
    if (!mod) return;

    typedef HRESULT (WINAPI *pDXVAHD_CreateDevice)(void *, const DXVAHD_CONTENT_DESC_t *, UINT, void *, IDXVAHD_Device_t **);
    typedef HRESULT (WINAPI *pDXVA2CreateDM9)(UINT *, IDirect3DDeviceManager9_t **);
    pDXVAHD_CreateDevice fn_create = (pDXVAHD_CreateDevice)GetProcAddress(mod, "DXVAHD_CreateDevice");
    pDXVA2CreateDM9 fn_dm9 = (pDXVA2CreateDM9)GetProcAddress(mod, "DXVA2CreateDirect3DDeviceManager9");
    CHECK(fn_create != NULL && fn_dm9 != NULL, "missing dxva2 exports");
    if (!fn_create || !fn_dm9) return;

    memset((void *)g_d3d9_vtbl, 0, sizeof(g_d3d9_vtbl));
    g_d3d9_vtbl[0] = (const void *)mock_d3d9_qi;
    g_d3d9_vtbl[1] = (const void *)mock_d3d9_addref;
    g_d3d9_vtbl[2] = (const void *)mock_d3d9_release;
    g_d3d9_vtbl[59] = (const void *)mock_d3d9_create_sb;
    MockD3D9 d3d = { g_d3d9_vtbl, 1 };

    DXVAHD_CONTENT_DESC_t desc;
    memset(&desc, 0, sizeof(desc));
    desc.InputWidth = 1920; desc.InputHeight = 1080;
    desc.OutputWidth = 1920; desc.OutputHeight = 1080;

    /* Test all 6 DxvahdDevice::GetVideoProcessor* plugin callbacks with mid-callback last-ref Release */
    for (int which = 0; which < 6; which++) {
        IDXVAHD_Device_t *dev = NULL;
        g_dev_destroyed = 0; g_cb_premature = 0; g_desc_bad = 0;
        HRESULT hr = fn_create(&d3d, &desc, 0, (void *)test_sw_plugin, &dev);
        CHECK(hr == S_OK && dev != NULL, "DXVAHD_CreateDevice(plugin, %d) hr=0x%lx", which, (unsigned long)hr);
        if (!dev) continue;
        g_drop_dev = dev;
        if (which == 0) {
            DXVAHD_VPDEVCAPS_t c;
            hr = dev->vtbl->GetVideoProcessorDeviceCaps(dev, &c);
        } else if (which == 1) {
            UINT f = 0;
            hr = dev->vtbl->GetVideoProcessorOutputFormats(dev, 1, &f);
        } else if (which == 2) {
            UINT f = 0;
            hr = dev->vtbl->GetVideoProcessorInputFormats(dev, 1, &f);
        } else if (which == 3) {
            DXVAHD_VPCAPS_t c;
            hr = dev->vtbl->GetVideoProcessorCaps(dev, 1, &c);
        } else if (which == 4) {
            DXVAHD_CUSTOM_RATE_t r;
            hr = dev->vtbl->GetVideoProcessorCustomRates(dev, &TEST_SW_VP_GUID, 1, &r);
        } else {
            DXVAHD_FILTER_RANGE_t r;
            hr = dev->vtbl->GetVideoProcessorFilterRange(dev, 0, &r);
        }
        CHECK(hr == S_OK, "GetVideoProcessor*[%d] hr=0x%lx", which, (unsigned long)hr);
        CHECK(g_cb_premature == 0, "GetVideoProcessor*[%d] destroyed device BEFORE callback returned!", which);
        CHECK(g_desc_bad == 0, "GetVideoProcessor*[%d] desc corrupted mid-callback!", which);
        CHECK(g_dev_destroyed == 1, "GetVideoProcessor*[%d] device not destroyed after SelfPin release (%ld)", which, (long)g_dev_destroyed);
    }

    /* Test both DxvahdVideoProcessor::GetVideoProcess{Blt,Stream}State PRIVATE callbacks with last-ref Release */
    for (int which = 0; which < 2; which++) {
        IDXVAHD_Device_t *dev = NULL;
        IDXVAHD_VideoProcessor_t *vp = NULL;
        g_dev_destroyed = 0; g_vp_destroyed = 0; g_cb_premature = 0;
        HRESULT hr = fn_create(&d3d, &desc, 0, (void *)test_sw_plugin, &dev);
        CHECK(hr == S_OK && dev != NULL, "DXVAHD_CreateDevice for VP[%d] hr=0x%lx", which, (unsigned long)hr);
        if (!dev) continue;
        hr = dev->vtbl->CreateVideoProcessor(dev, &TEST_SW_VP_GUID, &vp);
        CHECK(hr == S_OK && vp != NULL, "CreateVideoProcessor[%d] hr=0x%lx", which, (unsigned long)hr);
        if (vp) {
            DXVAHD_PRIVATE_DATA_t priv;
            memset(&priv, 0, sizeof(priv));
            g_drop_vp = vp;
            if (which == 0) hr = vp->vtbl->GetVideoProcessBltState(vp, 1000, sizeof(priv), &priv);
            else hr = vp->vtbl->GetVideoProcessStreamState(vp, 0, 1000, sizeof(priv), &priv);
            CHECK(hr == S_OK, "GetVideoProcess*State PRIVATE[%d] hr=0x%lx", which, (unsigned long)hr);
            CHECK(g_cb_premature == 0, "VP[%d] destroyed BEFORE callback returned!", which);
            CHECK(g_vp_destroyed == 1, "VP[%d] not destroyed after SelfPin release (%ld)", which, (long)g_vp_destroyed);
        }
        dev->vtbl->Release(dev);
    }

    /* Sibling: DeviceManager9::CloseDeviceHandle SelfPin when saved state-block Release() drops last DM9 ref */
    {
        UINT tok = 0;
        IDirect3DDeviceManager9_t *dm = NULL;
        CHECK(fn_dm9((UINT *)g_ro, &dm) == E_POINTER, "DXVA2CreateDM9(ro token) expected E_POINTER");
        CHECK(fn_dm9(&tok, (IDirect3DDeviceManager9_t **)g_ro) == E_POINTER, "DXVA2CreateDM9(ro out) expected E_POINTER");
        HRESULT hr = fn_dm9(&tok, &dm);
        CHECK(hr == S_OK && dm != NULL, "DXVA2CreateDM9 hr=0x%lx", (unsigned long)hr);
        if (dm) {
            hr = dm->vtbl->ResetDevice(dm, &d3d, tok);
            CHECK(hr == S_OK, "DM9::ResetDevice hr=0x%lx", (unsigned long)hr);
            HANDLE hdev = NULL;
            hr = dm->vtbl->OpenDeviceHandle(dm, &hdev);
            CHECK(hr == S_OK && hdev != NULL, "DM9::OpenDeviceHandle hr=0x%lx", (unsigned long)hr);
            void *locked = NULL;
            hr = dm->vtbl->LockDevice(dm, hdev, &locked, TRUE);
            CHECK(hr == S_OK && locked != NULL, "DM9::LockDevice hr=0x%lx", (unsigned long)hr);
            if (locked) mock_d3d9_release(locked);
            hr = dm->vtbl->UnlockDevice(dm, hdev, TRUE /* save_state -> calls mock_d3d9_create_sb */);
            CHECK(hr == S_OK, "DM9::UnlockDevice(save_state=TRUE) hr=0x%lx", (unsigned long)hr);
            g_sb_released = 0;
            g_drop_dm9 = dm;
            hr = dm->vtbl->CloseDeviceHandle(dm, hdev);
            CHECK(hr == S_OK && g_sb_released >= 1 && g_drop_dm9 == NULL,
                  "DM9::CloseDeviceHandle SelfPin failed (hr=0x%lx sb=%ld)", (unsigned long)hr, (long)g_sb_released);
        }
    }

    /* Built-in DXVA-HD RO out-pointer checks */
    {
        IDXVAHD_Device_t *dev = NULL;
        HRESULT hr = fn_create(&d3d, &desc, 0, NULL, &dev);
        CHECK(hr == S_OK && dev != NULL, "DXVAHD_CreateDevice(builtin) hr=0x%lx", (unsigned long)hr);
        if (dev) {
            CHECK(dev->vtbl->GetVideoProcessorDeviceCaps(dev, (DXVAHD_VPDEVCAPS_t *)g_ro) == E_POINTER, "builtin DevCaps(ro)");
            CHECK(dev->vtbl->GetVideoProcessorOutputFormats(dev, 2, (UINT *)g_ro) == E_POINTER, "builtin OutFmts(ro)");
            CHECK(dev->vtbl->GetVideoProcessorInputFormats(dev, 5, (UINT *)g_ro) == E_POINTER, "builtin InFmts(ro)");
            CHECK(dev->vtbl->GetVideoProcessorCaps(dev, 1, (DXVAHD_VPCAPS_t *)g_ro) == E_POINTER, "builtin VPCaps(ro)");
            CHECK(dev->vtbl->GetVideoProcessorFilterRange(dev, 0, (DXVAHD_FILTER_RANGE_t *)g_ro) == E_POINTER, "builtin FilterRange(ro)");
            dev->vtbl->Release(dev);
        }
    }
}

/* ================================================================== 2. DComp (H40-WSI-04) */

static const GUID IID_IDCompositionDevice_t = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
static const GUID IID_ID3D10Blob_t = { 0x8ba5fb08, 0x5195, 0x40e2, { 0xac, 0x58, 0x0d, 0x98, 0x9c, 0x3a, 0x01, 0x02 } };

typedef struct IDCompDev1_t IDCompDev1_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDCompDev1_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDCompDev1_t *);
    ULONG   (WINAPI *Release)(IDCompDev1_t *);
    HRESULT (WINAPI *Commit)(IDCompDev1_t *);
    HRESULT (WINAPI *WaitForCommitCompletion)(IDCompDev1_t *);
    HRESULT (WINAPI *GetFrameStatistics)(IDCompDev1_t *, void *);
    HRESULT (WINAPI *CreateTargetForHwnd)(IDCompDev1_t *, HWND, BOOL, void **);
    HRESULT (WINAPI *CreateVisual)(IDCompDev1_t *, void **);
    void *pad[16];
    HRESULT (WINAPI *CreateRectangleClip)(IDCompDev1_t *, void **);
    HRESULT (WINAPI *CreateAnimation)(IDCompDev1_t *, void **);
    HRESULT (WINAPI *CheckDeviceState)(IDCompDev1_t *, BOOL *);
} IDCompDev1V_t;
struct IDCompDev1_t { const IDCompDev1V_t *vtbl; };

typedef struct IBlob_t IBlob_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IBlob_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IBlob_t *);
    ULONG   (WINAPI *Release)(IBlob_t *);
    void *  (WINAPI *GetBufferPointer)(IBlob_t *);
    SIZE_T  (WINAPI *GetBufferSize)(IBlob_t *);
} IBlobV_t;
struct IBlob_t { const IBlobV_t *vtbl; };

static void test_dcomp_h40(void)
{
    HMODULE mod = LoadLibraryA("dcomp.dll");
    CHECK(mod != NULL, "LoadLibrary(dcomp.dll) failed");
    if (!mod) return;

    typedef HRESULT (WINAPI *pDCompCreateDev)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *pCreateSurfH)(DWORD, void *, HANDLE *);
    typedef HRESULT (WINAPI *pEffFn)(void *, void **);
    typedef HRESULT (WINAPI *pDllGCO)(const GUID *, const GUID *, void **);

    pDCompCreateDev fn_create = (pDCompCreateDev)GetProcAddress(mod, "DCompositionCreateDevice");
    pCreateSurfH fn_surf_h = (pCreateSurfH)GetProcAddress(mod, "DCompositionCreateSurfaceHandle");
    pEffFn fn_ce = (pEffFn)GetProcAddress(mod, "CreateEffectDescription");
    pEffFn fn_se = (pEffFn)GetProcAddress(mod, "SerializeEffectDescription");
    pEffFn fn_de = (pEffFn)GetProcAddress(mod, "DeserializeEffectDescription");
    pDllGCO fn_gco = (pDllGCO)GetProcAddress(mod, "DllGetClassObject");
    CHECK(fn_create && fn_surf_h && fn_ce && fn_se && fn_de && fn_gco, "missing dcomp exports");
    if (!fn_create || !fn_surf_h || !fn_ce || !fn_se || !fn_de || !fn_gco) return;

    /* RO / NOACCESS out-pointer checks across DComp exports */
    CHECK(fn_create(NULL, &IID_IDCompositionDevice_t, (void **)g_ro) == E_INVALIDARG, "DCompCreateDevice(ro)");
    CHECK(fn_create(NULL, &IID_IDCompositionDevice_t, (void **)g_na) == E_INVALIDARG, "DCompCreateDevice(na)");
    CHECK(fn_surf_h(3, NULL, (HANDLE *)g_ro) == E_INVALIDARG, "CreateSurfaceHandle(ro)");
    CHECK(fn_gco(&IID_IUnknown, &IID_IUnknown, (void **)g_ro) == E_POINTER, "DllGetClassObject(ro)");
    CHECK(fn_ce(NULL, (void **)g_ro) == E_POINTER, "CreateEffectDescription(ro)");
    CHECK(fn_se(NULL, (void **)g_ro) == E_POINTER, "SerializeEffectDescription(ro)");
    CHECK(fn_de(NULL, (void **)g_ro) == E_POINTER, "DeserializeEffectDescription(ro)");

    /* Effect blob QI + round-trip */
    IBlob_t *eff = NULL, *ser = NULL, *des = NULL;
    CHECK(fn_ce(NULL, (void **)&eff) == S_OK && eff != NULL, "CreateEffectDescription(default)");
    if (eff) {
        CHECK(eff->vtbl->QueryInterface(eff, &IID_ID3D10Blob_t, (void **)g_ro) == E_POINTER, "DCompEffectObj::QI(ro)");
        CHECK(fn_se(eff, (void **)&ser) == S_OK && ser != NULL, "SerializeEffectDescription");
        if (ser) {
            CHECK(ser->vtbl->QueryInterface(ser, &IID_ID3D10Blob_t, (void **)g_ro) == E_POINTER, "DCompSerBlob::QI(ro)");
            CHECK(fn_de(ser, (void **)&des) == S_OK && des != NULL, "DeserializeEffectDescription");
            if (des) des->vtbl->Release(des);
            ser->vtbl->Release(ser);
        }
        eff->vtbl->Release(eff);
    }

    /* DeviceV1 methods with RO/NOACCESS out-pointers */
    IDCompDev1_t *dev = NULL;
    HRESULT hr = fn_create(NULL, &IID_IDCompositionDevice_t, (void **)&dev);
    CHECK(hr == S_OK && dev != NULL, "DCompositionCreateDevice(NULL, V1) hr=0x%lx", (unsigned long)hr);
    if (dev) {
        BOOL valid = FALSE;
        CHECK(dev->vtbl->CheckDeviceState(dev, (BOOL *)g_ro) == E_INVALIDARG, "CheckDeviceState(ro)");
        CHECK(dev->vtbl->CheckDeviceState(dev, &valid) == S_OK && valid == TRUE, "CheckDeviceState(ok)");
        CHECK(dev->vtbl->CreateVisual(dev, (void **)g_ro) == E_INVALIDARG, "CreateVisual(ro)");
        CHECK(dev->vtbl->CreateRectangleClip(dev, (void **)g_ro) == E_INVALIDARG, "CreateRectangleClip(ro)");
        CHECK(dev->vtbl->CreateTargetForHwnd(dev, NULL, FALSE, (void **)g_ro) == E_INVALIDARG, "CreateTargetForHwnd(ro)");
        dev->vtbl->Release(dev);
    }
}

/* ================================================================== 3. GDI+ Region (H40-GPU-05) */

typedef int GpStatus;
typedef float REAL;
typedef struct { REAL X, Y, Width, Height; } GpRectF;
typedef struct { INT X, Y, Width, Height; } GpRect;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput;

static void test_gdiplus_region_h40(void)
{
    HMODULE mod = LoadLibraryA("gdiplus.dll");
    CHECK(mod != NULL, "LoadLibrary(gdiplus.dll) failed");
    if (!mod) return;

    typedef GpStatus (WINAPI *pStartup)(ULONG_PTR *, const GdiplusStartupInput *, void *);
    typedef void     (WINAPI *pShutdown)(ULONG_PTR);
    typedef GpStatus (WINAPI *pCreateBmp)(INT, INT, INT, INT, void *, void **);
    typedef GpStatus (WINAPI *pDisposeImg)(void *);
    typedef GpStatus (WINAPI *pGetImgGfx)(void *, void **);
    typedef GpStatus (WINAPI *pDelGfx)(void *);
    typedef GpStatus (WINAPI *pCreatePath)(INT, void **);
    typedef GpStatus (WINAPI *pDelPath)(void *);
    typedef GpStatus (WINAPI *pCreateMat)(void **);
    typedef GpStatus (WINAPI *pDelMat)(void *);

    typedef GpStatus (WINAPI *pCreateRgn)(void **);
    typedef GpStatus (WINAPI *pCreateRgnRect)(const GpRectF *, void **);
    typedef GpStatus (WINAPI *pCreateRgnRectI)(const GpRect *, void **);
    typedef GpStatus (WINAPI *pCreateRgnPath)(void *, void **);
    typedef GpStatus (WINAPI *pCreateRgnHrgn)(HRGN, void **);
    typedef GpStatus (WINAPI *pCreateRgnData)(const BYTE *, INT, void **);
    typedef GpStatus (WINAPI *pCloneRgn)(void *, void **);
    typedef GpStatus (WINAPI *pDelRgn)(void *);
    typedef GpStatus (WINAPI *pSetRgn)(void *);
    typedef GpStatus (WINAPI *pCombRect)(void *, const GpRectF *, INT);
    typedef GpStatus (WINAPI *pCombRectI)(void *, const GpRect *, INT);
    typedef GpStatus (WINAPI *pCombPath)(void *, void *, INT);
    typedef GpStatus (WINAPI *pCombRgn)(void *, void *, INT);
    typedef GpStatus (WINAPI *pGetBounds)(void *, void *, GpRectF *);
    typedef GpStatus (WINAPI *pGetBoundsI)(void *, void *, GpRect *);
    typedef GpStatus (WINAPI *pIsRgn)(void *, void *, BOOL *);
    typedef GpStatus (WINAPI *pIsEqRgn)(void *, void *, void *, BOOL *);
    typedef GpStatus (WINAPI *pIsVisPt)(void *, REAL, REAL, void *, BOOL *);
    typedef GpStatus (WINAPI *pIsVisPtI)(void *, INT, INT, void *, BOOL *);
    typedef GpStatus (WINAPI *pIsVisRc)(void *, REAL, REAL, REAL, REAL, void *, BOOL *);
    typedef GpStatus (WINAPI *pIsVisRcI)(void *, INT, INT, INT, INT, void *, BOOL *);
    typedef GpStatus (WINAPI *pScansCnt)(void *, UINT *, void *);
    typedef GpStatus (WINAPI *pScans)(void *, GpRectF *, INT *, void *);
    typedef GpStatus (WINAPI *pScansI)(void *, GpRect *, INT *, void *);
    typedef GpStatus (WINAPI *pDataSz)(void *, UINT *);
    typedef GpStatus (WINAPI *pData)(void *, BYTE *, UINT, UINT *);
    typedef GpStatus (WINAPI *pGetHrgn)(void *, void *, HRGN *);
    typedef GpStatus (WINAPI *pXlateRgn)(void *, REAL, REAL);
    typedef GpStatus (WINAPI *pSetClipGfx)(void *, void *, INT);
    typedef GpStatus (WINAPI *pGetClip)(void *, void *);
    typedef GpStatus (WINAPI *pIsClipEmpty)(void *, BOOL *);
    typedef GpStatus (WINAPI *pIsVisClipPt)(void *, REAL, REAL, BOOL *);
    typedef GpStatus (WINAPI *pIsVisClipRc)(void *, REAL, REAL, REAL, REAL, BOOL *);

    #define GP(v, n) v = (typeof(v))GetProcAddress(mod, n); CHECK(v != NULL, "missing " n)
    pStartup GdiplusStartup; GP(GdiplusStartup, "GdiplusStartup");
    pShutdown GdiplusShutdown; GP(GdiplusShutdown, "GdiplusShutdown");
    pCreateBmp GdipCreateBitmapFromScan0; GP(GdipCreateBitmapFromScan0, "GdipCreateBitmapFromScan0");
    pDisposeImg GdipDisposeImage; GP(GdipDisposeImage, "GdipDisposeImage");
    pGetImgGfx GdipGetImageGraphicsContext; GP(GdipGetImageGraphicsContext, "GdipGetImageGraphicsContext");
    pDelGfx GdipDeleteGraphics; GP(GdipDeleteGraphics, "GdipDeleteGraphics");
    pCreatePath GdipCreatePath; GP(GdipCreatePath, "GdipCreatePath");
    pDelPath GdipDeletePath; GP(GdipDeletePath, "GdipDeletePath");
    pCreateMat GdipCreateMatrix; GP(GdipCreateMatrix, "GdipCreateMatrix");
    pDelMat GdipDeleteMatrix; GP(GdipDeleteMatrix, "GdipDeleteMatrix");

    pCreateRgn GdipCreateRegion; GP(GdipCreateRegion, "GdipCreateRegion");
    pCreateRgnRect GdipCreateRegionRect; GP(GdipCreateRegionRect, "GdipCreateRegionRect");
    pCreateRgnRectI GdipCreateRegionRectI; GP(GdipCreateRegionRectI, "GdipCreateRegionRectI");
    pCreateRgnPath GdipCreateRegionPath; GP(GdipCreateRegionPath, "GdipCreateRegionPath");
    pCreateRgnHrgn GdipCreateRegionHrgn; GP(GdipCreateRegionHrgn, "GdipCreateRegionHrgn");
    pCreateRgnData GdipCreateRegionRgnData; GP(GdipCreateRegionRgnData, "GdipCreateRegionRgnData");
    pCloneRgn GdipCloneRegion; GP(GdipCloneRegion, "GdipCloneRegion");
    pDelRgn GdipDeleteRegion; GP(GdipDeleteRegion, "GdipDeleteRegion");
    pSetRgn GdipSetInfinite; GP(GdipSetInfinite, "GdipSetInfinite");
    pSetRgn GdipSetEmpty; GP(GdipSetEmpty, "GdipSetEmpty");
    pCombRect GdipCombineRegionRect; GP(GdipCombineRegionRect, "GdipCombineRegionRect");
    pCombRectI GdipCombineRegionRectI; GP(GdipCombineRegionRectI, "GdipCombineRegionRectI");
    pCombPath GdipCombineRegionPath; GP(GdipCombineRegionPath, "GdipCombineRegionPath");
    pCombRgn GdipCombineRegionRegion; GP(GdipCombineRegionRegion, "GdipCombineRegionRegion");
    pGetBounds GdipGetRegionBounds; GP(GdipGetRegionBounds, "GdipGetRegionBounds");
    pGetBoundsI GdipGetRegionBoundsI; GP(GdipGetRegionBoundsI, "GdipGetRegionBoundsI");
    pIsRgn GdipIsEmptyRegion; GP(GdipIsEmptyRegion, "GdipIsEmptyRegion");
    pIsRgn GdipIsInfiniteRegion; GP(GdipIsInfiniteRegion, "GdipIsInfiniteRegion");
    pIsEqRgn GdipIsEqualRegion; GP(GdipIsEqualRegion, "GdipIsEqualRegion");
    pIsVisPt GdipIsVisibleRegionPoint; GP(GdipIsVisibleRegionPoint, "GdipIsVisibleRegionPoint");
    pIsVisPtI GdipIsVisibleRegionPointI; GP(GdipIsVisibleRegionPointI, "GdipIsVisibleRegionPointI");
    pIsVisRc GdipIsVisibleRegionRect; GP(GdipIsVisibleRegionRect, "GdipIsVisibleRegionRect");
    pIsVisRcI GdipIsVisibleRegionRectI; GP(GdipIsVisibleRegionRectI, "GdipIsVisibleRegionRectI");
    pScansCnt GdipGetRegionScansCount; GP(GdipGetRegionScansCount, "GdipGetRegionScansCount");
    pScans GdipGetRegionScans; GP(GdipGetRegionScans, "GdipGetRegionScans");
    pScansI GdipGetRegionScansI; GP(GdipGetRegionScansI, "GdipGetRegionScansI");
    pDataSz GdipGetRegionDataSize; GP(GdipGetRegionDataSize, "GdipGetRegionDataSize");
    pData GdipGetRegionData; GP(GdipGetRegionData, "GdipGetRegionData");
    pGetHrgn GdipGetRegionHRgn; GP(GdipGetRegionHRgn, "GdipGetRegionHRgn");
    pXlateRgn GdipTranslateRegion; GP(GdipTranslateRegion, "GdipTranslateRegion");
    pSetClipGfx GdipSetClipGraphics; GP(GdipSetClipGraphics, "GdipSetClipGraphics");
    pGetClip GdipGetClip; GP(GdipGetClip, "GdipGetClip");
    pIsClipEmpty GdipIsClipEmpty; GP(GdipIsClipEmpty, "GdipIsClipEmpty");
    pIsClipEmpty GdipIsVisibleClipEmpty; GP(GdipIsVisibleClipEmpty, "GdipIsVisibleClipEmpty");
    pIsVisClipPt GdipIsVisiblePoint; GP(GdipIsVisiblePoint, "GdipIsVisiblePoint");
    pIsVisClipRc GdipIsVisibleRect; GP(GdipIsVisibleRect, "GdipIsVisibleRect");
    #undef GP
    if (g_fails) return;

    ULONG_PTR tok = 0;
    GdiplusStartupInput si = { 1, NULL, FALSE, FALSE };
    CHECK(GdiplusStartup(&tok, &si, NULL) == 0, "GdiplusStartup failed");

    void *bmp = NULL, *gfx = NULL, *path = NULL, *mat = NULL, *rgn = NULL, *rgn2 = NULL, *dead = NULL;
    CHECK(GdipCreateBitmapFromScan0(32, 32, 0, 0x26200A /* 32bppARGB */, NULL, &bmp) == 0, "CreateBitmap");
    CHECK(GdipGetImageGraphicsContext(bmp, &gfx) == 0, "GetImageGraphicsContext");
    CHECK(GdipCreatePath(0, &path) == 0, "CreatePath");
    CHECK(GdipCreateMatrix(&mat) == 0, "CreateMatrix");

    GpRectF rcf = { 2.0f, 3.0f, 10.0f, 12.0f };
    GpRect  rci = { 2, 3, 10, 12 };
    CHECK(GdipCreateRegionRect(&rcf, &rgn) == 0 && rgn != NULL, "CreateRegionRect");
    CHECK(GdipCreateRegionRectI(&rci, &rgn2) == 0 && rgn2 != NULL, "CreateRegionRectI");
    CHECK(GdipCreateRegion(&dead) == 0 && dead != NULL, "CreateRegion(dead)");
    CHECK(GdipDeleteRegion(dead) == 0, "DeleteRegion(dead)");

    void *bogus = (void *)(uintptr_t)0xdeadbeefu;
    BOOL b = FALSE;
    UINT u = 0;
    INT ni = 0;
    GpRectF outf;
    GpRect outi;
    HRGN hrgn = NULL;

    /* 1. Invalid/deleted/wrong-kind handles -> InvalidParameter (2), never crash */
    CHECK(GdipSetInfinite(dead) == 2 && GdipSetInfinite(bogus) == 2 && GdipSetInfinite(path) == 2, "SetInfinite(bad)");
    CHECK(GdipSetEmpty(dead) == 2 && GdipSetEmpty(bogus) == 2, "SetEmpty(bad)");
    CHECK(GdipCombineRegionRect(dead, &rcf, 2) == 2 && GdipCombineRegionRect(bogus, &rcf, 2) == 2, "CombineRect(bad r)");
    CHECK(GdipCombineRegionRectI(dead, &rci, 2) == 2, "CombineRectI(bad r)");
    CHECK(GdipCombineRegionPath(dead, path, 2) == 2, "CombinePath(bad r)");
    CHECK(GdipCombineRegionRegion(dead, rgn, 2) == 2 && GdipCombineRegionRegion(rgn, dead, 2) == 2, "CombineRegion(bad)");
    CHECK(GdipGetRegionBounds(dead, gfx, &outf) == 2 && GdipGetRegionBoundsI(dead, gfx, &outi) == 2, "GetRegionBounds(bad r)");
    CHECK(GdipIsEmptyRegion(dead, gfx, &b) == 2, "IsEmptyRegion(bad r)");
    CHECK(GdipIsInfiniteRegion(dead, gfx, &b) == 2, "IsInfiniteRegion(bad r)");
    CHECK(GdipIsEqualRegion(dead, rgn, gfx, &b) == 2 && GdipIsEqualRegion(rgn, dead, gfx, &b) == 2, "IsEqualRegion(bad r)");
    CHECK(GdipIsVisibleRegionPoint(dead, 5.f, 5.f, gfx, &b) == 2, "IsVisibleRegionPoint(bad r)");
    CHECK(GdipIsVisibleRegionPointI(dead, 5, 5, gfx, &b) == 2, "IsVisibleRegionPointI(bad r)");
    CHECK(GdipIsVisibleRegionRect(dead, 5.f, 5.f, 2.f, 2.f, gfx, &b) == 2, "IsVisibleRegionRect(bad r)");
    CHECK(GdipIsVisibleRegionRectI(dead, 5, 5, 2, 2, gfx, &b) == 2, "IsVisibleRegionRectI(bad r)");
    CHECK(GdipGetRegionScansCount(dead, &u, mat) == 2 && GdipGetRegionScansCount(rgn, &u, bogus) == 2, "GetRegionScansCount(bad)");
    CHECK(GdipGetRegionScans(dead, NULL, &ni, mat) == 2 && GdipGetRegionScans(rgn, NULL, &ni, bogus) == 2, "GetRegionScans(bad)");
    CHECK(GdipGetRegionScansI(dead, NULL, &ni, mat) == 2 && GdipGetRegionScansI(rgn, NULL, &ni, bogus) == 2, "GetRegionScansI(bad)");
    CHECK(GdipGetRegionDataSize(dead, &u) == 2 && GdipGetRegionData(dead, (BYTE *)&u, 4, NULL) == 2, "GetRegionData*(bad r)");
    CHECK(GdipGetRegionHRgn(dead, gfx, &hrgn) == 2, "GetRegionHRgn(bad r)");
    CHECK(GdipTranslateRegion(dead, 1.f, 1.f) == 2, "TranslateRegion(bad r)");
    CHECK(GdipGetClip(gfx, dead) == 2 && GdipGetClip(gfx, path) == 2, "GetClip(bad r)");
    CHECK(GdipSetClipGraphics(gfx, bogus, 0) == 2, "SetClipGraphics(bad src) expected InvalidParameter(2)");

    /* 2. RO / NOACCESS guest pointer checks (strictly outside GP_LOCK(g)) */
    CHECK(GdipCreateRegion((void **)g_ro) == 2 && GdipCreateRegion((void **)g_na) == 2, "CreateRegion(ro/na)");
    CHECK(GdipCreateRegionRect((const GpRectF *)g_na, &rgn2) == 2 && GdipCreateRegionRect(&rcf, (void **)g_ro) == 2, "CreateRegionRect(na/ro)");
    CHECK(GdipCreateRegionRectI((const GpRect *)g_na, &rgn2) == 2 && GdipCreateRegionRectI(&rci, (void **)g_ro) == 2, "CreateRegionRectI(na/ro)");
    CHECK(GdipCreateRegionPath(path, (void **)g_ro) == 2, "CreateRegionPath(ro)");
    CHECK(GdipCloneRegion(rgn, (void **)g_ro) == 2, "CloneRegion(ro)");
    CHECK(GdipCreateRegionRgnData((const BYTE *)g_na, 32, &rgn2) == 2, "CreateRegionRgnData(na input)");
    CHECK(GdipCreateRegionRgnData((const BYTE *)g_ro, 32, (void **)g_ro) == 2, "CreateRegionRgnData(ro out)");
    CHECK(GdipCombineRegionRect(rgn, (const GpRectF *)g_na, 2) == 2, "CombineRegionRect(na)");
    CHECK(GdipCombineRegionRectI(rgn, (const GpRect *)g_na, 2) == 2, "CombineRegionRectI(na)");
    CHECK(GdipIsEmptyRegion(rgn, gfx, (BOOL *)g_ro) == 2 && GdipIsEmptyRegion(rgn, gfx, (BOOL *)g_na) == 2, "IsEmptyRegion(ro/na)");
    CHECK(GdipIsInfiniteRegion(rgn, gfx, (BOOL *)g_ro) == 2, "IsInfiniteRegion(ro)");
    CHECK(GdipIsEqualRegion(rgn, rgn2, gfx, (BOOL *)g_ro) == 2, "IsEqualRegion(ro)");
    CHECK(GdipIsVisibleRegionPoint(rgn, 5.f, 5.f, gfx, (BOOL *)g_ro) == 2, "IsVisibleRegionPoint(ro)");
    CHECK(GdipIsVisibleRegionPointI(rgn, 5, 5, gfx, (BOOL *)g_ro) == 2, "IsVisibleRegionPointI(ro)");
    CHECK(GdipIsVisibleRegionRect(rgn, 5.f, 5.f, 2.f, 2.f, gfx, (BOOL *)g_ro) == 2, "IsVisibleRegionRect(ro)");
    CHECK(GdipIsVisibleRegionRectI(rgn, 5, 5, 2, 2, gfx, (BOOL *)g_ro) == 2, "IsVisibleRegionRectI(ro)");
    CHECK(GdipGetRegionScansCount(rgn, (UINT *)g_ro, mat) == 2, "GetRegionScansCount(ro)");
    CHECK(GdipGetRegionDataSize(rgn, (UINT *)g_ro) == 2, "GetRegionDataSize(ro)");
    CHECK(GdipGetRegionHRgn(rgn, gfx, (HRGN *)g_ro) == 2, "GetRegionHRgn(ro)");
    CHECK(GdipIsClipEmpty(gfx, (BOOL *)g_ro) == 2, "IsClipEmpty(ro)");
    CHECK(GdipIsVisibleClipEmpty(gfx, (BOOL *)g_ro) == 2, "IsVisibleClipEmpty(ro)");
    CHECK(GdipIsVisiblePoint(gfx, 5.f, 5.f, (BOOL *)g_ro) == 2, "IsVisiblePoint(ro)");
    CHECK(GdipIsVisibleRect(gfx, 5.f, 5.f, 4.f, 4.f, (BOOL *)g_ro) == 2, "IsVisibleRect(ro)");

    /* 3. Functional round-trip checks */
    b = FALSE;
    CHECK(GdipIsEqualRegion(rgn, rgn2, gfx, &b) == 0 && b == TRUE, "IsEqualRegion(equal)");
    CHECK(GdipIsVisibleRegionPoint(rgn, 5.f, 5.f, gfx, &b) == 0 && b == TRUE, "IsVisibleRegionPoint(in)");
    CHECK(GdipIsVisibleRegionPoint(rgn, 0.f, 0.f, gfx, &b) == 0 && b == FALSE, "IsVisibleRegionPoint(out)");
    CHECK(GdipIsClipEmpty(gfx, &b) == 0 && b == FALSE, "IsClipEmpty(ok)");
    CHECK(GdipIsVisibleClipEmpty(gfx, &b) == 0 && b == FALSE, "IsVisibleClipEmpty(ok)");
    CHECK(GdipIsVisiblePoint(gfx, 5.f, 5.f, &b) == 0 && b == TRUE, "IsVisiblePoint(ok)");
    CHECK(GdipIsVisibleRect(gfx, 5.f, 5.f, 4.f, 4.f, &b) == 0 && b == TRUE, "IsVisibleRect(ok)");

    UINT dsz = 0, filled = 0;
    CHECK(GdipGetRegionDataSize(rgn, &dsz) == 0 && dsz >= 16 && dsz <= 256, "GetRegionDataSize=%u", dsz);
    BYTE dbuf[256];
    CHECK(GdipGetRegionData(rgn, dbuf, dsz, &filled) == 0 && filled == dsz, "GetRegionData");
    void *rgn3 = NULL;
    CHECK(GdipCreateRegionRgnData(dbuf, (INT)dsz, &rgn3) == 0 && rgn3 != NULL, "CreateRegionRgnData(roundtrip)");
    if (rgn3) {
        b = FALSE;
        CHECK(GdipIsEqualRegion(rgn, rgn3, gfx, &b) == 0 && b == TRUE, "CreateRegionRgnData equality");
        GdipDeleteRegion(rgn3);
    }

    hrgn = NULL;
    CHECK(GdipGetRegionHRgn(rgn, gfx, &hrgn) == 0 && hrgn != NULL, "GetRegionHRgn(ok)");
    if (hrgn) {
        void *rgn4 = NULL;
        CHECK(GdipCreateRegionHrgn(hrgn, (void **)g_ro) == 2, "CreateRegionHrgn(ro)");
        CHECK(GdipCreateRegionHrgn(hrgn, &rgn4) == 0 && rgn4 != NULL, "CreateRegionHrgn(ok)");
        if (rgn4) {
            b = FALSE;
            CHECK(GdipIsEqualRegion(rgn, rgn4, gfx, &b) == 0 && b == TRUE, "HRgn roundtrip equality");
            GdipDeleteRegion(rgn4);
        }
        DeleteObject(hrgn);
    }

    GdipDeleteRegion(rgn2);
    GdipDeleteRegion(rgn);
    GdipDeleteMatrix(mat);
    GdipDeletePath(path);
    GdipDeleteGraphics(gfx);
    GdipDisposeImage(bmp);
    GdiplusShutdown(tok);
}

int main(void)
{
    g_ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro != NULL && g_na != NULL, "VirtualAlloc guards failed");

    test_dxva2_h40();
    test_dcomp_h40();
    test_gdiplus_region_h40();

    if (g_ro) VirtualFree(g_ro, 0, MEM_RELEASE);
    if (g_na) VirtualFree(g_na, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H40_P0_DXVA_DCOMP_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H40_P0_DXVA_DCOMP_1440 OK\n");
    return 0;
}
