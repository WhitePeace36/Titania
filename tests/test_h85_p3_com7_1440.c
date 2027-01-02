/*
 * Dual-arch regression test for Hunt 85 P3 COM Part 7 (H84-AV-12):
 * Fault-safe COM / pointer / scalar out-parameter clears & publishes in
 * src/dcomp.cpp and src/d2d1_target.cpp via src/util/com_publish.h.
 *
 * Verifies:
 *   1. DirectComposition (IDCompositionDevice*, Visual, RectClip, Transform,
 *      Transform3D, Animation, EffectGroup, FilterEffect, SurfaceFactory,
 *      Surface, SurfaceHandle, EffectDescription blobs): NULL / PAGE_READONLY /
 *      PAGE_NOACCESS out-parameters, exact refcount zero-leak balance, and
 *      concurrent VirtualProtect(RO <-> RW) TOCTOU race safety.
 *   2. Direct2D (ID2D1Factory1, ID2D1Device1, ID2D1DeviceContext,
 *      ID2D1RenderTarget, ID2D1BitmapRenderTarget, ID2D1LookupTable3D,
 *      ID2D1GdiInteropRenderTarget): getters & creators under an MT factory
 *      (exercising FLock) with NULL / RO / NOACCESS out-parameters, exact
 *      refcount zero-leak balance (internal + guest COM objects), and
 *      concurrent VirtualProtect(RO <-> RW) TOCTOU race safety.
 *   3. x64 XMM6-15 callee-saved preservation across DComp & D2D1 calls (both
 *      valid and faulting out-parameters).
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <d2d1effects.h>
typedef struct ID2D1Image ID2D1Image;
#define AS_RT(dc) ((ID2D1RenderTarget *)(dc))
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
static int g_checks = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static ULONG get_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* ---- x64 XMM6-15 preservation helper ---- */
#if defined(__x86_64__)
typedef struct { uint64_t lo, hi; } XmmVal;

static const XmmVal g_xmm_canary[10] = {
    { 0x0601020304050607ULL, 0x161718191a1b1c1dULL },
    { 0x0701020304050607ULL, 0x2728292a2b2c2d2eULL },
    { 0x0801020304050607ULL, 0x38393a3b3c3d3e3fULL },
    { 0x0901020304050607ULL, 0x494a4b4c4d4e4f50ULL },
    { 0x0a01020304050607ULL, 0x5a5b5c5d5e5f6061ULL },
    { 0x0b01020304050607ULL, 0x6b6c6d6e6f707172ULL },
    { 0x0c01020304050607ULL, 0x7c7d7e7f80818283ULL },
    { 0x0d01020304050607ULL, 0x8d8e8f9091929394ULL },
    { 0x0e01020304050607ULL, 0x9e9fa0a1a2a3a4a5ULL },
    { 0x0f01020304050607ULL, 0xafb0b1b2b3b4b5b6ULL },
};

static __attribute__((noinline)) void load_xmm_canary(XmmVal saved[10])
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(g_xmm_canary) : "memory");
}

static __attribute__((noinline)) void check_restore_xmm_canary(const XmmVal saved[10], const char *tag)
{
    XmmVal got[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory");
    for (int i = 0; i < 10; i++) {
        if (got[i].lo != g_xmm_canary[i].lo || got[i].hi != g_xmm_canary[i].hi) {
            CHECK(0, "%s clobbered xmm%d: got %016llx:%016llx", tag, 6 + i,
                  (unsigned long long)got[i].hi, (unsigned long long)got[i].lo);
            return;
        }
    }
    CHECK(1, "%s xmm6-15 preserved", tag);
}

#define XMM_GUARD_CALL(tag, stmt) do { \
    XmmVal xmm_saved_[10]; \
    load_xmm_canary(xmm_saved_); \
    stmt; \
    check_restore_xmm_canary(xmm_saved_, tag); \
} while (0)
#else
#define XMM_GUARD_CALL(tag, stmt) do { stmt; } while (0)
#endif

/* ---- Shared VirtualProtect TOCTOU race worker ---- */
typedef struct {
    void *page;
    volatile LONG stop;
} FlipCtx;

static DWORD WINAPI flipper_thread(LPVOID p)
{
    FlipCtx *c = (FlipCtx *)p;
    DWORD old = 0;
    int iter = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, (iter & 1) ? PAGE_READONLY : PAGE_READWRITE, &old);
        iter++;
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

/* ---- Minimal mock ID3D11Device + ID3D11DeviceContext (headless D2D1 & DComp) ---- */
static const GUID IID_ID3D11Device_t  = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82,0x53,0x81,0x9d,0xf9,0xbb,0xf1,0x40 } };
static const GUID IID_IUnknown_t      = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_ID2D1Factory1_t = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa,0x1d,0x14,0xba,0x40,0x1c,0xfa,0x1f } };
static const GUID IID_ID2D1DeviceContext_t  = { 0xe8f7fe7a, 0x191c, 0x466d, { 0xad,0x95,0x97,0x56,0x78,0xbd,0xa9,0x98 } };
static const GUID IID_ID2D1DeviceContext2_t = { 0x394ea6a3, 0x0c34, 0x4321, { 0x95,0x0b,0x6c,0xa2,0x0f,0x0b,0xe6,0xc7 } };
static const GUID IID_ID2D1DeviceContext5_t = { 0x7836d248, 0x68cc, 0x4df6, { 0xb9,0xe8,0xde,0x99,0x1b,0xf6,0x2e,0xb7 } };
static const GUID IID_ID2D1GdiInteropRT_t   = { 0xe0db51c3, 0x6f77, 0x4bae, { 0xb3,0xd5,0xe4,0x75,0x09,0xb3,0x58,0x38 } };
static const GUID IID_ID2D1BitmapRT_t       = { 0x2cd90695, 0x12e2, 0x11dc, { 0x9f,0xed,0x00,0x11,0x43,0xa0,0x55,0xf9 } };
static const GUID IID_ID2D1Resource_t       = { 0x2cd90691, 0x12e2, 0x11dc, { 0x9f,0xed,0x00,0x11,0x43,0xa0,0x55,0xf9 } };
static const GUID IID_ID2D1LookupTable3D_t  = { 0x53dd9855, 0xa3b0, 0x4d5b, { 0x82,0xe1,0x26,0xe2,0x5c,0x5e,0x57,0x97 } };

typedef struct MockObj {
    void **vtbl;
    volatile LONG refs;
} MockObj;

static HRESULT WINAPI mock_unk_qi(void *self, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown_t)) {
        InterlockedIncrement(&((MockObj *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockObj *)self)->refs); }
static ULONG WINAPI mock_release(void *self) { return (ULONG)InterlockedDecrement(&((MockObj *)self)->refs); }
static void WINAPI mock_noop_v(void *self) { (void)self; }
static void WINAPI mock_noop_p(void *self, void *a) { (void)self; (void)a; }
static void WINAPI mock_noop_2p(void *self, void *a, void *b) { (void)self; (void)a; (void)b; }
static void WINAPI mock_noop_3p(void *self, void *a, void *b, void *c) { (void)self; (void)a; (void)b; (void)c; }
static HRESULT WINAPI mock_hr_ok(void *self) { (void)self; return S_OK; }

static void *g_mock_res_vtbl[16];
static MockObj g_mock_res = { g_mock_res_vtbl, 1 };

static void *g_mock_ctx_vtbl[120];
static MockObj g_mock_ctx = { g_mock_ctx_vtbl, 1 };

static void *g_mock_dev_vtbl[48];
static MockObj g_mock_dev = { g_mock_dev_vtbl, 1 };

static HRESULT WINAPI mock_dev_qi(void *self, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown_t) || IsEqualGUID(iid, &IID_ID3D11Device_t)) {
        InterlockedIncrement(&((MockObj *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI mock_create_3(void *self, const void *a, const void *b, void **out)
{
    (void)self; (void)a; (void)b;
    if (!out) return E_INVALIDARG;
    InterlockedIncrement(&g_mock_res.refs);
    *out = &g_mock_res;
    return S_OK;
}
static HRESULT WINAPI mock_create_2(void *self, const void *a, void **out)
{
    (void)self; (void)a;
    if (!out) return E_INVALIDARG;
    InterlockedIncrement(&g_mock_res.refs);
    *out = &g_mock_res;
    return S_OK;
}
static HRESULT WINAPI mock_create_4(void *self, const void *a, SIZE_T b, void *c, void **out)
{
    (void)self; (void)a; (void)b; (void)c;
    if (!out) return E_INVALIDARG;
    InterlockedIncrement(&g_mock_res.refs);
    *out = &g_mock_res;
    return S_OK;
}
static void WINAPI mock_get_imm_ctx(void *self, void **out)
{
    (void)self;
    if (!out) return;
    InterlockedIncrement(&g_mock_ctx.refs);
    *out = &g_mock_ctx;
}
static void WINAPI mock_tex_get_desc(void *self, void *desc)
{
    (void)self;
    if (desc) {
        UINT *d = (UINT *)desc;
        d[0] = 16; d[1] = 16; d[2] = 1; d[3] = 1;
        d[4] = 87; /* DXGI_FORMAT_B8G8R8A8_UNORM */
        d[5] = 1; d[6] = 0; d[7] = 0;
        d[8] = 0x28; /* BIND_SHADER_RESOURCE | BIND_RENDER_TARGET */
        d[9] = 0; d[10] = 0;
    }
}
static void WINAPI mock_res_get_dev(void *self, void **out)
{
    (void)self;
    if (!out) return;
    InterlockedIncrement(&g_mock_dev.refs);
    *out = &g_mock_dev;
}

static void init_mock_d3d11(void)
{
    for (int i = 0; i < 16; i++) g_mock_res_vtbl[i] = (void *)mock_noop_v;
    g_mock_res_vtbl[0] = (void *)mock_unk_qi;
    g_mock_res_vtbl[1] = (void *)mock_addref;
    g_mock_res_vtbl[2] = (void *)mock_release;
    g_mock_res_vtbl[3] = (void *)mock_res_get_dev;
    g_mock_res_vtbl[10] = (void *)mock_tex_get_desc;

    for (int i = 0; i < 120; i++) g_mock_ctx_vtbl[i] = (void *)mock_noop_v;
    g_mock_ctx_vtbl[0] = (void *)mock_unk_qi;
    g_mock_ctx_vtbl[1] = (void *)mock_addref;
    g_mock_ctx_vtbl[2] = (void *)mock_release;
    g_mock_ctx_vtbl[50] = (void *)mock_noop_2p; /* ClearRenderTargetView */
    g_mock_ctx_vtbl[111] = (void *)mock_noop_v; /* Flush */

    for (int i = 0; i < 48; i++) g_mock_dev_vtbl[i] = (void *)mock_hr_ok;
    g_mock_dev_vtbl[0] = (void *)mock_dev_qi;
    g_mock_dev_vtbl[1] = (void *)mock_addref;
    g_mock_dev_vtbl[2] = (void *)mock_release;
    g_mock_dev_vtbl[3] = (void *)mock_create_3;  /* CreateBuffer */
    g_mock_dev_vtbl[5] = (void *)mock_create_3;  /* CreateTexture2D */
    g_mock_dev_vtbl[7] = (void *)mock_create_3;  /* CreateShaderResourceView */
    g_mock_dev_vtbl[9] = (void *)mock_create_3;  /* CreateRenderTargetView */
    g_mock_dev_vtbl[12] = (void *)mock_create_4; /* CreateVertexShader */
    g_mock_dev_vtbl[15] = (void *)mock_create_4; /* CreatePixelShader */
    g_mock_dev_vtbl[20] = (void *)mock_create_2; /* CreateBlendState */
    g_mock_dev_vtbl[22] = (void *)mock_create_2; /* CreateRasterizerState */
    g_mock_dev_vtbl[38] = (void *)mock_hr_ok;    /* GetDeviceRemovedReason */
    g_mock_dev_vtbl[40] = (void *)mock_get_imm_ctx; /* GetImmediateContext */
    (void)mock_noop_p; (void)mock_noop_3p;
}

/* Mock IDWriteRenderingParams for GetTextRenderingParams refcount rollback */
static void *g_mock_rp_vtbl[10];
static MockObj g_mock_rp = { g_mock_rp_vtbl, 1 };
static UINT32 WINAPI mock_rp_mode(void *self) { (void)self; return 0; }

static void init_mock_rp(void)
{
    for (int i = 0; i < 10; i++) g_mock_rp_vtbl[i] = (void *)mock_rp_mode;
    g_mock_rp_vtbl[0] = (void *)mock_unk_qi;
    g_mock_rp_vtbl[1] = (void *)mock_addref;
    g_mock_rp_vtbl[2] = (void *)mock_release;
}

/* =========================================================================
 * Part 1: DirectComposition (src/dcomp.cpp)
 * ========================================================================= */
static const GUID IID_IDCompDevice_t        = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1,0x6f,0x97,0x46,0xcb,0x04,0x07,0xf3 } };
static const GUID IID_IDCompDevice2_t       = { 0x75f6468d, 0x1b8e, 0x447c, { 0x9b,0xc6,0x75,0xfe,0xa8,0x0b,0x5b,0x25 } };
static const GUID IID_IDCompDesktopDevice_t = { 0x5f4633fe, 0x1e08, 0x4cb8, { 0x8c,0x75,0xce,0x24,0x33,0x3f,0x56,0x02 } };
static const GUID IID_IDCompDevice3_t       = { 0x0987cb06, 0xf916, 0x48bf, { 0x8d,0x35,0xce,0x76,0x41,0x78,0x1b,0xd9 } };
static const GUID IID_IDCompVisual_t        = { 0x4d93059d, 0x097b, 0x4651, { 0x9a,0x60,0xf0,0xf2,0x51,0x16,0xe2,0xf3 } };
static const GUID IID_IDCompVisual3_t       = { 0x2775f462, 0xb6c1, 0x4015, { 0xb0,0xbe,0xb3,0xe7,0xd6,0xa4,0x97,0x6d } };
static const GUID IID_IDCompRectClip_t      = { 0x9842ad7d, 0xd9cf, 0x4908, { 0xae,0xd7,0x48,0xb5,0x1d,0xa5,0xe7,0xc2 } };
static const GUID IID_IDCompTransform_t     = { 0xfd55faa7, 0x37e0, 0x4c20, { 0x95,0xd2,0x9b,0xe4,0x5b,0xc3,0x3f,0x55 } };
static const GUID IID_IDCompAnimation_t     = { 0xcbfd91d9, 0x51b2, 0x45e4, { 0xb3,0xde,0xd1,0x9c,0xcf,0xb8,0x63,0xc5 } };
static const GUID IID_IDCompSurface_t       = { 0xbb8a4953, 0x2c99, 0x4f5a, { 0x96,0xf5,0x48,0x19,0x02,0x7f,0xa3,0xac } };
static const GUID IID_IDCompVirtSurface_t   = { 0xae471c51, 0x5f53, 0x4a24, { 0x8d,0x3e,0xd0,0xc3,0x9c,0x30,0xb3,0xf0 } };
static const GUID IID_IDCompSurfFactory_t   = { 0xe334bc12, 0x3937, 0x4e02, { 0x85,0xeb,0xfc,0xf4,0xeb,0x30,0xd2,0xc8 } };
static const GUID IID_IDCompGaussianBlur_t  = { 0x45d4d0b7, 0x1bd4, 0x454e, { 0x88,0x94,0x2b,0xfa,0x68,0x44,0x30,0x33 } };
static const GUID IID_ID3D10Blob_t          = { 0x8ba5fb08, 0x5195, 0x40e2, { 0xac,0x58,0x0d,0x98,0x9c,0x3a,0x01,0x02 } };

typedef struct { int64_t last; uint32_t num, den; int64_t now, freq, next; } DCompFrameStats;

typedef struct ComRaw { void **v; } ComRaw;

static void test_dcomp(void)
{
    HMODULE mod = LoadLibraryA("dcomp.dll");
    CHECK(mod != NULL, "LoadLibraryA(dcomp.dll) failed");
    if (!mod) return;

    typedef HRESULT (WINAPI *create_dev_t)(IUnknown *, const GUID *, void **);
    typedef HRESULT (WINAPI *create_sh_t)(DWORD, void *, HANDLE *);
    typedef HRESULT (WINAPI *create_eff_t)(void *, void **);
    typedef HRESULT (WINAPI *dll_gco_t)(const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *dll_gaf_t)(void *, void **);

    create_dev_t pCreate1 = (create_dev_t)(void *)GetProcAddress(mod, "DCompositionCreateDevice");
    create_dev_t pCreate2 = (create_dev_t)(void *)GetProcAddress(mod, "DCompositionCreateDevice2");
    create_dev_t pCreate3 = (create_dev_t)(void *)GetProcAddress(mod, "DCompositionCreateDevice3");
    create_sh_t  pCreateSH = (create_sh_t)(void *)GetProcAddress(mod, "DCompositionCreateSurfaceHandle");
    create_eff_t pCreateEff = (create_eff_t)(void *)GetProcAddress(mod, "CreateEffectDescription");
    create_eff_t pSerEff = (create_eff_t)(void *)GetProcAddress(mod, "SerializeEffectDescription");
    create_eff_t pDeserEff = (create_eff_t)(void *)GetProcAddress(mod, "DeserializeEffectDescription");
    dll_gco_t    pGCO = (dll_gco_t)(void *)GetProcAddress(mod, "DllGetClassObject");
    dll_gaf_t    pGAF = (dll_gaf_t)(void *)GetProcAddress(mod, "DllGetActivationFactory");

    CHECK(pCreate1 && pCreate2 && pCreate3 && pCreateSH, "dcomp exports missing");
    if (!pCreate1 || !pCreate2 || !pCreate3 || !pCreateSH) return;

    /* 1. DCompositionCreateDevice* fault safety on NULL / RO / NOACCESS */
    HRESULT hr;
    hr = pCreate1(NULL, &IID_IDCompDevice_t, NULL);
    CHECK(hr == E_INVALIDARG, "DCompCreateDevice(NULL out) hr=0x%08lx", (unsigned long)hr);
    hr = pCreate1(NULL, &IID_IDCompDevice_t, (void **)g_ro_page);
    CHECK(hr == E_INVALIDARG, "DCompCreateDevice(RO out) hr=0x%08lx", (unsigned long)hr);
    hr = pCreate1(NULL, &IID_IDCompDevice_t, (void **)g_na_page);
    CHECK(hr == E_INVALIDARG, "DCompCreateDevice(NA out) hr=0x%08lx", (unsigned long)hr);
    hr = pCreate2(NULL, &IID_IDCompDesktopDevice_t, (void **)g_ro_page);
    CHECK(hr == E_INVALIDARG, "DCompCreateDevice2(RO out) hr=0x%08lx", (unsigned long)hr);
    hr = pCreate3((IUnknown *)&g_mock_dev, &IID_IDCompDevice3_t, (void **)g_ro_page);
    CHECK(hr == E_INVALIDARG, "DCompCreateDevice3(RO out) hr=0x%08lx", (unsigned long)hr);
    CHECK(g_mock_dev.refs == 1, "mock_dev refcount leaked after DCompCreateDevice3(RO): %ld", (long)g_mock_dev.refs);

    /* 2. Create real device with mock D3D11 rendering device (exercises Surface/SurfaceFactory too) */
    IUnknown *dev3 = NULL;
    XMM_GUARD_CALL("DCompositionCreateDevice3", {
        hr = pCreate3((IUnknown *)&g_mock_dev, &IID_IDCompDevice3_t, (void **)&dev3);
    });
    CHECK(hr == S_OK && dev3 != NULL, "DCompCreateDevice3 valid hr=0x%08lx", (unsigned long)hr);
    if (!dev3) return;

    /* QI fault safety + exact refcount zero-leak */
    ULONG r0 = get_refcount(dev3);
    XMM_GUARD_CALL("DCompDevice::QI(RO)", {
        hr = IUnknown_QueryInterface(dev3, &IID_IDCompDevice_t, (void **)g_ro_page);
    });
    CHECK(hr == E_POINTER, "DCompDevice::QI(RO) hr=0x%08lx", (unsigned long)hr);
    hr = IUnknown_QueryInterface(dev3, &IID_IDCompDevice_t, (void **)g_na_page);
    CHECK(hr == E_POINTER, "DCompDevice::QI(NA) hr=0x%08lx", (unsigned long)hr);
    hr = IUnknown_QueryInterface(dev3, &IID_IDCompDevice_t, NULL);
    CHECK(hr == E_POINTER, "DCompDevice::QI(NULL) hr=0x%08lx", (unsigned long)hr);
    CHECK(get_refcount(dev3) == r0, "DCompDevice refcount leaked after QI faults: %lu vs %lu", get_refcount(dev3), r0);

    IUnknown *dev1 = NULL, *desk = NULL;
    CHECK(IUnknown_QueryInterface(dev3, &IID_IDCompDevice_t, (void **)&dev1) == S_OK && dev1, "QI Device1");
    CHECK(IUnknown_QueryInterface(dev3, &IID_IDCompDesktopDevice_t, (void **)&desk) == S_OK && desk, "QI DesktopDevice");

    /* 3. Device1::CheckDeviceState (slot 26) & GetFrameStatistics (slot 5) */
    typedef HRESULT (WINAPI *check_state_t)(void *, BOOL *);
    typedef HRESULT (WINAPI *get_stats_t)(void *, DCompFrameStats *);
    check_state_t pCheckState = (check_state_t)((ComRaw *)dev1)->v[26];
    get_stats_t   pGetStats   = (get_stats_t)((ComRaw *)dev1)->v[5];
    BOOL state = FALSE;
    XMM_GUARD_CALL("CheckDeviceState(RO)", { hr = pCheckState(dev1, (BOOL *)g_ro_page); });
    CHECK(hr == E_INVALIDARG, "CheckDeviceState(RO) hr=0x%08lx", (unsigned long)hr);
    CHECK(pCheckState(dev1, (BOOL *)g_na_page) == E_INVALIDARG, "CheckDeviceState(NA)");
    CHECK(pCheckState(dev1, NULL) == E_INVALIDARG, "CheckDeviceState(NULL)");
    XMM_GUARD_CALL("CheckDeviceState(valid)", { hr = pCheckState(dev1, &state); });
    CHECK(hr == S_OK && state == TRUE, "CheckDeviceState(valid) hr=0x%08lx state=%d", (unsigned long)hr, (int)state);

    DCompFrameStats stats;
    memset(&stats, 0, sizeof(stats));
    XMM_GUARD_CALL("GetFrameStatistics(RO)", { hr = pGetStats(dev1, (DCompFrameStats *)g_ro_page); });
    CHECK(hr == E_INVALIDARG, "GetFrameStatistics(RO) hr=0x%08lx", (unsigned long)hr);
    CHECK(pGetStats(dev1, (DCompFrameStats *)g_na_page) == E_INVALIDARG, "GetFrameStatistics(NA)");
    CHECK(pGetStats(dev1, NULL) == E_INVALIDARG, "GetFrameStatistics(NULL)");
    XMM_GUARD_CALL("GetFrameStatistics(valid)", { hr = pGetStats(dev1, &stats); });
    CHECK(hr == S_OK && stats.freq == 10000000, "GetFrameStatistics(valid) hr=0x%08lx", (unsigned long)hr);

    /* 4. Device2 creators: Visual(6), SurfaceFactory(7), Surface(8), VirtSurface(9),
     *    Translate(10), Scale(11), Rotate(12), Skew(13), Matrix(14), XformGroup(15),
     *    Translate3D(16), Scale3D(17), Rotate3D(18), Matrix3D(19), Xform3DGroup(20),
     *    EffectGroup(21), RectClip(22), Animation(23) + Device3 GaussianBlur(24) */
    typedef HRESULT (WINAPI *create1_t)(void *, void **);
    typedef HRESULT (WINAPI *create_sf_t)(void *, IUnknown *, void **);
    typedef HRESULT (WINAPI *create_surf_t)(void *, UINT, UINT, UINT, UINT, void **);
    typedef HRESULT (WINAPI *create_grp_t)(void *, IUnknown **, UINT, void **);
    void **v3 = ((ComRaw *)dev3)->v;
    int simple_slots[] = { 6, 10, 11, 12, 13, 14, 16, 17, 18, 19, 21, 22, 23, 24 };
    const GUID *simple_iids[] = {
        &IID_IDCompVisual3_t, &IID_IDCompTransform_t, &IID_IDCompTransform_t, &IID_IDCompTransform_t,
        &IID_IDCompTransform_t, &IID_IDCompTransform_t, &IID_IUnknown_t, &IID_IUnknown_t,
        &IID_IUnknown_t, &IID_IUnknown_t, &IID_IUnknown_t, &IID_IDCompRectClip_t,
        &IID_IDCompAnimation_t, &IID_IDCompGaussianBlur_t
    };
    ULONG core_r0 = get_refcount(dev3);
    for (int i = 0; i < (int)(sizeof(simple_slots) / sizeof(simple_slots[0])); i++) {
        create1_t fn = (create1_t)v3[simple_slots[i]];
        XMM_GUARD_CALL("DCompCreate(RO)", { hr = fn(dev3, (void **)g_ro_page); });
        CHECK(hr == E_INVALIDARG, "DComp slot %d (RO) hr=0x%08lx", simple_slots[i], (unsigned long)hr);
        CHECK(fn(dev3, (void **)g_na_page) == E_INVALIDARG, "DComp slot %d (NA)", simple_slots[i]);
        CHECK(fn(dev3, NULL) == E_INVALIDARG, "DComp slot %d (NULL)", simple_slots[i]);

        IUnknown *obj = NULL;
        XMM_GUARD_CALL("DCompCreate(valid)", { hr = fn(dev3, (void **)&obj); });
        CHECK(hr == S_OK && obj != NULL, "DComp slot %d (valid) hr=0x%08lx", simple_slots[i], (unsigned long)hr);
        if (obj) {
            ULONG or0 = get_refcount(obj);
            CHECK(IUnknown_QueryInterface(obj, simple_iids[i], (void **)g_ro_page) == E_POINTER, "obj slot %d QI(RO)", simple_slots[i]);
            CHECK(IUnknown_QueryInterface(obj, simple_iids[i], (void **)g_na_page) == E_POINTER, "obj slot %d QI(NA)", simple_slots[i]);
            CHECK(IUnknown_QueryInterface(obj, simple_iids[i], NULL) == E_POINTER, "obj slot %d QI(NULL)", simple_slots[i]);
            CHECK(get_refcount(obj) == or0, "obj slot %d refcount leak after QI fault", simple_slots[i]);
            IUnknown *q = NULL;
            CHECK(IUnknown_QueryInterface(obj, simple_iids[i], (void **)&q) == S_OK && q != NULL, "obj slot %d QI(valid)", simple_slots[i]);
            if (q) IUnknown_Release(q);
            IUnknown_Release(obj);
        }
    }
    /* TransformGroup & Transform3DGroup */
    create_grp_t pGrp2 = (create_grp_t)v3[15];
    create_grp_t pGrp3 = (create_grp_t)v3[20];
    CHECK(pGrp2(dev3, NULL, 0, (void **)g_ro_page) == E_INVALIDARG, "CreateTransformGroup(RO)");
    CHECK(pGrp3(dev3, NULL, 0, (void **)g_na_page) == E_INVALIDARG, "CreateTransform3DGroup(NA)");
    IUnknown *g2 = NULL;
    CHECK(pGrp2(dev3, NULL, 0, (void **)&g2) == S_OK && g2, "CreateTransformGroup(valid)");
    if (g2) IUnknown_Release(g2);

    /* SurfaceFactory + Surface + VirtualSurface */
    create_sf_t pCreateSF = (create_sf_t)v3[7];
    create_surf_t pCreateSurf = (create_surf_t)v3[8];
    create_surf_t pCreateVSurf = (create_surf_t)v3[9];
    CHECK(pCreateSF(dev3, (IUnknown *)&g_mock_dev, (void **)g_ro_page) == E_INVALIDARG, "CreateSurfaceFactory(RO)");
    CHECK(pCreateSF(dev3, (IUnknown *)&g_mock_dev, (void **)g_na_page) == E_INVALIDARG, "CreateSurfaceFactory(NA)");
    IUnknown *sf = NULL;
    CHECK(pCreateSF(dev3, (IUnknown *)&g_mock_dev, (void **)&sf) == S_OK && sf, "CreateSurfaceFactory(valid)");
    if (sf) {
        ULONG sfr0 = get_refcount(sf);
        CHECK(IUnknown_QueryInterface(sf, &IID_IDCompSurfFactory_t, (void **)g_ro_page) == E_POINTER, "SF QI(RO)");
        CHECK(get_refcount(sf) == sfr0, "SF refcount leak");
        IUnknown_Release(sf);
    }
    CHECK(pCreateSurf(dev3, 16, 16, 87, 1, (void **)g_ro_page) == E_INVALIDARG, "CreateSurface(RO)");
    CHECK(pCreateVSurf(dev3, 16, 16, 87, 1, (void **)g_na_page) == E_INVALIDARG, "CreateVirtualSurface(NA)");
    IUnknown *surf = NULL;
    CHECK(pCreateSurf(dev3, 16, 16, 87, 1, (void **)&surf) == S_OK && surf, "CreateSurface(valid)");
    if (surf) {
        ULONG sr0 = get_refcount(surf);
        CHECK(IUnknown_QueryInterface(surf, &IID_IDCompSurface_t, (void **)g_ro_page) == E_POINTER, "Surface QI(RO)");
        CHECK(IUnknown_QueryInterface(surf, &IID_IDCompVirtSurface_t, (void **)g_na_page) == E_POINTER, "Surface QI(NA)");
        CHECK(get_refcount(surf) == sr0, "Surface refcount leak");
        /* BeginDraw fault safety: slot 3 */
        typedef HRESULT (WINAPI *begin_draw_t)(void *, const RECT *, const GUID *, void **, POINT *);
        begin_draw_t pBD = (begin_draw_t)((ComRaw *)surf)->v[3];
        POINT pt = { 0, 0 };
        void *draw_out = (void *)(uintptr_t)0xdeadbeef;
        CHECK(pBD(surf, NULL, &IID_IUnknown_t, (void **)g_ro_page, &pt) == E_INVALIDARG, "BeginDraw(RO out)");
        CHECK(pBD(surf, NULL, &IID_IUnknown_t, &draw_out, (POINT *)g_ro_page) == E_INVALIDARG, "BeginDraw(RO offset)");
        /* Invalid offset must NOT clobber *out before validation */
        CHECK(draw_out == (void *)(uintptr_t)0xdeadbeef, "BeginDraw(RO offset) clobbered *out!");
        IUnknown_Release(surf);
    }

    /* SurfaceHandle + CreateSurfaceFromHandle (DesktopDevice slot 25) */
    CHECK(pCreateSH(0x3, NULL, NULL) == E_INVALIDARG, "CreateSurfaceHandle(NULL)");
    CHECK(pCreateSH(0x3, NULL, (HANDLE *)g_ro_page) == E_INVALIDARG, "CreateSurfaceHandle(RO)");
    CHECK(pCreateSH(0x3, NULL, (HANDLE *)g_na_page) == E_INVALIDARG, "CreateSurfaceHandle(NA)");
    HANDLE sh = NULL;
    CHECK(pCreateSH(0x3, NULL, &sh) == S_OK && sh != NULL, "CreateSurfaceHandle(valid)");
    if (sh) {
        typedef HRESULT (WINAPI *from_handle_t)(void *, HANDLE, IUnknown **);
        from_handle_t pFH = (from_handle_t)((ComRaw *)desk)->v[25];
        CHECK(pFH(desk, sh, (IUnknown **)g_ro_page) == E_POINTER, "CreateSurfaceFromHandle(RO)");
        CHECK(pFH(desk, sh, (IUnknown **)g_na_page) == E_POINTER, "CreateSurfaceFromHandle(NA)");
        IUnknown *hc = NULL;
        CHECK(pFH(desk, sh, &hc) == S_OK && hc != NULL, "CreateSurfaceFromHandle(valid)");
        if (hc) IUnknown_Release(hc);
        CloseHandle(sh);
    }

    /* Zero Core refcount leak across all device creator fault paths */
    CHECK(get_refcount(dev3) == core_r0, "DComp Core refcount leak: got %lu want %lu", get_refcount(dev3), core_r0);

    /* 5. EffectDescription blobs + DllGetClassObject/DllGetActivationFactory */
    if (pGCO) {
        CHECK(pGCO(&IID_IUnknown_t, &IID_IUnknown_t, (void **)g_ro_page) == E_POINTER, "dcomp DllGetClassObject(RO)");
        CHECK(pGCO(&IID_IUnknown_t, &IID_IUnknown_t, NULL) == E_POINTER, "dcomp DllGetClassObject(NULL)");
    }
    if (pGAF) {
        CHECK(pGAF(NULL, (void **)g_na_page) == E_POINTER, "dcomp DllGetActivationFactory(NA)");
    }
    if (pCreateEff && pSerEff && pDeserEff) {
        CHECK(pCreateEff(NULL, (void **)g_ro_page) == E_POINTER, "CreateEffectDescription(RO)");
        CHECK(pCreateEff(NULL, (void **)g_na_page) == E_POINTER, "CreateEffectDescription(NA)");
        IUnknown *eff = NULL;
        CHECK(pCreateEff(NULL, (void **)&eff) == S_OK && eff != NULL, "CreateEffectDescription(valid)");
        if (eff) {
            ULONG er0 = get_refcount(eff);
            CHECK(IUnknown_QueryInterface(eff, &IID_ID3D10Blob_t, (void **)g_ro_page) == E_POINTER, "EffectDesc QI(RO)");
            CHECK(get_refcount(eff) == er0, "EffectDesc refcount leak");
            CHECK(pSerEff(eff, (void **)g_ro_page) == E_POINTER, "SerializeEffectDescription(RO)");
            IUnknown *ser = NULL;
            CHECK(pSerEff(eff, (void **)&ser) == S_OK && ser != NULL, "SerializeEffectDescription(valid)");
            if (ser) {
                ULONG sr0 = get_refcount(ser);
                CHECK(IUnknown_QueryInterface(ser, &IID_ID3D10Blob_t, (void **)g_na_page) == E_POINTER, "SerBlob QI(NA)");
                CHECK(get_refcount(ser) == sr0, "SerBlob refcount leak");
                CHECK(pDeserEff(ser, (void **)g_ro_page) == E_POINTER, "DeserializeEffectDescription(RO)");
                IUnknown *deser = NULL;
                CHECK(pDeserEff(ser, (void **)&deser) == S_OK && deser != NULL, "DeserializeEffectDescription(valid)");
                if (deser) IUnknown_Release(deser);
                IUnknown_Release(ser);
            }
            IUnknown_Release(eff);
        }
    }

    /* 6. Concurrent VirtualProtect(RO <-> RW) TOCTOU race on DComp QI & CreateVisual */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_page != NULL, "VirtualAlloc race_page");
    if (race_page) {
        FlipCtx fc = { race_page, 0 };
        HANDLE th = CreateThread(NULL, 0, flipper_thread, &fc, 0, NULL);
        ULONG r_before = get_refcount(dev3);
        create1_t pCreateVis = (create1_t)v3[6];
        for (int i = 0; i < 400; i++) {
            void **slot = (void **)race_page;
            if (SUCCEEDED(IUnknown_QueryInterface(dev3, &IID_IDCompDevice_t, slot))) {
                IUnknown *u = (IUnknown *)*slot;
                if (u) IUnknown_Release(u);
            }
            if (SUCCEEDED(pCreateVis(dev3, slot))) {
                IUnknown *v = (IUnknown *)*slot;
                if (v) IUnknown_Release(v);
            }
        }
        InterlockedExchange(&fc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(get_refcount(dev3) == r_before, "DComp TOCTOU race leaked refcount: %lu vs %lu", get_refcount(dev3), r_before);
        VirtualFree(race_page, 0, MEM_RELEASE);
    }

    IUnknown_Release(desk);
    IUnknown_Release(dev1);
    IUnknown_Release(dev3);
}

/* =========================================================================
 * Part 2: Direct2D (src/d2d1_target.cpp)
 * ========================================================================= */
static void test_d2d1_target(void)
{
    HMODULE mod = LoadLibraryA("d2d1.dll");
    CHECK(mod != NULL, "LoadLibraryA(d2d1.dll) failed");
    if (!mod) return;

    typedef HRESULT (WINAPI *d2d_create_fac_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    d2d_create_fac_t pCreateFac = (d2d_create_fac_t)(void *)GetProcAddress(mod, "D2D1CreateFactory");
    CHECK(pCreateFac != NULL, "D2D1CreateFactory missing");
    if (!pCreateFac) return;

    /* Multi-threaded factory so FLock is genuinely active on every call! */
    ID2D1Factory1 *fac1 = NULL;
    HRESULT hr = pCreateFac(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1_t, NULL, (void **)&fac1);
    CHECK(hr == S_OK && fac1 != NULL, "D2D1CreateFactory(MT) hr=0x%08lx", (unsigned long)hr);
    if (!fac1) return;

    /* 1. Factory::Create*RenderTarget & CreateDevice1 fault safety */
    D2D1_RENDER_TARGET_PROPERTIES rtp;
    memset(&rtp, 0, sizeof(rtp));
    rtp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    rtp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    D2D1_HWND_RENDER_TARGET_PROPERTIES hrtp;
    memset(&hrtp, 0, sizeof(hrtp));

    CHECK(ID2D1Factory_CreateDCRenderTarget((ID2D1Factory *)fac1, &rtp, (ID2D1DCRenderTarget **)g_ro_page) == E_POINTER, "CreateDCRenderTarget(RO)");
    CHECK(ID2D1Factory_CreateDCRenderTarget((ID2D1Factory *)fac1, &rtp, (ID2D1DCRenderTarget **)g_na_page) == E_POINTER, "CreateDCRenderTarget(NA)");
    CHECK(ID2D1Factory_CreateDCRenderTarget((ID2D1Factory *)fac1, &rtp, NULL) == E_POINTER, "CreateDCRenderTarget(NULL)");
    CHECK(ID2D1Factory_CreateHwndRenderTarget((ID2D1Factory *)fac1, &rtp, &hrtp, (ID2D1HwndRenderTarget **)g_ro_page) == E_POINTER, "CreateHwndRenderTarget(RO)");
    CHECK(ID2D1Factory_CreateDxgiSurfaceRenderTarget((ID2D1Factory *)fac1, NULL, &rtp, (ID2D1RenderTarget **)g_ro_page) == E_POINTER, "CreateDxgiSurfaceRT(RO)");
    CHECK(ID2D1Factory_CreateWicBitmapRenderTarget((ID2D1Factory *)fac1, NULL, &rtp, (ID2D1RenderTarget **)g_ro_page) == E_POINTER, "CreateWicBitmapRT(RO)");

    LONG dev_r0 = g_mock_dev.refs;
    CHECK(ID2D1Factory1_CreateDevice(fac1, (IDXGIDevice *)&g_mock_dev, (ID2D1Device **)g_ro_page) == E_POINTER, "CreateDevice(RO)");
    CHECK(ID2D1Factory1_CreateDevice(fac1, (IDXGIDevice *)&g_mock_dev, (ID2D1Device **)g_na_page) == E_POINTER, "CreateDevice(NA)");
    CHECK(ID2D1Factory1_CreateDevice(fac1, (IDXGIDevice *)&g_mock_dev, NULL) == E_POINTER, "CreateDevice(NULL)");
    CHECK(g_mock_dev.refs == dev_r0, "CreateDevice fault leaked mock_dev ref: %ld vs %ld", (long)g_mock_dev.refs, (long)dev_r0);

    ID2D1Device *d2d_dev = NULL;
    hr = ID2D1Factory1_CreateDevice(fac1, (IDXGIDevice *)&g_mock_dev, &d2d_dev);
    CHECK(hr == S_OK && d2d_dev != NULL, "CreateDevice(mock D3D11) hr=0x%08lx", (unsigned long)hr);
    if (!d2d_dev) { IUnknown_Release((IUnknown *)fac1); return; }

    /* 2. Device::CreateDeviceContext fault safety + refcount zero-leak */
    ULONG d_r0 = get_refcount((IUnknown *)d2d_dev);
    CHECK(ID2D1Device_CreateDeviceContext(d2d_dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, (ID2D1DeviceContext **)g_ro_page) == E_POINTER, "CreateDeviceContext(RO)");
    CHECK(ID2D1Device_CreateDeviceContext(d2d_dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, (ID2D1DeviceContext **)g_na_page) == E_POINTER, "CreateDeviceContext(NA)");
    CHECK(ID2D1Device_CreateDeviceContext(d2d_dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, NULL) == E_POINTER, "CreateDeviceContext(NULL)");
    CHECK(get_refcount((IUnknown *)d2d_dev) == d_r0, "CreateDeviceContext fault leaked device ref");

    ID2D1DeviceContext *dc = NULL;
    hr = ID2D1Device_CreateDeviceContext(d2d_dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(hr == S_OK && dc != NULL, "CreateDeviceContext(valid) hr=0x%08lx", (unsigned long)hr);
    if (!dc) { IUnknown_Release((IUnknown *)d2d_dev); IUnknown_Release((IUnknown *)fac1); return; }

    /* 3. Getters: GetFactory, GetDevice, GetTarget, GetTextRenderingParams, Flush, EndDraw, GetTransform, GetDpi, GetRenderingControls */
    ULONG fac_r0 = get_refcount((IUnknown *)fac1);
    XMM_GUARD_CALL("DC::GetFactory(RO)", { ID2D1RenderTarget_GetFactory(AS_RT(dc), (ID2D1Factory **)g_ro_page); });
    ID2D1RenderTarget_GetFactory(AS_RT(dc), (ID2D1Factory **)g_na_page);
    ID2D1RenderTarget_GetFactory(AS_RT(dc), NULL);
    CHECK(get_refcount((IUnknown *)fac1) == fac_r0, "DC::GetFactory fault leaked factory ref: %lu vs %lu", get_refcount((IUnknown *)fac1), fac_r0);
    ID2D1Factory *got_fac = NULL;
    XMM_GUARD_CALL("DC::GetFactory(valid)", { ID2D1RenderTarget_GetFactory(AS_RT(dc), &got_fac); });
    CHECK(got_fac == (ID2D1Factory *)fac1, "DC::GetFactory(valid) mismatch");
    if (got_fac) IUnknown_Release((IUnknown *)got_fac);

    ULONG dev_ref_before = get_refcount((IUnknown *)d2d_dev);
    XMM_GUARD_CALL("DC::GetDevice(RO)", { ID2D1DeviceContext_GetDevice(dc, (ID2D1Device **)g_ro_page); });
    ID2D1DeviceContext_GetDevice(dc, (ID2D1Device **)g_na_page);
    ID2D1DeviceContext_GetDevice(dc, NULL);
    CHECK(get_refcount((IUnknown *)d2d_dev) == dev_ref_before, "DC::GetDevice fault leaked device ref: %lu vs %lu",
          get_refcount((IUnknown *)d2d_dev), dev_ref_before);
    ID2D1Device *got_dev = NULL;
    XMM_GUARD_CALL("DC::GetDevice(valid)", { ID2D1DeviceContext_GetDevice(dc, &got_dev); });
    CHECK(got_dev == d2d_dev, "DC::GetDevice(valid) mismatch");
    if (got_dev) IUnknown_Release((IUnknown *)got_dev);

    /* GetTarget when NULL, then with CommandList bound */
    XMM_GUARD_CALL("DC::GetTarget(RO,null)", { ID2D1DeviceContext_GetTarget(dc, (ID2D1Image **)g_ro_page); });
    ID2D1DeviceContext_GetTarget(dc, NULL);
    ID2D1CommandList *cl = NULL;
    CHECK(ID2D1DeviceContext_CreateCommandList(dc, (ID2D1CommandList **)g_ro_page) == E_POINTER, "CreateCommandList(RO)");
    CHECK(ID2D1DeviceContext_CreateCommandList(dc, (ID2D1CommandList **)g_na_page) == E_POINTER, "CreateCommandList(NA)");
    CHECK(ID2D1DeviceContext_CreateCommandList(dc, NULL) == E_POINTER, "CreateCommandList(NULL)");
    XMM_GUARD_CALL("CreateCommandList(valid)", { hr = ID2D1DeviceContext_CreateCommandList(dc, &cl); });
    CHECK(hr == S_OK && cl != NULL, "CreateCommandList(valid) hr=0x%08lx", (unsigned long)hr);
    if (cl) {
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)cl);
        ULONG cl_r0 = get_refcount((IUnknown *)cl);
        XMM_GUARD_CALL("DC::GetTarget(RO,bound)", { ID2D1DeviceContext_GetTarget(dc, (ID2D1Image **)g_ro_page); });
        ID2D1DeviceContext_GetTarget(dc, (ID2D1Image **)g_na_page);
        ID2D1DeviceContext_GetTarget(dc, NULL);
        CHECK(get_refcount((IUnknown *)cl) == cl_r0, "DC::GetTarget fault leaked target ref: %lu vs %lu", get_refcount((IUnknown *)cl), cl_r0);
        ID2D1Image *got_t = NULL;
        XMM_GUARD_CALL("DC::GetTarget(valid)", { ID2D1DeviceContext_GetTarget(dc, &got_t); });
        CHECK(got_t == (ID2D1Image *)cl, "DC::GetTarget(valid) mismatch");
        if (got_t) IUnknown_Release((IUnknown *)got_t);
        ID2D1DeviceContext_SetTarget(dc, NULL);
        IUnknown_Release((IUnknown *)cl);
    }

    /* GetTextRenderingParams: NULL params + guest mock IDWriteRenderingParams */
    XMM_GUARD_CALL("GetTextRenderingParams(RO,null)", { ID2D1RenderTarget_GetTextRenderingParams(AS_RT(dc), (IDWriteRenderingParams **)g_ro_page); });
    ID2D1RenderTarget_GetTextRenderingParams(AS_RT(dc), NULL);
    ID2D1RenderTarget_SetTextRenderingParams(AS_RT(dc), (IDWriteRenderingParams *)&g_mock_rp);
    LONG rp_r0 = g_mock_rp.refs;
    XMM_GUARD_CALL("GetTextRenderingParams(RO,set)", { ID2D1RenderTarget_GetTextRenderingParams(AS_RT(dc), (IDWriteRenderingParams **)g_ro_page); });
    ID2D1RenderTarget_GetTextRenderingParams(AS_RT(dc), (IDWriteRenderingParams **)g_na_page);
    CHECK(g_mock_rp.refs == rp_r0, "GetTextRenderingParams fault leaked guest COM ref: %ld vs %ld", (long)g_mock_rp.refs, (long)rp_r0);
    IDWriteRenderingParams *got_rp = NULL;
    ID2D1RenderTarget_GetTextRenderingParams(AS_RT(dc), &got_rp);
    CHECK(got_rp == (IDWriteRenderingParams *)&g_mock_rp, "GetTextRenderingParams(valid) mismatch");
    if (got_rp) IUnknown_Release((IUnknown *)got_rp);
    ID2D1RenderTarget_SetTextRenderingParams(AS_RT(dc), NULL);
    CHECK(g_mock_rp.refs == 1, "mock_rp refcount after clear: %ld", (long)g_mock_rp.refs);

    /* Flush & EndDraw fault safety */
    XMM_GUARD_CALL("Flush(RO)", { hr = ID2D1RenderTarget_Flush(AS_RT(dc), (D2D1_TAG *)g_ro_page, NULL); });
    CHECK(hr == E_POINTER, "Flush(RO t1) hr=0x%08lx", (unsigned long)hr);
    CHECK(ID2D1RenderTarget_Flush(AS_RT(dc), NULL, (D2D1_TAG *)g_na_page) == E_POINTER, "Flush(NA t2)");
    XMM_GUARD_CALL("EndDraw(RO)", { hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), (D2D1_TAG *)g_ro_page, NULL); });
    CHECK(hr == E_POINTER, "EndDraw(RO t1) hr=0x%08lx", (unsigned long)hr);
    CHECK(ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, (D2D1_TAG *)g_na_page) == E_POINTER, "EndDraw(NA t2)");

    /* Scalar/struct getters on RO/NA */
    ID2D1RenderTarget_GetTransform(AS_RT(dc), (D2D1_MATRIX_3X2_F *)g_ro_page);
    ID2D1RenderTarget_GetTags(AS_RT(dc), (D2D1_TAG *)g_ro_page, (D2D1_TAG *)g_na_page);
    ID2D1RenderTarget_GetDpi(AS_RT(dc), (FLOAT *)g_ro_page, (FLOAT *)g_na_page);
    ID2D1DeviceContext_GetRenderingControls(dc, (D2D1_RENDERING_CONTROLS *)g_ro_page);

    /* 4. Creators on ID2D1RenderTarget / ID2D1DeviceContext */
    D2D1_COLOR_F col = { 1.f, 0.5f, 0.25f, 1.f };
    XMM_GUARD_CALL("CreateSolidColorBrush(RO)", {
        hr = ID2D1RenderTarget_CreateSolidColorBrush(AS_RT(dc), &col, NULL, (ID2D1SolidColorBrush **)g_ro_page);
    });
    CHECK(hr == E_POINTER, "CreateSolidColorBrush(RO) hr=0x%08lx", (unsigned long)hr);
    CHECK(ID2D1RenderTarget_CreateSolidColorBrush(AS_RT(dc), &col, NULL, (ID2D1SolidColorBrush **)g_na_page) == E_POINTER, "CreateSolidColorBrush(NA)");
    CHECK(ID2D1RenderTarget_CreateSolidColorBrush(AS_RT(dc), &col, NULL, NULL) == E_POINTER, "CreateSolidColorBrush(NULL)");
    ID2D1SolidColorBrush *sbr = NULL;
    XMM_GUARD_CALL("CreateSolidColorBrush(valid)", {
        hr = ID2D1RenderTarget_CreateSolidColorBrush(AS_RT(dc), &col, NULL, &sbr);
    });
    CHECK(hr == S_OK && sbr != NULL, "CreateSolidColorBrush(valid)");
    if (sbr) IUnknown_Release((IUnknown *)sbr);

    CHECK(AS_RT(dc)->lpVtbl->CreateBitmapBrush(AS_RT(dc), NULL, NULL, NULL, (ID2D1BitmapBrush **)g_ro_page) == E_POINTER, "CreateBitmapBrush(RO)");
    CHECK(dc->lpVtbl->CreateBitmapBrush(dc, NULL, NULL, NULL, (ID2D1BitmapBrush1 **)g_na_page) == E_POINTER, "CreateBitmapBrush1(NA)");

    D2D1_GRADIENT_STOP stops[2] = { { 0.f, { 1,0,0,1 } }, { 1.f, { 0,0,1,1 } } };
    CHECK(AS_RT(dc)->lpVtbl->CreateGradientStopCollection(AS_RT(dc), stops, 2, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, (ID2D1GradientStopCollection **)g_ro_page) == E_POINTER, "CreateStops(RO)");
    CHECK(dc->lpVtbl->CreateGradientStopCollection(dc, stops, 2, D2D1_COLOR_SPACE_SRGB, D2D1_COLOR_SPACE_SRGB, D2D1_BUFFER_PRECISION_8BPC_UNORM, D2D1_EXTEND_MODE_CLAMP, D2D1_COLOR_INTERPOLATION_MODE_STRAIGHT, (ID2D1GradientStopCollection1 **)g_ro_page) == E_POINTER, "CreateStops1(RO)");
    ID2D1GradientStopCollection *gsc = NULL;
    CHECK(AS_RT(dc)->lpVtbl->CreateGradientStopCollection(AS_RT(dc), stops, 2, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &gsc) == S_OK && gsc, "CreateStops(valid)");
    if (gsc) {
        D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES lgp = { { 0, 0 }, { 10, 10 } };
        D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES rgp = { { 5, 5 }, { 0, 0 }, 5, 5 };
        CHECK(ID2D1RenderTarget_CreateLinearGradientBrush(AS_RT(dc), &lgp, NULL, gsc, (ID2D1LinearGradientBrush **)g_ro_page) == E_POINTER, "CreateLinearBrush(RO)");
        CHECK(ID2D1RenderTarget_CreateRadialGradientBrush(AS_RT(dc), &rgp, NULL, gsc, (ID2D1RadialGradientBrush **)g_na_page) == E_POINTER, "CreateRadialBrush(NA)");
        IUnknown_Release((IUnknown *)gsc);
    }

    D2D1_IMAGE_BRUSH_PROPERTIES ibp;
    memset(&ibp, 0, sizeof(ibp));
    CHECK(ID2D1DeviceContext_CreateImageBrush(dc, NULL, &ibp, NULL, (ID2D1ImageBrush **)g_ro_page) == E_POINTER, "CreateImageBrush(RO)");

    XMM_GUARD_CALL("CreateLayer(RO)", { hr = ID2D1RenderTarget_CreateLayer(AS_RT(dc), NULL, (ID2D1Layer **)g_ro_page); });
    CHECK(hr == E_POINTER, "CreateLayer(RO) hr=0x%08lx", (unsigned long)hr);
    CHECK(ID2D1RenderTarget_CreateLayer(AS_RT(dc), NULL, (ID2D1Layer **)g_na_page) == E_POINTER, "CreateLayer(NA)");
    ID2D1Layer *la = NULL;
    XMM_GUARD_CALL("CreateLayer(valid)", { hr = ID2D1RenderTarget_CreateLayer(AS_RT(dc), NULL, &la); });
    CHECK(hr == S_OK && la != NULL, "CreateLayer(valid)");
    if (la) IUnknown_Release((IUnknown *)la);

    /* CreateBitmap / CreateBitmap1 / CreateSharedBitmap / CreateBitmapFromDxgiSurface */
    D2D1_SIZE_U bsz = { 8, 8 };
    D2D1_BITMAP_PROPERTIES bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f };
    D2D1_BITMAP_PROPERTIES1 bp1 = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, D2D1_BITMAP_OPTIONS_TARGET, NULL };
    CHECK(ID2D1RenderTarget_CreateBitmap(AS_RT(dc), bsz, NULL, 0, &bp, (ID2D1Bitmap **)g_ro_page) == E_POINTER, "CreateBitmap(RO)");
    CHECK(dc->lpVtbl->CreateBitmap(dc, bsz, NULL, 0, &bp1, (ID2D1Bitmap1 **)g_ro_page) == E_POINTER, "CreateBitmap1(RO)");
    CHECK(ID2D1RenderTarget_CreateBitmapFromWicBitmap(AS_RT(dc), NULL, NULL, (ID2D1Bitmap **)g_na_page) == E_POINTER, "CreateBitmapFromWic(NA)");
    CHECK(dc->lpVtbl->CreateBitmapFromWicBitmap(dc, NULL, NULL, (ID2D1Bitmap1 **)g_na_page) == E_POINTER, "CreateBitmapFromWic1(NA)");
    CHECK(ID2D1RenderTarget_CreateSharedBitmap(AS_RT(dc), &IID_ID2D1Bitmap, NULL, NULL, (ID2D1Bitmap **)g_ro_page) == E_POINTER, "CreateSharedBitmap(RO)");
    CHECK(ID2D1DeviceContext_CreateBitmapFromDxgiSurface(dc, NULL, NULL, (ID2D1Bitmap1 **)g_ro_page) == E_POINTER, "CreateBitmapFromDxgi(RO)");

    ID2D1Bitmap1 *bmp1 = NULL;
    hr = dc->lpVtbl->CreateBitmap(dc, bsz, NULL, 0, &bp1, &bmp1);
    CHECK(hr == S_OK && bmp1 != NULL, "CreateBitmap1(valid) hr=0x%08lx", (unsigned long)hr);
    if (bmp1) {
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)bmp1);
        /* CreateCompatibleRenderTarget + BitmapRTObj::GetBitmap + DCTearOff/GdiTearOff QI */
        D2D1_SIZE_F csz = { 8.f, 8.f };
        CHECK(ID2D1RenderTarget_CreateCompatibleRenderTarget(AS_RT(dc), &csz, NULL, NULL, D2D1_COMPATIBLE_RENDER_TARGET_OPTIONS_NONE, (ID2D1BitmapRenderTarget **)g_ro_page) == E_POINTER, "CreateCompatRT(RO)");
        ID2D1BitmapRenderTarget *brt = NULL;
        hr = ID2D1RenderTarget_CreateCompatibleRenderTarget(AS_RT(dc), &csz, NULL, NULL, D2D1_COMPATIBLE_RENDER_TARGET_OPTIONS_NONE, &brt);
        CHECK(hr == S_OK && brt != NULL, "CreateCompatRT(valid) hr=0x%08lx", (unsigned long)hr);
        if (brt) {
            ID2D1Bitmap *rtb = NULL;
            CHECK(ID2D1BitmapRenderTarget_GetBitmap(brt, (ID2D1Bitmap **)g_ro_page) == E_POINTER, "BitmapRT::GetBitmap(RO)");
            CHECK(ID2D1BitmapRenderTarget_GetBitmap(brt, (ID2D1Bitmap **)g_na_page) == E_POINTER, "BitmapRT::GetBitmap(NA)");
            CHECK(ID2D1BitmapRenderTarget_GetBitmap(brt, NULL) == E_POINTER, "BitmapRT::GetBitmap(NULL)");
            CHECK(ID2D1BitmapRenderTarget_GetBitmap(brt, &rtb) == S_OK && rtb != NULL, "BitmapRT::GetBitmap(valid)");
            if (rtb) {
                ULONG rtb_r0 = get_refcount((IUnknown *)rtb);
                CHECK(ID2D1BitmapRenderTarget_GetBitmap(brt, (ID2D1Bitmap **)g_ro_page) == E_POINTER, "BitmapRT::GetBitmap(RO,2)");
                CHECK(get_refcount((IUnknown *)rtb) == rtb_r0, "BitmapRT::GetBitmap leaked bitmap ref: %lu vs %lu", get_refcount((IUnknown *)rtb), rtb_r0);
                IUnknown_Release((IUnknown *)rtb);
            }
            /* Tear-off QIs (rt_qi_dc_cold & rt_qi_gdi_cold) */
            ULONG brt_r0 = get_refcount((IUnknown *)brt);
            CHECK(IUnknown_QueryInterface((IUnknown *)brt, &IID_ID2D1DeviceContext_t, (void **)g_ro_page) == E_POINTER, "BitmapRT QI(DC,RO)");
            CHECK(IUnknown_QueryInterface((IUnknown *)brt, &IID_ID2D1GdiInteropRT_t, (void **)g_na_page) == E_POINTER, "BitmapRT QI(GDI,NA)");
            CHECK(get_refcount((IUnknown *)brt) == brt_r0, "BitmapRT tear-off QI fault leaked ref");
            IUnknown *gdi = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)brt, &IID_ID2D1GdiInteropRT_t, (void **)&gdi) == S_OK && gdi, "BitmapRT QI(GDI,valid)");
            if (gdi) {
                /* ID2D1GdiInteropRenderTarget::GetDC = slot 3 */
                typedef HRESULT (WINAPI *get_dc_t)(void *, UINT32, HDC *);
                get_dc_t pGetDC = (get_dc_t)((ComRaw *)gdi)->v[3];
                CHECK(pGetDC(gdi, 0, (HDC *)g_ro_page) == E_POINTER, "GdiTearOff::GetDC(RO)");
                CHECK(pGetDC(gdi, 0, NULL) == E_POINTER, "GdiTearOff::GetDC(NULL)");
                IUnknown_Release(gdi);
            }
            IUnknown_Release((IUnknown *)brt);
        }
        ID2D1DeviceContext_SetTarget(dc, NULL);
    }

    /* 5. GeometryRealization (DeviceContext1 slots 92, 93) + EffectInvalidRects (slots 88, 89) */
    ID2D1RectangleGeometry *rg = NULL;
    D2D1_RECT_F rc = { 0, 0, 10, 10 };
    CHECK(ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)fac1, &rc, &rg) == S_OK && rg, "CreateRectGeom");
    if (rg) {
        typedef HRESULT (WINAPI *create_fgr_t)(void *, ID2D1Geometry *, FLOAT, void **);
        typedef HRESULT (WINAPI *create_sgr_t)(void *, ID2D1Geometry *, FLOAT, FLOAT, ID2D1StrokeStyle *, void **);
        create_fgr_t pFGR = (create_fgr_t)((ComRaw *)dc)->v[92];
        create_sgr_t pSGR = (create_sgr_t)((ComRaw *)dc)->v[93];
        CHECK(pFGR(dc, (ID2D1Geometry *)rg, 0.25f, (void **)g_ro_page) == E_POINTER, "CreateFilledRealization(RO)");
        CHECK(pSGR(dc, (ID2D1Geometry *)rg, 0.25f, 1.f, NULL, (void **)g_na_page) == E_POINTER, "CreateStrokedRealization(NA)");
        IUnknown *rz = NULL;
        CHECK(pFGR(dc, (ID2D1Geometry *)rg, 0.25f, (void **)&rz) == S_OK && rz, "CreateFilledRealization(valid)");
        if (rz) IUnknown_Release(rz);
        IUnknown_Release((IUnknown *)rg);
    }

    /* Effect + GetEffectInvalidRectangleCount (slot 88) / GetEffectInvalidRectangles (slot 89) */
    ID2D1Effect *fx = NULL;
    hr = ID2D1DeviceContext_CreateEffect(dc, &CLSID_D2D1GaussianBlur, &fx);
    CHECK(hr == S_OK && fx != NULL, "CreateEffect(GaussianBlur) hr=0x%08lx", (unsigned long)hr);
    if (fx) {
        if (bmp1) {
            typedef void (WINAPI *set_in_t)(void *, UINT32, ID2D1Image *, BOOL);
            ((set_in_t)((ComRaw *)fx)->v[14])(fx, 0, (ID2D1Image *)bmp1, TRUE);
        }
        typedef HRESULT (WINAPI *inv_rect_t)(void *, IUnknown *, UINT32, const D2D1_RECT_F *);
        typedef HRESULT (WINAPI *get_cnt_t)(void *, IUnknown *, UINT32 *);
        typedef HRESULT (WINAPI *get_rcs_t)(void *, IUnknown *, D2D1_RECT_F *, UINT32);
        inv_rect_t pInv = (inv_rect_t)((ComRaw *)dc)->v[87];
        get_cnt_t  pCnt = (get_cnt_t)((ComRaw *)dc)->v[88];
        get_rcs_t  pRcs = (get_rcs_t)((ComRaw *)dc)->v[89];
        D2D1_RECT_F dirty_rc = { 1.f, 2.f, 5.f, 6.f };
        pInv(dc, (IUnknown *)fx, 0, &dirty_rc);
        CHECK(pCnt(dc, (IUnknown *)fx, (UINT32 *)g_ro_page) == E_INVALIDARG, "GetEffectInvalidRectCount(RO)");
        CHECK(pCnt(dc, (IUnknown *)fx, (UINT32 *)g_na_page) == E_INVALIDARG, "GetEffectInvalidRectCount(NA)");
        CHECK(pCnt(dc, (IUnknown *)fx, NULL) == E_INVALIDARG, "GetEffectInvalidRectCount(NULL)");
        UINT32 cnt = 99;
        CHECK(pCnt(dc, (IUnknown *)fx, &cnt) == S_OK && cnt >= 1, "GetEffectInvalidRectCount(valid) cnt=%u", (unsigned)cnt);
        CHECK(pRcs(dc, (IUnknown *)fx, (D2D1_RECT_F *)g_ro_page, 1) == E_INVALIDARG, "GetEffectInvalidRects(RO)");
        CHECK(pRcs(dc, (IUnknown *)fx, (D2D1_RECT_F *)g_na_page, 1) == E_INVALIDARG, "GetEffectInvalidRects(NA)");
        D2D1_RECT_F rects[4];
        memset(rects, 0x55, sizeof(rects));
        if (cnt <= 4) {
            CHECK(pRcs(dc, (IUnknown *)fx, rects, 4) == S_OK, "GetEffectInvalidRects(valid)");
            if (cnt < 4) CHECK(rects[cnt].left == 0.f && rects[cnt].right == 0.f, "GetEffectInvalidRects trailing zero");
        }
        IUnknown_Release((IUnknown *)fx);
    }
    if (bmp1) IUnknown_Release((IUnknown *)bmp1);

    /* 6. ID2D1DeviceContext2::CreateLookupTable3D (slot 99) + LookupTable3D::GetFactory */
    IUnknown *dc2 = NULL;
    CHECK(IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext2_t, (void **)&dc2) == S_OK && dc2, "QI DC2");
    if (dc2) {
        typedef HRESULT (WINAPI *create_lut_t)(void *, UINT32, const UINT32 *, const BYTE *, UINT32, const UINT32 *, IUnknown **);
        create_lut_t pLut = (create_lut_t)((ComRaw *)dc2)->v[99];
        UINT32 ext[3] = { 2, 2, 2 };
        UINT32 str[2] = { 8, 16 };
        BYTE lut_data[32];
        memset(lut_data, 0x80, sizeof(lut_data));
        CHECK(pLut(dc2, 1, ext, lut_data, sizeof(lut_data), str, (IUnknown **)g_ro_page) == E_POINTER, "CreateLookupTable3D(RO)");
        CHECK(pLut(dc2, 1, ext, lut_data, sizeof(lut_data), str, (IUnknown **)g_na_page) == E_POINTER, "CreateLookupTable3D(NA)");
        IUnknown *lut = NULL;
        CHECK(pLut(dc2, 1, ext, lut_data, sizeof(lut_data), str, &lut) == S_OK && lut != NULL, "CreateLookupTable3D(valid)");
        if (lut) {
            typedef void (WINAPI *get_fac_t)(void *, ID2D1Factory **);
            get_fac_t pGF = (get_fac_t)((ComRaw *)lut)->v[3];
            ULONG fr0 = get_refcount((IUnknown *)fac1);
            XMM_GUARD_CALL("LookupTable3D::GetFactory(RO)", { pGF(lut, (ID2D1Factory **)g_ro_page); });
            pGF(lut, (ID2D1Factory **)g_na_page);
            pGF(lut, NULL);
            CHECK(get_refcount((IUnknown *)fac1) == fr0, "LookupTable3D::GetFactory fault leaked factory ref: %lu vs %lu",
                  get_refcount((IUnknown *)fac1), fr0);
            ID2D1Factory *lf = NULL;
            XMM_GUARD_CALL("LookupTable3D::GetFactory(valid)", { pGF(lut, &lf); });
            CHECK(lf == (ID2D1Factory *)fac1, "LookupTable3D::GetFactory(valid)");
            if (lf) IUnknown_Release((IUnknown *)lf);
            IUnknown_Release(lut);
        }
        IUnknown_Release(dc2);
    }

    /* 7. ID2D1DeviceContext5::CreateSvgDocument (slot 115) RO/NA/NULL */
    IUnknown *dc5 = NULL;
    CHECK(IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext5_t, (void **)&dc5) == S_OK && dc5, "QI DC5");
    if (dc5) {
        typedef HRESULT (WINAPI *create_svg_t)(void *, IUnknown *, D2D1_SIZE_F, IUnknown **);
        create_svg_t pSvg = (create_svg_t)((ComRaw *)dc5)->v[115];
        D2D1_SIZE_F vp = { 16.f, 16.f };
        CHECK(pSvg(dc5, NULL, vp, (IUnknown **)g_ro_page) == E_POINTER, "CreateSvgDocument(RO)");
        CHECK(pSvg(dc5, NULL, vp, (IUnknown **)g_na_page) == E_POINTER, "CreateSvgDocument(NA)");
        CHECK(pSvg(dc5, NULL, vp, NULL) == E_POINTER, "CreateSvgDocument(NULL)");
        IUnknown_Release(dc5);
    }

    /* 8. Concurrent VirtualProtect(RO <-> RW) TOCTOU race on D2D1 getters & creators */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_page != NULL, "VirtualAlloc d2d race_page");
    if (race_page) {
        FlipCtx fc = { race_page, 0 };
        HANDLE th = CreateThread(NULL, 0, flipper_thread, &fc, 0, NULL);
        ULONG fac_rb = get_refcount((IUnknown *)fac1);
        ULONG dev_rb = get_refcount((IUnknown *)d2d_dev);
        for (int i = 0; i < 400; i++) {
            void **slot = (void **)race_page;
            /* Safely probe/clear via SEH? Instead test CreateSolidColorBrush + CreateLayer which return HRESULT */
            if (SUCCEEDED(ID2D1RenderTarget_CreateSolidColorBrush(AS_RT(dc), &col, NULL, (ID2D1SolidColorBrush **)slot))) {
                ID2D1SolidColorBrush *b = *(ID2D1SolidColorBrush **)slot;
                if (b) IUnknown_Release((IUnknown *)b);
            }
            if (SUCCEEDED(ID2D1RenderTarget_CreateLayer(AS_RT(dc), NULL, (ID2D1Layer **)slot))) {
                ID2D1Layer *l = *(ID2D1Layer **)slot;
                if (l) IUnknown_Release((IUnknown *)l);
            }
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext_t, slot))) {
                IUnknown *u = (IUnknown *)*slot;
                if (u) IUnknown_Release(u);
            }
        }
        InterlockedExchange(&fc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(get_refcount((IUnknown *)fac1) == fac_rb, "D2D1 TOCTOU race leaked factory ref: %lu vs %lu", get_refcount((IUnknown *)fac1), fac_rb);
        CHECK(get_refcount((IUnknown *)d2d_dev) == dev_rb, "D2D1 TOCTOU race leaked device ref: %lu vs %lu", get_refcount((IUnknown *)d2d_dev), dev_rb);
        VirtualFree(race_page, 0, MEM_RELEASE);
    }

    IUnknown_Release((IUnknown *)dc);
    IUnknown_Release((IUnknown *)d2d_dev);
    CHECK(g_mock_dev.refs == dev_r0, "mock_dev refcount after D2D1 teardown: %ld vs %ld", (long)g_mock_dev.refs, (long)dev_r0);
    IUnknown_Release((IUnknown *)fac1);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (!g_ro_page || !g_na_page) {
        fprintf(stderr, "VirtualAlloc failed\n");
        return 1;
    }
    DWORD old = 0;
    *(uintptr_t *)g_ro_page = (uintptr_t)0x12345678u;
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old);

    init_mock_d3d11();
    init_mock_rp();

    test_dcomp();
    test_d2d1_target();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P3_COM7_1440 FAILED (%d/%d failures)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H85_P3_COM7_1440 OK (%d checks)\n", g_checks);
    return 0;
}
