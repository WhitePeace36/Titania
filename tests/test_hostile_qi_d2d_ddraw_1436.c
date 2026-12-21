/*
 * Wave 1436 regression test: Direct2D & DirectDraw hostile COM downcast hardening.
 * Verifies:
 *  1) D2D1 (Brush, Bitmap, StateBlock, Geometry, StrokeStyle, Layer, GradientStops,
 *     Effect, CommandList, ColorContext, RenderTarget) reject forged guest COM structs,
 *     hostile non-AddRef QI proxies over real live objects (with zero QI calls and
 *     unchanged refcounts), and unmapped pointers without crashing.
 *  2) DDraw (Surface, Palette, Clipper, Texture1/2) reject forged-vptr guest structs
 *     (copying the real object's vptr and magic), hostile non-AddRef proxies, and
 *     unmapped pointers without crashing or altering live refcounts.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <windows.h>
#include <ddraw.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <d2d1effects.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef struct ID2D1Image ID2D1Image;
static const GUID IID_IDirect3DTexture2_local =
    { 0x93281502, 0x8cf8, 0x11d0, { 0x89, 0xab, 0x00, 0xa0, 0xc9, 0x05, 0x41, 0x29 } };
typedef HRESULT (WINAPI *pTex2Load)(void *self, void *src);
typedef void (WINAPI *pEffectGetOutput)(void *self, ID2D1Image **out);
typedef HRESULT (WINAPI *pCmdListClose)(void *self);
typedef HRESULT (WINAPI *pCreateSvgDoc)(void *self, void *stream, D2D1_SIZE_F vp, void **out);
typedef void (WINAPI *pDrawSvgDoc)(void *self, void *doc);
typedef HRESULT (WINAPI *pSvgSetRoot)(void *self, void *root);
typedef void (WINAPI *pSvgGetRoot)(void *self, void **root);
typedef HRESULT (WINAPI *pSvgCreatePaint)(void *self, UINT32 type, const D2D1_COLOR_F *c, const WCHAR *id, void **out);
typedef HRESULT (WINAPI *pSvgInsert)(void *self, void *nc, void *ref);
typedef HRESULT (WINAPI *pSvgSetAttrObj)(void *self, const WCHAR *name, void *val);
typedef void (WINAPI *pMtVoid)(void *self);

#define DC6_BASE_SLOT ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)))
static const GUID IID_ID2D1Multithread_local =
    { 0x31e6e7bc, 0xe0ff, 0x4d46, { 0x8c, 0x64, 0xa0, 0xa8, 0xc4, 0x1c, 0x15, 0xd3 } };
static const GUID IID_ID2D1DeviceContext5_local =
    { 0x7836d248, 0x68cc, 0x4df6, { 0xb9, 0xe8, 0xde, 0x99, 0x1b, 0xf6, 0x2e, 0xb7 } };

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)

static ULONG get_refcount(void *obj)
{
    IUnknown *u = (IUnknown *)obj;
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* Hostile COM object:
 * - When target == NULL: answers ANY QueryInterface with &fake_payload (type confusion trap).
 * - When target != NULL: answers ANY QueryInterface with target WITHOUT AddRef (UAF trap). */
typedef struct HostileCom {
    void **vtbl;
    void *target;
    LONG qi_calls;
    LONG addref_calls;
    LONG release_calls;
    unsigned char fake_payload[256];
} HostileCom;

static HRESULT WINAPI hostile_qi(void *self, const GUID *iid, void **out)
{
    HostileCom *h = (HostileCom *)self;
    (void)iid;
    InterlockedIncrement(&h->qi_calls);
    if (!out) return E_POINTER;
    *out = h->target ? h->target : (void *)h->fake_payload;
    return S_OK;
}
static ULONG WINAPI hostile_ar(void *self)
{
    return (ULONG)InterlockedIncrement(&((HostileCom *)self)->addref_calls);
}
static ULONG WINAPI hostile_rl(void *self)
{
    return (ULONG)InterlockedIncrement(&((HostileCom *)self)->release_calls);
}
static HRESULT WINAPI hostile_stub(void *self) { (void)self; return E_FAIL; }

static void *g_hostile_vtbl[64];
static void init_hostile_vtbl(void)
{
    g_hostile_vtbl[0] = (void *)hostile_qi;
    g_hostile_vtbl[1] = (void *)hostile_ar;
    g_hostile_vtbl[2] = (void *)hostile_rl;
    for (int i = 3; i < 64; i++) g_hostile_vtbl[i] = (void *)hostile_stub;
}

static void init_hostile(HostileCom *h, void *target)
{
    memset(h, 0, sizeof(*h));
    h->vtbl = g_hostile_vtbl;
    h->target = target;
    memset(h->fake_payload, 0x41, sizeof(h->fake_payload));
}

/* AddRef-then-Release proxy: calls inner->QueryInterface() then immediately inner->Release()
 * before returning S_OK with *out = inner. Must be rejected without double-Releasing inner. */
typedef struct RelAfterQiCom {
    void **vtbl;
    IUnknown *inner;
    LONG qi_calls;
} RelAfterQiCom;
static HRESULT WINAPI rel_after_qi_qi(void *self, const GUID *iid, void **out)
{
    RelAfterQiCom *r = (RelAfterQiCom *)self;
    InterlockedIncrement(&r->qi_calls);
    void *got = NULL;
    HRESULT hr = IUnknown_QueryInterface(r->inner, iid, &got);
    if (SUCCEEDED(hr) && got) {
        IUnknown_Release((IUnknown *)got);
        *out = got;
        return S_OK;
    }
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_ar(void *self) { (void)self; return 2; }
static ULONG WINAPI dummy_rl(void *self) { (void)self; return 1; }
static void *g_rel_after_qi_vtbl[3] = { (void *)rel_after_qi_qi, (void *)dummy_ar, (void *)dummy_rl };

/* Legitimate delegating brush wrapper (used as inner proxy in nested 2-proxy test). */
typedef struct DelegCom {
    void **vtbl;
    IUnknown *inner;
    LONG qi_calls;
} DelegCom;
static HRESULT WINAPI deleg_qi(void *self, const GUID *iid, void **out)
{
    DelegCom *d = (DelegCom *)self;
    InterlockedIncrement(&d->qi_calls);
    return IUnknown_QueryInterface(d->inner, iid, out);
}
static void *g_deleg_vtbl[3] = { (void *)deleg_qi, (void *)dummy_ar, (void *)dummy_rl };

/* Outer nested 2-proxy trap: inside QI, triggers a legitimate inner delegating QI on rt,
 * then returns inner WITHOUT calling inner->QueryInterface itself. */
typedef struct NestedProxyCom {
    void **vtbl;
    ID2D1RenderTarget *rt;
    ID2D1Brush *inner_brush;
    DelegCom *inner_deleg;
    LONG qi_calls;
} NestedProxyCom;
static HRESULT WINAPI nested_proxy_qi(void *self, const GUID *iid, void **out)
{
    NestedProxyCom *n = (NestedProxyCom *)self;
    (void)iid;
    InterlockedIncrement(&n->qi_calls);
    D2D1_RECT_F r = { 0, 0, 4, 4 };
    ID2D1RenderTarget_FillRectangle(n->rt, &r, (ID2D1Brush *)n->inner_deleg);
    if (out) *out = n->inner_brush; /* returned WITHOUT AddRef / QI! */
    return S_OK;
}
static void *g_nested_proxy_vtbl[3] = { (void *)nested_proxy_qi, (void *)dummy_ar, (void *)dummy_rl };

/* Multi-threaded re-entrant brush wrapper: spawns a worker that calls ID2D1Multithread::Enter/Leave
 * while QI is running, proving FLock is NOT held across guest QueryInterface. */
static DWORD WINAPI mt_lock_probe_thread(LPVOID arg)
{
    void *mt = arg;
    ((pMtVoid)(*(void ***)mt)[4])(mt); /* Enter */
    ((pMtVoid)(*(void ***)mt)[5])(mt); /* Leave */
    return 0x1436u;
}
typedef struct MtReentrantCom {
    void **vtbl;
    IUnknown *inner;
    void *mt_iface;
    int worker_ok;
    LONG qi_calls;
} MtReentrantCom;
static HRESULT WINAPI mt_reentrant_qi(void *self, const GUID *iid, void **out)
{
    MtReentrantCom *m = (MtReentrantCom *)self;
    InterlockedIncrement(&m->qi_calls);
    HANDLE th = CreateThread(NULL, 0, mt_lock_probe_thread, m->mt_iface, 0, NULL);
    if (th) {
        DWORD w = WaitForSingleObject(th, 2000);
        DWORD code = 0;
        if (w == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 0x1436u) m->worker_ok = 1;
        CloseHandle(th);
    }
    return IUnknown_QueryInterface(m->inner, iid, out);
}
static void *g_mt_reentrant_vtbl[3] = { (void *)mt_reentrant_qi, (void *)dummy_ar, (void *)dummy_rl };

static void *alloc_unmapped(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    return p ? p : (void *)(uintptr_t)0x10000;
}

/* ---------------- 1. Direct2D hostile-QI tests ---------------- */
static void test_d2d1_hostile_qi(void *unmapped, int nogpu)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "load d2d1.dll");
    if (!d2d) return;

    typedef HRESULT (WINAPI *pD2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    pD2D1CreateFactory fn_fac = (pD2D1CreateFactory)(void *)GetProcAddress(d2d, "D2D1CreateFactory");
    CHECK(fn_fac != NULL, "D2D1CreateFactory export");
    if (!fn_fac) return;

    ID2D1Factory1 *fac = NULL;
    HRESULT hr = fn_fac(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    HostileCom forged, proxy;
    D2D1_MATRIX_3X2_F id = { 1, 0, 0, 1, 0, 0 };

    /* 1a. Geometry (CreateTransformedGeometry, CreateGeometryGroup, CombineWithGeometry, CompareWithGeometry) */
    ID2D1RectangleGeometry *rect_g = NULL;
    D2D1_RECT_F rc = { 0, 0, 32, 32 };
    hr = ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)fac, &rc, &rect_g);
    CHECK(hr == S_OK && rect_g != NULL, "CreateRectangleGeometry hr=%#lx", (unsigned long)hr);
    if (rect_g) {
        ULONG r0 = get_refcount(rect_g);
        init_hostile(&forged, NULL);
        init_hostile(&proxy, rect_g);

        ID2D1TransformedGeometry *tg = NULL;
        hr = ID2D1Factory_CreateTransformedGeometry((ID2D1Factory *)fac, (ID2D1Geometry *)&forged, &id, &tg);
        CHECK(FAILED(hr) && !tg && forged.qi_calls == 0, "TransformedGeometry forged hr=%#lx qi=%ld", (unsigned long)hr, forged.qi_calls);

        hr = ID2D1Factory_CreateTransformedGeometry((ID2D1Factory *)fac, (ID2D1Geometry *)&proxy, &id, &tg);
        CHECK(FAILED(hr) && !tg && proxy.qi_calls == 0 && get_refcount(rect_g) == r0,
              "TransformedGeometry proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(rect_g), r0);

        hr = ID2D1Factory_CreateTransformedGeometry((ID2D1Factory *)fac, (ID2D1Geometry *)unmapped, &id, &tg);
        CHECK(FAILED(hr) && !tg, "TransformedGeometry unmapped hr=%#lx", (unsigned long)hr);

        ID2D1Geometry *arr[1] = { (ID2D1Geometry *)&proxy };
        ID2D1GeometryGroup *gg = NULL;
        hr = ID2D1Factory_CreateGeometryGroup((ID2D1Factory *)fac, D2D1_FILL_MODE_ALTERNATE, arr, 1, &gg);
        CHECK(FAILED(hr) && !gg && proxy.qi_calls == 0 && get_refcount(rect_g) == r0,
              "GeometryGroup proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(rect_g), r0);

        D2D1_GEOMETRY_RELATION rel = D2D1_GEOMETRY_RELATION_UNKNOWN;
        hr = ID2D1Geometry_CompareWithGeometry((ID2D1Geometry *)rect_g, (ID2D1Geometry *)&proxy, NULL, 0.25f, &rel);
        CHECK(FAILED(hr) && proxy.qi_calls == 0 && get_refcount(rect_g) == r0,
              "CompareWithGeometry proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(rect_g), r0);

        /* 1b. StrokeStyle (GetWidenedBounds, StrokeContainsPoint) */
        ID2D1StrokeStyle *ss = NULL;
        D2D1_STROKE_STYLE_PROPERTIES ssp = { 0 };
        ssp.miterLimit = 10.0f;
        hr = ID2D1Factory_CreateStrokeStyle((ID2D1Factory *)fac, &ssp, NULL, 0, &ss);
        CHECK(hr == S_OK && ss != NULL, "CreateStrokeStyle hr=%#lx", (unsigned long)hr);
        if (ss) {
            ULONG sr0 = get_refcount(ss);
            init_hostile(&forged, NULL);
            init_hostile(&proxy, ss);
            D2D1_RECT_F wb = { 0 };
            hr = ID2D1Geometry_GetWidenedBounds((ID2D1Geometry *)rect_g, 2.0f, (ID2D1StrokeStyle *)&forged, NULL, 0.25f, &wb);
            CHECK(FAILED(hr) && forged.qi_calls == 0, "GetWidenedBounds forged stroke hr=%#lx qi=%ld", (unsigned long)hr, forged.qi_calls);
            hr = ID2D1Geometry_GetWidenedBounds((ID2D1Geometry *)rect_g, 2.0f, (ID2D1StrokeStyle *)&proxy, NULL, 0.25f, &wb);
            CHECK(FAILED(hr) && proxy.qi_calls == 0 && get_refcount(ss) == sr0,
                  "GetWidenedBounds proxy stroke hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(ss), sr0);
            hr = ID2D1Geometry_GetWidenedBounds((ID2D1Geometry *)rect_g, 2.0f, (ID2D1StrokeStyle *)unmapped, NULL, 0.25f, &wb);
            CHECK(FAILED(hr), "GetWidenedBounds unmapped stroke hr=%#lx", (unsigned long)hr);
            REL(ss);
        }

        /* 1c. DeviceContext-level objects (Brush, Bitmap, StateBlock, Layer, GradientStops, Effect, CommandList, ColorContext, RT, SVG) */
        if (!nogpu) {
        HMODULE d3d11_mod = LoadLibraryA("d3d11.dll");
        typedef HRESULT (WINAPI *pD3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                                     const D3D_FEATURE_LEVEL *, UINT, UINT,
                                                     ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
        pD3D11CreateDevice fn_d3d11 = d3d11_mod ? (pD3D11CreateDevice)(void *)GetProcAddress(d3d11_mod, "D3D11CreateDevice") : NULL;
        ID3D11Device *d3d_dev = NULL;
        ID3D11DeviceContext *d3d_ctx = NULL;
        D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
        hr = fn_d3d11 ? fn_d3d11(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                                 &fl, 1, D3D11_SDK_VERSION, &d3d_dev, NULL, &d3d_ctx) : E_FAIL;
        CHECK(SUCCEEDED(hr) && d3d_dev != NULL, "D3D11CreateDevice hr=%#lx dev=%p", (unsigned long)hr, (void *)d3d_dev);
        if (SUCCEEDED(hr) && d3d_dev) {
            IDXGIDevice *dxgi_dev = NULL;
            hr = IUnknown_QueryInterface((IUnknown *)d3d_dev, &IID_IDXGIDevice, (void **)&dxgi_dev);
            if (SUCCEEDED(hr) && dxgi_dev) {
                ID2D1Device *d2d_dev = NULL;
                hr = ID2D1Factory1_CreateDevice(fac, dxgi_dev, &d2d_dev);
                CHECK(hr == S_OK && d2d_dev != NULL, "CreateDevice hr=%#lx", (unsigned long)hr);
                if (d2d_dev) {
                    ID2D1DeviceContext *dc = NULL;
                    hr = ID2D1Device_CreateDeviceContext(d2d_dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
                    CHECK(hr == S_OK && dc != NULL, "CreateDeviceContext hr=%#lx", (unsigned long)hr);
                    if (dc) {
                        ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dc;
                        /* Create real target bitmap + source bitmap */
                        D2D1_BITMAP_PROPERTIES1 bp = { 0 };
                        bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
                        bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
                        bp.dpiX = 96.0f; bp.dpiY = 96.0f;
                        bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
                        D2D1_SIZE_U bsz = { 16, 16 };
                        ID2D1Bitmap1 *tgt_bmp = NULL, *src_bmp = NULL;
                        hr = dc->lpVtbl->CreateBitmap(dc, bsz, NULL, 0, &bp, &tgt_bmp);
                        CHECK(hr == S_OK && tgt_bmp != NULL, "CreateBitmap target hr=%#lx", (unsigned long)hr);
                        bp.bitmapOptions = D2D1_BITMAP_OPTIONS_NONE;
                        hr = dc->lpVtbl->CreateBitmap(dc, bsz, NULL, 0, &bp, &src_bmp);
                        CHECK(hr == S_OK && src_bmp != NULL, "CreateBitmap src hr=%#lx", (unsigned long)hr);
                        if (tgt_bmp) ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt_bmp);

                        /* Brush */
                        D2D1_COLOR_F red = { 1, 0, 0, 1 };
                        ID2D1SolidColorBrush *brush = NULL;
                        hr = rt->lpVtbl->CreateSolidColorBrush(rt, &red, NULL, &brush);
                        CHECK(hr == S_OK && brush != NULL, "CreateSolidColorBrush hr=%#lx", (unsigned long)hr);
                        if (brush) {
                            ULONG br0 = get_refcount(brush);
                            init_hostile(&forged, NULL);
                            init_hostile(&proxy, brush);
                            ID2D1RenderTarget_BeginDraw(rt);
                            ID2D1RenderTarget_FillRectangle(rt, &rc, (ID2D1Brush *)&forged);
                            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                            CHECK(hr == E_INVALIDARG, "Brush forged EndDraw hr=%#lx", (unsigned long)hr);

                            ID2D1RenderTarget_BeginDraw(rt);
                            ID2D1RenderTarget_FillRectangle(rt, &rc, (ID2D1Brush *)&proxy);
                            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                            CHECK(hr == E_INVALIDARG && get_refcount(brush) == br0,
                                  "Brush proxy EndDraw hr=%#lx refs=%lu/%lu", (unsigned long)hr, get_refcount(brush), br0);

                            /* AddRef-then-Release proxy must be rejected without underflowing brush refcount */
                            RelAfterQiCom raq = { g_rel_after_qi_vtbl, (IUnknown *)brush, 0 };
                            ID2D1RenderTarget_BeginDraw(rt);
                            ID2D1RenderTarget_FillRectangle(rt, &rc, (ID2D1Brush *)&raq);
                            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                            CHECK(hr == E_INVALIDARG && raq.qi_calls >= 1 && get_refcount(brush) == br0,
                                  "Brush AddRef-then-Release proxy hr=%#lx qi=%ld refs=%lu/%lu",
                                  (unsigned long)hr, raq.qi_calls, get_refcount(brush), br0);

                            /* Nested 2-proxy QI: outer invokes inner legitimate delegator then returns brush un-AddRef'd */
                            DelegCom inner_d = { g_deleg_vtbl, (IUnknown *)brush, 0 };
                            NestedProxyCom outer_n = { g_nested_proxy_vtbl, rt, (ID2D1Brush *)brush, &inner_d, 0 };
                            ID2D1RenderTarget_BeginDraw(rt);
                            ID2D1RenderTarget_FillRectangle(rt, &rc, (ID2D1Brush *)&outer_n);
                            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                            CHECK(hr == E_INVALIDARG && outer_n.qi_calls >= 1 && inner_d.qi_calls >= 1 && get_refcount(brush) == br0,
                                  "Brush nested 2-proxy QI hr=%#lx outer=%ld inner=%ld refs=%lu/%lu",
                                  (unsigned long)hr, outer_n.qi_calls, inner_d.qi_calls, get_refcount(brush), br0);

                            ID2D1RenderTarget_BeginDraw(rt);
                            ID2D1RenderTarget_FillRectangle(rt, &rc, (ID2D1Brush *)unmapped);
                            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                            CHECK(hr == E_INVALIDARG, "Brush unmapped EndDraw hr=%#lx", (unsigned long)hr);
                            REL(brush);
                        }

                        /* Bitmap + ColorContext + RenderTarget */
                        if (src_bmp) {
                            ULONG bmr0 = get_refcount(src_bmp);
                            init_hostile(&forged, NULL);
                            init_hostile(&proxy, src_bmp);

                            ID2D1BitmapBrush *bb = NULL;
                            hr = rt->lpVtbl->CreateBitmapBrush(rt, (ID2D1Bitmap *)&forged, NULL, NULL, &bb);
                            CHECK(hr == E_INVALIDARG && !bb && forged.qi_calls == 0, "Bitmap forged brush hr=%#lx qi=%ld", (unsigned long)hr, forged.qi_calls);
                            hr = rt->lpVtbl->CreateBitmapBrush(rt, (ID2D1Bitmap *)&proxy, NULL, NULL, &bb);
                            CHECK(hr == E_INVALIDARG && !bb && proxy.qi_calls == 0 && get_refcount(src_bmp) == bmr0,
                                  "Bitmap proxy brush hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(src_bmp), bmr0);

                            hr = ID2D1Bitmap_CopyFromBitmap((ID2D1Bitmap *)src_bmp, NULL, (ID2D1Bitmap *)&proxy, NULL);
                            CHECK(hr == E_INVALIDARG && proxy.qi_calls == 0 && get_refcount(src_bmp) == bmr0,
                                  "CopyFromBitmap proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(src_bmp), bmr0);

                            /* RenderTarget hostile proxy in CopyFromRenderTarget */
                            ULONG dcr0 = get_refcount(dc);
                            init_hostile(&proxy, dc);
                            hr = ID2D1Bitmap_CopyFromRenderTarget((ID2D1Bitmap *)src_bmp, NULL, (ID2D1RenderTarget *)&proxy, NULL);
                            CHECK(hr == E_INVALIDARG && proxy.qi_calls == 0 && get_refcount(dc) == dcr0,
                                  "CopyFromRenderTarget proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(dc), dcr0);
                        }

                        /* ColorContext */
                        ID2D1ColorContext *cc = NULL;
                        hr = ID2D1DeviceContext_CreateColorContext(dc, D2D1_COLOR_SPACE_SRGB, NULL, 0, &cc);
                        CHECK(hr == S_OK && cc != NULL, "CreateColorContext hr=%#lx", (unsigned long)hr);
                        if (cc) {
                            ULONG ccr0 = get_refcount(cc);
                            init_hostile(&proxy, cc);
                            D2D1_BITMAP_PROPERTIES1 bp_cc = bp;
                            bp_cc.colorContext = (ID2D1ColorContext *)&proxy;
                            ID2D1Bitmap1 *bad_bm = NULL;
                            hr = dc->lpVtbl->CreateBitmap(dc, bsz, NULL, 0, &bp_cc, &bad_bm);
                            CHECK(hr == E_INVALIDARG && !bad_bm && proxy.qi_calls == 0 && get_refcount(cc) == ccr0,
                                  "ColorContext proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(cc), ccr0);
                            REL(cc);
                        }

                        /* StateBlock */
                        ID2D1DrawingStateBlock *sb = NULL;
                        hr = ID2D1Factory_CreateDrawingStateBlock((ID2D1Factory *)fac, NULL, NULL, &sb);
                        CHECK(hr == S_OK && sb != NULL, "CreateDrawingStateBlock hr=%#lx", (unsigned long)hr);
                        if (sb) {
                            ULONG sbr0 = get_refcount(sb);
                            init_hostile(&forged, NULL);
                            init_hostile(&proxy, sb);
                            ID2D1RenderTarget_SaveDrawingState(rt, (ID2D1DrawingStateBlock *)&forged);
                            ID2D1RenderTarget_RestoreDrawingState(rt, (ID2D1DrawingStateBlock *)&forged);
                            CHECK(forged.qi_calls == 0, "StateBlock forged qi=%ld", forged.qi_calls);
                            ID2D1RenderTarget_SaveDrawingState(rt, (ID2D1DrawingStateBlock *)&proxy);
                            ID2D1RenderTarget_RestoreDrawingState(rt, (ID2D1DrawingStateBlock *)&proxy);
                            CHECK(proxy.qi_calls == 0 && get_refcount(sb) == sbr0,
                                  "StateBlock proxy qi=%ld refs=%lu/%lu", proxy.qi_calls, get_refcount(sb), sbr0);
                            ID2D1RenderTarget_SaveDrawingState(rt, (ID2D1DrawingStateBlock *)unmapped);
                            ID2D1RenderTarget_RestoreDrawingState(rt, (ID2D1DrawingStateBlock *)unmapped);
                            REL(sb);
                        }

                        /* Layer */
                        ID2D1Layer *layer = NULL;
                        hr = rt->lpVtbl->CreateLayer(rt, NULL, &layer);
                        CHECK(hr == S_OK && layer != NULL, "CreateLayer hr=%#lx", (unsigned long)hr);
                        if (layer) {
                            ULONG lr0 = get_refcount(layer);
                            init_hostile(&forged, NULL);
                            init_hostile(&proxy, layer);
                            D2D1_LAYER_PARAMETERS lp = { 0 };
                            lp.contentBounds = rc;
                            lp.maskTransform = id;
                            lp.opacity = 1.0f;

                            ID2D1RenderTarget_BeginDraw(rt);
                            rt->lpVtbl->PushLayer(rt, &lp, (ID2D1Layer *)&forged);
                            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                            CHECK(hr == E_INVALIDARG && forged.qi_calls == 0, "Layer forged hr=%#lx qi=%ld", (unsigned long)hr, forged.qi_calls);

                            ID2D1RenderTarget_BeginDraw(rt);
                            rt->lpVtbl->PushLayer(rt, &lp, (ID2D1Layer *)&proxy);
                            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                            CHECK(hr == E_INVALIDARG && proxy.qi_calls == 0 && get_refcount(layer) == lr0,
                                  "Layer proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(layer), lr0);
                            REL(layer);
                        }

                        /* GradientStops */
                        D2D1_GRADIENT_STOP stops[2] = { { 0.0f, { 1, 0, 0, 1 } }, { 1.0f, { 0, 0, 1, 1 } } };
                        ID2D1GradientStopCollection *gsc = NULL;
                        hr = rt->lpVtbl->CreateGradientStopCollection(rt, stops, 2, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &gsc);
                        CHECK(hr == S_OK && gsc != NULL, "CreateGradientStopCollection hr=%#lx", (unsigned long)hr);
                        if (gsc) {
                            ULONG gr0 = get_refcount(gsc);
                            init_hostile(&forged, NULL);
                            init_hostile(&proxy, gsc);
                            D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES lgp = { { 0, 0 }, { 10, 10 } };
                            ID2D1LinearGradientBrush *lgb = NULL;
                            hr = rt->lpVtbl->CreateLinearGradientBrush(rt, &lgp, NULL, (ID2D1GradientStopCollection *)&forged, &lgb);
                            CHECK(hr == E_INVALIDARG && !lgb && forged.qi_calls == 0, "GradientStops forged hr=%#lx qi=%ld", (unsigned long)hr, forged.qi_calls);
                            hr = rt->lpVtbl->CreateLinearGradientBrush(rt, &lgp, NULL, (ID2D1GradientStopCollection *)&proxy, &lgb);
                            CHECK(hr == E_INVALIDARG && !lgb && proxy.qi_calls == 0 && get_refcount(gsc) == gr0,
                                  "GradientStops proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(gsc), gr0);
                            REL(gsc);
                        }

                        /* Effect */
                        ID2D1Effect *fx = NULL;
                        hr = ID2D1DeviceContext_CreateEffect(dc, &CLSID_D2D1Flood, &fx);
                        CHECK(hr == S_OK && fx != NULL, "CreateEffect Flood hr=%#lx", (unsigned long)hr);
                        if (fx) {
                            ULONG fxr0 = get_refcount(fx);
                            init_hostile(&forged, NULL);
                            init_hostile(&proxy, fx);
                            UINT32 cnt = 0;
                            hr = ID2D1DeviceContext_GetEffectInvalidRectangleCount(dc, (ID2D1Effect *)&forged, &cnt);
                            CHECK(hr == E_INVALIDARG && forged.qi_calls == 0, "Effect forged hr=%#lx qi=%ld", (unsigned long)hr, forged.qi_calls);
                            hr = ID2D1DeviceContext_GetEffectInvalidRectangleCount(dc, (ID2D1Effect *)&proxy, &cnt);
                            CHECK(hr == E_INVALIDARG && proxy.qi_calls == 0 && get_refcount(fx) == fxr0,
                                  "Effect proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(fx), fxr0);

                            /* Also check Effect output image proxy */
                            ID2D1Image *fx_out = NULL;
                            ((pEffectGetOutput)(*(void ***)fx)[18])(fx, &fx_out);
                            if (fx_out) {
                                ULONG fxo0 = get_refcount(fx_out);
                                init_hostile(&proxy, fx_out);
                                D2D1_RECT_F lb = { 0 };
                                hr = ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)&proxy, &lb);
                                CHECK(hr == E_INVALIDARG && proxy.qi_calls == 0 && get_refcount(fx_out) == fxo0,
                                      "Effect output proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(fx_out), fxo0);
                                REL(fx_out);
                            }
                            REL(fx);
                        }

                        /* CommandList */
                        ID2D1CommandList *cl = NULL;
                        hr = ID2D1DeviceContext_CreateCommandList(dc, &cl);
                        CHECK(hr == S_OK && cl != NULL, "CreateCommandList hr=%#lx", (unsigned long)hr);
                        if (cl) {
                            ((pCmdListClose)(*(void ***)cl)[5])(cl);
                            ULONG clr0 = get_refcount(cl);
                            init_hostile(&forged, NULL);
                            init_hostile(&proxy, cl);
                            D2D1_RECT_F lb = { 0 };
                            hr = ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)&forged, &lb);
                            CHECK(hr == E_INVALIDARG && forged.qi_calls == 0, "CommandList forged hr=%#lx qi=%ld", (unsigned long)hr, forged.qi_calls);
                            hr = ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)&proxy, &lb);
                            CHECK(hr == E_INVALIDARG && proxy.qi_calls == 0 && get_refcount(cl) == clr0,
                                  "CommandList proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(cl), clr0);
                            REL(cl);
                        }

                        /* SVG DOM (SvgDoc, SvgElem, SvgAttr): forged, non-AddRef proxy, and AddRef-then-Release proxy */
                        void *dc5 = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext5_local, &dc5)) && dc5) {
                            void *svg_doc = NULL;
                            D2D1_SIZE_F vp = { 16.0f, 16.0f };
                            hr = ((pCreateSvgDoc)(*(void ***)dc5)[DC6_BASE_SLOT + 23])(dc5, NULL, vp, &svg_doc);
                            CHECK(hr == S_OK && svg_doc != NULL, "CreateSvgDocument hr=%#lx", (unsigned long)hr);
                            if (svg_doc) {
                                void *svg_root = NULL;
                                ((pSvgGetRoot)(*(void ***)svg_doc)[7])(svg_doc, &svg_root);
                                void *svg_paint = NULL;
                                hr = ((pSvgCreatePaint)(*(void ***)svg_doc)[11])(svg_doc, 1, &red, NULL, &svg_paint);
                                CHECK(svg_root != NULL && hr == S_OK && svg_paint != NULL, "SVG root/paint hr=%#lx", (unsigned long)hr);
                                if (svg_root && svg_paint) {
                                    ULONG dr0 = get_refcount(svg_doc), rr0 = get_refcount(svg_root), pr0 = get_refcount(svg_paint);
                                    init_hostile(&forged, NULL);
                                    init_hostile(&proxy, svg_root);
                                    RelAfterQiCom raq_el = { g_rel_after_qi_vtbl, (IUnknown *)svg_root, 0 };
                                    hr = ((pSvgSetRoot)(*(void ***)svg_doc)[6])(svg_doc, &forged);
                                    CHECK(FAILED(hr), "SVG SetRoot forged hr=%#lx", (unsigned long)hr);
                                    hr = ((pSvgSetRoot)(*(void ***)svg_doc)[6])(svg_doc, &proxy);
                                    CHECK(FAILED(hr) && get_refcount(svg_root) == rr0,
                                          "SVG SetRoot non-AddRef proxy hr=%#lx refs=%lu/%lu", (unsigned long)hr, get_refcount(svg_root), rr0);
                                    hr = ((pSvgSetRoot)(*(void ***)svg_doc)[6])(svg_doc, &raq_el);
                                    CHECK(FAILED(hr) && raq_el.qi_calls >= 1 && get_refcount(svg_root) == rr0,
                                          "SVG SetRoot AddRef-then-Release hr=%#lx refs=%lu/%lu", (unsigned long)hr, get_refcount(svg_root), rr0);
                                    hr = ((pSvgInsert)(*(void ***)svg_root)[14])(svg_root, &proxy, NULL);
                                    CHECK(FAILED(hr) && get_refcount(svg_root) == rr0,
                                          "SVG InsertChildBefore proxy hr=%#lx refs=%lu/%lu", (unsigned long)hr, get_refcount(svg_root), rr0);

                                    init_hostile(&proxy, svg_paint);
                                    RelAfterQiCom raq_at = { g_rel_after_qi_vtbl, (IUnknown *)svg_paint, 0 };
                                    hr = ((pSvgSetAttrObj)(*(void ***)svg_root)[27])(svg_root, L"fill", &forged);
                                    CHECK(FAILED(hr), "SVG SetAttribute forged hr=%#lx", (unsigned long)hr);
                                    hr = ((pSvgSetAttrObj)(*(void ***)svg_root)[27])(svg_root, L"fill", &proxy);
                                    CHECK(FAILED(hr) && get_refcount(svg_paint) == pr0,
                                          "SVG SetAttribute non-AddRef proxy hr=%#lx refs=%lu/%lu", (unsigned long)hr, get_refcount(svg_paint), pr0);
                                    hr = ((pSvgSetAttrObj)(*(void ***)svg_root)[27])(svg_root, L"fill", &raq_at);
                                    CHECK(FAILED(hr) && raq_at.qi_calls >= 1 && get_refcount(svg_paint) == pr0,
                                          "SVG SetAttribute AddRef-then-Release hr=%#lx refs=%lu/%lu", (unsigned long)hr, get_refcount(svg_paint), pr0);

                                    init_hostile(&proxy, svg_doc);
                                    ID2D1RenderTarget_BeginDraw(rt);
                                    ((pDrawSvgDoc)(*(void ***)dc5)[DC6_BASE_SLOT + 24])(dc5, &proxy);
                                    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                                    CHECK(FAILED(hr) && proxy.qi_calls == 0 && get_refcount(svg_doc) == dr0,
                                          "DrawSvgDocument proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(svg_doc), dr0);
                                }
                                REL(svg_paint);
                                REL(svg_root);
                                REL(svg_doc);
                            }
                            REL(dc5);
                        }

                        ID2D1DeviceContext_SetTarget(dc, NULL);
                        REL(src_bmp);
                        REL(tgt_bmp);
                        REL(dc);
                    }
                    REL(d2d_dev);
                }

                /* Multi-threaded factory: delegating brush QI must run OFF FLock (no deadlock with ID2D1Multithread::Enter) */
                ID2D1Factory1 *mt_fac = NULL;
                hr = fn_fac(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&mt_fac);
                CHECK(hr == S_OK && mt_fac != NULL, "D2D1CreateFactory(MULTI_THREADED) hr=%#lx", (unsigned long)hr);
                if (mt_fac) {
                    void *mt_if = NULL;
                    ID2D1Device *mt_dev = NULL;
                    ID2D1DeviceContext *mt_dc = NULL;
                    IUnknown_QueryInterface((IUnknown *)mt_fac, &IID_ID2D1Multithread_local, &mt_if);
                    if (mt_if && SUCCEEDED(ID2D1Factory1_CreateDevice(mt_fac, dxgi_dev, &mt_dev)) && mt_dev &&
                        SUCCEEDED(ID2D1Device_CreateDeviceContext(mt_dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &mt_dc)) && mt_dc) {
                        ID2D1RenderTarget *mt_rt = (ID2D1RenderTarget *)mt_dc;
                        D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, D2D1_BITMAP_OPTIONS_TARGET, NULL };
                        D2D1_SIZE_U bsz = { 16, 16 };
                        ID2D1Bitmap1 *mt_tgt = NULL;
                        ID2D1SolidColorBrush *mt_b = NULL;
                        D2D1_COLOR_F green = { 0, 1, 0, 1 };
                        if (SUCCEEDED(mt_dc->lpVtbl->CreateBitmap(mt_dc, bsz, NULL, 0, &bp, &mt_tgt)) && mt_tgt &&
                            SUCCEEDED(mt_rt->lpVtbl->CreateSolidColorBrush(mt_rt, &green, NULL, &mt_b)) && mt_b) {
                            ID2D1DeviceContext_SetTarget(mt_dc, (ID2D1Image *)mt_tgt);
                            ULONG mbr0 = get_refcount(mt_b);
                            MtReentrantCom mtr = { g_mt_reentrant_vtbl, (IUnknown *)mt_b, mt_if, 0, 0 };
                            ID2D1RenderTarget_BeginDraw(mt_rt);
                            ID2D1RenderTarget_FillRectangle(mt_rt, &rc, (ID2D1Brush *)&mtr);
                            hr = ID2D1RenderTarget_EndDraw(mt_rt, NULL, NULL);
                            CHECK(hr == S_OK && mtr.qi_calls >= 1 && mtr.worker_ok == 1 && get_refcount(mt_b) == mbr0,
                                  "MT factory brush QI off-lock hr=%#lx qi=%ld worker=%d refs=%lu/%lu",
                                  (unsigned long)hr, mtr.qi_calls, mtr.worker_ok, get_refcount(mt_b), mbr0);
                            ID2D1DeviceContext_SetTarget(mt_dc, NULL);
                        }
                        REL(mt_b);
                        REL(mt_tgt);
                    }
                    REL(mt_dc);
                    REL(mt_dev);
                    REL(mt_if);
                    REL(mt_fac);
                }

                REL(dxgi_dev);
            }
            REL(d3d_ctx);
            REL(d3d_dev);
        }
        } /* !nogpu */
        REL(rect_g);
    }
    REL(fac);
}

/* ---------------- 2. DirectDraw hostile-vptr & hostile-proxy tests ---------------- */
typedef struct ForgedDD {
    void *vptr;
    void *field1;
    DWORD field2;
    DWORD magic;
    unsigned char pad[128];
} ForgedDD;

static void test_ddraw_hostile_casts(void *unmapped)
{
    HMODULE dd_mod = LoadLibraryA("ddraw.dll");
    CHECK(dd_mod != NULL, "load ddraw.dll");
    if (!dd_mod) return;

    typedef HRESULT (WINAPI *pDirectDrawCreateEx)(GUID *, void **, REFIID, IUnknown *);
    pDirectDrawCreateEx fn_ddex = (pDirectDrawCreateEx)(void *)GetProcAddress(dd_mod, "DirectDrawCreateEx");
    CHECK(fn_ddex != NULL, "DirectDrawCreateEx export");
    if (!fn_ddex) return;

    HWND w = CreateWindowExA(0, "STATIC", "dd1436", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, GetModuleHandleA(NULL), NULL);
    IDirectDraw7 *dd7 = NULL;
    HRESULT hr = fn_ddex(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd7 != NULL, "DirectDrawCreateEx hr=%#lx", (unsigned long)hr);
    if (!dd7) { if (w) DestroyWindow(w); return; }

    hr = IDirectDraw7_SetCooperativeLevel(dd7, w, DDSCL_NORMAL);
    CHECK(hr == DD_OK, "SetCooperativeLevel hr=%#lx", (unsigned long)hr);

    /* Create 8-bit paletted surface + 32-bit surface + palette + clipper */
    DDSURFACEDESC2 sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    sd.dwWidth = 16; sd.dwHeight = 16;
    sd.ddpfPixelFormat.dwSize = sizeof(sd.ddpfPixelFormat);
    sd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED8;
    sd.ddpfPixelFormat.dwRGBBitCount = 8;

    IDirectDrawSurface7 *surf = NULL;
    hr = IDirectDraw7_CreateSurface(dd7, &sd, &surf, NULL);
    CHECK(hr == DD_OK && surf != NULL, "CreateSurface 8bpp hr=%#lx", (unsigned long)hr);

    PALETTEENTRY pe[256];
    memset(pe, 0, sizeof(pe));
    IDirectDrawPalette *pal = NULL;
    hr = IDirectDraw7_CreatePalette(dd7, DDPCAPS_8BIT | DDPCAPS_ALLOW256, pe, &pal, NULL);
    CHECK(hr == DD_OK && pal != NULL, "CreatePalette hr=%#lx", (unsigned long)hr);

    IDirectDrawClipper *clip = NULL;
    hr = IDirectDraw7_CreateClipper(dd7, 0, &clip, NULL);
    CHECK(hr == DD_OK && clip != NULL, "CreateClipper hr=%#lx", (unsigned long)hr);

    if (surf) {
        ULONG sr0 = get_refcount(surf);

        /* 2a. Forged Surface struct copying the exact real vptr with bogus internal pointer */
        ForgedDD fsurf;
        memset(&fsurf, 0, sizeof(fsurf));
        fsurf.vptr = *(void **)surf;
        fsurf.field1 = (void *)(uintptr_t)0x41414141;

        HostileCom proxy;
        init_hostile(&proxy, surf);

        hr = IDirectDrawSurface7_Blt(surf, NULL, (IDirectDrawSurface7 *)&fsurf, NULL, DDBLT_WAIT, NULL);
        CHECK(hr == DDERR_INVALIDPARAMS && get_refcount(surf) == sr0, "DDraw Blt forged vptr hr=%#lx", (unsigned long)hr);
        hr = IDirectDrawSurface7_Blt(surf, NULL, (IDirectDrawSurface7 *)&proxy, NULL, DDBLT_WAIT, NULL);
        CHECK(hr == DDERR_INVALIDPARAMS && proxy.qi_calls == 0 && get_refcount(surf) == sr0,
              "DDraw Blt proxy hr=%#lx qi=%ld", (unsigned long)hr, proxy.qi_calls);
        hr = IDirectDrawSurface7_Blt(surf, NULL, (IDirectDrawSurface7 *)unmapped, NULL, DDBLT_WAIT, NULL);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw Blt unmapped hr=%#lx", (unsigned long)hr);

        hr = IDirectDrawSurface7_BltFast(surf, 0, 0, (IDirectDrawSurface7 *)&fsurf, NULL, DDBLTFAST_WAIT);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw BltFast forged vptr hr=%#lx", (unsigned long)hr);
        hr = IDirectDrawSurface7_BltFast(surf, 0, 0, (IDirectDrawSurface7 *)unmapped, NULL, DDBLTFAST_WAIT);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw BltFast unmapped hr=%#lx", (unsigned long)hr);

        hr = IDirectDrawSurface7_AddAttachedSurface(surf, (IDirectDrawSurface7 *)&fsurf);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw AddAttachedSurface forged vptr hr=%#lx", (unsigned long)hr);
        hr = IDirectDrawSurface7_DeleteAttachedSurface(surf, 0, (IDirectDrawSurface7 *)&fsurf);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw DeleteAttachedSurface forged vptr hr=%#lx", (unsigned long)hr);

        IDirectDrawSurface7 *dup = NULL;
        hr = IDirectDraw7_DuplicateSurface(dd7, (IDirectDrawSurface7 *)&fsurf, &dup);
        CHECK(hr == DDERR_INVALIDPARAMS && !dup, "DDraw DuplicateSurface forged vptr hr=%#lx", (unsigned long)hr);

        /* 2b. Forged Palette struct copying the exact real vptr */
        if (pal) {
            ULONG pr0 = get_refcount(pal);
            ForgedDD fpal;
            memset(&fpal, 0, sizeof(fpal));
            fpal.vptr = *(void **)pal;
            init_hostile(&proxy, pal);

            hr = IDirectDrawSurface7_SetPalette(surf, (IDirectDrawPalette *)&fpal);
            CHECK(hr == DDERR_INVALIDPARAMS && get_refcount(pal) == pr0, "DDraw SetPalette forged vptr hr=%#lx", (unsigned long)hr);
            hr = IDirectDrawSurface7_SetPalette(surf, (IDirectDrawPalette *)&proxy);
            CHECK(hr == DDERR_INVALIDPARAMS && proxy.qi_calls == 0 && get_refcount(pal) == pr0,
                  "DDraw SetPalette proxy hr=%#lx qi=%ld", (unsigned long)hr, proxy.qi_calls);
            hr = IDirectDrawSurface7_SetPalette(surf, (IDirectDrawPalette *)unmapped);
            CHECK(hr == DDERR_INVALIDPARAMS, "DDraw SetPalette unmapped hr=%#lx", (unsigned long)hr);
        }

        /* 2c. Forged Clipper struct copying the exact real vptr AND magic 0x434C4950 */
        if (clip) {
            ULONG cr0 = get_refcount(clip);
            ForgedDD fclip;
            memset(&fclip, 0, sizeof(fclip));
            fclip.vptr = *(void **)clip;
            /* Fill magic bytes across possible struct offsets (both 32-bit and 64-bit layouts) */
            fclip.field1 = (void *)(uintptr_t)0x434C4950;
            fclip.field2 = 0x434C4950u;
            fclip.magic = 0x434C4950u;
            init_hostile(&proxy, clip);

            hr = IDirectDrawSurface7_SetClipper(surf, (IDirectDrawClipper *)&fclip);
            CHECK(hr == DDERR_INVALIDPARAMS && get_refcount(clip) == cr0, "DDraw SetClipper forged vptr hr=%#lx", (unsigned long)hr);
            hr = IDirectDrawSurface7_SetClipper(surf, (IDirectDrawClipper *)&proxy);
            CHECK(hr == DDERR_INVALIDPARAMS && proxy.qi_calls == 0 && get_refcount(clip) == cr0,
                  "DDraw SetClipper proxy hr=%#lx qi=%ld", (unsigned long)hr, proxy.qi_calls);
            hr = IDirectDrawSurface7_SetClipper(surf, (IDirectDrawClipper *)unmapped);
            CHECK(hr == DDERR_INVALIDPARAMS, "DDraw SetClipper unmapped hr=%#lx", (unsigned long)hr);

            /* Direct method call on forged clipper struct must also fail cleanly via live-set check */
            HWND ch = (HWND)(uintptr_t)0xdead;
            hr = IDirectDrawClipper_GetHWnd((IDirectDrawClipper *)&fclip, &ch);
            CHECK(hr == DDERR_INVALIDPARAMS, "DDraw Clipper::GetHWnd on forged struct hr=%#lx", (unsigned long)hr);

            /* Overwritten lpVtbl parity: AddRef succeeds (2), Release returns 0 without decrementing, restore -> Release 1 */
            void *orig_vtbl = *(void **)clip;
            typedef ULONG (WINAPI *pAddRef)(void *);
            typedef ULONG (WINAPI *pRelease)(void *);
            pAddRef clip_ar = (pAddRef)((void **)orig_vtbl)[1];
            pRelease clip_rl = (pRelease)((void **)orig_vtbl)[2];
            *(void **)clip = (void *)(uintptr_t)0xdeadbeef;
            ULONG ar_r = clip_ar(clip);
            ULONG rl_bad = clip_rl(clip);
            *(void **)clip = orig_vtbl;
            ULONG rl_ok = IDirectDrawClipper_Release(clip);
            CHECK(ar_r == cr0 + 1 && rl_bad == 0 && rl_ok == cr0,
                  "DDraw Clipper overwritten vtbl parity ar=%lu rl_bad=%lu rl_ok=%lu want=%lu",
                  ar_r, rl_bad, rl_ok, cr0);
        }

        /* 2c2. Unprobed guest pointers under Guard g must return DDERR_INVALIDPARAMS, never fatal host fault */
        hr = IDirectDrawSurface7_GetCaps(surf, (DDSCAPS2 *)unmapped);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw Surf::GetCaps(unmapped) hr=%#lx", (unsigned long)hr);
        hr = IDirectDrawSurface7_GetClipper(surf, (IDirectDrawClipper **)unmapped);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw Surf::GetClipper(unmapped) hr=%#lx", (unsigned long)hr);
        hr = IDirectDrawSurface7_GetPalette(surf, (IDirectDrawPalette **)unmapped);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw Surf::GetPalette(unmapped) hr=%#lx", (unsigned long)hr);
        hr = IDirectDrawSurface7_GetUniquenessValue(surf, (LPDWORD)unmapped);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw Surf::GetUniquenessValue(unmapped) hr=%#lx", (unsigned long)hr);
        if (pal) {
            hr = IDirectDrawPalette_GetCaps(pal, (LPDWORD)unmapped);
            CHECK(hr == DDERR_INVALIDPARAMS, "DDraw Pal::GetCaps(unmapped) hr=%#lx", (unsigned long)hr);
        }
        DDSCAPS2 vm_caps = { DDSCAPS_VIDEOMEMORY, 0, 0, { 0 } };
        DWORD vm_tot = 0, vm_free = 0;
        hr = IDirectDraw7_GetAvailableVidMem(dd7, (DDSCAPS2 *)unmapped, &vm_tot, &vm_free);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw7::GetAvailableVidMem(unmapped caps) hr=%#lx", (unsigned long)hr);
        hr = IDirectDraw7_GetAvailableVidMem(dd7, &vm_caps, (LPDWORD)unmapped, &vm_free);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw7::GetAvailableVidMem(unmapped total) hr=%#lx", (unsigned long)hr);
        hr = IDirectDraw7_GetAvailableVidMem(dd7, &vm_caps, &vm_tot, (LPDWORD)unmapped);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw7::GetAvailableVidMem(unmapped free) hr=%#lx", (unsigned long)hr);
    }

    /* 2d. IDirect3DTexture::Load (via d3dim!Direct3DCreateTexture) hostile vptr + unmapped ptr
     *     (previously tex_surface didn't even check tt_mem_readable!) + DDInternalLock/Unlock. */
    HMODULE d3dim = LoadLibraryA("d3dim.dll");
    typedef HRESULT (WINAPI *pDirect3DCreateTexture)(void *, void *, void **, void *);
    pDirect3DCreateTexture fn_mktex = d3dim ? (pDirect3DCreateTexture)(void *)GetProcAddress(d3dim, "Direct3DCreateTexture") : NULL;
    CHECK(fn_mktex != NULL, "d3dim!Direct3DCreateTexture export");
    if (fn_mktex && surf) {
        ForgedDD fsurf2;
        memset(&fsurf2, 0, sizeof(fsurf2));
        fsurf2.vptr = *(void **)surf;
        void *bad_tex = (void *)(uintptr_t)0xdead;
        hr = fn_mktex(NULL, &fsurf2, &bad_tex, NULL);
        CHECK(hr == DDERR_INVALIDPARAMS && !bad_tex, "Direct3DCreateTexture forged surf hr=%#lx", (unsigned long)hr);

        void *tex1 = NULL;
        hr = fn_mktex(NULL, surf, &tex1, NULL);
        CHECK(hr == DD_OK && tex1 != NULL, "Direct3DCreateTexture real surf hr=%#lx", (unsigned long)hr);
        if (tex1) {
            ForgedDD ftex;
            memset(&ftex, 0, sizeof(ftex));
            ftex.vptr = *(void **)tex1;
            ftex.field1 = (void *)(uintptr_t)0x42424242;
            pTex2Load fn_load = (pTex2Load)(*(void ***)tex1)[6]; /* ITex1::Load */
            hr = fn_load(tex1, &ftex);
            CHECK(hr == DDERR_INVALIDPARAMS, "Tex1::Load forged vptr hr=%#lx", (unsigned long)hr);
            hr = fn_load(tex1, unmapped);
            CHECK(hr == DDERR_INVALIDPARAMS, "Tex1::Load unmapped ptr hr=%#lx", (unsigned long)hr);
            REL(tex1);
        }
    }
    typedef HRESULT (WINAPI *pDDInternalLock)(void *, void **);
    typedef HRESULT (WINAPI *pDDInternalUnlock)(void *);
    pDDInternalLock fn_lock = (pDDInternalLock)(void *)GetProcAddress(dd_mod, "DDInternalLock");
    pDDInternalUnlock fn_unlock = (pDDInternalUnlock)(void *)GetProcAddress(dd_mod, "DDInternalUnlock");
    if (fn_lock && fn_unlock && surf) {
        ForgedDD fsurf3;
        memset(&fsurf3, 0, sizeof(fsurf3));
        fsurf3.vptr = *(void **)surf;
        void *bits = (void *)(uintptr_t)0xdead;
        hr = fn_lock(&fsurf3, &bits);
        CHECK(hr == DDERR_INVALIDPARAMS && !bits, "DDInternalLock forged vptr hr=%#lx", (unsigned long)hr);
        hr = fn_unlock(&fsurf3);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDInternalUnlock forged vptr hr=%#lx", (unsigned long)hr);
    }

    REL(clip);
    REL(pal);
    REL(surf);
    REL(dd7);
    if (w) DestroyWindow(w);
}

int main(int argc, char **argv)
{
    int nogpu = (argc >= 2 && strcmp(argv[1], "nogpu") == 0);
    init_hostile_vtbl();
    void *unmapped = alloc_unmapped();
    test_d2d1_hostile_qi(unmapped, nogpu);
    test_ddraw_hostile_casts(unmapped);

    printf("hostile_qi_d2d_ddraw_1436: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("HOSTILE_QI_D2D_DDRAW_1436 OK\n");
    return g_fail ? 1 : 0;
}
