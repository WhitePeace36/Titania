/*
 * Regression tests for Hunt-9 Wave 2 Batch 2B (D2D1):
 *   - H9G-3:  FLock held across unprobed guest derefs & guest COM callbacks
 *             (CreateDevice1, Set/GetTextRenderingParams, ImageSource::EnsureCached,
 *             GdiTearOff GetDC/ReleaseDC, RTFront/ContextFront methods).
 *   - H9G-6:  Guest-sized throwing STL allocations returning E_OUTOFMEMORY cleanly
 *             (ColorContext, GdiMetafile, Ink/SpriteBatch, EffectContext, SVG).
 *   - H9G-7:  Mesh & PathGeometry concurrent MT Open/Add/Close/FillMesh data races
 *             + unprobed pointers + CreateGeometryGroup cap/probe.
 *   - H9G-13: Missing tt::AppCall, 3-slot fake COM vtables on SVG/Ink/WIC,
 *             NULL geometry getters, BindDC int64 overflow & probe, EffectContext probes.
 *   - H9G-14: Effect::SetInput accepting valid delegating COM ID2D1Image wrappers off FLock
 *             on MT factory (while rejecting hostile/forged proxies).
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <d3d11.h>
#include <dxgi.h>
#include <dwrite.h>
#include <wincodec.h>
#include <limits.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)
#define SLOT(o, i) ((*(void ***)(o))[i])
#define BAD_PTR ((void *)(ULONG_PTR)0x10)
#define D2DERR_WRONG_STATE_VAL ((HRESULT)0x88990001u)

DEFINE_GUID(IID_ID2D1Multithread_L, 0x31e6e7bc, 0xe0ff, 0x4d46, 0x8c, 0x64, 0xa0, 0xa8, 0xc4, 0x1c, 0x15, 0xd3);
DEFINE_GUID(IID_ID2D1Factory2_L,    0x94f81a73, 0x9212, 0x4376, 0x9c, 0x58, 0xb1, 0x6a, 0x3a, 0x0d, 0x39, 0x92);
DEFINE_GUID(IID_ID2D1DeviceContext3_L, 0x235a7496, 0x8351, 0x414c, 0xbc, 0xd4, 0x66, 0x72, 0xab, 0x2d, 0x8e, 0x00);
DEFINE_GUID(IID_ID2D1DeviceContext5_L, 0x7836d248, 0x68cc, 0x4df6, 0xb9, 0xe8, 0xde, 0x99, 0x1b, 0xf6, 0x2e, 0xb7);
DEFINE_GUID(IID_ID2D1DeviceContext6_L, 0x985f7e37, 0x4ed0, 0x4a19, 0x98, 0xa3, 0x15, 0xb0, 0xed, 0xfd, 0xe3, 0x06);
DEFINE_GUID(IID_ID2D1Image_L,       0x65019f75, 0x8da2, 0x497c, 0xb3, 0x2c, 0xdf, 0xa3, 0x4e, 0x48, 0xed, 0xe6);
DEFINE_GUID(IID_ID2D1GdiInteropRT_L, 0xe0db51c3, 0x6f77, 0x4bae, 0xb3, 0xd5, 0xe4, 0x75, 0x09, 0xb3, 0x58, 0x38);
DEFINE_GUID(CLSID_D2D12DAffine_L,   0x6aa97485, 0x6354, 0x4cfc, 0x90, 0x8c, 0xe4, 0xa7, 0x4f, 0x62, 0xc9, 0x6c);
DEFINE_GUID(CLSID_TestEff_L,        0x99887766, 0x5544, 0x3322, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88);
DEFINE_GUID(IID_ID2D1EffectImpl_L,  0xa248fd3f, 0x3e6c, 0x4e63, 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9);

static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK binddc_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ID2D1Multithread helper */
typedef void (WINAPI *pMtEnter)(void *);
typedef void (WINAPI *pMtLeave)(void *);
static DWORD WINAPI mt_probe_worker(LPVOID arg)
{
    void *mt = arg;
    ((pMtEnter)SLOT(mt, 4))(mt);
    ((pMtLeave)SLOT(mt, 5))(mt);
    return 1;
}
static int check_mt_unlocked(void *mt)
{
    HANDLE th = CreateThread(NULL, 0, mt_probe_worker, mt, 0, NULL);
    if (!th) return 0;
    DWORD w = WaitForSingleObject(th, 1500);
    DWORD code = 0;
    if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &code);
    else TerminateThread(th, 0);
    CloseHandle(th);
    return w == WAIT_OBJECT_0 && code == 1;
}

static ULONG get_refcount(void *unk)
{
    IUnknown_AddRef((IUnknown *)unk);
    return IUnknown_Release((IUnknown *)unk);
}

/* =========================================================================
 * Shared D3D11 + D2D1 MT helpers
 * ========================================================================= */
static HRESULT make_d3d_dxgi(ID3D11Device **out_dev, ID3D11DeviceContext **out_ctx, IDXGIDevice **out_dxgi)
{
    *out_dev = NULL; *out_ctx = NULL; *out_dxgi = NULL;
    HMODULE m = LoadLibraryA("d3d11.dll");
    typedef HRESULT (WINAPI *pD3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                                 const D3D_FEATURE_LEVEL *, UINT, UINT,
                                                 ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    pD3D11CreateDevice fn = m ? (pD3D11CreateDevice)(void *)GetProcAddress(m, "D3D11CreateDevice") : NULL;
    if (!fn) return E_FAIL;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    HRESULT hr = fn(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    &fl, 1, D3D11_SDK_VERSION, out_dev, NULL, out_ctx);
    if (FAILED(hr) || !*out_dev) return hr;
    hr = IUnknown_QueryInterface((IUnknown *)*out_dev, &IID_IDXGIDevice, (void **)out_dxgi);
    return hr;
}

/* =========================================================================
 * Subtest 1: H9G-3 (FLock held across guest COM callbacks & unprobed derefs)
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *inner;
    void *mt;
    LONG qi_calls;
    int worker_ok;
} ReentrantDxgi;

static HRESULT WINAPI rdxgi_qi(ReentrantDxgi *self, REFIID iid, void **out)
{
    InterlockedIncrement(&self->qi_calls);
    self->worker_ok = check_mt_unlocked(self->mt);
    return IUnknown_QueryInterface(self->inner, iid, out);
}
static ULONG WINAPI rdxgi_addref(ReentrantDxgi *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI rdxgi_release(ReentrantDxgi *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static void *g_rdxgi_vtbl[3] = { (void *)rdxgi_qi, (void *)rdxgi_addref, (void *)rdxgi_release };

typedef struct {
    void **vtbl;
    LONG refs;
    void *mt;
    int armed;
    int addref_ok;
    int release_ok;
    ID2D1RenderTarget *clear_rt;
} ReentrantParams;

static HRESULT WINAPI rpar_qi(ReentrantParams *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = s; InterlockedIncrement(&s->refs); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rpar_addref(ReentrantParams *s)
{
    if (s->armed) s->addref_ok = check_mt_unlocked(s->mt);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI rpar_release(ReentrantParams *s)
{
    if (s->armed) s->release_ok = check_mt_unlocked(s->mt);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static FLOAT WINAPI rpar_f0(ReentrantParams *s) { (void)s; return 1.0f; }
static UINT32 WINAPI rpar_u0(ReentrantParams *s) { (void)s; return 0; }
static UINT32 WINAPI rpar_rm(ReentrantParams *s)
{
    if (s->clear_rt) {
        ID2D1RenderTarget *rt = s->clear_rt;
        s->clear_rt = NULL;
        /* Drop RT::params while draw_text_layout holds its local ComBox copy; ~ComBox must run inside FUnlock! */
        ID2D1RenderTarget_SetTextRenderingParams(rt, NULL);
    }
    return 0;
}
static void *g_rpar_vtbl[8] = {
    (void *)rpar_qi, (void *)rpar_addref, (void *)rpar_release,
    (void *)rpar_f0, (void *)rpar_f0, (void *)rpar_f0, (void *)rpar_u0, (void *)rpar_rm
};

typedef struct {
    void **vtbl;
    LONG refs;
    void *mt;
    int armed;
    int copy_ok;
    LONG copy_calls;
} ReentrantWicSrc;

static HRESULT WINAPI rwic_qi(ReentrantWicSrc *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICBitmapSource)) {
        *out = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rwic_addref(ReentrantWicSrc *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI rwic_release(ReentrantWicSrc *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI rwic_get_size(ReentrantWicSrc *s, UINT *w, UINT *h) { (void)s; *w = 4; *h = 4; return S_OK; }
static HRESULT WINAPI rwic_get_pf(ReentrantWicSrc *s, GUID *g) { (void)s; *g = GUID_WICPixelFormat32bppPBGRA; return S_OK; }
static HRESULT WINAPI rwic_get_res(ReentrantWicSrc *s, double *x, double *y) { (void)s; *x = 96; *y = 96; return S_OK; }
static HRESULT WINAPI rwic_copy_pal(ReentrantWicSrc *s, IWICPalette *p) { (void)s; (void)p; return WINCODEC_ERR_PALETTEUNAVAILABLE; }
static HRESULT WINAPI rwic_copy_px(ReentrantWicSrc *s, const WICRect *rc, UINT stride, UINT sz, BYTE *buf)
{
    (void)rc;
    InterlockedIncrement(&s->copy_calls);
    if (s->armed) s->copy_ok = check_mt_unlocked(s->mt);
    if (sz >= stride * 4) memset(buf, 0x80, stride * 4);
    return S_OK;
}
static void *g_rwic_vtbl[8] = {
    (void *)rwic_qi, (void *)rwic_addref, (void *)rwic_release,
    (void *)rwic_get_size, (void *)rwic_get_pf, (void *)rwic_get_res, (void *)rwic_copy_pal, (void *)rwic_copy_px
};

/* DC2/3/5/6 slot offsets (DC1 has 3 slots right after ID2D1DeviceContext) */
#define DC1_BASE ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)))
enum {
    SLOT_CREATE_INK = DC1_BASE + 3 + 0,
    SLOT_CREATE_INK_STYLE = DC1_BASE + 3 + 1,
    SLOT_CREATE_IMG_SRC_WIC = DC1_BASE + 3 + 3,
    SLOT_CREATE_SPRITE_BATCH = DC1_BASE + 3 + 11,
    SLOT_CREATE_SVG_DOC = DC1_BASE + 23,
    SLOT_BLEND_IMAGE = DC1_BASE + 27
};

typedef struct {
    void *img_src;
    HANDLE go_ev;
    HRESULT hr;
} EnsureArg;
static DWORD WINAPI ensure_worker(LPVOID arg)
{
    EnsureArg *a = (EnsureArg *)arg;
    WaitForSingleObject(a->go_ev, 5000);
    typedef HRESULT (WINAPI *pEnsureCached)(void *, const D2D1_RECT_U *);
    a->hr = ((pEnsureCached)SLOT(a->img_src, 6))(a->img_src, NULL);
    return 0;
}

static void test_h9g3(void)
{
    ID3D11Device *d3d_dev = NULL;
    ID3D11DeviceContext *d3d_ctx = NULL;
    IDXGIDevice *dxgi = NULL;
    HRESULT hr = make_d3d_dxgi(&d3d_dev, &d3d_ctx, &dxgi);
    CHECK(SUCCEEDED(hr) && dxgi != NULL, "H9G-3 make_d3d_dxgi hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !dxgi) { REL(dxgi); REL(d3d_ctx); REL(d3d_dev); return; }

    ID2D1Factory1 *fac = NULL;
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "H9G-3 D2D1CreateFactory MT hr=%#lx", (unsigned long)hr);
    void *mt = NULL;
    if (fac) IUnknown_QueryInterface((IUnknown *)fac, &IID_ID2D1Multithread_L, &mt);
    CHECK(mt != NULL, "H9G-3 QI ID2D1Multithread");
    if (!fac || !mt) { REL(mt); REL(fac); REL(dxgi); REL(d3d_ctx); REL(d3d_dev); return; }

    /* 1a. Re-entrant Factory::CreateDevice1 must NOT hold FLock during d3d::qi */
    ReentrantDxgi rdx = { g_rdxgi_vtbl, 1, (IUnknown *)dxgi, mt, 0, 0 };
    ID2D1Device *dev = NULL;
    hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)&rdx, &dev);
    CHECK(hr == S_OK && dev != NULL && rdx.qi_calls >= 1 && rdx.worker_ok == 1,
          "H9G-3 CreateDevice1 off-FLock hr=%#lx qi=%ld worker=%d", (unsigned long)hr, rdx.qi_calls, rdx.worker_ok);
    if (!dev) { REL(mt); REL(fac); REL(dxgi); REL(d3d_ctx); REL(d3d_dev); return; }

    ID2D1DeviceContext *dc = NULL;
    hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(hr == S_OK && dc != NULL, "H9G-3 CreateDeviceContext hr=%#lx", (unsigned long)hr);
    if (!dc) { REL(dev); REL(mt); REL(fac); REL(dxgi); REL(d3d_ctx); REL(d3d_dev); return; }

    ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dc;
    D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96,
                                   D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_GDI_COMPATIBLE, NULL };
    D2D1_SIZE_U bsz = { 16, 16 };
    ID2D1Bitmap1 *tgt = NULL;
    hr = dc->lpVtbl->CreateBitmap(dc, bsz, NULL, 0, &bp, &tgt);
    CHECK(hr == S_OK && tgt != NULL, "H9G-3 CreateBitmap target hr=%#lx", (unsigned long)hr);
    if (tgt) ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt);

    /* 1b. SetTextRenderingParams & GetTextRenderingParams must invoke AddRef/Release OFF FLock */
    ReentrantParams rpar = { g_rpar_vtbl, 1, mt, 1, 0, 0, NULL };
    ID2D1RenderTarget_SetTextRenderingParams(rt, (IDWriteRenderingParams *)&rpar);
    CHECK(rpar.addref_ok == 1, "H9G-3 SetTextRenderingParams AddRef off-FLock ok=%d", rpar.addref_ok);
    rpar.addref_ok = 0;
    IDWriteRenderingParams *got_par = NULL;
    ID2D1RenderTarget_GetTextRenderingParams(rt, &got_par);
    CHECK(got_par == (IDWriteRenderingParams *)&rpar && rpar.addref_ok == 1,
          "H9G-3 GetTextRenderingParams AddRef off-FLock got=%p ok=%d", (void *)got_par, rpar.addref_ok);
    rpar.armed = 0;
    if (got_par) IUnknown_Release((IUnknown *)got_par);
    rpar.armed = 1;
    ID2D1RenderTarget_SetTextRenderingParams(rt, NULL);
    CHECK(rpar.release_ok == 1 && rpar.refs == 1,
          "H9G-3 SetTextRenderingParams Release off-FLock ok=%d refs=%ld", rpar.release_ok, rpar.refs);
    ID2D1RenderTarget_GetTextRenderingParams(rt, (IDWriteRenderingParams **)BAD_PTR);

    /* 1b-2 (Finding #2): nested CommandList replay -> SetTextRenderingParams AND draw_text_layout rp.reset()
     * must drop ALL recursive FLock levels via FUnlock (zero MT deadlock). */
    {
        ID2D1CommandList *cl = NULL;
        if (SUCCEEDED(ID2D1DeviceContext_CreateCommandList(dc, &cl)) && cl && tgt) {
            ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)cl);
            rpar.armed = 0;
            ID2D1RenderTarget_BeginDraw(rt);
            ID2D1RenderTarget_SetTextRenderingParams(rt, (IDWriteRenderingParams *)&rpar);
            ID2D1RenderTarget_Clear(rt, NULL);
            ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
            typedef HRESULT (WINAPI *pClClose)(ID2D1CommandList *);
            ((pClClose)SLOT(cl, 5))(cl);
            ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt);
            ID2D1RenderTarget_SetTextRenderingParams(rt, NULL);
            rpar.addref_ok = 0; rpar.release_ok = 0; rpar.armed = 1;
            ID2D1RenderTarget_BeginDraw(rt);
            ID2D1DeviceContext_DrawImage(dc, (ID2D1Image *)cl, NULL, NULL,
                                         D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
            CHECK(hr == S_OK && rpar.addref_ok == 1 && rpar.release_ok == 1,
                  "H9G-3 nested CommandList SetTextRenderingParams off-FLock hr=%#lx ar=%d rel=%d",
                  (unsigned long)hr, rpar.addref_ok, rpar.release_ok);
            rpar.armed = 0;
            REL(cl);
        }
        /* draw_text_layout: GetRenderingMode clears RT::params so local ComBox drops last ref inside draw_text_layout */
        IDWriteFactory *dw = NULL;
        IDWriteTextFormat *tf = NULL;
        IDWriteTextLayout *tl = NULL;
        if (SUCCEEDED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&dw)) && dw) {
            IDWriteFactory_CreateTextFormat(dw, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL,
                                            DWRITE_FONT_STRETCH_NORMAL, 12.0f, L"en-us", &tf);
            if (tf) IDWriteFactory_CreateTextLayout(dw, L"A", 1, tf, 32.0f, 32.0f, &tl);
        }
        D2D1_COLOR_F wcol = { 1, 1, 1, 1 };
        ID2D1SolidColorBrush *wb = NULL;
        ID2D1RenderTarget_CreateSolidColorBrush(rt, &wcol, NULL, &wb);
        if (tl && wb && tgt) {
            rpar.armed = 0; rpar.clear_rt = NULL;
            ID2D1RenderTarget_SetTextRenderingParams(rt, (IDWriteRenderingParams *)&rpar);
            rpar.release_ok = 0; rpar.armed = 1; rpar.clear_rt = rt;
            ID2D1RenderTarget_BeginDraw(rt);
            D2D1_POINT_2F orig = { 0, 0 };
            ID2D1RenderTarget_DrawTextLayout(rt, orig, tl, (ID2D1Brush *)wb, D2D1_DRAW_TEXT_OPTIONS_NONE);
            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
            CHECK(hr == S_OK && rpar.clear_rt == NULL && rpar.release_ok == 1 && rpar.refs == 1,
                  "H9G-3 draw_text_layout rp.reset() off-FLock hr=%#lx rel=%d refs=%ld",
                  (unsigned long)hr, rpar.release_ok, rpar.refs);
            rpar.armed = 0;
        }
        REL(wb); REL(tl); REL(tf); REL(dw);
    }

    /* 1c. ImageSource::EnsureCached must invoke guest IWICBitmapSource OFF FLock + concurrent double-ensure */
    void *dc3 = NULL;
    IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext3_L, &dc3);
    CHECK(dc3 != NULL, "H9G-3 QI DC3");
    if (dc3) {
        typedef HRESULT (WINAPI *pCreateImgSrc)(void *, IWICBitmapSource *, UINT32, UINT32, void **);
        typedef HRESULT (WINAPI *pEnsureCached)(void *, const D2D1_RECT_U *);
        ReentrantWicSrc rwic = { g_rwic_vtbl, 1, mt, 1, 0, 0 };
        void *img_src = NULL;
        hr = ((pCreateImgSrc)SLOT(dc3, SLOT_CREATE_IMG_SRC_WIC))(dc3, (IWICBitmapSource *)&rwic, 2 /* CACHE_ON_DEMAND */, D2D1_ALPHA_MODE_PREMULTIPLIED, &img_src);
        CHECK(hr == S_OK && img_src != NULL, "H9G-3 CreateImageSourceFromWic hr=%#lx", (unsigned long)hr);
        if (img_src) {
            hr = ((pEnsureCached)SLOT(img_src, 6))(img_src, NULL);
            CHECK(hr == S_OK && rwic.copy_calls >= 1 && rwic.copy_ok == 1,
                  "H9G-3 ImageSource::EnsureCached off-FLock hr=%#lx calls=%ld ok=%d",
                  (unsigned long)hr, rwic.copy_calls, rwic.copy_ok);
            REL(img_src);
        }
        /* Concurrent double-ensure on fresh CACHE_ON_DEMAND ImageSource */
        ReentrantWicSrc rwic2 = { g_rwic_vtbl, 1, mt, 0, 0, 0 };
        void *img_src2 = NULL;
        hr = ((pCreateImgSrc)SLOT(dc3, SLOT_CREATE_IMG_SRC_WIC))(dc3, (IWICBitmapSource *)&rwic2, 2, D2D1_ALPHA_MODE_PREMULTIPLIED, &img_src2);
        if (hr == S_OK && img_src2) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            EnsureArg a1 = { img_src2, ev, E_FAIL }, a2 = { img_src2, ev, E_FAIL };
            HANDLE t1 = CreateThread(NULL, 0, ensure_worker, &a1, 0, NULL);
            HANDLE t2 = CreateThread(NULL, 0, ensure_worker, &a2, 0, NULL);
            SetEvent(ev);
            WaitForSingleObject(t1, 5000);
            WaitForSingleObject(t2, 5000);
            CloseHandle(t1); CloseHandle(t2); CloseHandle(ev);
            CHECK(a1.hr == S_OK && a2.hr == S_OK, "H9G-3 concurrent EnsureCached hr1=%#lx hr2=%#lx",
                  (unsigned long)a1.hr, (unsigned long)a2.hr);
            REL(img_src2);
        }
        REL(dc3);
    }

    /* 1d. GdiTearOff::GetDC / ReleaseDC & RTFront/ContextFront bad guest pointers must NOT fault under FLock */
    D2D1_COLOR_F red = { 1, 0, 0, 1 };
    ID2D1SolidColorBrush *brush = NULL;
    hr = ID2D1RenderTarget_CreateSolidColorBrush(rt, &red, NULL, &brush);
    CHECK(hr == S_OK && brush != NULL, "H9G-3 CreateSolidColorBrush hr=%#lx", (unsigned long)hr);

    void *gdi_rt = NULL;
    IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1GdiInteropRT_L, &gdi_rt);
    CHECK(gdi_rt != NULL, "H9G-3 QI GdiInteropRenderTarget");
    if (gdi_rt && tgt) {
        typedef HRESULT (WINAPI *pGetDC)(void *, UINT32, HDC *);
        typedef HRESULT (WINAPI *pRelDC)(void *, const RECT *);
        ID2D1RenderTarget_BeginDraw(rt);
        hr = ((pGetDC)SLOT(gdi_rt, 3))(gdi_rt, 0, (HDC *)BAD_PTR);
        CHECK(hr == E_POINTER, "H9G-3 GetDC(BAD_PTR) hr=%#lx", (unsigned long)hr);
        HDC hdc = NULL;
        hr = ((pGetDC)SLOT(gdi_rt, 3))(gdi_rt, 0, &hdc);
        CHECK(hr == S_OK && hdc != NULL, "H9G-3 GetDC hr=%#lx", (unsigned long)hr);
        if (hdc) {
            hr = ((pRelDC)SLOT(gdi_rt, 4))(gdi_rt, (const RECT *)BAD_PTR);
            CHECK(hr == E_INVALIDARG, "H9G-3 ReleaseDC(BAD_PTR) hr=%#lx", (unsigned long)hr);
            hr = ((pRelDC)SLOT(gdi_rt, 4))(gdi_rt, NULL);
            CHECK(hr == S_OK, "H9G-3 ReleaseDC(NULL) hr=%#lx", (unsigned long)hr);
        }
        ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
        REL(gdi_rt);
    }

    ID2D1BitmapRenderTarget *compat = NULL;
    hr = ID2D1RenderTarget_CreateCompatibleRenderTarget(rt, (const D2D1_SIZE_F *)BAD_PTR, NULL, NULL, 0, &compat);
    CHECK(hr == E_INVALIDARG && !compat, "H9G-3 CreateCompatibleRT(bad size) hr=%#lx", (unsigned long)hr);
    hr = ID2D1RenderTarget_CreateCompatibleRenderTarget(rt, NULL, NULL, NULL, 0, (ID2D1BitmapRenderTarget **)BAD_PTR);
    CHECK(hr == E_POINTER, "H9G-3 CreateCompatibleRT(bad out) hr=%#lx", (unsigned long)hr);

    ID2D1RenderTarget_SetTransform(rt, (const D2D1_MATRIX_3X2_F *)BAD_PTR);
    ID2D1RenderTarget_GetTransform(rt, (D2D1_MATRIX_3X2_F *)BAD_PTR);
    ID2D1RenderTarget_GetTags(rt, (D2D1_TAG *)BAD_PTR, (D2D1_TAG *)BAD_PTR);
    ID2D1DeviceContext_GetTarget(dc, (ID2D1Image **)BAD_PTR);
    ID2D1DeviceContext_SetRenderingControls(dc, (const D2D1_RENDERING_CONTROLS *)BAD_PTR);
    ID2D1DeviceContext_GetRenderingControls(dc, (D2D1_RENDERING_CONTROLS *)BAD_PTR);

    if (brush && tgt) {
        ID2D1RenderTarget_BeginDraw(rt);
        ID2D1RenderTarget_DrawRectangle(rt, (const D2D1_RECT_F *)BAD_PTR, (ID2D1Brush *)brush, 1.0f, NULL);
        ID2D1RenderTarget_FillRectangle(rt, (const D2D1_RECT_F *)BAD_PTR, (ID2D1Brush *)brush);
        ID2D1RenderTarget_DrawRoundedRectangle(rt, (const D2D1_ROUNDED_RECT *)BAD_PTR, (ID2D1Brush *)brush, 1.0f, NULL);
        ID2D1RenderTarget_FillRoundedRectangle(rt, (const D2D1_ROUNDED_RECT *)BAD_PTR, (ID2D1Brush *)brush);
        ID2D1RenderTarget_DrawEllipse(rt, (const D2D1_ELLIPSE *)BAD_PTR, (ID2D1Brush *)brush, 1.0f, NULL);
        ID2D1RenderTarget_FillEllipse(rt, (const D2D1_ELLIPSE *)BAD_PTR, (ID2D1Brush *)brush);
        void *dc6 = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext6_L, &dc6)) && dc6) {
            typedef void (WINAPI *pBlendImage)(void *, ID2D1Image *, UINT32, const D2D1_POINT_2F *, const D2D1_RECT_F *, UINT32);
            ((pBlendImage)SLOT(dc6, SLOT_BLEND_IMAGE))(dc6, (ID2D1Image *)tgt, 0, (const D2D1_POINT_2F *)BAD_PTR, NULL, 0);
            REL(dc6);
        }
        hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "H9G-3 bad draw ptrs EndDraw hr=%#lx", (unsigned long)hr);
    }
    CHECK(check_mt_unlocked(mt) == 1, "H9G-3 FLock still unlocked after bad guest ptrs");

    ID2D1DeviceContext_SetTarget(dc, NULL);
    REL(brush); REL(tgt); REL(dc); REL(dev); REL(mt); REL(fac);
    REL(dxgi); REL(d3d_ctx); REL(d3d_dev);
}

/* =========================================================================
 * Subtest 2: H9G-6 (Fallible guest-sized allocations -> E_OUTOFMEMORY, no SIGABRT)
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    uint64_t total_given;
    uint64_t limit;
} EndlessStream;

static HRESULT WINAPI estr_qi(EndlessStream *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        *out = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI estr_addref(EndlessStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI estr_release(EndlessStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI estr_read(EndlessStream *s, void *buf, ULONG cb, ULONG *got)
{
    if (s->total_given >= s->limit) { if (got) *got = 0; return S_FALSE; }
    ULONG n = cb;
    if (s->limit - s->total_given < n) n = (ULONG)(s->limit - s->total_given);
    memset(buf, ' ', n);
    s->total_given += n;
    if (got) *got = n;
    return S_OK;
}
static HRESULT WINAPI estr_write(EndlessStream *s, const void *buf, ULONG cb, ULONG *put)
{ (void)s; (void)buf; (void)cb; (void)put; return E_NOTIMPL; }
static void *g_estr_vtbl[5] = {
    (void *)estr_qi, (void *)estr_addref, (void *)estr_release, (void *)estr_read, (void *)estr_write
};

typedef struct {
    ID2D1Factory1 *fac;
    void *dc5;
    HRESULT svg_hr;
    HRESULT mf_hr;
} SmallStackArg;

static DWORD WINAPI small_stack_stream_worker(LPVOID arg)
{
    SmallStackArg *a = (SmallStackArg *)arg;
    const char *xml = "<svg xmlns='http://www.w3.org/2000/svg'/>";
    IStream *st = NULL;
    if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &st)) && st) {
        ULONG written = 0;
        LARGE_INTEGER z = { { 0 } };
        IStream_Write(st, xml, (ULONG)strlen(xml), &written);
        IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
        typedef HRESULT (WINAPI *pCreateSvg)(void *, IStream *, D2D1_SIZE_F, void **);
        D2D1_SIZE_F vp = { 16, 16 };
        void *doc = NULL;
        a->svg_hr = ((pCreateSvg)SLOT(a->dc5, SLOT_CREATE_SVG_DOC))(a->dc5, st, vp, &doc);
        REL(doc);
        REL(st);
    }
    /* Minimal valid EMF (88-byte EMR_HEADER + 20-byte EMR_EOF = 108 bytes) */
    BYTE emf[108];
    memset(emf, 0, sizeof emf);
    *(DWORD *)(emf + 0) = 1u;          /* EMR_HEADER */
    *(DWORD *)(emf + 4) = 88u;         /* nSize */
    *(DWORD *)(emf + 40) = 0x464d4520u;/* " EMF" */
    *(DWORD *)(emf + 88) = 14u;        /* EMR_EOF */
    *(DWORD *)(emf + 92) = 20u;
    IStream *mst = NULL;
    if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &mst)) && mst) {
        ULONG written = 0;
        LARGE_INTEGER z = { { 0 } };
        IStream_Write(mst, emf, sizeof emf, &written);
        IStream_Seek(mst, z, STREAM_SEEK_SET, NULL);
        ID2D1GdiMetafile *mf = NULL;
        a->mf_hr = ID2D1Factory1_CreateGdiMetafile(a->fac, mst, &mf);
        REL(mf);
        REL(mst);
    }
    return 0;
}

static void test_h9g6(void)
{
    ID3D11Device *d3d_dev = NULL;
    ID3D11DeviceContext *d3d_ctx = NULL;
    IDXGIDevice *dxgi = NULL;
    HRESULT hr = make_d3d_dxgi(&d3d_dev, &d3d_ctx, &dxgi);
    CHECK(SUCCEEDED(hr) && dxgi != NULL, "H9G-6 make_d3d_dxgi hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !dxgi) { REL(dxgi); REL(d3d_ctx); REL(d3d_dev); return; }

    ID2D1Factory1 *fac = NULL;
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    ID2D1Device *dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    if (fac) hr = ID2D1Factory1_CreateDevice(fac, dxgi, &dev);
    if (dev) hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(fac && dev && dc, "H9G-6 setup failed");
    if (!fac || !dev || !dc) { REL(dc); REL(dev); REL(fac); REL(dxgi); REL(d3d_ctx); REL(d3d_dev); return; }

    /* 2a. ColorContext round-trip (move-adopted buffer) */
    BYTE icc[256];
    memset(icc, 0, sizeof icc);
    memcpy(icc + 36, "acsp", 4);
    ID2D1ColorContext *cc = NULL;
    hr = ID2D1DeviceContext_CreateColorContext(dc, D2D1_COLOR_SPACE_CUSTOM, icc, sizeof icc, &cc);
    CHECK(hr == S_OK && cc != NULL, "H9G-6 CreateColorContext hr=%#lx", (unsigned long)hr);
    if (cc) {
        BYTE out_icc[256];
        memset(out_icc, 0, sizeof out_icc);
        typedef UINT32 (WINAPI *pGetProfSz)(void *);
        typedef HRESULT (WINAPI *pGetProf)(void *, BYTE *, UINT32);
        CHECK(((pGetProfSz)SLOT(cc, 5))(cc) == sizeof icc, "H9G-6 GetProfileSize");
        hr = ((pGetProf)SLOT(cc, 6))(cc, out_icc, sizeof out_icc);
        CHECK(hr == S_OK && memcmp(out_icc, icc, sizeof icc) == 0, "H9G-6 GetProfile match hr=%#lx", (unsigned long)hr);
        REL(cc);
    }

    /* 2b. GdiMetafile > 64 MiB stream reads cleanly (no artificial 64 MiB cap) and rejects invalid zero EMF header */
    EndlessStream es = { g_estr_vtbl, 1, 0, (65u << 20) };
    ID2D1GdiMetafile *mf = NULL;
    hr = ID2D1Factory1_CreateGdiMetafile(fac, (IStream *)&es, &mf);
    CHECK(hr == E_INVALIDARG && !mf, "H9G-6 CreateGdiMetafile >64MiB invalid EMF hr=%#lx", (unsigned long)hr);

    /* 2c. SpriteBatch huge SetSprites on empty batch + AddSprites overflow OOM */
    void *dc3 = NULL;
    IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext3_L, &dc3);
    if (dc3) {
        typedef HRESULT (WINAPI *pCreateSB)(void *, void **);
        typedef HRESULT (WINAPI *pAddSprites)(void *, UINT32, const D2D1_RECT_F *, const D2D1_RECT_U *,
                                              const D2D1_COLOR_F *, const D2D1_MATRIX_3X2_F *,
                                              UINT32, UINT32, UINT32, UINT32);
        typedef HRESULT (WINAPI *pSetSprites)(void *, UINT32, UINT32, const D2D1_RECT_F *, const D2D1_RECT_U *,
                                              const D2D1_COLOR_F *, const D2D1_MATRIX_3X2_F *,
                                              UINT32, UINT32, UINT32, UINT32);
        void *sb = NULL;
        hr = ((pCreateSB)SLOT(dc3, SLOT_CREATE_SPRITE_BATCH))(dc3, &sb);
        CHECK(hr == S_OK && sb != NULL, "H9G-6 CreateSpriteBatch hr=%#lx", (unsigned long)hr);
        if (sb) {
            D2D1_RECT_F r = { 0, 0, 4, 4 };
            D2D1_RECT_U sr = { 0, 0, 4, 4 };
            D2D1_COLOR_F col = { 1, 1, 1, 1 };
            D2D1_MATRIX_3X2_F xf = { { { 1, 0, 0, 1, 0, 0 } } };
            /* On empty batch, SetSprites(0, 1M) must return E_INVALIDARG without huge alloc */
            hr = ((pSetSprites)SLOT(sb, 5))(sb, 0, 1u << 20, &r, &sr, &col, &xf, 0, 0, 0, 0);
            CHECK(hr == E_INVALIDARG, "H9G-6 SetSprites empty batch huge n hr=%#lx", (unsigned long)hr);
            /* AddSprites with huge count + non-zero stride exceeding readable memory must fail E_INVALIDARG without alloc */
            hr = ((pAddSprites)SLOT(sb, 4))(sb, 0xFFFFFFFFu, &r, NULL, NULL, NULL, (UINT32)sizeof r, 0, 0, 0);
            CHECK(hr == E_INVALIDARG, "H9G-6 AddSprites huge stride probe hr=%#lx", (unsigned long)hr);
            REL(sb);
        }
        REL(dc3);
    }

    /* 2d. SVG > 64 MiB whitespace stream reads cleanly (no artificial 64 MiB cap) and rejects empty/invalid XML with E_INVALIDARG + 64 KiB thread stack safety (Finding #3) */
    void *dc5 = NULL;
    IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext5_L, &dc5);
    if (dc5) {
        typedef HRESULT (WINAPI *pCreateSvg)(void *, IStream *, D2D1_SIZE_F, void **);
        EndlessStream es2 = { g_estr_vtbl, 1, 0, (65u << 20) };
        D2D1_SIZE_F vp = { 16, 16 };
        void *doc = NULL;
        hr = ((pCreateSvg)SLOT(dc5, SLOT_CREATE_SVG_DOC))(dc5, (IStream *)&es2, vp, &doc);
        CHECK(hr == E_INVALIDARG && !doc, "H9G-6 CreateSvgDocument >64MiB invalid XML hr=%#lx", (unsigned long)hr);

        /* 64 KiB stack thread: 64 KiB stack chunk would trigger STATUS_STACK_OVERFLOW */
        SmallStackArg sa = { fac, dc5, E_FAIL, E_FAIL };
        HANDLE th = CreateThread(NULL, 65536, small_stack_stream_worker, &sa, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(th != NULL, "H9G-6 CreateThread(64KiB stack)");
        if (th) {
            DWORD w = WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(w == WAIT_OBJECT_0 && sa.svg_hr == S_OK && sa.mf_hr == S_OK,
                  "H9G-6 64KiB stack stream read w=%lu svg=%#lx mf=%#lx",
                  (unsigned long)w, (unsigned long)sa.svg_hr, (unsigned long)sa.mf_hr);
        }
        REL(dc5);
    }

#ifndef _WIN64
    /* 2e. On i386, reserve VA space (0 physical RAM!) so a 72 MiB SpriteBatch::AddSprites
     * genuinely fails allocation and returns E_OUTOFMEMORY instead of aborting with SIGABRT! */
    {
        void *res[128];
        int nres = 0;
        SIZE_T chunk = 64u << 20;
        while (nres < 128 && chunk >= (8u << 20)) {
            void *p = VirtualAlloc(NULL, chunk, MEM_RESERVE, PAGE_NOACCESS);
            if (p) res[nres++] = p;
            else chunk >>= 1;
        }
        /* Keep one 8 MiB hole free for small allocations, block >= 72 MiB contiguous allocs */
        void *dc3b = NULL;
        IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext3_L, &dc3b);
        if (dc3b) {
            typedef HRESULT (WINAPI *pCreateSB)(void *, void **);
            typedef HRESULT (WINAPI *pAddSprites)(void *, UINT32, const D2D1_RECT_F *, const D2D1_RECT_U *,
                                                  const D2D1_COLOR_F *, const D2D1_MATRIX_3X2_F *,
                                                  UINT32, UINT32, UINT32, UINT32);
            void *sb = NULL;
            hr = ((pCreateSB)SLOT(dc3b, SLOT_CREATE_SPRITE_BATCH))(dc3b, &sb);
            if (hr == S_OK && sb) {
                D2D1_RECT_F r = { 0, 0, 4, 4 };
                hr = ((pAddSprites)SLOT(sb, 4))(sb, 1u << 20, &r, NULL, NULL, NULL, 0, 0, 0, 0);
                CHECK(hr == E_OUTOFMEMORY, "H9G-6 i386 real OOM AddSprites(1M) hr=%#lx", (unsigned long)hr);
                REL(sb);
            }
            REL(dc3b);
        }
        for (int i = 0; i < nres; i++) VirtualFree(res[i], 0, MEM_RELEASE);
    }
#endif

    REL(dc); REL(dev); REL(fac); REL(dxgi); REL(d3d_ctx); REL(d3d_dev);
}

/* =========================================================================
 * Subtest 3: H9G-7 (Mesh & PathGeometry concurrent MT Open/Add/Close/FillMesh)
 * ========================================================================= */
typedef struct {
    void *obj;
    HANDLE go_ev;
    LONG *ready_cnt;
    LONG *ok_cnt;
    LONG *wrong_cnt;
    int is_path;
} OpenRaceArg;

static DWORD WINAPI open_race_worker(LPVOID arg)
{
    OpenRaceArg *a = (OpenRaceArg *)arg;
    InterlockedIncrement(a->ready_cnt);
    WaitForSingleObject(a->go_ev, 5000);
    if (a->is_path) {
        ID2D1GeometrySink *sink = NULL;
        HRESULT hr = ID2D1PathGeometry_Open((ID2D1PathGeometry *)a->obj, &sink);
        if (hr == S_OK && sink) {
            InterlockedIncrement(a->ok_cnt);
            D2D1_POINT_2F p0 = { 0, 0 }, p1 = { 4, 4 };
            ID2D1GeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
            ID2D1GeometrySink_AddLine(sink, p1);
            ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
            ID2D1GeometrySink_Close(sink);
            ID2D1GeometrySink_Release(sink);
        } else if (hr == D2DERR_WRONG_STATE_VAL) {
            InterlockedIncrement(a->wrong_cnt);
        }
    } else {
        ID2D1TessellationSink *sink = NULL;
        HRESULT hr = ID2D1Mesh_Open((ID2D1Mesh *)a->obj, &sink);
        if (hr == S_OK && sink) {
            InterlockedIncrement(a->ok_cnt);
            D2D1_TRIANGLE tri[4];
            memset(tri, 0, sizeof tri);
            tri[0].point2.x = 4; tri[0].point3.y = 4;
            ID2D1TessellationSink_AddTriangles(sink, tri, 4);
            ID2D1TessellationSink_Close(sink);
            ID2D1TessellationSink_Release(sink);
        } else if (hr == D2DERR_WRONG_STATE_VAL) {
            InterlockedIncrement(a->wrong_cnt);
        }
    }
    return 0;
}

typedef struct {
    ID2D1RenderTarget *rt;
    ID2D1Mesh *mesh;
    ID2D1Brush *brush;
    volatile LONG *stop;
} FillMeshArg;

static DWORD WINAPI fill_mesh_worker(LPVOID arg)
{
    FillMeshArg *a = (FillMeshArg *)arg;
    while (!InterlockedCompareExchange((LONG *)a->stop, 0, 0)) {
        ID2D1RenderTarget_BeginDraw(a->rt);
        ID2D1RenderTarget_SetAntialiasMode(a->rt, D2D1_ANTIALIAS_MODE_ALIASED);
        ID2D1RenderTarget_FillMesh(a->rt, a->mesh, a->brush);
        ID2D1RenderTarget_EndDraw(a->rt, NULL, NULL);
    }
    return 0;
}

static void test_h9g7(void)
{
    ID3D11Device *d3d_dev = NULL;
    ID3D11DeviceContext *d3d_ctx = NULL;
    IDXGIDevice *dxgi = NULL;
    HRESULT hr = make_d3d_dxgi(&d3d_dev, &d3d_ctx, &dxgi);
    CHECK(SUCCEEDED(hr) && dxgi != NULL, "H9G-7 make_d3d_dxgi hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !dxgi) { REL(dxgi); REL(d3d_ctx); REL(d3d_dev); return; }

    ID2D1Factory1 *fac = NULL;
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    ID2D1Device *dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    if (fac) hr = ID2D1Factory1_CreateDevice(fac, dxgi, &dev);
    if (dev) hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(fac && dev && dc, "H9G-7 setup failed");
    if (!fac || !dev || !dc) { REL(dc); REL(dev); REL(fac); REL(dxgi); REL(d3d_ctx); REL(d3d_dev); return; }

    ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dc;
    D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96,
                                   D2D1_BITMAP_OPTIONS_TARGET, NULL };
    D2D1_SIZE_U bsz = { 16, 16 };
    ID2D1Bitmap1 *tgt = NULL;
    dc->lpVtbl->CreateBitmap(dc, bsz, NULL, 0, &bp, &tgt);
    if (tgt) ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt);
    D2D1_COLOR_F white = { 1, 1, 1, 1 };
    ID2D1SolidColorBrush *brush = NULL;
    ID2D1RenderTarget_CreateSolidColorBrush(rt, &white, NULL, &brush);

    /* 3a. Concurrent Mesh::Open (4 threads x 32 iterations -> strictly 1 S_OK, 3 WRONG_STATE) */
    int mesh_bad = 0;
    for (int iter = 0; iter < 32; iter++) {
        ID2D1Mesh *m = NULL;
        hr = ID2D1RenderTarget_CreateMesh(rt, &m);
        if (FAILED(hr) || !m) { mesh_bad++; break; }
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        LONG ready = 0, ok_c = 0, wrong_c = 0;
        OpenRaceArg a = { m, ev, &ready, &ok_c, &wrong_c, 0 };
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, open_race_worker, &a, 0, NULL);
        while (InterlockedCompareExchange(&ready, 0, 0) < 4) SwitchToThread();
        SetEvent(ev);
        WaitForMultipleObjects(4, th, TRUE, 5000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        CloseHandle(ev);
        if (ok_c != 1 || wrong_c != 3) mesh_bad++;
        REL(m);
    }
    CHECK(mesh_bad == 0, "H9G-7 concurrent Mesh::Open race failures=%d", mesh_bad);

    /* 3b. Concurrent PathGeometry::Open (4 threads x 32 iterations -> strictly 1 S_OK, 3 WRONG_STATE) */
    int path_bad = 0;
    for (int iter = 0; iter < 32; iter++) {
        ID2D1PathGeometry *pg = NULL;
        hr = ID2D1Factory_CreatePathGeometry((ID2D1Factory *)fac, &pg);
        if (FAILED(hr) || !pg) { path_bad++; break; }
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        LONG ready = 0, ok_c = 0, wrong_c = 0;
        OpenRaceArg a = { pg, ev, &ready, &ok_c, &wrong_c, 1 };
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, open_race_worker, &a, 0, NULL);
        while (InterlockedCompareExchange(&ready, 0, 0) < 4) SwitchToThread();
        SetEvent(ev);
        WaitForMultipleObjects(4, th, TRUE, 5000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        CloseHandle(ev);
        if (ok_c != 1 || wrong_c != 3) path_bad++;
        REL(pg);
    }
    CHECK(path_bad == 0, "H9G-7 concurrent PathGeometry::Open race failures=%d", path_bad);

    /* 3c. Concurrent Mesh AddTriangles/realloc/Close vs FillMesh */
    if (tgt && brush) {
        ID2D1Mesh *m = NULL;
        hr = ID2D1RenderTarget_CreateMesh(rt, &m);
        if (hr == S_OK && m) {
            volatile LONG stop = 0;
            FillMeshArg fa = { rt, m, (ID2D1Brush *)brush, &stop };
            HANDLE th = CreateThread(NULL, 0, fill_mesh_worker, &fa, 0, NULL);
            ID2D1TessellationSink *ms = NULL;
            if (SUCCEEDED(ID2D1Mesh_Open(m, &ms)) && ms) {
                D2D1_TRIANGLE tri[16];
                memset(tri, 0, sizeof tri);
                for (int i = 0; i < 16; i++) { tri[i].point2.x = 8; tri[i].point3.y = 8; }
                for (int k = 0; k < 32; k++) ID2D1TessellationSink_AddTriangles(ms, tri, 16);
                hr = ID2D1TessellationSink_Close(ms);
                CHECK(hr == S_OK, "H9G-7 MeshSink::Close hr=%#lx", (unsigned long)hr);
                REL(ms);
            }
            InterlockedExchange((LONG *)&stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            REL(m);
        }
    }

    /* 3d. Unprobed Mesh / MeshSink / CreateGeometryGroup pointers & caps */
    hr = ID2D1RenderTarget_CreateMesh(rt, (ID2D1Mesh **)BAD_PTR);
    CHECK(hr == E_POINTER, "H9G-7 CreateMesh(BAD_PTR) hr=%#lx", (unsigned long)hr);
    ID2D1Mesh *m2 = NULL;
    hr = ID2D1RenderTarget_CreateMesh(rt, &m2);
    if (hr == S_OK && m2) {
        hr = ID2D1Mesh_Open(m2, (ID2D1TessellationSink **)BAD_PTR);
        CHECK(hr == E_POINTER, "H9G-7 Mesh::Open(BAD_PTR) hr=%#lx", (unsigned long)hr);
        ID2D1TessellationSink *ms = NULL;
        hr = ID2D1Mesh_Open(m2, &ms);
        if (hr == S_OK && ms) {
            ID2D1TessellationSink_AddTriangles(ms, (const D2D1_TRIANGLE *)BAD_PTR, 4);
            hr = ID2D1TessellationSink_Close(ms);
            CHECK(hr == E_INVALIDARG, "H9G-7 MeshSink bad ptr -> Close hr=%#lx", (unsigned long)hr);
            REL(ms);
        }
        REL(m2);
    }
    ID2D1GeometryGroup *grp = NULL;
    hr = ID2D1Factory_CreateGeometryGroup((ID2D1Factory *)fac, D2D1_FILL_MODE_ALTERNATE, (ID2D1Geometry **)BAD_PTR, 4, &grp);
    CHECK(hr == E_INVALIDARG && !grp, "H9G-7 CreateGeometryGroup(BAD_PTR) hr=%#lx", (unsigned long)hr);
    D2D1_RECT_F rc = { 0, 0, 4, 4 };
    ID2D1RectangleGeometry *rg = NULL;
    ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)fac, &rc, &rg);
    if (rg) {
        ID2D1Geometry *arr[1] = { (ID2D1Geometry *)rg };
        hr = ID2D1Factory_CreateGeometryGroup((ID2D1Factory *)fac, D2D1_FILL_MODE_ALTERNATE, arr, 0x10000000u, &grp);
        CHECK((hr == E_OUTOFMEMORY || hr == E_INVALIDARG) && !grp, "H9G-7 CreateGeometryGroup huge n hr=%#lx", (unsigned long)hr);
        REL(rg);
    }

    ID2D1DeviceContext_SetTarget(dc, NULL);
    REL(brush); REL(tgt); REL(dc); REL(dev); REL(fac); REL(dxgi); REL(d3d_ctx); REL(d3d_dev);
}

/* =========================================================================
 * Subtest 4: H9G-13 (3-slot vtables, NULL geom getters, BindDC overflow, EffectContext)
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
} Fake3Com;
static HRESULT WINAPI f3_qi(Fake3Com *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = s; InterlockedIncrement(&s->refs); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI f3_addref(Fake3Com *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI f3_release(Fake3Com *s) { return (ULONG)InterlockedDecrement(&s->refs); }

/* Minimal custom effect to test EffectContextImpl::GetDpi / GetMaximumSupportedFeatureLevel */
static int g_ectx_tested = 0;
typedef struct { void **vtbl; LONG refs; } ProbeEffImpl;
static HRESULT WINAPI pei_qi(ProbeEffImpl *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ID2D1EffectImpl_L)) {
        *out = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pei_addref(ProbeEffImpl *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI pei_release(ProbeEffImpl *s)
{
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (!r) free(s);
    return r;
}
static HRESULT WINAPI pei_init(ProbeEffImpl *s, void *ectx, void *graph)
{
    (void)s; (void)graph;
    typedef void (WINAPI *pGetDpi)(void *, float *, float *);
    typedef HRESULT (WINAPI *pMaxFL)(void *, const UINT32 *, UINT32, UINT32 *);
    ((pGetDpi)SLOT(ectx, 3))(ectx, (float *)BAD_PTR, (float *)BAD_PTR);
    UINT32 fl = 0xb000u, out_fl = 0;
    HRESULT hr1 = ((pMaxFL)SLOT(ectx, 5))(ectx, (const UINT32 *)BAD_PTR, 4, &out_fl);
    HRESULT hr2 = ((pMaxFL)SLOT(ectx, 5))(ectx, &fl, 1, (UINT32 *)BAD_PTR);
    HRESULT hr3 = ((pMaxFL)SLOT(ectx, 5))(ectx, &fl, 0x10000000u, &out_fl);
    HRESULT hr4 = ((pMaxFL)SLOT(ectx, 5))(ectx, &fl, 1, &out_fl);
    CHECK(hr1 == E_INVALIDARG && hr2 == E_INVALIDARG && hr3 == E_INVALIDARG && hr4 == S_OK && out_fl == 0xb000u,
          "H9G-13 EffectContext GetMaxFL hr=%#lx,%#lx,%#lx,%#lx out=%#x",
          (unsigned long)hr1, (unsigned long)hr2, (unsigned long)hr3, (unsigned long)hr4, out_fl);
    g_ectx_tested = 1;
    return S_OK;
}
static HRESULT WINAPI pei_prep(ProbeEffImpl *s, UINT32 t) { (void)s; (void)t; return S_OK; }
static HRESULT WINAPI pei_setg(ProbeEffImpl *s, void *g) { (void)s; (void)g; return S_OK; }
static void *g_pei_vtbl[6] = {
    (void *)pei_qi, (void *)pei_addref, (void *)pei_release,
    (void *)pei_init, (void *)pei_prep, (void *)pei_setg
};
static HRESULT WINAPI pei_factory(IUnknown **out)
{
    ProbeEffImpl *p = (ProbeEffImpl *)calloc(1, sizeof *p);
    if (!p) return E_OUTOFMEMORY;
    p->vtbl = g_pei_vtbl;
    p->refs = 1;
    *out = (IUnknown *)p;
    return S_OK;
}

static void test_h9g13(void)
{
    /* Build a 3-slot vtable right at the end of a page before a PAGE_NOACCESS guard page:
     * any code reading slot 3+ without probing or QI will immediately fault! */
    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pg != NULL, "H9G-13 VirtualAlloc");
    if (!pg) return;
    DWORD oldp = 0;
    VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &oldp);
    void **vt3 = (void **)(pg + 4096 - 3 * sizeof(void *));
    vt3[0] = (void *)f3_qi;
    vt3[1] = (void *)f3_addref;
    vt3[2] = (void *)f3_release;
    Fake3Com fake3 = { vt3, 1 };

    ID2D1Factory1 *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "H9G-13 CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) { VirtualFree(pg, 0, MEM_RELEASE); return; }

    /* 4b. NULL and BAD_PTR geometry getters (golden: direct NULL deref SIGSEGV!) */
    D2D1_RECT_F r = { 1, 2, 3, 4 };
    D2D1_ROUNDED_RECT rr = { r, 1, 1 };
    D2D1_ELLIPSE el = { { 5, 5 }, 2, 3 };
    D2D1_MATRIX_3X2_F id = { { { 1, 0, 0, 1, 0, 0 } } };
    ID2D1RectangleGeometry *rg = NULL;
    ID2D1RoundedRectangleGeometry *rrg = NULL;
    ID2D1EllipseGeometry *eg = NULL;
    ID2D1TransformedGeometry *tg = NULL;
    ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)fac, &r, &rg);
    ID2D1Factory_CreateRoundedRectangleGeometry((ID2D1Factory *)fac, &rr, &rrg);
    ID2D1Factory_CreateEllipseGeometry((ID2D1Factory *)fac, &el, &eg);
    if (rg) ID2D1Factory_CreateTransformedGeometry((ID2D1Factory *)fac, (ID2D1Geometry *)rg, &id, &tg);
    CHECK(rg && rrg && eg && tg, "H9G-13 create geometries");
    /* Win11 26100: Factory::Create*Geometry preserves *out on E_INVALIDARG while probing bad out -> E_POINTER */
    {
        void *const sent = (void *)(uintptr_t)0xdeadbeefu;
        ID2D1RectangleGeometry *srg = (ID2D1RectangleGeometry *)sent;
        ID2D1RoundedRectangleGeometry *srrg = (ID2D1RoundedRectangleGeometry *)sent;
        ID2D1EllipseGeometry *seg = (ID2D1EllipseGeometry *)sent;
        ID2D1GeometryGroup *sgg = (ID2D1GeometryGroup *)sent;
        ID2D1TransformedGeometry *stg = (ID2D1TransformedGeometry *)sent;
        CHECK(ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)fac, NULL, &srg) == E_INVALIDARG && srg == sent,
              "CreateRectangleGeometry(NULL) preserves *out (%p)", (void *)srg);
        CHECK(ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)fac, (const D2D1_RECT_F *)BAD_PTR, &srg) == E_INVALIDARG && srg == sent,
              "CreateRectangleGeometry(BAD_PTR) preserves *out (%p)", (void *)srg);
        CHECK(ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)fac, &r, (ID2D1RectangleGeometry **)BAD_PTR) == E_POINTER,
              "CreateRectangleGeometry(bad out) -> E_POINTER");
        CHECK(ID2D1Factory_CreateRoundedRectangleGeometry((ID2D1Factory *)fac, NULL, &srrg) == E_INVALIDARG && srrg == sent,
              "CreateRoundedRectangleGeometry(NULL) preserves *out (%p)", (void *)srrg);
        CHECK(ID2D1Factory_CreateRoundedRectangleGeometry((ID2D1Factory *)fac, (const D2D1_ROUNDED_RECT *)BAD_PTR, &srrg) == E_INVALIDARG && srrg == sent,
              "CreateRoundedRectangleGeometry(BAD_PTR) preserves *out (%p)", (void *)srrg);
        CHECK(ID2D1Factory_CreateEllipseGeometry((ID2D1Factory *)fac, NULL, &seg) == E_INVALIDARG && seg == sent,
              "CreateEllipseGeometry(NULL) preserves *out (%p)", (void *)seg);
        CHECK(ID2D1Factory_CreateEllipseGeometry((ID2D1Factory *)fac, (const D2D1_ELLIPSE *)BAD_PTR, &seg) == E_INVALIDARG && seg == sent,
              "CreateEllipseGeometry(BAD_PTR) preserves *out (%p)", (void *)seg);
        CHECK(ID2D1Factory_CreateGeometryGroup((ID2D1Factory *)fac, D2D1_FILL_MODE_ALTERNATE, NULL, 2, &sgg) == E_INVALIDARG && sgg == sent,
              "CreateGeometryGroup(NULL, 2) preserves *out (%p)", (void *)sgg);
        CHECK(ID2D1Factory_CreateGeometryGroup((ID2D1Factory *)fac, D2D1_FILL_MODE_ALTERNATE, NULL, 0, (ID2D1GeometryGroup **)BAD_PTR) == E_POINTER,
              "CreateGeometryGroup(bad out) -> E_POINTER");
        CHECK(ID2D1Factory_CreateTransformedGeometry((ID2D1Factory *)fac, NULL, &id, &stg) == E_INVALIDARG && stg == sent,
              "CreateTransformedGeometry(NULL src) preserves *out (%p)", (void *)stg);
        if (rg) {
            CHECK(ID2D1Factory_CreateTransformedGeometry((ID2D1Factory *)fac, (ID2D1Geometry *)rg, NULL, &stg) == E_INVALIDARG && stg == sent,
                  "CreateTransformedGeometry(NULL mat) preserves *out (%p)", (void *)stg);
            CHECK(ID2D1Factory_CreateTransformedGeometry((ID2D1Factory *)fac, (ID2D1Geometry *)rg, (const D2D1_MATRIX_3X2_F *)BAD_PTR, &stg) == E_INVALIDARG && stg == sent,
                  "CreateTransformedGeometry(BAD_PTR mat) preserves *out (%p)", (void *)stg);
            CHECK(ID2D1Factory_CreateTransformedGeometry((ID2D1Factory *)fac, (ID2D1Geometry *)rg, &id, (ID2D1TransformedGeometry **)BAD_PTR) == E_POINTER,
                  "CreateTransformedGeometry(bad out) -> E_POINTER");
        }
    }
    if (rg) {
        ID2D1RectangleGeometry_GetRect(rg, NULL);
        ID2D1RectangleGeometry_GetRect(rg, (D2D1_RECT_F *)BAD_PTR);
        /* Finding #4: 3-slot fake sink to Simplify/Tessellate/CombineWithGeometry/Outline/Widen must not read slot 3+ */
        CHECK(ID2D1Geometry_Simplify((ID2D1Geometry *)rg, D2D1_GEOMETRY_SIMPLIFICATION_OPTION_LINES, NULL, 0.25f,
                                     (ID2D1SimplifiedGeometrySink *)&fake3) == E_INVALIDARG, "H9G-13 Simplify(fake3)");
        CHECK(ID2D1Geometry_Tessellate((ID2D1Geometry *)rg, NULL, 0.25f,
                                       (ID2D1TessellationSink *)&fake3) == E_INVALIDARG, "H9G-13 Tessellate(fake3)");
        CHECK(ID2D1Geometry_CombineWithGeometry((ID2D1Geometry *)rg, (ID2D1Geometry *)rg, D2D1_COMBINE_MODE_UNION,
                                                NULL, 0.25f, (ID2D1SimplifiedGeometrySink *)&fake3) == E_INVALIDARG,
              "H9G-13 CombineWithGeometry(fake3)");
        CHECK(ID2D1Geometry_Outline((ID2D1Geometry *)rg, NULL, 0.25f,
                                    (ID2D1SimplifiedGeometrySink *)&fake3) == E_INVALIDARG, "H9G-13 Outline(fake3)");
        CHECK(ID2D1Geometry_Widen((ID2D1Geometry *)rg, 2.0f, NULL, NULL, 0.25f,
                                  (ID2D1SimplifiedGeometrySink *)&fake3) == E_INVALIDARG, "H9G-13 Widen(fake3)");
    }
    if (rrg) { ID2D1RoundedRectangleGeometry_GetRoundedRect(rrg, NULL); ID2D1RoundedRectangleGeometry_GetRoundedRect(rrg, (D2D1_ROUNDED_RECT *)BAD_PTR); }
    if (eg) { ID2D1EllipseGeometry_GetEllipse(eg, NULL); ID2D1EllipseGeometry_GetEllipse(eg, (D2D1_ELLIPSE *)BAD_PTR); }
    if (tg) {
        ID2D1TransformedGeometry_GetSourceGeometry(tg, NULL);
        ID2D1TransformedGeometry_GetSourceGeometry(tg, (ID2D1Geometry **)BAD_PTR);
        ID2D1TransformedGeometry_GetTransform(tg, NULL);
        ID2D1TransformedGeometry_GetTransform(tg, (D2D1_MATRIX_3X2_F *)BAD_PTR);
    }
    REL(tg); REL(eg); REL(rrg); REL(rg);

    /* 4c. BindDC: Win11 AV on bad rc off-lock before FLock + NULL + int64 overflow */
    D2D1_RENDER_TARGET_PROPERTIES props = {
        D2D1_RENDER_TARGET_TYPE_DEFAULT,
        { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE },
        96, 96, D2D1_RENDER_TARGET_USAGE_NONE, D2D1_FEATURE_LEVEL_DEFAULT
    };
    ID2D1DCRenderTarget *dcrt = NULL;
    hr = ID2D1Factory_CreateDCRenderTarget((ID2D1Factory *)fac, (const D2D1_RENDER_TARGET_PROPERTIES *)BAD_PTR, &dcrt);
    CHECK(hr == E_INVALIDARG && !dcrt, "H9G-13 CreateDCRenderTarget(bad props) hr=%#lx", (unsigned long)hr);
    hr = ID2D1Factory_CreateDCRenderTarget((ID2D1Factory *)fac, &props, (ID2D1DCRenderTarget **)BAD_PTR);
    CHECK(hr == E_POINTER, "H9G-13 CreateDCRenderTarget(bad out) hr=%#lx", (unsigned long)hr);

    ID2D1Factory1 *mt_fac = NULL;
    void *mt_bind = NULL;
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&mt_fac);
    CHECK(hr == S_OK && mt_fac != NULL, "H9G-13 CreateFactory(MT) for BindDC hr=%#lx", (unsigned long)hr);
    if (mt_fac) IUnknown_QueryInterface((IUnknown *)mt_fac, &IID_ID2D1Multithread_L, &mt_bind);
    CHECK(mt_bind != NULL, "H9G-13 QI ID2D1Multithread for BindDC");
    hr = mt_fac ? ID2D1Factory_CreateDCRenderTarget((ID2D1Factory *)mt_fac, &props, &dcrt) : E_FAIL;
    CHECK(hr == S_OK && dcrt != NULL, "H9G-13 CreateDCRenderTarget hr=%#lx", (unsigned long)hr);
    if (dcrt) {
        HDC mdc = CreateCompatibleDC(NULL);
        CHECK(ID2D1DCRenderTarget_BindDC(dcrt, mdc, NULL) == E_INVALIDARG, "H9G-13 BindDC(NULL) -> E_INVALIDARG");
        /* Win11 26100: BindDC(BAD_PTR) faults with ACCESS_VIOLATION off-lock before FLock */
        PVOID veh = AddVectoredExceptionHandler(1, binddc_veh);
        g_veh_tid = GetCurrentThreadId();
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            (void)ID2D1DCRenderTarget_BindDC(dcrt, mdc, (const RECT *)BAD_PTR);
            g_veh_armed = 0;
        }
        if (veh) RemoveVectoredExceptionHandler(veh);
        CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION,
              "H9G-13 BindDC(BAD_PTR) AV off-lock code=%#lx", (unsigned long)g_veh_code);
        if (mt_bind)
            CHECK(check_mt_unlocked(mt_bind) == 1, "H9G-13 BindDC(BAD_PTR) leaves MT FLock unlocked");
        /* Signed 32-bit wrap: (INT_MIN + 10) - INT_MAX wraps to +11 in 32-bit int! */
        RECT ovf = { INT_MAX, 0, INT_MIN + 10, 10 };
        hr = ID2D1DCRenderTarget_BindDC(dcrt, mdc, &ovf);
        CHECK(hr == E_INVALIDARG, "H9G-13 BindDC int64 overflow hr=%#lx", (unsigned long)hr);
        RECT ovf_h = { 0, INT_MAX, 10, INT_MIN + 10 };
        hr = ID2D1DCRenderTarget_BindDC(dcrt, mdc, &ovf_h);
        CHECK(hr == E_INVALIDARG, "H9G-13 BindDC int64 height overflow hr=%#lx", (unsigned long)hr);
        RECT ok_rc = { 0, 0, 8, 8 };
        hr = ID2D1DCRenderTarget_BindDC(dcrt, mdc, &ok_rc);
        CHECK(hr == S_OK, "H9G-13 BindDC valid rect after AV hr=%#lx", (unsigned long)hr);
        DeleteDC(mdc);
        REL(dcrt);
    }
    REL(mt_bind);
    REL(mt_fac);

    /* 4d. CreateDrawingStateBlock probes */
    ID2D1DrawingStateBlock *sb = NULL;
    hr = ID2D1Factory_CreateDrawingStateBlock((ID2D1Factory *)fac, (const D2D1_DRAWING_STATE_DESCRIPTION *)BAD_PTR, NULL, &sb);
    CHECK(hr == E_INVALIDARG && !sb, "H9G-13 CreateDrawingStateBlock(bad desc) hr=%#lx", (unsigned long)hr);
    hr = ID2D1Factory_CreateDrawingStateBlock((ID2D1Factory *)fac, NULL, NULL, (ID2D1DrawingStateBlock **)BAD_PTR);
    CHECK(hr == E_POINTER, "H9G-13 CreateDrawingStateBlock(bad out) hr=%#lx", (unsigned long)hr);

    /* 4a & 4e. DeviceContext-level checks (3-slot fake COM vtable to SVG/Ink/WIC, EffectContext probes) */
    ID3D11Device *d3d_dev = NULL;
    ID3D11DeviceContext *d3d_ctx = NULL;
    IDXGIDevice *dxgi = NULL;
    if (SUCCEEDED(make_d3d_dxgi(&d3d_dev, &d3d_ctx, &dxgi)) && dxgi) {
        ID2D1Device *dev = NULL;
        ID2D1DeviceContext *dc = NULL;
        ID2D1Factory1_CreateDevice(fac, dxgi, &dev);
        if (dev) {
            hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, (ID2D1DeviceContext **)BAD_PTR);
            CHECK(hr == E_POINTER, "H9G-13 CreateDeviceContext(BAD_PTR) hr=%#lx", (unsigned long)hr);
            ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
        }
        if (dc) {
            ID2D1ColorContext *cc = NULL;
            hr = ID2D1DeviceContext_CreateColorContextFromFilename(dc, (const WCHAR *)BAD_PTR, &cc);
            CHECK(hr == E_INVALIDARG && !cc, "H9G-13 ColorContextFromFile(BAD_PTR) hr=%#lx", (unsigned long)hr);
            hr = ID2D1DeviceContext_CreateColorContextFromWicColorContext(dc, (IWICColorContext *)&fake3, &cc);
            CHECK(hr == E_INVALIDARG && !cc, "H9G-13 ColorContextFromWic(fake3) hr=%#lx", (unsigned long)hr);

            /* SVG 3-slot fake COM vtable -> must return E_INVALIDARG without touching slot 3/4 */
            void *dc5 = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext5_L, &dc5)) && dc5) {
                typedef HRESULT (WINAPI *pCreateSvg)(void *, IStream *, D2D1_SIZE_F, void **);
                typedef HRESULT (WINAPI *pSvgSer)(void *, IStream *, void *);
                typedef HRESULT (WINAPI *pSvgDeser)(void *, IStream *, void **);
                D2D1_SIZE_F vp = { 16, 16 };
                void *doc = NULL;
                hr = ((pCreateSvg)SLOT(dc5, SLOT_CREATE_SVG_DOC))(dc5, (IStream *)&fake3, vp, &doc);
                CHECK(hr == E_INVALIDARG && !doc, "H9G-13 CreateSvgDocument(fake3) hr=%#lx", (unsigned long)hr);
                hr = ((pCreateSvg)SLOT(dc5, SLOT_CREATE_SVG_DOC))(dc5, NULL, vp, &doc);
                CHECK(hr == S_OK && doc != NULL, "H9G-13 CreateSvgDocument(empty) hr=%#lx", (unsigned long)hr);
                if (doc) {
                    hr = ((pSvgSer)SLOT(doc, 9))(doc, (IStream *)&fake3, NULL);
                    CHECK(hr == E_INVALIDARG, "H9G-13 SvgDoc::Serialize(fake3) hr=%#lx", (unsigned long)hr);
                    void *sub = NULL;
                    hr = ((pSvgDeser)SLOT(doc, 10))(doc, (IStream *)&fake3, &sub);
                    CHECK(hr == E_INVALIDARG && !sub, "H9G-13 SvgDoc::Deserialize(fake3) hr=%#lx", (unsigned long)hr);
                    REL(doc);
                }
                REL(dc5);
            }

            /* Ink 3-slot fake sink & bad xf/r */
            void *dc3 = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext3_L, &dc3)) && dc3) {
                typedef struct { FLOAT x, y, radius; } INK_PT;
                typedef HRESULT (WINAPI *pCreateInk)(void *, const INK_PT *, void **);
                typedef HRESULT (WINAPI *pStream)(void *, void *, const D2D1_MATRIX_3X2_F *, FLOAT, ID2D1SimplifiedGeometrySink *);
                typedef HRESULT (WINAPI *pBounds)(void *, void *, const D2D1_MATRIX_3X2_F *, D2D1_RECT_F *);
                INK_PT sp = { 1, 1, 2 };
                void *ink = NULL;
                hr = ((pCreateInk)SLOT(dc3, SLOT_CREATE_INK))(dc3, &sp, &ink);
                if (hr == S_OK && ink) {
                    hr = ((pStream)SLOT(ink, 12))(ink, NULL, NULL, 0.25f, (ID2D1SimplifiedGeometrySink *)&fake3);
                    CHECK(hr == E_INVALIDARG, "H9G-13 Ink::StreamAsGeometry(fake3) hr=%#lx", (unsigned long)hr);
                    D2D1_RECT_F ib;
                    hr = ((pBounds)SLOT(ink, 13))(ink, NULL, (const D2D1_MATRIX_3X2_F *)BAD_PTR, &ib);
                    CHECK(hr == E_INVALIDARG, "H9G-13 Ink::GetBounds(bad xf) hr=%#lx", (unsigned long)hr);
                    hr = ((pBounds)SLOT(ink, 13))(ink, NULL, NULL, (D2D1_RECT_F *)BAD_PTR);
                    CHECK(hr == E_INVALIDARG, "H9G-13 Ink::GetBounds(bad r) hr=%#lx", (unsigned long)hr);
                    REL(ink);
                }
                REL(dc3);
            }

            /* EffectContextImpl::GetDpi / GetMaximumSupportedFeatureLevel via custom effect */
            const WCHAR *xml =
                L"<?xml version='1.0'?>"
                L"<Effect>"
                L"  <Property name='DisplayName' type='string' value='Probe'/>"
                L"  <Property name='Author' type='string' value='T'/>"
                L"  <Property name='Category' type='string' value='T'/>"
                L"  <Property name='Description' type='string' value='T'/>"
                L"  <Inputs/>"
                L"</Effect>";
            hr = ID2D1Factory1_RegisterEffectFromString(fac, &CLSID_TestEff_L, xml, NULL, 0, pei_factory);
            CHECK(hr == S_OK, "H9G-13 RegisterEffectFromString hr=%#lx", (unsigned long)hr);
            if (hr == S_OK) {
                ID2D1Effect *fx = NULL;
                hr = ID2D1DeviceContext_CreateEffect(dc, &CLSID_TestEff_L, &fx);
                CHECK(hr == S_OK && fx != NULL && g_ectx_tested == 1,
                      "H9G-13 custom effect init hr=%#lx tested=%d", (unsigned long)hr, g_ectx_tested);
                REL(fx);
                ID2D1Factory1_UnregisterEffect(fac, &CLSID_TestEff_L);
            }
            REL(dc);
        }
        REL(dev); REL(dxgi); REL(d3d_ctx); REL(d3d_dev);
    }
    REL(fac);
    VirtualFree(pg, 0, MEM_RELEASE);
}

/* =========================================================================
 * Subtest 5: H9G-14 (Effect::SetInput accepting valid COM ID2D1Image wrapper off FLock)
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *inner;
    void *mt;
    int mode; /* 0 = valid delegating wrapper (AddRef via inner QI), 1 = hostile non-AddRef proxy, 2 = forged */
    LONG qi_calls;
    int worker_ok;
} ImgWrapper;

static HRESULT WINAPI imgw_qi(ImgWrapper *s, REFIID iid, void **out)
{
    InterlockedIncrement(&s->qi_calls);
    if (s->mt) s->worker_ok = check_mt_unlocked(s->mt);
    if (!out) return E_POINTER;
    if (s->mode == 0 && s->inner) return IUnknown_QueryInterface(s->inner, iid, out);
    if (s->mode == 3 && s->inner) {
        /* Standard ComPtr copy pattern: QI + AddRef + Release (pins Effect::AddRef QiScope tracking, Finding #1) */
        HRESULT hr = IUnknown_QueryInterface(s->inner, iid, out);
        if (SUCCEEDED(hr) && *out) {
            IUnknown_AddRef((IUnknown *)*out);
            IUnknown_Release((IUnknown *)*out);
        }
        return hr;
    }
    if (s->mode == 1 && s->inner) { *out = s->inner; return S_OK; } /* hostile non-AddRef */
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI imgw_addref(ImgWrapper *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI imgw_release(ImgWrapper *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static void WINAPI imgw_getfac(ImgWrapper *s, ID2D1Factory **f) { (void)s; if (f) *f = NULL; }
static void *g_imgw_vtbl[4] = {
    (void *)imgw_qi, (void *)imgw_addref, (void *)imgw_release, (void *)imgw_getfac
};

static void test_h9g14(void)
{
    ID3D11Device *d3d_dev = NULL;
    ID3D11DeviceContext *d3d_ctx = NULL;
    IDXGIDevice *dxgi = NULL;
    HRESULT hr = make_d3d_dxgi(&d3d_dev, &d3d_ctx, &dxgi);
    CHECK(SUCCEEDED(hr) && dxgi != NULL, "H9G-14 make_d3d_dxgi hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !dxgi) { REL(dxgi); REL(d3d_ctx); REL(d3d_dev); return; }

    ID2D1Factory1 *fac = NULL;
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    void *mt = NULL;
    if (fac) IUnknown_QueryInterface((IUnknown *)fac, &IID_ID2D1Multithread_L, &mt);
    ID2D1Device *dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    if (fac) ID2D1Factory1_CreateDevice(fac, dxgi, &dev);
    if (dev) ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(fac && mt && dev && dc, "H9G-14 setup failed");
    if (!fac || !mt || !dev || !dc) { REL(dc); REL(dev); REL(mt); REL(fac); REL(dxgi); REL(d3d_ctx); REL(d3d_dev); return; }

    D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96,
                                   D2D1_BITMAP_OPTIONS_NONE, NULL };
    D2D1_SIZE_U bsz = { 8, 8 };
    ID2D1Bitmap1 *bmp = NULL;
    hr = dc->lpVtbl->CreateBitmap(dc, bsz, NULL, 0, &bp, &bmp);
    ID2D1Effect *fx = NULL;
    if (SUCCEEDED(hr)) hr = ID2D1DeviceContext_CreateEffect(dc, &CLSID_D2D12DAffine_L, &fx);
    CHECK(hr == S_OK && bmp && fx, "H9G-14 create bitmap+effect hr=%#lx", (unsigned long)hr);
    if (bmp && fx) {
        typedef void (WINAPI *pSetInput)(ID2D1Effect *, UINT32, ID2D1Image *, BOOL);
        typedef void (WINAPI *pGetInput)(ID2D1Effect *, UINT32, ID2D1Image **);
        ULONG r0 = get_refcount(bmp);

        /* Valid delegating COM ID2D1Image wrapper on MT factory: QI must run OFF FLock and be accepted */
        ImgWrapper good = { g_imgw_vtbl, 1, (IUnknown *)bmp, mt, 0, 0, 0 };
        ((pSetInput)SLOT(fx, 14))(fx, 0, (ID2D1Image *)&good, TRUE);
        ID2D1Image *got = NULL;
        ((pGetInput)SLOT(fx, 16))(fx, 0, &got);
        CHECK(good.qi_calls >= 1 && good.worker_ok == 1 && got == (ID2D1Image *)bmp,
              "H9G-14 valid wrapper SetInput qi=%ld worker=%d got=%p bmp=%p",
              good.qi_calls, good.worker_ok, (void *)got, (void *)bmp);
        REL(got);
        ((pSetInput)SLOT(fx, 14))(fx, 0, NULL, TRUE);
        CHECK(get_refcount(bmp) == r0, "H9G-14 refcount after clear %lu != %lu", get_refcount(bmp), r0);

        /* Hostile non-AddRef proxy & forged COM must be rejected without corrupting refcount */
        ImgWrapper hostile = { g_imgw_vtbl, 1, (IUnknown *)bmp, mt, 1, 0, 0 };
        ((pSetInput)SLOT(fx, 14))(fx, 0, (ID2D1Image *)&hostile, TRUE);
        ((pGetInput)SLOT(fx, 16))(fx, 0, &got);
        CHECK(got == NULL && get_refcount(bmp) == r0,
              "H9G-14 hostile non-AddRef proxy rejected got=%p refs=%lu/%lu", (void *)got, get_refcount(bmp), r0);

        ImgWrapper forged = { g_imgw_vtbl, 1, NULL, mt, 2, 0, 0 };
        ((pSetInput)SLOT(fx, 14))(fx, 0, (ID2D1Image *)&forged, TRUE);
        ((pGetInput)SLOT(fx, 16))(fx, 0, &got);
        CHECK(got == NULL, "H9G-14 forged COM rejected got=%p", (void *)got);

        /* Finding #1: delegating ID2D1Effect wrapper doing QI+AddRef+Release (ComPtr copy) must succeed with 0 ref leak */
        ID2D1Effect *fx_src = NULL;
        if (SUCCEEDED(ID2D1DeviceContext_CreateEffect(dc, &CLSID_D2D12DAffine_L, &fx_src)) && fx_src) {
            typedef void (WINAPI *pGetOutput)(ID2D1Effect *, ID2D1Image **);
            ID2D1Image *fx_out = NULL;
            ((pGetOutput)SLOT(fx_src, 18))(fx_src, &fx_out);
            ULONG er0 = get_refcount(fx_src);
            ImgWrapper eff_wrap = { g_imgw_vtbl, 1, (IUnknown *)fx_src, mt, 3, 0, 0 };
            ((pSetInput)SLOT(fx, 14))(fx, 0, (ID2D1Image *)&eff_wrap, TRUE);
            ((pGetInput)SLOT(fx, 16))(fx, 0, &got);
            CHECK(eff_wrap.qi_calls >= 1 && eff_wrap.worker_ok == 1 && got == fx_out,
                  "H9G-14 Effect ComPtr-copy wrapper SetInput qi=%ld worker=%d got=%p out=%p",
                  eff_wrap.qi_calls, eff_wrap.worker_ok, (void *)got, (void *)fx_out);
            REL(got);
            ((pSetInput)SLOT(fx, 14))(fx, 0, NULL, TRUE);
            CHECK(get_refcount(fx_src) == er0, "H9G-14 Effect wrapper refcount leak %lu != %lu",
                  get_refcount(fx_src), er0);
            REL(fx_out);
            REL(fx_src);
        }
    }

    REL(fx); REL(bmp); REL(dc); REL(dev); REL(mt); REL(fac); REL(dxgi); REL(d3d_ctx); REL(d3d_dev);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "all";
    if (!strcmp(mode, "h9g3") || !strcmp(mode, "all")) test_h9g3();
    if (!strcmp(mode, "h9g6") || !strcmp(mode, "all")) test_h9g6();
    if (!strcmp(mode, "h9g7") || !strcmp(mode, "all")) test_h9g7();
    if (!strcmp(mode, "h9g13") || !strcmp(mode, "all")) test_h9g13();
    if (!strcmp(mode, "h9g14") || !strcmp(mode, "all")) test_h9g14();

    if (g_fails != 0) {
        fprintf(stderr, "H9_W2B_D2D1 %s FAILED (%d/%d)\n", mode, g_fails, g_checks);
        return 1;
    }
    printf("H9_W2B_D2D1 %s OK (%d checks)\n", mode, g_checks);
    return 0;
}
