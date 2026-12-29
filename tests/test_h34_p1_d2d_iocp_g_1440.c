/*
 * Dual-arch regression test for Bug Hunt 34 + 35 P1/P2 batch:
 *   1. src/d2d1.h, src/d2d1_internal.h, src/d2d1.cpp (H34-PERF-02, H34-PERF-07):
 *      - __thread t_flock_factory / t_qi_top across D2D1 TUs (single-threaded & multi-threaded)
 *      - Fault-safe WINAPI d2d_qi_ms / d2d_get_iface_ms / d2d_peek_copy_ms / d2d_poke_copy_ms
 *        across Factory, Device, ColorContext, Bitmap, GradientStops, Solid/Linear/Radial/Bitmap/ImageBrush,
 *        Layer, StateBlock, CommandList, and Geometry (valid roundtrips + NULL / RO / NOACCESS).
 *   2. src/iocp.cpp (H34-CIO-01, H34-CIO-07 #1):
 *      - EINTR-safe eventfd signal & drain on p->cancel and b->cancel under SIG_SUSPEND stress
 *      - Chained overlapped pipe reads: head cancel unlinks & wakes next queued read; CancelIoEx &
 *        CloseHandle drain promptly without guest UAF or stall.
 *   3. src/dcomp.cpp (H34-PERF-10):
 *      - Double-buffered Target::spare_scene + commit_vis_order across repeated Commit() calls
 *        with >32 content visuals (exercising both drop_sbo and drop_extra off-lock releases)
 *      - WINAPI core_qi / core_stats / Obj::set / Obj::answer / Visual setters with valid,
 *        unknown, NULL, RO, and NOACCESS pointers.
 *   4. src/d3d10.cpp (H34-AV-04, H35-SC-08):
 *      - Uncapped checked_mul/checked_add bounds in fx_vec_xfer & fx_matrix_xfer
 *      - Vector & matrix array roundtrip, n==0, huge/wrapping off & n, bad pointers, GetElement.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <objbase.h>
#include <d2d1_1.h>
#include <d3d10_1.h>
#include <d3d10effect.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;
static void *g_ro_page = NULL;
static void *g_noacc_page = NULL;
static uint8_t *g_straddle_base = NULL; /* 2 pages: [0..4095] RW, [4096..8191] RO */

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ============================================================================
 * 1. Direct2D (H34-PERF-02 + H34-PERF-07)
 * ============================================================================ */
static const GUID IID_ID3D11Device_t  = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Device1_t = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID IID_IDXGIDevice_t   = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID IID_ID3D11Ctx1_t    = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID IID_Bogus_t         = { 0xdeadbeef, 0x1440, 0x4034, { 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22 } };

typedef struct { void **vt; LONG refs; int kind; } MockD3D;
static void *g_d3d_dev_vt[56];
static void *g_d3d_ctx_vt[140];
static void *g_d3d_res_vt[16];

static MockD3D *md3d_new(void **vt, int kind)
{
    MockD3D *o = (MockD3D *)calloc(1, sizeof *o);
    o->vt = vt; o->refs = 1; o->kind = kind;
    return o;
}
static ULONG WINAPI md3d_addref(MockD3D *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI md3d_rel(MockD3D *o) { LONG r = InterlockedDecrement(&o->refs); if (!r) free(o); return (ULONG)r; }
static HRESULT WINAPI md3d_qi(MockD3D *o, const GUID *iid, void **out)
{
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) ||
        (o->kind == 1 && (IsEqualGUID(iid, &IID_ID3D11Device_t) || IsEqualGUID(iid, &IID_ID3D11Device1_t) || IsEqualGUID(iid, &IID_IDXGIDevice_t))) ||
        (o->kind == 2 && IsEqualGUID(iid, &IID_ID3D11Ctx1_t))) {
        md3d_addref(o); *out = o; return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI md3d_mk_res(MockD3D *d, const void *a, const void *b, void **out) { (void)d; (void)a; (void)b; *out = md3d_new(g_d3d_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_mk_sh(MockD3D *d, const void *a, SIZE_T b, void *c, void **out) { (void)d; (void)a; (void)b; (void)c; *out = md3d_new(g_d3d_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_mk_st(MockD3D *d, const void *a, void **out) { (void)d; (void)a; *out = md3d_new(g_d3d_res_vt, 3); return S_OK; }
static UINT WINAPI md3d_fl(MockD3D *d) { (void)d; return 0xb000; }
static HRESULT WINAPI md3d_rem(MockD3D *d) { (void)d; return S_OK; }
static void WINAPI md3d_ctx(MockD3D *d, void **out) { (void)d; *out = md3d_new(g_d3d_ctx_vt, 2); }
static HRESULT WINAPI md3d_cstate(MockD3D *d, UINT f, const UINT *fl, UINT n, UINT s, const GUID *i, UINT *c, void **out)
{ (void)d; (void)f; (void)fl; (void)n; (void)s; (void)i; if (c) *c = 0xb000; *out = md3d_new(g_d3d_res_vt, 3); return S_OK; }
static void WINAPI md3d_void(MockD3D *d) { (void)d; }

typedef D2D1_COLOR_F *(WINAPI *sb_getcol_fn)(void *, D2D1_COLOR_F *);
typedef D2D1_POINT_2F *(WINAPI *pt_get_fn)(void *, D2D1_POINT_2F *);
typedef D2D1_SIZE_F *(WINAPI *szf_get_fn)(void *, D2D1_SIZE_F *);
typedef D2D1_SIZE_U *(WINAPI *szu_get_fn)(void *, D2D1_SIZE_U *);
typedef D2D1_PIXEL_FORMAT *(WINAPI *pf_get_fn)(void *, D2D1_PIXEL_FORMAT *);

static void check_qi_and_factory(IUnknown *unk, const GUID *good_iid, ID2D1Factory *expected_fac, const char *label)
{
    void *q = (void *)(uintptr_t)0x1234;
    CHECK(IUnknown_QueryInterface(unk, good_iid, &q) == S_OK && q != NULL, "%s QI good", label);
    if (q) IUnknown_Release((IUnknown *)q);

    q = (void *)(uintptr_t)0x1234;
    CHECK(IUnknown_QueryInterface(unk, &IID_Bogus_t, &q) == E_NOINTERFACE && q == NULL, "%s QI bogus", label);
    CHECK(IUnknown_QueryInterface(unk, good_iid, NULL) == E_POINTER, "%s QI NULL out", label);
    CHECK(IUnknown_QueryInterface(unk, good_iid, (void **)g_ro_page) == E_POINTER, "%s QI RO out", label);
    CHECK(IUnknown_QueryInterface(unk, good_iid, (void **)g_noacc_page) == E_POINTER, "%s QI NOACCESS out", label);
    q = (void *)(uintptr_t)0x1234;
    CHECK(IUnknown_QueryInterface(unk, (const GUID *)g_noacc_page, &q) == E_POINTER && q == NULL, "%s QI NOACCESS iid", label);

    if (expected_fac) {
        ID2D1Resource *res = (ID2D1Resource *)unk;
        ID2D1Factory *f = NULL;
        ID2D1Resource_GetFactory(res, &f);
        CHECK(f == expected_fac, "%s GetFactory match", label);
        if (f) ID2D1Factory_Release(f);
        ID2D1Resource_GetFactory(res, NULL);
        ID2D1Resource_GetFactory(res, (ID2D1Factory **)g_ro_page);
        ID2D1Resource_GetFactory(res, (ID2D1Factory **)g_noacc_page);
    }
}

typedef struct {
    ID2D1Factory1 *fac;
    int ok;
} D2DMtCtx;

static DWORD WINAPI d2d_mt_worker(LPVOID arg)
{
    D2DMtCtx *c = (D2DMtCtx *)arg;
    c->ok = 1;
    D2D1_RECT_F rc = { 0, 0, 10, 20 };
    for (int i = 0; i < 64; i++) {
        ID2D1RectangleGeometry *rg = NULL;
        HRESULT hr = ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)c->fac, &rc, &rg);
        if (hr != S_OK || !rg) { c->ok = 0; break; }
        ID2D1Factory *f = NULL;
        ID2D1Resource_GetFactory((ID2D1Resource *)rg, &f);
        if (f != (ID2D1Factory *)c->fac) c->ok = 0;
        if (f) IUnknown_Release((IUnknown *)f);
        IUnknown_Release((IUnknown *)rg);
    }
    return 0;
}

static void test_d2d1_perf02_perf07(void)
{
    g_d3d_res_vt[0] = (void *)md3d_qi; g_d3d_res_vt[1] = (void *)md3d_addref; g_d3d_res_vt[2] = (void *)md3d_rel;
    for (int i = 3; i < 140; i++) g_d3d_ctx_vt[i] = (void *)md3d_void;
    g_d3d_ctx_vt[0] = (void *)md3d_qi; g_d3d_ctx_vt[1] = (void *)md3d_addref; g_d3d_ctx_vt[2] = (void *)md3d_rel;
    g_d3d_dev_vt[0] = (void *)md3d_qi; g_d3d_dev_vt[1] = (void *)md3d_addref; g_d3d_dev_vt[2] = (void *)md3d_rel;
    g_d3d_dev_vt[3] = (void *)md3d_mk_res; g_d3d_dev_vt[5] = (void *)md3d_mk_res;
    g_d3d_dev_vt[7] = (void *)md3d_mk_res; g_d3d_dev_vt[9] = (void *)md3d_mk_res;
    g_d3d_dev_vt[12] = (void *)md3d_mk_sh; g_d3d_dev_vt[15] = (void *)md3d_mk_sh;
    g_d3d_dev_vt[20] = (void *)md3d_mk_st; g_d3d_dev_vt[22] = (void *)md3d_mk_st; g_d3d_dev_vt[23] = (void *)md3d_mk_st;
    g_d3d_dev_vt[37] = (void *)md3d_fl; g_d3d_dev_vt[39] = (void *)md3d_rem;
    g_d3d_dev_vt[40] = (void *)md3d_ctx; g_d3d_dev_vt[47] = (void *)md3d_cstate;

    /* Multi-threaded factory exercises __thread t_flock_factory across TUs */
    ID2D1Factory1 *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory(MT) hr=%#lx", (unsigned long)hr);
    if (!fac) return;
    check_qi_and_factory((IUnknown *)fac, &IID_ID2D1Factory1, NULL, "Factory");

    /* Multi-threaded concurrent Geometry creation/AddRef/Release across secondary TU */
    D2DMtCtx mt[2] = { { fac, 0 }, { fac, 0 } };
    HANDLE th[2] = {
        CreateThread(NULL, 0, d2d_mt_worker, &mt[0], 0, NULL),
        CreateThread(NULL, 0, d2d_mt_worker, &mt[1], 0, NULL)
    };
    WaitForMultipleObjects(2, th, TRUE, 10000);
    CloseHandle(th[0]); CloseHandle(th[1]);
    CHECK(mt[0].ok && mt[1].ok, "H34-PERF-02 MT __thread t_flock_factory/t_qi_top workers ok");

    MockD3D *mdev = md3d_new(g_d3d_dev_vt, 1);
    ID2D1Device *dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)mdev, &dev);
    CHECK(hr == S_OK && dev != NULL, "CreateDevice hr=%#lx", (unsigned long)hr);
    if (dev) {
        check_qi_and_factory((IUnknown *)dev, &IID_ID2D1Device, (ID2D1Factory *)fac, "Device");
        hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
        CHECK(hr == S_OK && dc != NULL, "CreateDeviceContext hr=%#lx", (unsigned long)hr);
    }

    if (dc) {
        ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dc;

        /* ColorContext */
        ID2D1ColorContext *cc = NULL;
        hr = ID2D1DeviceContext_CreateColorContext(dc, D2D1_COLOR_SPACE_SRGB, NULL, 0, &cc);
        CHECK(hr == S_OK && cc != NULL, "CreateColorContext hr=%#lx", (unsigned long)hr);
        if (cc) check_qi_and_factory((IUnknown *)cc, &IID_ID2D1ColorContext, (ID2D1Factory *)fac, "ColorContext");

        /* Bitmap */
        ID2D1Bitmap1 *bmp = NULL;
        D2D1_SIZE_U bsz = { 16, 8 };
        D2D1_BITMAP_PROPERTIES1 bp;
        memset(&bp, 0, sizeof bp);
        bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
        bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
        bp.dpiX = 96.0f; bp.dpiY = 192.0f;
        bp.colorContext = cc;
        hr = dc->lpVtbl->CreateBitmap(dc, bsz, NULL, 0, &bp, &bmp);
        CHECK(hr == S_OK && bmp != NULL, "CreateBitmap hr=%#lx", (unsigned long)hr);
        if (bmp) {
            check_qi_and_factory((IUnknown *)bmp, &IID_ID2D1Bitmap1, (ID2D1Factory *)fac, "Bitmap");
            void **bvt = *(void ***)bmp;
            D2D1_SIZE_F sf = { 0, 0 };
            D2D1_SIZE_U su = { 0, 0 };
            D2D1_PIXEL_FORMAT pf = { 0, 0 };
            FLOAT dx = 0, dy = 0;
            CHECK(((szf_get_fn)bvt[4])(bmp, &sf) == &sf && sf.width == 16.0f && sf.height == 4.0f,
                  "Bitmap::GetSize (%.1f, %.1f)", sf.width, sf.height);
            ((szf_get_fn)bvt[4])(bmp, (D2D1_SIZE_F *)g_ro_page);
            CHECK(((szu_get_fn)bvt[5])(bmp, &su) == &su && su.width == 16 && su.height == 8,
                  "Bitmap::GetPixelSize (%u, %u)", su.width, su.height);
            ((szu_get_fn)bvt[5])(bmp, (D2D1_SIZE_U *)g_ro_page);
            CHECK(((pf_get_fn)bvt[6])(bmp, &pf) == &pf && pf.format == DXGI_FORMAT_B8G8R8A8_UNORM,
                  "Bitmap::GetPixelFormat fmt=%u", pf.format);
            ((pf_get_fn)bvt[6])(bmp, (D2D1_PIXEL_FORMAT *)g_noacc_page);
            ID2D1Bitmap_GetDpi((ID2D1Bitmap *)bmp, &dx, &dy);
            ID2D1Bitmap_GetDpi((ID2D1Bitmap *)bmp, (FLOAT *)g_ro_page, (FLOAT *)g_noacc_page);
            CHECK(dx == 96.0f && dy == 192.0f, "Bitmap::GetDpi (%.1f, %.1f)", dx, dy);
            ID2D1ColorContext *cc_out = NULL;
            ID2D1Bitmap1_GetColorContext(bmp, &cc_out);
            CHECK(cc_out == cc, "Bitmap::GetColorContext match");
            if (cc_out) IUnknown_Release((IUnknown *)cc_out);
            ID2D1Bitmap1_GetColorContext(bmp, (ID2D1ColorContext **)g_ro_page);
        }

        /* SolidColorBrush */
        D2D1_COLOR_F c0 = { 0.25f, 0.5f, 0.75f, 1.0f }, c1 = { 0.1f, 0.2f, 0.3f, 0.4f }, cout = { 0 };
        ID2D1SolidColorBrush *sb = NULL;
        hr = ID2D1RenderTarget_CreateSolidColorBrush(rt, &c0, NULL, &sb);
        CHECK(hr == S_OK && sb != NULL, "CreateSolidColorBrush hr=%#lx", (unsigned long)hr);
        if (sb) {
            check_qi_and_factory((IUnknown *)sb, &IID_ID2D1SolidColorBrush, (ID2D1Factory *)fac, "SolidBrush");
            void **svt = *(void ***)sb;
            ID2D1SolidColorBrush_SetColor(sb, &c1);
            ID2D1SolidColorBrush_SetColor(sb, NULL);
            ID2D1SolidColorBrush_SetColor(sb, (const D2D1_COLOR_F *)g_noacc_page);
            CHECK(((sb_getcol_fn)svt[9])(sb, &cout) == &cout && memcmp(&cout, &c1, sizeof c1) == 0, "SolidBrush Set/GetColor");
            ((sb_getcol_fn)svt[9])(sb, (D2D1_COLOR_F *)g_ro_page);
            D2D1_MATRIX_3X2_F m_in = { 2, 0, 0, 2, 5, 6 }, m_out = { 0 };
            ID2D1SolidColorBrush_SetTransform(sb, &m_in);
            ID2D1SolidColorBrush_SetTransform(sb, (const D2D1_MATRIX_3X2_F *)g_noacc_page);
            ID2D1SolidColorBrush_GetTransform(sb, &m_out);
            ID2D1SolidColorBrush_GetTransform(sb, (D2D1_MATRIX_3X2_F *)g_ro_page);
            CHECK(memcmp(&m_in, &m_out, sizeof m_in) == 0, "BrushT Set/GetTransform");
            if (g_straddle_base) {
                uint8_t *sp = g_straddle_base + 4088; /* 8 bytes RW + 16 bytes RO for 24-byte matrix */
                memset(sp, 0xA5, 8);
                ID2D1SolidColorBrush_GetTransform(sb, (D2D1_MATRIX_3X2_F *)sp);
                uint8_t expect[8];
                memset(expect, 0xA5, 8);
                CHECK(memcmp(sp, expect, 8) == 0, "d2d_poke_copy_ms straddle RW->RO did not clobber prefix");
            }
            ID2D1SolidColorBrush_Release(sb);
        }

        /* GradientStops + LinearBrush + RadialBrush */
        D2D1_GRADIENT_STOP gs_in[2] = { { 0.0f, c0 }, { 1.0f, c1 } }, gs_out[2];
        memset(gs_out, 0, sizeof gs_out);
        ID2D1GradientStopCollection *gsc = NULL;
        hr = rt->lpVtbl->CreateGradientStopCollection(rt, gs_in, 2, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &gsc);
        CHECK(hr == S_OK && gsc != NULL, "CreateGradientStopCollection hr=%#lx", (unsigned long)hr);
        if (gsc) {
            check_qi_and_factory((IUnknown *)gsc, &IID_ID2D1GradientStopCollection, (ID2D1Factory *)fac, "GradientStops");
            ID2D1GradientStopCollection_GetGradientStops(gsc, gs_out, 2);
            ID2D1GradientStopCollection_GetGradientStops(gsc, (D2D1_GRADIENT_STOP *)g_ro_page, 2);
            CHECK(gs_out[0].position == 0.0f && gs_out[1].position == 1.0f, "GradientStops roundtrip");

            D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES lp = { { 1, 2 }, { 3, 4 } };
            ID2D1LinearGradientBrush *lb = NULL;
            hr = ID2D1RenderTarget_CreateLinearGradientBrush(rt, &lp, NULL, gsc, &lb);
            CHECK(hr == S_OK && lb != NULL, "CreateLinearGradientBrush hr=%#lx", (unsigned long)hr);
            if (lb) {
                check_qi_and_factory((IUnknown *)lb, &IID_ID2D1LinearGradientBrush, (ID2D1Factory *)fac, "LinearBrush");
                void **lvt = *(void ***)lb;
                D2D1_POINT_2F p0 = { 0, 0 }, p1 = { 0, 0 };
                CHECK(((pt_get_fn)lvt[10])(lb, &p0) == &p0 && p0.x == 1 && p0.y == 2, "LinearBrush GetStartPoint");
                CHECK(((pt_get_fn)lvt[11])(lb, &p1) == &p1 && p1.x == 3 && p1.y == 4, "LinearBrush GetEndPoint");
                ((pt_get_fn)lvt[10])(lb, (D2D1_POINT_2F *)g_ro_page);
                ID2D1GradientStopCollection *g2 = NULL;
                ID2D1LinearGradientBrush_GetGradientStopCollection(lb, &g2);
                CHECK(g2 == gsc, "LinearBrush GetGradientStopCollection");
                if (g2) ID2D1GradientStopCollection_Release(g2);
                ID2D1LinearGradientBrush_GetGradientStopCollection(lb, (ID2D1GradientStopCollection **)g_ro_page);
                ID2D1LinearGradientBrush_Release(lb);
            }

            D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES rp = { { 5, 6 }, { 7, 8 }, 9, 10 };
            ID2D1RadialGradientBrush *rb = NULL;
            hr = ID2D1RenderTarget_CreateRadialGradientBrush(rt, &rp, NULL, gsc, &rb);
            CHECK(hr == S_OK && rb != NULL, "CreateRadialGradientBrush hr=%#lx", (unsigned long)hr);
            if (rb) {
                check_qi_and_factory((IUnknown *)rb, &IID_ID2D1RadialGradientBrush, (ID2D1Factory *)fac, "RadialBrush");
                void **rvt = *(void ***)rb;
                D2D1_POINT_2F pc = { 0, 0 }, po = { 0, 0 };
                CHECK(((pt_get_fn)rvt[12])(rb, &pc) == &pc && pc.x == 5 && pc.y == 6, "RadialBrush GetCenter");
                CHECK(((pt_get_fn)rvt[13])(rb, &po) == &po && po.x == 7 && po.y == 8, "RadialBrush GetOriginOffset");
                ((pt_get_fn)rvt[12])(rb, (D2D1_POINT_2F *)g_ro_page);
                ID2D1GradientStopCollection *g2 = NULL;
                ID2D1RadialGradientBrush_GetGradientStopCollection(rb, &g2);
                CHECK(g2 == gsc, "RadialBrush GetGradientStopCollection");
                if (g2) ID2D1GradientStopCollection_Release(g2);
                ID2D1RadialGradientBrush_Release(rb);
            }
            ID2D1GradientStopCollection_Release(gsc);
        }

        /* ImageBrush */
        if (bmp) {
            D2D1_IMAGE_BRUSH_PROPERTIES ip = { { 1, 2, 10, 8 }, D2D1_EXTEND_MODE_CLAMP, D2D1_EXTEND_MODE_CLAMP, D2D1_INTERPOLATION_MODE_LINEAR };
            ID2D1ImageBrush *ib = NULL;
            hr = dc->lpVtbl->CreateImageBrush(dc, (struct ID2D1Image *)bmp, &ip, NULL, &ib);
            CHECK(hr == S_OK && ib != NULL, "CreateImageBrush hr=%#lx", (unsigned long)hr);
            if (ib) {
                check_qi_and_factory((IUnknown *)ib, &IID_ID2D1ImageBrush, (ID2D1Factory *)fac, "ImageBrush");
                void **ivt = *(void ***)ib;
                typedef void (WINAPI *ib_setsr_fn)(void *, const D2D1_RECT_F *);
                typedef void (WINAPI *ib_getsr_fn)(void *, D2D1_RECT_F *);
                typedef void (WINAPI *ib_getimg_fn)(void *, struct ID2D1Image **);
                D2D1_RECT_F rnew = { 2, 3, 12, 7 }, rout = { 0 };
                ((ib_setsr_fn)ivt[12])(ib, &rnew);
                ((ib_setsr_fn)ivt[12])(ib, (const D2D1_RECT_F *)g_noacc_page);
                ((ib_getsr_fn)ivt[17])(ib, &rout);
                ((ib_getsr_fn)ivt[17])(ib, (D2D1_RECT_F *)g_ro_page);
                CHECK(memcmp(&rnew, &rout, sizeof rnew) == 0, "ImageBrush Set/GetSourceRectangle");
                struct ID2D1Image *img_out = NULL;
                ((ib_getimg_fn)ivt[13])(ib, &img_out);
                CHECK(img_out == (struct ID2D1Image *)bmp, "ImageBrush GetImage");
                if (img_out) IUnknown_Release((IUnknown *)img_out);
                ((ib_getimg_fn)ivt[13])(ib, (struct ID2D1Image **)g_ro_page);
                IUnknown_Release((IUnknown *)ib);
            }
        }

        /* Layer + StateBlock + CommandList */
        ID2D1Layer *layer = NULL;
        D2D1_SIZE_F lsz = { 32, 64 };
        hr = ID2D1RenderTarget_CreateLayer(rt, &lsz, &layer);
        CHECK(hr == S_OK && layer != NULL, "CreateLayer hr=%#lx", (unsigned long)hr);
        if (layer) {
            check_qi_and_factory((IUnknown *)layer, &IID_ID2D1Layer, (ID2D1Factory *)fac, "Layer");
            void **lvt = *(void ***)layer;
            D2D1_SIZE_F gout = { 0, 0 };
            CHECK(((szf_get_fn)lvt[4])(layer, &gout) == &gout && gout.width == 32 && gout.height == 64, "Layer::GetSize");
            ((szf_get_fn)lvt[4])(layer, (D2D1_SIZE_F *)g_ro_page);
            IUnknown_Release((IUnknown *)layer);
        }

        ID2D1DrawingStateBlock1 *dsb = NULL;
        hr = ID2D1Factory1_CreateDrawingStateBlock(fac, NULL, NULL, &dsb);
        CHECK(hr == S_OK && dsb != NULL, "CreateDrawingStateBlock hr=%#lx", (unsigned long)hr);
        if (dsb) {
            check_qi_and_factory((IUnknown *)dsb, &IID_ID2D1DrawingStateBlock1, (ID2D1Factory *)fac, "StateBlock");
            IUnknown_Release((IUnknown *)dsb);
        }

        ID2D1CommandList *cl = NULL;
        hr = ID2D1DeviceContext_CreateCommandList(dc, &cl);
        CHECK(hr == S_OK && cl != NULL, "CreateCommandList hr=%#lx", (unsigned long)hr);
        if (cl) {
            check_qi_and_factory((IUnknown *)cl, &IID_ID2D1CommandList, (ID2D1Factory *)fac, "CommandList");
            IUnknown_Release((IUnknown *)cl);
        }

        if (bmp) IUnknown_Release((IUnknown *)bmp);
        if (cc) IUnknown_Release((IUnknown *)cc);
        IUnknown_Release((IUnknown *)dc);
    }
    if (dev) IUnknown_Release((IUnknown *)dev);
    md3d_rel(mdev);
    ID2D1Factory1_Release(fac);
}

/* ============================================================================
 * 2. IOCP (H34-CIO-01 + H34-CIO-07 #1): eventfd signal/drain under SIG_SUSPEND
 * ============================================================================ */
typedef struct {
    HANDLE target;
    volatile LONG stop;
} SuspendStormCtx;

static DWORD WINAPI suspend_storm_thread(LPVOID arg)
{
    SuspendStormCtx *c = (SuspendStormCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (SuspendThread(c->target) != (DWORD)-1)
            ResumeThread(c->target);
        Sleep(0);
    }
    return 0;
}

static void test_iocp_cancel_eintr(void)
{
    char pname[128];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\tt_h34_iocp_%lu", (unsigned long)GetCurrentProcessId());

    HANDLE self_h = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self_h,
                    THREAD_SUSPEND_RESUME, FALSE, 0);
    CHECK(self_h != NULL, "DuplicateHandle(self thread)");

    SuspendStormCtx storm = { self_h, 0 };
    HANDLE sth = self_h ? CreateThread(NULL, 0, suspend_storm_thread, &storm, 0, NULL) : NULL;

    int all_ok = 1;
    for (int round = 0; round < 12; round++) {
        HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                      1, 4096, 4096, 0, NULL);
        if (srv == INVALID_HANDLE_VALUE) { all_ok = 0; break; }
        HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                                 OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); all_ok = 0; break; }

        HANDLE iocp = CreateIoCompletionPort(srv, NULL, 0x42, 1);
        if (!iocp) { CloseHandle(cli); CloseHandle(srv); all_ok = 0; break; }

        OVERLAPPED ov1, ov2, ov3;
        memset(&ov1, 0, sizeof ov1);
        memset(&ov2, 0, sizeof ov2);
        memset(&ov3, 0, sizeof ov3);
        ov1.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        ov2.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        ov3.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);

        uint32_t b1 = 0, b2 = 0, b3 = 0;
        DWORD rd = 0;
        BOOL r1 = ReadFile(srv, &b1, sizeof b1, &rd, &ov1);
        BOOL r2 = ReadFile(srv, &b2, sizeof b2, &rd, &ov2);
        BOOL r3 = ReadFile(srv, &b3, sizeof b3, &rd, &ov3);
        if (r1 || GetLastError() != ERROR_IO_PENDING ||
            r2 || GetLastError() != ERROR_IO_PENDING ||
            r3 || GetLastError() != ERROR_IO_PENDING) {
            all_ok = 0;
        }

        /* Cancel head ov1: triggers cancel_shard (p->cancel) + pend_unlink_chain_locked (b->cancel for ov2) */
        if (!CancelIoEx(srv, &ov1)) all_ok = 0;

        /* Write payload for ov2 */
        uint32_t tx = 0x34010000u | (uint32_t)round;
        DWORD wr = 0;
        OVERLAPPED ovw;
        memset(&ovw, 0, sizeof ovw);
        ovw.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        BOOL rw = WriteFile(cli, &tx, sizeof tx, &wr, &ovw);
        if (!rw && GetLastError() == ERROR_IO_PENDING)
            GetOverlappedResult(cli, &ovw, &wr, TRUE);

        /* Cancel tail ov3 */
        if (!CancelIoEx(srv, &ov3)) all_ok = 0;

        int got1 = 0, got2 = 0, got3 = 0;
        for (int k = 0; k < 3; k++) {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            LPOVERLAPPED pov = NULL;
            BOOL ok = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 5000);
            if (!pov) { all_ok = 0; break; }
            if (pov == &ov1) {
                if (ok || GetLastError() != ERROR_OPERATION_ABORTED) all_ok = 0;
                got1 = 1;
            } else if (pov == &ov2) {
                if (!ok || bytes != sizeof tx || b2 != tx) all_ok = 0;
                got2 = 1;
            } else if (pov == &ov3) {
                if (ok || GetLastError() != ERROR_OPERATION_ABORTED) all_ok = 0;
                got3 = 1;
            }
        }
        if (!got1 || !got2 || !got3) all_ok = 0;

        /* Queue one more pending read and CloseHandle(srv) directly (must drain promptly) */
        OVERLAPPED ov4;
        memset(&ov4, 0, sizeof ov4);
        ov4.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        uint32_t b4 = 0;
        (void)ReadFile(srv, &b4, sizeof b4, &rd, &ov4);
        DWORD t0 = GetTickCount();
        CloseHandle(srv);
        if (GetTickCount() - t0 > 5000) all_ok = 0;

        CloseHandle(cli);
        CloseHandle(iocp);
        CloseHandle(ov1.hEvent);
        CloseHandle(ov2.hEvent);
        CloseHandle(ov3.hEvent);
        CloseHandle(ov4.hEvent);
        CloseHandle(ovw.hEvent);
        if (!all_ok) break;
    }

    if (sth) {
        InterlockedExchange(&storm.stop, 1);
        WaitForSingleObject(sth, 5000);
        CloseHandle(sth);
    }
    if (self_h) CloseHandle(self_h);
    CHECK(all_ok, "H34-CIO-01/07 chained IOCP cancel+unlink+close under SIG_SUSPEND storm");
}

/* ============================================================================
 * 3. DirectComposition (H34-PERF-10)
 * ============================================================================ */
static const GUID IID_IDCompDesktop_t = { 0x5f4633fe, 0x1e08, 0x4cb8, { 0x8c, 0x75, 0xce, 0x24, 0x33, 0x3f, 0x56, 0x02 } };
static const GUID IID_IDCompDevice3_t = { 0x0987cb06, 0xf916, 0x48bf, { 0x8d, 0x35, 0xce, 0x76, 0x41, 0x78, 0x1b, 0xd9 } };
static const GUID IID_IDCompVisual_t  = { 0x4d93059d, 0x097b, 0x4651, { 0x9a, 0x60, 0xf0, 0xf2, 0x51, 0x16, 0xe2, 0xf3 } };
static const GUID IID_IDCompTarget_t  = { 0xeacdd04c, 0x117e, 0x4e17, { 0x88, 0xf4, 0xd1, 0xb1, 0x2b, 0x0e, 0x3d, 0x89 } };
static const GUID IID_IDCompClip_t    = { 0x9842ad7d, 0xd9cf, 0x4908, { 0xae, 0xd7, 0x48, 0xb5, 0x1d, 0xa5, 0xe7, 0xc2 } };

typedef struct {
    int64_t last;
    uint32_t num, den;
    int64_t now, freq, next;
} DcFrameStats;

typedef struct { float l, t, r, b; } DcRectF;
typedef struct { float m11, m12, m21, m22, dx, dy; } DcM3x2;

typedef struct { void **vt; } DcObj;

static void test_dcomp_perf10(void)
{
    HMODULE hd = LoadLibraryA("dcomp.dll");
    CHECK(hd != NULL, "LoadLibraryA(dcomp.dll)");
    if (!hd) return;

    typedef HRESULT (WINAPI *p_cd2_t)(IUnknown *, REFIID, void **);
    typedef HRESULT (WINAPI *p_csh_t)(DWORD, void *, HANDLE *);
    p_cd2_t pCreateDev2 = (p_cd2_t)(void *)GetProcAddress(hd, "DCompositionCreateDevice2");
    p_csh_t pCreateSH   = (p_csh_t)(void *)GetProcAddress(hd, "DCompositionCreateSurfaceHandle");
    CHECK(pCreateDev2 && pCreateSH, "dcomp exports resolved");
    if (!pCreateDev2 || !pCreateSH) { FreeLibrary(hd); return; }

    DcObj *dev = NULL;
    HRESULT hr = pCreateDev2(NULL, &IID_IDCompDesktop_t, (void **)&dev);
    CHECK(hr == S_OK && dev != NULL, "DCompositionCreateDevice2 hr=%#lx", (unsigned long)hr);
    if (!dev) { FreeLibrary(hd); return; }

    /* core_qi fault safety + Device3 QI */
    typedef HRESULT (WINAPI *qi_fn)(void *, REFIID, void **);
    typedef ULONG (WINAPI *rel_fn)(void *);
    typedef HRESULT (WINAPI *commit_fn)(void *);
    typedef HRESULT (WINAPI *stats_fn)(void *, DcFrameStats *);
    typedef HRESULT (WINAPI *mkvis_fn)(void *, void **);
    typedef HRESULT (WINAPI *mkclip_fn)(void *, void **);
    typedef HRESULT (WINAPI *mktgt_fn)(void *, HWND, BOOL, void **);
    typedef HRESULT (WINAPI *mksfh_fn)(void *, HANDLE, void **);

    void *q = (void *)(uintptr_t)0x1234;
    CHECK(((qi_fn)dev->vt[0])(dev, &IID_IDCompDevice3_t, &q) == S_OK && q != NULL, "dcomp core_qi Device3");
    if (q) ((rel_fn)((DcObj *)q)->vt[2])(q);
    q = (void *)(uintptr_t)0x1234;
    CHECK(((qi_fn)dev->vt[0])(dev, &IID_Bogus_t, &q) == E_NOINTERFACE && q == NULL, "dcomp core_qi bogus");
    CHECK(((qi_fn)dev->vt[0])(dev, &IID_IDCompDesktop_t, NULL) == E_POINTER, "dcomp core_qi NULL out");
    CHECK(((qi_fn)dev->vt[0])(dev, &IID_IDCompDesktop_t, (void **)g_ro_page) == E_POINTER, "dcomp core_qi RO out");
    q = (void *)(uintptr_t)0x1234;
    CHECK(((qi_fn)dev->vt[0])(dev, (REFIID)g_noacc_page, &q) == E_POINTER && q == NULL, "dcomp core_qi NOACCESS iid");

    /* core_stats valid + NULL + RO + NOACCESS */
    DcFrameStats fs;
    memset(&fs, 0, sizeof fs);
    CHECK(((stats_fn)dev->vt[5])(dev, &fs) == S_OK && fs.freq == 10000000 && fs.num > 0 && fs.den > 0,
          "dcomp core_stats valid (freq=%lld %u/%u)", (long long)fs.freq, fs.num, fs.den);
    CHECK(((stats_fn)dev->vt[5])(dev, NULL) == E_INVALIDARG, "dcomp core_stats NULL");
    CHECK(((stats_fn)dev->vt[5])(dev, (DcFrameStats *)g_ro_page) == E_INVALIDARG, "dcomp core_stats RO");
    CHECK(((stats_fn)dev->vt[5])(dev, (DcFrameStats *)g_noacc_page) == E_INVALIDARG, "dcomp core_stats NOACCESS");
    if (g_straddle_base) {
        uint8_t *sp = g_straddle_base + 4088; /* 8 bytes RW + 32 bytes RO for 40-byte FrameStats */
        memset(sp, 0x5A, 8);
        CHECK(((stats_fn)dev->vt[5])(dev, (DcFrameStats *)sp) == E_INVALIDARG, "dcomp core_stats straddle RW->RO");
        uint8_t expect[8];
        memset(expect, 0x5A, 8);
        CHECK(memcmp(sp, expect, 8) == 0, "dcomp core_stats straddle did not clobber RW prefix");
    }

    /* Build visual tree with 40 content visuals (>32 SBO) and Commit 100x */
    HWND hw = CreateWindowExA(0, "STATIC", "h34_dcomp", WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExA for dcomp target");
    if (hw) {
        /* IDCompositionDesktopDevice vtable: 0..2 IUnk, 3 Commit, 4 WaitForCommit, 5 GetFrameStats,
         * 6 CreateVisual, 7 CreateSurfaceFactory, 8 CreateSurface, 9 CreateVirtualSurface,
         * 10..20 Transforms, 21 CreateEffectGroup, 22 CreateRectangleClip, 23 CreateAnimation,
         * 24 CreateTargetForHwnd, 25 CreateSurfaceFromHandle */
        DcObj *tgt = NULL, *root = NULL, *clip = NULL;
        CHECK(((mktgt_fn)dev->vt[24])(dev, hw, TRUE, (void **)&tgt) == S_OK && tgt != NULL, "CreateTargetForHwnd");
        CHECK(((mkvis_fn)dev->vt[6])(dev, (void **)&root) == S_OK && root != NULL, "CreateVisual root");
        CHECK(((mkclip_fn)dev->vt[22])(dev, (void **)&clip) == S_OK && clip != NULL, "CreateRectangleClip");

        if (tgt && root && clip) {
            /* Obj::answer fault safety */
            CHECK(((qi_fn)root->vt[0])(root, &IID_IDCompVisual_t, (void **)g_ro_page) == E_POINTER, "Visual QI RO");
            CHECK(((qi_fn)tgt->vt[0])(tgt, &IID_IDCompTarget_t, (void **)g_ro_page) == E_POINTER, "Target QI RO");
            CHECK(((qi_fn)clip->vt[0])(clip, &IID_IDCompClip_t, (void **)g_ro_page) == E_POINTER, "RectClip QI RO");

            typedef HRESULT (WINAPI *setroot_fn)(void *, void *);
            typedef HRESULT (WINAPI *setf_fn)(void *, float);
            typedef HRESULT (WINAPI *setm_fn)(void *, const DcM3x2 *);
            typedef HRESULT (WINAPI *setr_fn)(void *, const DcRectF *);
            typedef HRESULT (WINAPI *seto_fn)(void *, void *);
            typedef HRESULT (WINAPI *addv_fn)(void *, void *, BOOL, void *);

            CHECK(((setroot_fn)tgt->vt[3])(tgt, root) == S_OK, "Target::SetRoot");
            CHECK(((setf_fn)clip->vt[4])(clip, 1.0f) == S_OK, "RectClip::SetLeft");
            CHECK(((setf_fn)clip->vt[4])(clip, 0.0f / 0.0f) == E_INVALIDARG, "RectClip::SetLeft NaN");

            HANDLE sh = NULL;
            DcObj *content = NULL;
            if (pCreateSH(0x3u, NULL, &sh) == S_OK && sh)
                ((mksfh_fn)dev->vt[25])(dev, sh, (void **)&content);

            enum { N_KIDS = 40 };
            DcObj *kids[N_KIDS];
            memset(kids, 0, sizeof kids);
            int kids_ok = 1;
            for (int i = 0; i < N_KIDS; i++) {
                if (((mkvis_fn)dev->vt[6])(dev, (void **)&kids[i]) != S_OK || !kids[i]) { kids_ok = 0; break; }
                /* IDCompositionVisual: 3 SetOffsetXA, 4 SetOffsetX, 5 SetOffsetYA, 6 SetOffsetY,
                 * 7 SetTransformO, 8 SetTransform, 14 SetClip(rect), 15 SetContent, 16 AddVisual */
                if (((setf_fn)kids[i]->vt[4])(kids[i], (float)i) != S_OK) kids_ok = 0;
                if (((setf_fn)kids[i]->vt[6])(kids[i], (float)(i * 2)) != S_OK) kids_ok = 0;
                if (content && ((seto_fn)kids[i]->vt[15])(kids[i], content) != S_OK) kids_ok = 0;
                if (((addv_fn)root->vt[16])(root, kids[i], TRUE, NULL) != S_OK) kids_ok = 0;
            }
            CHECK(kids_ok, "built 40-visual tree with content");

            DcM3x2 xm = { 1, 0, 0, 1, 0, 0 };
            DcRectF cr = { 0, 0, 32, 32 };
            int commits_ok = 1;
            for (int f = 0; f < 100; f++) {
                xm.dx = (float)f;
                cr.r = 32.0f + (float)(f & 7);
                if (((setf_fn)root->vt[4])(root, (float)f) != S_OK) commits_ok = 0;
                if (((setm_fn)root->vt[8])(root, &xm) != S_OK) commits_ok = 0;
                if (((setr_fn)root->vt[14])(root, &cr) != S_OK) commits_ok = 0;
                if (((commit_fn)dev->vt[3])(dev) != S_OK) { commits_ok = 0; break; }
            }
            CHECK(commits_ok, "H34-PERF-10 100x Commit() with 40 content visuals reusing spare_scene");

            for (int i = 0; i < N_KIDS; i++) if (kids[i]) ((rel_fn)kids[i]->vt[2])(kids[i]);
            if (content) ((rel_fn)content->vt[2])(content);
            if (sh) CloseHandle(sh);
        }
        if (clip) ((rel_fn)clip->vt[2])(clip);
        if (root) ((rel_fn)root->vt[2])(root);
        if (tgt) ((rel_fn)tgt->vt[2])(tgt);
        DestroyWindow(hw);
    }

    ((rel_fn)dev->vt[2])(dev);
    FreeLibrary(hd);
}

/* ============================================================================
 * 4. D3D10 (H34-AV-04 + H35-SC-08): fx_vec_xfer & fx_matrix_xfer
 * ============================================================================ */
typedef struct { void **lpVtbl; LONG refs; } DummyD3D10Dev;
static HRESULT WINAPI d10_qi(void *p, REFIID r, void **o) { (void)p; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI d10_add(void *p) { return (ULONG)InterlockedIncrement(&((DummyD3D10Dev *)p)->refs); }
static ULONG WINAPI d10_rel(void *p) { return (ULONG)InterlockedDecrement(&((DummyD3D10Dev *)p)->refs); }
static void *g_d10_vt[3] = { (void *)d10_qi, (void *)d10_add, (void *)d10_rel };

static void test_d3d10_fx_xfer(void)
{
    HMODULE h10 = LoadLibraryA("d3d10.dll");
    CHECK(h10 != NULL, "LoadLibraryA(d3d10.dll)");
    if (!h10) return;

    typedef HRESULT (WINAPI *p_comp_t)(void *, SIZE_T, LPCSTR, const D3D10_SHADER_MACRO *, ID3D10Include *, UINT, UINT, ID3D10Blob **, ID3D10Blob **);
    typedef HRESULT (WINAPI *p_cfx_t)(void *, SIZE_T, UINT, ID3D10Device *, ID3D10EffectPool *, ID3D10Effect **);
    p_comp_t pComp = (p_comp_t)(void *)GetProcAddress(h10, "D3D10CompileEffectFromMemory");
    p_cfx_t pCreate = (p_cfx_t)(void *)GetProcAddress(h10, "D3D10CreateEffectFromMemory");
    CHECK(pComp && pCreate, "d3d10 exports resolved");
    if (!pComp || !pCreate) { FreeLibrary(h10); return; }

    const char *hlsl =
        "cbuffer CB0 {\n"
        "  float4 g_vecs[8];\n"
        "  float4x4 g_mats[4];\n"
        "};\n"
        "float4 vs(float4 p : POSITION) : SV_Position { return mul(p, g_mats[0]) + g_vecs[0]; }\n"
        "technique10 T { pass P { SetVertexShader(CompileShader(vs_4_0, vs())); } }\n";

    ID3D10Blob *blob = NULL, *errs = NULL;
    HRESULT hr = pComp((void *)hlsl, strlen(hlsl), "h35_sc08.fx", NULL, NULL, 0, 0, &blob, &errs);
    CHECK(hr == S_OK && blob != NULL, "D3D10CompileEffectFromMemory hr=%#lx", (unsigned long)hr);
    if (blob) {
        DummyD3D10Dev dev = { g_d10_vt, 1 };
        ID3D10Effect *fx = NULL;
        hr = pCreate(ID3D10Blob_GetBufferPointer(blob), ID3D10Blob_GetBufferSize(blob), 0, (ID3D10Device *)&dev, NULL, &fx);
        CHECK(hr == S_OK && fx != NULL, "D3D10CreateEffectFromMemory hr=%#lx", (unsigned long)hr);
        if (fx) {
            ID3D10EffectVariable *v_raw = ID3D10Effect_GetVariableByName(fx, "g_vecs");
            ID3D10EffectVectorVariable *vv = v_raw ? ID3D10EffectVariable_AsVector(v_raw) : NULL;
            CHECK(vv && ID3D10EffectVectorVariable_IsValid(vv), "g_vecs AsVector valid");
            if (vv) {
                float vin[32], vout[32];
                for (int i = 0; i < 32; i++) vin[i] = (float)(i + 1) * 0.5f;
                memset(vout, 0, sizeof vout);
                CHECK(ID3D10EffectVectorVariable_SetFloatVectorArray(vv, vin, 0, 8) == S_OK, "SetFloatVectorArray(0,8)");
                CHECK(ID3D10EffectVectorVariable_GetFloatVectorArray(vv, vout, 0, 8) == S_OK &&
                      memcmp(vin, vout, sizeof vin) == 0, "GetFloatVectorArray roundtrip");
                CHECK(ID3D10EffectVectorVariable_SetFloatVectorArray(vv, NULL, 0, 0) == S_OK, "SetFloatVectorArray(n=0)");
                /* Uncapped checked bounds & overflow guards */
                CHECK(ID3D10EffectVectorVariable_SetFloatVectorArray(vv, vin, 0x05000000u, 1) == E_INVALIDARG, "vec large off");
                CHECK(ID3D10EffectVectorVariable_SetFloatVectorArray(vv, vin, 0xFFFFFFF8u, 16) == E_INVALIDARG, "vec wrap off+n");
                CHECK(ID3D10EffectVectorVariable_SetFloatVectorArray(vv, vin, 0, 0x40000000u) == E_INVALIDARG, "vec mul overflow");
                CHECK(ID3D10EffectVectorVariable_GetFloatVectorArray(vv, (float *)g_ro_page, 0, 1) == E_INVALIDARG, "vec RO out");
                CHECK(ID3D10EffectVectorVariable_SetFloatVectorArray(vv, (float *)g_noacc_page, 0, 1) == E_INVALIDARG, "vec NOACCESS in");
            }

            ID3D10EffectVariable *m_raw = ID3D10Effect_GetVariableByName(fx, "g_mats");
            ID3D10EffectMatrixVariable *mv = m_raw ? ID3D10EffectVariable_AsMatrix(m_raw) : NULL;
            CHECK(mv && ID3D10EffectMatrixVariable_IsValid(mv), "g_mats AsMatrix valid");
            if (mv) {
                float min[64], mout[64];
                for (int i = 0; i < 64; i++) min[i] = (float)(i + 10);
                memset(mout, 0, sizeof mout);
                CHECK(ID3D10EffectMatrixVariable_SetMatrixArray(mv, min, 0, 4) == S_OK, "SetMatrixArray(0,4)");
                CHECK(ID3D10EffectMatrixVariable_GetMatrixArray(mv, mout, 0, 4) == S_OK &&
                      memcmp(min, mout, sizeof min) == 0, "GetMatrixArray roundtrip");
                CHECK(ID3D10EffectMatrixVariable_SetMatrixTransposeArray(mv, min, 1, 2) == S_OK, "SetMatrixTransposeArray(1,2)");
                memset(mout, 0, sizeof mout);
                CHECK(ID3D10EffectMatrixVariable_GetMatrixTransposeArray(mv, mout, 1, 2) == S_OK &&
                      memcmp(min, mout, 32 * sizeof(float)) == 0, "GetMatrixTransposeArray roundtrip");
                CHECK(ID3D10EffectMatrixVariable_SetMatrixArray(mv, NULL, 0, 0) == S_OK, "SetMatrixArray(n=0)");
                /* Uncapped checked bounds & overflow guards */
                CHECK(ID3D10EffectMatrixVariable_SetMatrixArray(mv, min, 0x02000000u, 1) == E_INVALIDARG, "mat large off");
                CHECK(ID3D10EffectMatrixVariable_SetMatrixArray(mv, min, 0xFFFFFFFCu, 8) == E_INVALIDARG, "mat wrap off+n");
                CHECK(ID3D10EffectMatrixVariable_SetMatrixArray(mv, min, 0, 0x10000001u) == E_INVALIDARG, "mat mul overflow");
                CHECK(ID3D10EffectMatrixVariable_GetMatrixArray(mv, (float *)g_ro_page, 0, 1) == E_INVALIDARG, "mat RO out");
                CHECK(ID3D10EffectMatrixVariable_SetMatrixArray(mv, (float *)g_noacc_page, 0, 1) == E_INVALIDARG, "mat NOACCESS in");
            }
            ID3D10Effect_Release(fx);
        }
        CHECK(dev.refs == 1, "DummyD3D10Dev refcount balanced (%ld)", (long)dev.refs);
        ID3D10Blob_Release(blob);
    }
    if (errs) ID3D10Blob_Release(errs);
    FreeLibrary(h10);
}

int main(void)
{
    DWORD oldp = 0;
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_straddle_base = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_ro_page && g_noacc_page && g_straddle_base, "VirtualAlloc guard pages");
    if (g_ro_page) VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    if (g_straddle_base) VirtualProtect(g_straddle_base + 4096, 4096, PAGE_READONLY, &oldp);

    test_d2d1_perf02_perf07();
    test_iocp_cancel_eintr();
    test_dcomp_perf10();
    test_d3d10_fx_xfer();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_noacc_page) VirtualFree(g_noacc_page, 0, MEM_RELEASE);
    if (g_straddle_base) VirtualFree(g_straddle_base, 0, MEM_RELEASE);

    if (g_fail == 0) {
        printf("TEST_H34_P1_D2D_IOCP_G_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H34_P1_D2D_IOCP_G_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
