/*
 * Bug Hunt 31 P2 Graphics Tail regression tests (H31-GFX-07 + H31-GFX-08):
 *   1. H31-GFX-07 [P2] #1 (D2D1):
 *      - d2d::Com::qi, BrushT::brush_qi, Layer::QueryInterface, GradientStops::QueryInterface
 *        reject NULL / PAGE_READONLY / PAGE_NOACCESS out and NULL / PAGE_NOACCESS iid with
 *        E_POINTER and zero refcount leaks.
 *      - Brush getters/setters (SolidBrush, LinearBrush, RadialBrush, BitmapBrush, ImageBrush),
 *        Layer::GetSize/GetFactory, Bitmap getters, GradientStops::GetGradientStops, and
 *        BitmapRTObj::GetBitmap safely handle NULL / PAGE_READONLY / PAGE_NOACCESS pointers.
 *   2. H31-GFX-07 [P2] #3 (DirectWrite):
 *      - EllipsisSign::QueryInterface/GetMetrics/GetOverhangMetrics/GetBreakConditions
 *        reject NULL / PAGE_READONLY / PAGE_NOACCESS output pointers cleanly.
 *      - ColorGlyphRunEnumerator(1)::QueryInterface/MoveNext/GetCurrentRun
 *        reject NULL / PAGE_READONLY / PAGE_NOACCESS output pointers cleanly without corrupting
 *        enumerator iteration state.
 *   3. H31-GFX-08 [P2] #2 (Wayland apply_dialog):
 *      - Owned-window chain deeper than 64 (>70 windows) preserves ownership (and Wayland
 *        parent_sent when connected to a Wayland compositor) without hitting an artificial cap.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <initguid.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite_3.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static const GUID IID_ID3D11Device_         = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Device1_        = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID IID_ID3D11DeviceContext1_ = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID IID_IDXGIDevice_          = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID IID_ID2D1GeometryRealization_ = { 0xa16907d7, 0xbc02, 0x4801, { 0x99, 0xe8, 0x8c, 0xf7, 0xf4, 0x85, 0xf7, 0x74 } };

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }
static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_addref(void *p) { return ((ULONG (WINAPI *)(void *))vt_slot(p, 1))(p); }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }
static ULONG get_refcount(void *p) { com_addref(p); return com_rel(p); }
static HRESULT com_qi(void *p, const GUID *iid, void **out) { return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(p, 0))(p, iid, out); }

/* MSVC ABI struct-return convention (hidden out-ptr after this) */
typedef D2D1_COLOR_F *(WINAPI *color_fn)(void *, D2D1_COLOR_F *);
typedef D2D1_POINT_2F *(WINAPI *point_f_fn)(void *, D2D1_POINT_2F *);
typedef D2D1_SIZE_F *(WINAPI *size_f_fn)(void *, D2D1_SIZE_F *);
typedef D2D1_SIZE_U *(WINAPI *size_u_fn)(void *, D2D1_SIZE_U *);
typedef D2D1_PIXEL_FORMAT *(WINAPI *pf_fn)(void *, D2D1_PIXEL_FORMAT *);

/* ---------------- Minimal Mock D3D11/DXGI device (GPU-free) ---------------- */
typedef struct MockD3D {
    void **vt;
    LONG refs;
    int kind;
} MockD3D;

static void *g_dev_vt[64];
static void *g_ctx_vt[140];
static void *g_res_vt[8];

static MockD3D *md3d_new(void **vt, int kind)
{
    MockD3D *o = (MockD3D *)calloc(1, sizeof *o);
    o->vt = vt;
    o->refs = 1;
    o->kind = kind;
    return o;
}
static ULONG WINAPI md3d_addref(MockD3D *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI md3d_release(MockD3D *o)
{
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) free(o);
    return (ULONG)r;
}
static HRESULT WINAPI md3d_qi(MockD3D *o, const GUID *iid, void **out)
{
    *out = NULL;
    if (guid_eq(iid, &IID_IUnknown)) { md3d_addref(o); *out = o; return S_OK; }
    if (o->kind == 1 && (guid_eq(iid, &IID_ID3D11Device_) || guid_eq(iid, &IID_ID3D11Device1_) || guid_eq(iid, &IID_IDXGIDevice_))) {
        md3d_addref(o); *out = o; return S_OK;
    }
    if (o->kind == 2 && guid_eq(iid, &IID_ID3D11DeviceContext1_)) { md3d_addref(o); *out = o; return S_OK; }
    return E_NOINTERFACE;
}
static HRESULT WINAPI md3d_create_buf(MockD3D *d, const void *desc, const void *init, void **out)
{ (void)d; (void)desc; (void)init; *out = md3d_new(g_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_create_shader(MockD3D *d, const void *code, SIZE_T n, void *cl, void **out)
{ (void)d; (void)code; (void)n; (void)cl; *out = md3d_new(g_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_create_state(MockD3D *d, const void *desc, void **out)
{ (void)d; (void)desc; *out = md3d_new(g_res_vt, 3); return S_OK; }
static UINT WINAPI md3d_fl(MockD3D *d) { (void)d; return 0xb000; }
static HRESULT WINAPI md3d_removed(MockD3D *d) { (void)d; return S_OK; }
static void WINAPI md3d_imm_ctx(MockD3D *d, void **out) { (void)d; *out = md3d_new(g_ctx_vt, 2); }
static HRESULT WINAPI md3d_ctx_state(MockD3D *d, UINT f, const UINT *fl, UINT n, UINT sdk, const GUID *iid, UINT *ch, void **out)
{
    (void)d; (void)f; (void)fl; (void)n; (void)sdk; (void)iid;
    if (ch) *ch = 0xb000;
    *out = md3d_new(g_res_vt, 3);
    return S_OK;
}
static void init_d3d_vtables(void)
{
    g_res_vt[0] = (void *)md3d_qi; g_res_vt[1] = (void *)md3d_addref; g_res_vt[2] = (void *)md3d_release;
    g_ctx_vt[0] = (void *)md3d_qi; g_ctx_vt[1] = (void *)md3d_addref; g_ctx_vt[2] = (void *)md3d_release;
    g_dev_vt[0] = (void *)md3d_qi; g_dev_vt[1] = (void *)md3d_addref; g_dev_vt[2] = (void *)md3d_release;
    g_dev_vt[3] = (void *)md3d_create_buf; g_dev_vt[5] = (void *)md3d_create_buf;
    g_dev_vt[7] = (void *)md3d_create_buf; g_dev_vt[9] = (void *)md3d_create_buf;
    g_dev_vt[12] = (void *)md3d_create_shader; g_dev_vt[15] = (void *)md3d_create_shader;
    g_dev_vt[20] = (void *)md3d_create_state; g_dev_vt[22] = (void *)md3d_create_state;
    g_dev_vt[23] = (void *)md3d_create_state;
    g_dev_vt[37] = (void *)md3d_fl; g_dev_vt[39] = (void *)md3d_removed;
    g_dev_vt[40] = (void *)md3d_imm_ctx; g_dev_vt[47] = (void *)md3d_ctx_state;
}

static void check_bad_qi(void *obj, const GUID *valid_iid, void *ro, void *noacc, const char *name)
{
    ULONG rc0 = get_refcount(obj);
    void *out = (void *)(ULONG_PTR)0xdeadbeef;
    CHECK(com_qi(obj, valid_iid, NULL) == E_POINTER, "%s QI(valid, NULL)", name);
    CHECK(com_qi(obj, valid_iid, (void **)ro) == E_POINTER, "%s QI(valid, RO)", name);
    CHECK(com_qi(obj, valid_iid, (void **)noacc) == E_POINTER, "%s QI(valid, NOACCESS)", name);
    CHECK(com_qi(obj, NULL, &out) == E_POINTER && out == NULL, "%s QI(NULL, out)", name);
    out = (void *)(ULONG_PTR)0xdeadbeef;
    CHECK(com_qi(obj, (const GUID *)noacc, &out) == E_POINTER && out == NULL, "%s QI(NOACCESS, out)", name);
    CHECK(com_qi(obj, NULL, (void **)ro) == E_POINTER, "%s QI(NULL, RO)", name);
    CHECK(com_qi(obj, (const GUID *)noacc, (void **)noacc) == E_POINTER, "%s QI(NOACCESS, NOACCESS)", name);
    CHECK(get_refcount(obj) == rc0, "%s QI bad-ptr refcount leaked (%lu -> %lu)", name, (unsigned long)rc0, (unsigned long)get_refcount(obj));

    out = NULL;
    CHECK(com_qi(obj, valid_iid, &out) == S_OK && out != NULL, "%s QI(valid, valid)", name);
    if (out) com_rel(out);
    CHECK(get_refcount(obj) == rc0, "%s QI valid refcount mismatch", name);
}

/* ---------------- 1. D2D1 probes (H31-GFX-07 #1) ---------------- */
static void test_d2d1_probes(void *ro, void *noacc)
{
    init_d3d_vtables();
    ID2D1Factory1 *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory1 hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    /* Com::qi via RectangleGeometry */
    D2D1_RECT_F rc = { 1, 2, 30, 40 };
    ID2D1RectangleGeometry *rg = NULL;
    hr = ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)fac, &rc, &rg);
    CHECK(hr == S_OK && rg != NULL, "CreateRectangleGeometry hr=%#lx", (unsigned long)hr);
    if (rg) {
        check_bad_qi(rg, &IID_ID2D1RectangleGeometry, ro, noacc, "RectangleGeometry");
        com_rel(rg);
    }

    MockD3D *mdev = md3d_new(g_dev_vt, 1);
    ID2D1Device *dev = NULL;
    hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)mdev, &dev);
    CHECK(hr == S_OK && dev != NULL, "CreateDevice hr=%#lx", (unsigned long)hr);
    if (!dev) { com_rel(mdev); com_rel(fac); return; }

    ID2D1DeviceContext *dc = NULL;
    hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(hr == S_OK && dc != NULL, "CreateDeviceContext hr=%#lx", (unsigned long)hr);
    if (!dc) { com_rel(dev); com_rel(mdev); com_rel(fac); return; }

    ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dc;

    /* SolidColorBrush */
    D2D1_COLOR_F col = { 0.25f, 0.5f, 0.75f, 1.0f };
    ID2D1SolidColorBrush *sb = NULL;
    hr = ID2D1RenderTarget_CreateSolidColorBrush(rt, &col, NULL, &sb);
    CHECK(hr == S_OK && sb != NULL, "CreateSolidColorBrush hr=%#lx", (unsigned long)hr);
    if (sb) {
        check_bad_qi(sb, &IID_ID2D1SolidColorBrush, ro, noacc, "SolidBrush");
        check_bad_qi(sb, &IID_ID2D1Brush, ro, noacc, "SolidBrush(Brush)");
        ULONG fac_rc = get_refcount(fac);
        ID2D1SolidColorBrush_GetFactory(sb, NULL);
        ID2D1SolidColorBrush_GetFactory(sb, (ID2D1Factory **)ro);
        ID2D1SolidColorBrush_GetFactory(sb, (ID2D1Factory **)noacc);
        CHECK(get_refcount(fac) == fac_rc, "SolidBrush::GetFactory bad ptr leaked factory ref");

        ID2D1SolidColorBrush_SetColor(sb, NULL);
        ID2D1SolidColorBrush_SetColor(sb, (const D2D1_COLOR_F *)noacc);
        color_fn get_col = (color_fn)(void *)sb->lpVtbl->GetColor;
        CHECK(get_col(sb, NULL) == NULL, "SolidBrush::GetColor(NULL)");
        CHECK(get_col(sb, (D2D1_COLOR_F *)ro) == (D2D1_COLOR_F *)ro, "SolidBrush::GetColor(RO)");
        CHECK(get_col(sb, (D2D1_COLOR_F *)noacc) == (D2D1_COLOR_F *)noacc, "SolidBrush::GetColor(NOACCESS)");
        D2D1_COLOR_F got = { 0 };
        CHECK(get_col(sb, &got) == &got && got.r == 0.25f && got.g == 0.5f && got.b == 0.75f && got.a == 1.0f,
              "SolidBrush::GetColor valid");

        D2D1_MATRIX_3X2_F xf = { 2, 0, 0, 3, 4, 5 }, xf_out = { 0 };
        ID2D1SolidColorBrush_SetTransform(sb, &xf);
        ID2D1SolidColorBrush_SetTransform(sb, NULL);
        ID2D1SolidColorBrush_SetTransform(sb, (const D2D1_MATRIX_3X2_F *)noacc);
        ID2D1SolidColorBrush_GetTransform(sb, NULL);
        ID2D1SolidColorBrush_GetTransform(sb, (D2D1_MATRIX_3X2_F *)ro);
        ID2D1SolidColorBrush_GetTransform(sb, (D2D1_MATRIX_3X2_F *)noacc);
        ID2D1SolidColorBrush_GetTransform(sb, &xf_out);
        CHECK(memcmp(&xf_out, &xf, sizeof xf) == 0, "BrushT::GetTransform valid");
        com_rel(sb);
    }

    /* GradientStops + LinearBrush + RadialBrush */
    D2D1_GRADIENT_STOP stops_in[2] = { { 0.0f, { 1, 0, 0, 1 } }, { 1.0f, { 0, 0, 1, 1 } } };
    ID2D1GradientStopCollection *gsc = NULL;
    hr = rt->lpVtbl->CreateGradientStopCollection(rt, stops_in, 2, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &gsc);
    CHECK(hr == S_OK && gsc != NULL, "CreateGradientStopCollection hr=%#lx", (unsigned long)hr);
    if (gsc) {
        check_bad_qi(gsc, &IID_ID2D1GradientStopCollection, ro, noacc, "GradientStops");
        ID2D1GradientStopCollection_GetGradientStops(gsc, NULL, 2);
        ID2D1GradientStopCollection_GetGradientStops(gsc, (D2D1_GRADIENT_STOP *)ro, 2);
        ID2D1GradientStopCollection_GetGradientStops(gsc, (D2D1_GRADIENT_STOP *)noacc, 2);
        D2D1_GRADIENT_STOP stops_out[2];
        memset(stops_out, 0, sizeof stops_out);
        ID2D1GradientStopCollection_GetGradientStops(gsc, stops_out, 2);
        CHECK(stops_out[0].color.r == 1.0f && stops_out[1].color.b == 1.0f, "GetGradientStops valid");

        D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES lp = { { 1.0f, 2.0f }, { 3.0f, 4.0f } };
        ID2D1LinearGradientBrush *lb = NULL;
        hr = ID2D1RenderTarget_CreateLinearGradientBrush(rt, &lp, NULL, gsc, &lb);
        CHECK(hr == S_OK && lb != NULL, "CreateLinearGradientBrush hr=%#lx", (unsigned long)hr);
        if (lb) {
            check_bad_qi(lb, &IID_ID2D1LinearGradientBrush, ro, noacc, "LinearBrush");
            point_f_fn get_sp = (point_f_fn)(void *)lb->lpVtbl->GetStartPoint;
            point_f_fn get_ep = (point_f_fn)(void *)lb->lpVtbl->GetEndPoint;
            D2D1_POINT_2F pt = { 0 };
            CHECK(get_sp(lb, NULL) == NULL && get_sp(lb, (D2D1_POINT_2F *)ro) == ro && get_sp(lb, (D2D1_POINT_2F *)noacc) == noacc, "LinearBrush::GetStartPoint bad");
            CHECK(get_ep(lb, NULL) == NULL && get_ep(lb, (D2D1_POINT_2F *)ro) == ro && get_ep(lb, (D2D1_POINT_2F *)noacc) == noacc, "LinearBrush::GetEndPoint bad");
            CHECK(get_sp(lb, &pt) == &pt && pt.x == 1.0f && pt.y == 2.0f, "LinearBrush::GetStartPoint valid");
            CHECK(get_ep(lb, &pt) == &pt && pt.x == 3.0f && pt.y == 4.0f, "LinearBrush::GetEndPoint valid");
            ULONG gsc_rc = get_refcount(gsc);
            ID2D1LinearGradientBrush_GetGradientStopCollection(lb, NULL);
            ID2D1LinearGradientBrush_GetGradientStopCollection(lb, (ID2D1GradientStopCollection **)ro);
            ID2D1LinearGradientBrush_GetGradientStopCollection(lb, (ID2D1GradientStopCollection **)noacc);
            CHECK(get_refcount(gsc) == gsc_rc, "LinearBrush::GetGradientStopCollection bad ptr leaked ref");
            ID2D1GradientStopCollection *g2 = NULL;
            ID2D1LinearGradientBrush_GetGradientStopCollection(lb, &g2);
            CHECK(g2 == gsc, "LinearBrush::GetGradientStopCollection valid");
            if (g2) com_rel(g2);
            com_rel(lb);
        }

        D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES rp = { { 5.0f, 6.0f }, { 7.0f, 8.0f }, 9.0f, 10.0f };
        ID2D1RadialGradientBrush *rb = NULL;
        hr = ID2D1RenderTarget_CreateRadialGradientBrush(rt, &rp, NULL, gsc, &rb);
        CHECK(hr == S_OK && rb != NULL, "CreateRadialGradientBrush hr=%#lx", (unsigned long)hr);
        if (rb) {
            check_bad_qi(rb, &IID_ID2D1RadialGradientBrush, ro, noacc, "RadialBrush");
            point_f_fn get_c = (point_f_fn)(void *)rb->lpVtbl->GetCenter;
            point_f_fn get_o = (point_f_fn)(void *)rb->lpVtbl->GetGradientOriginOffset;
            D2D1_POINT_2F pt = { 0 };
            CHECK(get_c(rb, NULL) == NULL && get_c(rb, (D2D1_POINT_2F *)ro) == ro && get_c(rb, (D2D1_POINT_2F *)noacc) == noacc, "RadialBrush::GetCenter bad");
            CHECK(get_o(rb, NULL) == NULL && get_o(rb, (D2D1_POINT_2F *)ro) == ro && get_o(rb, (D2D1_POINT_2F *)noacc) == noacc, "RadialBrush::GetGradientOriginOffset bad");
            CHECK(get_c(rb, &pt) == &pt && pt.x == 5.0f && pt.y == 6.0f, "RadialBrush::GetCenter valid");
            CHECK(get_o(rb, &pt) == &pt && pt.x == 7.0f && pt.y == 8.0f, "RadialBrush::GetGradientOriginOffset valid");
            ULONG gsc_rc = get_refcount(gsc);
            ID2D1RadialGradientBrush_GetGradientStopCollection(rb, NULL);
            ID2D1RadialGradientBrush_GetGradientStopCollection(rb, (ID2D1GradientStopCollection **)ro);
            ID2D1RadialGradientBrush_GetGradientStopCollection(rb, (ID2D1GradientStopCollection **)noacc);
            CHECK(get_refcount(gsc) == gsc_rc, "RadialBrush::GetGradientStopCollection bad ptr leaked ref");
            ID2D1GradientStopCollection *g2 = NULL;
            ID2D1RadialGradientBrush_GetGradientStopCollection(rb, &g2);
            CHECK(g2 == gsc, "RadialBrush::GetGradientStopCollection valid");
            if (g2) com_rel(g2);
            com_rel(rb);
        }
        com_rel(gsc);
    }

    /* Bitmap + BitmapBrush + ImageBrush */
    D2D1_SIZE_U bsz = { 8, 8 };
    D2D1_BITMAP_PROPERTIES bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.0f, 96.0f };
    ID2D1Bitmap *bmp = NULL;
    hr = ID2D1RenderTarget_CreateBitmap(rt, bsz, NULL, 0, &bp, &bmp);
    CHECK(hr == S_OK && bmp != NULL, "CreateBitmap hr=%#lx", (unsigned long)hr);
    if (bmp) {
        size_f_fn b_sz = (size_f_fn)(void *)bmp->lpVtbl->GetSize;
        size_u_fn b_psz = (size_u_fn)(void *)bmp->lpVtbl->GetPixelSize;
        pf_fn b_pf = (pf_fn)(void *)bmp->lpVtbl->GetPixelFormat;
        CHECK(b_sz(bmp, NULL) == NULL && b_sz(bmp, (D2D1_SIZE_F *)ro) == ro && b_sz(bmp, (D2D1_SIZE_F *)noacc) == noacc, "Bitmap::GetSize bad");
        CHECK(b_psz(bmp, NULL) == NULL && b_psz(bmp, (D2D1_SIZE_U *)ro) == ro && b_psz(bmp, (D2D1_SIZE_U *)noacc) == noacc, "Bitmap::GetPixelSize bad");
        CHECK(b_pf(bmp, NULL) == NULL && b_pf(bmp, (D2D1_PIXEL_FORMAT *)ro) == ro && b_pf(bmp, (D2D1_PIXEL_FORMAT *)noacc) == noacc, "Bitmap::GetPixelFormat bad");
        ID2D1Bitmap_GetDpi(bmp, (FLOAT *)ro, (FLOAT *)noacc);
        D2D1_SIZE_U pu = { 0 };
        CHECK(b_psz(bmp, &pu) == &pu && pu.width == 8 && pu.height == 8, "Bitmap::GetPixelSize valid");
        {
            ULONG fac_rc = get_refcount(fac);
            ID2D1Bitmap_GetFactory(bmp, NULL);
            ID2D1Bitmap_GetFactory(bmp, (ID2D1Factory **)ro);
            ID2D1Bitmap_GetFactory(bmp, (ID2D1Factory **)noacc);
            CHECK(get_refcount(fac) == fac_rc, "Bitmap::GetFactory bad ptr leaked factory ref");
            ID2D1Factory *f2 = NULL;
            ID2D1Bitmap_GetFactory(bmp, &f2);
            CHECK(f2 == (ID2D1Factory *)fac, "Bitmap::GetFactory valid");
            if (f2) com_rel(f2);
        }

        ID2D1BitmapBrush *bb = NULL;
        hr = rt->lpVtbl->CreateBitmapBrush(rt, bmp, NULL, NULL, &bb);
        CHECK(hr == S_OK && bb != NULL, "CreateBitmapBrush hr=%#lx", (unsigned long)hr);
        if (bb) {
            check_bad_qi(bb, &IID_ID2D1BitmapBrush, ro, noacc, "BitmapBrush");
            ULONG bmp_rc = get_refcount(bmp);
            ID2D1BitmapBrush_GetBitmap(bb, NULL);
            ID2D1BitmapBrush_GetBitmap(bb, (ID2D1Bitmap **)ro);
            ID2D1BitmapBrush_GetBitmap(bb, (ID2D1Bitmap **)noacc);
            CHECK(get_refcount(bmp) == bmp_rc, "BitmapBrush::GetBitmap bad ptr leaked ref");
            ID2D1Bitmap *b2 = NULL;
            ID2D1BitmapBrush_GetBitmap(bb, &b2);
            CHECK(b2 == bmp, "BitmapBrush::GetBitmap valid");
            if (b2) com_rel(b2);
            com_rel(bb);
        }

        D2D1_IMAGE_BRUSH_PROPERTIES ip = { { 0, 0, 8, 8 }, D2D1_EXTEND_MODE_CLAMP, D2D1_EXTEND_MODE_CLAMP, D2D1_INTERPOLATION_MODE_LINEAR };
        ID2D1ImageBrush *ib = NULL;
        hr = dc->lpVtbl->CreateImageBrush(dc, (void *)bmp, &ip, NULL, &ib);
        CHECK(hr == S_OK && ib != NULL, "CreateImageBrush hr=%#lx", (unsigned long)hr);
        if (ib) {
            check_bad_qi(ib, &IID_ID2D1ImageBrush, ro, noacc, "ImageBrush");
            ULONG bmp_rc = get_refcount(bmp);
            typedef void (WINAPI *get_img_fn)(void *, void **);
            typedef void (WINAPI *get_rect_fn)(void *, D2D1_RECT_F *);
            get_img_fn get_img = (get_img_fn)vt_slot(ib, 13);
            get_rect_fn get_rect = (get_rect_fn)vt_slot(ib, 17);
            get_img(ib, NULL);
            get_img(ib, (void **)ro);
            get_img(ib, (void **)noacc);
            CHECK(get_refcount(bmp) == bmp_rc, "ImageBrush::GetImage bad ptr leaked ref");
            get_rect(ib, NULL);
            get_rect(ib, (D2D1_RECT_F *)ro);
            get_rect(ib, (D2D1_RECT_F *)noacc);
            com_rel(ib);
        }
        com_rel(bmp);
    }

    /* Layer */
    D2D1_SIZE_F lsz = { 64.0f, 32.0f };
    ID2D1Layer *layer = NULL;
    hr = ID2D1RenderTarget_CreateLayer(rt, &lsz, &layer);
    CHECK(hr == S_OK && layer != NULL, "CreateLayer hr=%#lx", (unsigned long)hr);
    if (layer) {
        check_bad_qi(layer, &IID_ID2D1Layer, ro, noacc, "Layer");
        ULONG fac_rc = get_refcount(fac);
        ID2D1Layer_GetFactory(layer, NULL);
        ID2D1Layer_GetFactory(layer, (ID2D1Factory **)ro);
        ID2D1Layer_GetFactory(layer, (ID2D1Factory **)noacc);
        CHECK(get_refcount(fac) == fac_rc, "Layer::GetFactory bad ptr leaked ref");
        size_f_fn get_lsz = (size_f_fn)(void *)layer->lpVtbl->GetSize;
        CHECK(get_lsz(layer, NULL) == NULL && get_lsz(layer, (D2D1_SIZE_F *)ro) == ro && get_lsz(layer, (D2D1_SIZE_F *)noacc) == noacc, "Layer::GetSize bad");
        D2D1_SIZE_F got_sz = { 0 };
        CHECK(get_lsz(layer, &got_sz) == &got_sz && got_sz.width == 64.0f && got_sz.height == 32.0f, "Layer::GetSize valid");
        com_rel(layer);
    }

    /* Realization (CreateFilledGeometryRealization) */
    {
        ID2D1RectangleGeometry *rg2 = NULL;
        if (ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)fac, &rc, &rg2) == S_OK && rg2) {
            typedef HRESULT (WINAPI *create_filled_fn)(void *, void *, FLOAT, void **);
            int slot_filled = (int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *));
            void *real = NULL;
            hr = ((create_filled_fn)vt_slot(dc, slot_filled))(dc, rg2, 0.25f, &real);
            CHECK(hr == S_OK && real != NULL, "CreateFilledGeometryRealization hr=%#lx", (unsigned long)hr);
            if (real) {
                check_bad_qi(real, &IID_ID2D1GeometryRealization_, ro, noacc, "Realization");
                typedef void (WINAPI *get_fac_fn)(void *, ID2D1Factory **);
                get_fac_fn r_get_fac = (get_fac_fn)vt_slot(real, 3);
                ULONG fac_rc = get_refcount(fac);
                r_get_fac(real, NULL);
                r_get_fac(real, (ID2D1Factory **)ro);
                r_get_fac(real, (ID2D1Factory **)noacc);
                CHECK(get_refcount(fac) == fac_rc, "Realization::GetFactory bad ptr leaked factory ref");
                ID2D1Factory *f2 = NULL;
                r_get_fac(real, &f2);
                CHECK(f2 == (ID2D1Factory *)fac, "Realization::GetFactory valid");
                if (f2) com_rel(f2);
                com_rel(real);
            }
            com_rel(rg2);
        }
    }

    /* BitmapRTObj (CreateCompatibleRenderTarget) */
    D2D1_SIZE_F rtsz = { 16.0f, 16.0f };
    D2D1_PIXEL_FORMAT rtpf = { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED };
    ID2D1BitmapRenderTarget *brt = NULL;
    hr = ID2D1RenderTarget_CreateCompatibleRenderTarget(rt, &rtsz, NULL, &rtpf, D2D1_COMPATIBLE_RENDER_TARGET_OPTIONS_NONE, &brt);
    CHECK(hr == S_OK && brt != NULL, "CreateCompatibleRenderTarget hr=%#lx", (unsigned long)hr);
    if (brt) {
        CHECK(ID2D1BitmapRenderTarget_GetBitmap(brt, NULL) == E_POINTER, "BitmapRT::GetBitmap(NULL)");
        CHECK(ID2D1BitmapRenderTarget_GetBitmap(brt, (ID2D1Bitmap **)ro) == E_POINTER, "BitmapRT::GetBitmap(RO)");
        CHECK(ID2D1BitmapRenderTarget_GetBitmap(brt, (ID2D1Bitmap **)noacc) == E_POINTER, "BitmapRT::GetBitmap(NOACCESS)");
        ID2D1Bitmap *rtb = NULL;
        hr = ID2D1BitmapRenderTarget_GetBitmap(brt, &rtb);
        CHECK(hr == S_OK && rtb != NULL, "BitmapRT::GetBitmap valid hr=%#lx", (unsigned long)hr);
        if (rtb) {
            ULONG rc0 = get_refcount(rtb);
            CHECK(ID2D1BitmapRenderTarget_GetBitmap(brt, (ID2D1Bitmap **)ro) == E_POINTER, "BitmapRT::GetBitmap(RO) 2nd");
            CHECK(ID2D1BitmapRenderTarget_GetBitmap(brt, (ID2D1Bitmap **)noacc) == E_POINTER, "BitmapRT::GetBitmap(NOACCESS) 2nd");
            CHECK(get_refcount(rtb) == rc0, "BitmapRT::GetBitmap bad ptr leaked bitmap ref");
            com_rel(rtb);
        }
        com_rel(brt);
    }

    com_rel(dc);
    com_rel(dev);
    com_rel(mdev);
    com_rel(fac);
}

/* ---------------- 2. DirectWrite EllipsisSign + ColorGlyphRunEnumerator (H31-GFX-07 #3) ---------------- */
typedef struct { IDWriteFontFileStream s; BYTE *p; UINT64 n; } MemStream;
static HRESULT STDMETHODCALLTYPE ms_qi(IDWriteFontFileStream *s, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileStream)) { *o = s; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ms_ref(IDWriteFontFileStream *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE ms_read(IDWriteFontFileStream *s, const void **p, UINT64 off, UINT64 n, void **ctx)
{ MemStream *m = (MemStream *)s; if (off > m->n || n > m->n - off) return E_FAIL; *p = m->p + off; *ctx = NULL; return S_OK; }
static void STDMETHODCALLTYPE ms_relfrag(IDWriteFontFileStream *s, void *c) { (void)s; (void)c; }
static HRESULT STDMETHODCALLTYPE ms_size(IDWriteFontFileStream *s, UINT64 *n) { *n = ((MemStream *)s)->n; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_time(IDWriteFontFileStream *s, UINT64 *t) { (void)s; *t = 0; return S_OK; }
static IDWriteFontFileStreamVtbl g_ms_vt = { ms_qi, ms_ref, ms_ref, ms_read, ms_relfrag, ms_size, ms_time };

static HRESULT STDMETHODCALLTYPE ml_qi(IDWriteFontFileLoader *l, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileLoader)) { *o = l; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ml_ref(IDWriteFontFileLoader *l) { (void)l; return 1; }
static HRESULT STDMETHODCALLTYPE ml_create(IDWriteFontFileLoader *l, const void *k, UINT32 n, IDWriteFontFileStream **s)
{ (void)l; if (n != sizeof(MemStream *)) return E_INVALIDARG; *s = &(*(MemStream *const *)k)->s; return S_OK; }
static IDWriteFontFileLoaderVtbl g_ml_vt = { ml_qi, ml_ref, ml_ref, ml_create };
static IDWriteFontFileLoader g_loader = { &g_ml_vt };

static void w16(BYTE *p, UINT v) { p[0] = (BYTE)(v >> 8); p[1] = (BYTE)v; }
static void w32(BYTE *p, UINT v) { w16(p, v >> 16); w16(p + 2, v); }
static UINT r16(const BYTE *p) { return (UINT)p[0] << 8 | p[1]; }
static UINT r32(const BYTE *p) { return r16(p) << 16 | r16(p + 2); }
typedef struct { char tag[5]; const BYTE *p; UINT n; } FontTbl;
static int cmp_tbl(const void *a, const void *b) { return memcmp(((const FontTbl *)a)->tag, ((const FontTbl *)b)->tag, 4); }

static BYTE *add_color_tables(const BYTE *src, UINT64 size, const FontTbl *add, int nadd, UINT *out_size)
{
    FontTbl t[64]; int n = 0;
    for (UINT i = 0; i < r16(src + 4) && n < 48; i++) {
        const BYTE *rec = src + 12 + 16 * i;
        BOOL skip = FALSE;
        for (int k = 0; k < nadd; k++) skip |= !memcmp(rec, add[k].tag, 4);
        if (skip || (UINT64)r32(rec + 8) + r32(rec + 12) > size) continue;
        memcpy(t[n].tag, rec, 4); t[n].p = src + r32(rec + 8); t[n].n = r32(rec + 12); n++;
    }
    for (int k = 0; k < nadd; k++) t[n++] = add[k];
    qsort(t, (size_t)n, sizeof *t, cmp_tbl);
    UINT off = 12 + 16 * (UINT)n, total = off;
    for (int i = 0; i < n; i++) total += (t[i].n + 3) & ~3u;
    BYTE *out = (BYTE *)calloc(1, total);
    w32(out, 0x10000); w16(out + 4, (UINT)n);
    for (int i = 0; i < n; i++) {
        BYTE *rec = out + 12 + 16 * i;
        memcpy(rec, t[i].tag, 4); w32(rec + 8, off); w32(rec + 12, t[i].n);
        memcpy(out + off, t[i].p, t[i].n);
        off += (t[i].n + 3) & ~3u;
    }
    *out_size = total;
    return out;
}

static BYTE *read_arial(IDWriteFontCollection *coll, UINT64 *out_sz, UINT16 *gA, UINT16 *gB, UINT16 *gC)
{
    UINT32 idx = 0, one = 1, ks = 0; BOOL ex = FALSE;
    IDWriteFontFamily *fam = NULL; IDWriteFont *font = NULL; IDWriteFontFace *face = NULL;
    IDWriteFontFile *file = NULL; IDWriteFontFileLoader *ld = NULL; IDWriteFontFileStream *s = NULL;
    const void *key = NULL, *p = NULL; void *ctx = NULL; BYTE *out = NULL;
    if (IDWriteFontCollection_FindFamilyName(coll, L"Arial", &idx, &ex) != S_OK || !ex) return NULL;
    IDWriteFontCollection_GetFontFamily(coll, idx, &fam);
    IDWriteFontFamily_GetFirstMatchingFont(fam, 400, 5, 0, &font);
    IDWriteFont_CreateFontFace(font, &face);
    UINT32 cps[3] = { 'A', 'B', 'C' }; UINT16 gs[3] = { 0, 0, 0 };
    IDWriteFontFace_GetGlyphIndices(face, cps, 3, gs);
    *gA = gs[0]; *gB = gs[1]; *gC = gs[2];
    IDWriteFontFace_GetFiles(face, &one, &file);
    IDWriteFontFile_GetReferenceKey(file, &key, &ks);
    IDWriteFontFile_GetLoader(file, &ld);
    if (IDWriteFontFileLoader_CreateStreamFromKey(ld, key, ks, &s) == S_OK) {
        IDWriteFontFileStream_GetFileSize(s, out_sz);
        if (IDWriteFontFileStream_ReadFileFragment(s, &p, 0, *out_sz, &ctx) == S_OK) {
            out = (BYTE *)malloc((size_t)*out_sz);
            if (out) memcpy(out, p, (size_t)*out_sz);
            IDWriteFontFileStream_ReleaseFileFragment(s, ctx);
        }
        IDWriteFontFileStream_Release(s);
    }
    IDWriteFontFileLoader_Release(ld); IDWriteFontFile_Release(file);
    IDWriteFontFace_Release(face); IDWriteFont_Release(font); IDWriteFontFamily_Release(fam);
    return out;
}

static void test_dwrite_probes(void *ro, void *noacc)
{
    IDWriteFactory2 *f = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory2, (IUnknown **)&f);
    CHECK(hr == S_OK && f != NULL, "DWriteCreateFactory2 hr=%#lx", (unsigned long)hr);
    if (!f) return;

    /* 2a. EllipsisSign */
    IDWriteTextFormat *fmt = NULL;
    hr = IDWriteFactory2_CreateTextFormat(f, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL,
                                          DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-us", &fmt);
    CHECK(hr == S_OK && fmt != NULL, "CreateTextFormat hr=%#lx", (unsigned long)hr);
    if (fmt) {
        IDWriteInlineObject *sign = NULL;
        hr = IDWriteFactory2_CreateEllipsisTrimmingSign(f, fmt, &sign);
        CHECK(hr == S_OK && sign != NULL, "CreateEllipsisTrimmingSign hr=%#lx", (unsigned long)hr);
        if (sign) {
            check_bad_qi(sign, &IID_IDWriteInlineObject, ro, noacc, "EllipsisSign");
            CHECK(IDWriteInlineObject_GetMetrics(sign, NULL) == E_INVALIDARG, "Ellipsis::GetMetrics(NULL)");
            CHECK(IDWriteInlineObject_GetMetrics(sign, (DWRITE_INLINE_OBJECT_METRICS *)ro) == E_INVALIDARG, "Ellipsis::GetMetrics(RO)");
            CHECK(IDWriteInlineObject_GetMetrics(sign, (DWRITE_INLINE_OBJECT_METRICS *)noacc) == E_INVALIDARG, "Ellipsis::GetMetrics(NOACCESS)");
            DWRITE_INLINE_OBJECT_METRICS im;
            memset(&im, 0xCC, sizeof im);
            CHECK(IDWriteInlineObject_GetMetrics(sign, &im) == S_OK && im.baseline == 0.0f && im.supportsSideways == FALSE, "Ellipsis::GetMetrics valid");

            CHECK(IDWriteInlineObject_GetOverhangMetrics(sign, NULL) == E_INVALIDARG, "Ellipsis::GetOverhangMetrics(NULL)");
            CHECK(IDWriteInlineObject_GetOverhangMetrics(sign, (DWRITE_OVERHANG_METRICS *)ro) == E_INVALIDARG, "Ellipsis::GetOverhangMetrics(RO)");
            CHECK(IDWriteInlineObject_GetOverhangMetrics(sign, (DWRITE_OVERHANG_METRICS *)noacc) == E_INVALIDARG, "Ellipsis::GetOverhangMetrics(NOACCESS)");
            DWRITE_OVERHANG_METRICS om;
            memset(&om, 0xCC, sizeof om);
            CHECK(IDWriteInlineObject_GetOverhangMetrics(sign, &om) == S_OK && om.left == 0 && om.top == 0 && om.right == 0 && om.bottom == 0, "Ellipsis::GetOverhangMetrics valid");

            DWRITE_BREAK_CONDITION b = (DWRITE_BREAK_CONDITION)99, a = (DWRITE_BREAK_CONDITION)99;
            CHECK(IDWriteInlineObject_GetBreakConditions(sign, NULL, &a) == E_INVALIDARG, "Ellipsis::GetBreakConditions(NULL, &a)");
            CHECK(IDWriteInlineObject_GetBreakConditions(sign, &b, NULL) == E_INVALIDARG, "Ellipsis::GetBreakConditions(&b, NULL)");
            CHECK(IDWriteInlineObject_GetBreakConditions(sign, (DWRITE_BREAK_CONDITION *)ro, &a) == E_INVALIDARG, "Ellipsis::GetBreakConditions(RO, &a)");
            CHECK(IDWriteInlineObject_GetBreakConditions(sign, &b, (DWRITE_BREAK_CONDITION *)ro) == E_INVALIDARG, "Ellipsis::GetBreakConditions(&b, RO)");
            CHECK(IDWriteInlineObject_GetBreakConditions(sign, (DWRITE_BREAK_CONDITION *)noacc, (DWRITE_BREAK_CONDITION *)noacc) == E_INVALIDARG, "Ellipsis::GetBreakConditions(NOACC, NOACC)");
            CHECK(IDWriteInlineObject_GetBreakConditions(sign, &b, &a) == S_OK &&
                  b == DWRITE_BREAK_CONDITION_NEUTRAL && a == DWRITE_BREAK_CONDITION_NEUTRAL, "Ellipsis::GetBreakConditions valid");
            IDWriteInlineObject_Release(sign);
        }
        IDWriteTextFormat_Release(fmt);
    }

    /* 2b. ColorGlyphRunEnumerator & ColorGlyphRunEnumerator1 */
    IDWriteFontCollection *coll = NULL;
    hr = IDWriteFactory2_GetSystemFontCollection(f, &coll, FALSE);
    CHECK(hr == S_OK && coll != NULL, "GetSystemFontCollection hr=%#lx", (unsigned long)hr);
    if (coll) {
        UINT64 src_sz = 0; UINT16 gA = 0, gB = 0, gC = 0;
        BYTE *src = read_arial(coll, &src_sz, &gA, &gB, &gC);
        CHECK(src && src_sz > 12 && r32(src) == 0x10000 && gA && gB && gC, "read_arial");
        if (src && r32(src) == 0x10000) {
            BYTE colr[14 + 6 + 8]; memset(colr, 0, sizeof colr);
            w16(colr + 2, 1); w32(colr + 4, 14); w32(colr + 8, 20); w16(colr + 12, 2);
            w16(colr + 14, gA); w16(colr + 16, 0); w16(colr + 18, 2);
            w16(colr + 20, gB); w16(colr + 22, 0); w16(colr + 24, gC); w16(colr + 26, 0xFFFF);
            static const BYTE cpal[] = { 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 14, 0, 0, 0, 0, 255, 255 };
            FontTbl add[2] = { { "COLR", colr, sizeof colr }, { "CPAL", cpal, sizeof cpal } };
            UINT made_sz = 0;
            BYTE *made = add_color_tables(src, src_sz, add, 2, &made_sz);
            CHECK(IDWriteFactory2_RegisterFontFileLoader(f, &g_loader) == S_OK, "RegisterFontFileLoader");
            MemStream ms = { { &g_ms_vt }, made, made_sz };
            MemStream *msp = &ms;
            IDWriteFontFile *ffile = NULL;
            IDWriteFontFace *cface = NULL;
            if (IDWriteFactory2_CreateCustomFontFileReference(f, &msp, sizeof msp, &g_loader, &ffile) == S_OK && ffile) {
                IDWriteFactory2_CreateFontFace(f, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, &ffile, 0, DWRITE_FONT_SIMULATIONS_NONE, &cface);
                IDWriteFontFile_Release(ffile);
            }
            CHECK(cface != NULL, "CreateFontFace(COLR)");
            if (cface) {
                FLOAT adv = 12.0f;
                DWRITE_GLYPH_RUN run = { cface, 20.0f, 1, &gA, &adv, NULL, FALSE, 0 };
                IDWriteColorGlyphRunEnumerator *en = NULL;
                hr = IDWriteFactory2_TranslateColorGlyphRun(f, 0.0f, 0.0f, &run, NULL, DWRITE_MEASURING_MODE_NATURAL, NULL, 0, &en);
                CHECK(hr == S_OK && en != NULL, "TranslateColorGlyphRun hr=%#lx", (unsigned long)hr);
                if (en) {
                    check_bad_qi(en, &IID_IDWriteColorGlyphRunEnumerator, ro, noacc, "ColorRuns");
                    IDWriteColorGlyphRunEnumerator1 *en1 = NULL;
                    CHECK(com_qi(en, &IID_IDWriteColorGlyphRunEnumerator1, (void **)&en1) == S_OK && en1 != NULL, "QI ColorRuns1");

                    /* Before first MoveNext: bad out ptrs -> E_INVALIDARG, valid -> E_NOT_VALID_STATE */
                    CHECK(IDWriteColorGlyphRunEnumerator_GetCurrentRun(en, NULL) == E_INVALIDARG, "ColorRuns::GetCurrentRun(NULL)");
                    CHECK(IDWriteColorGlyphRunEnumerator_GetCurrentRun(en, (const DWRITE_COLOR_GLYPH_RUN **)ro) == E_INVALIDARG, "ColorRuns::GetCurrentRun(RO)");
                    CHECK(IDWriteColorGlyphRunEnumerator_GetCurrentRun(en, (const DWRITE_COLOR_GLYPH_RUN **)noacc) == E_INVALIDARG, "ColorRuns::GetCurrentRun(NOACC)");
                    if (en1) {
                        CHECK(IDWriteColorGlyphRunEnumerator1_GetCurrentRun(en1, NULL) == E_INVALIDARG, "ColorRuns1::GetCurrentRun(NULL)");
                        CHECK(IDWriteColorGlyphRunEnumerator1_GetCurrentRun(en1, (const DWRITE_COLOR_GLYPH_RUN1 **)ro) == E_INVALIDARG, "ColorRuns1::GetCurrentRun(RO)");
                        CHECK(IDWriteColorGlyphRunEnumerator1_GetCurrentRun(en1, (const DWRITE_COLOR_GLYPH_RUN1 **)noacc) == E_INVALIDARG, "ColorRuns1::GetCurrentRun(NOACC)");
                    }

                    /* MoveNext bad ptrs must fail E_INVALIDARG without advancing past the 2 layers */
                    CHECK(IDWriteColorGlyphRunEnumerator_MoveNext(en, NULL) == E_INVALIDARG, "ColorRuns::MoveNext(NULL)");
                    CHECK(IDWriteColorGlyphRunEnumerator_MoveNext(en, (BOOL *)ro) == E_INVALIDARG, "ColorRuns::MoveNext(RO)");
                    CHECK(IDWriteColorGlyphRunEnumerator_MoveNext(en, (BOOL *)noacc) == E_INVALIDARG, "ColorRuns::MoveNext(NOACC)");

                    /* Valid iteration still yields both layers cleanly */
                    BOOL has = FALSE;
                    int count = 0;
                    while (IDWriteColorGlyphRunEnumerator_MoveNext(en, &has) == S_OK && has) {
                        CHECK(IDWriteColorGlyphRunEnumerator_GetCurrentRun(en, (const DWRITE_COLOR_GLYPH_RUN **)ro) == E_INVALIDARG, "GetCurrentRun(RO) while valid");
                        CHECK(IDWriteColorGlyphRunEnumerator_GetCurrentRun(en, (const DWRITE_COLOR_GLYPH_RUN **)noacc) == E_INVALIDARG, "GetCurrentRun(NOACC) while valid");
                        const DWRITE_COLOR_GLYPH_RUN *cr = NULL;
                        CHECK(IDWriteColorGlyphRunEnumerator_GetCurrentRun(en, &cr) == S_OK && cr != NULL, "GetCurrentRun valid");
                        if (en1) {
                            CHECK(IDWriteColorGlyphRunEnumerator1_GetCurrentRun(en1, (const DWRITE_COLOR_GLYPH_RUN1 **)ro) == E_INVALIDARG, "GetCurrentRun1(RO) while valid");
                            const DWRITE_COLOR_GLYPH_RUN1 *cr1 = NULL;
                            CHECK(IDWriteColorGlyphRunEnumerator1_GetCurrentRun(en1, &cr1) == S_OK && cr1 != NULL, "GetCurrentRun1 valid");
                        }
                        count++;
                    }
                    CHECK(count == 2, "expected 2 color layers after bad MoveNext probes, got %d", count);
                    if (en1) IDWriteColorGlyphRunEnumerator1_Release(en1);
                    IDWriteColorGlyphRunEnumerator_Release(en);
                }
                IDWriteFontFace_Release(cface);
            }
            CHECK(IDWriteFactory2_UnregisterFontFileLoader(f, &g_loader) == S_OK, "UnregisterFontFileLoader");
            free(made);
        }
        free(src);
        IDWriteFontCollection_Release(coll);
    }

    IDWriteFactory2_Release(f);
}

/* ---------------- 3. Wayland apply_dialog deep owned-window chain >70 (H31-GFX-08 #2) ---------------- */
typedef int (WINAPI *wl_hints_fn)(HWND, int);

static void pump_ms(DWORD ms)
{
    ULONGLONG end = GetTickCount64() + ms;
    MSG m;
    while (GetTickCount64() < end) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        Sleep(10);
    }
}

static void test_deep_owner_chain(void)
{
    enum { NWIN = 74 };
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H31DeepOwnerChain";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW failed");

    HWND ws[NWIN];
    memset(ws, 0, sizeof ws);
    for (int i = 0; i < NWIN; i++) {
        WCHAR title[32];
        wsprintfW(title, L"chain_%d", i);
        ws[i] = CreateWindowExW(0, wc.lpszClassName, title, WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                20 + (i % 8) * 4, 20 + (i % 8) * 4, 80, 60,
                                i > 0 ? ws[i - 1] : NULL, NULL, wc.hInstance, NULL);
        CHECK(ws[i] != NULL, "CreateWindowExW failed at depth %d", i);
        if (!ws[i]) break;
        if (i > 0) CHECK(GetWindow(ws[i], GW_OWNER) == ws[i - 1], "GW_OWNER mismatch at depth %d", i);
    }

    wl_hints_fn hints = (wl_hints_fn)(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestHints");
    if (hints && ws[0] && ws[1] && ws[NWIN - 1]) {
        /* If connected to a real Wayland compositor (e.g. Weston/KWin), wait for toplevels to map
         * and verify that parent_sent (bit 0) stays intact past the old artificial depth-64 cap! */
        int probe = hints(ws[1], 4);
        if (probe >= 0) {
            for (int tries = 0; tries < 25 && (hints(ws[NWIN - 1], 4) & 1) == 0; tries++) pump_ms(40);
            if (hints(ws[1], 4) & 1) {
                CHECK((hints(ws[0], 4) & 1) == 0, "root window should have no xdg parent");
                CHECK((hints(ws[64], 4) & 1) == 1, "depth 64 lost xdg parent (artificial cap regression)");
                CHECK((hints(ws[65], 4) & 1) == 1, "depth 65 lost xdg parent (artificial cap regression)");
                CHECK((hints(ws[70], 4) & 1) == 1, "depth 70 lost xdg parent (artificial cap regression)");
                CHECK((hints(ws[NWIN - 1], 4) & 1) == 1, "depth %d lost xdg parent", NWIN - 1);
            }
        }
    }

    for (int i = NWIN - 1; i >= 0; i--) {
        if (ws[i]) CHECK(DestroyWindow(ws[i]), "DestroyWindow failed at depth %d", i);
    }
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

int main(void)
{
    DWORD oldp = 0;
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro != NULL && noacc != NULL, "VirtualAlloc pages");
    if (!ro || !noacc) return 1;
    memset(ro, 0x5A, 4096);
    CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

    test_d2d1_probes(ro, noacc);
    test_dwrite_probes(ro, noacc);
    test_deep_owner_chain();

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(noacc, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H31_GFX_P2_TAIL_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H31_GFX_P2_TAIL_1440 OK\n");
    return 0;
}
