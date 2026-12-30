/*
 * Dual-arch regression test for Hunt 47 P1 (`H47-ABI-01` COMDAT 0-reloc verification &
 * `H47-AV-02` under-lock STL OOM & probe-then-raw fixes):
 *   1. d2d1_target: glyph_slot combined faces+cmds+data+glyph_slots probe, DrawGlyphRun &
 *      CreateSharedBitmap faulting pointers, GetColorBitmapGlyphImage fault-safe tt_probe_peek_copy
 *      on PNG/BGRA imageData and fault-safe tt_probe_poke_copy on glyph_xf/out.
 *   2. scrollbar: OOM-probed flat_map/sb_map inserts, InitializeFlatSB/UninitializeFlatSB,
 *      fault-safe FlatSB_GetScrollProp/Ptr, GetScrollBarInfo, GetScrollInfo, ScrollWindowEx.
 *   3. xembed: OOM-probed clients/subs/subhosts_sync via TitaniaXembedTest(what=14).
 *   4. dstorage: DStorageGetFactory, CreateStatusArray, OpenFile, and GDEFLATE CompressBuffer/
 *      DecompressBuffer with valid roundtrips and NOACCESS/RO faulting guest pointers.
 *   5. shell32_pidl: SHCreateItemFromParsingName, ILCreateFromPathW, SHParseDisplayName,
 *      SHGetIDListFromObject with valid paths and NOACCESS/RO faulting guest pointers.
 *   6. d3d10: D3D10StateBlockMask*, D3D10CreateBlob, D3D10CreateStateBlock,
 *      D3D10CreateEffectFromMemory with valid calls and NOACCESS/RO faulting guest pointers.
 */
#define CINTERFACE
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>
#ifndef ID2D1Image
typedef struct ID2D1Image ID2D1Image;
#endif
typedef void *LPITEMIDLIST;
typedef ULONG SFGAOF;
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;
static void *g_ro_page = NULL;
static void *g_noacc_page = NULL;
static uint8_t *g_straddle = NULL; /* [0..4095] RW, [4096..8191] NOACCESS */

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ============================================================================
 * 1. d2d1_target (glyph_slot combined probes, GetColorBitmapGlyphImage, faulting ptrs)
 * ============================================================================ */
static const GUID IID_ID3D11Device_t         = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Device1_t        = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID IID_ID3D11DeviceContext1_t = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID IID_IDXGIDevice_t          = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID IID_ID3D11Texture2D_t      = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };
static const GUID IID_ID2D1Factory1_t        = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_ID2D1DeviceContext4_t  = { 0x8c427831, 0x3d90, 0x4476, { 0xb6, 0x47, 0xc4, 0xfa, 0xe3, 0x49, 0xe4, 0xdb } };
static const GUID IID_IDWriteFontFace4_t     = { 0x27f2a904, 0x4eb8, 0x441d, { 0x96, 0x78, 0x05, 0x63, 0xf5, 0x3e, 0x3e, 0x2f } };

typedef struct MockD3D {
    void **vt;
    LONG refs;
    int kind;
    struct MockD3D *owner;
    UINT w, h, fmt, bind, usage, cpu, misc;
} MockD3D;

static void *g_dev_vt[64], *g_ctx_vt[140], *g_res_vt[16];
static BYTE g_map_buf[256 * 1024];

static MockD3D *md3d_new(void **vt, int kind, MockD3D *owner)
{
    MockD3D *o = (MockD3D *)calloc(1, sizeof *o);
    o->vt = vt; o->refs = 1; o->kind = kind; o->owner = owner;
    return o;
}
static ULONG WINAPI md3d_addref(MockD3D *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI md3d_rel(MockD3D *o) { LONG r = InterlockedDecrement(&o->refs); if (!r) free(o); return (ULONG)r; }
static HRESULT WINAPI md3d_qi(MockD3D *o, const GUID *iid, void **out)
{
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) ||
        (o->kind == 1 && (IsEqualGUID(iid, &IID_ID3D11Device_t) || IsEqualGUID(iid, &IID_ID3D11Device1_t) || IsEqualGUID(iid, &IID_IDXGIDevice_t))) ||
        (o->kind == 2 && IsEqualGUID(iid, &IID_ID3D11DeviceContext1_t)) ||
        (o->kind == 3 && IsEqualGUID(iid, &IID_ID3D11Texture2D_t))) {
        md3d_addref(o); *out = o; return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI md3d_mk_res(MockD3D *d, const void *a, const void *b, void **out)
{ (void)a; (void)b; *out = md3d_new(g_res_vt, 3, d); return S_OK; }
static HRESULT WINAPI md3d_mk_tex2d(MockD3D *d, const UINT *desc, const void *init, void **out)
{
    (void)init;
    MockD3D *t = md3d_new(g_res_vt, 3, d);
    if (desc) { t->w = desc[0]; t->h = desc[1]; t->fmt = desc[4]; t->usage = desc[7]; t->bind = desc[8]; t->cpu = desc[9]; t->misc = desc[10]; }
    *out = t;
    return S_OK;
}
static HRESULT WINAPI md3d_mk_sh(MockD3D *d, const void *a, SIZE_T b, void *c, void **out)
{ (void)a; (void)b; (void)c; *out = md3d_new(g_res_vt, 3, d); return S_OK; }
static HRESULT WINAPI md3d_mk_st(MockD3D *d, const void *a, void **out)
{ (void)a; *out = md3d_new(g_res_vt, 3, d); return S_OK; }
static UINT WINAPI md3d_fl(MockD3D *d) { (void)d; return 0xb000; }
static HRESULT WINAPI md3d_rem(MockD3D *d) { (void)d; return S_OK; }
static void WINAPI md3d_ctx(MockD3D *d, void **out) { *out = md3d_new(g_ctx_vt, 2, d); }
static HRESULT WINAPI md3d_cstate(MockD3D *d, UINT f, const UINT *fl, UINT n, UINT s, const GUID *i, UINT *c, void **out)
{ (void)f; (void)fl; (void)n; (void)s; (void)i; if (c) *c = 0xb000; *out = md3d_new(g_res_vt, 3, d); return S_OK; }
static void WINAPI mres_get_dev(MockD3D *r, void **out) { *out = r->owner; if (r->owner) md3d_addref(r->owner); }
static void WINAPI mres_tex_desc(MockD3D *r, UINT *desc)
{
    if (!desc) return;
    memset(desc, 0, 11 * sizeof(UINT));
    desc[0] = r->w ? r->w : 64; desc[1] = r->h ? r->h : 64;
    desc[2] = 1; desc[3] = 1; desc[4] = r->fmt ? r->fmt : 87; desc[5] = 1;
    desc[7] = r->usage; desc[8] = r->bind; desc[9] = r->cpu; desc[10] = r->misc;
}
static void WINAPI mctx_a0(void *c) { (void)c; }
static void WINAPI mctx_a1(void *c, uintptr_t a1) { (void)c; (void)a1; }
static void WINAPI mctx_a2(void *c, uintptr_t a1, uintptr_t a2) { (void)c; (void)a1; (void)a2; }
static void WINAPI mctx_a3(void *c, uintptr_t a1, uintptr_t a2, uintptr_t a3) { (void)c; (void)a1; (void)a2; (void)a3; }
static void WINAPI mctx_a4(void *c, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4) { (void)c; (void)a1; (void)a2; (void)a3; (void)a4; }
static void WINAPI mctx_a6(void *c, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6)
{ (void)c; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; }
static void WINAPI mctx_a8(void *c, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t a7, uintptr_t a8)
{ (void)c; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; }
typedef struct { void *pData; UINT RowPitch; UINT DepthPitch; } MAPPED_t;
static HRESULT WINAPI mctx_map(void *c, void *res, UINT sub, UINT type, UINT flags, MAPPED_t *m)
{ (void)c; (void)res; (void)sub; (void)type; (void)flags; if (m) { m->pData = g_map_buf; m->RowPitch = 1024; m->DepthPitch = sizeof g_map_buf; } return S_OK; }
static void WINAPI mctx_swap_state(void *c, void *st, void **prev) { (void)c; (void)st; if (prev) *prev = NULL; }

static void init_mock_d3d_vtables(void)
{
    g_res_vt[0] = (void *)md3d_qi; g_res_vt[1] = (void *)md3d_addref; g_res_vt[2] = (void *)md3d_rel;
    g_res_vt[3] = (void *)mres_get_dev; g_res_vt[10] = (void *)mres_tex_desc;
    g_ctx_vt[0] = (void *)md3d_qi; g_ctx_vt[1] = (void *)md3d_addref; g_ctx_vt[2] = (void *)md3d_rel;
    g_ctx_vt[7] = (void *)mctx_a3; g_ctx_vt[8] = (void *)mctx_a3; g_ctx_vt[9] = (void *)mctx_a3;
    g_ctx_vt[10] = (void *)mctx_a3; g_ctx_vt[11] = (void *)mctx_a3; g_ctx_vt[13] = (void *)mctx_a2;
    g_ctx_vt[14] = (void *)mctx_map; g_ctx_vt[15] = (void *)mctx_a2; g_ctx_vt[16] = (void *)mctx_a3;
    g_ctx_vt[17] = (void *)mctx_a1; g_ctx_vt[21] = (void *)mctx_a4; g_ctx_vt[23] = (void *)mctx_a3;
    g_ctx_vt[24] = (void *)mctx_a1; g_ctx_vt[25] = (void *)mctx_a3; g_ctx_vt[33] = (void *)mctx_a3;
    g_ctx_vt[35] = (void *)mctx_a3; g_ctx_vt[36] = (void *)mctx_a2; g_ctx_vt[43] = (void *)mctx_a1;
    g_ctx_vt[44] = (void *)mctx_a2; g_ctx_vt[45] = (void *)mctx_a2; g_ctx_vt[46] = (void *)mctx_a8;
    g_ctx_vt[47] = (void *)mctx_a2; g_ctx_vt[48] = (void *)mctx_a6; g_ctx_vt[50] = (void *)mctx_a2;
    g_ctx_vt[60] = (void *)mctx_a3; g_ctx_vt[64] = (void *)mctx_a3; g_ctx_vt[111] = (void *)mctx_a0;
    g_ctx_vt[131] = (void *)mctx_swap_state;
    g_dev_vt[0] = (void *)md3d_qi; g_dev_vt[1] = (void *)md3d_addref; g_dev_vt[2] = (void *)md3d_rel;
    g_dev_vt[3] = (void *)md3d_mk_res; g_dev_vt[5] = (void *)md3d_mk_tex2d; g_dev_vt[7] = (void *)md3d_mk_res;
    g_dev_vt[9] = (void *)md3d_mk_res; g_dev_vt[12] = (void *)md3d_mk_sh; g_dev_vt[15] = (void *)md3d_mk_sh;
    g_dev_vt[20] = (void *)md3d_mk_st; g_dev_vt[22] = (void *)md3d_mk_st; g_dev_vt[23] = (void *)md3d_mk_st;
    g_dev_vt[37] = (void *)md3d_fl; g_dev_vt[39] = (void *)md3d_rem; g_dev_vt[40] = (void *)md3d_ctx;
    g_dev_vt[47] = (void *)md3d_cstate;
}

/* Mock IDWriteFontFace4 for glyph_slot & GetColorBitmapGlyphImage */
typedef struct {
    const void *imageData;
    UINT32 imageDataSize;
    UINT32 uniqueDataId;
    UINT32 pixelsPerEm;
    D2D1_SIZE_U pixelSize;
    POINT horizontalLeftOrigin;
    POINT horizontalRightOrigin;
    POINT verticalTopOrigin;
    POINT verticalBottomOrigin;
} GlyphImageData_t;

typedef struct {
    void **vt;
    LONG refs;
    int mode; /* 0 = NOACCESS PNG, 1 = straddle PNG (RW->NOACCESS), 2 = valid 2x2 BGRA, 3 = valid 1x1 PNG */
    LONG release_ctx_calls;
} MockFontFace4;

static void *g_ff4_vt[56];
static const BYTE g_bgra_2x2[16] = {
    0xff, 0x00, 0x00, 0xff, 0x00, 0xff, 0x00, 0xff,
    0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
};
/* Minimal valid 1x1 RGBA PNG */
static const BYTE g_png_1x1[] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89,
    0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54,
    0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01,
    0x0D, 0x0A, 0x2D, 0xB4,
    0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82
};

static ULONG WINAPI mff4_addref(MockFontFace4 *f) { return (ULONG)InterlockedIncrement(&f->refs); }
static ULONG WINAPI mff4_rel(MockFontFace4 *f) { return (ULONG)InterlockedDecrement(&f->refs); }
static HRESULT WINAPI mff4_qi(MockFontFace4 *f, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDWriteFontFace4_t)) {
        mff4_addref(f);
        *out = f;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static void WINAPI mff4_metrics(MockFontFace4 *f, DWRITE_FONT_METRICS *m)
{
    (void)f;
    memset(m, 0, sizeof *m);
    m->designUnitsPerEm = 1000;
    m->ascent = 800;
    m->descent = 200;
    m->capHeight = 700;
    m->xHeight = 500;
}
static HRESULT WINAPI mff4_gmetrics(MockFontFace4 *f, const UINT16 *g, UINT32 n, DWRITE_GLYPH_METRICS *out, BOOL sideways)
{
    (void)f; (void)g; (void)sideways;
    for (UINT32 i = 0; i < n; i++) {
        memset(&out[i], 0, sizeof out[i]);
        out[i].advanceWidth = 600;
        out[i].advanceHeight = 1000;
    }
    return S_OK;
}
static HRESULT WINAPI mff4_outline(MockFontFace4 *f, FLOAT em, const UINT16 *g, const FLOAT *adv,
                                   const DWRITE_GLYPH_OFFSET *off, UINT32 n, BOOL sideways, BOOL rtl,
                                   ID2D1SimplifiedGeometrySink *sink)
{
    (void)f; (void)g; (void)adv; (void)off; (void)sideways; (void)rtl;
    if (!sink || !n) return S_OK;
    float s = em > 1.0f ? em * 0.5f : 8.0f;
    D2D1_POINT_2F p0 = { 0.0f, 0.0f };
    D2D1_POINT_2F pts[3] = { { s, 0.0f }, { s, s }, { 0.0f, s } };
    ID2D1SimplifiedGeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
    ID2D1SimplifiedGeometrySink_AddLines(sink, pts, 3);
    ID2D1SimplifiedGeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
    return S_OK;
}
static HRESULT WINAPI mff4_get_img(MockFontFace4 *f, UINT16 glyph, UINT32 ppem, UINT32 fmt,
                                   GlyphImageData_t *d, void **ctx)
{
    (void)glyph; (void)fmt;
    memset(d, 0, sizeof *d);
    d->pixelsPerEm = ppem ? ppem : 16;
    if (f->mode == 0) {
        d->imageData = g_noacc_page;
        d->imageDataSize = 64;
        d->pixelSize.width = 4; d->pixelSize.height = 4;
    } else if (f->mode == 1) {
        d->imageData = g_straddle + 4096 - 16; /* 16 valid bytes then NOACCESS */
        d->imageDataSize = 64;
        d->pixelSize.width = 4; d->pixelSize.height = 4;
    } else if (f->mode == 2) {
        d->imageData = g_bgra_2x2;
        d->imageDataSize = sizeof g_bgra_2x2;
        d->pixelSize.width = 2; d->pixelSize.height = 2;
    } else {
        d->imageData = g_png_1x1;
        d->imageDataSize = sizeof g_png_1x1;
        d->pixelSize.width = 1; d->pixelSize.height = 1;
    }
    *ctx = (void *)(uintptr_t)0x1234;
    return S_OK;
}
static void WINAPI mff4_rel_img(MockFontFace4 *f, void *ctx)
{
    if (ctx == (void *)(uintptr_t)0x1234) InterlockedIncrement(&f->release_ctx_calls);
}

static void test_d2d1_target(void)
{
    init_mock_d3d_vtables();
    g_ff4_vt[0] = (void *)mff4_qi; g_ff4_vt[1] = (void *)mff4_addref; g_ff4_vt[2] = (void *)mff4_rel;
    g_ff4_vt[8] = (void *)mff4_metrics; g_ff4_vt[10] = (void *)mff4_gmetrics; g_ff4_vt[14] = (void *)mff4_outline;
    g_ff4_vt[51] = (void *)mff4_get_img; g_ff4_vt[52] = (void *)mff4_rel_img;

    ID2D1Factory1 *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1_t, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    MockD3D *mdev = md3d_new(g_dev_vt, 1, NULL);
    ID2D1Device *dev = NULL;
    hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)mdev, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "CreateDevice hr=0x%08lx", (unsigned long)hr);
    if (!dev) { md3d_rel(mdev); ID2D1Factory1_Release(fac); return; }

    ID2D1DeviceContext *dc = NULL;
    hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(SUCCEEDED(hr) && dc != NULL, "CreateDeviceContext hr=0x%08lx", (unsigned long)hr);
    if (!dc) { IUnknown_Release((IUnknown *)dev); md3d_rel(mdev); ID2D1Factory1_Release(fac); return; }

    ID2D1Bitmap1 *tgt = NULL;
    D2D1_BITMAP_PROPERTIES1 bp = {};
    bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    bp.dpiX = 96.0f; bp.dpiY = 96.0f;
    bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
    D2D1_SIZE_U sz = { 128, 128 };
    hr = dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp, &tgt);
    CHECK(SUCCEEDED(hr) && tgt != NULL, "CreateBitmap target hr=0x%08lx", (unsigned long)hr);
    if (tgt) ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt);

    ID2D1SolidColorBrush *br = NULL;
    D2D1_COLOR_F col = { 1.0f, 1.0f, 1.0f, 1.0f };
    hr = ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &col, NULL, &br);
    CHECK(SUCCEEDED(hr) && br != NULL, "CreateSolidColorBrush hr=0x%08lx", (unsigned long)hr);

    /* Exercise glyph_slot combined faces+cmds+data+glyph_slots probe with valid glyph runs */
    MockFontFace4 ff = { g_ff4_vt, 1, 0, 0 };
    UINT16 glyphs[4] = { 1, 2, 3, 4 };
    FLOAT advs[4] = { 10.0f, 10.0f, 10.0f, 10.0f };
    DWRITE_GLYPH_RUN run = {};
    run.fontFace = (IDWriteFontFace *)&ff;
    run.fontEmSize = 16.0f;
    run.glyphCount = 4;
    run.glyphIndices = glyphs;
    run.glyphAdvances = advs;

    ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
    D2D1_POINT_2F org = { 4.0f, 20.0f };
    ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &run, (ID2D1Brush *)br, DWRITE_MEASURING_MODE_NATURAL);
    /* Repeat to hit cached glyph slots */
    ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &run, (ID2D1Brush *)br, DWRITE_MEASURING_MODE_NATURAL);
    hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
    CHECK(SUCCEEDED(hr), "DrawGlyphRun valid EndDraw hr=0x%08lx", (unsigned long)hr);
    CHECK(ff.refs == 2, "glyph atlas pinned fontFace once (refs=%ld)", (long)ff.refs);

    /* Faulting guest pointers to DrawGlyphRun */
    ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
    ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, (const DWRITE_GLYPH_RUN *)g_noacc_page, (ID2D1Brush *)br, DWRITE_MEASURING_MODE_NATURAL);
    DWRITE_GLYPH_RUN bad_run = run;
    bad_run.glyphIndices = (const UINT16 *)g_noacc_page;
    ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &bad_run, (ID2D1Brush *)br, DWRITE_MEASURING_MODE_NATURAL);
    bad_run = run;
    bad_run.glyphAdvances = (const FLOAT *)g_noacc_page;
    ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &bad_run, (ID2D1Brush *)br, DWRITE_MEASURING_MODE_NATURAL);
    hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
    CHECK(FAILED(hr), "DrawGlyphRun faulting ptrs recorded error hr=0x%08lx", (unsigned long)hr);

    /* Faulting guest pointers to CreateSharedBitmap */
    ID2D1Bitmap *sbmp = (ID2D1Bitmap *)(uintptr_t)0xdead;
    hr = ID2D1RenderTarget_CreateSharedBitmap((ID2D1RenderTarget *)dc, (const IID *)g_noacc_page, NULL, NULL, &sbmp);
    CHECK(FAILED(hr) && sbmp == NULL, "CreateSharedBitmap NOACCESS iid hr=0x%08lx", (unsigned long)hr);
    hr = ID2D1RenderTarget_CreateSharedBitmap((ID2D1RenderTarget *)dc, &IID_IUnknown, NULL, NULL, (ID2D1Bitmap **)g_ro_page);
    CHECK(FAILED(hr), "CreateSharedBitmap RO out hr=0x%08lx", (unsigned long)hr);

    /* ID2D1DeviceContext4::GetColorBitmapGlyphImage (vtable slot 113) */
    IUnknown *dc4 = NULL;
    hr = IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext4_t, (void **)&dc4);
    CHECK(SUCCEEDED(hr) && dc4 != NULL, "QI ID2D1DeviceContext4 hr=0x%08lx", (unsigned long)hr);
    if (dc4) {
        typedef HRESULT (WINAPI *pfn_GetColorBmp)(void *, UINT32, D2D1_POINT_2F, IDWriteFontFace *, FLOAT, UINT16, BOOL,
                                                  const D2D1_MATRIX_3X2_F *, FLOAT, FLOAT, D2D1_MATRIX_3X2_F *, void **);
        pfn_GetColorBmp pGetColorBmp = (pfn_GetColorBmp)(*(void ***)dc4)[113];
        D2D1_MATRIX_3X2_F gxf = {};
        IUnknown *img = NULL;
        /* Faulting out / glyph_xf / world */
        hr = pGetColorBmp(dc4, 0x08, org, (IDWriteFontFace *)&ff, 16.0f, 1, FALSE, NULL, 96.f, 96.f, &gxf, (void **)g_ro_page);
        CHECK(hr == E_POINTER, "GetColorBitmapGlyphImage RO out hr=0x%08lx", (unsigned long)hr);
        hr = pGetColorBmp(dc4, 0x08, org, (IDWriteFontFace *)&ff, 16.0f, 1, FALSE, NULL, 96.f, 96.f, (D2D1_MATRIX_3X2_F *)g_noacc_page, (void **)&img);
        CHECK(hr == E_INVALIDARG, "GetColorBitmapGlyphImage NOACCESS glyph_xf hr=0x%08lx", (unsigned long)hr);
        hr = pGetColorBmp(dc4, 0x08, org, (IDWriteFontFace *)&ff, 16.0f, 1, FALSE, (const D2D1_MATRIX_3X2_F *)g_noacc_page, 96.f, 96.f, &gxf, (void **)&img);
        CHECK(hr == E_INVALIDARG, "GetColorBitmapGlyphImage NOACCESS world hr=0x%08lx", (unsigned long)hr);

        /* Faulting imageData (NOACCESS & straddle) on PNG path (L4413 tt_probe_peek_copy) */
        ff.mode = 0;
        hr = pGetColorBmp(dc4, 0x08, org, (IDWriteFontFace *)&ff, 16.0f, 1, FALSE, NULL, 96.f, 96.f, &gxf, (void **)&img);
        CHECK(FAILED(hr) && img == NULL, "GetColorBitmapGlyphImage NOACCESS PNG hr=0x%08lx", (unsigned long)hr);
        ff.mode = 1;
        hr = pGetColorBmp(dc4, 0x08, org, (IDWriteFontFace *)&ff, 16.0f, 1, FALSE, NULL, 96.f, 96.f, &gxf, (void **)&img);
        CHECK(FAILED(hr) && img == NULL, "GetColorBitmapGlyphImage straddle PNG hr=0x%08lx", (unsigned long)hr);

        /* Valid 2x2 BGRA & valid 1x1 PNG paths */
        ff.mode = 2;
        hr = pGetColorBmp(dc4, 0x80, org, (IDWriteFontFace *)&ff, 16.0f, 1, FALSE, NULL, 96.f, 96.f, &gxf, (void **)&img);
        CHECK(SUCCEEDED(hr) && img != NULL, "GetColorBitmapGlyphImage valid BGRA hr=0x%08lx", (unsigned long)hr);
        if (img) { IUnknown_Release(img); img = NULL; }

        ff.mode = 3;
        hr = pGetColorBmp(dc4, 0x08, org, (IDWriteFontFace *)&ff, 16.0f, 1, FALSE, NULL, 96.f, 96.f, &gxf, (void **)&img);
        CHECK(SUCCEEDED(hr) && img != NULL, "GetColorBitmapGlyphImage valid PNG hr=0x%08lx", (unsigned long)hr);
        if (img) { IUnknown_Release(img); img = NULL; }
        CHECK(ff.release_ctx_calls == 4, "ReleaseGlyphImageData called 4 times (%ld)", (long)ff.release_ctx_calls);

        IUnknown_Release(dc4);
    }

    if (br) IUnknown_Release((IUnknown *)br);
    if (tgt) { ID2D1DeviceContext_SetTarget(dc, NULL); IUnknown_Release((IUnknown *)tgt); }
    IUnknown_Release((IUnknown *)dc);
    IUnknown_Release((IUnknown *)dev);
    CHECK(ff.refs == 1, "fontFace released cleanly after Device destroy (refs=%ld)", (long)ff.refs);
    md3d_rel(mdev);
    ID2D1Factory1_Release(fac);
}

/* ============================================================================
 * 2. scrollbar (flat_map OOM probe + fault-safe FlatSB / GetScrollBarInfo / ScrollWindowEx)
 * ============================================================================ */
static void test_scrollbar(void)
{
    HMODULE c32 = LoadLibraryA("comctl32.dll");
    CHECK(c32 != NULL, "LoadLibrary comctl32");
    typedef BOOL (WINAPI *pfn_InitFlatSB)(HWND);
    typedef HRESULT (WINAPI *pfn_UninitFlatSB)(HWND);
    typedef BOOL (WINAPI *pfn_SetProp)(HWND, UINT, INT_PTR, BOOL);
    typedef BOOL (WINAPI *pfn_GetProp)(HWND, UINT, int *);
    typedef BOOL (WINAPI *pfn_GetPropPtr)(HWND, UINT, INT_PTR *);
    pfn_InitFlatSB pInitFlatSB = c32 ? (pfn_InitFlatSB)(void *)GetProcAddress(c32, "InitializeFlatSB") : NULL;
    pfn_UninitFlatSB pUninitFlatSB = c32 ? (pfn_UninitFlatSB)(void *)GetProcAddress(c32, "UninitializeFlatSB") : NULL;
    pfn_SetProp pSetProp = c32 ? (pfn_SetProp)(void *)GetProcAddress(c32, "FlatSB_SetScrollProp") : NULL;
    pfn_GetProp pGetProp = c32 ? (pfn_GetProp)(void *)GetProcAddress(c32, "FlatSB_GetScrollProp") : NULL;
    pfn_GetPropPtr pGetPropPtr = c32 ? (pfn_GetPropPtr)(void *)GetProcAddress(c32, "FlatSB_GetScrollPropPtr") : NULL;
    CHECK(pInitFlatSB && pUninitFlatSB && pSetProp && pGetProp && pGetPropPtr, "FlatSB exports resolved");

    HWND w = CreateWindowExW(0, L"STATIC", L"sb_test", WS_POPUP | WS_VSCROLL | WS_HSCROLL,
                             0, 0, 200, 150, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND ctl = CreateWindowExW(0, L"SCROLLBAR", L"", WS_CHILD | SBS_VERT,
                               0, 0, 16, 100, w, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(w != NULL && ctl != NULL, "created scroll host & SCROLLBAR control");
    if (w && pInitFlatSB) {
        CHECK(pInitFlatSB(w) == TRUE, "InitializeFlatSB first");
        CHECK(pInitFlatSB(w) == TRUE, "InitializeFlatSB idempotent second");
        CHECK(pSetProp(w, 0x01 /* WSB_PROP_CYVSCROLL */, 22, FALSE) == TRUE, "FlatSB_SetScrollProp");
        int pv = 0;
        INT_PTR pv_ptr = 0;
        CHECK(pGetProp(w, 0x01, &pv) == TRUE && pv == 22, "FlatSB_GetScrollProp valid (%d)", pv);
        CHECK(pGetPropPtr(w, 0x01, &pv_ptr) == TRUE && pv_ptr == 22, "FlatSB_GetScrollPropPtr valid (%lld)", (long long)pv_ptr);

        /* Faulting pointers to FlatSB_GetScrollProp / Ptr */
        CHECK(pGetProp(w, 0x01, NULL) == FALSE, "FlatSB_GetScrollProp NULL");
        CHECK(pGetProp(w, 0x01, (int *)g_ro_page) == FALSE, "FlatSB_GetScrollProp RO");
        CHECK(pGetProp(w, 0x01, (int *)g_noacc_page) == FALSE, "FlatSB_GetScrollProp NOACCESS");
        CHECK(pGetPropPtr(w, 0x01, NULL) == FALSE, "FlatSB_GetScrollPropPtr NULL");
        CHECK(pGetPropPtr(w, 0x01, (INT_PTR *)g_ro_page) == FALSE, "FlatSB_GetScrollPropPtr RO");
        CHECK(pGetPropPtr(w, 0x01, (INT_PTR *)g_noacc_page) == FALSE, "FlatSB_GetScrollPropPtr NOACCESS");

        /* GetScrollBarInfo valid & faulting */
        SCROLLBARINFO sbi = {};
        sbi.cbSize = sizeof sbi;
        CHECK(GetScrollBarInfo(w, OBJID_VSCROLL, &sbi) == TRUE, "GetScrollBarInfo valid");
        SetLastError(0);
        CHECK(GetScrollBarInfo(w, OBJID_VSCROLL, (SCROLLBARINFO *)g_noacc_page) == FALSE &&
              GetLastError() == ERROR_NOACCESS, "GetScrollBarInfo NOACCESS err=%lu", (unsigned long)GetLastError());
        /* RO page starts with 0 (bad cbSize) or test RO writeback via straddle/RO */
        SetLastError(0);
        CHECK(GetScrollBarInfo(w, OBJID_VSCROLL, (SCROLLBARINFO *)g_ro_page) == FALSE, "GetScrollBarInfo RO");

        /* SetScrollInfo / GetScrollInfo / GetScrollRange / ScrollWindowEx faulting */
        SCROLLINFO si = {};
        si.cbSize = sizeof si; si.fMask = SIF_RANGE | SIF_POS; si.nMin = 0; si.nMax = 200; si.nPos = 40;
        SetScrollInfo(w, SB_VERT, &si, FALSE);
        SCROLLINFO si2 = {}; si2.cbSize = sizeof si2; si2.fMask = SIF_ALL;
        CHECK(GetScrollInfo(w, SB_VERT, &si2) == TRUE && si2.nPos == 40, "GetScrollInfo valid pos=%d", si2.nPos);
        CHECK(GetScrollInfo(w, SB_VERT, (SCROLLINFO *)g_noacc_page) == FALSE, "GetScrollInfo NOACCESS");
        CHECK(GetScrollInfo(w, SB_VERT, (SCROLLINFO *)g_ro_page) == FALSE, "GetScrollInfo RO");
        CHECK(GetScrollRange(w, SB_VERT, (int *)g_ro_page, (int *)g_noacc_page) == FALSE, "GetScrollRange RO/NOACCESS");
        CHECK(ScrollWindowEx(w, 1, 1, (const RECT *)g_noacc_page, NULL, NULL, NULL, 0) == 0, "ScrollWindowEx NOACCESS scroll");
        CHECK(ScrollWindowEx(w, 1, 1, NULL, NULL, NULL, (RECT *)g_ro_page, 0) == 0, "ScrollWindowEx RO upd");

        CHECK(pUninitFlatSB(w) == S_OK, "UninitializeFlatSB");
    }

    /* xembed what=14: exercises OOM-probed clients/subs/subhosts_sync */
    typedef int64_t (WINAPI *pfn_xembed_test)(HWND, HWND, int, uint64_t *);
    pfn_xembed_test xt = (pfn_xembed_test)(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaXembedTest");
    if (xt && w && ctl) {
        uint64_t xout[4] = {};
        int64_t xmask = xt(ctl, w, 14, xout);
        CHECK((xmask & 31) == 31, "TitaniaXembedTest(14) mask=0x%llx", (unsigned long long)xmask);
    }

    if (ctl) DestroyWindow(ctl);
    if (w) DestroyWindow(w);
}

/* ============================================================================
 * 3. dstorage (faulting guest pointers & GDEFLATE codec roundtrip)
 * ============================================================================ */
static const GUID IID_IDStorageFactory_t          = { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
static const GUID IID_IDStorageStatusArray_t      = { 0x82397587, 0x7cd5, 0x453b, { 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56 } };
static const GUID IID_IDStorageFile_t             = { 0x5de95e7b, 0x955a, 0x4868, { 0xa7, 0x3c, 0x24, 0x3b, 0x29, 0xf4, 0xb8, 0xda } };
static const GUID IID_IDStorageCompressionCodec_t = { 0x84ef5121, 0x9b43, 0x4d03, { 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateQueue)(void *, const void *, const GUID *, void **);
    HRESULT (WINAPI *OpenFile)(void *, const WCHAR *, const GUID *, void **);
    HRESULT (WINAPI *CreateStatusArray)(void *, UINT32, const char *, const GUID *, void **);
    void    (WINAPI *SetDebugFlags)(void *, UINT32);
    HRESULT (WINAPI *SetStagingBufferSize)(void *, UINT32);
} DSFactoryVt;
typedef struct { DSFactoryVt *vt; } DSFactory;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CompressBuffer)(void *, const void *, SIZE_T, INT32, void *, SIZE_T, SIZE_T *);
    HRESULT (WINAPI *DecompressBuffer)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
    SIZE_T  (WINAPI *CompressBufferBound)(void *, SIZE_T);
} DSCodecVt;
typedef struct { DSCodecVt *vt; } DSCodec;

static void test_dstorage(void)
{
    HMODULE ds = LoadLibraryA("dstorage.dll");
    CHECK(ds != NULL, "LoadLibrary dstorage.dll");
    if (!ds) return;
    typedef HRESULT (WINAPI *pfn_GetFactory)(const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_CreateCodec)(UINT8, UINT32, const GUID *, void **);
    pfn_GetFactory pGetFac = (pfn_GetFactory)(void *)GetProcAddress(ds, "DStorageGetFactory");
    pfn_CreateCodec pCreateCodec = (pfn_CreateCodec)(void *)GetProcAddress(ds, "DStorageCreateCompressionCodec");
    CHECK(pGetFac && pCreateCodec, "dstorage exports resolved");
    if (!pGetFac || !pCreateCodec) return;

    /* Faulting DStorageGetFactory */
    CHECK(FAILED(pGetFac(&IID_IDStorageFactory_t, (void **)g_ro_page)), "DStorageGetFactory RO ppv");
    CHECK(FAILED(pGetFac((const GUID *)g_noacc_page, (void **)g_ro_page)), "DStorageGetFactory NOACCESS iid");

    DSFactory *fac = NULL;
    HRESULT hr = pGetFac(&IID_IDStorageFactory_t, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DStorageGetFactory valid hr=0x%08lx", (unsigned long)hr);
    if (fac) {
        void *outp = NULL;
        CHECK(FAILED(fac->vt->CreateStatusArray(fac, 4, "ok", &IID_IDStorageStatusArray_t, (void **)g_ro_page)), "CreateStatusArray RO ppv");
        CHECK(FAILED(fac->vt->CreateStatusArray(fac, 4, (const char *)g_noacc_page, &IID_IDStorageStatusArray_t, &outp)), "CreateStatusArray NOACCESS name");
        CHECK(FAILED(fac->vt->OpenFile(fac, (const WCHAR *)g_noacc_page, &IID_IDStorageFile_t, &outp)), "OpenFile NOACCESS path");
        CHECK(FAILED(fac->vt->OpenFile(fac, L"C:\\nonexistent_h47", &IID_IDStorageFile_t, (void **)g_ro_page)), "OpenFile RO ppv");
        CHECK(FAILED(fac->vt->CreateQueue(fac, g_noacc_page, &IID_IUnknown, &outp)), "CreateQueue NOACCESS desc");
        hr = fac->vt->CreateStatusArray(fac, 4, "h47", &IID_IDStorageStatusArray_t, &outp);
        CHECK(SUCCEEDED(hr) && outp != NULL, "CreateStatusArray valid hr=0x%08lx", (unsigned long)hr);
        if (outp) ((IUnknown *)outp)->lpVtbl->Release((IUnknown *)outp);
        fac->vt->Release(fac);
    }

    /* GDEFLATE codec faulting pointers + valid roundtrip */
    DSCodec *codec = NULL;
    hr = pCreateCodec(1 /* GDEFLATE */, 1, &IID_IDStorageCompressionCodec_t, (void **)&codec);
    CHECK(SUCCEEDED(hr) && codec != NULL, "DStorageCreateCompressionCodec hr=0x%08lx", (unsigned long)hr);
    if (codec) {
        BYTE src[128], comp[512], decomp[128];
        for (size_t i = 0; i < sizeof src; i++) src[i] = (BYTE)(i * 3u + 1u);
        SIZE_T csz = 0, dsz = 0;
        CHECK(FAILED(codec->vt->CompressBuffer(codec, g_noacc_page, 64, 0, comp, sizeof comp, &csz)), "CompressBuffer NOACCESS src");
        CHECK(FAILED(codec->vt->CompressBuffer(codec, src, sizeof src, 0, g_ro_page, 64, &csz)), "CompressBuffer RO dst");
        CHECK(FAILED(codec->vt->CompressBuffer(codec, src, sizeof src, 0, comp, sizeof comp, (SIZE_T *)g_ro_page)), "CompressBuffer RO outsize");
        hr = codec->vt->CompressBuffer(codec, src, sizeof src, 0, comp, sizeof comp, &csz);
        CHECK(SUCCEEDED(hr) && csz > 0, "CompressBuffer valid hr=0x%08lx csz=%zu", (unsigned long)hr, (size_t)csz);
        if (SUCCEEDED(hr) && csz > 0) {
            CHECK(FAILED(codec->vt->DecompressBuffer(codec, g_noacc_page, csz, decomp, sizeof decomp, &dsz)), "DecompressBuffer NOACCESS src");
            CHECK(FAILED(codec->vt->DecompressBuffer(codec, comp, csz, g_ro_page, sizeof decomp, &dsz)), "DecompressBuffer RO dst");
            CHECK(FAILED(codec->vt->DecompressBuffer(codec, comp, csz, decomp, sizeof decomp, (SIZE_T *)g_ro_page)), "DecompressBuffer RO outsize");
            hr = codec->vt->DecompressBuffer(codec, comp, csz, decomp, sizeof decomp, &dsz);
            CHECK(SUCCEEDED(hr) && dsz == sizeof src && memcmp(src, decomp, sizeof src) == 0,
                  "DecompressBuffer valid roundtrip hr=0x%08lx dsz=%zu", (unsigned long)hr, (size_t)dsz);
        }
        codec->vt->Release(codec);
    }
}

/* ============================================================================
 * 4. shell32_pidl (faulting guest pointers & valid PIDL / IShellItem roundtrip)
 * ============================================================================ */
static void test_shell32_pidl(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "LoadLibrary shell32.dll");
    if (!sh) return;
    typedef HRESULT (WINAPI *pfn_CreateItem)(PCWSTR, IBindCtx *, REFIID, void **);
    typedef LPITEMIDLIST (WINAPI *pfn_ILCreateW)(PCWSTR);
    typedef void (WINAPI *pfn_ILFree)(LPITEMIDLIST);
    typedef HRESULT (WINAPI *pfn_SHParse)(LPCWSTR, IBindCtx *, LPITEMIDLIST *, SFGAOF, SFGAOF *);
    typedef HRESULT (WINAPI *pfn_GetIDList)(IUnknown *, LPITEMIDLIST *);

    pfn_CreateItem pCreateItem = (pfn_CreateItem)(void *)GetProcAddress(sh, "SHCreateItemFromParsingName");
    pfn_ILCreateW pILCreate = (pfn_ILCreateW)(void *)GetProcAddress(sh, "ILCreateFromPathW");
    pfn_ILFree pILFree = (pfn_ILFree)(void *)GetProcAddress(sh, "ILFree");
    pfn_SHParse pSHParse = (pfn_SHParse)(void *)GetProcAddress(sh, "SHParseDisplayName");
    pfn_GetIDList pGetIDList = (pfn_GetIDList)(void *)GetProcAddress(sh, "SHGetIDListFromObject");
    CHECK(pCreateItem && pILCreate && pILFree && pSHParse && pGetIDList, "shell32_pidl exports resolved");

    void *item = NULL;
    if (pCreateItem) {
        CHECK(FAILED(pCreateItem((PCWSTR)g_noacc_page, NULL, &IID_IUnknown, &item)), "SHCreateItemFromParsingName NOACCESS path");
        CHECK(FAILED(pCreateItem(L"C:\\Windows", NULL, &IID_IUnknown, (void **)g_ro_page)), "SHCreateItemFromParsingName RO ppv");
        HRESULT hr = pCreateItem(L"C:\\Windows", NULL, &IID_IUnknown, &item);
        CHECK(SUCCEEDED(hr) && item != NULL, "SHCreateItemFromParsingName valid hr=0x%08lx", (unsigned long)hr);
        if (item) {
            LPITEMIDLIST pidl = NULL;
            if (pGetIDList) {
                CHECK(FAILED(pGetIDList((IUnknown *)g_noacc_page, &pidl)), "SHGetIDListFromObject NOACCESS obj");
                CHECK(FAILED(pGetIDList((IUnknown *)item, (LPITEMIDLIST *)g_ro_page)), "SHGetIDListFromObject RO ppidl");
                hr = pGetIDList((IUnknown *)item, &pidl);
                CHECK(SUCCEEDED(hr) && pidl != NULL, "SHGetIDListFromObject valid hr=0x%08lx", (unsigned long)hr);
                if (pidl && pILFree) pILFree(pidl);
            }
            ((IUnknown *)item)->lpVtbl->Release((IUnknown *)item);
        }
    }
    if (pILCreate && pILFree) {
        CHECK(pILCreate((PCWSTR)g_noacc_page) == NULL, "ILCreateFromPathW NOACCESS path");
        LPITEMIDLIST p = pILCreate(L"C:\\Windows");
        CHECK(p != NULL, "ILCreateFromPathW valid");
        if (p) pILFree(p);
    }
    if (pSHParse && pILFree) {
        LPITEMIDLIST pidl = NULL;
        CHECK(FAILED(pSHParse((LPCWSTR)g_noacc_page, NULL, &pidl, 0, NULL)), "SHParseDisplayName NOACCESS name");
        CHECK(FAILED(pSHParse(L"C:\\Windows", NULL, (LPITEMIDLIST *)g_ro_page, 0, NULL)), "SHParseDisplayName RO ppidl");
        HRESULT hr = pSHParse(L"C:\\Windows", NULL, &pidl, 0, NULL);
        CHECK(SUCCEEDED(hr) && pidl != NULL, "SHParseDisplayName valid hr=0x%08lx", (unsigned long)hr);
        if (pidl) pILFree(pidl);
    }
}

/* ============================================================================
 * 5. d3d10 (faulting guest pointers & state block mask / blob roundtrips)
 * ============================================================================ */
typedef struct { BYTE raw[76]; } D3D10_MASK_t;

static void test_d3d10(void)
{
    HMODULE d10 = LoadLibraryA("d3d10.dll");
    CHECK(d10 != NULL, "LoadLibrary d3d10.dll");
    if (!d10) return;
    typedef HRESULT (WINAPI *pfn_MaskAll)(D3D10_MASK_t *);
    typedef HRESULT (WINAPI *pfn_MaskCap)(D3D10_MASK_t *, UINT, UINT, UINT);
    typedef BOOL    (WINAPI *pfn_MaskGet)(D3D10_MASK_t *, UINT, UINT);
    typedef HRESULT (WINAPI *pfn_CreateBlob)(SIZE_T, void **);
    typedef HRESULT (WINAPI *pfn_CreateSB)(void *, D3D10_MASK_t *, void **);
    typedef HRESULT (WINAPI *pfn_CreateFx)(void *, SIZE_T, UINT, void *, void *, void **);

    pfn_MaskAll pEnableAll = (pfn_MaskAll)(void *)GetProcAddress(d10, "D3D10StateBlockMaskEnableAll");
    pfn_MaskAll pDisableAll = (pfn_MaskAll)(void *)GetProcAddress(d10, "D3D10StateBlockMaskDisableAll");
    pfn_MaskCap pEnableCap = (pfn_MaskCap)(void *)GetProcAddress(d10, "D3D10StateBlockMaskEnableCapture");
    pfn_MaskGet pGetSet = (pfn_MaskGet)(void *)GetProcAddress(d10, "D3D10StateBlockMaskGetSetting");
    pfn_CreateBlob pCreateBlob = (pfn_CreateBlob)(void *)GetProcAddress(d10, "D3D10CreateBlob");
    pfn_CreateSB pCreateSB = (pfn_CreateSB)(void *)GetProcAddress(d10, "D3D10CreateStateBlock");
    pfn_CreateFx pCreateFx = (pfn_CreateFx)(void *)GetProcAddress(d10, "D3D10CreateEffectFromMemory");
    CHECK(pEnableAll && pDisableAll && pEnableCap && pGetSet && pCreateBlob && pCreateSB && pCreateFx, "d3d10 exports resolved");

    if (pEnableAll && pDisableAll && pEnableCap && pGetSet) {
        D3D10_MASK_t m = {};
        CHECK(pDisableAll(&m) == S_OK, "D3D10StateBlockMaskDisableAll valid");
        CHECK(pEnableCap(&m, 1 /* VS */, 0, 1) == S_OK, "D3D10StateBlockMaskEnableCapture valid");
        CHECK(pGetSet(&m, 1, 0) == TRUE, "D3D10StateBlockMaskGetSetting valid");
        CHECK(FAILED(pEnableAll((D3D10_MASK_t *)g_ro_page)), "D3D10StateBlockMaskEnableAll RO");
        CHECK(FAILED(pDisableAll((D3D10_MASK_t *)g_noacc_page)), "D3D10StateBlockMaskDisableAll NOACCESS");
        CHECK(FAILED(pEnableCap((D3D10_MASK_t *)g_ro_page, 1, 0, 1)), "D3D10StateBlockMaskEnableCapture RO");
        CHECK(pGetSet((D3D10_MASK_t *)g_noacc_page, 1, 0) == FALSE, "D3D10StateBlockMaskGetSetting NOACCESS");
    }
    if (pCreateBlob) {
        void *blob = NULL;
        CHECK(FAILED(pCreateBlob(64, (void **)g_ro_page)), "D3D10CreateBlob RO ppBlob");
        CHECK(FAILED(pCreateBlob(64, (void **)g_noacc_page)), "D3D10CreateBlob NOACCESS ppBlob");
        HRESULT hr = pCreateBlob(64, &blob);
        CHECK(SUCCEEDED(hr) && blob != NULL, "D3D10CreateBlob valid hr=0x%08lx", (unsigned long)hr);
        if (blob) ((IUnknown *)blob)->lpVtbl->Release((IUnknown *)blob);
    }
    if (pCreateSB) {
        void *sb = NULL;
        CHECK(FAILED(pCreateSB(g_noacc_page, (D3D10_MASK_t *)g_noacc_page, &sb)), "D3D10CreateStateBlock NOACCESS dev/mask");
        CHECK(FAILED(pCreateSB(g_noacc_page, (D3D10_MASK_t *)g_ro_page, (void **)g_ro_page)), "D3D10CreateStateBlock RO out");
    }
    if (pCreateFx) {
        void *fx = NULL;
        CHECK(FAILED(pCreateFx(g_noacc_page, 64, 0, g_noacc_page, NULL, &fx)), "D3D10CreateEffectFromMemory NOACCESS data");
        CHECK(FAILED(pCreateFx(g_ro_page, 64, 0, g_noacc_page, NULL, (void **)g_ro_page)), "D3D10CreateEffectFromMemory RO out");
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_straddle = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_ro_page || !g_noacc_page || !g_straddle) {
        fprintf(stderr, "VirtualAlloc failed\n");
        return 1;
    }
    DWORD oldp = 0;
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    VirtualProtect(g_straddle + 4096, 4096, PAGE_NOACCESS, &oldp);

    test_d2d1_target();
    test_scrollbar();
    test_dstorage();
    test_shell32_pidl();
    test_d3d10();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_noacc_page, 0, MEM_RELEASE);
    VirtualFree(g_straddle, 0, MEM_RELEASE);
    CoUninitialize();

    printf("test_h47_p1_abi01_comdat_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_H47_P1_ABI01_COMDAT_1440 OK\n");
        return 0;
    }
    return 1;
}
