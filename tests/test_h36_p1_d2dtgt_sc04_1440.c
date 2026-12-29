/*
 * Focused dual-arch regression tests for Bug Hunt 34 + 35 P1 in src/d2d1_target.cpp:
 *   1. H34-SC-04: RT::glyph_slot O(1) face-pinning lookup via sentinel GlyphKey in dev->glyph_slots
 *      - Pins 2,048 distinct IDWriteFontFace objects (each AddRef'd exactly once).
 *      - Draws a second glyph from every face -> verifies zero duplicate AddRefs (refs == 2).
 *      - Overflows the 2048x2048 glyph atlas to trigger Device::atlas_reset() -> verifies all
 *        2,048 pinned faces are released (refs == 1) and sentinel entries are cleared in lockstep.
 *      - Re-draws from previously pinned faces after atlas_reset() -> verifies re-pinning (refs == 2).
 *      - Destroys context & device -> verifies zero leaked face refs (all refs == 1).
 *   2. H35-PERF-01: Outlined RTFront<I> helpers & de-templatized out-of-line DCFront (+ DCTearOff)
 *      - Exercises outlined RTFront<I> methods across ContextObj, BitmapRTObj, and DCTearOff
 *        including valid paths and NULL / PAGE_NOACCESS / PAGE_READONLY fault-safety probes.
 *      - Exercises out-of-line DCFront methods and non-template DCFront::as_image via DrawImage
 *        on bitmaps and command lists with composite modes.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>
#ifndef ID2D1Image
typedef struct ID2D1Image ID2D1Image;
#endif
#define LIST_CLOSE(l) (((HRESULT (WINAPI *)(void *))(*(void ***)(l))[5])(l))
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page;
static void *g_noacc_page;

/* ---- Minimal i386+x64 stdcall-exact mock D3D11 device/context/resource ---- */
static const GUID IID_ID3D11Device_         = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Device1_        = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID IID_ID3D11DeviceContext1_ = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID IID_IDXGIDevice_          = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID IID_ID3D11Texture2D_      = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };

typedef struct MockD3D {
    void **vt;
    LONG refs;
    int kind; /* 1=dev, 2=ctx, 3=res/tex */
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
        (o->kind == 1 && (IsEqualGUID(iid, &IID_ID3D11Device_) || IsEqualGUID(iid, &IID_ID3D11Device1_) || IsEqualGUID(iid, &IID_IDXGIDevice_))) ||
        (o->kind == 2 && IsEqualGUID(iid, &IID_ID3D11DeviceContext1_)) ||
        (o->kind == 3 && IsEqualGUID(iid, &IID_ID3D11Texture2D_))) {
        md3d_addref(o); *out = o; return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI md3d_mk_res(MockD3D *d, const void *a, const void *b, void **out)
{
    (void)a; (void)b; *out = md3d_new(g_res_vt, 3, d); return S_OK;
}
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

static void WINAPI mres_get_dev(MockD3D *r, void **out)
{
    *out = r->owner;
    if (r->owner) md3d_addref(r->owner);
}
static void WINAPI mres_tex_desc(MockD3D *r, UINT *desc)
{
    if (!desc) return;
    memset(desc, 0, 11 * sizeof(UINT));
    desc[0] = r->w ? r->w : 64;
    desc[1] = r->h ? r->h : 64;
    desc[2] = 1; desc[3] = 1;
    desc[4] = r->fmt ? r->fmt : 87;
    desc[5] = 1; desc[6] = 0;
    desc[7] = r->usage; desc[8] = r->bind; desc[9] = r->cpu; desc[10] = r->misc;
}

/* Exact stdcall arities for ID3D11DeviceContext / ID3D11DeviceContext1 slots used by d2d1 */
static void WINAPI mctx_a0(void *c) { (void)c; }
static void WINAPI mctx_a1(void *c, uintptr_t a1) { (void)c; (void)a1; }
static void WINAPI mctx_a2(void *c, uintptr_t a1, uintptr_t a2) { (void)c; (void)a1; (void)a2; }
static void WINAPI mctx_a3(void *c, uintptr_t a1, uintptr_t a2, uintptr_t a3) { (void)c; (void)a1; (void)a2; (void)a3; }
static void WINAPI mctx_a4(void *c, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4) { (void)c; (void)a1; (void)a2; (void)a3; (void)a4; }
static void WINAPI mctx_a6(void *c, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6)
{ (void)c; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; }
static void WINAPI mctx_a8(void *c, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t a7, uintptr_t a8)
{ (void)c; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; }
typedef struct { void *pData; UINT RowPitch; UINT DepthPitch; } MAPPED_;
static HRESULT WINAPI mctx_map(void *c, void *res, UINT sub, UINT type, UINT flags, MAPPED_ *m)
{
    (void)c; (void)res; (void)sub; (void)type; (void)flags;
    if (m) { m->pData = g_map_buf; m->RowPitch = 1024; m->DepthPitch = sizeof g_map_buf; }
    return S_OK;
}
static void WINAPI mctx_swap_state(void *c, void *st, void **prev)
{
    (void)c; (void)st;
    if (prev) *prev = NULL;
}

static void init_mock_d3d_vtables(void)
{
    g_res_vt[0] = (void *)md3d_qi; g_res_vt[1] = (void *)md3d_addref; g_res_vt[2] = (void *)md3d_rel;
    g_res_vt[3] = (void *)mres_get_dev; g_res_vt[10] = (void *)mres_tex_desc;

    g_ctx_vt[0] = (void *)md3d_qi; g_ctx_vt[1] = (void *)md3d_addref; g_ctx_vt[2] = (void *)md3d_rel;
    g_ctx_vt[7] = (void *)mctx_a3;   /* VSSetConstantBuffers */
    g_ctx_vt[8] = (void *)mctx_a3;   /* PSSetShaderResources */
    g_ctx_vt[9] = (void *)mctx_a3;   /* PSSetShader */
    g_ctx_vt[10] = (void *)mctx_a3;  /* PSSetSamplers */
    g_ctx_vt[11] = (void *)mctx_a3;  /* VSSetShader */
    g_ctx_vt[13] = (void *)mctx_a2;  /* Draw */
    g_ctx_vt[14] = (void *)mctx_map; /* Map */
    g_ctx_vt[15] = (void *)mctx_a2;  /* Unmap */
    g_ctx_vt[16] = (void *)mctx_a3;  /* PSSetConstantBuffers */
    g_ctx_vt[17] = (void *)mctx_a1;  /* IASetInputLayout */
    g_ctx_vt[21] = (void *)mctx_a4;  /* DrawInstanced */
    g_ctx_vt[23] = (void *)mctx_a3;  /* GSSetShader */
    g_ctx_vt[24] = (void *)mctx_a1;  /* IASetPrimitiveTopology */
    g_ctx_vt[25] = (void *)mctx_a3;  /* VSSetShaderResources */
    g_ctx_vt[33] = (void *)mctx_a3;  /* OMSetRenderTargets */
    g_ctx_vt[35] = (void *)mctx_a3;  /* OMSetBlendState */
    g_ctx_vt[36] = (void *)mctx_a2;  /* OMSetDepthStencilState */
    g_ctx_vt[43] = (void *)mctx_a1;  /* RSSetState */
    g_ctx_vt[44] = (void *)mctx_a2;  /* RSSetViewports */
    g_ctx_vt[45] = (void *)mctx_a2;  /* RSSetScissorRects */
    g_ctx_vt[46] = (void *)mctx_a8;  /* CopySubresourceRegion */
    g_ctx_vt[47] = (void *)mctx_a2;  /* CopyResource */
    g_ctx_vt[48] = (void *)mctx_a6;  /* UpdateSubresource */
    g_ctx_vt[50] = (void *)mctx_a2;  /* ClearRenderTargetView */
    g_ctx_vt[60] = (void *)mctx_a3;  /* HSSetShader */
    g_ctx_vt[64] = (void *)mctx_a3;  /* DSSetShader */
    g_ctx_vt[111] = (void *)mctx_a0; /* Flush */
    g_ctx_vt[131] = (void *)mctx_swap_state; /* SwapDeviceContextState */

    g_dev_vt[0] = (void *)md3d_qi; g_dev_vt[1] = (void *)md3d_addref; g_dev_vt[2] = (void *)md3d_rel;
    g_dev_vt[3] = (void *)md3d_mk_res;   /* CreateBuffer */
    g_dev_vt[5] = (void *)md3d_mk_tex2d; /* CreateTexture2D */
    g_dev_vt[7] = (void *)md3d_mk_res;   /* CreateShaderResourceView */
    g_dev_vt[9] = (void *)md3d_mk_res;   /* CreateRenderTargetView */
    g_dev_vt[12] = (void *)md3d_mk_sh;   /* CreateVertexShader */
    g_dev_vt[15] = (void *)md3d_mk_sh;   /* CreatePixelShader */
    g_dev_vt[20] = (void *)md3d_mk_st;   /* CreateBlendState */
    g_dev_vt[22] = (void *)md3d_mk_st;   /* CreateRasterizerState */
    g_dev_vt[23] = (void *)md3d_mk_st;   /* CreateSamplerState */
    g_dev_vt[37] = (void *)md3d_fl;      /* GetFeatureLevel */
    g_dev_vt[39] = (void *)md3d_rem;     /* GetDeviceRemovedReason */
    g_dev_vt[40] = (void *)md3d_ctx;     /* GetImmediateContext */
    g_dev_vt[47] = (void *)md3d_cstate;  /* CreateDeviceContextState */
}

/* ---- Mock IDWriteFontFace for H34-SC-04 glyph-atlas face pinning ---- */
typedef struct {
    void **vt;
    LONG refs;
    float box_px;
    LONG outline_calls;
} MockFontFace;

static void *g_face_vt[20];

static HRESULT WINAPI mff_qi(MockFontFace *f, const GUID *iid, void **out)
{
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDWriteFontFace)) {
        InterlockedIncrement(&f->refs);
        *out = f;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mff_addref(MockFontFace *f) { return (ULONG)InterlockedIncrement(&f->refs); }
static ULONG WINAPI mff_rel(MockFontFace *f) { return (ULONG)InterlockedDecrement(&f->refs); }
static void WINAPI mff_metrics(MockFontFace *f, DWRITE_FONT_METRICS *m)
{
    (void)f;
    memset(m, 0, sizeof *m);
    m->designUnitsPerEm = 1000;
    m->ascent = 800;
    m->descent = 200;
}
static HRESULT WINAPI mff_glyph_metrics(MockFontFace *f, const UINT16 *idx, UINT32 n, DWRITE_GLYPH_METRICS *out, BOOL sideways)
{
    (void)f; (void)idx; (void)sideways;
    for (UINT32 i = 0; i < n; i++) {
        memset(&out[i], 0, sizeof out[i]);
        out[i].advanceWidth = 500;
        out[i].advanceHeight = 1000;
    }
    return S_OK;
}
static HRESULT WINAPI mff_outline(MockFontFace *f, FLOAT em, const UINT16 *idx, const FLOAT *adv,
                                  const DWRITE_GLYPH_OFFSET *off, UINT32 n, BOOL sideways, BOOL rtl,
                                  ID2D1SimplifiedGeometrySink *sink)
{
    (void)idx; (void)adv; (void)off; (void)sideways; (void)rtl;
    InterlockedIncrement(&f->outline_calls);
    if (!sink || !n) return S_OK;
    float s = f->box_px > 0.0f ? f->box_px : em;
    D2D1_POINT_2F p0 = { 1.0f, 1.0f };
    D2D1_POINT_2F pts[3] = { { 1.0f + s, 1.0f }, { 1.0f + s, 1.0f + s }, { 1.0f, 1.0f + s } };
    ID2D1SimplifiedGeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
    ID2D1SimplifiedGeometrySink_AddLines(sink, pts, 3);
    ID2D1SimplifiedGeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
    return S_OK;
}

static void init_mock_face_vtable(void)
{
    g_face_vt[0] = (void *)mff_qi;
    g_face_vt[1] = (void *)mff_addref;
    g_face_vt[2] = (void *)mff_rel;
    g_face_vt[8] = (void *)mff_metrics;
    g_face_vt[10] = (void *)mff_glyph_metrics;
    g_face_vt[14] = (void *)mff_outline;
}

/* ===================================================================== 1. H34-SC-04 */
static void test_h34_sc04_glyph_face_pinning(void)
{
    enum { N_FACES = 2048 };
    ID2D1Factory1 *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    MockD3D *mdev = md3d_new(g_dev_vt, 1, NULL);
    ID2D1Device *dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)mdev, &dev);
    CHECK(hr == S_OK && dev != NULL, "CreateDevice hr=%#lx", (unsigned long)hr);
    if (dev) hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(hr == S_OK && dc != NULL, "CreateDeviceContext hr=%#lx", (unsigned long)hr);
    if (!dc) { if (dev) IUnknown_Release((IUnknown *)dev); md3d_rel(mdev); ID2D1Factory1_Release(fac); return; }

    D2D1_BITMAP_PROPERTIES1 bp;
    memset(&bp, 0, sizeof bp);
    bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    bp.dpiX = 96.0f; bp.dpiY = 96.0f;
    bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
    ID2D1Bitmap1 *tgt = NULL;
    D2D1_SIZE_U sz = { 256, 256 };
    hr = dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp, &tgt);
    CHECK(hr == S_OK && tgt != NULL, "CreateBitmap1 target hr=%#lx", (unsigned long)hr);
    if (!tgt) { IUnknown_Release((IUnknown *)dc); IUnknown_Release((IUnknown *)dev); md3d_rel(mdev); ID2D1Factory1_Release(fac); return; }
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt);

    D2D1_COLOR_F white = { 1.0f, 1.0f, 1.0f, 1.0f };
    ID2D1SolidColorBrush *brush = NULL;
    hr = ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &white, NULL, &brush);
    CHECK(hr == S_OK && brush != NULL, "CreateSolidColorBrush hr=%#lx", (unsigned long)hr);

    MockFontFace *faces = (MockFontFace *)calloc(N_FACES, sizeof *faces);
    CHECK(faces != NULL, "alloc %d mock faces", (int)N_FACES);
    if (faces && brush) {
        for (int i = 0; i < N_FACES; i++) {
            faces[i].vt = g_face_vt;
            faces[i].refs = 1;
            faces[i].box_px = 6.0f; /* 2048 * 2 glyphs * (7x7) = ~200K px << 4M px atlas */
        }

        ULONGLONG t0 = GetTickCount64();
        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        D2D1_POINT_2F org = { 10.0f, 10.0f };
        FLOAT adv = 8.0f;
        /* Pass 1: insert glyph 0 from 2,048 distinct font faces -> each pinned once (refs == 2) */
        UINT16 g0 = 1;
        for (int i = 0; i < N_FACES; i++) {
            DWRITE_GLYPH_RUN run = { (IDWriteFontFace *)&faces[i], 12.0f, 1, &g0, &adv, NULL, FALSE, 0 };
            ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &run, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
        }
        int bad_pass1 = 0;
        for (int i = 0; i < N_FACES; i++) {
            if (faces[i].refs != 2) bad_pass1++;
        }
        CHECK(bad_pass1 == 0, "H34-SC-04 pass 1 pinned all %d faces exactly once (bad=%d)", (int)N_FACES, bad_pass1);

        /* Pass 2: insert a SECOND new glyph from each already-pinned face -> must hit sentinel & NOT re-AddRef */
        UINT16 g1 = 2;
        for (int i = 0; i < N_FACES; i++) {
            DWRITE_GLYPH_RUN run = { (IDWriteFontFace *)&faces[i], 12.0f, 1, &g1, &adv, NULL, FALSE, 0 };
            ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &run, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
        }
        int bad_pass2 = 0;
        for (int i = 0; i < N_FACES; i++) {
            if (faces[i].refs != 2) bad_pass2++;
        }
        CHECK(bad_pass2 == 0, "H34-SC-04 pass 2 no duplicate AddRef across %d faces (bad=%d)", (int)N_FACES, bad_pass2);

        ULONGLONG elapsed_ms = GetTickCount64() - t0;
        CHECK(elapsed_ms < 10000, "H34-SC-04 4096 glyph_slot insertions completed fast (%llums)", (unsigned long long)elapsed_ms);

        /* Pass 3: overflow the 2048x2048 atlas shelf with 300 distinct 140x140 glyphs -> forces atlas_reset() */
        MockFontFace big_face = { g_face_vt, 1, 140.0f, 0 };
        for (UINT16 g = 1; g <= 300; g++) {
            DWRITE_GLYPH_RUN run = { (IDWriteFontFace *)&big_face, 140.0f, 1, &g, &adv, NULL, FALSE, 0 };
            ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &run, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
        }
        hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
        CHECK(hr == S_OK, "H34-SC-04 EndDraw after atlas_reset hr=%#lx", (unsigned long)hr);

        /* All 2,048 small faces must have been released by atlas_reset() */
        int leaked_after_reset = 0;
        for (int i = 0; i < N_FACES; i++) {
            if (faces[i].refs != 1) leaked_after_reset++;
        }
        CHECK(leaked_after_reset == 0, "H34-SC-04 atlas_reset released all %d faces (leaked=%d)", (int)N_FACES, leaked_after_reset);
        CHECK(big_face.refs == 2, "H34-SC-04 big_face pinned after atlas_reset (refs=%ld)", (long)big_face.refs);

        /* Pass 4: post-reset re-pinning proves sentinel keys were cleared in lockstep with dev->faces */
        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        DWRITE_GLYPH_RUN r_first = { (IDWriteFontFace *)&faces[0], 12.0f, 1, &g0, &adv, NULL, FALSE, 0 };
        DWRITE_GLYPH_RUN r_last  = { (IDWriteFontFace *)&faces[N_FACES - 1], 12.0f, 1, &g0, &adv, NULL, FALSE, 0 };
        ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &r_first, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
        ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &r_last, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
        hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
        CHECK(hr == S_OK && faces[0].refs == 2 && faces[N_FACES - 1].refs == 2,
              "H34-SC-04 post-reset re-pinning (hr=%#lx r0=%ld rN=%ld)",
              (unsigned long)hr, (long)faces[0].refs, (long)faces[N_FACES - 1].refs);

        ID2D1SolidColorBrush_Release(brush);
        ID2D1DeviceContext_SetTarget(dc, NULL);
        IUnknown_Release((IUnknown *)tgt);
        IUnknown_Release((IUnknown *)dc);
        IUnknown_Release((IUnknown *)dev);
        dc = NULL; dev = NULL; tgt = NULL; brush = NULL;

        /* Device destructor must release all remaining pinned faces */
        CHECK(faces[0].refs == 1 && faces[N_FACES - 1].refs == 1 && big_face.refs == 1,
              "H34-SC-04 Device teardown released all faces (r0=%ld rN=%ld big=%ld)",
              (long)faces[0].refs, (long)faces[N_FACES - 1].refs, (long)big_face.refs);
    }
    free(faces);
    if (brush) ID2D1SolidColorBrush_Release(brush);
    if (tgt) IUnknown_Release((IUnknown *)tgt);
    if (dc) IUnknown_Release((IUnknown *)dc);
    if (dev) IUnknown_Release((IUnknown *)dev);
    md3d_rel(mdev);
    ID2D1Factory1_Release(fac);
}

/* ===================================================================== 2. H35-PERF-01 */
static void exercise_rt_front_methods(ID2D1Factory1 *fac, ID2D1RenderTarget *rt, const char *tag)
{
    ID2D1Factory *f_out = NULL;
    ID2D1RenderTarget_GetFactory(rt, &f_out);
    ID2D1RenderTarget_GetFactory(rt, NULL);
    ID2D1RenderTarget_GetFactory(rt, (ID2D1Factory **)g_ro_page);
    CHECK(f_out == (ID2D1Factory *)fac, "%s GetFactory match", tag);
    if (f_out) ID2D1Factory_Release(f_out);

    /* CreateBitmap + fault-safe probes */
    D2D1_BITMAP_PROPERTIES bprop = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.0f, 96.0f };
    D2D1_SIZE_U sz4 = { 4, 4 };
    UINT32 px[4 * 4] = { 0xFFFFFFFFu };
    ID2D1Bitmap *bmp = NULL;
    CHECK(ID2D1RenderTarget_CreateBitmap(rt, sz4, px, 16, &bprop, &bmp) == S_OK && bmp != NULL,
          "%s CreateBitmap", tag);
    CHECK(ID2D1RenderTarget_CreateBitmap(rt, sz4, px, 16, (const D2D1_BITMAP_PROPERTIES *)g_noacc_page, &bmp) == E_INVALIDARG,
          "%s CreateBitmap bad props", tag);
    CHECK(ID2D1RenderTarget_CreateBitmap(rt, sz4, px, 16, &bprop, (ID2D1Bitmap **)g_ro_page) == E_POINTER,
          "%s CreateBitmap RO out", tag);

    /* CreateSolidColorBrush / BitmapBrush / GradientStopCollection / Linear & Radial GradientBrush */
    D2D1_COLOR_F col = { 0.25f, 0.5f, 0.75f, 1.0f };
    ID2D1SolidColorBrush *sb = NULL;
    CHECK(ID2D1RenderTarget_CreateSolidColorBrush(rt, &col, NULL, &sb) == S_OK && sb != NULL, "%s CreateSolidColorBrush", tag);
    CHECK(ID2D1RenderTarget_CreateSolidColorBrush(rt, (const D2D1_COLOR_F *)g_noacc_page, NULL, &sb) == E_INVALIDARG, "%s CreateSolidColorBrush bad color", tag);

    ID2D1BitmapBrush *bb = NULL;
    D2D1_BITMAP_BRUSH_PROPERTIES bbp = { D2D1_EXTEND_MODE_CLAMP, D2D1_EXTEND_MODE_CLAMP, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR };
    CHECK(rt->lpVtbl->CreateBitmapBrush(rt, bmp, &bbp, NULL, &bb) == S_OK && bb != NULL, "%s CreateBitmapBrush", tag);

    D2D1_GRADIENT_STOP stops[2] = { { 0.0f, { 1, 0, 0, 1 } }, { 1.0f, { 0, 0, 1, 1 } } };
    ID2D1GradientStopCollection *gsc = NULL;
    CHECK(rt->lpVtbl->CreateGradientStopCollection(rt, stops, 2, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &gsc) == S_OK && gsc != NULL,
          "%s CreateGradientStopCollection", tag);
    ID2D1LinearGradientBrush *lgb = NULL;
    ID2D1RadialGradientBrush *rgb = NULL;
    if (gsc) {
        D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES lp = { { 0, 0 }, { 10, 10 } };
        D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES rp = { { 5, 5 }, { 0, 0 }, 5, 5 };
        CHECK(ID2D1RenderTarget_CreateLinearGradientBrush(rt, &lp, NULL, gsc, &lgb) == S_OK && lgb != NULL, "%s CreateLinearGradientBrush", tag);
        CHECK(ID2D1RenderTarget_CreateRadialGradientBrush(rt, &rp, NULL, gsc, &rgb) == S_OK && rgb != NULL, "%s CreateRadialGradientBrush", tag);
    }

    /* CreateLayer / CreateMesh / Geometry / DrawingStateBlock */
    ID2D1Layer *layer = NULL;
    D2D1_SIZE_F lsz = { 32, 32 };
    CHECK(ID2D1RenderTarget_CreateLayer(rt, &lsz, &layer) == S_OK && layer != NULL, "%s CreateLayer", tag);
    ID2D1Mesh *mesh = NULL;
    CHECK(ID2D1RenderTarget_CreateMesh(rt, &mesh) == S_OK && mesh != NULL, "%s CreateMesh", tag);
    ID2D1RectangleGeometry *geom = NULL;
    D2D1_RECT_F grc = { 2, 2, 18, 18 };
    CHECK(ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)fac, &grc, &geom) == S_OK && geom != NULL, "%s CreateRectangleGeometry", tag);
    ID2D1DrawingStateBlock *dsb = NULL;
    CHECK(ID2D1Factory_CreateDrawingStateBlock((ID2D1Factory *)fac, NULL, NULL, &dsb) == S_OK && dsb != NULL, "%s CreateDrawingStateBlock", tag);

    /* Save/RestoreDrawingState + TextRenderingParams */
    if (dsb) {
        ID2D1RenderTarget_SetTags(rt, 0x1234ULL, 0x5678ULL);
        ID2D1RenderTarget_SaveDrawingState(rt, dsb);
        ID2D1RenderTarget_SetTags(rt, 0ULL, 0ULL);
        ID2D1RenderTarget_RestoreDrawingState(rt, dsb);
        D2D1_TAG t1 = 0, t2 = 0;
        ID2D1RenderTarget_GetTags(rt, &t1, &t2);
        CHECK(t1 == 0x1234ULL && t2 == 0x5678ULL, "%s Save/RestoreDrawingState", tag);
    }
    IDWriteRenderingParams *rp_out = (IDWriteRenderingParams *)(uintptr_t)0x1;
    ID2D1RenderTarget_SetTextRenderingParams(rt, NULL);
    ID2D1RenderTarget_GetTextRenderingParams(rt, &rp_out);
    ID2D1RenderTarget_GetTextRenderingParams(rt, (IDWriteRenderingParams **)g_ro_page);
    CHECK(rp_out == NULL, "%s GetTextRenderingParams(NULL)", tag);

    /* Drawing sequence exercising BeginDraw, Clear, PushLayer/PopLayer, Draw/FillGeometry, DrawBitmap, FillOpacityMask, Flush, EndDraw */
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_Clear(rt, &col);
    D2D1_LAYER_PARAMETERS lpar = { { 0, 0, 32, 32 }, NULL, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, { 1, 0, 0, 1, 0, 0 }, 0.8f, NULL, D2D1_LAYER_OPTIONS_NONE };
    ID2D1RenderTarget_PushLayer(rt, &lpar, layer);
    if (geom && sb) {
        ID2D1RenderTarget_DrawGeometry(rt, (ID2D1Geometry *)geom, (ID2D1Brush *)sb, 1.0f, NULL);
        ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)geom, (ID2D1Brush *)sb, NULL);
    }
    if (bmp) {
        ID2D1RenderTarget_DrawBitmap(rt, bmp, &grc, 1.0f, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, NULL);
        ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_ALIASED);
        if (sb) ID2D1RenderTarget_FillOpacityMask(rt, bmp, (ID2D1Brush *)sb, D2D1_OPACITY_MASK_CONTENT_GRAPHICS, &grc, NULL);
        ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    }
    ID2D1RenderTarget_PopLayer(rt);
    CHECK(ID2D1RenderTarget_Flush(rt, NULL, NULL) == S_OK, "%s Flush", tag);
    CHECK(ID2D1RenderTarget_Flush(rt, (D2D1_TAG *)g_ro_page, NULL) == E_POINTER, "%s Flush RO out", tag);
    CHECK(ID2D1RenderTarget_EndDraw(rt, NULL, NULL) == S_OK, "%s EndDraw", tag);

    /* Fault-safe bad pointers on Clear / PushLayer / DrawBitmap */
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_Clear(rt, (const D2D1_COLOR_F *)g_noacc_page);
    ID2D1RenderTarget_PushLayer(rt, (const D2D1_LAYER_PARAMETERS *)g_noacc_page, NULL);
    ID2D1RenderTarget_DrawBitmap(rt, bmp, (const D2D1_RECT_F *)g_noacc_page, 1.0f, 0, NULL);
    CHECK(ID2D1RenderTarget_EndDraw(rt, NULL, NULL) == E_INVALIDARG, "%s EndDraw latched E_INVALIDARG", tag);

    if (dsb) ID2D1DrawingStateBlock_Release(dsb);
    if (geom) ID2D1RectangleGeometry_Release(geom);
    if (mesh) ID2D1Mesh_Release(mesh);
    if (layer) ID2D1Layer_Release(layer);
    if (rgb) ID2D1RadialGradientBrush_Release(rgb);
    if (lgb) ID2D1LinearGradientBrush_Release(lgb);
    if (gsc) ID2D1GradientStopCollection_Release(gsc);
    if (bb) ID2D1BitmapBrush_Release(bb);
    if (sb) ID2D1SolidColorBrush_Release(sb);
    if (bmp) ID2D1Bitmap_Release(bmp);
}

static void exercise_dc_front_methods(ID2D1DeviceContext *dc, ID2D1Device *dev, const char *tag)
{
    ID2D1Device *d_out = NULL;
    ID2D1DeviceContext_GetDevice(dc, &d_out);
    CHECK(d_out == dev, "%s GetDevice match", tag);
    if (d_out) IUnknown_Release((IUnknown *)d_out);

    CHECK(ID2D1DeviceContext_IsDxgiFormatSupported(dc, DXGI_FORMAT_B8G8R8A8_UNORM) == TRUE, "%s IsDxgiFormatSupported(BGRA8)", tag);
    CHECK(ID2D1DeviceContext_IsDxgiFormatSupported(dc, DXGI_FORMAT_UNKNOWN) == FALSE, "%s IsDxgiFormatSupported(UNKNOWN)", tag);
    CHECK(ID2D1DeviceContext_IsBufferPrecisionSupported(dc, D2D1_BUFFER_PRECISION_8BPC_UNORM) == TRUE, "%s IsBufferPrecisionSupported(8BPC)", tag);

    D2D1_RENDERING_CONTROLS rc_in = { D2D1_BUFFER_PRECISION_8BPC_UNORM, { 512, 512 } }, rc_out = { 0, { 0, 0 } };
    ID2D1DeviceContext_SetRenderingControls(dc, &rc_in);
    ID2D1DeviceContext_GetRenderingControls(dc, &rc_out);
    CHECK(rc_out.tileSize.width == 512 && rc_out.tileSize.height == 512, "%s RenderingControls roundtrip", tag);

    ID2D1DeviceContext_SetPrimitiveBlend(dc, D2D1_PRIMITIVE_BLEND_COPY);
    CHECK(ID2D1DeviceContext_GetPrimitiveBlend(dc) == D2D1_PRIMITIVE_BLEND_COPY, "%s PrimitiveBlend", tag);
    ID2D1DeviceContext_SetPrimitiveBlend(dc, D2D1_PRIMITIVE_BLEND_SOURCE_OVER);

    ID2D1DeviceContext_SetUnitMode(dc, D2D1_UNIT_MODE_PIXELS);
    CHECK(ID2D1DeviceContext_GetUnitMode(dc) == D2D1_UNIT_MODE_PIXELS, "%s UnitMode", tag);
    ID2D1DeviceContext_SetUnitMode(dc, D2D1_UNIT_MODE_DIPS);

    /* CreateBitmap1 + ImageBrush + BitmapBrush1 + CommandList + GetImageLocal/WorldBounds + DrawImage (composite -> DCFront::as_image) */
    D2D1_BITMAP_PROPERTIES1 bp;
    memset(&bp, 0, sizeof bp);
    bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    bp.dpiX = 96.0f; bp.dpiY = 96.0f;
    D2D1_SIZE_U sz16 = { 16, 16 };
    ID2D1Bitmap1 *src_bmp = NULL;
    CHECK(dc->lpVtbl->CreateBitmap(dc, sz16, NULL, 0, &bp, &src_bmp) == S_OK && src_bmp != NULL,
          "%s CreateBitmap1", tag);

    D2D1_IMAGE_BRUSH_PROPERTIES ibp = { { 0, 0, 16, 16 }, D2D1_EXTEND_MODE_CLAMP, D2D1_EXTEND_MODE_CLAMP, D2D1_INTERPOLATION_MODE_LINEAR };
    ID2D1ImageBrush *ib = NULL;
    CHECK(ID2D1DeviceContext_CreateImageBrush(dc, (ID2D1Image *)src_bmp, &ibp, NULL, &ib) == S_OK && ib != NULL,
          "%s CreateImageBrush", tag);

    ID2D1BitmapBrush1 *bb1 = NULL;
    D2D1_BITMAP_BRUSH_PROPERTIES1 bbp1 = { D2D1_EXTEND_MODE_CLAMP, D2D1_EXTEND_MODE_CLAMP, D2D1_INTERPOLATION_MODE_LINEAR };
    CHECK(dc->lpVtbl->CreateBitmapBrush(dc, (ID2D1Bitmap *)src_bmp, &bbp1, NULL, &bb1) == S_OK && bb1 != NULL,
          "%s CreateBitmapBrush1", tag);

    D2D1_RECT_F lb = { 0 }, wb = { 0 };
    CHECK(ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)src_bmp, &lb) == S_OK && lb.right == 16.0f && lb.bottom == 16.0f,
          "%s GetImageLocalBounds (%.1f,%.1f)", tag, lb.right, lb.bottom);
    CHECK(ID2D1DeviceContext_GetImageWorldBounds(dc, (ID2D1Image *)src_bmp, &wb) == S_OK && wb.right == 16.0f,
          "%s GetImageWorldBounds", tag);

    /* Record a CommandList, then replay it via DrawImage with composite != 0 (exercises non-template DCFront::as_image!) */
    ID2D1Image *saved_tgt = NULL;
    ID2D1DeviceContext_GetTarget(dc, &saved_tgt);
    ID2D1CommandList *cl = NULL;
    CHECK(ID2D1DeviceContext_CreateCommandList(dc, &cl) == S_OK && cl != NULL, "%s CreateCommandList", tag);
    if (cl && saved_tgt) {
        D2D1_COLOR_F c = { 0, 1, 0, 1 };
        ID2D1SolidColorBrush *sb = NULL;
        ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &c, NULL, &sb);
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)cl);
        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        D2D1_RECT_F r = { 0, 0, 12, 12 };
        if (sb) ID2D1RenderTarget_FillRectangle((ID2D1RenderTarget *)dc, &r, (ID2D1Brush *)sb);
        CHECK(ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL) == S_OK, "%s CommandList EndDraw", tag);
        CHECK(LIST_CLOSE(cl) == S_OK, "%s CommandList Close", tag);
        ID2D1DeviceContext_SetTarget(dc, saved_tgt);

        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        D2D1_POINT_2F off = { 4.0f, 4.0f };
        ID2D1DeviceContext_DrawImage(dc, (ID2D1Image *)src_bmp, &off, NULL, D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_PLUS);
        ID2D1DeviceContext_DrawImage(dc, (ID2D1Image *)cl, &off, NULL, D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_BOUNDED_SOURCE_COPY);
        CHECK(ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL) == S_OK, "%s DrawImage composite EndDraw", tag);
        if (sb) ID2D1SolidColorBrush_Release(sb);
    }

    if (cl) IUnknown_Release((IUnknown *)cl);
    if (saved_tgt) IUnknown_Release((IUnknown *)saved_tgt);
    if (bb1) IUnknown_Release((IUnknown *)bb1);
    if (ib) IUnknown_Release((IUnknown *)ib);
    if (src_bmp) IUnknown_Release((IUnknown *)src_bmp);
}

static void test_h35_perf01_rtfront_dcfront(void)
{
    ID2D1Factory1 *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    MockD3D *mdev = md3d_new(g_dev_vt, 1, NULL);
    ID2D1Device *dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)mdev, &dev);
    CHECK(hr == S_OK && dev != NULL, "CreateDevice hr=%#lx", (unsigned long)hr);
    if (dev) hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(hr == S_OK && dc != NULL, "CreateDeviceContext hr=%#lx", (unsigned long)hr);
    if (dc) {
        D2D1_BITMAP_PROPERTIES1 bp;
        memset(&bp, 0, sizeof bp);
        bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
        bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
        bp.dpiX = 96.0f; bp.dpiY = 96.0f;
        bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
        D2D1_SIZE_U sz64 = { 64, 64 };
        ID2D1Bitmap1 *tgt = NULL;
        hr = dc->lpVtbl->CreateBitmap(dc, sz64, NULL, 0, &bp, &tgt);
        CHECK(hr == S_OK && tgt != NULL, "CreateBitmap1 target hr=%#lx", (unsigned long)hr);
        if (tgt) {
            ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt);

            /* 1) ContextObj (DCFront + RTFront<ID2D1DeviceContext7>) */
            exercise_rt_front_methods(fac, (ID2D1RenderTarget *)dc, "ContextObj");
            exercise_dc_front_methods(dc, dev, "ContextObj");

            /* 2) BitmapRTObj (RTFront<ID2D1BitmapRenderTarget>) + DCTearOff (DCFront via QI) */
            ID2D1BitmapRenderTarget *brt = NULL;
            D2D1_SIZE_F csz = { 32, 32 };
            hr = ID2D1RenderTarget_CreateCompatibleRenderTarget((ID2D1RenderTarget *)dc, &csz, NULL, NULL, D2D1_COMPATIBLE_RENDER_TARGET_OPTIONS_NONE, &brt);
            CHECK(hr == S_OK && brt != NULL, "CreateCompatibleRenderTarget hr=%#lx", (unsigned long)hr);
            if (brt) {
                exercise_rt_front_methods(fac, (ID2D1RenderTarget *)brt, "BitmapRTObj");

                ID2D1DeviceContext *tearoff = NULL;
                hr = IUnknown_QueryInterface((IUnknown *)brt, &IID_ID2D1DeviceContext, (void **)&tearoff);
                CHECK(hr == S_OK && tearoff != NULL, "DCTearOff QI hr=%#lx", (unsigned long)hr);
                if (tearoff) {
                    exercise_rt_front_methods(fac, (ID2D1RenderTarget *)tearoff, "DCTearOff");
                    exercise_dc_front_methods(tearoff, dev, "DCTearOff");
                    IUnknown_Release((IUnknown *)tearoff);
                }
                IUnknown_Release((IUnknown *)brt);
            }

            ID2D1DeviceContext_SetTarget(dc, NULL);
            IUnknown_Release((IUnknown *)tgt);
        }
        IUnknown_Release((IUnknown *)dc);
    }
    if (dev) IUnknown_Release((IUnknown *)dev);
    md3d_rel(mdev);
    ID2D1Factory1_Release(fac);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_noacc_page, "VirtualAlloc guard pages");
    if (!g_ro_page || !g_noacc_page) return 1;

    init_mock_d3d_vtables();
    init_mock_face_vtable();

    test_h34_sc04_glyph_face_pinning();
    test_h35_perf01_rtfront_dcfront();

    if (g_fails) {
        printf("TEST_H36_P1_D2DTGT_SC04_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H36_P1_D2DTGT_SC04_1440 OK\n");
    return 0;
}
