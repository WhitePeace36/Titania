/* Wave 1329: Direct2D & DirectWrite Win11 10.0.26100 conformance regression tests.
 * Verifies key fixes across d2d1, dwrite:analyzer, dwrite:font, and dwrite:layout on both x64 and i386. */
#define COBJMACROS
#define CINTERFACE
#include <initguid.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <windows.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <wincodec.h>
#include <dwrite_3.h>

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define SLOT(o, i) ((*(void ***)(o))[i])

/* ---- minimal IDWriteTextAnalysisSource / Sink for analyzer tests ---- */
typedef struct {
    IDWriteTextAnalysisSource iface;
    const WCHAR *text;
    UINT32 len;
} SimpleSource;

static HRESULT STDMETHODCALLTYPE src_qi(IDWriteTextAnalysisSource *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteTextAnalysisSource)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE src_ref(IDWriteTextAnalysisSource *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE src_at(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    SimpleSource *m = (SimpleSource *)s;
    if (pos >= m->len) { *t = NULL; *n = 0; }
    else { *t = m->text + pos; *n = m->len - pos; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE src_before(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    SimpleSource *m = (SimpleSource *)s;
    if (!pos || pos > m->len) { *t = NULL; *n = 0; }
    else { *t = m->text; *n = pos; }
    return S_OK;
}
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE src_dir(IDWriteTextAnalysisSource *s)
{ (void)s; return DWRITE_READING_DIRECTION_LEFT_TO_RIGHT; }
static HRESULT STDMETHODCALLTYPE src_loc(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, const WCHAR **l)
{
    SimpleSource *m = (SimpleSource *)s;
    *n = pos < m->len ? m->len - pos : 0;
    *l = L"en-us";
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE src_num(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, IDWriteNumberSubstitution **sub)
{
    SimpleSource *m = (SimpleSource *)s;
    *n = pos < m->len ? m->len - pos : 0;
    *sub = NULL;
    return S_OK;
}
static IDWriteTextAnalysisSourceVtbl src_vtbl = { src_qi, src_ref, src_ref, src_at, src_before, src_dir, src_loc, src_num };

typedef struct {
    IDWriteTextAnalysisSink iface;
    DWRITE_LINE_BREAKPOINT bps[32];
    UINT32 count;
} BpSink;

static HRESULT STDMETHODCALLTYPE bps_qi(IDWriteTextAnalysisSink *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteTextAnalysisSink)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE bps_ref(IDWriteTextAnalysisSink *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE bps_script(IDWriteTextAnalysisSink *s, UINT32 p, UINT32 l, const DWRITE_SCRIPT_ANALYSIS *a)
{ (void)s; (void)p; (void)l; (void)a; return S_OK; }
static HRESULT STDMETHODCALLTYPE bps_lb(IDWriteTextAnalysisSink *s, UINT32 p, UINT32 l, const DWRITE_LINE_BREAKPOINT *bp)
{
    BpSink *m = (BpSink *)s;
    for (UINT32 i = 0; i < l && p + i < 32; i++) m->bps[p + i] = bp[i];
    if (p + l > m->count) m->count = p + l;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE bps_bidi(IDWriteTextAnalysisSink *s, UINT32 p, UINT32 l, UINT8 e, UINT8 r)
{ (void)s; (void)p; (void)l; (void)e; (void)r; return S_OK; }
static HRESULT STDMETHODCALLTYPE bps_num(IDWriteTextAnalysisSink *s, UINT32 p, UINT32 l, IDWriteNumberSubstitution *n)
{ (void)s; (void)p; (void)l; (void)n; return S_OK; }
static IDWriteTextAnalysisSinkVtbl bps_vtbl = { bps_qi, bps_ref, bps_ref, bps_script, bps_lb, bps_bidi, bps_num };

/* ---- minimal ID2D1SimplifiedGeometrySink to verify GetGlyphRunOutline(n==0) ---- */
typedef struct {
    ID2D1SimplifiedGeometrySink iface;
    int set_fill_calls;
} OutlineSink;

static HRESULT STDMETHODCALLTYPE os_qi(IUnknown *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ID2D1SimplifiedGeometrySink)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE os_ref(IUnknown *s) { (void)s; return 1; }
static void STDMETHODCALLTYPE os_fill(ID2D1SimplifiedGeometrySink *s, D2D1_FILL_MODE m)
{ (void)m; ((OutlineSink *)s)->set_fill_calls++; }
static void STDMETHODCALLTYPE os_flags(ID2D1SimplifiedGeometrySink *s, D2D1_PATH_SEGMENT f) { (void)s; (void)f; }
static void STDMETHODCALLTYPE os_begin(ID2D1SimplifiedGeometrySink *s, D2D1_POINT_2F p, D2D1_FIGURE_BEGIN b)
{ (void)s; (void)p; (void)b; }
static void STDMETHODCALLTYPE os_lines(ID2D1SimplifiedGeometrySink *s, const D2D1_POINT_2F *p, UINT32 n)
{ (void)s; (void)p; (void)n; }
static void STDMETHODCALLTYPE os_beziers(ID2D1SimplifiedGeometrySink *s, const D2D1_BEZIER_SEGMENT *b, UINT32 n)
{ (void)s; (void)b; (void)n; }
static void STDMETHODCALLTYPE os_end(ID2D1SimplifiedGeometrySink *s, D2D1_FIGURE_END e) { (void)s; (void)e; }
static HRESULT STDMETHODCALLTYPE os_close(ID2D1SimplifiedGeometrySink *s) { (void)s; return S_OK; }
static ID2D1SimplifiedGeometrySinkVtbl os_vtbl = {
    { os_qi, os_ref, os_ref }, os_fill, os_flags, os_begin, os_lines, os_beziers, os_end, os_close
};

/* ---- minimal IDWriteTextRenderer for ellipsis sign Draw verification ---- */
typedef struct {
    IDWriteTextRenderer iface;
    int glyph_run_calls;
    float last_x, last_y;
    IUnknown *last_effect;
} CaptureRenderer;

static HRESULT STDMETHODCALLTYPE cr_qi(IDWriteTextRenderer *r, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDWritePixelSnapping) ||
        IsEqualIID(iid, &IID_IDWriteTextRenderer)) { *o = r; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cr_ref(IDWriteTextRenderer *r) { (void)r; return 1; }
static HRESULT STDMETHODCALLTYPE cr_snap(IDWriteTextRenderer *r, void *ctx, BOOL *dis)
{ (void)r; (void)ctx; *dis = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE cr_xf(IDWriteTextRenderer *r, void *ctx, DWRITE_MATRIX *m)
{ (void)r; (void)ctx; m->m11 = 1; m->m12 = 0; m->m21 = 0; m->m22 = 1; m->dx = 0; m->dy = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE cr_dpp(IDWriteTextRenderer *r, void *ctx, FLOAT *dpp)
{ (void)r; (void)ctx; *dpp = 1.0f; return S_OK; }
static HRESULT STDMETHODCALLTYPE cr_glyph(IDWriteTextRenderer *r, void *ctx, FLOAT x, FLOAT y,
    DWRITE_MEASURING_MODE mode, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *desc, IUnknown *eff)
{
    (void)ctx; (void)mode; (void)run; (void)desc;
    CaptureRenderer *m = (CaptureRenderer *)r;
    m->glyph_run_calls++;
    m->last_x = x;
    m->last_y = y;
    m->last_effect = eff;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cr_ul(IDWriteTextRenderer *r, void *ctx, FLOAT x, FLOAT y,
    const DWRITE_UNDERLINE *ul, IUnknown *eff)
{ (void)r; (void)ctx; (void)x; (void)y; (void)ul; (void)eff; return S_OK; }
static HRESULT STDMETHODCALLTYPE cr_st(IDWriteTextRenderer *r, void *ctx, FLOAT x, FLOAT y,
    const DWRITE_STRIKETHROUGH *st, IUnknown *eff)
{ (void)r; (void)ctx; (void)x; (void)y; (void)st; (void)eff; return S_OK; }
static HRESULT STDMETHODCALLTYPE cr_inl(IDWriteTextRenderer *r, void *ctx, FLOAT x, FLOAT y,
    IDWriteInlineObject *inl, BOOL sw, BOOL rtl, IUnknown *eff)
{ (void)r; (void)ctx; (void)x; (void)y; (void)inl; (void)sw; (void)rtl; (void)eff; return S_OK; }
static IDWriteTextRendererVtbl cr_vtbl = {
    cr_qi, cr_ref, cr_ref, cr_snap, cr_xf, cr_dpp, cr_glyph, cr_ul, cr_st, cr_inl
};

/* ---- custom inline object (configurable metrics failure + overhangs) ---- */
typedef struct {
    IDWriteInlineObject iface;
    LONG refs;
    BOOL fail_metrics;
    DWRITE_INLINE_OBJECT_METRICS metrics;
    DWRITE_OVERHANG_METRICS overhangs;
} TestInline;

static HRESULT STDMETHODCALLTYPE inl_qi(IDWriteInlineObject *o, REFIID r, void **out)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteInlineObject)) {
        IDWriteInlineObject_AddRef(o); *out = o; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE inl_addref(IDWriteInlineObject *o) { return (ULONG)InterlockedIncrement(&((TestInline *)o)->refs); }
static ULONG STDMETHODCALLTYPE inl_release(IDWriteInlineObject *o) { return (ULONG)InterlockedDecrement(&((TestInline *)o)->refs); }
static HRESULT STDMETHODCALLTYPE inl_draw(IDWriteInlineObject *o, void *ctx, IDWriteTextRenderer *r,
    FLOAT x, FLOAT y, BOOL sw, BOOL rtl, IUnknown *eff)
{ (void)o; (void)ctx; (void)r; (void)x; (void)y; (void)sw; (void)rtl; (void)eff; return S_OK; }
static HRESULT STDMETHODCALLTYPE inl_metrics(IDWriteInlineObject *o, DWRITE_INLINE_OBJECT_METRICS *m)
{
    TestInline *t = (TestInline *)o;
    if (t->fail_metrics) return E_FAIL;
    *m = t->metrics;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE inl_overhang(IDWriteInlineObject *o, DWRITE_OVERHANG_METRICS *m)
{
    *m = ((TestInline *)o)->overhangs;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE inl_break(IDWriteInlineObject *o, DWRITE_BREAK_CONDITION *b, DWRITE_BREAK_CONDITION *a)
{ (void)o; *b = DWRITE_BREAK_CONDITION_NEUTRAL; *a = DWRITE_BREAK_CONDITION_NEUTRAL; return S_OK; }
static IDWriteInlineObjectVtbl inl_vtbl = {
    inl_qi, inl_addref, inl_release, inl_draw, inl_metrics, inl_overhang, inl_break
};

/* ---- Direct2D tests ---- */
static void test_d2d1(int with_gpu)
{
    ID2D1Factory *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL);
    if (!fac) return;

    /* 1. PathGeometry::ComputeArea cubic bezier accuracy (adaptive de Casteljau flatness) */
    ID2D1PathGeometry *pg = NULL;
    ID2D1GeometrySink *sink = NULL;
    CHECK(ID2D1Factory_CreatePathGeometry(fac, &pg) == S_OK && pg);
    CHECK(ID2D1PathGeometry_Open(pg, &sink) == S_OK && sink);
    if (sink) {
        /* Circle approximation or simple cubic arch from (0,0) to (100,0) with CPs (0,100),(100,100):
         * Exact area under cubic y(t) = 300*t*(1-t)^2 + 300*t^2*(1-t) = 300*t*(1-t) over x(t)=100*t*(3-2t)??
         * Actually with x(0)=0, x1=0, x2=100, x3=100, y(0)=0, y1=100, y2=100, y3=0:
         * Exact Green's theorem area = 6000.0 (integral y dx = 3/5 * 100 * 100 = 6000). */
        D2D1_POINT_2F p0 = { 0.0f, 0.0f };
        D2D1_BEZIER_SEGMENT bz = { { 0.0f, 100.0f }, { 100.0f, 100.0f }, { 100.0f, 0.0f } };
        ID2D1GeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
        ID2D1GeometrySink_AddBezier(sink, &bz);
        ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
        CHECK(ID2D1GeometrySink_Close(sink) == S_OK);
        ID2D1GeometrySink_Release(sink);
    }
    if (pg) {
        FLOAT area_coarse = 0.0f, area_fine = 0.0f;
        CHECK(ID2D1PathGeometry_ComputeArea(pg, NULL, 0.25f, &area_coarse) == S_OK);
        CHECK(ID2D1PathGeometry_ComputeArea(pg, NULL, 0.01f, &area_fine) == S_OK);
        CHECK(fabsf(area_coarse - 6000.0f) < 30.0f);
        CHECK(fabsf(area_fine - 6000.0f) < 1.0f);
        ID2D1PathGeometry_Release(pg);
    }

    if (!with_gpu) {
        ID2D1Factory_Release(fac);
        return;
    }

    /* 2. DCRenderTarget::BindDC accepts ENHMETADC */
    D2D1_RENDER_TARGET_PROPERTIES dc_props = {
        D2D1_RENDER_TARGET_TYPE_DEFAULT,
        { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE },
        96.0f, 96.0f, D2D1_RENDER_TARGET_USAGE_NONE, D2D1_FEATURE_LEVEL_DEFAULT
    };
    ID2D1DCRenderTarget *dcrt = NULL;
    hr = ID2D1Factory_CreateDCRenderTarget(fac, &dc_props, &dcrt);
    CHECK(hr == S_OK && dcrt != NULL);
    if (dcrt) {
        HDC emf_dc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        CHECK(emf_dc != NULL);
        if (emf_dc) {
            RECT rc = { 0, 0, 16, 16 };
            CHECK(ID2D1DCRenderTarget_BindDC(dcrt, emf_dc, &rc) == S_OK);
            ID2D1DCRenderTarget_BeginDraw(dcrt);
            D2D1_COLOR_F blue = { 0.0f, 0.0f, 1.0f, 1.0f };
            ID2D1DCRenderTarget_Clear(dcrt, &blue);
            CHECK(ID2D1DCRenderTarget_EndDraw(dcrt, NULL, NULL) == S_OK);
            HENHMETAFILE hemf = CloseEnhMetaFile(emf_dc);
            if (hemf) DeleteEnhMetaFile(hemf);
        }
        ID2D1DCRenderTarget_Release(dcrt);
    }

    /* 3. WIC bitmap target: ALPHA_MODE_IGNORE Clear alpha=0, CreateSharedBitmap(IID_IWICBitmapLock),
     *    and batch-error suppression after wrong-resource draw. */
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IWICImagingFactory *wic = NULL;
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wic);
    CHECK(hr == S_OK && wic != NULL);
    if (wic) {
        IWICBitmap *wb = NULL;
        CHECK(IWICImagingFactory_CreateBitmap(wic, 16, 16, &GUID_WICPixelFormat32bppBGR, WICBitmapCacheOnLoad, &wb) == S_OK);
        ID2D1RenderTarget *rt = NULL;
        if (wb) {
            hr = ID2D1Factory_CreateWicBitmapRenderTarget(fac, wb, &dc_props, &rt);
            CHECK(hr == S_OK && rt != NULL);
        }
        if (rt) {
            /* Clear with alpha=0 on ALPHA_MODE_IGNORE target must still write full green (premultiplied with a=1). */
            D2D1_COLOR_F green_a0 = { 0.0f, 1.0f, 0.0f, 0.0f };
            ID2D1RenderTarget_BeginDraw(rt);
            ID2D1RenderTarget_Clear(rt, &green_a0);
            CHECK(ID2D1RenderTarget_EndDraw(rt, NULL, NULL) == S_OK);
            DWORD px[16 * 16];
            memset(px, 0, sizeof(px));
            CHECK(IWICBitmap_CopyPixels(wb, NULL, 16 * 4, sizeof(px), (BYTE *)px) == S_OK);
            CHECK(((px[0] >> 8) & 0xff) >= 0xf8 && ((px[0] >> 16) & 0xff) <= 0x08);

            /* CreateSharedBitmap with IID_IWICBitmapLock */
            IWICBitmap *src_wb = NULL;
            CHECK(IWICImagingFactory_CreateBitmap(wic, 8, 8, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &src_wb) == S_OK);
            if (src_wb) {
                WICRect lrc = { 0, 0, 8, 8 };
                IWICBitmapLock *lock = NULL;
                CHECK(IWICBitmap_Lock(src_wb, &lrc, WICBitmapLockRead, &lock) == S_OK && lock);
                if (lock) {
                    ID2D1Bitmap *sbmp = NULL;
                    D2D1_BITMAP_PROPERTIES bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.0f, 96.0f };
                    CHECK(ID2D1RenderTarget_CreateSharedBitmap(rt, &IID_IWICBitmapLock, lock, &bp, &sbmp) == S_OK && sbmp);
                    if (sbmp) ID2D1Bitmap_Release(sbmp);
                    IWICBitmapLock_Release(lock);
                }
                IWICBitmap_Release(src_wb);
            }

            /* Batch-error suppression: PopAxisAlignedClip without a matching push latches
             * D2DERR_POP_CALL_DID_NOT_MATCH_PUSH, and subsequent draws in the same batch must be suppressed. */
            ID2D1SolidColorBrush *local_red = NULL;
            D2D1_COLOR_F red = { 1.0f, 0.0f, 0.0f, 1.0f };
            CHECK(ID2D1RenderTarget_CreateSolidColorBrush(rt, &red, NULL, &local_red) == S_OK && local_red);
            if (local_red) {
                D2D1_RECT_F full = { 0, 0, 16, 16 };
                ID2D1RenderTarget_BeginDraw(rt);
                ID2D1RenderTarget_Clear(rt, &green_a0);
                ID2D1RenderTarget_PopAxisAlignedClip(rt);                                /* latches error */
                ID2D1RenderTarget_FillRectangle(rt, &full, (ID2D1Brush *)local_red);     /* must be suppressed */
                hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                CHECK(hr == D2DERR_PUSH_POP_UNBALANCED);
                memset(px, 0, sizeof(px));
                CHECK(IWICBitmap_CopyPixels(wb, NULL, 16 * 4, sizeof(px), (BYTE *)px) == S_OK);
                /* Pixel must still be green, not red. */
                CHECK(((px[0] >> 8) & 0xff) >= 0xf8 && ((px[0] >> 16) & 0xff) <= 0x08);
                ID2D1SolidColorBrush_Release(local_red);
            }
            ID2D1RenderTarget_Release(rt);
        }
        if (wb) IWICBitmap_Release(wb);
        IWICImagingFactory_Release(wic);
    }
    CoUninitialize();
    ID2D1Factory_Release(fac);
}

/* ---- DirectWrite analyzer tests ---- */
static void test_dwrite_analyzer(IDWriteFactory3 *fac)
{
    /* 1. CreateNumberSubstitution BCP-47 locale validation */
    IDWriteNumberSubstitution *sub = NULL;
    CHECK(IDWriteFactory3_CreateNumberSubstitution(fac, DWRITE_NUMBER_SUBSTITUTION_METHOD_CONTEXTUAL, L"dummy", FALSE, &sub) == E_INVALIDARG);
    CHECK(IDWriteFactory3_CreateNumberSubstitution(fac, DWRITE_NUMBER_SUBSTITUTION_METHOD_CONTEXTUAL, L"", FALSE, &sub) == S_OK && sub);
    if (sub) { IDWriteNumberSubstitution_Release(sub); sub = NULL; }
    CHECK(IDWriteFactory3_CreateNumberSubstitution(fac, DWRITE_NUMBER_SUBSTITUTION_METHOD_CONTEXTUAL, L"xx-invalid-locale", FALSE, &sub) == E_INVALIDARG);
    CHECK(IDWriteFactory3_CreateNumberSubstitution(fac, DWRITE_NUMBER_SUBSTITUTION_METHOD_CONTEXTUAL, L"xx-XX", FALSE, &sub) == S_OK && sub);
    if (sub) { IDWriteNumberSubstitution_Release(sub); sub = NULL; }

    /* 2. AnalyzeLineBreakpoints LB30: (AL|NU) x OP */
    IDWriteTextAnalyzer *az = NULL;
    CHECK(IDWriteFactory3_CreateTextAnalyzer(fac, &az) == S_OK && az);
    if (az) {
        SimpleSource src = { { &src_vtbl }, L"a(1(", 4 };
        BpSink sink;
        memset(&sink, 0, sizeof(sink));
        sink.iface.lpVtbl = &bps_vtbl;
        CHECK(IDWriteTextAnalyzer_AnalyzeLineBreakpoints(az, &src.iface, 0, 4, &sink.iface) == S_OK);
        CHECK(sink.count == 4);
        CHECK(sink.bps[0].breakConditionAfter == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK);
        CHECK(sink.bps[1].breakConditionBefore == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK);
        CHECK(sink.bps[2].breakConditionAfter == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK);
        CHECK(sink.bps[3].breakConditionBefore == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK);

        /* 3. GetGlyphs with out-of-range script ID (0xFFFF) uses simple shaping (no ccmp decomposition of U+FDFD) */
        IDWriteFontCollection *sys = NULL;
        IDWriteFontFamily *fam = NULL;
        IDWriteFont *font = NULL;
        IDWriteFontFace *face = NULL;
        CHECK(IDWriteFactory_GetSystemFontCollection((IDWriteFactory *)fac, &sys, FALSE) == S_OK && sys);
        if (sys && IDWriteFontCollection_GetFontFamily(sys, 0, &fam) == S_OK) {
            if (IDWriteFontFamily_GetFont(fam, 0, &font) == S_OK) {
                IDWriteFont_CreateFontFace(font, &face);
                IDWriteFont_Release(font);
            }
            IDWriteFontFamily_Release(fam);
        }
        if (face) {
            WCHAR text[1] = { 0xfdfd };
            DWRITE_SCRIPT_ANALYSIS sa = { 0xffff, DWRITE_SCRIPT_SHAPES_DEFAULT };
            UINT16 cmap[1] = { 0 }, glyphs[16] = { 0 };
            DWRITE_SHAPING_TEXT_PROPERTIES tprops[1];
            DWRITE_SHAPING_GLYPH_PROPERTIES gprops[16];
            UINT32 actual = 0;
            CHECK(IDWriteTextAnalyzer_GetGlyphs(az, text, 1, face, FALSE, FALSE, &sa, L"en-us",
                NULL, NULL, NULL, 0, 16, cmap, tprops, glyphs, gprops, &actual) == S_OK);
            CHECK(actual == 1);
            IDWriteFontFace_Release(face);
        }
        if (sys) IDWriteFontCollection_Release(sys);
        IDWriteTextAnalyzer_Release(az);
    }
}

/* ---- DirectWrite font tests ---- */
static void test_dwrite_font(IDWriteFactory3 *fac)
{
    /* 1. DWriteCreateFactory(SHARED) returns process-global singleton; ISOLATED returns distinct instance */
    IDWriteFactory *sh1 = NULL, *sh2 = NULL, *iso = NULL;
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&sh1) == S_OK && sh1);
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&sh2) == S_OK && sh2);
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory, (IUnknown **)&iso) == S_OK && iso);
    CHECK(sh1 == sh2 && sh1 != iso);
    if (sh1) IDWriteFactory_Release(sh1);
    if (sh2) IDWriteFactory_Release(sh2);
    if (iso) IDWriteFactory_Release(iso);

    /* 2. Tahoma alias, LocalizedStrings out-of-range, FontFamily QI(IDWriteFontList), simulated face names */
    IDWriteFontCollection *sys = NULL;
    CHECK(IDWriteFactory_GetSystemFontCollection((IDWriteFactory *)fac, &sys, FALSE) == S_OK && sys);
    if (!sys) return;

    UINT32 idx = 0;
    BOOL exists = FALSE;
    CHECK(IDWriteFontCollection_FindFamilyName(sys, L"Tahoma", &idx, &exists) == S_OK && exists);
    IDWriteFontFamily *fam = NULL;
    if (exists) CHECK(IDWriteFontCollection_GetFontFamily(sys, idx, &fam) == S_OK && fam);
    if (fam) {
        /* FontFamily::QI(IID_IDWriteFontList) == QI(IID_IDWriteFontList1) != fam */
        IDWriteFontList *fl = NULL;
        IDWriteFontList1 *fl1 = NULL;
        CHECK(IDWriteFontFamily_QueryInterface(fam, &IID_IDWriteFontList, (void **)&fl) == S_OK && fl);
        CHECK(IDWriteFontFamily_QueryInterface(fam, &IID_IDWriteFontList1, (void **)&fl1) == S_OK && fl1);
        CHECK((void *)fl == (void *)fl1);
        if (fl) IDWriteFontList_Release(fl);
        if (fl1) IDWriteFontList1_Release(fl1);

        /* Out-of-range GetFont -> E_FAIL */
        IDWriteFont *badf = (IDWriteFont *)(ULONG_PTR)0xdeadbeef;
        CHECK(IDWriteFontFamily_GetFont(fam, 9999, &badf) == E_FAIL && badf == NULL);

        /* LocalizedStrings out-of-range sets *len = ~0u and zeroes buf[0] */
        IDWriteLocalizedStrings *names = NULL;
        CHECK(IDWriteFontFamily_GetFamilyNames(fam, &names) == S_OK && names);
        if (names) {
            UINT32 len = 123;
            WCHAR buf[16] = L"ABCD";
            CHECK(IDWriteLocalizedStrings_GetStringLength(names, 999, &len) == E_FAIL && len == ~0u);
            CHECK(IDWriteLocalizedStrings_GetString(names, 999, buf, 16) == E_FAIL && buf[0] == 0);
            len = 456;
            buf[0] = L'Z';
            CHECK(IDWriteLocalizedStrings_GetLocaleNameLength(names, 999, &len) == E_FAIL && len == ~0u);
            CHECK(IDWriteLocalizedStrings_GetLocaleName(names, 999, buf, 16) == E_FAIL && buf[0] == 0);
            IDWriteLocalizedStrings_Release(names);
        }

        /* Simulated Oblique face name on Tahoma Italic */
        IDWriteFont *oblique = NULL;
        CHECK(IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
            DWRITE_FONT_STYLE_ITALIC, &oblique) == S_OK && oblique);
        if (oblique) {
            CHECK(IDWriteFont_GetSimulations(oblique) == DWRITE_FONT_SIMULATIONS_OBLIQUE);
            IDWriteLocalizedStrings *fnames = NULL;
            CHECK(IDWriteFont_GetFaceNames(oblique, &fnames) == S_OK && fnames);
            if (fnames) {
                WCHAR fbuf[64] = { 0 };
                CHECK(IDWriteLocalizedStrings_GetString(fnames, 0, fbuf, 64) == S_OK);
                CHECK(wcscmp(fbuf, L"Oblique") == 0);
                IDWriteLocalizedStrings_Release(fnames);
            }
            IDWriteFont_Release(oblique);
        }

        /* FontFace creation validation, identity cache, TryGetFontTable cache, GetGlyphRunOutline(0), FontFaceReference axes */
        IDWriteFont *f0 = NULL;
        CHECK(IDWriteFontFamily_GetFont(fam, 0, &f0) == S_OK && f0);
        if (f0) {
            IDWriteFont3 *f3 = NULL;
            if (IDWriteFont_QueryInterface(f0, &IID_IDWriteFont3, (void **)&f3) == S_OK && f3) {
                IDWriteFontFaceReference *ref = NULL;
                CHECK(IDWriteFont3_GetFontFaceReference(f3, &ref) == S_OK && ref);
                if (ref) {
                    IDWriteFontFaceReference1 *ref1 = NULL;
                    if (IDWriteFontFaceReference_QueryInterface(ref, &IID_IDWriteFontFaceReference1, (void **)&ref1) == S_OK && ref1) {
                        CHECK(IDWriteFontFaceReference1_GetFontAxisValueCount(ref1) == 4);
                        IDWriteFontFaceReference1_Release(ref1);
                    }
                    IDWriteFontFaceReference_Release(ref);
                }
                IDWriteFont3_Release(f3);
            }

            IDWriteFontFace *face = NULL;
            CHECK(IDWriteFont_CreateFontFace(f0, &face) == S_OK && face);
            if (face) {
                UINT32 nfiles = 1;
                IDWriteFontFile *ff = NULL;
                CHECK(IDWriteFontFace_GetFiles(face, &nfiles, &ff) == S_OK && ff);
                if (ff) {
                    /* Pin #3: LocalLoader::CreateStreamFromKey probes guest key pointer & rejects oversized keys */
                    IDWriteFontFileLoader *local_ldr = NULL;
                    if (IDWriteFontFile_GetLoader(ff, &local_ldr) == S_OK && local_ldr) {
                        IDWriteFontFileStream *bad_st = (IDWriteFontFileStream *)(ULONG_PTR)0xdeadbeef;
                        CHECK(IDWriteFontFileLoader_CreateStreamFromKey(local_ldr, (const void *)(ULONG_PTR)0x10, 64, &bad_st) == E_INVALIDARG && bad_st == NULL);
                        BYTE small_key[16] = { 0 };
                        bad_st = (IDWriteFontFileStream *)(ULONG_PTR)0xdeadbeef;
                        CHECK(IDWriteFontFileLoader_CreateStreamFromKey(local_ldr, small_key, 0x20000, &bad_st) == E_INVALIDARG && bad_st == NULL);
                        IDWriteFontFileLoader_Release(local_ldr);
                    }

                    IDWriteFontFace *f_test = NULL;
                    DWRITE_FONT_FACE_TYPE actual_type = IDWriteFontFace_GetType(face);
                    DWRITE_FONT_FACE_TYPE wrong_type = (actual_type == DWRITE_FONT_FACE_TYPE_TRUETYPE)
                        ? DWRITE_FONT_FACE_TYPE_CFF : DWRITE_FONT_FACE_TYPE_TRUETYPE;
                    CHECK(IDWriteFactory3_CreateFontFace(fac, DWRITE_FONT_FACE_TYPE_TYPE1, 1, &ff, 0, DWRITE_FONT_SIMULATIONS_NONE, &f_test) == E_INVALIDARG);
                    CHECK(IDWriteFactory3_CreateFontFace(fac, DWRITE_FONT_FACE_TYPE_VECTOR, 1, &ff, 0, DWRITE_FONT_SIMULATIONS_NONE, &f_test) == E_INVALIDARG);
                    CHECK(IDWriteFactory3_CreateFontFace(fac, DWRITE_FONT_FACE_TYPE_BITMAP, 1, &ff, 0, DWRITE_FONT_SIMULATIONS_NONE, &f_test) == E_INVALIDARG);
                    CHECK(IDWriteFactory3_CreateFontFace(fac, DWRITE_FONT_FACE_TYPE_RAW_CFF, 1, &ff, 0, DWRITE_FONT_SIMULATIONS_NONE, &f_test) == DWRITE_E_UNSUPPORTEDOPERATION);
                    CHECK(IDWriteFactory3_CreateFontFace(fac, wrong_type, 1, &ff, 0, DWRITE_FONT_SIMULATIONS_NONE, &f_test) == DWRITE_E_FILEFORMAT);
                    CHECK(IDWriteFactory3_CreateFontFace(fac, DWRITE_FONT_FACE_TYPE_UNKNOWN, 1, &ff, 0, DWRITE_FONT_SIMULATIONS_NONE, &f_test) == S_OK && f_test);
                    if (f_test) {
                        /* Identity caching returns exact same IDWriteFontFace pointer for same (file, sims, win32_family) */
                        IDWriteFontFace *f_test2 = NULL, *face2 = NULL;
                        CHECK(IDWriteFactory3_CreateFontFace(fac, DWRITE_FONT_FACE_TYPE_UNKNOWN, 1, &ff, 0, DWRITE_FONT_SIMULATIONS_NONE, &f_test2) == S_OK && f_test2 == f_test);
                        CHECK(IDWriteFont_CreateFontFace(f0, &face2) == S_OK && face2 == face);
                        if (f_test2) IDWriteFontFace_Release(f_test2);
                        if (face2) IDWriteFontFace_Release(face2);
                        IDWriteFontFace_Release(f_test);
                    }
                    IDWriteFontFile_Release(ff);
                }

                /* TryGetFontTable returns *ctx == NULL and stable cached pointer */
                const void *t1 = NULL, *t2 = NULL;
                UINT32 s1 = 0, s2 = 0;
                void *c1 = (void *)(ULONG_PTR)1, *c2 = (void *)(ULONG_PTR)1;
                BOOL ex1 = FALSE, ex2 = FALSE;
                CHECK(IDWriteFontFace_TryGetFontTable(face, DWRITE_MAKE_OPENTYPE_TAG('h','e','a','d'), &t1, &s1, &c1, &ex1) == S_OK);
                CHECK(ex1 && t1 != NULL && s1 >= 54 && c1 == NULL);
                CHECK(IDWriteFontFace_TryGetFontTable(face, DWRITE_MAKE_OPENTYPE_TAG('h','e','a','d'), &t2, &s2, &c2, &ex2) == S_OK);
                CHECK(ex2 && t2 == t1 && s2 == s1 && c2 == NULL);
                IDWriteFontFace_ReleaseFontTable(face, c1);
                IDWriteFontFace_ReleaseFontTable(face, c2);

                /* GetGlyphRunOutline with glyphCount == 0 does not call SetFillMode */
                OutlineSink os = { { &os_vtbl }, 0 };
                UINT16 gid = 36;
                CHECK(IDWriteFontFace_GetGlyphRunOutline(face, 16.0f, &gid, NULL, NULL, 0, FALSE, FALSE, &os.iface) == S_OK);
                CHECK(os.set_fill_calls == 0);

                /* GlyphRunAnalysis: CreateAlphaTexture error precedence & GetAlphaBlendParams */
                UINT32 cp = 'A';
                UINT16 gidx = 0;
                CHECK(IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &gidx) == S_OK);
                FLOAT adv = 10.0f;
                DWRITE_GLYPH_RUN run = { face, 16.0f, 1, &gidx, &adv, NULL, FALSE, 0 };
                IDWriteGlyphRunAnalysis *a_aliased = NULL, *a_ct = NULL, *a_gray = NULL;
                CHECK(IDWriteFactory_CreateGlyphRunAnalysis((IDWriteFactory *)fac, &run, 1.0f, NULL, DWRITE_RENDERING_MODE_ALIASED,
                    DWRITE_MEASURING_MODE_NATURAL, 0, 0, &a_aliased) == S_OK && a_aliased);
                CHECK(IDWriteFactory_CreateGlyphRunAnalysis((IDWriteFactory *)fac, &run, 1.0f, NULL, DWRITE_RENDERING_MODE_NATURAL,
                    DWRITE_MEASURING_MODE_NATURAL, 0, 0, &a_ct) == S_OK && a_ct);
                CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(fac, &run, NULL, DWRITE_RENDERING_MODE1_NATURAL,
                    DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT, DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE,
                    0, 0, &a_gray) == S_OK && a_gray);
                IDWriteRenderingParams *rp = NULL;
                CHECK(IDWriteFactory_CreateCustomRenderingParams((IDWriteFactory *)fac, 1.8f, 0.5f, 0.75f, DWRITE_PIXEL_GEOMETRY_RGB,
                    DWRITE_RENDERING_MODE_DEFAULT, &rp) == S_OK && rp);
                if (a_aliased && a_ct && a_gray && rp) {
                    RECT b = { 0, 0, 0, 0 };
                    BYTE tiny[1] = { 0 };
                    CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a_aliased, DWRITE_TEXTURE_ALIASED_1x1, &b) == S_OK);
                    /* Aliased analysis (texture=0) + ClearType texture (type=1) returns DWRITE_E_UNSUPPORTEDOPERATION upfront */
                    CHECK(IDWriteGlyphRunAnalysis_CreateAlphaTexture(a_aliased, DWRITE_TEXTURE_CLEARTYPE_3x1, &b, tiny, 1) == DWRITE_E_UNSUPPORTEDOPERATION);
                    /* ClearType analysis (texture=1) + Aliased texture (type=0) on tiny buffer checks buffer size first -> E_NOT_SUFFICIENT_BUFFER */
                    CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a_ct, DWRITE_TEXTURE_CLEARTYPE_3x1, &b) == S_OK);
                    CHECK(IDWriteGlyphRunAnalysis_CreateAlphaTexture(a_ct, DWRITE_TEXTURE_ALIASED_1x1, &b, tiny, 1) == E_NOT_SUFFICIENT_BUFFER);

                    /* Aliased GetAlphaBlendParams preserves rendering params ClearTypeLevel; grayscale returns 0.0f */
                    FLOAT g = 0, ec = 0, ct = 0;
                    CHECK(IDWriteGlyphRunAnalysis_GetAlphaBlendParams(a_aliased, rp, &g, &ec, &ct) == S_OK);
                    CHECK(fabsf(ct - 0.75f) < 1e-4f);
                    ct = 1.0f;
                    CHECK(IDWriteGlyphRunAnalysis_GetAlphaBlendParams(a_gray, rp, &g, &ec, &ct) == S_OK);
                    CHECK(ct == 0.0f);
                }
                if (rp) IDWriteRenderingParams_Release(rp);
                if (a_aliased) IDWriteGlyphRunAnalysis_Release(a_aliased);
                if (a_ct) IDWriteGlyphRunAnalysis_Release(a_ct);
                if (a_gray) IDWriteGlyphRunAnalysis_Release(a_gray);
                IDWriteFontFace_Release(face);
            }
            IDWriteFont_Release(f0);
        }
        IDWriteFontFamily_Release(fam);
    }

    /* 3. GdiInterop NULL-input zeroing */
    IDWriteGdiInterop *gdi = NULL;
    CHECK(IDWriteFactory3_GetGdiInterop(fac, &gdi) == S_OK && gdi);
    if (gdi) {
        LOGFONTW lf;
        BOOL is_sys = TRUE;
        memset(&lf, 0xaa, sizeof(lf));
        CHECK(IDWriteGdiInterop_ConvertFontToLOGFONT(gdi, NULL, &lf, &is_sys) == E_INVALIDARG);
        CHECK(lf.lfHeight == 0 && lf.lfFaceName[0] == 0 && is_sys == FALSE);
        memset(&lf, 0xbb, sizeof(lf));
        CHECK(IDWriteGdiInterop_ConvertFontFaceToLOGFONT(gdi, NULL, &lf) == E_INVALIDARG);
        CHECK(lf.lfHeight == 0 && lf.lfFaceName[0] == 0);

        /* Pin #6: Live FontFace cache isolation between alias "Tahoma" and target "DejaVu Sans" */
        UINT32 ti = 0, di = 0;
        BOOL tex = FALSE, dex = FALSE;
        CHECK(IDWriteFontCollection_FindFamilyName(sys, L"Tahoma", &ti, &tex) == S_OK && tex);
        CHECK(IDWriteFontCollection_FindFamilyName(sys, L"DejaVu Sans", &di, &dex) == S_OK && dex);
        if (tex && dex) {
            IDWriteFontFamily *tfam = NULL, *dfam = NULL;
            IDWriteFont *tf = NULL, *df = NULL;
            IDWriteFontFace *tface = NULL, *dface = NULL;
            if (IDWriteFontCollection_GetFontFamily(sys, ti, &tfam) == S_OK &&
                IDWriteFontCollection_GetFontFamily(sys, di, &dfam) == S_OK) {
                if (IDWriteFontFamily_GetFirstMatchingFont(tfam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &tf) == S_OK &&
                    IDWriteFontFamily_GetFirstMatchingFont(dfam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &df) == S_OK) {
                    CHECK(IDWriteFont_CreateFontFace(tf, &tface) == S_OK && tface);
                    CHECK(IDWriteFont_CreateFontFace(df, &dface) == S_OK && dface);
                    if (tface && dface) {
                        CHECK(tface != dface);
                        LOGFONTW lft = {}, lfd = {};
                        CHECK(IDWriteGdiInterop_ConvertFontFaceToLOGFONT(gdi, tface, &lft) == S_OK);
                        CHECK(IDWriteGdiInterop_ConvertFontFaceToLOGFONT(gdi, dface, &lfd) == S_OK);
                        CHECK(_wcsicmp(lft.lfFaceName, L"Tahoma") == 0);
                        CHECK(_wcsicmp(lfd.lfFaceName, L"DejaVu Sans") == 0);
                    }
                }
            }
            if (tface) IDWriteFontFace_Release(tface);
            if (dface) IDWriteFontFace_Release(dface);
            if (tf) IDWriteFont_Release(tf);
            if (df) IDWriteFont_Release(df);
            if (tfam) IDWriteFontFamily_Release(tfam);
            if (dfam) IDWriteFontFamily_Release(dfam);
        }
        IDWriteGdiInterop_Release(gdi);
    }

    IDWriteFontCollection_Release(sys);
}

/* ---- DirectWrite layout tests ---- */
static void test_dwrite_layout(IDWriteFactory3 *fac)
{
    /* 1. TextFormat3 / TextLayout QI(IDWriteTextFormat), SetAutomaticFontAxes, SetFontAxisValues, GetFontAxisValues */
    IDWriteTextFormat *fmt = NULL;
    CHECK(IDWriteFactory3_CreateTextFormat(fac, L"Tahoma", NULL, DWRITE_FONT_WEIGHT_BOLD,
        DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-us", &fmt) == S_OK && fmt);
    if (!fmt) return;

    IDWriteTextFormat3 *fmt3 = NULL;
    if (IDWriteTextFormat_QueryInterface(fmt, &IID_IDWriteTextFormat3, (void **)&fmt3) == S_OK && fmt3) {
        /* TextFormat3 allows arbitrary SetAutomaticFontAxes */
        CHECK(IDWriteTextFormat3_SetAutomaticFontAxes(fmt3, (DWRITE_AUTOMATIC_FONT_AXES)0xff) == S_OK);
        CHECK(IDWriteTextFormat3_GetAutomaticFontAxes(fmt3) == (DWRITE_AUTOMATIC_FONT_AXES)0xff);
        CHECK(IDWriteTextFormat3_SetAutomaticFontAxes(fmt3, DWRITE_AUTOMATIC_FONT_AXES_NONE) == S_OK);

        /* SetFontAxisValues does not clobber WSS; GetFontAxisValues returns E_NOT_SUFFICIENT_BUFFER & zero-fills */
        DWRITE_FONT_AXIS_VALUE ax[2] = { { DWRITE_FONT_AXIS_TAG_WEIGHT, 300.0f }, { DWRITE_FONT_AXIS_TAG_WIDTH, 100.0f } };
        CHECK(IDWriteTextFormat3_SetFontAxisValues(fmt3, ax, 2) == S_OK);
        CHECK(IDWriteTextFormat3_GetFontWeight(fmt3) == DWRITE_FONT_WEIGHT_BOLD);
        DWRITE_FONT_AXIS_VALUE out[4];
        memset(out, 0xaa, sizeof(out));
        CHECK(IDWriteTextFormat3_GetFontAxisValues(fmt3, out, 1) == E_NOT_SUFFICIENT_BUFFER);
        CHECK(IDWriteTextFormat3_GetFontAxisValues(fmt3, out, 4) == S_OK);
        CHECK(out[0].axisTag == DWRITE_FONT_AXIS_TAG_WEIGHT && out[0].value == 300.0f);
        CHECK(out[2].axisTag == 0 && out[2].value == 0.0f && out[3].axisTag == 0);
        IDWriteTextFormat3_Release(fmt3);
    }

    /* 2. EllipsisTrimmingSign metrics (height==0, baseline==0) & Draw (ignores effect, exact origin) */
    IDWriteInlineObject *sign = NULL;
    CHECK(IDWriteFactory3_CreateEllipsisTrimmingSign(fac, fmt, &sign) == S_OK && sign);
    if (sign) {
        DWRITE_INLINE_OBJECT_METRICS sm;
        memset(&sm, 0x55, sizeof(sm));
        CHECK(IDWriteInlineObject_GetMetrics(sign, &sm) == S_OK);
        CHECK(sm.width > 0.0f && sm.height == 0.0f && sm.baseline == 0.0f);
        CaptureRenderer cr = { { &cr_vtbl }, 0, 0.0f, 0.0f, (IUnknown *)(ULONG_PTR)1 };
        CHECK(IDWriteInlineObject_Draw(sign, NULL, &cr.iface, 12.5f, 34.25f, FALSE, FALSE, (IUnknown *)fac) == S_OK);
        CHECK(cr.glyph_run_calls == 1 && cr.last_x == 12.5f && cr.last_y == 34.25f && cr.last_effect == NULL);
    }

    /* 3. TextLayout QI(IDWriteTextFormat), SetLocaleName length check, TextLayout4 SetAutomaticFontAxes validation */
    IDWriteTextLayout *lay = NULL;
    CHECK(IDWriteFactory3_CreateTextLayout(fac, L"A\r\nBCDEFGH", 10, fmt, 200.0f, 200.0f, &lay) == S_OK && lay);
    if (lay) {
        IDWriteTextFormat *lf0 = NULL;
        IDWriteTextFormat1 *lf1 = NULL;
        CHECK(IDWriteTextLayout_QueryInterface(lay, &IID_IDWriteTextFormat, (void **)&lf0) == S_OK && lf0);
        CHECK(IDWriteTextLayout_QueryInterface(lay, &IID_IDWriteTextFormat1, (void **)&lf1) == S_OK && lf1);
        CHECK((void *)lf0 == (void *)lf1 && (void *)lf0 != (void *)lay);
        if (lf0) IDWriteTextFormat_Release(lf0);
        if (lf1) IDWriteTextFormat1_Release(lf1);

        IDWriteTextLayout4 *lay4 = NULL;
        if (IDWriteTextLayout_QueryInterface(lay, &IID_IDWriteTextLayout4, (void **)&lay4) == S_OK && lay4) {
            CHECK(IDWriteTextLayout4_SetAutomaticFontAxes(lay4, (DWRITE_AUTOMATIC_FONT_AXES)0xff) == E_INVALIDARG);
            IDWriteTextLayout4_Release(lay4);
        }

        /* SetLocaleName >= 85 chars -> E_INVALIDARG; GetLocaleName NULL buf -> E_INVALIDARG */
        WCHAR longloc[90];
        for (int i = 0; i < 85; i++) longloc[i] = L'a';
        longloc[85] = 0;
        DWRITE_TEXT_RANGE r0 = { 0, 5 };
        CHECK(IDWriteTextLayout_SetLocaleName(lay, longloc, r0) == E_INVALIDARG);
        CHECK(IDWriteTextLayout_GetLocaleName(lay, 0, NULL, 0, NULL) == E_INVALIDARG);

        /* GetClusterMetrics: partial buffer fill + \r\n splits into 2 clusters (\r isNewline=0, \n isNewline=1) */
        DWRITE_CLUSTER_METRICS cm_partial[2];
        memset(cm_partial, 0, sizeof(cm_partial));
        UINT32 actual = 0;
        CHECK(IDWriteTextLayout_GetClusterMetrics(lay, cm_partial, 2, &actual) == E_NOT_SUFFICIENT_BUFFER);
        CHECK(actual == 10 && cm_partial[0].length == 1 && cm_partial[1].length == 1);
        DWRITE_CLUSTER_METRICS cm[16];
        CHECK(IDWriteTextLayout_GetClusterMetrics(lay, cm, 16, &actual) == S_OK && actual == 10);
        CHECK(cm[1].isNewline == 0 && cm[2].isNewline == 1);

        /* Trimmed line: NO_WRAP + narrow width trims tail; cluster 0 never trimmed; HitTestTextPosition/Point hit trimming sign */
        DWRITE_TRIMMING trim = { DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
        CHECK(IDWriteTextLayout_SetWordWrapping(lay, DWRITE_WORD_WRAPPING_NO_WRAP) == S_OK);
        CHECK(IDWriteTextLayout_SetMaxWidth(lay, 30.0f) == S_OK);
        CHECK(IDWriteTextLayout_SetTrimming(lay, &trim, sign) == S_OK);
        FLOAT tx = 0.0f, ty = 0.0f;
        DWRITE_HIT_TEST_METRICS pos_ht;
        memset(&pos_ht, 0, sizeof(pos_ht));
        /* Cluster 0 on line 2 (pos 3, 'B') is never trimmed */
        CHECK(IDWriteTextLayout_HitTestTextPosition(lay, 3, FALSE, &tx, &ty, &pos_ht) == S_OK);
        CHECK(pos_ht.isTrimmed == FALSE && pos_ht.isText == TRUE);
        /* Trimmed tail position (pos 9, 'H') reports the coalesced trimmed box with trimming sign width */
        CHECK(IDWriteTextLayout_HitTestTextPosition(lay, 9, FALSE, &tx, &ty, &pos_ht) == S_OK);
        CHECK(pos_ht.isTrimmed == TRUE && pos_ht.width > 0.0f);
        /* HitTestPoint over the trimming sign reports isText == FALSE, isTrimmed == TRUE */
        BOOL trailing = FALSE, inside = FALSE;
        DWRITE_HIT_TEST_METRICS pht;
        FLOAT sign_x = pos_ht.left + pos_ht.width * 0.5f;
        FLOAT sign_y = pos_ht.top + pos_ht.height * 0.5f;
        CHECK(IDWriteTextLayout_HitTestPoint(lay, sign_x, sign_y, &trailing, &inside, &pht) == S_OK);
        CHECK(pht.isTrimmed == TRUE && pht.isText == FALSE);

        IDWriteTextLayout_Release(lay);
    }

    /* Pin #5: Mixed-bidi trimmed line HitTestPoint uses trimmed run direction (sign_left), not paragraph direction */
    IDWriteTextLayout *blay = NULL;
    static const WCHAR bidi_str[] = { L'A', L' ', 0x05D0, 0x05D1, 0x05D2, 0x05D3, 0x05D4, 0x05D5, 0 };
    CHECK(IDWriteFactory3_CreateTextLayout(fac, bidi_str, 8, fmt, 35.0f, 100.0f, &blay) == S_OK && blay);
    if (blay && sign) {
        DWRITE_TRIMMING btrim = { DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
        CHECK(IDWriteTextLayout_SetWordWrapping(blay, DWRITE_WORD_WRAPPING_NO_WRAP) == S_OK);
        CHECK(IDWriteTextLayout_SetTrimming(blay, &btrim, sign) == S_OK);
        FLOAT bx = 0.0f, by = 0.0f;
        DWRITE_HIT_TEST_METRICS bht;
        memset(&bht, 0, sizeof(bht));
        CHECK(IDWriteTextLayout_HitTestTextPosition(blay, 7, FALSE, &bx, &by, &bht) == S_OK);
        CHECK(bht.isTrimmed == TRUE && (bht.bidiLevel & 1) == 1 && bht.width > 0.0f);
        if (bht.isTrimmed && bht.width > 0.0f) {
            BOOL tr = FALSE, ins = TRUE;
            DWRITE_HIT_TEST_METRICS pht;
            FLOAT mid_y = bht.top + bht.height * 0.5f;
            /* Left half of an RTL-run trimming sign is trailing; right half is leading */
            CHECK(IDWriteTextLayout_HitTestPoint(blay, bht.left + bht.width * 0.25f, mid_y, &tr, &ins, &pht) == S_OK);
            CHECK(pht.isTrimmed == TRUE && pht.isText == FALSE && tr == TRUE && ins == TRUE);
            CHECK(IDWriteTextLayout_HitTestPoint(blay, bht.left + bht.width * 0.75f, mid_y, &tr, &ins, &pht) == S_OK);
            CHECK(pht.isTrimmed == TRUE && pht.isText == FALSE && tr == FALSE && ins == TRUE);
        }
        IDWriteTextLayout_Release(blay);
    }

    /* 4. Inline object failing GetMetrics -> zero width; valid inline object -> GetOverhangMetrics includes overhang */
    IDWriteTextLayout *ilay = NULL;
    CHECK(IDWriteFactory3_CreateTextLayout(fac, L"AB", 2, fmt, 200.0f, 200.0f, &ilay) == S_OK && ilay);
    if (ilay) {
        TestInline bad_inl = { { &inl_vtbl }, 1, TRUE, { 20, 10, 8, FALSE }, { 0, 0, 0, 0 } };
        TestInline ok_inl = { { &inl_vtbl }, 1, FALSE, { 20, 10, 8, FALSE }, { 4.0f, 2.0f, 5.0f, 3.0f } };
        DWRITE_TEXT_RANGE r_a = { 0, 1 }, r_b = { 1, 1 };
        CHECK(IDWriteTextLayout_SetInlineObject(ilay, &bad_inl.iface, r_a) == S_OK);
        CHECK(IDWriteTextLayout_SetInlineObject(ilay, &ok_inl.iface, r_b) == S_OK);
        DWRITE_CLUSTER_METRICS cm[4];
        UINT32 n = 0;
        CHECK(IDWriteTextLayout_GetClusterMetrics(ilay, cm, 4, &n) == S_OK && n == 2);
        CHECK(cm[0].width == 0.0f && cm[1].width == 20.0f);
        DWRITE_OVERHANG_METRICS ov;
        CHECK(IDWriteTextLayout_GetOverhangMetrics(ilay, &ov) == S_OK);
        CHECK(ov.left >= 3.5f);
        IDWriteTextLayout_Release(ilay);
    }

    if (sign) IDWriteInlineObject_Release(sign);
    IDWriteTextFormat_Release(fmt);

    /* 5. FontFallbackBuilder & FontFallback keep factory alive (hold factory refcount) */
    IDWriteFactory2 *iso2 = NULL;
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory2, (IUnknown **)&iso2) == S_OK && iso2);
    if (iso2) {
        IDWriteFontFallbackBuilder *fb = NULL;
        CHECK(IDWriteFactory2_CreateFontFallbackBuilder(iso2, &fb) == S_OK && fb);
        ULONG r_with_builder = IDWriteFactory2_AddRef(iso2);
        IDWriteFactory2_Release(iso2);
        CHECK(r_with_builder >= 3);
        IDWriteFontFallback *ff = NULL;
        if (fb) {
            CHECK(IDWriteFontFallbackBuilder_CreateFontFallback(fb, &ff) == S_OK && ff);
            IDWriteFontFallbackBuilder_Release(fb);
        }
        ULONG r_with_fb = IDWriteFactory2_AddRef(iso2);
        IDWriteFactory2_Release(iso2);
        CHECK(r_with_fb >= 3);
        if (ff) IDWriteFontFallback_Release(ff);
        ULONG final_r = IDWriteFactory2_Release(iso2);
        CHECK(final_r == 0);
    }
}

int main(int argc, char **argv)
{
    int with_gpu = !(argc > 1 && strcmp(argv[1], "nogpu") == 0);
    test_d2d1(with_gpu);

    IDWriteFactory3 *fac = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory3, (IUnknown **)&fac);
    CHECK(hr == S_OK && fac != NULL);
    if (fac) {
        test_dwrite_analyzer(fac);
        test_dwrite_font(fac);
        test_dwrite_layout(fac);
        IDWriteFactory3_Release(fac);
    }

    if (fails) {
        printf("WAVE_1329_D2D1_DWRITE_CONFORMANCE FAIL (%d/%d failed)\n", fails, checks);
        return 1;
    }
    printf("WAVE_1329_D2D1_DWRITE_CONFORMANCE OK (%d checks)\n", checks);
    return 0;
}
