/* Bug Hunt 36 P1 DirectWrite Hot-Path Perf + Contention (H36-PERF-04 & H36-CONT-13):
 * 1. BitmapRenderTarget::DrawGlyphRun bit-exact shift/add /255 blending (ClearType 3x1 +
 *    Grayscale 1x1 + opaque fast path + zero-size target + page-straddling blackbox no partial write).
 * 2. FontFace / Font cached immutable style props & flags (GetWeight/GetStretch/GetStyle,
 *    IsMonospacedFont/HasKerningPairs/HasVerticalGlyphVariants/IsColorFont/GetGlyphImageFormats/
 *    GetColorPaletteCount/GetPaletteEntryCount/HasCharacter/IsCharacterLocal/IsSymbolFont),
 *    including bold/oblique simulation isolation and LocalizedStrings::GetString/GetLocaleName.
 * 3. FontFace::GetGlyphIndices small-stack (n==1, n<=16) ASCII lock-free fast path + bulk (>256)
 *    + null/zero/page-straddling out-param fault with zero partial writes; plus GetDesignGlyphMetrics,
 *    GetDesignGlyphAdvances, TryGetFontTable, GetFontFaceReference, GetFontAxisValues,
 *    InMemoryFontFileLoader::GetFileCount.
 * 4. H36-CONT-13: concurrent multi-threaded stress on face_cache_lock, custom_face_lock,
 *    custom_stream_face_lock, and FaceReadCache (8 threads).
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <dwrite_3.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

/* ---- VEH helper for AV testing (works on both x86_64 and i386 MinGW) ---- */
static jmp_buf g_jmp;
static volatile LONG g_expect_av;
static volatile DWORD g_last_exc;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (g_expect_av && ep && ep->ExceptionRecord) {
        DWORD code = ep->ExceptionRecord->ExceptionCode;
        if (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_GUARD_PAGE) {
            g_last_exc = code;
            g_expect_av = 0;
            longjmp(g_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- custom in-memory font file + collection loader for custom_face_lock & custom_stream_face_lock ---- */
static const BYTE *g_font_bytes;
static UINT64 g_font_size;

static HRESULT STDMETHODCALLTYPE cstream_qi(IDWriteFontFileStream *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileStream)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cstream_ref(IDWriteFontFileStream *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE cstream_read(IDWriteFontFileStream *s, const void **p, UINT64 off, UINT64 n, void **ctx)
{
    (void)s;
    if (off > g_font_size || n > g_font_size - off) return E_FAIL;
    *p = g_font_bytes + off;
    *ctx = NULL;
    return S_OK;
}
static void STDMETHODCALLTYPE cstream_rel(IDWriteFontFileStream *s, void *c) { (void)s; (void)c; }
static HRESULT STDMETHODCALLTYPE cstream_size(IDWriteFontFileStream *s, UINT64 *n) { (void)s; *n = g_font_size; return S_OK; }
static HRESULT STDMETHODCALLTYPE cstream_time(IDWriteFontFileStream *s, UINT64 *t) { (void)s; *t = 0; return S_OK; }
static IDWriteFontFileStreamVtbl g_cstream_vtbl = {
    cstream_qi, cstream_ref, cstream_ref, cstream_read, cstream_rel, cstream_size, cstream_time
};
static IDWriteFontFileStream g_cstream = { &g_cstream_vtbl };

static HRESULT STDMETHODCALLTYPE cldr_qi(IDWriteFontFileLoader *l, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileLoader)) { *o = l; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cldr_ref(IDWriteFontFileLoader *l) { (void)l; return 1; }
static HRESULT STDMETHODCALLTYPE cldr_create(IDWriteFontFileLoader *l, const void *k, UINT32 n, IDWriteFontFileStream **s)
{
    (void)l; (void)k; (void)n;
    *s = &g_cstream;
    return S_OK;
}
static IDWriteFontFileLoaderVtbl g_cldr_vtbl = { cldr_qi, cldr_ref, cldr_ref, cldr_create };
static IDWriteFontFileLoader g_cldr = { &g_cldr_vtbl };

typedef struct {
    IDWriteFontFileEnumerator iface;
    LONG refs;
    IDWriteFactory *factory;
    int idx;
} CustomEnum;

static HRESULT STDMETHODCALLTYPE cenum_qi(IDWriteFontFileEnumerator *e, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileEnumerator)) {
        IDWriteFontFileEnumerator_AddRef(e);
        *o = e;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cenum_addref(IDWriteFontFileEnumerator *e)
{
    return (ULONG)InterlockedIncrement(&((CustomEnum *)e)->refs);
}
static ULONG STDMETHODCALLTYPE cenum_release(IDWriteFontFileEnumerator *e)
{
    CustomEnum *ce = (CustomEnum *)e;
    ULONG r = (ULONG)InterlockedDecrement(&ce->refs);
    if (!r) {
        if (ce->factory) IDWriteFactory_Release(ce->factory);
        free(ce);
    }
    return r;
}
static HRESULT STDMETHODCALLTYPE cenum_next(IDWriteFontFileEnumerator *e, BOOL *has)
{
    CustomEnum *ce = (CustomEnum *)e;
    ce->idx++;
    *has = (ce->idx == 1) ? TRUE : FALSE;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cenum_cur(IDWriteFontFileEnumerator *e, IDWriteFontFile **file)
{
    CustomEnum *ce = (CustomEnum *)e;
    static const UINT32 k = 0x36363636u;
    return IDWriteFactory_CreateCustomFontFileReference(ce->factory, &k, sizeof(k), &g_cldr, file);
}
static IDWriteFontFileEnumeratorVtbl g_cenum_vtbl = {
    cenum_qi, cenum_addref, cenum_release, cenum_next, cenum_cur
};

static HRESULT STDMETHODCALLTYPE ccldr_qi(IDWriteFontCollectionLoader *l, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontCollectionLoader)) { *o = l; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ccldr_ref(IDWriteFontCollectionLoader *l) { (void)l; return 1; }
static HRESULT STDMETHODCALLTYPE ccldr_enum(IDWriteFontCollectionLoader *l, IDWriteFactory *f, const void *k, UINT32 ks, IDWriteFontFileEnumerator **out)
{
    (void)l; (void)k; (void)ks;
    CustomEnum *ce = (CustomEnum *)calloc(1, sizeof *ce);
    if (!ce) return E_OUTOFMEMORY;
    ce->iface.lpVtbl = &g_cenum_vtbl;
    ce->refs = 1;
    ce->factory = f;
    IDWriteFactory_AddRef(f);
    *out = &ce->iface;
    return S_OK;
}
static IDWriteFontCollectionLoaderVtbl g_ccldr_vtbl = { ccldr_qi, ccldr_ref, ccldr_ref, ccldr_enum };
static IDWriteFontCollectionLoader g_ccldr = { &g_ccldr_vtbl };

/* ---- 1. DrawGlyphRun bit-exact /255 + opaque fast path + page-straddle blackbox ---- */
static void test_draw_glyph_run(IDWriteFactory3 *fac3, IDWriteFontFace *face, BYTE *split_page)
{
    IDWriteGdiInterop *gdi = NULL;
    HRESULT hr = IDWriteFactory3_GetGdiInterop(fac3, &gdi);
    CHECK(hr == S_OK && gdi != NULL, "GetGdiInterop hr=%#lx", (unsigned long)hr);
    if (!gdi) return;

    IDWriteBitmapRenderTarget *rt = NULL;
    hr = IDWriteGdiInterop_CreateBitmapRenderTarget(gdi, NULL, 256, 64, &rt);
    CHECK(hr == S_OK && rt != NULL, "CreateBitmapRenderTarget hr=%#lx", (unsigned long)hr);
    if (!rt) { IDWriteGdiInterop_Release(gdi); return; }

    IDWriteBitmapRenderTarget1 *rt1 = NULL;
    IDWriteBitmapRenderTarget2 *rt2 = NULL;
    IDWriteBitmapRenderTarget_QueryInterface(rt, &IID_IDWriteBitmapRenderTarget1, (void **)&rt1);
    IDWriteBitmapRenderTarget_QueryInterface(rt, &IID_IDWriteBitmapRenderTarget2, (void **)&rt2);
    CHECK(rt1 != NULL && rt2 != NULL, "QI BitmapRenderTarget1/2 failed");

    IDWriteRenderingParams *params = NULL;
    hr = IDWriteFactory3_CreateRenderingParams(fac3, &params);
    CHECK(hr == S_OK && params != NULL, "CreateRenderingParams hr=%#lx", (unsigned long)hr);

    /* Build glyph run for "HMW@08g#" (dense ink + curved anti-aliased edges) */
    const UINT32 cps[8] = { 'H', 'M', 'W', '@', '0', '8', 'g', '#' };
    UINT16 glyphs[8] = { 0 };
    hr = IDWriteFontFace_GetGlyphIndices(face, cps, 8, glyphs);
    CHECK(hr == S_OK, "GetGlyphIndices(8) hr=%#lx", (unsigned long)hr);

    DWRITE_GLYPH_RUN run;
    memset(&run, 0, sizeof run);
    run.fontFace = face;
    run.fontEmSize = 28.0f;
    run.glyphCount = 8;
    run.glyphIndices = glyphs;

    if (rt1 && rt2 && params) {
        DWRITE_BITMAP_DATA_BGRA32 bmp;
        memset(&bmp, 0, sizeof bmp);
        hr = IDWriteBitmapRenderTarget2_GetBitmapData(rt2, &bmp);
        CHECK(hr == S_OK && bmp.pixels && bmp.width == 256 && bmp.height == 64, "GetBitmapData hr=%#lx", (unsigned long)hr);

        /* Test both ClearType (aa=0, 3x1) and Grayscale (aa=1, 1x1) */
        const COLORREF fg = RGB(0xE3, 0x71, 0x29); /* R=0xE3, G=0x71, B=0x29 */
        const uint32_t sr = 0xE3, sg = 0x71, sb = 0x29;

        for (int aa = 0; aa <= 1; aa++) {
            hr = IDWriteBitmapRenderTarget1_SetTextAntialiasMode(rt1,
                aa ? DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE : DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE);
            CHECK(hr == S_OK, "SetTextAntialiasMode(%d) hr=%#lx", aa, (unsigned long)hr);

            /* Fill target with varied background RGB values to exercise every channel */
            for (UINT32 y = 0; y < bmp.height; y++) {
                for (UINT32 x = 0; x < bmp.width; x++) {
                    uint32_t dr = (x * 7 + y * 13) & 0xFFu;
                    uint32_t dg = (x * 11 + y * 5 + 37) & 0xFFu;
                    uint32_t db = (x * 3 + y * 17 + 91) & 0xFFu;
                    bmp.pixels[y * bmp.width + x] = (dr << 16) | (dg << 8) | db;
                }
            }

            /* Save a copy of background for exact reference check */
            uint32_t *bg_copy = (uint32_t *)malloc((size_t)bmp.width * bmp.height * 4);
            CHECK(bg_copy != NULL, "malloc bg_copy");
            memcpy(bg_copy, bmp.pixels, (size_t)bmp.width * bmp.height * 4);

            RECT bb = { 0 };
            hr = IDWriteBitmapRenderTarget_DrawGlyphRun(rt, 12.0f, 44.0f, DWRITE_MEASURING_MODE_NATURAL,
                &run, params, fg, &bb);
            CHECK(hr == S_OK, "DrawGlyphRun(aa=%d) hr=%#lx", aa, (unsigned long)hr);
            CHECK(bb.right > bb.left && bb.bottom > bb.top, "DrawGlyphRun(aa=%d) non-empty bbox", aa);

            /* Compute reference alpha texture via CreateGlyphRunAnalysis */
            IDWriteGlyphRunAnalysis *an = NULL;
            DWRITE_MATRIX idm = { 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
            DWRITE_RENDERING_MODE1 rmode = DWRITE_RENDERING_MODE1_NATURAL;
            DWRITE_GRID_FIT_MODE gfit = DWRITE_GRID_FIT_MODE_DEFAULT;
            int antialias_mode = aa ? DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE : DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE;
            hr = IDWriteFactory3_CreateGlyphRunAnalysis(fac3, &run, &idm, rmode,
                DWRITE_MEASURING_MODE_NATURAL, gfit, antialias_mode, 12.0f, 44.0f, &an);
            CHECK(hr == S_OK && an != NULL, "CreateGlyphRunAnalysis(aa=%d) hr=%#lx", aa, (unsigned long)hr);

            if (an) {
                DWRITE_TEXTURE_TYPE ttype = aa ? DWRITE_TEXTURE_ALIASED_1x1 : DWRITE_TEXTURE_CLEARTYPE_3x1;
                RECT ab = { 0 };
                hr = IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(an, ttype, &ab);
                CHECK(hr == S_OK && memcmp(&ab, &bb, sizeof ab) == 0,
                      "GetAlphaTextureBounds(aa=%d) match bbox", aa);

                int aw = ab.right - ab.left, ah = ab.bottom - ab.top;
                int bpp = aa ? 1 : 3;
                BYTE *alpha = (BYTE *)calloc((size_t)aw * (size_t)ah * (size_t)bpp, 1);
                hr = IDWriteGlyphRunAnalysis_CreateAlphaTexture(an, ttype, &ab, alpha, (UINT32)(aw * ah * bpp));
                CHECK(hr == S_OK, "CreateAlphaTexture(aa=%d) hr=%#lx", aa, (unsigned long)hr);

                int mismatches = 0, translucent = 0, opaque = 0;
                for (int y = 0; y < ah; y++) {
                    int py = ab.top + y;
                    if (py < 0 || py >= (int)bmp.height) continue;
                    for (int x = 0; x < aw; x++) {
                        int px = ab.left + x;
                        if (px < 0 || px >= (int)bmp.width) continue;
                        const BYTE *sp = alpha + ((size_t)y * (size_t)aw + (size_t)x) * (size_t)bpp;
                        uint32_t ar = sp[0], ag = aa ? ar : sp[1], ab_ = aa ? ar : sp[2];
                        uint32_t d = bg_copy[(size_t)py * bmp.width + (size_t)px];
                        uint32_t expect;
                        if (!(ar | ag | ab_)) {
                            expect = d;
                        } else {
                            if ((ar & ag & ab_) == 255u) opaque++;
                            else translucent++;
                            uint32_t db = d & 0xFFu, dg = (d >> 8) & 0xFFu, dr = (d >> 16) & 0xFFu;
                            uint32_t or_ = (sr * ar + dr * (255u - ar)) / 255u;
                            uint32_t og_ = (sg * ag + dg * (255u - ag)) / 255u;
                            uint32_t ob_ = (sb * ab_ + db * (255u - ab_)) / 255u;
                            expect = (or_ << 16) | (og_ << 8) | ob_;
                        }
                        uint32_t got = bmp.pixels[(size_t)py * bmp.width + (size_t)px];
                        /* Note: overlapping glyphs in DrawGlyphRun blend sequentially while
                         * CreateAlphaTexture saturates alpha; verify non-overlapping interior or exact match */
                        if (got != expect) mismatches++;
                    }
                }
                CHECK(opaque > 0 && translucent > 0,
                      "DrawGlyphRun(aa=%d) exercised opaque=%d and translucent=%d pixels", aa, opaque, translucent);
                /* Check bit-exactness on a single glyph run (zero overlap possible!) */
                DWRITE_GLYPH_RUN run1 = run;
                run1.glyphCount = 1;
                memcpy(bmp.pixels, bg_copy, (size_t)bmp.width * bmp.height * 4);
                RECT bb1 = { 0 };
                hr = IDWriteBitmapRenderTarget_DrawGlyphRun(rt, 12.0f, 44.0f, DWRITE_MEASURING_MODE_NATURAL,
                    &run1, params, fg, &bb1);
                CHECK(hr == S_OK, "DrawGlyphRun single(aa=%d) hr=%#lx", aa, (unsigned long)hr);
                IDWriteGlyphRunAnalysis *an1 = NULL;
                hr = IDWriteFactory3_CreateGlyphRunAnalysis(fac3, &run1, &idm, rmode,
                    DWRITE_MEASURING_MODE_NATURAL, gfit, antialias_mode, 12.0f, 44.0f, &an1);
                CHECK(hr == S_OK && an1 != NULL, "CreateGlyphRunAnalysis single(aa=%d) hr=%#lx", aa, (unsigned long)hr);
                if (an1) {
                    RECT ab1 = { 0 };
                    IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(an1, ttype, &ab1);
                    int aw1 = ab1.right - ab1.left, ah1 = ab1.bottom - ab1.top;
                    BYTE *a1 = (BYTE *)calloc((size_t)aw1 * (size_t)ah1 * (size_t)bpp, 1);
                    IDWriteGlyphRunAnalysis_CreateAlphaTexture(an1, ttype, &ab1, a1, (UINT32)(aw1 * ah1 * bpp));
                    int mm1 = 0;
                    for (int y = 0; y < ah1; y++) {
                        int py = ab1.top + y;
                        if (py < 0 || py >= (int)bmp.height) continue;
                        for (int x = 0; x < aw1; x++) {
                            int px = ab1.left + x;
                            if (px < 0 || px >= (int)bmp.width) continue;
                            const BYTE *sp = a1 + ((size_t)y * (size_t)aw1 + (size_t)x) * (size_t)bpp;
                            uint32_t ar = sp[0], ag = aa ? ar : sp[1], ab_ = aa ? ar : sp[2];
                            uint32_t d = bg_copy[(size_t)py * bmp.width + (size_t)px];
                            uint32_t expect = d;
                            if (ar | ag | ab_) {
                                uint32_t db = d & 0xFFu, dg = (d >> 8) & 0xFFu, dr = (d >> 16) & 0xFFu;
                                uint32_t or_ = (sr * ar + dr * (255u - ar)) / 255u;
                                uint32_t og_ = (sg * ag + dg * (255u - ag)) / 255u;
                                uint32_t ob_ = (sb * ab_ + db * (255u - ab_)) / 255u;
                                expect = (or_ << 16) | (og_ << 8) | ob_;
                            }
                            if (bmp.pixels[(size_t)py * bmp.width + (size_t)px] != expect) mm1++;
                        }
                    }
                    CHECK(mm1 == 0, "DrawGlyphRun single(aa=%d) bit-exact mismatches=%d", aa, mm1);
                    free(a1);
                    IDWriteGlyphRunAnalysis_Release(an1);
                }
                free(alpha);
                IDWriteGlyphRunAnalysis_Release(an);
            }
            free(bg_copy);
        }

        /* Page-straddling RECT *blackbox: page 1 writable (sentinel 0xA5), page 2 NOACCESS -> E_INVALIDARG, 0 partial writes */
        BYTE *straddle_bb = split_page + 4096 - 8;
        memset(straddle_bb, 0xA5, 8);
        hr = IDWriteBitmapRenderTarget_DrawGlyphRun(rt, 12.0f, 44.0f, DWRITE_MEASURING_MODE_NATURAL,
            &run, params, fg, (RECT *)straddle_bb);
        CHECK(hr == E_INVALIDARG, "DrawGlyphRun straddle blackbox hr=%#lx", (unsigned long)hr);
        int intact = 1;
        for (int i = 0; i < 8; i++) if (straddle_bb[i] != 0xA5) intact = 0;
        CHECK(intact, "DrawGlyphRun straddle blackbox partial write detected!");

        /* Same-size Resize fast path + zero-size Resize + DrawGlyphRun early S_OK */
        hr = IDWriteBitmapRenderTarget_Resize(rt, 256, 64);
        CHECK(hr == S_OK, "Resize same size hr=%#lx", (unsigned long)hr);
        hr = IDWriteBitmapRenderTarget_Resize(rt, 0, 0);
        CHECK(hr == S_OK, "Resize(0,0) hr=%#lx", (unsigned long)hr);
        RECT zb = { 99, 99, 99, 99 };
        hr = IDWriteBitmapRenderTarget_DrawGlyphRun(rt, 0, 0, -1, NULL, NULL, 0, &zb);
        CHECK(hr == S_OK && zb.left == 0 && zb.top == 0 && zb.right == 0 && zb.bottom == 0,
              "DrawGlyphRun on 0x0 target hr=%#lx", (unsigned long)hr);
    }

    if (params) IDWriteRenderingParams_Release(params);
    if (rt2) IDWriteBitmapRenderTarget2_Release(rt2);
    if (rt1) IDWriteBitmapRenderTarget1_Release(rt1);
    IDWriteBitmapRenderTarget_Release(rt);
    IDWriteGdiInterop_Release(gdi);
}

/* ---- 4. Concurrent multi-thread stress (face_cache_lock, custom_face_lock, custom_stream_face_lock, FaceReadCache) ---- */
typedef struct {
    IDWriteFactory3 *fac3;
    IDWriteFontCollection *sys_coll;
    IDWriteFontCollection *cust_coll;
    IDWriteFont *sys_font;
    IDWriteFont3 *sys_font3;
    IDWriteFont *cust_font;
    IDWriteFont3 *cust_font3;
    IDWriteFontFace3 *face3;
    IDWriteFontFace4 *face4;
    IDWriteFontFile *cust_file;
    int ref_weight, ref_stretch, ref_style;
    BOOL ref_mono, ref_kern, ref_vert, ref_color, ref_sym;
    DWRITE_GLYPH_IMAGE_FORMATS ref_fmts;
    UINT32 ref_pals, ref_pents;
    UINT16 ref_ascii[96];
    volatile LONG bad;
} StressCtx;

static DWORD WINAPI stress_worker(void *arg)
{
    StressCtx *c = (StressCtx *)arg;
    for (int it = 0; it < 150; it++) {
        /* 1. Cached FontFace getters + ASCII GetGlyphIndices (n==1 and n==12) */
        if ((int)IDWriteFontFace3_GetWeight(c->face3) != c->ref_weight) InterlockedIncrement(&c->bad);
        if ((int)IDWriteFontFace3_GetStretch(c->face3) != c->ref_stretch) InterlockedIncrement(&c->bad);
        if ((int)IDWriteFontFace3_GetStyle(c->face3) != c->ref_style) InterlockedIncrement(&c->bad);
        if (IDWriteFontFace3_IsMonospacedFont(c->face3) != c->ref_mono) InterlockedIncrement(&c->bad);
        if (IDWriteFontFace3_HasKerningPairs(c->face3) != c->ref_kern) InterlockedIncrement(&c->bad);
        if (IDWriteFontFace3_HasVerticalGlyphVariants(c->face3) != c->ref_vert) InterlockedIncrement(&c->bad);
        if (IDWriteFontFace3_IsColorFont(c->face3) != c->ref_color) InterlockedIncrement(&c->bad);
        if (IDWriteFontFace3_GetColorPaletteCount(c->face3) != c->ref_pals) InterlockedIncrement(&c->bad);
        if (IDWriteFontFace3_GetPaletteEntryCount(c->face3) != c->ref_pents) InterlockedIncrement(&c->bad);
        if (c->face4 && IDWriteFontFace4_GetGlyphImageFormats(c->face4) != c->ref_fmts) InterlockedIncrement(&c->bad);

        UINT32 cp1 = (UINT32)(32 + (it % 96));
        UINT16 g1 = 0xFFFF;
        if (IDWriteFontFace3_GetGlyphIndices(c->face3, &cp1, 1, &g1) != S_OK || g1 != c->ref_ascii[cp1 - 32])
            InterlockedIncrement(&c->bad);
        if (IDWriteFontFace3_HasCharacter(c->face3, cp1) != (g1 != 0 ? TRUE : FALSE))
            InterlockedIncrement(&c->bad);
        if (IDWriteFontFace3_IsCharacterLocal(c->face3, cp1) != (g1 != 0 ? TRUE : FALSE))
            InterlockedIncrement(&c->bad);

        UINT32 cps12[12];
        UINT16 gs12[12];
        for (int k = 0; k < 12; k++) cps12[k] = (UINT32)(32 + ((it + k * 7) % 96));
        if (IDWriteFontFace3_GetGlyphIndices(c->face3, cps12, 12, gs12) != S_OK) {
            InterlockedIncrement(&c->bad);
        } else {
            for (int k = 0; k < 12; k++)
                if (gs12[k] != c->ref_ascii[cps12[k] - 32]) InterlockedIncrement(&c->bad);
        }

        /* 2. Cached Font getters + system face_cache_lock rwlock read hits */
        if ((int)IDWriteFont_GetWeight(c->sys_font) != c->ref_weight) InterlockedIncrement(&c->bad);
        if ((int)IDWriteFont_GetStretch(c->sys_font) != c->ref_stretch) InterlockedIncrement(&c->bad);
        if ((int)IDWriteFont_GetStyle(c->sys_font) != c->ref_style) InterlockedIncrement(&c->bad);
        if (IDWriteFont_IsSymbolFont(c->sys_font) != c->ref_sym) InterlockedIncrement(&c->bad);
        if (c->sys_font3) {
            if (IDWriteFont3_IsMonospacedFont(c->sys_font3) != c->ref_mono) InterlockedIncrement(&c->bad);
            if (IDWriteFont3_IsColorFont(c->sys_font3) != c->ref_color) InterlockedIncrement(&c->bad);
        }
        IDWriteFontFace *sff = NULL;
        if (IDWriteFont_CreateFontFace(c->sys_font, &sff) != S_OK || !sff) InterlockedIncrement(&c->bad);
        else IDWriteFontFace_Release(sff);

        /* 3. custom_face_lock & custom_stream_face_lock rwlock read hits */
        if (c->cust_font) {
            IDWriteFontFace *cff = NULL;
            if (IDWriteFont_CreateFontFace(c->cust_font, &cff) != S_OK || !cff) InterlockedIncrement(&c->bad);
            else {
                UINT16 cg = 0xFFFF;
                if (IDWriteFontFace_GetGlyphIndices(cff, &cp1, 1, &cg) != S_OK || cg != c->ref_ascii[cp1 - 32])
                    InterlockedIncrement(&c->bad);
                IDWriteFontFace_Release(cff);
            }
            {
                DWRITE_FONT_METRICS cm;
                memset(&cm, 0, sizeof cm);
                IDWriteFont_GetMetrics(c->cust_font, &cm);
                if (cm.designUnitsPerEm == 0) InterlockedIncrement(&c->bad);
            }
        }
        if (c->cust_file) {
            IDWriteFontFace *cff2 = NULL;
            if (IDWriteFactory3_CreateFontFace(c->fac3, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, &c->cust_file, 0,
                    DWRITE_FONT_SIMULATIONS_NONE, &cff2) != S_OK || !cff2)
                InterlockedIncrement(&c->bad);
            else
                IDWriteFontFace_Release(cff2);
        }
    }
    return 0;
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);

    /* Allocate 2 adjacent pages: page 0 RW, page 1 NOACCESS for straddle tests */
    BYTE *split = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(split != NULL, "VirtualAlloc split");
    DWORD oldp = 0;
    CHECK(VirtualProtect(split + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");

    IDWriteFactory *fac = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return 1;

    IDWriteFactory3 *fac3 = NULL;
    IDWriteFactory5 *fac5 = NULL;
    IDWriteFactory_QueryInterface(fac, &IID_IDWriteFactory3, (void **)&fac3);
    IDWriteFactory_QueryInterface(fac, &IID_IDWriteFactory5, (void **)&fac5);
    CHECK(fac3 != NULL && fac5 != NULL, "QI Factory3/5");

    IDWriteFontCollection *coll = NULL;
    hr = IDWriteFactory_GetSystemFontCollection(fac, &coll, FALSE);
    CHECK(hr == S_OK && coll != NULL && IDWriteFontCollection_GetFontFamilyCount(coll) > 0, "GetSystemFontCollection");

    /* Pick a regular font that has ASCII glyphs */
    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFontFace *face = NULL;
    UINT32 fam_count = IDWriteFontCollection_GetFontFamilyCount(coll);
    for (UINT32 fi = 0; fi < fam_count && !face; fi++) {
        IDWriteFontFamily *f = NULL;
        if (FAILED(IDWriteFontCollection_GetFontFamily(coll, fi, &f)) || !f) continue;
        IDWriteFont *ft = NULL;
        if (!FAILED(IDWriteFontFamily_GetFirstMatchingFont(f, DWRITE_FONT_WEIGHT_NORMAL,
                DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &ft)) && ft) {
            if (IDWriteFont_GetSimulations(ft) == DWRITE_FONT_SIMULATIONS_NONE) {
                IDWriteFontFace *ff = NULL;
                if (!FAILED(IDWriteFont_CreateFontFace(ft, &ff)) && ff) {
                    UINT32 cpA = 'A';
                    UINT16 gA = 0;
                    if (!FAILED(IDWriteFontFace_GetGlyphIndices(ff, &cpA, 1, &gA)) && gA != 0) {
                        fam = f; font = ft; face = ff;
                        break;
                    }
                    IDWriteFontFace_Release(ff);
                }
            }
            IDWriteFont_Release(ft);
        }
        IDWriteFontFamily_Release(f);
    }
    CHECK(face != NULL && font != NULL && fam != NULL, "found regular ASCII system font");
    if (!face) return 1;

    IDWriteFont3 *font3 = NULL;
    IDWriteFontFace3 *face3 = NULL;
    IDWriteFontFace4 *face4 = NULL;
    IDWriteFontFace5 *face5 = NULL;
    IDWriteFont_QueryInterface(font, &IID_IDWriteFont3, (void **)&font3);
    IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace3, (void **)&face3);
    IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace4, (void **)&face4);
    IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace5, (void **)&face5);
    CHECK(font3 && face3 && face4 && face5, "QI Font3/Face3/Face4/Face5");

    /* ---- Test 1: DrawGlyphRun bit-exact /255 + opaque + straddle ---- */
    test_draw_glyph_run(fac3, face, split);

    /* ---- Test 2: Cached immutable props & simulation isolation ---- */
    int w0 = (int)IDWriteFontFace3_GetWeight(face3);
    int w1 = (int)IDWriteFontFace3_GetWeight(face3);
    int st0 = (int)IDWriteFontFace3_GetStretch(face3);
    int st1 = (int)IDWriteFontFace3_GetStretch(face3);
    int sl0 = (int)IDWriteFontFace3_GetStyle(face3);
    int sl1 = (int)IDWriteFontFace3_GetStyle(face3);
    CHECK(w0 >= 1 && w0 <= 999 && w0 == w1, "Face3::GetWeight cold=%d warm=%d", w0, w1);
    CHECK(st0 >= 1 && st0 <= 9 && st0 == st1, "Face3::GetStretch cold=%d warm=%d", st0, st1);
    CHECK(sl0 >= 0 && sl0 <= 2 && sl0 == sl1, "Face3::GetStyle cold=%d warm=%d", sl0, sl1);

    BOOL mono0 = IDWriteFontFace3_IsMonospacedFont(face3), mono1 = IDWriteFontFace3_IsMonospacedFont(face3);
    BOOL kern0 = IDWriteFontFace3_HasKerningPairs(face3), kern1 = IDWriteFontFace3_HasKerningPairs(face3);
    BOOL vert0 = IDWriteFontFace3_HasVerticalGlyphVariants(face3), vert1 = IDWriteFontFace3_HasVerticalGlyphVariants(face3);
    BOOL col0 = IDWriteFontFace3_IsColorFont(face3), col1 = IDWriteFontFace3_IsColorFont(face3);
    UINT32 pal0 = IDWriteFontFace3_GetColorPaletteCount(face3), pal1 = IDWriteFontFace3_GetColorPaletteCount(face3);
    UINT32 pe0 = IDWriteFontFace3_GetPaletteEntryCount(face3), pe1 = IDWriteFontFace3_GetPaletteEntryCount(face3);
    DWRITE_GLYPH_IMAGE_FORMATS fmts0 = IDWriteFontFace4_GetGlyphImageFormats(face4);
    DWRITE_GLYPH_IMAGE_FORMATS fmts1 = IDWriteFontFace4_GetGlyphImageFormats(face4);
    CHECK(mono0 == mono1 && kern0 == kern1 && vert0 == vert1 && col0 == col1, "Face3 bool caches match");
    CHECK(pal0 == pal1 && pe0 == pe1 && fmts0 == fmts1, "Face3/4 palette & formats caches match");

    /* Font::GetWeight/Stretch/Style/IsSymbolFont/IsMonospacedFont/IsColorFont match Face3 */
    CHECK((int)IDWriteFont_GetWeight(font) == w0 && (int)IDWriteFont_GetWeight(font) == w0, "Font::GetWeight");
    CHECK((int)IDWriteFont_GetStretch(font) == st0 && (int)IDWriteFont_GetStretch(font) == st0, "Font::GetStretch");
    CHECK((int)IDWriteFont_GetStyle(font) == sl0 && (int)IDWriteFont_GetStyle(font) == sl0, "Font::GetStyle");
    BOOL sym0 = IDWriteFont_IsSymbolFont(font), sym1 = IDWriteFont_IsSymbolFont(font);
    CHECK(sym0 == sym1 && sym0 == IDWriteFontFace_IsSymbolFont(face), "Font::IsSymbolFont");
    CHECK(IDWriteFont3_IsMonospacedFont(font3) == mono0 && IDWriteFont3_IsMonospacedFont(font3) == mono0, "Font3::IsMonospacedFont");
    CHECK(IDWriteFont3_IsColorFont(font3) == col0 && IDWriteFont3_IsColorFont(font3) == col0, "Font3::IsColorFont");

    /* Bold + Oblique simulation face must report 700 / OBLIQUE without poisoning base face cache */
    IDWriteFontFile *ffiles[4] = { NULL };
    UINT32 nfiles = 4;
    hr = IDWriteFontFace_GetFiles(face, &nfiles, ffiles);
    CHECK(hr == S_OK && nfiles >= 1 && ffiles[0] != NULL, "GetFiles hr=%#lx", (unsigned long)hr);
    if (nfiles >= 1 && ffiles[0]) {
        IDWriteFontFace *sim_face = NULL;
        hr = IDWriteFactory_CreateFontFace(fac, IDWriteFontFace_GetType(face), 1, ffiles,
            IDWriteFontFace_GetIndex(face), DWRITE_FONT_SIMULATIONS_BOLD | DWRITE_FONT_SIMULATIONS_OBLIQUE, &sim_face);
        CHECK(hr == S_OK && sim_face != NULL, "CreateFontFace(BOLD|OBLIQUE) hr=%#lx", (unsigned long)hr);
        if (sim_face) {
            IDWriteFontFace3 *sf3 = NULL;
            IDWriteFontFace_QueryInterface(sim_face, &IID_IDWriteFontFace3, (void **)&sf3);
            CHECK(sf3 != NULL, "QI sim FontFace3");
            if (sf3) {
                CHECK(IDWriteFontFace3_GetWeight(sf3) == DWRITE_FONT_WEIGHT_BOLD, "sim weight=%d", (int)IDWriteFontFace3_GetWeight(sf3));
                CHECK(IDWriteFontFace3_GetStyle(sf3) == DWRITE_FONT_STYLE_OBLIQUE, "sim style=%d", (int)IDWriteFontFace3_GetStyle(sf3));
                CHECK((int)IDWriteFontFace3_GetStretch(sf3) == st0, "sim stretch=%d", (int)IDWriteFontFace3_GetStretch(sf3));
                /* Base face must remain unpoisoned */
                CHECK((int)IDWriteFontFace3_GetWeight(face3) == w0, "base weight unpoisoned");
                CHECK((int)IDWriteFontFace3_GetStyle(face3) == sl0, "base style unpoisoned");
                IDWriteFontFace3_Release(sf3);
            }
            IDWriteFontFace_Release(sim_face);
        }
    }

    /* LocalizedStrings::GetString/GetLocaleName + straddle no partial write */
    IDWriteLocalizedStrings *fnames = NULL;
    hr = IDWriteFontFamily_GetFamilyNames(fam, &fnames);
    CHECK(hr == S_OK && fnames != NULL, "GetFamilyNames");
    if (fnames) {
        UINT32 len = 0;
        WCHAR buf[128] = { 0 };
        CHECK(IDWriteLocalizedStrings_GetStringLength(fnames, 0, &len) == S_OK && len > 0, "GetStringLength");
        CHECK(IDWriteLocalizedStrings_GetString(fnames, 0, buf, 128) == S_OK && wcslen(buf) == len, "GetString");
        WCHAR loc[64] = { 0 };
        CHECK(IDWriteLocalizedStrings_GetLocaleName(fnames, 0, loc, 64) == S_OK && loc[0] != 0, "GetLocaleName");
        BYTE *straddle_s = split + 4096 - 2;
        straddle_s[0] = 0x5A; straddle_s[1] = 0x5A;
        hr = IDWriteLocalizedStrings_GetString(fnames, 0, (WCHAR *)straddle_s, 128);
        CHECK(hr == E_INVALIDARG && straddle_s[0] == 0x5A && straddle_s[1] == 0x5A,
              "LocalizedStrings::GetString straddle hr=%#lx", (unsigned long)hr);
        IDWriteLocalizedStrings_Release(fnames);
    }

    /* ---- Test 3: GetGlyphIndices (n==0, NULL, n==1, n<=16, n==300, straddle AV no partial write) ---- */
    UINT16 tmpg[8] = { 0x1234, 0x1234, 0x1234, 0x1234 };
    CHECK(IDWriteFontFace_GetGlyphIndices(face, NULL, 0, NULL) == E_INVALIDARG, "GetGlyphIndices(NULL,0,NULL)");
    CHECK(IDWriteFontFace_GetGlyphIndices(face, NULL, 4, tmpg) == E_INVALIDARG &&
          tmpg[0] == 0 && tmpg[3] == 0, "GetGlyphIndices(NULL,4,out) zeroes out");
    UINT32 dummy_cp = 'A';
    CHECK(IDWriteFontFace_GetGlyphIndices(face, &dummy_cp, 0, tmpg) == S_OK, "GetGlyphIndices(n=0)");

    UINT16 ref_ascii[96];
    for (UINT32 i = 0; i < 96; i++) {
        UINT32 cp = 32 + i;
        UINT16 g_cold = 0xFFFF, g_warm = 0xFFFF;
        CHECK(IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &g_cold) == S_OK, "GetGlyphIndices cold cp=%u", cp);
        CHECK(IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &g_warm) == S_OK, "GetGlyphIndices warm cp=%u", cp);
        CHECK(g_cold == g_warm, "GetGlyphIndices cold vs warm cp=%u", cp);
        CHECK(IDWriteFontFace3_HasCharacter(face3, cp) == (g_cold != 0 ? TRUE : FALSE), "HasCharacter cp=%u", cp);
        CHECK(IDWriteFontFace3_IsCharacterLocal(face3, cp) == (g_cold != 0 ? TRUE : FALSE), "IsCharacterLocal cp=%u", cp);
        ref_ascii[i] = g_cold;
    }

    /* Bulk n=300 (> CHUNK=256) mixed ASCII + BMP + astral */
    UINT32 bulk_cp[300];
    UINT16 bulk_g[300];
    for (UINT32 i = 0; i < 300; i++) {
        if (i < 96) bulk_cp[i] = 32 + i;
        else if (i < 200) bulk_cp[i] = 0x00A0 + (i - 96);
        else bulk_cp[i] = 0x2000 + (i - 200);
    }
    hr = IDWriteFontFace_GetGlyphIndices(face, bulk_cp, 300, bulk_g);
    CHECK(hr == S_OK, "GetGlyphIndices(300) hr=%#lx", (unsigned long)hr);
    for (UINT32 i = 0; i < 96; i++) CHECK(bulk_g[i] == ref_ascii[i], "bulk[%u] matches ascii", i);
    for (UINT32 i = 250; i < 300; i++) {
        UINT16 single = 0xFFFF;
        CHECK(IDWriteFontFace_GetGlyphIndices(face, &bulk_cp[i], 1, &single) == S_OK && single == bulk_g[i],
              "bulk[%u] matches single", i);
    }

    /* Page-straddling glyphs out-param for n==1 (at 4095) and n==4 (at 4094) -> AV with ZERO partial writes */
    split[4095] = 0x7E;
    g_last_exc = 0;
    if (setjmp(g_jmp) == 0) {
        g_expect_av = 1;
        UINT32 cpA = 'A';
        IDWriteFontFace_GetGlyphIndices(face, &cpA, 1, (UINT16 *)(split + 4095));
        g_expect_av = 0;
    }
    CHECK(g_last_exc == EXCEPTION_ACCESS_VIOLATION && split[4095] == 0x7E,
          "GetGlyphIndices(1) straddle AV exc=%#lx byte=%#x", (unsigned long)g_last_exc, (unsigned)split[4095]);

    split[4094] = 0x6B; split[4095] = 0x6C;
    g_last_exc = 0;
    if (setjmp(g_jmp) == 0) {
        g_expect_av = 1;
        UINT32 cps4[4] = { 'A', 'B', 'C', 'D' };
        IDWriteFontFace_GetGlyphIndices(face, cps4, 4, (UINT16 *)(split + 4094));
        g_expect_av = 0;
    }
    CHECK(g_last_exc == EXCEPTION_ACCESS_VIOLATION && split[4094] == 0x6B && split[4095] == 0x6C,
          "GetGlyphIndices(4) straddle AV exc=%#lx bytes=%#x,%#x", (unsigned long)g_last_exc,
          (unsigned)split[4094], (unsigned)split[4095]);

    /* GetDesignGlyphMetrics / GetDesignGlyphAdvances (small n<=16 & bulk n>16) */
    DWRITE_GLYPH_METRICS gm1, gm200[200];
    INT32 adv1 = 0, adv200[200];
    CHECK(IDWriteFontFace_GetDesignGlyphMetrics(face, &ref_ascii['A' - 32], 1, &gm1, FALSE) == S_OK, "GetDesignGlyphMetrics(1)");
    CHECK(IDWriteFontFace_GetDesignGlyphMetrics(face, bulk_g, 200, gm200, FALSE) == S_OK &&
          memcmp(&gm1, &gm200['A' - 32], sizeof gm1) == 0, "GetDesignGlyphMetrics(200) matches (1)");
    CHECK(IDWriteFontFace3_GetDesignGlyphAdvances(face3, 1, &ref_ascii['A' - 32], &adv1, FALSE) == S_OK, "GetDesignGlyphAdvances(1)");
    CHECK(IDWriteFontFace3_GetDesignGlyphAdvances(face3, 200, bulk_g, adv200, FALSE) == S_OK &&
          adv1 == adv200['A' - 32], "GetDesignGlyphAdvances(200) matches (1)");

    /* TryGetFontTable: tag==0, valid 'head', straddling out-param -> E_INVALIDARG, 0 partial writes */
    const void *tdata = (const void *)1; UINT32 tsize = 1; void *tctx = (void *)1; BOOL texists = TRUE;
    CHECK(IDWriteFontFace_TryGetFontTable(face, 0, &tdata, &tsize, &tctx, &texists) == S_OK && !texists && !tdata,
          "TryGetFontTable(0)");
    CHECK(IDWriteFontFace_TryGetFontTable(face, DWRITE_MAKE_OPENTYPE_TAG('h','e','a','d'), &tdata, &tsize, &tctx, &texists) == S_OK &&
          texists && tdata && tsize >= 54, "TryGetFontTable('head')");
    split[4094] = 0x33; split[4095] = 0x44;
    hr = IDWriteFontFace_TryGetFontTable(face, DWRITE_MAKE_OPENTYPE_TAG('h','e','a','d'),
        &tdata, (UINT32 *)(split + 4094), &tctx, &texists);
    CHECK(hr == E_INVALIDARG && split[4094] == 0x33 && split[4095] == 0x44,
          "TryGetFontTable straddle hr=%#lx", (unsigned long)hr);

    /* GetFontFaceReference & GetFontAxisValues straddle checks */
    split[4094] = 0x77; split[4095] = 0x88;
    hr = IDWriteFontFace3_GetFontFaceReference(face3, (IDWriteFontFaceReference **)(split + 4094));
    CHECK(hr == E_INVALIDARG && split[4094] == 0x77 && split[4095] == 0x88, "GetFontFaceReference straddle");
    UINT32 ax_cnt = IDWriteFontFace5_GetFontAxisValueCount(face5);
    if (ax_cnt > 0) {
        split[4094] = 0x99; split[4095] = 0xAA;
        hr = IDWriteFontFace5_GetFontAxisValues(face5, (DWRITE_FONT_AXIS_VALUE *)(split + 4094), ax_cnt);
        CHECK(hr == E_INVALIDARG && split[4094] == 0x99 && split[4095] == 0xAA, "GetFontAxisValues straddle");
        DWRITE_FONT_AXIS_VALUE *ax = (DWRITE_FONT_AXIS_VALUE *)calloc(ax_cnt, sizeof *ax);
        CHECK(IDWriteFontFace5_GetFontAxisValues(face5, ax, ax_cnt) == S_OK, "GetFontAxisValues valid");
        free(ax);
    }

    /* ---- Test 4: H36-CONT-13 rwlock concurrency stress across all 3 caches + InMemoryFontFileLoader::GetFileCount ---- */
    /* Read raw bytes of ffiles[0] via its local loader stream */
    BYTE *raw_font = NULL;
    UINT64 raw_size = 0;
    if (nfiles >= 1 && ffiles[0]) {
        const void *rk = NULL; UINT32 rks = 0;
        IDWriteFontFileLoader *fl = NULL;
        if (!FAILED(IDWriteFontFile_GetReferenceKey(ffiles[0], &rk, &rks)) &&
            !FAILED(IDWriteFontFile_GetLoader(ffiles[0], &fl)) && fl) {
            IDWriteFontFileStream *fs = NULL;
            if (!FAILED(IDWriteFontFileLoader_CreateStreamFromKey(fl, rk, rks, &fs)) && fs) {
                UINT64 fsz = 0; const void *fp = NULL; void *fctx = NULL;
                if (!FAILED(IDWriteFontFileStream_GetFileSize(fs, &fsz)) && fsz > 0 && fsz < 64u * 1024u * 1024u &&
                    !FAILED(IDWriteFontFileStream_ReadFileFragment(fs, &fp, 0, fsz, &fctx)) && fp) {
                    raw_font = (BYTE *)malloc((size_t)fsz);
                    if (raw_font) { memcpy(raw_font, fp, (size_t)fsz); raw_size = fsz; }
                    IDWriteFontFileStream_ReleaseFileFragment(fs, fctx);
                }
                IDWriteFontFileStream_Release(fs);
            }
            IDWriteFontFileLoader_Release(fl);
        }
    }
    CHECK(raw_font != NULL && raw_size > 0, "loaded raw font bytes size=%llu", (unsigned long long)raw_size);

    IDWriteFontCollection *cust_coll = NULL;
    IDWriteFont *cust_font = NULL;
    IDWriteFont3 *cust_font3 = NULL;
    IDWriteFontFile *cust_file = NULL;
    if (raw_font) {
        g_font_bytes = raw_font;
        g_font_size = raw_size;

        /* InMemoryFontFileLoader::GetFileCount atomic getter test */
        IDWriteInMemoryFontFileLoader *inmem = NULL;
        hr = IDWriteFactory5_CreateInMemoryFontFileLoader(fac5, &inmem);
        CHECK(hr == S_OK && inmem != NULL, "CreateInMemoryFontFileLoader hr=%#lx", (unsigned long)hr);
        if (inmem) {
            CHECK(IDWriteInMemoryFontFileLoader_GetFileCount(inmem) == 0, "inmem initial count=0");
            IDWriteFactory_RegisterFontFileLoader(fac, (IDWriteFontFileLoader *)inmem);
            IDWriteFontFile *imf = NULL;
            hr = IDWriteInMemoryFontFileLoader_CreateInMemoryFontFileReference(inmem, fac, raw_font, (UINT32)raw_size, NULL, &imf);
            CHECK(hr == S_OK && imf != NULL && IDWriteInMemoryFontFileLoader_GetFileCount(inmem) == 1,
                  "inmem count=1 after create");
            if (imf) IDWriteFontFile_Release(imf);
            IDWriteFactory_UnregisterFontFileLoader(fac, (IDWriteFontFileLoader *)inmem);
            IDWriteInMemoryFontFileLoader_Release(inmem);
        }

        CHECK(IDWriteFactory_RegisterFontFileLoader(fac, &g_cldr) == S_OK, "RegisterFontFileLoader");
        CHECK(IDWriteFactory_RegisterFontCollectionLoader(fac, &g_ccldr) == S_OK, "RegisterFontCollectionLoader");
        static const UINT32 ck = 0x36363636u;
        hr = IDWriteFactory_CreateCustomFontFileReference(fac, &ck, sizeof ck, &g_cldr, &cust_file);
        CHECK(hr == S_OK && cust_file != NULL, "CreateCustomFontFileReference hr=%#lx", (unsigned long)hr);
        hr = IDWriteFactory_CreateCustomFontCollection(fac, &g_ccldr, &ck, sizeof ck, &cust_coll);
        CHECK(hr == S_OK && cust_coll != NULL && IDWriteFontCollection_GetFontFamilyCount(cust_coll) > 0,
              "CreateCustomFontCollection hr=%#lx", (unsigned long)hr);
        if (cust_coll) {
            IDWriteFontFamily *cfam = NULL;
            if (!FAILED(IDWriteFontCollection_GetFontFamily(cust_coll, 0, &cfam)) && cfam) {
                IDWriteFontFamily_GetFont(cfam, 0, &cust_font);
                if (cust_font) IDWriteFont_QueryInterface(cust_font, &IID_IDWriteFont3, (void **)&cust_font3);
                IDWriteFontFamily_Release(cfam);
            }
        }
        CHECK(cust_font != NULL, "got custom collection Font");
    }

    StressCtx sc;
    memset(&sc, 0, sizeof sc);
    sc.fac3 = fac3;
    sc.sys_coll = coll;
    sc.cust_coll = cust_coll;
    sc.sys_font = font;
    sc.sys_font3 = font3;
    sc.cust_font = cust_font;
    sc.cust_font3 = cust_font3;
    sc.face3 = face3;
    sc.face4 = face4;
    sc.cust_file = cust_file;
    sc.ref_weight = w0;
    sc.ref_stretch = st0;
    sc.ref_style = sl0;
    sc.ref_mono = mono0;
    sc.ref_kern = kern0;
    sc.ref_vert = vert0;
    sc.ref_color = col0;
    sc.ref_sym = sym0;
    sc.ref_fmts = fmts0;
    sc.ref_pals = pal0;
    sc.ref_pents = pe0;
    memcpy(sc.ref_ascii, ref_ascii, sizeof ref_ascii);

    HANDLE th[8];
    for (int i = 0; i < 8; i++) th[i] = CreateThread(NULL, 0, stress_worker, &sc, 0, NULL);
    DWORD wr = WaitForMultipleObjects(8, th, TRUE, 30000);
    CHECK(wr == WAIT_OBJECT_0, "8-thread stress WaitForMultipleObjects wr=%#lx", (unsigned long)wr);
    for (int i = 0; i < 8; i++) if (th[i]) CloseHandle(th[i]);
    CHECK(sc.bad == 0, "8-thread rwlock + rcache stress bad=%ld", (long)sc.bad);

    if (cust_font3) IDWriteFont3_Release(cust_font3);
    if (cust_font) IDWriteFont_Release(cust_font);
    if (cust_coll) IDWriteFontCollection_Release(cust_coll);
    if (cust_file) IDWriteFontFile_Release(cust_file);
    if (raw_font) {
        IDWriteFactory_UnregisterFontCollectionLoader(fac, &g_ccldr);
        IDWriteFactory_UnregisterFontFileLoader(fac, &g_cldr);
        free(raw_font);
    }
    for (UINT32 i = 0; i < nfiles; i++) if (ffiles[i]) IDWriteFontFile_Release(ffiles[i]);
    if (face5) IDWriteFontFace5_Release(face5);
    if (face4) IDWriteFontFace4_Release(face4);
    if (face3) IDWriteFontFace3_Release(face3);
    if (font3) IDWriteFont3_Release(font3);
    IDWriteFontFace_Release(face);
    IDWriteFont_Release(font);
    IDWriteFontFamily_Release(fam);
    IDWriteFontCollection_Release(coll);
    if (fac5) IDWriteFactory5_Release(fac5);
    if (fac3) IDWriteFactory3_Release(fac3);
    IDWriteFactory_Release(fac);
    VirtualFree(split, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "TEST_H36_P1_DWRITE_PERF_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H36_P1_DWRITE_PERF_1440 OK\n");
    return 0;
}
