/*
 * Regression test for Steam UI Issues #3 & #4 (src/dwrite.cpp):
 *  - DWRITE_TEXTURE_CLEARTYPE_3x1 produces real non-identical RGB subpixel coverage
 *    via FreeType LCD rendering (R != G or G != B on stems/diagonals, not R==G==B).
 *  - DWRITE_GRID_FIT_MODE_ENABLED vs DWRITE_GRID_FIT_MODE_DISABLED honors hinting
 *    (including under HiDPI transform matrices and BitmapRenderTarget::DrawGlyphRun).
 *  - DWRITE_TEXTURE_ALIASED_1x1 (aliased + grayscale) returns valid 1-channel coverage.
 *  - Segoe UI / Segoe UI Variable / Microsoft Sans Serif / Arial / Times New Roman
 *    resolve cleanly using metric-compatible aliases and without duplicate faces.
 */
#define COBJMACROS
#include <initguid.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <dwrite_3.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s", __LINE__, #c); \
        printf(" (" __VA_ARGS__); printf(")\n"); \
        fails++; \
    } \
} while (0)

static IDWriteFontFace *get_family_face(IDWriteFontCollection *coll, const WCHAR *name, UINT32 *out_count)
{
    UINT32 idx = 0;
    BOOL exists = FALSE;
    if (out_count) *out_count = 0;
    if (FAILED(IDWriteFontCollection_FindFamilyName(coll, name, &idx, &exists)) || !exists)
        return NULL;
    IDWriteFontFamily *fam = NULL;
    if (FAILED(IDWriteFontCollection_GetFontFamily(coll, idx, &fam)) || !fam)
        return NULL;
    if (out_count) *out_count = IDWriteFontFamily_GetFontCount(fam);
    IDWriteFont *fnt = NULL;
    IDWriteFontFace *face = NULL;
    if (SUCCEEDED(IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_NORMAL,
            DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &fnt)) && fnt) {
        IDWriteFont_CreateFontFace(fnt, &face);
        IDWriteFont_Release(fnt);
    }
    IDWriteFontFamily_Release(fam);
    return face;
}

static BOOL get_face_file_path(IDWriteFontFace *face, WCHAR *buf, UINT32 cap)
{
    UINT32 n = 1;
    IDWriteFontFile *ff = NULL;
    buf[0] = 0;
    if (FAILED(IDWriteFontFace_GetFiles(face, &n, &ff)) || !ff) return FALSE;
    IDWriteFontFileLoader *ldr = NULL;
    BOOL ok = FALSE;
    if (SUCCEEDED(IDWriteFontFile_GetLoader(ff, &ldr)) && ldr) {
        IDWriteLocalFontFileLoader *loc = NULL;
        if (SUCCEEDED(IDWriteFontFileLoader_QueryInterface(ldr, &IID_IDWriteLocalFontFileLoader, (void **)&loc)) && loc) {
            const void *key = NULL;
            UINT32 key_sz = 0;
            if (SUCCEEDED(IDWriteFontFile_GetReferenceKey(ff, &key, &key_sz)) && key) {
                if (SUCCEEDED(IDWriteLocalFontFileLoader_GetFilePathFromKey(loc, key, key_sz, buf, cap)))
                    ok = TRUE;
            }
            IDWriteLocalFontFileLoader_Release(loc);
        }
        IDWriteFontFileLoader_Release(ldr);
    }
    IDWriteFontFile_Release(ff);
    return ok;
}

static void check_no_duplicate_faces(IDWriteFontCollection *coll, const WCHAR *name)
{
    UINT32 idx = 0;
    BOOL exists = FALSE;
    if (FAILED(IDWriteFontCollection_FindFamilyName(coll, name, &idx, &exists)) || !exists) return;
    IDWriteFontFamily *fam = NULL;
    if (FAILED(IDWriteFontCollection_GetFontFamily(coll, idx, &fam)) || !fam) return;
    UINT32 cnt = IDWriteFontFamily_GetFontCount(fam);
    CHECK(cnt > 0, "family %ls count=%u", name, cnt);
    struct { int w, st, sl; WCHAR fn[64]; } *seen = calloc(cnt ? cnt : 1, sizeof(*seen));
    UINT32 nseen = 0;
    int dups = 0;
    for (UINT32 i = 0; i < cnt && seen; i++) {
        IDWriteFont *f = NULL;
        if (FAILED(IDWriteFontFamily_GetFont(fam, i, &f)) || !f) continue;
        int w = (int)IDWriteFont_GetWeight(f);
        int st = (int)IDWriteFont_GetStretch(f);
        int sl = (int)IDWriteFont_GetStyle(f);
        WCHAR fn[64] = { 0 };
        IDWriteLocalizedStrings *ls = NULL;
        if (SUCCEEDED(IDWriteFont_GetFaceNames(f, &ls)) && ls) {
            if (IDWriteLocalizedStrings_GetCount(ls) > 0)
                IDWriteLocalizedStrings_GetString(ls, 0, fn, 64);
            IDWriteLocalizedStrings_Release(ls);
        }
        for (UINT32 j = 0; j < nseen; j++) {
            if (seen[j].w == w && seen[j].st == st && seen[j].sl == sl && _wcsicmp(seen[j].fn, fn) == 0)
                dups++;
        }
        seen[nseen].w = w; seen[nseen].st = st; seen[nseen].sl = sl;
        wcsncpy(seen[nseen].fn, fn, 63);
        nseen++;
        IDWriteFont_Release(f);
    }
    CHECK(dups == 0, "family %ls has %d duplicate faces out of %u", name, dups, cnt);
    free(seen);
    IDWriteFontFamily_Release(fam);
}

/* Minimal in-memory font loader for synthetic gasp-less vs explicit gasp=0 TTF tests */
typedef struct { IDWriteFontFileStream s; BYTE *p; UINT64 n; } MemFont;
static HRESULT STDMETHODCALLTYPE mf_qi(IDWriteFontFileStream *s, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileStream)) { *o = s; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE mf_ref(IDWriteFontFileStream *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE mf_read(IDWriteFontFileStream *s, const void **p, UINT64 off, UINT64 n, void **ctx)
{ MemFont *m = (MemFont *)s; if (off > m->n || n > m->n - off) return E_FAIL; *p = m->p + off; *ctx = NULL; return S_OK; }
static void STDMETHODCALLTYPE mf_rel(IDWriteFontFileStream *s, void *c) { (void)s; (void)c; }
static HRESULT STDMETHODCALLTYPE mf_size(IDWriteFontFileStream *s, UINT64 *n) { *n = ((MemFont *)s)->n; return S_OK; }
static HRESULT STDMETHODCALLTYPE mf_time(IDWriteFontFileStream *s, UINT64 *t) { (void)s; *t = 0; return S_OK; }
static IDWriteFontFileStreamVtbl mf_st_vtbl = { mf_qi, mf_ref, mf_ref, mf_read, mf_rel, mf_size, mf_time };

static HRESULT STDMETHODCALLTYPE ml_qi(IDWriteFontFileLoader *l, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileLoader)) { *o = l; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ml_ref(IDWriteFontFileLoader *l) { (void)l; return 1; }
static HRESULT STDMETHODCALLTYPE ml_create(IDWriteFontFileLoader *l, const void *k, UINT32 n, IDWriteFontFileStream **s)
{ (void)l; if (n != sizeof(MemFont *)) return E_INVALIDARG; *s = &(*(MemFont *const *)k)->s; return S_OK; }
static IDWriteFontFileLoaderVtbl mf_ld_vtbl = { ml_qi, ml_ref, ml_ref, ml_create };
static IDWriteFontFileLoader mf_loader = { &mf_ld_vtbl };

static void w16be(BYTE *p, UINT v) { p[0] = (BYTE)(v >> 8); p[1] = (BYTE)v; }
static void w32be(BYTE *p, UINT v) { w16be(p, v >> 16); w16be(p + 2, v); }
static UINT r16be(const BYTE *p) { return ((UINT)p[0] << 8) | p[1]; }
static UINT r32be(const BYTE *p) { return (r16be(p) << 16) | r16be(p + 2); }

typedef struct { char tag[4]; const BYTE *p; UINT n; } SfntTab;
static int cmp_sfnt_tab(const void *a, const void *b)
{ return memcmp(((const SfntTab *)a)->tag, ((const SfntTab *)b)->tag, 4); }

/* Copy an SFNT font stripping any existing "gasp" table, optionally adding a replacement "gasp" */
static BYTE *rebuild_font_gasp(const BYTE *src, UINT64 sz, const BYTE *gasp_data, UINT gasp_len, UINT *out_sz)
{
    if (sz < 12) return NULL;
    UINT ntabs = r16be(src + 4);
    if (12u + 16u * ntabs > sz || ntabs > 60) return NULL;
    SfntTab tabs[64];
    int n = 0;
    for (UINT i = 0; i < ntabs; i++) {
        const BYTE *rec = src + 12 + 16 * i;
        UINT off = r32be(rec + 8), len = r32be(rec + 12);
        if (!memcmp(rec, "gasp", 4) || (UINT64)off + len > sz) continue;
        memcpy(tabs[n].tag, rec, 4); tabs[n].p = src + off; tabs[n].n = len; n++;
    }
    if (gasp_data && gasp_len) {
        memcpy(tabs[n].tag, "gasp", 4); tabs[n].p = gasp_data; tabs[n].n = gasp_len; n++;
    }
    qsort(tabs, (size_t)n, sizeof(tabs[0]), cmp_sfnt_tab);
    UINT off = 12u + 16u * (UINT)n, total = off;
    for (int i = 0; i < n; i++) total += (tabs[i].n + 3u) & ~3u;
    BYTE *out = (BYTE *)calloc(1, total);
    if (!out) return NULL;
    memcpy(out, src, 4);
    w16be(out + 4, (UINT)n);
    for (int i = 0; i < n; i++) {
        BYTE *rec = out + 12 + 16 * i;
        memcpy(rec, tabs[i].tag, 4);
        w32be(rec + 8, off);
        w32be(rec + 12, tabs[i].n);
        memcpy(out + off, tabs[i].p, tabs[i].n);
        off += (tabs[i].n + 3u) & ~3u;
    }
    *out_sz = total;
    return out;
}

static IDWriteFontFace2 *create_mem_face2(IDWriteFactory3 *f3, MemFont *mf, BYTE *buf, UINT sz)
{
    mf->s.lpVtbl = &mf_st_vtbl; mf->p = buf; mf->n = sz;
    IDWriteFontFile *file = NULL;
    IDWriteFontFace *face = NULL;
    IDWriteFontFace2 *face2 = NULL;
    if (IDWriteFactory3_CreateCustomFontFileReference(f3, &mf, sizeof(mf), &mf_loader, &file) == S_OK && file) {
        if (IDWriteFactory3_CreateFontFace(f3, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, &file, 0,
                DWRITE_FONT_SIMULATIONS_NONE, &face) == S_OK && face) {
            IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace2, (void **)&face2);
            IDWriteFontFace_Release(face);
        }
        IDWriteFontFile_Release(file);
    }
    return face2;
}

static void test_gasp_grid_fit(IDWriteFactory3 *f3, IDWriteFontFace *base_face)
{
    UINT32 nf = 1;
    IDWriteFontFile *ff = NULL;
    if (FAILED(IDWriteFontFace_GetFiles(base_face, &nf, &ff)) || !ff) {
        CHECK(0, "GetFiles for gasp test");
        return;
    }
    IDWriteFontFileLoader *ldr = NULL;
    const void *key = NULL;
    UINT32 key_sz = 0;
    IDWriteFontFileStream *st = NULL;
    BYTE *src_copy = NULL;
    UINT64 fsz = 0;
    if (SUCCEEDED(IDWriteFontFile_GetLoader(ff, &ldr)) && ldr &&
        SUCCEEDED(IDWriteFontFile_GetReferenceKey(ff, &key, &key_sz)) && key &&
        SUCCEEDED(IDWriteFontFileLoader_CreateStreamFromKey(ldr, key, key_sz, &st)) && st &&
        SUCCEEDED(IDWriteFontFileStream_GetFileSize(st, &fsz)) && fsz > 12) {
        const void *frag = NULL;
        void *ctx = NULL;
        if (SUCCEEDED(IDWriteFontFileStream_ReadFileFragment(st, &frag, 0, fsz, &ctx)) && frag) {
            src_copy = (BYTE *)malloc((size_t)fsz);
            if (src_copy) memcpy(src_copy, frag, (size_t)fsz);
            IDWriteFontFileStream_ReleaseFileFragment(st, ctx);
        }
    }
    if (st) IDWriteFontFileStream_Release(st);
    if (ldr) IDWriteFontFileLoader_Release(ldr);
    IDWriteFontFile_Release(ff);

    CHECK(src_copy != NULL, "read base font bytes for gasp test");
    if (!src_copy) return;

    UINT no_gasp_sz = 0, zero_gasp_sz = 0;
    static const BYTE gasp_zero[8] = { 0x00, 0x01, 0x00, 0x01, 0xFF, 0xFF, 0x00, 0x00 };
    BYTE *no_gasp_buf = rebuild_font_gasp(src_copy, fsz, NULL, 0, &no_gasp_sz);
    BYTE *zero_gasp_buf = rebuild_font_gasp(src_copy, fsz, gasp_zero, sizeof(gasp_zero), &zero_gasp_sz);
    free(src_copy);

    CHECK(no_gasp_buf && zero_gasp_buf, "rebuild synthetic TTF variants");
    if (no_gasp_buf && zero_gasp_buf) {
        CHECK(IDWriteFactory3_RegisterFontFileLoader(f3, &mf_loader) == S_OK, "RegisterFontFileLoader");
        MemFont mf_none = { { 0 }, NULL, 0 }, mf_zero = { { 0 }, NULL, 0 };
        IDWriteFontFace2 *f_none = create_mem_face2(f3, &mf_none, no_gasp_buf, no_gasp_sz);
        IDWriteFontFace2 *f_zero = create_mem_face2(f3, &mf_zero, zero_gasp_buf, zero_gasp_sz);
        CHECK(f_none != NULL && f_zero != NULL, "create_mem_face2 no_gasp/zero_gasp");
        if (f_none) {
            DWRITE_RENDERING_MODE rm = DWRITE_RENDERING_MODE_DEFAULT;
            DWRITE_GRID_FIT_MODE gf = DWRITE_GRID_FIT_MODE_DEFAULT;
            CHECK(IDWriteFontFace2_GetRecommendedRenderingMode(f_none, 14.0f, 96.0f, 96.0f, NULL, FALSE,
                    DWRITE_OUTLINE_THRESHOLD_ANTIALIASED, DWRITE_MEASURING_MODE_NATURAL, NULL, &rm, &gf) == S_OK &&
                  gf == DWRITE_GRID_FIT_MODE_ENABLED,
                  "no-gasp font 14px must default to GRID_FIT_MODE_ENABLED (got mode=%d fit=%d)", rm, gf);
            /* Outline threshold still disables grid-fit */
            CHECK(IDWriteFontFace2_GetRecommendedRenderingMode(f_none, 120.0f, 96.0f, 96.0f, NULL, FALSE,
                    DWRITE_OUTLINE_THRESHOLD_ANTIALIASED, DWRITE_MEASURING_MODE_NATURAL, NULL, &rm, &gf) == S_OK &&
                  rm == DWRITE_RENDERING_MODE_OUTLINE && gf == DWRITE_GRID_FIT_MODE_DISABLED,
                  "no-gasp font 120px outline must disable grid-fit (got mode=%d fit=%d)", rm, gf);
            IDWriteFontFace2_Release(f_none);
        }
        if (f_zero) {
            DWRITE_RENDERING_MODE rm = DWRITE_RENDERING_MODE_DEFAULT;
            DWRITE_GRID_FIT_MODE gf = DWRITE_GRID_FIT_MODE_DEFAULT;
            CHECK(IDWriteFontFace2_GetRecommendedRenderingMode(f_zero, 14.0f, 96.0f, 96.0f, NULL, FALSE,
                    DWRITE_OUTLINE_THRESHOLD_ANTIALIASED, DWRITE_MEASURING_MODE_NATURAL, NULL, &rm, &gf) == S_OK &&
                  gf == DWRITE_GRID_FIT_MODE_DISABLED,
                  "explicit gasp=0 font 14px must stay GRID_FIT_MODE_DISABLED (got mode=%d fit=%d)", rm, gf);
            IDWriteFontFace2_Release(f_zero);
        }
        IDWriteFactory3_UnregisterFontFileLoader(f3, &mf_loader);
    }
    free(no_gasp_buf);
    free(zero_gasp_buf);
}

int main(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibrary dwrite.dll");
    if (!dw) return 1;
    typedef HRESULT (WINAPI *pCreate)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    pCreate create_fn = (pCreate)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(create_fn != NULL, "GetProcAddress DWriteCreateFactory");
    if (!create_fn) return 1;

    IDWriteFactory3 *f3 = NULL;
    CHECK(create_fn(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (IUnknown **)&f3) == S_OK && f3,
          "DWriteCreateFactory(IDWriteFactory3)");
    if (!f3) return 1;

    IDWriteFactory *f0 = NULL;
    CHECK(IDWriteFactory3_QueryInterface(f3, &IID_IDWriteFactory, (void **)&f0) == S_OK && f0, "QI IDWriteFactory");

    IDWriteFontCollection *coll = NULL;
    CHECK(f0 && IDWriteFactory_GetSystemFontCollection(f0, &coll, FALSE) == S_OK && coll, "GetSystemFontCollection");
    if (!coll) return 1;

    /* 1. Verify Windows font aliases exist and have no duplicate bundled/host faces */
    UINT32 n_segoe = 0, n_arial = 0, n_tnr = 0, n_segoe_var = 0, n_mss = 0;
    IDWriteFontFace *segoe_face = get_family_face(coll, L"Segoe UI", &n_segoe);
    IDWriteFontFace *arial_face = get_family_face(coll, L"Arial", &n_arial);
    IDWriteFontFace *tnr_face = get_family_face(coll, L"Times New Roman", &n_tnr);
    IDWriteFontFace *segoe_var_face = get_family_face(coll, L"Segoe UI Variable", &n_segoe_var);
    IDWriteFontFace *mss_face = get_family_face(coll, L"Microsoft Sans Serif", &n_mss);
    CHECK(segoe_face != NULL && n_segoe > 0, "Segoe UI missing");
    CHECK(arial_face != NULL && n_arial > 0, "Arial missing");
    CHECK(tnr_face != NULL && n_tnr > 0, "Times New Roman missing");
    CHECK(segoe_var_face != NULL && n_segoe_var > 0, "Segoe UI Variable missing");
    CHECK(mss_face != NULL && n_mss > 0, "Microsoft Sans Serif missing");

    check_no_duplicate_faces(coll, L"Arial");
    check_no_duplicate_faces(coll, L"Times New Roman");
    check_no_duplicate_faces(coll, L"Liberation Sans");
    check_no_duplicate_faces(coll, L"Liberation Serif");
    check_no_duplicate_faces(coll, L"Segoe UI");

    /* If Carlito is installed (and neither native Segoe UI nor Selawik is), Segoe UI must resolve to Carlito */
    if (segoe_face) {
        UINT32 ci = 0, si = 0;
        BOOL has_carlito = FALSE, has_selawik = FALSE;
        IDWriteFontCollection_FindFamilyName(coll, L"Carlito", &ci, &has_carlito);
        IDWriteFontCollection_FindFamilyName(coll, L"Selawik", &si, &has_selawik);
        if (has_carlito && !has_selawik) {
            WCHAR p_segoe[512], p_carlito[512];
            IDWriteFontFace *carlito_face = get_family_face(coll, L"Carlito", NULL);
            if (carlito_face && get_face_file_path(segoe_face, p_segoe, 512) &&
                get_face_file_path(carlito_face, p_carlito, 512)) {
                /* Only assert when Segoe UI is not a native Windows segoeui.ttf */
                if (!wcsstr(p_segoe, L"segoe") && !wcsstr(p_segoe, L"Segoe")) {
                    CHECK(_wcsicmp(p_segoe, p_carlito) == 0,
                          "Segoe UI resolved to %ls instead of Carlito (%ls)", p_segoe, p_carlito);
                }
            }
            if (carlito_face) IDWriteFontFace_Release(carlito_face);
        }
    }

    IDWriteFontFace *face = arial_face ? arial_face : segoe_face;
    CHECK(face != NULL, "need font face for raster tests");
    if (face) {
        static const UINT32 cps[5] = { 'A', 'M', 'V', 'W', 'w' };
        UINT16 gids[5] = { 0 };
        CHECK(IDWriteFontFace_GetGlyphIndices(face, cps, 5, gids) == S_OK, "GetGlyphIndices");
        DWRITE_GLYPH_RUN run = { face, 16.0f, 5, gids, NULL, NULL, FALSE, 0 };

        /* 2. DWRITE_TEXTURE_CLEARTYPE_3x1 produces real non-identical RGB subpixel values */
        IDWriteGlyphRunAnalysis *a_ct = NULL;
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f3, &run, NULL, DWRITE_RENDERING_MODE1_NATURAL,
                DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_ENABLED,
                DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE, 4.0f, 20.0f, &a_ct) == S_OK && a_ct,
              "CreateGlyphRunAnalysis CLEARTYPE");
        if (a_ct) {
            RECT r = { 0 };
            CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a_ct, DWRITE_TEXTURE_CLEARTYPE_3x1, &r) == S_OK &&
                  r.right > r.left && r.bottom > r.top,
                  "CLEARTYPE bounds %ld,%ld-%ld,%ld", r.left, r.top, r.right, r.bottom);
            UINT32 w = (UINT32)(r.right - r.left), h = (UINT32)(r.bottom - r.top);
            UINT32 sz = w * h * 3;
            BYTE *buf = (BYTE *)calloc(1, sz ? sz : 1);
            CHECK(buf && IDWriteGlyphRunAnalysis_CreateAlphaTexture(a_ct, DWRITE_TEXTURE_CLEARTYPE_3x1, &r, buf, sz) == S_OK,
                  "CreateAlphaTexture CLEARTYPE");
            UINT32 nonzero = 0, subpixel_diff = 0;
            for (UINT32 i = 0; i < w * h; i++) {
                BYTE R = buf[i * 3 + 0], G = buf[i * 3 + 1], B = buf[i * 3 + 2];
                if (R || G || B) nonzero++;
                if (R != G || G != B) subpixel_diff++;
            }
            CHECK(nonzero > 20, "CLEARTYPE nonzero=%u", nonzero);
            CHECK(subpixel_diff > 10, "CLEARTYPE must produce distinct RGB subpixels (got diff=%u / nonzero=%u)",
                  subpixel_diff, nonzero);
            free(buf);
            IDWriteGlyphRunAnalysis_Release(a_ct);
        }

        /* 2b. IDWriteFactory (v0) CreateGlyphRunAnalysis also produces real RGB subpixels */
        if (f0) {
            IDWriteGlyphRunAnalysis *a_v0 = NULL;
            CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f0, &run, 1.0f, NULL, DWRITE_RENDERING_MODE_NATURAL,
                    DWRITE_MEASURING_MODE_NATURAL, 4.0f, 20.0f, &a_v0) == S_OK && a_v0,
                  "Factory0 CreateGlyphRunAnalysis");
            if (a_v0) {
                RECT r = { 0 };
                CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a_v0, DWRITE_TEXTURE_CLEARTYPE_3x1, &r) == S_OK &&
                      r.right > r.left && r.bottom > r.top, "v0 bounds");
                UINT32 w = (UINT32)(r.right - r.left), h = (UINT32)(r.bottom - r.top), sz = w * h * 3;
                BYTE *buf = (BYTE *)calloc(1, sz ? sz : 1);
                CHECK(buf && IDWriteGlyphRunAnalysis_CreateAlphaTexture(a_v0, DWRITE_TEXTURE_CLEARTYPE_3x1, &r, buf, sz) == S_OK,
                      "v0 CreateAlphaTexture");
                UINT32 diff = 0;
                for (UINT32 i = 0; i < w * h; i++)
                    if (buf[i * 3] != buf[i * 3 + 1] || buf[i * 3 + 1] != buf[i * 3 + 2]) diff++;
                CHECK(diff > 10, "v0 CLEARTYPE RGB diff=%u", diff);
                free(buf);
                IDWriteGlyphRunAnalysis_Release(a_v0);
            }
        }

        /* 3. DWRITE_GRID_FIT_MODE_ENABLED vs DWRITE_GRID_FIT_MODE_DISABLED honors hinting */
        static const UINT32 h_cps[5] = { 'H', 'e', 'g', 'M', '0' };
        UINT16 h_gids[5] = { 0 };
        CHECK(IDWriteFontFace_GetGlyphIndices(face, h_cps, 5, h_gids) == S_OK, "GetGlyphIndices hint");
        DWRITE_GLYPH_RUN hrun = { face, 13.0f, 5, h_gids, NULL, NULL, FALSE, 0 };
        IDWriteGlyphRunAnalysis *a_on = NULL, *a_off = NULL;
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f3, &hrun, NULL, DWRITE_RENDERING_MODE1_NATURAL,
                DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_ENABLED,
                DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE, 2.0f, 16.0f, &a_on) == S_OK && a_on, "grid_fit ENABLED");
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f3, &hrun, NULL, DWRITE_RENDERING_MODE1_NATURAL,
                DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DISABLED,
                DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE, 2.0f, 16.0f, &a_off) == S_OK && a_off, "grid_fit DISABLED");
        if (a_on && a_off) {
            RECT r_on = { 0 }, r_off = { 0 };
            CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a_on, DWRITE_TEXTURE_CLEARTYPE_3x1, &r_on) == S_OK, "r_on");
            CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a_off, DWRITE_TEXTURE_CLEARTYPE_3x1, &r_off) == S_OK, "r_off");
            CHECK(r_on.right > r_on.left && r_on.bottom > r_on.top, "r_on non-empty");
            CHECK(r_off.right > r_off.left && r_off.bottom > r_off.top, "r_off non-empty");
            RECT u = {
                r_on.left < r_off.left ? r_on.left : r_off.left,
                r_on.top < r_off.top ? r_on.top : r_off.top,
                r_on.right > r_off.right ? r_on.right : r_off.right,
                r_on.bottom > r_off.bottom ? r_on.bottom : r_off.bottom
            };
            UINT32 uw = (UINT32)(u.right - u.left), uh = (UINT32)(u.bottom - u.top), usz = uw * uh * 3;
            BYTE *b_on = (BYTE *)calloc(1, usz ? usz : 1);
            BYTE *b_off = (BYTE *)calloc(1, usz ? usz : 1);
            CHECK(b_on && b_off &&
                  IDWriteGlyphRunAnalysis_CreateAlphaTexture(a_on, DWRITE_TEXTURE_CLEARTYPE_3x1, &u, b_on, usz) == S_OK &&
                  IDWriteGlyphRunAnalysis_CreateAlphaTexture(a_off, DWRITE_TEXTURE_CLEARTYPE_3x1, &u, b_off, usz) == S_OK,
                  "grid_fit CreateAlphaTexture");
            int differed = (memcmp(&r_on, &r_off, sizeof(RECT)) != 0) || (memcmp(b_on, b_off, usz) != 0);
            CHECK(differed, "grid_fit ENABLED and DISABLED produced identical bitmaps");
            free(b_on);
            free(b_off);
        }
        if (a_on) IDWriteGlyphRunAnalysis_Release(a_on);
        if (a_off) IDWriteGlyphRunAnalysis_Release(a_off);

        /* 3b. HiDPI transform matrix with Factory3 (ppd=1.0, m11=m22=1.5) */
        DWRITE_MATRIX hidpi = { 1.5f, 0.0f, 0.0f, 1.5f, 0.0f, 0.0f };
        IDWriteGlyphRunAnalysis *a_hi = NULL;
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f3, &run, &hidpi, DWRITE_RENDERING_MODE1_NATURAL,
                DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_ENABLED,
                DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE, 4.0f, 20.0f, &a_hi) == S_OK && a_hi, "HiDPI analysis");
        if (a_hi) {
            RECT r = { 0 };
            CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a_hi, DWRITE_TEXTURE_CLEARTYPE_3x1, &r) == S_OK &&
                  r.right > r.left && r.bottom > r.top, "HiDPI bounds");
            UINT32 w = (UINT32)(r.right - r.left), h = (UINT32)(r.bottom - r.top), sz = w * h * 3;
            BYTE *buf = (BYTE *)calloc(1, sz ? sz : 1);
            CHECK(buf && IDWriteGlyphRunAnalysis_CreateAlphaTexture(a_hi, DWRITE_TEXTURE_CLEARTYPE_3x1, &r, buf, sz) == S_OK,
                  "HiDPI CreateAlphaTexture");
            UINT32 diff = 0;
            for (UINT32 i = 0; i < w * h; i++)
                if (buf[i * 3] != buf[i * 3 + 1] || buf[i * 3 + 1] != buf[i * 3 + 2]) diff++;
            CHECK(diff > 10, "HiDPI CLEARTYPE RGB diff=%u", diff);
            free(buf);
            IDWriteGlyphRunAnalysis_Release(a_hi);
        }

        /* 4. DWRITE_TEXTURE_ALIASED_1x1 (aliased + grayscale) returns valid 1-channel coverage */
        IDWriteGlyphRunAnalysis *a_al = NULL, *a_gr = NULL;
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f3, &run, NULL, DWRITE_RENDERING_MODE1_ALIASED,
                DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_ENABLED,
                DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE, 4.0f, 20.0f, &a_al) == S_OK && a_al, "ALIASED");
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f3, &run, NULL, DWRITE_RENDERING_MODE1_NATURAL,
                DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_ENABLED,
                DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 4.0f, 20.0f, &a_gr) == S_OK && a_gr, "GRAYSCALE");
        if (a_al) {
            RECT r = { 0 };
            CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a_al, DWRITE_TEXTURE_ALIASED_1x1, &r) == S_OK &&
                  r.right > r.left && r.bottom > r.top, "ALIASED bounds");
            UINT32 w = (UINT32)(r.right - r.left), h = (UINT32)(r.bottom - r.top), sz = w * h;
            BYTE *buf = (BYTE *)calloc(1, sz ? sz : 1);
            CHECK(buf && IDWriteGlyphRunAnalysis_CreateAlphaTexture(a_al, DWRITE_TEXTURE_ALIASED_1x1, &r, buf, sz) == S_OK,
                  "ALIASED CreateAlphaTexture");
            UINT32 ones = 0, bad = 0;
            for (UINT32 i = 0; i < sz; i++) {
                if (buf[i] == 255) ones++;
                else if (buf[i] != 0) bad++;
            }
            CHECK(ones > 20 && bad == 0, "ALIASED binary coverage ones=%u bad=%u", ones, bad);
            CHECK(IDWriteGlyphRunAnalysis_CreateAlphaTexture(a_al, DWRITE_TEXTURE_CLEARTYPE_3x1, &r, buf, sz) ==
                  DWRITE_E_UNSUPPORTEDOPERATION, "ALIASED rejects CLEARTYPE_3x1");
            free(buf);
            IDWriteGlyphRunAnalysis_Release(a_al);
        }
        if (a_gr) {
            RECT r = { 0 };
            CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a_gr, DWRITE_TEXTURE_ALIASED_1x1, &r) == S_OK &&
                  r.right > r.left && r.bottom > r.top, "GRAYSCALE bounds");
            UINT32 w = (UINT32)(r.right - r.left), h = (UINT32)(r.bottom - r.top), sz = w * h;
            BYTE *buf = (BYTE *)calloc(1, sz ? sz : 1);
            CHECK(buf && IDWriteGlyphRunAnalysis_CreateAlphaTexture(a_gr, DWRITE_TEXTURE_ALIASED_1x1, &r, buf, sz) == S_OK,
                  "GRAYSCALE CreateAlphaTexture");
            UINT32 mid = 0, nz = 0;
            for (UINT32 i = 0; i < sz; i++) {
                if (buf[i]) nz++;
                if (buf[i] > 0 && buf[i] < 255) mid++;
            }
            CHECK(nz > 20 && mid > 5, "GRAYSCALE coverage nz=%u mid=%u", nz, mid);
            free(buf);
            IDWriteGlyphRunAnalysis_Release(a_gr);
        }

        /* 5. BitmapRenderTarget::DrawGlyphRun composites real ClearType 3-channel RGB cleanly */
        IDWriteGdiInterop *gdi = NULL;
        IDWriteBitmapRenderTarget *brt = NULL;
        IDWriteRenderingParams *rp = NULL;
        if (SUCCEEDED(IDWriteFactory3_GetGdiInterop(f3, &gdi)) && gdi &&
            SUCCEEDED(IDWriteGdiInterop_CreateBitmapRenderTarget(gdi, NULL, 96, 32, &brt)) && brt &&
            SUCCEEDED(IDWriteFactory3_CreateRenderingParams(f3, &rp)) && rp) {
            RECT bb = { 0 };
            CHECK(IDWriteBitmapRenderTarget_DrawGlyphRun(brt, 4.0f, 22.0f, DWRITE_MEASURING_MODE_NATURAL,
                    &run, rp, RGB(255, 255, 255), &bb) == S_OK && bb.right > bb.left, "BitmapRT DrawGlyphRun");
            IDWriteBitmapRenderTarget2 *brt2 = NULL;
            if (SUCCEEDED(IDWriteBitmapRenderTarget_QueryInterface(brt, &IID_IDWriteBitmapRenderTarget2, (void **)&brt2)) && brt2) {
                DWRITE_BITMAP_DATA_BGRA32 bd;
                memset(&bd, 0, sizeof(bd));
                if (SUCCEEDED(IDWriteBitmapRenderTarget2_GetBitmapData(brt2, &bd)) && bd.pixels) {
                    UINT32 nz = 0, rgb_diff = 0;
                    for (UINT32 i = 0; i < bd.width * bd.height; i++) {
                        UINT32 px = bd.pixels[i];
                        BYTE b = (BYTE)(px & 0xFF), g = (BYTE)((px >> 8) & 0xFF), rr = (BYTE)((px >> 16) & 0xFF);
                        if (rr || g || b) nz++;
                        if (rr != g || g != b) rgb_diff++;
                    }
                    CHECK(nz > 20 && rgb_diff > 10, "BitmapRT ClearType nz=%u rgb_diff=%u", nz, rgb_diff);
                }
                IDWriteBitmapRenderTarget2_Release(brt2);
            }
        }
        if (rp) IDWriteRenderingParams_Release(rp);
        if (brt) IDWriteBitmapRenderTarget_Release(brt);
        if (gdi) IDWriteGdiInterop_Release(gdi);

        /* 6. 14px 'H' vertical stem in NATURAL_SYMMETRIC + CLEARTYPE:
         *    pins FT_LCD_FILTER_LIGHT 3-tap filter (zero 5-tap outer spill, peak RGB == 255,
         *    balanced RGB color fringing vs custom narrow weights) */
        UINT32 cpH = 'H';
        UINT16 gidH = 0;
        CHECK(IDWriteFontFace_GetGlyphIndices(face, &cpH, 1, &gidH) == S_OK && gidH != 0, "GetGlyphIndices 'H'");
        DWRITE_GLYPH_RUN runH = { face, 14.0f, 1, &gidH, NULL, NULL, FALSE, 0 };
        IDWriteGlyphRunAnalysis *a_h0 = NULL, *a_h5 = NULL;
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f3, &runH, NULL, DWRITE_RENDERING_MODE1_NATURAL_SYMMETRIC,
                DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_ENABLED,
                DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE, 4.0f, 20.0f, &a_h0) == S_OK && a_h0,
              "14px 'H' NATURAL_SYMMETRIC dy=0.0");
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f3, &runH, NULL, DWRITE_RENDERING_MODE1_NATURAL_SYMMETRIC,
                DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_ENABLED,
                DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE, 4.0f, 20.5f, &a_h5) == S_OK && a_h5,
              "14px 'H' NATURAL_SYMMETRIC dy=0.5");
        if (a_h0 && a_h5) {
            RECT r0 = { 0 }, r5 = { 0 };
            CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a_h0, DWRITE_TEXTURE_CLEARTYPE_3x1, &r0) == S_OK &&
                  r0.right > r0.left && r0.bottom > r0.top, "H dy=0.0 bounds");
            CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a_h5, DWRITE_TEXTURE_CLEARTYPE_3x1, &r5) == S_OK &&
                  r5.right > r5.left && r5.bottom > r5.top, "H dy=0.5 bounds");
            UINT32 w0 = (UINT32)(r0.right - r0.left), h0 = (UINT32)(r0.bottom - r0.top), sz0 = w0 * h0 * 3;
            UINT32 w5 = (UINT32)(r5.right - r5.left), h5 = (UINT32)(r5.bottom - r5.top), sz5 = w5 * h5 * 3;
            BYTE *b0 = (BYTE *)calloc(1, sz0 ? sz0 : 1);
            BYTE *b5 = (BYTE *)calloc(1, sz5 ? sz5 : 1);
            CHECK(b0 && b5 &&
                  IDWriteGlyphRunAnalysis_CreateAlphaTexture(a_h0, DWRITE_TEXTURE_CLEARTYPE_3x1, &r0, b0, sz0) == S_OK &&
                  IDWriteGlyphRunAnalysis_CreateAlphaTexture(a_h5, DWRITE_TEXTURE_CLEARTYPE_3x1, &r5, b5, sz5) == S_OK,
                  "H CreateAlphaTexture");
            if (b0 && b5 && h0 >= 3 && w0 >= 4) {
                BYTE stem_max = 0;
                UINT32 peak_a8 = 0;
                for (UINT32 y = 0; y < 2 && y < h0; y++) {
                    for (UINT32 x = 0; x < w0; x++) {
                        BYTE R = b0[(y * w0 + x) * 3 + 0];
                        BYTE G = b0[(y * w0 + x) * 3 + 1];
                        BYTE B = b0[(y * w0 + x) * 3 + 2];
                        if (R > stem_max) stem_max = R;
                        if (G > stem_max) stem_max = G;
                        if (B > stem_max) stem_max = B;
                        if (y == 0) {
                            UINT32 a8 = ((UINT32)R + (UINT32)G + (UINT32)B) / 3u;
                            if (a8 > peak_a8) peak_a8 = a8;
                        }
                    }
                }
                UINT32 aL = ((UINT32)b0[0] + b0[1] + b0[2]) / 3u;
                UINT32 aR = ((UINT32)b0[(w0 - 1) * 3] + b0[(w0 - 1) * 3 + 1] + b0[(w0 - 1) * 3 + 2]) / 3u;
                UINT32 outer_a8 = aL < aR ? aL : aR;
                CHECK(stem_max == 255, "14px 'H' vertical stem peak RGB=%u (expected 255)", (unsigned)stem_max);
                CHECK(peak_a8 >= 195 && peak_a8 > outer_a8 * 10u,
                      "14px 'H' RGBToA8 stem peak=%u outer_halo=%u (expected crisp >=195 and >10x halo)",
                      peak_a8, outer_a8);
                /* 7. Vertical snapping: dy=0.0 vs dy=0.5 with GRID_FIT_MODE_ENABLED shifts by +1 whole pixel
                 *    with byte-identical bitmap (no crossbar 50/50 row split) */
                CHECK(w0 == w5 && h0 == h5 && r5.top == r0.top + 1 && r5.bottom == r0.bottom + 1,
                      "NATURAL_SYMMETRIC snap_y bounds r0=%ld,%ld-%ld,%ld r5=%ld,%ld-%ld,%ld",
                      r0.left, r0.top, r0.right, r0.bottom, r5.left, r5.top, r5.right, r5.bottom);
                CHECK(sz0 == sz5 && memcmp(b0, b5, sz0) == 0,
                      "NATURAL_SYMMETRIC GRID_FIT_MODE_ENABLED dy=0.0 vs 0.5 bitmap must match");
            }
            free(b0);
            free(b5);
        }
        if (a_h0) IDWriteGlyphRunAnalysis_Release(a_h0);
        if (a_h5) IDWriteGlyphRunAnalysis_Release(a_h5);

        /* 6b. Sweep 6 subpixel x-offsets on 14px 'H' to pin FT_LCD_FILTER_LIGHT 3-tap filter's
         *     1-subpixel boundary halo: ~77-85 (rejects 5-tap DEFAULT <=15, narrow {0,48,160,48,0} <=50, NONE >=200) */
        UINT32 max_pure_halo = 0;
        for (int k = 0; k < 6; k++) {
            IDWriteGlyphRunAnalysis *ak = NULL;
            if (IDWriteFactory3_CreateGlyphRunAnalysis(f3, &runH, NULL, DWRITE_RENDERING_MODE1_NATURAL_SYMMETRIC,
                    DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_ENABLED,
                    DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE, 4.0f + (FLOAT)k / 6.0f, 20.0f, &ak) == S_OK && ak) {
                RECT rk = { 0 };
                if (IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(ak, DWRITE_TEXTURE_CLEARTYPE_3x1, &rk) == S_OK &&
                    rk.right > rk.left && rk.bottom > rk.top) {
                    UINT32 wk = (UINT32)(rk.right - rk.left), hk = (UINT32)(rk.bottom - rk.top), szk = wk * hk * 3;
                    BYTE *bk = (BYTE *)calloc(1, szk ? szk : 1);
                    if (bk && IDWriteGlyphRunAnalysis_CreateAlphaTexture(ak, DWRITE_TEXTURE_CLEARTYPE_3x1, &rk, bk, szk) == S_OK) {
                        for (UINT32 x = 0; x < wk; x++) {
                            BYTE R = bk[x * 3 + 0], G = bk[x * 3 + 1], B = bk[x * 3 + 2];
                            if (R > 0 && G == 0 && B == 0 && R > max_pure_halo) max_pure_halo = R;
                            if (R == 0 && G == 0 && B > 0 && B > max_pure_halo) max_pure_halo = B;
                        }
                    }
                    free(bk);
                }
                IDWriteGlyphRunAnalysis_Release(ak);
            }
        }
        CHECK(max_pure_halo >= 65 && max_pure_halo <= 100,
              "14px 'H' 1-subpixel boundary halo=%u (expected 65..100 for FT_LCD_FILTER_LIGHT; "
              "DEFAULT<=15, narrow<=50, NONE>=200)", max_pure_halo);

        /* 7b. GRID_FIT_MODE_DISABLED preserves fractional dy (distinct subpixel-shifted rows) */
        IDWriteGlyphRunAnalysis *d_h0 = NULL, *d_h5 = NULL;
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f3, &runH, NULL, DWRITE_RENDERING_MODE1_NATURAL_SYMMETRIC,
                DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DISABLED,
                DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE, 4.0f, 20.0f, &d_h0) == S_OK && d_h0,
              "14px 'H' GRID_FIT_MODE_DISABLED dy=0.0");
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f3, &runH, NULL, DWRITE_RENDERING_MODE1_NATURAL_SYMMETRIC,
                DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DISABLED,
                DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE, 4.0f, 20.5f, &d_h5) == S_OK && d_h5,
              "14px 'H' GRID_FIT_MODE_DISABLED dy=0.5");
        if (d_h0 && d_h5) {
            RECT r0 = { 0 }, r5 = { 0 };
            CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(d_h0, DWRITE_TEXTURE_CLEARTYPE_3x1, &r0) == S_OK &&
                  IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(d_h5, DWRITE_TEXTURE_CLEARTYPE_3x1, &r5) == S_OK,
                  "H disabled bounds");
            UINT32 w0 = (UINT32)(r0.right - r0.left), h0 = (UINT32)(r0.bottom - r0.top), sz0 = w0 * h0 * 3;
            UINT32 w5 = (UINT32)(r5.right - r5.left), h5 = (UINT32)(r5.bottom - r5.top), sz5 = w5 * h5 * 3;
            BYTE *b0 = (BYTE *)calloc(1, sz0 ? sz0 : 1);
            BYTE *b5 = (BYTE *)calloc(1, sz5 ? sz5 : 1);
            CHECK(b0 && b5 &&
                  IDWriteGlyphRunAnalysis_CreateAlphaTexture(d_h0, DWRITE_TEXTURE_CLEARTYPE_3x1, &r0, b0, sz0) == S_OK &&
                  IDWriteGlyphRunAnalysis_CreateAlphaTexture(d_h5, DWRITE_TEXTURE_CLEARTYPE_3x1, &r5, b5, sz5) == S_OK,
                  "H disabled CreateAlphaTexture");
            int diff = (w0 != w5) || (h0 != h5) || (sz0 == sz5 && memcmp(b0, b5, sz0) != 0);
            CHECK(diff, "GRID_FIT_MODE_DISABLED dy=0.0 vs 0.5 must produce distinct subpixel-shifted rows");
            free(b0);
            free(b5);
        }
        if (d_h0) IDWriteGlyphRunAnalysis_Release(d_h0);
        if (d_h5) IDWriteGlyphRunAnalysis_Release(d_h5);

        /* 8. Synthetic in-memory TTF with NO gasp table -> DWRITE_GRID_FIT_MODE_ENABLED,
         *    while explicit gasp=0 -> DWRITE_GRID_FIT_MODE_DISABLED */
        test_gasp_grid_fit(f3, face);

        /* 9. CreateRenderingParams delegates to CreateMonitorRenderingParams(primary)
         *    (Fontconfig FLAT grayscale default when FC_RGBA unset + HKCU Avalon.Graphics\DISPLAY1 overrides) */
        {
            static const WCHAR kAvalon[] = L"SOFTWARE\\Microsoft\\Avalon.Graphics\\DISPLAY1";
            HKEY hk = NULL;
            LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, kAvalon, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
            CHECK(rc == ERROR_SUCCESS && hk, "RegCreateKeyExW Avalon.Graphics\\DISPLAY1 rc=%ld", rc);
            if (hk) {
                RegDeleteValueW(hk, L"PixelStructure");
                RegDeleteValueW(hk, L"GammaLevel");
                RegDeleteValueW(hk, L"EnhancedContrastLevel");
                RegDeleteValueW(hk, L"GrayscaleEnhancedContrastLevel");
                RegDeleteValueW(hk, L"ClearTypeLevel");
            }

            IDWriteRenderingParams *rp0 = NULL;
            IDWriteRenderingParams2 *rp2 = NULL;
            IDWriteRenderingParams *mrp = NULL;
            HMONITOR mon = MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
            int default_geo = DWRITE_PIXEL_GEOMETRY_FLAT;
            CHECK(IDWriteFactory3_CreateMonitorRenderingParams(f3, NULL, NULL) == E_INVALIDARG,
                  "CreateMonitorRenderingParams NULL out");
            CHECK(IDWriteFactory3_CreateMonitorRenderingParams(f3, mon, &mrp) == S_OK && mrp,
                  "CreateMonitorRenderingParams default");
            CHECK(IDWriteFactory3_CreateRenderingParams(f3, &rp0) == S_OK && rp0, "CreateRenderingParams");
            if (mrp && rp0) {
                default_geo = (int)IDWriteRenderingParams_GetPixelGeometry(mrp);
                FLOAT ct = IDWriteRenderingParams_GetClearTypeLevel(mrp);
                FLOAT g = IDWriteRenderingParams_GetGamma(mrp);
                FLOAT c = IDWriteRenderingParams_GetEnhancedContrast(mrp);
                int ok_flat = (default_geo == DWRITE_PIXEL_GEOMETRY_FLAT && ct == 0.0f && g == 1.2f && c == 0.2f);
                int ok_subpx = ((default_geo == DWRITE_PIXEL_GEOMETRY_RGB || default_geo == DWRITE_PIXEL_GEOMETRY_BGR) &&
                                ct == 1.0f && g == 1.8f && c == 0.5f);
                CHECK(ok_flat || ok_subpx,
                      "CreateMonitorRenderingParams host Fontconfig default geo=%d ct=%.2f g=%.2f c=%.2f",
                      default_geo, ct, g, c);
                CHECK((int)IDWriteRenderingParams_GetPixelGeometry(rp0) == default_geo &&
                      IDWriteRenderingParams_GetClearTypeLevel(rp0) == ct &&
                      IDWriteRenderingParams_GetGamma(rp0) == g &&
                      IDWriteRenderingParams_GetEnhancedContrast(rp0) == c &&
                      IDWriteRenderingParams_GetRenderingMode(rp0) == DWRITE_RENDERING_MODE_DEFAULT,
                      "CreateRenderingParams matches primary monitor g=%.2f c=%.2f ct=%.2f geo=%d mode=%d",
                      IDWriteRenderingParams_GetGamma(rp0), IDWriteRenderingParams_GetEnhancedContrast(rp0),
                      IDWriteRenderingParams_GetClearTypeLevel(rp0), IDWriteRenderingParams_GetPixelGeometry(rp0),
                      IDWriteRenderingParams_GetRenderingMode(rp0));
                CHECK(IDWriteRenderingParams_QueryInterface(rp0, &IID_IDWriteRenderingParams2, (void **)&rp2) == S_OK && rp2,
                      "CreateRenderingParams QI v2");
                if (rp2) {
                    CHECK(IDWriteRenderingParams2_GetGrayscaleEnhancedContrast(rp2) == 1.0f &&
                          IDWriteRenderingParams2_GetGridFitMode(rp2) == DWRITE_GRID_FIT_MODE_DEFAULT,
                          "CreateRenderingParams v2 gc=%.2f gf=%d",
                          IDWriteRenderingParams2_GetGrayscaleEnhancedContrast(rp2),
                          IDWriteRenderingParams2_GetGridFitMode(rp2));
                    IDWriteRenderingParams2_Release(rp2);
                }
            }
            if (rp0) { IDWriteRenderingParams_Release(rp0); rp0 = NULL; }
            if (mrp) { IDWriteRenderingParams_Release(mrp); mrp = NULL; }

            if (hk) {
                /* Partial PixelStructure-only override derives matching ClearType/gamma/contrast defaults */
                DWORD v_ps = 1;
                RegSetValueExW(hk, L"PixelStructure", 0, REG_DWORD, (const BYTE *)&v_ps, sizeof(v_ps));
                if (IDWriteFactory3_CreateMonitorRenderingParams(f3, mon, &mrp) == S_OK && mrp) {
                    CHECK(IDWriteRenderingParams_GetPixelGeometry(mrp) == DWRITE_PIXEL_GEOMETRY_RGB &&
                          IDWriteRenderingParams_GetClearTypeLevel(mrp) == 1.0f &&
                          IDWriteRenderingParams_GetGamma(mrp) == 1.8f &&
                          IDWriteRenderingParams_GetEnhancedContrast(mrp) == 0.5f,
                          "MonitorParams partial PixelStructure=1 geo=%d ct=%.2f g=%.2f c=%.2f",
                          IDWriteRenderingParams_GetPixelGeometry(mrp), IDWriteRenderingParams_GetClearTypeLevel(mrp),
                          IDWriteRenderingParams_GetGamma(mrp), IDWriteRenderingParams_GetEnhancedContrast(mrp));
                    IDWriteRenderingParams_Release(mrp);
                    mrp = NULL;
                }
                v_ps = 0;
                RegSetValueExW(hk, L"PixelStructure", 0, REG_DWORD, (const BYTE *)&v_ps, sizeof(v_ps));
                if (IDWriteFactory3_CreateMonitorRenderingParams(f3, mon, &mrp) == S_OK && mrp) {
                    CHECK(IDWriteRenderingParams_GetPixelGeometry(mrp) == DWRITE_PIXEL_GEOMETRY_FLAT &&
                          IDWriteRenderingParams_GetClearTypeLevel(mrp) == 0.0f &&
                          IDWriteRenderingParams_GetGamma(mrp) == 1.2f &&
                          IDWriteRenderingParams_GetEnhancedContrast(mrp) == 0.2f,
                          "MonitorParams partial PixelStructure=0 geo=%d ct=%.2f g=%.2f c=%.2f",
                          IDWriteRenderingParams_GetPixelGeometry(mrp), IDWriteRenderingParams_GetClearTypeLevel(mrp),
                          IDWriteRenderingParams_GetGamma(mrp), IDWriteRenderingParams_GetEnhancedContrast(mrp));
                    IDWriteRenderingParams_Release(mrp);
                    mrp = NULL;
                }

                DWORD v_g = 2000, v_c = 75, v_gc = 150, v_ct = 80;
                v_ps = 2;
                RegSetValueExW(hk, L"PixelStructure", 0, REG_DWORD, (const BYTE *)&v_ps, sizeof(v_ps));
                RegSetValueExW(hk, L"GammaLevel", 0, REG_DWORD, (const BYTE *)&v_g, sizeof(v_g));
                RegSetValueExW(hk, L"EnhancedContrastLevel", 0, REG_DWORD, (const BYTE *)&v_c, sizeof(v_c));
                RegSetValueExW(hk, L"GrayscaleEnhancedContrastLevel", 0, REG_DWORD, (const BYTE *)&v_gc, sizeof(v_gc));
                RegSetValueExW(hk, L"ClearTypeLevel", 0, REG_DWORD, (const BYTE *)&v_ct, sizeof(v_ct));

                CHECK(IDWriteFactory3_CreateMonitorRenderingParams(f3, mon, &mrp) == S_OK && mrp,
                      "CreateMonitorRenderingParams registry override");
                if (mrp) {
                    IDWriteRenderingParams1 *mrp1 = NULL;
                    CHECK(IDWriteRenderingParams_GetPixelGeometry(mrp) == DWRITE_PIXEL_GEOMETRY_BGR &&
                          IDWriteRenderingParams_GetGamma(mrp) == 2.0f &&
                          IDWriteRenderingParams_GetEnhancedContrast(mrp) == 0.75f &&
                          IDWriteRenderingParams_GetClearTypeLevel(mrp) == 0.8f,
                          "MonitorParams override geo=%d g=%.2f c=%.2f ct=%.2f",
                          IDWriteRenderingParams_GetPixelGeometry(mrp), IDWriteRenderingParams_GetGamma(mrp),
                          IDWriteRenderingParams_GetEnhancedContrast(mrp), IDWriteRenderingParams_GetClearTypeLevel(mrp));
                    if (SUCCEEDED(IDWriteRenderingParams_QueryInterface(mrp, &IID_IDWriteRenderingParams1, (void **)&mrp1)) && mrp1) {
                        CHECK(IDWriteRenderingParams1_GetGrayscaleEnhancedContrast(mrp1) == 1.5f,
                              "MonitorParams override gc=%.2f", IDWriteRenderingParams1_GetGrayscaleEnhancedContrast(mrp1));
                        IDWriteRenderingParams1_Release(mrp1);
                    }
                    IDWriteRenderingParams_Release(mrp);
                    mrp = NULL;
                }

                /* CreateRenderingParams follows primary monitor Avalon.Graphics\DISPLAY1 overrides (Win11 parity) */
                CHECK(IDWriteFactory3_CreateRenderingParams(f3, &rp0) == S_OK && rp0, "CreateRenderingParams override");
                if (rp0) {
                    IDWriteRenderingParams1 *rp1 = NULL;
                    CHECK(IDWriteRenderingParams_GetPixelGeometry(rp0) == DWRITE_PIXEL_GEOMETRY_BGR &&
                          IDWriteRenderingParams_GetGamma(rp0) == 2.0f &&
                          IDWriteRenderingParams_GetEnhancedContrast(rp0) == 0.75f &&
                          IDWriteRenderingParams_GetClearTypeLevel(rp0) == 0.8f,
                          "CreateRenderingParams override geo=%d g=%.2f c=%.2f ct=%.2f",
                          IDWriteRenderingParams_GetPixelGeometry(rp0), IDWriteRenderingParams_GetGamma(rp0),
                          IDWriteRenderingParams_GetEnhancedContrast(rp0), IDWriteRenderingParams_GetClearTypeLevel(rp0));
                    if (SUCCEEDED(IDWriteRenderingParams_QueryInterface(rp0, &IID_IDWriteRenderingParams1, (void **)&rp1)) && rp1) {
                        CHECK(IDWriteRenderingParams1_GetGrayscaleEnhancedContrast(rp1) == 1.5f,
                              "CreateRenderingParams override gc=%.2f", IDWriteRenderingParams1_GetGrayscaleEnhancedContrast(rp1));
                        IDWriteRenderingParams1_Release(rp1);
                    }
                    IDWriteRenderingParams_Release(rp0);
                    rp0 = NULL;
                }

                /* Clamping + invalid PixelStructure ignored (falls back to host default_geo) */
                v_ps = 99; v_g = 5000; v_c = 5000; v_ct = 500;
                RegSetValueExW(hk, L"PixelStructure", 0, REG_DWORD, (const BYTE *)&v_ps, sizeof(v_ps));
                RegSetValueExW(hk, L"GammaLevel", 0, REG_DWORD, (const BYTE *)&v_g, sizeof(v_g));
                RegSetValueExW(hk, L"EnhancedContrastLevel", 0, REG_DWORD, (const BYTE *)&v_c, sizeof(v_c));
                RegSetValueExW(hk, L"ClearTypeLevel", 0, REG_DWORD, (const BYTE *)&v_ct, sizeof(v_ct));
                if (IDWriteFactory3_CreateMonitorRenderingParams(f3, mon, &mrp) == S_OK && mrp) {
                    CHECK((int)IDWriteRenderingParams_GetPixelGeometry(mrp) == default_geo &&
                          IDWriteRenderingParams_GetGamma(mrp) == 2.2f &&
                          IDWriteRenderingParams_GetEnhancedContrast(mrp) == 10.0f &&
                          IDWriteRenderingParams_GetClearTypeLevel(mrp) == 1.0f,
                          "MonitorParams clamp high geo=%d (expected %d) g=%.2f c=%.2f ct=%.2f",
                          IDWriteRenderingParams_GetPixelGeometry(mrp), default_geo,
                          IDWriteRenderingParams_GetGamma(mrp), IDWriteRenderingParams_GetEnhancedContrast(mrp),
                          IDWriteRenderingParams_GetClearTypeLevel(mrp));
                    IDWriteRenderingParams_Release(mrp);
                    mrp = NULL;
                }
                v_g = 100;
                RegSetValueExW(hk, L"GammaLevel", 0, REG_DWORD, (const BYTE *)&v_g, sizeof(v_g));
                if (IDWriteFactory3_CreateMonitorRenderingParams(f3, mon, &mrp) == S_OK && mrp) {
                    CHECK(IDWriteRenderingParams_GetGamma(mrp) == 1.0f,
                          "MonitorParams clamp low g=%.2f", IDWriteRenderingParams_GetGamma(mrp));
                    IDWriteRenderingParams_Release(mrp);
                    mrp = NULL;
                }
                RegDeleteValueW(hk, L"PixelStructure");
                RegDeleteValueW(hk, L"GammaLevel");
                RegDeleteValueW(hk, L"EnhancedContrastLevel");
                RegDeleteValueW(hk, L"GrayscaleEnhancedContrastLevel");
                RegDeleteValueW(hk, L"ClearTypeLevel");
                RegCloseKey(hk);
            }
        }
    }

    if (segoe_face) IDWriteFontFace_Release(segoe_face);
    if (arial_face) IDWriteFontFace_Release(arial_face);
    if (tnr_face) IDWriteFontFace_Release(tnr_face);
    if (segoe_var_face) IDWriteFontFace_Release(segoe_var_face);
    if (mss_face) IDWriteFontFace_Release(mss_face);
    IDWriteFontCollection_Release(coll);
    if (f0) IDWriteFactory_Release(f0);
    IDWriteFactory3_Release(f3);

    if (fails) {
        printf("TEST_STEAM_DWRITE_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_STEAM_DWRITE_1440 OK\n");
    return 0;
}
