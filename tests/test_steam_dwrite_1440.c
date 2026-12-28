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
