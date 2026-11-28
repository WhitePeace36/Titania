/* DirectWrite: system collection (fontconfig), names, matching, faces, metrics, tables, file
 * loaders (local and custom), outlines, rasterization, GDI interop. Uses the SDK headers. */
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <d2d1.h>
#include <dwrite.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static const IID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const IID IID_IDWriteFactory2_ = { 0x0439fc60, 0xca44, 0x4994, { 0x8d, 0xee, 0x3a, 0x9a, 0xf7, 0xb7, 0x32, 0xec } };
static const IID IID_IDWriteLocalFontFileLoader_ = { 0xb2d9f3ec, 0xc9fe, 0x4a11, { 0xa2, 0xec, 0xd8, 0x62, 0x08, 0xf7, 0xc0, 0xa2 } };
static const IID IID_IDWriteFontFileLoader_ = { 0x727cad4e, 0xd6af, 0x4c9e, { 0x8a, 0x08, 0xd6, 0x95, 0xb1, 0x1c, 0xaa, 0x49 } };
static const IID IID_IDWriteFontFileStream_ = { 0x6d4865fe, 0x0ab8, 0x4d91, { 0x8f, 0x62, 0x5d, 0xd6, 0xbe, 0x34, 0xa3, 0xe0 } };
static const IID IID_IUnknown_ = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

/* ---- a geometry sink that counts what it gets ---- */
static int figures, lines, beziers, closes;
static HRESULT STDMETHODCALLTYPE sink_qi(IUnknown *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE sink_ref(IUnknown *s) { (void)s; return 1; }
static void STDMETHODCALLTYPE sink_fill(ID2D1SimplifiedGeometrySink *s, D2D1_FILL_MODE m) { (void)s; (void)m; }
static void STDMETHODCALLTYPE sink_flags(ID2D1SimplifiedGeometrySink *s, D2D1_PATH_SEGMENT f) { (void)s; (void)f; }
static void STDMETHODCALLTYPE sink_begin(ID2D1SimplifiedGeometrySink *s, D2D1_POINT_2F p, D2D1_FIGURE_BEGIN b) { (void)s; (void)p; (void)b; figures++; }
static void STDMETHODCALLTYPE sink_lines(ID2D1SimplifiedGeometrySink *s, const D2D1_POINT_2F *p, UINT n) { (void)s; (void)p; lines += (int)n; }
static void STDMETHODCALLTYPE sink_beziers(ID2D1SimplifiedGeometrySink *s, const D2D1_BEZIER_SEGMENT *b, UINT n) { (void)s; (void)b; beziers += (int)n; }
static void STDMETHODCALLTYPE sink_end(ID2D1SimplifiedGeometrySink *s, D2D1_FIGURE_END e) { (void)s; if (e == D2D1_FIGURE_END_CLOSED) closes++; }
static HRESULT STDMETHODCALLTYPE sink_close(ID2D1SimplifiedGeometrySink *s) { (void)s; return S_OK; }
static ID2D1SimplifiedGeometrySinkVtbl sink_vtbl = { sink_qi, sink_ref, sink_ref, sink_fill, sink_flags, sink_begin, sink_lines, sink_beziers, sink_end, sink_close };
static ID2D1SimplifiedGeometrySink sink = { &sink_vtbl };

/* ---- a custom font file loader serving one font from memory ---- */
static BYTE *font_bytes; static UINT64 font_size;
static HRESULT STDMETHODCALLTYPE st_qi(IDWriteFontFileStream *s, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown_) || IsEqualIID(r, &IID_IDWriteFontFileStream_)) { *o = s; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE st_ref(IDWriteFontFileStream *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE st_read(IDWriteFontFileStream *s, const void **p, UINT64 off, UINT64 n, void **ctx)
{ (void)s; if (off + n > font_size) return E_FAIL; *p = font_bytes + off; *ctx = NULL; return S_OK; }
static void STDMETHODCALLTYPE st_release(IDWriteFontFileStream *s, void *c) { (void)s; (void)c; }
static HRESULT STDMETHODCALLTYPE st_size(IDWriteFontFileStream *s, UINT64 *n) { (void)s; *n = font_size; return S_OK; }
static HRESULT STDMETHODCALLTYPE st_time(IDWriteFontFileStream *s, UINT64 *t) { (void)s; *t = 0; return S_OK; }
static IDWriteFontFileStreamVtbl st_vtbl = { st_qi, st_ref, st_ref, st_read, st_release, st_size, st_time };
static IDWriteFontFileStream stream = { &st_vtbl };
static HRESULT STDMETHODCALLTYPE ld_qi(IDWriteFontFileLoader *l, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown_) || IsEqualIID(r, &IID_IDWriteFontFileLoader_)) { *o = l; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ld_ref(IDWriteFontFileLoader *l) { (void)l; return 1; }
static HRESULT STDMETHODCALLTYPE ld_create(IDWriteFontFileLoader *l, const void *k, UINT32 n, IDWriteFontFileStream **s) { (void)l; (void)k; (void)n; *s = &stream; return S_OK; }
static IDWriteFontFileLoaderVtbl ld_vtbl = { ld_qi, ld_ref, ld_ref, ld_create };
static IDWriteFontFileLoader loader = { &ld_vtbl };

static void name_of(IDWriteLocalizedStrings *s, WCHAR *out, UINT32 cap)
{
    UINT32 i = 0; BOOL ex = FALSE; out[0] = 0;
    if (FAILED(IDWriteLocalizedStrings_FindLocaleName(s, L"en-us", &i, &ex)) || !ex) i = 0;
    IDWriteLocalizedStrings_GetString(s, i, out, cap);
}

int main(void)
{
    IDWriteFactory *f = NULL;
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory_, (IUnknown **)&f) == S_OK && f);
    if (!f) { printf("DWRITE FAIL\n"); return 1; }
    IUnknown *f2 = NULL;
    CHECK(IDWriteFactory_QueryInterface(f, &IID_IDWriteFactory2_, (void **)&f2) == E_NOINTERFACE && !f2);

    /* the system collection */
    IDWriteFontCollection *coll = NULL;
    CHECK(IDWriteFactory_GetSystemFontCollection(f, &coll, FALSE) == S_OK && coll);
    UINT32 nfam = IDWriteFontCollection_GetFontFamilyCount(coll);
    CHECK(nfam > 0);
    UINT32 idx = 0; BOOL exists = FALSE;
    CHECK(IDWriteFontCollection_FindFamilyName(coll, L"Segoe UI", &idx, &exists) == S_OK && exists);   /* an alias of the best match */
    CHECK(IDWriteFontCollection_FindFamilyName(coll, L"No Such Family Titania", &idx, &exists) == S_OK && !exists && idx == UINT_MAX);
    CHECK(IDWriteFontCollection_FindFamilyName(coll, L"segoe ui", &idx, &exists) == S_OK && exists);   /* case-insensitive */
    IDWriteFontFamily *fam = NULL;
    CHECK(IDWriteFontCollection_GetFontFamily(coll, idx, &fam) == S_OK && fam);
    IDWriteLocalizedStrings *names = NULL; WCHAR buf[256];
    CHECK(IDWriteFontFamily_GetFamilyNames(fam, &names) == S_OK && names);
    name_of(names, buf, 256);
    CHECK(!wcscmp(buf, L"Segoe UI"));
    IDWriteLocalizedStrings_Release(names);
    CHECK(IDWriteFontFamily_GetFontCount(fam) > 0);

    IDWriteFont *bold = NULL;
    CHECK(IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &bold) == S_OK && bold);
    if (bold) {
        CHECK(IDWriteFont_GetWeight(bold) >= 600);   /* a bold face, or regular with bold simulation */
        IDWriteFont_Release(bold);
    }
    IDWriteFont *font = NULL;
    CHECK(IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &font) == S_OK && font);
    BOOL has = FALSE;
    CHECK(IDWriteFont_HasCharacter(font, 'A', &has) == S_OK && has);
    IDWriteLocalizedStrings *full = NULL;
    CHECK(IDWriteFont_GetInformationalStrings(font, DWRITE_INFORMATIONAL_STRING_FULL_NAME, &full, &has) == S_OK && has && full);
    if (full) IDWriteLocalizedStrings_Release(full);

    /* the face */
    IDWriteFontFace *face = NULL;
    CHECK(IDWriteFont_CreateFontFace(font, &face) == S_OK && face);
    DWRITE_FONT_METRICS fm; IDWriteFontFace_GetMetrics(face, &fm);
    CHECK(fm.designUnitsPerEm >= 256 && fm.ascent > 0 && fm.descent > 0 && fm.capHeight > 0);
    UINT32 cps[2] = { 'A', 'B' }; UINT16 gl[2] = { 0, 0 };
    CHECK(IDWriteFontFace_GetGlyphIndices(face, cps, 2, gl) == S_OK && gl[0] && gl[1] && gl[0] != gl[1]);
    DWRITE_GLYPH_METRICS gm[2];
    CHECK(IDWriteFontFace_GetDesignGlyphMetrics(face, gl, 2, gm, FALSE) == S_OK && gm[0].advanceWidth > 0 && gm[0].advanceWidth < fm.designUnitsPerEm * 2u);
    const void *tbl = NULL; UINT32 tsz = 0; void *tctx = NULL;
    CHECK(IDWriteFontFace_TryGetFontTable(face, DWRITE_MAKE_OPENTYPE_TAG('h', 'e', 'a', 'd'), &tbl, &tsz, &tctx, &has) == S_OK && has && tsz >= 54);
    if (has) {
        const BYTE *h = tbl;   /* the head table's magic number, big-endian at offset 12 */
        CHECK(h[12] == 0x5F && h[13] == 0x0F && h[14] == 0x3C && h[15] == 0xF5);
        IDWriteFontFace_ReleaseFontTable(face, tctx);
    }
    CHECK(IDWriteFontFace_TryGetFontTable(face, DWRITE_MAKE_OPENTYPE_TAG('z', 'z', 'z', 'z'), &tbl, &tsz, &tctx, &has) == S_OK && !has);

    /* outlines: 'A' and 'B' are closed figures made of lines and curves */
    FLOAT adv[2] = { 20, 20 };
    CHECK(IDWriteFontFace_GetGlyphRunOutline(face, 32, gl, adv, NULL, 2, FALSE, FALSE, &sink) == S_OK);
    CHECK(figures >= 2 && closes == figures && lines + beziers > 4);

    /* the file behind it, through the local loader, and back */
    UINT32 nfiles = 1; IDWriteFontFile *file = NULL;
    CHECK(IDWriteFontFace_GetFiles(face, &nfiles, &file) == S_OK && nfiles == 1 && file);
    IDWriteFontFileLoader *ld = NULL; IDWriteLocalFontFileLoader *local = NULL;
    const void *key = NULL; UINT32 ksz = 0; WCHAR path[MAX_PATH] = L"";
    CHECK(IDWriteFontFile_GetLoader(file, &ld) == S_OK && ld);
    CHECK(IDWriteFontFileLoader_QueryInterface(ld, &IID_IDWriteLocalFontFileLoader_, (void **)&local) == S_OK && local);
    CHECK(IDWriteFontFile_GetReferenceKey(file, &key, &ksz) == S_OK && ksz > 8);
    CHECK(IDWriteLocalFontFileLoader_GetFilePathFromKey(local, key, ksz, path, MAX_PATH) == S_OK && path[1] == ':');
    HANDLE fh = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE);   /* the Windows path opens */
    if (fh != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz; GetFileSizeEx(fh, &sz); font_size = (UINT64)sz.QuadPart;
        font_bytes = HeapAlloc(GetProcessHeap(), 0, (SIZE_T)font_size);
        DWORD got = 0; ReadFile(fh, font_bytes, (DWORD)font_size, &got, NULL);
        CloseHandle(fh);
    }
    IDWriteFontFile *again = NULL; BOOL ok = FALSE; DWRITE_FONT_FILE_TYPE ft; DWRITE_FONT_FACE_TYPE fct; UINT32 faces = 0;
    CHECK(IDWriteFactory_CreateFontFileReference(f, path, NULL, &again) == S_OK && again);
    CHECK(IDWriteFontFile_Analyze(again, &ok, &ft, &fct, &faces) == S_OK && ok && faces >= 1);
    IDWriteFontFace *face2 = NULL; UINT16 g2 = 0;
    UINT32 face_index = IDWriteFontFace_GetIndex(face);
    CHECK(IDWriteFactory_CreateFontFace(f, fct, 1, &again, face_index, DWRITE_FONT_SIMULATIONS_NONE, &face2) == S_OK && face2);
    if (face2) { IDWriteFontFace_GetGlyphIndices(face2, cps, 1, &g2); CHECK(g2 == gl[0]); }
    IDWriteFont *back = NULL;
    CHECK(face2 && IDWriteFontCollection_GetFontFromFontFace(coll, face2, &back) == S_OK && back);
    if (back) IDWriteFont_Release(back);

    /* a custom loader serving the same font from memory */
    CHECK(IDWriteFactory_RegisterFontFileLoader(f, &loader) == S_OK);
    CHECK(IDWriteFactory_RegisterFontFileLoader(f, &loader) == DWRITE_E_ALREADYREGISTERED);
    IDWriteFontFile *mem = NULL; IDWriteFontFace *face3 = NULL; UINT16 g3 = 0;
    CHECK(font_bytes && IDWriteFactory_CreateCustomFontFileReference(f, "k", 1, &loader, &mem) == S_OK && mem);
    CHECK(mem && IDWriteFactory_CreateFontFace(f, fct, 1, &mem, face_index, DWRITE_FONT_SIMULATIONS_NONE, &face3) == S_OK && face3);
    if (face3) { IDWriteFontFace_GetGlyphIndices(face3, cps, 1, &g3); CHECK(g3 == gl[0]); IDWriteFontFace_Release(face3); }
    if (mem) IDWriteFontFile_Release(mem);
    CHECK(IDWriteFactory_UnregisterFontFileLoader(f, &loader) == S_OK);

    /* rasterization: grayscale (3x1 texture) and aliased (1x1) */
    DWRITE_GLYPH_RUN run = { face, 32.0f, 1, gl, adv, NULL, FALSE, 0 };
    IDWriteGlyphRunAnalysis *ga = NULL; RECT r;
    CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f, &run, 1.0f, NULL, DWRITE_RENDERING_MODE_NATURAL, DWRITE_MEASURING_MODE_NATURAL, 10, 40, &ga) == S_OK && ga);
    if (ga) {
        CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(ga, DWRITE_TEXTURE_CLEARTYPE_3x1, &r) == S_OK && r.right > r.left && r.bottom > r.top);
        CHECK(r.left >= 8 && r.bottom <= 42 && r.top >= 10);   /* near the origin, above the baseline */
        UINT32 n = (UINT32)(r.right - r.left) * (r.bottom - r.top) * 3, lit = 0;
        BYTE *alpha = HeapAlloc(GetProcessHeap(), 0, n);
        CHECK(IDWriteGlyphRunAnalysis_CreateAlphaTexture(ga, DWRITE_TEXTURE_CLEARTYPE_3x1, &r, alpha, n) == S_OK);
        for (UINT32 i = 0; i < n; i++) if (alpha[i]) lit++;
        CHECK(lit > n / 20);
        CHECK(IDWriteGlyphRunAnalysis_CreateAlphaTexture(ga, DWRITE_TEXTURE_CLEARTYPE_3x1, &r, alpha, 4) == E_NOT_SUFFICIENT_BUFFER);
        RECT none; CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(ga, DWRITE_TEXTURE_ALIASED_1x1, &none) == S_OK && none.right == none.left);
        HeapFree(GetProcessHeap(), 0, alpha);
        IDWriteGlyphRunAnalysis_Release(ga);
    }
    CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f, &run, 1.0f, NULL, DWRITE_RENDERING_MODE_ALIASED, DWRITE_MEASURING_MODE_NATURAL, 0, 32, &ga) == S_OK && ga);
    if (ga) { CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(ga, DWRITE_TEXTURE_ALIASED_1x1, &r) == S_OK && r.right > r.left); IDWriteGlyphRunAnalysis_Release(ga); }

    /* GDI interop */
    IDWriteGdiInterop *gdi = NULL; IDWriteFont *lf_font = NULL;
    CHECK(IDWriteFactory_GetGdiInterop(f, &gdi) == S_OK && gdi);
    LOGFONTW lf = { 0 }; lf.lfWeight = FW_NORMAL; wcscpy(lf.lfFaceName, L"Arial");
    CHECK(IDWriteGdiInterop_CreateFontFromLOGFONT(gdi, &lf, &lf_font) == S_OK && lf_font);
    LOGFONTW out = { 0 }; BOOL sys = FALSE;
    CHECK(lf_font && IDWriteGdiInterop_ConvertFontToLOGFONT(gdi, lf_font, &out, &sys) == S_OK && !wcscmp(out.lfFaceName, L"Arial") && sys);
    wcscpy(lf.lfFaceName, L"No Such Family Titania");
    IDWriteFont *none_font = NULL;
    CHECK(IDWriteGdiInterop_CreateFontFromLOGFONT(gdi, &lf, &none_font) == DWRITE_E_NOFONT && !none_font);

    if (lf_font) IDWriteFont_Release(lf_font);
    IDWriteGdiInterop_Release(gdi);
    if (face2) IDWriteFontFace_Release(face2);
    IDWriteFontFile_Release(again); IDWriteLocalFontFileLoader_Release(local); IDWriteFontFileLoader_Release(ld); IDWriteFontFile_Release(file);
    IDWriteFontFace_Release(face); IDWriteFont_Release(font); IDWriteFontFamily_Release(fam); IDWriteFontCollection_Release(coll);
    IDWriteFactory_Release(f);
    if (!fails) printf("DWRITE OK\n");
    return fails;
}
