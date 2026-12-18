/* DirectWrite 3 (Windows 10): IDWriteFactory3, IDWriteRenderingParams3, IDWriteFontCollection1,
 * IDWriteFontFamily1, IDWriteFontList1, IDWriteFont3, IDWriteFontFace3, IDWriteFontFaceReference,
 * IDWriteFontSet, IDWriteFontSetBuilder, IDWriteStringList, IDWriteFontDownloadQueue, and
 * IDWriteGdiInterop1. Uses the SDK dwrite_3.h C vtable macros so every vtable slot & overload
 * order is verified on both x64 and i386. */
#define COBJMACROS
#include <initguid.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <limits.h>
#include <windows.h>
#include <dwrite_3.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define BAD ((void *)(ULONG_PTR)0xdeadbeef)

/* ---- listener for IDWriteFontDownloadQueue ---- */
typedef struct {
    IDWriteFontDownloadListener iface;
    LONG refs;
    int calls;
} TestListener;

static HRESULT STDMETHODCALLTYPE dl_qi(IDWriteFontDownloadListener *iface, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDWriteFontDownloadListener)) {
        IDWriteFontDownloadListener_AddRef(iface);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dl_addref(IDWriteFontDownloadListener *iface)
{
    return (ULONG)InterlockedIncrement(&((TestListener *)iface)->refs);
}
static ULONG STDMETHODCALLTYPE dl_release(IDWriteFontDownloadListener *iface)
{
    return (ULONG)InterlockedDecrement(&((TestListener *)iface)->refs);
}
static void STDMETHODCALLTYPE dl_completed(IDWriteFontDownloadListener *iface, IDWriteFontDownloadQueue *q, IUnknown *ctx, HRESULT hr)
{
    (void)q; (void)ctx; (void)hr;
    ((TestListener *)iface)->calls++;
}
static IDWriteFontDownloadListenerVtbl dl_vtbl = { dl_qi, dl_addref, dl_release, dl_completed };

/* ---- in-memory font file loader for custom IDWriteFontFaceReference tests ---- */
typedef struct { IDWriteFontFileStream s; BYTE *p; UINT64 n; UINT64 mtime; } MemStream;
static HRESULT STDMETHODCALLTYPE st_qi(IDWriteFontFileStream *s, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileStream)) { *o = s; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE st_ref(IDWriteFontFileStream *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE st_read(IDWriteFontFileStream *s, const void **p, UINT64 off, UINT64 n, void **ctx)
{ MemStream *m = (MemStream *)s; if (off > m->n || n > m->n - off) return E_FAIL; *p = m->p + off; *ctx = NULL; return S_OK; }
static void STDMETHODCALLTYPE st_release(IDWriteFontFileStream *s, void *c) { (void)s; (void)c; }
static HRESULT STDMETHODCALLTYPE st_size(IDWriteFontFileStream *s, UINT64 *n) { *n = ((MemStream *)s)->n; return S_OK; }
static HRESULT STDMETHODCALLTYPE st_time(IDWriteFontFileStream *s, UINT64 *t) { *t = ((MemStream *)s)->mtime; return S_OK; }
static IDWriteFontFileStreamVtbl st_vtbl = { st_qi, st_ref, st_ref, st_read, st_release, st_size, st_time };

static HRESULT STDMETHODCALLTYPE ld_qi(IDWriteFontFileLoader *l, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileLoader)) { *o = l; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ld_ref(IDWriteFontFileLoader *l) { (void)l; return 1; }
static HRESULT STDMETHODCALLTYPE ld_create(IDWriteFontFileLoader *l, const void *k, UINT32 n, IDWriteFontFileStream **s)
{ (void)l; if (n != sizeof(MemStream *)) return E_INVALIDARG; *s = &(*(MemStream *const *)k)->s; return S_OK; }
static IDWriteFontFileLoaderVtbl ld_vtbl = { ld_qi, ld_ref, ld_ref, ld_create };
static IDWriteFontFileLoader mem_loader = { &ld_vtbl };

static void test_abi_layouts(void)
{
    CHECK(sizeof(DWRITE_FONT_PROPERTY) == (sizeof(void *) == 8 ? 24 : 12));
    CHECK(offsetof(DWRITE_FONT_PROPERTY, propertyId) == 0);
    CHECK(offsetof(DWRITE_FONT_PROPERTY, propertyValue) == (sizeof(void *) == 8 ? 8 : 4));
    CHECK(offsetof(DWRITE_FONT_PROPERTY, localeName) == (sizeof(void *) == 8 ? 16 : 8));
    CHECK(sizeof(FONTSIGNATURE) == 24);
    CHECK(sizeof(FILETIME) == 8);
}

static void test_rendering_params3(IDWriteFactory3 *f)
{
    IDWriteRenderingParams3 *p3 = BAD;
    CHECK(IDWriteFactory3_CreateCustomRenderingParams(f, 2.0f, 0.5f, 0.8f, 0.9f, DWRITE_PIXEL_GEOMETRY_BGR,
        DWRITE_RENDERING_MODE1_NATURAL_SYMMETRIC_DOWNSAMPLED, DWRITE_GRID_FIT_MODE_ENABLED, &p3) == S_OK && p3);
    if (p3) {
        CHECK(IDWriteRenderingParams3_GetGamma(p3) == 2.0f);
        CHECK(IDWriteRenderingParams3_GetEnhancedContrast(p3) == 0.5f);
        CHECK(IDWriteRenderingParams3_GetGrayscaleEnhancedContrast(p3) == 0.8f);
        CHECK(IDWriteRenderingParams3_GetClearTypeLevel(p3) == 0.9f);
        CHECK(IDWriteRenderingParams3_GetPixelGeometry(p3) == DWRITE_PIXEL_GEOMETRY_BGR);
        CHECK(IDWriteRenderingParams3_GetGridFitMode(p3) == DWRITE_GRID_FIT_MODE_ENABLED);
        CHECK(IDWriteRenderingParams3_GetRenderingMode1(p3) == DWRITE_RENDERING_MODE1_NATURAL_SYMMETRIC_DOWNSAMPLED);
        CHECK(IDWriteRenderingParams3_GetRenderingMode(p3) == DWRITE_RENDERING_MODE_NATURAL_SYMMETRIC);

        IDWriteRenderingParams *p0 = NULL;
        IDWriteRenderingParams3 *p3b = NULL;
        CHECK(IDWriteRenderingParams3_QueryInterface(p3, &IID_IDWriteRenderingParams, (void **)&p0) == S_OK && p0);
        CHECK(IDWriteRenderingParams_QueryInterface(p0, &IID_IDWriteRenderingParams3, (void **)&p3b) == S_OK && p3b == p3);
        IDWriteRenderingParams3_Release(p3b);
        IDWriteRenderingParams_Release(p0);
        IDWriteRenderingParams3_Release(p3);
    }
    p3 = BAD;
    CHECK(IDWriteFactory3_CreateCustomRenderingParams(f, 2.0f, 0.5f, 0.5f, 0.5f, DWRITE_PIXEL_GEOMETRY_RGB,
        (DWRITE_RENDERING_MODE1)8, DWRITE_GRID_FIT_MODE_DEFAULT, &p3) == E_INVALIDARG && !p3);
    CHECK(IDWriteFactory3_CreateCustomRenderingParams(f, 2.0f, 0.5f, 0.5f, 0.5f, DWRITE_PIXEL_GEOMETRY_RGB,
        DWRITE_RENDERING_MODE1_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT, NULL) == E_INVALIDARG);
}

static void test_download_queue(IDWriteFactory3 *f)
{
    IDWriteFontDownloadQueue *q = BAD, *q2 = BAD;
    CHECK(IDWriteFactory3_GetFontDownloadQueue(f, NULL) == E_INVALIDARG);
    CHECK(IDWriteFactory3_GetFontDownloadQueue(f, &q) == S_OK && q);
    CHECK(IDWriteFactory3_GetFontDownloadQueue(f, &q2) == S_OK && q2 == q);
    IDWriteFontDownloadQueue_Release(q2);

    CHECK(IDWriteFontDownloadQueue_IsEmpty(q) == TRUE);
    CHECK(IDWriteFontDownloadQueue_GetGenerationCount(q) == 0);
    CHECK(IDWriteFontDownloadQueue_CancelDownload(q) == S_OK);

    TestListener listener = { { &dl_vtbl }, 1, 0 };
    UINT32 token = 0;
    CHECK(IDWriteFontDownloadQueue_AddListener(q, NULL, &token) == E_INVALIDARG);
    CHECK(IDWriteFontDownloadQueue_AddListener(q, &listener.iface, NULL) == E_INVALIDARG);
    CHECK(IDWriteFontDownloadQueue_AddListener(q, &listener.iface, &token) == S_OK && token != 0);
    CHECK(listener.refs == 2);

    /* Empty queue: BeginDownload succeeds without invoking listener */
    CHECK(IDWriteFontDownloadQueue_BeginDownload(q, NULL) == S_OK);
    CHECK(listener.calls == 0);
    CHECK(IDWriteFontDownloadQueue_GetGenerationCount(q) == 0);

    CHECK(IDWriteFontDownloadQueue_RemoveListener(q, token + 999) == E_INVALIDARG);
    CHECK(IDWriteFontDownloadQueue_RemoveListener(q, token) == S_OK);
    CHECK(listener.refs == 1);
    CHECK(IDWriteFontDownloadQueue_RemoveListener(q, token) == E_INVALIDARG);

    IDWriteFontDownloadQueue_Release(q);
}

static void test_collection1_family1_list1_font3_face3(IDWriteFactory3 *f, WCHAR *out_path, UINT32 path_cap)
{
    IDWriteFontCollection1 *coll1 = BAD;
    CHECK(IDWriteFactory3_GetSystemFontCollection(f, TRUE, NULL, FALSE) == E_INVALIDARG);
    CHECK(IDWriteFactory3_GetSystemFontCollection(f, TRUE, &coll1, FALSE) == S_OK && coll1);
    if (!coll1) return;

    UINT32 nfam = IDWriteFontCollection1_GetFontFamilyCount(coll1);
    CHECK(nfam > 0);
    UINT32 idx = 0; BOOL exists = FALSE;
    CHECK(IDWriteFontCollection1_FindFamilyName(coll1, L"Arial", &idx, &exists) == S_OK && exists);

    IDWriteFontFamily1 *fam1 = BAD;
    CHECK(IDWriteFontCollection1_GetFontFamily(coll1, nfam + 10, &fam1) == E_FAIL && !fam1);
    CHECK(IDWriteFontCollection1_GetFontFamily(coll1, idx, NULL) == E_INVALIDARG);
    CHECK(IDWriteFontCollection1_GetFontFamily(coll1, idx, &fam1) == S_OK && fam1);
    if (!fam1) { IDWriteFontCollection1_Release(coll1); return; }

    UINT32 nfonts = IDWriteFontFamily1_GetFontCount(fam1);
    CHECK(nfonts > 0);
    CHECK(IDWriteFontFamily1_GetFontLocality(fam1, 0) == DWRITE_LOCALITY_LOCAL);
    CHECK(IDWriteFontFamily1_GetFontLocality(fam1, nfonts + 5) == DWRITE_LOCALITY_REMOTE);

    /* QI IDWriteFontFamily1 -> IDWriteFontList1 (embedded tear-off) and check COM identity */
    IDWriteFontList1 *fl1 = BAD;
    CHECK(IDWriteFontFamily1_QueryInterface(fam1, &IID_IDWriteFontList1, (void **)&fl1) == S_OK && fl1);
    if (fl1) {
        IUnknown *u1 = NULL, *u2 = NULL;
        CHECK(IDWriteFontFamily1_QueryInterface(fam1, &IID_IUnknown, (void **)&u1) == S_OK);
        CHECK(IDWriteFontList1_QueryInterface(fl1, &IID_IUnknown, (void **)&u2) == S_OK);
        CHECK(u1 == u2);
        IUnknown_Release(u1); IUnknown_Release(u2);

        CHECK(IDWriteFontList1_GetFontCount(fl1) == nfonts);
        CHECK(IDWriteFontList1_GetFontLocality(fl1, 0) == DWRITE_LOCALITY_LOCAL);
        IDWriteFont3 *f3_via_list = NULL;
        CHECK(IDWriteFontList1_GetFont(fl1, 0, &f3_via_list) == S_OK && f3_via_list);
        IDWriteFontFaceReference *ref_via_list = NULL;
        CHECK(IDWriteFontList1_GetFontFaceReference(fl1, 0, &ref_via_list) == S_OK && ref_via_list);
        if (f3_via_list) IDWriteFont3_Release(f3_via_list);
        if (ref_via_list) IDWriteFontFaceReference_Release(ref_via_list);
        IDWriteFontList1_Release(fl1);
    }

    /* Pure IDWriteFontList from GetMatchingFonts supports IDWriteFontList1, NOT IDWriteFontFamily */
    IDWriteFontList *matched_list = NULL;
    CHECK(IDWriteFontFamily1_GetMatchingFonts(fam1, DWRITE_FONT_WEIGHT_REGULAR, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &matched_list) == S_OK && matched_list);
    if (matched_list) {
        IDWriteFontList1 *ml1 = NULL;
        IDWriteFontFamily *not_fam = BAD;
        CHECK(IDWriteFontList_QueryInterface(matched_list, &IID_IDWriteFontList1, (void **)&ml1) == S_OK && ml1);
        CHECK(IDWriteFontList_QueryInterface(matched_list, &IID_IDWriteFontFamily, (void **)&not_fam) == E_NOINTERFACE && !not_fam);
        if (ml1) {
            CHECK(IDWriteFontList1_GetFontCount(ml1) == nfonts);
            CHECK(IDWriteFontList1_GetFontLocality(ml1, 0) == DWRITE_LOCALITY_LOCAL);
            CHECK(IDWriteFontList1_GetFontLocality(ml1, nfonts) == DWRITE_LOCALITY_REMOTE);
            IDWriteFont3 *mf3 = BAD;
            CHECK(IDWriteFontList1_GetFont(ml1, nfonts, &mf3) == E_INVALIDARG && !mf3);
            CHECK(IDWriteFontList1_GetFont(ml1, 0, &mf3) == S_OK && mf3);
            IDWriteFontFaceReference *mref = BAD;
            CHECK(IDWriteFontList1_GetFontFaceReference(ml1, nfonts, &mref) == E_INVALIDARG && !mref);
            CHECK(IDWriteFontList1_GetFontFaceReference(ml1, 0, &mref) == S_OK && mref);
            if (mf3) IDWriteFont3_Release(mf3);
            if (mref) IDWriteFontFaceReference_Release(mref);
            IDWriteFontList1_Release(ml1);
        }
        IDWriteFontList_Release(matched_list);
    }

    /* IDWriteFont3 + IDWriteFontFace3 + IDWriteFontFaceReference */
    IDWriteFont3 *font3 = BAD;
    IDWriteFontFaceReference *ref_fam = BAD;
    CHECK(IDWriteFontFamily1_GetFont(fam1, 0, &font3) == S_OK && font3);
    CHECK(IDWriteFontFamily1_GetFontFaceReference(fam1, 0, &ref_fam) == S_OK && ref_fam);

    IDWriteFontFace3 *face3 = BAD;
    IDWriteFontFaceReference *ref_font = BAD;
    CHECK(IDWriteFont3_CreateFontFace(font3, NULL) == E_INVALIDARG);
    CHECK(IDWriteFont3_CreateFontFace(font3, &face3) == S_OK && face3);
    CHECK(IDWriteFont3_GetFontFaceReference(font3, NULL) == E_INVALIDARG);
    CHECK(IDWriteFont3_GetFontFaceReference(font3, &ref_font) == S_OK && ref_font);
    CHECK(IDWriteFontFaceReference_Equals(ref_fam, ref_font) == TRUE);

    if (face3) {
        IDWriteFontFaceReference *ref_face = BAD;
        CHECK(IDWriteFontFace3_GetFontFaceReference(face3, NULL) == E_INVALIDARG);
        CHECK(IDWriteFontFace3_GetFontFaceReference(face3, &ref_face) == S_OK && ref_face);
        CHECK(IDWriteFontFaceReference_Equals(ref_face, ref_font) == TRUE);

        DWRITE_PANOSE pan; memset(&pan, 0xCC, sizeof pan);
        IDWriteFontFace3_GetPanose(face3, &pan);
        CHECK(pan.familyKind <= 5);
        CHECK(IDWriteFontFace3_GetWeight(face3) >= 1 && IDWriteFontFace3_GetWeight(face3) <= 999);
        CHECK(IDWriteFontFace3_GetStretch(face3) >= 1 && IDWriteFontFace3_GetStretch(face3) <= 9);
        CHECK(IDWriteFontFace3_GetStyle(face3) >= 0 && IDWriteFontFace3_GetStyle(face3) <= 2);

        IDWriteLocalizedStrings *names = BAD;
        CHECK(IDWriteFontFace3_GetFamilyNames(face3, NULL) == E_INVALIDARG);
        CHECK(IDWriteFontFace3_GetFamilyNames(face3, &names) == S_OK && names && IDWriteLocalizedStrings_GetCount(names) > 0);
        if (names) IDWriteLocalizedStrings_Release(names);
        names = BAD;
        CHECK(IDWriteFontFace3_GetFaceNames(face3, &names) == S_OK && names && IDWriteLocalizedStrings_GetCount(names) > 0);
        if (names) IDWriteLocalizedStrings_Release(names);

        BOOL has_info = FALSE; names = BAD;
        CHECK(IDWriteFontFace3_GetInformationalStrings(face3, DWRITE_INFORMATIONAL_STRING_FULL_NAME, &names, &has_info) == S_OK && has_info && names);
        if (names) IDWriteLocalizedStrings_Release(names);
        has_info = TRUE; names = BAD;
        CHECK(IDWriteFontFace3_GetInformationalStrings(face3, (DWRITE_INFORMATIONAL_STRING_ID)99, &names, &has_info) == S_OK && !has_info && !names);

        CHECK(IDWriteFontFace3_HasCharacter(face3, 'A') == TRUE);
        CHECK(IDWriteFontFace3_HasCharacter(face3, 0xFDD0) == FALSE);
        CHECK(IDWriteFontFace3_IsCharacterLocal(face3, 'A') == TRUE);
        CHECK(IDWriteFontFace3_IsCharacterLocal(face3, 0xFDD0) == FALSE);

        UINT32 cpA = 'A'; UINT16 gA = 0;
        CHECK(IDWriteFontFace3_GetGlyphIndices(face3, &cpA, 1, &gA) == S_OK && gA != 0);
        CHECK(IDWriteFontFace3_IsGlyphLocal(face3, gA) == TRUE);
        CHECK(IDWriteFontFace3_IsGlyphLocal(face3, 0xFFFF) == FALSE);

        BOOL local = FALSE;
        CHECK(IDWriteFontFace3_AreCharactersLocal(face3, L"Hello", 5, FALSE, &local) == S_OK && local == TRUE);
        CHECK(IDWriteFontFace3_AreCharactersLocal(face3, NULL, 1, FALSE, &local) == E_INVALIDARG);
        CHECK(IDWriteFontFace3_AreCharactersLocal(face3, L"A", 1, FALSE, NULL) == E_INVALIDARG);
        local = FALSE;
        CHECK(IDWriteFontFace3_AreGlyphsLocal(face3, &gA, 1, FALSE, &local) == S_OK && local == TRUE);
        CHECK(IDWriteFontFace3_AreGlyphsLocal(face3, NULL, 1, FALSE, &local) == E_INVALIDARG);

        /* IDWriteFontFace3::GetRecommendedRenderingMode with IDWriteRenderingParams3 mode 7 */
        IDWriteRenderingParams3 *rp3 = NULL;
        CHECK(IDWriteFactory3_CreateCustomRenderingParams(f, 1.8f, 0.5f, 1.0f, 1.0f, DWRITE_PIXEL_GEOMETRY_RGB,
            DWRITE_RENDERING_MODE1_NATURAL_SYMMETRIC_DOWNSAMPLED, DWRITE_GRID_FIT_MODE_DISABLED, &rp3) == S_OK && rp3);
        DWRITE_RENDERING_MODE1 rm1 = DWRITE_RENDERING_MODE1_DEFAULT;
        DWRITE_GRID_FIT_MODE gf = DWRITE_GRID_FIT_MODE_DEFAULT;
        CHECK(IDWriteFontFace3_GetRecommendedRenderingMode(face3, 16.0f, 96.0f, 96.0f, NULL, FALSE,
            DWRITE_OUTLINE_THRESHOLD_ANTIALIASED, DWRITE_MEASURING_MODE_NATURAL, (IDWriteRenderingParams *)rp3, &rm1, &gf) == S_OK);
        CHECK(rm1 == DWRITE_RENDERING_MODE1_NATURAL_SYMMETRIC_DOWNSAMPLED && gf == DWRITE_GRID_FIT_MODE_DISABLED);
        CHECK(IDWriteFontFace3_GetRecommendedRenderingMode(face3, 16.0f, 96.0f, 96.0f, NULL, FALSE,
            DWRITE_OUTLINE_THRESHOLD_ANTIALIASED, DWRITE_MEASURING_MODE_NATURAL, NULL, NULL, &gf) == E_INVALIDARG);
        IDWriteRenderingParams3_Release(rp3);

        /* IDWriteFactory3::CreateGlyphRunAnalysis with DWRITE_RENDERING_MODE1 */
        DWRITE_GLYPH_RUN run = { (IDWriteFontFace *)face3, 16.0f, 1, &gA, NULL, NULL, FALSE, 0 };
        IDWriteGlyphRunAnalysis *ga = BAD;
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f, &run, NULL, DWRITE_RENDERING_MODE1_NATURAL_SYMMETRIC_DOWNSAMPLED,
            DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT, DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0.0f, 0.0f, &ga) == S_OK && ga);
        if (ga) {
            RECT r = { 0, 0, 0, 0 };
            CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(ga, DWRITE_TEXTURE_ALIASED_1x1, &r) == S_OK && r.right > r.left && r.bottom > r.top);
            IDWriteGlyphRunAnalysis_Release(ga);
        }
        ga = BAD;
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f, &run, NULL, DWRITE_RENDERING_MODE1_DEFAULT,
            DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT, DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE, 0.0f, 0.0f, &ga) == E_INVALIDARG && !ga);
        ga = BAD;
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f, &run, NULL, DWRITE_RENDERING_MODE1_OUTLINE,
            DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT, DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE, 0.0f, 0.0f, &ga) == E_INVALIDARG && !ga);

        /* Extract local Windows path for CreateFontFaceReference(path) tests */
        IDWriteFontFile *file = NULL;
        if (IDWriteFontFaceReference_GetFontFile(ref_face, &file) == S_OK && file) {
            const void *key = NULL; UINT32 key_sz = 0;
            IDWriteFontFileLoader *ldr = NULL;
            if (IDWriteFontFile_GetReferenceKey(file, &key, &key_sz) == S_OK && IDWriteFontFile_GetLoader(file, &ldr) == S_OK && ldr) {
                IDWriteLocalFontFileLoader *lldr = NULL;
                if (IDWriteFontFileLoader_QueryInterface(ldr, &IID_IDWriteLocalFontFileLoader, (void **)&lldr) == S_OK && lldr) {
                    UINT32 plen = 0;
                    if (IDWriteLocalFontFileLoader_GetFilePathLengthFromKey(lldr, key, key_sz, &plen) == S_OK && plen + 1 < path_cap)
                        IDWriteLocalFontFileLoader_GetFilePathFromKey(lldr, key, key_sz, out_path, path_cap);
                    IDWriteLocalFontFileLoader_Release(lldr);
                }
                IDWriteFontFileLoader_Release(ldr);
            }
            IDWriteFontFile_Release(file);
        }

        if (ref_face) IDWriteFontFaceReference_Release(ref_face);
        IDWriteFontFace3_Release(face3);
    }

    IDWriteFontFaceReference_Release(ref_font);
    IDWriteFontFaceReference_Release(ref_fam);
    IDWriteFont3_Release(font3);
    IDWriteFontFamily1_Release(fam1);
    IDWriteFontCollection1_Release(coll1);
}

static void test_font_face_reference(IDWriteFactory3 *f, const WCHAR *font_path)
{
    CHECK(font_path && font_path[0]);
    if (!font_path || !font_path[0]) return;

    /* Test BOTH IDWriteFactory3::CreateFontFaceReference overloads (path and IDWriteFontFile*) */
    IDWriteFontFaceReference *ref_path = BAD, *ref_file = BAD, *ref_bold = BAD;
    CHECK(IDWriteFactory3_CreateFontFaceReference(f, L"Z:\\no_such_font_file_titania.ttf", NULL, 0, DWRITE_FONT_SIMULATIONS_NONE, &ref_path) == DWRITE_E_FILENOTFOUND && !ref_path);
    CHECK(IDWriteFactory3_CreateFontFaceReference(f, font_path, NULL, 0, DWRITE_FONT_SIMULATIONS_NONE, &ref_path) == S_OK && ref_path);
    CHECK(IDWriteFactory3_CreateFontFaceReference(f, font_path, NULL, 0, (DWRITE_FONT_SIMULATIONS)99, &ref_bold) == E_INVALIDARG && !ref_bold);

    IDWriteFontFile *ff = NULL;
    CHECK(IDWriteFactory3_CreateFontFileReference(f, font_path, NULL, &ff) == S_OK && ff);
    CHECK(IDWriteFactory3_CreateFontFaceReference_(f, ff, 0, DWRITE_FONT_SIMULATIONS_NONE, &ref_file) == S_OK && ref_file);
    CHECK(IDWriteFactory3_CreateFontFaceReference_(f, ff, 0, DWRITE_FONT_SIMULATIONS_BOLD, &ref_bold) == S_OK && ref_bold);
    IDWriteFontFile_Release(ff);

    CHECK(IDWriteFontFaceReference_Equals(ref_path, ref_file) == TRUE);
    CHECK(IDWriteFontFaceReference_Equals(ref_path, ref_bold) == FALSE);
    CHECK(IDWriteFontFaceReference_Equals(ref_path, NULL) == FALSE);
    CHECK(IDWriteFontFaceReference_GetFontFaceIndex(ref_path) == 0);
    CHECK(IDWriteFontFaceReference_GetSimulations(ref_path) == DWRITE_FONT_SIMULATIONS_NONE);
    CHECK(IDWriteFontFaceReference_GetSimulations(ref_bold) == DWRITE_FONT_SIMULATIONS_BOLD);
    CHECK(IDWriteFontFaceReference_GetLocality(ref_path) == DWRITE_LOCALITY_LOCAL);

    UINT64 fsz = IDWriteFontFaceReference_GetFileSize(ref_path);
    UINT64 lsz = IDWriteFontFaceReference_GetLocalFileSize(ref_path);
    CHECK(fsz > 1000 && lsz == fsz);

    FILETIME ft = { 0, 0 };
    CHECK(IDWriteFontFaceReference_GetFileTime(ref_path, NULL) == E_INVALIDARG);
    CHECK(IDWriteFontFaceReference_GetFileTime(ref_path, &ft) == S_OK && (ft.dwLowDateTime || ft.dwHighDateTime));

    CHECK(IDWriteFontFaceReference_EnqueueFontDownloadRequest(ref_path) == S_OK);
    CHECK(IDWriteFontFaceReference_EnqueueCharacterDownloadRequest(ref_path, L"AB", 2) == S_OK);
    CHECK(IDWriteFontFaceReference_EnqueueCharacterDownloadRequest(ref_path, NULL, 2) == E_INVALIDARG);
    UINT16 g[2] = { 1, 2 };
    CHECK(IDWriteFontFaceReference_EnqueueGlyphDownloadRequest(ref_path, g, 2) == S_OK);
    CHECK(IDWriteFontFaceReference_EnqueueGlyphDownloadRequest(ref_path, NULL, 2) == E_INVALIDARG);
    CHECK(IDWriteFontFaceReference_EnqueueFileFragmentDownloadRequest(ref_path, 0, 128) == S_OK);

    IDWriteFontFace3 *fc = NULL, *fc_sim = NULL;
    CHECK(IDWriteFontFaceReference_CreateFontFace(ref_path, &fc) == S_OK && fc);
    CHECK(IDWriteFontFaceReference_CreateFontFaceWithSimulations(ref_path, DWRITE_FONT_SIMULATIONS_BOLD | DWRITE_FONT_SIMULATIONS_OBLIQUE, &fc_sim) == S_OK && fc_sim);
    if (fc_sim) {
        CHECK(IDWriteFontFace3_GetSimulations(fc_sim) == (DWRITE_FONT_SIMULATIONS_BOLD | DWRITE_FONT_SIMULATIONS_OBLIQUE));
        CHECK(IDWriteFontFace3_GetWeight(fc_sim) == DWRITE_FONT_WEIGHT_BOLD);
        CHECK(IDWriteFontFace3_GetStyle(fc_sim) == DWRITE_FONT_STYLE_OBLIQUE);
        IDWriteFontFace3_Release(fc_sim);
    }
    if (fc) IDWriteFontFace3_Release(fc);

    /* Custom in-memory IDWriteFontFileLoader -> IDWriteFontFaceReference */
    HANDLE hf = CreateFileW(font_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD hi = 0, lo = GetFileSize(hf, &hi), rd = 0;
        BYTE *buf = (BYTE *)malloc(lo);
        CHECK(buf && ReadFile(hf, buf, lo, &rd, NULL) && rd == lo);
        CloseHandle(hf);
        if (buf && rd == lo) {
            MemStream ms = { { &st_vtbl }, buf, lo, 0x01d9000012345678ULL };
            MemStream *msp = &ms;
            CHECK(IDWriteFactory3_RegisterFontFileLoader(f, &mem_loader) == S_OK);
            IDWriteFontFile *cf = NULL;
            CHECK(IDWriteFactory3_CreateCustomFontFileReference(f, &msp, sizeof msp, &mem_loader, &cf) == S_OK && cf);
            IDWriteFontFaceReference *cref = NULL;
            CHECK(IDWriteFactory3_CreateFontFaceReference_(f, cf, 0, DWRITE_FONT_SIMULATIONS_NONE, &cref) == S_OK && cref);
            if (cref) {
                CHECK(IDWriteFontFaceReference_GetFileSize(cref) == lo);
                CHECK(IDWriteFontFaceReference_GetLocalFileSize(cref) == lo);
                FILETIME cft = { 0, 0 };
                CHECK(IDWriteFontFaceReference_GetFileTime(cref, &cft) == S_OK);
                CHECK(cft.dwLowDateTime == 0x12345678u && cft.dwHighDateTime == 0x01d90000u);
                IDWriteFontFace3 *cfc = NULL;
                CHECK(IDWriteFontFaceReference_CreateFontFace(cref, &cfc) == S_OK && cfc && IDWriteFontFace3_HasCharacter(cfc, 'A'));
                if (cfc) IDWriteFontFace3_Release(cfc);
                IDWriteFontFaceReference_Release(cref);
            }
            if (cf) IDWriteFontFile_Release(cf);
            CHECK(IDWriteFactory3_UnregisterFontFileLoader(f, &mem_loader) == S_OK);
        }
        free(buf);
    }

    IDWriteFontFaceReference_Release(ref_bold);
    IDWriteFontFaceReference_Release(ref_file);
    IDWriteFontFaceReference_Release(ref_path);
}

static void test_fontset_and_builder(IDWriteFactory3 *f, const WCHAR *font_path)
{
    IDWriteFontSet *sys = BAD;
    CHECK(IDWriteFactory3_GetSystemFontSet(f, NULL) == E_INVALIDARG);
    CHECK(IDWriteFactory3_GetSystemFontSet(f, &sys) == S_OK && sys);
    if (!sys) return;

    UINT32 total = IDWriteFontSet_GetFontCount(sys);
    CHECK(total > 0);

    /* Collection1::GetFontSet agrees with GetSystemFontSet */
    IDWriteFontCollection1 *sc1 = NULL;
    IDWriteFontSet *coll_fs = NULL;
    CHECK(IDWriteFactory3_GetSystemFontCollection(f, FALSE, &sc1, FALSE) == S_OK && sc1);
    CHECK(IDWriteFontCollection1_GetFontSet(sc1, &coll_fs) == S_OK && coll_fs);
    CHECK(IDWriteFontSet_GetFontCount(coll_fs) == total);
    IDWriteFontSet_Release(coll_fs);
    IDWriteFontCollection1_Release(sc1);

    /* GetFontFaceReference + FindFontFaceReference + FindFontFace */
    IDWriteFontFaceReference *ref0 = BAD;
    CHECK(IDWriteFontSet_GetFontFaceReference(sys, total, &ref0) == E_INVALIDARG && !ref0);
    CHECK(IDWriteFontSet_GetFontFaceReference(sys, 0, &ref0) == S_OK && ref0);
    UINT32 found_idx = 0; BOOL exists = FALSE;
    CHECK(IDWriteFontSet_FindFontFaceReference(sys, ref0, &found_idx, &exists) == S_OK && exists && found_idx == 0);
    IDWriteFontFace3 *fc0 = NULL;
    CHECK(IDWriteFontFaceReference_CreateFontFace(ref0, &fc0) == S_OK && fc0);
    found_idx = 999999; exists = FALSE;
    CHECK(IDWriteFontSet_FindFontFace(sys, (IDWriteFontFace *)fc0, &found_idx, &exists) == S_OK && exists && found_idx == 0);
    IDWriteFontFace3_Release(fc0);
    IDWriteFontFaceReference_Release(ref0);

    /* All 3 GetPropertyValues overloads */
    IDWriteLocalizedStrings *ls = BAD; exists = FALSE;
    CHECK(IDWriteFontSet_GetPropertyValues(sys, 0, DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, &exists, &ls) == S_OK && exists && ls && IDWriteLocalizedStrings_GetCount(ls) > 0);
    if (ls) IDWriteLocalizedStrings_Release(ls);
    ls = BAD; exists = TRUE;
    CHECK(IDWriteFontSet_GetPropertyValues(sys, 0, DWRITE_FONT_PROPERTY_ID_SEMANTIC_TAG, &exists, &ls) == S_OK && !exists && !ls);
    ls = BAD;
    CHECK(IDWriteFontSet_GetPropertyValues(sys, total, DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, &exists, &ls) == E_INVALIDARG && !ls);
    CHECK(IDWriteFontSet_GetPropertyValues(sys, 0, DWRITE_FONT_PROPERTY_ID_NONE, &exists, &ls) == E_INVALIDARG);

    IDWriteStringList *sl1 = BAD, *sl2 = BAD;
    CHECK(IDWriteFontSet_GetPropertyValues__(sys, DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, &sl1) == S_OK && sl1);
    CHECK(IDWriteFontSet_GetPropertyValues_(sys, DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, L"en-us", &sl2) == S_OK && sl2);
    CHECK(IDWriteFontSet_GetPropertyValues__(sys, DWRITE_FONT_PROPERTY_ID_NONE, &sl1) == E_INVALIDARG);
    if (sl1 && sl2) {
        UINT32 c1 = IDWriteStringList_GetCount(sl1), c2 = IDWriteStringList_GetCount(sl2);
        CHECK(c1 > 0 && c2 > 0);
        UINT32 llen = 0, slen = 0;
        CHECK(IDWriteStringList_GetLocaleNameLength(sl2, 0, &llen) == S_OK);
        CHECK(IDWriteStringList_GetStringLength(sl2, 0, &slen) == S_OK && slen > 0);
        WCHAR buf[256];
        CHECK(IDWriteStringList_GetLocaleName(sl2, 0, buf, 256) == S_OK);
        CHECK(IDWriteStringList_GetString(sl2, 0, buf, 256) == S_OK && buf[0] != 0);
        CHECK(IDWriteStringList_GetString(sl2, 0, buf, 1) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
        CHECK(IDWriteStringList_GetStringLength(sl2, c2, &slen) == E_INVALIDARG);
        CHECK(IDWriteStringList_GetString(sl2, c2, buf, 256) == E_INVALIDARG);
        IDWriteStringList_Release(sl1);
        IDWriteStringList_Release(sl2);
    }

    /* GetPropertyOccurrenceCount */
    DWRITE_FONT_PROPERTY prop_arial = { DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, L"Arial", L"en-us" };
    DWRITE_FONT_PROPERTY prop_none = { DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, L"NoSuchFamilyTitania", NULL };
    UINT32 occ = 0, occ_none = 99;
    CHECK(IDWriteFontSet_GetPropertyOccurrenceCount(sys, &prop_arial, &occ) == S_OK && occ > 0);
    CHECK(IDWriteFontSet_GetPropertyOccurrenceCount(sys, &prop_none, &occ_none) == S_OK && occ_none == 0);
    CHECK(IDWriteFontSet_GetPropertyOccurrenceCount(sys, NULL, &occ_none) == E_INVALIDARG && occ_none == 0);

    /* Both GetMatchingFonts overloads */
    IDWriteFontSet *sub1 = BAD, *sub2 = BAD, *sub_empty = BAD;
    CHECK(IDWriteFontSet_GetMatchingFonts_(sys, L"arial", DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &sub1) == S_OK && sub1);
    CHECK(IDWriteFontSet_GetFontCount(sub1) > 0);
    CHECK(IDWriteFontSet_GetMatchingFonts(sys, &prop_arial, 1, &sub2) == S_OK && sub2 && IDWriteFontSet_GetFontCount(sub2) == occ);
    CHECK(IDWriteFontSet_GetMatchingFonts(sys, &prop_none, 1, &sub_empty) == S_OK && sub_empty && IDWriteFontSet_GetFontCount(sub_empty) == 0);

    /* count == 0 copies entire set */
    IDWriteFontSet *sub_all = BAD;
    CHECK(IDWriteFontSet_GetMatchingFonts(sys, NULL, 0, &sub_all) == S_OK && sub_all && IDWriteFontSet_GetFontCount(sub_all) == total);
    IDWriteFontSet_Release(sub_all);
    IDWriteFontSet_Release(sub_empty);
    IDWriteFontSet_Release(sub2);

    /* IDWriteFontSetBuilder: empty set, AddFontFaceReference (both overloads), AddFontSet, locale priority */
    IDWriteFontSetBuilder *b = BAD;
    CHECK(IDWriteFactory3_CreateFontSetBuilder(f, &b) == S_OK && b);
    IDWriteFontSet *empty_built = BAD;
    CHECK(IDWriteFontSetBuilder_CreateFontSet(b, &empty_built) == S_OK && empty_built && IDWriteFontSet_GetFontCount(empty_built) == 0);
    IDWriteFontSet_Release(empty_built);

    IDWriteFontFaceReference *custom_ref = NULL;
    CHECK(IDWriteFactory3_CreateFontFaceReference(f, font_path, NULL, 0, DWRITE_FONT_SIMULATIONS_NONE, &custom_ref) == S_OK && custom_ref);
    DWRITE_FONT_PROPERTY custom_props[] = {
        { DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, L"TitaniaCustomEN", L"en-us" },
        { DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, L"TitaniaCustomDE", L"de-de" },
        { DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME, L"TitaniaCustomEN", L"en-us" },
        { DWRITE_FONT_PROPERTY_ID_FACE_NAME, L"Heavy", L"en-us" },
        { DWRITE_FONT_PROPERTY_ID_WEIGHT, L"800", L"" },
        { DWRITE_FONT_PROPERTY_ID_SEMANTIC_TAG, L"TitaniaTag", L"" },
    };
    /* Overload 1 (with props) and Overload 2 (auto metadata) */
    CHECK(IDWriteFontSetBuilder_AddFontFaceReference_(b, custom_ref, custom_props, 6) == S_OK);
    CHECK(IDWriteFontSetBuilder_AddFontFaceReference(b, custom_ref) == S_OK);
    CHECK(IDWriteFontSetBuilder_AddFontSet(b, sub1) == S_OK);
    IDWriteFontFaceReference_Release(custom_ref);

    IDWriteFontSet *built = BAD;
    CHECK(IDWriteFontSetBuilder_CreateFontSet(b, &built) == S_OK && built);
    CHECK(IDWriteFontSet_GetFontCount(built) == 2 + IDWriteFontSet_GetFontCount(sub1));

    /* Preferred locale picking: de-de should pick TitaniaCustomDE for entry 0 */
    IDWriteStringList *de_list = NULL;
    CHECK(IDWriteFontSet_GetPropertyValues_(built, DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, L"de-de;en-us", &de_list) == S_OK && de_list);
    if (de_list) {
        WCHAR s[128] = { 0 }, l[32] = { 0 };
        CHECK(IDWriteStringList_GetString(de_list, 0, s, 128) == S_OK && wcscmp(s, L"TitaniaCustomDE") == 0);
        CHECK(IDWriteStringList_GetLocaleName(de_list, 0, l, 32) == S_OK && _wcsicmp(l, L"de-de") == 0);
        IDWriteStringList_Release(de_list);
    }

    /* Multi-property AND filter across distinct propertyIds */
    DWRITE_FONT_PROPERTY and_props[] = {
        { DWRITE_FONT_PROPERTY_ID_WEIGHT, L"800", L"" },
        { DWRITE_FONT_PROPERTY_ID_SEMANTIC_TAG, L"TitaniaTag", L"" },
    };
    IDWriteFontSet *and_sub = NULL;
    CHECK(IDWriteFontSet_GetMatchingFonts(built, and_props, 2, &and_sub) == S_OK && and_sub && IDWriteFontSet_GetFontCount(and_sub) == 1);
    if (and_sub) IDWriteFontSet_Release(and_sub);

    /* Duplicate propertyId OR semantics + distinct propertyId AND semantics */
    DWRITE_FONT_PROPERTY or_props[] = {
        { DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, L"TitaniaCustomEN", L"en-us" },
        { DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, L"Arial", L"en-us" },
    };
    IDWriteFontSet *or_sub = NULL;
    CHECK(IDWriteFontSet_GetMatchingFonts(built, or_props, 2, &or_sub) == S_OK && or_sub &&
          IDWriteFontSet_GetFontCount(or_sub) == 1 + IDWriteFontSet_GetFontCount(sub1));
    if (or_sub) IDWriteFontSet_Release(or_sub);

    DWRITE_FONT_PROPERTY or_and_props[] = {
        { DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, L"TitaniaCustomEN", L"en-us" },
        { DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, L"Arial", L"en-us" },
        { DWRITE_FONT_PROPERTY_ID_SEMANTIC_TAG, L"TitaniaTag", L"" },
    };
    IDWriteFontSet *or_and_sub = NULL;
    CHECK(IDWriteFontSet_GetMatchingFonts(built, or_and_props, 3, &or_and_sub) == S_OK && or_and_sub &&
          IDWriteFontSet_GetFontCount(or_and_sub) == 1);
    if (or_and_sub) IDWriteFontSet_Release(or_and_sub);

    /* Extreme weight/stretch values: no signed overflow in scoring */
    IDWriteFontSet *ext_min = NULL, *ext_max = NULL;
    CHECK(IDWriteFontSet_GetMatchingFonts_(sys, L"Arial", (DWRITE_FONT_WEIGHT)INT_MIN, (DWRITE_FONT_STRETCH)INT_MIN, DWRITE_FONT_STYLE_NORMAL, &ext_min) == S_OK &&
          ext_min && IDWriteFontSet_GetFontCount(ext_min) == occ);
    CHECK(IDWriteFontSet_GetMatchingFonts_(sys, L"Arial", (DWRITE_FONT_WEIGHT)INT_MAX, (DWRITE_FONT_STRETCH)INT_MAX, DWRITE_FONT_STYLE_ITALIC, &ext_max) == S_OK &&
          ext_max && IDWriteFontSet_GetFontCount(ext_max) == occ);
    if (ext_min) IDWriteFontSet_Release(ext_min);
    if (ext_max) IDWriteFontSet_Release(ext_max);

    /* Simulation preservation across FontSetBuilder -> CreateFontCollectionFromFontSet,
     * plus non-NUL-terminated 32-char LOGFONTW::lfFaceName safety */
    {
        IDWriteFontSetBuilder *sb = NULL;
        CHECK(IDWriteFactory3_CreateFontSetBuilder(f, &sb) == S_OK && sb);
        IDWriteFontFaceReference *sim_ref = NULL;
        CHECK(IDWriteFactory3_CreateFontFaceReference(f, font_path, NULL, 0,
            DWRITE_FONT_SIMULATIONS_BOLD | DWRITE_FONT_SIMULATIONS_OBLIQUE, &sim_ref) == S_OK && sim_ref);
        /* Exactly 32 characters (fills LOGFONTW::lfFaceName with zero NUL terminator) */
        static const WCHAR fam32[] = L"TitaniaThirtyTwoCharFamilyName01";
        DWRITE_FONT_PROPERTY sim_props[] = {
            { DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME, fam32, L"en-us" },
            { DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, fam32, L"en-us" },
            { DWRITE_FONT_PROPERTY_ID_FACE_NAME, L"Bold Oblique", L"en-us" },
        };
        CHECK(IDWriteFontSetBuilder_AddFontFaceReference_(sb, sim_ref, sim_props, 3) == S_OK);
        IDWriteFontFaceReference_Release(sim_ref);
        IDWriteFontSet *sim_set = NULL;
        CHECK(IDWriteFontSetBuilder_CreateFontSet(sb, &sim_set) == S_OK && sim_set);
        IDWriteFontCollection1 *sim_coll = NULL;
        CHECK(IDWriteFactory3_CreateFontCollectionFromFontSet(f, sim_set, &sim_coll) == S_OK && sim_coll);
        if (sim_coll) {
            IDWriteFontFamily1 *sfam = NULL;
            CHECK(IDWriteFontCollection1_GetFontFamily(sim_coll, 0, &sfam) == S_OK && sfam);
            if (sfam) {
                IDWriteFont3 *sf3 = NULL;
                IDWriteFontFaceReference *sref = NULL;
                CHECK(IDWriteFontFamily1_GetFont(sfam, 0, &sf3) == S_OK && sf3);
                CHECK(IDWriteFontFamily1_GetFontFaceReference(sfam, 0, &sref) == S_OK && sref);
                if (sf3) {
                    CHECK(IDWriteFont3_GetSimulations(sf3) == (DWRITE_FONT_SIMULATIONS_BOLD | DWRITE_FONT_SIMULATIONS_OBLIQUE));
                    IDWriteFont3_Release(sf3);
                }
                if (sref) {
                    CHECK(IDWriteFontFaceReference_GetSimulations(sref) == (DWRITE_FONT_SIMULATIONS_BOLD | DWRITE_FONT_SIMULATIONS_OBLIQUE));
                    IDWriteFontFaceReference_Release(sref);
                }
                IDWriteFontFamily1_Release(sfam);
            }
            /* Non-NUL-terminated 32-WCHAR LOGFONTW::lfFaceName with sentinel right after struct */
            struct { LOGFONTW lf; WCHAR sentinel[4]; } lf_guard;
            memset(&lf_guard, 0, sizeof lf_guard);
            memcpy(lf_guard.lf.lfFaceName, fam32, 32 * sizeof(WCHAR));
            lf_guard.sentinel[0] = L'X'; lf_guard.sentinel[1] = L'Y'; lf_guard.sentinel[2] = L'Z'; lf_guard.sentinel[3] = 0;

            IDWriteGdiInterop *g0 = NULL; IDWriteGdiInterop1 *g1 = NULL;
            CHECK(IDWriteFactory3_GetGdiInterop(f, &g0) == S_OK && g0);
            CHECK(IDWriteGdiInterop_QueryInterface(g0, &IID_IDWriteGdiInterop1, (void **)&g1) == S_OK && g1);
            if (g1) {
                IDWriteFont *gf = NULL;
                CHECK(IDWriteGdiInterop1_CreateFontFromLOGFONT(g1, &lf_guard.lf, (IDWriteFontCollection *)sim_coll, &gf) == S_OK && gf);
                if (gf) {
                    CHECK(IDWriteFont_GetSimulations(gf) == (DWRITE_FONT_SIMULATIONS_BOLD | DWRITE_FONT_SIMULATIONS_OBLIQUE));
                    IDWriteFont_Release(gf);
                }
                IDWriteFontSet *gfs = NULL;
                CHECK(IDWriteGdiInterop1_GetMatchingFontsByLOGFONT(g1, &lf_guard.lf, sim_set, &gfs) == S_OK && gfs && IDWriteFontSet_GetFontCount(gfs) == 1);
                if (gfs) IDWriteFontSet_Release(gfs);
                IDWriteGdiInterop1_Release(g1);
            }
            if (g0) IDWriteGdiInterop_Release(g0);
            IDWriteFontCollection1_Release(sim_coll);
        }
        if (sim_set) IDWriteFontSet_Release(sim_set);
        IDWriteFontSetBuilder_Release(sb);
    }

    /* CreateFontCollectionFromFontSet + IDWriteGdiInterop1 */
    IDWriteFontCollection1 *custom_coll = BAD;
    CHECK(IDWriteFactory3_CreateFontCollectionFromFontSet(f, NULL, &custom_coll) == E_INVALIDARG && !custom_coll);
    CHECK(IDWriteFactory3_CreateFontCollectionFromFontSet(f, built, &custom_coll) == S_OK && custom_coll);
    if (custom_coll) {
        UINT32 fi = 0; BOOL fe = FALSE;
        CHECK(IDWriteFontCollection1_FindFamilyName(custom_coll, L"TitaniaCustomEN", &fi, &fe) == S_OK && fe);
        IDWriteFontFamily1 *cfam = NULL;
        CHECK(IDWriteFontCollection1_GetFontFamily(custom_coll, fi, &cfam) == S_OK && cfam);
        if (cfam) {
            IDWriteFont3 *cf3 = NULL;
            CHECK(IDWriteFontFamily1_GetFont(cfam, 0, &cf3) == S_OK && cf3 && IDWriteFont3_GetWeight(cf3) == 800);
            if (cf3) IDWriteFont3_Release(cf3);
            IDWriteFontFamily1_Release(cfam);
        }
        IDWriteFontSet *roundtrip = NULL;
        CHECK(IDWriteFontCollection1_GetFontSet(custom_coll, &roundtrip) == S_OK && roundtrip);
        CHECK(IDWriteFontSet_GetFontCount(roundtrip) == IDWriteFontSet_GetFontCount(built));
        if (roundtrip) IDWriteFontSet_Release(roundtrip);

        /* IDWriteGdiInterop1 */
        IDWriteGdiInterop *gdi0 = NULL;
        IDWriteGdiInterop1 *gdi1 = BAD;
        CHECK(IDWriteFactory3_GetGdiInterop(f, &gdi0) == S_OK && gdi0);
        CHECK(IDWriteGdiInterop_QueryInterface(gdi0, &IID_IDWriteGdiInterop1, (void **)&gdi1) == S_OK && gdi1);
        if (gdi1) {
            LOGFONTW lf; memset(&lf, 0, sizeof lf);
            lf.lfWeight = 800;
            wcscpy(lf.lfFaceName, L"TitaniaCustomEN");
            IDWriteFont *lf_font = BAD;
            CHECK(IDWriteGdiInterop1_CreateFontFromLOGFONT(gdi1, &lf, (IDWriteFontCollection *)custom_coll, &lf_font) == S_OK && lf_font);
            if (lf_font) {
                IDWriteFontFace *lf_face = NULL;
                CHECK(IDWriteFont_CreateFontFace(lf_font, &lf_face) == S_OK && lf_face);
                FONTSIGNATURE sig_font, sig_face;
                memset(&sig_font, 0xAA, sizeof sig_font);
                memset(&sig_face, 0x55, sizeof sig_face);
                /* Both GetFontSignature overloads (face and font) */
                CHECK(IDWriteGdiInterop1_GetFontSignature_(gdi1, lf_face, &sig_face) == S_OK);
                CHECK(IDWriteGdiInterop1_GetFontSignature(gdi1, lf_font, &sig_font) == S_OK);
                CHECK(memcmp(&sig_font, &sig_face, sizeof sig_font) == 0);
                CHECK((sig_face.fsUsb[0] | sig_face.fsUsb[1] | sig_face.fsUsb[2] | sig_face.fsUsb[3]) != 0);
                CHECK(IDWriteGdiInterop1_GetFontSignature(gdi1, NULL, &sig_font) == E_INVALIDARG);
                CHECK(IDWriteGdiInterop1_GetFontSignature_(gdi1, lf_face, NULL) == E_INVALIDARG);
                IDWriteFontFace_Release(lf_face);
                IDWriteFont_Release(lf_font);
            }
            IDWriteFontSet *lf_set = BAD;
            CHECK(IDWriteGdiInterop1_GetMatchingFontsByLOGFONT(gdi1, &lf, built, &lf_set) == S_OK && lf_set && IDWriteFontSet_GetFontCount(lf_set) >= 1);
            if (lf_set) IDWriteFontSet_Release(lf_set);
            CHECK(IDWriteGdiInterop1_GetMatchingFontsByLOGFONT(gdi1, NULL, built, &lf_set) == E_INVALIDARG);
            IDWriteGdiInterop1_Release(gdi1);
        }
        IDWriteGdiInterop_Release(gdi0);
        IDWriteFontCollection1_Release(custom_coll);
    }

    IDWriteFontSet_Release(built);
    IDWriteFontSetBuilder_Release(b);
    IDWriteFontSet_Release(sub1);
    IDWriteFontSet_Release(sys);
}

int main(void)
{
    test_abi_layouts();

    IDWriteFactory3 *f = BAD;
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (IUnknown **)&f) == S_OK && f);
    if (!f) { printf("DWRITE3 FAIL\n"); return 1; }

    IDWriteFactory *f0 = NULL; IDWriteFactory2 *f2 = NULL; IUnknown *f4 = BAD;
    CHECK(IDWriteFactory3_QueryInterface(f, &IID_IDWriteFactory, (void **)&f0) == S_OK && (void *)f0 == (void *)f);
    CHECK(IDWriteFactory3_QueryInterface(f, &IID_IDWriteFactory2, (void **)&f2) == S_OK && (void *)f2 == (void *)f);
    CHECK(IDWriteFactory3_QueryInterface(f, &IID_IDWriteFactory4, (void **)&f4) == S_OK && (void *)f4 == (void *)f);
    if (f4) IUnknown_Release(f4);
    f4 = BAD;
    static const GUID bogus_iid = { 0xdeadbeef, 0, 0, { 0 } };
    CHECK(IDWriteFactory3_QueryInterface(f, &bogus_iid, (void **)&f4) == E_NOINTERFACE && !f4);
    IDWriteFactory_Release(f0);
    IDWriteFactory2_Release(f2);

    test_rendering_params3(f);
    test_download_queue(f);

    WCHAR font_path[512] = { 0 };
    test_collection1_family1_list1_font3_face3(f, font_path, 512);
    test_font_face_reference(f, font_path);
    test_fontset_and_builder(f, font_path);

    CHECK(IDWriteFactory3_Release(f) == 0);
    printf(fails ? "DWRITE3 FAIL (%d)\n" : "DWRITE3 OK\n", fails);
    return fails != 0;
}
