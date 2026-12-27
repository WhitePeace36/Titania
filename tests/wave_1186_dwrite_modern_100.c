/* Wave 1186: Modern DirectWrite 3/4/5/6/7/8 100% interface closure (all 32 interfaces).
 * Uses MinGW dwrite_3.h C COBJMACROS vtable calls so every slot and overload order is verified
 * on both x86_64 and i386. */
#define COBJMACROS
#include <initguid.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <math.h>
#include <windows.h>
#include <d2d1.h>
#include <dwrite_3.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define BAD_PTR ((void *)(ULONG_PTR)0xdeadbeef)

/* ---- dummy IUnknown owner to verify InMemoryFontFileLoader refcounting ---- */
typedef struct {
    IUnknown iface;
    LONG refs;
} TestOwner;

static HRESULT STDMETHODCALLTYPE owner_qi(IUnknown *u, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown)) { IUnknown_AddRef(u); *o = u; return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE owner_addref(IUnknown *u) { return (ULONG)InterlockedIncrement(&((TestOwner *)u)->refs); }
static ULONG STDMETHODCALLTYPE owner_release(IUnknown *u) { return (ULONG)InterlockedDecrement(&((TestOwner *)u)->refs); }
static IUnknownVtbl owner_vtbl = { owner_qi, owner_addref, owner_release };

/* ---- minimal IDWriteTextAnalysisSource for IDWriteFontFallback1::MapCharacters ---- */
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

static void wr_be16(BYTE *p, UINT16 v) { p[0] = (BYTE)(v >> 8); p[1] = (BYTE)v; }
static void wr_be32(BYTE *p, UINT32 v) { p[0] = (BYTE)(v >> 24); p[1] = (BYTE)(v >> 16); p[2] = (BYTE)(v >> 8); p[3] = (BYTE)v; }

/* Build a valid uncompressed WOFF 1.0 container with 1 dummy table so UnpackFontFile can unpack it. */
static UINT32 build_test_woff(BYTE *buf, UINT32 cap)
{
    const UINT32 total_woff = 44 + 20 + 8; /* header + 1 table dir + 8-byte table */
    if (cap < total_woff) return 0;
    memset(buf, 0, total_woff);
    memcpy(buf, "wOFF", 4);
    wr_be32(buf + 4, 0x00010000u);  /* TrueType flavor */
    wr_be32(buf + 8, total_woff);   /* length */
    wr_be16(buf + 12, 1);           /* numTables */
    wr_be32(buf + 16, 12 + 16 + 8); /* totalSfntSize */
    wr_be16(buf + 20, 1);           /* majorVersion */
    /* Table entry: tag='head', offset=64, compLen=8, origLen=8, checksum=0x12345678 */
    memcpy(buf + 44, "head", 4);
    wr_be32(buf + 48, 64);
    wr_be32(buf + 52, 8);
    wr_be32(buf + 56, 8);
    wr_be32(buf + 60, 0x12345678u);
    memcpy(buf + 64, "ABCDEFGH", 8);
    return total_woff;
}

static void test_abi_layouts(void)
{
    CHECK(sizeof(DWRITE_FONT_AXIS_VALUE) == 8);
    CHECK(sizeof(DWRITE_FONT_AXIS_RANGE) == 12);
    CHECK(sizeof(DWRITE_GLYPH_IMAGE_DATA) == (sizeof(void *) == 8 ? 64 : 56));
    CHECK(sizeof(DWRITE_COLOR_GLYPH_RUN1) == (sizeof(void *) == 8 ? 96 : 72));
    CHECK(offsetof(DWRITE_COLOR_GLYPH_RUN1, glyphImageFormat) == (sizeof(void *) == 8 ? 88 : 64));
    CHECK(sizeof(DWRITE_FILE_FRAGMENT) == 16);
    CHECK(sizeof(DWRITE_BITMAP_DATA_BGRA32) == (sizeof(void *) == 8 ? 16 : 12));
    CHECK(sizeof(DWRITE_PAINT_COLOR) == 28);
    CHECK(sizeof(DWRITE_PAINT_ELEMENT) == 36);
    CHECK(sizeof(D2D1_GRADIENT_STOP) == 20);
}

static void test_factory_chain_and_origins(IDWriteFactory8 *f8)
{
    IDWriteFactory *f0 = NULL;
    IDWriteFactory1 *f1 = NULL;
    IDWriteFactory2 *f2 = NULL;
    IDWriteFactory3 *f3 = NULL;
    IDWriteFactory4 *f4 = NULL;
    IDWriteFactory5 *f5 = NULL;
    IDWriteFactory6 *f6 = NULL;
    IDWriteFactory7 *f7 = NULL;
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory, (void **)&f0) == S_OK && f0 != NULL);
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory1, (void **)&f1) == S_OK && f1 != NULL);
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory2, (void **)&f2) == S_OK && f2 != NULL);
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory3, (void **)&f3) == S_OK && f3 != NULL);
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory4, (void **)&f4) == S_OK && f4 != NULL);
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory5, (void **)&f5) == S_OK && f5 != NULL);
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory6, (void **)&f6) == S_OK && f6 != NULL);
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory7, (void **)&f7) == S_OK && f7 != NULL);

    /* Grab a system font face to test ComputeGlyphOrigins and TranslateColorGlyphRun */
    IDWriteFontCollection *coll = NULL;
    CHECK(IDWriteFactory_GetSystemFontCollection(f0, &coll, FALSE) == S_OK && coll != NULL);
    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFontFace *face = NULL;
    CHECK(IDWriteFontCollection_GetFontFamily(coll, 0, &fam) == S_OK && fam != NULL);
    CHECK(IDWriteFontFamily_GetFont(fam, 0, &font) == S_OK && font != NULL);
    CHECK(IDWriteFont_CreateFontFace(font, &face) == S_OK && face != NULL);

    UINT32 cps[3] = { 'A', 'B', 'C' };
    UINT16 glyphs[3] = { 0, 0, 0 };
    FLOAT adv[3] = { 10.0f, 12.0f, 8.0f };
    DWRITE_GLYPH_OFFSET offs[3] = { { 1.0f, 2.0f }, { 0.0f, 0.0f }, { -1.0f, 1.0f } };
    CHECK(IDWriteFontFace_GetGlyphIndices(face, cps, 3, glyphs) == S_OK);

    DWRITE_GLYPH_RUN run = { face, 16.0f, 3, glyphs, adv, offs, FALSE, 0 };
    D2D1_POINT_2F origin = { 100.0f, 50.0f };
    D2D1_POINT_2F pts[3] = {};
    /* Slot 1 of IDWriteFactory4: 3-arg ComputeGlyphOrigins_ */
    CHECK(IDWriteFactory4_ComputeGlyphOrigins_(f4, &run, origin, pts) == S_OK);
    CHECK(fabsf(pts[0].x - 101.0f) < 0.01f && fabsf(pts[0].y - 48.0f) < 0.01f);
    CHECK(fabsf(pts[1].x - 110.0f) < 0.01f && fabsf(pts[1].y - 50.0f) < 0.01f);
    CHECK(fabsf(pts[2].x - 121.0f) < 0.01f && fabsf(pts[2].y - 49.0f) < 0.01f);

    /* Slot 2 of IDWriteFactory4: 5-arg ComputeGlyphOrigins */
    memset(pts, 0, sizeof pts);
    CHECK(IDWriteFactory4_ComputeGlyphOrigins(f4, &run, DWRITE_MEASURING_MODE_NATURAL, origin, NULL, pts) == S_OK);
    CHECK(fabsf(pts[0].x - 101.0f) < 0.01f && fabsf(pts[2].x - 121.0f) < 0.01f);
    /* RTL: Win11 shifts the first glyph left by its design advance when fontFace != NULL */
    run.bidiLevel = 1;
    CHECK(IDWriteFactory4_ComputeGlyphOrigins_(f4, &run, origin, pts) == S_OK);
    {
        DWRITE_FONT_METRICS fm0 = {};
        DWRITE_GLYPH_METRICS gm0 = {};
        IDWriteFontFace_GetMetrics(face, &fm0);
        CHECK(IDWriteFontFace_GetDesignGlyphMetrics(face, glyphs, 1, &gm0, FALSE) == S_OK);
        FLOAT exp_x = origin.x - (16.0f * (FLOAT)gm0.advanceWidth / (FLOAT)fm0.designUnitsPerEm) - offs[0].advanceOffset;
        CHECK(fabsf(pts[0].x - exp_x) < 0.01f);
    }
    /* Error paths */
    CHECK(IDWriteFactory4_ComputeGlyphOrigins_(f4, NULL, origin, pts) == E_INVALIDARG);
    CHECK(IDWriteFactory4_ComputeGlyphOrigins_(f4, &run, origin, NULL) == E_INVALIDARG);
    CHECK(IDWriteFactory4_ComputeGlyphOrigins(f4, &run, (DWRITE_MEASURING_MODE)99, origin, NULL, pts) == E_INVALIDARG);

    /* TranslateColorGlyphRun (Factory4 + Factory8) */
    run.bidiLevel = 0;
    IDWriteColorGlyphRunEnumerator1 *cenum = (IDWriteColorGlyphRunEnumerator1 *)BAD_PTR;
    HRESULT hr = IDWriteFactory4_TranslateColorGlyphRun(f4, origin, &run, NULL,
        DWRITE_GLYPH_IMAGE_FORMATS_COLR, DWRITE_MEASURING_MODE_NATURAL, NULL, 0, &cenum);
    CHECK(hr == DWRITE_E_NOCOLOR || hr == S_OK);
    if (hr == S_OK && cenum) {
        BOOL has = FALSE;
        CHECK(IDWriteColorGlyphRunEnumerator1_MoveNext(cenum, &has) == S_OK);
        if (has) {
            const DWRITE_COLOR_GLYPH_RUN1 *r1 = NULL;
            CHECK(IDWriteColorGlyphRunEnumerator1_GetCurrentRun(cenum, &r1) == S_OK && r1 != NULL);
        }
        IDWriteColorGlyphRunEnumerator1_Release(cenum);
    } else {
        CHECK(cenum == NULL);
    }
    cenum = (IDWriteColorGlyphRunEnumerator1 *)BAD_PTR;
    hr = IDWriteFactory8_TranslateColorGlyphRun(f8, origin, &run, NULL,
        DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE, DWRITE_PAINT_FEATURE_LEVEL_COLR_V1,
        DWRITE_MEASURING_MODE_NATURAL, NULL, 0, &cenum);
    CHECK(hr == DWRITE_E_NOCOLOR || hr == S_OK);
    if (cenum) IDWriteColorGlyphRunEnumerator1_Release(cenum);
    /* Invalid feature level */
    cenum = (IDWriteColorGlyphRunEnumerator1 *)BAD_PTR;
    CHECK(IDWriteFactory8_TranslateColorGlyphRun(f8, origin, &run, NULL,
        DWRITE_GLYPH_IMAGE_FORMATS_COLR, (DWRITE_PAINT_FEATURE_LEVEL)99,
        DWRITE_MEASURING_MODE_NATURAL, NULL, 0, &cenum) == E_INVALIDARG && cenum == NULL);

    IDWriteFontFace_Release(face);
    IDWriteFont_Release(font);
    IDWriteFontFamily_Release(fam);
    IDWriteFontCollection_Release(coll);
    IDWriteFactory7_Release(f7);
    IDWriteFactory6_Release(f6);
    IDWriteFactory5_Release(f5);
    IDWriteFactory4_Release(f4);
    IDWriteFactory3_Release(f3);
    IDWriteFactory2_Release(f2);
    IDWriteFactory1_Release(f1);
    IDWriteFactory_Release(f0);
}

static void test_factory5_containers_and_loaders(IDWriteFactory8 *f8)
{
    IDWriteFactory5 *f5 = NULL;
    IDWriteFactory *f0 = NULL;
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory5, (void **)&f5) == S_OK);
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory, (void **)&f0) == S_OK);

    /* AnalyzeContainerType */
    CHECK(IDWriteFactory5_AnalyzeContainerType(f5, "wOFF1234", 8) == DWRITE_CONTAINER_TYPE_WOFF);
    CHECK(IDWriteFactory5_AnalyzeContainerType(f5, "wOF21234", 8) == DWRITE_CONTAINER_TYPE_WOFF2);
    CHECK(IDWriteFactory5_AnalyzeContainerType(f5, "OTTO1234", 8) == DWRITE_CONTAINER_TYPE_UNKNOWN);
    CHECK(IDWriteFactory5_AnalyzeContainerType(f5, "wO", 2) == DWRITE_CONTAINER_TYPE_UNKNOWN);
    CHECK(IDWriteFactory5_AnalyzeContainerType(f5, NULL, 0) == DWRITE_CONTAINER_TYPE_UNKNOWN);

    /* UnpackFontFile with valid WOFF 1.0 */
    BYTE woff[128];
    UINT32 woff_sz = build_test_woff(woff, sizeof woff);
    CHECK(woff_sz > 0);
    IDWriteFontFileStream *stream = (IDWriteFontFileStream *)BAD_PTR;
    CHECK(IDWriteFactory5_UnpackFontFile(f5, DWRITE_CONTAINER_TYPE_WOFF, woff, woff_sz, &stream) == S_OK && stream != NULL);
    UINT64 sfnt_sz = 0;
    CHECK(IDWriteFontFileStream_GetFileSize(stream, &sfnt_sz) == S_OK && sfnt_sz == 12 + 16 + 8);
    const void *frag = NULL; void *ctx = NULL;
    CHECK(IDWriteFontFileStream_ReadFileFragment(stream, &frag, 0, sfnt_sz, &ctx) == S_OK && frag != NULL);
    CHECK(memcmp((const BYTE *)frag + 12, "head", 4) == 0);
    CHECK(memcmp((const BYTE *)frag + 28, "ABCDEFGH", 8) == 0);
    IDWriteFontFileStream_ReleaseFileFragment(stream, ctx);
    IDWriteFontFileStream_Release(stream);

    /* UnpackFontFile error paths */
    stream = (IDWriteFontFileStream *)BAD_PTR;
    CHECK(IDWriteFactory5_UnpackFontFile(f5, DWRITE_CONTAINER_TYPE_UNKNOWN, woff, woff_sz, &stream) == DWRITE_E_FILEFORMAT && stream == NULL);
    stream = (IDWriteFontFileStream *)BAD_PTR;
    CHECK(IDWriteFactory5_UnpackFontFile(f5, DWRITE_CONTAINER_TYPE_WOFF, "BAD!", 4, &stream) == DWRITE_E_FILEFORMAT && stream == NULL);
    stream = (IDWriteFontFileStream *)BAD_PTR;
    CHECK(IDWriteFactory5_UnpackFontFile(f5, DWRITE_CONTAINER_TYPE_WOFF, NULL, 0, &stream) == E_INVALIDARG && stream == NULL);
    /* WOFF 1.0 numTables >= 4096 must be rejected (prevents 16-bit searchRange overflow) */
    BYTE bad_woff[64];
    memset(bad_woff, 0, sizeof bad_woff);
    memcpy(bad_woff, "wOFF", 4);
    wr_be32(bad_woff + 4, 0x00010000u);
    wr_be32(bad_woff + 8, sizeof bad_woff);
    wr_be16(bad_woff + 12, 4096);
    wr_be32(bad_woff + 16, 128);
    stream = (IDWriteFontFileStream *)BAD_PTR;
    CHECK(IDWriteFactory5_UnpackFontFile(f5, DWRITE_CONTAINER_TYPE_WOFF, bad_woff, sizeof bad_woff, &stream) == DWRITE_E_FILEFORMAT && stream == NULL);

    /* InMemoryFontFileLoader */
    IDWriteInMemoryFontFileLoader *mem_ldr = NULL;
    CHECK(IDWriteFactory5_CreateInMemoryFontFileLoader(f5, &mem_ldr) == S_OK && mem_ldr != NULL);
    CHECK(IDWriteInMemoryFontFileLoader_GetFileCount(mem_ldr) == 0);

    /* Read bytes of a real system font to test full in-memory font loading */
    IDWriteFontSet2 *sys_set = NULL;
    CHECK(IDWriteFactory7_GetSystemFontSet((IDWriteFactory7 *)f8, FALSE, &sys_set) == S_OK && sys_set != NULL);
    IDWriteFontFaceReference1 *sys_ref = NULL;
    IDWriteFontFile *sys_file = NULL;
    CHECK(IDWriteFontSet1_GetFontFaceReference((IDWriteFontSet1 *)sys_set, 0, &sys_ref) == S_OK && sys_ref != NULL);
    CHECK(IDWriteFontFaceReference1_GetFontFile(sys_ref, &sys_file) == S_OK && sys_file != NULL);
    const void *skey = NULL; UINT32 skey_sz = 0;
    IDWriteFontFileLoader *sldr = NULL;
    IDWriteFontFileStream *sstream = NULL;
    CHECK(IDWriteFontFile_GetReferenceKey(sys_file, &skey, &skey_sz) == S_OK);
    CHECK(IDWriteFontFile_GetLoader(sys_file, &sldr) == S_OK && sldr != NULL);
    CHECK(IDWriteFontFileLoader_CreateStreamFromKey(sldr, skey, skey_sz, &sstream) == S_OK && sstream != NULL);
    UINT64 real_sz = 0;
    CHECK(IDWriteFontFileStream_GetFileSize(sstream, &real_sz) == S_OK && real_sz > 64 && real_sz < (64u << 20));
    const void *real_ptr = NULL; void *real_ctx = NULL;
    CHECK(IDWriteFontFileStream_ReadFileFragment(sstream, &real_ptr, 0, real_sz, &real_ctx) == S_OK && real_ptr != NULL);

    /* Unregistered InMemoryFontFileLoader fails, yet Win11 26100 still retains slot 0 in GetFileCount */
    IDWriteFontFile *mem_file = (IDWriteFontFile *)BAD_PTR;
    CHECK(IDWriteInMemoryFontFileLoader_CreateInMemoryFontFileReference(mem_ldr, f0, real_ptr, (UINT32)real_sz, NULL, &mem_file) == E_INVALIDARG && mem_file == NULL);
    CHECK(IDWriteInMemoryFontFileLoader_GetFileCount(mem_ldr) == 1);

    /* Register and create in-memory font file (copied mode, owner == NULL) */
    CHECK(IDWriteFactory_RegisterFontFileLoader(f0, (IDWriteFontFileLoader *)mem_ldr) == S_OK);
    CHECK(IDWriteInMemoryFontFileLoader_CreateInMemoryFontFileReference(mem_ldr, f0, real_ptr, (UINT32)real_sz, NULL, &mem_file) == S_OK && mem_file != NULL);
    CHECK(IDWriteInMemoryFontFileLoader_GetFileCount(mem_ldr) == 2);

    BOOL sup = FALSE; DWRITE_FONT_FILE_TYPE ft = 0; DWRITE_FONT_FACE_TYPE fct = 0; UINT32 nfaces = 0;
    CHECK(IDWriteFontFile_Analyze(mem_file, &sup, &ft, &fct, &nfaces) == S_OK && sup && nfaces >= 1);
    IDWriteFontFace *mem_face = NULL;
    CHECK(IDWriteFactory_CreateFontFace(f0, fct, 1, &mem_file, 0, DWRITE_FONT_SIMULATIONS_NONE, &mem_face) == S_OK && mem_face != NULL);
    CHECK(IDWriteFontFace_GetGlyphCount(mem_face) > 0);
    IDWriteFontFace_Release(mem_face);
    IDWriteFontFile_Release(mem_file);

    /* Owner mode (owner != NULL): AddRefs owner */
    TestOwner owner = { { &owner_vtbl }, 1 };
    IDWriteFontFile *owned_file = NULL;
    CHECK(IDWriteInMemoryFontFileLoader_CreateInMemoryFontFileReference(mem_ldr, f0, real_ptr, (UINT32)real_sz, &owner.iface, &owned_file) == S_OK && owned_file != NULL);
    CHECK(owner.refs == 2);
    CHECK(IDWriteInMemoryFontFileLoader_GetFileCount(mem_ldr) == 3);
    IDWriteFontFile_Release(owned_file);
    CHECK(IDWriteFactory_UnregisterFontFileLoader(f0, (IDWriteFontFileLoader *)mem_ldr) == S_OK);
    IDWriteInMemoryFontFileLoader_Release(mem_ldr);
    CHECK(owner.refs == 1);

    IDWriteFontFileStream_ReleaseFileFragment(sstream, real_ctx);
    IDWriteFontFileStream_Release(sstream);
    IDWriteFontFileLoader_Release(sldr);
    IDWriteFontFile_Release(sys_file);
    IDWriteFontFaceReference1_Release(sys_ref);
    IDWriteFontSet2_Release(sys_set);

    /* RemoteFontFileLoader + RemoteFontFileStream + AsyncResult */
    IDWriteRemoteFontFileLoader *http_ldr = NULL;
    CHECK(IDWriteFactory5_CreateHttpFontFileLoader(f5, L"https://example.invalid/", L"X-Test: 1", &http_ldr) == S_OK && http_ldr != NULL);
    CHECK(IDWriteFactory_RegisterFontFileLoader(f0, (IDWriteFontFileLoader *)http_ldr) == S_OK);
    IDWriteFontFile *url_file = NULL;
    CHECK(IDWriteRemoteFontFileLoader_CreateFontFileReferenceFromUrl(http_ldr, f0, L"https://example.invalid/fonts", L"test.ttf", &url_file) == S_OK && url_file != NULL);
    const void *ukey = NULL; UINT32 ukey_sz = 0;
    CHECK(IDWriteFontFile_GetReferenceKey(url_file, &ukey, &ukey_sz) == S_OK && ukey != NULL);
    DWRITE_LOCALITY loc = DWRITE_LOCALITY_LOCAL;
    CHECK(IDWriteRemoteFontFileLoader_GetLocalityFromKey(http_ldr, ukey, ukey_sz, &loc) == S_OK && loc == DWRITE_LOCALITY_REMOTE);
    IDWriteRemoteFontFileStream *rstream = NULL;
    CHECK(IDWriteRemoteFontFileLoader_CreateRemoteStreamFromKey(http_ldr, ukey, ukey_sz, &rstream) == S_OK && rstream != NULL);
    CHECK(IDWriteRemoteFontFileStream_GetLocality(rstream) == DWRITE_LOCALITY_REMOTE);
    UINT64 lsz = 999;
    CHECK(IDWriteRemoteFontFileStream_GetLocalFileSize(rstream, &lsz) == S_OK && lsz == 0);
    BOOL is_loc = TRUE; UINT64 partial = 999;
    CHECK(IDWriteRemoteFontFileStream_GetFileFragmentLocality(rstream, 0, 1024, &is_loc, &partial) == S_OK && !is_loc && partial == 0);
    DWRITE_FILE_FRAGMENT frag_req = { 0, 1024 };
    IDWriteAsyncResult *ares = NULL;
    CHECK(IDWriteRemoteFontFileStream_BeginDownload(rstream, NULL, &frag_req, 1, &ares) == S_OK && ares != NULL);
    HANDLE hwait = IDWriteAsyncResult_GetWaitHandle(ares);
    CHECK(hwait != NULL && WaitForSingleObject(hwait, 1000) == WAIT_OBJECT_0);
    CHECK(IDWriteAsyncResult_GetResult(ares) == DWRITE_E_DOWNLOADFAILED);
    IDWriteAsyncResult_Release(ares);
    IDWriteRemoteFontFileStream_Release(rstream);
    IDWriteFontFile_Release(url_file);
    CHECK(IDWriteFactory_UnregisterFontFileLoader(f0, (IDWriteFontFileLoader *)http_ldr) == S_OK);
    IDWriteRemoteFontFileLoader_Release(http_ldr);

    IDWriteFactory_Release(f0);
    IDWriteFactory5_Release(f5);
}

static void test_fontface_resource_paint_and_collections(IDWriteFactory8 *f8)
{
    IDWriteFactory6 *f6 = NULL;
    IDWriteFactory7 *f7 = NULL;
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory6, (void **)&f6) == S_OK);
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory7, (void **)&f7) == S_OK);

    /* IDWriteFontCollection2 & IDWriteFontCollection3 */
    IDWriteFontCollection3 *c3 = NULL;
    CHECK(IDWriteFactory7_GetSystemFontCollection(f7, FALSE, DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC, &c3) == S_OK && c3 != NULL);
    CHECK(IDWriteFontCollection3_GetFontFamilyModel(c3) == DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC);
    HANDLE ev = IDWriteFontCollection3_GetExpirationEvent(c3);
    CHECK(ev != NULL && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);

    IDWriteFontCollection2 *c2 = NULL;
    CHECK(IDWriteFactory6_GetSystemFontCollection(f6, FALSE, DWRITE_FONT_FAMILY_MODEL_WEIGHT_STRETCH_STYLE, &c2) == S_OK && c2 != NULL);
    CHECK(IDWriteFontCollection2_GetFontFamilyModel(c2) == DWRITE_FONT_FAMILY_MODEL_WEIGHT_STRETCH_STYLE);

    IDWriteFontSet1 *coll_fs = NULL;
    CHECK(IDWriteFontCollection2_GetFontSet(c2, &coll_fs) == S_OK && coll_fs != NULL);
    CHECK(IDWriteFontSet1_GetFontCount(coll_fs) > 0);
    IDWriteFontSet1_Release(coll_fs);

    /* IDWriteFontFamily2 & IDWriteFontList2 */
    IDWriteFontFamily2 *fam2 = NULL;
    CHECK(IDWriteFontCollection2_GetFontFamily(c2, 0, &fam2) == S_OK && fam2 != NULL);
    IDWriteLocalizedStrings *fnames = NULL;
    CHECK(IDWriteFontFamily2_GetFamilyNames(fam2, &fnames) == S_OK && fnames != NULL);
    WCHAR fam_buf[128] = { 0 };
    CHECK(IDWriteLocalizedStrings_GetString(fnames, 0, fam_buf, 128) == S_OK && fam_buf[0] != 0);
    IDWriteLocalizedStrings_Release(fnames);

    DWRITE_FONT_AXIS_VALUE ax[2] = {
        { DWRITE_FONT_AXIS_TAG_WEIGHT, 700.0f },
        { DWRITE_FONT_AXIS_TAG_WIDTH, 100.0f }
    };
    IDWriteFontList2 *flist2 = NULL;
    CHECK(IDWriteFontFamily2_GetMatchingFonts(fam2, ax, 2, &flist2) == S_OK && flist2 != NULL);
    CHECK(IDWriteFontList2_GetFontCount(flist2) >= 1);
    IDWriteFontSet1 *fl_fs = NULL;
    CHECK(IDWriteFontList2_GetFontSet(flist2, &fl_fs) == S_OK && fl_fs != NULL);
    CHECK(IDWriteFontSet1_GetFontCount(fl_fs) == IDWriteFontList2_GetFontCount(flist2));
    IDWriteFontSet1_Release(fl_fs);
    IDWriteFontList2_Release(flist2);

    /* Family2 tear-off QI to IDWriteFontList2 */
    IDWriteFontList2 *fam_as_list2 = NULL;
    CHECK(IDWriteFontFamily2_QueryInterface(fam2, &IID_IDWriteFontList2, (void **)&fam_as_list2) == S_OK && fam_as_list2 != NULL);
    CHECK(IDWriteFontList2_GetFontSet(fam_as_list2, &fl_fs) == S_OK && fl_fs != NULL);
    CHECK(IDWriteFontSet1_GetFontCount(fl_fs) == IDWriteFontFamily2_GetFontCount(fam2));
    IDWriteFontSet1_Release(fl_fs);
    IDWriteFontList2_Release(fam_as_list2);

    /* Collection2::GetMatchingFonts (existing + missing family) */
    CHECK(IDWriteFontCollection2_GetMatchingFonts(c2, fam_buf, ax, 2, &flist2) == S_OK && flist2 != NULL);
    CHECK(IDWriteFontList2_GetFontCount(flist2) >= 1);
    IDWriteFontList2_Release(flist2);
    CHECK(IDWriteFontCollection2_GetMatchingFonts(c2, L"NoSuchFamily_1186_XYZ", ax, 2, &flist2) == S_OK && flist2 != NULL);
    CHECK(IDWriteFontList2_GetFontCount(flist2) == 0);
    IDWriteFontList2_Release(flist2);

    /* FontFace4 / 5 / 6 / 7 + FontResource + FontFaceReference1 + PaintReader */
    IDWriteFont3 *font3 = NULL;
    CHECK(IDWriteFontFamily1_GetFont((IDWriteFontFamily1 *)fam2, 0, &font3) == S_OK && font3 != NULL);
    IDWriteFontFace3 *ff3 = NULL;
    CHECK(IDWriteFont3_CreateFontFace(font3, &ff3) == S_OK && ff3 != NULL);
    IDWriteFontFace4 *ff4 = NULL;
    IDWriteFontFace5 *ff5 = NULL;
    IDWriteFontFace6 *ff6 = NULL;
    IDWriteFontFace7 *ff7 = NULL;
    IDWriteFontFaceReference1 *ref_qi = NULL;
    CHECK(IDWriteFontFace3_QueryInterface(ff3, &IID_IDWriteFontFace4, (void **)&ff4) == S_OK && ff4 != NULL);
    CHECK(IDWriteFontFace3_QueryInterface(ff3, &IID_IDWriteFontFace5, (void **)&ff5) == S_OK && ff5 != NULL);
    CHECK(IDWriteFontFace3_QueryInterface(ff3, &IID_IDWriteFontFace6, (void **)&ff6) == S_OK && ff6 != NULL);
    CHECK(IDWriteFontFace3_QueryInterface(ff3, &IID_IDWriteFontFace7, (void **)&ff7) == S_OK && ff7 != NULL);
    CHECK(IDWriteFontFace3_QueryInterface(ff3, &IID_IDWriteFontFaceReference1, (void **)&ref_qi) == S_OK && ref_qi != NULL);

    /* IDWriteFontFace4 */
    DWRITE_GLYPH_IMAGE_FORMATS face_fmts = IDWriteFontFace4_GetGlyphImageFormats(ff4);
    CHECK((face_fmts & (DWRITE_GLYPH_IMAGE_FORMATS_TRUETYPE | DWRITE_GLYPH_IMAGE_FORMATS_CFF)) != 0);
    DWRITE_GLYPH_IMAGE_FORMATS gfmts = DWRITE_GLYPH_IMAGE_FORMATS_NONE;
    /* Win11 26100 (S139-RP-01): 4-arg GetGlyphImageFormats returns S_OK + NONE (0) for monochrome TrueType glyphs
     * and inverted ppem ranges, while 0-arg GetGlyphImageFormats() reports face-level TRUETYPE/CFF. */
    CHECK(IDWriteFontFace4_GetGlyphImageFormats_(ff4, 1, 8, 64, &gfmts) == S_OK && gfmts == DWRITE_GLYPH_IMAGE_FORMATS_NONE);
    CHECK(IDWriteFontFace4_GetGlyphImageFormats_(ff4, 1, 64, 8, &gfmts) == S_OK && gfmts == DWRITE_GLYPH_IMAGE_FORMATS_NONE);
    DWRITE_GLYPH_IMAGE_DATA img = {};
    void *img_ctx = BAD_PTR;
    CHECK(IDWriteFontFace4_GetGlyphImageData(ff4, 1, 16, DWRITE_GLYPH_IMAGE_FORMATS_PNG, &img, &img_ctx) == S_OK && img.imageData == NULL && img_ctx == NULL);
    CHECK(IDWriteFontFace4_GetGlyphImageData(ff4, 1, 16, DWRITE_GLYPH_IMAGE_FORMATS_TRUETYPE, &img, &img_ctx) == E_INVALIDARG);
    IDWriteFontFace4_ReleaseGlyphImageData(ff4, NULL);
    IDWriteFontFace4_ReleaseGlyphImageData(ff4, (void *)(ULONG_PTR)0x1234); /* forged non-NULL context must not crash */

    /* IDWriteFontFace5 */
    UINT32 nax = IDWriteFontFace5_GetFontAxisValueCount(ff5);
    CHECK(nax >= 4);
    DWRITE_FONT_AXIS_VALUE fav[16] = {};
    CHECK(IDWriteFontFace5_GetFontAxisValues(ff5, fav, nax) == S_OK);
    CHECK(IDWriteFontFace5_GetFontAxisValues(ff5, fav, 1) == E_INVALIDARG);
    CHECK(IDWriteFontFace5_Equals(ff5, (IDWriteFontFace *)ff3) == TRUE);
    CHECK(IDWriteFontFace5_Equals(ff5, NULL) == FALSE);

    /* IDWriteFontResource */
    IDWriteFontResource *res = NULL;
    CHECK(IDWriteFontFace5_GetFontResource(ff5, &res) == S_OK && res != NULL);
    IDWriteFontFile *rfile = NULL;
    CHECK(IDWriteFontResource_GetFontFile(res, &rfile) == S_OK && rfile != NULL);
    UINT32 rnax = IDWriteFontResource_GetFontAxisCount(res);
    CHECK(rnax >= 4 && rnax <= 16);
    DWRITE_FONT_AXIS_VALUE def_ax[16] = {};
    DWRITE_FONT_AXIS_RANGE rng_ax[16] = {};
    CHECK(IDWriteFontResource_GetDefaultFontAxisValues(res, def_ax, rnax) == S_OK);
    CHECK(IDWriteFontResource_GetFontAxisRanges(res, rng_ax, rnax) == S_OK);
    (void)IDWriteFontResource_GetFontAxisAttributes(res, 0);
    IDWriteLocalizedStrings *anames = NULL;
    CHECK(IDWriteFontResource_GetAxisNames(res, 0, &anames) == S_OK && anames != NULL && IDWriteLocalizedStrings_GetCount(anames) >= 1);
    IDWriteLocalizedStrings_Release(anames);
    CHECK(IDWriteFontResource_GetAxisValueNameCount(res, 0) >= 1);
    DWRITE_FONT_AXIS_RANGE vrng = {};
    CHECK(IDWriteFontResource_GetAxisValueNames(res, 0, 0, &vrng, &anames) == S_OK && anames != NULL);
    IDWriteLocalizedStrings_Release(anames);
    (void)IDWriteFontResource_HasVariations(res);

    IDWriteFontFace5 *res_ff5 = NULL;
    CHECK(IDWriteFontResource_CreateFontFace(res, DWRITE_FONT_SIMULATIONS_NONE, ax, 2, &res_ff5) == S_OK && res_ff5 != NULL);
    CHECK(IDWriteFontFace5_Equals(ff5, (IDWriteFontFace *)res_ff5) == TRUE);
    IDWriteFontFace5_Release(res_ff5);

    IDWriteFontFaceReference1 *res_ref1 = NULL;
    CHECK(IDWriteFontResource_CreateFontFaceReference(res, DWRITE_FONT_SIMULATIONS_BOLD, ax, 2, &res_ref1) == S_OK && res_ref1 != NULL);
    CHECK(IDWriteFontFaceReference1_GetFontAxisValueCount(res_ref1) == 2);
    DWRITE_FONT_AXIS_VALUE got_ax[2] = {};
    CHECK(IDWriteFontFaceReference1_GetFontAxisValues(res_ref1, got_ax, 2) == S_OK);
    CHECK(got_ax[0].axisTag == DWRITE_FONT_AXIS_TAG_WEIGHT && fabsf(got_ax[0].value - 700.0f) < 0.01f);
    CHECK(IDWriteFontFaceReference1_CreateFontFace(res_ref1, &res_ff5) == S_OK && res_ff5 != NULL);
    CHECK(IDWriteFontFace5_Equals(ff5, (IDWriteFontFace *)res_ff5) == FALSE); /* bold sim differs */
    IDWriteFontFace5_Release(res_ff5);
    IDWriteFontFaceReference1_Release(res_ref1);

    /* Factory6::CreateFontResource + CreateFontFaceReference */
    IDWriteFontResource *f6_res = NULL;
    CHECK(IDWriteFactory6_CreateFontResource(f6, rfile, IDWriteFontResource_GetFontFaceIndex(res), &f6_res) == S_OK && f6_res != NULL);
    CHECK(IDWriteFontResource_GetFontAxisCount(f6_res) == rnax);
    IDWriteFontResource_Release(f6_res);
    CHECK(IDWriteFactory6_CreateFontFaceReference(f6, rfile, 0, DWRITE_FONT_SIMULATIONS_NONE, ax, 2, &res_ref1) == S_OK && res_ref1 != NULL);
    CHECK(IDWriteFontFaceReference1_GetFontAxisValueCount(res_ref1) == 2);
    IDWriteFontFaceReference1_Release(res_ref1);
    res_ref1 = (IDWriteFontFaceReference1 *)BAD_PTR;
    CHECK(IDWriteFactory6_CreateFontFaceReference(f6, rfile, 0, DWRITE_FONT_SIMULATIONS_NONE, ax, 0x40000000u, &res_ref1) == E_INVALIDARG && res_ref1 == NULL);
    res_ref1 = (IDWriteFontFaceReference1 *)BAD_PTR;
    CHECK(IDWriteFactory6_CreateFontFaceReference(f6, rfile, 0, DWRITE_FONT_SIMULATIONS_NONE, (const DWRITE_FONT_AXIS_VALUE *)BAD_PTR, 1, &res_ref1) == E_INVALIDARG && res_ref1 == NULL);
    IDWriteFontFile_Release(rfile);
    IDWriteFontResource_Release(res);

    /* IDWriteFontFace6 */
    IDWriteLocalizedStrings *n6 = NULL;
    CHECK(IDWriteFontFace6_GetFamilyNames(ff6, DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC, &n6) == S_OK && n6 != NULL);
    IDWriteLocalizedStrings_Release(n6);
    CHECK(IDWriteFontFace6_GetFaceNames(ff6, DWRITE_FONT_FAMILY_MODEL_WEIGHT_STRETCH_STYLE, &n6) == S_OK && n6 != NULL);
    IDWriteLocalizedStrings_Release(n6);
    CHECK(IDWriteFontFace6_GetFamilyNames(ff6, (DWRITE_FONT_FAMILY_MODEL)99, &n6) == E_INVALIDARG && n6 == NULL);

    /* IDWriteFontFace7 + IDWritePaintReader */
    DWRITE_PAINT_FEATURE_LEVEL pfl = IDWriteFontFace7_GetPaintFeatureLevel(ff7, DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE);
    CHECK(pfl >= DWRITE_PAINT_FEATURE_LEVEL_NONE && pfl <= DWRITE_PAINT_FEATURE_LEVEL_COLR_V1);
    CHECK(IDWriteFontFace7_GetPaintFeatureLevel(ff7, DWRITE_GLYPH_IMAGE_FORMATS_TRUETYPE) == DWRITE_PAINT_FEATURE_LEVEL_NONE);
    IDWritePaintReader *pr = NULL;
    CHECK(IDWriteFontFace7_CreatePaintReader(ff7, DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE, DWRITE_PAINT_FEATURE_LEVEL_COLR_V1, &pr) == S_OK && pr != NULL);
    DWRITE_COLOR_F tc = { 0.2f, 0.4f, 0.6f, 1.0f };
    CHECK(IDWritePaintReader_SetTextColor(pr, &tc) == S_OK);
    CHECK(IDWritePaintReader_SetColorPaletteIndex(pr, 0) == S_OK);
    CHECK(IDWritePaintReader_SetCustomColorPalette(pr, &tc, 1) == S_OK);
    CHECK(IDWritePaintReader_SetCustomColorPalette(pr, (const DWRITE_COLOR_F *)BAD_PTR, 1) == E_INVALIDARG);
    CHECK(IDWritePaintReader_SetCustomColorPalette(pr, &tc, 100000) == E_INVALIDARG);
    {
        DWRITE_COLOR_F *big_pal = (DWRITE_COLOR_F *)calloc(65537, sizeof(DWRITE_COLOR_F));
        CHECK(big_pal != NULL);
        if (big_pal) {
            big_pal[0] = tc;
            CHECK(IDWritePaintReader_SetCustomColorPalette(pr, big_pal, 65537) == S_OK);
            free(big_pal);
        }
        CHECK(IDWritePaintReader_SetCustomColorPalette(pr, &tc, 1) == S_OK);
    }
    DWRITE_PAINT_ELEMENT pel = {};
    D2D_RECT_F cbox = {};
    DWRITE_PAINT_ATTRIBUTES pattrs = DWRITE_PAINT_ATTRIBUTES_NONE;
    CHECK(IDWritePaintReader_SetCurrentGlyph(pr, 0, &pel, sizeof pel, &cbox, &pattrs) == S_OK);
    CHECK(IDWritePaintReader_SetCurrentGlyph(pr, 0, &pel, 4, &cbox, &pattrs) == E_INVALIDARG);
    if (pel.paintType == DWRITE_PAINT_TYPE_LAYERS && pel.paint.layers.childCount > 0) {
        DWRITE_PAINT_ELEMENT child = {};
        CHECK(IDWritePaintReader_MoveToFirstChild(pr, &child, sizeof child) == S_OK);
        CHECK(IDWritePaintReader_MoveToParent(pr) == S_OK);
    } else {
        CHECK(IDWritePaintReader_MoveToFirstChild(pr, &pel, sizeof pel) == DWRITE_E_NOFONT);
        CHECK(IDWritePaintReader_MoveToNextSibling(pr, &pel, sizeof pel) == DWRITE_E_NOFONT);
        CHECK(IDWritePaintReader_MoveToParent(pr) == S_OK);
    }
    CHECK(IDWritePaintReader_GetGradientStops(pr, 0, 0, NULL) == S_OK);
    CHECK(IDWritePaintReader_GetGradientStopColors(pr, 0, 0, NULL) == S_OK);
    IDWritePaintReader_Release(pr);

    IDWriteFontFaceReference1_Release(ref_qi);
    IDWriteFontFace7_Release(ff7);
    IDWriteFontFace6_Release(ff6);
    IDWriteFontFace5_Release(ff5);
    IDWriteFontFace4_Release(ff4);
    IDWriteFontFace3_Release(ff3);
    IDWriteFont3_Release(font3);
    IDWriteFontFamily2_Release(fam2);
    IDWriteFontCollection2_Release(c2);
    IDWriteFontCollection3_Release(c3);
    IDWriteFactory7_Release(f7);
    IDWriteFactory6_Release(f6);
}

static void test_fontsets_and_builders(IDWriteFactory8 *f8)
{
    IDWriteFactory5 *f5 = NULL;
    IDWriteFactory6 *f6 = NULL;
    IDWriteFactory7 *f7 = NULL;
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory5, (void **)&f5) == S_OK);
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory6, (void **)&f6) == S_OK);
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory7, (void **)&f7) == S_OK);

    IDWriteFontSet1 *fs1 = NULL;
    IDWriteFontSet2 *fs2 = NULL;
    IDWriteFontSet3 *fs3 = NULL;
    IDWriteFontSet4 *fs4 = NULL;
    CHECK(IDWriteFactory6_GetSystemFontSet(f6, FALSE, &fs1) == S_OK && fs1 != NULL);
    CHECK(IDWriteFactory7_GetSystemFontSet(f7, FALSE, &fs2) == S_OK && fs2 != NULL);
    CHECK(IDWriteFontSet2_QueryInterface(fs2, &IID_IDWriteFontSet3, (void **)&fs3) == S_OK && fs3 != NULL);
    CHECK(IDWriteFontSet2_QueryInterface(fs2, &IID_IDWriteFontSet4, (void **)&fs4) == S_OK && fs4 != NULL);

    UINT32 total = IDWriteFontSet1_GetFontCount(fs1);
    CHECK(total > 0);

    /* IDWriteFontSet2::GetExpirationEvent */
    HANDLE ev = IDWriteFontSet2_GetExpirationEvent(fs2);
    CHECK(ev != NULL && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);

    /* IDWriteFontSet3: source type & name */
    CHECK(IDWriteFontSet3_GetFontSourceType(fs3, 0) == DWRITE_FONT_SOURCE_TYPE_PER_MACHINE);
    UINT32 slen = IDWriteFontSet3_GetFontSourceNameLength(fs3, 0);
    CHECK(slen > 0 && slen < 1024);
    WCHAR src_path[1024] = { 0 };
    CHECK(IDWriteFontSet3_GetFontSourceName(fs3, 0, src_path, 2) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(IDWriteFontSet3_GetFontSourceName(fs3, 0, src_path, slen + 1) == S_OK && src_path[0] != 0);
    CHECK(IDWriteFontSet3_GetFontSourceName(fs3, total + 10, src_path, 1024) == E_INVALIDARG);

    /* IDWriteFontSet1: all 13 methods including overload slots */
    IDWriteFontSet1 *sub = NULL;
    CHECK(IDWriteFontSet1_GetFirstFontResources(fs1, &sub) == S_OK && sub != NULL);
    CHECK(IDWriteFontSet1_GetFontCount(sub) > 0 && IDWriteFontSet1_GetFontCount(sub) <= total);
    IDWriteFontSet1_Release(sub);

    UINT32 pick[1] = { 0 };
    CHECK(IDWriteFontSet1_GetFilteredFonts__(fs1, pick, 1, &sub) == S_OK && sub != NULL && IDWriteFontSet1_GetFontCount(sub) == 1);
    IDWriteFontSet1_Release(sub);
    sub = (IDWriteFontSet1 *)BAD_PTR;
    CHECK(IDWriteFontSet1_GetFilteredFonts__(fs1, pick, 100000, &sub) == E_INVALIDARG && sub == NULL);
    {
        UINT32 *big_pick = (UINT32 *)calloc(65537, sizeof(UINT32));
        CHECK(big_pick != NULL);
        if (big_pick) {
            sub = NULL;
            CHECK(IDWriteFontSet1_GetFilteredFonts__(fs1, big_pick, 65537, &sub) == S_OK && sub != NULL && IDWriteFontSet1_GetFontCount(sub) == 65537);
            if (sub) IDWriteFontSet1_Release(sub);
            free(big_pick);
        }
    }
    sub = (IDWriteFontSet1 *)BAD_PTR;
    CHECK(IDWriteFontSet1_GetFilteredFonts__(fs1, (const UINT32 *)BAD_PTR, 1, &sub) == E_INVALIDARG && sub == NULL);

    DWRITE_FONT_AXIS_RANGE wrng = { DWRITE_FONT_AXIS_TAG_WEIGHT, 100.0f, 900.0f };
    CHECK(IDWriteFontSet1_GetFilteredFonts_(fs1, &wrng, 1, TRUE, &sub) == S_OK && sub != NULL && IDWriteFontSet1_GetFontCount(sub) > 0);
    IDWriteFontSet1_Release(sub);

    UINT32 actual = 0;
    CHECK(IDWriteFontSet1_GetFilteredFontIndices_(fs1, &wrng, 1, TRUE, NULL, 0, &actual) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && actual > 0);
    UINT32 *idx_buf = (UINT32 *)malloc(actual * sizeof(UINT32));
    CHECK(idx_buf != NULL);
    CHECK(IDWriteFontSet1_GetFilteredFontIndices_(fs1, &wrng, 1, TRUE, idx_buf, actual, &actual) == S_OK && actual > 0);
    free(idx_buf);

    /* GetPropertyValues -> GetFilteredFonts(props) + GetFilteredFontIndices(props) + GetMatchingFonts */
    BOOL exists = FALSE;
    IDWriteLocalizedStrings *ls = NULL;
    CHECK(IDWriteFontSet_GetPropertyValues((IDWriteFontSet *)fs1, 0, DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME, &exists, &ls) == S_OK && exists && ls != NULL);
    WCHAR fam0[128] = { 0 };
    CHECK(IDWriteLocalizedStrings_GetString(ls, 0, fam0, 128) == S_OK);
    IDWriteLocalizedStrings_Release(ls);

    DWRITE_FONT_PROPERTY prop = { DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME, fam0, NULL };
    CHECK(IDWriteFontSet1_GetFilteredFonts(fs1, &prop, 1, FALSE, &sub) == S_OK && sub != NULL && IDWriteFontSet1_GetFontCount(sub) >= 1);
    IDWriteFontSet1_Release(sub);

    actual = 0;
    CHECK(IDWriteFontSet1_GetFilteredFontIndices(fs1, &prop, 1, FALSE, NULL, 0, &actual) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && actual >= 1);
    UINT32 p_indices[64] = {};
    UINT32 cap = actual < 64 ? actual : 64;
    HRESULT ihr = IDWriteFontSet1_GetFilteredFontIndices(fs1, &prop, 1, FALSE, p_indices, cap, &actual);
    CHECK(ihr == S_OK || ihr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));

    DWRITE_FONT_AXIS_VALUE qax = { DWRITE_FONT_AXIS_TAG_WEIGHT, 400.0f };
    CHECK(IDWriteFontSet1_GetMatchingFonts(fs1, &prop, &qax, 1, &sub) == S_OK && sub != NULL && IDWriteFontSet1_GetFontCount(sub) >= 1);
    IDWriteFontSet1_Release(sub);

    /* GetFontAxisRanges (both overloads) */
    UINT32 nrange = 0;
    CHECK(IDWriteFontSet1_GetFontAxisRanges_(fs1, 0, NULL, 0, &nrange) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && nrange >= 4);
    DWRITE_FONT_AXIS_RANGE frngs[16] = {};
    CHECK(IDWriteFontSet1_GetFontAxisRanges_(fs1, 0, frngs, nrange, &nrange) == S_OK);
    UINT32 all_nrange = 0;
    CHECK(IDWriteFontSet1_GetFontAxisRanges(fs1, NULL, 0, &all_nrange) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && all_nrange >= 4);
    CHECK(IDWriteFontSet1_GetFontAxisRanges(fs1, frngs, all_nrange < 16 ? all_nrange : 16, &all_nrange) == S_OK || all_nrange > 16);

    /* GetFontFaceReference, CreateFontResource, CreateFontFace, GetFontLocality */
    IDWriteFontFaceReference1 *ref1 = NULL;
    IDWriteFontResource *res = NULL;
    IDWriteFontFace5 *ff5 = NULL;
    CHECK(IDWriteFontSet1_GetFontFaceReference(fs1, 0, &ref1) == S_OK && ref1 != NULL);
    CHECK(IDWriteFontSet1_CreateFontResource(fs1, 0, &res) == S_OK && res != NULL);
    CHECK(IDWriteFontSet1_CreateFontFace(fs1, 0, &ff5) == S_OK && ff5 != NULL);
    CHECK(IDWriteFontSet1_GetFontLocality(fs1, 0) == DWRITE_LOCALITY_LOCAL);
    IDWriteFontFace5_Release(ff5);
    IDWriteFontResource_Release(res);

    /* IDWriteFontSet4 */
    DWRITE_FONT_AXIS_VALUE in_ax[1] = { { DWRITE_FONT_AXIS_TAG_WEIGHT, 650.0f } };
    DWRITE_FONT_AXIS_VALUE out_ax[5] = {};
    UINT32 nconv = IDWriteFontSet4_ConvertWeightStretchStyleToFontAxisValues(fs4, in_ax, 1,
        DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_STRETCH_CONDENSED, DWRITE_FONT_STYLE_ITALIC, 14.0f, out_ax);
    CHECK(nconv == 3); /* wdth, ital, opsz (wght already in input) */
    IDWriteFontSet4 *m4 = NULL;
    CHECK(IDWriteFontSet4_GetMatchingFonts(fs4, fam0, &qax, 1, DWRITE_FONT_SIMULATIONS_NONE, &m4) == S_OK && m4 != NULL && IDWriteFontSet4_GetFontCount(m4) >= 1);
    IDWriteFontSet4_Release(m4);

    /* IDWriteFontSetBuilder1 & IDWriteFontSetBuilder2 */
    IDWriteFontSetBuilder1 *b1 = NULL;
    IDWriteFontSetBuilder2 *b2 = NULL;
    CHECK(IDWriteFactory5_CreateFontSetBuilder(f5, &b1) == S_OK && b1 != NULL);
    CHECK(IDWriteFactory6_CreateFontSetBuilder(f6, &b2) == S_OK && b2 != NULL);

    IDWriteFontFile *ffile = NULL;
    CHECK(IDWriteFontFaceReference1_GetFontFile(ref1, &ffile) == S_OK && ffile != NULL);
    CHECK(IDWriteFontSetBuilder1_AddFontFile(b1, ffile) == S_OK);
    IDWriteFontSet *built1 = NULL;
    CHECK(IDWriteFontSetBuilder1_CreateFontSet(b1, &built1) == S_OK && built1 != NULL && IDWriteFontSet_GetFontCount(built1) >= 1);
    IDWriteFontSet_Release(built1);

    DWRITE_FONT_PROPERTY custom_props[1] = { { DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME, L"CustomTestFam1186", L"en-us" } };
    CHECK(IDWriteFontSetBuilder2_AddFont(b2, ffile, 0, DWRITE_FONT_SIMULATIONS_NONE, &qax, 1, &wrng, 1, custom_props, 1) == S_OK);
    CHECK(IDWriteFontSetBuilder2_AddFont(b2, ffile, 0, DWRITE_FONT_SIMULATIONS_NONE, &qax, 0x40000000u, NULL, 0, NULL, 0) == E_INVALIDARG);
    {
        DWRITE_FONT_AXIS_VALUE *big_qax = (DWRITE_FONT_AXIS_VALUE *)malloc(10001 * sizeof(DWRITE_FONT_AXIS_VALUE));
        CHECK(big_qax != NULL);
        if (big_qax) {
            for (UINT32 bi = 0; bi < 10001; bi++) big_qax[bi] = qax;
            CHECK(IDWriteFontSetBuilder2_AddFont(b2, ffile, 0, DWRITE_FONT_SIMULATIONS_NONE, big_qax, 10001, NULL, 0, custom_props, 1) == S_OK);
            free(big_qax);
        }
    }
    CHECK(IDWriteFontSetBuilder2_AddFont(b2, ffile, 0, DWRITE_FONT_SIMULATIONS_NONE, (const DWRITE_FONT_AXIS_VALUE *)BAD_PTR, 1, NULL, 0, NULL, 0) == E_INVALIDARG);
    CHECK(IDWriteFontSetBuilder2_AddFontFile(b2, src_path) == S_OK);
    IDWriteFontSet *built2 = NULL;
    CHECK(IDWriteFontSetBuilder2_CreateFontSet(b2, &built2) == S_OK && built2 != NULL && IDWriteFontSet_GetFontCount(built2) >= 2);
    /* CreateFontCollectionFromFontSet (Factory6) */
    IDWriteFontCollection2 *fc2 = NULL;
    CHECK(IDWriteFactory6_CreateFontCollectionFromFontSet(f6, built2, DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC, &fc2) == S_OK && fc2 != NULL);
    CHECK(IDWriteFontCollection2_GetFontFamilyModel(fc2) == DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC);
    UINT32 fidx = 0; BOOL fex = FALSE;
    CHECK(IDWriteFontCollection2_FindFamilyName(fc2, L"CustomTestFam1186", &fidx, &fex) == S_OK && fex);
    IDWriteFontCollection2_Release(fc2);
    IDWriteFontSet_Release(built2);

    IDWriteFontFile_Release(ffile);
    IDWriteFontSetBuilder2_Release(b2);
    IDWriteFontSetBuilder1_Release(b1);
    IDWriteFontFaceReference1_Release(ref1);
    IDWriteFontSet4_Release(fs4);
    IDWriteFontSet3_Release(fs3);
    IDWriteFontSet2_Release(fs2);
    IDWriteFontSet1_Release(fs1);
    IDWriteFactory7_Release(f7);
    IDWriteFactory6_Release(f6);
    IDWriteFactory5_Release(f5);
}

static void test_bitmap_render_target_fallback_and_layout4(IDWriteFactory8 *f8)
{
    IDWriteFactory *f0 = NULL;
    IDWriteFactory2 *f2 = NULL;
    IDWriteFactory6 *f6 = NULL;
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory, (void **)&f0) == S_OK);
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory2, (void **)&f2) == S_OK);
    CHECK(IDWriteFactory8_QueryInterface(f8, &IID_IDWriteFactory6, (void **)&f6) == S_OK);

    /* IDWriteBitmapRenderTarget2 & 3 */
    IDWriteGdiInterop *gdi = NULL;
    CHECK(IDWriteFactory_GetGdiInterop(f0, &gdi) == S_OK && gdi != NULL);
    IDWriteBitmapRenderTarget *rt0 = NULL;
    CHECK(IDWriteGdiInterop_CreateBitmapRenderTarget(gdi, NULL, 64, 32, &rt0) == S_OK && rt0 != NULL);
    IDWriteBitmapRenderTarget2 *rt2 = NULL;
    IDWriteBitmapRenderTarget3 *rt3 = NULL;
    CHECK(IDWriteBitmapRenderTarget_QueryInterface(rt0, &IID_IDWriteBitmapRenderTarget2, (void **)&rt2) == S_OK && rt2 != NULL);
    CHECK(IDWriteBitmapRenderTarget_QueryInterface(rt0, &IID_IDWriteBitmapRenderTarget3, (void **)&rt3) == S_OK && rt3 != NULL);

    DWRITE_BITMAP_DATA_BGRA32 bdata = {};
    CHECK(IDWriteBitmapRenderTarget2_GetBitmapData(rt2, &bdata) == S_OK);
    CHECK(bdata.width == 64 && bdata.height == 32 && bdata.pixels != NULL);
    CHECK(IDWriteBitmapRenderTarget2_GetBitmapData(rt2, NULL) == E_INVALIDARG);
    CHECK(IDWriteBitmapRenderTarget3_GetPaintFeatureLevel(rt3) >= DWRITE_PAINT_FEATURE_LEVEL_COLR_V0);

    IDWriteFontCollection *coll = NULL;
    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFontFace *face = NULL;
    IDWriteRenderingParams *rp = NULL;
    CHECK(IDWriteFactory_GetSystemFontCollection(f0, &coll, FALSE) == S_OK);
    CHECK(IDWriteFontCollection_GetFontFamily(coll, 0, &fam) == S_OK);
    CHECK(IDWriteFontFamily_GetFont(fam, 0, &font) == S_OK);
    CHECK(IDWriteFont_CreateFontFace(font, &face) == S_OK);
    CHECK(IDWriteFactory_CreateRenderingParams(f0, &rp) == S_OK);

    UINT32 cp = 'H'; UINT16 gid = 0;
    CHECK(IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &gid) == S_OK);
    DWRITE_GLYPH_RUN run = { face, 20.0f, 1, &gid, NULL, NULL, FALSE, 0 };
    RECT bb = {};
    CHECK(IDWriteBitmapRenderTarget3_DrawGlyphRunWithColorSupport(rt3, 4.0f, 24.0f, DWRITE_MEASURING_MODE_NATURAL, &run, rp, RGB(255, 0, 0), 0, &bb) == S_OK);
    CHECK(bb.right > bb.left && bb.bottom > bb.top);
    memset(&bb, 0, sizeof bb);
    CHECK(IDWriteBitmapRenderTarget3_DrawPaintGlyphRun(rt3, 4.0f, 24.0f, DWRITE_MEASURING_MODE_NATURAL, &run, DWRITE_GLYPH_IMAGE_FORMATS_COLR, RGB(0, 255, 0), 0, &bb) == S_OK);
    CHECK(bb.right > bb.left && bb.bottom > bb.top);

    IDWriteRenderingParams_Release(rp);
    IDWriteFontFace_Release(face);
    IDWriteFont_Release(font);
    IDWriteFontFamily_Release(fam);
    IDWriteFontCollection_Release(coll);
    IDWriteBitmapRenderTarget3_Release(rt3);
    IDWriteBitmapRenderTarget2_Release(rt2);
    IDWriteBitmapRenderTarget_Release(rt0);
    IDWriteGdiInterop_Release(gdi);

    /* IDWriteFontFallback1 */
    IDWriteFontFallback *fb0 = NULL;
    IDWriteFontFallback1 *fb1 = NULL;
    CHECK(IDWriteFactory2_GetSystemFontFallback(f2, &fb0) == S_OK && fb0 != NULL);
    CHECK(IDWriteFontFallback_QueryInterface(fb0, &IID_IDWriteFontFallback1, (void **)&fb1) == S_OK && fb1 != NULL);
    SimpleSource ssrc = { { &src_vtbl }, L"Hello", 5 };
    DWRITE_FONT_AXIS_VALUE fax[1] = { { DWRITE_FONT_AXIS_TAG_WEIGHT, 700.0f } };
    UINT32 mlen = 0; FLOAT scale = 0.0f; IDWriteFontFace5 *mface = NULL;
    CHECK(IDWriteFontFallback1_MapCharacters(fb1, &ssrc.iface, 0, 5, NULL, L"Arial", fax, 1, &mlen, &scale, &mface) == S_OK);
    CHECK(mlen == 5 && scale > 0.0f && mface != NULL);
    if (mface) IDWriteFontFace5_Release(mface);
    mface = (IDWriteFontFace5 *)BAD_PTR;
    CHECK(IDWriteFontFallback1_MapCharacters(fb1, &ssrc.iface, 0, 5, NULL, L"Arial", fax, 10000, &mlen, &scale, &mface) == E_INVALIDARG && mface == NULL);
    {
        DWRITE_FONT_AXIS_VALUE *big_fax = (DWRITE_FONT_AXIS_VALUE *)malloc(10001 * sizeof(DWRITE_FONT_AXIS_VALUE));
        CHECK(big_fax != NULL);
        if (big_fax) {
            for (UINT32 bi = 0; bi < 10001; bi++) big_fax[bi] = fax[0];
            mface = NULL; mlen = 0; scale = 0.0f;
            CHECK(IDWriteFontFallback1_MapCharacters(fb1, &ssrc.iface, 0, 5, NULL, L"Arial", big_fax, 10001, &mlen, &scale, &mface) == S_OK);
            CHECK(mlen == 5 && scale > 0.0f && mface != NULL);
            if (mface) IDWriteFontFace5_Release(mface);
            free(big_fax);
        }
    }
    mface = (IDWriteFontFace5 *)BAD_PTR;
    CHECK(IDWriteFontFallback1_MapCharacters(fb1, &ssrc.iface, 0, 5, NULL, L"Arial", (const DWRITE_FONT_AXIS_VALUE *)BAD_PTR, 1, &mlen, &scale, &mface) == E_INVALIDARG && mface == NULL);
    IDWriteFontFallback1_Release(fb1);
    IDWriteFontFallback_Release(fb0);

    /* IDWriteTextFormat3 & IDWriteTextLayout4 */
    DWRITE_FONT_AXIS_VALUE tf_ax[2] = {
        { DWRITE_FONT_AXIS_TAG_WEIGHT, 600.0f },
        { DWRITE_FONT_AXIS_TAG_WIDTH, 100.0f }
    };
    IDWriteTextFormat3 *tf3 = NULL;
    CHECK(IDWriteFactory6_CreateTextFormat(f6, L"Arial", NULL, tf_ax, 10000, 16.0f, L"en-us", &tf3) == E_INVALIDARG && tf3 == NULL);
    {
        DWRITE_FONT_AXIS_VALUE *big_ax = (DWRITE_FONT_AXIS_VALUE *)malloc(10001 * sizeof(DWRITE_FONT_AXIS_VALUE));
        CHECK(big_ax != NULL);
        if (big_ax) {
            for (UINT32 bi = 0; bi < 10001; bi++) big_ax[bi] = tf_ax[bi & 1];
            IDWriteTextFormat3 *tf3_big = NULL;
            CHECK(IDWriteFactory6_CreateTextFormat(f6, L"Arial", NULL, big_ax, 10001, 16.0f, L"en-us", &tf3_big) == S_OK && tf3_big != NULL);
            if (tf3_big) {
                CHECK(IDWriteTextFormat3_GetFontAxisValueCount(tf3_big) == 10001);
                CHECK(IDWriteTextFormat3_SetFontAxisValues(tf3_big, big_ax, 10001) == S_OK);
                IDWriteTextFormat3_Release(tf3_big);
            }
            free(big_ax);
        }
    }
    CHECK(IDWriteFactory6_CreateTextFormat(f6, L"Arial", NULL, (const DWRITE_FONT_AXIS_VALUE *)BAD_PTR, 1, 16.0f, L"en-us", &tf3) == E_INVALIDARG && tf3 == NULL);
    CHECK(IDWriteFactory6_CreateTextFormat(f6, L"Arial", NULL, tf_ax, 2, 16.0f, L"en-us", &tf3) == S_OK && tf3 != NULL);
    CHECK(IDWriteTextFormat3_SetFontAxisValues(tf3, tf_ax, 10000) == E_INVALIDARG);
    CHECK(IDWriteTextFormat3_SetFontAxisValues(tf3, (const DWRITE_FONT_AXIS_VALUE *)BAD_PTR, 1) == E_INVALIDARG);
    CHECK(IDWriteTextFormat3_GetFontAxisValues(tf3, (DWRITE_FONT_AXIS_VALUE *)BAD_PTR, 2) == E_INVALIDARG);
    CHECK(IDWriteTextFormat3_GetFontAxisValueCount(tf3) == 2);
    DWRITE_FONT_AXIS_VALUE tf_got[2] = {};
    CHECK(IDWriteTextFormat3_GetFontAxisValues(tf3, tf_got, 2) == S_OK);
    CHECK(tf_got[0].axisTag == DWRITE_FONT_AXIS_TAG_WEIGHT && fabsf(tf_got[0].value - 600.0f) < 0.01f);
    CHECK(IDWriteTextFormat3_GetAutomaticFontAxes(tf3) == DWRITE_AUTOMATIC_FONT_AXES_NONE);
    CHECK(IDWriteTextFormat3_SetAutomaticFontAxes(tf3, DWRITE_AUTOMATIC_FONT_AXES_OPTICAL_SIZE) == S_OK);
    CHECK(IDWriteTextFormat3_GetAutomaticFontAxes(tf3) == DWRITE_AUTOMATIC_FONT_AXES_OPTICAL_SIZE);
    /* Win11 26100: TextFormat3 allows arbitrary automatic axes; TextLayout4 validates flags */
    CHECK(IDWriteTextFormat3_SetAutomaticFontAxes(tf3, (DWRITE_AUTOMATIC_FONT_AXES)99) == S_OK);
    CHECK(IDWriteTextFormat3_SetAutomaticFontAxes(tf3, DWRITE_AUTOMATIC_FONT_AXES_OPTICAL_SIZE) == S_OK);

    IDWriteTextLayout *tl0 = NULL;
    CHECK(IDWriteFactory_CreateTextLayout(f0, L"Hello World", 11, (IDWriteTextFormat *)tf3, 400.0f, 100.0f, &tl0) == S_OK && tl0 != NULL);
    IDWriteTextLayout4 *tl4 = NULL;
    IDWriteTextFormat3 *tl_as_tf3 = NULL;
    CHECK(IDWriteTextLayout_QueryInterface(tl0, &IID_IDWriteTextLayout4, (void **)&tl4) == S_OK && tl4 != NULL);
    CHECK(IDWriteTextLayout_QueryInterface(tl0, &IID_IDWriteTextFormat3, (void **)&tl_as_tf3) == S_OK && tl_as_tf3 != NULL);
    CHECK(IDWriteTextLayout4_GetFontAxisValueCount(tl4, 0) == 2);
    CHECK(IDWriteTextLayout4_GetAutomaticFontAxes(tl4) == DWRITE_AUTOMATIC_FONT_AXES_OPTICAL_SIZE);

    DWRITE_FONT_AXIS_VALUE span_ax[1] = { { DWRITE_FONT_AXIS_TAG_WEIGHT, 800.0f } };
    DWRITE_TEXT_RANGE rng = { 6, 5 };
    CHECK(IDWriteTextLayout4_SetFontAxisValues(tl4, span_ax, 1, rng) == S_OK);
    CHECK(IDWriteTextLayout4_SetFontAxisValues(tl4, span_ax, 10000, rng) == E_INVALIDARG);
    {
        DWRITE_FONT_AXIS_VALUE *big_sp = (DWRITE_FONT_AXIS_VALUE *)malloc(10001 * sizeof(DWRITE_FONT_AXIS_VALUE));
        CHECK(big_sp != NULL);
        if (big_sp) {
            for (UINT32 bi = 0; bi < 10001; bi++) big_sp[bi] = span_ax[0];
            CHECK(IDWriteTextLayout4_SetFontAxisValues(tl4, big_sp, 10001, rng) == S_OK);
            CHECK(IDWriteTextLayout4_GetFontAxisValueCount(tl4, 7) == 10001);
            free(big_sp);
        }
        CHECK(IDWriteTextLayout4_SetFontAxisValues(tl4, span_ax, 1, rng) == S_OK);
    }
    CHECK(IDWriteTextLayout4_SetFontAxisValues(tl4, (const DWRITE_FONT_AXIS_VALUE *)BAD_PTR, 1, rng) == E_INVALIDARG);
    CHECK(IDWriteTextLayout4_GetFontAxisValueCount(tl4, 0) == 2);
    CHECK(IDWriteTextLayout4_GetFontAxisValueCount(tl4, 7) == 1);
    DWRITE_FONT_AXIS_VALUE got_span[1] = {};
    DWRITE_TEXT_RANGE out_rng = {};
    CHECK(IDWriteTextLayout4_GetFontAxisValues(tl4, 7, (DWRITE_FONT_AXIS_VALUE *)BAD_PTR, 1, &out_rng) == E_INVALIDARG);
    CHECK(IDWriteTextLayout4_GetFontAxisValues(tl4, 7, got_span, 1, &out_rng) == S_OK);
    CHECK(got_span[0].axisTag == DWRITE_FONT_AXIS_TAG_WEIGHT && fabsf(got_span[0].value - 800.0f) < 0.01f);
    CHECK(out_rng.startPosition == 6 && out_rng.length == 5);
    CHECK(IDWriteTextLayout4_SetAutomaticFontAxes(tl4, DWRITE_AUTOMATIC_FONT_AXES_NONE) == S_OK);
    CHECK(IDWriteTextFormat3_GetAutomaticFontAxes(tl_as_tf3) == DWRITE_AUTOMATIC_FONT_AXES_NONE);

    IDWriteTextFormat3_Release(tl_as_tf3);
    IDWriteTextLayout4_Release(tl4);
    IDWriteTextLayout_Release(tl0);
    IDWriteTextFormat3_Release(tf3);
    IDWriteFactory6_Release(f6);
    IDWriteFactory2_Release(f2);
    IDWriteFactory_Release(f0);
}

int main(void)
{
    test_abi_layouts();

    IDWriteFactory8 *f8 = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory8, (IUnknown **)&f8);
    CHECK(hr == S_OK && f8 != NULL);
    if (f8) {
        test_factory_chain_and_origins(f8);
        test_factory5_containers_and_loaders(f8);
        test_fontface_resource_paint_and_collections(f8);
        test_fontsets_and_builders(f8);
        test_bitmap_render_target_fallback_and_layout4(f8);
        IDWriteFactory8_Release(f8);
    }

    if (fails) {
        printf("WAVE_1186 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1186 OK\n");
    return 0;
}
