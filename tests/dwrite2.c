/* DirectWrite 1 and 2 (Windows 8.1): IDWriteFactory1/2, IDWriteFont1/2 (and 3, which shares 2's IID),
 * IDWriteFontFace1/2, rendering params, font fallback and its builder, color glyph runs. The exact values
 * come from a font built here: a system font's outlines with our own COLR, CPAL, GSUB, kern and gasp
 * tables, also with damaged ones. Uses the SDK headers, so every call checks the vtable order. */
#define COBJMACROS
#include <initguid.h>
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <windows.h>
#include <dwrite_3.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define BAD ((void *)(ULONG_PTR)0xdeadbeef)

/* ---- a font file loader over memory blocks: the key is a pointer to one */
typedef struct { IDWriteFontFileStream s; LONG refs; BYTE *p; UINT64 n; } Mem;
static HRESULT STDMETHODCALLTYPE st_qi(IDWriteFontFileStream *s, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileStream)) { *o = s; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE st_ref(IDWriteFontFileStream *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE st_read(IDWriteFontFileStream *s, const void **p, UINT64 off, UINT64 n, void **ctx)
{ Mem *m = (Mem *)s; if (off > m->n || n > m->n - off) return E_FAIL; *p = m->p + off; *ctx = NULL; return S_OK; }
static void STDMETHODCALLTYPE st_release(IDWriteFontFileStream *s, void *c) { (void)s; (void)c; }
static HRESULT STDMETHODCALLTYPE st_size(IDWriteFontFileStream *s, UINT64 *n) { *n = ((Mem *)s)->n; return S_OK; }
static HRESULT STDMETHODCALLTYPE st_time(IDWriteFontFileStream *s, UINT64 *t) { (void)s; *t = 0; return S_OK; }
static IDWriteFontFileStreamVtbl st_vtbl = { st_qi, st_ref, st_ref, st_read, st_release, st_size, st_time };
static int streams;   /* how often a file was opened */
static HRESULT STDMETHODCALLTYPE ld_qi(IDWriteFontFileLoader *l, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileLoader)) { *o = l; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ld_ref(IDWriteFontFileLoader *l) { (void)l; return 1; }
static HRESULT STDMETHODCALLTYPE ld_create(IDWriteFontFileLoader *l, const void *k, UINT32 n, IDWriteFontFileStream **s)
{ (void)l; if (n != sizeof(Mem *)) return E_INVALIDARG; streams++; *s = &(*(Mem *const *)k)->s; return S_OK; }
static IDWriteFontFileLoaderVtbl ld_vtbl = { ld_qi, ld_ref, ld_ref, ld_create };
static IDWriteFontFileLoader loader = { &ld_vtbl };

static IDWriteFontFace2 *memory_face(IDWriteFactory2 *f, BYTE *p, UINT64 n, DWRITE_FONT_SIMULATIONS sims)
{
    static Mem mem[1024]; static int used;   /* the file keeps a pointer to its block */
    Mem *m = &mem[used++ % 1024];
    m->s.lpVtbl = &st_vtbl; m->p = p; m->n = n;
    IDWriteFontFile *file = NULL; IDWriteFontFace *face = NULL; IDWriteFontFace2 *face2 = NULL;
    if (IDWriteFactory2_CreateCustomFontFileReference(f, &m, sizeof m, &loader, &file) != S_OK) return NULL;
    if (IDWriteFactory2_CreateFontFace(f, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, &file, 0, sims, &face) == S_OK) {
        IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace2, (void **)&face2);
        IDWriteFontFace_Release(face);
    }
    IDWriteFontFile_Release(file);
    return face2;
}

/* ---- a collection of one such file: the key is the block's address */
static IDWriteFactory *en_factory; static Mem *en_mem; static BOOL en_has;
static HRESULT STDMETHODCALLTYPE en_qi(IDWriteFontFileEnumerator *e, REFIID r, void **o) { (void)r; *o = e; return S_OK; }
static ULONG STDMETHODCALLTYPE en_ref(IDWriteFontFileEnumerator *e) { (void)e; return 1; }
static HRESULT STDMETHODCALLTYPE en_next(IDWriteFontFileEnumerator *e, BOOL *has) { (void)e; *has = en_has; en_has = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE en_file(IDWriteFontFileEnumerator *e, IDWriteFontFile **file)
{ (void)e; return IDWriteFactory_CreateCustomFontFileReference(en_factory, &en_mem, sizeof en_mem, &loader, file); }
static IDWriteFontFileEnumeratorVtbl en_vtbl = { en_qi, en_ref, en_ref, en_next, en_file };
static IDWriteFontFileEnumerator enumerator = { &en_vtbl };
static HRESULT STDMETHODCALLTYPE cl_qi(IDWriteFontCollectionLoader *l, REFIID r, void **o) { (void)r; *o = l; return S_OK; }
static ULONG STDMETHODCALLTYPE cl_ref(IDWriteFontCollectionLoader *l) { (void)l; return 1; }
static HRESULT STDMETHODCALLTYPE cl_create(IDWriteFontCollectionLoader *l, IDWriteFactory *f, const void *k, UINT32 n, IDWriteFontFileEnumerator **e)
{ (void)l; if (n != sizeof en_mem) return E_INVALIDARG; en_factory = f; en_mem = *(Mem *const *)k; en_has = TRUE; *e = &enumerator; return S_OK; }
static IDWriteFontCollectionLoaderVtbl cl_vtbl = { cl_qi, cl_ref, cl_ref, cl_create };
static IDWriteFontCollectionLoader coll_loader = { &cl_vtbl };

/* ---- building a font */
static void w16(BYTE *p, UINT v) { p[0] = (BYTE)(v >> 8); p[1] = (BYTE)v; }
static void w32(BYTE *p, UINT v) { w16(p, v >> 16); w16(p + 2, v); }
static UINT r16(const BYTE *p) { return (UINT)p[0] << 8 | p[1]; }
static UINT r32(const BYTE *p) { return r16(p) << 16 | r16(p + 2); }
typedef struct { char tag[5]; const BYTE *p; UINT n; UINT at; } Table;
static int by_tag(const void *a, const void *b) { return memcmp(((const Table *)a)->tag, ((const Table *)b)->tag, 4); }
/* src with its tables replaced by (or joined with) add's; each added table's place in the file goes to add[i].at */
static BYTE *build_font(const BYTE *src, UINT64 size, Table *add, int nadd, UINT *out_size)
{
    Table t[64]; int n = 0;
    for (UINT i = 0; i < r16(src + 4) && n < 48; i++) {
        const BYTE *rec = src + 12 + 16 * i;
        BOOL ours = !memcmp(rec, "GSUB", 4) || !memcmp(rec, "GPOS", 4);   /* GPOS kerning would shadow the kern table */
        for (int k = 0; k < nadd; k++) ours |= !memcmp(rec, add[k].tag, 4);
        if (ours || (UINT64)r32(rec + 8) + r32(rec + 12) > size) continue;
        memcpy(t[n].tag, rec, 4); t[n].p = src + r32(rec + 8); t[n].n = r32(rec + 12); n++;
    }
    for (int k = 0; k < nadd; k++) t[n++] = add[k];
    qsort(t, (size_t)n, sizeof *t, by_tag);
    UINT off = 12 + 16 * (UINT)n, total = off;
    for (int i = 0; i < n; i++) total += (t[i].n + 3) & ~3u;
    BYTE *out = calloc(1, total);
    w32(out, 0x10000); w16(out + 4, (UINT)n);
    for (int i = 0; i < n; i++) {
        BYTE *rec = out + 12 + 16 * i;
        memcpy(rec, t[i].tag, 4); w32(rec + 8, off); w32(rec + 12, t[i].n);
        memcpy(out + off, t[i].p, t[i].n);
        for (int k = 0; k < nadd; k++) if (!memcmp(add[k].tag, t[i].tag, 4)) add[k].at = off;
        off += (t[i].n + 3) & ~3u;
    }
    *out_size = total;
    return out;
}

static UINT16 glyph_of(IDWriteFontFace2 *face, UINT32 cp) { UINT16 g = 0; IDWriteFontFace2_GetGlyphIndices(face, &cp, 1, &g); return g; }

/* ---- the text source of MapCharacters */
static const WCHAR *src_text; static UINT32 src_len; static const WCHAR *src_locale = L"en-us";
static HRESULT STDMETHODCALLTYPE src_qi(IDWriteTextAnalysisSource *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE src_ref(IDWriteTextAnalysisSource *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE src_at(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{ (void)s; if (pos >= src_len) { *t = NULL; *n = 0; } else { *t = src_text + pos; *n = src_len - pos > 3 ? 3 : src_len - pos; } return S_OK; }   /* in pieces */
static HRESULT STDMETHODCALLTYPE src_before(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n) { (void)s; (void)pos; *t = NULL; *n = 0; return S_OK; }
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE src_dir(IDWriteTextAnalysisSource *s) { (void)s; return DWRITE_READING_DIRECTION_LEFT_TO_RIGHT; }
static HRESULT STDMETHODCALLTYPE src_loc(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, const WCHAR **l) { (void)s; *n = src_len - pos; *l = src_locale; return S_OK; }
static HRESULT STDMETHODCALLTYPE src_num(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, IDWriteNumberSubstitution **ns) { (void)s; *n = src_len - pos; *ns = NULL; return S_OK; }
static IDWriteTextAnalysisSourceVtbl src_vtbl = { src_qi, src_ref, src_ref, src_at, src_before, src_dir, src_loc, src_num };
static IDWriteTextAnalysisSource source = { &src_vtbl };

static UINT32 m_len; static FLOAT m_scale; static IDWriteFont *m_font; static WCHAR m_name[128];
static HRESULT map(IDWriteFontFallback *fb, const WCHAR *t, UINT32 pos, IDWriteFontCollection *c, const WCHAR *base)
{
    if (m_font && m_font != BAD) IDWriteFont_Release(m_font);
    src_text = t; src_len = (UINT32)wcslen(t);
    m_len = 99; m_scale = 0; m_font = BAD; m_name[0] = 0;
    HRESULT hr = IDWriteFontFallback_MapCharacters(fb, &source, pos, src_len - pos, c, base, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, &m_len, &m_font, &m_scale);
    if (m_font) {
        IDWriteFontFamily *fam = NULL; IDWriteLocalizedStrings *n = NULL;
        IDWriteFont_GetFontFamily(m_font, &fam); IDWriteFontFamily_GetFamilyNames(fam, &n);
        IDWriteLocalizedStrings_GetString(n, 0, m_name, 128);
        IDWriteLocalizedStrings_Release(n); IDWriteFontFamily_Release(fam);
    }
    return hr;
}
static BOOL font_has(UINT32 cp) { BOOL has = FALSE; return m_font && IDWriteFont_HasCharacter(m_font, cp, &has) == S_OK && has; }

static void test_fallback(IDWriteFactory2 *f, IDWriteFontCollection *coll)
{
    IDWriteFontFallback *sys = NULL, *again = NULL;
    CHECK(IDWriteFactory2_GetSystemFontFallback(f, &sys) == S_OK && sys);
    CHECK(IDWriteFactory2_GetSystemFontFallback(f, &again) == S_OK && again == sys);
    IDWriteFontFallback_Release(again);
    CHECK(IDWriteFactory2_GetSystemFontFallback(f, NULL) == E_INVALIDARG);

    /* misuse: the outputs are reset */
    UINT32 n = 1; FLOAT sc = 0; IDWriteFont *font = BAD;
    CHECK(IDWriteFontFallback_MapCharacters(sys, NULL, 0, 0, NULL, NULL, 400, 0, 5, &n, &font, &sc) == E_INVALIDARG && !n && !font && sc == 1);
    src_text = L"abc"; src_len = 3; n = 1; sc = 0; font = BAD;
    CHECK(IDWriteFontFallback_MapCharacters(sys, &source, 0, 0, NULL, NULL, 400, 0, 5, &n, &font, &sc) == S_OK && !n && !font && sc == 1);
    n = 1; font = BAD;
    CHECK(IDWriteFontFallback_MapCharacters(sys, &source, 7, 2, NULL, NULL, 400, 0, 5, &n, &font, &sc) == E_INVALIDARG && !n && !font);
    CHECK(IDWriteFontFallback_MapCharacters(sys, &source, 0, 3, NULL, NULL, 400, 0, 5, NULL, &font, &sc) == E_INVALIDARG && !font);

    CHECK(map(sys, L"abc", 0, NULL, NULL) == S_OK && m_len == 3 && m_scale == 1 && font_has('a'));
    CHECK(map(sys, L"abc", 0, NULL, L"Arial") == S_OK && m_len == 3 && !wcscmp(m_name, L"Arial"));
    CHECK(map(sys, L"abc", 1, coll, L"ARIAL") == S_OK && m_len == 2 && !wcscmp(m_name, L"Arial"));
    /* a family nobody has: the system's choice */
    CHECK(map(sys, L"abc", 0, NULL, L"No Such Family Titania") == S_OK && m_len == 3 && font_has('a'));
    /* Japanese inside Latin text is a run of its own, whatever the base */
    static const WCHAR *const bases[] = { NULL, L"Arial" };
    for (int i = 0; i < 2; i++) {
        CHECK(map(sys, L"a\x3058z", 0, NULL, bases[i]) == S_OK && m_len == 1 && font_has('a'));
        CHECK(map(sys, L"a\x3058z", 1, NULL, bases[i]) == S_OK && m_len == 1 && (!m_font || font_has(0x3058)));
    }
    /* a surrogate pair is never split, nor a base character and its mark or selector */
    CHECK(map(sys, L"\xD83D\xDE00", 0, NULL, L"Arial") == S_OK && m_len == 2 && (!m_font || font_has(0x1F600)));
    CHECK(map(sys, L"e\x0301x", 0, NULL, L"Arial") == S_OK && m_len >= 2);
    CHECK(map(sys, L"A\xFE0F" L"A", 0, NULL, L"Arial") == S_OK && m_len == 3 && !wcscmp(m_name, L"Arial"));
    CHECK(map(sys, L"A\r\n", 0, NULL, L"Arial") == S_OK && m_len == 3);
    /* selectors alone and unassigned characters have no font */
    CHECK(map(sys, L"\xFE00\xFE00" L"A", 0, NULL, L"Arial") == S_OK && m_len == 2 && !m_font && m_scale == 1);
    CHECK(map(sys, L"\xFDD0", 0, NULL, NULL) == S_OK && m_len == 1 && !m_font);
    CHECK(map(sys, L"\xD800", 0, NULL, L"Arial") == S_OK && m_len == 1);

    /* ignorable characters at the start: the base font when it has them */
    static const WCHAR ign[] = { 0x200E, 0x200B, 0x00AD, 0xFEFF };
    for (int i = 0; i < 4; i++) {
        WCHAR t[3] = { ign[i], 'A', 0 }; BOOL has;
        CHECK(map(sys, L"A", 0, NULL, L"Arial") == S_OK);
        has = font_has(ign[i]);
        CHECK(map(sys, t, 0, NULL, L"Arial") == S_OK && (has ? m_len == 2 && !wcscmp(m_name, L"Arial") : m_len == 1 && !m_font));
    }

    /* a long run in one call */
    static WCHAR big[10001];
    for (int i = 0; i < 10000; i += 2) { big[i] = 'e'; big[i + 1] = 0x301; }
    CHECK(map(sys, big, 0, NULL, L"Arial") == S_OK && m_len == 10000);

    /* ---- the builder */
    IDWriteFontFallbackBuilder *b = NULL; IDWriteFontFallback *fb = NULL, *fb2 = NULL;
    CHECK(IDWriteFactory2_CreateFontFallbackBuilder(f, NULL) == E_INVALIDARG);
    CHECK(IDWriteFactory2_CreateFontFallbackBuilder(f, &b) == S_OK && b);
    DWRITE_UNICODE_RANGE r = { 'A', 'B' };
    const WCHAR *missing = L"No Such Family Titania", *mono = L"Courier New", *null_name = NULL;
    CHECK(IDWriteFontFallbackBuilder_AddMapping(b, NULL, 0, NULL, 0, NULL, NULL, NULL, 0) == E_INVALIDARG);
    CHECK(IDWriteFontFallbackBuilder_AddMapping(b, &r, 0, &mono, 1, NULL, NULL, NULL, 1) == E_INVALIDARG);
    CHECK(IDWriteFontFallbackBuilder_AddMapping(b, NULL, 1, &mono, 1, NULL, NULL, NULL, 1) == E_INVALIDARG);
    CHECK(IDWriteFontFallbackBuilder_AddMapping(b, &r, 1, NULL, 0, NULL, NULL, NULL, 1) == E_INVALIDARG);
    CHECK(IDWriteFontFallbackBuilder_AddMapping(b, &r, 1, &null_name, 1, NULL, NULL, NULL, 1) == E_INVALIDARG);
    CHECK(IDWriteFontFallbackBuilder_AddMapping(b, &r, 1, &mono, 1, NULL, NULL, NULL, -1) == E_INVALIDARG);
    CHECK(IDWriteFontFallbackBuilder_AddMapping(b, &r, 0xFFFFFFFF, &mono, 1, NULL, NULL, NULL, 1) == E_OUTOFMEMORY);
    CHECK(IDWriteFontFallbackBuilder_AddMappings(b, NULL) == E_INVALIDARG);
    CHECK(IDWriteFontFallbackBuilder_AddMappings(b, (IDWriteFontFallback *)&source) == E_INVALIDARG);   /* not ours, says yes to every IID */
    CHECK(IDWriteFontFallbackBuilder_CreateFontFallback(b, NULL) == E_INVALIDARG);
    CHECK(IDWriteFontFallbackBuilder_CreateFontFallback(b, &fb) == S_OK && fb);
    CHECK(IDWriteFontFallbackBuilder_CreateFontFallback(b, &fb2) == S_OK && fb2 && fb2 != fb);
    IDWriteFontFallback_Release(fb2);
    CHECK(map(fb, L"A", 0, NULL, NULL) == S_OK && m_len == 1 && !m_font && m_scale == 1);   /* no mappings */

    /* The text is read in pieces: a cluster across their ends is not split. One font for everything, so the mark (U+1D165,
     * a surrogate pair it does not have) is a run of its own as soon as it is separated from its base character. */
    IDWriteFontFallbackBuilder *b1 = NULL; DWRITE_UNICODE_RANGE all = { 0, 0x10FFFF };
    CHECK(IDWriteFactory2_CreateFontFallbackBuilder(f, &b1) == S_OK && IDWriteFontFallbackBuilder_AddMapping(b1, &all, 1, &mono, 1, NULL, NULL, NULL, 1) == S_OK);
    CHECK(IDWriteFontFallbackBuilder_CreateFontFallback(b1, &fb2) == S_OK);
    IDWriteFontFallbackBuilder_Release(b1);
    CHECK(map(fb2, L"\xD834\xDD65", 0, NULL, NULL) == S_OK && !m_font);
    for (int at = 1; at < 600; at++) {
        for (int i = 0; i < 700; i++) big[i] = 'A';
        big[at] = 0xD834; big[at + 1] = 0xDD65; big[699] = 0xFDD0; big[700] = 0;   /* a noncharacter ends the run */
        if (map(fb2, big, 0, NULL, NULL) != S_OK || m_len != 699 || wcscmp(m_name, mono)) { printf("at %d: %u\n", at, m_len); CHECK(!"a split cluster"); break; }
    }
    for (int i = 1; i < 2000; i++) big[i] = 0x301;   /* one cluster longer than the first pieces */
    big[0] = 'e'; big[2000] = 0;
    CHECK(map(fb2, big, 0, NULL, NULL) == S_OK && m_len == 2000);
    /* a base with 100000 units of marks is cut after 65536 (between two surrogate pairs); a long plain run is not */
    WCHAR *huge = malloc(100002 * sizeof *huge);
    huge[0] = 'A'; huge[100001] = 0;
    for (int i = 1; i < 100001; i += 2) { huge[i] = 0xD834; huge[i + 1] = 0xDD65; }
    CHECK(map(fb2, huge, 0, NULL, NULL) == S_OK && m_len == 65535 && !wcscmp(m_name, mono));
    CHECK(map(fb2, huge, 65535, NULL, NULL) == S_OK && m_len == 100001 - 65535 && !m_font);
    for (int i = 0; i < 100001; i++) huge[i] = 'A';
    CHECK(map(fb2, huge, 0, NULL, NULL) == S_OK && m_len == 100001 && !wcscmp(m_name, mono));
    free(huge);
    IDWriteFontFallback_Release(fb2);

    /* the first mapping that has the character wins: a missing family and a reversed range are passed over */
    CHECK(IDWriteFontFallbackBuilder_AddMapping(b, &r, 1, &missing, 1, NULL, NULL, NULL, 3) == S_OK);
    DWRITE_UNICODE_RANGE rev = { 'B', 'A' };
    CHECK(IDWriteFontFallbackBuilder_AddMapping(b, &rev, 1, &mono, 1, NULL, NULL, NULL, 4) == S_OK);
    CHECK(IDWriteFontFallbackBuilder_AddMapping(b, &r, 1, &mono, 1, coll, L"zh-Hant", NULL, 5) == S_OK);
    CHECK(IDWriteFontFallbackBuilder_AddMapping(b, &r, 1, &mono, 1, coll, NULL, L"Arial", 6) == S_OK);
    const WCHAR *two[2] = { missing, mono };
    CHECK(IDWriteFontFallbackBuilder_AddMapping(b, &r, 1, two, 2, NULL, NULL, NULL, 2) == S_OK);
    CHECK(map(fb, L"A", 0, NULL, NULL) == S_OK && !m_font);   /* a fallback does not change with its builder */
    CHECK(IDWriteFontFallbackBuilder_CreateFontFallback(b, &fb2) == S_OK && fb2);
    CHECK(map(fb2, L"ABC", 0, NULL, NULL) == S_OK && m_len == 2 && m_scale == 2 && !wcscmp(m_name, mono));
    CHECK(map(fb2, L"CAB", 0, NULL, NULL) == S_OK && m_len == 1 && !m_font && m_scale == 1);
    CHECK(map(fb2, L"A", 0, NULL, L"Arial") == S_OK && m_scale == 1 && !wcscmp(m_name, L"Arial"));   /* the base family first */
    src_locale = L"zh-hant-TW";
    CHECK(map(fb2, L"A", 0, NULL, NULL) == S_OK && m_scale == 5);
    src_locale = L"zh-Hantx";
    CHECK(map(fb2, L"A", 0, NULL, NULL) == S_OK && m_scale == 2);
    src_locale = NULL;
    CHECK(map(fb2, L"A", 0, NULL, NULL) == S_OK && m_scale == 2);
    src_locale = L"en-us";
    IDWriteFontFallback_Release(fb);
    /* with another fallback's mappings behind */
    CHECK(IDWriteFontFallbackBuilder_AddMappings(b, sys) == S_OK);
    CHECK(IDWriteFontFallbackBuilder_CreateFontFallback(b, &fb) == S_OK && fb);
    IDWriteFontFallbackBuilder_Release(b);
    CHECK(map(fb, L"ABC", 0, NULL, NULL) == S_OK && m_len == 2 && m_scale == 2);
    CHECK(map(fb, L"CAB", 0, NULL, NULL) == S_OK && m_len == 1 && m_scale == 1 && font_has('C'));
    if (m_font) IDWriteFont_Release(m_font);
    m_font = NULL;
    IUnknown *u = NULL;
    CHECK(IDWriteFontFallback_QueryInterface(fb, &IID_IDWriteFactory, (void **)&u) == E_NOINTERFACE && !u);
    IDWriteFontFallback_Release(fb); IDWriteFontFallback_Release(fb2); IDWriteFontFallback_Release(sys);
}

static void test_params(IDWriteFactory2 *f)
{
    IDWriteRenderingParams *p = NULL; IDWriteRenderingParams1 *p1 = NULL; IDWriteRenderingParams2 *p2 = NULL;
    CHECK(IDWriteFactory2_CreateRenderingParams(f, &p) == S_OK && p);
    CHECK(IDWriteRenderingParams_GetRenderingMode(p) == DWRITE_RENDERING_MODE_DEFAULT);
    CHECK(IDWriteRenderingParams_QueryInterface(p, &IID_IDWriteRenderingParams2, (void **)&p2) == S_OK && p2);
    CHECK(IDWriteRenderingParams2_GetGrayscaleEnhancedContrast(p2) == 1.0f && IDWriteRenderingParams2_GetGridFitMode(p2) == DWRITE_GRID_FIT_MODE_DEFAULT);
    IDWriteRenderingParams2_Release(p2); IDWriteRenderingParams_Release(p);

    CHECK(IDWriteFactory1_CreateCustomRenderingParams((IDWriteFactory1 *)f, 1.5f, 0.25f, 0.75f, 0.5f, DWRITE_PIXEL_GEOMETRY_BGR, DWRITE_RENDERING_MODE_GDI_NATURAL, &p1) == S_OK && p1);
    CHECK(IDWriteRenderingParams1_GetGamma(p1) == 1.5f && IDWriteRenderingParams1_GetEnhancedContrast(p1) == 0.25f && IDWriteRenderingParams1_GetClearTypeLevel(p1) == 0.5f &&
          IDWriteRenderingParams1_GetGrayscaleEnhancedContrast(p1) == 0.75f && IDWriteRenderingParams1_GetPixelGeometry(p1) == DWRITE_PIXEL_GEOMETRY_BGR &&
          IDWriteRenderingParams1_GetRenderingMode(p1) == DWRITE_RENDERING_MODE_GDI_NATURAL);
    IDWriteRenderingParams1_Release(p1);
    CHECK(IDWriteFactory2_CreateCustomRenderingParams(f, 2.0f, 0, 3.0f, 2.0f, DWRITE_PIXEL_GEOMETRY_FLAT, DWRITE_RENDERING_MODE_OUTLINE, DWRITE_GRID_FIT_MODE_ENABLED, &p2) == S_OK && p2);
    CHECK(IDWriteRenderingParams2_GetGridFitMode(p2) == DWRITE_GRID_FIT_MODE_ENABLED && IDWriteRenderingParams2_GetGrayscaleEnhancedContrast(p2) == 3.0f);
    IDWriteRenderingParams2_Release(p2);
#define BADP(g, c, gc, cl, geo, mode, fit) do { p2 = BAD; \
    CHECK(IDWriteFactory2_CreateCustomRenderingParams(f, g, c, gc, cl, geo, mode, fit, &p2) == E_INVALIDARG && !p2); } while (0)
    BADP(0, 0, 0, 0, 0, 4, 0); BADP(-1, 0, 0, 0, 0, 4, 0); BADP(NAN, 0, 0, 0, 0, 4, 0); BADP(1, -1, 0, 0, 0, 4, 0); BADP(1, 0, -1, 0, 0, 4, 0);
    BADP(1, 0, 0, -1, 0, 4, 0); BADP(1, 0, 0, 0, 3, 4, 0); BADP(1, 0, 0, 0, 0, 7, 0); BADP(1, 0, 0, 0, 0, 4, 3);
    CHECK(IDWriteFactory2_CreateCustomRenderingParams(f, 1, 0, 0, 0, 0, 4, 0, NULL) == E_INVALIDARG);
}

static void test_system_font(IDWriteFactory2 *f, IDWriteFontCollection *coll)
{
    IDWriteFontCollection *eudc = NULL, *eudc2 = NULL;
    CHECK(IDWriteFactory2_GetEudcFontCollection(f, &eudc, FALSE) == S_OK && eudc);
    CHECK(IDWriteFactory2_GetEudcFontCollection(f, &eudc2, TRUE) == S_OK && eudc2 == eudc);
    CHECK(IDWriteFontCollection_GetFontFamilyCount(eudc) == 0);
    IDWriteFontCollection_Release(eudc2); IDWriteFontCollection_Release(eudc);
    CHECK(IDWriteFactory2_GetEudcFontCollection(f, NULL, FALSE) == E_INVALIDARG);

    UINT32 i = 0; BOOL exists = FALSE; IDWriteFontFamily *fam = NULL; IDWriteFont *font = NULL; IDWriteFont1 *f1 = NULL; IDWriteFont2 *f2 = NULL; IDWriteFont3 *f3 = NULL;
    CHECK(IDWriteFontCollection_FindFamilyName(coll, L"Arial", &i, &exists) == S_OK && exists);
    CHECK(IDWriteFontCollection_GetFontFamily(coll, i, &fam) == S_OK);
    CHECK(IDWriteFontFamily_GetFirstMatchingFont(fam, 400, 5, 0, &font) == S_OK && font);
    CHECK(IDWriteFont_QueryInterface(font, &IID_IDWriteFont1, (void **)&f1) == S_OK && f1);
    CHECK(IDWriteFont_QueryInterface(font, &IID_IDWriteFont2, (void **)&f2) == S_OK && f2);
    CHECK(IDWriteFont_QueryInterface(font, &IID_IDWriteFont3, (void **)&f3) == S_OK && f3);
    IDWriteFontFace *face = NULL; IDWriteFontFace1 *fc1 = NULL;
    CHECK(IDWriteFont_CreateFontFace(font, &face) == S_OK);
    CHECK(IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace1, (void **)&fc1) == S_OK && fc1);

    /* the font and its face agree, also with the older structure */
    DWRITE_FONT_METRICS m0; DWRITE_FONT_METRICS1 m1, mf;
    memset(&m1, 0xCC, sizeof m1);
    IDWriteFont_GetMetrics(font, &m0); IDWriteFont1_GetMetrics(f1, &m1); IDWriteFontFace1_GetMetrics(fc1, &mf);
    CHECK(sizeof m1 == 48 && !memcmp(&m0, &m1, sizeof m0) && !memcmp(&m1, &mf, sizeof m1));
    CHECK(m1.glyphBoxLeft < m1.glyphBoxRight && m1.glyphBoxBottom < 0 && m1.glyphBoxTop > 0 && m1.glyphBoxTop >= (INT16)m1.capHeight);
    CHECK(m1.subscriptSizeX > 0 && m1.subscriptPositionY <= 0 && m1.superscriptPositionY > 0);
    UINT32 n = 0, nf = 0;
    CHECK(IDWriteFont1_GetUnicodeRanges(f1, 0, NULL, &n) == E_NOT_SUFFICIENT_BUFFER && n > 1);
    DWRITE_UNICODE_RANGE one, *r = malloc(n * sizeof *r), *rf = malloc(n * sizeof *rf);
    UINT32 bad = 5;
    CHECK(IDWriteFont1_GetUnicodeRanges(f1, 1, NULL, &bad) == E_INVALIDARG && bad == 0);
    CHECK(IDWriteFont1_GetUnicodeRanges(f1, 1, &one, &nf) == E_NOT_SUFFICIENT_BUFFER && nf == n);
    CHECK(IDWriteFont1_GetUnicodeRanges(f1, n, r, &n) == S_OK && !memcmp(r, &one, sizeof one));
    CHECK(IDWriteFontFace1_GetUnicodeRanges(fc1, n, rf, &nf) == S_OK && nf == n && !memcmp(r, rf, n * sizeof *r));
    BOOL has_a = FALSE, sorted = TRUE, right = TRUE;
    for (UINT32 k = 0; k < n; k++) {
        if (r[k].first <= 'A' && r[k].last >= 'Z') has_a = TRUE;
        if (r[k].first > r[k].last || (k && r[k].first <= r[k - 1].last + 1)) sorted = FALSE;
        UINT32 cps[2] = { r[k].last, r[k].last + 1 }; UINT16 g[2];
        IDWriteFontFace1_GetGlyphIndices(fc1, cps, 2, g);
        if (!g[0] || g[1]) right = FALSE;
    }
    CHECK(has_a && sorted && right);
    free(r); free(rf);
    DWRITE_PANOSE pan; memset(&pan, 0xCC, sizeof pan);
    IDWriteFont1_GetPanose(f1, &pan);
    CHECK(pan.familyKind <= 5);
    CHECK(!IDWriteFont1_IsMonospacedFont(f1) && !IDWriteFontFace1_IsMonospacedFont(fc1));
    CHECK(IDWriteFont2_IsColorFont(f2) == FALSE);

    /* IDWriteFont3's methods */
    IDWriteFontFace3 *fc3 = BAD; IDWriteFontFaceReference *ref = BAD; IDWriteFont *bold = NULL;
    CHECK(IDWriteFont3_HasCharacter(f3, 'A') == TRUE && IDWriteFont3_HasCharacter(f3, 0xFDD0) == FALSE);
    CHECK(IDWriteFont3_GetLocality(f3) == DWRITE_LOCALITY_LOCAL);
    CHECK(IDWriteFontFamily_GetFirstMatchingFont(fam, 700, 5, 0, &bold) == S_OK);
    CHECK(IDWriteFont3_Equals(f3, font) == TRUE && IDWriteFont3_Equals(f3, bold) == FALSE && IDWriteFont3_Equals(f3, NULL) == FALSE);
    CHECK(IDWriteFont3_CreateFontFace(f3, &fc3) == S_OK && fc3);
    CHECK(IDWriteFont3_GetFontFaceReference(f3, &ref) == S_OK && ref);
    if (fc3) IDWriteFontFace3_Release(fc3);
    if (ref) IDWriteFontFaceReference_Release(ref);
    IDWriteFont_Release(bold);
    IDWriteFontFace1_Release(fc1); IDWriteFontFace_Release(face);
    IDWriteFont3_Release(f3); IDWriteFont2_Release(f2); IDWriteFont1_Release(f1); IDWriteFont_Release(font); IDWriteFontFamily_Release(fam);

    CHECK(IDWriteFontCollection_FindFamilyName(coll, L"Courier New", &i, &exists) == S_OK && exists);
    CHECK(IDWriteFontCollection_GetFontFamily(coll, i, &fam) == S_OK && IDWriteFontFamily_GetFirstMatchingFont(fam, 400, 5, 0, &font) == S_OK);
    CHECK(IDWriteFont_QueryInterface(font, &IID_IDWriteFont1, (void **)&f1) == S_OK && IDWriteFont1_IsMonospacedFont(f1) == TRUE);
    IDWriteFont1_Release(f1); IDWriteFont_Release(font); IDWriteFontFamily_Release(fam);
}

/* the bytes of Arial's file */
static BYTE *arial_bytes(IDWriteFontCollection *coll, UINT64 *size)
{
    UINT32 i = 0, one = 1, ks = 0; BOOL ex = FALSE; IDWriteFontFamily *fam = NULL; IDWriteFont *font = NULL; IDWriteFontFace *face = NULL; IDWriteFontFile *file = NULL;
    IDWriteFontFileLoader *ld = NULL; IDWriteFontFileStream *s = NULL; const void *key = NULL, *p = NULL; void *ctx = NULL; BYTE *out = NULL;
    IDWriteFontCollection_FindFamilyName(coll, L"Arial", &i, &ex);
    if (!ex) return NULL;
    IDWriteFontCollection_GetFontFamily(coll, i, &fam); IDWriteFontFamily_GetFirstMatchingFont(fam, 400, 5, 0, &font); IDWriteFont_CreateFontFace(font, &face);
    IDWriteFontFace_GetFiles(face, &one, &file); IDWriteFontFile_GetReferenceKey(file, &key, &ks); IDWriteFontFile_GetLoader(file, &ld);
    if (IDWriteFontFileLoader_CreateStreamFromKey(ld, key, ks, &s) == S_OK) {
        IDWriteFontFileStream_GetFileSize(s, size);
        if (IDWriteFontFileStream_ReadFileFragment(s, &p, 0, *size, &ctx) == S_OK) { out = malloc((size_t)*size); memcpy(out, p, (size_t)*size); IDWriteFontFileStream_ReleaseFileFragment(s, ctx); }
        IDWriteFontFileStream_Release(s);
    }
    IDWriteFontFileLoader_Release(ld); IDWriteFontFile_Release(file); IDWriteFontFace_Release(face); IDWriteFont_Release(font); IDWriteFontFamily_Release(fam);
    return out;
}

static UINT16 gA, gB, gC, gD, gE, gV;   /* ascending glyph indices: A..E, V */

static void test_face(IDWriteFactory2 *f, IDWriteFontFace2 *face, IDWriteFontFace2 *plain)
{
    IDWriteFontFace1 *fc1 = (IDWriteFontFace1 *)face;
    DWRITE_FONT_METRICS1 m; IDWriteFontFace1_GetMetrics(fc1, &m);
    UINT16 g[4] = { gA, gV, gA, gB }; INT32 v[4] = { 1, 2, 3, 4 };

    /* kern */
    CHECK(IDWriteFontFace1_HasKerningPairs(fc1));
    CHECK(IDWriteFontFace1_GetKerningPairAdjustments(fc1, 4, g, v) == S_OK && v[0] == -150 && v[1] == 70 && v[2] == 0 && v[3] == 0);
    v[0] = 9; CHECK(IDWriteFontFace1_GetKerningPairAdjustments(fc1, 1, g, v) == S_OK && v[0] == 0);
    v[0] = 1; CHECK(IDWriteFontFace1_GetKerningPairAdjustments(fc1, 0, NULL, v) == S_OK && v[0] == 1);
    v[0] = v[1] = 1; CHECK(IDWriteFontFace1_GetKerningPairAdjustments(fc1, 2, NULL, v) == E_INVALIDARG && !v[0] && !v[1]);
    CHECK(IDWriteFontFace1_GetKerningPairAdjustments(fc1, 2, g, NULL) == E_INVALIDARG);

    /* vertical variants: A and B by a delta, C and D through an extension lookup */
    UINT16 vin[5] = { gA, gB, gC, gD, gE }, vout[5] = { 0 };
    CHECK(IDWriteFontFace1_HasVerticalGlyphVariants(fc1));
    CHECK(IDWriteFontFace1_GetVerticalGlyphVariants(fc1, 5, vin, vout) == S_OK);
    CHECK(vout[0] == gA + 3 && vout[1] == gB + 3 && vout[2] == gV && vout[3] == gE && vout[4] == gE);
    CHECK(IDWriteFontFace1_GetVerticalGlyphVariants(fc1, 1, NULL, vout) == E_INVALIDARG && IDWriteFontFace1_GetVerticalGlyphVariants(fc1, 0, NULL, NULL) == S_OK);
    CHECK(!IDWriteFontFace2_HasVerticalGlyphVariants(plain));
    CHECK(IDWriteFontFace2_GetVerticalGlyphVariants(plain, 5, vin, vout) == S_OK && !memcmp(vin, vout, sizeof vin));

    /* advances agree with the glyph metrics */
    DWRITE_GLYPH_METRICS gm[4];
    CHECK(IDWriteFontFace1_GetDesignGlyphMetrics(fc1, g, 4, gm, FALSE) == S_OK);
    CHECK(IDWriteFontFace1_GetDesignGlyphAdvances(fc1, 4, g, v, FALSE) == S_OK);
    for (int i = 0; i < 4; i++) CHECK(v[i] > 0 && v[i] == (INT32)gm[i].advanceWidth);
    CHECK(IDWriteFontFace1_GetDesignGlyphAdvances(fc1, 4, g, v, TRUE) == S_OK && v[0] == (INT32)gm[0].advanceHeight);
    UINT16 none = 0xFFFF; v[0] = 5;
    CHECK(IDWriteFontFace1_GetDesignGlyphAdvances(fc1, 1, &none, v, FALSE) == S_OK && v[0] == 0);
    CHECK(IDWriteFontFace1_GetDesignGlyphAdvances(fc1, 1, NULL, v, FALSE) == E_INVALIDARG && IDWriteFontFace1_GetDesignGlyphAdvances(fc1, 1, g, NULL, FALSE) == E_INVALIDARG);
    /* GDI widths are whole pixels */
    for (FLOAT em = 5; em < 60; em += 2.5f) {
        CHECK(IDWriteFontFace1_GetGdiCompatibleGlyphAdvances(fc1, em, 1.0f, NULL, TRUE, FALSE, 1, g, v) == S_OK);
        FLOAT px = v[0] * em / m.designUnitsPerEm;
        for (int side = 0; side < 2; side++) {   /* the glyph metrics agree, the black box stays */
            DWRITE_GLYPH_METRICS gg[4], gd[4]; INT32 w[4];
            CHECK(IDWriteFontFace1_GetGdiCompatibleGlyphMetrics(fc1, em, 1.0f, NULL, side, g, 4, gg, side) == S_OK);
            CHECK(IDWriteFontFace1_GetGdiCompatibleGlyphAdvances(fc1, em, 1.0f, NULL, side, side, 4, g, w) == S_OK);
            CHECK(IDWriteFontFace1_GetDesignGlyphMetrics(fc1, g, 4, gd, side) == S_OK);
            for (int i = 0; i < 4; i++)
                CHECK((INT32)(side ? gg[i].advanceHeight : gg[i].advanceWidth) == w[i] && gg[i].leftSideBearing == gd[i].leftSideBearing &&
                      (INT32)gg[i].advanceWidth - gg[i].rightSideBearing == (INT32)gd[i].advanceWidth - gd[i].rightSideBearing &&
                      (INT32)gg[i].advanceHeight - gg[i].bottomSideBearing == (INT32)gd[i].advanceHeight - gd[i].bottomSideBearing);
        }
        CHECK(fabsf(px - floorf(px + 0.5f)) < 0.03f && fabsf(px - gm[0].advanceWidth * em / m.designUnitsPerEm) <= 0.53f);
    }
    v[0] = 1; CHECK(IDWriteFontFace1_GetGdiCompatibleGlyphAdvances(fc1, 0, 1.0f, NULL, FALSE, FALSE, 1, g, v) == S_OK && !v[0]);
    v[0] = 1; CHECK(IDWriteFontFace1_GetGdiCompatibleGlyphAdvances(fc1, -1, 1.0f, NULL, FALSE, FALSE, 1, g, v) == E_INVALIDARG && !v[0]);
    v[0] = 1; CHECK(IDWriteFontFace1_GetGdiCompatibleGlyphAdvances(fc1, 1, 0, NULL, FALSE, FALSE, 1, g, v) == E_INVALIDARG && !v[0]);
    v[0] = 1; CHECK(IDWriteFontFace1_GetGdiCompatibleGlyphAdvances(fc1, NAN, 1, NULL, FALSE, FALSE, 1, g, v) == E_INVALIDARG && !v[0]);
    CHECK(IDWriteFontFace1_GetGdiCompatibleGlyphMetrics(fc1, -1, 1.0f, NULL, FALSE, g, 1, gm, FALSE) == E_INVALIDARG);
    CHECK(IDWriteFontFace1_GetGdiCompatibleGlyphMetrics(fc1, 12, 1.0f, NULL, FALSE, NULL, 1, gm, FALSE) == E_INVALIDARG);
    DWRITE_FONT_METRICS1 gdi; DWRITE_FONT_METRICS gdi0;
    CHECK(IDWriteFontFace1_GetGdiCompatibleMetrics(fc1, 13, 1.0f, NULL, &gdi) == S_OK && gdi.designUnitsPerEm == m.designUnitsPerEm);
    FLOAT asc = gdi.ascent * 13.0f / m.designUnitsPerEm;
    CHECK(fabsf(asc - floorf(asc + 0.5f)) < 0.01f && fabsf(asc - m.ascent * 13.0f / m.designUnitsPerEm) <= 0.51f);
    CHECK(IDWriteFontFace_GetGdiCompatibleMetrics((IDWriteFontFace *)face, 13, 1.0f, NULL, &gdi0) == S_OK && !memcmp(&gdi0, &gdi, sizeof gdi0));
    CHECK(IDWriteFontFace1_GetGdiCompatibleMetrics(fc1, 0, 1.0f, NULL, &gdi) == E_INVALIDARG && !gdi.ascent);
    CHECK(IDWriteFontFace1_GetGdiCompatibleMetrics(fc1, 13, -1.0f, NULL, &gdi) == E_INVALIDARG);
    CHECK(IDWriteFontFace1_GetGdiCompatibleMetrics(fc1, 1e-30f, 1.0f, NULL, &gdi) == S_OK);   /* nothing overflows */

    /* rendering modes: gasp has symmetric smoothing from 9 pixels up, no grid fitting below 9 */
    static const struct { FLOAT em; DWRITE_MEASURING_MODE mm; DWRITE_OUTLINE_THRESHOLD th; DWRITE_RENDERING_MODE mode; DWRITE_GRID_FIT_MODE fit; } modes[] = {
        { 8, 0, 0, DWRITE_RENDERING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DISABLED }, { 8.5f, 0, 0, DWRITE_RENDERING_MODE_NATURAL_SYMMETRIC, DWRITE_GRID_FIT_MODE_ENABLED },
        { 99, 0, 0, DWRITE_RENDERING_MODE_NATURAL_SYMMETRIC, DWRITE_GRID_FIT_MODE_ENABLED }, { 100, 0, 0, DWRITE_RENDERING_MODE_OUTLINE, DWRITE_GRID_FIT_MODE_DISABLED },
        { 100, 0, 1, DWRITE_RENDERING_MODE_NATURAL_SYMMETRIC, DWRITE_GRID_FIT_MODE_ENABLED }, { 350, 0, 1, DWRITE_RENDERING_MODE_OUTLINE, DWRITE_GRID_FIT_MODE_DISABLED },
        { 8, 1, 0, DWRITE_RENDERING_MODE_GDI_CLASSIC, DWRITE_GRID_FIT_MODE_ENABLED }, { 8, 2, 0, DWRITE_RENDERING_MODE_GDI_NATURAL, DWRITE_GRID_FIT_MODE_ENABLED } };
    DWRITE_RENDERING_MODE mode; DWRITE_GRID_FIT_MODE fit;
    for (int i = 0; i < (int)(sizeof modes / sizeof *modes); i++) {
        mode = 77; fit = 77;
        CHECK(IDWriteFontFace2_GetRecommendedRenderingMode(face, modes[i].em, 96, 96, NULL, FALSE, modes[i].th, modes[i].mm, NULL, &mode, &fit) == S_OK && mode == modes[i].mode && fit == modes[i].fit);
        CHECK(IDWriteFontFace1_GetRecommendedRenderingMode(fc1, modes[i].em / 2, 96, 192, NULL, FALSE, modes[i].th, modes[i].mm, &mode) == S_OK && mode == modes[i].mode);
    }
    DWRITE_MATRIX x2 = { 2, 0, 0, 2, 0, 0 };
    CHECK(IDWriteFontFace1_GetRecommendedRenderingMode(fc1, 50, 96, 96, &x2, FALSE, 0, 0, &mode) == S_OK && mode == DWRITE_RENDERING_MODE_OUTLINE);
    CHECK(IDWriteFontFace1_GetRecommendedRenderingMode(fc1, 50, 96, 96, NULL, FALSE, 2, 0, &mode) == E_INVALIDARG && IDWriteFontFace1_GetRecommendedRenderingMode(fc1, 50, 96, 96, NULL, FALSE, 0, 3, &mode) == E_INVALIDARG);
    IDWriteRenderingParams2 *p2 = NULL;
    IDWriteFactory2_CreateCustomRenderingParams(f, 1, 0, 0, 0, 0, DWRITE_RENDERING_MODE_ALIASED, DWRITE_GRID_FIT_MODE_DISABLED, &p2);
    CHECK(IDWriteFontFace2_GetRecommendedRenderingMode(face, 50, 96, 96, NULL, FALSE, 0, 0, (IDWriteRenderingParams *)p2, &mode, &fit) == S_OK && mode == DWRITE_RENDERING_MODE_ALIASED && fit == DWRITE_GRID_FIT_MODE_DISABLED);
    CHECK(IDWriteFontFace_GetRecommendedRenderingMode((IDWriteFontFace *)face, 50, 1, 0, (IDWriteRenderingParams *)p2, &mode) == S_OK && mode == DWRITE_RENDERING_MODE_ALIASED);
    mode = 9; CHECK(IDWriteFontFace_GetRecommendedRenderingMode((IDWriteFontFace *)face, 50, 1, 0, NULL, &mode) == E_INVALIDARG && mode == DWRITE_RENDERING_MODE_DEFAULT);
    IDWriteRenderingParams2_Release(p2);

    /* caret: upright, and leaning for a simulated oblique face (memory_face's caller passes it as plain) */
    DWRITE_CARET_METRICS ca; memset(&ca, 0xCC, sizeof ca);
    IDWriteFontFace1_GetCaretMetrics(fc1, &ca);
    CHECK(ca.slopeRise >= 1 && ca.slopeRun == 0 && ca.offset == 0);
    IDWriteFontFace2_GetCaretMetrics(plain, &ca);
    CHECK(ca.slopeRise == m.designUnitsPerEm && ca.slopeRun > 0 && ca.slopeRun < ca.slopeRise);
}

/* a program's font file is read once, not for every question or character */
static void test_custom_collection(IDWriteFactory2 *f, BYTE *p, UINT64 n)
{
    static Mem m; Mem *key = &m; IDWriteFontCollection *c = NULL; IDWriteFontFamily *fam = NULL; IDWriteFont *font = NULL; IDWriteFont2 *f2 = NULL;
    m.s.lpVtbl = &st_vtbl; m.p = p; m.n = n;
    CHECK(IDWriteFactory2_RegisterFontCollectionLoader(f, &coll_loader) == S_OK);
    CHECK(IDWriteFactory2_CreateCustomFontCollection(f, &coll_loader, &key, sizeof key, &c) == S_OK && c);
    if (!c) return;
    CHECK(IDWriteFontCollection_GetFontFamilyCount(c) == 1 && IDWriteFontCollection_GetFontFamily(c, 0, &fam) == S_OK && IDWriteFontFamily_GetFont(fam, 0, &font) == S_OK);
    CHECK(IDWriteFont_QueryInterface(font, &IID_IDWriteFont2, (void **)&f2) == S_OK);
    DWRITE_FONT_METRICS1 m1; DWRITE_FONT_METRICS m0; DWRITE_PANOSE pan; UINT32 count = 0; BOOL has = FALSE; IDWriteFontFace *face = NULL;
    streams = 0;
    IDWriteFont1_GetMetrics((IDWriteFont1 *)f2, &m1); IDWriteFont_GetMetrics(font, &m0); IDWriteFont2_GetPanose(f2, &pan);
    CHECK(m1.designUnitsPerEm && !memcmp(&m0, &m1, sizeof m0) && IDWriteFont2_IsColorFont(f2) == TRUE && !IDWriteFont2_IsMonospacedFont(f2));
    CHECK(IDWriteFont2_GetUnicodeRanges(f2, 0, NULL, &count) == E_NOT_SUFFICIENT_BUFFER && count);
    CHECK(IDWriteFont_HasCharacter(font, 'A', &has) == S_OK && has && IDWriteFont_CreateFontFace(font, &face) == S_OK);
    CHECK(streams == 1);
    IDWriteFont2_Release(f2); IDWriteFont_Release(font);
    /* the face keeps the data, a new font of the same entry uses it */
    CHECK(IDWriteFontFamily_GetFont(fam, 0, &font) == S_OK && IDWriteFont_HasCharacter(font, 'B', &has) == S_OK && has && streams == 1);
    IDWriteFont_Release(font); IDWriteFontFace_Release(face);

    /* fallback with it as the base family, and as a mapping's */
    WCHAR name[128], text[501]; const WCHAR *names = name; IDWriteLocalizedStrings *s = NULL; IDWriteFontFallback *fb = NULL; IDWriteFontFallbackBuilder *b = NULL;
    DWRITE_UNICODE_RANGE all = { 0, 0x10FFFF };
    CHECK(IDWriteFontFamily_GetFamilyNames(fam, &s) == S_OK && IDWriteLocalizedStrings_GetString(s, 0, name, 128) == S_OK);
    IDWriteLocalizedStrings_Release(s);
    for (int i = 0; i < 500; i++) text[i] = (WCHAR)('A' + i % 26);
    text[500] = 0;
    CHECK(IDWriteFactory2_CreateFontFallbackBuilder(f, &b) == S_OK && IDWriteFontFallbackBuilder_AddMapping(b, &all, 1, &names, 1, c, NULL, NULL, 2) == S_OK);
    CHECK(IDWriteFontFallbackBuilder_CreateFontFallback(b, &fb) == S_OK);
    streams = 0;
    CHECK(map(fb, text, 0, c, name) == S_OK && m_len == 500 && m_scale == 1 && !wcscmp(m_name, name) && streams == 1);
    if (m_font) IDWriteFont_Release(m_font);
    m_font = NULL; streams = 0;
    CHECK(map(fb, text, 0, NULL, NULL) == S_OK && m_len == 500 && m_scale == 2 && !wcscmp(m_name, name) && streams == 1);
    if (m_font) IDWriteFont_Release(m_font);
    m_font = NULL;
    IDWriteFontFallback_Release(fb); IDWriteFontFallbackBuilder_Release(b); IDWriteFontFamily_Release(fam); IDWriteFontCollection_Release(c);
    CHECK(IDWriteFactory2_UnregisterFontCollectionLoader(f, &coll_loader) == S_OK);
}

typedef struct { UINT32 n; UINT16 g[8], pal; FLOAT x, y, adv[8]; DWRITE_COLOR_F c; } Run;
static int collect(IDWriteColorGlyphRunEnumerator *e, Run *out, int max)
{
    const DWRITE_COLOR_GLYPH_RUN *r = BAD; BOOL has = FALSE; int n = 0;
    CHECK(IDWriteColorGlyphRunEnumerator_GetCurrentRun(e, &r) == E_NOT_VALID_STATE && !r);   /* before the first */
    CHECK(IDWriteColorGlyphRunEnumerator_MoveNext(e, NULL) == E_INVALIDARG);
    while (IDWriteColorGlyphRunEnumerator_MoveNext(e, &has) == S_OK && has) {
        CHECK(IDWriteColorGlyphRunEnumerator_GetCurrentRun(e, &r) == S_OK && r);
        if (n < max && r->glyphRun.glyphCount <= 8) {
            CHECK(r->glyphRun.fontEmSize == 20 && r->glyphRun.glyphAdvances && !r->glyphRunDescription);
            out[n].n = r->glyphRun.glyphCount; memcpy(out[n].g, r->glyphRun.glyphIndices, out[n].n * 2); memcpy(out[n].adv, r->glyphRun.glyphAdvances, out[n].n * sizeof(FLOAT));
            out[n].pal = r->paletteIndex; out[n].c = r->runColor; out[n].x = r->baselineOriginX; out[n].y = r->baselineOriginY;
        }
        n++;
    }
    CHECK(IDWriteColorGlyphRunEnumerator_GetCurrentRun(e, &r) == E_NOT_VALID_STATE && !r);   /* after the last */
    return n;
}

static void test_color(IDWriteFactory2 *f, IDWriteFontFace2 *face, IDWriteFontFace2 *plain)
{
    CHECK(IDWriteFontFace2_IsColorFont(face) == TRUE && IDWriteFontFace2_GetColorPaletteCount(face) == 2 && IDWriteFontFace2_GetPaletteEntryCount(face) == 2);
    CHECK(IDWriteFontFace2_IsColorFont(plain) == FALSE && IDWriteFontFace2_GetColorPaletteCount(plain) == 0 && IDWriteFontFace2_GetPaletteEntryCount(plain) == 0);
    DWRITE_COLOR_F c[3]; memset(c, 0, sizeof c);
    CHECK(IDWriteFontFace2_GetPaletteEntries(face, 0, 0, 2, c) == S_OK && c[0].r == 1 && c[0].g == 0 && c[0].b == 0 && c[0].a == 1 && c[1].g == 1 && c[1].r == 0);
    CHECK(IDWriteFontFace2_GetPaletteEntries(face, 1, 1, 1, c) == S_OK && c[0].r == 51 / 255.0f && c[0].a == 102 / 255.0f);
    CHECK(IDWriteFontFace2_GetPaletteEntries(face, 1, 2, 0, NULL) == S_OK);
    CHECK(IDWriteFontFace2_GetPaletteEntries(face, 2, 0, 1, c) == DWRITE_E_NOCOLOR && IDWriteFontFace2_GetPaletteEntries(plain, 0, 0, 1, c) == DWRITE_E_NOCOLOR);
    CHECK(IDWriteFontFace2_GetPaletteEntries(face, 0, 1, 2, c) == E_INVALIDARG && IDWriteFontFace2_GetPaletteEntries(face, 0, 0xFFFFFFFF, 2, c) == E_INVALIDARG);
    CHECK(IDWriteFontFace2_GetPaletteEntries(face, 0, 0, 1, NULL) == E_INVALIDARG);

    /* A: B in color 0, then C in the text color. D: E in color 1, then B in the text color. V has no layers. */
    UINT16 g[4] = { gV, gA, gD, gA }; FLOAT adv[4] = { 10, 11, 12, 13 }; DWRITE_GLYPH_OFFSET off[4] = { { 1, 2 }, { 3, 4 }, { 5, 6 }, { 7, 8 } };
    DWRITE_GLYPH_RUN run = { (IDWriteFontFace *)face, 20, 4, g, adv, off, FALSE, 0 };
    IDWriteColorGlyphRunEnumerator *e = NULL; Run r[8];
    CHECK(IDWriteFactory2_TranslateColorGlyphRun(f, 100, 50, &run, NULL, DWRITE_MEASURING_MODE_NATURAL, NULL, 0, &e) == S_OK && e);
    memset(g, 0, sizeof g); memset(adv, 0, sizeof adv);   /* the enumerator has its own copy */
    if (e) {
        CHECK(collect(e, r, 8) == 5);
        CHECK(r[0].n == 1 && r[0].g[0] == gV && r[0].pal == 0xFFFF && r[0].x == 100 && r[0].y == 50 && r[0].adv[0] == 10);
        CHECK(r[1].n == 1 && r[1].g[0] == gB && r[1].pal == 0 && r[1].x == 110 && r[1].c.r == 1 && r[1].c.a == 1);
        CHECK(r[2].n == 1 && r[2].g[0] == gE && r[2].pal == 1 && r[2].x == 121 && r[2].c.g == 1);
        CHECK(r[3].n == 1 && r[3].g[0] == gB && r[3].pal == 0 && r[3].x == 133);
        CHECK(r[4].n == 3 && r[4].g[0] == gC && r[4].g[1] == gB && r[4].g[2] == gC && r[4].pal == 0xFFFF && r[4].x == 110 && r[4].adv[1] == 12);
        CHECK(IDWriteColorGlyphRunEnumerator_Release(e) == 0);
    }
    /* right to left: the pen goes the other way; without advances the font's are used; another palette */
    g[0] = gA; g[1] = gD; run.glyphCount = 2; run.glyphAdvances = NULL; run.glyphOffsets = NULL; run.bidiLevel = 1; e = NULL;
    CHECK(IDWriteFactory2_TranslateColorGlyphRun(f, 100, 50, &run, NULL, DWRITE_MEASURING_MODE_NATURAL, NULL, 1, &e) == S_OK && e);
    if (e) {
        DWRITE_FONT_METRICS fm; INT32 w = 0;
        IDWriteFontFace_GetMetrics((IDWriteFontFace *)face, &fm); IDWriteFontFace2_GetDesignGlyphAdvances(face, 1, g, &w, FALSE);
        CHECK(collect(e, r, 8) == 3);
        FLOAT a = w * 20.0f / fm.designUnitsPerEm;
        CHECK(r[0].pal == 0 && r[0].x == 100 && fabsf(r[0].adv[0] - a) < 0.001f && r[1].pal == 1 && fabsf(r[1].x - (100 - a)) < 0.001f && r[1].c.a == 102 / 255.0f);
        CHECK(r[2].n == 2 && r[2].pal == 0xFFFF);
        IDWriteColorGlyphRunEnumerator_Release(e);
    }
    /* nothing colored: the caller draws the run itself */
#define NOCOLOR(want, pal) do { e = BAD; CHECK(IDWriteFactory2_TranslateColorGlyphRun(f, 0, 0, &run, NULL, 0, NULL, pal, &e) == (want) && !e); } while (0)
    NOCOLOR(DWRITE_E_NOCOLOR, 2);
    g[0] = g[1] = gV; NOCOLOR(DWRITE_E_NOCOLOR, 0);
    run.glyphCount = 0; NOCOLOR(DWRITE_E_NOCOLOR, 0); run.glyphCount = 2;
    run.glyphCount = 0xFFFFFFFF; NOCOLOR(E_OUTOFMEMORY, 0); run.glyphCount = 2;
    run.fontFace = (IDWriteFontFace *)plain; NOCOLOR(DWRITE_E_NOCOLOR, 0);
    run.fontFace = NULL; NOCOLOR(E_INVALIDARG, 0);
    run.fontFace = (IDWriteFontFace *)&source; NOCOLOR(E_INVALIDARG, 0);   /* the program's own object */
    run.fontFace = (IDWriteFontFace *)face; run.glyphIndices = NULL; NOCOLOR(E_INVALIDARG, 0);
    e = BAD; CHECK(IDWriteFactory2_TranslateColorGlyphRun(f, 0, 0, NULL, NULL, 0, NULL, 0, &e) == E_INVALIDARG && !e);
    CHECK(IDWriteFactory2_TranslateColorGlyphRun(f, 0, 0, &run, NULL, 0, NULL, 0, NULL) == E_INVALIDARG);
}

static void test_analysis(IDWriteFactory2 *f, IDWriteFontFace2 *face)
{
    UINT16 g[2] = { gA, gB };
    DWRITE_GLYPH_RUN run = { (IDWriteFontFace *)face, 24, 2, g, NULL, NULL, FALSE, 0 };
    IDWriteGlyphRunAnalysis *a = NULL; RECT b0, b1;
    CHECK(IDWriteFactory2_CreateGlyphRunAnalysis(f, &run, NULL, DWRITE_RENDERING_MODE_NATURAL, 0, 0, DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0, 40, &a) == S_OK && a);
    /* grayscale coverage is in the one-byte texture */
    CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a, DWRITE_TEXTURE_CLEARTYPE_3x1, &b0) == S_OK && IsRectEmpty(&b0));
    CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a, DWRITE_TEXTURE_ALIASED_1x1, &b0) == S_OK && !IsRectEmpty(&b0));
    CHECK(b0.right - b0.left > 24);   /* without advances the glyphs stand side by side */
    UINT32 size = (UINT32)((b0.right - b0.left) * (b0.bottom - b0.top)); BYTE *px = calloc(1, size + 1); BOOL gray = FALSE;
    CHECK(IDWriteGlyphRunAnalysis_CreateAlphaTexture(a, DWRITE_TEXTURE_ALIASED_1x1, &b0, px, size - 1) == E_NOT_SUFFICIENT_BUFFER);
    CHECK(IDWriteGlyphRunAnalysis_CreateAlphaTexture(a, DWRITE_TEXTURE_ALIASED_1x1, &b0, px, size) == S_OK && px[size] == 0);
    for (UINT32 i = 0; i < size; i++) if (px[i] && px[i] != 255) gray = TRUE;
    CHECK(gray);
    b1 = b0; CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a, 2, &b1) == E_INVALIDARG && IsRectEmpty(&b1));
    CHECK(IDWriteGlyphRunAnalysis_CreateAlphaTexture(a, 2, &b0, px, size) == E_INVALIDARG);
    free(px); IDWriteGlyphRunAnalysis_Release(a);
    /* ClearType uses the other one, the transform scales */
    DWRITE_MATRIX x2 = { 2, 0, 0, 2, 0, 0 };
    CHECK(IDWriteFactory2_CreateGlyphRunAnalysis(f, &run, &x2, DWRITE_RENDERING_MODE_NATURAL, 0, DWRITE_GRID_FIT_MODE_ENABLED, DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE, 0, 40, &a) == S_OK && a);
    CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a, DWRITE_TEXTURE_CLEARTYPE_3x1, &b1) == S_OK && b1.right - b1.left > (b0.right - b0.left) * 3 / 2);
    IDWriteGlyphRunAnalysis_Release(a);
#define BADA(mode, mm, fit, aa) do { a = BAD; CHECK(IDWriteFactory2_CreateGlyphRunAnalysis(f, &run, NULL, mode, mm, fit, aa, 0, 0, &a) == E_INVALIDARG && !a); } while (0)
    BADA(DWRITE_RENDERING_MODE_DEFAULT, 0, 0, 0); BADA(DWRITE_RENDERING_MODE_OUTLINE, 0, 0, 0); BADA(7, 0, 0, 0); BADA(4, 3, 0, 0); BADA(4, 0, 3, 0); BADA(4, 0, 0, 2);
    CHECK(IDWriteFactory2_CreateGlyphRunAnalysis(f, &run, NULL, 4, 0, 0, 0, 0, 0, NULL) == E_INVALIDARG);
    run.glyphCount = 0xFFFFFFFF; a = BAD;
    CHECK(IDWriteFactory2_CreateGlyphRunAnalysis(f, &run, NULL, 4, 0, 0, 0, 0, 0, &a) == E_OUTOFMEMORY && !a);
}

/* every reader over a face whose tables may be nonsense */
static void exercise(IDWriteFactory2 *f, IDWriteFontFace2 *face)
{
    static DWRITE_UNICODE_RANGE r[64]; DWRITE_COLOR_F c[4]; UINT16 g[64], o[64]; INT32 v[64]; UINT32 n; DWRITE_FONT_METRICS1 m; DWRITE_CARET_METRICS ca; DWRITE_RENDERING_MODE mode; DWRITE_GRID_FIT_MODE fit;
    for (int i = 0; i < 64; i++) g[i] = (UINT16)(i < 48 ? gA + i - 8 : i * 1021);
    IDWriteFontFace1_GetMetrics((IDWriteFontFace1 *)face, &m); IDWriteFontFace2_GetCaretMetrics(face, &ca); IDWriteFontFace2_IsMonospacedFont(face);
    IDWriteFontFace2_GetUnicodeRanges(face, 64, r, &n);
    IDWriteFontFace2_GetKerningPairAdjustments(face, 64, g, v); IDWriteFontFace2_GetVerticalGlyphVariants(face, 64, g, o);
    IDWriteFontFace2_GetRecommendedRenderingMode(face, 12, 96, 96, NULL, FALSE, 0, 0, NULL, &mode, &fit);
    IDWriteFontFace2_IsColorFont(face); IDWriteFontFace2_GetPaletteEntries(face, 0, 0, 2, c); IDWriteFontFace2_GetPaletteEntries(face, 1, 1, 1, c);
    DWRITE_GLYPH_RUN run = { (IDWriteFontFace *)face, 20, 64, g, NULL, NULL, FALSE, 0 };
    IDWriteColorGlyphRunEnumerator *e = NULL; BOOL has;
    if (IDWriteFactory2_TranslateColorGlyphRun(f, 0, 0, &run, NULL, 0, NULL, 0, &e) == S_OK) {
        int k = 0;
        while (k++ < 10000 && IDWriteColorGlyphRunEnumerator_MoveNext(e, &has) == S_OK && has) { const DWRITE_COLOR_GLYPH_RUN *cr; if (IDWriteColorGlyphRunEnumerator_GetCurrentRun(e, &cr) != S_OK || !cr->glyphRun.glyphCount) { CHECK(!"run"); break; } }
        IDWriteColorGlyphRunEnumerator_Release(e);
    }
}

int main(void)
{
    IDWriteFactory2 *f = NULL; IDWriteFactory *f0 = NULL; IDWriteFactory1 *f1 = NULL; IUnknown *f3 = BAD;
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory2, (IUnknown **)&f) == S_OK && f);
    if (!f) { printf("DWRITE2 FAIL\n"); return 1; }
    CHECK(IDWriteFactory2_QueryInterface(f, &IID_IDWriteFactory1, (void **)&f1) == S_OK && (void *)f1 == (void *)f);
    CHECK(IDWriteFactory2_QueryInterface(f, &IID_IDWriteFactory, (void **)&f0) == S_OK && (void *)f0 == (void *)f);
    CHECK(IDWriteFactory2_QueryInterface(f, &IID_IDWriteFactory4, (void **)&f3) == E_NOINTERFACE && !f3);
    IDWriteFactory_Release(f0); IDWriteFactory1_Release(f1);
    IDWriteFontCollection *coll = NULL;
    CHECK(IDWriteFactory2_GetSystemFontCollection(f, &coll, FALSE) == S_OK && coll);
    test_params(f);
    test_system_font(f, coll);
    test_fallback(f, coll);

    UINT64 size = 0; BYTE *src = arial_bytes(coll, &size);
    CHECK(src && size > 12 && r32(src) == 0x10000);
    CHECK(IDWriteFactory2_RegisterFontFileLoader(f, &loader) == S_OK);
    UINT n = 0; BYTE *bytes = src && r32(src) == 0x10000 ? build_font(src, size, NULL, 0, &n) : NULL;
    IDWriteFontFace2 *plain = bytes ? memory_face(f, bytes, n, DWRITE_FONT_SIMULATIONS_OBLIQUE) : NULL;
    CHECK(plain);
    if (plain) {
        gA = glyph_of(plain, 'A'); gB = glyph_of(plain, 'B'); gC = glyph_of(plain, 'C'); gD = glyph_of(plain, 'D'); gE = glyph_of(plain, 'E'); gV = glyph_of(plain, 'V');
        CHECK(gA && gA < gB && gB < gC && gC < gD && gD < gE && gE < gV);

        BYTE colr[14 + 12 + 16]; memset(colr, 0, sizeof colr);   /* version 0, two base glyphs, four layers */
        w16(colr + 2, 2); w32(colr + 4, 14); w32(colr + 8, 26); w16(colr + 12, 4);
        w16(colr + 14, gA); w16(colr + 16, 0); w16(colr + 18, 2); w16(colr + 20, gD); w16(colr + 22, 2); w16(colr + 24, 2);
        w16(colr + 26, gB); w16(colr + 28, 0); w16(colr + 30, gC); w16(colr + 32, 0xFFFF); w16(colr + 34, gE); w16(colr + 36, 1); w16(colr + 38, gB); w16(colr + 40, 0xFFFF);
        static const BYTE cpal[] = { 0, 0, 0, 2, 0, 2, 0, 4, 0, 0, 0, 16, 0, 0, 0, 2,
            0, 0, 255, 255, 0, 255, 0, 255, 255, 0, 0, 255, 0, 0, 51, 102 };   /* BGRA: red, green; blue, dark red at 40% */
        static const BYTE gasp[] = { 0, 1, 0, 2, 0, 8, 0, 2, 0xFF, 0xFF, 0, 15 };
        BYTE kern[4 + 14 + 12]; memset(kern, 0, sizeof kern);    /* A V -150, V A 70 */
        w16(kern + 2, 1); w16(kern + 6, 26); w16(kern + 8, 1); w16(kern + 10, 2); w16(kern + 12, 12); w16(kern + 14, 1);
        w16(kern + 18, gA); w16(kern + 20, gV); w16(kern + 22, 0x10000 - 150); w16(kern + 24, gV); w16(kern + 26, gA); w16(kern + 28, 70);
        BYTE gsub[96]; memset(gsub, 0, sizeof gsub);
        w16(gsub, 1); w16(gsub + 4, 10); w16(gsub + 6, 12); w16(gsub + 8, 28);            /* no scripts; features at 12, lookups at 28 */
        w16(gsub + 12, 1); memcpy(gsub + 14, "vert", 4); w16(gsub + 18, 8); w16(gsub + 22, 2); w16(gsub + 24, 0); w16(gsub + 26, 1);
        w16(gsub + 28, 2); w16(gsub + 30, 6); w16(gsub + 32, 28);                         /* lookup 0 at 34, lookup 1 at 56 */
        w16(gsub + 34, 1); w16(gsub + 38, 1); w16(gsub + 40, 8);                          /* single substitution, subtable at 42 */
        w16(gsub + 42, 1); w16(gsub + 44, 6); w16(gsub + 46, 3);                          /* format 1: delta 3, coverage at 48 */
        w16(gsub + 48, 1); w16(gsub + 50, 2); w16(gsub + 52, gA); w16(gsub + 54, gB);
        w16(gsub + 56, 7); w16(gsub + 60, 1); w16(gsub + 62, 8);                          /* extension, subtable at 64 */
        w16(gsub + 64, 1); w16(gsub + 66, 1); w32(gsub + 68, 8);                          /* of a single substitution at 72 */
        w16(gsub + 72, 2); w16(gsub + 74, 10); w16(gsub + 76, 2); w16(gsub + 78, gV); w16(gsub + 80, gE);   /* format 2, coverage at 82 */
        w16(gsub + 82, 2); w16(gsub + 84, 1); w16(gsub + 86, gC); w16(gsub + 88, gD); w16(gsub + 90, 0);    /* format 2: one range */
        Table add[] = { { "COLR", colr, sizeof colr, 0 }, { "CPAL", cpal, sizeof cpal, 0 }, { "gasp", gasp, sizeof gasp, 0 }, { "kern", kern, sizeof kern, 0 }, { "GSUB", gsub, sizeof gsub, 0 } };
        BYTE *made = build_font(src, size, add, 5, &n);
        IDWriteFontFace2 *face = memory_face(f, made, n, DWRITE_FONT_SIMULATIONS_NONE);
        CHECK(face);
        if (face) {
            test_face(f, face, plain);
            test_color(f, face, plain);
            test_analysis(f, face);
            test_custom_collection(f, made, n);
            IDWriteFontFace2_Release(face);
        }
        /* only COLR version 1 data (A: a solid B): a color font, but there are no version 0 layers to hand out */
        BYTE colr1[34 + 10 + 6 + 5]; memset(colr1, 0, sizeof colr1);
        w16(colr1, 1); w32(colr1 + 14, 34);                                               /* the base glyph list at 34 */
        w32(colr1 + 34, 1); w16(colr1 + 38, gA); w32(colr1 + 40, 10);                     /* one, its paint at 44 */
        colr1[44] = 10; colr1[47] = 6; w16(colr1 + 48, gB);                               /* PaintGlyph of the paint at 50 */
        colr1[50] = 2; w16(colr1 + 53, 0x4000);                                           /* PaintSolid, entry 0 */
        Table v1[2] = { { "COLR", colr1, sizeof colr1, 0 }, { "CPAL", cpal, sizeof cpal, 0 } };
        UINT vn; BYTE *vb = build_font(src, size, v1, 2, &vn); IDWriteFontFace2 *vf = memory_face(f, vb, vn, DWRITE_FONT_SIMULATIONS_NONE);
        CHECK(vf && IDWriteFontFace2_IsColorFont(vf) == TRUE);
        if (vf) {
            DWRITE_GLYPH_RUN run = { (IDWriteFontFace *)vf, 20, 1, &gA, NULL, NULL, FALSE, 0 }; IDWriteColorGlyphRunEnumerator *e = BAD;
            CHECK(IDWriteFactory2_TranslateColorGlyphRun(f, 0, 0, &run, NULL, 0, NULL, 0, &e) == DWRITE_E_NOCOLOR && !e);
            IDWriteFontFace2_Release(vf);
        }
        free(vb);

        /* a cmap of format 8 only (A as glyph gB): not supported, and the ranges and the glyph lookup agree */
        enum { CMAP8 = 12 + 8208 + 12 };
        BYTE *cmap8 = calloc(1, CMAP8);
        w16(cmap8 + 2, 1); w16(cmap8 + 4, 3); w16(cmap8 + 6, 10); w32(cmap8 + 8, 12);
        w16(cmap8 + 12, 8); w32(cmap8 + 16, CMAP8 - 12); w32(cmap8 + 12 + 8204, 1);
        w32(cmap8 + 12 + 8208, 'A'); w32(cmap8 + 12 + 8212, 'A'); w32(cmap8 + 12 + 8216, gB);
        Table c8 = { "cmap", cmap8, CMAP8, 0 }; UINT cn, nr = 9; BYTE *cb = build_font(src, size, &c8, 1, &cn);
        IDWriteFontFace2 *cf = memory_face(f, cb, cn, DWRITE_FONT_SIMULATIONS_NONE);
        CHECK(cf && IDWriteFontFace2_GetUnicodeRanges(cf, 0, NULL, &nr) == S_OK && nr == 0 && glyph_of(cf, 'A') == 0);
        if (cf) IDWriteFontFace2_Release(cf);
        free(cb); free(cmap8);

        /* 'vert' with as many subtables as fit, all the same one, whose coverage is a long list of ranges: reversed ones, then
         * full ones. Reading it stops after a bounded amount of work. */
        for (int full = 0; full < 2; full++) {
            enum { SUBS = 32000, RANGES = 65000, SUB = 34 + 6 + 2 * SUBS };
            UINT hn = SUB + 6 + 4 + 6 * RANGES; BYTE *h = calloc(1, hn);
            memcpy(h, gsub, 28); w16(h + 22, 1);                                          /* one lookup for the feature */
            w16(h + 28, 1); w16(h + 30, 6);
            w16(h + 34, 1); w16(h + 38, SUBS);
            for (UINT i = 0; i < SUBS; i++) w16(h + 40 + 2 * i, SUB - 34);
            w16(h + SUB, 1); w16(h + SUB + 2, 6); w16(h + SUB + 4, 1);
            w16(h + SUB + 6, 2); w16(h + SUB + 8, RANGES);
            for (UINT i = 0; i < RANGES; i++) { w16(h + SUB + 10 + 6 * i, full ? 0 : 2); w16(h + SUB + 12 + 6 * i, full ? 0xFFFF : 1); }
            Table t = { "GSUB", h, hn, 0 }; UINT bn; BYTE *b = build_font(src, size, &t, 1, &bn);
            IDWriteFontFace2 *bf = memory_face(f, b, bn, DWRITE_FONT_SIMULATIONS_NONE);
            CHECK(bf);
            if (bf) {
                ULONGLONG t0 = GetTickCount64();
                CHECK(IDWriteFontFace2_HasVerticalGlyphVariants(bf) == (full ? TRUE : FALSE));
                CHECK(GetTickCount64() - t0 < 1500);   /* milliseconds; unbounded it is billions of steps */
                IDWriteFontFace2_Release(bf);
            }
            free(b); free(h);
        }

        /* damaged tables: any answer, no crash and no endless loop */
        UINT seed = 516; int opened = 0;
        for (int i = 0; i < 400; i++) {
            Table t[5]; BYTE *bad[5];
            for (int k = 0; k < 5; k++) { t[k] = add[k]; bad[k] = malloc(t[k].n); memcpy(bad[k], t[k].p, t[k].n); t[k].p = bad[k]; }
            for (int k = 0; k < 1 + i % 6; k++) {
                seed = seed * 1103515245 + 12345; int w = (int)(seed >> 16) % 5;
                seed = seed * 1103515245 + 12345; UINT at = (seed >> 16) % t[w].n;
                seed = seed * 1103515245 + 12345; bad[w][at] = (i & 1) ? 0xFF : (BYTE)(seed >> 16);
            }
            if (i % 7 == 0) t[(i / 7) % 5].n /= 2;   /* cut off */
            UINT bn; BYTE *b = build_font(src, size, t, 5, &bn);
            IDWriteFontFace2 *bf = memory_face(f, b, bn, DWRITE_FONT_SIMULATIONS_NONE);
            if (bf) { opened++; exercise(f, bf); IDWriteFontFace2_Release(bf); }
            free(b); for (int k = 0; k < 5; k++) free(bad[k]);
        }
        CHECK(opened > 100);
        free(made); IDWriteFontFace2_Release(plain);
    }
    CHECK(IDWriteFactory2_UnregisterFontFileLoader(f, &loader) == S_OK);
    free(bytes); free(src);
    IDWriteFontCollection_Release(coll);
    CHECK(IDWriteFactory2_Release(f) == 0);
    printf(fails ? "DWRITE2 FAIL (%d)\n" : "DWRITE2 OK\n", fails);
    return fails != 0;
}
