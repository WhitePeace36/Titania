/* DirectWrite 1 and 2 (Windows 8.1): IDWriteFactory1/2, IDWriteFont1/2 (and 3, which shares 2's IID),
 * IDWriteFontFace1/2, rendering params, font fallback and its builder, color glyph runs. The exact values
 * come from a font built here: a system font's outlines with our own COLR, CPAL, GSUB, kern and gasp
 * tables, also with damaged ones; IDWriteTextAnalyzer1/2 over our own GSUB, GPOS and BASE. Uses the SDK headers, so every
 * call checks the vtable order. */
#define COBJMACROS
#include <initguid.h>
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <windows.h>
#include <d2d1.h>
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

/* the program's own GetDesignGlyphAdvances: it changes the glyph run that TranslateColorGlyphRun is at work on */
static DWRITE_GLYPH_RUN *ch_run; static UINT32 ch_count;
static HRESULT (STDMETHODCALLTYPE *ch_advances)(IDWriteFontFace2 *, UINT32, const UINT16 *, INT32 *, BOOL);
static HRESULT STDMETHODCALLTYPE changing_advances(IDWriteFontFace2 *f, UINT32 n, const UINT16 *g, INT32 *a, BOOL side)
{ HRESULT hr = ch_advances(f, n, g, a, side); ch_run->glyphCount = ch_count; return hr; }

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
    /* the count of the first read stays */
    IDWriteFontFace2Vtbl *was = face->lpVtbl, own = *was;
    UINT16 g8[8] = { gA, gD, gA, gA, gA, gA, gA, gA };
    ch_run = &run; ch_advances = was->GetDesignGlyphAdvances; own.GetDesignGlyphAdvances = changing_advances; run.glyphIndices = g8;
    for (ch_count = 1; ch_count <= 8; ch_count += 7) {
        Run q[8]; memset(q, 0, sizeof q); e = NULL; run.glyphCount = 2;
        face->lpVtbl = &own;
        CHECK(IDWriteFactory2_TranslateColorGlyphRun(f, 100, 50, &run, NULL, DWRITE_MEASURING_MODE_NATURAL, NULL, 1, &e) == S_OK && e && run.glyphCount == ch_count);
        face->lpVtbl = was;
        if (!e) continue;
        CHECK(collect(e, q, 8) == 3 && q[2].n == 2 && q[2].adv[0] == r[2].adv[0] && q[2].adv[1] == r[2].adv[1] && q[1].x == r[1].x);
        IDWriteColorGlyphRunEnumerator_Release(e);
    }
    run.glyphIndices = g; run.glyphCount = 2;
    /* nothing colored: the caller draws the run itself */
#define NOCOLOR(want, pal) do { e = BAD; CHECK(IDWriteFactory2_TranslateColorGlyphRun(f, 0, 0, &run, NULL, 0, NULL, pal, &e) == (want) && !e); } while (0)
    NOCOLOR(DWRITE_E_NOCOLOR, 2);
    g[0] = g[1] = gV; NOCOLOR(DWRITE_E_NOCOLOR, 0);
    run.glyphCount = 0; NOCOLOR(DWRITE_E_NOCOLOR, 0); run.glyphCount = 2;
#ifdef _WIN64
    run.glyphCount = 0xFFFFFFFF; NOCOLOR(E_INVALIDARG, 0); run.glyphCount = 2;
#else
    run.glyphCount = 0xFFFFFFFF; NOCOLOR(E_OUTOFMEMORY, 0); run.glyphCount = 2;
#endif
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
    /* spaces have no ink in either mode (1-bit rendering used to give each a 1x1 bitmap) */
    UINT16 sp[2] = { glyph_of(face, ' '), glyph_of(face, ' ') };
    DWRITE_GLYPH_RUN srun = { (IDWriteFontFace *)face, 24, 2, sp, NULL, NULL, FALSE, 0 };
    static const DWRITE_RENDERING_MODE smodes[] = { DWRITE_RENDERING_MODE_ALIASED, DWRITE_RENDERING_MODE_NATURAL };
    for (int k = 0; k < 2; k++) {
        a = NULL; b1 = b0;
        CHECK(sp[0] && IDWriteFactory2_CreateGlyphRunAnalysis(f, &srun, NULL, smodes[k], 0, 0, DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0, 40, &a) == S_OK && a);
        if (a) { CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a, DWRITE_TEXTURE_ALIASED_1x1, &b1) == S_OK && IsRectEmpty(&b1)); IDWriteGlyphRunAnalysis_Release(a); }
    }
#define BADA(mode, mm, fit, aa) do { a = BAD; CHECK(IDWriteFactory2_CreateGlyphRunAnalysis(f, &run, NULL, mode, mm, fit, aa, 0, 0, &a) == E_INVALIDARG && !a); } while (0)
    BADA(DWRITE_RENDERING_MODE_DEFAULT, 0, 0, 0); BADA(DWRITE_RENDERING_MODE_OUTLINE, 0, 0, 0); BADA(7, 0, 0, 0); BADA(4, 3, 0, 0); BADA(4, 0, 3, 0); BADA(4, 0, 0, 2);
    CHECK(IDWriteFactory2_CreateGlyphRunAnalysis(f, &run, NULL, 4, 0, 0, 0, 0, 0, NULL) == E_INVALIDARG);
    run.glyphCount = 0xFFFFFFFF; a = BAD;
    CHECK(IDWriteFactory2_CreateGlyphRunAnalysis(f, &run, NULL, 4, 0, 0, 0, 0, 0, &a) == E_OUTOFMEMORY && !a);
}

/* ---- IDWriteTextAnalyzer1/2: a source with vertical orientation ranges, a sink that records */
typedef struct { UINT32 pos, len; DWRITE_GLYPH_ORIENTATION_ANGLE angle; UINT8 level; BOOL sideways, rtl; } Orient;
static Orient o_runs[16]; static int o_count; static HRESULT o_fail; static UINT16 sa_script;
static UINT32 v_split = 0xFFFFFFFF; static DWRITE_VERTICAL_GLYPH_ORIENTATION v_first, v_second; static UINT8 v_level;
static HRESULT STDMETHODCALLTYPE s1_qi(IDWriteTextAnalysisSource1 *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE s1_ref(IDWriteTextAnalysisSource1 *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE s1_at(IDWriteTextAnalysisSource1 *s, UINT32 p, const WCHAR **t, UINT32 *n) { (void)s; return src_at(&source, p, t, n); }
static HRESULT STDMETHODCALLTYPE s1_before(IDWriteTextAnalysisSource1 *s, UINT32 p, const WCHAR **t, UINT32 *n) { (void)s; return src_before(&source, p, t, n); }
static DWRITE_READING_DIRECTION s1_reading = DWRITE_READING_DIRECTION_TOP_TO_BOTTOM;
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE s1_dir(IDWriteTextAnalysisSource1 *s) { (void)s; return s1_reading; }
static HRESULT STDMETHODCALLTYPE s1_loc(IDWriteTextAnalysisSource1 *s, UINT32 p, UINT32 *n, const WCHAR **l) { (void)s; return src_loc(&source, p, n, l); }
static HRESULT STDMETHODCALLTYPE s1_num(IDWriteTextAnalysisSource1 *s, UINT32 p, UINT32 *n, IDWriteNumberSubstitution **ns) { (void)s; return src_num(&source, p, n, ns); }
static HRESULT STDMETHODCALLTYPE s1_vert(IDWriteTextAnalysisSource1 *s, UINT32 p, UINT32 *n, DWRITE_VERTICAL_GLYPH_ORIENTATION *o, UINT8 *level)
{ (void)s; *level = v_level; if (p < v_split) { *n = v_split - p; *o = v_first; } else { *n = src_len - p; *o = v_second; } return S_OK; }
static IDWriteTextAnalysisSource1Vtbl s1_vtbl = { s1_qi, s1_ref, s1_ref, s1_at, s1_before, s1_dir, s1_loc, s1_num, s1_vert };
static IDWriteTextAnalysisSource1 source1 = { &s1_vtbl };
static HRESULT STDMETHODCALLTYPE k_qi(IDWriteTextAnalysisSink1 *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE k_ref(IDWriteTextAnalysisSink1 *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE k_script(IDWriteTextAnalysisSink1 *s, UINT32 p, UINT32 n, const DWRITE_SCRIPT_ANALYSIS *sa) { (void)s; (void)p; (void)n; sa_script = sa->script; return S_OK; }
static HRESULT STDMETHODCALLTYPE k_breaks(IDWriteTextAnalysisSink1 *s, UINT32 p, UINT32 n, const DWRITE_LINE_BREAKPOINT *b) { (void)s; (void)p; (void)n; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE k_bidi(IDWriteTextAnalysisSink1 *s, UINT32 p, UINT32 n, UINT8 e, UINT8 r) { (void)s; (void)p; (void)n; (void)e; (void)r; return S_OK; }
static HRESULT STDMETHODCALLTYPE k_num(IDWriteTextAnalysisSink1 *s, UINT32 p, UINT32 n, IDWriteNumberSubstitution *ns) { (void)s; (void)p; (void)n; (void)ns; return S_OK; }
static HRESULT STDMETHODCALLTYPE k_orient(IDWriteTextAnalysisSink1 *s, UINT32 p, UINT32 n, DWRITE_GLYPH_ORIENTATION_ANGLE a, UINT8 level, BOOL side, BOOL rtl)
{ (void)s; if (o_count < 16) { Orient o = { p, n, a, level, side, rtl }; o_runs[o_count++] = o; } return o_fail; }
static IDWriteTextAnalysisSink1Vtbl k_vtbl = { k_qi, k_ref, k_ref, k_script, k_breaks, k_bidi, k_num, k_orient };
static IDWriteTextAnalysisSink1 sink1 = { &k_vtbl };
static DWRITE_SCRIPT_ANALYSIS script_of(IDWriteTextAnalyzer2 *an, const WCHAR *t)
{
    DWRITE_SCRIPT_ANALYSIS sa = { 0, DWRITE_SCRIPT_SHAPES_DEFAULT };
    src_text = t; src_len = (UINT32)wcslen(t); sa_script = 0xFFFF;
    CHECK(IDWriteTextAnalyzer2_AnalyzeScript(an, (IDWriteTextAnalysisSource *)&source1, 0, src_len, (IDWriteTextAnalysisSink *)&sink1) == S_OK && sa_script != 0xFFFF);
    sa.script = sa_script;
    return sa;
}
static int orient(IDWriteTextAnalyzer2 *an, const WCHAR *t)
{
    src_text = t; src_len = (UINT32)wcslen(t); o_count = 0;
    HRESULT hr = IDWriteTextAnalyzer2_AnalyzeVerticalGlyphOrientation(an, &source1, 0, src_len, &sink1);
    return hr == S_OK ? o_count : -1;
}
static BOOL is_run(int i, UINT32 pos, UINT32 len, DWRITE_GLYPH_ORIENTATION_ANGLE angle, UINT8 level, BOOL side, BOOL rtl)
{ return o_runs[i].pos == pos && o_runs[i].len == len && o_runs[i].angle == angle && o_runs[i].level == level && o_runs[i].sideways == side && o_runs[i].rtl == rtl; }
#define A0 DWRITE_GLYPH_ORIENTATION_ANGLE_0_DEGREES
#define A90 DWRITE_GLYPH_ORIENTATION_ANGLE_90_DEGREES
#define A270 DWRITE_GLYPH_ORIENTATION_ANGLE_270_DEGREES

/* a font table written front to back; offsets are patched in when their target is placed */
typedef struct { BYTE b[1024]; UINT n; } Buf;
static UINT put16(Buf *t, UINT v) { UINT at = t->n; w16(t->b + at, v); t->n += 2; return at; }
static void puttag(Buf *t, const char *s) { memcpy(t->b + t->n, s, 4); t->n += 4; }
static void patch(Buf *t, UINT at, UINT v) { w16(t->b + at, v); }
static void coverage1(Buf *t, UINT16 g) { put16(t, 1); put16(t, 1); put16(t, g); }
/* GSUB: script latn (default: calt liga smcp; TRK: smcp); liga: single subst of A; smcp: an extension to a
 * single subst of C..D; calt: a chained context (format 3) with backtrack A and input B */
static UINT make_gsub(Buf *t)
{
    t->n = 0; put16(t, 1); put16(t, 0);
    UINT o_sl = put16(t, 0), o_fl = put16(t, 0), o_ll = put16(t, 0);
    UINT sl = t->n; patch(t, o_sl, sl); put16(t, 1); puttag(t, "latn"); UINT o_s = put16(t, 0);
    UINT s = t->n; patch(t, o_s, s - sl); UINT o_def = put16(t, 0); put16(t, 1); puttag(t, "TRK "); UINT o_trk = put16(t, 0);
    patch(t, o_def, t->n - s); put16(t, 0); put16(t, 0xFFFF); put16(t, 3); put16(t, 0); put16(t, 1); put16(t, 2);
    patch(t, o_trk, t->n - s); put16(t, 0); put16(t, 0xFFFF); put16(t, 1); put16(t, 2);
    static const char *const ft[3] = { "calt", "liga", "smcp" }; static const UINT lk_of[3] = { 2, 0, 1 }; UINT o_f[3], o_l[3];
    UINT fl = t->n; patch(t, o_fl, fl); put16(t, 3);
    for (int i = 0; i < 3; i++) { puttag(t, ft[i]); o_f[i] = put16(t, 0); }
    for (int i = 0; i < 3; i++) { patch(t, o_f[i], t->n - fl); put16(t, 0); put16(t, 1); put16(t, lk_of[i]); }
    UINT ll = t->n; patch(t, o_ll, ll); put16(t, 3); for (int i = 0; i < 3; i++) o_l[i] = put16(t, 0);
    UINT lk = t->n; patch(t, o_l[0], lk - ll); put16(t, 1); put16(t, 0); put16(t, 1); UINT o_sub = put16(t, 0);
    UINT sub = t->n; patch(t, o_sub, sub - lk); put16(t, 1); UINT o_cov = put16(t, 0); put16(t, 1);
    patch(t, o_cov, t->n - sub); coverage1(t, gA);
    lk = t->n; patch(t, o_l[1], lk - ll); put16(t, 7); put16(t, 0); put16(t, 1); o_sub = put16(t, 0);
    UINT ext = t->n; patch(t, o_sub, ext - lk); put16(t, 1); put16(t, 1); put16(t, 0); UINT o_ext = put16(t, 0);
    sub = t->n; patch(t, o_ext, sub - ext); put16(t, 2); o_cov = put16(t, 0); put16(t, 2); put16(t, gE); put16(t, gV);
    patch(t, o_cov, t->n - sub); put16(t, 2); put16(t, 1); put16(t, gC); put16(t, gD); put16(t, 0);
    lk = t->n; patch(t, o_l[2], lk - ll); put16(t, 6); put16(t, 0); put16(t, 1); o_sub = put16(t, 0);
    sub = t->n; patch(t, o_sub, sub - lk); put16(t, 3); put16(t, 1); UINT o_bc = put16(t, 0); put16(t, 1); UINT o_ic = put16(t, 0); put16(t, 0); put16(t, 0);
    patch(t, o_bc, t->n - sub); coverage1(t, gA);
    patch(t, o_ic, t->n - sub); coverage1(t, gB);
    return t->n;
}
/* GPOS: script DFLT only, kern: a pair adjustment of V with A */
static UINT make_gpos(Buf *t)
{
    t->n = 0; put16(t, 1); put16(t, 0);
    UINT o_sl = put16(t, 0), o_fl = put16(t, 0), o_ll = put16(t, 0);
    UINT sl = t->n; patch(t, o_sl, sl); put16(t, 1); puttag(t, "DFLT"); UINT o_s = put16(t, 0);
    UINT s = t->n; patch(t, o_s, s - sl); put16(t, 4); put16(t, 0);
    put16(t, 0); put16(t, 0xFFFF); put16(t, 1); put16(t, 0);
    UINT fl = t->n; patch(t, o_fl, fl); put16(t, 1); puttag(t, "kern"); UINT o_f = put16(t, 0);
    patch(t, o_f, t->n - fl); put16(t, 0); put16(t, 1); put16(t, 0);
    UINT ll = t->n; patch(t, o_ll, ll); put16(t, 1); UINT o_l = put16(t, 0);
    UINT lk = t->n; patch(t, o_l, lk - ll); put16(t, 2); put16(t, 0); put16(t, 1); UINT o_sub = put16(t, 0);
    UINT sub = t->n; patch(t, o_sub, sub - lk); put16(t, 1); UINT o_cov = put16(t, 0); put16(t, 4); put16(t, 0); put16(t, 1); UINT o_ps = put16(t, 0);
    patch(t, o_ps, t->n - sub); put16(t, 1); put16(t, gA); put16(t, 0x10000 - 100);
    patch(t, o_cov, t->n - sub); coverage1(t, gV);
    return t->n;
}
/* BASE: horizontal latn hang 1400 ideo -300 idtp 1700 romn 0, extents -500..2000 (TRK: -600..2100);
 * vertical DFLT ideo 0 idtp 1000 romn 120 */
static void base_axis(Buf *t, UINT o_axis, const char *script, const char *const *tags, const int *v, int n, const int *mm, const int *trk)
{
    UINT ax = t->n; patch(t, o_axis, ax); UINT o_tl = put16(t, 0), o_bsl = put16(t, 0);
    patch(t, o_tl, t->n - ax); put16(t, (UINT)n); for (int i = 0; i < n; i++) puttag(t, tags[i]);
    UINT bsl = t->n; patch(t, o_bsl, bsl - ax); put16(t, 1); puttag(t, script); UINT o_bs = put16(t, 0);
    UINT bs = t->n; patch(t, o_bs, bs - bsl); UINT o_bv = put16(t, 0), o_mm = put16(t, 0), o_lmm = 0;
    put16(t, trk ? 1 : 0); if (trk) { puttag(t, "TRK "); o_lmm = put16(t, 0); }
    UINT bv = t->n; patch(t, o_bv, bv - bs); put16(t, 0); put16(t, (UINT)n); UINT o_c[8];
    for (int i = 0; i < n; i++) o_c[i] = put16(t, 0);
    for (int i = 0; i < n; i++) { patch(t, o_c[i], t->n - bv); put16(t, 1); put16(t, (UINT)v[i] & 0xFFFF); }
    for (int k = 0; k < 2; k++) {
        const int *e = k ? trk : mm;
        if (!e) continue;
        UINT m = t->n; patch(t, k ? o_lmm : o_mm, m - bs); UINT o_min = put16(t, 0), o_max = put16(t, 0); put16(t, 0);
        patch(t, o_min, t->n - m); put16(t, 1); put16(t, (UINT)e[0] & 0xFFFF);
        patch(t, o_max, t->n - m); put16(t, 1); put16(t, (UINT)e[1] & 0xFFFF);
    }
}
static UINT make_base(Buf *t)
{
    static const char *const ht[4] = { "hang", "ideo", "idtp", "romn" }, *const vt[3] = { "ideo", "idtp", "romn" };
    static const int hv[4] = { 1400, -300, 1700, 0 }, vv[3] = { 0, 1000, 120 }, mm[2] = { -500, 2000 }, trk[2] = { -600, 2100 };
    t->n = 0; put16(t, 1); put16(t, 0); UINT o_h = put16(t, 0), o_v = put16(t, 0);
    base_axis(t, o_h, "latn", ht, hv, 4, mm, trk);
    base_axis(t, o_v, "DFLT", vt, vv, 3, NULL, NULL);
    return t->n;
}
/* the font with a cmap of one character, mapped to V */
static IDWriteFontFace *cmap_face(IDWriteFactory2 *f, const BYTE *src, UINT64 size, UINT32 cp, BYTE **bytes)
{
    BYTE cmap[12 + 28]; memset(cmap, 0, sizeof cmap);
    w16(cmap + 2, 1); w16(cmap + 4, 3); w16(cmap + 6, 10); w32(cmap + 8, 12);   /* Windows, UCS-4: format 12, one group */
    w16(cmap + 12, 12); w32(cmap + 16, 28); w32(cmap + 24, 1); w32(cmap + 28, cp); w32(cmap + 32, cp); w32(cmap + 36, gV);
    Table t = { "cmap", cmap, sizeof cmap, 0 }; UINT n;
    *bytes = build_font(src, size, &t, 1, &n);
    return (IDWriteFontFace *)memory_face(f, *bytes, n, DWRITE_FONT_SIMULATIONS_NONE);
}
static BOOL close_to(FLOAT a, FLOAT b) { return fabsf(a - b) < 1e-3f; }
static BOOL is_matrix(const DWRITE_MATRIX *m, FLOAT a, FLOAT b, FLOAT c, FLOAT d, FLOAT dx, FLOAT dy)
{ return m->m11 == a && m->m12 == b && m->m21 == c && m->m22 == d && m->dx == dx && m->dy == dy; }

static void test_analyzer(IDWriteFactory2 *f, const BYTE *src, UINT64 size, IDWriteFontFace2 *plain, BOOL hb)
{
    IDWriteTextAnalyzer *a0 = NULL; IDWriteTextAnalyzer1 *a1 = NULL; IDWriteTextAnalyzer2 *an = NULL;
    CHECK(IDWriteFactory2_CreateTextAnalyzer(f, &a0) == S_OK && a0);
    if (!a0) return;
    CHECK(IDWriteTextAnalyzer_QueryInterface(a0, &IID_IDWriteTextAnalyzer1, (void **)&a1) == S_OK && (void *)a1 == (void *)a0);
    CHECK(IDWriteTextAnalyzer_QueryInterface(a0, &IID_IDWriteTextAnalyzer2, (void **)&an) == S_OK && (void *)an == (void *)a0);
    if (!an) { IDWriteTextAnalyzer_Release(a0); return; }
    DWRITE_SCRIPT_ANALYSIS latn = script_of(an, L"a"), arab = script_of(an, L"\x0627"), hani = script_of(an, L"\x4E00"), zzzz = script_of(an, L" "), zyyy = script_of(an, L"\n");
    DWRITE_SCRIPT_ANALYSIS bogus = { 0xFFFF, DWRITE_SCRIPT_SHAPES_DEFAULT };

    /* script properties */
    DWRITE_SCRIPT_PROPERTIES p;
    CHECK(IDWriteTextAnalyzer1_GetScriptProperties(a1, latn, &p) == S_OK && p.isoScriptCode == 0x6e74614c && p.isoScriptNumber == 215 && p.clusterLookahead == 1
          && p.justificationCharacter == 0x20 && p.usesWordDividers && p.isDiscreteWriting && !p.restrictCaretToClusters && !p.isConnectedWriting && !p.isBlockWriting);
    CHECK(IDWriteTextAnalyzer1_GetScriptProperties(a1, arab, &p) == S_OK && p.isoScriptCode == 0x62617241 && p.isoScriptNumber == 160 && p.clusterLookahead == 8
          && p.justificationCharacter == 0x0640 && p.isConnectedWriting && p.isCursiveWriting && p.usesWordDividers && !p.isDiscreteWriting);
    CHECK(IDWriteTextAnalyzer1_GetScriptProperties(a1, hani, &p) == S_OK && p.isoScriptNumber == 500 && p.isDiscreteWriting && p.isBlockWriting && !p.usesWordDividers);
    CHECK(IDWriteTextAnalyzer1_GetScriptProperties(a1, zzzz, &p) == S_OK && p.isoScriptCode == 0x7a7a7a5a && p.isoScriptNumber == 999);
    CHECK(IDWriteTextAnalyzer1_GetScriptProperties(a1, zyyy, &p) == S_OK && p.isoScriptCode == 0x7979795a && p.isoScriptNumber == 998);
    CHECK(IDWriteTextAnalyzer1_GetScriptProperties(a1, bogus, &p) == E_INVALIDARG);
    CHECK(IDWriteTextAnalyzer1_GetScriptProperties(a1, latn, NULL) == E_INVALIDARG);

    /* text complexity: a run of simple characters, or of not simple ones */
    BOOL simple = 2; UINT32 nread = 99; UINT16 gl[8];
    CHECK(IDWriteTextAnalyzer1_GetTextComplexity(a1, L"ABC", 3, (IDWriteFontFace *)plain, &simple, &nread, gl) == S_OK && simple && nread == 3
          && gl[0] == gA && gl[1] == gB && gl[2] == gC);
    memset(gl, 0xEE, sizeof gl);
    CHECK(IDWriteTextAnalyzer1_GetTextComplexity(a1, L"AB\x0627" L"C", 4, (IDWriteFontFace *)plain, &simple, &nread, gl) == S_OK && !simple && nread == 3 && gl[0] == 0xEEEE);
    CHECK(IDWriteTextAnalyzer1_GetTextComplexity(a1, L"\x0627" L"B", 2, (IDWriteFontFace *)plain, &simple, &nread, NULL) == S_OK && !simple && nread == 1);
    CHECK(IDWriteTextAnalyzer1_GetTextComplexity(a1, L"A\xD83D\xDE00", 3, (IDWriteFontFace *)plain, &simple, &nread, NULL) == S_OK && !simple && nread == 3);
    CHECK(IDWriteTextAnalyzer1_GetTextComplexity(a1, L"A\x200F" L"B", 3, (IDWriteFontFace *)plain, &simple, &nread, NULL) == S_OK && !simple && nread == 2);
    CHECK(IDWriteTextAnalyzer1_GetTextComplexity(a1, L"A\0B", 3, (IDWriteFontFace *)plain, &simple, &nread, NULL) == S_OK && simple && nread == 1);
    CHECK(IDWriteTextAnalyzer1_GetTextComplexity(a1, L"A", 0, (IDWriteFontFace *)plain, &simple, &nread, NULL) == S_OK && simple && nread == 0);
    simple = 2; nread = 99;
    CHECK(IDWriteTextAnalyzer1_GetTextComplexity(a1, L"A", 1, NULL, &simple, &nread, NULL) == E_INVALIDARG && !simple && !nread);
    CHECK(IDWriteTextAnalyzer1_GetTextComplexity(a1, NULL, 1, (IDWriteFontFace *)plain, &simple, &nread, NULL) == E_INVALIDARG);
    CHECK(IDWriteTextAnalyzer1_GetTextComplexity(a1, L"A", 1, (IDWriteFontFace *)plain, NULL, &nread, NULL) == E_INVALIDARG);

    /* orientation transforms: sideways turns a quarter further, the origin stays put */
    DWRITE_MATRIX m;
    CHECK(IDWriteTextAnalyzer1_GetGlyphOrientationTransform(a1, DWRITE_GLYPH_ORIENTATION_ANGLE_0_DEGREES, FALSE, &m) == S_OK && is_matrix(&m, 1, 0, 0, 1, 0, 0));
    CHECK(IDWriteTextAnalyzer1_GetGlyphOrientationTransform(a1, DWRITE_GLYPH_ORIENTATION_ANGLE_90_DEGREES, FALSE, &m) == S_OK && is_matrix(&m, 0, 1, -1, 0, 0, 0));
    CHECK(IDWriteTextAnalyzer1_GetGlyphOrientationTransform(a1, DWRITE_GLYPH_ORIENTATION_ANGLE_0_DEGREES, TRUE, &m) == S_OK && is_matrix(&m, 0, 1, -1, 0, 0, 0));
    CHECK(IDWriteTextAnalyzer1_GetGlyphOrientationTransform(a1, DWRITE_GLYPH_ORIENTATION_ANGLE_180_DEGREES, FALSE, &m) == S_OK && is_matrix(&m, -1, 0, 0, -1, 0, 0));
    CHECK(IDWriteTextAnalyzer1_GetGlyphOrientationTransform(a1, DWRITE_GLYPH_ORIENTATION_ANGLE_270_DEGREES, TRUE, &m) == S_OK && is_matrix(&m, 1, 0, 0, 1, 0, 0));
    m.m11 = 5;
    CHECK(IDWriteTextAnalyzer1_GetGlyphOrientationTransform(a1, 4, FALSE, &m) == E_INVALIDARG && is_matrix(&m, 0, 0, 0, 0, 0, 0));
    CHECK(IDWriteTextAnalyzer2_GetGlyphOrientationTransform(an, DWRITE_GLYPH_ORIENTATION_ANGLE_90_DEGREES, FALSE, 10, 20, &m) == S_OK && is_matrix(&m, 0, 1, -1, 0, 30, 10));
    CHECK(IDWriteTextAnalyzer2_GetGlyphOrientationTransform(an, DWRITE_GLYPH_ORIENTATION_ANGLE_180_DEGREES, TRUE, 10, 20, &m) == S_OK && is_matrix(&m, 0, -1, 1, 0, -10, 30));
    CHECK(IDWriteTextAnalyzer2_GetGlyphOrientationTransform(an, DWRITE_GLYPH_ORIENTATION_ANGLE_180_DEGREES, FALSE, 10, 20, &m) == S_OK && is_matrix(&m, -1, 0, 0, -1, 20, 40));
    CHECK(IDWriteTextAnalyzer2_GetGlyphOrientationTransform(an, DWRITE_GLYPH_ORIENTATION_ANGLE_0_DEGREES, FALSE, 10, 20, &m) == S_OK && is_matrix(&m, 1, 0, 0, 1, 0, 0));
    CHECK(IDWriteTextAnalyzer2_GetGlyphOrientationTransform(an, DWRITE_GLYPH_ORIENTATION_ANGLE_0_DEGREES, FALSE, 10, 20, NULL) == E_INVALIDARG);
    /* no turn, no shift: an unusable origin does not leak NaN into an upright glyph's matrix */
    CHECK(IDWriteTextAnalyzer2_GetGlyphOrientationTransform(an, DWRITE_GLYPH_ORIENTATION_ANGLE_270_DEGREES, TRUE, INFINITY, NAN, &m) == S_OK && is_matrix(&m, 1, 0, 0, 1, 0, 0));

    /* vertical orientation (Windows 11, sweep79 fuzz.dw_vert): R characters turn a quarter right (a normal run at 90
     * degrees), the rest stand (a sideways run, vertical metrics, at 0) and keep their bidi level; STACKED stands R
     * characters up too, except brackets, dashes, spaces and connected scripts, which turn (270 degrees in RTL text);
     * STACKED makes the level even (upright: not RTL). The paragraph's reading direction does not matter. */
    v_first = v_second = DWRITE_VERTICAL_GLYPH_ORIENTATION_DEFAULT; v_split = 0xFFFFFFFF; v_level = 0; o_fail = S_OK;
    CHECK(orient(an, L"a\x4E00" L"bc") == 3 && is_run(0, 0, 1, A90, 0, FALSE, FALSE) && is_run(1, 1, 1, A0, 0, TRUE, FALSE) && is_run(2, 2, 2, A90, 0, FALSE, FALSE));
    CHECK(orient(an, L"\xD840\xDC00" L"a") == 2 && is_run(0, 0, 2, A0, 0, TRUE, FALSE) && is_run(1, 2, 1, A90, 0, FALSE, FALSE));
    CHECK(orient(an, L"a\x00A9" L"1") == 3 && is_run(1, 1, 1, A0, 0, TRUE, FALSE) && is_run(2, 2, 1, A90, 0, FALSE, FALSE));   /* (c) is U */
    v_level = 1;
    CHECK(orient(an, L"a\x4E00") == 2 && is_run(0, 0, 1, A90, 1, FALSE, TRUE) && is_run(1, 1, 1, A0, 1, TRUE, TRUE));
    v_first = v_second = DWRITE_VERTICAL_GLYPH_ORIENTATION_STACKED;
    CHECK(orient(an, L"ab") == 1 && is_run(0, 0, 2, A0, 2, TRUE, FALSE));
    CHECK(orient(an, L"\x0627\x0644 45") == 2 && is_run(0, 0, 3, A270, 2, FALSE, TRUE) && is_run(1, 3, 2, A0, 2, TRUE, FALSE));
    /* a combining mark turns with its base (beh + fatha), so they are shaped together */
    CHECK(orient(an, L"\x0628\x064E" L"a") == 2 && is_run(0, 0, 2, A270, 2, FALSE, TRUE) && is_run(1, 2, 1, A0, 2, TRUE, FALSE));
    v_level = 0;
    CHECK(orient(an, L"\x0627\x0644 45") == 2 && is_run(0, 0, 3, A90, 0, FALSE, FALSE) && is_run(1, 3, 2, A0, 0, TRUE, FALSE));
    CHECK(orient(an, L"(x\x2014.") == 4 && is_run(0, 0, 1, A90, 0, FALSE, FALSE) && is_run(1, 1, 1, A0, 0, TRUE, FALSE)
          && is_run(2, 2, 1, A90, 0, FALSE, FALSE) && is_run(3, 3, 1, A0, 0, TRUE, FALSE));
    CHECK(orient(an, L"a b!") == 3 && is_run(1, 1, 1, A90, 0, FALSE, FALSE) && is_run(2, 2, 2, A0, 0, TRUE, FALSE));
    v_first = DWRITE_VERTICAL_GLYPH_ORIENTATION_DEFAULT; v_split = 1;
    CHECK(orient(an, L"ab") == 2 && is_run(0, 0, 1, A90, 0, FALSE, FALSE) && is_run(1, 1, 1, A0, 0, TRUE, FALSE));
    /* a surrogate pair across two ranges stays whole, with the first range's orientation */
    v_split = 2;
    CHECK(orient(an, L"A\xD83D\xDE00" L"(") == 3 && is_run(0, 0, 1, A90, 0, FALSE, FALSE) && is_run(1, 1, 2, A0, 0, TRUE, FALSE)
          && is_run(2, 3, 1, A90, 0, FALSE, FALSE));
    /* other reading directions: the same */
    v_split = 0xFFFFFFFF; v_first = v_second = DWRITE_VERTICAL_GLYPH_ORIENTATION_DEFAULT;
    s1_reading = DWRITE_READING_DIRECTION_BOTTOM_TO_TOP;
    CHECK(orient(an, L"a\x4E00" L"b") == 3 && is_run(0, 0, 1, A90, 0, FALSE, FALSE) && is_run(1, 1, 1, A0, 0, TRUE, FALSE) && is_run(2, 2, 1, A90, 0, FALSE, FALSE));
    s1_reading = DWRITE_READING_DIRECTION_LEFT_TO_RIGHT;
    CHECK(orient(an, L"a\x4E00" L"b") == 3 && is_run(0, 0, 1, A90, 0, FALSE, FALSE) && is_run(1, 1, 1, A0, 0, TRUE, FALSE) && is_run(2, 2, 1, A90, 0, FALSE, FALSE));
    v_first = v_second = DWRITE_VERTICAL_GLYPH_ORIENTATION_STACKED;
    CHECK(orient(an, L"ab") == 1 && is_run(0, 0, 2, A0, 0, TRUE, FALSE));
    s1_reading = DWRITE_READING_DIRECTION_TOP_TO_BOTTOM; v_first = v_second = DWRITE_VERTICAL_GLYPH_ORIENTATION_DEFAULT;
    v_split = 0xFFFFFFFF; o_fail = E_FAIL; src_text = L"a\x4E00"; src_len = 2; o_count = 0;
    CHECK(IDWriteTextAnalyzer2_AnalyzeVerticalGlyphOrientation(an, &source1, 0, 2, &sink1) == E_FAIL && o_count == 1);
    o_fail = S_OK; o_count = 0;
    CHECK(IDWriteTextAnalyzer2_AnalyzeVerticalGlyphOrientation(an, &source1, 0, 0, &sink1) == S_OK && !o_count);
    CHECK(IDWriteTextAnalyzer2_AnalyzeVerticalGlyphOrientation(an, NULL, 0, 2, &sink1) == E_INVALIDARG);
    CHECK(IDWriteTextAnalyzer2_AnalyzeVerticalGlyphOrientation(an, &source1, 0, 2, NULL) == E_INVALIDARG);

    /* character spacing: per cluster; zero-width glyphs keep their advance and their place */
    UINT16 cl3[3] = { 0, 1, 2 }, cl2[2] = { 0, 0 }; FLOAT adv[3] = { 10, 20, 30 }, oadv[3];
    DWRITE_GLYPH_OFFSET off[3] = { { 0, 0 }, { 0, 0 }, { 0, 0 } }, ooff[3]; DWRITE_SHAPING_GLYPH_PROPERTIES gp[3]; memset(gp, 0, sizeof gp);
    CHECK(IDWriteTextAnalyzer1_ApplyCharacterSpacing(a1, 2, 3, 0, 3, 3, cl3, adv, off, gp, oadv, ooff) == S_OK
          && oadv[0] == 15 && oadv[1] == 25 && oadv[2] == 35 && ooff[0].advanceOffset == 2 && ooff[2].advanceOffset == 2);
    CHECK(IDWriteTextAnalyzer1_ApplyCharacterSpacing(a1, -2, -3, 0, 3, 3, cl3, adv, off, gp, oadv, ooff) == S_OK && oadv[0] == 5 && ooff[0].advanceOffset == -2);
    /* the minimum advance comes back on the trimmed side, half each when both or none were trimmed */
    CHECK(IDWriteTextAnalyzer1_ApplyCharacterSpacing(a1, -4, -4, 10, 1, 1, cl3, adv, off, gp, oadv, ooff) == S_OK && oadv[0] == 10 && ooff[0].advanceOffset == 0);
    CHECK(IDWriteTextAnalyzer1_ApplyCharacterSpacing(a1, -4, 0, 10, 1, 1, cl3, adv, off, gp, oadv, ooff) == S_OK && oadv[0] == 10 && ooff[0].advanceOffset == 0);
    CHECK(IDWriteTextAnalyzer1_ApplyCharacterSpacing(a1, 0, -4, 10, 1, 1, cl3, adv, off, gp, oadv, ooff) == S_OK && oadv[0] == 10 && ooff[0].advanceOffset == 0);
    CHECK(IDWriteTextAnalyzer1_ApplyCharacterSpacing(a1, 0, 0, 20, 1, 1, cl3, adv, off, gp, oadv, ooff) == S_OK && oadv[0] == 20 && ooff[0].advanceOffset == 5);
    FLOAT adv2[2] = { 10, 0 }; DWRITE_GLYPH_OFFSET off2[2] = { { 0, 0 }, { -3, 1 } }; gp[1].isZeroWidthSpace = 1;
    CHECK(IDWriteTextAnalyzer1_ApplyCharacterSpacing(a1, 2, 3, 0, 2, 2, cl2, adv2, off2, gp, adv2, off2) == S_OK   /* in place */
          && adv2[0] == 15 && adv2[1] == 0 && off2[0].advanceOffset == 2 && off2[1].advanceOffset == -6 && off2[1].ascenderOffset == 1);
    oadv[0] = 7;
    CHECK(IDWriteTextAnalyzer1_ApplyCharacterSpacing(a1, 1, 1, -1, 3, 3, cl3, adv, off, gp, oadv, ooff) == E_INVALIDARG && oadv[0] == 0);
    UINT16 badcl[3] = { 0, 2, 1 };
    CHECK(IDWriteTextAnalyzer1_ApplyCharacterSpacing(a1, 1, 1, 0, 3, 3, badcl, adv, off, gp, oadv, ooff) == E_INVALIDARG);
    CHECK(IDWriteTextAnalyzer1_ApplyCharacterSpacing(a1, 1, 1, 0, 3, 3, NULL, adv, off, gp, oadv, ooff) == E_INVALIDARG);
    CHECK(IDWriteTextAnalyzer1_ApplyCharacterSpacing(a1, 1, 1, 0, 0, 0, NULL, NULL, NULL, NULL, NULL, NULL) == S_OK);

    /* a font with our own GSUB, GPOS and BASE */
    static Buf gsub, gpos, base;
    Table add[3] = { { "GSUB", gsub.b, make_gsub(&gsub), 0 }, { "GPOS", gpos.b, make_gpos(&gpos), 0 }, { "BASE", base.b, make_base(&base), 0 } };
    UINT n = 0; BYTE *made = build_font(src, size, add, 3, &n);
    IDWriteFontFace2 *face2 = memory_face(f, made, n, DWRITE_FONT_SIMULATIONS_NONE);
    IDWriteFontFace *face = (IDWriteFontFace *)face2;
    CHECK(face != NULL);
    if (face) {
        /* baselines: the BASE table, y-down for horizontal ones */
        INT32 c = 7; BOOL ex = 7; DWRITE_FONT_METRICS fm; IDWriteFontFace_GetMetrics(face, &fm);
#define BL(b, v, sim, sa, loc, want, wex) (c = 7, ex = 7, IDWriteTextAnalyzer1_GetBaseline(a1, face, b, v, sim, sa, loc, &c, &ex) == S_OK && c == (want) && ex == (wex))
        CHECK(BL(DWRITE_BASELINE_ROMAN, FALSE, FALSE, latn, NULL, 0, TRUE));
        CHECK(BL(DWRITE_BASELINE_DEFAULT, FALSE, FALSE, latn, NULL, 0, TRUE));
        CHECK(BL(DWRITE_BASELINE_HANGING, FALSE, FALSE, latn, NULL, -1400, TRUE));
        CHECK(BL(DWRITE_BASELINE_IDEOGRAPHIC_BOTTOM, FALSE, FALSE, latn, NULL, 300, TRUE));
        CHECK(BL(DWRITE_BASELINE_IDEOGRAPHIC_TOP, FALSE, FALSE, latn, NULL, -1700, TRUE));
        CHECK(BL(DWRITE_BASELINE_CENTRAL, FALSE, FALSE, latn, NULL, -700, TRUE));
        CHECK(BL(DWRITE_BASELINE_MINIMUM, FALSE, FALSE, latn, NULL, 500, TRUE));
        CHECK(BL(DWRITE_BASELINE_MAXIMUM, FALSE, FALSE, latn, L"en-US", -2000, TRUE));
        if (hb) CHECK(BL(DWRITE_BASELINE_MAXIMUM, FALSE, FALSE, latn, L"tr-TR", -2100, TRUE) && BL(DWRITE_BASELINE_MINIMUM, FALSE, FALSE, latn, L"tr-TR", 600, TRUE));
        /* not in the table: simulated from the metrics when allowed, never "exists" */
        CHECK(BL(DWRITE_BASELINE_MATH, FALSE, FALSE, latn, NULL, 0, FALSE));
        CHECK(BL(DWRITE_BASELINE_MATH, FALSE, TRUE, latn, NULL, -(fm.ascent + fm.descent) / 2, FALSE));
        /* vertical: the arab script falls back to DFLT, values as stored */
        CHECK(BL(DWRITE_BASELINE_DEFAULT, TRUE, FALSE, arab, NULL, 500, TRUE));
        CHECK(BL(DWRITE_BASELINE_ROMAN, TRUE, FALSE, arab, NULL, 120, TRUE));
        CHECK(BL(DWRITE_BASELINE_IDEOGRAPHIC_TOP, TRUE, FALSE, arab, NULL, 1000, TRUE));
        CHECK(BL(DWRITE_BASELINE_HANGING, TRUE, TRUE, arab, NULL, fm.capHeight * 6 / 7 + fm.descent, FALSE));
        CHECK(BL(DWRITE_BASELINE_MINIMUM, TRUE, FALSE, arab, NULL, 0, FALSE));   /* no extents for vertical DFLT */
        /* the plain face has no BASE table */
        c = 7; ex = 7;
        CHECK(IDWriteTextAnalyzer1_GetBaseline(a1, (IDWriteFontFace *)plain, DWRITE_BASELINE_IDEOGRAPHIC_TOP, FALSE, TRUE, latn, NULL, &c, &ex) == S_OK && !ex && c == -(INT32)fm.ascent);
        c = 7; ex = 7;
        CHECK(IDWriteTextAnalyzer1_GetBaseline(a1, face, 9, FALSE, TRUE, latn, NULL, &c, &ex) == E_INVALIDARG && !c && !ex);
        CHECK(IDWriteTextAnalyzer1_GetBaseline(a1, NULL, DWRITE_BASELINE_ROMAN, FALSE, TRUE, latn, NULL, &c, &ex) == E_INVALIDARG);
        CHECK(IDWriteTextAnalyzer1_GetBaseline(a1, face, DWRITE_BASELINE_ROMAN, FALSE, TRUE, bogus, NULL, &c, &ex) == E_INVALIDARG);
        CHECK(IDWriteTextAnalyzer1_GetBaseline(a1, face, DWRITE_BASELINE_ROMAN, FALSE, TRUE, latn, NULL, NULL, &ex) == E_INVALIDARG);
#undef BL

        /* typographic features: GSUB's and GPOS' for the script (arab falls back to latn, GPOS to DFLT), sorted */
        UINT32 nt = 99; DWRITE_FONT_FEATURE_TAG tags[8];
        CHECK(IDWriteTextAnalyzer2_GetTypographicFeatures(an, face, latn, NULL, 8, &nt, tags) == S_OK && nt == 4 && tags[0] == DWRITE_FONT_FEATURE_TAG_CONTEXTUAL_ALTERNATES
              && tags[1] == DWRITE_FONT_FEATURE_TAG_KERNING && tags[2] == DWRITE_FONT_FEATURE_TAG_STANDARD_LIGATURES && tags[3] == DWRITE_FONT_FEATURE_TAG_SMALL_CAPITALS);
        CHECK(IDWriteTextAnalyzer2_GetTypographicFeatures(an, face, arab, L"en-US", 8, &nt, tags) == S_OK && nt == 4);
        nt = 99; tags[0] = 0;
        CHECK(IDWriteTextAnalyzer2_GetTypographicFeatures(an, face, latn, NULL, 3, &nt, tags) == E_NOT_SUFFICIENT_BUFFER && nt == 4 && !tags[0]);
        if (hb) CHECK(IDWriteTextAnalyzer2_GetTypographicFeatures(an, face, latn, L"tr-TR", 8, &nt, tags) == S_OK && nt == 2
                      && tags[0] == DWRITE_FONT_FEATURE_TAG_KERNING && tags[1] == DWRITE_FONT_FEATURE_TAG_SMALL_CAPITALS);
        CHECK(IDWriteTextAnalyzer2_GetTypographicFeatures(an, (IDWriteFontFace *)plain, latn, NULL, 8, &nt, tags) == S_OK && nt == 0);
        CHECK(IDWriteTextAnalyzer2_GetTypographicFeatures(an, face, latn, NULL, 8, NULL, tags) == E_INVALIDARG);
        CHECK(IDWriteTextAnalyzer2_GetTypographicFeatures(an, face, latn, NULL, 8, &nt, NULL) == E_INVALIDARG);
        CHECK(IDWriteTextAnalyzer2_GetTypographicFeatures(an, NULL, latn, NULL, 8, &nt, tags) == E_INVALIDARG);
        CHECK(IDWriteTextAnalyzer2_GetTypographicFeatures(an, face, bogus, NULL, 8, &nt, tags) == E_INVALIDARG);

        /* a feature applies to the glyphs its lookups cover: extensions, format 2 ranges, a chained context's input */
        UINT16 g3[3]; UINT8 ap[3];
#define CF(tag, loc, x, y, z, a, b, cc) (g3[0] = x, g3[1] = y, g3[2] = z, memset(ap, 7, 3), \
        IDWriteTextAnalyzer2_CheckTypographicFeature(an, face, latn, loc, tag, 3, g3, ap) == S_OK && ap[0] == (a) && ap[1] == (b) && ap[2] == (cc))
        CHECK(CF(DWRITE_FONT_FEATURE_TAG_STANDARD_LIGATURES, NULL, gA, gB, gC, 1, 0, 0));
        CHECK(CF(DWRITE_FONT_FEATURE_TAG_SMALL_CAPITALS, NULL, gC, gD, gE, 1, 1, 0));
        CHECK(CF(DWRITE_FONT_FEATURE_TAG_CONTEXTUAL_ALTERNATES, NULL, gA, gB, gC, 0, 1, 0));
        CHECK(CF(DWRITE_FONT_FEATURE_TAG_KERNING, NULL, gV, gA, gV, 1, 0, 1));
        CHECK(CF(DWRITE_FONT_FEATURE_TAG_SWASH, NULL, gA, gB, gC, 0, 0, 0));
        if (hb) CHECK(CF(DWRITE_FONT_FEATURE_TAG_STANDARD_LIGATURES, L"tr-TR", gA, gB, gC, 0, 0, 0) && CF(DWRITE_FONT_FEATURE_TAG_SMALL_CAPITALS, L"tr-TR", gC, gD, gE, 1, 1, 0));
#undef CF
        CHECK(IDWriteTextAnalyzer2_CheckTypographicFeature(an, face, latn, NULL, DWRITE_FONT_FEATURE_TAG_KERNING, 0, NULL, NULL) == S_OK);
        CHECK(IDWriteTextAnalyzer2_CheckTypographicFeature(an, face, latn, NULL, DWRITE_FONT_FEATURE_TAG_KERNING, 3, NULL, ap) == E_INVALIDARG);
        CHECK(IDWriteTextAnalyzer2_CheckTypographicFeature(an, face, latn, NULL, DWRITE_FONT_FEATURE_TAG_KERNING, 3, g3, NULL) == E_INVALIDARG);
        CHECK(IDWriteTextAnalyzer2_CheckTypographicFeature(an, NULL, latn, NULL, DWRITE_FONT_FEATURE_TAG_KERNING, 3, g3, ap) == E_INVALIDARG);

        /* damaged tables: any answer, no crash and no endless loop */
        UINT seed = 4242; ULONGLONG t0 = GetTickCount64();
        for (int i = 0; i < 300; i++) {
            Table t[3]; BYTE *bad[3];
            for (int k = 0; k < 3; k++) { t[k] = add[k]; bad[k] = malloc(t[k].n); memcpy(bad[k], t[k].p, t[k].n); t[k].p = bad[k]; }
            for (int k = 0; k < 1 + i % 5; k++) {
                seed = seed * 1103515245 + 12345; int w = (int)(seed >> 16) % 3;
                seed = seed * 1103515245 + 12345; UINT at = (seed >> 16) % t[w].n;
                seed = seed * 1103515245 + 12345; bad[w][at] = (i & 1) ? 0xFF : (BYTE)(seed >> 16);
            }
            if (i % 7 == 0) t[(i / 7) % 3].n /= 2;
            UINT bn; BYTE *b = build_font(src, size, t, 3, &bn);
            IDWriteFontFace *bf = (IDWriteFontFace *)memory_face(f, b, bn, DWRITE_FONT_SIMULATIONS_NONE);
            if (bf) {
                UINT16 gg[4] = { gA, gB, gC, gV }; UINT8 aa[4];
                for (int bl = 0; bl <= 8; bl++) { IDWriteTextAnalyzer1_GetBaseline(a1, bf, bl, FALSE, TRUE, latn, L"tr-TR", &c, &ex); IDWriteTextAnalyzer1_GetBaseline(a1, bf, bl, TRUE, FALSE, latn, NULL, &c, &ex); }
                IDWriteTextAnalyzer2_GetTypographicFeatures(an, bf, latn, L"tr-TR", 8, &nt, tags);
                IDWriteTextAnalyzer2_CheckTypographicFeature(an, bf, latn, NULL, DWRITE_FONT_FEATURE_TAG_SMALL_CAPITALS, 4, gg, aa);
                IDWriteTextAnalyzer2_CheckTypographicFeature(an, bf, latn, NULL, DWRITE_FONT_FEATURE_TAG_CONTEXTUAL_ALTERNATES, 4, gg, aa);
                IDWriteFontFace_Release(bf);
            }
            free(b); for (int k = 0; k < 3; k++) free(bad[k]);
        }
        CHECK(GetTickCount64() - t0 < 20000);

        /* a GSUB that repeats itself: smcp lists 30000 lookups, all the same lookup of 30000 copies of one
         * subtable covering A. 4095 A and one glyph it misses: the work stays bounded, the answer right.
         * v 1: the 30000 subtable offsets are null; v 2: they lead to an Extension of an Extension (invalid) */
        for (int v = 0; v < 3; v++) {
            enum { R = 30000 };
            UINT fl = 10 + 14 + 6 + 8, ll = fl + 8 + 4 + 2 * R, lk = ll + 2 + 2 * R, sub = lk + 6 + 2 * R, n = sub + 6 + 6;
            BYTE *g = calloc(1, n);
            w16(g, 1); w16(g + 4, 10); w16(g + 6, fl); w16(g + 8, ll);
            w16(g + 10, 1); memcpy(g + 12, "latn", 4); w16(g + 16, 8);                   /* ScriptList */
            w16(g + 18, 4); w16(g + 20, 0);                                                /* Script: default LangSys */
            w16(g + 22, 0); w16(g + 24, 0xFFFF); w16(g + 26, 1); w16(g + 28, 0);           /* LangSys: feature 0 */
            w16(g + fl, 1); memcpy(g + fl + 2, "smcp", 4); w16(g + fl + 6, 8);             /* FeatureList */
            w16(g + fl + 10, R); for (UINT i = 0; i < R; i++) w16(g + fl + 12 + 2 * i, i); /* Feature: lookups 0..R-1 */
            w16(g + ll, R); for (UINT i = 0; i < R; i++) w16(g + ll + 2 + 2 * i, lk - ll);  /* LookupList: all one lookup */
            w16(g + lk, v == 2 ? 7 : 1); w16(g + lk + 4, R); for (UINT i = 0; i < R; i++) w16(g + lk + 6 + 2 * i, v == 1 ? 0 : sub - lk);
            w16(g + sub, 1); w16(g + sub + 2, v == 2 ? 7 : 6); w16(g + sub + 6, 1); w16(g + sub + 8, 1); w16(g + sub + 10, gA);
            Table t = { "GSUB", g, n, 0 }; UINT bn; BYTE *b = build_font(src, size, &t, 1, &bn);
            IDWriteFontFace *rf = (IDWriteFontFace *)memory_face(f, b, bn, DWRITE_FONT_SIMULATIONS_NONE);
            CHECK(rf != NULL);
            if (rf) {
                static UINT16 gg[4096]; static UINT8 aa[4096];
                for (int i = 0; i < 4096; i++) gg[i] = gA;
                gg[4095] = 0;
                ULONGLONG t1 = GetTickCount64();
                CHECK(IDWriteTextAnalyzer2_CheckTypographicFeature(an, rf, latn, NULL, DWRITE_FONT_FEATURE_TAG_SMALL_CAPITALS, 4096, gg, aa) == S_OK);
                CHECK(GetTickCount64() - t1 < 5000);
                CHECK(aa[0] == !v && aa[4094] == !v && aa[4095] == 0);
                IDWriteFontFace_Release(rf);
            }
            free(b); free(g);
        }
        IDWriteFontFace2_Release(face2);
    }
    free(made);

    /* justification opportunities from the glyph classes: blanks first, then letters (scripts with word dividers) */
    DWRITE_SHAPING_GLYPH_PROPERTIES jp[4]; memset(jp, 0, sizeof jp);
    jp[0].isClusterStart = 1; jp[0].justification = 2;   /* SCRIPT_JUSTIFY_CHARACTER */
    jp[1].isClusterStart = 1; jp[1].justification = 4;   /* BLANK */
    jp[2].isClusterStart = 1; jp[2].justification = 2;
    jp[3].isZeroWidthSpace = 1; jp[3].isDiacritic = 1; jp[3].justification = 5;   /* DIACRITIC */
    DWRITE_JUSTIFICATION_OPPORTUNITY jo[4]; memset(jo, 0xCC, sizeof jo);
    CHECK(IDWriteTextAnalyzer1_GetJustificationOpportunities(a1, (IDWriteFontFace *)plain, 20, latn, 4, 4, L"a bx", NULL, jp, jo) == S_OK);
    CHECK(jo[0].expansionMaximum == 1 && jo[0].expansionPriority == 1 && jo[0].compressionMaximum == 0 && jo[0].allowResidualExpansion && jo[0].applyToTrailingEdge && !jo[0].applyToLeadingEdge);
    CHECK(jo[1].expansionMaximum == 20 && jo[1].compressionMaximum == 2 && jo[1].expansionPriority == 2 && jo[1].compressionPriority == 2 && jo[1].allowResidualExpansion && !jo[1].allowResidualCompression);
    CHECK(jo[3].expansionMaximum == 0 && jo[3].expansionPriority == 0 && !jo[3].applyToTrailingEdge && !jo[3].allowResidualExpansion);
    CHECK(IDWriteTextAnalyzer1_GetJustificationOpportunities(a1, (IDWriteFontFace *)plain, 20, hani, 1, 1, L"\x4E00", NULL, jp, jo) == S_OK && jo[0].expansionMaximum == 10 && jo[0].expansionPriority == 2);
    CHECK(IDWriteTextAnalyzer1_GetJustificationOpportunities(a1, (IDWriteFontFace *)plain, 20, latn, 4, 4, NULL, NULL, NULL, jo) == E_INVALIDARG);
    CHECK(IDWriteTextAnalyzer1_GetJustificationOpportunities(a1, (IDWriteFontFace *)plain, 20, bogus, 4, 4, NULL, NULL, jp, jo) == E_INVALIDARG);
    CHECK(IDWriteTextAnalyzer1_GetJustificationOpportunities(a1, (IDWriteFontFace *)plain, 20, latn, 0, 0, NULL, NULL, NULL, NULL) == S_OK);
    /* connected scripts: the join before a kashida-class glyph stretches first */
    DWRITE_SHAPING_GLYPH_PROPERTIES ap3[3]; memset(ap3, 0, sizeof ap3);
    for (int i = 0; i < 3; i++) ap3[i].isClusterStart = 1;
    ap3[1].justification = 7; ap3[2].justification = 1;   /* SCRIPT_JUSTIFY_ARABIC_NORMAL, ARABIC_BLANK */
    CHECK(IDWriteTextAnalyzer1_GetJustificationOpportunities(a1, (IDWriteFontFace *)plain, 20, arab, 3, 3, L"\x0628\x0628 ", NULL, ap3, jo) == S_OK
          && jo[0].expansionPriority == 3 && jo[0].expansionMaximum == 20 && jo[0].applyToTrailingEdge && jo[1].expansionPriority == 0 && jo[2].expansionPriority == 2);

    /* spreading: blanks, then letters, then what is left over every residual glyph */
    CHECK(IDWriteTextAnalyzer1_GetJustificationOpportunities(a1, (IDWriteFontFace *)plain, 20, latn, 4, 4, L"a bx", NULL, jp, jo) == S_OK);
    FLOAT ja[4] = { 10, 5, 10, 0 }, jout[4]; DWRITE_GLYPH_OFFSET joff[4], joffo[4]; memset(joff, 0, sizeof joff);
    CHECK(IDWriteTextAnalyzer1_JustifyGlyphAdvances(a1, 30, 4, jo, ja, joff, jout, joffo) == S_OK && close_to(jout[0], 10) && close_to(jout[1], 10) && close_to(jout[2], 10) && jout[3] == 0);
    CHECK(IDWriteTextAnalyzer1_JustifyGlyphAdvances(a1, 50, 4, jo, ja, joff, jout, joffo) == S_OK && close_to(jout[0], 12) && close_to(jout[1], 26) && close_to(jout[2], 12) && jout[3] == 0
          && joffo[0].advanceOffset == 0);
    CHECK(IDWriteTextAnalyzer1_JustifyGlyphAdvances(a1, 24, 4, jo, ja, joff, jout, joffo) == S_OK && close_to(jout[1], 4) && close_to(jout[0], 10));
    CHECK(IDWriteTextAnalyzer1_JustifyGlyphAdvances(a1, 10, 4, jo, ja, joff, jout, joffo) == S_OK && close_to(jout[1], 3) && close_to(jout[0], 10));   /* no residual compression */
    /* minimums first, leading edges move the glyph */
    DWRITE_JUSTIFICATION_OPPORTUNITY lj[2]; memset(lj, 0, sizeof lj);
    lj[0].expansionMinimum = 3; lj[0].expansionMaximum = 3; lj[0].applyToLeadingEdge = 1;
    lj[1].expansionMaximum = 8; lj[1].expansionPriority = 1; lj[1].applyToLeadingEdge = 1; lj[1].applyToTrailingEdge = 1;
    CHECK(IDWriteTextAnalyzer1_JustifyGlyphAdvances(a1, 26, 2, lj, ja, joff, jout, joffo) == S_OK && close_to(jout[0], 13) && close_to(joffo[0].advanceOffset, 3)
          && close_to(jout[1], 13) && close_to(joffo[1].advanceOffset, 4));
    memcpy(jout, ja, sizeof ja); memcpy(joffo, joff, sizeof joff);
    CHECK(IDWriteTextAnalyzer1_JustifyGlyphAdvances(a1, 50, 4, jo, jout, joffo, jout, joffo) == S_OK && close_to(jout[0], 12) && close_to(jout[1], 26));   /* in place */
    CHECK(IDWriteTextAnalyzer1_JustifyGlyphAdvances(a1, 50, 4, NULL, ja, joff, jout, joffo) == E_INVALIDARG);
    CHECK(IDWriteTextAnalyzer1_JustifyGlyphAdvances(a1, 50, 0, NULL, NULL, NULL, NULL, NULL) == S_OK);

    /* justified glyphs: a copy for scripts without kashidas */
    UINT16 jc[4] = { 0, 1, 2, 2 }, jg[4] = { gA, gB, gC, gD }, ocl[8], og[8]; FLOAT oa[8]; DWRITE_GLYPH_OFFSET oo[8]; UINT32 act = 99;
    FLOAT jj[4] = { 11, 12, 13, 0 }; DWRITE_GLYPH_OFFSET jjo[4] = { { 1, 0 }, { 0, 0 }, { 0, 0 }, { 0, 0 } };
    CHECK(IDWriteTextAnalyzer1_GetJustifiedGlyphs(a1, (IDWriteFontFace *)plain, 20, latn, 4, 4, 8, jc, jg, ja, jj, jjo, jp, &act, ocl, og, oa, oo) == S_OK && act == 4
          && ocl[3] == 2 && og[1] == gB && oa[0] == 11 && oo[0].advanceOffset == 1);
    act = 99;
    CHECK(IDWriteTextAnalyzer1_GetJustifiedGlyphs(a1, (IDWriteFontFace *)plain, 20, latn, 4, 4, 3, jc, jg, ja, jj, jjo, jp, &act, ocl, og, oa, oo) == E_NOT_SUFFICIENT_BUFFER && act == 4);
    CHECK(IDWriteTextAnalyzer1_GetJustifiedGlyphs(a1, (IDWriteFontFace *)plain, 20, latn, 4, 4, 8, jc, jg, ja, jj, jjo, jp, NULL, ocl, og, oa, oo) == E_INVALIDARG);
    CHECK(IDWriteTextAnalyzer1_GetJustifiedGlyphs(a1, (IDWriteFontFace *)plain, 20, latn, 4, 4, 8, badcl, jg, ja, jj, jjo, jp, &act, ocl, og, oa, oo) == E_INVALIDARG);
    /* connected scripts: kashidas fill the stretched join, the glyph keeps the remainder; a font whose cmap has U+0640 */
    BYTE *kf = NULL, *nkf = NULL;
    IDWriteFontFace *kface = cmap_face(f, src, size, 0x0640, &kf), *nokface = cmap_face(f, src, size, 0x0641, &nkf);
    CHECK(kface && nokface && glyph_of((IDWriteFontFace2 *)kface, 0x0640) == gV && !glyph_of((IDWriteFontFace2 *)nokface, 0x0640));
    if (kface && nokface) {
        DWRITE_GLYPH_METRICS gm; DWRITE_FONT_METRICS km;
        IDWriteFontFace_GetDesignGlyphMetrics(kface, &gV, 1, &gm, FALSE); IDWriteFontFace_GetMetrics(kface, &km);
        FLOAT k = (FLOAT)gm.advanceWidth * 20 / km.designUnitsPerEm;
        FLOAT kadv[3] = { 10, 10, 10 }, kj[3] = { 10 + 2.5f * k, 10, 10 }; UINT16 kc[3] = { 0, 1, 2 }, kg[3] = { gA, gB, gC };
        DWRITE_GLYPH_OFFSET ko[3] = { { 0, 0 }, { 0, 0 }, { 0, 0 } };
        act = 99;
        CHECK(IDWriteTextAnalyzer1_GetJustifiedGlyphs(a1, kface, 20, arab, 3, 3, 4, kc, kg, kadv, kj, ko, ap3, &act, ocl, og, oa, oo) == E_NOT_SUFFICIENT_BUFFER && act == 5);
        CHECK(IDWriteTextAnalyzer1_GetJustifiedGlyphs(a1, kface, 20, arab, 3, 3, 8, kc, kg, kadv, kj, ko, ap3, &act, ocl, og, oa, oo) == S_OK && act == 5
              && og[0] == gA && og[1] == gV && og[2] == gV && og[3] == gB && og[4] == gC && close_to(oa[0], 10 + 0.5f * k) && close_to(oa[1], k) && close_to(oa[2], k)
              && oa[3] == 10 && ocl[0] == 0 && ocl[1] == 3 && ocl[2] == 4);
        /* without a kashida in the font the stretch stays in the advance */
        CHECK(IDWriteTextAnalyzer1_GetJustifiedGlyphs(a1, nokface, 20, arab, 3, 3, 8, kc, kg, kadv, kj, ko, ap3, &act, ocl, og, oa, oo) == S_OK && act == 3
              && close_to(oa[0], 10 + 2.5f * k) && ocl[1] == 1);
    }
    if (kface) IDWriteFontFace_Release(kface);
    if (nokface) IDWriteFontFace_Release(nokface);
    free(kf); free(nkf);
    IDWriteTextAnalyzer1_Release(a1); IDWriteTextAnalyzer2_Release(an);
    CHECK(IDWriteTextAnalyzer_Release(a0) == 0);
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


/* ---- vertical text: vertical metrics, sideways shaping and outlines, vertical layouts */
#define FLOW_CONFLICTS ((HRESULT)0x8898500B)   /* DWRITE_E_FLOWDIRECTIONCONFLICTS */
static const BYTE *sfnt_table(const BYTE *src, const char *tag, UINT *len)
{
    for (UINT i = 0; i < r16(src + 4); i++) if (!memcmp(src + 12 + 16 * i, tag, 4)) { *len = r32(src + 12 + 16 * i + 12); return src + r32(src + 12 + 16 * i + 8); }
    return NULL;
}
/* the ink's box of an outline */
static FLOAT ol_x0, ol_y0, ol_x1, ol_y1; static int ol_points;
static void ol_add(D2D1_POINT_2F p)
{
    if (!ol_points++) { ol_x0 = ol_x1 = p.x; ol_y0 = ol_y1 = p.y; return; }
    ol_x0 = fminf(ol_x0, p.x); ol_x1 = fmaxf(ol_x1, p.x); ol_y0 = fminf(ol_y0, p.y); ol_y1 = fmaxf(ol_y1, p.y);
}
static HRESULT STDMETHODCALLTYPE ol_qi(IUnknown *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE ol_ref(IUnknown *s) { (void)s; return 1; }
static void STDMETHODCALLTYPE ol_fill(ID2D1SimplifiedGeometrySink *s, D2D1_FILL_MODE m) { (void)s; (void)m; }
static void STDMETHODCALLTYPE ol_flags(ID2D1SimplifiedGeometrySink *s, D2D1_PATH_SEGMENT f) { (void)s; (void)f; }
static void STDMETHODCALLTYPE ol_begin(ID2D1SimplifiedGeometrySink *s, D2D1_POINT_2F p, D2D1_FIGURE_BEGIN b) { (void)s; (void)b; ol_add(p); }
static void STDMETHODCALLTYPE ol_lines(ID2D1SimplifiedGeometrySink *s, const D2D1_POINT_2F *p, UINT n) { (void)s; for (UINT i = 0; i < n; i++) ol_add(p[i]); }
static void STDMETHODCALLTYPE ol_beziers(ID2D1SimplifiedGeometrySink *s, const D2D1_BEZIER_SEGMENT *b, UINT n) { (void)s; for (UINT i = 0; i < n; i++) ol_add(b[i].point3); }
static void STDMETHODCALLTYPE ol_end(ID2D1SimplifiedGeometrySink *s, D2D1_FIGURE_END e) { (void)s; (void)e; }
static HRESULT STDMETHODCALLTYPE ol_close(ID2D1SimplifiedGeometrySink *s) { (void)s; return S_OK; }
static ID2D1SimplifiedGeometrySinkVtbl ol_vtbl = { ol_qi, ol_ref, ol_ref, ol_fill, ol_flags, ol_begin, ol_lines, ol_beziers, ol_end, ol_close };
static ID2D1SimplifiedGeometrySink ol_sink = { &ol_vtbl };

/* a renderer recording what IDWriteTextLayout::Draw hands it (IDWriteTextRenderer1 when r1_on) */
typedef struct { FLOAT x, y; int angle; BOOL sideways, r1; UINT32 count, pos, level; } DrawCall;
static DrawCall calls[16]; static int ncalls; static BOOL r1_on;
static HRESULT STDMETHODCALLTYPE tr_qi(IDWriteTextRenderer1 *r, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDWritePixelSnapping) || IsEqualIID(iid, &IID_IDWriteTextRenderer) ||
        (r1_on && IsEqualIID(iid, &IID_IDWriteTextRenderer1))) { *o = r; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tr_ref(IDWriteTextRenderer1 *r) { (void)r; return 1; }
static HRESULT STDMETHODCALLTYPE tr_snap(IDWriteTextRenderer1 *r, void *c, BOOL *d) { (void)r; (void)c; *d = TRUE; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr_xf(IDWriteTextRenderer1 *r, void *c, DWRITE_MATRIX *m) { (void)r; (void)c; DWRITE_MATRIX i = { 1, 0, 0, 1, 0, 0 }; *m = i; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr_ppd(IDWriteTextRenderer1 *r, void *c, FLOAT *p) { (void)r; (void)c; *p = 1; return S_OK; }
static void record(FLOAT x, FLOAT y, int angle, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *d, BOOL r1)
{ if (ncalls < 16) { DrawCall c = { x, y, angle, run->isSideways, r1, run->glyphCount, d->textPosition, run->bidiLevel }; calls[ncalls++] = c; } }
static HRESULT STDMETHODCALLTYPE tr_glyphs(IDWriteTextRenderer1 *r, void *c, FLOAT x, FLOAT y, DWRITE_MEASURING_MODE m, const DWRITE_GLYPH_RUN *run,
    const DWRITE_GLYPH_RUN_DESCRIPTION *d, IUnknown *e) { (void)r; (void)c; (void)m; (void)e; record(x, y, -1, run, d, FALSE); return S_OK; }
static HRESULT STDMETHODCALLTYPE tr_ul(IDWriteTextRenderer1 *r, void *c, FLOAT x, FLOAT y, const DWRITE_UNDERLINE *u, IUnknown *e) { (void)r; (void)c; (void)x; (void)y; (void)u; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr_st(IDWriteTextRenderer1 *r, void *c, FLOAT x, FLOAT y, const DWRITE_STRIKETHROUGH *s, IUnknown *e) { (void)r; (void)c; (void)x; (void)y; (void)s; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr_obj(IDWriteTextRenderer1 *r, void *c, FLOAT x, FLOAT y, IDWriteInlineObject *o, BOOL sw, BOOL rtl, IUnknown *e)
{ (void)r; (void)c; (void)x; (void)y; (void)o; (void)sw; (void)rtl; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr1_glyphs(IDWriteTextRenderer1 *r, void *c, FLOAT x, FLOAT y, DWRITE_GLYPH_ORIENTATION_ANGLE a, DWRITE_MEASURING_MODE m,
    const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *d, IUnknown *e) { (void)r; (void)c; (void)m; (void)e; record(x, y, (int)a, run, d, TRUE); return S_OK; }
static HRESULT STDMETHODCALLTYPE tr1_ul(IDWriteTextRenderer1 *r, void *c, FLOAT x, FLOAT y, DWRITE_GLYPH_ORIENTATION_ANGLE a, const DWRITE_UNDERLINE *u, IUnknown *e)
{ (void)r; (void)c; (void)x; (void)y; (void)a; (void)u; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr1_st(IDWriteTextRenderer1 *r, void *c, FLOAT x, FLOAT y, DWRITE_GLYPH_ORIENTATION_ANGLE a, const DWRITE_STRIKETHROUGH *s, IUnknown *e)
{ (void)r; (void)c; (void)x; (void)y; (void)a; (void)s; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr1_obj(IDWriteTextRenderer1 *r, void *c, FLOAT x, FLOAT y, DWRITE_GLYPH_ORIENTATION_ANGLE a, IDWriteInlineObject *o, BOOL sw, BOOL rtl, IUnknown *e)
{ (void)r; (void)c; (void)x; (void)y; (void)a; (void)o; (void)sw; (void)rtl; (void)e; return S_OK; }
static IDWriteTextRenderer1Vtbl tr_vtbl = { tr_qi, tr_ref, tr_ref, tr_snap, tr_xf, tr_ppd, tr_glyphs, tr_ul, tr_st, tr_obj, tr1_glyphs, tr1_ul, tr1_st, tr1_obj };
static IDWriteTextRenderer1 recorder = { &tr_vtbl };
static int draw(IDWriteTextLayout *l, BOOL r1) { ncalls = 0; r1_on = r1; return IDWriteTextLayout_Draw(l, NULL, (IDWriteTextRenderer *)&recorder, 0, 0) == S_OK ? ncalls : -1; }

static void test_vertical(IDWriteFactory2 *f, const BYTE *src, UINT64 size, IDWriteFontFace2 *plain)
{
    UINT mlen = 0; const BYTE *maxp = sfnt_table(src, "maxp", &mlen);
    CHECK(maxp && mlen >= 6);
    if (!maxp || mlen < 6) return;
    UINT ng = r16(maxp + 4);
    /* vhea + vmtx: every glyph advances 1500 down, 100 from the vertical origin to its top; GSUB: DFLT 'vert' turns A, B into A+3, B+3 */
    BYTE vhea[36]; memset(vhea, 0, sizeof vhea); w32(vhea, 0x11000); w16(vhea + 4, 1000); w16(vhea + 6, 0x10000 - 1000); w16(vhea + 10, 1500); w16(vhea + 34, 1);
    BYTE *vmtx = calloc(1, 4 + 2 * ng); w16(vmtx, 1500); w16(vmtx + 2, 100);
    for (UINT i = 1; i < ng; i++) w16(vmtx + 2 + 2 * i, 100);
    BYTE gsub[70]; memset(gsub, 0, sizeof gsub);
    w32(gsub, 0x10000); w16(gsub + 4, 10); w16(gsub + 6, 30); w16(gsub + 8, 44);
    w16(gsub + 10, 1); memcpy(gsub + 12, "DFLT", 4); w16(gsub + 16, 8);                 /* script list: DFLT at 18 */
    w16(gsub + 18, 4); w16(gsub + 24, 0xFFFF); w16(gsub + 26, 1); w16(gsub + 28, 0);  /* default language system: feature 0 */
    w16(gsub + 30, 1); memcpy(gsub + 32, "vert", 4); w16(gsub + 36, 8); w16(gsub + 40, 1); w16(gsub + 42, 0);
    w16(gsub + 44, 1); w16(gsub + 46, 4);                                              /* lookup 0 at 48 */
    w16(gsub + 48, 1); w16(gsub + 52, 1); w16(gsub + 54, 8);
    w16(gsub + 56, 1); w16(gsub + 58, 6); w16(gsub + 60, 3);                           /* single substitution, delta 3 */
    w16(gsub + 62, 1); w16(gsub + 64, 2); w16(gsub + 66, gA); w16(gsub + 68, gB);
    Table add[3] = { { "vhea", vhea, sizeof vhea, 0 }, { "vmtx", vmtx, 4 + 2 * ng, 0 }, { "GSUB", gsub, sizeof gsub, 0 } };
    UINT n = 0; BYTE *made = build_font(src, size, add, 3, &n);
    IDWriteFontFace2 *vf = memory_face(f, made, n, DWRITE_FONT_SIMULATIONS_NONE);
    CHECK(vf);
    if (!vf) { free(made); free(vmtx); return; }
    DWRITE_FONT_METRICS1 fm; IDWriteFontFace1_GetMetrics((IDWriteFontFace1 *)vf, &fm);
    FLOAT em = fm.designUnitsPerEm;   /* an em size of design units: placements come out in design units */

    /* vertical metrics: the font's vmtx; without one the em box of ascent and descent */
    DWRITE_GLYPH_METRICS gm, pm; INT32 adv = 0;
    CHECK(IDWriteFontFace2_GetDesignGlyphMetrics(vf, &gA, 1, &gm, TRUE) == S_OK && gm.advanceHeight == 1500 && gm.topSideBearing == 100);
    CHECK(IDWriteFontFace2_GetDesignGlyphMetrics(plain, &gA, 1, &pm, FALSE) == S_OK && pm.advanceHeight == fm.ascent + fm.descent && pm.verticalOriginY == (INT32)fm.ascent);
    CHECK(gm.verticalOriginY == 100 + ((INT32)fm.ascent - pm.topSideBearing) && gm.advanceWidth == pm.advanceWidth);   /* tsb + the glyph's top */
    CHECK(gm.bottomSideBearing == 1500 - 100 - ((INT32)pm.advanceHeight - pm.topSideBearing - pm.bottomSideBearing));
    CHECK(IDWriteFontFace2_GetDesignGlyphAdvances(vf, 1, &gA, &adv, TRUE) == S_OK && adv == 1500);
    CHECK(IDWriteFontFace2_GetDesignGlyphAdvances(vf, 1, &gA, &adv, FALSE) == S_OK && adv == (INT32)pm.advanceWidth);
    CHECK(IDWriteFontFace2_GetGdiCompatibleGlyphAdvances(vf, em, 1, NULL, FALSE, TRUE, 1, &gA, &adv) == S_OK && adv == 1500);

    /* sideways shaping: the vertical forms, vertical advances; not sideways: the nominal glyphs */
    IDWriteTextAnalyzer *a0 = NULL; IDWriteTextAnalyzer1 *an = NULL;
    CHECK(IDWriteFactory2_CreateTextAnalyzer(f, &a0) == S_OK && a0);
    if (a0) IDWriteTextAnalyzer_QueryInterface(a0, &IID_IDWriteTextAnalyzer1, (void **)&an);
    if (an) {
        DWRITE_SCRIPT_ANALYSIS sa = script_of((IDWriteTextAnalyzer2 *)an, L"AB");
        for (int side = 0; side < 2; side++) {
            UINT16 cl[2], g[8]; DWRITE_SHAPING_TEXT_PROPERTIES tp[2]; DWRITE_SHAPING_GLYPH_PROPERTIES gp[8]; UINT32 count = 0;
            FLOAT av[8]; DWRITE_GLYPH_OFFSET off[8];
            CHECK(IDWriteTextAnalyzer1_GetGlyphs(an, L"AB", 2, (IDWriteFontFace *)vf, side, FALSE, &sa, NULL, NULL, NULL, NULL, 0, 8, cl, tp, g, gp, &count) == S_OK && count == 2);
            CHECK(g[0] == (side ? gA + 3 : gA) && g[1] == (side ? gB + 3 : gB) && cl[0] == 0 && cl[1] == 1);
            CHECK(IDWriteTextAnalyzer1_GetGlyphPlacements(an, L"AB", cl, tp, 2, g, gp, count, (IDWriteFontFace *)vf, em, side, FALSE, &sa, NULL, NULL, NULL, 0, av, off) == S_OK);
            UINT16 gb = gB; DWRITE_GLYPH_METRICS bm; IDWriteFontFace2_GetDesignGlyphMetrics(vf, &gb, 1, &bm, FALSE);
            CHECK(side ? av[0] == 1500 && av[1] == 1500 : av[0] == pm.advanceWidth && av[1] == bm.advanceWidth);
            CHECK(off[0].advanceOffset == 0 && off[0].ascenderOffset == 0 && off[1].advanceOffset == 0 && off[1].ascenderOffset == 0);
            CHECK(IDWriteTextAnalyzer1_GetGdiCompatibleGlyphPlacements(an, L"AB", cl, tp, 2, g, gp, count, (IDWriteFontFace *)vf, em, 1, NULL, FALSE, side, FALSE, &sa,
                                                                       NULL, NULL, NULL, 0, av, off) == S_OK && (!side || av[0] == 1500));
            /* RTL sideways runs (stacked Arabic): logical order */
            CHECK(IDWriteTextAnalyzer1_GetGlyphs(an, L"AB", 2, (IDWriteFontFace *)vf, side, TRUE, &sa, NULL, NULL, NULL, NULL, 0, 8, cl, tp, g, gp, &count) == S_OK && count == 2
                  && cl[0] == 0 && cl[1] == 1 && (!side || (g[0] == gA + 3 && g[1] == gB + 3)));
        }
        /* a face without vertical forms keeps its glyphs */
        UINT16 cl[1], g[4]; DWRITE_SHAPING_TEXT_PROPERTIES tp[1]; DWRITE_SHAPING_GLYPH_PROPERTIES gp[4]; UINT32 count = 0;
        CHECK(IDWriteTextAnalyzer1_GetGlyphs(an, L"A", 1, (IDWriteFontFace *)plain, TRUE, FALSE, &sa, NULL, NULL, NULL, NULL, 0, 4, cl, tp, g, gp, &count) == S_OK && count == 1 && g[0] == gA);
        IDWriteTextAnalyzer1_Release(an);
    }
    if (a0) IDWriteTextAnalyzer_Release(a0);

    /* sideways outlines and bitmaps: a hyphen (wide, flat) stands up, centred on the baseline, below its origin */
    UINT16 hy = glyph_of(vf, '-'); FLOAT hadv = 40;
    for (int side = 0; side < 2; side++) {
        ol_points = 0;
        CHECK(IDWriteFontFace2_GetGlyphRunOutline(vf, 40, &hy, side ? NULL : &hadv, NULL, 1, side, FALSE, &ol_sink) == S_OK && ol_points > 2);
        if (side) CHECK(ol_y1 - ol_y0 > ol_x1 - ol_x0 && ol_y0 < 0 && ol_y1 > 0 && ol_x0 > 0);
        else CHECK(ol_x1 - ol_x0 > ol_y1 - ol_y0 && ol_y1 < 0);
        DWRITE_GLYPH_RUN run = { (IDWriteFontFace *)vf, 40, 1, &hy, NULL, NULL, side, 0 }; IDWriteGlyphRunAnalysis *ga = NULL; RECT b = { 0, 0, 0, 0 };
        CHECK(IDWriteFactory2_CreateGlyphRunAnalysis(f, &run, NULL, DWRITE_RENDERING_MODE_NATURAL, DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT,
                                                     DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0, 0, &ga) == S_OK && ga);
        if (ga) {
            CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(ga, DWRITE_TEXTURE_ALIASED_1x1, &b) == S_OK);
            if (side) CHECK(b.bottom - b.top > b.right - b.left && b.top < 0 && b.bottom > 0 && b.left >= 0);
            else CHECK(b.right - b.left > b.bottom - b.top && b.bottom <= 0);
            IDWriteGlyphRunAnalysis_Release(ga);
        }
    }
    IDWriteFontFace2_Release(vf);
    free(made); free(vmtx);

    /* layouts: top-to-bottom lines, flowing right to left, are the horizontal ones turned onto the page */
    IDWriteTextFormat *fmt = NULL; IDWriteTextFormat1 *fmt1 = NULL; IDWriteTextLayout *h = NULL, *v = NULL;
    CHECK(IDWriteFactory2_CreateTextFormat(f, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 20, L"en-us", &fmt) == S_OK);
    if (!fmt) return;
    CHECK(IDWriteTextFormat_QueryInterface(fmt, &IID_IDWriteTextFormat1, (void **)&fmt1) == S_OK && fmt1);
    CHECK(IDWriteFactory2_CreateTextLayout(f, L"ab", 2, fmt, 300, 200, &h) == S_OK && h);
    CHECK(IDWriteTextFormat_SetReadingDirection(fmt, DWRITE_READING_DIRECTION_TOP_TO_BOTTOM) == S_OK);
    CHECK(IDWriteFactory2_CreateTextLayout(f, L"ab\x00A9", 3, fmt, 300, 200, &v) == S_OK && v);   /* the conflict shows when laying out */
    DWRITE_TEXT_METRICS hm, vm; DWRITE_LINE_METRICS lm[2]; UINT32 lines = 0;
    CHECK(IDWriteTextLayout_GetMetrics(v, &vm) == FLOW_CONFLICTS && draw(v, TRUE) == -1);
    CHECK(IDWriteTextLayout_SetFlowDirection(v, DWRITE_FLOW_DIRECTION_RIGHT_TO_LEFT) == S_OK);
    CHECK(IDWriteTextLayout_GetMetrics(h, &hm) == S_OK && IDWriteTextLayout_GetMetrics(v, &vm) == S_OK);
    CHECK(IDWriteTextLayout_GetLineMetrics(v, lm, 2, &lines) == S_OK && lines == 1);
    DWRITE_FONT_METRICS1 am; IDWriteFontFace1_GetMetrics((IDWriteFontFace1 *)plain, &am);   /* Arial's; (c) advances by ascent + descent */
    CHECK(fabsf(vm.height - hm.width - (am.ascent + am.descent) * 20.f / am.designUnitsPerEm) < 0.01f && fabsf(vm.width - lm[0].height) < 0.01f
          && vm.top == 0 && fabsf(vm.left + vm.width - 300) < 0.01f);
    CHECK(vm.layoutWidth == 300 && vm.layoutHeight == 200 && vm.lineCount == 1);
    /* Draw: 'ab' turned (90 degrees, a normal run), (c) upright (a sideways run at 0), down the right edge */
    CHECK(draw(v, TRUE) == 2 && calls[0].r1 && calls[0].angle == DWRITE_GLYPH_ORIENTATION_ANGLE_90_DEGREES && !calls[0].sideways && calls[0].pos == 0 && calls[0].count == 2
          && calls[0].y == 0 && calls[0].x < 300 && calls[0].x > 300 - lm[0].height);
    CHECK(calls[1].angle == DWRITE_GLYPH_ORIENTATION_ANGLE_0_DEGREES && calls[1].sideways && calls[1].pos == 2 && calls[1].y > 0 && calls[1].y < vm.height
          && fabsf(calls[1].x - (300 - lm[0].baseline)) < 0.01f);
    CHECK(draw(v, FALSE) == 2 && !calls[0].r1 && calls[0].sideways == FALSE && calls[1].sideways);   /* a plain renderer gets the runs */
    /* hit testing on the page */
    BOOL trail = TRUE, inside = FALSE; DWRITE_HIT_TEST_METRICS ht; FLOAT px = 0, py = 0;
    CHECK(IDWriteTextLayout_HitTestPoint(v, 300 - lm[0].height / 2, 1, &trail, &inside, &ht) == S_OK && inside && !trail && ht.textPosition == 0
          && fabsf(ht.width - lm[0].height) < 0.01f && ht.top == 0 && ht.height > 0 && fabsf(ht.left - vm.left) < 0.01f);
    CHECK(IDWriteTextLayout_HitTestTextPosition(v, 2, FALSE, &px, &py, &ht) == S_OK && ht.textPosition == 2 && py == ht.top && px == ht.left && py > 0
          && fabsf(ht.width - lm[0].height) < 0.01f);
    UINT32 nr = 0;
    CHECK(IDWriteTextLayout_HitTestTextRange(v, 0, 3, 0, 0, &ht, 1, &nr) == S_OK && nr == 1 && ht.top == 0 && fabsf(ht.height - vm.height) < 0.01f);
    /* bottom to top, flowing left to right: up the left edge, turned a quarter left */
    CHECK(IDWriteTextLayout_SetReadingDirection(v, DWRITE_READING_DIRECTION_BOTTOM_TO_TOP) == S_OK && IDWriteTextLayout_GetMetrics(v, &vm) == S_OK);   /* still perpendicular */
    CHECK(IDWriteTextLayout_SetFlowDirection(v, DWRITE_FLOW_DIRECTION_TOP_TO_BOTTOM) == S_OK && IDWriteTextLayout_GetMetrics(v, &vm) == FLOW_CONFLICTS);   /* parallel */
    CHECK(IDWriteTextLayout_SetFlowDirection(v, DWRITE_FLOW_DIRECTION_LEFT_TO_RIGHT) == S_OK && IDWriteTextLayout_GetMetrics(v, &vm) == S_OK && vm.left == 0
          && fabsf(vm.top + vm.height - 200) < 0.01f);
    CHECK(draw(v, TRUE) == 1 && calls[0].angle == DWRITE_GLYPH_ORIENTATION_ANGLE_270_DEGREES && !calls[0].sideways && calls[0].y == 200 && calls[0].x > 0);
    /* horizontal lines must not flow sideways either */
    CHECK(IDWriteTextLayout_SetReadingDirection(v, DWRITE_READING_DIRECTION_LEFT_TO_RIGHT) == S_OK && IDWriteTextLayout_GetMetrics(v, &vm) == FLOW_CONFLICTS);
    IDWriteTextLayout_Release(v); v = NULL;

    /* IDWriteTextFormat1 on formats and layouts: STACKED stands everything up */
    IDWriteFontFallback *fb = BAD, *sys = NULL;
    CHECK(IDWriteTextFormat1_GetVerticalGlyphOrientation(fmt1) == DWRITE_VERTICAL_GLYPH_ORIENTATION_DEFAULT && IDWriteTextFormat1_GetLastLineWrapping(fmt1)
          && IDWriteTextFormat1_GetOpticalAlignment(fmt1) == DWRITE_OPTICAL_ALIGNMENT_NONE);
    CHECK(IDWriteTextFormat1_SetVerticalGlyphOrientation(fmt1, DWRITE_VERTICAL_GLYPH_ORIENTATION_STACKED + 1) == E_INVALIDARG);
    CHECK(IDWriteTextFormat1_SetOpticalAlignment(fmt1, DWRITE_OPTICAL_ALIGNMENT_NO_SIDE_BEARINGS + 1) == E_INVALIDARG);
    CHECK(IDWriteTextFormat1_GetFontFallback(fmt1, &fb) == S_OK && !fb && IDWriteTextFormat1_GetFontFallback(fmt1, NULL) == E_INVALIDARG);
    CHECK(IDWriteFactory2_GetSystemFontFallback(f, &sys) == S_OK && sys);
    CHECK(IDWriteTextFormat1_SetFontFallback(fmt1, sys) == S_OK && IDWriteTextFormat1_GetFontFallback(fmt1, &fb) == S_OK && fb == sys);
    if (fb && fb != BAD) IDWriteFontFallback_Release(fb);
    CHECK(IDWriteTextFormat1_SetFontFallback(fmt1, NULL) == S_OK && IDWriteTextFormat1_GetFontFallback(fmt1, &fb) == S_OK && !fb);
    CHECK(IDWriteTextFormat1_SetVerticalGlyphOrientation(fmt1, DWRITE_VERTICAL_GLYPH_ORIENTATION_STACKED) == S_OK
          && IDWriteTextFormat1_SetFontFallback(fmt1, sys) == S_OK && IDWriteTextFormat_SetFlowDirection(fmt, DWRITE_FLOW_DIRECTION_RIGHT_TO_LEFT) == S_OK);
    CHECK(IDWriteFactory2_CreateTextLayout(f, L"ab", 2, fmt, 300, 200, &v) == S_OK && v);
    if (v) {
        IDWriteTextFormat1 *lf1 = NULL; IDWriteFontFallback *lfb = NULL;
        CHECK(IDWriteTextLayout_QueryInterface(v, &IID_IDWriteTextFormat1, (void **)&lf1) == S_OK && lf1 && (void *)lf1 != (void *)v);
        if (lf1) {
            CHECK(IDWriteTextFormat1_GetVerticalGlyphOrientation(lf1) == DWRITE_VERTICAL_GLYPH_ORIENTATION_STACKED);
            CHECK(IDWriteTextFormat1_GetFontFallback(lf1, &lfb) == S_OK && lfb == sys);
            if (lfb) IDWriteFontFallback_Release(lfb);
            CHECK(IDWriteTextFormat1_GetReadingDirection(lf1) == DWRITE_READING_DIRECTION_TOP_TO_BOTTOM);   /* the format's methods, second vtable */
            CHECK(draw(v, TRUE) == 1 && calls[0].sideways && calls[0].angle == DWRITE_GLYPH_ORIENTATION_ANGLE_0_DEGREES && calls[0].count == 2);
            CHECK(IDWriteTextFormat1_SetVerticalGlyphOrientation(lf1, DWRITE_VERTICAL_GLYPH_ORIENTATION_DEFAULT) == S_OK);
            CHECK(draw(v, TRUE) == 1 && !calls[0].sideways && calls[0].angle == DWRITE_GLYPH_ORIENTATION_ANGLE_90_DEGREES);
            IUnknown *u1 = NULL, *u2 = NULL;   /* one object */
            CHECK(IDWriteTextFormat1_QueryInterface(lf1, &IID_IUnknown, (void **)&u1) == S_OK && IDWriteTextLayout_QueryInterface(v, &IID_IUnknown, (void **)&u2) == S_OK && u1 == u2);
            if (u1) IUnknown_Release(u1);
            if (u2) IUnknown_Release(u2);
            IDWriteTextFormat1_Release(lf1);
        }
        IDWriteTextLayout_Release(v);
    }
    /* STACKED Arabic in a top-to-bottom line turns to 270, against the line: it reads down its own slot after 'ab'
     * (RTL glyphs from the slot's top), its ascent to the left of the central baseline */
    v = NULL;
    CHECK(IDWriteFactory2_CreateTextLayout(f, L"ab\x0627\x0644", 4, fmt, 300, 200, &v) == S_OK && v);
    if (v) {
        CHECK(IDWriteTextLayout_HitTestTextPosition(v, 2, FALSE, &px, &py, &ht) == S_OK && py > 0);
        CHECK(draw(v, TRUE) == 2 && calls[0].sideways && calls[0].y == 0 && calls[1].angle == DWRITE_GLYPH_ORIENTATION_ANGLE_270_DEGREES
              && !calls[1].sideways && calls[1].pos == 2 && (calls[1].level & 1) && fabsf(calls[1].y - py) < 0.01f && calls[1].x > calls[0].x);
        IDWriteTextLayout_Release(v);
    }
    if (sys) IDWriteFontFallback_Release(sys);

    CHECK(IDWriteTextFormat_SetReadingDirection(fmt, DWRITE_READING_DIRECTION_LEFT_TO_RIGHT) == S_OK && IDWriteTextFormat_SetFlowDirection(fmt, DWRITE_FLOW_DIRECTION_TOP_TO_BOTTOM) == S_OK);
    /* the format's fallback: one MapCharacters result covers its whole mapped range, so the CJK text is one run */
    CHECK(IDWriteFactory2_CreateTextLayout(f, L"a\x65e5\x672c\x8a9e", 4, fmt, 300, 200, &v) == S_OK && v);
    if (v) {
        CHECK(draw(v, FALSE) == 2 && calls[1].pos == 1 && calls[1].count == 3);
        IDWriteTextLayout_Release(v);
    }
    /* last-line wrapping off: the last line that fits takes the rest of its paragraph */
    CHECK(IDWriteFactory2_CreateTextLayout(f, L"aaaa bbbb cccc dddd\neeee", 24, fmt, 60, 50, &v) == S_OK && v);
    if (v) {
        IDWriteTextFormat1 *lf1 = NULL; DWRITE_LINE_METRICS lms[8];
        IDWriteTextLayout_QueryInterface(v, &IID_IDWriteTextFormat1, (void **)&lf1);
        CHECK(IDWriteTextLayout_GetLineMetrics(v, lms, 8, &lines) == S_OK && lines == 5);
        CHECK(lf1 && IDWriteTextFormat1_SetLastLineWrapping(lf1, FALSE) == S_OK && !IDWriteTextFormat1_GetLastLineWrapping(lf1));
        CHECK(IDWriteTextLayout_GetLineMetrics(v, lms, 8, &lines) == S_OK && lines == 3 && lms[1].length == 15 && lms[2].length == 4);   /* 50 DIPs fit two lines */
        /* optical alignment: the first glyph's left side bearing goes */
        DWRITE_HIT_TEST_METRICS h0, h1; FLOAT x, y;
        CHECK(IDWriteTextLayout_HitTestTextPosition(v, 0, FALSE, &x, &y, &h0) == S_OK);
        CHECK(IDWriteTextFormat1_SetOpticalAlignment(lf1, DWRITE_OPTICAL_ALIGNMENT_NO_SIDE_BEARINGS) == S_OK && IDWriteTextLayout_HitTestTextPosition(v, 0, FALSE, &x, &y, &h1) == S_OK);
        CHECK(h1.left < h0.left && h0.left == 0);
        if (lf1) IDWriteTextFormat1_Release(lf1);
        IDWriteTextLayout_Release(v);
    }
    /* optical alignment on a justified line: the right bearing extends past the box edge */
    CHECK(IDWriteFactory2_CreateTextLayout(f, L"bb bb bb", 8, fmt, 60, 100, &v) == S_OK && v);
    if (v) {
        IDWriteTextFormat1 *lf1 = NULL; DWRITE_LINE_METRICS lms[4]; DWRITE_HIT_TEST_METRICS hj; FLOAT x, y;
        IDWriteTextLayout_QueryInterface(v, &IID_IDWriteTextFormat1, (void **)&lf1);
        CHECK(IDWriteTextLayout_SetTextAlignment(v, DWRITE_TEXT_ALIGNMENT_JUSTIFIED) == S_OK
              && lf1 && IDWriteTextFormat1_SetOpticalAlignment(lf1, DWRITE_OPTICAL_ALIGNMENT_NO_SIDE_BEARINGS) == S_OK);
        CHECK(IDWriteTextLayout_GetLineMetrics(v, lms, 4, &lines) == S_OK && lines >= 2 && lms[0].length >= 5);
        CHECK(IDWriteTextLayout_HitTestTextPosition(v, 4, FALSE, &x, &y, &hj) == S_OK && hj.left + hj.width > 60.0f);
        if (lf1) IDWriteTextFormat1_Release(lf1);
        IDWriteTextLayout_Release(v);
    }
    IDWriteTextLayout_Release(h);
    IDWriteTextFormat1_Release(fmt1);
    IDWriteTextFormat_Release(fmt);
}

int main(void)
{
    IDWriteFactory2 *f = NULL; IDWriteFactory *f0 = NULL; IDWriteFactory1 *f1 = NULL; IUnknown *f3 = BAD;
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory2, (IUnknown **)&f) == S_OK && f);
    if (!f) { printf("DWRITE2 FAIL\n"); return 1; }
    CHECK(IDWriteFactory2_QueryInterface(f, &IID_IDWriteFactory1, (void **)&f1) == S_OK && (void *)f1 == (void *)f);
    CHECK(IDWriteFactory2_QueryInterface(f, &IID_IDWriteFactory, (void **)&f0) == S_OK && (void *)f0 == (void *)f);
    CHECK(IDWriteFactory2_QueryInterface(f, &IID_IDWriteFactory4, (void **)&f3) == S_OK && (void *)f3 == (void *)f);
    if (f3) IUnknown_Release(f3);
    f3 = BAD;
    static const GUID bogus_iid = { 0xdeadbeef, 0, 0, { 0 } };
    CHECK(IDWriteFactory2_QueryInterface(f, &bogus_iid, (void **)&f3) == E_NOINTERFACE && !f3);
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

        char hb_env[4] = "";
        GetEnvironmentVariableA("TITANIA_TEST_HARFBUZZ", hb_env, sizeof hb_env);   /* the runner: HarfBuzz for this architecture */
        test_analyzer(f, src, size, plain, !strcmp(hb_env, "1"));
        test_vertical(f, src, size, plain);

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
