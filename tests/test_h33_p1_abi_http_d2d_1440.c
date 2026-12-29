/*
 * Focused dual-arch regression tests for Bug Hunt 33 P1 ABI/OOB, deadlock, perf, unification, and cap fixes:
 *   1. H33-ABI-01 (src/dwrite_tables.cpp): COLR v1 PaintReader 32-bit unsigned offset wrap
 *      (baseGlyphListOffset / layerListOffset = 0xFFFFFFFC..0xFFFFFFFF).
 *   2. H33-ABI-02 (src/p2_inst_ext.cpp): WIM metadata root.liSubdirOffset 64-bit wrap
 *      (0xFFFFFFFFFFFFFFF8 / 0xFFFFFFFFFFFFFFFF).
 *   3. H33-UNIFY-06 (src/util/lzx.h, src/p2_inst_ext.cpp, src/p3_zero_empty.cpp):
 *      Unified LZX/LZXD decoder PA30 (msdelta) & PA19 (mspatcha) roundtrip + truncated stream rejection.
 *   4. H33-ABI-03 + H33-AV-02 #10 + H33-UNIFY-10 #1 (src/wic_codecs.cpp, src/wic.h):
 *      BMP RLE8/RLE4 bfOffBits=0xFFFFFFFE/0xFFFFFFFF wrap on i386 & x64, Encoder::CreateNewFrame
 *      local-var + tt_poke_copy, and 64-bit wic_row_bytes overflow check via GdipCreateBitmapFromScan0.
 *   5. H33-DLK-02 + H33-CIO-08 (src/httpapi.cpp):
 *      TerminateThread during maybe_stop_io_thread_locked never leaves g_io_stopping stuck; subsequent
 *      HTTP server init/url/terminate cycles succeed without deadlock.
 *   6. H33-PERF-04 (src/d2d1_target.cpp):
 *      RTFront<...> hot state & draw/clip methods (valid + NULL + PAGE_READONLY + PAGE_NOACCESS).
 *   7. H31-GFX-08 #3 (src/dxva2.cpp):
 *      DXVA-HD plugin with MaxStreamStates > 64 (128) supports stream >= 64.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <d3d9.h>
#include <dxvahd.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite_3.h>
#include <wincodec.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page;
static void *g_noacc_page;

static void w16be(BYTE *p, UINT v) { p[0] = (BYTE)(v >> 8); p[1] = (BYTE)v; }
static void w32be(BYTE *p, UINT v) { w16be(p, v >> 16); w16be(p + 2, v); }
static UINT r16be(const BYTE *p) { return ((UINT)p[0] << 8) | p[1]; }
static UINT r32be(const BYTE *p) { return (r16be(p) << 16) | r16be(p + 2); }
static void w16le(BYTE *p, UINT v) { p[0] = (BYTE)(v & 0xFF); p[1] = (BYTE)((v >> 8) & 0xFF); }
static void w32le(BYTE *p, UINT v) { w16le(p, v); w16le(p + 2, v >> 16); }

static uint32_t test_crc32(const BYTE *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++) c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return ~c;
}

/* ===================================================================== 1. H33-ABI-01: DWrite COLR v1 wrap */
typedef struct { IDWriteFontFileStream s; BYTE *p; UINT64 n; } MemStream;
static HRESULT STDMETHODCALLTYPE ms_qi(IDWriteFontFileStream *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileStream)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ms_ref(IDWriteFontFileStream *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE ms_read(IDWriteFontFileStream *s, const void **p, UINT64 off, UINT64 n, void **ctx)
{
    MemStream *m = (MemStream *)s;
    if (off > m->n || n > m->n - off) return E_FAIL;
    *p = m->p + off; *ctx = NULL; return S_OK;
}
static void STDMETHODCALLTYPE ms_rel(IDWriteFontFileStream *s, void *c) { (void)s; (void)c; }
static HRESULT STDMETHODCALLTYPE ms_size(IDWriteFontFileStream *s, UINT64 *n) { *n = ((MemStream *)s)->n; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_time(IDWriteFontFileStream *s, UINT64 *t) { (void)s; *t = 0; return S_OK; }
static IDWriteFontFileStreamVtbl g_ms_vtbl = { ms_qi, ms_ref, ms_ref, ms_read, ms_rel, ms_size, ms_time };

static HRESULT STDMETHODCALLTYPE ml_qi(IDWriteFontFileLoader *l, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileLoader)) { *o = l; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ml_ref(IDWriteFontFileLoader *l) { (void)l; return 1; }
static HRESULT STDMETHODCALLTYPE ml_create(IDWriteFontFileLoader *l, const void *k, UINT32 n, IDWriteFontFileStream **s)
{
    (void)l;
    if (n != sizeof(MemStream *)) return E_INVALIDARG;
    *s = &(*(MemStream *const *)k)->s;
    return S_OK;
}
static IDWriteFontFileLoaderVtbl g_ml_vtbl = { ml_qi, ml_ref, ml_ref, ml_create };
static IDWriteFontFileLoader g_mem_loader = { &g_ml_vtbl };

typedef struct { char tag[5]; const BYTE *p; UINT n; } SfntTab;
static int cmp_sfnt_tab(const void *a, const void *b)
{
    return memcmp(((const SfntTab *)a)->tag, ((const SfntTab *)b)->tag, 4);
}
static BYTE *rebuild_sfnt(const BYTE *src, UINT64 size, const SfntTab *add, int nadd, UINT *out_size)
{
    SfntTab t[64]; int n = 0;
    UINT ntab = r16be(src + 4);
    for (UINT i = 0; i < ntab && n < 56; i++) {
        const BYTE *rec = src + 12 + 16 * i;
        BOOL skip = FALSE;
        for (int k = 0; k < nadd; k++) if (!memcmp(rec, add[k].tag, 4)) skip = TRUE;
        if (skip || (UINT64)r32be(rec + 8) + r32be(rec + 12) > size) continue;
        memcpy(t[n].tag, rec, 4); t[n].tag[4] = 0;
        t[n].p = src + r32be(rec + 8); t[n].n = r32be(rec + 12);
        n++;
    }
    for (int k = 0; k < nadd && n < 64; k++) t[n++] = add[k];
    qsort(t, (size_t)n, sizeof *t, cmp_sfnt_tab);
    UINT off = 12 + 16 * (UINT)n, total = off;
    for (int i = 0; i < n; i++) total += (t[i].n + 3u) & ~3u;
    BYTE *out = (BYTE *)calloc(1, total);
    if (!out) return NULL;
    w32be(out, 0x00010000u); w16be(out + 4, (UINT)n);
    for (int i = 0; i < n; i++) {
        BYTE *rec = out + 12 + 16 * i;
        memcpy(rec, t[i].tag, 4); w32be(rec + 8, off); w32be(rec + 12, t[i].n);
        memcpy(out + off, t[i].p, t[i].n);
        off += (t[i].n + 3u) & ~3u;
    }
    *out_size = total;
    return out;
}

static IDWriteFontFace7 *make_mem_face7(IDWriteFactory2 *f, BYTE *buf, UINT n)
{
    static MemStream slots[16];
    static int used = 0;
    MemStream *m = &slots[used++ % 16];
    m->s.lpVtbl = &g_ms_vtbl; m->p = buf; m->n = n;
    IDWriteFontFile *file = NULL;
    IDWriteFontFace *face = NULL;
    IDWriteFontFace7 *face7 = NULL;
    if (IDWriteFactory2_CreateCustomFontFileReference(f, &m, sizeof m, &g_mem_loader, &file) != S_OK) return NULL;
    if (IDWriteFactory2_CreateFontFace(f, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, &file, 0, DWRITE_FONT_SIMULATIONS_NONE, &face) == S_OK) {
        IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace7, (void **)&face7);
        IDWriteFontFace_Release(face);
    }
    IDWriteFontFile_Release(file);
    return face7;
}

static void test_dwrite_colr_v1_wrap(void)
{
    IDWriteFactory2 *fac = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory2, (IUnknown **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;
    IDWriteFactory2_RegisterFontFileLoader(fac, &g_mem_loader);

    IDWriteFontCollection *coll = NULL;
    hr = IDWriteFactory2_GetSystemFontCollection(fac, &coll, FALSE);
    CHECK(hr == S_OK && coll != NULL, "GetSystemFontCollection hr=%#lx", (unsigned long)hr);
    if (!coll) { IDWriteFactory2_Release(fac); return; }

    /* Grab any system TrueType font as a base font */
    const BYTE *src = NULL; UINT64 src_sz = 0;
    void *frag_ctx = NULL;
    IDWriteFontFileStream *sys_stm = NULL;
    UINT16 gA = 1;
    UINT32 nfam = IDWriteFontCollection_GetFontFamilyCount(coll);
    for (UINT32 fi = 0; fi < nfam && !src; fi++) {
        IDWriteFontFamily *fam = NULL;
        if (FAILED(IDWriteFontCollection_GetFontFamily(coll, fi, &fam)) || !fam) continue;
        IDWriteFont *fnt = NULL;
        if (SUCCEEDED(IDWriteFontFamily_GetFont(fam, 0, &fnt)) && fnt) {
            IDWriteFontFace *ff = NULL;
            if (SUCCEEDED(IDWriteFont_CreateFontFace(fnt, &ff)) && ff) {
                if (IDWriteFontFace_GetType(ff) == DWRITE_FONT_FACE_TYPE_TRUETYPE) {
                    UINT32 nf = 1; IDWriteFontFile *ffile = NULL;
                    if (SUCCEEDED(IDWriteFontFace_GetFiles(ff, &nf, &ffile)) && ffile) {
                        const void *key = NULL; UINT32 ksz = 0;
                        IDWriteFontFileLoader *ldr = NULL;
                        if (SUCCEEDED(IDWriteFontFile_GetReferenceKey(ffile, &key, &ksz)) &&
                            SUCCEEDED(IDWriteFontFile_GetLoader(ffile, &ldr)) && ldr) {
                            if (SUCCEEDED(IDWriteFontFileLoader_CreateStreamFromKey(ldr, key, ksz, &sys_stm)) && sys_stm) {
                                if (SUCCEEDED(IDWriteFontFileStream_GetFileSize(sys_stm, &src_sz)) && src_sz > 64) {
                                    const void *p = NULL;
                                    if (SUCCEEDED(IDWriteFontFileStream_ReadFileFragment(sys_stm, &p, 0, src_sz, &frag_ctx)) && p) {
                                        src = (const BYTE *)p;
                                        UINT32 cp = 'A';
                                        IDWriteFontFace_GetGlyphIndices(ff, &cp, 1, &gA);
                                        if (gA == 0) gA = 1;
                                    }
                                }
                            }
                            IDWriteFontFileLoader_Release(ldr);
                        }
                        IDWriteFontFile_Release(ffile);
                    }
                }
                IDWriteFontFace_Release(ff);
            }
            IDWriteFont_Release(fnt);
        }
        IDWriteFontFamily_Release(fam);
    }
    CHECK(src != NULL, "Found base TrueType system font");
    if (!src) {
        if (sys_stm) IDWriteFontFileStream_Release(sys_stm);
        IDWriteFontCollection_Release(coll);
        IDWriteFactory2_UnregisterFontFileLoader(fac, &g_mem_loader);
        IDWriteFactory2_Release(fac);
        return;
    }

    static const BYTE cpal[] = { 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 14, 0, 0, 0x00, 0x00, 0xFF, 0xFF };

    /* 1a & 1b: baseGlyphListOffset = 0xFFFFFFFC and 0xFFFFFFFF (32-bit wrap off + 4 <= colr_tbl.size()) */
    UINT32 bad_bases[2] = { 0xFFFFFFFCu, 0xFFFFFFFFu };
    for (int bi = 0; bi < 2; bi++) {
        BYTE colr1[40];
        memset(colr1, 0, sizeof colr1);
        w16be(colr1, 1);
        w32be(colr1 + 14, bad_bases[bi]);
        SfntTab tabs[2] = { { "COLR", colr1, sizeof colr1 }, { "CPAL", cpal, sizeof cpal } };
        UINT fn = 0; BYTE *fb = rebuild_sfnt(src, src_sz, tabs, 2, &fn);
        IDWriteFontFace7 *f7 = fb ? make_mem_face7(fac, fb, fn) : NULL;
        CHECK(f7 != NULL, "H33-ABI-01 face7 for base=%#x", bad_bases[bi]);
        if (f7) {
            IDWritePaintReader *pr = NULL;
            hr = IDWriteFontFace7_CreatePaintReader(f7, DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE, DWRITE_PAINT_FEATURE_LEVEL_COLR_V1, &pr);
            CHECK(hr == S_OK && pr != NULL, "H33-ABI-01 CreatePaintReader hr=%#lx", (unsigned long)hr);
            if (pr) {
                DWRITE_PAINT_ELEMENT el;
                memset(&el, 0xAA, sizeof el);
                hr = IDWritePaintReader_SetCurrentGlyph(pr, gA, &el, sizeof el, NULL, NULL);
                CHECK(hr == S_OK && el.paintType == DWRITE_PAINT_TYPE_NONE,
                      "H33-ABI-01 wrapped baseGlyphListOffset=%#x rejected cleanly (hr=%#lx type=%d)",
                      bad_bases[bi], (unsigned long)hr, (int)el.paintType);
                IDWritePaintReader_Release(pr);
            }
            IDWriteFontFace7_Release(f7);
        }
        free(fb);
    }

    /* 1c: valid baseGlyphList -> PaintColrLayers, wrapped layerListOffset = 0xFFFFFFFC */
    {
        BYTE colr1[34 + 10 + 6];
        memset(colr1, 0, sizeof colr1);
        w16be(colr1, 1);
        w32be(colr1 + 14, 34);            /* baseGlyphListOffset = 34 */
        w32be(colr1 + 18, 0xFFFFFFFCu);   /* wrapped layerListOffset */
        w32be(colr1 + 34, 1);             /* 1 base glyph record */
        w16be(colr1 + 38, gA);
        w32be(colr1 + 40, 10);            /* PaintColrLayers at 34 + 10 = 44 */
        colr1[44] = 1;                    /* format 1: PaintColrLayers */
        colr1[45] = 1;                    /* numLayers = 1 */
        w32be(colr1 + 46, 0);             /* firstLayerIndex = 0 */
        SfntTab tabs[2] = { { "COLR", colr1, sizeof colr1 }, { "CPAL", cpal, sizeof cpal } };
        UINT fn = 0; BYTE *fb = rebuild_sfnt(src, src_sz, tabs, 2, &fn);
        IDWriteFontFace7 *f7 = fb ? make_mem_face7(fac, fb, fn) : NULL;
        CHECK(f7 != NULL, "H33-ABI-01 face7 for wrapped layerListOffset");
        if (f7) {
            IDWritePaintReader *pr = NULL;
            hr = IDWriteFontFace7_CreatePaintReader(f7, DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE, DWRITE_PAINT_FEATURE_LEVEL_COLR_V1, &pr);
            CHECK(hr == S_OK && pr != NULL, "H33-ABI-01 CreatePaintReader(layer) hr=%#lx", (unsigned long)hr);
            if (pr) {
                DWRITE_PAINT_ELEMENT el;
                memset(&el, 0, sizeof el);
                hr = IDWritePaintReader_SetCurrentGlyph(pr, gA, &el, sizeof el, NULL, NULL);
                CHECK(hr == S_OK && el.paintType == DWRITE_PAINT_TYPE_LAYERS,
                      "H33-ABI-01 root PaintColrLayers hr=%#lx type=%d", (unsigned long)hr, (int)el.paintType);
                hr = IDWritePaintReader_MoveToFirstChild(pr, &el, sizeof el);
                CHECK(FAILED(hr), "H33-ABI-01 wrapped layerListOffset MoveToFirstChild rejected (hr=%#lx)", (unsigned long)hr);
                IDWritePaintReader_Release(pr);
            }
            IDWriteFontFace7_Release(f7);
        }
        free(fb);
    }

    /* 1d: valid COLR v1 PaintColrLayers + valid layerList -> PaintSolid still works */
    {
        BYTE colr1[34 + 10 + 6 + 8 + 5];
        memset(colr1, 0, sizeof colr1);
        w16be(colr1, 1);
        w32be(colr1 + 14, 34);  /* baseGlyphList at 34 */
        w32be(colr1 + 18, 50);  /* layerList at 50 */
        w32be(colr1 + 34, 1); w16be(colr1 + 38, gA); w32be(colr1 + 40, 10); /* PaintColrLayers at 44 */
        colr1[44] = 1; colr1[45] = 1; w32be(colr1 + 46, 0);
        w32be(colr1 + 50, 1); w32be(colr1 + 54, 8); /* layer 0 at 50 + 8 = 58 */
        colr1[58] = 2; w16be(colr1 + 59, 0); w16be(colr1 + 61, 0x4000); /* PaintSolid, pal 0, alpha 1.0 */
        SfntTab tabs[2] = { { "COLR", colr1, sizeof colr1 }, { "CPAL", cpal, sizeof cpal } };
        UINT fn = 0; BYTE *fb = rebuild_sfnt(src, src_sz, tabs, 2, &fn);
        IDWriteFontFace7 *f7 = fb ? make_mem_face7(fac, fb, fn) : NULL;
        CHECK(f7 != NULL, "H33-ABI-01 valid COLR v1 face7");
        if (f7) {
            IDWritePaintReader *pr = NULL;
            hr = IDWriteFontFace7_CreatePaintReader(f7, DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE, DWRITE_PAINT_FEATURE_LEVEL_COLR_V1, &pr);
            if (SUCCEEDED(hr) && pr) {
                DWRITE_PAINT_ELEMENT el;
                memset(&el, 0, sizeof el);
                CHECK(IDWritePaintReader_SetCurrentGlyph(pr, gA, &el, sizeof el, NULL, NULL) == S_OK &&
                      el.paintType == DWRITE_PAINT_TYPE_LAYERS, "H33-ABI-01 valid COLR v1 root");
                CHECK(IDWritePaintReader_MoveToFirstChild(pr, &el, sizeof el) == S_OK &&
                      el.paintType == DWRITE_PAINT_TYPE_SOLID, "H33-ABI-01 valid COLR v1 child solid");
                IDWritePaintReader_Release(pr);
            }
            IDWriteFontFace7_Release(f7);
        }
        free(fb);
    }

    IDWriteFontFileStream_ReleaseFileFragment(sys_stm, frag_ctx);
    IDWriteFontFileStream_Release(sys_stm);
    IDWriteFontCollection_Release(coll);
    IDWriteFactory2_UnregisterFontFileLoader(fac, &g_mem_loader);
    IDWriteFactory2_Release(fac);
}

/* ===================================================================== 2 & 3. H33-ABI-02 (WIM) + H33-UNIFY-06 (LZX) */
#pragma pack(push, 1)
typedef struct {
    BYTE Size[7];
    BYTE Flags;
    uint64_t Offset;
    uint64_t OriginalSize;
} WimResShort;
typedef struct {
    char ImageTag[8];
    DWORD cbSize;
    DWORD dwVersion;
    DWORD dwFlags;
    DWORD dwCompressionSize;
    GUID gWIMGuid;
    WORD usPartNumber;
    WORD usTotalParts;
    DWORD dwImageCount;
    WimResShort rhOffsetTable;
    WimResShort rhXmlData;
    WimResShort rhBootMetadata;
    DWORD dwBootIndex;
    WimResShort rhIntegrity;
    BYTE bUnused[60];
} WimHdr;
typedef struct {
    WimResShort rh;
    uint16_t usPartNumber;
    uint32_t dwRefCount;
    uint8_t bHash[20];
} WimResLong;
typedef struct {
    uint64_t liLength;
    uint32_t dwAttributes;
    uint32_t dwSecurityId;
    uint64_t liSubdirOffset;
    uint64_t liUnused1;
    uint64_t liUnused2;
    uint64_t liCreationTime;
    uint64_t liLastAccessTime;
    uint64_t liLastWriteTime;
    uint8_t bHash[20];
    uint32_t dwUnused3;
    uint32_t dwReparseTag;
    uint32_t dwReparseReserved;
    uint16_t wStreams;
    uint16_t wShortNameLength;
    uint16_t wFileNameLength;
} WimDirEntry;
#pragma pack(pop)

static void set_res_sz(WimResShort *r, uint64_t sz)
{
    for (int i = 0; i < 7; i++) r->Size[i] = (BYTE)((sz >> (i * 8)) & 0xFFu);
}

static int write_crafted_wim(const WCHAR *path, uint64_t subdir_off)
{
    BYTE meta[128];
    memset(meta, 0, sizeof meta);
    /* sec_len = 0 -> root_off = 8 */
    WimDirEntry root;
    memset(&root, 0, sizeof root);
    root.liLength = 104;
    root.dwAttributes = FILE_ATTRIBUTE_DIRECTORY;
    root.liSubdirOffset = subdir_off;
    memcpy(meta + 8, &root, sizeof root);

    WimResLong look;
    memset(&look, 0, sizeof look);
    set_res_sz(&look.rh, sizeof meta);
    look.rh.Flags = 0x02u /* WIM_RESHDR_METADATA */;
    look.rh.Offset = sizeof(WimHdr);
    look.rh.OriginalSize = sizeof meta;
    look.usPartNumber = 1;
    look.dwRefCount = 1;

    static const WCHAR xml[] = L"<WIM></WIM>";
    DWORD xml_bytes = (DWORD)(wcslen(xml) * sizeof(WCHAR));

    WimHdr hdr;
    memset(&hdr, 0, sizeof hdr);
    memcpy(hdr.ImageTag, "MSWIM\0\0\0", 8);
    hdr.cbSize = sizeof(WimHdr);
    hdr.dwVersion = 0x00010D00u;
    hdr.usPartNumber = 1;
    hdr.usTotalParts = 1;
    hdr.dwImageCount = 1;
    set_res_sz(&hdr.rhOffsetTable, sizeof look);
    hdr.rhOffsetTable.Offset = sizeof(WimHdr) + sizeof meta;
    hdr.rhOffsetTable.OriginalSize = sizeof look;
    set_res_sz(&hdr.rhXmlData, xml_bytes);
    hdr.rhXmlData.Offset = sizeof(WimHdr) + sizeof meta + sizeof look;
    hdr.rhXmlData.OriginalSize = xml_bytes;

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = WriteFile(hf, &hdr, sizeof hdr, &w, NULL) && w == sizeof hdr &&
              WriteFile(hf, meta, sizeof meta, &w, NULL) && w == sizeof meta &&
              WriteFile(hf, &look, sizeof look, &w, NULL) && w == sizeof look &&
              WriteFile(hf, xml, xml_bytes, &w, NULL) && w == xml_bytes;
    CloseHandle(hf);
    return ok ? 1 : 0;
}

static void test_wim_and_lzx(void)
{
    /* 2a. H33-ABI-02: WIM metadata root.liSubdirOffset 64-bit wrap */
    HMODULE hw = LoadLibraryA("wimgapi.dll");
    CHECK(hw != NULL, "LoadLibrary(wimgapi.dll)");
    if (hw) {
        typedef HANDLE (WINAPI *p_cf_t)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD *);
        typedef HANDLE (WINAPI *p_li_t)(HANDLE, DWORD);
        typedef BOOL   (WINAPI *p_ch_t)(HANDLE);
        p_cf_t pCreate = (p_cf_t)(void *)GetProcAddress(hw, "WIMCreateFile");
        p_li_t pLoad   = (p_li_t)(void *)GetProcAddress(hw, "WIMLoadImage");
        p_ch_t pClose  = (p_ch_t)(void *)GetProcAddress(hw, "WIMCloseHandle");
        CHECK(pCreate && pLoad && pClose, "wimgapi exports");
        if (pCreate && pLoad && pClose) {
            WCHAR tdir[MAX_PATH], wpath[MAX_PATH];
            GetTempPathW(MAX_PATH, tdir);
            uint64_t bad_offs[2] = { 0xFFFFFFFFFFFFFFF8ULL, 0xFFFFFFFFFFFFFFFFULL };
            for (int i = 0; i < 2; i++) {
                _snwprintf(wpath, MAX_PATH, L"%ls\\h33_bad_%lu_%d.wim", tdir, (unsigned long)GetCurrentProcessId(), i);
                CHECK(write_crafted_wim(wpath, bad_offs[i]), "write crafted WIM %d", i);
                HANDLE hwim = pCreate(wpath, GENERIC_READ, 3 /* WIM_OPEN_EXISTING */, 0, 0, NULL);
                CHECK(hwim != NULL, "WIMCreateFile(bad %d)", i);
                if (hwim) {
                    HANDLE himg = pLoad(hwim, 1);
                    CHECK(himg == NULL, "H33-ABI-02 WIMLoadImage rejected wrapped liSubdirOffset=%llx",
                          (unsigned long long)bad_offs[i]);
                    if (himg) pClose(himg);
                    pClose(hwim);
                }
                DeleteFileW(wpath);
            }
            /* Sanity: empty root (liSubdirOffset == 0) loads cleanly */
            _snwprintf(wpath, MAX_PATH, L"%ls\\h33_ok_%lu.wim", tdir, (unsigned long)GetCurrentProcessId());
            CHECK(write_crafted_wim(wpath, 0), "write valid empty WIM");
            HANDLE hwim = pCreate(wpath, GENERIC_READ, 3, 0, 0, NULL);
            CHECK(hwim != NULL, "WIMCreateFile(valid)");
            if (hwim) {
                HANDLE himg = pLoad(hwim, 1);
                CHECK(himg != NULL, "H33-ABI-02 valid empty WIMLoadImage succeeds");
                if (himg) pClose(himg);
                pClose(hwim);
            }
            DeleteFileW(wpath);
        }
    }

    /* 2b. H33-UNIFY-06: msdelta PA30 LZXD roundtrip + truncated stream rejection */
    HMODULE hmd = LoadLibraryA("msdelta.dll");
    CHECK(hmd != NULL, "LoadLibrary(msdelta.dll)");
    if (hmd) {
        typedef struct { const void *lpStart; SIZE_T uSize; BOOL Editable; } DELTA_INPUT_;
        typedef struct { void *lpStart; SIZE_T uSize; } DELTA_OUTPUT_;
        typedef BOOL (WINAPI *p_cd_t)(int64_t, int64_t, int64_t, DELTA_INPUT_, DELTA_INPUT_,
                                      DELTA_INPUT_, DELTA_INPUT_, DELTA_INPUT_, const FILETIME *, DWORD, DELTA_OUTPUT_ *);
        typedef BOOL (WINAPI *p_ad_t)(int64_t, DELTA_INPUT_, DELTA_INPUT_, DELTA_OUTPUT_ *);
        typedef BOOL (WINAPI *p_df_t)(void *);
        p_cd_t pCreateDelta = (p_cd_t)(void *)GetProcAddress(hmd, "CreateDeltaB");
        p_ad_t pApplyDelta  = (p_ad_t)(void *)GetProcAddress(hmd, "ApplyDeltaB");
        p_df_t pDeltaFree   = (p_df_t)(void *)GetProcAddress(hmd, "DeltaFree");
        CHECK(pCreateDelta && pApplyDelta && pDeltaFree, "msdelta exports");
        if (pCreateDelta && pApplyDelta && pDeltaFree) {
            BYTE src[8192], tgt[8192];
            for (size_t i = 0; i < sizeof src; i++) {
                src[i] = (BYTE)((i * 31u + 7u) & 0xFFu);
                tgt[i] = src[i];
            }
            for (size_t i = 1000; i < 1600; i++) tgt[i] ^= 0x5Au;
            for (size_t i = 5000; i < 5500; i++) tgt[i] = (BYTE)(i & 0xFFu);
            DELTA_INPUT_ ds = { src, sizeof src, FALSE };
            DELTA_INPUT_ dt = { tgt, sizeof tgt, FALSE };
            DELTA_INPUT_ empty = { NULL, 0, FALSE };
            DELTA_OUTPUT_ dout = { NULL, 0 };
            BOOL ok = pCreateDelta(1 /* DELTA_FILE_TYPE_RAW */, 0, 0, ds, dt, empty, empty, empty, NULL, 0x8003 /* CALG_MD5 */, &dout);
            CHECK(ok && dout.lpStart && dout.uSize > 16, "H33-UNIFY-06 CreateDeltaB ok=%d sz=%lu", ok, (unsigned long)dout.uSize);
            if (ok && dout.lpStart) {
                DELTA_INPUT_ ddelta = { dout.lpStart, dout.uSize, FALSE };
                DELTA_OUTPUT_ aout = { NULL, 0 };
                BOOL aok = pApplyDelta(0, ds, ddelta, &aout);
                CHECK(aok && aout.lpStart && aout.uSize == sizeof tgt && memcmp(aout.lpStart, tgt, sizeof tgt) == 0,
                      "H33-UNIFY-06 PA30 ApplyDeltaB roundtrip ok=%d sz=%lu", aok, (unsigned long)aout.uSize);
                if (aout.lpStart) pDeltaFree(aout.lpStart);

                /* Truncate delta payload mid-stream: must fail cleanly */
                DELTA_INPUT_ trunc_in = { dout.lpStart, dout.uSize / 2, FALSE };
                DELTA_OUTPUT_ tout = { NULL, 0 };
                CHECK(!pApplyDelta(0, ds, trunc_in, &tout), "H33-UNIFY-06 truncated PA30 rejected");
                if (tout.lpStart) pDeltaFree(tout.lpStart);
                pDeltaFree(dout.lpStart);
            }
        }
    }

    /* 2c. H33-UNIFY-06: mspatcha PA19 chunked LZXD decode (uncompressed block + odd pad) & truncated stream */
    HMODULE hmp = LoadLibraryA("mspatcha.dll");
    CHECK(hmp != NULL, "LoadLibrary(mspatcha.dll)");
    if (hmp) {
        typedef BOOL (WINAPI *p_apb_t)(BYTE *, ULONG, BYTE *, ULONG, BYTE **, ULONG, ULONG *, FILETIME *, ULONG, void *, void *);
        p_apb_t pApply = (p_apb_t)(void *)GetProcAddress(hmp, "ApplyPatchToFileByBuffers");
        CHECK(pApply != NULL, "ApplyPatchToFileByBuffers export");
        if (pApply) {
            BYTE old_b[16] = "OLD_PA19_SAMPLE!";
            BYTE new_b[25] = "NEW_PA19_UNCOMPRESSED_OK!";
            /* Build LZX chunk:
             * 1-bit e8=0, 3-bit btype=3 (UNCOMPRESSED), 24-bit rem=25 (0x000019) => 28 bits -> 2 x 16-bit LE words:
             * word0 = 0b0_011_000000000000 = 0x3000; word1 = 0b000000011001_0000 = 0x0190
             * followed by R0=1, R1=1, R2=1 (12 bytes), 25 payload bytes, 1 odd pad byte = 4 + 12 + 25 + 1 = 42 bytes */
            BYTE lzx_chunk[2 + 42];
            memset(lzx_chunk, 0, sizeof lzx_chunk);
            w16le(lzx_chunk, 42);
            w16le(lzx_chunk + 2, 0x3000);
            w16le(lzx_chunk + 4, 0x0190);
            w32le(lzx_chunk + 6, 1); w32le(lzx_chunk + 10, 1); w32le(lzx_chunk + 14, 1);
            memcpy(lzx_chunk + 18, new_b, sizeof new_b);

            /* Assemble PA19 container: "PA19" + options(NO_REBASE=0x20000) + patched_size(25) + patched_crc
             * + input_count(1) + delta_svli(16-25=-9 => 0x40|9=0x49|0x80=0xC9) + old_crc + 0 ignores + 0 retains + 0 unk + stream_sz + stream + crc */
            BYTE patch[256];
            size_t p = 0;
            memcpy(patch + p, "PA19", 4); p += 4;
            w32le(patch + p, 0x00040000u /* PATCH_OPT_NO_REBASE */); p += 4;
            patch[p++] = (BYTE)(0x80u | sizeof(new_b)); /* uvli(25) */
            w32le(patch + p, test_crc32(new_b, sizeof new_b)); p += 4;
            patch[p++] = 1; /* input_count = 1 */
            patch[p++] = (BYTE)(0x80u | 0x40u | 9u); /* svli(-9) */
            w32le(patch + p, test_crc32(old_b, sizeof old_b)); p += 4;
            patch[p++] = 0; /* n_ig */
            patch[p++] = 0; /* n_ret */
            patch[p++] = 0x80u; /* unknown_count = 0 */
            patch[p++] = (BYTE)(0x80u | sizeof(lzx_chunk)); /* stream_sz = 44 */
            memcpy(patch + p, lzx_chunk, sizeof lzx_chunk); p += sizeof lzx_chunk;
            w32le(patch + p, ~test_crc32(patch, p)); p += 4;

            BYTE out_b[64];
            memset(out_b, 0, sizeof out_b);
            BYTE *out_p = out_b;
            ULONG out_sz = 0;
            BOOL ok = pApply(patch, (ULONG)p, old_b, sizeof old_b, &out_p, sizeof out_b, &out_sz, NULL, 0, NULL, NULL);
            CHECK(ok && out_sz == sizeof new_b && memcmp(out_b, new_b, sizeof new_b) == 0,
                  "H33-UNIFY-06 PA19 ApplyPatchToFileByBuffers ok=%d sz=%lu err=%lu",
                  ok, (unsigned long)out_sz, (unsigned long)GetLastError());

            /* Truncated PA19 verbatim block: btype=1, rem=25, only 4 bytes in chunk (triggers eof_words guard) */
            BYTE bad_chunk[6];
            w16le(bad_chunk, 4);
            w16le(bad_chunk + 2, 0x1000); /* e8=0, btype=1, rem high=0 */
            w16le(bad_chunk + 4, 0x0190); /* rem=25, truncated before pre-tree */
            BYTE bpatch[256];
            size_t bp = 0;
            memcpy(bpatch + bp, "PA19", 4); bp += 4;
            w32le(bpatch + bp, 0x00040000u); bp += 4;
            bpatch[bp++] = (BYTE)(0x80u | sizeof(new_b));
            w32le(bpatch + bp, test_crc32(new_b, sizeof new_b)); bp += 4;
            bpatch[bp++] = 1;
            bpatch[bp++] = (BYTE)(0x80u | 0x40u | 9u);
            w32le(bpatch + bp, test_crc32(old_b, sizeof old_b)); bp += 4;
            bpatch[bp++] = 0; bpatch[bp++] = 0; bpatch[bp++] = 0x80u;
            bpatch[bp++] = (BYTE)(0x80u | sizeof(bad_chunk));
            memcpy(bpatch + bp, bad_chunk, sizeof bad_chunk); bp += sizeof bad_chunk;
            w32le(bpatch + bp, ~test_crc32(bpatch, bp)); bp += 4;
            out_p = out_b; out_sz = 0;
            CHECK(!pApply(bpatch, (ULONG)bp, old_b, sizeof old_b, &out_p, sizeof out_b, &out_sz, NULL, 0, NULL, NULL),
                  "H33-UNIFY-06 truncated PA19 chunk rejected");
        }
    }
}

/* ===================================================================== 4. H33-ABI-03 + H33-AV-02 #10 + H33-UNIFY-10 #1 */
static void decode_bmp_mem(IWICImagingFactory *fac, const BYTE *bmp, DWORD sz, UINT32 *px_out, UINT px_cap, const char *label)
{
    IWICStream *stm = NULL;
    HRESULT hr = IWICImagingFactory_CreateStream(fac, &stm);
    CHECK(hr == S_OK && stm != NULL, "%s CreateStream hr=%#lx", label, (unsigned long)hr);
    if (!stm) return;
    hr = IWICStream_InitializeFromMemory(stm, (BYTE *)bmp, sz);
    CHECK(hr == S_OK, "%s InitializeFromMemory hr=%#lx", label, (unsigned long)hr);
    IWICBitmapDecoder *dec = NULL;
    hr = IWICImagingFactory_CreateDecoderFromStream(fac, (IStream *)stm, NULL, WICDecodeMetadataCacheOnDemand, &dec);
    CHECK(hr == S_OK && dec != NULL, "%s CreateDecoderFromStream hr=%#lx", label, (unsigned long)hr);
    if (dec) {
        IWICBitmapFrameDecode *fr = NULL;
        hr = IWICBitmapDecoder_GetFrame(dec, 0, &fr);
        CHECK(hr == S_OK && fr != NULL, "%s GetFrame hr=%#lx", label, (unsigned long)hr);
        if (fr) {
            UINT w = 0, h = 0;
            IWICBitmapFrameDecode_GetSize(fr, &w, &h);
            CHECK(w * h <= px_cap, "%s size %ux%u", label, w, h);
            if (w * h <= px_cap) {
                memset(px_out, 0xCC, (size_t)w * h * 4);
                hr = IWICBitmapFrameDecode_CopyPixels(fr, NULL, w * 4, w * h * 4, (BYTE *)px_out);
                CHECK(hr == S_OK, "%s CopyPixels hr=%#lx", label, (unsigned long)hr);
            }
            IWICBitmapFrameDecode_Release(fr);
        }
        IWICBitmapDecoder_Release(dec);
    }
    IWICStream_Release(stm);
}

static void test_wic_and_gdiplus(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(WICImagingFactory) hr=%#lx", (unsigned long)hr);
    if (fac) {
        /* 4a. H33-ABI-03: RLE8 & RLE4 BMP with bfOffBits = 0xFFFFFFFE and 0xFFFFFFFF */
        UINT32 bad_offs[2] = { 0xFFFFFFFEu, 0xFFFFFFFFu };
        for (int comp = 1; comp <= 2; comp++) {
            for (int oi = 0; oi < 2; oi++) {
                BYTE bmp[14 + 40 + 16];
                memset(bmp, 0, sizeof bmp);
                bmp[0] = 'B'; bmp[1] = 'M';
                w32le(bmp + 2, sizeof bmp);
                w32le(bmp + 10, bad_offs[oi]); /* bfOffBits */
                w32le(bmp + 14, 40);           /* biSize */
                w32le(bmp + 18, 4);            /* biWidth */
                w32le(bmp + 22, 4);            /* biHeight */
                w16le(bmp + 26, 1);            /* biPlanes */
                w16le(bmp + 28, comp == 1 ? 8 : 4); /* biBitCount */
                w32le(bmp + 30, (UINT)comp);   /* BI_RLE8 / BI_RLE4 */
                w32le(bmp + 46, 2);            /* biClrUsed */
                bmp[54] = 0x11; bmp[55] = 0x22; bmp[56] = 0x33;
                bmp[58] = 0x44; bmp[59] = 0x55; bmp[60] = 0x66;
                UINT32 px[16];
                decode_bmp_mem(fac, bmp, sizeof bmp, px, 16, comp == 1 ? "H33-ABI-03 RLE8 wrap" : "H33-ABI-03 RLE4 wrap");
                int all_zero = 1;
                for (int k = 0; k < 16; k++) if (px[k] != 0) all_zero = 0;
                CHECK(all_zero, "H33-ABI-03 RLE%d bfOffBits=%#x untouched black pixels", comp == 1 ? 8 : 4, bad_offs[oi]);
            }
        }

        /* Valid RLE8 BMP sanity: 4x2 (bottom-up: row 0 = 4x idx 1, row 1 = literal 1,0,1,0) */
        {
            BYTE rle_data[] = { 4, 1, 0, 0,  0, 4, 1, 0, 1, 0,  0, 1 };
            BYTE bmp[14 + 40 + 8 + sizeof rle_data];
            memset(bmp, 0, sizeof bmp);
            bmp[0] = 'B'; bmp[1] = 'M';
            w32le(bmp + 2, sizeof bmp);
            w32le(bmp + 10, 14 + 40 + 8);
            w32le(bmp + 14, 40); w32le(bmp + 18, 4); w32le(bmp + 22, 2);
            w16le(bmp + 26, 1); w16le(bmp + 28, 8); w32le(bmp + 30, 1 /* BI_RLE8 */);
            w32le(bmp + 46, 2);
            /* pal[0] = black, pal[1] = BGR(0x10, 0x20, 0x30) -> 0x00302010 */
            bmp[58] = 0x10; bmp[59] = 0x20; bmp[60] = 0x30;
            memcpy(bmp + 62, rle_data, sizeof rle_data);
            UINT32 px[8];
            decode_bmp_mem(fac, bmp, sizeof bmp, px, 8, "RLE8 valid");
            /* top row (y=1 in bottom-up): pal[1], pal[0], pal[1], pal[0]; bottom row (y=0): 4x pal[1] */
            CHECK(px[0] == 0x00302010u && px[1] == 0u && px[2] == 0x00302010u && px[4] == 0x00302010u,
                  "RLE8 valid pixels (%#x %#x %#x %#x)", px[0], px[1], px[2], px[4]);
        }

        /* 4b. H33-AV-02 #10: Encoder::CreateNewFrame local var + tt_poke_copy */
        IWICBitmapEncoder *enc = NULL;
        hr = IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatBmp, NULL, &enc);
        CHECK(hr == S_OK && enc != NULL, "CreateEncoder(BMP) hr=%#lx", (unsigned long)hr);
        if (enc) {
            BYTE mem[4096];
            IWICStream *estm = NULL;
            if (SUCCEEDED(IWICImagingFactory_CreateStream(fac, &estm)) && estm) {
                IWICStream_InitializeFromMemory(estm, mem, sizeof mem);
                IWICBitmapEncoder_Initialize(enc, (IStream *)estm, WICBitmapEncoderNoCache);
                IWICBitmapFrameEncode *fe = (IWICBitmapFrameEncode *)(ULONG_PTR)0xdead;
                IPropertyBag2 *bag = (IPropertyBag2 *)(ULONG_PTR)0xdead;
                CHECK(IWICBitmapEncoder_CreateNewFrame(enc, (IWICBitmapFrameEncode **)g_ro_page, &bag) == E_INVALIDARG,
                      "H33-AV-02 CreateNewFrame(RO out)");
                CHECK(IWICBitmapEncoder_CreateNewFrame(enc, &fe, (IPropertyBag2 **)g_ro_page) == E_INVALIDARG,
                      "H33-AV-02 CreateNewFrame(RO opts)");
                fe = NULL; bag = NULL;
                hr = IWICBitmapEncoder_CreateNewFrame(enc, &fe, &bag);
                CHECK(hr == S_OK && fe != NULL && bag != NULL, "H33-AV-02 CreateNewFrame(valid) hr=%#lx", (unsigned long)hr);
                if (fe) IWICBitmapFrameEncode_Release(fe);
                if (bag) IPropertyBag2_Release(bag);
                IWICStream_Release(estm);
            }
            IWICBitmapEncoder_Release(enc);
        }

        /* 4b-dds. Sibling Encoder::create_dds_frame bad/RO out & opts + valid CreateNewFrame */
        {
            static const GUID fmt_dds = { 0x9967cb95, 0x2e85, 0x4ac8, { 0x8c, 0xa2, 0x83, 0xd7, 0xcc, 0xd4, 0x25, 0xc9 } };
            IWICBitmapEncoder *denc = NULL;
            hr = IWICImagingFactory_CreateEncoder(fac, &fmt_dds, NULL, &denc);
            CHECK(hr == S_OK && denc != NULL, "CreateEncoder(DDS) hr=%#lx", (unsigned long)hr);
            if (denc) {
                BYTE dmem[4096];
                IWICStream *dstm = NULL;
                if (SUCCEEDED(IWICImagingFactory_CreateStream(fac, &dstm)) && dstm) {
                    IWICStream_InitializeFromMemory(dstm, dmem, sizeof dmem);
                    IWICBitmapEncoder_Initialize(denc, (IStream *)dstm, WICBitmapEncoderNoCache);
                    IWICBitmapFrameEncode *dfe = (IWICBitmapFrameEncode *)(ULONG_PTR)0xdead;
                    IPropertyBag2 *dbag = (IPropertyBag2 *)(ULONG_PTR)0xdead;
                    CHECK(IWICBitmapEncoder_CreateNewFrame(denc, (IWICBitmapFrameEncode **)g_ro_page, &dbag) == E_INVALIDARG && dbag == NULL,
                          "H33-AV-02 DDS CreateNewFrame(RO out)");
                    CHECK(IWICBitmapEncoder_CreateNewFrame(denc, &dfe, (IPropertyBag2 **)g_ro_page) == E_INVALIDARG,
                          "H33-AV-02 DDS CreateNewFrame(RO opts)");
                    dfe = NULL; dbag = (IPropertyBag2 *)(ULONG_PTR)0xdead;
                    hr = IWICBitmapEncoder_CreateNewFrame(denc, &dfe, &dbag);
                    CHECK(hr == S_OK && dfe != NULL && dbag == NULL,
                          "H33-AV-02 DDS CreateNewFrame(valid) hr=%#lx", (unsigned long)hr);
                    if (dfe) IWICBitmapFrameEncode_Release(dfe);
                    IWICStream_Release(dstm);
                }
                IWICBitmapEncoder_Release(denc);
            }
        }
        IWICImagingFactory_Release(fac);
    }

    /* 4c. H33-UNIFY-10 #1: 64-bit wic_row_bytes prevents 32-bit wrap in GdipCreateBitmapFromScan0 */
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    CHECK(hgp != NULL, "LoadLibrary(gdiplus.dll)");
    if (hgp) {
        typedef struct { UINT32 ver; void *cb; BOOL no_bg; BOOL no_codecs; } GpIn;
        typedef int (WINAPI *p_start_t)(ULONG_PTR *, const GpIn *, void *);
        typedef void (WINAPI *p_shut_t)(ULONG_PTR);
        typedef int (WINAPI *p_scan0_t)(INT, INT, INT, INT, BYTE *, void **);
        typedef int (WINAPI *p_disp_t)(void *);
        p_start_t pStart = (p_start_t)(void *)GetProcAddress(hgp, "GdiplusStartup");
        p_shut_t  pShut  = (p_shut_t)(void *)GetProcAddress(hgp, "GdiplusShutdown");
        p_scan0_t pScan0 = (p_scan0_t)(void *)GetProcAddress(hgp, "GdipCreateBitmapFromScan0");
        p_disp_t  pDisp  = (p_disp_t)(void *)GetProcAddress(hgp, "GdipDisposeImage");
        CHECK(pStart && pShut && pScan0 && pDisp, "gdiplus exports");
        if (pStart && pShut && pScan0 && pDisp) {
            ULONG_PTR tok = 0;
            GpIn in = { 1, NULL, FALSE, FALSE };
            if (pStart(&tok, &in, NULL) == 0) {
                BYTE dummy[64] = { 0 };
                void *bmp = NULL;
                /* 32bpp * 0x40000001 / 8 = 0x100000004 (wraps to 4 in 32-bit UINT!) */
                int st = pScan0(0x40000001, 1, 4, 0x0026200A /* PixelFormat32bppARGB */, dummy, &bmp);
                CHECK(st != 0 && bmp == NULL,
                      "H33-UNIFY-10 GdipCreateBitmapFromScan0(0x40000001, stride=4) rejected (st=%d)", st);
                if (bmp) pDisp(bmp);
                pShut(tok);
            }
        }
    }
    CoUninitialize();
}

/* ===================================================================== 5. H33-DLK-02 + H33-CIO-08: httpapi */
typedef struct { USHORT Major; USHORT Minor; } HTTP_VER_;
typedef ULONG (WINAPI *p_http_init_t)(HTTP_VER_, ULONG, void *);
typedef ULONG (WINAPI *p_http_term_t)(ULONG, void *);
typedef ULONG (WINAPI *p_http_csess_t)(HTTP_VER_, uint64_t *, ULONG);
typedef ULONG (WINAPI *p_http_xsess_t)(uint64_t);
typedef ULONG (WINAPI *p_http_cug_t)(uint64_t, uint64_t *, ULONG);
typedef ULONG (WINAPI *p_http_xug_t)(uint64_t);
typedef ULONG (WINAPI *p_http_cq_t)(HTTP_VER_, const WCHAR *, void *, ULONG, HANDLE *);
typedef ULONG (WINAPI *p_http_xq_t)(HANDLE);
typedef ULONG (WINAPI *p_http_setug_t)(uint64_t, int, void *, ULONG);
typedef ULONG (WINAPI *p_http_addu_t)(uint64_t, const WCHAR *, uint64_t, void *);
typedef ULONG (WINAPI *p_http_remu_t)(uint64_t, const WCHAR *, ULONG);

typedef struct {
    p_http_init_t init;
    p_http_term_t term;
    p_http_csess_t csess;
    p_http_xsess_t xsess;
    p_http_cug_t cug;
    p_http_xug_t xug;
    p_http_cq_t cq;
    p_http_xq_t xq;
    p_http_setug_t setug;
    p_http_addu_t addu;
    p_http_remu_t remu;
    WCHAR url[64];
    volatile LONG stopping;
} HttpRaceCtx;

static DWORD WINAPI http_stop_worker(LPVOID arg)
{
    HttpRaceCtx *c = (HttpRaceCtx *)arg;
    HTTP_VER_ v2 = { 2, 0 };
    if (c->init(v2, 1 /* HTTP_INITIALIZE_SERVER */, NULL) != NO_ERROR) return 1;
    HANDLE q = NULL;
    uint64_t sess = 0, ug = 0;
    if (c->cq(v2, NULL, NULL, 0, &q) == NO_ERROR &&
        c->csess(v2, &sess, 0) == NO_ERROR &&
        c->cug(sess, &ug, 0) == NO_ERROR) {
        struct { ULONG Present; HANDLE Q; } bind = { 1, q };
        c->setug(ug, 7 /* HttpServerBindingProperty */, &bind, sizeof bind);
        c->addu(ug, c->url, 1, NULL);
        c->remu(ug, c->url, 0);
        c->xug(ug);
        c->xsess(sess);
        c->xq(q);
    }
    InterlockedExchange(&c->stopping, 1);
    c->term(1 /* HTTP_INITIALIZE_SERVER */, NULL);
    /* Park until TerminateThread arrives so it never catches LdrShutdownThread holding loader lock */
    Sleep(INFINITE);
    return 0;
}

static void test_httpapi_stop_terminate(void)
{
    HMODULE hh = LoadLibraryA("httpapi.dll");
    CHECK(hh != NULL, "LoadLibrary(httpapi.dll)");
    if (!hh) return;

    HttpRaceCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.init  = (p_http_init_t)(void *)GetProcAddress(hh, "HttpInitialize");
    ctx.term  = (p_http_term_t)(void *)GetProcAddress(hh, "HttpTerminate");
    ctx.csess = (p_http_csess_t)(void *)GetProcAddress(hh, "HttpCreateServerSession");
    ctx.xsess = (p_http_xsess_t)(void *)GetProcAddress(hh, "HttpCloseServerSession");
    ctx.cug   = (p_http_cug_t)(void *)GetProcAddress(hh, "HttpCreateUrlGroup");
    ctx.xug   = (p_http_xug_t)(void *)GetProcAddress(hh, "HttpCloseUrlGroup");
    ctx.cq    = (p_http_cq_t)(void *)GetProcAddress(hh, "HttpCreateRequestQueue");
    ctx.xq    = (p_http_xq_t)(void *)GetProcAddress(hh, "HttpCloseRequestQueue");
    ctx.setug = (p_http_setug_t)(void *)GetProcAddress(hh, "HttpSetUrlGroupProperty");
    ctx.addu  = (p_http_addu_t)(void *)GetProcAddress(hh, "HttpAddUrlToUrlGroup");
    ctx.remu  = (p_http_remu_t)(void *)GetProcAddress(hh, "HttpRemoveUrlFromUrlGroup");
    CHECK(ctx.init && ctx.term && ctx.csess && ctx.cug && ctx.cq && ctx.setug && ctx.addu && ctx.remu, "httpapi exports");
    if (!ctx.init || !ctx.term || !ctx.csess || !ctx.cug || !ctx.cq || !ctx.setug || !ctx.addu || !ctx.remu) return;

    unsigned base_port = 39000u + (unsigned)(GetCurrentProcessId() % 10000u);
    for (int i = 0; i < 10; i++) {
        _snwprintf(ctx.url, 64, L"http://127.0.0.1:%u/h33_%d/", base_port + (unsigned)i, i);
        ctx.stopping = 0;
        HANDLE th = CreateThread(NULL, 0, http_stop_worker, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread(http_stop_worker %d)", i);
        if (th) {
            ULONGLONG t0 = GetTickCount64();
            while (!InterlockedCompareExchange(&ctx.stopping, 0, 0) && GetTickCount64() - t0 < 3000)
                SwitchToThread();
            if (i & 1) Sleep(0);
            TerminateThread(th, 0x77);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "H33-DLK-02 worker exited (%d)", i);
            CloseHandle(th);
        }
        /* Drain any orphaned init ref if TerminateThread hit before HttpTerminate decremented it */
        for (int k = 0; k < 4; k++) {
            if (ctx.term(1, NULL) != NO_ERROR) break;
        }
    }

    /* Post-race verification: full server lifecycle must NOT deadlock on g_io_stopping */
    HTTP_VER_ v2 = { 2, 0 };
    CHECK(ctx.init(v2, 1, NULL) == NO_ERROR, "H33-DLK-02 post-race HttpInitialize");
    HANDLE q = NULL; uint64_t sess = 0, ug = 0;
    CHECK(ctx.cq(v2, NULL, NULL, 0, &q) == NO_ERROR && q != NULL, "H33-DLK-02 post-race HttpCreateRequestQueue");
    CHECK(ctx.csess(v2, &sess, 0) == NO_ERROR && sess != 0, "H33-DLK-02 post-race HttpCreateServerSession");
    CHECK(ctx.cug(sess, &ug, 0) == NO_ERROR && ug != 0, "H33-DLK-02 post-race HttpCreateUrlGroup");
    if (q && sess && ug) {
        struct { ULONG Present; HANDLE Q; } bind = { 1, q };
        CHECK(ctx.setug(ug, 7 /* HttpServerBindingProperty */, &bind, sizeof bind) == NO_ERROR, "H33-DLK-02 post-race bind");
        WCHAR url[64];
        _snwprintf(url, 64, L"http://127.0.0.1:%u/h33_verify/", base_port + 20u);
        CHECK(ctx.addu(ug, url, 1, NULL) == NO_ERROR, "H33-DLK-02 post-race HttpAddUrlToUrlGroup");
        CHECK(ctx.remu(ug, url, 0) == NO_ERROR, "H33-DLK-02 post-race HttpRemoveUrlFromUrlGroup");
    }
    if (ug) ctx.xug(ug);
    if (sess) ctx.xsess(sess);
    if (q) ctx.xq(q);
    CHECK(ctx.term(1, NULL) == NO_ERROR, "H33-DLK-02 post-race HttpTerminate");
}

/* ===================================================================== 6. H33-PERF-04: D2D1 RTFront */
static const GUID IID_ID3D11Device_         = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Device1_        = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID IID_ID3D11DeviceContext1_ = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID IID_IDXGIDevice_          = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };

typedef struct { void **vt; LONG refs; int kind; } MockD3D;
static void *g_d3d_dev_vt[64], *g_d3d_ctx_vt[140], *g_d3d_res_vt[8];
static MockD3D *md3d_new(void **vt, int kind)
{
    MockD3D *o = (MockD3D *)calloc(1, sizeof *o);
    o->vt = vt; o->refs = 1; o->kind = kind; return o;
}
static ULONG WINAPI md3d_addref(MockD3D *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI md3d_rel(MockD3D *o) { LONG r = InterlockedDecrement(&o->refs); if (!r) free(o); return (ULONG)r; }
static HRESULT WINAPI md3d_qi(MockD3D *o, const GUID *iid, void **out)
{
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) ||
        (o->kind == 1 && (IsEqualGUID(iid, &IID_ID3D11Device_) || IsEqualGUID(iid, &IID_ID3D11Device1_) || IsEqualGUID(iid, &IID_IDXGIDevice_))) ||
        (o->kind == 2 && IsEqualGUID(iid, &IID_ID3D11DeviceContext1_))) {
        md3d_addref(o); *out = o; return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI md3d_mk_res(MockD3D *d, const void *a, const void *b, void **out) { (void)d; (void)a; (void)b; *out = md3d_new(g_d3d_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_mk_sh(MockD3D *d, const void *a, SIZE_T b, void *c, void **out) { (void)d; (void)a; (void)b; (void)c; *out = md3d_new(g_d3d_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_mk_st(MockD3D *d, const void *a, void **out) { (void)d; (void)a; *out = md3d_new(g_d3d_res_vt, 3); return S_OK; }
static UINT WINAPI md3d_fl(MockD3D *d) { (void)d; return 0xb000; }
static HRESULT WINAPI md3d_rem(MockD3D *d) { (void)d; return S_OK; }
static void WINAPI md3d_ctx(MockD3D *d, void **out) { (void)d; *out = md3d_new(g_d3d_ctx_vt, 2); }
static HRESULT WINAPI md3d_cstate(MockD3D *d, UINT f, const UINT *fl, UINT n, UINT s, const GUID *i, UINT *c, void **out)
{ (void)d; (void)f; (void)fl; (void)n; (void)s; (void)i; if (c) *c = 0xb000; *out = md3d_new(g_d3d_res_vt, 3); return S_OK; }

static void WINAPI md3d_void(MockD3D *d) { (void)d; }

typedef D2D1_PIXEL_FORMAT *(WINAPI *pf_fn)(void *, D2D1_PIXEL_FORMAT *);
typedef D2D1_SIZE_F *(WINAPI *szf_fn)(void *, D2D1_SIZE_F *);
typedef D2D1_SIZE_U *(WINAPI *szu_fn)(void *, D2D1_SIZE_U *);

static void test_d2d1_rtfront_hot(void)
{
    g_d3d_res_vt[0] = (void *)md3d_qi; g_d3d_res_vt[1] = (void *)md3d_addref; g_d3d_res_vt[2] = (void *)md3d_rel;
    for (int i = 3; i < 140; i++) g_d3d_ctx_vt[i] = (void *)md3d_void;
    g_d3d_ctx_vt[0] = (void *)md3d_qi; g_d3d_ctx_vt[1] = (void *)md3d_addref; g_d3d_ctx_vt[2] = (void *)md3d_rel;
    g_d3d_dev_vt[0] = (void *)md3d_qi; g_d3d_dev_vt[1] = (void *)md3d_addref; g_d3d_dev_vt[2] = (void *)md3d_rel;
    g_d3d_dev_vt[3] = (void *)md3d_mk_res; g_d3d_dev_vt[5] = (void *)md3d_mk_res;
    g_d3d_dev_vt[7] = (void *)md3d_mk_res; g_d3d_dev_vt[9] = (void *)md3d_mk_res;
    g_d3d_dev_vt[12] = (void *)md3d_mk_sh; g_d3d_dev_vt[15] = (void *)md3d_mk_sh;
    g_d3d_dev_vt[20] = (void *)md3d_mk_st; g_d3d_dev_vt[22] = (void *)md3d_mk_st; g_d3d_dev_vt[23] = (void *)md3d_mk_st;
    g_d3d_dev_vt[37] = (void *)md3d_fl; g_d3d_dev_vt[39] = (void *)md3d_rem;
    g_d3d_dev_vt[40] = (void *)md3d_ctx; g_d3d_dev_vt[47] = (void *)md3d_cstate;

    ID2D1Factory1 *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;
    MockD3D *mdev = md3d_new(g_d3d_dev_vt, 1);
    ID2D1Device *dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)mdev, &dev);
    CHECK(hr == S_OK && dev != NULL, "CreateDevice hr=%#lx", (unsigned long)hr);
    if (dev) hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(hr == S_OK && dc != NULL, "CreateDeviceContext hr=%#lx", (unsigned long)hr);
    if (dc) {
        ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dc;
        void **vt = *(void ***)rt;

        /* Transform roundtrip + NULL/RO/NOACCESS */
        D2D1_MATRIX_3X2_F m_in = { 2.0f, 0.5f, -0.5f, 3.0f, 10.0f, 20.0f }, m_out = { 0 };
        ID2D1RenderTarget_SetTransform(rt, &m_in);
        ID2D1RenderTarget_SetTransform(rt, NULL);
        ID2D1RenderTarget_SetTransform(rt, (const D2D1_MATRIX_3X2_F *)g_noacc_page);
        ID2D1RenderTarget_GetTransform(rt, &m_out);
        ID2D1RenderTarget_GetTransform(rt, NULL);
        ID2D1RenderTarget_GetTransform(rt, (D2D1_MATRIX_3X2_F *)g_ro_page);
        CHECK(memcmp(&m_in, &m_out, sizeof m_in) == 0, "H33-PERF-04 RTFront Transform roundtrip");

        /* DPI roundtrip + (0,0) + negative + NULL/RO */
        FLOAT dx = 0, dy = 0;
        ID2D1RenderTarget_SetDpi(rt, 144.0f, 192.0f);
        ID2D1RenderTarget_SetDpi(rt, -1.0f, 96.0f);
        ID2D1RenderTarget_GetDpi(rt, &dx, &dy);
        ID2D1RenderTarget_GetDpi(rt, (FLOAT *)g_ro_page, NULL);
        CHECK(dx == 144.0f && dy == 192.0f, "H33-PERF-04 RTFront DPI (%.1f, %.1f)", dx, dy);
        ID2D1RenderTarget_SetDpi(rt, 0.0f, 0.0f);
        ID2D1RenderTarget_GetDpi(rt, &dx, &dy);
        CHECK(dx >= 96.0f && dy >= 96.0f, "H33-PERF-04 RTFront system DPI (%.1f, %.1f)", dx, dy);

        /* Tags roundtrip + NULL/RO */
        D2D1_TAG t1 = 0, t2 = 0;
        ID2D1RenderTarget_SetTags(rt, 0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL);
        ID2D1RenderTarget_GetTags(rt, &t1, &t2);
        ID2D1RenderTarget_GetTags(rt, (D2D1_TAG *)g_ro_page, (D2D1_TAG *)g_noacc_page);
        CHECK(t1 == 0x1122334455667788ULL && t2 == 0x99AABBCCDDEEFF00ULL, "H33-PERF-04 RTFront Tags");

        /* GetPixelFormat (slot 50), GetSize (slot 53), GetPixelSize (slot 54) */
        D2D1_PIXEL_FORMAT pf = { 0, 0 };
        D2D1_SIZE_F szf = { -1, -1 };
        D2D1_SIZE_U szu = { 99, 99 };
        CHECK(((pf_fn)vt[50])(rt, &pf) == &pf, "H33-PERF-04 GetPixelFormat");
        ((pf_fn)vt[50])(rt, (D2D1_PIXEL_FORMAT *)g_ro_page);
        CHECK(((szf_fn)vt[53])(rt, &szf) == &szf && szf.width == 0.0f && szf.height == 0.0f, "H33-PERF-04 GetSize");
        ((szf_fn)vt[53])(rt, (D2D1_SIZE_F *)g_ro_page);
        CHECK(((szu_fn)vt[54])(rt, &szu) == &szu && szu.width == 0 && szu.height == 0, "H33-PERF-04 GetPixelSize");
        ((szu_fn)vt[54])(rt, (D2D1_SIZE_U *)g_ro_page);

        /* IsSupported (valid + NULL + NOACCESS) */
        D2D1_RENDER_TARGET_PROPERTIES props;
        memset(&props, 0, sizeof props);
        CHECK(ID2D1RenderTarget_IsSupported(rt, &props) == TRUE, "H33-PERF-04 IsSupported(default)");
        CHECK(ID2D1RenderTarget_IsSupported(rt, NULL) == FALSE, "H33-PERF-04 IsSupported(NULL)");
        CHECK(ID2D1RenderTarget_IsSupported(rt, (const D2D1_RENDER_TARGET_PROPERTIES *)g_noacc_page) == FALSE,
              "H33-PERF-04 IsSupported(NOACCESS)");

        /* Hot draw & clip methods (valid + bad pointers) */
        D2D1_COLOR_F col = { 1, 0, 0, 1 };
        ID2D1SolidColorBrush *sb = NULL;
        CHECK(ID2D1RenderTarget_CreateSolidColorBrush(rt, &col, NULL, &sb) == S_OK && sb != NULL, "CreateSolidColorBrush");
        if (sb) {
            D2D1_RECT_F rc = { 0, 0, 10, 10 };
            D2D1_ROUNDED_RECT rr = { rc, 2, 2 };
            D2D1_ELLIPSE ell = { { 5, 5 }, 4, 3 };
            D2D1_POINT_2F p0 = { 0, 0 }, p1 = { 10, 10 };
            ID2D1RenderTarget_BeginDraw(rt);
            ID2D1RenderTarget_PushAxisAlignedClip(rt, &rc, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            ID2D1RenderTarget_FillRectangle(rt, &rc, (ID2D1Brush *)sb);
            ID2D1RenderTarget_DrawRectangle(rt, &rc, (ID2D1Brush *)sb, 1.0f, NULL);
            ID2D1RenderTarget_DrawLine(rt, p0, p1, (ID2D1Brush *)sb, 1.0f, NULL);
            ID2D1RenderTarget_FillRoundedRectangle(rt, &rr, (ID2D1Brush *)sb);
            ID2D1RenderTarget_DrawRoundedRectangle(rt, &rr, (ID2D1Brush *)sb, 1.0f, NULL);
            ID2D1RenderTarget_FillEllipse(rt, &ell, (ID2D1Brush *)sb);
            ID2D1RenderTarget_DrawEllipse(rt, &ell, (ID2D1Brush *)sb, 1.0f, NULL);
            ID2D1RenderTarget_PopAxisAlignedClip(rt);
            ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
            /* Fault-safe bad pointers on hot draw/clip (fresh BeginDraw latches E_INVALIDARG) */
            ID2D1RenderTarget_BeginDraw(rt);
            ID2D1RenderTarget_FillRectangle(rt, (const D2D1_RECT_F *)g_noacc_page, (ID2D1Brush *)sb);
            ID2D1RenderTarget_DrawRectangle(rt, (const D2D1_RECT_F *)g_noacc_page, (ID2D1Brush *)sb, 1.0f, NULL);
            ID2D1RenderTarget_DrawRoundedRectangle(rt, (const D2D1_ROUNDED_RECT *)g_noacc_page, (ID2D1Brush *)sb, 1.0f, NULL);
            ID2D1RenderTarget_FillRoundedRectangle(rt, (const D2D1_ROUNDED_RECT *)g_noacc_page, (ID2D1Brush *)sb);
            ID2D1RenderTarget_DrawEllipse(rt, (const D2D1_ELLIPSE *)g_noacc_page, (ID2D1Brush *)sb, 1.0f, NULL);
            ID2D1RenderTarget_FillEllipse(rt, (const D2D1_ELLIPSE *)g_noacc_page, (ID2D1Brush *)sb);
            ID2D1RenderTarget_PushAxisAlignedClip(rt, (const D2D1_RECT_F *)g_noacc_page, 0);
            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
            CHECK(hr == E_INVALIDARG, "H33-PERF-04 EndDraw latched E_INVALIDARG (hr=%#lx)", (unsigned long)hr);
            ID2D1SolidColorBrush_Release(sb);
        }
        IUnknown_Release((IUnknown *)dc);
    }
    if (dev) IUnknown_Release((IUnknown *)dev);
    md3d_rel(mdev);
    ID2D1Factory1_Release(fac);
}

/* ===================================================================== 7. H31-GFX-08 #3: DXVA-HD >64 streams */
typedef struct { void **vt; LONG refs; } MiniD3D9;
static void *g_d9_vt[8];
static HRESULT WINAPI d9_qi(MiniD3D9 *o, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDirect3DDevice9) || IsEqualGUID(iid, &IID_IDirect3DDevice9Ex)) {
        InterlockedIncrement(&o->refs); *out = o; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI d9_add(MiniD3D9 *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI d9_rel(MiniD3D9 *o) { return (ULONG)InterlockedDecrement(&o->refs); }

static const GUID H33_SW_VP_GUID = { 0x33400001, 0x1440, 0x4033, { 0x81, 0x33, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05 } };
static HRESULT CALLBACK sw_cdev(IDirect3DDevice9Ex *d, HANDLE *h) { (void)d; *h = (HANDLE)0x101; return S_OK; }
static HRESULT CALLBACK sw_ddev(HANDLE h) { (void)h; return S_OK; }
static HRESULT CALLBACK sw_caps(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, DXVAHD_VPDEVCAPS *c)
{
    (void)h; (void)d; (void)u; memset(c, 0, sizeof *c);
    c->DeviceType = DXVAHD_DEVICE_TYPE_OTHER; c->OutputFormatCount = 1; c->InputFormatCount = 1;
    c->VideoProcessorCount = 1; c->MaxInputStreams = 128; c->MaxStreamStates = 128; return S_OK;
}
static HRESULT CALLBACK sw_fmts(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, UINT n, D3DFORMAT *f)
{ (void)h; (void)d; (void)u; if (n != 1) return E_INVALIDARG; f[0] = D3DFMT_A8R8G8B8; return S_OK; }
static HRESULT CALLBACK sw_vpcaps(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, UINT n, DXVAHD_VPCAPS *c)
{ (void)h; (void)d; (void)u; if (n != 1) return E_INVALIDARG; memset(c, 0, sizeof *c); c[0].VPGuid = H33_SW_VP_GUID; return S_OK; }
static HRESULT CALLBACK sw_rates(HANDLE h, const GUID *g, UINT n, DXVAHD_CUSTOM_RATE_DATA *r) { (void)h; (void)g; (void)n; (void)r; return E_INVALIDARG; }
static HRESULT CALLBACK sw_flt(HANDLE h, DXVAHD_FILTER f, DXVAHD_FILTER_RANGE_DATA *r) { (void)h; (void)f; (void)r; return E_INVALIDARG; }
static HRESULT CALLBACK sw_cvp(HANDLE h, const GUID *g, HANDLE *vp) { (void)h; (void)g; *vp = (HANDLE)0x202; return S_OK; }
static HRESULT CALLBACK sw_dvp(HANDLE vp) { (void)vp; return S_OK; }
static HRESULT CALLBACK sw_sblt(HANDLE vp, DXVAHD_BLT_STATE s, UINT sz, const void *d) { (void)vp; (void)s; (void)sz; (void)d; return S_OK; }
static HRESULT CALLBACK sw_sstr(HANDLE vp, UINT n, DXVAHD_STREAM_STATE s, UINT sz, const void *d) { (void)vp; (void)n; (void)s; (void)sz; (void)d; return S_OK; }
static HRESULT CALLBACK sw_blt(HANDLE vp, IDirect3DSurface9 *o, UINT f, UINT n, const DXVAHD_STREAM_DATA *s) { (void)vp; (void)o; (void)f; (void)n; (void)s; return S_OK; }
static HRESULT CALLBACK sw_plugin(UINT sz, void *p)
{
    if (sz < sizeof(DXVAHDSW_CALLBACKS)) return E_INVALIDARG;
    DXVAHDSW_CALLBACKS *c = (DXVAHDSW_CALLBACKS *)p;
    memset(c, 0, sizeof *c);
    c->CreateDevice = sw_cdev; c->DestroyDevice = sw_ddev;
    c->GetVideoProcessorDeviceCaps = sw_caps;
    c->GetVideoProcessorOutputFormats = sw_fmts; c->GetVideoProcessorInputFormats = sw_fmts;
    c->GetVideoProcessorCaps = sw_vpcaps; c->GetVideoProcessorCustomRates = sw_rates;
    c->GetVideoProcessorFilterRange = sw_flt;
    c->CreateVideoProcessor = sw_cvp; c->DestroyVideoProcessor = sw_dvp;
    c->SetVideoProcessBltState = sw_sblt; c->SetVideoProcessStreamState = sw_sstr;
    c->VideoProcessBltHD = sw_blt;
    return S_OK;
}

static void test_dxva2_gt64_streams(void)
{
    HMODULE hdx = LoadLibraryA("dxva2.dll");
    CHECK(hdx != NULL, "LoadLibrary(dxva2.dll)");
    if (!hdx) return;
    typedef HRESULT (WINAPI *p_cd_t)(IDirect3DDevice9Ex *, const DXVAHD_CONTENT_DESC *, DXVAHD_DEVICE_USAGE, PDXVAHDSW_Plugin, IDXVAHD_Device **);
    p_cd_t pCreate = (p_cd_t)(void *)GetProcAddress(hdx, "DXVAHD_CreateDevice");
    CHECK(pCreate != NULL, "DXVAHD_CreateDevice export");
    if (!pCreate) return;
    g_d9_vt[0] = (void *)d9_qi; g_d9_vt[1] = (void *)d9_add; g_d9_vt[2] = (void *)d9_rel;
    MiniD3D9 dev = { g_d9_vt, 1 };
    DXVAHD_CONTENT_DESC desc = { DXVAHD_FRAME_FORMAT_PROGRESSIVE, { 60, 1 }, 640, 480, { 60, 1 }, 640, 480 };
    IDXVAHD_Device *hd = NULL;
    CHECK(pCreate((IDirect3DDevice9Ex *)&dev, &desc, DXVAHD_DEVICE_USAGE_PLAYBACK_NORMAL, sw_plugin, &hd) == S_OK && hd,
          "DXVAHD_CreateDevice(>64)");
    if (hd) {
        IDXVAHD_VideoProcessor *vp = NULL;
        CHECK(IDXVAHD_Device_CreateVideoProcessor(hd, &H33_SW_VP_GUID, &vp) == S_OK && vp, "CreateVideoProcessor(>64)");
        if (vp) {
            DXVAHD_STREAM_STATE_ALPHA_DATA al = { TRUE, 0.5f }, out = { FALSE, 0.0f };
            CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 80, DXVAHD_STREAM_STATE_ALPHA, sizeof al, &al) == S_OK,
                  "H31-GFX-08 stream 80 Set");
            CHECK(IDXVAHD_VideoProcessor_GetVideoProcessStreamState(vp, 80, DXVAHD_STREAM_STATE_ALPHA, sizeof out, &out) == S_OK &&
                  out.Enable == TRUE && out.Alpha == 0.5f, "H31-GFX-08 stream 80 Get");
            CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 128, DXVAHD_STREAM_STATE_ALPHA, sizeof al, &al) == E_INVALIDARG,
                  "H31-GFX-08 stream 128 rejected");
            IDXVAHD_VideoProcessor_Release(vp);
        }
        IDXVAHD_Device_Release(hd);
    }
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_noacc_page, "VirtualAlloc guard pages");
    if (!g_ro_page || !g_noacc_page) return 1;

    test_dwrite_colr_v1_wrap();
    test_wim_and_lzx();
    test_wic_and_gdiplus();
    test_httpapi_stop_terminate();
    test_d2d1_rtfront_hot();
    test_dxva2_gt64_streams();

    if (g_fails) {
        printf("TEST_H33_P1_ABI_HTTP_D2D_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H33_P1_ABI_HTTP_D2D_1440 OK\n");
    return 0;
}
