/*
 * Pass-1 Win11 26100 Differential Fuzzer Wave F8 contract & regression test:
 *  1. Bug #33: IDWriteFontFace4::GetGlyphImageFormats(glyph, ppem_first > ppem_last)
 *     still reports ppem-independent vector formats (SVG) while skipping bitmap strikes (sbix/CBDT).
 *  2. Bug #34: IDWriteFontFace4::GetGlyphImageData(SVG) returns the raw SVG table slice
 *     (including raw 0x1F 0x8B gzipped SVG bytes without decompressing).
 *  3. Bug #35: IDWriteTextLayout does not auto-synthesize locale number substitution from
 *     CreateTextFormat(ar-SA / ar-Arab-SA / en-US), while explicit IDWriteFactory::CreateNumberSubstitution
 *     + IDWriteTextAnalyzer::AnalyzeNumberSubstitution / GetGlyphs works for NONE/NATIONAL/CONTEXTUAL.
 *  4. Bug #36: InitCommonControlsEx under comctl32 v5 rejects v6-only ICC_STANDARD_CLASSES (0x4000)
 *     and ICC_LINK_CLASS (0x8000) while still registering NativeFontCtl (custom WndProc != DefWindowProcW),
 *     NativeFontCtl does not stamp DEFAULT_GUI_FONT onto sibling controls across all NFS_* styles, and
 *     comctl32 v6 (active manifest ActCtx) accepts ICC_STANDARD_CLASSES | ICC_LINK_CLASS.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#ifndef NFS_EDIT
#define NFS_EDIT         0x0001
#define NFS_STATIC       0x0002
#define NFS_LISTCOMBO    0x0004
#define NFS_BUTTON       0x0008
#define NFS_ALL          0x0010
#endif
#ifndef ICC_NATIVEFNTCTL_CLASS
#define ICC_NATIVEFNTCTL_CLASS 0x00002000
#endif
#ifndef ICC_STANDARD_CLASSES
#define ICC_STANDARD_CLASSES   0x00004000
#endif
#ifndef ICC_LINK_CLASS
#define ICC_LINK_CLASS         0x00008000
#endif

static const GUID kIID_IDWriteFactory =
    { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID kIID_IDWriteFontFace4 =
    { 0x27f2a904, 0x4eb8, 0x441d, { 0x96, 0x78, 0x05, 0x63, 0xf5, 0x3e, 0x3e, 0x2f } };
static const GUID kIID_IDWriteTextRenderer =
    { 0xef8a8135, 0x5cc6, 0x45fe, { 0x88, 0x25, 0xc5, 0xa0, 0x72, 0x4e, 0xb8, 0x19 } };
static const GUID kIID_IDWriteTextAnalysisSource =
    { 0x688e1a58, 0x5094, 0x47c8, { 0xad, 0xc8, 0xfb, 0xce, 0xa6, 0x0a, 0xe9, 0x2b } };
static const GUID kIID_IDWriteTextAnalysisSink =
    { 0x5810cd44, 0x0ca0, 0x4701, { 0xb3, 0xfa, 0xbe, 0xc5, 0x18, 0x2a, 0xe4, 0xf6 } };

static void wr_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t calc_crc32(const uint8_t *d, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= d[i];
        for (int b = 0; b < 8; b++) c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1)));
    }
    return ~c;
}
static uint64_t fnv1a64(const void *p, size_t n) {
    const uint8_t *b = (const uint8_t *)p;
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 0x100000001b3ULL; }
    return h;
}

typedef struct {
    const void *imageData;
    uint32_t imageDataSize;
    uint32_t uniqueDataId;
    uint32_t pixelsPerEm;
    uint32_t pixelW, pixelH;
    int32_t hLeftX, hLeftY;
    int32_t hRightX, hRightY;
    int32_t vTopX, vTopY;
    int32_t vBotX, vBotY;
} DW_GID;

static const uint8_t k_mini_png[] = {
    0x89,'P','N','G',0x0d,0x0a,0x1a,0x0a,
    0x00,0x00,0x00,0x0d,'I','H','D','R',
    0x00,0x00,0x00,0x02, 0x00,0x00,0x00,0x02, 0x08,0x06,0x00,0x00,0x00,
    0x72,0xb6,0x0d,0x24,
    0x00,0x00,0x00,0x00,'I','E','N','D', 0xae,0x42,0x60,0x82
};

static BOOL write_svg_cbdt_ttf(const WCHAR *path, const char *svg1, size_t svg1_len,
                               const uint8_t *svg2_gz, size_t svg2_gz_len)
{
    uint8_t head[54] = {0};
    wr_be32(head + 0, 0x00010000); wr_be32(head + 12, 0x5F0F3CF5);
    wr_be16(head + 18, 1000); wr_be16(head + 40, 1000); wr_be16(head + 42, 1000);

    uint8_t hhea[36] = {0};
    wr_be32(hhea + 0, 0x00010000); wr_be16(hhea + 4, 800); wr_be16(hhea + 6, (uint16_t)-200);
    wr_be16(hhea + 34, 3);

    uint8_t maxp[32] = {0};
    wr_be32(maxp + 0, 0x00010000); wr_be16(maxp + 4, 3);

    uint8_t hmtx[12] = {0};
    wr_be16(hmtx + 0, 500); wr_be16(hmtx + 4, 500); wr_be16(hmtx + 8, 500);

    uint8_t loca[8] = {0};
    uint8_t glyf[4] = {0};

    uint8_t cmap[32] = {0};
    wr_be16(cmap + 2, 1); wr_be16(cmap + 4, 3); wr_be16(cmap + 6, 1); wr_be32(cmap + 8, 12);
    wr_be16(cmap + 12, 4); wr_be16(cmap + 14, 20); wr_be16(cmap + 18, 2);
    wr_be16(cmap + 26, 0xFFFF); wr_be16(cmap + 30, 0xFFFF);

    uint8_t name_t[64] = {0};
    wr_be16(name_t + 2, 1); wr_be16(name_t + 4, 18);
    wr_be16(name_t + 6, 3); wr_be16(name_t + 8, 1); wr_be16(name_t + 10, 0x0409);
    wr_be16(name_t + 12, 1); wr_be16(name_t + 14, 18);
    const char *fn = "TestColor";
    for (int i = 0; i < 9; i++) wr_be16(name_t + 18 + i * 2, (uint16_t)fn[i]);

    uint8_t svg_tbl[512] = {0};
    wr_be32(svg_tbl + 2, 10);
    wr_be16(svg_tbl + 10, 2);
    uint32_t d1_off = 2 + 2 * 12;
    uint32_t d2_off = d1_off + (uint32_t)svg1_len;
    wr_be16(svg_tbl + 12, 1); wr_be16(svg_tbl + 14, 1); wr_be32(svg_tbl + 16, d1_off); wr_be32(svg_tbl + 20, (uint32_t)svg1_len);
    wr_be16(svg_tbl + 24, 2); wr_be16(svg_tbl + 26, 2); wr_be32(svg_tbl + 28, d2_off); wr_be32(svg_tbl + 32, (uint32_t)svg2_gz_len);
    memcpy(svg_tbl + 10 + d1_off, svg1, svg1_len);
    memcpy(svg_tbl + 10 + d2_off, svg2_gz, svg2_gz_len);
    size_t svg_sz = 10 + d2_off + svg2_gz_len;

    static const uint8_t k_mini_jpg[4] = { 0xFF, 0xD8, 0xFF, 0xD9 };
    uint8_t sbix_tbl[256] = {0};
    wr_be16(sbix_tbl + 0, 1); wr_be16(sbix_tbl + 2, 1); wr_be32(sbix_tbl + 4, 1); wr_be32(sbix_tbl + 8, 12);
    wr_be16(sbix_tbl + 12, 64); wr_be16(sbix_tbl + 14, 72);
    uint32_t g1_off = 20;
    uint32_t g1_end = g1_off + 8 + (uint32_t)sizeof(k_mini_png);
    uint32_t g2_end = g1_end + 8 + (uint32_t)sizeof(k_mini_jpg);
    wr_be32(sbix_tbl + 16, g1_off); wr_be32(sbix_tbl + 20, g1_off);
    wr_be32(sbix_tbl + 24, g1_end); wr_be32(sbix_tbl + 28, g2_end);
    wr_be16(sbix_tbl + 32, 2); wr_be16(sbix_tbl + 34, (uint16_t)-3);
    memcpy(sbix_tbl + 36, "png ", 4);
    memcpy(sbix_tbl + 40, k_mini_png, sizeof(k_mini_png));
    memcpy(sbix_tbl + 12 + g1_end + 4, "jpg ", 4);
    memcpy(sbix_tbl + 12 + g1_end + 8, k_mini_jpg, sizeof(k_mini_jpg));
    size_t sbix_sz = 12 + g2_end;

    uint8_t cblc_tbl[128] = {0};
    wr_be32(cblc_tbl + 0, 0x00030000); wr_be32(cblc_tbl + 4, 1);
    wr_be32(cblc_tbl + 8, 56); wr_be32(cblc_tbl + 12, 24); wr_be32(cblc_tbl + 16, 1);
    wr_be16(cblc_tbl + 48, 2); wr_be16(cblc_tbl + 50, 2);
    cblc_tbl[52] = 64; cblc_tbl[53] = 64; cblc_tbl[54] = 32; cblc_tbl[55] = 1;
    wr_be16(cblc_tbl + 56, 2); wr_be16(cblc_tbl + 58, 2); wr_be32(cblc_tbl + 60, 8);
    wr_be16(cblc_tbl + 64, 1); wr_be16(cblc_tbl + 66, 17); wr_be32(cblc_tbl + 68, 4);
    wr_be32(cblc_tbl + 72, 0); wr_be32(cblc_tbl + 76, 5 + 4 + (uint32_t)sizeof(k_mini_png));
    size_t cblc_sz = 80;

    uint8_t cbdt_tbl[128] = {0};
    wr_be32(cbdt_tbl + 0, 0x00030000);
    cbdt_tbl[4] = 2; cbdt_tbl[5] = 2; cbdt_tbl[6] = 1; cbdt_tbl[7] = 2; cbdt_tbl[8] = 3;
    wr_be32(cbdt_tbl + 9, (uint32_t)sizeof(k_mini_png));
    memcpy(cbdt_tbl + 13, k_mini_png, sizeof(k_mini_png));
    size_t cbdt_sz = 13 + sizeof(k_mini_png);

    struct { const char *tag; const uint8_t *d; size_t sz; } tbls[] = {
        { "CBDT", cbdt_tbl, cbdt_sz }, { "CBLC", cblc_tbl, cblc_sz },
        { "SVG ", svg_tbl,  svg_sz  }, { "cmap", cmap,     sizeof(cmap) },
        { "glyf", glyf,     sizeof(glyf) }, { "head", head, sizeof(head) },
        { "hhea", hhea,     sizeof(hhea) }, { "hmtx", hmtx, sizeof(hmtx) },
        { "loca", loca,     sizeof(loca) }, { "maxp", maxp, sizeof(maxp) },
        { "name", name_t,   sizeof(name_t) }, { "sbix", sbix_tbl, sbix_sz },
    };
    const uint16_t n = (uint16_t)(sizeof(tbls) / sizeof(tbls[0]));
    uint8_t buf[2048] = {0};
    wr_be32(buf + 0, 0x00010000); wr_be16(buf + 4, n);
    wr_be16(buf + 6, 128); wr_be16(buf + 8, 3); wr_be16(buf + 10, (uint16_t)(n * 16 - 128));
    uint32_t off = 12 + n * 16;
    for (uint16_t i = 0; i < n; i++) {
        uint8_t *rec = buf + 12 + i * 16;
        memcpy(rec, tbls[i].tag, 4);
        wr_be32(rec + 8, off);
        wr_be32(rec + 12, (uint32_t)tbls[i].sz);
        memcpy(buf + off, tbls[i].d, tbls[i].sz);
        off = (off + (uint32_t)tbls[i].sz + 3u) & ~3u;
    }
    HANDLE fh = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(fh, buf, off, &wr, NULL) && wr == off;
    CloseHandle(fh);
    return ok;
}

/* ================================================================== Bugs #33 & #34 */
static void test_dwrite_glyph_images(void *fac)
{
    static const char svg1[] = "<svg xmlns=\"http://www.w3.org/2000/svg\"><rect width=\"10\" height=\"10\"/></svg>";
    static const char svg2[] = "<svg><circle r=\"5\"/></svg>";
    uint8_t svg2_gz[10 + 5 + 26 + 8];
    uint8_t gz_hdr[15] = { 0x1f,0x8b,0x08,0x00, 0,0,0,0, 0,0x03, 0x01, 26,0x00, (uint8_t)~26u,0xff };
    memcpy(svg2_gz, gz_hdr, 15);
    memcpy(svg2_gz + 15, svg2, 26);
    wr_le32(svg2_gz + 41, calc_crc32((const uint8_t *)svg2, 26));
    wr_le32(svg2_gz + 45, 26);

    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(path, L"%s\\tt_f8_color_%lu.ttf", tmp, GetCurrentProcessId());
    CHECK(write_svg_cbdt_ttf(path, svg1, sizeof(svg1) - 1, svg2_gz, sizeof(svg2_gz)), "write_svg_cbdt_ttf");

    void *const *fv = *(void *const *const *)fac;
    typedef HRESULT (WINAPI *cffr_t)(void *, const WCHAR *, const FILETIME *, void **);
    typedef HRESULT (WINAPI *cff_t)(void *, int, uint32_t, void *const *, uint32_t, int, void **);
    void *ffile = NULL, *fface = NULL, *ff4 = NULL;
    CHECK(((cffr_t)fv[7])(fac, path, NULL, &ffile) == S_OK && ffile, "CreateFontFileReference");
    if (ffile) CHECK(((cff_t)fv[9])(fac, 1, 1, &ffile, 0, 0, &fface) == S_OK && fface, "CreateFontFace");
    if (fface) CHECK(IUnknown_QueryInterface((IUnknown *)fface, &kIID_IDWriteFontFace4, &ff4) == S_OK && ff4, "QI FF4");
    if (ff4) {
        void *const *v4 = *(void *const *const *)ff4;
        typedef HRESULT (WINAPI *gf_t)(void *, uint16_t, uint32_t, uint32_t, int *);
        typedef HRESULT (WINAPI *gi_t)(void *, uint16_t, uint32_t, int, DW_GID *, void **);
        typedef void    (WINAPI *ri_t)(void *, void *);
        gf_t get_f = (gf_t)v4[49];
        gi_t get_i = (gi_t)v4[51];
        ri_t rel_i = (ri_t)v4[52];

        /* Bug #33: ppem-independent SVG reported even when ppem_first > ppem_last; bitmap PNG skipped */
        int fmts = 0;
        CHECK(get_f(ff4, 1, 0, 0xFFFFFFFFu, &fmts) == S_OK && fmts == 0x18, "full range got 0x%x (want 0x18)", fmts);
        fmts = 0;
        CHECK(get_f(ff4, 1, 64, 64, &fmts) == S_OK && fmts == 0x18, "exact 64..64 got 0x%x (want 0x18)", fmts);
        fmts = 0;
        CHECK(get_f(ff4, 1, 8, 32, &fmts) == S_OK && fmts == 0x08, "disjoint 8..32 got 0x%x (want 0x08)", fmts);
        fmts = 0xFF;
        CHECK(get_f(ff4, 1, 64, 8, &fmts) == S_OK && fmts == 0x08, "inverted 64..8 got 0x%x (want 0x08)", fmts);
        fmts = 0xFF;
        CHECK(get_f(ff4, 0, 8, 64, &fmts) == S_OK && fmts == 0, "mono glyph 0 got 0x%x (want 0)", fmts);
        fmts = 0xFF;
        CHECK(get_f(ff4, 0, 64, 8, &fmts) == S_OK && fmts == 0, "mono glyph 0 inv got 0x%x (want 0)", fmts);
        fmts = 0xFF;
        CHECK(get_f(ff4, 999, 0, 0xFFFFFFFFu, &fmts) == S_OK && fmts == 0, "oob glyph got 0x%x (want 0)", fmts);

        /* Bug #34: raw SVG & raw gzipped SVG slice (no gunzip) + Win11 FNV-1a-64 hash match */
        DW_GID d;
        void *ctx = NULL;
        memset(&d, 0, sizeof(d));
        CHECK(get_i(ff4, 1, 64, 0x08, &d, &ctx) == S_OK && d.imageData && d.imageDataSize == sizeof(svg1) - 1 && ctx,
              "SVG raw sz=%u", d.imageDataSize);
        if (d.imageData && d.imageDataSize == sizeof(svg1) - 1) {
            CHECK(memcmp(d.imageData, svg1, sizeof(svg1) - 1) == 0, "SVG raw bytes");
            CHECK(fnv1a64(d.imageData, d.imageDataSize) == 0x83f6585449c4e918ULL, "SVG raw hash");
        }
        if (ctx) rel_i(ff4, ctx);

        memset(&d, 0, sizeof(d)); ctx = NULL;
        CHECK(get_i(ff4, 2, 64, 0x08, &d, &ctx) == S_OK && d.imageData && d.imageDataSize == sizeof(svg2_gz) && ctx,
              "SVG gz raw sz=%u (want %u)", d.imageDataSize, (unsigned)sizeof(svg2_gz));
        if (d.imageData && d.imageDataSize == sizeof(svg2_gz)) {
            const uint8_t *b = (const uint8_t *)d.imageData;
            CHECK(b[0] == 0x1f && b[1] == 0x8b && memcmp(b, svg2_gz, sizeof(svg2_gz)) == 0, "SVG gz magic/bytes");
            CHECK(fnv1a64(b, d.imageDataSize) == 0x04306259f399609eULL, "SVG gz hash != Win11 26100");
        }
        if (ctx) rel_i(ff4, ctx);

        /* End-to-end sbix PNG, sbix JPEG, sbix->CBDT PNG fallback, missing format, invalid args */
        memset(&d, 0, sizeof(d)); ctx = NULL;
        CHECK(get_i(ff4, 1, 64, 0x10, &d, &ctx) == S_OK && d.imageData && d.imageDataSize == sizeof(k_mini_png) &&
              d.pixelsPerEm == 64 && d.pixelW == 2 && d.pixelH == 2 && ctx, "sbix PNG");
        if (ctx) rel_i(ff4, ctx);

        memset(&d, 0, sizeof(d)); ctx = NULL;
        CHECK(get_i(ff4, 2, 64, 0x10, &d, &ctx) == S_OK && d.imageData && d.imageDataSize == sizeof(k_mini_png) && ctx,
              "CBDT PNG fallback");
        if (ctx) rel_i(ff4, ctx);

        memset(&d, 0, sizeof(d)); ctx = (void *)(uintptr_t)0x1234;
        CHECK(get_i(ff4, 1, 64, 0x20, &d, &ctx) == S_OK && !d.imageData && d.imageDataSize == 0 && !ctx, "missing JPEG");
        CHECK(get_i(ff4, 1, 64, 0x18, &d, &ctx) == E_INVALIDARG, "multi-bit E_INVALIDARG");
        CHECK(get_i(ff4, 999, 64, 0x08, &d, &ctx) == E_INVALIDARG, "oob glyph E_INVALIDARG");
        CHECK(get_i(ff4, 1, 64, 0x08, NULL, &ctx) == E_INVALIDARG, "null out E_INVALIDARG");
        CHECK(get_i(ff4, 1, 64, 0x08, &d, NULL) == E_INVALIDARG, "null ctx E_INVALIDARG");
        IUnknown_Release((IUnknown *)ff4);
    }
    if (fface) IUnknown_Release((IUnknown *)fface);
    if (ffile) IUnknown_Release((IUnknown *)ffile);
    DeleteFileW(path);
}

/* ================================================================== Bug #35 */
typedef struct {
    void *fontFace; float fontEmSize; UINT32 glyphCount;
    const UINT16 *glyphIndices; const float *glyphAdvances;
    const void *glyphOffsets; BOOL isSideways; UINT32 bidiLevel;
} DW_GRUN;
typedef struct {
    const WCHAR *localeName; const WCHAR *string; UINT32 stringLength;
    const UINT16 *clusterMap; UINT32 textPosition;
} DW_GRUND;
typedef struct {
    const void *vtbl; LONG refs; int digit_runs; UINT16 got[3]; void *face;
} DigitCap;

static HRESULT WINAPI dc_qi(void *s, REFIID iid, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_IDWriteTextRenderer)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dc_ar(void *s) { return (ULONG)InterlockedIncrement(&((DigitCap *)s)->refs); }
static ULONG WINAPI dc_rel(void *s) { return (ULONG)InterlockedDecrement(&((DigitCap *)s)->refs); }
static HRESULT WINAPI dc_snap(void *s, void *c, BOOL *d) { (void)s; (void)c; *d = TRUE; return S_OK; }
static HRESULT WINAPI dc_xf(void *s, void *c, void *m) { float id[6] = {1,0,0,1,0,0}; (void)s; (void)c; memcpy(m, id, sizeof(id)); return S_OK; }
static HRESULT WINAPI dc_ppd(void *s, void *c, float *p) { (void)s; (void)c; *p = 1.0f; return S_OK; }
static HRESULT WINAPI dc_draw(void *s, void *c, float x, float y, int mm, const DW_GRUN *run, const DW_GRUND *desc, IUnknown *ef) {
    DigitCap *r = (DigitCap *)s; (void)c; (void)x; (void)y; (void)mm; (void)ef;
    if (desc && desc->string && desc->stringLength >= 3 && run && run->glyphCount >= 3 && run->fontFace) {
        for (UINT32 i = 0; i + 3 <= desc->stringLength; i++) {
            if (desc->string[i] == L'1' && desc->string[i + 1] == L'2' && desc->string[i + 2] == L'3') {
                UINT32 g0 = desc->clusterMap ? desc->clusterMap[i] : 0;
                if (g0 + 3 <= run->glyphCount) {
                    r->got[0] = run->glyphIndices[g0];
                    r->got[1] = run->glyphIndices[g0 + 1];
                    r->got[2] = run->glyphIndices[g0 + 2];
                    if (r->face) IUnknown_Release((IUnknown *)r->face);
                    r->face = run->fontFace;
                    IUnknown_AddRef((IUnknown *)r->face);
                    r->digit_runs++;
                    break;
                }
            }
        }
    }
    return S_OK;
}
static HRESULT WINAPI dc_ul(void *s, void *c, float x, float y, const void *u, IUnknown *e) { (void)s;(void)c;(void)x;(void)y;(void)u;(void)e; return S_OK; }
static HRESULT WINAPI dc_st(void *s, void *c, float x, float y, const void *u, IUnknown *e) { (void)s;(void)c;(void)x;(void)y;(void)u;(void)e; return S_OK; }
static HRESULT WINAPI dc_io(void *s, void *c, float x, float y, void *o, BOOL sw, BOOL rl, IUnknown *e) { (void)s;(void)c;(void)x;(void)y;(void)o;(void)sw;(void)rl;(void)e; return S_OK; }
static const void *const g_dc_vtbl[10] = {
    (void *)dc_qi, (void *)dc_ar, (void *)dc_rel, (void *)dc_snap, (void *)dc_xf, (void *)dc_ppd,
    (void *)dc_draw, (void *)dc_ul, (void *)dc_st, (void *)dc_io
};

/* Minimal IDWriteTextAnalysisSource + Sink to test explicit AnalyzeNumberSubstitution */
typedef struct {
    const void *vtbl; const WCHAR *text; UINT32 len; const WCHAR *loc; void *subst;
} NumSrc;
static HRESULT WINAPI ns_qi(void *s, REFIID iid, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_IDWriteTextAnalysisSource)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ns_ar(void *s) { (void)s; return 1; }
static ULONG WINAPI ns_rel(void *s) { (void)s; return 1; }
static HRESULT WINAPI ns_gt(void *s, UINT32 p, const WCHAR **t, UINT32 *n) {
    NumSrc *m = (NumSrc *)s;
    if (p >= m->len) { *t = NULL; *n = 0; } else { *t = m->text + p; *n = m->len - p; }
    return S_OK;
}
static HRESULT WINAPI ns_gb(void *s, UINT32 p, const WCHAR **t, UINT32 *n) {
    NumSrc *m = (NumSrc *)s;
    if (!p || p > m->len) { *t = NULL; *n = 0; } else { *t = m->text; *n = p; }
    return S_OK;
}
static int WINAPI ns_dir(void *s) { (void)s; return 0; }
static HRESULT WINAPI ns_loc(void *s, UINT32 p, UINT32 *n, const WCHAR **l) {
    NumSrc *m = (NumSrc *)s; *n = p < m->len ? m->len - p : 0; *l = m->loc; return S_OK;
}
static HRESULT WINAPI ns_sub(void *s, UINT32 p, UINT32 *n, void **o) {
    NumSrc *m = (NumSrc *)s; *n = p < m->len ? m->len - p : 0;
    *o = m->subst; if (m->subst) IUnknown_AddRef((IUnknown *)m->subst);
    return S_OK;
}
static const void *const g_ns_vtbl[8] = {
    (void *)ns_qi, (void *)ns_ar, (void *)ns_rel, (void *)ns_gt, (void *)ns_gb, (void *)ns_dir, (void *)ns_loc, (void *)ns_sub
};

typedef struct { const void *vtbl; int calls; UINT32 pos, len; } NumSink;
static HRESULT WINAPI nk_qi(void *s, REFIID iid, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_IDWriteTextAnalysisSink)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI nk_ar(void *s) { (void)s; return 1; }
static ULONG WINAPI nk_rel(void *s) { (void)s; return 1; }
static HRESULT WINAPI nk_sc(void *s, UINT32 p, UINT32 l, const void *sa) { (void)s;(void)p;(void)l;(void)sa; return S_OK; }
static HRESULT WINAPI nk_bp(void *s, UINT32 p, UINT32 l, const void *bp) { (void)s;(void)p;(void)l;(void)bp; return S_OK; }
static HRESULT WINAPI nk_bd(void *s, UINT32 p, UINT32 l, UINT8 e, UINT8 r) { (void)s;(void)p;(void)l;(void)e;(void)r; return S_OK; }
static HRESULT WINAPI nk_ns(void *s, UINT32 p, UINT32 l, void *sub) {
    NumSink *k = (NumSink *)s; (void)sub; k->calls++; k->pos = p; k->len = l; return S_OK;
}
static const void *const g_nk_vtbl[7] = {
    (void *)nk_qi, (void *)nk_ar, (void *)nk_rel, (void *)nk_sc, (void *)nk_bp, (void *)nk_bd, (void *)nk_ns
};

static void test_dwrite_numsubst(void *fac)
{
    void *const *fv = *(void *const *const *)fac;
    typedef HRESULT (WINAPI *ctf_t)(void *, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **);
    typedef HRESULT (WINAPI *ctl_t)(void *, const WCHAR *, UINT32, void *, float, float, void **);
    typedef HRESULT (WINAPI *draw_t)(void *, void *, void *, float, float);
    typedef HRESULT (WINAPI *ggi_t)(void *, const UINT32 *, UINT32, UINT16 *);
    typedef HRESULT (WINAPI *cta_t)(void *, void **);
    typedef HRESULT (WINAPI *cns_t)(void *, int, const WCHAR *, BOOL, void **);
    typedef HRESULT (WINAPI *ans_t)(void *, void *, UINT32, UINT32, void *);

    static const WCHAR sample[7] = { 0x0627, 0x0644, L' ', L'1', L'2', L'3', 0 };
    static const WCHAR latin[8]  = L"abc 123";
    const UINT32 ascii_cp[3] = { '1', '2', '3' };
    const WCHAR *locs[3] = { L"ar-SA", L"ar-Arab-SA", L"en-US" };

    /* Bug #35: IDWriteTextLayout preserves ASCII digits on ar-SA, ar-Arab-SA, and en-US */
    for (int i = 0; i < 3; i++) {
        void *fmt = NULL, *lay = NULL;
        CHECK(((ctf_t)fv[15])(fac, L"Arial", NULL, 400, 0, 5, 16.0f, locs[i], &fmt) == S_OK && fmt, "CTF %d", i);
        if (fmt) {
            CHECK(((ctl_t)fv[18])(fac, sample, 6, fmt, 400.0f, 100.0f, &lay) == S_OK && lay, "CTL %d", i);
            if (lay) {
                DigitCap dc = { g_dc_vtbl, 1, 0, {0,0,0}, NULL };
                CHECK(((draw_t)(*(void *const *const *)lay)[58])(lay, NULL, &dc, 0.0f, 0.0f) == S_OK, "Draw %d", i);
                CHECK(dc.digit_runs >= 1 && dc.face != NULL, "digit run %d", i);
                if (dc.face) {
                    UINT16 ga[3] = {0};
                    CHECK(((ggi_t)(*(void *const *const *)dc.face)[11])(dc.face, ascii_cp, 3, ga) == S_OK, "GGI %d", i);
                    CHECK(ga[0] != 0 && dc.got[0] == ga[0] && dc.got[1] == ga[1] && dc.got[2] == ga[2],
                          "layout loc %d should preserve ASCII digits (got %u,%u,%u want %u,%u,%u)",
                          i, dc.got[0], dc.got[1], dc.got[2], ga[0], ga[1], ga[2]);
                    IUnknown_Release((IUnknown *)dc.face);
                }
                IUnknown_Release((IUnknown *)lay);
            }
            IUnknown_Release((IUnknown *)fmt);
        }
    }

    /* Positive explicit IDWriteTextAnalyzer::AnalyzeNumberSubstitution (slots: 21=CreateTextAnalyzer, 22=CreateNumberSubstitution) */
    void *an = NULL;
    CHECK(((cta_t)fv[21])(fac, &an) == S_OK && an, "CreateTextAnalyzer");
    if (an) {
        /* IDWriteTextAnalyzer: 0..2 IUnknown, 3 AnalyzeScript, 4 AnalyzeBidi, 5 AnalyzeNumberSubstitution */
        ans_t analyze_ns = (ans_t)(*(void *const *const *)an)[5];
        void *ns_none = NULL, *ns_nat = NULL, *ns_ctx = NULL;
        CHECK(((cns_t)fv[22])(fac, 2 /* NONE */, L"ar-SA", FALSE, &ns_none) == S_OK && ns_none, "CNS NONE");
        CHECK(((cns_t)fv[22])(fac, 3 /* NATIONAL */, L"ar-SA", FALSE, &ns_nat) == S_OK && ns_nat, "CNS NATIONAL");
        CHECK(((cns_t)fv[22])(fac, 1 /* CONTEXTUAL */, L"ar-SA", FALSE, &ns_ctx) == S_OK && ns_ctx, "CNS CONTEXTUAL");

        NumSrc src = { g_ns_vtbl, latin, 7, L"ar-SA", ns_none };
        NumSink sink = { g_nk_vtbl, 0, 0, 0 };
        CHECK(analyze_ns(an, &src, 0, 7, &sink) == S_OK && sink.calls == 0, "NONE -> 0 calls (%d)", sink.calls);

        src.subst = ns_nat; sink.calls = 0; sink.pos = 0; sink.len = 0;
        CHECK(analyze_ns(an, &src, 0, 7, &sink) == S_OK && sink.calls == 1 && sink.pos == 4 && sink.len == 3,
              "NATIONAL latin -> (1,4,3) got (%d,%u,%u)", sink.calls, sink.pos, sink.len);

        src.subst = ns_ctx; sink.calls = 0;
        CHECK(analyze_ns(an, &src, 0, 7, &sink) == S_OK && sink.calls == 0,
              "CONTEXTUAL latin -> 0 calls (%d)", sink.calls);

        src.text = sample; src.len = 6; src.subst = ns_ctx; sink.calls = 0; sink.pos = 0; sink.len = 0;
        CHECK(analyze_ns(an, &src, 0, 6, &sink) == S_OK && sink.calls == 1 && sink.pos == 3 && sink.len == 3,
              "CONTEXTUAL arabic -> (1,3,3) got (%d,%u,%u)", sink.calls, sink.pos, sink.len);

        if (ns_none) IUnknown_Release((IUnknown *)ns_none);
        if (ns_nat)  IUnknown_Release((IUnknown *)ns_nat);
        if (ns_ctx)  IUnknown_Release((IUnknown *)ns_ctx);
        IUnknown_Release((IUnknown *)an);
    }
}

/* ================================================================== Bug #36 */
static void test_comctl32_nativefont(void)
{
    /* v5 (no v6 manifest active): ICC_STANDARD_CLASSES and ICC_LINK_CLASS return FALSE,
     * while valid v5 classes including NativeFontCtl are still registered with custom WndProc. */
    INITCOMMONCONTROLSEX icc_v5_bad = { sizeof(icc_v5_bad), ICC_NATIVEFNTCTL_CLASS | ICC_STANDARD_CLASSES };
    CHECK(!InitCommonControlsEx(&icc_v5_bad), "v5 ICC_NATIVEFNTCTL_CLASS|ICC_STANDARD_CLASSES must return FALSE");

    WNDCLASSW nwc;
    memset(&nwc, 0, sizeof(nwc));
    CHECK(GetClassInfoW(NULL, L"NativeFontCtl", &nwc) != 0, "GetClassInfoW(NativeFontCtl) must succeed after v5 init");
    CHECK(nwc.lpfnWndProc != NULL && nwc.lpfnWndProc != DefWindowProcW,
          "NativeFontCtl must have custom WndProc (%p)", (void *)nwc.lpfnWndProc);

    INITCOMMONCONTROLSEX icc_ok = { sizeof(icc_ok), ICC_NATIVEFNTCTL_CLASS };
    CHECK(InitCommonControlsEx(&icc_ok), "v5 ICC_NATIVEFNTCTL_CLASS alone must succeed");

    INITCOMMONCONTROLSEX icc_link = { sizeof(icc_link), ICC_LINK_CLASS };
    CHECK(!InitCommonControlsEx(&icc_link), "v5 ICC_LINK_CLASS must return FALSE");

    INITCOMMONCONTROLSEX icc_bad_sz = { 4, ICC_WIN95_CLASSES };
    CHECK(!InitCommonControlsEx(&icc_bad_sz), "bad dwSize must return FALSE");

    INITCOMMONCONTROLSEX icc_hi = { sizeof(icc_hi), 0x80000000u };
    CHECK(InitCommonControlsEx(&icc_hi), "high bits >= 0x10000 ignored (TRUE)");

    /* NativeFontCtl creates cleanly across all 3 styles and does NOT stamp DEFAULT_GUI_FONT onto siblings */
    HFONT gui_font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    HFONT custom_font = (HFONT)GetStockObject(ANSI_FIXED_FONT);
    HINSTANCE hinst = GetModuleHandleW(NULL);
    static const DWORD styles[3] = { NFS_EDIT | NFS_BUTTON, NFS_STATIC | NFS_LISTCOMBO, NFS_ALL };
    for (int i = 0; i < 3; i++) {
        HWND par = CreateWindowExW(0, L"STATIC", L"p", WS_OVERLAPPEDWINDOW, 0, 0, 160, 120, NULL, NULL, hinst, NULL);
        CHECK(par != NULL, "parent %d", i);
        if (!par) continue;
        HWND hE = CreateWindowExW(0, L"EDIT", L"e", WS_CHILD, 0, 0, 40, 20, par, (HMENU)1, hinst, NULL);
        HWND hS = CreateWindowExW(0, L"STATIC", L"s", WS_CHILD, 0, 20, 40, 20, par, (HMENU)2, hinst, NULL);
        HWND hB = CreateWindowExW(0, L"BUTTON", L"b", WS_CHILD, 0, 40, 40, 20, par, (HMENU)3, hinst, NULL);
        HWND hL = CreateWindowExW(0, L"LISTBOX", L"l", WS_CHILD, 0, 60, 40, 20, par, (HMENU)4, hinst, NULL);
        HWND hC = CreateWindowExW(0, L"COMBOBOX", L"c", WS_CHILD, 0, 80, 40, 20, par, (HMENU)5, hinst, NULL);
        if (i == 2 && hE) SendMessageW(hE, WM_SETFONT, (WPARAM)custom_font, FALSE);
        HWND nfc = CreateWindowExW(0, L"NativeFontCtl", L"", WS_CHILD | styles[i], 0, 0, 0, 0, par, (HMENU)9, hinst, NULL);
        CHECK(nfc != NULL, "NativeFontCtl create %d", i);
        if (nfc && i == 2) SendMessageW(nfc, WM_SHOWWINDOW, TRUE, 0);
        CHECK((HFONT)SendMessageW(hE, WM_GETFONT, 0, 0) == (i == 2 ? custom_font : NULL), "Edit font %d", i);
        CHECK((HFONT)SendMessageW(hS, WM_GETFONT, 0, 0) != gui_font, "Static font %d", i);
        CHECK((HFONT)SendMessageW(hB, WM_GETFONT, 0, 0) != gui_font, "Button font %d", i);
        CHECK((HFONT)SendMessageW(hL, WM_GETFONT, 0, 0) != gui_font, "ListBox font %d", i);
        CHECK((HFONT)SendMessageW(hC, WM_GETFONT, 0, 0) != gui_font, "ComboBox font %d", i);
        DestroyWindow(par);
    }

    /* v6 ActCtx manifest: ICC_STANDARD_CLASSES | ICC_LINK_CLASS MUST return TRUE */
    static const char kMan[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<dependency><dependentAssembly>"
        "<assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>";
    WCHAR tmp[MAX_PATH], mpath[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(mpath, L"%s\\tt_f8_v6_%lu.manifest", tmp, GetCurrentProcessId());
    HANDLE fh = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE, "write v6 manifest");
    if (fh != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(fh, kMan, (DWORD)(sizeof(kMan) - 1), &nw, NULL);
        CloseHandle(fh);
        ACTCTXW ac;
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = mpath;
        HANDLE hctx = CreateActCtxW(&ac);
        CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxW v6");
        if (hctx != INVALID_HANDLE_VALUE) {
            ULONG_PTR ck = 0;
            CHECK(ActivateActCtx(hctx, &ck), "ActivateActCtx v6");
            if (ck) {
                HMODULE cc6 = LoadLibraryA("comctl32.dll");
                CHECK(cc6 != NULL, "LoadLibraryA comctl32 v6");
                if (cc6) {
                    typedef BOOL (WINAPI *icce_t)(const INITCOMMONCONTROLSEX *);
                    icce_t pIcce6 = (icce_t)(void *)GetProcAddress(cc6, "InitCommonControlsEx");
                    INITCOMMONCONTROLSEX icc6 = { sizeof(icc6), ICC_NATIVEFNTCTL_CLASS | ICC_STANDARD_CLASSES | ICC_LINK_CLASS };
                    CHECK(pIcce6 && pIcce6(&icc6), "v6 ICC_NATIVEFNTCTL|ICC_STANDARD|ICC_LINK must return TRUE");
                    WNDCLASSW wc6;
                    memset(&wc6, 0, sizeof(wc6));
                    CHECK(GetClassInfoW(NULL, L"NativeFontCtl", &wc6) && wc6.lpfnWndProc != DefWindowProcW, "v6 NativeFontCtl");
                    FreeLibrary(cc6);
                }
                DeactivateActCtx(0, ck);
            }
            ReleaseActCtx(hctx);
        }
        DeleteFileW(mpath);
    }
}

int main(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibraryA(dwrite.dll)");
    if (dw) {
        typedef HRESULT (WINAPI *dwc_t)(int, const GUID *, void **);
        dwc_t pCreate = (dwc_t)(void *)GetProcAddress(dw, "DWriteCreateFactory");
        void *fac = NULL;
        CHECK(pCreate && pCreate(0, &kIID_IDWriteFactory, &fac) == S_OK && fac, "DWriteCreateFactory");
        if (fac) {
            test_dwrite_glyph_images(fac);
            test_dwrite_numsubst(fac);
            IUnknown_Release((IUnknown *)fac);
        }
        FreeLibrary(dw);
    }
    test_comctl32_nativefont();
    if (g_fails) {
        printf("TEST_FUZZ_F8_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_F8_1440 OK\n");
    return 0;
}
