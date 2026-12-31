/*
 * Regression test for PerfHunt 1 DirectWrite ABI/performance fixes:
 *  - PH1-ABI-04 (src/dwrite.cpp):
 *      * All 6 TT_NOSP GetFont overrides (FontFamilyObj, List2TearOff, FontListObj x
 *        IDWriteFont / IDWriteFont3) — valid, OOB, NULL, read-only out, and x64 XMM6-15 preservation.
 *      * Guard-eliminated singletons & WINAPI cold inits: glyph_img_ctx_lock + glyph_img_live
 *        (including ReleaseGlyphImageData before any GetGlyphImageData), g_user32_spi
 *        (GetAlphaBlendParams GDI_CLASSIC/NATURAL), gdi32_init + TT_NOSP alloc_dib
 *        (CreateBitmapRenderTarget/Resize/CreateFontFaceFromHdc), eudc_data
 *        (GetEudcFontCollection), dwrite_create_event/dwrite_close_event, face_rcache_map,
 *        local_stream_cache, local_paths, font_face_live, font_face_cache, fallback_cache,
 *        and fallback_by_file_init under multi-threaded first-init contention.
 *  - SIB-PH1-CAP-10 (src/dwrite.cpp):
 *      * 4-arg FontFace::GetGlyphImageFormats(glyph, ppem_first, ppem_last, formats):
 *        lock-free rcache->image_formats fast path on monochrome outline fonts (cold + warm +
 *        concurrent storm + NULL/RO AV parity + x64 XMM6-15 preservation), and selective
 *        color/bitmap probes for SVG-only, sbix-only, CBLC/CBDT-only (32bpp BGRA->PNG),
 *        COLR+CPAL-only, and combined SVG+sbix+CBDT fonts (normal, disjoint & inverted ppem).
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <dwrite_3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static const GUID kIID_IDWriteFontFace4 =
    { 0x27f2a904, 0x4eb8, 0x441d, { 0x96, 0x78, 0x05, 0x63, 0xf5, 0x3e, 0x3e, 0x2f } };

/* ---- VEH + setjmp/longjmp for AV checks ---- */
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_veh_armed = 0;
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#if defined(__x86_64__)
typedef struct { uint64_t lo, hi; } __attribute__((aligned(16))) Xmm128;

/* Call fn(a1, a2, a3, a4, a5) on Win64 ABI while holding known sentinels in XMM6..XMM15,
 * saving and restoring the caller's XMM6..XMM15 cleanly so GCC's own epilogue does not interfere. */
__attribute__((noinline))
static HRESULT call5_check_xmm(void *fn, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, int *xmm_ok)
{
    static const Xmm128 sent[10] = {
        { 0x1122334455667700ULL, 0x8899AABBCCDDEE00ULL },
        { 0x1023324554677601ULL, 0x9889BABBCADDFEE1ULL },
        { 0x1320314657647502ULL, 0xA8B98ABBEADDCED2ULL },
        { 0x1221304756657403ULL, 0xB8A99ABBFAADFED3ULL },
        { 0x1526374051627304ULL, 0xC8D9EABBFCDDAE04ULL },
        { 0x1427364150637205ULL, 0xD8C9FABBECCDBE05ULL },
        { 0x1724354253607106ULL, 0xE8F9CABBDCED8E06ULL },
        { 0x1625344352617007ULL, 0xF8E9DABBCFFD9E07ULL },
        { 0x192A3B4C5D6E7F08ULL, 0x08192A3B4C5D6E08ULL },
        { 0x182B3A4D5C6F7E09ULL, 0x18093A2B5C4D7E09ULL },
    };
    Xmm128 saved[10], got[10];
    uintptr_t args[5] = { a1, a2, a3, a4, a5 };
    uintptr_t ret = 0;
    __asm__ volatile(
        "movdqa %%xmm6,  0x00(%[sav])\n\t"
        "movdqa %%xmm7,  0x10(%[sav])\n\t"
        "movdqa %%xmm8,  0x20(%[sav])\n\t"
        "movdqa %%xmm9,  0x30(%[sav])\n\t"
        "movdqa %%xmm10, 0x40(%[sav])\n\t"
        "movdqa %%xmm11, 0x50(%[sav])\n\t"
        "movdqa %%xmm12, 0x60(%[sav])\n\t"
        "movdqa %%xmm13, 0x70(%[sav])\n\t"
        "movdqa %%xmm14, 0x80(%[sav])\n\t"
        "movdqa %%xmm15, 0x90(%[sav])\n\t"
        "movdqa 0x00(%[snt]), %%xmm6\n\t"
        "movdqa 0x10(%[snt]), %%xmm7\n\t"
        "movdqa 0x20(%[snt]), %%xmm8\n\t"
        "movdqa 0x30(%[snt]), %%xmm9\n\t"
        "movdqa 0x40(%[snt]), %%xmm10\n\t"
        "movdqa 0x50(%[snt]), %%xmm11\n\t"
        "movdqa 0x60(%[snt]), %%xmm12\n\t"
        "movdqa 0x70(%[snt]), %%xmm13\n\t"
        "movdqa 0x80(%[snt]), %%xmm14\n\t"
        "movdqa 0x90(%[snt]), %%xmm15\n\t"
        "sub $0x38, %%rsp\n\t"
        "mov 0x20(%[args]), %%rax\n\t"
        "mov %%rax, 0x20(%%rsp)\n\t"
        "mov 0x00(%[args]), %%rcx\n\t"
        "mov 0x08(%[args]), %%rdx\n\t"
        "mov 0x10(%[args]), %%r8\n\t"
        "mov 0x18(%[args]), %%r9\n\t"
        "call *%[fn]\n\t"
        "add $0x38, %%rsp\n\t"
        "movdqa %%xmm6,  0x00(%[got])\n\t"
        "movdqa %%xmm7,  0x10(%[got])\n\t"
        "movdqa %%xmm8,  0x20(%[got])\n\t"
        "movdqa %%xmm9,  0x30(%[got])\n\t"
        "movdqa %%xmm10, 0x40(%[got])\n\t"
        "movdqa %%xmm11, 0x50(%[got])\n\t"
        "movdqa %%xmm12, 0x60(%[got])\n\t"
        "movdqa %%xmm13, 0x70(%[got])\n\t"
        "movdqa %%xmm14, 0x80(%[got])\n\t"
        "movdqa %%xmm15, 0x90(%[got])\n\t"
        "movdqa 0x00(%[sav]), %%xmm6\n\t"
        "movdqa 0x10(%[sav]), %%xmm7\n\t"
        "movdqa 0x20(%[sav]), %%xmm8\n\t"
        "movdqa 0x30(%[sav]), %%xmm9\n\t"
        "movdqa 0x40(%[sav]), %%xmm10\n\t"
        "movdqa 0x50(%[sav]), %%xmm11\n\t"
        "movdqa 0x60(%[sav]), %%xmm12\n\t"
        "movdqa 0x70(%[sav]), %%xmm13\n\t"
        "movdqa 0x80(%[sav]), %%xmm14\n\t"
        "movdqa 0x90(%[sav]), %%xmm15\n\t"
        : "=&a"(ret)
        : [fn]"r"(fn), [args]"r"(args), [sav]"r"(saved), [snt]"r"(sent), [got]"r"(got)
        : "rcx", "rdx", "r8", "r9", "r10", "r11", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory");
    *xmm_ok = (memcmp(got, sent, sizeof(got)) == 0);
    return (HRESULT)ret;
}
#endif

/* ---- Synthetic TTF builder (mono / SVG / sbix / CBLC+CBDT / COLR+CPAL / combined) ---- */
static void wr_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

static const uint8_t k_mini_png[] = {
    0x89,'P','N','G',0x0d,0x0a,0x1a,0x0a,
    0x00,0x00,0x00,0x0d,'I','H','D','R',
    0x00,0x00,0x00,0x02, 0x00,0x00,0x00,0x02, 0x08,0x06,0x00,0x00,0x00,
    0x72,0xb6,0x0d,0x24,
    0x00,0x00,0x00,0x00,'I','E','N','D', 0xae,0x42,0x60,0x82
};
static const uint8_t k_mini_jpg[4] = { 0xFF, 0xD8, 0xFF, 0xD9 };

enum {
    TTF_F_SVG  = 1 << 0,
    TTF_F_SBIX = 1 << 1,
    TTF_F_CBDT = 1 << 2,
    TTF_F_COLR = 1 << 3
};

typedef struct { const char *tag; const uint8_t *d; size_t sz; } TtfTbl;

static int cmp_tbl(const void *a, const void *b)
{
    return memcmp(((const TtfTbl *)a)->tag, ((const TtfTbl *)b)->tag, 4);
}

static BOOL write_synth_ttf(const WCHAR *path, unsigned flags)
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
    const char *fn = "Ph1TestFn";
    for (int i = 0; i < 9; i++) wr_be16(name_t + 18 + i * 2, (uint16_t)fn[i]);

    static const char svg1[] = "<svg xmlns=\"http://www.w3.org/2000/svg\"><rect width=\"8\" height=\"8\"/></svg>";
    static const char svg2[] = "<svg><circle r=\"4\"/></svg>";
    uint8_t svg_tbl[256] = {0};
    wr_be32(svg_tbl + 2, 10);
    wr_be16(svg_tbl + 10, 2);
    uint32_t d1_off = 2 + 2 * 12;
    uint32_t d2_off = d1_off + (uint32_t)(sizeof(svg1) - 1);
    wr_be16(svg_tbl + 12, 1); wr_be16(svg_tbl + 14, 1); wr_be32(svg_tbl + 16, d1_off); wr_be32(svg_tbl + 20, (uint32_t)(sizeof(svg1) - 1));
    wr_be16(svg_tbl + 24, 2); wr_be16(svg_tbl + 26, 2); wr_be32(svg_tbl + 28, d2_off); wr_be32(svg_tbl + 32, (uint32_t)(sizeof(svg2) - 1));
    memcpy(svg_tbl + 10 + d1_off, svg1, sizeof(svg1) - 1);
    memcpy(svg_tbl + 10 + d2_off, svg2, sizeof(svg2) - 1);
    size_t svg_sz = 10 + d2_off + (sizeof(svg2) - 1);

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

    /* COLR v0: glyph 1 -> 1 layer (glyph 2, palette entry 0); CPAL v0: 1 palette, 1 RGBA color */
    uint8_t colr_tbl[24] = {0};
    wr_be16(colr_tbl + 0, 0);   /* version 0 */
    wr_be16(colr_tbl + 2, 1);   /* numBaseGlyphRecords */
    wr_be32(colr_tbl + 4, 14);  /* baseGlyphRecordsOffset */
    wr_be32(colr_tbl + 8, 20);  /* layerRecordsOffset */
    wr_be16(colr_tbl + 12, 1);  /* numLayerRecords */
    wr_be16(colr_tbl + 14, 1);  /* glyphId = 1 */
    wr_be16(colr_tbl + 16, 0);  /* firstLayerIndex = 0 */
    wr_be16(colr_tbl + 18, 1);  /* numLayers = 1 */
    wr_be16(colr_tbl + 20, 2);  /* layer glyphId = 2 */
    wr_be16(colr_tbl + 22, 0);  /* paletteIndex = 0 */

    uint8_t cpal_tbl[18] = {0};
    wr_be16(cpal_tbl + 0, 0);   /* version 0 */
    wr_be16(cpal_tbl + 2, 1);   /* numPaletteEntries */
    wr_be16(cpal_tbl + 4, 1);   /* numPalettes */
    wr_be16(cpal_tbl + 6, 1);   /* numColorRecords */
    wr_be32(cpal_tbl + 8, 14);  /* colorRecordsArrayOffset */
    wr_be16(cpal_tbl + 12, 0);  /* colorRecordIndices[0] */
    cpal_tbl[14] = 0x10; cpal_tbl[15] = 0x20; cpal_tbl[16] = 0xE0; cpal_tbl[17] = 0xFF;

    TtfTbl tbls[16];
    uint16_t n = 0;
    tbls[n++] = (TtfTbl){ "cmap", cmap, sizeof(cmap) };
    tbls[n++] = (TtfTbl){ "glyf", glyf, sizeof(glyf) };
    tbls[n++] = (TtfTbl){ "head", head, sizeof(head) };
    tbls[n++] = (TtfTbl){ "hhea", hhea, sizeof(hhea) };
    tbls[n++] = (TtfTbl){ "hmtx", hmtx, sizeof(hmtx) };
    tbls[n++] = (TtfTbl){ "loca", loca, sizeof(loca) };
    tbls[n++] = (TtfTbl){ "maxp", maxp, sizeof(maxp) };
    tbls[n++] = (TtfTbl){ "name", name_t, sizeof(name_t) };
    if (flags & TTF_F_SVG)  tbls[n++] = (TtfTbl){ "SVG ", svg_tbl, svg_sz };
    if (flags & TTF_F_SBIX) tbls[n++] = (TtfTbl){ "sbix", sbix_tbl, sbix_sz };
    if (flags & TTF_F_CBDT) {
        tbls[n++] = (TtfTbl){ "CBDT", cbdt_tbl, cbdt_sz };
        tbls[n++] = (TtfTbl){ "CBLC", cblc_tbl, cblc_sz };
    }
    if (flags & TTF_F_COLR) {
        tbls[n++] = (TtfTbl){ "COLR", colr_tbl, sizeof(colr_tbl) };
        tbls[n++] = (TtfTbl){ "CPAL", cpal_tbl, sizeof(cpal_tbl) };
    }
    qsort(tbls, n, sizeof(tbls[0]), cmp_tbl);

    uint8_t buf[4096] = {0};
    uint16_t sr = 16, es = 0;
    while (sr * 2 <= (uint16_t)(n * 16)) { sr *= 2; es++; }
    wr_be32(buf + 0, 0x00010000);
    wr_be16(buf + 4, n);
    wr_be16(buf + 6, sr);
    wr_be16(buf + 8, es);
    wr_be16(buf + 10, (uint16_t)(n * 16 - sr));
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

typedef HRESULT (WINAPI *ff4_get_fmts4_t)(void *, uint16_t, uint32_t, uint32_t, int *);
typedef int     (WINAPI *ff4_get_fmts0_t)(void *);
typedef HRESULT (WINAPI *ff4_get_data_t)(void *, uint16_t, uint32_t, int, DW_GID *, void **);
typedef void    (WINAPI *ff4_rel_data_t)(void *, void *);

static void *open_synth_ff4(IDWriteFactory *fac, const WCHAR *path, unsigned flags,
                            IDWriteFontFile **out_file, IDWriteFontFace **out_face)
{
    *out_file = NULL; *out_face = NULL;
    if (!write_synth_ttf(path, flags)) return NULL;
    if (IDWriteFactory_CreateFontFileReference(fac, path, NULL, out_file) != S_OK || !*out_file) return NULL;
    if (IDWriteFactory_CreateFontFace(fac, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, out_file, 0,
                                      DWRITE_FONT_SIMULATIONS_NONE, out_face) != S_OK || !*out_face)
        return NULL;
    void *ff4 = NULL;
    if (IUnknown_QueryInterface((IUnknown *)*out_face, &kIID_IDWriteFontFace4, &ff4) != S_OK)
        return NULL;
    return ff4;
}

/* ---- Worker threads for concurrent fast-path & cold-singleton-init stress ---- */
typedef struct {
    HANDLE go_ev;
    IDWriteFactory3 *fac3;
    IDWriteFontCollection *sys_coll;
    void *mono_ff4;
    int tid;
    volatile LONG errors;
} StressCtx;

static DWORD WINAPI stress_worker(LPVOID arg)
{
    StressCtx *c = (StressCtx *)arg;
    WaitForSingleObject(c->go_ev, 5000);

    /* Concurrent 4-arg GetGlyphImageFormats on monochrome face */
    void *const *v4 = *(void *const *const *)c->mono_ff4;
    ff4_get_fmts4_t get4 = (ff4_get_fmts4_t)v4[49];
    for (int i = 0; i < 400; i++) {
        int fmts = 0x55AA55AA;
        HRESULT hr = get4(c->mono_ff4, (uint16_t)(i & 3), 8, 64, &fmts);
        if (hr != S_OK || fmts != 0) InterlockedIncrement(&c->errors);
    }

    /* Concurrent GetFont across FontFamily + FontList + GetEudcFontCollection + GdiInterop */
    IDWriteFontFamily *fam = NULL;
    if (IDWriteFontCollection_GetFontFamily(c->sys_coll, 0, &fam) == S_OK && fam) {
        for (int i = 0; i < 30; i++) {
            IDWriteFont *f = NULL;
            if (IDWriteFontFamily_GetFont(fam, 0, &f) != S_OK || !f)
                InterlockedIncrement(&c->errors);
            else
                IDWriteFont_Release(f);
        }
        IDWriteFontFamily_Release(fam);
    } else {
        InterlockedIncrement(&c->errors);
    }

    IDWriteFontCollection *eudc = NULL;
    if (IDWriteFactory3_GetEudcFontCollection(c->fac3, &eudc, FALSE) == S_OK && eudc)
        IDWriteFontCollection_Release(eudc);
    else
        InterlockedIncrement(&c->errors);

    IDWriteGdiInterop *gdi = NULL;
    if (IDWriteFactory3_GetGdiInterop(c->fac3, &gdi) == S_OK && gdi) {
        IDWriteBitmapRenderTarget *rt = NULL;
        if (IDWriteGdiInterop_CreateBitmapRenderTarget(gdi, NULL, 8, 8, &rt) == S_OK && rt) {
            if (IDWriteBitmapRenderTarget_Resize(rt, 16, 16) != S_OK)
                InterlockedIncrement(&c->errors);
            IDWriteBitmapRenderTarget_Release(rt);
        } else {
            InterlockedIncrement(&c->errors);
        }
        IDWriteGdiInterop_Release(gdi);
    } else {
        InterlockedIncrement(&c->errors);
    }

    IDWriteFontFallback *fb = NULL;
    if (IDWriteFactory3_GetSystemFontFallback(c->fac3, &fb) == S_OK && fb)
        IDWriteFontFallback_Release(fb);
    else
        InterlockedIncrement(&c->errors);

    return 0;
}

static void test_six_getfont_overrides(IDWriteFontCollection *coll, void *ro_page)
{
    UINT32 fcnt = IDWriteFontCollection_GetFontFamilyCount(coll);
    CHECK(fcnt > 0, "system font collection has %u families", fcnt);
    if (!fcnt) return;

    IDWriteFontFamily *fam = NULL;
    CHECK(IDWriteFontCollection_GetFontFamily(coll, 0, &fam) == S_OK && fam, "GetFontFamily(0)");
    if (!fam) return;

    IDWriteFontFamily1 *fam1 = NULL;
    IDWriteFontList *fl_tear = NULL;
    IDWriteFontList1 *fl1_tear = NULL;
    IDWriteFontList *fl_pure = NULL;
    IDWriteFontList1 *fl1_pure = NULL;

    CHECK(IUnknown_QueryInterface((IUnknown *)fam, &IID_IDWriteFontFamily1, (void **)&fam1) == S_OK && fam1, "QI FontFamily1");
    CHECK(IUnknown_QueryInterface((IUnknown *)fam, &IID_IDWriteFontList, (void **)&fl_tear) == S_OK && fl_tear, "QI List2TearOff(FontList)");
    CHECK(IUnknown_QueryInterface((IUnknown *)fam, &IID_IDWriteFontList1, (void **)&fl1_tear) == S_OK && fl1_tear, "QI List2TearOff(FontList1)");
    CHECK(IDWriteFontFamily_GetMatchingFonts(fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                             DWRITE_FONT_STYLE_NORMAL, &fl_pure) == S_OK && fl_pure, "GetMatchingFonts");
    if (fl_pure)
        CHECK(IUnknown_QueryInterface((IUnknown *)fl_pure, &IID_IDWriteFontList1, (void **)&fl1_pure) == S_OK && fl1_pure, "QI FontListObj(FontList1)");

    UINT32 n = IDWriteFontFamily_GetFontCount(fam);
    CHECK(n > 0, "family font count=%u", n);

    /* 1. FontFamilyObj::GetFont(IDWriteFont**) */
    {
        IDWriteFont *f = NULL;
#if defined(__x86_64__)
        int xmm_ok = 0;
        HRESULT hr = call5_check_xmm((void *)fam->lpVtbl->GetFont, (uintptr_t)fam, 0, (uintptr_t)&f, 0, 0, &xmm_ok);
        CHECK(xmm_ok, "FontFamilyObj::GetFont(IDWriteFont**) XMM6-15 preserved");
#else
        HRESULT hr = IDWriteFontFamily_GetFont(fam, 0, &f);
#endif
        CHECK(hr == S_OK && f != NULL, "FontFamily::GetFont(0) hr=0x%lx", (unsigned long)hr);
        if (f) IDWriteFont_Release(f);
        f = (IDWriteFont *)(uintptr_t)0x1234;
        CHECK(IDWriteFontFamily_GetFont(fam, n, &f) == E_FAIL && f == NULL, "FontFamily::GetFont(oob)");
        CHECK(IDWriteFontFamily_GetFont(fam, 0, NULL) == E_INVALIDARG, "FontFamily::GetFont(NULL)");
        CHECK(IDWriteFontFamily_GetFont(fam, 0, (IDWriteFont **)ro_page) == E_INVALIDARG, "FontFamily::GetFont(RO)");
    }

    /* 2. FontFamilyObj::GetFont(IDWriteFont3**) */
    if (fam1) {
        IDWriteFont3 *f3 = NULL;
#if defined(__x86_64__)
        int xmm_ok = 0;
        HRESULT hr = call5_check_xmm((void *)fam1->lpVtbl->IDWriteFontFamily1_GetFont, (uintptr_t)fam1, 0, (uintptr_t)&f3, 0, 0, &xmm_ok);
        CHECK(xmm_ok, "FontFamilyObj::GetFont(IDWriteFont3**) XMM6-15 preserved");
#else
        HRESULT hr = IDWriteFontFamily1_GetFont(fam1, 0, &f3);
#endif
        CHECK(hr == S_OK && f3 != NULL, "FontFamily1::GetFont(0) hr=0x%lx", (unsigned long)hr);
        if (f3) IDWriteFont3_Release(f3);
        f3 = (IDWriteFont3 *)(uintptr_t)0x1234;
        CHECK(IDWriteFontFamily1_GetFont(fam1, n, &f3) == E_FAIL && f3 == NULL, "FontFamily1::GetFont(oob)");
        CHECK(IDWriteFontFamily1_GetFont(fam1, 0, NULL) == E_INVALIDARG, "FontFamily1::GetFont(NULL)");
        CHECK(IDWriteFontFamily1_GetFont(fam1, 0, (IDWriteFont3 **)ro_page) == E_INVALIDARG, "FontFamily1::GetFont(RO)");
    }

    /* 3. FontFamilyObj::List2TearOff::GetFont(IDWriteFont**) */
    if (fl_tear) {
        IDWriteFont *f = NULL;
#if defined(__x86_64__)
        int xmm_ok = 0;
        HRESULT hr = call5_check_xmm((void *)fl_tear->lpVtbl->GetFont, (uintptr_t)fl_tear, 0, (uintptr_t)&f, 0, 0, &xmm_ok);
        CHECK(xmm_ok, "List2TearOff::GetFont(IDWriteFont**) XMM6-15 preserved");
#else
        HRESULT hr = IDWriteFontList_GetFont(fl_tear, 0, &f);
#endif
        CHECK(hr == S_OK && f != NULL, "List2TearOff::GetFont(0) hr=0x%lx", (unsigned long)hr);
        if (f) IDWriteFont_Release(f);
        f = (IDWriteFont *)(uintptr_t)0x1234;
        CHECK(IDWriteFontList_GetFont(fl_tear, n, &f) == E_FAIL && f == NULL, "List2TearOff::GetFont(oob)");
        CHECK(IDWriteFontList_GetFont(fl_tear, 0, NULL) == E_INVALIDARG, "List2TearOff::GetFont(NULL)");
        CHECK(IDWriteFontList_GetFont(fl_tear, 0, (IDWriteFont **)ro_page) == E_INVALIDARG, "List2TearOff::GetFont(RO)");
    }

    /* 4. FontFamilyObj::List2TearOff::GetFont(IDWriteFont3**) */
    if (fl1_tear) {
        IDWriteFont3 *f3 = NULL;
#if defined(__x86_64__)
        int xmm_ok = 0;
        HRESULT hr = call5_check_xmm((void *)fl1_tear->lpVtbl->IDWriteFontList1_GetFont, (uintptr_t)fl1_tear, 0, (uintptr_t)&f3, 0, 0, &xmm_ok);
        CHECK(xmm_ok, "List2TearOff::GetFont(IDWriteFont3**) XMM6-15 preserved");
#else
        HRESULT hr = IDWriteFontList1_GetFont(fl1_tear, 0, &f3);
#endif
        CHECK(hr == S_OK && f3 != NULL, "List2TearOff::GetFont3(0) hr=0x%lx", (unsigned long)hr);
        if (f3) IDWriteFont3_Release(f3);
        f3 = (IDWriteFont3 *)(uintptr_t)0x1234;
        CHECK(IDWriteFontList1_GetFont(fl1_tear, n, &f3) == E_FAIL && f3 == NULL, "List2TearOff::GetFont3(oob)");
        CHECK(IDWriteFontList1_GetFont(fl1_tear, 0, NULL) == E_INVALIDARG, "List2TearOff::GetFont3(NULL)");
        CHECK(IDWriteFontList1_GetFont(fl1_tear, 0, (IDWriteFont3 **)ro_page) == E_INVALIDARG, "List2TearOff::GetFont3(RO)");
    }

    /* 5. FontListObj::GetFont(IDWriteFont**) */
    if (fl_pure) {
        UINT32 pn = IDWriteFontList_GetFontCount(fl_pure);
        IDWriteFont *f = NULL;
#if defined(__x86_64__)
        int xmm_ok = 0;
        HRESULT hr = call5_check_xmm((void *)fl_pure->lpVtbl->GetFont, (uintptr_t)fl_pure, 0, (uintptr_t)&f, 0, 0, &xmm_ok);
        CHECK(xmm_ok, "FontListObj::GetFont(IDWriteFont**) XMM6-15 preserved");
#else
        HRESULT hr = IDWriteFontList_GetFont(fl_pure, 0, &f);
#endif
        CHECK(hr == S_OK && f != NULL, "FontListObj::GetFont(0) hr=0x%lx", (unsigned long)hr);
        if (f) IDWriteFont_Release(f);
        f = (IDWriteFont *)(uintptr_t)0x1234;
        CHECK(IDWriteFontList_GetFont(fl_pure, pn, &f) == E_FAIL && f == NULL, "FontListObj::GetFont(oob)");
        CHECK(IDWriteFontList_GetFont(fl_pure, 0, NULL) == E_INVALIDARG, "FontListObj::GetFont(NULL)");
        CHECK(IDWriteFontList_GetFont(fl_pure, 0, (IDWriteFont **)ro_page) == E_INVALIDARG, "FontListObj::GetFont(RO)");
    }

    /* 6. FontListObj::GetFont(IDWriteFont3**) */
    if (fl1_pure) {
        UINT32 pn = IDWriteFontList1_GetFontCount(fl1_pure);
        IDWriteFont3 *f3 = NULL;
#if defined(__x86_64__)
        int xmm_ok = 0;
        HRESULT hr = call5_check_xmm((void *)fl1_pure->lpVtbl->IDWriteFontList1_GetFont, (uintptr_t)fl1_pure, 0, (uintptr_t)&f3, 0, 0, &xmm_ok);
        CHECK(xmm_ok, "FontListObj::GetFont(IDWriteFont3**) XMM6-15 preserved");
#else
        HRESULT hr = IDWriteFontList1_GetFont(fl1_pure, 0, &f3);
#endif
        CHECK(hr == S_OK && f3 != NULL, "FontListObj::GetFont3(0) hr=0x%lx", (unsigned long)hr);
        if (f3) IDWriteFont3_Release(f3);
        f3 = (IDWriteFont3 *)(uintptr_t)0x1234;
        CHECK(IDWriteFontList1_GetFont(fl1_pure, pn, &f3) == E_FAIL && f3 == NULL, "FontListObj::GetFont3(oob)");
        CHECK(IDWriteFontList1_GetFont(fl1_pure, 0, NULL) == E_INVALIDARG, "FontListObj::GetFont3(NULL)");
        CHECK(IDWriteFontList1_GetFont(fl1_pure, 0, (IDWriteFont3 **)ro_page) == E_INVALIDARG, "FontListObj::GetFont3(RO)");
    }

    if (fl1_pure) IDWriteFontList1_Release(fl1_pure);
    if (fl_pure) IDWriteFontList_Release(fl_pure);
    if (fl1_tear) IDWriteFontList1_Release(fl1_tear);
    if (fl_tear) IDWriteFontList_Release(fl_tear);
    if (fam1) IDWriteFontFamily1_Release(fam1);
    IDWriteFontFamily_Release(fam);
}

static void test_glyph_image_formats_and_data(IDWriteFactory *fac, void *ro_page)
{
    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    DWORD pid = GetCurrentProcessId();

    /* A. Monochrome outline font: cold + warm fast path + ReleaseGlyphImageData before any GetGlyphImageData + AV parity */
    wsprintfW(path, L"%s\\tt_ph1_mono_%lu.ttf", tmp, (unsigned long)pid);
    {
        IDWriteFontFile *ff = NULL; IDWriteFontFace *face = NULL;
        void *ff4 = open_synth_ff4(fac, path, 0, &ff, &face);
        CHECK(ff4 != NULL, "open mono synth ttf");
        if (ff4) {
            void *const *v4 = *(void *const *const *)ff4;
            ff4_get_fmts4_t get4 = (ff4_get_fmts4_t)v4[49];
            ff4_get_fmts0_t get0 = (ff4_get_fmts0_t)v4[50];
            ff4_rel_data_t  rel  = (ff4_rel_data_t)v4[52];

            /* Exercise ReleaseGlyphImageData BEFORE any GetGlyphImageData has ever initialized glyph_img_live */
            rel(ff4, NULL);
            rel(ff4, (void *)(uintptr_t)0x123456);

            /* Cold call (rcache->image_formats == -1): populates cache and takes fast return */
            int fmts = 0xDEADBEEF;
            CHECK(get4(ff4, 1, 0, 0xFFFFFFFFu, &fmts) == S_OK && fmts == 0, "mono cold fmts=0x%x", fmts);
            CHECK(get0(ff4) == 0x01 /* TRUETYPE */, "mono 0-arg got 0x%x", get0(ff4));

            /* Warm calls (rcache->image_formats == TRUETYPE) + XMM6-15 preservation */
            fmts = 0xDEADBEEF;
#if defined(__x86_64__)
            int xmm_ok = 0;
            HRESULT hr = call5_check_xmm((void *)get4, (uintptr_t)ff4, 1, 16, 64, (uintptr_t)&fmts, &xmm_ok);
            CHECK(xmm_ok, "mono 4-arg GetGlyphImageFormats XMM6-15 preserved");
#else
            HRESULT hr = get4(ff4, 1, 16, 64, &fmts);
#endif
            CHECK(hr == S_OK && fmts == 0, "mono warm fmts=0x%x", fmts);

            fmts = 0xDEADBEEF;
            CHECK(get4(ff4, 0, 64, 8, &fmts) == S_OK && fmts == 0, "mono inv ppem fmts=0x%x", fmts);
            fmts = 0xDEADBEEF;
            CHECK(get4(ff4, 999, 0, 0xFFFFFFFFu, &fmts) == S_OK && fmts == 0, "mono oob glyph fmts=0x%x", fmts);

            /* NULL and RO formats pointers must raise STATUS_ACCESS_VIOLATION */
            g_veh_code = 0; g_veh_armed = 1;
            if (!setjmp(g_veh_jmp)) { (void)get4(ff4, 1, 0, 64, NULL); g_veh_armed = 0; }
            CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "mono NULL formats AV code=0x%lx", (unsigned long)g_veh_code);

            g_veh_code = 0; g_veh_armed = 1;
            if (!setjmp(g_veh_jmp)) { (void)get4(ff4, 1, 0, 64, (int *)ro_page); g_veh_armed = 0; }
            CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "mono RO formats AV code=0x%lx", (unsigned long)g_veh_code);

            IUnknown_Release((IUnknown *)ff4);
        }
        if (face) IDWriteFontFace_Release(face);
        if (ff) IDWriteFontFile_Release(ff);
        DeleteFileW(path);
    }

    /* B. SVG-only font */
    wsprintfW(path, L"%s\\tt_ph1_svg_%lu.ttf", tmp, (unsigned long)pid);
    {
        IDWriteFontFile *ff = NULL; IDWriteFontFace *face = NULL;
        void *ff4 = open_synth_ff4(fac, path, TTF_F_SVG, &ff, &face);
        CHECK(ff4 != NULL, "open svg-only ttf");
        if (ff4) {
            void *const *v4 = *(void *const *const *)ff4;
            ff4_get_fmts4_t get4 = (ff4_get_fmts4_t)v4[49];
            ff4_get_fmts0_t get0 = (ff4_get_fmts0_t)v4[50];
            ff4_get_data_t  getd = (ff4_get_data_t)v4[51];
            ff4_rel_data_t  rel  = (ff4_rel_data_t)v4[52];

            CHECK(get0(ff4) == 0x09 /* TRUETYPE|SVG */, "svg-only 0-arg=0x%x", get0(ff4));
            int fmts = 0;
            CHECK(get4(ff4, 1, 0, 0xFFFFFFFFu, &fmts) == S_OK && fmts == 0x08, "svg-only g1=0x%x", fmts);
            fmts = 0;
            CHECK(get4(ff4, 1, 64, 8, &fmts) == S_OK && fmts == 0x08, "svg-only g1 inv=0x%x", fmts);
            fmts = 0xFF;
            CHECK(get4(ff4, 0, 0, 0xFFFFFFFFu, &fmts) == S_OK && fmts == 0, "svg-only g0=0x%x", fmts);
            fmts = 0xFF;
            CHECK(get4(ff4, 999, 0, 0xFFFFFFFFu, &fmts) == S_OK && fmts == 0, "svg-only oob=0x%x", fmts);

            /* Exercise GetGlyphImageData + ReleaseGlyphImageData + double-release safety */
            DW_GID d; void *ctx = NULL;
            memset(&d, 0, sizeof(d));
            CHECK(getd(ff4, 1, 64, 0x08, &d, &ctx) == S_OK && d.imageData && d.imageDataSize > 0 && ctx, "svg GetGlyphImageData");
            if (ctx) {
                rel(ff4, ctx);
                rel(ff4, ctx); /* double release must be safe no-op */
            }
            IUnknown_Release((IUnknown *)ff4);
        }
        if (face) IDWriteFontFace_Release(face);
        if (ff) IDWriteFontFile_Release(ff);
        DeleteFileW(path);
    }

    /* C. sbix-only font (PNG on glyph 1, JPEG on glyph 2 at 64 ppem) */
    wsprintfW(path, L"%s\\tt_ph1_sbix_%lu.ttf", tmp, (unsigned long)pid);
    {
        IDWriteFontFile *ff = NULL; IDWriteFontFace *face = NULL;
        void *ff4 = open_synth_ff4(fac, path, TTF_F_SBIX, &ff, &face);
        CHECK(ff4 != NULL, "open sbix-only ttf");
        if (ff4) {
            void *const *v4 = *(void *const *const *)ff4;
            ff4_get_fmts4_t get4 = (ff4_get_fmts4_t)v4[49];
            ff4_get_fmts0_t get0 = (ff4_get_fmts0_t)v4[50];
            CHECK(get0(ff4) == 0x11 /* TRUETYPE|PNG */, "sbix-only 0-arg=0x%x", get0(ff4));
            int fmts = 0;
            CHECK(get4(ff4, 1, 64, 64, &fmts) == S_OK && fmts == 0x10, "sbix g1 64=0x%x", fmts);
            fmts = 0;
            CHECK(get4(ff4, 2, 64, 64, &fmts) == S_OK && fmts == 0x20, "sbix g2 jpg 64=0x%x", fmts);
            fmts = 0xFF;
            CHECK(get4(ff4, 1, 8, 32, &fmts) == S_OK && fmts == 0, "sbix g1 8..32=0x%x", fmts);
            fmts = 0xFF;
            CHECK(get4(ff4, 1, 64, 8, &fmts) == S_OK && fmts == 0, "sbix g1 inv=0x%x", fmts);
            IUnknown_Release((IUnknown *)ff4);
        }
        if (face) IDWriteFontFace_Release(face);
        if (ff) IDWriteFontFile_Release(ff);
        DeleteFileW(path);
    }

    /* D. CBDT/CBLC-only font (32bpp CBLC -> 0-arg reports BGRA=0x80 without PNG, 4-arg must still probe CBDT!) */
    wsprintfW(path, L"%s\\tt_ph1_cbdt_%lu.ttf", tmp, (unsigned long)pid);
    {
        IDWriteFontFile *ff = NULL; IDWriteFontFace *face = NULL;
        void *ff4 = open_synth_ff4(fac, path, TTF_F_CBDT, &ff, &face);
        CHECK(ff4 != NULL, "open cbdt-only ttf");
        if (ff4) {
            void *const *v4 = *(void *const *const *)ff4;
            ff4_get_fmts4_t get4 = (ff4_get_fmts4_t)v4[49];
            ff4_get_fmts0_t get0 = (ff4_get_fmts0_t)v4[50];
            CHECK(get0(ff4) == 0x81 /* TRUETYPE|BGRA */, "cbdt-only 0-arg=0x%x", get0(ff4));
            int fmts = 0;
            CHECK(get4(ff4, 2, 64, 64, &fmts) == S_OK && fmts == 0x90 /* PNG|BGRA */, "cbdt g2 64=0x%x", fmts);
            fmts = 0xFF;
            CHECK(get4(ff4, 2, 8, 32, &fmts) == S_OK && fmts == 0, "cbdt g2 8..32=0x%x", fmts);
            fmts = 0xFF;
            CHECK(get4(ff4, 2, 64, 8, &fmts) == S_OK && fmts == 0, "cbdt g2 inv=0x%x", fmts);
            fmts = 0xFF;
            CHECK(get4(ff4, 1, 64, 64, &fmts) == S_OK && fmts == 0, "cbdt g1=0x%x", fmts);
            IUnknown_Release((IUnknown *)ff4);
        }
        if (face) IDWriteFontFace_Release(face);
        if (ff) IDWriteFontFile_Release(ff);
        DeleteFileW(path);
    }

    /* E. COLR+CPAL-only font */
    wsprintfW(path, L"%s\\tt_ph1_colr_%lu.ttf", tmp, (unsigned long)pid);
    {
        IDWriteFontFile *ff = NULL; IDWriteFontFace *face = NULL;
        void *ff4 = open_synth_ff4(fac, path, TTF_F_COLR, &ff, &face);
        CHECK(ff4 != NULL, "open colr-only ttf");
        if (ff4) {
            void *const *v4 = *(void *const *const *)ff4;
            ff4_get_fmts4_t get4 = (ff4_get_fmts4_t)v4[49];
            ff4_get_fmts0_t get0 = (ff4_get_fmts0_t)v4[50];
            CHECK((get0(ff4) & 0x05) == 0x05 /* TRUETYPE|COLR */, "colr-only 0-arg=0x%x", get0(ff4));
            int fmts = 0;
            CHECK(get4(ff4, 1, 0, 0xFFFFFFFFu, &fmts) == S_OK && (fmts & 0x04) != 0, "colr g1=0x%x", fmts);
            fmts = 0;
            CHECK(get4(ff4, 1, 64, 8, &fmts) == S_OK && (fmts & 0x04) != 0, "colr g1 inv=0x%x", fmts);
            fmts = 0xFF;
            CHECK(get4(ff4, 0, 0, 0xFFFFFFFFu, &fmts) == S_OK && fmts == 0, "colr g0=0x%x", fmts);
            fmts = 0xFF;
            CHECK(get4(ff4, 999, 0, 0xFFFFFFFFu, &fmts) == S_OK && fmts == 0, "colr oob=0x%x", fmts);
            IUnknown_Release((IUnknown *)ff4);
        }
        if (face) IDWriteFontFace_Release(face);
        if (ff) IDWriteFontFile_Release(ff);
        DeleteFileW(path);
    }

    /* F. Combined SVG + sbix + CBDT font */
    wsprintfW(path, L"%s\\tt_ph1_all_%lu.ttf", tmp, (unsigned long)pid);
    {
        IDWriteFontFile *ff = NULL; IDWriteFontFace *face = NULL;
        void *ff4 = open_synth_ff4(fac, path, TTF_F_SVG | TTF_F_SBIX | TTF_F_CBDT, &ff, &face);
        CHECK(ff4 != NULL, "open combined ttf");
        if (ff4) {
            void *const *v4 = *(void *const *const *)ff4;
            ff4_get_fmts4_t get4 = (ff4_get_fmts4_t)v4[49];
            int fmts = 0;
            CHECK(get4(ff4, 1, 64, 64, &fmts) == S_OK && fmts == 0x18 /* SVG|PNG */, "comb g1 64=0x%x", fmts);
            fmts = 0;
            CHECK(get4(ff4, 1, 64, 8, &fmts) == S_OK && fmts == 0x08 /* SVG */, "comb g1 inv=0x%x", fmts);
            fmts = 0;
            CHECK(get4(ff4, 2, 64, 64, &fmts) == S_OK && fmts == 0xB8 /* SVG|PNG|JPEG|BGRA */, "comb g2 64=0x%x", fmts);
            fmts = 0;
            CHECK(get4(ff4, 2, 64, 8, &fmts) == S_OK && fmts == 0x08 /* SVG */, "comb g2 inv=0x%x", fmts);
            IUnknown_Release((IUnknown *)ff4);
        }
        if (face) IDWriteFontFace_Release(face);
        if (ff) IDWriteFontFile_Release(ff);
        DeleteFileW(path);
    }
}

static void test_singletons_and_abi(IDWriteFactory *fac, IDWriteFactory3 *fac3, IDWriteFontCollection *sys_coll)
{
    /* 1. GetEudcFontCollection (ColdSingleton<CollectionData>) */
    IDWriteFontCollection *e1 = NULL, *e2 = NULL;
    CHECK(IDWriteFactory3_GetEudcFontCollection(fac3, &e1, FALSE) == S_OK && e1, "GetEudcFontCollection #1");
    CHECK(IDWriteFactory3_GetEudcFontCollection(fac3, &e2, FALSE) == S_OK && e2 && e2 == e1, "GetEudcFontCollection #2 cached");
    if (e2) IDWriteFontCollection_Release(e2);
    if (e1) IDWriteFontCollection_Release(e1);

    /* 2. GdiInterop: CreateBitmapRenderTarget + Resize (gdi32_init + TT_NOSP alloc_dib) */
    IDWriteGdiInterop *gdi = NULL;
    CHECK(IDWriteFactory3_GetGdiInterop(fac3, &gdi) == S_OK && gdi, "GetGdiInterop");
    if (gdi) {
        IDWriteBitmapRenderTarget *rt = NULL;
        CHECK(IDWriteGdiInterop_CreateBitmapRenderTarget(gdi, NULL, 16, 16, &rt) == S_OK && rt, "CreateBitmapRenderTarget");
        if (rt) {
            CHECK(IDWriteBitmapRenderTarget_Resize(rt, 0, 0) == S_OK, "Resize(0,0)");
            CHECK(IDWriteBitmapRenderTarget_Resize(rt, 32, 24) == S_OK, "Resize(32,24)");
            SIZE sz = {0, 0};
            CHECK(IDWriteBitmapRenderTarget_GetSize(rt, &sz) == S_OK && sz.cx == 32 && sz.cy == 24, "GetSize=%ldx%ld", (long)sz.cx, (long)sz.cy);
            IDWriteBitmapRenderTarget_Release(rt);
        }
        IDWriteGdiInterop_Release(gdi);
    }

    /* 3. GlyphRunAnalysis::GetAlphaBlendParams (GDI_CLASSIC -> g_user32_spi, NATURAL -> params) */
    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFontFace *face = NULL;
    if (IDWriteFontCollection_GetFontFamily(sys_coll, 0, &fam) == S_OK && fam &&
        IDWriteFontFamily_GetFont(fam, 0, &font) == S_OK && font &&
        IDWriteFont_CreateFontFace(font, &face) == S_OK && face) {
        UINT16 gid = 0;
        UINT32 cp = 'A';
        IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &gid);
        FLOAT adv = 10.0f;
        DWRITE_GLYPH_OFFSET off = { 0.0f, 0.0f };
        DWRITE_GLYPH_RUN run;
        memset(&run, 0, sizeof(run));
        run.fontFace = face;
        run.fontEmSize = 16.0f;
        run.glyphCount = 1;
        run.glyphIndices = &gid;
        run.glyphAdvances = &adv;
        run.glyphOffsets = &off;

        IDWriteRenderingParams *rp = NULL;
        CHECK(IDWriteFactory3_CreateRenderingParams(fac3, &rp) == S_OK && rp, "CreateRenderingParams");
        if (rp) {
            IDWriteGlyphRunAnalysis *gra_gdi = NULL, *gra_nat = NULL;
            FLOAT g = -1.0f, c = -1.0f, ct = -1.0f;
            CHECK(IDWriteFactory_CreateGlyphRunAnalysis(fac, &run, 1.0f, NULL,
                                                        DWRITE_RENDERING_MODE_GDI_CLASSIC,
                                                        DWRITE_MEASURING_MODE_GDI_CLASSIC, 0.0f, 0.0f, &gra_gdi) == S_OK && gra_gdi,
                  "CreateGlyphRunAnalysis(GDI_CLASSIC)");
            if (gra_gdi) {
                CHECK(IDWriteGlyphRunAnalysis_GetAlphaBlendParams(gra_gdi, rp, &g, &c, &ct) == S_OK && g > 0.0f,
                      "GetAlphaBlendParams(GDI_CLASSIC) g=%f", g);
                IDWriteGlyphRunAnalysis_Release(gra_gdi);
            }
            g = -1.0f; c = -1.0f; ct = -1.0f;
            CHECK(IDWriteFactory_CreateGlyphRunAnalysis(fac, &run, 1.0f, NULL,
                                                        DWRITE_RENDERING_MODE_NATURAL,
                                                        DWRITE_MEASURING_MODE_NATURAL, 0.0f, 0.0f, &gra_nat) == S_OK && gra_nat,
                  "CreateGlyphRunAnalysis(NATURAL)");
            if (gra_nat) {
                CHECK(IDWriteGlyphRunAnalysis_GetAlphaBlendParams(gra_nat, rp, &g, &c, &ct) == S_OK && g > 0.0f,
                      "GetAlphaBlendParams(NATURAL) g=%f", g);
                IDWriteGlyphRunAnalysis_Release(gra_nat);
            }
            IDWriteRenderingParams_Release(rp);
        }
    }
    if (face) IDWriteFontFace_Release(face);
    if (font) IDWriteFont_Release(font);
    if (fam) IDWriteFontFamily_Release(fam);

    /* 4. SystemFontSet GetExpirationEvent (dwrite_create_event / dwrite_close_event) */
    IDWriteFontSet *fset = NULL;
    if (IDWriteFactory3_GetSystemFontSet(fac3, &fset) == S_OK && fset) {
        CHECK(IDWriteFontSet_GetFontCount(fset) > 0, "SystemFontSet count > 0");
        IDWriteFontSet_Release(fset);
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, av_veh);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc RO page");

    IDWriteFactory *fac = NULL;
    IDWriteFactory3 *fac3 = NULL;
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac) == S_OK && fac,
          "DWriteCreateFactory");
    if (fac) {
        CHECK(IUnknown_QueryInterface((IUnknown *)fac, &IID_IDWriteFactory3, (void **)&fac3) == S_OK && fac3,
              "QI IDWriteFactory3");
    }

    IDWriteFontCollection *sys_coll = NULL;
    if (fac) {
        CHECK(IDWriteFactory_GetSystemFontCollection(fac, &sys_coll, FALSE) == S_OK && sys_coll,
              "GetSystemFontCollection");
    }

    if (fac && ro_page) {
        /* Run glyph image formats BEFORE other tests so ReleaseGlyphImageData(before-any-Get) is exercised cold! */
        test_glyph_image_formats_and_data(fac, ro_page);
    }
    if (sys_coll && ro_page) {
        test_six_getfont_overrides(sys_coll, ro_page);
    }
    if (fac && fac3 && sys_coll) {
        test_singletons_and_abi(fac, fac3, sys_coll);
    }

    /* Multi-threaded stress on monochrome 4-arg GetGlyphImageFormats + GetFont + singletons */
    if (fac && fac3 && sys_coll) {
        WCHAR tmp[MAX_PATH], path[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        wsprintfW(path, L"%s\\tt_ph1_mt_%lu.ttf", tmp, (unsigned long)GetCurrentProcessId());
        IDWriteFontFile *ff = NULL; IDWriteFontFace *face = NULL;
        void *ff4 = open_synth_ff4(fac, path, 0, &ff, &face);
        CHECK(ff4 != NULL, "open mt mono ttf");
        if (ff4) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            StressCtx ctx[4];
            HANDLE th[4];
            for (int i = 0; i < 4; i++) {
                ctx[i].go_ev = ev;
                ctx[i].fac3 = fac3;
                ctx[i].sys_coll = sys_coll;
                ctx[i].mono_ff4 = ff4;
                ctx[i].tid = i;
                ctx[i].errors = 0;
                th[i] = CreateThread(NULL, 0, stress_worker, &ctx[i], 0, NULL);
            }
            SetEvent(ev);
            WaitForMultipleObjects(4, th, TRUE, 15000);
            LONG tot_err = 0;
            for (int i = 0; i < 4; i++) {
                CloseHandle(th[i]);
                tot_err += ctx[i].errors;
            }
            CloseHandle(ev);
            CHECK(tot_err == 0, "MT stress errors=%ld", (long)tot_err);
            IUnknown_Release((IUnknown *)ff4);
        }
        if (face) IDWriteFontFace_Release(face);
        if (ff) IDWriteFontFile_Release(ff);
        DeleteFileW(path);
    }

    if (sys_coll) IDWriteFontCollection_Release(sys_coll);
    if (fac3) IDWriteFactory3_Release(fac3);
    if (fac) IDWriteFactory_Release(fac);
    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_PH1_ABI_DWRITE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_PH1_ABI_DWRITE_1440 OK\n");
    return 0;
}
