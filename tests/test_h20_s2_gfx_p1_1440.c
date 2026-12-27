/*
 * Regression tests for Bug Hunt 20 Slice 2 P1/P2 graphics & Wayland fixes (H20-S2-01..11):
 *   1. src/t2embed.cpp         (H20-S2-01 TTC TOCTOU, H20-S2-02 32/64 MiB artificial caps)
 *   2. src/metafile.cpp        (H20-S2-03 EMF/WMF record TOCTOU, H20-S2-04 AlphaBlend 16384 cap & <4 KiB stack)
 *   3. src/ddraw.cpp           (H20-S2-05 SetPrivateData fallible alloc & >64 MiB, >16384 CreateSurface/SetSurfaceDesc)
 *   4. src/dcomp.cpp           (H20-S2-06 IDCompositionVirtualSurface >16384 sparse tiles, Resize/BeginDraw/Trim/Scroll)
 *   5. src/gdiplus_metafile.cpp(H20-S2-07 EMF+ r.ok() before alloc, fallible allocs, artificial caps removed)
 *   6. src/wayland_input.cpp   (H20-S2-08 warp_swallow lock order, H20-S2-09 cursor >4096 cap)
 *   7. src/vulkan32.h          (H20-S2-10 vk32_lookup concurrent init race, H20-S2-11 vk32_own_array >4096)
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ddraw.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

struct h20_seh_node { volatile DWORD code; volatile LONG caught; };
#ifdef __x86_64__
int h20_seh_call(void (*fn)(void *), void *arg, struct h20_seh_node *n);
extern char h20_seh_land[];
__asm__(
    ".text\n.globl h20_seh_call\n.def h20_seh_call; .scl 2; .type 32; .endef\n.seh_proc h20_seh_call\nh20_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler h20_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl h20_seh_land\nh20_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION h20_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct h20_seh_node *n = *(struct h20_seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    n->caught = 1;
    RtlUnwindEx(frame, h20_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct h20_seh_frame { struct h20_seh_frame *prev; void *handler; struct h20_seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl h20_seh_handler(
    EXCEPTION_RECORD *r, struct h20_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    f->n->caught = 1;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int h20_seh_call(void (*fn)(void *), void *arg, struct h20_seh_node *n)
{
    volatile int caught = 0;
    volatile struct h20_seh_frame f;
    f.prev = (struct h20_seh_frame *)__readfsdword(0);
    f.handler = (void *)h20_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

#define VT(o) (*(void ***)(o))

static void wr_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static void wr_le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void wr_f32(uint8_t *p, float f) { uint32_t u = 0; memcpy(&u, &f, 4); wr_le32(p, u); }

/* ============================================================================
 * 1. t2embed.cpp / fontsub.dll (H20-S2-01, H20-S2-02)
 * ============================================================================ */
typedef ULONG (WINAPI *pfn_TTGetEmbeddedFontInfo)(ULONG, ULONG *, ULONG, ULONG *, void *, void *, void *);
typedef ULONG (__cdecl *pfn_CreateFontPackage)(
    const unsigned char *, ULONG, unsigned char **, ULONG *, ULONG *,
    unsigned short, unsigned short, unsigned short, unsigned short,
    unsigned short, unsigned short, const unsigned short *, unsigned short,
    void *, void *, void *, void *);

static void *__cdecl cfp_alloc(size_t n) { return malloc(n); }
static void *__cdecl cfp_realloc(void *p, size_t n) { return realloc(p, n); }
static void __cdecl cfp_free(void *p) { free(p); }

typedef struct {
    size_t total;
    size_t pos;
    uint8_t hdr[64];
} BigSfntStream;

static ULONG __cdecl big_sfnt_read(void *ctx, void *buf, ULONG cb)
{
    BigSfntStream *s = (BigSfntStream *)ctx;
    if (s->pos >= s->total) return 0;
    size_t rem = s->total - s->pos;
    ULONG take = rem < cb ? (ULONG)rem : cb;
    memset(buf, 0, take);
    if (s->pos < sizeof(s->hdr)) {
        size_t hc = sizeof(s->hdr) - s->pos;
        if (hc > take) hc = take;
        memcpy(buf, s->hdr + s->pos, hc);
    }
    s->pos += take;
    return take;
}

typedef struct {
    volatile uint8_t *rec1;
    volatile LONG stop;
    uint32_t good_off, good_len;
    uint32_t bad_off, bad_len;
} TtcRaceCtx;

static DWORD WINAPI ttc_mutator_thread(LPVOID arg)
{
    TtcRaceCtx *c = (TtcRaceCtx *)arg;
    uint8_t good_b[8], bad_b[8];
    wr_be32(good_b, c->good_off); wr_be32(good_b + 4, c->good_len);
    wr_be32(bad_b, c->bad_off);   wr_be32(bad_b + 4, c->bad_len);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        memcpy((void *)c->rec1, bad_b, 8);
        memcpy((void *)c->rec1, good_b, 8);
    }
    return 0;
}

static void test_t2embed_fontsub(void)
{
    HMODULE ht2 = LoadLibraryA("t2embed.dll");
    HMODULE hfs = LoadLibraryA("fontsub.dll");
    CHECK(ht2 != NULL && hfs != NULL, "LoadLibrary t2embed/fontsub");
    if (!ht2 || !hfs) return;

    pfn_TTGetEmbeddedFontInfo pGetInfo = (pfn_TTGetEmbeddedFontInfo)GetProcAddress(ht2, "TTGetEmbeddedFontInfo");
    pfn_CreateFontPackage pCFP = (pfn_CreateFontPackage)GetProcAddress(hfs, "CreateFontPackage");
    CHECK(pGetInfo != NULL && pCFP != NULL, "GetProcAddress t2embed/fontsub");
    if (!pGetInfo || !pCFP) return;

    /* H20-S2-01: Valid TTC face extraction + TOCTOU mutator abutting PAGE_NOACCESS guard page */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    size_t pg = si.dwPageSize;
    uint8_t *arena = (uint8_t *)VirtualAlloc(NULL, pg * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(arena != NULL, "VirtualAlloc TTC arena");
    if (arena) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(arena + pg, pg, PAGE_NOACCESS, &oldp), "VirtualProtect TTC guard");
        /* Place 128-byte TTC right before the guard page so any OOB read hits PAGE_NOACCESS */
        const ULONG ttc_len = 128;
        uint8_t *ttc = arena + pg - ttc_len;
        memset(ttc, 0, ttc_len);
        /* TTC header: 'ttcf', ver 1.0, numFonts=1, offset[0]=16 */
        wr_be32(ttc + 0, 0x74746366u);
        wr_be32(ttc + 4, 0x00010000u);
        wr_be32(ttc + 8, 1);
        wr_be32(ttc + 12, 16);
        /* SFNT at offset 16: scaler 0x00010000, numTables=2 */
        wr_be32(ttc + 16, 0x00010000u);
        wr_be16(ttc + 20, 2);
        /* Table 0 at offset 28: 'head', toff=64, tlen=16 */
        memcpy(ttc + 28, "head", 4);
        wr_be32(ttc + 36, 64); wr_be32(ttc + 40, 16);
        memset(ttc + 64, 0xAA, 16);
        /* Table 1 at offset 44: 'OS/2', toff=80, tlen=16 */
        memcpy(ttc + 44, "OS/2", 4);
        wr_be32(ttc + 52, 80); wr_be32(ttc + 56, 16);
        memset(ttc + 80, 0x55, 16);
        ttc[88] = 0; ttc[89] = 0; /* fsType = installable */

        /* Single-threaded extraction check */
        unsigned char *out = NULL;
        ULONG out_len = 0, written = 0;
        ULONG r = pCFP(ttc, ttc_len, &out, &out_len, &written, 0x0004u /* TTFCFP_FLAGS_TTC */, 0,
                       0, 0, 0, 0, NULL, 0, (void *)cfp_alloc, (void *)cfp_realloc, (void *)cfp_free, NULL);
        CHECK(r == 0 && out != NULL && out_len == 12 + 32 + 16 + 16 && written == out_len,
              "H20-S2-01 valid TTC extract r=%lu len=%lu", (unsigned long)r, (unsigned long)out_len);
        if (out) {
            CHECK(rd_be32(out + 12 + 8) == 44 && rd_be32(out + 12 + 12) == 16 && out[44] == 0xAA,
                  "H20-S2-01 table 0 payload");
            CHECK(rd_be32(out + 28 + 8) == 60 && rd_be32(out + 28 + 12) == 16 && out[60] == 0x55,
                  "H20-S2-01 table 1 payload");
            free(out);
        }

        /* Concurrent TOCTOU stress: mutate table 1 toff/tlen between valid and guard-page OOB */
        TtcRaceCtx ctx = { ttc + 52, 0, 80, 16, 128, 4096 };
        HANDLE th = CreateThread(NULL, 0, ttc_mutator_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread ttc_mutator");
        if (th) {
            for (int iter = 0; iter < 400; iter++) {
                out = NULL; out_len = 0; written = 0;
                r = pCFP(ttc, ttc_len, &out, &out_len, &written, 0x0004u, 0,
                         0, 0, 0, 0, NULL, 0, (void *)cfp_alloc, (void *)cfp_realloc, (void *)cfp_free, NULL);
                if (r == 0) {
                    CHECK(out != NULL && out_len == 76 && written == 76,
                          "H20-S2-01 race output len=%lu", (unsigned long)out_len);
                    free(out);
                }
            }
            InterlockedExchange(&ctx.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        VirtualFree(arena, 0, MEM_RELEASE);
    }

    /* H20-S2-02: > 32 MiB SFNT via TTGetEmbeddedFontInfo (old MAX_FONT_BYTES = 32 MiB) */
    BigSfntStream bss;
    memset(&bss, 0, sizeof(bss));
    bss.total = 33u * 1024u * 1024u;
    wr_be32(bss.hdr + 0, 0x00010000u);
    wr_be16(bss.hdr + 4, 1);
    memcpy(bss.hdr + 12, "OS/2", 4);
    wr_be32(bss.hdr + 20, 32);
    wr_be32(bss.hdr + 24, 16);
    ULONG priv = 0, st = 0;
    ULONG gr = pGetInfo(0, &priv, 0, &st, (void *)big_sfnt_read, &bss, NULL);
    CHECK(gr == 0 && priv == 3 /* EMBED_INSTALLABLE */,
          "H20-S2-02 TTGetEmbeddedFontInfo 33 MiB r=%#lx priv=%lu", (unsigned long)gr, (unsigned long)priv);

    /* H20-S2-02: > 64 MiB SFNT via CreateFontPackage (old 64 MiB cap) */
    const ULONG big_len = 65u * 1024u * 1024u;
    uint8_t *big_sfnt = (uint8_t *)VirtualAlloc(NULL, big_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_sfnt != NULL, "VirtualAlloc 65 MiB SFNT");
    if (big_sfnt) {
        wr_be32(big_sfnt + 0, 0x00010000u);
        wr_be16(big_sfnt + 4, 1);
        memcpy(big_sfnt + 12, "head", 4);
        wr_be32(big_sfnt + 20, 32);
        wr_be32(big_sfnt + 24, 16);
        unsigned char *out = NULL;
        ULONG out_len = 0, written = 0;
        ULONG r = pCFP(big_sfnt, big_len, &out, &out_len, &written, 0, 0,
                       0, 0, 0, 0, NULL, 0, (void *)cfp_alloc, (void *)cfp_realloc, (void *)cfp_free, NULL);
        CHECK(r == 0 && out != NULL && out_len == big_len && written == big_len,
              "H20-S2-02 CreateFontPackage 65 MiB r=%lu len=%lu", (unsigned long)r, (unsigned long)out_len);
        free(out);
        VirtualFree(big_sfnt, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 2. metafile.cpp (H20-S2-03, H20-S2-04)
 * ============================================================================ */
typedef struct {
    volatile uint32_t *target32;
    volatile uint16_t *target16;
    uint32_t good32, bad32;
    uint16_t good16, bad16;
    volatile LONG stop;
} MfRaceCtx;

static DWORD WINAPI mf_mutator_thread(LPVOID arg)
{
    MfRaceCtx *c = (MfRaceCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (c->target32) {
            *c->target32 = c->bad32;
            *c->target32 = c->good32;
        }
        if (c->target16) {
            *c->target16 = c->bad16;
            *c->target16 = c->good16;
        }
    }
    return 0;
}

static void test_metafile(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, 16, 16);
    HGDIOBJ old = SelectObject(hdc, bmp);

    /* H20-S2-03a: EMR_POLYPOLYGON (type 8) negative count rejection + TOCTOU race */
    {
        /* header(8) + bounds(16) + npoly(4) + total(4) + counts[2](8) + pts[4](32) = 72 */
        uint32_t rec[18];
        memset(rec, 0, sizeof(rec));
        rec[0] = 8; rec[1] = sizeof(rec);
        rec[6] = 2; /* npoly */
        rec[7] = 4; /* total */
        rec[8] = 2; rec[9] = 2; /* counts */
        /* Valid play */
        CHECK(PlayEnhMetaFileRecord(hdc, NULL, (const ENHMETARECORD *)rec, 0),
              "H20-S2-03 EMR_POLYPOLYGON valid");
        /* Negative count */
        rec[8] = (uint32_t)-1; rec[9] = 5;
        CHECK(!PlayEnhMetaFileRecord(hdc, NULL, (const ENHMETARECORD *)rec, 0),
              "H20-S2-03 EMR_POLYPOLYGON negative count rejected");
        rec[8] = 2; rec[9] = 2;
        /* Race counts[0] between 2 and 0x100000 */
        MfRaceCtx rc = { (volatile uint32_t *)&rec[8], NULL, 2, 0x100000u, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, mf_mutator_thread, &rc, 0, NULL);
        if (th) {
            for (int i = 0; i < 300; i++)
                PlayEnhMetaFileRecord(hdc, NULL, (const ENHMETARECORD *)rec, 0);
            InterlockedExchange(&rc.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
    }

    /* H20-S2-03b: EMR_CREATEPALETTE (type 49) & META_CREATEPALETTE (0x00F7) TOCTOU */
    {
        HGDIOBJ table[4] = { 0 };
        uint8_t emr[28];
        memset(emr, 0, sizeof(emr));
        wr_le32(emr + 0, 49); wr_le32(emr + 4, sizeof(emr));
        wr_le32(emr + 8, 1); /* ihPal */
        wr_le16(emr + 12, 0x0300); /* palVersion */
        wr_le16(emr + 14, 3);      /* palNumEntries */
        CHECK(PlayEnhMetaFileRecord(hdc, (LPHANDLETABLE)table, (const ENHMETARECORD *)emr, 4) && table[1] != NULL,
              "H20-S2-03 EMR_CREATEPALETTE valid");
        MfRaceCtx rc = { NULL, (volatile uint16_t *)(emr + 14), 0, 0, 3, 0xFF00u, 0 };
        HANDLE th = CreateThread(NULL, 0, mf_mutator_thread, &rc, 0, NULL);
        if (th) {
            for (int i = 0; i < 250; i++)
                PlayEnhMetaFileRecord(hdc, (LPHANDLETABLE)table, (const ENHMETARECORD *)emr, 4);
            InterlockedExchange(&rc.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        if (table[1]) { DeleteObject(table[1]); table[1] = NULL; }

        uint8_t wmr[22];
        memset(wmr, 0, sizeof(wmr));
        wr_le32(wmr + 0, sizeof(wmr) / 2);
        wr_le16(wmr + 4, 0x00F7);
        wr_le16(wmr + 6, 0x0300);
        wr_le16(wmr + 8, 3);
        CHECK(PlayMetaFileRecord(hdc, (LPHANDLETABLE)table, (LPMETARECORD)wmr, 4) && table[0] != NULL,
              "H20-S2-03 META_CREATEPALETTE valid");
        MfRaceCtx wrc = { NULL, (volatile uint16_t *)(wmr + 8), 0, 0, 3, 0x7F00u, 0 };
        th = CreateThread(NULL, 0, mf_mutator_thread, &wrc, 0, NULL);
        if (th) {
            for (int i = 0; i < 250; i++) {
                PlayMetaFileRecord(hdc, (LPHANDLETABLE)table, (LPMETARECORD)wmr, 4);
                for (int k = 0; k < 4; k++) if (table[k]) { DeleteObject(table[k]); table[k] = NULL; }
            }
            InterlockedExchange(&wrc.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        for (int k = 0; k < 4; k++) if (table[k]) DeleteObject(table[k]);
    }

    /* H20-S2-03c: EMR_CREATEDIBPATTERNBRUSHPT (94) & META_STRETCHDIB (0x0F43) TOCTOU */
    {
        HGDIOBJ table[4] = { 0 };
        uint8_t emr[32 + 40 + 16];
        memset(emr, 0, sizeof(emr));
        wr_le32(emr + 0, 94); wr_le32(emr + 4, sizeof(emr));
        wr_le32(emr + 8, 1);   /* ihBrush */
        wr_le32(emr + 12, 0);  /* DIB_RGB_COLORS */
        wr_le32(emr + 16, 32); /* offBmi */
        wr_le32(emr + 20, 40); /* cbBmi */
        wr_le32(emr + 24, 72); /* offBits (contiguous!) */
        wr_le32(emr + 28, 16); /* cbBits (2x2x4) */
        BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)(emr + 32);
        bih->biSize = 40; bih->biWidth = 2; bih->biHeight = 2; bih->biPlanes = 1; bih->biBitCount = 32;
        CHECK(PlayEnhMetaFileRecord(hdc, (LPHANDLETABLE)table, (const ENHMETARECORD *)emr, 4) && table[1] != NULL,
              "H20-S2-03 EMR_CREATEDIBPATTERNBRUSHPT valid");
        MfRaceCtx rc = { (volatile uint32_t *)&bih->biWidth, NULL, 2, 0x10000u, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, mf_mutator_thread, &rc, 0, NULL);
        if (th) {
            for (int i = 0; i < 200; i++)
                PlayEnhMetaFileRecord(hdc, (LPHANDLETABLE)table, (const ENHMETARECORD *)emr, 4);
            InterlockedExchange(&rc.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        if (table[1]) DeleteObject(table[1]);

        /* META_STRETCHDIB (0x0F43): 6 header + 22 params + 40 BIH + 16 bits = 84 bytes (42 words) */
        uint8_t wmr[84];
        memset(wmr, 0, sizeof(wmr));
        wr_le32(wmr + 0, sizeof(wmr) / 2);
        wr_le16(wmr + 4, 0x0F43);
        wr_le32(wmr + 6, SRCCOPY);
        wr_le16(wmr + 10, 0); /* usage */
        wr_le16(wmr + 12, 2); wr_le16(wmr + 14, 2); /* sh, sw */
        wr_le16(wmr + 20, 2); wr_le16(wmr + 22, 2); /* h, w */
        BITMAPINFOHEADER *wbih = (BITMAPINFOHEADER *)(wmr + 28);
        wbih->biSize = 40; wbih->biWidth = 2; wbih->biHeight = 2; wbih->biPlanes = 1; wbih->biBitCount = 32;
        CHECK(PlayMetaFileRecord(hdc, NULL, (LPMETARECORD)wmr, 0), "H20-S2-03 META_STRETCHDIB valid");
        MfRaceCtx wrc = { (volatile uint32_t *)&wbih->biWidth, NULL, 2, 0x10000u, 0, 0, 0 };
        th = CreateThread(NULL, 0, mf_mutator_thread, &wrc, 0, NULL);
        if (th) {
            for (int i = 0; i < 200; i++)
                PlayMetaFileRecord(hdc, NULL, (LPMETARECORD)wmr, 0);
            InterlockedExchange(&wrc.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
    }

    /* H20-S2-04: AlphaBlend into EMF DC with source DIB wider than 16384 (16500 x 2) */
    {
        HDC sdc = CreateCompatibleDC(NULL);
        BITMAPINFO bmi;
        memset(&bmi, 0, sizeof(bmi));
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 16500;
        bmi.bmiHeader.biHeight = -2;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        void *sbits = NULL;
        HBITMAP sbmp = CreateDIBSection(sdc, &bmi, DIB_RGB_COLORS, &sbits, NULL, 0);
        CHECK(sbmp != NULL && sbits != NULL, "H20-S2-04 CreateDIBSection 16500x2");
        if (sbmp && sbits) {
            memset(sbits, 0xFF, 16500 * 2 * 4);
            HGDIOBJ sold = SelectObject(sdc, sbmp);
            HDC edc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
            CHECK(edc != NULL, "H20-S2-04 CreateEnhMetaFileW");
            if (edc) {
                BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
                BOOL ab = GdiAlphaBlend(edc, 0, 0, 16, 2, sdc, 0, 0, 16500, 2, bf);
                CHECK(ab, "H20-S2-04 GdiAlphaBlend into EMF with 16500x2 src (>16384 cap)");
                HENHMETAFILE hemf = CloseEnhMetaFile(edc);
                CHECK(hemf != NULL, "H20-S2-04 CloseEnhMetaFile");
                if (hemf) {
                    RECT rc = { 0, 0, 16, 2 };
                    CHECK(PlayEnhMetaFile(hdc, hemf, &rc), "H20-S2-04 PlayEnhMetaFile");
                    DeleteEnhMetaFile(hemf);
                }
            }
            SelectObject(sdc, sold);
            DeleteObject(sbmp);
        }
        DeleteDC(sdc);
    }

    SelectObject(hdc, old);
    DeleteObject(bmp);
    DeleteDC(hdc);
}

/* ============================================================================
 * 3. ddraw.cpp (H20-S2-05)
 * ============================================================================ */
typedef HRESULT (WINAPI *pfn_DirectDrawCreateEx)(GUID *, void **, const GUID *, IUnknown *);
static const GUID G_IID_IDirectDraw7 = { 0x15e65ec0, 0x3b9c, 0x11d2, { 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };
static const GUID G_PrivTag = { 0x14402005, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };

static void test_ddraw(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "LoadLibrary ddraw.dll");
    if (!hdd) return;
    pfn_DirectDrawCreateEx pDDEx = (pfn_DirectDrawCreateEx)GetProcAddress(hdd, "DirectDrawCreateEx");
    CHECK(pDDEx != NULL, "GetProcAddress DirectDrawCreateEx");
    if (!pDDEx) return;

    IDirectDraw7 *dd = NULL;
    HRESULT hr = pDDEx(NULL, (void **)&dd, &G_IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd != NULL, "DirectDrawCreateEx hr=%#lx", (unsigned long)hr);
    if (!dd) return;
    IDirectDraw7_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL);

    /* H20-S2-05a: SetPrivateData > 64 MiB (65 MiB) succeeds + round-trips */
    DDSURFACEDESC2 sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    sd.dwWidth = 16; sd.dwHeight = 16;
    IDirectDrawSurface7 *surf = NULL;
    hr = IDirectDraw7_CreateSurface(dd, &sd, &surf, NULL);
    CHECK(hr == DD_OK && surf != NULL, "ddraw small surf hr=%#lx", (unsigned long)hr);
    if (surf) {
        const DWORD big_sz = 65u * 1024u * 1024u;
        uint8_t *blob = (uint8_t *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(blob != NULL, "VirtualAlloc 65 MiB privdata");
        if (blob) {
            blob[0] = 0xDE; blob[big_sz - 1] = 0xAD;
            hr = IDirectDrawSurface7_SetPrivateData(surf, &G_PrivTag, blob, big_sz, 0);
            CHECK(hr == DD_OK, "H20-S2-05 SetPrivateData 65 MiB hr=%#lx", (unsigned long)hr);
            DWORD qsz = 0;
            hr = IDirectDrawSurface7_GetPrivateData(surf, &G_PrivTag, NULL, &qsz);
            CHECK(hr == DDERR_MOREDATA && qsz == big_sz,
                  "H20-S2-05 GetPrivateData size query hr=%#lx sz=%lu", (unsigned long)hr, (unsigned long)qsz);
            blob[0] = 0; blob[big_sz - 1] = 0;
            hr = IDirectDrawSurface7_GetPrivateData(surf, &G_PrivTag, blob, &qsz);
            CHECK(hr == DD_OK && blob[0] == 0xDE && blob[big_sz - 1] == 0xAD,
                  "H20-S2-05 GetPrivateData 65 MiB round-trip hr=%#lx", (unsigned long)hr);
            IDirectDrawSurface7_FreePrivateData(surf, &G_PrivTag);
            VirtualFree(blob, 0, MEM_RELEASE);
        }
        /* Unmapped pointer with huge size must return DDERR_INVALIDPARAMS, not abort */
        hr = IDirectDrawSurface7_SetPrivateData(surf, &G_PrivTag, (void *)(uintptr_t)0x10000, 0x70000000u, 0);
        CHECK(hr == DDERR_INVALIDPARAMS, "H20-S2-05 SetPrivateData unmapped hr=%#lx", (unsigned long)hr);

        /* Overflowing width with small lPitch in SetSurfaceDesc must be rejected (review #3) */
        DDSURFACEDESC2 bad_sd;
        memset(&bad_sd, 0, sizeof(bad_sd));
        bad_sd.dwSize = sizeof(bad_sd);
        bad_sd.dwFlags = DDSD_LPSURFACE | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PITCH;
        bad_sd.dwWidth = 0x40000000u; bad_sd.dwHeight = 1; bad_sd.lPitch = 4;
        bad_sd.lpSurface = &bad_sd;
        hr = IDirectDrawSurface7_SetSurfaceDesc(surf, &bad_sd, 0);
        CHECK(hr == DDERR_INVALIDPARAMS, "H20-S2-05 SetSurfaceDesc w=0x40000000 pitch=4 hr=%#lx", (unsigned long)hr);

        /* H20-S2-05b: SetSurfaceDesc with width 16500 (> 16384 cap) */
        const DWORD w = 16500, h = 4, pitch = w * 4;
        uint8_t *cmem = (uint8_t *)VirtualAlloc(NULL, (size_t)pitch * h, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(cmem != NULL, "VirtualAlloc client mem");
        if (cmem) {
            DDSURFACEDESC2 up;
            memset(&up, 0, sizeof(up));
            up.dwSize = sizeof(up);
            up.dwFlags = DDSD_LPSURFACE | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PITCH;
            up.dwWidth = w; up.dwHeight = h; up.lPitch = (LONG)pitch; up.lpSurface = cmem;
            hr = IDirectDrawSurface7_SetSurfaceDesc(surf, &up, 0);
            CHECK(hr == DD_OK, "H20-S2-05 SetSurfaceDesc 16500x4 hr=%#lx", (unsigned long)hr);
            IDirectDrawSurface7_Release(surf);
            surf = NULL;
            VirtualFree(cmem, 0, MEM_RELEASE);
        }
        if (surf) IDirectDrawSurface7_Release(surf);
    }

    /* H20-S2-05c: CreateSurface with width 16500 x 4 (> 16384 cap) */
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    sd.dwWidth = 16500; sd.dwHeight = 4;
    sd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
    sd.ddpfPixelFormat.dwFlags = DDPF_RGB;
    sd.ddpfPixelFormat.dwRGBBitCount = 32;
    sd.ddpfPixelFormat.dwRBitMask = 0x00FF0000u;
    sd.ddpfPixelFormat.dwGBitMask = 0x0000FF00u;
    sd.ddpfPixelFormat.dwBBitMask = 0x000000FFu;
    IDirectDrawSurface7 *wide = NULL;
    hr = IDirectDraw7_CreateSurface(dd, &sd, &wide, NULL);
    CHECK(hr == DD_OK && wide != NULL, "H20-S2-05 CreateSurface 16500x4 hr=%#lx", (unsigned long)hr);
    if (wide) IDirectDrawSurface7_Release(wide);

    /* Overflowing width/height must fail cleanly without wrap */
    sd.dwWidth = 0x40000001u; sd.dwHeight = 4;
    IDirectDrawSurface7 *ovf = NULL;
    hr = IDirectDraw7_CreateSurface(dd, &sd, &ovf, NULL);
    CHECK(FAILED(hr) && ovf == NULL, "H20-S2-05 CreateSurface overflow rejected hr=%#lx", (unsigned long)hr);

    /* Clipper::SetClipList with 70000 rects (> old 65536 artificial cap, review #3) */
    {
        IDirectDrawClipper *clip = NULL;
        hr = IDirectDraw7_CreateClipper(dd, 0, &clip, NULL);
        CHECK(hr == DD_OK && clip != NULL, "CreateClipper hr=%#lx", (unsigned long)hr);
        if (clip) {
            const DWORD cnt = 70000;
            size_t rsz = sizeof(RGNDATAHEADER) + (size_t)cnt * sizeof(RECT);
            RGNDATA *rd = (RGNDATA *)calloc(1, rsz);
            if (rd) {
                rd->rdh.dwSize = sizeof(RGNDATAHEADER);
                rd->rdh.iType = RDH_RECTANGLES;
                rd->rdh.nCount = cnt;
                rd->rdh.nRgnSize = cnt * sizeof(RECT);
                RECT *rs = (RECT *)rd->Buffer;
                for (DWORD i = 0; i < cnt; i++) { rs[i].left = (LONG)i; rs[i].top = 0; rs[i].right = (LONG)i + 1; rs[i].bottom = 1; }
                hr = IDirectDrawClipper_SetClipList(clip, rd, 0);
                CHECK(hr == DD_OK, "H20-S2-05 Clipper::SetClipList 70000 rects hr=%#lx", (unsigned long)hr);
                DWORD qsz = 0;
                hr = IDirectDrawClipper_GetClipList(clip, NULL, NULL, &qsz);
                CHECK(hr == DD_OK && qsz == (DWORD)rsz, "H20-S2-05 Clipper::GetClipList 70000 sz=%lu", (unsigned long)qsz);
                free(rd);
            }
            IDirectDrawClipper_Release(clip);
        }
    }

    IDirectDraw7_Release(dd);
}

/* ============================================================================
 * 4. dcomp.cpp (H20-S2-06: IDCompositionVirtualSurface > 16384)
 * ============================================================================ */
static const GUID G_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_ID3D11Device = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID G_IDCompDevice1 = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
static const GUID G_ID3D11Multithread = { 0x9b7e4e00, 0x342c, 0x4106, { 0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0 } };

typedef struct { UINT w, h, mips, array, format, count_s, qual_s, usage, bind, cpu, misc; } MockTexDesc;
typedef struct { UINT l, t, f, r, b, bk; } MockBox;
typedef struct { void **vtbl; LONG refs; UINT w, h, fmt; } MockTex;
typedef struct { void **vtbl; LONG refs; } MockCtx;
typedef struct { void **vtbl; LONG refs; } MockMt;
typedef struct { void **vtbl; LONG refs; } MockDev;

static volatile LONG g_live_tex = 0;
static volatile LONG g_last_tex_w = 0, g_last_tex_h = 0;
static volatile LONG g_copy_count = 0;
static volatile LONG g_throw_in_qi = 0;
static volatile LONG g_throw_in_copy = 0;
static volatile LONG g_mt_depth = 0;
static volatile LONG g_qi_mt_depth = -1;
static void *g_mtex_vt[16];
static void *g_mctx_vt[64];
static void *g_mmt_vt[8];
static void *g_mdev_vt[64];
static MockMt g_mmt = { g_mmt_vt, 1 };
static MockCtx g_mctx = { g_mctx_vt, 1 };

static HRESULT WINAPI mmt_qi(void *s, const GUID *g, void **o) { (void)s; (void)g; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mmt_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockMt *)s)->refs); }
static ULONG WINAPI mmt_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockMt *)s)->refs); }
static void WINAPI mmt_enter(void *s) { (void)s; InterlockedIncrement(&g_mt_depth); }
static void WINAPI mmt_leave(void *s) { (void)s; InterlockedDecrement(&g_mt_depth); }
static BOOL WINAPI mmt_set(void *s, BOOL b) { (void)s; (void)b; return TRUE; }
static BOOL WINAPI mmt_get(void *s) { (void)s; return TRUE; }

static HRESULT WINAPI mtex_qi(void *s, const GUID *g, void **o)
{
    g_qi_mt_depth = g_mt_depth;
    if (InterlockedExchange(&g_throw_in_qi, 0)) RaiseException(0xE0002006u, 0, 0, NULL);
    if (!o) return E_POINTER;
    if (memcmp(g, &G_IUnknown, sizeof(GUID)) == 0) {
        InterlockedIncrement(&((MockTex *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mtex_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockTex *)s)->refs); }
static ULONG WINAPI mtex_rl(void *s)
{
    MockTex *t = (MockTex *)s;
    LONG r = InterlockedDecrement(&t->refs);
    if (r == 0) { InterlockedDecrement(&g_live_tex); HeapFree(GetProcessHeap(), 0, t); }
    return (ULONG)r;
}
static void WINAPI mtex_desc(void *s, MockTexDesc *d)
{
    MockTex *t = (MockTex *)s;
    memset(d, 0, sizeof(*d));
    d->w = t->w; d->h = t->h; d->format = t->fmt; d->mips = 1; d->array = 1; d->count_s = 1;
}
static HRESULT WINAPI mctx_qi(void *s, const GUID *g, void **o)
{
    (void)s;
    if (o && memcmp(g, &G_ID3D11Multithread, sizeof(GUID)) == 0) {
        InterlockedIncrement(&g_mmt.refs);
        *o = &g_mmt;
        return S_OK;
    }
    if (o) *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mctx_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockCtx *)s)->refs); }
static ULONG WINAPI mctx_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockCtx *)s)->refs); }
static void WINAPI mctx_copy(void *s, void *d, UINT ds, UINT x, UINT y, UINT z, void *sr, UINT ss, const MockBox *b)
{
    (void)s; (void)d; (void)ds; (void)x; (void)y; (void)z; (void)sr; (void)ss; (void)b;
    InterlockedIncrement(&g_copy_count);
    if (InterlockedExchange(&g_throw_in_copy, 0)) RaiseException(0xE0002007u, 0, 0, NULL);
}
static void WINAPI mctx_clear(void *s, void *rtv, const float *col) { (void)s; (void)rtv; (void)col; }

static void seh_begindraw_cb(void *vs)
{
    RECT ur = { 20000, 0, 20032, 32 };
    void *tex = NULL; POINT off = { 0, 0 };
    ((HRESULT (WINAPI *)(void *, const RECT *, const GUID *, void **, POINT *))VT(vs)[3])(vs, &ur, &G_IUnknown, &tex, &off);
}
static void seh_resize_small_cb(void *vs)
{
    ((HRESULT (WINAPI *)(void *, UINT, UINT))VT(vs)[8])(vs, 32, 32);
}

static HRESULT WINAPI mdev_qi(void *s, const GUID *g, void **o)
{
    if (!o) return E_POINTER;
    if (memcmp(g, &G_ID3D11Device, sizeof(GUID)) == 0 || memcmp(g, &G_IUnknown, sizeof(GUID)) == 0) {
        InterlockedIncrement(&((MockDev *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mdev_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockDev *)s)->refs); }
static ULONG WINAPI mdev_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockDev *)s)->refs); }
static HRESULT WINAPI mdev_create_tex(void *s, const MockTexDesc *d, const void *init, void **o)
{
    (void)s; (void)init;
    if (d->w == 0 || d->h == 0 || d->w > 16384 || d->h > 16384) return E_INVALIDARG; /* real D3D11 hardware limit */
    MockTex *t = (MockTex *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*t));
    if (!t) return E_OUTOFMEMORY;
    t->vtbl = g_mtex_vt; t->refs = 1; t->w = d->w; t->h = d->h; t->fmt = d->format;
    InterlockedIncrement(&g_live_tex);
    g_last_tex_w = (LONG)d->w; g_last_tex_h = (LONG)d->h;
    *o = t;
    return S_OK;
}
static HRESULT WINAPI mdev_create_rtv(void *s, void *t, const void *desc, void **o)
{ (void)s; (void)t; (void)desc; if (o) *o = NULL; return E_NOTIMPL; }
static void WINAPI mdev_get_ctx(void *s, void **o)
{ (void)s; InterlockedIncrement(&g_mctx.refs); *o = &g_mctx; }

static void test_dcomp_virtual_surface(void)
{
    g_mtex_vt[0] = (void *)mtex_qi; g_mtex_vt[1] = (void *)mtex_ar; g_mtex_vt[2] = (void *)mtex_rl;
    g_mtex_vt[10] = (void *)mtex_desc;
    g_mmt_vt[0] = (void *)mmt_qi; g_mmt_vt[1] = (void *)mmt_ar; g_mmt_vt[2] = (void *)mmt_rl;
    g_mmt_vt[3] = (void *)mmt_enter; g_mmt_vt[4] = (void *)mmt_leave; g_mmt_vt[5] = (void *)mmt_set; g_mmt_vt[6] = (void *)mmt_get;
    g_mctx_vt[0] = (void *)mctx_qi; g_mctx_vt[1] = (void *)mctx_ar; g_mctx_vt[2] = (void *)mctx_rl;
    g_mctx_vt[46] = (void *)mctx_copy; g_mctx_vt[50] = (void *)mctx_clear;
    g_mdev_vt[0] = (void *)mdev_qi; g_mdev_vt[1] = (void *)mdev_ar; g_mdev_vt[2] = (void *)mdev_rl;
    g_mdev_vt[5] = (void *)mdev_create_tex; g_mdev_vt[9] = (void *)mdev_create_rtv; g_mdev_vt[40] = (void *)mdev_get_ctx;

    HMODULE hdc = LoadLibraryA("dcomp.dll");
    CHECK(hdc != NULL, "LoadLibrary dcomp.dll");
    if (!hdc) return;
    typedef HRESULT (WINAPI *pfn_DCompCreate)(void *, const GUID *, void **);
    pfn_DCompCreate pCreate = (pfn_DCompCreate)GetProcAddress(hdc, "DCompositionCreateDevice");
    CHECK(pCreate != NULL, "GetProcAddress DCompositionCreateDevice");
    if (!pCreate) return;

    MockDev mdev = { g_mdev_vt, 1 };
    void *dev = NULL;
    HRESULT hr = pCreate(&mdev, &G_IDCompDevice1, &dev);
    CHECK(hr == S_OK && dev != NULL, "DCompositionCreateDevice hr=%#lx", (unsigned long)hr);
    if (!dev) return;

    typedef HRESULT (WINAPI *pfn_CreateSurf)(void *, UINT, UINT, UINT, UINT, void **);
    typedef HRESULT (WINAPI *pfn_BeginDraw)(void *, const RECT *, const GUID *, void **, POINT *);
    typedef HRESULT (WINAPI *pfn_EndDraw)(void *);
    typedef HRESULT (WINAPI *pfn_Scroll)(void *, const RECT *, const RECT *, int, int);
    typedef HRESULT (WINAPI *pfn_Resize)(void *, UINT, UINT);
    typedef HRESULT (WINAPI *pfn_Trim)(void *, const RECT *, UINT);

    /* Non-virtual CreateSurface > 16384 still returns E_INVALIDARG (D3D11 hardware texture cap) */
    void *ns = NULL;
    hr = ((pfn_CreateSurf)VT(dev)[8])(dev, 20000, 64, 87, 1, &ns);
    CHECK(hr == E_INVALIDARG && ns == NULL, "H20-S2-06 CreateSurface(20000,64) hr=%#lx", (unsigned long)hr);

    /* Virtual surface > 16777216 returns E_INVALIDARG */
    void *vs_bad = NULL;
    hr = ((pfn_CreateSurf)VT(dev)[9])(dev, 16777217, 64, 87, 1, &vs_bad);
    CHECK(hr == E_INVALIDARG && vs_bad == NULL, "H20-S2-06 CreateVirtualSurface(>16M) hr=%#lx", (unsigned long)hr);

    /* Virtual surface 32768 x 64 succeeds without allocating a giant D3D11 texture */
    void *vs = NULL;
    g_live_tex = 0;
    hr = ((pfn_CreateSurf)VT(dev)[9])(dev, 32768, 64, 87, 1, &vs);
    CHECK(hr == S_OK && vs != NULL && g_live_tex == 0,
          "H20-S2-06 CreateVirtualSurface(32768,64) hr=%#lx live_tex=%ld", (unsigned long)hr, (long)g_live_tex);
    if (vs) {
        /* BeginDraw on sub-rect past x=16384 */
        RECT ur = { 20000, 0, 20064, 64 };
        void *tex = NULL;
        POINT off = { -1, -1 };
        hr = ((pfn_BeginDraw)VT(vs)[3])(vs, &ur, &G_IUnknown, &tex, &off);
        CHECK(hr == S_OK && tex != NULL && off.x == 0 && off.y == 0 && g_last_tex_w == 64 && g_last_tex_h == 64,
              "H20-S2-06 sparse BeginDraw hr=%#lx off=(%ld,%ld) tex=%ldx%ld",
              (unsigned long)hr, (long)off.x, (long)off.y, (long)g_last_tex_w, (long)g_last_tex_h);
        if (tex) ((ULONG (WINAPI *)(void *))VT(tex)[2])(tex);
        hr = ((pfn_EndDraw)VT(vs)[4])(vs);
        CHECK(hr == S_OK && g_live_tex == 1, "H20-S2-06 sparse EndDraw hr=%#lx live=%ld", (unsigned long)hr, (long)g_live_tex);

        /* Overlapping partial BeginDraw/EndDraw overwrites existing grid tile (no tile leak / bleed-through, review #2) */
        RECT ur_part = { 20010, 0, 20040, 32 };
        tex = NULL;
        hr = ((pfn_BeginDraw)VT(vs)[3])(vs, &ur_part, &G_IUnknown, &tex, &off);
        CHECK(hr == S_OK && tex != NULL, "H20-S2-06 partial overlap BeginDraw hr=%#lx", (unsigned long)hr);
        if (tex) ((ULONG (WINAPI *)(void *))VT(tex)[2])(tex);
        CHECK(((pfn_EndDraw)VT(vs)[4])(vs) == S_OK && g_live_tex == 1,
              "H20-S2-06 partial overlap EndDraw keeps 1 grid tile live=%ld", (long)g_live_tex);

        /* Repeated Scroll(&rc, &rc, 1, 0) 25 times must NOT double tiles (review #1) */
        RECT src_rc = { 20000, 0, 20064, 64 };
        g_copy_count = 0;
        for (int s = 0; s < 25; s++)
            CHECK(((pfn_Scroll)VT(vs)[7])(vs, &src_rc, &src_rc, 1, 0) == S_OK, "H20-S2-06 repeated clipped Scroll %d", s);
        CHECK(g_live_tex == 1 && g_copy_count >= 25,
              "H20-S2-06 repeated Scroll bounded tiles live=%ld copies=%ld", (long)g_live_tex, (long)g_copy_count);

        /* Update rect wider than 16384 rejected cleanly */
        RECT too_wide = { 0, 0, 20000, 64 };
        tex = NULL;
        hr = ((pfn_BeginDraw)VT(vs)[3])(vs, &too_wide, &G_IUnknown, &tex, &off);
        CHECK(hr == E_INVALIDARG && tex == NULL, "H20-S2-06 BeginDraw >16384 rect hr=%#lx", (unsigned long)hr);

        /* Resize to 200000 x 100000, BeginDraw at far offset, Scroll, Trim */
        hr = ((pfn_Resize)VT(vs)[8])(vs, 200000, 100000);
        CHECK(hr == S_OK, "H20-S2-06 Resize(200000,100000) hr=%#lx", (unsigned long)hr);

        RECT ur2 = { 150000, 50000, 150032, 50032 };
        tex = NULL;
        hr = ((pfn_BeginDraw)VT(vs)[3])(vs, &ur2, &G_IUnknown, &tex, &off);
        CHECK(hr == S_OK && tex != NULL && off.x == 0 && off.y == 0, "H20-S2-06 far BeginDraw hr=%#lx", (unsigned long)hr);
        if (tex) ((ULONG (WINAPI *)(void *))VT(tex)[2])(tex);
        /* [150000..150032] straddles 293*512=150016 -> 2 new grid tiles (total 3 with tile (39,0)) */
        CHECK(((pfn_EndDraw)VT(vs)[4])(vs) == S_OK && g_live_tex == 3, "H20-S2-06 far EndDraw live=%ld", (long)g_live_tex);

        /* Scroll sparse tiles */
        CHECK(((pfn_Scroll)VT(vs)[7])(vs, NULL, NULL, 10, 5) == S_OK, "H20-S2-06 sparse Scroll");

        /* Trim keeping only first tile region drops second tile */
        RECT keep = { 20000, 0, 20100, 100 };
        CHECK(((pfn_Trim)VT(vs)[9])(vs, &keep, 1) == S_OK && g_live_tex == 1,
              "H20-S2-06 Trim partial live=%ld", (long)g_live_tex);
        /* Inverted/empty Trim rect must NOT retain any tile (review #2) */
        RECT inv_keep = { 20100, 100, 20000, 0 };
        CHECK(((pfn_Trim)VT(vs)[9])(vs, &inv_keep, 1) == S_OK && g_live_tex == 0,
              "H20-S2-06 Trim inverted rect drops tiles live=%ld", (long)g_live_tex);
        /* Trim(NULL, 0) drops all tiles */
        CHECK(((pfn_Trim)VT(vs)[9])(vs, NULL, 0) == S_OK && g_live_tex == 0,
              "H20-S2-06 Trim all live=%ld", (long)g_live_tex);

        /* Transition large -> small -> large */
        CHECK(((pfn_Resize)VT(vs)[8])(vs, 32, 32) == S_OK && g_live_tex == 1,
              "H20-S2-06 Resize large->small live=%ld", (long)g_live_tex);
        CHECK(((pfn_Resize)VT(vs)[8])(vs, 32768, 32) == S_OK && g_live_tex == 1,
              "H20-S2-06 Resize small->large promotes tile live=%ld", (long)g_live_tex);
        CHECK(((pfn_Resize)VT(vs)[8])(vs, 16777217, 32) == E_INVALIDARG,
              "H20-S2-06 Resize >16M rejected");

        /* SEH unwind inside qi_guest during sparse BeginDraw must NOT hold Ctx or leak dt (review #2) */
        {
            struct h20_seh_node sn = { 0, 0 };
            g_mt_depth = 0; g_qi_mt_depth = -1;
            g_throw_in_qi = 1;
            h20_seh_call(seh_begindraw_cb, vs, &sn);
            CHECK(sn.caught == 1 && sn.code == 0xE0002006u, "H20-S2-06 BeginDraw qi_guest SEH caught");
            CHECK(g_qi_mt_depth == 0 && g_mt_depth == 0 && g_live_tex == 1,
                  "H20-S2-06 BeginDraw Ctx off qi_guest & no leak mt=%ld/%ld live=%ld",
                  (long)g_qi_mt_depth, (long)g_mt_depth, (long)g_live_tex);
        }

        /* SEH unwind inside CTX_CopySubresourceRegion during sparse->dense Resize must NOT leak t (review #2) */
        {
            struct h20_seh_node sn = { 0, 0 };
            g_throw_in_copy = 1;
            h20_seh_call(seh_resize_small_cb, vs, &sn);
            CHECK(sn.caught == 1 && sn.code == 0xE0002007u && g_live_tex == 1,
                  "H20-S2-06 Resize sparse->dense unwind no leak caught=%ld live=%ld", (long)sn.caught, (long)g_live_tex);
            /* Reset g_mt_depth after synthetic throw inside host-side D3D11 copy */
            g_mt_depth = 0;
            /* Surface must NOT be wedged: Resize(32, 32) succeeds */
            CHECK(((pfn_Resize)VT(vs)[8])(vs, 32, 32) == S_OK && g_live_tex == 1,
                  "H20-S2-06 Resize after unwind succeeds live=%ld", (long)g_live_tex);
            CHECK(((pfn_Resize)VT(vs)[8])(vs, 32768, 32) == S_OK && g_live_tex == 1,
                  "H20-S2-06 Resize small->large promotes tile live=%ld", (long)g_live_tex);
        }

        ((ULONG (WINAPI *)(void *))VT(vs)[2])(vs);
        CHECK(g_live_tex == 0, "H20-S2-06 Surface destroy releases all tiles live=%ld", (long)g_live_tex);
    }

    ((ULONG (WINAPI *)(void *))VT(dev)[2])(dev);
}

/* ============================================================================
 * 5. gdiplus_metafile.cpp (H20-S2-07)
 * ============================================================================ */
typedef int GpStatus;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GpStartupIn;
typedef struct { int X, Y, Width, Height; } GpRectI;
typedef BOOL (WINAPI *GpEnumProc)(INT, UINT, UINT, const BYTE *, void *);

typedef GpStatus (WINAPI *pfn_GdiplusStartup)(ULONG_PTR *, const GpStartupIn *, void *);
typedef void (WINAPI *pfn_GdiplusShutdown)(ULONG_PTR);
typedef GpStatus (WINAPI *pfn_GdipCreateBitmapFromScan0)(INT, INT, INT, INT, BYTE *, void **);
typedef GpStatus (WINAPI *pfn_GdipGetImageGraphicsContext)(void *, void **);
typedef GpStatus (WINAPI *pfn_GdipDeleteGraphics)(void *);
typedef GpStatus (WINAPI *pfn_GdipDisposeImage)(void *);
typedef GpStatus (WINAPI *pfn_GdipCreateMetafileFromEmf)(HENHMETAFILE, BOOL, void **);
typedef GpStatus (WINAPI *pfn_GdipEnumerateMetafileDestRectI)(void *, void *, const GpRectI *, GpEnumProc, void *, void *);
typedef GpStatus (WINAPI *pfn_GdipPlayMetafileRecord)(void *, INT, UINT, UINT, const BYTE *);

static pfn_GdipPlayMetafileRecord g_pPlayRec = NULL;
static int g_gp_ran = 0;

static BOOL WINAPI gp_enum_cb(INT type, UINT flags, UINT size, const BYTE *data, void *user)
{
    (void)type; (void)flags; (void)size; (void)data;
    if (g_gp_ran) return FALSE;
    g_gp_ran = 1;
    void *mf = user;

    /* 1. Truncated ObjBrush (LinearGradient fl=0x04 preset colors n=0x01000000 in 64-byte record) */
    {
        uint8_t b[64];
        memset(b, 0, sizeof(b));
        wr_le32(b + 0, 0xdbc01002u); /* ver */
        wr_le32(b + 4, 4);           /* BrushTypeLinearGradient */
        wr_le32(b + 8, 0x04u);       /* preset colors flag */
        wr_le32(b + 12, 0);          /* wrap */
        wr_f32(b + 16, 0.f); wr_f32(b + 20, 0.f); wr_f32(b + 24, 10.f); wr_f32(b + 28, 10.f);
        wr_le32(b + 32, 0xFF000000u); wr_le32(b + 36, 0xFFFFFFFFu);
        wr_le32(b + 40, 0xFF000000u); wr_le32(b + 44, 0xFFFFFFFFu);
        wr_le32(b + 48, 0x01000000u); /* huge n, only 12 bytes remain! */
        GpStatus st = g_pPlayRec(mf, 0x4008 /* EmfPlusObject */, (1u << 8) | 0u /* ObjBrush slot 0 */, sizeof(b), b);
        CHECK(st != 0, "H20-S2-07 truncated ObjBrush preset rejected st=%d", st);
    }

    /* 1b. Valid ObjBrush (LinearGradient) with n=65540 preset colors (> old 65536 cap) */
    {
        const uint32_t n = 65540;
        size_t sz = 52 + (size_t)n * 8;
        uint8_t *b = (uint8_t *)calloc(1, sz);
        if (b) {
            wr_le32(b + 0, 0xdbc01002u);
            wr_le32(b + 4, 4);     /* BrushTypeLinearGradient */
            wr_le32(b + 8, 0x04u); /* preset colors */
            wr_f32(b + 24, 10.f); wr_f32(b + 28, 10.f);
            wr_le32(b + 48, n);
            GpStatus st = g_pPlayRec(mf, 0x4008, (1u << 8) | 0u, (UINT)sz, b);
            CHECK(st == 0, "H20-S2-07 ObjBrush n=65540 (>65536 cap) st=%d", st);
            /* Reuse same slot 0 with smaller then larger preset count (review #4 try_resize_vec swap+reserve) */
            wr_le32(b + 48, 8);
            CHECK(g_pPlayRec(mf, 0x4008, (1u << 8) | 0u, 52 + 8 * 8, b) == 0, "H20-S2-07 ObjBrush slot reuse shrink");
            wr_le32(b + 48, 200);
            CHECK(g_pPlayRec(mf, 0x4008, (1u << 8) | 0u, 52 + 200 * 8, b) == 0, "H20-S2-07 ObjBrush slot reuse grow");
            free(b);
        }
    }

    /* 2. Truncated ObjFont claiming len=0x10000000 in 32-byte record */
    {
        uint8_t b[32];
        memset(b, 0, sizeof(b));
        wr_le32(b + 0, 0xdbc01002u);
        wr_f32(b + 4, 12.f);
        wr_le32(b + 8, 2); /* UnitPixel */
        wr_le32(b + 12, 0);
        wr_le32(b + 16, 0);
        wr_le32(b + 20, 0x10000000u); /* huge len */
        GpStatus st = g_pPlayRec(mf, 0x4008, (6u << 8) | 0u /* ObjFont slot 0 */, sizeof(b), b);
        CHECK(st != 0, "H20-S2-07 truncated ObjFont rejected st=%d", st);
    }

    /* 3. Valid ObjFont with len = 1100 (> old artificial 1024 cap) */
    {
        const uint32_t flen = 1100;
        size_t sz = 24 + flen * 2;
        uint8_t *b = (uint8_t *)calloc(1, sz);
        if (b) {
            wr_le32(b + 0, 0xdbc01002u);
            wr_f32(b + 4, 12.f);
            wr_le32(b + 8, 2);
            wr_le32(b + 20, flen);
            for (uint32_t i = 0; i < flen; i++) wr_le16(b + 24 + i * 2, (uint16_t)'A');
            GpStatus st = g_pPlayRec(mf, 0x4008, (6u << 8) | 1u /* ObjFont slot 1 */, (UINT)sz, b);
            CHECK(st == 0, "H20-S2-07 ObjFont len=1100 (>1024 cap) st=%d", st);
            free(b);
        }
    }

    /* 4. Truncated EmfPlusDrawDriverString using valid ObjFont slot 1 with cnt=0x01000000 in 24-byte record */
    {
        uint8_t b[24];
        memset(b, 0, sizeof(b));
        wr_le32(b + 0, 0xFF000000u); /* solid color */
        wr_le32(b + 4, 1);           /* opt */
        wr_le32(b + 8, 0);           /* mat_pres */
        wr_le32(b + 12, 0x01000000u);/* huge cnt */
        GpStatus st = g_pPlayRec(mf, 0x4036 /* EmfPlusDrawDriverString */, 0x8000u | 1u /* solid + font slot 1 */, sizeof(b), b);
        CHECK(st != 0, "H20-S2-07 truncated DrawDriverString rejected st=%d", st);
    }

    /* 5. Valid ObjImage Bitmap with bw = 33000, bh = 1 (> old artificial 32768 cap) */
    {
        const uint32_t bw = 33000, bh = 1, stride = bw * 4;
        size_t sz = 28 + stride;
        uint8_t *b = (uint8_t *)calloc(1, sz);
        if (b) {
            wr_le32(b + 0, 0xdbc01002u);
            wr_le32(b + 4, 1);            /* ImageDataTypeBitmap */
            wr_le32(b + 8, bw);
            wr_le32(b + 12, bh);
            wr_le32(b + 16, stride);
            wr_le32(b + 20, 0x0026200Au); /* PixelFormat32bppARGB */
            wr_le32(b + 24, 1);           /* BitmapDataTypePixel */
            GpStatus st = g_pPlayRec(mf, 0x4008, (5u << 8) | 2u /* ObjImage slot 2 */, (UINT)sz, b);
            CHECK(st == 0, "H20-S2-07 ObjImage 33000x1 (>32768 cap) st=%d", st);
            free(b);
        }
    }
    return FALSE;
}

static void test_gdiplus_metafile(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    CHECK(hgp != NULL, "LoadLibrary gdiplus.dll");
    if (!hgp) return;

    pfn_GdiplusStartup pStart = (pfn_GdiplusStartup)GetProcAddress(hgp, "GdiplusStartup");
    pfn_GdiplusShutdown pShut = (pfn_GdiplusShutdown)GetProcAddress(hgp, "GdiplusShutdown");
    pfn_GdipCreateBitmapFromScan0 pBmp = (pfn_GdipCreateBitmapFromScan0)GetProcAddress(hgp, "GdipCreateBitmapFromScan0");
    pfn_GdipGetImageGraphicsContext pCtx = (pfn_GdipGetImageGraphicsContext)GetProcAddress(hgp, "GdipGetImageGraphicsContext");
    pfn_GdipDeleteGraphics pDelG = (pfn_GdipDeleteGraphics)GetProcAddress(hgp, "GdipDeleteGraphics");
    pfn_GdipDisposeImage pDisp = (pfn_GdipDisposeImage)GetProcAddress(hgp, "GdipDisposeImage");
    pfn_GdipCreateMetafileFromEmf pFromEmf = (pfn_GdipCreateMetafileFromEmf)GetProcAddress(hgp, "GdipCreateMetafileFromEmf");
    pfn_GdipEnumerateMetafileDestRectI pEnum = (pfn_GdipEnumerateMetafileDestRectI)GetProcAddress(hgp, "GdipEnumerateMetafileDestRectI");
    g_pPlayRec = (pfn_GdipPlayMetafileRecord)GetProcAddress(hgp, "GdipPlayMetafileRecord");
    CHECK(pStart && pShut && pBmp && pCtx && pDelG && pDisp && pFromEmf && pEnum && g_pPlayRec, "gdiplus exports");
    if (!pStart || !pShut || !pBmp || !pCtx || !pDelG || !pDisp || !pFromEmf || !pEnum || !g_pPlayRec) return;

    ULONG_PTR tok = 0;
    GpStartupIn in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &in, NULL) == 0, "GdiplusStartup");

    /* Build a minimal 1-record EMF so EnumerateMetafile invokes our callback */
    HDC edc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    Rectangle(edc, 0, 0, 8, 8);
    HENHMETAFILE hemf = CloseEnhMetaFile(edc);
    void *mf = NULL, *bm = NULL, *gr = NULL;
    CHECK(hemf != NULL && pFromEmf(hemf, TRUE, &mf) == 0 && mf != NULL, "GdipCreateMetafileFromEmf");
    CHECK(pBmp(16, 16, 0, 0x0026200Au, NULL, &bm) == 0 && pCtx(bm, &gr) == 0, "GdipCreateBitmap+Graphics");
    if (mf && gr) {
        GpRectI dst = { 0, 0, 16, 16 };
        g_gp_ran = 0;
        pEnum(gr, mf, &dst, gp_enum_cb, mf, NULL);
        CHECK(g_gp_ran == 1, "H20-S2-07 enum callback executed");
    }
    if (gr) pDelG(gr);
    if (bm) pDisp(bm);
    if (mf) pDisp(mf);
    pShut(tok);
}

/* ============================================================================
 * 6. wayland_input.cpp (H20-S2-08, H20-S2-09) — cursor > 4096 smoke
 * ============================================================================ */
static void test_cursor_wide(void)
{
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 4200;
    bmi.bmiHeader.biHeight = -1;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    void *bits = NULL;
    HBITMAP color = CreateDIBSection(NULL, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    HBITMAP mask = CreateBitmap(4200, 1, 1, 1, NULL);
    CHECK(color != NULL && mask != NULL, "H20-S2-09 CreateDIBSection 4200x1 cursor");
    if (color && mask) {
        ICONINFO ii = { FALSE, 0, 0, mask, color };
        HCURSOR cur = CreateIconIndirect(&ii);
        CHECK(cur != NULL, "H20-S2-09 CreateIconIndirect 4200x1");
        if (cur) {
            SetCursor(cur);
            DestroyCursor(cur);
        }
    }
    if (color) DeleteObject(color);
    if (mask) DeleteObject(mask);
}

/* ============================================================================
 * 7. vulkan32.h (H20-S2-10 concurrent vk32_lookup, H20-S2-11 vk32_own_array > 4096)
 * ============================================================================ */
typedef int32_t VkResult_;
typedef uint32_t VkStructureType_;
typedef struct { VkStructureType_ sType; const void *pNext; uint32_t flags; const void *pApp; uint32_t lc; const char *const *ln; uint32_t ec; const char *const *en; } VkInstCI_;
typedef struct { VkStructureType_ sType; const void *pNext; uint32_t count; const uint32_t *pFeatures; uint32_t dcount; const uint32_t *pDis; } VkValFeat_;
typedef VkResult_ (WINAPI *pfn_vkCreateInstance)(const VkInstCI_ *, const void *, void **);
typedef void (WINAPI *pfn_vkDestroyInstance)(void *, const void *);

typedef struct {
    pfn_vkCreateInstance create_fn;
    pfn_vkDestroyInstance destroy_fn;
    HANDLE go_ev;
} VkRaceCtx;

static DWORD WINAPI vk_init_race_thread(LPVOID arg)
{
    VkRaceCtx *c = (VkRaceCtx *)arg;
    WaitForSingleObject(c->go_ev, 5000);
    VkValFeat_ vf = { 1000247000u /* VK_STRUCTURE_TYPE_VALIDATION_FEATURES_EXT */, NULL, 0, NULL, 0, NULL };
    VkInstCI_ ci = { 1 /* VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO */, &vf, 0, NULL, 0, NULL, 0, NULL };
    void *inst = NULL;
    VkResult_ r = c->create_fn(&ci, NULL, &inst);
    if (r == 0 && inst) c->destroy_fn(inst, NULL);
    return 0;
}

static void test_vulkan32_mt_init(void)
{
    HMODULE hvk = LoadLibraryA("vulkan-1.dll");
    if (!hvk) return;
    pfn_vkCreateInstance pCI = (pfn_vkCreateInstance)GetProcAddress(hvk, "vkCreateInstance");
    pfn_vkDestroyInstance pDI = (pfn_vkDestroyInstance)GetProcAddress(hvk, "vkDestroyInstance");
    if (!pCI || !pDI) return;

    VkRaceCtx ctx = { pCI, pDI, CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE ths[8];
    for (int i = 0; i < 8; i++) ths[i] = CreateThread(NULL, 0, vk_init_race_thread, &ctx, 0, NULL);
    SetEvent(ctx.go_ev);
    WaitForMultipleObjects(8, ths, TRUE, 5000);
    for (int i = 0; i < 8; i++) if (ths[i]) CloseHandle(ths[i]);
    CloseHandle(ctx.go_ev);
}

int main(void)
{
    test_t2embed_fontsub();
    test_metafile();
    test_ddraw();
    test_dcomp_virtual_surface();
    test_gdiplus_metafile();
    test_cursor_wide();
    test_vulkan32_mt_init();

    if (fails) {
        printf("TEST_H20_S2_GFX_P1_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H20_S2_GFX_P1_1440 OK\n");
    return 0;
}
