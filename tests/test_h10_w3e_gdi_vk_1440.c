/*
 * Regression test for Hunt-10 Wave 3E (H10G-16, H10G-17, H10G-18, H10G-19):
 *   h16      (H10G-16) GDI+ image & metafile stream APIs probe guest IStream (14 slots) and wrap COM calls in tt::AppCall
 *   h17_gdi  (H10G-17) CreateDIBPatternBrushPt copies off-lock and handles OOM fallibly (plus CreatePatternBrush sibling)
 *   h17_meta (H10G-17) GDI+ EMF+ emit_obj_image bails cleanly when source_pbgra() fails instead of throwing std::vector abort
 *   h18      (H10G-18) GetKerningPairsA probes output pointer before writing (no SIGSEGV on invalid/readonly pointer)
 *   h19      (H10G-19) Vulkan copy_img_to_buf_filtered / copy_img_to_buf2_filtered use stack buffer + fallible capped malloc
 */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "vk_common.h"
#include <objidl.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf(" (err=%lu)\n", (unsigned long)GetLastError()); \
    } \
} while (0)

/* ---- minimal GDI+ flat API declarations ---- */
typedef int GpStatus;
enum { GP_Ok = 0, GP_InvalidParameter = 2 };
enum { GP_UnitPixel = 2 };
enum { GP_EmfTypeEmfOnly = 3, GP_EmfTypeEmfPlusOnly = 4 };
enum {
    GP_PF_1bppIndexed = 0x30101,
    GP_PF_32bppARGB   = 0x26200A,
    GP_PF_32bppPARGB  = 0xE200B,
};
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GpStartupIn;
typedef struct { INT X, Y, Width, Height; } GpRectI;
typedef struct { float X, Y, Width, Height; } GpRectF;
typedef struct { BYTE raw[140]; } GpMetaHeader;

static GpStatus (WINAPI *pGdiplusStartup)(ULONG_PTR *, const GpStartupIn *, void *);
static void     (WINAPI *pGdiplusShutdown)(ULONG_PTR);
static GpStatus (WINAPI *pGdipCreateBitmapFromScan0)(INT, INT, INT, INT, BYTE *, void **);
static GpStatus (WINAPI *pGdipLoadImageFromStream)(IStream *, void **);
static GpStatus (WINAPI *pGdipCreateBitmapFromStream)(IStream *, void **);
static GpStatus (WINAPI *pGdipSaveImageToStream)(void *, IStream *, const GUID *, const void *);
static GpStatus (WINAPI *pGdipDisposeImage)(void *);
static GpStatus (WINAPI *pGdipCreateMetafileFromStream)(IStream *, void **);
static GpStatus (WINAPI *pGdipGetMetafileHeaderFromStream)(IStream *, GpMetaHeader *);
static GpStatus (WINAPI *pGdipRecordMetafile)(HDC, INT, const GpRectF *, INT, const WCHAR *, void **);
static GpStatus (WINAPI *pGdipRecordMetafileStream)(IStream *, HDC, INT, const GpRectF *, INT, const WCHAR *, void **);
static GpStatus (WINAPI *pGdipRecordMetafileStreamI)(IStream *, HDC, INT, const GpRectI *, INT, const WCHAR *, void **);
static GpStatus (WINAPI *pGdipConvertToEmfPlusToStream)(void *, void *, INT *, IStream *, INT, const WCHAR *, void **);
static GpStatus (WINAPI *pGdipGetImageGraphicsContext)(void *, void **);
static GpStatus (WINAPI *pGdipDeleteGraphics)(void *);
static GpStatus (WINAPI *pGdipDrawImageRectI)(void *, void *, INT, INT, INT, INT);
static GpStatus (WINAPI *pGdipBitmapSetPixel)(void *, INT, INT, DWORD);
static GpStatus (WINAPI *pGdipBitmapGetPixel)(void *, INT, INT, DWORD *);

static HMODULE g_gp_mod;
static ULONG_PTR g_gp_tok;

static int load_gdiplus(void)
{
    if (g_gp_mod) return 1;
    g_gp_mod = LoadLibraryA("gdiplus.dll");
    if (!g_gp_mod) { CHECK(0, "LoadLibrary(gdiplus.dll)"); return 0; }
#define GP(n) p##n = (void *)GetProcAddress(g_gp_mod, #n); if (!p##n) { CHECK(0, "missing %s", #n); return 0; }
    GP(GdiplusStartup); GP(GdiplusShutdown);
    GP(GdipCreateBitmapFromScan0); GP(GdipLoadImageFromStream); GP(GdipCreateBitmapFromStream);
    GP(GdipSaveImageToStream); GP(GdipDisposeImage);
    GP(GdipCreateMetafileFromStream); GP(GdipGetMetafileHeaderFromStream);
    GP(GdipRecordMetafile); GP(GdipRecordMetafileStream); GP(GdipRecordMetafileStreamI);
    GP(GdipConvertToEmfPlusToStream);
    GP(GdipGetImageGraphicsContext); GP(GdipDeleteGraphics);
    GP(GdipDrawImageRectI); GP(GdipBitmapSetPixel); GP(GdipBitmapGetPixel);
#undef GP
    GpStartupIn in = { 1, NULL, FALSE, FALSE };
    if (pGdiplusStartup(&g_gp_tok, &in, NULL) != GP_Ok) { CHECK(0, "GdiplusStartup"); return 0; }
    return 1;
}

/* ---- simple in-memory guest IStream (all 14 vtable slots populated) ---- */
typedef struct {
    IStream iface;
    LONG ref;
    BYTE *buf;
    ULONG len, cap, pos;
    ULONG reads, writes, seeks, stats;
} mem_stream;

static HRESULT STDMETHODCALLTYPE ms_qi(IStream *s, REFIID riid, void **ppv)
{
    (void)riid;
    *ppv = s;
    ((mem_stream *)s)->ref++;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE ms_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((mem_stream *)s)->ref); }
static ULONG STDMETHODCALLTYPE ms_release(IStream *s) { return (ULONG)InterlockedDecrement(&((mem_stream *)s)->ref); }
static HRESULT STDMETHODCALLTYPE ms_read(IStream *s, void *pv, ULONG cb, ULONG *pcb)
{
    mem_stream *m = (mem_stream *)s;
    m->reads++;
    ULONG avail = m->pos < m->len ? m->len - m->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(pv, m->buf + m->pos, n);
    m->pos += n;
    if (pcb) *pcb = n;
    return n == cb ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE ms_write(IStream *s, const void *pv, ULONG cb, ULONG *pcb)
{
    mem_stream *m = (mem_stream *)s;
    m->writes++;
    if (m->pos + cb > m->cap) {
        ULONG nc = m->cap ? m->cap * 2 : 4096;
        while (nc < m->pos + cb) nc *= 2;
        BYTE *nb = (BYTE *)realloc(m->buf, nc);
        if (!nb) return E_OUTOFMEMORY;
        m->buf = nb; m->cap = nc;
    }
    if (cb) memcpy(m->buf + m->pos, pv, cb);
    m->pos += cb;
    if (m->pos > m->len) m->len = m->pos;
    if (pcb) *pcb = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *np)
{
    mem_stream *m = (mem_stream *)s;
    m->seeks++;
    LONGLONG base = origin == STREAM_SEEK_SET ? 0 : origin == STREAM_SEEK_CUR ? (LONGLONG)m->pos : (LONGLONG)m->len;
    LONGLONG dst = base + move.QuadPart;
    if (dst < 0) return STG_E_INVALIDFUNCTION;
    m->pos = (ULONG)dst;
    if (np) np->QuadPart = m->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_copyto(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_stat(IStream *s, STATSTG *st, DWORD f)
{
    mem_stream *m = (mem_stream *)s;
    (void)f;
    m->stats++;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = m->len;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_clone(IStream *s, IStream **o) { (void)s; (void)o; return E_NOTIMPL; }

static IStreamVtbl g_ms_vtbl = {
    ms_qi, ms_addref, ms_release, ms_read, ms_write, ms_seek,
    ms_setsize, ms_copyto, ms_commit, ms_revert, ms_lock, ms_lock,
    ms_stat, ms_clone
};

static void ms_init(mem_stream *m)
{
    memset(m, 0, sizeof *m);
    m->iface.lpVtbl = &g_ms_vtbl;
    m->ref = 1;
}

/* ---- H10G-16: GDI+ stream COM probing + AppCall ---- */
static void test_h16(void)
{
    if (!load_gdiplus()) return;
    static const GUID png_clsid = { 0x557cf406, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };

    /* 3 malformed guest IStream pointers: unmapped ptr, bad vtable ptr, NULL slot in vtable */
    IStream *bogus_ptr = (IStream *)(uintptr_t)0x12345;
    struct { void *vtbl; } bad_vtbl_obj = { (void *)(uintptr_t)0x12345 };
    IStreamVtbl sparse_vtbl = g_ms_vtbl;
    sparse_vtbl.Stat = NULL;
    struct { IStreamVtbl *vtbl; } null_slot_obj = { &sparse_vtbl };
    IStream *bad_streams[3] = { bogus_ptr, (IStream *)&bad_vtbl_obj, (IStream *)&null_slot_obj };

    void *valid_bmp = NULL;
    CHECK(pGdipCreateBitmapFromScan0(2, 2, 0, GP_PF_32bppARGB, NULL, &valid_bmp) == GP_Ok && valid_bmp, "valid_bmp");
    pGdipBitmapSetPixel(valid_bmp, 0, 0, 0xFF112233u);

    HDC ref_dc = CreateCompatibleDC(NULL);
    GpRectF rf = { 0, 0, 16, 16 };
    GpRectI ri = { 0, 0, 16, 16 };
    void *emf_mf = NULL, *gfx = NULL;
    CHECK(pGdipRecordMetafile(ref_dc, GP_EmfTypeEmfOnly, &rf, GP_UnitPixel, NULL, &emf_mf) == GP_Ok && emf_mf, "record emf");
    CHECK(pGdipGetImageGraphicsContext(emf_mf, &gfx) == GP_Ok && gfx, "emf gfx");
    pGdipDeleteGraphics(gfx);
    void *bmp_gfx = NULL;
    CHECK(pGdipGetImageGraphicsContext(valid_bmp, &bmp_gfx) == GP_Ok && bmp_gfx, "bmp gfx");

    for (int i = 0; i < 3; i++) {
        IStream *bad = bad_streams[i];
        void *out = (void *)(uintptr_t)0xdeadbeef;
        GpMetaHeader hdr;
        INT conv_failed = 0;

        CHECK(pGdipLoadImageFromStream(bad, &out) == GP_InvalidParameter && out == NULL, "LoadImageFromStream[%d]", i);
        out = (void *)(uintptr_t)0xdeadbeef;
        CHECK(pGdipCreateBitmapFromStream(bad, &out) == GP_InvalidParameter && out == NULL, "CreateBitmapFromStream[%d]", i);
        CHECK(pGdipSaveImageToStream(valid_bmp, bad, &png_clsid, NULL) == GP_InvalidParameter, "SaveImageToStream[%d]", i);
        out = (void *)(uintptr_t)0xdeadbeef;
        CHECK(pGdipCreateMetafileFromStream(bad, &out) == GP_InvalidParameter && out == NULL, "CreateMetafileFromStream[%d]", i);
        CHECK(pGdipGetMetafileHeaderFromStream(bad, &hdr) == GP_InvalidParameter, "GetMetafileHeaderFromStream[%d]", i);
        out = (void *)(uintptr_t)0xdeadbeef;
        CHECK(pGdipRecordMetafileStream(bad, ref_dc, GP_EmfTypeEmfPlusOnly, &rf, GP_UnitPixel, NULL, &out) == GP_InvalidParameter && out == NULL, "RecordMetafileStream[%d]", i);
        out = (void *)(uintptr_t)0xdeadbeef;
        CHECK(pGdipRecordMetafileStreamI(bad, ref_dc, GP_EmfTypeEmfPlusOnly, &ri, GP_UnitPixel, NULL, &out) == GP_InvalidParameter && out == NULL, "RecordMetafileStreamI[%d]", i);
        out = (void *)(uintptr_t)0xdeadbeef;
        CHECK(pGdipConvertToEmfPlusToStream(bmp_gfx, emf_mf, &conv_failed, bad, GP_EmfTypeEmfPlusOnly, NULL, &out) == GP_InvalidParameter, "ConvertToEmfPlusToStream[%d]", i);
    }

    /* Positive path: valid guest IStream save -> load -> dispose (refcount returns to 1) */
    mem_stream png_s;
    ms_init(&png_s);
    CHECK(pGdipSaveImageToStream(valid_bmp, &png_s.iface, &png_clsid, NULL) == GP_Ok && png_s.len > 16, "SaveImageToStream valid");
    void *loaded = NULL;
    CHECK(pGdipCreateBitmapFromStream(&png_s.iface, &loaded) == GP_Ok && loaded, "CreateBitmapFromStream valid");
    DWORD px = 0;
    CHECK(pGdipBitmapGetPixel(loaded, 0, 0, &px) == GP_Ok && px == 0xFF112233u, "loaded pixel=0x%08lx", (unsigned long)px);
    CHECK(pGdipDisposeImage(loaded) == GP_Ok, "dispose loaded");
    CHECK(png_s.ref == 1, "png_s ref=%ld", (long)png_s.ref);
    free(png_s.buf);

    /* Positive path: RecordMetafileStream -> end recording -> CreateMetafileFromStream -> ConvertToEmfPlusToStream */
    mem_stream mf_s, conv_s;
    ms_init(&mf_s); ms_init(&conv_s);
    void *rec_mf = NULL, *rec_g = NULL;
    CHECK(pGdipRecordMetafileStream(&mf_s.iface, ref_dc, GP_EmfTypeEmfPlusOnly, &rf, GP_UnitPixel, NULL, &rec_mf) == GP_Ok && rec_mf, "RecordMetafileStream valid");
    CHECK(pGdipGetImageGraphicsContext(rec_mf, &rec_g) == GP_Ok && rec_g, "rec_g");
    pGdipDeleteGraphics(rec_g);
    CHECK(mf_s.len >= 88 && mf_s.writes > 0, "mf_s wrote len=%lu", (unsigned long)mf_s.len);
    CHECK(pGdipDisposeImage(rec_mf) == GP_Ok && mf_s.ref == 1, "dispose rec_mf ref=%ld", (long)mf_s.ref);
    GpMetaHeader mh = { { 0 } };
    CHECK(pGdipGetMetafileHeaderFromStream(&mf_s.iface, &mh) == GP_Ok, "GetMetafileHeaderFromStream valid");
    void *reloaded_mf = NULL;
    CHECK(pGdipCreateMetafileFromStream(&mf_s.iface, &reloaded_mf) == GP_Ok && reloaded_mf, "CreateMetafileFromStream valid");
    pGdipDisposeImage(reloaded_mf);
    INT cf = 0;
    void *conv_mf = NULL;
    CHECK(pGdipConvertToEmfPlusToStream(bmp_gfx, emf_mf, &cf, &conv_s.iface, GP_EmfTypeEmfPlusOnly, NULL, &conv_mf) == GP_Ok && conv_mf && conv_s.len >= 88, "ConvertToEmfPlusToStream valid");
    if (conv_mf) pGdipDisposeImage(conv_mf);
    free(mf_s.buf); free(conv_s.buf);

    pGdipDeleteGraphics(bmp_gfx);
    pGdipDisposeImage(emf_mf);
    pGdipDisposeImage(valid_bmp);
    DeleteDC(ref_dc);
}

/* ---- H10G-17 Part A: CreateDIBPatternBrushPt off-lock + fallible OOM ---- */
static void test_h17_gdi(int oom_mode)
{
    /* 1. Valid 4x4 32bpp DIB_RGB_COLORS + 4x4 8bpp DIB_PAL_COLORS */
    struct { BITMAPINFOHEADER h; DWORD px[16]; } dib32;
    memset(&dib32, 0, sizeof dib32);
    dib32.h.biSize = sizeof(BITMAPINFOHEADER);
    dib32.h.biWidth = 4; dib32.h.biHeight = -4; dib32.h.biPlanes = 1; dib32.h.biBitCount = 32;
    for (int i = 0; i < 16; i++) dib32.px[i] = 0x00112233u; /* BGR -> RGB(0x11, 0x22, 0x33) */
    HBRUSH br32 = CreateDIBPatternBrushPt(&dib32, DIB_RGB_COLORS);
    CHECK(br32 != NULL, "valid 32bpp DIB brush");
    if (br32) {
        HDC dc = CreateCompatibleDC(NULL);
        BITMAPINFO bmi = { { sizeof(BITMAPINFOHEADER), 4, -4, 1, 32, BI_RGB } };
        void *bits = NULL;
        HBITMAP bm = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
        HGDIOBJ ob = SelectObject(dc, bm), obr = SelectObject(dc, br32);
        PatBlt(dc, 0, 0, 4, 4, PATCOPY);
        COLORREF c = GetPixel(dc, 1, 1);
        CHECK(c == RGB(0x11, 0x22, 0x33), "dib32 pixel=0x%06lx", (unsigned long)c);
        SelectObject(dc, obr); SelectObject(dc, ob);
        DeleteObject(bm); DeleteDC(dc); DeleteObject(br32);
    }

    struct { BITMAPINFOHEADER h; WORD idx[256]; BYTE px[16]; } dib8;
    memset(&dib8, 0, sizeof dib8);
    dib8.h.biSize = sizeof(BITMAPINFOHEADER);
    dib8.h.biWidth = 4; dib8.h.biHeight = -4; dib8.h.biPlanes = 1; dib8.h.biBitCount = 8;
    dib8.idx[0] = 0; dib8.idx[1] = 19; /* white in default palette */
    memset(dib8.px, 1, sizeof dib8.px);
    HBRUSH br8 = CreateDIBPatternBrushPt(&dib8, DIB_PAL_COLORS);
    CHECK(br8 != NULL, "valid 8bpp DIB_PAL_COLORS brush");
    if (br8) DeleteObject(br8);

    /* 2. Truncated huge packed DIB: header mapped right before PAGE_NOACCESS guard -> ERROR_INVALID_PARAMETER, no alloc */
    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 2 * 65536, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(pg != NULL, "VirtualAlloc reserve");
    if (pg) {
        CHECK(VirtualAlloc(pg, 65536, MEM_COMMIT, PAGE_READWRITE) == pg, "commit first 64K");
        BITMAPINFOHEADER *hdr = (BITMAPINFOHEADER *)(pg + 65536 - sizeof(BITMAPINFOHEADER));
        memset(hdr, 0, sizeof *hdr);
        hdr->biSize = sizeof(BITMAPINFOHEADER);
        hdr->biWidth = 8192; hdr->biHeight = 8192; hdr->biPlanes = 1; hdr->biBitCount = 32;
        SetLastError(0);
        HBRUSH bad = CreateDIBPatternBrushPt(hdr, DIB_RGB_COLORS);
        CHECK(bad == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "truncated huge DIB err=%lu", (unsigned long)GetLastError());
        if (bad) DeleteObject(bad);
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    /* 3. OOM mode (under prlimit --as): tighten VA with VirtualAlloc(MEM_RESERVE) leaving 64 MiB headroom,
     * then 8192x8192 1bpp DIB_PAL_COLORS (8 MiB guest -> 256 MiB pattern + 128 MiB pal_idxs) and CreatePatternBrush
     * must fail cleanly with ERROR_NOT_ENOUGH_MEMORY instead of throwing std::bad_alloc / SIGABRT. */
    if (oom_mode) {
        size_t hdr_sz = sizeof(BITMAPINFOHEADER) + 2 * sizeof(WORD);
        size_t bits_sz = 1024u * 8192u; /* 8 MiB */
        BYTE *buf = (BYTE *)VirtualAlloc(NULL, hdr_sz + bits_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc 8 MiB packed DIB");
        HBITMAP bm1 = CreateBitmap(8192, 8192, 1, 1, NULL);
        CHECK(bm1 != NULL, "CreateBitmap 8192x8192 1bpp");

        static void *held[4096];
        size_t nheld = 0;
        void *room = VirtualAlloc(NULL, 64u << 20, MEM_RESERVE, PAGE_NOACCESS);
        for (size_t mb = 1024; mb; mb /= 2) {
            while (nheld < sizeof(held) / sizeof(held[0])) {
                void *p = VirtualAlloc(NULL, mb << 20, MEM_RESERVE, PAGE_NOACCESS);
                if (!p) break;
                held[nheld++] = p;
            }
        }
        CHECK(room != NULL && nheld > 0, "tightened VA nheld=%u", (unsigned)nheld);
        if (room) VirtualFree(room, 0, MEM_RELEASE);

        if (buf) {
            BITMAPINFOHEADER *h = (BITMAPINFOHEADER *)buf;
            h->biSize = sizeof(BITMAPINFOHEADER);
            h->biWidth = 8192; h->biHeight = -8192; h->biPlanes = 1; h->biBitCount = 1;
            WORD *pal = (WORD *)(buf + sizeof(BITMAPINFOHEADER));
            pal[0] = 0; pal[1] = 1;
            SetLastError(0);
            HBRUSH oom_br = CreateDIBPatternBrushPt(buf, DIB_PAL_COLORS);
            CHECK(oom_br == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
                  "OOM CreateDIBPatternBrushPt br=%p err=%lu", (void *)oom_br, (unsigned long)GetLastError());
            if (oom_br) DeleteObject(oom_br);
        }
        if (bm1) {
            SetLastError(0);
            HBRUSH pbr = CreatePatternBrush(bm1);
            CHECK(pbr == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
                  "OOM CreatePatternBrush br=%p err=%lu", (void *)pbr, (unsigned long)GetLastError());
            if (pbr) DeleteObject(pbr);
        }

        while (nheld) VirtualFree(held[--nheld], 0, MEM_RELEASE);
        if (bm1) DeleteObject(bm1);
        if (buf) VirtualFree(buf, 0, MEM_RELEASE);
    }
}

/* ---- H10G-17 Part B: GDI+ emit_obj_image when source_pbgra() fails ---- */
static void test_h17_meta(void)
{
    if (!load_gdiplus()) return;
    HDC ref_dc = CreateCompatibleDC(NULL);
    GpRectF rf = { 0, 0, 32, 32 };
    void *mf = NULL, *g = NULL;
    CHECK(pGdipRecordMetafile(ref_dc, GP_EmfTypeEmfPlusOnly, &rf, GP_UnitPixel, NULL, &mf) == GP_Ok && mf, "record emf+");
    CHECK(pGdipGetImageGraphicsContext(mf, &g) == GP_Ok && g, "emf+ gfx");

    /* 1bpp Scan0 bitmaps whose source_pbgra() returns NULL:
     *   a) w = 0x20000000, h = 1 -> w > 0x1fffffff; w*h*4 = 2 GiB (aborts on i386!)
     *   b) w = 10000000, h = 1000 -> w*h*4 = 40 GiB (aborts on x64!) */
    static BYTE dummy[16];
    void *huge1 = NULL, *huge2 = NULL;
    CHECK(pGdipCreateBitmapFromScan0(0x20000000, 1, 0x04000000, GP_PF_1bppIndexed, dummy, &huge1) == GP_Ok && huge1, "huge1");
    CHECK(pGdipCreateBitmapFromScan0(10000000, 1000, 1250000, GP_PF_1bppIndexed, dummy, &huge2) == GP_Ok && huge2, "huge2");
    if (huge1) {
        pGdipDrawImageRectI(g, huge1, 0, 0, 8, 8);
        pGdipDisposeImage(huge1);
    }
    if (huge2) {
        pGdipDrawImageRectI(g, huge2, 0, 0, 8, 8);
        pGdipDisposeImage(huge2);
    }

    /* Negative-stride overflow / wrap cases (i386 signed intptr_t overflow & pointer underflow):
     * (1, 4, -0x40000000) overflows intptr_t at y=3 on i386; (1, 2, -0x7FFFFFFC) wraps below 0 */
    void *neg_ovf1 = NULL, *neg_ovf2 = NULL;
    CHECK(pGdipCreateBitmapFromScan0(1, 4, -0x40000000, GP_PF_32bppPARGB, dummy, &neg_ovf1) == GP_Ok && neg_ovf1, "neg_ovf1");
    CHECK(pGdipCreateBitmapFromScan0(1, 2, -0x7FFFFFFC, GP_PF_32bppPARGB, dummy, &neg_ovf2) == GP_Ok && neg_ovf2, "neg_ovf2");
    if (neg_ovf1) {
        pGdipDrawImageRectI(g, neg_ovf1, 0, 0, 8, 8);
        pGdipDisposeImage(neg_ovf1);
    }
    if (neg_ovf2) {
        pGdipDrawImageRectI(g, neg_ovf2, 0, 0, 8, 8);
        pGdipDisposeImage(neg_ovf2);
    }

    /* Positive path: valid 4x4 top-down AND bottom-up PF_32bppPARGB bitmap recorded and played back */
    DWORD bu_px[16];
    for (int i = 0; i < 16; i++) bu_px[i] = 0xFF00AA55u;
    void *bu_bm = NULL;
    CHECK(pGdipCreateBitmapFromScan0(4, 4, -16, GP_PF_32bppPARGB, (BYTE *)&bu_px[12], &bu_bm) == GP_Ok && bu_bm, "bu_bm");
    if (bu_bm) {
        CHECK(pGdipDrawImageRectI(g, bu_bm, 0, 0, 16, 16) == GP_Ok, "draw bu_bm into emf+");
        pGdipDisposeImage(bu_bm);
    }
    pGdipDeleteGraphics(g);

    void *dst = NULL, *dg = NULL;
    CHECK(pGdipCreateBitmapFromScan0(16, 16, 0, GP_PF_32bppARGB, NULL, &dst) == GP_Ok && dst, "dst");
    CHECK(pGdipGetImageGraphicsContext(dst, &dg) == GP_Ok && dg, "dg");
    CHECK(pGdipDrawImageRectI(dg, mf, 0, 0, 16, 16) == GP_Ok, "play mf");
    pGdipDeleteGraphics(dg);
    DWORD got = 0;
    CHECK(pGdipBitmapGetPixel(dst, 4, 4, &got) == GP_Ok && got == 0xFF00AA55u, "played pixel=0x%08lx", (unsigned long)got);
    pGdipDisposeImage(dst);
    pGdipDisposeImage(mf);
    DeleteDC(ref_dc);
}

/* ---- H10G-18: GetKerningPairsA unprobed guest output memcpy ---- */
static void test_h18(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    const char *faces[] = { "Arial", "Liberation Sans", "DejaVu Sans", "Times New Roman", "Calibri", "Tahoma", NULL };
    HFONT sel = NULL;
    DWORD total = 0;
    for (int i = 0; faces[i]; i++) {
        HFONT f = CreateFontA(-24, 0, 0, 0, FW_NORMAL, 0, 0, 0, ANSI_CHARSET, 0, 0, 0, 0, faces[i]);
        if (!f) continue;
        HGDIOBJ old = SelectObject(dc, f);
        DWORD n = GetKerningPairsA(dc, 0, NULL);
        if (n > 0) { sel = f; total = n; break; }
        SelectObject(dc, old);
        DeleteObject(f);
    }
    CHECK(total > 0, "found font with ANSI kerning pairs (total=%lu)", (unsigned long)total);
    if (total > 0) {
        /* 1. Unmapped pointer -> must return 0 without crashing, preserving LastError */
        SetLastError(0x1234u);
        DWORD r1 = GetKerningPairsA(dc, total, (LPKERNINGPAIR)(uintptr_t)0x12345);
        CHECK(r1 == 0 && GetLastError() == 0x1234u, "unmapped pairs r=%lu err=%#lx", (unsigned long)r1, (unsigned long)GetLastError());

        /* 2. PAGE_READONLY buffer -> must return 0 without crashing */
        void *ro = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro != NULL, "VirtualAlloc ro");
        if (ro) {
            DWORD oldp = 0;
            VirtualProtect(ro, 65536, PAGE_READONLY, &oldp);
            SetLastError(0x5678u);
            DWORD r2 = GetKerningPairsA(dc, 1, (LPKERNINGPAIR)ro);
            CHECK(r2 == 0 && GetLastError() == 0x5678u, "readonly pairs r=%lu err=%#lx", (unsigned long)r2, (unsigned long)GetLastError());
            VirtualFree(ro, 0, MEM_RELEASE);
        }

        /* 3. Valid buffer -> succeeds and returns exact count */
        KERNINGPAIR *kp = (KERNINGPAIR *)calloc(total, sizeof(KERNINGPAIR));
        DWORD r3 = GetKerningPairsA(dc, total, kp);
        CHECK(r3 == total, "valid pairs r=%lu expected=%lu", (unsigned long)r3, (unsigned long)total);
        free(kp);
    }
    if (sel) DeleteObject(sel);
    DeleteDC(dc);
}

/* ---- H10G-19: Vulkan copy_img_to_buf_filtered / copy_img_to_buf2_filtered ---- */
static void test_h19(void)
{
    if (!vk_init()) { printf("SKIP h19: no vulkan\n"); return; }
    LOAD(NULL, vkCreateInstance);
    if (!vkCreateInstance) { printf("SKIP h19: no vkCreateInstance\n"); return; }
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h10_w3e", 1, "tt", 1, VK_API_VERSION_1_3 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS) {
        ai.apiVersion = VK_API_VERSION_1_1;
        if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS) { printf("SKIP h19: vkCreateInstance failed\n"); return; }
    }
    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr);
    LOAD(inst, vkDestroyInstance);
    uint32_t npd = 0;
    vkEnumeratePhysicalDevices(inst, &npd, NULL);
    if (!npd) { vkDestroyInstance(inst, NULL); printf("SKIP h19: no physical device\n"); return; }
    VkPhysicalDevice pds[16];
    if (npd > 16) npd = 16;
    vkEnumeratePhysicalDevices(inst, &npd, pds);

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 0, NULL, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    CHECK(vkCreateDevice(pds[0], &dci, NULL, &dev) == VK_SUCCESS && dev, "vkCreateDevice");
    if (!dev) { vkDestroyInstance(inst, NULL); return; }

#define DLOAD(f) PFN_##f f = (PFN_##f)vkGetDeviceProcAddr(dev, #f)
    DLOAD(vkDestroyDevice); DLOAD(vkCreateCommandPool); DLOAD(vkDestroyCommandPool);
    DLOAD(vkAllocateCommandBuffers); DLOAD(vkBeginCommandBuffer); DLOAD(vkEndCommandBuffer);
    DLOAD(vkCreateImage); DLOAD(vkDestroyImage); DLOAD(vkCreateBuffer); DLOAD(vkDestroyBuffer);
    DLOAD(vkGetImageMemoryRequirements); DLOAD(vkGetBufferMemoryRequirements);
    DLOAD(vkAllocateMemory); DLOAD(vkFreeMemory);
    DLOAD(vkBindImageMemory); DLOAD(vkBindBufferMemory);
    DLOAD(vkCmdCopyImageToBuffer); DLOAD(vkCmdCopyImageToBuffer2);
#undef DLOAD

    VkCommandPoolCreateInfo cpci = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, 0, 0 };
    VkCommandPool pool = VK_NULL_HANDLE;
    VkCommandBuffer cb = VK_NULL_HANDLE;
    CHECK(vkCreateCommandPool(dev, &cpci, NULL, &pool) == VK_SUCCESS, "vkCreateCommandPool");
    VkCommandBufferAllocateInfo cbai = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, pool, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1 };
    CHECK(vkAllocateCommandBuffers(dev, &cbai, &cb) == VK_SUCCESS, "vkAllocateCommandBuffers");

    VkImageCreateInfo imci = {
        VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, NULL, 0, VK_IMAGE_TYPE_2D, VK_FORMAT_R8G8B8A8_UNORM,
        { 16, 16, 1 }, 1, 1, VK_SAMPLE_COUNT_1_BIT, VK_IMAGE_TILING_OPTIMAL,
        VK_IMAGE_USAGE_TRANSFER_SRC_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL, VK_IMAGE_LAYOUT_UNDEFINED
    };
    VkImage img = VK_NULL_HANDLE;
    CHECK(vkCreateImage(dev, &imci, NULL, &img) == VK_SUCCESS, "vkCreateImage");

    VkBufferCreateInfo bci = {
        VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, NULL, 0, 4096,
        VK_BUFFER_USAGE_TRANSFER_DST_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL
    };
    VkBuffer buf = VK_NULL_HANDLE;
    CHECK(vkCreateBuffer(dev, &bci, NULL, &buf) == VK_SUCCESS, "vkCreateBuffer");

    VkMemoryRequirements img_req = { 0 }, buf_req = { 0 };
    vkGetImageMemoryRequirements(dev, img, &img_req);
    vkGetBufferMemoryRequirements(dev, buf, &buf_req);
    uint32_t img_mt = 0, buf_mt = 0;
    while (img_mt < 32 && !(img_req.memoryTypeBits & (1u << img_mt))) img_mt++;
    while (buf_mt < 32 && !(buf_req.memoryTypeBits & (1u << buf_mt))) buf_mt++;
    VkMemoryAllocateInfo img_ai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, NULL, img_req.size ? img_req.size : 4096, img_mt };
    VkMemoryAllocateInfo buf_ai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, NULL, buf_req.size ? buf_req.size : 4096, buf_mt };
    VkDeviceMemory img_mem = VK_NULL_HANDLE, buf_mem = VK_NULL_HANDLE;
    CHECK(vkAllocateMemory(dev, &img_ai, NULL, &img_mem) == VK_SUCCESS && img_mem, "vkAllocateMemory img");
    CHECK(vkAllocateMemory(dev, &buf_ai, NULL, &buf_mem) == VK_SUCCESS && buf_mem, "vkAllocateMemory buf");
    CHECK(vkBindImageMemory(dev, img, img_mem, 0) == VK_SUCCESS, "vkBindImageMemory");
    CHECK(vkBindBufferMemory(dev, buf, buf_mem, 0) == VK_SUCCESS, "vkBindBufferMemory");

    VkCommandBufferBeginInfo bi = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, 0, NULL };
    CHECK(vkBeginCommandBuffer(cb, &bi) == VK_SUCCESS, "vkBeginCommandBuffer");

    /* 1. Huge regionCount (0x20000000) with PLANE_1_BIT on element 0 -> triggers copy_img_to_buf_filtered;
     *    before fix: std::vector::reserve(0x20000000) throws std::bad_alloc -> SIGABRT! */
    VkBufferImageCopy bad_reg;
    memset(&bad_reg, 0, sizeof bad_reg);
    bad_reg.imageSubresource.aspectMask = VK_IMAGE_ASPECT_PLANE_1_BIT;
    bad_reg.imageSubresource.layerCount = 1;
    bad_reg.imageExtent.width = 1; bad_reg.imageExtent.height = 1; bad_reg.imageExtent.depth = 1;
    vkCmdCopyImageToBuffer(cb, img, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, buf, 0x20000000u, &bad_reg);

    /* 2. Same for vkCmdCopyImageToBuffer2 if available */
    if (vkCmdCopyImageToBuffer2) {
        VkBufferImageCopy2 bad_reg2;
        memset(&bad_reg2, 0, sizeof bad_reg2);
        bad_reg2.sType = VK_STRUCTURE_TYPE_BUFFER_IMAGE_COPY_2;
        bad_reg2.imageSubresource.aspectMask = VK_IMAGE_ASPECT_PLANE_1_BIT;
        bad_reg2.imageSubresource.layerCount = 1;
        bad_reg2.imageExtent.width = 1; bad_reg2.imageExtent.height = 1; bad_reg2.imageExtent.depth = 1;
        VkCopyImageToBufferInfo2 ci2 = {
            VK_STRUCTURE_TYPE_COPY_IMAGE_TO_BUFFER_INFO_2, NULL,
            img, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, buf, 0x20000000u, &bad_reg2
        };
        vkCmdCopyImageToBuffer2(cb, &ci2);
    }

    /* 3. Positive stack-buffer (<= 16) and heap-buffer (> 16) filtered multiplanar region arrays */
    VkBufferImageCopy regs[20];
    memset(regs, 0, sizeof regs);
    for (int i = 0; i < 20; i++) {
        regs[i].imageSubresource.aspectMask = (i == 0) ? VK_IMAGE_ASPECT_PLANE_1_BIT : VK_IMAGE_ASPECT_COLOR_BIT;
        regs[i].imageSubresource.layerCount = 1;
        regs[i].imageExtent.width = 1; regs[i].imageExtent.height = 1; regs[i].imageExtent.depth = 1;
    }
    vkCmdCopyImageToBuffer(cb, img, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, buf, 2, regs);   /* stack path */
    vkCmdCopyImageToBuffer(cb, img, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, buf, 20, regs);  /* heap path */
    if (vkCmdCopyImageToBuffer2) {
        VkBufferImageCopy2 regs2[20];
        memset(regs2, 0, sizeof regs2);
        for (int i = 0; i < 20; i++) {
            regs2[i].sType = VK_STRUCTURE_TYPE_BUFFER_IMAGE_COPY_2;
            regs2[i].imageSubresource.aspectMask = (i == 0) ? VK_IMAGE_ASPECT_PLANE_1_BIT : VK_IMAGE_ASPECT_COLOR_BIT;
            regs2[i].imageSubresource.layerCount = 1;
            regs2[i].imageExtent.width = 1; regs2[i].imageExtent.height = 1; regs2[i].imageExtent.depth = 1;
        }
        VkCopyImageToBufferInfo2 ci2a = { VK_STRUCTURE_TYPE_COPY_IMAGE_TO_BUFFER_INFO_2, NULL, img, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, buf, 2, regs2 };
        VkCopyImageToBufferInfo2 ci2b = { VK_STRUCTURE_TYPE_COPY_IMAGE_TO_BUFFER_INFO_2, NULL, img, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, buf, 20, regs2 };
        vkCmdCopyImageToBuffer2(cb, &ci2a);
        vkCmdCopyImageToBuffer2(cb, &ci2b);
    }

    CHECK(vkEndCommandBuffer(cb) == VK_SUCCESS, "vkEndCommandBuffer");
    vkDestroyBuffer(dev, buf, NULL);
    vkDestroyImage(dev, img, NULL);
    if (buf_mem) vkFreeMemory(dev, buf_mem, NULL);
    if (img_mem) vkFreeMemory(dev, img_mem, NULL);
    vkDestroyCommandPool(dev, pool, NULL);
    vkDestroyDevice(dev, NULL);
    vkDestroyInstance(inst, NULL);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "all";
    if (!strcmp(mode, "all") || !strcmp(mode, "h16")) test_h16();
    if (!strcmp(mode, "all") || !strcmp(mode, "h17_gdi")) test_h17_gdi(0);
    if (!strcmp(mode, "h17_oom")) test_h17_gdi(1);
    if (!strcmp(mode, "all") || !strcmp(mode, "h17_meta")) test_h17_meta();
    if (!strcmp(mode, "all") || !strcmp(mode, "h18")) test_h18();
    if (!strcmp(mode, "all") || !strcmp(mode, "h19")) test_h19();
    if (g_gp_mod && pGdiplusShutdown) pGdiplusShutdown(g_gp_tok);
    if (fails) { printf("TEST_H10_W3E_GDI_VK_1440 FAIL (%d)\n", fails); return 1; }
    printf("TEST_H10_W3E_GDI_VK_1440 OK\n");
    return 0;
}
