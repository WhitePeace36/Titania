/*
 * Regression test for Hunt-13 Wave 10A-3 (H13P-16, H13P-19):
 *   H13P-16: GDI+/Metafile SEH unwind safety (src/gdiplus_metafile.cpp, src/metafile.cpp):
 *     - EnumEnhMetaFile: AppCall + UnwindUndo frees object table & heap copy on SEH unwind
 *       while preserving Win11 SaveDC==2 / GdiIsPlayMetafileDC==TRUE semantics
 *     - EnumMetaFile: AppCall + UnwindUndo restores DC pen/brush/font + deletes object table
 *     - GdipCreateMetafileFromStream (read_stream): UnwindUndo frees wic_buf on Read() SEH
 *     - GdipRecordMetafileStream (record): UnwindUndo deletes GpBitmap/rec_dc on AddRef() SEH
 *     - GdipDeleteGraphics (gp_meta_end_recording): finalizes flags & frees HeapBytes on Write() SEH
 *     - GdipConvertToEmfPlusToStream: clears *out & frees GpBitmap + HeapBytes on Write() SEH
 *   H13P-19: non-OOM smoke coverage for nothrow allocation paths across GDI, GDI+, Metafile, Security
 */
#define COBJMACROS
#include <windows.h>
#include <objidl.h>
#include <psapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf(" (err=%lu)\n", (unsigned long)GetLastError()); \
    } \
} while (0)

/* ==== cross-arch SEH helper (same pattern as callback_exceptions_1440.c) ==== */
struct seh_node {
    DWORD expect_code;
    volatile DWORD got_code;
};

#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    if (n->expect_code && r->ExceptionCode != n->expect_code) return ExceptionContinueSearch;
    n->got_code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    if (f->n->expect_code && r->ExceptionCode != f->n->expect_code) return ExceptionContinueSearch;
    f->n->got_code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static SIZE_T get_rss_bytes(void)
{
    PROCESS_MEMORY_COUNTERS pmc;
    memset(&pmc, 0, sizeof pmc);
    pmc.cb = sizeof pmc;
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc))
        return pmc.WorkingSetSize;
    return 0;
}

static DWORD gdi_count(void)
{
    return GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
}

/* ==== GDI+ flat API declarations ==== */
typedef int GpStatus;
enum { GP_Ok = 0, GP_UnitPixel = 2, GP_EmfTypeEmfOnly = 3, GP_EmfTypeEmfPlusOnly = 4, GP_WrapModeTile = 0 };
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GpStartupIn;
typedef struct { float X, Y, Width, Height; } GpRectF;
typedef struct { float X, Y; } GpPointF;

static GpStatus (WINAPI *pGdiplusStartup)(ULONG_PTR *, const GpStartupIn *, void *);
static void     (WINAPI *pGdiplusShutdown)(ULONG_PTR);
static GpStatus (WINAPI *pGdipCreateMetafileFromStream)(IStream *, void **);
static GpStatus (WINAPI *pGdipRecordMetafile)(HDC, INT, const GpRectF *, INT, const WCHAR *, void **);
static GpStatus (WINAPI *pGdipRecordMetafileStream)(IStream *, HDC, INT, const GpRectF *, INT, const WCHAR *, void **);
static GpStatus (WINAPI *pGdipConvertToEmfPlusToStream)(void *, void *, INT *, IStream *, INT, const WCHAR *, void **);
static GpStatus (WINAPI *pGdipGetImageGraphicsContext)(void *, void **);
static GpStatus (WINAPI *pGdipDeleteGraphics)(void *);
static GpStatus (WINAPI *pGdipSaveGraphics)(void *, UINT *);
static GpStatus (WINAPI *pGdipDisposeImage)(void *);
static GpStatus (WINAPI *pGdipGetDC)(void *, HDC *);
static GpStatus (WINAPI *pGdipReleaseDC)(void *, HDC);
static GpStatus (WINAPI *pGdipGetImageFlags)(void *, UINT *);
static GpStatus (WINAPI *pGdipCreateFromHDC)(HDC, void **);
static GpStatus (WINAPI *pGdipCreateLineBrush)(const GpPointF *, const GpPointF *, DWORD, DWORD, INT, void **);
static GpStatus (WINAPI *pGdipCreateBitmapFromScan0)(INT, INT, INT, INT, BYTE *, void **);
static GpStatus (WINAPI *pGdipCreateTexture)(void *, INT, void **);
static GpStatus (WINAPI *pGdipDeleteBrush)(void *);

static HMODULE g_gp_mod;
static ULONG_PTR g_gp_tok;

static int load_gdiplus(void)
{
    g_gp_mod = LoadLibraryA("gdiplus.dll");
    if (!g_gp_mod) { CHECK(0, "LoadLibrary(gdiplus.dll)"); return 0; }
#define GP(n) p##n = (void *)GetProcAddress(g_gp_mod, #n); if (!p##n) { CHECK(0, "missing %s", #n); return 0; }
    GP(GdiplusStartup); GP(GdiplusShutdown);
    GP(GdipCreateMetafileFromStream); GP(GdipRecordMetafile); GP(GdipRecordMetafileStream);
    GP(GdipConvertToEmfPlusToStream); GP(GdipGetImageGraphicsContext); GP(GdipDeleteGraphics); GP(GdipSaveGraphics);
    GP(GdipDisposeImage); GP(GdipGetDC); GP(GdipReleaseDC); GP(GdipGetImageFlags);
    GP(GdipCreateFromHDC); GP(GdipCreateLineBrush); GP(GdipCreateBitmapFromScan0);
    GP(GdipCreateTexture); GP(GdipDeleteBrush);
#undef GP
    GpStartupIn in = { 1, NULL, FALSE, FALSE };
    if (pGdiplusStartup(&g_gp_tok, &in, NULL) != GP_Ok) { CHECK(0, "GdiplusStartup"); return 0; }
    return 1;
}

/* ==== 1. EnumEnhMetaFile SEH unwind ==== */
struct emf_ctx {
    HDC dc;
    HENHMETAFILE hemf;
    RECT rc;
    int objs_seen;
};

static int CALLBACK emf_throw_cb(HDC dc, HANDLETABLE *table, const ENHMETARECORD *rec, int nobjs, LPARAM lp)
{
    struct emf_ctx *ctx = (struct emf_ctx *)lp;
    PlayEnhMetaFileRecord(dc, table, rec, (UINT)nobjs);
    int non_null = 0;
    for (int i = 1; i < nobjs; i++)
        if (table && table->objectHandle[i]) non_null++;
    ctx->objs_seen = non_null;
    if (non_null >= 2)
        RaiseException(0xE0131601u, 0, 0, NULL);
    return 1;
}

static void run_enum_emf(void *arg)
{
    struct emf_ctx *ctx = (struct emf_ctx *)arg;
    EnumEnhMetaFile(ctx->dc, ctx->hemf, emf_throw_cb, ctx, &ctx->rc);
}

static void test_enum_emf_seh(void)
{
    BOOL (WINAPI *pGdiIsPlayMetafileDC)(HDC) =
        (BOOL (WINAPI *)(HDC))GetProcAddress(GetModuleHandleA("gdi32.dll"), "GdiIsPlayMetafileDC");
    CHECK(pGdiIsPlayMetafileDC != NULL, "GdiIsPlayMetafileDC");

    HDC rec = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(rec != NULL, "CreateEnhMetaFileW");
    HPEN pen = CreatePen(PS_SOLID, 2, RGB(200, 10, 20));
    HBRUSH br = CreateSolidBrush(RGB(10, 200, 30));
    SelectObject(rec, pen);
    SelectObject(rec, br);
    Rectangle(rec, 0, 0, 20, 20);
    HENHMETAFILE hemf = CloseEnhMetaFile(rec);
    DeleteObject(pen);
    DeleteObject(br);
    CHECK(hemf != NULL, "CloseEnhMetaFile");

    /* Warm up once */
    {
        HDC dc = CreateCompatibleDC(NULL);
        struct emf_ctx ctx = { dc, hemf, { 0, 0, 20, 20 }, 0 };
        struct seh_node sn = { 0xE0131601u, 0 };
        CHECK(seh_call(run_enum_emf, &ctx, &sn) == 1 && sn.got_code == 0xE0131601u, "emf warmup caught");
        CHECK(ctx.objs_seen >= 2, "emf warmup created %d objs", ctx.objs_seen);
        /* Win11 parity (callback_exceptions_1440): playing==1 and SaveDC==2 stay after EMF SEH unwind */
        CHECK(pGdiIsPlayMetafileDC(dc) == TRUE, "emf unwind keeps playing==TRUE");
        CHECK(SaveDC(dc) == 2, "emf unwind keeps SaveDC==2");
        DeleteDC(dc);
    }

    DWORD before = gdi_count();
    for (int i = 0; i < 20; i++) {
        HDC dc = CreateCompatibleDC(NULL);
        struct emf_ctx ctx = { dc, hemf, { 0, 0, 20, 20 }, 0 };
        struct seh_node sn = { 0xE0131601u, 0 };
        int caught = seh_call(run_enum_emf, &ctx, &sn);
        CHECK(caught == 1 && sn.got_code == 0xE0131601u, "emf iter %d caught", i);
        DeleteDC(dc);
    }
    DWORD after = gdi_count();
    CHECK(after == before, "EnumEnhMetaFile SEH leaked GDI objects: before=%lu after=%lu",
          (unsigned long)before, (unsigned long)after);

    DeleteEnhMetaFile(hemf);
}

/* ==== 2. EnumMetaFile (WMF) SEH unwind ==== */
struct wmf_ctx {
    HDC dc;
    HMETAFILE hmf;
    int objs_seen;
};

static int CALLBACK wmf_throw_cb(HDC dc, HANDLETABLE *table, METARECORD *rec, int nobjs, LPARAM lp)
{
    struct wmf_ctx *ctx = (struct wmf_ctx *)lp;
    PlayMetaFileRecord(dc, table, rec, (UINT)nobjs);
    int non_null = 0;
    for (int i = 0; i < nobjs; i++)
        if (table && table->objectHandle[i]) non_null++;
    ctx->objs_seen = non_null;
    if (non_null >= 2)
        RaiseException(0xE0131602u, 0, 0, NULL);
    return 1;
}

static void run_enum_wmf(void *arg)
{
    struct wmf_ctx *ctx = (struct wmf_ctx *)arg;
    EnumMetaFile(ctx->dc, ctx->hmf, wmf_throw_cb, (LPARAM)ctx);
}

static void test_enum_wmf_seh(void)
{
    HDC rec = CreateMetaFileW(NULL);
    CHECK(rec != NULL, "CreateMetaFileW");
    HPEN pen = CreatePen(PS_SOLID, 2, RGB(10, 20, 200));
    HBRUSH br = CreateSolidBrush(RGB(200, 100, 10));
    SelectObject(rec, pen);
    SelectObject(rec, br);
    Rectangle(rec, 0, 0, 20, 20);
    HMETAFILE hmf = CloseMetaFile(rec);
    DeleteObject(pen);
    DeleteObject(br);
    CHECK(hmf != NULL, "CloseMetaFile");

    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ orig_pen = GetStockObject(WHITE_PEN);
    HGDIOBJ orig_br = GetStockObject(GRAY_BRUSH);
    SelectObject(dc, orig_pen);
    SelectObject(dc, orig_br);

    DWORD before = gdi_count();
    for (int i = 0; i < 20; i++) {
        struct wmf_ctx ctx = { dc, hmf, 0 };
        struct seh_node sn = { 0xE0131602u, 0 };
        int caught = seh_call(run_enum_wmf, &ctx, &sn);
        CHECK(caught == 1 && sn.got_code == 0xE0131602u, "wmf iter %d caught", i);
        CHECK(ctx.objs_seen >= 2, "wmf iter %d created %d objs", i, ctx.objs_seen);
        CHECK(GetCurrentObject(dc, OBJ_PEN) == orig_pen, "wmf iter %d pen restored", i);
        CHECK(GetCurrentObject(dc, OBJ_BRUSH) == orig_br, "wmf iter %d brush restored", i);
    }
    DWORD after = gdi_count();
    CHECK(after == before, "EnumMetaFile SEH leaked GDI objects: before=%lu after=%lu",
          (unsigned long)before, (unsigned long)after);

    DeleteDC(dc);
    DeleteMetaFile(hmf);
}

/* ==== custom throwing IStream for GDI+ metafile SEH tests ==== */
enum {
    TS_THROW_READ2  = 1,
    TS_THROW_ADDREF = 2,
    TS_THROW_WRITE  = 3,
};

typedef struct {
    IStream iface;
    LONG ref;
    int mode;
    DWORD exc_code;
    ULONG fake_size;
    ULONG last_write_cb;
    int read_calls;
} throw_stream;

static HRESULT STDMETHODCALLTYPE ts_qi(IStream *s, REFIID riid, void **ppv)
{
    (void)riid;
    *ppv = s;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE ts_addref(IStream *s)
{
    throw_stream *t = (throw_stream *)s;
    if (t->mode == TS_THROW_ADDREF)
        RaiseException(t->exc_code, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&t->ref);
}
static ULONG STDMETHODCALLTYPE ts_release(IStream *s)
{
    throw_stream *t = (throw_stream *)s;
    return (ULONG)InterlockedDecrement(&t->ref);
}
static HRESULT STDMETHODCALLTYPE ts_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    throw_stream *t = (throw_stream *)s;
    t->read_calls++;
    if (t->read_calls == 1) {
        /* Write a valid 44-byte EMF header prefix so read_stream proceeds to the body loop */
        memset(pv, 0, cb);
        if (cb >= 44) {
            BYTE *b = (BYTE *)pv;
            b[0] = 1;           /* EMR_HEADER */
            b[4] = 88;          /* nSize */
            memcpy(b + 40, " EMF", 4);
        }
        if (pcbRead) *pcbRead = cb;
        return S_OK;
    }
    if (t->mode == TS_THROW_READ2) {
        /* Touch pages inside the allocated wic_buf so leaked buffers show up in RSS */
        ULONG touch = cb < (1u << 20) ? cb : (1u << 20);
        memset(pv, 0x5A, touch);
        RaiseException(t->exc_code, 0, 0, NULL);
    }
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT STDMETHODCALLTYPE ts_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    throw_stream *t = (throw_stream *)s;
    (void)pv; (void)pcbWritten;
    t->last_write_cb = cb;
    if (t->mode == TS_THROW_WRITE)
        RaiseException(t->exc_code, 0, 0, NULL);
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ts_seek(IStream *s, LARGE_INTEGER dlibMove, DWORD dwOrigin, ULARGE_INTEGER *plibNewPosition)
{
    (void)s; (void)dlibMove; (void)dwOrigin;
    if (plibNewPosition) plibNewPosition->QuadPart = 0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ts_setsize(IStream *s, ULARGE_INTEGER libNewSize) { (void)s; (void)libNewSize; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_copyto(IStream *s, IStream *pstm, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)pstm; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ts_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_revert(IStream *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ts_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ts_stat(IStream *s, STATSTG *pstat, DWORD f)
{
    throw_stream *t = (throw_stream *)s;
    (void)f;
    memset(pstat, 0, sizeof *pstat);
    pstat->type = STGTY_STREAM;
    pstat->cbSize.QuadPart = t->fake_size;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ts_clone(IStream *s, IStream **ppstm) { (void)s; *ppstm = NULL; return E_NOTIMPL; }

static IStreamVtbl g_ts_vtbl = {
    ts_qi, ts_addref, ts_release,
    ts_read, ts_write, ts_seek, ts_setsize, ts_copyto,
    ts_commit, ts_revert, ts_lock, ts_unlock, ts_stat, ts_clone
};

static void ts_init(throw_stream *t, int mode, DWORD exc_code, ULONG fake_size)
{
    memset(t, 0, sizeof *t);
    t->iface.lpVtbl = &g_ts_vtbl;
    t->ref = 1;
    t->mode = mode;
    t->exc_code = exc_code;
    t->fake_size = fake_size;
}

/* ==== 3. GdipCreateMetafileFromStream (read_stream) SEH unwind ==== */
struct gp_read_ctx {
    throw_stream *st;
    void *out;
};
static void run_gp_from_stream(void *arg)
{
    struct gp_read_ctx *ctx = (struct gp_read_ctx *)arg;
    ctx->st->read_calls = 0;
    pGdipCreateMetafileFromStream(&ctx->st->iface, &ctx->out);
}

static void test_gdip_read_stream_seh(void)
{
    throw_stream st;
    ts_init(&st, TS_THROW_READ2, 0xE0131603u, 8u * 1024u * 1024u);

    /* Warm up once */
    {
        struct gp_read_ctx ctx = { &st, (void *)(uintptr_t)1 };
        struct seh_node sn = { 0xE0131603u, 0 };
        CHECK(seh_call(run_gp_from_stream, &ctx, &sn) == 1 && sn.got_code == 0xE0131603u,
              "GdipCreateMetafileFromStream warmup caught");
    }

    SIZE_T rss_before = get_rss_bytes();
    for (int i = 0; i < 24; i++) {
        struct gp_read_ctx ctx = { &st, (void *)(uintptr_t)1 };
        struct seh_node sn = { 0xE0131603u, 0 };
        int caught = seh_call(run_gp_from_stream, &ctx, &sn);
        CHECK(caught == 1 && sn.got_code == 0xE0131603u, "read_stream iter %d caught", i);
    }
    SIZE_T rss_after = get_rss_bytes();
    SIZE_T delta = rss_after > rss_before ? rss_after - rss_before : 0;
    /* Without UnwindUndo, 24 x 1 MiB touched (+ 8 MiB mmap each) leaks >= 24 MiB RSS */
    CHECK(delta < 12u * 1024u * 1024u,
          "GdipCreateMetafileFromStream SEH leaked buffer: rss_before=%llu rss_after=%llu delta=%llu",
          (unsigned long long)rss_before, (unsigned long long)rss_after, (unsigned long long)delta);
}

/* ==== 4. GdipRecordMetafileStream AddRef() SEH unwind ==== */
struct gp_rec_ctx {
    throw_stream *st;
    HDC ref_dc;
    void *out;
};
static void run_gp_record_stream(void *arg)
{
    struct gp_rec_ctx *ctx = (struct gp_rec_ctx *)arg;
    GpRectF rf = { 0.0f, 0.0f, 32.0f, 32.0f };
    pGdipRecordMetafileStream(&ctx->st->iface, ctx->ref_dc, GP_EmfTypeEmfPlusOnly, &rf, GP_UnitPixel, NULL, &ctx->out);
}

static void test_gdip_record_addref_seh(void)
{
    HDC ref_dc = CreateCompatibleDC(NULL);
    throw_stream st;
    ts_init(&st, TS_THROW_ADDREF, 0xE0131604u, 0);

    DWORD before = gdi_count();
    for (int i = 0; i < 20; i++) {
        struct gp_rec_ctx ctx = { &st, ref_dc, (void *)(uintptr_t)0x1234 };
        struct seh_node sn = { 0xE0131604u, 0 };
        int caught = seh_call(run_gp_record_stream, &ctx, &sn);
        CHECK(caught == 1 && sn.got_code == 0xE0131604u, "record AddRef iter %d caught", i);
        CHECK(ctx.out == NULL, "record AddRef iter %d out cleared", i);
    }
    DWORD after = gdi_count();
    CHECK(after == before, "GdipRecordMetafileStream AddRef SEH leaked rec_dc: before=%lu after=%lu",
          (unsigned long)before, (unsigned long)after);
    DeleteDC(ref_dc);
}

/* ==== 5. gp_meta_end_recording (GdipDeleteGraphics) Write() SEH unwind ==== */
static void run_gp_del_graphics(void *arg)
{
    pGdipDeleteGraphics(arg);
}

static void test_gdip_finish_recording_write_seh(void)
{
    HDC ref_dc = CreateCompatibleDC(NULL);
    BYTE *payload = (BYTE *)calloc(1, 2u * 1024u * 1024u);
    CHECK(payload != NULL, "calloc payload");
    memset(payload, 0x33, 2u * 1024u * 1024u);

    throw_stream st;
    ts_init(&st, TS_THROW_WRITE, 0xE0131605u, 0);

    /* First verify flags finalized even when Write() raises SEH */
    {
        GpRectF rf = { 0.0f, 0.0f, 16.0f, 16.0f };
        void *mf = NULL, *gr = NULL;
        HDC mhdc = NULL;
        CHECK(pGdipRecordMetafileStream(&st.iface, ref_dc, GP_EmfTypeEmfPlusOnly, &rf, GP_UnitPixel, NULL, &mf) == GP_Ok && mf,
              "GdipRecordMetafileStream warmup");
        CHECK(pGdipGetImageGraphicsContext(mf, &gr) == GP_Ok && gr, "GetImageGraphicsContext warmup");
        CHECK(pGdipGetDC(gr, &mhdc) == GP_Ok && mhdc, "GdipGetDC warmup");
        CHECK(GdiComment(mhdc, 2u * 1024u * 1024u, payload), "GdiComment warmup");
        CHECK(pGdipReleaseDC(gr, mhdc) == GP_Ok, "GdipReleaseDC warmup");
        struct seh_node sn = { 0xE0131605u, 0 };
        CHECK(seh_call(run_gp_del_graphics, gr, &sn) == 1 && sn.got_code == 0xE0131605u, "DeleteGraphics Write SEH caught");
        CHECK(st.last_write_cb >= 2u * 1024u * 1024u, "Write saw 2 MiB EMF: cb=%lu", (unsigned long)st.last_write_cb);
        UINT flags = 0;
        CHECK(pGdipGetImageFlags(mf, &flags) == GP_Ok && (flags & 0x40000u),
              "gp_meta_end_recording finalized flags before Write SEH: flags=0x%x", flags);
        pGdipDisposeImage(mf);
    }

    SIZE_T rss_before = get_rss_bytes();
    for (int i = 0; i < 16; i++) {
        GpRectF rf = { 0.0f, 0.0f, 16.0f, 16.0f };
        void *mf = NULL, *gr = NULL;
        HDC mhdc = NULL;
        CHECK(pGdipRecordMetafileStream(&st.iface, ref_dc, GP_EmfTypeEmfPlusOnly, &rf, GP_UnitPixel, NULL, &mf) == GP_Ok && mf,
              "record stream iter %d", i);
        CHECK(pGdipGetImageGraphicsContext(mf, &gr) == GP_Ok && gr, "GetImageGraphicsContext iter %d", i);
        CHECK(pGdipGetDC(gr, &mhdc) == GP_Ok && mhdc, "GdipGetDC iter %d", i);
        CHECK(GdiComment(mhdc, 2u * 1024u * 1024u, payload), "GdiComment iter %d", i);
        CHECK(pGdipReleaseDC(gr, mhdc) == GP_Ok, "GdipReleaseDC iter %d", i);
        struct seh_node sn = { 0xE0131605u, 0 };
        CHECK(seh_call(run_gp_del_graphics, gr, &sn) == 1 && sn.got_code == 0xE0131605u, "finish Write SEH iter %d", i);
        pGdipDisposeImage(mf);
    }
    SIZE_T rss_after = get_rss_bytes();
    SIZE_T delta = rss_after > rss_before ? rss_after - rss_before : 0;
    /* Without UnwindUndo, 16 x 2 MiB HeapBytes leaks >= 32 MiB RSS */
    CHECK(delta < 12u * 1024u * 1024u,
          "gp_meta_end_recording Write SEH leaked HeapBytes: rss_before=%llu rss_after=%llu delta=%llu",
          (unsigned long long)rss_before, (unsigned long long)rss_after, (unsigned long long)delta);

    free(payload);

    /* Review regression: GdipDeleteGraphics deletes GpGraphics BEFORE gp_meta_end_recording Write() SEH.
     * Use EmfOnly (tiny EMF bytes) with 12000 saved GpState entries (~1.5+ MiB in GpGraphics::saved) per iter. */
    {
        /* Warm up once */
        GpRectF rf = { 0.0f, 0.0f, 16.0f, 16.0f };
        void *mf = NULL, *gr = NULL;
        CHECK(pGdipRecordMetafileStream(&st.iface, ref_dc, GP_EmfTypeEmfOnly, &rf, GP_UnitPixel, NULL, &mf) == GP_Ok && mf,
              "GpGraphics leak warmup");
        CHECK(pGdipGetImageGraphicsContext(mf, &gr) == GP_Ok && gr, "GpGraphics leak warmup gr");
        for (int s = 0; s < 12000; s++) { UINT sid = 0; pGdipSaveGraphics(gr, &sid); }
        struct seh_node sn = { 0xE0131605u, 0 };
        CHECK(seh_call(run_gp_del_graphics, gr, &sn) == 1 && sn.got_code == 0xE0131605u, "GpGraphics leak warmup SEH");
        pGdipDisposeImage(mf);
    }
    rss_before = get_rss_bytes();
    for (int i = 0; i < 16; i++) {
        GpRectF rf = { 0.0f, 0.0f, 16.0f, 16.0f };
        void *mf = NULL, *gr = NULL;
        CHECK(pGdipRecordMetafileStream(&st.iface, ref_dc, GP_EmfTypeEmfOnly, &rf, GP_UnitPixel, NULL, &mf) == GP_Ok && mf,
              "GpGraphics leak iter %d", i);
        CHECK(pGdipGetImageGraphicsContext(mf, &gr) == GP_Ok && gr, "GpGraphics leak gr iter %d", i);
        for (int s = 0; s < 12000; s++) { UINT sid = 0; pGdipSaveGraphics(gr, &sid); }
        struct seh_node sn = { 0xE0131605u, 0 };
        CHECK(seh_call(run_gp_del_graphics, gr, &sn) == 1 && sn.got_code == 0xE0131605u, "GpGraphics leak SEH iter %d", i);
        pGdipDisposeImage(mf);
    }
    rss_after = get_rss_bytes();
    delta = rss_after > rss_before ? rss_after - rss_before : 0;
    CHECK(delta < 12u * 1024u * 1024u,
          "GdipDeleteGraphics Write SEH leaked GpGraphics: rss_before=%llu rss_after=%llu delta=%llu",
          (unsigned long long)rss_before, (unsigned long long)rss_after, (unsigned long long)delta);

    DeleteDC(ref_dc);
}

/* ==== 6. GdipConvertToEmfPlusToStream Write() SEH unwind ==== */
struct gp_conv_ctx {
    void *gr;
    void *src_mf;
    throw_stream *st;
    void *out;
};
static void run_gp_convert_stream(void *arg)
{
    struct gp_conv_ctx *ctx = (struct gp_conv_ctx *)arg;
    pGdipConvertToEmfPlusToStream(ctx->gr, ctx->src_mf, NULL, &ctx->st->iface, GP_EmfTypeEmfPlusOnly, NULL, &ctx->out);
}

static void test_gdip_convert_to_stream_seh(void)
{
    HDC ref_dc = CreateCompatibleDC(NULL);
    GpRectF rf = { 0.0f, 0.0f, 16.0f, 16.0f };
    void *src_mf = NULL, *rec_gr = NULL, *dst_gr = NULL;
    CHECK(pGdipRecordMetafile(ref_dc, GP_EmfTypeEmfOnly, &rf, GP_UnitPixel, NULL, &src_mf) == GP_Ok && src_mf,
          "GdipRecordMetafile EmfOnly");
    CHECK(pGdipGetImageGraphicsContext(src_mf, &rec_gr) == GP_Ok && rec_gr, "rec_gr");
    pGdipDeleteGraphics(rec_gr);
    CHECK(pGdipCreateFromHDC(ref_dc, &dst_gr) == GP_Ok && dst_gr, "CreateFromHDC");

    throw_stream st;
    ts_init(&st, TS_THROW_WRITE, 0xE0131606u, 0);

    DWORD before = gdi_count();
    for (int i = 0; i < 20; i++) {
        struct gp_conv_ctx ctx = { dst_gr, src_mf, &st, (void *)(uintptr_t)0x1234 };
        struct seh_node sn = { 0xE0131606u, 0 };
        int caught = seh_call(run_gp_convert_stream, &ctx, &sn);
        CHECK(caught == 1 && sn.got_code == 0xE0131606u, "ConvertToEmfPlusToStream iter %d caught", i);
        CHECK(ctx.out == NULL, "ConvertToEmfPlusToStream iter %d *out==NULL on SEH", i);
    }
    DWORD after = gdi_count();
    CHECK(after == before, "GdipConvertToEmfPlusToStream Write SEH leaked EMF: before=%lu after=%lu",
          (unsigned long)before, (unsigned long)after);

    pGdipDeleteGraphics(dst_gr);
    pGdipDisposeImage(src_mf);
    DeleteDC(ref_dc);
}

/* ==== 7. Non-OOM smoke checks for H13P-19 nothrow paths ==== */
static void test_nothrow_paths_smoke(void)
{
    /* GDI DC + SaveDC with clip region */
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    HRGN rgn = CreateRectRgn(0, 0, 10, 10);
    CHECK(rgn != NULL && SelectClipRgn(dc, rgn) != ERROR, "SelectClipRgn");
    int lvl = SaveDC(dc);
    CHECK(lvl >= 1 && RestoreDC(dc, lvl), "SaveDC/RestoreDC with clip");
    DeleteObject(rgn);

    /* GDI+ graphics, line brush, texture brush */
    void *gr = NULL, *lb = NULL, *bmp = NULL, *tb = NULL;
    GpPointF p1 = { 0.0f, 0.0f }, p2 = { 16.0f, 16.0f };
    CHECK(pGdipCreateFromHDC(dc, &gr) == GP_Ok && gr, "GdipCreateFromHDC");
    CHECK(pGdipCreateLineBrush(&p1, &p2, 0xFFFF0000u, 0xFF0000FFu, GP_WrapModeTile, &lb) == GP_Ok && lb,
          "GdipCreateLineBrush");
    CHECK(pGdipCreateBitmapFromScan0(4, 4, 0, 0x26200A, NULL, &bmp) == GP_Ok && bmp, "GdipCreateBitmapFromScan0");
    CHECK(pGdipCreateTexture(bmp, GP_WrapModeTile, &tb) == GP_Ok && tb, "GdipCreateTexture");
    pGdipDeleteBrush(tb);
    pGdipDisposeImage(bmp);
    pGdipDeleteBrush(lb);
    pGdipDeleteGraphics(gr);
    DeleteDC(dc);

    /* Metafile Set*BitsEx */
    HDC w = CreateMetaFileW(NULL);
    Rectangle(w, 0, 0, 4, 4);
    HMETAFILE hmf = CloseMetaFile(w);
    UINT wlen = GetMetaFileBitsEx(hmf, 0, NULL);
    BYTE *wbuf = (BYTE *)malloc(wlen);
    CHECK(wlen >= 18 && wbuf && GetMetaFileBitsEx(hmf, wlen, wbuf) == wlen, "GetMetaFileBitsEx");
    HMETAFILE hmf2 = SetMetaFileBitsEx(wlen, wbuf);
    CHECK(hmf2 != NULL, "SetMetaFileBitsEx");
    DeleteMetaFile(hmf2);
    DeleteMetaFile(hmf);
    free(wbuf);

    /* Security token_copy / token_new paths */
    HANDLE ptok = NULL, dup = NULL, rest = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &ptok) && ptok, "OpenProcessToken");
    CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &dup) && dup,
          "DuplicateTokenEx");
    CHECK(CreateRestrictedToken(dup, 0, 0, NULL, 0, NULL, 0, NULL, &rest) && rest, "CreateRestrictedToken");
    CHECK(ImpersonateSelf(SecurityImpersonation), "ImpersonateSelf");
    CHECK(RevertToSelf(), "RevertToSelf");
    CloseHandle(rest);
    CloseHandle(dup);
    CloseHandle(ptok);
}

int main(void)
{
    if (!load_gdiplus()) return 1;
    test_enum_emf_seh();
    test_enum_wmf_seh();
    test_gdip_read_stream_seh();
    test_gdip_record_addref_seh();
    test_gdip_finish_recording_write_seh();
    test_gdip_convert_to_stream_seh();
    test_nothrow_paths_smoke();
    pGdiplusShutdown(g_gp_tok);
    if (fails) {
        printf("TEST_H13_W10A3_GDI_SEC_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H13_W10A3_GDI_SEC_1440 OK\n");
    return 0;
}
