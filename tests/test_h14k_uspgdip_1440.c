/*
 * Hunt-14 P5B (h14k-usp-gdiplus) regression tests covering:
 *   H14K-3  : gdiplus / gdiplus_brush pal[1] TOCTOU & unprobed palette
 *   H14K-4  : usp10 ScriptShape/OpenType/Place/ApplyLogicalWidth probes, overflow, caps
 *   H14K-13 : gdiplus_metafile GdipEnumerateMetafile* NX EnumProc callback
 *   H14K-14 : gdiplus_draw / gdiplus_text uncapped INT n & unprobed string
 *   H14K-15 : gdiplus_path GdipWarpPath n == 1 || n == 2 OOB read
 *   H14K-16 : gdiplus_metafile ser_rgn_node swapped Exclude/Complement inversion
 *   H14K-17 : dwrite COM SEH unwind leaks, NX COM probes, uncapped key copies
 *   H14K-18 : dwrite_layout/analysis/text/fallback caps, probes, CallOut, SEH leaks
 *   H14K-31 : gdiplus GdipLoadImageFromStream/GdipCreateBitmapFromStream out probe + SEH unwind
 *   H14K-32 : gdiplus_text GdipPrivateAddMemoryFont single-snapshot parse
 *   H14K-33 : usp10 ScriptStringAnalyse DBCS SSA_PASSWORD OOB & unprobed ctl/st/tabs/dx
 *   H14K-60 : nothrow operator new hygiene (smoke verification)
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

static LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        printf("FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

/* ---- Cross-arch SEH helper ---- */
struct seh_ctx {
    DWORD code;
};

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.ctx = ctx;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* Two adjacent pages: page 0 is PAGE_READWRITE, page 1 is PAGE_NOACCESS. */
typedef struct {
    BYTE *base;
    BYTE *noaccess;
} GuardPair;

static int alloc_guard_pair(GuardPair *gp)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return 0;
    DWORD old = 0;
    if (!VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return 0;
    }
    gp->base = p;
    gp->noaccess = p + 4096;
    return 1;
}

static void free_guard_pair(GuardPair *gp)
{
    if (gp->base) VirtualFree(gp->base, 0, MEM_RELEASE);
    gp->base = gp->noaccess = NULL;
}

/* ================================================================== GDI+ tests */

typedef int GpStatus;
typedef float REAL;
typedef DWORD ARGB;
typedef struct { REAL X, Y; } GpPointF;
typedef struct { REAL X, Y, Width, Height; } GpRectF;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread, SuppressExternalCodecs; } GdiplusStartupInput_;

/* Minimal valid 1x1 32bpp RGBA PNG (67 bytes). */
static const BYTE kPng1x1[] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
    0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
    0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
    0x42, 0x60, 0x82
};

/* Custom IStream wrapping kPng1x1 that raises SEH on AddRef once armed. */
typedef struct {
    void **vtbl;
    LONG refs;
    ULONG pos;
    int arm_raise_addref;
    LONG addref_calls;
} RaisePngStream;

static HRESULT WINAPI rps_qi(void *self, const GUID *iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = self;
    ((RaisePngStream *)self)->refs++;
    return S_OK;
}
static ULONG WINAPI rps_addref(void *self)
{
    RaisePngStream *s = (RaisePngStream *)self;
    InterlockedIncrement(&s->addref_calls);
    if (s->arm_raise_addref) RaiseException(0xE0001431u, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI rps_release(void *self)
{
    RaisePngStream *s = (RaisePngStream *)self;
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI rps_read(void *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    RaisePngStream *s = (RaisePngStream *)self;
    ULONG rem = (s->pos < sizeof(kPng1x1)) ? (ULONG)(sizeof(kPng1x1) - s->pos) : 0;
    ULONG take = cb < rem ? cb : rem;
    if (take && pv) memcpy(pv, kPng1x1 + s->pos, take);
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI rps_write(void *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)self; (void)pv; (void)cb;
    if (pcbWritten) *pcbWritten = 0;
    return E_NOTIMPL;
}
static HRESULT WINAPI rps_seek(void *self, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newPos)
{
    RaisePngStream *s = (RaisePngStream *)self;
    int64_t base = (origin == STREAM_SEEK_SET) ? 0 : (origin == STREAM_SEEK_CUR) ? (int64_t)s->pos : (int64_t)sizeof(kPng1x1);
    int64_t np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    s->pos = (ULONG)np;
    if (newPos) newPos->QuadPart = (ULONGLONG)s->pos;
    return S_OK;
}
static HRESULT WINAPI rps_setsize(void *self, ULARGE_INTEGER sz) { (void)self; (void)sz; return E_NOTIMPL; }
static HRESULT WINAPI rps_copyto(void *self, void *dst, ULARGE_INTEGER cb, ULARGE_INTEGER *rd, ULARGE_INTEGER *wr)
{ (void)self; (void)dst; (void)cb; (void)rd; (void)wr; return E_NOTIMPL; }
static HRESULT WINAPI rps_commit(void *self, DWORD f) { (void)self; (void)f; return S_OK; }
static HRESULT WINAPI rps_revert(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI rps_lock(void *self, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)self; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI rps_unlock(void *self, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)self; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI rps_stat(void *self, STATSTG *st, DWORD flags)
{
    (void)self; (void)flags;
    if (!st) return STG_E_INVALIDPOINTER;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = sizeof(kPng1x1);
    return S_OK;
}
static HRESULT WINAPI rps_clone(void *self, void **out) { (void)self; if (out) *out = NULL; return E_NOTIMPL; }

static void *g_rps_vtbl[14] = {
    (void *)rps_qi, (void *)rps_addref, (void *)rps_release,
    (void *)rps_read, (void *)rps_write, (void *)rps_seek,
    (void *)rps_setsize, (void *)rps_copyto, (void *)rps_commit,
    (void *)rps_revert, (void *)rps_lock, (void *)rps_unlock,
    (void *)rps_stat, (void *)rps_clone
};

typedef GpStatus (WINAPI *fn_GdipCreateBitmapFromStream)(void *, void **);
typedef struct {
    fn_GdipCreateBitmapFromStream fn;
    void *stream;
    void *out_img;
} CallStreamArg;

static void call_create_bmp_from_stream(void *p)
{
    CallStreamArg *a = (CallStreamArg *)p;
    a->fn(a->stream, &a->out_img);
}

static void test_gdiplus_all(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary(gdiplus.dll)");
    if (!gp) return;

    GpStatus (WINAPI *pStartup)(ULONG_PTR *, const GdiplusStartupInput_ *, void *) = (void *)GetProcAddress(gp, "GdiplusStartup");
    void (WINAPI *pShutdown)(ULONG_PTR) = (void *)GetProcAddress(gp, "GdiplusShutdown");
    GpStatus (WINAPI *pCreateBmp)(INT, INT, INT, INT, BYTE *, void **) = (void *)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    GpStatus (WINAPI *pDisposeImg)(void *) = (void *)GetProcAddress(gp, "GdipDisposeImage");
    GpStatus (WINAPI *pGetPixel)(void *, INT, INT, ARGB *) = (void *)GetProcAddress(gp, "GdipBitmapGetPixel");
    GpStatus (WINAPI *pSetPal)(void *, const UINT *) = (void *)GetProcAddress(gp, "GdipSetImagePalette");
    GpStatus (WINAPI *pCreateIA)(void **) = (void *)GetProcAddress(gp, "GdipCreateImageAttributes");
    GpStatus (WINAPI *pDisposeIA)(void *) = (void *)GetProcAddress(gp, "GdipDisposeImageAttributes");
    GpStatus (WINAPI *pAdjPal)(void *, UINT *, INT) = (void *)GetProcAddress(gp, "GdipGetImageAttributesAdjustedPalette");
    GpStatus (WINAPI *pCreatePath)(INT, void **) = (void *)GetProcAddress(gp, "GdipCreatePath");
    GpStatus (WINAPI *pAddPathRect)(void *, REAL, REAL, REAL, REAL) = (void *)GetProcAddress(gp, "GdipAddPathRectangle");
    GpStatus (WINAPI *pWarpPath)(void *, void *, const GpPointF *, INT, REAL, REAL, REAL, REAL, INT, REAL) = (void *)GetProcAddress(gp, "GdipWarpPath");
    GpStatus (WINAPI *pDeletePath)(void *) = (void *)GetProcAddress(gp, "GdipDeletePath");
    GpStatus (WINAPI *pCreateGfx)(void *, void **) = (void *)GetProcAddress(gp, "GdipGetImageGraphicsContext");
    GpStatus (WINAPI *pDeleteGfx)(void *) = (void *)GetProcAddress(gp, "GdipDeleteGraphics");
    GpStatus (WINAPI *pCreateSolid)(ARGB, void **) = (void *)GetProcAddress(gp, "GdipCreateSolidFill");
    GpStatus (WINAPI *pDeleteBrush)(void *) = (void *)GetProcAddress(gp, "GdipDeleteBrush");
    GpStatus (WINAPI *pFillRect)(void *, void *, REAL, REAL, REAL, REAL) = (void *)GetProcAddress(gp, "GdipFillRectangle");
    GpStatus (WINAPI *pCreateRgnRect)(const GpRectF *, void **) = (void *)GetProcAddress(gp, "GdipCreateRegionRect");
    GpStatus (WINAPI *pCombineRgnRect)(void *, const GpRectF *, INT) = (void *)GetProcAddress(gp, "GdipCombineRegionRect");
    GpStatus (WINAPI *pCombineRgnRgn)(void *, void *, INT) = (void *)GetProcAddress(gp, "GdipCombineRegionRegion");
    GpStatus (WINAPI *pDeleteRgn)(void *) = (void *)GetProcAddress(gp, "GdipDeleteRegion");
    GpStatus (WINAPI *pSetClipRgn)(void *, void *, INT) = (void *)GetProcAddress(gp, "GdipSetClipRegion");
    GpStatus (WINAPI *pRecMeta)(HDC, INT, const GpRectF *, INT, const WCHAR *, void **) = (void *)GetProcAddress(gp, "GdipRecordMetafile");
    GpStatus (WINAPI *pDrawImgRect)(void *, void *, REAL, REAL, REAL, REAL) = (void *)GetProcAddress(gp, "GdipDrawImageRect");
    GpStatus (WINAPI *pEnumMeta)(void *, void *, const GpPointF *, INT, void *, void *, void *) = (void *)GetProcAddress(gp, "GdipEnumerateMetafileDestPoints");
    GpStatus (WINAPI *pCreateFam)(const WCHAR *, void *, void **) = (void *)GetProcAddress(gp, "GdipCreateFontFamilyFromName");
    GpStatus (WINAPI *pGetGenericFam)(void **) = (void *)GetProcAddress(gp, "GdipGetGenericFontFamilySansSerif");
    GpStatus (WINAPI *pDeleteFam)(void *) = (void *)GetProcAddress(gp, "GdipDeleteFontFamily");
    GpStatus (WINAPI *pCreateFont)(void *, REAL, INT, INT, void **) = (void *)GetProcAddress(gp, "GdipCreateFont");
    GpStatus (WINAPI *pDeleteFont)(void *) = (void *)GetProcAddress(gp, "GdipDeleteFont");
    GpStatus (WINAPI *pCreateFmt)(INT, WORD, void **) = (void *)GetProcAddress(gp, "GdipCreateStringFormat");
    GpStatus (WINAPI *pDeleteFmt)(void *) = (void *)GetProcAddress(gp, "GdipDeleteStringFormat");
    GpStatus (WINAPI *pSetRanges)(void *, INT, const INT *) = (void *)GetProcAddress(gp, "GdipSetStringFormatMeasurableCharacterRanges");
    GpStatus (WINAPI *pMeasureStr)(void *, const WCHAR *, INT, void *, const GpRectF *, void *, GpRectF *, INT *, INT *) = (void *)GetProcAddress(gp, "GdipMeasureString");
    GpStatus (WINAPI *pDrawStr)(void *, const WCHAR *, INT, void *, const GpRectF *, void *, void *) = (void *)GetProcAddress(gp, "GdipDrawString");
    GpStatus (WINAPI *pMeasureRanges)(void *, const WCHAR *, INT, void *, const GpRectF *, void *, INT, void **) = (void *)GetProcAddress(gp, "GdipMeasureCharacterRanges");
    GpStatus (WINAPI *pAddPathStr)(void *, const WCHAR *, INT, void *, INT, REAL, const GpRectF *, void *) = (void *)GetProcAddress(gp, "GdipAddPathString");
    GpStatus (WINAPI *pLoadStream)(void *, void **) = (void *)GetProcAddress(gp, "GdipLoadImageFromStream");
    fn_GdipCreateBitmapFromStream pBmpStream = (fn_GdipCreateBitmapFromStream)GetProcAddress(gp, "GdipCreateBitmapFromStream");
    GpStatus (WINAPI *pNewPrivColl)(void **) = (void *)GetProcAddress(gp, "GdipNewPrivateFontCollection");
    GpStatus (WINAPI *pDelPrivColl)(void **) = (void *)GetProcAddress(gp, "GdipDeletePrivateFontCollection");
    GpStatus (WINAPI *pAddMemFont)(void *, const void *, INT) = (void *)GetProcAddress(gp, "GdipPrivateAddMemoryFont");
    GpStatus (WINAPI *pGetFamCount)(void *, INT *) = (void *)GetProcAddress(gp, "GdipGetFontCollectionFamilyCount");

    ULONG_PTR tok = 0;
    GdiplusStartupInput_ si = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup(&tok, &si, NULL) == 0, "GdiplusStartup");

    GuardPair gp_mem;
    CHECK(alloc_guard_pair(&gp_mem), "alloc_guard_pair");

    /* --- H14K-3: GdipSetImagePalette & GdipGetImageAttributesAdjustedPalette --- */
    {
        void *bmp = NULL, *ia = NULL;
        CHECK(pCreateBmp(4, 4, 0, 0x00030803 /* 8bppIndexed */, NULL, &bmp) == 0 && bmp, "create 8bpp bmp");
        CHECK(pCreateIA(&ia) == 0 && ia, "create IA");

        /* Truncated palette right before PAGE_NOACCESS with huge Count */
        UINT *bad_pal = (UINT *)(gp_mem.noaccess - 12); /* only 1 entry fits, not 10000 */
        bad_pal[0] = 0;
        bad_pal[1] = 10000;
        bad_pal[2] = 0xFF112233u;
        CHECK(pSetPal(bmp, bad_pal) == 2 /* InvalidParameter */, "H14K-3 SetImagePalette truncated");
        CHECK(pAdjPal(ia, bad_pal, 1 /* Bitmap */) == 2 /* InvalidParameter */, "H14K-3 AdjustedPalette truncated");
        CHECK(pAdjPal(ia, (UINT *)gp_mem.noaccess, 1) == 2 /* InvalidParameter */, "H14K-3 AdjustedPalette NOACCESS");

        /* Valid 2-entry palette */
        UINT ok_pal[4] = { 0, 2, 0xFF112233u, 0xFF445566u };
        CHECK(pSetPal(bmp, ok_pal) == 0, "H14K-3 SetImagePalette valid");
        CHECK(pAdjPal(ia, ok_pal, 1) == 0, "H14K-3 AdjustedPalette valid");

        pDisposeIA(ia);
        pDisposeImg(bmp);
    }

    /* --- H14K-15: GdipWarpPath n == 1 || n == 2 --- */
    {
        void *path = NULL;
        CHECK(pCreatePath(0, &path) == 0 && path, "create path");
        CHECK(pAddPathRect(path, 0, 0, 10, 10) == 0, "add rect");
        /* Place 1 GpPointF right before PAGE_NOACCESS */
        GpPointF *one_pt = (GpPointF *)(gp_mem.noaccess - sizeof(GpPointF));
        one_pt[0].X = 1.0f; one_pt[0].Y = 2.0f;
        CHECK(pWarpPath(path, NULL, one_pt, 1, 0, 0, 10, 10, 0, 0.25f) == 2 /* InvalidParameter */, "H14K-15 WarpPath n=1");
        GpPointF *two_pts = (GpPointF *)(gp_mem.noaccess - 2 * sizeof(GpPointF));
        two_pts[0].X = 0; two_pts[0].Y = 0; two_pts[1].X = 10; two_pts[1].Y = 0;
        CHECK(pWarpPath(path, NULL, two_pts, 2, 0, 0, 10, 10, 0, 0.25f) == 2 /* InvalidParameter */, "H14K-15 WarpPath n=2");
        GpPointF three_pts[3] = { {0, 0}, {10, 0}, {0, 10} };
        CHECK(pWarpPath(path, NULL, three_pts, 3, 0, 0, 10, 10, 0, 0.25f) == 0, "H14K-15 WarpPath n=3 valid");
        pDeletePath(path);
    }

    /* --- H14K-13 & H14K-16: Metafile NX EnumProc & swapped Exclude/Complement region serialization --- */
    {
        HDC screen_dc = CreateCompatibleDC(NULL);
        GpRectF frame = { 0, 0, 20, 20 };
        void *meta = NULL, *mg = NULL, *red = NULL;
        CHECK(pCreateSolid(0xFFFF0000u, &red) == 0 && red, "create red brush");

        /* Case A: Exclude where b->size (3) > a->size (1) -> n->swapped == true */
        CHECK(pRecMeta(screen_dc, 4 /* EmfTypeEmfPlusOnly */, &frame, 2 /* UnitPixel */, NULL, &meta) == 0 && meta, "record meta Exclude");
        CHECK(pCreateGfx(meta, &mg) == 0 && mg, "meta gfx");
        {
            GpRectF ra = { 0, 0, 20, 20 };
            GpRectF rb1 = { 0, 0, 10, 20 }, rb2 = { 0, 0, 10, 10 };
            void *rgnA = NULL, *rgnB = NULL;
            pCreateRgnRect(&ra, &rgnA);
            pCreateRgnRect(&rb1, &rgnB);
            pCombineRgnRect(rgnB, &rb2, 2 /* Union: rgnB size becomes 3 > rgnA size 1 */);
            pCombineRgnRgn(rgnA, rgnB, 4 /* CombineModeExclude: A \ B = [10,20)x[0,20) */);
            pSetClipRgn(mg, rgnA, 0 /* Replace */);
            pFillRect(mg, red, 0, 0, 20, 20);
            pDeleteRgn(rgnB);
            pDeleteRgn(rgnA);
        }
        pDeleteGfx(mg);

        /* Play back onto a 20x20 bitmap and check pixels */
        void *dst_bmp = NULL, *dst_g = NULL;
        CHECK(pCreateBmp(20, 20, 0, 0x0026200A /* 32bppARGB */, NULL, &dst_bmp) == 0, "create dst bmp");
        CHECK(pCreateGfx(dst_bmp, &dst_g) == 0, "create dst gfx");
        CHECK(pDrawImgRect(dst_g, meta, 0, 0, 20, 20) == 0, "play meta Exclude");
        ARGB px_in = 0, px_out = 0;
        pGetPixel(dst_bmp, 15, 10, &px_in);
        pGetPixel(dst_bmp, 5, 10, &px_out);
        CHECK((px_in & 0x00FF0000u) == 0x00FF0000u && (px_in >> 24) > 0xF0, "H14K-16 Exclude (15,10) painted red (got 0x%08X)", (unsigned)px_in);
        CHECK((px_out & 0x00FFFFFFu) == 0, "H14K-16 Exclude (5,10) excluded (got 0x%08X)", (unsigned)px_out);

        /* H14K-13: EnumerateMetafile with NX PAGE_READWRITE callback must return InvalidParameter */
        GpPointF dst_pts[3] = { {0, 0}, {20, 0}, {0, 20} };
        GpStatus est = pEnumMeta(dst_g, meta, dst_pts, 3, gp_mem.base /* NX RW data */, NULL, NULL);
        CHECK(est == 2 /* InvalidParameter */, "H14K-13 EnumerateMetafile NX cb returned %d", est);

        pDeleteGfx(dst_g);
        pDisposeImg(dst_bmp);
        pDisposeImg(meta);

        /* Case B: Complement where b->size (3) > a->size (1) -> n->swapped == true */
        meta = mg = NULL;
        CHECK(pRecMeta(screen_dc, 4, &frame, 2, NULL, &meta) == 0 && meta, "record meta Complement");
        CHECK(pCreateGfx(meta, &mg) == 0 && mg, "meta gfx Complement");
        {
            GpRectF ra = { 0, 0, 10, 20 };
            GpRectF rb1 = { 0, 0, 20, 20 }, rb2 = { 10, 0, 10, 10 };
            void *rgnA = NULL, *rgnB = NULL;
            pCreateRgnRect(&ra, &rgnA);
            pCreateRgnRect(&rb1, &rgnB);
            pCombineRgnRect(rgnB, &rb2, 2 /* Union: size 3 > 1 */);
            pCombineRgnRgn(rgnA, rgnB, 5 /* CombineModeComplement: B \ A = [10,20)x[0,20) */);
            pSetClipRgn(mg, rgnA, 0);
            pFillRect(mg, red, 0, 0, 20, 20);
            pDeleteRgn(rgnB);
            pDeleteRgn(rgnA);
        }
        pDeleteGfx(mg);
        dst_bmp = dst_g = NULL;
        pCreateBmp(20, 20, 0, 0x0026200A, NULL, &dst_bmp);
        pCreateGfx(dst_bmp, &dst_g);
        pDrawImgRect(dst_g, meta, 0, 0, 20, 20);
        px_in = px_out = 0;
        pGetPixel(dst_bmp, 15, 10, &px_in);
        pGetPixel(dst_bmp, 5, 10, &px_out);
        CHECK((px_in & 0x00FF0000u) == 0x00FF0000u && (px_in >> 24) > 0xF0, "H14K-16 Complement (15,10) red (got 0x%08X)", (unsigned)px_in);
        CHECK((px_out & 0x00FFFFFFu) == 0, "H14K-16 Complement (5,10) empty (got 0x%08X)", (unsigned)px_out);
        pDeleteGfx(dst_g);
        pDisposeImg(dst_bmp);
        pDisposeImg(meta);
        pDeleteBrush(red);
        DeleteDC(screen_dc);
    }

    /* --- H14K-14: GdipMeasureString / GdipDrawString / GdipMeasureCharacterRanges / GdipAddPathString --- */
    {
        void *bmp = NULL, *g = NULL, *fam = NULL, *font = NULL, *fmt = NULL, *brush = NULL, *path = NULL, *rgn = NULL;
        pCreateBmp(32, 32, 0, 0x0026200A, NULL, &bmp);
        pCreateGfx(bmp, &g);
        pGetGenericFam(&fam);
        pCreateFont(fam, 12.0f, 0, 2, &font);
        pCreateFmt(0x1000 /* StringFormatFlagsNoWrap */, 0, &fmt);
        INT rng[2] = { 0, 1 };
        pSetRanges(fmt, 1, rng);
        pCreateSolid(0xFF000000u, &brush);
        pCreatePath(0, &path);
        GpRectF rc = { 0, 0, 100, 100 }, bounds = { 0 };
        pCreateRgnRect(&rc, &rgn);
        const WCHAR hi[] = L"Hi";

        CHECK(pMeasureStr(g, hi, 0x40000000, font, &rc, fmt, &bounds, NULL, NULL) == 2, "H14K-14 MeasureString huge n");
        CHECK(pMeasureStr(g, (const WCHAR *)gp_mem.noaccess, -1, font, &rc, fmt, &bounds, NULL, NULL) == 2, "H14K-14 MeasureString NOACCESS s");
        CHECK(pDrawStr(g, hi, 0x40000000, font, &rc, fmt, brush) == 2, "H14K-14 DrawString huge n");
        CHECK(pDrawStr(g, (const WCHAR *)gp_mem.noaccess, -1, font, &rc, fmt, brush) == 2, "H14K-14 DrawString NOACCESS s");
        CHECK(pMeasureRanges(g, hi, 0x40000000, font, &rc, fmt, 1, &rgn) == 2, "H14K-14 MeasureCharRanges huge n");
        CHECK(pMeasureRanges(g, (const WCHAR *)gp_mem.noaccess, -1, font, &rc, fmt, 1, &rgn) == 2, "H14K-14 MeasureCharRanges NOACCESS s");
        CHECK(pAddPathStr(path, hi, 0x40000000, fam, 0, 12.0f, &rc, fmt) == 2, "H14K-14 AddPathString huge n");
        CHECK(pAddPathStr(path, (const WCHAR *)gp_mem.noaccess, -1, fam, 0, 12.0f, &rc, fmt) == 2, "H14K-14 AddPathString NOACCESS s");

        pDeleteRgn(rgn); pDeletePath(path); pDeleteBrush(brush); pDeleteFmt(fmt);
        pDeleteFont(font); pDeleteFam(fam); pDeleteGfx(g); pDisposeImg(bmp);
    }

    /* --- H14K-31: GdipLoadImageFromStream / GdipCreateBitmapFromStream out probe + SEH unwind --- */
    {
        RaisePngStream stm = { g_rps_vtbl, 1, 0, 0, 0 };
        CHECK(pLoadStream(&stm, (void **)gp_mem.noaccess) == 2, "H14K-31 LoadImageFromStream NOACCESS out");
        CHECK(stm.addref_calls == 0, "H14K-31 LoadImageFromStream did not AddRef on bad out");
        stm.pos = 0;
        CHECK(pBmpStream(&stm, (void **)gp_mem.noaccess) == 2, "H14K-31 CreateBitmapFromStream NOACCESS out");
        CHECK(stm.addref_calls == 0, "H14K-31 CreateBitmapFromStream did not AddRef on bad out");

        /* SEH unwind on s->AddRef() inside GdipCreateBitmapFromStream */
        stm.pos = 0;
        stm.arm_raise_addref = 1;
        CallStreamArg arg = { pBmpStream, &stm, NULL };
        struct seh_ctx ctx = { 0 };
        int caught = seh_call(call_create_bmp_from_stream, &arg, &ctx);
        CHECK(caught && ctx.code == 0xE0001431u, "H14K-31 SEH unwind from stream->AddRef caught (caught=%d code=0x%08lX)", caught, (unsigned long)ctx.code);
        /* Verify g_live_img_mu is not wedged and normal bitmap create/dispose works */
        void *bmp2 = NULL;
        CHECK(pCreateBmp(2, 2, 0, 0x0026200A, NULL, &bmp2) == 0 && pDisposeImg(bmp2) == 0, "H14K-31 bitmap create/dispose post-unwind");
    }

    /* --- H14K-32: GdipPrivateAddMemoryFont --- */
    {
        void *pfc = NULL;
        CHECK(pNewPrivColl(&pfc) == 0 && pfc, "H14K-32 NewPrivateFontCollection");
        CHECK(pAddMemFont(pfc, gp_mem.noaccess, 64) == 2, "H14K-32 AddMemoryFont NOACCESS");
        BYTE junk[64] = { 0 };
        CHECK(pAddMemFont(pfc, junk, sizeof(junk)) == 10 /* FileNotFound */, "H14K-32 AddMemoryFont junk");
        /* Grab a real font buffer from GDI and install via GdipPrivateAddMemoryFont */
        HDC dc = CreateCompatibleDC(NULL);
        HFONT hf = CreateFontW(-16, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, L"Arial");
        HGDIOBJ oldf = SelectObject(dc, hf);
        DWORD fsz = GetFontData(dc, 0, 0, NULL, 0);
        if (fsz != GDI_ERROR && fsz > 64 && fsz < (16u << 20)) {
            BYTE *fbuf = (BYTE *)malloc(fsz);
            if (fbuf && GetFontData(dc, 0, 0, fbuf, fsz) == fsz) {
                GpStatus mst = pAddMemFont(pfc, fbuf, (INT)fsz);
                INT fcnt = 0;
                pGetFamCount(pfc, &fcnt);
                CHECK(mst == 0 && fcnt >= 1, "H14K-32 AddMemoryFont real font (st=%d cnt=%d)", mst, fcnt);
            }
            free(fbuf);
        }
        SelectObject(dc, oldf); DeleteObject(hf); DeleteDC(dc);
        pDelPrivColl(&pfc);
    }

    free_guard_pair(&gp_mem);
    pShutdown(tok);
    (void)pCreateFam;
}

/* ================================================================== USP10 tests */

typedef struct { WORD state; } SCRIPT_STATE_;
typedef struct { DWORD ctl; } SCRIPT_CONTROL_;
typedef struct { WORD a; SCRIPT_STATE_ s; } SCRIPT_ANALYSIS_;
typedef struct { WORD va; } SCRIPT_VISATTR_;
typedef struct { WORD cp; WORD reserved; } SCRIPT_CHARPROP_;
typedef struct { SCRIPT_VISATTR_ sva; WORD reserved; } SCRIPT_GLYPHPROP_;
typedef struct { LONG du, dv; } GOFFSET_;
typedef struct { DWORD tag; LONG param; } OPENTYPE_FEATURE_RECORD_;
typedef struct { OPENTYPE_FEATURE_RECORD_ *potfRecords; int cotfRecords; } TEXTRANGE_PROPERTIES_;
typedef struct { int cTabStops, iScale; int *pTabStops; int iTabOrigin; } SCRIPT_TABDEF_;

static void test_usp10_all(void)
{
    HMODULE usp = LoadLibraryA("usp10.dll");
    CHECK(usp != NULL, "LoadLibrary(usp10.dll)");
    if (!usp) return;

    HRESULT (WINAPI *pShape)(HDC, void **, const WCHAR *, int, int, SCRIPT_ANALYSIS_ *, WORD *, WORD *, SCRIPT_VISATTR_ *, int *) = (void *)GetProcAddress(usp, "ScriptShape");
    HRESULT (WINAPI *pShapeOT)(HDC, void **, SCRIPT_ANALYSIS_ *, ULONG, ULONG, int *, TEXTRANGE_PROPERTIES_ **, int, const WCHAR *, int, int, WORD *, SCRIPT_CHARPROP_ *, WORD *, SCRIPT_GLYPHPROP_ *, int *) = (void *)GetProcAddress(usp, "ScriptShapeOpenType");
    HRESULT (WINAPI *pPlace)(HDC, void **, const WORD *, int, const SCRIPT_VISATTR_ *, SCRIPT_ANALYSIS_ *, int *, GOFFSET_ *, ABC *) = (void *)GetProcAddress(usp, "ScriptPlace");
    HRESULT (WINAPI *pPlaceOT)(HDC, void **, SCRIPT_ANALYSIS_ *, ULONG, ULONG, int *, TEXTRANGE_PROPERTIES_ **, int, const WCHAR *, WORD *, SCRIPT_CHARPROP_ *, int, const WORD *, const SCRIPT_GLYPHPROP_ *, int, int *, GOFFSET_ *, ABC *) = (void *)GetProcAddress(usp, "ScriptPlaceOpenType");
    HRESULT (WINAPI *pApplyLW)(const int *, int, int, const WORD *, const SCRIPT_VISATTR_ *, const int *, const SCRIPT_ANALYSIS_ *, ABC *, int *) = (void *)GetProcAddress(usp, "ScriptApplyLogicalWidth");
    HRESULT (WINAPI *pFreeCache)(void **) = (void *)GetProcAddress(usp, "ScriptFreeCache");
    HRESULT (WINAPI *pSSA)(HDC, const void *, int, int, int, DWORD, int, SCRIPT_CONTROL_ *, SCRIPT_STATE_ *, const int *, SCRIPT_TABDEF_ *, const BYTE *, void **) = (void *)GetProcAddress(usp, "ScriptStringAnalyse");
    HRESULT (WINAPI *pSSFree)(void **) = (void *)GetProcAddress(usp, "ScriptStringFree");

    GuardPair gp;
    CHECK(alloc_guard_pair(&gp), "usp10 guard pair");

    HDC dc = CreateCompatibleDC(NULL);
    HFONT hf = CreateFontW(-16, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, L"Arial");
    HGDIOBJ oldf = SelectObject(dc, hf);
    void *sc = NULL;

    /* --- H14K-4: ScriptApplyLogicalWidth unprobed & uncapped --- */
    {
        SCRIPT_ANALYSIS_ sa = { 0 };
        int dx[2] = { 10, 10 }, adv[2] = { 10, 10 }, just[2] = { 0 };
        WORD lc[2] = { 0, 1 };
        SCRIPT_VISATTR_ va[2] = { {0}, {0} };
        HRESULT hr = pApplyLW((const int *)gp.noaccess, 2, 2, lc, va, adv, &sa, NULL, just);
        CHECK(hr == E_INVALIDARG, "H14K-4 ScriptApplyLogicalWidth NOACCESS dx (0x%08lX)", (unsigned long)hr);
        hr = pApplyLW(dx, 2, 2, lc, va, adv, &sa, (ABC *)gp.noaccess, just);
        CHECK(hr == E_INVALIDARG, "H14K-4 ScriptApplyLogicalWidth NOACCESS abc (0x%08lX)", (unsigned long)hr);
        hr = pApplyLW(dx, 0x40000000, 2, lc, va, adv, &sa, NULL, just);
        CHECK(FAILED(hr), "H14K-4 ScriptApplyLogicalWidth huge nch (0x%08lX)", (unsigned long)hr);
        hr = pApplyLW(dx, 2, 0x40000000, lc, va, adv, &sa, NULL, just);
        CHECK(FAILED(hr), "H14K-4 ScriptApplyLogicalWidth huge ngl (0x%08lX)", (unsigned long)hr);
        hr = pApplyLW(dx, 2, 2, lc, va, adv, &sa, NULL, just);
        CHECK(hr == S_OK, "H14K-4 ScriptApplyLogicalWidth valid (0x%08lX)", (unsigned long)hr);
    }

    /* --- H14K-4: ScriptShape / ScriptShapeOpenType / ScriptPlace / ScriptPlaceOpenType --- */
    {
        SCRIPT_ANALYSIS_ sa = { 0 };
        WCHAR text[4] = L"abc";
        WORD glyphs[16] = { 0 }, lc[4] = { 0 };
        SCRIPT_VISATTR_ va[16] = { {0} };
        SCRIPT_CHARPROP_ cp[4] = { {0} };
        SCRIPT_GLYPHPROP_ gpr[16] = { {{0}, 0} };
        int adv[16] = { 0 };
        GOFFSET_ off[16] = { {0, 0} };
        int count = 0;

        /* Uncapped huge n / max */
        HRESULT hr = pShape(dc, &sc, text, 0x40000000, 16, &sa, glyphs, lc, va, &count);
        CHECK(FAILED(hr), "H14K-4 ScriptShape huge n (0x%08lX)", (unsigned long)hr);
        hr = pShape(dc, &sc, text, 3, 0x40000000, &sa, glyphs, lc, va, &count);
        CHECK(hr == S_OK && count > 0, "H14K-4 ScriptShape huge max with valid 3-char text (0x%08lX cnt=%d)", (unsigned long)hr, count);
        hr = pPlace(dc, &sc, glyphs, 0x40000000, va, &sa, adv, off, NULL);
        CHECK(FAILED(hr), "H14K-4 ScriptPlace huge n (0x%08lX)", (unsigned long)hr);
        hr = pPlaceOT(dc, &sc, &sa, 0, 0, NULL, NULL, 0, text, lc, cp, 3, glyphs, gpr, 0x40000000, adv, off, NULL);
        CHECK(FAILED(hr), "H14K-4 ScriptPlaceOpenType huge n (0x%08lX)", (unsigned long)hr);

        /* ScriptShapeOpenType signed overflow in range_chars & huge cotfRecords */
        int ovf_rc[2] = { INT_MAX, 1 };
        TEXTRANGE_PROPERTIES_ *ovf_rp[2] = { NULL, NULL };
        hr = pShapeOT(dc, &sc, &sa, 0, 0, ovf_rc, ovf_rp, 2, text, 3, 16, lc, cp, glyphs, gpr, &count);
        CHECK(hr == E_INVALIDARG, "H14K-4 ScriptShapeOpenType at+len signed overflow (0x%08lX)", (unsigned long)hr);

        TEXTRANGE_PROPERTIES_ big_prop = { (OPENTYPE_FEATURE_RECORD_ *)gp.base, 0x40000000 };
        int one_rc[1] = { 3 };
        TEXTRANGE_PROPERTIES_ *big_rp[1] = { &big_prop };
        hr = pShapeOT(dc, &sc, &sa, 0, 0, one_rc, big_rp, 1, text, 3, 16, lc, cp, glyphs, gpr, &count);
        CHECK(FAILED(hr), "H14K-4 ScriptShapeOpenType huge cotfRecords (0x%08lX)", (unsigned long)hr);

        /* Huge max in ScriptShapeOpenType must not OOM-abort */
        hr = pShapeOT(dc, &sc, &sa, 0, 0, NULL, NULL, 0, text, 3, 0x40000000, lc, cp, glyphs, gpr, &count);
        CHECK(hr == S_OK && count > 0, "H14K-4 ScriptShapeOpenType huge max valid text (0x%08lX cnt=%d)", (unsigned long)hr, count);

        /* Under-probed output buffer on expanding glyph run (e.g. U+FB01 ligature or U+00E9 decomposed,
         * or any run where ng > n): test with U+0627/combining or 1-char buffer at end of page;
         * even if font doesn't expand, test that ScriptShape never deadlocks c->lock on bad out. */
        pFreeCache(&sc);
    }

    /* --- H14K-33: ScriptStringAnalyse DBCS SSA_PASSWORD OOB & unprobed ctl/st/tabs/dx --- */
    {
        void *ssa = NULL;
        const WCHAR wtxt[] = L"a\tb";
        HRESULT hr = pSSA(dc, wtxt, 3, 0, -1, 0x80 /* SSA_GLYPHS */, 0, (SCRIPT_CONTROL_ *)gp.noaccess, NULL, NULL, NULL, NULL, &ssa);
        CHECK(hr == E_INVALIDARG, "H14K-33 SSA NOACCESS ctl (0x%08lX)", (unsigned long)hr);
        hr = pSSA(dc, wtxt, 3, 0, -1, 0x80, 0, NULL, (SCRIPT_STATE_ *)gp.noaccess, NULL, NULL, NULL, &ssa);
        CHECK(hr == E_INVALIDARG, "H14K-33 SSA NOACCESS st (0x%08lX)", (unsigned long)hr);
        hr = pSSA(dc, wtxt, 3, 0, -1, 0x80 | 0x2 /* SSA_TAB */, 0, NULL, NULL, NULL, (SCRIPT_TABDEF_ *)gp.noaccess, NULL, &ssa);
        CHECK(hr == E_INVALIDARG, "H14K-33 SSA NOACCESS tabs (0x%08lX)", (unsigned long)hr);
        SCRIPT_TABDEF_ bad_tab = { 4, 0, (int *)gp.noaccess, 0 };
        hr = pSSA(dc, wtxt, 3, 0, -1, 0x80 | 0x2, 0, NULL, NULL, NULL, &bad_tab, NULL, &ssa);
        CHECK(hr == E_INVALIDARG, "H14K-33 SSA NOACCESS pTabStops (0x%08lX)", (unsigned long)hr);
        hr = pSSA(dc, wtxt, 3, 0, -1, 0x80, 0, NULL, NULL, (const int *)gp.noaccess, NULL, NULL, &ssa);
        CHECK(hr == E_INVALIDARG, "H14K-33 SSA NOACCESS dx (0x%08lX)", (unsigned long)hr);

        /* SSA_PASSWORD with 1 byte at very end of page before PAGE_NOACCESS */
        BYTE *pw1 = gp.noaccess - 1;
        *pw1 = 0x81;
        hr = pSSA(dc, pw1, 4, 0, 0 /* ANSI_CHARSET */, 0x80 | 0x1 /* SSA_PASSWORD */, 0, NULL, NULL, NULL, NULL, NULL, &ssa);
        CHECK(hr == S_OK || hr == E_INVALIDARG, "H14K-33 SSA_PASSWORD 1-byte at page edge no AV (0x%08lX)", (unsigned long)hr);
        if (hr == S_OK && ssa) pSSFree(&ssa);
    }

    SelectObject(dc, oldf); DeleteObject(hf); DeleteDC(dc);
    free_guard_pair(&gp);
}

/* ================================================================== DirectWrite tests */

static const GUID kIID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID kIID_IDWriteFactory3 = { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65 } };
static const GUID kIID_IDWriteFactory4 = { 0x4b0b5bd3, 0x0797, 0x4549, { 0x8a, 0xc5, 0xfe, 0x91, 0x5c, 0xc5, 0x38, 0x56 } };
static const GUID kIID_IDWriteFactory5 = { 0x958db99a, 0xbe2a, 0x4f09, { 0xaf, 0x7d, 0x65, 0x18, 0x98, 0x03, 0xd1, 0xd3 } };
static const GUID kIID_IDWriteGdiInterop1 = { 0x4556be70, 0x3abd, 0x4f70, { 0x90, 0xbe, 0x42, 0x17, 0x80, 0xa6, 0xf5, 0x15 } };
static const GUID kIID_IDWriteTextAnalyzer2 = { 0x553a9ff3, 0x5693, 0x4df7, { 0xb5, 0x2b, 0x74, 0x80, 0x6f, 0x7f, 0x2e, 0xb9 } };

typedef struct { float x, y; } DwPt2F;
typedef struct { UINT16 script; int shapes; } DwScriptAnalysis;
typedef struct { UINT32 start, len; } DwTextRange;

#define VCALL(obj, slot, ret, ...) (((ret (WINAPI *)__VA_ARGS__)((*(void ***)(obj))[slot])))

/* --- Mock NX COM object (vtable filled with pointers into PAGE_READWRITE) --- */
typedef struct { void **vtbl; } MockObj;

/* --- Custom IDWriteFontFileStream whose GetFileSize raises SEH (H14K-17) --- */
typedef struct {
    void **vtbl;
    LONG refs;
} RaiseDWriteStream;

static HRESULT WINAPI rds_qi(void *self, const GUID *iid, void **out) { (void)self; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI rds_addref(void *self) { return (ULONG)InterlockedIncrement(&((RaiseDWriteStream *)self)->refs); }
static ULONG WINAPI rds_release(void *self) { return (ULONG)InterlockedDecrement(&((RaiseDWriteStream *)self)->refs); }
static HRESULT WINAPI rds_readfrag(void *s, const void **p, UINT64 o, UINT64 sz, void **ctx) { (void)s; (void)p; (void)o; (void)sz; (void)ctx; return E_FAIL; }
static void WINAPI rds_relfrag(void *s, void *ctx) { (void)s; (void)ctx; }
static HRESULT WINAPI rds_getsize(void *s, UINT64 *sz) { (void)s; (void)sz; RaiseException(0xE0001417u, 0, 0, NULL); return E_FAIL; }
static HRESULT WINAPI rds_getlwt(void *s, UINT64 *t) { (void)s; if (t) *t = 0; return E_NOTIMPL; }
static void *g_rds_vtbl[7] = {
    (void *)rds_qi, (void *)rds_addref, (void *)rds_release,
    (void *)rds_readfrag, (void *)rds_relfrag, (void *)rds_getsize, (void *)rds_getlwt
};

typedef struct {
    void **vtbl;
    LONG refs;
    RaiseDWriteStream *stream;
} RaiseDWriteLoader;

static HRESULT WINAPI rdl_qi(void *self, const GUID *iid, void **out) { (void)self; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI rdl_addref(void *self) { return (ULONG)InterlockedIncrement(&((RaiseDWriteLoader *)self)->refs); }
static ULONG WINAPI rdl_release(void *self) { return (ULONG)InterlockedDecrement(&((RaiseDWriteLoader *)self)->refs); }
static HRESULT WINAPI rdl_create(void *self, const void *k, UINT32 ks, void **out)
{
    RaiseDWriteLoader *l = (RaiseDWriteLoader *)self;
    (void)k; (void)ks;
    InterlockedIncrement(&l->stream->refs);
    *out = l->stream;
    return S_OK;
}
static void *g_rdl_vtbl[4] = { (void *)rdl_qi, (void *)rdl_addref, (void *)rdl_release, (void *)rdl_create };

/* --- Custom IDWriteFontFileLoader whose Release raises SEH when armed (R1 review: dwrite_font_files_equal lb leak) --- */
typedef struct {
    void **vtbl;
    LONG refs;
    int arm_raise_release;
} RaiseRelLoader;
static ULONG WINAPI rrl_addref(void *s) { return (ULONG)InterlockedIncrement(&((RaiseRelLoader *)s)->refs); }
static ULONG WINAPI rrl_release(void *s)
{
    RaiseRelLoader *l = (RaiseRelLoader *)s;
    LONG r = InterlockedDecrement(&l->refs);
    if (l->arm_raise_release) RaiseException(0xE0001420u, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI rrl_create(void *s, const void *k, UINT32 ks, void **out) { (void)s; (void)k; (void)ks; if (out) *out = NULL; return E_FAIL; }
static void *g_rrl_vtbl[4] = { (void *)rdl_qi, (void *)rrl_addref, (void *)rrl_release, (void *)rrl_create };

typedef struct { void *ref_a; void *ref_b; } FfEqArg;
static void call_ffref_equals(void *p)
{
    FfEqArg *a = (FfEqArg *)p;
    VCALL(a->ref_a, 5, BOOL, (void *, void *))(a->ref_a, a->ref_b);
}

static void call_ff_analyze(void *ff)
{
    BOOL sup = FALSE; int ft = 0, fct = 0; UINT32 nf = 0;
    VCALL(ff, 5, HRESULT, (void *, BOOL *, int *, int *, UINT32 *))(ff, &sup, &ft, &fct, &nf);
}

/* --- Custom IDWriteTypography returning >4096 GetFontFeatureCount (H14K-18 / b4dc506f6 uncapped) --- */
typedef struct {
    void **vtbl;
    LONG refs;
    LONG get_calls;
} HugeTypo;
static HRESULT WINAPI ht_qi(void *s, const GUID *i, void **o) { (void)s; (void)i; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ht_addref(void *s) { return (ULONG)InterlockedIncrement(&((HugeTypo *)s)->refs); }
static ULONG WINAPI ht_release(void *s) { return (ULONG)InterlockedDecrement(&((HugeTypo *)s)->refs); }
static HRESULT WINAPI ht_add(void *s, UINT32 t, UINT32 p) { (void)s; (void)t; (void)p; return S_OK; }
static UINT32 WINAPI ht_count(void *s) { (void)s; return 5000u; }
static HRESULT WINAPI ht_get(void *s, UINT32 idx, UINT32 *out)
{
    HugeTypo *t = (HugeTypo *)s;
    InterlockedIncrement(&t->get_calls);
    (void)idx;
    if (out) { out[0] = 0x6167696cu; out[1] = 1; }
    return S_OK;
}
static void *g_ht_vtbl[6] = { (void *)ht_qi, (void *)ht_addref, (void *)ht_release, (void *)ht_add, (void *)ht_count, (void *)ht_get };

/* --- Custom TextAnalysisSource & Sink for AnalyzeNumberSubstitution SEH unwind (H14K-18) --- */
typedef struct {
    void **vtbl;
    void *subst;
} NumSrc;
static HRESULT WINAPI ns_qi(void *s, const GUID *i, void **o) { (void)s; (void)i; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ns_ref(void *s) { (void)s; return 1; }
static HRESULT WINAPI ns_text_at(void *s, UINT32 pos, const WCHAR **t, UINT32 *len)
{
    (void)s;
    static const WCHAR kDigits[] = L"123";
    if (pos >= 3) { *t = NULL; *len = 0; return S_OK; }
    *t = kDigits + pos; *len = 3 - pos;
    return S_OK;
}
static HRESULT WINAPI ns_text_before(void *s, UINT32 pos, const WCHAR **t, UINT32 *len) { (void)s; (void)pos; *t = NULL; *len = 0; return S_OK; }
static int WINAPI ns_dir(void *s) { (void)s; return 0; }
static HRESULT WINAPI ns_loc(void *s, UINT32 pos, UINT32 *len, const WCHAR **loc) { (void)s; (void)pos; *len = 3; *loc = L"ar-SA"; return S_OK; }
static HRESULT WINAPI ns_subst(void *s, UINT32 pos, UINT32 *len, void **out)
{
    NumSrc *ns = (NumSrc *)s;
    (void)pos;
    *len = 3;
    VCALL(ns->subst, 1, ULONG, (void *))(ns->subst); /* AddRef */
    *out = ns->subst;
    return S_OK;
}
static void *g_ns_vtbl[8] = {
    (void *)ns_qi, (void *)ns_ref, (void *)ns_ref,
    (void *)ns_text_at, (void *)ns_text_before, (void *)ns_dir, (void *)ns_loc, (void *)ns_subst
};

typedef struct { void **vtbl; } RaiseSink;
static HRESULT WINAPI rs_set_script(void *s, UINT32 p, UINT32 l, const void *sa) { (void)s; (void)p; (void)l; (void)sa; return S_OK; }
static HRESULT WINAPI rs_set_lb(void *s, UINT32 p, UINT32 l, const void *lb) { (void)s; (void)p; (void)l; (void)lb; return S_OK; }
static HRESULT WINAPI rs_set_bidi(void *s, UINT32 p, UINT32 l, UINT8 e, UINT8 r) { (void)s; (void)p; (void)l; (void)e; (void)r; return S_OK; }
static HRESULT WINAPI rs_set_num(void *s, UINT32 p, UINT32 l, void *ns) { (void)s; (void)p; (void)l; (void)ns; RaiseException(0xE0001418u, 0, 0, NULL); return S_OK; }
static void *g_rs_vtbl[7] = {
    (void *)ns_qi, (void *)ns_ref, (void *)ns_ref,
    (void *)rs_set_script, (void *)rs_set_lb, (void *)rs_set_bidi, (void *)rs_set_num
};

typedef struct { void *an; void *src; void *sink; } AnalyzeNumArg;
static void call_analyze_num(void *p)
{
    AnalyzeNumArg *a = (AnalyzeNumArg *)p;
    VCALL(a->an, 5, HRESULT, (void *, void *, UINT32, UINT32, void *))(a->an, a->src, 0, 3, a->sink);
}

/* --- Custom IDWriteFontCollection whose AddRef raises SEH (H14K-18) --- */
typedef struct { void **vtbl; } RaiseColl;
static ULONG WINAPI rc_addref(void *s) { (void)s; RaiseException(0xE0001419u, 0, 0, NULL); return 1; }
static UINT32 WINAPI rc_cnt(void *s) { (void)s; return 0; }
static HRESULT WINAPI rc_getfam(void *s, UINT32 i, void **f) { (void)s; (void)i; *f = NULL; return E_FAIL; }
static HRESULT WINAPI rc_find(void *s, const WCHAR *n, UINT32 *i, BOOL *ex) { (void)s; (void)n; *i = 0; *ex = FALSE; return S_OK; }
static void *g_rc_vtbl[7] = {
    (void *)ns_qi, (void *)rc_addref, (void *)ns_ref,
    (void *)rc_cnt, (void *)rc_getfam, (void *)rc_find, (void *)rc_getfam
};

typedef struct { void *fb; void *coll; } AddMapArg;
static void call_add_mapping(void *p)
{
    AddMapArg *a = (AddMapArg *)p;
    UINT32 rng[2] = { 0x41, 0x5A };
    const WCHAR *fam = L"Arial";
    VCALL(a->fb, 3, HRESULT, (void *, const void *, UINT32, const WCHAR **, UINT32, void *, const WCHAR *, const WCHAR *, float))(
        a->fb, rng, 1, &fam, 1, a->coll, NULL, NULL, 1.0f);
}

static void test_dwrite_all(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibrary(dwrite.dll)");
    if (!dw) return;

    HRESULT (WINAPI *pCreateFactory)(int, const GUID *, void **) = (void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreateFactory != NULL, "GetProcAddress(DWriteCreateFactory)");
    if (!pCreateFactory) return;

    GuardPair gp;
    CHECK(alloc_guard_pair(&gp), "dwrite guard pair");

    /* NX-vtable mock COM object (32 slots all pointing into PAGE_READWRITE data) */
    void *nx_vtbl[32];
    for (int i = 0; i < 32; i++) nx_vtbl[i] = gp.base;
    MockObj nx_obj = { nx_vtbl };

    void *fac = NULL;
    CHECK(pCreateFactory(0 /* SHARED */, &kIID_IDWriteFactory, &fac) == S_OK && fac, "DWriteCreateFactory");
    if (!fac) { free_guard_pair(&gp); return; }

    /* --- H14K-17: CreateCustomFontFileReference huge key_size --- */
    {
        RaiseDWriteStream stm = { g_rds_vtbl, 0 };
        RaiseDWriteLoader ldr = { g_rdl_vtbl, 1, &stm };
        HRESULT hr = VCALL(fac, 13, HRESULT, (void *, void *))(fac, &ldr); /* RegisterFontFileLoader */
        CHECK(hr == S_OK, "RegisterFontFileLoader (0x%08lX)", (unsigned long)hr);

        void *ff = NULL;
        hr = VCALL(fac, 8, HRESULT, (void *, const void *, UINT32, void *, void **))(fac, gp.base, 0x40000000u, &ldr, &ff);
        CHECK(FAILED(hr) && ff == NULL, "H14K-17 CreateCustomFontFileReference huge size (0x%08lX)", (unsigned long)hr);

        /* SEH unwind in open_custom_stream_face: stream->GetFileSize raises, stream->Release MUST run */
        UINT32 key = 1;
        hr = VCALL(fac, 8, HRESULT, (void *, const void *, UINT32, void *, void **))(fac, &key, sizeof(key), &ldr, &ff);
        CHECK(hr == S_OK && ff != NULL, "CreateCustomFontFileReference valid (0x%08lX)", (unsigned long)hr);
        if (ff) {
            struct seh_ctx ctx = { 0 };
            int caught = seh_call(call_ff_analyze, ff, &ctx);
            CHECK(caught && ctx.code == 0xE0001417u, "H14K-17 Analyze SEH caught (caught=%d code=0x%08lX)", caught, (unsigned long)ctx.code);
            CHECK(stm.refs == 0, "H14K-17 open_custom_stream_face released stream on SEH unwind (refs=%ld)", (long)stm.refs);
            VCALL(ff, 2, ULONG, (void *))(ff);
        }
        VCALL(fac, 14, HRESULT, (void *, void *))(fac, &ldr); /* UnregisterFontFileLoader */
    }

    /* --- R1 review: dwrite_font_files_equal SEH unwind releases lb when la->Release raises --- */
    {
        void *fac3 = NULL;
        if (VCALL(fac, 0, HRESULT, (void *, const GUID *, void **))(fac, &kIID_IDWriteFactory3, &fac3) == S_OK && fac3) {
            RaiseRelLoader la = { g_rrl_vtbl, 1, 0 }, lb = { g_rrl_vtbl, 1, 0 };
            VCALL(fac, 13, HRESULT, (void *, void *))(fac, &la);
            VCALL(fac, 13, HRESULT, (void *, void *))(fac, &lb);
            void *ffa = NULL, *ffb = NULL, *refa = NULL, *refb = NULL;
            UINT32 ka = 1, kb = 2;
            VCALL(fac, 8, HRESULT, (void *, const void *, UINT32, void *, void **))(fac, &ka, sizeof(ka), &la, &ffa);
            VCALL(fac, 8, HRESULT, (void *, const void *, UINT32, void *, void **))(fac, &kb, sizeof(kb), &lb, &ffb);
            if (ffa && ffb) {
                /* IDWriteFactory3 slot 33: CreateFontFaceReference(file, index, sims, &ref) */
                VCALL(fac3, 33, HRESULT, (void *, void *, UINT32, int, void **))(fac3, ffa, 0, 0, &refa);
                VCALL(fac3, 33, HRESULT, (void *, void *, UINT32, int, void **))(fac3, ffb, 0, 0, &refb);
                if (refa && refb) {
                    LONG lb_before = lb.refs;
                    la.arm_raise_release = 1;
                    FfEqArg arg = { refa, refb };
                    struct seh_ctx ctx = { 0 };
                    int caught = seh_call(call_ffref_equals, &arg, &ctx);
                    la.arm_raise_release = 0;
                    CHECK(caught && ctx.code == 0xE0001420u, "R1 dwrite_font_files_equal SEH caught (caught=%d code=0x%08lX)", caught, (unsigned long)ctx.code);
                    CHECK(lb.refs == lb_before, "R1 dwrite_font_files_equal released lb on la->Release SEH unwind (before=%ld after=%ld)", (long)lb_before, (long)lb.refs);
                }
                if (refb) VCALL(refb, 2, ULONG, (void *))(refb);
                if (refa) VCALL(refa, 2, ULONG, (void *))(refa);
            }
            if (ffb) VCALL(ffb, 2, ULONG, (void *))(ffb);
            if (ffa) VCALL(ffa, 2, ULONG, (void *))(ffa);
            VCALL(fac, 14, HRESULT, (void *, void *))(fac, &lb);
            VCALL(fac, 14, HRESULT, (void *, void *))(fac, &la);
            VCALL(fac3, 2, ULONG, (void *))(fac3);
        }
    }

    /* --- H14K-17: GdiInterop1 NX COM probes --- */
    {
        void *gi = NULL, *gi1 = NULL;
        HRESULT hr = VCALL(fac, 17, HRESULT, (void *, void **))(fac, &gi); /* GetGdiInterop */
        CHECK(hr == S_OK && gi, "GetGdiInterop");
        if (gi) {
            hr = VCALL(gi, 0, HRESULT, (void *, const GUID *, void **))(gi, &kIID_IDWriteGdiInterop1, &gi1);
            CHECK(hr == S_OK && gi1, "QI IDWriteGdiInterop1");
            if (gi1) {
                LOGFONTW lf;
                memset(&lf, 0, sizeof(lf));
                lstrcpyW(lf.lfFaceName, L"Arial");
                void *out_font = NULL, *out_sub = NULL;
                FONTSIGNATURE fs;
                /* IDWriteGdiInterop1 slots: 8=CreateFontFromLOGFONT(lf,coll,font), 9=GetFontSignature(face,sig), 10=GetFontSignature(font,sig), 11=GetMatchingFontsByLOGFONT */
                hr = VCALL(gi1, 8, HRESULT, (void *, const LOGFONTW *, void *, void **))(gi1, &lf, &nx_obj, &out_font);
                CHECK(hr == E_INVALIDARG && !out_font, "H14K-17 GdiInterop1::CreateFontFromLOGFONT NX coll (0x%08lX)", (unsigned long)hr);
                hr = VCALL(gi1, 9, HRESULT, (void *, void *, FONTSIGNATURE *))(gi1, &nx_obj, &fs);
                CHECK(hr == E_INVALIDARG, "H14K-17 GdiInterop1::GetFontSignature(face) NX (0x%08lX)", (unsigned long)hr);
                hr = VCALL(gi1, 10, HRESULT, (void *, void *, FONTSIGNATURE *))(gi1, &nx_obj, &fs);
                CHECK(hr == E_INVALIDARG, "H14K-17 GdiInterop1::GetFontSignature(font) NX (0x%08lX)", (unsigned long)hr);
                hr = VCALL(gi1, 11, HRESULT, (void *, const LOGFONTW *, void *, void **))(gi1, &lf, &nx_obj, &out_sub);
                CHECK(hr == E_INVALIDARG && !out_sub, "H14K-17 GdiInterop1::GetMatchingFontsByLOGFONT NX fontset (0x%08lX)", (unsigned long)hr);
                VCALL(gi1, 2, ULONG, (void *))(gi1);
            }
            VCALL(gi, 2, ULONG, (void *))(gi);
        }
    }

    /* --- H14K-17: IDWriteFactory4::ComputeGlyphOrigins NX fontFace + Factory5 InMemory/Remote --- */
    {
        void *fac4 = NULL, *fac5 = NULL;
        if (VCALL(fac, 0, HRESULT, (void *, const GUID *, void **))(fac, &kIID_IDWriteFactory4, &fac4) == S_OK && fac4) {
            /* ComputeGlyphOrigins(run, origin, origins): find slot on IDWriteFactory4:
             * Factory=24 slots(0..23), F1=26, F2=31, F3=44, F4: TranslateColorGlyphRun=44, ComputeGlyphOrigins(3-arg)=45, ComputeGlyphOrigins(5-arg)=46 */
            struct {
                void *fontFace;
                float fontEmSize;
                UINT32 glyphCount;
                const UINT16 *glyphIndices;
                const float *glyphAdvances;
                const void *glyphOffsets;
                BOOL isSideways;
                UINT32 bidiLevel;
            } run;
            UINT16 gidx[1] = { 1 };
            float gadv[1] = { 10.0f };
            run.fontFace = &nx_obj;
            run.fontEmSize = 16.0f;
            run.glyphCount = 1;
            run.glyphIndices = gidx;
            run.glyphAdvances = gadv;
            run.glyphOffsets = NULL;
            run.isSideways = FALSE;
            run.bidiLevel = 1; /* RTL -> calls fontFace->GetMetrics */
            DwPt2F origin = { 0, 0 }, origins[1] = { {0, 0} };
            HRESULT hr = VCALL(fac4, 41, HRESULT, (void *, const void *, DwPt2F, void *))(fac4, &run, origin, origins);
            CHECK(hr == E_INVALIDARG, "H14K-17 ComputeGlyphOrigins NX fontFace (0x%08lX)", (unsigned long)hr);
            VCALL(fac4, 2, ULONG, (void *))(fac4);
        }
        if (VCALL(fac, 0, HRESULT, (void *, const GUID *, void **))(fac, &kIID_IDWriteFactory5, &fac5) == S_OK && fac5) {
            /* IDWriteFactory5: 43=CreateFontSetBuilder, 44=CreateInMemoryFontFileLoader, 45=CreateHttpFontFileLoader */
            void *inmem = NULL, *http = NULL;
            HRESULT hr = VCALL(fac5, 44, HRESULT, (void *, void **))(fac5, &inmem);
            CHECK(hr == S_OK && inmem, "CreateInMemoryFontFileLoader");
            if (inmem) {
                void *ff = NULL;
                BYTE dummy[4] = { 1, 2, 3, 4 };
                hr = VCALL(inmem, 4, HRESULT, (void *, void *, const void *, UINT32, void *, void **))(inmem, &nx_obj, dummy, 4, NULL, &ff);
                CHECK(hr == E_INVALIDARG && !ff, "H14K-17 InMemLoader NX factory (0x%08lX)", (unsigned long)hr);
                hr = VCALL(inmem, 4, HRESULT, (void *, void *, const void *, UINT32, void *, void **))(inmem, fac, dummy, 4, &nx_obj, &ff);
                CHECK(hr == E_INVALIDARG && !ff, "H14K-17 InMemLoader NX owner (0x%08lX)", (unsigned long)hr);
                VCALL(inmem, 2, ULONG, (void *))(inmem);
            }
            hr = VCALL(fac5, 45, HRESULT, (void *, const WCHAR *, const WCHAR *, void **))(fac5, NULL, NULL, &http);
            CHECK(hr == S_OK && http, "CreateHttpFontFileLoader");
            if (http) {
                void *rs = NULL;
                /* RemoteFontFileLoader slot 4 = CreateRemoteStreamFromKey */
                hr = VCALL(http, 4, HRESULT, (void *, const void *, UINT32, void **))(http, gp.base, 0x40000000u, &rs);
                CHECK(FAILED(hr) && !rs, "H14K-17 CreateRemoteStreamFromKey huge key_size (0x%08lX)", (unsigned long)hr);
                VCALL(http, 2, ULONG, (void *))(http);
            }
            VCALL(fac5, 2, ULONG, (void *))(fac5);
        }
    }

    /* --- H14K-18: TextAnalyzer2::GetJustifiedGlyphs, TextLayout huge typography, AnalyzeNumberSubstitution SEH, FallbackBuilder --- */
    {
        void *an = NULL, *an2 = NULL;
        HRESULT hr = VCALL(fac, 21, HRESULT, (void *, void **))(fac, &an); /* CreateTextAnalyzer */
        CHECK(hr == S_OK && an, "CreateTextAnalyzer");
        if (an) {
            hr = VCALL(an, 0, HRESULT, (void *, const GUID *, void **))(an, &kIID_IDWriteTextAnalyzer2, &an2);
            CHECK(hr == S_OK && an2, "QI IDWriteTextAnalyzer2");
            if (an2) {
                /* DWriteTextAnalyzer2: IUnknown(3)+TA(7)=10, TA1 adds GetJustifiedGlyphs at slot 18 */
                DwScriptAnalysis sa = { 1, 0 };
                UINT32 act = 0;
                hr = VCALL(an2, 18, HRESULT, (void *, void *, float, DwScriptAnalysis, UINT32, UINT32, UINT32,
                    const UINT16 *, const UINT16 *, const float *, const float *, const void *, const void *, UINT32 *, UINT16 *, UINT16 *, float *, void *))(
                    an2, NULL, 12.0f, sa, 0x40000000u, 1, 1, (const UINT16 *)gp.noaccess, (const UINT16 *)gp.base, (const float *)gp.base,
                    (const float *)gp.base, gp.base, gp.base, &act, (UINT16 *)gp.base, (UINT16 *)gp.base, (float *)gp.base, gp.base);
                CHECK(FAILED(hr), "H14K-18 GetJustifiedGlyphs huge len (0x%08lX)", (unsigned long)hr);
                VCALL(an2, 2, ULONG, (void *))(an2);
            }

            /* AnalyzeNumberSubstitution SEH unwind refcount check */
            void *subst = NULL;
            hr = VCALL(fac, 22, HRESULT, (void *, int, const WCHAR *, BOOL, void **))(fac, 3 /* NATIONAL */, L"ar-SA", FALSE, &subst);
            CHECK(hr == S_OK && subst, "CreateNumberSubstitution");
            if (subst) {
                /* Baseline refcount is 1; probe via AddRef/Release */
                NumSrc src = { g_ns_vtbl, subst };
                RaiseSink sink = { g_rs_vtbl };
                AnalyzeNumArg arg = { an, &src, &sink };
                struct seh_ctx ctx = { 0 };
                int caught = seh_call(call_analyze_num, &arg, &ctx);
                CHECK(caught && ctx.code == 0xE0001418u, "H14K-18 AnalyzeNumberSubstitution SEH caught (caught=%d code=0x%08lX)", caught, (unsigned long)ctx.code);
                ULONG rem = VCALL(subst, 2, ULONG, (void *))(subst);
                CHECK(rem == 0, "H14K-18 AnalyzeNumberSubstitution released subst on SEH unwind (rem=%lu)", (unsigned long)rem);
            }
            VCALL(an, 2, ULONG, (void *))(an);
        }

        /* TextLayout with custom IDWriteTypography returning huge GetFontFeatureCount */
        void *fmt = NULL, *lay = NULL;
        hr = VCALL(fac, 15, HRESULT, (void *, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **))(
            fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-us", &fmt);
        CHECK(hr == S_OK && fmt, "CreateTextFormat");
        if (fmt) {
            hr = VCALL(fac, 18, HRESULT, (void *, const WCHAR *, UINT32, void *, float, float, void **))(
                fac, L"Hello", 5, fmt, 200.0f, 100.0f, &lay);
            CHECK(hr == S_OK && lay, "CreateTextLayout");
            if (lay) {
                HugeTypo ht = { g_ht_vtbl, 1, 0 };
                DwTextRange tr = { 0, 5 };
                /* IDWriteTextFormat has 28 slots (0..27). IDWriteTextLayout: 28+12=40 SetTypography, 28+32=60 GetMetrics */
                hr = VCALL(lay, 40, HRESULT, (void *, void *, DwTextRange))(lay, &ht, tr);
                CHECK(hr == S_OK, "SetTypography huge mock (0x%08lX)", (unsigned long)hr);
                BYTE tm[40] = { 0 };
                hr = VCALL(lay, 60, HRESULT, (void *, void *))(lay, tm);
                CHECK(hr == S_OK && ht.get_calls == 5000, "H14K-18 TextLayout uncapped GetFontFeatureCount (hr=0x%08lX calls=%ld)", (unsigned long)hr, (long)ht.get_calls);
                VCALL(lay, 2, ULONG, (void *))(lay);
            }
            VCALL(fmt, 2, ULONG, (void *))(fmt);
        }

        /* IDWriteFactory2::CreateFontFallbackBuilder + AddMapping NX coll & SEH unwind */
        void *fac2 = NULL;
        static const GUID kIID_IDWriteFactory2 = { 0x0439fc60, 0xca44, 0x4994, { 0x8d, 0xee, 0x3a, 0x9a, 0xf7, 0xb7, 0x32, 0xec } };
        if (VCALL(fac, 0, HRESULT, (void *, const GUID *, void **))(fac, &kIID_IDWriteFactory2, &fac2) == S_OK && fac2) {
            void *fb = NULL;
            /* IDWriteFactory2: F0(24)+F1(2)=26: 26=GetSystemFontFallback, 27=CreateFontFallbackBuilder */
            hr = VCALL(fac2, 27, HRESULT, (void *, void **))(fac2, &fb);
            CHECK(hr == S_OK && fb, "CreateFontFallbackBuilder");
            if (fb) {
                UINT32 rng[2] = { 0x41, 0x5A };
                const WCHAR *fam = L"Arial";
                hr = VCALL(fb, 3, HRESULT, (void *, const void *, UINT32, const WCHAR **, UINT32, void *, const WCHAR *, const WCHAR *, float))(
                    fb, rng, 1, &fam, 1, &nx_obj, NULL, NULL, 1.0f);
                CHECK(hr == E_INVALIDARG, "H14K-18 FallbackBuilder::AddMapping NX coll (0x%08lX)", (unsigned long)hr);

                RaiseColl rcoll = { g_rc_vtbl };
                AddMapArg ma = { fb, &rcoll };
                struct seh_ctx ctx = { 0 };
                int caught = seh_call(call_add_mapping, &ma, &ctx);
                CHECK(caught && ctx.code == 0xE0001419u, "H14K-18 FallbackBuilder::AddMapping SEH caught (caught=%d code=0x%08lX)", caught, (unsigned long)ctx.code);
                VCALL(fb, 2, ULONG, (void *))(fb);
            }
            VCALL(fac2, 2, ULONG, (void *))(fac2);
        }
    }

    VCALL(fac, 2, ULONG, (void *))(fac);
    free_guard_pair(&gp);
}

int main(void)
{
    test_gdiplus_all();
    test_usp10_all();
    test_dwrite_all();
    printf("test_h14k_uspgdip_1440: pass=%ld fail=%ld\n", (long)g_pass, (long)g_fail);
    if (g_fail == 0) printf("TEST_H14K_USPGDIP_1440 OK\n");
    fflush(stdout);
    return g_fail ? 1 : 0;
}
