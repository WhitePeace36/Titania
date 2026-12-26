/*
 * Hunt-15 Priority #5A GDI+ & WIC regression test:
 *   - H15K-3  : GpBitmap::pbgra freed under pbgra_mu (GIF/TIFF frame switch + metafile close)
 *   - H15K-4  : WIC Scaler/Clipper/FlipRotator/ColorTransform::Initialize lock & publish ordering
 *   - H15K-5  : GdipEnumerateMetafile* GP_LOCK(g), atomic m->enumerating, SEH unwind restore
 *   - H15K-6  : GdipBitmapLockBits probe rc/d/Scan0 before b->locked = 1 (incl. bottom-up stride)
 *   - H15K-16 : GdipIsMatrixEqual / GdipIsMatrixIdentity (-0.0f, NaN, probe r)
 *   - H15K-17 : GdipDrawImageFX negative src origin, gp_obj_valid(e/xform), probe src, finite ROI
 *   - H15K-18 : GdipDrawDriverString gp_obj_valid(font/brush/m), clamp_dev, EMF+ playback w/ matrix
 *   - H15K-21 : WIC BlockWriterEnum::Clone cursor, EnumItems/EnumUnknown::Skip overflow/boundary,
 *               Frame::GetColorContexts probe actual/ctx
 *   - H15K-22 : WIC SEH unwind leaks (CreateBitmapFromSourceRect, InitializeFromBlockReader,
 *               MetaReader::load_stream/SetValue, CreateMetadataWriterFromReader)
 *   - H15K-26 : NaN/Inf float-to-int UB in WIC wic_convert.cpp & GDI+
 *   - H15K-27 : Signed 32-bit overflow in wic_meta.cpp parse_elem & gdiplus_metafile.cpp EmfToWmfBits
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- Cross-arch SEH helper (triggers real RtlUnwindEx / RtlUnwind) ---- */
#define H15K_SEH_CODE 0xE0001522u
struct seh_ctx { DWORD code; };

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

/* ---- GDI+ flat API types & loader ---- */
typedef int GpStatus;
typedef float REAL;
typedef DWORD ARGB;
typedef INT PixelFormat;
typedef struct { INT X, Y, Width, Height; } GpRect;
typedef struct { REAL X, Y, Width, Height; } GpRectF;
typedef struct { REAL X, Y; } GpPointF;
typedef struct { UINT Width, Height; INT Stride; INT PixelFormat; void *Scan0; UINT_PTR Reserved; } GpBitmapData;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput;
typedef BOOL (WINAPI *EnumerateMetafileProc)(INT, UINT, UINT, const BYTE *, void *);

enum {
    GP_Ok = 0, GP_InvalidParameter = 2, GP_ObjectBusy = 4, GP_WrongState = 8,
    GP_UnitPixel = 2, GP_PF_32bppARGB = 0x26200A, GP_PF_8bppIndexed = 0x30803,
    GP_LockRead = 1, GP_LockWrite = 2, GP_LockUserInputBuf = 4,
    GP_EmfTypeEmfPlusOnly = 4, GP_MetafileFrameUnitPixel = 2
};

static HMODULE g_gp;
#define GP_SYM(ret, name, args) static ret (WINAPI *p_##name) args
GP_SYM(GpStatus, GdiplusStartup, (ULONG_PTR *, const GdiplusStartupInput *, void *));
GP_SYM(void, GdiplusShutdown, (ULONG_PTR));
GP_SYM(GpStatus, GdipCreateBitmapFromScan0, (INT, INT, INT, PixelFormat, BYTE *, void **));
GP_SYM(GpStatus, GdipDisposeImage, (void *));
GP_SYM(GpStatus, GdipGetImageGraphicsContext, (void *, void **));
GP_SYM(GpStatus, GdipDeleteGraphics, (void *));
GP_SYM(GpStatus, GdipGraphicsClear, (void *, ARGB));
GP_SYM(GpStatus, GdipBitmapGetPixel, (void *, INT, INT, ARGB *));
GP_SYM(GpStatus, GdipBitmapSetPixel, (void *, INT, INT, ARGB));
GP_SYM(GpStatus, GdipBitmapLockBits, (void *, const GpRect *, UINT, PixelFormat, GpBitmapData *));
GP_SYM(GpStatus, GdipBitmapUnlockBits, (void *, GpBitmapData *));
GP_SYM(GpStatus, GdipLoadImageFromStream, (IStream *, void **));
GP_SYM(GpStatus, GdipImageSelectActiveFrame, (void *, const GUID *, UINT));
GP_SYM(GpStatus, GdipDrawImageI, (void *, void *, INT, INT));
GP_SYM(GpStatus, GdipImageRotateFlip, (void *, INT));
GP_SYM(GpStatus, GdipGetDC, (void *, HDC *));
GP_SYM(GpStatus, GdipReleaseDC, (void *, HDC));
GP_SYM(GpStatus, GdipDrawImageRectRect, (void *, void *, REAL, REAL, REAL, REAL, REAL, REAL, REAL, REAL, INT, void *, void *, void *));
GP_SYM(GpStatus, GdipRecordMetafile, (HDC, INT, const GpRectF *, INT, const WCHAR *, void **));
GP_SYM(GpStatus, GdipEnumerateMetafileDestRect, (void *, void *, const GpRectF *, EnumerateMetafileProc, void *, void *));
GP_SYM(GpStatus, GdipPlayMetafileRecord, (void *, INT, UINT, UINT, const BYTE *));
GP_SYM(GpStatus, GdipSaveGraphics, (void *, UINT *));
GP_SYM(GpStatus, GdipRestoreGraphics, (void *, UINT));
GP_SYM(GpStatus, GdipCreateMatrix, (void **));
GP_SYM(GpStatus, GdipCreateMatrix2, (REAL, REAL, REAL, REAL, REAL, REAL, void **));
GP_SYM(GpStatus, GdipDeleteMatrix, (void *));
GP_SYM(GpStatus, GdipInvertMatrix, (void *));
GP_SYM(GpStatus, GdipRotateMatrix, (void *, REAL, INT));
GP_SYM(GpStatus, GdipIsMatrixIdentity, (const void *, BOOL *));
GP_SYM(GpStatus, GdipIsMatrixEqual, (const void *, const void *, BOOL *));
GP_SYM(GpStatus, GdipSetWorldTransform, (void *, const void *));
GP_SYM(GpStatus, GdipGetWorldTransform, (void *, void *));
GP_SYM(GpStatus, GdipGetMatrixElements, (const void *, REAL *));
GP_SYM(GpStatus, GdipCreateEffect, (GUID, void **));
GP_SYM(GpStatus, GdipDeleteEffect, (void *));
GP_SYM(GpStatus, GdipSetEffectParameters, (void *, const void *, UINT));
GP_SYM(GpStatus, GdipDrawImageFX, (void *, void *, GpRectF *, void *, void *, void *, INT));
GP_SYM(GpStatus, GdipCreateSolidFill, (ARGB, void **));
GP_SYM(GpStatus, GdipDeleteBrush, (void *));
GP_SYM(GpStatus, GdipCreateFontFamilyFromName, (const WCHAR *, void *, void **));
GP_SYM(GpStatus, GdipGetGenericFontFamilySansSerif, (void **));
GP_SYM(GpStatus, GdipDeleteFontFamily, (void *));
GP_SYM(GpStatus, GdipCreateFont, (const void *, REAL, INT, INT, void **));
GP_SYM(GpStatus, GdipDeleteFont, (void *));
GP_SYM(GpStatus, GdipDrawDriverString, (void *, const WORD *, INT, const void *, const void *, const GpPointF *, INT, const void *));
GP_SYM(GpStatus, GdipBitmapConvertFormat, (void *, PixelFormat, INT, INT, void *, REAL));
GP_SYM(GpStatus, GdipCreateImageAttributes, (void **));
GP_SYM(GpStatus, GdipDisposeImageAttributes, (void *));
GP_SYM(GpStatus, GdipSetImageAttributesColorMatrix, (void *, INT, BOOL, const void *, const void *, INT));
GP_SYM(UINT, GdipEmfToWmfBits, (HENHMETAFILE, UINT, BYTE *, INT, INT));

static int load_gdip(void)
{
    g_gp = LoadLibraryA("gdiplus.dll");
    if (!g_gp) return 0;
#define LOAD(n) if (!(p_##n = (void *)GetProcAddress(g_gp, #n))) { fprintf(stderr, "missing %s\n", #n); return 0; }
    LOAD(GdiplusStartup); LOAD(GdiplusShutdown);
    LOAD(GdipCreateBitmapFromScan0); LOAD(GdipDisposeImage);
    LOAD(GdipGetImageGraphicsContext); LOAD(GdipDeleteGraphics);
    LOAD(GdipGraphicsClear); LOAD(GdipBitmapGetPixel); LOAD(GdipBitmapSetPixel);
    LOAD(GdipBitmapLockBits); LOAD(GdipBitmapUnlockBits);
    LOAD(GdipLoadImageFromStream); LOAD(GdipImageSelectActiveFrame);
    LOAD(GdipDrawImageI); LOAD(GdipDrawImageRectRect);
    LOAD(GdipImageRotateFlip); LOAD(GdipGetDC); LOAD(GdipReleaseDC);
    LOAD(GdipRecordMetafile); LOAD(GdipEnumerateMetafileDestRect); LOAD(GdipPlayMetafileRecord);
    LOAD(GdipSaveGraphics); LOAD(GdipRestoreGraphics);
    LOAD(GdipCreateMatrix); LOAD(GdipCreateMatrix2); LOAD(GdipDeleteMatrix);
    LOAD(GdipInvertMatrix); LOAD(GdipRotateMatrix);
    LOAD(GdipIsMatrixIdentity); LOAD(GdipIsMatrixEqual);
    LOAD(GdipSetWorldTransform); LOAD(GdipGetWorldTransform); LOAD(GdipGetMatrixElements);
    LOAD(GdipCreateEffect); LOAD(GdipDeleteEffect); LOAD(GdipSetEffectParameters);
    LOAD(GdipDrawImageFX);
    LOAD(GdipCreateSolidFill); LOAD(GdipDeleteBrush);
    LOAD(GdipCreateFontFamilyFromName); LOAD(GdipGetGenericFontFamilySansSerif); LOAD(GdipDeleteFontFamily);
    LOAD(GdipCreateFont); LOAD(GdipDeleteFont);
    LOAD(GdipDrawDriverString);
    LOAD(GdipBitmapConvertFormat);
    LOAD(GdipCreateImageAttributes); LOAD(GdipDisposeImageAttributes); LOAD(GdipSetImageAttributesColorMatrix);
    LOAD(GdipEmfToWmfBits);
#undef LOAD
    return 1;
}

static IStream *stream_from_bytes(const void *data, size_t len)
{
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len);
    if (!hg) return NULL;
    void *p = GlobalLock(hg);
    memcpy(p, data, len);
    GlobalUnlock(hg);
    IStream *s = NULL;
    if (FAILED(CreateStreamOnHGlobal(hg, TRUE, &s))) { GlobalFree(hg); return NULL; }
    return s;
}

/* ---- H15K-3: GpBitmap::pbgra lock during animated GIF frame switch ---- */
static const BYTE kGif2Frame[] = {
    'G','I','F','8','9','a', 2,0, 2,0, 0x80,0,0,
    0xff,0x00,0x00, 0x00,0xff,0x00,
    0x21,0xf9,4, 0x04, 1,0, 0, 0,
    0x2c, 0,0, 0,0, 2,0, 2,0, 0x00, 2, 2, 0x4c,0x01, 0,
    0x21,0xf9,4, 0x04, 1,0, 0, 0,
    0x2c, 0,0, 0,0, 2,0, 2,0, 0x00, 2, 2, 0x44,0x02, 0,
    0x3b
};
static const GUID kFrameDimTime = { 0x6aedbd6d, 0x3fb5, 0x418a, { 0x83,0xa6,0x7f,0x45,0x22,0x9d,0xc8,0x72 } };

typedef struct { void *img; volatile LONG stop; int mode; } gif_race_arg;
static DWORD WINAPI gif_switch_thread(void *p)
{
    gif_race_arg *a = (gif_race_arg *)p;
    for (int i = 0; i < 60 && !a->stop; i++) {
        if (a->mode == 0) p_GdipImageSelectActiveFrame(a->img, &kFrameDimTime, (UINT)(i & 1));
        else p_GdipImageRotateFlip(a->img, 1 /* Rotate90FlipNone */);
    }
    return 0;
}
static void test_h15k_3(void)
{
    IStream *s = stream_from_bytes(kGif2Frame, sizeof(kGif2Frame));
    void *gif = NULL, *dst = NULL, *g = NULL;
    GpStatus st = p_GdipLoadImageFromStream(s, &gif);
    CHECK(st == GP_Ok && gif != NULL, "H15K-3 load animated gif st=%d", st);
    p_GdipCreateBitmapFromScan0(4, 4, 0, GP_PF_32bppARGB, NULL, &dst);
    p_GdipGetImageGraphicsContext(dst, &g);
    if (gif && g) {
        gif_race_arg arg = { gif, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, gif_switch_thread, &arg, 0, NULL);
        for (int i = 0; i < 60; i++) p_GdipDrawImageI(g, gif, 0, 0);
        arg.stop = 1;
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CHECK(1, "H15K-3 concurrent GIF frame switch + draw survived");
    }
    if (g) p_GdipDeleteGraphics(g);
    if (dst) p_GdipDisposeImage(dst);
    if (gif) p_GdipDisposeImage(gif);
    if (s) IStream_Release(s);

    /* R1#1: mmap-backed (256x256, 256 KiB) concurrent RotateFlip + DrawImage on both ARGB (pbgra) & PARGB (own_buf) */
    const PixelFormat fmts[2] = { GP_PF_32bppARGB, 0xE200B /* PF_32bppPARGB */ };
    for (int k = 0; k < 2; k++) {
        void *big = NULL, *bdst = NULL, *bg = NULL;
        p_GdipCreateBitmapFromScan0(256, 256, 0, fmts[k], NULL, &big);
        p_GdipCreateBitmapFromScan0(256, 256, 0, GP_PF_32bppARGB, NULL, &bdst);
        p_GdipGetImageGraphicsContext(bdst, &bg);
        if (big && bg) {
            gif_race_arg arg = { big, 0, 1 };
            HANDLE th = CreateThread(NULL, 0, gif_switch_thread, &arg, 0, NULL);
            for (int i = 0; i < 60; i++) p_GdipDrawImageI(bg, big, 0, 0);
            arg.stop = 1;
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
            CHECK(1, "H15K-3 mmap 256x256 RotateFlip + DrawImage fmt=%#x survived", fmts[k]);
        }
        if (bg) p_GdipDeleteGraphics(bg);
        if (bdst) p_GdipDisposeImage(bdst);
        if (big) p_GdipDisposeImage(big);
    }
}

/* ---- H15K-5: GdipEnumerateMetafile* GP_LOCK(g), atomic enumerating, SEH unwind ---- */
typedef struct {
    void *g, *g2, *meta;
    HANDLE ev_in_cb, ev_done;
    GpStatus save_st, enum_st, play_st;
    int do_raise;
    int ran;
} enum5_ctx;

static BOOL WINAPI dummy_enum_cb(INT t, UINT f, UINT sz, const BYTE *d, void *u)
{
    (void)t; (void)f; (void)sz; (void)d; (void)u;
    return FALSE;
}

static DWORD WINAPI enum5_contend_thread(void *p)
{
    enum5_ctx *c = (enum5_ctx *)p;
    if (WaitForSingleObject(c->ev_in_cb, 3000) == WAIT_OBJECT_0) {
        UINT tok = 0;
        c->save_st = p_GdipSaveGraphics(c->g, &tok);
        if (c->save_st == GP_Ok) p_GdipRestoreGraphics(c->g, tok);
        GpRectF rc = { 0, 0, 16, 16 };
        c->enum_st = p_GdipEnumerateMetafileDestRect(c->g2, c->meta, &rc, dummy_enum_cb, NULL, NULL);
        c->play_st = p_GdipPlayMetafileRecord(c->meta, 0x4003 /* EmfPlusComment */, 0, 0, NULL);
        SetEvent(c->ev_done);
    }
    return 0;
}

static BOOL WINAPI enum5_cb(INT t, UINT f, UINT sz, const BYTE *d, void *u)
{
    enum5_ctx *c = (enum5_ctx *)u;
    if (!c->ran) {
        c->ran = 1;
        if (c->do_raise) {
            p_GdipPlayMetafileRecord(c->meta, t, f, sz, d);
            RaiseException(H15K_SEH_CODE, 0, 0, NULL);
        } else {
            SetEvent(c->ev_in_cb);
            WaitForSingleObject(c->ev_done, 3000);
        }
    }
    p_GdipPlayMetafileRecord(c->meta, t, f, sz, d);
    return TRUE;
}

static void enum5_seh_thunk(void *p)
{
    enum5_ctx *c = (enum5_ctx *)p;
    GpRectF rc = { 0, 0, 16, 16 };
    p_GdipEnumerateMetafileDestRect(c->g, c->meta, &rc, enum5_cb, c, NULL);
}

static void test_h15k_5(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    GpRectF fr = { 0, 0, 16, 16 };
    void *meta = NULL, *rg = NULL;
    GpStatus st = p_GdipRecordMetafile(dc, GP_EmfTypeEmfPlusOnly, &fr, GP_MetafileFrameUnitPixel, L"h15k5", &meta);
    CHECK(st == GP_Ok && meta != NULL, "H15K-5 RecordMetafile st=%d", st);
    p_GdipGetImageGraphicsContext(meta, &rg);
    p_GdipGraphicsClear(rg, 0xff112233u);
    p_GdipDeleteGraphics(rg);
    DeleteDC(dc);

    void *b1 = NULL, *b2 = NULL, *g1 = NULL, *g2 = NULL;
    p_GdipCreateBitmapFromScan0(16, 16, 0, GP_PF_32bppARGB, NULL, &b1);
    p_GdipCreateBitmapFromScan0(16, 16, 0, GP_PF_32bppARGB, NULL, &b2);
    p_GdipGetImageGraphicsContext(b1, &g1);
    p_GdipGetImageGraphicsContext(b2, &g2);

    enum5_ctx c;
    memset(&c, 0, sizeof(c));
    c.g = g1; c.g2 = g2; c.meta = meta;
    c.ev_in_cb = CreateEventW(NULL, FALSE, FALSE, NULL);
    c.ev_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, enum5_contend_thread, &c, 0, NULL);
    st = p_GdipEnumerateMetafileDestRect(g1, meta, &fr, enum5_cb, &c, NULL);
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    CloseHandle(c.ev_in_cb);
    CloseHandle(c.ev_done);

    CHECK(st == GP_Ok, "H15K-5 enumerate st=%d", st);
    CHECK(c.save_st == GP_ObjectBusy, "H15K-5 concurrent GdipSaveGraphics during enumerate expected ObjectBusy(4) got %d", c.save_st);
    CHECK(c.enum_st == GP_ObjectBusy, "H15K-5 concurrent EnumerateMetafile expected ObjectBusy(4) got %d", c.enum_st);
    CHECK(c.play_st == GP_ObjectBusy, "H15K-5 cross-thread PlayMetafileRecord expected ObjectBusy(4) got %d", c.play_st);

    /* SEH unwind inside callback must restore Graphics state and unlock both g1 and meta */
    void *m_set = NULL, *m_got = NULL;
    p_GdipCreateMatrix2(2.0f, 0.0f, 0.0f, 3.0f, 5.0f, 7.0f, &m_set);
    p_GdipCreateMatrix(&m_got);
    p_GdipSetWorldTransform(g1, m_set);
    c.do_raise = 1; c.ran = 0;
    struct seh_ctx sctx = { 0 };
    int caught = seh_call(enum5_seh_thunk, &c, &sctx);
    CHECK(caught && sctx.code == H15K_SEH_CODE, "H15K-5 SEH caught=%d code=%#lx", caught, (unsigned long)sctx.code);

    UINT tok = 0;
    st = p_GdipSaveGraphics(g1, &tok);
    CHECK(st == GP_Ok, "H15K-5 g1 unlocked after SEH unwind st=%d", st);
    if (st == GP_Ok) p_GdipRestoreGraphics(g1, tok);
    p_GdipGetWorldTransform(g1, m_got);
    REAL els[6] = { 0 };
    p_GdipGetMatrixElements(m_got, els);
    CHECK(els[0] == 2.0f && els[3] == 3.0f && els[4] == 5.0f && els[5] == 7.0f,
          "H15K-5 world transform restored after SEH: %.1f,%.1f,%.1f,%.1f", els[0], els[3], els[4], els[5]);
    st = p_GdipEnumerateMetafileDestRect(g1, meta, &fr, dummy_enum_cb, NULL, NULL);
    CHECK(st == GP_Ok, "H15K-5 meta reusable after SEH unwind st=%d", st);

    p_GdipDeleteMatrix(m_set); p_GdipDeleteMatrix(m_got);
    p_GdipDeleteGraphics(g1); p_GdipDeleteGraphics(g2);
    p_GdipDisposeImage(b1); p_GdipDisposeImage(b2);
    p_GdipDisposeImage(meta);
}

/* ---- H15K-6: GdipBitmapLockBits probe before b->locked = 1 ---- */
static void test_h15k_6(void)
{
    void *bmp = NULL;
    p_GdipCreateBitmapFromScan0(16, 16, 0, GP_PF_32bppARGB, NULL, &bmp);
    p_GdipBitmapSetPixel(bmp, 0, 0, 0xff123456u);
    p_GdipBitmapSetPixel(bmp, 0, 15, 0xff654321u);

    GpBitmapData bd;
    memset(&bd, 0, sizeof(bd));
    GpStatus st = p_GdipBitmapLockBits(bmp, (const GpRect *)(uintptr_t)0x1000, GP_LockRead, GP_PF_32bppARGB, &bd);
    CHECK(st == GP_InvalidParameter, "H15K-6 bad rc st=%d", st);

    st = p_GdipBitmapLockBits(bmp, NULL, GP_LockRead, GP_PF_32bppARGB, (GpBitmapData *)(uintptr_t)0x1000);
    CHECK(st == GP_InvalidParameter, "H15K-6 bad d st=%d", st);

    memset(&bd, 0, sizeof(bd));
    bd.Scan0 = (void *)(uintptr_t)0x1000;
    bd.Stride = 64;
    st = p_GdipBitmapLockBits(bmp, NULL, GP_LockRead | GP_LockUserInputBuf, GP_PF_32bppARGB, &bd);
    CHECK(st == GP_InvalidParameter, "H15K-6 bad user Scan0 st=%d", st);

    /* Negative stride extending into unmapped page below committed page */
    BYTE *reg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE, PAGE_NOACCESS);
    if (reg) {
        VirtualAlloc(reg + 0x1000, 0x1000, MEM_COMMIT, PAGE_READWRITE);
        memset(&bd, 0, sizeof(bd));
        bd.Scan0 = reg + 0x1000; /* row 1 goes below 0x1000 into unmapped page */
        bd.Stride = -64;
        st = p_GdipBitmapLockBits(bmp, NULL, GP_LockRead | GP_LockUserInputBuf, GP_PF_32bppARGB, &bd);
        CHECK(st == GP_InvalidParameter, "H15K-6 bottom-up user Scan0 crossing unmapped st=%d", st);

        /* Valid bottom-up user buffer */
        memset(&bd, 0, sizeof(bd));
        bd.Scan0 = reg + 0x1000 + 15 * 64;
        bd.Stride = -64;
        st = p_GdipBitmapLockBits(bmp, NULL, GP_LockRead | GP_LockUserInputBuf, GP_PF_32bppARGB, &bd);
        CHECK(st == GP_Ok, "H15K-6 valid bottom-up user Scan0 st=%d", st);
        if (st == GP_Ok) {
            CHECK(*(ARGB *)(reg + 0x1000 + 15 * 64) == 0xff123456u, "H15K-6 bottom-up row0 mismatch");
            CHECK(*(ARGB *)(reg + 0x1000) == 0xff654321u, "H15K-6 bottom-up row15 mismatch");
            p_GdipBitmapUnlockBits(bmp, &bd);
        }
        VirtualFree(reg, 0, MEM_RELEASE);
    }

    /* Bitmap must NOT be permanently wedged at locked==1 */
    memset(&bd, 0, sizeof(bd));
    st = p_GdipBitmapLockBits(bmp, NULL, GP_LockRead, GP_PF_32bppARGB, &bd);
    CHECK(st == GP_Ok, "H15K-6 bitmap still lockable after rejected probes st=%d", st);
    if (st == GP_Ok) p_GdipBitmapUnlockBits(bmp, &bd);
    p_GdipDisposeImage(bmp);
}

/* ---- H15K-16: GdipIsMatrixEqual / GdipIsMatrixIdentity (-0.0f, NaN, probe r) ---- */
static void test_h15k_16(void)
{
    void *mid = NULL, *minv = NULL, *mrot = NULL, *mn1 = NULL, *mn2 = NULL;
    p_GdipCreateMatrix(&mid);
    p_GdipCreateMatrix(&minv);
    p_GdipCreateMatrix(&mrot);
    p_GdipInvertMatrix(minv);
    p_GdipRotateMatrix(mrot, 0.0f, 0);

    BOOL res = FALSE;
    GpStatus st = p_GdipIsMatrixIdentity(minv, &res);
    CHECK(st == GP_Ok && res == TRUE, "H15K-16 inverted identity IsMatrixIdentity st=%d res=%d", st, res);
    res = FALSE;
    st = p_GdipIsMatrixIdentity(mrot, &res);
    CHECK(st == GP_Ok && res == TRUE, "H15K-16 rot(0) identity IsMatrixIdentity st=%d res=%d", st, res);
    res = FALSE;
    st = p_GdipIsMatrixEqual(mid, mrot, &res);
    CHECK(st == GP_Ok && res == TRUE, "H15K-16 IsMatrixEqual(id, rot(0)) st=%d res=%d", st, res);

    volatile float z = 0.0f;
    float nanv = z / z;
    p_GdipCreateMatrix2(nanv, 0, 0, 1, 0, 0, &mn1);
    p_GdipCreateMatrix2(nanv, 0, 0, 1, 0, 0, &mn2);
    res = TRUE;
    st = p_GdipIsMatrixEqual(mn1, mn2, &res);
    CHECK(st == GP_Ok && res == FALSE, "H15K-16 IsMatrixEqual(NaN, NaN) expected FALSE got %d (st=%d)", res, st);

    st = p_GdipIsMatrixIdentity(mid, (BOOL *)(uintptr_t)0x1000);
    CHECK(st == GP_InvalidParameter, "H15K-16 IsMatrixIdentity bad r st=%d", st);
    st = p_GdipIsMatrixEqual(mid, mid, (BOOL *)(uintptr_t)0x1000);
    CHECK(st == GP_InvalidParameter, "H15K-16 IsMatrixEqual bad r st=%d", st);

    p_GdipDeleteMatrix(mid); p_GdipDeleteMatrix(minv); p_GdipDeleteMatrix(mrot);
    p_GdipDeleteMatrix(mn1); p_GdipDeleteMatrix(mn2);
}

/* ---- H15K-17: GdipDrawImageFX negative src origin, handle checks, finite ROI ---- */
static const GUID kColorMatrixEffectGuid = { 0x718f2615, 0x7933, 0x40e3, { 0xa5,0x11,0x5f,0x68,0xfe,0x14,0xdd,0x74 } };
static void test_h15k_17(void)
{
    void *src = NULL, *dst = NULL, *gs = NULL, *gd = NULL, *ef = NULL;
    p_GdipCreateBitmapFromScan0(20, 20, 0, GP_PF_32bppARGB, NULL, &src);
    p_GdipCreateBitmapFromScan0(20, 20, 0, GP_PF_32bppARGB, NULL, &dst);
    p_GdipGetImageGraphicsContext(src, &gs);
    p_GdipGetImageGraphicsContext(dst, &gd);
    p_GdipGraphicsClear(gs, 0xffff0000u);
    p_GdipGraphicsClear(gd, 0xff000000u);
    p_GdipDeleteGraphics(gs);

    p_GdipCreateEffect(kColorMatrixEffectGuid, &ef);
    REAL id_cm[5][5] = { {1,0,0,0,0},{0,1,0,0,0},{0,0,1,0,0},{0,0,0,1,0},{0,0,0,0,1} };
    p_GdipSetEffectParameters(ef, id_cm, sizeof(id_cm));

    GpRectF rc = { -5.0f, -5.0f, 20.0f, 20.0f };
    GpStatus st = p_GdipDrawImageFX(gd, src, &rc, NULL, ef, NULL, GP_UnitPixel);
    CHECK(st == GP_Ok, "H15K-17 DrawImageFX negative src origin st=%d", st);
    ARGB p0 = 0, p6 = 0;
    p_GdipBitmapGetPixel(dst, 0, 0, &p0);
    p_GdipBitmapGetPixel(dst, 6, 6, &p6);
    CHECK(p0 == 0xff000000u, "H15K-17 pixel(0,0) shifted! expected 0xff000000 got %#08lx", (unsigned long)p0);
    CHECK(p6 == 0xffff0000u, "H15K-17 pixel(6,6) expected 0xffff0000 got %#08lx", (unsigned long)p6);

    st = p_GdipDrawImageFX(gd, src, &rc, NULL, (void *)(uintptr_t)0x1000, NULL, GP_UnitPixel);
    CHECK(st == GP_InvalidParameter, "H15K-17 bad effect st=%d", st);
    st = p_GdipDrawImageFX(gd, src, &rc, (void *)(uintptr_t)0x1000, NULL, NULL, GP_UnitPixel);
    CHECK(st == GP_InvalidParameter, "H15K-17 bad xform st=%d", st);
    st = p_GdipDrawImageFX(gd, src, (GpRectF *)(uintptr_t)0x1000, NULL, NULL, NULL, GP_UnitPixel);
    CHECK(st == GP_InvalidParameter, "H15K-17 bad src ptr st=%d", st);

    volatile float z = 0.0f;
    GpRectF nan_rc = { z / z, 0.0f, 10.0f, 10.0f };
    st = p_GdipDrawImageFX(gd, src, &nan_rc, NULL, ef, NULL, GP_UnitPixel);
    CHECK(st == GP_InvalidParameter, "H15K-17 NaN src rect st=%d", st);

    /* R1#5: DrawImageFX on busy Graphics (DC checked out) must return ObjectBusy without leaking tmp */
    HDC hdc = NULL;
    st = p_GdipGetDC(gd, &hdc);
    CHECK(st == GP_Ok && hdc != NULL, "H15K-17 GdipGetDC st=%d", st);
    if (st == GP_Ok) {
        st = p_GdipDrawImageFX(gd, src, &rc, NULL, ef, NULL, GP_UnitPixel);
        CHECK(st == GP_ObjectBusy, "H15K-17 DrawImageFX on busy Graphics expected ObjectBusy(4) got %d", st);
        p_GdipReleaseDC(gd, hdc);
    }

    p_GdipDeleteEffect(ef);
    p_GdipDeleteGraphics(gd);
    p_GdipDisposeImage(src);
    p_GdipDisposeImage(dst);
}

/* ---- H15K-18: GdipDrawDriverString handle validation, clamp_dev, EMF+ playback w/ matrix ---- */
static void test_h15k_18(void)
{
    void *bmp = NULL, *g = NULL, *br = NULL, *fam = NULL, *fnt = NULL, *mat = NULL;
    p_GdipCreateBitmapFromScan0(32, 32, 0, GP_PF_32bppARGB, NULL, &bmp);
    p_GdipGetImageGraphicsContext(bmp, &g);
    p_GdipCreateSolidFill(0xffffffffu, &br);
    p_GdipGetGenericFontFamilySansSerif(&fam);
    p_GdipCreateFont(fam, 12.0f, 0, GP_UnitPixel, &fnt);
    p_GdipCreateMatrix2(1.0f, 0.0f, 0.0f, 1.0f, 2.0f, 2.0f, &mat);

    WORD txt[1] = { 'A' };
    GpPointF pos[1] = { { 4.0f, 16.0f } };
    GpStatus st = p_GdipDrawDriverString(g, txt, 1, (void *)(uintptr_t)0x1000, br, pos, 1, NULL);
    CHECK(st == GP_InvalidParameter, "H15K-18 bad font st=%d", st);
    st = p_GdipDrawDriverString(g, txt, 1, fnt, (void *)(uintptr_t)0x1000, pos, 1, NULL);
    CHECK(st == GP_InvalidParameter, "H15K-18 bad brush st=%d", st);
    st = p_GdipDrawDriverString(g, txt, 1, fnt, br, pos, 1, (void *)(uintptr_t)0x1000);
    CHECK(st == GP_InvalidParameter, "H15K-18 bad matrix st=%d", st);

    /* Huge / NaN glyph positions must not cause UB */
    volatile float z = 0.0f;
    GpPointF extreme[2] = { { 1e20f, 1e20f }, { z / z, 4.0f } };
    WORD txt2[2] = { 'A', 'B' };
    st = p_GdipDrawDriverString(g, txt2, 2, fnt, br, extreme, 1, NULL);
    CHECK(st == GP_Ok, "H15K-18 extreme/NaN pos st=%d", st);

    /* EMF+ record + playback of DrawDriverString with non-null matrix */
    HDC dc = CreateCompatibleDC(NULL);
    GpRectF fr = { 0, 0, 32, 32 };
    void *meta = NULL, *rg = NULL;
    p_GdipRecordMetafile(dc, GP_EmfTypeEmfPlusOnly, &fr, GP_MetafileFrameUnitPixel, L"ds", &meta);
    p_GdipGetImageGraphicsContext(meta, &rg);
    st = p_GdipDrawDriverString(rg, txt, 1, fnt, br, pos, 1, mat);
    CHECK(st == GP_Ok, "H15K-18 record DrawDriverString w/ matrix st=%d", st);
    p_GdipDeleteGraphics(rg);
    DeleteDC(dc);
    st = p_GdipDrawImageI(g, meta, 0, 0);
    CHECK(st == GP_Ok, "H15K-18 replay EMF+ DrawDriverString w/ matrix st=%d", st);

    p_GdipDisposeImage(meta);
    p_GdipDeleteMatrix(mat);
    p_GdipDeleteFont(fnt);
    p_GdipDeleteFontFamily(fam);
    p_GdipDeleteBrush(br);
    p_GdipDeleteGraphics(g);
    p_GdipDisposeImage(bmp);
}

/* ---- H15K-26 (GDI+) & H15K-27 (GDI+) ---- */
static void test_h15k_26_27_gdip(void)
{
    volatile float z = 0.0f;
    float nanv = z / z, infv = 1.0f / z;

    /* H15K-26 GDI+: NaN alpha_threshold, NaN/Inf ColorMatrix in ImageAttributes, huge translate blit */
    void *bmp = NULL, *dst = NULL, *g = NULL, *ia = NULL, *m = NULL;
    p_GdipCreateBitmapFromScan0(4, 4, 0, GP_PF_32bppARGB, NULL, &bmp);
    p_GdipBitmapSetPixel(bmp, 0, 0, 0x80808080u);
    struct { UINT flags, count; ARGB entries[2]; } pal = { 1, 2, { 0x00000000u, 0xffffffffu } };
    GpStatus st = p_GdipBitmapConvertFormat(bmp, GP_PF_8bppIndexed, 0, 0, &pal, nanv);
    CHECK(st == GP_Ok, "H15K-26 ConvertFormat NaN alpha_threshold st=%d", st);

    p_GdipCreateBitmapFromScan0(4, 4, 0, GP_PF_32bppARGB, NULL, &dst);
    p_GdipGetImageGraphicsContext(dst, &g);
    p_GdipCreateImageAttributes(&ia);
    REAL bad_cm[5][5] = { {nanv,0,0,0,0},{0,infv,0,0,0},{0,0,-infv,0,0},{0,0,0,1,0},{0,0,0,0,1} };
    p_GdipSetImageAttributesColorMatrix(ia, 1, TRUE, bad_cm, NULL, 0);
    st = p_GdipDrawImageRectRect(g, bmp, 0, 0, 4, 4, 0, 0, 4, 4, GP_UnitPixel, ia, NULL, NULL);
    CHECK(st == GP_Ok, "H15K-26 DrawImage w/ NaN/Inf ColorMatrix st=%d", st);

    p_GdipCreateMatrix2(1, 0, 0, 1, 1e20f, 1e20f, &m);
    p_GdipSetWorldTransform(g, m);
    st = p_GdipDrawImageRectRect(g, bmp, 0, 0, 4, 4, 0, 0, 4, 4, GP_UnitPixel, NULL, NULL, NULL);
    CHECK(st == GP_Ok, "H15K-26 DrawImage w/ 1e20f translation st=%d", st);

    p_GdipDeleteMatrix(m);
    p_GdipDisposeImageAttributes(ia);
    p_GdipDeleteGraphics(g);
    p_GdipDisposeImage(dst);
    p_GdipDisposeImage(bmp);

    /* H15K-27 GDI+: GdipEmfToWmfBits 64-bit placeable header bounds (> 1,491,308 in 0.01mm) */
    HDC ref = CreateCompatibleDC(NULL);
    RECT fr = { 0, 0, 2000000, 2000000 };
    HDC edc = CreateEnhMetaFileW(ref, NULL, &fr, NULL);
    Rectangle(edc, 0, 0, 10, 10);
    HENHMETAFILE hemf = CloseEnhMetaFile(edc);
    DeleteDC(ref);
    UINT sz = p_GdipEmfToWmfBits(hemf, 0, NULL, MM_ANISOTROPIC, 2 /* IncludePlaceable */);
    CHECK(sz > 22, "H15K-27 EmfToWmfBits size=%u", sz);
    if (sz > 22) {
        BYTE *buf = (BYTE *)calloc(1, sz);
        UINT got = p_GdipEmfToWmfBits(hemf, sz, buf, MM_ANISOTROPIC, 2);
        CHECK(got == sz, "H15K-27 EmfToWmfBits got=%u expected=%u", got, sz);
        INT16 right = 0, bottom = 0;
        memcpy(&right, buf + 10, 2);
        memcpy(&bottom, buf + 12, 2);
        INT16 expect_v = (INT16)((int64_t)2000000 * 1440 / 2540);
        CHECK(right == expect_v && bottom == expect_v,
              "H15K-27 placeable right=%d bottom=%d expected=%d", (int)right, (int)bottom, (int)expect_v);
        free(buf);
    }
    DeleteEnhMetaFile(hemf);
}

/* ---- WIC custom COM helpers for H15K-4 & H15K-22 ---- */
typedef struct {
    IWICBitmapSource iface;
    LONG ref;
    HANDLE ev_entered, ev_release;
    int pause_in_fmt;
    int pause_in_size;
    int raise_in_res;
    GUID fmt;
    UINT w, h;
} MockSource;

static HRESULT WINAPI ms_qi(IWICBitmapSource *t, REFIID riid, void **o)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWICBitmapSource)) {
        IWICBitmapSource_AddRef(t); *o = t; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IWICBitmapSource *t) { return (ULONG)InterlockedIncrement(&((MockSource *)t)->ref); }
static ULONG WINAPI ms_rel(IWICBitmapSource *t) { return (ULONG)InterlockedDecrement(&((MockSource *)t)->ref); }
static HRESULT WINAPI ms_size(IWICBitmapSource *t, UINT *w, UINT *h)
{
    MockSource *m = (MockSource *)t;
    if (m->pause_in_size) {
        SetEvent(m->ev_entered);
        WaitForSingleObject(m->ev_release, 3000);
    }
    *w = m->w; *h = m->h;
    return S_OK;
}
static HRESULT WINAPI ms_fmt(IWICBitmapSource *t, WICPixelFormatGUID *f)
{
    MockSource *m = (MockSource *)t;
    if (m->pause_in_fmt) {
        SetEvent(m->ev_entered);
        WaitForSingleObject(m->ev_release, 3000);
    }
    *f = m->fmt;
    return S_OK;
}
static HRESULT WINAPI ms_res(IWICBitmapSource *t, double *x, double *y)
{
    MockSource *m = (MockSource *)t;
    if (m->raise_in_res) RaiseException(H15K_SEH_CODE, 0, 0, NULL);
    *x = 96.0; *y = 96.0;
    return S_OK;
}
static HRESULT WINAPI ms_pal(IWICBitmapSource *t, IWICPalette *p) { (void)t; (void)p; return WINCODEC_ERR_PALETTEUNAVAILABLE; }
static HRESULT WINAPI ms_copy(IWICBitmapSource *t, const WICRect *rc, UINT st, UINT sz, BYTE *buf)
{
    (void)t; (void)rc; (void)st;
    memset(buf, 0x80, sz);
    return S_OK;
}
static IWICBitmapSourceVtbl g_ms_vtbl = { ms_qi, ms_addref, ms_rel, ms_size, ms_fmt, ms_res, ms_pal, ms_copy };

typedef struct {
    int kind; /* 0=Scaler, 1=Clipper, 2=FlipRotator, 3=ColorTransform */
    void *obj;
    IWICBitmapSource *src;
    IWICColorContext *cc1, *cc2;
    HRESULT hr;
} wic4_arg;

static DWORD WINAPI wic4_init_thread(void *p)
{
    wic4_arg *a = (wic4_arg *)p;
    WICRect rc = { 0, 0, 2, 2 };
    switch (a->kind) {
    case 0: a->hr = IWICBitmapScaler_Initialize((IWICBitmapScaler *)a->obj, a->src, 4, 4, WICBitmapInterpolationModeNearestNeighbor); break;
    case 1: a->hr = IWICBitmapClipper_Initialize((IWICBitmapClipper *)a->obj, a->src, &rc); break;
    case 2: a->hr = IWICBitmapFlipRotator_Initialize((IWICBitmapFlipRotator *)a->obj, a->src, WICBitmapTransformRotate90); break;
    case 3: a->hr = IWICColorTransform_Initialize((IWICColorTransform *)a->obj, a->src, a->cc1, a->cc2, &GUID_WICPixelFormat32bppBGRA); break;
    }
    return 0;
}

static void test_h15k_4_wic(IWICImagingFactory *fac)
{
    IWICColorContext *cc1 = NULL, *cc2 = NULL;
    IWICImagingFactory_CreateColorContext(fac, &cc1);
    IWICImagingFactory_CreateColorContext(fac, &cc2);
    IWICColorContext_InitializeFromExifColorSpace(cc1, 1);
    IWICColorContext_InitializeFromExifColorSpace(cc2, 1);

    for (int kind = 0; kind < 4; kind++) {
        MockSource ms;
        memset(&ms, 0, sizeof(ms));
        ms.iface.lpVtbl = &g_ms_vtbl;
        ms.ref = 1;
        ms.ev_entered = CreateEventW(NULL, FALSE, FALSE, NULL);
        ms.ev_release = CreateEventW(NULL, FALSE, FALSE, NULL);
        ms.pause_in_fmt = (kind != 1);
        ms.pause_in_size = (kind == 1);
        ms.fmt = GUID_WICPixelFormat32bppBGRA;
        ms.w = 4; ms.h = 4;

        void *obj = NULL;
        if (kind == 0) IWICImagingFactory_CreateBitmapScaler(fac, (IWICBitmapScaler **)&obj);
        else if (kind == 1) IWICImagingFactory_CreateBitmapClipper(fac, (IWICBitmapClipper **)&obj);
        else if (kind == 2) IWICImagingFactory_CreateBitmapFlipRotator(fac, (IWICBitmapFlipRotator **)&obj);
        else IWICImagingFactory_CreateColorTransformer(fac, (IWICColorTransform **)&obj);

        wic4_arg a = { kind, obj, &ms.iface, cc1, cc2, E_FAIL };
        HANDLE th = CreateThread(NULL, 0, wic4_init_thread, &a, 0, NULL);
        DWORD w = WaitForSingleObject(ms.ev_entered, 3000);
        CHECK(w == WAIT_OBJECT_0, "H15K-4 kind=%d entered Initialize", kind);

        /* While Thread 1 is mid-Initialize, Thread 2's concurrent Initialize MUST fail WRONGSTATE */
        HRESULT hr2 = E_FAIL;
        WICRect rc = { 0, 0, 2, 2 };
        if (kind == 0) hr2 = IWICBitmapScaler_Initialize((IWICBitmapScaler *)obj, &ms.iface, 4, 4, WICBitmapInterpolationModeNearestNeighbor);
        else if (kind == 1) hr2 = IWICBitmapClipper_Initialize((IWICBitmapClipper *)obj, &ms.iface, &rc);
        else if (kind == 2) hr2 = IWICBitmapFlipRotator_Initialize((IWICBitmapFlipRotator *)obj, &ms.iface, WICBitmapTransformRotate90);
        else hr2 = IWICColorTransform_Initialize((IWICColorTransform *)obj, &ms.iface, cc1, cc2, &GUID_WICPixelFormat32bppBGRA);
        CHECK(hr2 == WINCODEC_ERR_WRONGSTATE, "H15K-4 kind=%d concurrent Initialize expected WRONGSTATE got %#lx", kind, (unsigned long)hr2);

        /* Concurrent reader must NOT crash */
        UINT gw = 0, gh = 0; GUID gf;
        IWICBitmapSource_GetSize((IWICBitmapSource *)obj, &gw, &gh);
        IWICBitmapSource_GetPixelFormat((IWICBitmapSource *)obj, &gf);

        SetEvent(ms.ev_release);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CHECK(a.hr == S_OK, "H15K-4 kind=%d Thread 1 Initialize hr=%#lx", kind, (unsigned long)a.hr);
        CHECK(ms.ref == 2, "H15K-4 kind=%d expected ref==2 (no leak) got %ld", kind, ms.ref);

        IUnknown_Release((IUnknown *)obj);
        CHECK(ms.ref == 1, "H15K-4 kind=%d after release expected ref==1 got %ld", kind, ms.ref);
        CloseHandle(ms.ev_entered);
        CloseHandle(ms.ev_release);
    }
    IWICColorContext_Release(cc1);
    IWICColorContext_Release(cc2);
}

/* ---- H15K-21: BlockWriterEnum::Clone, EnumItems/EnumUnknown::Skip, Frame::GetColorContexts ---- */
/* Minimal 1x1 PNG with an iCCP chunk so Frame::GetColorContexts has ICC data */
static uint32_t crc32_calc(const BYTE *p, size_t n)
{
    uint32_t c = 0xffffffffu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++) c = (c >> 1) ^ (0xedb88320u & (uint32_t)(-(int32_t)(c & 1)));
    }
    return ~c;
}
static void wr_be32(BYTE *p, uint32_t v) { p[0] = (BYTE)(v >> 24); p[1] = (BYTE)(v >> 16); p[2] = (BYTE)(v >> 8); p[3] = (BYTE)v; }
static size_t append_png_chunk(BYTE *dst, size_t off, const char type[4], const BYTE *data, size_t len)
{
    wr_be32(dst + off, (uint32_t)len);
    memcpy(dst + off + 4, type, 4);
    if (len) memcpy(dst + off + 8, data, len);
    uint32_t crc = crc32_calc(dst + off + 4, 4 + len);
    wr_be32(dst + off + 8 + len, crc);
    return off + 12 + len;
}

static void test_h15k_21_27_wic(IWICImagingFactory *fac)
{
    IWICComponentFactory *cf = NULL;
    HRESULT hr = IWICImagingFactory_QueryInterface(fac, &IID_IWICComponentFactory, (void **)&cf);
    CHECK(SUCCEEDED(hr) && cf != NULL, "H15K-21 QI ComponentFactory hr=%#lx", (unsigned long)hr);

    /* 1. BlockWriterEnum::Clone cursor preservation */
    IWICBitmapEncoder *enc = NULL;
    IWICBitmapFrameEncode *fe = NULL;
    IWICMetadataBlockWriter *bw = NULL;
    IStream *stm = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &stm);
    IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, NULL, &enc);
    IWICBitmapEncoder_Initialize(enc, stm, WICBitmapEncoderNoCache);
    IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL);
    IWICBitmapFrameEncode_Initialize(fe, NULL);
    hr = IWICBitmapFrameEncode_QueryInterface(fe, &IID_IWICMetadataBlockWriter, (void **)&bw);
    CHECK(SUCCEEDED(hr) && bw != NULL, "H15K-21 QI BlockWriter hr=%#lx", (unsigned long)hr);
    if (bw && cf) {
        IWICMetadataWriter *w1 = NULL, *w2 = NULL;
        IWICComponentFactory_CreateMetadataWriter(cf, &GUID_MetadataFormatChunktEXt, NULL, 0, &w1);
        IWICComponentFactory_CreateMetadataWriter(cf, &GUID_MetadataFormatChunktEXt, NULL, 0, &w2);
        IWICMetadataBlockWriter_AddWriter(bw, w1);
        IWICMetadataBlockWriter_AddWriter(bw, w2);
        IEnumUnknown *en = NULL, *en2 = NULL;
        hr = IWICMetadataBlockWriter_GetEnumerator(bw, &en);
        CHECK(SUCCEEDED(hr) && en != NULL, "H15K-21 GetEnumerator hr=%#lx", (unsigned long)hr);
        IUnknown *u = NULL; ULONG got = 0;
        CHECK(IEnumUnknown_Next(en, 1, &u, &got) == S_OK && got == 1, "H15K-21 Next(1) failed");
        if (u) IUnknown_Release(u);
        hr = IEnumUnknown_Clone(en, &en2);
        CHECK(SUCCEEDED(hr) && en2 != NULL, "H15K-21 BlockWriterEnum::Clone hr=%#lx", (unsigned long)hr);
        u = NULL; got = 0;
        CHECK(IEnumUnknown_Next(en2, 1, &u, &got) == S_OK && got == 1, "H15K-21 Clone Next #1 expected S_OK");
        if (u) IUnknown_Release(u);
        u = NULL; got = 0;
        hr = IEnumUnknown_Next(en2, 1, &u, &got);
        CHECK(hr == S_FALSE && got == 0, "H15K-21 Clone cursor was reset to 0! got hr=%#lx fetched=%lu", (unsigned long)hr, (unsigned long)got);
        if (u) IUnknown_Release(u);
        IEnumUnknown_Release(en2);
        IEnumUnknown_Release(en);
        IWICMetadataWriter_Release(w1);
        IWICMetadataWriter_Release(w2);
        IWICMetadataBlockWriter_Release(bw);
    }
    IWICBitmapFrameEncode_Release(fe);
    IWICBitmapEncoder_Release(enc);
    IStream_Release(stm);

    /* 2. EnumItems::Skip exact boundary + 0xFFFFFFFF no wrap-around */
    if (cf) {
        IWICMetadataWriter *mw = NULL;
        IWICComponentFactory_CreateMetadataWriter(cf, &GUID_MetadataFormatIfd, NULL, 0, &mw);
        PROPVARIANT id, val;
        PropVariantInit(&id); PropVariantInit(&val);
        id.vt = VT_UI2; id.uiVal = 270; val.vt = VT_UI4; val.ulVal = 1;
        IWICMetadataWriter_SetValue(mw, NULL, &id, &val);
        id.uiVal = 271; val.ulVal = 2;
        IWICMetadataWriter_SetValue(mw, NULL, &id, &val);
        IWICEnumMetadataItem *ei = NULL;
        hr = IWICMetadataWriter_GetEnumerator(mw, &ei);
        CHECK(SUCCEEDED(hr) && ei != NULL, "H15K-21 EnumItems hr=%#lx", (unsigned long)hr);
        hr = IWICEnumMetadataItem_Skip(ei, 2);
        CHECK(hr == S_OK, "H15K-21 EnumItems::Skip(exact=2) expected S_OK got %#lx", (unsigned long)hr);
        IWICEnumMetadataItem_Reset(ei);
        CHECK(IWICEnumMetadataItem_Skip(ei, 1) == S_OK, "H15K-21 EnumItems::Skip(1)");
        hr = IWICEnumMetadataItem_Skip(ei, 0xFFFFFFFFu);
        CHECK(hr == S_FALSE, "H15K-21 EnumItems::Skip(0xFFFFFFFF) expected S_FALSE got %#lx", (unsigned long)hr);
        PROPVARIANT r_id, r_val; PropVariantInit(&r_id); PropVariantInit(&r_val);
        ULONG fetched = 99;
        hr = IWICEnumMetadataItem_Next(ei, 1, NULL, &r_id, &r_val, &fetched);
        CHECK(hr == S_FALSE && fetched == 0, "H15K-21 EnumItems after Skip(0xFFFFFFFF) wrapped! hr=%#lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
        PropVariantClear(&r_id); PropVariantClear(&r_val);

        /* R1#4: EnumItems::Skip after writer removes item so items->size() < pos must not underflow */
        CHECK(IWICMetadataWriter_RemoveValueByIndex(mw, 1) == S_OK, "H15K-21 RemoveValueByIndex(1)");
        hr = IWICEnumMetadataItem_Skip(ei, 1);
        CHECK(hr == S_FALSE, "H15K-21 EnumItems::Skip(1) after shrink expected S_FALSE got %#lx", (unsigned long)hr);
        hr = IWICEnumMetadataItem_Skip(ei, 0xFFFFFFFFu);
        CHECK(hr == S_FALSE, "H15K-21 EnumItems::Skip(0xFFFFFFFF) after shrink expected S_FALSE got %#lx", (unsigned long)hr);
        fetched = 99;
        hr = IWICEnumMetadataItem_Next(ei, 1, NULL, &r_id, &r_val, &fetched);
        CHECK(hr == S_FALSE && fetched == 0, "H15K-21 EnumItems::Next after shrink Skip expected S_FALSE got %#lx", (unsigned long)hr);
        PropVariantClear(&r_id); PropVariantClear(&r_val);
        IWICEnumMetadataItem_Release(ei);
        IWICMetadataWriter_Release(mw);
    }

    /* 3. EnumUnknown::Skip 0xFFFFFFFF no wrap-around */
    {
        IEnumUnknown *eu = NULL;
        hr = IWICImagingFactory_CreateComponentEnumerator(fac, WICDecoder, 0, &eu);
        CHECK(SUCCEEDED(hr) && eu != NULL, "H15K-21 CreateComponentEnumerator hr=%#lx", (unsigned long)hr);
        if (eu) {
            CHECK(IEnumUnknown_Skip(eu, 1) == S_OK, "H15K-21 EnumUnknown::Skip(1)");
            hr = IEnumUnknown_Skip(eu, 0xFFFFFFFFu);
            CHECK(hr == S_FALSE, "H15K-21 EnumUnknown::Skip(0xFFFFFFFF) expected S_FALSE got %#lx", (unsigned long)hr);
            IUnknown *u = NULL; ULONG got = 99;
            hr = IEnumUnknown_Next(eu, 1, &u, &got);
            CHECK(hr == S_FALSE && got == 0, "H15K-21 EnumUnknown after Skip(0xFFFFFFFF) wrapped! hr=%#lx got=%lu", (unsigned long)hr, (unsigned long)got);
            if (u) IUnknown_Release(u);
            IEnumUnknown_Release(eu);
        }
    }

    /* 4. Frame::GetColorContexts probe actual/ctx + H15K-27 parse_elem overflow */
    {
        /* Build a valid 1x1 RGB PNG containing an iCCP chunk (zlib stored block "ICC!") */
        BYTE png[256];
        static const BYTE sig[8] = { 137,'P','N','G',13,10,26,10 };
        static const BYTE ihdr[13] = { 0,0,0,1, 0,0,0,1, 8,2,0,0,0 };
        /* iCCP: "p\0" + comp=0 + zlib(cmf=0x78,flg=0x01, stored block len=4 "ICC!", adler32=0x029800f1) */
        static const BYTE iccp[] = {
            'p', 0, 0,
            0x78, 0x01, 0x01, 0x04, 0x00, 0xfb, 0xff, 'I', 'C', 'C', '!', 0x02, 0x98, 0x00, 0xf1
        };
        /* IDAT: zlib stored block of 4 bytes (filter=0, R=1, G=2, B=3), adler32 = 0x000e0007 */
        static const BYTE idat[] = {
            0x78, 0x01, 0x01, 0x04, 0x00, 0xfb, 0xff, 0x00, 0x01, 0x02, 0x03, 0x00, 0x0e, 0x00, 0x07
        };
        size_t off = 0;
        memcpy(png, sig, 8); off = 8;
        off = append_png_chunk(png, off, "IHDR", ihdr, sizeof(ihdr));
        off = append_png_chunk(png, off, "iCCP", iccp, sizeof(iccp));
        off = append_png_chunk(png, off, "IDAT", idat, sizeof(idat));
        off = append_png_chunk(png, off, "IEND", NULL, 0);

        IStream *ps = stream_from_bytes(png, off);
        IWICBitmapDecoder *dec = NULL;
        IWICBitmapFrameDecode *fr = NULL;
        hr = IWICImagingFactory_CreateDecoderFromStream(fac, ps, NULL, WICDecodeMetadataCacheOnLoad, &dec);
        CHECK(SUCCEEDED(hr) && dec != NULL, "H15K-21 decode iCCP PNG hr=%#lx", (unsigned long)hr);
        if (dec) {
            hr = IWICBitmapDecoder_GetFrame(dec, 0, &fr);
            CHECK(SUCCEEDED(hr) && fr != NULL, "H15K-21 GetFrame hr=%#lx", (unsigned long)hr);
            if (fr) {
                UINT actual = 0;
                hr = IWICBitmapFrameDecode_GetColorContexts(fr, 0, NULL, &actual);
                CHECK(hr == S_OK && actual == 1, "H15K-21 iCCP GetColorContexts count hr=%#lx actual=%u", (unsigned long)hr, actual);
                hr = IWICBitmapFrameDecode_GetColorContexts(fr, 0, NULL, (UINT *)(uintptr_t)0x1000);
                CHECK(hr == E_INVALIDARG, "H15K-21 GetColorContexts bad actual hr=%#lx", (unsigned long)hr);
                hr = IWICBitmapFrameDecode_GetColorContexts(fr, 1, (IWICColorContext **)(uintptr_t)0x1000, &actual);
                CHECK(hr == E_INVALIDARG, "H15K-21 GetColorContexts bad ctx array hr=%#lx", (unsigned long)hr);

                /* H15K-27 WIC: parse_elem signed 32-bit overflow on [99999999999] */
                IWICMetadataQueryReader *qr = NULL;
                hr = IWICBitmapFrameDecode_GetMetadataQueryReader(fr, &qr);
                CHECK(SUCCEEDED(hr) && qr != NULL, "H15K-27 GetMetadataQueryReader hr=%#lx", (unsigned long)hr);
                if (qr) {
                    PROPVARIANT pv; PropVariantInit(&pv);
                    hr = IWICMetadataQueryReader_GetMetadataByName(qr, L"/[99999999999]tEXt", &pv);
                    CHECK(hr == WINCODEC_ERR_INVALIDQUERYREQUEST,
                          "H15K-27 parse_elem overflow expected INVALIDQUERYREQUEST got %#lx", (unsigned long)hr);
                    PropVariantClear(&pv);
                    IWICMetadataQueryReader_Release(qr);
                }
                IWICBitmapFrameDecode_Release(fr);
            }
            IWICBitmapDecoder_Release(dec);
        }
        IStream_Release(ps);
    }
    if (cf) IWICComponentFactory_Release(cf);
}

/* ---- H15K-22: WIC SEH unwind leaks across 5 paths ---- */
typedef struct {
    IStream iface;
    LONG ref;
    const BYTE *data;
    size_t len;
    size_t pos;
    int reads;
    int seeks;
    int raise_on_seek_n;
} MockStream;

static HRESULT WINAPI mstm_qi(IStream *t, REFIID riid, void **o)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        IStream_AddRef(t); *o = t; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mstm_add(IStream *t) { return (ULONG)InterlockedIncrement(&((MockStream *)t)->ref); }
static ULONG WINAPI mstm_rel(IStream *t) { return (ULONG)InterlockedDecrement(&((MockStream *)t)->ref); }
static HRESULT WINAPI mstm_read(IStream *t, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockStream *m = (MockStream *)t;
    m->reads++;
    size_t rem = m->pos < m->len ? m->len - m->pos : 0;
    ULONG take = cb < rem ? cb : (ULONG)rem;
    if (take) memcpy(pv, m->data + m->pos, take);
    m->pos += take;
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI mstm_write(IStream *t, const void *pv, ULONG cb, ULONG *pcbW) { (void)t; (void)pv; (void)cb; (void)pcbW; return E_NOTIMPL; }
static HRESULT WINAPI mstm_seek(IStream *t, LARGE_INTEGER dlib, DWORD org, ULARGE_INTEGER *np)
{
    MockStream *m = (MockStream *)t;
    m->seeks++;
    if (m->raise_on_seek_n && m->seeks == m->raise_on_seek_n) RaiseException(H15K_SEH_CODE, 0, 0, NULL);
    int64_t base = org == STREAM_SEEK_SET ? 0 : org == STREAM_SEEK_CUR ? (int64_t)m->pos : (int64_t)m->len;
    int64_t pos = base + dlib.QuadPart;
    if (pos < 0) pos = 0;
    m->pos = (size_t)pos;
    if (np) np->QuadPart = m->pos;
    return S_OK;
}
static HRESULT WINAPI mstm_setsz(IStream *t, ULARGE_INTEGER s) { (void)t; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mstm_copy(IStream *t, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)t; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI mstm_commit(IStream *t, DWORD f) { (void)t; (void)f; return S_OK; }
static HRESULT WINAPI mstm_revert(IStream *t) { (void)t; return S_OK; }
static HRESULT WINAPI mstm_lock(IStream *t, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)t; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mstm_unlock(IStream *t, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)t; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mstm_stat(IStream *t, STATSTG *s, DWORD f) { (void)f; memset(s, 0, sizeof(*s)); s->cbSize.QuadPart = ((MockStream *)t)->len; return S_OK; }
static HRESULT WINAPI mstm_clone(IStream *t, IStream **o) { (void)t; *o = NULL; return E_NOTIMPL; }
static IStreamVtbl g_mstm_vtbl = { mstm_qi, mstm_add, mstm_rel, mstm_read, mstm_write, mstm_seek, mstm_setsz, mstm_copy, mstm_commit, mstm_revert, mstm_lock, mstm_unlock, mstm_stat, mstm_clone };

/* Mock IWICMetadataReader + IWICStreamProvider */
typedef struct MockReader MockReader;
typedef struct {
    IWICStreamProvider iface;
    MockReader *parent;
    LONG ref;
} MockStreamProv;

struct MockReader {
    IWICMetadataReader iface;
    LONG ref;
    GUID fmt;
    int raise_in_fmt;
    int raise_in_val_idx;
    int raise_in_rel;
    UINT count;
    MockReader *sub_reader;
    MockStreamProv sp;
    MockStream *stm;
};

static HRESULT WINAPI msp_qi(IWICStreamProvider *t, REFIID riid, void **o)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWICStreamProvider)) {
        IWICStreamProvider_AddRef(t); *o = t; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msp_add(IWICStreamProvider *t) { return (ULONG)InterlockedIncrement(&((MockStreamProv *)t)->ref); }
static ULONG WINAPI msp_rel(IWICStreamProvider *t) { return (ULONG)InterlockedDecrement(&((MockStreamProv *)t)->ref); }
static HRESULT WINAPI msp_get_stm(IWICStreamProvider *t, IStream **o)
{
    MockStreamProv *sp = (MockStreamProv *)t;
    if (!sp->parent->stm) { *o = NULL; return WINCODEC_ERR_STREAMNOTAVAILABLE; }
    IStream_AddRef(&sp->parent->stm->iface);
    *o = &sp->parent->stm->iface;
    return S_OK;
}
static HRESULT WINAPI msp_opts(IWICStreamProvider *t, DWORD *o) { (void)t; *o = 0; return S_OK; }
static HRESULT WINAPI msp_vendor(IWICStreamProvider *t, GUID *g) { (void)t; *g = GUID_VendorMicrosoft; return S_OK; }
static HRESULT WINAPI msp_refresh(IWICStreamProvider *t) { (void)t; return S_OK; }
static IWICStreamProviderVtbl g_msp_vtbl = { msp_qi, msp_add, msp_rel, msp_get_stm, msp_opts, msp_vendor, msp_refresh };

static HRESULT WINAPI mr_qi(IWICMetadataReader *t, REFIID riid, void **o)
{
    MockReader *m = (MockReader *)t;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWICMetadataReader)) {
        IWICMetadataReader_AddRef(t); *o = t; return S_OK;
    }
    if (IsEqualIID(riid, &IID_IWICStreamProvider) && m->stm) {
        IWICStreamProvider_AddRef(&m->sp.iface); *o = &m->sp.iface; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mr_add(IWICMetadataReader *t) { return (ULONG)InterlockedIncrement(&((MockReader *)t)->ref); }
static ULONG WINAPI mr_rel(IWICMetadataReader *t)
{
    MockReader *m = (MockReader *)t;
    ULONG r = (ULONG)InterlockedDecrement(&m->ref);
    if (m->raise_in_rel && r == 1) { m->raise_in_rel = 0; RaiseException(H15K_SEH_CODE, 0, 0, NULL); }
    return r;
}
static HRESULT WINAPI mr_fmt(IWICMetadataReader *t, GUID *g)
{
    MockReader *m = (MockReader *)t;
    if (m->raise_in_fmt) RaiseException(H15K_SEH_CODE, 0, 0, NULL);
    *g = m->fmt;
    return S_OK;
}
static HRESULT WINAPI mr_info(IWICMetadataReader *t, IWICMetadataHandlerInfo **o) { (void)t; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mr_cnt(IWICMetadataReader *t, UINT *c) { *c = ((MockReader *)t)->count; return S_OK; }
static HRESULT WINAPI mr_vbi(IWICMetadataReader *t, UINT idx, PROPVARIANT *sc, PROPVARIANT *id, PROPVARIANT *val)
{
    MockReader *m = (MockReader *)t;
    if (m->raise_in_val_idx >= 0 && (int)idx == m->raise_in_val_idx) RaiseException(H15K_SEH_CODE, 0, 0, NULL);
    if (sc) PropVariantInit(sc);
    if (id) { PropVariantInit(id); id->vt = VT_UI2; id->uiVal = (USHORT)(270 + idx); }
    if (val) {
        PropVariantInit(val);
        if (idx == 0 && m->sub_reader) {
            IWICMetadataReader_AddRef(&m->sub_reader->iface);
            val->vt = VT_UNKNOWN;
            val->punkVal = (IUnknown *)&m->sub_reader->iface;
        } else {
            val->vt = VT_UI4; val->ulVal = 42;
        }
    }
    return S_OK;
}
static HRESULT WINAPI mr_val(IWICMetadataReader *t, const PROPVARIANT *sc, const PROPVARIANT *id, PROPVARIANT *val) { (void)t; (void)sc; (void)id; (void)val; return E_NOTIMPL; }
static HRESULT WINAPI mr_enum(IWICMetadataReader *t, IWICEnumMetadataItem **o) { (void)t; *o = NULL; return E_NOTIMPL; }
static IWICMetadataReaderVtbl g_mr_vtbl = { mr_qi, mr_add, mr_rel, mr_fmt, mr_info, mr_cnt, mr_vbi, mr_val, mr_enum };

/* Mock IWICMetadataBlockReader */
typedef struct {
    IWICMetadataBlockReader iface;
    LONG ref;
    MockReader *r0;
} MockBlockReader;
static HRESULT WINAPI mbr_qi(IWICMetadataBlockReader *t, REFIID riid, void **o)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWICMetadataBlockReader)) {
        IWICMetadataBlockReader_AddRef(t); *o = t; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mbr_add(IWICMetadataBlockReader *t) { return (ULONG)InterlockedIncrement(&((MockBlockReader *)t)->ref); }
static ULONG WINAPI mbr_rel(IWICMetadataBlockReader *t) { return (ULONG)InterlockedDecrement(&((MockBlockReader *)t)->ref); }
static HRESULT WINAPI mbr_fmt(IWICMetadataBlockReader *t, GUID *g) { (void)t; *g = GUID_ContainerFormatPng; return S_OK; }
static HRESULT WINAPI mbr_cnt(IWICMetadataBlockReader *t, UINT *c) { (void)t; *c = 2; return S_OK; }
static HRESULT WINAPI mbr_rbi(IWICMetadataBlockReader *t, UINT i, IWICMetadataReader **o)
{
    MockBlockReader *m = (MockBlockReader *)t;
    if (i == 1) RaiseException(H15K_SEH_CODE, 0, 0, NULL);
    IWICMetadataReader_AddRef(&m->r0->iface);
    *o = &m->r0->iface;
    return S_OK;
}
static HRESULT WINAPI mbr_enum(IWICMetadataBlockReader *t, IEnumUnknown **o) { (void)t; *o = NULL; return E_NOTIMPL; }
static IWICMetadataBlockReaderVtbl g_mbr_vtbl = { mbr_qi, mbr_add, mbr_rel, mbr_fmt, mbr_cnt, mbr_rbi, mbr_enum };

typedef struct { IWICImagingFactory *fac; IWICComponentFactory *cf; void *p1; void *p2; } seh22_arg;
static void seh22_bm_rect(void *p) { seh22_arg *a = (seh22_arg *)p; IWICBitmap *bm = NULL; IWICImagingFactory_CreateBitmapFromSourceRect(a->fac, (IWICBitmapSource *)a->p1, 0, 0, 4, 4, &bm); }
static void seh22_init_br(void *p) { seh22_arg *a = (seh22_arg *)p; IWICMetadataBlockWriter_InitializeFromBlockReader((IWICMetadataBlockWriter *)a->p1, (IWICMetadataBlockReader *)a->p2); }
static void seh22_setval(void *p) {
    seh22_arg *a = (seh22_arg *)p;
    PROPVARIANT id, val; PropVariantInit(&id); PropVariantInit(&val);
    id.vt = VT_UI2; id.uiVal = 0; val.vt = VT_UNKNOWN; val.punkVal = (IUnknown *)a->p2;
    IWICMetadataWriter_SetValue((IWICMetadataWriter *)a->p1, NULL, &id, &val);
}
static void seh22_wfr(void *p) { seh22_arg *a = (seh22_arg *)p; IWICMetadataWriter *w = NULL; IWICComponentFactory_CreateMetadataWriterFromReader(a->cf, (IWICMetadataReader *)a->p1, NULL, &w); }
static void seh22_load(void *p) { seh22_arg *a = (seh22_arg *)p; IWICPersistStream_LoadEx((IWICPersistStream *)a->p1, (IStream *)a->p2, NULL, 0); }

static void test_h15k_22_wic(IWICImagingFactory *fac)
{
    IWICComponentFactory *cf = NULL;
    IWICImagingFactory_QueryInterface(fac, &IID_IWICComponentFactory, (void **)&cf);
    struct seh_ctx sctx;

    /* 1. CreateBitmapFromSourceRect SEH unwind */
    {
        MockSource ms;
        memset(&ms, 0, sizeof(ms));
        ms.iface.lpVtbl = &g_ms_vtbl; ms.ref = 1;
        ms.fmt = GUID_WICPixelFormat32bppBGRA; ms.w = 4; ms.h = 4; ms.raise_in_res = 1;
        seh22_arg a = { fac, cf, &ms.iface, NULL };
        sctx.code = 0;
        int caught = seh_call(seh22_bm_rect, &a, &sctx);
        CHECK(caught && sctx.code == H15K_SEH_CODE, "H15K-22 CreateBitmapFromSourceRect SEH caught=%d", caught);
    }

    /* 2. FrameEncodeBlockWriter::InitializeFromBlockReader SEH unwind */
    {
        MockStream ms;
        memset(&ms, 0, sizeof(ms));
        ms.iface.lpVtbl = &g_mstm_vtbl; ms.ref = 1;
        MockReader r0;
        memset(&r0, 0, sizeof(r0));
        r0.iface.lpVtbl = &g_mr_vtbl; r0.ref = 1; r0.fmt = GUID_MetadataFormatIfd;
        r0.raise_in_val_idx = -1; r0.count = 1; r0.stm = &ms;
        r0.sp.iface.lpVtbl = &g_msp_vtbl; r0.sp.parent = &r0; r0.sp.ref = 1;
        MockBlockReader mbr;
        mbr.iface.lpVtbl = &g_mbr_vtbl; mbr.ref = 1; mbr.r0 = &r0;

        IStream *stm = NULL; CreateStreamOnHGlobal(NULL, TRUE, &stm);
        IWICBitmapEncoder *enc = NULL; IWICBitmapFrameEncode *fe = NULL; IWICMetadataBlockWriter *bw = NULL;
        IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, NULL, &enc);
        IWICBitmapEncoder_Initialize(enc, stm, WICBitmapEncoderNoCache);
        IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL);
        IWICBitmapFrameEncode_Initialize(fe, NULL);
        IWICBitmapFrameEncode_QueryInterface(fe, &IID_IWICMetadataBlockWriter, (void **)&bw);

        seh22_arg a = { fac, cf, bw, &mbr.iface };
        sctx.code = 0;
        int caught = seh_call(seh22_init_br, &a, &sctx);
        CHECK(caught && sctx.code == H15K_SEH_CODE, "H15K-22 InitializeFromBlockReader SEH caught=%d", caught);
        /* r0 AND the stream cached inside next[0]'s created writer MUST be released on unwind! */
        CHECK(r0.ref == 1, "H15K-22 InitializeFromBlockReader leaked r0 ref=%ld", r0.ref);
        CHECK(ms.ref == 1, "H15K-22 InitializeFromBlockReader leaked next[0] writer (stream ref=%ld)", ms.ref);

        /* R1#3a: mr->Release() throws SEH right after mw is created in InitializeFromBlockReader -> mw must not leak */
        r0.raise_in_rel = 1;
        sctx.code = 0;
        caught = seh_call(seh22_init_br, &a, &sctx);
        CHECK(caught && sctx.code == H15K_SEH_CODE, "H15K-22 InitializeFromBlockReader mr->Release SEH caught=%d", caught);
        CHECK(r0.ref == 1, "H15K-22 InitializeFromBlockReader mr->Release SEH r0 ref=%ld", r0.ref);
        CHECK(ms.ref == 1, "H15K-22 InitializeFromBlockReader mr->Release SEH leaked mw (stream ref=%ld)", ms.ref);

        IWICMetadataBlockWriter_Release(bw);
        IWICBitmapFrameEncode_Release(fe);
        IWICBitmapEncoder_Release(enc);
        IStream_Release(stm);
    }

    /* 3. MetaReader::SetValue (App1) SEH unwind */
    if (cf) {
        IWICMetadataWriter *app1 = NULL;
        IWICComponentFactory_CreateMetadataWriter(cf, &GUID_MetadataFormatApp1, NULL, 0, &app1);
        MockReader sub;
        memset(&sub, 0, sizeof(sub));
        sub.iface.lpVtbl = &g_mr_vtbl; sub.ref = 1; sub.fmt = GUID_MetadataFormatIfd;
        sub.raise_in_fmt = 1; sub.raise_in_val_idx = -1;
        seh22_arg a = { fac, cf, app1, &sub.iface };
        sctx.code = 0;
        int caught = seh_call(seh22_setval, &a, &sctx);
        CHECK(caught && sctx.code == H15K_SEH_CODE, "H15K-22 SetValue SEH caught=%d", caught);
        CHECK(sub.ref == 1, "H15K-22 SetValue leaked sub reader ref=%ld", sub.ref);
        IWICMetadataWriter_Release(app1);
    }

    /* 4. wic_create_metadata_writer_from_reader_depth SEH unwind */
    if (cf) {
        MockStream ms;
        memset(&ms, 0, sizeof(ms));
        ms.iface.lpVtbl = &g_mstm_vtbl; ms.ref = 1;
        MockReader sub;
        memset(&sub, 0, sizeof(sub));
        sub.iface.lpVtbl = &g_mr_vtbl; sub.ref = 1; sub.fmt = GUID_MetadataFormatIfd;
        sub.raise_in_val_idx = -1; sub.count = 0;
        MockReader top;
        memset(&top, 0, sizeof(top));
        top.iface.lpVtbl = &g_mr_vtbl; top.ref = 1; top.fmt = GUID_MetadataFormatIfd;
        top.count = 2; top.sub_reader = &sub; top.raise_in_val_idx = 1;
        top.stm = &ms; top.sp.iface.lpVtbl = &g_msp_vtbl; top.sp.parent = &top; top.sp.ref = 1;

        seh22_arg a = { fac, cf, &top.iface, NULL };
        sctx.code = 0;
        int caught = seh_call(seh22_wfr, &a, &sctx);
        CHECK(caught && sctx.code == H15K_SEH_CODE, "H15K-22 CreateMetadataWriterFromReader SEH caught=%d", caught);
        CHECK(top.sp.ref == 1, "H15K-22 wfr leaked sp ref=%ld", top.sp.ref);
        CHECK(ms.ref == 1, "H15K-22 wfr leaked src_stm/w ref=%ld", ms.ref);
        CHECK(sub.ref == 1, "H15K-22 wfr leaked sub_reader ref=%ld", sub.ref);

        /* R1#3b: sub_r->Release() throws SEH right after sub_w is created -> sub_w must not leak */
        MockStream sub_ms;
        memset(&sub_ms, 0, sizeof(sub_ms));
        sub_ms.iface.lpVtbl = &g_mstm_vtbl; sub_ms.ref = 1;
        sub.stm = &sub_ms; sub.sp.iface.lpVtbl = &g_msp_vtbl; sub.sp.parent = &sub; sub.sp.ref = 1;
        sub.raise_in_rel = 1;
        top.count = 1; top.raise_in_val_idx = -1;
        sctx.code = 0;
        caught = seh_call(seh22_wfr, &a, &sctx);
        CHECK(caught && sctx.code == H15K_SEH_CODE, "H15K-22 wfr sub_r->Release SEH caught=%d", caught);
        CHECK(sub.ref == 1, "H15K-22 wfr sub_r->Release SEH sub ref=%ld", sub.ref);
        CHECK(sub_ms.ref == 1, "H15K-22 wfr sub_r->Release SEH leaked sub_w (stream ref=%ld)", sub_ms.ref);
        CHECK(ms.ref == 1, "H15K-22 wfr sub_r->Release SEH leaked top w (stream ref=%ld)", ms.ref);
    }

    /* 5. MetaReader::load_stream SEH unwind (App1 & IFD) */
    if (cf) {
        static const BYTE exif_hdr[16] = { 'E','x','i','f',0,0, 'I','I',0x2A,0x00, 8,0,0,0, 0,0 };
        MockStream ms;
        memset(&ms, 0, sizeof(ms));
        ms.iface.lpVtbl = &g_mstm_vtbl; ms.ref = 1;
        ms.data = exif_hdr; ms.len = sizeof(exif_hdr);
        ms.raise_on_seek_n = 2; /* 1st Seek is load_pos; 2nd Seek is inside sub/IFD load_stream */
        IWICMetadataReader *r = NULL;
        IWICPersistStream *ps = NULL;
        IWICComponentFactory_CreateMetadataReader(cf, &GUID_MetadataFormatApp1, NULL, 0, NULL, &r);
        IWICMetadataReader_QueryInterface(r, &IID_IWICPersistStream, (void **)&ps);
        seh22_arg a = { fac, cf, ps, &ms.iface };
        sctx.code = 0;
        int caught = seh_call(seh22_load, &a, &sctx);
        CHECK(caught && sctx.code == H15K_SEH_CODE, "H15K-22 load_stream App1 SEH caught=%d", caught);
        IWICPersistStream_Release(ps);
        IWICMetadataReader_Release(r);
        CHECK(ms.ref == 1, "H15K-22 load_stream App1 leaked stream ref=%ld", ms.ref);
    }
    if (cf) IWICComponentFactory_Release(cf);
}

/* ---- H15K-26 (WIC): NaN/Inf float-to-int conversions in wic_convert.cpp ---- */
static void convert_hdr(IWICImagingFactory *fac, IWICBitmap *src, const GUID *dst_fmt, UINT stride, BYTE *out, UINT out_sz)
{
    IWICFormatConverter *conv = NULL;
    HRESULT hr = IWICImagingFactory_CreateFormatConverter(fac, &conv);
    CHECK(SUCCEEDED(hr) && conv != NULL, "H15K-26 CreateFormatConverter hr=%#lx", (unsigned long)hr);
    hr = IWICFormatConverter_Initialize(conv, (IWICBitmapSource *)src, dst_fmt, WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom);
    CHECK(SUCCEEDED(hr), "H15K-26 Converter::Initialize hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        hr = IWICFormatConverter_CopyPixels(conv, NULL, stride, out_sz, out);
        CHECK(SUCCEEDED(hr), "H15K-26 Converter::CopyPixels hr=%#lx", (unsigned long)hr);
    }
    if (conv) IWICFormatConverter_Release(conv);
}

static void test_h15k_26_wic(IWICImagingFactory *fac)
{
    volatile float z = 0.0f;
    float nanv = z / z, pinf = 1.0f / z, ninf = -1.0f / z;
    /* 4 pixels of 128bppRGBAFloat: [0]=NaN, [1]=+Inf, [2]=-Inf, [3]=0.5 */
    float px[16] = {
        nanv, nanv, nanv, nanv,
        pinf, pinf, pinf, pinf,
        ninf, ninf, ninf, ninf,
        0.5f, 0.5f, 0.5f, 1.0f
    };
    IWICBitmap *bm = NULL;
    HRESULT hr = IWICImagingFactory_CreateBitmapFromMemory(fac, 4, 1, &GUID_WICPixelFormat128bppRGBAFloat,
        sizeof(px), sizeof(px), (BYTE *)px, &bm);
    CHECK(SUCCEEDED(hr) && bm != NULL, "H15K-26 CreateBitmapFromMemory 128bppRGBAFloat hr=%#lx", (unsigned long)hr);
    if (!bm) return;

    /* u8: 32bppBGRA */
    BYTE bgra[16] = { 0 };
    convert_hdr(fac, bm, &GUID_WICPixelFormat32bppBGRA, 16, bgra, sizeof(bgra));
    CHECK(bgra[0] == 0 && bgra[1] == 0 && bgra[2] == 0 && bgra[3] == 0, "H15K-26 u8 NaN -> 0");
    CHECK(bgra[4] == 255 && bgra[7] == 255 && bgra[8] == 0 && bgra[11] == 0, "H15K-26 u8 +-Inf clamp");

    /* u16: 64bppRGBA */
    uint16_t rgba16[16] = { 0 };
    convert_hdr(fac, bm, &GUID_WICPixelFormat64bppRGBA, 32, (BYTE *)rgba16, sizeof(rgba16));
    CHECK(rgba16[0] == 0 && rgba16[4] == 65535 && rgba16[8] == 0, "H15K-26 u16 NaN/+Inf/-Inf=%u/%u/%u", rgba16[0], rgba16[4], rgba16[8]);

    /* un: 32bppRGBA1010102 */
    uint32_t r10[4] = { 0 };
    convert_hdr(fac, bm, &GUID_WICPixelFormat32bppRGBA1010102, 16, (BYTE *)r10, sizeof(r10));
    CHECK(r10[0] == 0 && r10[1] == 0xffffffffu && r10[2] == 0, "H15K-26 1010102 NaN=%#lx +Inf=%#lx -Inf=%#lx",
          (unsigned long)r10[0], (unsigned long)r10[1], (unsigned long)r10[2]);

    /* xr: 32bppRGBA1010102XR */
    uint32_t xr[4] = { 0 };
    convert_hdr(fac, bm, &GUID_WICPixelFormat32bppRGBA1010102XR, 16, (BYTE *)xr, sizeof(xr));
    CHECK(xr[0] == 0 && xr[1] == 0xffffffffu && xr[2] == 0, "H15K-26 1010102XR NaN=%#lx +Inf=%#lx -Inf=%#lx",
          (unsigned long)xr[0], (unsigned long)xr[1], (unsigned long)xr[2]);

    /* fix13: 64bppRGBAFixedPoint */
    int16_t f13[16] = { 0 };
    convert_hdr(fac, bm, &GUID_WICPixelFormat64bppRGBAFixedPoint, 32, (BYTE *)f13, sizeof(f13));
    CHECK(f13[0] == 0 && f13[4] == 32767 && f13[8] == -32768, "H15K-26 fix13 NaN=%d +Inf=%d -Inf=%d", f13[0], f13[4], f13[8]);

    /* fix24: 128bppRGBAFixedPoint */
    int32_t f24[16] = { 0 };
    convert_hdr(fac, bm, &GUID_WICPixelFormat128bppRGBAFixedPoint, 64, (BYTE *)f24, sizeof(f24));
    CHECK(f24[0] == 0 && f24[4] == INT32_MAX && f24[8] == INT32_MIN, "H15K-26 fix24 NaN=%d +Inf=%d -Inf=%d", f24[0], f24[4], f24[8]);

    /* PFI_G4: 4bppGray */
    BYTE g4[4] = { 0 };
    convert_hdr(fac, bm, &GUID_WICPixelFormat4bppGray, 4, g4, sizeof(g4));
    CHECK((g4[0] >> 4) == 0 && (g4[0] & 0xf) == 15 && (g4[1] >> 4) == 0, "H15K-26 4bppGray %02x %02x", g4[0], g4[1]);

    /* PFI_RGBE: 32bppRGBE */
    uint32_t rgbe[4] = { 0xdeadbeefu, 0xdeadbeefu, 0xdeadbeefu, 0 };
    convert_hdr(fac, bm, &GUID_WICPixelFormat32bppRGBE, 16, (BYTE *)rgbe, sizeof(rgbe));
    CHECK(rgbe[0] == 0 && rgbe[1] == 0 && rgbe[2] == 0 && rgbe[3] != 0,
          "H15K-26 RGBE NaN=%#lx +Inf=%#lx -Inf=%#lx 0.5=%#lx",
          (unsigned long)rgbe[0], (unsigned long)rgbe[1], (unsigned long)rgbe[2], (unsigned long)rgbe[3]);

    IWICBitmap_Release(bm);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(load_gdip(), "load gdiplus.dll");
    ULONG_PTR tok = 0;
    GdiplusStartupInput si = { 1, NULL, FALSE, FALSE };
    if (g_gp && p_GdiplusStartup(&tok, &si, NULL) == GP_Ok) {
        test_h15k_3();
        test_h15k_5();
        test_h15k_6();
        test_h15k_16();
        test_h15k_17();
        test_h15k_18();
        test_h15k_26_27_gdip();
        p_GdiplusShutdown(tok);
    }

    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance WICImagingFactory hr=%#lx", (unsigned long)hr);
    if (fac) {
        test_h15k_4_wic(fac);
        test_h15k_21_27_wic(fac);
        test_h15k_22_wic(fac);
        test_h15k_26_wic(fac);
        IWICImagingFactory_Release(fac);
    }
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H15K_GPWIC_1440 FAILED (%ld failed, %ld passed)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_H15K_GPWIC_1440 OK (%ld checks)\n", g_pass);
    return 0;
}
