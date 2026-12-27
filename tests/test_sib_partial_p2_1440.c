/*
 * test_sib_partial_p2_1440.c: Regression test for P2 SIB-PARTIAL-WRITE siblings across
 * gdiplus_metafile.cpp, gdiplus_brush.cpp, gdiplus_image.cpp, usp10.cpp, dwrite.cpp, and menu.cpp.
 *
 * Verifies that page-straddling output buffers (RW -> NOACCESS and RW -> READONLY, both on entry
 * and after re-entrant guest callbacks) NEVER partially clobber writable prefix bytes before
 * failing or raising AV, while exact-fit single-page boundary writes still succeed.
 */
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static volatile LONG g_fails;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { \
        if (InterlockedIncrement(&g_fails) <= 80) \
            printf("FAIL line %d: " fmt " (err=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
    } \
} while (0)

static jmp_buf g_jb;
static volatile DWORD g_armed;

static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        g_armed != GetCurrentThreadId())
        return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    longjmp(g_jb, 1);
}

#define RAISES(e) do { \
    volatile int hit_ = 0; \
    if (!setjmp(g_jb)) { g_armed = GetCurrentThreadId(); (void)(e); g_armed = 0; } \
    else hit_ = 1; \
    CHECK(hit_ == 1, "%s did not raise AV", #e); \
} while (0)

#define NO_RAISE(e, out_val) do { \
    volatile int hit_ = 0; \
    if (!setjmp(g_jb)) { g_armed = GetCurrentThreadId(); (out_val) = (e); g_armed = 0; } \
    else { hit_ = 1; (out_val) = 0; } \
    CHECK(hit_ == 0, "%s unexpectedly raised AV", #e); \
} while (0)

/* 2 pages: [0..4095] RW, [4096..8191] NOACCESS */
static BYTE *g_na_pages, *g_bad;
/* 2 pages: [0..4095] RW, [4096..8191] READONLY */
static BYTE *g_ro_pages, *g_ro;
/* 2 pages: [0..4095] RW, [4096..8191] dynamically flipped RW -> RO inside callback */
static BYTE *g_dyn_pages, *g_dyn2;

#define TAIL(type, bytes)    ((type)(void *)(g_bad - (bytes)))
#define ROTAIL(type, bytes)  ((type)(void *)(g_ro  - (bytes)))
#define DYNTAIL(type, bytes) ((type)(void *)(g_dyn2 - (bytes)))

static void fill_pat(BYTE *p, size_t n, BYTE seed)
{
    for (size_t i = 0; i < n; i++) p[i] = (BYTE)(seed + i * 19u + 3u);
}

static void check_pat(const BYTE *p, size_t n, BYTE seed, const char *label)
{
    for (size_t i = 0; i < n; i++) {
        BYTE want = (BYTE)(seed + i * 19u + 3u);
        if (p[i] != want) {
            CHECK(0, "%s clobbered byte +%zu: got 0x%02x want 0x%02x", label, i, p[i], want);
            return;
        }
    }
}

/* =========================================================================
 * 1. GDI+ (gdiplus_metafile.cpp, gdiplus_brush.cpp, gdiplus_image.cpp)
 * ========================================================================= */
typedef int GpStatus;
typedef float REAL;
typedef DWORD ARGB;
typedef struct { REAL X, Y; } GpPointF;
typedef struct { INT X, Y; } GpPoint;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GpStartupIn;
typedef struct { UINT id; ULONG length; WORD type; void *value; } GpPropertyItem;
typedef struct { BYTE raw[140]; } GpMetaHeader;
typedef struct { float radius; BOOL expandEdge; } GpBlurParams;

static const GUID CLSID_JPEG_t = { 0x557cf401, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID GUID_BlurEffect_t = { 0x633c80a4, 0x1843, 0x482b, { 0x9e, 0xf2, 0xbe, 0x28, 0x34, 0xc5, 0xfd, 0xd4 } };
static const GUID IID_IStream_t = { 0x0000000c, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IDirectDrawSurface7_t = { 0x06675a80, 0x3b9b, 0x11d2, { 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };

/* Minimal IStream over memory that flips a page to RO once EOF is reached (Review #2) */
typedef struct {
    void **vtbl;
    LONG refs;
    const BYTE *data;
    ULONG size, pos;
    void *flip_ro_page;
} MemFlipStream;

static HRESULT WINAPI mfs_qi(MemFlipStream *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IStream_t)) { *out = s; InterlockedIncrement(&s->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mfs_ar(MemFlipStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mfs_rl(MemFlipStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mfs_read(MemFlipStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    ULONG rem = s->pos < s->size ? s->size - s->pos : 0;
    ULONG take = cb < rem ? cb : rem;
    if (take) { memcpy(pv, s->data + s->pos, take); s->pos += take; }
    if (pcbRead) *pcbRead = take;
    if (s->pos >= s->size && s->flip_ro_page) {
        DWORD oldp = 0;
        VirtualProtect(s->flip_ro_page, 4096, PAGE_READONLY, &oldp);
        s->flip_ro_page = NULL;
    }
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI mfs_write(void *s, const void *pv, ULONG cb, ULONG *w) { (void)s;(void)pv;(void)cb;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI mfs_seek(MemFlipStream *s, LARGE_INTEGER move, DWORD org, ULARGE_INTEGER *np)
{
    int64_t base = org == 0 ? 0 : (org == 1 ? (int64_t)s->pos : (int64_t)s->size);
    int64_t next = base + move.QuadPart;
    if (next < 0) return STG_E_INVALIDFUNCTION;
    s->pos = (ULONG)next;
    if (np) np->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI mfs_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mfs_stat(MemFlipStream *s, STATSTG *st, DWORD flags)
{
    (void)flags;
    if (!st) return STG_E_INVALIDPOINTER;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = s->size;
    return S_OK;
}
static void *g_mfs_vtbl[14] = {
    (void *)mfs_qi, (void *)mfs_ar, (void *)mfs_rl,
    (void *)mfs_read, (void *)mfs_write, (void *)mfs_seek,
    (void *)mfs_stub, (void *)mfs_stub, (void *)mfs_stub, (void *)mfs_stub,
    (void *)mfs_stub, (void *)mfs_stub, (void *)mfs_stat, (void *)mfs_stub
};

/* Minimal IDirectDrawSurface7 whose Unlock flips a page to RO (Review #3) */
typedef struct { DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount, dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask; } TestDDPF;
typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth; LONG lPitch; DWORD dwBackBufferCount, dwRefreshRate, dwAlphaBitDepth, dwReserved;
    void *lpSurface; DWORD ckDestOverlay[2], ckDestBlt[2], ckSrcOverlay[2], ckSrcBlt[2]; TestDDPF ddpf;
    DWORD caps[4]; DWORD dwTextureStage;
} TestDDSD2;
typedef struct {
    void **vtbl;
    LONG refs;
    DWORD px[16];
    void *flip_ro_page;
} FlipDDS7;

static HRESULT WINAPI fdds_qi(FlipDDS7 *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDirectDrawSurface7_t)) { *out = s; InterlockedIncrement(&s->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fdds_ar(FlipDDS7 *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fdds_rl(FlipDDS7 *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fdds_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fdds_lock(FlipDDS7 *s, void *r, TestDDSD2 *d, DWORD fl, HANDLE ev)
{
    (void)r; (void)fl; (void)ev;
    d->dwWidth = 4; d->dwHeight = 4; d->lPitch = 16; d->lpSurface = s->px;
    d->ddpf.dwFlags = 0x41; d->ddpf.dwRGBBitCount = 32;
    d->ddpf.dwRBitMask = 0xff0000; d->ddpf.dwGBitMask = 0x00ff00; d->ddpf.dwBBitMask = 0x0000ff; d->ddpf.dwRGBAlphaBitMask = 0xff000000u;
    return S_OK;
}
static HRESULT WINAPI fdds_unlock(FlipDDS7 *s, void *r)
{
    (void)r;
    if (s->flip_ro_page) {
        DWORD oldp = 0;
        VirtualProtect(s->flip_ro_page, 4096, PAGE_READONLY, &oldp);
        s->flip_ro_page = NULL;
    }
    return S_OK;
}
static void *g_fdds_vtbl[33];

typedef struct { REAL X, Y, Width, Height; } GpRectF;
typedef struct { INT X, Y, Width, Height; } GpRect;

static void test_gdiplus(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary gdiplus.dll");
    if (!gp) return;

#define GP(name, ret, args) ret (WINAPI *p_##name) args = (ret (WINAPI *) args)(void *)GetProcAddress(gp, #name)
    GP(GdiplusStartup, GpStatus, (ULONG_PTR *, const GpStartupIn *, void *));
    GP(GdiplusShutdown, void, (ULONG_PTR));
    GP(GdipCreateMetafileFromEmf, GpStatus, (HENHMETAFILE, BOOL, void **));
    GP(GdipGetMetafileHeaderFromMetafile, GpStatus, (void *, GpMetaHeader *));
    GP(GdipGetMetafileHeaderFromEmf, GpStatus, (HENHMETAFILE, GpMetaHeader *));
    GP(GdipGetMetafileHeaderFromStream, GpStatus, (void *, GpMetaHeader *));
    GP(GdipEmfToWmfBits, UINT, (HENHMETAFILE, UINT, BYTE *, INT, INT));
    GP(GdipDisposeImage, GpStatus, (void *));
    GP(GdipCreateBitmapFromScan0, GpStatus, (INT, INT, INT, INT, BYTE *, void **));
    GP(GdipCreateBitmapFromDirectDrawSurface, GpStatus, (void *, void **));
    GP(GdipGetImageGraphicsContext, GpStatus, (void *, void **));
    GP(GdipDeleteGraphics, GpStatus, (void *));
    GP(GdipTranslateWorldTransform, GpStatus, (void *, REAL, REAL, INT));
    GP(GdipTransformPoints, GpStatus, (void *, INT, INT, GpPointF *, INT));
    GP(GdipTransformPointsI, GpStatus, (void *, INT, INT, GpPoint *, INT));
    GP(GdipCreateLineBrush, GpStatus, (const GpPointF *, const GpPointF *, ARGB, ARGB, INT, void **));
    GP(GdipGetLineRect, GpStatus, (void *, GpRectF *));
    GP(GdipGetLineRectI, GpStatus, (void *, GpRect *));
    GP(GdipSetLineBlend, GpStatus, (void *, const REAL *, const REAL *, INT));
    GP(GdipGetLineBlend, GpStatus, (void *, REAL *, REAL *, INT));
    GP(GdipSetLinePresetBlend, GpStatus, (void *, const ARGB *, const REAL *, INT));
    GP(GdipGetLinePresetBlend, GpStatus, (void *, ARGB *, REAL *, INT));
    GP(GdipCreatePathGradient, GpStatus, (const GpPointF *, INT, INT, void **));
    GP(GdipGetPathGradientCenterPoint, GpStatus, (void *, GpPointF *));
    GP(GdipGetPathGradientCenterPointI, GpStatus, (void *, GpPoint *));
    GP(GdipGetPathGradientFocusScales, GpStatus, (void *, REAL *, REAL *));
    GP(GdipGetPathGradientRect, GpStatus, (void *, GpRectF *));
    GP(GdipGetPathGradientRectI, GpStatus, (void *, GpRect *));
    GP(GdipSetPathGradientSurroundColorsWithCount, GpStatus, (void *, const ARGB *, INT *));
    GP(GdipGetPathGradientSurroundColorsWithCount, GpStatus, (void *, ARGB *, INT *));
    GP(GdipDeleteBrush, GpStatus, (void *));
    GP(GdipCreatePen1, GpStatus, (ARGB, REAL, INT, void **));
    GP(GdipSetPenCompoundArray, GpStatus, (void *, const REAL *, INT));
    GP(GdipGetPenCompoundArray, GpStatus, (void *, REAL *, INT));
    GP(GdipDeletePen, GpStatus, (void *));
    GP(GdipBitmapGetHistogram, GpStatus, (void *, INT, UINT, UINT *, UINT *, UINT *, UINT *));
    GP(GdipInitializePalette, GpStatus, (UINT *, INT, INT, BOOL, void *));
    GP(GdipSetPropertyItem, GpStatus, (void *, const GpPropertyItem *));
    GP(GdipGetPropertyIdList, GpStatus, (void *, UINT, UINT *));
    GP(GdipGetPropertyItemSize, GpStatus, (void *, UINT, UINT *));
    GP(GdipGetPropertyItem, GpStatus, (void *, UINT, UINT, GpPropertyItem *));
    GP(GdipGetPropertySize, GpStatus, (void *, UINT *, UINT *));
    GP(GdipGetAllPropertyItems, GpStatus, (void *, UINT, UINT, GpPropertyItem *));
    GP(GdipGetEncoderParameterListSize, GpStatus, (void *, const GUID *, UINT *));
    GP(GdipGetEncoderParameterList, GpStatus, (void *, const GUID *, UINT, void *));
    GP(GdipCreateEffect, GpStatus, (const GUID, void **));
    GP(GdipDeleteEffect, GpStatus, (void *));
    GP(GdipGetEffectParameterSize, GpStatus, (void *, UINT *));
    GP(GdipGetEffectParameters, GpStatus, (void *, UINT *, void *));
    GP(GdipBitmapCreateApplyEffect, GpStatus, (void **, INT, void *, const INT *, INT *, void **, BOOL, void **, INT *));
#undef GP

    ULONG_PTR tok = 0;
    GpStartupIn si = { 1, NULL, FALSE, FALSE };
    CHECK(p_GdiplusStartup && p_GdiplusStartup(&tok, &si, NULL) == 0, "GdiplusStartup");

    /* 1a. gdiplus_metafile.cpp: GdipEmfToWmfBits + GdipGetMetafileHeaderFrom* */
    HDC emfdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    Rectangle(emfdc, 1, 1, 20, 20);
    HENHMETAFILE hemf = CloseEnhMetaFile(emfdc);
    CHECK(hemf != NULL, "CreateEnhMetaFileW");
    if (hemf && p_GdipEmfToWmfBits) {
        UINT total = p_GdipEmfToWmfBits(hemf, 0, NULL, MM_ANISOTROPIC, 2 /* IncludePlaceable */);
        CHECK(total > 22 && total <= 4096, "GdipEmfToWmfBits size=%u", total);
        if (total > 22 && total <= 4096) {
            UINT r = 999;
            fill_pat(g_bad - 32, 32, 0x11);
            NO_RAISE(p_GdipEmfToWmfBits(hemf, total, TAIL(BYTE *, 22), MM_ANISOTROPIC, 2), r);
            CHECK(r == 0, "GdipEmfToWmfBits TAIL(22) r=%u", r);
            check_pat(g_bad - 32, 32, 0x11, "GdipEmfToWmfBits TAIL(22)");

            fill_pat(g_bad - 32, 32, 0x13);
            NO_RAISE(p_GdipEmfToWmfBits(hemf, total, TAIL(BYTE *, 8), MM_ANISOTROPIC, 2), r);
            CHECK(r == 0, "GdipEmfToWmfBits TAIL(8) r=%u", r);
            check_pat(g_bad - 32, 32, 0x13, "GdipEmfToWmfBits TAIL(8)");

            NO_RAISE(p_GdipEmfToWmfBits(hemf, total, TAIL(BYTE *, total), MM_ANISOTROPIC, 2), r);
            CHECK(r == total, "GdipEmfToWmfBits exact fit r=%u want=%u", r, total);
        }
        GpStatus st = -1;
        fill_pat(g_bad - 16, 16, 0x15);
        NO_RAISE(p_GdipGetMetafileHeaderFromEmf(hemf, TAIL(GpMetaHeader *, 8)), st);
        CHECK(st == 2 /* InvalidParameter */, "GdipGetMetafileHeaderFromEmf TAIL(8) st=%d", st);
        check_pat(g_bad - 16, 16, 0x15, "GdipGetMetafileHeaderFromEmf TAIL(8)");
        NO_RAISE(p_GdipGetMetafileHeaderFromEmf(hemf, TAIL(GpMetaHeader *, sizeof(GpMetaHeader))), st);
        CHECK(st == 0, "GdipGetMetafileHeaderFromEmf exact st=%d", st);

        void *mf = NULL;
        if (p_GdipCreateMetafileFromEmf && p_GdipCreateMetafileFromEmf(hemf, FALSE, &mf) == 0 && mf) {
            fill_pat(g_bad - 16, 16, 0x17);
            NO_RAISE(p_GdipGetMetafileHeaderFromMetafile(mf, TAIL(GpMetaHeader *, 8)), st);
            CHECK(st == 2, "GdipGetMetafileHeaderFromMetafile TAIL(8) st=%d", st);
            check_pat(g_bad - 16, 16, 0x17, "GdipGetMetafileHeaderFromMetafile TAIL(8)");
            NO_RAISE(p_GdipGetMetafileHeaderFromMetafile(mf, TAIL(GpMetaHeader *, sizeof(GpMetaHeader))), st);
            CHECK(st == 0, "GdipGetMetafileHeaderFromMetafile exact st=%d", st);
            p_GdipDisposeImage(mf);
        }

        /* Review #2: GdipGetMetafileHeaderFromStream post-IStream-callback page flip on straddling h */
        UINT emf_sz = GetEnhMetaFileBits(hemf, 0, NULL);
        if (emf_sz > 0 && emf_sz <= 4096 && p_GdipGetMetafileHeaderFromStream) {
            BYTE emf_buf[4096];
            if (GetEnhMetaFileBits(hemf, emf_sz, emf_buf) == emf_sz) {
                DWORD oldp = 0;
                VirtualProtect(g_dyn2, 4096, PAGE_READWRITE, &oldp);
                GpMetaHeader *dh = DYNTAIL(GpMetaHeader *, 8);
                fill_pat((BYTE *)dh, 16, 0x19);
                MemFlipStream ms = { g_mfs_vtbl, 1, emf_buf, emf_sz, 0, g_dyn2 };
                NO_RAISE(p_GdipGetMetafileHeaderFromStream(&ms, dh), st);
                CHECK(st == 2, "GdipGetMetafileHeaderFromStream post-cb flip st=%d", st);
                check_pat((BYTE *)dh, 8, 0x19, "GdipGetMetafileHeaderFromStream post-cb flip");
                VirtualProtect(g_dyn2, 4096, PAGE_READWRITE, &oldp);
            }
        }
        DeleteEnhMetaFile(hemf);
    }

    /* 1b. gdiplus_brush.cpp: GdipTransformPoints/I, LineBlend, PresetBlend, PathGradientSurround, PenCompound */
    void *bmp = NULL, *gfx = NULL;
    CHECK(p_GdipCreateBitmapFromScan0(16, 16, 0, 0x26200a /* PixelFormat32bppARGB */, NULL, &bmp) == 0 && bmp, "CreateBitmap");
    CHECK(bmp && p_GdipGetImageGraphicsContext(bmp, &gfx) == 0 && gfx, "GetImageGraphicsContext");
    if (gfx) {
        p_GdipTranslateWorldTransform(gfx, 10.0f, 20.0f, 0);
        GpStatus st = -1;
        GpPointF *pf = TAIL(GpPointF *, 8); /* 1 point writable, 2nd straddles bad */
        pf[0].X = 1.0f; pf[0].Y = 2.0f;
        NO_RAISE(p_GdipTransformPoints(gfx, 2 /* Device */, 0 /* World */, pf, 2), st);
        CHECK(st == 2, "GdipTransformPoints TAIL(8) st=%d", st);
        CHECK(pf[0].X == 1.0f && pf[0].Y == 2.0f, "GdipTransformPoints clobbered pf[0]=(%f,%f)", pf[0].X, pf[0].Y);

        GpPointF *pf_ok = TAIL(GpPointF *, 16);
        pf_ok[0].X = 1.0f; pf_ok[0].Y = 2.0f; pf_ok[1].X = 3.0f; pf_ok[1].Y = 4.0f;
        NO_RAISE(p_GdipTransformPoints(gfx, 2, 0, pf_ok, 2), st);
        CHECK(st == 0 && pf_ok[0].X == 11.0f && pf_ok[0].Y == 22.0f, "GdipTransformPoints exact st=%d", st);

        GpPoint *pi = TAIL(GpPoint *, 8);
        pi[0].X = 5; pi[0].Y = 6;
        NO_RAISE(p_GdipTransformPointsI(gfx, 2, 0, pi, 2), st);
        CHECK(st == 2, "GdipTransformPointsI TAIL(8) st=%d", st);
        CHECK(pi[0].X == 5 && pi[0].Y == 6, "GdipTransformPointsI clobbered pi[0]=(%d,%d)", pi[0].X, pi[0].Y);

        GpPoint *pi_ok = TAIL(GpPoint *, 16);
        pi_ok[0].X = 5; pi_ok[0].Y = 6; pi_ok[1].X = 7; pi_ok[1].Y = 8;
        NO_RAISE(p_GdipTransformPointsI(gfx, 2, 0, pi_ok, 2), st);
        CHECK(st == 0 && pi_ok[0].X == 15 && pi_ok[0].Y == 26, "GdipTransformPointsI exact st=%d", st);
        p_GdipDeleteGraphics(gfx);
    }

    GpPointF lp1 = { 0, 0 }, lp2 = { 10, 10 };
    void *lb = NULL;
    if (p_GdipCreateLineBrush(&lp1, &lp2, 0xff000000u, 0xffffffffu, 0, &lb) == 0 && lb) {
        REAL bf[3] = { 0.0f, 0.5f, 1.0f }, bp[3] = { 0.0f, 0.4f, 1.0f };
        ARGB pc[3] = { 0xffff0000u, 0xff00ff00u, 0xff0000ffu };
        CHECK(p_GdipSetLineBlend(lb, bf, bp, 3) == 0, "SetLineBlend");
        CHECK(p_GdipSetLinePresetBlend(lb, pc, bp, 3) == 0, "SetLinePresetBlend");

        REAL out_f[3];
        GpStatus st = -1;
        fill_pat((BYTE *)out_f, sizeof out_f, 0x21);
        fill_pat(g_bad - 8, 8, 0x22);
        NO_RAISE(p_GdipGetLineBlend(lb, out_f, TAIL(REAL *, 4), 3), st);
        CHECK(st == 2, "GdipGetLineBlend bad p st=%d", st);
        check_pat((BYTE *)out_f, sizeof out_f, 0x21, "GdipGetLineBlend clobbered f");
        check_pat(g_bad - 8, 8, 0x22, "GdipGetLineBlend clobbered p");

        ARGB out_c[3];
        fill_pat((BYTE *)out_c, sizeof out_c, 0x23);
        fill_pat(g_bad - 8, 8, 0x24);
        NO_RAISE(p_GdipGetLinePresetBlend(lb, out_c, TAIL(REAL *, 4), 3), st);
        CHECK(st == 2, "GdipGetLinePresetBlend bad p st=%d", st);
        check_pat((BYTE *)out_c, sizeof out_c, 0x23, "GdipGetLinePresetBlend clobbered c");
        check_pat(g_bad - 8, 8, 0x24, "GdipGetLinePresetBlend clobbered p");

        NO_RAISE(p_GdipGetLineBlend(lb, out_f, TAIL(REAL *, 12), 3), st);
        CHECK(st == 0, "GdipGetLineBlend exact st=%d", st);
        NO_RAISE(p_GdipGetLinePresetBlend(lb, out_c, TAIL(REAL *, 12), 3), st);
        CHECK(st == 0, "GdipGetLinePresetBlend exact st=%d", st);

        /* Review #7: GdipGetLineRect / GdipGetLineRectI on straddling TAIL(8) */
        fill_pat(g_bad - 16, 16, 0x28);
        NO_RAISE(p_GdipGetLineRect(lb, TAIL(GpRectF *, 8)), st);
        CHECK(st == 2, "GdipGetLineRect TAIL(8) st=%d", st);
        check_pat(g_bad - 16, 16, 0x28, "GdipGetLineRect TAIL(8)");
        NO_RAISE(p_GdipGetLineRectI(lb, TAIL(GpRect *, 8)), st);
        CHECK(st == 2, "GdipGetLineRectI TAIL(8) st=%d", st);
        check_pat(g_bad - 16, 16, 0x28, "GdipGetLineRectI TAIL(8)");
        p_GdipDeleteBrush(lb);
    }

    GpPointF tri[3] = { { 0, 0 }, { 10, 0 }, { 5, 10 } };
    void *pgb = NULL;
    if (p_GdipCreatePathGradient(tri, 3, 0, &pgb) == 0 && pgb) {
        ARGB sc[3] = { 0xffff0000u, 0xff00ff00u, 0xff0000ffu };
        INT cnt = 3;
        CHECK(p_GdipSetPathGradientSurroundColorsWithCount(pgb, sc, &cnt) == 0, "SetPathGradientSurround");
        GpStatus st = -1;
        fill_pat(g_bad - 16, 16, 0x25);
        cnt = 3;
        NO_RAISE(p_GdipGetPathGradientSurroundColorsWithCount(pgb, TAIL(ARGB *, 8), &cnt), st);
        CHECK(st == 2, "GetPathGradientSurround TAIL(8) st=%d", st);
        check_pat(g_bad - 16, 16, 0x25, "GetPathGradientSurround TAIL(8)");

        /* RO count pointer must not clobber c */
        ARGB out_sc[3];
        fill_pat((BYTE *)out_sc, sizeof out_sc, 0x26);
        DWORD oldp = 0;
        VirtualProtect(g_ro, 4096, PAGE_READWRITE, &oldp);
        *(INT *)g_ro = 3;
        VirtualProtect(g_ro, 4096, PAGE_READONLY, &oldp);
        NO_RAISE(p_GdipGetPathGradientSurroundColorsWithCount(pgb, out_sc, (INT *)g_ro), st);
        CHECK(st == 2, "GetPathGradientSurround RO n st=%d", st);
        check_pat((BYTE *)out_sc, sizeof out_sc, 0x26, "GetPathGradientSurround RO n clobbered c");

        cnt = 3;
        NO_RAISE(p_GdipGetPathGradientSurroundColorsWithCount(pgb, TAIL(ARGB *, 12), &cnt), st);
        CHECK(st == 0 && cnt == 3, "GetPathGradientSurround exact st=%d cnt=%d", st, cnt);

        /* Review #7: PathGradient CenterPoint(I), FocusScales, Rect(I) */
        fill_pat(g_bad - 16, 16, 0x29);
        NO_RAISE(p_GdipGetPathGradientCenterPoint(pgb, TAIL(GpPointF *, 4)), st);
        CHECK(st == 2, "GetPathGradientCenterPoint TAIL(4) st=%d", st);
        check_pat(g_bad - 16, 16, 0x29, "GetPathGradientCenterPoint TAIL(4)");
        NO_RAISE(p_GdipGetPathGradientCenterPointI(pgb, TAIL(GpPoint *, 4)), st);
        CHECK(st == 2, "GetPathGradientCenterPointI TAIL(4) st=%d", st);
        check_pat(g_bad - 16, 16, 0x29, "GetPathGradientCenterPointI TAIL(4)");
        REAL fx = 7.5f;
        NO_RAISE(p_GdipGetPathGradientFocusScales(pgb, &fx, (REAL *)g_ro), st);
        CHECK(st == 2 && fx == 7.5f, "GetPathGradientFocusScales RO y st=%d fx=%f", st, fx);
        NO_RAISE(p_GdipGetPathGradientRect(pgb, TAIL(GpRectF *, 8)), st);
        CHECK(st == 2, "GetPathGradientRect TAIL(8) st=%d", st);
        check_pat(g_bad - 16, 16, 0x29, "GetPathGradientRect TAIL(8)");
        NO_RAISE(p_GdipGetPathGradientRectI(pgb, TAIL(GpRect *, 8)), st);
        CHECK(st == 2, "GetPathGradientRectI TAIL(8) st=%d", st);
        check_pat(g_bad - 16, 16, 0x29, "GetPathGradientRectI TAIL(8)");
        p_GdipDeleteBrush(pgb);
    }

    void *pen = NULL;
    if (p_GdipCreatePen1(0xff000000u, 2.0f, 0, &pen) == 0 && pen) {
        REAL comp[4] = { 0.0f, 0.25f, 0.75f, 1.0f };
        CHECK(p_GdipSetPenCompoundArray(pen, comp, 4) == 0, "SetPenCompoundArray");
        GpStatus st = -1;
        fill_pat(g_bad - 16, 16, 0x27);
        NO_RAISE(p_GdipGetPenCompoundArray(pen, TAIL(REAL *, 8), 4), st);
        CHECK(st == 2, "GetPenCompoundArray TAIL(8) st=%d", st);
        check_pat(g_bad - 16, 16, 0x27, "GetPenCompoundArray TAIL(8)");
        NO_RAISE(p_GdipGetPenCompoundArray(pen, TAIL(REAL *, 16), 4), st);
        CHECK(st == 0, "GetPenCompoundArray exact st=%d", st);
        p_GdipDeletePen(pen);
    }

    /* 1c. gdiplus_image.cpp: Histogram, InitializePalette, PropertyItems, EncoderParamList, EffectParams */
    if (bmp) {
        GpStatus st = -1;
        static UINT h0[256], h2[256], h3[256];
        fill_pat((BYTE *)h0, sizeof h0, 0x31);
        fill_pat(g_bad - 64, 64, 0x32);
        NO_RAISE(p_GdipBitmapGetHistogram(bmp, 0 /* ARGB */, 256, h0, TAIL(UINT *, 64), h2, h3), st);
        CHECK(st == 2, "GdipBitmapGetHistogram TAIL(64) st=%d", st);
        check_pat((BYTE *)h0, sizeof h0, 0x31, "GdipBitmapGetHistogram clobbered c0");
        check_pat(g_bad - 64, 64, 0x32, "GdipBitmapGetHistogram clobbered c1");
        NO_RAISE(p_GdipBitmapGetHistogram(bmp, 0, 256, h0, TAIL(UINT *, 1024), h2, h3), st);
        CHECK(st == 0, "GdipBitmapGetHistogram exact st=%d", st);

        /* GdipInitializePalette: FixedHalftone8 (type 3) = 16 entries -> 2 + 16 = 18 UINTs = 72B */
        UINT *pal = TAIL(UINT *, 16);
        fill_pat((BYTE *)pal, 16, 0x33);
        pal[0] = 0x55aa55aau;
        pal[1] = 16;
        NO_RAISE(p_GdipInitializePalette(pal, 3 /* FixedHalftone8 */, 16, FALSE, NULL), st);
        CHECK(st == 2, "GdipInitializePalette TAIL(16) st=%d", st);
        CHECK(pal[0] == 0x55aa55aau && pal[1] == 16, "GdipInitializePalette clobbered header %x/%u", pal[0], pal[1]);
        check_pat((BYTE *)(pal + 2), 8, (BYTE)(0x33 + 8 * 19u), "GdipInitializePalette clobbered entries");

        UINT *pal_ok = TAIL(UINT *, 72);
        pal_ok[0] = 0; pal_ok[1] = 16;
        NO_RAISE(p_GdipInitializePalette(pal_ok, 3, 16, FALSE, NULL), st);
        CHECK(st == 0 && pal_ok[1] == 16, "GdipInitializePalette exact st=%d", st);

        /* Review #1: transparent=TRUE adds 1 entry (17 total = 76B) without re-reading pal[1] */
        UINT *pal_t = TAIL(UINT *, 72);
        fill_pat((BYTE *)pal_t, 72, 0x34);
        pal_t[0] = 0x11223344u; pal_t[1] = 17;
        NO_RAISE(p_GdipInitializePalette(pal_t, 3, 17, TRUE, NULL), st);
        CHECK(st == 2 && pal_t[0] == 0x11223344u && pal_t[1] == 17, "GdipInitializePalette transparent TAIL(72) st=%d", st);
        UINT *pal_tok = TAIL(UINT *, 76);
        pal_tok[0] = 0; pal_tok[1] = 17; pal_tok[18] = 0xdeadbeefu;
        NO_RAISE(p_GdipInitializePalette(pal_tok, 3, 17, TRUE, NULL), st);
        CHECK(st == 0 && pal_tok[1] == 17 && pal_tok[18] == 0, "GdipInitializePalette transparent exact st=%d cnt=%u last=%x", st, pal_tok[1], pal_tok[18]);

        /* Review #3: GdipCreateBitmapFromDirectDrawSurface post-Unlock page flip on straddling out */
        if (p_GdipCreateBitmapFromDirectDrawSurface) {
            for (int k = 0; k < 33; k++) g_fdds_vtbl[k] = (void *)fdds_stub;
            g_fdds_vtbl[0] = (void *)fdds_qi; g_fdds_vtbl[1] = (void *)fdds_ar; g_fdds_vtbl[2] = (void *)fdds_rl;
            g_fdds_vtbl[25] = (void *)fdds_lock; g_fdds_vtbl[32] = (void *)fdds_unlock;
            DWORD oldp = 0;
            VirtualProtect(g_dyn2, 4096, PAGE_READWRITE, &oldp);
            size_t half = sizeof(void *) / 2;
            void **dout = DYNTAIL(void **, half);
            fill_pat((BYTE *)dout, sizeof(void *), 0x3a);
            FlipDDS7 dds = { g_fdds_vtbl, 1, { 0 }, g_dyn2 };
            NO_RAISE(p_GdipCreateBitmapFromDirectDrawSurface(&dds, dout), st);
            CHECK(st == 2, "GdipCreateBitmapFromDirectDrawSurface post-Unlock flip st=%d", st);
            /* Zeroed to NULL on entry before Lock/Unlock; must NOT be half-overwritten with non-null b after flip */
            for (size_t bi = 0; bi < half; bi++)
                CHECK(((const BYTE *)dout)[bi] == 0, "GdipCreateBitmapFromDirectDrawSurface post-Unlock clobbered byte %zu: 0x%02x", bi, ((const BYTE *)dout)[bi]);
            VirtualProtect(g_dyn2, 4096, PAGE_READWRITE, &oldp);
        }

        /* Property items */
        BYTE pv1[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        BYTE pv2[8] = { 9, 10, 11, 12, 13, 14, 15, 16 };
        GpPropertyItem pi1 = { 0x010E, 8, 1, pv1 };
        GpPropertyItem pi2 = { 0x010F, 8, 1, pv2 };
        CHECK(p_GdipSetPropertyItem(bmp, &pi1) == 0 && p_GdipSetPropertyItem(bmp, &pi2) == 0, "SetPropertyItem");

        fill_pat(g_bad - 8, 8, 0x35);
        NO_RAISE(p_GdipGetPropertyIdList(bmp, 2, TAIL(UINT *, 4)), st);
        CHECK(st == 2, "GdipGetPropertyIdList TAIL(4) st=%d", st);
        check_pat(g_bad - 8, 8, 0x35, "GdipGetPropertyIdList TAIL(4)");
        NO_RAISE(p_GdipGetPropertyIdList(bmp, 2, TAIL(UINT *, 8)), st);
        CHECK(st == 0, "GdipGetPropertyIdList exact st=%d", st);

        UINT pis = 0;
        CHECK(p_GdipGetPropertyItemSize(bmp, 0x010E, &pis) == 0 && pis > 8, "GetPropertyItemSize=%u", pis);
        fill_pat(g_bad - 16, 16, 0x36);
        NO_RAISE(p_GdipGetPropertyItem(bmp, 0x010E, pis, TAIL(GpPropertyItem *, 8)), st);
        CHECK(st == 2, "GdipGetPropertyItem TAIL(8) st=%d", st);
        check_pat(g_bad - 16, 16, 0x36, "GdipGetPropertyItem TAIL(8)");
        NO_RAISE(p_GdipGetPropertyItem(bmp, 0x010E, pis, TAIL(GpPropertyItem *, pis)), st);
        CHECK(st == 0, "GdipGetPropertyItem exact st=%d", st);

        UINT all_sz = 0, all_n = 0;
        CHECK(p_GdipGetPropertySize(bmp, &all_sz, &all_n) == 0 && all_n == 2 && all_sz > 16, "GetPropertySize=%u/%u", all_sz, all_n);
        fill_pat(g_bad - 16, 16, 0x37);
        NO_RAISE(p_GdipGetAllPropertyItems(bmp, all_sz, all_n, TAIL(GpPropertyItem *, 8)), st);
        CHECK(st == 2, "GdipGetAllPropertyItems TAIL(8) st=%d", st);
        check_pat(g_bad - 16, 16, 0x37, "GdipGetAllPropertyItems TAIL(8)");
        NO_RAISE(p_GdipGetAllPropertyItems(bmp, all_sz, all_n, TAIL(GpPropertyItem *, all_sz)), st);
        CHECK(st == 0, "GdipGetAllPropertyItems exact st=%d", st);

        UINT enc_sz = 0;
        if (p_GdipGetEncoderParameterListSize(bmp, &CLSID_JPEG_t, &enc_sz) == 0 && enc_sz > 16 && enc_sz <= 4096) {
            fill_pat(g_bad - 16, 16, 0x38);
            NO_RAISE(p_GdipGetEncoderParameterList(bmp, &CLSID_JPEG_t, enc_sz, TAIL(void *, 8)), st);
            CHECK(st == 2, "GdipGetEncoderParameterList TAIL(8) st=%d", st);
            check_pat(g_bad - 16, 16, 0x38, "GdipGetEncoderParameterList TAIL(8)");
            NO_RAISE(p_GdipGetEncoderParameterList(bmp, &CLSID_JPEG_t, enc_sz, TAIL(void *, enc_sz)), st);
            CHECK(st == 0, "GdipGetEncoderParameterList exact st=%d", st);
        }

        void *ef = NULL;
        if (p_GdipCreateEffect && p_GdipCreateEffect(GUID_BlurEffect_t, &ef) == 0 && ef) {
            UINT esz = 0;
            CHECK(p_GdipGetEffectParameterSize(ef, &esz) == 0 && esz >= 8, "GetEffectParameterSize=%u", esz);
            UINT cap = esz + 4;
            fill_pat(g_bad - 16, 16, 0x39);
            NO_RAISE(p_GdipGetEffectParameters(ef, &cap, TAIL(void *, 4)), st);
            CHECK(st == 2, "GdipGetEffectParameters TAIL(4) st=%d", st);
            CHECK(cap == esz + 4, "GdipGetEffectParameters clobbered *size: %u", cap);
            check_pat(g_bad - 16, 16, 0x39, "GdipGetEffectParameters TAIL(4)");
            NO_RAISE(p_GdipGetEffectParameters(ef, &cap, TAIL(void *, esz)), st);
            CHECK(st == 0 && cap == esz, "GdipGetEffectParameters exact st=%d cap=%u", st, cap);

            /* Review #7: GdipBitmapCreateApplyEffect with straddling outrc */
            if (p_GdipBitmapCreateApplyEffect) {
                void *in_bmps[1] = { bmp };
                void *out_bmp = (void *)(uintptr_t)0x1234;
                fill_pat(g_bad - 16, 16, 0x3b);
                NO_RAISE(p_GdipBitmapCreateApplyEffect(in_bmps, 1, ef, NULL, TAIL(INT *, 8), &out_bmp, FALSE, NULL, NULL), st);
                CHECK(st == 2 && out_bmp == (void *)(uintptr_t)0x1234, "GdipBitmapCreateApplyEffect TAIL(8) st=%d", st);
                check_pat(g_bad - 16, 16, 0x3b, "GdipBitmapCreateApplyEffect TAIL(8)");
            }
            p_GdipDeleteEffect(ef);
        }

        p_GdipDisposeImage(bmp);
    }

    if (p_GdiplusShutdown) p_GdiplusShutdown(tok);
}

/* =========================================================================
 * 2. USP10 (usp10.cpp: ScriptGetFontProperties, ScriptGetGlyphABCWidth, ScriptCacheGetHeight)
 * ========================================================================= */
typedef struct {
    int cBytes;
    WORD wgBlank, wgDefault, wgInvalid, wgKashida;
    int iKashidaWidth;
} USP_FONTPROPERTIES;

static void test_usp10(void)
{
    HMODULE u = LoadLibraryA("usp10.dll");
    CHECK(u != NULL, "LoadLibrary usp10.dll");
    if (!u) return;

    HRESULT (WINAPI *p_GetFontProps)(HDC, void **, USP_FONTPROPERTIES *) =
        (HRESULT (WINAPI *)(HDC, void **, USP_FONTPROPERTIES *))(void *)GetProcAddress(u, "ScriptGetFontProperties");
    HRESULT (WINAPI *p_GetGlyphABC)(HDC, void **, WORD, ABC *) =
        (HRESULT (WINAPI *)(HDC, void **, WORD, ABC *))(void *)GetProcAddress(u, "ScriptGetGlyphABCWidth");
    HRESULT (WINAPI *p_CacheGetHeight)(HDC, void **, LONG *) =
        (HRESULT (WINAPI *)(HDC, void **, LONG *))(void *)GetProcAddress(u, "ScriptCacheGetHeight");
    HRESULT (WINAPI *p_FreeCache)(void **) =
        (HRESULT (WINAPI *)(void **))(void *)GetProcAddress(u, "ScriptFreeCache");

    HDC dc = CreateCompatibleDC(NULL);
    HFONT f = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                          DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, L"Arial");
    HGDIOBJ old = SelectObject(dc, f);
    void *sc = NULL;
    WORD g = 0;
    CHECK(GetGlyphIndicesW(dc, L"A", 1, &g, 0) == 1, "GetGlyphIndicesW");

    /* ScriptGetFontProperties: 20B struct at TAIL(8) -> must raise AV without clobbering bytes [4..7] */
    USP_FONTPROPERTIES *fp = TAIL(USP_FONTPROPERTIES *, 8);
    fill_pat((BYTE *)fp, 8, 0x41);
    fp->cBytes = (int)sizeof(*fp);
    RAISES(p_GetFontProps(dc, &sc, fp));
    CHECK(fp->cBytes == (int)sizeof(*fp), "ScriptGetFontProperties clobbered cBytes");
    check_pat((BYTE *)fp + 4, 4, (BYTE)(0x41 + 4 * 19u), "ScriptGetFontProperties TAIL(8)");

    USP_FONTPROPERTIES *fp_ok = TAIL(USP_FONTPROPERTIES *, sizeof(*fp));
    memset(fp_ok, 0, sizeof(*fp_ok));
    fp_ok->cBytes = (int)sizeof(*fp_ok);
    HRESULT hr = E_FAIL;
    NO_RAISE(p_GetFontProps(dc, &sc, fp_ok), hr);
    CHECK(hr == S_OK, "ScriptGetFontProperties exact hr=%#lx", (unsigned long)hr);

    /* ScriptGetGlyphABCWidth: 12B struct at TAIL(8) -> must raise AV without clobbering bytes [0..7] */
    fill_pat(g_bad - 8, 8, 0x43);
    RAISES(p_GetGlyphABC(dc, &sc, g, TAIL(ABC *, 8)));
    check_pat(g_bad - 8, 8, 0x43, "ScriptGetGlyphABCWidth TAIL(8)");

    NO_RAISE(p_GetGlyphABC(dc, &sc, g, TAIL(ABC *, sizeof(ABC))), hr);
    CHECK(hr == S_OK, "ScriptGetGlyphABCWidth exact hr=%#lx", (unsigned long)hr);

    /* ScriptCacheGetHeight: 4B LONG at TAIL(2) -> must raise AV without clobbering bytes [0..1] */
    fill_pat(g_bad - 4, 4, 0x45);
    RAISES(p_CacheGetHeight(dc, &sc, TAIL(LONG *, 2)));
    check_pat(g_bad - 4, 4, 0x45, "ScriptCacheGetHeight TAIL(2)");

    NO_RAISE(p_CacheGetHeight(dc, &sc, TAIL(LONG *, sizeof(LONG))), hr);
    CHECK(hr == S_OK, "ScriptCacheGetHeight exact hr=%#lx", (unsigned long)hr);

    p_FreeCache(&sc);

    /* Review #6: ScriptShapeOpenType expanding run (ng > min_out) with straddling glyph_props
     * must NOT clobber *psa, out, or logclust before returning E_INVALIDARG. */
    typedef struct { WORD uJust : 4, fCl : 1, fDia : 1, fZw : 1, fRes : 1, fSh : 8; } USP_VA;
    typedef struct { USP_VA sva; WORD reserved; } USP_GP;
    typedef struct { WORD fCan : 1, res : 15; } USP_CP;
    typedef struct { WORD eScript : 10, fRTL : 1, fLay : 1, fLB : 1, fLA : 1, fLog : 1, fNoG : 1; WORD st; } USP_SA;
    HRESULT (WINAPI *p_ShapeOT)(HDC, void **, USP_SA *, ULONG, ULONG, int *, void **, int, const WCHAR *, int, int,
                                WORD *, USP_CP *, WORD *, USP_GP *, int *) =
        (HRESULT (WINAPI *)(HDC, void **, USP_SA *, ULONG, ULONG, int *, void **, int, const WCHAR *, int, int,
                            WORD *, USP_CP *, WORD *, USP_GP *, int *))(void *)GetProcAddress(u, "ScriptShapeOpenType");
    if (p_ShapeOT) {
        /* Probe canonical-decomposable chars to find one that expands 1 wchar -> >=2 glyphs */
        static const WCHAR cands[] = { 0x00C5, 0x00E9, 0x0107, 0x012B, 0x1E00, 0x1E01, 0x1EA0, 0x01C4, 0x01F2, 0xFB01, 0x0622 };
        WCHAR exp_ch = 0;
        int exp_ng = 0;
        for (size_t ci = 0; ci < sizeof(cands) / sizeof(cands[0]); ci++) {
            USP_SA sa = { 0 };
            WORD lc[4] = { 0 }, go[8] = { 0 };
            USP_CP cp[4] = { 0 };
            USP_GP gp[8] = { 0 };
            int ng = 0;
            if (p_ShapeOT(dc, &sc, &sa, 0, 0, NULL, NULL, 0, &cands[ci], 1, 8, lc, cp, go, gp, &ng) == S_OK && ng >= 2) {
                exp_ch = cands[ci];
                exp_ng = ng;
                break;
            }
        }
        /* Even if host font doesn't decompose any Latin char, test straddling glyph_props at min_out=1 vs ng=exp_ng */
        if (exp_ch && exp_ng >= 2) {
            USP_SA sa;
            memset(&sa, 0, sizeof sa);
            sa.eScript = 1;
            USP_SA sa_orig = sa;
            WORD lc[2] = { 0x55AAu, 0x55AAu };
            WORD go[8];
            fill_pat((BYTE *)go, sizeof go, 0x47);
            USP_CP cp[2] = { { 0 } };
            int ng = 0x7777;
            /* glyph_props has room for min_out=1 element (4B), but straddles bad before ng>=2 elements */
            fill_pat(g_bad - 8, 8, 0x48);
            NO_RAISE(p_ShapeOT(dc, &sc, &sa, 0, 0, NULL, NULL, 0, &exp_ch, 1, 8, lc, cp, go, TAIL(USP_GP *, sizeof(USP_GP)), &ng), hr);
            CHECK(hr == E_INVALIDARG, "ScriptShapeOpenType expanding glyph_props TAIL hr=%#lx (ng=%d)", (unsigned long)hr, exp_ng);
            CHECK(!memcmp(&sa, &sa_orig, sizeof sa), "ScriptShapeOpenType clobbered *psa");
            CHECK(lc[0] == 0x55AAu, "ScriptShapeOpenType clobbered logclust");
            check_pat((BYTE *)go, sizeof go, 0x47, "ScriptShapeOpenType clobbered out");
            CHECK(ng == 0x7777, "ScriptShapeOpenType clobbered *count");
            check_pat(g_bad - 8, 8, 0x48, "ScriptShapeOpenType clobbered glyph_props");
        }
        p_FreeCache(&sc);
    }
    SelectObject(dc, old);
    DeleteObject(f);
    DeleteDC(dc);
}

/* =========================================================================
 * 3. DirectWrite (dwrite.cpp: BitmapRenderTarget::DrawGlyphRun*, FontFace, GlyphRunAnalysis, GdiInterop)
 * ========================================================================= */
static const GUID IID_IDWriteFactory_t = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID IID_IDWriteRenderingParams_t = { 0x2f0da53a, 0x2add, 0x47cd, { 0x82, 0xee, 0xd9, 0xec, 0x34, 0x68, 0x8e, 0x75 } };
static const GUID IID_IDWriteBitmapRenderTarget3_t = { 0xaeec37db, 0xc337, 0x40f1, { 0x8e, 0x2a, 0x9a, 0x41, 0xb1, 0x67, 0xb2, 0x38 } };
static const GUID IID_IDWriteFontFace1_t = { 0xa71efdb4, 0x9fdb, 0x4838, { 0xad, 0x90, 0xcf, 0xc3, 0xbe, 0x8c, 0x3d, 0xaf } };
static const GUID IID_IDWriteFontFace4_t = { 0x27f2a904, 0x4eb8, 0x441d, { 0x96, 0x78, 0x05, 0x63, 0xf5, 0x3e, 0x3e, 0x2f } };
static const GUID IID_IDWriteGdiInterop1_t = { 0x4556be70, 0x3abd, 0x4f70, { 0x90, 0xbe, 0x42, 0x17, 0x80, 0xa6, 0xf5, 0x15 } };
static const GUID IID_IDWriteFontFile_t = { 0x739d886a, 0xcef5, 0x47dc, { 0x87, 0x69, 0x1a, 0x8b, 0x41, 0xbe, 0xbb, 0xb0 } };

/* Custom IDWriteFontFace for Review #4 (GetFontSignature post-TryGetFontTable page flip) */
typedef struct {
    void **vtbl;
    LONG refs;
    void *flip_ro_page;
    BYTE os2[86];
    int released;
} FlipSigFace;

static HRESULT WINAPI fsf_qi(FlipSigFace *s, REFIID iid, void **out) { (void)s;(void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fsf_ar(FlipSigFace *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fsf_rl(FlipSigFace *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fsf_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fsf_try_tbl(FlipSigFace *s, UINT32 tag, const void **data, UINT32 *sz, void **ctx, BOOL *exists)
{
    (void)tag;
    *data = s->os2; *sz = sizeof(s->os2); *ctx = (void *)(uintptr_t)0x1234; *exists = TRUE;
    if (s->flip_ro_page) {
        DWORD oldp = 0;
        VirtualProtect(s->flip_ro_page, 4096, PAGE_READONLY, &oldp);
        s->flip_ro_page = NULL;
    }
    return S_OK;
}
static void WINAPI fsf_rel_tbl(FlipSigFace *s, void *ctx) { (void)ctx; s->released++; }
static void *g_fsf_vtbl[18];

/* Proxy IDWriteFontFile for Review #5 (FontFace::GetFiles post-AddRef page flip + refcount check) */
typedef struct {
    void **vtbl;
    LONG refs;
    void *inner;
    void *flip_ro_page;
    int arm_flip;
} FlipFontFile;

static HRESULT WINAPI fff_qi(FlipFontFile *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDWriteFontFile_t)) { *out = s; InterlockedIncrement(&s->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fff_ar(FlipFontFile *s)
{
    ULONG r = (ULONG)InterlockedIncrement(&s->refs);
    if (s->arm_flip && s->flip_ro_page) {
        s->arm_flip = 0;
        DWORD oldp = 0;
        VirtualProtect(s->flip_ro_page, 4096, PAGE_READONLY, &oldp);
        s->flip_ro_page = NULL;
    }
    return r;
}
static ULONG WINAPI fff_rl(FlipFontFile *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fff_get_key(FlipFontFile *s, const void **k, UINT32 *sz)
{
    return ((HRESULT (WINAPI *)(void *, const void **, UINT32 *))(*(void ***)s->inner)[3])(s->inner, k, sz);
}
static HRESULT WINAPI fff_get_ldr(FlipFontFile *s, void **l)
{
    return ((HRESULT (WINAPI *)(void *, void **))(*(void ***)s->inner)[4])(s->inner, l);
}
static HRESULT WINAPI fff_analyze(FlipFontFile *s, BOOL *sup, int *ft, int *fct, UINT32 *nf)
{
    return ((HRESULT (WINAPI *)(void *, BOOL *, int *, int *, UINT32 *))(*(void ***)s->inner)[5])(s->inner, sup, ft, fct, nf);
}
static void *g_fff_vtbl[6] = { (void *)fff_qi, (void *)fff_ar, (void *)fff_rl, (void *)fff_get_key, (void *)fff_get_ldr, (void *)fff_analyze };

typedef struct {
    void *fontFace;
    FLOAT fontEmSize;
    UINT32 glyphCount;
    const UINT16 *glyphIndices;
    const FLOAT *glyphAdvances;
    const void *glyphOffsets;
    BOOL isSideways;
    UINT32 bidiLevel;
} DW_GLYPH_RUN;

typedef struct {
    INT32 leftSideBearing;
    UINT32 advanceWidth;
    INT32 rightSideBearing;
    INT32 topSideBearing;
    UINT32 advanceHeight;
    INT32 bottomSideBearing;
    INT32 verticalOriginY;
} DW_GLYPH_METRICS;

typedef struct {
    void **vtbl;
    LONG refs;
    void *flip_ro_page;
} DwHookParams;

static HRESULT WINAPI dhp_qi(DwHookParams *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDWriteRenderingParams_t)) {
        *out = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dhp_ar(DwHookParams *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI dhp_rl(DwHookParams *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static FLOAT WINAPI dhp_f(void *s) { (void)s; return 1.0f; }
static int WINAPI dhp_u(void *s) { (void)s; return 1; }
static int WINAPI dhp_rm(DwHookParams *s)
{
    if (s->flip_ro_page) {
        DWORD old = 0;
        VirtualProtect(s->flip_ro_page, 4096, PAGE_READONLY, &old);
        s->flip_ro_page = NULL;
    }
    return 4;
}
static void *g_dhp_vtbl[8] = {
    (void *)dhp_qi, (void *)dhp_ar, (void *)dhp_rl,
    (void *)dhp_f, (void *)dhp_f, (void *)dhp_f, (void *)dhp_u, (void *)dhp_rm
};

static void test_dwrite(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibrary dwrite.dll");
    if (!dw) return;
    HRESULT (WINAPI *pCreate)(int, REFIID, void **) =
        (HRESULT (WINAPI *)(int, REFIID, void **))(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory proc");
    if (!pCreate) return;

    void *fac = NULL;
    CHECK(pCreate(0, &IID_IDWriteFactory_t, &fac) == S_OK && fac, "DWriteCreateFactory");
    if (!fac) return;
    void **fvt = *(void ***)fac;

    void *gdi = NULL, *sc = NULL, *fam = NULL, *fnt = NULL, *face = NULL;
    CHECK(((HRESULT (WINAPI *)(void *, void **))fvt[17])(fac, &gdi) == S_OK && gdi, "GetGdiInterop");
    if (((HRESULT (WINAPI *)(void *, void **, BOOL))fvt[3])(fac, &sc, FALSE) == S_OK && sc) {
        UINT32 fam_idx = 0;
        BOOL exists = FALSE;
        ((HRESULT (WINAPI *)(void *, const WCHAR *, UINT32 *, BOOL *))(*(void ***)sc)[5])(sc, L"Arial", &fam_idx, &exists);
        if (!exists) fam_idx = 0;
        if (((HRESULT (WINAPI *)(void *, UINT32, void **))(*(void ***)sc)[4])(sc, fam_idx, &fam) == S_OK && fam) {
            if (((HRESULT (WINAPI *)(void *, UINT32, void **))(*(void ***)fam)[5])(fam, 0, &fnt) == S_OK && fnt) {
                ((HRESULT (WINAPI *)(void *, void **))(*(void ***)fnt)[13])(fnt, &face);
            }
        }
    }
    CHECK(face != NULL && fnt != NULL, "DWrite got font/face");

    if (gdi && face) {
        UINT32 cps[4] = { 'A', 'B', 'C', 'D' };
        UINT16 glyphs[4] = { 0 };
        /* IDWriteFontFace::GetGlyphIndices = slot 11 */
        HRESULT hr = ((HRESULT (WINAPI *)(void *, const UINT32 *, UINT32, UINT16 *))(*(void ***)face)[11])(face, cps, 4, glyphs);
        CHECK(hr == S_OK && glyphs[0] != 0, "GetGlyphIndices hr=%#lx", (unsigned long)hr);

        /* DrawGlyphRun + DrawPaintGlyphRun + DrawGlyphRunWithColorSupport on straddling blackbox */
        void *brt = NULL;
        hr = ((HRESULT (WINAPI *)(void *, HDC, UINT32, UINT32, void **))(*(void ***)gdi)[7])(gdi, NULL, 64, 64, &brt);
        CHECK(hr == S_OK && brt, "CreateBitmapRenderTarget hr=%#lx", (unsigned long)hr);
        if (brt) {
            FLOAT adv = 12.0f;
            DW_GLYPH_RUN run = { face, 20.0f, 1, &glyphs[0], &adv, NULL, FALSE, 0 };
            DwHookParams hp = { g_dhp_vtbl, 1, NULL };

            /* 3a. DrawGlyphRun entry straddling TAIL(8) */
            fill_pat(g_bad - 16, 16, 0x51);
            NO_RAISE(((HRESULT (WINAPI *)(void *, FLOAT, FLOAT, int, const DW_GLYPH_RUN *, void *, COLORREF, RECT *))(*(void ***)brt)[3])(
                brt, 8.0f, 32.0f, 0, &run, &hp, 0x00ffffffu, TAIL(RECT *, 8)), hr);
            CHECK(hr == E_INVALIDARG, "DrawGlyphRun TAIL(8) hr=%#lx", (unsigned long)hr);
            check_pat(g_bad - 16, 16, 0x51, "DrawGlyphRun TAIL(8)");

            /* 3b. DrawGlyphRun post-CallOut page2 flipped RO: blackbox stays zeroed, not half-overwritten with bounds */
            DWORD oldp = 0;
            VirtualProtect(g_dyn2, 4096, PAGE_READWRITE, &oldp);
            RECT *dyn_bb = DYNTAIL(RECT *, 8);
            dyn_bb->left = 0x1111; dyn_bb->top = 0x2222; dyn_bb->right = 0x3333; dyn_bb->bottom = 0x4444;
            hp.flip_ro_page = g_dyn2;
            NO_RAISE(((HRESULT (WINAPI *)(void *, FLOAT, FLOAT, int, const DW_GLYPH_RUN *, void *, COLORREF, RECT *))(*(void ***)brt)[3])(
                brt, 8.0f, 32.0f, 0, &run, &hp, 0x00ffffffu, dyn_bb), hr);
            CHECK(hr == E_INVALIDARG, "DrawGlyphRun post-CallOut straddle hr=%#lx", (unsigned long)hr);
            CHECK(dyn_bb->left == 0 && dyn_bb->top == 0, "DrawGlyphRun post-CallOut clobbered (%ld,%ld)", dyn_bb->left, dyn_bb->top);
            VirtualProtect(g_dyn2, 4096, PAGE_READWRITE, &oldp);

            /* 3c. IDWriteBitmapRenderTarget3: DrawPaintGlyphRun (slot 15) + DrawGlyphRunWithColorSupport (slot 16) */
            void *brt3 = NULL;
            if (((HRESULT (WINAPI *)(void *, REFIID, void **))(*(void ***)brt)[0])(brt, &IID_IDWriteBitmapRenderTarget3_t, &brt3) == S_OK && brt3) {
                fill_pat(g_bad - 16, 16, 0x53);
                NO_RAISE(((HRESULT (WINAPI *)(void *, FLOAT, FLOAT, int, const DW_GLYPH_RUN *, UINT32, COLORREF, UINT32, RECT *))(*(void ***)brt3)[15])(
                    brt3, 8.0f, 32.0f, 0, &run, 0, 0x00ffffffu, 0xFFFFFFFFu, TAIL(RECT *, 8)), hr);
                CHECK(hr == E_INVALIDARG, "DrawPaintGlyphRun TAIL(8) hr=%#lx", (unsigned long)hr);
                check_pat(g_bad - 16, 16, 0x53, "DrawPaintGlyphRun TAIL(8)");

                fill_pat(g_bad - 16, 16, 0x54);
                NO_RAISE(((HRESULT (WINAPI *)(void *, FLOAT, FLOAT, int, const DW_GLYPH_RUN *, void *, COLORREF, UINT32, RECT *))(*(void ***)brt3)[16])(
                    brt3, 8.0f, 32.0f, 0, &run, &hp, 0x00ffffffu, 0xFFFFFFFFu, TAIL(RECT *, 8)), hr);
                CHECK(hr == E_INVALIDARG, "DrawGlyphRunWithColorSupport TAIL(8) hr=%#lx", (unsigned long)hr);
                check_pat(g_bad - 16, 16, 0x54, "DrawGlyphRunWithColorSupport TAIL(8)");

                ((ULONG (WINAPI *)(void *))(*(void ***)brt3)[2])(brt3);
            }

            /* Exact-fit DrawGlyphRun succeeds */
            NO_RAISE(((HRESULT (WINAPI *)(void *, FLOAT, FLOAT, int, const DW_GLYPH_RUN *, void *, COLORREF, RECT *))(*(void ***)brt)[3])(
                brt, 8.0f, 32.0f, 0, &run, &hp, 0x00ffffffu, TAIL(RECT *, sizeof(RECT))), hr);
            CHECK(hr == S_OK, "DrawGlyphRun exact hr=%#lx", (unsigned long)hr);

            /* Review #7: BitmapRenderTarget::GetCurrentTransform(7), GetSize(9), GetBitmapData(13) */
            fill_pat(g_bad - 16, 16, 0x5c);
            NO_RAISE(((HRESULT (WINAPI *)(void *, void *))(*(void ***)brt)[7])(brt, TAIL(void *, 8)), hr);
            CHECK(hr == E_INVALIDARG, "BRT::GetCurrentTransform TAIL(8) hr=%#lx", (unsigned long)hr);
            check_pat(g_bad - 16, 16, 0x5c, "BRT::GetCurrentTransform TAIL(8)");
            NO_RAISE(((HRESULT (WINAPI *)(void *, SIZE *))(*(void ***)brt)[9])(brt, TAIL(SIZE *, 4)), hr);
            CHECK(hr == E_INVALIDARG, "BRT::GetSize TAIL(4) hr=%#lx", (unsigned long)hr);
            check_pat(g_bad - 16, 16, 0x5c, "BRT::GetSize TAIL(4)");
            if (brt3) {
                /* re-QI brt3? No, brt3 already released; QI brt for BitmapRenderTarget3/2 */
                void *brt2 = NULL;
                if (((HRESULT (WINAPI *)(void *, REFIID, void **))(*(void ***)brt)[0])(brt, &IID_IDWriteBitmapRenderTarget3_t, &brt2) == S_OK && brt2) {
                    NO_RAISE(((HRESULT (WINAPI *)(void *, void *))(*(void ***)brt2)[13])(brt2, TAIL(void *, 8)), hr);
                    CHECK(hr == E_INVALIDARG, "BRT2::GetBitmapData TAIL(8) hr=%#lx", (unsigned long)hr);
                    check_pat(g_bad - 16, 16, 0x5c, "BRT2::GetBitmapData TAIL(8)");
                    ((ULONG (WINAPI *)(void *))(*(void ***)brt2)[2])(brt2);
                }
            }

            ((ULONG (WINAPI *)(void *))(*(void ***)brt)[2])(brt);
        }

        /* 3d. FontFace::GetDesignGlyphMetrics (slot 10), GetGlyphIndices (slot 11) */
        fill_pat(g_bad - 32, 32, 0x55);
        NO_RAISE(((HRESULT (WINAPI *)(void *, const UINT16 *, UINT32, DW_GLYPH_METRICS *, BOOL))(*(void ***)face)[10])(
            face, glyphs, 2, TAIL(DW_GLYPH_METRICS *, 16), FALSE), hr);
        CHECK(hr == E_INVALIDARG, "GetDesignGlyphMetrics TAIL(16) hr=%#lx", (unsigned long)hr);
        check_pat(g_bad - 32, 32, 0x55, "GetDesignGlyphMetrics TAIL(16)");

        fill_pat(g_bad - 8, 8, 0x56);
        NO_RAISE(((HRESULT (WINAPI *)(void *, const UINT32 *, UINT32, UINT16 *))(*(void ***)face)[11])(
            face, cps, 4, TAIL(UINT16 *, 4)), hr);
        CHECK(hr == E_INVALIDARG, "GetGlyphIndices TAIL(4) hr=%#lx", (unsigned long)hr);
        check_pat(g_bad - 8, 8, 0x56, "GetGlyphIndices TAIL(4)");

        /* IDWriteFontFace1::GetDesignGlyphAdvances (slot 23), GetGdiCompatibleGlyphAdvances (slot 24) */
        void *ff1 = NULL;
        if (((HRESULT (WINAPI *)(void *, REFIID, void **))(*(void ***)face)[0])(face, &IID_IDWriteFontFace1_t, &ff1) == S_OK && ff1) {
            fill_pat(g_bad - 16, 16, 0x57);
            NO_RAISE(((HRESULT (WINAPI *)(void *, UINT32, const UINT16 *, INT32 *, BOOL))(*(void ***)ff1)[23])(
                ff1, 4, glyphs, TAIL(INT32 *, 8), FALSE), hr);
            CHECK(hr == E_INVALIDARG, "GetDesignGlyphAdvances TAIL(8) hr=%#lx", (unsigned long)hr);
            check_pat(g_bad - 16, 16, 0x57, "GetDesignGlyphAdvances TAIL(8)");

            fill_pat(g_bad - 16, 16, 0x58);
            NO_RAISE(((HRESULT (WINAPI *)(void *, FLOAT, FLOAT, const void *, BOOL, BOOL, UINT32, const UINT16 *, INT32 *))(*(void ***)ff1)[24])(
                ff1, 16.0f, 1.0f, NULL, FALSE, FALSE, 4, glyphs, TAIL(INT32 *, 8)), hr);
            CHECK(hr == E_INVALIDARG, "GetGdiCompatibleGlyphAdvances TAIL(8) hr=%#lx", (unsigned long)hr);
            check_pat(g_bad - 16, 16, 0x58, "GetGdiCompatibleGlyphAdvances TAIL(8)");

            /* Review #7: GetGdiCompatibleMetrics(16 & 19), GetKerningPairAdjustments(25), GetVerticalGlyphVariants(28) */
            fill_pat(g_bad - 16, 16, 0x5d);
            NO_RAISE(((HRESULT (WINAPI *)(void *, FLOAT, FLOAT, const void *, void *))(*(void ***)face)[16])(
                face, 16.0f, 1.0f, NULL, TAIL(void *, 8)), hr);
            CHECK(hr == E_INVALIDARG, "GetGdiCompatibleMetrics0 TAIL(8) hr=%#lx", (unsigned long)hr);
            check_pat(g_bad - 16, 16, 0x5d, "GetGdiCompatibleMetrics0 TAIL(8)");
            NO_RAISE(((HRESULT (WINAPI *)(void *, FLOAT, FLOAT, const void *, void *))(*(void ***)ff1)[19])(
                ff1, 16.0f, 1.0f, NULL, TAIL(void *, 8)), hr);
            CHECK(hr == E_INVALIDARG, "GetGdiCompatibleMetrics1 TAIL(8) hr=%#lx", (unsigned long)hr);
            check_pat(g_bad - 16, 16, 0x5d, "GetGdiCompatibleMetrics1 TAIL(8)");
            NO_RAISE(((HRESULT (WINAPI *)(void *, UINT32, const UINT16 *, INT32 *))(*(void ***)ff1)[25])(
                ff1, 4, glyphs, TAIL(INT32 *, 8)), hr);
            CHECK(hr == E_INVALIDARG, "GetKerningPairAdjustments TAIL(8) hr=%#lx", (unsigned long)hr);
            check_pat(g_bad - 16, 16, 0x5d, "GetKerningPairAdjustments TAIL(8)");
            NO_RAISE(((HRESULT (WINAPI *)(void *, UINT32, const UINT16 *, UINT16 *))(*(void ***)ff1)[28])(
                ff1, 4, glyphs, TAIL(UINT16 *, 4)), hr);
            CHECK(hr == E_INVALIDARG, "GetVerticalGlyphVariants TAIL(4) hr=%#lx", (unsigned long)hr);
            check_pat(g_bad - 16, 16, 0x5d, "GetVerticalGlyphVariants TAIL(4)");
            ((ULONG (WINAPI *)(void *))(*(void ***)ff1)[2])(ff1);
        }

        /* Review #7: IDWriteFontFace4::GetGlyphImageData(51) */
        void *ff4 = NULL;
        if (((HRESULT (WINAPI *)(void *, REFIID, void **))(*(void ***)face)[0])(face, &IID_IDWriteFontFace4_t, &ff4) == S_OK && ff4) {
            void *ctx = (void *)(uintptr_t)0x5678;
            fill_pat(g_bad - 16, 16, 0x5e);
            NO_RAISE(((HRESULT (WINAPI *)(void *, UINT16, UINT32, UINT32, void *, void **))(*(void ***)ff4)[51])(
                ff4, glyphs[0], 16, 1, TAIL(void *, 8), &ctx), hr);
            CHECK(hr == E_INVALIDARG && ctx == (void *)(uintptr_t)0x5678, "GetGlyphImageData TAIL(8) hr=%#lx", (unsigned long)hr);
            check_pat(g_bad - 16, 16, 0x5e, "GetGlyphImageData TAIL(8)");
            ((ULONG (WINAPI *)(void *))(*(void ***)ff4)[2])(ff4);
        }

        /* Review #7: copy_out via LocalizedStrings::GetString(8) */
        if (fam) {
            void *ls = NULL;
            /* IDWriteFontFamily::GetFamilyNames = slot 6 */
            if (((HRESULT (WINAPI *)(void *, void **))(*(void ***)fam)[6])(fam, &ls) == S_OK && ls) {
                fill_pat(g_bad - 8, 8, 0x5f);
                NO_RAISE(((HRESULT (WINAPI *)(void *, UINT32, WCHAR *, UINT32))(*(void ***)ls)[8])(
                    ls, 0, TAIL(WCHAR *, 4), 64), hr);
                CHECK(hr == E_INVALIDARG, "LocalizedStrings::GetString TAIL(4) hr=%#lx", (unsigned long)hr);
                check_pat(g_bad - 8, 8, 0x5f, "LocalizedStrings::GetString TAIL(4)");
                ((ULONG (WINAPI *)(void *))(*(void ***)ls)[2])(ls);
            }
        }

        /* 3e. GlyphRunAnalysis::GetAlphaTextureBounds (slot 3) & CreateAlphaTexture (slot 4) */
        void *ga = NULL;
        FLOAT adv = 12.0f;
        DW_GLYPH_RUN run = { face, 20.0f, 1, &glyphs[0], &adv, NULL, FALSE, 0 };
        /* CreateGlyphRunAnalysis = slot 23 */
        hr = ((HRESULT (WINAPI *)(void *, const DW_GLYPH_RUN *, FLOAT, const void *, int, int, FLOAT, FLOAT, void **))fvt[23])(
            fac, &run, 1.0f, NULL, 4, 0, 0.0f, 0.0f, &ga);
        if (hr == S_OK && ga) {
            fill_pat(g_bad - 16, 16, 0x59);
            NO_RAISE(((HRESULT (WINAPI *)(void *, int, RECT *))(*(void ***)ga)[3])(
                ga, 0, TAIL(RECT *, 8)), hr);
            CHECK(hr == E_INVALIDARG, "GetAlphaTextureBounds TAIL(8) hr=%#lx", (unsigned long)hr);
            check_pat(g_bad - 16, 16, 0x59, "GetAlphaTextureBounds TAIL(8)");
            RECT r = { 0, 0, 8, 8 };
            NO_RAISE(((HRESULT (WINAPI *)(void *, int, const RECT *, BYTE *, UINT32))(*(void ***)ga)[4])(
                ga, 0 /* ALIASED_1x1 */, &r, TAIL(BYTE *, 16), 64), hr);
            CHECK(hr == E_INVALIDARG, "CreateAlphaTexture TAIL(16) hr=%#lx", (unsigned long)hr);
            check_pat(g_bad - 16, 16, 0x59, "CreateAlphaTexture TAIL(16)");
            ((ULONG (WINAPI *)(void *))(*(void ***)ga)[2])(ga);
        }

        /* Review #4: IDWriteGdiInterop1::GetFontSignature post-TryGetFontTable page flip + ReleaseFontTable */
        void *gdi1 = NULL;
        if (((HRESULT (WINAPI *)(void *, REFIID, void **))(*(void ***)gdi)[0])(gdi, &IID_IDWriteGdiInterop1_t, &gdi1) == S_OK && gdi1) {
            for (int k = 0; k < 18; k++) g_fsf_vtbl[k] = (void *)fsf_stub;
            g_fsf_vtbl[0] = (void *)fsf_qi; g_fsf_vtbl[1] = (void *)fsf_ar; g_fsf_vtbl[2] = (void *)fsf_rl;
            g_fsf_vtbl[12] = (void *)fsf_try_tbl; g_fsf_vtbl[13] = (void *)fsf_rel_tbl;
            FlipSigFace fsf = { g_fsf_vtbl, 1, g_dyn2, { 0 }, 0 };
            fsf.os2[1] = 1; /* version 1 */
            fsf.os2[42] = 0xAA; fsf.os2[43] = 0xBB; fsf.os2[44] = 0xCC; fsf.os2[45] = 0xDD;
            DWORD oldp = 0;
            VirtualProtect(g_dyn2, 4096, PAGE_READWRITE, &oldp);
            FONTSIGNATURE *dsig = DYNTAIL(FONTSIGNATURE *, 8);
            memset(dsig, 0x77, sizeof(*dsig));
            NO_RAISE(((HRESULT (WINAPI *)(void *, void *, FONTSIGNATURE *))(*(void ***)gdi1)[9])(gdi1, &fsf, dsig), hr);
            CHECK(hr == E_INVALIDARG, "GetFontSignature post-cb flip hr=%#lx", (unsigned long)hr);
            CHECK(fsf.released == 1, "GetFontSignature skipped ReleaseFontTable: %d", fsf.released);
            CHECK(dsig->fsUsb[0] == 0 && dsig->fsUsb[1] == 0, "GetFontSignature post-cb clobbered fsUsb=%lx/%lx",
                  (unsigned long)dsig->fsUsb[0], (unsigned long)dsig->fsUsb[1]);
            VirtualProtect(g_dyn2, 4096, PAGE_READWRITE, &oldp);
            ((ULONG (WINAPI *)(void *))(*(void ***)gdi1)[2])(gdi1);
        }

        /* Review #5: FontFace::GetFiles post-AddRef page flip + zero refcount leak */
        UINT32 nf = 0;
        if (((HRESULT (WINAPI *)(void *, UINT32 *, void **))(*(void ***)face)[4])(face, &nf, NULL) == S_OK && nf == 1) {
            void *real_ff = NULL;
            if (((HRESULT (WINAPI *)(void *, UINT32 *, void **))(*(void ***)face)[4])(face, &nf, &real_ff) == S_OK && real_ff) {
                FlipFontFile proxy = { g_fff_vtbl, 1, real_ff, NULL, 0 };
                void *ff_arr[1] = { &proxy };
                int ftype = ((int (WINAPI *)(void *))(*(void ***)face)[3])(face);
                UINT32 fidx = ((UINT32 (WINAPI *)(void *))(*(void ***)face)[5])(face);
                void *cface = NULL;
                /* IDWriteFactory::CreateFontFace = slot 9 */
                hr = ((HRESULT (WINAPI *)(void *, int, UINT32, void *const *, UINT32, int, void **))fvt[9])(
                    fac, ftype, 1, ff_arr, fidx, 0, &cface);
                CHECK(hr == S_OK && cface != NULL, "CreateFontFace(proxy) hr=%#lx", (unsigned long)hr);
                if (cface) {
                    LONG base_refs = proxy.refs;
                    DWORD oldp = 0;
                    VirtualProtect(g_dyn2, 4096, PAGE_READWRITE, &oldp);
                    size_t half = sizeof(void *) / 2;
                    void **dout = DYNTAIL(void **, half);
                    UINT32 cnt = 1;
                    proxy.flip_ro_page = g_dyn2;
                    proxy.arm_flip = 1;
                    NO_RAISE(((HRESULT (WINAPI *)(void *, UINT32 *, void **))(*(void ***)cface)[4])(cface, &cnt, dout), hr);
                    CHECK(hr == E_INVALIDARG, "FontFace::GetFiles post-AddRef flip hr=%#lx", (unsigned long)hr);
                    CHECK(proxy.refs == base_refs, "FontFace::GetFiles leaked ref: got %ld want %ld", proxy.refs, base_refs);
                    /* Zeroed on entry before AddRef, and NOT half-overwritten with proxy ptr after flip */
                    for (size_t bi = 0; bi < half; bi++)
                        CHECK(((const BYTE *)dout)[bi] == 0, "FontFace::GetFiles post-AddRef clobbered byte %zu", bi);
                    VirtualProtect(g_dyn2, 4096, PAGE_READWRITE, &oldp);
                    ((ULONG (WINAPI *)(void *))(*(void ***)cface)[2])(cface);
                }
                ((ULONG (WINAPI *)(void *))(*(void ***)real_ff)[2])(real_ff);
            }
        }

        /* 3f. GdiInterop::ConvertFontToLOGFONT (slot 4) & ConvertFontFaceToLOGFONT (slot 5) */
        BOOL sys = 0x1234;
        fill_pat(g_bad - 32, 32, 0x5a);
        NO_RAISE(((HRESULT (WINAPI *)(void *, void *, LOGFONTW *, BOOL *))(*(void ***)gdi)[4])(
            gdi, fnt, TAIL(LOGFONTW *, 16), &sys), hr);
        CHECK(hr == E_INVALIDARG, "ConvertFontToLOGFONT TAIL(16) hr=%#lx", (unsigned long)hr);
        CHECK(sys == 0x1234, "ConvertFontToLOGFONT clobbered *sys");
        check_pat(g_bad - 32, 32, 0x5a, "ConvertFontToLOGFONT TAIL(16)");

        fill_pat(g_bad - 32, 32, 0x5b);
        NO_RAISE(((HRESULT (WINAPI *)(void *, void *, LOGFONTW *))(*(void ***)gdi)[5])(
            gdi, face, TAIL(LOGFONTW *, 16)), hr);
        CHECK(hr == E_INVALIDARG, "ConvertFontFaceToLOGFONT TAIL(16) hr=%#lx", (unsigned long)hr);
        check_pat(g_bad - 32, 32, 0x5b, "ConvertFontFaceToLOGFONT TAIL(16)");
    }

    if (face) ((ULONG (WINAPI *)(void *))(*(void ***)face)[2])(face);
    if (fnt)  ((ULONG (WINAPI *)(void *))(*(void ***)fnt)[2])(fnt);
    if (fam)  ((ULONG (WINAPI *)(void *))(*(void ***)fam)[2])(fam);
    if (sc)   ((ULONG (WINAPI *)(void *))(*(void ***)sc)[2])(sc);
    if (gdi)  ((ULONG (WINAPI *)(void *))(*(void ***)gdi)[2])(gdi);
    ((ULONG (WINAPI *)(void *))fvt[2])(fac);
}

/* =========================================================================
 * 4. Menu (menu.cpp: GetMenuStringW/A, GetMenuItemInfoW/A, GetMenuInfo, GetMenuItemRect, GetMenuBarInfo)
 * ========================================================================= */
static HMENU g_cb_menu;
static volatile int g_flip_on_measure;
static volatile int g_flip_on_gethmenu;

static LRESULT CALLBACK menu_cb_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_MEASUREITEM && g_flip_on_measure) {
        g_flip_on_measure = 0;
        DWORD oldp = 0;
        VirtualProtect(g_dyn2, 4096, PAGE_READONLY, &oldp);
        MEASUREITEMSTRUCT *mis = (MEASUREITEMSTRUCT *)lp;
        mis->itemWidth = 40;
        mis->itemHeight = 20;
        return TRUE;
    }
    if (msg == 0x01E1 /* MN_GETHMENU */) {
        if (g_flip_on_gethmenu) {
            g_flip_on_gethmenu = 0;
            DWORD oldp = 0;
            VirtualProtect(g_dyn2, 4096, PAGE_READONLY, &oldp);
        }
        return (LRESULT)g_cb_menu;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_menu(void)
{
    HMENU hm = CreateMenu();
    CHECK(hm != NULL, "CreateMenu");
    CHECK(AppendMenuW(hm, MF_STRING, 101, L"ABCDEFGH"), "AppendMenuW");

    /* 4a. GetMenuStringW / GetMenuStringA straddling TAIL */
    int r = -1;
    fill_pat(g_bad - 16, 16, 0x61);
    SetLastError(0);
    NO_RAISE(GetMenuStringW(hm, 101, TAIL(WCHAR *, 8), 16, MF_BYCOMMAND), r);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "GetMenuStringW TAIL(8) r=%d", r);
    check_pat(g_bad - 16, 16, 0x61, "GetMenuStringW TAIL(8)");

    NO_RAISE(GetMenuStringW(hm, 101, TAIL(WCHAR *, 18), 16, MF_BYCOMMAND), r);
    CHECK(r == 8 && !wcscmp(TAIL(WCHAR *, 18), L"ABCDEFGH"), "GetMenuStringW exact r=%d", r);

    fill_pat(g_bad - 16, 16, 0x62);
    SetLastError(0);
    NO_RAISE(GetMenuStringA(hm, 101, TAIL(char *, 4), 16, MF_BYCOMMAND), r);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "GetMenuStringA TAIL(4) r=%d", r);
    check_pat(g_bad - 16, 16, 0x62, "GetMenuStringA TAIL(4)");

    NO_RAISE(GetMenuStringA(hm, 101, TAIL(char *, 9), 16, MF_BYCOMMAND), r);
    CHECK(r == 8 && !strcmp(TAIL(char *, 9), "ABCDEFGH"), "GetMenuStringA exact r=%d", r);

    /* 4b. GetMenuItemInfoW / A: straddling dwTypeData */
    BOOL ok = TRUE;
    MENUITEMINFOW miiw = { 0 };
    miiw.cbSize = sizeof(miiw);
    miiw.fMask = MIIM_STRING;
    miiw.dwTypeData = TAIL(WCHAR *, 8);
    miiw.cch = 16;
    fill_pat(g_bad - 16, 16, 0x63);
    SetLastError(0);
    NO_RAISE(GetMenuItemInfoW(hm, 101, FALSE, &miiw), ok);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetMenuItemInfoW dwTypeData TAIL(8) ok=%d", ok);
    check_pat(g_bad - 16, 16, 0x63, "GetMenuItemInfoW dwTypeData TAIL(8)");

    MENUITEMINFOA miia = { 0 };
    miia.cbSize = sizeof(miia);
    miia.fMask = MIIM_STRING;
    miia.dwTypeData = TAIL(char *, 4);
    miia.cch = 16;
    fill_pat(g_bad - 16, 16, 0x64);
    SetLastError(0);
    NO_RAISE(GetMenuItemInfoA(hm, 101, FALSE, &miia), ok);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetMenuItemInfoA dwTypeData TAIL(4) ok=%d", ok);
    check_pat(g_bad - 16, 16, 0x64, "GetMenuItemInfoA dwTypeData TAIL(4)");

    /* 4c. GetMenuItemInfoW: struct straddling RW -> RO must clobber NEITHER mi NOR dwTypeData */
    DWORD oldp = 0;
    VirtualProtect(g_ro, 4096, PAGE_READWRITE, &oldp);
    MENUITEMINFOW *ro_mii = ROTAIL(MENUITEMINFOW *, 16);
    memset(ro_mii, 0, sizeof(*ro_mii));
    ro_mii->cbSize = sizeof(*ro_mii);
    ro_mii->fMask = MIIM_STRING | MIIM_STATE | MIIM_ID;
    WCHAR td_buf[16];
    fill_pat((BYTE *)td_buf, sizeof td_buf, 0x65);
    ro_mii->dwTypeData = td_buf;
    ro_mii->cch = 16;
    ro_mii->fState = 0x55aa55aau;
    VirtualProtect(g_ro, 4096, PAGE_READONLY, &oldp);
    SetLastError(0);
    NO_RAISE(GetMenuItemInfoW(hm, 101, FALSE, ro_mii), ok);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetMenuItemInfoW RW->RO ok=%d", ok);
    CHECK(ro_mii->fState == 0x55aa55aau, "GetMenuItemInfoW RW->RO clobbered fState=%#x", ro_mii->fState);
    check_pat((BYTE *)td_buf, sizeof td_buf, 0x65, "GetMenuItemInfoW RW->RO clobbered dwTypeData");

    /* 4d. GetMenuInfo: struct straddling RW -> RO */
    VirtualProtect(g_ro, 4096, PAGE_READWRITE, &oldp);
    MENUINFO *ro_mi = ROTAIL(MENUINFO *, 12);
    memset(ro_mi, 0, sizeof(*ro_mi));
    ro_mi->cbSize = sizeof(*ro_mi);
    ro_mi->fMask = MIM_STYLE | MIM_MAXHEIGHT | MIM_MENUDATA;
    ro_mi->dwStyle = 0x12345678u;
    VirtualProtect(g_ro, 4096, PAGE_READONLY, &oldp);
    SetLastError(0);
    NO_RAISE(GetMenuInfo(hm, ro_mi), ok);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetMenuInfo RW->RO ok=%d", ok);
    CHECK(ro_mi->dwStyle == 0x12345678u, "GetMenuInfo RW->RO clobbered dwStyle=%#lx", (unsigned long)ro_mi->dwStyle);

    /* 4e. GetMenuItemRect & GetMenuBarInfo: post-callback RW->RO flip on straddling struct */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = menu_cb_proc;
    wc.lpszClassName = L"SibPartialP2MenuCls";
    RegisterClassW(&wc);
    HMENU hbar = CreateMenu();
    AppendMenuW(hbar, MF_OWNERDRAW, 201, NULL);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"m", WS_OVERLAPPEDWINDOW, 10, 10, 200, 120, NULL, hbar, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW for menu callbacks");
    if (hwnd) {
        g_cb_menu = hbar;
        VirtualProtect(g_dyn2, 4096, PAGE_READWRITE, &oldp);
        RECT *dr = DYNTAIL(RECT *, 8);
        fill_pat((BYTE *)dr, sizeof(*dr), 0x67);
        g_flip_on_measure = 1;
        SetLastError(0);
        NO_RAISE(GetMenuItemRect(hwnd, hbar, 0, dr), ok);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetMenuItemRect post-cb flip ok=%d", ok);
        check_pat((BYTE *)dr, 8, 0x67, "GetMenuItemRect post-cb flip clobbered prefix");
        VirtualProtect(g_dyn2, 4096, PAGE_READWRITE, &oldp);

        MENUBARINFO *dmbi = DYNTAIL(MENUBARINFO *, 12);
        fill_pat((BYTE *)dmbi, sizeof(*dmbi), 0x69);
        dmbi->cbSize = sizeof(*dmbi);
        g_flip_on_gethmenu = 1;
        SetLastError(0);
        NO_RAISE(GetMenuBarInfo(hwnd, OBJID_CLIENT, 0, dmbi), ok);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetMenuBarInfo post-cb flip ok=%d", ok);
        CHECK(dmbi->cbSize == sizeof(*dmbi), "GetMenuBarInfo post-cb clobbered cbSize");
        check_pat((BYTE *)dmbi + 4, 8, (BYTE)(0x69 + 4 * 19u), "GetMenuBarInfo post-cb flip clobbered prefix");
        VirtualProtect(g_dyn2, 4096, PAGE_READWRITE, &oldp);

        DestroyWindow(hwnd);
    } else {
        DestroyMenu(hbar);
    }
    DestroyMenu(hm);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    DWORD oldp = 0;

    g_na_pages = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_ro_pages = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_dyn_pages = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(g_na_pages && g_ro_pages && g_dyn_pages, "VirtualAlloc pages");
    if (!g_na_pages || !g_ro_pages || !g_dyn_pages) return 1;

    g_bad = g_na_pages + 0x1000;
    g_ro = g_ro_pages + 0x1000;
    g_dyn2 = g_dyn_pages + 0x1000;
    CHECK(VirtualProtect(g_bad, 0x1000, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");
    CHECK(VirtualProtect(g_ro, 0x1000, PAGE_READONLY, &oldp), "VirtualProtect READONLY");
    AddVectoredExceptionHandler(1, veh);

    test_gdiplus();
    test_usp10();
    test_dwrite();
    test_menu();

    VirtualFree(g_na_pages, 0, MEM_RELEASE);
    VirtualFree(g_ro_pages, 0, MEM_RELEASE);
    VirtualFree(g_dyn_pages, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_SIB_PARTIAL_P2_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_SIB_PARTIAL_P2_1440 OK\n");
    return 0;
}
