/*
 * Sweep-122 Wave D Win11 26100 parity regression test:
 *   - S122-OPEN-10 (src/gdiplus.cpp): GdipBitmapLockBits/UnlockBits Win32Error (7) vs WrongState (8)
 *       and ImageLockModeUserInputBuf allowing nonzero |Stride| < row_bytes with full span probing
 *   - S122-OPEN-23 (src/gdiplus_draw.cpp): GdipCreatePen1/2 clamping negative width (< 0) to 1.0f
 *   - S122-OPEN-24 (src/gdiplus_path.cpp): GdipGetPathWorldBounds(I) conservative base margin = w
 *   - S122-OPEN-25 (src/gdiplus_draw.cpp): GdipMeasureString empty-string {0,0,0,0} origin & n < -1 -> OutOfMemory
 *   - S122-OPEN-26 (src/wic.cpp): uninitialized IWICBitmapClipper & IWICBitmapFlipRotator -> WINCODEC_ERR_NOTINITIALIZED
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <wincodec.h>
#include <math.h>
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

typedef int GpStatus;
typedef float REAL;
typedef DWORD ARGB;
typedef INT PixelFormat;
typedef struct { INT X, Y, Width, Height; } GpRect;
typedef struct { REAL X, Y, Width, Height; } GpRectF;
typedef struct { UINT Width, Height; INT Stride; INT PixelFormat; void *Scan0; UINT_PTR Reserved; } GpBitmapData;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput;

enum {
    GP_Ok = 0, GP_InvalidParameter = 2, GP_OutOfMemory = 3, GP_Win32Error = 7, GP_WrongState = 8,
    GP_UnitWorld = 0, GP_UnitDisplay = 1, GP_UnitPixel = 2,
    GP_PF_32bppARGB = 0x26200A,
    GP_LockRead = 1, GP_LockWrite = 2, GP_LockUserInputBuf = 4,
    GP_LineCapSquareAnchor = 0x12,
    GP_SF_DirectionVertical = 0x2
};

static HMODULE g_gp;
#define GP_SYM(ret, name, args) static ret (WINAPI *p_##name) args
GP_SYM(GpStatus, GdiplusStartup, (ULONG_PTR *, const GdiplusStartupInput *, void *));
GP_SYM(void, GdiplusShutdown, (ULONG_PTR));
GP_SYM(GpStatus, GdipCreateBitmapFromScan0, (INT, INT, INT, PixelFormat, BYTE *, void **));
GP_SYM(GpStatus, GdipDisposeImage, (void *));
GP_SYM(GpStatus, GdipBitmapSetPixel, (void *, INT, INT, ARGB));
GP_SYM(GpStatus, GdipBitmapGetPixel, (void *, INT, INT, ARGB *));
GP_SYM(GpStatus, GdipBitmapLockBits, (void *, const GpRect *, UINT, PixelFormat, GpBitmapData *));
GP_SYM(GpStatus, GdipBitmapUnlockBits, (void *, GpBitmapData *));
GP_SYM(GpStatus, GdipGetImageGraphicsContext, (void *, void **));
GP_SYM(GpStatus, GdipDeleteGraphics, (void *));
GP_SYM(GpStatus, GdipCreateSolidFill, (ARGB, void **));
GP_SYM(GpStatus, GdipDeleteBrush, (void *));
GP_SYM(GpStatus, GdipCreatePen1, (ARGB, REAL, INT, void **));
GP_SYM(GpStatus, GdipCreatePen2, (void *, REAL, INT, void **));
GP_SYM(GpStatus, GdipDeletePen, (void *));
GP_SYM(GpStatus, GdipGetPenWidth, (void *, REAL *));
GP_SYM(GpStatus, GdipGetPenColor, (void *, ARGB *));
GP_SYM(GpStatus, GdipSetPenEndCap, (void *, INT));
GP_SYM(GpStatus, GdipCreatePath, (INT, void **));
GP_SYM(GpStatus, GdipDeletePath, (void *));
GP_SYM(GpStatus, GdipAddPathLine, (void *, REAL, REAL, REAL, REAL));
GP_SYM(GpStatus, GdipGetPathWorldBounds, (void *, GpRectF *, const void *, const void *));
GP_SYM(GpStatus, GdipGetPathWorldBoundsI, (void *, GpRect *, const void *, const void *));
GP_SYM(GpStatus, GdipGetGenericFontFamilySansSerif, (void **));
GP_SYM(GpStatus, GdipDeleteFontFamily, (void *));
GP_SYM(GpStatus, GdipCreateFont, (const void *, REAL, INT, INT, void **));
GP_SYM(GpStatus, GdipDeleteFont, (void *));
GP_SYM(GpStatus, GdipCreateStringFormat, (INT, LANGID, void **));
GP_SYM(GpStatus, GdipDeleteStringFormat, (void *));
GP_SYM(GpStatus, GdipMeasureString, (void *, const WCHAR *, INT, const void *, const GpRectF *, const void *, GpRectF *, INT *, INT *));

static int load_gdip(void)
{
    g_gp = LoadLibraryA("gdiplus.dll");
    if (!g_gp) return 0;
#define LOAD(n) if (!(p_##n = (void *)GetProcAddress(g_gp, #n))) return 0
    LOAD(GdiplusStartup); LOAD(GdiplusShutdown);
    LOAD(GdipCreateBitmapFromScan0); LOAD(GdipDisposeImage);
    LOAD(GdipBitmapSetPixel); LOAD(GdipBitmapGetPixel);
    LOAD(GdipBitmapLockBits); LOAD(GdipBitmapUnlockBits);
    LOAD(GdipGetImageGraphicsContext); LOAD(GdipDeleteGraphics);
    LOAD(GdipCreateSolidFill); LOAD(GdipDeleteBrush);
    LOAD(GdipCreatePen1); LOAD(GdipCreatePen2); LOAD(GdipDeletePen);
    LOAD(GdipGetPenWidth); LOAD(GdipGetPenColor); LOAD(GdipSetPenEndCap);
    LOAD(GdipCreatePath); LOAD(GdipDeletePath); LOAD(GdipAddPathLine);
    LOAD(GdipGetPathWorldBounds); LOAD(GdipGetPathWorldBoundsI);
    LOAD(GdipGetGenericFontFamilySansSerif); LOAD(GdipDeleteFontFamily);
    LOAD(GdipCreateFont); LOAD(GdipDeleteFont);
    LOAD(GdipCreateStringFormat); LOAD(GdipDeleteStringFormat);
    LOAD(GdipMeasureString);
#undef LOAD
    return 1;
}

static void test_s122_open_10_lockbits(void)
{
    void *b = NULL;
    GpRect r_all = { 0, 0, 4, 4 };
    GpBitmapData bd, bd2;
    BYTE ubuf[64];

    CHECK(p_GdipCreateBitmapFromScan0(4, 4, 0, GP_PF_32bppARGB, NULL, &b) == GP_Ok && b, "create bitmap");
    if (!b) return;
    p_GdipBitmapSetPixel(b, 0, 0, 0xFF102030u);

    /* UnlockBits when unlocked -> Win32Error (7) */
    memset(&bd, 0, sizeof(bd));
    GpStatus st = p_GdipBitmapUnlockBits(b, &bd);
    CHECK(st == GP_Win32Error, "unlocked UnlockBits=%d want %d", st, GP_Win32Error);

    /* Double Read-only LockBits -> Win32Error (7), UnlockBits -> Ok, second UnlockBits -> Win32Error (7) */
    st = p_GdipBitmapLockBits(b, &r_all, GP_LockRead, GP_PF_32bppARGB, &bd);
    CHECK(st == GP_Ok, "first Read LockBits=%d", st);
    st = p_GdipBitmapLockBits(b, &r_all, GP_LockRead, GP_PF_32bppARGB, &bd2);
    CHECK(st == GP_Win32Error, "second Read LockBits=%d want %d", st, GP_Win32Error);
    st = p_GdipBitmapUnlockBits(b, &bd);
    CHECK(st == GP_Ok, "UnlockBits=%d", st);
    st = p_GdipBitmapUnlockBits(b, &bd);
    CHECK(st == GP_Win32Error, "double UnlockBits=%d want %d", st, GP_Win32Error);

    /* Write lock followed by Read lock -> WrongState (8) (Win11 26100 own-tests gdiplus.c:447) */
    st = p_GdipBitmapLockBits(b, &r_all, GP_LockRead | GP_LockWrite, GP_PF_32bppARGB, &bd);
    CHECK(st == GP_Ok, "Read|Write LockBits=%d", st);
    st = p_GdipBitmapLockBits(b, &r_all, GP_LockRead, GP_PF_32bppARGB, &bd2);
    CHECK(st == GP_WrongState, "Read after Read|Write LockBits=%d want %d", st, GP_WrongState);
    CHECK(p_GdipBitmapUnlockBits(b, &bd) == GP_Ok, "unlock Read|Write");

    /* UserInputBuf with |Stride| < row_bytes (4 < 16) in accessible buffer -> Ok */
    memset(ubuf, 0, sizeof(ubuf));
    memset(&bd, 0, sizeof(bd));
    bd.Scan0 = ubuf;
    bd.Stride = 4;
    st = p_GdipBitmapLockBits(b, &r_all, GP_LockRead | GP_LockUserInputBuf, GP_PF_32bppARGB, &bd);
    CHECK(st == GP_Ok, "UserInputBuf stride=4 st=%d want Ok", st);
    if (st == GP_Ok) {
        CHECK(bd.Stride == 4 && bd.Scan0 == ubuf, "UserInputBuf kept stride/Scan0");
        CHECK(p_GdipBitmapUnlockBits(b, &bd) == GP_Ok, "unlock UserInputBuf stride=4");
    }

    /* Negative small stride (-4) with accessible span [ubuf, ubuf+28) -> Ok */
    memset(ubuf, 0, sizeof(ubuf));
    memset(&bd, 0, sizeof(bd));
    bd.Scan0 = ubuf + 12; /* (height-1)*4 = 12 bytes below Scan0; row0 writes [12..28) */
    bd.Stride = -4;
    st = p_GdipBitmapLockBits(b, &r_all, GP_LockRead | GP_LockUserInputBuf, GP_PF_32bppARGB, &bd);
    CHECK(st == GP_Ok, "UserInputBuf stride=-4 st=%d want Ok", st);
    if (st == GP_Ok) CHECK(p_GdipBitmapUnlockBits(b, &bd) == GP_Ok, "unlock UserInputBuf stride=-4");

    /* Stride == 0 and Scan0 == NULL still InvalidParameter */
    memset(&bd, 0, sizeof(bd)); bd.Scan0 = ubuf; bd.Stride = 0;
    CHECK(p_GdipBitmapLockBits(b, &r_all, GP_LockRead | GP_LockUserInputBuf, GP_PF_32bppARGB, &bd) == GP_InvalidParameter,
          "UserInputBuf stride=0 rejected");
    memset(&bd, 0, sizeof(bd)); bd.Scan0 = NULL; bd.Stride = 4;
    CHECK(p_GdipBitmapLockBits(b, &r_all, GP_LockRead | GP_LockUserInputBuf, GP_PF_32bppARGB, &bd) == GP_InvalidParameter,
          "UserInputBuf NULL Scan0 rejected");

    /* Span crossing into PAGE_NOACCESS guard page still rejected cleanly (preserve H15K-6 probe) */
    BYTE *reg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE, PAGE_NOACCESS);
    if (reg) {
        VirtualAlloc(reg, 0x1000, MEM_COMMIT, PAGE_READWRITE);
        memset(&bd, 0, sizeof(bd));
        /* span = (4-1)*4 + 16 = 28 bytes; start 20 bytes before NOACCESS page */
        bd.Scan0 = reg + 0x1000 - 20;
        bd.Stride = 4;
        st = p_GdipBitmapLockBits(b, &r_all, GP_LockRead | GP_LockUserInputBuf, GP_PF_32bppARGB, &bd);
        CHECK(st == GP_InvalidParameter, "UserInputBuf stride=4 straddling NA st=%d", st);
        /* Just fits (28 bytes before NA page) -> Ok */
        memset(&bd, 0, sizeof(bd));
        bd.Scan0 = reg + 0x1000 - 28;
        bd.Stride = 4;
        st = p_GdipBitmapLockBits(b, &r_all, GP_LockRead | GP_LockUserInputBuf, GP_PF_32bppARGB, &bd);
        CHECK(st == GP_Ok, "UserInputBuf stride=4 exact fit st=%d", st);
        if (st == GP_Ok) CHECK(p_GdipBitmapUnlockBits(b, &bd) == GP_Ok, "unlock exact fit");
        VirtualFree(reg, 0, MEM_RELEASE);
    }

    p_GdipDisposeImage(b);
}

static void test_s122_open_23_pen_neg_width(void)
{
    void *p = NULL, *br = NULL;
    REAL w = -99.0f;
    ARGB c = 0;

    CHECK(p_GdipCreatePen1(0xFF123456u, -3.0f, GP_UnitWorld, &p) == GP_Ok && p, "CreatePen1 neg");
    if (p) {
        CHECK(p_GdipGetPenWidth(p, &w) == GP_Ok && fabsf(w - 1.0f) < 1e-6f, "CreatePen1(-3) width=%f want 1.0", w);
        CHECK(p_GdipGetPenColor(p, &c) == GP_Ok && c == 0xFF123456u, "CreatePen1 color=%08lx", (unsigned long)c);
        p_GdipDeletePen(p);
    }

    p = NULL; w = -99.0f;
    CHECK(p_GdipCreatePen1(0xFF123456u, 0.0f, GP_UnitWorld, &p) == GP_Ok && p, "CreatePen1 zero");
    if (p) {
        CHECK(p_GdipGetPenWidth(p, &w) == GP_Ok && w == 0.0f, "CreatePen1(0) width=%f want 0.0", w);
        p_GdipDeletePen(p);
    }

    CHECK(p_GdipCreateSolidFill(0x11223344u, &br) == GP_Ok && br, "CreateSolidFill");
    if (br) {
        p = NULL; w = -99.0f;
        CHECK(p_GdipCreatePen2(br, -7.5f, GP_UnitPixel, &p) == GP_Ok && p, "CreatePen2 neg");
        if (p) {
            CHECK(p_GdipGetPenWidth(p, &w) == GP_Ok && fabsf(w - 1.0f) < 1e-6f, "CreatePen2(-7.5) width=%f want 1.0", w);
            p_GdipDeletePen(p);
        }
        p = NULL; w = -99.0f;
        CHECK(p_GdipCreatePen2(br, 2.5f, GP_UnitPixel, &p) == GP_Ok && p, "CreatePen2 pos");
        if (p) {
            CHECK(p_GdipGetPenWidth(p, &w) == GP_Ok && fabsf(w - 2.5f) < 1e-6f, "CreatePen2(2.5) width=%f", w);
            p_GdipDeletePen(p);
        }
        p_GdipDeleteBrush(br);
    }
    p = NULL;
    CHECK(p_GdipCreatePen1(0xFF000000u, -1.0f, GP_UnitDisplay, &p) == GP_InvalidParameter, "CreatePen1 UnitDisplay rejected");
}

static void test_s122_open_24_path_worldbounds(void)
{
    void *path = NULL, *pen = NULL;
    GpRectF rf = { 0 };
    GpRect ri = { 0 };

    CHECK(p_GdipCreatePath(0, &path) == GP_Ok && path, "CreatePath");
    if (!path) return;
    p_GdipAddPathLine(path, 10.0f, 20.0f, 50.0f, 20.0f);

    /* Without pen: (10, 20, 40, 0) */
    CHECK(p_GdipGetPathWorldBounds(path, &rf, NULL, NULL) == GP_Ok, "WorldBounds no pen");
    CHECK(fabsf(rf.X - 10.0f) < 0.01f && fabsf(rf.Y - 20.0f) < 0.01f &&
          fabsf(rf.Width - 40.0f) < 0.01f && fabsf(rf.Height) < 0.01f,
          "WorldBounds no pen=(%.2f,%.2f,%.2f,%.2f)", rf.X, rf.Y, rf.Width, rf.Height);

    /* With w=10 pen: conservative full-width margin w=10 -> (0, 10, 60, 20) */
    CHECK(p_GdipCreatePen1(0xFF000000u, 10.0f, GP_UnitWorld, &pen) == GP_Ok && pen, "CreatePen1 w=10");
    if (pen) {
        CHECK(p_GdipGetPathWorldBounds(path, &rf, NULL, pen) == GP_Ok, "WorldBounds w=10");
        CHECK(fabsf(rf.X - 0.0f) < 0.01f && fabsf(rf.Y - 10.0f) < 0.01f &&
              fabsf(rf.Width - 60.0f) < 0.01f && fabsf(rf.Height - 20.0f) < 0.01f,
              "WorldBounds w=10=(%.2f,%.2f,%.2f,%.2f) want (0,10,60,20)", rf.X, rf.Y, rf.Width, rf.Height);

        CHECK(p_GdipGetPathWorldBoundsI(path, &ri, NULL, pen) == GP_Ok, "WorldBoundsI w=10");
        CHECK(ri.X == 0 && ri.Y == 10 && ri.Width == 60 && ri.Height == 20,
              "WorldBoundsI=(%d,%d,%d,%d)", ri.X, ri.Y, ri.Width, ri.Height);

        /* Anchor cap still uses max(w, 2*w + 4) = 24 -> (-14, -4, 88, 48) */
        p_GdipSetPenEndCap(pen, GP_LineCapSquareAnchor);
        CHECK(p_GdipGetPathWorldBounds(path, &rf, NULL, pen) == GP_Ok, "WorldBounds anchor");
        CHECK(fabsf(rf.X - (-14.0f)) < 0.01f && fabsf(rf.Y - (-4.0f)) < 0.01f &&
              fabsf(rf.Width - 88.0f) < 0.01f && fabsf(rf.Height - 48.0f) < 0.01f,
              "WorldBounds anchor=(%.2f,%.2f,%.2f,%.2f)", rf.X, rf.Y, rf.Width, rf.Height);
        p_GdipDeletePen(pen);
    }

    /* Preserve SIB-PARTIAL-WRITE: RW->NA straddling out rect rejected cleanly */
    BYTE *reg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE, PAGE_NOACCESS);
    if (reg) {
        VirtualAlloc(reg, 0x1000, MEM_COMMIT, PAGE_READWRITE);
        memset(reg + 0x1000 - 8, 0x5A, 8);
        CHECK(p_GdipGetPathWorldBounds(path, (GpRectF *)(reg + 0x1000 - 8), NULL, NULL) == GP_InvalidParameter,
              "WorldBounds straddle NA rejected");
        CHECK(reg[0x1000 - 8] == 0x5A, "WorldBounds straddle NA no partial clobber");
        VirtualFree(reg, 0, MEM_RELEASE);
    }

    p_GdipDeletePath(path);
}

static void test_s122_open_25_measurestring(void)
{
    void *bmp = NULL, *g = NULL, *ff = NULL, *fn = NULL, *vfmt = NULL;
    GpRectF lr = { 10.0f, 20.0f, 200.0f, 100.0f };
    GpRectF b;
    INT fitted = -1, lines = -1;

    CHECK(p_GdipCreateBitmapFromScan0(64, 64, 0, GP_PF_32bppARGB, NULL, &bmp) == GP_Ok && bmp, "ms bmp");
    CHECK(p_GdipGetImageGraphicsContext(bmp, &g) == GP_Ok && g, "ms gfx");
    CHECK(p_GdipGetGenericFontFamilySansSerif(&ff) == GP_Ok && ff, "ms ff");
    CHECK(p_GdipCreateFont(ff, 12.0f, 0, GP_UnitPixel, &fn) == GP_Ok && fn, "ms font");
    if (!g || !fn) goto done;

    /* Empty string n==0 -> bounds == {0, 0, 0, 0}, fitted == 0, lines == 0 */
    b.X = b.Y = b.Width = b.Height = 99.0f;
    CHECK(p_GdipMeasureString(g, L"", 0, fn, &lr, NULL, &b, &fitted, &lines) == GP_Ok, "MeasureString empty 0");
    CHECK(b.X == 0.0f && b.Y == 0.0f && b.Width == 0.0f && b.Height == 0.0f && fitted == 0 && lines == 0,
          "empty 0 bounds=(%.2f,%.2f,%.2f,%.2f) fit=%d lines=%d", b.X, b.Y, b.Width, b.Height, fitted, lines);

    /* Empty string n==-1 -> bounds == {0, 0, 0, 0}, fitted == 0, lines == 0 */
    b.X = b.Y = b.Width = b.Height = 99.0f; fitted = -1; lines = -1;
    CHECK(p_GdipMeasureString(g, L"", -1, fn, &lr, NULL, &b, &fitted, &lines) == GP_Ok, "MeasureString empty -1");
    CHECK(b.X == 0.0f && b.Y == 0.0f && b.Width == 0.0f && b.Height == 0.0f && fitted == 0 && lines == 0,
          "empty -1 bounds=(%.2f,%.2f,%.2f,%.2f) fit=%d lines=%d", b.X, b.Y, b.Width, b.Height, fitted, lines);

    /* Vertical empty string -> bounds == {0, 0, 0, 0} */
    if (p_GdipCreateStringFormat(GP_SF_DirectionVertical, 0, &vfmt) == GP_Ok && vfmt) {
        b.X = b.Y = b.Width = b.Height = 99.0f;
        CHECK(p_GdipMeasureString(g, L"", 0, fn, &lr, vfmt, &b, &fitted, &lines) == GP_Ok, "MeasureString empty vert");
        CHECK(b.X == 0.0f && b.Y == 0.0f && b.Width == 0.0f && b.Height == 0.0f,
              "empty vert bounds=(%.2f,%.2f,%.2f,%.2f)", b.X, b.Y, b.Width, b.Height);
        p_GdipDeleteStringFormat(vfmt);
    }

    /* n < -1 -> OutOfMemory (3) */
    GpStatus st = p_GdipMeasureString(g, L"Hi", -2, fn, &lr, NULL, &b, NULL, NULL);
    CHECK(st == GP_OutOfMemory, "MeasureString n=-2 st=%d want %d", st, GP_OutOfMemory);
    st = p_GdipMeasureString(g, L"Hi", -100, fn, &lr, NULL, &b, NULL, NULL);
    CHECK(st == GP_OutOfMemory, "MeasureString n=-100 st=%d want %d", st, GP_OutOfMemory);

    /* NULL string with n==0 still InvalidParameter (2) */
    st = p_GdipMeasureString(g, NULL, 0, fn, &lr, NULL, &b, &fitted, &lines);
    CHECK(st == GP_InvalidParameter, "MeasureString NULL 0 st=%d want %d", st, GP_InvalidParameter);

    /* Non-empty string still measures cleanly */
    fitted = 0; lines = 0; memset(&b, 0, sizeof(b));
    CHECK(p_GdipMeasureString(g, L"Hi", 2, fn, &lr, NULL, &b, &fitted, &lines) == GP_Ok, "MeasureString Hi");
    CHECK(b.Width > 0.0f && b.Height > 0.0f && fitted == 2 && lines == 1,
          "Hi bounds=(%.2f,%.2f) fit=%d lines=%d", b.Width, b.Height, fitted, lines);

done:
    if (fn) p_GdipDeleteFont(fn);
    if (ff) p_GdipDeleteFontFamily(ff);
    if (g) p_GdipDeleteGraphics(g);
    if (bmp) p_GdipDisposeImage(bmp);
}

static void test_s122_open_26_wic_uninit(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    IWICImagingFactory *fac = NULL;
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "CreateWICFactory hr=%#lx", (unsigned long)hr);
    if (!fac) { CoUninitialize(); return; }

    IWICBitmap *bm = NULL;
    IWICBitmapClipper *clp = NULL;
    IWICBitmapFlipRotator *flp = NULL;
    IWICPalette *pal = NULL;
    DWORD src[8] = { 0xFF112233u, 0, 0, 0, 0, 0, 0, 0xFF445566u };
    BYTE tmp[32];
    UINT w = 0, h = 0;
    double rx = 0, ry = 0;
    WICPixelFormatGUID pf;

    CHECK(IWICImagingFactory_CreateBitmapFromMemory(fac, 4, 2, &GUID_WICPixelFormat32bppBGRA, 16, 32, (BYTE *)src, &bm) == S_OK && bm, "CreateBitmap");
    CHECK(IWICImagingFactory_CreateBitmapClipper(fac, &clp) == S_OK && clp, "CreateClipper");
    CHECK(IWICImagingFactory_CreateBitmapFlipRotator(fac, &flp) == S_OK && flp, "CreateFlipRotator");
    CHECK(IWICImagingFactory_CreatePalette(fac, &pal) == S_OK && pal, "CreatePalette");

    if (clp && pal) {
        CHECK((hr = IWICBitmapClipper_GetSize(clp, &w, &h)) == WINCODEC_ERR_NOTINITIALIZED, "Clipper::GetSize hr=%#lx", (unsigned long)hr);
        CHECK((hr = IWICBitmapClipper_GetPixelFormat(clp, &pf)) == WINCODEC_ERR_NOTINITIALIZED, "Clipper::GetPixelFormat hr=%#lx", (unsigned long)hr);
        CHECK((hr = IWICBitmapClipper_GetResolution(clp, &rx, &ry)) == WINCODEC_ERR_NOTINITIALIZED, "Clipper::GetResolution hr=%#lx", (unsigned long)hr);
        CHECK((hr = IWICBitmapClipper_CopyPalette(clp, pal)) == WINCODEC_ERR_NOTINITIALIZED, "Clipper::CopyPalette hr=%#lx", (unsigned long)hr);
        CHECK((hr = IWICBitmapClipper_CopyPixels(clp, NULL, 16, 32, tmp)) == WINCODEC_ERR_NOTINITIALIZED, "Clipper::CopyPixels hr=%#lx", (unsigned long)hr);
        /* NULL out-param still E_INVALIDARG */
        CHECK(IWICBitmapClipper_GetSize(clp, NULL, &h) == E_INVALIDARG, "Clipper::GetSize(NULL)");
        /* Double Initialize still WINCODEC_ERR_WRONGSTATE */
        WICRect rc = { 3, 1, 1, 1 };
        CHECK(IWICBitmapClipper_Initialize(clp, (IWICBitmapSource *)bm, &rc) == S_OK, "Clipper::Init 1");
        CHECK((hr = IWICBitmapClipper_Initialize(clp, (IWICBitmapSource *)bm, &rc)) == WINCODEC_ERR_WRONGSTATE,
              "Clipper::Init 2 hr=%#lx", (unsigned long)hr);
    }

    if (flp && pal) {
        CHECK((hr = IWICBitmapFlipRotator_GetSize(flp, &w, &h)) == WINCODEC_ERR_NOTINITIALIZED, "FlipRotator::GetSize hr=%#lx", (unsigned long)hr);
        CHECK((hr = IWICBitmapFlipRotator_GetPixelFormat(flp, &pf)) == WINCODEC_ERR_NOTINITIALIZED, "FlipRotator::GetPixelFormat hr=%#lx", (unsigned long)hr);
        CHECK((hr = IWICBitmapFlipRotator_GetResolution(flp, &rx, &ry)) == WINCODEC_ERR_NOTINITIALIZED, "FlipRotator::GetResolution hr=%#lx", (unsigned long)hr);
        CHECK((hr = IWICBitmapFlipRotator_CopyPalette(flp, pal)) == WINCODEC_ERR_NOTINITIALIZED, "FlipRotator::CopyPalette hr=%#lx", (unsigned long)hr);
        CHECK((hr = IWICBitmapFlipRotator_CopyPixels(flp, NULL, 16, 32, tmp)) == WINCODEC_ERR_NOTINITIALIZED, "FlipRotator::CopyPixels hr=%#lx", (unsigned long)hr);
        /* NULL out-param still E_INVALIDARG */
        CHECK(IWICBitmapFlipRotator_GetSize(flp, NULL, &h) == E_INVALIDARG, "FlipRotator::GetSize(NULL)");
        /* Double Initialize still WINCODEC_ERR_WRONGSTATE */
        CHECK(IWICBitmapFlipRotator_Initialize(flp, (IWICBitmapSource *)bm, WICBitmapTransformRotate90) == S_OK, "FlipRotator::Init 1");
        CHECK((hr = IWICBitmapFlipRotator_Initialize(flp, (IWICBitmapSource *)bm, WICBitmapTransformRotate90)) == WINCODEC_ERR_WRONGSTATE,
              "FlipRotator::Init 2 hr=%#lx", (unsigned long)hr);
    }

    if (pal) IWICPalette_Release(pal);
    if (flp) IWICBitmapFlipRotator_Release(flp);
    if (clp) IWICBitmapClipper_Release(clp);
    if (bm) IWICBitmap_Release(bm);
    IWICImagingFactory_Release(fac);
    CoUninitialize();
}

int main(void)
{
    if (!load_gdip()) {
        fprintf(stderr, "FAIL: load gdiplus.dll\n");
        return 1;
    }
    GdiplusStartupInput in = { 1, NULL, FALSE, FALSE };
    ULONG_PTR tok = 0;
    CHECK(p_GdiplusStartup(&tok, &in, NULL) == GP_Ok, "GdiplusStartup");

    test_s122_open_10_lockbits();
    test_s122_open_23_pen_neg_width();
    test_s122_open_24_path_worldbounds();
    test_s122_open_25_measurestring();
    test_s122_open_26_wic_uninit();

    p_GdiplusShutdown(tok);
    FreeLibrary(g_gp);

    printf("TEST_S122_GDIP_WIC_1440 %s (%ld pass, %ld fail)\n",
           g_fail ? "FAIL" : "OK", (long)g_pass, (long)g_fail);
    return g_fail ? 1 : 0;
}
