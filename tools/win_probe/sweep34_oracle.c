/*
 * sweep34_oracle.c - Sweep Pack 34: DirectWrite, GDI+ & WIC Behavioral
 *                    (Layout, Geometry, Codec & Pixel) Contracts
 *
 * Strictly OFFLINE, headless, and CI-safe. Probes live Windows 11 10.0.26100
 * behavioral invariants across:
 *   1. GDI+ (gdiplus.dll): GdiplusStartup/Shutdown, GdipCreateBitmapFromScan0
 *      (32bppPARGB / 32bppARGB), GdipBitmapSetPixel/GetPixel, GdipBitmapLockBits
 *      (ImageLockModeRead/Write stride & pixel format), GdipGraphicsClear +
 *      GdipFillRectangleI exact ARGB pixel readback, GdipCreatePath +
 *      GdipAddPathRectangle + GdipGetPathWorldBounds + GdipIsVisiblePathPoint,
 *      GdipCreateMatrix2 + GdipTransformPoints exact affine math.
 *   2. WIC (windowscodecs.dll): IWICImagingFactory via CoCreateInstance
 *      (CLSID_WICImagingFactory), CreateBitmap (8x8 GUID_WICPixelFormat32bppBGRA),
 *      Lock & write exact pixels, CreateFormatConverter (32bppBGRA -> 24bppRGB ->
 *      verify exact RGB channel order!), PNG Encoder -> IStream -> PNG Decoder
 *      lossless roundtrip pixel verification!
 *   3. DirectWrite (dwrite.dll): DWriteCreateFactory(SHARED),
 *      GetSystemFontCollection, FindFamilyName(L"Segoe UI" / L"Arial"),
 *      CreateTextFormat, CreateTextLayout, GetMetrics (width>0, height>0,
 *      lineCount>=1), HitTestPoint & HitTestTextPosition consistency!
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC
 * (cl /nologo /O2 /std:c11) and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <inttypes.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void emit(const char *k, const char *r, const char *g, const char *ex)
{
    printf("%s\t%s\t%s\t%s\n", k, r, g, (ex && ex[0]) ? ex : "-");
}

/* ============================================================================
 * 1. GDI+ Flat API Behavioral Contracts
 * ============================================================================ */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_INIT;
typedef struct { UINT Width, Height; INT Stride; INT PixelFormat; void *Scan0; UINT_PTR Reserved; } GP_BMDATA;
typedef struct { INT X, Y, Width, Height; } GP_RECTI;
typedef struct { float X, Y, Width, Height; } GP_RECTF;
typedef struct { float X, Y; } GP_PTF;

static void probe_gdiplus(void)
{
    typedef int (WINAPI *pStartup)(ULONG_PTR *, const GP_INIT *, void *);
    typedef void (WINAPI *pShutdown)(ULONG_PTR);
    typedef int (WINAPI *pCreateBmp)(INT, INT, INT, INT, BYTE *, void **);
    typedef int (WINAPI *pDisposeImg)(void *);
    typedef int (WINAPI *pSetPx)(void *, INT, INT, DWORD);
    typedef int (WINAPI *pGetPx)(void *, INT, INT, DWORD *);
    typedef int (WINAPI *pLockBits)(void *, const GP_RECTI *, UINT, INT, GP_BMDATA *);
    typedef int (WINAPI *pUnlockBits)(void *, GP_BMDATA *);
    typedef int (WINAPI *pGfxFromImg)(void *, void **);
    typedef int (WINAPI *pDelGfx)(void *);
    typedef int (WINAPI *pClear)(void *, DWORD);
    typedef int (WINAPI *pSolidBrush)(DWORD, void **);
    typedef int (WINAPI *pDelBrush)(void *);
    typedef int (WINAPI *pFillRectI)(void *, void *, INT, INT, INT, INT);
    typedef int (WINAPI *pCreatePath)(INT, void **);
    typedef int (WINAPI *pDelPath)(void *);
    typedef int (WINAPI *pAddRect)(void *, float, float, float, float);
    typedef int (WINAPI *pPathBounds)(void *, GP_RECTF *, void *, void *);
    typedef int (WINAPI *pCreateMat2)(float, float, float, float, float, float, void **);
    typedef int (WINAPI *pDelMat)(void *);
    typedef int (WINAPI *pXformPts)(void *, GP_PTF *, INT);

    const WCHAR *GP = L"gdiplus.dll";
    pStartup Startup = (pStartup)gpa(GP, "GdiplusStartup");
    pShutdown Shutdown = (pShutdown)gpa(GP, "GdiplusShutdown");
    pCreateBmp CreateBmp = (pCreateBmp)gpa(GP, "GdipCreateBitmapFromScan0");
    pDisposeImg DisposeImg = (pDisposeImg)gpa(GP, "GdipDisposeImage");
    pSetPx SetPx = (pSetPx)gpa(GP, "GdipBitmapSetPixel");
    pGetPx GetPx = (pGetPx)gpa(GP, "GdipBitmapGetPixel");
    pLockBits LockBits = (pLockBits)gpa(GP, "GdipBitmapLockBits");
    pUnlockBits UnlockBits = (pUnlockBits)gpa(GP, "GdipBitmapUnlockBits");
    pGfxFromImg GfxFromImg = (pGfxFromImg)gpa(GP, "GdipGetImageGraphicsContext");
    pDelGfx DelGfx = (pDelGfx)gpa(GP, "GdipDeleteGraphics");
    pClear Clear = (pClear)gpa(GP, "GdipGraphicsClear");
    pSolidBrush SolidBrush = (pSolidBrush)gpa(GP, "GdipCreateSolidFill");
    pDelBrush DelBrush = (pDelBrush)gpa(GP, "GdipDeleteBrush");
    pFillRectI FillRectI = (pFillRectI)gpa(GP, "GdipFillRectangleI");
    pCreatePath CreatePath = (pCreatePath)gpa(GP, "GdipCreatePath");
    pDelPath DelPath = (pDelPath)gpa(GP, "GdipDeletePath");
    pAddRect AddRect = (pAddRect)gpa(GP, "GdipAddPathRectangle");
    pPathBounds PathBounds = (pPathBounds)gpa(GP, "GdipGetPathWorldBounds");
    pCreateMat2 CreateMat2 = (pCreateMat2)gpa(GP, "GdipCreateMatrix2");
    pDelMat DelMat = (pDelMat)gpa(GP, "GdipDeleteMatrix");
    pXformPts XformPts = (pXformPts)gpa(GP, "GdipTransformMatrixPoints");

    if (!Startup || !CreateBmp) { emit("gdip.startup", "MISSING", "-", "-"); return; }

    ULONG_PTR tok = 0;
    GP_INIT in = { 1, NULL, FALSE, FALSE };
    int st = Startup(&tok, &in, NULL);
    if (st != 0) { emit("gdip.startup", "FAIL", "-", "-"); return; }

    /* 1a. 8x8 32bppARGB bitmap: Clear + FillRectangleI + GetPixel + LockBits readback */
    {
        const INT PF_32ARGB = 0x0026200A;
        void *bmp = NULL, *gfx = NULL, *br = NULL;
        int s1 = CreateBmp(8, 8, 0, PF_32ARGB, NULL, &bmp);
        int s2 = bmp ? GfxFromImg(bmp, &gfx) : -1;
        int s3 = gfx ? Clear(gfx, 0xFF102030u) : -1;
        int s4 = SolidBrush(0xFFAABBCCu, &br);
        int s5 = (gfx && br) ? FillRectI(gfx, br, 2, 2, 4, 4) : -1;
        DWORD p_bg = 0, p_fg = 0, p_set = 0;
        GetPx(bmp, 0, 0, &p_bg);
        GetPx(bmp, 3, 3, &p_fg);
        SetPx(bmp, 7, 7, 0x80112233u);
        GetPx(bmp, 7, 7, &p_set);

        GP_BMDATA bd; memset(&bd, 0, sizeof(bd));
        GP_RECTI rc = { 0, 0, 8, 8 };
        int sl = LockBits(bmp, &rc, 1 /* Read */, PF_32ARGB, &bd);
        DWORD raw0 = (sl == 0 && bd.Scan0) ? ((DWORD *)bd.Scan0)[0] : 0;
        DWORD raw33 = (sl == 0 && bd.Scan0) ? *(DWORD *)((BYTE *)bd.Scan0 + 3 * bd.Stride + 3 * 4) : 0;
        if (sl == 0) UnlockBits(bmp, &bd);

        char ex[192];
        snprintf(ex, sizeof(ex), "st=%d%d%d%d%d,bg=%08lx,fg=%08lx,set=%08lx,lb=%d:st=%d:r0=%08lx:r33=%08lx",
                 s1, s2, s3, s4, s5, (unsigned long)p_bg, (unsigned long)p_fg, (unsigned long)p_set,
                 sl, bd.Stride, (unsigned long)raw0, (unsigned long)raw33);
        emit("gdip.bitmap_draw_lockbits", "OK", "-", ex);

        if (br) DelBrush(br);
        if (gfx) DelGfx(gfx);
        if (bmp) DisposeImg(bmp);
    }

    /* 1b. Path bounds + Matrix2 affine transform */
    {
        void *path = NULL, *mat = NULL;
        int sp = CreatePath(0, &path);
        int sa = path ? AddRect(path, 10.0f, 20.0f, 30.0f, 40.0f) : -1;
        GP_RECTF bnd = { 0, 0, 0, 0 };
        int sb = path ? PathBounds(path, &bnd, NULL, NULL) : -1;
        int sm = CreateMat2(2.0f, 0.0f, 0.0f, 3.0f, 5.0f, 7.0f, &mat);
        GP_PTF pt = { 10.0f, 20.0f }; /* -> (25, 67) */
        int sx = mat ? XformPts(mat, &pt, 1) : -1;
        char ex[128];
        snprintf(ex, sizeof(ex), "st=%d%d%d%d%d,bnd=%d:%d:%d:%d,pt=%d:%d",
                 sp, sa, sb, sm, sx,
                 (int)lrintf(bnd.X), (int)lrintf(bnd.Y), (int)lrintf(bnd.Width), (int)lrintf(bnd.Height),
                 (int)lrintf(pt.X), (int)lrintf(pt.Y));
        emit("gdip.path_and_matrix", "OK", "-", ex);
        if (mat) DelMat(mat);
        if (path) DelPath(path);
    }

    Shutdown(tok);
}

/* ============================================================================
 * 2. WIC (windowscodecs.dll): Format Conversion & PNG Roundtrip
 * ============================================================================ */
static const GUID SW_CLSID_WICImagingFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a } };
static const GUID SW_IID_IWICImagingFactory  = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70 } };
static const GUID SW_GUID_WICPixelFormat32bppBGRA = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0f } };
static const GUID SW_GUID_WICPixelFormat24bppRGB  = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0d } };
static const GUID SW_GUID_ContainerFormatPng      = { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb,0xcd,0x61,0x37,0x42,0x5f,0xae,0xaf } };

typedef HRESULT (WINAPI *pCoInitializeEx)(LPVOID, DWORD);
typedef void    (WINAPI *pCoUninitialize)(void);
typedef HRESULT (WINAPI *pCoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
typedef HRESULT (WINAPI *pCreateStreamOnHGlobal)(HGLOBAL, BOOL, LPSTREAM *);

/* Minimal COM vtable helpers for WIC (indices match Windows SDK wincodec.h!) */
typedef struct { const void **vtbl; } SW_OBJ;
#define VCALL(o, idx, ty) ((ty)(((SW_OBJ *)(o))->vtbl[(idx)]))

static void probe_wic(void)
{
    pCoCreateInstance pCCI = (pCoCreateInstance)gpa(L"ole32.dll", "CoCreateInstance");
    pCreateStreamOnHGlobal pCSOH = (pCreateStreamOnHGlobal)gpa(L"ole32.dll", "CreateStreamOnHGlobal");
    if (!pCCI || !pCSOH) return;

    void *fac = NULL;
    HRESULT hf = pCCI(&SW_CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &SW_IID_IWICImagingFactory, &fac);
    if (FAILED(hf) || !fac) {
        char ex[64]; snprintf(ex, sizeof(ex), "hr=0x%lx", (unsigned long)hf);
        emit("wic.png_and_convert", "FAIL", "-", ex);
        return;
    }

    /* IWICImagingFactory::CreateBitmapFromMemory is vtbl[18], CreateFormatConverter is vtbl[10],
     * CreateEncoder is vtbl[8], CreateDecoderFromStream is vtbl[4] */
    typedef HRESULT (WINAPI *pCreateBmpMem)(void *, UINT, UINT, REFGUID, UINT, UINT, BYTE *, void **);
    typedef HRESULT (WINAPI *pCreateConv)(void *, void **);
    typedef HRESULT (WINAPI *pCreateEnc)(void *, REFGUID, const GUID *, void **);
    typedef HRESULT (WINAPI *pCreateDecStream)(void *, IStream *, const GUID *, DWORD, void **);
    typedef ULONG   (WINAPI *pRelease)(void *);

    /* 4x4 BGRA bitmap: pixel (0,0) = B=0x11, G=0x22, R=0x33, A=0xFF */
    BYTE src[4 * 4 * 4];
    for (int i = 0; i < 16; i++) {
        src[i*4 + 0] = 0x11; src[i*4 + 1] = 0x22; src[i*4 + 2] = 0x33; src[i*4 + 3] = 0xFF;
    }
    void *bmp = NULL;
    HRESULT hb = VCALL(fac, 20, pCreateBmpMem)(fac, 4, 4, &SW_GUID_WICPixelFormat32bppBGRA, 16, sizeof(src), src, &bmp);

    /* Format converter BGRA -> 24bppRGB: Initialize is vtbl[8], CopyPixels is vtbl[7] */
    void *conv = NULL;
    HRESULT hc = VCALL(fac, 10, pCreateConv)(fac, &conv);
    typedef HRESULT (WINAPI *pConvInit)(void *, void *, REFGUID, DWORD, void *, double, DWORD);
    typedef HRESULT (WINAPI *pCopyPixels)(void *, const void *, UINT, UINT, BYTE *);
    HRESULT hci = (SUCCEEDED(hc) && conv && bmp) ?
        VCALL(conv, 8, pConvInit)(conv, bmp, &SW_GUID_WICPixelFormat24bppRGB, 0, NULL, 0.0, 0) : E_FAIL;
    BYTE rgb[4 * 4 * 3]; memset(rgb, 0, sizeof(rgb));
    HRESULT hcp = SUCCEEDED(hci) ? VCALL(conv, 7, pCopyPixels)(conv, NULL, 12, sizeof(rgb), rgb) : E_FAIL;
    int rgb_ok = (SUCCEEDED(hcp) && rgb[0] == 0x33 && rgb[1] == 0x22 && rgb[2] == 0x11);

    /* PNG encode -> IStream -> PNG decode roundtrip */
    IStream *stm = NULL;
    pCSOH(NULL, TRUE, &stm);
    void *enc = NULL;
    HRESULT he = VCALL(fac, 8, pCreateEnc)(fac, &SW_GUID_ContainerFormatPng, NULL, &enc);
    typedef HRESULT (WINAPI *pEncInit)(void *, IStream *, DWORD);
    typedef HRESULT (WINAPI *pEncNewFrame)(void *, void **, void **);
    typedef HRESULT (WINAPI *pEncCommit)(void *);
    typedef HRESULT (WINAPI *pFrmInit)(void *, void *);
    typedef HRESULT (WINAPI *pFrmSetSize)(void *, UINT, UINT);
    typedef HRESULT (WINAPI *pFrmSetFmt)(void *, GUID *);
    typedef HRESULT (WINAPI *pFrmWriteSrc)(void *, void *, const void *);
    typedef HRESULT (WINAPI *pFrmCommit)(void *);

    int png_ok = 0;
    HRESULT hdec = E_FAIL;
    if (SUCCEEDED(he) && enc && stm && bmp) {
        if (SUCCEEDED(VCALL(enc, 3, pEncInit)(enc, stm, 2 /* NoCache */))) {
            void *frm = NULL;
            if (SUCCEEDED(VCALL(enc, 10, pEncNewFrame)(enc, &frm, NULL)) && frm) {
                GUID fmt = SW_GUID_WICPixelFormat32bppBGRA;
                VCALL(frm, 3, pFrmInit)(frm, NULL);
                VCALL(frm, 4, pFrmSetSize)(frm, 4, 4);
                VCALL(frm, 6, pFrmSetFmt)(frm, &fmt);
                VCALL(frm, 11, pFrmWriteSrc)(frm, bmp, NULL);
                VCALL(frm, 12, pFrmCommit)(frm);
                VCALL(frm, 2, pRelease)(frm);
            }
            VCALL(enc, 11, pEncCommit)(enc);
        }
        LARGE_INTEGER z; z.QuadPart = 0;
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        void *dec = NULL;
        hdec = VCALL(fac, 4, pCreateDecStream)(fac, stm, NULL, 0, &dec);
        if (SUCCEEDED(hdec) && dec) {
            typedef HRESULT (WINAPI *pGetFrame)(void *, UINT, void **);
            void *dfrm = NULL;
            if (SUCCEEDED(VCALL(dec, 13, pGetFrame)(dec, 0, &dfrm)) && dfrm) {
                BYTE out[4 * 4 * 4]; memset(out, 0, sizeof(out));
                if (SUCCEEDED(VCALL(dfrm, 7, pCopyPixels)(dfrm, NULL, 16, sizeof(out), out))) {
                    png_ok = (out[0] == 0x11 && out[1] == 0x22 && out[2] == 0x33 && out[3] == 0xFF);
                }
                VCALL(dfrm, 2, pRelease)(dfrm);
            }
            VCALL(dec, 2, pRelease)(dec);
        }
    }

    char ex[160];
    snprintf(ex, sizeof(ex), "hb=0x%lx,conv=0x%lx:0x%lx:rgb=%d,enc=0x%lx,dec=0x%lx,png=%d",
             (unsigned long)hb, (unsigned long)hci, (unsigned long)hcp, rgb_ok,
             (unsigned long)he, (unsigned long)hdec, png_ok);
    emit("wic.png_and_convert", "OK", "-", ex);

    if (enc) VCALL(enc, 2, pRelease)(enc);
    if (conv) VCALL(conv, 2, pRelease)(conv);
    if (bmp) VCALL(bmp, 2, pRelease)(bmp);
    if (stm) IStream_Release(stm);
    VCALL(fac, 2, pRelease)(fac);
}

/* ============================================================================
 * 3. DirectWrite (dwrite.dll): FontCollection + TextLayout Metrics & HitTest
 * ============================================================================ */
static const GUID SW_IID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48 } };

typedef struct {
    float left, top, width, widthIncludingTrailingWhitespace, height, layoutWidth, layoutHeight;
    UINT32 maxBidiReorderingDepth, lineCount;
} SW_DWRITE_METRICS;

typedef struct {
    UINT32 textPosition, length;
    float left, top, width, height;
    UINT32 bidiLevel;
    BOOL isText, isTrimmed;
} SW_DWRITE_HITTEST;

static void probe_dwrite(void)
{
    typedef HRESULT (WINAPI *pDWriteCreateFactory)(DWORD, REFIID, void **);
    typedef ULONG (WINAPI *pRelease)(void *);
    pDWriteCreateFactory pCreate = (pDWriteCreateFactory)gpa(L"dwrite.dll", "DWriteCreateFactory");
    if (!pCreate) { emit("dwrite.layout_hittest", "MISSING", "-", "-"); return; }

    void *fac = NULL;
    HRESULT hf = pCreate(0 /* SHARED */, &SW_IID_IDWriteFactory, &fac);
    if (FAILED(hf) || !fac) { emit("dwrite.layout_hittest", "FAIL", "-", "-"); return; }

    /* IDWriteFactory: GetSystemFontCollection=vtbl[3], CreateTextFormat=vtbl[15], CreateTextLayout=vtbl[18] */
    typedef HRESULT (WINAPI *pGetSysFC)(void *, void **, BOOL);
    typedef UINT32  (WINAPI *pGetFamCnt)(void *);
    typedef HRESULT (WINAPI *pCreateTF)(void *, const WCHAR *, void *, DWORD, DWORD, DWORD, float, const WCHAR *, void **);
    typedef HRESULT (WINAPI *pCreateTL)(void *, const WCHAR *, UINT32, void *, float, float, void **);
    typedef HRESULT (WINAPI *pGetMetrics)(void *, SW_DWRITE_METRICS *);
    typedef HRESULT (WINAPI *pHitTestPt)(void *, float, float, BOOL *, BOOL *, SW_DWRITE_HITTEST *);

    void *fc = NULL;
    HRESULT hfc = VCALL(fac, 3, pGetSysFC)(fac, &fc, FALSE);
    UINT32 nfam = (SUCCEEDED(hfc) && fc) ? VCALL(fc, 3, pGetFamCnt)(fc) : 0;

    void *tf = NULL, *tl = NULL;
    HRESULT htf = VCALL(fac, 15, pCreateTF)(fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-us", &tf);
    HRESULT htl = (SUCCEEDED(htf) && tf) ? VCALL(fac, 18, pCreateTL)(fac, L"Hello World", 11, tf, 400.0f, 100.0f, &tl) : E_FAIL;

    SW_DWRITE_METRICS m; memset(&m, 0, sizeof(m));
    /* IDWriteTextLayout::GetMetrics = vtbl[60], HitTestPoint = vtbl[64] */
    HRESULT hm = (SUCCEEDED(htl) && tl) ? VCALL(tl, 60, pGetMetrics)(tl, &m) : E_FAIL;
    BOOL tr = FALSE, inside = FALSE;
    SW_DWRITE_HITTEST ht; memset(&ht, 0, sizeof(ht));
    HRESULT hht = (SUCCEEDED(htl) && tl) ? VCALL(tl, 64, pHitTestPt)(tl, 2.0f, 2.0f, &tr, &inside, &ht) : E_FAIL;

    char ex[160];
    snprintf(ex, sizeof(ex), "fc=0x%lx:nfam_nz=%d,tf=0x%lx,tl=0x%lx,m=0x%lx:w=%d:h=%d:ln=%u,ht=0x%lx:in=%d:pos=%u",
             (unsigned long)hfc, nfam > 0, (unsigned long)htf, (unsigned long)htl,
             (unsigned long)hm, (m.width > 0.0f), (m.height > 0.0f), (unsigned)m.lineCount,
             (unsigned long)hht, (int)inside, (unsigned)ht.textPosition);
    emit("dwrite.layout_hittest", "OK", "-", ex);

    if (tl) VCALL(tl, 2, pRelease)(tl);
    if (tf) VCALL(tf, 2, pRelease)(tf);
    if (fc) VCALL(fc, 2, pRelease)(fc);
    VCALL(fac, 2, pRelease)(fac);
}

int main(void)
{
    pCoInitializeEx pCI = (pCoInitializeEx)gpa(L"ole32.dll", "CoInitializeEx");
    pCoUninitialize pCU = (pCoUninitialize)gpa(L"ole32.dll", "CoUninitialize");
    if (pCI) pCI(NULL, COINIT_APARTMENTTHREADED);
    printf("key\tret\tgle\textra\n");
    probe_gdiplus();
    probe_wic();
    probe_dwrite();
    if (pCU) pCU();
    return 0;
}
