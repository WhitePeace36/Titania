/* Wave 1305: Win11 26100 GDI/GDI+ (dib, gdiobj, graphics, image) and shared Edit/Menu/IMM/SetFocus parity. */
#define COBJMACROS
#include <windows.h>
#include <imm.h>
#include <wincodec.h>
#include <stdio.h>
#include <string.h>

static int failures = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " #cond " — ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        failures++; \
    } \
} while (0)

/* ---- 1. GDI Stock Object 20 (OBJ_COLORSPACE) vs 21 (OBJ_BITMAP): rows q1440.misc.GetStockObject.20 and .21 of sweep144,
 * wave_1305_edit_gdi_conformance.c:27 to 31 and wave_980.c:58 of the own tests on 26100 ---- */
static void test_gdi_stock_objects(void)
{
    HGDIOBJ h20 = GetStockObject(20);
    HGDIOBJ h21 = GetStockObject(21);
    BITMAP bm;
    memset(&bm, 0, sizeof(bm));
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP ddb = CreateBitmap(4, 4, 1, 32, NULL);
    CHECK(h20 != NULL, "GetStockObject(20) returned NULL");
    CHECK(GetObjectType(h20) == OBJ_COLORSPACE, "stock[20] type=%lu expected OBJ_COLORSPACE(%d)",
          (unsigned long)GetObjectType(h20), OBJ_COLORSPACE);
    SetLastError(0);
    CHECK(GetObjectW(h20, sizeof(bm), &bm) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "GetObject of stock[20]: error %lu", GetLastError());
    CHECK(h21 != NULL && GetObjectType(h21) == OBJ_BITMAP, "stock[21] h=%p type=%lu", h21, (unsigned long)GetObjectType(h21));
    CHECK(GetObjectW(h21, sizeof(bm), &bm) == sizeof(bm) && bm.bmWidth == 1 && bm.bmHeight == 1,
          "stock[21] bitmap dims %ldx%ld", (long)bm.bmWidth, (long)bm.bmHeight);
    CHECK(GetCurrentObject(dc, OBJ_BITMAP) == h21, "a new memory DC's bitmap is %p, stock[21] %p", GetCurrentObject(dc, OBJ_BITMAP), h21);
    /* the type in a handle: 5 for bitmaps (0x0085000F, 0x12050944), 9 for the colour space (gdi32:gdiobj, line 467) */
    CHECK(((ULONG_PTR)h20 >> 16 & 0xFF) == 0x89 && ((ULONG_PTR)h21 >> 16 & 0xFF) == 0x85 && ((ULONG_PTR)ddb >> 16 & 0xFF) == 0x05,
          "handles: stock[20] %p, stock[21] %p, a bitmap %p", h20, h21, ddb);
    DeleteObject(ddb);
    DeleteDC(dc);
}

/* ---- 2. GDI ANTIALIASED_QUALITY 16-level gamma ramp parity (gdi32:dib) ---- */
static void test_gdi_aa_ramp(void)
{
    BITMAPINFO bi;
    void *bits = NULL;
    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP hbm, old_bm;
    HFONT hf, old_f;
    LOGFONTA lf;
    GLYPHMETRICS gm;
    MAT2 mat = { {0, 1}, {0, 0}, {0, 0}, {0, 1} };
    DWORD gsz;
    BYTE *gbuf;
    TEXTMETRICA tm;
    static const BYTE ramp[17] = {
        0, 0x4d, 0x68, 0x7c, 0x8c, 0x9a, 0xa7, 0xb2,
        0xbd, 0xc7, 0xd0, 0xd9, 0xe1, 0xe9, 0xf0, 0xf8, 0xff
    };
    int checked = 0, mismatched = 0;

    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = 64;
    bi.bmiHeader.biHeight = -64;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    hbm = CreateDIBSection(hdc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(hbm != NULL && bits != NULL, "CreateDIBSection failed");
    if (!hbm || !bits) { DeleteDC(hdc); return; }

    old_bm = (HBITMAP)SelectObject(hdc, hbm);
    memset(&lf, 0, sizeof(lf));
    lf.lfHeight = -32;
    lf.lfQuality = ANTIALIASED_QUALITY;
    lstrcpyA(lf.lfFaceName, "Tahoma");
    hf = CreateFontIndirectA(&lf);
    old_f = (HFONT)SelectObject(hdc, hf);
    GetTextMetricsA(hdc, &tm);

    memset(bits, 0xFF, 64 * 64 * 4);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, RGB(0, 0, 0));
    ExtTextOutA(hdc, 10, 10, 0, NULL, "A", 1, NULL);

    gsz = GetGlyphOutlineA(hdc, 'A', GGO_GRAY4_BITMAP, &gm, 0, NULL, &mat);
    CHECK(gsz > 0 && gsz != GDI_ERROR, "GetGlyphOutlineA GGO_GRAY4_BITMAP failed (%lu)", (unsigned long)gsz);
    if (gsz > 0 && gsz != GDI_ERROR) {
        DWORD stride = (gm.gmBlackBoxX + 3) & ~3u;
        int x0 = 10 + gm.gmptGlyphOrigin.x;
        int y0 = 10 + tm.tmAscent - gm.gmptGlyphOrigin.y;
        DWORD *pix = (DWORD *)bits;
        gbuf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, gsz);
        if (gbuf && GetGlyphOutlineA(hdc, 'A', GGO_GRAY4_BITMAP, &gm, gsz, gbuf, &mat) != GDI_ERROR) {
            for (UINT y = 0; y < gm.gmBlackBoxY; y++) {
                for (UINT x = 0; x < gm.gmBlackBoxX; x++) {
                    BYTE g = gbuf[y * stride + x];
                    int px = x0 + (int)x, py = y0 + (int)y;
                    if (g > 0 && g < 16 && px >= 0 && px < 64 && py >= 0 && py < 64) {
                        BYTE actual = (BYTE)(pix[py * 64 + px] & 0xFF);
                        BYTE expect = (g <= 1) ? 255 : ramp[16 - g];
                        checked++;
                        if (actual != expect) mismatched++;
                    }
                }
            }
        }
        HeapFree(GetProcessHeap(), 0, gbuf);
    }
    CHECK(checked > 0 && mismatched == 0, "AA ramp parity checked=%d mismatched=%d", checked, mismatched);

    SelectObject(hdc, old_f);
    DeleteObject(hf);
    SelectObject(hdc, old_bm);
    DeleteObject(hbm);
    DeleteDC(hdc);
}

/* ---- 3. GDI+ Tahoma metrics, cursor HICON rejection, PNG tRNS & short-IDAT 16-bit PNG ---- */
typedef struct { UINT32 ver; void *cb; BOOL no_bg; BOOL no_ext; } gp_startup_in;
typedef struct { float X, Y, Width, Height; } gp_rectf;

static void test_gdiplus_parity(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    HMODULE hole = LoadLibraryA("ole32.dll");
    typedef int (WINAPI *pStartup)(ULONG_PTR *, const gp_startup_in *, void *);
    typedef void (WINAPI *pShutdown)(ULONG_PTR);
    typedef int (WINAPI *pCreateFromHDC)(HDC, void **);
    typedef int (WINAPI *pDeleteGraphics)(void *);
    typedef int (WINAPI *pCreateFamily)(const WCHAR *, void *, void **);
    typedef int (WINAPI *pDeleteFamily)(void *);
    typedef int (WINAPI *pCreateFont)(void *, float, int, int, void **);
    typedef int (WINAPI *pDeleteFont)(void *);
    typedef int (WINAPI *pMeasureString)(void *, const WCHAR *, int, void *, const gp_rectf *, void *, gp_rectf *, int *, int *);
    typedef int (WINAPI *pCreateBitmapFromHICON)(HICON, void **);
    typedef int (WINAPI *pLoadImageFromStream)(IStream *, void **);
    typedef int (WINAPI *pGetPixelFormat)(void *, int *);
    typedef int (WINAPI *pGetImageDim)(void *, UINT *);
    typedef int (WINAPI *pDisposeImage)(void *);
    typedef HRESULT (WINAPI *pCreateStreamOnHGlobal)(HGLOBAL, BOOL, IStream **);

    CHECK(hgp != NULL && hole != NULL, "LoadLibrary gdiplus/ole32 failed");
    if (!hgp || !hole) return;

    pStartup fnStartup = (pStartup)GetProcAddress(hgp, "GdiplusStartup");
    pShutdown fnShutdown = (pShutdown)GetProcAddress(hgp, "GdiplusShutdown");
    pCreateFromHDC fnCreateFromHDC = (pCreateFromHDC)GetProcAddress(hgp, "GdipCreateFromHDC");
    pDeleteGraphics fnDeleteGraphics = (pDeleteGraphics)GetProcAddress(hgp, "GdipDeleteGraphics");
    pCreateFamily fnCreateFamily = (pCreateFamily)GetProcAddress(hgp, "GdipCreateFontFamilyFromName");
    pDeleteFamily fnDeleteFamily = (pDeleteFamily)GetProcAddress(hgp, "GdipDeleteFontFamily");
    pCreateFont fnCreateFont = (pCreateFont)GetProcAddress(hgp, "GdipCreateFont");
    pDeleteFont fnDeleteFont = (pDeleteFont)GetProcAddress(hgp, "GdipDeleteFont");
    pMeasureString fnMeasureString = (pMeasureString)GetProcAddress(hgp, "GdipMeasureString");
    pCreateBitmapFromHICON fnFromHICON = (pCreateBitmapFromHICON)GetProcAddress(hgp, "GdipCreateBitmapFromHICON");
    pLoadImageFromStream fnFromStream = (pLoadImageFromStream)GetProcAddress(hgp, "GdipLoadImageFromStream");
    pGetPixelFormat fnGetPF = (pGetPixelFormat)GetProcAddress(hgp, "GdipGetImagePixelFormat");
    pGetImageDim fnGetW = (pGetImageDim)GetProcAddress(hgp, "GdipGetImageWidth");
    pGetImageDim fnGetH = (pGetImageDim)GetProcAddress(hgp, "GdipGetImageHeight");
    pDisposeImage fnDispose = (pDisposeImage)GetProcAddress(hgp, "GdipDisposeImage");
    pCreateStreamOnHGlobal fnStream = (pCreateStreamOnHGlobal)GetProcAddress(hole, "CreateStreamOnHGlobal");

    gp_startup_in si = { 1, NULL, FALSE, FALSE };
    ULONG_PTR tok = 0;
    CHECK(fnStartup && fnStartup(&tok, &si, NULL) == 0, "GdiplusStartup failed");

    /* 3a: Tahoma height ratio (gdiplus:graphics) */
    {
        HDC hdc = CreateCompatibleDC(NULL);
        void *gfx = NULL, *fam = NULL, *fnt = NULL;
        gp_rectf lay = { 0, 0, 0, 0 }, bb = { 0, 0, 0, 0 };
        CHECK(fnCreateFromHDC(hdc, &gfx) == 0, "GdipCreateFromHDC");
        CHECK(fnCreateFamily(L"Tahoma", NULL, &fam) == 0, "GdipCreateFontFamilyFromName(Tahoma)");
        CHECK(fnCreateFont(fam, 100.0f, 0, 2 /* UnitPixel */, &fnt) == 0, "GdipCreateFont");
        CHECK(fnMeasureString(gfx, L"Test", -1, fnt, &lay, NULL, &bb, NULL, NULL) == 0, "GdipMeasureString");
        CHECK(bb.Height >= 132.0f && bb.Height <= 135.0f, "Tahoma 100px height=%.3f expected [132,135]", bb.Height);
        fnDeleteFont(fnt);
        fnDeleteFamily(fam);
        fnDeleteGraphics(gfx);
        DeleteDC(hdc);
    }

    /* 3b: GdipCreateBitmapFromHICON accepts icon, rejects cursor (InvalidParameter = 2) */
    {
        BYTE bits_m[4] = { 0, 0, 0, 0 };
        HBITMAP hmask = CreateBitmap(1, 1, 1, 1, bits_m);
        HBITMAP hcol = CreateBitmap(1, 1, 1, 1, bits_m);
        ICONINFO ii;
        HICON hico, hcur;
        void *bmp = NULL;

        memset(&ii, 0, sizeof(ii));
        ii.fIcon = TRUE;
        ii.hbmMask = hmask;
        ii.hbmColor = hcol;
        hico = CreateIconIndirect(&ii);
        CHECK(hico != NULL && fnFromHICON(hico, &bmp) == 0 && bmp != NULL, "GdipCreateBitmapFromHICON(icon) failed");
        if (bmp) fnDispose(bmp);
        DestroyIcon(hico);

        ii.fIcon = FALSE;
        hcur = CreateIconIndirect(&ii);
        bmp = NULL;
        CHECK(hcur != NULL && fnFromHICON(hcur, &bmp) == 2 /* InvalidParameter */ && bmp == NULL,
              "GdipCreateBitmapFromHICON(cursor) expected InvalidParameter(2)");
        CHECK(fnFromHICON(hcur, (void **)(ULONG_PTR)0x10) == 2 /* InvalidParameter */,
              "GdipCreateBitmapFromHICON(bad out ptr) expected InvalidParameter(2)");
        DestroyIcon(hcur);
        DeleteObject(hmask);
        DeleteObject(hcol);
    }

    /* 3c: 8-bit RGB PNG with tRNS -> PixelFormat32bppARGB (0x26200A), short-IDAT 16-bit PNG -> Ok 1x1 */
    {
        static const BYTE png_trns[] = {
            0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
            0xde, 0x00, 0x00, 0x00, 0x06, 0x74, 0x52, 0x4e, 0x53, 0x00, 0x11, 0x00, 0x22, 0x00, 0x33, 0xb7,
            0x3f, 0x4a, 0x3b, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x10, 0x54,
            0x32, 0x06, 0x00, 0x00, 0xae, 0x00, 0x67, 0x15, 0x1e, 0xa1, 0x5f, 0x00, 0x00, 0x00, 0x00, 0x49,
            0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82
        };
        static const BYTE png_short16[] = {
            0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x10, 0x02, 0x00, 0x00, 0x00, 0xc0, 0xe7, 0x8f,
            0x9d, 0x00, 0x00, 0x00, 0x0b, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x10, 0x32, 0x01, 0x00,
            0x00, 0x5b, 0x00, 0x47, 0x96, 0xfb, 0x1b, 0x65, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44,
            0xae, 0x42, 0x60, 0x82
        };
        HGLOBAL hg;
        IStream *stm = NULL;
        void *img = NULL;
        int pf = 0;
        UINT w = 0, h = 0;

        hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(png_trns));
        memcpy(GlobalLock(hg), png_trns, sizeof(png_trns));
        GlobalUnlock(hg);
        CHECK(fnStream(hg, TRUE, &stm) == S_OK, "CreateStreamOnHGlobal trns");
        CHECK(fnFromStream(stm, &img) == 0 && img != NULL, "GdipLoadImageFromStream(RGB+tRNS)");
        if (img) {
            fnGetPF(img, &pf);
            CHECK(pf == 0x26200A /* PixelFormat32bppARGB */, "RGB+tRNS pf=%#x expected 0x26200a", pf);
            fnDispose(img);
        }
        IStream_Release(stm);

        stm = NULL; img = NULL;
        hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(png_short16));
        memcpy(GlobalLock(hg), png_short16, sizeof(png_short16));
        GlobalUnlock(hg);
        CHECK(fnStream(hg, TRUE, &stm) == S_OK, "CreateStreamOnHGlobal short16");
        CHECK(fnFromStream(stm, &img) == 0 && img != NULL, "GdipLoadImageFromStream(short 16-bit PNG)");
        if (img) {
            fnGetW(img, &w); fnGetH(img, &h);
            CHECK(w == 1 && h == 1, "short 16-bit PNG dims %ux%u", w, h);
            fnDispose(img);
        }
        IStream_Release(stm);
    }

    fnShutdown(tok);
    FreeLibrary(hole);
    FreeLibrary(hgp);
}

/* ---- 3d. Tight PNG CopyPixels ((h-1)*stride + rb) right before a guard page ---- */
static void test_wic_png_tight_copy_pixels(void)
{
    static const BYTE png2x2[] = {
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
        0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x08, 0x02, 0x00, 0x00, 0x00, 0xfd, 0xd4, 0x9a,
        0x73, 0x00, 0x00, 0x00, 0x16, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x10, 0x54, 0x32, 0x76,
        0x09, 0x4d, 0x63, 0x28, 0xef, 0x98, 0xb9, 0x6a, 0xf7, 0x19, 0x00, 0x19, 0x9f, 0x05, 0x2f, 0x2d,
        0x76, 0x46, 0xc6, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82
    };
    static const GUID clsid_fac = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
    static const GUID iid_fac = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
    IWICImagingFactory *fac = NULL;
    IWICStream *stm = NULL;
    IWICBitmapDecoder *dec = NULL;
    IWICBitmapFrameDecode *frm = NULL;
    BYTE *pages, *buf;
    DWORD oldp = 0;
    const UINT stride = 16, rb = 6, tight_sz = stride + rb; /* (2 - 1) * 16 + 6 = 22 */
    HRESULT hr;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    hr = CoCreateInstance(&clsid_fac, NULL, CLSCTX_INPROC_SERVER, &iid_fac, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance WICImagingFactory hr=%#lx", (unsigned long)hr);
    if (!fac) { CoUninitialize(); return; }

    pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc failed");
    if (pages) {
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        buf = pages + 4096 - tight_sz;
        memset(buf, 0xA5, tight_sz);

        hr = IWICImagingFactory_CreateStream(fac, &stm);
        if (SUCCEEDED(hr)) hr = IWICStream_InitializeFromMemory(stm, (BYTE *)png2x2, sizeof(png2x2));
        if (SUCCEEDED(hr)) hr = IWICImagingFactory_CreateDecoderFromStream(fac, (IStream *)stm, NULL, WICDecodeMetadataCacheOnLoad, &dec);
        if (SUCCEEDED(hr)) hr = IWICBitmapDecoder_GetFrame(dec, 0, &frm);
        CHECK(SUCCEEDED(hr) && frm != NULL, "WIC PNG decode setup hr=%#lx", (unsigned long)hr);
        if (frm) {
            hr = IWICBitmapFrameDecode_CopyPixels(frm, NULL, stride, tight_sz, buf);
            CHECK(SUCCEEDED(hr), "tight PNG CopyPixels hr=%#lx", (unsigned long)hr);
            /* Verify row 0 padding bytes [rb..stride) were not clobbered */
            CHECK(buf[rb] == 0xA5 && buf[stride - 1] == 0xA5,
                  "row 0 padding clobbered: buf[%u]=%#x buf[%u]=%#x", rb, buf[rb], stride - 1, buf[stride - 1]);
            IWICBitmapFrameDecode_Release(frm);
        }
        if (dec) IWICBitmapDecoder_Release(dec);
        if (stm) IWICStream_Release(stm);
        VirtualFree(pages, 0, MEM_RELEASE);
    }
    IWICImagingFactory_Release(fac);
    CoUninitialize();
}

/* ---- 4. Shared Edit control, Menu MBI/MFS_HILITE, IMM CPS_COMPLETE, SetFocus hidden parent ---- */
static WNDPROC g_orig_edit = NULL;
static int g_ime_start = 0, g_ime_comp = 0, g_ime_end = 0;
static int g_mbi_checked = 0, g_mbi_hwnd_null = 0, g_mbi_focused = 0;

static LRESULT CALLBACK edit_sub_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_IME_STARTCOMPOSITION) g_ime_start++;
    else if (msg == WM_IME_COMPOSITION) g_ime_comp++;
    else if (msg == WM_IME_ENDCOMPOSITION) g_ime_end++;
    else if (msg == WM_ENTERIDLE && lp) {
        HWND ctx = (HWND)lp;
        MENUBARINFO mbi;
        memset(&mbi, 0, sizeof(mbi));
        mbi.cbSize = sizeof(mbi);
        if (GetMenuBarInfo(ctx, OBJID_CLIENT, 0, &mbi)) {
            g_mbi_checked++;
            if (mbi.hwndMenu == NULL) g_mbi_hwnd_null++;
            if (mbi.fBarFocused && mbi.fFocused) g_mbi_focused++;
        }
        memset(&mbi, 0, sizeof(mbi));
        mbi.cbSize = sizeof(mbi);
        if (GetMenuBarInfo(ctx, OBJID_CLIENT, 1, &mbi)) {
            g_mbi_checked++;
            if (mbi.hwndMenu == NULL) g_mbi_hwnd_null++;
            if (mbi.fBarFocused && !mbi.fFocused) g_mbi_focused++;
        }
        EndMenu();
    }
    return CallWindowProcA(g_orig_edit, hwnd, msg, wp, lp);
}

static void test_edit_menu_imm_focus(void)
{
    HINSTANCE hi = GetModuleHandleA(NULL);
    WNDCLASSA wc;
    HWND parent, ed, prev_focus;
    RECT rc;
    LRESULT lr;
    char buf[64];
    HMODULE himm = LoadLibraryA("imm32.dll");
    typedef HIMC (WINAPI *pImmGetContext)(HWND);
    typedef BOOL (WINAPI *pImmReleaseContext)(HWND, HIMC);
    typedef BOOL (WINAPI *pImmSetCompA)(HIMC, DWORD, LPCVOID, DWORD, LPCVOID, DWORD);
    typedef BOOL (WINAPI *pImmNotifyIME)(HIMC, DWORD, DWORD, DWORD);

    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = hi;
    wc.lpszClassName = "Wave1305Parent";
    RegisterClassA(&wc);

    /* 4a: SetFocus on child of inactive hidden top-level window activates parent and returns non-NULL */
    SetFocus(NULL);
    parent = CreateWindowA("Wave1305Parent", "P", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, hi, NULL);
    ed = CreateWindowA("Edit", "Test", WS_CHILD | WS_BORDER | ES_AUTOHSCROLL, 0, 0, 120, 30, parent, (HMENU)101, hi, NULL);
    CHECK(parent != NULL && ed != NULL, "CreateWindow parent/edit");
    prev_focus = SetFocus(ed);
    CHECK(prev_focus == parent, "SetFocus(child of hidden inactive parent) returned %p expected %p", prev_focus, parent);
    CHECK(GetActiveWindow() == parent && GetFocus() == ed, "active=%p focus=%p", GetActiveWindow(), GetFocus());

    /* 4b: WM_CHAR / EM_SETSEL / WM_SIZE return 1; EM_SCROLL returns 0 when 0 lines moved */
    CHECK(SendMessageA(ed, WM_CHAR, 'X', 1) == 1, "WM_CHAR should return 1");
    CHECK(SendMessageA(ed, EM_SETSEL, 0, -1) == 1, "EM_SETSEL should return 1");
    CHECK(SendMessageA(ed, WM_SIZE, 0, MAKELPARAM(120, 30)) == 1, "WM_SIZE should return 1");
    CHECK(SendMessageA(ed, EM_SCROLL, SB_LINEDOWN, 0) == 0, "EM_SCROLL on single-line should return 0");

    /* 4c: WS_BORDER-only 1x1 Edit keeps 1x1 client rect (WM_NCCALCSIZE returns 0) */
    {
        HWND e1 = CreateWindowA("Edit", "", WS_CHILD | WS_BORDER, 0, 0, 1, 1, parent, (HMENU)102, hi, NULL);
        GetClientRect(e1, &rc);
        CHECK(rc.right == 1 && rc.bottom == 1, "1x1 WS_BORDER edit client=%ldx%ld expected 1x1",
              (long)rc.right, (long)rc.bottom);
        DestroyWindow(e1);
    }

    /* 4d: ES_MULTILINE WM_GETDLGCODE == 0x8d, EM_SETPASSWORDCHAR works & returns 1, EM_GETRECT floors to tmHeight */
    {
        HWND ml = CreateWindowA("Edit", "a\r\nb", WS_CHILD | ES_MULTILINE | ES_AUTOVSCROLL, 0, 0, 100, 55, parent, (HMENU)103, hi, NULL);
        MSG dummy;
        HDC dc = GetDC(ml);
        TEXTMETRICA tm;
        HFONT hf = (HFONT)SendMessageA(ml, WM_GETFONT, 0, 0);
        HFONT oldf = (HFONT)SelectObject(dc, hf ? hf : GetStockObject(SYSTEM_FONT));
        GetTextMetricsA(dc, &tm);
        SelectObject(dc, oldf);
        ReleaseDC(ml, dc);

        memset(&dummy, 0, sizeof(dummy));
        dummy.message = WM_KEYDOWN;
        dummy.wParam = VK_RETURN;
        lr = SendMessageA(ml, WM_GETDLGCODE, 0, (LPARAM)&dummy);
        CHECK(lr == 0x8d, "multiline WM_GETDLGCODE=%#lx expected 0x8d", (unsigned long)lr);
        CHECK(SendMessageA(ml, EM_SETPASSWORDCHAR, '*', 0) == 1, "multiline EM_SETPASSWORDCHAR return");
        CHECK(SendMessageA(ml, EM_GETPASSWORDCHAR, 0, 0) == '*', "multiline EM_GETPASSWORDCHAR");
        CHECK(SendMessageA(ml, EM_SETPASSWORDCHAR, 0, 0) == 1, "multiline EM_SETPASSWORDCHAR clear");
        SendMessageA(ml, EM_GETRECT, 0, (LPARAM)&rc);
        CHECK(tm.tmHeight > 0 && ((rc.bottom - rc.top) % tm.tmHeight) == 0,
              "multiline EM_GETRECT height=%ld not multiple of tmHeight=%ld",
              (long)(rc.bottom - rc.top), (long)tm.tmHeight);
        DestroyWindow(ml);
    }

    /* 4e: EM_SETIMESTATUS / EM_GETIMESTATUS + ImmSetCompositionStringA + CPS_COMPLETE */
    CHECK(SendMessageA(ed, EM_GETIMESTATUS, 1 /* EMSIS_COMPOSITIONSTRING */, 0) == 0, "init EM_GETIMESTATUS");
    CHECK(SendMessageA(ed, EM_SETIMESTATUS, 1, 0xFFFFFFFFu) == 1, "EM_SETIMESTATUS all");
    CHECK(SendMessageA(ed, EM_GETIMESTATUS, 1, 0) == 0xFFFF, "EM_GETIMESTATUS mask16");
    CHECK(SendMessageA(ed, EM_GETIMESTATUS, 99, 0) == 1, "EM_GETIMESTATUS invalid type");
    CHECK(SendMessageA(ed, EM_SETIMESTATUS, 1, 0) == 1, "EM_SETIMESTATUS reset");

    g_orig_edit = (WNDPROC)SetWindowLongPtrA(ed, GWLP_WNDPROC, (LONG_PTR)edit_sub_proc);
    if (himm) {
        pImmGetContext fnGet = (pImmGetContext)GetProcAddress(himm, "ImmGetContext");
        pImmReleaseContext fnRel = (pImmReleaseContext)GetProcAddress(himm, "ImmReleaseContext");
        pImmSetCompA fnSet = (pImmSetCompA)GetProcAddress(himm, "ImmSetCompositionStringA");
        pImmNotifyIME fnNotify = (pImmNotifyIME)GetProcAddress(himm, "ImmNotifyIME");
        HIMC himc = fnGet ? fnGet(ed) : NULL;
        CHECK(himc != NULL, "ImmGetContext");
        if (himc && fnSet && fnNotify) {
            MSG msg;
            CHECK(fnSet(himc, SCS_SETSTR, "Wine", 4, NULL, 0), "ImmSetCompositionStringA");
            g_ime_start = g_ime_comp = g_ime_end = 0;
            CHECK(fnNotify(himc, NI_COMPOSITIONSTR, CPS_COMPLETE, 0), "ImmNotifyIME CPS_COMPLETE");
            while (PeekMessageA(&msg, 0, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
            CHECK(g_ime_start == 1 && g_ime_comp == 1 && g_ime_end == 1,
                  "CPS_COMPLETE IME seq start=%d comp=%d end=%d", g_ime_start, g_ime_comp, g_ime_end);
        }
        if (himc && fnRel) fnRel(ed, himc);

        /* 4e2: ES_READONLY Edit must ignore WM_IME_COMPOSITION with EIMES_GETCOMPSTRATONCE */
        {
            HWND ro = CreateWindowA("Edit", "Keep", WS_CHILD | ES_READONLY, 0, 0, 100, 25, parent, (HMENU)104, hi, NULL);
            HIMC rh = fnGet ? fnGet(ro) : NULL;
            char rbuf[32];
            SendMessageA(ro, EM_SETIMESTATUS, 1 /* EMSIS_COMPOSITIONSTRING */, 1 /* EIMES_GETCOMPSTRATONCE */);
            if (rh && fnSet && fnNotify) {
                MSG msg;
                fnSet(rh, SCS_SETSTR, "Drop", 4, NULL, 0);
                fnNotify(rh, NI_COMPOSITIONSTR, CPS_COMPLETE, 0);
                while (PeekMessageA(&msg, 0, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
            }
            if (rh && fnRel) fnRel(ro, rh);
            rbuf[0] = 0;
            GetWindowTextA(ro, rbuf, sizeof(rbuf));
            CHECK(strcmp(rbuf, "Keep") == 0, "ES_READONLY Edit modified by IME: '%s'", rbuf);
            DestroyWindow(ro);
        }
        FreeLibrary(himm);
    }

    /* 4f: WM_CONTEXTMENU -> GetMenuBarInfo(OBJID_CLIENT, 0/1) has mbi.hwndMenu == NULL; bad mbi ptr fails cleanly */
    SetLastError(0);
    CHECK(!GetMenuBarInfo(parent, OBJID_MENU, 0, (MENUBARINFO *)(ULONG_PTR)0x10) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "GetMenuBarInfo(bad ptr) expected FALSE + ERROR_INVALID_PARAMETER, got gle=%lu", (unsigned long)GetLastError());
    ShowWindow(parent, SW_SHOW);
    ShowWindow(ed, SW_SHOW);
    SendMessageA(ed, WM_CONTEXTMENU, (WPARAM)ed, MAKELPARAM(10, 10));
    CHECK(g_mbi_checked == 2 && g_mbi_hwnd_null == 2 && g_mbi_focused == 2,
          "context menu MBI checked=%d null=%d focused=%d", g_mbi_checked, g_mbi_hwnd_null, g_mbi_focused);

    /* 4g: v5 user32 Edit WM_DESTROY returns 0 and WM_NCDESTROY clears WM_GETTEXT */
    SetWindowLongPtrA(ed, GWLP_WNDPROC, (LONG_PTR)g_orig_edit);
    SendMessageA(ed, WM_SETTEXT, 0, (LPARAM)"Keep");
    CHECK(SendMessageA(ed, WM_DESTROY, 0, 0) == 0, "v5 Edit WM_DESTROY expected 0");
    SendMessageA(ed, WM_NCDESTROY, 0, 0);
    buf[0] = 'Z'; buf[1] = 0;
    lr = SendMessageA(ed, WM_GETTEXT, sizeof(buf), (LPARAM)buf);
    CHECK(lr == 0 && buf[0] == '\0', "v5 Edit WM_NCDESTROY should clear text, got len=%ld '%s'", (long)lr, buf);

    DestroyWindow(parent);
    UnregisterClassA("Wave1305Parent", hi);
}

int main(void)
{
    test_gdi_stock_objects();
    test_gdi_aa_ramp();
    test_gdiplus_parity();
    test_wic_png_tight_copy_pixels();
    test_edit_menu_imm_focus();

    if (failures) {
        fprintf(stderr, "WAVE_1305 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("WAVE_1305 OK\n");
    return 0;
}
