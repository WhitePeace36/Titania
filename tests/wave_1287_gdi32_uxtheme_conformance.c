/* Wave 1287: Win11 26100 uxtheme + gdi32 conformance fixes:
 *  1. user32 v6 actctx + comctl32 first-time control class lookup (SysAnimate32).
 *  2. uxtheme DefWindowProcA/W hook for dialog WM_CTLCOLOR* (except WM_CTLCOLORDLG).
 *  3. gdi32 GetObjectA/W ERROR_INVALID_PARAMETER on deleted valid-type GDI handles (while leaving
 *     LastError unchanged on bogus handles like 0xdeadbeef).
 *  4. gdi32 Arc sweep direction unaffected by SetWorldTransform Y-reflection.
 *  5. gdi32 StretchBlt (BLACKONWHITE/WHITEONBLACK merge + dw==1 exception, double-negative origin,
 *     1:1 out-of-bounds src clip-before-flip) and StretchDIBits (top-down DIB ySrc + merge + flip).
 *  6. gdi32 SetPixel non-COPYPEN color quantization on 16-bpp DIB + ExtFloodFill seed check. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { printf("FAIL(%d): ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } \
} while (0)

static void test_v6_comctl32_first_class(void)
{
    static const char manifest[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <dependency><dependentAssembly>\r\n"
        "    <assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\"\r\n"
        "      version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>\r\n"
        "  </dependentAssembly></dependency>\r\n"
        "</assembly>\r\n";
    char tmpdir[MAX_PATH], mpath[MAX_PATH];
    DWORD n = GetTempPathA(sizeof tmpdir, tmpdir);
    CHECK(n > 0 && n < sizeof tmpdir, "GetTempPathA");
    snprintf(mpath, sizeof mpath, "%sw1287_cc6_%lu.manifest", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA manifest gle=%lu", GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    WriteFile(hf, manifest, (DWORD)(sizeof manifest - 1), &wr, NULL);
    CloseHandle(hf);

    ACTCTXA ac = { sizeof ac };
    ac.lpSource = mpath;
    HANDLE hctx = CreateActCtxA(&ac);
    CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxA gle=%lu", GetLastError());
    if (hctx != INVALID_HANDLE_VALUE) {
        ULONG_PTR cookie = 0;
        CHECK(ActivateActCtx(hctx, &cookie), "ActivateActCtx gle=%lu", GetLastError());
        SetLastError(0);
        HWND h = CreateWindowExA(0, "SysAnimate32", "anim", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
        CHECK(h != NULL, "CreateWindowExA(SysAnimate32) under v6 actctx gle=%lu", GetLastError());
        if (h) DestroyWindow(h);
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(hctx);
    }
    DeleteFileA(mpath);
}

static INT_PTR CALLBACK dlg_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)h; (void)w; (void)l;
    return m == WM_INITDIALOG ? TRUE : FALSE;
}

static void test_uxtheme_defwndproc_and_getobject(void)
{
    struct {
        DLGTEMPLATE dt;
        WORD menu, cls, title;
    } tpl;
    memset(&tpl, 0, sizeof tpl);
    tpl.dt.style = WS_POPUP | WS_VISIBLE;
    tpl.dt.cx = 100;
    tpl.dt.cy = 100;

    HWND dlg = CreateDialogIndirectParamA(NULL, &tpl.dt, NULL, dlg_proc, 0);
    CHECK(dlg != NULL, "CreateDialogIndirectParamA gle=%lu", GetLastError());
    if (!dlg) return;

    HWND child = CreateWindowExA(0, "Static", "s", WS_CHILD | WS_VISIBLE, 4, 4, 40, 20, dlg, NULL, NULL, NULL);
    CHECK(child != NULL, "CreateWindowExA(Static)");

    HMODULE hUx = LoadLibraryA("uxtheme.dll");
    typedef HRESULT (WINAPI *pfn_etdt)(HWND, DWORD);
    pfn_etdt pEnableThemeDialogTexture = hUx ? (pfn_etdt)GetProcAddress(hUx, "EnableThemeDialogTexture") : NULL;
    CHECK(pEnableThemeDialogTexture != NULL, "GetProcAddress(EnableThemeDialogTexture)");
    if (!pEnableThemeDialogTexture) { DestroyWindow(dlg); return; }
    HRESULT hr = pEnableThemeDialogTexture(dlg, 6 /* ETDT_ENABLETAB */);
    CHECK(hr == S_OK, "EnableThemeDialogTexture hr=0x%08lx", (unsigned long)hr);

    HDC hdc = GetDC(dlg);
    SendMessageW(dlg, WM_ERASEBKGND, (WPARAM)hdc, 0);
    ReleaseDC(dlg, hdc);

    HDC chdc = GetDC(child);
    static const UINT hooked_msgs[] = { WM_CTLCOLORMSGBOX, WM_CTLCOLORBTN, WM_CTLCOLORSTATIC };
    HBRUSH sys_face = GetSysColorBrush(COLOR_BTNFACE);
    HBRUSH themed_br = NULL;
    for (size_t i = 0; i < sizeof hooked_msgs / sizeof *hooked_msgs; i++) {
        UINT m = hooked_msgs[i];
        HBRUSH br = (HBRUSH)SendMessageW(dlg, m, (WPARAM)chdc, (LPARAM)child);
        CHECK(br != NULL && br != sys_face, "SendMessageW(0x%x) expected themed brush, got %p", m, (void *)br);
        HBRUSH dw = (HBRUSH)DefWindowProcW(dlg, m, (WPARAM)chdc, (LPARAM)child);
        HBRUSH da = (HBRUSH)DefWindowProcA(dlg, m, (WPARAM)chdc, (LPARAM)child);
        CHECK(dw == br, "DefWindowProcW(0x%x) got %p want %p", m, (void *)dw, (void *)br);
        CHECK(da == br, "DefWindowProcA(0x%x) got %p want %p", m, (void *)da, (void *)br);
        themed_br = br;
    }

    /* WM_CTLCOLORDLG must NOT be hooked by DefWindowProcA/W */
    HBRUSH dlg_br = (HBRUSH)SendMessageW(dlg, WM_CTLCOLORDLG, (WPARAM)chdc, (LPARAM)dlg);
    CHECK(dlg_br != NULL && dlg_br != sys_face, "WM_CTLCOLORDLG SendMessageW");
    CHECK((HBRUSH)DefWindowProcW(dlg, WM_CTLCOLORDLG, (WPARAM)chdc, (LPARAM)dlg) != dlg_br, "DefWindowProcW WM_CTLCOLORDLG not hooked");
    CHECK((HBRUSH)DefWindowProcA(dlg, WM_CTLCOLORDLG, (WPARAM)chdc, (LPARAM)dlg) != dlg_br, "DefWindowProcA WM_CTLCOLORDLG not hooked");

    /* Deleting a brush then calling GetObjectA/W must set ERROR_INVALID_PARAMETER */
    (void)themed_br;
    HBRUSH br = CreateSolidBrush(RGB(10, 20, 30));
    CHECK(br != NULL && DeleteObject(br), "CreateSolidBrush/DeleteObject");
    LOGBRUSH lb;
    SetLastError(0xdeadbeefu);
    CHECK(GetObjectA(br, sizeof lb, &lb) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetObjectA(deleted brush) gle=%lu", GetLastError());
    SetLastError(0xdeadbeefu);
    CHECK(GetObjectW(br, sizeof lb, &lb) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetObjectW(deleted brush) gle=%lu", GetLastError());

    HPEN pen = CreatePen(PS_SOLID, 1, RGB(1, 2, 3));
    CHECK(pen != NULL && DeleteObject(pen), "CreatePen/DeleteObject");
    LOGPEN lp;
    SetLastError(0xdeadbeefu);
    CHECK(GetObjectA(pen, sizeof lp, &lp) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetObjectA(deleted pen) gle=%lu", GetLastError());

    /* Bogus non-GDI handle leaves LastError untouched */
    SetLastError(0xdeadbeefu);
    CHECK(GetObjectW((HGDIOBJ)(uintptr_t)0xdeadbeefu, 0, NULL) == 0 && GetLastError() == 0xdeadbeefu,
          "GetObjectW(0xdeadbeef) gle=0x%lx", GetLastError());

    ReleaseDC(child, chdc);
    DestroyWindow(dlg);
}

static void test_arc_flipped_world_transform(void)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = 64;
    bi.bmiHeader.biHeight = 64;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    uint32_t *bits = NULL;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    HBITMAP oldb = (HBITMAP)SelectObject(dc, bmp);
    HPEN pen = CreatePen(PS_SOLID, 1, 0x111111);
    HPEN oldp = (HPEN)SelectObject(dc, pen);

    SetGraphicsMode(dc, GM_ADVANCED);
    SetArcDirection(dc, AD_CLOCKWISE);
    XFORM xf = { 1.0f, 0.0f, 0.0f, -1.0f, 0.0f, 35.0f };
    CHECK(SetWorldTransform(dc, &xf), "SetWorldTransform");

    memset(bits, 0, 64 * 64 * 4);
    CHECK(Arc(dc, 10, 10, 40, 25, 20, 0, 0, 14), "Arc");

    for (unsigned y = 9; y <= 26; y++) {
        for (unsigned x = 9; x <= 41; x++) {
            uint32_t c = bits[(64 - 1 - y) * 64 + x];
            if (x < 10 || y < 10 || x > 40 || y > 25 || (x < 22 && y > 19))
                CHECK(c == 0, "Arc reflected unexpected pixel 0x%08x at (%u,%u)", c, x, y);
            if ((x == 25 && (y == 10 || y == 25)) || ((x == 10 || x == 40) && (y == 17 || y == 18)))
                CHECK(c == 0x111111u, "Arc reflected missing pixel 0x%08x at (%u,%u)", c, x, y);
        }
    }

    SelectObject(dc, oldp);
    DeleteObject(pen);
    SelectObject(dc, oldb);
    DeleteObject(bmp);
    DeleteDC(dc);
}

static void test_stretch_blt_and_dibits(void)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = 16;
    bi.bmiHeader.biHeight = -16;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    uint32_t *sbuf = NULL, *dbuf = NULL;
    HDC hdcSrc = CreateCompatibleDC(NULL), hdcDst = CreateCompatibleDC(NULL);
    HBITMAP bSrc = CreateDIBSection(hdcSrc, &bi, DIB_RGB_COLORS, (void **)&sbuf, NULL, 0);
    HBITMAP bDst = CreateDIBSection(hdcDst, &bi, DIB_RGB_COLORS, (void **)&dbuf, NULL, 0);
    HBITMAP oSrc = (HBITMAP)SelectObject(hdcSrc, bSrc), oDst = (HBITMAP)SelectObject(hdcDst, bDst);

    /* 1. StretchBlt BLACKONWHITE downscale + dw==1 exception */
    memset(sbuf, 0, 16 * 16 * 4);
    sbuf[0] = 0xCAFED00Du; sbuf[1] = 0xFEEDFACEu;
    sbuf[16] = 0xFEDCBA98u; sbuf[17] = 0x76543210u;

    memset(dbuf, 0, 16 * 16 * 4);
    StretchBlt(hdcDst, 0, 0, 1, 1, hdcSrc, 0, 0, 2, 2, SRCCOPY);
    CHECK(dbuf[0] == 0xCAFED00Du, "StretchBlt 2x2->1x1 got 0x%08x", dbuf[0]);

    /* Double-negative origin: covers [-1,1)x[-1,1), only (0,0) written */
    memset(dbuf, 0, 16 * 16 * 4);
    StretchBlt(hdcDst, 1, 1, -2, -2, hdcSrc, 1, 1, -2, -2, SRCCOPY);
    CHECK(dbuf[0] == 0xCAFED00Du && dbuf[1] == 0 && dbuf[16] == 0,
          "StretchBlt double-neg got {%08x,%08x,%08x}", dbuf[0], dbuf[1], dbuf[16]);

    memset(sbuf, 0, 16 * 16 * 4);
    sbuf[0] = 0x0000FF00u; sbuf[1] = 0x0000F0F0u; sbuf[2] = 0x0000CCCCu; sbuf[3] = 0x0000AAAAu;
    sbuf[16] = 0xFEDCBA98u; sbuf[17] = 0x76543210u;

    memset(dbuf, 0, 16 * 16 * 4);
    StretchBlt(hdcDst, 0, 0, 1, 1, hdcSrc, 0, 0, 4, 1, SRCCOPY);
    CHECK(dbuf[0] == (sbuf[0] & sbuf[1] & sbuf[2]), "BLACKONWHITE 4->1 got 0x%08x", dbuf[0]);

    memset(dbuf, 0, 16 * 16 * 4);
    StretchBlt(hdcDst, 0, 0, 1, 1, hdcSrc, 2, 0, -2, 1, SRCCOPY);
    CHECK(dbuf[0] == (sbuf[1] & sbuf[2]), "BLACKONWHITE -2->1 got 0x%08x", dbuf[0]);

    memset(dbuf, 0, 16 * 16 * 4);
    StretchBlt(hdcDst, 0, 0, 2, 1, hdcSrc, 0, 0, 4, 1, SRCCOPY);
    CHECK(dbuf[0] == (sbuf[0] & sbuf[1]) && dbuf[1] == (sbuf[2] & sbuf[3]),
          "BLACKONWHITE 4->2 got {%08x,%08x}", dbuf[0], dbuf[1]);

    SetStretchBltMode(hdcDst, WHITEONBLACK);
    memset(dbuf, 0, 16 * 16 * 4);
    StretchBlt(hdcDst, 0, 0, 2, 1, hdcSrc, 0, 0, 4, 1, SRCCOPY);
    CHECK(dbuf[0] == (sbuf[0] | sbuf[1]) && dbuf[1] == (sbuf[2] | sbuf[3]),
          "WHITEONBLACK 4->2 got {%08x,%08x}", dbuf[0], dbuf[1]);
    SetStretchBltMode(hdcDst, BLACKONWHITE);

    /* 1:1 flipped out-of-bounds src clip-before-flip */
    memset(dbuf, 0, 16 * 16 * 4);
    StretchBlt(hdcDst, 0, 0, 8, 8, hdcSrc, 2, 2, -8, -8, SRCCOPY);
    CHECK(dbuf[119] == 0x0000FF00u && dbuf[118] == 0x0000F0F0u && dbuf[117] == 0x0000CCCCu && dbuf[102] == 0x76543210u,
          "StretchBlt flip-clip got {%08x,%08x,%08x,%08x}", dbuf[117], dbuf[118], dbuf[119], dbuf[102]);

    /* 2. StretchDIBits on 2x2 top-down DIB */
    BITMAPINFO bi2;
    memset(&bi2, 0, sizeof bi2);
    bi2.bmiHeader.biSize = sizeof bi2.bmiHeader;
    bi2.bmiHeader.biWidth = 2;
    bi2.bmiHeader.biHeight = -2;
    bi2.bmiHeader.biPlanes = 1;
    bi2.bmiHeader.biBitCount = 32;
    bi2.bmiHeader.biCompression = BI_RGB;

    uint32_t *d2 = NULL;
    HBITMAP bDst2 = CreateDIBSection(hdcDst, &bi2, DIB_RGB_COLORS, (void **)&d2, NULL, 0);
    SelectObject(hdcDst, bDst2);
    uint32_t src2[4] = { 0xCAFED00Du, 0xFEEDFACEu, 0xFEDCBA98u, 0x76543210u };

    memset(d2, 0, 16);
    StretchDIBits(hdcDst, 0, 0, 1, 1, 0, 0, 1, 1, src2, &bi2, DIB_RGB_COLORS, SRCCOPY);
    CHECK(d2[0] == 0xCAFED00Du && d2[1] == 0, "StretchDIBits 1:1 top-down got 0x%08x", d2[0]);

    memset(d2, 0, 16);
    StretchDIBits(hdcDst, 0, 0, 2, 2, 0, 0, 1, 1, src2, &bi2, DIB_RGB_COLORS, SRCCOPY);
    CHECK(d2[0] == 0xFEDCBA98u && d2[3] == 0xFEDCBA98u, "StretchDIBits 1x1->2x2 top-down got 0x%08x", d2[0]);

    memset(d2, 0, 16);
    StretchDIBits(hdcDst, 0, 0, 1, 1, 0, 0, 2, 2, src2, &bi2, DIB_RGB_COLORS, SRCCOPY);
    CHECK(d2[0] == (src2[0] & src2[1] & src2[2] & src2[3]), "StretchDIBits 2x2->1x1 AND got 0x%08x", d2[0]);

    memset(d2, 0, 16);
    StretchDIBits(hdcDst, 1, 1, -2, -2, 1, 1, 2, 2, src2, &bi2, DIB_RGB_COLORS, SRCCOPY);
    CHECK(d2[0] == 0 && d2[1] == 0 && d2[2] == 0xFEEDFACEu && d2[3] == 0,
          "StretchDIBits flip-clip got {%08x,%08x,%08x,%08x}", d2[0], d2[1], d2[2], d2[3]);

    SelectObject(hdcSrc, oSrc);
    SelectObject(hdcDst, oDst);
    DeleteObject(bSrc);
    DeleteObject(bDst);
    DeleteObject(bDst2);
    DeleteDC(hdcSrc);
    DeleteDC(hdcDst);
}

static void test_setpixel_quantize_and_floodfill(void)
{
    /* 16-bpp RGB565 DIB: SetPixel with non-COPYPEN ROP2 must still return quantized color */
    struct {
        BITMAPINFOHEADER bih;
        DWORD masks[3];
    } bi565;
    memset(&bi565, 0, sizeof bi565);
    bi565.bih.biSize = sizeof bi565.bih;
    bi565.bih.biWidth = 8;
    bi565.bih.biHeight = -8;
    bi565.bih.biPlanes = 1;
    bi565.bih.biBitCount = 16;
    bi565.bih.biCompression = BI_BITFIELDS;
    bi565.masks[0] = 0xF800; bi565.masks[1] = 0x07E0; bi565.masks[2] = 0x001F;

    void *bits = NULL;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateDIBSection(dc, (BITMAPINFO *)&bi565, DIB_RGB_COLORS, &bits, NULL, 0);
    HBITMAP oldb = (HBITMAP)SelectObject(dc, bmp);

    SetROP2(dc, R2_COPYPEN);
    COLORREF c_copy = SetPixel(dc, 0, 0, RGB(0x80, 0x80, 0x80));
    COLORREF g_copy = GetPixel(dc, 0, 0);
    CHECK(c_copy == g_copy, "COPYPEN SetPixel=0x%08lx GetPixel=0x%08lx", (unsigned long)c_copy, (unsigned long)g_copy);

    SetROP2(dc, R2_XORPEN);
    COLORREF c_xor = SetPixel(dc, 0, 1, RGB(0x80, 0x80, 0x80));
    CHECK(c_xor == g_copy, "XORPEN SetPixel=0x%08lx want quantized 0x%08lx", (unsigned long)c_xor, (unsigned long)g_copy);

    /* ExtFloodFill on 1-bpp monochrome DDB must return FALSE when seed != green */
    HBITMAP ddb = CreateBitmap(16, 16, 1, 1, NULL);
    SelectObject(dc, ddb);
    SetROP2(dc, R2_COPYPEN);
    HBRUSH red = CreateSolidBrush(RGB(0xff, 0, 0));
    HBRUSH oldbr = (HBRUSH)SelectObject(dc, red);
    CHECK(!ExtFloodFill(dc, 4, 4, RGB(0, 0xff, 0), FLOODFILLSURFACE),
          "ExtFloodFill on 1-bpp DDB with non-matching green must return FALSE");

    /* ExtFloodFill on 32-bpp DIB matching seed must return TRUE and paint */
    BITMAPINFO bi32;
    memset(&bi32, 0, sizeof bi32);
    bi32.bmiHeader.biSize = sizeof bi32.bmiHeader;
    bi32.bmiHeader.biWidth = 16;
    bi32.bmiHeader.biHeight = -16;
    bi32.bmiHeader.biPlanes = 1;
    bi32.bmiHeader.biBitCount = 32;
    bi32.bmiHeader.biCompression = BI_RGB;
    uint32_t *px32 = NULL;
    HBITMAP b32 = CreateDIBSection(dc, &bi32, DIB_RGB_COLORS, (void **)&px32, NULL, 0);
    SelectObject(dc, b32);
    for (int i = 0; i < 16 * 16; i++) px32[i] = 0x0000FF00u; /* RGB(0, 255, 0) */
    CHECK(ExtFloodFill(dc, 4, 4, RGB(0, 0xff, 0), FLOODFILLSURFACE), "ExtFloodFill on 32-bpp DIB");
    CHECK((px32[4 * 16 + 4] & 0xFFFFFFu) == 0x00FF0000u, "ExtFloodFill painted 0x%08x", px32[4 * 16 + 4]);

    SelectObject(dc, oldbr);
    DeleteObject(red);
    SelectObject(dc, oldb);
    DeleteObject(b32);
    DeleteObject(ddb);
    DeleteObject(bmp);
    DeleteDC(dc);
}

int main(void)
{
    test_v6_comctl32_first_class();
    test_uxtheme_defwndproc_and_getobject();
    test_arc_flipped_world_transform();
    test_stretch_blt_and_dibits();
    test_setpixel_quantize_and_floodfill();
    if (fails) {
        printf("WAVE_1287 FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1287 OK\n");
    return 0;
}
