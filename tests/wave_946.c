/*
 * Wave 946: Win11 10.0.26100 Sweep Pack 9 User32 + Menu + GDI32 parity tests
 *
 * Covers:
 *   1. User32: HWND_MESSAGE distinct root parent (GetParent/GetAncestor),
 *      CreateWindowExW/A(NULL class) -> ERROR_INVALID_PARAMETER,
 *      AdjustWindowRectExForDpi(dpi = -1) -> TRUE + GLE=87 + unscaled border,
 *      SendMessageTimeoutW/A bad flags (untouched result/GLE) & bad hwnd (zeroes result),
 *      SetPropW global atom registration -> RemovePropW second call leaves GLE unchanged.
 *   2. Menus: GetMenuItemInfoW/A bad HMENU -> ERROR_INVALID_PARAMETER (87),
 *      EnableMenuItem bad HMENU -> ERROR_INVALID_MENU_HANDLE (1401),
 *      DeleteMenu/RemoveMenu missing item -> FALSE with GLE unchanged.
 *   3. GDI32 Regions: CreateEllipticRgn & CreateRoundRectRgn exclusive right/bottom
 *      (incl. (0,0,0,0) -> (-1,-1,0,0)), CreatePolygonRgn mode/count validation &
 *      integer scanline bounding boxes (tri + pentagram), RectInRegion empty rect,
 *      SelectClipRgn invalid HRGN -> ERROR (0) without clearing clip.
 *   4. GDI32 DC/DIB/Blt/Objects: SetBkMode/SetROP2/SetStretchBltMode out-of-range storage,
 *      CreateDIBSection biSize/GLE parity, StretchBlt negative destination width origin,
 *      GetDIBits header query ret=1 & invalid biSize GLE unchanged,
 *      GetObjectW/A brush small cbBuffer, font EXTLOGFONTW/A > sizeof(LOGFONT),
 *      CreateCompatibleBitmap on DIB DC -> DIBSECTION, SelectObject(HPALETTE) -> GLE=1,
 *      GetObjectW GLE on valid unsupported handles vs invalid handles,
 *      DeleteObject(memDC) -> TRUE, GetStockObject(20) -> OBJ_COLORSPACE (14).
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

#define SENTINEL 0x55AA1234u

static LRESULT CALLBACK w946_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER + 1) return 0x1234;
    return DefWindowProcW(h, m, w, l);
}

static BOOL CALLBACK w946_enum_prop(HWND h, LPWSTR s, HANDLE d, ULONG_PTR lp)
{
    (void)h;
    if (!IS_INTRESOURCE(s) && wcscmp(s, L"Wave946PropStr") == 0 && d == (HANDLE)0x5678)
        (*(int *)lp)++;
    return TRUE;
}

static void test_user32(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    WNDCLASSEXW wc = { sizeof(wc) };
    wc.lpfnWndProc = w946_proc;
    wc.hInstance = hi;
    wc.lpszClassName = L"Wave946Cls";
    CHECK(RegisterClassExW(&wc) != 0, "RegisterClassExW");

    /* 1. HWND_MESSAGE distinct root parent */
    HWND desk = GetDesktopWindow();
    HWND hm = CreateWindowExW(0, L"Wave946Cls", L"M", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, hi, NULL);
    CHECK(hm != NULL, "CreateWindowExW HWND_MESSAGE");
    if (hm) {
        HWND p = GetParent(hm);
        HWND a1 = GetAncestor(hm, GA_PARENT);
        HWND a2 = GetAncestor(hm, GA_ROOT);
        HWND a3 = GetAncestor(hm, GA_ROOTOWNER);
        CHECK(p == NULL && a1 != NULL && a1 != desk && a1 != hm && a2 == hm && a3 == hm,
              "HWND_MESSAGE top: p=%p a1=%p a2=%p a3=%p desk=%p", p, a1, a2, a3, desk);
        CHECK(IsWindow(a1), "IsWindow(message_root)");
        SetLastError(SENTINEL);
        CHECK(GetAncestor(a1, GA_PARENT) == NULL && GetLastError() == SENTINEL, "GetAncestor(message_root) gle=%#lx", GetLastError());
        DestroyWindow(hm);
    }

    HWND hmc = CreateWindowExW(0, L"Wave946Cls", L"MC", WS_CHILD, 0, 0, 10, 10, HWND_MESSAGE, NULL, hi, NULL);
    CHECK(hmc != NULL, "CreateWindowExW HWND_MESSAGE WS_CHILD");
    if (hmc) {
        HWND p = GetParent(hmc);
        HWND a1 = GetAncestor(hmc, GA_PARENT);
        HWND a2 = GetAncestor(hmc, GA_ROOT);
        HWND a3 = GetAncestor(hmc, GA_ROOTOWNER);
        CHECK(p != NULL && p != desk && a1 == p && a2 == hmc && a3 == p,
              "HWND_MESSAGE child: p=%p a1=%p a2=%p a3=%p desk=%p", p, a1, a2, a3, desk);
        DestroyWindow(hmc);
    }

    /* 2. CreateWindowExW/A NULL class -> ERROR_INVALID_PARAMETER */
    SetLastError(SENTINEL);
    CHECK(CreateWindowExW(0, NULL, L"W", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hi, NULL) == NULL &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateWindowExW NULL class gle=%lu", GetLastError());
    SetLastError(SENTINEL);
    CHECK(CreateWindowExA(0, NULL, "A", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hi, NULL) == NULL &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateWindowExA NULL class gle=%lu", GetLastError());

    /* 3. AdjustWindowRectExForDpi with negative signed DPI */
    typedef BOOL (WINAPI *fn_AdjDpi)(LPRECT, DWORD, BOOL, DWORD, UINT);
    fn_AdjDpi pAdj = (fn_AdjDpi)(uintptr_t)GetProcAddress(GetModuleHandleA("user32.dll"), "AdjustWindowRectExForDpi");
    if (pAdj) {
        RECT rc = { 100, 100, 300, 250 };
        SetLastError(SENTINEL);
        BOOL ok = pAdj(&rc, WS_OVERLAPPEDWINDOW, FALSE, 0, (UINT)-1);
        CHECK(ok && GetLastError() == ERROR_INVALID_PARAMETER &&
              rc.left == 97 && rc.top == 97 && rc.right == 303 && rc.bottom == 253,
              "AdjDpi(-1): ok=%d gle=%lu rc=%ld,%ld,%ld,%ld",
              ok, GetLastError(), rc.left, rc.top, rc.right, rc.bottom);
    }

    /* 4. SendMessageTimeoutW/A bad flags & bad hwnd */
    HWND hw = CreateWindowExW(0, L"Wave946Cls", L"T", WS_POPUP, 0, 0, 32, 32, NULL, NULL, hi, NULL);
    CHECK(hw != NULL, "create test window");
    if (hw) {
        DWORD_PTR res = 0xCAFEu;
        SetLastError(SENTINEL);
        LRESULT ok = SendMessageTimeoutW(hw, WM_NULL, 0, 0, 0xFFFFu, 10, &res);
        CHECK(!ok && GetLastError() == SENTINEL && res == 0xCAFEu,
              "SMTOW bad_flags ok=%ld gle=%#lx res=%#lx", (long)ok, GetLastError(), (unsigned long)res);

        res = 0xCAFEu;
        SetLastError(SENTINEL);
        ok = SendMessageTimeoutA(hw, WM_NULL, 0, 0, 0xFFFFu, 10, &res);
        CHECK(!ok && GetLastError() == SENTINEL && res == 0xCAFEu,
              "SMTOA bad_flags ok=%ld gle=%#lx res=%#lx", (long)ok, GetLastError(), (unsigned long)res);

        res = 0xCAFEu;
        SetLastError(SENTINEL);
        ok = SendMessageTimeoutW((HWND)(uintptr_t)0xdeadbeefu, WM_NULL, 0, 0, SMTO_NORMAL, 10, &res);
        CHECK(!ok && GetLastError() == ERROR_INVALID_WINDOW_HANDLE && res == 0,
              "SMTOW bad_hwnd ok=%ld gle=%lu res=%#lx", (long)ok, GetLastError(), (unsigned long)res);

        /* 5. SetParent to/from HWND_MESSAGE */
        HWND oldp = SetParent(hw, HWND_MESSAGE);
        HWND msg_root = GetAncestor(hw, GA_PARENT);
        CHECK(oldp == desk && msg_root != NULL && msg_root != desk && IsWindow(msg_root),
              "SetParent(HWND_MESSAGE) oldp=%p msg_root=%p", oldp, msg_root);
        CHECK(SetParent(hw, NULL) == msg_root && GetAncestor(hw, GA_PARENT) == desk,
              "SetParent(NULL) back to desktop");

        /* 6. SetPropW global atom registration + overwrite + EnumPropsExW + zero-leak cleanup on DestroyWindow */
        CHECK(!SetPropW(hw, L"", (HANDLE)0x1234), "SetPropW empty name fails");
        CHECK(SetPropW(hw, L"Wave946PropStr", (HANDLE)0x1234), "SetPropW 1st");
        CHECK(SetPropW(hw, L"Wave946PropStr", (HANDLE)0x5678), "SetPropW overwrite");
        CHECK(SetPropW(hw, L"Wave946PropStr", (HANDLE)0x5678), "SetPropW 3rd overwrite (ref cap)");
        int seen_prop = 0;
        EnumPropsExW(hw, w946_enum_prop, (LPARAM)&seen_prop);
        CHECK(seen_prop == 1, "EnumPropsExW string prop pointer (seen=%d)", seen_prop);
        CHECK(RemovePropW(hw, L"Wave946PropStr") == (HANDLE)0x5678, "RemovePropW 1st");
        SetLastError(SENTINEL);
        CHECK(RemovePropW(hw, L"Wave946PropStr") == NULL && GetLastError() == SENTINEL,
              "RemovePropW 2nd gle=%#lx", GetLastError());
        SetLastError(SENTINEL);
        CHECK(GetPropW(hw, L"Wave946NeverExisted") == NULL && GetLastError() == ERROR_FILE_NOT_FOUND,
              "GetPropW never-added gle=%lu", GetLastError());

        DestroyWindow(hw);
        CHECK(GlobalFindAtomW(L"Wave946PropStr") == 0, "no leaked global atom after DestroyWindow");
    }
    UnregisterClassW(L"Wave946Cls", hi);
}

static void test_menus(void)
{
    HMENU hm = CreateMenu();
    HMENU hbad = (HMENU)(uintptr_t)0xdeadbeefu;
    CHECK(hm != NULL, "CreateMenu");
    if (!hm) return;

    MENUITEMINFOW mi = { sizeof(mi) };
    mi.fMask = MIIM_ID | MIIM_STRING;
    mi.wID = 101;
    mi.dwTypeData = (LPWSTR)L"One";
    CHECK(InsertMenuItemW(hm, 0, TRUE, &mi), "InsertMenuItemW");

    MENUITEMINFOW q = { sizeof(q) };
    q.fMask = MIIM_ID;
    SetLastError(SENTINEL);
    CHECK(!GetMenuItemInfoW(hbad, 0, TRUE, &q) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetMenuItemInfoW bad_hmenu gle=%lu", GetLastError());
    MENUITEMINFOA qa = { sizeof(qa) };
    qa.fMask = MIIM_ID;
    SetLastError(SENTINEL);
    CHECK(!GetMenuItemInfoA(hbad, 0, TRUE, &qa) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetMenuItemInfoA bad_hmenu gle=%lu", GetLastError());

    SetLastError(SENTINEL);
    CHECK(EnableMenuItem(hbad, 101, MF_BYCOMMAND | MF_GRAYED) == -1 &&
          GetLastError() == ERROR_INVALID_MENU_HANDLE,
          "EnableMenuItem bad_hmenu gle=%lu", GetLastError());

    SetLastError(SENTINEL);
    CHECK(!DeleteMenu(hm, 9999, MF_BYCOMMAND) && GetLastError() == SENTINEL,
          "DeleteMenu missing gle=%#lx", GetLastError());
    SetLastError(SENTINEL);
    CHECK(!RemoveMenu(hm, 9999, MF_BYCOMMAND) && GetLastError() == SENTINEL,
          "RemoveMenu missing gle=%#lx", GetLastError());

    DestroyMenu(hm);
}

static void test_gdi_regions(void)
{
    RECT bx;
    HRGN r = CreateEllipticRgn(0, 0, 20, 20);
    CHECK(r && GetRgnBox(r, &bx) == COMPLEXREGION &&
          bx.left == 0 && bx.top == 0 && bx.right == 19 && bx.bottom == 19,
          "ellip_norm box=%ld,%ld,%ld,%ld", bx.left, bx.top, bx.right, bx.bottom);
    if (r) DeleteObject(r);

    r = CreateEllipticRgn(0, 0, 0, 0);
    CHECK(r && GetRgnBox(r, &bx) == SIMPLEREGION &&
          bx.left == -1 && bx.top == -1 && bx.right == 0 && bx.bottom == 0,
          "ellip_empty box=%ld,%ld,%ld,%ld", bx.left, bx.top, bx.right, bx.bottom);
    if (r) DeleteObject(r);

    r = CreateEllipticRgn(20, 20, 0, 0);
    CHECK(r && GetRgnBox(r, &bx) == COMPLEXREGION &&
          bx.left == 0 && bx.top == 0 && bx.right == 19 && bx.bottom == 19,
          "ellip_inv box=%ld,%ld,%ld,%ld", bx.left, bx.top, bx.right, bx.bottom);
    if (r) DeleteObject(r);

    r = CreateRoundRectRgn(0, 0, 40, 30, 8, 8);
    CHECK(r && GetRgnBox(r, &bx) == COMPLEXREGION &&
          bx.left == 0 && bx.top == 0 && bx.right == 39 && bx.bottom == 29,
          "round_norm box=%ld,%ld,%ld,%ld", bx.left, bx.top, bx.right, bx.bottom);
    if (r) DeleteObject(r);

    r = CreateRoundRectRgn(0, 0, 0, 0, 4, 4);
    CHECK(r && GetRgnBox(r, &bx) == SIMPLEREGION &&
          bx.left == -1 && bx.top == -1 && bx.right == 0 && bx.bottom == 0,
          "round_empty box=%ld,%ld,%ld,%ld", bx.left, bx.top, bx.right, bx.bottom);
    if (r) DeleteObject(r);

    static const POINT tri[3] = { {0, 0}, {20, 0}, {10, 20} };
    static const POINT star[5] = { {20, 0}, {32, 38}, {0, 14}, {40, 14}, {8, 38} };
    r = CreatePolygonRgn(tri, 3, ALTERNATE);
    CHECK(r && GetRgnBox(r, &bx) == COMPLEXREGION &&
          bx.left == 0 && bx.top == 0 && bx.right == 20 && bx.bottom == 20,
          "poly_tri box=%ld,%ld,%ld,%ld", bx.left, bx.top, bx.right, bx.bottom);
    if (r) DeleteObject(r);

    r = CreatePolygonRgn(star, 5, ALTERNATE);
    CHECK(r && GetRgnBox(r, &bx) == COMPLEXREGION && !PtInRegion(r, 20, 20) &&
          bx.left == 0 && bx.top == 1 && bx.right == 40 && bx.bottom == 38,
          "poly_star_alt box=%ld,%ld,%ld,%ld", bx.left, bx.top, bx.right, bx.bottom);
    if (r) DeleteObject(r);

    r = CreatePolygonRgn(star, 5, WINDING);
    CHECK(r && GetRgnBox(r, &bx) == COMPLEXREGION && PtInRegion(r, 20, 20) &&
          bx.left == 0 && bx.top == 1 && bx.right == 40 && bx.bottom == 38,
          "poly_star_wind box=%ld,%ld,%ld,%ld", bx.left, bx.top, bx.right, bx.bottom);
    if (r) DeleteObject(r);

    CHECK(CreatePolygonRgn(tri, 0, ALTERNATE) == NULL, "poly cnt=0 -> NULL");
    CHECK(CreatePolygonRgn(tri, 1, ALTERNATE) == NULL, "poly cnt=1 -> NULL");
    CHECK(CreatePolygonRgn(tri, 3, 0) == NULL, "poly mode=0 -> NULL");
    CHECK(CreatePolygonRgn(tri, 3, 99) == NULL, "poly mode=99 -> NULL");

    HRGN rsim = CreateRectRgn(10, 20, 50, 60);
    RECT erc = { 20, 20, 20, 20 };
    CHECK(rsim && RectInRegion(rsim, &erc), "RectInRegion empty rect inside");
    if (rsim) DeleteObject(rsim);
}

static void test_gdi_dc_dib_obj(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    /* Mode setters store arbitrary values */
    CHECK(SetBkMode(dc, OPAQUE) != 0, "SetBkMode OPAQUE");
    CHECK(SetBkMode(dc, 0) == OPAQUE && GetBkMode(dc) == 0, "SetBkMode(0)");
    CHECK(SetBkMode(dc, 99) == 0 && GetBkMode(dc) == 99, "SetBkMode(99)");
    SetBkMode(dc, OPAQUE);

    SetROP2(dc, R2_WHITE);
    CHECK(SetROP2(dc, 0) == R2_WHITE && GetROP2(dc) == 0, "SetROP2(0)");
    CHECK(SetROP2(dc, 99) == 0 && GetROP2(dc) == 99, "SetROP2(99)");
    SetROP2(dc, R2_COPYPEN);

    SetStretchBltMode(dc, HALFTONE);
    CHECK(SetStretchBltMode(dc, 0) == HALFTONE && GetStretchBltMode(dc) == 0, "SetStretchBltMode(0)");
    CHECK(SetStretchBltMode(dc, 99) == 0 && GetStretchBltMode(dc) == 99, "SetStretchBltMode(99)");
    SetStretchBltMode(dc, COLORONCOLOR);

    /* SelectClipRgn invalid handle -> ERROR (0) without clearing clip */
    HRGN rc = CreateRectRgn(4, 6, 20, 24);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 32; bi.bmiHeader.biHeight = -32;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    void *bits = NULL;
    HBITMAP dib = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    HGDIOBJ oldb = SelectObject(dc, dib);
    CHECK(SelectClipRgn(dc, rc) == SIMPLEREGION, "SelectClipRgn valid");
    CHECK(SelectClipRgn(dc, (HRGN)(uintptr_t)0xdeadbeefu) == ERROR, "SelectClipRgn bad HRGN -> ERROR");
    RECT cbx;
    CHECK(GetClipBox(dc, &cbx) == SIMPLEREGION && cbx.left == 4 && cbx.right == 20,
          "bad SelectClipRgn preserves clip box=%ld,%ld", cbx.left, cbx.right);
    SelectClipRgn(dc, NULL);
    DeleteObject(rc);

    /* CreateCompatibleBitmap on DIB DC -> DIBSECTION */
    HBITMAP compat = CreateCompatibleBitmap(dc, 12, 6);
    DIBSECTION ds;
    memset(&ds, 0, sizeof(ds));
    CHECK(compat && GetObjectW(compat, sizeof(ds), &ds) == (int)sizeof(DIBSECTION),
          "CreateCompatibleBitmap(dib_dc) -> DIBSECTION");
    if (compat) DeleteObject(compat);

    /* CreateDIBSection invalid biSize & GLE parity */
    BITMAPINFO badbi;
    memset(&badbi, 0, sizeof(badbi));
    badbi.bmiHeader.biSize = 999; badbi.bmiHeader.biWidth = 8; badbi.bmiHeader.biHeight = 8;
    badbi.bmiHeader.biPlanes = 1; badbi.bmiHeader.biBitCount = 32;
    SetLastError(SENTINEL);
    CHECK(CreateDIBSection(NULL, &badbi, DIB_RGB_COLORS, &bits, NULL, 0) == NULL &&
          GetLastError() == SENTINEL, "CreateDIBSection biSize=999 gle=%#lx", GetLastError());
    badbi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    badbi.bmiHeader.biHeight = 0;
    SetLastError(SENTINEL);
    CHECK(CreateDIBSection(NULL, &badbi, DIB_RGB_COLORS, &bits, NULL, 0) == NULL &&
          GetLastError() == SENTINEL, "CreateDIBSection h=0 gle=%#lx", GetLastError());

    /* StretchBlt horizontal flip origin pixel */
    HDC sdc = CreateCompatibleDC(NULL);
    uint32_t *spx = NULL, *dpx = NULL;
    bi.bmiHeader.biWidth = 8; bi.bmiHeader.biHeight = -8;
    HBITMAP sb = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&spx, NULL, 0);
    HBITMAP db = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&dpx, NULL, 0);
    HGDIOBJ os = SelectObject(sdc, sb);
    SelectObject(dc, db);
    memset(spx, 0, 64 * 4); memset(dpx, 0, 64 * 4);
    spx[0] = 0x00FF0000u; /* red */
    spx[1] = 0x0000FF00u; /* green */
    CHECK(StretchBlt(dc, 3, 0, -4, 4, sdc, 0, 0, 2, 2, SRCCOPY) &&
          GetPixel(dc, 0, 0) == RGB(0, 255, 0) &&
          GetPixel(dc, 2, 0) == RGB(255, 0, 0) &&
          GetPixel(dc, 3, 0) == RGB(255, 0, 0),
          "StretchBlt flip_h p0=%#lx p2=%#lx p3=%#lx",
          (unsigned long)GetPixel(dc, 0, 0), (unsigned long)GetPixel(dc, 2, 0), (unsigned long)GetPixel(dc, 3, 0));
    SelectObject(sdc, os);
    SelectObject(dc, oldb);
    DeleteObject(sb); DeleteObject(db); DeleteDC(sdc);

    /* GetDIBits header query returns 1; bad biSize keeps GLE unchanged */
    BITMAPINFO qbi;
    memset(&qbi, 0, sizeof(qbi));
    qbi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    CHECK(GetDIBits(dc, dib, 0, 4, NULL, &qbi, DIB_RGB_COLORS) == 1 &&
          qbi.bmiHeader.biWidth == 32 && qbi.bmiHeader.biHeight == 32,
          "GetDIBits header query ret=1");
    qbi.bmiHeader.biSize = 0;
    SetLastError(SENTINEL);
    CHECK(GetDIBits(dc, dib, 0, 4, NULL, &qbi, DIB_RGB_COLORS) == 0 && GetLastError() == SENTINEL,
          "GetDIBits bad biSize=0 gle=%#lx", GetLastError());
    DeleteObject(dib);

    /* GetObjectW brush small buffer, font EXTLOGFONTW, rgn/dc vs bad handle GLE */
    unsigned char buf[256];
    HBRUSH br = CreateSolidBrush(RGB(1, 2, 3));
    memset(buf, 0xA5, sizeof(buf));
    CHECK(GetObjectW(br, 4, buf) == (int)sizeof(LOGBRUSH) && buf[0] != 0xA5,
          "GetObjectW(brush, 4)");
    DeleteObject(br);

    LOGFONTW lf; memset(&lf, 0, sizeof(lf));
    lf.lfHeight = -16; memcpy(lf.lfFaceName, L"TestFont", sizeof(L"TestFont"));
    HFONT hf = CreateFontIndirectW(&lf);
    CHECK(GetObjectW(hf, 0, NULL) == (int)sizeof(LOGFONTW) &&
          GetObjectW(hf, 256, buf) == 256, "GetObjectW(font, 256)");
    CHECK(GetObjectA(hf, 0, NULL) == (int)sizeof(LOGFONTA) &&
          GetObjectA(hf, 256, buf) == (int)sizeof(EXTLOGFONTA), "GetObjectA(font, 256)");
    DeleteObject(hf);

    struct { WORD ver, cnt; PALETTEENTRY e[2]; } lpal = { 0x0300, 2, { {255,0,0,0}, {0,255,0,0} } };
    HPALETTE pal = CreatePalette((const LOGPALETTE *)&lpal);
    SetLastError(SENTINEL);
    CHECK(SelectObject(dc, pal) == NULL && GetLastError() == ERROR_INVALID_FUNCTION,
          "SelectObject(HPALETTE) gle=%lu", GetLastError());
    DeleteObject(pal);

    HRGN gr = CreateRectRgn(0, 0, 4, 4);
    SetLastError(SENTINEL);
    CHECK(GetObjectW(gr, 0, NULL) == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "GetObjectW(HRGN) gle=%lu", GetLastError());
    DeleteObject(gr);

    SetLastError(SENTINEL);
    CHECK(GetObjectW(dc, 0, NULL) == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "GetObjectW(memDC) gle=%lu", GetLastError());

    SetLastError(SENTINEL);
    CHECK(GetObjectW((HGDIOBJ)(uintptr_t)0xdeadbeefu, 0, NULL) == 0 && GetLastError() == SENTINEL,
          "GetObjectW(bad) gle=%#lx", GetLastError());

    /* DeleteObject(memDC) -> TRUE */
    SetLastError(SENTINEL);
    CHECK(DeleteObject(dc) && GetLastError() == SENTINEL && GetObjectType(dc) == 0,
          "DeleteObject(memDC)");

    /* Stock 20 -> OBJ_COLORSPACE (14); the last error as recorded (own-tests row wave_946.c:413, both architectures) */
    HGDIOBJ st20 = GetStockObject(20);
    SetLastError(SENTINEL);
    CHECK(st20 != NULL && GetObjectType(st20) == 14 &&
          GetObjectW(st20, 0, NULL) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          DeleteObject(st20) && GetObjectType(st20) == 14,
          "GetStockObject(20) OBJ_COLORSPACE");
}

int main(void)
{
    test_user32();
    test_menus();
    test_gdi_regions();
    test_gdi_dc_dib_obj();
    if (g_fail) {
        printf("WAVE_946 FAIL (%d pass, %d fail)\n", g_pass, g_fail);
        return 1;
    }
    printf("WAVE_946 OK (%d checks)\n", g_pass);
    return 0;
}
