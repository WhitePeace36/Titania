/*
 * Wave 1094: ReactOS apitests gdi32/user32 that pass on live Windows 11 26100 (x64 and WOW64).
 *
 *   1. EqualRgn: two empty regions are equal whatever operation emptied them (CombineRgn RGN_AND of disjoint rects).
 *   2. CombineTransform: a first offset of 2^32 or more fails, the second one does not; a zero offset stays 0
 *      through an INF/NaN matrix element.
 *   3. SetWorldTransform: the determinant's products at float precision (0.9999999 * 1.0000001 is singular) but not
 *      float range (a 1.2e-38 diagonal is not); a failure keeps the transform.
 *   4. Fonts: GetObjectW returns ENUMLOGFONTEXW + the design vector header (356 bytes), GetObjectA the whole
 *      ENUMLOGFONTEXDVA when it fits (else EXTLOGFONTA's 192); CreateFontIndirectEx keeps elfFullName.
 *   5. GetDIBColorTable of a mono DDB (the default 1x1 one too): black and white.
 *   6. SetDIBits of a 1 bpp DIB into a mono DDB: two-tone whatever the table (white, blue or black over black).
 *   7. GetRandomRgn: an unknown code into a valid region is 0, the error untouched.
 *   8. Class atoms: MDIClient, ComboLBox and IME take Windows' consecutive atoms 0xC01E, 0xC01F, 0xC027;
 *      NtUserGetAtomName names them.
 *   9. RegisterClassEx: a module's local class over its own global one is allowed and found first.
 *  10. ScrollDC: a bad or deleted update region fails.
 *  11. Dialogs: DefDlgProc makes a window with DLGWINDOWEXTRA a #32770 (RealGetWindowClass), not one without;
 *      a DefDlgProc class without the extra bytes makes no window; DefDlgProc on a window without them fails
 *      with ERROR_WINDOW_NOT_DIALOG and keeps its bytes.
 *  12. GetKeyState inside a WH_KEYBOARD hook already has the key's new state.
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
#ifndef MWT_SET
#define MWT_SET 4
#endif
#ifndef CLIPRGN
#define CLIPRGN 1
#endif

static DWORD fbits(float f) { DWORD d; memcpy(&d, &f, 4); return d; }
static float bitsf(DWORD d) { float f; memcpy(&f, &d, 4); return f; }

/* ------------------------------------------------------------------ 1. EqualRgn */
static void test_equal_rgn(void)
{
    HRGN a = CreateRectRgn(0, 0, 5, 5), b = CreateRectRgn(5, 0, 10, 5), d = CreateRectRgn(0, 0, 0, 0), e = CreateRectRgn(0, 0, 0, 0);
    CHECK(CombineRgn(d, a, b, RGN_AND) == NULLREGION, "disjoint AND");
    CHECK(EqualRgn(d, e), "empty from AND == empty from CreateRectRgn");
    CHECK(EqualRgn(e, d), "symmetric");
    SetRectRgn(e, 3, 3, 3, 9);
    CHECK(EqualRgn(d, e), "empty from SetRectRgn degenerate");
    CHECK(!EqualRgn(d, a) && !EqualRgn(a, d), "empty != non-empty");
    CHECK(EqualRgn(a, a) && !EqualRgn(a, b), "non-empty still compared");
    CHECK(!EqualRgn(d, (HRGN)GetStockObject(BLACK_PEN)) && !EqualRgn(NULL, d), "bad handle");
    DeleteObject(a); DeleteObject(b); DeleteObject(d); DeleteObject(e);
}

/* ------------------------------------------------------------------ 2. CombineTransform */
static void set_xf(XFORM *x, float m11, float m12, float m21, float m22, float dx, float dy)
{
    x->eM11 = m11; x->eM12 = m12; x->eM21 = m21; x->eM22 = m22; x->eDx = dx; x->eDy = dy;
}
static void test_combine_transform(void)
{
    XFORM a, b, r;
    const float inf = bitsf(0x7f800000), ind = bitsf(0xffc00000);
    set_xf(&a, 1, 0, 0, 1, 4294967040.0f, 0); set_xf(&b, 1, 0, 0, 1, 0, 0);
    CHECK(CombineTransform(&r, &a, &b) && r.eDx == 4294967040.0f, "first offset below 2^32");
    a.eDx = 4294967296.0f;
    CHECK(!CombineTransform(&r, &a, &b), "first eDx 2^32 fails");
    a.eDx = 0; a.eDy = -4294967296.0f;
    CHECK(!CombineTransform(&r, &a, &b), "first eDy -2^32 fails");
    set_xf(&a, 1, 0, 0, 1, 0, 0); set_xf(&b, 1, 0, 0, 1, 4294967296.0f, 4294967296.0f);
    CHECK(CombineTransform(&r, &a, &b) && r.eDx == 4294967296.0f, "second offset 2^32 succeeds");
    set_xf(&a, 4294967296.0f, 0, 0, 4294967296.0f, 0, 0); set_xf(&b, 1, 0, 0, 1, 0, 0);
    CHECK(CombineTransform(&r, &a, &b), "matrix 2^32 succeeds");
    /* zero offsets through INF/NaN factors */
    set_xf(&a, 1, 0, 0, 1, 0, 0); set_xf(&b, ind, 0, 0, inf, 0, 0);
    CHECK(CombineTransform(&r, &a, &b) && fbits(r.eDx) == 0 && fbits(r.eDy) == 0 && fbits(r.eM22) == 0x7f800000, "identity x (IND, INF)");
    set_xf(&a, 0, 0, 0, 0, 0, 0); set_xf(&b, 0, inf, inf, 0, 0, 0);
    CHECK(CombineTransform(&r, &a, &b) && fbits(r.eDx) == 0 && fbits(r.eDy) == 0, "zero x INF off-diagonal: offsets 0");
    CHECK(r.eM11 != r.eM11 && r.eM22 != r.eM22, "zero x INF: matrix NaN");
    /* a finite non-zero offset still combines */
    set_xf(&a, 1, 0, 0, 1, 20, -100); set_xf(&b, 2, 0, 0, 4, -60, -20);
    CHECK(CombineTransform(&r, &a, &b) && r.eDx == -20.0f && r.eDy == -420.0f, "offsets %f %f", r.eDx, r.eDy);
    SetLastError(SENTINEL);
    CHECK(!CombineTransform(&r, &a, NULL) && !CombineTransform(NULL, &a, &b) && GetLastError() == SENTINEL, "NULL params");
}

/* ------------------------------------------------------------------ 3. SetWorldTransform */
static void test_world_transform(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    XFORM x;
    CHECK(SetGraphicsMode(dc, GM_ADVANCED) != 0, "GM_ADVANCED");
    set_xf(&x, 2, 3, 4, 6, 0, 0);
    CHECK(!SetWorldTransform(dc, &x), "det 0");
    x.eM12 = 3.0001f;
    CHECK(SetWorldTransform(dc, &x), "det != 0");
    set_xf(&x, 1, 0.9999999f, 1.0000001f, 1, 0, 0);
    CHECK(!SetWorldTransform(dc, &x), "det 0 at float precision");
    CHECK(!ModifyWorldTransform(dc, &x, MWT_SET), "MWT_SET the same");
    CHECK(GetWorldTransform(dc, &x) && x.eM11 == 2 && x.eM12 == 3.0001f && x.eM21 == 4 && x.eM22 == 6, "kept");
    set_xf(&x, 1.17549435e-38f, 0, 0, 1.17549435e-38f, 0, 0);
    CHECK(SetWorldTransform(dc, &x), "tiny diagonal");
    CHECK(GetWorldTransform(dc, &x) && x.eM11 > 0 && x.eM22 > 0, "tiny kept");
    set_xf(&x, 0, 1, 1, 0, 0, 0);
    CHECK(SetWorldTransform(dc, &x), "swap axes");
    set_xf(&x, 1, 1, 1, 1, 0, 0);
    CHECK(!SetWorldTransform(dc, &x), "all ones");
    DeleteDC(dc);
}

/* ------------------------------------------------------------------ 4. font GetObject sizes */
static void test_font_object(void)
{
    LOGFONTW lf; memset(&lf, 0, sizeof lf);
    lf.lfHeight = 12; lf.lfCharSet = DEFAULT_CHARSET;
    memcpy(lf.lfFaceName, L"Arial", sizeof L"Arial");
    HFONT f = CreateFontIndirectW(&lf);
    ENUMLOGFONTEXDVW w; ENUMLOGFONTEXDVA a;
    BYTE buf[512];
    CHECK(f != NULL, "CreateFontIndirectW");
    memset(&w, 0x5A, sizeof w);
    CHECK(GetObjectW(f, sizeof w, &w) == (int)(sizeof(ENUMLOGFONTEXW) + 2 * sizeof(DWORD)), "GetObjectW ENUMLOGFONTEXDVW");
    CHECK(!wcscmp(w.elfEnumLogfontEx.elfLogFont.lfFaceName, L"Arial") && w.elfEnumLogfontEx.elfFullName[0] == 0 &&
          w.elfDesignVector.dvNumAxes == 0, "W fields");
    CHECK(GetObjectW(f, 256, buf) == 256 && GetObjectW(f, 0, NULL) == (int)sizeof(LOGFONTW), "W 256 / size query");
    memset(&a, 0x5A, sizeof a);
    CHECK(GetObjectA(f, sizeof a, &a) == (int)sizeof(ENUMLOGFONTEXDVA), "GetObjectA ENUMLOGFONTEXDVA");
    CHECK(!strcmp(a.elfEnumLogfontEx.elfLogFont.lfFaceName, "Arial") && a.elfEnumLogfontEx.elfFullName[0] == 0, "A fields");
    CHECK(GetObjectA(f, 256, buf) == (int)sizeof(EXTLOGFONTA) && GetObjectA(f, 0, NULL) == (int)sizeof(LOGFONTA), "A 256 / size query");
    CHECK(GetObjectA(f, sizeof(LOGFONTA), buf) == (int)sizeof(LOGFONTA), "A LOGFONTA");
    DeleteObject(f);

    /* CreateFontIndirectExW keeps unterminated names; GetObjectA converts the whole 32-char face */
    ENUMLOGFONTEXDVW ew; memset(&ew, 0, sizeof ew);
    ew.elfEnumLogfontEx.elfLogFont.lfHeight = 12;
    memset(ew.elfEnumLogfontEx.elfLogFont.lfFaceName, 'A', sizeof ew.elfEnumLogfontEx.elfLogFont.lfFaceName);
    memset(ew.elfEnumLogfontEx.elfFullName, 'B', sizeof ew.elfEnumLogfontEx.elfFullName);
    f = CreateFontIndirectExW(&ew);
    CHECK(f != NULL, "CreateFontIndirectExW");
    memset(&w, 0, sizeof w);
    CHECK(GetObjectW(f, sizeof w, &w) == (int)(sizeof(ENUMLOGFONTEXW) + 2 * sizeof(DWORD)), "ExW size");
    CHECK(w.elfEnumLogfontEx.elfLogFont.lfFaceName[LF_FACESIZE - 1] == 0x4141 && w.elfEnumLogfontEx.elfFullName[LF_FULLFACESIZE - 1] == 0x4242, "ExW names kept");
    memset(&a, 0, sizeof a);
    CHECK(GetObjectA(f, sizeof a, &a) == (int)sizeof(ENUMLOGFONTEXDVA), "ExW -> A size");
    CHECK(a.elfEnumLogfontEx.elfLogFont.lfFaceName[LF_FACESIZE - 1] == '?' && a.elfEnumLogfontEx.elfFullName[LF_FULLFACESIZE - 1] == 0, "ExW -> A names");
    DeleteObject(f);

    /* CreateFontIndirectExA: the ANSI names are terminated */
    ENUMLOGFONTEXDVA ea; memset(&ea, 0, sizeof ea);
    ea.elfEnumLogfontEx.elfLogFont.lfHeight = 12;
    memset(ea.elfEnumLogfontEx.elfLogFont.lfFaceName, 'A', sizeof ea.elfEnumLogfontEx.elfLogFont.lfFaceName);
    memset(ea.elfEnumLogfontEx.elfFullName, 'B', sizeof ea.elfEnumLogfontEx.elfFullName);
    memcpy(ea.elfEnumLogfontEx.elfStyle, "Bold", 5);
    f = CreateFontIndirectExA(&ea);
    CHECK(f != NULL, "CreateFontIndirectExA");
    memset(&w, 0x5A, sizeof w);
    CHECK(GetObjectW(f, sizeof w, &w) == (int)(sizeof(ENUMLOGFONTEXW) + 2 * sizeof(DWORD)), "ExA -> W size");
    CHECK(w.elfEnumLogfontEx.elfLogFont.lfFaceName[LF_FACESIZE - 1] == 0 && w.elfEnumLogfontEx.elfFullName[LF_FULLFACESIZE - 1] == 0 &&
          w.elfEnumLogfontEx.elfFullName[0] == 'B' && !wcscmp(w.elfEnumLogfontEx.elfStyle, L"Bold"), "ExA names terminated");
    memset(&a, 0x5A, sizeof a);
    CHECK(GetObjectA(f, sizeof a, &a) == (int)sizeof(ENUMLOGFONTEXDVA) && !strcmp((char *)a.elfEnumLogfontEx.elfStyle, "Bold") &&
          a.elfEnumLogfontEx.elfLogFont.lfFaceName[LF_FACESIZE - 1] == 0, "ExA -> A");
    DeleteObject(f);
    CHECK(CreateFontIndirectExW(NULL) == NULL && CreateFontIndirectExA(NULL) == NULL, "NULL");
}

/* ------------------------------------------------------------------ 5. GetDIBColorTable of a mono DDB */
static void test_dib_color_table(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    DWORD c[257];
    memset(c, 0x5A, sizeof c);
    SetLastError(SENTINEL);
    CHECK(GetDIBColorTable(dc, 0, 257, (RGBQUAD *)c) == 2 && GetLastError() == SENTINEL, "default bitmap");
    CHECK(c[0] == 0 && c[1] == 0xFFFFFF, "black, white: %08lx %08lx", c[0], c[1]);
    CHECK(GetDIBColorTable(dc, 1, 5, (RGBQUAD *)c) == 1 && c[0] == 0xFFFFFF, "from entry 1");
    HBITMAP bm = CreateBitmap(4, 4, 1, 1, NULL), old = SelectObject(dc, bm);
    CHECK(GetDIBColorTable(dc, 0, 257, (RGBQUAD *)c) == 2 && c[0] == 0 && c[1] == 0xFFFFFF, "mono DDB");
    CHECK(SetDIBColorTable(dc, 0, 2, (RGBQUAD *)c) == 0, "a DDB's table cannot change");
    SelectObject(dc, old); DeleteObject(bm);
    HDC screen = GetDC(NULL);
    bm = CreateCompatibleBitmap(screen, 4, 4);
    ReleaseDC(NULL, screen);
    old = SelectObject(dc, bm);
    CHECK(GetDIBColorTable(dc, 0, 257, (RGBQUAD *)c) == 0, "colour DDB: none");
    SelectObject(dc, old); DeleteObject(bm);
    DeleteDC(dc);
}

/* ------------------------------------------------------------------ 6. SetDIBits 1 bpp into a mono DDB */
static void test_setdibits_mono(void)
{
    struct { BITMAPINFOHEADER h; RGBQUAD c[2]; } bi;
    static const BYTE bits[4] = { 0x80, 0, 0, 0 };   /* pixel 0: entry 1, pixel 1: entry 0 */
    static const RGBQUAD c0[4] = { { 0xFF, 0xFF, 0xFF, 0 }, { 0xFF, 0, 0, 0 }, { 0, 0, 0, 0 }, { 0, 0, 0, 0 } };
    HDC dc = CreateCompatibleDC(NULL);
    for (int i = 0; i < 3; i++) {
        memset(&bi, 0, sizeof bi);
        bi.h.biSize = sizeof bi.h; bi.h.biWidth = 2; bi.h.biHeight = 1; bi.h.biPlanes = 1; bi.h.biBitCount = 1; bi.h.biClrUsed = 2;
        bi.c[0] = c0[i];   /* entry 1 black */
        HBITMAP bm = CreateBitmap(2, 1, 1, 1, NULL);
        CHECK(SetDIBits(NULL, bm, 0, 1, bits, (BITMAPINFO *)&bi, DIB_RGB_COLORS) == 1, "SetDIBits %d", i);
        HGDIOBJ old = SelectObject(dc, bm);
        CHECK(GetPixel(dc, 0, 0) == 0 && GetPixel(dc, 1, 0) == 0xFFFFFF, "table %d: %06lx %06lx", i, GetPixel(dc, 0, 0), GetPixel(dc, 1, 0));
        SelectObject(dc, old); DeleteObject(bm);
    }
    /* the usual black/white table maps straight */
    bi.c[0].rgbRed = bi.c[0].rgbGreen = bi.c[0].rgbBlue = 0;
    bi.c[1].rgbRed = bi.c[1].rgbGreen = bi.c[1].rgbBlue = 0xFF;
    HBITMAP bm = CreateBitmap(2, 1, 1, 1, NULL);
    CHECK(SetDIBits(NULL, bm, 0, 1, bits, (BITMAPINFO *)&bi, DIB_RGB_COLORS) == 1, "SetDIBits b/w");
    HGDIOBJ old = SelectObject(dc, bm);
    CHECK(GetPixel(dc, 0, 0) == 0xFFFFFF && GetPixel(dc, 1, 0) == 0, "b/w: %06lx %06lx", GetPixel(dc, 0, 0), GetPixel(dc, 1, 0));
    SelectObject(dc, old); DeleteObject(bm);
    /* and CreateDIBitmap(CBM_INIT) into a mono DDB the same way */
    bi.c[0].rgbRed = bi.c[0].rgbGreen = bi.c[0].rgbBlue = 0xFF;
    bi.c[1].rgbRed = bi.c[1].rgbGreen = bi.c[1].rgbBlue = 0;
    bm = CreateDIBitmap(NULL, &bi.h, CBM_INIT, bits, (BITMAPINFO *)&bi, DIB_RGB_COLORS);
    CHECK(bm != NULL, "CreateDIBitmap");
    old = SelectObject(dc, bm);
    CHECK(GetPixel(dc, 0, 0) == 0 && GetPixel(dc, 1, 0) == 0xFFFFFF, "CreateDIBitmap: %06lx %06lx", GetPixel(dc, 0, 0), GetPixel(dc, 1, 0));
    SelectObject(dc, old); DeleteObject(bm);
    DeleteDC(dc);
}

/* ------------------------------------------------------------------ 7. GetRandomRgn */
static void test_random_rgn(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HRGN r = CreateRectRgn(11, 17, 23, 42);
    static const INT codes[] = { 0, 6, 27, -1 };
    for (int i = 0; i < 4; i++) {
        SetLastError(SENTINEL);
        CHECK(GetRandomRgn(dc, r, codes[i]) == 0 && GetLastError() == SENTINEL, "code %d", codes[i]);
    }
    RECT rc;
    CHECK(GetRgnBox(r, &rc) == SIMPLEREGION && rc.left == 11 && rc.bottom == 42, "region untouched");
    CHECK(GetRandomRgn(dc, r, CLIPRGN) == 0, "no clip");
    CHECK(GetRandomRgn(NULL, r, 0) == -1 && GetRandomRgn((HDC)0x123, r, CLIPRGN) == -1, "bad dc");
    DeleteObject(r); DeleteDC(dc);
}

/* ------------------------------------------------------------------ 8. builtin class atoms */
static void test_class_atoms(void)
{
    WNDCLASSW wc;
    CHECK(GetClassInfoW(NULL, L"Button", &wc) == 0xC018 && GetClassInfoW(NULL, L"ComboBox", &wc) == 0xC01D, "Button/ComboBox");
    CHECK(GetClassInfoW(NULL, L"MDIClient", &wc) == 0xC01E && !lstrcmpW(wc.lpszClassName, L"MDIClient"), "MDIClient");
    CHECK(GetClassInfoW(NULL, L"ComboLBox", &wc) == 0xC01F, "ComboLBox");
    CHECK(GetClassInfoW(NULL, L"IME", &wc) == 0xC027, "IME");
    CHECK(GetClassInfoW(NULL, (LPCWSTR)(ULONG_PTR)0xC01E, &wc) && !lstrcmpiW(wc.lpszClassName, L"MDIClient"), "by atom");
    UINT msg = RegisterWindowMessageW(L"Wave1094 message");
    CHECK(msg >= 0xC028, "a registered message is no class atom: %#x", msg);

    /* win32u!NtUserGetAtomName names the pinned class atoms up to 0xC027 */
    typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } us_t;
    ULONG (WINAPI *get_atom)(WORD, us_t *) = (void *)GetProcAddress(LoadLibraryA("win32u.dll"), "NtUserGetAtomName");
    CHECK(get_atom != NULL, "NtUserGetAtomName");
    if (!get_atom) return;
    static const struct { WORD atom; const WCHAR *name; } pinned[] = {
        { 0xC01E, L"MDIClient" }, { 0xC01F, L"ComboLBox" }, { 0xC022, L"DMGClass" },
        { 0xC026, L"DDEMLUnicodeServer" }, { 0xC027, L"IME" },
    };
    for (size_t i = 0; i < sizeof pinned / sizeof *pinned; i++) {
        WCHAR buf[64] = {0};
        us_t us = { 0, sizeof buf, buf };
        ULONG n = get_atom(pinned[i].atom, &us);
        CHECK(n == (ULONG)lstrlenW(pinned[i].name) && !lstrcmpW(buf, pinned[i].name), "atom %#x: %lu %ls", pinned[i].atom, n, buf);
    }
}

/* ------------------------------------------------------------------ 9. RegisterClassEx local over global */
static LRESULT CALLBACK other_proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }
static ATOM reg(LPCWSTR name, UINT style, WNDPROC proc)
{
    WNDCLASSEXW wc = { sizeof wc, style, proc };
    wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = name;
    return RegisterClassExW(&wc);
}
static void test_register_local_global(void)
{
    HMODULE mod = GetModuleHandleW(NULL);
    WNDCLASSEXW wc = { sizeof wc };
    ATOM g = reg(L"Wave1094Cls", CS_GLOBALCLASS, DefWindowProcW), l = reg(L"Wave1094Cls", 0, other_proc);
    CHECK(g && l, "global then local: %u %u", g, l);
    SetLastError(0);
    CHECK(!reg(L"Wave1094Cls", 0, DefWindowProcW) && GetLastError() == ERROR_CLASS_ALREADY_EXISTS, "local twice");
    CHECK(!reg(L"Wave1094Cls", CS_GLOBALCLASS, DefWindowProcW) && GetLastError() == ERROR_CLASS_ALREADY_EXISTS, "global twice");
    CHECK(GetClassInfoExW(mod, L"Wave1094Cls", &wc) && wc.lpfnWndProc == other_proc, "local first");
    CHECK(UnregisterClassW(L"Wave1094Cls", mod), "unregister local");
    CHECK(GetClassInfoExW(mod, L"Wave1094Cls", &wc) && wc.lpfnWndProc != other_proc, "global left");
    CHECK(UnregisterClassW(L"Wave1094Cls", mod), "unregister global");
    SetLastError(0);
    CHECK(!GetClassInfoExW(mod, L"Wave1094Cls", &wc) && GetLastError() == ERROR_CLASS_DOES_NOT_EXIST, "gone");
    /* local first: a global one of the module is refused */
    CHECK(reg(L"Wave1094Cls2", 0, DefWindowProcW) && !reg(L"Wave1094Cls2", CS_GLOBALCLASS, DefWindowProcW), "global over local");
    UnregisterClassW(L"Wave1094Cls2", mod);
}

/* ------------------------------------------------------------------ 10. ScrollDC bad region */
static void test_scroll_dc(void)
{
    HWND w = CreateWindowW(L"Static", L"", WS_POPUP | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    HDC dc = GetDC(w);
    HRGN r = CreateRectRgn(0, 0, 0, 0);
    CHECK(ScrollDC(dc, 0, 0, NULL, NULL, r, NULL), "valid region");
    DeleteObject(r);
    CHECK(!ScrollDC(dc, 50, 0, NULL, NULL, (HRGN)0x12345678, NULL), "bogus region");
    CHECK(!ScrollDC(dc, 50, 0, NULL, NULL, r, NULL), "deleted region");
    CHECK(!ScrollDC(dc, 50, 0, NULL, NULL, (HRGN)GetStockObject(BLACK_PEN), NULL), "not a region");
    RECT clip = { 50, 0, 100, 100 };
    CHECK(ScrollDC(dc, 50, 0, NULL, &clip, NULL, NULL), "no region");
    ReleaseDC(w, dc); DestroyWindow(w);
}

/* ------------------------------------------------------------------ 11. dialog classes */
static HWND make_from_dialog(const char *name, BOOL own_proc, int remove_extra)
{
    WNDCLASSA cls;
    CHECK(GetClassInfoA(NULL, "#32770", &cls), "#32770");
    if (own_proc) cls.lpfnWndProc = DefWindowProcA;
    cls.lpszClassName = name;
    cls.cbWndExtra &= ~remove_extra;
    cls.hInstance = GetModuleHandleA(NULL);
    CHECK(RegisterClassA(&cls) != 0, "register %s", name);
    return CreateWindowExA(0, name, name, WS_POPUP, 0, 0, 100, 100, NULL, NULL, cls.hInstance, NULL);
}
static void test_dialog_classes(void)
{
    char buf[64];
    HWND h = make_from_dialog("W1094DlgExtra", TRUE, 0);
    CHECK(h && RealGetWindowClassA(h, buf, sizeof buf) && !strcmp(buf, "W1094DlgExtra"), "before: %s", buf);
    DefDlgProcA(h, DM_SETDEFID, IDCANCEL, 0);
    CHECK(RealGetWindowClassA(h, buf, sizeof buf) && !strcmp(buf, "#32770"), "after DefDlgProc: %s", buf);
    DestroyWindow(h); UnregisterClassA("W1094DlgExtra", GetModuleHandleA(NULL));

    h = make_from_dialog("W1094DlgNoExtra", TRUE, DLGWINDOWEXTRA);
    CHECK(h != NULL, "own proc without extra");
    DefDlgProcA(h, DM_SETDEFID, IDCANCEL, 0);
    CHECK(RealGetWindowClassA(h, buf, sizeof buf) && !strcmp(buf, "W1094DlgNoExtra"), "no extra stays: %s", buf);
    DestroyWindow(h); UnregisterClassA("W1094DlgNoExtra", GetModuleHandleA(NULL));

    h = make_from_dialog("W1094DlgProc", FALSE, 0);
    CHECK(h && RealGetWindowClassA(h, buf, sizeof buf) && !strcmp(buf, "#32770"), "DefDlgProc class: %s", buf);
    DestroyWindow(h); UnregisterClassA("W1094DlgProc", GetModuleHandleA(NULL));

    h = make_from_dialog("W1094DlgProcNoExtra", FALSE, DLGWINDOWEXTRA);
    CHECK(h == NULL, "DefDlgProc class without DLGWINDOWEXTRA makes no window");
    if (h) DestroyWindow(h);
    UnregisterClassA("W1094DlgProcNoExtra", GetModuleHandleA(NULL));

    /* DefDlgProc on a window with fewer extra bytes: ERROR_WINDOW_NOT_DIALOG, and its bytes are no DWLP_* slots */
    WNDCLASSW wc = { 0, DefWindowProcW, 0, 16, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"W1094Extra16" };
    CHECK(RegisterClassW(&wc) != 0, "register W1094Extra16");
    h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "extra 16");
    for (int off = 0; off < 16; off += (int)sizeof(LONG_PTR)) SetWindowLongPtrW(h, off, (LONG_PTR)0x5A5A5A00 + off);
    SetLastError(0);
    LRESULT r = DefDlgProcW(h, DM_SETDEFID, IDCANCEL, 0);
    CHECK(r == 0 && GetLastError() == 1420 /* ERROR_WINDOW_NOT_DIALOG */, "DefDlgProcW: %ld gle %lu", (long)r, GetLastError());
    SetLastError(0);
    r = DefDlgProcA(h, WM_NULL, 0, 0);
    CHECK(r == 0 && GetLastError() == 1420, "DefDlgProcA: %ld gle %lu", (long)r, GetLastError());
    for (int off = 0; off < 16; off += (int)sizeof(LONG_PTR))
        CHECK(GetWindowLongPtrW(h, off) == (LONG_PTR)0x5A5A5A00 + off, "extra byte %d kept: %#lx", off, (unsigned long)GetWindowLongPtrW(h, off));
    CHECK(RealGetWindowClassA(h, buf, sizeof buf) && !strcmp(buf, "W1094Extra16"), "no dialog: %s", buf);
    DestroyWindow(h); UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* ------------------------------------------------------------------ 12. GetKeyState in a WH_KEYBOARD hook */
static int kb_down_ok = -1, kb_up_ok = -1;
static HHOOK kb_hook;
static LRESULT CALLBACK kb_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION && wp == VK_MENU) {
        BOOL alt = (GetKeyState(VK_MENU) & 0x8000) != 0, lalt = (GetKeyState(VK_LMENU) & 0x8000) != 0;
        if (!(lp & 0x80000000)) kb_down_ok = alt && lalt;
        else kb_up_ok = !alt && !lalt;
    }
    return CallNextHookEx(kb_hook, code, wp, lp);
}
static void send_key(WORD vk, BOOL up)
{
    INPUT i; memset(&i, 0, sizeof i);
    i.type = INPUT_KEYBOARD; i.ki.wVk = vk; i.ki.dwFlags = up ? KEYEVENTF_KEYUP : 0;
    CHECK(SendInput(1, &i, sizeof i) == 1, "SendInput");
}
static void test_keystate_in_hook(void)
{
    MSG m;
    /* Win11: dispatching a lone Alt release on a WS_SYSMENU window enters DefWindowProc's
     * SC_KEYMENU modal system-menu loop (Wine msg.c:10881); omit WS_SYSMENU as in input.c:582. */
    HWND w = CreateWindowExW(0, L"Static", L"keys", WS_OVERLAPPEDWINDOW & ~WS_SYSMENU, 20, 20, 200, 100, NULL, NULL, NULL, NULL);
    ShowWindow(w, SW_SHOW); SetForegroundWindow(w); SetFocus(w);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    kb_hook = SetWindowsHookExW(WH_KEYBOARD, kb_proc, NULL, GetCurrentThreadId());
    CHECK(kb_hook != NULL, "hook");
    send_key(VK_LMENU, FALSE);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    send_key(VK_LMENU, TRUE);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    CHECK(kb_down_ok == 1, "Alt down in the hook for its key-down (%d)", kb_down_ok);
    CHECK(kb_up_ok == 1, "Alt up in the hook for its key-up (%d)", kb_up_ok);
    UnhookWindowsHookEx(kb_hook);
    DestroyWindow(w);
}

int main(void)
{
    test_equal_rgn();
    test_combine_transform();
    test_world_transform();
    test_font_object();
    test_dib_color_table();
    test_setdibits_mono();
    test_random_rgn();
    test_class_atoms();
    test_register_local_global();
    test_scroll_dc();
    test_dialog_classes();
    test_keystate_in_hook();
    if (g_fail) {
        printf("WAVE_1094 FAIL (%d pass, %d fail)\n", g_pass, g_fail);
        return 1;
    }
    printf("WAVE_1094 OK (%d checks)\n", g_pass);
    return 0;
}
