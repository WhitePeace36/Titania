/* Wave 1065: Win11 26100 parity for Sweep Packs 83 (Graphics/UI tail) and 86 (GDI polys, user32 cursors/icons)
 * (tools/win_probe/sweep8{3,6}_oracle.c):
 *   comctl32 (LVM_GETITEMRECT of an item no group shows, TB_PRESSBUTTON on a disabled button), GDI+ (a combined
 *   region's bounds are its pixels', a single rect keeps its float bounds), gdi32 (SetPolyFillMode 0, SetArcDirection's
 *   x64-only error, Polyline/Polygon/PolyBezier/PolyPolygon count errors) and user32 icons (CreateIconFromResourceEx
 *   bad data leaves LastError, CreateIconIndirect double-height mask with a colour bitmap, CopyImage box scaling and
 *   hotspot rounding, LR_COPYRETURNORG, system icons' module name, DrawIconEx with no DI_ flags).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "cc6_ctx.h"

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

static FARPROC gp(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, fn) : NULL;
}

/* ------------------------------------------------------------------ list view: ungrouped item in group view */
static void test_listview(BOOL v6)   /* without version 6 there are no groups: item 1 has its place */
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_BAR_CLASSES | ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);
    if (v6) CHECK(cc6_begin(), "common controls 6");
    HWND lv = CreateWindowW(WC_LISTVIEWW, L"", WS_POPUP | LVS_REPORT, 0, 0, 240, 160, NULL, NULL, NULL, NULL);
    if (v6) cc6_end();
    CHECK(lv != NULL, "listview");
    if (!lv) return;
    LVCOLUMNW col;
    memset(&col, 0, sizeof col);
    col.mask = LVCF_TEXT | LVCF_WIDTH; col.cx = 100; col.pszText = (WCHAR *)L"Name";
    SendMessageW(lv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
    LVGROUP g;
    memset(&g, 0, sizeof g);
    g.cbSize = sizeof g; g.mask = LVGF_GROUPID | LVGF_HEADER; g.iGroupId = 1; g.pszHeader = (WCHAR *)L"G";
    CHECK(SendMessageW(lv, LVM_INSERTGROUP, (WPARAM)-1, (LPARAM)&g) == 0, "group");
    LVITEMW it;
    memset(&it, 0, sizeof it);
    it.mask = LVIF_TEXT | LVIF_GROUPID; it.pszText = (WCHAR *)L"in"; it.iGroupId = 1;
    CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 0, "grouped item");
    it.iItem = 1; it.pszText = (WCHAR *)L"out"; it.iGroupId = I_GROUPIDNONE;
    CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 1, "ungrouped item");
    SendMessageW(lv, LVM_ENABLEGROUPVIEW, TRUE, 0);
    RECT r = { LVIR_BOUNDS };
    CHECK(SendMessageW(lv, LVM_GETITEMRECT, 0, (LPARAM)&r) && r.bottom > r.top, "grouped item rect");
    r.left = LVIR_BOUNDS;
    if (v6) CHECK(!SendMessageW(lv, LVM_GETITEMRECT, 1, (LPARAM)&r), "item no group shows has no rect");
    else CHECK(SendMessageW(lv, LVM_GETITEMRECT, 1, (LPARAM)&r) == 1, "v5: no groups");   /* this line on Windows 11 26100, x64 and x86 */
    r.left = LVIR_LABEL;
    if (v6) CHECK(!SendMessageW(lv, LVM_GETITEMRECT, 1, (LPARAM)&r), "no label rect either");
    else CHECK(SendMessageW(lv, LVM_GETITEMRECT, 1, (LPARAM)&r) == 1, "v5: label");   /* as before */
    /* misuse */
    CHECK(!SendMessageW(lv, LVM_GETITEMRECT, 0, 0), "NULL rect");
    r.left = LVIR_BOUNDS;
    CHECK(!SendMessageW(lv, LVM_GETITEMRECT, 5, (LPARAM)&r), "bad index");
    /* without group view the item is shown again */
    SendMessageW(lv, LVM_ENABLEGROUPVIEW, FALSE, 0);
    r.left = LVIR_BOUNDS;
    CHECK(SendMessageW(lv, LVM_GETITEMRECT, 1, (LPARAM)&r) && r.bottom > r.top, "rect outside group view");
    DestroyWindow(lv);
}

/* ------------------------------------------------------------------ toolbar: TB_PRESSBUTTON on a disabled button */
static void test_toolbar(void)
{
    HWND top = CreateWindowW(L"STATIC", L"", WS_POPUP, 0, 0, 300, 200, NULL, NULL, NULL, NULL);
    HWND tb = CreateWindowW(TOOLBARCLASSNAMEW, L"", WS_CHILD, 0, 0, 300, 30, top, NULL, NULL, NULL);
    CHECK(tb != NULL, "toolbar");
    if (!tb) { DestroyWindow(top); return; }
    SendMessageW(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
    TBBUTTON b[2];
    memset(b, 0, sizeof b);
    b[0].iBitmap = I_IMAGENONE; b[0].idCommand = 100; b[0].fsState = TBSTATE_ENABLED; b[0].fsStyle = BTNS_CHECK;
    b[1].iBitmap = I_IMAGENONE; b[1].idCommand = 101; b[1].fsState = 0; b[1].fsStyle = BTNS_CHECK;   /* disabled */
    CHECK(SendMessageW(tb, TB_ADDBUTTONSW, 2, (LPARAM)b), "add");
    CHECK(!SendMessageW(tb, TB_PRESSBUTTON, 101, TRUE) && !SendMessageW(tb, TB_ISBUTTONPRESSED, 101, 0), "press disabled");
    CHECK(!SendMessageW(tb, TB_PRESSBUTTON, 101, FALSE), "release disabled");
    CHECK(SendMessageW(tb, TB_PRESSBUTTON, 100, TRUE) && SendMessageW(tb, TB_ISBUTTONPRESSED, 100, 0), "press enabled");
    CHECK(SendMessageW(tb, TB_PRESSBUTTON, 100, FALSE) && !SendMessageW(tb, TB_ISBUTTONPRESSED, 100, 0), "release enabled");
    /* the other state messages still work on a disabled button */
    CHECK(SendMessageW(tb, TB_ENABLEBUTTON, 101, FALSE), "enable(FALSE) disabled");
    CHECK(SendMessageW(tb, TB_HIDEBUTTON, 101, TRUE) && SendMessageW(tb, TB_ISBUTTONHIDDEN, 101, 0), "hide disabled");
    CHECK(SendMessageW(tb, TB_ENABLEBUTTON, 101, TRUE) && SendMessageW(tb, TB_PRESSBUTTON, 101, TRUE) &&
          SendMessageW(tb, TB_ISBUTTONPRESSED, 101, 0), "press once enabled");
    CHECK(!SendMessageW(tb, TB_PRESSBUTTON, 999, TRUE), "unknown id");
    DestroyWindow(tb);
    DestroyWindow(top);
}

/* ------------------------------------------------------------------ GDI+ region bounds */
typedef struct { UINT32 ver; void *cb; BOOL nothread, nocodecs; } GPIN;
typedef struct { float X, Y, W, H; } GRF;
#define GPFN(ret, name, args) typedef ret (WINAPI *p_##name) args; p_##name name = (p_##name)gp("gdiplus.dll", #name)
static void test_gdiplus(void)
{
    GPFN(int, GdiplusStartup, (ULONG_PTR *, const GPIN *, void *));
    GPFN(void, GdiplusShutdown, (ULONG_PTR));
    GPFN(int, GdipCreateFromHDC, (HDC, void **));
    GPFN(int, GdipDeleteGraphics, (void *));
    GPFN(int, GdipCreateRegionRect, (const GRF *, void **));
    GPFN(int, GdipDeleteRegion, (void *));
    GPFN(int, GdipCombineRegionRect, (void *, const GRF *, int));
    GPFN(int, GdipGetRegionBounds, (void *, void *, GRF *));
    if (!GdiplusStartup || !GdipCreateFromHDC || !GdipCreateRegionRect || !GdipCombineRegionRect || !GdipGetRegionBounds) {
        CHECK(0, "gdiplus exports");
        return;
    }
    ULONG_PTR tok = 0;
    GPIN in = { 1, NULL, FALSE, FALSE };
    CHECK(GdiplusStartup(&tok, &in, NULL) == 0, "startup");
    HDC dc = CreateCompatibleDC(NULL);
    void *gr = NULL, *rg = NULL;
    CHECK(GdipCreateFromHDC(dc, &gr) == 0 && gr, "graphics");
    GRF a = { 0, 25.5f, 40, 9 }, b = { 10, 25.5f, 10, 9 }, o;
    /* a single rectangle keeps its float bounds */
    CHECK(GdipCreateRegionRect(&a, &rg) == 0 && GdipGetRegionBounds(rg, gr, &o) == 0 &&
          o.X == 0 && o.Y == 25.5f && o.W == 40 && o.H == 9, "rect bounds %g,%g,%g,%g", o.X, o.Y, o.W, o.H);
    /* a combined region reports the bounds of its pixels: whole numbers (Win11 sweep83 gdip_path.024) */
    CHECK(GdipCombineRegionRect(rg, &b, 2 /* Union */) == 0 && GdipGetRegionBounds(rg, gr, &o) == 0, "union");
    CHECK(o.X == 0 && o.W == 40 && o.Y == (float)(int)o.Y && o.H == (float)(int)o.H && o.Y >= 25 && o.Y <= 26 &&
          o.Y + o.H >= 34 && o.Y + o.H <= 35, "union bounds %g,%g,%g,%g", o.X, o.Y, o.W, o.H);
    /* an empty combination: all zero */
    GRF away = { 100, 100, 5, 5 };
    CHECK(GdipCombineRegionRect(rg, &away, 1 /* Intersect */) == 0 && GdipGetRegionBounds(rg, gr, &o) == 0 &&
          o.X == 0 && o.Y == 0 && o.W == 0 && o.H == 0, "empty bounds %g,%g,%g,%g", o.X, o.Y, o.W, o.H);
    /* misuse */
    CHECK(GdipGetRegionBounds(NULL, gr, &o) == 2 && GdipGetRegionBounds(rg, NULL, &o) == 2 && GdipGetRegionBounds(rg, gr, NULL) == 2,
          "InvalidParameter");
    if (rg) GdipDeleteRegion(rg);
    if (gr) GdipDeleteGraphics(gr);
    DeleteDC(dc);
    if (GdiplusShutdown) GdiplusShutdown(tok);
}

/* ------------------------------------------------------------------ gdi32 fill mode, arc direction, poly counts */
static void test_gdi(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 32, 32);
    HGDIOBJ old = SelectObject(dc, bm);
    CHECK(dc != NULL, "dc");
    /* SetPolyFillMode keeps 0 (Win11 sweep86 gdi_poly_el.099/113); negative modes fail */
    CHECK(SetPolyFillMode(dc, 0) == ALTERNATE && GetPolyFillMode(dc) == 0, "mode 0");
    CHECK(SetPolyFillMode(dc, WINDING) == 0 && GetPolyFillMode(dc) == WINDING, "back from 0");
    CHECK(SetPolyFillMode(dc, -1) == 0 && GetPolyFillMode(dc) == WINDING, "negative");
    CHECK(SetPolyFillMode(NULL, ALTERNATE) == 0, "no DC");
    /* SetArcDirection: an invalid direction fails; only the 64-bit gdi32 sets ERROR_INVALID_PARAMETER */
    CHECK(SetArcDirection(dc, AD_CLOCKWISE) == AD_COUNTERCLOCKWISE && GetArcDirection(dc) == AD_CLOCKWISE, "arc dir");
    SetLastError(0xdeadbeef);
    BOOL bad = SetArcDirection(dc, 3) == 0;
#ifdef _WIN64
    CHECK(bad && GetLastError() == ERROR_INVALID_PARAMETER && GetArcDirection(dc) == AD_CLOCKWISE, "arc dir 3 (x64)");
#else
    CHECK(bad && GetLastError() == 0xdeadbeef && GetArcDirection(dc) == AD_CLOCKWISE, "arc dir 3 (x86)");
#endif
    POINT pts[8] = { { 1, 1 }, { 20, 1 }, { 20, 20 }, { 1, 20 }, { 5, 5 }, { 9, 5 }, { 9, 9 }, { 5, 9 } };
    /* too few points: ERROR_INVALID_PARAMETER */
    SetLastError(0xdeadbeef);
    CHECK(!Polyline(dc, pts, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "Polyline(1)");
    SetLastError(0xdeadbeef);
    CHECK(!Polyline(dc, pts, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "Polyline(0)");
    SetLastError(0xdeadbeef);
    CHECK(!Polygon(dc, pts, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "Polygon(1)");
    SetLastError(0xdeadbeef);
    CHECK(!PolyBezier(dc, pts, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "PolyBezier(1)");
    INT bad_counts[2] = { 3, 1 }, counts[2] = { 4, 4 };
    SetLastError(0xdeadbeef);
    CHECK(!PolyPolygon(dc, pts, bad_counts, 2) && GetLastError() == ERROR_INVALID_PARAMETER, "PolyPolygon(count 1)");
    /* no polygons: FALSE with the last error untouched */
    SetLastError(0xdeadbeef);
    CHECK(!PolyPolygon(dc, pts, counts, 0) && GetLastError() == 0xdeadbeef, "PolyPolygon(0)");
    /* success */
    CHECK(Polyline(dc, pts, 2) && Polygon(dc, pts, 4) && PolyBezier(dc, pts, 4) && PolyPolygon(dc, pts, counts, 2), "valid polys");
    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);
}

/* ------------------------------------------------------------------ user32 cursors and icons */
static DWORD bmp_pixel(HBITMAP b, int x, int y, int w, int h)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = w; bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    DWORD px[64 * 64];
    if (w > 64 || h > 64) return 0xBAD0BAD0;
    HDC dc = CreateCompatibleDC(NULL);
    int r = GetDIBits(dc, b, 0, (UINT)h, px, &bi, DIB_RGB_COLORS);
    DeleteDC(dc);
    return r == h ? px[y * w + x] : 0xBAD0BAD0;
}

/* a 32x32 colour cursor: opaque pixels whose blue alternates 200/100 by column and +20 on odd rows */
static HCURSOR make_cursor(DWORD hx, DWORD hy)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 32; bi.bmiHeader.biHeight = -32;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    DWORD *px = NULL;
    HBITMAP color = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    if (!color || !px) return NULL;
    for (int y = 0; y < 32; y++)
        for (int x = 0; x < 32; x++) px[y * 32 + x] = 0xFF000000u | (DWORD)((x & 1 ? 100 : 200) + (y & 1 ? 20 : 0));
    BYTE mbits[32 * 4];
    memset(mbits, 0, sizeof mbits);
    mbits[0] = 0xF0; mbits[4] = 0xE0;   /* AND mask: the 2x2 block at 0,0 fully set, the one at 2,0 three of four */
    HBITMAP mask = CreateBitmap(32, 32, 1, 1, mbits);
    ICONINFO ii = { FALSE, hx, hy, mask, color };
    HCURSOR c = CreateIconIndirect(&ii);
    DeleteObject(color);
    DeleteObject(mask);
    return c;
}

/* a 32x32 32bpp icon resource (BITMAPINFOHEADER, XOR pixels, AND mask) */
static BYTE *make_icon_res(DWORD *size)
{
    DWORD n = 40 + 32 * 32 * 4 + 32 * 4;
    BYTE *p = (BYTE *)calloc(1, n);
    if (!p) return NULL;
    BITMAPINFOHEADER h = { 40, 32, 64, 1, 32, BI_RGB };
    memcpy(p, &h, sizeof h);
    for (int i = 0; i < 32 * 32; i++) { DWORD v = 0xFF336699u; memcpy(p + 40 + i * 4, &v, 4); }
    *size = n;
    return p;
}

static void test_icons(void)
{
    /* CreateIconFromResourceEx: bad (truncated) data or a bad version leaves LastError (Win11 sweep86) */
    DWORD size = 0;
    BYTE *res = make_icon_res(&size);
    CHECK(res != NULL, "resource");
    if (!res) return;
    SetLastError(0xdeadbeef);
    HICON ic = CreateIconFromResourceEx(res, 48, TRUE, 0x30000, 0, 0, 0);
    CHECK(!ic && GetLastError() == 0xdeadbeef, "truncated data");
    SetLastError(0xdeadbeef);
    ic = CreateIconFromResourceEx(res, 48, TRUE, 0x10000, 0, 0, 0);
    CHECK(!ic && GetLastError() == 0xdeadbeef, "truncated data, bad version");
    SetLastError(0xdeadbeef);
    ic = CreateIconFromResourceEx(res, size, TRUE, 0x10000, 0, 0, 0);
    CHECK(!ic && GetLastError() == 0xdeadbeef, "good data, bad version");   /* Win11 26100 u32_cur_ico.148 */
    ic = CreateIconFromResourceEx(res, size, TRUE, 0x30000, 0, 0, 0);
    CHECK(ic != NULL, "good data");
    free(res);

    /* CreateIconIndirect: a colour bitmap with a double-height (AND over XOR) mask fails */
    HBITMAP color = CreateBitmap(16, 16, 1, 32, NULL), mask2 = CreateBitmap(16, 32, 1, 1, NULL), mask = CreateBitmap(16, 16, 1, 1, NULL);
    ICONINFO ii = { TRUE, 0, 0, mask2, color };
    SetLastError(0xdeadbeef);
    HICON bad = CreateIconIndirect(&ii);
    CHECK(!bad && GetLastError() == ERROR_INVALID_PARAMETER, "colour with a double-height mask");
    if (bad) DestroyIcon(bad);
    ii.hbmColor = NULL;
    HICON mono = CreateIconIndirect(&ii);
    CHECK(mono != NULL, "monochrome double-height mask");
    if (mono) DestroyIcon(mono);
    ii.hbmColor = color; ii.hbmMask = mask;
    HICON good = CreateIconIndirect(&ii);
    CHECK(good != NULL, "colour with its own mask");
    if (good) DestroyIcon(good);
    DeleteObject(color); DeleteObject(mask); DeleteObject(mask2);

    /* CopyImage scales down with a box filter and rounds the hotspot (Win11: 29,20 of 32 -> 15,10 of 16) */
    HCURSOR cur = make_cursor(29, 20);
    CHECK(cur != NULL, "cursor");
    if (!cur) { if (ic) DestroyIcon(ic); return; }
    HCURSOR small = (HCURSOR)CopyImage(cur, IMAGE_CURSOR, 16, 16, 0);
    ICONINFO got;
    memset(&got, 0, sizeof got);
    CHECK(small && GetIconInfo(small, &got) && got.xHotspot == 15 && got.yHotspot == 10, "hotspot %lu,%lu",
          (unsigned long)got.xHotspot, (unsigned long)got.yHotspot);
    if (got.hbmColor) {
        DWORD p = bmp_pixel(got.hbmColor, 3, 5, 16, 16);
        CHECK(p == 0xFF0000A0u, "box average %08lx", (unsigned long)p);   /* (200 + 100 + 220 + 120) / 4 */
    }
    if (got.hbmMask) {   /* the 1bpp mask ANDs its source area (STRETCH_ANDSCANS, Win11 u32_cur_ico.005) */
        DWORD all = bmp_pixel(got.hbmMask, 0, 0, 16, 16) & 0xFFFFFF, most = bmp_pixel(got.hbmMask, 1, 0, 16, 16) & 0xFFFFFF;
        CHECK(all == 0xFFFFFF && most == 0, "mask 4 of 4 %06lx, 3 of 4 %06lx", (unsigned long)all, (unsigned long)most);
    }
    if (got.hbmColor) DeleteObject(got.hbmColor);
    if (got.hbmMask) DeleteObject(got.hbmMask);

    /* LR_COPYRETURNORG: the original when the size already fits, LR_COPYDELETEORG then ignored */
    CHECK(CopyImage(cur, IMAGE_CURSOR, 0, 0, LR_COPYRETURNORG) == cur, "RETURNORG same size");
    CHECK(CopyImage(cur, IMAGE_CURSOR, 32, 32, LR_COPYRETURNORG | LR_COPYDELETEORG) == cur && GetIconInfo(cur, &got), "DELETEORG ignored");
    if (got.hbmColor) DeleteObject(got.hbmColor);
    if (got.hbmMask) DeleteObject(got.hbmMask);
    HCURSOR other = (HCURSOR)CopyImage(cur, IMAGE_CURSOR, 16, 16, LR_COPYRETURNORG);
    CHECK(other && other != cur, "RETURNORG other size copies");
    if (other && other != cur) DestroyCursor(other);
    SetLastError(0xdeadbeef);
    CHECK(!CopyImage((HANDLE)(ULONG_PTR)0x4321000, IMAGE_CURSOR, 0, 0, LR_COPYRETURNORG), "RETURNORG bad handle");

    /* DrawIconEx with no DI_ flags draws nothing and succeeds */
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateBitmap(32, 32, 1, 32, NULL);
    HGDIOBJ old = SelectObject(dc, bm);
    PatBlt(dc, 0, 0, 32, 32, WHITENESS);
    CHECK(DrawIconEx(dc, 0, 0, cur, 0, 0, 0, NULL, 0) && (GetPixel(dc, 4, 4) & 0xFFFFFF) == 0xFFFFFF, "no flags");
    CHECK(DrawIconEx(dc, 0, 0, cur, 0, 0, 0, NULL, DI_NORMAL) && (GetPixel(dc, 4, 4) & 0xFFFFFF) != 0xFFFFFF, "DI_NORMAL draws");
    CHECK(!DrawIconEx(dc, 0, 0, (HICON)(ULONG_PTR)0x4321000, 0, 0, 0, NULL, 0), "no flags, bad handle");
    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);

    /* a system cursor is user32's, named without its extension; an own icon has no module */
    ICONINFOEXW ix;
    memset(&ix, 0, sizeof ix);
    ix.cbSize = sizeof ix;
    CHECK(GetIconInfoExW(LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), &ix) && ix.wResID == (WORD)(ULONG_PTR)IDC_ARROW, "system cursor");
    const WCHAR *base = wcsrchr(ix.szModName, L'\\');
    base = base ? base + 1 : ix.szModName;
    CHECK(!_wcsicmp(base, L"user32"), "module '%ls'", ix.szModName);
    CHECK(GetModuleHandleW(ix.szModName) == GetModuleHandleW(L"user32.dll"), "module resolves");
    if (ix.hbmColor) DeleteObject(ix.hbmColor);
    if (ix.hbmMask) DeleteObject(ix.hbmMask);
    memset(&ix, 0, sizeof ix);
    ix.cbSize = sizeof ix;
    CHECK(GetIconInfoExW(cur, &ix) && !ix.szModName[0] && !ix.wResID, "own cursor has no module");
    if (ix.hbmColor) DeleteObject(ix.hbmColor);
    if (ix.hbmMask) DeleteObject(ix.hbmMask);
    DestroyCursor(small);
    DestroyCursor(cur);
    if (ic) DestroyIcon(ic);
}

int main(void)
{
    test_listview(TRUE);
    test_listview(FALSE);
    test_toolbar();
    test_gdiplus();
    test_gdi();
    test_icons();
    if (g_fail) { printf("WAVE_1065 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1065 OK\n");
    return 0;
}
