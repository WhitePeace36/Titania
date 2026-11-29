/* gdi32: objects, DIBs, blits and ROPs, lines and shapes, regions and clipping, mapping modes,
 * paths, alpha blending, text, and window DCs. Pixels are read back from DIB sections. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static DWORD *dib(HDC *dc, HBITMAP *bm, int w, int h, BOOL topdown)
{
    BITMAPINFO bi = { 0 };
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = w; bi.bmiHeader.biHeight = topdown ? -h : h;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    *bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    *dc = CreateCompatibleDC(NULL);
    SelectObject(*dc, *bm);
    return (DWORD *)bits;
}
#define PX(p, w, x, y) ((p)[(y) * (w) + (x)] & 0xFFFFFF)
static void clear(DWORD *p, int n, DWORD v) { for (int i = 0; i < n; i++) p[i] = v; }

static int fonts_seen;
static int CALLBACK font_cb(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM l) { (void)lf; (void)tm; (void)type; (void)l; fonts_seen++; return 1; }
static LRESULT CALLBACK wproc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }

/* DrawFrameControl(DFC_BUTTON): check boxes and radio buttons in every state, as Windows 10's themed
 * glyphs. Inno Setup's task list (TNewCheckListBox, unthemed) draws its boxes this way and showed no
 * check boxes at all: DFC_BUTTON drew a plain raised button face for every kind. */
static void test_frame_control(void)
{
    HDC dc; HBITMAP bm;
    DWORD *p = dib(&dc, &bm, 16, 16, TRUE);
    RECT r = { 0, 0, 13, 13 };
    /* unchecked: dark 1 px frame, white inside, nothing in the middle */
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONCHECK));
    CHECK(PX(p, 16, 0, 0) == 0x333333 && PX(p, 16, 12, 12) == 0x333333 && PX(p, 16, 6, 0) == 0x333333 && PX(p, 16, 0, 6) == 0x333333);
    CHECK(PX(p, 16, 1, 1) == 0xFFFFFF && PX(p, 16, 6, 6) == 0xFFFFFF && PX(p, 16, 11, 11) == 0xFFFFFF);
    CHECK(PX(p, 16, 13, 13) == 0x00FF00 && PX(p, 16, 13, 0) == 0x00FF00);   /* nothing outside the rectangle */
    /* checked: the check mark (its corner near (5,8), its long stroke up to the right) */
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONCHECK | DFCS_CHECKED));
    CHECK(PX(p, 16, 5, 8) == 0 && PX(p, 16, 8, 5) == 0 && PX(p, 16, 3, 6) == 0);
    CHECK(PX(p, 16, 2, 10) == 0xFFFFFF && PX(p, 16, 10, 10) == 0xFFFFFF && PX(p, 16, 0, 0) == 0x333333);
    /* mixed (3-state checked): a filled square */
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTON3STATE | DFCS_CHECKED));
    CHECK(PX(p, 16, 6, 6) == 0 && PX(p, 16, 3, 3) == 0 && PX(p, 16, 9, 9) == 0 && PX(p, 16, 2, 2) == 0xFFFFFF && PX(p, 16, 10, 10) == 0xFFFFFF);
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTON3STATE));   /* 3-state unchecked: empty */
    CHECK(PX(p, 16, 6, 6) == 0xFFFFFF && PX(p, 16, 0, 0) == 0x333333);
    /* hot, pressed, disabled */
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONCHECK | DFCS_HOT));
    CHECK(PX(p, 16, 0, 0) == 0x0078D7 && PX(p, 16, 6, 6) == 0xFFFFFF);
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONCHECK | DFCS_PUSHED | DFCS_CHECKED));
    CHECK(PX(p, 16, 0, 0) == 0x005499 && PX(p, 16, 2, 10) == 0xCCE4F7 && PX(p, 16, 5, 8) == 0x005499);
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONCHECK | DFCS_INACTIVE | DFCS_CHECKED));
    CHECK(PX(p, 16, 0, 0) == 0xCCCCCC && PX(p, 16, 5, 8) == 0xCCCCCC && PX(p, 16, 2, 10) == 0xFFFFFF);
    /* radio: a circle (corners untouched), the dot when checked */
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONRADIO));
    CHECK(PX(p, 16, 0, 0) == 0x00FF00 && PX(p, 16, 12, 12) == 0x00FF00 && PX(p, 16, 6, 0) == 0x333333 && PX(p, 16, 0, 6) == 0x333333);
    CHECK(PX(p, 16, 6, 6) == 0xFFFFFF && PX(p, 16, 3, 6) == 0xFFFFFF);
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONRADIO | DFCS_CHECKED));
    CHECK(PX(p, 16, 6, 6) == 0 && PX(p, 16, 5, 7) == 0 && PX(p, 16, 2, 6) == 0xFFFFFF && PX(p, 16, 6, 0) == 0x333333);
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONRADIO | DFCS_CHECKED | DFCS_INACTIVE));
    CHECK(PX(p, 16, 6, 6) == 0xCCCCCC && PX(p, 16, 6, 0) == 0xCCCCCC);
    /* push button: still the raised face */
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONPUSH));
    CHECK(PX(p, 16, 6, 6) == (GetSysColor(COLOR_BTNFACE) & 0xFFFFFF));
    /* a bigger rectangle: the glyph is square and centred */
    DeleteDC(dc); DeleteObject(bm);
    p = dib(&dc, &bm, 32, 32, TRUE);
    clear(p, 32 * 32, 0x00FF00);
    RECT wide = { 0, 0, 30, 20 };
    CHECK(DrawFrameControl(dc, &wide, DFC_BUTTON, DFCS_BUTTONCHECK));
    CHECK(PX(p, 32, 5, 0) == 0x333333 && PX(p, 32, 4, 0) == 0x00FF00 && PX(p, 32, 24, 19) == 0x333333 && PX(p, 32, 25, 19) == 0x00FF00);
    /* LoadBitmap(NULL, OBM_CHECKBOXES): 4x3 cells of 13 px (VCL and Inno Setup size their boxes from
     * it: Width / 4, Height / 3; it was missing and Inno's task list drew 0 px boxes) */
    HBITMAP cbm = LoadBitmapW(NULL, MAKEINTRESOURCEW(32759 /* OBM_CHECKBOXES */));
    BITMAP bmi;
    CHECK(cbm && GetObjectW(cbm, sizeof bmi, &bmi) == sizeof bmi && bmi.bmWidth / 4 == 13 && bmi.bmHeight / 3 == 13);
    if (cbm) {
        HDC cdc = CreateCompatibleDC(NULL); HGDIOBJ o = SelectObject(cdc, cbm);
        CHECK(GetPixel(cdc, 0, 0) == RGB(0x33, 0x33, 0x33) && GetPixel(cdc, 6, 6) == RGB(255, 255, 255));   /* unchecked box */
        CHECK(GetPixel(cdc, 13 + 5, 8) == RGB(0, 0, 0));                                                    /* checked: the mark */
        CHECK(GetPixel(cdc, 13 + 6, 13 + 6) == RGB(0, 0, 0) && GetPixel(cdc, 0, 13) == RGB(255, 255, 255));   /* radio row */
        SelectObject(cdc, o); DeleteDC(cdc); DeleteObject(cbm);
    }
    SetLastError(0xdeadbeef);
    CHECK(!LoadBitmapW(NULL, MAKEINTRESOURCEW(12345)) && GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND);
    /* failure: no rectangle, an unknown type */
    CHECK(!DrawFrameControl(dc, NULL, DFC_BUTTON, DFCS_BUTTONCHECK));
    CHECK(!DrawFrameControl(dc, &r, 0, DFCS_BUTTONCHECK));
    DeleteDC(dc); DeleteObject(bm);
}

int main(void)
{
    /* stock objects */
    HGDIOBJ wb = GetStockObject(WHITE_BRUSH);
    CHECK(wb && GetObjectType(wb) == OBJ_BRUSH && GetObjectType(GetStockObject(BLACK_PEN)) == OBJ_PEN && GetObjectType(GetStockObject(SYSTEM_FONT)) == OBJ_FONT);
    CHECK(DeleteObject(wb) && GetObjectType(wb) == OBJ_BRUSH);   /* stock objects survive DeleteObject */
    LOGBRUSH lb; CHECK(GetObjectW(wb, sizeof lb, &lb) == sizeof lb && lb.lbColor == RGB(255, 255, 255));

    HDC dc; HBITMAP bm;
    DWORD *p = dib(&dc, &bm, 64, 64, TRUE);
    CHECK(p && dc && GetObjectType(dc) == OBJ_MEMDC);
    DIBSECTION ds; CHECK(GetObjectW(bm, sizeof ds, &ds) == sizeof ds && ds.dsBm.bmWidth == 64 && ds.dsBmih.biBitCount == 32 && ds.dsBm.bmBits == p);

    /* fills */
    HBRUSH red = CreateSolidBrush(RGB(255, 0, 0));
    RECT r = { 0, 0, 64, 64 };
    CHECK(FillRect(dc, &r, (HBRUSH)GetStockObject(WHITE_BRUSH)));
    RECT r2 = { 2, 2, 6, 6 };
    FillRect(dc, &r2, red);
    CHECK(PX(p, 64, 2, 2) == 0xFF0000 && PX(p, 64, 5, 5) == 0xFF0000 && PX(p, 64, 6, 6) == 0xFFFFFF);   /* right/bottom excluded */
    CHECK(GetPixel(dc, 3, 3) == RGB(255, 0, 0) && SetPixel(dc, 1, 1, RGB(0, 0, 255)) == RGB(0, 0, 255) && PX(p, 64, 1, 1) == 0x0000FF);

    /* Rectangle: pen outline on l..r-1, brush inside */
    clear(p, 64 * 64, 0xFFFFFF);
    SelectObject(dc, GetStockObject(BLACK_PEN)); SelectObject(dc, red);
    CHECK(Rectangle(dc, 10, 10, 20, 20));
    CHECK(PX(p, 64, 10, 10) == 0 && PX(p, 64, 19, 19) == 0 && PX(p, 64, 15, 15) == 0xFF0000 && PX(p, 64, 20, 20) == 0xFFFFFF && PX(p, 64, 15, 10) == 0);
    /* lines leave out their end point */
    clear(p, 64 * 64, 0xFFFFFF);
    MoveToEx(dc, 0, 30, NULL); LineTo(dc, 10, 30);
    CHECK(PX(p, 64, 0, 30) == 0 && PX(p, 64, 9, 30) == 0 && PX(p, 64, 10, 30) == 0xFFFFFF);
    POINT cp; CHECK(GetCurrentPositionEx(dc, &cp) && cp.x == 10 && cp.y == 30);
    /* XOR twice restores */
    SetROP2(dc, R2_XORPEN);
    HPEN wp = CreatePen(PS_SOLID, 1, RGB(255, 255, 255));
    SelectObject(dc, wp);
    MoveToEx(dc, 0, 31, NULL); LineTo(dc, 10, 31);
    CHECK(PX(p, 64, 5, 31) == 0);
    MoveToEx(dc, 0, 31, NULL); LineTo(dc, 10, 31);
    CHECK(PX(p, 64, 5, 31) == 0xFFFFFF);
    SetROP2(dc, R2_COPYPEN);
    /* a wide pen */
    HPEN thick = CreatePen(PS_SOLID, 5, RGB(0, 128, 0));
    SelectObject(dc, thick);
    MoveToEx(dc, 5, 45, NULL); LineTo(dc, 40, 45);
    CHECK(PX(p, 64, 20, 43) == 0x008000 && PX(p, 64, 20, 47) == 0x008000 && PX(p, 64, 20, 49) == 0xFFFFFF);
    /* dashed cosmetic pen: gaps */
    clear(p, 64 * 64, 0xFFFFFF);
    HPEN dash = CreatePen(PS_DOT, 1, RGB(0, 0, 0));
    SelectObject(dc, dash); SetBkMode(dc, TRANSPARENT);
    MoveToEx(dc, 0, 5, NULL); LineTo(dc, 20, 5);
    CHECK(PX(p, 64, 0, 5) == 0 && PX(p, 64, 3, 5) == 0xFFFFFF && PX(p, 64, 6, 5) == 0);
    SetBkMode(dc, OPAQUE);
    SelectObject(dc, GetStockObject(BLACK_PEN));

    /* ellipse and polygon fills */
    clear(p, 64 * 64, 0xFFFFFF);
    SelectObject(dc, GetStockObject(NULL_PEN));
    CHECK(Ellipse(dc, 0, 0, 21, 21));
    CHECK(PX(p, 64, 10, 10) == 0xFF0000 && PX(p, 64, 0, 0) == 0xFFFFFF && PX(p, 64, 1, 10) == 0xFF0000);
    POINT tri[3] = { { 30, 0 }, { 60, 0 }, { 30, 30 } };
    CHECK(Polygon(dc, tri, 3));
    CHECK(PX(p, 64, 32, 2) == 0xFF0000 && PX(p, 64, 58, 28) == 0xFFFFFF);

    /* blits between DIBs and ROPs */
    HDC dc2; HBITMAP bm2; DWORD *q = dib(&dc2, &bm2, 16, 16, TRUE);
    clear(q, 256, 0x00123456);
    clear(p, 64 * 64, 0);
    CHECK(BitBlt(dc, 4, 4, 8, 8, dc2, 0, 0, SRCCOPY));
    CHECK(PX(p, 64, 4, 4) == 0x123456 && PX(p, 64, 11, 11) == 0x123456 && PX(p, 64, 12, 12) == 0);
    CHECK(BitBlt(dc, 4, 4, 8, 8, dc2, 0, 0, SRCINVERT) && PX(p, 64, 5, 5) == 0);
    CHECK(PatBlt(dc, 0, 0, 4, 4, DSTINVERT) && PX(p, 64, 1, 1) == 0xFFFFFF);
    CHECK(PatBlt(dc, 0, 0, 4, 4, BLACKNESS) && PX(p, 64, 1, 1) == 0);
    SelectObject(dc, red);
    CHECK(PatBlt(dc, 0, 0, 4, 4, PATCOPY) && PX(p, 64, 2, 2) == 0xFF0000);
    /* StretchBlt doubles */
    q[0] = 0x0000FF; q[1] = 0x00FF00; q[16] = 0xFF0000; q[17] = 0xFFFFFF;
    CHECK(StretchBlt(dc, 20, 20, 4, 4, dc2, 0, 0, 2, 2, SRCCOPY));
    CHECK(PX(p, 64, 20, 20) == 0x0000FF && PX(p, 64, 21, 21) == 0x0000FF && PX(p, 64, 22, 20) == 0x00FF00 && PX(p, 64, 20, 22) == 0xFF0000 && PX(p, 64, 23, 23) == 0xFFFFFF);
    /* mirrored */
    CHECK(StretchBlt(dc, 30, 20, 2, 1, dc2, 2, 0, -2, 1, SRCCOPY) && PX(p, 64, 30, 20) == 0x00FF00 && PX(p, 64, 31, 20) == 0x0000FF);

    /* monochrome to colour: 0 bits take the text colour, 1 bits the background colour */
    static const BYTE mono_bits[16] = { 0xF0, 0, 0xF0, 0, 0xF0, 0, 0xF0, 0, 0xF0, 0, 0xF0, 0, 0xF0, 0, 0xF0, 0 };
    HBITMAP mono = CreateBitmap(8, 8, 1, 1, mono_bits);
    HDC mdc = CreateCompatibleDC(dc);
    SelectObject(mdc, mono);
    SetTextColor(dc, RGB(255, 0, 0)); SetBkColor(dc, RGB(0, 255, 0));
    CHECK(BitBlt(dc, 40, 0, 8, 8, mdc, 0, 0, SRCCOPY));
    CHECK(PX(p, 64, 40, 0) == 0x00FF00 && PX(p, 64, 44, 0) == 0xFF0000);
    /* colour to monochrome: the source background colour becomes white */
    HBITMAP mono2 = CreateCompatibleBitmap(mdc, 8, 8);
    HDC mdc2 = CreateCompatibleDC(NULL);
    SelectObject(mdc2, mono2);
    clear(q, 256, 0x000000); q[0] = 0x00FFFF00;
    SetBkColor(dc2, RGB(255, 255, 0));   /* the pixel 0x00FFFF00 */
    CHECK(BitBlt(mdc2, 0, 0, 8, 8, dc2, 0, 0, SRCCOPY));
    CHECK(GetPixel(mdc2, 0, 0) == RGB(255, 255, 255) && GetPixel(mdc2, 1, 0) == 0);
    BITMAP bmo; CHECK(GetObjectW(mono2, sizeof bmo, &bmo) == sizeof bmo && bmo.bmBitsPixel == 1);

    /* bottom-up DIB sources */
    DWORD src[4] = { 0x111111, 0x222222, 0x333333, 0x444444 };   /* bottom row first */
    BITMAPINFO bi = { 0 }; bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 2; bi.bmiHeader.biHeight = 2; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    CHECK(StretchDIBits(dc, 50, 50, 2, 2, 0, 0, 2, 2, src, &bi, DIB_RGB_COLORS, SRCCOPY) == 2);
    CHECK(PX(p, 64, 50, 50) == 0x333333 && PX(p, 64, 50, 51) == 0x111111);
    CHECK(SetDIBitsToDevice(dc, 54, 50, 2, 2, 0, 0, 0, 2, src, &bi, DIB_RGB_COLORS) == 2 && PX(p, 64, 55, 50) == 0x444444 && PX(p, 64, 55, 51) == 0x222222);
    /* GetDIBits from a display-compatible bitmap */
    HBITMAP ddb = CreateCompatibleBitmap(dc, 4, 4);
    HDC ddc = CreateCompatibleDC(dc); HGDIOBJ old = SelectObject(ddc, ddb);
    RECT four = { 0, 0, 4, 4 }; FillRect(ddc, &four, red);
    SelectObject(ddc, old);
    BITMAPINFO gi = { 0 }; gi.bmiHeader.biSize = sizeof gi.bmiHeader;
    CHECK(GetDIBits(dc, ddb, 0, 0, NULL, &gi, DIB_RGB_COLORS) && gi.bmiHeader.biWidth == 4 && gi.bmiHeader.biHeight == 4 && gi.bmiHeader.biBitCount == 32);
    DWORD got[16] = { 0 };
    gi.bmiHeader.biHeight = -4; gi.bmiHeader.biCompression = BI_RGB;
    CHECK(GetDIBits(dc, ddb, 0, 4, got, &gi, DIB_RGB_COLORS) == 4 && (got[5] & 0xFFFFFF) == 0xFF0000);

    /* regions */
    HRGN a = CreateRectRgn(0, 0, 10, 10), b = CreateRectRgn(5, 5, 15, 15), c = CreateRectRgn(0, 0, 0, 0);
    CHECK(CombineRgn(c, a, b, RGN_OR) == COMPLEXREGION && PtInRegion(c, 12, 12) && !PtInRegion(c, 12, 2));
    CHECK(CombineRgn(c, a, b, RGN_AND) == SIMPLEREGION);
    RECT box; CHECK(GetRgnBox(c, &box) == SIMPLEREGION && box.left == 5 && box.right == 10);
    CHECK(CombineRgn(c, a, b, RGN_DIFF) == COMPLEXREGION && !PtInRegion(c, 7, 7) && PtInRegion(c, 2, 2));
    CHECK(CombineRgn(c, a, b, RGN_XOR) == COMPLEXREGION && !PtInRegion(c, 7, 7) && PtInRegion(c, 12, 12));
    HRGN e = CreateEllipticRgn(0, 0, 20, 20);
    CHECK(PtInRegion(e, 10, 10) && !PtInRegion(e, 0, 0));
    DWORD rd = GetRegionData(c, 0, NULL);
    CHECK(rd > sizeof(RGNDATAHEADER));
    CHECK(EqualRgn(a, a) && !EqualRgn(a, b));
    /* clipping */
    clear(p, 64 * 64, 0);
    CHECK(SelectClipRgn(dc, a) == SIMPLEREGION);
    FillRect(dc, &r, (HBRUSH)GetStockObject(WHITE_BRUSH));
    CHECK(PX(p, 64, 5, 5) == 0xFFFFFF && PX(p, 64, 12, 12) == 0);
    CHECK(GetClipBox(dc, &box) == SIMPLEREGION && box.right == 10);
    CHECK(ExcludeClipRect(dc, 0, 0, 5, 5) == COMPLEXREGION);
    clear(p, 64 * 64, 0);
    FillRect(dc, &r, (HBRUSH)GetStockObject(WHITE_BRUSH));
    CHECK(PX(p, 64, 2, 2) == 0 && PX(p, 64, 7, 7) == 0xFFFFFF);
    SelectClipRgn(dc, NULL);
    CHECK(GetClipBox(dc, &box) == SIMPLEREGION && box.right == 64);

    /* SaveDC/RestoreDC */
    SetTextColor(dc, RGB(1, 2, 3));
    HGDIOBJ pen_before = GetCurrentObject(dc, OBJ_PEN);
    int saved = SaveDC(dc);
    SetTextColor(dc, RGB(9, 9, 9)); SelectObject(dc, thick);
    CHECK(RestoreDC(dc, saved) && GetTextColor(dc) == RGB(1, 2, 3) && GetCurrentObject(dc, OBJ_PEN) == pen_before && pen_before != thick);

    /* mapping modes and world transforms */
    clear(p, 64 * 64, 0);
    SetMapMode(dc, MM_ANISOTROPIC); SetWindowExtEx(dc, 100, 100, NULL); SetViewportExtEx(dc, 50, 50, NULL);
    RECT big = { 0, 0, 40, 40 };
    FillRect(dc, &big, (HBRUSH)GetStockObject(WHITE_BRUSH));
    CHECK(PX(p, 64, 19, 19) == 0xFFFFFF && PX(p, 64, 20, 20) == 0);
    POINT lp = { 100, 100 }; CHECK(LPtoDP(dc, &lp, 1) && lp.x == 50 && lp.y == 50);
    SetMapMode(dc, MM_TEXT);
    CHECK(SetGraphicsMode(dc, GM_ADVANCED));
    XFORM xf = { 1, 0, 0, 1, 30, 0 };
    CHECK(SetWorldTransform(dc, &xf));
    clear(p, 64 * 64, 0);
    RECT sm = { 0, 0, 4, 4 }; FillRect(dc, &sm, (HBRUSH)GetStockObject(WHITE_BRUSH));
    CHECK(PX(p, 64, 31, 1) == 0xFFFFFF && PX(p, 64, 1, 1) == 0);
    CHECK(ModifyWorldTransform(dc, NULL, MWT_IDENTITY) && SetGraphicsMode(dc, GM_COMPATIBLE));

    /* paths */
    clear(p, 64 * 64, 0);
    CHECK(BeginPath(dc) && Rectangle(dc, 10, 10, 30, 30) && EndPath(dc));
    CHECK(GetPath(dc, NULL, NULL, 0) == 4);
    SelectObject(dc, red);
    CHECK(FillPath(dc));
    CHECK(PX(p, 64, 15, 15) == 0xFF0000 && PX(p, 64, 35, 35) == 0);
    CHECK(BeginPath(dc) && Ellipse(dc, 0, 0, 20, 20) && EndPath(dc));
    HRGN pr = PathToRegion(dc);
    CHECK(pr && PtInRegion(pr, 10, 10) && !PtInRegion(pr, 1, 1));

    /* alpha blending and transparency */
    clear(p, 64 * 64, 0);
    clear(q, 256, 0xFFFFFF);
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 128, 0 };
    CHECK(AlphaBlend(dc, 0, 0, 4, 4, dc2, 0, 0, 4, 4, bf));
    DWORD v = PX(p, 64, 1, 1);
    CHECK((v & 0xFF) >= 0x7E && (v & 0xFF) <= 0x81);
    q[0] = 0x00FF00FF;   /* the key colour */
    clear(p, 64 * 64, 0);
    CHECK(TransparentBlt(dc, 0, 0, 2, 1, dc2, 0, 0, 2, 1, RGB(255, 0, 255)));
    CHECK(PX(p, 64, 0, 0) == 0 && PX(p, 64, 1, 0) == 0xFFFFFF);
    /* MaskBlt: the source where the mask is 1, the destination where it is 0. Regression: the mask
     * offset (mx, my) was ignored, so image-list strips used the first image's mask for all */
    {
        BYTE mbits[2 * 8] = { 0 };   /* 16x8, word-aligned rows: left 8 columns 0, right 8 columns 1 */
        for (int y = 0; y < 8; y++) mbits[y * 2 + 1] = 0xFF;
        HBITMAP mk = CreateBitmap(16, 8, 1, 1, mbits);
        clear(q, 256, 0x00FF00);
        clear(p, 64 * 64, 0x0000FF);
        CHECK(MaskBlt(dc, 0, 0, 4, 4, dc2, 0, 0, mk, 8, 0, MAKEROP4(SRCCOPY, 0x00AA0029)));
        CHECK(PX(p, 64, 1, 1) == 0x00FF00);   /* the mask from column 8: 1, so the source */
        clear(p, 64 * 64, 0x0000FF);
        CHECK(MaskBlt(dc, 0, 0, 4, 4, dc2, 0, 0, mk, 0, 0, MAKEROP4(SRCCOPY, 0x00AA0029)));
        CHECK(PX(p, 64, 1, 1) == 0x0000FF);   /* column 0: 0, so the destination stays */
        DeleteObject(mk);
    }

    /* text */
    HFONT f = CreateFontW(-20, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, L"Arial");
    CHECK(f && GetObjectType(f) == OBJ_FONT);
    SelectObject(dc, f);
    TEXTMETRICW tm;
    CHECK(GetTextMetricsW(dc, &tm) && tm.tmHeight >= 20 && tm.tmAscent > tm.tmDescent && tm.tmAveCharWidth > 0 && (tm.tmPitchAndFamily & TMPF_TRUETYPE));
    WCHAR face[64]; CHECK(GetTextFaceW(dc, 64, face) && !wcscmp(face, L"Arial"));
    SIZE sz; CHECK(GetTextExtentPoint32W(dc, L"Hello", 5, &sz) && sz.cx > 20 && sz.cy == tm.tmHeight);
    int wi = 0, ww = 0; CHECK(GetCharWidth32W(dc, 'i', 'i', &wi) && GetCharWidth32W(dc, 'W', 'W', &ww) && wi < ww);
    int fit = 0, dxs[5]; SIZE fs;
    CHECK(GetTextExtentExPointW(dc, L"Hello", 5, sz.cx / 2, &fit, dxs, &fs) && fit > 0 && fit < 5 && dxs[4] == sz.cx);
    clear(p, 64 * 64, 0xFFFFFF);
    SetTextColor(dc, RGB(0, 0, 0)); SetBkMode(dc, TRANSPARENT);
    CHECK(TextOutW(dc, 2, 2, L"Wg", 2));
    int dark = 0;
    for (int y = 0; y < 30; y++) for (int x = 0; x < 40; x++) if ((PX(p, 64, x, y) & 0xFF) < 0x80) dark++;
    CHECK(dark > 20);
    SetBkColor(dc, RGB(0, 0, 255));
    RECT op = { 40, 40, 60, 60 };
    CHECK(ExtTextOutW(dc, 40, 40, ETO_OPAQUE, &op, L"", 0, NULL) && PX(p, 64, 59, 59) == 0x0000FF);
    RECT calc = { 0, 0, 200, 0 };
    CHECK(DrawTextW(dc, L"one", -1, &calc, DT_CALCRECT) == tm.tmHeight && calc.right > 0);
    calc.right = 200; calc.bottom = 0;
    CHECK(DrawTextW(dc, L"one\ntwo", -1, &calc, DT_CALCRECT) == 2 * tm.tmHeight);
    GLYPHMETRICS gm; MAT2 mat = { { 0, 1 }, { 0, 0 }, { 0, 0 }, { 0, 1 } };
    CHECK(GetGlyphOutlineW(dc, 'A', GGO_METRICS, &gm, 0, NULL, &mat) != GDI_ERROR && gm.gmCellIncX > 0 && gm.gmBlackBoxY > 5);
    CHECK(GetGlyphOutlineW(dc, 'A', GGO_GRAY8_BITMAP, &gm, 0, NULL, &mat) > 0 && GetGlyphOutlineW(dc, 'A', GGO_NATIVE, &gm, 0, NULL, &mat) > 16);
    UINT otm = GetOutlineTextMetricsW(dc, 0, NULL);
    CHECK(otm > sizeof(OUTLINETEXTMETRICW));
    OUTLINETEXTMETRICW *o = (OUTLINETEXTMETRICW *)malloc(otm);
    CHECK(GetOutlineTextMetricsW(dc, otm, o) == otm && o->otmEMSquare > 0 && o->otmTextMetrics.tmHeight == tm.tmHeight);
    free(o);
    CHECK(GetFontData(dc, 0x656D616E /* 'name' */, 0, NULL, 0) != GDI_ERROR);
    LOGFONTW lf = { 0 }; lf.lfCharSet = DEFAULT_CHARSET;
    EnumFontFamiliesExW(dc, &lf, (FONTENUMPROCW)font_cb, 0, 0);
    CHECK(fonts_seen > 0);

    /* system colours */
    CHECK(GetSysColor(COLOR_WINDOW) == RGB(255, 255, 255) && GetSysColor(COLOR_BTNFACE) == RGB(240, 240, 240));
    HBRUSH sb = GetSysColorBrush(COLOR_WINDOW);
    CHECK(GetObjectType(sb) == OBJ_BRUSH && GetObjectW(sb, sizeof lb, &lb) && lb.lbColor == RGB(255, 255, 255));

    /* window DCs: the class background, then drawing that GetPixel reads back */
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = wproc; wc.lpszClassName = L"TitaniaGdiTest"; wc.hbrBackground = CreateSolidBrush(RGB(0, 200, 0));
    RegisterClassW(&wc);
    HWND wnd = CreateWindowExW(0, L"TitaniaGdiTest", L"gdi", WS_OVERLAPPEDWINDOW, 0, 0, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(wnd != NULL);
    ShowWindow(wnd, SW_SHOW);
    UpdateWindow(wnd);
    MSG msg; while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    HDC wdc = GetDC(wnd);
    CHECK(wdc && WindowFromDC(wdc) == wnd);
    /* regression: GetDC(NULL)'s screen DC belongs to the desktop window (ANGLE checks it; Chromium had no GPU) */
    {
        HDC sdc = GetDC(NULL);
        CHECK(sdc && WindowFromDC(sdc) == GetDesktopWindow() && GetDesktopWindow() != NULL);
        ReleaseDC(NULL, sdc);
        HDC ddc = CreateDCW(L"DISPLAY", NULL, NULL, NULL);
        CHECK(ddc && WindowFromDC(ddc) == NULL);   /* a display DC from CreateDC has no window */
        DeleteDC(ddc);
        HDC mdc = CreateCompatibleDC(NULL);
        CHECK(WindowFromDC(mdc) == NULL);
        DeleteDC(mdc);
        CHECK(WindowFromDC((HDC)(ULONG_PTR)0xdead0) == NULL);
    }
    PAINTSTRUCT ps;
    HDC pdc = BeginPaint(wnd, &ps);
    CHECK(pdc && GetPixel(pdc, 5, 5) == RGB(0, 200, 0));   /* WM_ERASEBKGND filled it with the class brush */
    EndPaint(wnd, &ps);
    RECT wr = { 0, 0, 10, 10 }; FillRect(wdc, &wr, red);
    CHECK(GetPixel(wdc, 5, 5) == RGB(255, 0, 0) && GetPixel(wdc, 15, 15) == RGB(0, 200, 0));
    CHECK(ReleaseDC(wnd, wdc) == 1);
    DestroyWindow(wnd);

    DeleteObject(f); DeleteObject(red); DeleteObject(wp); DeleteObject(thick); DeleteObject(dash);
    DeleteDC(dc); DeleteDC(dc2); DeleteDC(mdc); DeleteDC(mdc2); DeleteDC(ddc);
    DeleteObject(bm); DeleteObject(bm2); DeleteObject(mono); DeleteObject(mono2); DeleteObject(ddb);
    test_frame_control();
    if (!fails) printf("GDI OK\n");
    return fails;
}
