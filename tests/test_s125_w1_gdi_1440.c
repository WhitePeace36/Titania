/* Regression test for Sweep 125 Wave 1 (Win11 26100 GDI/Metafile/User32 Draw parity):
 *   S125-OPEN-4  (RP-09): GetOutlineTextMetricsW/A SYSTEM_FONT otmEMSquare == 13 (tmHeight - tmInternalLeading)
 *   S125-OPEN-5  (RP-10): GetMetaFileBitsEx undersized buffer -> 0, buffer untouched, LastError kept
 *   S125-OPEN-7  (RP-13): GetEnhMetaFileHeader snaps n down to {88, 100, 108} struct versions
 *   S125-OPEN-24 (WO-66): DrawEdge(NULL) -> FALSE/6 while still applying BF_ADJUST; DrawFrameControl DFCS_ADJUSTRECT
 *   S125-OPEN-25 (WO-67): GetTextExtentExPointW(n < 0) clears LastError to 0 (preserving GetTextExtentPointI)
 *   S125-OPEN-26 (WO-68): GetCharABCWidthsW(dc, 0, 0x10000, abc) -> FALSE, LastError kept
 *   S125-OPEN-27 (WO-72): LPtoDP(NULL, &pt, 1) -> FALSE/87 (matching DPtoLP)
 *   S125-OPEN-28 (WO-73): GetPath short buffer sets 87 on x64 and keeps LastError on x86 WOW64
 *   S125-OPEN-29 (WO-74): ExtCreatePen(PS_USERSTYLE, 0, NULL) -> NULL/87 (while non-NULL ustyle keeps LastError)
 *   S125-OPEN-30 (WO-76): GetTabbedTextExtentW(dc, s, 0, 0, NULL) -> MAKELONG(0, tmHeight) + LastError 0
 *   S125-OPEN-31 (WO-76): GetMiterLimit(dc, NULL) -> FALSE/kept; SetMiterLimit(dc, 0.5f) -> FALSE/87 (x64) or kept (x86)
 *   S125-OPEN-32 (WO-80): GetSysColor out-of-range (-1, 31) -> 0/87 (in-range 25 keeps LastError)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define KEPT 0x12345678u
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s | ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)GetLastError()); \
        fails++; \
    } \
} while (0)

static void test_open4_outline_tm_sysfont(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ old = SelectObject(dc, GetStockObject(SYSTEM_FONT));
    TEXTMETRICW tm = { 0 };
    CHECK(GetTextMetricsW(dc, &tm), "GetTextMetricsW(SYSTEM_FONT)");

    UINT n0 = GetOutlineTextMetricsW(dc, 0, NULL);
    CHECK(n0 == sizeof(OUTLINETEXTMETRICW) + 32, "OTMW SYSTEM_FONT size=%u want=%u",
          n0, (unsigned)(sizeof(OUTLINETEXTMETRICW) + 32));
    BYTE buf[512];
    memset(buf, 0, sizeof buf);
    UINT n1 = GetOutlineTextMetricsW(dc, n0, (LPOUTLINETEXTMETRICW)buf);
    OUTLINETEXTMETRICW *o = (OUTLINETEXTMETRICW *)buf;
    UINT want_em = (UINT)(tm.tmHeight - tm.tmInternalLeading);
    CHECK(n1 == n0 && o->otmEMSquare == want_em && want_em == 13,
          "OTMW SYSTEM_FONT em=%u want=%u", o->otmEMSquare, want_em);

    /* ANSI twin copies otmEMSquare from W */
    UINT na0 = GetOutlineTextMetricsA(dc, 0, NULL);
    BYTE abuf[512];
    memset(abuf, 0, sizeof abuf);
    UINT na1 = GetOutlineTextMetricsA(dc, na0, (LPOUTLINETEXTMETRICA)abuf);
    OUTLINETEXTMETRICA *oa = (OUTLINETEXTMETRICA *)abuf;
    CHECK(na1 == na0 && oa->otmEMSquare == 13, "OTMA SYSTEM_FONT em=%u", oa->otmEMSquare);

    /* TrueType font must keep units_per_EM (not tmHeight - tmInternalLeading) */
    HFONT hf = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
    SelectObject(dc, hf);
    memset(buf, 0, sizeof buf);
    UINT nt = GetOutlineTextMetricsW(dc, sizeof buf, (LPOUTLINETEXTMETRICW)buf);
    CHECK(nt >= sizeof(OUTLINETEXTMETRICW) && o->otmEMSquare >= 256,
          "OTMW TrueType em=%u", o->otmEMSquare);

    SelectObject(dc, old);
    DeleteObject(hf);
    DeleteDC(dc);
}

static void test_open5_getmetafilebitsex(void)
{
    HDC m = CreateMetaFileW(NULL);
    MoveToEx(m, 0, 0, NULL);
    LineTo(m, 10, 10);
    HMETAFILE hmf = CloseMetaFile(m);
    CHECK(hmf != NULL, "CloseMetaFile");

    SetLastError(KEPT);
    UINT sz = GetMetaFileBitsEx(hmf, 0, NULL);
    CHECK(sz > 18 && GetLastError() == KEPT, "GetMetaFileBitsEx size query sz=%u", sz);

    BYTE b[256];
    memset(b, 0xCC, sizeof b);
    SetLastError(KEPT);
    UINT r0 = GetMetaFileBitsEx(hmf, 0, b);
    CHECK(r0 == 0 && b[0] == 0xCC && GetLastError() == KEPT,
          "GetMetaFileBitsEx(0, b) r=%u b0=0x%02x", r0, b[0]);

    memset(b, 0xCC, sizeof b);
    SetLastError(KEPT);
    UINT r8 = GetMetaFileBitsEx(hmf, 8, b);
    CHECK(r8 == 0 && b[0] == 0xCC && b[7] == 0xCC && GetLastError() == KEPT,
          "GetMetaFileBitsEx(8, b) r=%u b0=0x%02x", r8, b[0]);

    memset(b, 0xCC, sizeof b);
    SetLastError(KEPT);
    UINT rless = GetMetaFileBitsEx(hmf, sz - 1, b);
    CHECK(rless == 0 && b[0] == 0xCC && GetLastError() == KEPT,
          "GetMetaFileBitsEx(sz-1, b) r=%u", rless);

    SetLastError(KEPT);
    UINT rex = GetMetaFileBitsEx(hmf, sz, b);
    CHECK(rex == sz && GetLastError() == KEPT, "GetMetaFileBitsEx(sz, b) r=%u", rex);

    SetLastError(KEPT);
    UINT rbad = GetMetaFileBitsEx((HMETAFILE)(ULONG_PTR)0x12345, 32, b);
    CHECK(rbad == 0 && GetLastError() == ERROR_INVALID_HANDLE, "GetMetaFileBitsEx(bad) r=%u", rbad);

    DeleteMetaFile(hmf);
}

static void test_open7_getenhmetafileheader_snap(void)
{
    HDC m = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    MoveToEx(m, 0, 0, NULL);
    LineTo(m, 10, 10);
    HENHMETAFILE hemf = CloseEnhMetaFile(m);
    CHECK(hemf != NULL, "CloseEnhMetaFile");

    UINT sz = GetEnhMetaFileHeader(hemf, 0, NULL);
    CHECK(sz == 108, "GetEnhMetaFileHeader query=%u", sz);

    BYTE buf[160];
    memset(buf, 0xCC, sizeof buf);
    SetLastError(KEPT);
    CHECK(GetEnhMetaFileHeader(hemf, 87, (LPENHMETAHEADER)buf) == 0 &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && buf[0] == 0xCC,
          "EMH n=87");

    UINT sizes[] = { 88, 95, 99, 100, 101, 107, 108, 128 };
    UINT wants[] = { 88, 88, 88, 100, 100, 100, 108, 108 };
    for (int i = 0; i < (int)(sizeof sizes / sizeof sizes[0]); i++) {
        memset(buf, 0xCC, sizeof buf);
        SetLastError(KEPT);
        UINT r = GetEnhMetaFileHeader(hemf, sizes[i], (LPENHMETAHEADER)buf);
        CHECK(r == wants[i] && GetLastError() == KEPT && buf[0] != 0xCC && buf[wants[i]] == 0xCC,
              "EMH n=%u got=%u want=%u tail=0x%02x", sizes[i], r, wants[i], buf[wants[i]]);
    }

    DeleteEnhMetaFile(hemf);
}

static void test_open24_drawedge_dfc(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 32;
    bi.bmiHeader.biHeight = -32;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    DWORD *px = NULL;
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    HGDIOBJ old = SelectObject(dc, bm);
    for (int i = 0; i < 32 * 32; i++) px[i] = 0x00112233;

    /* DrawEdge(NULL, &r, EDGE_RAISED, BF_RECT | BF_ADJUST): FALSE/6 AND still adjusts r */
    RECT rn = { 0, 0, 20, 20 };
    SetLastError(KEPT);
    BOOL ok = DrawEdge(NULL, &rn, EDGE_RAISED, BF_RECT | BF_ADJUST);
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE &&
          rn.left == 2 && rn.top == 2 && rn.right == 18 && rn.bottom == 18,
          "DrawEdge(NULL, BF_ADJUST) ok=%d r=(%ld,%ld,%ld,%ld)",
          ok, rn.left, rn.top, rn.right, rn.bottom);

    /* DrawEdge(NULL) without BF_ADJUST: FALSE/6, rect untouched */
    RECT rn2 = { 0, 0, 20, 20 };
    SetLastError(KEPT);
    ok = DrawEdge(NULL, &rn2, EDGE_RAISED, BF_RECT);
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE &&
          rn2.left == 0 && rn2.top == 0 && rn2.right == 20 && rn2.bottom == 20,
          "DrawEdge(NULL) ok=%d", ok);

    /* DrawEdge(valid DC, BF_ADJUST) */
    RECT r2 = { 0, 0, 20, 20 };
    CHECK(DrawEdge(dc, &r2, EDGE_RAISED, BF_RECT | BF_ADJUST) &&
          r2.left == 2 && r2.top == 2 && r2.right == 18 && r2.bottom == 18,
          "DrawEdge(dc, BF_ADJUST) r=(%ld,%ld,%ld,%ld)", r2.left, r2.top, r2.right, r2.bottom);

    /* DrawFrameControl DFCS_ADJUSTRECT */
    RECT r3 = { 0, 0, 20, 20 };
    CHECK(DrawFrameControl(dc, &r3, DFC_BUTTON, DFCS_BUTTONPUSH | DFCS_ADJUSTRECT) &&
          r3.left == 2 && r3.top == 2 && r3.right == 18 && r3.bottom == 18,
          "DrawFrameControl(BUTTONPUSH|ADJUSTRECT) r=(%ld,%ld,%ld,%ld)", r3.left, r3.top, r3.right, r3.bottom);

    RECT r4 = { 0, 0, 20, 20 };
    CHECK(DrawFrameControl(dc, &r4, DFC_BUTTON, DFCS_BUTTONPUSH | DFCS_PUSHED | DFCS_FLAT | DFCS_ADJUSTRECT) &&
          r4.left == 1 && r4.top == 1 && r4.right == 19 && r4.bottom == 19,
          "DrawFrameControl(PUSHED|FLAT|ADJUSTRECT) r=(%ld,%ld,%ld,%ld)", r4.left, r4.top, r4.right, r4.bottom);

    RECT r5 = { 0, 0, 20, 20 };
    CHECK(DrawFrameControl(dc, &r5, DFC_SCROLL, DFCS_SCROLLUP | DFCS_ADJUSTRECT) &&
          r5.left == 2 && r5.top == 2 && r5.right == 18 && r5.bottom == 18,
          "DrawFrameControl(SCROLLUP|ADJUSTRECT) r=(%ld,%ld,%ld,%ld)", r5.left, r5.top, r5.right, r5.bottom);

    /* Read-only RECT with DFCS_ADJUSTRECT must fail cleanly without painting */
    RECT *ro = (RECT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc");
    if (ro) {
        ro->left = 0; ro->top = 0; ro->right = 20; ro->bottom = 20;
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        for (int i = 0; i < 32 * 32; i++) px[i] = 0x00445566;
        SetLastError(KEPT);
        BOOL ro_ok = DrawFrameControl(dc, ro, DFC_BUTTON, DFCS_BUTTONPUSH | DFCS_ADJUSTRECT);
        int painted = 0;
        for (int i = 0; i < 32 * 32; i++) if (px[i] != 0x00445566) painted++;
        CHECK(!ro_ok && GetLastError() == ERROR_NOACCESS && painted == 0,
              "DrawFrameControl(RO, ADJUSTRECT) ok=%d painted=%d", ro_ok, painted);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);
}

static void test_open25_open26_text_metrics(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HFONT hf = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
    HGDIOBJ old = SelectObject(dc, hf);

    /* OPEN-25: GetTextExtentExPointW(n < 0) clears LastError to 0 */
    SIZE sz = { -1, -1 };
    int fit = 99;
    SetLastError(KEPT);
    BOOL ok = GetTextExtentExPointW(dc, L"AB", -1, 100, &fit, NULL, &sz);
    CHECK(!ok && GetLastError() == 0, "GetTextExtentExPointW(n=-1) ok=%d", ok);

    /* GetTextExtentExPointW(NULL, 5) keeps LastError; GetTextExtentPointI(n=-1) keeps LastError */
    SetLastError(KEPT);
    ok = GetTextExtentExPointW(dc, NULL, 5, 100, &fit, NULL, &sz);
    CHECK(ok && GetLastError() == KEPT && fit == 0 && sz.cx == 0, "GetTextExtentExPointW(NULL, 5)");

    WORD gi[2] = { 1, 2 };
    SetLastError(KEPT);
    ok = GetTextExtentPointI(dc, gi, -1, &sz);
    CHECK(!ok && GetLastError() == KEPT, "GetTextExtentPointI(n=-1)");

    /* OPEN-26: GetCharABCWidthsW(0, 0x10000, abc) keeps LastError; other invalid args set 87 */
    ABC abc[2];
    SetLastError(KEPT);
    CHECK(!GetCharABCWidthsW(dc, 0, 0x10000, abc) && GetLastError() == KEPT,
          "GetCharABCWidthsW(0, 0x10000)");
    SetLastError(KEPT);
    CHECK(!GetCharABCWidthsW(dc, L'Z', L'A', abc) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetCharABCWidthsW(Z, A)");
    SetLastError(KEPT);
    CHECK(!GetCharABCWidthsW(dc, L'A', L'A', NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetCharABCWidthsW(NULL)");

    SelectObject(dc, old);
    DeleteObject(hf);
    DeleteDC(dc);
}

static void test_open27_open31_dc(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    POINT pt = { 10, 20 };

    /* OPEN-27: LPtoDP(NULL, &pt, 1) -> FALSE / 87 */
    SetLastError(KEPT);
    CHECK(!LPtoDP(NULL, &pt, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "LPtoDP(NULL, &pt, 1)");
    SetLastError(KEPT);
    CHECK(!DPtoLP(NULL, &pt, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "DPtoLP(NULL, &pt, 1)");
    SetLastError(KEPT);
    CHECK(!LPtoDP(dc, NULL, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "LPtoDP(dc, NULL, 1)");
    SetLastError(KEPT);
    CHECK(LPtoDP(NULL, NULL, 0) && GetLastError() == KEPT, "LPtoDP(NULL, NULL, 0)");
    SetLastError(KEPT);
    CHECK(LPtoDP(dc, &pt, -1) && GetLastError() == KEPT, "LPtoDP(dc, &pt, -1)");

    /* OPEN-31: GetMiterLimit(dc, NULL) -> FALSE/kept; SetMiterLimit(0.5f) -> 87 (x64) / kept (x86) */
    float m = -1.0f, oldm = -1.0f;
    CHECK(GetMiterLimit(dc, &m) && m == 10.0f, "GetMiterLimit default=%f", m);

    SetLastError(KEPT);
    CHECK(!GetMiterLimit(dc, NULL) && GetLastError() == KEPT, "GetMiterLimit(dc, NULL)");
    SetLastError(KEPT);
    CHECK(!GetMiterLimit(NULL, &m) && GetLastError() == ERROR_INVALID_PARAMETER, "GetMiterLimit(NULL, &m)");

    SetLastError(KEPT);
    BOOL sm05 = SetMiterLimit(dc, 0.5f, &oldm);
    DWORD want_sm = sizeof(void *) == 8 ? ERROR_INVALID_PARAMETER : KEPT;
    CHECK(!sm05 && GetLastError() == want_sm, "SetMiterLimit(0.5f) want_gle=%lu", (unsigned long)want_sm);

    SetLastError(KEPT);
    CHECK(!SetMiterLimit(NULL, 2.0f, &oldm) && GetLastError() == ERROR_INVALID_HANDLE, "SetMiterLimit(NULL)");

    DeleteDC(dc);
}

static void test_open28_getpath_wow64(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    BeginPath(dc);
    MoveToEx(dc, 0, 0, NULL);
    LineTo(dc, 10, 0);
    LineTo(dc, 5, 10);
    CloseFigure(dc);
    EndPath(dc);

    CHECK(GetPath(dc, NULL, NULL, 0) == 3, "GetPath count");
    POINT pts[4];
    BYTE ty[4];
    SetLastError(KEPT);
    int r = GetPath(dc, pts, ty, 1);
    DWORD want_e = sizeof(void *) == 8 ? ERROR_INVALID_PARAMETER : KEPT;
    CHECK(r == -1 && GetLastError() == want_e, "GetPath short r=%d want_gle=%lu", r, (unsigned long)want_e);
    CHECK(GetPath(dc, pts, ty, 3) == 3, "GetPath exact");

    DeleteDC(dc);
}

static void test_open29_extcreatepen(void)
{
    LOGBRUSH lb = { BS_SOLID, RGB(255, 0, 0), 0 };
    DWORD style[2] = { 2, 2 };

    /* ustyle == NULL with nstyle == 0 -> 87 */
    SetLastError(KEPT);
    HPEN p = ExtCreatePen(PS_GEOMETRIC | PS_USERSTYLE, 1, &lb, 0, NULL);
    CHECK(!p && GetLastError() == ERROR_INVALID_PARAMETER, "ExtCreatePen(USERSTYLE, 0, NULL)");

    /* ustyle != NULL with nstyle == 0 -> kept */
    SetLastError(KEPT);
    p = ExtCreatePen(PS_GEOMETRIC | PS_USERSTYLE, 1, &lb, 0, style);
    CHECK(!p && GetLastError() == KEPT, "ExtCreatePen(USERSTYLE, 0, style)");
}

static void test_open30_tabbed_text_extent(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HFONT hf = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
    HGDIOBJ old = SelectObject(dc, hf);
    TEXTMETRICW tm = { 0 };
    CHECK(GetTextMetricsW(dc, &tm) && tm.tmHeight > 0, "GetTextMetricsW");

    SetLastError(KEPT);
    DWORD d0 = GetTabbedTextExtentW(dc, L"", 0, 0, NULL);
    CHECK(d0 == (DWORD)MAKELONG(0, tm.tmHeight) && GetLastError() == 0,
          "GetTabbedTextExtentW(\"\", 0) got=0x%lx want=0x%lx",
          (unsigned long)d0, (unsigned long)MAKELONG(0, tm.tmHeight));

    SetLastError(KEPT);
    DWORD d1 = GetTabbedTextExtentW(dc, L"abc", 0, 0, NULL);
    CHECK(d1 == (DWORD)MAKELONG(0, tm.tmHeight) && GetLastError() == 0,
          "GetTabbedTextExtentW(\"abc\", 0) got=0x%lx", (unsigned long)d1);

    CHECK(GetTabbedTextExtentW(dc, L"abc", -1, 0, NULL) == 0, "GetTabbedTextExtentW(n=-1)");
    CHECK(GetTabbedTextExtentW(dc, NULL, 3, 0, NULL) == 0, "GetTabbedTextExtentW(NULL, 3)");
    CHECK(GetTabbedTextExtentW(NULL, L"", 0, 0, NULL) == 0, "GetTabbedTextExtentW(NULL dc, 0)");

    SelectObject(dc, old);
    DeleteObject(hf);
    DeleteDC(dc);
}

static void test_open32_getsyscolor(void)
{
    SetLastError(KEPT);
    CHECK(GetSysColor(-1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GetSysColor(-1)");
    SetLastError(KEPT);
    CHECK(GetSysColor(31) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GetSysColor(31)");
    SetLastError(KEPT);
    CHECK(GetSysColor(25) == 0 && GetLastError() == KEPT, "GetSysColor(25) unused valid slot");
    SetLastError(KEPT);
    CHECK(GetSysColor(COLOR_WINDOW) != 0 && GetLastError() == KEPT, "GetSysColor(COLOR_WINDOW)");
}

int main(void)
{
    test_open4_outline_tm_sysfont();
    test_open5_getmetafilebitsex();
    test_open7_getenhmetafileheader_snap();
    test_open24_drawedge_dfc();
    test_open25_open26_text_metrics();
    test_open27_open31_dc();
    test_open28_getpath_wow64();
    test_open29_extcreatepen();
    test_open30_tabbed_text_extent();
    test_open32_getsyscolor();
    if (fails) {
        printf("TEST_S125_W1_GDI_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_S125_W1_GDI_1440 OK\n");
    return 0;
}
