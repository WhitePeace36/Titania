/*
 * Wave 980 regression test: Deep Audit #10 P0/P1 fixes across GDI32, User32 Window Tree,
 * and Shell/UxTheme BufferedPaint.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL:%d: " fmt "\n", __LINE__, ##__VA_ARGS__); fails++; } \
} while (0)

/* ---- 1. ExtTextOutA with ETO_PDY on multibyte / mismatched-length strings ---- */
static void test_exttextouta_pdy(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 64, 32);
    HGDIOBJ old = SelectObject(dc, bm);

    /* Embedded NUL and multibyte UTF-8 bytes make UTF-16 len != byte n */
    const char s1[] = "A\xC3\xA9" "B";   /* 4 bytes */
    INT dx1[8] = { 8, 1, 8, -1, 8, 2, 8, 0 };
    CHECK(ExtTextOutA(dc, 2, 4, ETO_PDY, NULL, s1, 4, dx1), "ExtTextOutA(ETO_PDY utf8) failed");

    const char s2[6] = { 'X', 'Y', '\0', 'Z', 'W', 'Q' };
    INT dx2[12] = { 6, 1, 6, -1, 6, 0, 6, 0, 6, 0, 6, 0 };
    CHECK(ExtTextOutA(dc, 2, 16, ETO_PDY, NULL, s2, 6, dx2), "ExtTextOutA(ETO_PDY nul) failed");

    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);
}

/* ---- 2. RestoreDC must not steal a bitmap selected in another DC; CreateICW/A ---- */
static void test_restoredc_busy_bitmap_and_ic(void)
{
    HDC dc1 = CreateCompatibleDC(NULL);
    HDC dc2 = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc1, 16, 16);
    HGDIOBJ def1 = SelectObject(dc1, bm);
    CHECK(def1 != NULL, "SelectObject dc1 failed");

    int saved = SaveDC(dc1);
    CHECK(saved > 0, "SaveDC failed");

    /* Win11 26100 (sweep120_win26100_{x64,x86}.tsv S120-GSA-13): SaveDC pins bm to dc1,
     * so dc2 cannot steal bm while it is on dc1's SaveDC stack and RestoreDC brings bm back. */
    CHECK(SelectObject(dc1, def1) == bm, "deselect bm from dc1 failed");
    CHECK(SelectObject(dc2, bm) == NULL, "SelectObject dc2 must fail while bm is pinned on dc1 SaveDC stack");

    CHECK(RestoreDC(dc1, -1), "RestoreDC failed");
    CHECK(GetCurrentObject(dc1, OBJ_BITMAP) == bm, "RestoreDC must restore pinned bm into dc1");
    CHECK(GetCurrentObject(dc2, OBJ_BITMAP) != bm, "dc2 must not hold bm");

    /* Once deselected with an empty SaveDC stack, bm can be selected into dc2 cleanly */
    CHECK(SelectObject(dc1, def1) == bm, "deselect bm after RestoreDC failed");
    HGDIOBJ def2 = SelectObject(dc2, bm);
    CHECK(def2 != NULL && GetCurrentObject(dc2, OBJ_BITMAP) == bm, "SelectObject dc2 failed after unpin");
    SelectObject(dc2, def2);
    DeleteObject(bm);
    DeleteDC(dc2);
    DeleteDC(dc1);

    HDC icw = CreateICW(L"DISPLAY", NULL, NULL, NULL);
    HDC ica = CreateICA("DISPLAY", NULL, NULL, NULL);
    CHECK(icw != NULL && ica != NULL, "CreateICW/A failed");
    if (icw) DeleteDC(icw);
    if (ica) DeleteDC(ica);
}

/* ---- 3. ScaleViewportExtEx / ScaleWindowExtEx INT_MIN/-1 SIGFPE & overflow ---- */
static void test_scale_ext_overflow(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(SetMapMode(dc, MM_ANISOTROPIC) != 0, "SetMapMode failed");

    SIZE old = { 0, 0 }, cur = { 0, 0 };
    CHECK(SetViewportExtEx(dc, INT_MIN, INT_MIN, NULL), "SetViewportExtEx(INT_MIN) failed");
    CHECK(!ScaleViewportExtEx(dc, 1, -1, 1, -1, &old), "ScaleViewportExtEx(INT_MIN/-1) should fail");
    CHECK(GetViewportExtEx(dc, &cur) && cur.cx == INT_MIN && cur.cy == INT_MIN, "vp_ext mutated on INT_MIN/-1");

    CHECK(SetWindowExtEx(dc, INT_MIN, 100, NULL), "SetWindowExtEx(INT_MIN) failed");
    CHECK(!ScaleWindowExtEx(dc, 1, -1, 1, 1, &old), "ScaleWindowExtEx(INT_MIN/-1) should fail");
    CHECK(GetWindowExtEx(dc, &cur) && cur.cx == INT_MIN && cur.cy == 100, "wnd_ext mutated on INT_MIN/-1");

    CHECK(SetViewportExtEx(dc, 100000, 100000, NULL), "SetViewportExtEx(100000) failed");
    /* recorded on Windows 11: the product keeps its low 32 bits */
    CHECK(ScaleViewportExtEx(dc, 100000, 1, 1, 1, &old) && old.cx == 100000 && old.cy == 100000, "ScaleViewportExtEx overflow should wrap");
    CHECK(!ScaleViewportExtEx(dc, 0, 1, 1, 1, &old), "ScaleViewportExtEx zero should fail");
    CHECK(GetViewportExtEx(dc, &cur) && cur.cx == 1410065408 && cur.cy == 100000, "vp_ext after overflow/zero");

    CHECK(ScaleViewportExtEx(dc, 3, 2, 1, 2, &old), "valid ScaleViewportExtEx failed");
    CHECK(GetViewportExtEx(dc, &cur) && cur.cx == -32385536 && cur.cy == 50000, "valid vp_ext mismatch");

    DeleteDC(dc);
}

/* ---- 4. Poly* signed truncation & unbounded vertex caps ---- */
static void test_poly_bounds(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 16, 16);
    HGDIOBJ old = SelectObject(dc, bm);
    POINT pts[4] = { {0, 0}, {4, 4}, {8, 0}, {12, 4} };
    BYTE types[4] = { PT_MOVETO, PT_LINETO, PT_LINETO, PT_LINETO };

    CHECK(!PolylineTo(dc, pts, 0x80000000u), "PolylineTo(0x80000000) should fail");
    CHECK(!Polyline(dc, pts, 0x01000000), "Polyline(huge) should fail");
    CHECK(!Polygon(dc, pts, 0x01000000), "Polygon(huge) should fail");

    DWORD ucounts[2] = { 0x80000000u, 0x80000000u };
    CHECK(!PolyPolyline(dc, pts, ucounts, 2), "PolyPolyline(wrapping counts) should fail");
    INT icounts[2] = { 0x00400000, 0x00400000 };
    CHECK(!PolyPolygon(dc, pts, icounts, 2), "PolyPolygon(huge sum) should fail");

    CHECK(!PolyBezier(dc, pts, 0x01000001u), "PolyBezier(huge) should fail");
    CHECK(!PolyBezierTo(dc, pts, 0x00C00000u), "PolyBezierTo(huge) should fail");
    CHECK(!PolyDraw(dc, pts, types, 0x01000000), "PolyDraw(huge) should fail");

    /* Valid small calls still succeed */
    CHECK(Polyline(dc, pts, 4), "valid Polyline failed");
    CHECK(Polygon(dc, pts, 3), "valid Polygon failed");

    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);
}

/* ---- 5. ExtCreateRegion huge count & unreadable rects ---- */
static void test_extcreateregion_bounds(void)
{
    /* Win11 26100 (own-tests/table.tsv:wave_980.c:136): huge unreadable nCount returns NULL leaving LastError unchanged */
    RGNDATAHEADER hdr = { sizeof(RGNDATAHEADER), RDH_RECTANGLES, 0x02000000u, 0, { 0, 0, 10, 10 } };
    SetLastError(0);
    HRGN r = ExtCreateRegion(NULL, 0xFFFFFFFFu, (const RGNDATA *)&hdr);
    CHECK(r == NULL && GetLastError() == 0, "ExtCreateRegion huge unreadable nCount should fail leaving LastError=0 (le=%lu)", (unsigned long)GetLastError());

    /* Header right before a NOACCESS guard page with nCount=1000 */
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc failed");
    if (mem) {
        DWORD op = 0;
        VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &op);
        RGNDATAHEADER *gh = (RGNDATAHEADER *)(mem + 4096 - sizeof(RGNDATAHEADER));
        gh->dwSize = sizeof(RGNDATAHEADER);
        gh->iType = RDH_RECTANGLES;
        gh->nCount = 1000;
        gh->nRgnSize = 1000 * sizeof(RECT);
        r = ExtCreateRegion(NULL, sizeof(RGNDATAHEADER) + 1000 * sizeof(RECT), (const RGNDATA *)gh);
        CHECK(r == NULL, "ExtCreateRegion unreadable rects should fail");
        VirtualFree(mem, 0, MEM_RELEASE);
    }
}

/* ---- 6. DrawTextExW/A huge positive count ---- */
static jmp_buf ro_params_jb;
static BYTE *volatile ro_params;
static volatile DWORD dt_read_av_code;
static volatile int dt_expect_read_av;
static LONG CALLBACK ro_params_veh(EXCEPTION_POINTERS *e)
{
    const EXCEPTION_RECORD *r = e->ExceptionRecord;
    if (dt_expect_read_av && r->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && r->ExceptionInformation[0] == 0) {
        dt_read_av_code = r->ExceptionCode;
        dt_expect_read_av = 0;
        longjmp(ro_params_jb, 1);
    }
    if (r->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || r->ExceptionInformation[0] != 1 ||
        r->ExceptionInformation[1] - (ULONG_PTR)ro_params >= sizeof(DRAWTEXTPARAMS)) return EXCEPTION_CONTINUE_SEARCH;
    ro_params = NULL;
    longjmp(ro_params_jb, 1);
}
static void test_drawtext_bounds(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    RECT rc = { 0, 0, 100, 100 };
    WCHAR ws[] = L"hello";
    char as[] = "hello";
    /* Win11 26100 (own-tests/table.tsv:wave_980.c:162-163): INT_MAX over tiny stack buf raises 0xC0000005 */
    void *dt_veh = AddVectoredExceptionHandler(1, ro_params_veh);
    dt_read_av_code = 0; dt_expect_read_av = 1;
    if (!setjmp(ro_params_jb)) { DrawTextExW(dc, ws, INT_MAX, &rc, DT_CALCRECT, NULL); CHECK(0, "DrawTextExW(INT_MAX) should raise 0xC0000005"); }
    dt_expect_read_av = 0;
    CHECK(dt_read_av_code == EXCEPTION_ACCESS_VIOLATION, "DrawTextExW(INT_MAX) must raise 0xC0000005 (got 0x%lx)", (unsigned long)dt_read_av_code);
    dt_read_av_code = 0; dt_expect_read_av = 1;
    if (!setjmp(ro_params_jb)) { DrawTextExA(dc, as, INT_MAX, &rc, DT_CALCRECT, NULL); CHECK(0, "DrawTextExA(INT_MAX) should raise 0xC0000005"); }
    dt_expect_read_av = 0;
    CHECK(dt_read_av_code == EXCEPTION_ACCESS_VIOLATION, "DrawTextExA(INT_MAX) must raise 0xC0000005 (got 0x%lx)", (unsigned long)dt_read_av_code);
    RemoveVectoredExceptionHandler(dt_veh);
    CHECK(DrawTextExW(dc, ws, 5, &rc, DT_CALCRECT, NULL) > 0, "valid DrawTextExW failed");
    CHECK(DrawTextExA(dc, as, 5, &rc, DT_CALCRECT, NULL) > 0, "valid DrawTextExA failed");

    /* Read-only DRAWTEXTPARAMS must be rejected without crashing on uiLengthDrawn write */
    DRAWTEXTPARAMS *ro_p = (DRAWTEXTPARAMS *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ro_p) {
        ro_p->cbSize = sizeof(*ro_p);
        DWORD op = 0;
        VirtualProtect(ro_p, 4096, PAGE_READONLY, &op);
        /* recorded on Windows 11: the write is the program's access violation */
        void *veh = AddVectoredExceptionHandler(1, ro_params_veh);
        ro_params = (BYTE *)ro_p;
        if (!setjmp(ro_params_jb)) { DrawTextExW(dc, ws, 5, &rc, DT_CALCRECT, ro_p); CHECK(0, "DrawTextExW(PAGE_READONLY params) should raise"); }
        CHECK(!ro_params, "the access violation is the write to the parameters");
        RemoveVectoredExceptionHandler(veh);
        VirtualFree(ro_p, 0, MEM_RELEASE);
    }
    DeleteDC(dc);
}

/* ---- 7. SetDIBitsToDevice top-down huge lines, ExtFloodFill, MaskBlt ---- */
static void test_dib_flood_maskblt(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi = { 0 };
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 16;
    bi.bmiHeader.biHeight = -8;   /* top-down, 8 rows * 64 bytes = 512 bytes */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    void *dst_bits = NULL;
    HBITMAP dbm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &dst_bits, NULL, 0);
    HGDIOBJ old = SelectObject(dc, dbm);

    /* Place 512-byte top-down source DIB right against a NOACCESS guard page */
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc for DIB failed");
    if (mem) {
        DWORD op = 0;
        VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &op);
        uint32_t *src = (uint32_t *)(mem + 4096 - 16 * 8 * 4);
        for (int i = 0; i < 16 * 8; i++) src[i] = 0x00336699u;
        int ret = SetDIBitsToDevice(dc, 0, 0, 16, 8, 0, 0, 0, 100000, src, &bi, DIB_RGB_COLORS);
        /* Windows 10.0.26100: the lines asked for and nothing drawn (sweep131_win26100_x64.tsv and _x86.tsv,
         * q1440.setdibits.SetDIBitsToDevice.wave_980.unreadable_page_behind: OK 100000 kept, no source line in rows 0 to 7) */
        CHECK(ret == 100000, "SetDIBitsToDevice top-down should return 100000, got %d", ret);
        int drawn = 0;
        for (int i = 0; i < 16 * 8; i++) drawn += ((uint32_t *)dst_bits)[i] != 0;
        CHECK(drawn == 0, "SetDIBitsToDevice with 100000 lines drew %d pixels", drawn);
        /* with the lines the bitmap has, up to the last byte before the unreadable page */
        ret = SetDIBitsToDevice(dc, 0, 0, 16, 8, 0, 0, 0, 8, src, &bi, DIB_RGB_COLORS);
        CHECK(ret == 8, "SetDIBitsToDevice top-down with 8 lines, got %d", ret);
        for (int i = 0; i < 16 * 8; i++) drawn += ((uint32_t *)dst_bits)[i] == 0x00336699u;
        CHECK(drawn == 16 * 8, "SetDIBitsToDevice pixel mismatch, %d right", drawn);
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    /* ExtFloodFill smoke test */
    HBRUSH br = CreateSolidBrush(RGB(0x11, 0x22, 0x33));
    HGDIOBJ ob = SelectObject(dc, br);
    CHECK(ExtFloodFill(dc, 2, 2, RGB(0x33, 0x66, 0x99), FLOODFILLSURFACE), "ExtFloodFill failed");
    CHECK(GetPixel(dc, 2, 2) == RGB(0x11, 0x22, 0x33), "ExtFloodFill did not paint pixel");
    SelectObject(dc, ob);
    DeleteObject(br);

    /* MaskBlt on an IC (gdi_begin fails) must not OOM or crash */
    HDC ic = CreateICW(L"DISPLAY", NULL, NULL, NULL);
    HBITMAP mask = CreateBitmap(8, 8, 1, 1, NULL);
    if (ic && mask) {
        MaskBlt(ic, 0, 0, 16, 16, dc, 0, 0, mask, 0, 0, MAKEROP4(SRCCOPY, 0x00AA0029));
    }
    if (mask) DeleteObject(mask);
    if (ic) DeleteDC(ic);

    SelectObject(dc, old);
    DeleteObject(dbm);
    DeleteDC(dc);
}

/* ---- 8. SetParent cycle rejection & tree traversals ---- */
static BOOL CALLBACK enum_cb(HWND h, LPARAM lp)
{
    (void)h;
    (*(int *)lp)++;
    return TRUE;
}

static void test_setparent_cycle(void)
{
    HWND a = CreateWindowExA(0, "STATIC", "A", WS_OVERLAPPEDWINDOW, 10, 10, 100, 100, NULL, NULL, NULL, NULL);
    HWND b = CreateWindowExA(0, "STATIC", "B", WS_CHILD, 5, 5, 50, 50, a, NULL, NULL, NULL);
    HWND c = CreateWindowExA(0, "STATIC", "C", WS_CHILD, 5, 5, 20, 20, b, NULL, NULL, NULL);
    CHECK(a && b && c, "CreateWindowExA failed");
    if (!a || !b || !c) return;

    SetLastError(0);
    CHECK(SetParent(a, b) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "SetParent(A, child B) must fail");
    SetLastError(0);
    CHECK(SetParent(a, c) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "SetParent(A, grandchild C) must fail");
    SetLastError(0);
    CHECK(SetParent(b, c) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "SetParent(B, child C) must fail");

    RECT ra = { 0 }, rc = { 0 };
    CHECK(GetWindowRect(a, &ra) && GetWindowRect(c, &rc), "GetWindowRect failed");
    int cnt = 0;
    EnumChildWindows(a, enum_cb, (LPARAM)&cnt);
    CHECK(cnt == 2, "EnumChildWindows expected 2, got %d", cnt);
    EnableWindow(a, FALSE);
    EnableWindow(a, TRUE);

    DestroyWindow(a);
}

/* ---- 9 & 10. BufferedPaint concurrent EndBufferedPaint stress + paint_span overflow ---- */
typedef HANDLE (WINAPI *fn_BeginBP)(HDC, const RECT *, int, const void *, HDC *);
typedef HRESULT (WINAPI *fn_EndBP)(HANDLE, BOOL);
typedef HRESULT (WINAPI *fn_ClearBP)(HANDLE, const RECT *);
typedef HRESULT (WINAPI *fn_SetAlphaBP)(HANDLE, const RECT *, BYTE);
typedef HRESULT (WINAPI *fn_GetRectBP)(HANDLE, RECT *);
typedef HRESULT (WINAPI *fn_GetBitsBP)(HANDLE, void **, int *);

static fn_ClearBP pClearBP;
static fn_SetAlphaBP pSetAlphaBP;
static fn_GetRectBP pGetRectBP;
static fn_GetBitsBP pGetBitsBP;

struct bp_race {
    volatile HANDLE h;
    volatile LONG stop;
};

static DWORD WINAPI bp_racer(LPVOID arg)
{
    struct bp_race *r = (struct bp_race *)arg;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        HANDLE h = r->h;
        if (h) {
            RECT rc;
            void *bits = NULL;
            int row = 0;
            pClearBP(h, NULL);
            pSetAlphaBP(h, NULL, 0x80);
            pGetRectBP(h, &rc);
            pGetBitsBP(h, &bits, &row);
        }
    }
    return 0;
}

static void test_buffered_paint(void)
{
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    CHECK(ux != NULL, "LoadLibrary(uxtheme) failed");
    if (!ux) return;

    fn_BeginBP pBegin = (fn_BeginBP)GetProcAddress(ux, "BeginBufferedPaint");
    fn_EndBP pEnd = (fn_EndBP)GetProcAddress(ux, "EndBufferedPaint");
    pClearBP = (fn_ClearBP)GetProcAddress(ux, "BufferedPaintClear");
    pSetAlphaBP = (fn_SetAlphaBP)GetProcAddress(ux, "BufferedPaintSetAlpha");
    pGetRectBP = (fn_GetRectBP)GetProcAddress(ux, "GetBufferedPaintTargetRect");
    pGetBitsBP = (fn_GetBitsBP)GetProcAddress(ux, "GetBufferedPaintBits");
    CHECK(pBegin && pEnd && pClearBP && pSetAlphaBP && pGetRectBP && pGetBitsBP, "uxtheme exports missing");
    if (!pBegin || !pEnd || !pClearBP || !pSetAlphaBP || !pGetRectBP || !pGetBitsBP) return;

    HDC target = CreateCompatibleDC(NULL);
    HBITMAP tbm = CreateCompatibleBitmap(target, 64, 64);
    HGDIOBJ old = SelectObject(target, tbm);

    /* Overflow in BeginBufferedPaint rc (right - left wraps 32-bit) & bad params ptr */
    HDC out = NULL;
    RECT ov_rc = { INT_MIN, 0, 10, 10 };
    CHECK(pBegin(target, &ov_rc, 2 /* BPBF_TOPDOWNDIB */, NULL, &out) == NULL, "BeginBufferedPaint overflow rect should fail");
    RECT ok_rc = { -10, -10, 10, 10 };
    CHECK(pBegin(target, &ok_rc, 2, (const void *)(uintptr_t)0x1000, &out) == NULL, "BeginBufferedPaint bad params should fail");

    /* paint_span INT_MAX subtraction overflow */
    HANDLE h = pBegin(target, &ok_rc, 2 /* BPBF_TOPDOWNDIB */, NULL, &out);
    CHECK(h != NULL && out != NULL, "BeginBufferedPaint(-10..10) failed");
    if (h) {
        uint32_t *bits = NULL;
        int row = 0;
        CHECK(pGetBitsBP(h, (void **)&bits, &row) == S_OK && bits && row == 20, "GetBufferedPaintBits failed");
        if (bits) {
            for (int i = 0; i < 20 * 20; i++) bits[i] = 0x11223344u;
            RECT span_ov = { INT_MAX - 5, 0, INT_MAX, 10 };
            CHECK(pClearBP(h, &span_ov) == S_OK, "BufferedPaintClear(overflow rect) failed");
            CHECK(pSetAlphaBP(h, &span_ov, 0xFF) == S_OK, "BufferedPaintSetAlpha(overflow rect) failed");
            CHECK(bits[0] == 0x11223344u && bits[20 * 20 - 1] == 0x11223344u, "paint_span overflow corrupted buffer");
        }
        CHECK(pEnd(h, FALSE) == S_OK, "EndBufferedPaint failed");
    }

    /* Concurrent UAF stress: 2 worker threads racing Clear/SetAlpha/GetBits against EndBufferedPaint */
    struct bp_race race = { NULL, 0 };
    HANDLE th[2];
    th[0] = CreateThread(NULL, 0, bp_racer, &race, 0, NULL);
    th[1] = CreateThread(NULL, 0, bp_racer, &race, 0, NULL);
    RECT r2 = { 0, 0, 32, 32 };
    for (int i = 0; i < 200; i++) {
        HDC bdc = NULL;
        HANDLE bh = pBegin(target, &r2, 2, NULL, &bdc);
        if (bh) {
            race.h = bh;
            Sleep(0);
            race.h = NULL;
            pEnd(bh, (i & 1) ? TRUE : FALSE);
        }
    }
    InterlockedExchange(&race.stop, 1);
    WaitForMultipleObjects(2, th, TRUE, 5000);
    CloseHandle(th[0]);
    CloseHandle(th[1]);

    SelectObject(target, old);
    DeleteObject(tbm);
    DeleteDC(target);
}

int main(void)
{
    test_exttextouta_pdy();
    test_restoredc_busy_bitmap_and_ic();
    test_scale_ext_overflow();
    test_poly_bounds();
    test_extcreateregion_bounds();
    test_drawtext_bounds();
    test_dib_flood_maskblt();
    test_setparent_cycle();
    test_buffered_paint();

    if (fails) {
        printf("WAVE_980 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_980 OK\n");
    return 0;
}
