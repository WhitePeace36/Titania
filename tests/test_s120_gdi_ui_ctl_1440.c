/*
 * test_s120_gdi_ui_ctl_1440.c: Regression tests for Sweep-120 Wave B (6 Win11 26100 bugs):
 *   1. S120-OPEN-2:  SetActiveWindow(child) returns NULL and does not activate parent
 *   2. S120-OPEN-3:  SaveDC/RestoreDC pins saved HBITMAP to DC (blocks stealing by another DC,
 *                    releases on RestoreDC/discard/DeleteDC)
 *   3. S120-OPEN-13: DeleteObject on selected HBITMAP/HPEN returns TRUE without defer-deleting
 *                    (survives deselect), while HBRUSH stays deferred-deleted
 *   4. S120-OPEN-14: InitCommonControlsEx accepts unknown high bits >= 0x10000 in v5 while
 *                    still rejecting ICC_LINK_CLASS (0x8000) and preserving LastError
 *   5. S120-OPEN-24: DeleteDC preserves LastError on DC-typed invalid/stale handles (0x12345)
 *                    while still setting ERROR_INVALID_HANDLE for NULL / WMF / non-DC handles
 *   6. S120-OPEN-25: PatBlt with source-using ROP (SRCCOPY) returns FALSE and preserves LastError
 *   7. SIB-PARTIAL-WRITE (10 P1 GDI32 sites): page-straddling RW->NOACCESS output buffers are
 *      never partially clobbered before returning failure
 *   8. EnumEnhMetaFile SEH unwind with nested SaveDC: preserves SaveDC==2/GdiIsPlayMetafileDC==TRUE
 *      without leaking selected table HPENs across DeleteDC
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const DWORD SEED = 0x12345678u;

/* ------------------------------------------------------------------ 1. S120-OPEN-2 */
static void test_set_active_window_child(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S120WaveBActiveCls";
    RegisterClassW(&wc);

    HWND p1 = CreateWindowExW(0, wc.lpszClassName, L"P1", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              10, 10, 120, 100, NULL, NULL, wc.hInstance, NULL);
    HWND p2 = CreateWindowExW(0, wc.lpszClassName, L"P2", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              140, 10, 120, 100, NULL, NULL, wc.hInstance, NULL);
    HWND ch = CreateWindowExW(0, L"STATIC", L"C", WS_CHILD | WS_VISIBLE,
                              5, 5, 40, 30, p1, NULL, wc.hInstance, NULL);
    HWND gc = CreateWindowExW(0, L"STATIC", L"GC", WS_CHILD | WS_VISIBLE,
                              2, 2, 16, 16, ch, NULL, wc.hInstance, NULL);
    CHECK(p1 && p2 && ch && gc, "create windows");
    if (!p1 || !p2 || !ch || !gc) goto out;

    SetActiveWindow(p2);
    CHECK(GetActiveWindow() == p2, "initial active is p2 (got %p)", (void *)GetActiveWindow());

    HWND r1 = SetActiveWindow(ch);
    CHECK(r1 == NULL && GetActiveWindow() == p2,
          "SetActiveWindow(child) must return NULL and keep p2 (ret=%p act=%p)",
          (void *)r1, (void *)GetActiveWindow());

    HWND r2 = SetActiveWindow(gc);
    CHECK(r2 == NULL && GetActiveWindow() == p2,
          "SetActiveWindow(grandchild) must return NULL and keep p2 (ret=%p act=%p)",
          (void *)r2, (void *)GetActiveWindow());

    /* SetFocus(child) must still activate parent p1 */
    SetFocus(ch);
    CHECK(GetActiveWindow() == p1 && GetFocus() == ch,
          "SetFocus(child) activates p1 (act=%p foc=%p)",
          (void *)GetActiveWindow(), (void *)GetFocus());

out:
    if (gc) DestroyWindow(gc);
    if (ch) DestroyWindow(ch);
    if (p2) DestroyWindow(p2);
    if (p1) DestroyWindow(p1);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* ------------------------------------------------------------------ 2. S120-OPEN-3 */
static void test_savedc_bitmap_pinning(void)
{
    HDC dc1 = CreateCompatibleDC(NULL);
    HDC dc2 = CreateCompatibleDC(NULL);
    HBITMAP hb1 = CreateBitmap(4, 4, 1, 32, NULL);
    HBITMAP hb2 = CreateBitmap(4, 4, 1, 32, NULL);
    HBITMAP hb3 = CreateBitmap(4, 4, 1, 32, NULL);
    CHECK(dc1 && dc2 && hb1 && hb2 && hb3, "create DCs and bitmaps");
    if (!dc1 || !dc2 || !hb1 || !hb2 || !hb3) goto out;

    /* Case A: saved hb1 cannot be stolen by dc2 while on dc1's SaveDC stack */
    HGDIOBJ def1 = SelectObject(dc1, hb1);
    CHECK(SaveDC(dc1) == 1, "SaveDC level 1");
    CHECK(SelectObject(dc1, hb2) == hb1, "select hb2 over saved hb1");
    CHECK(SelectObject(dc2, hb1) == NULL, "dc2 must NOT steal saved hb1");

    /* Re-selecting saved hb1 into the same dc1 works, then switching back keeps it pinned */
    CHECK(SelectObject(dc1, hb1) == hb2, "dc1 re-select saved hb1");
    CHECK(SelectObject(dc1, hb2) == hb1, "dc1 back to hb2");
    CHECK(SelectObject(dc2, hb1) == NULL, "dc2 still blocked after dc1 re-select");

    /* RestoreDC brings hb1 back and releases hb2 */
    CHECK(RestoreDC(dc1, -1), "RestoreDC(-1) restores hb1");
    CHECK(GetCurrentObject(dc1, OBJ_BITMAP) == hb1, "current bitmap is hb1 after RestoreDC");
    HGDIOBJ d2o = SelectObject(dc2, hb2);
    CHECK(d2o != NULL, "hb2 released and selectable in dc2");
    if (d2o) SelectObject(dc2, d2o);

    /* Case B: RestoreDC(dc1, 1) discards level 2 (hb2) and releases both hb2 and hb3 */
    CHECK(SaveDC(dc1) == 1, "level 1 = hb1");
    CHECK(SelectObject(dc1, hb2) == hb1, "select hb2");
    CHECK(SaveDC(dc1) == 2, "level 2 = hb2");
    CHECK(SelectObject(dc1, hb3) == hb2, "select hb3");
    CHECK(SelectObject(dc2, hb1) == NULL && SelectObject(dc2, hb2) == NULL, "both hb1 & hb2 pinned");
    CHECK(RestoreDC(dc1, 1), "RestoreDC(1) restores hb1 and drops level 2");
    CHECK(GetCurrentObject(dc1, OBJ_BITMAP) == hb1, "cur is hb1");
    d2o = SelectObject(dc2, hb2); CHECK(d2o != NULL, "discarded level-2 hb2 released");
    if (d2o) SelectObject(dc2, d2o);
    d2o = SelectObject(dc2, hb3); CHECK(d2o != NULL, "replaced current hb3 released");
    if (d2o) SelectObject(dc2, d2o);

    /* Case C: nested double-SaveDC on same bitmap preserves pin across first RestoreDC */
    CHECK(SaveDC(dc1) == 1 && SaveDC(dc1) == 2, "double SaveDC on hb1");
    CHECK(SelectObject(dc1, hb2) == hb1, "switch to hb2");
    CHECK(RestoreDC(dc1, -1) && GetCurrentObject(dc1, OBJ_BITMAP) == hb1, "pop level 2 -> hb1");
    CHECK(SelectObject(dc1, hb2) == hb1, "switch back to hb2 while level 1 still holds hb1");
    CHECK(SelectObject(dc2, hb1) == NULL, "hb1 still pinned by level 1");
    CHECK(RestoreDC(dc1, -1) && GetCurrentObject(dc1, OBJ_BITMAP) == hb1, "pop level 1 -> hb1");
    CHECK(SelectObject(dc1, def1) == hb1, "restore default bitmap");
    d2o = SelectObject(dc2, hb1); CHECK(d2o != NULL, "hb1 free after stack empty + deselect");
    if (d2o) SelectObject(dc2, d2o);

    /* Case D: RestoreDC back to default 1x1 stock bitmap releases user bitmap */
    CHECK(SaveDC(dc1) == 1, "save with default bitmap");
    CHECK(SelectObject(dc1, hb1) == def1, "select hb1");
    CHECK(RestoreDC(dc1, -1) && GetCurrentObject(dc1, OBJ_BITMAP) == def1, "restore default bitmap");
    d2o = SelectObject(dc2, hb1); CHECK(d2o != NULL, "hb1 released after restoring default");
    if (d2o) SelectObject(dc2, d2o);

    /* Case E: DeleteDC with saved bitmaps on stack releases every saved + active bitmap */
    HDC dc3 = CreateCompatibleDC(NULL);
    CHECK(dc3 != NULL, "create dc3");
    if (dc3) {
        SelectObject(dc3, hb1);
        CHECK(SaveDC(dc3) == 1, "dc3 SaveDC hb1");
        SelectObject(dc3, hb2);
        CHECK(SelectObject(dc2, hb1) == NULL && SelectObject(dc2, hb2) == NULL, "dc3 pins hb1 & hb2");
        CHECK(DeleteDC(dc3), "DeleteDC(dc3) with non-empty saved stack");
        d2o = SelectObject(dc2, hb1); CHECK(d2o != NULL, "hb1 freed by DeleteDC(dc3)");
        if (d2o) SelectObject(dc2, d2o);
        d2o = SelectObject(dc2, hb2); CHECK(d2o != NULL, "hb2 freed by DeleteDC(dc3)");
        if (d2o) SelectObject(dc2, d2o);
    }

out:
    if (dc1) DeleteDC(dc1);
    if (dc2) DeleteDC(dc2);
    if (hb1) CHECK(DeleteObject(hb1) && GetObjectType(hb1) == 0, "final delete hb1");
    if (hb2) CHECK(DeleteObject(hb2) && GetObjectType(hb2) == 0, "final delete hb2");
    if (hb3) CHECK(DeleteObject(hb3) && GetObjectType(hb3) == 0, "final delete hb3");
}

/* ------------------------------------------------------------------ 3. S120-OPEN-13 */
static void test_delete_selected_objects(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP ddb = CreateBitmap(4, 4, 1, 32, NULL);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 4;
    bi.bmiHeader.biHeight = -4;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP dib = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    HPEN pen = CreatePen(PS_SOLID, 1, RGB(10, 20, 30));
    LOGBRUSH lb = { BS_SOLID, RGB(40, 50, 60), 0 };
    HPEN extpen = ExtCreatePen(PS_GEOMETRIC | PS_SOLID, 2, &lb, 0, NULL);
    HBRUSH br = CreateSolidBrush(RGB(0x56, 0x34, 0x12));
    CHECK(dc && ddb && dib && pen && extpen && br, "create objects");
    if (!dc || !ddb || !dib || !pen || !extpen || !br) return;

    /* DDB: survives DeleteObject while selected + deselect */
    HGDIOBJ ob = SelectObject(dc, ddb);
    CHECK(DeleteObject(ddb) == TRUE && GetObjectType(ddb) == OBJ_BITMAP, "selected DDB stays alive");
    CHECK(SelectObject(dc, ob) == ddb, "deselect DDB");
    CHECK(GetObjectType(ddb) == OBJ_BITMAP, "S120-GSA-12: DDB survives deselect (got %lu)", (unsigned long)GetObjectType(ddb));
    CHECK(DeleteObject(ddb) == TRUE && GetObjectType(ddb) == 0, "DDB freed once deselected");

    /* DIB section: survives DeleteObject while selected + deselect */
    ob = SelectObject(dc, dib);
    CHECK(DeleteObject(dib) == TRUE && GetObjectType(dib) == OBJ_BITMAP, "selected DIB stays alive");
    CHECK(SelectObject(dc, ob) == dib, "deselect DIB");
    CHECK(GetObjectType(dib) == OBJ_BITMAP, "DIB survives deselect (got %lu)", (unsigned long)GetObjectType(dib));
    CHECK(DeleteObject(dib) == TRUE && GetObjectType(dib) == 0, "DIB freed once deselected");

    /* Cosmetic HPEN: survives DeleteObject while selected + deselect */
    HGDIOBJ op = SelectObject(dc, pen);
    CHECK(DeleteObject(pen) == TRUE && GetObjectType(pen) == OBJ_PEN, "selected HPEN stays alive");
    CHECK(SelectObject(dc, op) == pen, "deselect HPEN");
    CHECK(GetObjectType(pen) == OBJ_PEN, "S120-GSA-12: HPEN survives deselect (got %lu)", (unsigned long)GetObjectType(pen));
    CHECK(DeleteObject(pen) == TRUE && GetObjectType(pen) == 0, "HPEN freed once deselected");

    /* Geometric EXTPEN: survives DeleteObject while selected + deselect */
    op = SelectObject(dc, extpen);
    CHECK(DeleteObject(extpen) == TRUE && GetObjectType(extpen) == OBJ_EXTPEN, "selected EXTPEN stays alive");
    CHECK(SelectObject(dc, op) == extpen, "deselect EXTPEN");
    CHECK(GetObjectType(extpen) == OBJ_EXTPEN, "EXTPEN survives deselect (got %lu)", (unsigned long)GetObjectType(extpen));
    CHECK(DeleteObject(extpen) == TRUE && GetObjectType(extpen) == 0, "EXTPEN freed once deselected");

    /* HBRUSH: deferred-deleted on deselect */
    HGDIOBJ obr = SelectObject(dc, br);
    CHECK(DeleteObject(br) == TRUE && GetObjectType(br) == OBJ_BRUSH, "selected HBRUSH alive while selected");
    CHECK(SelectObject(dc, obr) == br, "deselect HBRUSH");
    CHECK(GetObjectType(br) == 0, "S120-GSA-12: HBRUSH deferred-deleted on deselect (got %lu)", (unsigned long)GetObjectType(br));

    /* Stock object */
    HGDIOBJ stk = GetStockObject(WHITE_BRUSH);
    CHECK(DeleteObject(stk) == TRUE && GetObjectType(stk) == OBJ_BRUSH, "stock object survives");

    DeleteDC(dc);
}

/* ------------------------------------------------------------------ 4. S120-OPEN-14 */
static void test_init_common_controls_ex(void)
{
    HMODULE cc = LoadLibraryW(L"comctl32.dll");
    CHECK(cc != NULL, "load comctl32.dll");
    if (!cc) return;
    typedef BOOL (WINAPI *fn_icce)(const DWORD *);
    fn_icce pInit = (fn_icce)(void *)GetProcAddress(cc, "InitCommonControlsEx");
    CHECK(pInit != NULL, "GetProcAddress(InitCommonControlsEx)");
    if (!pInit) return;

    DWORD icc[2];
    SetLastError(SEED);
    CHECK(!pInit(NULL) && GetLastError() == SEED, "InitCommonControlsEx(NULL)");

    icc[0] = 4; icc[1] = ICC_BAR_CLASSES;
    SetLastError(SEED);
    CHECK(!pInit(icc) && GetLastError() == SEED, "InitCommonControlsEx(dwSize=4)");

    icc[0] = 8; icc[1] = 0;
    SetLastError(SEED);
    CHECK(pInit(icc) && GetLastError() == SEED, "InitCommonControlsEx(dwICC=0)");

    icc[0] = 8; icc[1] = 0x80000000u;
    SetLastError(SEED);
    CHECK(pInit(icc) && GetLastError() == SEED, "S120-GSA-16: InitCommonControlsEx(0x80000000) -> TRUE, GLE kept");

    icc[0] = 8; icc[1] = 0xFFFF0000u;
    SetLastError(SEED);
    CHECK(pInit(icc) && GetLastError() == SEED, "InitCommonControlsEx(0xFFFF0000) -> TRUE, GLE kept");

    /* Win11 26100 comctl32 v5 (Wave F8 #36): max v5 mask is 0x3FFF; both v6-only
     * ICC_STANDARD_CLASSES (0x4000) and ICC_LINK_CLASS (0x8000) return FALSE. */
    icc[0] = 8; icc[1] = 0x00003FFFu;
    SetLastError(SEED);
    CHECK(pInit(icc) && GetLastError() == SEED, "v5 InitCommonControlsEx(0x3FFF) -> TRUE");

    icc[0] = 8; icc[1] = 0x00004000u;
    SetLastError(SEED);
    CHECK(!pInit(icc) && GetLastError() == SEED, "v5 InitCommonControlsEx(ICC_STANDARD_CLASSES 0x4000) -> FALSE");

    icc[0] = 8; icc[1] = 0x00007FFFu;
    SetLastError(SEED);
    CHECK(!pInit(icc) && GetLastError() == SEED, "v5 InitCommonControlsEx(0x7FFF) -> FALSE");

    icc[0] = 8; icc[1] = 0x00008000u;
    SetLastError(SEED);
    CHECK(!pInit(icc) && GetLastError() == SEED, "v5 InitCommonControlsEx(ICC_LINK_CLASS 0x8000) -> FALSE");

    icc[0] = 8; icc[1] = 0x80008000u;
    SetLastError(SEED);
    CHECK(!pInit(icc) && GetLastError() == SEED, "v5 InitCommonControlsEx(0x80008000) -> FALSE");
}

/* ------------------------------------------------------------------ 5. S120-OPEN-24 */
static void test_delete_dc_lasterr(void)
{
    /* DC-typed bogus handle (ext == 0x01): returns FALSE and preserves LastError */
    SetLastError(SEED);
    CHECK(!DeleteDC((HDC)(uintptr_t)0x12345u) && GetLastError() == SEED,
          "S120-GSA-14: DeleteDC(0x12345) preserves LastError (got %lu)", (unsigned long)GetLastError());

    /* Stale deleted memory DC (ext == 0x01): returns FALSE and preserves LastError */
    HDC stale = CreateCompatibleDC(NULL);
    CHECK(stale && DeleteDC(stale), "create + delete stale memdc");
    SetLastError(SEED);
    CHECK(!DeleteDC(stale) && GetLastError() == SEED,
          "DeleteDC(stale memdc) preserves LastError (got %lu)", (unsigned long)GetLastError());

    /* NULL -> ERROR_INVALID_HANDLE (6) */
    SetLastError(SEED);
    CHECK(!DeleteDC(NULL) && GetLastError() == ERROR_INVALID_HANDLE,
          "DeleteDC(NULL) -> ERROR_INVALID_HANDLE (got %lu)", (unsigned long)GetLastError());

    /* WMF metafile DC (OBJ_METADC) -> ERROR_INVALID_HANDLE (6) */
    HDC wmf = CreateMetaFileW(NULL);
    CHECK(wmf != NULL, "CreateMetaFileW");
    if (wmf) {
        SetLastError(SEED);
        CHECK(!DeleteDC(wmf) && GetLastError() == ERROR_INVALID_HANDLE,
              "DeleteDC(WMF DC) -> ERROR_INVALID_HANDLE (got %lu)", (unsigned long)GetLastError());
        HMETAFILE mf = CloseMetaFile(wmf);
        if (mf) DeleteMetaFile(mf);
    }

    /* Non-DC GDI object (HBRUSH) -> ERROR_INVALID_HANDLE (6) */
    HBRUSH br = CreateSolidBrush(RGB(1, 2, 3));
    if (br) {
        SetLastError(SEED);
        CHECK(!DeleteDC((HDC)br) && GetLastError() == ERROR_INVALID_HANDLE,
              "DeleteDC(HBRUSH) -> ERROR_INVALID_HANDLE (got %lu)", (unsigned long)GetLastError());
        DeleteObject(br);
    }
}

/* ------------------------------------------------------------------ 6. S120-OPEN-25 */
static void test_patblt_src_rop_lasterr(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP hb = CreateBitmap(4, 4, 1, 32, NULL);
    HGDIOBJ ob = SelectObject(dc, hb);

    SetLastError(SEED);
    CHECK(!PatBlt(dc, 0, 0, 2, 2, SRCCOPY) && GetLastError() == SEED,
          "S120-GSA-15: PatBlt(SRCCOPY) returns FALSE and preserves LastError (got %lu)",
          (unsigned long)GetLastError());

    SetLastError(SEED);
    CHECK(!PatBlt(dc, 0, 0, 2, 2, SRCPAINT) && GetLastError() == SEED,
          "PatBlt(SRCPAINT) returns FALSE and preserves LastError (got %lu)",
          (unsigned long)GetLastError());

    CHECK(PatBlt(dc, 0, 0, 2, 2, PATCOPY) == TRUE, "PatBlt(PATCOPY) succeeds");
    CHECK(PatBlt(dc, 0, 0, 2, 2, WHITENESS) == TRUE, "PatBlt(WHITENESS) succeeds");

    SelectObject(dc, ob);
    DeleteObject(hb);
    DeleteDC(dc);
}

/* ------------------------------------------------------------------ 7. SIB-PARTIAL-WRITE (10 P1 GDI32 sites) */
static int canary_intact(const BYTE *p, size_t n, BYTE fill)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != fill) return 0;
    return 1;
}

static void test_gdi_partial_write_straddle(void)
{
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc 2 pages");
    if (!mem) return;
    DWORD oldp = 0;
    BYTE *bad = mem + 4096;
    CHECK(VirtualProtect(bad, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect second page NOACCESS");

    const BYTE CANARY = 0xA5u;
    HDC dc = CreateCompatibleDC(NULL);
    struct { BITMAPINFOHEADER bmiHeader; RGBQUAD bmiColors[256]; } bi8;
    memset(&bi8, 0, sizeof(bi8));
    bi8.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi8.bmiHeader.biWidth = 8;
    bi8.bmiHeader.biHeight = -4;
    bi8.bmiHeader.biPlanes = 1;
    bi8.bmiHeader.biBitCount = 8;
    bi8.bmiHeader.biCompression = BI_RGB;
    void *px8 = NULL;
    HBITMAP dib8 = CreateDIBSection(dc, (BITMAPINFO *)&bi8, DIB_RGB_COLORS, &px8, NULL, 0);
    HBITMAP bmp32 = CreateBitmap(8, 4, 1, 32, NULL);
    HPEN pen = CreatePen(PS_SOLID, 3, RGB(1, 2, 3));
    HBRUSH br = CreateSolidBrush(RGB(4, 5, 6));
    HFONT fnt = CreateFontW(-12, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, L"Arial");
    CHECK(dc && dib8 && bmp32 && pen && br && fnt, "create GDI objects for straddle test");
    if (!dc || !dib8 || !bmp32 || !pen || !br || !fnt) goto done;

    /* 1. GetObjectW / GetObjectA (src/gdi.cpp: get_object) */
    memset(bad - 16, CANARY, 16);
    CHECK(GetObjectW(pen, sizeof(LOGPEN), bad - 8) == 0 && canary_intact(bad - 8, 8, CANARY),
          "GetObjectW(HPEN, bad-8) must not partially clobber");
    memset(bad - 16, CANARY, 16);
    CHECK(GetObjectW(br, sizeof(LOGBRUSH), bad - 8) == 0 && canary_intact(bad - 8, 8, CANARY),
          "GetObjectW(HBRUSH, bad-8) must not partially clobber");
    memset(bad - 16, CANARY, 16);
    CHECK(GetObjectW(dib8, sizeof(DIBSECTION), bad - 8) == 0 && canary_intact(bad - 8, 8, CANARY),
          "GetObjectW(DIBSECTION, bad-8) must not partially clobber");
    memset(bad - 16, CANARY, 16);
    CHECK(GetObjectA(fnt, sizeof(LOGFONTA), bad - 8) == 0 && canary_intact(bad - 8, 8, CANARY),
          "GetObjectA(HFONT, bad-8) must not partially clobber");

    /* 2. GetBitmapBits (src/gdi.cpp: tt_GetBitmapBits) */
    memset(bad - 64, CANARY, 64);
    SetLastError(SEED);
    CHECK(GetBitmapBits(bmp32, 128, bad - 64) == 0 && GetLastError() == SEED && canary_intact(bad - 64, 64, CANARY),
          "GetBitmapBits(bad-64) must fail cleanly without partial clobber or GLE change");

    /* 3a. GetDIBits trailing color table (src/gdi.cpp: tt_GetDIBits) */
    {
        BYTE *bi_p = bad - sizeof(BITMAPINFOHEADER) - 8;
        memset(bi_p, CANARY, sizeof(BITMAPINFOHEADER) + 8);
        BITMAPINFOHEADER *h = (BITMAPINFOHEADER *)bi_p;
        memset(h, 0, sizeof(*h));
        h->biSize = sizeof(BITMAPINFOHEADER);
        h->biWidth = 8;
        h->biHeight = -4;
        h->biPlanes = 1;
        h->biBitCount = 8;
        h->biCompression = BI_RGB;
        SetLastError(SEED);
        CHECK(GetDIBits(dc, dib8, 0, 4, NULL, (BITMAPINFO *)bi_p, DIB_RGB_COLORS) == 0 &&
              GetLastError() == ERROR_NOACCESS && canary_intact(bad - 8, 8, CANARY),
              "GetDIBits 8bpp straddling color table must not partially clobber");
    }
    /* 3b. GetDIBits BI_BITFIELDS masks (src/gdi.cpp: tt_GetDIBits) */
    {
        BYTE *bi_p = bad - sizeof(BITMAPINFOHEADER) - 4;
        memset(bi_p, CANARY, sizeof(BITMAPINFOHEADER) + 4);
        BITMAPINFOHEADER *h = (BITMAPINFOHEADER *)bi_p;
        memset(h, 0, sizeof(*h));
        h->biSize = sizeof(BITMAPINFOHEADER);
        h->biWidth = 8;
        h->biHeight = -4;
        h->biPlanes = 1;
        h->biBitCount = 32;
        h->biCompression = BI_BITFIELDS;
        SetLastError(SEED);
        CHECK(GetDIBits(dc, bmp32, 0, 4, NULL, (BITMAPINFO *)bi_p, DIB_RGB_COLORS) == 0 &&
              GetLastError() == ERROR_NOACCESS && canary_intact(bad - 4, 4, CANARY),
              "GetDIBits BI_BITFIELDS straddling masks must fail without partial clobber");
    }
    /* 3c. GetDIBits BI_ALPHABITFIELDS masks (src/gdi.cpp: tt_GetDIBits) */
    {
        /* Place 40B header + 8B zero masks before bad; remaining 8B of 16B masks straddle bad */
        BYTE *bi_p = bad - sizeof(BITMAPINFOHEADER) - 8;
        memset(bi_p, 0, sizeof(BITMAPINFOHEADER) + 8);
        BITMAPINFOHEADER *h = (BITMAPINFOHEADER *)bi_p;
        h->biSize = sizeof(BITMAPINFOHEADER);
        h->biWidth = 8;
        h->biHeight = -4;
        h->biPlanes = 1;
        h->biBitCount = 32;
        h->biCompression = 6 /* BI_ALPHABITFIELDS */;
        CHECK(GetDIBits(dc, bmp32, 0, 4, NULL, (BITMAPINFO *)bi_p, DIB_RGB_COLORS) == 0 &&
              canary_intact(bad - 8, 8, 0),
              "GetDIBits BI_ALPHABITFIELDS straddling masks must fail without partial clobber");
    }

    /* 4. GetDIBColorTable (src/gdi_misc.cpp: tt_GetDIBColorTable) */
    {
        HGDIOBJ ob = SelectObject(dc, dib8);
        RGBQUAD q[4] = { { 1, 2, 3, 0 }, { 4, 5, 6, 0 }, { 7, 8, 9, 0 }, { 10, 11, 12, 0 } };
        CHECK(SetDIBColorTable(dc, 0, 4, q) == 4, "SetDIBColorTable setup");
        memset(bad - 8, CANARY, 8);
        SetLastError(SEED);
        CHECK(GetDIBColorTable(dc, 0, 4, (RGBQUAD *)(bad - 8)) == 0 &&
              GetLastError() == ERROR_NOACCESS && canary_intact(bad - 8, 8, CANARY),
              "GetDIBColorTable(bad-8) must fail without partial clobber");
        SelectObject(dc, ob);
    }

    /* 5-9. GetViewportExtEx, GetBrushOrgEx, GetWindowOrgEx, GetViewportOrgEx, GetWindowExtEx (src/gdi_dc.cpp) */
    SetMapMode(dc, MM_ANISOTROPIC);
    SetViewportExtEx(dc, 123, 456, NULL);
    SetWindowExtEx(dc, 234, 567, NULL);
    SetViewportOrgEx(dc, 11, 22, NULL);
    SetWindowOrgEx(dc, 33, 44, NULL);
    SetBrushOrgEx(dc, 55, 66, NULL);

    memset(bad - 4, CANARY, 4);
    CHECK(!GetViewportExtEx(dc, (SIZE *)(bad - 4)) && canary_intact(bad - 4, 4, CANARY),
          "GetViewportExtEx(bad-4) must not partially clobber");
    SIZE ok_ve = { 0, 0 };
    CHECK(GetViewportExtEx(dc, &ok_ve) && ok_ve.cx == 123 && ok_ve.cy == 456,
          "GetViewportExtEx valid path still works");

    memset(bad - 4, CANARY, 4);
    CHECK(!GetBrushOrgEx(dc, (POINT *)(bad - 4)) && canary_intact(bad - 4, 4, CANARY),
          "GetBrushOrgEx(bad-4) must not partially clobber");

    memset(bad - 4, CANARY, 4);
    CHECK(!GetWindowOrgEx(dc, (POINT *)(bad - 4)) && canary_intact(bad - 4, 4, CANARY),
          "GetWindowOrgEx(bad-4) must not partially clobber");

    memset(bad - 4, CANARY, 4);
    CHECK(!GetViewportOrgEx(dc, (POINT *)(bad - 4)) && canary_intact(bad - 4, 4, CANARY),
          "GetViewportOrgEx(bad-4) must not partially clobber");

    memset(bad - 4, CANARY, 4);
    CHECK(!GetWindowExtEx(dc, (SIZE *)(bad - 4)) && canary_intact(bad - 4, 4, CANARY),
          "GetWindowExtEx(bad-4) must not partially clobber");

    /* 10. GetSystemPaletteEntries (src/gdi_dc.cpp: tt_GetSystemPaletteEntries) */
    memset(bad - 8, CANARY, 8);
    CHECK(GetSystemPaletteEntries(dc, 0, 4, (PALETTEENTRY *)(bad - 8)) == 0 && canary_intact(bad - 8, 8, CANARY),
          "GetSystemPaletteEntries(bad-8) must not partially clobber");

done:
    if (fnt) DeleteObject(fnt);
    if (br) DeleteObject(br);
    if (pen) DeleteObject(pen);
    if (bmp32) DeleteObject(bmp32);
    if (dib8) DeleteObject(dib8);
    if (dc) DeleteDC(dc);
    VirtualFree(mem, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ 8. EnumEnhMetaFile SEH unwind w/ nested SaveDC */
struct s120_seh_node { DWORD expect; volatile DWORD got; };
#ifdef __x86_64__
int s120_seh_call(void (*fn)(void *), void *arg, struct s120_seh_node *n);
extern char s120_seh_land[];
__asm__(
    ".text\n.globl s120_seh_call\n.def s120_seh_call; .scl 2; .type 32; .endef\n.seh_proc s120_seh_call\ns120_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler s120_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl s120_seh_land\ns120_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION s120_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct s120_seh_node *n = *(struct s120_seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    if (n->expect && r->ExceptionCode != n->expect) return ExceptionContinueSearch;
    n->got = r->ExceptionCode;
    RtlUnwindEx(frame, s120_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct s120_seh_frame { struct s120_seh_frame *prev; void *handler; struct s120_seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl s120_seh_handler(
    EXCEPTION_RECORD *r, struct s120_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    if (f->n->expect && r->ExceptionCode != f->n->expect) return ExceptionContinueSearch;
    f->n->got = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int s120_seh_call(void (*fn)(void *), void *arg, struct s120_seh_node *n)
{
    volatile int caught = 0;
    volatile struct s120_seh_frame f;
    f.prev = (struct s120_seh_frame *)__readfsdword(0);
    f.handler = s120_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

struct emf_nest_ctx { HDC dc; HENHMETAFILE hemf; RECT rc; int seen; };
static int CALLBACK emf_nest_cb(HDC dc, HANDLETABLE *t, const ENHMETARECORD *rec, int n, LPARAM lp)
{
    struct emf_nest_ctx *c = (struct emf_nest_ctx *)lp;
    PlayEnhMetaFileRecord(dc, t, rec, (UINT)n);
    if (rec->iType == EMR_SAVEDC) {
        c->seen++;
        RaiseException(0xE0120120u, 0, 0, NULL);
    }
    return 1;
}
static void run_emf_nest(void *arg)
{
    struct emf_nest_ctx *c = (struct emf_nest_ctx *)arg;
    EnumEnhMetaFile(c->dc, c->hemf, emf_nest_cb, c, &c->rc);
}
static void test_emf_seh_nested_savedc_no_leak(void)
{
    BOOL (WINAPI *pPlaying)(HDC) = (BOOL (WINAPI *)(HDC))(void *)GetProcAddress(GetModuleHandleA("gdi32.dll"), "GdiIsPlayMetafileDC");
    HDC rec = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    HPEN pen = CreatePen(PS_SOLID, 2, RGB(200, 30, 40));
    SelectObject(rec, pen);
    SaveDC(rec);
    Rectangle(rec, 0, 0, 10, 10);
    RestoreDC(rec, -1);
    HENHMETAFILE hemf = CloseEnhMetaFile(rec);
    DeleteObject(pen);
    CHECK(hemf != NULL && pPlaying != NULL, "create nested-SaveDC EMF");
    if (!hemf || !pPlaying) return;

    DWORD before = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    for (int i = 0; i < 10; i++) {
        HDC dc = CreateCompatibleDC(NULL);
        struct emf_nest_ctx ctx = { dc, hemf, { 0, 0, 10, 10 }, 0 };
        struct s120_seh_node sn = { 0xE0120120u, 0 };
        CHECK(s120_seh_call(run_emf_nest, &ctx, &sn) == 1 && sn.got == 0xE0120120u && ctx.seen == 1,
              "emf nested SaveDC SEH caught iter %d", i);
        if (i == 0) {
            CHECK(pPlaying(dc) == TRUE, "emf unwind keeps GdiIsPlayMetafileDC==TRUE");
            CHECK(SaveDC(dc) == 3, "emf unwind keeps outer+inner SaveDC levels (got %d)", SaveDC(dc));
        }
        DeleteDC(dc);
    }
    DWORD after = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    CHECK(after == before, "emf nested SaveDC SEH leaked GDI objects: before=%lu after=%lu",
          (unsigned long)before, (unsigned long)after);
    DeleteEnhMetaFile(hemf);
}

int main(void)
{
    test_set_active_window_child();
    test_savedc_bitmap_pinning();
    test_delete_selected_objects();
    test_init_common_controls_ex();
    test_delete_dc_lasterr();
    test_patblt_src_rop_lasterr();
    test_gdi_partial_write_straddle();
    test_emf_seh_nested_savedc_no_leak();

    if (g_fail != 0) {
        printf("TEST_S120_GDI_UI_CTL_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_S120_GDI_UI_CTL_1440 OK\n");
    return 0;
}
