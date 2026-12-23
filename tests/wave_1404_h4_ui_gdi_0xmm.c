/*
 * Regression test for Wave 1404 (Hunt-4B/C/E UI, GDI, GDI+, Controls & Shell P0/P1):
 * - GDI live window-DC list (2000 objects + create/resize/GdiFlush/destroy), GetObjectType/GetCurrentObject 0-XMM fast paths
 * - Concurrent off-lock gdi_draw software shape rasterization on memory DCs (32bpp + 24bpp shadow)
 * - Concurrent GDI+ object reg/valid/unreg under pthread_rwlock_t
 * - GetMessageW/A and DefWindowProcW/A hot paths & edge cases
 * - 200+ child windows Z-order, RedrawWindow, owned topmost SetWindowPos, DestroyWindow, thread exit cleanup
 * - Standard EDIT 2000x EM_REPLACESEL + delta EM_UNDO + redo-undo toggle + !ES_AUTOVSCROLL line limit
 * - ListBox LBS_SORT, ListView LVS_SORTASCENDING/DESCENDING, ListView group hash map
 * - GetPropA/SetPropA/RemovePropA short & >128-char names + concurrent readers + GetClassLong/Ptr/Word
 * - Shell window-destroy side maps + O(1) free-list churn on metafile, menu, cursoricon
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>
#include "cc6_ctx.h"

static jmp_buf g_seh_jb;
static volatile LONG g_seh_arm = 0;

static LONG CALLBACK wave1404_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_arm && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_seh_arm = 0;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (le=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. GDI live window DC list + 0-XMM GetObjectType / GetCurrentObject + setters ---- */
static void test_gdi_win_dcs_and_getters(void)
{
    HGDIOBJ objs[2000];
    for (int i = 0; i < 2000; i++) {
        objs[i] = (i & 1) ? (HGDIOBJ)CreateSolidBrush(RGB(i & 255, (i * 3) & 255, (i * 7) & 255))
                          : (HGDIOBJ)CreatePen(PS_SOLID, 1, RGB(i & 255, 0, 255 - (i & 255)));
        CHECK(objs[i] != NULL, "create GDI object");
        CHECK(GetObjectType(objs[i]) == ((i & 1) ? OBJ_BRUSH : OBJ_PEN), "GetObjectType fast path");
    }

    SetLastError(0);
    CHECK(GetObjectType(NULL) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "GetObjectType(NULL)");
    CHECK(GetObjectType((HGDIOBJ)(uintptr_t)0x12345678u) == 0, "GetObjectType invalid");

    HWND hw = CreateWindowExW(0, L"STATIC", L"gdi", WS_OVERLAPPEDWINDOW, 10, 10, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "create gdi window");
    HDC wdc = GetDC(hw);
    CHECK(wdc != NULL, "GetDC");
    CHECK(GetObjectType(wdc) == OBJ_DC, "GetObjectType(wdc)");
    /* Windows 10.0.26100 (sweep131_win26100_x64.tsv and _x86.tsv, q1440.curobj.wave_1404.window_dc: a handle of type 7,
     * last error kept; line 63 of this test fails there with NULL) */
    SetLastError(0xdead);
    HGDIOBJ wbm = GetCurrentObject(wdc, OBJ_BITMAP);
    CHECK(wbm != NULL && GetLastError() == 0xdead, "GetCurrentObject(wdc, OBJ_BITMAP) != NULL");
    CHECK(GetObjectType(wbm) == OBJ_BITMAP, "GetCurrentObject(wdc, OBJ_BITMAP) is a bitmap");

    SetWindowPos(hw, NULL, 0, 0, 320, 240, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    PatBlt(wdc, 0, 0, 10, 10, WHITENESS);
    CHECK(GdiFlush(), "GdiFlush");

    HDC mdc = CreateCompatibleDC(wdc);
    CHECK(mdc != NULL && GetObjectType(mdc) == OBJ_MEMDC, "CreateCompatibleDC");
    HBITMAP bmp = CreateCompatibleBitmap(wdc, 32, 32);
    HGDIOBJ old_bmp = SelectObject(mdc, bmp);
    CHECK(old_bmp != NULL, "SelectObject bitmap");
    CHECK(GetCurrentObject(mdc, OBJ_BITMAP) == bmp, "GetCurrentObject bitmap");

    HGDIOBJ old_pen = SelectObject(mdc, objs[0]);
    HGDIOBJ old_br  = SelectObject(mdc, objs[1]);
    CHECK(GetCurrentObject(mdc, OBJ_PEN) == objs[0], "GetCurrentObject pen");
    CHECK(GetCurrentObject(mdc, OBJ_BRUSH) == objs[1], "GetCurrentObject brush");
    CHECK(GetCurrentObject(mdc, OBJ_EXTPEN) == objs[0], "GetCurrentObject extpen");

    int sv = SaveDC(mdc);
    SelectObject(mdc, objs[2]);
    SelectObject(mdc, objs[3]);
    CHECK(GetCurrentObject(mdc, OBJ_PEN) == objs[2], "GetCurrentObject pen after select");
    CHECK(GetCurrentObject(mdc, OBJ_BRUSH) == objs[3], "GetCurrentObject brush after select");
    CHECK(RestoreDC(mdc, sv), "RestoreDC");
    CHECK(GetCurrentObject(mdc, OBJ_PEN) == objs[0], "GetCurrentObject pen after RestoreDC");
    CHECK(GetCurrentObject(mdc, OBJ_BRUSH) == objs[1], "GetCurrentObject brush after RestoreDC");

    CHECK(SetBkMode(mdc, TRANSPARENT) == OPAQUE, "SetBkMode");
    CHECK(GetBkMode(mdc) == TRANSPARENT, "GetBkMode");
    CHECK(SetTextColor(mdc, RGB(12, 34, 56)) == 0, "SetTextColor");
    CHECK(GetTextColor(mdc) == RGB(12, 34, 56), "GetTextColor");
    CHECK(SetBkColor(mdc, RGB(90, 80, 70)) == RGB(255, 255, 255), "SetBkColor");
    CHECK(GetBkColor(mdc) == RGB(90, 80, 70), "GetBkColor");

    SetLastError(0);
    CHECK(GetCurrentObject(mdc, 999) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "GetCurrentObject invalid type");
    CHECK(GetCurrentObject(NULL, OBJ_PEN) == NULL, "GetCurrentObject NULL DC");

    SelectObject(mdc, old_pen);
    SelectObject(mdc, old_br);
    SelectObject(mdc, old_bmp);
    DeleteObject(bmp);
    DeleteDC(mdc);
    ReleaseDC(hw, wdc);
    DestroyWindow(hw);

    for (int i = 0; i < 2000; i++) {
        CHECK(DeleteObject(objs[i]), "DeleteObject");
    }
    CHECK(GetObjectType(objs[0]) == 0, "GetObjectType after DeleteObject");
}

/* ---- 2. Concurrent off-lock gdi_draw on memory DCs ---- */
typedef struct {
    int tid;
    int bpp;
    int errors;
} draw_arg_t;

static DWORD WINAPI draw_worker(LPVOID p)
{
    draw_arg_t *a = (draw_arg_t *)p;
    HDC dc = CreateCompatibleDC(NULL);
    if (!dc) { a->errors++; return 0; }
    BITMAPINFO bmi;
    ZeroMemory(&bmi, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 128;
    bmi.bmiHeader.biHeight = -128;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = (WORD)a->bpp;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (!bmp || !bits) { DeleteDC(dc); a->errors++; return 0; }
    HGDIOBJ ob = SelectObject(dc, bmp);

    COLORREF fill_col = RGB(40 + a->tid * 40, 120, 200 - a->tid * 30);
    COLORREF pen_col  = RGB(220, 50 + a->tid * 30, 30);
    HBRUSH br = CreateSolidBrush(fill_col);
    HPEN pen = CreatePen(PS_SOLID, 1, pen_col);
    HPEN wpen = CreatePen(PS_SOLID, 5, RGB(10, 220, 10));
    HBRUSH hbr = CreateHatchBrush(HS_CROSS, RGB(250, 250, 0));
    HGDIOBJ obr = SelectObject(dc, br);
    HGDIOBJ op  = SelectObject(dc, pen);

    for (int iter = 0; iter < 40; iter++) {
        Rectangle(dc, 4, 4, 124, 124);
        Ellipse(dc, 16, 16, 112, 112);
        RoundRect(dc, 20, 20, 108, 108, 16, 16);
        POINT tri[3] = { { 64, 10 }, { 110, 110 }, { 18, 110 } };
        Polygon(dc, tri, 3);
        SelectObject(dc, wpen);
        MoveToEx(dc, 10, 64, NULL);
        LineTo(dc, 118, 64);
        SelectObject(dc, hbr);
        Rectangle(dc, 80, 80, 116, 116);
        SelectObject(dc, br);
        SelectObject(dc, pen);
    }

    /* Final deterministic check: solid fill rectangle inside clip region */
    HRGN rgn = CreateRectRgn(10, 10, 50, 50);
    SelectClipRgn(dc, rgn);
    Rectangle(dc, 0, 0, 128, 128);
    SelectClipRgn(dc, NULL);
    DeleteObject(rgn);

    COLORREF px = GetPixel(dc, 25, 25);
    if (px != fill_col) a->errors++;

    /* Path FillPath + StrokePath off-lock */
    BeginPath(dc);
    Rectangle(dc, 60, 10, 90, 40);
    EndPath(dc);
    StrokeAndFillPath(dc);
    if (GetPixel(dc, 75, 25) != fill_col) a->errors++;

    SelectObject(dc, obr);
    SelectObject(dc, op);
    SelectObject(dc, ob);
    DeleteObject(hbr);
    DeleteObject(wpen);
    DeleteObject(pen);
    DeleteObject(br);
    DeleteObject(bmp);
    DeleteDC(dc);
    return 0;
}

static void test_gdi_draw_concurrent(void)
{
    HANDLE th[4];
    draw_arg_t args[4];
    for (int i = 0; i < 4; i++) {
        args[i].tid = i;
        args[i].bpp = (i == 3) ? 24 : 32;
        args[i].errors = 0;
        th[i] = CreateThread(NULL, 0, draw_worker, &args[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread gdi_draw");
    }
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) {
        CloseHandle(th[i]);
        CHECK(args[i].errors == 0, "gdi_draw concurrent worker zero errors");
    }
}

/* ---- 3. Concurrent GDI+ rwlock ---- */
typedef struct { UINT32 ver; void *cb; BOOL no_bg; BOOL no_ext; } gp_in_t;
typedef int (WINAPI *gp_startup_t)(ULONG_PTR *, const gp_in_t *, void *);
typedef void (WINAPI *gp_shutdown_t)(ULONG_PTR);
typedef int (WINAPI *gp_create_bmp_t)(int, int, int, int, void *, void **);
typedef int (WINAPI *gp_get_w_t)(void *, UINT *);
typedef int (WINAPI *gp_dispose_img_t)(void *);
typedef int (WINAPI *gp_create_pen_t)(DWORD, float, int, void **);
typedef int (WINAPI *gp_get_pen_color_t)(void *, DWORD *);
typedef int (WINAPI *gp_delete_pen_t)(void *);

static struct {
    gp_create_bmp_t create_bmp;
    gp_get_w_t get_w;
    gp_dispose_img_t dispose_img;
    gp_create_pen_t create_pen;
    gp_get_pen_color_t get_pen_color;
    gp_delete_pen_t delete_pen;
    void *shared_pen;
} g_gp;

static DWORD WINAPI gp_worker(LPVOID p)
{
    int *errs = (int *)p;
    for (int i = 0; i < 200; i++) {
        DWORD col = 0;
        if (g_gp.get_pen_color(g_gp.shared_pen, &col) != 0 || col != 0xFF112233u) (*errs)++;
        if ((i & 7) == 0) {
            void *bmp = NULL;
            UINT w = 0;
            if (g_gp.create_bmp(16, 16, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp) != 0 || !bmp) (*errs)++;
            else {
                if (g_gp.get_w(bmp, &w) != 0 || w != 16) (*errs)++;
                if (g_gp.dispose_img(bmp) != 0) (*errs)++;
            }
        }
    }
    return 0;
}

static void test_gdiplus_concurrent(void)
{
    HMODULE mod = LoadLibraryA("gdiplus.dll");
    CHECK(mod != NULL, "LoadLibrary gdiplus");
    if (!mod) return;
    gp_startup_t startup = (gp_startup_t)GetProcAddress(mod, "GdiplusStartup");
    gp_shutdown_t shutdown = (gp_shutdown_t)GetProcAddress(mod, "GdiplusShutdown");
    g_gp.create_bmp = (gp_create_bmp_t)GetProcAddress(mod, "GdipCreateBitmapFromScan0");
    g_gp.get_w = (gp_get_w_t)GetProcAddress(mod, "GdipGetImageWidth");
    g_gp.dispose_img = (gp_dispose_img_t)GetProcAddress(mod, "GdipDisposeImage");
    g_gp.create_pen = (gp_create_pen_t)GetProcAddress(mod, "GdipCreatePen1");
    g_gp.get_pen_color = (gp_get_pen_color_t)GetProcAddress(mod, "GdipGetPenColor");
    g_gp.delete_pen = (gp_delete_pen_t)GetProcAddress(mod, "GdipDeletePen");
    CHECK(startup && shutdown && g_gp.create_bmp && g_gp.get_w && g_gp.dispose_img &&
          g_gp.create_pen && g_gp.get_pen_color && g_gp.delete_pen, "gdiplus exports");
    if (!startup || !shutdown || !g_gp.create_pen) return;

    ULONG_PTR tok = 0;
    gp_in_t in = { 1, NULL, FALSE, FALSE };
    CHECK(startup(&tok, &in, NULL) == 0, "GdiplusStartup");
    CHECK(g_gp.create_pen(0xFF112233u, 1.0f, 2, &g_gp.shared_pen) == 0 && g_gp.shared_pen, "GdipCreatePen1");

    HANDLE th[4];
    int errs[4] = { 0, 0, 0, 0 };
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, gp_worker, &errs[i], 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) { CloseHandle(th[i]); CHECK(errs[i] == 0, "gdiplus concurrent worker"); }

    CHECK(g_gp.delete_pen(g_gp.shared_pen) == 0, "GdipDeletePen");
    shutdown(tok);
}

/* ---- 4. GetMessageW/A & DefWindowProcW/A hot paths ---- */
static void test_msg_and_defwndproc(void)
{
    HWND hw = CreateWindowExW(0, L"STATIC", L"msgtest", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "create msg window");

    /* Hot unhandled messages on DefWindowProcW/A */
    for (int i = 0; i < 200; i++) {
        CHECK(DefWindowProcW(hw, WM_MOUSEMOVE, 0, 0) == 0, "DefWindowProcW WM_MOUSEMOVE");
        CHECK(DefWindowProcA(hw, WM_USER + 7, 1, 2) == 0, "DefWindowProcA WM_USER+7");
    }
    /* Handled messages on DefWindowProcW/A */
    CHECK(DefWindowProcW(hw, WM_NCACTIVATE, TRUE, 0) == TRUE, "DefWindowProcW WM_NCACTIVATE");
    CHECK(DefWindowProcA(hw, WM_NCACTIVATE, TRUE, 0) == TRUE, "DefWindowProcA WM_NCACTIVATE");
    CHECK(DefWindowProcA(hw, WM_SETTEXT, 0, (LPARAM)"helloA") == TRUE, "DefWindowProcA WM_SETTEXT");
    char abuf[32] = {};
    CHECK(DefWindowProcA(hw, WM_GETTEXT, sizeof(abuf), (LPARAM)abuf) == 6 && strcmp(abuf, "helloA") == 0, "DefWindowProcA WM_GETTEXT");
    WCHAR wbuf[32] = {};
    CHECK(DefWindowProcW(hw, WM_GETTEXT, 32, (LPARAM)wbuf) == 6 && wcscmp(wbuf, L"helloA") == 0, "DefWindowProcW WM_GETTEXT");

    SetLastError(0);
    CHECK(DefWindowProcW((HWND)(uintptr_t)0xdeadbeefu, WM_USER, 0, 0) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "DefWindowProcW invalid hwnd");
    SetLastError(0);
    CHECK(DefWindowProcA((HWND)(uintptr_t)0xdeadbeefu, WM_USER, 0, 0) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "DefWindowProcA invalid hwnd");

    /* GetMessageW / GetMessageA queued & WM_QUIT & errors */
    PostMessageW(hw, WM_USER + 10, 42, 99);
    MSG msg = {};
    CHECK(GetMessageW(&msg, NULL, 0, 0) == TRUE && msg.message == WM_USER + 10 && msg.wParam == 42, "GetMessageW hot");
    PostMessageA(hw, WM_CHAR, 'Z', 0);
    CHECK(GetMessageA(&msg, NULL, 0, 0) == TRUE && msg.message == WM_CHAR && msg.wParam == 'Z', "GetMessageA WM_CHAR");
    PostQuitMessage(7);
    CHECK(GetMessageW(&msg, NULL, 0, 0) == FALSE && msg.message == WM_QUIT && msg.wParam == 7, "GetMessageW WM_QUIT");

    SetLastError(0);
    CHECK(GetMessageW(NULL, NULL, 0, 0) == -1, "GetMessageW NULL msg");
    SetLastError(0);
    CHECK(GetMessageW(&msg, (HWND)(uintptr_t)0xdeadbeefu, 0, 0) == -1 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetMessageW invalid hwnd");

    DestroyWindow(hw);
}

/* ---- 5. 200+ child windows Z-order, owned topmost, DestroyWindow, thread exit ---- */
typedef struct { HWND hw[60]; } thr_win_t;
static DWORD WINAPI thread_exit_win_worker(LPVOID p)
{
    thr_win_t *tw = (thr_win_t *)p;
    tw->hw[0] = CreateWindowExW(0, L"STATIC", L"tp", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    for (int i = 1; i < 60; i++) {
        tw->hw[i] = CreateWindowExW(0, L"STATIC", L"tc", WS_CHILD | WS_VISIBLE, i, i, 20, 20, tw->hw[0], NULL, NULL, NULL);
    }
    return 0; /* exit without destroying windows */
}

static void test_window_tree_and_thread_exit(void)
{
    HWND parent = CreateWindowExW(0, L"STATIC", L"par", WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN,
                                  10, 10, 400, 300, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "create parent");
    HWND kids[220];
    for (int i = 0; i < 220; i++) {
        kids[i] = CreateWindowExW(0, L"STATIC", L"k", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
                                  (i % 20) * 15, (i / 20) * 15, 30, 30, parent, NULL, NULL, NULL);
        CHECK(kids[i] != NULL, "create child");
    }
    /* Move kid[100] to top and kid[5] to bottom, verify Z-order */
    SetWindowPos(kids[100], HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    SetWindowPos(kids[5], HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK(GetWindow(parent, GW_CHILD) == kids[100], "GW_CHILD after HWND_TOP");

    /* RedrawWindow over all 220 visible children + GetDC clipping */
    CHECK(RedrawWindow(parent, NULL, NULL, RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_ERASE), "RedrawWindow 220 kids");
    HDC dc = GetDC(kids[100]);
    RECT cb = {};
    CHECK(GetClipBox(dc, &cb) != ERROR, "GetClipBox child");
    ReleaseDC(kids[100], dc);

    /* Owned popup topmost propagation */
    HWND owned1 = CreateWindowExW(0, L"STATIC", L"own1", WS_POPUP | WS_VISIBLE, 20, 20, 80, 80, parent, NULL, NULL, NULL);
    HWND owned2 = CreateWindowExW(0, L"STATIC", L"own2", WS_POPUP | WS_VISIBLE, 30, 30, 80, 80, owned1, NULL, NULL, NULL);
    CHECK(owned1 && owned2, "create owned chain");
    SetWindowPos(parent, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK((GetWindowLongW(owned1, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0, "owned1 got WS_EX_TOPMOST");
    CHECK((GetWindowLongW(owned2, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0, "owned2 got WS_EX_TOPMOST");
    SetWindowPos(parent, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK((GetWindowLongW(owned1, GWL_EXSTYLE) & WS_EX_TOPMOST) == 0, "owned1 cleared WS_EX_TOPMOST");

    /* DestroyWindow tears down all 220 children and owned windows */
    CHECK(DestroyWindow(parent), "DestroyWindow parent");
    CHECK(!IsWindow(kids[0]) && !IsWindow(kids[219]) && !IsWindow(owned1) && !IsWindow(owned2), "children & owned destroyed");

    /* Thread exit cleanup */
    thr_win_t tw;
    ZeroMemory(&tw, sizeof(tw));
    HANDLE hth = CreateThread(NULL, 0, thread_exit_win_worker, &tw, 0, NULL);
    CHECK(hth != NULL, "CreateThread exit win");
    WaitForSingleObject(hth, 15000);
    CloseHandle(hth);
    CHECK(tw.hw[0] != NULL && !IsWindow(tw.hw[0]) && !IsWindow(tw.hw[59]), "thread exit destroyed all windows");
}

/* ---- 6. Standard EDIT bulk 2000x EM_REPLACESEL + delta EM_UNDO + !ES_AUTOVSCROLL ---- */
static void test_edit_delta_undo_and_lines(void)
{
    HWND parent = CreateWindowExW(0, L"STATIC", L"ep", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, NULL, NULL);
    HWND ed = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL,
                              0, 0, 280, 180, parent, NULL, NULL, NULL);
    CHECK(ed != NULL, "create EDIT");
    SendMessageW(ed, EM_SETLIMITTEXT, 0, 0);

    for (int i = 0; i < 2000; i++) {
        SendMessageW(ed, EM_SETSEL, (WPARAM)-1, (LPARAM)-1);
        SendMessageW(ed, EM_REPLACESEL, TRUE, (LPARAM)L"ab\r\n");
    }
    CHECK(GetWindowTextLengthW(ed) == 8000, "EDIT 2000x append len == 8000");
    CHECK(SendMessageW(ed, EM_GETLINECOUNT, 0, 0) == 2001, "EDIT 2001 lines");
    CHECK(SendMessageW(ed, EM_CANUNDO, 0, 0) == TRUE, "EDIT EM_CANUNDO after replace");

    /* Undo removes last 4 chars, second Undo redoes them */
    CHECK(SendMessageW(ed, EM_UNDO, 0, 0) == TRUE, "EDIT EM_UNDO 1");
    CHECK(GetWindowTextLengthW(ed) == 7996, "EDIT len after undo 1");
    CHECK(SendMessageW(ed, EM_UNDO, 0, 0) == TRUE, "EDIT EM_UNDO redo toggle");
    CHECK(GetWindowTextLengthW(ed) == 8000, "EDIT len after redo toggle");

    /* Replace selection in middle + undo/redo toggle */
    SendMessageW(ed, EM_SETSEL, 2, 6);
    SendMessageW(ed, EM_REPLACESEL, TRUE, (LPARAM)L"XYZ");
    CHECK(GetWindowTextLengthW(ed) == 7999, "EDIT middle replace len");
    WCHAR head[16] = {};
    GetWindowTextW(ed, head, 12);
    CHECK(wcsncmp(head, L"abXYZ\r\n", 7) == 0, "EDIT middle replace text");
    CHECK(SendMessageW(ed, EM_UNDO, 0, 0) == TRUE, "EDIT middle undo");
    GetWindowTextW(ed, head, 12);
    CHECK(wcsncmp(head, L"ab\r\nab\r\n", 8) == 0, "EDIT middle undo text");
    CHECK(SendMessageW(ed, EM_UNDO, 0, 0) == TRUE, "EDIT middle redo");
    GetWindowTextW(ed, head, 12);
    CHECK(wcsncmp(head, L"abXYZ\r\n", 7) == 0, "EDIT middle redo text");

    /* Non-undoable EM_REPLACESEL clears undo; EM_EMPTYUNDOBUFFER clears undo */
    SendMessageW(ed, EM_REPLACESEL, FALSE, (LPARAM)L"Q");
    CHECK(SendMessageW(ed, EM_CANUNDO, 0, 0) == FALSE, "EM_REPLACESEL(FALSE) clears undo");
    SendMessageW(ed, EM_REPLACESEL, TRUE, (LPARAM)L"W");
    CHECK(SendMessageW(ed, EM_CANUNDO, 0, 0) == TRUE, "EM_CANUNDO true again");
    SendMessageW(ed, EM_EMPTYUNDOBUFFER, 0, 0);
    CHECK(SendMessageW(ed, EM_CANUNDO, 0, 0) == FALSE, "EM_EMPTYUNDOBUFFER clears undo");

    /* !ES_AUTOVSCROLL line limit + split \r + \n boundary check */
    HWND ed2 = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_MULTILINE,
                               0, 0, 200, 40, parent, NULL, NULL, NULL);
    CHECK(ed2 != NULL, "create !ES_AUTOVSCROLL EDIT");
    int max_lines = 1;
    for (int i = 0; i < 20; i++) {
        SendMessageW(ed2, EM_SETSEL, (WPARAM)-1, (LPARAM)-1);
        SendMessageW(ed2, EM_REPLACESEL, TRUE, (LPARAM)L"L\r\n");
        int lc = (int)SendMessageW(ed2, EM_GETLINECOUNT, 0, 0);
        if (lc > max_lines) max_lines = lc;
    }
    CHECK(max_lines >= 1 && max_lines <= 6, "!ES_AUTOVSCROLL capped line count");
    /* Try forming a new \r\n across splice boundary: insert lone '\r', then try inserting '\n' */
    int before_lc = (int)SendMessageW(ed2, EM_GETLINECOUNT, 0, 0);
    SendMessageW(ed2, EM_SETSEL, (WPARAM)-1, (LPARAM)-1);
    SendMessageW(ed2, EM_REPLACESEL, TRUE, (LPARAM)L"\r");
    SendMessageW(ed2, EM_SETSEL, (WPARAM)-1, (LPARAM)-1);
    SendMessageW(ed2, EM_REPLACESEL, TRUE, (LPARAM)L"\n");
    CHECK((int)SendMessageW(ed2, EM_GETLINECOUNT, 0, 0) == before_lc, "!ES_AUTOVSCROLL blocks cross-boundary CRLF overflow");

    DestroyWindow(parent);
}

/* ---- 7. ListBox LBS_SORT + ListView sorting & groups ---- */
static int CALLBACK grp_cmp_desc(int a, int b, void *data)
{
    (void)data;
    return (b > a) - (b < a);
}

static void test_listbox_and_listview(void)
{
    LoadLibraryA("comctl32.dll");
    HWND parent = CreateWindowExW(0, L"STATIC", L"lvp", WS_OVERLAPPEDWINDOW, 0, 0, 400, 300, NULL, NULL, NULL, NULL);

    /* ListBox LBS_SORT */
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | LBS_SORT | LBS_HASSTRINGS,
                              0, 0, 150, 200, parent, NULL, NULL, NULL);
    CHECK(lb != NULL, "create LISTBOX");
    for (int i = 0; i < 200; i++) {
        WCHAR buf[32];
        int key = (i * 73) % 200;
        swprintf(buf, 32, L"item_%03d", key);
        SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)buf);
    }
    CHECK(SendMessageW(lb, LB_GETCOUNT, 0, 0) == 200, "LISTBOX count 200");
    WCHAR s0[32] = {}, s199[32] = {};
    SendMessageW(lb, LB_GETTEXT, 0, (LPARAM)s0);
    SendMessageW(lb, LB_GETTEXT, 199, (LPARAM)s199);
    CHECK(wcscmp(s0, L"item_000") == 0 && wcscmp(s199, L"item_199") == 0, "LISTBOX LBS_SORT order");

    LVGROUP modg;
    /* version 5.82 has no groups: the values of this test on Windows 11 26100 (x64, x86) before it asked for version 6 */
    HWND lv = CreateWindowExW(0, L"SysListView32", L"", WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SORTASCENDING,
                              160, 0, 220, 200, parent, NULL, NULL, NULL);
    ZeroMemory(&modg, sizeof(modg));
    modg.cbSize = sizeof(modg);
    modg.mask = LVGF_HEADER | LVGF_GROUPID;
    modg.pszHeader = (WCHAR *)L"G";
    for (int g = 0; g < 3; g++) {
        modg.iGroupId = 100 + g;
        CHECK(SendMessageW(lv, LVM_INSERTGROUP, (WPARAM)-1, (LPARAM)&modg) == 0, "v5 LVM_INSERTGROUP");
    }
    CHECK(SendMessageW(lv, LVM_HASGROUP, 100, 0) == FALSE, "v5 LVM_HASGROUP");
    modg.mask = LVGF_GROUPID;
    modg.iGroupId = 500;
    CHECK(SendMessageW(lv, LVM_SETGROUPINFO, 100, (LPARAM)&modg) == 0, "v5 LVM_SETGROUPINFO");
    CHECK(SendMessageW(lv, LVM_HASGROUP, 500, 0) == FALSE, "v5 LVM_HASGROUP of the new id");
    CHECK(SendMessageW(lv, LVM_SORTGROUPS, (WPARAM)grp_cmp_desc, 0) == FALSE, "v5 LVM_SORTGROUPS");
    DestroyWindow(lv);

    /* ListView LVS_SORTASCENDING + groups */
    CHECK(cc6_begin(), "common controls 6");
    lv = CreateWindowExW(0, L"SysListView32", L"", WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SORTASCENDING,
                         160, 0, 220, 200, parent, NULL, NULL, NULL);
    cc6_end();
    CHECK(lv != NULL, "create SysListView32");
    SendMessageW(lv, LVM_ENABLEGROUPVIEW, TRUE, 0);
    for (int g = 0; g < 150; g++) {
        LVGROUP lvg;
        ZeroMemory(&lvg, sizeof(lvg));
        lvg.cbSize = sizeof(lvg);
        lvg.mask = LVGF_HEADER | LVGF_GROUPID;
        WCHAR hdr[32];
        swprintf(hdr, 32, L"G%03d", g);
        lvg.pszHeader = hdr;
        lvg.iGroupId = 100 + g;
        CHECK(SendMessageW(lv, LVM_INSERTGROUP, (WPARAM)-1, (LPARAM)&lvg) == g, "LVM_INSERTGROUP");
    }
    CHECK(SendMessageW(lv, LVM_HASGROUP, 100, 0) == TRUE, "LVM_HASGROUP 100");
    CHECK(SendMessageW(lv, LVM_HASGROUP, 249, 0) == TRUE, "LVM_HASGROUP 249");
    CHECK(SendMessageW(lv, LVM_HASGROUP, 999, 0) == FALSE, "LVM_HASGROUP 999");

    for (int i = 0; i < 150; i++) {
        LVITEMW lvi;
        ZeroMemory(&lvi, sizeof(lvi));
        WCHAR txt[32];
        int key = (i * 47) % 150;
        swprintf(txt, 32, L"lv_%03d", key);
        lvi.mask = LVIF_TEXT | LVIF_GROUPID;
        lvi.iItem = i;
        lvi.pszText = txt;
        lvi.iGroupId = 100 + (key % 150);
        CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&lvi) >= 0, "LVM_INSERTITEMW");
    }
    LVITEMW q;
    ZeroMemory(&q, sizeof(q));
    WCHAR qbuf[32] = {};
    q.mask = LVIF_TEXT; q.iItem = 0; q.pszText = qbuf; q.cchTextMax = 32;
    SendMessageW(lv, LVM_GETITEMW, 0, (LPARAM)&q);
    CHECK(wcscmp(qbuf, L"lv_000") == 0, "ListView LVS_SORTASCENDING first");
    q.iItem = 149;
    SendMessageW(lv, LVM_GETITEMW, 0, (LPARAM)&q);
    CHECK(wcscmp(qbuf, L"lv_149") == 0, "ListView LVS_SORTASCENDING last");

    /* Rename group id 100 -> 500, remove group 101, sort groups descending */
    ZeroMemory(&modg, sizeof(modg));
    modg.cbSize = sizeof(modg);
    modg.mask = LVGF_GROUPID;
    modg.iGroupId = 500;
    CHECK(SendMessageW(lv, LVM_SETGROUPINFO, 100, (LPARAM)&modg) == 500, "LVM_SETGROUPINFO id change");
    CHECK(SendMessageW(lv, LVM_HASGROUP, 100, 0) == FALSE && SendMessageW(lv, LVM_HASGROUP, 500, 0) == TRUE, "group id updated in map");
    CHECK(SendMessageW(lv, LVM_REMOVEGROUP, 101, 0) >= 0 && SendMessageW(lv, LVM_HASGROUP, 101, 0) == FALSE, "LVM_REMOVEGROUP");
    CHECK(SendMessageW(lv, LVM_SORTGROUPS, (WPARAM)grp_cmp_desc, 0) == TRUE, "LVM_SORTGROUPS");
    CHECK(SendMessageW(lv, LVM_HASGROUP, 500, 0) == TRUE, "LVM_HASGROUP after sort");
    SendMessageW(lv, LVM_REMOVEALLGROUPS, 0, 0);
    CHECK(SendMessageW(lv, LVM_HASGROUP, 500, 0) == FALSE, "LVM_REMOVEALLGROUPS");

    DestroyWindow(parent);
}

/* ---- 8. GetPropA/SetPropA/RemovePropA SBO + concurrent rwlock + GetClassLong/Ptr/Word ---- */
typedef struct { HWND hw; const char *long_name; int errs; } prop_arg_t;
static DWORD WINAPI prop_reader_worker(LPVOID p)
{
    prop_arg_t *a = (prop_arg_t *)p;
    for (int i = 0; i < 400; i++) {
        if (GetPropA(a->hw, "ShortProp") != (HANDLE)(uintptr_t)0x1234u) a->errs++;
        if (GetPropA(a->hw, "shortprop") != (HANDLE)(uintptr_t)0x1234u) a->errs++;
        if (GetPropA(a->hw, a->long_name) != (HANDLE)(uintptr_t)0x5678u) a->errs++;
        if (GetPropA(a->hw, MAKEINTATOM(42)) != (HANDLE)(uintptr_t)0x9ABCu) a->errs++;
        if (!GetProcessWindowStation()) a->errs++;
        if (!GetThreadDesktop(GetCurrentThreadId())) a->errs++;
    }
    return 0;
}

static void test_props_and_classlong(void)
{
    WNDCLASSW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = DefWindowProcW;
    wc.cbClsExtra = 16;
    wc.cbWndExtra = 8;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.hbrBackground = (HBRUSH)(uintptr_t)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"Wave1404Cls";
    ATOM at = RegisterClassW(&wc);
    CHECK(at != 0, "RegisterClassW");

    HWND hw = CreateWindowExW(0, L"Wave1404Cls", L"p", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "create Wave1404Cls window");

    /* GetClassLong* / GetClassWord */
    SetClassWord(hw, 0, 0xBEEFu);
    SetClassLongW(hw, 4, (LONG)0xCAFEBABEu);
    SetClassLongPtrW(hw, 8, (LONG_PTR)0x11223344u);
    CHECK(GetClassWord(hw, 0) == 0xBEEFu, "GetClassWord(0)");
    CHECK(GetClassLongW(hw, 4) == 0xCAFEBABEu, "GetClassLongW(4)");
    CHECK(GetClassLongA(hw, 4) == 0xCAFEBABEu, "GetClassLongA(4)");
    CHECK(GetClassLongPtrW(hw, 8) == 0x11223344u, "GetClassLongPtrW(8)");
    CHECK(GetClassLongPtrA(hw, 8) == 0x11223344u, "GetClassLongPtrA(8)");
    CHECK((GetClassLongW(hw, GCL_STYLE) & (CS_HREDRAW | CS_VREDRAW)) == (CS_HREDRAW | CS_VREDRAW), "GCL_STYLE");
    CHECK(GetClassLongW(hw, GCL_CBCLSEXTRA) == 16, "GCL_CBCLSEXTRA");
    CHECK(GetClassLongW(hw, GCL_CBWNDEXTRA) == 8, "GCL_CBWNDEXTRA");
    CHECK(GetClassWord(hw, GCW_ATOM) == at, "GCW_ATOM");
    CHECK((HBRUSH)GetClassLongPtrW(hw, GCLP_HBRBACKGROUND) == wc.hbrBackground, "GCLP_HBRBACKGROUND");
    CHECK(GetClassLongPtrW(hw, GCLP_WNDPROC) != 0, "GCLP_WNDPROC");
    CHECK(GetClassLongPtrA(hw, GCLP_WNDPROC) != 0, "GCLP_WNDPROC A");
    SetLastError(0);
    CHECK(GetClassLongW(hw, 100) == 0 && GetLastError() == ERROR_INVALID_INDEX, "GetClassLongW OOB");
    SetLastError(0);
    CHECK(GetClassLongW((HWND)(uintptr_t)0xdeadbeefu, GCL_STYLE) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetClassLongW bad hwnd");

    /* Properties: short, exact 127-char, >128-char, atom, concurrent readers */
    char exact127[128];
    memset(exact127, 'a', 127); exact127[127] = 0;
    char long200[201];
    memset(long200, 'L', 200); long200[200] = 0;

    CHECK(SetPropA(hw, "ShortProp", (HANDLE)(uintptr_t)0x1234u), "SetPropA short");
    CHECK(SetPropA(hw, exact127, (HANDLE)(uintptr_t)0x2345u), "SetPropA 127");
    CHECK(SetPropA(hw, long200, (HANDLE)(uintptr_t)0x5678u), "SetPropA 200");
    CHECK(SetPropA(hw, MAKEINTATOM(42), (HANDLE)(uintptr_t)0x9ABCu), "SetPropA atom");
    CHECK(GetPropA(hw, exact127) == (HANDLE)(uintptr_t)0x2345u, "GetPropA 127");

    HANDLE th[4];
    prop_arg_t args[4];
    for (int i = 0; i < 4; i++) {
        args[i].hw = hw; args[i].long_name = long200; args[i].errs = 0;
        th[i] = CreateThread(NULL, 0, prop_reader_worker, &args[i], 0, NULL);
    }
    for (int i = 0; i < 50; i++) {
        SetPropA(hw, "MutProp", (HANDLE)(uintptr_t)(i + 1));
    }
    WaitForMultipleObjects(4, th, TRUE, 15000);
    for (int i = 0; i < 4; i++) { CloseHandle(th[i]); CHECK(args[i].errs == 0, "prop concurrent reader"); }

    CHECK(RemovePropA(hw, long200) == (HANDLE)(uintptr_t)0x5678u, "RemovePropA 200");
    CHECK(GetPropA(hw, long200) == NULL, "GetPropA after remove 200");
    CHECK(RemovePropA(hw, "ShortProp") == (HANDLE)(uintptr_t)0x1234u, "RemovePropA short");
    CHECK(RemovePropA(hw, MAKEINTATOM(42)) == (HANDLE)(uintptr_t)0x9ABCu, "RemovePropA atom");

    DestroyWindow(hw);
    UnregisterClassW(L"Wave1404Cls", wc.hInstance);
}

/* ---- 9 & 10. Shell window-destroy maps + Metafile / Menu / CursorIcon O(1) churn ---- */
static void test_shell_and_slot_churn(void)
{
    /* Shell/uxtheme side maps + fast 0-lock destroy path */
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    typedef HANDLE (WINAPI *otd_t)(HWND, LPCWSTR);
    typedef HANDLE (WINAPI *gwt_t)(HWND);
    typedef HRESULT (WINAPI *swt_t)(HWND, LPCWSTR, LPCWSTR);
    typedef HRESULT (WINAPI *ctd_t)(HANDLE);
    otd_t pOpenTheme = ux ? (otd_t)GetProcAddress(ux, "OpenThemeData") : NULL;
    gwt_t pGetTheme  = ux ? (gwt_t)GetProcAddress(ux, "GetWindowTheme") : NULL;
    swt_t pSetTheme  = ux ? (swt_t)GetProcAddress(ux, "SetWindowTheme") : NULL;
    ctd_t pCloseTheme = ux ? (ctd_t)GetProcAddress(ux, "CloseThemeData") : NULL;
    if (pOpenTheme && pGetTheme && pSetTheme && pCloseTheme) {
        HWND w = CreateWindowExW(0, L"STATIC", L"ux", WS_OVERLAPPEDWINDOW, 0, 0, 80, 80, NULL, NULL, NULL, NULL);
        HANDLE th = pOpenTheme(w, L"BUTTON");
        CHECK(th != NULL && pGetTheme(w) == th, "OpenThemeData + GetWindowTheme");
        CHECK(pSetTheme(w, L"Explorer", NULL) == S_OK, "SetWindowTheme");
        DestroyWindow(w);
        pCloseTheme(th);
    }
    for (int i = 0; i < 200; i++) {
        HWND w = CreateWindowExW(0, L"STATIC", L"z", WS_OVERLAPPEDWINDOW, 0, 0, 40, 40, NULL, NULL, NULL, NULL);
        DestroyWindow(w);
    }

    /* Metafile slot allocator churn */
    HDC emfdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(emfdc != NULL, "CreateEnhMetaFileW");
    for (int i = 0; i < 300; i++) {
        HPEN p = CreatePen(PS_SOLID, 1, RGB(i & 255, 10, 20));
        HBRUSH b = CreateSolidBrush(RGB(20, i & 255, 30));
        HGDIOBJ op = SelectObject(emfdc, p);
        HGDIOBJ ob = SelectObject(emfdc, b);
        Rectangle(emfdc, 0, 0, 10 + (i & 31), 10 + (i & 31));
        SelectObject(emfdc, op);
        SelectObject(emfdc, ob);
        DeleteObject(p);
        DeleteObject(b);
    }
    HENHMETAFILE emf = CloseEnhMetaFile(emfdc);
    CHECK(emf != NULL, "CloseEnhMetaFile");
    DeleteEnhMetaFile(emf);

    /* WMF closed-DC GetObjectType parity */
    HDC wmfdc = CreateMetaFileW(NULL);
    CHECK(wmfdc != NULL && GetObjectType(wmfdc) == OBJ_METADC, "CreateMetaFileW");
    HMETAFILE wmf = CloseMetaFile(wmfdc);
    CHECK(wmf != NULL, "CloseMetaFile");
    CHECK(GetObjectType(wmfdc) == OBJ_METADC, "GetObjectType closed WMF DC");
    DeleteMetaFile(wmf);

    /* Menu O(1) free-list churn */
    HMENU keep_m[50];
    for (int i = 0; i < 50; i++) {
        keep_m[i] = CreatePopupMenu();
        CHECK(keep_m[i] != NULL && IsMenu(keep_m[i]), "CreatePopupMenu keep");
    }
    for (int i = 0; i < 1200; i++) {
        HMENU m = CreatePopupMenu();
        CHECK(m != NULL && AppendMenuW(m, MF_STRING, 1, L"Item"), "menu churn create/append");
        CHECK(DestroyMenu(m) && !IsMenu(m), "menu churn destroy");
    }
    for (int i = 0; i < 50; i++) {
        CHECK(IsMenu(keep_m[i]) && DestroyMenu(keep_m[i]), "menu keep destroy");
    }

    /* Cursor/Icon O(1) free-list churn */
    BYTE and_bits[16 * 2];
    BYTE xor_bits[16 * 2];
    memset(and_bits, 0x00, sizeof(and_bits));
    memset(xor_bits, 0xAA, sizeof(xor_bits));
    HICON keep_i[32];
    for (int i = 0; i < 32; i++) {
        keep_i[i] = CreateIcon(NULL, 16, 16, 1, 1, and_bits, xor_bits);
        CHECK(keep_i[i] != NULL, "CreateIcon keep");
    }
    for (int i = 0; i < 800; i++) {
        HICON ic = CreateIcon(NULL, 16, 16, 1, 1, and_bits, xor_bits);
        CHECK(ic != NULL, "CreateIcon churn");
        CHECK(DestroyIcon(ic), "DestroyIcon churn");
        ICONINFO ii;
        CHECK(!GetIconInfo(ic, &ii), "GetIconInfo fails after DestroyIcon");
    }
    for (int i = 0; i < 32; i++) {
        ICONINFO ii;
        CHECK(GetIconInfo(keep_i[i], &ii), "GetIconInfo live icon");
        if (ii.hbmMask) DeleteObject(ii.hbmMask);
        if (ii.hbmColor) DeleteObject(ii.hbmColor);
        CHECK(DestroyIcon(keep_i[i]), "DestroyIcon keep");
    }
}

/* ---- 10. Review follow-ups: PolylineTo/PolyBezierTo DeleteDC race, SetPropW bad-ptr SEH, GDI+ GraphicsLock unwind ---- */
typedef struct {
    volatile LONG stop;
    volatile HDC target;
} dc_del_race_t;

static DWORD WINAPI dc_delete_racer(LPVOID arg)
{
    dc_del_race_t *r = (dc_del_race_t *)arg;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        HDC h = (HDC)InterlockedExchangePointer((PVOID *)&r->target, NULL);
        if (h) DeleteDC(h);
        else Sleep(0);
    }
    return 0;
}

typedef struct {
    void *gp;
    int (__stdcall *get_dpi_x)(void *, float *);
    int status;
    float dpi;
} gp_dpi_arg_t;

static DWORD WINAPI gp_dpi_worker(LPVOID arg)
{
    gp_dpi_arg_t *a = (gp_dpi_arg_t *)arg;
    a->status = a->get_dpi_x(a->gp, &a->dpi);
    return 0;
}

static DWORD WINAPI prop_after_seh_worker(LPVOID arg)
{
    HWND hw = (HWND)arg;
    CHECK(SetPropW(hw, L"AfterSehProp", (HANDLE)(uintptr_t)0xCAFEu), "SetPropW worker after bad-ptr SEH");
    CHECK(GetPropW(hw, L"AfterSehProp") == (HANDLE)(uintptr_t)0xCAFEu, "GetPropW worker after bad-ptr SEH");
    return 0;
}

static void test_review_followups(void)
{
    /* 1. PolylineTo / PolyBezierTo cur_x/cur_y semantics + concurrent DeleteDC race */
    {
        HDC mdc = CreateCompatibleDC(NULL);
        BITMAPINFO bi;
        memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = 64;
        bi.bmiHeader.biHeight = -64;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        void *bits = NULL;
        HBITMAP dib = CreateDIBSection(mdc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
        HGDIOBJ ob = SelectObject(mdc, dib);
        CHECK(MoveToEx(mdc, 2, 3, NULL), "MoveToEx init");
        POINT lp[3] = { { 10, 12 }, { 20, 24 }, { 33, 44 } };
        CHECK(PolylineTo(mdc, lp, 3), "PolylineTo");
        POINT cur = { 0, 0 };
        CHECK(GetCurrentPositionEx(mdc, &cur) && cur.x == 33 && cur.y == 44, "PolylineTo cur pos");
        POINT bp[3] = { { 35, 10 }, { 45, 50 }, { 55, 18 } };
        CHECK(PolyBezierTo(mdc, bp, 3), "PolyBezierTo");
        CHECK(GetCurrentPositionEx(mdc, &cur) && cur.x == 55 && cur.y == 18, "PolyBezierTo cur pos");
        SelectObject(mdc, ob);
        DeleteObject(dib);
        DeleteDC(mdc);

        /* Race DeleteDC against off-lock memory-DC PolylineTo / PolyBezierTo */
        dc_del_race_t r = { 0, NULL };
        HANDLE th = CreateThread(NULL, 0, dc_delete_racer, &r, 0, NULL);
        CHECK(th != NULL, "dc_delete_racer thread");
        POINT big_poly[64];
        for (int i = 0; i < 64; i++) { big_poly[i].x = (i * 7) & 63; big_poly[i].y = (i * 11) & 63; }
        POINT big_bez[30];
        for (int i = 0; i < 30; i++) { big_bez[i].x = (i * 5) & 63; big_bez[i].y = (i * 9) & 63; }
        for (int iter = 0; iter < 80; iter++) {
            HDC d = CreateCompatibleDC(NULL);
            HBITMAP b = CreateDIBSection(d, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
            SelectObject(d, b);
            InterlockedExchangePointer((PVOID *)&r.target, d);
            if (iter & 1) PolylineTo(d, big_poly, 64);
            else PolyBezierTo(d, big_bez, 30);
            HDC leftover = (HDC)InterlockedExchangePointer((PVOID *)&r.target, NULL);
            if (leftover) DeleteDC(leftover);
            DeleteObject(b);
        }
        InterlockedExchange(&r.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    PVOID veh = AddVectoredExceptionHandler(1, wave1404_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(na != NULL && ro != NULL, "VirtualAlloc na/ro");

    /* 2. Bad-pointer SetPropW / GetPropW / RemovePropW under VEH must not wedge prop_lock */
    {
        HWND hw = CreateWindowExW(0, L"STATIC", L"p_seh", WS_OVERLAPPEDWINDOW, 0, 0, 40, 40, NULL, NULL, NULL, NULL);
        CHECK(hw != NULL, "prop SEH window");
        int caught = 0;
        if (setjmp(g_seh_jb) == 0) {
            g_seh_arm = 1;
            SetPropW(hw, (LPCWSTR)na, (HANDLE)(uintptr_t)1);
            g_seh_arm = 0;
        } else {
            caught = 1;
        }
        CHECK(caught == 1, "SetPropW bad ptr raised AV cleanly");
        HANDLE th = CreateThread(NULL, 0, prop_after_seh_worker, hw, 0, NULL);
        CHECK(th != NULL && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "prop_lock usable cross-thread after SEH");
        if (th) CloseHandle(th);
        CHECK(RemovePropW(hw, L"AfterSehProp") == (HANDLE)(uintptr_t)0xCAFEu, "RemovePropW after SEH");
        DestroyWindow(hw);
    }

    /* 3. GDI+ GraphicsLock unwind on SEH fault must not wedge Graphics as ObjectBusy */
    {
        HMODULE gp = LoadLibraryW(L"gdiplus.dll");
        CHECK(gp != NULL, "LoadLibrary gdiplus for unwind");
        if (gp) {
            typedef int (__stdcall *fn_startup)(ULONG_PTR *, const void *, void *);
            typedef void (__stdcall *fn_shutdown)(ULONG_PTR);
            typedef int (__stdcall *fn_bmp)(int, int, int, int, void *, void **);
            typedef int (__stdcall *fn_img_gfx)(void *, void **);
            typedef int (__stdcall *fn_del_gfx)(void *);
            typedef int (__stdcall *fn_disp_img)(void *);
            typedef int (__stdcall *fn_get_dpix)(void *, float *);
            fn_startup pStartup = (fn_startup)GetProcAddress(gp, "GdiplusStartup");
            fn_shutdown pShutdown = (fn_shutdown)GetProcAddress(gp, "GdiplusShutdown");
            fn_bmp pBmp = (fn_bmp)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
            fn_img_gfx pImgGfx = (fn_img_gfx)GetProcAddress(gp, "GdipGetImageGraphicsContext");
            fn_del_gfx pDelGfx = (fn_del_gfx)GetProcAddress(gp, "GdipDeleteGraphics");
            fn_disp_img pDispImg = (fn_disp_img)GetProcAddress(gp, "GdipDisposeImage");
            fn_get_dpix pGetDpiX = (fn_get_dpix)GetProcAddress(gp, "GdipGetDpiX");
            struct { UINT32 ver; void *cb; BOOL no_bg; BOOL no_ext; } in = { 1, NULL, FALSE, FALSE };
            ULONG_PTR tok = 0;
            CHECK(pStartup && pStartup(&tok, &in, NULL) == 0, "GdiplusStartup unwind");
            void *bmp = NULL, *gfx = NULL;
            CHECK(pBmp(16, 16, 0, 0x26200A, NULL, &bmp) == 0 && pImgGfx(bmp, &gfx) == 0, "Gdip Graphics for unwind");
            int caught = 0;
            if (setjmp(g_seh_jb) == 0) {
                g_seh_arm = 1;
                pGetDpiX(gfx, (float *)ro);
                g_seh_arm = 0;
            } else {
                caught = 1;
            }
            CHECK(caught == 1, "GdipGetDpiX(RO) raised AV cleanly");
            gp_dpi_arg_t a = { gfx, pGetDpiX, -1, 0.0f };
            HANDLE th = CreateThread(NULL, 0, gp_dpi_worker, &a, 0, NULL);
            CHECK(th != NULL && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "GDI+ cross-thread worker finished");
            if (th) CloseHandle(th);
            CHECK(a.status == 0 && a.dpi > 0.0f, "GraphicsLock released on SEH unwind (not ObjectBusy)");
            pDelGfx(gfx);
            pDispImg(bmp);
            pShutdown(tok);
            FreeLibrary(gp);
        }
    }

    VirtualFree(na, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
    RemoveVectoredExceptionHandler(veh);
}

int main(void)
{
    test_gdi_win_dcs_and_getters();
    test_gdi_draw_concurrent();
    test_gdiplus_concurrent();
    test_msg_and_defwndproc();
    test_window_tree_and_thread_exit();
    test_edit_delta_undo_and_lines();
    test_listbox_and_listview();
    test_props_and_classlong();
    test_shell_and_slot_churn();
    test_review_followups();

    if (g_fail) {
        fprintf(stderr, "WAVE_1404_H4_UI_GDI_0XMM FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1404_H4_UI_GDI_0XMM OK\n");
    return 0;
}
