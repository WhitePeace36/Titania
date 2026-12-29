/*
 * Regression test for WW-1 [P3] (Win11 26100 sweep121 q1440.top.* / q1440.child.aware.*):
 *   - WS_EX_NOREDIRECTIONBITMAP windows (top-level, non-layered children of NRB parents,
 *     WS_EX_LAYERED|NRB with SLWA) have no GDI redirection bitmap: GDI draws into their DC
 *     are clipped out, GetPixel/SetPixel return CLR_INVALID (0xFFFFFFFF), BitBlt from their
 *     DC never returns painted GDI pixels, and PrintWindow(0 | PW_RENDERFULLCONTENT) fills
 *     the target DC with black.
 *   - UpdateLayeredWindow windows (with or without WS_EX_NOREDIRECTIONBITMAP) return
 *     CLR_INVALID from GetPixel(GetDC(h)), black for PrintWindow(0) or undrawn ULW, and
 *     the ULW bitmap for PrintWindow(PW_RENDERFULLCONTENT).
 *   - Non-layered NRB children of a plain parent ignore NRB; WS_EX_LAYERED+SLWA children
 *     (without NRB) of an NRB parent keep their own GDI bitmap.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef WS_EX_NOREDIRECTIONBITMAP
#define WS_EX_NOREDIRECTIONBITMAP 0x00200000u
#endif
#ifndef PW_CLIENTONLY
#define PW_CLIENTONLY 0x00000001u
#endif
#ifndef PW_RENDERFULLCONTENT
#define PW_RENDERFULLCONTENT 0x00000002u
#endif

#define EX_NRB   WS_EX_NOREDIRECTIONBITMAP
#define C_GREEN  RGB(0, 255, 0)
#define C_BLUE   RGB(0, 0, 255)
#define C_RED    RGB(255, 0, 0)
#define C_BLACK  RGB(0, 0, 0)
#define C_SENT   RGB(1, 2, 3)

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef BOOL (WINAPI *ulw_indirect_t)(HWND, const void *);
typedef struct {
    DWORD cbSize;
    HDC hdcDst;
    const POINT *pptDst;
    const SIZE *psize;
    HDC hdcSrc;
    const POINT *pptSrc;
    COLORREF crKey;
    const BLENDFUNCTION *pblend;
    DWORD dwFlags;
    const RECT *prcDirty;
} ULW_INFO;

static HWND g_xhost_child;

static LRESULT CALLBACK quiet_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ERASEBKGND) return 1;
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        BeginPaint(h, &ps);
        EndPaint(h, &ps);
        return 0;
    }
    if (m == WM_APP) { g_xhost_child = (HWND)wp; return 0; }
    if (m == WM_APP + 1) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, m, wp, lp);
}

static void paint_wnd(HWND h, COLORREF c)
{
    HDC dc = GetDC(h);
    RECT r;
    HBRUSH br = CreateSolidBrush(c);
    GetClientRect(h, &r);
    FillRect(dc, &r, br);
    DeleteObject(br);
    ReleaseDC(h, dc);
    GdiFlush();
}

static HDC make_dib(int w, int h, COLORREF fill, HBITMAP *out_bm, DWORD **out_px)
{
    BITMAPINFO bi;
    HDC dc = CreateCompatibleDC(NULL);
    DWORD px = 0xFF000000u | ((DWORD)GetRValue(fill) << 16) | ((DWORD)GetGValue(fill) << 8) | (DWORD)GetBValue(fill);
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    *out_bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)out_px, NULL, 0);
    SelectObject(dc, *out_bm);
    for (int i = 0; *out_px && i < w * h; i++) (*out_px)[i] = px;
    return dc;
}

static COLORREF dib_px(const DWORD *px, int stride, int x, int y)
{
    DWORD v = px[y * stride + x];
    return RGB((v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF);
}

static COLORREF print_sample(HWND h, UINT flags, int sx, int sy, BOOL *ok_out)
{
    HBITMAP bm = NULL;
    DWORD *px = NULL;
    HDC dc = make_dib(160, 140, C_SENT, &bm, &px);
    BOOL ok = PrintWindow(h, dc, flags);
    GdiFlush();
    COLORREF c = px ? dib_px(px, 160, sx, sy) : CLR_INVALID;
    if (ok_out) *ok_out = ok;
    DeleteDC(dc);
    DeleteObject(bm);
    return c;
}

static COLORREF bitblt_sample(HWND h, int sx, int sy, BOOL *ok_out)
{
    HBITMAP bm = NULL;
    DWORD *px = NULL;
    HDC dst = make_dib(160, 140, C_SENT, &bm, &px);
    HDC src = GetDC(h);
    BOOL ok = BitBlt(dst, 0, 0, 120, 100, src, 0, 0, SRCCOPY);
    GdiFlush();
    COLORREF c = px ? dib_px(px, 160, sx, sy) : CLR_INVALID;
    if (ok_out) *ok_out = ok;
    ReleaseDC(h, src);
    DeleteDC(dst);
    DeleteObject(bm);
    return c;
}

static COLORREF dc_pixel(HWND h, int x, int y)
{
    HDC dc = GetDC(h);
    COLORREF c = GetPixel(dc, x, y);
    ReleaseDC(h, dc);
    return c;
}

static BOOL do_ulw(HWND h, COLORREF c, int w, int hh, int dirty)
{
    HBITMAP bm = NULL;
    DWORD *px = NULL;
    HDC src = make_dib(160, 140, c, &bm, &px);
    SIZE sz = { w, hh };
    POINT p0 = { 0, 0 };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    BOOL r;
    if (dirty > 0) {
        RECT d = { 0, 0, dirty, dirty };
        ULW_INFO info = { sizeof info, NULL, NULL, w ? &sz : NULL, src, &p0, 0, &bf, ULW_ALPHA, &d };
        ulw_indirect_t fn = (ulw_indirect_t)(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "UpdateLayeredWindowIndirect");
        r = fn && fn(h, &info);
    } else {
        r = UpdateLayeredWindow(h, NULL, NULL, w ? &sz : NULL, src, &p0, 0, &bf, ULW_ALPHA);
    }
    DeleteDC(src);
    DeleteObject(bm);
    return r;
}

static HWND make_top(DWORD ex)
{
    HWND h = CreateWindowExW(ex, L"WW1Test1440", L"top", WS_POPUP, 40, 40, 120, 100, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "CreateWindowExW top ex=%#lx", (unsigned long)ex);
    ShowWindow(h, SW_SHOWNA);
    return h;
}

static int run_xchild(HWND parent, int expect_black)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = quiet_proc;
    wc.lpszClassName = L"WW1Test1440";
    if (!RegisterClassW(&wc)) return 2;
    HWND c = CreateWindowExW(EX_NRB, L"WW1Test1440", L"xc", WS_CHILD | WS_VISIBLE, 10, 10, 80, 60, parent, NULL, NULL, NULL);
    if (!c) return 3;
    paint_wnd(c, C_GREEN);
    BOOL ok0 = FALSE, ok2 = FALSE;
    COLORREF p0 = print_sample(c, 0, 30, 25, &ok0);
    COLORREF p2 = print_sample(c, PW_RENDERFULLCONTENT, 30, 25, &ok2);
    DestroyWindow(c);
    if (expect_black) {
        if (!ok0 || p0 != C_BLACK || !ok2 || p2 != C_BLACK) {
            printf("FAIL xchild(nrb parent): p0=%d/%#lx p2=%d/%#lx want black\n", ok0, (unsigned long)p0, ok2, (unsigned long)p2);
            return 4;
        }
    } else {
        if (!ok2 || p2 != C_GREEN) {
            printf("FAIL xchild(plain parent): p2=%d/%#lx want green\n", ok2, (unsigned long)p2);
            return 5;
        }
    }
    return 0;
}

static void test_xproc_child(HWND parent, int expect_black, const char *label)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 96];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" --xchild %llu %d", exe, (unsigned long long)(uintptr_t)parent, expect_black);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "%s CreateProcess", label);
    if (!pi.hProcess) return;
    DWORD start = GetTickCount();
    while (WaitForSingleObject(pi.hProcess, 0) != WAIT_OBJECT_0) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        if (GetTickCount() - start > 10000) break;
        MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, 20, QS_ALLINPUT);
    }
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "%s child exit=%lu", label, (unsigned long)ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static int run_xhost(HWND parent)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = quiet_proc;
    wc.lpszClassName = L"WW1Test1440";
    if (!RegisterClassW(&wc)) return 2;
    HWND c = CreateWindowExW(0, L"WW1Test1440", L"xh", WS_CHILD | WS_VISIBLE, 5, 5, 90, 70, parent, NULL, NULL, NULL);
    if (!c) return 3;
    PostMessageW(parent, WM_APP, (WPARAM)c, 0);
    DWORD start = GetTickCount();
    MSG m;
    while (GetTickCount() - start < 10000) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            if (m.message == WM_QUIT) { DestroyWindow(c); return 0; }
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        MsgWaitForMultipleObjects(0, NULL, FALSE, 20, QS_ALLINPUT);
    }
    DestroyWindow(c);
    return 6;
}

static void test_xproc_aba(HWND top, int expect_black, const char *label)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 96];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" --xhost %llu", exe, (unsigned long long)(uintptr_t)top);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    g_xhost_child = NULL;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "%s CreateProcess", label);
    if (!pi.hProcess) return;
    DWORD start = GetTickCount();
    while (!g_xhost_child && WaitForSingleObject(pi.hProcess, 0) != WAIT_OBJECT_0 && GetTickCount() - start < 10000) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, 20, QS_ALLINPUT);
    }
    HWND mid = g_xhost_child;
    CHECK(mid != NULL, "%s mid child created", label);
    if (mid) {
        HWND grand = CreateWindowExW(0, L"WW1Test1440", L"grand", WS_CHILD | WS_VISIBLE, 5, 5, 60, 50, mid, NULL, NULL, NULL);
        CHECK(grand != NULL, "%s grandchild created", label);
        if (grand) {
            paint_wnd(grand, C_GREEN);
            BOOL ok0 = FALSE, ok2 = FALSE;
            COLORREF p0 = print_sample(grand, 0, 20, 20, &ok0);
            COLORREF p2 = print_sample(grand, PW_RENDERFULLCONTENT, 20, 20, &ok2);
            if (expect_black) {
                CHECK(ok0 && p0 == C_BLACK, "%s PrintWindow(0) ok=%d c=%#lx want black", label, ok0, (unsigned long)p0);
                CHECK(ok2 && p2 == C_BLACK, "%s PrintWindow(2) ok=%d c=%#lx want black", label, ok2, (unsigned long)p2);
            } else {
                CHECK(ok2 && p2 == C_GREEN, "%s PrintWindow(2) ok=%d c=%#lx want green", label, ok2, (unsigned long)p2);
            }
            DestroyWindow(grand);
        }
        PostMessageW(mid, WM_APP + 1, 0, 0);
    }
    WaitForSingleObject(pi.hProcess, 10000);
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "%s xhost exit=%lu", label, (unsigned long)ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "--xchild") == 0)
        return run_xchild((HWND)(uintptr_t)strtoull(argv[2], NULL, 10), atoi(argv[3]));
    if (argc == 3 && strcmp(argv[1], "--xhost") == 0)
        return run_xhost((HWND)(uintptr_t)strtoull(argv[2], NULL, 10));

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = quiet_proc;
    wc.lpszClassName = L"WW1Test1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    /* 1. Control: plain top-level window */
    {
        HWND h = make_top(0);
        paint_wnd(h, C_GREEN);
        CHECK(dc_pixel(h, 60, 50) == C_GREEN, "plain GetPixel=%#lx", (unsigned long)dc_pixel(h, 60, 50));
        BOOL ok = FALSE;
        COLORREF p0 = print_sample(h, 0, 60, 50, &ok);
        CHECK(ok && p0 == C_GREEN, "plain PrintWindow(0) ok=%d c=%#lx", ok, (unsigned long)p0);
        COLORREF p2 = print_sample(h, PW_RENDERFULLCONTENT, 60, 50, &ok);
        CHECK(ok && p2 == C_GREEN, "plain PrintWindow(2) ok=%d c=%#lx", ok, (unsigned long)p2);
        COLORREF pc = print_sample(h, PW_CLIENTONLY, 60, 50, &ok);
        CHECK(ok && pc == C_GREEN, "plain PrintWindow(CLIENTONLY) ok=%d c=%#lx", ok, (unsigned long)pc);
        COLORREF bb = bitblt_sample(h, 60, 50, &ok);
        CHECK(ok && bb == C_GREEN, "plain BitBlt ok=%d c=%#lx", ok, (unsigned long)bb);
        DestroyWindow(h);
    }

    /* 2. Top-level WS_EX_NOREDIRECTIONBITMAP: DC draws nowhere, GetPixel=CLR_INVALID, PrintWindow=black */
    {
        HWND h = make_top(EX_NRB);
        paint_wnd(h, C_GREEN);
        HDC dc = GetDC(h);
        COLORREF sp = SetPixel(dc, 60, 50, C_BLUE);
        COLORREF gp = GetPixel(dc, 60, 50);
        ReleaseDC(h, dc);
        CHECK(sp == CLR_INVALID, "nrb SetPixel=%#lx want CLR_INVALID", (unsigned long)sp);
        CHECK(gp == CLR_INVALID, "nrb GetPixel=%#lx want CLR_INVALID", (unsigned long)gp);
        HDC wdc = GetWindowDC(h);
        COLORREF wgp = GetPixel(wdc, 60, 50);
        ReleaseDC(h, wdc);
        CHECK(wgp == CLR_INVALID, "nrb GetWindowDC GetPixel=%#lx want CLR_INVALID", (unsigned long)wgp);

        BOOL ok = FALSE;
        COLORREF p0 = print_sample(h, 0, 60, 50, &ok);
        CHECK(ok && p0 == C_BLACK, "nrb PrintWindow(0) ok=%d c=%#lx want black", ok, (unsigned long)p0);
        COLORREF p2 = print_sample(h, PW_RENDERFULLCONTENT, 60, 50, &ok);
        CHECK(ok && p2 == C_BLACK, "nrb PrintWindow(2) ok=%d c=%#lx want black", ok, (unsigned long)p2);
        COLORREF pc = print_sample(h, PW_CLIENTONLY, 60, 50, &ok);
        CHECK(ok && pc == C_BLACK, "nrb PrintWindow(CLIENTONLY) ok=%d c=%#lx want black", ok, (unsigned long)pc);
        COLORREF p3 = print_sample(h, PW_CLIENTONLY | PW_RENDERFULLCONTENT, 60, 50, &ok);
        CHECK(ok && p3 == C_BLACK, "nrb PrintWindow(3) ok=%d c=%#lx want black", ok, (unsigned long)p3);
        COLORREF bb = bitblt_sample(h, 60, 50, &ok);
        CHECK(ok && bb != C_GREEN && bb != C_BLUE, "nrb BitBlt must not read painted GDI color (ok=%d c=%#lx)", ok, (unsigned long)bb);

        /* Adding WS_EX_LAYERED later on an NRB window must keep it unredirected */
        SetWindowLongPtrW(h, GWL_EXSTYLE, GetWindowLongPtrW(h, GWL_EXSTYLE) | WS_EX_LAYERED);
        paint_wnd(h, C_RED);
        CHECK(dc_pixel(h, 60, 50) == CLR_INVALID, "nrb+late_layered GetPixel=%#lx", (unsigned long)dc_pixel(h, 60, 50));
        p0 = print_sample(h, 0, 60, 50, &ok);
        CHECK(ok && p0 == C_BLACK, "nrb+late_layered PrintWindow(0) ok=%d c=%#lx", ok, (unsigned long)p0);
        p2 = print_sample(h, PW_RENDERFULLCONTENT, 60, 50, &ok);
        CHECK(ok && p2 == C_BLACK, "nrb+late_layered PrintWindow(2) ok=%d c=%#lx", ok, (unsigned long)p2);
        DestroyWindow(h);
    }

    /* 3. Top-level WS_EX_LAYERED without attributes, then SLWA */
    {
        HWND h = make_top(WS_EX_LAYERED);
        paint_wnd(h, C_GREEN);
        CHECK(dc_pixel(h, 60, 50) == CLR_INVALID, "layered.no_attrs GetPixel=%#lx", (unsigned long)dc_pixel(h, 60, 50));
        BOOL ok = FALSE;
        CHECK(print_sample(h, 0, 60, 50, &ok) == C_BLACK && ok, "layered.no_attrs PrintWindow(0)");
        CHECK(print_sample(h, PW_RENDERFULLCONTENT, 60, 50, &ok) == C_BLACK && ok, "layered.no_attrs PrintWindow(2)");

        CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA), "SLWA");
        paint_wnd(h, C_BLUE);
        CHECK(dc_pixel(h, 60, 50) == C_BLUE, "layered.slwa GetPixel=%#lx", (unsigned long)dc_pixel(h, 60, 50));
        CHECK(print_sample(h, 0, 60, 50, &ok) == C_BLUE && ok, "layered.slwa PrintWindow(0)");
        CHECK(print_sample(h, PW_RENDERFULLCONTENT, 60, 50, &ok) == C_BLUE && ok, "layered.slwa PrintWindow(2)");
        DestroyWindow(h);
    }

    /* 4. Top-level WS_EX_LAYERED | WS_EX_NOREDIRECTIONBITMAP + SLWA */
    {
        HWND h = make_top(WS_EX_LAYERED | EX_NRB);
        CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA), "SLWA on layered|nrb");
        paint_wnd(h, C_GREEN);
        CHECK(dc_pixel(h, 60, 50) == CLR_INVALID, "layered|nrb SLWA GetPixel=%#lx", (unsigned long)dc_pixel(h, 60, 50));
        BOOL ok = FALSE;
        CHECK(print_sample(h, 0, 60, 50, &ok) == C_BLACK && ok, "layered|nrb SLWA PrintWindow(0)");
        CHECK(print_sample(h, PW_RENDERFULLCONTENT, 60, 50, &ok) == C_BLACK && ok, "layered|nrb SLWA PrintWindow(2)");
        DestroyWindow(h);
    }

    /* 5. Top-level UpdateLayeredWindow (with and without EX_NRB): print0=black, print2=ULW, dc=CLR_INVALID */
    for (int mode = 0; mode < 2; mode++) {
        HWND h = make_top(WS_EX_LAYERED | (mode ? EX_NRB : 0));
        BOOL ok = FALSE;
        /* Undrawn ULW (first_no_size): both PrintWindow(0) and PrintWindow(2) -> black */
        CHECK(do_ulw(h, C_GREEN, 0, 0, 0), "ulw[%d] first_no_size", mode);
        CHECK(dc_pixel(h, 60, 50) == CLR_INVALID, "ulw[%d] no_size GetPixel", mode);
        CHECK(print_sample(h, 0, 60, 50, &ok) == C_BLACK && ok, "ulw[%d] no_size PrintWindow(0)", mode);
        CHECK(print_sample(h, PW_RENDERFULLCONTENT, 60, 50, &ok) == C_BLACK && ok, "ulw[%d] no_size PrintWindow(2)", mode);

        /* Drawn ULW: print0=black, print2=C_GREEN, GDI paint ignored, GetPixel=CLR_INVALID */
        CHECK(do_ulw(h, C_GREEN, 120, 100, 0), "ulw[%d] full", mode);
        paint_wnd(h, C_BLUE);
        CHECK(dc_pixel(h, 60, 50) == CLR_INVALID, "ulw[%d] drawn GetPixel", mode);
        COLORREF p0 = print_sample(h, 0, 60, 50, &ok);
        CHECK(ok && p0 == C_BLACK, "ulw[%d] PrintWindow(0) ok=%d c=%#lx want black", mode, ok, (unsigned long)p0);
        COLORREF p2 = print_sample(h, PW_RENDERFULLCONTENT, 60, 50, &ok);
        CHECK(ok && p2 == C_GREEN, "ulw[%d] PrintWindow(2) ok=%d c=%#lx want green", mode, ok, (unsigned long)p2);
        COLORREF p3 = print_sample(h, PW_CLIENTONLY | PW_RENDERFULLCONTENT, 60, 50, &ok);
        CHECK(ok && p3 == C_GREEN, "ulw[%d] PrintWindow(3) ok=%d c=%#lx want green", mode, ok, (unsigned long)p3);
        DestroyWindow(h);
    }

    /* 5b. ULW first partial dirty & smaller size */
    {
        HWND h = make_top(WS_EX_LAYERED | EX_NRB);
        BOOL ok = FALSE;
        CHECK(do_ulw(h, C_GREEN, 120, 100, 40), "ulw partial dirty");
        CHECK(print_sample(h, 0, 10, 10, &ok) == C_BLACK && ok, "ulw partial PrintWindow(0) inside");
        CHECK(print_sample(h, PW_RENDERFULLCONTENT, 10, 10, &ok) == C_GREEN && ok, "ulw partial PrintWindow(2) inside");
        CHECK(print_sample(h, PW_RENDERFULLCONTENT, 60, 50, &ok) == C_BLACK && ok, "ulw partial PrintWindow(2) outside");
        DestroyWindow(h);

        h = make_top(WS_EX_LAYERED);
        CHECK(do_ulw(h, C_GREEN, 40, 40, 0), "ulw smaller 40x40");
        CHECK(print_sample(h, PW_RENDERFULLCONTENT, 10, 10, &ok) == C_GREEN && ok, "ulw smaller inside");
        CHECK(print_sample(h, PW_RENDERFULLCONTENT, 60, 50, &ok) == C_SENT && ok, "ulw smaller outside untouched");
        DestroyWindow(h);
    }

    /* 6. Child windows: plain parent vs NRB parent */
    {
        HWND p_plain = make_top(0);
        HWND c_nrb = CreateWindowExW(EX_NRB, L"WW1Test1440", L"cnrb", WS_CHILD | WS_VISIBLE, 10, 10, 80, 70, p_plain, NULL, NULL, NULL);
        CHECK(c_nrb != NULL, "child nrb in plain parent");
        paint_wnd(c_nrb, C_GREEN);
        CHECK(dc_pixel(c_nrb, 30, 30) == C_GREEN, "plain parent + nrb child GetPixel=%#lx", (unsigned long)dc_pixel(c_nrb, 30, 30));
        BOOL ok = FALSE;
        CHECK(print_sample(c_nrb, PW_RENDERFULLCONTENT, 30, 30, &ok) == C_GREEN && ok, "plain parent + nrb child PrintWindow(2)");
        DestroyWindow(p_plain);

        HWND p_nrb = make_top(EX_NRB);
        HWND c_plain = CreateWindowExW(0, L"WW1Test1440", L"cplain", WS_CHILD | WS_VISIBLE, 5, 5, 50, 40, p_nrb, NULL, NULL, NULL);
        HWND c_cnrb = CreateWindowExW(EX_NRB, L"WW1Test1440", L"ccnrb", WS_CHILD | WS_VISIBLE, 60, 5, 50, 40, p_nrb, NULL, NULL, NULL);
        HWND c_lslwa = CreateWindowExW(WS_EX_LAYERED, L"WW1Test1440", L"clslwa", WS_CHILD | WS_VISIBLE, 5, 50, 50, 40, p_nrb, NULL, NULL, NULL);
        HWND c_lnrb = CreateWindowExW(WS_EX_LAYERED | EX_NRB, L"WW1Test1440", L"clnrb", WS_CHILD | WS_VISIBLE, 60, 50, 50, 40, p_nrb, NULL, NULL, NULL);
        CHECK(c_plain && c_cnrb && c_lslwa && c_lnrb, "children of nrb parent");

        paint_wnd(c_plain, C_GREEN);
        CHECK(dc_pixel(c_plain, 20, 20) == CLR_INVALID, "nrb parent + plain child GetPixel");
        CHECK(print_sample(c_plain, 0, 20, 20, &ok) == C_BLACK && ok, "nrb parent + plain child PrintWindow(0)");
        CHECK(print_sample(c_plain, PW_RENDERFULLCONTENT, 20, 20, &ok) == C_BLACK && ok, "nrb parent + plain child PrintWindow(2)");

        paint_wnd(c_cnrb, C_GREEN);
        CHECK(dc_pixel(c_cnrb, 20, 20) == CLR_INVALID, "nrb parent + nrb child GetPixel");
        CHECK(print_sample(c_cnrb, PW_RENDERFULLCONTENT, 20, 20, &ok) == C_BLACK && ok, "nrb parent + nrb child PrintWindow(2)");

        CHECK(SetLayeredWindowAttributes(c_lslwa, 0, 255, LWA_ALPHA), "SLWA layered child");
        paint_wnd(c_lslwa, C_GREEN);
        CHECK(dc_pixel(c_lslwa, 20, 20) == C_GREEN, "nrb parent + layered SLWA child GetPixel");
        CHECK(print_sample(c_lslwa, 0, 20, 20, &ok) == C_GREEN && ok, "nrb parent + layered SLWA child PrintWindow(0)");
        CHECK(print_sample(c_lslwa, PW_RENDERFULLCONTENT, 20, 20, &ok) == C_GREEN && ok, "nrb parent + layered SLWA child PrintWindow(2)");

        CHECK(SetLayeredWindowAttributes(c_lnrb, 0, 255, LWA_ALPHA), "SLWA layered|nrb child");
        paint_wnd(c_lnrb, C_GREEN);
        CHECK(dc_pixel(c_lnrb, 20, 20) == CLR_INVALID, "nrb parent + layered|nrb SLWA child GetPixel");
        CHECK(print_sample(c_lnrb, 0, 20, 20, &ok) == C_BLACK && ok, "nrb parent + layered|nrb SLWA child PrintWindow(0)");
        CHECK(print_sample(c_lnrb, PW_RENDERFULLCONTENT, 20, 20, &ok) == C_BLACK && ok, "nrb parent + layered|nrb SLWA child PrintWindow(2)");

        /* Layered|NRB child with ULW inside NRB parent */
        HWND c_ulw = CreateWindowExW(WS_EX_LAYERED | EX_NRB, L"WW1Test1440", L"culw", WS_CHILD | WS_VISIBLE, 5, 5, 50, 40, p_nrb, NULL, NULL, NULL);
        CHECK(c_ulw && do_ulw(c_ulw, C_RED, 50, 40, 0), "nrb parent + layered|nrb ULW child");
        CHECK(dc_pixel(c_ulw, 20, 20) == CLR_INVALID, "nrb parent + ULW child GetPixel");
        CHECK(print_sample(c_ulw, 0, 20, 20, &ok) == C_BLACK && ok, "nrb parent + ULW child PrintWindow(0)");
        CHECK(print_sample(c_ulw, PW_RENDERFULLCONTENT, 20, 20, &ok) == C_RED && ok, "nrb parent + ULW child PrintWindow(2)");
        DestroyWindow(p_nrb);
    }

    /* 7. Cross-process child windows (foreign_parent_nrb):
     *    plain parent -> green; NRB parent, foreign WS_CHILD|WS_POPUP NRB top-level,
     *    and A->B->A grandchild under local NRB top-level -> black */
    {
        HWND p_plain = make_top(0);
        test_xproc_child(p_plain, 0, "xproc plain parent + nrb child");
        test_xproc_aba(p_plain, 0, "xproc A->B->A plain top");
        DestroyWindow(p_plain);

        HWND p_nrb = make_top(EX_NRB);
        test_xproc_child(p_nrb, 1, "xproc nrb parent + nrb child");
        test_xproc_aba(p_nrb, 1, "xproc A->B->A nrb top");
        DestroyWindow(p_nrb);

        HWND p_cp_nrb = CreateWindowExW(EX_NRB, L"WW1Test1440", L"cp_nrb", WS_CHILD | WS_POPUP, 40, 40, 120, 100, NULL, NULL, NULL, NULL);
        CHECK(p_cp_nrb != NULL, "WS_CHILD|WS_POPUP|NRB top-level");
        if (p_cp_nrb) {
            ShowWindow(p_cp_nrb, SW_SHOWNA);
            test_xproc_child(p_cp_nrb, 1, "xproc WS_CHILD|WS_POPUP nrb top + child");
            DestroyWindow(p_cp_nrb);
        }
    }

    if (g_fails) {
        printf("TEST_P3_WW1_GDI_PAINT_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_P3_WW1_GDI_PAINT_1440 OK\n");
    return 0;
}
