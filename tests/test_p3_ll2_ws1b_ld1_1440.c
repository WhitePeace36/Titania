/* test_p3_ll2_ws1b_ld1_1440.c: Regression test for WS-1b (ShowWindow/redraw_rgn/upd_add/redraw_locked/g_startup_flags)
 * and verified LD-1 DefWindowProc/DefDlgProc <-> ntdll identity parity. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf(" (err=%lu)\n", GetLastError()); fflush(stdout); fails++; } } while (0)

typedef struct {
    int paint_cnt;
    int erase_cnt;
} WinCounts;

static LRESULT CALLBACK track_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    WinCounts *wc = (WinCounts *)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (m == WM_ERASEBKGND) {
        if (wc) wc->erase_cnt++;
        return 1;
    }
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        BeginPaint(h, &ps);
        if (wc) wc->paint_cnt++;
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
}

static void test_leaf_show_and_redraw(void)
{
    WinCounts cnt = { 0, 0 };
    HWND h = CreateWindowExW(0, L"Ws1bTrack", L"leaf", WS_OVERLAPPEDWINDOW,
                             20, 20, 220, 160, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h != NULL, "leaf CreateWindowExW");
    if (!h) return;
    SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)&cnt);

    RECT ur = { 0 };
    CHECK(!GetUpdateRect(h, &ur, FALSE), "hidden window has no update rect");

    /* First ShowWindow on leaf window: upd_add fresh !r path + redraw_rgn leaf path */
    CHECK(ShowWindow(h, SW_SHOW) == FALSE, "first ShowWindow returns FALSE (was hidden)");
    CHECK(IsWindowVisible(h), "leaf visible after ShowWindow");
    RECT cr = { 0 };
    GetClientRect(h, &cr);
    CHECK(GetUpdateRect(h, &ur, FALSE) && EqualRect(&ur, &cr),
          "leaf first ShowWindow update rect matches client (%ld,%ld-%ld,%ld vs %ld,%ld-%ld,%ld)",
          ur.left, ur.top, ur.right, ur.bottom, cr.left, cr.top, cr.right, cr.bottom);

    cnt.paint_cnt = cnt.erase_cnt = 0;
    CHECK(UpdateWindow(h), "UpdateWindow leaf");
    CHECK(cnt.paint_cnt == 1, "leaf paint_cnt=%d (want 1)", cnt.paint_cnt);
    CHECK(!GetUpdateRect(h, &ur, FALSE), "leaf update rect empty after UpdateWindow");

    /* Full invalidate on already-allocated empty w->update (upd_add empty-reset path) */
    cnt.paint_cnt = cnt.erase_cnt = 0;
    CHECK(InvalidateRect(h, NULL, TRUE), "InvalidateRect(NULL, TRUE) on empty update");
    CHECK(GetUpdateRect(h, &ur, FALSE) && EqualRect(&ur, &cr), "full invalidate rect matches client");
    CHECK(UpdateWindow(h), "UpdateWindow after full invalidate");
    CHECK(cnt.paint_cnt == 1 && cnt.erase_cnt == 1, "full invalidate paint=%d erase=%d", cnt.paint_cnt, cnt.erase_cnt);

    /* Partial invalidate (r != NULL) followed by full invalidate on non-empty w->update, then ValidateRect */
    RECT sub = { 4, 6, 40, 30 };
    CHECK(InvalidateRect(h, &sub, TRUE), "partial InvalidateRect");
    CHECK(GetUpdateRect(h, &ur, FALSE) && EqualRect(&ur, &sub), "partial update rect matches sub");
    CHECK(InvalidateRect(h, NULL, TRUE), "full InvalidateRect on non-empty update");
    CHECK(GetUpdateRect(h, &ur, FALSE) && EqualRect(&ur, &cr), "union update rect matches client");
    CHECK(ValidateRect(h, NULL), "ValidateRect(NULL)");
    CHECK(!GetUpdateRect(h, &ur, FALSE), "update rect empty after ValidateRect");

    /* Zero-sized popup (has_vis == false in upd_add !r path, w->update stays NULL) */
    HWND h0 = CreateWindowExW(0, L"Ws1bTrack", L"zero", WS_POPUP, 0, 0, 0, 0, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h0 != NULL, "0x0 popup created");
    if (h0) {
        ShowWindow(h0, SW_SHOW);
        CHECK(IsWindowVisible(h0), "0x0 popup visible");
        CHECK(InvalidateRect(h0, NULL, TRUE), "InvalidateRect on 0x0 popup");
        CHECK(!GetUpdateRect(h0, &ur, FALSE), "0x0 popup has empty update rect");
        DestroyWindow(h0);
    }

    /* Repeated hide/show cycles exercise read-before-RMW g_startup_flags path */
    for (int i = 0; i < 4; i++) {
        CHECK(ShowWindow(h, SW_HIDE) != FALSE, "SW_HIDE iter %d", i);
        CHECK(!IsWindowVisible(h), "hidden iter %d", i);
        CHECK(ShowWindow(h, SW_SHOWDEFAULT) == FALSE, "SW_SHOWDEFAULT iter %d", i);
        CHECK(IsWindowVisible(h) && !IsIconic(h), "shown normal iter %d", i);
    }

    DestroyWindow(h);
    pump();
}

static void test_children_and_clipchildren(void)
{
    /* 1. Parent without WS_CLIPCHILDREN + two children */
    WinCounts pc = { 0, 0 }, c1c = { 0, 0 }, c2c = { 0, 0 };
    HWND par = CreateWindowExW(0, L"Ws1bTrack", L"par", WS_OVERLAPPEDWINDOW,
                               30, 30, 260, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(par != NULL, "parent created");
    if (!par) return;
    SetWindowLongPtrW(par, GWLP_USERDATA, (LONG_PTR)&pc);

    HWND ch1 = CreateWindowExW(0, L"Ws1bTrack", L"c1", WS_CHILD | WS_VISIBLE,
                               0, 0, 50, 50, par, (HMENU)(UINT_PTR)1, GetModuleHandleW(NULL), NULL);
    HWND ch2 = CreateWindowExW(0, L"Ws1bTrack", L"c2", WS_CHILD | WS_VISIBLE,
                               100, 0, 50, 50, par, (HMENU)(UINT_PTR)2, GetModuleHandleW(NULL), NULL);
    CHECK(ch1 && ch2, "children created");
    SetWindowLongPtrW(ch1, GWLP_USERDATA, (LONG_PTR)&c1c);
    SetWindowLongPtrW(ch2, GWLP_USERDATA, (LONG_PTR)&c2c);

    ShowWindow(par, SW_SHOW);
    RECT ur = { 0 };
    CHECK(GetUpdateRect(par, &ur, FALSE), "parent dirty after ShowWindow");
    CHECK(GetUpdateRect(ch1, &ur, FALSE), "ch1 dirty after parent ShowWindow");
    CHECK(GetUpdateRect(ch2, &ur, FALSE), "ch2 dirty after parent ShowWindow");
    UpdateWindow(par); UpdateWindow(ch1); UpdateWindow(ch2);
    CHECK(!GetUpdateRect(par, &ur, FALSE) && !GetUpdateRect(ch1, &ur, FALSE) && !GetUpdateRect(ch2, &ur, FALSE),
          "all clean after UpdateWindow");

    /* Partial RedrawWindow (rgn != NULL with children) hits ch1 only */
    RECT sub = { 5, 5, 30, 30 };
    CHECK(RedrawWindow(par, &sub, NULL, RDW_INVALIDATE | RDW_ALLCHILDREN), "partial RedrawWindow");
    CHECK(GetUpdateRect(ch1, &ur, FALSE), "ch1 dirty on overlapping partial redraw");
    CHECK(!GetUpdateRect(ch2, &ur, FALSE), "ch2 clean on non-overlapping partial redraw");
    DestroyWindow(par);

    /* 2. Parent WITH WS_CLIPCHILDREN fully covered by visible child -> parent erase clipped out */
    WinCounts cc = { 0, 0 };
    HWND clip_p = CreateWindowExW(0, L"Ws1bTrack", L"clip", WS_POPUP | WS_CLIPCHILDREN,
                                  10, 10, 120, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(clip_p != NULL, "clip_p created");
    if (clip_p) {
        SetWindowLongPtrW(clip_p, GWLP_USERDATA, (LONG_PTR)&cc);
        HWND cov = CreateWindowExW(0, L"Ws1bTrack", L"cov", WS_CHILD | WS_VISIBLE,
                                   0, 0, 120, 100, clip_p, (HMENU)(UINT_PTR)3, GetModuleHandleW(NULL), NULL);
        CHECK(cov != NULL, "covering child created");
        ShowWindow(clip_p, SW_SHOW);
        UpdateWindow(clip_p);
        cc.paint_cnt = cc.erase_cnt = 0;
        InvalidateRect(clip_p, NULL, TRUE);
        UpdateWindow(clip_p);
        CHECK(cc.paint_cnt == 1, "clip_p painted (%d)", cc.paint_cnt);
        CHECK(cc.erase_cnt == 0, "clip_p fully covered by child should not erase (got %d)", cc.erase_cnt);

        /* Shrink child so uncovered area remains -> erase_pending becomes true */
        MoveWindow(cov, 0, 0, 40, 40, FALSE);
        UpdateWindow(clip_p);
        cc.paint_cnt = cc.erase_cnt = 0;
        InvalidateRect(clip_p, NULL, TRUE);
        UpdateWindow(clip_p);
        CHECK(cc.paint_cnt == 1 && cc.erase_cnt == 1, "clip_p partially covered paint=%d erase=%d", cc.paint_cnt, cc.erase_cnt);
        DestroyWindow(clip_p);
    }
    pump();
}

static DWORD WINAPI cross_thread_inval(void *arg)
{
    HWND h = (HWND)arg;
    Sleep(30);
    InvalidateRect(h, NULL, TRUE);
    return 0;
}

static void test_cross_thread_wake(void)
{
    WinCounts wc = { 0, 0 };
    HWND h = CreateWindowExW(0, L"Ws1bTrack", L"xthr", WS_OVERLAPPEDWINDOW,
                             40, 40, 160, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h != NULL, "xthr window");
    if (!h) return;
    SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)&wc);
    ShowWindow(h, SW_SHOW);
    UpdateWindow(h);
    pump();
    wc.paint_cnt = 0;

    HANDLE th = CreateThread(NULL, 0, cross_thread_inval, h, 0, NULL);
    CHECK(th != NULL, "CreateThread");
    if (th) {
        DWORD t0 = GetTickCount();
        DWORD r = MsgWaitForMultipleObjects(0, NULL, FALSE, 2000, QS_PAINT);
        DWORD dt = GetTickCount() - t0;
        CHECK(r == WAIT_OBJECT_0, "cross-thread InvalidateRect woke MsgWaitForMultipleObjects (r=%lu dt=%lu ms)", r, dt);
        CHECK(dt < 1500, "cross-thread wake was timely (%lu ms)", dt);
        pump();
        CHECK(wc.paint_cnt >= 1, "cross-thread paint delivered (cnt=%d)", wc.paint_cnt);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
    }
    DestroyWindow(h);
    pump();
}

static int child_startup_show_main(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Ws1bChild";
    if (!RegisterClassW(&wc)) return 10;

    HWND h1 = CreateWindowExW(0, L"Ws1bChild", L"c1", WS_OVERLAPPEDWINDOW,
                              10, 10, 180, 120, NULL, NULL, wc.hInstance, NULL);
    HWND h2 = CreateWindowExW(0, L"Ws1bChild", L"c2", WS_OVERLAPPEDWINDOW,
                              20, 20, 180, 120, NULL, NULL, wc.hInstance, NULL);
    if (!h1 || !h2) return 11;

    /* First top-level SW_SHOWDEFAULT consumes STARTF_USESHOWWINDOW (SW_SHOWMINIMIZED) */
    ShowWindow(h1, SW_SHOWDEFAULT);
    if (!IsIconic(h1)) return 12;

    /* Second top-level SW_SHOWDEFAULT sees STARTF_USESHOWWINDOW cleared -> SW_SHOWNORMAL */
    ShowWindow(h2, SW_SHOWDEFAULT);
    if (IsIconic(h2) || !IsWindowVisible(h2)) return 13;

    DestroyWindow(h2);
    DestroyWindow(h1);
    return 0;
}

static void test_startup_show_child(void)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    wsprintfW(cmd, L"\"%s\" child-startup", exe);

    STARTUPINFOW si = { 0 };
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWMINIMIZED;
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcessW child-startup");
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "child-startup exited");
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "child-startup exit code=%lu (want 0)", code);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
}

static void test_ld1_defwindowproc_identity(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(u32 && nt, "user32 & ntdll loaded");
    if (!u32 || !nt) return;
    static const char *const pairs[][2] = {
        { "DefWindowProcA", "NtdllDefWindowProc_A" },
        { "DefWindowProcW", "NtdllDefWindowProc_W" },
        { "DefDlgProcA",    "NtdllDialogWndProc_A" },
        { "DefDlgProcW",    "NtdllDialogWndProc_W" },
    };
    for (int i = 0; i < 4; i++) {
        FARPROC a = GetProcAddress(u32, pairs[i][0]);
        FARPROC b = GetProcAddress(nt, pairs[i][1]);
        CHECK(a != NULL && a == b, "LD-1 identity %s (%p) == ntdll!%s (%p)", pairs[i][0], (void *)a, pairs[i][1], (void *)b);
    }
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    dwp_t dwp = (dwp_t)(void *)GetProcAddress(u32, "DefWindowProcW");
    CHECK(dwp && dwp(NULL, WM_NULL, 0, 0) == 0, "DefWindowProcW(NULL, WM_NULL) == 0");
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "child-startup"))
        return child_startup_show_main();

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = track_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Ws1bTrack";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    test_leaf_show_and_redraw();
    test_children_and_clipchildren();
    test_cross_thread_wake();
    test_startup_show_child();
    test_ld1_defwindowproc_identity();

    if (fails) {
        printf("TEST_P3_LL2_WS1B_LD1_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_P3_LL2_WS1B_LD1_1440 OK\n");
    return 0;
}
