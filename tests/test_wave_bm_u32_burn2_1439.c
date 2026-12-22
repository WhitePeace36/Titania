/*
 * Wave BM (1439) user32 conformance burn-down regression test (dual-arch x86_64 + i386):
 *  1. LoadKeyboardLayoutEx(NULL) rejection + in-place layout replacement & unload.
 *  2. Sticky alpha==0 layered click-through across WS_EX_LAYERED removal until SWP_FRAMECHANGED.
 *  3. Cross-process GetWindowPlacement, WindowFromPoint child descent, PrintWindow, and
 *     HTTRANSPARENT sibling hit-test fallback.
 *  4. Cross-thread WS_CHILD creation implicit AttachThreadInput + GetWindowInfo dwWindowStatus.
 *  5. Cross-thread async foreground deactivation, reclaim cancellation, and SetForegroundWindow.
 *  6. WM_SYSTIMER (0x0118) must not invoke guest TIMERPROC; WM_TIMER still invokes it.
 *  7. Dialog focus/activation/WM_GETDLGCODE/WM_SETFOCUS sequences (custom dialog, modal dialog, radio VK_DOWN).
 *  8. Same-thread SetActiveWindow under !fg_mine (after SetForegroundWindow(GetDesktopWindow())).
 *  9. WS_CLIPCHILDREN RedrawWindow(RDW_ERASE) fully covered by visible child skips parent WM_ERASEBKGND.
 * 10. ShowWindow(SW_MINIMIZE) sends WM_KILLFOCUS before WM_WINDOWPOSCHANGING and WM_GETMINMAXINFO in DefWindowProc.
 * 11. SetParent of visible top-level WS_POPUP onto hidden child emits hide/focus/parentchange/show without erase.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void pump_all(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

/* ---- 0. SHM u32input2 dead-session reset + live-peer sharing (must run first before parent touches cursor/clip) ---- */
static int run_shm_dirty_child(void)
{
    RECT cr = { 10, 10, 50, 50 };
    if (!ClipCursor(&cr)) return 10;
    if (!SetCursorPos(40, 35)) return 11;
    /* Intentionally exit without resetting cursor or ClipCursor: next standalone session must clear both. */
    return 0;
}

static int run_shm_live_child(void)
{
    POINT pt = { -1, -1 };
    RECT cr = { 0 };
    if (!GetCursorPos(&pt)) return 20;
    if (!GetClipCursor(&cr)) return 21;
    if (pt.x != 77 || pt.y != 88) return 22;
    if (cr.left != 20 || cr.top != 20 || cr.right != 120 || cr.bottom != 120) return 23;
    return 0;
}

static DWORD spawn_and_wait_self(const char *argv0, const char *flag, BOOL *spawned_out)
{
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "\"%s\" %s", argv0, flag);
    STARTUPINFOA si = { 0 };
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = { 0 };
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    *spawned_out = ok;
    if (!ok) return 999;
    DWORD w = WaitForSingleObject(pi.hProcess, 5000);
    DWORD ec = 998;
    if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return ec;
}

static void test_shm_session_reset_and_live_sharing(const char *argv0)
{
    /* (a) Dead session reset: parent has not initialized u32input2 yet; child dirties cursor+ClipCursor and exits. */
    BOOL sp1 = FALSE;
    DWORD ec1 = spawn_and_wait_self(argv0, "--shm-dirty-child", &sp1);
    CHECK(sp1 && ec1 == 0, "shm-dirty-child exited 0 (spawned=%d ec=%lu)", sp1, (unsigned long)ec1);

    POINT pt = { -1, -1 };
    RECT clip = { 0 };
    CHECK(GetCursorPos(&pt) && pt.x == 0 && pt.y == 0,
          "dead-session SHM cursor reset to (0,0) (got %ld,%ld)", pt.x, pt.y);
    CHECK(GetClipCursor(&clip) && clip.left == 0 && clip.top == 0 && clip.right > 50 && clip.bottom > 50,
          "dead-session SHM ClipCursor reset to full desktop (got %ld,%ld,%ld,%ld)",
          clip.left, clip.top, clip.right, clip.bottom);

    /* (b) Live session sharing: parent now holds persistent F_RDLCK; child must see live cursor+ClipCursor. */
    RECT live_cr = { 20, 20, 120, 120 };
    CHECK(ClipCursor(&live_cr), "parent ClipCursor(20,20,120,120)");
    CHECK(SetCursorPos(77, 88), "parent SetCursorPos(77,88)");
    BOOL sp2 = FALSE;
    DWORD ec2 = spawn_and_wait_self(argv0, "--shm-live-child", &sp2);
    CHECK(sp2 && ec2 == 0, "live peer observed parent cursor+ClipCursor via SHM (spawned=%d ec=%lu)",
          sp2, (unsigned long)ec2);

    ClipCursor(NULL);
    SetCursorPos(0, 0);
}

/* ---- 1. LoadKeyboardLayoutEx ---- */
typedef HKL (WINAPI *LoadKeyboardLayoutEx_t)(HKL, LPCWSTR, UINT);

static void test_load_kbd_layout_ex(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    LoadKeyboardLayoutEx_t pLKLE = (LoadKeyboardLayoutEx_t)GetProcAddress(u32, "LoadKeyboardLayoutEx");
    CHECK(pLKLE != NULL, "LoadKeyboardLayoutEx export present");
    if (!pLKLE) return;

    CHECK(pLKLE(NULL, L"00000409", 0) == NULL, "LoadKeyboardLayoutEx(NULL) must fail");

    /* Negative count and unmapped buffer must fail with ERROR_NOACCESS */
    HKL list0[32] = { 0 };
    SetLastError(0);
    CHECK(GetKeyboardLayoutList(-1, list0) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetKeyboardLayoutList(-1, buf) fails with ERROR_NOACCESS (err=%lu)", GetLastError());
    SetLastError(0);
    CHECK(GetKeyboardLayoutList(1, (HKL *)(uintptr_t)0x100) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetKeyboardLayoutList(1, bad) fails with ERROR_NOACCESS (err=%lu)", GetLastError());

    int n0 = GetKeyboardLayoutList(32, list0);
    CHECK(n0 >= 1, "GetKeyboardLayoutList >= 1 (got %d)", n0);
    HKL orig = list0[0];

    HKL h_new = pLKLE(orig, L"00000429", 0);
    CHECK(h_new != NULL && ((ULONG_PTR)h_new & 0xFFFFu) == 0x0429u,
          "LoadKeyboardLayoutEx replace returned %p", (void *)h_new);

    HKL list1[32] = { 0 };
    int n1 = GetKeyboardLayoutList(32, list1);
    CHECK(n1 == n0, "in-place replace keeps count %d (got %d)", n0, n1);
    int found_new = 0;
    for (int i = 0; i < n1; i++) if (list1[i] == h_new) found_new = 1;
    CHECK(found_new, "new HKL %p present in GetKeyboardLayoutList", (void *)h_new);

    /* UnloadKeyboardLayout of replacement must clear stale kbd_replaced mapping */
    CHECK(UnloadKeyboardLayout(h_new), "UnloadKeyboardLayout(h_new) succeeded");
    HKL list_u[32] = { 0 };
    int nu = GetKeyboardLayoutList(32, list_u);
    int found_dead = 0, found_orig = 0;
    for (int i = 0; i < nu; i++) {
        if (list_u[i] == h_new) found_dead = 1;
        if (list_u[i] == orig) found_orig = 1;
    }
    CHECK(!found_dead && found_orig, "unloaded replacement absent (%d) and orig restored (%d)", found_dead, found_orig);

    /* Replacing a dynamic layout and later reloading it must not be poisoned by kbd_replaced */
    HKL h_d1 = LoadKeyboardLayoutW(L"00000429", 0);
    CHECK(h_d1 != NULL, "LoadKeyboardLayoutW dynamic 0429");
    HKL h_d2 = pLKLE(h_d1, L"0000040c", 0);
    CHECK(h_d2 != NULL && ((ULONG_PTR)h_d2 & 0xFFFFu) == 0x040cu, "replace dynamic 0429 -> 040c (%p)", (void *)h_d2);
    HKL h_d1_re = LoadKeyboardLayoutW(L"00000429", 0);
    CHECK(h_d1_re != NULL, "reload dynamic 0429 after replace");
    HKL list_r[32] = { 0 };
    int nr = GetKeyboardLayoutList(32, list_r);
    int has_d1 = 0, has_d2 = 0;
    for (int i = 0; i < nr; i++) {
        if (list_r[i] == h_d1_re) has_d1 = 1;
        if (list_r[i] == h_d2) has_d2 = 1;
    }
    CHECK(has_d1 && has_d2, "reloaded dynamic layout visible alongside replacement (d1=%d d2=%d)", has_d1, has_d2);
    UnloadKeyboardLayout(h_d1_re);
    UnloadKeyboardLayout(h_d2);

    HKL list2[32] = { 0 };
    int n2 = GetKeyboardLayoutList(32, list2);
    CHECK(n2 == n0, "cleanup restores original layout count %d (got %d)", n0, n2);
}

/* ---- 2. Sticky alpha==0 click-through ---- */
static void test_layered_sticky_clickthrough(void)
{
    HWND under = CreateWindowExW(0, L"STATIC", L"under", WS_POPUP | WS_VISIBLE,
                                 120, 120, 120, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND over = CreateWindowExW(WS_EX_LAYERED, L"STATIC", L"over", WS_POPUP | WS_VISIBLE,
                                120, 120, 120, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(under && over, "layered test windows created");
    SetWindowPos(over, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK(SetLayeredWindowAttributes(over, 0, 0, LWA_ALPHA), "SetLayeredWindowAttributes alpha=0");

    POINT pt = { 160, 160 };
    CHECK(WindowFromPoint(pt) == under, "alpha=0 passes through to under (got %p)", (void *)WindowFromPoint(pt));

    LONG_PTR ex = GetWindowLongPtrW(over, GWL_EXSTYLE);
    SetWindowLongPtrW(over, GWL_EXSTYLE, ex & ~(LONG_PTR)WS_EX_LAYERED);
    BYTE a = 99; DWORD fl = 99;
    CHECK(!GetLayeredWindowAttributes(over, NULL, &a, &fl), "GetLayeredWindowAttributes fails after clearing WS_EX_LAYERED");
    CHECK(WindowFromPoint(pt) == under, "click-through stays sticky before SWP_FRAMECHANGED (got %p)", (void *)WindowFromPoint(pt));

    SetWindowPos(over, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    CHECK(WindowFromPoint(pt) == over, "SWP_FRAMECHANGED clears sticky click-through (got %p)", (void *)WindowFromPoint(pt));

    DestroyWindow(over);
    DestroyWindow(under);
}

/* ---- 3. Cross-process GetWindowPlacement, WindowFromPoint, PrintWindow + HTTRANSPARENT ---- */
static LRESULT CALLBACK red_paint_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        RECT r;
        GetClientRect(h, &r);
        HBRUSH br = CreateSolidBrush(RGB(255, 0, 0));
        FillRect(dc, &r, br);
        DeleteObject(br);
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK httrans_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCHITTEST) return HTTRANSPARENT;
    return DefWindowProcW(h, m, wp, lp);
}

static HWND g_xtop = NULL, g_xemb = NULL;

static LRESULT CALLBACK xpar_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_APP + 1) {
        g_xtop = (HWND)wp;
        g_xemb = (HWND)lp;
        return 1;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static int run_xproc_child(HWND foreign_parent, const char *ready_name, const char *done_name)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = red_paint_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveBMRedCls";
    RegisterClassW(&wc);

    HWND top = CreateWindowExW(0, L"WaveBMRedCls", L"WaveBMXTop", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               300, 140, 140, 120, NULL, NULL, wc.hInstance, NULL);
    HWND emb = CreateWindowExW(0, L"STATIC", L"WaveBMXEmb", WS_CHILD | WS_VISIBLE,
                               10, 10, 80, 80, foreign_parent, NULL, wc.hInstance, NULL);
    ShowWindow(top, SW_SHOW);
    UpdateWindow(top);

    /* Communicate handles back via cross-process SendMessageW(WM_APP + 1) */
    SendMessageW(foreign_parent, WM_APP + 1, (WPARAM)top, (LPARAM)emb);

    HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready_name);
    HANDLE ev_done = OpenEventA(SYNCHRONIZE, FALSE, done_name);
    if (ev_ready) SetEvent(ev_ready);

    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 8000) {
        if (ev_done && WaitForSingleObject(ev_done, 0) == WAIT_OBJECT_0) break;
        pump_all();
        Sleep(5);
    }
    DestroyWindow(emb);
    DestroyWindow(top);
    if (ev_ready) CloseHandle(ev_ready);
    if (ev_done) CloseHandle(ev_done);
    return 0;
}

static void test_xproc_and_httransparent(const char *argv0)
{
    /* Same-process HTTRANSPARENT sibling fallback under shared parent */
    WNDCLASSW twc = { 0 };
    twc.lpfnWndProc = httrans_proc;
    twc.hInstance = GetModuleHandleW(NULL);
    twc.lpszClassName = L"WaveBMHTTrans";
    RegisterClassW(&twc);

    WNDCLASSW pwc = { 0 };
    pwc.lpfnWndProc = xpar_proc;
    pwc.hInstance = twc.hInstance;
    pwc.lpszClassName = L"WaveBMXPar";
    RegisterClassW(&pwc);

    WNDCLASSW swc = { 0 };
    swc.lpfnWndProc = DefWindowProcW;
    swc.hInstance = twc.hInstance;
    swc.lpszClassName = L"WaveBMNormalSib";
    RegisterClassW(&swc);

    HWND par = CreateWindowExW(0, L"WaveBMXPar", L"htpar", WS_POPUP | WS_VISIBLE,
                               40, 280, 160, 120, NULL, NULL, twc.hInstance, NULL);
    HWND sib_low = CreateWindowExW(0, L"WaveBMNormalSib", L"low", WS_CHILD | WS_VISIBLE,
                                   10, 10, 100, 80, par, NULL, twc.hInstance, NULL);
    HWND sib_hi = CreateWindowExW(0, L"WaveBMHTTrans", L"hi", WS_CHILD | WS_VISIBLE,
                                  10, 10, 100, 80, par, NULL, twc.hInstance, NULL);
    SetWindowPos(sib_hi, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    POINT hpt = { 40 + 30, 280 + 30 };
    CHECK(WindowFromPoint(hpt) == sib_low, "WindowFromPoint falls through HTTRANSPARENT sibling to sib_low (got %p, want %p)",
          (void *)WindowFromPoint(hpt), (void *)sib_low);
    /* Also verify hit_test_input delivers click through HTTRANSPARENT sibling to sib_low */
    POINT orig_cur = { 0, 0 };
    GetCursorPos(&orig_cur);
    SetCursorPos(hpt.x, hpt.y);
    pump_all();
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    MSG hm = { 0 };
    HWND got_click = NULL;
    while (PeekMessageW(&hm, NULL, 0, 0, PM_REMOVE)) {
        if (hm.message == WM_LBUTTONDOWN) got_click = hm.hwnd;
        DispatchMessageW(&hm);
    }
    CHECK(got_click == sib_low, "hit_test_input routes click through HTTRANSPARENT sibling to sib_low (got %p, want %p)",
          (void *)got_click, (void *)sib_low);
    /* Disabled sibling under HTTRANSPARENT child must fall through to parent, not disabled sibling */
    EnableWindow(sib_low, FALSE);
    pump_all();
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    got_click = NULL;
    while (PeekMessageW(&hm, NULL, 0, 0, PM_REMOVE)) {
        if (hm.message == WM_LBUTTONDOWN) got_click = hm.hwnd;
        DispatchMessageW(&hm);
    }
    CHECK(got_click == par, "HTTRANSPARENT over disabled sibling routes click to parent (got %p, want %p)",
          (void *)got_click, (void *)par);
    SetCursorPos(orig_cur.x, orig_cur.y);
    DestroyWindow(sib_hi);
    DestroyWindow(sib_low);

    /* Cross-process child */
    g_xtop = NULL; g_xemb = NULL;
    char rname[64], dname[64], cmd[512];
    DWORD pid = GetCurrentProcessId();
    sprintf(rname, "Local\\WaveBMReady_%lu", (unsigned long)pid);
    sprintf(dname, "Local\\WaveBMDone_%lu", (unsigned long)pid);
    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, rname);
    HANDLE ev_done = CreateEventA(NULL, TRUE, FALSE, dname);

    sprintf(cmd, "\"%s\" --xproc-child %llu %s %s", argv0, (unsigned long long)(uintptr_t)par, rname, dname);
    STARTUPINFOA si = { 0 };
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = { 0 };
    BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(spawned, "spawned xproc child (err=%lu)", GetLastError());
    if (spawned) {
        DWORD t0 = GetTickCount();
        DWORD w = WAIT_TIMEOUT;
        while (GetTickCount() - t0 < 5000) {
            w = MsgWaitForMultipleObjects(1, &ev_ready, FALSE, 50, QS_ALLINPUT);
            pump_all();
            if (w == WAIT_OBJECT_0) break;
        }
        CHECK(w == WAIT_OBJECT_0, "xproc child signaled ready (w=%lu)", w);
        HWND xtop = g_xtop;
        HWND xemb = g_xemb;
        CHECK(xtop && IsWindow(xtop), "xtop valid (%p)", (void *)xtop);
        CHECK(xemb && IsWindow(xemb), "xemb valid (%p)", (void *)xemb);

        /* GetWindowPlacement cross-process */
        WINDOWPLACEMENT wp = { 0 };
        wp.length = sizeof(wp);
        CHECK(GetWindowPlacement(xtop, &wp), "cross-process GetWindowPlacement succeeded");
        CHECK(wp.rcNormalPosition.left == 300 && wp.rcNormalPosition.top == 140 &&
              wp.rcNormalPosition.right == 440 && wp.rcNormalPosition.bottom == 260,
              "cross-process GetWindowPlacement rect (%ld,%ld)-(%ld,%ld)",
              wp.rcNormalPosition.left, wp.rcNormalPosition.top,
              wp.rcNormalPosition.right, wp.rcNormalPosition.bottom);

        /* WindowFromPoint descends into foreign child */
        POINT ept = { 40 + 40, 280 + 40 };
        HWND hit = WindowFromPoint(ept);
        CHECK(hit == xemb, "WindowFromPoint descends into foreign child (got %p, want %p)", (void *)hit, (void *)xemb);

        /* PrintWindow cross-process (both 0 and PW_CLIENTONLY) */
        HDC mdc = CreateCompatibleDC(NULL);
        BITMAPINFO bmi = { 0 };
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 140;
        bmi.bmiHeader.biHeight = -120;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        DWORD *bits = NULL;
        HBITMAP bmp = CreateDIBSection(mdc, &bmi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
        HGDIOBJ old = SelectObject(mdc, bmp);

        for (int i = 0; i < 140 * 120; i++) bits[i] = 0x0000FF00u; /* bright green sentinel */
        CHECK(PrintWindow(xtop, mdc, PW_CLIENTONLY), "cross-process PrintWindow(PW_CLIENTONLY)");
        DWORD px_client = bits[20 * 140 + 20] & 0x00FFFFFFu;
        CHECK(px_client == 0x00FF0000u, "PrintWindow(PW_CLIENTONLY) rendered red pixel (got %#08lx)", (unsigned long)px_client);

        for (int i = 0; i < 140 * 120; i++) bits[i] = 0x0000FF00u;
        CHECK(PrintWindow(xtop, mdc, 0), "cross-process PrintWindow(0)");
        DWORD px_full = bits[60 * 140 + 60] & 0x00FFFFFFu;
        CHECK(px_full != 0x0000FF00u, "PrintWindow(0) overwrote green sentinel (got %#08lx)", (unsigned long)px_full);

        SelectObject(mdc, old);
        DeleteObject(bmp);
        DeleteDC(mdc);

        SetEvent(ev_done);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    CloseHandle(ev_ready);
    CloseHandle(ev_done);
    DestroyWindow(par);
}

/* ---- 4. Cross-thread WS_CHILD implicit AttachThreadInput + GetWindowInfo dwWindowStatus ---- */
typedef struct {
    HANDLE ready, stop;
    HWND hwnd;
} ParentThreadCtx;

static DWORD WINAPI parent_thread_fn(LPVOID arg)
{
    ParentThreadCtx *c = (ParentThreadCtx *)arg;
    c->hwnd = CreateWindowExW(0, L"STATIC", L"xpar", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              20, 20, 120, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetEvent(c->ready);
    while (WaitForSingleObject(c->stop, 10) == WAIT_TIMEOUT) pump_all();
    DestroyWindow(c->hwnd);
    return 0;
}

static HHOOK g_cancel_cbt = NULL;
static LRESULT CALLBACK cancel_create_cbt(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) return 1;
    return CallNextHookEx(g_cancel_cbt, code, wp, lp);
}

static void test_xthread_child_attach_and_winfo(void)
{
    ParentThreadCtx c = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), NULL };
    HANDLE th = CreateThread(NULL, 0, parent_thread_fn, &c, 0, NULL);
    WaitForSingleObject(c.ready, 5000);

    /* HCBT_CREATEWND cancel must detach implicit AttachThreadInput */
    g_cancel_cbt = SetWindowsHookExW(WH_CBT, cancel_create_cbt, NULL, GetCurrentThreadId());
    HWND cancelled = CreateWindowExW(0, L"STATIC", L"xcancel", WS_CHILD | WS_VISIBLE,
                                     5, 5, 40, 30, c.hwnd, NULL, GetModuleHandleW(NULL), NULL);
    UnhookWindowsHookEx(g_cancel_cbt);
    g_cancel_cbt = NULL;
    CHECK(cancelled == NULL, "HCBT_CREATEWND cancelled cross-thread child");
    CHECK(SetFocus(c.hwnd) == NULL, "cancelled cross-thread child did not leak implicit AttachThreadInput");

    HWND child = CreateWindowExW(0, L"STATIC", L"xchild", WS_CHILD | WS_VISIBLE,
                                 5, 5, 50, 40, c.hwnd, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(child != NULL, "cross-thread WS_CHILD created");
    SetActiveWindow(child);
    SetFocus(child);
    CHECK(GetActiveWindow() == c.hwnd, "implicit AttachThreadInput: GetActiveWindow=%p want %p", (void *)GetActiveWindow(), (void *)c.hwnd);
    CHECK(GetFocus() == child, "implicit AttachThreadInput: GetFocus=%p want %p", (void *)GetFocus(), (void *)child);

    WINDOWINFO wi = { 0 };
    wi.cbSize = sizeof(wi);
    CHECK(GetWindowInfo(c.hwnd, &wi) && wi.dwWindowStatus == WS_ACTIVECAPTION,
          "GetWindowInfo reports WS_ACTIVECAPTION for active window (got %lu)", (unsigned long)wi.dwWindowStatus);

    /* DestroyWindow(child) must detach implicit AttachThreadInput */
    DestroyWindow(child);
    CHECK(SetFocus(c.hwnd) == NULL, "DestroyWindow(child) detached implicit AttachThreadInput");

    /* SetParent to desktop detaches; SetParent back to other thread's window re-attaches */
    HWND child2 = CreateWindowExW(0, L"STATIC", L"xchild2", WS_CHILD | WS_VISIBLE,
                                  5, 5, 50, 40, c.hwnd, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(child2 != NULL, "second cross-thread WS_CHILD created");
    SetFocus(child2);
    CHECK(GetFocus() == child2, "second child attached");
    SetParent(child2, GetDesktopWindow());
    CHECK(SetFocus(c.hwnd) == NULL, "SetParent(child, desktop) detached implicit AttachThreadInput");
    SetParent(child2, c.hwnd);
    SetFocus(child2);
    CHECK(GetFocus() == child2, "SetParent(child, xparent) re-attached implicit AttachThreadInput");
    DestroyWindow(child2);
    CHECK(SetFocus(c.hwnd) == NULL, "DestroyWindow(child2) detached implicit AttachThreadInput");

    SetEvent(c.stop);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(c.ready);
    CloseHandle(c.stop);
}

/* ---- 5. Cross-thread async foreground deactivation & reclaim ---- */
typedef struct {
    HANDLE ready, ev1, ev2, done;
    HWND hA, hB;
    int app_deact;
    HWND act_before_pump, foc_before_pump, act_after_pump, foc_after_pump;
} AsyncFgCtx;

static LRESULT CALLBACK async_fg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    AsyncFgCtx *c = (AsyncFgCtx *)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (c && m == WM_ACTIVATEAPP && !wp) c->app_deact++;
    return DefWindowProcW(h, m, wp, lp);
}

static DWORD WINAPI fg_steal_worker(LPVOID arg)
{
    AsyncFgCtx *c = (AsyncFgCtx *)arg;
    c->hB = CreateWindowExW(0, L"STATIC", L"fgB", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                            200, 40, 100, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetEvent(c->ready);
    WaitForSingleObject(c->ev1, 5000);
    SetForegroundWindow(c->hB);
    SetEvent(c->ev2);
    WaitForSingleObject(c->done, 5000);
    DestroyWindow(c->hB);
    return 0;
}

static void test_async_xthread_fg(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = async_fg_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveBMAsyncFg";
    RegisterClassW(&wc);

    AsyncFgCtx c = { 0 };
    c.ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    c.ev1 = CreateEventA(NULL, TRUE, FALSE, NULL);
    c.ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
    c.done = CreateEventA(NULL, TRUE, FALSE, NULL);

    c.hA = CreateWindowExW(0, L"WaveBMAsyncFg", L"fgA", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                           40, 40, 100, 80, NULL, NULL, wc.hInstance, NULL);
    SetWindowLongPtrW(c.hA, GWLP_USERDATA, (LONG_PTR)&c);
    SetForegroundWindow(c.hA);
    pump_all();

    HANDLE th = CreateThread(NULL, 0, fg_steal_worker, &c, 0, NULL);
    WaitForSingleObject(c.ready, 5000);
    SetEvent(c.ev1);
    WaitForSingleObject(c.ev2, 5000);

    /* Before main thread pumps: global fg is hB, main thread still sees hA active & focused */
    CHECK(GetForegroundWindow() == c.hB, "global fg moved to hB (%p vs %p)", (void *)GetForegroundWindow(), (void *)c.hB);
    CHECK(GetActiveWindow() == c.hA, "deferred deactivation preserves GetActiveWindow before pump (%p vs %p)", (void *)GetActiveWindow(), (void *)c.hA);
    CHECK(GetFocus() == c.hA, "deferred deactivation preserves GetFocus before pump (%p vs %p)", (void *)GetFocus(), (void *)c.hA);

    /* Now pump: async deactivation runs */
    pump_all();
    CHECK(c.app_deact == 1, "WM_ACTIVATEAPP(0) delivered on pump (got %d)", c.app_deact);
    CHECK(GetActiveWindow() == NULL && GetFocus() == NULL,
          "after pump active=%p focus=%p (want NULL)", (void *)GetActiveWindow(), (void *)GetFocus());

    SetEvent(c.done);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    DestroyWindow(c.hA);
    CloseHandle(c.ready); CloseHandle(c.ev1); CloseHandle(c.ev2); CloseHandle(c.done);
}

/* ---- 5b. 3-thread SetForegroundWindow, already-fg no-op, and back-to-back superseded pending_fg_hwnd ---- */
typedef struct {
    HANDLE ready, cmd_ev, ack_ev;
    volatile int cmd; /* 1=pump, 2=setfg_self, 3=exit */
    HWND hwnd;
    volatile int app_act, app_deact;
} FgPeer;

static LRESULT CALLBACK fg_peer_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    FgPeer *p = (FgPeer *)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (p && m == WM_ACTIVATEAPP) {
        if (wp) p->app_act++;
        else p->app_deact++;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static DWORD WINAPI fg_peer_thread(LPVOID arg)
{
    FgPeer *p = (FgPeer *)arg;
    p->hwnd = CreateWindowExW(0, L"WaveBMFgPeer", L"peer", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              180, 60, 100, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetWindowLongPtrW(p->hwnd, GWLP_USERDATA, (LONG_PTR)p);
    pump_all();
    SetEvent(p->ready);
    for (;;) {
        WaitForSingleObject(p->cmd_ev, 5000);
        ResetEvent(p->cmd_ev);
        int cmd = p->cmd;
        if (cmd == 1) {
            pump_all();
            SetEvent(p->ack_ev);
        } else if (cmd == 2) {
            SetForegroundWindow(p->hwnd);
            pump_all();
            SetEvent(p->ack_ev);
        } else {
            break;
        }
    }
    DestroyWindow(p->hwnd);
    return 0;
}

static void fg_peer_cmd(FgPeer *p, int cmd)
{
    p->cmd = cmd;
    ResetEvent(p->ack_ev);
    SetEvent(p->cmd_ev);
    if (cmd != 3) WaitForSingleObject(p->ack_ev, 5000);
}

static void test_async_fg_3thread(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = fg_peer_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveBMFgPeer";
    RegisterClassW(&wc);

    HWND hA = CreateWindowExW(0, L"WaveBMFgPeer", L"fg3A", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              40, 60, 100, 80, NULL, NULL, wc.hInstance, NULL);
    FgPeer b = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL),
                 CreateEventA(NULL, TRUE, FALSE, NULL), 0, NULL, 0, 0 };
    FgPeer c = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL),
                 CreateEventA(NULL, TRUE, FALSE, NULL), 0, NULL, 0, 0 };
    HANDLE thB = CreateThread(NULL, 0, fg_peer_thread, &b, 0, NULL);
    HANDLE thC = CreateThread(NULL, 0, fg_peer_thread, &c, 0, NULL);
    WaitForSingleObject(b.ready, 5000);
    WaitForSingleObject(c.ready, 5000);

    /* Case A: 3-thread SetForegroundWindow (C holds fg, A moves fg to B) */
    fg_peer_cmd(&c, 2);
    CHECK(GetForegroundWindow() == c.hwnd, "3-thread setup: C holds fg (%p vs %p)", (void *)GetForegroundWindow(), (void *)c.hwnd);
    b.app_act = b.app_deact = 0;
    c.app_act = c.app_deact = 0;
    CHECK(SetForegroundWindow(b.hwnd), "3-thread SetForegroundWindow(hB) from A succeeded");
    fg_peer_cmd(&b, 1);
    CHECK(GetForegroundWindow() == b.hwnd, "3-thread: after B pumps, fg is hB (%p vs %p)", (void *)GetForegroundWindow(), (void *)b.hwnd);
    fg_peer_cmd(&c, 1);
    CHECK(c.app_deact == 1, "3-thread: C received WM_ACTIVATEAPP(0) once (got %d)", c.app_deact);

    /* Case B: SetForegroundWindow(hB) while hB is already fg must not queue duplicate deactivation */
    b.app_act = b.app_deact = 0;
    CHECK(SetForegroundWindow(b.hwnd), "already-fg SetForegroundWindow(hB) returns TRUE");
    CHECK(SetForegroundWindow(hA), "reclaim fg to hA");
    pump_all();
    fg_peer_cmd(&b, 1);
    CHECK(b.app_deact == 1, "already-fg SetForegroundWindow(hB) then reclaim delivers single WM_ACTIVATEAPP(0) (got %d)", b.app_deact);

    /* Case C: Back-to-back SetForegroundWindow(hB); SetForegroundWindow(hC) before either pumps */
    b.app_act = b.app_deact = 0;
    c.app_act = c.app_deact = 0;
    CHECK(SetForegroundWindow(b.hwnd), "back-to-back SetForegroundWindow(hB)");
    CHECK(SetForegroundWindow(c.hwnd), "back-to-back SetForegroundWindow(hC)");
    /* Pump B FIRST, then C: B must stay deactivated (paired act/deact) and C must win foreground */
    fg_peer_cmd(&b, 1);
    fg_peer_cmd(&c, 1);
    CHECK(GetForegroundWindow() == c.hwnd, "back-to-back: C wins fg even when B pumps first (%p vs %p)",
          (void *)GetForegroundWindow(), (void *)c.hwnd);
    CHECK(b.app_act == 1 && b.app_deact == 1,
          "back-to-back: displaced B got paired WM_ACTIVATEAPP(1)=%d and (0)=%d", b.app_act, b.app_deact);

    fg_peer_cmd(&b, 3);
    fg_peer_cmd(&c, 3);
    WaitForSingleObject(thB, 5000);
    WaitForSingleObject(thC, 5000);
    CloseHandle(thB); CloseHandle(thC);
    CloseHandle(b.ready); CloseHandle(b.cmd_ev); CloseHandle(b.ack_ev);
    CloseHandle(c.ready); CloseHandle(c.cmd_ev); CloseHandle(c.ack_ev);
    DestroyWindow(hA);
}

/* ---- 6. WM_SYSTIMER (0x0118) must not invoke guest TIMERPROC ---- */
static int g_timer_hits = 0;
static VOID CALLBACK guest_timer_proc(HWND h, UINT m, UINT_PTR id, DWORD t)
{
    (void)h; (void)m; (void)id; (void)t;
    g_timer_hits++;
}

static void test_wm_systimer_no_double_fire(void)
{
    HWND h = CreateWindowExW(0, L"STATIC", L"tm", WS_POPUP, 0, 0, 20, 20, NULL, NULL, GetModuleHandleW(NULL), NULL);
    UINT_PTR id = SetTimer(h, 42, 60000, guest_timer_proc);
    CHECK(id != 0, "SetTimer succeeded");

    g_timer_hits = 0;
    MSG m = { 0 };
    m.hwnd = h;
    m.message = 0x0118; /* WM_SYSTIMER */
    m.wParam = id;
    m.lParam = (LPARAM)guest_timer_proc;
    DispatchMessageW(&m);
    CHECK(g_timer_hits == 0, "WM_SYSTIMER must not invoke guest TIMERPROC (got %d)", g_timer_hits);

    m.message = WM_TIMER;
    DispatchMessageW(&m);
    CHECK(g_timer_hits == 1, "WM_TIMER invokes guest TIMERPROC once (got %d)", g_timer_hits);

    KillTimer(h, id);
    DestroyWindow(h);
}

/* ---- 7. Dialog sequences (custom dialog WM_GETDLGCODE/no HCBT_SETFOCUS, modal dialog order, radio VK_DOWN) ---- */
static int g_cbt_setfocus = 0, g_dlg_getdlgcode = 0, g_dlg_setfocus = 0;
static int g_modal_seq[16], g_modal_n = 0;
static HHOOK g_cbt_hook = NULL;

static LRESULT CALLBACK bm_cbt_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_SETFOCUS) {
        g_cbt_setfocus++;
        if (g_modal_n < 16) g_modal_seq[g_modal_n++] = 9000 + code;
    } else if (code == HCBT_ACTIVATE) {
        if (g_modal_n < 16) g_modal_seq[g_modal_n++] = 9000 + code;
    }
    return CallNextHookEx(g_cbt_hook, code, wp, lp);
}

static LRESULT CALLBACK custom_dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SETFOCUS) g_dlg_setfocus++;
    if (m == WM_GETDLGCODE) g_dlg_getdlgcode++;
    return DefDlgProcW(h, m, wp, lp);
}

static INT_PTR CALLBACK modal_dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (m == WM_SHOWWINDOW || m == WM_ACTIVATE) {
        if (g_modal_n < 16) g_modal_seq[g_modal_n++] = (int)m;
    } else if (m == WM_WINDOWPOSCHANGING && lp) {
        UINT fl = ((const WINDOWPOS *)lp)->flags;
        if (fl & SWP_SHOWWINDOW) {
            if (g_modal_n < 16) g_modal_seq[g_modal_n++] = 9100;
        }
    }
    if (m == WM_INITDIALOG) {
        SetTimer(h, 1, 20, NULL);
        return FALSE;
    }
    if (m == WM_TIMER) EndDialog(h, 77);
    return FALSE;
}

static int g_radio_parent_dlgcode_before_getdefid = 0;
static int g_radio_saw_getdefid = 0;
static INT_PTR CALLBACK radio_dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)h; (void)wp; (void)lp;
    if (m == WM_GETDLGCODE && !g_radio_saw_getdefid) g_radio_parent_dlgcode_before_getdefid++;
    if (m == DM_GETDEFID) g_radio_saw_getdefid++;
    return FALSE;
}

static int g_init_show_sw = 0;
static INT_PTR CALLBACK init_show_dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)lp;
    if (m == WM_SHOWWINDOW && wp) g_init_show_sw++;
    if (m == WM_INITDIALOG) {
        ShowWindow(h, SW_SHOW);
        return TRUE;
    }
    return FALSE;
}

static void test_dialog_sequences(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = custom_dlg_proc;
    wc.cbWndExtra = DLGWINDOWEXTRA;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveBMCustomDlg";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"STATIC", L"dpar", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               20, 20, 120, 100, NULL, NULL, wc.hInstance, NULL);
    SetForegroundWindow(par);
    SetFocus(par);
    pump_all();

    g_cbt_setfocus = 0; g_dlg_getdlgcode = 0; g_dlg_setfocus = 0;
    g_cbt_hook = SetWindowsHookExW(WH_CBT, bm_cbt_proc, NULL, GetCurrentThreadId());
    HWND cdlg = CreateWindowExW(WS_EX_DLGMODALFRAME, L"WaveBMCustomDlg", L"cd",
                                WS_VISIBLE | WS_CAPTION | WS_SYSMENU | WS_DLGFRAME,
                                30, 30, 100, 80, par, NULL, wc.hInstance, NULL);
    UnhookWindowsHookEx(g_cbt_hook);
    g_cbt_hook = NULL;
    CHECK(g_cbt_setfocus == 0, "custom dialog activation must not fire HCBT_SETFOCUS (got %d)", g_cbt_setfocus);
    CHECK(g_dlg_setfocus == 1 && g_dlg_getdlgcode >= 1,
          "custom dialog gets WM_SETFOCUS (%d) + WM_GETDLGCODE (%d)", g_dlg_setfocus, g_dlg_getdlgcode);
    DestroyWindow(cdlg);

    /* Modal dialog with WS_VISIBLE template & WM_INITDIALOG returning FALSE */
    struct {
        DLGTEMPLATE t;
        WORD menu, cls, title;
    } tmpl;
    memset(&tmpl, 0, sizeof(tmpl));
    tmpl.t.style = DS_MODALFRAME | WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE;
    tmpl.t.cx = 80; tmpl.t.cy = 40;

    SetForegroundWindow(par);
    SetFocus(par);
    pump_all();
    g_modal_n = 0; g_cbt_setfocus = 0;
    g_cbt_hook = SetWindowsHookExW(WH_CBT, bm_cbt_proc, NULL, GetCurrentThreadId());
    INT_PTR res = DialogBoxIndirectParamW(wc.hInstance, &tmpl.t, par, modal_dlg_proc, 0);
    UnhookWindowsHookEx(g_cbt_hook);
    g_cbt_hook = NULL;
    CHECK(res == 77, "DialogBoxIndirectParamW returned 77 (got %lld)", (long long)res);
    /* Sequence should have WM_SHOWWINDOW < HCBT_ACTIVATE < WM_ACTIVATE < WPC(SWP_SHOWWINDOW), with no HCBT_SETFOCUS in between */
    int idx_sw = -1, idx_act_hook = -1, idx_act = -1, idx_show_wpc = -1;
    int bad_sf_between = 0;
    for (int i = 0; i < g_modal_n; i++) {
        if (g_modal_seq[i] == WM_SHOWWINDOW && idx_sw < 0) idx_sw = i;
        if (g_modal_seq[i] == 9000 + HCBT_ACTIVATE && idx_act_hook < 0) idx_act_hook = i;
        if (g_modal_seq[i] == WM_ACTIVATE && idx_act < 0) idx_act = i;
        if (g_modal_seq[i] == 9100 && idx_show_wpc < 0) idx_show_wpc = i;
        if (g_modal_seq[i] == 9000 + HCBT_SETFOCUS && idx_act >= 0 && idx_show_wpc < 0) bad_sf_between++;
    }
    CHECK(idx_sw >= 0 && idx_act_hook > idx_sw && idx_act > idx_act_hook && idx_show_wpc > idx_act,
          "modal dialog order WM_SHOWWINDOW(%d) < HCBT_ACTIVATE(%d) < WM_ACTIVATE(%d) < SWP_SHOW(%d)",
          idx_sw, idx_act_hook, idx_act, idx_show_wpc);
    CHECK(bad_sf_between == 0, "modal dialog must not fire HCBT_SETFOCUS between WM_ACTIVATE and SWP_SHOWWINDOW (got %d)", bad_sf_between);

    /* Radio group IsDialogMessage(VK_DOWN) queries parent WM_GETDLGCODE before DM_GETDEFID */
    HWND rdlg = CreateDialogIndirectParamW(wc.hInstance, &tmpl.t, NULL, radio_dlg_proc, 0);
    HWND r1 = CreateWindowExW(0, L"BUTTON", L"R1", WS_CHILD | WS_VISIBLE | WS_GROUP | WS_TABSTOP | BS_AUTORADIOBUTTON,
                              4, 4, 40, 16, rdlg, (HMENU)101, wc.hInstance, NULL);
    HWND r2 = CreateWindowExW(0, L"BUTTON", L"R2", WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON,
                              4, 22, 40, 16, rdlg, (HMENU)102, wc.hInstance, NULL);
    SetFocus(r1);
    g_radio_parent_dlgcode_before_getdefid = 0;
    g_radio_saw_getdefid = 0;
    MSG km = { r1, WM_KEYDOWN, VK_DOWN, 1, 0, { 0, 0 } };
    IsDialogMessageW(rdlg, &km);
    CHECK(g_radio_saw_getdefid >= 1 && g_radio_parent_dlgcode_before_getdefid >= 1,
          "radio VK_DOWN queries parent WM_GETDLGCODE (%d) before DM_GETDEFID (%d)",
          g_radio_parent_dlgcode_before_getdefid, g_radio_saw_getdefid);
    DestroyWindow(r2); DestroyWindow(r1); DestroyWindow(rdlg);

    /* Modeless WS_VISIBLE dialog calling ShowWindow(SW_SHOW) in WM_INITDIALOG gets WM_SHOWWINDOW(TRUE) once */
    g_init_show_sw = 0;
    HWND mdlg = CreateDialogIndirectParamW(wc.hInstance, &tmpl.t, NULL, init_show_dlg_proc, 0);
    CHECK(mdlg != NULL && IsWindowVisible(mdlg), "modeless init-show dialog created visible");
    CHECK(g_init_show_sw == 1, "modeless dialog ShowWindow in WM_INITDIALOG emits WM_SHOWWINDOW(TRUE) once (got %d)", g_init_show_sw);
    DestroyWindow(mdlg);
    DestroyWindow(par);
}

/* ---- 8. Same-thread SetActiveWindow under !fg_mine vs unattached bg-thread SetActiveWindow+SetFocus ---- */
static int g_bg_ncact = 0, g_bg_act = 0;
static LRESULT CALLBACK bg_act_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCACTIVATE && wp) g_bg_ncact++;
    if (m == WM_ACTIVATE && LOWORD(wp)) g_bg_act++;
    return DefWindowProcW(h, m, wp, lp);
}

typedef struct {
    HANDLE ready, go;
    HWND bg_hwnd, set_focus_ret;
    int ncact_seen, act_seen;
} BgActIsoCtx;

static LRESULT CALLBACK bg_iso_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    BgActIsoCtx *c = (BgActIsoCtx *)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (c && m == WM_NCACTIVATE && wp) c->ncact_seen++;
    if (c && m == WM_ACTIVATE && LOWORD(wp)) c->act_seen++;
    return DefWindowProcW(h, m, wp, lp);
}

static DWORD WINAPI bg_iso_thread(LPVOID arg)
{
    BgActIsoCtx *c = (BgActIsoCtx *)arg;
    c->bg_hwnd = CreateWindowExW(0, L"WaveBMBgIso", L"bgiso", WS_POPUP, 0, 0, 40, 40, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetWindowLongPtrW(c->bg_hwnd, GWLP_USERDATA, (LONG_PTR)c);
    SetEvent(c->ready);
    WaitForSingleObject(c->go, 5000);
    SetActiveWindow(c->bg_hwnd);
    c->set_focus_ret = SetFocus(c->bg_hwnd);
    DestroyWindow(c->bg_hwnd);
    return 0;
}

static void test_setactive_when_not_fg_mine(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = bg_act_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveBMBgAct";
    RegisterClassW(&wc);

    WNDCLASSW wc2 = { 0 };
    wc2.lpfnWndProc = bg_iso_proc;
    wc2.hInstance = wc.hInstance;
    wc2.lpszClassName = L"WaveBMBgIso";
    RegisterClassW(&wc2);

    HWND p = CreateWindowExW(0, L"WaveBMBgAct", L"bg", WS_POPUP, 0, 0, 60, 60, NULL, NULL, wc.hInstance, NULL);
    SetForegroundWindow(GetDesktopWindow());
    g_bg_ncact = 0; g_bg_act = 0;
    SetActiveWindow(p);
    CHECK(g_bg_ncact >= 1 && g_bg_act >= 1,
          "same-thread SetActiveWindow under desktop_fg (!fg_allowed, owns_fg) sends WM_NCACTIVATE(%d) + WM_ACTIVATE(%d)", g_bg_ncact, g_bg_act);
    DestroyWindow(p);

    /* Unattached background thread SetActiveWindow+SetFocus while main thread holds fg (!owns_fg):
     * must not send WM_NCACTIVATE/WM_ACTIVATE or pre-populate bg focus, so SetFocus returns NULL. */
    HWND fg = CreateWindowExW(0, L"STATIC", L"fgiso", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    SetForegroundWindow(fg);
    SetFocus(fg);
    BgActIsoCtx iso = { CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL), NULL, (HWND)(LONG_PTR)1, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, bg_iso_thread, &iso, 0, NULL);
    WaitForSingleObject(iso.ready, 5000);
    SetEvent(iso.go);
    WaitForSingleObject(th, 5000);
    CHECK(iso.set_focus_ret == NULL && iso.ncact_seen == 0 && iso.act_seen == 0,
          "bg thread (!owns_fg) SetActiveWindow+SetFocus returned %p (want NULL), ncact=%d act=%d",
          (void *)iso.set_focus_ret, iso.ncact_seen, iso.act_seen);
    CHECK(GetFocus() == fg, "fg focus preserved after bg SetActiveWindow+SetFocus");
    CloseHandle(th);
    CloseHandle(iso.ready);
    CloseHandle(iso.go);
    DestroyWindow(fg);
}

/* ---- 9. WS_CLIPCHILDREN RedrawWindow(RDW_ERASE) fully covered by child skips parent WM_ERASEBKGND ---- */
static int g_clip_par_paint = 0, g_clip_par_erase = 0, g_clip_child_paint = 0;
static LRESULT CALLBACK clip_par_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ERASEBKGND) { g_clip_par_erase++; return 1; }
    if (m == WM_PAINT) {
        g_clip_par_paint++;
        PAINTSTRUCT ps;
        BeginPaint(h, &ps);
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static LRESULT CALLBACK clip_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT) {
        g_clip_child_paint++;
        PAINTSTRUCT ps;
        BeginPaint(h, &ps);
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_clipchildren_covered_no_erase(void)
{
    WNDCLASSW wc1 = { 0 }, wc2 = { 0 };
    wc1.lpfnWndProc = clip_par_proc; wc1.hInstance = GetModuleHandleW(NULL); wc1.lpszClassName = L"WaveBMClipPar";
    wc2.lpfnWndProc = clip_child_proc; wc2.hInstance = wc1.hInstance; wc2.lpszClassName = L"WaveBMClipCh";
    RegisterClassW(&wc1); RegisterClassW(&wc2);

    HWND par = CreateWindowExW(0, L"WaveBMClipPar", L"cp", WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN,
                               50, 50, 120, 120, NULL, NULL, wc1.hInstance, NULL);
    HWND ch = CreateWindowExW(0, L"WaveBMClipCh", L"cc", WS_CHILD | WS_VISIBLE,
                              20, 20, 20, 20, par, NULL, wc1.hInstance, NULL);
    pump_all();
    ValidateRect(par, NULL);
    ValidateRect(ch, NULL);

    g_clip_par_paint = 0; g_clip_par_erase = 0; g_clip_child_paint = 0;
    RECT rc = { 20, 20, 40, 40 };
    RedrawWindow(par, &rc, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
    pump_all();
    CHECK(g_clip_par_paint == 1 && g_clip_par_erase == 0 && g_clip_child_paint == 1,
          "WS_CLIPCHILDREN covered rect: par_paint=%d par_erase=%d child_paint=%d",
          g_clip_par_paint, g_clip_par_erase, g_clip_child_paint);
    DestroyWindow(ch);
    DestroyWindow(par);
}

/* ---- 10. ShowWindow(SW_MINIMIZE) order (WM_KILLFOCUS before WPC, WM_GETMINMAXINFO during WPC) ---- */
static int g_min_log[16], g_min_n = 0;
static LRESULT CALLBACK min_order_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_KILLFOCUS || m == WM_WINDOWPOSCHANGING || m == WM_GETMINMAXINFO || m == WM_NCCALCSIZE) {
        if (g_min_n < 16) g_min_log[g_min_n++] = (int)m;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_minimize_order(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = min_order_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"WaveBMMinOrd";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, L"WaveBMMinOrd", L"mo", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             40, 40, 160, 120, NULL, NULL, wc.hInstance, NULL);
    SetForegroundWindow(h);
    SetFocus(h);
    pump_all();

    g_min_n = 0;
    ShowWindow(h, SW_MINIMIZE);
    int idx_kf = -1, idx_wpc = -1, idx_mmi = -1, idx_ncc = -1;
    for (int i = 0; i < g_min_n; i++) {
        if (g_min_log[i] == WM_KILLFOCUS && idx_kf < 0) idx_kf = i;
        if (g_min_log[i] == WM_WINDOWPOSCHANGING && idx_wpc < 0) idx_wpc = i;
        if (g_min_log[i] == WM_GETMINMAXINFO && idx_wpc >= 0 && idx_mmi < 0) idx_mmi = i;
        if (g_min_log[i] == WM_NCCALCSIZE && idx_ncc < 0) idx_ncc = i;
    }
    CHECK(idx_kf >= 0 && idx_wpc > idx_kf, "SW_MINIMIZE sends WM_KILLFOCUS(%d) before WPC(%d)", idx_kf, idx_wpc);
    CHECK(idx_mmi > idx_wpc && (idx_ncc < 0 || idx_mmi < idx_ncc),
          "SW_MINIMIZE DefWindowProc(WPC) sends WM_GETMINMAXINFO(%d) before NCCALCSIZE(%d)", idx_mmi, idx_ncc);
    DestroyWindow(h);
}

/* ---- 11. SetParent visible WS_POPUP onto hidden child ---- */
static int g_sp_ncpaint = 0, g_sp_erase = 0, g_sp_wpc_hide = 0, g_sp_sw_show = 0;
static LRESULT CALLBACK sp_popup_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCPAINT) g_sp_ncpaint++;
    if (m == WM_ERASEBKGND) g_sp_erase++;
    if (m == WM_WINDOWPOSCHANGING && (((WINDOWPOS *)lp)->flags & SWP_HIDEWINDOW)) g_sp_wpc_hide++;
    if (m == WM_SHOWWINDOW && wp) g_sp_sw_show++;
    return DefWindowProcW(h, m, wp, lp);
}

static void test_setparent_visible_popup(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = sp_popup_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"WaveBMSP";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"STATIC", L"sp_par", WS_OVERLAPPEDWINDOW, 0, 0, 120, 120, NULL, NULL, wc.hInstance, NULL);
    HWND hid_ch = CreateWindowExW(0, L"STATIC", L"sp_ch", WS_CHILD, 0, 0, 100, 100, par, NULL, wc.hInstance, NULL);
    HWND pop = CreateWindowExW(0, L"WaveBMSP", L"sp_pop", WS_POPUP | WS_VISIBLE, 20, 20, 80, 80, NULL, NULL, wc.hInstance, NULL);
    pump_all();

    g_sp_ncpaint = 0; g_sp_erase = 0; g_sp_wpc_hide = 0; g_sp_sw_show = 0;
    SetParent(pop, hid_ch);
    CHECK(g_sp_wpc_hide >= 1 && g_sp_sw_show >= 1,
          "SetParent visible popup ran SW_HIDE(%d) and SW_SHOW(%d)", g_sp_wpc_hide, g_sp_sw_show);
    CHECK(g_sp_ncpaint == 0 && g_sp_erase == 0,
          "SetParent onto hidden child skips WM_NCPAINT(%d)/WM_ERASEBKGND(%d)", g_sp_ncpaint, g_sp_erase);
    CHECK((GetWindowLongW(pop, GWL_STYLE) & WS_VISIBLE) && !IsWindowVisible(pop),
          "WS_VISIBLE kept while IsWindowVisible is FALSE under hidden parent");
    DestroyWindow(pop);
    DestroyWindow(hid_ch);
    DestroyWindow(par);

    /* Cyclic SetParent(visible_parent, child_of_parent) must fail BEFORE hiding or deactivating parent */
    HWND cyc_par = CreateWindowExW(0, L"STATIC", L"cyc_par", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                   40, 40, 120, 120, NULL, NULL, wc.hInstance, NULL);
    HWND cyc_ch = CreateWindowExW(0, L"STATIC", L"cyc_ch", WS_CHILD | WS_VISIBLE,
                                  10, 10, 80, 80, cyc_par, NULL, wc.hInstance, NULL);
    SetForegroundWindow(cyc_par);
    pump_all();
    SetLastError(0);
    HWND cyc_r = SetParent(cyc_par, cyc_ch);
    CHECK(cyc_r == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "cyclic SetParent fails with ERROR_INVALID_PARAMETER (r=%p err=%lu)", (void *)cyc_r, GetLastError());
    CHECK(IsWindowVisible(cyc_par) && GetActiveWindow() == cyc_par,
          "cyclic SetParent left parent visible (%d) and active (%p vs %p)",
          IsWindowVisible(cyc_par), (void *)GetActiveWindow(), (void *)cyc_par);
    DestroyWindow(cyc_ch);
    DestroyWindow(cyc_par);
}

/* ---- 12. SC_KEYMENU on WS_SYSMENU vs ~WS_SYSMENU + SendInput(MOUSEEVENTF_MOVE) -> QS_MOUSEMOVE ---- */
static int g_km_enter = 0, g_km_exit = 0;
static LRESULT CALLBACK km_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ENTERMENULOOP) g_km_enter++;
    if (m == WM_EXITMENULOOP) g_km_exit++;
    return DefWindowProcW(h, m, wp, lp);
}

static void send_vk(WORD vk, BOOL up)
{
    INPUT in;
    memset(&in, 0, sizeof(in));
    in.type = INPUT_KEYBOARD;
    in.ki.wVk = vk;
    in.ki.dwFlags = up ? KEYEVENTF_KEYUP : 0;
    SendInput(1, &in, sizeof(in));
}

static void test_sc_keymenu_and_mousemove_qs(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = km_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveBMKeyMenu";
    RegisterClassW(&wc);

    /* Menu-less WS_OVERLAPPEDWINDOW (has WS_SYSMENU): lone VK_LMENU release enters SC_KEYMENU
     * modal loop and VK_ESCAPE exits it cleanly. */
    HWND ws = CreateWindowExW(0, L"WaveBMKeyMenu", L"km_sys", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              20, 20, 160, 120, NULL, NULL, wc.hInstance, NULL);
    SetForegroundWindow(ws);
    SetFocus(ws);
    pump_all();
    g_km_enter = g_km_exit = 0;
    send_vk(VK_LMENU, FALSE);
    pump_all();
    send_vk(VK_LMENU, TRUE);
    send_vk(VK_ESCAPE, FALSE);
    send_vk(VK_ESCAPE, TRUE);
    pump_all();
    CHECK(g_km_enter == 1 && g_km_exit == 1,
          "WS_SYSMENU lone VK_LMENU enters/exits SC_KEYMENU cleanly (enter=%d exit=%d)", g_km_enter, g_km_exit);
    DestroyWindow(ws);

    /* Same window without WS_SYSMENU: lone VK_LMENU release does NOT enter menu mode. */
    HWND wns = CreateWindowExW(0, L"WaveBMKeyMenu", L"km_nosys", (WS_OVERLAPPEDWINDOW & ~WS_SYSMENU) | WS_VISIBLE,
                               20, 20, 160, 120, NULL, NULL, wc.hInstance, NULL);
    SetForegroundWindow(wns);
    SetFocus(wns);
    pump_all();
    g_km_enter = g_km_exit = 0;
    send_vk(VK_LMENU, FALSE);
    pump_all();
    send_vk(VK_LMENU, TRUE);
    pump_all();
    CHECK(g_km_enter == 0 && g_km_exit == 0,
          "~WS_SYSMENU lone VK_LMENU does not enter menu loop (enter=%d exit=%d)", g_km_enter, g_km_exit);
    DestroyWindow(wns);

    /* After test_xproc_and_httransparent restored cursor, SendInput(MOUSEEVENTF_MOVE) over (0,0)-(200,200)
     * must queue QS_MOUSEMOVE (regression check for msgqueue.c:497). */
    HWND mw = CreateWindowExW(0, L"STATIC", L"mv", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    SetForegroundWindow(mw);
    SetFocus(mw);
    pump_all();
    GetQueueStatus(QS_ALLINPUT);
    INPUT mi;
    memset(&mi, 0, sizeof(mi));
    mi.type = INPUT_MOUSE;
    mi.mi.dx = 3;
    mi.mi.dy = 3;
    mi.mi.dwFlags = MOUSEEVENTF_MOVE;
    CHECK(SendInput(1, &mi, sizeof(mi)) == 1, "SendInput(MOUSEEVENTF_MOVE) succeeded");
    CHECK((HIWORD(GetQueueStatus(QS_MOUSEMOVE)) & QS_MOUSEMOVE) != 0,
          "SendInput(MOUSEEVENTF_MOVE) sets QS_MOUSEMOVE");
    DestroyWindow(mw);
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--shm-dirty-child") == 0)
        return run_shm_dirty_child();
    if (argc == 2 && strcmp(argv[1], "--shm-live-child") == 0)
        return run_shm_live_child();
    if (argc == 5 && strcmp(argv[1], "--xproc-child") == 0) {
        HWND fp = (HWND)(uintptr_t)_strtoui64(argv[2], NULL, 10);
        return run_xproc_child(fp, argv[3], argv[4]);
    }
    test_shm_session_reset_and_live_sharing(argv[0]);
    test_load_kbd_layout_ex();
    test_layered_sticky_clickthrough();
    test_xproc_and_httransparent(argv[0]);
    test_xthread_child_attach_and_winfo();
    test_async_xthread_fg();
    test_async_fg_3thread();
    test_wm_systimer_no_double_fire();
    test_dialog_sequences();
    test_setactive_when_not_fg_mine();
    test_clipchildren_covered_no_erase();
    test_minimize_order();
    test_setparent_visible_popup();
    test_sc_keymenu_and_mousemove_qs();

    if (g_fails) {
        fprintf(stderr, "TEST_WAVE_BM_U32_BURN2_1439 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_WAVE_BM_U32_BURN2_1439 OK\n");
    return 0;
}
