/* Regression test for PerfHunt 1 User32 / XWindow / Display / Input / HID / XInput / Comctl / UxTheme (PH1-WIN-01..12). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static LRESULT CALLBACK simple_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

/* ---- PH1-WIN-01: cross-process FindWindow/EnumWindows/EnumThreadWindows + XMQ_BOTH + xm_pool reuse ---- */
static int run_peer(const wchar_t *ev_ready_name, const wchar_t *ev_quit_name,
                    const wchar_t *cls_name, const wchar_t *top_title, const wchar_t *msg_title)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = simple_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls_name;
    RegisterClassW(&wc);

    HWND top = CreateWindowExW(0, cls_name, top_title, WS_OVERLAPPEDWINDOW,
                               10, 10, 120, 80, NULL, NULL, wc.hInstance, NULL);
    HWND msg = CreateWindowExW(0, cls_name, msg_title, 0,
                               0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    HANDLE ev_ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, ev_ready_name);
    HANDLE ev_quit = OpenEventW(SYNCHRONIZE, FALSE, ev_quit_name);
    if (top && msg && ev_ready) SetEvent(ev_ready);
    while (ev_quit && WaitForSingleObject(ev_quit, 10) == WAIT_TIMEOUT) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    if (msg) DestroyWindow(msg);
    if (top) DestroyWindow(top);
    if (ev_ready) CloseHandle(ev_ready);
    if (ev_quit) CloseHandle(ev_quit);
    return 0;
}

struct enum_ctx {
    HWND want_top;
    HWND want_msg;
    int got_top;
    int got_msg;
};
static BOOL CALLBACK enum_cb(HWND h, LPARAM lp)
{
    struct enum_ctx *c = (struct enum_ctx *)lp;
    if (h == c->want_top) c->got_top++;
    if (h == c->want_msg) c->got_msg++;
    return TRUE;
}

static void test_ph1_win_01_xproc(void)
{
    DWORD pid = GetCurrentProcessId();
    wchar_t ev_ready_name[96], ev_quit_name[96], cls[96], top_t[96], msg_t[96];
    swprintf(ev_ready_name, 96, L"Local\\ph1_win01_ready_%lu", (unsigned long)pid);
    swprintf(ev_quit_name, 96, L"Local\\ph1_win01_quit_%lu", (unsigned long)pid);
    swprintf(cls, 96, L"PH1Win01Cls_%lu", (unsigned long)pid);
    swprintf(top_t, 96, L"PH1Win01Top_%lu", (unsigned long)pid);
    swprintf(msg_t, 96, L"PH1Win01Msg_%lu", (unsigned long)pid);

    HANDLE ev_ready = CreateEventW(NULL, TRUE, FALSE, ev_ready_name);
    HANDLE ev_quit = CreateEventW(NULL, TRUE, FALSE, ev_quit_name);
    CHECK(ev_ready && ev_quit, "PH1-WIN-01: CreateEventW failed");

    wchar_t exe[MAX_PATH], cmd[1024];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, 1024, L"\"%ls\" --peer %ls %ls %ls %ls %ls", exe, ev_ready_name, ev_quit_name, cls, top_t, msg_t);
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "PH1-WIN-01: CreateProcessW peer failed (%lu)", (unsigned long)GetLastError());
    if (ok) {
        CHECK(WaitForSingleObject(ev_ready, 10000) == WAIT_OBJECT_0, "PH1-WIN-01: peer ready timeout");
        HWND ftop = FindWindowW(cls, top_t);
        HWND fmsg = FindWindowW(cls, msg_t);
        CHECK(ftop != NULL, "PH1-WIN-01: FindWindowW missed peer top-level window");
        CHECK(fmsg != NULL, "PH1-WIN-01: FindWindowW missed peer message-only window (XMQ_BOTH)");
        CHECK(ftop != fmsg, "PH1-WIN-01: top and message-only must be distinct");

        /* Win11 26100 parity (wave_1076): FindWindowExW(NULL, top_level_after, ...) must NOT match message-only windows */
        WNDCLASSW lwc = { 0 };
        lwc.lpfnWndProc = simple_wndproc;
        lwc.hInstance = GetModuleHandleW(NULL);
        lwc.lpszClassName = L"PH1Win01LocalCls";
        RegisterClassW(&lwc);
        HWND ltop = CreateWindowExW(0, lwc.lpszClassName, L"PH1Win01LocalTop", WS_OVERLAPPEDWINDOW,
                                    0, 0, 50, 50, NULL, NULL, lwc.hInstance, NULL);
        HWND lmsg = CreateWindowExW(0, lwc.lpszClassName, L"PH1Win01LocalMsg", 0,
                                    0, 0, 0, 0, HWND_MESSAGE, NULL, lwc.hInstance, NULL);
        CHECK(ltop != NULL && lmsg != NULL, "PH1-WIN-01: local parity windows failed");
        CHECK(FindWindowExW(NULL, NULL, lwc.lpszClassName, L"PH1Win01LocalMsg") == lmsg,
              "PH1-WIN-01: FindWindowExW(NULL, NULL, ...) missed local message-only window");
        CHECK(FindWindowExW(NULL, ltop, lwc.lpszClassName, L"PH1Win01LocalMsg") == NULL,
              "PH1-WIN-01: FindWindowExW(NULL, local_top, ...) must NOT match local message-only window");
        CHECK(FindWindowExW(NULL, ltop, cls, msg_t) == NULL,
              "PH1-WIN-01: FindWindowExW(NULL, local_top, ...) must NOT match foreign message-only window");
        CHECK(FindWindowExW(NULL, ftop, cls, msg_t) == NULL,
              "PH1-WIN-01: FindWindowExW(NULL, foreign_top, ...) must NOT match foreign message-only window");
        CHECK(FindWindowExW(HWND_MESSAGE, NULL, cls, msg_t) == fmsg,
              "PH1-WIN-01: FindWindowExW(HWND_MESSAGE, NULL, ...) missed foreign message-only window");
        DestroyWindow(lmsg);
        DestroyWindow(ltop);

        /* Repeated misses exercise pooled xm_pool reuse without remote thread/socket churn */
        for (int i = 0; i < 150; i++) {
            HWND miss = FindWindowW(L"NoSuchPH1Win01Class", L"NoSuchPH1Win01Title");
            CHECK(miss == NULL, "PH1-WIN-01: unexpected hit on miss %d", i);
        }

        struct enum_ctx ec = { ftop, fmsg, 0, 0 };
        CHECK(EnumWindows(enum_cb, (LPARAM)&ec), "PH1-WIN-01: EnumWindows failed");
        CHECK(ec.got_top == 1 && ec.got_msg == 0, "PH1-WIN-01: EnumWindows got_top=%d got_msg=%d", ec.got_top, ec.got_msg);

        DWORD peer_tid = GetWindowThreadProcessId(ftop, NULL);
        struct enum_ctx tec = { ftop, fmsg, 0, 0 };
        CHECK(peer_tid != 0 && EnumThreadWindows(peer_tid, enum_cb, (LPARAM)&tec), "PH1-WIN-01: EnumThreadWindows failed");
        CHECK(tec.got_top == 1 && tec.got_msg == 1, "PH1-WIN-01: EnumThreadWindows XMQ_BOTH got_top=%d got_msg=%d", tec.got_top, tec.got_msg);

        SetEvent(ev_quit);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (ev_ready) CloseHandle(ev_ready);
    if (ev_quit) CloseHandle(ev_quit);
}

/* ---- PH1-WIN-02: lock-free EnumDisplaySettings + ChangeDisplaySettings seq invalidation ---- */
static void test_ph1_win_02_display(void)
{
    DEVMODEW orig = { 0 }, dm = { 0 };
    orig.dmSize = sizeof(orig);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &orig), "PH1-WIN-02: initial ENUM_CURRENT_SETTINGS failed");
    CHECK(orig.dmPelsWidth > 0 && orig.dmPelsHeight > 0, "PH1-WIN-02: invalid initial mode %lux%lu",
          (unsigned long)orig.dmPelsWidth, (unsigned long)orig.dmPelsHeight);

    for (int i = 0; i < 2000; i++) {
        dm.dmSize = sizeof(dm);
        CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm), "PH1-WIN-02: fast ENUM_CURRENT_SETTINGS failed");
        CHECK(dm.dmPelsWidth == orig.dmPelsWidth && dm.dmPelsHeight == orig.dmPelsHeight,
              "PH1-WIN-02: mismatch on fast path");
    }
    dm.dmSize = sizeof(dm);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_REGISTRY_SETTINGS, &dm), "PH1-WIN-02: ENUM_REGISTRY_SETTINGS failed");

    DWORD mode_idx = 0;
    for (; mode_idx < 256; mode_idx++) {
        dm.dmSize = sizeof(dm);
        if (!EnumDisplaySettingsW(NULL, mode_idx, &dm)) break;
    }
    CHECK(mode_idx > 0, "PH1-WIN-02: enumerated 0 display modes");

    /* Mutate display mode & registry mode, verify cache invalidation immediately sees new values */
    DEVMODEW target = orig;
    target.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_BITSPERPEL;
    target.dmPelsWidth = (orig.dmPelsWidth == 1024 && orig.dmPelsHeight == 768) ? 800 : 1024;
    target.dmPelsHeight = (orig.dmPelsWidth == 1024 && orig.dmPelsHeight == 768) ? 600 : 768;
    target.dmBitsPerPel = 32;
    LONG r = ChangeDisplaySettingsExW(NULL, &target, NULL, CDS_UPDATEREGISTRY, NULL);
    CHECK(r == DISP_CHANGE_SUCCESSFUL, "PH1-WIN-02: ChangeDisplaySettingsExW failed (%ld)", (long)r);

    DEVMODEW cur = { 0 }, reg = { 0 };
    cur.dmSize = sizeof(cur);
    reg.dmSize = sizeof(reg);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &cur), "PH1-WIN-02: post-change current failed");
    CHECK(EnumDisplaySettingsW(NULL, ENUM_REGISTRY_SETTINGS, &reg), "PH1-WIN-02: post-change registry failed");
    CHECK(cur.dmPelsWidth == target.dmPelsWidth && cur.dmPelsHeight == target.dmPelsHeight,
          "PH1-WIN-02: stale current mode %lux%lu (want %lux%lu)",
          (unsigned long)cur.dmPelsWidth, (unsigned long)cur.dmPelsHeight,
          (unsigned long)target.dmPelsWidth, (unsigned long)target.dmPelsHeight);
    CHECK(reg.dmPelsWidth == target.dmPelsWidth && reg.dmPelsHeight == target.dmPelsHeight,
          "PH1-WIN-02: stale registry mode %lux%lu (want %lux%lu)",
          (unsigned long)reg.dmPelsWidth, (unsigned long)reg.dmPelsHeight,
          (unsigned long)target.dmPelsWidth, (unsigned long)target.dmPelsHeight);

    /* Restore original mode */
    orig.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_BITSPERPEL;
    CHECK(ChangeDisplaySettingsExW(NULL, &orig, NULL, CDS_UPDATEREGISTRY, NULL) == DISP_CHANGE_SUCCESSFUL,
          "PH1-WIN-02: restore mode failed");
    cur.dmSize = sizeof(cur);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &cur) &&
          cur.dmPelsWidth == orig.dmPelsWidth && cur.dmPelsHeight == orig.dmPelsHeight,
          "PH1-WIN-02: restored mode mismatch");
}

/* ---- PH1-WIN-03: windows_thread_exit O(1), lean destroy_children, props_free/timer/msgq gates ---- */
struct exit_thread_arg {
    const wchar_t *cls;
    HWND parent_created;
    HWND cross_child;
    HANDLE ev_ready;
    HANDLE ev_go_exit;
    int child_count;
};
static DWORD WINAPI bulk_exit_thread(void *vp)
{
    struct exit_thread_arg *a = (struct exit_thread_arg *)vp;
    HINSTANCE hi = GetModuleHandleW(NULL);
    HWND p = CreateWindowExW(0, a->cls, L"exit_parent", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, hi, NULL);
    a->parent_created = p;
    for (int i = 0; i < a->child_count; i++) {
        HWND c = CreateWindowExW(0, a->cls, L"leaf", WS_CHILD, 0, 0, 10, 10, p, NULL, hi, NULL);
        if (i == 0) SetPropW(c, L"PH1Prop", (HANDLE)(uintptr_t)0x1234);
        if (i == 1) SetTimer(c, 1, 60000, NULL);
        if (i == 2) PostMessageW(c, WM_USER + 1, 0, 0);
    }
    SetEvent(a->ev_ready);
    WaitForSingleObject(a->ev_go_exit, 5000);
    /* Exit without calling DestroyWindow: triggers windows_thread_exit + destroy_window_ms(!messages) */
    return 0;
}

static volatile LONG g_ncdestroy_seen = 0;
static LRESULT CALLBACK track_ncdestroy_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NCDESTROY) InterlockedIncrement(&g_ncdestroy_seen);
    return DefWindowProcW(h, m, w, l);
}

static volatile HWND g_timer_race_hwnd;
static volatile LONG g_timer_race_stop;
static DWORD WINAPI timer_race_setter(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_timer_race_stop, 0, 0)) {
        HWND h = (HWND)InterlockedCompareExchangePointer((PVOID volatile *)&g_timer_race_hwnd, NULL, NULL);
        if (h) SetTimer(h, 77, 10, NULL);
    }
    return 0;
}

static void test_ph1_win_03_destroy(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = simple_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"PH1Win03Cls";
    RegisterClassW(&wc);

    WNDCLASSW wc2 = wc;
    wc2.lpfnWndProc = track_ncdestroy_proc;
    wc2.lpszClassName = L"PH1Win03Cross";
    RegisterClassW(&wc2);

    /* Concurrent SetTimer / DestroyWindow race: destroyed window must never leak a live timer */
    g_timer_race_hwnd = NULL;
    g_timer_race_stop = 0;
    HANDLE tth = CreateThread(NULL, 0, timer_race_setter, NULL, 0, NULL);
    CHECK(tth != NULL, "PH1-WIN-03: timer_race_setter thread failed");
    for (int i = 0; i < 150; i++) {
        HWND tw = CreateWindowExW(0, L"PH1Win03Cls", L"t", WS_OVERLAPPEDWINDOW, 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
        InterlockedExchangePointer((PVOID volatile *)&g_timer_race_hwnd, tw);
        if ((i & 3) == 0) Sleep(0);
        DestroyWindow(tw);
        InterlockedExchangePointer((PVOID volatile *)&g_timer_race_hwnd, NULL);
    }
    InterlockedExchange(&g_timer_race_stop, 1);
    if (tth) { WaitForSingleObject(tth, 5000); CloseHandle(tth); }
    Sleep(25);
    MSG tm;
    int leaked_timers = 0;
    while (PeekMessageW(&tm, NULL, WM_TIMER, WM_TIMER, PM_REMOVE)) {
        if (tm.wParam == 77) leaked_timers++;
    }
    CHECK(leaked_timers == 0, "PH1-WIN-03: %d leaked WM_TIMERs fired after DestroyWindow", leaked_timers);

    /* Bulk normal DestroyWindow with 150 leaf children + owned popup */
    HWND parent = CreateWindowExW(0, L"PH1Win03Cls", L"p", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    HWND owned = CreateWindowExW(0, L"PH1Win03Cls", L"o", WS_POPUP, 0, 0, 50, 50, parent, NULL, wc.hInstance, NULL);
    HWND first_child = NULL;
    for (int i = 0; i < 150; i++) {
        HWND c = CreateWindowExW(0, L"PH1Win03Cls", L"c", WS_CHILD, 0, 0, 10, 10, parent, NULL, wc.hInstance, NULL);
        if (i == 0) first_child = c;
    }
    CHECK(IsWindow(parent) && IsWindow(owned) && IsWindow(first_child), "PH1-WIN-03: setup windows invalid");
    CHECK(DestroyWindow(parent), "PH1-WIN-03: DestroyWindow(parent) failed");
    CHECK(!IsWindow(parent) && !IsWindow(owned) && !IsWindow(first_child), "PH1-WIN-03: children/owned leaked after DestroyWindow");

    /* windows_thread_exit with 300 windows + cross-thread child owned by main thread */
    struct exit_thread_arg a = { 0 };
    a.cls = L"PH1Win03Cls";
    a.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    a.ev_go_exit = CreateEventW(NULL, TRUE, FALSE, NULL);
    a.child_count = 300;
    HANDLE th = CreateThread(NULL, 0, bulk_exit_thread, &a, 0, NULL);
    CHECK(th != NULL && WaitForSingleObject(a.ev_ready, 5000) == WAIT_OBJECT_0, "PH1-WIN-03: worker start failed");
    g_ncdestroy_seen = 0;
    a.cross_child = CreateWindowExW(0, L"PH1Win03Cross", L"xc", WS_CHILD | WS_VISIBLE,
                                    0, 0, 20, 20, a.parent_created, NULL, wc.hInstance, NULL);
    CHECK(a.cross_child != NULL, "PH1-WIN-03: cross-thread child creation failed");
    SetEvent(a.ev_go_exit);
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "PH1-WIN-03: bulk_exit_thread timeout");
    CloseHandle(th);
    CloseHandle(a.ev_ready);
    CloseHandle(a.ev_go_exit);
    CHECK(!IsWindow(a.parent_created), "PH1-WIN-03: exited thread parent still alive");
    /* Pump messages on main thread so cross-thread child teardown completes */
    for (int i = 0; i < 50 && IsWindow(a.cross_child); i++) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        Sleep(1);
    }
    CHECK(!IsWindow(a.cross_child) && g_ncdestroy_seen == 1,
          "PH1-WIN-03: cross-thread child not destroyed (alive=%d ncdestroy=%ld)",
          IsWindow(a.cross_child), (long)g_ncdestroy_seen);
}

/* ---- PH1-WIN-04: SetWindowPos/set_zorder owned == 0 fast path, owned_by O(K), indirect owner fallback ---- */
static void test_ph1_win_04_swp_owned(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = simple_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"PH1Win04Cls";
    RegisterClassW(&wc);

    /* 1. owned == 0 fast path + zero-alloc SetWindowPos */
    HWND plain[40];
    for (int i = 0; i < 40; i++)
        plain[i] = CreateWindowExW(0, L"PH1Win04Cls", L"p", WS_OVERLAPPEDWINDOW, 10 + i, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    for (int i = 0; i < 1000; i++) {
        HWND h = plain[i % 40];
        CHECK(SetWindowPos(h, HWND_TOP, 20 + (i & 31), 20, 110, 110, SWP_NOACTIVATE), "PH1-WIN-04: plain SWP failed");
    }
    for (int i = 0; i < 40; i++) DestroyWindow(plain[i]);

    /* 2. Owner A with popups B1, B2, and chained C owned by B1 */
    HWND a = CreateWindowExW(0, L"PH1Win04Cls", L"A", WS_OVERLAPPEDWINDOW, 10, 10, 120, 120, NULL, NULL, wc.hInstance, NULL);
    HWND child_a = CreateWindowExW(0, L"PH1Win04Cls", L"chA", WS_CHILD, 0, 0, 40, 40, a, NULL, wc.hInstance, NULL);
    HWND b1 = CreateWindowExW(0, L"PH1Win04Cls", L"B1", WS_POPUP, 20, 20, 60, 60, a, NULL, wc.hInstance, NULL);
    HWND b2 = CreateWindowExW(0, L"PH1Win04Cls", L"B2", WS_POPUP, 30, 30, 60, 60, a, NULL, wc.hInstance, NULL);
    HWND c1 = CreateWindowExW(0, L"PH1Win04Cls", L"C1", WS_POPUP, 40, 40, 40, 40, b1, NULL, wc.hInstance, NULL);

    CHECK(SetWindowPos(a, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "PH1-WIN-04: A topmost");
    CHECK((GetWindowLongW(a, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0, "PH1-WIN-04: A missing TOPMOST");
    CHECK((GetWindowLongW(b1, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0, "PH1-WIN-04: B1 missing TOPMOST");
    CHECK((GetWindowLongW(b2, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0, "PH1-WIN-04: B2 missing TOPMOST");
    CHECK((GetWindowLongW(c1, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0, "PH1-WIN-04: chained C1 missing TOPMOST");

    CHECK(SetWindowPos(a, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "PH1-WIN-04: A notopmost");
    CHECK((GetWindowLongW(b1, GWL_EXSTYLE) & WS_EX_TOPMOST) == 0, "PH1-WIN-04: B1 still TOPMOST");
    CHECK((GetWindowLongW(c1, GWL_EXSTYLE) & WS_EX_TOPMOST) == 0, "PH1-WIN-04: C1 still TOPMOST");

    /* 3. Indirect owner edge case: GWLP_HWNDPARENT pointing to a child window */
    HWND ind = CreateWindowExW(0, L"PH1Win04Cls", L"IND", WS_POPUP, 50, 50, 40, 40, NULL, NULL, wc.hInstance, NULL);
    SetWindowLongPtrW(ind, GWLP_HWNDPARENT, (LONG_PTR)child_a);
    CHECK(SetWindowPos(a, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "PH1-WIN-04: indirect topmost");
    CHECK((GetWindowLongW(ind, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0, "PH1-WIN-04: indirect child-owned popup missed TOPMOST");

    DestroyWindow(ind);
    DestroyWindow(a);
    CHECK(!IsWindow(b1) && !IsWindow(b2) && !IsWindow(c1), "PH1-WIN-04: owned popups not destroyed with A");
}

/* ---- PH1-WIN-06 & PH1-WIN-10: cursor/mouse_move_record + WindowFromPoint miss fast path ---- */
static void test_ph1_win_06_10_cursor_wfp(void)
{
    CHECK(SetCursorPos(123, 234), "PH1-WIN-06: SetCursorPos failed");
    POINT pt = { 0, 0 };
    CHECK(GetCursorPos(&pt) && pt.x == 123 && pt.y == 234, "PH1-WIN-06: GetCursorPos (%ld,%ld)", (long)pt.x, (long)pt.y);

    /* WindowFromPoint miss fast path (foreign_parent_child_count == 0) */
    POINT far_pt = { 30000, 30000 };
    for (int i = 0; i < 1000; i++)
        CHECK(WindowFromPoint(far_pt) == NULL, "PH1-WIN-10: expected NULL at far point");

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = simple_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"PH1Win10Cls";
    RegisterClassW(&wc);
    HWND w = CreateWindowExW(0, L"PH1Win10Cls", L"wfp", WS_POPUP | WS_VISIBLE,
                             400, 300, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL, "PH1-WIN-10: CreateWindowExW failed");
    POINT hit_pt = { 450, 350 };
    CHECK(WindowFromPoint(hit_pt) == w, "PH1-WIN-10: WindowFromPoint missed visible window");
    DestroyWindow(w);
}

/* ---- PH1-WIN-08: comctl32 SubclassTlsCache + single-lock subclass_wndproc ---- */
static int g_sub_hits[3];
static LRESULT CALLBACK sub_proc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    if (m == WM_USER + 42 && id < 3) {
        g_sub_hits[id]++;
        if (w == 999 && id == 2) {
            /* Self-remove during callback */
            RemoveWindowSubclass(h, sub_proc, 2);
        }
        return DefSubclassProc(h, m, w, l) + (LRESULT)ref;
    }
    return DefSubclassProc(h, m, w, l);
}

static void test_ph1_win_08_subclass(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = simple_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"PH1Win08Cls";
    RegisterClassW(&wc);

    HWND w = CreateWindowExW(0, L"PH1Win08Cls", L"sub", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL, "PH1-WIN-08: CreateWindow failed");
    memset(g_sub_hits, 0, sizeof(g_sub_hits));
    CHECK(SetWindowSubclass(w, sub_proc, 0, 10), "PH1-WIN-08: SetWindowSubclass 0");
    CHECK(SetWindowSubclass(w, sub_proc, 1, 20), "PH1-WIN-08: SetWindowSubclass 1");
    CHECK(SetWindowSubclass(w, sub_proc, 2, 30), "PH1-WIN-08: SetWindowSubclass 2");

    for (int i = 0; i < 2000; i++) {
        LRESULT r = SendMessageW(w, WM_USER + 42, 0, 0);
        CHECK(r == 60, "PH1-WIN-08: expected 60 got %ld at %d", (long)r, i);
    }
    CHECK(g_sub_hits[0] == 2000 && g_sub_hits[1] == 2000 && g_sub_hits[2] == 2000, "PH1-WIN-08: hit counts wrong");

    /* Self-remove id 2 during message */
    CHECK(SendMessageW(w, WM_USER + 42, 999, 0) == 60, "PH1-WIN-08: self-remove call result");
    CHECK(SendMessageW(w, WM_USER + 42, 0, 0) == 30, "PH1-WIN-08: post-remove result should be 30");

    /* Remove all, verify restored, then re-subclass same HWND (TLS cache must not stay stale!) */
    CHECK(RemoveWindowSubclass(w, sub_proc, 0), "PH1-WIN-08: remove 0");
    CHECK(RemoveWindowSubclass(w, sub_proc, 1), "PH1-WIN-08: remove 1");
    CHECK(SendMessageW(w, WM_USER + 42, 0, 0) == 0, "PH1-WIN-08: unsubclassed window should return 0");

    CHECK(SetWindowSubclass(w, sub_proc, 0, 77), "PH1-WIN-08: re-subclass failed");
    CHECK(SendMessageW(w, WM_USER + 42, 0, 0) == 77, "PH1-WIN-08: re-subclassed window returned wrong value");

    DestroyWindow(w);
}

/* ---- PH1-WIN-09: comctl32 ImageList O(N) atlas rebuild + cached mask draw_one_dib32 ---- */
static void test_ph1_win_09_imagelist(void)
{
    const int N = 32, CX = 16, CY = 16;
    HIMAGELIST il = ImageList_Create(CX, CY, ILC_COLOR32 | ILC_MASK, N, 4);
    CHECK(il != NULL, "PH1-WIN-09: ImageList_Create failed");

    BITMAPINFO bi = { 0 };
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = N * CX;
    bi.bmiHeader.biHeight = -CY;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    uint32_t *px = NULL;
    HBITMAP hbm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    CHECK(hbm && px, "PH1-WIN-09: CreateDIBSection strip failed");

    /* Monochrome mask: top half opaque (0), bottom half transparent (1) */
    int mstride = ((N * CX + 15) / 16) * 2;
    uint8_t *mbits = (uint8_t *)calloc((size_t)CY, (size_t)mstride);
    for (int y = CY / 2; y < CY; y++) memset(mbits + y * mstride, 0xFF, (size_t)mstride);
    HBITMAP hmask = CreateBitmap(N * CX, CY, 1, 1, mbits);
    free(mbits);
    CHECK(hmask != NULL, "PH1-WIN-09: CreateBitmap mask failed");

    for (int k = 0; k < N; k++) {
        uint32_t color = 0x00000000u | ((uint32_t)(k * 7 + 16) << 16) | 0x00004080u; /* alpha=0 -> non-alpha masked 32bpp */
        for (int y = 0; y < CY; y++)
            for (int x = 0; x < CX; x++)
                px[y * (N * CX) + k * CX + x] = color;
    }

    int idx0 = ImageList_Add(il, hbm, hmask);
    CHECK(idx0 == 0 && ImageList_GetImageCount(il) == N, "PH1-WIN-09: ImageList_Add count=%d", ImageList_GetImageCount(il));
    DeleteObject(hbm);
    DeleteObject(hmask);

    /* Trigger il_rebuild_atlas and verify atlas pixels */
    IMAGEINFO ii = { 0 };
    CHECK(ImageList_GetImageInfo(il, N - 1, &ii) && ii.hbmImage != NULL, "PH1-WIN-09: GetImageInfo failed");

    /* Draw masked icons onto a 32bpp DIB DC repeatedly (exercises strip::mask_bits cache) */
    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO dbi = bi;
    dbi.bmiHeader.biWidth = CX;
    dbi.bmiHeader.biHeight = -CY;
    uint32_t *dpx = NULL;
    HBITMAP dbmp = CreateDIBSection(dc, &dbi, DIB_RGB_COLORS, (void **)&dpx, NULL, 0);
    HGDIOBJ old = SelectObject(dc, dbmp);
    for (int round = 0; round < 3; round++) {
        for (int k = 0; k < N; k++) {
            for (int i = 0; i < CX * CY; i++) dpx[i] = 0x00112233u;
            CHECK(ImageList_DrawEx(il, k, dc, 0, 0, CX, CY, CLR_NONE, CLR_NONE, ILD_TRANSPARENT),
                  "PH1-WIN-09: DrawEx failed k=%d", k);
            uint32_t expect_top = ((uint32_t)(k * 7 + 16) << 16) | 0x00004080u;
            CHECK((dpx[2 * CX + 2] & 0x00FFFFFFu) == expect_top,
                  "PH1-WIN-09: opaque pixel mismatch k=%d got=0x%08x want=0x%08x", k, dpx[2 * CX + 2], expect_top);
            CHECK((dpx[(CY - 2) * CX + 2] & 0x00FFFFFFu) == 0x00112233u,
                  "PH1-WIN-09: masked pixel overwritten k=%d got=0x%08x", k, dpx[(CY - 2) * CX + 2]);
        }
    }
    SelectObject(dc, old);
    DeleteObject(dbmp);
    DeleteDC(dc);
    ImageList_Destroy(il);
}

/* ---- PH1-WIN-12: uxtheme O(1) ux_live_themes & paint_live + single-ref DrawThemeBackground ---- */
typedef HANDLE (WINAPI *pOpenThemeData_t)(HWND, LPCWSTR);
typedef HRESULT (WINAPI *pCloseThemeData_t)(HANDLE);
typedef HRESULT (WINAPI *pDrawThemeBackground_t)(HANDLE, HDC, int, int, const RECT *, const RECT *);
typedef HANDLE (WINAPI *pBeginBufferedPaint_t)(HDC, const RECT *, int, const void *, HDC *);
typedef HRESULT (WINAPI *pEndBufferedPaint_t)(HANDLE, BOOL);

static void test_ph1_win_12_uxtheme(void)
{
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    CHECK(ux != NULL, "PH1-WIN-12: LoadLibrary uxtheme.dll failed");
    if (!ux) return;
    pOpenThemeData_t pOpen = (pOpenThemeData_t)GetProcAddress(ux, "OpenThemeData");
    pCloseThemeData_t pClose = (pCloseThemeData_t)GetProcAddress(ux, "CloseThemeData");
    pDrawThemeBackground_t pDraw = (pDrawThemeBackground_t)GetProcAddress(ux, "DrawThemeBackground");
    pBeginBufferedPaint_t pBegin = (pBeginBufferedPaint_t)GetProcAddress(ux, "BeginBufferedPaint");
    pEndBufferedPaint_t pEnd = (pEndBufferedPaint_t)GetProcAddress(ux, "EndBufferedPaint");
    CHECK(pOpen && pClose && pDraw && pBegin && pEnd, "PH1-WIN-12: missing uxtheme exports");
    if (!pOpen || !pClose || !pDraw || !pBegin || !pEnd) { FreeLibrary(ux); return; }

    HANDLE themes[128];
    for (int i = 0; i < 128; i++) {
        themes[i] = pOpen(NULL, L"Button");
        CHECK(themes[i] != NULL, "PH1-WIN-12: OpenThemeData %d failed", i);
    }

    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(dc, 64, 64);
    HGDIOBJ old = SelectObject(dc, bmp);
    RECT r = { 0, 0, 32, 24 }, clip = { 2, 2, 30, 22 };
    for (int i = 0; i < 128; i++) {
        CHECK(pDraw(themes[i], dc, 1, 1, &r, &clip) == S_OK, "PH1-WIN-12: DrawThemeBackground(clip) %d failed", i);
        CHECK(pDraw(themes[i], dc, 1, 1, &r, NULL) == S_OK, "PH1-WIN-12: DrawThemeBackground(NULL) %d failed", i);
    }
    /* Error precedence: invalid HTHEME + bad clip ptr must return E_HANDLE, not E_POINTER */
    CHECK(pDraw((HANDLE)(uintptr_t)0xdeadbeef, dc, 1, 1, &r, (const RECT *)(uintptr_t)0x10) == E_HANDLE,
          "PH1-WIN-12: invalid HTHEME + bad clip must return E_HANDLE");
    CHECK(pDraw(themes[0], dc, 1, 1, &r, (const RECT *)(uintptr_t)0x10) == E_POINTER,
          "PH1-WIN-12: valid HTHEME + bad clip must return E_POINTER");

    HANDLE pbufs[32];
    for (int i = 0; i < 32; i++) {
        HDC mem = NULL;
        pbufs[i] = pBegin(dc, &r, 2 /* BPBF_TOPDOWNDIB */, NULL, &mem);
        CHECK(pbufs[i] != NULL && mem != NULL, "PH1-WIN-12: BeginBufferedPaint %d failed", i);
    }
    for (int i = 0; i < 32; i++) {
        CHECK(pEnd(pbufs[i], TRUE) == S_OK, "PH1-WIN-12: EndBufferedPaint %d failed", i);
    }

    for (int i = 0; i < 128; i++) {
        CHECK(pClose(themes[i]) == S_OK, "PH1-WIN-12: CloseThemeData %d failed", i);
        CHECK(pClose(themes[i]) == E_HANDLE, "PH1-WIN-12: double CloseThemeData %d must return E_HANDLE", i);
    }
    SelectObject(dc, old);
    DeleteObject(bmp);
    DeleteDC(dc);
    FreeLibrary(ux);
}

int main(void)
{
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv && argc >= 7 && wcscmp(argv[1], L"--peer") == 0) {
        int rc = run_peer(argv[2], argv[3], argv[4], argv[5], argv[6]);
        LocalFree(argv);
        return rc;
    }
    if (argv) LocalFree(argv);

    test_ph1_win_01_xproc();
    test_ph1_win_02_display();
    test_ph1_win_03_destroy();
    test_ph1_win_04_swp_owned();
    test_ph1_win_06_10_cursor_wfp();
    test_ph1_win_08_subclass();
    test_ph1_win_09_imagelist();
    test_ph1_win_12_uxtheme();

    if (g_fails == 0) printf("TEST_PH1_WIN_P1_1440 OK\n");
    else printf("TEST_PH1_WIN_P1_1440 FAILED (%d)\n", g_fails);
    return g_fails ? 1 : 0;
}
