/* Regression test for SIB-FIBER-EXIT-02, SIB-FIBER-EXIT-04, and SIB-FIBER-EXIT-06:
 *  1. SIB-FIBER-EXIT-02 (menu): OS-thread-scoped active menu tracker per tt_msgq:
 *     - Same-thread fiber switch inside TrackPopupMenuEx preserves EndMenu, GetGUIThreadInfo,
 *       MN_GETHMENU, GetMenuBarInfo, ERROR_POPUP_ALREADY_ACTIVE, and SetCapture menu guard.
 *     - Off-fiber ExitThread & TerminateThread clear menu_mode_tid/menu_mode_flags and popup m->wnd
 *       while parked fiber remains alive until DeleteFiber.
 *  2. SIB-FIBER-EXIT-04 (user32 DPI): OS-thread thread_dpi_ctx:
 *     - SetThreadDpiAwarenessContext / GetThreadDpiAwarenessContext persist across SwitchToFiber
 *       on the same OS thread.
 *     - Cross-thread fiber migration inside call_proc_in_other_ctx (normal return & longjmp)
 *       never clobbers the destination thread's DPI context.
 *  3. SIB-FIBER-EXIT-06 (user32 input source): OS-thread GetCurrentInputMessageSource:
 *     - Same-thread fiber switch inside dispatched SendInput message sees IMDT_KEYBOARD/IMO_INJECTED
 *       and nested SendMessageW temporarily resets and restores it.
 *     - Cross-thread fiber migration inside input_src_scope (normal return & longjmp)
 *       never clobbers the destination thread's active input message source.
 */
#include <windows.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); g_fails++; } } while (0)

#ifndef MN_GETHMENU
#define MN_GETHMENU 0x01E1
#endif
#ifndef ERROR_POPUP_ALREADY_ACTIVE
#define ERROR_POPUP_ALREADY_ACTIVE 1446
#endif
#ifndef GUI_INMENUMODE
#define GUI_INMENUMODE 0x00000004
#endif
#ifndef GUI_POPUPMENUMODE
#define GUI_POPUPMENUMODE 0x00000010
#endif

typedef struct {
    DWORD deviceType;
    DWORD originId;
} IMS_;

enum {
    IMDT_UNAVAILABLE_ = 0,
    IMDT_KEYBOARD_    = 1,
    IMO_UNAVAILABLE_  = 0,
    IMO_INJECTED_     = 2,
};

typedef HANDLE (WINAPI *set_tdpi_t)(HANDLE);
typedef HANDLE (WINAPI *get_tdpi_t)(void);
typedef BOOL (WINAPI *eq_dpi_t)(HANDLE, HANDLE);
typedef BOOL (WINAPI *get_ims_t)(IMS_ *);

static set_tdpi_t pSetThreadDpiAwarenessContext;
static get_tdpi_t pGetThreadDpiAwarenessContext;
static eq_dpi_t pAreDpiAwarenessContextsEqual;
static get_ims_t pGetCurrentInputMessageSource;

#define DPI_CTX_UNAWARE_ ((HANDLE)(INT_PTR)-1)
#define DPI_CTX_PMV1_    ((HANDLE)(INT_PTR)-3)
#define DPI_CTX_PMV2_    ((HANDLE)(INT_PTR)-4)

/* ================================================================== 1. SIB-FIBER-EXIT-02 (Menu) */

static void *volatile g_m1a_f1;
static void *volatile g_m1a_f2;
static HWND g_m1a_owner;
static HWND g_m1a_popup;
static HMENU g_m1a_hm;
static volatile int g_m1a_idle_ran;
static volatile int g_m1a_f2_ran;
static volatile DWORD g_m1a_tid;

static void WINAPI m1a_f2_proc(void *p)
{
    (void)p;
    g_m1a_f2_ran = 1;

    /* 1. GetGUIThreadInfo sees GUI_INMENUMODE | GUI_POPUPMENUMODE */
    GUITHREADINFO gti;
    memset(&gti, 0, sizeof gti);
    gti.cbSize = sizeof gti;
    CHECK(GetGUIThreadInfo(g_m1a_tid, &gti));
    CHECK((gti.flags & (GUI_INMENUMODE | GUI_POPUPMENUMODE)) == (GUI_INMENUMODE | GUI_POPUPMENUMODE));

    /* 2. #32768 MN_GETHMENU returns the popup HMENU */
    HMENU got_hm = (HMENU)SendMessageW(g_m1a_popup, MN_GETHMENU, 0, 0);
    CHECK(got_hm == g_m1a_hm);

    /* 3. GetMenuBarInfo on popup #32768 reports hMenu + fFocused */
    MENUBARINFO mbi;
    memset(&mbi, 0, sizeof mbi);
    mbi.cbSize = sizeof mbi;
    CHECK(GetMenuBarInfo(g_m1a_popup, OBJID_CLIENT, 0, &mbi));
    CHECK(mbi.hMenu == g_m1a_hm);
    CHECK((mbi.fFocused & 1) != 0);

    /* 4. Reentrant TrackPopupMenuEx must fail with ERROR_POPUP_ALREADY_ACTIVE */
    SetLastError(0);
    CHECK(!TrackPopupMenuEx(g_m1a_hm, TPM_RETURNCMD, 0, 0, g_m1a_owner, NULL));
    CHECK(GetLastError() == ERROR_POPUP_ALREADY_ACTIVE);

    /* 5. SetCapture must be blocked by tt_menu_in_mode() */
    CHECK(SetCapture(g_m1a_owner) == NULL);

    /* 6. EndMenu on sibling fiber must dismiss Fiber 1's modal menu */
    CHECK(EndMenu());

    SwitchToFiber(g_m1a_f1);
}

static LRESULT CALLBACK m1a_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ENTERIDLE && wp == MSGF_MENU && lp != 0 && !g_m1a_idle_ran) {
        g_m1a_idle_ran = 1;
        g_m1a_popup = (HWND)lp;
        g_m1a_f1 = GetCurrentFiber();
        g_m1a_f2 = CreateFiber(0, m1a_f2_proc, NULL);
        CHECK(g_m1a_f2 != NULL);
        if (g_m1a_f2) {
            SwitchToFiber(g_m1a_f2);
            DeleteFiber(g_m1a_f2);
            g_m1a_f2 = NULL;
        }
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_menu_same_thread_fiber(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = m1a_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"SibFiberExit1Menu1A";
    CHECK(RegisterClassW(&wc) != 0);

    void *main_f = ConvertThreadToFiber(NULL);
    CHECK(main_f != NULL);

    g_m1a_tid = GetCurrentThreadId();
    g_m1a_idle_ran = 0;
    g_m1a_f2_ran = 0;
    g_m1a_owner = CreateWindowExW(0, L"SibFiberExit1Menu1A", L"m1a", WS_OVERLAPPEDWINDOW,
                                  0, 0, 120, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(g_m1a_owner != NULL);
    g_m1a_hm = CreatePopupMenu();
    CHECK(g_m1a_hm != NULL);
    CHECK(AppendMenuW(g_m1a_hm, MF_STRING, 1001, L"Alpha"));
    CHECK(AppendMenuW(g_m1a_hm, MF_STRING, 1002, L"Beta"));

    /* TrackPopupMenuEx should exit promptly because sibling fiber called EndMenu() */
    TrackPopupMenuEx(g_m1a_hm, TPM_RETURNCMD, 20, 20, g_m1a_owner, NULL);
    CHECK(g_m1a_idle_ran == 1);
    CHECK(g_m1a_f2_ran == 1);

    GUITHREADINFO gti;
    memset(&gti, 0, sizeof gti);
    gti.cbSize = sizeof gti;
    CHECK(GetGUIThreadInfo(g_m1a_tid, &gti));
    CHECK((gti.flags & (GUI_INMENUMODE | GUI_POPUPMENUMODE)) == 0);

    DestroyMenu(g_m1a_hm);
    DestroyWindow(g_m1a_owner);
    CHECK(ConvertFiberToThread());
}

struct menu_exit_ctx {
    void *volatile main_f;
    void *volatile work_f;
    HMENU hm;
    DWORD tid;
    int terminate_mode;
    HANDLE ev_ready;
    volatile int parked;
};

static struct menu_exit_ctx g_mexit;

static LRESULT CALLBACK mexit_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ENTERIDLE && wp == MSGF_MENU && lp != 0 && !g_mexit.parked) {
        /* While open, GetMenuItemRect(NULL, hm, 0, &rc) must succeed and GUI_INMENUMODE must be set */
        RECT rc = { 0 };
        CHECK(GetMenuItemRect(NULL, g_mexit.hm, 0, &rc));
        GUITHREADINFO gti;
        memset(&gti, 0, sizeof gti);
        gti.cbSize = sizeof gti;
        CHECK(GetGUIThreadInfo(g_mexit.tid, &gti));
        CHECK((gti.flags & (GUI_INMENUMODE | GUI_POPUPMENUMODE)) == (GUI_INMENUMODE | GUI_POPUPMENUMODE));

        g_mexit.parked = 1;
        /* Switch back to primary fiber; thread will ExitThread or be TerminateThread'd off-fiber */
        SwitchToFiber(g_mexit.main_f);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void WINAPI mexit_work_proc(void *p)
{
    (void)p;
    HWND hw = CreateWindowExW(0, L"SibFiberExit1MenuExit", L"me", WS_OVERLAPPEDWINDOW,
                              0, 0, 120, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL);
    TrackPopupMenuEx(g_mexit.hm, TPM_RETURNCMD, 20, 20, hw, NULL);
    SwitchToFiber(g_mexit.main_f);
}

static DWORD WINAPI mexit_thread(void *p)
{
    (void)p;
    g_mexit.tid = GetCurrentThreadId();
    g_mexit.main_f = ConvertThreadToFiber(NULL);
    CHECK(g_mexit.main_f != NULL);
    g_mexit.work_f = CreateFiber(0, mexit_work_proc, NULL);
    CHECK(g_mexit.work_f != NULL);
    if (g_mexit.main_f && g_mexit.work_f)
        SwitchToFiber(g_mexit.work_f);

    if (g_mexit.terminate_mode) {
        SetEvent(g_mexit.ev_ready);
        Sleep(60000);
    }
    /* Exit on main_f while work_f is still parked inside TrackPopupMenuEx! */
    CHECK(ConvertFiberToThread());
    return 0;
}

static void test_menu_off_fiber_exit(int terminate_mode)
{
    static ATOM cls;
    if (!cls) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = mexit_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"SibFiberExit1MenuExit";
        cls = RegisterClassW(&wc);
        CHECK(cls != 0);
    }

    memset(&g_mexit, 0, sizeof g_mexit);
    g_mexit.terminate_mode = terminate_mode;
    g_mexit.hm = CreatePopupMenu();
    CHECK(g_mexit.hm != NULL);
    CHECK(AppendMenuW(g_mexit.hm, MF_STRING, 2001, L"Item"));
    if (terminate_mode)
        g_mexit.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);

    HANDLE th = CreateThread(NULL, 0, mexit_thread, NULL, 0, NULL);
    CHECK(th != NULL);

    if (terminate_mode) {
        CHECK(WaitForSingleObject(g_mexit.ev_ready, 15000) == WAIT_OBJECT_0);
        CHECK(TerminateThread(th, 0));
    }
    CHECK(WaitForSingleObject(th, 15000) == WAIT_OBJECT_0);
    CloseHandle(th);
    if (g_mexit.ev_ready) CloseHandle(g_mexit.ev_ready);
    CHECK(g_mexit.parked == 1);

    /* BEFORE DeleteFiber(work_f): menu_mode_tid/flags and popup m->wnd must ALREADY be cleared! */
    GUITHREADINFO gti;
    memset(&gti, 0, sizeof gti);
    gti.cbSize = sizeof gti;
    /* GetGUIThreadInfo(0) queries foreground/global, and GetGUIThreadInfo(dead_tid) or a new thread must not see stuck flags */
    if (GetGUIThreadInfo(g_mexit.tid, &gti))
        CHECK((gti.flags & (GUI_INMENUMODE | GUI_POPUPMENUMODE)) == 0);
    memset(&gti, 0, sizeof gti);
    gti.cbSize = sizeof gti;
    if (GetGUIThreadInfo(0, &gti))
        CHECK((gti.flags & (GUI_INMENUMODE | GUI_POPUPMENUMODE)) == 0);

    /* Popup m->wnd must be NULL, so GetMenuItemRect(NULL, hm, 0, &rc) returns FALSE (not dangling HWND) */
    RECT rc = { 0 };
    CHECK(!GetMenuItemRect(NULL, g_mexit.hm, 0, &rc));

    /* Deleting the parked fiber afterwards must succeed cleanly */
    void *mf = ConvertThreadToFiber(NULL);
    CHECK(mf != NULL);
    if (g_mexit.work_f) {
        DeleteFiber(g_mexit.work_f);
        g_mexit.work_f = NULL;
    }
    CHECK(ConvertFiberToThread());
    DestroyMenu(g_mexit.hm);
}

/* ================================================================== 2. SIB-FIBER-EXIT-04 (DPI) */

static void *volatile g_dpi_f1;
static void *volatile g_dpi_f2;
static volatile int g_dpi_f2_ran;

static void WINAPI dpi_f2_proc(void *p)
{
    (void)p;
    g_dpi_f2_ran = 1;
    HANDLE cur = pGetThreadDpiAwarenessContext();
    CHECK(pAreDpiAwarenessContextsEqual(cur, DPI_CTX_PMV2_));
    /* Changing DPI context on Fiber 2 must persist back to Fiber 1 (OS-thread-scoped) */
    HANDLE prev = pSetThreadDpiAwarenessContext(DPI_CTX_UNAWARE_);
    CHECK(prev != NULL && pAreDpiAwarenessContextsEqual(prev, DPI_CTX_PMV2_));
    CHECK(pAreDpiAwarenessContextsEqual(pGetThreadDpiAwarenessContext(), DPI_CTX_UNAWARE_));
    SwitchToFiber(g_dpi_f1);
}

static void test_dpi_same_thread_fiber(void)
{
    HANDLE orig = pSetThreadDpiAwarenessContext(DPI_CTX_PMV2_);
    CHECK(orig != NULL);
    CHECK(pAreDpiAwarenessContextsEqual(pGetThreadDpiAwarenessContext(), DPI_CTX_PMV2_));

    g_dpi_f1 = ConvertThreadToFiber(NULL);
    CHECK(g_dpi_f1 != NULL);
    g_dpi_f2_ran = 0;
    g_dpi_f2 = CreateFiber(0, dpi_f2_proc, NULL);
    CHECK(g_dpi_f2 != NULL);
    if (g_dpi_f1 && g_dpi_f2) {
        SwitchToFiber(g_dpi_f2);
        DeleteFiber(g_dpi_f2);
        g_dpi_f2 = NULL;
    }
    CHECK(g_dpi_f2_ran == 1);
    /* Fiber 1 must now see DPI_CTX_UNAWARE_ set by Fiber 2 */
    CHECK(pAreDpiAwarenessContextsEqual(pGetThreadDpiAwarenessContext(), DPI_CTX_UNAWARE_));

    CHECK(ConvertFiberToThread());
    CHECK(pSetThreadDpiAwarenessContext(orig) != NULL);
}

struct dpi_mig_ctx {
    void *volatile main_a;
    void *volatile main_b;
    void *volatile work_f;
    int do_longjmp;
    volatile int wndproc_ran;
    volatile int resumed_b;
    jmp_buf jbuf;
};

static struct dpi_mig_ctx g_dm;

static LRESULT CALLBACK dpi_mig_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_APP + 10) {
        g_dm.wndproc_ran = 1;
        /* Inside PMV2 window's proc on Thread A: thread DPI context was switched from UNAWARE to PMV2 */
        CHECK(pAreDpiAwarenessContextsEqual(pGetThreadDpiAwarenessContext(), DPI_CTX_PMV2_));
        /* Park back to Thread A's main fiber; Thread A exits and Thread B resumes us */
        SwitchToFiber(g_dm.main_a);
        g_dm.resumed_b = 1;
        /* Now on Thread B, whose DPI context is PMV1 */
        CHECK(pAreDpiAwarenessContextsEqual(pGetThreadDpiAwarenessContext(), DPI_CTX_PMV1_));
        if (g_dm.do_longjmp)
            longjmp(g_dm.jbuf, 1);
        return 0x42;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void WINAPI dpi_mig_work(void *p)
{
    (void)p;
    HANDLE old = pSetThreadDpiAwarenessContext(DPI_CTX_PMV2_);
    HWND hw = CreateWindowExW(0, L"SibFiberExit1DpiMig", L"d", WS_OVERLAPPEDWINDOW,
                              0, 0, 60, 60, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL);
    pSetThreadDpiAwarenessContext(DPI_CTX_UNAWARE_);

    if (g_dm.do_longjmp) {
        if (setjmp(g_dm.jbuf) == 0)
            SendMessageW(hw, WM_APP + 10, 0, 0);
    } else {
        LRESULT r = SendMessageW(hw, WM_APP + 10, 0, 0);
        CHECK(r == 0x42);
    }
    /* On Thread B after returning/longjmping from call_proc_in_other_ctx:
     * Thread B's PMV1 context MUST NOT have been overwritten with Thread A's UNAWARE! */
    CHECK(pAreDpiAwarenessContextsEqual(pGetThreadDpiAwarenessContext(), DPI_CTX_PMV1_));
    (void)old;
    SwitchToFiber(g_dm.main_b);
}

static DWORD WINAPI dpi_mig_ta(void *p)
{
    (void)p;
    g_dm.main_a = ConvertThreadToFiber(NULL);
    g_dm.work_f = CreateFiber(0, dpi_mig_work, NULL);
    SwitchToFiber(g_dm.work_f);
    CHECK(ConvertFiberToThread());
    return 0;
}

static DWORD WINAPI dpi_mig_tb(void *p)
{
    (void)p;
    CHECK(pSetThreadDpiAwarenessContext(DPI_CTX_PMV1_) != NULL);
    g_dm.main_b = ConvertThreadToFiber(NULL);
    SwitchToFiber(g_dm.work_f);
    /* Still PMV1 after work_f finished */
    CHECK(pAreDpiAwarenessContextsEqual(pGetThreadDpiAwarenessContext(), DPI_CTX_PMV1_));
    DeleteFiber(g_dm.work_f);
    g_dm.work_f = NULL;
    CHECK(ConvertFiberToThread());
    return 0;
}

static void test_dpi_cross_thread_migration(int do_longjmp)
{
    static ATOM cls;
    if (!cls) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = dpi_mig_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"SibFiberExit1DpiMig";
        cls = RegisterClassW(&wc);
        CHECK(cls != 0);
    }
    memset(&g_dm, 0, sizeof g_dm);
    g_dm.do_longjmp = do_longjmp;

    HANDLE ta = CreateThread(NULL, 0, dpi_mig_ta, NULL, 0, NULL);
    CHECK(ta != NULL && WaitForSingleObject(ta, 15000) == WAIT_OBJECT_0);
    CloseHandle(ta);
    CHECK(g_dm.wndproc_ran == 1);

    HANDLE tb = CreateThread(NULL, 0, dpi_mig_tb, NULL, 0, NULL);
    CHECK(tb != NULL && WaitForSingleObject(tb, 15000) == WAIT_OBJECT_0);
    CloseHandle(tb);
    CHECK(g_dm.resumed_b == 1);
}

/* ================================================================== 3. SIB-FIBER-EXIT-06 (Input Source) */

static void *volatile g_ims_f1;
static void *volatile g_ims_f2;
static HWND g_ims_hwnd;
static volatile int g_ims_key_ran;
static volatile int g_ims_f2_ran;
static volatile int g_ims_nested_ran;

static void WINAPI ims_f2_proc(void *p)
{
    (void)p;
    g_ims_f2_ran = 1;
    IMS_ s = { 0, 0 };
    CHECK(pGetCurrentInputMessageSource(&s));
    CHECK(s.deviceType == IMDT_KEYBOARD_ && s.originId == IMO_INJECTED_);

    /* Nested same-thread SendMessageW resets source to {0,0} inside WM_APP+20 and restores on return */
    SendMessageW(g_ims_hwnd, WM_APP + 20, 0, 0);
    CHECK(g_ims_nested_ran == 1);

    IMS_ after = { 0, 0 };
    CHECK(pGetCurrentInputMessageSource(&after));
    CHECK(after.deviceType == IMDT_KEYBOARD_ && after.originId == IMO_INJECTED_);

    SwitchToFiber(g_ims_f1);
}

static LRESULT CALLBACK ims_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_APP + 20) {
        g_ims_nested_ran = 1;
        IMS_ s = { 99, 99 };
        CHECK(pGetCurrentInputMessageSource(&s));
        CHECK(s.deviceType == IMDT_UNAVAILABLE_ && s.originId == IMO_UNAVAILABLE_);
        return 0;
    }
    if (m == WM_KEYDOWN && wp == VK_F15 && !g_ims_key_ran) {
        g_ims_key_ran = 1;
        IMS_ s = { 0, 0 };
        CHECK(pGetCurrentInputMessageSource(&s));
        CHECK(s.deviceType == IMDT_KEYBOARD_ && s.originId == IMO_INJECTED_);

        g_ims_f1 = GetCurrentFiber();
        g_ims_f2 = CreateFiber(0, ims_f2_proc, NULL);
        CHECK(g_ims_f2 != NULL);
        if (g_ims_f2) {
            SwitchToFiber(g_ims_f2);
            DeleteFiber(g_ims_f2);
            g_ims_f2 = NULL;
        }
        IMS_ s2 = { 0, 0 };
        CHECK(pGetCurrentInputMessageSource(&s2));
        CHECK(s2.deviceType == IMDT_KEYBOARD_ && s2.originId == IMO_INJECTED_);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void inject_key(WORD vk)
{
    INPUT in[2];
    memset(in, 0, sizeof in);
    in[0].type = INPUT_KEYBOARD;
    in[0].ki.wVk = vk;
    in[1].type = INPUT_KEYBOARD;
    in[1].ki.wVk = vk;
    in[1].ki.dwFlags = KEYEVENTF_KEYUP;
    CHECK(SendInput(2, in, sizeof in[0]) == 2);
}

static void test_ims_same_thread_fiber(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = ims_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"SibFiberExit1Ims";
    CHECK(RegisterClassW(&wc) != 0);

    void *mf = ConvertThreadToFiber(NULL);
    CHECK(mf != NULL);

    g_ims_key_ran = 0;
    g_ims_f2_ran = 0;
    g_ims_nested_ran = 0;
    g_ims_hwnd = CreateWindowExW(0, L"SibFiberExit1Ims", L"ims", WS_OVERLAPPEDWINDOW,
                                 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(g_ims_hwnd != NULL);
    ShowWindow(g_ims_hwnd, SW_SHOW);
    SetForegroundWindow(g_ims_hwnd);
    SetFocus(g_ims_hwnd);

    inject_key(VK_F15);
    MSG msg;
    for (int i = 0; i < 64 && !g_ims_key_ran; i++) {
        if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            DispatchMessageW(&msg);
        } else {
            Sleep(5);
        }
    }
    CHECK(g_ims_key_ran == 1);
    CHECK(g_ims_f2_ran == 1);
    CHECK(g_ims_nested_ran == 1);

    /* Outside input dispatch, source must be back to {0, 0} */
    IMS_ out = { 99, 99 };
    CHECK(pGetCurrentInputMessageSource(&out));
    CHECK(out.deviceType == IMDT_UNAVAILABLE_ && out.originId == IMO_UNAVAILABLE_);

    DestroyWindow(g_ims_hwnd);
    CHECK(ConvertFiberToThread());
}

struct ims_mig_ctx {
    void *volatile main_a;
    void *volatile main_b;
    void *volatile work_f;
    int do_longjmp;
    volatile int ta_parked;
    volatile int tb_checked;
    jmp_buf jbuf;
};

static struct ims_mig_ctx g_im;

static LRESULT CALLBACK ims_mig_proc_a(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_KEYDOWN && wp == VK_F16 && !g_im.ta_parked) {
        IMS_ s = { 0, 0 };
        CHECK(pGetCurrentInputMessageSource(&s));
        CHECK(s.deviceType == IMDT_KEYBOARD_ && s.originId == IMO_INJECTED_);
        g_im.ta_parked = 1;
        /* Park while inside Thread A's input_src_scope */
        SwitchToFiber(g_im.main_a);
        /* Resumed on Thread B while Thread B is inside its OWN input_src_scope! */
        if (g_im.do_longjmp)
            longjmp(g_im.jbuf, 1);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK ims_mig_proc_b(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_KEYDOWN && wp == VK_F17 && !g_im.tb_checked) {
        IMS_ before = { 0, 0 };
        CHECK(pGetCurrentInputMessageSource(&before));
        CHECK(before.deviceType == IMDT_KEYBOARD_ && before.originId == IMO_INJECTED_);

        /* Switch to Thread A's migrated fiber, which returns/longjmps out of Thread A's input_src_scope */
        SwitchToFiber(g_im.work_f);

        /* Thread B's active input message source MUST still be {IMDT_KEYBOARD, IMO_INJECTED}! */
        IMS_ after = { 0, 0 };
        CHECK(pGetCurrentInputMessageSource(&after));
        CHECK(after.deviceType == IMDT_KEYBOARD_ && after.originId == IMO_INJECTED_);
        g_im.tb_checked = 1;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void WINAPI ims_mig_work(void *p)
{
    (void)p;
    HWND hw = CreateWindowExW(0, L"SibFiberExit1ImsMigA", L"ia", WS_OVERLAPPEDWINDOW,
                              0, 0, 80, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL);
    ShowWindow(hw, SW_SHOW);
    SetForegroundWindow(hw);
    SetFocus(hw);
    inject_key(VK_F16);

    MSG msg;
    if (g_im.do_longjmp) {
        if (setjmp(g_im.jbuf) == 0) {
            for (int i = 0; i < 64 && !g_im.ta_parked; i++) {
                if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE))
                    DispatchMessageW(&msg);
                else
                    Sleep(5);
            }
        }
    } else {
        for (int i = 0; i < 64 && !g_im.ta_parked; i++) {
            if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE))
                DispatchMessageW(&msg);
            else
                Sleep(5);
        }
    }
    SwitchToFiber(g_im.main_b);
}

static DWORD WINAPI ims_mig_ta(void *p)
{
    (void)p;
    g_im.main_a = ConvertThreadToFiber(NULL);
    g_im.work_f = CreateFiber(0, ims_mig_work, NULL);
    SwitchToFiber(g_im.work_f);
    CHECK(ConvertFiberToThread());
    return 0;
}

static DWORD WINAPI ims_mig_tb(void *p)
{
    (void)p;
    g_im.main_b = ConvertThreadToFiber(NULL);
    HWND hw = CreateWindowExW(0, L"SibFiberExit1ImsMigB", L"ib", WS_OVERLAPPEDWINDOW,
                              0, 0, 80, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL);
    ShowWindow(hw, SW_SHOW);
    SetForegroundWindow(hw);
    SetFocus(hw);
    inject_key(VK_F17);

    MSG msg;
    for (int i = 0; i < 64 && !g_im.tb_checked; i++) {
        if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE))
            DispatchMessageW(&msg);
        else
            Sleep(5);
    }
    DeleteFiber(g_im.work_f);
    g_im.work_f = NULL;
    DestroyWindow(hw);
    CHECK(ConvertFiberToThread());
    return 0;
}

static void test_ims_cross_thread_migration(int do_longjmp)
{
    static ATOM ca, cb;
    if (!ca) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = ims_mig_proc_a;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"SibFiberExit1ImsMigA";
        ca = RegisterClassW(&wc);
        CHECK(ca != 0);
        wc.lpfnWndProc = ims_mig_proc_b;
        wc.lpszClassName = L"SibFiberExit1ImsMigB";
        cb = RegisterClassW(&wc);
        CHECK(cb != 0);
    }
    memset(&g_im, 0, sizeof g_im);
    g_im.do_longjmp = do_longjmp;

    HANDLE ta = CreateThread(NULL, 0, ims_mig_ta, NULL, 0, NULL);
    CHECK(ta != NULL && WaitForSingleObject(ta, 15000) == WAIT_OBJECT_0);
    CloseHandle(ta);
    CHECK(g_im.ta_parked == 1);

    HANDLE tb = CreateThread(NULL, 0, ims_mig_tb, NULL, 0, NULL);
    CHECK(tb != NULL && WaitForSingleObject(tb, 15000) == WAIT_OBJECT_0);
    CloseHandle(tb);
    CHECK(g_im.tb_checked == 1);
}

int main(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    pSetThreadDpiAwarenessContext = (set_tdpi_t)GetProcAddress(u32, "SetThreadDpiAwarenessContext");
    pGetThreadDpiAwarenessContext = (get_tdpi_t)GetProcAddress(u32, "GetThreadDpiAwarenessContext");
    pAreDpiAwarenessContextsEqual = (eq_dpi_t)GetProcAddress(u32, "AreDpiAwarenessContextsEqual");
    pGetCurrentInputMessageSource = (get_ims_t)GetProcAddress(u32, "GetCurrentInputMessageSource");
    CHECK(pSetThreadDpiAwarenessContext != NULL);
    CHECK(pGetThreadDpiAwarenessContext != NULL);
    CHECK(pAreDpiAwarenessContextsEqual != NULL);
    CHECK(pGetCurrentInputMessageSource != NULL);

    /* 1. SIB-FIBER-EXIT-02: Menu */
    test_menu_same_thread_fiber();
    test_menu_off_fiber_exit(0);
    test_menu_off_fiber_exit(1);

    /* 2. SIB-FIBER-EXIT-04: DPI context */
    test_dpi_same_thread_fiber();
    test_dpi_cross_thread_migration(0);
    test_dpi_cross_thread_migration(1);

    /* 3. SIB-FIBER-EXIT-06: GetCurrentInputMessageSource */
    test_ims_same_thread_fiber();
    test_ims_cross_thread_migration(0);
    test_ims_cross_thread_migration(1);

    if (g_fails) {
        printf("TEST_SIB_FIBER_EXIT1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_FIBER_EXIT1_1440 OK\n");
    return 0;
}
