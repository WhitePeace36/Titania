/*
 * Wave 646 regression test: PoE2 ReleaseCapture deadlock + AttachThreadInput +
 * cross-thread SendMessage siblings (ShowWindowAsync, SWP_ASYNCWINDOWPOS,
 * DestroyWindow, UpdateWindow/RedrawWindow, EmptyClipboard, BroadcastSystemMessage).
 */
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

static int g_fail;
#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s (gle=%lu)\n", __FILE__, __LINE__, #cond, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

#define WM_TEST_NOHANG (WM_USER + 42)
#define WM_TEST_IGTASK (WM_USER + 43)

static volatile LONG g_cap_changed;
static volatile LONG g_kill_focus;
static volatile LONG g_destroy_clip;
static volatile LONG g_got_nohang;
static volatile LONG g_got_igtask;
static volatile LONG g_child_destroyed;

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_CAPTURECHANGED: InterlockedIncrement(&g_cap_changed); return 0;
    case WM_KILLFOCUS:      InterlockedIncrement(&g_kill_focus); return 0;
    case WM_DESTROYCLIPBOARD: InterlockedIncrement(&g_destroy_clip); return 0;
    case WM_TEST_NOHANG:    InterlockedIncrement(&g_got_nohang); return 0;
    case WM_TEST_IGTASK:    InterlockedIncrement(&g_got_igtask); return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static LRESULT CALLBACK child_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DESTROY) InterlockedIncrement(&g_child_destroyed);
    return DefWindowProcW(h, m, w, l);
}

static void pump_all(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

struct sync_block {
    SRWLOCK lock;
    CONDITION_VARIABLE cv;
    BOOL done;
    HWND main_hwnd;
    DWORD main_tid;
    int mode;
    int worker_ok;
};

/* Mode 0: PoE2 unattached worker calling ReleaseCapture/Get/Set while main sleeps in CV */
/* Mode 1: Attached worker releasing capture & focus while main sleeps in CV */
/* Mode 2: Cross-thread siblings while main sleeps in CV */
static DWORD WINAPI blocked_worker(void *arg)
{
    struct sync_block *s = (struct sync_block *)arg;
    int ok = 1;
    DWORD self_tid = GetCurrentThreadId();

    /* Ensure message queue exists */
    MSG m;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);

    /* Wait until main is inside SleepConditionVariableSRW */
    AcquireSRWLockExclusive(&s->lock);
    ReleaseSRWLockExclusive(&s->lock);

    if (s->mode == 0) {
        if (GetCapture() != NULL) ok = 0;
        if (GetFocus() != NULL) ok = 0;
        if (GetActiveWindow() != NULL) ok = 0;
        if (GetForegroundWindow() != s->main_hwnd) ok = 0;
        if (!ReleaseCapture()) ok = 0;
        if (SetCapture(s->main_hwnd) != NULL) ok = 0;
        if (SetFocus(s->main_hwnd) != NULL) ok = 0;
        if (SetActiveWindow(s->main_hwnd) != NULL) ok = 0;
    } else if (s->mode == 1) {
        if (!AttachThreadInput(self_tid, s->main_tid, TRUE)) ok = 0;
        if (!AttachThreadInput(self_tid, s->main_tid, TRUE)) ok = 0;
        /* One detach in reverse order must leave refcount=1 (still attached) */
        if (!AttachThreadInput(s->main_tid, self_tid, FALSE)) ok = 0;

        if (GetCapture() != s->main_hwnd) ok = 0;
        if (GetFocus() != s->main_hwnd) ok = 0;
        if (GetActiveWindow() != s->main_hwnd) ok = 0;

        GUITHREADINFO gti;
        ZeroMemory(&gti, sizeof(gti));
        gti.cbSize = sizeof(gti);
        if (!GetGUIThreadInfo(self_tid, &gti) || gti.hwndCapture != s->main_hwnd) ok = 0;

        /* ReleaseCapture + SetFocus(NULL) must not deadlock main sleeping in CV */
        if (!ReleaseCapture()) ok = 0;
        if (GetCapture() != NULL) ok = 0;
        if (SetFocus(NULL) != s->main_hwnd) ok = 0;
        if (GetFocus() != NULL) ok = 0;

        if (!AttachThreadInput(self_tid, s->main_tid, FALSE)) ok = 0;
        SetLastError(0);
        if (AttachThreadInput(self_tid, s->main_tid, FALSE) || GetLastError() != ERROR_INVALID_PARAMETER) ok = 0;
    } else if (s->mode == 2) {
        HWND wh = CreateWindowExW(0, L"RG646Cls", L"w", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (!wh) ok = 0;

        if (!ShowWindowAsync(s->main_hwnd, SW_HIDE)) ok = 0;
        if (!SetWindowPos(s->main_hwnd, NULL, 10, 20, 310, 220, SWP_ASYNCWINDOWPOS | SWP_NOZORDER | SWP_NOACTIVATE)) ok = 0;
        if (!UpdateWindow(s->main_hwnd)) ok = 0;
        if (!RedrawWindow(s->main_hwnd, NULL, NULL, RDW_INVALIDATE | RDW_UPDATENOW)) ok = 0;

        SetLastError(0);
        if (DestroyWindow(s->main_hwnd) || GetLastError() != ERROR_ACCESS_DENIED) ok = 0;
        if (!IsWindow(s->main_hwnd)) ok = 0;

        if (OpenClipboard(wh)) {
            if (!EmptyClipboard()) ok = 0;
            CloseClipboard();
        } else {
            ok = 0;
        }

        DWORD recips = BSM_APPLICATIONS;
        if (BroadcastSystemMessageW(BSF_NOHANG, &recips, WM_TEST_NOHANG, 0, 0) <= 0) ok = 0;
        recips = BSM_APPLICATIONS;
        if (BroadcastSystemMessageW(BSF_IGNORECURRENTTASK, &recips, WM_TEST_IGTASK, 0, 0) <= 0) ok = 0;

        if (wh) DestroyWindow(wh);
    }

    s->worker_ok = ok;
    AcquireSRWLockExclusive(&s->lock);
    s->done = TRUE;
    WakeConditionVariable(&s->cv);
    ReleaseSRWLockExclusive(&s->lock);
    return 0;
}

static void run_blocked_phase(HWND main_hwnd, int mode)
{
    struct sync_block s;
    ZeroMemory(&s, sizeof(s));
    InitializeSRWLock(&s.lock);
    InitializeConditionVariable(&s.cv);
    s.main_hwnd = main_hwnd;
    s.main_tid = GetCurrentThreadId();
    s.mode = mode;

    AcquireSRWLockExclusive(&s.lock);
    HANDLE th = CreateThread(NULL, 0, blocked_worker, &s, 0, NULL);
    CHECK(th != NULL);
    DWORD t0 = GetTickCount();
    while (!s.done) {
        if (!SleepConditionVariableSRW(&s.cv, &s.lock, 3000, 0)) break;
    }
    DWORD dt = GetTickCount() - t0;
    ReleaseSRWLockExclusive(&s.lock);

    CHECK(s.done == TRUE);
    CHECK(s.worker_ok == 1);
    CHECK(dt < 2000);
    if (th) {
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0);
        CloseHandle(th);
    }
}

struct trans_ctx {
    HANDLE ready_ev;
    HANDLE go_ev;
    DWORD tid;
    HWND main_hwnd;
    HWND seen_before_exit;
    HWND seen_after_exit;
    BOOL bad_detach_ret;
    DWORD bad_detach_err;
};

static DWORD WINAPI trans_mid_thread(void *arg)
{
    struct trans_ctx *c = (struct trans_ctx *)arg;
    c->tid = GetCurrentThreadId();
    MSG m;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(c->ready_ev);
    WaitForSingleObject(c->go_ev, 5000);
    return 0;
}

static DWORD WINAPI trans_leaf_thread(void *arg)
{
    struct trans_ctx *c = (struct trans_ctx *)arg;
    c->tid = GetCurrentThreadId();
    MSG m;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(c->ready_ev);
    WaitForSingleObject(c->go_ev, 5000);
    c->seen_before_exit = GetFocus();
    SetLastError(0);
    c->bad_detach_ret = AttachThreadInput(c->tid, GetWindowThreadProcessId(c->main_hwnd, NULL), FALSE);
    c->bad_detach_err = GetLastError();
    SetEvent(c->ready_ev);
    WaitForSingleObject(c->go_ev, 5000);
    c->seen_after_exit = GetFocus();
    return 0;
}

struct xchild_ctx {
    HWND parent;
    HWND child;
    HANDLE ready_ev;
    HANDLE stop_ev;
};

static DWORD WINAPI xchild_thread(void *arg)
{
    struct xchild_ctx *c = (struct xchild_ctx *)arg;
    c->child = CreateWindowExW(0, L"RG646Child", L"c", WS_CHILD | WS_VISIBLE, 0, 0, 20, 20, c->parent, NULL, GetModuleHandleW(NULL), NULL);
    SetEvent(c->ready_ev);
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 2000) {
        pump_all();
        if (InterlockedCompareExchange(&g_child_destroyed, 0, 0) > 0) break;
        if (WaitForSingleObject(c->stop_ev, 10) == WAIT_OBJECT_0) {
            pump_all();
            if (InterlockedCompareExchange(&g_child_destroyed, 0, 0) > 0) break;
        }
    }
    return 0;
}

int main(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    WNDCLASSW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = hi;
    wc.lpszClassName = L"RG646Cls";
    CHECK(RegisterClassW(&wc) != 0);

    WNDCLASSW cwc;
    ZeroMemory(&cwc, sizeof(cwc));
    cwc.lpfnWndProc = child_wndproc;
    cwc.hInstance = hi;
    cwc.lpszClassName = L"RG646Child";
    CHECK(RegisterClassW(&cwc) != 0);

    HWND hw = CreateWindowExW(0, L"RG646Cls", L"main", WS_OVERLAPPEDWINDOW, 0, 0, 200, 150, NULL, NULL, hi, NULL);
    CHECK(hw != NULL);
    ShowWindow(hw, SW_SHOW);
    SetActiveWindow(hw);
    SetFocus(hw);
    SetCapture(hw);
    pump_all();
    InterlockedExchange(&g_cap_changed, 0);
    InterlockedExchange(&g_kill_focus, 0);

    /* 1. Exact PoE2 repro: unattached worker calls ReleaseCapture while main sleeps on CV */
    run_blocked_phase(hw, 0);
    pump_all();
    CHECK(GetCapture() == hw);
    CHECK(GetFocus() == hw);
    CHECK(GetActiveWindow() == hw);
    CHECK(InterlockedCompareExchange(&g_cap_changed, 0, 0) == 0);
    CHECK(InterlockedCompareExchange(&g_kill_focus, 0, 0) == 0);

    /* 2. Attached worker releases capture & focus while main sleeps on CV */
    run_blocked_phase(hw, 1);
    pump_all();
    CHECK(GetCapture() == NULL);
    CHECK(GetFocus() == NULL);
    CHECK(InterlockedCompareExchange(&g_cap_changed, 0, 0) >= 1);
    CHECK(InterlockedCompareExchange(&g_kill_focus, 0, 0) >= 1);

    /* 3. Cross-thread siblings while main sleeps on CV */
    SetFocus(hw);
    CHECK(OpenClipboard(hw));
    CHECK(EmptyClipboard());
    CloseClipboard();
    pump_all();
    InterlockedExchange(&g_destroy_clip, 0);
    InterlockedExchange(&g_got_nohang, 0);
    InterlockedExchange(&g_got_igtask, 0);
    InvalidateRect(hw, NULL, TRUE);

    run_blocked_phase(hw, 2);
    pump_all();
    CHECK(!IsWindowVisible(hw));
    RECT rc;
    CHECK(GetWindowRect(hw, &rc));
    CHECK(rc.right - rc.left == 310 && rc.bottom - rc.top == 220);
    CHECK(InterlockedCompareExchange(&g_destroy_clip, 0, 0) >= 1);
    CHECK(InterlockedCompareExchange(&g_got_nohang, 0, 0) >= 1);
    CHECK(InterlockedCompareExchange(&g_got_igtask, 0, 0) == 0);

    /* 4. Transitive AttachThreadInput + cleanup on thread exit + tid=0 validation */
    SetLastError(0);
    CHECK(!AttachThreadInput(0, GetCurrentThreadId(), TRUE) && GetLastError() == ERROR_INVALID_PARAMETER);
    ShowWindow(hw, SW_SHOW);
    SetFocus(hw);
    struct trans_ctx mid, leaf;
    ZeroMemory(&mid, sizeof(mid));
    ZeroMemory(&leaf, sizeof(leaf));
    mid.ready_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    mid.go_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    leaf.ready_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    leaf.go_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    leaf.main_hwnd = hw;
    HANDLE hmid = CreateThread(NULL, 0, trans_mid_thread, &mid, 0, NULL);
    HANDLE hleaf = CreateThread(NULL, 0, trans_leaf_thread, &leaf, 0, NULL);
    CHECK(WaitForSingleObject(mid.ready_ev, 3000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(leaf.ready_ev, 3000) == WAIT_OBJECT_0);
    CHECK(AttachThreadInput(GetCurrentThreadId(), mid.tid, TRUE));
    CHECK(AttachThreadInput(mid.tid, leaf.tid, TRUE));
    SetEvent(leaf.go_ev);
    CHECK(WaitForSingleObject(leaf.ready_ev, 3000) == WAIT_OBJECT_0);
    CHECK(leaf.seen_before_exit == hw);
    CHECK(!leaf.bad_detach_ret && leaf.bad_detach_err == ERROR_INVALID_PARAMETER);
    /* Exit mid thread -> edges incident to mid must be cleaned up */
    SetEvent(mid.go_ev);
    CHECK(WaitForSingleObject(hmid, 3000) == WAIT_OBJECT_0);
    CloseHandle(hmid);
    SetEvent(leaf.go_ev);
    CHECK(WaitForSingleObject(hleaf, 3000) == WAIT_OBJECT_0);
    CloseHandle(hleaf);
    CHECK(leaf.seen_after_exit == NULL);
    CloseHandle(mid.ready_ev); CloseHandle(mid.go_ev);
    CloseHandle(leaf.ready_ev); CloseHandle(leaf.go_ev);

    /* 5. Parent DestroyWindow queues cross-thread child destruction on child's thread */
    HWND parent = CreateWindowExW(0, L"RG646Cls", L"p", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, hi, NULL);
    CHECK(parent != NULL);
    struct xchild_ctx xc;
    ZeroMemory(&xc, sizeof(xc));
    xc.parent = parent;
    xc.ready_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    xc.stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE hxc = CreateThread(NULL, 0, xchild_thread, &xc, 0, NULL);
    CHECK(WaitForSingleObject(xc.ready_ev, 3000) == WAIT_OBJECT_0);
    CHECK(xc.child != NULL);
    CHECK(DestroyWindow(parent));
    SetEvent(xc.stop_ev);
    CHECK(WaitForSingleObject(hxc, 3000) == WAIT_OBJECT_0);
    CloseHandle(hxc);
    CloseHandle(xc.ready_ev); CloseHandle(xc.stop_ev);
    CHECK(InterlockedCompareExchange(&g_child_destroyed, 0, 0) == 1);

    CHECK(DestroyWindow(hw));
    if (g_fail) {
        fprintf(stderr, "REALGAME_646 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("REALGAME_646 OK\n");
    return 0;
}
