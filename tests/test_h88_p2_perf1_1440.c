/*
 * Focused dual-arch regression test for Bug Hunt 88 Wave 4 (w-h88-p2-perf1):
 *   - H88-PRF-01: threadpool wakeup (tt_awake_fast_100ns * 100 in due_wakes_locked)
 *   - H88-PRF-02: IOCP sleeper wakeup (0-spill WINAPI ms_wake_sleeper / ms_announced_wake)
 *   - H88-PRF-03: XInputSetState unchanged/changed + XInputEnable toggle
 *   - H88-PRF-04: SendMessageTimeoutW/A same-thread fast path + cross-thread + WH_CALLWNDPROC(RET) unhooked/hooked threads
 *   - H88-PRF-05: RtlCreateUnicodeString, RtlAppendUnicodeToString, RtlAppendUnicodeStringToString, _strdup, _wcsdup
 *   - H88-PRF-06: RtlLookupFunctionTable fast module hit + miss (x64)
 *   - H88-PRF-07 / H88-PRF-11 / H88-PRF-08: D3DKMTQueryVideoMemoryInfo/Statistics, ShowCursor, UpdateWindow/InvalidateRect/ValidateRect,
 *     SentAsyncPool / FlashWindow / SetWindowLongPtrW SysvScopedLock paths, NtQueryObject
 * Includes x64 XMM6-15 canary preservation checks on every tested API.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <xinput.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

/* ============================================================================
 * 1. H88-PRF-01: Threadpool idle worker wakeup (tt_awake_fast_100ns * 100)
 * ============================================================================ */
static volatile LONG g_tp_ran = 0;
static HANDLE g_tp_ev = NULL;

static VOID CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    if (InterlockedIncrement(&g_tp_ran) == *(LONG *)ctx)
        SetEvent(g_tp_ev);
}

static void test_threadpool_wakeup(void)
{
    g_tp_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(g_tp_ev != NULL, "CreateEvent tp");
    LONG target = 1;
    PTP_WORK w = CreateThreadpoolWork(tp_work_cb, &target, NULL);
    CHECK(w != NULL, "CreateThreadpoolWork");
    if (!w || !g_tp_ev) return;

    /* Warm worker so it parks idle, then wake it repeatedly across SubmitThreadpoolWork */
    for (int i = 1; i <= 16; i++) {
        target = i;
        XMM_GUARD_BEGIN();
        SubmitThreadpoolWork(w);
        XMM_GUARD_END("SubmitThreadpoolWork");
        CHECK(WaitForSingleObject(g_tp_ev, 5000) == WAIT_OBJECT_0, "tp work iter %d", i);
    }
    WaitForThreadpoolWorkCallbacks(w, FALSE);
    CloseThreadpoolWork(w);
    CloseHandle(g_tp_ev);
    CHECK(g_tp_ran == 16, "tp ran=%ld", (long)g_tp_ran);
}

/* ============================================================================
 * 2. H88-PRF-02: IOCP sleeper wakeup (ms_wake_sleeper)
 * ============================================================================ */
typedef struct {
    HANDLE port;
    HANDLE ready;
    volatile LONG count;
} iocp_ctx_t;

static DWORD WINAPI iocp_worker(LPVOID arg)
{
    iocp_ctx_t *c = (iocp_ctx_t *)arg;
    SetEvent(c->ready);
    for (;;) {
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED ov = NULL;
        BOOL ok = GetQueuedCompletionStatus(c->port, &bytes, &key, &ov, 5000);
        if (!ok || key == 0xDEAD) break;
        InterlockedIncrement(&c->count);
    }
    return 0;
}

static void test_iocp_wakeup(void)
{
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(port != NULL && ready != NULL, "CreateIoCompletionPort");
    if (!port || !ready) return;

    iocp_ctx_t ctx = { port, ready, 0 };
    HANDLE th = CreateThread(NULL, 0, iocp_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread iocp");
    if (th) {
        CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "iocp ready");
        Sleep(10); /* let worker park in futex sleep */
        for (int i = 0; i < 12; i++) {
            BOOL ok;
            XMM_GUARD_BEGIN();
            ok = PostQueuedCompletionStatus(port, (DWORD)i, (ULONG_PTR)(i + 1), NULL);
            XMM_GUARD_END("PostQueuedCompletionStatus");
            CHECK(ok, "PQCS %d", i);
            if ((i & 3) == 3) Sleep(2);
        }
        PostQueuedCompletionStatus(port, 0, 0xDEAD, NULL);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "iocp worker exit");
        CloseHandle(th);
        CHECK(ctx.count == 12, "iocp count=%ld", (long)ctx.count);
    }
    CloseHandle(ready);
    CloseHandle(port);
}

/* ============================================================================
 * 3. H88-PRF-03: XInputSetState unchanged + changed + XInputEnable toggle
 * ============================================================================ */
static void test_xinput_set_state(void)
{
    XINPUT_VIBRATION v0 = { 0, 0 };
    XINPUT_VIBRATION v1 = { 12345, 54321 };
    DWORD r;

    XMM_GUARD_BEGIN();
    r = XInputSetState(4, &v0);
    XMM_GUARD_END("XInputSetState bad idx");
    CHECK(r == ERROR_BAD_ARGUMENTS, "XInputSetState(4)=%lu", (unsigned long)r);

    XMM_GUARD_BEGIN();
    r = XInputSetState(0, NULL);
    XMM_GUARD_END("XInputSetState NULL");
    CHECK(r == ERROR_BAD_ARGUMENTS, "XInputSetState(NULL)=%lu", (unsigned long)r);

    /* Probe slot 0: succeeds if a pad is present (synthetic or real), else ERROR_DEVICE_NOT_CONNECTED */
    DWORD r0 = XInputSetState(0, &v0);
    CHECK(r0 == ERROR_SUCCESS || r0 == ERROR_DEVICE_NOT_CONNECTED, "XInputSetState(0)=%lu", (unsigned long)r0);

    for (int i = 0; i < 16; i++) {
        XMM_GUARD_BEGIN();
        r = XInputSetState(0, &v0);
        XMM_GUARD_END("XInputSetState unchanged v0");
        CHECK(r == r0, "XInputSetState unchanged iter %d: %lu vs %lu", i, (unsigned long)r, (unsigned long)r0);
    }

    XMM_GUARD_BEGIN();
    r = XInputSetState(0, &v1);
    XMM_GUARD_END("XInputSetState changed v1");
    CHECK(r == r0, "XInputSetState v1=%lu", (unsigned long)r);

    for (int i = 0; i < 8; i++) {
        XMM_GUARD_BEGIN();
        r = XInputSetState(0, &v1);
        XMM_GUARD_END("XInputSetState unchanged v1");
        CHECK(r == r0, "XInputSetState v1 repeat=%lu", (unsigned long)r);
    }

    /* XInputEnable toggle must invalidate xi_vib_fast and never clobber XMM6-15 */
    XMM_GUARD_BEGIN();
    XInputEnable(FALSE);
    r = XInputSetState(0, &v1);
    XInputEnable(TRUE);
    r = XInputSetState(0, &v0);
    XMM_GUARD_END("XInputEnable toggle + SetState");
    CHECK(r == r0, "XInputSetState post-enable=%lu", (unsigned long)r);
}

/* ============================================================================
 * 4. H88-PRF-04 + H88-PRF-07 + H88-PRF-08 + H88-PRF-11:
 *    SendMessageTimeoutW/A, WH_CALLWNDPROC(RET) hooks, ShowCursor,
 *    UpdateWindow / InvalidateRect / ValidateRect, FlashWindow, SetWindowLongPtrW
 * ============================================================================ */
static volatile LONG g_paint_count = 0;
static volatile LONG g_cwp_count = 0;
static volatile LONG g_cwpret_count = 0;
static volatile LONG g_async_cb_count = 0;
static HHOOK g_hh_cwp = NULL;
static HHOOK g_hh_cwpret = NULL;

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_APP + 1) return (LRESULT)(wp + (WPARAM)lp + 7);
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        BeginPaint(h, &ps);
        InterlockedIncrement(&g_paint_count);
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK cwp_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION) {
        const CWPSTRUCT *c = (const CWPSTRUCT *)lp;
        if (c && c->message == WM_APP + 1) InterlockedIncrement(&g_cwp_count);
    }
    return CallNextHookEx(g_hh_cwp, code, wp, lp);
}

static LRESULT CALLBACK cwpret_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION) {
        const CWPRETSTRUCT *c = (const CWPRETSTRUCT *)lp;
        if (c && c->message == WM_APP + 1) InterlockedIncrement(&g_cwpret_count);
    }
    return CallNextHookEx(g_hh_cwpret, code, wp, lp);
}

static void CALLBACK async_msg_cb(HWND h, UINT m, ULONG_PTR data, LRESULT res)
{
    (void)h; (void)m;
    if (data == 0x55AA && res == 42) InterlockedIncrement(&g_async_cb_count);
}

typedef struct {
    HWND hwnd;
    HANDLE ready;
    HANDLE stop;
    BOOL install_hook;
    DWORD tid;
} ui_worker_t;

static DWORD WINAPI ui_worker_thread(LPVOID arg)
{
    ui_worker_t *w = (ui_worker_t *)arg;
    w->tid = GetCurrentThreadId();
    HHOOK hh = NULL;
    if (w->install_hook)
        hh = SetWindowsHookExW(WH_CALLWNDPROC, cwp_hook_proc, NULL, w->tid);

    w->hwnd = CreateWindowExW(0, L"H88Perf1Wnd", L"Worker", WS_OVERLAPPEDWINDOW,
                              10, 10, 120, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetEvent(w->ready);

    MSG msg;
    while (WaitForSingleObject(w->stop, 0) != WAIT_OBJECT_0) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        MsgWaitForMultipleObjects(1, &w->stop, FALSE, 50, QS_ALLINPUT);
    }
    if (w->hwnd) DestroyWindow(w->hwnd);
    if (hh) UnhookWindowsHookEx(hh);
    return 0;
}

static void test_user32_paths(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H88Perf1Wnd";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    HWND h = CreateWindowExW(0, L"H88Perf1Wnd", L"Main", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             0, 0, 200, 150, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h != NULL, "CreateWindowExW");
    if (!h) return;

    /* 4a. SendMessageTimeoutW / A same-thread fast path + edge cases */
    DWORD_PTR res = 0;
    LRESULT ok;
    for (int i = 0; i < 16; i++) {
        res = 0;
        XMM_GUARD_BEGIN();
        ok = SendMessageTimeoutW(h, WM_APP + 1, 10, (LPARAM)i, SMTO_NORMAL, 100, &res);
        XMM_GUARD_END("SendMessageTimeoutW same-thread");
        CHECK(ok != 0 && res == (DWORD_PTR)(10 + i + 7), "SMTO W iter %d: ok=%ld res=%lu", i, (long)ok, (unsigned long)res);

        res = 0;
        XMM_GUARD_BEGIN();
        ok = SendMessageTimeoutA(h, WM_APP + 1, 20, (LPARAM)i, SMTO_ABORTIFHUNG, 50, &res);
        XMM_GUARD_END("SendMessageTimeoutA same-thread");
        CHECK(ok != 0 && res == (DWORD_PTR)(20 + i + 7), "SMTO A iter %d: ok=%ld res=%lu", i, (long)ok, (unsigned long)res);
    }

    /* Translated message through SendMessageTimeoutA -> WndProcW */
    res = 0;
    CHECK(SendMessageTimeoutA(h, WM_SETTEXT, 0, (LPARAM)"HelloH88", SMTO_NORMAL, 100, &res) != 0, "SMTO A WM_SETTEXT");
    WCHAR title[32] = { 0 };
    CHECK(GetWindowTextW(h, title, 32) == 8 && wcscmp(title, L"HelloH88") == 0, "SMTO A translated text");

    /* Bad flags, bad msg, NULL result, unreadable result */
    CHECK(SendMessageTimeoutW(h, 0x20000, 0, 0, SMTO_NORMAL, 10, &res) == 0, "SMTO msg > MSG_LAST");
    CHECK(SendMessageTimeoutW(h, WM_APP + 1, 0, 0, 0x100, 10, &res) == 0, "SMTO bad flags");
    CHECK(SendMessageTimeoutW(h, WM_APP + 1, 1, 2, SMTO_NORMAL, 10, NULL) != 0, "SMTO NULL res");
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (noacc) {
        SetLastError(0);
        ok = SendMessageTimeoutW(h, WM_APP + 1, 1, 2, SMTO_NORMAL, 10, (DWORD_PTR *)noacc);
        CHECK(ok == 0 && GetLastError() == ERROR_NOACCESS, "SMTO noaccess res gle=%lu", (unsigned long)GetLastError());
        VirtualFree(noacc, 0, MEM_RELEASE);
    }

    /* 4b. Cross-thread SendMessageTimeout + worker-only WH_CALLWNDPROC hook (unhooked main thread fast path!) */
    ui_worker_t uw = { NULL, CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), TRUE, 0 };
    HANDLE th = CreateThread(NULL, 0, ui_worker_thread, &uw, 0, NULL);
    CHECK(th != NULL, "CreateThread ui_worker");
    if (th) {
        CHECK(WaitForSingleObject(uw.ready, 5000) == WAIT_OBJECT_0 && uw.hwnd != NULL, "ui_worker ready");
        /* Main thread has NO WH_CALLWNDPROC hook, while worker thread DOES: call_wndproc_hooked takes 0-spill fast path! */
        LONG cwp_before = g_cwp_count;
        for (int i = 0; i < 8; i++) {
            LRESULT sr;
            XMM_GUARD_BEGIN();
            sr = SendMessageW(h, WM_APP + 1, 3, 4);
            XMM_GUARD_END("call_wndproc_hooked unhooked-thread fast path");
            CHECK(sr == 14, "unhooked SendMessageW=%ld", (long)sr);
        }
        CHECK(g_cwp_count == cwp_before, "other-thread hook did not fire on main thread");

        /* Cross-thread SendMessageTimeoutW + SendMessageCallbackW (SentAsyncPool SysvScopedLock) */
        res = 0;
        XMM_GUARD_BEGIN();
        ok = SendMessageTimeoutW(uw.hwnd, WM_APP + 1, 15, 20, SMTO_NORMAL, 2000, &res);
        XMM_GUARD_END("SendMessageTimeoutW cross-thread");
        CHECK(ok != 0 && res == 42, "cross-thread SMTO ok=%ld res=%lu", (long)ok, (unsigned long)res);
        CHECK(g_cwp_count > cwp_before, "worker WH_CALLWNDPROC fired");

        CHECK(SendMessageCallbackW(uw.hwnd, WM_APP + 1, 15, 20, async_msg_cb, 0x55AA), "SendMessageCallbackW");
        for (int tries = 0; tries < 50 && g_async_cb_count == 0; tries++) {
            MSG m;
            PeekMessageW(&m, NULL, 0, 0, PM_REMOVE);
            Sleep(5);
        }
        CHECK(g_async_cb_count == 1, "SendMessageCallbackW reply=%ld", (long)g_async_cb_count);

        SetEvent(uw.stop);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "ui_worker exit");
        CloseHandle(th);
    }
    CloseHandle(uw.ready);
    CloseHandle(uw.stop);

    /* 4c. Same-thread WH_CALLWNDPROC + WH_CALLWNDPROCRET hooks (hooked slow path) */
    g_cwp_count = 0;
    g_cwpret_count = 0;
    g_hh_cwp = SetWindowsHookExW(WH_CALLWNDPROC, cwp_hook_proc, NULL, GetCurrentThreadId());
    g_hh_cwpret = SetWindowsHookExW(WH_CALLWNDPROCRET, cwpret_hook_proc, NULL, GetCurrentThreadId());
    CHECK(g_hh_cwp != NULL && g_hh_cwpret != NULL, "SetWindowsHookExW CWP/CWPRET");
    {
        LRESULT sr;
        XMM_GUARD_BEGIN();
        sr = SendMessageW(h, WM_APP + 1, 100, 23);
        XMM_GUARD_END("call_wndproc_hooked hooked slow path");
        CHECK(sr == 130, "hooked SendMessageW=%ld", (long)sr);
        CHECK(g_cwp_count == 1 && g_cwpret_count == 1, "hook counts cwp=%ld cwpret=%ld", (long)g_cwp_count, (long)g_cwpret_count);
    }
    if (g_hh_cwpret) UnhookWindowsHookEx(g_hh_cwpret);
    if (g_hh_cwp) UnhookWindowsHookEx(g_hh_cwp);
    g_hh_cwp = g_hh_cwpret = NULL;

    /* 4d. H88-PRF-07: ShowCursor fast & flip paths */
    int sc0 = ShowCursor(TRUE);  /* primes tls_tcs */
    CHECK(sc0 >= 0, "ShowCursor initial=%d", sc0);
    for (int i = 0; i < 6; i++) {
        int sc;
        XMM_GUARD_BEGIN();
        sc = ShowCursor(TRUE);
        XMM_GUARD_END("ShowCursor(TRUE) fast");
        CHECK(sc == sc0 + i + 1, "ShowCursor ++=%d", sc);
    }
    /* Flip down below 0 and back up */
    int cur = sc0 + 6;
    while (cur >= 0) {
        XMM_GUARD_BEGIN();
        cur = ShowCursor(FALSE);
        XMM_GUARD_END("ShowCursor(FALSE)");
    }
    CHECK(cur == -1, "ShowCursor hidden=%d", cur);
    {
        int sc2;
        XMM_GUARD_BEGIN();
        sc2 = ShowCursor(FALSE);
        XMM_GUARD_END("ShowCursor(FALSE) non-flip fast");
        CHECK(sc2 == -2, "ShowCursor -2=%d", sc2);
    }
    CHECK(ShowCursor(TRUE) == -1, "ShowCursor -1");
    CHECK(ShowCursor(TRUE) == 0, "ShowCursor restored 0");

    /* 4e. H88-PRF-07 / H88-PRF-11 / H88-PRF-08: UpdateWindow, InvalidateRect, ValidateRect, FlashWindow, SetWindowLongPtrW */
    ValidateRect(h, NULL);
    g_paint_count = 0;
    for (int i = 0; i < 8; i++) {
        BOOL uw_ok;
        XMM_GUARD_BEGIN();
        uw_ok = UpdateWindow(h);
        XMM_GUARD_END("UpdateWindow clean leaf fast path");
        CHECK(uw_ok, "UpdateWindow clean");
    }
    CHECK(g_paint_count == 0, "UpdateWindow clean painted=%ld", (long)g_paint_count);

    /* Dirty window -> UpdateWindow must paint */
    {
        BOOL ir_ok, uw_ok;
        XMM_GUARD_BEGIN();
        ir_ok = InvalidateRect(h, NULL, TRUE);
        XMM_GUARD_END("InvalidateRect(NULL)");
        CHECK(ir_ok, "InvalidateRect(NULL)");
        XMM_GUARD_BEGIN();
        uw_ok = UpdateWindow(h);
        XMM_GUARD_END("UpdateWindow dirty");
        CHECK(uw_ok, "UpdateWindow dirty");
        CHECK(g_paint_count == 1, "UpdateWindow dirty painted=%ld", (long)g_paint_count);
    }

    /* InvalidateRect with rect + ValidateRect(NULL) -> clean again */
    RECT rc = { 0, 0, 50, 50 };
    CHECK(InvalidateRect(h, &rc, FALSE), "InvalidateRect(&rc)");
    {
        BOOL vr_ok;
        XMM_GUARD_BEGIN();
        vr_ok = ValidateRect(h, NULL);
        XMM_GUARD_END("ValidateRect(NULL)");
        CHECK(vr_ok, "ValidateRect(NULL)");
    }
    g_paint_count = 0;
    CHECK(UpdateWindow(h) && g_paint_count == 0, "UpdateWindow after ValidateRect(NULL)");

    /* Invalid HWND -> UpdateWindow returns FALSE + ERROR_INVALID_WINDOW_HANDLE */
    SetLastError(0);
    CHECK(!UpdateWindow((HWND)(ULONG_PTR)0x123456) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "UpdateWindow invalid HWND");

    /* SysvScopedLock sites in user32_geom: FlashWindow + SetWindowLongPtrW */
    FlashWindow(h, TRUE);
    FlashWindow(h, FALSE);
    SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)0x1357);
    CHECK(GetWindowLongPtrW(h, GWLP_USERDATA) == (LONG_PTR)0x1357, "SetWindowLongPtrW");

    DestroyWindow(h);
}

/* ============================================================================
 * 5. H88-PRF-05: RtlCreateUnicodeString, RtlAppendUnicodeToString,
 *    RtlAppendUnicodeStringToString, _strdup, _wcsdup
 * ============================================================================ */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef BOOLEAN (WINAPI *pfn_RtlCreateUnicodeString)(UNICODE_STRING_ *, const WCHAR *);
typedef void    (WINAPI *pfn_RtlFreeUnicodeString)(UNICODE_STRING_ *);
typedef LONG    (WINAPI *pfn_RtlAppendUnicodeToString)(UNICODE_STRING_ *, const WCHAR *);
typedef LONG    (WINAPI *pfn_RtlAppendUnicodeStringToString)(UNICODE_STRING_ *, const UNICODE_STRING_ *);

static void test_unicode_and_strdup(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_RtlCreateUnicodeString pCreate = (pfn_RtlCreateUnicodeString)GetProcAddress(nt, "RtlCreateUnicodeString");
    pfn_RtlFreeUnicodeString   pFree   = (pfn_RtlFreeUnicodeString)GetProcAddress(nt, "RtlFreeUnicodeString");
    pfn_RtlAppendUnicodeToString pAppW = (pfn_RtlAppendUnicodeToString)GetProcAddress(nt, "RtlAppendUnicodeToString");
    pfn_RtlAppendUnicodeStringToString pAppU = (pfn_RtlAppendUnicodeStringToString)GetProcAddress(nt, "RtlAppendUnicodeStringToString");
    CHECK(pCreate && pFree && pAppW && pAppU, "ntdll unicode exports");
    if (pCreate && pFree && pAppW && pAppU) {
        UNICODE_STRING_ u = { 0, 0, NULL };
        BOOLEAN ok;
        XMM_GUARD_BEGIN();
        ok = pCreate(&u, L"TitaniaH88");
        XMM_GUARD_END("RtlCreateUnicodeString");
        CHECK(ok && u.Length == 20 && u.MaximumLength == 22 && u.Buffer && wcscmp(u.Buffer, L"TitaniaH88") == 0, "RtlCreateUnicodeString");
        pFree(&u);

        CHECK(pCreate(&u, NULL) && u.Length == 0 && u.MaximumLength == 0 && u.Buffer == NULL, "RtlCreateUnicodeString(NULL)");
        CHECK(!pCreate(NULL, L"x"), "RtlCreateUnicodeString(NULL dst)");

        /* Exact boundary: 32766 (0x7FFE) succeeds (Length=0xFFFC, MaximumLength=0xFFFE); 32767 (0x7FFF) fails without 16-bit wrap */
        WCHAR *wmax = (WCHAR *)malloc(32768 * sizeof(WCHAR));
        CHECK(wmax != NULL, "malloc 32768 wchars");
        if (wmax) {
            for (int i = 0; i < 32767; i++) wmax[i] = (WCHAR)(L'A' + (i % 26));
            wmax[32766] = 0;
            u.Length = 0; u.MaximumLength = 0; u.Buffer = NULL;
            XMM_GUARD_BEGIN();
            ok = pCreate(&u, wmax);
            XMM_GUARD_END("RtlCreateUnicodeString 32766");
            CHECK(ok && u.Length == 0xFFFC && u.MaximumLength == 0xFFFE && u.Buffer && u.Buffer[32765] == wmax[32765] && u.Buffer[32766] == 0,
                  "RtlCreateUnicodeString 32766: ok=%d len=%u max=%u", (int)ok, (unsigned)u.Length, (unsigned)u.MaximumLength);
            if (ok && u.Buffer) pFree(&u);

            wmax[32766] = L'Z';
            wmax[32767] = 0;
            u.Length = 0x1234; u.MaximumLength = 0x5678; u.Buffer = NULL;
            XMM_GUARD_BEGIN();
            ok = pCreate(&u, wmax);
            XMM_GUARD_END("RtlCreateUnicodeString 32767");
            CHECK(!ok && u.Length == 0x1234 && u.MaximumLength == 0x5678 && u.Buffer == NULL,
                  "RtlCreateUnicodeString 32767 must fail without wrap: ok=%d len=%u max=%u", (int)ok, (unsigned)u.Length, (unsigned)u.MaximumLength);
            free(wmax);
        }

        WCHAR buf[32];
        memset(buf, 0x55, sizeof(buf));
        UNICODE_STRING_ dst = { 0, sizeof(buf), buf };
        LONG st;
        XMM_GUARD_BEGIN();
        st = pAppW(&dst, L"Hello");
        XMM_GUARD_END("RtlAppendUnicodeToString");
        CHECK(st == 0 && dst.Length == 10 && wcscmp(buf, L"Hello") == 0, "RtlAppendUnicodeToString 1");

        UNICODE_STRING_ add = { 10, 12, (WCHAR *)L"World" };
        XMM_GUARD_BEGIN();
        st = pAppU(&dst, &add);
        XMM_GUARD_END("RtlAppendUnicodeStringToString");
        CHECK(st == 0 && dst.Length == 20 && wcscmp(buf, L"HelloWorld") == 0, "RtlAppendUnicodeStringToString");

        /* Overlapping append (d > s && d < s + n): must preserve source bytes via backward copy (Win11 RtlMoveMemory) */
        WCHAR ov1[16];
        memset(ov1, 0, sizeof(ov1));
        memcpy(ov1, L"abcd", 5 * sizeof(WCHAR));
        UNICODE_STRING_ odst1 = { 4, sizeof(ov1), ov1 }; /* "ab", d = ov1+2, s = ov1+1 ("bcd", 6B) */
        XMM_GUARD_BEGIN();
        st = pAppW(&odst1, ov1 + 1);
        XMM_GUARD_END("RtlAppendUnicodeToString overlap");
        CHECK(st == 0 && odst1.Length == 10 && wcscmp(ov1, L"abbcd") == 0, "RtlAppendUnicodeToString overlap");

        WCHAR ov2[16];
        memset(ov2, 0, sizeof(ov2));
        memcpy(ov2, L"abcd", 5 * sizeof(WCHAR));
        UNICODE_STRING_ odst2 = { 4, sizeof(ov2), ov2 };
        UNICODE_STRING_ osrc2 = { 6, 8, ov2 + 1 }; /* "bcd" */
        XMM_GUARD_BEGIN();
        st = pAppU(&odst2, &osrc2);
        XMM_GUARD_END("RtlAppendUnicodeStringToString overlap");
        CHECK(st == 0 && odst2.Length == 10 && wcscmp(ov2, L"abbcd") == 0, "RtlAppendUnicodeStringToString overlap");

        /* Edge cases: Length > MaximumLength with empty src -> STATUS_BUFFER_TOO_SMALL */
        UNICODE_STRING_ bad = { 10, 4, buf };
        CHECK(pAppW(&bad, L"") == (LONG)0xC0000023, "RtlAppendUnicodeToString len>max empty");
        CHECK(pAppW(&dst, NULL) == 0, "RtlAppendUnicodeToString NULL src");
        CHECK(pAppU(&dst, NULL) == 0, "RtlAppendUnicodeStringToString NULL src");
        UNICODE_STRING_ tiny = { 0, 4, buf };
        CHECK(pAppW(&tiny, L"ABC") == (LONG)0xC0000023, "RtlAppendUnicodeToString overflow");
        CHECK(pAppU(&tiny, &add) == (LONG)0xC0000023, "RtlAppendUnicodeStringToString overflow");
    }

    /* _strdup / _wcsdup (NULL, empty, short, >4KB large block) */
    char *s0, *s1, *s2;
    WCHAR *w0, *w1, *w2;
    XMM_GUARD_BEGIN();
    s0 = _strdup(NULL);
    s1 = _strdup("fast-strdup-h88");
    w0 = _wcsdup(NULL);
    w1 = _wcsdup(L"fast-wcsdup-h88");
    XMM_GUARD_END("_strdup/_wcsdup short");
    CHECK(s0 == NULL && s1 && strcmp(s1, "fast-strdup-h88") == 0, "_strdup short");
    CHECK(w0 == NULL && w1 && wcscmp(w1, L"fast-wcsdup-h88") == 0, "_wcsdup short");
    free(s1); free(w1);

    char big_c[5000];
    WCHAR big_w[3000];
    memset(big_c, 'A', sizeof(big_c) - 1); big_c[sizeof(big_c) - 1] = '\0';
    for (int i = 0; i < 2999; i++) big_w[i] = (WCHAR)(L'A' + (i % 26));
    big_w[2999] = 0;
    XMM_GUARD_BEGIN();
    s2 = _strdup(big_c);
    w2 = _wcsdup(big_w);
    XMM_GUARD_END("_strdup/_wcsdup large");
    CHECK(s2 && strlen(s2) == 4999 && strcmp(s2, big_c) == 0, "_strdup large");
    CHECK(w2 && wcslen(w2) == 2999 && wcscmp(w2, big_w) == 0, "_wcsdup large");
    free(s2); free(w2);
}

/* ============================================================================
 * 6. H88-PRF-06: RtlLookupFunctionTable (x64)
 * ============================================================================ */
#ifdef __x86_64__
typedef void *(WINAPI *pfn_RtlLookupFunctionTable)(DWORD64 pc, DWORD64 *base, ULONG *len);
static void test_seh_lookup_table(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_RtlLookupFunctionTable pLFT = (pfn_RtlLookupFunctionTable)GetProcAddress(nt, "RtlLookupFunctionTable");
    CHECK(pLFT != NULL, "RtlLookupFunctionTable export");
    if (!pLFT) return;

    DWORD64 base = 0;
    ULONG len = 0;
    void *tab = NULL;
    DWORD64 self_pc = (DWORD64)(uintptr_t)&test_seh_lookup_table;
    for (int i = 0; i < 8; i++) {
        base = 0; len = 0;
        XMM_GUARD_BEGIN();
        tab = pLFT(self_pc, &base, &len);
        XMM_GUARD_END("RtlLookupFunctionTable self hit");
        CHECK(tab != NULL && base == (DWORD64)(uintptr_t)GetModuleHandleW(NULL) && len > 0, "LFT self iter %d", i);
    }

    /* Builtin module hit (materialized on first touch, fast cached hit thereafter) */
    DWORD64 nt_pc = (DWORD64)(uintptr_t)pLFT;
    for (int i = 0; i < 4; i++) {
        base = 0; len = 0;
        XMM_GUARD_BEGIN();
        tab = pLFT(nt_pc, &base, &len);
        XMM_GUARD_END("RtlLookupFunctionTable ntdll hit");
        CHECK(base == (DWORD64)(uintptr_t)nt, "LFT ntdll base iter %d", i);
    }

    /* Miss on non-module address */
    base = 0x1234; len = 99;
    XMM_GUARD_BEGIN();
    tab = pLFT(0x1000, &base, &len);
    XMM_GUARD_END("RtlLookupFunctionTable miss");
    CHECK(tab == NULL && base == 0 && len == 0, "LFT miss");
}
#endif

/* ============================================================================
 * 7. H88-PRF-07: D3DKMTQueryVideoMemoryInfo & D3DKMTQueryStatistics
 * ============================================================================ */
typedef struct { UINT hAdapter; LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecisePresentRegionsPreferred; } KMT_ADAPTERINFO_;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_ *pAdapters; } KMT_ENUMADAPTERS2_;
typedef struct {
    HANDLE hProcess;
    UINT hAdapter;
    UINT MemorySegmentGroup;
    ULONGLONG Budget, CurrentUsage, CurrentReservation, AvailableForReservation;
    UINT PhysicalAdapterIndex;
} KMT_QVMI_;
typedef struct { ULONGLONG TotalBytesEvicted; ULONG AllocsCommitted, AllocsResident; } KMT_QS_MEM_;
typedef struct {
    ULONG NbSegments, NodeCount, VidPnSourceCount, VSyncEnabled, TdrDetectedCount;
    LONGLONG ZeroLengthDmaBuffers;
    ULONGLONG RestartedPeriod;
    BYTE Rest[776 - 40];
} KMT_QS_ADAPTER_;
typedef struct {
    ULONGLONG CommitLimit, BytesCommitted, BytesResident;
    KMT_QS_MEM_ Memory;
    ULONG Aperture;
    ULONGLONG TotalBytesEvictedByPriority[5];
    ULONG64 SystemMemoryEndAddress, PowerFlags, Reserved[6];
} KMT_QS_SEG_;
typedef union { KMT_QS_ADAPTER_ AdapterInformation; KMT_QS_SEG_ SegmentInformation; ULONG64 Raw[97]; } KMT_QS_RES_;
typedef struct {
    UINT Type;
    LUID AdapterLuid;
    HANDLE hProcess;
    KMT_QS_RES_ QueryResult;
    union { struct { ULONG SegmentId; } QuerySegment; };
} KMT_QS_;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_;
typedef LONG (WINAPI *pfn_kmt)(void *);

static void test_d3dkmt(void)
{
    HMODULE g = GetModuleHandleA("gdi32.dll");
    pfn_kmt pEnum2 = (pfn_kmt)GetProcAddress(g, "D3DKMTEnumAdapters2");
    pfn_kmt pClose = (pfn_kmt)GetProcAddress(g, "D3DKMTCloseAdapter");
    pfn_kmt pQVMI  = (pfn_kmt)GetProcAddress(g, "D3DKMTQueryVideoMemoryInfo");
    pfn_kmt pStats = (pfn_kmt)GetProcAddress(g, "D3DKMTQueryStatistics");
    CHECK(pEnum2 && pClose && pQVMI && pStats, "D3DKMT exports");
    if (!pEnum2 || !pClose || !pQVMI || !pStats) return;

    KMT_ADAPTERINFO_ infos[16];
    KMT_ENUMADAPTERS2_ e2 = { 16, infos };
    if (pEnum2(&e2) != 0 || e2.NumAdapters < 1) return;

    UINT hAd = infos[0].hAdapter;
    KMT_QVMI_ vmi;
    memset(&vmi, 0, sizeof(vmi));
    vmi.hAdapter = hAd;

    for (int i = 0; i < 4; i++) {
        vmi.MemorySegmentGroup = 0;
        LONG st0, st1;
        XMM_GUARD_BEGIN();
        st0 = pQVMI(&vmi);
        XMM_GUARD_END("D3DKMTQueryVideoMemoryInfo(local)");
        CHECK(st0 == 0 && vmi.Budget > 0 && vmi.CurrentUsage <= vmi.Budget, "QVMI local iter %d", i);

        vmi.MemorySegmentGroup = 1;
        XMM_GUARD_BEGIN();
        st1 = pQVMI(&vmi);
        XMM_GUARD_END("D3DKMTQueryVideoMemoryInfo(shared)");
        CHECK(st1 == 0 && vmi.Budget > 0 && vmi.CurrentUsage == 0, "QVMI shared iter %d", i);
    }

    KMT_QS_ qs;
    memset(&qs, 0, sizeof(qs));
    qs.Type = 0;
    qs.AdapterLuid = infos[0].AdapterLuid;
    {
        LONG st;
        XMM_GUARD_BEGIN();
        st = pStats(&qs);
        XMM_GUARD_END("D3DKMTQueryStatistics(ADAPTER)");
        CHECK(st == 0 && qs.QueryResult.AdapterInformation.NbSegments == 2 && qs.QueryResult.AdapterInformation.VSyncEnabled == 1, "QS ADAPTER");
    }

    memset(&qs, 0, sizeof(qs));
    qs.Type = 3;
    qs.AdapterLuid = infos[0].AdapterLuid;
    qs.QuerySegment.SegmentId = 0;
    {
        LONG st;
        XMM_GUARD_BEGIN();
        st = pStats(&qs);
        XMM_GUARD_END("D3DKMTQueryStatistics(SEGMENT 0)");
        CHECK(st == 0 && qs.QueryResult.SegmentInformation.CommitLimit > 0 && qs.QueryResult.SegmentInformation.Aperture == 0, "QS SEG 0");
    }

    qs.QuerySegment.SegmentId = 1;
    {
        LONG st;
        XMM_GUARD_BEGIN();
        st = pStats(&qs);
        XMM_GUARD_END("D3DKMTQueryStatistics(SEGMENT 1)");
        CHECK(st == 0 && qs.QueryResult.SegmentInformation.CommitLimit > 0 && qs.QueryResult.SegmentInformation.Aperture == 1, "QS SEG 1");
    }

    for (ULONG i = 0; i < e2.NumAdapters; i++) {
        KMT_CLOSEADAPTER_ cl = { infos[i].hAdapter };
        pClose(&cl);
    }
}

/* ============================================================================
 * 8. NtQueryObject sanity + XMM6-15 preservation
 * ============================================================================ */
typedef LONG (WINAPI *pfn_NtQueryObject)(HANDLE, int, void *, ULONG, ULONG *);
static void test_nt_query_object(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtQueryObject pQO = (pfn_NtQueryObject)GetProcAddress(nt, "NtQueryObject");
    CHECK(pQO != NULL, "NtQueryObject export");
    if (!pQO) return;

    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEvent NtQueryObject");
    if (!ev) return;

    BYTE basic[56];
    BYTE hflags[2] = { 0xFF, 0xFF };
    ULONG rl = 0;
    LONG st1, st2;
    XMM_GUARD_BEGIN();
    st1 = pQO(ev, 0 /* ObjectBasicInformation */, basic, sizeof(basic), &rl);
    st2 = pQO(ev, 4 /* ObjectHandleFlagInformation */, hflags, sizeof(hflags), &rl);
    XMM_GUARD_END("NtQueryObject");
    CHECK(st1 == 0 && st2 == 0 && hflags[0] == 0 && hflags[1] == 0, "NtQueryObject st1=%#lx st2=%#lx", (unsigned long)st1, (unsigned long)st2);
    CloseHandle(ev);
}

int main(void)
{
    test_threadpool_wakeup();
    test_iocp_wakeup();
    test_xinput_set_state();
    test_user32_paths();
    test_unicode_and_strdup();
#ifdef __x86_64__
    test_seh_lookup_table();
#endif
    test_d3dkmt();
    test_nt_query_object();

    if (g_fails) {
        fprintf(stderr, "TEST_H88_P2_PERF1_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H88_P2_PERF1_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
