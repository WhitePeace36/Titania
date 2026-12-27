/* Topic 498: Deadlock mouse-movement smoothness & pure-Windows RawInput / Wayland contention fixes:
 *  1. 1x1 ClipCursor + relative pointer motion (flags=0, not RIDEV_NOLEGACY): delivers every
 *     WM_INPUT raw delta 1:1 WITHOUT flooding MainThrd with identical-coord WM_MOUSEMOVE messages.
 *  2. Wider ClipCursor (virtual cursor actually moves): delivers both WM_INPUT and WM_MOUSEMOVE,
 *     and stops posting WM_MOUSEMOVE once clamped at the clip boundary.
 *  3. Repeated no-op ClipCursor(&same_rect) and ClipCursor(NULL): keeps clip & cursor intact with
 *     zero spurious WM_MOUSEMOVE; inverted rect still rejected.
 *  4. SDLRawInput-style MsgWaitForMultipleObjectsEx(..., QS_RAWINPUT, ...) + GetRawInputBuffer
 *     in both normal (flags=0) and MWMO_INPUTAVAILABLE modes under rapid single & batched bursts,
 *     internal thread-call drain, and timer coexistence (zero lost wakeups).
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

typedef BOOL (WINAPI *wl_test_ptr_t)(HWND, int, int, UINT, BOOL, UINT);
typedef BOOL (WINAPI *test_post_call_t)(void);
static wl_test_ptr_t wl_test_ptr;
static test_post_call_t test_post_call;

/* 64-bit RAWINPUT block layout returned by GetRawInputBuffer on both x64 and i386 (WOW64) */
typedef struct { DWORD dwType, dwSize; ULONGLONG hDevice, wParam; } HDR64;
typedef struct { HDR64 header; union { RAWMOUSE mouse; RAWKEYBOARD keyboard; } data; } RAW64;
#define MOUSE_BLOCK (sizeof(HDR64) + sizeof(RAWMOUSE))

static HWND main_win;
static int main_moves;
static int main_inputs;
static LONG main_raw_dx, main_raw_dy;

static LRESULT CALLBACK main_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_MOUSEMOVE) {
        main_moves++;
    } else if (m == WM_INPUT) {
        RAWINPUT ri;
        UINT sz = sizeof ri;
        if (GetRawInputData((HRAWINPUT)lp, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER)) != (UINT)-1 &&
            ri.header.dwType == RIM_TYPEMOUSE) {
            main_inputs++;
            main_raw_dx += ri.data.mouse.lLastX;
            main_raw_dy += ri.data.mouse.lLastY;
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void pump_main(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static void test_clipcursor_relative_motion(void)
{
    RAWINPUTDEVICE rid = { 1, 2, 0, main_win };   /* flags=0, NOT RIDEV_NOLEGACY (like Deadlock/SDL3) */
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid));

    /* 1. 1x1 pinned ClipCursor (SDL3 relative mode) */
    RECT pin = { 200, 200, 201, 201 };
    CHECK(ClipCursor(&pin));
    pump_main();
    POINT p = { 0, 0 };
    CHECK(GetCursorPos(&p) && p.x == 200 && p.y == 200);

    main_moves = 0; main_inputs = 0; main_raw_dx = 0; main_raw_dy = 0;
    /* 30 single relative moves + 20 batched moves (4 bursts of 5) = 50 total events */
    for (int i = 0; i < 30; i++)
        CHECK(wl_test_ptr(main_win, 3, -2, 9, FALSE, 1));
    for (int i = 0; i < 4; i++)
        CHECK(wl_test_ptr(main_win, -1, 4, 9, FALSE, 5));
    pump_main();
    CHECK(main_inputs == 50);
    CHECK(main_raw_dx == 30 * 3 + 20 * (-1));
    CHECK(main_raw_dy == 30 * (-2) + 20 * 4);
    CHECK(main_moves == 0);   /* ZERO identical-coord WM_MOUSEMOVE flood */
    CHECK(GetCursorPos(&p) && p.x == 200 && p.y == 200);

    /* 2. Repeated no-op ClipCursor(&pin) keeps clip & cursor intact with zero WM_MOUSEMOVE */
    main_moves = 0;
    for (int i = 0; i < 100; i++)
        CHECK(ClipCursor(&pin));
    pump_main();
    RECT got = { 0 };
    CHECK(GetClipCursor(&got) && memcmp(&got, &pin, sizeof pin) == 0);
    CHECK(GetCursorPos(&p) && p.x == 200 && p.y == 200);
    CHECK(main_moves == 0);

    /* Inverted rect succeeds on Win11 26100 (sweep121_win26100_{x64,x86}.tsv S121-OSS-32) and preserves existing clip */
    RECT bad = { 210, 200, 200, 201 };
    CHECK(ClipCursor(&bad));
    CHECK(GetClipCursor(&got) && memcmp(&got, &pin, sizeof pin) == 0);

    /* 3. Wider ClipCursor with hidden cursor (pointer_locked=true): WM_MOUSEMOVE fires when cursor moves */
    ShowCursor(FALSE);
    RECT wide = { 150, 150, 250, 250 };
    CHECK(ClipCursor(&wide));
    CHECK(SetCursorPos(200, 200));
    pump_main();
    main_moves = 0; main_inputs = 0; main_raw_dx = 0; main_raw_dy = 0;

    CHECK(wl_test_ptr(main_win, 12, -7, 9, FALSE, 1));
    pump_main();
    CHECK(main_inputs == 1 && main_raw_dx == 12 && main_raw_dy == -7);
    CHECK(main_moves >= 1);
    CHECK(GetCursorPos(&p) && p.x == 212 && p.y == 193);

    /* Push to right boundary (x = 249), then push further right (clamped: no more WM_MOUSEMOVE) */
    CHECK(wl_test_ptr(main_win, 100, 0, 9, FALSE, 1));
    pump_main();
    CHECK(GetCursorPos(&p) && p.x == 249 && p.y == 193);
    main_moves = 0; main_inputs = 0; main_raw_dx = 0; main_raw_dy = 0;
    for (int i = 0; i < 10; i++)
        CHECK(wl_test_ptr(main_win, 5, 0, 9, FALSE, 1));
    pump_main();
    CHECK(main_inputs == 10 && main_raw_dx == 50 && main_raw_dy == 0);
    CHECK(main_moves == 0);
    CHECK(GetCursorPos(&p) && p.x == 249 && p.y == 193);

    /* Restore and test repeated ClipCursor(NULL) */
    ShowCursor(TRUE);
    CHECK(ClipCursor(NULL));
    pump_main();
    main_moves = 0;
    for (int i = 0; i < 10; i++)
        CHECK(ClipCursor(NULL));
    pump_main();
    CHECK(main_moves == 0);

    rid.dwFlags = RIDEV_REMOVE; rid.hwndTarget = NULL;
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid));
}

struct raw_worker_ctx {
    HANDLE ready_ev;
    HANDLE stop_ev;
    HANDLE done_ev;
    DWORD mw_flags;
    int target_count;
    int got_count;
    LONG sum_dx, sum_dy;
    int order_ok;
    int timeouts;
    int post_internal_once;
    HWND msg_win;
};

static DWORD WINAPI raw_worker_proc(void *arg)
{
    struct raw_worker_ctx *c = (struct raw_worker_ctx *)arg;
    c->msg_win = CreateWindowExW(0, L"Message", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, GetModuleHandleW(NULL), NULL);
    if (!c->msg_win) { SetEvent(c->ready_ev); return 1; }
    RAWINPUTDEVICE rid = { 1, 2, 0, c->msg_win };   /* flags=0 like SDLRawInput */
    if (!RegisterRawInputDevices(&rid, 1, sizeof rid)) { DestroyWindow(c->msg_win); SetEvent(c->ready_ev); return 2; }

    static char __attribute__((aligned(8))) buf[256 * sizeof(RAW64)];
    SetEvent(c->ready_ev);

    int expect_dx = 1;
    c->order_ok = 1;
    while (c->got_count < c->target_count) {
        if (c->post_internal_once && c->got_count == 0) {
            c->post_internal_once = 0;
            /* Queue an internal message on this thread's own queue; MsgWait must drain it internally and keep waiting */
            test_post_call();
        }
        DWORD r = MsgWaitForMultipleObjectsEx(1, &c->stop_ev, 3000, QS_RAWINPUT, c->mw_flags);
        if (r == WAIT_OBJECT_0) break;
        if (r == WAIT_TIMEOUT) { c->timeouts++; break; }
        if (r != WAIT_OBJECT_0 + 1) { c->timeouts++; break; }
        for (;;) {
            UINT sz = sizeof buf;
            UINT n = GetRawInputBuffer((RAWINPUT *)buf, &sz, sizeof(RAWINPUTHEADER));
            if (n == 0 || n == (UINT)-1) break;
            for (UINT i = 0; i < n; i++) {
                RAW64 *b = (RAW64 *)(buf + i * MOUSE_BLOCK);
                if (b->header.dwType == RIM_TYPEMOUSE) {
                    if (b->data.mouse.lLastX != expect_dx) c->order_ok = 0;
                    expect_dx++;
                    c->sum_dx += b->data.mouse.lLastX;
                    c->sum_dy += b->data.mouse.lLastY;
                    c->got_count++;
                }
            }
        }
    }

    rid.dwFlags = RIDEV_REMOVE; rid.hwndTarget = NULL;
    RegisterRawInputDevices(&rid, 1, sizeof rid);
    DestroyWindow(c->msg_win);
    SetEvent(c->done_ev);
    return 0;
}

static void run_raw_worker_burst(DWORD mw_flags, int with_internal)
{
    struct raw_worker_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.mw_flags = mw_flags;
    ctx.post_internal_once = with_internal;
    /* 120 singles + 40 batched bursts of 8 = 440 events */
    ctx.target_count = 120 + 40 * 8;

    RECT pin = { 200, 200, 201, 201 };
    CHECK(ClipCursor(&pin));
    pump_main();
    main_moves = 0;

    HANDLE th = CreateThread(NULL, 0, raw_worker_proc, &ctx, 0, NULL);
    CHECK(th != NULL);
    CHECK(WaitForSingleObject(ctx.ready_ev, 3000) == WAIT_OBJECT_0);
    Sleep(15);   /* let worker enter MsgWaitForMultipleObjectsEx */

    LONG expected_sum_dx = 0, expected_sum_dy = 0;
    int seq = 1;
    /* Single events with tiny spacing to exercise repeated sleep/wake transitions */
    for (int i = 0; i < 120; i++) {
        int dx = seq++;
        int dy = (i & 1) ? -1 : 1;
        CHECK(wl_test_ptr(main_win, dx, dy, 9, FALSE, 1));
        expected_sum_dx += dx;
        expected_sum_dy += dy;
        if ((i % 15) == 14) Sleep(1);
    }
    /* Rapid back-to-back burst to stress concurrent producer/consumer wakeups */
    for (int i = 0; i < 320; i++) {
        int dx = seq++;
        int dy = -2;
        CHECK(wl_test_ptr(main_win, dx, dy, 9, FALSE, 1));
        expected_sum_dx += dx;
        expected_sum_dy += dy;
        if ((i % 32) == 31) Sleep(1);
    }

    CHECK(WaitForSingleObject(ctx.done_ev, 5000) == WAIT_OBJECT_0);
    SetEvent(ctx.stop_ev);
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0);
    CloseHandle(th);
    CloseHandle(ctx.ready_ev);
    CloseHandle(ctx.stop_ev);
    CloseHandle(ctx.done_ev);
    pump_main();
    CHECK(ClipCursor(NULL));

    CHECK(ctx.timeouts == 0);
    CHECK(ctx.got_count == ctx.target_count);
    CHECK(ctx.order_ok == 1);
    CHECK(ctx.sum_dx == expected_sum_dx);
    CHECK(ctx.sum_dy == expected_sum_dy);
    CHECK(main_moves == 0);
}

static DWORD WINAPI raw_batch_worker_proc(void *arg)
{
    struct raw_worker_ctx *c = (struct raw_worker_ctx *)arg;
    c->msg_win = CreateWindowExW(0, L"Message", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, GetModuleHandleW(NULL), NULL);
    if (!c->msg_win) { SetEvent(c->ready_ev); return 1; }
    RAWINPUTDEVICE rid = { 1, 2, 0, c->msg_win };
    if (!RegisterRawInputDevices(&rid, 1, sizeof rid)) { DestroyWindow(c->msg_win); SetEvent(c->ready_ev); return 2; }

    static char __attribute__((aligned(8))) buf[256 * sizeof(RAW64)];
    SetEvent(c->ready_ev);

    while (c->got_count < c->target_count) {
        DWORD r = MsgWaitForMultipleObjectsEx(1, &c->stop_ev, 3000, QS_RAWINPUT, c->mw_flags);
        if (r == WAIT_OBJECT_0) break;
        if (r != WAIT_OBJECT_0 + 1) { c->timeouts++; break; }
        for (;;) {
            UINT sz = sizeof buf;
            UINT n = GetRawInputBuffer((RAWINPUT *)buf, &sz, sizeof(RAWINPUTHEADER));
            if (n == 0 || n == (UINT)-1) break;
            for (UINT i = 0; i < n; i++) {
                RAW64 *b = (RAW64 *)(buf + i * MOUSE_BLOCK);
                if (b->header.dwType == RIM_TYPEMOUSE) {
                    c->sum_dx += b->data.mouse.lLastX;
                    c->sum_dy += b->data.mouse.lLastY;
                    c->got_count++;
                }
            }
        }
    }

    rid.dwFlags = RIDEV_REMOVE; rid.hwndTarget = NULL;
    RegisterRawInputDevices(&rid, 1, sizeof rid);
    DestroyWindow(c->msg_win);
    SetEvent(c->done_ev);
    return 0;
}

static void test_batched_dispatch_wakes(void)
{
    struct raw_worker_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.mw_flags = 0;
    ctx.target_count = 50 * 8;   /* 50 Wayland-style dispatch batches of 8 events each = 400 events */

    RECT pin = { 200, 200, 201, 201 };
    CHECK(ClipCursor(&pin));
    pump_main();
    main_moves = 0;

    HANDLE th = CreateThread(NULL, 0, raw_batch_worker_proc, &ctx, 0, NULL);
    CHECK(th != NULL);
    CHECK(WaitForSingleObject(ctx.ready_ev, 3000) == WAIT_OBJECT_0);
    Sleep(15);

    LONG exp_dx = 0, exp_dy = 0;
    for (int b = 0; b < 50; b++) {
        int dx = (b % 7) + 1;
        int dy = -((b % 5) + 1);
        CHECK(wl_test_ptr(main_win, dx, dy, 9, FALSE, 8));
        exp_dx += 8 * dx;
        exp_dy += 8 * dy;
        if ((b % 5) == 4) Sleep(1);
    }

    CHECK(WaitForSingleObject(ctx.done_ev, 5000) == WAIT_OBJECT_0);
    SetEvent(ctx.stop_ev);
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0);
    CloseHandle(th);
    CloseHandle(ctx.ready_ev);
    CloseHandle(ctx.stop_ev);
    CloseHandle(ctx.done_ev);
    pump_main();
    CHECK(ClipCursor(NULL));

    CHECK(ctx.timeouts == 0);
    CHECK(ctx.got_count == 400);
    CHECK(ctx.sum_dx == exp_dx);
    CHECK(ctx.sum_dy == exp_dy);
    CHECK(main_moves == 0);
}

static void test_msgwait_inputavailable_and_timer(void)
{
    /* Verify MWMO_INPUTAVAILABLE still wakes when QS_RAWINPUT was cleared from q->changed
     * by GetQueueStatus() while unread WM_INPUT entries remain in the ring, and times out when empty. */
    RAWINPUTDEVICE rid = { 1, 2, 0, main_win };
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid));
    pump_main();

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL);

    /* Empty queue: both normal and MWMO_INPUTAVAILABLE must time out */
    CHECK(MsgWaitForMultipleObjectsEx(1, &ev, 20, QS_RAWINPUT, 0) == WAIT_TIMEOUT);
    CHECK(MsgWaitForMultipleObjectsEx(1, &ev, 20, QS_RAWINPUT, MWMO_INPUTAVAILABLE) == WAIT_TIMEOUT);

    /* Inject 2 raw events, then clear q->changed via GetQueueStatus(QS_RAWINPUT) without reading them */
    CHECK(wl_test_ptr(main_win, 7, -3, 9, FALSE, 2));
    DWORD qs = GetQueueStatus(QS_RAWINPUT);
    CHECK((LOWORD(qs) & QS_RAWINPUT) != 0 && (HIWORD(qs) & QS_RAWINPUT) != 0);
    /* Normal mode: q->changed is now 0, so flags=0 times out */
    CHECK(MsgWaitForMultipleObjectsEx(1, &ev, 20, QS_RAWINPUT, 0) == WAIT_TIMEOUT);
    /* MWMO_INPUTAVAILABLE: unread WM_INPUT still in ring -> must wake immediately! */
    CHECK(MsgWaitForMultipleObjectsEx(1, &ev, 500, QS_RAWINPUT, MWMO_INPUTAVAILABLE) == WAIT_OBJECT_0 + 1);

    /* Drain via GetRawInputBuffer and verify MWMO_INPUTAVAILABLE now times out */
    static char __attribute__((aligned(8))) buf[16 * sizeof(RAW64)];
    UINT sz = sizeof buf;
    UINT n = GetRawInputBuffer((RAWINPUT *)buf, &sz, sizeof(RAWINPUTHEADER));
    CHECK(n == 2);
    CHECK(MsgWaitForMultipleObjectsEx(1, &ev, 20, QS_RAWINPUT, MWMO_INPUTAVAILABLE) == WAIT_TIMEOUT);

    /* Timer coexistence: ensure timers still wake MsgWaitForMultipleObjectsEx when earliest_due != ~0ull */
    UINT_PTR tid = SetTimer(main_win, 498, 25, NULL);
    CHECK(tid != 0);
    DWORD r = MsgWaitForMultipleObjectsEx(1, &ev, 1000, QS_TIMER, 0);
    CHECK(r == WAIT_OBJECT_0 + 1);
    MSG m;
    CHECK(PeekMessageW(&m, main_win, WM_TIMER, WM_TIMER, PM_REMOVE) && m.wParam == 498);
    CHECK(KillTimer(main_win, 498));

    CloseHandle(ev);
    rid.dwFlags = RIDEV_REMOVE; rid.hwndTarget = NULL;
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid));
}

int main(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    wl_test_ptr = (wl_test_ptr_t)GetProcAddress(u32, "TitaniaWlTestPointer");
    test_post_call = (test_post_call_t)GetProcAddress(u32, "TitaniaTestPostCall");
    CHECK(wl_test_ptr != NULL && test_post_call != NULL);
    if (!wl_test_ptr || !test_post_call) return 1;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = main_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"DeadlockMouse498";
    CHECK(RegisterClassW(&wc) != 0);

    main_win = CreateWindowExW(0, L"DeadlockMouse498", L"DeadlockMouse498",
                               WS_POPUP | WS_VISIBLE, 100, 100, 400, 400,
                               NULL, NULL, wc.hInstance, NULL);
    CHECK(main_win != NULL);
    SetForegroundWindow(main_win);
    SetActiveWindow(main_win);
    SetFocus(main_win);
    pump_main();

    test_clipcursor_relative_motion();
    run_raw_worker_burst(0, 1);
    run_raw_worker_burst(MWMO_INPUTAVAILABLE, 0);
    test_batched_dispatch_wakes();
    test_msgwait_inputavailable_and_timer();

    DestroyWindow(main_win);
    printf("DEADLOCK_MOUSE_498 %s (fails=%d)\n", fails ? "FAIL" : "OK", fails);
    return fails ? 1 : 0;
}
