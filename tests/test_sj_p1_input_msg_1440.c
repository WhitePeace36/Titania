/* Regression tests for Strafe-Judder P1/P2 Input & Message Queue fixes (w1440):
 *   T-4:      Sub-ms MsgWaitForMultipleObjectsEx & GetMessageW timer precision (no +1ms ceiling)
 *   SJ-INP-3: SetCursorPos no-op fast path while ClipCursor active (no mmove_ring flood) + ClipCursor(non-NULL) fast path
 *   SJ-INP-4: Key auto-repeat preserves GetKeyState toggle bit 0, RIDEV_NOLEGACY skips legacy msgs, lock-free raw_invalidate
 *   SJ-INP-5: GetLastInputInfo().dwTime aligned with GetTickCount() (never underflows by 1 ms)
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef BOOL (WINAPI *fn_TitaniaTestPostCall)(void);
typedef BOOL (WINAPI *fn_TitaniaInjectKey)(UINT evdev, BOOL down, UINT utf32);

static double qpc_ms(void)
{
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart * 1000.0 / (double)f.QuadPart;
}

/* ============================================================================
 * 1. T-4: Sub-ms MsgWaitForMultipleObjectsEx & GetMessageW timer precision
 * ============================================================================ */
struct wake_ctx {
    HANDLE start_ev;
    HANDLE stop_ev;
    HANDLE target_ev;
    HANDLE target_thr;
    int signal_after_ms;
    BOOL queue_apc;
};

static volatile LONG g_apc_ran;
static VOID CALLBACK test_apc_cb(ULONG_PTR param)
{
    InterlockedAdd(&g_apc_ran, (LONG)param);
}

static DWORD WINAPI internal_poke_thread(void *arg)
{
    struct wake_ctx *c = (struct wake_ctx *)arg;
    WaitForSingleObject(c->start_ev, 5000);
    double t0 = qpc_ms();
    while (WaitForSingleObject(c->stop_ev, 0) != WAIT_OBJECT_0) {
        if (c->signal_after_ms > 0 && qpc_ms() - t0 >= (double)c->signal_after_ms) {
            if (c->queue_apc && c->target_thr)
                QueueUserAPC(test_apc_cb, c->target_thr, 1);
            else if (c->target_ev)
                SetEvent(c->target_ev);
            break;
        }
        Sleep(1);
        if (qpc_ms() - t0 > 50.0) break;
    }
    return 0;
}

static void test_t4_msg_wait_precision(HWND hwnd)
{
    /* 2a. MsgWaitForMultipleObjectsEx(0, NULL, 5, ...) with a shorter unseen timer cutting wait */
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}
    double t0 = qpc_ms();
    DWORD r = MsgWaitForMultipleObjectsEx(0, NULL, 8, QS_ALLINPUT, 0);
    double dt = qpc_ms() - t0;
    CHECK(r == WAIT_TIMEOUT, "T-4 MsgWait(n=0, 8ms) r=0x%lx", r);
    CHECK(dt >= 7.5 && dt < 25.0, "T-4 MsgWait(n=0, 8ms) dt=%.3f ms", dt);

    /* 2b. MsgWaitForMultipleObjectsEx(1, &ev, FALSE, 8, ...) with signaled event mid-wait */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE start_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct wake_ctx ctx = { start_ev, stop_ev, ev, NULL, 3, FALSE };
    HANDLE th = CreateThread(NULL, 0, internal_poke_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "T-4 create wake thread");
    if (th) {
        t0 = qpc_ms();
        SetEvent(start_ev);
        r = MsgWaitForMultipleObjectsEx(1, &ev, 50, QS_ALLINPUT, 0);
        dt = qpc_ms() - t0;
        SetEvent(stop_ev);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        CHECK(r == WAIT_OBJECT_0, "T-4 MsgWait(n=1, event) r=0x%lx", r);
        CHECK(dt >= 2.0 && dt < 35.0, "T-4 MsgWait(n=1, event) dt=%.3f ms", dt);
    }

    /* 2c. MsgWaitForMultipleObjectsEx(1, &ev, FALSE, 6, ...) timing out cleanly with an active unseen timer
     *     (QS_KEY excludes QS_TIMER, so timer_cut wakes at fractional-ms remainders and loops!) */
    ResetEvent(ev);
    UINT_PTR tid = SetTimer(hwnd, 404, 2, NULL);
    CHECK(tid != 0, "T-4 SetTimer");
    t0 = qpc_ms();
    r = MsgWaitForMultipleObjectsEx(1, &ev, 6, QS_KEY, 0);
    dt = qpc_ms() - t0;
    CHECK(r == WAIT_TIMEOUT, "T-4 MsgWait(n=1, 6ms timer_cut timeout) r=0x%lx", r);
    CHECK(dt >= 5.5 && dt < 25.0, "T-4 MsgWait(n=1, 6ms timer_cut timeout) dt=%.3f ms", dt);
    KillTimer(hwnd, 404);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}
    /* Also verify n=0 with TitaniaTestPostCall internal message drain + fractional remainder */
    fn_TitaniaTestPostCall post_call = (fn_TitaniaTestPostCall)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaTestPostCall");
    if (post_call) post_call();
    t0 = qpc_ms();
    r = MsgWaitForMultipleObjectsEx(0, NULL, 5, QS_INPUT, 0);
    dt = qpc_ms() - t0;
    CHECK(r == WAIT_TIMEOUT, "T-4 MsgWait(n=0, 5ms internal-drain) r=0x%lx", r);
    CHECK(dt >= 4.5 && dt < 20.0, "T-4 MsgWait(n=0, 5ms internal-drain) dt=%.3f ms", dt);

    /* 2c-ii. ms == 1 handle wait (must stay queued in tt_wait_ex, not fall into 100us polling) */
    ResetEvent(ev);
    t0 = qpc_ms();
    r = MsgWaitForMultipleObjectsEx(1, &ev, 1, QS_ALLINPUT, 0);
    dt = qpc_ms() - t0;
    CHECK(r == WAIT_TIMEOUT, "T-4 MsgWait(n=1, 1ms timeout) r=0x%lx", r);
    CHECK(dt >= 0.9 && dt < 20.0, "T-4 MsgWait(n=1, 1ms timeout) dt=%.3f ms", dt);
    SetEvent(ev);
    r = MsgWaitForMultipleObjectsEx(1, &ev, 1, QS_ALLINPUT, 0);
    CHECK(r == WAIT_OBJECT_0, "T-4 MsgWait(n=1, 1ms signaled) r=0x%lx", r);

    /* 2c-iii. MWMO_WAITALL + unseen timer expiring mid-wait (must advance timers_seen, never busy-spin!) */
    ResetEvent(ev);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    UINT_PTR tid_all = SetTimer(hwnd, 406, 2, NULL);
    CHECK(tid_all != 0, "T-4 SetTimer MWMO_WAITALL");
    t0 = qpc_ms();
    r = MsgWaitForMultipleObjectsEx(1, &ev, 10, QS_TIMER, MWMO_WAITALL);
    dt = qpc_ms() - t0;
    CHECK(r == WAIT_TIMEOUT, "T-4 MWMO_WAITALL + unseen timer timeout r=0x%lx", r);
    CHECK(dt >= 9.0 && dt < 40.0, "T-4 MWMO_WAITALL + unseen timer dt=%.3f ms", dt);
    CHECK((GetQueueStatus(QS_TIMER) & QS_TIMER) != 0, "T-4 MWMO_WAITALL marked QS_TIMER");
    /* MWMO_WAITALL with INFINITE timeout and an unseen timer expiring before handle signals */
    ResetEvent(ev);
    ResetEvent(start_ev);
    ResetEvent(stop_ev);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    struct wake_ctx ctx_all = { start_ev, stop_ev, ev, NULL, 12, FALSE };
    HANDLE th_all = CreateThread(NULL, 0, internal_poke_thread, &ctx_all, 0, NULL);
    CHECK(th_all != NULL, "T-4 create MWMO_WAITALL thread");
    if (th_all) {
        SetEvent(start_ev);
        r = MsgWaitForMultipleObjectsEx(1, &ev, INFINITE, QS_TIMER, MWMO_WAITALL);
        SetEvent(stop_ev);
        WaitForSingleObject(th_all, 2000);
        CloseHandle(th_all);
        CHECK(r == WAIT_OBJECT_0, "T-4 MWMO_WAITALL(INFINITE) + unseen timer r=0x%lx", r);
    }
    KillTimer(hwnd, 406);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);

    /* 2c-iv. MWMO_ALERTABLE + QueueUserAPC (both n=1 and n=0) */
    HANDLE self_thr = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self_thr, THREAD_SET_CONTEXT, FALSE, 0);
    CHECK(self_thr != NULL, "T-4 dup self thread");
    if (self_thr) {
        for (int with_h = 0; with_h <= 1; with_h++) {
            InterlockedExchange(&g_apc_ran, 0);
            ResetEvent(ev);
            ResetEvent(start_ev);
            ResetEvent(stop_ev);
            struct wake_ctx ctx_apc = { start_ev, stop_ev, NULL, self_thr, 3, TRUE };
            HANDLE th_apc = CreateThread(NULL, 0, internal_poke_thread, &ctx_apc, 0, NULL);
            CHECK(th_apc != NULL, "T-4 create APC thread (%d)", with_h);
            if (th_apc) {
                SetEvent(start_ev);
                r = MsgWaitForMultipleObjectsEx(with_h ? 1 : 0, with_h ? &ev : NULL, 60, QS_ALLINPUT, MWMO_ALERTABLE);
                SetEvent(stop_ev);
                WaitForSingleObject(th_apc, 2000);
                CloseHandle(th_apc);
                CHECK(r == WAIT_IO_COMPLETION && InterlockedCompareExchange(&g_apc_ran, 0, 0) == 1,
                      "T-4 MWMO_ALERTABLE(n=%d) r=0x%lx apc=%ld", with_h, r, g_apc_ran);
            }
        }
        CloseHandle(self_thr);
    }
    CloseHandle(ev); CloseHandle(start_ev); CloseHandle(stop_ev);

    /* 2d. GetMessageW with short SetTimer (10 ms) over 12 ticks: must not systematically overshoot +1 ms/tick */
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}
    tid = SetTimer(hwnd, 405, 10, NULL);
    CHECK(tid != 0, "T-4 SetTimer 10ms");
    int ticks = 0;
    t0 = qpc_ms();
    while (ticks < 12) {
        BOOL gm = GetMessageW(&m, hwnd, WM_TIMER, WM_TIMER);
        if (gm <= 0) break;
        if (m.message == WM_TIMER && m.wParam == 405) ticks++;
    }
    dt = qpc_ms() - t0;
    KillTimer(hwnd, 405);
    CHECK(ticks == 12, "T-4 GetMessageW timer ticks=%d", ticks);
    /* 12 ticks * 10ms = 120ms nominal; allow scheduler jitter while catching systematic multi-ms drift */
    CHECK(dt >= 105.0 && dt < 260.0, "T-4 GetMessageW 12x10ms total dt=%.2f ms", dt);
}

/* ============================================================================
 * 3. SJ-INP-3: SetCursorPos no-op fast path while clipped + no mmove_ring flood
 *              + ClipCursor(non-NULL) no-op fast path
 * ============================================================================ */
static void test_sj_inp_3(HWND hwnd)
{
    ShowWindow(hwnd, SW_SHOW);
    ValidateRect(hwnd, NULL);
    SetForegroundWindow(hwnd);
    ClipCursor(NULL);

    /* Record two distinct points before clipping */
    CHECK(SetCursorPos(100, 100), "SJ-INP-3 SetCursorPos(100,100)");
    CHECK(SetCursorPos(120, 120), "SJ-INP-3 SetCursorPos(120,120)");

    RECT rc = { 50, 50, 300, 300 };
    CHECK(ClipCursor(&rc), "SJ-INP-3 ClipCursor(50,50,300,300)");
    RECT got_rc = {};
    CHECK(GetClipCursor(&got_rc) && got_rc.left == 50 && got_rc.top == 50 &&
          got_rc.right == 300 && got_rc.bottom == 300,
          "SJ-INP-3 GetClipCursor=(%ld,%ld,%ld,%ld)", got_rc.left, got_rc.top, got_rc.right, got_rc.bottom);

    /* Hammer no-op SetCursorPos(120,120) and ClipCursor(&rc) 200 times while clipped */
    for (int i = 0; i < 200; i++) {
        CHECK(SetCursorPos(120, 120), "SJ-INP-3 SetCursorPos no-op %d", i);
        CHECK(ClipCursor(&rc), "SJ-INP-3 ClipCursor no-op %d", i);
    }
    POINT pt = {};
    CHECK(GetCursorPos(&pt) && pt.x == 120 && pt.y == 120, "SJ-INP-3 pos=(%ld,%ld)", pt.x, pt.y);

    /* Verify mmove_ring[64] was NOT flooded with 200 duplicate (120,120) entries: (100,100) must still be found! */
    MOUSEMOVEPOINT query = { 120, 120, 0, 0 };
    MOUSEMOVEPOINT hist[64];
    memset(hist, 0, sizeof hist);
    int n = GetMouseMovePointsEx(sizeof(MOUSEMOVEPOINT), &query, hist, 64, GMMP_USE_DISPLAY_POINTS);
    CHECK(n >= 2, "SJ-INP-3 GetMouseMovePointsEx n=%d err=%lu", n, GetLastError());
    BOOL found_100 = FALSE;
    for (int i = 0; i < n; i++) {
        if (hist[i].x == 100 && hist[i].y == 100) { found_100 = TRUE; break; }
    }
    CHECK(found_100, "SJ-INP-3 (100,100) evicted from mmove_ring by no-op SetCursorPos (n=%d)", n);

    /* Verify changing ClipCursor to a new rect that excludes (120,120) still clamps cursor */
    RECT rc2 = { 150, 150, 260, 260 };
    CHECK(ClipCursor(&rc2), "SJ-INP-3 ClipCursor(rc2)");
    CHECK(GetCursorPos(&pt) && pt.x >= 150 && pt.x < 260 && pt.y >= 150 && pt.y < 260,
          "SJ-INP-3 clamped pos=(%ld,%ld)", pt.x, pt.y);
    CHECK(GetClipCursor(&got_rc) && got_rc.left == 150 && got_rc.top == 150 &&
          got_rc.right == 260 && got_rc.bottom == 260,
          "SJ-INP-3 GetClipCursor rc2=(%ld,%ld,%ld,%ld)", got_rc.left, got_rc.top, got_rc.right, got_rc.bottom);

    /* Verify SetCursorPos outside rc2 still clamps into rc2 even after fast-path cache populated */
    CHECK(SetCursorPos(160, 160), "SJ-INP-3 SetCursorPos(160,160)");
    CHECK(SetCursorPos(160, 160), "SJ-INP-3 SetCursorPos(160,160) no-op");
    CHECK(SetCursorPos(10, 10), "SJ-INP-3 SetCursorPos(10,10) clamped");
    CHECK(GetCursorPos(&pt) && pt.x == 150 && pt.y == 150, "SJ-INP-3 clamped to (150,150) got (%ld,%ld)", pt.x, pt.y);

    /* Verify ClipCursor with invalid pointer fails cleanly with ERROR_NOACCESS */
    SetLastError(0);
    CHECK(!ClipCursor((const RECT *)(ULONG_PTR)0x1000) && GetLastError() == ERROR_NOACCESS,
          "SJ-INP-3 bad ptr err=%lu", GetLastError());

    CHECK(ClipCursor(NULL), "SJ-INP-3 ClipCursor(NULL)");
}

/* ============================================================================
 * 4. SJ-INP-4: Key auto-repeat preserves GetKeyState toggle bit 0,
 *              RIDEV_NOLEGACY skips legacy messages, lock-free raw_invalidate
 * ============================================================================ */
static void send_vk(WORD vk, BOOL down)
{
    INPUT inp;
    memset(&inp, 0, sizeof inp);
    inp.type = INPUT_KEYBOARD;
    inp.ki.wVk = vk;
    inp.ki.wScan = (WORD)MapVirtualKeyW(vk, MAPVK_VK_TO_VSC);
    inp.ki.dwFlags = down ? 0 : KEYEVENTF_KEYUP;
    SendInput(1, &inp, sizeof inp);
}

static void test_sj_inp_4(HWND hwnd)
{
    SetFocus(hwnd);
    ValidateRect(hwnd, NULL);
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);

    /* 4a. Initial press -> dequeue WM_KEYDOWN -> record GetKeyState('A') incl. toggle bit 0 */
    send_vk('A', TRUE);
    BOOL got_down = FALSE;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        if (m.message == WM_KEYDOWN && m.wParam == 'A') got_down = TRUE;
        DispatchMessageW(&m);
    }
    CHECK(got_down, "SJ-INP-4 initial WM_KEYDOWN 'A'");
    SHORT s0 = GetKeyState('A');
    CHECK((s0 & 0x8000) != 0, "SJ-INP-4 initial GetKeyState('A')=0x%04x down bit", (unsigned short)s0);
    int tog0 = s0 & 1;

    /* 20 auto-repeat key-downs (without key-up): GetKeyState('A') BEFORE and AFTER dequeue must keep bit 15 & toggle bit 0 */
    fn_TitaniaInjectKey inject = (fn_TitaniaInjectKey)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaInjectKey");
    for (int i = 0; i < 20; i++) {
        if (inject && inject(0, FALSE, 0))
            inject(30 /* KEY_A */, TRUE, 'a');
        else
            send_vk('A', TRUE);
        /* Query GetKeyState BEFORE dequeuing repeat WM_KEYDOWN: must NOT wipe toggle bit 0! */
        SHORT sb = GetKeyState('A');
        CHECK((sb & 0x8000) != 0 && (sb & 1) == tog0,
              "SJ-INP-4 repeat %d pre-dequeue GetKeyState('A')=0x%04x want tog=%d", i, (unsigned short)sb, tog0);
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        SHORT sa = GetKeyState('A');
        CHECK((sa & 0x8000) != 0 && (sa & 1) == tog0,
              "SJ-INP-4 repeat %d post-dequeue GetKeyState('A')=0x%04x want tog=%d", i, (unsigned short)sa, tog0);
    }

    /* Release 'A' -> dequeue WM_KEYUP -> bit 15 clears, toggle bit preserved */
    if (inject && inject(0, FALSE, 0))
        inject(30 /* KEY_A */, FALSE, 0);
    else
        send_vk('A', FALSE);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    SHORT su = GetKeyState('A');
    CHECK((su & 0x8000) == 0 && (su & 1) == tog0,
          "SJ-INP-4 release GetKeyState('A')=0x%04x want tog=%d", (unsigned short)su, tog0);

    /* 4b. RIDEV_NOLEGACY + RawInput WM_INPUT + lock-free raw_invalidate */
    RAWINPUTDEVICE rid = { 1 /* HID_USAGE_PAGE_GENERIC */, 6 /* HID_USAGE_GENERIC_KEYBOARD */,
                           RIDEV_NOLEGACY | RIDEV_INPUTSINK, hwnd };
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid), "SJ-INP-4 RegisterRawInputDevices NOLEGACY err=%lu", GetLastError());
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}

    send_vk('D', TRUE);
    for (int i = 0; i < 6; i++) send_vk('D', TRUE);
    send_vk('D', FALSE);

    int raw_cnt = 0, legacy_cnt = 0;
    HRAWINPUT prev_h = NULL;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        if (m.message == WM_KEYDOWN || m.message == WM_KEYUP || m.message == WM_CHAR)
            legacy_cnt++;
        if (m.message == WM_INPUT) {
            HRAWINPUT cur_h = (HRAWINPUT)m.lParam;
            /* Previous HRAWINPUT must have been invalidated by lock-free raw_invalidate() */
            if (prev_h && prev_h != cur_h) {
                RAWINPUT tmp;
                UINT sz = sizeof tmp;
                SetLastError(0);
                UINT rv = GetRawInputData(prev_h, RID_INPUT, &tmp, &sz, sizeof(RAWINPUTHEADER));
                CHECK(rv == (UINT)-1 && GetLastError() == ERROR_INVALID_HANDLE,
                      "SJ-INP-4 prev HRAWINPUT still valid: rv=%u err=%lu", rv, GetLastError());
            }
            RAWINPUT ri;
            UINT sz = sizeof ri;
            UINT rv = GetRawInputData(cur_h, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER));
            CHECK(rv != (UINT)-1 && ri.header.dwType == RIM_TYPEKEYBOARD,
                  "SJ-INP-4 GetRawInputData cur failed: rv=%u err=%lu", rv, GetLastError());
            prev_h = cur_h;
            raw_cnt++;
        }
    }
    CHECK(legacy_cnt == 0, "SJ-INP-4 RIDEV_NOLEGACY leaked %d legacy key msgs", legacy_cnt);
    CHECK(raw_cnt >= 8, "SJ-INP-4 expected >=8 WM_INPUT msgs, got %d", raw_cnt);

    rid.dwFlags = RIDEV_REMOVE;
    rid.hwndTarget = NULL;
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid), "SJ-INP-4 unregister raw kbd");

    /* 4c. RIDEV_NOLEGACY OFF: legacy WM_KEYDOWN + TranslateMessage -> WM_CHAR parity */
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    send_vk('D', TRUE);
    send_vk('D', FALSE);
    BOOL got_char = FALSE;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        if (m.message == WM_KEYDOWN && m.wParam == 'D') TranslateMessage(&m);
        if (m.message == WM_CHAR && (m.wParam == 'd' || m.wParam == 'D')) got_char = TRUE;
        DispatchMessageW(&m);
    }
    CHECK(got_char, "SJ-INP-4 RIDEV_NOLEGACY OFF WM_CHAR 'd'/'D' missing");
}

/* ============================================================================
 * 5. SJ-INP-5: GetLastInputInfo().dwTime <= GetTickCount() (never underflows)
 * ============================================================================ */
static void test_sj_inp_5(void)
{
    int underflows = 0;
    for (int i = 0; i < 300; i++) {
        INPUT inp;
        memset(&inp, 0, sizeof inp);
        inp.type = INPUT_MOUSE;
        inp.mi.dwFlags = MOUSEEVENTF_MOVE;
        inp.mi.dx = 0;
        inp.mi.dy = 0;
        SendInput(1, &inp, sizeof inp);
        LASTINPUTINFO lii = { sizeof lii, 0 };
        CHECK(GetLastInputInfo(&lii), "SJ-INP-5 GetLastInputInfo");
        DWORD tc = GetTickCount();
        DWORD diff = tc - lii.dwTime;
        if (diff >= 0x80000000u) underflows++;
    }
    CHECK(underflows == 0, "SJ-INP-5 GetTickCount() - lii.dwTime underflowed %d/300 times", underflows);
}

int main(void)
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"SJ_P1_INPUT_MSG_1440";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"SJ_P1", WS_OVERLAPPEDWINDOW,
                                60, 60, 320, 240, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW");
    if (hwnd) {
        test_t4_msg_wait_precision(hwnd);
        test_sj_inp_3(hwnd);
        test_sj_inp_4(hwnd);
        test_sj_inp_5();
        DestroyWindow(hwnd);
    }
    if (g_fails) {
        fprintf(stderr, "TEST_SJ_P1_INPUT_MSG_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SJ_P1_INPUT_MSG_1440 OK\n");
    return 0;
}
