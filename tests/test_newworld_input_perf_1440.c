/* Wave 1440: Regression & perf test for New World input/cursor hot-path + Class 2 siblings:
 *   - src/user32_input.cpp: tt_SetCursor & tt_set_cursor_internal (UIN-1) zero-lock fast path,
 *       DestroyCursor / slot-reuse / AttachThreadInput / multi-thread ownership invalidation,
 *       DefWindowProcW(WM_SETCURSOR), tt_ShowCursor (UIN-2) sign-flip gate,
 *       tt_ClipCursor (UIN-3) SHM no-op skip, tt_SetCursorPos (UIN-4) single-lock + SHM no-op skip.
 *   - src/user32_misc.cpp: hit_test_mouse, deepest_child_or (UMS-1), window_from_point_impl (UMS-2)
 *       childless skip, zero-alloc geom path, >16 HTTRANSPARENT SBO+overflow path.
 *   - src/user32_xproc.cpp: xchildren_of (UXP-1) atomic empty-count skip.
 *   - src/user32_rawinput.cpp: track_motion (URI-1) off-track_lock cursor_inside + generation ABA,
 *       inject_mouse (URI-2) single lookup, RegisterRawInputDevices reserve_regs geometric growth.
 */
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

static double now_ms(void)
{
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart * 1000.0 / (double)f.QuadPart;
}

static HCURSOR make_custom_cursor(BYTE xor_val)
{
    BYTE and_mask[128], xor_mask[128];
    memset(and_mask, 0xFF, sizeof and_mask);
    memset(xor_mask, xor_val, sizeof xor_mask);
    and_mask[0] = 0x00;
    return CreateCursor(GetModuleHandleW(NULL), 1, 1, 32, 32, and_mask, xor_mask);
}

/* ---- Window procs ---- */
static volatile LONG g_mm_count = 0;
static volatile LONG g_leave_count = 0;
static volatile LONG g_last_mm_x = -1, g_last_mm_y = -1;
static volatile HWND g_last_mm_hwnd = NULL;

static LRESULT CALLBACK main_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_MOUSEMOVE) {
        InterlockedIncrement(&g_mm_count);
        g_last_mm_hwnd = h;
        g_last_mm_x = (LONG)(short)LOWORD(l);
        g_last_mm_y = (LONG)(short)HIWORD(l);
        return 0;
    }
    if (m == WM_MOUSELEAVE) {
        InterlockedIncrement(&g_leave_count);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static LRESULT CALLBACK trans_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NCHITTEST)
        return HTTRANSPARENT;
    return DefWindowProcW(h, m, w, l);
}

static void drain_msgs(HWND h)
{
    MSG msg;
    while (PeekMessageW(&msg, h, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

/* ---- Cross-thread AttachThreadInput & ownership test helper ---- */
struct attach_arg {
    DWORD main_tid;
    HCURSOR set_cur;
    HANDLE ev_ready;
    HANDLE ev_go;
    HANDLE ev_done;
    HANDLE ev_detach;
    HCURSOR seen_before;
};

static DWORD WINAPI attach_worker(LPVOID p)
{
    struct attach_arg *a = (struct attach_arg *)p;
    MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(a->ev_ready);
    WaitForSingleObject(a->ev_go, 3000);
    a->seen_before = GetCursor();
    SetCursor(a->set_cur);
    SetEvent(a->ev_done);
    WaitForSingleObject(a->ev_detach, 3000);
    return 0;
}

/* ---- Review #2 & #3 regression worker: non-owning ShowCursor flip + AttachThreadInput detach ---- */
struct rev23_arg {
    const WCHAR *cls;
    HINSTANCE hi;
    HANDLE ev_step1_ready;
    HANDLE ev_step2_go;
    HANDLE ev_step2_done;
    HANDLE ev_step3_go;
    HANDLE ev_step3_done;
    DWORD flags_nonown_before_def;
    DWORD flags_nonown_after_def;
    DWORD flags_attached_def;
    DWORD flags_detached_def;
};

static DWORD get_cursor_flags(void)
{
    CURSORINFO ci;
    memset(&ci, 0, sizeof ci);
    ci.cbSize = sizeof ci;
    if (!GetCursorInfo(&ci)) return 0xFFFFFFFFu;
    return ci.flags;
}

static DWORD WINAPI rev23_worker(LPVOID p)
{
    struct rev23_arg *a = (struct rev23_arg *)p;
    HWND hw = CreateWindowExW(0, a->cls, L"rev23", WS_POPUP, 400, 400, 100, 100, NULL, NULL, a->hi, NULL);
    /* Review #2: arm T2's TLS cursor fast path via DefWindowProcW(WM_SETCURSOR), then call
     * ShowCursor(FALSE) while T1 owns active_hwnd (non-owning!), then run DefWindowProcW again. */
    DefWindowProcW(hw, WM_SETCURSOR, (WPARAM)hw, MAKELONG(HTCLIENT, WM_MOUSEMOVE));
    DefWindowProcW(hw, WM_SETCURSOR, (WPARAM)hw, MAKELONG(HTCLIENT, WM_MOUSEMOVE));
    ShowCursor(FALSE); /* T2 total = -1; T1 owns cursor so show_cursor_count stays 0 */
    a->flags_nonown_before_def = get_cursor_flags();
    DefWindowProcW(hw, WM_SETCURSOR, (WPARAM)hw, MAKELONG(HTCLIENT, WM_MOUSEMOVE));
    a->flags_nonown_after_def = get_cursor_flags();

    /* Keep T2 show_delta = -1 for Review #3 (T1 has +1, attached combined = 0). */
    SetEvent(a->ev_step1_ready);
    WaitForSingleObject(a->ev_step2_go, 3000);
    /* Now attached to T1 (+1 + -1 = 0 -> visible): arm T2's TLS fast path twice */
    DefWindowProcW(hw, WM_SETCURSOR, (WPARAM)hw, MAKELONG(HTCLIENT, WM_MOUSEMOVE));
    DefWindowProcW(hw, WM_SETCURSOR, (WPARAM)hw, MAKELONG(HTCLIENT, WM_MOUSEMOVE));
    a->flags_attached_def = get_cursor_flags();
    SetEvent(a->ev_step2_done);

    WaitForSingleObject(a->ev_step3_go, 3000);
    /* Now detached from T1: T2's own total is -1, must NOT hit stale cursor_noop_fast! */
    DefWindowProcW(hw, WM_SETCURSOR, (WPARAM)hw, MAKELONG(HTCLIENT, WM_MOUSEMOVE));
    a->flags_detached_def = get_cursor_flags();

    ShowCursor(TRUE); /* restore T2 delta to 0 */
    DestroyWindow(hw);
    SetEvent(a->ev_step3_done);
    return 0;
}

static void test_rev23_nonowning_and_detach(HINSTANCE hi, const WCHAR *main_cls, HWND main_win)
{
    SetActiveWindow(main_win);
    DefWindowProcW(main_win, WM_SETCURSOR, (WPARAM)main_win, MAKELONG(HTCLIENT, WM_MOUSEMOVE));
    CHECK(get_cursor_flags() == CURSOR_SHOWING, "rev23 initial cursor visible");

    struct rev23_arg a;
    memset(&a, 0, sizeof a);
    a.cls = main_cls;
    a.hi = hi;
    a.ev_step1_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    a.ev_step2_go    = CreateEventW(NULL, TRUE, FALSE, NULL);
    a.ev_step2_done  = CreateEventW(NULL, TRUE, FALSE, NULL);
    a.ev_step3_go    = CreateEventW(NULL, TRUE, FALSE, NULL);
    a.ev_step3_done  = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD t2 = 0;
    HANDLE hTh = CreateThread(NULL, 0, rev23_worker, &a, 0, &t2);
    CHECK(hTh != NULL, "CreateThread rev23_worker");
    if (hTh) {
        WaitForSingleObject(a.ev_step1_ready, 3000);
        CHECK(a.flags_nonown_before_def == CURSOR_SHOWING,
              "rev2 non-owning ShowCursor(FALSE) left T1 visible (flags=%lu)", (unsigned long)a.flags_nonown_before_def);
        CHECK(a.flags_nonown_after_def == 0,
              "rev2 DefWindowProcW(WM_SETCURSOR) after non-owning ShowCursor(FALSE) must hide cursor (flags=%lu)",
              (unsigned long)a.flags_nonown_after_def);

        /* Review #3: T1 ShowCursor(TRUE) (+1) + T2 (-1) -> attach -> combined 0 (visible) */
        CHECK(ShowCursor(TRUE) == 1, "rev3 T1 ShowCursor(TRUE) == 1");
        CHECK(AttachThreadInput(GetCurrentThreadId(), t2, TRUE), "rev3 AttachThreadInput TRUE");
        SetEvent(a.ev_step2_go);
        WaitForSingleObject(a.ev_step2_done, 3000);
        CHECK(a.flags_attached_def == CURSOR_SHOWING,
              "rev3 attached DefWindowProcW(WM_SETCURSOR) combined=0 must show cursor (flags=%lu)",
              (unsigned long)a.flags_attached_def);

        /* Detach T1 <-> T2: T2 now has total=-1 and must NOT hit stale cursor_noop_fast */
        CHECK(AttachThreadInput(GetCurrentThreadId(), t2, FALSE), "rev3 AttachThreadInput FALSE");
        SetEvent(a.ev_step3_go);
        WaitForSingleObject(a.ev_step3_done, 3000);
        CHECK(a.flags_detached_def == 0,
              "rev3 detached DefWindowProcW(WM_SETCURSOR) with T2 total=-1 must hide cursor (flags=%lu)",
              (unsigned long)a.flags_detached_def);

        WaitForSingleObject(hTh, 3000);
        CloseHandle(hTh);
        CHECK(ShowCursor(FALSE) == 0, "rev3 restore T1 ShowCursor to 0");
        DefWindowProcW(main_win, WM_SETCURSOR, (WPARAM)main_win, MAKELONG(HTCLIENT, WM_MOUSEMOVE));
        CHECK(get_cursor_flags() == CURSOR_SHOWING, "rev3 restored main cursor visible");
    }
    CloseHandle(a.ev_step1_ready);
    CloseHandle(a.ev_step2_go);
    CloseHandle(a.ev_step2_done);
    CloseHandle(a.ev_step3_go);
    CloseHandle(a.ev_step3_done);
}

static void test_cursor_fast_path_and_invalidation(HWND main_win, HCURSOR cls_cur)
{
    HCURSOR hArrow = LoadCursorW(NULL, IDC_ARROW);
    HCURSOR hHand  = LoadCursorW(NULL, IDC_HAND);
    HCURSOR hIbeam = LoadCursorW(NULL, IDC_IBEAM);
    CHECK(hArrow && hHand && hIbeam, "LoadCursorW stock cursors");

    /* 1. Repeated same-cursor SetCursor (fast path) + transitions */
    SetCursor(hArrow);
    CHECK(GetCursor() == hArrow, "GetCursor == hArrow");
    double t0 = now_ms();
    for (int i = 0; i < 50000; i++) {
        HCURSOR prev = SetCursor(hArrow);
        if (prev != hArrow) { CHECK(0, "SetCursor(same) iter %d got %p", i, prev); break; }
    }
    double t_set = now_ms() - t0;

    CHECK(SetCursor(hHand) == hArrow, "SetCursor(hHand) prev == hArrow");
    CHECK(GetCursor() == hHand, "GetCursor == hHand");
    CHECK(SetCursor(hHand) == hHand, "SetCursor(hHand) repeat");

    /* 2. SetCursor(NULL) repeated */
    CHECK(SetCursor(NULL) == hHand, "SetCursor(NULL) prev == hHand");
    CHECK(GetCursor() == NULL, "GetCursor == NULL");
    CHECK(SetCursor(NULL) == NULL, "SetCursor(NULL) repeat");
    CHECK(SetCursor(hArrow) == NULL, "SetCursor(hArrow) after NULL");

    /* 3. Invalid cursor handle must fail with ERROR_INVALID_CURSOR_HANDLE without clobbering */
    SetLastError(0);
    HCURSOR bad = SetCursor((HCURSOR)(uintptr_t)0x1234);
    CHECK(bad == NULL && GetLastError() == ERROR_INVALID_CURSOR_HANDLE,
          "SetCursor(invalid) bad=%p gle=%lu", bad, (unsigned long)GetLastError());
    CHECK(GetCursor() == hArrow, "invalid SetCursor preserved hArrow");

    /* 4. Custom cursor + DestroyCursor invalidation + dead-cursor repeat + slot reuse */
    HCURSOR hC1 = make_custom_cursor(0x55);
    CHECK(hC1 != NULL, "CreateCursor hC1");
    CHECK(SetCursor(hC1) == hArrow, "SetCursor(hC1) prev == hArrow");
    CHECK(SetCursor(hC1) == hC1, "SetCursor(hC1) repeat");
    CHECK(SetCursor(hC1) == hC1, "SetCursor(hC1) repeat 2");

    /* Destroy an unrelated custom cursor: icon_epoch bumps, hC1 stays valid */
    HCURSOR hOther = make_custom_cursor(0x33);
    CHECK(hOther != NULL && DestroyCursor(hOther), "create/destroy unrelated cursor");
    CHECK(SetCursor(hC1) == hC1, "SetCursor(hC1) after unrelated DestroyCursor");
    CHECK(SetCursor(hC1) == hC1, "SetCursor(hC1) re-armed fast path");

    /* Destroy active custom cursor: DestroyCursor returns FALSE without error (Win11),
     * and subsequent SetCursor(hC1) MUST return NULL without ERROR_INVALID_CURSOR_HANDLE (even twice!). */
    SetLastError(0);
    BOOL dc = DestroyCursor(hC1);
    CHECK(!dc && GetLastError() == 0, "DestroyCursor(active) dc=%d gle=%lu", dc, (unsigned long)GetLastError());
    SetLastError(0);
    HCURSOR after_dead1 = SetCursor(hC1);
    CHECK(after_dead1 == NULL && GetLastError() == 0,
          "SetCursor(dead active) #1 got=%p gle=%lu", after_dead1, (unsigned long)GetLastError());
    SetLastError(0);
    HCURSOR after_dead2 = SetCursor(hC1);
    CHECK(after_dead2 == NULL && GetLastError() == 0,
          "SetCursor(dead active) #2 got=%p gle=%lu", after_dead2, (unsigned long)GetLastError());

    /* Create new custom cursor (may reuse hC1's handle slot!) */
    HCURSOR hC2 = make_custom_cursor(0xAA);
    CHECK(hC2 != NULL, "CreateCursor hC2");
    CHECK(SetCursor(hC2) == NULL, "SetCursor(hC2) prev was destroyed -> NULL");
    CHECK(SetCursor(hC2) == hC2, "SetCursor(hC2) repeat");
    CHECK(SetCursor(hArrow) == hC2, "SetCursor(hArrow) prev == hC2");
    CHECK(DestroyCursor(hC2), "DestroyCursor(hC2) inactive");

    /* 5. DefWindowProcW(WM_SETCURSOR) (UIN-1) */
    LRESULT sr = DefWindowProcW(main_win, WM_SETCURSOR, (WPARAM)main_win, MAKELONG(HTCLIENT, WM_MOUSEMOVE));
    CHECK(sr == FALSE, "DefWindowProcW(WM_SETCURSOR HTCLIENT) == FALSE");
    CHECK(GetCursor() == cls_cur, "DefWindowProcW set class cursor");
    double t1 = now_ms();
    for (int i = 0; i < 10000; i++) {
        if (DefWindowProcW(main_win, WM_SETCURSOR, (WPARAM)main_win, MAKELONG(HTCLIENT, WM_MOUSEMOVE)) != FALSE) {
            CHECK(0, "DefWindowProcW(WM_SETCURSOR) iter %d != FALSE", i);
            break;
        }
    }
    double t_def = now_ms() - t1;
    CHECK(GetCursor() == cls_cur, "DefWindowProcW kept class cursor");
    LRESULT sz = DefWindowProcW(main_win, WM_SETCURSOR, (WPARAM)main_win, MAKELONG(HTLEFT, WM_MOUSEMOVE));
    CHECK(sz == TRUE, "DefWindowProcW(WM_SETCURSOR HTLEFT) == TRUE");
    CHECK(GetCursor() == LoadCursorW(NULL, IDC_SIZEWE), "HTLEFT set IDC_SIZEWE");
    DefWindowProcW(main_win, WM_SETCURSOR, (WPARAM)main_win, MAKELONG(HTCLIENT, WM_MOUSEMOVE));
    CHECK(GetCursor() == cls_cur, "HTCLIENT restored class cursor");

    /* 6. AttachThreadInput cross-thread cursor invalidation */
    struct attach_arg aa;
    memset(&aa, 0, sizeof aa);
    aa.main_tid = GetCurrentThreadId();
    aa.set_cur = hIbeam;
    aa.ev_ready  = CreateEventW(NULL, TRUE, FALSE, NULL);
    aa.ev_go     = CreateEventW(NULL, TRUE, FALSE, NULL);
    aa.ev_done   = CreateEventW(NULL, TRUE, FALSE, NULL);
    aa.ev_detach = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD wtid = 0;
    HANDLE hTh = CreateThread(NULL, 0, attach_worker, &aa, 0, &wtid);
    CHECK(hTh != NULL, "CreateThread attach_worker");
    if (hTh) {
        WaitForSingleObject(aa.ev_ready, 3000);
        SetCursor(hArrow);
        SetCursor(hArrow); /* arm TLS fast path on main thread */
        CHECK(AttachThreadInput(aa.main_tid, wtid, TRUE), "AttachThreadInput TRUE");
        SetEvent(aa.ev_go);
        WaitForSingleObject(aa.ev_done, 3000);
        CHECK(aa.seen_before == hArrow, "attached worker saw hArrow, got %p", aa.seen_before);
        CHECK(GetCursor() == hIbeam, "main thread GetCursor saw worker's hIbeam, got %p", GetCursor());
        CHECK(SetCursor(hArrow) == hIbeam, "main thread SetCursor invalidated by worker's hIbeam");
        CHECK(AttachThreadInput(aa.main_tid, wtid, FALSE), "AttachThreadInput FALSE");
        SetEvent(aa.ev_detach);
        WaitForSingleObject(hTh, 3000);
        CloseHandle(hTh);
    }
    CloseHandle(aa.ev_ready);
    CloseHandle(aa.ev_go);
    CloseHandle(aa.ev_done);
    CloseHandle(aa.ev_detach);

    printf("  perf: 50k SetCursor(same)=%.2f ms, 10k DefWindowProc(WM_SETCURSOR)=%.2f ms\n", t_set, t_def);
}

static void test_show_cursor_sign_flips(void)
{
    CURSORINFO ci;
    HCURSOR hArrow = LoadCursorW(NULL, IDC_ARROW);
    SetCursor(hArrow);

    /* Sequence: 0 -> 1 -> 2 -> 1 -> 0 -> -1 -> -2 -> -1 -> 0 */
    const struct { BOOL arg; int want; DWORD flags; } seq[] = {
        { TRUE,   1, CURSOR_SHOWING },
        { TRUE,   2, CURSOR_SHOWING },
        { FALSE,  1, CURSOR_SHOWING },
        { FALSE,  0, CURSOR_SHOWING },
        { FALSE, -1, 0 },
        { FALSE, -2, 0 },
        { TRUE,  -1, 0 },
        { TRUE,   0, CURSOR_SHOWING },
    };
    for (size_t i = 0; i < sizeof(seq) / sizeof(seq[0]); i++) {
        int r = ShowCursor(seq[i].arg);
        CHECK(r == seq[i].want, "ShowCursor step %zu: got %d want %d", i, r, seq[i].want);
        memset(&ci, 0, sizeof ci);
        ci.cbSize = sizeof ci;
        CHECK(GetCursorInfo(&ci), "GetCursorInfo step %zu", i);
        CHECK(ci.flags == seq[i].flags, "GetCursorInfo flags step %zu: got %lu want %lu",
              i, (unsigned long)ci.flags, (unsigned long)seq[i].flags);
    }

    /* SetCursor while hidden, then flip visible */
    CHECK(ShowCursor(FALSE) == -1, "hide to -1");
    CHECK(SetCursor(hArrow) == hArrow, "SetCursor while hidden");
    CHECK(SetCursor(hArrow) == hArrow, "SetCursor repeat while hidden");
    memset(&ci, 0, sizeof ci); ci.cbSize = sizeof ci;
    CHECK(GetCursorInfo(&ci) && ci.flags == 0, "hidden after SetCursor");
    CHECK(ShowCursor(TRUE) == 0, "show back to 0");
    memset(&ci, 0, sizeof ci); ci.cbSize = sizeof ci;
    CHECK(GetCursorInfo(&ci) && ci.flags == CURSOR_SHOWING, "visible after ShowCursor(TRUE)");

    /* Rapid non-flipping ShowCursor calls */
    CHECK(ShowCursor(TRUE) == 1, "bump to 1");
    double t0 = now_ms();
    for (int i = 0; i < 5000; i++) {
        if (ShowCursor(TRUE) != 2 || ShowCursor(FALSE) != 1) {
            CHECK(0, "ShowCursor non-flip mismatch at %d", i);
            break;
        }
    }
    double t_show = now_ms() - t0;
    CHECK(ShowCursor(FALSE) == 0, "restore ShowCursor to 0");
    printf("  perf: 10k non-flip ShowCursor=%.2f ms\n", t_show);
}

static void test_clip_and_setcursorpos(HWND main_win)
{
    RECT desk = {0}, r1 = { 60, 60, 260, 260 }, r2 = { 100, 100, 220, 220 }, got = {0};
    CHECK(GetClipCursor(&desk), "GetClipCursor initial");

    CHECK(ClipCursor(&r1), "ClipCursor r1");
    CHECK(GetClipCursor(&got) && memcmp(&got, &r1, sizeof r1) == 0,
          "GetClipCursor == r1 (%ld,%ld,%ld,%ld)", got.left, got.top, got.right, got.bottom);

    /* Repeated same-rect ClipCursor (UIN-3 SHM no-op fast path) */
    double t0 = now_ms();
    for (int i = 0; i < 5000; i++) {
        if (!ClipCursor(&r1)) { CHECK(0, "ClipCursor(same) failed at %d", i); break; }
    }
    double t_clip = now_ms() - t0;
    CHECK(GetClipCursor(&got) && memcmp(&got, &r1, sizeof r1) == 0, "GetClipCursor still r1");

    /* SetCursorPos + clamp inside r2 */
    CHECK(SetCursorPos(70, 70), "SetCursorPos(70,70)");
    POINT pt = {0};
    CHECK(GetCursorPos(&pt) && pt.x == 70 && pt.y == 70, "GetCursorPos == (70,70), got (%ld,%ld)", pt.x, pt.y);

    CHECK(ClipCursor(&r2), "ClipCursor r2 clamps cursor");
    CHECK(GetClipCursor(&got) && memcmp(&got, &r2, sizeof r2) == 0, "GetClipCursor == r2");
    CHECK(GetCursorPos(&pt) && pt.x >= r2.left && pt.x < r2.right && pt.y >= r2.top && pt.y < r2.bottom,
          "cursor clamped into r2: (%ld,%ld)", pt.x, pt.y);

    /* Unclip + repeated NULL ClipCursor */
    CHECK(ClipCursor(NULL), "ClipCursor(NULL)");
    for (int i = 0; i < 1000; i++) {
        if (!ClipCursor(NULL)) { CHECK(0, "ClipCursor(NULL) repeat failed"); break; }
    }
    CHECK(GetClipCursor(&got) && memcmp(&got, &desk, sizeof desk) == 0, "GetClipCursor restored desk");

    /* SetCursorPos same-coord no-op vs moved (UIN-4) */
    CHECK(SetCursorPos(150, 150), "SetCursorPos(150,150)");
    drain_msgs(NULL);
    g_mm_count = 0;
    double t1 = now_ms();
    for (int i = 0; i < 5000; i++) {
        if (!SetCursorPos(150, 150)) { CHECK(0, "SetCursorPos(same) failed"); break; }
    }
    double t_pos = now_ms() - t1;
    drain_msgs(NULL);
    CHECK(GetCursorPos(&pt) && pt.x == 150 && pt.y == 150, "GetCursorPos == (150,150)");
    CHECK(g_mm_count == 0, "same-coord SetCursorPos generated %ld spurious WM_MOUSEMOVE", (long)g_mm_count);

    CHECK(SetCursorPos(160, 165), "SetCursorPos(160,165)");
    drain_msgs(NULL);
    CHECK(GetCursorPos(&pt) && pt.x == 160 && pt.y == 165, "GetCursorPos == (160,165)");
    CHECK(g_mm_count >= 1 && g_last_mm_hwnd == main_win,
          "moved SetCursorPos delivered WM_MOUSEMOVE count=%ld hwnd=%p want=%p",
          (long)g_mm_count, g_last_mm_hwnd, main_win);
    printf("  perf: 5k ClipCursor(same)=%.2f ms, 5k SetCursorPos(same)=%.2f ms\n", t_clip, t_pos);
}

static void test_hittest_and_children(HINSTANCE hi, const WCHAR *main_cls, const WCHAR *trans_cls, HWND main_win)
{
    /* 1. Childless window fast path (UMS-1, UMS-2, UXP-1) */
    POINT p_in = { 180, 180 };
    CHECK(WindowFromPoint(p_in) == main_win, "childless WindowFromPoint == main_win");
    POINT c_in = p_in;
    ScreenToClient(main_win, &c_in);
    CHECK(ChildWindowFromPointEx(main_win, c_in, CWP_ALL) == main_win, "childless ChildWindowFromPointEx == main_win");

    double t0 = now_ms();
    for (int i = 0; i < 5000; i++) {
        if (WindowFromPoint(p_in) != main_win) { CHECK(0, "WindowFromPoint mismatch at %d", i); break; }
    }
    double t_wfp = now_ms() - t0;

    /* 2. Nested children: main_win -> c1 -> gc1, plus disabled child c_dis */
    HWND c1 = CreateWindowExW(0, main_cls, L"c1", WS_CHILD | WS_VISIBLE,
                              20, 20, 120, 120, main_win, NULL, hi, NULL);
    HWND gc1 = CreateWindowExW(0, main_cls, L"gc1", WS_CHILD | WS_VISIBLE,
                               10, 10, 60, 60, c1, NULL, hi, NULL);
    HWND c_dis = CreateWindowExW(0, main_cls, L"c_dis", WS_CHILD | WS_VISIBLE | WS_DISABLED,
                                 160, 20, 80, 80, main_win, NULL, hi, NULL);
    CHECK(c1 && gc1 && c_dis, "create nested + disabled children");

    POINT p_gc1 = { 45, 45 };
    ClientToScreen(main_win, &p_gc1);
    CHECK(WindowFromPoint(p_gc1) == gc1, "WindowFromPoint nested == gc1, got %p", WindowFromPoint(p_gc1));
    POINT cl_gc1 = { 45, 45 };
    CHECK(ChildWindowFromPointEx(main_win, cl_gc1, CWP_ALL) == c1, "ChildWindowFromPointEx == c1");

    POINT p_dis = { 190, 50 };
    ClientToScreen(main_win, &p_dis);
    CHECK(WindowFromPoint(p_dis) == main_win, "WindowFromPoint over disabled child == parent, got %p",
          WindowFromPoint(p_dis));

    /* 3. >16 overlapping HTTRANSPARENT children (verifies SBO[16] + overflow in UMS-2!) */
    HWND trans[20];
    for (int i = 0; i < 20; i++) {
        trans[i] = CreateWindowExW(0, trans_cls, L"t", WS_CHILD | WS_VISIBLE,
                                   20, 20, 120, 120, main_win, NULL, hi, NULL);
        CHECK(trans[i] != NULL, "create HTTRANSPARENT child %d", i);
        SetWindowPos(trans[i], HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    }
    /* WindowFromPoint sends WM_NCHITTEST -> must skip all 20 HTTRANSPARENT children and hit gc1! */
    CHECK(WindowFromPoint(p_gc1) == gc1,
          "WindowFromPoint skips 20 HTTRANSPARENT children -> gc1 (%p), got %p", gc1, WindowFromPoint(p_gc1));

    for (int i = 0; i < 20; i++) DestroyWindow(trans[i]);
    DestroyWindow(c_dis);
    DestroyWindow(gc1);
    DestroyWindow(c1);

    /* 4. Overlapping top-level W2 shown above main_win -> retargeting on WM_MOUSEMOVE */
    HWND w2 = CreateWindowExW(WS_EX_TOPMOST, main_cls, L"w2", WS_POPUP | WS_VISIBLE,
                              120, 120, 120, 120, NULL, NULL, hi, NULL);
    CHECK(w2 != NULL, "create overlapping top-level w2");
    CHECK(WindowFromPoint(p_in) == w2, "WindowFromPoint hits overlapping top-level w2");
    g_last_mm_hwnd = NULL;
    SetCursorPos(175, 175);
    drain_msgs(NULL);
    CHECK(g_last_mm_hwnd == w2, "WM_MOUSEMOVE delivered to top-level w2, got %p", g_last_mm_hwnd);

    ShowWindow(w2, SW_HIDE);
    CHECK(WindowFromPoint(p_in) == main_win, "WindowFromPoint returns to main_win after hiding w2");
    g_last_mm_hwnd = NULL;
    SetCursorPos(185, 185);
    drain_msgs(NULL);
    CHECK(g_last_mm_hwnd == main_win, "WM_MOUSEMOVE returned to main_win, got %p", g_last_mm_hwnd);
    DestroyWindow(w2);

    printf("  perf: 5k childless WindowFromPoint=%.2f ms\n", t_wfp);
}

static void test_tme_and_sendinput(HWND main_win)
{
    /* Place cursor inside main_win [50,50)-(350,350) */
    CHECK(SetCursorPos(150, 150), "SetCursorPos inside for TME");
    drain_msgs(NULL);
    g_leave_count = 0;

    TRACKMOUSEEVENT tme;
    memset(&tme, 0, sizeof tme);
    tme.cbSize = sizeof tme;
    tme.dwFlags = TME_LEAVE;
    tme.hwndTrack = main_win;
    CHECK(TrackMouseEvent(&tme), "TrackMouseEvent(TME_LEAVE) inside");

    TRACKMOUSEEVENT q;
    memset(&q, 0, sizeof q);
    q.cbSize = sizeof q;
    q.dwFlags = TME_QUERY;
    CHECK(TrackMouseEvent(&q) && q.hwndTrack == main_win && (q.dwFlags & TME_LEAVE),
          "TME_QUERY armed flags=0x%lx hwnd=%p", (unsigned long)q.dwFlags, q.hwndTrack);

    /* Move cursor inside main_win via SetCursorPos + SendInput -> must NOT fire WM_MOUSELEAVE */
    for (int i = 0; i < 20; i++) {
        SetCursorPos(155 + i, 155 + i);
    }
    INPUT inp;
    memset(&inp, 0, sizeof inp);
    inp.type = INPUT_MOUSE;
    inp.mi.dwFlags = MOUSEEVENTF_MOVE;
    inp.mi.dx = 10;
    inp.mi.dy = 5;
    CHECK(SendInput(1, &inp, sizeof inp) == 1, "SendInput relative move inside");
    drain_msgs(NULL);
    CHECK(g_leave_count == 0, "no WM_MOUSELEAVE while moving inside, got %ld", (long)g_leave_count);
    POINT pt = {0};
    CHECK(GetCursorPos(&pt) && pt.x == 184 && pt.y == 179,
          "SendInput relative move landed at (%ld,%ld) want (184,179)", pt.x, pt.y);

    /* Move outside main_win [50,350) via SendInput -> must fire WM_MOUSELEAVE exactly once */
    memset(&inp, 0, sizeof inp);
    inp.type = INPUT_MOUSE;
    inp.mi.dwFlags = MOUSEEVENTF_MOVE;
    inp.mi.dx = 300;
    inp.mi.dy = 0;
    CHECK(SendInput(1, &inp, sizeof inp) == 1, "SendInput move outside");
    drain_msgs(NULL);
    CHECK(g_leave_count == 1, "WM_MOUSELEAVE fired once on leave, got %ld", (long)g_leave_count);

    memset(&q, 0, sizeof q); q.cbSize = sizeof q; q.dwFlags = TME_QUERY;
    CHECK(TrackMouseEvent(&q) && q.dwFlags == 0, "TME_QUERY cleared after leave, flags=0x%lx", (unsigned long)q.dwFlags);

    /* Arm TME_LEAVE while already outside -> immediate WM_MOUSELEAVE */
    g_leave_count = 0;
    memset(&tme, 0, sizeof tme); tme.cbSize = sizeof tme; tme.dwFlags = TME_LEAVE; tme.hwndTrack = main_win;
    CHECK(TrackMouseEvent(&tme), "TrackMouseEvent while outside");
    drain_msgs(NULL);
    CHECK(g_leave_count == 1, "immediate WM_MOUSELEAVE when armed outside, got %ld", (long)g_leave_count);

    /* Arm inside then TME_CANCEL -> moving out must NOT fire WM_MOUSELEAVE */
    SetCursorPos(150, 150);
    drain_msgs(NULL);
    g_leave_count = 0;
    memset(&tme, 0, sizeof tme); tme.cbSize = sizeof tme; tme.dwFlags = TME_LEAVE; tme.hwndTrack = main_win;
    CHECK(TrackMouseEvent(&tme), "TrackMouseEvent before cancel");
    tme.dwFlags = TME_CANCEL | TME_LEAVE;
    CHECK(TrackMouseEvent(&tme), "TrackMouseEvent TME_CANCEL");
    SetCursorPos(450, 450);
    drain_msgs(NULL);
    CHECK(g_leave_count == 0, "no WM_MOUSELEAVE after TME_CANCEL, got %ld", (long)g_leave_count);

    /* Re-arm inside and verify TME_HOVER + TME_LEAVE together survive interior motion without spurious leave */
    SetCursorPos(150, 150);
    drain_msgs(NULL);
    g_leave_count = 0;
    memset(&tme, 0, sizeof tme);
    tme.cbSize = sizeof tme;
    tme.dwFlags = TME_LEAVE | TME_HOVER;
    tme.hwndTrack = main_win;
    tme.dwHoverTime = 5000;
    CHECK(TrackMouseEvent(&tme), "TrackMouseEvent(TME_LEAVE|TME_HOVER)");
    for (int i = 0; i < 10; i++) SetCursorPos(150 + i * 4, 150 + i * 4);
    drain_msgs(NULL);
    CHECK(g_leave_count == 0, "no leave during interior TME_LEAVE|TME_HOVER motion");
    memset(&q, 0, sizeof q); q.cbSize = sizeof q; q.dwFlags = TME_QUERY;
    CHECK(TrackMouseEvent(&q) && (q.dwFlags & (TME_LEAVE | TME_HOVER)) == (TME_LEAVE | TME_HOVER),
          "TME_LEAVE|TME_HOVER still armed flags=0x%lx", (unsigned long)q.dwFlags);
    /* Cancel only TME_HOVER -> TME_LEAVE must still fire when moving outside! */
    tme.dwFlags = TME_CANCEL | TME_HOVER;
    CHECK(TrackMouseEvent(&tme), "TrackMouseEvent cancel hover only");
    SetCursorPos(450, 450);
    drain_msgs(NULL);
    CHECK(g_leave_count == 1, "TME_LEAVE still fired after hover-only cancel, got %ld", (long)g_leave_count);
}

static void test_rawinput_reg_growth(HWND main_win)
{
    /* Register 256 distinct (usage_page, usage) pairs one-by-one (tests geometric 2x reserve_regs) */
    const UINT N = 256;
    for (UINT i = 0; i < N; i++) {
        RAWINPUTDEVICE d;
        d.usUsagePage = (USHORT)(0xFF00u + (i >> 4));
        d.usUsage     = (USHORT)(0x0010u + (i & 0x0Fu));
        d.dwFlags     = 0;
        d.hwndTarget  = main_win;
        if (!RegisterRawInputDevices(&d, 1, sizeof d)) {
            CHECK(0, "RegisterRawInputDevices add iter %u failed", i);
            return;
        }
    }
    UINT cnt = 0;
    UINT qret = GetRegisteredRawInputDevices(NULL, &cnt, sizeof(RAWINPUTDEVICE));
    CHECK((qret == 0 || (qret == (UINT)-1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER)) && cnt >= N,
          "GetRegisteredRawInputDevices qret=%u count=%u want >= %u", qret, cnt, N);
    RAWINPUTDEVICE *list = (RAWINPUTDEVICE *)calloc(cnt ? cnt : 1, sizeof(RAWINPUTDEVICE));
    CHECK(list != NULL, "alloc rawinput list");
    if (list && cnt >= N) {
        UINT got = GetRegisteredRawInputDevices(list, &cnt, sizeof(RAWINPUTDEVICE));
        CHECK(got >= N, "GetRegisteredRawInputDevices filled=%u", got);
    }
    free(list);

    for (UINT i = 0; i < N; i++) {
        RAWINPUTDEVICE d;
        d.usUsagePage = (USHORT)(0xFF00u + (i >> 4));
        d.usUsage     = (USHORT)(0x0010u + (i & 0x0Fu));
        d.dwFlags     = RIDEV_REMOVE;
        d.hwndTarget  = NULL;
        if (!RegisterRawInputDevices(&d, 1, sizeof d)) {
            CHECK(0, "RegisterRawInputDevices remove iter %u failed", i);
            break;
        }
    }
}

int main(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    HCURSOR cls_cur = LoadCursorW(NULL, IDC_CROSS);
    const WCHAR *main_cls = L"NWInputPerfMain1440";
    const WCHAR *trans_cls = L"NWInputPerfTrans1440";

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = main_wndproc;
    wc.hInstance = hi;
    wc.hCursor = cls_cur;
    wc.lpszClassName = main_cls;
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW main");

    wc.lpfnWndProc = trans_wndproc;
    wc.hCursor = NULL;
    wc.lpszClassName = trans_cls;
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW trans");

    HWND main_win = CreateWindowExW(0, main_cls, L"NWInputPerf", WS_POPUP | WS_VISIBLE,
                                    50, 50, 300, 300, NULL, NULL, hi, NULL);
    CHECK(main_win != NULL, "CreateWindowExW main_win");
    if (!main_win) return 1;
    SetForegroundWindow(main_win);
    SetActiveWindow(main_win);
    SetFocus(main_win);
    drain_msgs(NULL);

    test_cursor_fast_path_and_invalidation(main_win, cls_cur);
    test_rev23_nonowning_and_detach(hi, main_cls, main_win);
    test_show_cursor_sign_flips();
    test_clip_and_setcursorpos(main_win);
    test_hittest_and_children(hi, main_cls, trans_cls, main_win);
    test_tme_and_sendinput(main_win);
    test_rawinput_reg_growth(main_win);

    DestroyWindow(main_win);
    if (g_fail) {
        fprintf(stderr, "TEST_NEWWORLD_INPUT_PERF_1440 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_NEWWORLD_INPUT_PERF_1440 OK\n");
    return 0;
}
