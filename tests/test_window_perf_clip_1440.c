/* Regression tests for B25B-WINDOW-PERF-CLIP-DPI (7 P2s):
 *   perf11_r7 : PERF-11 (early stop in hidden/destroying parent & bbox check before region work)
 *               & R7 (per-parent z-list hit testing, WS_EX_TOPMOST ordering, O(children))
 *   l5b1      : L5b-1 (GetClipboardFormatNameW with class atom & bad guest buf must not crash under win_lock)
 *   w19_180   : W19-180 (WM_CANCELMODE + WM_CAPTURECHANGED(0) before activation on fg loss;
 *                        ClipCursor reset on fg change, minimize, destroy; preserved within same app)
 *   w19_188   : W19-188 (150% DPI scaling in UNAWARE/SYSTEM_AWARE threads for ClientToScreen,
 *                        ScreenToClient, MapWindowPoints, WindowFromPoint, GetWindowPlacement, SetWindowPos)
 *   acx4      : ACX-4 (window creation activation context refcounted & active around WndProc/Dialog/
 *                      WM_TIMER/TIMERPROC/WM_DESTROY; hooks in caller ctx; C015000F/C0150010 mismatch)
 *   w17_7     : W17-7 (distinct A/W procs for user32 dual classes; A/W handles for non-dual RichEdit/comctl32;
 *                      CallWindowProc dispatches by proc's own A/W kind) */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf(" (err=%lu)\n", GetLastError()); fflush(stdout); fails++; } } while (0)
#define IS_HANDLE(p) (((ULONG_PTR)(p) >> 16) == 0xFFFFu)

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
}
static void pump_for(DWORD ms)
{
    for (DWORD t = GetTickCount(); GetTickCount() - t < ms; ) {
        MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
        pump();
    }
}
#define UNTIL(c) do { for (DWORD t_ = GetTickCount(); !(c) && GetTickCount() - t_ < 3000; ) pump_for(5); } while (0)

static double now_ms(void)
{
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart * 1000.0 / (double)f.QuadPart;
}

/* ================================================================== VEH helper */
static jmp_buf g_veh_jmp;
static volatile LONG g_veh_active;
static volatile DWORD g_veh_code;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (g_veh_active) {
        DWORD code = ep->ExceptionRecord->ExceptionCode;
        if (code == EXCEPTION_ACCESS_VIOLATION || code == 0xC015000Fu || code == 0xC0150010u) {
            g_veh_code = code;
            g_veh_active = 0;
            longjmp(g_veh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ================================================================== 1. PERF-11 & R7 */
static void test_perf11_r7(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Perf11R7Cls";
    RegisterClassW(&wc);

    /* A. Correctness: visible parent + overlapping/non-overlapping siblings */
    {
        HWND p = CreateWindowExW(0, L"Perf11R7Cls", L"vis", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                 20, 20, 400, 300, NULL, NULL, wc.hInstance, NULL);
        HWND c1 = CreateWindowExW(0, L"Perf11R7Cls", L"c1", WS_CHILD | WS_VISIBLE,
                                  10, 10, 60, 60, p, NULL, wc.hInstance, NULL);
        HWND c2 = CreateWindowExW(0, L"Perf11R7Cls", L"c2", WS_CHILD | WS_VISIBLE,
                                  40, 40, 60, 60, p, NULL, wc.hInstance, NULL);
        HWND c3 = CreateWindowExW(0, L"Perf11R7Cls", L"c3", WS_CHILD | WS_VISIBLE,
                                  220, 180, 60, 60, p, NULL, wc.hInstance, NULL);
        CHECK(p && c1 && c2 && c3, "create visible test windows");
        ValidateRect(p, NULL); ValidateRect(c1, NULL); ValidateRect(c2, NULL); ValidateRect(c3, NULL);
        /* Move c1 away from c2 (still nowhere near c3), then resize/destroy c1 to uncover c2 */
        MoveWindow(c1, 10, 120, 60, 60, TRUE);
        RECT ur = { 0 };
        CHECK(GetUpdateRect(p, &ur, FALSE), "parent dirty after visible child move");
        CHECK(!GetUpdateRect(c3, &ur, FALSE), "non-overlapping sibling c3 stays clean after move");
        MoveWindow(c1, 10, 10, 60, 60, TRUE);
        ValidateRect(p, NULL); ValidateRect(c2, NULL); ValidateRect(c3, NULL);
        MoveWindow(c1, 10, 120, 50, 50, TRUE);
        CHECK(GetUpdateRect(p, &ur, FALSE), "parent dirty after visible child resize-move");
        CHECK(GetUpdateRect(c2, &ur, FALSE), "overlapping sibling c2 dirty after c1 resize uncover");
        CHECK(!GetUpdateRect(c3, &ur, FALSE), "non-overlapping sibling c3 stays clean after resize");
        DestroyWindow(p);
    }

    /* B. Correctness: hidden parent move followed by ShowWindow still gets update rect */
    {
        HWND p = CreateWindowExW(0, L"Perf11R7Cls", L"hid", WS_OVERLAPPEDWINDOW,
                                 20, 20, 300, 200, NULL, NULL, wc.hInstance, NULL);
        HWND c = CreateWindowExW(0, L"Perf11R7Cls", L"c", WS_CHILD | WS_VISIBLE,
                                 10, 10, 50, 50, p, NULL, wc.hInstance, NULL);
        MoveWindow(c, 50, 50, 50, 50, TRUE);
        ShowWindow(p, SW_SHOW);
        RECT ur = { 0 };
        CHECK(GetUpdateRect(p, &ur, FALSE), "hidden parent invalidated upon ShowWindow");
        DestroyWindow(p);
    }

    /* C. PERF-11 scaling: hidden parent with 500 vs 2000 children -> MoveWindow & DestroyWindow */
    {
        int counts[2] = { 500, 1500 };
        double move_ms[2] = { 0, 0 }, dest_ms[2] = { 0, 0 };
        for (int k = 0; k < 2; k++) {
            int n = counts[k];
            HWND p = CreateWindowExW(0, L"Perf11R7Cls", L"perf_hid", WS_OVERLAPPEDWINDOW,
                                     10, 10, 800, 600, NULL, NULL, wc.hInstance, NULL);
            HWND first = NULL;
            for (int i = 0; i < n; i++) {
                HWND c = CreateWindowExW(0, L"Perf11R7Cls", L"", WS_CHILD | WS_VISIBLE,
                                         (i % 40) * 18, (i / 40) * 14, 16, 12, p, NULL, wc.hInstance, NULL);
                if (!first) first = c;
            }
            double t0 = now_ms();
            for (int r = 0; r < 60; r++) MoveWindow(first, (r & 1) ? 4 : 8, 4, (r & 1) ? 16 : 18, 12, TRUE);
            move_ms[k] = now_ms() - t0;

            double t1 = now_ms();
            DestroyWindow(p);
            dest_ms[k] = now_ms() - t1;
        }
        printf("  PERF-11 hidden: move 500=%.2fms 1500=%.2fms | destroy 500=%.2fms 1500=%.2fms\n",
               move_ms[0], move_ms[1], dest_ms[0], dest_ms[1]);
        /* With O(N^2), 3x children => ~9x destroy time and ~3x move time (and huge absolute ms).
         * With PERF-11 fixed, hidden move is ~O(1) (< 30ms for 60 moves) and destroy is linear (< 4.5x). */
        CHECK(move_ms[1] < 35.0, "PERF-11 hidden 1500-child 60x MoveWindow too slow: %.2fms", move_ms[1]);
        CHECK(dest_ms[1] < 250.0 && (dest_ms[0] < 1.0 || dest_ms[1] <= dest_ms[0] * 5.0 + 10.0),
              "PERF-11 hidden destroy quadratic: 500=%.2fms 1500=%.2fms", dest_ms[0], dest_ms[1]);
    }

    /* D. PERF-11 visible non-overlapping MoveWindow (bbox fast reject) */
    {
        HWND p = CreateWindowExW(0, L"Perf11R7Cls", L"perf_vis", WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN,
                                 10, 10, 800, 600, NULL, NULL, wc.hInstance, NULL);
        HWND first = NULL;
        for (int i = 0; i < 800; i++) {
            HWND c = CreateWindowExW(0, L"Perf11R7Cls", L"", WS_CHILD | WS_VISIBLE,
                                     (i % 40) * 18, (i / 40) * 14, 16, 12, p, NULL, wc.hInstance, NULL);
            if (!first) first = c;
        }
        double t0 = now_ms();
        for (int r = 0; r < 80; r++) MoveWindow(first, (r & 1) ? 2 : 3, 2, (r & 1) ? 16 : 18, 12, TRUE);
        double vis_move = now_ms() - t0;
        double t1 = now_ms();
        DestroyWindow(p);
        double vis_dest = now_ms() - t1;
        printf("  PERF-11 visible 800: 80x move=%.2fms destroy=%.2fms\n", vis_move, vis_dest);
        CHECK(vis_move < 60.0, "PERF-11 visible 800-child 80x MoveWindow too slow: %.2fms", vis_move);
        CHECK(vis_dest < 150.0, "PERF-11 visible 800-child destroy too slow: %.2fms", vis_dest);
    }

    /* E. R7 hit-testing correctness (WS_EX_TOPMOST + Z-order + nested children) & perf */
    {
        HWND norm = CreateWindowExW(0, L"Perf11R7Cls", L"norm", WS_POPUP | WS_VISIBLE,
                                    100, 100, 200, 200, NULL, NULL, wc.hInstance, NULL);
        HWND topm = CreateWindowExW(WS_EX_TOPMOST, L"Perf11R7Cls", L"topm", WS_POPUP | WS_VISIBLE,
                                    150, 150, 120, 120, NULL, NULL, wc.hInstance, NULL);
        HWND sub = CreateWindowExW(0, L"Perf11R7Cls", L"sub", WS_CHILD | WS_VISIBLE,
                                   10, 10, 80, 80, topm, NULL, wc.hInstance, NULL);
        /* Raise norm to HWND_TOP: topm MUST still win at (180,180) because WS_EX_TOPMOST */
        SetWindowPos(norm, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        POINT pt_sub = { 180, 180 };
        CHECK(WindowFromPoint(pt_sub) == sub, "R7 topmost child hit expected=%p got=%p", sub, WindowFromPoint(pt_sub));
        POINT pt_norm = { 110, 110 };
        CHECK(WindowFromPoint(pt_norm) == norm, "R7 normal hit expected=%p got=%p", norm, WindowFromPoint(pt_norm));

        /* Create a separate hidden container with 1200 dummy children; hit-testing topm/sub must stay O(1)! */
        HWND bulk = CreateWindowExW(0, L"Perf11R7Cls", L"bulk", WS_POPUP,
                                    500, 500, 200, 200, NULL, NULL, wc.hInstance, NULL);
        for (int i = 0; i < 1200; i++)
            CreateWindowExW(0, L"Perf11R7Cls", L"", WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, bulk, NULL, wc.hInstance, NULL);
        double t0 = now_ms();
        HWND hit = NULL;
        for (int i = 0; i < 4000; i++) hit = WindowFromPoint(pt_sub);
        double hit_ms = now_ms() - t0;
        printf("  R7 WindowFromPoint 4000x with 1200 unrelated children: %.2fms\n", hit_ms);
        CHECK(hit == sub, "R7 hit with bulk children");
        CHECK(hit_ms < 80.0, "R7 WindowFromPoint scanned global windows: %.2fms", hit_ms);
        DestroyWindow(bulk);
        DestroyWindow(topm);
        DestroyWindow(norm);
    }
    UnregisterClassW(L"Perf11R7Cls", wc.hInstance);
}

/* ================================================================== 2. L5b-1 */
static void test_l5b1(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"L5b1AtomTestClass";
    ATOM a = RegisterClassW(&wc);
    CHECK(a != 0, "RegisterClassW failed");

    /* Normal read works */
    WCHAR good[64] = { 0 };
    int n = GetClipboardFormatNameW(a, good, 64);
    CHECK(n == 17 && !lstrcmpW(good, L"L5b1AtomTestClass"), "normal GetClipboardFormatNameW got n=%d", n);

    /* Unwritable/unmapped guest buffer must raise SEH AV cleanly OFF win_lock (not abort!) */
    void *bad = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad != NULL, "VirtualAlloc PAGE_NOACCESS");
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_active = 1;
        (void)GetClipboardFormatNameW(a, (LPWSTR)bad, 64);
        g_veh_active = 0;
    }
    RemoveVectoredExceptionHandler(veh);
    VirtualFree(bad, 0, MEM_RELEASE);
    CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "L5b-1 expected clean AV, got 0x%08lX", g_veh_code);

    /* Verify win_lock was NOT leaked/held: subsequent user32 calls succeed */
    memset(good, 0, sizeof good);
    n = GetClipboardFormatNameW(a, good, 64);
    CHECK(n == 17 && !lstrcmpW(good, L"L5b1AtomTestClass"), "L5b-1 post-AV GetClipboardFormatNameW failed");
    HWND h = CreateWindowExW(0, L"L5b1AtomTestClass", L"ok", WS_POPUP, 0, 0, 20, 20, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "L5b-1 post-AV CreateWindowExW failed");
    if (h) DestroyWindow(h);
    UnregisterClassW(L"L5b1AtomTestClass", wc.hInstance);
}

/* ================================================================== 3. W19-180 */
enum {
    M180_TAKE_FG = WM_APP + 1,
    M180_CLIP = WM_APP + 2,
    M180_GET_CLIP = WM_APP + 3,
    M180_TAKE_FG_AND_CLIP = WM_APP + 4,
};

static LRESULT CALLBACK peer180_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DESTROY) { PostQuitMessage(0); return 0; }
    if (m == M180_TAKE_FG) return (LRESULT)SetForegroundWindow(h);
    if (m == M180_TAKE_FG_AND_CLIP) {
        BOOL ok1 = SetForegroundWindow(h);
        RECT r = { (LONG)(short)LOWORD(wp), (LONG)(short)HIWORD(wp), (LONG)(short)LOWORD(lp), (LONG)(short)HIWORD(lp) };
        BOOL ok2 = ClipCursor(&r);
        return (LRESULT)(ok1 && ok2);
    }
    if (m == M180_CLIP) {
        RECT r = { (LONG)(short)LOWORD(wp), (LONG)(short)HIWORD(wp), (LONG)(short)LOWORD(lp), (LONG)(short)HIWORD(lp) };
        return (LRESULT)ClipCursor(&r);
    }
    if (m == M180_GET_CLIP) {
        RECT r = { 0 };
        GetClipCursor(&r);
        /* Pack left/right into return (sufficient to distinguish clipped vs full screen) */
        return (LRESULT)(((r.left & 0xFFFF) << 16) | (r.right & 0xFFFF));
    }
    return DefWindowProcW(h, m, wp, lp);
}

static int run_w19_180_peer(const char *ev_name)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = peer180_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W19180PeerCls";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, L"W19180PeerCls", L"W19180Peer", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             400, 100, 200, 150, NULL, NULL, wc.hInstance, NULL);
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (ev) { SetEvent(ev); CloseHandle(ev); }
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) { TranslateMessage(&m); DispatchMessageW(&m); }
    if (IsWindow(h)) DestroyWindow(h);
    return 0;
}

static char g_log180[1024];
static void log180_add(const char *s)
{
    size_t cur = strlen(g_log180);
    if (cur + strlen(s) + 2 < sizeof g_log180) {
        if (cur) strcat(g_log180, " ");
        strcat(g_log180, s);
    }
}
static HWND g_winA, g_winP;
static LRESULT CALLBACK win180_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    char tag[64];
    const char *who = (h == g_winA) ? "A" : (h == g_winP) ? "P" : "?";
    if (m == WM_CANCELMODE) {
        snprintf(tag, sizeof tag, "%s:CANCELMODE[cap=%s]", who, GetCapture() == h ? who : "0");
        log180_add(tag);
    } else if (m == WM_CAPTURECHANGED) {
        snprintf(tag, sizeof tag, "%s:CAPTURECHANGED(%d)[cap=%s]", who, lp != 0, GetCapture() ? "1" : "0");
        log180_add(tag);
    } else if (m == WM_NCACTIVATE) {
        snprintf(tag, sizeof tag, "%s:NCACT(%d)", who, wp != 0);
        log180_add(tag);
    } else if (m == WM_ACTIVATE) {
        snprintf(tag, sizeof tag, "%s:ACT(%d)", who, LOWORD(wp));
        log180_add(tag);
    } else if (m == WM_ACTIVATEAPP) {
        snprintf(tag, sizeof tag, "%s:ACTAPP(%d)", who, wp != 0);
        log180_add(tag);
    } else if (m == WM_KILLFOCUS) {
        snprintf(tag, sizeof tag, "%s:KILLFOCUS", who);
        log180_add(tag);
    }
    return DefWindowProcW(h, m, wp, lp);
}

static BOOL rect_eq(const RECT *a, const RECT *b)
{
    return a->left == b->left && a->top == b->top && a->right == b->right && a->bottom == b->bottom;
}

static void test_w19_180(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = win180_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W19180MainCls";
    RegisterClassW(&wc);

    RECT screen = { 0 };
    ClipCursor(NULL);
    GetClipCursor(&screen);
    CHECK(screen.right - screen.left >= 640 && screen.bottom - screen.top >= 480, "full screen clip rect");

    /* Spawn peer B */
    char ev_name[64];
    snprintf(ev_name, sizeof ev_name, "Local\\W19180_%lu", GetCurrentProcessId());
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
    char cmd[1024];
    cmd[0] = '"';
    GetModuleFileNameA(NULL, cmd + 1, MAX_PATH);
    strcat(cmd, "\" w19_180_peer ");
    strcat(cmd, ev_name);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn peer B");
    CHECK(WaitForSingleObject(ev, 4000) == WAIT_OBJECT_0, "peer B ready");
    CloseHandle(ev);
    HWND winB = FindWindowW(L"W19180PeerCls", L"W19180Peer");
    CHECK(winB != NULL, "FindWindow peer B");

    g_winA = CreateWindowExW(0, L"W19180MainCls", L"A", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             50, 50, 250, 200, NULL, NULL, wc.hInstance, NULL);
    HWND winA2 = CreateWindowExW(0, L"W19180MainCls", L"A2", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                 80, 80, 200, 150, NULL, NULL, wc.hInstance, NULL);
    CHECK(g_winA && winA2, "create A and A2");
    SetForegroundWindow(g_winA);
    pump_for(30);

    /* 1. Clip stays when switching between two windows of the SAME program (RUN24 HF 3) */
    RECT rA = { 60, 60, 180, 160 }, got = { 0 };
    CHECK(ClipCursor(&rA), "ClipCursor rA");
    GetClipCursor(&got);
    CHECK(rect_eq(&got, &rA), "clip is rA");
    SetForegroundWindow(winA2);
    pump_for(20);
    GetClipCursor(&got);
    CHECK(rect_eq(&got, &rA), "clip must STAY across windows of same program");
    SetForegroundWindow(g_winA);
    pump_for(20);

    /* 2. B takes foreground -> A's clip is reset; B clips rB -> A takes fg back -> both see screen */
    CHECK(SendMessageW(winB, M180_TAKE_FG, 0, 0) != 0, "B SetForegroundWindow");
    UNTIL(GetForegroundWindow() == winB);
    pump_for(30);
    GetClipCursor(&got);
    CHECK(rect_eq(&got, &screen), "clip must reset when B takes foreground (got %ld,%ld,%ld,%ld)", got.left, got.top, got.right, got.bottom);

    RECT rB = { 100, 100, 260, 220 };
    CHECK(SendMessageW(winB, M180_CLIP, MAKELPARAM(rB.left, rB.top), MAKELPARAM(rB.right, rB.bottom)) != 0, "B ClipCursor");
    GetClipCursor(&got);
    CHECK(rect_eq(&got, &rB), "A sees B's clip rect");

    CHECK(SetForegroundWindow(g_winA), "A takes foreground back from B");
    pump_for(30);
    GetClipCursor(&got);
    CHECK(rect_eq(&got, &screen), "A sees screen after taking fg back from B (got %ld,%ld,%ld,%ld)", got.left, got.top, got.right, got.bottom);
    LRESULT bclip = SendMessageW(winB, M180_GET_CLIP, 0, 0);
    CHECK(((bclip >> 16) & 0xFFFF) == (LRESULT)(screen.left & 0xFFFF) && (bclip & 0xFFFF) == (LRESULT)(screen.right & 0xFFFF),
          "B sees screen after A takes fg back");

    /* 2b. B_takes_it_and_clips (RUN24 HF 3): async XM_U32_FG in A must NOT clobber B's new clip */
    {
        RECT rB2 = { 120, 90, 280, 210 };
        for (int iter = 0; iter < 8; iter++) {
            CHECK(SetForegroundWindow(g_winA), "B_takes_it_and_clips iter=%d A fg", iter);
            pump_for(10);
            CHECK(ClipCursor(&rA), "B_takes_it_and_clips iter=%d A clip", iter);
            CHECK(SendMessageW(winB, M180_TAKE_FG_AND_CLIP,
                               MAKELPARAM(rB2.left, rB2.top), MAKELPARAM(rB2.right, rB2.bottom)) != 0,
                  "B_takes_it_and_clips iter=%d B fg+clip", iter);
            pump_for(25);
            GetClipCursor(&got);
            CHECK(rect_eq(&got, &rB2), "B_takes_it_and_clips iter=%d clip clobbered (got %ld,%ld,%ld,%ld)",
                  iter, got.left, got.top, got.right, got.bottom);
        }
        CHECK(SetForegroundWindow(g_winA), "A regains fg after B_takes_it_and_clips");
        pump_for(25);
        GetClipCursor(&got);
        CHECK(rect_eq(&got, &screen), "clip resets when A takes fg back after B_takes_it_and_clips");
    }

    /* 2c. Minimizing an INACTIVE top-level window must NOT reset the active window's ClipCursor */
    {
        CHECK(ClipCursor(&rA), "ClipCursor before inactive minimize");
        ShowWindow(winA2, SW_SHOWMINNOACTIVE);
        pump_for(20);
        GetClipCursor(&got);
        CHECK(rect_eq(&got, &rA), "minimizing inactive winA2 wiped active clip (got %ld,%ld,%ld,%ld)",
              got.left, got.top, got.right, got.bottom);
        ShowWindow(winA2, SW_RESTORE);
        pump_for(10);
    }

    /* 3. Capture release order on foreground loss: active window + child window */
    for (int mode = 0; mode < 2; mode++) {
        g_winP = NULL;
        HWND cap_w = g_winA;
        if (mode == 1) {
            g_winP = CreateWindowExW(0, L"W19180MainCls", L"child", WS_CHILD | WS_VISIBLE,
                                     10, 10, 80, 50, g_winA, NULL, wc.hInstance, NULL);
            cap_w = g_winP;
        }
        SetForegroundWindow(g_winA);
        pump_for(20);
        SetCapture(cap_w);
        CHECK(GetCapture() == cap_w, "SetCapture mode=%d", mode);
        g_log180[0] = 0;
        CHECK(SendMessageW(winB, M180_TAKE_FG, 0, 0) != 0, "B takes fg for capture mode=%d", mode);
        UNTIL(GetCapture() == NULL && strstr(g_log180, "A:ACTAPP(0)") != NULL);
        pump_for(30);
        CHECK(GetCapture() == NULL, "capture released on fg loss mode=%d (log=%s)", mode, g_log180);
        const char *p_cm = strstr(g_log180, mode == 0 ? "A:CANCELMODE[cap=A]" : "P:CANCELMODE[cap=P]");
        const char *p_cc = strstr(g_log180, mode == 0 ? "A:CAPTURECHANGED(0)[cap=0]" : "P:CAPTURECHANGED(0)[cap=0]");
        const char *p_na = strstr(g_log180, "A:NCACT(0)");
        const char *p_ac = strstr(g_log180, "A:ACT(0)");
        const char *p_aa = strstr(g_log180, "A:ACTAPP(0)");
        CHECK(p_cm && p_cc && p_na && p_ac && p_aa && p_cm < p_cc && p_cc < p_na && p_na < p_ac && p_ac < p_aa,
              "W19-180 capture/activation order mode=%d wrong: %s", mode, g_log180);
        /* Returning foreground does NOT restore capture */
        SetForegroundWindow(g_winA);
        pump_for(20);
        CHECK(GetCapture() == NULL, "capture stays NULL after A regains fg");
        if (g_winP) { DestroyWindow(g_winP); g_winP = NULL; }
    }

    /* 4. ClipCursor reset on minimize and destroy (single remaining top-level window) */
    DestroyWindow(winA2);
    SetForegroundWindow(g_winA);
    pump_for(20);
    CHECK(ClipCursor(&rA), "ClipCursor before minimize");
    ShowWindow(g_winA, SW_MINIMIZE);
    pump_for(20);
    GetClipCursor(&got);
    CHECK(rect_eq(&got, &screen), "clip reset on minimize (got %ld,%ld,%ld,%ld)", got.left, got.top, got.right, got.bottom);
    ShowWindow(g_winA, SW_RESTORE);
    pump_for(20);
    GetClipCursor(&got);
    CHECK(rect_eq(&got, &screen), "clip stays screen after restore");

    CHECK(ClipCursor(&rA), "ClipCursor before destroy");
    DestroyWindow(g_winA);
    g_winA = NULL;
    GetClipCursor(&got);
    CHECK(rect_eq(&got, &screen), "clip reset on destroy (got %ld,%ld,%ld,%ld)", got.left, got.top, got.right, got.bottom);

    /* Cleanup peer B */
    if (winB && IsWindow(winB)) PostMessageW(winB, WM_CLOSE, 0, 0);
    if (pi.hProcess) {
        if (WaitForSingleObject(pi.hProcess, 3000) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    UnregisterClassW(L"W19180MainCls", wc.hInstance);
}

/* ================================================================== 4. W19-188 */
typedef struct {
    UINT32 type;
    UINT32 size;
    LUID adapterId;
    UINT32 id;
    INT32 val;
} dc_set_dpi_t;

static BOOL set_dpi_step(int step)
{
    UINT32 np = 0, nm = 0;
    if (GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm) != 0 || !np) return FALSE;
    DISPLAYCONFIG_PATH_INFO *pi = (DISPLAYCONFIG_PATH_INFO *)calloc(np, sizeof *pi);
    DISPLAYCONFIG_MODE_INFO *mi = (DISPLAYCONFIG_MODE_INFO *)calloc(nm, sizeof *mi);
    BOOL ok = FALSE;
    if (pi && mi && QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL) == 0 && np > 0) {
        dc_set_dpi_t req = { (UINT32)-4, sizeof req, pi[0].sourceInfo.adapterId, pi[0].sourceInfo.id, step };
        ok = (DisplayConfigSetDeviceInfo((DISPLAYCONFIG_DEVICE_INFO_HEADER *)&req) == 0);
    }
    free(pi); free(mi);
    return ok;
}

static void test_w19_188(void)
{
    /* Ensure 1920x1080 so 150% step=2 is valid */
    DEVMODEW dm = { 0 };
    dm.dmSize = sizeof dm;
    dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT;
    dm.dmPelsWidth = 1920; dm.dmPelsHeight = 1080;
    ChangeDisplaySettingsW(&dm, 0);
    CHECK(set_dpi_step(2), "DisplayConfigSetDeviceInfo 150%% failed");

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W19188DpiCls";
    RegisterClassW(&wc);

    DPI_AWARENESS_CONTEXT orig = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    HWND w = CreateWindowExW(0, L"W19188DpiCls", L"dpi", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             300, 150, 600, 300, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL, "create PMv2 window");
    RECT pm_wr = { 0 }, pm_cr = { 0 };
    GetWindowRect(w, &pm_wr);
    GetClientRect(w, &pm_cr);
    POINT pm_c2s = { 10, 10 };
    ClientToScreen(w, &pm_c2s);
    POINT pm_s2c = { 320, 220 };
    ScreenToClient(w, &pm_s2c);
    CHECK(pm_wr.left == 300 && pm_wr.top == 150 && pm_wr.right == 900 && pm_wr.bottom == 450,
          "PMv2 GetWindowRect=%ld,%ld,%ld,%ld", pm_wr.left, pm_wr.top, pm_wr.right, pm_wr.bottom);

    /* Test both UNAWARE and SYSTEM_AWARE (96 dpi) threads against the 150% PMv2 window */
    DPI_AWARENESS_CONTEXT ctxs[2] = { DPI_AWARENESS_CONTEXT_UNAWARE, DPI_AWARENESS_CONTEXT_SYSTEM_AWARE };
    for (int ci = 0; ci < 2; ci++) {
        SetThreadDpiAwarenessContext(ctxs[ci]);

        RECT ur = { 0 };
        GetWindowRect(w, &ur);
        CHECK(ur.left == 200 && ur.top == 100 && ur.right == 600 && ur.bottom == 300,
              "ctx %d GetWindowRect=%ld,%ld,%ld,%ld", ci, ur.left, ur.top, ur.right, ur.bottom);

        /* ClientToScreen: logical client (10,10) -> logical screen (~pm_c2s/1.5 + delta) */
        POINT c2s = { 10, 10 };
        CHECK(ClientToScreen(w, &c2s), "ctx %d ClientToScreen", ci);
        /* Physical client origin is (pm_c2s.x - 10, pm_c2s.y - 10); in 96-dpi logical units,
         * origin is (phys_ox * 96 / 144, phys_oy * 96 / 144), plus logical (10, 10). */
        LONG exp_x = MulDiv(pm_c2s.x - 10, 96, 144) + 10;
        LONG exp_y = MulDiv(pm_c2s.y - 10, 96, 144) + 10;
        CHECK(abs((int)(c2s.x - exp_x)) <= 1 && abs((int)(c2s.y - exp_y)) <= 1,
              "ctx %d ClientToScreen(10,10) got=%ld,%ld exp~=%ld,%ld (pm=%ld,%ld)",
              ci, c2s.x, c2s.y, exp_x, exp_y, pm_c2s.x, pm_c2s.y);

        /* ScreenToClient(320, 220): logical screen (320,220) -> logical client (~112, ~90) */
        POINT s2c = { 320, 220 };
        CHECK(ScreenToClient(w, &s2c), "ctx %d ScreenToClient", ci);
        LONG exp_cx = 320 - MulDiv(pm_c2s.x - 10, 96, 144);
        LONG exp_cy = 220 - MulDiv(pm_c2s.y - 10, 96, 144);
        CHECK(abs((int)(s2c.x - exp_cx)) <= 1 && abs((int)(s2c.y - exp_cy)) <= 1,
              "ctx %d ScreenToClient(320,220) got=%ld,%ld exp~=%ld,%ld", ci, s2c.x, s2c.y, exp_cx, exp_cy);

        /* MapWindowPoints matches ClientToScreen and ScreenToClient */
        POINT mp1 = { 10, 10 };
        MapWindowPoints(w, NULL, &mp1, 1);
        CHECK(abs((int)(mp1.x - c2s.x)) <= 1 && abs((int)(mp1.y - c2s.y)) <= 1,
              "ctx %d MapWindowPoints(w->NULL) got=%ld,%ld vs c2s=%ld,%ld", ci, mp1.x, mp1.y, c2s.x, c2s.y);
        POINT mp2 = { 320, 220 };
        MapWindowPoints(NULL, w, &mp2, 1);
        CHECK(abs((int)(mp2.x - s2c.x)) <= 1 && abs((int)(mp2.y - s2c.y)) <= 1,
              "ctx %d MapWindowPoints(NULL->w) got=%ld,%ld vs s2c=%ld,%ld", ci, mp2.x, mp2.y, s2c.x, s2c.y);

        /* WindowFromPoint in thread's logical units: (230,130) inside [200..600,100..300], (850,400) outside! */
        POINT pin = { 230, 130 }, pout = { 850, 400 };
        CHECK(WindowFromPoint(pin) == w, "ctx %d WindowFromPoint(230,130) got=%p exp=%p", ci, WindowFromPoint(pin), w);
        CHECK(WindowFromPoint(pout) != w, "ctx %d WindowFromPoint(850,400) should NOT hit w", ci);

        /* GetWindowPlacement in thread's logical units */
        WINDOWPLACEMENT wp = { sizeof wp };
        CHECK(GetWindowPlacement(w, &wp), "ctx %d GetWindowPlacement", ci);
        CHECK(wp.rcNormalPosition.left == 200 && wp.rcNormalPosition.top == 100 &&
              wp.rcNormalPosition.right == 600 && wp.rcNormalPosition.bottom == 300,
              "ctx %d GetWindowPlacement=%ld,%ld,%ld,%ld",
              ci, wp.rcNormalPosition.left, wp.rcNormalPosition.top, wp.rcNormalPosition.right, wp.rcNormalPosition.bottom);
    }

    /* SetWindowPos from UNAWARE thread scales into physical coordinates */
    SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE);
    CHECK(SetWindowPos(w, NULL, 100, 50, 300, 200, SWP_NOZORDER | SWP_NOACTIVATE), "UNAWARE SetWindowPos");
    RECT r_unaware = { 0 }, r_pm = { 0 };
    GetWindowRect(w, &r_unaware);
    SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    GetWindowRect(w, &r_pm);
    CHECK(r_unaware.left == 100 && r_unaware.top == 50 && r_unaware.right == 400 && r_unaware.bottom == 250,
          "after UNAWARE SetWindowPos, UNAWARE GetWindowRect=%ld,%ld,%ld,%ld",
          r_unaware.left, r_unaware.top, r_unaware.right, r_unaware.bottom);
    CHECK(r_pm.left == 150 && r_pm.top == 75 && r_pm.right == 600 && r_pm.bottom == 375,
          "after UNAWARE SetWindowPos, PMv2 GetWindowRect=%ld,%ld,%ld,%ld",
          r_pm.left, r_pm.top, r_pm.right, r_pm.bottom);

    DestroyWindow(w);
    SetThreadDpiAwarenessContext(orig);
    set_dpi_step(0);
    ChangeDisplaySettingsW(NULL, 0);
    UnregisterClassW(L"W19188DpiCls", wc.hInstance);
}

/* ================================================================== 5. ACX-4 */
static HANDLE make_manifest_ctx(const WCHAR *tag, WCHAR *out_path)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(out_path, L"%sactctx1440_%lu_%s.manifest", tmp, GetCurrentProcessId(), tag);
    char xml[512];
    int n = snprintf(xml, sizeof xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <assemblyIdentity type=\"win32\" name=\"Titania.Acx4.%ls\" version=\"1.0.0.0\"/>\r\n"
        "</assembly>\r\n", tag);
    HANDLE f = CreateFileW(out_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    DWORD w = 0;
    WriteFile(f, xml, (DWORD)n, &w, NULL);
    CloseHandle(f);
    ACTCTXW ac = { sizeof ac };
    ac.lpSource = out_path;
    return CreateActCtxW(&ac);
}

static HANDLE cur_actctx(void)
{
    HANDLE h = (HANDLE)(LONG_PTR)-1;
    if (!GetCurrentActCtx(&h)) return (HANDLE)(LONG_PTR)-1;
    if (h) ReleaseActCtx(h);
    return h;
}

static HANDLE g_acx_nccreate, g_acx_proc, g_acx_destroy, g_acx_timer, g_acx_timerproc, g_acx_hook, g_acx_dlg_init, g_acx_dlg_msg;
static HANDLE g_acx_leak_target;
static ULONG_PTR g_acx_leak_cookie;
static HWND g_acx_hook_hwnd;
enum { M_ACX_PING = WM_APP + 10, M_ACX_LEAK = WM_APP + 11 };

static LRESULT CALLBACK acx_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCCREATE) g_acx_nccreate = cur_actctx();
    else if (m == M_ACX_PING) { g_acx_proc = cur_actctx(); return 42; }
    else if (m == M_ACX_LEAK) {
        g_acx_proc = cur_actctx();
        g_acx_leak_cookie = 0;
        ActivateActCtx(g_acx_leak_target, &g_acx_leak_cookie);
        return 7;
    } else if (m == WM_TIMER) { g_acx_timer = cur_actctx(); KillTimer(h, wp); return 0; }
    else if (m == WM_DESTROY) g_acx_destroy = cur_actctx();
    return DefWindowProcW(h, m, wp, lp);
}
static void CALLBACK acx_timer_cb(HWND h, UINT m, UINT_PTR id, DWORD t)
{
    (void)m; (void)t;
    g_acx_timerproc = cur_actctx();
    KillTimer(h, id);
}
static LRESULT CALLBACK acx_cwp_hook(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION) {
        const CWPSTRUCT *s = (const CWPSTRUCT *)lp;
        if (s->hwnd == g_acx_hook_hwnd && s->message == M_ACX_PING)
            g_acx_hook = cur_actctx();
    }
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT CALLBACK acx_cbt_cancel_hook(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) return 1;
    return CallNextHookEx(NULL, code, wp, lp);
}
static INT_PTR CALLBACK acx_dlgproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)h; (void)wp; (void)lp;
    if (m == WM_INITDIALOG) { g_acx_dlg_init = cur_actctx(); return TRUE; }
    if (m == M_ACX_PING) { g_acx_dlg_msg = cur_actctx(); return TRUE; }
    return FALSE;
}

typedef struct { HWND h; HANDLE caller; } xthr_acx_t;
static DWORD WINAPI acx_sender_thread(LPVOID arg)
{
    xthr_acx_t *x = (xthr_acx_t *)arg;
    ULONG_PTR ck = 0;
    if (x->caller) ActivateActCtx(x->caller, &ck);
    SendMessageW(x->h, M_ACX_PING, 0, 0);
    if (x->caller) DeactivateActCtx(0, ck);
    return 0;
}

typedef struct {
    unsigned idx;
    int made, call;
    HANDLE mc, cc, ctxB;
    DWORD exp_exc;
    HINSTANCE hinst;
} acx_leak_case_t;

static DWORD WINAPI acx_leak_thread(LPVOID arg)
{
    acx_leak_case_t *c = (acx_leak_case_t *)arg;
    ULONG_PTR mck = 0, cck = 0;
    if (c->mc) ActivateActCtx(c->mc, &mck);
    HWND h = CreateWindowExW(0, L"Acx4TestCls", L"lk", WS_POPUP, 0, 0, 20, 20, NULL, NULL, c->hinst, NULL);
    if (c->mc) DeactivateActCtx(0, mck);

    if (c->cc) ActivateActCtx(c->cc, &cck);
    g_acx_proc = (HANDLE)(LONG_PTR)-1;
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_active = 1;
        SendMessageW(h, M_ACX_LEAK, 0, 0);
        g_veh_active = 0;
    }
    CHECK(g_veh_code == c->exp_exc, "leak case %u (made=%d call=%d): exc=0x%08lX exp=0x%08lX",
          c->idx, c->made, c->call, g_veh_code, c->exp_exc);
    CHECK(g_acx_proc == c->mc, "leak case %u proc saw %p exp %p", c->idx, g_acx_proc, c->mc);
    CHECK(cur_actctx() == c->ctxB, "leak case %u caller afterwards=%p exp ctxB=%p", c->idx, cur_actctx(), c->ctxB);
    g_acx_destroy = (HANDLE)(LONG_PTR)-1;
    DestroyWindow(h);
    CHECK(g_acx_destroy == c->mc, "leak case %u WM_DESTROY saw %p exp %p", c->idx, g_acx_destroy, c->mc);
    return 0;
}

static void test_acx4(void)
{
    WCHAR pathA[MAX_PATH], pathB[MAX_PATH];
    HANDLE ctxA = make_manifest_ctx(L"A", pathA);
    HANDLE ctxB = make_manifest_ctx(L"B", pathB);
    CHECK(ctxA != INVALID_HANDLE_VALUE && ctxB != INVALID_HANDLE_VALUE, "CreateActCtxW A/B");

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = acx_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Acx4TestCls";
    RegisterClassW(&wc);

    /* 1. Matrix: window made in {none, A}, called in {none, A, B} via SendMessage, Post+Dispatch,
     *    CallWindowProc, WH_CALLWNDPROC hook, WM_TIMER, TIMERPROC, cross-thread SendMessage, WM_DESTROY */
    HANDLE made_ctxs[2] = { NULL, ctxA };
    HANDLE call_ctxs[3] = { NULL, ctxA, ctxB };
    for (int mi = 0; mi < 2; mi++) {
        HANDLE mc = made_ctxs[mi];
        ULONG_PTR mck = 0;
        if (mc) CHECK(ActivateActCtx(mc, &mck), "activate made ctx");
        g_acx_nccreate = (HANDLE)(LONG_PTR)-1;
        HWND h = CreateWindowExW(0, L"Acx4TestCls", L"w", WS_POPUP, 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
        if (mc) DeactivateActCtx(0, mck);
        CHECK(h && g_acx_nccreate == mc, "made=%d WM_NCCREATE ctx mismatch", mi);

        for (int ci = 0; ci < 3; ci++) {
            HANDLE cc = call_ctxs[ci];
            ULONG_PTR cck = 0;
            if (cc) CHECK(ActivateActCtx(cc, &cck), "activate call ctx");

            /* SendMessage + WH_CALLWNDPROC hook */
            g_acx_proc = g_acx_hook = (HANDLE)(LONG_PTR)-1;
            g_acx_hook_hwnd = h;
            HHOOK hk = SetWindowsHookExW(WH_CALLWNDPROC, acx_cwp_hook, NULL, GetCurrentThreadId());
            SendMessageW(h, M_ACX_PING, 0, 0);
            UnhookWindowsHookEx(hk);
            CHECK(g_acx_hook == cc, "made=%d call=%d hook saw %p exp %p", mi, ci, g_acx_hook, cc);
            CHECK(g_acx_proc == mc, "made=%d call=%d SendMessage saw %p exp %p", mi, ci, g_acx_proc, mc);
            CHECK(cur_actctx() == cc, "made=%d call=%d caller ctx not restored after SendMessage", mi, ci);

            /* PostMessage + DispatchMessage */
            g_acx_proc = (HANDLE)(LONG_PTR)-1;
            PostMessageW(h, M_ACX_PING, 0, 0);
            pump();
            CHECK(g_acx_proc == mc && cur_actctx() == cc, "made=%d call=%d Post+Dispatch saw %p exp %p", mi, ci, g_acx_proc, mc);

            /* CallWindowProc */
            g_acx_proc = (HANDLE)(LONG_PTR)-1;
            CallWindowProcW(acx_wndproc, h, M_ACX_PING, 0, 0);
            CHECK(g_acx_proc == mc && cur_actctx() == cc, "made=%d call=%d CallWindowProc saw %p exp %p", mi, ci, g_acx_proc, mc);

            /* WM_TIMER & TIMERPROC */
            g_acx_timer = (HANDLE)(LONG_PTR)-1;
            SetTimer(h, 1, 1, NULL);
            UNTIL(g_acx_timer != (HANDLE)(LONG_PTR)-1);
            CHECK(g_acx_timer == mc && cur_actctx() == cc, "made=%d call=%d WM_TIMER saw %p exp %p", mi, ci, g_acx_timer, mc);

            g_acx_timerproc = (HANDLE)(LONG_PTR)-1;
            SetTimer(h, 2, 1, acx_timer_cb);
            UNTIL(g_acx_timerproc != (HANDLE)(LONG_PTR)-1);
            CHECK(g_acx_timerproc == mc && cur_actctx() == cc, "made=%d call=%d TIMERPROC saw %p exp %p", mi, ci, g_acx_timerproc, mc);

            if (cc) DeactivateActCtx(0, cck);
        }

        /* Cross-thread SendMessage: sender in B, receiver window made in mc */
        g_acx_proc = (HANDLE)(LONG_PTR)-1;
        xthr_acx_t xt = { h, ctxB };
        HANDLE th = CreateThread(NULL, 0, acx_sender_thread, &xt, 0, NULL);
        UNTIL(WaitForSingleObject(th, 0) == WAIT_OBJECT_0);
        CloseHandle(th);
        CHECK(g_acx_proc == mc, "made=%d xthread SendMessage saw %p exp %p", mi, g_acx_proc, mc);

        /* WM_DESTROY called while caller is in ctxB */
        ULONG_PTR dck = 0;
        ActivateActCtx(ctxB, &dck);
        g_acx_destroy = (HANDLE)(LONG_PTR)-1;
        DestroyWindow(h);
        CHECK(g_acx_destroy == mc && cur_actctx() == ctxB, "made=%d WM_DESTROY saw %p exp %p", mi, g_acx_destroy, mc);
        DeactivateActCtx(0, dck);
    }

    /* 2. Dialog procedure runs in dialog creation context */
    {
        struct { DLGTEMPLATE dt; WORD menu, cls, title; } tpl = { 0 };
        tpl.dt.style = WS_POPUP;
        tpl.dt.cx = 40; tpl.dt.cy = 30;
        ULONG_PTR mck = 0, cck = 0;
        ActivateActCtx(ctxA, &mck);
        g_acx_dlg_init = g_acx_dlg_msg = (HANDLE)(LONG_PTR)-1;
        HWND dlg = CreateDialogIndirectParamW(wc.hInstance, &tpl.dt, NULL, acx_dlgproc, 0);
        DeactivateActCtx(0, mck);
        CHECK(dlg && g_acx_dlg_init == ctxA, "dialog WM_INITDIALOG saw %p exp %p", g_acx_dlg_init, ctxA);
        ActivateActCtx(ctxB, &cck);
        SendMessageW(dlg, M_ACX_PING, 0, 0);
        CHECK(g_acx_dlg_msg == ctxA && cur_actctx() == ctxB, "dialog proc saw %p exp %p", g_acx_dlg_msg, ctxA);
        DestroyWindow(dlg);
        DeactivateActCtx(0, cck);
    }

    /* 3. Refcount: window holds its own ref even if program releases its handle */
    {
        WCHAR pathC[MAX_PATH];
        HANDLE ctxC = make_manifest_ctx(L"C", pathC);
        ULONG_PTR ck = 0;
        ActivateActCtx(ctxC, &ck);
        HWND h = CreateWindowExW(0, L"Acx4TestCls", L"ref", WS_POPUP, 0, 0, 20, 20, NULL, NULL, wc.hInstance, NULL);
        DeactivateActCtx(0, ck);
        ReleaseActCtx(ctxC);
        g_acx_proc = (HANDLE)(LONG_PTR)-1;
        SendMessageW(h, M_ACX_PING, 0, 0);
        CHECK(g_acx_proc == ctxC, "refcounted ctx mismatch got=%p exp=%p", g_acx_proc, ctxC);
        DestroyWindow(h);
        DeleteFileW(pathC);
    }

    /* 3b. HCBT_CREATEWND cancel under ActCtx must release win_actctx[idx] ref (no leak) */
    {
        WCHAR pathD[MAX_PATH];
        HANDLE ctxD = make_manifest_ctx(L"D", pathD);
        CHECK(ctxD != INVALID_HANDLE_VALUE, "CreateActCtxW D");
        ULONG_PTR ck = 0, cka = 0;
        CHECK(ActivateActCtx(ctxD, &ck), "activate ctxD");
        HHOOK cbt = SetWindowsHookExW(WH_CBT, acx_cbt_cancel_hook, NULL, GetCurrentThreadId());
        CHECK(cbt != NULL, "SetWindowsHookExW WH_CBT");
        HWND hc = CreateWindowExW(0, L"Acx4TestCls", L"cbt", WS_POPUP, 0, 0, 20, 20, NULL, NULL, wc.hInstance, NULL);
        CHECK(hc == NULL, "HCBT_CREATEWND should cancel CreateWindowExW");
        if (cbt) UnhookWindowsHookEx(cbt);
        DeactivateActCtx(0, ck);
        /* Move thread act_last cache away from ctxD before releasing */
        if (ActivateActCtx(ctxA, &cka)) DeactivateActCtx(0, cka);
        ReleaseActCtx(ctxD);
        ULONG_PTR ck2 = 0;
        BOOL resurrected = ActivateActCtx(ctxD, &ck2);
        if (resurrected) DeactivateActCtx(0, ck2);
        CHECK(!resurrected, "HCBT_CREATEWND cancel leaked win_actctx ref (ctxD still live)");
        DeleteFileW(pathD);
    }

    /* 4. Activation mismatch when WndProc leaves ctxB active (RUN26 IS 2 / p59_diff_415.txt) */
    {
        struct { int made; int call; DWORD exp_exc; } cases[] = {
            { 0, 0, 0 },           /* none / none -> no exc */
            { 0, 1, 0xC015000Fu }, /* none / A    -> C015000F */
            { 0, 2, 0xC015000Fu }, /* none / B    -> C015000F */
            { 1, 0, 0xC0150010u }, /* A    / none -> C0150010 */
            { 1, 1, 0 },           /* A    / A    -> no exc */
            { 1, 2, 0xC015000Fu }, /* A    / B    -> C015000F */
        };
        g_acx_leak_target = ctxB;
        PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
        for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
            acx_leak_case_t arg = { i, cases[i].made, cases[i].call, made_ctxs[cases[i].made], call_ctxs[cases[i].call], ctxB, cases[i].exp_exc, wc.hInstance };
            HANDLE th = CreateThread(NULL, 0, acx_leak_thread, &arg, 0, NULL);
            CHECK(th != NULL && WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "leak case %u thread", i);
            if (th) CloseHandle(th);
        }
        RemoveVectoredExceptionHandler(veh);
    }

    ReleaseActCtx(ctxA);
    ReleaseActCtx(ctxB);
    DeleteFileW(pathA);
    DeleteFileW(pathB);
    UnregisterClassW(L"Acx4TestCls", wc.hInstance);
}

/* ================================================================== 6. W17-7 */
static void test_w17_7(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W177HostCls";
    RegisterClassW(&wc);
    HWND host = CreateWindowExW(0, L"W177HostCls", L"h", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, wc.hInstance, NULL);

    /* 1. User32 dual classes have DISTINCT A and W addresses; each runs in its OWN kind */
    const char *duals[] = { "STATIC", "BUTTON", "LISTBOX", "COMBOBOX", "SCROLLBAR", "ComboLBox" };
    for (unsigned i = 0; i < sizeof duals / sizeof *duals; i++) {
        WCHAR wname[32];
        MultiByteToWideChar(CP_ACP, 0, duals[i], -1, wname, 32);
        WNDCLASSEXA ca = { sizeof ca }; WNDCLASSEXW cw = { sizeof cw };
        CHECK(GetClassInfoExA(NULL, duals[i], &ca) && GetClassInfoExW(NULL, wname, &cw), "GetClassInfoEx %s", duals[i]);
        CHECK(!IS_HANDLE(ca.lpfnWndProc) && !IS_HANDLE(cw.lpfnWndProc), "%s A/W procs are addresses", duals[i]);
        CHECK(ca.lpfnWndProc != cw.lpfnWndProc, "W17-7 %s A and W class procs MUST be distinct (%p == %p)", duals[i], ca.lpfnWndProc, cw.lpfnWndProc);

        HWND h = CreateWindowExW(0, wname, L"drei", WS_CHILD, 0, 0, 80, 20, host, NULL, NULL, NULL);
        CHECK(h != NULL, "create %s", duals[i]);
        WNDPROC pa = (WNDPROC)GetWindowLongPtrA(h, GWLP_WNDPROC);
        WNDPROC pw = (WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC);
        CHECK(pa == ca.lpfnWndProc && pw == cw.lpfnWndProc && pa != pw, "%s window A/W procs distinct", duals[i]);
        CHECK((WNDPROC)GetClassLongPtrA(h, GCLP_WNDPROC) == ca.lpfnWndProc &&
              (WNDPROC)GetClassLongPtrW(h, GCLP_WNDPROC) == cw.lpfnWndProc, "%s class long A/W match", duals[i]);

        /* STATIC and BUTTON: CallWindowProc dispatches by PROC's own A/W kind (RUN17 K.5) */
        if (i < 2) {
            unsigned char buf[32];
            /* CallWindowProcW on A proc -> returns ANSI "drei", NOT UTF-16! */
            memset(buf, 0xCC, sizeof buf);
            CHECK(CallWindowProcW(pa, h, WM_GETTEXT, 12, (LPARAM)buf) == 4 && memcmp(buf, "drei\0", 5) == 0,
                  "W17-7 %s CallWindowProcW(pa) must produce ANSI bytes", duals[i]);
            /* CallWindowProcA on W proc -> returns UTF-16 L"drei", NOT ANSI! */
            memset(buf, 0xCC, sizeof buf);
            CHECK(CallWindowProcA(pw, h, WM_GETTEXT, 12, (LPARAM)buf) == 4 && memcmp(buf, L"drei\0", 10) == 0,
                  "W17-7 %s CallWindowProcA(pw) must produce UTF-16", duals[i]);
            /* CallWindowProcW on A proc with L"vier!" -> reads ANSI up to first NUL => "v" */
            CHECK(CallWindowProcW(pa, h, WM_SETTEXT, 0, (LPARAM)L"vier!") == TRUE, "%s settext W->pa", duals[i]);
            WCHAR gotw[16] = { 0 };
            CHECK(GetWindowTextW(h, gotw, 16) == 1 && gotw[0] == L'v',
                  "W17-7 %s CallWindowProcW(pa, WM_SETTEXT, L\"vier!\") expected L\"v\", got len=%d [0]=0x%04x",
                  duals[i], lstrlenW(gotw), gotw[0]);
            /* CallWindowProcA on W proc with "vier!" -> interprets ANSI bytes as UTF-16 (0x6976, 0x7265, 0x0021) */
            CHECK(CallWindowProcA(pw, h, WM_SETTEXT, 0, (LPARAM)"vier!") == TRUE, "%s settext A->pw", duals[i]);
            memset(gotw, 0, sizeof gotw);
            GetWindowTextW(h, gotw, 16);
            CHECK(gotw[0] == 0x6976 && gotw[1] == 0x7265 && gotw[2] == 0x0021,
                  "W17-7 %s CallWindowProcA(pw, WM_SETTEXT, \"vier!\") expected 6976 7265 0021, got %04x %04x %04x",
                  duals[i], gotw[0], gotw[1], gotw[2]);
        }
        DestroyWindow(h);
    }

    /* 2. EDIT: class A != class W; window gives handle for opposite kind of window */
    {
        WNDCLASSEXA ca = { sizeof ca }; WNDCLASSEXW cw = { sizeof cw };
        CHECK(GetClassInfoExA(NULL, "EDIT", &ca) && GetClassInfoExW(NULL, L"EDIT", &cw), "EDIT class info");
        CHECK(!IS_HANDLE(ca.lpfnWndProc) && !IS_HANDLE(cw.lpfnWndProc) && ca.lpfnWndProc != cw.lpfnWndProc,
              "W17-7 EDIT A/W class procs distinct");
        HWND hw = CreateWindowExW(0, L"EDIT", L"drei", WS_CHILD, 0, 0, 80, 20, host, NULL, NULL, NULL);
        HWND ha = CreateWindowExA(0, "EDIT", "drei", WS_CHILD, 0, 0, 80, 20, host, NULL, NULL, NULL);
        CHECK(!IS_HANDLE(GetWindowLongPtrW(hw, GWLP_WNDPROC)) && IS_HANDLE(GetWindowLongPtrA(hw, GWLP_WNDPROC)), "EDIT W window");
        CHECK(!IS_HANDLE(GetWindowLongPtrA(ha, GWLP_WNDPROC)) && IS_HANDLE(GetWindowLongPtrW(ha, GWLP_WNDPROC)), "EDIT A window");
        DestroyWindow(hw); DestroyWindow(ha);
    }

    /* 3. comctl32 (ReBarWindow32, SysListView32) & RichEdit20W / RICHEDIT50W: W = address, A = HANDLE! */
    HMODULE cc = LoadLibraryA("comctl32.dll");
    if (cc) {
        typedef BOOL (WINAPI *icc_t)(const void *);
        icc_t pIcc = (icc_t)GetProcAddress(cc, "InitCommonControlsEx");
        struct { DWORD sz; DWORD icc; } icce = { 8, 0x7FFF };
        if (pIcc) pIcc(&icce);
    }
    LoadLibraryA("riched20.dll");
    LoadLibraryA("msftedit.dll");
    LoadLibraryA("riched32.dll");

    const char *uni_only[] = { "ReBarWindow32", "SysListView32", "RichEdit20W", "RICHEDIT50W" };
    for (unsigned i = 0; i < sizeof uni_only / sizeof *uni_only; i++) {
        WCHAR wname[32];
        MultiByteToWideChar(CP_ACP, 0, uni_only[i], -1, wname, 32);
        WNDCLASSEXA ca = { sizeof ca }; WNDCLASSEXW cw = { sizeof cw };
        CHECK(GetClassInfoExA(NULL, uni_only[i], &ca) && GetClassInfoExW(NULL, wname, &cw), "GetClassInfoEx %s", uni_only[i]);
        CHECK(IS_HANDLE(ca.lpfnWndProc) && !IS_HANDLE(cw.lpfnWndProc),
              "W17-7 %s class info: A=%p (want HANDLE) W=%p (want addr)", uni_only[i], ca.lpfnWndProc, cw.lpfnWndProc);
        HWND h = CreateWindowExA(0, uni_only[i], "drei", WS_CHILD, 0, 0, 80, 20, host, NULL, NULL, NULL);
        CHECK(h != NULL, "create %s", uni_only[i]);
        WNDPROC pa = (WNDPROC)GetWindowLongPtrA(h, GWLP_WNDPROC);
        WNDPROC pw = (WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC);
        WNDPROC cpa = (WNDPROC)GetClassLongPtrA(h, GCLP_WNDPROC);
        WNDPROC cpw = (WNDPROC)GetClassLongPtrW(h, GCLP_WNDPROC);
        CHECK(IS_HANDLE(pa) && !IS_HANDLE(pw), "W17-7 %s GetWindowLongPtr: A=%p (want HANDLE) W=%p (want addr)", uni_only[i], pa, pw);
        CHECK(IS_HANDLE(cpa) && !IS_HANDLE(cpw), "W17-7 %s GetClassLongPtr: A=%p (want HANDLE) W=%p (want addr)", uni_only[i], cpa, cpw);
        if (!strcmp(uni_only[i], "RichEdit20W")) {
            /* Calling W address with CallWindowProcA gives UTF-16; calling A handle converts to ANSI */
            unsigned char buf[32];
            memset(buf, 0xCC, sizeof buf);
            CHECK(CallWindowProcA(pw, h, WM_GETTEXT, 12, (LPARAM)buf) == 4 && memcmp(buf, L"drei\0", 10) == 0,
                  "W17-7 RichEdit20W CallWindowProcA(pw) must produce UTF-16");
            memset(buf, 0xCC, sizeof buf);
            CHECK(CallWindowProcA(pa, h, WM_GETTEXT, 12, (LPARAM)buf) == 4 && memcmp(buf, "drei\0", 5) == 0,
                  "W17-7 RichEdit20W CallWindowProcA(pa handle) must convert to ANSI");
        }
        DestroyWindow(h);
    }

    /* 4. RichEdit20A and RichEdit: A = address, W = HANDLE! */
    const char *ansi_only[] = { "RichEdit20A", "RichEdit" };
    for (unsigned i = 0; i < sizeof ansi_only / sizeof *ansi_only; i++) {
        WCHAR wname[32];
        MultiByteToWideChar(CP_ACP, 0, ansi_only[i], -1, wname, 32);
        WNDCLASSEXA ca = { sizeof ca }; WNDCLASSEXW cw = { sizeof cw };
        CHECK(GetClassInfoExA(NULL, ansi_only[i], &ca) && GetClassInfoExW(NULL, wname, &cw), "GetClassInfoEx %s", ansi_only[i]);
        CHECK(!IS_HANDLE(ca.lpfnWndProc) && IS_HANDLE(cw.lpfnWndProc),
              "W17-7 %s class info: A=%p (want addr) W=%p (want HANDLE)", ansi_only[i], ca.lpfnWndProc, cw.lpfnWndProc);
        HWND h = CreateWindowExW(0, wname, L"drei", WS_CHILD, 0, 0, 80, 20, host, NULL, NULL, NULL);
        CHECK(h != NULL, "create %s", ansi_only[i]);
        CHECK(!IS_HANDLE(GetWindowLongPtrA(h, GWLP_WNDPROC)) && IS_HANDLE(GetWindowLongPtrW(h, GWLP_WNDPROC)),
              "W17-7 %s GetWindowLongPtr A=addr W=HANDLE", ansi_only[i]);
        CHECK(!IS_HANDLE(GetClassLongPtrA(h, GCLP_WNDPROC)) && IS_HANDLE(GetClassLongPtrW(h, GCLP_WNDPROC)),
              "W17-7 %s GetClassLongPtr A=addr W=HANDLE", ansi_only[i]);
        DestroyWindow(h);
    }

    DestroyWindow(host);
    UnregisterClassW(L"W177HostCls", wc.hInstance);
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "all";
    if (!strcmp(what, "w19_180_peer")) return run_w19_180_peer(argc > 2 ? argv[2] : "");
    if (!strcmp(what, "perf11_r7") || !strcmp(what, "all")) { printf("[perf11_r7]\n"); test_perf11_r7(); }
    if (!strcmp(what, "l5b1") || !strcmp(what, "all"))      { printf("[l5b1]\n"); test_l5b1(); }
    if (!strcmp(what, "w19_180") || !strcmp(what, "all"))   { printf("[w19_180]\n"); test_w19_180(); }
    if (!strcmp(what, "w19_188") || !strcmp(what, "all"))   { printf("[w19_188]\n"); test_w19_188(); }
    if (!strcmp(what, "acx4") || !strcmp(what, "all"))      { printf("[acx4]\n"); test_acx4(); }
    if (!strcmp(what, "w17_7") || !strcmp(what, "all"))     { printf("[w17_7]\n"); test_w17_7(); }
    printf(fails ? "TEST_WINDOW_PERF_CLIP_1440 FAIL (%d)\n" : "TEST_WINDOW_PERF_CLIP_1440 OK\n", fails);
    return fails != 0;
}
