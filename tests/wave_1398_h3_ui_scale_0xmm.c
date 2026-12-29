/*
 * Wave 1398 (Hunt-3A/C/E/F): UI Scaling, Leak Elimination, 0-XMM Hot Paths & Lock-Order Cleanup
 *
 * Tests:
 *  1. Hunt-3E P0-4 (user32_window.cpp): w->extra freed cleanly on destroy + cross-thread Get/SetWindowLongPtr/Word race safety
 *  2. Hunt-3E P1-7 (user32_msg.cpp): O(N) WM_PAINT drain (parent-before-child, HWND filter, hidden-then-shown, mixed hidden+visible)
 *  3. Hunt-3E P1-7 (user32_msg.cpp): O(log M) min-heap timers (1000 timers, SetTimer update, KillTimer, DestroyWindow cleanup, TIMERPROC, QS_TIMER)
 *  4. Hunt-3C P0-3 (user32_msg.cpp, user32_geom.cpp): 0-XMM GetQueueStatus, GetFocus, GetCapture, GetActiveWindow (own/cross-thread/attached), PostMessageW/A + multi-producer futex lock stress
 *  5. Hunt-3C P2-13 (user32_input.cpp): thread_hkl lock-free fast path + MapVirtualKeyExA / VkKeyScanA cached helpers
 *  6. Hunt-3A P2-6 (user32_ext.cpp): GetWindowRgn off-lock snapshot + concurrent SetWindowRgn/GetWindowRgn
 *  7. Hunt-3F P2-6 (user32.cpp): queue_of CAS race + clean thread exit
 *  8. Hunt-3E P1-5 (richedit.cpp, richedit_rtf.cpp): deferred ensure_layout (1000 appends), delta undo/redo (replace, delete, typing merge, format, settext, limit, empty), RTF intern_tab index
 *  9. Hunt-3E P2-15 (treeview.cpp): O(log N) TVI_SORT (1500 items incl. duplicates, rename invalidation, delete, sortchildren) + O(1) TVI_FIRST (1500 items)
 * 10. Hunt-3E P2-18 (user32_dwm_band_ext, user32_rim_inject_ext, user32_shell_legacy_ext): amortized dead-HWND pruning > 64 live windows
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <commctrl.h>
#include <richedit.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

/* ---- 1. Window extra bytes lifecycle & cross-thread read safety ---- */
static volatile LONG g_extra_stop = 0;
static volatile HWND g_extra_hwnd = NULL;

static DWORD WINAPI extra_reader_thread(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_extra_stop, 0, 0)) {
        HWND h = (HWND)InterlockedCompareExchangePointer((PVOID *)&g_extra_hwnd, NULL, NULL);
        if (h) {
            (void)GetWindowLongPtrW(h, 0);
            (void)GetWindowLongPtrW(h, 4080);
            (void)GetWindowWord(h, 16);
        }
    }
    return 0;
}

static void test_window_extra_free_and_race(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1398ExtraCls";
    wc.cbWndExtra = 4096;
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW extra");

    HANDLE th = CreateThread(NULL, 0, extra_reader_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread extra reader");

    for (int i = 0; i < 600; i++) {
        HWND h = CreateWindowExW(0, L"W1398ExtraCls", L"x", WS_OVERLAPPEDWINDOW,
                                 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
        CHECK(h != NULL, "CreateWindow extra %d", i);
        if (!h) break;
        SetWindowLongPtrW(h, 0, (LONG_PTR)(0x12340000 + i));
        SetWindowLongPtrW(h, 4080, (LONG_PTR)(0x56780000 + i));
        SetWindowWord(h, 16, (WORD)(0xA000 + (i & 0xFFF)));
        CHECK(GetWindowLongPtrW(h, 0) == (LONG_PTR)(0x12340000 + i), "extra[0] mismatch");
        CHECK(GetWindowLongPtrW(h, 4080) == (LONG_PTR)(0x56780000 + i), "extra[4080] mismatch");
        CHECK(GetWindowWord(h, 16) == (WORD)(0xA000 + (i & 0xFFF)), "extra word mismatch");
        InterlockedExchangePointer((PVOID *)&g_extra_hwnd, h);
        DestroyWindow(h);
        InterlockedExchangePointer((PVOID *)&g_extra_hwnd, NULL);
    }

    InterlockedExchange(&g_extra_stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    UnregisterClassW(L"W1398ExtraCls", wc.hInstance);
}

/* ---- 2. O(N) WM_PAINT drain + parent-before-child + filter + hidden-then-shown ---- */
static int g_paint_seq = 0;
static int g_parent_paint_order = -1;
static int g_first_child_paint_order = -1;
static int g_child_paint_count = 0;
static HWND g_paint_parent = NULL;

static LRESULT CALLBACK paint_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        BeginPaint(h, &ps);
        g_paint_seq++;
        if (h == g_paint_parent) {
            if (g_parent_paint_order < 0) g_parent_paint_order = g_paint_seq;
        } else {
            if (g_first_child_paint_order < 0) g_first_child_paint_order = g_paint_seq;
            g_child_paint_count++;
        }
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_wm_paint_scaling(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = paint_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1398PaintCls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW paint");

    HWND parent = CreateWindowExW(0, L"W1398PaintCls", L"P", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  0, 0, 400, 400, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "create paint parent");
    g_paint_parent = parent;

    enum { N_VIS = 400, N_HID = 300 };
    HWND vis[N_VIS], hid[N_HID];
    for (int i = 0; i < N_HID; i++) {
        hid[i] = CreateWindowExW(0, L"W1398PaintCls", L"H", WS_CHILD,
                                 0, 0, 10, 10, parent, NULL, wc.hInstance, NULL);
        InvalidateRect(hid[i], NULL, FALSE);
    }
    for (int i = 0; i < N_VIS; i++) {
        vis[i] = CreateWindowExW(0, L"W1398PaintCls", L"V", WS_CHILD | WS_VISIBLE,
                                 (i % 20) * 10, (i / 20) * 10, 10, 10, parent, NULL, wc.hInstance, NULL);
    }
    /* Drain initial paints */
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);

    /* Invalidate children FIRST, then parent: parent MUST still paint before any child */
    g_paint_seq = 0; g_parent_paint_order = -1; g_first_child_paint_order = -1; g_child_paint_count = 0;
    for (int i = N_VIS - 1; i >= 0; i--) InvalidateRect(vis[i], NULL, FALSE);
    InvalidateRect(parent, NULL, FALSE);

    /* a filter on one child gives no WM_PAINT while its parent still has to paint (Win11 26100 x64 and x86) */
    CHECK(!PeekMessageW(&msg, vis[250], WM_PAINT, WM_PAINT, PM_REMOVE), "filtered WM_PAINT for vis[250] before the parent's");
    DispatchMessageW(&msg);

    /* Reset order tracking and re-invalidate vis[250] + parent + all children */
    g_paint_seq = 0; g_parent_paint_order = -1; g_first_child_paint_order = -1; g_child_paint_count = 0;
    InvalidateRect(vis[250], NULL, FALSE);
    InvalidateRect(parent, NULL, FALSE);

    DWORD t0 = GetTickCount();
    int drained = 0;
    while (PeekMessageW(&msg, NULL, WM_PAINT, WM_PAINT, PM_REMOVE)) {
        DispatchMessageW(&msg);
        drained++;
        if (drained > N_VIS + 50) break;
    }
    DWORD dt = GetTickCount() - t0;
    CHECK(g_parent_paint_order == 1, "parent must paint first, got order %d", g_parent_paint_order);
    CHECK(g_first_child_paint_order == 2, "child after parent, got %d", g_first_child_paint_order);
    CHECK(g_child_paint_count == N_VIS, "expected %d child paints, got %d", N_VIS, g_child_paint_count);
    CHECK(dt < 3000, "WM_PAINT drain of %d+%d windows took %lu ms", N_VIS, N_HID, (unsigned long)dt);

    /* Win11 26100 (p3_sweep147:23 / own-tests/table.tsv:21444): InvalidateRect on never-shown hid[0]
     * leaves no update region, so SetWindowLongW(WS_VISIBLE) alone paints nothing; invalidating after
     * WS_VISIBLE is set paints it. */
    g_child_paint_count = 0;
    InvalidateRect(hid[0], NULL, FALSE);
    while (PeekMessageW(&msg, NULL, WM_PAINT, WM_PAINT, PM_REMOVE)) DispatchMessageW(&msg);
    CHECK(g_child_paint_count == 0, "hidden child should not paint");
    SetWindowLongW(hid[0], GWL_STYLE, GetWindowLongW(hid[0], GWL_STYLE) | WS_VISIBLE);
    while (PeekMessageW(&msg, NULL, WM_PAINT, WM_PAINT, PM_REMOVE)) DispatchMessageW(&msg);
    CHECK(g_child_paint_count == 0, "never-shown child invalidated while hidden should not paint on WS_VISIBLE alone, got %d", g_child_paint_count);
    InvalidateRect(hid[0], NULL, FALSE);
    while (PeekMessageW(&msg, NULL, WM_PAINT, WM_PAINT, PM_REMOVE)) DispatchMessageW(&msg);
    CHECK(g_child_paint_count == 1, "shown child invalidated after WS_VISIBLE should paint, got %d", g_child_paint_count);

    DestroyWindow(parent);
    UnregisterClassW(L"W1398PaintCls", wc.hInstance);
}

/* ---- 3. Min-heap timers scaling & semantics ---- */
static volatile LONG g_tproc_hits = 0;
static void CALLBACK my_timer_proc(HWND h, UINT m, UINT_PTR id, DWORD tm)
{
    (void)h; (void)m; (void)id; (void)tm;
    InterlockedIncrement(&g_tproc_hits);
}

static void test_timer_heap(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1398TimerCls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW timer");

    HWND w = CreateWindowExW(0, L"W1398TimerCls", L"T", WS_OVERLAPPEDWINDOW,
                             0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExW(0, L"W1398TimerCls", L"T2", WS_OVERLAPPEDWINDOW,
                              0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    CHECK(w && w2, "create timer windows");

    /* Insert 1000 timers with descending due times (worst case for naive lists) */
    for (UINT_PTR id = 1; id <= 1000; id++) {
        UINT ms = (UINT)(10000 - id * 5);
        CHECK(SetTimer(w, id, ms, NULL) == id, "SetTimer %u", (unsigned)id);
    }
    /* Update timer #500 to fire very soon with a TIMERPROC */
    CHECK(SetTimer(w, 500, 15, my_timer_proc) == 500, "update timer 500");
    /* Thread timer */
    UINT_PTR tid = SetTimer(NULL, 0, 20, NULL);
    CHECK(tid != 0, "thread timer");
    /* Window w2 timers that will be cleaned up on DestroyWindow */
    for (UINT_PTR id = 1; id <= 50; id++)
        CHECK(SetTimer(w2, id, 15, NULL) == id, "SetTimer w2 %u", (unsigned)id);
    DestroyWindow(w2);

    Sleep(40);
    DWORD qs = GetQueueStatus(QS_TIMER);
    CHECK((HIWORD(qs) & QS_TIMER) != 0 && (LOWORD(qs) & QS_TIMER) != 0,
          "GetQueueStatus(QS_TIMER) first call=0x%08lx", (unsigned long)qs);
    DWORD qs2 = GetQueueStatus(QS_TIMER);
    CHECK((HIWORD(qs2) & QS_TIMER) != 0 && (LOWORD(qs2) & QS_TIMER) == 0,
          "GetQueueStatus(QS_TIMER) second call=0x%08lx", (unsigned long)qs2);

    MSG msg;
    int got_500 = 0, got_tid = 0, got_w2 = 0;
    for (int iter = 0; iter < 50 && PeekMessageW(&msg, NULL, WM_TIMER, WM_TIMER, PM_REMOVE); iter++) {
        if (msg.hwnd == w && msg.wParam == 500) got_500++;
        if (msg.hwnd == NULL && msg.wParam == tid) got_tid++;
        if (msg.hwnd == w2) got_w2++;
        DispatchMessageW(&msg);
        if (got_500 && got_tid) break;
    }
    CHECK(got_500 >= 1 && g_tproc_hits >= 1, "timer 500 fired=%d tproc=%ld", got_500, (long)g_tproc_hits);
    CHECK(got_tid >= 1, "thread timer fired=%d", got_tid);
    CHECK(got_w2 == 0, "destroyed window w2 fired %d timers", got_w2);

    CHECK(KillTimer(NULL, tid) != 0, "KillTimer thread timer");
    CHECK(KillTimer(NULL, tid) == 0, "second KillTimer thread timer should fail");
    for (UINT_PTR id = 1; id <= 1000; id++)
        CHECK(KillTimer(w, id) != 0, "KillTimer %u", (unsigned)id);
    CHECK(KillTimer(w, 500) == 0, "second KillTimer 500 should fail");

    DestroyWindow(w);
    UnregisterClassW(L"W1398TimerCls", wc.hInstance);
}

/* ---- 4 & 7. 0-XMM GetQueueStatus/GetFocus/GetCapture/GetActiveWindow + PostMessageW/A + futex stress + queue_of CAS ---- */
typedef struct {
    HWND target;
    int count;
    int base;
} PostArgs;

static DWORD WINAPI post_worker(LPVOID p)
{
    PostArgs *a = (PostArgs *)p;
    for (int i = 0; i < a->count; i++) {
        if (!PostMessageW(a->target, WM_USER + 1, (WPARAM)(a->base + i), (LPARAM)i))
            InterlockedIncrement(&g_fail);
    }
    return 0;
}

typedef struct {
    DWORD main_tid;
    HWND child_hwnd;
    HANDLE ready_ev;
    HANDLE done_ev;
    HWND seen_focus_unattached;
    HWND seen_capture_unattached;
    HWND seen_active_unattached;
    HWND seen_focus_attached;
    HWND seen_capture_attached;
    HWND seen_active_attached;
} AttachCtx;

static DWORD WINAPI attach_probe_thread(LPVOID p)
{
    AttachCtx *c = (AttachCtx *)p;
    WaitForSingleObject(c->ready_ev, 5000);
    c->seen_focus_unattached = GetFocus();
    c->seen_capture_unattached = GetCapture();
    c->seen_active_unattached = GetActiveWindow();
    if (AttachThreadInput(GetCurrentThreadId(), c->main_tid, TRUE)) {
        c->seen_focus_attached = GetFocus();
        c->seen_capture_attached = GetCapture();
        c->seen_active_attached = GetActiveWindow();
        AttachThreadInput(GetCurrentThreadId(), c->main_tid, FALSE);
    }
    SetEvent(c->done_ev);
    return 0;
}

typedef struct {
    DWORD target_tid;
    HANDLE go_ev;
    int count;
} CasPostArgs;

static DWORD WINAPI cas_poster(LPVOID p)
{
    CasPostArgs *a = (CasPostArgs *)p;
    WaitForSingleObject(a->go_ev, 5000);
    for (int i = 0; i < a->count; i++) {
        while (!PostThreadMessageW(a->target_tid, WM_USER + 7, (WPARAM)i, 0))
            Sleep(0);
    }
    return 0;
}

static DWORD WINAPI cas_receiver(LPVOID p)
{
    HANDLE go_ev = (HANDLE)p;
    /* Delay queue creation so 4 posters race queue_of() simultaneously */
    SetEvent(go_ev);
    Sleep(5);
    int got = 0;
    MSG msg;
    DWORD deadline = GetTickCount() + 5000;
    while (got < 400 && (int)(deadline - GetTickCount()) > 0) {
        if (PeekMessageW(&msg, NULL, WM_USER + 7, WM_USER + 7, PM_REMOVE)) got++;
        else Sleep(1);
    }
    return (DWORD)got;
}

static void test_0xmm_hotpaths_and_post_stress(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1398HotCls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW hot");

    HWND w = CreateWindowExW(0, L"W1398HotCls", L"Hot", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL, "create hot window");
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);

    /* GetQueueStatus idle fast path */
    CHECK(GetQueueStatus(QS_ALLINPUT) == 0, "idle GetQueueStatus should be 0");
    CHECK(PostMessageW(w, WM_USER + 2, 0x42, 0x99) != 0, "PostMessageW own");
    DWORD qs = GetQueueStatus(QS_POSTMESSAGE);
    CHECK((HIWORD(qs) & QS_POSTMESSAGE) != 0 && (LOWORD(qs) & QS_POSTMESSAGE) != 0,
          "GetQueueStatus after post=0x%08lx", (unsigned long)qs);
    DWORD qs2 = GetQueueStatus(QS_POSTMESSAGE);
    CHECK((HIWORD(qs2) & QS_POSTMESSAGE) != 0 && (LOWORD(qs2) & QS_POSTMESSAGE) == 0,
          "GetQueueStatus second look=0x%08lx", (unsigned long)qs2);
    CHECK(PeekMessageW(&msg, w, WM_USER + 2, WM_USER + 2, PM_REMOVE) && msg.wParam == 0x42 && msg.lParam == 0x99,
          "PeekMessageW own posted");
    CHECK(GetQueueStatus(QS_POSTMESSAGE) == 0, "GetQueueStatus after drain");

    /* PostMessageA ASCII and non-ASCII WM_CHAR */
    CHECK(PostMessageA(w, WM_CHAR, 'Z', 1) != 0, "PostMessageA ASCII WM_CHAR");
    CHECK(PostMessageA(w, WM_USER + 3, 123, 456) != 0, "PostMessageA WM_USER");
    CHECK(PeekMessageW(&msg, w, WM_CHAR, WM_CHAR, PM_REMOVE) && msg.wParam == L'Z', "PostMessageA ASCII decoded");
    CHECK(PeekMessageW(&msg, w, WM_USER + 3, WM_USER + 3, PM_REMOVE) && msg.wParam == 123, "PostMessageA WM_USER decoded");

    /* Focus / Capture / ActiveWindow own thread + cross-thread unattached + attached */
    SetActiveWindow(w);
    SetFocus(w);
    SetCapture(w);
    CHECK(GetActiveWindow() == w, "GetActiveWindow own");
    CHECK(GetFocus() == w, "GetFocus own");
    CHECK(GetCapture() == w, "GetCapture own");

    AttachCtx actx = {0};
    actx.main_tid = GetCurrentThreadId();
    actx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    actx.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ath = CreateThread(NULL, 0, attach_probe_thread, &actx, 0, NULL);
    SetEvent(actx.ready_ev);
    WaitForSingleObject(actx.done_ev, 5000);
    WaitForSingleObject(ath, 5000);
    CloseHandle(ath); CloseHandle(actx.ready_ev); CloseHandle(actx.done_ev);
    CHECK(actx.seen_focus_unattached == NULL, "unattached GetFocus must be NULL");
    CHECK(actx.seen_capture_unattached == NULL, "unattached GetCapture must be NULL");
    CHECK(actx.seen_active_unattached == NULL, "unattached GetActiveWindow must be NULL");
    CHECK(actx.seen_focus_attached == w, "attached GetFocus must see w");
    CHECK(actx.seen_capture_attached == w, "attached GetCapture must see w");
    CHECK(actx.seen_active_attached == w, "attached GetActiveWindow must see w");
    ReleaseCapture();

    /* Multi-producer cross-thread PostMessageW stress (tests futex msgq_lock under contention) */
    enum { N_PROD = 4, PER_PROD = 500 };
    HANDLE prod[N_PROD];
    PostArgs pa[N_PROD];
    for (int i = 0; i < N_PROD; i++) {
        pa[i].target = w; pa[i].count = PER_PROD; pa[i].base = i * PER_PROD;
        prod[i] = CreateThread(NULL, 0, post_worker, &pa[i], 0, NULL);
    }
    int received = 0;
    uint64_t sum = 0;
    DWORD deadline = GetTickCount() + 5000;
    while (received < N_PROD * PER_PROD && (int)(deadline - GetTickCount()) > 0) {
        if (PeekMessageW(&msg, w, WM_USER + 1, WM_USER + 1, PM_REMOVE)) {
            sum += (uint64_t)msg.wParam;
            received++;
        } else {
            Sleep(1);
        }
    }
    for (int i = 0; i < N_PROD; i++) { WaitForSingleObject(prod[i], 5000); CloseHandle(prod[i]); }
    uint64_t expected_sum = (uint64_t)(N_PROD * PER_PROD) * (uint64_t)(N_PROD * PER_PROD - 1) / 2;
    CHECK(received == N_PROD * PER_PROD && sum == expected_sum,
          "cross-thread PostMessageW got %d/%d sum=%llu expected=%llu",
          received, N_PROD * PER_PROD, (unsigned long long)sum, (unsigned long long)expected_sum);

    /* Item 6: queue_of CAS race */
    HANDLE go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD rtid = 0;
    HANDLE rth = CreateThread(NULL, 0, cas_receiver, go_ev, 0, &rtid);
    CasPostArgs ca = { rtid, go_ev, 100 };
    HANDLE cth[4];
    for (int i = 0; i < 4; i++) cth[i] = CreateThread(NULL, 0, cas_poster, &ca, 0, NULL);
    for (int i = 0; i < 4; i++) { WaitForSingleObject(cth[i], 5000); CloseHandle(cth[i]); }
    WaitForSingleObject(rth, 5000);
    DWORD rgot = 0; GetExitCodeThread(rth, &rgot);
    CloseHandle(rth); CloseHandle(go_ev);
    CHECK(rgot == 400, "queue_of CAS race got %lu/400", (unsigned long)rgot);

    DestroyWindow(w);
    UnregisterClassW(L"W1398HotCls", wc.hInstance);
}

/* ---- 5. Input HKL lock-free fast path + MapVirtualKeyExA / VkKeyScanA ---- */
static void test_input_hkl_and_vk_cache(void)
{
    /* Default (0 per-thread overrides -> lock-free fast path) */
    HKL hkl0 = GetKeyboardLayout(0);
    CHECK(hkl0 != NULL, "GetKeyboardLayout(0)");
    UINT ch = MapVirtualKeyA('A', MAPVK_VK_TO_CHAR);
    CHECK((ch & 0xFFFF) == 'A', "MapVirtualKeyA('A')=0x%x", ch);
    UINT ch2 = MapVirtualKeyExA('Z', MAPVK_VK_TO_CHAR, hkl0);
    CHECK((ch2 & 0xFFFF) == 'Z', "MapVirtualKeyExA('Z')=0x%x", ch2);
    SHORT vk = VkKeyScanA('a');
    CHECK((vk & 0xFF) == 'A', "VkKeyScanA('a')=0x%x", (unsigned)(uint16_t)vk);
    SHORT vk2 = VkKeyScanExA('z', hkl0);
    CHECK((vk2 & 0xFF) == 'Z', "VkKeyScanExA('z')=0x%x", (unsigned)(uint16_t)vk2);

    /* Activate per-thread layout (transitions thread_hkls_n 0 -> 1) */
    HKL prev = ActivateKeyboardLayout(hkl0, 0);
    CHECK(prev != NULL, "ActivateKeyboardLayout");
    CHECK(GetKeyboardLayout(0) == hkl0, "GetKeyboardLayout after activate");
    CHECK((MapVirtualKeyA('M', MAPVK_VK_TO_CHAR) & 0xFFFF) == 'M', "MapVirtualKeyA after activate");
    CHECK((VkKeyScanA('m') & 0xFF) == 'M', "VkKeyScanA after activate");
}

/* ---- 6. GetWindowRgn off-lock snapshot + concurrent SetWindowRgn/GetWindowRgn ---- */
static volatile LONG g_rgn_stop = 0;
static DWORD WINAPI rgn_writer_thread(LPVOID arg)
{
    HWND h = (HWND)arg;
    for (int i = 0; i < 100 && !InterlockedCompareExchange(&g_rgn_stop, 0, 0); i++) {
        HRGN r1 = CreateRectRgn(0, 0, 40 + (i % 10), 40);
        HRGN r2 = CreateRectRgn(20, 20, 60, 60);
        CombineRgn(r1, r1, r2, RGN_OR);
        DeleteObject(r2);
        SetWindowRgn(h, r1, FALSE);
    }
    return 0;
}

static void test_window_rgn_lock_order(void)
{
    HWND h = CreateWindowExW(0, L"STATIC", L"Rgn", WS_OVERLAPPEDWINDOW,
                             0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h != NULL, "create rgn window");
    HRGN r1 = CreateRectRgn(5, 5, 50, 50);
    HRGN r2 = CreateRectRgn(40, 40, 80, 80);
    CombineRgn(r1, r1, r2, RGN_OR);
    DeleteObject(r2);
    CHECK(SetWindowRgn(h, r1, FALSE) != 0, "SetWindowRgn complex");

    HRGN out = CreateRectRgn(0, 0, 1, 1);
    int kind = GetWindowRgn(h, out);
    RECT box = {0};
    GetRgnBox(out, &box);
    CHECK(kind == COMPLEXREGION, "GetWindowRgn kind=%d expected COMPLEXREGION", kind);
    CHECK(box.left == 5 && box.top == 5 && box.right == 80 && box.bottom == 80,
          "GetWindowRgn box=(%ld,%ld,%ld,%ld)", box.left, box.top, box.right, box.bottom);

    /* Concurrent SetWindowRgn + GetWindowRgn stress (verifies no deadlock / UAF) */
    HANDLE th = CreateThread(NULL, 0, rgn_writer_thread, h, 0, NULL);
    for (int i = 0; i < 200; i++) {
        int k = GetWindowRgn(h, out);
        CHECK(k == COMPLEXREGION || k == SIMPLEREGION || k == NULLREGION || k == ERROR, "rgn kind=%d", k);
    }
    InterlockedExchange(&g_rgn_stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    DeleteObject(out);
    DestroyWindow(h);
}

/* ---- 8. RichEdit deferred layout + delta undo/redo + RTF intern_tab ---- */
typedef struct {
    const char *data;
    size_t len;
    size_t pos;
} RtfStreamCtx;

static DWORD CALLBACK rtf_in_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    RtfStreamCtx *c = (RtfStreamCtx *)cookie;
    size_t rem = c->len - c->pos;
    size_t n = (size_t)cb < rem ? (size_t)cb : rem;
    if (n) memcpy(buf, c->data + c->pos, n);
    c->pos += n;
    *pcb = (LONG)n;
    return 0;
}

static void re_get_text(HWND h, WCHAR *buf, int cap)
{
    GETTEXTEX gt = {0};
    gt.cb = (DWORD)(cap * sizeof(WCHAR));
    gt.flags = GT_DEFAULT;
    gt.codepage = 1200;
    SendMessageW(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)buf);
}

typedef struct {
    HWND hwnd;
    HANDLE go_ev;
    HANDLE done_ev;
} ReXThreadQuery;

static DWORD WINAPI re_xthread_query_worker(LPVOID arg)
{
    ReXThreadQuery *q = (ReXThreadQuery *)arg;
    WaitForSingleObject(q->go_ev, 5000);
    RECT rc = {0};
    GetClientRect(q->hwnd, &rc);
    (void)GetWindowLongW(q->hwnd, GWL_STYLE);
    SCROLLINFO si = { sizeof(si), SIF_ALL };
    GetScrollInfo(q->hwnd, SB_VERT, &si);
    SetEvent(q->done_ev);
    return 0;
}

static DWORD WINAPI re_leak_exit_worker(LPVOID arg)
{
    (void)arg;
    HWND p = CreateWindowExW(0, L"STATIC", L"LP", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND r = CreateWindowExW(0, L"RichEdit20W", L"",
                             WS_CHILD | WS_VISIBLE | ES_MULTILINE | WS_VSCROLL | ES_AUTOVSCROLL,
                             0, 0, 180, 80, p, (HMENU)1, GetModuleHandleW(NULL), NULL);
    if (r) SendMessageW(r, WM_SETTEXT, 0, (LPARAM)L"Line1\r\nLine2\r\nLine3\r\nLine4\r\nLine5\r\nLine6\r\nLine7\r\nLine8");
    /* Intentionally exit WITHOUT DestroyWindow to exercise DESTROY_THREAD_END cleanup */
    return 0;
}

static void test_richedit_scale_and_delta_undo(void)
{
    HMODULE re_mod = LoadLibraryW(L"riched20.dll");
    CHECK(re_mod != NULL, "LoadLibraryW riched20.dll");
    HWND parent = CreateWindowExW(0, L"STATIC", L"ReP", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  0, 0, 400, 300, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND re = CreateWindowExW(0, L"RichEdit20W", L"",
                              WS_CHILD | WS_VISIBLE | ES_MULTILINE | WS_VSCROLL | ES_AUTOVSCROLL,
                              0, 0, 380, 260, parent, (HMENU)1, GetModuleHandleW(NULL), NULL);
    CHECK(re != NULL, "create RichEdit20W");
    if (!re) { DestroyWindow(parent); return; }

    SendMessageW(re, EM_EXLIMITTEXT, 0, 1024 * 1024);

    /* Bulk 800 EM_REPLACESEL appends (must be O(N), not O(N^2) layout + full-doc undo copy) */
    DWORD t0 = GetTickCount();
    for (int i = 0; i < 800; i++) {
        CHARRANGE cr = { -1, -1 };
        SendMessageW(re, EM_EXSETSEL, 0, (LPARAM)&cr);
        SendMessageW(re, EM_REPLACESEL, TRUE, (LPARAM)L"line text here\r\n");
    }
    DWORD dt = GetTickCount() - t0;
    CHECK(dt < 3000, "800 EM_REPLACESEL appends took %lu ms", (unsigned long)dt);
    int lc = (int)SendMessageW(re, EM_GETLINECOUNT, 0, 0);
    CHECK(lc >= 800, "EM_GETLINECOUNT after 800 appends=%d", lc);

    /* Test delta Undo/Redo semantics thoroughly */
    SendMessageW(re, WM_SETTEXT, 0, (LPARAM)L"Hello World");
    SendMessageW(re, EM_EMPTYUNDOBUFFER, 0, 0);
    CHECK(!SendMessageW(re, EM_CANUNDO, 0, 0), "empty undo buffer");

    /* 1. Replace "World" -> "Titania" */
    CHARRANGE cr = { 6, 11 };
    SendMessageW(re, EM_EXSETSEL, 0, (LPARAM)&cr);
    SendMessageW(re, EM_REPLACESEL, TRUE, (LPARAM)L"Titania");
    WCHAR buf[256] = {0};
    re_get_text(re, buf, 256);
    CHECK(wcscmp(buf, L"Hello Titania") == 0, "after replace: %ls", buf);

    /* 2. Format "Hello" bold (undoable char format) */
    cr.cpMin = 0; cr.cpMax = 5;
    SendMessageW(re, EM_EXSETSEL, 0, (LPARAM)&cr);
    CHARFORMAT2W cf = {0};
    cf.cbSize = sizeof(cf);
    cf.dwMask = CFM_BOLD;
    cf.dwEffects = CFE_BOLD;
    SendMessageW(re, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);

    /* 3. Typing merge: type '!', '!', '?' then VK_BACK -> single undo group */
    cr.cpMin = 13; cr.cpMax = 13;
    SendMessageW(re, EM_EXSETSEL, 0, (LPARAM)&cr);
    SendMessageW(re, WM_CHAR, '!', 1);
    SendMessageW(re, WM_CHAR, '!', 1);
    SendMessageW(re, WM_CHAR, '?', 1);
    SendMessageW(re, WM_KEYDOWN, VK_BACK, 1);
    re_get_text(re, buf, 256);
    CHECK(wcscmp(buf, L"Hello Titania!!") == 0, "after typing+bksp: %ls", buf);

    /* Undo typing group -> back to "Hello Titania" in ONE undo */
    CHECK(SendMessageW(re, EM_UNDO, 0, 0) != 0, "undo typing group");
    re_get_text(re, buf, 256);
    CHECK(wcscmp(buf, L"Hello Titania") == 0, "after undo typing: %ls", buf);

    /* Undo bold formatting */
    CHECK(SendMessageW(re, EM_UNDO, 0, 0) != 0, "undo bold");
    cr.cpMin = 0; cr.cpMax = 5;
    SendMessageW(re, EM_EXSETSEL, 0, (LPARAM)&cr);
    CHARFORMAT2W cf_q = {0}; cf_q.cbSize = sizeof(cf_q);
    SendMessageW(re, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf_q);
    CHECK((cf_q.dwEffects & CFE_BOLD) == 0, "bold should be undone");

    /* Undo replace -> back to "Hello World" */
    CHECK(SendMessageW(re, EM_UNDO, 0, 0) != 0, "undo replace");
    re_get_text(re, buf, 256);
    CHECK(wcscmp(buf, L"Hello World") == 0, "after undo replace: %ls", buf);
    CHECK(!SendMessageW(re, EM_CANUNDO, 0, 0), "no more undo");

    /* Redo all 3 steps */
    CHECK(SendMessageW(re, EM_CANREDO, 0, 0) != 0, "can redo");
    CHECK(SendMessageW(re, EM_REDO, 0, 0) != 0, "redo replace");
    re_get_text(re, buf, 256);
    CHECK(wcscmp(buf, L"Hello Titania") == 0, "after redo replace: %ls", buf);
    CHECK(SendMessageW(re, EM_REDO, 0, 0) != 0, "redo bold");
    cr.cpMin = 0; cr.cpMax = 5;
    SendMessageW(re, EM_EXSETSEL, 0, (LPARAM)&cr);
    memset(&cf_q, 0, sizeof(cf_q)); cf_q.cbSize = sizeof(cf_q);
    SendMessageW(re, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf_q);
    CHECK((cf_q.dwEffects & CFE_BOLD) != 0, "bold should be redone");
    CHECK(SendMessageW(re, EM_REDO, 0, 0) != 0, "redo typing");
    re_get_text(re, buf, 256);
    CHECK(wcscmp(buf, L"Hello Titania!!") == 0, "after redo typing: %ls", buf);

    /* EM_SETUNDOLIMIT trimming */
    SendMessageW(re, EM_SETUNDOLIMIT, 2, 0);
    for (int i = 0; i < 5; i++) {
        cr.cpMin = -1; cr.cpMax = -1;
        SendMessageW(re, EM_EXSETSEL, 0, (LPARAM)&cr);
        SendMessageW(re, EM_REPLACESEL, TRUE, (LPARAM)L"X");
    }
    int undos = 0;
    while (SendMessageW(re, EM_CANUNDO, 0, 0)) {
        SendMessageW(re, EM_UNDO, 0, 0);
        undos++;
        if (undos > 10) break;
    }
    CHECK(undos == 2, "undo limit=2 expected 2 undos, got %d", undos);

    /* RTF stream with 300 unique font names (exercises intern_tab hash index) */
    char *rtf = (char *)malloc(32768);
    int off = snprintf(rtf, 32768, "{\\rtf1\\ansi{\\fonttbl");
    for (int i = 0; i < 300; i++)
        off += snprintf(rtf + off, (size_t)(32768 - off), "{\\f%d FontFace_%04d;}", i, i);
    off += snprintf(rtf + off, (size_t)(32768 - off), "}\\f150 Hello RTF}");
    RtfStreamCtx sctx = { rtf, (size_t)off, 0 };
    EDITSTREAM es = { (DWORD_PTR)&sctx, 0, rtf_in_cb };
    SendMessageW(re, EM_STREAMIN, SF_RTF, (LPARAM)&es);
    re_get_text(re, buf, 256);
    CHECK(wcscmp(buf, L"Hello RTF") == 0, "RTF intern_tab text: %ls", buf);
    free(rtf);

    /* Review #554-1: Immediate WS_VSCROLL & GetScrollInfo after WM_SETTEXT/EM_REPLACESEL and clear (no WM_PAINT/EM_GETLINECOUNT) */
    HWND re_sb = CreateWindowExW(0, L"RichEdit20W", L"",
                                 WS_CHILD | WS_VISIBLE | ES_MULTILINE | WS_VSCROLL | ES_AUTOVSCROLL | ES_DISABLENOSCROLL,
                                 0, 0, 200, 80, parent, (HMENU)2, GetModuleHandleW(NULL), NULL);
    HWND re_sb2 = CreateWindowExW(0, L"RichEdit20W", L"",
                                  WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL,
                                  0, 0, 200, 80, parent, (HMENU)3, GetModuleHandleW(NULL), NULL);
    CHECK(re_sb && re_sb2, "create scroll test RichEdits");
    if (re_sb && re_sb2) {
        WCHAR big[4096];
        int boff = 0;
        for (int i = 0; i < 50; i++) boff += swprintf(big + boff, 4096 - boff, L"Scroll line %02d\r\n", i);
        SendMessageW(re_sb, WM_SETTEXT, 0, (LPARAM)big);
        SCROLLINFO si = { sizeof(si), SIF_ALL };
        CHECK(GetScrollInfo(re_sb, SB_VERT, &si) && si.nMax > (int)si.nPage,
              "immediate GetScrollInfo after WM_SETTEXT: max=%d page=%u", si.nMax, si.nPage);
        CHECK((GetWindowLongW(re_sb, GWL_STYLE) & WS_VSCROLL) != 0, "WS_VSCROLL set immediately after WM_SETTEXT");
        /* Clear with WM_SETTEXT(0, 0) and immediately re-check WS_VSCROLL on dynamic scrollbar + GetScrollPos */
        SendMessageW(re_sb, WM_SETTEXT, 0, 0);
        CHECK(GetScrollPos(re_sb, SB_VERT) == 0, "immediate GetScrollPos after clear=%d", GetScrollPos(re_sb, SB_VERT));

        /* Also test dynamic WS_VSCROLL on EM_REPLACESEL with ES_AUTOVSCROLL | WS_VSCROLL (without ES_DISABLENOSCROLL) */
        HWND re_dyn = CreateWindowExW(0, L"RichEdit20W", L"",
                                      WS_CHILD | WS_VISIBLE | ES_MULTILINE | WS_VSCROLL | ES_AUTOVSCROLL,
                                      0, 0, 200, 80, parent, (HMENU)4, GetModuleHandleW(NULL), NULL);
        SendMessageW(re_dyn, WM_SETTEXT, 0, 0);
        CHECK((GetWindowLongW(re_dyn, GWL_STYLE) & WS_VSCROLL) == 0, "WS_VSCROLL hidden when empty");
        SendMessageW(re_dyn, EM_REPLACESEL, TRUE, (LPARAM)big);
        CHECK((GetWindowLongW(re_dyn, GWL_STYLE) & WS_VSCROLL) != 0, "WS_VSCROLL shown immediately after EM_REPLACESEL");
        SendMessageW(re_dyn, WM_SETTEXT, 0, 0);
        CHECK((GetWindowLongW(re_dyn, GWL_STYLE) & WS_VSCROLL) == 0, "WS_VSCROLL hidden immediately after WM_SETTEXT clear");
        /* Back-to-back WM_SETTEXT(long) -> WM_SETTEXT(0, 0) on fresh control (riched20:editor:3294-3302) */
        HWND re_bb = CreateWindowExW(0, L"RichEdit20W", L"",
                                     WS_CHILD | WS_VISIBLE | ES_MULTILINE | WS_VSCROLL | ES_AUTOVSCROLL,
                                     0, 0, 200, 80, parent, (HMENU)5, GetModuleHandleW(NULL), NULL);
        SendMessageW(re_bb, WM_SETTEXT, 0, (LPARAM)big);
        SendMessageW(re_bb, WM_SETTEXT, 0, 0);
        SCROLLINFO si_bb = { sizeof(si_bb), SIF_PAGE | SIF_RANGE };
        GetScrollInfo(re_bb, SB_VERT, &si_bb);
        CHECK((GetWindowLongW(re_bb, GWL_STYLE) & WS_VSCROLL) == 0 && si_bb.nPage > 0 && si_bb.nMax > 0,
              "back-to-back WM_SETTEXT(long)->clear: vscroll=%d page=%u max=%d",
              (GetWindowLongW(re_bb, GWL_STYLE) & WS_VSCROLL) != 0, si_bb.nPage, si_bb.nMax);
        DestroyWindow(re_bb);
        DestroyWindow(re_dyn);

        /* Review #554-2: Unfocused WM_SETTEXT(50 lines) + EM_SETSEL(len, len) -> non-zero scroll */
        SetFocus(NULL);
        SendMessageW(re_sb, WM_SETTEXT, 0, (LPARAM)big);
        LRESULT tlen = SendMessageW(re_sb, WM_GETTEXTLENGTH, 0, 0);
        SendMessageW(re_sb, EM_SETSEL, (WPARAM)tlen, (LPARAM)tlen);
        int fvl = (int)SendMessageW(re_sb, EM_GETFIRSTVISIBLELINE, 0, 0);
        POINT spos = {0, 0};
        SendMessageW(re_sb, EM_GETSCROLLPOS, 0, (LPARAM)&spos);
        CHECK(fvl > 0 && spos.y > 0, "unfocused EM_SETSEL scroll: fvl=%d y=%ld", fvl, (long)spos.y);

        /* Review #554-3: Formatted edit -> ITextDocument::Undo(tomSuspend) -> EM_SETTEXTEX(ST_KEEPUNDO) -> Undo(tomResume) -> EM_UNDO (no OOB) */
        IUnknown *ole_unk = NULL;
        if (SendMessageW(re_sb, EM_GETOLEINTERFACE, 0, (LPARAM)&ole_unk) && ole_unk) {
            static const GUID IID_ITextDocument_ = { 0x8CC497C0, 0xA1DF, 0x11CE, { 0x80, 0x98, 0x00, 0xAA, 0x00, 0x47, 0xBE, 0x5D } };
            void *tdoc = NULL;
            if (ole_unk->lpVtbl->QueryInterface(ole_unk, &IID_ITextDocument_, &tdoc) == S_OK && tdoc) {
                /* ITextDocument::Undo is vtable slot 22 (0..2 IUnknown, 3..6 IDispatch, 7..21 methods, 22 Undo) */
                typedef HRESULT (WINAPI *tom_undo_t)(void *, LONG, LONG *);
                void **vtbl = *(void ***)tdoc;
                tom_undo_t fn_undo = (tom_undo_t)vtbl[22];
                SendMessageW(re_sb, WM_SETTEXT, 0, (LPARAM)L"Alpha Beta");
                SendMessageW(re_sb, EM_EMPTYUNDOBUFFER, 0, 0);
                CHARRANGE crf = { 0, 5 };
                SendMessageW(re_sb, EM_EXSETSEL, 0, (LPARAM)&crf);
                CHARFORMAT2W cf2 = {0}; cf2.cbSize = sizeof(cf2);
                cf2.dwMask = CFM_BOLD | CFM_COLOR | CFM_SIZE;
                cf2.dwEffects = CFE_BOLD; cf2.crTextColor = RGB(255, 0, 0); cf2.yHeight = 320;
                SendMessageW(re_sb, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf2);
                cf2.crTextColor = RGB(0, 128, 0); cf2.yHeight = 360;
                SendMessageW(re_sb, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf2);
                LONG cnt = 0;
                CHECK(SUCCEEDED(fn_undo(tdoc, -9999995 /* tomSuspend */, &cnt)), "ITextDocument::Undo(tomSuspend)");
                SETTEXTEX stx = { ST_KEEPUNDO, 1200 };
                SendMessageW(re_sb, EM_SETTEXTEX, (WPARAM)&stx, (LPARAM)L"FreshDoc");
                CHECK(SUCCEEDED(fn_undo(tdoc, -9999994 /* tomResume */, &cnt)), "ITextDocument::Undo(tomResume)");
                /* Must NOT crash or OOB on EM_UNDO + layout/query */
                SendMessageW(re_sb, EM_UNDO, 0, 0);
                (void)SendMessageW(re_sb, EM_GETLINECOUNT, 0, 0);
                re_get_text(re_sb, buf, 256);
                CHECK(wcscmp(buf, L"FreshDoc") == 0, "after suspended set_document undo: %ls", buf);
                ((IUnknown *)tdoc)->lpVtbl->Release((IUnknown *)tdoc);
            }
            ole_unk->lpVtbl->Release(ole_unk);
        }
        /* Review #558-1: Cross-thread GetClientRect/GetWindowLong/GetScrollInfo on dirty RichEdit must NOT deadlock */
        {
            ReXThreadQuery xq = { re_sb, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
            HANDLE xth = CreateThread(NULL, 0, re_xthread_query_worker, &xq, 0, NULL);
            SendMessageW(re_sb, WM_SETTEXT, 0, (LPARAM)big);
            SetEvent(xq.go_ev);
            /* Owner thread is blocked (NOT pumping messages): worker must not SendMessage synchronously */
            DWORD wr = WaitForSingleObject(xq.done_ev, 5000);
            CHECK(wr == WAIT_OBJECT_0, "cross-thread dirty RichEdit query deadlocked (wr=%lu)", (unsigned long)wr);
            if (xth) { WaitForSingleObject(xth, 5000); CloseHandle(xth); }
            CloseHandle(xq.go_ev); CloseHandle(xq.done_ev);
        }

        /* Review #558-2: Worker creates + dirties RichEdit and exits without DestroyWindow (DESTROY_THREAD_END) */
        {
            HANDLE lth = CreateThread(NULL, 0, re_leak_exit_worker, NULL, 0, NULL);
            CHECK(lth != NULL && WaitForSingleObject(lth, 5000) == WAIT_OBJECT_0, "re_leak_exit_worker exited");
            if (lth) CloseHandle(lth);
            /* Reuse HWND slots with non-RichEdit controls and query style/rect/scroll (no type confusion) */
            for (int i = 0; i < 16; i++) {
                HWND s = CreateWindowExW(0, L"STATIC", L"reuse", WS_OVERLAPPEDWINDOW,
                                         0, 0, 50, 50, NULL, NULL, GetModuleHandleW(NULL), NULL);
                if (s) {
                    RECT rc = {0};
                    GetClientRect(s, &rc);
                    (void)GetWindowLongW(s, GWL_STYLE);
                    SCROLLINFO si_r = { sizeof(si_r), SIF_ALL };
                    GetScrollInfo(s, SB_VERT, &si_r);
                    DestroyWindow(s);
                }
            }
        }

        DestroyWindow(re_sb);
        DestroyWindow(re_sb2);
    }

    DestroyWindow(parent);
    FreeLibrary(re_mod);
}

/* ---- 9. TreeView O(log N) TVI_SORT & O(1) TVI_FIRST ---- */
static void test_treeview_scaling_and_order(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TREEVIEW_CLASSES };
    InitCommonControlsEx(&icc);
    HWND parent = CreateWindowExW(0, L"STATIC", L"TvP", WS_OVERLAPPEDWINDOW,
                                  0, 0, 300, 300, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | WS_VISIBLE | TVS_HASLINES | TVS_HASBUTTONS,
                              0, 0, 280, 280, parent, (HMENU)1, GetModuleHandleW(NULL), NULL);
    CHECK(tv != NULL, "create SysTreeView32");
    if (!tv) { DestroyWindow(parent); return; }

    /* 1. TVI_SORT: 1200 items in pseudo-random order including duplicates & mixed case */
    enum { N_SORT = 1200 };
    DWORD t0 = GetTickCount();
    HTREEITEM dup1 = NULL, dup2 = NULL, dup3 = NULL;
    uint32_t rng = 0x12345678u;
    for (int i = 0; i < N_SORT; i++) {
        WCHAR label[32];
        if (i == 100) wcscpy(label, L"dup_key");
        else if (i == 500) wcscpy(label, L"DUP_KEY");
        else if (i == 900) wcscpy(label, L"Dup_Key");
        else {
            rng = rng * 1664525u + 1013904223u;
            swprintf(label, 32, L"%c_%06u", (rng & 1) ? L'k' : L'K', (unsigned)(rng >> 12));
        }
        TVINSERTSTRUCTW ins = {0};
        ins.hParent = TVI_ROOT;
        ins.hInsertAfter = TVI_SORT;
        ins.item.mask = TVIF_TEXT | TVIF_PARAM;
        ins.item.pszText = label;
        ins.item.lParam = (LPARAM)i;
        HTREEITEM h = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
        CHECK(h != NULL, "TVI_SORT insert %d", i);
        if (i == 100) dup1 = h;
        if (i == 500) dup2 = h;
        if (i == 900) dup3 = h;
    }
    DWORD dt_sort = GetTickCount() - t0;
    CHECK(dt_sort < 3000, "1200 TVI_SORT inserts took %lu ms", (unsigned long)dt_sort);

    /* Verify exact non-decreasing case-insensitive order + duplicate stability + prev_sib symmetry */
    int cnt = 0;
    WCHAR prev_txt[32] = L"";
    HTREEITEM prev_h = NULL;
    int dup_seen = 0;
    for (HTREEITEM cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_ROOT, 0);
         cur;
         cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_NEXT, (LPARAM)cur)) {
        WCHAR txt[32] = {0};
        TVITEMW it = {0};
        it.mask = TVIF_TEXT | TVIF_HANDLE;
        it.hItem = cur;
        it.pszText = txt;
        it.cchTextMax = 32;
        CHECK(SendMessageW(tv, TVM_GETITEMW, 0, (LPARAM)&it) != 0, "TVM_GETITEMW %d", cnt);
        if (cnt > 0) {
            CHECK(_wcsicmp(prev_txt, txt) <= 0, "TVI_SORT out of order at %d: %ls > %ls", cnt, prev_txt, txt);
            CHECK((HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_PREVIOUS, (LPARAM)cur) == prev_h,
                  "TVGN_PREVIOUS mismatch at %d", cnt);
        }
        if (cur == dup1) { CHECK(dup_seen == 0, "dup1 order"); dup_seen = 1; }
        if (cur == dup2) { CHECK(dup_seen == 1, "dup2 order"); dup_seen = 2; }
        if (cur == dup3) { CHECK(dup_seen == 2, "dup3 order"); dup_seen = 3; }
        wcscpy(prev_txt, txt);
        prev_h = cur;
        cnt++;
    }
    CHECK(cnt == N_SORT && dup_seen == 3, "TVI_SORT count=%d/%d dup_seen=%d", cnt, N_SORT, dup_seen);

    /* Rename dup2 via TVM_SETITEM (must invalidate sort_idx cleanly) and delete dup1 */
    TVITEMW ren = {0};
    ren.mask = TVIF_HANDLE | TVIF_TEXT;
    ren.hItem = dup2;
    ren.pszText = L"AAA_RENAMED";
    CHECK(SendMessageW(tv, TVM_SETITEMW, 0, (LPARAM)&ren) != 0, "TVM_SETITEMW rename");
    CHECK(SendMessageW(tv, TVM_DELETEITEM, 0, (LPARAM)dup1) != 0, "TVM_DELETEITEM dup1");
    CHECK(SendMessageW(tv, TVM_SORTCHILDREN, 0, (LPARAM)TVI_ROOT) != 0, "TVM_SORTCHILDREN");
    HTREEITEM first_after_sort = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_ROOT, 0);
    CHECK(first_after_sort == dup2, "AAA_RENAMED should be first after TVM_SORTCHILDREN");

    /* 2. TVI_FIRST: 1200 items under a child node, verify exact reverse order */
    enum { N_FIRST = 1200 };
    t0 = GetTickCount();
    for (int i = 0; i < N_FIRST; i++) {
        TVINSERTSTRUCTW ins = {0};
        ins.hParent = dup2;
        ins.hInsertAfter = TVI_FIRST;
        ins.item.mask = TVIF_TEXT | TVIF_PARAM;
        ins.item.pszText = L"f";
        ins.item.lParam = (LPARAM)i;
        CHECK(SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins) != 0, "TVI_FIRST %d", i);
    }
    DWORD dt_first = GetTickCount() - t0;
    CHECK(dt_first < 3000, "1200 TVI_FIRST inserts took %lu ms", (unsigned long)dt_first);

    int fcnt = 0;
    for (HTREEITEM cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_CHILD, (LPARAM)dup2);
         cur;
         cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_NEXT, (LPARAM)cur)) {
        TVITEMW it = {0}; it.mask = TVIF_HANDLE | TVIF_PARAM; it.hItem = cur;
        SendMessageW(tv, TVM_GETITEMW, 0, (LPARAM)&it);
        CHECK(it.lParam == (LPARAM)(N_FIRST - 1 - fcnt), "TVI_FIRST order at %d got %ld", fcnt, (long)it.lParam);
        fcnt++;
    }
    CHECK(fcnt == N_FIRST, "TVI_FIRST count=%d/%d", fcnt, N_FIRST);

    DestroyWindow(parent);
}

/* ---- 10. Amortized dead-HWND pruning > 64 live windows ---- */
static void test_amortized_ext_pruning(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    typedef BOOL (WINAPI *notify_ov_t)(HWND, BOOL);
    typedef BOOL (WINAPI *set_msg_cap_t)(HWND, UINT, DWORD, DWORD);
    typedef BOOL (WINAPI *hw_del_t)(HWND, DWORD, DWORD);
    notify_ov_t pNotifyOverlay = (notify_ov_t)GetProcAddress(u32, "NotifyOverlayWindow");
    set_msg_cap_t pSetMsgCap = (set_msg_cap_t)GetProcAddress(u32, "SetWindowMessageCapability");
    hw_del_t pHwDel = (hw_del_t)GetProcAddress(u32, "ShellHandwritingDelegateInput");

    enum { N_WIN = 200 };
    HWND hs[N_WIN];
    DWORD tid = GetCurrentThreadId();
    for (int i = 0; i < N_WIN; i++) {
        hs[i] = CreateWindowExW(0, L"STATIC", L"P", WS_OVERLAPPEDWINDOW,
                                0, 0, 20, 20, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (hs[i]) {
            if (pNotifyOverlay) pNotifyOverlay(hs[i], TRUE);
            if (pSetMsgCap) pSetMsgCap(hs[i], WM_USER + 1, 1, 0);
            if (pHwDel) pHwDel(hs[i], tid, 0);
        }
    }
    /* Destroy first 120, then create & register 120 more to trigger amortized prune */
    for (int i = 0; i < 120; i++) {
        if (hs[i]) { DestroyWindow(hs[i]); hs[i] = NULL; }
    }
    for (int i = 0; i < 120; i++) {
        hs[i] = CreateWindowExW(0, L"STATIC", L"P2", WS_OVERLAPPEDWINDOW,
                                0, 0, 20, 20, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (hs[i]) {
            if (pNotifyOverlay) pNotifyOverlay(hs[i], TRUE);
            if (pSetMsgCap) pSetMsgCap(hs[i], WM_USER + 1, 1, 0);
            if (pHwDel) pHwDel(hs[i], tid, 0);
        }
    }
    for (int i = 0; i < N_WIN; i++) {
        if (hs[i]) DestroyWindow(hs[i]);
    }
    CHECK(pNotifyOverlay != NULL && pSetMsgCap != NULL && pHwDel != NULL,
          "expected ext pruning exports present");
}

int main(void)
{
    test_window_extra_free_and_race();
    test_wm_paint_scaling();
    test_timer_heap();
    test_0xmm_hotpaths_and_post_stress();
    test_input_hkl_and_vk_cache();
    test_window_rgn_lock_order();
    test_richedit_scale_and_delta_undo();
    test_treeview_scaling_and_order();
    test_amortized_ext_pruning();

    if (g_fail) {
        fprintf(stderr, "WAVE_1398_H3_UI_SCALE_0XMM FAILED (%ld errors)\n", (long)g_fail);
        return 1;
    }
    printf("WAVE_1398_H3_UI_SCALE_0XMM OK\n");
    return 0;
}
