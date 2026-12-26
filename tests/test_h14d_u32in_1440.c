/* test_h14d_u32in_1440: Hunt-14 P2B user32 input/hooks/pointer/rawinput regression tests.
 * Covers:
 *   H14D-1  - update_pointer_mode / SetCursorPos Wayland lock serialization & WM_NCHITTEST safety
 *   H14D-2  - ll_wait_answering SEH/longjmp unwind cleanup of ll_sent & tt_hook::users
 *   H14D-7  - GetGestureConfig bounded parent-chain walk under gesture_lock
 *   H14D-12 - SetCursor handle/generation refresh on slot reuse when c == prev
 *   H14D-13 - SendInput MOUSEEVENTF_VIRTUALDESK -> RAWMOUSE::usFlags MOUSE_VIRTUAL_DESKTOP
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks, g_fails;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

#ifndef MOUSE_VIRTUAL_DESKTOP
#define MOUSE_VIRTUAL_DESKTOP 0x02
#endif
#ifndef MOUSE_MOVE_ABSOLUTE
#define MOUSE_MOVE_ABSOLUTE 0x01
#endif
#ifndef MOUSEEVENTF_VIRTUALDESK
#define MOUSEEVENTF_VIRTUALDESK 0x4000
#endif
#ifndef GCF_INCLUDE_ANCESTORS
#define GCF_INCLUDE_ANCESTORS 0x00000001
#endif

typedef struct {
    DWORD dwID;
    DWORD dwWant;
    DWORD dwBlock;
} TT_GESTURECONFIG;

typedef BOOL (WINAPI *pfn_SetGestureConfig)(HWND, DWORD, UINT, TT_GESTURECONFIG *, UINT);
typedef BOOL (WINAPI *pfn_GetGestureConfig)(HWND, DWORD, DWORD, PUINT, TT_GESTURECONFIG *, UINT);

/* ---------------- H14D-13: SendInput MOUSEEVENTF_VIRTUALDESK -> MOUSE_VIRTUAL_DESKTOP ---------------- */
static int g_raw_got;
static USHORT g_raw_flags;
static LONG g_raw_dx, g_raw_dy;

static LRESULT CALLBACK raw_wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_INPUT) {
        RAWINPUT ri;
        UINT sz = sizeof(ri);
        if (GetRawInputData((HRAWINPUT)l, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER)) != (UINT)-1 &&
            ri.header.dwType == RIM_TYPEMOUSE) {
            g_raw_flags = ri.data.mouse.usFlags;
            g_raw_dx = ri.data.mouse.lLastX;
            g_raw_dy = ri.data.mouse.lLastY;
            g_raw_got++;
        }
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void drain_raw(HWND h)
{
    MSG msg;
    while (PeekMessageW(&msg, h, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static void test_rawinput_virtualdesk(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = raw_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H14D13_RawWnd";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"raw", WS_OVERLAPPEDWINDOW,
                             0, 0, 120, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "H14D-13 CreateWindow failed (%lu)", GetLastError());
    if (!h) return;

    RAWINPUTDEVICE rid;
    rid.usUsagePage = 1;
    rid.usUsage = 2;
    rid.dwFlags = RIDEV_INPUTSINK;
    rid.hwndTarget = h;
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof(rid)), "H14D-13 RegisterRawInputDevices failed (%lu)", GetLastError());

    SetCursorPos(10, 10);
    drain_raw(h);

    /* 1. ABSOLUTE | VIRTUALDESK -> usFlags must include MOUSE_MOVE_ABSOLUTE | MOUSE_VIRTUAL_DESKTOP (0x03) */
    g_raw_got = 0; g_raw_flags = 0xFFFF; g_raw_dx = 0; g_raw_dy = 0;
    INPUT inp;
    memset(&inp, 0, sizeof(inp));
    inp.type = INPUT_MOUSE;
    inp.mi.dx = 32768;
    inp.mi.dy = 32768;
    inp.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
    CHECK(SendInput(1, &inp, sizeof(inp)) == 1, "H14D-13 SendInput(ABS|VDESK) failed");
    drain_raw(h);
    CHECK(g_raw_got >= 1, "H14D-13 did not receive WM_INPUT for ABS|VDESK");
    CHECK((g_raw_flags & (MOUSE_MOVE_ABSOLUTE | MOUSE_VIRTUAL_DESKTOP)) == (MOUSE_MOVE_ABSOLUTE | MOUSE_VIRTUAL_DESKTOP),
          "H14D-13 ABS|VDESK usFlags=0x%x expected 0x%x", g_raw_flags, MOUSE_MOVE_ABSOLUTE | MOUSE_VIRTUAL_DESKTOP);
    CHECK(g_raw_dx == 32768 && g_raw_dy == 32768, "H14D-13 ABS|VDESK coords=(%ld,%ld)", g_raw_dx, g_raw_dy);

    /* 2. ABSOLUTE without VIRTUALDESK -> usFlags must be MOUSE_MOVE_ABSOLUTE only (0x01) */
    g_raw_got = 0; g_raw_flags = 0xFFFF; g_raw_dx = 0; g_raw_dy = 0;
    memset(&inp, 0, sizeof(inp));
    inp.type = INPUT_MOUSE;
    inp.mi.dx = 16384;
    inp.mi.dy = 16384;
    inp.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE;
    CHECK(SendInput(1, &inp, sizeof(inp)) == 1, "H14D-13 SendInput(ABS) failed");
    drain_raw(h);
    CHECK(g_raw_got >= 1, "H14D-13 did not receive WM_INPUT for ABS");
    CHECK(g_raw_flags == MOUSE_MOVE_ABSOLUTE, "H14D-13 ABS usFlags=0x%x expected 0x%x", g_raw_flags, MOUSE_MOVE_ABSOLUTE);

    /* 3. Relative move with stray VIRTUALDESK (no ABSOLUTE) -> usFlags must stay relative (0x00) */
    g_raw_got = 0; g_raw_flags = 0xFFFF; g_raw_dx = 0; g_raw_dy = 0;
    memset(&inp, 0, sizeof(inp));
    inp.type = INPUT_MOUSE;
    inp.mi.dx = 5;
    inp.mi.dy = 7;
    inp.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_VIRTUALDESK;
    CHECK(SendInput(1, &inp, sizeof(inp)) == 1, "H14D-13 SendInput(REL|VDESK) failed");
    drain_raw(h);
    CHECK(g_raw_got >= 1, "H14D-13 did not receive WM_INPUT for REL|VDESK");
    CHECK(g_raw_flags == 0 && g_raw_dx == 5 && g_raw_dy == 7,
          "H14D-13 REL|VDESK usFlags=0x%x dx=%ld dy=%ld", g_raw_flags, g_raw_dx, g_raw_dy);

    rid.dwFlags = RIDEV_REMOVE;
    rid.hwndTarget = NULL;
    RegisterRawInputDevices(&rid, 1, sizeof(rid));
    DestroyWindow(h);
}

/* ---------------- H14D-12: SetCursor slot reuse when c == prev ---------------- */
static HCURSOR make_cursor_1x1(DWORD color)
{
    BITMAPV5HEADER bi;
    memset(&bi, 0, sizeof(bi));
    bi.bV5Size = sizeof(bi);
    bi.bV5Width = 1;
    bi.bV5Height = -1;
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask = 0x00FF0000;
    bi.bV5GreenMask = 0x0000FF00;
    bi.bV5BlueMask = 0x000000FF;
    bi.bV5AlphaMask = 0xFF000000;
    void *bits = NULL;
    HDC dc = GetDC(NULL);
    HBITMAP bmp = CreateDIBSection(dc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0);
    ReleaseDC(NULL, dc);
    if (!bmp) return NULL;
    *(DWORD *)bits = color;
    HBITMAP mask = CreateBitmap(1, 1, 1, 1, NULL);
    ICONINFO ii;
    ii.fIcon = FALSE;
    ii.xHotspot = 0;
    ii.yHotspot = 0;
    ii.hbmMask = mask;
    ii.hbmColor = bmp;
    HCURSOR c = (HCURSOR)CreateIconIndirect(&ii);
    DeleteObject(bmp);
    DeleteObject(mask);
    return c;
}

static void test_setcursor_slot_reuse(void)
{
    HCURSOR arrow = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    HCURSOR orig = GetCursor();
    SetCursor(arrow);

    HCURSOR c1 = make_cursor_1x1(0xFF112233);
    CHECK(c1 != NULL, "H14D-12 CreateIconIndirect c1 failed");
    if (!c1) return;

    CHECK(SetCursor(c1) == arrow && GetCursor() == c1, "H14D-12 SetCursor(c1) failed");

    /* Win11: DestroyCursor of active cursor destroys it and returns FALSE without error */
    SetLastError(0xdeadbeef);
    CHECK(!DestroyCursor(c1) && GetLastError() == 0xdeadbeef, "H14D-12 DestroyCursor(active) unexpected");
    ICONINFO ii;
    SetLastError(0);
    CHECK(!GetIconInfo((HICON)c1, &ii) && GetLastError() == ERROR_INVALID_CURSOR_HANDLE,
          "H14D-12 destroyed c1 still alive");

    /* Win11 preserved (wave_1042): SetCursor(dead_current) returns NULL without clobbering LastError */
    SetLastError(0xdeadbeef);
    CHECK(SetCursor(c1) == NULL && GetLastError() == 0xdeadbeef && GetCursor() == c1,
          "H14D-12 SetCursor(dead current) changed error=%lu", GetLastError());

    /* Reuse c1's handle slot with a brand-new live cursor c2 */
    HCURSOR c2 = make_cursor_1x1(0xFF445566);
    CHECK(c2 != NULL, "H14D-12 CreateIconIndirect c2 failed");
    if (c2) {
        CHECK(c2 == c1, "H14D-12 expected slot reuse c2(%p)==c1(%p)", (void *)c2, (void *)c1);
        /* First SetCursor(c2): previous cursor was dead c1 -> returns NULL, must record c2's live generation */
        CHECK(SetCursor(c2) == NULL && GetCursor() == c2, "H14D-12 first SetCursor(c2) failed");
        /* Second SetCursor(c2): previous cursor is LIVE c2 -> MUST return c2, not NULL! */
        HCURSOR prev2 = SetCursor(c2);
        CHECK(prev2 == c2, "H14D-12 second SetCursor(c2) returned %p expected %p (stale gen!)",
              (void *)prev2, (void *)c2);
        /* Switching back to arrow must also return live c2 */
        HCURSOR prev3 = SetCursor(arrow);
        CHECK(prev3 == c2 && GetCursor() == arrow, "H14D-12 SetCursor(arrow) returned %p expected %p",
              (void *)prev3, (void *)c2);
        CHECK(DestroyCursor(c2), "H14D-12 DestroyCursor(c2) failed");
    }

    /* Invalid non-current handle must still fail with ERROR_INVALID_CURSOR_HANDLE */
    SetLastError(0);
    CHECK(SetCursor((HCURSOR)(uintptr_t)0xbadbad) == NULL && GetLastError() == ERROR_INVALID_CURSOR_HANDLE &&
          GetCursor() == arrow, "H14D-12 SetCursor(bogus) failed check");

    SetCursor(orig ? orig : arrow);
}

/* ---------------- H14D-2: ll_wait_answering longjmp unwind ---------------- */
#define WM_DO_LONGJMP (WM_APP + 17)

static jmp_buf g_ll_jmp;
static volatile LONG g_ll_armed;
static volatile LONG g_ll_calls;
static HANDLE g_ev_hook_ready, g_ev_release_owner;
static HWND g_sender_hwnd;
static HHOOK g_ll_hook;
static volatile int g_unhook_first;

static LRESULT CALLBACK ll_kbd_proc(int code, WPARAM wp, LPARAM lp)
{
    InterlockedIncrement(&g_ll_calls);
    return CallNextHookEx(NULL, code, wp, lp);
}

static LRESULT CALLBACK sender_wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DO_LONGJMP && InterlockedExchange(&g_ll_armed, 0)) {
        ReplyMessage(0);
        longjmp(g_ll_jmp, 1);
    }
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI ll_owner_thread(void *arg)
{
    (void)arg;
    MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
    for (int i = 0; i < 16; i++) {
        g_ll_hook = SetWindowsHookExW(WH_KEYBOARD_LL, ll_kbd_proc, NULL, 0);
        SetEvent(g_ev_hook_ready);
        /* Stay parked without pumping sent queue so Thread A stays inside ll_wait_answering
         * while trigger_jmp_thread sends WM_DO_LONGJMP to unwind Thread A. */
        WaitForSingleObject(g_ev_release_owner, 2000);
        if (g_unhook_first && g_ll_hook) {
            UnhookWindowsHookEx(g_ll_hook);
            g_ll_hook = NULL;
        }
        /* Pump sent queue so any abandoned ll_sent runs late and is freed cleanly */
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (g_ll_hook) {
            UnhookWindowsHookEx(g_ll_hook);
            g_ll_hook = NULL;
        }
    }
    return 0;
}

static DWORD WINAPI trigger_jmp_thread(void *arg)
{
    (void)arg;
    /* Brief yield so Thread A enters ll_wait_answering before WM_DO_LONGJMP arrives */
    Sleep(5);
    SendMessageTimeoutW(g_sender_hwnd, WM_DO_LONGJMP, 0, 0, SMTO_NORMAL, 500, NULL);
    return 0;
}

static HMODULE g_dead_hook_mod;
static DWORD WINAPI dead_mod_hook_thread(void *arg)
{
    (void)arg;
    /* Install a global WH_FOREGROUNDIDLE hook referencing g_dead_hook_mod, then exit without
     * unhooking so hooks_thread_exit marks it dead without reaping (FreeLibrary deferred to hooks_reap). */
    HHOOK hh = SetWindowsHookExW(WH_FOREGROUNDIDLE, ll_kbd_proc, g_dead_hook_mod, 0);
    return hh ? 0 : 1;
}

static void test_ll_hook_unwind(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = sender_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H14D2_SenderWnd";
    RegisterClassW(&wc);
    g_sender_hwnd = CreateWindowExW(0, wc.lpszClassName, L"snd", WS_OVERLAPPEDWINDOW,
                                    0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(g_sender_hwnd != NULL, "H14D-2 CreateWindow failed");
    if (!g_sender_hwnd) return;

    g_ev_hook_ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_ev_release_owner = CreateEventW(NULL, FALSE, FALSE, NULL);

    HANDLE th = CreateThread(NULL, 0, ll_owner_thread, NULL, 0, NULL);
    CHECK(th != NULL, "H14D-2 CreateThread failed");
    int unwound = 0;
    int reaped_on_unwind = 0;
    for (int i = 0; i < 16; i++) {
        g_unhook_first = (i & 1);
        CHECK(WaitForSingleObject(g_ev_hook_ready, 2000) == WAIT_OBJECT_0, "H14D-2 hook ready timeout iter %d", i);
        CHECK(g_ll_hook != NULL, "H14D-2 SetWindowsHookExW failed iter %d", i);

        /* On iteration 0, pin a dynamically loaded DLL via a dead global hook so the longjmp unwind's
         * non-at_end on_reap (outside tt_nosuspend) must reap it and FreeLibrary(mod) cleanly. */
        BOOL check_mod_reap = FALSE;
        if (i == 0 && GetModuleHandleW(L"glu32.dll") == NULL) {
            g_dead_hook_mod = LoadLibraryW(L"glu32.dll");
            if (g_dead_hook_mod) {
                HANDLE dt = CreateThread(NULL, 0, dead_mod_hook_thread, NULL, 0, NULL);
                if (dt) {
                    DWORD rc = 1;
                    WaitForSingleObject(dt, 2000);
                    GetExitCodeThread(dt, &rc);
                    CloseHandle(dt);
                    FreeLibrary(g_dead_hook_mod);
                    if (rc == 0 && GetModuleHandleW(L"glu32.dll") == g_dead_hook_mod)
                        check_mod_reap = TRUE;
                }
            }
        }

        InterlockedExchange(&g_ll_armed, 1);
        HANDLE trig = CreateThread(NULL, 0, trigger_jmp_thread, NULL, 0, NULL);
        if (setjmp(g_ll_jmp) == 0) {
            INPUT ki;
            memset(&ki, 0, sizeof(ki));
            ki.type = INPUT_KEYBOARD;
            ki.ki.wVk = VK_F20;
            ki.ki.dwFlags = 0;
            SendInput(1, &ki, sizeof(ki));
            /* If we didn't unwind, disarm cleanly */
            InterlockedExchange(&g_ll_armed, 0);
        } else {
            unwound++;
            if (check_mod_reap && GetModuleHandleW(L"glu32.dll") == NULL)
                reaped_on_unwind = 1;
        }
        if (check_mod_reap)
            CHECK(reaped_on_unwind == 1, "H14D-2 longjmp unwind did not reap dead module-backed hook outside tt_nosuspend");
        SetEvent(g_ev_release_owner);
        if (trig) { WaitForSingleObject(trig, 2000); CloseHandle(trig); }
        /* Drain any late WM_DO_LONGJMP safely (g_ll_armed is 0) */
        MSG msg;
        while (PeekMessageW(&msg, g_sender_hwnd, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "H14D-2 owner thread join timeout");
    CloseHandle(th);
    CHECK(unwound >= 1, "H14D-2 expected at least one longjmp unwind out of ll_wait_answering, got %d", unwound);

    /* Verify hook subsystem & SendInput still work cleanly after unwinds */
    LONG before = g_ll_calls;
    HHOOK h2 = SetWindowsHookExW(WH_KEYBOARD_LL, ll_kbd_proc, NULL, 0);
    CHECK(h2 != NULL, "H14D-2 post-unwind SetWindowsHookExW failed");
    if (h2) {
        INPUT ki;
        memset(&ki, 0, sizeof(ki));
        ki.type = INPUT_KEYBOARD;
        ki.ki.wVk = VK_F20;
        ki.ki.dwFlags = KEYEVENTF_KEYUP;
        SendInput(1, &ki, sizeof(ki));
        CHECK(g_ll_calls > before, "H14D-2 post-unwind LL hook did not fire");
        CHECK(UnhookWindowsHookEx(h2), "H14D-2 post-unwind UnhookWindowsHookEx failed");
    }

    CloseHandle(g_ev_hook_ready);
    CloseHandle(g_ev_release_owner);
    DestroyWindow(g_sender_hwnd);
}

/* ---------------- H14D-7: GetGestureConfig bounded parent walk ---------------- */
static volatile LONG g_gest_stop;
static HWND g_gest_a, g_gest_b, g_gest_root;
static HANDLE g_gest_ready;

static DWORD WINAPI gest_reparent_thread(void *arg)
{
    (void)arg;
    HINSTANCE hi = GetModuleHandleW(NULL);
    g_gest_root = CreateWindowExW(0, L"H14D7_GestWnd", L"gr", WS_OVERLAPPEDWINDOW, 0, 0, 80, 80, NULL, NULL, hi, NULL);
    g_gest_a = CreateWindowExW(0, L"H14D7_GestWnd", L"ga", WS_CHILD, 0, 0, 20, 20, g_gest_root, NULL, hi, NULL);
    g_gest_b = CreateWindowExW(0, L"H14D7_GestWnd", L"gb", WS_CHILD, 0, 0, 20, 20, g_gest_root, NULL, hi, NULL);
    SetEvent(g_gest_ready);
    for (int i = 0; i < 200 && !InterlockedCompareExchange(&g_gest_stop, 0, 0); i++) {
        SetParent(g_gest_b, (i & 1) ? g_gest_a : g_gest_root);
        SetParent(g_gest_a, (i & 1) ? g_gest_root : g_gest_b);
    }
    while (!InterlockedCompareExchange(&g_gest_stop, 0, 0)) Sleep(1);
    DestroyWindow(g_gest_b);
    DestroyWindow(g_gest_a);
    DestroyWindow(g_gest_root);
    return 0;
}

static void test_gesture_config_parent_walk(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    pfn_SetGestureConfig pSet = (pfn_SetGestureConfig)GetProcAddress(u32, "SetGestureConfig");
    pfn_GetGestureConfig pGet = (pfn_GetGestureConfig)GetProcAddress(u32, "GetGestureConfig");
    CHECK(pSet && pGet, "H14D-7 SetGestureConfig/GetGestureConfig missing");
    if (!pSet || !pGet) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H14D7_GestWnd";
    RegisterClassW(&wc);

    enum { CHAIN_N = 108 };
    HWND chain[CHAIN_N];
    chain[0] = CreateWindowExW(0, wc.lpszClassName, L"g0", WS_OVERLAPPEDWINDOW,
                               0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(chain[0] != NULL, "H14D-7 root CreateWindow failed");
    for (int i = 1; i < CHAIN_N; i++) {
        chain[i] = CreateWindowExW(0, wc.lpszClassName, L"gc", WS_CHILD,
                                   0, 0, 50, 50, chain[i - 1], NULL, wc.hInstance, NULL);
    }
    CHECK(chain[CHAIN_N - 1] != NULL, "H14D-7 deep child CreateWindow failed");

    /* Put config ONLY on root chain[0] (107 hops above chain[107]) */
    TT_GESTURECONFIG cfg = { 3 /* GID_ZOOM */, 1, 0 };
    CHECK(pSet(chain[0], 0, 1, &cfg, sizeof(cfg)), "H14D-7 SetGestureConfig(root) failed");

    /* From chain[50] (depth 50 < 100): GCF_INCLUDE_ANCESTORS finds root's config */
    TT_GESTURECONFIG q = { 3, 0, 0 };
    UINT cnt = 1;
    CHECK(pGet(chain[50], 0, GCF_INCLUDE_ANCESTORS, &cnt, &q, sizeof(q)) && q.dwWant == 1,
          "H14D-7 depth 50 ancestor lookup failed (want=%lu)", q.dwWant);

    /* Without GCF_INCLUDE_ANCESTORS: must NOT inherit */
    q.dwWant = 0; q.dwBlock = 0; cnt = 1;
    CHECK(pGet(chain[50], 0, 0, &cnt, &q, sizeof(q)) && q.dwWant == 0,
          "H14D-7 non-ancestor lookup unexpectedly inherited (want=%lu)", q.dwWant);

    /* From chain[107] (depth 107 >= 100): bounded parent walk stops at depth 100, so root at depth 107 is not reached */
    q.dwWant = 0; q.dwBlock = 0; cnt = 1;
    CHECK(pGet(chain[CHAIN_N - 1], 0, GCF_INCLUDE_ANCESTORS, &cnt, &q, sizeof(q)) && q.dwWant == 0,
          "H14D-7 unbounded walk reached depth %d (want=%lu, expected 0)", CHAIN_N - 1, q.dwWant);

    /* Concurrent SetParent + GetGestureConfig stress (worker owns its windows so SetParent never blocks on main) */
    g_gest_ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    InterlockedExchange(&g_gest_stop, 0);
    HANDLE th = CreateThread(NULL, 0, gest_reparent_thread, NULL, 0, NULL);
    CHECK(th && WaitForSingleObject(g_gest_ready, 2000) == WAIT_OBJECT_0, "H14D-7 reparent thread start timeout");
    for (int i = 0; i < 200; i++) {
        TT_GESTURECONFIG sq = { 4 /* GID_PAN */, 0, 0 };
        UINT sc = 1;
        pGet(g_gest_b, 0, GCF_INCLUDE_ANCESTORS, &sc, &sq, sizeof(sq));
    }
    InterlockedExchange(&g_gest_stop, 1);
    if (th) { CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "H14D-7 reparent thread timeout"); CloseHandle(th); }
    CloseHandle(g_gest_ready);
    DestroyWindow(chain[0]);
}

/* ---------------- H14D-1: update_pointer_mode / SetCursorPos serialization & WM_NCHITTEST ---------------- */
static HWND g_pm_hwnd;
static volatile LONG g_pm_stop;
static volatile LONG g_pm_nchittest_reenter;

static LRESULT CALLBACK pm_wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NCHITTEST && InterlockedCompareExchange(&g_pm_nchittest_reenter, 0, 0)) {
        /* If update_pointer_mode held pointer_mode_apply_lock across WM_NCHITTEST, this would self-deadlock */
        ClipCursor(NULL);
    }
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI pm_racer_thread(void *arg)
{
    (void)arg;
    RECT rc = { 20, 20, 120, 120 };
    for (int i = 0; i < 150 && !InterlockedCompareExchange(&g_pm_stop, 0, 0); i++) {
        if (i & 1) {
            ClipCursor(&rc);
            SetCursorPos(60 + (i & 7), 60 + (i & 7));
        } else {
            ClipCursor(NULL);
            SetCursorPos(70 + (i & 7), 70 + (i & 7));
        }
    }
    return 0;
}

static void test_pointer_mode_concurrency(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = pm_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H14D1_PmWnd";
    RegisterClassW(&wc);

    g_pm_hwnd = CreateWindowExW(0, wc.lpszClassName, L"pm", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                10, 10, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(g_pm_hwnd != NULL, "H14D-1 CreateWindow failed");
    if (!g_pm_hwnd) return;
    SetActiveWindow(g_pm_hwnd);
    InterlockedExchange(&g_pm_nchittest_reenter, 1);

    InterlockedExchange(&g_pm_stop, 0);
    HANDLE th = CreateThread(NULL, 0, pm_racer_thread, NULL, 0, NULL);
    RECT pin = { 50, 50, 51, 51 };
    for (int i = 0; i < 150; i++) {
        ShowCursor(FALSE);
        ClipCursor(&pin);
        SetCursorPos(50, 50);
        ClipCursor(NULL);
        ShowCursor(TRUE);
        if ((i & 7) == 0) {
            SetActiveWindow(NULL);
            SetCursorPos(55, 55);
            SetActiveWindow(g_pm_hwnd);
        }
    }
    InterlockedExchange(&g_pm_stop, 1);
    if (th) { CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "H14D-1 racer thread timeout"); CloseHandle(th); }

    InterlockedExchange(&g_pm_nchittest_reenter, 0);
    CHECK(ClipCursor(NULL), "H14D-1 final ClipCursor(NULL) failed");
    while (ShowCursor(TRUE) < 0) {}
    RECT full;
    CHECK(GetClipCursor(&full) && full.right > full.left && full.bottom > full.top,
          "H14D-1 final GetClipCursor invalid (%ld,%ld,%ld,%ld)", full.left, full.top, full.right, full.bottom);
    DestroyWindow(g_pm_hwnd);
}

int main(void)
{
    test_rawinput_virtualdesk();
    test_setcursor_slot_reuse();
    test_ll_hook_unwind();
    test_gesture_config_parent_walk();
    test_pointer_mode_concurrency();
    printf("%d checks, %d failures\n%s\n", g_checks, g_fails,
           g_fails ? "TEST_H14D_U32IN_1440 FAIL" : "TEST_H14D_U32IN_1440 OK");
    return g_fails ? 1 : 0;
}
