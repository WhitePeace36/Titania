/*
 * Regression tests for Wave CE (Phase 1 Closure Gate Regression Fix: ddraw1,2,4,7):
 *   1. Cross-thread SetForegroundWindow(other) leaves GetForegroundWindow() == NULL
 *      until the target thread pumps: SetActiveWindow(win) + SetCooperativeLevel(EXCLUSIVE)
 *      must NOT treat NULL foreground as owning foreground (must not add WS_EX_TOPMOST).
 *   2. During cross-thread SetForegroundWindow(other) focus loss on an exclusive window,
 *      TestCooperativeLevel() must return DD_OK on WM_ACTIVATE(WA_INACTIVE) and
 *      DDERR_NOEXCLUSIVEMODE on WM_KILLFOCUS / minimize WM_WINDOWPOSCHANGING /
 *      WM_WINDOWPOSCHANGED / WM_MOVE / WM_SIZE / WM_ACTIVATEAPP(FALSE).
 *   3. Immediately after cross-thread SetForegroundWindow(other) (while GetForegroundWindow()
 *      is deterministically NULL because the target thread is blocked before pumping),
 *      IDirectDraw7::TestCooperativeLevel() returns DDERR_NOEXCLUSIVEMODE and
 *      IDirectDrawSurface/7::Restore() on video-memory/primary surfaces returns DDERR_WRONGMODE,
 *      while system-memory surfaces remain DD_OK; reclaiming foreground restores DD_OK.
 *   4. SetForegroundWindow(GetDesktopWindow()) (NULL foreground) likewise reports
 *      DDERR_NOEXCLUSIVEMODE / DDERR_WRONGMODE and does not promote a non-foreground
 *      exclusive window to WS_EX_TOPMOST.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ddraw.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef struct {
    HWND hwnd;
    HANDLE ready_ev;
    HANDLE release_ev;
    HANDLE quit_ev;
} FgThreadCtx;

static DWORD WINAPI blocked_fg_thread(void *arg)
{
    FgThreadCtx *ctx = (FgThreadCtx *)arg;
    /* Create without WS_VISIBLE so ctx->hwnd never grabs foreground before main creates win
     * (no stale fg_deact_pending on this queue); SetForegroundWindow(ctx->hwnd) from main
     * then deterministically queues async activation and leaves GetForegroundWindow()==NULL. */
    ctx->hwnd = CreateWindowA("static", "wave_ce_fg", WS_POPUP,
                              0, 0, 16, 16, NULL, NULL, GetModuleHandleA(NULL), NULL);
    SetEvent(ctx->ready_ev);
    /* Hold before pumping so cross-thread SetForegroundWindow(ctx->hwnd) deterministically
     * leaves GetForegroundWindow() == NULL until release_ev is signaled. */
    WaitForSingleObject(ctx->release_ev, 10000);
    MSG msg;
    while (WaitForSingleObject(ctx->quit_ev, 0) != WAIT_OBJECT_0) {
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        }
        Sleep(5);
    }
    if (ctx->hwnd) DestroyWindow(ctx->hwnd);
    return 0;
}

typedef struct {
    IDirectDraw7 *dd;
    int recording;
    int saw_wa_inactive;
    int saw_killfocus;
    int saw_min_wpc;
    int saw_min_wpcd;
    int saw_min_move;
    int saw_min_size;
    int saw_actapp_false;
    HRESULT hr_wa_inactive;
    HRESULT hr_killfocus;
    HRESULT hr_min_wpc;
    HRESULT hr_min_wpcd;
    HRESULT hr_min_move;
    HRESULT hr_min_size;
    HRESULT hr_actapp_false;
} FocusLossLog;

static FocusLossLog g_log;

static LRESULT CALLBACK focus_loss_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (g_log.recording && g_log.dd) {
        HRESULT hr = IDirectDraw7_TestCooperativeLevel(g_log.dd);
        if (msg == WM_ACTIVATE && LOWORD(wp) == WA_INACTIVE && !g_log.saw_wa_inactive) {
            g_log.saw_wa_inactive = 1;
            g_log.hr_wa_inactive = hr;
        } else if (msg == WM_KILLFOCUS && !g_log.saw_killfocus) {
            g_log.saw_killfocus = 1;
            g_log.hr_killfocus = hr;
        } else if (g_log.saw_killfocus) {
            if (msg == WM_WINDOWPOSCHANGING && !g_log.saw_min_wpc) {
                g_log.saw_min_wpc = 1;
                g_log.hr_min_wpc = hr;
            } else if (msg == WM_WINDOWPOSCHANGED && !g_log.saw_min_wpcd) {
                g_log.saw_min_wpcd = 1;
                g_log.hr_min_wpcd = hr;
            } else if (msg == WM_MOVE && !g_log.saw_min_move) {
                g_log.saw_min_move = 1;
                g_log.hr_min_move = hr;
            } else if (msg == WM_SIZE && wp == SIZE_MINIMIZED && !g_log.saw_min_size) {
                g_log.saw_min_size = 1;
                g_log.hr_min_size = hr;
            } else if (msg == WM_ACTIVATEAPP && wp == FALSE && !g_log.saw_actapp_false) {
                g_log.saw_actapp_false = 1;
                g_log.hr_actapp_false = hr;
            }
        }
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void start_fg_thread(FgThreadCtx *ctx, HANDLE *out_thr)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx->release_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx->quit_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    *out_thr = CreateThread(NULL, 0, blocked_fg_thread, ctx, 0, NULL);
    CHECK(*out_thr != NULL, "CreateThread blocked_fg_thread");
    CHECK(WaitForSingleObject(ctx->ready_ev, 5000) == WAIT_OBJECT_0, "fg thread ready");
    CHECK(ctx->hwnd != NULL, "fg thread window created");
}

static void stop_fg_thread(FgThreadCtx *ctx, HANDLE thr)
{
    SetEvent(ctx->release_ev);
    SetEvent(ctx->quit_ev);
    if (thr) {
        WaitForSingleObject(thr, 5000);
        CloseHandle(thr);
    }
    CloseHandle(ctx->ready_ev);
    CloseHandle(ctx->release_ev);
    CloseHandle(ctx->quit_ev);
}

/* Test 1: SetForegroundWindow(other_thread) + SetActiveWindow(win) + SetCooperativeLevel(EXCL)
 * must NOT promote win to WS_EX_TOPMOST while GetForegroundWindow() is NULL/pending. */
static void test_non_fg_no_topmost(void)
{
    FgThreadCtx fg;
    HANDLE thr = NULL;
    start_fg_thread(&fg, &thr);

    HWND win = CreateWindowA("static", "wave_ce_style", WS_OVERLAPPEDWINDOW,
                             0, 0, 120, 120, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(win != NULL, "CreateWindow win");
    LONG base_ex = GetWindowLongA(win, GWL_EXSTYLE);
    CHECK((base_ex & WS_EX_TOPMOST) == 0, "initial exstyle %#lx has no topmost", (unsigned long)base_ex);

    IDirectDraw7 *dd7 = NULL;
    HRESULT hr = DirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd7 != NULL, "DirectDrawCreateEx hr=%#lx", (unsigned long)hr);

    ShowWindow(win, SW_SHOW);
    CHECK(SetForegroundWindow(fg.hwnd) != 0, "SetForegroundWindow(fg.hwnd)");
    CHECK(GetForegroundWindow() == NULL, "blocked target thread leaves GetForegroundWindow()==NULL (got %p)",
          (void *)GetForegroundWindow());

    SetActiveWindow(win);
    CHECK(GetActiveWindow() == win, "SetActiveWindow(win) sets local active window");

    hr = IDirectDraw7_SetCooperativeLevel(dd7, win, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
    CHECK(hr == DD_OK, "SetCooperativeLevel(EXCL) hr=%#lx", (unsigned long)hr);

    LONG ex = GetWindowLongA(win, GWL_EXSTYLE);
    CHECK(ex == base_ex, "non-foreground EXCL must not add WS_EX_TOPMOST (got %#lx want %#lx)",
          (unsigned long)ex, (unsigned long)base_ex);

    /* Positive control: when win IS foreground, SetCooperativeLevel(EXCL) DOES add WS_EX_TOPMOST. */
    hr = IDirectDraw7_SetCooperativeLevel(dd7, win, DDSCL_NORMAL);
    CHECK(hr == DD_OK, "SetCooperativeLevel(NORMAL) hr=%#lx", (unsigned long)hr);
    CHECK(SetForegroundWindow(win) != 0, "SetForegroundWindow(win)");
    CHECK(GetForegroundWindow() == win, "GetForegroundWindow()==win");
    hr = IDirectDraw7_SetCooperativeLevel(dd7, win, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
    CHECK(hr == DD_OK, "SetCooperativeLevel(EXCL fg) hr=%#lx", (unsigned long)hr);
    ex = GetWindowLongA(win, GWL_EXSTYLE);
    CHECK(ex == (base_ex | WS_EX_TOPMOST), "foreground EXCL adds WS_EX_TOPMOST (got %#lx want %#lx)",
          (unsigned long)ex, (unsigned long)(base_ex | WS_EX_TOPMOST));

    hr = IDirectDraw7_SetCooperativeLevel(dd7, win, DDSCL_NORMAL);
    CHECK(hr == DD_OK, "SetCooperativeLevel(NORMAL restore) hr=%#lx", (unsigned long)hr);
    ex = GetWindowLongA(win, GWL_EXSTYLE);
    CHECK(ex == base_ex, "NORMAL clears WS_EX_TOPMOST (got %#lx want %#lx)",
          (unsigned long)ex, (unsigned long)base_ex);

    IDirectDraw7_Release(dd7);
    DestroyWindow(win);
    stop_fg_thread(&fg, thr);
}

/* Test 2: Focus-loss messages + immediate TestCooperativeLevel/Restore under NULL foreground (DD7). */
static void test_dd7_focus_loss_and_restore(void)
{
    FgThreadCtx fg;
    HANDLE thr = NULL;
    start_fg_thread(&fg, &thr);

    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = focus_loss_wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WaveCEDdraw7FocusLossCls";
    RegisterClassA(&wc);

    HWND win = CreateWindowA(wc.lpszClassName, "wave_ce_dd7", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(win != NULL, "CreateWindow dd7");

    IDirectDraw7 *dd7 = NULL;
    HRESULT hr = DirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd7 != NULL, "DirectDrawCreateEx hr=%#lx", (unsigned long)hr);
    hr = IDirectDraw7_SetCooperativeLevel(dd7, win, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
    CHECK(hr == DD_OK, "dd7 SetCooperativeLevel hr=%#lx", (unsigned long)hr);
    hr = IDirectDraw7_SetDisplayMode(dd7, 640, 480, 32, 0, 0);
    CHECK(hr == DD_OK, "dd7 SetDisplayMode hr=%#lx", (unsigned long)hr);

    DDSURFACEDESC2 ddsd;
    IDirectDrawSurface7 *primary = NULL, *sysmem = NULL;
    memset(&ddsd, 0, sizeof(ddsd));
    ddsd.dwSize = sizeof(ddsd);
    ddsd.dwFlags = DDSD_CAPS | DDSD_BACKBUFFERCOUNT;
    ddsd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_COMPLEX | DDSCAPS_FLIP;
    ddsd.dwBackBufferCount = 1;
    hr = IDirectDraw7_CreateSurface(dd7, &ddsd, &primary, NULL);
    CHECK(hr == DD_OK && primary != NULL, "dd7 CreateSurface primary hr=%#lx", (unsigned long)hr);

    memset(&ddsd, 0, sizeof(ddsd));
    ddsd.dwSize = sizeof(ddsd);
    ddsd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
    ddsd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    ddsd.dwWidth = 64;
    ddsd.dwHeight = 64;
    hr = IDirectDraw7_CreateSurface(dd7, &ddsd, &sysmem, NULL);
    CHECK(hr == DD_OK && sysmem != NULL, "dd7 CreateSurface sysmem hr=%#lx", (unsigned long)hr);

    CHECK(IDirectDraw7_TestCooperativeLevel(dd7) == DD_OK, "dd7 TestCooperativeLevel before loss == DD_OK");
    CHECK(IDirectDrawSurface7_IsLost(primary) == DD_OK, "dd7 primary IsLost before loss == DD_OK");

    memset(&g_log, 0, sizeof(g_log));
    g_log.dd = dd7;
    g_log.recording = 1;
    CHECK(SetForegroundWindow(fg.hwnd) != 0, "dd7 SetForegroundWindow(fg.hwnd)");
    g_log.recording = 0;

    CHECK(g_log.saw_wa_inactive && g_log.hr_wa_inactive == DD_OK,
          "WM_ACTIVATE(WA_INACTIVE) saw=%d hr=%#lx want DD_OK", g_log.saw_wa_inactive, (unsigned long)g_log.hr_wa_inactive);
    CHECK(g_log.saw_killfocus && g_log.hr_killfocus == DDERR_NOEXCLUSIVEMODE,
          "WM_KILLFOCUS saw=%d hr=%#lx want DDERR_NOEXCLUSIVEMODE", g_log.saw_killfocus, (unsigned long)g_log.hr_killfocus);
    CHECK(g_log.saw_min_wpc && g_log.hr_min_wpc == DDERR_NOEXCLUSIVEMODE,
          "WM_WINDOWPOSCHANGING saw=%d hr=%#lx want DDERR_NOEXCLUSIVEMODE", g_log.saw_min_wpc, (unsigned long)g_log.hr_min_wpc);
    CHECK(g_log.saw_min_wpcd && g_log.hr_min_wpcd == DDERR_NOEXCLUSIVEMODE,
          "WM_WINDOWPOSCHANGED saw=%d hr=%#lx want DDERR_NOEXCLUSIVEMODE", g_log.saw_min_wpcd, (unsigned long)g_log.hr_min_wpcd);
    CHECK(g_log.saw_min_move && g_log.hr_min_move == DDERR_NOEXCLUSIVEMODE,
          "WM_MOVE saw=%d hr=%#lx want DDERR_NOEXCLUSIVEMODE", g_log.saw_min_move, (unsigned long)g_log.hr_min_move);
    CHECK(g_log.saw_min_size && g_log.hr_min_size == DDERR_NOEXCLUSIVEMODE,
          "WM_SIZE(SIZE_MINIMIZED) saw=%d hr=%#lx want DDERR_NOEXCLUSIVEMODE", g_log.saw_min_size, (unsigned long)g_log.hr_min_size);
    CHECK(g_log.saw_actapp_false && g_log.hr_actapp_false == DDERR_NOEXCLUSIVEMODE,
          "WM_ACTIVATEAPP(0) saw=%d hr=%#lx want DDERR_NOEXCLUSIVEMODE", g_log.saw_actapp_false, (unsigned long)g_log.hr_actapp_false);

    /* Immediately after SetForegroundWindow(fg.hwnd) while GetForegroundWindow() == NULL: */
    CHECK(GetForegroundWindow() == NULL, "dd7 GetForegroundWindow()==NULL before fg thread pumps");
    hr = IDirectDraw7_TestCooperativeLevel(dd7);
    CHECK(hr == DDERR_NOEXCLUSIVEMODE, "dd7 TestCooperativeLevel after loss=%#lx want DDERR_NOEXCLUSIVEMODE", (unsigned long)hr);
    CHECK(IDirectDrawSurface7_IsLost(primary) == DDERR_SURFACELOST, "dd7 primary IsLost==DDERR_SURFACELOST");
    hr = IDirectDrawSurface7_Restore(primary);
    CHECK(hr == DDERR_WRONGMODE, "dd7 primary Restore while NULL fg=%#lx want DDERR_WRONGMODE", (unsigned long)hr);
    CHECK(IDirectDrawSurface7_IsLost(sysmem) == DD_OK, "dd7 sysmem IsLost==DD_OK");
    CHECK(IDirectDrawSurface7_Restore(sysmem) == DD_OK, "dd7 sysmem Restore==DD_OK");

    /* Reclaim foreground to win: TestCooperativeLevel returns DD_OK and RestoreAllSurfaces succeeds. */
    CHECK(SetForegroundWindow(win) != 0, "dd7 reclaim SetForegroundWindow(win)");
    CHECK(IDirectDraw7_TestCooperativeLevel(dd7) == DD_OK, "dd7 TestCooperativeLevel after reclaim == DD_OK");
    CHECK(IDirectDraw7_RestoreAllSurfaces(dd7) == DD_OK, "dd7 RestoreAllSurfaces == DD_OK");
    CHECK(IDirectDrawSurface7_IsLost(primary) == DD_OK, "dd7 primary IsLost after RestoreAllSurfaces == DD_OK");

    IDirectDrawSurface7_Release(sysmem);
    IDirectDrawSurface7_Release(primary);
    IDirectDraw7_SetCooperativeLevel(dd7, win, DDSCL_NORMAL);
    IDirectDraw7_Release(dd7);
    DestroyWindow(win);
    UnregisterClassA(wc.lpszClassName, wc.hInstance);
    stop_fg_thread(&fg, thr);
}

/* Test 3: IDirectDraw1 Restore() returns DDERR_WRONGMODE while GetForegroundWindow() == NULL. */
static void test_dd1_restore_while_null_fg(void)
{
    FgThreadCtx fg;
    HANDLE thr = NULL;
    start_fg_thread(&fg, &thr);

    HWND win = CreateWindowA("static", "wave_ce_dd1", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             0, 0, 200, 200, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(win != NULL, "CreateWindow dd1");

    IDirectDraw *dd1 = NULL;
    HRESULT hr = DirectDrawCreate(NULL, &dd1, NULL);
    CHECK(hr == DD_OK && dd1 != NULL, "DirectDrawCreate hr=%#lx", (unsigned long)hr);
    hr = IDirectDraw_SetCooperativeLevel(dd1, win, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
    CHECK(hr == DD_OK, "dd1 SetCooperativeLevel hr=%#lx", (unsigned long)hr);

    DDSURFACEDESC ddsd;
    IDirectDrawSurface *primary = NULL;
    memset(&ddsd, 0, sizeof(ddsd));
    ddsd.dwSize = sizeof(ddsd);
    ddsd.dwFlags = DDSD_CAPS | DDSD_BACKBUFFERCOUNT;
    ddsd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_COMPLEX | DDSCAPS_FLIP;
    ddsd.dwBackBufferCount = 1;
    hr = IDirectDraw_CreateSurface(dd1, &ddsd, &primary, NULL);
    CHECK(hr == DD_OK && primary != NULL, "dd1 CreateSurface primary hr=%#lx", (unsigned long)hr);

    CHECK(SetForegroundWindow(fg.hwnd) != 0, "dd1 SetForegroundWindow(fg.hwnd)");
    CHECK(GetForegroundWindow() == NULL, "dd1 GetForegroundWindow()==NULL before fg thread pumps");
    CHECK(IDirectDrawSurface_IsLost(primary) == DDERR_SURFACELOST, "dd1 primary IsLost==DDERR_SURFACELOST");
    CHECK(IDirectDrawSurface_Flip(primary, NULL, DDFLIP_WAIT) == DDERR_SURFACELOST, "dd1 primary Flip==DDERR_SURFACELOST");
    hr = IDirectDrawSurface_Restore(primary);
    CHECK(hr == DDERR_WRONGMODE, "dd1 primary Restore while NULL fg=%#lx want DDERR_WRONGMODE", (unsigned long)hr);

    CHECK(SetForegroundWindow(win) != 0, "dd1 reclaim SetForegroundWindow(win)");
    CHECK(IDirectDrawSurface_Restore(primary) == DD_OK, "dd1 primary Restore after reclaim == DD_OK");
    CHECK(IDirectDrawSurface_IsLost(primary) == DD_OK, "dd1 primary IsLost after Restore == DD_OK");

    IDirectDrawSurface_Release(primary);
    IDirectDraw_SetCooperativeLevel(dd1, win, DDSCL_NORMAL);
    IDirectDraw_Release(dd1);
    DestroyWindow(win);
    stop_fg_thread(&fg, thr);
}

/* Test 4: SetForegroundWindow(GetDesktopWindow()) -> NULL foreground edge case. */
static void test_desktop_fg_loss(void)
{
    HWND win = CreateWindowA("static", "wave_ce_desk", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             0, 0, 200, 200, NULL, NULL, GetModuleHandleA(NULL), NULL);
    HWND win2 = CreateWindowA("static", "wave_ce_desk2", WS_OVERLAPPEDWINDOW,
                              0, 0, 120, 120, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(win != NULL && win2 != NULL, "CreateWindow desktop fg test");
    LONG win2_ex = GetWindowLongA(win2, GWL_EXSTYLE);

    IDirectDraw7 *dd7 = NULL;
    HRESULT hr = DirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd7 != NULL, "DirectDrawCreateEx desk hr=%#lx", (unsigned long)hr);
    CHECK(SetForegroundWindow(win) != 0, "SetForegroundWindow(win) desk");
    CHECK(IDirectDraw7_SetCooperativeLevel(dd7, win, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK,
          "desk SetCooperativeLevel(win)");

    DDSURFACEDESC2 ddsd;
    IDirectDrawSurface7 *primary = NULL;
    memset(&ddsd, 0, sizeof(ddsd));
    ddsd.dwSize = sizeof(ddsd);
    ddsd.dwFlags = DDSD_CAPS;
    ddsd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;
    CHECK(IDirectDraw7_CreateSurface(dd7, &ddsd, &primary, NULL) == DD_OK && primary != NULL,
          "desk CreateSurface primary");

    CHECK(SetForegroundWindow(GetDesktopWindow()) != 0, "SetForegroundWindow(GetDesktopWindow())");
    CHECK(GetForegroundWindow() == NULL, "GetForegroundWindow()==NULL after desktop fg");
    CHECK(IDirectDraw7_TestCooperativeLevel(dd7) == DDERR_NOEXCLUSIVEMODE,
          "desktop fg TestCooperativeLevel==DDERR_NOEXCLUSIVEMODE");
    CHECK(IDirectDrawSurface7_Restore(primary) == DDERR_WRONGMODE,
          "desktop fg Restore==DDERR_WRONGMODE");

    /* Switching exclusive to non-foreground win2 while GetForegroundWindow()==NULL must not add topmost. */
    CHECK(IDirectDraw7_SetCooperativeLevel(dd7, win2, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK,
          "desk SetCooperativeLevel(win2)");
    CHECK(GetWindowLongA(win2, GWL_EXSTYLE) == win2_ex,
          "win2 exstyle unchanged (%#lx want %#lx)", (unsigned long)GetWindowLongA(win2, GWL_EXSTYLE), (unsigned long)win2_ex);

    IDirectDrawSurface7_Release(primary);
    IDirectDraw7_SetCooperativeLevel(dd7, win2, DDSCL_NORMAL);
    IDirectDraw7_Release(dd7);
    DestroyWindow(win2);
    DestroyWindow(win);
}

/* Test 5: WM_ACTIVATEAPP(1) shows a hidden exclusive window without adding topmost,
 * and clearing DDSCL_NOWINDOWCHANGES on an already-exclusive hidden window adds WS_VISIBLE|WS_EX_TOPMOST. */
static void test_activateapp_show_and_clear_nowinchg(void)
{
    FgThreadCtx fg;
    HANDLE thr = NULL;
    start_fg_thread(&fg, &thr);

    HWND win = CreateWindowA("static", "wave_ce_hid", WS_OVERLAPPEDWINDOW,
                             0, 0, 100, 100, NULL, NULL, GetModuleHandleA(NULL), NULL);
    HWND win2 = CreateWindowA("static", "wave_ce_vis", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              0, 0, 50, 50, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(win != NULL && win2 != NULL, "CreateWindow test5");
    LONG base_st = GetWindowLongA(win, GWL_STYLE);
    LONG base_ex = GetWindowLongA(win, GWL_EXSTYLE);

    IDirectDraw7 *dd7 = NULL;
    CHECK(DirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL) == DD_OK && dd7 != NULL, "test5 DD7");

    /* Same-thread foreground is win2: EXCL on hidden win must keep it hidden and non-topmost. */
    CHECK(SetForegroundWindow(win2) != 0, "test5 fg win2");
    CHECK(IDirectDraw7_SetCooperativeLevel(dd7, win, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK, "test5 EXCL hidden");
    CHECK(GetWindowLongA(win, GWL_STYLE) == base_st, "test5 hidden win stays hidden (%#lx)", (unsigned long)GetWindowLongA(win, GWL_STYLE));
    CHECK(GetWindowLongA(win, GWL_EXSTYLE) == base_ex, "test5 hidden win stays non-topmost (%#lx)", (unsigned long)GetWindowLongA(win, GWL_EXSTYLE));

    /* Switch to another thread's foreground then back to hidden exclusive win -> WM_ACTIVATEAPP(1) shows it. */
    CHECK(SetForegroundWindow(fg.hwnd) != 0, "test5 fg other");
    CHECK(SetForegroundWindow(win) != 0, "test5 fg win");
    CHECK((GetWindowLongA(win, GWL_STYLE) & WS_VISIBLE) != 0, "test5 WM_ACTIVATEAPP(1) shows hidden excl win");
    CHECK((GetWindowLongA(win, GWL_EXSTYLE) & WS_EX_TOPMOST) == 0, "test5 WM_ACTIVATEAPP(1) does not force topmost");

    /* Hide win (activating win2), switch NORMAL -> EXCL|NOWINDOWCHANGES -> EXCL: promotes to WS_VISIBLE|WS_EX_TOPMOST. */
    ShowWindow(win, SW_HIDE);
    CHECK(IDirectDraw7_SetCooperativeLevel(dd7, win, DDSCL_NORMAL) == DD_OK, "test5 NORMAL");
    CHECK(IDirectDraw7_SetCooperativeLevel(dd7, win, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN | DDSCL_NOWINDOWCHANGES) == DD_OK,
          "test5 EXCL|NOWINCHG");
    CHECK(GetWindowLongA(win, GWL_STYLE) == base_st, "test5 NOWINCHG keeps style");
    CHECK(GetWindowLongA(win, GWL_EXSTYLE) == base_ex, "test5 NOWINCHG keeps exstyle");
    CHECK(IDirectDraw7_SetCooperativeLevel(dd7, win, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK, "test5 clear NOWINCHG");
    CHECK(GetWindowLongA(win, GWL_STYLE) == (base_st | WS_VISIBLE), "test5 clear NOWINCHG sets WS_VISIBLE");
    CHECK(GetWindowLongA(win, GWL_EXSTYLE) == (base_ex | WS_EX_TOPMOST), "test5 clear NOWINCHG sets WS_EX_TOPMOST");

    IDirectDraw7_SetCooperativeLevel(dd7, win, DDSCL_NORMAL);
    IDirectDraw7_Release(dd7);
    DestroyWindow(win2);
    DestroyWindow(win);
    stop_fg_thread(&fg, thr);
}

/* Test 6: Rapid cross-thread SetForegroundWindow(pumping_other) <-> SetCooperativeLevel(EXCL)
 * with recursive SetCooperativeLevel(NORMAL) inside WM_ACTIVATEAPP (pins ddraw4.c:6251 race). */
static struct {
    int received;
    IDirectDraw7 *dd;
    HWND win;
} g_act_race;

static LRESULT CALLBACK act_race_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_ACTIVATEAPP && wp) {
        if (g_act_race.dd) {
            IDirectDraw7_SetCooperativeLevel(g_act_race.dd, g_act_race.win, DDSCL_NORMAL);
        }
        g_act_race.received++;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void test_xthread_activateapp_race(void)
{
    FgThreadCtx fg;
    HANDLE thr = NULL;
    start_fg_thread(&fg, &thr);
    /* Let the other thread pump continuously so async_fg_run races with main's SetCooperativeLevel. */
    SetEvent(fg.release_ev);

    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = act_race_wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WaveCEActRaceCls";
    RegisterClassA(&wc);

    HWND win = CreateWindowA(wc.lpszClassName, "wave_ce_race", WS_MAXIMIZE | WS_CAPTION,
                             0, 0, 320, 240, NULL, NULL, wc.hInstance, NULL);
    CHECK(win != NULL, "CreateWindow race");

    IDirectDraw7 *dd7 = NULL;
    CHECK(DirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL) == DD_OK && dd7 != NULL, "race DD7");

    int misses = 0;
    for (int i = 0; i < 40; i++) {
        CHECK(SetForegroundWindow(fg.hwnd) != 0, "race iter %d SetForegroundWindow(fg)", i);
        g_act_race.received = 0;
        g_act_race.dd = (i & 1) ? dd7 : NULL;
        g_act_race.win = win;
        HRESULT hr = IDirectDraw7_SetCooperativeLevel(dd7, win, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
        CHECK(hr == DD_OK, "race iter %d SetCooperativeLevel(EXCL) hr=%#lx", i, (unsigned long)hr);
        if (g_act_race.received < 1) misses++;
        g_act_race.dd = NULL;
        CHECK(IDirectDraw7_SetCooperativeLevel(dd7, NULL, DDSCL_NORMAL) == DD_OK, "race iter %d NORMAL", i);
    }
    CHECK(misses == 0, "xthread activateapp race misses=%d (want 0/40)", misses);

    IDirectDraw7_Release(dd7);
    DestroyWindow(win);
    UnregisterClassA(wc.lpszClassName, wc.hInstance);
    stop_fg_thread(&fg, thr);
}

/* Test 7: In-context EVENT_SYSTEM_FOREGROUND hook must observe updated thread-active state
 * and its cross-thread SetForegroundWindow(other) redirect must not be wiped/canceled by
 * pending_fg_hwnd exchange / stolen_pending_fg. */
static struct {
    HWND trigger_win;
    HWND redirect_win;
    int fired;
    HWND active_in_hook;
    BOOL redirect_ret;
    int target_actapp_true;
    int target_actapp_false;
    HANDLE target_act_ev;
} g_fghook;

static LRESULT CALLBACK fghook_target_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_ACTIVATEAPP) {
        if (wp) {
            g_fghook.target_actapp_true++;
            if (g_fghook.target_act_ev) SetEvent(g_fghook.target_act_ev);
        } else {
            g_fghook.target_actapp_false++;
        }
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static DWORD WINAPI fghook_target_thread(void *arg)
{
    FgThreadCtx *ctx = (FgThreadCtx *)arg;
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = fghook_target_wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WaveCEFghookTargetCls";
    RegisterClassA(&wc);
    ctx->hwnd = CreateWindowA(wc.lpszClassName, "wave_ce_fghook_tgt", WS_POPUP,
                              0, 0, 16, 16, NULL, NULL, wc.hInstance, NULL);
    SetEvent(ctx->ready_ev);
    MSG msg;
    while (WaitForSingleObject(ctx->quit_ev, 0) != WAIT_OBJECT_0) {
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        }
        Sleep(5);
    }
    if (ctx->hwnd) DestroyWindow(ctx->hwnd);
    UnregisterClassA(wc.lpszClassName, wc.hInstance);
    return 0;
}

static void CALLBACK fg_winevent_proc(HWINEVENTHOOK hook, DWORD event, HWND hwnd,
                                      LONG idObject, LONG idChild, DWORD dwEventThread, DWORD dwmsEventTime)
{
    (void)hook; (void)idObject; (void)idChild; (void)dwEventThread; (void)dwmsEventTime;
    if (event == EVENT_SYSTEM_FOREGROUND && hwnd == g_fghook.trigger_win && !g_fghook.fired) {
        g_fghook.fired = 1;
        g_fghook.active_in_hook = GetActiveWindow();
        g_fghook.redirect_ret = SetForegroundWindow(g_fghook.redirect_win);
    }
}

static void test_fg_winevent_hook_xthread_redirect(void)
{
    FgThreadCtx tgt;
    memset(&tgt, 0, sizeof(tgt));
    tgt.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    tgt.release_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    tgt.quit_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE thr = CreateThread(NULL, 0, fghook_target_thread, &tgt, 0, NULL);
    CHECK(thr != NULL, "fghook CreateThread");
    CHECK(WaitForSingleObject(tgt.ready_ev, 5000) == WAIT_OBJECT_0 && tgt.hwnd != NULL, "fghook target ready");

    HWND win1 = CreateWindowA("static", "wave_ce_h1", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              0, 0, 100, 100, NULL, NULL, GetModuleHandleA(NULL), NULL);
    HWND win2 = CreateWindowA("static", "wave_ce_h2", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              20, 20, 100, 100, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(win1 != NULL && win2 != NULL, "fghook win1/win2");
    CHECK(SetForegroundWindow(win1) != 0, "fghook SetForegroundWindow(win1)");

    memset(&g_fghook, 0, sizeof(g_fghook));
    g_fghook.trigger_win = win2;
    g_fghook.redirect_win = tgt.hwnd;
    g_fghook.target_act_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

    HWINEVENTHOOK hook = SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND,
                                         GetModuleHandleA(NULL), fg_winevent_proc,
                                         GetCurrentProcessId(), 0, WINEVENT_INCONTEXT);
    CHECK(hook != NULL, "fghook SetWinEventHook");

    CHECK(SetForegroundWindow(win2) != 0, "fghook SetForegroundWindow(win2)");
    CHECK(g_fghook.fired == 1, "fghook EVENT_SYSTEM_FOREGROUND fired for win2");
    CHECK(g_fghook.active_in_hook == win2, "fghook GetActiveWindow() in hook=%p want %p",
          (void *)g_fghook.active_in_hook, (void *)win2);
    CHECK(g_fghook.redirect_ret != 0, "fghook SetForegroundWindow(tgt.hwnd) inside hook succeeded");

    CHECK(WaitForSingleObject(g_fghook.target_act_ev, 3000) == WAIT_OBJECT_0, "fghook target received WM_ACTIVATEAPP(1)");
    Sleep(30); /* allow any spurious stolen_pending_fg deactivation to drain if buggy */
    CHECK(GetForegroundWindow() == tgt.hwnd, "fghook foreground=%p want tgt %p",
          (void *)GetForegroundWindow(), (void *)tgt.hwnd);
    CHECK(GetActiveWindow() == NULL, "fghook main GetActiveWindow()=%p want NULL", (void *)GetActiveWindow());
    CHECK(g_fghook.target_actapp_true == 1 && g_fghook.target_actapp_false == 0,
          "fghook target WM_ACTIVATEAPP true=%d false=%d (want 1/0)",
          g_fghook.target_actapp_true, g_fghook.target_actapp_false);

    if (hook) UnhookWinEvent(hook);
    CloseHandle(g_fghook.target_act_ev);
    DestroyWindow(win2);
    DestroyWindow(win1);
    stop_fg_thread(&tgt, thr);
}

int main(void)
{
    test_non_fg_no_topmost();
    test_dd7_focus_loss_and_restore();
    test_dd1_restore_while_null_fg();
    test_desktop_fg_loss();
    test_activateapp_show_and_clear_nowinchg();
    test_xthread_activateapp_race();
    test_fg_winevent_hook_xthread_redirect();
    printf("test_wave_ce_ddraw_reg_1439: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_WAVE_CE_DDRAW_REG_1439 OK\n");
    return g_fail ? 1 : 0;
}
