/*
 * Regression test for Call of Duty: Black Ops Cold War 1st-Alt-Tab-freeze / 2nd-Alt-Tab-unfreeze
 * (RC-1 restore_on_focus + ww->passive, RC-2 default-queue min_sync + blind-window/xdg_configure,
 *  RC-3 atomic QS_INTERNAL_ SC_RESTORE before activation_run + lParam==0 + cross-thread WM_CAPTURECHANGED).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef int (WINAPI *hints_t)(HWND, int);
typedef LONG (WINAPI *clip_test_t)(int, void *);
typedef int (WINAPI *pace_t)(HWND, int, LONGLONG *, int, void *, const LONGLONG *);
typedef BOOL (WINAPI *set_dpi_ctx_t)(HANDLE);
static hints_t p_hints;
static clip_test_t p_clip_test;
static pace_t p_pace;
static set_dpi_ctx_t p_set_dpi_ctx;

static int g_jump_on_sc_restore = 0;
static int g_jumped = 0;
static jmp_buf g_jmp;
static void *g_bjb[5];

typedef struct {
    UINT msg;
    WPARAM wp;
    LPARAM lp;
    BOOL iconic;
    LONG cw, ch;
} Ev;

static Ev g_ev[64];
static int g_nev = 0;
static BOOL g_resize_on_activateapp = FALSE;
static BOOL g_swp_ok = FALSE;
static LONG g_swp_w = 0, g_swp_h = 0;

static void ev_reset(void)
{
    g_nev = 0;
    g_resize_on_activateapp = FALSE;
    g_swp_ok = FALSE;
    g_swp_w = g_swp_h = 0;
}

static int ev_find(UINT msg, WPARAM wp, int from)
{
    for (int i = from; i < g_nev; i++) {
        if (g_ev[i].msg == msg && (wp == (WPARAM)-1 || g_ev[i].wp == wp))
            return i;
    }
    return -1;
}

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static void pump_for(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        pump();
        if ((int)(end - GetTickCount()) <= 0) break;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
}

static HWND g_log_hwnd = NULL;

static LRESULT CALLBACK main_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (h == g_log_hwnd && msg == WM_SYSCOMMAND && (wp & 0xFFF0) == SC_RESTORE && g_jump_on_sc_restore) {
        int mode = g_jump_on_sc_restore;
        g_jump_on_sc_restore = 0;
        g_jumped++;
        if (mode == 1) longjmp(g_jmp, 1);
        if (mode == 2) __builtin_longjmp(g_bjb, 1);
    }
    if (h == g_log_hwnd &&
        (msg == WM_SYSCOMMAND || msg == WM_SIZE || msg == WM_ACTIVATEAPP ||
         msg == WM_ACTIVATE || msg == WM_CAPTURECHANGED) && g_nev < 64) {
        RECT cr = { 0, 0, 0, 0 };
        GetClientRect(h, &cr);
        g_ev[g_nev].msg = msg;
        g_ev[g_nev].wp = wp;
        g_ev[g_nev].lp = lp;
        g_ev[g_nev].iconic = IsIconic(h);
        g_ev[g_nev].cw = cr.right - cr.left;
        g_ev[g_nev].ch = cr.bottom - cr.top;
        g_nev++;
    }
    if (msg == WM_ACTIVATEAPP && wp && g_resize_on_activateapp) {
        g_resize_on_activateapp = FALSE;
        g_swp_ok = SetWindowPos(h, NULL, 20, 20, 420, 310, SWP_NOZORDER | SWP_NOACTIVATE);
        RECT wr = { 0, 0, 0, 0 };
        GetWindowRect(h, &wr);
        g_swp_w = wr.right - wr.left;
        g_swp_h = wr.bottom - wr.top;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

typedef struct {
    HANDLE ready, go, done;
    HWND hwnd;
} T2Ctx;

static DWORD WINAPI t2_worker(void *arg)
{
    T2Ctx *c = (T2Ctx *)arg;
    c->hwnd = CreateWindowExW(0, L"CodAltTab1440Cls", L"t2", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              40, 40, 200, 150, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetEvent(c->ready);
    while (WaitForSingleObject(c->go, 0) != WAIT_OBJECT_0) {
        pump();
        MsgWaitForMultipleObjects(1, &c->go, FALSE, 10, QS_ALLINPUT);
    }
    pump();
    DestroyWindow(c->hwnd);
    SetEvent(c->done);
    return 0;
}

int main(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    p_hints = (hints_t)GetProcAddress(u32, "TitaniaWlTestHints");
    p_clip_test = (clip_test_t)(void *)GetProcAddress(u32, "TitaniaClipTest");
    p_pace = (pace_t)(void *)GetProcAddress(u32, "TitaniaWlTestPace");
    p_set_dpi_ctx = (set_dpi_ctx_t)(void *)GetProcAddress(u32, "SetProcessDpiAwarenessContext");

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = main_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"CodAltTab1440Cls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW failed");

    HWND h = CreateWindowExW(0, L"CodAltTab1440Cls", L"main", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             10, 10, 320, 240, NULL, NULL, wc.hInstance, NULL);
    g_log_hwnd = h;
    CHECK(h != NULL, "CreateWindowExW main failed");
    pump_for(120);

    int has_wl = (p_hints && p_hints(h, 10) >= 0) ? 1 : 0;
    const char *need_wl = getenv("COD_ALTTAB_NEED_WAYLAND");
    if (need_wl && need_wl[0] == '1')
        CHECK(has_wl == 1, "expected live Wayland surface with test hooks");

    /* Basic headless Win32 sanity: SW_HIDE + SW_MINIMIZE -> SW_RESTORE */
    ShowWindow(h, SW_HIDE);
    ShowWindow(h, SW_MINIMIZE);
    CHECK(IsIconic(h) && IsWindowVisible(h), "SW_HIDE+SW_MINIMIZE iconic+visible");
    ShowWindow(h, SW_RESTORE);
    CHECK(!IsIconic(h) && IsWindowVisible(h), "SW_RESTORE clears iconic");

    if (has_wl) {
        /* T1 (RC-1): Alt-Tab OUT -> SW_HIDE -> SW_MINIMIZE -> 1st Alt-Tab IN restores immediately */
        p_hints(h, 11);
        pump_for(40);
        ShowWindow(h, SW_HIDE);
        ShowWindow(h, SW_MINIMIZE);
        CHECK(IsIconic(h) && IsWindowVisible(h), "T1 iconic after SW_HIDE+SW_MINIMIZE");
        pump_for(120);   /* wait for map configure + default-queue min_sync_done */
        CHECK(IsIconic(h), "T1 stays minimized before user focus (P2W-2)");
        ev_reset();
        p_hints(h, 12);  /* 1st Alt-Tab IN */
        pump_for(80);
        CHECK(!IsIconic(h), "T1 restored on 1st Alt-Tab IN after SW_HIDE+SW_MINIMIZE");
        {
            int sc = ev_find(WM_SYSCOMMAND, SC_RESTORE, 0);
            CHECK(sc >= 0 && g_ev[sc].lp == 0, "T1 SC_RESTORE lParam==0 (idx=%d lp=%#Ix)",
                  sc, sc >= 0 ? (size_t)g_ev[sc].lp : 0);
        }

        /* T2 (RC-1): WM_SETREDRAW(FALSE) + SW_MINIMIZE -> 1st Alt-Tab IN restores immediately */
        SendMessageW(h, WM_SETREDRAW, FALSE, 0);
        p_hints(h, 11);
        pump_for(30);
        ShowWindow(h, SW_MINIMIZE);
        CHECK(IsIconic(h), "T2 iconic after WM_SETREDRAW(FALSE)+SW_MINIMIZE");
        pump_for(100);
        ev_reset();
        p_hints(h, 12);  /* 1st Alt-Tab IN */
        pump_for(80);
        CHECK(!IsIconic(h), "T2 restored on 1st Alt-Tab IN after WM_SETREDRAW(FALSE)+SW_MINIMIZE");
        SendMessageW(h, WM_SETREDRAW, TRUE, 0);

        /* T3 (RC-1 + P2W-2): WS_MINIMIZE|WS_VISIBLE stays minimized on initial map, restores on 1st focus */
        HWND m = CreateWindowExW(0, L"CodAltTab1440Cls", L"initmin",
                                 WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_MINIMIZE,
                                 30, 30, 260, 180, NULL, NULL, wc.hInstance, NULL);
        CHECK(m != NULL, "T3 create initmin");
        pump_for(120);
        CHECK(IsIconic(m), "T3 created WS_MINIMIZE|WS_VISIBLE stays minimized across initial map");
        ev_reset();
        p_hints(m, 12);  /* 1st user focus */
        pump_for(80);
        CHECK(!IsIconic(m), "T3 WS_MINIMIZE|WS_VISIBLE restores on 1st focus");
        DestroyWindow(m);
        pump_for(40);

        /* T4 (ww->passive sibling): hidden window minimized while another window is active -> 1st focus <1000ms restores */
        HWND other = CreateWindowExW(0, L"CodAltTab1440Cls", L"other", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                     50, 50, 240, 160, NULL, NULL, wc.hInstance, NULL);
        CHECK(other != NULL, "T4 create other");
        pump_for(80);
        p_hints(other, 12);
        pump_for(40);
        ShowWindow(h, SW_HIDE);
        ShowWindow(h, SW_MINIMIZE);
        pump_for(80);   /* well within 1000ms passive window */
        CHECK(IsIconic(h), "T4 h minimized while other active");
        ev_reset();
        p_hints(h, 12); /* 1st Alt-Tab to h within 1000ms */
        pump_for(80);
        CHECK(!IsIconic(h) && GetActiveWindow() == h, "T4 restored on 1st focus within 1000ms (passive sibling)");
        DestroyWindow(other);
        pump_for(40);

        /* T5 (RC-3): filtered PeekMessage + MsgWaitForMultipleObjectsEx must run SC_RESTORE(lParam=0)
         * atomically BEFORE WM_ACTIVATEAPP(TRUE)/WM_ACTIVATE, and SetWindowPos inside WM_ACTIVATEAPP must apply */
        ShowWindow(h, SW_MINIMIZE);
        pump_for(80);
        p_hints(h, 11);
        pump_for(40);
        ev_reset();
        g_resize_on_activateapp = TRUE;
        p_hints(h, 12);
        /* Deliberately pump ONLY with a filtered PeekMessage (and MsgWaitForMultipleObjectsEx) that never matches WM_SYSCOMMAND! */
        {
            MSG pm;
            MsgWaitForMultipleObjectsEx(0, NULL, 20, QS_ALLINPUT, 0);
            for (int k = 0; k < 16; k++)
                PeekMessageW(&pm, h, WM_USER + 77, WM_USER + 77, PM_REMOVE);
        }
        CHECK(!IsIconic(h), "T5 restored under filtered PeekMessage");
        {
            int sc = ev_find(WM_SYSCOMMAND, SC_RESTORE, 0);
            int sz = ev_find(WM_SIZE, SIZE_RESTORED, 0);
            int app = ev_find(WM_ACTIVATEAPP, TRUE, 0);
            int act = ev_find(WM_ACTIVATE, (WPARAM)-1, 0);
            CHECK(sc >= 0 && sz > sc && app > sz && act > app,
                  "T5 order SC_RESTORE(%d) < SIZE_RESTORED(%d) < ACTIVATEAPP(%d) < ACTIVATE(%d)", sc, sz, app, act);
            if (sc >= 0)
                CHECK(g_ev[sc].lp == 0, "T5 SC_RESTORE lParam == 0 (got %#Ix, never sentinel 0x54540282)", (size_t)g_ev[sc].lp);
            if (app >= 0) {
                CHECK(!g_ev[app].iconic, "T5 IsIconic==FALSE inside WM_ACTIVATEAPP(TRUE)");
                CHECK(g_ev[app].cw > 0 && g_ev[app].ch > 0, "T5 non-zero client rect inside WM_ACTIVATEAPP(TRUE) (%ldx%ld)", g_ev[app].cw, g_ev[app].ch);
            }
            if (act >= 0)
                CHECK(LOWORD(g_ev[act].wp) == WA_ACTIVE && HIWORD(g_ev[act].wp) == 0,
                      "T5 WM_ACTIVATE WA_ACTIVE fMinimized==0 (wp=%#Ix)", (size_t)g_ev[act].wp);
            CHECK(g_swp_ok && g_swp_w == 420 && g_swp_h == 310,
                  "T5 SetWindowPos inside WM_ACTIVATEAPP(TRUE) applied (%d %ldx%ld)", (int)g_swp_ok, g_swp_w, g_swp_h);
        }
        pump_for(30);

        /* T6 (RC-3 had==true && restore): SW_SHOWMINIMIZED keeps active_hwnd==h; focus still delivers SC_RESTORE(lParam=0) */
        ShowWindow(h, SW_SHOWMINIMIZED);
        CHECK(IsIconic(h) && GetActiveWindow() == h, "T6 SW_SHOWMINIMIZED keeps active");
        pump_for(100);
        ev_reset();
        p_hints(h, 12);  /* focus while already active_hwnd (had == true) */
        {
            MSG pm;
            for (int k = 0; k < 16; k++)
                PeekMessageW(&pm, h, WM_USER + 77, WM_USER + 77, PM_REMOVE);
        }
        CHECK(!IsIconic(h), "T6 restored when had==true under filtered PeekMessage");
        {
            int sc = ev_find(WM_SYSCOMMAND, SC_RESTORE, 0);
            CHECK(sc >= 0 && g_ev[sc].lp == 0, "T6 SC_RESTORE lParam==0 (idx=%d lp=%#Ix)",
                  sc, sc >= 0 ? (size_t)g_ev[sc].lp : 0);
        }
        pump_for(30);

        /* T7 (Win11 cross-thread capture parity): cross-thread focus steals capture and posts WM_CAPTURECHANGED
         * ahead of WM_ACTIVATE(WA_INACTIVE) on normal PeekMessage pump (focus.own_SetForegroundWindow_of_another_thread) */
        {
            T2Ctx ctx = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL),
                          CreateEventW(NULL, TRUE, FALSE, NULL), NULL };
            HANDLE th = CreateThread(NULL, 0, t2_worker, &ctx, 0, NULL);
            CHECK(th != NULL, "T7 CreateThread");
            WaitForSingleObject(ctx.ready, 2000);
            pump_for(60);
            p_hints(h, 12);
            pump_for(40);
            SetCapture(h);
            CHECK(GetCapture() == h, "T7 SetCapture(h)");
            ev_reset();
            p_hints(ctx.hwnd, 12); /* compositor moves focus to thread 2's window */
            pump_for(60);
            int cap = ev_find(WM_CAPTURECHANGED, (WPARAM)-1, 0);
            int inact = ev_find(WM_ACTIVATE, WA_INACTIVE, 0);
            CHECK(cap >= 0 && inact > cap, "T7 WM_CAPTURECHANGED(%d) before WM_ACTIVATE(WA_INACTIVE)(%d)", cap, inact);
            SetEvent(ctx.go);
            WaitForSingleObject(ctx.done, 2000);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
            CloseHandle(ctx.ready);
            CloseHandle(ctx.go);
            CloseHandle(ctx.done);
        }

        /* T8 (Review #1): app-thread sync_listen_default_locked emits immediately onto default queue (!in_cb_dispatch)
         * and clip_settled under in_cb_dispatch defers via clip_lost_due -> clip_cb_after */
        if (p_clip_test) {
            LONG cr = p_clip_test(15, (void *)(intptr_t)4);
            CHECK(cr == 0x1440000F, "T8 sync_listen_default_locked + clip_cb_after mask=%#lx (want 0x1440000f)",
                  (unsigned long)cr);
        } else {
            CHECK(0, "T8 TitaniaClipTest missing");
        }

        /* T9a (Review #2): longjmp out of focus-driven WM_SYSCOMMAND(SC_RESTORE) must unwind focus_restore_hwnd
         * via UnwindUndo so a subsequent SC_RESTORE on a maximized window unmaximizes it */
        ShowWindow(h, SW_MINIMIZE);
        pump_for(100);
        p_hints(h, 11);
        pump_for(40);
        g_jumped = 0;
        g_jump_on_sc_restore = 1;
        p_hints(h, 12);
        if (setjmp(g_jmp) == 0) {
            MSG pm;
            for (int k = 0; k < 16; k++)
                PeekMessageW(&pm, h, WM_USER + 77, WM_USER + 77, PM_REMOVE);
        }
        CHECK(g_jumped == 1, "T9a longjmp out of focus SC_RESTORE fired (%d)", g_jumped);
        ShowWindow(h, SW_RESTORE);
        ShowWindow(h, SW_MAXIMIZE);
        pump_for(80);
        CHECK(IsZoomed(h) && !IsIconic(h), "T9a maximized before SC_RESTORE");
        SendMessageW(h, WM_SYSCOMMAND, SC_RESTORE, 0);
        pump_for(40);
        CHECK(!IsZoomed(h), "T9a SC_RESTORE unmaximized h (focus_restore_hwnd unwound on longjmp)");

        /* T9b (Review #2): unreported __builtin_longjmp out of focus SC_RESTORE leaves stale entry until next
         * UnwindUndo lambda-getter drains it before capturing prev_fr + .back() on normal return */
        ShowWindow(h, SW_MINIMIZE);
        pump_for(100);
        p_hints(h, 11);
        pump_for(40);
        g_jumped = 0;
        g_jump_on_sc_restore = 2;
        p_hints(h, 12);
        if (__builtin_setjmp(g_bjb) == 0) {
            MSG pm;
            for (int k = 0; k < 16; k++)
                PeekMessageW(&pm, h, WM_USER + 77, WM_USER + 77, PM_REMOVE);
        }
        CHECK(g_jumped == 1 && IsIconic(h), "T9b __builtin_longjmp out of focus SC_RESTORE fired (%d iconic=%d)",
              g_jumped, (int)IsIconic(h));
        /* Immediately trigger a second focus-driven restore (h is still minimized): lambda-getter must drain stale
         * entry before reading prev_fr so normal return does not restore stale focus_restore_hwnd=h */
        p_hints(h, 11);
        p_hints(h, 12);
        {
            MSG pm;
            for (int k = 0; k < 16; k++)
                PeekMessageW(&pm, h, WM_USER + 77, WM_USER + 77, PM_REMOVE);
        }
        CHECK(!IsIconic(h), "T9b second focus restore succeeded after unreported jump");
        ShowWindow(h, SW_MAXIMIZE);
        pump_for(80);
        CHECK(IsZoomed(h) && !IsIconic(h), "T9b maximized before SC_RESTORE");
        SendMessageW(h, WM_SYSCOMMAND, SC_RESTORE, 0);
        pump_for(40);
        CHECK(!IsZoomed(h), "T9b SC_RESTORE unmaximized h (lambda-getter drained stale entry before capturing prev_fr)");

        /* T10 (Review #3): maximized dpi_cb_after mirrors resize_for_scale_locked (prepare_background_locked,
         * re-check, update_constraint, reposition_child_popups_locked) and reports scaled Win32 dimensions */
        if (p_pace && p_set_dpi_ctx) {
            p_set_dpi_ctx((HANDLE)(intptr_t)-4 /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 */);
            HWND pop = CreateWindowExW(WS_EX_TOOLWINDOW, L"CodAltTab1440Cls", L"pop",
                                       WS_POPUP | WS_VISIBLE, 80, 80, 120, 90, h, NULL, wc.hInstance, NULL);
            CHECK(pop != NULL, "T10 create owned popup");
            ShowWindow(h, SW_MAXIMIZE);
            pump_for(120);
            CHECK(IsZoomed(h), "T10 maximized before fractional scale");
            InvalidateRect(h, NULL, TRUE);
            UpdateWindow(h);
            p_hints(h, 12);
            pump_for(40);
            RECT cr0 = { 0, 0, 0, 0 }, cr_scr = { 0, 0, 0, 0 };
            GetClientRect(h, &cr0);
            cr_scr = cr0;
            ClientToScreen(h, (POINT *)&cr_scr.left);
            ClientToScreen(h, (POINT *)&cr_scr.right);
            ClipCursor(&cr_scr);
            LONGLONG pv[6] = { 180, 0, 0, 0, 0, 0 };
            int pr = p_pace(h, 4, pv, 6, NULL, NULL);
            pump_for(80);
            RECT cr1 = { 0, 0, 0, 0 };
            GetClientRect(h, &cr1);
            int exp_w = (int)((pv[2] * 3 + 1) / 2);
            int exp_h = (int)((pv[3] * 3 + 1) / 2);
            CHECK(pr == 6 && pv[0] > 0 && pv[2] == pv[0],
                  "T10 maximized surf_w preserved across 1.5x fscale (pr=%d orig=%lld after=%lldx%lld)",
                  pr, (long long)pv[0], (long long)pv[2], (long long)pv[3]);
            CHECK((cr1.right - cr1.left) == exp_w && (cr1.bottom - cr1.top) == exp_h,
                  "T10 maximized Win32 client rect scaled to 1.5x (%ldx%ld want %dx%d, was %ldx%ld)",
                  cr1.right - cr1.left, cr1.bottom - cr1.top, exp_w, exp_h,
                  cr0.right - cr0.left, cr0.bottom - cr0.top);
            /* Restore scale to 1.0x and verify Win32 client size tracks back */
            LONGLONG pv2[6] = { 120, 0, 0, 0, 0, 0 };
            pr = p_pace(h, 4, pv2, 6, NULL, NULL);
            pump_for(80);
            RECT cr2 = { 0, 0, 0, 0 };
            GetClientRect(h, &cr2);
            CHECK(pr == 6 && (cr2.right - cr2.left) == (int)pv2[2] && (cr2.bottom - cr2.top) == (int)pv2[3],
                  "T10 maximized Win32 client rect restored at 1.0x (%ldx%ld want %lldx%lld)",
                  cr2.right - cr2.left, cr2.bottom - cr2.top, (long long)pv2[2], (long long)pv2[3]);
            ClipCursor(NULL);
            DestroyWindow(pop);
            ShowWindow(h, SW_RESTORE);
            pump_for(60);
        } else {
            CHECK(0, "T10 TitaniaWlTestPace/SetProcessDpiAwarenessContext missing");
        }
    }

    DestroyWindow(h);
    if (g_fails) {
        fprintf(stderr, "TEST_COD_ALTTAB_FREEZE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_COD_ALTTAB_FREEZE_1440 OK (wayland=%d)\n", has_wl);
    return 0;
}
