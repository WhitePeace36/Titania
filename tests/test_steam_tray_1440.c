/*
 * Regression test for Steam UI Issue #2A & tray context menu first-open instant-close:
 *  1. Cross-process tray_menu_until_ns and SNI ProvideXdgActivationToken published via shared
 *     shm_input_state (u32input5) so steam.exe arms tray_menu_pending() and shares KWin's
 *     one-shot activation token with steamwebhelper.exe.
 *  2. Cross-process tt_user_set_cursor_pos_hint() publishing to shm_cur_write() so another
 *     process calling GetCursorPos() sees the tray click coordinates (bidirectional).
 *  3. should_use_layer() / tray_fits() and note_fits() accepting WM_NCCALCSIZE-borderless
 *     SDL3/CEF tool popups & desktop toasts (style=0x84ca0000/0x86ca0000, ex=0x02000188,
 *     custom_frame=1, including first-show 2x1 -> 148x456 promotion) while rejecting normal
 *     framed dialogs, WS_DLGFRAME-only dialogs, custom-chrome main windows, and resizable palettes.
 *  4. Atomic in-place xdg_toplevel -> zwlr_layer_surface_v1 promotion in tt_wl_layer_update():
 *     - single surface replace (surf_serial + 1), zero spurious WM_ACTIVATE(WA_INACTIVE) /
 *       WM_KILLFOCUS even when the 2x1 toplevel had keyboard focus and an embedded child,
 *     - throwaway <= 2x2 xdg_toplevel does NOT burn the cross-process SNI activation token,
 *     - promoted layer_surface consumes the token once on layer_configure,
 *     - tt_wl_layer_update() returns true on promotion (Hunt 24 P1).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef int       (WINAPI *hints_t)(HWND, int);
typedef DWORD     (WINAPI *hotplug_t)(int, int, int);
typedef long long (WINAPI *xembed_t)(HWND, int, int, unsigned long long *);

static hints_t   p_hints;
static hotplug_t p_hotplug;
static xembed_t  p_xembed;

static HWND g_track_hwnd = NULL;
static int  g_inactive_cnt = 0;
static int  g_killfocus_cnt = 0;

static LRESULT CALLBACK plain_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK borderless_nc_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (h == g_track_hwnd) {
        if (m == WM_ACTIVATE && LOWORD(wp) == WA_INACTIVE) g_inactive_cnt++;
        if (m == WM_KILLFOCUS) g_killfocus_cnt++;
    }
    if (m == WM_NCCALCSIZE) return 0;
    return DefWindowProcW(h, m, wp, lp);
}

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static int wait_wl_configured(HWND h, DWORD timeout_ms, unsigned long long out[4])
{
    if (!p_xembed) return 0;
    DWORD t0 = GetTickCount();
    for (;;) {
        out[0] = out[1] = out[2] = out[3] = 0;
        long long ok = p_xembed(h, -12, 1, out);
        if (ok == 1 && (out[3] & 4u)) return 1;
        if (ok != 1) return 0;
        if (GetTickCount() - t0 >= timeout_ms) return 0;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
        pump();
    }
}

static void register_classes(HINSTANCE hi)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.hInstance = hi;
    wc.lpfnWndProc = plain_proc;
    wc.lpszClassName = L"SteamTrayPlain1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW plain");
    wc.lpfnWndProc = borderless_nc_proc;
    wc.lpszClassName = L"SteamTrayNC1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW nc");
}

static DWORD spawn_self(const char *argv0, const char *args)
{
    char cmd[1024];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", argv0, args);
    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CHECK(0, "CreateProcessA(%s)", cmd);
        return 999;
    }
    DWORD w = WaitForSingleObject(pi.hProcess, 10000);
    DWORD ec = 998;
    if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return ec;
}

static int run_pre_child(HINSTANCE hi)
{
    register_classes(hi);

    /* Fresh session: tray_menu_pending() and runtime tray activation token must start false */
    CHECK(p_hints(NULL, 0x58) == 0, "pre-child tray_menu_pending == 0 (got %d)", p_hints(NULL, 0x58));
    CHECK(p_hints(NULL, 0x48) == 0, "pre-child runtime token == 0 (got %d)", p_hints(NULL, 0x48));

    const DWORD steam_style = 0x84ca0000u; /* WS_POPUP|WS_CLIPSIBLINGS|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX */
    const DWORD steam_ex    = 0x02000188u; /* WS_EX_COMPOSITED|WS_EX_WINDOWEDGE|WS_EX_TOOLWINDOW|WS_EX_TOPMOST */

    /* 1. Steam desktop toast (0x3001e) stripping NC frame via WM_NCCALCSIZE: fits tray & note */
    HWND toast_nc = CreateWindowExW(steam_ex, L"SteamTrayNC1440", L"notificationtoasts_4_desktop",
                                    steam_style, 100, 100, 283, 70, NULL, NULL, hi, NULL);
    CHECK(toast_nc != NULL, "toast_nc created");
    int c_toast = p_hints(toast_nc, 0x59);
    CHECK(c_toast == 3, "toast_nc classify=%#x want 0x3 (tray_fits|note_fits, !pending)", c_toast);

    /* 2. Same style WITHOUT WM_NCCALCSIZE (standard framed dialog): rejected for both tray & note */
    HWND framed_cap = CreateWindowExW(steam_ex, L"SteamTrayPlain1440", L"FramedDlg",
                                      steam_style, 100, 100, 283, 70, NULL, NULL, hi, NULL);
    CHECK(framed_cap != NULL, "framed_cap created");
    CHECK(p_hints(framed_cap, 0x59) == 0, "framed_cap classify=%#x want 0", p_hints(framed_cap, 0x59));

    /* 3. WS_POPUP | WS_DLGFRAME (without WS_BORDER) + WS_EX_TOOLWINDOW, no WM_NCCALCSIZE: rejected */
    HWND framed_dlg = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST, L"SteamTrayPlain1440", L"DlgFrameOnly",
                                      WS_POPUP | WS_DLGFRAME, 100, 100, 200, 120, NULL, NULL, hi, NULL);
    CHECK(framed_dlg != NULL, "framed_dlg created");
    CHECK(p_hints(framed_dlg, 0x59) == 0, "framed_dlg classify=%#x want 0", p_hints(framed_dlg, 0x59));

    /* 4. Custom-chrome main app window (WM_NCCALCSIZE, NO WS_EX_TOOLWINDOW): rejected for both */
    HWND main_nc = CreateWindowExW(WS_EX_TOPMOST, L"SteamTrayNC1440", L"CustomMain",
                                   steam_style, 100, 100, 400, 300, NULL, NULL, hi, NULL);
    CHECK(main_nc != NULL, "main_nc created");
    CHECK(p_hints(main_nc, 0x59) == 0, "main_nc classify=%#x want 0", p_hints(main_nc, 0x59));

    /* 5. Custom-chrome resizable tool palette (WS_THICKFRAME): rejected for both tray & note */
    HWND thick_nc = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST, L"SteamTrayNC1440", L"ThickTool",
                                    WS_POPUP | WS_CAPTION | WS_THICKFRAME, 100, 100, 240, 180, NULL, NULL, hi, NULL);
    CHECK(thick_nc != NULL, "thick_nc created");
    CHECK(p_hints(thick_nc, 0x59) == 0, "thick_nc classify=%#x want 0", p_hints(thick_nc, 0x59));

    /* 6. Normal WS_OVERLAPPEDWINDOW: rejected for both */
    HWND over = CreateWindowExW(0, L"SteamTrayPlain1440", L"Overlapped",
                                WS_OVERLAPPEDWINDOW, 100, 100, 300, 200, NULL, NULL, hi, NULL);
    CHECK(over != NULL, "over created");
    CHECK(p_hints(over, 0x59) == 0, "over classify=%#x want 0", p_hints(over, 0x59));

    DestroyWindow(over);
    DestroyWindow(thick_nc);
    DestroyWindow(main_nc);
    DestroyWindow(framed_dlg);
    DestroyWindow(framed_cap);
    DestroyWindow(toast_nc);
    return g_fails ? 1 : 0;
}

static int run_post_child(HINSTANCE hi, int want_x, int want_y)
{
    register_classes(hi);

    /* Part 2: Cross-process cursor position hint visible via GetCursorPos & GetPhysicalCursorPos */
    POINT pt = { -1, -1 };
    CHECK(GetCursorPos(&pt) && pt.x == want_x && pt.y == want_y,
          "post-child GetCursorPos=(%ld,%ld) want (%d,%d)", (long)pt.x, (long)pt.y, want_x, want_y);
    POINT ppt = { -1, -1 };
    CHECK(GetPhysicalCursorPos(&ppt), "post-child GetPhysicalCursorPos succeeded");

    /* Part 1: Cross-process tray_menu_pending() and SNI activation token visible via u32input5 SHM */
    CHECK(p_hints(NULL, 0x58) == 1, "post-child tray_menu_pending == 1 (got %d)", p_hints(NULL, 0x58));
    CHECK(p_hints(NULL, 0x48) == 1, "post-child cross-process runtime activation token == 1 (got %d)", p_hints(NULL, 0x48));
    CHECK(p_hints(NULL, 0x41) == 1, "post-child activation token unused == 1 (got %d)", p_hints(NULL, 0x41));

    const DWORD steam_style = 0x86ca0000u; /* WS_POPUP|WS_CLIPSIBLINGS|WS_CLIPCHILDREN|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX */
    const DWORD steam_ex    = 0x02000188u;

    /* Hidden SDL dummy owner (0x50067) */
    HWND dummy = CreateWindowExW(0, L"SteamTrayPlain1440", L"", 0x06000000u,
                                 0, 0, 32, 32, NULL, NULL, hi, NULL);
    CHECK(dummy != NULL, "dummy owner created");

    /* Part 3a + 4: Steam 0xf0060 first-open lifecycle (Symptoms 3A + 3C):
     * created 2x1 -> ShowWindow while tray_menu_pending() is DEFERRED (zero throwaway 1x1 xdg_toplevel,
     * zero SNI token burn) -> resized 148x456 with WM_NCCALCSIZE -> maps DIRECTLY as zwlr_layer_surface_v1
     * with pace_replaced == 0, ZERO WM_ACTIVATE(WA_INACTIVE)/WM_KILLFOCUS, starts EXCLUSIVE interactivity
     * -> downgrades to ON_DEMAND on kb_enter, and layer_configure consumes SNI token once. */
    HWND menu1 = CreateWindowExW(steam_ex, L"SteamTrayNC1440", L"Menu",
                                 steam_style, want_x, want_y, 2, 1, dummy, NULL, hi, NULL);
    CHECK(menu1 != NULL, "menu1 created");
    /* At 2x1 (< frame insets), custom_frame is still false */
    CHECK((p_hints(menu1, 0x59) & 1) == 0, "menu1 at 2x1 before resize has tray_fits==0 (got %#x)", p_hints(menu1, 0x59));
    int used_before = p_hints(NULL, 0x40);
    ShowWindow(menu1, SW_SHOW);
    pump();

    unsigned long long st_before[4] = { 0 }, st_after[4] = { 0 };
    int has_wl = p_xembed ? (p_xembed(menu1, -12, 1, st_before) == 1) : 0;
    int has_layer = p_hints(NULL, 0x45) == 1;
    if (has_wl) {
        /* Symptom 3A: 2x1 placeholder MUST be deferred (not shown/configured as 1x1 xdg_toplevel!) */
        CHECK((st_before[3] & 6u) == 0,
              "Symptom 3A: 2x1 tray placeholder must be deferred (flags=%#llx want shown=0,cfg=0)", st_before[3]);
        CHECK(p_hints(menu1, 0x44) == 0, "deferred 2x1 menu1 has no layer_surface yet");
        CHECK(p_hints(NULL, 0x48) == 1, "deferred 2x1 menu1 must NOT consume tray token (0x48=%d)", p_hints(NULL, 0x48));
        CHECK(p_hints(NULL, 0x40) == used_before, "deferred 2x1 menu1 must NOT call startup_activate (used=%d want %d)",
              p_hints(NULL, 0x40), used_before);
    }

    int mx = want_x >= 100 ? want_x - 100 : 20;
    int my = want_y >= 100 ? want_y - 100 : 20;
    g_track_hwnd = menu1;
    g_inactive_cnt = 0;
    g_killfocus_cnt = 0;
    CHECK(SetWindowPos(menu1, NULL, mx, my, 148, 456, SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED),
          "menu1 SetWindowPos 148x456");
    /* Symptom 3C: immediately after create_layer_role (before event-thread kb_enter), layer_excl_pending == 1 */
    int excl_before_enter = (has_layer && has_wl) ? p_hints(menu1, 0x5E) : -1;
    pump();
    g_track_hwnd = NULL;
    CHECK(g_inactive_cnt == 0, "direct tray layer map must NOT fire WM_ACTIVATE(WA_INACTIVE) (got %d)", g_inactive_cnt);
    CHECK(g_killfocus_cnt == 0, "direct tray layer map must NOT fire WM_KILLFOCUS (got %d)", g_killfocus_cnt);

    int c_m1 = p_hints(menu1, 0x59);
    CHECK((c_m1 & 5) == 5, "menu1 after 148x456 classify=%#x want tray_fits|pending (0x5)", c_m1);
    if (has_layer) {
        CHECK(p_hints(menu1, 0x44) == 1, "menu1 mapped directly as live zwlr_layer_surface_v1");
        if (has_wl) {
            CHECK(p_xembed(menu1, -12, 1, st_after) == 1, "query menu1 state after direct layer map");
            /* No 1x1 xdg_toplevel was ever mapped, so zero replace_surface bounce occurred! */
            CHECK(st_after[1] == st_before[1],
                  "Symptom 3A: direct layer map must have 0 surface replacements (pace_replaced %llu -> %llu)",
                  st_before[1], st_after[1]);
            CHECK(wait_wl_configured(menu1, 2000, st_after) == 1, "direct layer_surface configured");
            /* Symptom 3C: starts EXCLUSIVE (excl_before_enter==1 or KWin already delivered kb_enter) and
             * downgrades to ON_DEMAND (0x5E==0) on kb_enter. */
            if (p_hints(menu1, 10) == 0) {
                CHECK(excl_before_enter == 1, "Symptom 3C: tray layer starts EXCLUSIVE (0x5E=%d)", excl_before_enter);
                CHECK(p_hints(menu1, 12) >= 0, "simulate wl_keyboard.enter on tray layer");
                pump();
            } else {
                CHECK(excl_before_enter == 1 || p_hints(menu1, 0x5E) == 0,
                      "Symptom 3C: KWin focused EXCLUSIVE tray layer and downgraded to ON_DEMAND (before=%d now=%d)",
                      excl_before_enter, p_hints(menu1, 0x5E));
            }
            CHECK(p_hints(menu1, 0x5E) == 0, "Symptom 3C: tray layer downgraded to ON_DEMAND after kb_enter (0x5E=%d)",
                  p_hints(menu1, 0x5E));
            CHECK(p_hints(menu1, 10) == 1, "Symptom 3C: tray layer holds keyboard focus");
            if (p_hints(menu1, 7) == 1) {
                CHECK(p_hints(NULL, 0x40) == used_before + 1,
                      "layer_configure must activate with cross-process SNI token (used=%d want %d)",
                      p_hints(NULL, 0x40), used_before + 1);
                CHECK(p_hints(NULL, 0x48) == 0,
                      "cross-process SNI token must be consumed once (0x48=%d)", p_hints(NULL, 0x48));
            }
        }
    } else if (has_wl) {
        /* Non-layer compositor (Weston): deferred 2x1 maps directly at 148x456 as xdg_toplevel */
        CHECK(wait_wl_configured(menu1, 2000, st_after) == 1, "non-layer menu1 configured at 148x456");
        if (p_hints(menu1, 7) == 1) {
            CHECK(p_hints(NULL, 0x40) == used_before + 1,
                  "non-layer menu1 activated with SNI token (used=%d want %d)", p_hints(NULL, 0x40), used_before + 1);
            CHECK(p_hints(NULL, 0x48) == 0, "non-layer menu1 consumed SNI token (0x48=%d)", p_hints(NULL, 0x48));
        }
    }
    /* Symptom 3C: tt_wl_may_activate() must allow activation during tray_menu_pending() even without token + focus_away */
    if (has_wl) {
        CHECK(p_hints(menu1, 11) >= 0, "simulate wl_keyboard.leave -> focus_away");
        pump();
        CHECK(p_hints(NULL, 0x58) == 1, "tray_menu_pending still active");
        CHECK(p_hints(NULL, 0x5F) == 1, "Symptom 3C: tt_wl_may_activate()==1 while tray_menu_pending() even when focus_away");
    }

    /* Part 4b: Direct Hunt 24 P1 + Symptom 3B regression: tt_wl_layer_update() MUST return true (1) on
     * in-place promotion, replace surface once, AND clear stale held_leave/held_dead so a late async
     * kb_leave(old) cannot fire WM_ACTIVATE(WA_INACTIVE) at the promoted tray menu. */
    if (has_layer && has_wl) {
        /* Map as xdg_toplevel first by adding WS_EX_APPWINDOW (rejected by tray_fits), with custom_frame=1 */
        HWND menu_p1 = CreateWindowExW(steam_ex | WS_EX_APPWINDOW, L"SteamTrayNC1440", L"MenuP1",
                                       steam_style, mx, my, 148, 456, dummy, NULL, hi, NULL);
        CHECK(menu_p1 != NULL, "menu_p1 created");
        ShowWindow(menu_p1, SW_SHOW);
        pump();
        unsigned long long p1_before[4] = { 0 }, p1_after[4] = { 0 };
        CHECK(wait_wl_configured(menu_p1, 2000, p1_before) == 1, "menu_p1 xdg_toplevel configured");
        CHECK(p_hints(menu_p1, 0x44) == 0, "menu_p1 starts as xdg_toplevel (not layer)");
        CHECK(p_hints(menu_p1, 12) >= 0, "simulate wl_keyboard.enter on menu_p1");
        pump();
        /* Seed stale held_leave + held_dead before promotion (simulating KWin async S1 enter/leave race) */
        CHECK(p_hints(menu_p1, 13) == 0, "seed stale held_leave/held_dead on menu_p1");
        /* Remove WS_EX_APPWINDOW without SetWindowPos so tt_wl_layer_update() runs directly via 0x5B */
        SetWindowLongW(menu_p1, GWL_EXSTYLE, (LONG)steam_ex);
        CHECK(p_xembed(menu_p1, -12, 1, p1_before) == 1, "query menu_p1 before 0x5B");
        g_track_hwnd = menu_p1;
        g_inactive_cnt = 0;
        g_killfocus_cnt = 0;
        int lu_ret = p_hints(menu_p1, 0x5B);
        /* Late async kb_leave(NULL/retired S1) arriving after promotion must NOT deactivate menu_p1! */
        p_hints(NULL, 0x4F);
        pump();
        g_track_hwnd = NULL;
        CHECK(lu_ret == 1, "Hunt 24 P1: tt_wl_layer_update() must return true (1) on promotion (got %d)", lu_ret);
        CHECK(p_hints(menu_p1, 0x44) == 1, "menu_p1 promoted to layer_surface by tt_wl_layer_update");
        CHECK(g_inactive_cnt == 0 && g_killfocus_cnt == 0,
              "Symptom 3B: promotion + late kb_leave(S1) fired no focus loss (inact=%d kill=%d)", g_inactive_cnt, g_killfocus_cnt);
        CHECK(p_xembed(menu_p1, -12, 1, p1_after) == 1 && p1_after[0] == p1_before[0] + 1,
              "menu_p1 promotion replaced surface once (%llu -> %llu)", p1_before[0], p1_after[0]);
        DestroyWindow(menu_p1);
        pump();
    }

    /* Part 3b: Pre-sized Steam 0x30068 re-show qualifies immediately */
    HWND menu2 = CreateWindowExW(steam_ex, L"SteamTrayNC1440", L"Menu2",
                                 steam_style, mx, my, 200, 456, dummy, NULL, hi, NULL);
    CHECK(menu2 != NULL, "menu2 created");
    CHECK((p_hints(menu2, 0x59) & 5) == 5, "menu2 pre-sized classify=%#x want 0x5", p_hints(menu2, 0x59));

    /* Part 3c: Classic frameless tray popup (Battle.net style) still qualifies */
    HWND classic = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_LAYERED, L"SteamTrayPlain1440", L"",
                                   WS_POPUP | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
                                   mx, my, 200, 260, dummy, NULL, hi, NULL);
    CHECK(classic != NULL, "classic tray popup created");
    CHECK((p_hints(classic, 0x59) & 5) == 5, "classic tray popup classify=%#x want 0x5", p_hints(classic, 0x59));

    /* Part 3d: Negative controls MUST stay rejected EVEN WHILE tray_menu_pending() == 1 */
    HWND neg_cap = CreateWindowExW(steam_ex, L"SteamTrayPlain1440", L"NegCap",
                                   steam_style, mx, my, 200, 200, dummy, NULL, hi, NULL);
    HWND neg_dlg = CreateWindowExW(WS_EX_TOOLWINDOW, L"SteamTrayPlain1440", L"NegDlg",
                                   WS_POPUP | WS_DLGFRAME, mx, my, 200, 200, dummy, NULL, hi, NULL);
    HWND neg_main = CreateWindowExW(0, L"SteamTrayNC1440", L"NegMain",
                                    steam_style, mx, my, 300, 200, NULL, NULL, hi, NULL);
    HWND neg_thick = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST, L"SteamTrayNC1440", L"NegThick",
                                     WS_POPUP | WS_CAPTION | WS_THICKFRAME, mx, my, 240, 180, NULL, NULL, hi, NULL);
    HWND neg_appwin = CreateWindowExW(steam_ex | WS_EX_APPWINDOW, L"SteamTrayNC1440", L"NegAppWin",
                                      steam_style, mx, my, 200, 200, NULL, NULL, hi, NULL);
    HWND neg_over = CreateWindowExW(0, L"SteamTrayPlain1440", L"NegOver",
                                    WS_OVERLAPPEDWINDOW, mx, my, 300, 200, NULL, NULL, hi, NULL);
    CHECK((p_hints(neg_cap, 0x59) & 5) == 0, "neg_cap rejected while pending (%#x)", p_hints(neg_cap, 0x59));
    CHECK((p_hints(neg_dlg, 0x59) & 5) == 0, "neg_dlg rejected while pending (%#x)", p_hints(neg_dlg, 0x59));
    CHECK((p_hints(neg_main, 0x59) & 5) == 0, "neg_main rejected while pending (%#x)", p_hints(neg_main, 0x59));
    CHECK((p_hints(neg_thick, 0x59) & 5) == 0, "neg_thick rejected while pending (%#x)", p_hints(neg_thick, 0x59));
    CHECK((p_hints(neg_appwin, 0x59) & 5) == 0, "neg_appwin rejected while pending (%#x)", p_hints(neg_appwin, 0x59));
    CHECK((p_hints(neg_over, 0x59) & 5) == 0, "neg_over rejected while pending (%#x)", p_hints(neg_over, 0x59));

    /* Reverse-direction cross-process cursor hint write back to parent */
    CHECK(p_hotplug(6, want_x + 17, want_y + 23) == 1, "post-child cursor hint write");

    DestroyWindow(neg_over);
    DestroyWindow(neg_appwin);
    DestroyWindow(neg_thick);
    DestroyWindow(neg_main);
    DestroyWindow(neg_dlg);
    DestroyWindow(neg_cap);
    DestroyWindow(classic);
    DestroyWindow(menu2);
    DestroyWindow(menu1);
    DestroyWindow(dummy);
    return g_fails ? 1 : 0;
}

int main(int argc, char **argv)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    p_hints   = (hints_t)(void *)GetProcAddress(u32, "TitaniaWlTestHints");
    p_hotplug = (hotplug_t)(void *)GetProcAddress(u32, "TitaniaWlTestHotplug");
    p_xembed  = (xembed_t)(void *)GetProcAddress(u32, "TitaniaXembedTest");
    CHECK(p_hints != NULL && p_hotplug != NULL, "test hooks exported");
    if (!p_hints || !p_hotplug) return 1;

    if (argc >= 2 && strcmp(argv[1], "--pre-child") == 0)
        return run_pre_child(hi);
    if (argc >= 4 && strcmp(argv[1], "--post-child") == 0)
        return run_post_child(hi, atoi(argv[2]), atoi(argv[3]));

    /* 1. Pre-arm child: verifies tray_menu_pending==0, runtime token==0, and note_fits/tray_fits classification */
    DWORD ec1 = spawn_self(argv[0], "--pre-child");
    CHECK(ec1 == 0, "--pre-child exited %lu", (unsigned long)ec1);

    /* 2. Parent simulates steam.exe SNI ProvideXdgActivationToken + ContextMenu(x, y): cursor hint + deadline + token */
    int sw = GetSystemMetrics(SM_CXSCREEN);
    int sh = GetSystemMetrics(SM_CYSCREEN);
    int hx = sw > 500 ? 420 : (sw > 40 ? sw / 2 : 10);
    int hy = sh > 400 ? 310 : (sh > 40 ? sh / 2 : 10);
    CHECK(p_hotplug(6, hx, hy) == 1, "parent TitaniaWlTestHotplug(6, %d, %d)", hx, hy);
    POINT pt = { -1, -1 };
    CHECK(GetCursorPos(&pt) && pt.x == hx && pt.y == hy,
          "parent GetCursorPos=(%ld,%ld) want (%d,%d)", (long)pt.x, (long)pt.y, hx, hy);
    CHECK(p_hints(NULL, 0x57) == 1, "parent tt_wl_note_tray_menu()");
    CHECK(p_hints(NULL, 0x58) == 1, "parent tray_menu_pending == 1");
    CHECK(p_hints(NULL, 0x5A) == 1, "parent tt_wl_set_tray_activation_token()");
    CHECK(p_hints(NULL, 0x48) == 1, "parent runtime tray token == 1");
    CHECK(p_hints(NULL, 0x41) == 1, "parent activation token unused == 1");

    /* 3. Post-arm child (simulating steamwebhelper.exe): sees cursor hint, tray deadline, SNI token & promotion */
    char args[64];
    snprintf(args, sizeof args, "--post-child %d %d", hx, hy);
    DWORD ec2 = spawn_self(argv[0], args);
    CHECK(ec2 == 0, "--post-child exited %lu", (unsigned long)ec2);

    /* 4. Parent verifies cross-process token consumption (on KWin) & explicit expire hook (0x49) */
    if (p_hints(NULL, 0x45) == 1) {
        /* If compositor had xdg_activation_v1, child's layer_configure already consumed the shared token */
        int rem = p_hints(NULL, 0x48);
        if (rem == 0) CHECK(p_hints(NULL, 0x41) == 0, "consumed cross-process token also clears 0x41");
    }
    CHECK(p_hints(NULL, 0x5A) == 1, "parent re-publish tray token");
    CHECK(p_hints(NULL, 0x48) == 1, "parent sees re-published tray token");
    p_hints(NULL, 0x49);
    CHECK(p_hints(NULL, 0x48) == 0, "0x49 force-expires shared tray token");

    /* 5. Parent (already SHM-initialized) sees child's reverse cursor hint via cur_seq bump */
    int rx = hx + 17 < sw ? hx + 17 : sw - 1;
    int ry = hy + 23 < sh ? hy + 23 : sh - 1;
    POINT pt2 = { -1, -1 };
    CHECK(GetCursorPos(&pt2) && pt2.x == rx && pt2.y == ry,
          "parent observed child cursor hint (%ld,%ld) want (%d,%d)", (long)pt2.x, (long)pt2.y, rx, ry);

    if (g_fails) {
        printf("TEST_STEAM_TRAY_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_STEAM_TRAY_1440 OK\n");
    return 0;
}
