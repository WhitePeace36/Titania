/*
 * End-to-end regression & general-behavior contract test for DayZ Launcher (AppID 221100):
 *   1. App-initiated minimize/restore round-trips (4 GlowWindow shadow popups + owned dialog +
 *      owned tooltip + already-hidden popup + child-control-owned popup + swallow-WM_SHOWWINDOW
 *      popup + created-minimized WS_MINIMIZE|WS_VISIBLE owner):
 *        - ShowWindow(owner, SW_MINIMIZE) delivers WM_SHOWWINDOW(FALSE, SW_PARENTCLOSING) once
 *          (no duplicate WM_SHOWWINDOW(FALSE, 0)), hides owned popups, and unmaps ALL Wayland
 *          xdg_popups (even when WndProc swallows WM_SHOWWINDOW).
 *        - Updates (ULWI / SetWindowPos / ShowWindow(SW_SHOWNA)) while owner is minimized never
 *          re-map child popups; explicit ShowWindow(SW_SHOWNA) clears hidden_by_owner.
 *        - Restore (SW_RESTORE, SW_SHOWMINNOACTIVE->SW_SHOWNORMAL, SW_MINIMIZE->SW_SHOWMAXIMIZED
 *          ->SW_RESTORE, SC_MINIMIZE->SC_RESTORE) restores owner rect from (-32000,-32000) and
 *          re-maps child popups at exact owner-relative xdg_positioner coordinates.
 *        - Active owned popup on owner SW_MINIMIZE activates the next top-level window.
 *        - The click-through shadows are wl_subsurfaces of the owner (0x4A bits 0x35) at negative offsets
 *          (0x55) that leave the owner's xdg_surface geometry (0x56) alone; a shown one (s_swallow) stays
 *          attached across SW_MINIMIZE with its place frozen against the owner's (-32000,-32000) rect.
 *   2. Compositor-initiated minimize/unminimize (xdg_wm_base v6 XDG_TOPLEVEL_STATE_SUSPENDED), also
 *      dropped and re-sent for KWin's task bar preview of a minimized window:
 *        - xdg_popups (tooltip) unmap and remap; shadow subsurfaces stay attached at their place (no
 *          separate fade, never shown on the desktop) without faking Win32 IsIconic/IsWindowVisible.
 *        - While the owner is minimized in Win32, an un-suspend maps nothing.
 *   3. Clickable owned borderless WPF <Popup>/<ContextMenu>/<ComboBox> dropdown ("Play without mods"):
 *        - Routed to non-grabbing clickable xdg_popup (created while owner visible, pre-created at
 *          0x0 and promoted via SetWindowPos(SWP_SHOWWINDOW|SWP_NOACTIVATE), and nested submenu)
 *          at exact owner-relative (x, y) even past owner bottom edge (NOT centered toplevel!),
 *          input_rects == -1, WindowFromPoint + WM_LBUTTONDOWN without stealing active window,
 *          repositionable, unmapped on minimize/suspend and remapped on restore/un-suspend.
 *        - Negative controls: owned #32770 dialog, framed/caption/thickframe/dlgmodal/appwindow
 *          owned popups, unowned tool/noactivate popup, and hidden-owner tray menu stay non-popup.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test_hooks.h"

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    DWORD cbSize;
    HDC hdcDst;
    const POINT *pptDst;
    const SIZE *psize;
    HDC hdcSrc;
    const POINT *pptSrc;
    COLORREF crKey;
    const BLENDFUNCTION *pblend;
    DWORD dwFlags;
    const RECT *prcDirty;
} ULW_INFO_;

typedef BOOL (WINAPI *ulwi_t)(HWND, const ULW_INFO_ *);
typedef BOOL (WINAPI *compose_t)(HWND, int, int, DWORD *, DWORD *, int *);
typedef int  (WINAPI *hints_t)(HWND, int);

/* 0x4A bits: 1 is_popup, 2 xdg_popup, 4 configured, 0x10 is_subsurface, 0x20 wl_subsurface alive */
#define SUB_MAPPED   0x35
#define SUB_UNMAPPED 0x11
#define XDG_MAPPED   0x07

static ulwi_t    p_ulwi;
static compose_t p_compose;
static hints_t   p_hints;

typedef struct {
    int hide_parent;
    int show_parent;
    int hide_zero;
    int show_zero;
    int lbutton_down;
} WinLog;

static HWND g_min_create_shadow = NULL;

typedef struct {
    HANDLE ready, go, done;
    HWND win;
    HWND focus_after;
} XThreadMinCtx;

static DWORD WINAPI xthread_min_worker(void *arg)
{
    XThreadMinCtx *c = (XThreadMinCtx *)arg;
    HINSTANCE hi = GetModuleHandleW(NULL);
    c->win = CreateWindowExW(0, L"DayZPopLogCls", L"BgMinW", WS_OVERLAPPEDWINDOW,
                             40, 40, 120, 100, NULL, NULL, hi, NULL);
    ShowWindow(c->win, SW_SHOWNOACTIVATE);
    SetFocus(c->win);
    SetEvent(c->ready);
    while (WaitForSingleObject(c->go, 0) != WAIT_OBJECT_0) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        MsgWaitForMultipleObjects(1, &c->go, FALSE, 20, QS_ALLINPUT);
    }
    {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
    c->focus_after = GetFocus();
    DestroyWindow(c->win);
    SetEvent(c->done);
    return 0;
}

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static void pump_ms(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        pump();
        DWORD now = GetTickCount();
        if ((int)(end - now) <= 0) break;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
}

static BOOL wait_popup_bits(HWND h, int mask, int want, DWORD timeout_ms)
{
    DWORD end = GetTickCount() + timeout_ms;
    for (;;) {
        pump();
        int v = p_hints ? p_hints(h, 0x4A) : -1;
        if (v >= 0 && (v & mask) == want) return TRUE;
        if ((int)(end - GetTickCount()) <= 0) return FALSE;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
}

static void get_popup_pos(HWND h, int *x_out, int *y_out)
{
    int packed = p_hints ? p_hints(h, 0x55) : 0;
    *x_out = (short)(packed & 0xFFFF);
    *y_out = (short)((packed >> 16) & 0xFFFF);
}

static HDC make_dib32(int w, int h, DWORD **bits_out, HBITMAP *bm_out)
{
    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    DWORD *bits = NULL;
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    if (bm && bits) SelectObject(dc, bm);
    *bits_out = bits;
    *bm_out = bm;
    return dc;
}

static LRESULT CALLBACK log_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    WinLog *log = (WinLog *)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (log) {
        if (msg == WM_SHOWWINDOW) {
            if (!wp && lp == SW_PARENTCLOSING) log->hide_parent++;
            else if (wp && lp == SW_PARENTOPENING) log->show_parent++;
            else if (!wp && lp == 0) log->hide_zero++;
            else if (wp && lp == 0) log->show_zero++;
        } else if (msg == WM_LBUTTONDOWN) {
            log->lbutton_down++;
        }
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static LRESULT CALLBACK swallow_show_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_SHOWWINDOW) {
        WinLog *log = (WinLog *)GetWindowLongPtrW(h, GWLP_USERDATA);
        if (log) {
            if (!wp && lp == SW_PARENTCLOSING) log->hide_parent++;
            else if (wp && lp == SW_PARENTOPENING) log->show_parent++;
        }
        return 0; /* intentionally swallow WM_SHOWWINDOW without calling DefWindowProcW */
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static LRESULT CALLBACK min_create_owner_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_CREATE) {
        HINSTANCE hi = GetModuleHandleW(NULL);
        g_min_create_shadow = CreateWindowExW(
            WS_EX_LAYERED | WS_EX_TRANSPARENT, L"DayZPopLogCls", L"",
            WS_POPUP | WS_CLIPCHILDREN | WS_DISABLED | WS_VISIBLE,
            64, 64, 240, 16, h, NULL, hi, NULL);
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void owner_surface_origin(HWND owner, int *sx, int *sy)
{
    POINT pt = { 0, 0 };
    ClientToScreen(owner, &pt);
    *sx = pt.x;
    *sy = pt.y;
}

static void test_minimize_restore_and_suspend(HINSTANCE hi, BOOL have_wl)
{
    const int OX = 80, OY = 80, OW = 240, OH = 180;
    HWND owner = CreateWindowExW(
        WS_EX_APPWINDOW | WS_EX_WINDOWEDGE, L"DayZPopLogCls", L"DayZMinOwner",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        OX, OY, OW, OH, NULL, NULL, hi, NULL);
    CHECK(owner != NULL, "CreateWindowExW owner");
    ShowWindow(owner, SW_SHOWNORMAL);
    pump_ms(have_wl ? 80 : 10);

    RECT or0 = { 0 };
    CHECK(GetWindowRect(owner, &or0), "GetWindowRect owner initial");
    int ox0 = or0.left, oy0 = or0.top;
    int sox0 = ox0, soy0 = oy0;
    owner_surface_origin(owner, &sox0, &soy0);
    int ncx = sox0 - ox0, ncy = soy0 - oy0;

    /* 4 GlowWindow shadows around all 4 sides */
    const int s_rel[4][4] = {
        { -16, -16, OW + 32, 16 },
        { -16, OH,  OW + 32, 16 },
        { -16, -16, 16,      OH + 32 },
        { OW,  -16, 16,      OH + 32 },
    };
    HWND shadows[4];
    WinLog slogs[4];
    memset(slogs, 0, sizeof slogs);
    for (int i = 0; i < 4; i++) {
        shadows[i] = CreateWindowExW(
            WS_EX_LAYERED | WS_EX_TRANSPARENT, L"DayZPopLogCls", L"",
            WS_POPUP | WS_CLIPCHILDREN | WS_DISABLED,
            ox0 + s_rel[i][0], oy0 + s_rel[i][1], s_rel[i][2], s_rel[i][3],
            owner, NULL, hi, NULL);
        CHECK(shadows[i] != NULL, "shadow[%d] created", i);
        SetWindowLongPtrW(shadows[i], GWLP_USERDATA, (LONG_PTR)&slogs[i]);
        ShowWindow(shadows[i], SW_SHOWNOACTIVATE);
    }

    /* Owned popup dialog (framed -> toplevel + ShowOwnedPopups), owned tooltip, already-hidden popup,
     * child-control-owned popup, and custom WndProc swallowing WM_SHOWWINDOW */
    WinLog dlg_log = { 0 }, hid_log = { 0 }, ctl_pop_log = { 0 }, swal_log = { 0 };
    HWND owned_dlg = CreateWindowExW(0, L"DayZPopLogCls", L"OwnedDlg",
        WS_POPUP | WS_CAPTION | WS_SYSMENU, ox0 + 20, oy0 + 20, 140, 80, owner, NULL, hi, NULL);
    SetWindowLongPtrW(owned_dlg, GWLP_USERDATA, (LONG_PTR)&dlg_log);
    ShowWindow(owned_dlg, SW_SHOWNOACTIVATE);

    InitCommonControls();
    HWND tip = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"tooltips_class32", L"Tip",
        WS_POPUP, ox0 + 10, oy0 + 10, 90, 24, owner, NULL, hi, NULL);
    CHECK(tip != NULL, "tooltip created");
    ShowWindow(tip, SW_SHOWNOACTIVATE);

    HWND already_hid = CreateWindowExW(0, L"DayZPopLogCls", L"AlreadyHid",
        WS_POPUP | WS_CAPTION, ox0 + 30, oy0 + 30, 100, 60, owner, NULL, hi, NULL);
    SetWindowLongPtrW(already_hid, GWLP_USERDATA, (LONG_PTR)&hid_log);

    HWND child_ctl = CreateWindowExW(0, L"BUTTON", L"Btn", WS_CHILD | WS_VISIBLE,
        10, 10, 60, 24, owner, NULL, hi, NULL);
    HWND ctl_owned = CreateWindowExW(0, L"DayZPopLogCls", L"CtlOwned",
        WS_POPUP | WS_CAPTION, ox0 + 40, oy0 + 40, 100, 60, child_ctl, NULL, hi, NULL);
    SetWindowLongPtrW(ctl_owned, GWLP_USERDATA, (LONG_PTR)&ctl_pop_log);
    ShowWindow(ctl_owned, SW_SHOWNOACTIVATE);

    HWND s_swallow = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TRANSPARENT, L"DayZPopSwallowCls", L"",
        WS_POPUP | WS_CLIPCHILDREN | WS_DISABLED,
        ox0 + 8, oy0 - 12, 120, 12, owner, NULL, hi, NULL);
    SetWindowLongPtrW(s_swallow, GWLP_USERDATA, (LONG_PTR)&swal_log);
    ShowWindow(s_swallow, SW_SHOWNOACTIVATE);

    int geom0 = have_wl && p_hints ? p_hints(owner, 0x56) : 0;
    if (have_wl && p_hints) {
        for (int i = 0; i < 4; i++) {
            CHECK(wait_popup_bits(shadows[i], 0x37, SUB_MAPPED, 2000), "shadow[%d] attached initially (bits=%#x)", i, p_hints(shadows[i], 0x4A));
            int px = 0, py = 0;
            get_popup_pos(shadows[i], &px, &py);
            CHECK(px == s_rel[i][0] - ncx && py == s_rel[i][1] - ncy, "shadow[%d] init pos=(%d,%d) want (%d,%d)",
                  i, px, py, s_rel[i][0] - ncx, s_rel[i][1] - ncy);
        }
        CHECK(wait_popup_bits(tip, 0x37, XDG_MAPPED, 2000), "tip mapped initially as xdg_popup (bits=%#x)", p_hints(tip, 0x4A));
        CHECK(wait_popup_bits(s_swallow, 0x37, SUB_MAPPED, 2000), "s_swallow attached initially (bits=%#x)", p_hints(s_swallow, 0x4A));
        int geom = p_hints(owner, 0x56);
        CHECK(geom0 > 0 && geom == geom0, "owner xdg geometry %#x unchanged by shadows past its edges (before %#x)", geom, geom0);
    }

    /* Reset counters before SW_MINIMIZE */
    memset(slogs, 0, sizeof slogs);
    memset(&dlg_log, 0, sizeof dlg_log);
    memset(&hid_log, 0, sizeof hid_log);
    memset(&ctl_pop_log, 0, sizeof ctl_pop_log);
    memset(&swal_log, 0, sizeof swal_log);

    /* 1a. App-initiated SW_MINIMIZE */
    ShowWindow(owner, SW_MINIMIZE);
    pump_ms(have_wl ? 60 : 5);
    CHECK(IsIconic(owner), "owner is iconic after SW_MINIMIZE");
    for (int i = 0; i < 4; i++) {
        CHECK(!IsWindowVisible(shadows[i]), "shadow[%d] Win32 hidden on owner SW_MINIMIZE", i);
        CHECK(slogs[i].hide_parent == 1 && slogs[i].hide_zero == 0,
              "shadow[%d] WM_SHOWWINDOW hide_parent=%d hide_zero=%d want 1/0", i, slogs[i].hide_parent, slogs[i].hide_zero);
        if (have_wl && p_hints)
            CHECK(wait_popup_bits(shadows[i], 0x37, SUB_UNMAPPED, 1500), "shadow[%d] detached on SW_MINIMIZE (bits=%#x)", i, p_hints(shadows[i], 0x4A));
    }
    CHECK(!IsWindowVisible(owned_dlg) && dlg_log.hide_parent == 1 && dlg_log.hide_zero == 0,
          "owned_dlg hidden once by SW_PARENTCLOSING (%d/%d)", dlg_log.hide_parent, dlg_log.hide_zero);
    CHECK(!IsWindowVisible(tip), "tip hidden on owner SW_MINIMIZE");
    CHECK(!IsWindowVisible(already_hid) && hid_log.hide_parent == 0, "already_hid untouched on minimize");
    CHECK(!IsWindowVisible(ctl_owned) && ctl_pop_log.hide_parent == 1 && ctl_pop_log.hide_zero == 0,
          "child-control-owned popup hidden via GA_ROOT (%d/%d)", ctl_pop_log.hide_parent, ctl_pop_log.hide_zero);
    /* Custom WndProc swallowing WM_SHOWWINDOW stays Win32 visible: its subsurface stays part of the minimized owner */
    CHECK(IsWindowVisible(s_swallow) && swal_log.hide_parent == 1, "s_swallow stayed Win32 visible");
    if (have_wl && p_hints) {
        CHECK(wait_popup_bits(tip, 3, 1, 1500), "tip unmapped on SW_MINIMIZE (bits=%#x)", p_hints(tip, 0x4A));
        CHECK((p_hints(s_swallow, 0x4A) & 0x37) == SUB_MAPPED, "s_swallow stays attached to the minimized owner (bits=%#x)", p_hints(s_swallow, 0x4A));
    }

    /* 1b. Updates while owner is minimized (ULWI, SetWindowPos, explicit ShowWindow(SW_SHOWNA)) must NOT re-map */
    DWORD *bits = NULL; HBITMAP bm = NULL;
    HDC sdc = make_dib32(120, 12, &bits, &bm);
    for (int i = 0; i < 120 * 12; i++) bits[i] = 0x80202020u;
    POINT dpt = { ox0 + 8, oy0 - 12 }, spt = { 0, 0 };
    SIZE sz = { 120, 12 };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    RECT drc = { 0, 0, 120, 12 };
    ULW_INFO_ u = { sizeof(u), NULL, &dpt, &sz, sdc, &spt, 0, &bf, ULW_ALPHA, &drc };
    CHECK(p_ulwi(s_swallow, &u), "ULWI on s_swallow while owner minimized");
    CHECK(SetWindowPos(s_swallow, NULL, ox0 + 8, oy0 - 12, 120, 12, SWP_NOZORDER | SWP_NOACTIVATE), "SWP on s_swallow while minimized");
    /* Explicitly re-showing shadows[0] while owner is minimized clears hidden_by_owner, yet Wayland keeps it unmapped */
    ShowWindow(shadows[0], SW_SHOWNA);
    pump_ms(have_wl ? 50 : 5);
    CHECK(IsWindowVisible(shadows[0]), "shadows[0] explicitly shown while owner minimized");
    if (have_wl && p_hints) {
        int sx = 0, sy = 0;
        get_popup_pos(s_swallow, &sx, &sy);
        CHECK((p_hints(s_swallow, 0x4A) & 0x37) == SUB_MAPPED && sx == 8 - ncx && sy == -12 - ncy,
              "s_swallow keeps its place after ULWI+SWP while the owner is at -32000 (bits=%#x pos=(%d,%d) want (%d,%d))",
              p_hints(s_swallow, 0x4A), sx, sy, 8 - ncx, -12 - ncy);
        CHECK((p_hints(shadows[0], 0x4A) & 0x37) == SUB_UNMAPPED, "shadows[0] stays detached after SW_SHOWNA while minimized (bits=%#x)", p_hints(shadows[0], 0x4A));
        /* KWin's task bar preview of the minimized owner drops and re-sends SUSPENDED: nothing maps while IsIconic */
        CHECK(p_hints(owner, 0x53) == 1 && p_hints(owner, 0x54) == 0, "SUSPENDED toggle while iconic");
        pump_ms(40);
        CHECK(IsIconic(owner), "still iconic after the SUSPENDED toggle");
        for (int i = 0; i < 4; i++)
            CHECK((p_hints(shadows[i], 0x4A) & 0x37) == SUB_UNMAPPED, "shadow[%d] stays detached on un-suspend while iconic (bits=%#x)", i, p_hints(shadows[i], 0x4A));
        CHECK((p_hints(tip, 0x4A) & 3) == 1, "tip stays unmapped on un-suspend while iconic (bits=%#x)", p_hints(tip, 0x4A));
        get_popup_pos(s_swallow, &sx, &sy);
        CHECK((p_hints(s_swallow, 0x4A) & 0x37) == SUB_MAPPED && sx == 8 - ncx && sy == -12 - ncy,
              "s_swallow stays attached in place across the toggle (bits=%#x pos=(%d,%d))", p_hints(s_swallow, 0x4A), sx, sy);
    }

    /* 1c. SW_RESTORE restores owner rect from (-32000,-32000) and re-maps ALL popups at exact owner-relative coords */
    ShowWindow(owner, SW_RESTORE);
    pump_ms(have_wl ? 80 : 5);
    CHECK(!IsIconic(owner), "owner restored from SW_MINIMIZE");
    RECT or1 = { 0 };
    CHECK(GetWindowRect(owner, &or1) && or1.left == ox0 && or1.top == oy0,
          "owner rect restored (%ld,%ld) want (%d,%d)", (long)or1.left, (long)or1.top, ox0, oy0);
    CHECK(slogs[0].show_parent == 0, "shadows[0] cleared hidden_by_owner on explicit SW_SHOWNA (show_parent=%d)", slogs[0].show_parent);
    for (int i = 1; i < 4; i++) {
        CHECK(IsWindowVisible(shadows[i]), "shadow[%d] restored visible", i);
        CHECK(slogs[i].show_parent == 1 && slogs[i].show_zero == 0,
              "shadow[%d] WM_SHOWWINDOW show_parent=%d show_zero=%d want 1/0", i, slogs[i].show_parent, slogs[i].show_zero);
    }
    CHECK(IsWindowVisible(owned_dlg) && dlg_log.show_parent == 1 && dlg_log.show_zero == 0, "owned_dlg restored once");
    CHECK(IsWindowVisible(tip), "tip restored visible");
    CHECK(!IsWindowVisible(already_hid) && hid_log.show_parent == 0, "already_hid stays hidden after restore");
    CHECK(IsWindowVisible(ctl_owned) && ctl_pop_log.show_parent == 1, "ctl_owned restored visible");
    if (have_wl && p_hints) {
        for (int i = 0; i < 4; i++) {
            CHECK(wait_popup_bits(shadows[i], 0x37, SUB_MAPPED, 2000), "shadow[%d] re-attached on SW_RESTORE (bits=%#x)", i, p_hints(shadows[i], 0x4A));
            int px = 0, py = 0;
            get_popup_pos(shadows[i], &px, &py);
            CHECK(px == s_rel[i][0] - ncx && py == s_rel[i][1] - ncy, "shadow[%d] restored pos=(%d,%d) want (%d,%d)",
                  i, px, py, s_rel[i][0] - ncx, s_rel[i][1] - ncy);
            if (p_compose) {
                DWORD a = 0, m = 0; int r = -2;
                CHECK(p_compose(shadows[i], 0, 0, &a, &m, &r) && r == 0, "shadow[%d] input_rects=%d want 0", i, r);
            }
        }
        CHECK(wait_popup_bits(tip, 0x37, XDG_MAPPED, 2000), "tip remapped on SW_RESTORE (bits=%#x)", p_hints(tip, 0x4A));
        CHECK(wait_popup_bits(s_swallow, 0x37, SUB_MAPPED, 2000), "s_swallow attached on SW_RESTORE (bits=%#x)", p_hints(s_swallow, 0x4A));
        int sx = 0, sy = 0;
        get_popup_pos(s_swallow, &sx, &sy);
        CHECK(sx == 8 - ncx && sy == -12 - ncy, "s_swallow restored pos=(%d,%d) want (%d,%d)", sx, sy, 8 - ncx, -12 - ncy);
    }

    /* 1d. SW_SHOWMINNOACTIVE -> SW_SHOWNORMAL, SW_MINIMIZE -> SW_SHOWMAXIMIZED -> SW_RESTORE, SC_MINIMIZE -> SC_RESTORE */
    ShowWindow(owner, SW_SHOWMINNOACTIVE);
    if (have_wl && p_hints)
        CHECK(wait_popup_bits(shadows[1], 3, 1, 1500), "shadow unmapped on SW_SHOWMINNOACTIVE");
    ShowWindow(owner, SW_SHOWNORMAL);
    CHECK(!IsIconic(owner) && IsWindowVisible(shadows[1]), "restored via SW_SHOWNORMAL");
    if (have_wl && p_hints)
        CHECK(wait_popup_bits(shadows[1], 0x37, SUB_MAPPED, 2000), "shadow remapped on SW_SHOWNORMAL");

    ShowWindow(owner, SW_MINIMIZE);
    if (have_wl && p_hints)
        CHECK(wait_popup_bits(shadows[1], 3, 1, 1500), "shadow unmapped before SW_SHOWMAXIMIZED");
    ShowWindow(owner, SW_SHOWMAXIMIZED);
    CHECK(!IsIconic(owner) && IsZoomed(owner) && IsWindowVisible(shadows[1]), "restored directly to SW_SHOWMAXIMIZED");
    if (have_wl && p_hints)
        CHECK(wait_popup_bits(shadows[1], 0x37, SUB_MAPPED, 2000), "shadow remapped on SW_SHOWMAXIMIZED (bits=%#x)", p_hints(shadows[1], 0x4A));
    ShowWindow(owner, SW_RESTORE);
    pump_ms(have_wl ? 60 : 5);
    CHECK(!IsZoomed(owner) && !IsIconic(owner) && IsWindowVisible(shadows[1]), "SW_RESTORE from maximized");
    if (have_wl && p_hints)
        CHECK(wait_popup_bits(shadows[1], 0x37, SUB_MAPPED, 2000), "shadow still mapped after SW_RESTORE from max");

    SendMessageW(owner, WM_SYSCOMMAND, SC_MINIMIZE, 0);
    CHECK(IsIconic(owner) && !IsWindowVisible(shadows[1]), "SC_MINIMIZE hid shadow");
    if (have_wl && p_hints)
        CHECK(wait_popup_bits(shadows[1], 3, 1, 1500), "shadow unmapped on SC_MINIMIZE");
    SendMessageW(owner, WM_SYSCOMMAND, SC_RESTORE, 0);
    CHECK(!IsIconic(owner) && IsWindowVisible(shadows[1]), "SC_RESTORE restored shadow");
    if (have_wl && p_hints)
        CHECK(wait_popup_bits(shadows[1], 0x37, SUB_MAPPED, 2000), "shadow remapped on SC_RESTORE");

    /* 2. Compositor-initiated minimize/unminimize (XDG_TOPLEVEL_STATE_SUSPENDED via test hook), twice: KWin's
     *    task bar preview drops SUSPENDED while hovered and re-sends it after.
     *    Also pin: (a) a layered click-through tooltips_class32 stays xdg_popup (never a subsurface), and
     *    (b) an xdg_popup owned by a kept shadow subsurface unmaps on SUSPENDED and remaps on un-suspend. */
    if (have_wl && p_hints) {
        HWND layered_tip = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED | WS_EX_TRANSPARENT,
            L"tooltips_class32", L"LayeredTip", WS_POPUP, ox0 + 16, oy0 + 16, 90, 24, owner, NULL, hi, NULL);
        HWND tip_on_shadow = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            L"tooltips_class32", L"ShadowTip", WS_POPUP, ox0 + 24, oy0 + 24, 90, 24, shadows[0], NULL, hi, NULL);
        CHECK(layered_tip && tip_on_shadow, "layered_tip + tip_on_shadow created");
        ShowWindow(layered_tip, SW_SHOWNOACTIVATE);
        ShowWindow(tip_on_shadow, SW_SHOWNOACTIVATE);
        CHECK(wait_popup_bits(layered_tip, 0x37, XDG_MAPPED, 2000), "layered click-through tooltip stays xdg_popup (bits=%#x)", p_hints(layered_tip, 0x4A));
        CHECK(wait_popup_bits(tip_on_shadow, 0x37, XDG_MAPPED, 2000), "tooltip owned by shadow subsurface maps as xdg_popup (bits=%#x)", p_hints(tip_on_shadow, 0x4A));

        CHECK(p_hints(owner, 0x52) == 0, "owner initially unsuspended");
        for (int round = 0; round < 2; round++) {
            CHECK(p_hints(owner, 0x53) == 1, "simulate compositor SUSPENDED=true");
            CHECK(!IsIconic(owner), "compositor SUSPENDED must NOT fake Win32 IsIconic");
            CHECK(wait_popup_bits(tip, 3, 1, 1500), "tip unmapped on SUSPENDED (bits=%#x)", p_hints(tip, 0x4A));
            CHECK(wait_popup_bits(layered_tip, 3, 1, 1500), "layered_tip unmapped on SUSPENDED (bits=%#x)", p_hints(layered_tip, 0x4A));
            CHECK(wait_popup_bits(tip_on_shadow, 3, 1, 1500), "tip_on_shadow unmapped on SUSPENDED (bits=%#x)", p_hints(tip_on_shadow, 0x4A));
            for (int i = 0; i < 4; i++) {
                CHECK(IsWindowVisible(shadows[i]), "compositor SUSPENDED must NOT fake Win32 !IsWindowVisible");
                CHECK((p_hints(shadows[i], 0x4A) & 0x37) == SUB_MAPPED, "shadow[%d] stays attached on SUSPENDED (bits=%#x)", i, p_hints(shadows[i], 0x4A));
            }
            CHECK((p_hints(s_swallow, 0x4A) & 0x37) == SUB_MAPPED, "s_swallow stays attached on SUSPENDED");
            /* ULW while suspended keeps it attached */
            CHECK(p_ulwi(s_swallow, &u), "ULWI while suspended");
            pump_ms(40);
            CHECK((p_hints(s_swallow, 0x4A) & 0x37) == SUB_MAPPED, "s_swallow stays attached after ULWI while suspended");

            CHECK(p_hints(owner, 0x54) == 0, "simulate compositor SUSPENDED=false");
            CHECK(wait_popup_bits(tip, 0x37, XDG_MAPPED, 2000), "tip remapped on un-suspend (bits=%#x)", p_hints(tip, 0x4A));
            CHECK(wait_popup_bits(layered_tip, 0x37, XDG_MAPPED, 2000), "layered_tip remapped on un-suspend (bits=%#x)", p_hints(layered_tip, 0x4A));
            CHECK(wait_popup_bits(tip_on_shadow, 0x37, XDG_MAPPED, 2000), "tip_on_shadow remapped on un-suspend (bits=%#x)", p_hints(tip_on_shadow, 0x4A));
            for (int i = 0; i < 4; i++) {
                CHECK((p_hints(shadows[i], 0x4A) & 0x37) == SUB_MAPPED, "shadow[%d] attached on un-suspend (bits=%#x)", i, p_hints(shadows[i], 0x4A));
                int px = 0, py = 0;
                get_popup_pos(shadows[i], &px, &py);
                CHECK(px == s_rel[i][0] - ncx && py == s_rel[i][1] - ncy, "shadow[%d] un-suspend pos=(%d,%d) want (%d,%d)",
                      i, px, py, s_rel[i][0] - ncx, s_rel[i][1] - ncy);
            }
            CHECK((p_hints(s_swallow, 0x4A) & 0x37) == SUB_MAPPED, "s_swallow attached on un-suspend");
        }
        DestroyWindow(tip_on_shadow);
        DestroyWindow(layered_tip);
    }

    DestroyWindow(owner);
    DeleteObject(bm);
    DeleteDC(sdc);
    pump_ms(have_wl ? 40 : 5);

    /* 3. Created-minimized (WS_MINIMIZE | WS_VISIBLE) with WM_CREATE-time WS_VISIBLE shadow */
    g_min_create_shadow = NULL;
    HWND min_owner = CreateWindowExW(0, L"DayZMinCreateCls", L"MinCreateOwner",
        WS_OVERLAPPEDWINDOW | WS_MINIMIZE | WS_VISIBLE,
        100, 100, 220, 160, NULL, NULL, hi, NULL);
    CHECK(min_owner != NULL && g_min_create_shadow != NULL, "WS_MINIMIZE|WS_VISIBLE owner + WM_CREATE shadow created");
    pump_ms(have_wl ? 80 : 10);
    CHECK(IsIconic(min_owner), "min_owner starts iconic");
    if (have_wl && p_hints) {
        CHECK((p_hints(g_min_create_shadow, 0x4A) & 0x37) == SUB_UNMAPPED,
              "WS_MINIMIZE owner shadow stays detached (bits=%#x)", p_hints(g_min_create_shadow, 0x4A));
    }
    ShowWindow(min_owner, SW_RESTORE);
    pump_ms(have_wl ? 80 : 5);
    CHECK(!IsIconic(min_owner) && IsWindowVisible(g_min_create_shadow), "min_owner + shadow restored");
    if (have_wl && p_hints) {
        CHECK(wait_popup_bits(g_min_create_shadow, 0x37, SUB_MAPPED, 2000),
              "min_owner shadow attaches after SW_RESTORE (bits=%#x)", p_hints(g_min_create_shadow, 0x4A));
        RECT sr = { 0 };
        GetWindowRect(g_min_create_shadow, &sr);
        POINT o = { 0, 0 };
        ClientToScreen(min_owner, &o);
        int px = 0, py = 0;
        get_popup_pos(g_min_create_shadow, &px, &py);
        CHECK(px == sr.left - o.x && py == sr.top - o.y, "min_owner shadow pos (%d,%d) want (%ld,%ld)", px, py, sr.left - o.x, sr.top - o.y);
    }
    DestroyWindow(min_owner);
    pump_ms(have_wl ? 40 : 5);

    /* 4. Active owned popup on owner SW_MINIMIZE must preserve owned_active -> activates p2 */
    HWND p1 = CreateWindowExW(0, L"DayZPopLogCls", L"P1", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 20, 120, 100, NULL, NULL, hi, NULL);
    HWND p2 = CreateWindowExW(0, L"DayZPopLogCls", L"P2", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 160, 20, 120, 100, NULL, NULL, hi, NULL);
    HWND apop = CreateWindowExW(0, L"DayZPopLogCls", L"APop", WS_POPUP | WS_VISIBLE, 30, 30, 60, 60, p1, NULL, hi, NULL);
    SetActiveWindow(apop);
    ShowWindow(p1, SW_MINIMIZE);
    CHECK(!IsWindowVisible(apop), "active owned popup hidden on owner SW_MINIMIZE");
    CHECK(GetActiveWindow() == p2, "owner SW_MINIMIZE while owned popup active activates p2 (got=%p want=%p)",
          (void *)GetActiveWindow(), (void *)p2);
    DestroyWindow(p1);
    DestroyWindow(p2);

    /* 4b. Background / !fg_allowed (desktop_fg, or KWin focus_away after minimize) thread-local active transitions:
     * SW_MINIMIZE with active owned popup, SW_HIDE, SetParent to child, and DestroyWindow must advance
     * GetActiveWindow() locally without stealing global GetForegroundWindow(). */
    HWND bp1 = CreateWindowExW(0, L"DayZPopLogCls", L"BP1", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 20, 120, 100, NULL, NULL, hi, NULL);
    HWND bp2 = CreateWindowExW(0, L"DayZPopLogCls", L"BP2", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 160, 20, 120, 100, NULL, NULL, hi, NULL);
    HWND bp3 = CreateWindowExW(0, L"DayZPopLogCls", L"BP3", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 300, 20, 120, 100, NULL, NULL, hi, NULL);
    HWND bpop = CreateWindowExW(0, L"DayZPopLogCls", L"BPop", WS_POPUP | WS_VISIBLE, 30, 30, 60, 60, bp1, NULL, hi, NULL);
    SetForegroundWindow(GetDesktopWindow());
    SetActiveWindow(bpop);
    CHECK(GetActiveWindow() == bpop && GetForegroundWindow() == NULL, "bg active bpop with NULL fg (act=%p fg=%p)",
          (void *)GetActiveWindow(), (void *)GetForegroundWindow());
    ShowWindow(bp1, SW_MINIMIZE);
    CHECK(!IsWindowVisible(bpop) && GetActiveWindow() == bp3 && GetForegroundWindow() == NULL,
          "bg owner SW_MINIMIZE activates next top-level without stealing fg (act=%p want=%p fg=%p)",
          (void *)GetActiveWindow(), (void *)bp3, (void *)GetForegroundWindow());
    ShowWindow(bp3, SW_HIDE);
    CHECK(GetActiveWindow() == bp2 && GetForegroundWindow() == NULL,
          "bg SW_HIDE activates bp2 without stealing fg (act=%p want=%p fg=%p)",
          (void *)GetActiveWindow(), (void *)bp2, (void *)GetForegroundWindow());
    ShowWindow(bp3, SW_SHOWNOACTIVATE);
    SetWindowLongPtrW(bp2, GWL_STYLE, GetWindowLongPtrW(bp2, GWL_STYLE) | WS_CHILD);
    SetParent(bp2, bp3);
    CHECK(GetActiveWindow() == bp3 && GetForegroundWindow() == NULL,
          "bg SetParent to child activates bp3 without stealing fg (act=%p want=%p fg=%p)",
          (void *)GetActiveWindow(), (void *)bp3, (void *)GetForegroundWindow());
    DestroyWindow(bpop);
    ShowWindow(bp1, SW_SHOWNOACTIVATE);
    SetActiveWindow(bp3);
    DestroyWindow(bp3);
    CHECK(GetActiveWindow() == bp1 && GetForegroundWindow() == NULL,
          "bg DestroyWindow activates bp1 without stealing fg (act=%p want=%p fg=%p)",
          (void *)GetActiveWindow(), (void *)bp1, (void *)GetForegroundWindow());

    /* 4c. Review follow-ups: DestroyWindow(bg_child), EnableWindow(bg_win/bg_parent, FALSE),
     * cross-thread ShowWindow(bg_win, SW_MINIMIZE), and stale kb_enter+kb_leave on reused wl_surface */
    HWND bchild = CreateWindowExW(0, L"BUTTON", L"BBtn", WS_CHILD | WS_VISIBLE, 8, 8, 50, 22, bp1, NULL, hi, NULL);
    SetFocus(bchild);
    CHECK(GetFocus() == bchild, "bg child focused under desktop_fg (got=%p)", (void *)GetFocus());
    /* Disabling parent keeps child focus (Win11 parity, test_user32_win_msg_1434:320) */
    EnableWindow(bp1, FALSE);
    CHECK(GetFocus() == bchild, "bg EnableWindow(parent, FALSE) keeps child focus (got=%p)", (void *)GetFocus());
    EnableWindow(bp1, TRUE);
    /* Disabling focused window itself clears bg focus */
    EnableWindow(bchild, FALSE);
    CHECK(GetFocus() == NULL, "bg EnableWindow(focused, FALSE) clears bg focus (got=%p)", (void *)GetFocus());
    EnableWindow(bchild, TRUE);
    SetFocus(bchild);
    DestroyWindow(bchild);
    CHECK(GetFocus() == bp1, "bg DestroyWindow(child) restores focus to parent (got=%p want=%p)",
          (void *)GetFocus(), (void *)bp1);
    DestroyWindow(bp1);

    /* Cross-thread ShowWindow(bg_win, SW_MINIMIZE) must preserve caller's foreground focus and clear bg focus */
    HWND fg_caller = CreateWindowExW(0, L"DayZPopLogCls", L"FgCaller", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                     60, 60, 140, 100, NULL, NULL, hi, NULL);
    SetForegroundWindow(GetDesktopWindow());
    XThreadMinCtx xc = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL),
                         CreateEventW(NULL, TRUE, FALSE, NULL), NULL, (HWND)(LONG_PTR)1 };
    HANDLE xth = CreateThread(NULL, 0, xthread_min_worker, &xc, 0, NULL);
    WaitForSingleObject(xc.ready, 5000);
    CHECK(xc.win != NULL, "xthread bg_win created");
    SetForegroundWindow(fg_caller);
    SetFocus(fg_caller);
    ShowWindow(xc.win, SW_MINIMIZE);
    CHECK(GetFocus() == fg_caller, "cross-thread SW_MINIMIZE preserves caller focus (got=%p want=%p)",
          (void *)GetFocus(), (void *)fg_caller);
    SetEvent(xc.go);
    WaitForSingleObject(xc.done, 5000);
    CHECK(xc.focus_after == NULL, "cross-thread SW_MINIMIZE cleared bg thread focus (got=%p)", (void *)xc.focus_after);
    CloseHandle(xth);
    CloseHandle(xc.ready); CloseHandle(xc.go); CloseHandle(xc.done);

    /* Stale kb_enter + kb_leave on a hidden window reusing its wl_surface must restore wl.focus_away and deactivate w1 */
    if (have_wl && p_hints) {
        HWND w1 = CreateWindowExW(0, L"DayZPopLogCls", L"StaleW1", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  40, 40, 160, 120, NULL, NULL, hi, NULL);
        HWND hp = CreateWindowExW(0, L"DayZPopLogCls", L"StaleHid", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  220, 40, 140, 100, NULL, NULL, hi, NULL);
        pump_ms(80);
        CHECK(p_hints(w1, 12) >= 0, "kb_enter(w1) succeeded");
        pump_ms(20);
        ShowWindow(hp, SW_HIDE);
        /* In one batch: kb_leave(w1) + stale kb_enter(hp) -> held_dead=true, w1 stays active, hp not focused */
        CHECK(p_hints(hp, 0x7000) == 1, "kb_leave(w1)+stale kb_enter(hp) batch ran");
        pump_ms(20);
        CHECK(GetActiveWindow() != hp, "stale kb_enter on hidden hp did not activate hp");
        /* Subsequent stale kb_leave(hp) must resolve held_dead -> wl.focus_away == 1 and deactivate w1 */
        CHECK(p_hints(hp, 11) == 1, "stale kb_leave(hp) restored wl.focus_away == 1");
        pump_ms(40);
        CHECK(GetActiveWindow() != w1, "stale kb_leave(hp) deactivated w1 (act=%p)", (void *)GetActiveWindow());
        CHECK(p_hints(fg_caller, 12) == 0, "restore focus to fg_caller");
        pump_ms(20);
        DestroyWindow(hp);
        DestroyWindow(w1);
    }
    DestroyWindow(fg_caller);
}

static void test_wpf_dropdown_popup_contract(HINSTANCE hi, BOOL have_wl)
{
    const int OX = 100, OY = 90, OW = 300, OH = 200;
    HWND owner = CreateWindowExW(
        WS_EX_APPWINDOW, L"DayZPopLogCls", L"DayZLauncherMain",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        OX, OY, OW, OH, NULL, NULL, hi, NULL);
    CHECK(owner != NULL, "CreateWindowExW launcher owner");
    ShowWindow(owner, SW_SHOWNORMAL);
    SetActiveWindow(owner);
    pump_ms(have_wl ? 80 : 10);

    RECT orc = { 0 };
    CHECK(GetWindowRect(owner, &orc), "GetWindowRect launcher owner");
    int ox = orc.left, oy = orc.top;
    int sox = ox, soy = oy;
    owner_surface_origin(owner, &sox, &soy);
    int ncx = sox - ox, ncy = soy - oy;

    /* Pattern A: WPF "Play without mods" dropdown created while owner is visible,
     * positioned at bottom-left next to PLAY v extending BELOW owner's bottom edge! */
    const int DX = 14, DY = OH - 12, DW = 180, DH = 44;
    WinLog drop_log = { 0 };
    HWND drop = CreateWindowExW(
        WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST | WS_EX_LAYERED,
        L"DayZPopLogCls", L"PlayWithoutMods",
        WS_POPUP | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        ox + DX, oy + DY, DW, DH, owner, NULL, hi, NULL);
    CHECK(drop != NULL, "WPF dropdown created");
    SetWindowLongPtrW(drop, GWLP_USERDATA, (LONG_PTR)&drop_log);
    ShowWindow(drop, SW_SHOWNOACTIVATE);

    /* Pattern C: Nested WPF submenu <Popup> owned by drop */
    const int SUB_DX = DW - 4, SUB_DY = 8, SUB_W = 140, SUB_H = 36;
    HWND sub = CreateWindowExW(
        WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST,
        L"DayZPopLogCls", L"SubFlyout",
        WS_POPUP | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        ox + DX + SUB_DX, oy + DY + SUB_DY, SUB_W, SUB_H, drop, NULL, hi, NULL);
    CHECK(sub != NULL, "nested WPF submenu created");
    ShowWindow(sub, SW_SHOWNOACTIVATE);

    if (have_wl && p_hints) {
        CHECK(wait_popup_bits(drop, 0x37, XDG_MAPPED, 2000), "WPF dropdown routed to mapped xdg_popup (bits=%#x)", p_hints(drop, 0x4A));
        CHECK(p_hints(drop, 0x44) == 0, "WPF dropdown is NOT layer_surface");
        int px = 0, py = 0;
        get_popup_pos(drop, &px, &py);
        CHECK(px == DX - ncx && py == DY - ncy, "WPF dropdown xdg_positioner pos=(%d,%d) want (%d,%d)", px, py, DX - ncx, DY - ncy);

        CHECK(wait_popup_bits(sub, 0x37, XDG_MAPPED, 2000), "nested submenu routed to mapped xdg_popup (bits=%#x)", p_hints(sub, 0x4A));
        int spx = 0, spy = 0;
        get_popup_pos(sub, &spx, &spy);
        CHECK(spx == SUB_DX && spy == SUB_DY, "nested submenu pos=(%d,%d) want (%d,%d)", spx, spy, SUB_DX, SUB_DY);

        if (p_compose) {
            DWORD a = 0, m = 0; int r = -2;
            CHECK(p_compose(drop, 10, 10, &a, &m, &r) && r == -1,
                  "WPF dropdown clickable input_rects=%d want -1", r);
            CHECK(p_compose(sub, 10, 10, &a, &m, &r) && r == -1,
                  "nested submenu clickable input_rects=%d want -1", r);
        }
    }

    /* Win32 rect, clickable hit-test, and non-activation */
    RECT drc = { 0 };
    CHECK(GetWindowRect(drop, &drc) && drc.left == ox + DX && drc.top == oy + DY &&
          drc.right == ox + DX + DW && drc.bottom == oy + DY + DH,
          "WPF dropdown Win32 rect preserved (%ld,%ld-%ld,%ld)", (long)drc.left, (long)drc.top, (long)drc.right, (long)drc.bottom);
    POINT hit_pt = { ox + DX + DW / 2, oy + DY + DH / 2 };
    CHECK(WindowFromPoint(hit_pt) == drop, "WindowFromPoint hits clickable WPF dropdown (got=%p want=%p)",
          (void *)WindowFromPoint(hit_pt), (void *)drop);
    CHECK(GetActiveWindow() == owner, "WPF dropdown did not steal active window (got=%p want=%p)",
          (void *)GetActiveWindow(), (void *)owner);
    SendMessageW(drop, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(20, 15));
    CHECK(drop_log.lbutton_down == 1 && GetActiveWindow() == owner,
          "click delivered to dropdown (%d) without stealing activation", drop_log.lbutton_down);

    /* Reposition dropdown via SetWindowPos */
    const int DX2 = 22, DY2 = OH + 6;
    CHECK(SetWindowPos(drop, NULL, ox + DX2, oy + DY2, DW, DH, SWP_NOZORDER | SWP_NOACTIVATE), "reposition WPF dropdown");
    if (have_wl && p_hints) {
        pump_ms(40);
        int px = 0, py = 0;
        get_popup_pos(drop, &px, &py);
        CHECK(px == DX2 - ncx && py == DY2 - ncy, "WPF dropdown repositioned pos=(%d,%d) want (%d,%d)", px, py, DX2 - ncx, DY2 - ncy);
    }

    /* Owner SW_MINIMIZE & SUSPENDED unmap both dropdown and nested submenu top-down; restore remaps */
    ShowWindow(owner, SW_MINIMIZE);
    if (have_wl && p_hints) {
        CHECK(wait_popup_bits(drop, 3, 1, 1500), "dropdown unmapped on owner SW_MINIMIZE");
        CHECK(wait_popup_bits(sub, 3, 1, 1500), "nested submenu unmapped on owner SW_MINIMIZE");
    }
    ShowWindow(owner, SW_RESTORE);
    if (have_wl && p_hints) {
        CHECK(wait_popup_bits(drop, 7, 7, 2000), "dropdown remapped on owner SW_RESTORE");
        CHECK(wait_popup_bits(sub, 7, 7, 2000), "nested submenu remapped on owner SW_RESTORE");
        CHECK(p_hints(owner, 0x53) == 1, "suspend launcher owner");
        CHECK(wait_popup_bits(drop, 3, 1, 1500), "dropdown unmapped on SUSPENDED");
        CHECK(wait_popup_bits(sub, 3, 1, 1500), "nested submenu unmapped on SUSPENDED");
        CHECK(p_hints(owner, 0x54) == 0, "unsuspend launcher owner");
        CHECK(wait_popup_bits(drop, 7, 7, 2000), "dropdown remapped on un-suspend");
        CHECK(wait_popup_bits(sub, 7, 7, 2000), "nested submenu remapped on un-suspend");
    }

    /* Pattern B: Pre-created hidden 0x0 WPF <Popup> created BEFORE owner shows, then sized+shown via SWP while owner visible */
    HWND owner2 = CreateWindowExW(0, L"DayZPopLogCls", L"PreOwner", WS_OVERLAPPEDWINDOW,
        140, 120, 260, 160, NULL, NULL, hi, NULL);
    HWND pre_drop = CreateWindowExW(
        WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST,
        L"DayZPopLogCls", L"PreDrop",
        WS_POPUP | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        0, 0, 0, 0, owner2, NULL, hi, NULL);
    CHECK(owner2 && pre_drop, "owner2 + pre_drop created");
    ShowWindow(owner2, SW_SHOWNORMAL);
    pump_ms(have_wl ? 80 : 10);
    RECT o2r = { 0 };
    GetWindowRect(owner2, &o2r);
    int so2x = o2r.left, so2y = o2r.top;
    owner_surface_origin(owner2, &so2x, &so2y);
    CHECK(SetWindowPos(pre_drop, NULL, o2r.left + 18, o2r.top + 140, 150, 40,
                       SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW), "SWP show pre_drop");
    if (have_wl && p_hints) {
        CHECK(wait_popup_bits(pre_drop, 0x37, XDG_MAPPED, 2000), "pre_drop promoted to mapped xdg_popup (bits=%#x)", p_hints(pre_drop, 0x4A));
        int px = 0, py = 0;
        get_popup_pos(pre_drop, &px, &py);
        CHECK(px == 18 - (so2x - o2r.left) && py == 140 - (so2y - o2r.top),
              "pre_drop pos=(%d,%d) want (%d,%d)", px, py, 18 - (so2x - o2r.left), 140 - (so2y - o2r.top));
    }

    /* Negative controls: MUST stay non-wl_popup ((bits & 1) == 0) */
    HWND neg_dlg32770 = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"#32770", L"Dlg32770",
        WS_POPUP, ox + 10, oy + 10, 120, 60, owner, NULL, hi, NULL);
    HWND neg_caption = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"DayZPopLogCls", L"CapPop",
        WS_POPUP | WS_CAPTION, ox + 10, oy + 10, 120, 60, owner, NULL, hi, NULL);
    HWND neg_dlgframe = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"DayZPopLogCls", L"DlgFrm",
        WS_POPUP | WS_DLGFRAME, ox + 10, oy + 10, 120, 60, owner, NULL, hi, NULL);
    HWND neg_thick = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"DayZPopLogCls", L"ThickFrm",
        WS_POPUP | WS_THICKFRAME, ox + 10, oy + 10, 120, 60, owner, NULL, hi, NULL);
    HWND neg_modal = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_DLGMODALFRAME, L"DayZPopLogCls", L"ModalFrm",
        WS_POPUP, ox + 10, oy + 10, 120, 60, owner, NULL, hi, NULL);
    HWND neg_appwin = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_APPWINDOW, L"DayZPopLogCls", L"AppWin",
        WS_POPUP, ox + 10, oy + 10, 120, 60, owner, NULL, hi, NULL);
    HWND neg_unowned = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"DayZPopLogCls", L"UnownedNote",
        WS_POPUP, 50, 50, 120, 60, NULL, NULL, hi, NULL);
    /* Hidden-owner Battle.net tray menu pattern (with and without WS_EX_NOACTIVATE -> tests o->visible guard) */
    HWND hidden_owner = CreateWindowExW(0, L"DayZPopLogCls", L"HiddenTray", WS_OVERLAPPED,
        0, 0, 10, 10, NULL, NULL, hi, NULL);
    HWND neg_tray = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_LAYERED, L"DayZPopLogCls", L"TrayMenu",
        WS_POPUP | WS_CLIPCHILDREN | WS_CLIPSIBLINGS, 60, 60, 140, 100, hidden_owner, NULL, hi, NULL);
    HWND neg_tray_na = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED, L"DayZPopLogCls", L"TrayMenuNA",
        WS_POPUP | WS_CLIPCHILDREN | WS_CLIPSIBLINGS, 60, 60, 140, 100, hidden_owner, NULL, hi, NULL);

    HWND negs[] = { neg_dlg32770, neg_caption, neg_dlgframe, neg_thick, neg_modal, neg_appwin, neg_unowned, neg_tray, neg_tray_na };
    const char *neg_names[] = { "#32770", "WS_CAPTION", "WS_DLGFRAME", "WS_THICKFRAME", "WS_EX_DLGMODALFRAME", "WS_EX_APPWINDOW", "unowned", "hidden-owner tray", "hidden-owner tray+NOACTIVATE" };
    for (int i = 0; i < (int)(sizeof(negs) / sizeof(negs[0])); i++) {
        CHECK(negs[i] != NULL, "neg[%s] created", neg_names[i]);
        ShowWindow(negs[i], SW_SHOWNOACTIVATE);
    }
    pump_ms(have_wl ? 60 : 5);
    if (have_wl && p_hints) {
        for (int i = 0; i < (int)(sizeof(negs) / sizeof(negs[0])); i++) {
            int bits = p_hints(negs[i], 0x4A);
            CHECK((bits & 0x11) == 0, "neg[%s] must NOT become wl_popup (bits=%#x)", neg_names[i], bits);
        }
    }

    /* Review #1 regression: activatable owned WS_POPUP | WS_EX_TOOLWINDOW (WITHOUT WS_EX_NOACTIVATE)
     * must stay an xdg_toplevel ((bits & 1) == 0) and keep full Win32 activation on SW_SHOW. */
    HWND act_tool = CreateWindowExW(WS_EX_TOOLWINDOW, L"DayZPopLogCls", L"ActTool",
        WS_POPUP | WS_CLIPCHILDREN | WS_CLIPSIBLINGS, ox + 20, oy + 20, 140, 80, owner, NULL, hi, NULL);
    CHECK(act_tool != NULL, "activatable WS_EX_TOOLWINDOW created");
    ShowWindow(act_tool, SW_SHOW);
    pump_ms(have_wl ? 60 : 5);
    CHECK(GetActiveWindow() == act_tool, "activatable WS_EX_TOOLWINDOW became active on SW_SHOW (got=%p want=%p)",
          (void *)GetActiveWindow(), (void *)act_tool);
    if (have_wl && p_hints) {
        int bits = p_hints(act_tool, 0x4A);
        CHECK((bits & 0x11) == 0, "activatable WS_EX_TOOLWINDOW must NOT become wl_popup (bits=%#x)", bits);
    }
    DestroyWindow(act_tool);

    DestroyWindow(neg_unowned);
    DestroyWindow(hidden_owner);
    DestroyWindow(owner2);
    DestroyWindow(owner);
    pump_ms(have_wl ? 40 : 5);
    CHECK(!IsWindow(drop) && !IsWindow(sub), "dropdown and nested submenu destroyed cleanly with owner");
}

int main(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    p_ulwi    = (ulwi_t)GetProcAddress(u32, "UpdateLayeredWindowIndirect");
    p_compose = (compose_t)GetProcAddress(u32, "TitaniaWlTestCompose");
    p_hints   = (hints_t)GetProcAddress(u32, "TitaniaWlTestHints");
    CHECK(p_ulwi != NULL, "UpdateLayeredWindowIndirect export");
    CHECK((p_compose && p_hints) || !test_hooks_on(), "test hooks present when TITANIA_TEST_HOOKS=1");

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.hInstance = hi;
    wc.lpfnWndProc = log_proc;
    wc.lpszClassName = L"DayZPopLogCls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW log");
    wc.lpfnWndProc = swallow_show_proc;
    wc.lpszClassName = L"DayZPopSwallowCls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW swallow");
    wc.lpfnWndProc = min_create_owner_proc;
    wc.lpszClassName = L"DayZMinCreateCls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW min_create");

    HWND probe = CreateWindowExW(0, L"DayZPopLogCls", L"probe", WS_POPUP | WS_VISIBLE,
                                 0, 0, 16, 16, NULL, NULL, hi, NULL);
    DWORD a = 0, m = 0; int r = -2;
    BOOL have_wl = (probe && p_compose && p_compose(probe, 0, 0, &a, &m, &r));
    if (probe) DestroyWindow(probe);
    if (getenv("DAYZPOP1440_NEED_WAYLAND") && !have_wl) {
        fprintf(stderr, "FAIL: DAYZPOP1440_NEED_WAYLAND=1 set but Wayland is unavailable\n");
        return 1;
    }

    test_minimize_restore_and_suspend(hi, have_wl);
    test_wpf_dropdown_popup_contract(hi, have_wl);

    if (g_fails) {
        printf("TEST_DAYZ_POPUP_MIN_1440 FAILED (%d failures, wayland=%d)\n", g_fails, (int)have_wl);
        return 1;
    }
    printf("TEST_DAYZ_POPUP_MIN_1440 OK (wayland=%d)\n", (int)have_wl);
    return 0;
}
