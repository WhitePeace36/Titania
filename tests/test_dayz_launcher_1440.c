/*
 * End-to-end regression & contract test for DayZ Launcher (AppID 221100):
 *   1. UpdateLayeredWindowIndirect full-window + partial prcDirty + tab-clear repaint contract
 *      and error/boundary checks (ULW_EX_NORESIZE, NULL BLENDFUNCTION, invalid cbSize).
 *   2. Owned borderless click-through layered shadow popups (WS_POPUP | WS_EX_LAYERED | WS_EX_TRANSPARENT,
 *      e.g. WPF GlowWindow / ControlzEx) shown SW_SHOWNOACTIVATE before their owner maps:
 *        - Create-time owner+exstyle, post-create SetWindowLong(GWL_EXSTYLE), post-create
 *          SetWindowLongPtr(GWLP_HWNDPARENT), and WM_CREATE-time owned shadow popup.
 *        - Deferred xdg_popup mapping until owner configures, automatic map on owner show,
 *          pre-map ULW pixel preservation, empty Wayland input region (input_rects == 0),
 *          non-activation, click-through WindowFromPoint, move/resize reposition,
 *          owner hide -> popup unmap -> owner re-show -> popup re-map, and clean owner destroy.
 *        - Exclusion controls: unowned, framed (WS_CAPTION), and WS_EX_APPWINDOW layered
 *          transparent windows stay toplevels (not wl_popup).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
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

static ulwi_t    p_ulwi;
static compose_t p_compose;
static hints_t   p_hints;

static HWND g_wm_create_shadow = NULL;
static HWND g_wm_create_vis_shadow = NULL;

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
        MsgWaitForMultipleObjects(0, NULL, FALSE, 15, QS_ALLINPUT);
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
        MsgWaitForMultipleObjects(0, NULL, FALSE, 15, QS_ALLINPUT);
    }
}

static BOOL wait_compose_px(HWND h, int x, int y, DWORD want_px, DWORD timeout_ms, DWORD *got_px, int *got_rects)
{
    DWORD end = GetTickCount() + timeout_ms;
    for (;;) {
        pump();
        DWORD a = 0, m = 0;
        int r = -2;
        if (p_compose && p_compose(h, x, y, &a, &m, &r)) {
            if (got_px) *got_px = a;
            if (got_rects) *got_rects = r;
            if (a == want_px) return TRUE;
        }
        if ((int)(end - GetTickCount()) <= 0) return FALSE;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 15, QS_ALLINPUT);
    }
}

static HDC make_dib32(int w, int h, DWORD **bits_out, HBITMAP *bm_out)
{
    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h; /* top-down */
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

static void fill_rect_px(DWORD *bits, int stride, int x0, int y0, int x1, int y1, DWORD argb)
{
    for (int y = y0; y < y1; y++)
        for (int x = x0; x < x1; x++)
            bits[y * stride + x] = argb;
}

static LRESULT CALLBACK plain_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(h, msg, wp, lp);
}

static LRESULT CALLBACK wm_create_owner_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_CREATE) {
        HINSTANCE hi = GetModuleHandleW(NULL);
        g_wm_create_shadow = CreateWindowExW(
            WS_EX_LAYERED | WS_EX_TRANSPARENT, L"DayZShadowCls1440", L"",
            WS_POPUP | WS_CLIPCHILDREN | WS_DISABLED,
            40, 40, 220, 16, h, NULL, hi, NULL);
        /* Review #1 regression: WS_VISIBLE shadow created+shown inside owner's WM_CREATE before owner->wl exists */
        g_wm_create_vis_shadow = CreateWindowExW(
            WS_EX_LAYERED | WS_EX_TRANSPARENT, L"DayZShadowCls1440", L"",
            WS_POPUP | WS_CLIPCHILDREN | WS_DISABLED | WS_VISIBLE,
            40, 200, 220, 16, h, NULL, hi, NULL);
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void test_ulw_indirect_contract(HINSTANCE hi, BOOL have_wl)
{
    const int W = 200, H = 160;
    HWND win = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_APPWINDOW | WS_EX_WINDOWEDGE,
        L"DayZMainCls1440", L"DayZUlwTest",
        WS_POPUP | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        64, 64, W, H, NULL, NULL, hi, NULL);
    CHECK(win != NULL, "CreateWindowExW layered main");
    ShowWindow(win, SW_SHOWNORMAL);
    pump_ms(have_wl ? 80 : 10);

    DWORD *bits = NULL;
    HBITMAP bm = NULL;
    HDC src = make_dib32(W, H, &bits, &bm);
    CHECK(src && bm && bits, "CreateDIBSection 32bpp");

    POINT dst_pt = { 64, 64 }, src_pt = { 0, 0 };
    SIZE sz = { W, H };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };

    /* 1. Full-window paint (Color A) */
    const DWORD col_a = 0xFF102030u;
    fill_rect_px(bits, W, 0, 0, W, H, col_a);
    RECT full_rc = { 0, 0, W, H };
    ULW_INFO_ u = { sizeof(u), NULL, &dst_pt, &sz, src, &src_pt, 0, &bf, ULW_ALPHA, &full_rc };
    CHECK(p_ulwi(win, &u), "ULWI full Color A");
    CHECK(bits[0] == col_a && bits[80 * W + 100] == col_a, "DIB bits Color A");
    if (have_wl) {
        DWORD px = 0;
        int rects = -2;
        CHECK(wait_compose_px(win, 10, 10, col_a, 1000, &px, &rects), "ULWI full corner px=%#lx want %#lx", (unsigned long)px, (unsigned long)col_a);
        CHECK(wait_compose_px(win, 100, 80, col_a, 1000, &px, &rects), "ULWI full center px=%#lx want %#lx", (unsigned long)px, (unsigned long)col_a);
    }

    /* 2. Partial prcDirty hover/panel update (Color B inside [40,30)-(120,90)) */
    const DWORD col_b = 0xFF40A050u;
    fill_rect_px(bits, W, 40, 30, 120, 90, col_b);
    RECT part_rc = { 40, 30, 120, 90 };
    u.prcDirty = &part_rc;
    CHECK(p_ulwi(win, &u), "ULWI partial Color B");
    if (have_wl) {
        DWORD px = 0;
        CHECK(wait_compose_px(win, 60, 50, col_b, 1000, &px, NULL), "ULWI partial inside px=%#lx want %#lx", (unsigned long)px, (unsigned long)col_b);
        CHECK(wait_compose_px(win, 10, 10, col_a, 1000, &px, NULL), "ULWI partial outside retained px=%#lx want %#lx", (unsigned long)px, (unsigned long)col_a);
    }

    /* 3. Full tab-clear repaint (Color C premultiplied alpha) must clear stale Color B everywhere */
    const DWORD col_c = 0x80102030u;
    fill_rect_px(bits, W, 0, 0, W, H, col_c);
    u.prcDirty = &full_rc;
    CHECK(p_ulwi(win, &u), "ULWI full tab-clear Color C");
    if (have_wl) {
        DWORD px = 0;
        CHECK(wait_compose_px(win, 60, 50, col_c, 1000, &px, NULL), "ULWI tab-clear cleared old dirty rect px=%#lx want %#lx", (unsigned long)px, (unsigned long)col_c);
        CHECK(wait_compose_px(win, 10, 10, col_c, 1000, &px, NULL), "ULWI tab-clear corner px=%#lx want %#lx", (unsigned long)px, (unsigned long)col_c);
    }

    /* 4. Partial strip over Color C (Color D) must not resurrect stale Color B */
    const DWORD col_d = 0xFFCC8822u;
    fill_rect_px(bits, W, 10, 100, 190, 120, col_d);
    RECT strip_rc = { 10, 100, 190, 120 };
    u.prcDirty = &strip_rc;
    CHECK(p_ulwi(win, &u), "ULWI strip Color D");
    if (have_wl) {
        DWORD px = 0;
        CHECK(wait_compose_px(win, 100, 110, col_d, 1000, &px, NULL), "ULWI strip inside px=%#lx want %#lx", (unsigned long)px, (unsigned long)col_d);
        CHECK(wait_compose_px(win, 60, 50, col_c, 1000, &px, NULL), "ULWI strip outside stays Color C px=%#lx want %#lx", (unsigned long)px, (unsigned long)col_c);
    }

    /* 5. Boundary / error contracts */
    ULW_INFO_ bad = u;
    bad.cbSize = sizeof(bad) - 4;
    SetLastError(0);
    CHECK(!p_ulwi(win, &bad) && GetLastError() == ERROR_INVALID_PARAMETER, "ULWI bad cbSize rejected");

    SIZE wrong_sz = { W + 10, H };
    bad = u;
    bad.psize = &wrong_sz;
    bad.dwFlags = ULW_ALPHA | 0x00000008u /* ULW_EX_NORESIZE */;
    SetLastError(0);
    CHECK(!p_ulwi(win, &bad) && GetLastError() == 1462 /* ERROR_INCORRECT_SIZE */,
          "ULWI ULW_EX_NORESIZE size mismatch gle=%lu", (unsigned long)GetLastError());

    bad = u;
    bad.pblend = NULL;
    bad.dwFlags = ULW_ALPHA;
    SetLastError(0);
    CHECK(!p_ulwi(win, &bad) && GetLastError() == ERROR_GEN_FAILURE,
          "ULWI ULW_ALPHA NULL pblend gle=%lu", (unsigned long)GetLastError());

    DestroyWindow(win);
    DeleteObject(bm);
    DeleteDC(src);
}

static void test_owned_shadow_popups(HINSTANCE hi, BOOL have_wl)
{
    /* Owner created hidden first, matching DayZ Launcher 0x20007 */
    HWND owner = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_APPWINDOW | WS_EX_WINDOWEDGE,
        L"DayZMainCls1440", L"DayZOwner1440",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        80, 80, 240, 180, NULL, NULL, hi, NULL);
    CHECK(owner != NULL, "CreateWindowExW owner");

    /* 4 GlowWindow-style shadows: cover all creation/style/owner patterns */
    /* Top: owner + WS_EX_LAYERED|WS_EX_TRANSPARENT at CreateWindowEx time */
    HWND s_top = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TRANSPARENT, L"DayZShadowCls1440", L"",
        WS_POPUP | WS_CLIPCHILDREN | WS_DISABLED,
        64, 64, 272, 16, owner, NULL, hi, NULL);
    /* Bottom: created with WS_EX_LAYERED only, WS_EX_TRANSPARENT added via SetWindowLongPtr before show */
    HWND s_bot = CreateWindowExW(
        WS_EX_LAYERED, L"DayZShadowCls1440", L"",
        WS_POPUP | WS_CLIPCHILDREN | WS_DISABLED,
        64, 260, 272, 16, owner, NULL, hi, NULL);
    SetWindowLongPtrW(s_bot, GWL_EXSTYLE, WS_EX_LAYERED | WS_EX_TRANSPARENT);
    /* Left: created unowned, owner attached via GWLP_HWNDPARENT before show */
    HWND s_left = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TRANSPARENT, L"DayZShadowCls1440", L"",
        WS_POPUP | WS_CLIPCHILDREN | WS_DISABLED,
        64, 64, 16, 212, NULL, NULL, hi, NULL);
    SetWindowLongPtrW(s_left, GWLP_HWNDPARENT, (LONG_PTR)owner);
    /* Right: overlaps part of owner intentionally (for click-through hit-test verification too) */
    HWND s_right = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TRANSPARENT, L"DayZShadowCls1440", L"",
        WS_POPUP | WS_CLIPCHILDREN | WS_DISABLED,
        300, 64, 36, 212, owner, NULL, hi, NULL);

    HWND shadows[4] = { s_top, s_bot, s_left, s_right };
    for (int i = 0; i < 4; i++) {
        CHECK(shadows[i] != NULL, "shadow[%d] created", i);
        CHECK((HWND)GetWindowLongPtrW(shadows[i], GWLP_HWNDPARENT) == owner, "shadow[%d] owner matches", i);
    }

    /* Show all 4 shadows SW_SHOWNOACTIVATE BEFORE owner is shown (exact DayZ Launcher order) */
    for (int i = 0; i < 4; i++) {
        ShowWindow(shadows[i], SW_SHOWNOACTIVATE);
        ShowWindow(shadows[i], SW_SHOWNA);
    }
    pump_ms(have_wl ? 40 : 5);

    for (int i = 0; i < 4; i++) {
        CHECK(IsWindowVisible(shadows[i]), "shadow[%d] Win32 visible before owner show", i);
        CHECK(GetActiveWindow() != shadows[i], "shadow[%d] must not activate", i);
        if (have_wl && p_hints) {
            int bits = p_hints(shadows[i], 0x4A);
            CHECK((bits & 7) == 1, "shadow[%d] pre-owner-show popup bits=%#x want 1 (is_popup, deferred)", i, bits);
        }
        if (have_wl && p_compose) {
            DWORD a = 0, m = 0;
            int r = -2;
            CHECK(p_compose(shadows[i], 0, 0, &a, &m, &r) && r == 0,
                  "shadow[%d] pre-owner-show input_rects=%d want 0", i, r);
        }
    }

    /* Paint s_top BEFORE owner maps: pixels must survive and attach when xdg_popup maps */
    DWORD *tbits = NULL;
    HBITMAP tbm = NULL;
    HDC tdc = make_dib32(272, 16, &tbits, &tbm);
    CHECK(tdc && tbm && tbits, "shadow DIB");
    const DWORD shadow_col = 0x60101010u;
    fill_rect_px(tbits, 272, 0, 0, 272, 16, shadow_col);
    POINT tdpt = { 64, 64 }, tspt = { 0, 0 };
    SIZE tsz = { 272, 16 };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    RECT trc = { 0, 0, 272, 16 };
    ULW_INFO_ tu = { sizeof(tu), NULL, &tdpt, &tsz, tdc, &tspt, 0, &bf, ULW_ALPHA, &trc };
    CHECK(p_ulwi(s_top, &tu), "ULWI pre-map on s_top");

    /* Now show owner: all 4 deferred shadow popups must automatically map & configure as xdg_popup */
    ShowWindow(owner, SW_SHOWNORMAL);
    if (have_wl && p_hints) {
        for (int i = 0; i < 4; i++) {
            CHECK(wait_popup_bits(shadows[i], 7, 7, 2000),
                  "shadow[%d] did not auto-map as xdg_popup on owner show (bits=%#x)", i, p_hints(shadows[i], 0x4A));
        }
        DWORD px = 0;
        int rects = -2;
        CHECK(wait_compose_px(s_top, 10, 8, shadow_col, 1500, &px, &rects),
              "s_top pre-map ULW pixel=%#lx want %#lx", (unsigned long)px, (unsigned long)shadow_col);
        CHECK(rects == 0, "s_top mapped input_rects=%d want 0", rects);
    }

    /* Click-through & ownership invariants: point in overlapping region (310, 120) hits owner, not s_right */
    POINT overlap_pt = { 310, 120 };
    CHECK(WindowFromPoint(overlap_pt) == owner, "WindowFromPoint passes through s_right to owner (got=%p want=%p)",
          (void *)WindowFromPoint(overlap_pt), (void *)owner);
    CHECK(GetActiveWindow() != s_top && GetActiveWindow() != s_bot, "shadows never steal active window");

    /* Move & resize owner + reposition shadows via both SetWindowPos and ULWI */
    CHECK(SetWindowPos(owner, NULL, 120, 100, 260, 200, SWP_NOZORDER | SWP_NOACTIVATE), "move+resize owner");
    CHECK(SetWindowPos(s_bot, NULL, 104, 300, 292, 16, SWP_NOZORDER | SWP_NOACTIVATE), "reposition s_bot");
    POINT new_pt = { 104, 84 };
    tu.pptDst = &new_pt;
    tu.psize = NULL;
    tu.hdcSrc = NULL;
    tu.pptSrc = NULL;
    tu.pblend = NULL;
    tu.dwFlags = 0;
    tu.prcDirty = NULL;
    CHECK(p_ulwi(s_top, &tu), "ULWI move-only s_top");
    RECT r_top = { 0 };
    CHECK(GetWindowRect(s_top, &r_top) && r_top.left == 104 && r_top.top == 84 && r_top.right == 376 && r_top.bottom == 100,
          "s_top rect after move (%ld,%ld-%ld,%ld)", (long)r_top.left, (long)r_top.top, (long)r_top.right, (long)r_top.bottom);
    if (have_wl && p_hints) {
        pump_ms(60);
        for (int i = 0; i < 4; i++) {
            int bits = p_hints(shadows[i], 0x4A);
            CHECK((bits & 7) == 7, "shadow[%d] still mapped after move/resize (bits=%#x)", i, bits);
        }
    }

    /* Owner hide -> child popups cleanly unmap; owner re-show -> child popups automatically re-map */
    ShowWindow(owner, SW_HIDE);
    if (have_wl && p_hints) {
        for (int i = 0; i < 4; i++) {
            CHECK(wait_popup_bits(shadows[i], 3, 1, 1500),
                  "shadow[%d] did not unmap on owner hide (bits=%#x)", i, p_hints(shadows[i], 0x4A));
        }
    }
    ShowWindow(owner, SW_SHOW);
    if (have_wl && p_hints) {
        for (int i = 0; i < 4; i++) {
            CHECK(wait_popup_bits(shadows[i], 7, 7, 2000),
                  "shadow[%d] did not re-map on owner re-show (bits=%#x)", i, p_hints(shadows[i], 0x4A));
        }
    }

    /* Owner destroy must cleanly destroy all owned shadows without crash/UAF */
    DestroyWindow(owner);
    pump_ms(have_wl ? 60 : 5);
    for (int i = 0; i < 4; i++)
        CHECK(!IsWindow(shadows[i]), "shadow[%d] destroyed with owner", i);
    DeleteObject(tbm);
    DeleteDC(tdc);

    /* Shadow created (both hidden and WS_VISIBLE) inside owner's WM_CREATE (before owner->wl exists) */
    g_wm_create_shadow = NULL;
    g_wm_create_vis_shadow = NULL;
    HWND owner2 = CreateWindowExW(0, L"DayZCreateOwnerCls1440", L"CreateOwner",
                                  WS_OVERLAPPEDWINDOW, 50, 50, 200, 150, NULL, NULL, hi, NULL);
    CHECK(owner2 != NULL && g_wm_create_shadow != NULL && g_wm_create_vis_shadow != NULL,
          "WM_CREATE hidden + WS_VISIBLE shadows created");
    ShowWindow(g_wm_create_shadow, SW_SHOWNOACTIVATE);
    ShowWindow(owner2, SW_SHOWNORMAL);
    if (have_wl && p_hints) {
        CHECK(wait_popup_bits(g_wm_create_shadow, 7, 7, 2000),
              "WM_CREATE hidden shadow auto-mapped (bits=%#x)", p_hints(g_wm_create_shadow, 0x4A));
        CHECK(wait_popup_bits(g_wm_create_vis_shadow, 7, 7, 2000),
              "WM_CREATE WS_VISIBLE shadow auto-mapped (bits=%#x)", p_hints(g_wm_create_vis_shadow, 0x4A));
        if (p_compose) {
            DWORD a = 0, m = 0;
            int r = -2;
            CHECK(p_compose(g_wm_create_vis_shadow, 0, 0, &a, &m, &r) && r == 0,
                  "WM_CREATE WS_VISIBLE shadow input_rects=%d want 0", r);
        }
    }

    /* Review #2 regression: re-owning a visible shadow to owner3 + clearing GWLP_HWNDPARENT=0 */
    HWND owner3 = CreateWindowExW(0, L"DayZMainCls1440", L"ReownTarget",
                                  WS_OVERLAPPEDWINDOW, 300, 50, 200, 150, NULL, NULL, hi, NULL);
    CHECK(owner3 != NULL, "CreateWindowExW owner3");
    ShowWindow(owner3, SW_SHOWNORMAL);
    pump_ms(have_wl ? 80 : 5);
    HWND s_reown = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TRANSPARENT, L"DayZShadowCls1440", L"",
        WS_POPUP | WS_CLIPCHILDREN | WS_DISABLED,
        50, 34, 200, 16, owner2, NULL, hi, NULL);
    ShowWindow(s_reown, SW_SHOWNOACTIVATE);
    if (have_wl && p_hints) {
        CHECK(wait_popup_bits(s_reown, 7, 7, 2000), "s_reown mapped under owner2 (bits=%#x)", p_hints(s_reown, 0x4A));
    }
    /* Re-own while visible to owner3, then hide + re-show -> must map under owner3, NOT owner2 */
    SetWindowLongPtrW(s_reown, GWLP_HWNDPARENT, (LONG_PTR)owner3);
    ShowWindow(s_reown, SW_HIDE);
    ShowWindow(s_reown, SW_SHOWNOACTIVATE);
    if (have_wl && p_hints) {
        CHECK(wait_popup_bits(s_reown, 7, 7, 2000), "s_reown re-mapped after re-own (bits=%#x)", p_hints(s_reown, 0x4A));
        /* Hiding owner2 must NOT unmap s_reown because it is now owned by owner3 */
        ShowWindow(owner2, SW_HIDE);
        pump_ms(60);
        CHECK((p_hints(s_reown, 0x4A) & 7) == 7, "s_reown stays mapped when old owner2 hides (bits=%#x)", p_hints(s_reown, 0x4A));
        /* Hiding owner3 MUST unmap s_reown */
        ShowWindow(owner3, SW_HIDE);
        CHECK(wait_popup_bits(s_reown, 3, 1, 1500), "s_reown unmaps when new owner3 hides (bits=%#x)", p_hints(s_reown, 0x4A));
        /* Clearing owner while hidden (GWLP_HWNDPARENT = 0): re-showing owner3 must NOT re-map s_reown */
        ShowWindow(s_reown, SW_HIDE);
        SetWindowLongPtrW(s_reown, GWLP_HWNDPARENT, 0);
        ShowWindow(s_reown, SW_SHOWNOACTIVATE);
        ShowWindow(owner3, SW_SHOW);
        pump_ms(80);
        CHECK((p_hints(s_reown, 0x4A) & 3) == 1, "unowned s_reown must NOT map under old owner3 (bits=%#x)", p_hints(s_reown, 0x4A));
        ShowWindow(owner2, SW_SHOW);
        pump_ms(60);
    }
    DestroyWindow(s_reown);
    DestroyWindow(owner3);

    /* Exclusion controls: unowned, framed (WS_CAPTION), and WS_EX_APPWINDOW stay toplevels */
    HWND unowned = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TRANSPARENT, L"DayZShadowCls1440", L"UnownedOverlay",
        WS_POPUP, 30, 30, 120, 40, NULL, NULL, hi, NULL);
    HWND framed = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TRANSPARENT, L"DayZShadowCls1440", L"FramedOwned",
        WS_POPUP | WS_CAPTION, 30, 80, 120, 40, owner2, NULL, hi, NULL);
    HWND appwin = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_APPWINDOW, L"DayZShadowCls1440", L"AppWinOwned",
        WS_POPUP, 30, 130, 120, 40, owner2, NULL, hi, NULL);
    ShowWindow(unowned, SW_SHOWNOACTIVATE);
    ShowWindow(framed, SW_SHOWNOACTIVATE);
    ShowWindow(appwin, SW_SHOWNOACTIVATE);
    pump_ms(have_wl ? 60 : 5);
    if (have_wl && p_hints) {
        CHECK((p_hints(unowned, 0x4A) & 1) == 0, "unowned layered transparent stays non-popup (bits=%#x)", p_hints(unowned, 0x4A));
        CHECK((p_hints(framed, 0x4A) & 1) == 0, "framed owned layered transparent stays non-popup (bits=%#x)", p_hints(framed, 0x4A));
        CHECK((p_hints(appwin, 0x4A) & 1) == 0, "WS_EX_APPWINDOW owned layered transparent stays non-popup (bits=%#x)", p_hints(appwin, 0x4A));
    }
    DestroyWindow(unowned);
    DestroyWindow(owner2);
    pump_ms(have_wl ? 40 : 5);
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
    wc.lpfnWndProc = plain_proc;
    wc.lpszClassName = L"DayZMainCls1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW main");
    wc.lpszClassName = L"DayZShadowCls1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW shadow");
    wc.lpfnWndProc = wm_create_owner_proc;
    wc.lpszClassName = L"DayZCreateOwnerCls1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW create_owner");

    /* Probe whether Wayland backend is active */
    HWND probe = CreateWindowExW(0, L"DayZMainCls1440", L"probe", WS_POPUP | WS_VISIBLE,
                                 0, 0, 16, 16, NULL, NULL, hi, NULL);
    DWORD a = 0, m = 0;
    int r = -2;
    BOOL have_wl = (probe && p_compose && p_compose(probe, 0, 0, &a, &m, &r));
    if (probe) DestroyWindow(probe);
    if (getenv("DAYZ1440_NEED_WAYLAND") && !have_wl) {
        fprintf(stderr, "FAIL: DAYZ1440_NEED_WAYLAND=1 set but Wayland is unavailable\n");
        return 1;
    }

    test_ulw_indirect_contract(hi, have_wl);
    test_owned_shadow_popups(hi, have_wl);

    if (g_fails) {
        printf("TEST_DAYZ_LAUNCHER_1440 FAILED (%d failures, wayland=%d)\n", g_fails, (int)have_wl);
        return 1;
    }
    printf("TEST_DAYZ_LAUNCHER_1440 OK (wayland=%d)\n", (int)have_wl);
    return 0;
}
