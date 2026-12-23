/*
 * Regression test for WWM (Where Winds Meet) unclickable dialog bug:
 * DuiShadowWnd (WS_EX_LAYERED | WS_EX_TRANSPARENT owned toplevel) must get an empty Wayland
 * input region (input_rects == 0) immediately on ShowWindow(SW_SHOWNA) before UpdateLayeredWindow,
 * keep it across UpdateLayeredWindow/SetWindowRgn/hide+show, restore full or wrgn input region
 * when WS_EX_TRANSPARENT or WS_EX_LAYERED is cleared, handle LWA_ALPHA==0 + sticky 0x80u across
 * WS_EX_LAYERED removal until SWP_FRAMECHANGED, never mark modal on click-through, and preserve
 * Win32 WindowFromPoint/ChildWindowFromPoint and post_mouse fallback semantics.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include "test_hooks.h"

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef BOOL (WINAPI *compose_t)(HWND, int, int, DWORD *, DWORD *, int *);
typedef int  (WINAPI *hints_t)(HWND, int);
typedef BOOL (WINAPI *pointer_t)(HWND, int, int, UINT, BOOL, UINT);

static compose_t p_compose;
static hints_t   p_hints;
static pointer_t p_pointer;

static int g_owner_clicks = 0;
static int g_child_clicks = 0;
static int g_shadow_clicks = 0;

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static void wait_ms(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        pump();
        DWORD now = GetTickCount();
        if ((int)(end - now) <= 0) break;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 15, QS_ALLINPUT);
    }
}

static LRESULT CALLBACK owner_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_LBUTTONDOWN) g_owner_clicks++;
    return DefWindowProcW(h, msg, wp, lp);
}

static LRESULT CALLBACK child_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_LBUTTONDOWN) g_child_clicks++;
    return DefWindowProcW(h, msg, wp, lp);
}

static LRESULT CALLBACK shadow_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_LBUTTONDOWN) g_shadow_clicks++;
    return DefWindowProcW(h, msg, wp, lp);
}

static BOOL get_input_rects(HWND h, int *rects_out)
{
    if (!p_compose) return FALSE;
    DWORD a = 0, m = 0;
    int r = -2;
    if (!p_compose(h, 0, 0, &a, &m, &r)) return FALSE;
    *rects_out = r;
    return TRUE;
}

static HDC make_argb_dc(int w, int h, HBITMAP *out_bm)
{
    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), w, -h, 1, 32, BI_RGB, 0, 0, 0, 0, 0 } };
    DWORD *bits = NULL;
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    if (bm && bits) {
        SelectObject(dc, bm);
        for (int i = 0; i < w * h; i++) bits[i] = 0x40101010u;
    }
    *out_bm = bm;
    return dc;
}

int main(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    p_compose = (compose_t)GetProcAddress(u32, "TitaniaWlTestCompose");
    p_hints   = (hints_t)GetProcAddress(u32, "TitaniaWlTestHints");
    p_pointer = (pointer_t)GetProcAddress(u32, "TitaniaWlTestPointer");
    CHECK((p_compose && p_hints && p_pointer) || !test_hooks_on(), "a test hook is missing");

    WNDCLASSW wc = { 0 };
    wc.hInstance = hi;
    wc.lpfnWndProc = owner_proc;
    wc.lpszClassName = L"WwmConsentOwner1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW owner");
    wc.lpfnWndProc = child_proc;
    wc.lpszClassName = L"WwmConsentChild1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW child");
    wc.lpfnWndProc = shadow_proc;
    wc.lpszClassName = L"DuiShadowWnd1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW shadow");

    HWND owner = CreateWindowExW(0, L"WwmConsentOwner1440", L"ConsentDialog",
                                 WS_POPUP | WS_VISIBLE, 100, 100, 300, 200, NULL, NULL, hi, NULL);
    CHECK(owner != NULL, "CreateWindowExW owner");
    HWND child = CreateWindowExW(0, L"WwmConsentChild1440", L"AcceptBtn",
                                 WS_CHILD | WS_VISIBLE, 50, 40, 120, 60, owner, NULL, hi, NULL);
    CHECK(child != NULL, "CreateWindowExW child");

    /* Exact WWM DuiShadowWnd pattern: owned WS_EX_LAYERED | WS_EX_TRANSPARENT, ShowWindow(SW_SHOWNA) BEFORE UpdateLayeredWindow */
    HWND shadow = CreateWindowExW(WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW,
                                  L"DuiShadowWnd1440", L"",
                                  WS_POPUP, 80, 80, 340, 240, owner, NULL, hi, NULL);
    CHECK(shadow != NULL, "CreateWindowExW shadow");
    ShowWindow(shadow, SW_SHOWNA);
    pump();

    int rects = -2;
    BOOL have_wl = get_input_rects(owner, &rects);
    if (have_wl) {
        CHECK(rects == -1, "owner initial input_rects=%d, expected -1", rects);
        CHECK(get_input_rects(shadow, &rects) && rects == 0,
              "shadow input_rects immediately after ShowWindow(SW_SHOWNA) before ULW=%d, expected 0", rects);
    }

    /* Win32 hit-testing passes straight through shadow to owner/child */
    POINT pt_child = { 100 + 50 + 20, 100 + 40 + 20 }; /* (170, 160) inside child */
    POINT pt_owner = { 100 + 250, 100 + 150 };         /* (350, 250) inside owner, outside child */
    CHECK(WindowFromPoint(pt_child) == child, "WindowFromPoint(child) got %p expected %p",
          (void *)WindowFromPoint(pt_child), (void *)child);
    CHECK(WindowFromPoint(pt_owner) == owner, "WindowFromPoint(owner) got %p expected %p",
          (void *)WindowFromPoint(pt_owner), (void *)owner);
    POINT c_in = { 70, 60 }, c_out = { 250, 150 };
    CHECK(ChildWindowFromPoint(owner, c_in) == child, "ChildWindowFromPoint inside child");
    CHECK(ChildWindowFromPoint(owner, c_out) == owner, "ChildWindowFromPoint outside child");

    /* UpdateLayeredWindow must keep input_rects == 0 */
    HBITMAP bm = NULL;
    HDC src_dc = make_argb_dc(340, 240, &bm);
    CHECK(src_dc && bm, "make_argb_dc");
    POINT dst_pt = { 80, 80 }, src_pt = { 0, 0 };
    SIZE sz = { 340, 240 };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    CHECK(UpdateLayeredWindow(shadow, NULL, &dst_pt, &sz, src_dc, &src_pt, 0, &bf, ULW_ALPHA),
          "UpdateLayeredWindow shadow");
    if (have_wl) {
        CHECK(get_input_rects(shadow, &rects) && rects == 0,
              "shadow input_rects after UpdateLayeredWindow=%d, expected 0", rects);
    }

    /* post_mouse fallback: even if pointer event arrives on click-through shadow, it routes to owner/child underneath */
    if (have_wl && p_pointer) {
        wait_ms(120);
        g_owner_clicks = g_child_clicks = g_shadow_clicks = 0;
        /* (90, 80) relative to shadow (80, 80) = screen (170, 160) -> inside child! */
        CHECK(p_pointer(shadow, 90, 80, 0x110, TRUE, 5100), "inject click on shadow over child");
        CHECK(p_pointer(shadow, 90, 80, 0x110, FALSE, 5101), "inject release on shadow over child");
        wait_ms(80);
        CHECK(g_shadow_clicks == 0, "click-through shadow received %d clicks, expected 0", g_shadow_clicks);
        CHECK(g_child_clicks >= 1, "underlying child received %d clicks, expected >= 1", g_child_clicks);
    }

    /* Click-through owned window must not become modal when owner is disabled */
    if (have_wl && p_hints) {
        wait_ms(120);
        EnableWindow(owner, FALSE);
        pump();
        int dlg_bits = p_hints(shadow, 4);
        CHECK(dlg_bits >= 0 && (dlg_bits & 4) == 0,
              "click-through shadow must not set modal bit (dlg_bits=%d)", dlg_bits);
        EnableWindow(owner, TRUE);
        pump();
    }

    /* Hide and re-show must preserve input_rects == 0 */
    ShowWindow(shadow, SW_HIDE);
    ShowWindow(shadow, SW_SHOWNA);
    pump();
    if (have_wl) {
        CHECK(get_input_rects(shadow, &rects) && rects == 0,
              "shadow input_rects after hide+show=%d, expected 0", rects);
    }

    /* SetWindowRgn on click-through window must NOT overwrite empty input region, and wrgn restores when click-through clears */
    CHECK(SetWindowRgn(shadow, CreateRectRgn(0, 0, 300, 220), TRUE) == 1, "SetWindowRgn on click-through shadow");
    if (have_wl) {
        CHECK(get_input_rects(shadow, &rects) && rects == 0,
              "shadow input_rects after SetWindowRgn while click-through=%d, expected 0", rects);
    }
    CHECK(WindowFromPoint(pt_child) == child, "WindowFromPoint still passes through after SetWindowRgn");

    /* Clear WS_EX_TRANSPARENT (keeping WS_EX_LAYERED): wrgn input region (1 rect) must be restored */
    LONG_PTR ex = GetWindowLongPtrW(shadow, GWL_EXSTYLE);
    SetWindowLongPtrW(shadow, GWL_EXSTYLE, ex & ~WS_EX_TRANSPARENT);
    if (have_wl) {
        CHECK(get_input_rects(shadow, &rects) && rects == 1,
              "shadow input_rects after clearing WS_EX_TRANSPARENT (with wrgn)=%d, expected 1", rects);
    }
    CHECK(WindowFromPoint(pt_child) == shadow, "WindowFromPoint hits shadow after clearing WS_EX_TRANSPARENT");

    /* Re-add WS_EX_TRANSPARENT (keeping WS_EX_LAYERED): empty input region (0) returns */
    SetWindowLongPtrW(shadow, GWL_EXSTYLE, ex | WS_EX_TRANSPARENT);
    if (have_wl) {
        CHECK(get_input_rects(shadow, &rects) && rects == 0,
              "shadow input_rects after re-adding WS_EX_TRANSPARENT=%d, expected 0", rects);
    }
    CHECK(WindowFromPoint(pt_child) == child, "WindowFromPoint passes through after re-adding WS_EX_TRANSPARENT");

    /* Remove wrgn while click-through -> stays 0; then clear WS_EX_LAYERED -> restores full surface (-1) */
    CHECK(SetWindowRgn(shadow, NULL, FALSE) == 1, "SetWindowRgn(NULL) while click-through");
    if (have_wl) {
        CHECK(get_input_rects(shadow, &rects) && rects == 0,
              "shadow input_rects after SetWindowRgn(NULL) while click-through=%d, expected 0", rects);
    }
    SetWindowLongPtrW(shadow, GWL_EXSTYLE, ex & ~WS_EX_LAYERED);
    if (have_wl) {
        CHECK(get_input_rects(shadow, &rects) && rects == -1,
              "shadow input_rects after clearing WS_EX_LAYERED=%d, expected -1", rects);
    }
    SetWindowLongPtrW(shadow, GWL_EXSTYLE, (ex & ~(WS_EX_LAYERED | WS_EX_TRANSPARENT)));
    CHECK(WindowFromPoint(pt_child) == shadow, "WindowFromPoint hits shadow after clearing WS_EX_LAYERED|WS_EX_TRANSPARENT");

    DestroyWindow(shadow);
    DeleteObject(bm);
    DeleteDC(src_dc);

    /* LWA_ALPHA == 0 click-through, restore on alpha > 0, and sticky 0x80u across WS_EX_LAYERED removal until SWP_FRAMECHANGED */
    HWND lwa = CreateWindowExW(WS_EX_LAYERED, L"DuiShadowWnd1440", L"LwaWin",
                               WS_POPUP | WS_VISIBLE, 120, 120, 260, 160, NULL, NULL, hi, NULL);
    CHECK(lwa != NULL, "CreateWindowExW lwa");
    pump();

    POINT pt_lwa = { 170, 160 }; /* overlaps child inside owner */
    if (have_wl) {
        CHECK(get_input_rects(lwa, &rects) && rects == -1,
              "lwa initial input_rects=%d, expected -1", rects);
    }
    CHECK(SetLayeredWindowAttributes(lwa, 0, 128, LWA_ALPHA), "SetLayeredWindowAttributes(128)");
    if (have_wl) {
        CHECK(get_input_rects(lwa, &rects) && rects == -1,
              "lwa input_rects at alpha=128=%d, expected -1", rects);
    }
    CHECK(WindowFromPoint(pt_lwa) == lwa, "WindowFromPoint hits lwa at alpha=128");

    CHECK(SetLayeredWindowAttributes(lwa, 0, 0, LWA_ALPHA), "SetLayeredWindowAttributes(0)");
    if (have_wl) {
        CHECK(get_input_rects(lwa, &rects) && rects == 0,
              "lwa input_rects at alpha=0=%d, expected 0", rects);
    }
    CHECK(WindowFromPoint(pt_lwa) == child, "WindowFromPoint passes through lwa at alpha=0");

    CHECK(SetLayeredWindowAttributes(lwa, 0, 200, LWA_ALPHA), "SetLayeredWindowAttributes(200)");
    if (have_wl) {
        CHECK(get_input_rects(lwa, &rects) && rects == -1,
              "lwa input_rects restored at alpha=200=%d, expected -1", rects);
    }
    CHECK(WindowFromPoint(pt_lwa) == lwa, "WindowFromPoint hits lwa at alpha=200");

    /* Set alpha=0, remove WS_EX_LAYERED -> sticky 0x80u keeps input_rects == 0 until SWP_FRAMECHANGED */
    CHECK(SetLayeredWindowAttributes(lwa, 0, 0, LWA_ALPHA), "SetLayeredWindowAttributes(0) before strip");
    if (have_wl) {
        CHECK(get_input_rects(lwa, &rects) && rects == 0,
              "lwa input_rects at alpha=0 before strip=%d, expected 0", rects);
    }
    LONG_PTR lwa_ex = GetWindowLongPtrW(lwa, GWL_EXSTYLE);
    SetWindowLongPtrW(lwa, GWL_EXSTYLE, lwa_ex & ~WS_EX_LAYERED);
    if (have_wl) {
        CHECK(get_input_rects(lwa, &rects) && rects == 0,
              "lwa input_rects must stay 0 across WS_EX_LAYERED removal (sticky 0x80u), got %d", rects);
    }
    CHECK(WindowFromPoint(pt_lwa) == child, "WindowFromPoint stays click-through under sticky 0x80u");

    CHECK(SetWindowPos(lwa, NULL, 0, 0, 0, 0,
                       SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED),
          "SetWindowPos(SWP_FRAMECHANGED) clears sticky 0x80u");
    if (have_wl) {
        CHECK(get_input_rects(lwa, &rects) && rects == -1,
              "lwa input_rects after SWP_FRAMECHANGED=%d, expected -1", rects);
    }
    CHECK(WindowFromPoint(pt_lwa) == lwa, "WindowFromPoint hits lwa after SWP_FRAMECHANGED");

    /* Repeat sticky 0x80u with a non-empty wrgn: SWP_FRAMECHANGED must restore wrgn rect count (1) */
    SetWindowLongPtrW(lwa, GWL_EXSTYLE, lwa_ex | WS_EX_LAYERED);
    CHECK(SetLayeredWindowAttributes(lwa, 0, 0, LWA_ALPHA), "SetLayeredWindowAttributes(0) with wrgn");
    CHECK(SetWindowRgn(lwa, CreateRectRgn(0, 0, 260, 160), FALSE) == 1, "SetWindowRgn on alpha=0 lwa");
    if (have_wl) {
        CHECK(get_input_rects(lwa, &rects) && rects == 0,
              "lwa input_rects with wrgn + alpha=0=%d, expected 0", rects);
    }
    SetWindowLongPtrW(lwa, GWL_EXSTYLE, lwa_ex & ~WS_EX_LAYERED);
    if (have_wl) {
        CHECK(get_input_rects(lwa, &rects) && rects == 0,
              "lwa input_rects sticky 0x80u with wrgn=%d, expected 0", rects);
    }
    CHECK(SetWindowPos(lwa, NULL, 0, 0, 0, 0,
                       SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED),
          "SWP_FRAMECHANGED with wrgn");
    if (have_wl) {
        CHECK(get_input_rects(lwa, &rects) && rects == 1,
              "lwa input_rects after SWP_FRAMECHANGED with wrgn=%d, expected 1", rects);
    }

    DestroyWindow(lwa);
    DestroyWindow(owner);

    if (g_fails) {
        printf("TEST_WWM_LAYERED_CLICKTHROUGH_1440 FAILED (%d failures, wayland=%d)\n", g_fails, (int)have_wl);
        return 1;
    }
    printf("TEST_WWM_LAYERED_CLICKTHROUGH_1440 OK (wayland=%d)\n", (int)have_wl);
    return 0;
}
