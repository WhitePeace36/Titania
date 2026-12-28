/*
 * Regression test for Steam UI Issues #1 and #2B (Wave A: src/wayland_foreign.cpp):
 *   1. Issue #1: Cross-process embedded child hosted inside an owned borderless xdg_popup
 *      (Steam tab dropdown menus: WS_POPUP | WS_EX_TOOLWINDOW, promoted to xdg_popup) becomes
 *      placed & viewable, presents GDI frames and swapchain overlay surfaces, survives hide ->
 *      re-show, and cleanly switches host surfaces when reparented between two xdg_popups
 *      (both having surf_serial == 0).
 *   2. Issue #2B: Hide -> re-show of a kept swapchain frame (e->kept && want) drops any
 *      wp_linux_drm_syncobj_surface_v1 (explicit sync) and re-attaches the kept buffer with full
 *      damage so KWin maps the recreated wl_subsurface without protocol errors.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test_hooks.h"

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)
#define N(h) ((unsigned long)(ULONG_PTR)(h))

typedef long long (WINAPI *xembed_t)(HWND, int, int, unsigned long long *);
typedef int (WINAPI *hints_t)(HWND, int);
typedef int (WINAPI *dmabuf_t)(int, const void *, UINT, const void *, UINT, const void *, UINT, void *, int);

static xembed_t p_xembed;
static hints_t  p_hints;
static dmabuf_t p_dmabuf;

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static BOOL wait_pumping(HANDLE h, DWORD ms)
{
    DWORD t0 = GetTickCount(), r;
    while ((r = MsgWaitForMultipleObjects(1, &h, FALSE, 10, QS_ALLINPUT)) != WAIT_OBJECT_0) {
        pump();
        if (r == WAIT_FAILED || GetTickCount() - t0 > ms) return FALSE;
    }
    return TRUE;
}

#define UNTIL(c) do { \
    for (DWORD t_ = GetTickCount(); !(c) && GetTickCount() - t_ < 5000; ) { \
        MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT); \
        pump(); \
    } \
} while (0)

enum { M_FILL = WM_APP + 1, M_SWAPCHAIN };

static unsigned long long g_chan[4];

static LRESULT CALLBACK kid_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_ERASEBKGND: return 1;
    case WM_DESTROY: PostQuitMessage(0); break;
    case WM_CLOSE: DestroyWindow(h); return 0;
    case M_FILL: {
        HDC dc = GetDC(h);
        RECT r = { 0, 0, 160, 120 };
        HBRUSH b = CreateSolidBrush((COLORREF)wp);
        FillRect(dc, &r, b);
        DeleteObject(b);
        ReleaseDC(h, dc);
        GdiFlush();
        return 1;
    }
    case M_SWAPCHAIN:
        g_chan[0] = N(h);
        g_chan[1] = N(GetParent(h));
        return (LRESULT)p_xembed(NULL, -2, wp ? 12 : 10, g_chan) >= 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static int run_kid(HWND par, HANDLE ready)
{
    WNDCLASSW wc = { 0, kid_proc, 0, 0, GetModuleHandleW(NULL), NULL,
                     LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), NULL, NULL, L"se1440kid" };
    RegisterClassW(&wc);
    HWND e = CreateWindowExW(0, L"se1440kid", L"kid", WS_CHILD | WS_VISIBLE,
                             0, 0, 160, 120, par, (HMENU)7, NULL, NULL);
    if (!e) return 100;
    SetEvent(ready);
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
    return 0;
}

static void check_color(HWND host, DWORD want, unsigned long long *prev_frames, const char *what)
{
    unsigned long long out[4] = { 0 };
    long long c = -9;
    for (DWORD t0 = GetTickCount();
         ((c = p_xembed(host, 40, 40, out)) != (long long)want || out[1] <= *prev_frames) &&
         GetTickCount() - t0 < 5000; ) {
        MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
        pump();
    }
    CHECK(c == (long long)want && out[0] == 1 && out[1] > *prev_frames,
          "%s: got pixel %06llx count=%llu frames=%llu (prev=%llu), want %06lx",
          what, c, out[0], out[1], *prev_frames, (unsigned long)want);
    *prev_frames = out[1];
}

static void check_steam_hook(HWND host, int want_sync, const char *what)
{
    long long bits = p_xembed(host, -12, 0, NULL);
    long long need = 0x2F | (want_sync ? 0x10 : 0);
    CHECK((bits & need) == need, "%s: tt_wl_test_embed_steam=0x%llx, want bits 0x%llx (sync=%d)",
          what, bits, need, want_sync);
}

static LRESULT CALLBACK unpainted_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ERASEBKGND) return 1;
    if (m == WM_PAINT) { ValidateRect(h, NULL); return 0; }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_hover_switch_and_siblings(HWND owner, int want_sync)
{
    unsigned long long wi[4] = { 0 }, ei[4] = { 0 };

    /* 1. Two embedded-child xdg_popups going through Steam tab hover-switch cycles:
     *    ShowWindow(SW_SHOWNA) -> ShowWindow(SW_HIDE) -> ShowWindow(SW_SHOWNA). */
    HWND popA = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"se1440host", L"hoverA",
                                WS_POPUP | WS_CLIPSIBLINGS,
                                90, 90, 145, 120, owner, NULL, NULL, NULL);
    HWND popB = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"se1440host", L"hoverB",
                                WS_POPUP | WS_CLIPSIBLINGS,
                                180, 90, 132, 120, owner, NULL, NULL, NULL);
    CHECK(popA && popB, "create hover popups A & B");

    ShowWindow(popA, SW_SHOWNA);
    UNTIL((p_hints(popA, 0x4A) & 0x07) == 0x07);
    CHECK(p_xembed(popA, -12, 1, wi) == 1, "inspect popA 1st show");
    unsigned long long serA0 = wi[0], repA0 = wi[1];
    CHECK(serA0 > 0, "popA 1st show must have nonzero surf_serial (got %llu)", serA0);

    CHECK(p_xembed(popA, -12, 2 | (0 << 4), ei) == 1, "attach Steam embed pair slot 0 on popA");
    CHECK((ei[0] & 0xF) == 0x7 && (ei[1] & 0x1F) == 0xF && ei[3] == serA0,
          "popA slot 0 initial state: surf=0x%llx over=0x%llx pser=%llu want=%llu",
          ei[0], ei[1], ei[3], serA0);
    if (want_sync) CHECK((ei[1] & 32) != 0, "popA slot 0 explicit-sync object attached");
    CHECK(p_xembed(popA, -12, 1, wi) == 1 && wi[2] == 1, "popA embeds_has must be 1 while attached");

    /* Hover to tab B: show popB, attach slot 1, then hide popA. */
    ShowWindow(popB, SW_SHOWNA);
    UNTIL((p_hints(popB, 0x4A) & 0x07) == 0x07);
    CHECK(p_xembed(popB, -12, 1, wi) == 1, "inspect popB 1st show");
    unsigned long long serB0 = wi[0], repB0 = wi[1];
    CHECK(serB0 > 0 && serB0 != serA0, "popB must have distinct nonzero surf_serial (%llu vs %llu)", serB0, serA0);
    CHECK(p_xembed(popB, -12, 2 | (1 << 4), ei) == 1, "attach Steam embed pair slot 1 on popB");
    CHECK((ei[0] & 0xF) == 0x7 && (ei[1] & 0x1F) == 0xF && ei[3] == serB0,
          "popB slot 1 initial state: surf=0x%llx over=0x%llx pser=%llu want=%llu",
          ei[0], ei[1], ei[3], serB0);

    ShowWindow(popA, SW_HIDE);
    pump();
    CHECK((p_hints(popA, 0x4A) & 0x06) == 0, "popA must be unmapped after SW_HIDE");
    CHECK(p_xembed(popA, -12, 1, wi) == 1, "inspect popA after SW_HIDE");
    unsigned long long serA1 = wi[0], repA1 = wi[1];
    CHECK(serA1 > serA0 && repA1 > repA0 && wi[2] == 0 && (wi[3] & 9) == 9,
          "popA popup_unmap must replace surface cleanly (ser %llu->%llu rep %llu->%llu has=%llu flags=0x%llx)",
          serA0, serA1, repA0, repA1, wi[2], wi[3]);
    CHECK(p_xembed(popA, -12, 3 | (0 << 4), ei) == 1, "inspect slot 0 after popA SW_HIDE");
    CHECK(ei[0] == 0 && (ei[1] & 0x1F) == 16 && ei[3] == 0,
          "popA hide must detach both e->surf and e->over with kept frame (surf=0x%llx over=0x%llx pser=%llu)",
          ei[0], ei[1], ei[3]);
    /* Symptom 1A: racing tt_wl_embed_present while unplaced (!placed) must NOT wipe kept/buf */
    CHECK(p_xembed(popA, -12, 6 | (0 << 4), ei) == 1 && (ei[1] & 0x1F) == 16,
          "Symptom 1A: present while !placed must preserve kept frame (over=0x%llx)", ei[1]);

    /* Hover back to tab A (2nd show): re-show popA, re-place slot 0, hide popB. */
    ShowWindow(popA, SW_SHOWNA);
    UNTIL((p_hints(popA, 0x4A) & 0x07) == 0x07);
    CHECK(p_xembed(popA, -12, 4 | (0 << 4), ei) == 1, "re-place slot 0 on popA 2nd show");
    CHECK((ei[0] & 0xF) == 0x7 && (ei[1] & 0x3F) == 0xF && ei[2] == 1 && ei[3] == serA1,
          "popA 2nd show must remap e->surf & kept e->over (surf=0x%llx over=0x%llx reshown=%llu pser=%llu want=%llu)",
          ei[0], ei[1], ei[2], ei[3], serA1);

    ShowWindow(popB, SW_HIDE);
    pump();
    CHECK(p_xembed(popB, -12, 1, wi) == 1, "inspect popB after SW_HIDE");
    unsigned long long serB1 = wi[0], repB1 = wi[1];
    CHECK(serB1 > serB0 && repB1 > repB0 && wi[2] == 0 && (wi[3] & 9) == 9,
          "popB popup_unmap must replace surface cleanly (ser %llu->%llu rep %llu->%llu has=%llu flags=0x%llx)",
          serB0, serB1, repB0, repB1, wi[2], wi[3]);
    CHECK(p_xembed(popB, -12, 3 | (1 << 4), ei) == 1 && ei[0] == 0 && (ei[1] & 0x1F) == 16 && ei[3] == 0,
          "popB hide must detach both e->surf and e->over (surf=0x%llx over=0x%llx pser=%llu)",
          ei[0], ei[1], ei[3]);

    /* Re-show popB (2nd show) + 3rd show of popA (2nd reshown cycle). */
    ShowWindow(popB, SW_SHOWNA);
    UNTIL((p_hints(popB, 0x4A) & 0x07) == 0x07);
    CHECK(p_xembed(popB, -12, 4 | (1 << 4), ei) == 1, "re-place slot 1 on popB 2nd show");
    CHECK((ei[0] & 0xF) == 0x7 && (ei[1] & 0x3F) == 0xF && ei[2] == 1 && ei[3] == serB1,
          "popB 2nd show must remap e->surf & kept e->over (surf=0x%llx over=0x%llx reshown=%llu pser=%llu want=%llu)",
          ei[0], ei[1], ei[2], ei[3], serB1);

    ShowWindow(popA, SW_HIDE);
    pump();
    CHECK(p_xembed(popA, -12, 1, wi) == 1 && wi[0] > serA1 && wi[2] == 0,
          "popA 2nd hide must increment surf_serial again (%llu -> %llu)", serA1, wi[0]);
    unsigned long long serA2 = wi[0];
    ShowWindow(popA, SW_SHOWNA);
    UNTIL((p_hints(popA, 0x4A) & 0x07) == 0x07);
    CHECK(p_xembed(popA, -12, 4 | (0 << 4), ei) == 1, "re-place slot 0 on popA 3rd show");
    CHECK((ei[0] & 0xF) == 0x7 && (ei[1] & 0x3F) == 0xF && ei[2] == 2 && ei[3] == serA2,
          "popA 3rd show must increment reshown to 2 (surf=0x%llx over=0x%llx reshown=%llu pser=%llu want=%llu)",
          ei[0], ei[1], ei[2], ei[3], serA2);

    p_xembed(popA, -12, 5 | (0 << 4), NULL);
    p_xembed(popB, -12, 5 | (1 << 4), NULL);
    DestroyWindow(popA);
    DestroyWindow(popB);

    /* 2. Sibling: unpaced xdg_toplevel hide -> re-show with embedded child must replace surface. */
    HWND top_sib = CreateWindowExW(0, L"se1440host", L"top_sib", WS_OVERLAPPEDWINDOW,
                                   60, 60, 240, 180, NULL, NULL, NULL, NULL);
    CHECK(top_sib != NULL, "create sibling toplevel");
    ShowWindow(top_sib, SW_SHOW);
    UNTIL(p_xembed(top_sib, -12, 1, wi) == 1 && (wi[3] & 6) == 6);
    CHECK(p_xembed(top_sib, -12, 1, wi) == 1 && (wi[3] & 6) == 6, "sibling toplevel mapped & configured");
    unsigned long long serT0 = wi[0], repT0 = wi[1];
    CHECK(serT0 > 0, "sibling toplevel surf_serial > 0");

    CHECK(p_xembed(top_sib, -12, 2 | (0 << 4), ei) == 1, "attach embed pair on sibling toplevel");
    CHECK(p_xembed(top_sib, -12, 1, wi) == 1 && wi[2] == 1, "sibling toplevel embeds_has == 1");
    ShowWindow(top_sib, SW_HIDE);
    pump();
    CHECK(p_xembed(top_sib, -12, 1, wi) == 1, "inspect sibling toplevel after SW_HIDE");
    unsigned long long serT1 = wi[0], repT1 = wi[1];
    CHECK(serT1 > serT0 && repT1 > repT0 && wi[2] == 0 && (wi[3] & 9) == 9,
          "unpaced toplevel hide with embed must replace surface (ser %llu->%llu rep %llu->%llu has=%llu flags=0x%llx)",
          serT0, serT1, repT0, repT1, wi[2], wi[3]);
    CHECK(p_xembed(top_sib, -12, 3 | (0 << 4), ei) == 1 && ei[0] == 0 && (ei[1] & 0x1F) == 16 && ei[3] == 0,
          "unpaced toplevel hide must detach both e->surf and e->over (surf=0x%llx over=0x%llx pser=%llu)",
          ei[0], ei[1], ei[3]);

    ShowWindow(top_sib, SW_SHOW);
    UNTIL(p_xembed(top_sib, -12, 1, wi) == 1 && (wi[3] & 6) == 6);
    CHECK(p_xembed(top_sib, -12, 4 | (0 << 4), ei) == 1, "re-place slot 0 on re-shown toplevel");
    CHECK((ei[0] & 0xF) == 0x7 && (ei[1] & 0x3F) == 0xF && ei[2] == 1 && ei[3] == serT1,
          "re-shown toplevel must remap e->surf & kept e->over (surf=0x%llx over=0x%llx reshown=%llu pser=%llu want=%llu)",
          ei[0], ei[1], ei[2], ei[3], serT1);
    p_xembed(top_sib, -12, 5 | (0 << 4), NULL);
    DestroyWindow(top_sib);

    /* 3. Sibling: wl_subsurface shadow popup hide -> re-show with embedded child. */
    HWND sub_pop = CreateWindowExW(WS_EX_LAYERED | WS_EX_TRANSPARENT, L"se1440host", L"",
                                   WS_POPUP | WS_CLIPCHILDREN | WS_DISABLED,
                                   40, 40, 120, 40, owner, NULL, NULL, NULL);
    CHECK(sub_pop != NULL, "create sibling subsurface popup");
    ShowWindow(sub_pop, SW_SHOWNA);
    UNTIL((p_hints(sub_pop, 0x4A) & 0x35) == 0x35);
    CHECK((p_hints(sub_pop, 0x4A) & 0x35) == 0x35, "sub_pop mapped as wl_subsurface (0x4A=0x%x)", p_hints(sub_pop, 0x4A));
    CHECK(p_xembed(sub_pop, -12, 1, wi) == 1 && wi[0] > 0, "sub_pop nonzero surf_serial (%llu)", wi[0]);
    unsigned long long serS0 = wi[0], repS0 = wi[1];

    CHECK(p_xembed(sub_pop, -12, 2 | (0 << 4), ei) == 1, "attach embed pair on sub_pop");
    ShowWindow(sub_pop, SW_HIDE);
    pump();
    CHECK(p_xembed(sub_pop, -12, 1, wi) == 1, "inspect sub_pop after SW_HIDE");
    unsigned long long serS1 = wi[0], repS1 = wi[1];
    CHECK(serS1 > serS0 && repS1 > repS0 && wi[2] == 0,
          "subsurface_unmap with embed must replace surface (ser %llu->%llu rep %llu->%llu has=%llu)",
          serS0, serS1, repS0, repS1, wi[2]);
    CHECK(p_xembed(sub_pop, -12, 3 | (0 << 4), ei) == 1 && ei[0] == 0 && (ei[1] & 0x1F) == 16 && ei[3] == 0,
          "subsurface_unmap must detach both e->surf and e->over (surf=0x%llx over=0x%llx pser=%llu)",
          ei[0], ei[1], ei[3]);

    ShowWindow(sub_pop, SW_SHOWNA);
    UNTIL((p_hints(sub_pop, 0x4A) & 0x35) == 0x35);
    CHECK(p_xembed(sub_pop, -12, 4 | (0 << 4), ei) == 1, "re-place slot 0 on re-shown sub_pop");
    CHECK((ei[0] & 0xF) == 0x7 && (ei[1] & 0x3F) == 0xF && ei[2] == 1 && ei[3] == serS1,
          "re-shown sub_pop must remap e->surf & kept e->over (surf=0x%llx over=0x%llx reshown=%llu pser=%llu want=%llu)",
          ei[0], ei[1], ei[2], ei[3], serS1);
    p_xembed(sub_pop, -12, 5 | (0 << 4), NULL);
    DestroyWindow(sub_pop);
    pump();

    /* 4. Symptom 1C: unpainted WS_EX_COMPOSITED popup gets transparent 0x00000000 bg + opaque_state=0. */
    WNDCLASSW uwc = { 0, unpainted_proc, 0, 0, GetModuleHandleW(NULL), NULL,
                      LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), NULL, NULL, L"se1440unpainted" };
    RegisterClassW(&uwc);
    HWND pop_comp = CreateWindowExW(WS_EX_COMPOSITED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"se1440unpainted", L"comp",
                                    WS_POPUP | WS_CLIPSIBLINGS,
                                    100, 100, 128, 120, owner, NULL, NULL, NULL);
    CHECK(pop_comp != NULL, "create WS_EX_COMPOSITED popup");
    ShowWindow(pop_comp, SW_SHOWNA);
    UNTIL((p_hints(pop_comp, 0x4A) & 0x07) == 0x07);
    CHECK(p_xembed(pop_comp, -12, 1, wi) == 1 && (wi[3] & 48) == 48,
          "Symptom 1C: unpainted WS_EX_COMPOSITED popup must be transparent & non-opaque (flags=0x%llx)", wi[3]);
    DestroyWindow(pop_comp);

    /* 5. Symptom 2: Alt-Tab parent deactivation unmaps non-grabbing non-WS_EX_TOPMOST xdg_popups
     *    (keeping WS_EX_TOPMOST mapped and Win32 visibility untouched) and re-maps on reactivation. */
    HWND pop_norm = CreateWindowExW(WS_EX_COMPOSITED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"se1440host", L"norm_drop",
                                    WS_POPUP | WS_CLIPSIBLINGS,
                                    90, 90, 128, 160, owner, NULL, NULL, NULL);
    HWND pop_top  = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"se1440host", L"top_drop",
                                    WS_POPUP | WS_CLIPSIBLINGS,
                                    230, 90, 128, 160, owner, NULL, NULL, NULL);
    CHECK(pop_norm && pop_top, "create Symptom 2 popups");
    ShowWindow(pop_norm, SW_SHOWNA);
    ShowWindow(pop_top, SW_SHOWNA);
    UNTIL((p_hints(pop_norm, 0x4A) & 0x07) == 0x07 && (p_hints(pop_top, 0x4A) & 0x07) == 0x07);
    CHECK((p_hints(pop_norm, 0x4A) & 0x07) == 0x07, "pop_norm mapped before Alt-Tab");
    CHECK((p_hints(pop_top, 0x4A) & 0x07) == 0x07, "pop_top mapped before Alt-Tab");

    /* Simulate parent toplevel losing XDG_TOPLEVEL_STATE_ACTIVATED (Alt-Tab away) */
    CHECK(p_hints(owner, 0x5C) == 1, "owner deactivated (0x5C)");
    pump();
    CHECK((p_hints(pop_norm, 0x4A) & 0x06) == 0,
          "Symptom 2: non-topmost xdg_popup must unmap on parent deactivation (0x4A=0x%x)", p_hints(pop_norm, 0x4A));
    CHECK(IsWindowVisible(pop_norm), "Symptom 2: Win32 visibility preserved while deactivated");
    CHECK((p_hints(pop_top, 0x4A) & 0x07) == 0x07,
          "Symptom 2: WS_EX_TOPMOST xdg_popup must STAY mapped on parent deactivation (0x4A=0x%x)", p_hints(pop_top, 0x4A));

    /* While parent is deactivated, newly shown non-topmost popup must stay unmapped until reactivation */
    HWND pop_while_deact = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"se1440host", L"deact_drop",
                                           WS_POPUP | WS_CLIPSIBLINGS,
                                           110, 110, 100, 80, owner, NULL, NULL, NULL);
    CHECK(pop_while_deact != NULL, "create pop_while_deact");
    ShowWindow(pop_while_deact, SW_SHOWNA);
    pump();
    CHECK((p_hints(pop_while_deact, 0x4A) & 0x06) == 0,
          "Symptom 2: popup shown while parent deactivated must wait (0x4A=0x%x)", p_hints(pop_while_deact, 0x4A));

    /* Simulate parent regaining XDG_TOPLEVEL_STATE_ACTIVATED (Alt-Tab back) */
    CHECK(p_hints(owner, 0x5D) == 0, "owner reactivated (0x5D)");
    UNTIL((p_hints(pop_norm, 0x4A) & 0x07) == 0x07 && (p_hints(pop_while_deact, 0x4A) & 0x07) == 0x07);
    CHECK((p_hints(pop_norm, 0x4A) & 0x07) == 0x07,
          "Symptom 2: pop_norm must remap on parent reactivation (0x4A=0x%x)", p_hints(pop_norm, 0x4A));
    CHECK((p_hints(pop_while_deact, 0x4A) & 0x07) == 0x07,
          "Symptom 2: pop_while_deact must map on parent reactivation (0x4A=0x%x)", p_hints(pop_while_deact, 0x4A));
    CHECK((p_hints(pop_top, 0x4A) & 0x07) == 0x07, "Symptom 2: pop_top still mapped");

    DestroyWindow(pop_while_deact);
    DestroyWindow(pop_top);
    DestroyWindow(pop_norm);
    pump();
}

int main(int argc, char **argv)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    p_xembed = (xembed_t)GetProcAddress(u32, "TitaniaXembedTest");
    p_hints  = (hints_t)GetProcAddress(u32, "TitaniaWlTestHints");
    p_dmabuf = (dmabuf_t)GetProcAddress(u32, "TitaniaDmabufTest");

    if (argc > 3 && !strcmp(argv[1], "kid")) {
        HWND p = (HWND)(ULONG_PTR)strtoul(argv[2], NULL, 10);
        HANDLE ev = OpenEventA(EVENT_ALL_ACCESS, FALSE, argv[3]);
        int rc = run_kid(p, ev);
        if (ev) CloseHandle(ev);
        return rc;
    }

    if (!p_xembed || !p_hints || !p_dmabuf || !test_hooks_on()) {
        CHECK(0, "test hooks unavailable (TITANIA_TEST_HOOKS=1 required)");
        return 1;
    }

    WNDCLASSW wc = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL,
                     LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), (HBRUSH)(COLOR_WINDOW + 1), NULL, L"se1440host" };
    RegisterClassW(&wc);

    HWND owner = CreateWindowExW(0, L"se1440host", L"owner", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                 40, 40, 480, 360, NULL, NULL, NULL, NULL);
    CHECK(owner != NULL, "create owner");
    UNTIL(p_hints(owner, 1) > 0);
    pump();

    /* Owned borderless popup matching Steam tab dropdowns (0x20054) -> promoted to xdg_popup. */
    HWND popup = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"se1440host", L"popup1",
                                 WS_POPUP | WS_CLIPSIBLINGS,
                                 80, 80, 160, 120, owner, NULL, NULL, NULL);
    HWND panel = CreateWindowExW(0, L"se1440host", L"panel",
                                 WS_CHILD | WS_VISIBLE,
                                 0, 0, 160, 120, popup, NULL, NULL, NULL);
    CHECK(popup && panel, "create popup + panel");
    ShowWindow(popup, SW_SHOWNA);
    UNTIL((p_hints(popup, 0x4A) & 0x07) == 0x07);
    int p1_bits = p_hints(popup, 0x4A);
    CHECK((p1_bits & 0x07) == 0x07, "popup1 must be mapped xdg_popup (0x4A=0x%x)", p1_bits);

    /* Spawn cross-process embedded child inside popup -> panel. */
    char cmd[MAX_PATH + 100], evname[64];
    sprintf(evname, "se1440-%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, evname);
    cmd[0] = '"';
    GetModuleFileNameA(NULL, cmd + 1, MAX_PATH);
    sprintf(cmd + strlen(cmd), "\" kid %lu %s", N(panel), evname);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn kid");
    CHECK(wait_pumping(ready, 15000), "kid ready");
    CloseHandle(ready);

    HWND e = FindWindowExW(panel, NULL, L"se1440kid", NULL);
    CHECK(e != NULL, "find embedded child");

    /* Issue #1: embedded child on xdg_popup is placed, viewable, and presents frames. */
    unsigned long long frames = 0, out[4] = { 0 };
    UNTIL(p_xembed(popup, -3, 0, NULL) == 0 && (p_xembed(popup, 40, 40, out), (HWND)(ULONG_PTR)out[3] == e));
    CHECK(p_xembed(popup, -3, 0, NULL) == 0, "embed on xdg_popup must not be stale");
    SendMessageW(e, M_FILL, RGB(0x12, 0x34, 0x56), 0);
    check_color(popup, 0x123456, &frames, "popup initial GDI frame");

    /* Open swapchain overlay channel on the xdg_popup embed -> e->over placed above e->surf. */
    CHECK(SendMessageW(e, M_SWAPCHAIN, 1, 0) != 0, "open swapchain channel on popup embed");
    CHECK(p_xembed(popup, -10, 0, out) == 2, "e->over on xdg_popup must be placed above e->surf");
    SendMessageW(e, M_FILL, RGB(0x33, 0x66, 0x99), 0);
    check_color(popup, 0x336699, &frames, "popup GDI frame alongside swapchain");

    /* Hide -> re-show popup: cleanly unmaps and re-places both e->surf and e->over. */
    ShowWindow(popup, SW_HIDE);
    pump();
    memset(out, 0, sizeof out);
    p_xembed(popup, 40, 40, out);
    CHECK(out[3] == 0, "hidden popup must unmap embedded child (got %llu)", out[3]);

    ShowWindow(popup, SW_SHOWNA);
    UNTIL((p_hints(popup, 0x4A) & 0x07) == 0x07);
    CHECK(p_xembed(popup, -3, 0, NULL) == 0, "re-shown popup embed must not be stale");
    CHECK(p_xembed(popup, -10, 0, out) == 2, "re-shown popup e->over must be placed");
    SendMessageW(e, M_FILL, RGB(0xAB, 0xCD, 0xEF), 0);
    check_color(popup, 0xABCDEF, &frames, "re-shown popup GDI frame");

    /* Symptom 1A + 1B live channel regression:
     *  - XP_PRESENT arriving after embeds_detach (!placed, stale viewable) parks instead of dropping
     *  - SW_HIDE clears stale in_flight + drains FIFO queue to 1 newest parked frame (no 100ms stall)
     *  - SW_SHOWNA flushes parked frame immediately inside relayout_one (no 50ms sleep) */
    {
        unsigned long long s1[4] = { 0 };
        CHECK(p_xembed(popup, -13, 0, s1) == 1, "1AB: attach swapchain test buffers");
        CHECK(p_xembed(popup, -13, 1, s1) == 1 && s1[0] == 1 && s1[1] == 0,
              "1AB: initial swapchain present in_flight=%llu parked=%llu", s1[0], s1[1]);
        unsigned long long rep0 = s1[2];
        /* 1A: embeds_detach leaves !placed while viewable still stale -> show_embed parks 9002 */
        CHECK(p_xembed(popup, -13, 2, s1) == 1 && s1[1] == 1 && s1[2] == 9002 && s1[3] == 0,
              "1A: show_embed after embeds_detach must park 9002 (in_flight=%llu parked=%llu id=%llu placed=%llu)",
              s1[0], s1[1], s1[2], s1[3]);
        ShowWindow(popup, SW_HIDE);
        pump();
        ShowWindow(popup, SW_SHOWNA);
        UNTIL((p_hints(popup, 0x4A) & 0x07) == 0x07);
        CHECK(p_xembed(popup, -13, 4, s1) == 1 && s1[1] == 0 && s1[3] > rep0,
              "1A/1B: relayout_one flushed parked frame on re-show (parked=%llu reparked=%llu > %llu)",
              s1[1], s1[3], rep0);
        rep0 = s1[3];
        /* 1B: dead in_flight + 2 queued FIFO frames -> SW_HIDE clears in_flight & drains queue immediately */
        CHECK(p_xembed(popup, -13, 1, s1) == 1 && s1[0] == 1, "1B: present live frame before hide");
        CHECK(p_xembed(popup, -13, 3, s1) == 1 && s1[2] == 2, "1B: queue 2 FIFO frames behind in_flight");
        ShowWindow(popup, SW_HIDE);
        pump();
        CHECK(p_xembed(popup, -13, 4, s1) == 1 && s1[1] == 1 && s1[2] == 0,
              "1B: SW_HIDE drained dead in_flight + FIFO queue to 1 parked frame (in_flight=%llu parked=%llu q=%llu)",
              s1[0], s1[1], s1[2]);
        ShowWindow(popup, SW_SHOWNA);
        UNTIL((p_hints(popup, 0x4A) & 0x07) == 0x07);
        CHECK(p_xembed(popup, -13, 4, s1) == 1 && s1[1] == 0 && s1[3] > rep0,
              "1B: SW_SHOWNA flushed parked frame immediately in relayout_one (parked=%llu reparked=%llu > %llu)",
              s1[1], s1[3], rep0);
        /* R1 regression: stale pre-hide wl_surface.frame callback (generation-1) arriving after
         * hide/re-show must be ignored, while the current generation advances the queued frame. */
        CHECK(p_xembed(popup, -13, 1, s1) == 1 && s1[0] == 1, "R1: fresh live frame in_flight");
        unsigned long long com0 = s1[3];
        CHECK(p_xembed(popup, -13, 3, s1) == 1 && s1[2] == 2, "R1: queue 2 frames behind fresh live frame");
        CHECK(p_xembed(popup, -13, 5, s1) == 1 && s1[0] == 1 && s1[2] == 2 && s1[3] == com0,
              "R1: stale frame_done(gen-1) must NOT advance (in_flight=%llu q=%llu com=%llu want %llu)",
              s1[0], s1[2], s1[3], com0);
        CHECK(p_xembed(popup, -13, 6, s1) == 1 && s1[0] == 1 && s1[2] == 1 && s1[3] == com0 + 1,
              "R1: current frame_done(gen) must advance queued frame (in_flight=%llu q=%llu com=%llu want %llu)",
              s1[0], s1[2], s1[3], com0 + 1);
    }

    /* Issue #2B: kept-frame hide -> re-show (and explicit-sync syncobj drop when compositor has it)
     * tested on BOTH the xdg_popup and the toplevel host. */
    int want_sync = p_dmabuf(7, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == 1;
    check_steam_hook(popup, want_sync, "xdg_popup kept-frame re-show");
    check_steam_hook(owner, want_sync, "toplevel kept-frame re-show");

    /* Sibling check: reparent panel (carrying e) from popup1 to popup2 (both surf_serial == 0). */
    HWND popup2 = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"se1440host", L"popup2",
                                  WS_POPUP | WS_CLIPSIBLINGS,
                                  120, 120, 160, 120, owner, NULL, NULL, NULL);
    CHECK(popup2 != NULL, "create popup2");
    ShowWindow(popup2, SW_SHOWNA);
    UNTIL((p_hints(popup2, 0x4A) & 0x07) == 0x07);
    CHECK((p_hints(popup2, 0x4A) & 0x07) == 0x07, "popup2 must be mapped xdg_popup");

    SetParent(panel, popup2);
    pump();
    UNTIL(p_xembed(popup2, -3, 0, NULL) == 0 && (p_xembed(popup2, 40, 40, out), (HWND)(ULONG_PTR)out[3] == e));
    CHECK(p_xembed(popup2, -3, 0, NULL) == 0, "reparented popup2 embed must not be stale");
    CHECK(p_xembed(popup2, -10, 0, out) == 2, "reparented popup2 e->over must be placed");
    memset(out, 0, sizeof out);
    p_xembed(popup, 40, 40, out);
    CHECK(out[0] == 0, "popup1 must have 0 embeds after reparent (got %llu)", out[0]);
    SendMessageW(e, M_FILL, RGB(0x55, 0xAA, 0x22), 0);
    check_color(popup2, 0x55AA22, &frames, "reparented popup2 GDI frame");

    SendMessageW(e, M_SWAPCHAIN, 0, 0);
    /* Destroy popup2 while embedded child is still attached: embeds_detach must keep connection healthy. */
    DestroyWindow(popup2);
    pump();
    check_steam_hook(owner, want_sync, "post-popup-destroy connection health");

    test_hover_switch_and_siblings(owner, want_sync);

    PostMessageW(e, WM_CLOSE, 0, 0);
    DWORD code = 99;
    CHECK(wait_pumping(pi.hProcess, 15000) && GetExitCodeProcess(pi.hProcess, &code) && code == 0,
          "kid exit code=%lu", (unsigned long)code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    DestroyWindow(popup);
    DestroyWindow(owner);

    if (g_fails) {
        printf("TEST_STEAM_EMBED_1440: %d failed\n", g_fails);
        return 1;
    }
    printf("TEST_STEAM_EMBED_1440 OK (sync=%d)\n", want_sync);
    return 0;
}
