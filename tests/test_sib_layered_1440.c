/*
 * Regression test for SIB-PRES-1, SIB-PRES-2, SIB-PRES-3 (layered-window Wayland presentation):
 *  - SIB-PRES-1: UpdateLayeredWindow(Indirect) with src==NULL (or empty prcDirty) must commit
 *    constant-alpha fades (0->128->255), ULW_COLORKEY, and ULW_OPAQUE to Wayland (both with
 *    wp_alpha_modifier_v1 and with TITANIA_TEST_NO_ALPHA_MODIFIER=1), while move-only flags==0
 *    preserves existing ULW_ALPHA/AC_SRC_ALPHA.
 *  - SIB-PRES-2: UpdateLayeredWindow(Indirect) resize on 0x0/1x1 and already-drawn layered
 *    windows must update Wayland app_w/app_h/surf_w/surf_h (not stay squashed to 1x1).
 *  - SIB-PRES-3: SetWindowLong(GWL_EXSTYLE) clearing WS_EX_LAYERED on an already-drawn window
 *    (LWA_ALPHA=0, LWA_ALPHA=0x60, LWA_COLORKEY, or ULW_ALPHA) must immediately commit/re-present
 *    opaque content to Wayland without requiring InvalidateRect, while undrawn windows still
 *    emit no GDI frame.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test_hooks.h"

#define NO_FRAME 0xDEADBEEFu

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef BOOL (WINAPI *compose_t)(HWND, int, int, DWORD *, DWORD *, int *);
typedef int  (WINAPI *pace_t)(HWND, int, LONGLONG *, int, void *, const LONGLONG *);
typedef int  (WINAPI *frames_t)(HWND, int, int, DWORD *, RECT *, int);
typedef BOOL (WINAPI *ulwi_t)(HWND, const UPDATELAYEREDWINDOWINFO *);
static compose_t p_compose;
static pace_t p_pace;
static frames_t p_frames;
static ulwi_t p_ulwi;

static void pump_for(DWORD ms)
{
    DWORD start = GetTickCount();
    MSG m;
    for (;;) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        if (GetTickCount() - start >= ms) return;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
}

static BOOL wait_configured(HWND h)
{
    for (int i = 0; i < 300; i++) {
        LONGLONG v[17] = { 0 };
        if (p_pace && p_pace(h, 0, v, 17, NULL, NULL) >= 13 && (v[10] & 3) == 3)
            return TRUE;
        pump_for(10);
    }
    return FALSE;
}

static BOOL wl_sizes(HWND h, int *surf_w, int *surf_h, int *app_w, int *app_h)
{
    LONGLONG v[6] = { 0 }; /* v[0]=0: read-only snapshot (fscale_preferred returns on 0) */
    if (!p_pace || p_pace(h, 4, v, 6, NULL, NULL) != 6) return FALSE;
    *surf_w = (int)v[2];
    *surf_h = (int)v[3];
    *app_w  = (int)v[4];
    *app_h  = (int)v[5];
    return TRUE;
}

static BOOL wl_probe(HWND h, int x, int y, DWORD *argb, DWORD *mult)
{
    int rects = 0;
    *argb = NO_FRAME;
    *mult = 0;
    return p_compose && p_compose(h, x, y, argb, mult, &rects);
}

static BOOL wait_compose(HWND h, int x, int y, DWORD want_px, DWORD px_mask, DWORD want_mult, BOOL check_mult)
{
    DWORD argb = NO_FRAME, mult = 0;
    for (int i = 0; i < 40; i++) {
        if (wl_probe(h, x, y, &argb, &mult) &&
            (argb & px_mask) == (want_px & px_mask) &&
            (!check_mult || mult == want_mult))
            return TRUE;
        pump_for(10);
    }
    return FALSE;
}

static COLORREF g_paint_rgb = RGB(0x40, 0x80, 0xC0);
static int g_paints;
static LRESULT CALLBACK paint_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ERASEBKGND) return 1;
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        HBRUSH br = CreateSolidBrush(g_paint_rgb);
        FillRect(dc, &ps.rcPaint, br);
        DeleteObject(br);
        EndPaint(h, &ps);
        g_paints++;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK blank_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ERASEBKGND) return 1;
    if (m == WM_PAINT) { ValidateRect(h, NULL); return 0; }
    return DefWindowProcW(h, m, wp, lp);
}

static HDC make_dib(int w, int h, DWORD top_argb, DWORD bot_argb, HBITMAP *out_bm)
{
    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), w, -h, 1, 32, BI_RGB, 0, 0, 0, 0, 0 } };
    DWORD *bits = NULL;
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    if (bm && bits) {
        SelectObject(dc, bm);
        int half = h / 2;
        for (int y = 0; y < h; y++) {
            DWORD c = (y < half) ? top_argb : bot_argb;
            for (int x = 0; x < w; x++) bits[y * w + x] = c;
        }
    }
    *out_bm = bm;
    return dc;
}

static void fill_solid(HWND h, COLORREF c)
{
    HDC dc = GetDC(h);
    RECT r = { 0, 0, 4000, 4000 };
    HBRUSH br = CreateSolidBrush(c);
    FillRect(dc, &r, br);
    DeleteObject(br);
    ReleaseDC(h, dc);
    GdiFlush();
}

static void test_sib_pres_1(BOOL wl, BOOL may_modify)
{
    HWND h = CreateWindowExW(WS_EX_LAYERED, L"SibLayered1440", L"pres1",
                             WS_POPUP, 40, 40, 160, 100, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "pres1 CreateWindowExW");
    ShowWindow(h, SW_SHOWNA);
    if (wl) CHECK(wait_configured(h), "pres1 wait_configured");

    HBITMAP bm = NULL;
    HDC src = make_dib(160, 100, 0x80400000u, 0xFF00FF00u, &bm);
    CHECK(src && bm, "pres1 make_dib");
    if (!src || !bm) { DestroyWindow(h); return; }

    SIZE sz = { 160, 100 };
    POINT p0 = { 0, 0 };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 0, AC_SRC_ALPHA };
    CHECK(UpdateLayeredWindow(h, NULL, NULL, &sz, src, &p0, 0, &bf, ULW_ALPHA),
          "pres1 initial ULW alpha=0");

    BOOL modifier = FALSE;
    if (wl) {
        pump_for(30);
        DWORD argb = NO_FRAME, mult = 0;
        CHECK(wl_probe(h, 20, 70, &argb, &mult), "pres1 probe initial");
        modifier = (mult != 0xFFFFFFFFu);
        if (modifier) {
            CHECK(may_modify && mult == 0u && argb == 0xFF00FF00u,
                  "pres1 initial modifier: mult=%08lx argb=%08lx", (unsigned long)mult, (unsigned long)argb);
        } else {
            CHECK(argb == 0u, "pres1 initial sw-alpha: argb=%08lx want 0", (unsigned long)argb);
        }
    }

    /* Fade 0 -> 128 with src == NULL (SIB-PRES-1) */
    bf.SourceConstantAlpha = 128;
    CHECK(UpdateLayeredWindow(h, NULL, NULL, NULL, NULL, NULL, 0, &bf, ULW_ALPHA),
          "pres1 ULW src=NULL alpha=128");
    if (wl) {
        if (modifier) {
            CHECK(wait_compose(h, 20, 70, 0xFF00FF00u, 0xFFFFFFFFu, 0x80808080u, TRUE),
                  "pres1 src=NULL alpha=128 modifier did not update");
        } else {
            CHECK(wait_compose(h, 20, 70, 0x80008000u, 0xFFFFFFFFu, 0xFFFFFFFFu, TRUE),
                  "pres1 src=NULL alpha=128 sw pixels did not update");
        }
    }

    /* Fade 128 -> 255 with src == NULL */
    bf.SourceConstantAlpha = 255;
    CHECK(UpdateLayeredWindow(h, NULL, NULL, NULL, NULL, NULL, 0, &bf, ULW_ALPHA),
          "pres1 ULW src=NULL alpha=255");
    if (wl) {
        CHECK(wait_compose(h, 20, 70, 0xFF00FF00u, 0xFFFFFFFFu, 0xFFFFFFFFu, TRUE),
              "pres1 src=NULL alpha=255 did not update");
        CHECK(wait_compose(h, 20, 20, 0x80400000u, 0xFFFFFFFFu, 0xFFFFFFFFu, TRUE),
              "pres1 src=NULL alpha=255 per-pixel alpha");
    }

    /* Move-only (flags == 0, src == NULL) must preserve existing ULW_ALPHA + AC_SRC_ALPHA */
    POINT moved = { 90, 95 };
    CHECK(UpdateLayeredWindow(h, NULL, &moved, NULL, NULL, NULL, 0, NULL, 0),
          "pres1 ULW move-only flags=0");
    RECT wr = { 0 };
    CHECK(GetWindowRect(h, &wr) && wr.left == 90 && wr.top == 95 && wr.right == 250 && wr.bottom == 195,
          "pres1 moved rect %ld,%ld-%ld,%ld", (long)wr.left, (long)wr.top, (long)wr.right, (long)wr.bottom);
    if (wl) {
        pump_for(30);
        DWORD argb = NO_FRAME, mult = 0;
        CHECK(wl_probe(h, 20, 20, &argb, &mult) && argb == 0x80400000u && mult == 0xFFFFFFFFu,
              "pres1 move-only corrupted alpha: argb=%08lx mult=%08lx", (unsigned long)argb, (unsigned long)mult);
    }

    /* Switch to ULW_COLORKEY (green keyed out) with src == NULL */
    CHECK(UpdateLayeredWindow(h, NULL, NULL, NULL, NULL, NULL, RGB(0, 255, 0), NULL, ULW_COLORKEY),
          "pres1 ULW src=NULL ULW_COLORKEY");
    if (wl) {
        CHECK(wait_compose(h, 20, 70, 0u, 0xFFFFFFFFu, 0xFFFFFFFFu, TRUE),
              "pres1 src=NULL ULW_COLORKEY green pixel not keyed out");
        CHECK(wait_compose(h, 20, 20, 0xFF400000u, 0xFFFFFFFFu, 0xFFFFFFFFu, TRUE),
              "pres1 src=NULL ULW_COLORKEY red pixel not opaque");
    }

    /* Switch to ULW_OPAQUE with src == NULL */
    CHECK(UpdateLayeredWindow(h, NULL, NULL, NULL, NULL, NULL, 0, NULL, ULW_OPAQUE),
          "pres1 ULW src=NULL ULW_OPAQUE");
    if (wl) {
        CHECK(wait_compose(h, 20, 70, 0x0000FF00u, 0x00FFFFFFu, 0xFFFFFFFFu, TRUE),
              "pres1 src=NULL ULW_OPAQUE green pixel not restored");
    }

    /* UpdateLayeredWindowIndirect: src == NULL, then empty prcDirty with alpha change */
    if (p_ulwi) {
        bf.SourceConstantAlpha = 0x60;
        UPDATELAYEREDWINDOWINFO info = { sizeof info, NULL, NULL, NULL, NULL, NULL, 0, &bf, ULW_ALPHA, NULL };
        CHECK(p_ulwi(h, &info), "pres1 ULWI src=NULL alpha=0x60");
        if (wl) {
            if (modifier) {
                CHECK(wait_compose(h, 20, 70, 0xFF00FF00u, 0xFFFFFFFFu, 0x60606060u, TRUE),
                      "pres1 ULWI src=NULL alpha=0x60 modifier");
            } else {
                CHECK(wait_compose(h, 20, 70, 0x60006000u, 0xFFFFFFFFu, 0xFFFFFFFFu, TRUE),
                      "pres1 ULWI src=NULL alpha=0x60 sw");
            }
        }
        RECT empty_dirty = { 10, 10, 10, 10 };
        bf.SourceConstantAlpha = 0xC0;
        info.hdcSrc = src;
        info.pptSrc = &p0;
        info.prcDirty = &empty_dirty;
        CHECK(p_ulwi(h, &info), "pres1 ULWI empty prcDirty alpha=0xC0");
        if (wl) {
            if (modifier) {
                CHECK(wait_compose(h, 20, 70, 0xFF00FF00u, 0xFFFFFFFFu, 0xC0C0C0C0u, TRUE),
                      "pres1 ULWI empty prcDirty alpha=0xC0 modifier");
            } else {
                CHECK(wait_compose(h, 20, 70, 0xC000C000u, 0xFFFFFFFFu, 0xFFFFFFFFu, TRUE),
                      "pres1 ULWI empty prcDirty alpha=0xC0 sw");
            }
        }
    }

    DeleteDC(src);
    DeleteObject(bm);
    DestroyWindow(h);
}

static void test_sib_pres_2(BOOL wl)
{
    /* Created 0x0, shown, then sized via UpdateLayeredWindow (splash/GTK3/Electron pattern) */
    HWND h = CreateWindowExW(WS_EX_LAYERED, L"SibLayered1440", L"pres2",
                             WS_POPUP, 50, 50, 0, 0, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "pres2 CreateWindowExW 0x0");
    ShowWindow(h, SW_SHOWNA);
    if (wl) {
        pump_for(30);
        /* DXW-8: empty 0x0 window defers Wayland mapping until sized non-empty by ULW */
        CHECK(p_frames && p_frames(h, 0, 0, NULL, NULL, -1) == 0,
              "pres2 initial 0x0 must defer Wayland map");
    }

    HBITMAP bm1 = NULL, bm2 = NULL;
    HDC src1 = make_dib(220, 140, 0xFF112233u, 0xFF445566u, &bm1);
    HDC src2 = make_dib(300, 180, 0xFF778899u, 0xFFAABBCCu, &bm2);
    CHECK(src1 && bm1 && src2 && bm2, "pres2 make_dib");
    if (!src1 || !bm1 || !src2 || !bm2) { DestroyWindow(h); return; }

    POINT pt1 = { 60, 70 }, p0 = { 0, 0 };
    SIZE sz1 = { 220, 140 };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    CHECK(UpdateLayeredWindow(h, NULL, &pt1, &sz1, src1, &p0, 0, &bf, ULW_ALPHA),
          "pres2 ULW 0x0->220x140");
    RECT wr = { 0 }, cr = { 0 };
    CHECK(GetWindowRect(h, &wr) && (wr.right - wr.left) == 220 && (wr.bottom - wr.top) == 140,
          "pres2 wr %ldx%ld", (long)(wr.right - wr.left), (long)(wr.bottom - wr.top));
    CHECK(GetClientRect(h, &cr) && cr.right == 220 && cr.bottom == 140,
          "pres2 cr %ldx%ld", (long)cr.right, (long)cr.bottom);
    if (wl) {
        CHECK(wait_configured(h), "pres2 wait_configured after ULW 0x0->220x140");
        int sw = 0, sh = 0, aw = 0, ah = 0;
        CHECK(wl_sizes(h, &sw, &sh, &aw, &ah) && sw == 220 && sh == 140 && aw == 220 && ah == 140,
              "pres2 0x0->220x140 wl sizes: surf=%dx%d app=%dx%d want 220x140", sw, sh, aw, ah);
        CHECK(wait_compose(h, 200, 120, 0xFF445566u, 0xFFFFFFFFu, 0xFFFFFFFFu, TRUE),
              "pres2 220x140 pixel at (200,120)");
    }

    /* Resize already-drawn layered window 220x140 -> 300x180 via UpdateLayeredWindowIndirect */
    if (p_ulwi) {
        SIZE sz2 = { 300, 180 };
        UPDATELAYEREDWINDOWINFO info = { sizeof info, NULL, NULL, &sz2, src2, &p0, 0, &bf, ULW_ALPHA, NULL };
        CHECK(p_ulwi(h, &info), "pres2 ULWI 220x140->300x180");
        CHECK(GetWindowRect(h, &wr) && (wr.right - wr.left) == 300 && (wr.bottom - wr.top) == 180,
              "pres2 wr2 %ldx%ld", (long)(wr.right - wr.left), (long)(wr.bottom - wr.top));
        if (wl) {
            pump_for(30);
            int sw = 0, sh = 0, aw = 0, ah = 0;
            CHECK(wl_sizes(h, &sw, &sh, &aw, &ah) && sw == 300 && sh == 180 && aw == 300 && ah == 180,
                  "pres2 220x140->300x180 wl sizes: surf=%dx%d app=%dx%d want 300x180", sw, sh, aw, ah);
            CHECK(wait_compose(h, 280, 160, 0xFFAABBCCu, 0xFFFFFFFFu, 0xFFFFFFFFu, TRUE),
                  "pres2 300x180 pixel at (280,160)");
        }
    }

    /* Resize-only with src == NULL (300x180 -> 180x90) */
    SIZE sz3 = { 180, 90 };
    CHECK(UpdateLayeredWindow(h, NULL, NULL, &sz3, NULL, NULL, 0, NULL, 0),
          "pres2 ULW resize-only src=NULL 180x90");
    if (wl) {
        pump_for(30);
        int sw = 0, sh = 0, aw = 0, ah = 0;
        CHECK(wl_sizes(h, &sw, &sh, &aw, &ah) && sw == 180 && sh == 90 && aw == 180 && ah == 90,
              "pres2 resize-only wl sizes: surf=%dx%d app=%dx%d want 180x90", sw, sh, aw, ah);
    }
    DestroyWindow(h);

    /* Created 1x1, sized via ULW BEFORE ShowWindow, then shown */
    h = CreateWindowExW(WS_EX_LAYERED, L"SibLayered1440", L"pres2-pre",
                        WS_POPUP, 30, 30, 1, 1, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "pres2 pre-show CreateWindowExW 1x1");
    CHECK(UpdateLayeredWindow(h, NULL, NULL, &sz1, src1, &p0, 0, &bf, ULW_ALPHA),
          "pres2 pre-show ULW 1x1->220x140");
    ShowWindow(h, SW_SHOWNA);
    if (wl) {
        CHECK(wait_configured(h), "pres2 pre-show wait_configured");
        int sw = 0, sh = 0, aw = 0, ah = 0;
        CHECK(wl_sizes(h, &sw, &sh, &aw, &ah) && sw == 220 && sh == 140 && aw == 220 && ah == 140,
              "pres2 pre-show wl sizes: surf=%dx%d app=%dx%d want 220x140", sw, sh, aw, ah);
        /* Minimized ULW resize must preserve pre-minimize Wayland surface size (sync_backend parity) */
        ShowWindow(h, SW_MINIMIZE);
        pump_for(30);
        SIZE sz_min = { 300, 180 };
        CHECK(UpdateLayeredWindow(h, NULL, NULL, &sz_min, src2, &p0, 0, &bf, ULW_ALPHA),
              "pres2 minimized ULW resize");
        pump_for(30);
        CHECK(wl_sizes(h, &sw, &sh, &aw, &ah) && sw == 220 && sh == 140 && aw == 220 && ah == 140,
              "pres2 minimized ULW mutated wl sizes: surf=%dx%d app=%dx%d want 220x140", sw, sh, aw, ah);
    }

    DeleteDC(src1);
    DeleteObject(bm1);
    DeleteDC(src2);
    DeleteObject(bm2);
    DestroyWindow(h);
}

static void test_sib_pres_3(BOOL wl, BOOL may_modify)
{
    /* 3A/3B/3C: Drawn GDI window -> WS_EX_LAYERED + LWA (alpha=0, alpha=0x60, colorkey) -> clear WS_EX_LAYERED without InvalidateRect */
    g_paint_rgb = RGB(0x40, 0x80, 0xC0);
    HWND h = CreateWindowExW(0, L"SibLayeredPaint1440", L"pres3-lwa",
                             WS_POPUP | WS_VISIBLE, 40, 40, 160, 100, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "pres3 CreateWindowExW");
    if (wl) CHECK(wait_configured(h), "pres3 wait_configured");
    fill_solid(h, g_paint_rgb);
    if (wl) {
        CHECK(wait_compose(h, 40, 40, 0x004080C0u, 0x00FFFFFFu, 0xFFFFFFFFu, TRUE),
              "pres3 initial solid fill");
    }

    DWORD base_ex = (DWORD)GetWindowLongW(h, GWL_EXSTYLE);
    SetWindowLongW(h, GWL_EXSTYLE, (LONG)(base_ex | WS_EX_LAYERED));
    CHECK(SetLayeredWindowAttributes(h, 0, 0, LWA_ALPHA), "pres3 LWA alpha=0");

    BOOL modifier = FALSE;
    if (wl) {
        pump_for(40);
        DWORD argb = NO_FRAME, mult = 0;
        CHECK(wl_probe(h, 40, 40, &argb, &mult), "pres3 probe alpha=0");
        modifier = (mult != 0xFFFFFFFFu);
        if (modifier) {
            CHECK(may_modify && mult == 0u, "pres3 alpha=0 mult=%08lx", (unsigned long)mult);
        } else {
            CHECK(argb == 0u, "pres3 alpha=0 sw argb=%08lx", (unsigned long)argb);
        }
    }

    /* Clear WS_EX_LAYERED without InvalidateRect (SIB-PRES-3: alpha=0 -> opaque) */
    g_paints = 0;
    SetWindowLongW(h, GWL_EXSTYLE, (LONG)(base_ex & ~WS_EX_LAYERED));
    CHECK(!GetLayeredWindowAttributes(h, NULL, NULL, NULL), "pres3 cleared LWA query fails");
    if (wl) {
        CHECK(wait_compose(h, 40, 40, 0x004080C0u, 0x00FFFFFFu, 0xFFFFFFFFu, TRUE),
              "pres3 clear WS_EX_LAYERED from alpha=0 stayed invisible/stale");
        CHECK(g_paints == 0, "pres3 clear alpha=0 triggered %d unexpected WM_PAINTs", g_paints);
    }

    /* Re-add WS_EX_LAYERED, set LWA_ALPHA=0x60, then clear WS_EX_LAYERED without InvalidateRect */
    SetWindowLongW(h, GWL_EXSTYLE, (LONG)(base_ex | WS_EX_LAYERED));
    CHECK(SetLayeredWindowAttributes(h, 0, 0x60, LWA_ALPHA), "pres3 LWA alpha=0x60");
    if (wl) {
        if (modifier) {
            CHECK(wait_compose(h, 40, 40, 0x004080C0u, 0x00FFFFFFu, 0x60606060u, TRUE),
                  "pres3 LWA alpha=0x60 modifier");
        } else {
            CHECK(wait_compose(h, 40, 40, 0x60183048u, 0xFFFFFFFFu, 0xFFFFFFFFu, TRUE),
                  "pres3 LWA alpha=0x60 sw");
        }
    }
    g_paints = 0;
    SetWindowLongW(h, GWL_EXSTYLE, (LONG)(base_ex & ~WS_EX_LAYERED));
    if (wl) {
        CHECK(wait_compose(h, 40, 40, 0x004080C0u, 0x00FFFFFFu, 0xFFFFFFFFu, TRUE),
              "pres3 clear WS_EX_LAYERED from alpha=0x60 stayed stale");
        CHECK(g_paints == 0, "pres3 clear alpha=0x60 triggered %d unexpected WM_PAINTs", g_paints);
    }

    /* Re-add WS_EX_LAYERED, set LWA_COLORKEY matching fill color, then clear WS_EX_LAYERED without InvalidateRect */
    SetWindowLongW(h, GWL_EXSTYLE, (LONG)(base_ex | WS_EX_LAYERED));
    CHECK(SetLayeredWindowAttributes(h, RGB(0x40, 0x80, 0xC0), 0, LWA_COLORKEY), "pres3 LWA colorkey");
    if (wl) {
        CHECK(wait_compose(h, 40, 40, 0u, 0xFFFFFFFFu, 0xFFFFFFFFu, TRUE),
              "pres3 LWA colorkey did not key out");
    }
    g_paints = 0;
    SetWindowLongW(h, GWL_EXSTYLE, (LONG)(base_ex & ~WS_EX_LAYERED));
    if (wl) {
        CHECK(wait_compose(h, 40, 40, 0x004080C0u, 0x00FFFFFFu, 0xFFFFFFFFu, TRUE),
              "pres3 clear WS_EX_LAYERED from colorkey stayed keyed out");
        CHECK(g_paints == 0, "pres3 clear colorkey triggered %d unexpected WM_PAINTs", g_paints);
    }
    DestroyWindow(h);

    /* 3D: Drawn ULW window (alpha=0x50, AC_SRC_ALPHA) -> clear WS_EX_LAYERED without InvalidateRect */
    h = CreateWindowExW(WS_EX_LAYERED, L"SibLayered1440", L"pres3-ulw",
                        WS_POPUP, 40, 40, 120, 80, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "pres3-ulw CreateWindowExW");
    ShowWindow(h, SW_SHOWNA);
    if (wl) CHECK(wait_configured(h), "pres3-ulw wait_configured");

    HBITMAP bm = NULL;
    HDC src = make_dib(120, 80, 0xFF2060A0u, 0xFF2060A0u, &bm);
    CHECK(src && bm, "pres3-ulw make_dib");
    if (src && bm) {
        SIZE sz = { 120, 80 };
        POINT p0 = { 0, 0 };
        BLENDFUNCTION bf = { AC_SRC_OVER, 0, 0x50, AC_SRC_ALPHA };
        CHECK(UpdateLayeredWindow(h, NULL, NULL, &sz, src, &p0, 0, &bf, ULW_ALPHA), "pres3-ulw ULW");
        if (wl) {
            if (modifier) {
                CHECK(wait_compose(h, 20, 20, 0xFF2060A0u, 0xFFFFFFFFu, 0x50505050u, TRUE),
                      "pres3-ulw initial modifier");
            } else {
                pump_for(30);
                DWORD argb = NO_FRAME, mult = 0;
                CHECK(wl_probe(h, 20, 20, &argb, &mult) && (argb >> 24) == 0x50u,
                      "pres3-ulw initial sw argb=%08lx", (unsigned long)argb);
            }
        }
        DWORD ex = (DWORD)GetWindowLongW(h, GWL_EXSTYLE);
        SetWindowLongW(h, GWL_EXSTYLE, (LONG)(ex & ~WS_EX_LAYERED));
        if (wl) {
            CHECK(wait_compose(h, 20, 20, 0x002060A0u, 0x00FFFFFFu, 0xFFFFFFFFu, TRUE),
                  "pres3-ulw clear WS_EX_LAYERED stayed translucent/stale");
        }
        DeleteDC(src);
        DeleteObject(bm);
    }
    DestroyWindow(h);

    /* 3E: Drawn WS_EX_LAYERED | WS_EX_NOREDIRECTIONBITMAP ULW toplevel clearing WS_EX_LAYERED
     * (both ULW_OPAQUE and ULW_ALPHA AlphaFormat=0, SourceConstantAlpha=0x50) must clip to transparent */
    for (int mode = 0; mode < 2; mode++) {
        h = CreateWindowExW(WS_EX_LAYERED | 0x00200000u /* WS_EX_NOREDIRECTIONBITMAP */,
                            L"SibLayered1440", L"pres3-noredir",
                            WS_POPUP, 40, 40, 120, 80, NULL, NULL, NULL, NULL);
        CHECK(h != NULL, "pres3-noredir[%d] CreateWindowExW", mode);
        ShowWindow(h, SW_SHOWNA);
        if (wl) CHECK(wait_configured(h), "pres3-noredir[%d] wait_configured", mode);
        HBITMAP nbm = NULL;
        HDC nsrc = make_dib(120, 80, 0xFF336699u, 0xFF336699u, &nbm);
        CHECK(nsrc && nbm, "pres3-noredir[%d] make_dib", mode);
        if (nsrc && nbm) {
            SIZE sz = { 120, 80 };
            POINT p0 = { 0, 0 };
            BLENDFUNCTION bf = { AC_SRC_OVER, 0, 0x50, 0 /* constant alpha only */ };
            if (mode == 0) {
                CHECK(UpdateLayeredWindow(h, NULL, NULL, &sz, nsrc, &p0, 0, NULL, ULW_OPAQUE),
                      "pres3-noredir ULW_OPAQUE");
            } else {
                CHECK(UpdateLayeredWindow(h, NULL, NULL, &sz, nsrc, &p0, 0, &bf, ULW_ALPHA),
                      "pres3-noredir ULW_ALPHA const=0x50");
            }
            if (wl) {
                if (mode == 0) {
                    CHECK(wait_compose(h, 20, 20, 0x00336699u, 0x00FFFFFFu, 0xFFFFFFFFu, TRUE),
                          "pres3-noredir ULW_OPAQUE initial visible");
                } else if (modifier) {
                    CHECK(wait_compose(h, 20, 20, 0x00336699u, 0x00FFFFFFu, 0x50505050u, TRUE),
                          "pres3-noredir ULW_ALPHA const=0x50 initial modifier");
                } else {
                    pump_for(30);
                    DWORD argb = NO_FRAME, mult = 0;
                    CHECK(wl_probe(h, 20, 20, &argb, &mult) && (argb >> 24) == 0x50u,
                          "pres3-noredir ULW_ALPHA const=0x50 initial sw argb=%08lx", (unsigned long)argb);
                }
            }
            DWORD ex = (DWORD)GetWindowLongW(h, GWL_EXSTYLE);
            SetWindowLongW(h, GWL_EXSTYLE, (LONG)(ex & ~WS_EX_LAYERED));
            if (wl) {
                CHECK(wait_compose(h, 20, 20, 0u, 0xFFFFFFFFu, 0xFFFFFFFFu, TRUE),
                      "pres3-noredir[%d] clear WS_EX_LAYERED stayed visible instead of transparent", mode);
            }
            DeleteDC(nsrc);
            DeleteObject(nbm);
        }
        DestroyWindow(h);
    }

    /* 3F: Undrawn layered window clearing WS_EX_LAYERED must not emit a spurious GDI frame */
    h = CreateWindowExW(WS_EX_LAYERED, L"SibLayered1440", L"pres3-undrawn",
                        WS_POPUP, 40, 40, 120, 80, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "pres3-undrawn CreateWindowExW");
    ShowWindow(h, SW_SHOWNA);
    if (wl) CHECK(wait_configured(h), "pres3-undrawn wait_configured");
    SetWindowLongW(h, GWL_EXSTYLE, (LONG)((DWORD)GetWindowLongW(h, GWL_EXSTYLE) & ~WS_EX_LAYERED));
    if (wl) {
        pump_for(30);
        DWORD argb = 0, mult = 0;
        CHECK(wl_probe(h, 20, 20, &argb, &mult) && argb == NO_FRAME,
              "pres3-undrawn emitted spurious GDI frame %08lx", (unsigned long)argb);
    }
    DestroyWindow(h);
}

int main(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    p_compose = (compose_t)(void *)GetProcAddress(u32, "TitaniaWlTestCompose");
    p_pace    = (pace_t)(void *)GetProcAddress(u32, "TitaniaWlTestPace");
    p_frames  = (frames_t)(void *)GetProcAddress(u32, "TitaniaWlTestFrames");
    p_ulwi    = (ulwi_t)(void *)GetProcAddress(u32, "UpdateLayeredWindowIndirect");
    CHECK((p_compose && p_pace) || !test_hooks_on(), "missing Wayland test hooks");

    const char *noam = getenv("TITANIA_TEST_NO_ALPHA_MODIFIER");
    BOOL may_modify = !(noam && noam[0] == '1');

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = blank_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"SibLayered1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");
    wc.lpfnWndProc = paint_proc;
    wc.lpszClassName = L"SibLayeredPaint1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW paint");

    /* Detect live Wayland compositor */
    BOOL wl = FALSE;
    if (p_compose && p_pace) {
        HWND probe = CreateWindowExW(0, L"SibLayered1440", L"probe",
                                     WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
        if (probe) {
            ShowWindow(probe, SW_SHOWNA);
            DWORD a = 0, m = 0;
            wl = wl_probe(probe, 0, 0, &a, &m);
            DestroyWindow(probe);
        }
    }
    const char *need_wl = getenv("SIB1440_NEED_WAYLAND");
    if (need_wl && need_wl[0] == '1') CHECK(wl, "Wayland compositor required");

    test_sib_pres_1(wl, may_modify);
    test_sib_pres_2(wl);
    test_sib_pres_3(wl, may_modify);

    if (g_fails) {
        printf("TEST_SIB_LAYERED_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_LAYERED_1440 OK (wayland=%d)\n", wl ? 1 : 0);
    return 0;
}
