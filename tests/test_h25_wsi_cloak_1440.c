/*
 * Regression test for Hunt 25 GFX/WSI P1 #2:
 *   tt_wl_set_app_size() omitted !dwm_cloaked from want_map, so resizing a cloaked
 *   visible window (DWMWA_CLOAK=TRUE -> ShowWindow(SW_SHOW) -> SetWindowPos/MoveWindow)
 *   prematurely mapped its Wayland surface while cloaked.
 *   Covers:
 *     1. Hidden toplevel -> DWMWA_CLOAK=TRUE -> ShowWindow(SW_SHOW) -> SetWindowPos + MoveWindow
 *        resize stays unmapped on Wayland, then maps cleanly with new size on DWMWA_CLOAK=FALSE.
 *     2. 0x0 hidden toplevel -> DWMWA_CLOAK=TRUE -> ShowWindow(SW_SHOW) -> non-empty resize
 *        stays unmapped while cloaked, then maps cleanly on uncloak.
 *     3. Already-mapped toplevel -> DWMWA_CLOAK=TRUE -> SetWindowPos(SWP_SHOWWINDOW) + MoveWindow
 *        stays unmapped while cloaked, then remaps cleanly on uncloak.
 *     4. Owned borderless xdg_popup -> DWMWA_CLOAK=TRUE -> ShowWindow(SW_SHOWNOACTIVATE) ->
 *        SetWindowPos resize stays unmapped while cloaked, then maps cleanly on uncloak.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

typedef HRESULT (WINAPI *dwm_set_t)(HWND, DWORD, LPCVOID, DWORD);
typedef HRESULT (WINAPI *dwm_get_t)(HWND, DWORD, PVOID, DWORD);
typedef int     (WINAPI *wl_frames_t)(HWND, int, int, DWORD *, RECT *, int);
typedef int     (WINAPI *wl_pace_t)(HWND, int, LONGLONG *, int, void *, const LONGLONG *);
typedef int     (WINAPI *wl_hints_t)(HWND, int);

static dwm_set_t   p_dwmset;
static dwm_get_t   p_dwmget;
static wl_frames_t p_frames;
static wl_pace_t   p_pace;
static wl_hints_t  p_hints;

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

static int wl_shown(HWND h)
{
    return p_frames ? p_frames(h, 0, 0, NULL, NULL, -1) : -1;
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

static BOOL wait_popup_mapped(HWND h)
{
    for (int i = 0; i < 300; i++) {
        if (p_hints && (p_hints(h, 0x4A) & 0x07) == 0x07)
            return TRUE;
        pump_for(10);
    }
    return FALSE;
}

static BOOL wl_sizes(HWND h, int *surf_w, int *surf_h, int *app_w, int *app_h)
{
    LONGLONG v[6] = { 0 };
    if (!p_pace || p_pace(h, 4, v, 6, NULL, NULL) != 6) return FALSE;
    *surf_w = (int)v[2];
    *surf_h = (int)v[3];
    *app_w  = (int)v[4];
    *app_h  = (int)v[5];
    return TRUE;
}

static DWORD dwm_cloaked(HWND h)
{
    DWORD v = 0xDEADBEEFu;
    HRESULT hr = p_dwmget(h, 14 /* DWMWA_CLOAKED */, &v, sizeof v);
    CHECK(hr == S_OK, "DwmGetWindowAttribute(DWMWA_CLOAKED) hr=0x%lx", (unsigned long)hr);
    return v;
}

static void set_cloak(HWND h, BOOL on)
{
    HRESULT hr = p_dwmset(h, 13 /* DWMWA_CLOAK */, &on, sizeof on);
    CHECK(hr == S_OK, "DwmSetWindowAttribute(DWMWA_CLOAK=%d) hr=0x%lx", (int)on, (unsigned long)hr);
}

static LRESULT CALLBACK test_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(h, m, wp, lp);
}

int main(void)
{
    HMODULE dwm = LoadLibraryW(L"dwmapi.dll");
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    CHECK(dwm != NULL, "LoadLibraryW(dwmapi.dll)");
    p_dwmset = dwm ? (dwm_set_t)(void *)GetProcAddress(dwm, "DwmSetWindowAttribute") : NULL;
    p_dwmget = dwm ? (dwm_get_t)(void *)GetProcAddress(dwm, "DwmGetWindowAttribute") : NULL;
    p_frames = (wl_frames_t)(void *)GetProcAddress(u32, "TitaniaWlTestFrames");
    p_pace   = (wl_pace_t)(void *)GetProcAddress(u32, "TitaniaWlTestPace");
    p_hints  = (wl_hints_t)(void *)GetProcAddress(u32, "TitaniaWlTestHints");
    CHECK(p_dwmset && p_dwmget, "DwmSet/GetWindowAttribute exports");
    if (!p_dwmset || !p_dwmget) return 1;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = test_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H25WsiCloak1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    HWND probe = CreateWindowExW(0, wc.lpszClassName, L"probe", WS_POPUP,
                                 10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(probe != NULL, "probe create");
    BOOL wl = (p_frames != NULL && wl_shown(probe) >= 0);
    DestroyWindow(probe);

    const char *need_wl = getenv("H25_CLOAK_NEED_WAYLAND");
    if (need_wl && need_wl[0] == '1')
        CHECK(wl, "H25_CLOAK_NEED_WAYLAND=1 but Wayland backend not active");

    /* 1. Primary repro: hidden -> DWMWA_CLOAK=TRUE -> ShowWindow -> SetWindowPos/MoveWindow -> uncloak */
    HWND w1 = CreateWindowExW(0, wc.lpszClassName, L"cloak-resize", WS_OVERLAPPEDWINDOW,
                              80, 80, 200, 150, NULL, NULL, wc.hInstance, NULL);
    CHECK(w1 != NULL, "w1 create");
    set_cloak(w1, TRUE);
    CHECK(dwm_cloaked(w1) == 1, "w1 cloaked before ShowWindow");
    ShowWindow(w1, SW_SHOW);
    pump_for(30);
    CHECK(IsWindowVisible(w1) && dwm_cloaked(w1) == 1, "w1 visible+cloaked after ShowWindow");
    if (wl) CHECK(wl_shown(w1) == 0, "w1 must stay unmapped on ShowWindow while cloaked (got %d)", wl_shown(w1));

    CHECK(SetWindowPos(w1, NULL, 100, 100, 360, 260, SWP_NOZORDER | SWP_NOACTIVATE), "w1 SetWindowPos resize");
    pump_for(30);
    CHECK(IsWindowVisible(w1) && dwm_cloaked(w1) == 1, "w1 visible+cloaked after SetWindowPos");
    if (wl) CHECK(wl_shown(w1) == 0, "w1 must stay unmapped on SetWindowPos while cloaked (got %d)", wl_shown(w1));

    CHECK(MoveWindow(w1, 120, 120, 420, 300, TRUE), "w1 MoveWindow resize");
    pump_for(30);
    CHECK(IsWindowVisible(w1) && dwm_cloaked(w1) == 1, "w1 visible+cloaked after MoveWindow");
    if (wl) CHECK(wl_shown(w1) == 0, "w1 must stay unmapped on MoveWindow while cloaked (got %d)", wl_shown(w1));

    set_cloak(w1, FALSE);
    CHECK(IsWindowVisible(w1) && dwm_cloaked(w1) == 0, "w1 visible+uncloaked");
    if (wl) {
        CHECK(wl_shown(w1) == 1, "w1 must map on uncloak (got %d)", wl_shown(w1));
        CHECK(wait_configured(w1), "w1 wait_configured after uncloak");
        int sw = 0, sh = 0, aw = 0, ah = 0;
        CHECK(wl_sizes(w1, &sw, &sh, &aw, &ah) && aw >= 380 && ah >= 250,
              "w1 uncloaked size must reflect 420x300 resize: surf=%dx%d app=%dx%d", sw, sh, aw, ah);
    }
    DestroyWindow(w1);

    /* 2. Empty (0x0) + cloaked -> ShowWindow -> grow to non-empty -> uncloak */
    HWND w2 = CreateWindowExW(0, wc.lpszClassName, L"cloak-empty-grow",
                              WS_POPUP | WS_CAPTION | WS_SYSMENU,
                              90, 90, 0, 0, NULL, NULL, wc.hInstance, NULL);
    CHECK(w2 != NULL, "w2 create");
    set_cloak(w2, TRUE);
    ShowWindow(w2, SW_SHOW);
    pump_for(20);
    CHECK(SetWindowPos(w2, NULL, 90, 90, 320, 220, SWP_NOZORDER | SWP_NOACTIVATE), "w2 grow while cloaked");
    pump_for(30);
    CHECK(IsWindowVisible(w2) && dwm_cloaked(w2) == 1, "w2 visible+cloaked after 0x0->320x220");
    if (wl) CHECK(wl_shown(w2) == 0, "w2 must stay unmapped after 0x0->320x220 while cloaked (got %d)", wl_shown(w2));

    set_cloak(w2, FALSE);
    if (wl) {
        CHECK(wl_shown(w2) == 1, "w2 must map on uncloak (got %d)", wl_shown(w2));
        CHECK(wait_configured(w2), "w2 wait_configured after uncloak");
        int sw = 0, sh = 0, aw = 0, ah = 0;
        CHECK(wl_sizes(w2, &sw, &sh, &aw, &ah) && aw >= 280 && ah >= 180,
              "w2 uncloaked size must reflect 320x220 grow: surf=%dx%d app=%dx%d", sw, sh, aw, ah);
    }
    DestroyWindow(w2);

    /* 3. Already-mapped toplevel -> cloak -> SWP_SHOWWINDOW + resize -> uncloak */
    HWND w3 = CreateWindowExW(0, wc.lpszClassName, L"cloak-mapped", WS_OVERLAPPEDWINDOW,
                              60, 60, 240, 180, NULL, NULL, wc.hInstance, NULL);
    CHECK(w3 != NULL, "w3 create");
    ShowWindow(w3, SW_SHOW);
    if (wl) {
        CHECK(wl_shown(w3) == 1, "w3 initial map (got %d)", wl_shown(w3));
        CHECK(wait_configured(w3), "w3 initial wait_configured");
    }
    set_cloak(w3, TRUE);
    pump_for(20);
    CHECK(IsWindowVisible(w3) && dwm_cloaked(w3) == 1, "w3 visible+cloaked");
    if (wl) CHECK(wl_shown(w3) == 0, "w3 unmapped on cloak (got %d)", wl_shown(w3));

    CHECK(SetWindowPos(w3, NULL, 70, 70, 340, 240, SWP_SHOWWINDOW | SWP_NOZORDER | SWP_NOACTIVATE), "w3 SWP_SHOWWINDOW");
    CHECK(MoveWindow(w3, 80, 80, 380, 260, TRUE), "w3 MoveWindow while cloaked");
    pump_for(30);
    if (wl) CHECK(wl_shown(w3) == 0, "w3 stayed unmapped after SWP_SHOWWINDOW+MoveWindow while cloaked (got %d)", wl_shown(w3));

    set_cloak(w3, FALSE);
    if (wl) {
        CHECK(wl_shown(w3) == 1, "w3 remapped on uncloak (got %d)", wl_shown(w3));
        CHECK(wait_configured(w3), "w3 wait_configured after uncloak");
        int sw = 0, sh = 0, aw = 0, ah = 0;
        CHECK(wl_sizes(w3, &sw, &sh, &aw, &ah) && aw >= 340 && ah >= 210,
              "w3 remapped size must reflect 380x260 resize: surf=%dx%d app=%dx%d", sw, sh, aw, ah);
    }
    DestroyWindow(w3);

    /* 4. Owned borderless xdg_popup -> cloak -> ShowWindow -> SetWindowPos resize -> uncloak */
    HWND owner = CreateWindowExW(0, wc.lpszClassName, L"cloak-owner", WS_OVERLAPPEDWINDOW,
                                 50, 50, 320, 240, NULL, NULL, wc.hInstance, NULL);
    CHECK(owner != NULL, "owner create");
    ShowWindow(owner, SW_SHOW);
    if (wl) CHECK(wait_configured(owner), "owner wait_configured");

    HWND pop = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, wc.lpszClassName, L"",
                               WS_POPUP, 80, 80, 120, 80, owner, NULL, wc.hInstance, NULL);
    CHECK(pop != NULL, "pop create");
    set_cloak(pop, TRUE);
    ShowWindow(pop, SW_SHOWNOACTIVATE);
    CHECK(SetWindowPos(pop, NULL, 90, 90, 180, 110, SWP_NOZORDER | SWP_NOACTIVATE), "pop resize while cloaked");
    pump_for(30);
    CHECK(IsWindowVisible(pop) && dwm_cloaked(pop) == 1, "pop visible+cloaked");
    if (wl) CHECK(wl_shown(pop) == 0, "pop must stay unmapped while cloaked (got %d)", wl_shown(pop));

    set_cloak(pop, FALSE);
    if (wl) {
        CHECK(wl_shown(pop) == 1, "pop must map on uncloak (got %d)", wl_shown(pop));
        CHECK(wait_popup_mapped(pop), "pop wait_popup_mapped after uncloak (bits=%#x)", p_hints ? p_hints(pop, 0x4A) : -1);
    }
    DestroyWindow(pop);
    DestroyWindow(owner);

    if (g_fails) {
        printf("TEST_H25_WSI_CLOAK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H25_WSI_CLOAK_1440 OK (wayland=%d)\n", wl ? 1 : 0);
    return 0;
}
