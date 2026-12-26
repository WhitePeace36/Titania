/*
 * Regression test for DXW-8 (Inno Setup Delphi VCL TApplication 0x0 visible owner window
 * & DXSETUP 0xH / Wx0 empty-rect helper windows mapping as 1x1 Wayland surfaces / KWin SSD
 * vertical slivers, plus zwlr_layer_surface_v1 and xdg_popup siblings).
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

typedef int (WINAPI *wl_frames_t)(HWND, int, int, DWORD *, RECT *, int);
typedef int (WINAPI *wl_pace_t)(HWND, int, LONGLONG *, int, void *, const LONGLONG *);
typedef int (WINAPI *wl_hints_t)(HWND, int);

static wl_frames_t p_frames;
static wl_pace_t p_pace;
static wl_hints_t p_hints;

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

static LRESULT CALLBACK test_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(h, m, wp, lp);
}

int main(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    p_frames = (wl_frames_t)(void *)GetProcAddress(u32, "TitaniaWlTestFrames");
    p_pace   = (wl_pace_t)(void *)GetProcAddress(u32, "TitaniaWlTestPace");
    p_hints  = (wl_hints_t)(void *)GetProcAddress(u32, "TitaniaWlTestHints");

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = test_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"DxLine1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    /* Probe whether Wayland backend is active using a temporary 100x100 window */
    HWND probe = CreateWindowExW(0, L"DxLine1440", L"probe", WS_POPUP, 10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(probe != NULL, "probe create");
    BOOL wl = (p_frames != NULL && wl_shown(probe) >= 0);
    DestroyWindow(probe);

    const char *need_wl = getenv("DXLINE_NEED_WAYLAND");
    if (need_wl && need_wl[0] == '1')
        CHECK(wl, "DXLINE_NEED_WAYLAND=1 but Wayland backend not active");

    /* 1. Inno Setup / Delphi VCL TApplication: 0x0 WS_POPUP|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX */
    HWND app = CreateWindowExW(0, L"DxLine1440", L"TApplication",
                               WS_POPUP | WS_CLIPSIBLINGS | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                               400, 300, 0, 0, NULL, NULL, wc.hInstance, NULL);
    CHECK(app != NULL, "TApplication create");
    ShowWindow(app, SW_SHOWNORMAL);
    pump_for(30);
    CHECK(IsWindowVisible(app), "TApplication must remain WS_VISIBLE");
    if (wl) {
        CHECK(wl_shown(app) == 0, "TApplication 0x0 must NOT map on Wayland (got %d)", wl_shown(app));
        if (p_hints) {
            CHECK(p_hints(NULL, 0x40) == 0, "TApplication 0x0 must NOT steal XDG_ACTIVATION_TOKEN (used=%d)", p_hints(NULL, 0x40));
        }
    }

    /* 2. TApplication minimized + owned TWizardForm becomes a clean root xdg_toplevel */
    ShowWindow(app, SW_MINIMIZE);
    pump_for(30);
    CHECK(IsIconic(app), "TApplication must be iconic");
    if (wl) {
        CHECK(wl_shown(app) == 0, "minimized 0x0 TApplication must stay unmapped (got %d)", wl_shown(app));
    }

    HWND wizard = CreateWindowExW(0, L"DxLine1440", L"Setup - Wizard",
                                  WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_VISIBLE,
                                  120, 120, 400, 300, app, NULL, wc.hInstance, NULL);
    CHECK(wizard != NULL, "TWizardForm create");
    CHECK(IsWindowVisible(wizard), "TWizardForm visible");
    if (wl) {
        CHECK(wl_shown(wizard) == 1, "TWizardForm must map (got %d)", wl_shown(wizard));
        CHECK(wait_configured(wizard), "TWizardForm wait_configured");
        if (p_hints) {
            int dlg = p_hints(wizard, 4);
            CHECK(dlg == 0, "TWizardForm owned by deferred 0x0 TApplication must be root toplevel (dlg=%d)", dlg);
        }
    }
    DestroyWindow(wizard);
    DestroyWindow(app);

    /* 3. DXSETUP 0xH and Wx0 empty-rect popups */
    HWND h0h = CreateWindowExW(0, L"DxLine1440", L"zero-w", WS_POPUP | WS_VISIBLE,
                               100, 100, 0, 200, NULL, NULL, wc.hInstance, NULL);
    HWND hw0 = CreateWindowExW(0, L"DxLine1440", L"zero-h", WS_POPUP | WS_VISIBLE,
                               100, 100, 200, 0, NULL, NULL, wc.hInstance, NULL);
    CHECK(h0h && hw0, "0xH / Wx0 create");
    pump_for(20);
    CHECK(IsWindowVisible(h0h) && IsWindowVisible(hw0), "0xH / Wx0 visible");
    if (wl) {
        CHECK(wl_shown(h0h) == 0, "0x200 popup must NOT map (got %d)", wl_shown(h0h));
        CHECK(wl_shown(hw0) == 0, "200x0 popup must NOT map (got %d)", wl_shown(hw0));
    }
    DestroyWindow(h0h);
    DestroyWindow(hw0);

    /* 4. Dynamic grow (0x0 -> 300x200) -> shrink (0x200) -> regrow (320x240) */
    HWND dyn = CreateWindowExW(0, L"DxLine1440", L"dyn",
                               WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               80, 80, 0, 0, NULL, NULL, wc.hInstance, NULL);
    CHECK(dyn != NULL, "dyn create");
    pump_for(20);
    if (wl) CHECK(wl_shown(dyn) == 0, "dyn initial 0x0 must NOT map (got %d)", wl_shown(dyn));

    CHECK(SetWindowPos(dyn, NULL, 0, 0, 300, 200, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE), "dyn grow");
    if (wl) {
        CHECK(wl_shown(dyn) == 1, "dyn 0x0->300x200 must map (got %d)", wl_shown(dyn));
        CHECK(wait_configured(dyn), "dyn wait_configured after grow");
        int sw = 0, sh = 0, aw = 0, ah = 0;
        CHECK(wl_sizes(dyn, &sw, &sh, &aw, &ah) && aw > 1 && ah > 1,
              "dyn grew sizes must not be stuck at 1x1: surf=%dx%d app=%dx%d", sw, sh, aw, ah);
    }

    CHECK(SetWindowPos(dyn, NULL, 0, 0, 0, 200, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE), "dyn shrink");
    pump_for(20);
    CHECK(IsWindowVisible(dyn), "dyn still WS_VISIBLE after shrink");
    if (wl) CHECK(wl_shown(dyn) == 0, "dyn 300x200->0x200 must unmap (got %d)", wl_shown(dyn));

    CHECK(SetWindowPos(dyn, NULL, 0, 0, 320, 240, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE), "dyn regrow");
    if (wl) {
        CHECK(wl_shown(dyn) == 1, "dyn 0x200->320x240 must remap (got %d)", wl_shown(dyn));
        CHECK(wait_configured(dyn), "dyn wait_configured after regrow");
        int sw = 0, sh = 0, aw = 0, ah = 0;
        CHECK(wl_sizes(dyn, &sw, &sh, &aw, &ah) && aw > 200 && ah > 150,
              "dyn regrow sizes must reflect 320x240 (not stale 1x1): surf=%dx%d app=%dx%d", sw, sh, aw, ah);
    }
    DestroyWindow(dyn);

    /* 5. Hidden 0x0 window resized to non-empty must stay hidden/unmapped */
    HWND hid = CreateWindowExW(0, L"DxLine1440", L"hid", WS_POPUP | WS_VISIBLE,
                               80, 80, 0, 0, NULL, NULL, wc.hInstance, NULL);
    CHECK(hid != NULL, "hid create");
    if (wl) CHECK(wl_shown(hid) == 0, "hid initial 0x0 unmapped");
    ShowWindow(hid, SW_HIDE);
    CHECK(!IsWindowVisible(hid), "hid not visible after SW_HIDE");
    CHECK(SetWindowPos(hid, NULL, 0, 0, 300, 200, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE), "hid resize");
    pump_for(20);
    CHECK(!IsWindowVisible(hid), "hid stays invisible");
    if (wl) CHECK(wl_shown(hid) == 0, "hid must stay unmapped after hidden resize (got %d)", wl_shown(hid));
    DestroyWindow(hid);

    /* 6. Sibling: zwlr_layer_surface_v1 passive note / tool window 0x0 defer + grow/shrink/regrow */
    HWND note = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST, L"DxLine1440", L"note",
                                WS_POPUP, 50, 50, 0, 0, NULL, NULL, wc.hInstance, NULL);
    CHECK(note != NULL, "note create");
    ShowWindow(note, SW_SHOWNOACTIVATE);
    pump_for(20);
    BOOL has_layer = (wl && p_hints && p_hints(NULL, 0x45) == 1);
    if (wl) {
        CHECK(wl_shown(note) == 0, "note 0x0 must NOT map (got %d)", wl_shown(note));
        if (p_hints) CHECK(p_hints(note, 0x44) == 0, "note 0x0 must NOT create layer_surf");
    }
    CHECK(SetWindowPos(note, NULL, 0, 0, 160, 60, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE), "note grow");
    if (wl) {
        CHECK(wl_shown(note) == 1, "note 0x0->160x60 must map (got %d)", wl_shown(note));
        CHECK(wait_configured(note), "note wait_configured");
        if (has_layer) CHECK(p_hints(note, 0x44) == 1, "note 160x60 should use layer_surf when layer-shell present");
    }
    CHECK(SetWindowPos(note, NULL, 0, 0, 0, 60, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE), "note shrink");
    pump_for(20);
    if (wl) {
        CHECK(wl_shown(note) == 0, "note 160x60->0x60 must unmap (got %d)", wl_shown(note));
        if (p_hints) CHECK(p_hints(note, 0x44) == 0, "note 0x60 must tear down layer_surf");
    }
    CHECK(SetWindowPos(note, NULL, 0, 0, 180, 70, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE), "note regrow");
    if (wl) {
        CHECK(wl_shown(note) == 1, "note 0x60->180x70 must remap (got %d)", wl_shown(note));
        CHECK(wait_configured(note), "note regrow wait_configured");
        if (has_layer) CHECK(p_hints(note, 0x44) == 1, "note 180x70 should remap as layer_surf");
    }
    DestroyWindow(note);

    /* 7. Sibling: xdg_popup (tooltips_class32) 0x0 defer + grow/shrink/regrow */
    LoadLibraryW(L"comctl32.dll");
    HWND host = CreateWindowExW(0, L"DxLine1440", L"host", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                60, 60, 300, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(host != NULL, "host create");
    if (wl) CHECK(wait_configured(host), "host wait_configured");
    HWND tip = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"tooltips_class32", L"",
                               WS_POPUP, 80, 80, 0, 0, host, NULL, wc.hInstance, NULL);
    CHECK(tip != NULL, "tip create");
    ShowWindow(tip, SW_SHOWNA);
    pump_for(20);
    if (wl) {
        int pst = p_hints ? p_hints(tip, 0x4A) : -1;
        CHECK((pst & 1) != 0, "tip should be xdg_popup (pst=%d)", pst);
        CHECK(wl_shown(tip) == 0 && (pst & 2) == 0, "tip 0x0 must NOT map xdg_popup (shown=%d pst=%d)", wl_shown(tip), pst);
    }
    CHECK(SetWindowPos(tip, NULL, 80, 80, 120, 30, SWP_NOZORDER | SWP_NOACTIVATE), "tip grow");
    pump_for(30);
    if (wl) {
        int pst = p_hints ? p_hints(tip, 0x4A) : -1;
        CHECK(wl_shown(tip) == 1 && (pst & 2) != 0, "tip 0x0->120x30 must map xdg_popup (shown=%d pst=%d)", wl_shown(tip), pst);
    }
    CHECK(SetWindowPos(tip, NULL, 80, 80, 120, 0, SWP_NOZORDER | SWP_NOACTIVATE), "tip shrink");
    pump_for(20);
    if (wl) {
        int pst = p_hints ? p_hints(tip, 0x4A) : -1;
        CHECK(wl_shown(tip) == 0 && (pst & 2) == 0, "tip 120x30->120x0 must unmap xdg_popup (shown=%d pst=%d)", wl_shown(tip), pst);
    }
    CHECK(SetWindowPos(tip, NULL, 80, 80, 100, 24, SWP_NOZORDER | SWP_NOACTIVATE), "tip regrow");
    pump_for(30);
    if (wl) {
        int pst = p_hints ? p_hints(tip, 0x4A) : -1;
        CHECK(wl_shown(tip) == 1 && (pst & 2) != 0, "tip 120x0->100x24 must remap xdg_popup (shown=%d pst=%d)", wl_shown(tip), pst);
    }
    DestroyWindow(tip);
    DestroyWindow(host);

    /* 8. Non-regression: 1x1 popup, 136x39 SM_CYMINTRACK WS_OVERLAPPEDWINDOW, 200x100 WS_MINIMIZE */
    HWND p1x1 = CreateWindowExW(0, L"DxLine1440", L"p1x1", WS_POPUP | WS_VISIBLE,
                                50, 50, 1, 1, NULL, NULL, wc.hInstance, NULL);
    HWND min_tr = CreateWindowExW(0, L"DxLine1440", L"mintrack", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  50, 50, 136, 39, NULL, NULL, wc.hInstance, NULL);
    HWND norm_min = CreateWindowExW(0, L"DxLine1440", L"normmin", WS_OVERLAPPEDWINDOW | WS_MINIMIZE | WS_VISIBLE,
                                    50, 50, 200, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(p1x1 && min_tr && norm_min, "non-regression create");
    if (wl) {
        CHECK(wl_shown(p1x1) == 1, "genuine 1x1 popup must map (got %d)", wl_shown(p1x1));
        CHECK(wl_shown(min_tr) == 1, "136x39 SM_CYMINTRACK WS_OVERLAPPEDWINDOW must map (got %d)", wl_shown(min_tr));
        CHECK(wl_shown(norm_min) == 1, "200x100 WS_MINIMIZE window must map (got %d)", wl_shown(norm_min));
    }
    DestroyWindow(norm_min);
    DestroyWindow(min_tr);
    DestroyWindow(p1x1);

    if (g_fails == 0) {
        printf("TEST_DXSETUP_LINE_1440 OK (wayland=%d)\n", wl ? 1 : 0);
        return 0;
    }
    printf("TEST_DXSETUP_LINE_1440 FAILED (%d failures, wayland=%d)\n", g_fails, wl ? 1 : 0);
    return 1;
}
