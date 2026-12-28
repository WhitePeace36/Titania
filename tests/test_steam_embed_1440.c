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
