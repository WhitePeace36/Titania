/* Wayland/KWin grab, fullscreen/maximize state coalescing, early minimize, map activation, and glass fullscreen bars:
 *   grab      KWS-1: SC_MOVE/SC_SIZE on an unconfigured or hidden toplevel must not send xdg_toplevel.move/resize
 *   state     KWS-2 + KWS-3: rapid unanswered fullscreen/maximize toggles coalesce to the latest wish (kwin_surface_wire.awk)
 *   minearly  P2W-2: ShowWindow(SW_MINIMIZE) right after CreateWindow(WS_VISIBLE) stays minimized across delayed initial focus
 *   mapfocus  KWR-5: mapping a new window while our process already has keyboard focus sends no activation token
 *   glassbars DGR-3: fullscreen glass popup with aspect-fit bars and GDI alpha=0 keeps opaque black background (kwin_surface_wire.awk) */
#include <windows.h>
#include <dwmapi.h>
#include <GL/gl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fails++; printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); } } while (0)

typedef BOOL (WINAPI *ptr_t)(HWND, int, int, UINT, BOOL, UINT);
typedef int  (WINAPI *grab_t)(UINT *, int *);
typedef BOOL (WINAPI *focus_t)(HWND, BOOL);
typedef int  (WINAPI *hints_t)(HWND, int);

static ptr_t inject_ptr;
static grab_t test_grab;
static focus_t wl_focus;
static hints_t wl_hints;

static void say(const char *s) { printf("%s\n", s); fflush(stdout); }

static void pump_for(DWORD ms)
{
    MSG m;
    for (DWORD t = GetTickCount(); GetTickCount() - t < ms; ) {
        MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
}

static HWND make_win(DWORD style, int x, int y, int w, int h)
{
    return CreateWindowExW(0, L"kwin1440", L"kwinsurf", style, x, y, w, h, NULL, NULL, GetModuleHandleW(NULL), NULL);
}

static HWND release_target;
static volatile LONG grab_done;
static DWORD WINAPI end_grab_thread(void *arg)
{
    DWORD ms = (DWORD)(UINT_PTR)arg;
    for (DWORD i = 0; i < ms; i += 10) {
        if (InterlockedCompareExchange(&grab_done, 0, 0)) return 0;
        Sleep(10);
    }
    if (!InterlockedCompareExchange(&grab_done, 0, 0))
        inject_ptr(release_target, 0, 0, 1, FALSE, 0);
    return 0;
}

static void send_sys_guarded(HWND target, WPARAM wp)
{
    InterlockedExchange(&grab_done, 0);
    release_target = target;
    HANDLE th = CreateThread(NULL, 0, end_grab_thread, (void *)(UINT_PTR)120, 0, NULL);
    SendMessageW(target, WM_SYSCOMMAND, wp, 0);
    InterlockedExchange(&grab_done, 1);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
}

/* KWS-1: xdg_toplevel.move / resize must only be sent when ww->configured && ww->shown */
static void test_grab_before_configure(void)
{
    if (!inject_ptr || !test_grab) { printf("FAIL: no grab test hooks\n"); fails++; return; }
    HWND a = make_win(WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 20, 300, 200);
    CHECK(a != NULL);
    pump_for(180);
    int g0 = test_grab(NULL, NULL);
    /* hold left button on configured window a */
    CHECK(inject_ptr(a, 50, 50, 0x110, TRUE, 7101));
    /* create and immediately show b; BEFORE its first configure, SC_MOVE must not start a grab */
    HWND b = make_win(WS_OVERLAPPEDWINDOW | WS_VISIBLE, 80, 80, 300, 200);
    CHECK(b != NULL);
    send_sys_guarded(b, SC_MOVE | HTCAPTION);
    CHECK(test_grab(NULL, NULL) == g0);
    /* fresh unconfigured b2: SC_SIZE before first configure must not start a grab */
    HWND b2 = make_win(WS_OVERLAPPEDWINDOW | WS_VISIBLE, 120, 120, 300, 200);
    CHECK(b2 != NULL);
    send_sys_guarded(b2, SC_SIZE | WMSZ_BOTTOMRIGHT);
    CHECK(test_grab(NULL, NULL) == g0);
    DestroyWindow(b2);
    /* hide a (recreates unconfigured role objects): SC_MOVE on hidden toplevel must not start a grab */
    ShowWindow(a, SW_HIDE);
    send_sys_guarded(a, SC_MOVE | HTCAPTION);
    CHECK(test_grab(NULL, NULL) == g0);
    /* release button, let b configure, then verify a normal grab on configured b still succeeds */
    CHECK(inject_ptr(a, 50, 50, 0x110, FALSE, 7102));
    pump_for(180);
    CHECK(inject_ptr(b, 50, 50, 0x110, TRUE, 7103));
    send_sys_guarded(b, SC_MOVE | HTCAPTION);
    UINT serial = 0; int edges = -1;
    CHECK(test_grab(&serial, &edges) == g0 + 1 && serial == 7103 && edges == 0);
    DestroyWindow(b);
    DestroyWindow(a);
}

/* KWS-2 + KWS-3: rapid unanswered fullscreen and maximized toggles coalesce to latest wish */
static void test_state_coalesce(void)
{
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    RECT r;

    /* KWS-2: fullscreen on, off, on unanswered */
    HWND f = make_win(WS_POPUP | WS_VISIBLE, 40, 40, 300, 200);
    CHECK(f != NULL);
    pump_for(140);
    CHECK(SetWindowPos(f, NULL, 0, 0, sw, sh, SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(SetWindowPos(f, NULL, 0, 0, 400, 300, SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(SetWindowPos(f, NULL, 0, 0, sw, sh, SWP_NOZORDER | SWP_NOACTIVATE));
    pump_for(150);
    say("STATE WANT FS 1");
    CHECK(GetClientRect(f, &r) && r.right == sw && r.bottom == sh);

    /* fullscreen off, on, off unanswered */
    CHECK(SetWindowPos(f, NULL, 0, 0, 320, 240, SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(SetWindowPos(f, NULL, 0, 0, sw, sh, SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(SetWindowPos(f, NULL, 0, 0, 320, 240, SWP_NOZORDER | SWP_NOACTIVATE));
    pump_for(150);
    say("STATE WANT FS 0");
    CHECK(GetClientRect(f, &r) && r.right == 320 && r.bottom == 240);

    /* 2-step toggle (on then off): deferred wish must be delivered once the first answers */
    CHECK(SetWindowPos(f, NULL, 0, 0, sw, sh, SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(SetWindowPos(f, NULL, 0, 0, 350, 250, SWP_NOZORDER | SWP_NOACTIVATE));
    pump_for(180);
    say("STATE WANT FS 0");
    CHECK(GetClientRect(f, &r) && r.right == 350 && r.bottom == 250);

    /* pending wish across hide/show and destroy */
    CHECK(SetWindowPos(f, NULL, 0, 0, sw, sh, SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(SetWindowPos(f, NULL, 0, 0, 300, 200, SWP_NOZORDER | SWP_NOACTIVATE));
    ShowWindow(f, SW_HIDE);
    ShowWindow(f, SW_SHOW);
    pump_for(150);
    say("STATE WANT FS 0");
    CHECK(SetWindowPos(f, NULL, 0, 0, sw, sh, SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(SetWindowPos(f, NULL, 0, 0, 300, 200, SWP_NOZORDER | SWP_NOACTIVATE));
    DestroyWindow(f);
    pump_for(30);

    /* KWS-3: maximized on, off, on unanswered */
    HWND m = make_win(WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 40, 300, 200);
    CHECK(m != NULL);
    pump_for(140);
    ShowWindow(m, SW_MAXIMIZE);
    ShowWindow(m, SW_RESTORE);
    ShowWindow(m, SW_MAXIMIZE);
    pump_for(150);
    say("STATE WANT MAX 1");
    CHECK(IsZoomed(m));

    /* maximized off, on, off unanswered */
    ShowWindow(m, SW_RESTORE);
    ShowWindow(m, SW_MAXIMIZE);
    ShowWindow(m, SW_RESTORE);
    pump_for(150);
    say("STATE WANT MAX 0");
    CHECK(!IsZoomed(m));

    /* 2-step toggle (maximize then restore): deferred restore must still take effect */
    ShowWindow(m, SW_MAXIMIZE);
    ShowWindow(m, SW_RESTORE);
    pump_for(180);
    say("STATE WANT MAX 0");
    CHECK(!IsZoomed(m));

    /* destroy with pending wish */
    ShowWindow(m, SW_MAXIMIZE);
    ShowWindow(m, SW_RESTORE);
    DestroyWindow(m);

    /* Review #3 + #1: 1->0->1 coalesced refusal settles on sync_done, and app-thread state_arm_due wakes idle event thread */
    if (inject_ptr) {
        say("STATE REFUSE");
        HWND rf = make_win(WS_POPUP | WS_VISIBLE, 40, 40, 300, 200);
        CHECK(rf != NULL);
        pump_for(140);
        CHECK(inject_ptr(rf, 1, 0, 5, FALSE, 0));   /* compositor ignores fullscreen requests */
        /* #3: 1 -> 0 -> 1 coalesced while refused must settle well before 500 ms */
        CHECK(SetWindowPos(rf, NULL, 0, 0, sw, sh, SWP_NOZORDER | SWP_NOACTIVATE));
        CHECK(SetWindowPos(rf, NULL, 0, 0, 320, 240, SWP_NOZORDER | SWP_NOACTIVATE));
        CHECK(SetWindowPos(rf, NULL, 0, 0, sw, sh, SWP_NOZORDER | SWP_NOACTIVATE));
        pump_for(100);
        CHECK(inject_ptr(rf, 400, 300, 6, FALSE, 4));   /* fs_settled must be non-zero now */
        pump_for(60);
        CHECK(GetClientRect(rf, &r) && r.right == 400 && r.bottom == 300);
        /* #1a: app thread toggles off after sync_done (< 500 ms) while event thread is idle: must wake and send unset_fullscreen */
        CHECK(inject_ptr(rf, 0, 0, 5, FALSE, 0));
        CHECK(SetWindowPos(rf, NULL, 0, 0, 360, 260, SWP_NOZORDER | SWP_NOACTIVATE));
        pump_for(550);
        say("STATE WANT FS 0");
        DestroyWindow(rf);

        /* #1b: >= 500 ms already elapsed since sync_done: next toggle sends immediately without a second 500 ms stall */
        HWND rf2 = make_win(WS_POPUP | WS_VISIBLE, 40, 40, 300, 200);
        CHECK(rf2 != NULL);
        pump_for(140);
        CHECK(inject_ptr(rf2, 1, 0, 5, FALSE, 0));
        CHECK(SetWindowPos(rf2, NULL, 0, 0, sw, sh, SWP_NOZORDER | SWP_NOACTIVATE));
        pump_for(550);
        CHECK(inject_ptr(rf2, 0, 0, 5, FALSE, 0));
        CHECK(SetWindowPos(rf2, NULL, 0, 0, 310, 210, SWP_NOZORDER | SWP_NOACTIVATE));
        pump_for(100);
        say("STATE WANT FS 0");
        DestroyWindow(rf2);
    }
}

/* P2W-2: window minimized right after creation or map stays minimized across pre-minimize focus */
static void test_minimize_early(void)
{
    if (!wl_focus) { printf("FAIL: no focus test hook\n"); fails++; return; }
    /* Scenario A: minimized right after creation (before first configure), pre-minimize focus arrives before settle */
    HWND h1 = make_win(WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, 300, 200);
    CHECK(h1 != NULL);
    ShowWindow(h1, SW_MINIMIZE);
    CHECK(IsIconic(h1));
    CHECK(wl_focus(h1, TRUE));   /* delayed initial focus arriving before post-map set_minimized settles */
    pump_for(250);
    CHECK(IsIconic(h1));
    /* once settled, a subsequent user focus from the taskbar restores it */
    CHECK(wl_focus(h1, TRUE));
    pump_for(120);
    CHECK(!IsIconic(h1));
    DestroyWindow(h1);

    /* Scenario B: minimized right after map, in-flight pre-minimize focus arrives before set_minimized sync completes */
    HWND h2 = make_win(WS_OVERLAPPEDWINDOW | WS_VISIBLE, 80, 80, 300, 200);
    CHECK(h2 != NULL);
    pump_for(160);
    ShowWindow(h2, SW_MINIMIZE);
    CHECK(IsIconic(h2));
    CHECK(wl_focus(h2, TRUE));   /* pre-minimize focus arriving before compositor processed set_minimized */
    pump_for(200);
    CHECK(IsIconic(h2));
    /* after KWin processed set_minimized + sync, user focus restores it */
    CHECK(wl_focus(h2, TRUE));
    pump_for(120);
    CHECK(!IsIconic(h2));
    DestroyWindow(h2);
}

/* KWR-5: new window mapped while our process already has keyboard focus asks for no activation token */
static void test_map_focus(void)
{
    if (!wl_hints) { printf("FAIL: no hints test hook\n"); fails++; return; }
    HWND a = make_win(WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 20, 300, 200);
    CHECK(a != NULL);
    if (wl_hints(a, 7) != 1) {
        printf("SKIP mapfocus: no xdg_activation_v1\n");
        DestroyWindow(a);
        return;
    }
    for (int i = 0; i < 40 && wl_hints(a, 10) != 1; i++) pump_for(50);
    CHECK(wl_hints(a, 10) == 1);
    HWND b = make_win(WS_OVERLAPPEDWINDOW | WS_VISIBLE, 60, 60, 300, 200);
    HWND c = make_win(WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 300, 200);
    CHECK(b != NULL && c != NULL);
    for (int i = 0; i < 40 && wl_hints(c, 10) != 1; i++) pump_for(50);
    pump_for(100);
    CHECK(wl_hints(c, 10) == 1);
    CHECK(wl_hints(b, 8) == 0 && wl_hints(b, 9) == 0);
    CHECK(wl_hints(c, 8) == 0 && wl_hints(c, 9) == 0);
    /* explicit SetForegroundWindow between already-mapped windows still requests 1 token */
    CHECK(SetForegroundWindow(a));
    CHECK(wl_hints(a, 8) == 1);
    for (int i = 0; i < 40 && wl_hints(a, 10) != 1; i++) pump_for(50);
    CHECK(wl_hints(a, 9) == 1 && wl_hints(a, 10) == 1);
    DestroyWindow(c);
    DestroyWindow(b);
    DestroyWindow(a);
}

/* DGR-3: glass popup fullscreen in emulated aspect-ratio mode with GDI black (alpha 0) keeps opaque bars */
static void paint_black(HWND h)
{
    HDC dc = GetDC(h);
    RECT r;
    GetClientRect(h, &r);
    HBRUSH b = CreateSolidBrush(RGB(0, 0, 0));
    FillRect(dc, &r, b);
    DeleteObject(b);
    GdiFlush();
    ReleaseDC(h, dc);
}

static void test_glass_bars(void)
{
    DEVMODEW dm = {};
    dm.dmSize = sizeof dm;
    dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT;
    dm.dmPelsWidth = 800;
    dm.dmPelsHeight = 600;
    LONG chg = ChangeDisplaySettingsW(&dm, CDS_FULLSCREEN);
    CHECK(chg == DISP_CHANGE_SUCCESSFUL);
    if (chg != DISP_CHANGE_SUCCESSFUL) return;

    HWND h = make_win(WS_POPUP, 0, 0, 800, 600);
    CHECK(h != NULL);
    MARGINS m = { -1, -1, -1, -1 };
    CHECK(DwmExtendFrameIntoClientArea(h, &m) == S_OK);
    ShowWindow(h, SW_SHOW);
    paint_black(h);
    pump_for(180);
    /* Pure-GDI fullscreen glass (no content subsurface) must NOT be blanked to opaque black */
    say("BARS GDI ONLY");

    /* Hidden WS_CHILD GL attach under fullscreen bars must commit ww->surface after attach_background (no leaked bg) */
    HWND ch = CreateWindowExW(0, L"kwin1440", L"", WS_CHILD, 0, 0, 100, 100, h, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(ch != NULL);
    HDC cdc = GetDC(ch);
    PIXELFORMATDESCRIPTOR cpfd = { sizeof cpfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
    int cpf = ChoosePixelFormat(cdc, &cpfd);
    CHECK(cpf > 0 && SetPixelFormat(cdc, cpf, &cpfd));
    HGLRC crc = wglCreateContext(cdc);
    CHECK(crc != NULL && wglMakeCurrent(cdc, crc));
    pump_for(80);
    say("BARS HIDDEN CHILD");
    wglMakeCurrent(NULL, NULL);
    wglDeleteContext(crc);
    ReleaseDC(ch, cdc);
    DestroyWindow(ch);

    /* Attach an OpenGL content subsurface: toplevel aspect-fit bars beside it must switch to opaque black */
    HDC dc = GetDC(h);
    PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
    int pf = ChoosePixelFormat(dc, &pfd);
    CHECK(pf > 0 && SetPixelFormat(dc, pf, &pfd));
    HGLRC rc = wglCreateContext(dc);
    CHECK(rc != NULL && wglMakeCurrent(dc, rc));
    glClearColor(0.2f, 0.4f, 0.8f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    SwapBuffers(dc);
    pump_for(140);
    say("BARS PHASE 1");

    /* Subsequent GDI paint while content subsurface is live must keep opaque black bars */
    paint_black(h);
    pump_for(120);
    say("BARS PHASE 2");

    wglMakeCurrent(NULL, NULL);
    wglDeleteContext(rc);
    ReleaseDC(h, dc);
    DestroyWindow(h);
    ChangeDisplaySettingsW(NULL, 0);
}

int main(int argc, char **argv)
{
    WNDCLASSW wc = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"kwin1440" };
    const char *mode = argc > 1 ? argv[1] : "grab";
    HMODULE u = GetModuleHandleW(L"user32.dll");
    inject_ptr = (ptr_t)(void *)GetProcAddress(u, "TitaniaWlTestPointer");
    test_grab  = (grab_t)(void *)GetProcAddress(u, "TitaniaWlTestGrab");
    wl_focus   = (focus_t)(void *)GetProcAddress(u, "TitaniaWlTestFocus");
    wl_hints   = (hints_t)(void *)GetProcAddress(u, "TitaniaWlTestHints");
    RegisterClassW(&wc);

    if (!strcmp(mode, "grab")) test_grab_before_configure();
    else if (!strcmp(mode, "state")) test_state_coalesce();
    else if (!strcmp(mode, "minearly")) test_minimize_early();
    else if (!strcmp(mode, "mapfocus")) test_map_focus();
    else if (!strcmp(mode, "glassbars")) test_glass_bars();
    else { printf("FAIL: unknown mode %s\n", mode); fails++; }

    if (!fails) printf("KWIN SURFACE %s OK\n", mode);
    fflush(stdout);
    return fails != 0;
}
