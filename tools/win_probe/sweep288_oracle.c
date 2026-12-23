/*
 * probe-wheel-routing.c - which window gets WM_MOUSEWHEEL and WM_MOUSEHWHEEL (W2, wave 1440). Question for real Windows 11 26100.
 * Known (run 3, sweep112 q1440.gui_env.*): SPI_GETMOUSEWHEELROUTING answers 2. Not known: every row this program prints.
 *   x86_64-w64-mingw32-gcc -O2 -static -o probe-wheel-routing.exe probe-wheel-routing.c -luser32   (i686 for x86)
 * Needs an interactive desktop. One row per case: place, routing, messages. The wheel comes from SendInput.
 *   row: routing=<value read back> <V|H> <case> -> <window>:<message>(<delta>)[/thread] ...   nch = WM_NCHITTEST seen by that window
 * Windows: top (popup) with focus child F, list L, item I in L (leaves the wheel to DefWindowProc), group box G (HTTRANSPARENT) over
 * inner list N, disabled child D; second top-level windows: B (enabled), X (disabled), T (another thread), P (another process).
 * The last routing value is written back at the end (SPI_SETMOUSEWHEELROUTING without SPIF_UPDATEINIFILE).
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#pragma comment(lib, "user32.lib")

static char g_log[2000];
static CRITICAL_SECTION cs;
static HANDLE shared_map;
static struct { volatile LONG wheel, msg, wp, hwnd, stop; } *sh;

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    char name[8] = "?";
    if (m != WM_NCHITTEST && m != WM_MOUSEWHEEL && m != WM_MOUSEHWHEEL) return DefWindowProcA(w, m, wp, lp);   /* WM_GETTEXT comes here too */
    GetWindowTextA(w, name, sizeof name);
    if (m == WM_NCHITTEST || m == WM_MOUSEWHEEL || m == WM_MOUSEHWHEEL) {
        EnterCriticalSection(&cs);
        if (strlen(g_log) < sizeof g_log - 60) {
            if (m == WM_NCHITTEST) sprintf(g_log + strlen(g_log), " %s:nch", name);
            else sprintf(g_log + strlen(g_log), " %s:%04X(%d)at%d,%d", name, m, (short)HIWORD(wp), (short)LOWORD(lp), (short)HIWORD(lp));
        }
        LeaveCriticalSection(&cs);
        if (sh && *name == 'P' && m != WM_NCHITTEST) { sh->msg = (LONG)m; sh->wp = (LONG)wp; InterlockedIncrement(&sh->wheel); }
    }
    if (m == WM_NCHITTEST && *name == 'G') return HTTRANSPARENT;
    if ((m == WM_MOUSEWHEEL || m == WM_MOUSEHWHEEL) && *name != 'I') return 0;
    return DefWindowProcA(w, m, wp, lp);
}
static HWND make(const char *name, DWORD style, HWND parent, int x, int y, int cx, int cy)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = proc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "WheelProbe"; wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    RegisterClassA(&wc);
    return CreateWindowExA(parent ? 0 : WS_EX_TOPMOST, "WheelProbe", name, style | WS_VISIBLE, x, y, cx, cy, parent, NULL, wc.hInstance, NULL);
}
static void pump(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    MSG m;
    for (;;) {
        int left = (int)(end - GetTickCount());
        while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
        if (left <= 0) return;
        MsgWaitForMultipleObjects(0, NULL, FALSE, (DWORD)left, QS_ALLINPUT);
    }
}
static DWORD WINAPI thread_window(void *p)
{
    (void)p;
    make("T", WS_POPUP, NULL, 600, 100, 100, 100);
    for (;;) pump(1000);
    return 0;
}
static UINT routing(void) { UINT v = 0x5555; return SystemParametersInfoA(0x201C, 0, &v, 0) ? v : 0xFFFF; }

static HWND top, F;
static void turn(const char *what, int x, int y, BOOL horizontal)
{
    INPUT in;
    LONG before = sh->wheel;
    HWND at;
    POINT p = { x, y };
    SetCursorPos(x, y);
    pump(60);
    at = WindowFromPoint(p);
    g_log[0] = 0;
    memset(&in, 0, sizeof in);
    in.type = INPUT_MOUSE; in.mi.dwFlags = horizontal ? MOUSEEVENTF_HWHEEL : MOUSEEVENTF_WHEEL; in.mi.mouseData = (DWORD)-120;
    UINT n = SendInput(1, &in, sizeof in);
    pump(250);
    char name[8] = "none";
    if (at) GetWindowTextA(at, name, sizeof name);
    printf("routing=%u.%c.%s\tfrom_point=%s sent=%u focus_kept=%d%s", routing(), horizontal ? 'H' : 'V', what, name, n, GetFocus() == F, g_log);
    if (sh->wheel != before) printf(" P:%04lX(%d)", sh->msg, (short)HIWORD(sh->wp));
    printf("\n");
}
static void focus(void) { SetForegroundWindow(top); SetActiveWindow(top); SetFocus(F); pump(100); }

int main(int argc, char **argv)
{
    int h;
    UINT first, v;
    InitializeCriticalSection(&cs);
    setvbuf(stdout, NULL, _IONBF, 0);
    shared_map = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof *sh, "WheelProbeMap");
    sh = MapViewOfFile(shared_map, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    if (argc > 2 && !strcmp(argv[1], "child")) {   /* a window of its own, or a child in the window argv[2] */
        HWND parent = (HWND)(LONG_PTR)atol(argv[2]);
        if (parent) make("P", WS_CHILD, parent, 300, 200, 100, 100); else make("P", WS_POPUP, NULL, 750, 100, 100, 100);
        while (!sh->stop) pump(50);
        return 0;
    }
    first = routing();
    top = make("top", WS_POPUP, NULL, 100, 100, 400, 300);
    F = make("F", WS_CHILD, top, 0, 0, 100, 100);
    HWND L = make("L", WS_CHILD, top, 100, 0, 100, 100);
    make("I", WS_CHILD, L, 50, 50, 50, 50);
    make("G", WS_CHILD, top, 0, 100, 200, 100);
    make("N", WS_CHILD, top, 10, 110, 100, 80);
    make("D", WS_CHILD | WS_DISABLED, top, 200, 0, 100, 100);
    make("B", WS_OVERLAPPEDWINDOW, NULL, 600, 250, 200, 100);
    make("X", WS_POPUP | WS_DISABLED, NULL, 600, 400, 100, 100);
    CloseHandle(CreateThread(NULL, 0, thread_window, NULL, 0, NULL));
    for (int i = 0; i < 2; i++) {
        char cmd[MAX_PATH + 60], exe[MAX_PATH];
        STARTUPINFOA si = { sizeof si };
        PROCESS_INFORMATION pi;
        GetModuleFileNameA(NULL, exe, sizeof exe);
        sprintf(cmd, "\"%s\" child %ld", exe, i ? (long)(LONG_PTR)top : 0L);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) printf("no child process: %lu\n", GetLastError());
    }
    pump(1500);
    for (int r = 2; r >= 0; r--) {
        v = (UINT)r;
        SetLastError(0xdead);
        BOOL ok = SystemParametersInfoA(0x201D /* SPI_SETMOUSEWHEELROUTING */, 0, &v, 0);
        printf("set %d by pointer\t%d/%lu, now %u\n", r, ok, GetLastError(), routing());
        if (routing() != (UINT)r) {
            SetLastError(0xdead);
            ok = SystemParametersInfoA(0x201D, 0, (void *)(INT_PTR)r, 0);
            printf("set %d as the value\t%d/%lu, now %u\n", r, ok, GetLastError(), routing());
        }
        for (h = 0; h < 2; h++) {
            focus();
            turn("over the focus", 150, 150, h);
            turn("list beside the focus", 210, 110, h);
            turn("item -> DefWindowProc", 260, 160, h);
            turn("inner list under group box", 120, 220, h);
            turn("group box alone", 280, 280, h);
            turn("the top window", 450, 250, h);
            turn("disabled child", 350, 150, h);
            turn("other top-level window", 700, 320, h);
            turn("its caption", 700, 262, h);
            turn("disabled top-level window", 650, 450, h);
            turn("window of another thread", 650, 150, h);
            turn("window of another process", 800, 150, h);
            turn("child of another process", 450, 350, h);
            turn("nothing of ours", 5, 500, h);
            SetCapture(L);
            turn("captured by L, over top", 450, 250, h);
            turn("captured by L, over B", 700, 320, h);
            turn("captured by L, nothing", 5, 500, h);
            ReleaseCapture();
            ShowCursor(FALSE);
            turn("hidden pointer, list", 210, 110, h);
            ShowCursor(TRUE);
            EnableWindow(top, FALSE);
            turn("own top window disabled", 210, 110, h);
            EnableWindow(top, TRUE);
        }
    }
    v = first;
    SystemParametersInfoA(0x201D, 0, &v, 0);
    if (routing() != first) SystemParametersInfoA(0x201D, 0, (void *)(INT_PTR)first, 0);
    printf("at the end\t%u\n", routing());
    sh->stop = 1;
    Sleep(200);
    return 0;
}
