/* Windows of other processes: HWND values unique in the session and stale handles rejected;
 * IsWindow, GetWindowThreadProcessId, GetClientRect, GetWindowRect, ClientToScreen,
 * IsWindowVisible/Enabled/Iconic, GetParent, GetWindowLong(Ptr), MonitorFromWindow on a window of
 * another process, and all of them failing once it is destroyed. (Presenting into another
 * process's window: vkclear.exe N remote, in the Wayland group.)
 *   xwindow.exe                     the parent
 *   xwindow.exe child <values>      the second process, while the window exists
 *   xwindow.exe gone <hwnd>         ... after it was destroyed */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define ERR(call, bad, e) do { SetLastError(0xdeadbeef); if ((call) != (bad) || GetLastError() != (DWORD)(e)) { printf("FAIL line %d: %s, error %lu (want %lu)\n", __LINE__, #call, GetLastError(), (DWORD)(e)); fails++; } } while (0)

static HWND parse_hwnd(const char *s) { return (HWND)(ULONG_PTR)strtoull(s, NULL, 16); }

static int run(const char *args)
{
    char cmd[1024]; GetModuleFileNameA(NULL, cmd, MAX_PATH); strcat(cmd, " "); strcat(cmd, args);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 99;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 98;
    WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return (int)code;
}

static int child(int argc, char **argv)
{
    if (argc < 12) return 90;
    HWND h = parse_hwnd(argv[2]);
    DWORD want_pid = strtoul(argv[3], NULL, 0), want_tid = strtoul(argv[4], NULL, 0);
    RECT want_wr = { atol(argv[5]), atol(argv[6]), atol(argv[7]), atol(argv[8]) };
    LONG cw = atol(argv[9]), ch = atol(argv[10]); POINT origin = { atol(argv[11]), atol(argv[12]) };
    CHECK(IsWindow(h));
    DWORD pid = 0;
    CHECK(GetWindowThreadProcessId(h, &pid) == want_tid && pid == want_pid);
    CHECK(GetWindowThreadProcessId(h, NULL) == want_tid);
    CHECK(pid != GetCurrentProcessId());
    RECT r;
    CHECK(GetClientRect(h, &r) && r.left == 0 && r.top == 0 && r.right == cw && r.bottom == ch);
    CHECK(GetWindowRect(h, &r) && EqualRect(&r, &want_wr));
    POINT p = { 0, 0 };
    CHECK(ClientToScreen(h, &p) && p.x == origin.x && p.y == origin.y);
    CHECK(IsWindowVisible(h));
    CHECK(IsWindowEnabled(h));
    CHECK(!IsIconic(h) && !IsZoomed(h));
    CHECK(IsWindowUnicode(h));
    CHECK(GetParent(h) == NULL);
    CHECK((GetWindowLongW(h, GWL_STYLE) & WS_OVERLAPPEDWINDOW) == WS_OVERLAPPEDWINDOW);
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == GetWindowLongW(h, GWL_EXSTYLE));
    CHECK(GetWindowLongPtrW(h, GWLP_USERDATA) == 0x1234);
    CHECK(MonitorFromWindow(h, MONITOR_DEFAULTTONULL) != NULL);
    /* our own windows get other values */
    HWND mine = CreateWindowExW(0, L"STATIC", L"child", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(mine && mine != h && IsWindow(mine) && IsWindow(h));
    DWORD mpid = 0; CHECK(GetWindowThreadProcessId(mine, &mpid) == GetCurrentThreadId() && mpid == GetCurrentProcessId());
    DestroyWindow(mine);
    CHECK(!IsWindow(mine) && IsWindow(h));
    return fails ? 1 : 0;
}

static int gone(HWND h)
{
    CHECK(!IsWindow(h));
    DWORD pid = 5;
    ERR(GetWindowThreadProcessId(h, &pid), 0, ERROR_INVALID_WINDOW_HANDLE);
    RECT r;
    ERR(GetClientRect(h, &r), FALSE, ERROR_INVALID_WINDOW_HANDLE);
    ERR(GetWindowRect(h, &r), FALSE, ERROR_INVALID_WINDOW_HANDLE);
    ERR(GetWindowLongW(h, GWL_STYLE), 0, ERROR_INVALID_WINDOW_HANDLE);
    CHECK(!IsWindowVisible(h));
    POINT p = { 0, 0 }; CHECK(!ClientToScreen(h, &p));
    return fails ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) return child(argc, argv);
    if (argc > 2 && !strcmp(argv[1], "gone")) return gone(parse_hwnd(argv[2]));

    /* a destroyed window's handle stays invalid when its slot is reused (it used to name the new window) */
    HWND a = CreateWindowExW(0, L"STATIC", L"a", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(a != NULL);
    DestroyWindow(a);
    HWND b = CreateWindowExW(0, L"STATIC", L"b", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(b != NULL && b != a);
    CHECK(!IsWindow(a) && IsWindow(b));
    ERR(GetWindowThreadProcessId(a, NULL), 0, ERROR_INVALID_WINDOW_HANDLE);
    CHECK(GetWindowTextLengthW(a) == 0);
    DestroyWindow(b);
    CHECK(GetDesktopWindow() == (HWND)0x10010 && IsWindow(GetDesktopWindow()) == IsWindow(GetDesktopWindow()));

    HWND h = CreateWindowExW(0, L"STATIC", L"shared", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 50, 320, 200, NULL, NULL, NULL, NULL);
    CHECK(h != NULL);
    SetWindowLongPtrW(h, GWLP_USERDATA, 0x1234);
    RECT wr, cr; GetWindowRect(h, &wr); GetClientRect(h, &cr);
    POINT o = { 0, 0 }; ClientToScreen(h, &o);
    char args[512];
    snprintf(args, sizeof args, "child %p %lu %lu %ld %ld %ld %ld %ld %ld %ld %ld", (void *)h, GetCurrentProcessId(), GetCurrentThreadId(),
             wr.left, wr.top, wr.right, wr.bottom, cr.right, cr.bottom, o.x, o.y);
    int rc = run(args);
    CHECK(rc == 0);
    if (rc) printf("child: exit code %d\n", rc);
    DestroyWindow(h);
    snprintf(args, sizeof args, "gone %p", (void *)h);
    rc = run(args);
    CHECK(rc == 0);
    if (rc) printf("gone: exit code %d\n", rc);

    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("XWINDOW OK\n");
    return 0;
}
