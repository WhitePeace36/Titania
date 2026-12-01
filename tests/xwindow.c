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

/* linux-dmabuf v4 feedback and the choice of modifiers for swapchains on another process's window,
 * through the runtime's test hook (TITANIA_TEST_HOOKS=1): no compositor needed */
struct fmt { UINT format, flags; unsigned long long modifier; };
#define XR24 0x34325258u
#define AR24 0x34325241u
#define XB24 0x34324258u
static void test_dmabuf(void)
{
    int WINAPI (*hook)(int, const void *, UINT, const void *, UINT, const void *, UINT, void *, int) =
        (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaDmabufTest");
    CHECK(hook != NULL);
    if (!hook) return;
    /* the format table: 16-byte entries (format, padding, modifier); the padding is not ours to read */
    struct fmt table[4] = { { XR24, 0xdeadbeef, 0xA }, { XR24, 0xdeadbeef, 0xB }, { AR24, 0xdeadbeef, 0xA }, { XB24, 0xdeadbeef, 0 } };
    struct fmt out[8];
    /* two tranches, the scan-out one first: a pair in both keeps the first place and the flag */
    unsigned short scan[] = { 1 }, rest[] = { 0, 1, 2, 3 };
    memset(out, 0xEE, sizeof out);
    CHECK(hook(0, table, sizeof table, scan, sizeof scan, rest, sizeof rest, out, 8) == 4);
    CHECK(out[0].format == XR24 && out[0].modifier == 0xB && out[0].flags == 1);
    CHECK(out[1].format == XR24 && out[1].modifier == 0xA && out[1].flags == 0);
    CHECK(out[2].format == AR24 && out[2].modifier == 0xA && out[2].flags == 0);
    CHECK(out[3].format == XB24 && out[3].modifier == 0 && out[3].flags == 0);
    CHECK(out[4].format == 0xEEEEEEEE);
    /* indices beyond the table are no formats */
    unsigned short far1[] = { 7 }, far2[] = { 3, 4, 0xFFFF };
    CHECK(hook(0, table, sizeof table, far1, sizeof far1, far2, sizeof far2, out, 8) == 1 && out[0].format == XB24 && out[0].flags == 0);
    /* a table that ends in the middle of an entry: that entry does not exist */
    unsigned short three[] = { 0, 1, 2 };
    CHECK(hook(0, table, 40, NULL, 0, three, sizeof three, out, 8) == 2 && out[1].modifier == 0xB);
    /* no table at all (size 0, cannot be mapped) */
    CHECK(hook(0, table, 0, scan, sizeof scan, rest, sizeof rest, out, 8) == 0);
    /* an index array with an odd byte count: the half index is dropped */
    CHECK(hook(0, table, sizeof table, NULL, 0, three, 3, out, 8) == 1 && out[0].modifier == 0xA);
    /* empty tranches; fewer entries wanted than there are (the rest of out stays) */
    CHECK(hook(0, table, sizeof table, NULL, 0, NULL, 0, out, 8) == 0);
    memset(out, 0xEE, sizeof out);
    CHECK(hook(0, table, sizeof table, scan, sizeof scan, rest, sizeof rest, out, 2) == 2 && out[1].modifier == 0xA && out[2].format == 0xEEEEEEEE);
    CHECK(hook(0, table, sizeof table, scan, sizeof scan, rest, sizeof rest, out, 0) == 0);

    /* the presenter's modifiers: the device's that the compositor takes, in the compositor's order,
     * the scan-out ones first (their number << 16). The others stay in the list: they used to be
     * dropped, and a driver that refused the scan-out ones had nothing left to make the images with. */
#define SCAN(n) ((n) << 16)
    struct fmt list[] = { { XR24, 0, 0xC }, { XR24, 1, 0xB }, { XR24, 0, 0xA }, { AR24, 0, 0xD }, { XR24, 0, 0xA }, { XR24, 1, 0xF } };
    unsigned long long ours[] = { 0xA, 0xB, 0xE, 0xC }, got[8];
    memset(got, 0xEE, sizeof got);
    CHECK(hook(1, list, 6, ours, 4, NULL, XR24, got, 8) == (3 | SCAN(1)) && got[0] == 0xB && got[1] == 0xC && got[2] == 0xA && got[3] == 0xEEEEEEEEEEEEEEEEull);   /* 0xF is scan-out too, but not the device's */
    list[1].flags = 0; list[5].flags = 0;
    memset(got, 0xEE, sizeof got);
    CHECK(hook(1, list, 6, ours, 4, NULL, XR24, got, 8) == 3 && got[0] == 0xC && got[1] == 0xB && got[2] == 0xA && got[3] == 0xEEEEEEEEEEEEEEEEull);   /* no duplicate, not 0xE */
    list[2].flags = 1;   /* scan-out after others: still first */
    CHECK(hook(1, list, 6, ours, 4, NULL, XR24, got, 8) == (3 | SCAN(1)) && got[0] == 0xA && got[1] == 0xC && got[2] == 0xB);
    list[1].flags = 1;   /* two: in the compositor's order */
    CHECK(hook(1, list, 6, ours, 4, NULL, XR24, got, 8) == (3 | SCAN(2)) && got[0] == 0xB && got[1] == 0xA && got[2] == 0xC);
    CHECK(hook(1, list, 6, ours, 4, NULL, AR24, got, 8) == 0);     /* the compositor's 0xD is not the device's */
    CHECK(hook(1, list, 6, ours, 4, NULL, XB24, got, 8) == 0);     /* a format the compositor does not list */
    CHECK(hook(1, list, 6, ours, 0, NULL, XR24, got, 8) == 0);     /* a device without modifiers */
    memset(got, 0xEE, sizeof got);
    CHECK(hook(1, list, 0, ours, 4, NULL, XR24, got, 8) == 4 && got[0] == 0xA && got[3] == 0xC);   /* no dmabuf list at all: the device's choice */
    CHECK(hook(1, list, 6, ours, 4, NULL, XR24, got, 3) == -1);    /* no room for the device's modifiers */
    CHECK(hook(1, list, 513, ours, 4, NULL, XR24, got, 8) == -1);  /* more entries than a list holds */
    CHECK(hook(9, list, 6, ours, 4, NULL, XR24, got, 8) == -1);    /* no such hook */

    /* Is a swapchain with this modifier worse than a new one would be (VK_SUBOPTIMAL_KHR) now that
     * the compositor's list is this one? It used to be "the list changed"; a list that merely has
     * another order or more tranches made every swapchain suboptimal once, again and again.
     * The list: C, B (scan-out), A (scan-out), F (scan-out, not the device's). */
    unsigned long long sw[2];
#define SUBOPT(l, nl, no, f, m, refused) (sw[0] = (m), sw[1] = (refused), hook(3, l, nl, ours, no, sw, f, NULL, 0))
    CHECK(SUBOPT(list, 6, 4, XR24, 0xB, 0) == 0);     /* a scan-out modifier: the best there is */
    CHECK(SUBOPT(list, 6, 4, XR24, 0xA, 0) == 0);     /* whichever of them */
    CHECK(SUBOPT(list, 6, 4, XR24, 0xC, 0) == 1);     /* the compositor could scan out B or A */
    CHECK(SUBOPT(list, 6, 4, XR24, 0xC, 1) == 0);     /* ... which the driver refused for this swapchain: nothing to gain */
    CHECK(SUBOPT(list, 6, 4, XR24, 0xE, 0) == 1);     /* the compositor does not take the modifier (any more) */
    CHECK(SUBOPT(list, 6, 4, XR24, 0xE, 1) == 1);
    CHECK(SUBOPT(list, 6, 4, XR24, 0x99, 0) == 1);    /* nor one nobody knows */
    list[1].flags = 0; list[2].flags = 0;             /* no scan-out modifier of the device's left (F is not): leaving fullscreen */
    CHECK(SUBOPT(list, 6, 4, XR24, 0xC, 0) == 0);
    CHECK(SUBOPT(list, 6, 4, XR24, 0xA, 0) == 0);     /* the order says nothing */
    CHECK(SUBOPT(list, 6, 4, XR24, 0xE, 0) == 1);
    list[5].flags = 0;
    CHECK(SUBOPT(list, 6, 4, XR24, 0xB, 0) == 0);     /* no scan-out modifier at all */
    CHECK(SUBOPT(list, 6, 4, AR24, 0xD, 0) == 0);     /* nothing a new swapchain could be made with: this one is the best */
    CHECK(SUBOPT(list, 6, 4, XB24, 0xA, 0) == 0);
    CHECK(SUBOPT(list, 0, 4, XR24, 0x99, 0) == 0);    /* no list at all */
    CHECK(SUBOPT(list, 6, 0, XR24, 0xA, 0) == 0);     /* a device without modifiers */
    CHECK(hook(3, list, 6, ours, 4, NULL, XR24, NULL, 0) == -1);   /* no swapchain to ask about */
    CHECK(SUBOPT(list, 513, 4, XR24, 0xA, 0) == -1);  /* more entries than a list holds */
    /* no channel to ask about: no window, a window nobody presents into */
    unsigned long long info[9];
    CHECK(hook(4, NULL, 0, NULL, 0, NULL, 0, info, 9) == -1);
    CHECK(hook(4, NULL, 0x7FFF0004, NULL, 0, NULL, 0, info, 9) == -1);
    CHECK(hook(4, NULL, 0, NULL, 0, NULL, 0, info, 8) == -1 && hook(4, NULL, 0, NULL, 0, NULL, 0, NULL, 9) == -1);
    /* nor a window whose presenter could block anything, nor a channel whose socket could be made smaller */
    CHECK(hook(5, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == -1 && hook(5, NULL, 0x7FFF0004, NULL, 0, NULL, 0, NULL, 0) == -1);
    CHECK(hook(6, NULL, 0, NULL, 4096, NULL, 0, NULL, 0) == -1 && hook(6, NULL, 0x7FFF0004, NULL, 4096, NULL, 0, NULL, 0) == -1);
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

    test_dmabuf();

    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("XWINDOW OK\n");
    return 0;
}
