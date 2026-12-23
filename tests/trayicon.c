/* The notification area: Shell_NotifyIconW/A as StatusNotifierItems, balloons as desktop notifications
 * (src/trayicon.cpp). Runs against tests/fake_sni.py on a private bus; the runner also checks what the fake
 * printed (properties, signals).
 *   trayicon.exe          with the fake watcher
 *   trayicon.exe nobus    no session bus: no notification area, NIM_ADD fails as without Explorer
 *   trayicon.exe late [f] the watcher appears after the program (fake_sni.py waits for the file f): TaskbarCreated,
 *                         then NIM_ADD works */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <shellapi.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CB (WM_APP + 1)

static struct { WPARAM wp; LPARAM lp; } got[64];
static int ngot;
static UINT taskbar_created; static int taskbar_seen;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == CB) { if (ngot < 64) { got[ngot].wp = wp; got[ngot].lp = lp; } ngot++; return 0; }
    if (taskbar_created && m == taskbar_created) { taskbar_seen++; return 0; }
    return DefWindowProcW(h, m, wp, lp);
}
static void pump(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    while ((LONG)(end - GetTickCount()) > 0) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
}
static int wait_for(int n, DWORD ms) { DWORD end = GetTickCount() + ms; while (ngot < n && (LONG)(end - GetTickCount()) > 0) pump(10); return ngot >= n; }
static HICON red_icon(void)
{
    static DWORD xor_bits[16 * 16]; static BYTE and_bits[16 * 16 / 8];
    for (int i = 0; i < 16 * 16; i++) xor_bits[i] = 0xFFFF0000;   /* opaque red, BGRA */
    return CreateIcon(GetModuleHandleW(NULL), 16, 16, 1, 32, and_bits, (const BYTE *)xor_bits);
}
static NOTIFYICONDATAW nid(HWND h, UINT id, UINT flags)
{
    NOTIFYICONDATAW d; memset(&d, 0, sizeof d);
    d.cbSize = sizeof d; d.hWnd = h; d.uID = id; d.uFlags = flags; d.uCallbackMessage = CB;
    return d;
}
static HWND make_window(void)
{
    WNDCLASSW wc = { 0, proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"TrayTest" };
    RegisterClassW(&wc);
    return CreateWindowW(L"TrayTest", L"tray", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
}

/* the failures that need no notification area */
static void test_bad_calls(HWND h, BOOL tray)
{
    NOTIFYICONDATAW d = nid(h, 1, NIF_MESSAGE);
    CHECK(!Shell_NotifyIconW(NIM_ADD, NULL));
    /* no size is taken where there is a tray (Windows 11, trayicon:59) */
    d.cbSize = 0; CHECK(Shell_NotifyIconW(NIM_ADD, &d) == tray);
    d.cbSize = sizeof d; CHECK(Shell_NotifyIconW(NIM_DELETE, &d) == tray);
    d.cbSize = NOTIFYICONDATAW_V1_SIZE - 1; CHECK(!Shell_NotifyIconW(NIM_ADD, &d));
    d.cbSize = sizeof d;
    CHECK(!Shell_NotifyIconW(7, &d));                                         /* no such message */
    CHECK(!Shell_NotifyIconW(NIM_MODIFY, &d));                                /* never added */
    CHECK(!Shell_NotifyIconW(NIM_DELETE, &d));
    CHECK(!Shell_NotifyIconW(NIM_SETFOCUS, &d));
    d.uVersion = NOTIFYICON_VERSION_4; CHECK(!Shell_NotifyIconW(NIM_SETVERSION, &d));
    NOTIFYICONDATAW bad = nid((HWND)(ULONG_PTR)0x1234560, 1, NIF_MESSAGE);
    CHECK(!Shell_NotifyIconW(NIM_ADD, &bad));                                 /* a window that is not there */
}

static void test_tray(void)
{
    HWND h = make_window();
    test_bad_calls(h, TRUE);
    HICON icon = red_icon();
    CHECK(icon != NULL);
    NOTIFYICONDATAW d = nid(h, 7, NIF_MESSAGE | NIF_ICON | NIF_TIP);
    d.hIcon = icon; lstrcpyW(d.szTip, L"Tray tip");
    CHECK(Shell_NotifyIconW(NIM_ADD, &d));
    CHECK(!Shell_NotifyIconW(NIM_ADD, &d));                                   /* there already */
    CHECK(Shell_NotifyIconW(NIM_SETFOCUS, &d));
    d.uVersion = 5; CHECK(!Shell_NotifyIconW(NIM_SETVERSION, &d));           /* no such version */
    d.uVersion = NOTIFYICON_VERSION_4; CHECK(Shell_NotifyIconW(NIM_SETVERSION, &d));

    /* the host's clicks: version 4 packs the message and the ID into lParam, the point into wParam */
    ngot = 0;
    d.uFlags = NIF_TIP; lstrcpyW(d.szTip, L"go");
    CHECK(Shell_NotifyIconW(NIM_MODIFY, &d));
    CHECK(wait_for(8, 5000));
    static const UINT want4[] = { WM_LBUTTONDOWN, WM_LBUTTONUP, NIN_SELECT, WM_RBUTTONDOWN, WM_RBUTTONUP, WM_CONTEXTMENU, WM_MBUTTONDOWN, WM_MBUTTONUP };
    static const int wx[] = { 10, 10, 10, 30, 30, 30, 1, 1 }, wy[] = { 20, 20, 20, 40, 40, 40, 2, 2 };
    for (int i = 0; i < 8 && i < ngot; i++) {
        if (LOWORD(got[i].lp) != want4[i] || HIWORD(got[i].lp) != 7 || (short)LOWORD(got[i].wp) != wx[i] || (short)HIWORD(got[i].wp) != wy[i])
            printf("FAIL v4 message %d: wp %#Ix lp %#Ix (want %#x)\n", i, got[i].wp, got[i].lp, want4[i]), fails++;
    }
    CHECK(ngot == 8);

    /* an icon of the A function, version 0: wParam the ID, lParam the message; two clicks make a double click */
    NOTIFYICONDATAA a; memset(&a, 0, sizeof a);
    a.cbSize = NOTIFYICONDATAA_V2_SIZE; a.hWnd = h; a.uID = 8; a.uFlags = NIF_MESSAGE | NIF_TIP; a.uCallbackMessage = CB;
    strcpy(a.szTip, "first");
    CHECK(Shell_NotifyIconA(NIM_ADD, &a));
    ngot = 0;
    strcpy(a.szTip, "goA"); a.uFlags = NIF_TIP;
    CHECK(Shell_NotifyIconA(NIM_MODIFY, &a));
    CHECK(wait_for(4, 5000));
    static const UINT want0[] = { WM_LBUTTONDOWN, WM_LBUTTONUP, WM_LBUTTONDBLCLK, WM_LBUTTONUP };
    for (int i = 0; i < 4 && i < ngot; i++) CHECK(got[i].wp == 8 && got[i].lp == (LPARAM)want0[i]);
    pump(200);
    CHECK(ngot == 4);   /* no NIN_SELECT before NOTIFYICON_VERSION */
    CHECK(Shell_NotifyIconA(NIM_DELETE, &a));

    /* a tip cut in the middle of an emoji (a lone high surrogate) and a balloon with a lone low one go to the bus
     * as U+FFFD (bug: libdbus aborted the process on the invalid UTF-8 when the host read the properties) */
    ngot = 0;
    d.uFlags = NIF_TIP | NIF_INFO; lstrcpyW(d.szTip, L"cut\xD83D"); lstrcpyW(d.szInfoTitle, L"T\xFFFE"); lstrcpyW(d.szInfo, L"half\xDC00!"); d.dwInfoFlags = NIIF_NONE;
    CHECK(Shell_NotifyIconW(NIM_MODIFY, &d));
    CHECK(wait_for(1, 5000));
    CHECK(ngot >= 1 && LOWORD(got[0].lp) == NIN_BALLOONSHOW);

    /* balloons */
    ngot = 0;
    d.uFlags = NIF_INFO; lstrcpyW(d.szInfoTitle, L"Hello"); lstrcpyW(d.szInfo, L"click"); d.dwInfoFlags = NIIF_WARNING;
    CHECK(Shell_NotifyIconW(NIM_MODIFY, &d));
    CHECK(wait_for(2, 5000));
    CHECK(ngot == 2 && LOWORD(got[0].lp) == NIN_BALLOONSHOW && LOWORD(got[1].lp) == NIN_BALLOONUSERCLICK && HIWORD(got[1].lp) == 7);
    ngot = 0;
    lstrcpyW(d.szInfo, L"timeout"); d.dwInfoFlags = NIIF_USER;   /* the icon's own picture */
    CHECK(Shell_NotifyIconW(NIM_MODIFY, &d));
    CHECK(wait_for(2, 5000));
    CHECK(ngot == 2 && LOWORD(got[0].lp) == NIN_BALLOONSHOW && LOWORD(got[1].lp) == NIN_BALLOONTIMEOUT);
    ngot = 0;
    lstrcpyW(d.szInfo, L"stay"); d.dwInfoFlags = NIIF_INFO;
    CHECK(Shell_NotifyIconW(NIM_MODIFY, &d));
    CHECK(wait_for(1, 5000));
    d.szInfo[0] = 0;   /* an empty text takes it away */
    CHECK(Shell_NotifyIconW(NIM_MODIFY, &d));
    CHECK(wait_for(2, 5000));
    CHECK(ngot >= 2 && LOWORD(got[0].lp) == NIN_BALLOONSHOW && LOWORD(got[1].lp) == NIN_BALLOONHIDE);

    /* hidden and shown again; deleted */
    d.uFlags = NIF_STATE; d.dwState = NIS_HIDDEN; d.dwStateMask = NIS_HIDDEN;
    CHECK(Shell_NotifyIconW(NIM_MODIFY, &d));
    d.dwState = 0;
    CHECK(Shell_NotifyIconW(NIM_MODIFY, &d));
    CHECK(Shell_NotifyIconW(NIM_DELETE, &d));
    CHECK(!Shell_NotifyIconW(NIM_DELETE, &d));
    CHECK(!Shell_NotifyIconW(NIM_MODIFY, &d));

    /* NIF_GUID names the icon instead of the window and ID */
    static const GUID g = { 0x12345678, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
    NOTIFYICONDATAW gd = nid(h, 9, NIF_MESSAGE | NIF_GUID | NIF_TIP); gd.guidItem = g; lstrcpyW(gd.szTip, L"guid");
    CHECK(Shell_NotifyIconW(NIM_ADD, &gd));
    NOTIFYICONDATAW gd2 = nid(h, 99, NIF_GUID | NIF_TIP); gd2.guidItem = g; lstrcpyW(gd2.szTip, L"guid2");
    CHECK(Shell_NotifyIconW(NIM_MODIFY, &gd2));                               /* another ID, the same GUID */
    CHECK(!Shell_NotifyIconW(NIM_ADD, &gd2));
    CHECK(Shell_NotifyIconW(NIM_DELETE, &gd2));

    /* an icon whose window goes is removed */
    HWND tmp = make_window();
    NOTIFYICONDATAW t = nid(tmp, 3, NIF_TIP); lstrcpyW(t.szTip, L"temporary");
    CHECK(Shell_NotifyIconW(NIM_ADD, &t));
    DestroyWindow(tmp);
    pump(3000);
    CHECK(!Shell_NotifyIconW(NIM_MODIFY, &t));
    DestroyWindow(h);
}

static void test_nobus(void)
{
    HWND h = make_window();
    test_bad_calls(h, FALSE);
    NOTIFYICONDATAW d = nid(h, 1, NIF_MESSAGE | NIF_TIP); lstrcpyW(d.szTip, L"x");
    CHECK(!Shell_NotifyIconW(NIM_ADD, &d));                                   /* no notification area */
    CHECK(!Shell_NotifyIconW(NIM_MODIFY, &d));
    NOTIFYICONDATAA a; memset(&a, 0, sizeof a); a.cbSize = sizeof a; a.hWnd = h; a.uID = 2;
    CHECK(!Shell_NotifyIconA(NIM_ADD, &a));
    /* Shell_NotifyIconGetRect: ABI size, NULL/bad cbSize -> E_INVALIDARG, valid id -> E_FAIL with zeroed rect */
    _Static_assert(sizeof(NOTIFYICONIDENTIFIER) == (sizeof(void *) == 8 ? 40 : 28), "NOTIFYICONIDENTIFIER size");
    NOTIFYICONIDENTIFIER id; memset(&id, 0, sizeof id); id.cbSize = sizeof id; id.hWnd = h; id.uID = 1;
    RECT rc = { 1, 2, 3, 4 };
    CHECK(Shell_NotifyIconGetRect(NULL, &rc) == E_INVALIDARG);
    CHECK(Shell_NotifyIconGetRect(&id, NULL) == E_INVALIDARG);
    id.cbSize = 4;
    CHECK(Shell_NotifyIconGetRect(&id, &rc) == E_INVALIDARG);
    /* L2 regression: undersized struct at a page boundary must not read past cbSize */
    {
        SYSTEM_INFO si; GetSystemInfo(&si);
        BYTE *mem = VirtualAlloc(NULL, si.dwPageSize * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        DWORD old = 0;
        CHECK(mem && VirtualProtect(mem + si.dwPageSize, si.dwPageSize, PAGE_NOACCESS, &old));
        if (mem) {
            DWORD *tail = (DWORD *)(mem + si.dwPageSize - sizeof(DWORD));
            *tail = 4;
            CHECK(Shell_NotifyIconGetRect((const NOTIFYICONIDENTIFIER *)tail, &rc) == E_INVALIDARG);
            VirtualFree(mem, 0, MEM_RELEASE);
        }
    }
    id.cbSize = sizeof id;
    CHECK(Shell_NotifyIconGetRect(&id, &rc) == E_FAIL && rc.left == 0 && rc.right == 0 && rc.top == 0 && rc.bottom == 0);
    DestroyWindow(h);
}

static void test_late(const WCHAR *go)
{
    HWND h = make_window();
    taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");
    NOTIFYICONDATAW d = nid(h, 1, NIF_MESSAGE | NIF_TIP); lstrcpyW(d.szTip, L"late");
    CHECK(!Shell_NotifyIconW(NIM_ADD, &d));                                   /* no watcher yet */
    if (go) {
        HANDLE f = CreateFileW(go, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);  /* the watcher may come now */
        CHECK(f != INVALID_HANDLE_VALUE);
        CloseHandle(f);
    }
    DWORD end = GetTickCount() + 8000;
    while (!taskbar_seen && (LONG)(end - GetTickCount()) > 0) pump(20);
    CHECK(taskbar_seen == 1);
    CHECK(Shell_NotifyIconW(NIM_ADD, &d));                                    /* as programs do on TaskbarCreated */
    CHECK(Shell_NotifyIconW(NIM_DELETE, &d));
    DestroyWindow(h);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "nobus")) { test_nobus(); printf(fails ? "TRAYICON NOBUS FAILED (%d)\n" : "TRAYICON NOBUS OK\n", fails); return fails != 0; }
    if (argc > 1 && !strcmp(argv[1], "late")) {
        WCHAR go[MAX_PATH];
        if (argc > 2) MultiByteToWideChar(CP_ACP, 0, argv[2], -1, go, MAX_PATH);
        test_late(argc > 2 ? go : NULL);
        printf(fails ? "TRAYICON LATE FAILED (%d)\n" : "TRAYICON LATE OK\n", fails);
        return fails != 0;
    }
    test_tray();
    printf(fails ? "TRAYICON FAILED (%d)\n" : "TRAYICON OK\n", fails);
    return fails != 0;
}
