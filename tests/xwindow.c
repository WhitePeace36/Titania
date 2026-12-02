/* Windows of other processes: HWND values unique in the session and stale handles rejected;
 * IsWindow, GetWindowThreadProcessId, GetClientRect, GetWindowRect, ClientToScreen,
 * IsWindowVisible/Enabled/Iconic, GetParent, GetWindowLong(Ptr), MonitorFromWindow on a window of
 * another process, and all of them failing once it is destroyed. Messages to another process's window
 * (sent with marshaled parameters, posted, timeouts, no deadlock when both send), FindWindow /
 * EnumWindows / GetClassName / GetWindowText across processes, and SetParent / SetWindowPos /
 * ShowWindow across processes (a window embedded in another process's window). (Presenting into another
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

/* ------------------------------------------------------------------ messages and hierarchy across processes
 * The parent owns "XwTestClass" (title "xw title") and pumps messages while `xwindow.exe msg <hwnd>`
 * finds, queries, sends to, posts to and embeds windows with it. */
#define WM_ADD (WM_APP + 1)        /* returns wParam + lParam */
#define WM_BACK (WM_APP + 2)       /* sends WM_ECHO to the window in wParam (the sender's) and returns its result + 1 */
#define WM_SLOW (WM_APP + 3)       /* sleeps wParam ms */
#define WM_POSTED (WM_APP + 4)     /* posted: adds wParam * lParam to posted_sum */
#define WM_GETSUM (WM_APP + 5)
#define WM_NOTIFIED (WM_APP + 6)   /* sent with SendNotifyMessage: adds wParam to notified_sum */
#define WM_ECHO (WM_APP + 7)
#define WM_CHECKKID (WM_APP + 9)   /* the window in wParam (another process's) was made our child: what we see of it (bits) */
#define WM_ADOPT (WM_APP + 10)     /* make the window in wParam our child, move and hide it: bits of what worked */
#define WM_GETNOTIFIED (WM_APP + 11)
#define WM_BYE (WM_APP + 12)       /* destroy ourselves */
static LONG posted_sum, notified_sum;
static DWORD copy_sum(const BYTE *p, DWORD n) { DWORD s = 7; for (DWORD i = 0; i < n; i++) s = s * 31 + p[i]; return s; }
static BOOL CALLBACK find_kid(HWND h, LPARAM lp) { if ((HWND)((LPARAM *)lp)[0] == h) ((LPARAM *)lp)[1] = 1; return TRUE; }
static LRESULT CALLBACK host_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_ADD: return wp + lp;
    case WM_BACK: return SendMessageW((HWND)wp, WM_ECHO, 0, 0) + 1;
    case WM_SLOW: Sleep((DWORD)wp); return 5;
    case WM_POSTED: posted_sum += (LONG)(wp * lp); return 0;
    case WM_GETSUM: return posted_sum;
    case WM_NOTIFIED: notified_sum += (LONG)wp; return 0;
    case WM_GETNOTIFIED: return notified_sum;
    case WM_COPYDATA: {
        const COPYDATASTRUCT *c = (const COPYDATASTRUCT *)lp;
        if (!c) return 0;
        return c->lpData ? (LRESULT)(copy_sum(c->lpData, c->cbData) ^ (DWORD)c->dwData ^ c->cbData) : (LRESULT)(0x5000 + c->dwData);
    }
    case WM_CHECKKID: {
        HWND kid = (HWND)wp; LRESULT bits = 0;
        if (IsChild(h, kid)) bits |= 1;
        if (GetAncestor(kid, GA_PARENT) == h) bits |= 2;
        if (GetAncestor(kid, GA_ROOT) == h) bits |= 4;
        LPARAM e[2] = { (LPARAM)kid, 0 }; EnumChildWindows(h, find_kid, (LPARAM)e); if (e[1]) bits |= 8;
        if (FindWindowExW(h, NULL, L"XwKid", NULL) == kid) bits |= 16;
        if (GetParent(kid) == h) bits |= 32;
        WCHAR c[32]; if (GetClassNameW(kid, c, 32) == 5 && !lstrcmpW(c, L"XwKid")) bits |= 64;
        return bits;
    }
    case WM_ADOPT: {
        HWND kid = (HWND)wp; LRESULT bits = 0;
        SetLastError(0xdeadbeef);
        if (SetWindowLongW(kid, GWL_STYLE, WS_CHILD | WS_VISIBLE) != 0 || GetLastError() == 0) bits |= 1;
        if (SetParent(kid, h) == GetDesktopWindow()) bits |= 2;
        if (SetWindowPos(kid, NULL, 5, 6, 70, 80, SWP_NOZORDER | SWP_NOACTIVATE)) bits |= 4;
        if (ShowWindow(kid, SW_HIDE)) bits |= 8;    /* it was visible */
        if (!IsWindowVisible(kid)) bits |= 16;
        if (MoveWindow(kid, 7, 8, 60, 50, TRUE)) bits |= 32;
        SetLastError(0xdeadbeef);
        if (!DestroyWindow(kid) && GetLastError() == ERROR_ACCESS_DENIED) bits |= 64;
        SetLastError(0xdeadbeef);
        if (!SetWindowLongPtrW(kid, GWLP_WNDPROC, (LONG_PTR)host_proc) && GetLastError() == ERROR_ACCESS_DENIED) bits |= 128;
        if (GetParent(kid) == h) bits |= 256;
        return bits;
    }
    case WM_BYE: DestroyWindow(h); return 1;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static int echo_seen;
static LRESULT CALLBACK kid_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ECHO) { echo_seen++; return 41; }
    if (m == WM_WINDOWPOSCHANGING) echo_seen += 100;
    return DefWindowProcW(h, m, wp, lp);
}
static int pump_until(HANDLE proc, DWORD ms)
{
    DWORD start = GetTickCount();
    for (;;) {
        DWORD el = GetTickCount() - start;
        if (el >= ms) return 0;
        DWORD r = MsgWaitForMultipleObjects(proc ? 1 : 0, &proc, FALSE, ms - el, QS_ALLINPUT);
        if (proc && r == WAIT_OBJECT_0) return 1;
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    }
}
static int msg_child(HWND h)
{
    /* finding and enumerating it */
    CHECK(FindWindowW(L"XwTestClass", L"xw title") == h);
    CHECK(FindWindowA("XwTestClass", "XW TITLE") == h);          /* case-insensitive, A */
    CHECK(FindWindowW(L"XwTestClass", NULL) == h);
    CHECK(FindWindowW(NULL, L"xw title") == h);
    CHECK(FindWindowExW(NULL, NULL, L"XwTestClass", NULL) == h);
    CHECK(FindWindowExW(GetDesktopWindow(), NULL, L"XwTestClass", NULL) == h);
    CHECK(FindWindowExW(NULL, h, L"XwTestClass", NULL) == NULL);  /* nothing after it */
    CHECK(FindWindowW(L"XwTestClass", L"other title") == NULL);
    CHECK(FindWindowExW(HWND_MESSAGE, NULL, L"XwTestClass", NULL) == NULL);   /* not message-only */
    CHECK(FindWindowExW(HWND_MESSAGE, NULL, L"XwMsgOnly", NULL) != NULL);     /* the parent's message-only one */
    CHECK(FindWindowW(L"XwMsgOnly", NULL) == NULL);                          /* FindWindow skips them */
    LPARAM e[2] = { (LPARAM)h, 0 }; CHECK(EnumWindows(find_kid, (LPARAM)e) && e[1]);
    DWORD pid; DWORD tid = GetWindowThreadProcessId(h, &pid);
    e[1] = 0; CHECK(EnumThreadWindows(tid, find_kid, (LPARAM)e) && e[1]);
    /* its strings, read without asking it */
    WCHAR w[64]; char a[64];
    CHECK(GetClassNameW(h, w, 64) == 11 && !lstrcmpW(w, L"XwTestClass"));
    CHECK(GetClassNameA(h, a, 64) == 11 && !strcmp(a, "XwTestClass"));
    CHECK(GetClassNameW(h, w, 3) == 2 && !lstrcmpW(w, L"Xw"));      /* cut, terminated */
    CHECK(GetWindowTextW(h, w, 64) == 8 && !lstrcmpW(w, L"xw title"));
    CHECK(GetWindowTextA(h, a, 64) == 8 && !strcmp(a, "xw title"));
    CHECK(GetWindowTextW(h, w, 3) == 2 && !lstrcmpW(w, L"xw"));
    CHECK(GetWindowTextLengthW(h) == 8 && GetWindowTextLengthA(h) == 8);
    /* sent messages */
    CHECK(SendMessageW(h, WM_ADD, 3, 4) == 7);
    CHECK(SendMessageA(h, WM_ADD, 30, 12) == 42);
    LRESULT big = SendMessageW(h, WM_ADD, (WPARAM)0x100000000ull, 5);
    CHECK(sizeof(void *) == 4 || big == (LRESULT)0x100000005ull);   /* the parameters and result are pointer-sized */
    CHECK(SendMessageW(h, WM_SETTEXT, 0, (LPARAM)L"new title") == TRUE);
    CHECK(GetWindowTextW(h, w, 64) == 9 && !lstrcmpW(w, L"new title"));
    CHECK(SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"\xe4" "nsi") == TRUE);   /* A text arrives converted */
    CHECK(GetWindowTextW(h, w, 64) == 4 && w[0] == 0xE4 && !lstrcmpW(w + 1, L"nsi"));
    CHECK(SetWindowTextW(h, L"xw title") && GetWindowTextLengthW(h) == 8);
    memset(w, 0x55, sizeof w);
    CHECK(SendMessageW(h, WM_GETTEXT, 64, (LPARAM)w) == 8 && !lstrcmpW(w, L"xw title"));
    memset(w, 0x55, sizeof w);
    CHECK(SendMessageW(h, WM_GETTEXT, 4, (LPARAM)w) == 3 && !lstrcmpW(w, L"xw ") && w[4] == 0x5555);   /* the buffer's size counts */
    memset(a, 0x55, sizeof a);
    CHECK(SendMessageA(h, WM_GETTEXT, 64, (LPARAM)a) == 8 && !strcmp(a, "xw title"));
    CHECK(SendMessageA(h, WM_GETTEXT, 0, (LPARAM)a) == 0);
    CHECK(SendMessageW(h, WM_GETTEXTLENGTH, 0, 0) == 8);
    /* WM_COPYDATA: small, empty and large (above one packet: the data goes through shared memory) */
    BYTE *blob = malloc(300000);
    for (int i = 0; i < 300000; i++) blob[i] = (BYTE)(i * 7 + 3);
    COPYDATASTRUCT cd = { 0x77, 100, blob };
    CHECK((DWORD)SendMessageW(h, WM_COPYDATA, (WPARAM)h, (LPARAM)&cd) == (copy_sum(blob, 100) ^ 0x77 ^ 100));
    cd.cbData = 300000;
    CHECK((DWORD)SendMessageW(h, WM_COPYDATA, (WPARAM)h, (LPARAM)&cd) == (copy_sum(blob, 300000) ^ 0x77 ^ 300000));
    cd.cbData = 0; cd.lpData = NULL; cd.dwData = 9;
    CHECK(SendMessageW(h, WM_COPYDATA, (WPARAM)h, (LPARAM)&cd) == 0x5009);
    free(blob);
    /* posted messages arrive in order, with their parameters */
    for (int i = 1; i <= 10; i++) CHECK(PostMessageW(h, WM_POSTED, i, 2));
    LRESULT sum = 0;
    for (int i = 0; i < 200 && (sum = SendMessageW(h, WM_GETSUM, 0, 0)) != 110; i++) Sleep(10);
    CHECK(sum == 110);
    /* the asynchronous functions refuse parameters that point at memory (ERROR_MESSAGE_SYNC_ONLY) */
    ERR(PostMessageW(h, WM_SETTEXT, 0, (LPARAM)L"x"), FALSE, 1159);
    ERR(SendNotifyMessageW(h, WM_SETTEXT, 0, (LPARAM)L"x"), FALSE, 1159);
    ERR(PostMessageW(h, WM_COPYDATA, 0, (LPARAM)&cd), FALSE, 1159);
    /* SendNotifyMessage does not wait */
    CHECK(SendNotifyMessageW(h, WM_NOTIFIED, 5, 0) && SendNotifyMessageW(h, WM_NOTIFIED, 6, 0));
    CHECK(SendMessageW(h, WM_GETNOTIFIED, 0, 0) == 11);   /* sent messages keep their order */
    /* two processes that send to each other do not deadlock: the waiting sender handles the receiver's
     * send to it (bug class: a waiting sender only slept) */
    WNDCLASSW kc = { 0, kid_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"XwKid" };
    RegisterClassW(&kc);
    HWND kid = CreateWindowExW(0, L"XwKid", L"kid", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(SendMessageW(h, WM_BACK, (WPARAM)kid, 0) == 42 && echo_seen == 1);
    /* SMTO_BLOCK: no sent messages handled while waiting; the receiver's send back to us then waits
     * for our next message retrieval. Not tested here (it would hang the receiver until then). */
    /* SendMessageTimeout: a timeout (the message still runs there), then a working send */
    DWORD_PTR r = 99; DWORD t0 = GetTickCount();
    ERR(SendMessageTimeoutW(h, WM_SLOW, 600, 0, SMTO_NORMAL, 100, &r), 0, ERROR_TIMEOUT);
    CHECK(GetTickCount() - t0 < 500 && r == 99);
    r = 0;
    CHECK(SendMessageTimeoutW(h, WM_ADD, 1, 2, SMTO_NORMAL, 5000, &r) && r == 3);
    CHECK(SendMessageTimeoutA(h, WM_ADD, 1, 3, SMTO_ABORTIFHUNG, 5000, &r) && r == 4);
    CHECK(SendMessageTimeoutW(h, WM_ADD, 1, 4, SMTO_BLOCK, 5000, NULL));
    /* SMTO_ABORTIFHUNG: a receiver with a sent message waiting for 5 s is hung: fails at once */
    CHECK(SendNotifyMessageW(h, WM_SLOW, 6500, 0) && SendNotifyMessageW(h, WM_NOTIFIED, 1, 0));
    Sleep(5300);
    t0 = GetTickCount();
    ERR(SendMessageTimeoutW(h, WM_ADD, 1, 1, SMTO_ABORTIFHUNG, 3000, &r), 0, ERROR_TIMEOUT);
    CHECK(GetTickCount() - t0 < 1000);
    CHECK(SendMessageTimeoutW(h, WM_ADD, 1, 5, SMTO_NORMAL, 5000, &r) && r == 6);   /* once it is back */
    /* stale and bogus handles */
    HWND bogus = (HWND)(ULONG_PTR)0x7FFE0004;
    ERR(SendMessageTimeoutW(bogus, WM_ADD, 1, 1, SMTO_NORMAL, 100, &r), 0, ERROR_INVALID_WINDOW_HANDLE);
    ERR(PostMessageW(bogus, WM_ADD, 0, 0), FALSE, ERROR_INVALID_WINDOW_HANDLE);
    ERR(SendNotifyMessageW(bogus, WM_ADD, 0, 0), FALSE, ERROR_INVALID_WINDOW_HANDLE);
    ERR(GetClassNameW(bogus, w, 64), 0, ERROR_INVALID_WINDOW_HANDLE);
    ERR(SetParent(bogus, h), NULL, ERROR_INVALID_WINDOW_HANDLE);
    ERR(SetWindowPos(bogus, NULL, 0, 0, 1, 1, 0), FALSE, ERROR_INVALID_WINDOW_HANDLE);
    /* our window as a child of the other process's (a browser window in its host): both see it */
    SetWindowLongW(kid, GWL_STYLE, WS_CHILD);
    CHECK(SetParent(kid, h) == GetDesktopWindow());
    CHECK(GetParent(kid) == h && GetAncestor(kid, GA_PARENT) == h && GetAncestor(kid, GA_ROOT) == h && IsChild(h, kid));
    CHECK(SendMessageW(h, WM_CHECKKID, (WPARAM)kid, 0) == 127);
    CHECK(SetParent(kid, NULL) == h && GetParent(kid) == GetDesktopWindow());   /* a WS_CHILD without a parent: the desktop */
    CHECK((SendMessageW(h, WM_CHECKKID, (WPARAM)kid, 0) & 9) == 0);             /* gone from its children */
    /* the other process makes our window its child, moves and hides it (WebView2's host does this to
     * the browser's window: it failed with ERROR_INVALID_WINDOW_HANDLE); it runs on our thread while
     * we wait for the answer */
    HWND kid2 = CreateWindowExW(0, L"XwKid", L"kid2", WS_POPUP | WS_VISIBLE, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    echo_seen = 0;
    CHECK(SendMessageW(h, WM_ADOPT, (WPARAM)kid2, 0) == 511);
    CHECK(GetParent(kid2) == h && (GetWindowLongW(kid2, GWL_STYLE) & WS_CHILD) && !IsWindowVisible(kid2));
    RECT kr; CHECK(GetClientRect(kid2, &kr) && kr.right == 60 && kr.bottom == 50);
    CHECK(echo_seen >= 200);   /* WM_WINDOWPOSCHANGING ran here, on the window's thread */
    /* the host goes: its children in other processes go with it */
    CHECK(SendMessageW(h, WM_BYE, 0, 0) == 1);
    CHECK(!IsWindow(h));
    for (int i = 0; i < 200 && IsWindow(kid2); i++) pump_until(NULL, 10);
    CHECK(!IsWindow(kid2));
    CHECK(IsWindow(kid));   /* not its child any more */
    DestroyWindow(kid);
    return fails ? 1 : 0;
}
/* cross-process SendMessage round trip, us per message (the parent pumps) */
static int msg_bench(HWND h)
{
    for (int i = 0; i < 200; i++) SendMessageW(h, WM_ADD, i, 1);
    LARGE_INTEGER f, a, b; QueryPerformanceFrequency(&f);
    int n = 20000; LRESULT s = 0;
    QueryPerformanceCounter(&a);
    for (int i = 0; i < n; i++) s += SendMessageW(h, WM_ADD, i, 1);
    QueryPerformanceCounter(&b);
    double us = (double)(b.QuadPart - a.QuadPart) * 1e6 / (double)f.QuadPart / n;
    printf("xproc SendMessage round trip: %.2f us\n", us);
    CHECK(s == (LRESULT)n * (n + 1) / 2);
    return fails ? 1 : 0;
}

/* the same rule inside one process: a thread that waits in SendMessage handles messages sent to it, so
 * two threads that send to each other do not deadlock (bug: the waiting sender only slept) */
static HWND main_win, thread_win;
static LRESULT CALLBACK ping_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_BACK) return SendMessageW((HWND)wp, WM_ECHO, 0, 0) + 1;
    if (m == WM_ECHO) return 41;
    if (m == WM_SLOW) { Sleep((DWORD)wp); return 5; }
    return DefWindowProcW(h, m, wp, lp);
}
static volatile LONG ping_result;
static DWORD WINAPI ping_thread(void *arg)
{
    (void)arg;
    thread_win = CreateWindowExW(0, L"XwPing", L"t", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    ping_result = (LONG)SendMessageW(main_win, WM_BACK, (WPARAM)thread_win, 0);
    DWORD_PTR r = 99;
    SetLastError(0);
    LONG to = !SendMessageTimeoutW(main_win, WM_SLOW, 600, 0, SMTO_NORMAL, 100, &r) && GetLastError() == ERROR_TIMEOUT && r == 99;
    ping_result |= to << 16;
    DestroyWindow(thread_win);
    return 0;
}
static void test_local_deadlock(void)
{
    WNDCLASSW pc = { 0, ping_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"XwPing" };
    RegisterClassW(&pc);
    main_win = CreateWindowExW(0, L"XwPing", L"m", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    HANDLE t = CreateThread(NULL, 0, ping_thread, NULL, 0, NULL);
    CHECK(pump_until(t, 10000));   /* hung forever before the fix */
    CHECK(ping_result == (42 | (1 << 16)));
    CloseHandle(t);
    DestroyWindow(main_win);
}

static int run_pumping(const char *args)
{
    char cmd[1024]; GetModuleFileNameA(NULL, cmd, MAX_PATH); strcat(cmd, " "); strcat(cmd, args);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 99;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 98;
    if (!pump_until(pi.hProcess, 120000)) { TerminateProcess(pi.hProcess, 97); WaitForSingleObject(pi.hProcess, 5000); }
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return (int)code;
}
static void test_messages(void)
{
    WNDCLASSW hc = { 0, host_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"XwTestClass" };
    RegisterClassW(&hc);
    HWND h = CreateWindowExW(0, L"XwTestClass", L"xw title", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    HWND mo = CreateWindowExW(0, L"STATIC", L"mo", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL);
    WNDCLASSW mc = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"XwMsgOnly" };
    RegisterClassW(&mc);
    HWND mo2 = CreateWindowExW(0, L"XwMsgOnly", L"mo2", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(h && mo && mo2);
    char args[128];
    snprintf(args, sizeof args, "msg %p", (void *)h);
    int rc = run_pumping(args);
    CHECK(rc == 0);
    if (rc) printf("msg child: exit code %d\n", rc);
    CHECK(!IsWindow(h));   /* WM_BYE */
    if (getenv("XWINDOW_BENCH")) {
        HWND b = CreateWindowExW(0, L"XwTestClass", L"bench", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
        snprintf(args, sizeof args, "bench %p", (void *)b);
        CHECK(run_pumping(args) == 0);
        /* the same-process path for comparison */
        LARGE_INTEGER f, x, y; QueryPerformanceFrequency(&f); LRESULT s = 0; int n = 10000000;
        QueryPerformanceCounter(&x);
        for (int i = 0; i < n; i++) s += SendMessageW(b, WM_ADD, i, 1);
        QueryPerformanceCounter(&y);
        printf("same-thread SendMessageW: %.2f ns (%d)\n", (double)(y.QuadPart - x.QuadPart) * 1e9 / (double)f.QuadPart / n, (int)(s & 1));
        DestroyWindow(b);
    }
    DestroyWindow(mo); DestroyWindow(mo2);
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
    if (argc > 2 && !strcmp(argv[1], "msg")) return msg_child(parse_hwnd(argv[2]));
    if (argc > 2 && !strcmp(argv[1], "bench")) return msg_bench(parse_hwnd(argv[2]));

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

    test_local_deadlock();
    test_messages();
    test_dmabuf();

    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("XWINDOW OK\n");
    return 0;
}
