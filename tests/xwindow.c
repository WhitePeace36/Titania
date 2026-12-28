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
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include "test_hooks.h"
#include "linux_id.h"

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
#define WM_SUICIDE (WM_APP + 13)   /* destroy ourselves, go on working, return 77 */

/* the runtime's test hook for messages and session tables across processes (src/user32.cpp TitaniaXmTest) */
typedef INT_PTR (WINAPI *xmtest_t)(int, HWND, const void *, UINT, void *, UINT, UINT_PTR, UINT_PTR);
static xmtest_t xmtest(void) { return (xmtest_t)(void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaXmTest"); }
/* a request as it goes over the wire (include/xwindow.h tt_xm_hdr) */
typedef struct { UINT op, hwnd, msg, from; ULONGLONG wp, lp, result; UINT flags, timeout, status, len; ULONGLONG arg[2]; } xmhdr;
typedef char xmhdr_size[sizeof(xmhdr) == 72 ? 1 : -1];
enum { XM_SEND_ = 1, XM_NOTIFY_ = 2, XM_POST_ = 3, XM_CALL_ = 6, XC_SETLONG_ = 6 };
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
    case WM_SUICIDE: DestroyWindow(h); Sleep(150); return 77;   /* review 104 M5: the result still arrives */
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
/* ------------------------------------------------------------------ review 104: what the receiver checks itself
 * Packets written by hand (the hook), as a client that does not go through user32 can: everything a receiver
 * would have trusted from the sender's API layer */
static int send_raw(xmtest_t xt, HWND to, const xmhdr *q, const void *data, UINT n, xmhdr *rep, void *out, UINT outmax, UINT_PTR memfd)
{
    static BYTE in[72 + 256], buf[72 + 70000];
    memcpy(in, q, 72); if (n) memcpy(in + 72, data, n);
    memset(buf, 0, sizeof buf);
    int r = (int)xt(0, to, in, 72 + n, buf, sizeof buf, memfd, 5000);
    if (rep) memcpy(rep, buf, 72);
    if (out) memcpy(out, buf + 72, outmax);
    return r;
}
static HWND r1_target; static volatile LRESULT r1_result;
static DWORD WINAPI r1_thread(void *arg) { (void)arg; DWORD_PTR r = 0; if (SendMessageTimeoutW(r1_target, WM_ADD, 4, 4, SMTO_NORMAL, 10000, &r)) r1_result = (LRESULT)r; return 0; }
static LONG cb_calls; static LRESULT cb_result; static ULONG_PTR cb_data; static UINT cb_msg;
static VOID CALLBACK send_cb(HWND h, UINT m, ULONG_PTR d, LRESULT r) { (void)h; cb_calls++; cb_msg = m; cb_data = d; cb_result = r; }
static PROCESS_INFORMATION spawn(const char *args)
{
    char cmd[1024]; GetModuleFileNameA(NULL, cmd, MAX_PATH); strcat(cmd, " "); strcat(cmd, args);
    const char *x = getenv("XWINDOW_CHILD"); if (x) { strcpy(cmd, x); strcat(cmd, " "); strcat(cmd, args); }
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    return pi;
}
static HWND wait_window(const WCHAR *cls)
{
    HWND w = NULL;
    for (int i = 0; i < 500 && !(w = FindWindowW(cls, NULL)); i++) Sleep(20);
    return w;
}
static void review_child(HWND h)
{
    xmtest_t xt = xmtest();
    if (!xt) { printf("FAIL: no TitaniaXmTest (TITANIA_TEST_HOOKS=1)\n"); fails++; return; }
    xmhdr q, rp; WCHAR w[400]; char a[400]; DWORD_PTR r;
    HWND lb = FindWindowExW(h, NULL, L"ListBox", L"xw list"), od = FindWindowExW(h, NULL, L"ListBox", L"xw odlist");
    HWND sb = FindWindowExW(h, NULL, L"ScrollBar", L"xw sb"), dlg = FindWindowW(L"#32770", L"xw dlg");
    CHECK(lb && od && sb && dlg);

    /* H1: no window procedure, instance or dialog procedure of another process's window (an address of ours there) */
    memset(&q, 0, sizeof q); q.op = XM_CALL_; q.hwnd = (UINT)(ULONG_PTR)h; q.msg = XC_SETLONG_; q.lp = 0x41414140;
    q.wp = (ULONGLONG)(LONGLONG)GWLP_WNDPROC;
    CHECK(send_raw(xt, h, &q, NULL, 0, &rp, NULL, 0, 0) == 1 && rp.status == ERROR_ACCESS_DENIED);
    q.wp = (ULONGLONG)(LONGLONG)GWLP_HINSTANCE;
    CHECK(send_raw(xt, h, &q, NULL, 0, &rp, NULL, 0, 0) == 1 && rp.status == ERROR_ACCESS_DENIED);
    q.hwnd = (UINT)(ULONG_PTR)dlg; q.wp = 4;   /* DWLP_DLGPROC of a 32-bit or a 64-bit owner */
    int denied = send_raw(xt, dlg, &q, NULL, 0, &rp, NULL, 0, 0) == 1 && rp.status == ERROR_ACCESS_DENIED;
    q.wp = 8;
    denied += send_raw(xt, dlg, &q, NULL, 0, &rp, NULL, 0, 0) == 1 && rp.status == ERROR_ACCESS_DENIED;
    CHECK(denied >= 1);   /* (a 64-bit owner's 8 bytes at 4 reach into it too) */
    /* SetWindowLong's 4 bytes: a 64-bit owner's procedure is at 8-15, a 32-bit one's at 4-7 */
    q.lp = 0; q.arg[0] = 4; q.wp = 8;
    int owner64 = send_raw(xt, dlg, &q, NULL, 0, &rp, NULL, 0, 0) == 1 && rp.status == ERROR_ACCESS_DENIED;
    q.wp = 4;
    CHECK(send_raw(xt, dlg, &q, NULL, 0, &rp, NULL, 0, 0) == 1 && (rp.status == ERROR_ACCESS_DENIED) == !owner64);
    q.wp = 12;
    CHECK(send_raw(xt, dlg, &q, NULL, 0, &rp, NULL, 0, 0) == 1 && (rp.status == ERROR_ACCESS_DENIED) == owner64);
    q.lp = 0x41414140; q.arg[0] = 0;
    CHECK(SendMessageW(dlg, WM_GETTEXTLENGTH, 0, 0) == 6);   /* (its procedure would be 0x41414140 now) */
    /* a dialog of a class of its own (DLGWINDOWEXTRA, DefDlgProc) is a dialog too */
    HWND cdlg = FindWindowW(L"XwDlgClass", L"xw cdlg");
    CHECK(cdlg != NULL);
    q.hwnd = (UINT)(ULONG_PTR)cdlg; q.wp = 4;
    denied = send_raw(xt, cdlg, &q, NULL, 0, &rp, NULL, 0, 0) == 1 && rp.status == ERROR_ACCESS_DENIED;
    q.wp = 8;
    denied += send_raw(xt, cdlg, &q, NULL, 0, &rp, NULL, 0, 0) == 1 && rp.status == ERROR_ACCESS_DENIED;
    CHECK(denied >= 1);   /* (a 64-bit owner's 8 bytes at 4 reach into it too) */
    CHECK(SendMessageW(cdlg, WM_GETTEXTLENGTH, 0, 0) == 7);
    CHECK(SendMessageW(h, WM_ADD, 2, 3) == 5);
    SetLastError(0xdeadbeef);
    if (!getenv("XWINDOW_CHILD")) CHECK(!SetWindowLongPtrW(dlg, sizeof(LRESULT), 0x41414140) && GetLastError() == ERROR_ACCESS_DENIED);   /* (the API: when we are the same kind) */
    /* a DestroyWindow request for a window whose parent is not ours: refused */
    q.hwnd = (UINT)(ULONG_PTR)lb; q.msg = 4 /* XC_DESTROY */; q.wp = q.lp = 0;
    CHECK(send_raw(xt, lb, &q, NULL, 0, &rp, NULL, 0, 0) == 1 && rp.status == ERROR_ACCESS_DENIED && IsWindow(lb));
    /* a posted WM_TIMER with a "timer procedure" is dropped: DispatchMessage would have called the address */
    LRESULT base = SendMessageW(h, WM_GETSUM, 0, 0);
    memset(&q, 0, sizeof q); q.op = XM_POST_; q.hwnd = (UINT)(ULONG_PTR)h; q.msg = WM_TIMER; q.wp = 1; q.lp = 0x41414140;
    CHECK(send_raw(xt, h, &q, NULL, 0, &rp, NULL, 0, 0) == 1 && rp.status == 0);
    CHECK(PostMessageW(h, WM_POSTED, 100, 1));
    LRESULT sum = 0;
    for (int i = 0; i < 200 && (sum = SendMessageW(h, WM_GETSUM, 0, 0)) != base + 100; i++) Sleep(10);
    CHECK(sum == base + 100);   /* it got past the WM_TIMER alive */
    /* pointer messages posted or notified: refused by the receiver too */
    q.msg = WM_SETTEXT; q.wp = 0; q.lp = 0x10000;
    CHECK(send_raw(xt, h, &q, NULL, 0, &rp, NULL, 0, 0) == 1 && rp.status == 1159);
    q.op = XM_NOTIFY_;
    CHECK(send_raw(xt, h, &q, NULL, 0, &rp, NULL, 0, 0) == 1 && rp.status == 1159);
    q.op = XM_POST_; q.hwnd = (UINT)(ULONG_PTR)lb; q.msg = LB_ADDSTRING;
    CHECK(send_raw(xt, lb, &q, NULL, 0, &rp, NULL, 0, 0) == 1 && rp.status == 1159);
    /* a marshaled kind without its payload: refused, the address is never read (bug: WM_SETTEXT copied our memory
     * at any address into the title, an arbitrary read with XM_QUERY) */
    memset(&q, 0, sizeof q); q.op = XM_SEND_; q.hwnd = (UINT)(ULONG_PTR)h; q.from = 2;
    UINT bad[] = { WM_SETTEXT, WM_COPYDATA, WM_GETMINMAXINFO, WM_WINDOWPOSCHANGING, WM_STYLECHANGED, WM_NCCALCSIZE, WM_GETDLGCODE };
    for (int i = 0; i < (int)(sizeof bad / sizeof bad[0]); i++) {
        q.msg = bad[i]; q.lp = 0x10000;
        if (send_raw(xt, h, &q, NULL, 0, &rp, NULL, 0, 0) != 1 || rp.status != ERROR_INVALID_PARAMETER) { printf("FAIL: message %#x without payload: status %u\n", bad[i], rp.status); fails++; }
    }
    CHECK(GetWindowTextW(h, w, 64) == 8);
    /* WM_NCCALCSIZE: wParam and the payload say the same (bug: a RECT taken for NCCALCSIZE_PARAMS) */
    RECT rc16 = { 1, 2, 3, 4 }; BYTE nc[76] = { 0 };
    q.msg = WM_NCCALCSIZE; q.wp = 1; q.lp = 1;
    CHECK(send_raw(xt, h, &q, &rc16, 16, &rp, NULL, 0, 0) == 1 && rp.status == ERROR_INVALID_PARAMETER);
    q.wp = 0;
    CHECK(send_raw(xt, h, &q, nc, 76, &rp, NULL, 0, 0) == 1 && rp.status == ERROR_INVALID_PARAMETER);
    CHECK(send_raw(xt, h, &q, &rc16, 16, &rp, NULL, 0, 0) == 1 && rp.status == 0);   /* the well-formed one */
    q.wp = 1;
    CHECK(send_raw(xt, h, &q, nc, 76, &rp, NULL, 0, 0) == 1 && rp.status == 0);
    /* EM_SETTABSTOPS / LB_SETTABSTOPS: the count in full width against the payload (R4: wParam 0x40000001 with
     * 4 bytes passed in a 32-bit owner, 2^32 + 1 in a 64-bit one, and the procedure got that count) */
    int one_tab = 8;
    q.hwnd = (UINT)(ULONG_PTR)lb; q.msg = LB_SETTABSTOPS; q.lp = 1;
    q.wp = 0x40000001;
    CHECK(send_raw(xt, lb, &q, &one_tab, 4, &rp, NULL, 0, 0) == 1 && rp.status == ERROR_INVALID_PARAMETER);
    q.wp = 0x100000001ull;
    CHECK(send_raw(xt, lb, &q, &one_tab, 4, &rp, NULL, 0, 0) == 1 && rp.status == ERROR_INVALID_PARAMETER);
    q.wp = 1;
    CHECK(send_raw(xt, lb, &q, &one_tab, 4, &rp, NULL, 0, 0) == 1 && rp.status == 0);
    q.hwnd = (UINT)(ULONG_PTR)h;

    /* H2: LB_GETTEXT: the receiver takes the length itself (bug: a claimed buffer of 1 for a 300-character item
     * overflowed its heap) */
    memset(&q, 0, sizeof q); q.op = XM_SEND_; q.hwnd = (UINT)(ULONG_PTR)lb; q.msg = LB_GETTEXT; q.wp = 1; q.lp = 1; q.arg[0] = 1; q.from = 2;
    static WCHAR txt[400];
    CHECK(send_raw(xt, lb, &q, NULL, 0, &rp, txt, sizeof txt, 0) == 1 && rp.status == 0 && rp.result == 300 && rp.len == 600 && txt[0] == 'x' && txt[299] == 'x');
    memset(w, 0x55, sizeof w);
    CHECK(SendMessageW(lb, LB_GETTEXT, 1, (LPARAM)w) == 300 && lstrlenW(w) == 300);
    memset(a, 0x55, sizeof a);
    CHECK(SendMessageA(lb, LB_GETTEXT, 2, (LPARAM)a) == 5 && !strcmp(a, "three"));
    CHECK(SendMessageW(lb, LB_GETTEXT, 9, (LPARAM)w) == LB_ERR);
    /* a box without strings: its item data (bug: put through the text path, cut at a zero and converted) */
    ULONG_PTR data = 0;
    CHECK(SendMessageW(od, LB_GETTEXT, 0, (LPARAM)&data) == sizeof(ULONG_PTR) && data == 0x11003344);
    data = 0;
    CHECK(SendMessageA(od, LB_GETTEXT, 0, (LPARAM)&data) == sizeof(ULONG_PTR) && data == 0x11003344);

    /* M1: a memfd larger than any request may be is refused before anything is allocated (a sparse 1 GiB) */
    memset(&q, 0, sizeof q); q.op = XM_SEND_; q.hwnd = (UINT)(ULONG_PTR)h; q.msg = WM_COPYDATA; q.lp = 1; q.from = 2;
    CHECK(send_raw(xt, h, &q, NULL, 0, &rp, NULL, 0, 1u << 30) == 0);
    CHECK(send_raw(xt, h, &q, NULL, 0, &rp, NULL, 0, (64u << 20) + 4096) == 0);
    CHECK(send_raw(xt, h, &q, NULL, 0, &rp, NULL, 0, 4096) == 0);   /* (small ones go inline) */
    CHECK(SendMessageW(h, WM_ADD, 1, 1) == 2);

    /* M2: the pointer messages below WM_USER are marshaled or refused, never raw */
    RECT ir = { 0 };
    CHECK(SendMessageW(lb, LB_GETITEMRECT, 1, (LPARAM)&ir) != LB_ERR && ir.bottom > ir.top && ir.right > ir.left);
    int items[8] = { -1, -1, -1 };
    CHECK(SendMessageW(lb, LB_GETSELITEMS, 8, (LPARAM)items) == 2 && items[0] == 0 && items[1] == 2 && items[2] == -1);
    CHECK(SendMessageW(lb, LB_GETSELITEMS, 1, (LPARAM)items) == 1 && items[0] == 0 && items[1] == 2);   /* (no more than asked) */
    int tabs[2] = { 10, 20 };
    SendMessageW(lb, LB_SETTABSTOPS, 2, (LPARAM)tabs);
    int mn = -1, mx = -1;
    SendMessageW(sb, SBM_GETRANGE, (WPARAM)&mn, (LPARAM)&mx);
    CHECK(mn == 5 && mx == 50);
    SCROLLINFO si = { sizeof si, SIF_RANGE | SIF_POS };
    CHECK(SendMessageW(sb, SBM_GETSCROLLINFO, 0, (LPARAM)&si) && si.nMin == 5 && si.nMax == 50);
    si.fMask = SIF_POS; si.nPos = 17;
    SendMessageW(sb, SBM_SETSCROLLINFO, TRUE, (LPARAM)&si);
    CHECK(SendMessageW(sb, SBM_GETPOS, 0, 0) == 17);
    ERR(PostMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"x"), FALSE, 1159);
    ERR(SendNotifyMessageW(lb, LB_GETITEMRECT, 0, (LPARAM)&ir), FALSE, 1159);
    ERR(PostMessageW(sb, SBM_GETRANGE, (WPARAM)&mn, (LPARAM)&mx), FALSE, 1159);
    ERR(SendMessageCallbackW(lb, LB_GETTEXT, 0, (LPARAM)w, send_cb, 0), FALSE, 1159);
    /* WM_MDICREATE is marshaled (Win11 thunks MDICREATESTRUCT and its strings): an unreadable struct is refused */
    ERR(SendMessageTimeoutW(h, WM_MDICREATE, 0, 1, SMTO_NORMAL, 1000, &r), 0, ERROR_NOACCESS);
    CHECK(PostMessageW(h, WM_SETTINGCHANGE, 0, 0));   /* without a string: no pointer */

    /* M3: a client that sends requests and never reads the replies does not block the window's thread */
    WCHAR *longt = malloc(16001 * 2);
    for (int i = 0; i < 16000; i++) longt[i] = 'a' + i % 26;
    longt[16000] = 0;
    CHECK(SetWindowTextW(h, longt));
    memset(&q, 0, sizeof q); q.op = XM_SEND_; q.hwnd = (UINT)(ULONG_PTR)h; q.msg = WM_GETTEXT; q.wp = 16001; q.lp = 1; q.arg[0] = 16001; q.from = 2;
    /* replies of 32 KB: 400 of them are more than a socket holds (net.core.wmem_default, 8 MB here) */
    CHECK(xt(2, h, &q, 72, NULL, 0, 400, 0) >= 350);
    Sleep(300);
    r = 0;
    CHECK(SendMessageTimeoutW(h, WM_ADD, 1, 1, SMTO_NORMAL, 3000, &r) && r == 2);
    xt(1, NULL, NULL, 0, NULL, 0, 0, 0);
    CHECK(SetWindowTextW(h, L"xw title"));
    free(longt);

    /* M7: at most 64 connections per peer process. R1: a send that finds the limit reached waits for a
     * connection (bug: ERROR_INVALID_WINDOW_HANDLE for a live window), and the limit does not make the process
     * look unreachable (bug: FindWindow skipped it for 3 s afterwards) */
    int served = (int)xt(1, h, NULL, 0, NULL, 0, 80, 0);
    CHECK(served >= 56 && served <= 64);
    r1_target = h; r1_result = 0;
    HANDLE r1 = CreateThread(NULL, 0, r1_thread, NULL, 0, NULL);
    Sleep(300);
    CHECK(WaitForSingleObject(r1, 0) == WAIT_TIMEOUT);   /* waiting for a connection */
    FindWindowW(L"XwNoSuchClass", NULL);                  /* an enumeration that meets the limit */
    xt(1, NULL, NULL, 0, NULL, 0, 0, 0);
    CHECK(WaitForSingleObject(r1, 5000) == WAIT_OBJECT_0 && r1_result == 8);
    CloseHandle(r1);
    CHECK(FindWindowW(L"XwTestClass", L"xw title") == h);
    CHECK(SendMessageW(h, WM_ADD, 4, 4) == 8);

    /* M5: a handler that destroys its own window and goes on: its result still arrives */
    HWND victim = FindWindowW(L"XwVictim", L"xw victim");
    CHECK(victim && SendMessageW(victim, WM_SUICIDE, 0, 0) == 77 && !IsWindow(victim));

    /* M6: SendMessageCallback returns at once; the callback runs when we retrieve messages */
    cb_calls = 0;
    DWORD t0 = GetTickCount();
    CHECK(SendMessageCallbackW(h, WM_SLOW, 300, 0, send_cb, 0x55));
    CHECK(GetTickCount() - t0 < 150 && cb_calls == 0);
    for (int i = 0; i < 300 && !cb_calls; i++) pump_until(NULL, 10);
    CHECK(cb_calls == 1 && cb_result == 5 && cb_data == 0x55 && cb_msg == WM_SLOW);

    /* L4: HWND_MESSAGE is -3 in every process (a 32-bit caller's arrived as 0xFFFFFFFD in a 64-bit owner) */
    HWND park = FindWindowW(L"XwVictim", L"xw park");
    CHECK(park && SetParent(park, HWND_MESSAGE) != NULL);   /* (NULL in a 64-bit owner: 0xFFFFFFFD is no window) */
    CHECK(SetParent(park, NULL) != NULL);

    /* M4: a stopped process with windows does not stall FindWindow: skipped after a short wait, then at once */
    PROCESS_INFORMATION sp = spawn("sleeper XwSleeper");
    HWND sw = wait_window(L"XwSleeper");
    DWORD spid = 0; GetWindowThreadProcessId(sw, &spid);
    CHECK(sw && spid == sp.dwProcessId);
    CHECK(xt(12, NULL, NULL, 0, NULL, 0, linux_id(spid), 19 /* SIGSTOP */));
    t0 = GetTickCount();
    CHECK(FindWindowW(L"XwNoSuchClass", NULL) == NULL);
    DWORD t1 = GetTickCount() - t0;
    t0 = GetTickCount();
    CHECK(FindWindowW(L"XwNoSuchClass", NULL) == NULL);
    DWORD t2 = GetTickCount() - t0;
    if (t1 > 2000 || t2 > 500) { printf("FAIL: FindWindow with a stopped process: %lu ms, then %lu ms\n", t1, t2); fails++; }
    xt(12, NULL, NULL, 0, NULL, 0, linux_id(spid), 18 /* SIGCONT */);
    TerminateProcess(sp.hProcess, 0); WaitForSingleObject(sp.hProcess, 5000); CloseHandle(sp.hProcess); CloseHandle(sp.hThread);

    /* L6: our child window of another process's window goes when that process is killed */
    PROCESS_INFORMATION op = spawn("sleeper XwOrphanHost");
    HWND oh = wait_window(L"XwOrphanHost");
    HWND kid3 = CreateWindowExW(0, L"XwKid", L"kid3", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    SetWindowLongW(kid3, GWL_STYLE, WS_CHILD);
    CHECK(oh && SetParent(kid3, oh) != NULL && GetParent(kid3) == oh);
    TerminateProcess(op.hProcess, 1); WaitForSingleObject(op.hProcess, 5000); CloseHandle(op.hProcess); CloseHandle(op.hThread);
    for (int i = 0; i < 300 && IsWindow(kid3); i++) pump_until(NULL, 10);
    CHECK(!IsWindow(kid3));

    /* H3: the broker listens in our private runtime directory, under our identity; not at an abstract address
     * any sandbox (or another namespace's pid 2) could reach */
    char path[256] = "";
    CHECK(xt(10, NULL, NULL, 0, path, sizeof path, 0, 0) == 1 && strstr(path, "/hb-"));
    char zp[300]; snprintf(zp, sizeof zp, "Z:%s", path);
    for (char *c = zp; *c; c++) if (*c == '/') *c = '\\';
    CHECK(GetFileAttributesA(zp) != INVALID_FILE_ATTRIBUTES);
    CHECK(!xt(11, NULL, NULL, 0, NULL, 0, linux_id(GetCurrentProcessId()), 0));
}

/* `xwindow.exe sleeper <class>`: a window of that class, messages pumped for a minute */
static int sleeper(const char *cls)
{
    WCHAR wc[64]; MultiByteToWideChar(CP_ACP, 0, cls, -1, wc, 64);
    WNDCLASSW c = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, wc };
    RegisterClassW(&c);
    CreateWindowExW(0, wc, wc, WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    pump_until(NULL, 60000);
    return 0;
}

/* review 104, in this process: timers, the session tables (H3) and the sender's wait (L1) */
static int fake_timer_calls;
static VOID CALLBACK fake_timer(HWND h, UINT m, UINT_PTR id, DWORD t) { (void)h; (void)m; (void)id; (void)t; fake_timer_calls++; }
static HWND l1_target;
static volatile LONG l1_ok;
static DWORD WINAPI l1_thread(void *arg)
{
    (void)arg;
    DWORD_PTR r = 0;
    FILETIME c, e, k, u;
    BOOL ok = SendMessageTimeoutW(l1_target, WM_SLOW, 700, 0, SMTO_NORMAL, 3000, &r) && r == 5;
    GetThreadTimes(GetCurrentThread(), &c, &e, &k, &u);
    ULONGLONG cpu = (((ULONGLONG)k.dwHighDateTime << 32 | k.dwLowDateTime) + ((ULONGLONG)u.dwHighDateTime << 32 | u.dwLowDateTime)) / 10000;
    if (cpu > 300) printf("FAIL: SendMessageTimeout(3000 ms) waited on the CPU: %llu ms\n", cpu);
    l1_ok = ok && cpu <= 300;
    return 0;
}
static void test_review_local(void)
{
    xmtest_t xt = xmtest();
    if (!xt) { printf("FAIL: no TitaniaXmTest (TITANIA_TEST_HOOKS=1)\n"); fails++; return; }
    /* a posted WM_TIMER calls only a procedure a timer of this thread has (Windows; any address before) */
    HWND tw = CreateWindowExW(0, L"XwPing", L"tw", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    fake_timer_calls = 0;
    CHECK(PostMessageW(tw, WM_TIMER, 7, (LPARAM)fake_timer));
    pump_until(NULL, 50);
    CHECK(fake_timer_calls == 0);
    CHECK(SetTimer(tw, 8, 10, fake_timer));
    for (int i = 0; i < 50 && !fake_timer_calls; i++) pump_until(NULL, 10);
    CHECK(fake_timer_calls > 0);
    KillTimer(tw, 8);
    /* L1: a timeout of 2148 ms and more: the sender sleeps (i386: the wait overflowed a 32-bit long and spun) */
    l1_target = tw;
    HANDLE t = CreateThread(NULL, 0, l1_thread, NULL, 0, NULL);
    CHECK(pump_until(t, 10000) && l1_ok);
    CloseHandle(t);
    DestroyWindow(tw);

    /* H3: a slot's owner is a process, not a pid: a live pid with another start time is not the owner */
    PROCESS_INFORMATION sp = spawn("sleeper XwTableSleeper");
    HWND sw = wait_window(L"XwTableSleeper");
    CHECK(sw != NULL);
    ULONGLONG old[2], now[2], set[2];
    const int k = 16000;
    CHECK(xt(3, NULL, NULL, 0, old, 0, k, 0) == 1);
    if ((UINT)old[0] == 0) {   /* (a free slot) */
        UINT tag = (UINT)xt(15, NULL, NULL, 0, NULL, 0, linux_id(sp.dwProcessId), 0);
        HWND fake = (HWND)(ULONG_PTR)((0x123u << 16) | (UINT)k);
        set[0] = linux_id(sp.dwProcessId) | (0x123ull << 32); set[1] = 77 | ((ULONGLONG)tag << 32);
        xt(3, NULL, set, 0, now, 0, k, 0);
        CHECK(IsWindow(fake));   /* the real owner */
        set[1] = 77 | ((ULONGLONG)(tag ^ 0x10) << 32);
        xt(3, NULL, set, 0, now, 0, k, 0);
        CHECK(!IsWindow(fake));   /* a namesake: another process with that pid (bug: IsWindow TRUE) */
        /* an older build's slot (no tag) owned by a kernel thread ("pid 3" of a sandbox) is nobody's */
        if (!xt(8, NULL, NULL, 0, NULL, 0, 2, 0)) {
            set[0] = 2 | (0x123ull << 32); set[1] = 0;
            xt(3, NULL, set, 0, now, 0, k, 0);
            CHECK(!IsWindow(fake));
        }
        /* a table inherited from a dead namespace with the same inode (another instance in its header) is checked:
         * slots of processes that are not alive are freed, ours stay */
        HWND mine = CreateWindowExW(0, L"STATIC", L"mine", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        ULONGLONG hdr[2], fh[2] = { 12345, 0 }, ms[2];
        set[0] = linux_id(sp.dwProcessId) | (0x123ull << 32); set[1] = 77 | ((ULONGLONG)(tag ^ 0x10) << 32);
        xt(3, NULL, set, 0, now, 0, k, 0);
        CHECK(xt(3, NULL, NULL, 0, hdr, 0, 0, 0) == 1);
        xt(3, NULL, fh, 0, now, 0, 0, 0);
        xt(4, NULL, NULL, 0, NULL, 0, 0, 0);
        CHECK(xt(3, NULL, NULL, 0, now, 0, 0, 0) == 1 && now[0] == hdr[0] && now[0] != 12345);
        CHECK(xt(3, NULL, NULL, 0, now, 0, k, 0) == 1 && (UINT)now[0] == 0 && (now[0] >> 32) == 0x123);   /* freed, generation kept */
        int mi = (int)((ULONG_PTR)mine & 0xFFFF);
        CHECK(IsWindow(mine) && xt(3, NULL, NULL, 0, ms, 0, mi, 0) == 1 && (UINT)ms[0] == linux_id(GetCurrentProcessId()));
        CHECK(IsWindow(sw));   /* a live process's slots stay */
        DestroyWindow(mine);
        set[0] = old[0]; set[1] = old[1];
        xt(3, NULL, set, 0, now, 0, k, 0);
    }
    TerminateProcess(sp.hProcess, 0); WaitForSingleObject(sp.hProcess, 5000); CloseHandle(sp.hProcess); CloseHandle(sp.hThread);
    /* a window whose slot was taken and handed back to us: the slot names it again (its generation and thread) */
    typedef BOOL (WINAPI *steal_t)(HWND);
    steal_t steal = (steal_t)(void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaTestXwinSteal");
    HWND a = CreateWindowExW(0, L"STATIC", L"a", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    if (steal && a && steal(a)) {
        HWND b = CreateWindowExW(0, L"STATIC", L"b", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        ULONGLONG sa[2];
        int ai = (int)((ULONG_PTR)a & 0xFFFF);
        CHECK(b && b != a && xt(3, NULL, NULL, 0, sa, 0, ai, 0) == 1 && (UINT)sa[0] == linux_id(GetCurrentProcessId())
              && (UINT)(sa[0] >> 32 & 0xFFFF) == ((ULONG_PTR)a >> 16) && (UINT)sa[1] == linux_id(GetCurrentThreadId()));
        DestroyWindow(b);
    } else CHECK(!test_hooks_on());
    DestroyWindow(a);
    /* the atom table's lock word: a dead owner's (an ended process's pid, a namesake of ours) is taken over at once.
     * Only in a pid namespace of our own: the word is shared with every process of the namespace */
    if (!xt(14, NULL, NULL, 0, NULL, 0, 0, 0)) {
        UINT st[2], v = linux_id(GetCurrentProcessId());
        CHECK(xt(5, NULL, &v, 0, st, 0, 0, 0) == 1 && st[0] == v);   /* our pid, no thread of ours holding it */
        DWORD t0 = GetTickCount();
        ATOM at = GlobalAddAtomW(L"XwReviewAtom");
        CHECK(at && GetTickCount() - t0 < 1000);
        PROCESS_INFORMATION dp = spawn("gone 0x7FFE0004");   /* a pid that is gone */
        WaitForSingleObject(dp.hProcess, 30000); CloseHandle(dp.hProcess); CloseHandle(dp.hThread);
        v = linux_id(dp.dwProcessId);
        xt(5, NULL, &v, 0, st, 0, 0, 0);
        t0 = GetTickCount();
        CHECK(GlobalFindAtomW(L"XwReviewAtom") == at && GetTickCount() - t0 < 1000);
        /* an older build's word (no mark) naming a live process of ours that does not hold it: taken over after
         * 2 s (R2: every atom call hung while that pid lived) */
        PROCESS_INFORMATION lp = spawn("sleeper XwAtomSleeper");
        wait_window(L"XwAtomSleeper");
        v = linux_id(lp.dwProcessId);
        xt(5, NULL, &v, 0, st, 0, 0, 0);
        t0 = GetTickCount();
        CHECK(GlobalFindAtomW(L"XwReviewAtom") == at && GetTickCount() - t0 < 4000);
        TerminateProcess(lp.hProcess, 0); WaitForSingleObject(lp.hProcess, 5000); CloseHandle(lp.hProcess); CloseHandle(lp.hThread);
        /* a table of a dead namespace with the same inode: its lock word is cleared when opened (its atoms stay) */
        xt(6, NULL, NULL, 0, NULL, 0, 0xabcd, 0);
        v = linux_id(GetCurrentProcessId()); xt(5, NULL, &v, 0, st, 0, 0, 0);
        xt(6, NULL, NULL, 0, NULL, 0, 0, 0);
        CHECK(xt(5, NULL, NULL, 0, st, 0, 0, 0) == 1 && st[0] == 0 && st[1] != 0xabcd && GlobalFindAtomW(L"XwReviewAtom") == at);
        GlobalDeleteAtom(at);
    } else printf("note: atom lock tests need a pid namespace of their own (bwrap --unshare-pid)\n");
    /* the tables of pid namespaces that are gone are removed (from the first namespace) */
    if (xt(14, NULL, NULL, 0, NULL, 0, 0, 0)) {
        char zp[128];
        snprintf(zp, sizeof zp, "Z:\\dev\\shm\\titania-%u-pidns4000000123-hwnd", (unsigned)xt(13, NULL, NULL, 0, NULL, 0, 0, 0));
        /* R3: not while a process uses it (it holds the table's flock); created via tt_session_shm_open (0600) */
        char shm[96]; snprintf(shm, sizeof shm, "/titania-%u-pidns4000000123-hwnd", (unsigned)xt(13, NULL, NULL, 0, NULL, 0, 0, 0));
        CHECK(xt(16, NULL, shm, 0, NULL, 0, 1, 0) == 1);
        CHECK(run("gone 0x7FFE0004") == 0);   /* a new process opens the table and sweeps */
        CHECK(GetFileAttributesA(zp) != INVALID_FILE_ATTRIBUTES);
        xt(16, NULL, NULL, 0, NULL, 0, 0, 0);
        CHECK(run("gone 0x7FFE0004") == 0);
        CHECK(GetFileAttributesA(zp) == INVALID_FILE_ATTRIBUTES);
        /* and those of prefixes no process runs in (topic 581: a table per prefix) */
        snprintf(zp, sizeof zp, "Z:\\dev\\shm\\titania-%u-p0123456789abcdef-hwnd", (unsigned)xt(13, NULL, NULL, 0, NULL, 0, 0, 0));
        snprintf(shm, sizeof shm, "/titania-%u-p0123456789abcdef-hwnd", (unsigned)xt(13, NULL, NULL, 0, NULL, 0, 0, 0));
        CHECK(xt(16, NULL, shm, 0, NULL, 0, 1, 0) == 1);   /* in use */
        CHECK(run("gone 0x7FFE0004") == 0 && GetFileAttributesA(zp) != INVALID_FILE_ATTRIBUTES);
        xt(16, NULL, NULL, 0, NULL, 0, 0, 0);
        CHECK(run("gone 0x7FFE0004") == 0 && GetFileAttributesA(zp) == INVALID_FILE_ATTRIBUTES);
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
    HWND mo = FindWindowExW(HWND_MESSAGE, NULL, L"XwMsgOnly", NULL);
    CHECK(mo != NULL);                                                       /* the parent's message-only one */
    CHECK(FindWindowW(L"XwMsgOnly", NULL) == mo);                            /* after the top-level ones (Win11 26100) */
    CHECK(FindWindowExW(GetDesktopWindow(), NULL, L"XwMsgOnly", NULL) == NULL);   /* desktop children only */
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
    CHECK(sizeof(void *) == 4 || getenv("XWINDOW_CHILD") || big == (LRESULT)0x100000005ull);   /* (a 32-bit window has 32 bits) */   /* the parameters and result are pointer-sized */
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
    review_child(h);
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
    /* XWINDOW_CHILD: the other process is that program (the other architecture's xwindow.exe) */
    char cmd[1024]; GetModuleFileNameA(NULL, cmd, MAX_PATH); strcat(cmd, " "); strcat(cmd, args);
    if (getenv("XWINDOW_CHILD")) { strcpy(cmd, getenv("XWINDOW_CHILD")); strcat(cmd, " "); strcat(cmd, args); }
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
    /* for review_child */
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"xw list", WS_CHILD | WS_VISIBLE | LBS_MULTIPLESEL | LBS_HASSTRINGS, 0, 0, 150, 80, h, (HMENU)1, NULL, NULL);
    WCHAR x300[301]; for (int i = 0; i < 300; i++) x300[i] = 'x'; x300[300] = 0;
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"one"); SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)x300); SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"three");
    SendMessageW(lb, LB_SETSEL, TRUE, 0); SendMessageW(lb, LB_SETSEL, TRUE, 2);
    HWND od = CreateWindowExW(0, L"LISTBOX", L"xw odlist", WS_CHILD | LBS_OWNERDRAWFIXED, 0, 0, 50, 50, h, (HMENU)2, NULL, NULL);
    SendMessageW(od, LB_ADDSTRING, 0, (LPARAM)0x11003344);
    HWND sb = CreateWindowExW(0, L"SCROLLBAR", L"xw sb", WS_CHILD | SBS_HORZ, 0, 90, 100, 10, h, (HMENU)3, NULL, NULL);
    SetScrollRange(sb, SB_CTL, 5, 50, FALSE);
    HWND dlg = CreateWindowExW(0, L"#32770", L"xw dlg", WS_POPUP, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    WNDCLASSW dc = { 0, DefDlgProcW, 0, DLGWINDOWEXTRA, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"XwDlgClass" };
    RegisterClassW(&dc);
    HWND cdlg = CreateWindowExW(0, L"XwDlgClass", L"xw cdlg", WS_POPUP, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    WNDCLASSW vc = { 0, host_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"XwVictim" };
    RegisterClassW(&vc);
    HWND victim = CreateWindowExW(0, L"XwVictim", L"xw victim", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    HWND park = CreateWindowExW(0, L"XwVictim", L"xw park", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(lb && od && sb && dlg && cdlg && victim && park);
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
    DestroyWindow(mo); DestroyWindow(mo2); DestroyWindow(dlg); DestroyWindow(cdlg); DestroyWindow(park);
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

/* ------------------------------------------------------------------ a child window of another process embedded in ours
 * (WebView2/CEF hosting): its pixels on our toplevel's surface at its place (Wayland), its screen
 * coordinates through our window, mouse clicks and keys over it routed to its process */
static volatile LONG kid_click = -1, kid_keys, kid_focus;
static volatile LONG kid_other;   /* SendInput's KEYEVENTF_UNICODE and KEYEVENTF_SCANCODE (right Shift) keys (NH-33) */
static LRESULT CALLBACK embed_kid_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_PAINT: {   /* red left half, blue right half */
        PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps);
        RECT r = { 0, 0, 50, 80 };
        HBRUSH red = CreateSolidBrush(RGB(255, 0, 0)), blue = CreateSolidBrush(RGB(0, 0, 255));
        FillRect(dc, &r, red); r.left = 50; r.right = 100; FillRect(dc, &r, blue);
        DeleteObject(red); DeleteObject(blue);
        EndPaint(h, &ps);
        return 0;
    }
    case WM_ERASEBKGND: return 1;
    case WM_LBUTTONDOWN: kid_click = (LONG)lp; SetFocus(h); return 0;
    case WM_SETFOCUS: kid_focus = 1; return 0;
    case WM_KILLFOCUS: kid_focus = 2; return 0;
    case WM_KEYDOWN: if (wp == 'Q') kid_keys++; if (wp == VK_PACKET || wp == VK_SHIFT) kid_other++; return 0;
    case WM_SETCURSOR: SetCursor(LoadCursorW(NULL, (LPCWSTR)IDC_IBEAM)); return TRUE;   /* review 104b M2 */
    }
    return DefWindowProcW(h, m, wp, lp);
}
static volatile LONG host2_keys;   /* the host's second toplevel (review 104b H2) */
static LRESULT CALLBACK embed_host2_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_KEYDOWN && wp == 'Q') host2_keys++;
    return DefWindowProcW(h, m, wp, lp);
}
typedef long long (WINAPI *xt_t)(HWND, int, int, unsigned long long *);
/* a crafted embed channel of this process (TitaniaXembedTest with x -2) */
static long long craft(xt_t xt, HWND child, HWND parent, int what, unsigned long long *keep)
{
    unsigned long long o[4] = { (ULONG_PTR)child, (ULONG_PTR)parent, keep ? *keep : 0, 0 };
    long long r = xt(NULL, -2, what, o);
    if (keep) *keep = o[2];
    return r;
}
static void pump_for(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    while ((LONG)(end - GetTickCount()) > 0) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
    }
}
static int wait_event(HANDLE ev, DWORD ms)   /* pumping meanwhile (the other process's calls run on our thread) */
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        if (WaitForSingleObject(ev, 0) == WAIT_OBJECT_0) return 1;
        if ((LONG)(end - GetTickCount()) <= 0) return 0;
        pump_for(10);
    }
}
/* the embedded child's process: embedkid <parent> <origin x> <origin y> */
static int embed_kid(int argc, char **argv)
{
    if (argc < 6) return 90;
    HWND p = parse_hwnd(argv[2]); LONG ox = atol(argv[3]), oy = atol(argv[4]);
    int pixels = atoi(argv[5]);
    HANDLE ready = OpenEventA(EVENT_ALL_ACCESS, FALSE, "xwindow-embed-ready"), go = OpenEventA(EVENT_ALL_ACCESS, FALSE, "xwindow-embed-go");
    CHECK(ready && go);
    WNDCLASSW wc = { 0, embed_kid_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"xwembedkid" };
    RegisterClassW(&wc);
    /* what a crafted process could send on an embed channel (review 104b) */
    xt_t xt = (xt_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaXembedTest");
    CHECK(xt != NULL);
    if (xt) {
        HWND cw = CreateWindowExW(0, L"xwembedkid", L"craft", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
        /* H1: memfds the compositor cannot map writable (write-sealed, future-write-sealed, read-only, hugetlb)
         * ended the host's whole Wayland connection; the host takes no file from us now (the pixel checks
         * after this show its connection still works) */
        for (int what = 1; what <= 4; what++) { long long r = craft(xt, cw, p, what, NULL); CHECK(r == 0); if (r) printf("craft %d: %lld\n", what, r); }
        /* a buffer asked for comes from the host, sealed against shrinking and growing, and the seals sealed */
        long long b = craft(xt, cw, p, 7, NULL);
        if (pixels) { CHECK((b & 0xFF) == 1 && (b >> 8) == (2 | 4 | 1) /* F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL */); if ((b & 0xFF) != 1) printf("craft 7: %lld\n", b); }
        else CHECK(b == 0);   /* no compositor: refused */
        /* M1: the focus taken by a child that was never placed: refused (XE_KILLFOCUS) */
        CHECK(craft(xt, cw, p, 5, NULL) == 1);
        /* M1: a capture without the pointer over it: the host's clicks stay the host's */
        unsigned long long keep = 0;
        CHECK(craft(xt, cw, p, 6, &keep) >= 0);
        HANDLE cap = OpenEventA(EVENT_ALL_ACCESS, FALSE, "xwindow-embed-cap");
        CHECK(cap != NULL);
        SetEvent(ready);
        CHECK(wait_event(cap, 15000));
        long long n = craft(xt, cw, p, 9, &keep);
        CHECK(n == 0);
        if (n) printf("craft 6: %lld mouse messages after a capture taken without the pointer\n", n);
        /* M5: at most 64 embedded children per process */
        static HWND many[70]; static unsigned long long socks[70];
        int opened = 0;
        for (int i = 0; i < 70; i++) {
            many[i] = CreateWindowExW(0, L"xwembedkid", L"many", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
            socks[i] = 0;
            if (craft(xt, many[i], p, 8, &socks[i]) >= 0) opened++; else socks[i] = ~0ull;
        }
        CHECK(opened == 64);
        if (opened != 64) printf("craft 8: %d embed channels taken\n", opened);
        for (int i = 0; i < 70; i++) { if (socks[i] != ~0ull) craft(xt, many[i], p, 10, &socks[i]); DestroyWindow(many[i]); }
        DestroyWindow(cw);
        pump_for(500);   /* the host lets them go */
    }
    HWND e = CreateWindowExW(0, L"xwembedkid", L"kid", WS_CHILD | WS_VISIBLE, 10, 20, 100, 80, p, NULL, NULL, NULL);
    CHECK(e != NULL);
    /* it focuses itself when it is made, before the host's toplevel is active (review 104b R3: the claim
     * was refused and forgotten; the first key below comes after the host is activated, without a click) */
    SetFocus(e);
    CHECK(GetFocus() == e);
    CHECK(GetParent(e) == p);
    CHECK(GetAncestor(e, GA_PARENT) == p);
    /* screen coordinates through the other process's parent (they were parent-relative) */
    RECT want = { ox + 10, oy + 20, ox + 110, oy + 100 }, r = { 0 };
    for (int i = 0; i < 300 && !(GetWindowRect(e, &r) && EqualRect(&r, &want)); i++) pump_for(10);
    if (!EqualRect(&r, &want)) printf("embedded child: window rect %ld,%ld-%ld,%ld, want %ld,%ld-%ld,%ld\n", r.left, r.top, r.right, r.bottom, want.left, want.top, want.right, want.bottom);
    CHECK(EqualRect(&r, &want));
    POINT pt = { 0, 0 };
    CHECK(ClientToScreen(e, &pt) && pt.x == ox + 10 && pt.y == oy + 20);
    pt.x = ox + 15; pt.y = oy + 25;
    CHECK(ScreenToClient(e, &pt) && pt.x == 5 && pt.y == 5);
    UpdateWindow(e);
    SetEvent(ready);
    /* a click (and keys once it has the focus) from the parent's process */
    DWORD end = GetTickCount() + 15000;
    while ((kid_keys < 2 || kid_other < 2) && (LONG)(end - GetTickCount()) > 0) pump_for(10);
    CHECK(kid_click == MAKELPARAM(30, 40));
    if (kid_click != MAKELPARAM(30, 40)) printf("embedded child: click at %ld (want 30,40)\n", kid_click);
    CHECK(GetFocus() == e);
    CHECK(kid_keys == 2);
    CHECK(kid_other == 2);
    if (kid_other != 2) printf("embedded child: %ld SendInput KEYEVENTF_UNICODE/SCANCODE keys (want 2)\n", kid_other);
    CHECK(GetCursor() == LoadCursorW(NULL, (LPCWSTR)IDC_IBEAM));
    /* moved: the parent's process shows it at the new place */
    MoveWindow(e, 150, 20, 100, 80, TRUE);
    UpdateWindow(e);
    ResetEvent(go); SetEvent(ready);
    CHECK(wait_event(go, 15000));
    /* the parent's process took the focus back; one key came after its toplevel was activated again (H2) */
    for (int i = 0; i < 300 && GetFocus() == e; i++) pump_for(10);
    CHECK(GetFocus() == NULL && kid_focus == 2);
    CHECK(kid_keys == 3);
    if (kid_keys != 3) printf("embedded child: %ld keys (want 3)\n", kid_keys);
    ShowWindow(e, SW_HIDE);
    ResetEvent(go); SetEvent(ready);
    CHECK(wait_event(go, 15000));
    /* back to a top-level window of ours: not embedded any more, its coordinates its own */
    ShowWindow(e, SW_SHOWNA);
    CHECK(SetParent(e, NULL) == p);
    CHECK(GetParent(e) != p && !IsChild(p, e));
    CHECK(GetWindowRect(e, &r) && r.left == 150 && r.top == 20);
    ResetEvent(go); SetEvent(ready);
    CHECK(wait_event(go, 15000));
    /* a child of a window that is gone: refused as on Windows (bug: it was created with a dangling parent) */
    SetLastError(0xdeadbeef);
    CHECK(!CreateWindowExW(0, L"xwembedkid", L"kid", WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, (HWND)(ULONG_PTR)0x7ffe0010, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    return fails;   /* the process ends: its subsurface goes */
}
static void test_embed(int pixels)
{
    xt_t xt = (xt_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaXembedTest");
    BOOL (WINAPI *wlfocus)(HWND, BOOL) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestFocus");
    int (WINAPI *pace)(HWND, int, LONGLONG *, int, void *, const LONGLONG *) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestPace");
    if (!xt || !wlfocus) { printf("embed: no test hook (TITANIA_TEST_HOOKS=1)\n"); fails++; return; }
    WNDCLASSW wc2 = { 0, embed_host2_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"xwembedhost2" };
    RegisterClassW(&wc2);
    HWND t2 = CreateWindowExW(0, L"xwembedhost2", L"host 2", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 500, 50, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(t2 != NULL);
    HWND t = CreateWindowExW(0, L"STATIC", L"host", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 50, 400, 300, NULL, NULL, NULL, NULL);
    HWND p = CreateWindowExW(0, L"STATIC", NULL, WS_CHILD | WS_VISIBLE, 20, 30, 300, 200, t, NULL, NULL, NULL);
    CHECK(t && p);
    pump_for(300);
    POINT o = { 0, 0 }, to = { 0, 0 }; ClientToScreen(p, &o); ClientToScreen(t, &to);
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, "xwindow-embed-ready"), go = CreateEventA(NULL, TRUE, FALSE, "xwindow-embed-go");
    HANDLE cap = CreateEventA(NULL, FALSE, FALSE, "xwindow-embed-cap");
    char cmd[1024]; GetModuleFileNameA(NULL, cmd, MAX_PATH);
    sprintf(cmd + strlen(cmd), " embedkid %p %ld %ld %d", (void *)p, o.x, o.y, pixels);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0); return; }
    /* the child's process holds a capture it took without the pointer (review 104b M1): a click on our
     * own window (outside the parent of its children) stays ours */
    CHECK(wait_event(ready, 30000));
    SetCursorPos(to.x + 5, to.y + 5);
    {
        INPUT c[2] = { { INPUT_MOUSE }, { INPUT_MOUSE } };
        c[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN; c[1].mi.dwFlags = MOUSEEVENTF_LEFTUP;
        CHECK(SendInput(2, c, sizeof c[0]) == 2);
    }
    pump_for(50);
    wlfocus(t, FALSE);   /* the compositor has not activated us yet when the child is made (R3) */
    SetEvent(cap);
    CHECK(wait_event(ready, 30000));
    /* the child's window is ours to find, with screen coordinates through our window */
    HWND e = FindWindowExW(p, NULL, L"xwembedkid", NULL);
    CHECK(e != NULL);
    /* R3: its early focus claim is applied when our toplevel is activated: the key goes to it */
    pump_for(200);
    CHECK(GetFocus() != e);
    wlfocus(t, TRUE);
    CHECK(GetFocus() == e);
    {
        INPUT q[2] = { { INPUT_KEYBOARD }, { INPUT_KEYBOARD } };
        q[0].ki.wVk = 'Q'; q[1].ki.wVk = 'Q'; q[1].ki.dwFlags = KEYEVENTF_KEYUP;
        CHECK(SendInput(2, q, sizeof q[0]) == 2);
    }
    RECT r; CHECK(GetWindowRect(e, &r) && r.left == o.x + 10 && r.top == o.y + 20 && r.right == o.x + 110 && r.bottom == o.y + 100);
    /* surface pixels: the surface starts at the client area of the host */
    int sx = o.x - to.x, sy = o.y - to.y;
    unsigned long long out[4] = { 0 };
    long long red = -1, blue = -1, off = 0;
    for (int i = 0; i < 300; i++) {
        off = xt(t, sx + 5, sy + 5, out); blue = xt(t, sx + 85, sy + 30, out); red = xt(t, sx + 15, sy + 30, out);
        if (!pixels || (red == 0xFF0000 && blue == 0x0000FF)) break;
        pump_for(10);
    }
    CHECK(out[0] == 1);   /* one child embedded in this toplevel */
    CHECK(off == -1);     /* outside it: our own pixels */
    if (pixels) {
        if (red != 0xFF0000 || blue != 0x0000FF) printf("embed: pixels %06llx %06llx, %llu GDI frames\n", (long long)red, (long long)blue, (unsigned long long)out[1]);
        CHECK(red == 0xFF0000 && blue == 0x0000FF);
        CHECK(out[1] >= 1 && out[3] == (unsigned long long)(ULONG_PTR)e);
        const char *hold = getenv("XWINDOW_EMBED_HOLD");   /* the runner takes a compositor screenshot meanwhile */
        if (hold) { printf("XWINDOW EMBED SHOWN\n"); fflush(stdout); pump_for((DWORD)atoi(hold)); }
    }
    /* its cursor shape only while the pointer is over it; ours again when it leaves (review 104b M2:
     * the child's I-beam stayed on our windows) */
    SetCursorPos(o.x + 250, o.y + 150); pump_for(50);
    long long cur = xt(NULL, -1, 0, NULL);
    CHECK(cur == 32512);   /* our arrow over our own window */
    SetCursorPos(o.x + 10 + 30, o.y + 20 + 40);
    for (int i = 0; i < 300 && (cur = xt(NULL, -1, 0, NULL)) != 32513; i++) pump_for(10);
    CHECK(cur == 32513);   /* the child's I-beam over it */
    SetCursorPos(o.x + 250, o.y + 150);
    for (int i = 0; i < 300 && (cur = xt(NULL, -1, 0, NULL)) != 32512; i++) pump_for(10);
    CHECK(cur == 32512);
    if (cur != 32512) printf("embed: cursor %lld after the pointer left the child\n", cur);
    /* a click over it goes to its process, in its client coordinates; then keys (it took the focus) */
    SetCursorPos(o.x + 10 + 30, o.y + 20 + 40);
    INPUT in[2] = { { INPUT_MOUSE }, { INPUT_MOUSE } };
    in[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN; in[1].mi.dwFlags = MOUSEEVENTF_LEFTUP;
    CHECK(SendInput(2, in, sizeof in[0]) == 2);
    for (int i = 0; i < 300 && GetFocus() != e; i++) pump_for(10);
    CHECK(GetFocus() == e);   /* the input queues are shared with a child's thread, as on Windows */
    INPUT k[2] = { { INPUT_KEYBOARD }, { INPUT_KEYBOARD } };
    k[0].ki.wVk = 'Q'; k[1].ki.wVk = 'Q'; k[1].ki.dwFlags = KEYEVENTF_KEYUP;
    CHECK(SendInput(2, k, sizeof k[0]) == 2);
    {   /* NH-33: the keys SendInput makes without a virtual key go to it too (bug: to our toplevel) */
        INPUT x[4] = { { INPUT_KEYBOARD }, { INPUT_KEYBOARD }, { INPUT_KEYBOARD }, { INPUT_KEYBOARD } };
        x[0].ki.wScan = 0x20AC; x[0].ki.dwFlags = KEYEVENTF_UNICODE; x[1].ki = x[0].ki; x[1].ki.dwFlags |= KEYEVENTF_KEYUP;
        x[2].ki.wScan = 0x36; x[2].ki.dwFlags = KEYEVENTF_SCANCODE; x[3].ki = x[2].ki; x[3].ki.dwFlags |= KEYEVENTF_KEYUP;
        CHECK(SendInput(4, x, sizeof x[0]) == 4);
    }
    CHECK(wait_event(ready, 20000));
    /* moved to x 150: shown there, not at the old place */
    if (pixels) {
        long long moved = -1, old = 0;
        for (int i = 0; i < 300; i++) { moved = xt(t, sx + 155, sy + 30, out); old = xt(t, sx + 15, sy + 30, out); if (moved == 0xFF0000 && old == -1) break; pump_for(10); }
        CHECK(moved == 0xFF0000 && old == -1);
        /* clipped by the parent's client area (300 wide): its right part is not there */
        CHECK(xt(t, sx + 245, sy + 30, out) == 0x0000FF && xt(t, sx + 255, sy + 30, out) == -1);
    }
    /* review 104b H2: the compositor activates our other toplevel: keys typed there are ours, not the
     * child's (it loses the focus); activated again, the child gets the focus back and the next key */
    CHECK(GetFocus() == e);
    wlfocus(t, FALSE); wlfocus(t2, TRUE);
    CHECK(GetFocus() == t2);
    CHECK(SendInput(2, k, sizeof k[0]) == 2);
    for (int i = 0; i < 100 && !host2_keys; i++) pump_for(10);
    CHECK(host2_keys == 1);
    if (host2_keys != 1) printf("embed: %ld keys reached our second toplevel (want 1)\n", host2_keys);
    wlfocus(t2, FALSE); wlfocus(t, TRUE);
    CHECK(GetFocus() == e);
    pump_for(200);   /* the child takes it again (XE_FOCUSIN, its SetFocus) */
    CHECK(SendInput(2, k, sizeof k[0]) == 2);
    pump_for(200);
    CHECK(host2_keys == 1);
    SetFocus(t);   /* our window takes the keyboard back: the child loses it */
    CHECK(GetFocus() == t);
    /* and gives it to the child (its process sets it: XC_SETFOCUS), then takes it back again */
    CHECK(SetFocus(e) == t);
    for (int i = 0; i < 300 && GetFocus() != e; i++) pump_for(10);
    CHECK(GetFocus() == e);
    pump_for(100);
    SetFocus(t);
    CHECK(GetFocus() == t);
    SetEvent(go);
    CHECK(wait_event(ready, 20000));
    for (int i = 0; i < 300 && xt(t, sx + 155, sy + 30, out) != -1; i++) pump_for(10);
    CHECK(xt(t, sx + 155, sy + 30, out) == -1);   /* hidden */
    CHECK(out[0] == 1);                           /* but still embedded */
    if (pixels && pace) {
        /* review 104b M4: our toplevel hidden and shown with a new surface while the child is hidden: its
         * subsurface goes with the old surface and is made anew on the new one (it was tied to the old
         * one, and a new surface at the same address looked like the same) */
        LONGLONG pb[8]; CHECK(pace(t, 3, pb, 8, NULL, NULL) == 0);
        ShowWindow(t, SW_HIDE); pump_for(50);
        ShowWindow(t, SW_SHOW); pump_for(300);
        long long stale = xt(t, -3, 0, out);
        CHECK(stale == 0);
        if (stale) printf("embed: %lld embedded children not on the toplevel's new surface\n", stale);
    }
    SetEvent(go);
    CHECK(wait_event(ready, 20000));
    for (int i = 0; i < 300; i++) { xt(t, 0, 0, out); if (!out[0]) break; pump_for(10); }
    CHECK(out[0] == 0);   /* SetParent(NULL) in its process: no longer a child here */
    CHECK(!IsChild(p, e) && GetParent(e) != p);
    /* the test hook on windows that embed nothing */
    CHECK(xt(NULL, 0, 0, out) == -1 && out[0] == 0);
    CHECK(xt(p, 15, 15, out) == -1 && out[0] == 0);
    SetEvent(go);
    DWORD code = 99;
    for (int i = 0; i < 2000 && WaitForSingleObject(pi.hProcess, 0) != WAIT_OBJECT_0; i++) pump_for(10);
    GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == 0);
    if (code) printf("embedkid: exit code %lu\n", code);
    for (int i = 0; i < 300; i++) { xt(t, 0, 0, out); if (!out[0]) break; pump_for(10); }
    CHECK(out[0] == 0);   /* its process ended: nothing of it is left in our window */
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(ready); CloseHandle(go); CloseHandle(cap);
    DestroyWindow(t); DestroyWindow(t2);
}

/* ------------------------------------------------------------------ WinEvent hooks across processes
 * The child hooks the parent's events (idProcess = the parent) and, with WINEVENT_SKIPOWNPROCESS, everybody's;
 * the parent asks it (WM_USER + 1, wParam = a window of the parent's) which events of that window it heard,
 * as bits: 1 create, 2 show, 4 namechange, 8 locationchange, 16 minimizestart, 32 minimizeend, 64 foreground,
 * 128 hide, 256 destroy; 512: one came on another thread than the hooking one, 1024: one with another
 * idEventThread than lParam, 2048: an event of the child's own window reached a hook */
static DWORD wevc_tid; static HWND wevc_own;
static struct { HWND h; DWORD bits; } wevc_seen[32];
static int wevc_n;
static LONG wevc_skip_calls, wevc_skip_parent;
static DWORD wevc_parent_tid;
static DWORD wev_bit(DWORD ev)
{
    switch (ev) {
    case EVENT_OBJECT_CREATE: return 1; case EVENT_OBJECT_SHOW: return 2; case EVENT_OBJECT_NAMECHANGE: return 4;
    case EVENT_OBJECT_LOCATIONCHANGE: return 8; case EVENT_SYSTEM_MINIMIZESTART: return 16; case EVENT_SYSTEM_MINIMIZEEND: return 32;
    case EVENT_SYSTEM_FOREGROUND: return 64; case EVENT_OBJECT_HIDE: return 128; case EVENT_OBJECT_DESTROY: return 256;
    }
    return 0;
}
static void CALLBACK wevc_proc(HWINEVENTHOOK hk, DWORD ev, HWND h, LONG obj, LONG child, DWORD tid, DWORD time)
{
    (void)hk; (void)obj; (void)child; (void)time;
    DWORD extra = (GetCurrentThreadId() != wevc_tid ? 512 : 0) | (wevc_own && h == wevc_own ? 2048 : 0);
    int i = 0;
    while (i < wevc_n && wevc_seen[i].h != h) i++;
    if (i == wevc_n) { if (wevc_n == 32) return; wevc_seen[wevc_n].h = h; wevc_seen[wevc_n++].bits = 0; }
    wevc_seen[i].bits |= wev_bit(ev) | extra;
    if (wevc_parent_tid && tid != wevc_parent_tid) wevc_seen[i].bits |= 1024;
}
static void CALLBACK wevc_skip_proc(HWINEVENTHOOK hk, DWORD ev, HWND h, LONG obj, LONG child, DWORD tid, DWORD time)
{
    (void)hk; (void)ev; (void)obj; (void)child; (void)time;
    if (wevc_own && h == wevc_own) wevc_skip_calls += 1000;   /* its own process's: never */
    else wevc_skip_parent++;
}
static LRESULT CALLBACK wevc_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_USER + 1) {
        wevc_parent_tid = (DWORD)lp;
        for (int i = 0; i < wevc_n; i++) if (wevc_seen[i].h == (HWND)wp) return wevc_seen[i].bits;
        return 0;
    }
    if (m == WM_USER + 2) return wevc_skip_calls ? -1 : wevc_skip_parent;
    return DefWindowProcW(h, m, wp, lp);
}
static int wev_child(DWORD parent)
{
    wevc_tid = GetCurrentThreadId();
    HWINEVENTHOOK a = SetWinEventHook(EVENT_MIN, EVENT_MAX, NULL, wevc_proc, parent, 0, WINEVENT_OUTOFCONTEXT);
    HWINEVENTHOOK b = SetWinEventHook(EVENT_MIN, EVENT_MAX, NULL, wevc_skip_proc, 0, 0, WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);
    if (!a || !b) return 3;
    WNDCLASSW wc = { 0, wevc_wndproc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"WevChild" };
    RegisterClassW(&wc);
    wevc_own = CreateWindowW(L"WevChild", L"wevchild", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    ShowWindow(wevc_own, SW_SHOWNOACTIVATE); SetWindowTextW(wevc_own, L"own");   /* events no hook of ours hears */
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
    return 0;
}
static DWORD wev_ask(HWND kid, HWND about, DWORD want)   /* the child's bits for `about` once `want` are all there (5 s) */
{
    DWORD_PTR r = 0;
    for (int i = 0; i < 250; i++) {
        if (!SendMessageTimeoutW(kid, WM_USER + 1, (WPARAM)about, GetCurrentThreadId(), SMTO_NORMAL, 5000, &r)) return 0x80000000;
        if (((DWORD)r & want) == want) break;
        pump_for(20);
    }
    return (DWORD)r;
}
static double setwindowpos_us(HWND w)   /* the mean time of a move (2000 of them) */
{
    LARGE_INTEGER f, a, b;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&a);
    for (int i = 0; i < 2000; i++) SetWindowPos(w, NULL, i & 1 ? 10 : 20, 10, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    QueryPerformanceCounter(&b);
    return (double)(b.QuadPart - a.QuadPart) * 1e6 / (double)f.QuadPart / 2000;
}
static void test_winevents_xproc(void)
{
    char args[64];
    snprintf(args, sizeof args, "wevchild %lu", GetCurrentProcessId());
    PROCESS_INFORMATION pi = spawn(args);
    CHECK(pi.hProcess != NULL);
    HWND kid = wait_window(L"WevChild");
    CHECK(kid != NULL);
    if (!kid) { if (pi.hProcess) TerminateProcess(pi.hProcess, 1); return; }
    CHECK(IsWinEventHookInstalled(EVENT_OBJECT_CREATE));   /* the child's hook hears this process */
    WNDCLASSW wc = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"WevParent" };
    RegisterClassW(&wc);
    DWORD t0 = GetTickCount();
    HWND w = CreateWindowW(L"WevParent", L"wev", WS_OVERLAPPEDWINDOW, 10, 20, 100, 100, NULL, NULL, NULL, NULL);
    ShowWindow(w, SW_SHOW);
    SetWindowTextW(w, L"renamed");
    SetWindowPos(w, NULL, 30, 40, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    ShowWindow(w, SW_MINIMIZE);
    ShowWindow(w, SW_RESTORE);
    SetForegroundWindow(w);
    ShowWindow(w, SW_HIDE);
    DestroyWindow(w);
    DWORD spent = GetTickCount() - t0;
    CHECK(spent < 1000);   /* the generating thread does not wait for the hooking process */
    DWORD bits = wev_ask(kid, w, 511);
    if (bits != 511) printf("wev bits %#lx (want 0x1ff)\n", bits);
    CHECK(bits == 511);   /* every event, on the hooking thread, with this thread as idEventThread */
    DWORD_PTR r = 0;
    CHECK(SendMessageTimeoutW(kid, WM_USER + 2, 0, 0, SMTO_NORMAL, 5000, &r) && (LONG_PTR)r > 0);   /* SKIPOWNPROCESS: ours yes, its own no */
    /* what a moving window costs with a hook in another process (each move a LOCATIONCHANGE to it) */
    HWND mv = CreateWindowW(L"WevParent", L"mv", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    double with_hook = setwindowpos_us(mv);
    /* the child goes without unhooking: its hooks go with it, and this process's events stay quick */
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 5000);
    CHECK(!IsWinEventHookInstalled(EVENT_OBJECT_CREATE));
    double without = setwindowpos_us(mv);
    printf("SetWindowPos (a move): %.2f us with a hook in another process, %.2f us without\n", with_hook, without);
    CHECK(with_hook < 200 && without < 100);
    DestroyWindow(mv);
    t0 = GetTickCount();
    for (int i = 0; i < 20; i++) { HWND x = CreateWindowW(L"WevParent", L"x", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 10, 10, NULL, NULL, NULL, NULL); DestroyWindow(x); }
    CHECK(GetTickCount() - t0 < 2000);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* ------------------------------------------------------------------ nested: a window of a third process (topic 107)
 * Process A (the test) hosts P; B's window E (green) is embedded in P, with B's own child H (yellow) inside
 * E; C's window W (magenta left half, cyan right half) is a child of H. A composes W too (its channel is
 * A's, redirected by B), above E, at H's client origin, clipped by E and H; clicks over W go to C. */
static volatile LONG nest_click = -1;
static LRESULT CALLBACK nest_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps);
        RECT r; GetClientRect(h, &r);
        COLORREF c = (COLORREF)GetWindowLongPtrW(h, GWLP_USERDATA);
        HBRUSH b = CreateSolidBrush(c);
        if (c == RGB(255, 0, 255)) {   /* W: magenta left, cyan right */
            RECT l = r; l.right = r.right / 2; FillRect(dc, &l, b);
            HBRUSH cy = CreateSolidBrush(RGB(0, 255, 255)); l.left = l.right; l.right = r.right; FillRect(dc, &l, cy); DeleteObject(cy);
        } else FillRect(dc, &r, b);
        DeleteObject(b);
        EndPaint(h, &ps);
        return 0;
    }
    case WM_ERASEBKGND: return 1;
    case WM_LBUTTONDOWN: nest_click = (LONG)lp; return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static HWND nest_window(HWND parent, int x, int y, int w, int h, COLORREF c)
{
    WNDCLASSW wc = { 0, nest_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"xwnest" };
    RegisterClassW(&wc);
    HWND r = CreateWindowExW(0, L"xwnest", NULL, WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN, x, y, w, h, parent, NULL, NULL, NULL);
    if (r) { SetWindowLongPtrW(r, GWLP_USERDATA, (LONG_PTR)c); InvalidateRect(r, NULL, FALSE); UpdateWindow(r); }
    return r;
}
static HANDLE nest_ev(const char *name) { HANDLE h = OpenEventA(EVENT_ALL_ACCESS, FALSE, name); CHECK(h != NULL); return h; }
static long long craft_via(xt_t xt, HWND child, HWND parent, HWND via, DWORD pid)
{
    unsigned long long o[4] = { (ULONG_PTR)child, (ULONG_PTR)parent, (ULONG_PTR)via, linux_id(pid) };
    return xt(NULL, -2, 11, o);
}
struct craft_args { xt_t xt; HWND child, parent, via; DWORD pid; long long r; DWORD ms; };
static DWORD WINAPI craft_thread(void *p)
{
    struct craft_args *a = p;
    DWORD t = GetTickCount();
    a->r = craft_via(a->xt, a->child, a->parent, a->via, a->pid);
    a->ms = GetTickCount() - t;
    return 0;
}
/* C: nestc <H> <W's screen x> <y> <A's pid> */
static int nest_c(int argc, char **argv)
{
    if (argc < 6) return 90;
    HWND hh = parse_hwnd(argv[2]); LONG wx = atol(argv[3]), wy = atol(argv[4]); DWORD apid = strtoul(argv[5], NULL, 0);
    HANDLE ready = nest_ev("xwnest-c-ready"), go = nest_ev("xwnest-c-go");
    HWND w = nest_window(hh, 10, 10, 80, 60, RGB(255, 0, 255));
    CHECK(w != NULL && GetParent(w) == hh);
    /* its screen coordinates through H (B) and E (B, embedded in A's P) */
    RECT want = { wx, wy, wx + 80, wy + 60 }, r = { 0 };
    for (int i = 0; i < 300 && !(GetWindowRect(w, &r) && EqualRect(&r, &want)); i++) pump_for(10);
    if (!EqualRect(&r, &want)) printf("nested: W at %ld,%ld-%ld,%ld, want %ld,%ld-%ld,%ld\n", r.left, r.top, r.right, r.bottom, want.left, want.top, want.right, want.bottom);
    CHECK(EqualRect(&r, &want));
    xt_t xt = (xt_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaXembedTest");
    CHECK(xt != NULL);
    /* misuse: only the process that embedded E may vouch with it (we did not) */
    if (xt) CHECK(craft_via(xt, w, hh, GetParent(hh), apid) == 0);
    /* review 107 R-M1: our "no" to A's "did you ask" comes 1.5 s late while B vouches for W (below) */
    if (xt) xt(NULL, -5, 1500, NULL);
    SetEvent(ready);
    /* A clicks at 30,40 in W */
    DWORD end = GetTickCount() + 20000;
    while (nest_click == -1 && (LONG)(end - GetTickCount()) > 0) pump_for(10);
    if (xt) xt(NULL, -5, 0, NULL);
    CHECK(nest_click == MAKELPARAM(30, 40));
    if (nest_click != MAKELPARAM(30, 40)) printf("nested: click at %lx (want 30,40)\n", nest_click);
    SetEvent(ready);
    CHECK(wait_event(go, 30000));   /* B hid E and showed it again, moved H: W followed (A checks) */
    return fails;
}
/* B: nestb <P> <P's client origin x> <y> <A's pid> */
static int nest_b(int argc, char **argv)
{
    if (argc < 6) return 90;
    HWND p = parse_hwnd(argv[2]); LONG ox = atol(argv[3]), oy = atol(argv[4]); DWORD apid = strtoul(argv[5], NULL, 0);
    HANDLE ready = nest_ev("xwnest-b-ready"), go = nest_ev("xwnest-b-go");
    HWND e = nest_window(p, 10, 20, 200, 150, RGB(0, 200, 0));
    HWND hh = nest_window(e, 20, 30, 150, 100, RGB(255, 255, 0));
    CHECK(e && hh);
    xt_t xt = (xt_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaXembedTest");
    CHECK(xt != NULL);
    RECT r = { 0 }, want = { ox + 10, oy + 20, ox + 210, oy + 170 };
    for (int i = 0; i < 300 && !(GetWindowRect(e, &r) && EqualRect(&r, &want)); i++) pump_for(10);
    CHECK(EqualRect(&r, &want));
    if (xt) {
        /* misuse of the nested request (topic 107), each refused by A: a window of A itself as the child; a
         * parent that is not ours; a "via" that is not embedded in A (our toplevel); a well-formed request for a
         * window of our own (review 107 H1: a voucher never vouches for itself, and the child's process must
         * have asked for the channel: it was taken before) */
        HWND top = CreateWindowExW(0, L"xwnest", L"b top", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
        CHECK(craft_via(xt, p, hh, e, apid) == 0);
        CHECK(craft_via(xt, top, p, e, apid) == 0);
        CHECK(craft_via(xt, top, hh, top, apid) == 0);
        CHECK(craft_via(xt, top, hh, (HWND)(ULONG_PTR)0x7ffe0010, apid) == 0);
        CHECK(craft_via(xt, top, hh, e, apid) == 0);
        DestroyWindow(top);
    }
    /* a top-level window made a child of A's window afterwards, as Chromium does with its browser window (bug:
     * it kept its own toplevel surface: ShowWindow mapped it as a window of its own, its GDI frames went there
     * and not to A) */
    HWND e2 = CreateWindowExW(0, L"xwnest", NULL, WS_OVERLAPPEDWINDOW, 0, 0, 60, 40, NULL, NULL, NULL, NULL);
    CHECK(e2 != NULL);
    SetWindowLongPtrW(e2, GWLP_USERDATA, (LONG_PTR)RGB(0, 0, 255));
    SetWindowLongW(e2, GWL_STYLE, WS_CHILD | WS_CLIPSIBLINGS);
    CHECK(SetParent(e2, p) != NULL);
    SetWindowPos(e2, NULL, 230, 20, 60, 40, SWP_NOZORDER | SWP_NOACTIVATE);
    ShowWindow(e2, SW_SHOWNA);
    InvalidateRect(e2, NULL, FALSE); UpdateWindow(e2);
    CHECK(GetParent(e2) == p);
    int (WINAPI *frames)(HWND, int, int, DWORD *, RECT *, int) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestFrames");
    CHECK(frames && frames(e2, 0, 0, NULL, NULL, 0) == -1);   /* no surface of its own */
    char cmd[1024]; GetModuleFileNameA(NULL, cmd, MAX_PATH);
    sprintf(cmd + strlen(cmd), " nestc %p %ld %ld %lu", (void *)hh, ox + 10 + 20 + 10, oy + 20 + 30 + 10, apid);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0); return fails; }
    HANDLE cready = nest_ev("xwnest-c-ready");
    CHECK(wait_event(cready, 30000));   /* W is there */
    HWND w = FindWindowExW(hh, NULL, L"xwnest", NULL);
    CHECK(w != NULL);   /* a child of ours, of another process */
    /* review 107 H1: B vouches for C's window itself (C did not ask): refused, and C's live channel stays (it
     * replaced C's channel before: A's checks of W's pixels and C's click below failed) */
    if (xt) {
        /* review 107 R-M1: C answers A's question 1.5 s late (test hook): A refuses after its 1 s, on a worker; its
         * listener meanwhile serves everybody else (a DuplicateHandle from A, here) at once. It waited for C (and
         * for 64 steps of B's tree) on the listener before. */
        struct craft_args ca = { xt, w, hh, e, apid, -1, 0 };
        HANDLE th = CreateThread(NULL, 0, craft_thread, &ca, 0, NULL);
        HANDLE pa = OpenProcess(PROCESS_DUP_HANDLE, FALSE, apid);
        CHECK(th && pa);
        Sleep(200);   /* A's worker is waiting for C */
        DWORD t0 = GetTickCount(), worst = 0;
        for (int i = 0; i < 5 && pa; i++) {
            HANDLE out = NULL; DWORD t = GetTickCount();
            CHECK(!DuplicateHandle(pa, (HANDLE)(ULONG_PTR)0x7ff0, GetCurrentProcess(), &out, 0, FALSE, DUPLICATE_SAME_ACCESS));   /* (no such handle: A's listener says so) */
            if (GetTickCount() - t > worst) worst = GetTickCount() - t;
        }
        if (th) { CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0); CloseHandle(th); }
        printf("nested: A answered DuplicateHandle in %lu ms at most while asking C (%lu ms in all); refused after %lu ms\n", worst, GetTickCount() - t0, ca.ms);
        CHECK(worst < 250);              /* (50 ms on an idle machine) */
        CHECK(ca.r == 0 && ca.ms >= 900 && ca.ms < 2500);   /* refused: C did not confirm within 1 s */
        if (pa) CloseHandle(pa);
    }
    SetEvent(ready);
    CHECK(wait_event(go, 30000));
    MoveWindow(hh, 40, 30, 150, 100, TRUE);   /* H moves inside E: W goes along */
    UpdateWindow(e);
    SetEvent(ready);
    CHECK(wait_event(go, 30000));
    ShowWindow(e, SW_HIDE);                   /* E hidden: W is not shown either */
    SetEvent(ready);
    CHECK(wait_event(go, 30000));
    ShowWindow(e, SW_SHOWNA); UpdateWindow(e);
    SetEvent(ready);
    CHECK(wait_event(go, 30000));
    /* review 107 L1: back on the desktop with WS_CHILD left set (Windows shows it as a top-level window): a surface
     * of its own again (it had none until its style changed) */
    CHECK(SetParent(e2, NULL) == p);
    HWND probe = CreateWindowExW(0, L"xwnest", NULL, WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 20, 20, NULL, NULL, NULL, NULL);
    if (frames && frames(probe, 0, 0, NULL, NULL, 0) != -1) CHECK(frames(e2, 0, 0, NULL, NULL, 0) != -1);   /* (with a compositor) */
    DestroyWindow(probe);
    DestroyWindow(e);                         /* E gone: so is W (its channel to A closes) */
    DestroyWindow(e2);
    SetEvent(nest_ev("xwnest-c-go"));
    DWORD code = 99;
    for (int i = 0; i < 2000 && WaitForSingleObject(pi.hProcess, 0) != WAIT_OBJECT_0; i++) pump_for(10);
    GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == 0);
    if (code) printf("nestc: exit code %lu\n", code);
    SetEvent(ready);
    return fails;
}
static void test_nested(int pixels)
{
    xt_t xt = (xt_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaXembedTest");
    BOOL (WINAPI *wlfocus)(HWND, BOOL) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestFocus");
    if (!xt || !wlfocus) { printf("nested: no test hook (TITANIA_TEST_HOOKS=1)\n"); fails++; return; }
    HWND t = CreateWindowExW(0, L"STATIC", L"nested host", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 50, 400, 300, NULL, NULL, NULL, NULL);
    HWND p = CreateWindowExW(0, L"STATIC", NULL, WS_CHILD | WS_VISIBLE, 20, 30, 300, 200, t, NULL, NULL, NULL);
    CHECK(t && p);
    pump_for(300);
    wlfocus(t, TRUE);
    POINT o = { 0, 0 }, to = { 0, 0 }; ClientToScreen(p, &o); ClientToScreen(t, &to);
    HANDLE bready = CreateEventA(NULL, FALSE, FALSE, "xwnest-b-ready"), bgo = CreateEventA(NULL, FALSE, FALSE, "xwnest-b-go");
    HANDLE cready = CreateEventA(NULL, FALSE, FALSE, "xwnest-c-ready"), cgo = CreateEventA(NULL, FALSE, FALSE, "xwnest-c-go");
    char cmd[1024]; GetModuleFileNameA(NULL, cmd, MAX_PATH);
    sprintf(cmd + strlen(cmd), " nestb %p %ld %ld %lu", (void *)p, o.x, o.y, GetCurrentProcessId());
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0); return; }
    CHECK(wait_event(bready, 60000));
    int sx = o.x - to.x, sy = o.y - to.y;   /* P's client origin on t's surface */
    /* W at P + E(10,20) + H(20,30) + (10,10) = 40,60 in P, 80x60 */
    unsigned long long out[4] = { 0 };
    long long mag = -1, cyan = -1, green = -1, yellow = -1, blue = -1;
    for (int i = 0; i < 500; i++) {
        mag = xt(t, sx + 40 + 20, sy + 60 + 30, out); cyan = xt(t, sx + 40 + 60, sy + 60 + 30, out);
        green = xt(t, sx + 15, sy + 25, out); yellow = xt(t, sx + 30 + 120, sy + 50 + 80, out); blue = xt(t, sx + 230 + 30, sy + 20 + 20, out);
        if (!pixels || (mag == 0xFF00FF && cyan == 0x00FFFF && green == 0x00C800 && yellow == 0xFFFF00 && blue == 0x0000FF)) break;
        pump_for(10);
    }
    CHECK(out[0] == 3);   /* E, W and the re-parented top-level window, all composed here */
    if (pixels) {
        if (mag != 0xFF00FF || cyan != 0x00FFFF || green != 0x00C800 || yellow != 0xFFFF00 || blue != 0x0000FF)
            printf("nested: pixels W %06llx %06llx, E %06llx, H %06llx, re-parented %06llx\n", mag, cyan, green, yellow, blue);
        CHECK(mag == 0xFF00FF && cyan == 0x00FFFF && green == 0x00C800 && yellow == 0xFFFF00 && blue == 0x0000FF);
        const char *hold = getenv("XWINDOW_EMBED_HOLD");   /* the runner takes a compositor screenshot meanwhile */
        if (hold) { printf("XWINDOW NESTED SHOWN\n"); fflush(stdout); pump_for((DWORD)atoi(hold)); }
    }
    /* a click over W goes to C, in W's client coordinates (not to B, whose E is under it) */
    SetCursorPos(o.x + 40 + 30, o.y + 60 + 40);
    INPUT in[2] = { { INPUT_MOUSE }, { INPUT_MOUSE } };
    in[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN; in[1].mi.dwFlags = MOUSEEVENTF_LEFTUP;
    CHECK(SendInput(2, in, sizeof in[0]) == 2);
    CHECK(wait_event(cready, 30000));   /* C saw it (its first signal was B's: W is there) */
    /* H moved by 20 to the right inside E: W follows */
    SetEvent(bgo); CHECK(wait_event(bready, 30000));
    if (pixels) {
        long long now = -1, was = -1;
        for (int i = 0; i < 300; i++) { now = xt(t, sx + 60 + 20, sy + 60 + 30, out); was = xt(t, sx + 40 + 5, sy + 60 + 30, out); if (now == 0xFF00FF && was != 0xFF00FF) break; pump_for(10); }
        if (now != 0xFF00FF || was == 0xFF00FF) printf("nested: after the move %06llx, old place %06llx\n", now, was);
        CHECK(now == 0xFF00FF && was != 0xFF00FF);
    }
    SetEvent(bgo); CHECK(wait_event(bready, 30000));   /* E hidden */
    long long gone = 0;
    for (int i = 0; i < 300 && (gone = xt(t, sx + 60 + 20, sy + 60 + 30, out)) != -1; i++) pump_for(10);
    CHECK(gone == -1);   /* neither E nor W */
    SetEvent(bgo); CHECK(wait_event(bready, 30000));   /* shown again */
    if (pixels) {
        long long back = -1;
        for (int i = 0; i < 300 && (back = xt(t, sx + 60 + 20, sy + 60 + 30, out)) != 0xFF00FF; i++) pump_for(10);
        CHECK(back == 0xFF00FF);
    }
    SetEvent(bgo); CHECK(wait_event(bready, 60000));   /* E destroyed, C ended */
    for (int i = 0; i < 300; i++) { xt(t, 0, 0, out); if (!out[0]) break; pump_for(10); }
    CHECK(out[0] == 0);
    DWORD code = 99;
    for (int i = 0; i < 2000 && WaitForSingleObject(pi.hProcess, 0) != WAIT_OBJECT_0; i++) pump_for(10);
    GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == 0);
    if (code) printf("nestb: exit code %lu\n", code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CloseHandle(bready); CloseHandle(bgo); CloseHandle(cready); CloseHandle(cgo);
    DestroyWindow(t);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) return child(argc, argv);
    if (argc > 2 && !strcmp(argv[1], "gone")) return gone(parse_hwnd(argv[2]));
    if (argc > 2 && !strcmp(argv[1], "msg")) return msg_child(parse_hwnd(argv[2]));
    if (argc > 2 && !strcmp(argv[1], "bench")) return msg_bench(parse_hwnd(argv[2]));
    if (argc > 2 && !strcmp(argv[1], "sleeper")) return sleeper(argv[2]);
    if (argc > 2 && !strcmp(argv[1], "embedkid")) return embed_kid(argc, argv);
    if (argc > 2 && !strcmp(argv[1], "wevchild")) return wev_child(strtoul(argv[2], NULL, 0));
    if (argc > 2 && !strcmp(argv[1], "nestb")) return nest_b(argc, argv);
    if (argc > 2 && !strcmp(argv[1], "nestc")) return nest_c(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "nested")) {   /* topic 107, on a compositor: the pixels too */
        test_nested(1);
        if (fails) { printf("%d failures\n", fails); return 1; }
        printf("XWINDOW NESTED OK\n");
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "embed")) {   /* on a compositor: the pixels too */
        test_embed(1);
        if (fails) { printf("%d failures\n", fails); return 1; }
        printf("XWINDOW EMBED OK\n");
        return 0;
    }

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

    test_winevents_xproc();
    test_local_deadlock();
    test_review_local();
    test_messages();
    test_dmabuf();
    test_embed(0);   /* no compositor here: coordinates and input */
    test_nested(0);

    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("XWINDOW OK\n");
    return 0;
}
