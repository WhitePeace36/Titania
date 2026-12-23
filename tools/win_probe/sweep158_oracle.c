/*
 * sweep158_oracle.c - suite "q1440con4": console input shared with a child, Ctrl+C and cancelled reads (question 151b, 145),
 * the echo of text typed ahead (145), ConnectNamedPipe with a client that leaves at once (145). Helpers of sweep133_oracle.c.
 * Frame and output: see q1440.h.
 */
#define main main_133
#define groups groups_133
#include "sweep133_oracle.c"
#undef main
#undef groups
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")
#endif
static WCHAR g_self[MAX_PATH];
typedef struct { int how; DWORD want, n, err; BOOL ret; volatile LONG done; BYTE b[128]; INPUT_RECORD rec[8]; } Rq;
static DWORD WINAPI rq(void *q)
{
    Rq *r = q;
    SetLastError(SEED);
    switch (r->how) {
    case 0: r->ret = ReadFile(g_in, r->b, r->want, &r->n, NULL); break;
    case 1: r->ret = ReadConsoleA(g_in, r->b, r->want, &r->n, NULL); break;
    case 2: r->ret = ReadConsoleW(g_in, r->b, r->want, &r->n, NULL); break;
    case 3: do r->ret = ReadConsoleInputA(g_in, r->rec, r->want, &r->n); while (r->ret && r->rec[0].EventType != KEY_EVENT); break;   /* a new console starts with focus events */
    case 4: r->ret = PeekConsoleInputA(g_in, r->rec, r->want, &r->n); break;
    }
    r->err = GetLastError();
    InterlockedExchange(&r->done, 1);
    return 0;
}
static void shown(const Rq *r, char *o)
{
    DWORD i;
    o += sprintf(o, "%d/", r->ret);
    o += r->err == SEED ? sprintf(o, "kept/%lu:", r->n) : sprintf(o, "%lu/%lu:", r->err, r->n);
    if (r->how < 3) for (i = 0; i < r->n * (r->how == 2 ? 2 : 1) && i < 40; i++) o += sprintf(o, "%02X", r->b[i]);
    else for (i = 0; i < r->n && i < 8; i++) o += sprintf(o, "[%s %02X]", r->rec[i].EventType != KEY_EVENT ? "other" : r->rec[i].Event.KeyEvent.bKeyDown ? "down" : "up", (WORD)r->rec[i].Event.KeyEvent.uChar.UnicodeChar);
    strcpy(o, " ");
}
static HANDLE start(Rq *r, int how, DWORD want) { memset(r, 0, sizeof *r); r->how = how; r->want = want; return CreateThread(NULL, 0, rq, r, 0, NULL); }

/* ==== shared ==== */
static void grp_shared(int arg)
{
    static const char *const mn[] = { "line", "raw" }, *const kn[] = { "ReadFile", "ReadConsoleW", "ReadConsoleInputW" };
    int m, k; (void)arg;
    con_open();
    for (k = 0; k < 3; k++) for (m = 0; m < 2; m++) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR c[MAX_PATH + 40]; HANDLE w[2]; DWORD a, b, d, e, x = 99, left = 0; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE in;
        if (!CASE("WaitForMultipleObjects_child_and_stdin.child_in_%s.%s", kn[k], mn[m])) continue;
        FlushConsoleInputBuffer(g_in); SetConsoleMode(g_in, m ? 0 : LN);
        in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, 3, &sa, OPEN_EXISTING, 0, NULL);
        memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = in; _snwprintf(c, MAX_PATH + 40, L"\"%ls\" reader %d", g_self, k);
        if (!CreateProcessW(g_self, c, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { SKIPROW("no_child"); continue; }
        w[0] = pi.hProcess; w[1] = g_in; Sleep(400);
        a = WaitForMultipleObjects(2, w, FALSE, 200); con_type(L"a"); b = WaitForMultipleObjects(2, w, FALSE, 0); Sleep(200); d = WaitForMultipleObjects(2, w, FALSE, 200);
        con_type(L"b\r"); e = WaitForMultipleObjects(2, w, FALSE, 1000); WaitForSingleObject(pi.hProcess, 1000); GetExitCodeProcess(pi.hProcess, &x); GetNumberOfConsoleInputEvents(g_in, &left);
        CALL(a); g_err = SEED; ROW("(0 child, 1 stdin, 102 time) after_a: at_once=%lX later=%lX; after_Enter=%lX child_read=%ld records_left=%lu", b, d, e, (long)x, left);
        TerminateProcess(pi.hProcess, 0); CloseHandle(in); NEXT_PROCESS();
    }
}

/* ==== ctrl ==== */
static volatile LONG g_ctrl;
static BOOL WINAPI on_c(DWORD c) { if (c == CTRL_C_EVENT) InterlockedIncrement(&g_ctrl); return TRUE; }
static void press(WORD vk, int up) { INPUT i; memset(&i, 0, sizeof i); i.type = INPUT_KEYBOARD; i.ki.wVk = vk; i.ki.dwFlags = up ? KEYEVENTF_KEYUP : 0; SendInput(1, &i, sizeof i); Sleep(20); }
static void ctrl_c(int how)
{
    if (how == 0) con_type(L"\x03");
    if (how == 1) GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0);
    if (how == 2) { INPUT_RECORD r; DWORD n; memset(&r, 0, sizeof r); r.EventType = KEY_EVENT; r.Event.KeyEvent.bKeyDown = TRUE; r.Event.KeyEvent.wRepeatCount = 1; r.Event.KeyEvent.wVirtualKeyCode = 'C'; r.Event.KeyEvent.uChar.UnicodeChar = 3; r.Event.KeyEvent.dwControlKeyState = LEFT_CTRL_PRESSED; WriteConsoleInputW(g_in, &r, 1, &n); }
    if (how == 3) { HWND w = GetConsoleWindow(); ShowWindow(w, SW_SHOW); press(VK_MENU, 0); SetForegroundWindow(w); press(VK_MENU, 1); Sleep(200); if (GetForegroundWindow() != w) { INPUT i[2]; RECT q; SetWindowPos(w, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOSIZE | SWP_SHOWWINDOW); GetWindowRect(w, &q); SetCursorPos(q.left + 60, q.top + 12); memset(i, 0, sizeof i); i[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN; i[1].mi.dwFlags = MOUSEEVENTF_LEFTUP; SendInput(2, i, sizeof *i); Sleep(250); } if (GetForegroundWindow() != w) return; press(VK_CONTROL, 0); press('C', 0); press('C', 1); press(VK_CONTROL, 1); }
}
static void grp_ctrl(int arg)
{
    static const char *const hn[] = { "char_3_written", "GenerateConsoleCtrlEvent", "Ctrl_and_C_written", "Ctrl_and_C_pressed" }, *const rn[] = { "ReadFile", "ReadConsoleA", "ReadConsoleW", "ReadConsoleInputA" };
    int h, k, ty; (void)arg;
    con_open();
    { char c[60] = "?"; RECT q = { 0, 0, 0, 0 }; HWND w = GetConsoleWindow(); GetClassNameA(w, c, 60); GetWindowRect(w, &q); INFO("console_window", "class=%s visible=%d size=%s", c, IsWindowVisible(w), q.right > q.left ? "some" : "none"); }
    for (h = 3; h >= 0; h--) for (k = 0; k < 4; k++) for (ty = 0; ty < 2; ty++) {
        static Rq r, s; char o[400] = "still_waiting ", o2[400] = "never"; HANDLE t, u; int fg;
        if (ty && (k == 3 || h == 1)) continue;
        if (!CASE("%s.%s%s", hn[h], rn[k], ty ? ".after_ab" : "")) continue;
        SetConsoleCtrlHandler(on_c, TRUE); FlushConsoleInputBuffer(g_in); SetConsoleMode(g_in, LN);
        t = start(&r, k, k == 3 ? 1 : 32); Sleep(100); if (ty) { con_type(L"ab"); Sleep(50); }
        ctrl_c(h); fg = h != 3 || GetForegroundWindow() == GetConsoleWindow();
        if (!WaitForSingleObject(t, 500)) shown(&r, o);
        if (r.done) { u = start(&s, k == 3 ? 2 : k, 32); con_type(L"cd\r"); if (!WaitForSingleObject(u, 500)) shown(&s, o2); }
        else { con_type(L"cd\r"); if (!WaitForSingleObject(t, 500)) shown(&r, o2); }
        CALL(g_ctrl); g_err = SEED; ROW("(handler calls) foreground=%d read: %s; after 'cd' and Enter: %s", fg, o, o2);
        NEXT_PROCESS();
    }
}

/* ==== cancel ==== */
static void grp_cancel(int arg)
{
    static const char *const rn[] = { "ReadFile", "ReadConsoleA", "ReadConsoleW", "ReadConsoleInputA" }, *const cn[] = { "CancelIoEx", "CancelSynchronousIo" };
    int c, k, m; (void)arg;
    con_open();
    for (c = 0; c < 2; c++) for (k = 0; k < 4; k++) for (m = 0; m < 2; m++) {
        static Rq r; char o[400] = "still_waiting ", o2[400] = "never"; HANDLE t; BOOL b; DWORD e;
        if (!CASE("%s.%s.%s", cn[c], rn[k], m ? "raw" : "line")) continue;
        FlushConsoleInputBuffer(g_in); SetConsoleMode(g_in, m ? 0 : LN); t = start(&r, k, k == 3 ? 1 : 32); Sleep(120);
        CALL(c ? CancelSynchronousIo(t) : CancelIoEx(g_in, NULL)); b = (BOOL)g_ret; e = g_err;
        if (!WaitForSingleObject(t, 500)) shown(&r, o);
        else { con_type(L"c\r"); if (!WaitForSingleObject(t, 500)) shown(&r, o2); }
        g_ret = b; g_err = e; ROW("read: %s; else after 'c' and Enter: %s", o, o2);
        NEXT_PROCESS();
    }
}

/* ==== echo ==== */
static void grp_echo(int arg)
{
    int a, b; (void)arg;
    con_open();
    for (a = 0; a < 2; a++) for (b = 0; b < 2; b++) {
        static Rq r; char o[400] = "never"; WCHAR l[21] = L"", l2[21] = L""; DWORD n; COORD z = { 0, 0 }; HANDLE t, out;
        if (!CASE("typed_ahead.echo_%s_while_typing.echo_%s_while_reading", a ? "on" : "off", b ? "on" : "off")) continue;
        out = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL); SetConsoleCursorPosition(out, z);
        FlushConsoleInputBuffer(g_in); SetConsoleMode(g_in, a ? EC : LN); con_type(L"xyz\r"); Sleep(150); ReadConsoleOutputCharacterW(out, l, 8, z, &n);
        SetConsoleMode(g_in, b ? EC : LN); t = start(&r, 0, 32); if (!WaitForSingleObject(t, 700)) shown(&r, o); ReadConsoleOutputCharacterW(out, l2, 8, z, &n);
        CALL(1); g_err = SEED; ROW("screen before the read=[%ls] after=[%ls] read: %s", l, l2, o);
        NEXT_PROCESS();
    }
}

/* ==== pipe ==== */
static WCHAR g_pn[60];
static volatile LONG g_end;
static DWORD WINAPI visitor(void *p) { (void)p; while (!g_end) { HANDLE h = CreateFileW(g_pn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); else Sleep(0); } return 0; }
static void visit(void) { HANDLE h = CreateFileW(g_pn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
static void grp_pipe(int arg)
{
    int i; (void)arg;
    _snwprintf(g_pn, 60, L"\\\\.\\pipe\\q1440_%lu", GetCurrentProcessId());
    for (i = 0; i < 6; i++) {
        static const char *const n[] = { "client_left_before", "client_left_before.twice", "client_left_before.then_Disconnect", "pending.client_leaves", "pending.client_leaves.again_without_Disconnect", "pending.client_leaves.then_Disconnect" };
        OVERLAPPED o; HANDLE p; DWORD b = 0; BOOL first = 9; DWORD fe = 0, w = 9;
        if (!CASE("ConnectNamedPipe.%s", n[i])) continue;
        memset(&o, 0, sizeof o); o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        p = CreateNamedPipeW(g_pn, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 512, 512, 0, NULL);
        if (i < 3) visit();
        if (i >= 1) { SetLastError(0); first = ConnectNamedPipe(p, &o); fe = GetLastError(); }
        if (i >= 3) { visit(); w = WaitForSingleObject(o.hEvent, 500); }
        if (i == 2 || i == 5) DisconnectNamedPipe(p);
        if (i == 3) CALL(GetOverlappedResult(p, &o, &b, FALSE)); else { ResetEvent(o.hEvent); CALL(ConnectNamedPipe(p, &o)); }
        ROW("first=%d/%lu event_after_the_visit=%lX event_now=%lX status=%lX", first, fe, w, WaitForSingleObject(o.hEvent, 0), (DWORD)o.Internal);
        CancelIoEx(p, NULL); CloseHandle(p); CloseHandle(o.hEvent);
    }
    if (CASE("ConnectNamedPipe.storm")) {
        OVERLAPPED o; HANDLE p, t; int k, pend = 0, conn = 0, nodata = 0, other = 0, lost = 0, ok = 0; DWORD oe = 0, b;
        p = CreateNamedPipeW(g_pn, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 512, 512, 0, NULL); t = CreateThread(NULL, 0, visitor, NULL, 0, NULL);
        for (k = 0; k < 500; k++) {
            memset(&o, 0, sizeof o); o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            if (ConnectNamedPipe(p, &o)) other++; else { DWORD e = GetLastError(); if (e == ERROR_IO_PENDING) { pend++; if (WaitForSingleObject(o.hEvent, 1000)) lost++; else if (GetOverlappedResult(p, &o, &b, FALSE)) ok++; else oe = GetLastError(); } else if (e == ERROR_PIPE_CONNECTED) conn++; else if (e == ERROR_NO_DATA) nodata++; else { other++; oe = e; } }
            DisconnectNamedPipe(p); CloseHandle(o.hEvent); if (lost) break;
        }
        g_end = 1; CloseHandle(p); WaitForSingleObject(t, 2000);
        CALL(lost); g_err = SEED; ROW("(lost connects) pending=%s all_pending_ok=%d PIPE_CONNECTED=%s NO_DATA=%s other=%d/%lu", pend ? "seen" : "never", ok == pend, conn ? "seen" : "never", nodata ? "seen" : "never", other, oe);
    }
}
static const Group groups[] = {
    { "con4_env", grp_env, 0, 0, 5000 }, { "shared", grp_shared, 0, 0, 16000 }, { "cancel", grp_cancel, 0, 0, 24000 }, { "ctrl", grp_ctrl, 0, 0, 34000 }, { "echo", grp_echo, 0, 0, 8000 }, { "pipe", grp_pipe, 0, 0, 8000 },
};
int main(int argc, char **argv)
{
    GetModuleFileNameW(NULL, g_self, MAX_PATH);
    if (argc == 3 && !strcmp(argv[1], "reader")) { static Rq r; g_in = GetStdHandle(STD_INPUT_HANDLE); r.how = atoi(argv[2]) == 0 ? 0 : atoi(argv[2]) == 1 ? 2 : 3; r.want = 1; if (r.how < 3) r.want = 32; rq(&r); return r.ret ? (int)r.n : -(int)r.err; }
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440con4");
}
