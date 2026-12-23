/* The message queue of a thread (wave 1440: SCALE-3, TIME-12, TIME-13, TIME-14).
 *   (nothing)  how many posted messages it takes (recorded on Windows 11 26100, question 220: 10000 by PostMessage and
 *              PostThreadMessage together, then 0 with ERROR_NOT_ENOUGH_QUOTA; a key from SendInput still arrives), their order,
 *              input beside them, a full input part, message numbers, and the period of SetTimer. What a full queue does with
 *              input, WM_PAINT, WM_TIMER, WM_HOTKEY, WM_CHAR and WM_QUIT: recorded, questions 260 and 261, rows q1440.unread.*,
 *              q1440.keys.* and q1440.numbers.*
 *   sleep      under TITANIA_TEST_HOOKS=1: the PC "sleeps" two minutes (user32's hook TitaniaTestSlept) while messages, hooks and
 *              timers wait: the time asleep counts for none of them (inferred: no Windows PC slept for a recording) */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); InterlockedIncrement(&fails); } } while (0)
#define FILL (WM_USER + 1)
enum { FULL = 10000 };

static HWND window(WNDPROC p)
{
    WNDCLASSW wc = { 0 };
    WCHAR name[32];
    static volatile LONG n;
    wsprintfW(name, L"queue%ld", InterlockedIncrement(&n));
    wc.lpfnWndProc = p; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = name;
    RegisterClassW(&wc);
    return CreateWindowExW(0, name, name, WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 300, 200, NULL, NULL, wc.hInstance, NULL);
}
static void drain(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }

/* ==== posted messages ==== */
/* how 0: PostThreadMessage, 1: PostMessage, 2: in turn */
static BOOL post(int how, HWND h, DWORD tid, int i) { return how == 0 || (how == 2 && i & 1) ? PostThreadMessageW(tid, FILL, (WPARAM)i, 0) : PostMessageW(h, FILL, (WPARAM)i, 0); }
static int fill(int how, HWND h, DWORD tid, int from, DWORD *e)
{
    int n = from;
    SetLastError(0xDEADBEEF);
    while (n < from + 2 * FULL && post(how, h, tid, n)) n++;
    *e = GetLastError();
    return n - from;
}
/* takes them, which must be from, from + 1, ...; how many came */
static int take(int from, int max)
{
    MSG m;
    int n = 0, wrong = 0;
    while (n < max && PeekMessageW(&m, NULL, FILL, FILL, PM_REMOVE)) { if (m.wParam != (WPARAM)(from + n)) wrong++; n++; }
    CHECK(!wrong, "%d of %d out of order", wrong, n);
    return n;
}
static void test_own(int how)
{
    HWND h = window(DefWindowProcW);
    DWORD me = GetCurrentThreadId(), e, e2;
    int n;
    drain();
    n = fill(how, h, me, 0, &e);
    CHECK(n == FULL && e == ERROR_NOT_ENOUGH_QUOTA, "how %d: %d accepted, error %lu", how, n, e);
    SetLastError(0xDEADBEEF);
    CHECK(!post(how, h, me, n) && (e2 = GetLastError()) == ERROR_NOT_ENOUGH_QUOTA, "how %d: the next one, error %lu", how, e2);
    CHECK(take(0, 1) == 1, "nothing there");
    CHECK(fill(how, h, me, n, &e2) == 1, "how %d: another number fits after one was taken", how);
    /* round the end of the ring */
    CHECK(take(1, 6000) == 6000, "not 6000");
    n = fill(how, h, me, n + 1, &e2);
    CHECK(n == 6000 && e2 == ERROR_NOT_ENOUGH_QUOTA, "how %d: %d fit after 6000 were taken, error %lu", how, n, e2);
    n = take(6001, 3 * FULL);
    CHECK(n == FULL, "how %d: %d came out", how, n);
    DestroyWindow(h);
}
/* A thread's ring starts small and grows where it stands: also round its end, with a WM_MOUSEMOVE there that the next one joins */
static DWORD WINAPI grow_thread(void *p)
{
    HWND h = window(DefWindowProcW);
    MSG m;
    int i, n;
    SetForegroundWindow(h);
    SetCursorPos(20, 40);
    drain();
    for (i = 0; i < (int)(INT_PTR)p; i++) { PostMessageW(h, FILL, (WPARAM)i, 0); take(i, 1); }
    for (i = 0; i < 30; i++) PostMessageW(h, FILL, (WPARAM)i, 0);
    mouse_event(MOUSEEVENTF_MOVE, 5, 0, 0, 0);
    for (; i < 300; i++) PostMessageW(h, FILL, (WPARAM)i, 0);
    mouse_event(MOUSEEVENTF_MOVE, 7, 0, 0, 0);
    n = take(0, 1000);
    CHECK(n == 300, "after %d: %d of 300", (int)(INT_PTR)p, n);
    for (n = 0; PeekMessageW(&m, NULL, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_REMOVE); n++) {}
    CHECK(n == 1 && m.pt.x == 32, "after %d: %d WM_MOUSEMOVE, the last at %ld", (int)(INT_PTR)p, n, m.pt.x);
    DestroyWindow(h);
    return 0;
}
static void test_grow(void)
{
    int at;
    for (at = 0; at < 64; at += 16) {
        HANDLE t = CreateThread(NULL, 0, grow_thread, (void *)(INT_PTR)at, 0, NULL);
        CHECK(!WaitForSingleObject(t, 10000), "the thread hangs");
        CloseHandle(t);
    }
}
struct other { HANDLE ready, go; HWND h; int n; };
static DWORD WINAPI other_thread(void *p)
{
    struct other *o = p;
    o->h = window(DefWindowProcW);
    drain();
    SetEvent(o->ready);
    WaitForSingleObject(o->go, 10000);
    o->n = take(0, 3 * FULL);
    DestroyWindow(o->h);
    return 0;
}
static void test_other(int how)
{
    struct other o = { CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL), NULL, 0 };
    DWORD tid, e, e2;
    HANDLE t = CreateThread(NULL, 0, other_thread, &o, 0, &tid);
    int n;
    WaitForSingleObject(o.ready, 10000);
    n = fill(how, o.h, tid, 0, &e);
    CHECK(n == FULL && e == ERROR_NOT_ENOUGH_QUOTA, "how %d: %d accepted, error %lu", how, n, e);
    SetLastError(0xDEADBEEF);
    CHECK(!post(how, o.h, tid, n) && (e2 = GetLastError()) == ERROR_NOT_ENOUGH_QUOTA, "how %d: the next one, error %lu", how, e2);
    SetEvent(o.go);
    CHECK(!WaitForSingleObject(t, 10000), "the thread hangs");
    CHECK(o.n == n, "how %d: %d came out of %d", how, o.n, n);
    CloseHandle(t); CloseHandle(o.ready); CloseHandle(o.go);
}
/* another process: exit code: the error of one PostMessage */
static DWORD child(const char *args, BOOL wait, PROCESS_INFORMATION *pi)
{
    STARTUPINFOA si = { sizeof si };
    char exe[MAX_PATH], cmd[MAX_PATH + 80];
    DWORD code = ~0u;
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    if (!CreateProcessA(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, pi)) return ~1u;
    CloseHandle(pi->hThread);
    if (!wait) return 0;
    WaitForSingleObject(pi->hProcess, 10000);
    GetExitCodeProcess(pi->hProcess, &code);
    CloseHandle(pi->hProcess);
    return code;
}
static UINT send_key(WORD vk, int up) { INPUT i = { .type = INPUT_KEYBOARD, .ki = { .wVk = vk, .dwFlags = up ? KEYEVENTF_KEYUP : 0 } }; return SendInput(1, &i, sizeof i); }
static int count(UINT a, UINT b) { MSG m; int n = 0; while (PeekMessageW(&m, NULL, a, b, PM_REMOVE)) n++; return n; }
/* input finds room in a queue full of posted messages, and takes none of theirs */
static void test_input(void)
{
    HWND h = window(DefWindowProcW);
    PROCESS_INFORMATION pi;
    char arg[40];
    DWORD e, code;
    MSG m;
    int n;
    SetForegroundWindow(h); SetFocus(h);
    SetCursorPos(20, 40);
    drain();
    n = fill(1, h, 0, 0, &e);
    CHECK(send_key('A', 0) == 1, "SendInput");
    CHECK(GetAsyncKeyState('A') < 0, "A is not down");
    send_key('A', 1);
    mouse_event(MOUSEEVENTF_MOVE, 3, 3, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0); mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    SetLastError(0xDEADBEEF);
    CHECK(!PostMessageW(h, FILL, 0, 0) && GetLastError() == ERROR_NOT_ENOUGH_QUOTA, "error %lu", GetLastError());
    sprintf(arg, "post %llu", (unsigned long long)(ULONG_PTR)h);
    CHECK((code = child(arg, TRUE, &pi)) == ERROR_NOT_ENOUGH_QUOTA, "another process's PostMessage: %lu", code);
    CHECK(take(0, 1) == 1 && fill(1, h, 0, n, &e) == 1, "not one fits after one was taken");
    CHECK(PeekMessageW(&m, NULL, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE) && m.message == WM_KEYDOWN && m.wParam == 'A', "no WM_KEYDOWN");
    CHECK(PeekMessageW(&m, NULL, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE) && m.message == WM_KEYUP && m.wParam == 'A', "no WM_KEYUP");
    CHECK((n = count(WM_MOUSEMOVE, WM_MOUSEMOVE)) == 1, "%d WM_MOUSEMOVE", n);
    CHECK((n = count(WM_LBUTTONDOWN, WM_LBUTTONUP)) == 2, "%d button messages", n);
    n = count(FILL, FILL);
    CHECK(n == FULL, "%d posted messages", n);
    DestroyWindow(h);
}
/* reads everything; the messages have to come in this order: posted ones, WM_QUIT, input, WM_PAINT, WM_TIMER */
struct got { int posted, quit, down, up, move, button, wheel, paint, timer, hotkey, chars; };
static struct got read_all(HWND h)
{
    struct got g = { 0 };
    MSG m;
    int last = 0, now;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        now = last;
        if (m.message == FILL) { g.posted++; now = 1; }
        else if (m.message == WM_QUIT) { g.quit++; now = 2; }
        else if (m.message == WM_KEYDOWN) { g.down++; now = 3; }
        else if (m.message == WM_KEYUP) { g.up++; now = 3; }
        else if (m.message == WM_MOUSEMOVE) { g.move++; now = 3; }
        else if (m.message == WM_LBUTTONDOWN || m.message == WM_LBUTTONUP) { g.button++; now = 3; }
        else if (m.message == WM_MOUSEWHEEL) { g.wheel++; now = 3; }
        else if (m.message == WM_PAINT) { g.paint++; now = 4; ValidateRect(m.hwnd, NULL); }
        else if (m.message == WM_TIMER) { g.timer++; now = 5; KillTimer(h, 1); }
        else if (m.message == WM_HOTKEY) g.hotkey++;
        else if (m.message == WM_CHAR) g.chars++;
        CHECK(now >= last, "message %#x comes behind class %d", m.message, last);
        last = now;
    }
    return g;
}
static void test_full(void)
{
    HWND h = window(DefWindowProcW);
    MSG m = { 0 };
    struct got g;
    DWORD e;
    int i, n;
    static INPUT in[12000];
    SetForegroundWindow(h); SetFocus(h);
    SetCursorPos(20, 40);
    drain();
    /* the_question.*, timer_and_paint: nothing of the input is lost, no timer comes before the posted messages are gone */
    mouse_event(MOUSEEVENTF_MOVE, 5, 0, 0, 0);
    CHECK(fill(1, h, 0, 0, &e) == FULL, "error %lu", e);
    mouse_event(MOUSEEVENTF_MOVE, 0, 5, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0); mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    mouse_event(MOUSEEVENTF_WHEEL, 0, 0, WHEEL_DELTA, 0);
    InvalidateRect(h, NULL, TRUE);
    SetTimer(h, 1, 10, NULL);
    Sleep(40);
    CHECK((n = count(WM_TIMER, WM_TIMER)) == 0, "%d WM_TIMER while %d messages wait", n, FULL);
    g = read_all(h);
    CHECK(g.posted == FULL && g.move == 1 && g.button == 2 && g.wheel == 1 && g.paint == 1 && g.timer == 1,
          "posted %d, moves %d, buttons %d, wheel %d, WM_PAINT %d, WM_TIMER %d", g.posted, g.move, g.button, g.wheel, g.paint, g.timer);
    /* RegisterHotKey_and_its_key: the key is eaten, WM_HOTKEY lost */
    CHECK(RegisterHotKey(h, 5, MOD_CONTROL, VK_F13), "error %lu", GetLastError());
    for (i = 0; i < 2; i++) {
        if (!i) fill(1, h, 0, 0, &e);
        send_key(VK_CONTROL, 0); send_key(VK_F13, 0); send_key(VK_F13, 1); send_key(VK_CONTROL, 1);
        g = read_all(h);
        CHECK(g.hotkey == i && g.down == 1 && g.up == 2, "%s queue: %d WM_HOTKEY, keys %d and %d", i ? "empty" : "full", g.hotkey, g.down, g.up);
    }
    UnregisterHotKey(h, 5);
    /* TranslateMessage: TRUE with error 1816, no WM_CHAR */
    fill(1, h, 0, 0, &e);
    m.hwnd = h; m.message = WM_KEYDOWN; m.wParam = 'A'; m.lParam = 0x1E0001;
    SetLastError(0);
    n = TranslateMessage(&m); e = GetLastError();
    g = read_all(h);
    CHECK(n == 1 && e == ERROR_NOT_ENOUGH_QUOTA && !g.chars && g.posted == FULL, "TranslateMessage %d, error %lu, %d WM_CHAR, %d posted", n, e, g.chars, g.posted);
    /* PostQuitMessage: behind the posted ones */
    fill(1, h, 0, 0, &e);
    PostQuitMessage(9);
    g = read_all(h);
    CHECK(g.quit == 1 && g.posted == FULL, "%d WM_QUIT, %d posted", g.quit, g.posted);
    /* 12000_downs_and_ups_in_turn.one_call: 10000 places for input, SendInput counts the lost ones all the same */
    for (i = 0; i < 12000; i++) { in[i].type = INPUT_KEYBOARD; in[i].ki.wVk = 'A'; in[i].ki.dwFlags = i & 1 ? KEYEVENTF_KEYUP : 0; }
    SetLastError(0);
    n = (int)SendInput(12000, in, sizeof *in); e = GetLastError();
    CHECK(n == 12000 && e == ERROR_NOT_ENOUGH_QUOTA, "SendInput %d, error %lu", n, e);
    CHECK(GetAsyncKeyState('A') >= 0, "A is down");
    g = read_all(h);
    CHECK(g.down == 5000 && g.up == 5000, "%d downs, %d ups", g.down, g.up);
    /* a key whose WM_KEYUP was lost stays down for the thread, whoever asked before the queue was read (recorded on Windows 11 26100,
     * q1440.lost.B_held_while_A_goes_down_and_up_12000_times: GetKeyState(B) 0 before reading, then FF81; A FF80, its last up is lost too) */
    n = GetKeyState('A') & 1;   /* (test_input has pressed it once; the 5000 downs that are kept change nothing about it) */
    send_key('B', 0);
    SendInput(12000, in, sizeof *in);
    send_key('B', 1);
    CHECK(!GetKeyState('B') && GetAsyncKeyState('B') >= 0, "B before the queue is read: %#x", GetKeyState('B') & 0xFFFF);
    g = read_all(h);
    CHECK(g.down + g.up == 10000 && (GetKeyState('B') & 0xFFFF) == 0xFF81 && (GetKeyState('A') & 0xFFFF) == (0xFF80 | n), "%d keys, B %#x, A %#x", g.down + g.up, GetKeyState('B') & 0xFFFF, GetKeyState('A') & 0xFFFF);
    DestroyWindow(h);
}
/* message numbers: up to 1FFFF unchanged, above that refused (CallWindowProc passes every number on) */
static volatile LONG num_got;
static LRESULT CALLBACK num_proc(HWND h, UINT m, WPARAM w, LPARAM l) { if (w == 0x1440 && l == 0x99) { InterlockedIncrement(&num_got); return 0x77; } return DefWindowProcW(h, m, w, l); }
static DWORD WINAPI num_thread(void *p)
{
    struct other *o = p;
    MSG m;
    o->h = window(num_proc);
    SetEvent(o->ready);
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
    return 0;
}
static void test_numbers(void)
{
    static const UINT num[] = { 0x400, 0x7F01, 0x7F02, 0x10000, 0x10400, 0x1FFFF, 0x20000, 0x7FFFFFFF, 0x80000000, 0x80000400, 0xFFFFFFFF };
    static const char *const name[] = { "PostMessageW", "PostMessageA", "PostThreadMessageW", "SendMessageW", "SendMessageA", "SendMessageW to another thread",
                                        "SendNotifyMessageW", "SendMessageTimeoutW", "DispatchMessageW", "CallWindowProcW" };
    struct other o = { CreateEventW(NULL, FALSE, FALSE, NULL), NULL, NULL, 0 };
    DWORD tid;
    HANDLE t = CreateThread(NULL, 0, num_thread, &o, 0, &tid);
    HWND h = window(num_proc);
    MSG m;
    unsigned i, f;
    WaitForSingleObject(o.ready, 10000);
    drain();
    for (f = 0; f < 10; f++) for (i = 0; i < sizeof num / sizeof *num; i++) {
        UINT n = num[i];
        BOOL fits = n <= 0x1FFFF || f == 9;
        LRESULT r = 0, want = !fits ? 0 : f < 3 || f == 6 || f == 7 ? 1 : 0x77;
        DWORD e, want_e = fits || f == 7 ? 0xDEADBEEF : ERROR_INVALID_PARAMETER;
        MSG d = { h, n, 0x1440, 0x99 };
        DWORD_PTR x;
        num_got = 0;
        SetLastError(0xDEADBEEF);
        switch (f) {
        case 0: r = PostMessageW(h, n, 0x1440, 0x99); break;
        case 1: r = PostMessageA(h, n, 0x1440, 0x99); break;
        case 2: r = PostThreadMessageW(GetCurrentThreadId(), n, 0x1440, 0x99); break;
        case 3: r = SendMessageW(h, n, 0x1440, 0x99); break;
        case 4: r = SendMessageA(h, n, 0x1440, 0x99); break;
        case 5: r = SendMessageW(o.h, n, 0x1440, 0x99); break;
        case 6: r = SendNotifyMessageW(o.h, n, 0x1440, 0x99); break;
        case 7: r = SendMessageTimeoutW(o.h, n, 0x1440, 0x99, 0, 10000, &x); break;
        case 8: r = DispatchMessageW(&d); break;
        case 9: r = CallWindowProcW(num_proc, h, n, 0x1440, 0x99); break;
        }
        e = GetLastError();
        SendMessageW(o.h, WM_NULL, 0, 0);
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { if (!m.hwnd && m.message == n && m.wParam == 0x1440) num_got++; DispatchMessageW(&m); }
        CHECK(r == want && e == want_e && num_got == (fits ? 1 : 0), "%s %#x: %ld, error %lu, %ld arrived", name[f], n, (long)r, e, num_got);
    }
    PostThreadMessageW(tid, WM_QUIT, 0, 0);
    CHECK(!WaitForSingleObject(t, 10000), "the thread hangs");
    CloseHandle(t); CloseHandle(o.ready);
    DestroyWindow(h);
}
/* a window that goes takes its own messages out of the queue, the others stay in order */
static void test_destroy(void)
{
    HWND a = window(DefWindowProcW), b = window(DefWindowProcW);
    int i;
    drain();
    for (i = 0; i < 3000; i++) { PostMessageW(b, FILL, (WPARAM)i, 0); PostMessageW(a, FILL, 0xAAAA, 0); }
    DestroyWindow(a);
    CHECK((i = take(0, 9000)) == 3000, "%d of the other window's 3000", i);
    DestroyWindow(b);
}
/* WM_USER to 7FFF belong to the window class: every number reaches its procedure (bug: Titania used 7F01 and 7F02 itself: the
 * first was swallowed, the second called wParam as a function) */
static LONG got_private, sum_private;
static LRESULT CALLBACK private_proc(HWND h, UINT m, WPARAM w, LPARAM l) { if (m >= 0x7F00 && m <= 0x7F03) { got_private++; sum_private += (LONG)w + (LONG)l; return 0; } return DefWindowProcW(h, m, w, l); }
static void test_private(void)
{
    HWND h = window(private_proc);
    PROCESS_INFORMATION pi;
    char arg[60];
    UINT m;
    DWORD code;
    drain();
    for (m = 0x7F00; m <= 0x7F03; m++) CHECK(PostMessageW(h, m, m, 1), "%#x", m);
    MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_ALLINPUT);
    drain();
    CHECK(got_private == 4 && sum_private == 4 * 0x7F00 + 6 + 4, "%ld arrived, sum %#lx", got_private, sum_private);
    sprintf(arg, "post7f %llu", (unsigned long long)(ULONG_PTR)h);
    got_private = 0;
    CHECK(!(code = child(arg, TRUE, &pi)), "another process: %lu", code);
    drain();
    CHECK(got_private == 4, "%ld arrived from another process", got_private);
    DestroyWindow(h);
}

/* ==== SetTimer ==== */
/* The next tick is a period after the last one was due, not after it was taken (recorded on Windows 11 26100, RUN17 part AJ 7: after a
 * pause the first message is there at once, the next one after less than a period). Taken 100 to 200 ms late, the next one is due
 * within 200 ms (bug: 300 ms after this one). */
static int past_tick(LARGE_INTEGER s) { LARGE_INTEGER n, f; QueryPerformanceCounter(&n); QueryPerformanceFrequency(&f); return (int)((n.QuadPart - s.QuadPart) * 1000 / f.QuadPart % 300); }
static void test_period(void)
{
    HWND h = window(DefWindowProcW);
    LARGE_INTEGER s;
    MSG m;
    int late;
    BOOL ok;
    drain();
    SetTimer(h, 1, 300, NULL);
    QueryPerformanceCounter(&s);
    Sleep(300);
    do {
        while ((late = past_tick(s)) < 100 || late > 200) Sleep(10);
        ok = PeekMessageW(&m, h, WM_TIMER, WM_TIMER, PM_REMOVE);
    } while (past_tick(s) < late);   /* the machine stood still past the next tick: that one has to be taken late, too */
    CHECK(ok, "no WM_TIMER after a period");
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 250, QS_TIMER) == WAIT_OBJECT_0 && PeekMessageW(&m, h, WM_TIMER, WM_TIMER, PM_REMOVE),
          "taken %d ms late, the next WM_TIMER is not there 250 ms later", late);
    KillTimer(h, 1);
    DestroyWindow(h);
}

/* ==== the PC slept ==== */
static ULONGLONG t0;
static BOOL slept(void) { return GetTickCount64() - t0 > 60000; }
static BOOL (WINAPI *sleep_now)(int ms);
static HANDLE entered;   /* (a semaphore) a WM_APP arrived: its sender waits */
static HANDLE release;   /* the checks are done: everybody answers */
enum { LIMIT = 30000 };  /* of everything that must not run out: far more than the test takes, far less than the PC sleeps */
static LRESULT CALLBACK slow_proc(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_APP) { ReleaseSemaphore(entered, 1, NULL); WaitForSingleObject(release, LIMIT); return 7; } return DefWindowProcW(h, m, w, l); }
struct part { DWORD (WINAPI *fn)(void *); HANDLE ready, thread; HWND h; HWND to; volatile BOOL ok; volatile DWORD_PTR r; volatile DWORD e; };
static void pump_until_released(void) { MSG m; while (MsgWaitForMultipleObjects(1, &release, FALSE, LIMIT, QS_ALLINPUT) == 1) while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }
static DWORD WINAPI slow_window(void *p) { struct part *s = p; s->h = window(slow_proc); drain(); SetEvent(s->ready); pump_until_released(); drain(); return 0; }
/* looked for messages a moment ago, then works */
static DWORD WINAPI busy_window(void *p) { struct part *s = p; s->h = window(DefWindowProcW); drain(); SetEvent(s->ready); WaitForSingleObject(release, LIMIT); return 0; }
static DWORD WINAPI sender(void *p)
{
    struct part *s = p;
    DWORD_PTR r = 0;
    s->h = window(DefWindowProcW); drain();
    SetEvent(s->ready);
    SetLastError(0);
    s->ok = SendMessageTimeoutW(s->to, WM_APP, 0, 0, SMTO_NORMAL, LIMIT, &r) != 0; s->e = GetLastError(); s->r = r;
    return 0;
}
static DWORD WINAPI waiter(void *p)
{
    struct part *s = p;
    MSG m;
    int i;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    for (i = 1; i <= 150; i++) SetTimer(NULL, 0, i * 20, NULL);   /* not waited for: the wait looks at its own time limit whenever one comes due */
    SetEvent(s->ready);
    s->r = MsgWaitForMultipleObjects(1, &release, FALSE, LIMIT, QS_KEY);
    return 0;
}
/* the PC sleeps while SendInput waits for this one (which looks at its limit every 5 ms) */
static LRESULT CALLBACK ll_proc(int code, WPARAM w, LPARAM l) { if (code == HC_ACTION && ((KBDLLHOOKSTRUCT *)l)->vkCode == 'B') { if (w == WM_KEYDOWN) { sleep_now(120000); Sleep(20); } return 1; } return CallNextHookEx(NULL, code, w, l); }
static DWORD WINAPI ll_thread(void *p) { struct part *s = p; HHOOK h = SetWindowsHookExW(WH_KEYBOARD_LL, ll_proc, GetModuleHandleW(NULL), 0); s->ok = h != NULL; drain(); SetEvent(s->ready); pump_until_released(); UnhookWindowsHookEx(h); return 0; }
static void test_sleep(void)
{
    enum { SLOW, BUSY, SENDER, XSENDER, WAITER, LL, N };
    static struct part p[N] = { { slow_window }, { busy_window }, { sender }, { sender }, { waiter }, { ll_thread } };
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd, wr;
    PROCESS_INFORMATION pi;
    unsigned long long xh = 0;
    HWND h;
    char arg[120];
    DWORD n, i, tid;
    MSG m;
    sleep_now = (BOOL (WINAPI *)(int))(void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaTestSlept");
    CHECK(sleep_now, "no test hook TitaniaTestSlept: TITANIA_TEST_HOOKS=1 is not set");
    if (!sleep_now) return;
    t0 = GetTickCount64();
    release = CreateEventW(&sa, TRUE, FALSE, NULL);
    entered = CreateSemaphoreW(&sa, 0, 2, NULL);
    CreatePipe(&rd, &wr, &sa, 0);
    sprintf(arg, "slow %llu %llu %llu", (unsigned long long)(ULONG_PTR)release, (unsigned long long)(ULONG_PTR)wr, (unsigned long long)(ULONG_PTR)entered);
    CHECK(!child(arg, FALSE, &pi), "no process");
    CloseHandle(wr);
    CHECK(ReadFile(rd, &xh, sizeof xh, &n, NULL) && n == sizeof xh, "no window in the other process");
    h = window(DefWindowProcW);
    for (i = 0; i < N; i++) {
        p[i].to = i == SENDER ? p[SLOW].h : (HWND)(ULONG_PTR)xh;
        p[i].ready = CreateEventW(NULL, FALSE, FALSE, NULL);
        p[i].thread = CreateThread(NULL, 0, p[i].fn, &p[i], 0, &tid);
        WaitForSingleObject(p[i].ready, LIMIT);
    }
    CHECK(SetTimer(NULL, 0, 60000, NULL), "SetTimer");
    for (i = 0; i < 2; i++) CHECK(!WaitForSingleObject(entered, LIMIT), "a sender's message does not arrive");
    SendNotifyMessageW(p[SLOW].h, WM_NULL, 0, 0);   /* waits behind WM_APP */
    SetForegroundWindow(h); SetFocus(h); drain();
    CHECK(p[LL].ok && !slept(), "hook %d", p[LL].ok);
    send_key('B', 0);                               /* everything waits: ll_proc lets the PC sleep */
    for (i = 0; i < 5000 && !slept(); i++) Sleep(1);
    CHECK(slept(), "the PC did not sleep");
    send_key('B', 1);

    /* TIME-13: the time asleep does not count for SetTimer, however the program asks */
    CHECK(!(HIWORD(GetQueueStatus(QS_TIMER)) & QS_TIMER), "GetQueueStatus: a timer of 60 s is due");
    CHECK(!PeekMessageW(&m, NULL, WM_TIMER, WM_TIMER, PM_REMOVE), "PeekMessage: a timer of 60 s is due");
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_TIMER) == WAIT_TIMEOUT, "MsgWaitForMultipleObjects: a timer of 60 s is due");
    /* TIME-12: windows that answered a second ago are not hung */
    CHECK(!IsHungAppWindow(p[SLOW].h), "a window with a message waiting counts as hung");
    CHECK(!IsHungAppWindow(p[BUSY].h), "a window that asked for messages a second ago counts as hung");
    SendMessageW(p[XSENDER].h, WM_NULL, 0, 0);   /* its wait for the other process looks at its time limit */
    Sleep(30);                                   /* (the senders look at theirs every 5 ms) */
    SetEvent(release);
    for (i = 0; i < N; i++) CHECK(!WaitForSingleObject(p[i].thread, 10000), "part %lu hangs", i);
    WaitForSingleObject(pi.hProcess, 10000);
    CHECK(p[SENDER].ok && p[SENDER].r == 7, "SendMessageTimeout: %d, result %lu, error %lu", p[SENDER].ok, (unsigned long)p[SENDER].r, p[SENDER].e);
    CHECK(p[XSENDER].ok && p[XSENDER].r == 7, "to another process: %d, result %lu, error %lu", p[XSENDER].ok, (unsigned long)p[XSENDER].r, p[XSENDER].e);
    CHECK(p[WAITER].r == WAIT_OBJECT_0, "MsgWaitForMultipleObjects: %lu", (unsigned long)p[WAITER].r);
    CHECK(!PeekMessageW(&m, NULL, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE), "a key went past the low-level hook");
    /* timers go on */
    SetTimer(h, 5, 30, NULL);
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 5000, QS_TIMER) == WAIT_OBJECT_0 && PeekMessageW(&m, NULL, WM_TIMER, WM_TIMER, PM_REMOVE) && m.wParam == 5, "no WM_TIMER any more");
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    HWND h = argc > 2 ? (HWND)(ULONG_PTR)strtoull(argv[2], NULL, 10) : NULL;
    int how;
    if (!strcmp(mode, "post")) { SetLastError(0); return PostMessageW(h, FILL, 0, 0) ? -1 : (int)GetLastError(); }
    if (!strcmp(mode, "post7f")) { for (how = 0x7F00; how <= 0x7F03; how++) if (!PostMessageW(h, how, how, 1)) return (int)GetLastError(); return 0; }
    if (!strcmp(mode, "slow") && argc > 4) {
        unsigned long long x;
        DWORD n;
        release = (HANDLE)h;
        entered = (HANDLE)(ULONG_PTR)strtoull(argv[4], NULL, 10);
        x = (ULONG_PTR)window(slow_proc);
        WriteFile((HANDLE)(ULONG_PTR)strtoull(argv[3], NULL, 10), &x, sizeof x, &n, NULL);
        pump_until_released();
        return 0;
    }
    if (!strcmp(mode, "sleep")) test_sleep();
    else {
        test_grow();
        for (how = 0; how < 3; how++) { test_own(how); test_other(how); }
        test_input();
        test_full();
        test_numbers();
        test_destroy();
        test_period();
        test_private();
    }
    if (fails) { printf("test_message_queue_1440: %ld failures\n", fails); return 1; }
    printf("TEST_MESSAGE_QUEUE_1440 OK\n");
    return 0;
}
