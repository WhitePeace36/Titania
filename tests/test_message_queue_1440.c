/* The message queue of a thread (wave 1440: SCALE-3, TIME-12, TIME-13, TIME-14).
 *   (nothing)  how many posted messages it takes (recorded on Windows 11 26100, question 220: 10000 by PostMessage and
 *              PostThreadMessage together, then 0 with ERROR_NOT_ENOUGH_QUOTA; a key from SendInput still arrives), their order,
 *              input beside them, a full input part, message numbers of the program's own, and the period of SetTimer
 *   sleep      under TITANIA_TEST_SUSPEND_OFFSET_MS=120000@2000: the PC "slept" two minutes while messages, hooks and timers
 *              waited: the time asleep counts for none of them */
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
    /* far more input than anybody waits for: the old WM_MOUSEMOVE makes room for a key, no key is lost */
    drain();
    mouse_event(MOUSEEVENTF_MOVE, 1, 1, 0, 0);
    for (n = 0; n < 4095; n++) send_key('A', 0);
    CHECK((n = count(WM_KEYFIRST, WM_KEYLAST)) == 4095, "%d keys of 4095", n);
    CHECK((n = count(WM_MOUSEMOVE, WM_MOUSEMOVE)) == 0, "%d WM_MOUSEMOVE", n);
    send_key('A', 1);
    drain();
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
/* The next tick is a period after the last one was due, not after it was taken; several missed ones are one message. The queue gives
 * timers in the order they are due, so the order tells the due times, without a clock: A 300 ms, C 650, B 240. A is taken at 400: due
 * again at 600, before C (bug: at 700, behind it). */
static void test_period(void)
{
    HWND ac = window(DefWindowProcW), b = window(DefWindowProcW);
    char order[8] = "";
    MSG m;
    int n = 0;
    drain();
    SetTimer(ac, 'A', 300, NULL); SetTimer(b, 'B', 240, NULL); SetTimer(ac, 'C', 650, NULL);
    Sleep(400);
    CHECK(PeekMessageW(&m, ac, WM_TIMER, WM_TIMER, PM_REMOVE) && m.wParam == 'A', "A did not come");
    Sleep(370);
    while (n < 7 && PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) if (m.message == WM_TIMER) order[n++] = (char)m.wParam;
    CHECK(!strcmp(order, "BAC"), "order '%s'", order);
    KillTimer(ac, 'A'); KillTimer(b, 'B'); KillTimer(ac, 'C');
    DestroyWindow(ac); DestroyWindow(b);
}

/* ==== the PC slept ==== */
static ULONGLONG t0;
static BOOL slept(void) { return GetTickCount64() - t0 > 60000; }
static HANDLE release;   /* the checks are done: everybody answers */
static LRESULT CALLBACK slow_proc(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_APP) { WaitForSingleObject(release, 10000); return 7; } return DefWindowProcW(h, m, w, l); }
struct part { DWORD (WINAPI *fn)(void *); HANDLE ready, thread; HWND h; HWND to; volatile BOOL ok; volatile DWORD_PTR r; volatile DWORD e; };
static void pump_until_released(void) { MSG m; while (MsgWaitForMultipleObjects(1, &release, FALSE, 10000, QS_ALLINPUT) == 1) while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }
static DWORD WINAPI slow_window(void *p) { struct part *s = p; s->h = window(slow_proc); drain(); SetEvent(s->ready); pump_until_released(); drain(); return 0; }
/* looked for messages a moment ago, then works */
static DWORD WINAPI busy_window(void *p) { struct part *s = p; s->h = window(DefWindowProcW); drain(); SetEvent(s->ready); WaitForSingleObject(release, 10000); return 0; }
static DWORD WINAPI sender(void *p)
{
    struct part *s = p;
    DWORD_PTR r = 0;
    s->h = window(DefWindowProcW); drain();
    SetEvent(s->ready);
    SetLastError(0);
    s->ok = SendMessageTimeoutW(s->to, WM_APP, 0, 0, SMTO_NORMAL, 5000, &r) != 0; s->e = GetLastError(); s->r = r;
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
    s->r = MsgWaitForMultipleObjects(1, &release, FALSE, 5000, QS_KEY);
    return 0;
}
static LRESULT CALLBACK ll_proc(int code, WPARAM w, LPARAM l) { if (code == HC_ACTION && ((KBDLLHOOKSTRUCT *)l)->vkCode == 'B') { Sleep(100); return 1; } return CallNextHookEx(NULL, code, w, l); }
static DWORD WINAPI ll_thread(void *p) { struct part *s = p; HHOOK h = SetWindowsHookExW(WH_KEYBOARD_LL, ll_proc, GetModuleHandleW(NULL), 0); s->ok = h != NULL; drain(); SetEvent(s->ready); pump_until_released(); UnhookWindowsHookEx(h); return 0; }
static DWORD WINAPI typist(void *p) { struct part *s = p; SetEvent(s->ready); while (!slept()) { send_key('B', s->r & 1); s->r++; } return 0; }
static void test_sleep(void)
{
    enum { SLOW, BUSY, SENDER, XSENDER, WAITER, LL, TYPIST, N };
    static struct part p[N] = { { slow_window }, { busy_window }, { sender }, { sender }, { waiter }, { ll_thread }, { typist } };
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd, wr;
    PROCESS_INFORMATION pi;
    unsigned long long xh = 0;
    HWND h;
    char arg[80];
    DWORD n, i, tid;
    MSG m;
    t0 = GetTickCount64();
    release = CreateEventW(&sa, TRUE, FALSE, NULL);
    CreatePipe(&rd, &wr, &sa, 0);
    sprintf(arg, "slow %llu %llu", (unsigned long long)(ULONG_PTR)release, (unsigned long long)(ULONG_PTR)wr);
    CHECK(!child(arg, FALSE, &pi), "no process");
    CloseHandle(wr);
    CHECK(ReadFile(rd, &xh, sizeof xh, &n, NULL) && n == sizeof xh, "no window in the other process");
    h = window(DefWindowProcW);
    for (i = 0; i < N; i++) {
        if (i == TYPIST) { SetForegroundWindow(h); SetFocus(h); drain(); }
        p[i].to = i == SENDER ? p[SLOW].h : (HWND)(ULONG_PTR)xh;
        p[i].ready = CreateEventW(NULL, FALSE, FALSE, NULL);
        p[i].thread = CreateThread(NULL, 0, p[i].fn, &p[i], 0, &tid);
        WaitForSingleObject(p[i].ready, 5000);
    }
    CHECK(SetTimer(NULL, 0, 60000, NULL), "SetTimer");
    SendNotifyMessageW(p[SLOW].h, WM_NULL, 0, 0);   /* waits behind WM_APP */
    CHECK(!slept(), "too late: the PC slept before everything waited");
    while (!slept() && GetTickCount64() - t0 < 10000) Sleep(1);
    CHECK(slept(), "TITANIA_TEST_SUSPEND_OFFSET_MS=120000@2000 is not set");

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
    CHECK(p[SENDER].ok && p[SENDER].r == 7, "SendMessageTimeout(5000): %d, result %lu, error %lu", p[SENDER].ok, (unsigned long)p[SENDER].r, p[SENDER].e);
    CHECK(p[XSENDER].ok && p[XSENDER].r == 7, "to another process: %d, result %lu, error %lu", p[XSENDER].ok, (unsigned long)p[XSENDER].r, p[XSENDER].e);
    CHECK(p[WAITER].r == WAIT_OBJECT_0, "MsgWaitForMultipleObjects(5000): %lu", (unsigned long)p[WAITER].r);
    CHECK(p[LL].ok && p[TYPIST].r > 1, "hook %d, %lu keys", p[LL].ok, (unsigned long)p[TYPIST].r);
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
    if (!strcmp(mode, "slow") && argc > 3) {
        unsigned long long x;
        DWORD n;
        release = (HANDLE)h;
        x = (ULONG_PTR)window(slow_proc);
        WriteFile((HANDLE)(ULONG_PTR)strtoull(argv[3], NULL, 10), &x, sizeof x, &n, NULL);
        pump_until_released();
        return 0;
    }
    if (!strcmp(mode, "sleep")) test_sleep();
    else {
        for (how = 0; how < 3; how++) { test_own(how); test_other(how); }
        test_input();
        test_destroy();
        test_period();
        test_private();
    }
    if (fails) { printf("test_message_queue_1440: %ld failures\n", fails); return 1; }
    printf("TEST_MESSAGE_QUEUE_1440 OK\n");
    return 0;
}
