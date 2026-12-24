/* Messages sent to another thread (wave 1440: T-B, MSGQ-7). Sleeps are counted (voluntary_ctxt_switches), not milliseconds.
 *   (nothing)  inside one process: a sender sleeps once until it is answered (bug: it woke every 5 ms), and everything that ends
 *              its wait reaches it: the answer, ReplyMessage, a message sent to it, its timeout, a jump out of the window procedure,
 *              the window's end (also refused by a CBT hook), the thread's end (ExitThread, also again in its FLS callback or a
 *              window procedure, TerminateThread, on a fiber), a suspended receiver
 *   xproc      the same to another process: its connection's thread woke every 20 ms; also a sender that gives up, and a killed process
 *   late       under TITANIA_TEST_HOOKS=1: PostMessage to another process's window whose thread is just ending: error 1400, not 1816
 *   ended      under TITANIA_TEST_HOOKS=1 TITANIA_TEST_IO_PAUSE=0,0,0,600: a message sent after an ExitThread in the main thread's FLS
 *              callback, and before the thread counts as ended, is given back then */
#include <windows.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test_hooks.h"
#include "linux_id.h"

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); InterlockedIncrement(&fails); } } while (0)
enum { FEW = 8 };   /* sleeps allowed for one long wait: a few for locks and the loaded computer; 400 ms in slices of 5 ms are 80 */

static unsigned long long sleeps_in(const char *path)
{
    char l[256];
    unsigned long long n = 0;
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    while (fgets(l, sizeof l, f)) if (!strncmp(l, "voluntary_ctxt_switches:", 24)) n = _strtoui64(l + 24, NULL, 10);
    fclose(f);
    return n;
}
/* of the thread that opened f. (Open beforehand: on a loaded computer opening, reading and closing the file slept 6 times itself) */
static unsigned long long my_sleeps(HANDLE f)
{
    char b[8192], *p;
    DWORD n = 0;
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    if (!ReadFile(f, b, sizeof b - 1, &n, NULL)) n = 0;
    b[n] = 0;
    p = strstr(b, "\nvoluntary_ctxt_switches:");
    CHECK(p != NULL, "no count of sleeps, error %lu", GetLastError());
    return p ? _strtoui64(p + 25, NULL, 10) : 0;
}
/* the threads of process pid that answer other processes: how many, and their sleeps together */
static int answering(DWORD pid, unsigned long long *sleeps)
{
    char dir[96], name[200], comm[32];
    WIN32_FIND_DATAA d;
    HANDLE f;
    int n = 0;
    *sleeps = 0;
    snprintf(dir, sizeof dir, "Z:\\proc\\%lu\\task\\*", linux_id(pid));
    if ((f = FindFirstFileA(dir, &d)) == INVALID_HANDLE_VALUE) return -1;
    do {
        FILE *c;
        if (d.cFileName[0] == '.') continue;
        snprintf(name, sizeof name, "Z:\\proc\\%lu\\task\\%s\\comm", linux_id(pid), d.cFileName);
        if (!(c = fopen(name, "r"))) continue;
        if (fgets(comm, sizeof comm, c) && !strncmp(comm, "tt-xmsg", 7)) {
            snprintf(name, sizeof name, "Z:\\proc\\%lu\\task\\%s\\status", linux_id(pid), d.cFileName);
            *sleeps += sleeps_in(name); n++;
        }
        fclose(c);
    } while (FindNextFileA(f, &d));
    FindClose(f);
    return n;
}

/* ==== the receiver ==== */
enum { M_SLEEP = WM_USER + 1, M_DESTROY, M_EXIT, M_PARK, M_OTHER_GOES, M_EXIT_LATER, M_REPLY, M_BACK, M_JUMP, M_FIBER, M_BACK_HERE, M_VALUE, M_COUNT, M_LATE, M_GO, M_FLS, M_FLS_FIBER, M_REFUSED, M_TWO_EXIT, M_TWO_RAISE };
typedef struct {
    HWND h, h2;
    DWORD tid, in_time;
    LONG answered;       /* the sender was back while the receiver handled no message */
} info;
typedef struct { HANDLE t, ready, in, go, back; info *i; char pre[40]; } receiver;
static __thread receiver *me_r;
static jmp_buf out;
static volatile LONG apcs;
static HWND sender_window;

static void CALLBACK fiber_parks(void *p) { SetEvent(((receiver *)p)->in); Sleep(INFINITE); }
static void end_thread(void) { ExitThread(5); }
/* the thread ends, and its FLS callback calls ExitThread once more */
static void WINAPI fls_exits(void *p) { (void)p; ExitThread(6); }
static void CALLBACK end_with_fls(void *p)
{
    receiver *r = p;
    FlsSetValue(FlsAlloc(fls_exits), r);
    SetEvent(r->in);
    WaitForSingleObject(r->go, 4000);
    end_thread();
}
/* raises an exception and goes on after it, by a handler in a frame of its own */
#define GOES_ON 0xE0001440u
EXCEPTION_DISPOSITION __cdecl __attribute__((used)) goes_on(EXCEPTION_RECORD *e, void *frame, CONTEXT *c, void *d)
{ (void)frame; (void)c; (void)d; return e->ExceptionCode == GOES_ON ? ExceptionContinueExecution : ExceptionContinueSearch; }
void __attribute__((used)) raise_it(void) { RaiseException(GOES_ON, 0, 0, NULL); }
#ifdef _WIN64
void raise_handled(void);
__asm__(".text\n\t.seh_proc raise_handled\n\t.globl raise_handled\nraise_handled:\n\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n"
        "\t.seh_handler goes_on, @except\n\tcall raise_it\n\tnop\n\taddq $40, %rsp\n\tret\n\t.seh_endproc\n");
#else
static __attribute__((noinline)) void raise_handled(void)
{
    volatile DWORD frame[2] = { __readfsdword(0), (DWORD)(uintptr_t)goes_on };
    __writefsdword(0, (DWORD)(uintptr_t)frame);
    raise_it();
    __writefsdword(0, frame[0]);
}
#endif
/* Two visible windows, the first active: at the thread's end its procedure may run once more, for the second (h2), which gets active */
static volatile LONG in_end;   /* what it does then: 1 ExitThread, 2 an exception it handles */
static void two_windows(receiver *r, LONG what)
{
    HWND w[2];
    for (int i = 0; i < 2; i++) w[i] = CreateWindowExW(0, L"sent1440", L"two", WS_POPUP | WS_VISIBLE, 10, 10, 50, 50, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetForegroundWindow(w[0]);
    CHECK(w[1] && GetActiveWindow() == w[0], "%p %p, active %p", w[0], w[1], GetActiveWindow());
    r->i->h2 = w[1];
    in_end = what;
}
static HWND window(void);
static volatile HWND refused;
static LRESULT CALLBACK refuses(int code, WPARAM w, LPARAM l)   /* a message to the new window waits; nothing is handled until its sender is back */
{
    receiver *r = me_r;
    if (code != HCBT_CREATEWND) return CallNextHookEx(NULL, code, w, l);
    refused = (HWND)w;
    SetEvent(r->in);
    WaitForSingleObject(r->go, 4000);
    return 1;
}
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    receiver *r = me_r;
    if (in_end && r && h == r->i->h2) {
        if (InterlockedExchange(&in_end, 0) == 1) ExitThread(6);
        raise_handled();
    }
    switch (m) {
    case M_SLEEP: SetEvent(r->in); Sleep((DWORD)w); return 77;
    case M_GO: SetEvent(r->in); WaitForSingleObject(r->go, 4000); return 77;
    case M_VALUE: return (LRESULT)w + 1;
    case M_DESTROY: DestroyWindow(h); Sleep((DWORD)w); return 78;
    case M_EXIT: end_thread(); return 0;
    case M_PARK: SetEvent(r->in); Sleep(INFINITE); return 0;
    case M_OTHER_GOES:   /* the message to h2 waits; h2 goes; nothing is handled until its sender is back */
        SetEvent(r->in);
        WaitForSingleObject(r->go, 4000);
        DestroyWindow(r->i->h2);
        r->i->answered = WaitForSingleObject(r->back, 3000) == WAIT_OBJECT_0;
        return 0;
    case M_EXIT_LATER: SetEvent(r->in); WaitForSingleObject(r->go, 4000); end_thread(); return 0;
    case M_REPLY: ReplyMessage(79); r->i->answered = WaitForSingleObject(r->back, 3000) == WAIT_OBJECT_0; return 80;
    case M_BACK: {
        DWORD_PTR v = 0;
        LRESULT ok = SendMessageTimeoutW((HWND)l, M_BACK_HERE, 5, 0, SMTO_NORMAL, (UINT)w, &v);
        return ok ? (LRESULT)v : -(LRESULT)GetLastError();
    }
    case M_BACK_HERE: return (LRESULT)w * 100;
    case M_JUMP: longjmp(out, 1);
    case M_FIBER: ConvertThreadToFiber(NULL); SwitchToFiber(CreateFiber(0, fiber_parks, r)); return 0;
    case M_FLS: end_with_fls(r); return 0;
    case M_FLS_FIBER: ConvertThreadToFiber(NULL); SwitchToFiber(CreateFiber(0, end_with_fls, r)); return 0;
    case M_TWO_EXIT: two_windows(r, 1); SetEvent(r->in); WaitForSingleObject(r->go, 4000); end_thread(); return 0;
    case M_TWO_RAISE: two_windows(r, 2); end_with_fls(r); return 0;
    case M_REFUSED: {
        HHOOK hook = SetWindowsHookExW(WH_CBT, refuses, NULL, GetCurrentThreadId());
        HWND made = window();
        UnhookWindowsHookEx(hook);
        r->i->answered = WaitForSingleObject(r->back, 3000) == WAIT_OBJECT_0;
        return made == NULL;
    }
    case M_COUNT: {   /* the sleeps of the threads that answer other processes while this message runs */
        unsigned long long a, b;
        int n = answering(GetCurrentProcessId(), &a);
        Sleep((DWORD)w);
        if (answering(GetCurrentProcessId(), &b) != n || n < 1) return -1;
        return (LRESULT)(b - a);
    }
    case M_LATE: {
        INT_PTR (WINAPI *hook)(int, HWND, const void *, UINT, void *, UINT, UINT_PTR, UINT_PTR) = (void *)GetProcAddress(GetModuleHandleW(L"user32"), "TitaniaXmTest");
        if (hook) hook(17, NULL, NULL, 0, NULL, 0, 1, 0);
        SetEvent(r->in);
        for (int i = 0; hook && i < 3000 && hook(17, NULL, NULL, 0, NULL, 0, 0, 0) != 2; i++) Sleep(1);
        PostQuitMessage(0);   /* the thread ends while the post is between the window and its queue */
        return hook != NULL;
    }
    }
    return DefWindowProcW(h, m, w, l);
}
static HWND window(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"sent1440";
    RegisterClassW(&wc);
    return CreateWindowExW(0, L"sent1440", L"sent", WS_POPUP, 0, 0, 10, 10, HWND_MESSAGE, NULL, wc.hInstance, NULL);
}
static DWORD WINAPI receives(void *p)
{
    MSG m;
    me_r = p;
    me_r->i->h = window(); me_r->i->h2 = window(); me_r->i->tid = GetCurrentThreadId();
    SetEvent(me_r->ready);
    if (setjmp(out)) SetEvent(me_r->in);   /* M_JUMP: the thread goes on */
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
    return 0;
}
static HANDLE event(const char *pre, const char *what) { char n[80]; snprintf(n, sizeof n, "%s.%s", pre, what); return CreateEventA(NULL, FALSE, FALSE, n); }
static void open_receiver(receiver *r, const char *pre)
{
    memset(r, 0, sizeof *r);
    snprintf(r->pre, sizeof r->pre, "%s", pre);
    r->ready = event(pre, "ready"); r->in = event(pre, "in"); r->go = event(pre, "go"); r->back = event(pre, "back");
    char n[80]; snprintf(n, sizeof n, "%s.map", pre);
    r->i = MapViewOfFile(CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, n), FILE_MAP_ALL_ACCESS, 0, 0, 0);
}
/* child: NULL: its thread runs in this process, else in a new one: "child" (whose main thread sleeps), "childmain" (its main thread) */
static void start_child(receiver *r, const char *child)
{
    static int no;
    char pre[40];
    snprintf(pre, sizeof pre, "sent1440.%lu.%d", GetCurrentProcessId(), no++);
    open_receiver(r, pre);
    if (!child) r->t = CreateThread(NULL, 0, receives, r, 0, NULL);
    else {
        char exe[MAX_PATH], cmd[MAX_PATH + 80];
        STARTUPINFOA si = { sizeof si };
        PROCESS_INFORMATION pi = { 0 };
        GetModuleFileNameA(NULL, exe, sizeof exe);
        snprintf(cmd, sizeof cmd, "\"%s\" %s %s", exe, child, pre);
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "error %lu", GetLastError());
        CloseHandle(pi.hThread);
        r->t = pi.hProcess;
    }
    CHECK(WaitForSingleObject(r->ready, 4000) == WAIT_OBJECT_0 && r->i->h && r->i->h2, "no receiver");
}
static void start(receiver *r, BOOL here) { start_child(r, here ? NULL : "child"); }

/* ==== the sender ==== */
typedef struct { LRESULT r; DWORD_PTR v; DWORD e, ms; unsigned long long slept; } sent;
static sent sends(HWND h, UINT m, WPARAM w, LPARAM l, UINT flags, UINT timeout)
{
    sent s = { 0 };
    HANDLE f = CreateFileA("Z:\\proc\\thread-self\\status", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    unsigned long long before = my_sleeps(f);
    DWORD t = GetTickCount();
    SetLastError(0xDEAD);
    if (timeout == INFINITE) s.r = (s.v = (DWORD_PTR)SendMessageW(h, m, w, l)) != 0;
    else s.r = SendMessageTimeoutW(h, m, w, l, flags, timeout, &s.v);
    s.e = GetLastError();
    s.ms = GetTickCount() - t;
    s.slept = my_sleeps(f) - before;
    CloseHandle(f);
    return s;
}
/* sends from a thread of its own */
typedef struct { HWND h; UINT m; WPARAM w; LPARAM l; UINT flags, timeout; sent s; HANDLE done; } job;
static DWORD WINAPI job_run(void *p) { job *j = p; j->s = sends(j->h, j->m, j->w, j->l, j->flags, j->timeout); if (j->done) SetEvent(j->done); return 0; }
static HANDLE begin(job *j, HWND h, UINT m, WPARAM w, UINT flags, UINT timeout, HANDLE done)
{
    *j = (job){ .h = h, .m = m, .w = w, .flags = flags, .timeout = timeout, .done = done };
    return CreateThread(NULL, 0, job_run, j, 0, NULL);
}
static void joined(HANDLE t, const char *what) { if (WaitForSingleObject(t, 3000)) { printf("FAIL: %s: the sender hangs\n", what); fflush(stdout); TerminateProcess(GetCurrentProcess(), 1); } CloseHandle(t); }
#define GONE(s, what) CHECK(!(s).r && (s).e == ERROR_INVALID_WINDOW_HANDLE && (s).ms < 1000, "%s: %ld, error %lu, %lu ms", what, (long)(s).r, (s).e, (s).ms)
#define QUIET(s, what) CHECK((s).slept <= FEW, "%s: slept %llu times in %lu ms", what, (s).slept, (s).ms)

/* a handle is its low 32 bits; what a 64-bit program keeps above them does not count */
static HWND odd(HWND h) { return sizeof(void *) == 8 ? (HWND)((ULONG_PTR)h | (ULONG_PTR)0xFFFFFFFFu << 16 << 16) : h; }
static void CALLBACK apc(ULONG_PTR p) { (void)p; InterlockedIncrement(&apcs); }
static DWORD WINAPI queues_apc(void *p) { Sleep(50); QueueUserAPC(apc, p, 0); return 0; }
static DWORD WINAPI resumes(void *p) { receiver *r = p; WaitForSingleObject(r->in, 3000); SuspendThread(r->t); SetEvent(r->go); Sleep(250); ResumeThread(r->t); return 0; }

static void test_here(void)
{
    receiver r;
    sent s;
    job j;
    HANDLE t, me;
    start(&r, TRUE);
    HWND h = r.i->h;
    /* one sleep per wait */
    s = sends(h, M_SLEEP, 400, 0, 0, INFINITE);
    CHECK(s.v == 77, "%ld", (long)s.v); QUIET(s, "SendMessage");
    s = sends(h, M_SLEEP, 200, 0, SMTO_BLOCK | SMTO_ABORTIFHUNG, 3000);
    CHECK(s.r && s.v == 77, "%ld error %lu", (long)s.v, s.e); QUIET(s, "SMTO_BLOCK | SMTO_ABORTIFHUNG");
    s = sends(h, M_SLEEP, 200, 0, SMTO_NOTIMEOUTIFNOTHUNG, 20);
    CHECK(s.r && s.v == 77, "%ld error %lu", (long)s.v, s.e); QUIET(s, "SMTO_NOTIMEOUTIFNOTHUNG");
    s = sends(h, M_GO, 0, 0, SMTO_NORMAL, 200);   /* (not answered before the sender is back) */
    CHECK(!s.r && s.e == ERROR_TIMEOUT && s.ms >= 185 && s.ms < 2000, "error %lu after %lu ms", s.e, s.ms); QUIET(s, "a timeout");
    SetEvent(r.go);
    s = sends(odd(h), M_SLEEP, 50, 0, 0, INFINITE);
    CHECK(s.v == 77, "%ld error %lu", (long)s.v, s.e);
    /* an APC neither ends the wait nor runs in it */
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &me, 0, FALSE, DUPLICATE_SAME_ACCESS);
    t = CreateThread(NULL, 0, queues_apc, me, 0, NULL);
    s = sends(h, M_SLEEP, 200, 0, 0, INFINITE);
    CHECK(s.v == 77 && !apcs, "%ld, %ld APCs", (long)s.v, apcs); QUIET(s, "an APC");
    WaitForSingleObject(t, 2000); CloseHandle(t);
    SleepEx(0, TRUE);
    CHECK(apcs == 1, "%ld", apcs);
    /* a suspended receiver */
    ResetEvent(r.in);
    t = CreateThread(NULL, 0, resumes, &r, 0, NULL);
    s = sends(h, M_GO, 0, 0, 0, INFINITE);
    CHECK(s.v == 77 && s.ms >= 200, "%ld after %lu ms", (long)s.v, s.ms); QUIET(s, "a suspended receiver");
    WaitForSingleObject(t, 2000); CloseHandle(t);
    /* a message back: handled in the wait, not with SMTO_BLOCK */
    s = sends(h, M_BACK, 2000, (LPARAM)sender_window, 0, INFINITE);
    CHECK(s.v == 500 && s.ms < 1000, "%ld after %lu ms", (long)s.v, s.ms);
    s = sends(h, M_BACK, 60, (LPARAM)sender_window, SMTO_BLOCK, 3000);
    CHECK(s.r && (LONG_PTR)s.v == -ERROR_TIMEOUT, "%ld", (long)s.v);
    /* ReplyMessage: the sender is back while the procedure still runs */
    joined(begin(&j, h, M_REPLY, 0, 0, INFINITE, r.back), "ReplyMessage");
    CHECK(j.s.v == 79, "%ld", (long)j.s.v);
    s = sends(h, M_VALUE, 1, 0, 0, INFINITE);
    CHECK(s.v == 2 && r.i->answered, "%ld, %ld", (long)s.v, r.i->answered);
    /* the window goes before its message is handled: the receiver handles nothing until the sender is back */
    ResetEvent(r.in);
    SendNotifyMessageW(h, M_OTHER_GOES, 0, 0);
    WaitForSingleObject(r.in, 3000);
    t = begin(&j, odd(r.i->h2), M_VALUE, 1, SMTO_NORMAL, 3500, r.back);
    Sleep(60);   /* (the sender sleeps by now; not: the test is green all the same) */
    SetEvent(r.go);
    joined(t, "the window goes");
    GONE(j.s, "the window goes");
    s = sends(h, M_VALUE, 1, 0, 0, INFINITE);
    CHECK(s.v == 2 && r.i->answered, "%ld, %ld", (long)s.v, r.i->answered);
    /* the same for a window that a CBT hook refuses */
    ResetEvent(r.in);
    SendNotifyMessageW(h, M_REFUSED, 0, 0);
    CHECK(!WaitForSingleObject(r.in, 3000) && refused, "HCBT_CREATEWND");
    t = begin(&j, refused, M_VALUE, 1, SMTO_NORMAL, 3500, r.back);
    Sleep(60);   /* (as above) */
    SetEvent(r.go);
    joined(t, "a hook refuses the window");
    GONE(j.s, "a hook refuses the window");
    s = sends(h, M_VALUE, 1, 0, 0, INFINITE);
    CHECK(s.v == 2 && r.i->answered, "%ld, %ld", (long)s.v, r.i->answered);
    /* a jump out of the procedure answers 0 */
    ResetEvent(r.in);
    s = sends(h, M_JUMP, 0, 0, SMTO_NORMAL, 3000);
    CHECK(s.r == 1 && !s.v && s.ms < 1000, "%ld, %ld after %lu ms", (long)s.r, (long)s.v, s.ms);
    CHECK(!WaitForSingleObject(r.in, 2000), "the jump");
    /* the procedure destroys its own window and goes on */
    s = sends(h, M_DESTROY, 50, 0, 0, INFINITE);
    CHECK(s.v == 78, "%ld", (long)s.v);
    PostThreadMessageW(r.i->tid, WM_QUIT, 0, 0);
    CHECK(!WaitForSingleObject(r.t, 2000), "no end");
}
/* the thread ends; how: M_EXIT in the procedure, M_EXIT_LATER, M_FLS, M_FLS_FIBER and M_TWO_* with another message waiting, M_PARK and M_FIBER by TerminateThread */
static void test_end(UINT how, BOOL queued, UINT flags)
{
    receiver r;
    job a, b;
    HANDLE ta, tb = NULL;
    char what[60];
    snprintf(what, sizeof what, "the thread ends (%u, %d, %u)", how - WM_USER, queued, flags);
    start(&r, TRUE);
    ta = begin(&a, r.i->h, how, 0, flags, flags ? 3500 : INFINITE, NULL);
    if (how != M_EXIT) CHECK(!WaitForSingleObject(r.in, 3000), "%s", what);
    if (queued) { tb = begin(&b, r.i->h2, M_VALUE, 1, SMTO_NORMAL, 3500, NULL); Sleep(40); }
    if (how != M_EXIT && how != M_PARK && how != M_FIBER) SetEvent(r.go);
    if (how == M_PARK || how == M_FIBER) CHECK(TerminateThread(r.t, 6), "error %lu", GetLastError());
    joined(ta, what); GONE(a.s, what); QUIET(a.s, what);
    if (tb) { joined(tb, what); GONE(b.s, what); }
    CHECK(!WaitForSingleObject(r.t, 2000), "%s", what);
    sent s = sends(r.i->h2, M_VALUE, 1, 0, SMTO_NORMAL, 2000);   /* the window of a thread that has ended */
    GONE(s, what);
}
/* a started message with a pointer outlasts its timeout; the thread ends in it */
static LRESULT CALLBACK text_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_SETTEXT) { Sleep(600); if (!lstrcmpW((WCHAR *)l, L"end")) end_thread(); return 1; }
    return DefWindowProcW(h, m, w, l);
}
static void test_pointer(void)
{
    receiver r;
    start(&r, TRUE);
    SetWindowLongPtrW(r.i->h, GWLP_WNDPROC, (LONG_PTR)text_proc);
    sent s = sends(r.i->h, WM_SETTEXT, 0, (LPARAM)L"stay", SMTO_BLOCK, 50);
    CHECK(!s.r && s.e == ERROR_TIMEOUT, "%ld error %lu", (long)s.r, s.e); QUIET(s, "a late pointer message");
    s = sends(r.i->h, WM_SETTEXT, 0, (LPARAM)L"end", SMTO_NORMAL, 50);
    CHECK(!s.r && s.e == ERROR_TIMEOUT && s.ms < 2000, "%ld error %lu, %lu ms", (long)s.r, s.e, s.ms); QUIET(s, "a late pointer message, the thread ends");
}

/* ==== another process ==== */
static void test_other(void)
{
    receiver r, r2;
    sent s;
    job a, b;
    HANDLE t;
    unsigned long long n;
    DWORD pid;
    start(&r, FALSE);
    HWND h = r.i->h;
    GetWindowThreadProcessId(h, &pid);
    CHECK(sends(h, M_VALUE, 1, 0, 0, INFINITE).v == 2, "the first message");
    s = sends(h, M_COUNT, 1300, 0, 0, INFINITE);   /* (past the second after which the connection's thread waits another way) */
    CHECK((LRESULT)s.v >= 0 && (LRESULT)s.v <= FEW, "the connection's thread slept %ld times", (long)(LRESULT)s.v); QUIET(s, "another process's window");
    CHECK(sends(h, M_VALUE, 5, 0, 0, INFINITE).v == 6, "a message after a long one");
    s = sends(h, M_BACK, 2000, (LPARAM)sender_window, 0, INFINITE);
    CHECK(s.v == 500 && s.ms < 1000, "%ld after %lu ms", (long)s.v, s.ms);
    /* the sender gives up: its connection goes, although the message still runs */
    s = sends(h, M_GO, 0, 0, SMTO_NORMAL, 80);   /* (runs until the connection is seen to be gone) */
    CHECK(!s.r && s.e == ERROR_TIMEOUT, "%ld error %lu", (long)s.r, s.e); QUIET(s, "a timeout, another process's window");
    DWORD t0 = GetTickCount();
    while (answering(pid, &n) > 0 && GetTickCount() - t0 < 2000) Sleep(5);
    CHECK(GetTickCount() - t0 < 900 /* (the look once a second comes after 1000) */, "the connection went after %lu ms", GetTickCount() - t0);
    SetEvent(r.go);
    CHECK(sends(h, M_VALUE, 6, 0, 0, INFINITE).v == 7, "a message after a timeout");
    /* the window goes before its message is handled */
    ResetEvent(r.in);
    SendNotifyMessageW(h, M_OTHER_GOES, 0, 0);
    WaitForSingleObject(r.in, 3000);
    t = begin(&a, r.i->h2, M_VALUE, 1, SMTO_NORMAL, 3500, r.back);
    Sleep(60);
    SetEvent(r.go);
    joined(t, "the window of another process goes");
    GONE(a.s, "the window of another process goes");
    CHECK(sends(h, M_VALUE, 1, 0, 0, INFINITE).v == 2 && r.i->answered, "%ld", r.i->answered);
    /* the thread ends in the message; the process goes on */
    s = sends(h, M_EXIT, 0, 0, SMTO_NORMAL, 3500);
    GONE(s, "the thread of another process ends");
    CHECK(WaitForSingleObject(r.t, 0) == WAIT_TIMEOUT, "the process ended, too");
    TerminateProcess(r.t, 0);
    /* its main thread ends, with an ExitThread in its FLS callback; the process goes on */
    start_child(&r2, "childmain");
    t = begin(&a, r2.i->h, M_FLS, 0, SMTO_NORMAL, 3500, NULL);
    CHECK(!WaitForSingleObject(r2.in, 3000), "M_FLS");
    HANDLE tb = begin(&b, r2.i->h2, M_VALUE, 1, SMTO_NORMAL, 3500, NULL);
    Sleep(60);
    SetEvent(r2.go);
    joined(t, "the main thread ends"); GONE(a.s, "the main thread ends");
    joined(tb, "the main thread ends, waiting"); GONE(b.s, "the main thread ends, waiting");
    CHECK(WaitForSingleObject(r2.t, 0) == WAIT_TIMEOUT, "the process ended, too");
    TerminateProcess(r2.t, 0);
    /* the process is killed in the message */
    start(&r2, FALSE);
    t = begin(&a, r2.i->h, M_PARK, 0, SMTO_NORMAL, 3500, NULL);
    CHECK(!WaitForSingleObject(r2.in, 3000), "M_PARK");
    TerminateProcess(r2.t, 9);
    joined(t, "the process is killed");
    GONE(a.s, "the process is killed");
}
static void test_late(void)
{
    receiver r;
    start(&r, FALSE);
    SendNotifyMessageW(r.i->h, M_LATE, 0, 0);
    CHECK(!WaitForSingleObject(r.in, 3000), "M_LATE");
    SetLastError(0xDEAD);
    BOOL ok = PostMessageW(r.i->h2, WM_USER, 0, 0);
    DWORD e = GetLastError();
    CHECK(!ok && e == ERROR_INVALID_WINDOW_HANDLE, "%d, error %lu", ok, e);
    TerminateProcess(r.t, 0);
}

static HWND ending;
static HANDLE jumps;
static void WINAPI fls_tells(void *p) { (void)p; SetEvent(jumps); ExitThread(6); }
static DWORD WINAPI sends_late(void *p)
{
    job j;
    (void)p;
    CHECK(!WaitForSingleObject(jumps, 3000), "no FLS callback");
    Sleep(100);   /* (the thread is in the pause of 600 ms by now, its own senders are given back; not: the test is green all the same) */
    joined(begin(&j, ending, M_VALUE, 1, 0, INFINITE, NULL), "a message before the thread counts as ended");
    GONE(j.s, "a message before the thread counts as ended");
    if (!fails) printf("TEST_SENT_MESSAGES_1440 ended OK\n");
    fflush(stdout);
    ExitProcess(fails != 0);
}
static void test_ended(void)   /* (does not return) */
{
    ending = window();
    jumps = CreateEventW(NULL, FALSE, FALSE, NULL);
    FlsSetValue(FlsAlloc(fls_tells), &ending);
    CloseHandle(CreateThread(NULL, 0, sends_late, NULL, 0, NULL));
    end_thread();
}
static DWORD WINAPI sleeps(void *p) { (void)p; Sleep(8000); return 0; }
int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    if (!strcmp(mode, "child")) {
        receiver r;
        open_receiver(&r, argv[2]);
        CreateThread(NULL, 0, receives, &r, 0, NULL);
        Sleep(8000);
        return 0;
    }
    if (!strcmp(mode, "childmain")) {
        receiver r;
        open_receiver(&r, argv[2]);
        CreateThread(NULL, 0, sleeps, NULL, 0, NULL);
        return (int)receives(&r);
    }
    sender_window = window();
    if (!strcmp(mode, "xproc")) test_other();
    else if (!strcmp(mode, "late") || !strcmp(mode, "ended")) {
        if (!test_hooks_on()) { printf("FAIL: needs TITANIA_TEST_HOOKS=1\n"); return 1; }
        if (!strcmp(mode, "ended")) test_ended();
        test_late();
    } else {
        test_here();
        test_pointer();
        test_end(M_EXIT, FALSE, 0);
        test_end(M_EXIT_LATER, TRUE, SMTO_BLOCK);
        test_end(M_FLS, TRUE, SMTO_NORMAL);
        test_end(M_FLS_FIBER, TRUE, SMTO_BLOCK);
        test_end(M_PARK, TRUE, 0);
        test_end(M_PARK, TRUE, SMTO_BLOCK);
        test_end(M_FIBER, FALSE, 0);
        test_end(M_TWO_EXIT, TRUE, 0);
        test_end(M_TWO_RAISE, TRUE, 0);
    }
    if (fails) { printf("%ld failures\n", fails); return 1; }
    printf("TEST_SENT_MESSAGES_1440 %sOK\n", *mode ? strcat(strcpy((char[16]){ 0 }, mode), " ") : "");
    return 0;
}
