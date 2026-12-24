/*
 * Completion ports and threads that end or are stopped (wave 1440).
 *
 *  wait     a thread that waits in a port is ended: the next packet goes to the next waiting thread or into the queue, a packet
 *           the ended thread had been handed and had not taken goes back to the head of the queue (IOJ-2; bug: they went into
 *           the ended thread's stack). The same after ExitThread and SwitchToFiber in an APC, and after SetThreadContext.
 *  raw      (x64) a thread that waits by a "syscall" of its own is moved by SetThreadContext, waits again and ends (PTR2-2; bug: the
 *           wait it was taken out of stayed listed, the new one lay in its place and the end of the thread never came).
 *           Windows goes on waiting: at the new place only when the wait is over, the event or packet used up (recorded on Win11 26100
 *           x64, run29 sweep460 q1440.context.{NtWaitForSingleObject,NtRemoveIoCompletion}.own_syscall_instruction.set_once:
 *           "after 0.2 s at the new place=0 | the wait is over: at the new place=1 ended=1 the event is still set=0").
 *           A thread moved on a fiber that an APC in such a wait has switched to: the wait goes on (PTR3-1; bug: it ended with 102h).
 *  packet   a thread is ended while it associates a wait completion packet with an object that is signalled: the packet can be
 *           cancelled and associated again (IOJ-12; bug: both calls never came back). A thread ended while its post wakes who
 *           waits for the port object: that one wakes up (bug: it slept on). The same for the last CloseHandle (PTR2-1).
 *  alpc     a message for an ALPC port that is associated with a completion port posts a packet with the key (IOJ-13; bug: never)
 *           Class 1 of NtAlpcSetInformation is not the association (IOJ-15). Recorded on Win11 26100 (own-tests/classified.tsv 21134,
 *           21135): only class 1 with 16 bytes on an unconnected connection port, x64. Not recorded: x86, and every answer of class 2.
 *  stop     TITANIA_TEST_IO_PAUSE place 12 (src/iocp.cpp): a thread is ended between handing a packet to a waiting thread and
 *           waking it: that one gets its packet all the same (PORTR-6; bug: it slept on). The same for the last CloseHandle.
 */
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
#define SOON 5000

static HANDLE port;
static int (WINAPI *queued)(HANDLE);
static BOOL (WINAPI *hold_object)(HANDLE, LONG *, LONG *);
static LONG (WINAPI *remove_nt)(HANDLE, ULONG_PTR *, void **, IO_STATUS_BLOCK *, LARGE_INTEGER *);

/* until t waits (without the hook: long enough) */
static void until_waiting(HANDLE t)
{
    if (!queued || queued(t) < 0) { Sleep(100); return; }
    DWORD end = GetTickCount() + SOON;
    while (!queued(t) && (int)(end - GetTickCount()) > 0) Sleep(1);
    CHECK(queued(t) == 1, "the thread does not wait");
}
static void post(ULONG_PTR key) { CHECK(PostQueuedCompletionStatus(port, 7, key, NULL), "post: %lu", GetLastError()); }
/* the key of the packet that is there; 0: none */
static ULONG_PTR get(DWORD ms)
{
    DWORD n = 0; ULONG_PTR k = 0; OVERLAPPED *ov = NULL;
    return GetQueuedCompletionStatus(port, &n, &k, &ov, ms) && n == 7 ? k : 0;
}

/* ---- wait */
enum { GET, GET_EX, GET_NT, WAYS };
struct waiting { int way; ULONG_PTR key; HANDLE t; DWORD err; };
static DWORD WINAPI waiting(void *p)
{
    struct waiting *w = p;
    DWORD n; OVERLAPPED *ov; OVERLAPPED_ENTRY e[2]; ULONG got; IO_STATUS_BLOCK io; void *ctx;
    BOOL ok = FALSE;
    ULONG_PTR key = 0;
    if (w->way == GET) ok = GetQueuedCompletionStatus(port, &n, &key, &ov, INFINITE);
    else if (w->way == GET_EX) { ok = GetQueuedCompletionStatusEx(port, e, 2, &got, INFINITE, TRUE); if (ok) key = e[0].lpCompletionKey; }
    else ok = remove_nt(port, &key, &ctx, &io, NULL) == 0;
    w->err = ok ? 0 : GetLastError();
    w->key = key;
    return 0;
}
static void start(struct waiting *w, int way)
{
    memset(w, 0, sizeof *w);
    w->way = way;
    w->t = CreateThread(NULL, 0, waiting, w, 0, NULL);
    CHECK(w->t != NULL, "CreateThread: %lu", GetLastError());
    until_waiting(w->t);
}
static void end(struct waiting *w)
{
    CHECK(TerminateThread(w->t, 3), "TerminateThread: %lu", GetLastError());
    CHECK(WaitForSingleObject(w->t, SOON) == WAIT_OBJECT_0, "the thread did not end");
    CloseHandle(w->t);
}
static void done(struct waiting *w, ULONG_PTR key)
{
    CHECK(WaitForSingleObject(w->t, SOON) == WAIT_OBJECT_0, "the thread with packet %lu waits on", (unsigned long)key);
    CHECK(w->key == key, "got %lu, want %lu", (unsigned long)w->key, (unsigned long)key);
    CloseHandle(w->t);
}
static void test_terminated(void)
{
    struct waiting a, b, c;
    for (int way = 0; way < WAYS; way++) {
        start(&a, way); end(&a);
        post(1); post(2);
        ULONG_PTR k = get(0), l = get(0);
        CHECK(k == 1 && l == 2, "way %d, the packets after the end: %lu %lu", way, (unsigned long)k, (unsigned long)l);
        while (get(0)) { }

        /* the next one gets it: the ended thread came last, or stands between the others */
        start(&a, way); start(&b, way); end(&b);
        post(3); done(&a, 3);
        start(&a, way); start(&b, way); start(&c, way); end(&b);
        post(4); done(&c, 4);
        post(5); done(&a, 5);

        /* handed over, not taken: the thread was stopped */
        start(&a, way);
        CHECK(SuspendThread(a.t) == 0, "SuspendThread: %lu", GetLastError());
        post(6); post(7); post(8);
        end(&a);
        ULONG_PTR m = 0;
        k = get(0); l = get(0); m = get(0);
        CHECK(k == 6 && l == 7 && m == 8, "way %d, the packet a stopped thread had: %lu %lu %lu", way, (unsigned long)k, (unsigned long)l, (unsigned long)m);
        while (get(0)) { }

        /* and to a thread that waits, when there is one */
        start(&a, way); start(&b, way);
        CHECK(SuspendThread(b.t) == 0, "SuspendThread: %lu", GetLastError());
        post(9);
        end(&b);
        done(&a, 9);
    }
}
static void CALLBACK apc_exit(ULONG_PTR p) { (void)p; ExitThread(5); }
static void *fiber_main, *fiber_other;
static HANDLE switched, go_on;
static void WINAPI other(void *p) { (void)p; SetEvent(switched); WaitForSingleObject(go_on, SOON); SwitchToFiber(fiber_main); }
static void CALLBACK apc_fiber(ULONG_PTR p) { (void)p; SwitchToFiber(fiber_other); }
static DWORD WINAPI on_fiber(void *p)
{
    fiber_main = ConvertThreadToFiber(NULL);
    fiber_other = CreateFiber(0, other, NULL);
    waiting(p);
    DeleteFiber(fiber_other);
    return 0;
}
static void test_apc(void)
{
    struct waiting a;
    start(&a, GET_EX);
    CHECK(QueueUserAPC(apc_exit, a.t, 0), "QueueUserAPC: %lu", GetLastError());
    CHECK(WaitForSingleObject(a.t, SOON) == WAIT_OBJECT_0, "ExitThread in an APC");
    CloseHandle(a.t);
    post(10);
    CHECK(get(0) == 10, "the packet after ExitThread in an APC");

    switched = CreateEventA(NULL, FALSE, FALSE, NULL); go_on = CreateEventA(NULL, FALSE, FALSE, NULL);
    memset(&a, 0, sizeof a); a.way = GET_EX;
    a.t = CreateThread(NULL, 0, on_fiber, &a, 0, NULL);
    until_waiting(a.t);
    CHECK(QueueUserAPC(apc_fiber, a.t, 0), "QueueUserAPC: %lu", GetLastError());
    CHECK(WaitForSingleObject(switched, SOON) == WAIT_OBJECT_0, "the other fiber does not run");
    post(11);
    CHECK(get(0) == 11, "the packet while an APC has switched to another fiber");
    SetEvent(go_on);
    CHECK(WaitForSingleObject(a.t, SOON) == WAIT_OBJECT_0 && a.err == WAIT_IO_COMPLETION, "back from the other fiber: %lu", a.err);
    CloseHandle(a.t); CloseHandle(switched); CloseHandle(go_on);
}
static HANDLE landed_event;
static void landed(void) { SetEvent(landed_event); ExitThread(6); }
static void test_context(void)
{
    struct waiting a;
    CONTEXT __attribute__((aligned(16))) c;
    for (int way = 0; way < WAYS; way++) {
        start(&a, way);
        landed_event = CreateEventA(NULL, FALSE, FALSE, NULL);
        CHECK(SuspendThread(a.t) == 0, "SuspendThread: %lu", GetLastError());
        memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL;
        CHECK(GetThreadContext(a.t, &c), "GetThreadContext: %lu", GetLastError());
#ifdef _WIN64
        c.Rip = (ULONG_PTR)landed; c.Rsp = ((c.Rsp - 0x100) & ~(ULONG_PTR)15) - 8;
#else
        c.Eip = (ULONG_PTR)landed; c.Esp = ((c.Esp - 0x100) & ~(ULONG_PTR)15) - 4;
#endif
        CHECK(SetThreadContext(a.t, &c), "SetThreadContext: %lu", GetLastError());
        ResumeThread(a.t);
        post(12);   /* (the wait takes it, or the queue has it) */
        CHECK(WaitForSingleObject(landed_event, SOON) == WAIT_OBJECT_0, "way %d: the thread did not get to its new place", way);
        CHECK(WaitForSingleObject(a.t, SOON) == WAIT_OBJECT_0, "way %d: it did not end", way);
        while (get(0)) { }
        post(13);
        CHECK(get(0) == 13, "way %d: the packet after SetThreadContext", way);
        CloseHandle(a.t); CloseHandle(landed_event);
    }
}
#ifdef _WIN64
/* system calls of the program's own (the numbers of 26100) */
LONG raw_remove(HANDLE, ULONG_PTR *, void **, IO_STATUS_BLOCK *, LARGE_INTEGER *);
LONG raw_wait(HANDLE, BOOLEAN, LARGE_INTEGER *);
__asm__(".text\nraw_remove:\n movq %rcx, %r10\n movl $9, %eax\n syscall\n ret\n"
        "raw_wait:\n movq %rcx, %r10\n movl $4, %eax\n syscall\n ret\n");
static HANDLE never;
static LONG again;
static LONG raw(int object, LARGE_INTEGER *t)
{
    ULONG_PTR key; void *ctx; IO_STATUS_BLOCK io;
    return object ? raw_wait(never, FALSE, t) : raw_remove(port, &key, &ctx, &io, t);
}
static DWORD WINAPI raw_waiting(void *p) { raw(p != NULL, NULL); return 0; }
static void raw_landed(ULONG_PTR object)
{
    LARGE_INTEGER t; t.QuadPart = -200000;
    again = raw((int)object, &t);
    ExitThread(6);
}
static void test_raw(void)
{
    static const char *const stacks[] = { "its own stack", "another stack" };
    CONTEXT __attribute__((aligned(16))) c;
    char *mem = VirtualAlloc(NULL, 0x20000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    never = CreateEventA(NULL, FALSE, FALSE, NULL);
    for (int i = 0; i < 4; i++) {
        int object = i & 1;
        again = -1;
        HANDLE t = CreateThread(NULL, 0, raw_waiting, object ? &never : NULL, 0, NULL);
        until_waiting(t);
        CHECK(SuspendThread(t) == 0, "SuspendThread: %lu", GetLastError());
        memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL;
        CHECK(GetThreadContext(t, &c), "GetThreadContext: %lu", GetLastError());
        c.Rip = (ULONG_PTR)raw_landed; c.Rcx = object;
        c.Rsp = (i & 2 ? (ULONG_PTR)mem + 0x1F000 : (c.Rsp - 0x100) & ~(ULONG_PTR)15) - 8;
        CHECK(SetThreadContext(t, &c), "SetThreadContext: %lu", GetLastError());
        ResumeThread(t);
        CHECK(WaitForSingleObject(t, 60) == WAIT_TIMEOUT && again == -1, "%s, %s: the wait is over already", object ? "object" : "port", stacks[i >> 1]);
        if (object) SetEvent(never); else post(15);
        CHECK(WaitForSingleObject(t, 1000) == WAIT_OBJECT_0, "%s, %s: the thread does not end", object ? "object" : "port", stacks[i >> 1]);
        CHECK(again == WAIT_TIMEOUT, "%s, %s: the wait at the new place: %lx", object ? "object" : "port", stacks[i >> 1], (unsigned long)again);
        CloseHandle(t);
        post(14);
        CHECK(get(0) == 14, "%s, %s: the packet after it", object ? "object" : "port", stacks[i >> 1]);
    }
    CloseHandle(never);
}

/* two loops until spin_end is set, one like the other; the second says that it runs */
void spin_here(void);
void spin_there(void);
volatile LONG spin_end, spinning, spin_moved;
__asm__(".text\nspin_there:\n movl $1, spin_moved(%rip)\nspin_here:\n 1: pause\n cmpl $0, spin_end(%rip)\n je 1b\n ret\n");
static HANDLE signal_it;
static void WINAPI spinner(void *p) { (void)p; spinning = 1; spin_here(); SwitchToFiber(fiber_main); }
static DWORD WINAPI raw_on_fiber(void *p)
{
    (void)p;
    fiber_main = ConvertThreadToFiber(NULL);
    fiber_other = CreateFiber(0, spinner, NULL);
    again = raw_wait(signal_it, FALSE, NULL);
    DeleteFiber(fiber_other);
    return 0;
}
static void test_raw_apc(void)
{
    BOOL (WINAPI *apc2)(PAPCFUNC, HANDLE, ULONG_PTR, ULONG) = (void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "QueueUserAPC2");
    CONTEXT __attribute__((aligned(16))) c;
    signal_it = CreateEventA(NULL, FALSE, FALSE, NULL);
    again = -1;
    HANDLE t = CreateThread(NULL, 0, raw_on_fiber, NULL, 0, NULL);
    until_waiting(t);
    CHECK(apc2(apc_fiber, t, 0, 1 /* QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC */), "QueueUserAPC2: %lu", GetLastError());
    /* recorded on Windows 11 26100 x64: not while a wait runs that is not alertable, but when it is over (q1440.special.special.NtWaitForSingleObject) */
    CHECK(WaitForSingleObject(t, 60) == WAIT_TIMEOUT && !spinning && again == -1, "the routine runs in the middle of the wait");
    SetEvent(signal_it);
    DWORD end = GetTickCount() + SOON;
    while (!spinning && (int)(end - GetTickCount()) > 0) Sleep(1);
    CHECK(spinning, "the fiber does not run");
    CHECK(SuspendThread(t) == 0, "SuspendThread: %lu", GetLastError());
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(t, &c), "GetThreadContext: %lu", GetLastError());
    c.Rip = (ULONG_PTR)spin_there;
    CHECK(SetThreadContext(t, &c), "SetThreadContext: %lu", GetLastError());
    ResumeThread(t);
    while (!spin_moved && (int)(end - GetTickCount()) > 0) Sleep(1);
    CHECK(spin_moved, "the fiber is not at its new place");
    CHECK(WaitForSingleObject(t, 100) == WAIT_TIMEOUT && again == -1, "the wait outside the fiber is over: %lx", (unsigned long)again);
    spin_end = 1;
    CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && again == 0, "the wait outside the fiber: %lx", (unsigned long)again);
    CloseHandle(t); CloseHandle(signal_it);
}
#endif

/* ---- packet */
static LONG (WINAPI *create_wcp)(HANDLE *, ACCESS_MASK, void *);
static LONG (WINAPI *associate)(HANDLE, HANDLE, HANDLE, void *, void *, LONG, ULONG_PTR, BOOLEAN *);
static LONG (WINAPI *cancel_wcp)(HANDLE, BOOLEAN);
static HANDLE wcp, target;
static LONG held, let_go;
static DWORD WINAPI associating(void *p) { (void)p; BOOLEAN b; return (DWORD)associate(wcp, port, target, (void *)20, NULL, 0, 7, &b); }
static DWORD WINAPI holding(void *p) { (void)p; return hold_object(port, &held, &let_go); }
static DWORD WINAPI waiting_object(void *p) { (void)p; return WaitForSingleObject(port, INFINITE); }
static DWORD WINAPI closing(void *p) { if (p) InterlockedExchange(p, 1); CloseHandle(port); return 0; }
static DWORD WINAPI cancelling(void *p) { (void)p; return (DWORD)cancel_wcp(wcp, TRUE); }
/* fn's packet, or its close, makes the port signalled for a thread that waits for the port object, which needs that object's lock:
 * there it is ended */
static HANDLE ended_in(DWORD (WINAPI *fn)(void *))
{
    held = let_go = 0;
    HANDLE w = CreateThread(NULL, 0, waiting_object, NULL, 0, NULL);
    until_waiting(w);
    struct waiting g;
    if (fn == closing) start(&g, GET);
    HANDLE h = CreateThread(NULL, 0, holding, NULL, 0, NULL);
    DWORD end = GetTickCount() + SOON;
    while (!*(volatile LONG *)&held && (int)(end - GetTickCount()) > 0) Sleep(1);
    CHECK(held, "TitaniaTestHoldObject");
    HANDLE a = CreateThread(NULL, 0, fn, NULL, 0, NULL);
    if (fn == closing) {   /* (no handle to ask with; the close has let the waiting threads go: only the port object is left) */
        CHECK(WaitForSingleObject(g.t, SOON) == WAIT_OBJECT_0 && g.err == ERROR_ABANDONED_WAIT_0, "the close: %lu", g.err);
        CloseHandle(g.t);
    } else {
        while (queued(port) < 1 && (int)(end - GetTickCount()) > 0) Sleep(1);
        CHECK(queued(port) >= 1, "nobody waits for the lock of the port");
    }
    CHECK(TerminateThread(a, 3), "TerminateThread: %lu", GetLastError());
    InterlockedExchange(&let_go, 1);
    CHECK(WaitForSingleObject(a, SOON) == WAIT_OBJECT_0 && WaitForSingleObject(h, SOON) == WAIT_OBJECT_0, "the threads did not end");
    CHECK(WaitForSingleObject(w, SOON) == WAIT_OBJECT_0, "the thread that waits for the port sleeps on");
    CloseHandle(h); CloseHandle(w);
    return a;
}
static DWORD WINAPI posting(void *p) { if (p) InterlockedExchange(p, 1); post(30); return 0; }
static void test_packet(void)
{
    CloseHandle(ended_in(posting));
    CHECK(get(0) == 30, "the packet of the ended thread");
    target = CreateEventA(NULL, TRUE, TRUE, NULL);
    CHECK(create_wcp(&wcp, 0x1F0001 /* all but SYNCHRONIZE */, NULL) == 0, "NtCreateWaitCompletionPacket");
    HANDLE a = ended_in(associating);
    HANDLE c = CreateThread(NULL, 0, cancelling, NULL, 0, NULL);
    BOOL back = WaitForSingleObject(c, 1000) == WAIT_OBJECT_0;
    CHECK(back, "NtCancelWaitCompletionPacket does not come back");
    if (!back) return;   /* (the next call would wait for good) */
    BOOLEAN b = FALSE;
    LONG st = associate(wcp, port, target, (void *)21, NULL, 0, 7, &b);
    CHECK(st == 0 && b, "associated again: %lx, already signalled %d", (unsigned long)st, b);
    CHECK(get(0) == 21, "the packet of the second association");
    CloseHandle(a); CloseHandle(c); CloseHandle(wcp); CloseHandle(target);
    CloseHandle(ended_in(closing));
    port = NULL;
}

/* ---- alpc */
static LONG (WINAPI *alpc_create)(HANDLE *, OBJECT_ATTRIBUTES *, void *);
static LONG (WINAPI *alpc_set)(HANDLE, ULONG, void *, ULONG);
static LONG (WINAPI *alpc_connect)(HANDLE *, UNICODE_STRING *, OBJECT_ATTRIBUTES *, void *, ULONG, PSID, void *, SIZE_T *, void *, void *, LARGE_INTEGER *);
static LONG (WINAPI *alpc_receive)(HANDLE, ULONG, void *, void *, void *, SIZE_T *, void *, LARGE_INTEGER *);
static WCHAR port_path[64];
static DWORD WINAPI connecting(void *p)
{
    (void)p;
    HANDLE h = NULL; UNICODE_STRING n; LARGE_INTEGER t; t.QuadPart = -50000000;
    n.Buffer = port_path; n.Length = (USHORT)(2 * lstrlenW(port_path)); n.MaximumLength = n.Length + 2;
    return (DWORD)alpc_connect(&h, &n, NULL, NULL, 0x20000 /* ALPC_MSGFLG_SYNC_REQUEST */, NULL, NULL, NULL, NULL, NULL, &t);
}
static void test_alpc(void)
{
    HANDLE srv = NULL; UNICODE_STRING n; OBJECT_ATTRIBUTES oa;
    wsprintfW(port_path, L"\\BaseNamedObjects\\tt_port_end_%lu", GetCurrentProcessId());
    n.Buffer = port_path; n.Length = (USHORT)(2 * lstrlenW(port_path)); n.MaximumLength = n.Length + 2;
    InitializeObjectAttributes(&oa, &n, 0, NULL, NULL);
    LONG st = alpc_create(&srv, &oa, NULL);
    CHECK(st == 0, "NtAlpcCreatePort: %lx", (unsigned long)st);
    struct { void *key; HANDLE port; } as = { (void *)40, port };
    st = alpc_set(srv, 1, &as, sizeof as);
    CHECK(st == (LONG)0xC0000004, "class 1: %lx", (unsigned long)st);
    st = alpc_set(srv, 2, &as, sizeof as);
    CHECK(st == 0, "class 2: %lx", (unsigned long)st);
    HANDLE c = CreateThread(NULL, 0, connecting, NULL, 0, NULL);
    DWORD k = 0; ULONG_PTR key = 0; OVERLAPPED *ov;
    CHECK(GetQueuedCompletionStatus(port, &k, &key, &ov, 2000) && key == 40, "no packet for the message: key %lu, error %lu", (unsigned long)key, GetLastError());
    ULONG_PTR buf[256]; SIZE_T size = sizeof buf; LARGE_INTEGER none; none.QuadPart = 0;
    st = alpc_receive(srv, 0, NULL, NULL, buf, &size, NULL, &none);
    CHECK(st == 0, "the message behind the packet: %lx", (unsigned long)st);
    CloseHandle(srv);
    CHECK(WaitForSingleObject(c, SOON + 1000) == WAIT_OBJECT_0, "the client");
    CloseHandle(c);
}

/* ---- stop */
static LONG at_it;
static void stop_in(DWORD (WINAPI *fn)(void *))
{
    at_it = 0;
    HANDLE t = CreateThread(NULL, 0, fn, &at_it, 0, NULL);
    while (!*(volatile LONG *)&at_it) Sleep(0);
    Sleep(20);   /* into its pause of 150 ms */
    CHECK(TerminateThread(t, 3), "TerminateThread: %lu", GetLastError());
    CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0, "the thread did not end");
    CloseHandle(t);
}
static void test_stop(void)
{
    struct waiting a;
    for (int way = 0; way < WAYS; way++) {
        start(&a, way);
        Sleep(20);   /* (asleep: only then it has to be woken) */
        stop_in(posting);
        BOOL back = WaitForSingleObject(a.t, 1000) == WAIT_OBJECT_0;
        CHECK(back && a.key == 30, "way %d: the thread that was handed the packet sleeps on", way);
        if (!back) TerminateThread(a.t, 3);
        while (get(0)) { }
        CloseHandle(a.t);
    }
    start(&a, GET);
    Sleep(20);
    stop_in(closing);
    CHECK(WaitForSingleObject(a.t, 1000) == WAIT_OBJECT_0 && a.err == ERROR_ABANDONED_WAIT_0, "after the last CloseHandle: %lu", a.err);
    CloseHandle(a.t);
    port = NULL;
}

int main(int argc, char **argv)
{
    HMODULE k = GetModuleHandleA("kernel32.dll"), n = GetModuleHandleA("ntdll.dll");
    const char *part = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    queued = (void *)GetProcAddress(k, "TitaniaTestWaitQueued");
    hold_object = (void *)GetProcAddress(k, "TitaniaTestHoldObject");
    remove_nt = (void *)GetProcAddress(n, "NtRemoveIoCompletion");
    create_wcp = (void *)GetProcAddress(n, "NtCreateWaitCompletionPacket");
    associate = (void *)GetProcAddress(n, "NtAssociateWaitCompletionPacket");
    cancel_wcp = (void *)GetProcAddress(n, "NtCancelWaitCompletionPacket");
    alpc_create = (void *)GetProcAddress(n, "NtAlpcCreatePort");
    alpc_set = (void *)GetProcAddress(n, "NtAlpcSetInformation");
    alpc_connect = (void *)GetProcAddress(n, "NtAlpcConnectPort");
    alpc_receive = (void *)GetProcAddress(n, "NtAlpcSendWaitReceivePort");
    port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    if (!strcmp(part, "wait")) { test_terminated(); test_apc(); test_context(); }
#ifdef _WIN64
    else if (!strcmp(part, "raw")) { test_raw(); test_raw_apc(); }
#endif
    else if (!strcmp(part, "packet")) test_packet();
    else if (!strcmp(part, "alpc")) test_alpc();
    else if (!strcmp(part, "stop")) test_stop();
    else { printf("which part?\n"); return 2; }
    if (port) CloseHandle(port);
    printf(fails ? "PORT END 1440: %d failed\n" : "PORT END 1440 OK\n", fails);
    return fails != 0;
}
