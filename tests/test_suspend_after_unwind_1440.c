/* An exception that an API raises reaches the program's __except, and its thread can be suspended afterwards, as can a thread it
 * starts.
 *
 * x64: such an exception is walked through the runtime's own frames. The walk needed a page of the thread's stack that was not
 * committed yet, and the fault handler gave the walk up instead of committing it (bug): half of all new threads never found their
 * __except. It also left the walk with its own signal mask (bug): the suspend signal stayed blocked and SuspendThread waited for
 * ever (test_hunt5_boundary hung in it). Each thread starts at another depth of its stack, so some always meet that page.
 *
 * What can fail without the repairs: test_except and the ways "the runtime raises" and "out of an APC" on x64; on both arches the way
 * "a walk that faults" (a test hook) and test_moved. x86 walks no host frames to raise: the other parts pass there on every runtime,
 * and "out of a callback" passes everywhere. They keep that so. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <rpc.h>
#include <malloc.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

#define CODE 0xE0001440u
static __thread jmp_buf jmp;
static LONG CALLBACK veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == CODE) longjmp(jmp, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}
static BOOL CALLBACK code_page(LPWSTR s) { (void)s; RaiseException(CODE, 0, 0, NULL); return FALSE; }
static VOID CALLBACK apc(ULONG_PTR p) { (void)p; RaiseException(CODE, 0, 0, NULL); }

/* the signals this thread blocks (Titania only; Windows has no such file: empty) */
static void blocked(char out[32])
{
    char buf[4096];
    DWORD n = 0;
    out[0] = 0;
    HANDLE f = CreateFileA("Z:\\proc\\thread-self\\status", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    if (ReadFile(f, buf, sizeof buf - 1, &n, NULL)) {
        buf[n] = 0;
        const char *p = strstr(buf, "SigBlk:");
        if (p) sscanf(p + 7, "%31s", out);
    }
    CloseHandle(f);
}

static DWORD (WINAPI *guard_test)(void *, void *, DWORD);   /* Titania's test hook: a walk of host frames that faults, then CODE is raised */
#define WALK_FAULT 0x7E570006u
static const char *const ways[] = { "an exception the runtime raises", "an exception out of a callback", "an exception out of an APC", "a walk that faults" };
struct work { int way, depth; char before[32], after[32]; volatile LONG spinning, child_spinning, stop; HANDLE child; int caught; };

static DWORD WINAPI child(void *p)
{
    struct work *k = p;
    InterlockedExchange(&k->child_spinning, 1);
    while (!InterlockedCompareExchange(&k->stop, 0, 0)) YieldProcessor();
    return 0;
}
static __attribute__((noinline)) void go(struct work *k)
{
    volatile char *room = alloca(k->depth);   /* touched from the top down, as a stack grows */
    for (int i = k->depth - 1; i >= 0; i -= 512) room[i] = 1;
    if (setjmp(jmp)) { k->caught = 1; return; }
    if (k->way == 0) RpcRaiseException(CODE);
    if (k->way == 1) EnumSystemCodePagesW(code_page, CP_INSTALLED);
    if (k->way == 2) { QueueUserAPC(apc, GetCurrentThread(), 0); SleepEx(0, TRUE); }
    if (k->way == 3) guard_test(NULL, (void *)(ULONG_PTR)CODE, WALK_FAULT);
}
static DWORD WINAPI worker(void *p)
{
    struct work *k = p;
    blocked(k->before);
    go(k);
    blocked(k->after);
    k->child = CreateThread(NULL, 0, child, k, 0, NULL);
    InterlockedExchange(&k->spinning, 1);
    while (!InterlockedCompareExchange(&k->stop, 0, 0)) YieldProcessor();
    return 0;
}

/* SuspendThread in a thread of its own: it may never return */
static HANDLE sus_go, sus_done, sus_target;
static DWORD sus_ret;
static DWORD WINAPI suspender(void *p)
{
    (void)p;
    while (WaitForSingleObject(sus_go, INFINITE) == WAIT_OBJECT_0) { sus_ret = SuspendThread(sus_target); SetEvent(sus_done); }
    return 0;
}
static void check_suspend(HANDLE th, const char *who, const struct work *k)
{
    sus_target = th;
    SetEvent(sus_go);
    if (WaitForSingleObject(sus_done, 10000) != WAIT_OBJECT_0) {
        printf("FAIL line %d: SuspendThread hangs on %s: %s, depth %d, blocked signals %s before, %s after\n", __LINE__, who, ways[k->way], k->depth, k->before, k->after);
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 1);
    }
    CHECK(sus_ret == 0, "SuspendThread on %s = %lu", who, sus_ret);
    CHECK(ResumeThread(th) == 1, "ResumeThread on %s", who);
}

/* ---- the program's frame handler finds the exception an API raises, on a new thread and at any depth of its stack ---- */
struct tried { int api, depth; volatile LONG caught, unhandled; volatile DWORD code; };
#ifdef __x86_64__
int try_call(void (*fn)(struct tried *), struct tried *t);   /* 1: the handler ran */
extern char try_call_land[];
__asm__(".text\n.globl try_call\n.def try_call; .scl 2; .type 32; .endef\n.seh_proc try_call\ntry_call:\n"
        "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler try_handler, @except\n"
        "\tmovq %rdx, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
        ".globl try_call_land\ntry_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION try_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    (*(struct tried **)((char *)frame + 32))->code = r->ExceptionCode;
    RtlUnwindEx(frame, try_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct try_frame { struct try_frame *prev; void *handler; struct tried *t; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl try_handler(EXCEPTION_RECORD *r, struct try_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->t->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int try_call(void (*fn)(struct tried *), struct tried *t)
{
    volatile int caught = 0;
    volatile struct try_frame f;
    f.prev = (struct try_frame *)__readfsdword(0); f.handler = try_handler; f.t = t;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(t); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif
#define TRY_CODE 0xE0001441u   /* (not the vectored handler's) */
static const char *const apis[] = { "RpcRaiseException", "RtlRaiseStatus", "HeapAlloc(HEAP_GENERATE_EXCEPTIONS)", "SleepEx with an APC that raises" };   /* (the last: q1440.cb.SleepEx.apc.raise.try) */
static void (WINAPI *raise_status)(LONG);
static VOID CALLBACK try_apc(ULONG_PTR p) { (void)p; RaiseException(TRY_CODE, 0, 0, NULL); }
static void call_api(struct tried *t)
{
    if (t->api == 0) RpcRaiseException((RPC_STATUS)TRY_CODE);
    if (t->api == 1) raise_status((LONG)TRY_CODE);
    if (t->api == 2) HeapAlloc(GetProcessHeap(), HEAP_GENERATE_EXCEPTIONS, (SIZE_T)-1 / 2);
    if (t->api == 3) { QueueUserAPC(try_apc, GetCurrentThread(), 0); SleepEx(0, TRUE); }
}
static __thread struct tried *cur;
static LONG WINAPI unhandled(EXCEPTION_POINTERS *ep) { cur->unhandled = 1; cur->code = ep->ExceptionRecord->ExceptionCode; ExitThread(1); }
static DWORD WINAPI try_worker(void *p)
{
    struct tried *t = cur = p;
    volatile char *room = alloca(t->depth);
    for (int i = t->depth - 1; i >= 0; i -= 512) room[i] = 1;
    t->caught = try_call(call_api, t);
    return 0;
}
static void test_except(void)
{
    raise_status = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlRaiseStatus");
    LPTOP_LEVEL_EXCEPTION_FILTER old = SetUnhandledExceptionFilter(unhandled);
    for (int api = 0; api < 4; api++) {
        int caught = 0, lost = 0;
        for (int i = 0; i < 64; i++) {
            struct tried t = { .api = api, .depth = 512 + i * 1024 };
            HANDLE th = CreateThread(NULL, 0, try_worker, &t, 0, NULL);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            caught += t.caught && (api == 2 || t.code == TRY_CODE);
            lost += t.unhandled;
        }
        CHECK(caught == 64 && !lost, "%s: __except caught %d of 64 exceptions, %d went unhandled", apis[api], caught, lost);
    }
    SetUnhandledExceptionFilter(old);
}

/* ---- SetThreadContext takes a thread out of a walk: the next fault of the thread is the program's (bug: it jumped to the walk's guard) ---- */
static volatile LONG moved_stop, moved_loops, has_landed;
static volatile ULONG_PTR moved_sp;
static __thread jmp_buf fault_jmp;
static __thread volatile LONG fault_armed;
static LONG CALLBACK fault_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || !fault_armed) return EXCEPTION_CONTINUE_SEARCH;
    fault_armed = 0;
    longjmp(fault_jmp, 1);
}
static void landed(void)
{
    static int *volatile bad = (int *)(ULONG_PTR)0x10;
    has_landed = 1;
    fault_armed = 1;
    if (!setjmp(fault_jmp)) *bad = 1;
    ExitThread(fault_armed ? 3 : 2);
}
static DWORD WINAPI walker(void *p)
{
    char room[0x4000];
    (void)p;
    moved_sp = (ULONG_PTR)room + 0x2000;
    fault_armed = 0;
    while (!moved_stop) {
        if (!setjmp(jmp)) guard_test(NULL, (void *)(ULONG_PTR)CODE, WALK_FAULT);
        InterlockedIncrement(&moved_loops);
    }
    return 1;
}
static void test_moved(void)
{
    void *h = AddVectoredExceptionHandler(1, fault_veh);
    int n[4] = { 0 };
    DWORD t0 = GetTickCount();
    for (int i = 0; i < 400 && GetTickCount() - t0 < 1500; i++) {
        CONTEXT c;
        DWORD code = 0;
        moved_stop = moved_loops = has_landed = 0;
        HANDLE th = CreateThread(NULL, 0, walker, NULL, 0, NULL);
        while (moved_loops < 3 + i % 7) SwitchToThread();
        memset(&c, 0, sizeof c);
        c.ContextFlags = CONTEXT_CONTROL;
        CHECK(SuspendThread(th) == 0 && GetThreadContext(th, &c), "round %d: SuspendThread, GetThreadContext: %lu", i, GetLastError());
        ULONG_PTR sp = (moved_sp & ~(ULONG_PTR)15) - sizeof(void *);
        *(void **)sp = NULL;
#ifdef __x86_64__
        c.Rsp = sp; c.Rip = (ULONG_PTR)landed;
#else
        c.Esp = sp; c.Eip = (ULONG_PTR)landed;
#endif
        CHECK(SetThreadContext(th, &c), "round %d: SetThreadContext: %lu", i, GetLastError());
        ResumeThread(th);
        if (WaitForSingleObject(th, 50) != WAIT_OBJECT_0) moved_stop = 1;   /* (the context was not applied: it loops on) */
        if (WaitForSingleObject(th, 10000) != WAIT_OBJECT_0) {
            printf("FAIL line %d: round %d: the thread is gone after SetThreadContext\n", __LINE__, i);
            TerminateProcess(GetCurrentProcess(), 1);
        }
        GetExitCodeThread(th, &code);
        CloseHandle(th);
        n[has_landed ? code == 2 ? 2 : 3 : code == 1 ? 1 : 0]++;   /* (landed and back in the loop: lost too) */
    }
    printf("  moved out of a walk: %d faults handled, %d contexts not applied, %d lost\n", n[2], n[1], n[0] + n[3]);
    CHECK(n[2] > 0 && !n[0] && !n[3], "the fault after SetThreadContext: %d handled, %d lost", n[2], n[0] + n[3]);
    RemoveVectoredExceptionHandler(h);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    guard_test = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaSehGuardTest");
    CHECK(guard_test, "no test hook");
    if (!guard_test) return 1;
    test_except();
    AddVectoredExceptionHandler(1, veh);
    sus_go = CreateEventA(NULL, FALSE, FALSE, NULL);
    sus_done = CreateEventA(NULL, FALSE, FALSE, NULL);
    CloseHandle(CreateThread(NULL, 0, suspender, NULL, 0, NULL));
    for (int pass = 0; pass < 8; pass++) {   /* first the signals of all ways: a hanging SuspendThread ends the test */
        int way = pass % 4, changed = 0;
        for (int i = 0; i < 32; i++) {
            struct work k = { .way = way, .depth = 512 + i * 2048 };
            HANDLE th = CreateThread(NULL, 0, worker, &k, 0, NULL);
            while (!InterlockedCompareExchange(&k.spinning, 0, 0) || !InterlockedCompareExchange(&k.child_spinning, 0, 0)) SwitchToThread();
            CHECK(k.caught, "%s, depth %d: not caught", ways[way], k.depth);
            if (strcmp(k.before, k.after)) {
                if (!changed++) printf("  %s, depth %d: blocked signals %s before, %s after\n", ways[way], k.depth, k.before, k.after);
            }
            if (pass >= 4) {
                check_suspend(th, "the thread", &k);
                check_suspend(k.child, "a thread it started", &k);
            }
            InterlockedExchange(&k.stop, 1);
            WaitForSingleObject(th, INFINITE);
            WaitForSingleObject(k.child, INFINITE);
            CloseHandle(th);
            CloseHandle(k.child);
        }
        CHECK(!changed, "%s: %d of 32 threads block other signals than before", ways[way], changed);
    }
    test_moved();
    if (!fails) printf("SUSPEND AFTER UNWIND OK\n");
    return fails != 0;
}
