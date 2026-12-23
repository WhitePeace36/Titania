/* SuspendThread, SetThreadContext and ResumeThread on threads that are where a stop is difficult (batch SUSPEND). One group per run:
 *   raise     a context set while the thread is inside a raise is applied, and the raise is over (SC-1); one that
 *             leaves the program counter where it was shown does not end the raise or longjmp (SUS-6)
 *   overflow  a thread whose call has used up the stack shows the program's code that made the call (SE-3)
 *   many      many threads are stopped, looked at and resumed; none runs after SuspendThread returned (SCALE-4, HOT-8; Windows 11: 0
 *             of 300 suspensions, two reads of the counter at once and after 1 ms)
 *   rights    GetProcessId needs a query right (LOGIC-8), and the calls that need another one still know their own process (SUS-5)
 *   gap       a thread moved from the end of its wait, before the slow clock runs again, reads the right time (IW-9)
 * A thread that is stopped in the dispatcher or an unwinder is in user mode on Windows: the new context counts from the resume on,
 * no handler runs any more. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <malloc.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
#ifdef __x86_64__
#define PC(c) ((c).Rip)
#define SP(c) ((c).Rsp)
#else
#define PC(c) ((c).Eip)
#define SP(c) ((c).Esp)
#endif
static void spin_us(int us)
{
    LARGE_INTEGER f, a, b;
    QueryPerformanceFrequency(&f); QueryPerformanceCounter(&a);
    do { YieldProcessor(); QueryPerformanceCounter(&b); } while ((b.QuadPart - a.QuadPart) * 1000000 < f.QuadPart * us);
}

/* ---------------------------------------------------------------- raise */
#define CODE 0xE0001442u
enum { SEARCH, UNWIND, FRAMES = 30000 };
static volatile LONG in_phase, phase, late_handlers, handled, went, has_landed, in_target, moved;   /* moved: the context is set */
static volatile ULONG_PTR safe_sp;
static __declspec(noreturn) void landed(void) { has_landed = 1; ExitThread(2); }
static LONG CALLBACK see(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != CODE) return EXCEPTION_CONTINUE_SEARCH;
    if (phase == SEARCH) in_phase = 1;
    return EXCEPTION_CONTINUE_SEARCH;
}
/* the search has found its handler: before the context was set, it waits for that */
static void at_handler(void)
{
    handled = 1;
    if (moved) late_handlers = 1;
    in_phase = 1;
    while (phase == SEARCH && !moved) YieldProcessor();
}
#ifdef __x86_64__
/* the search and the unwind pass FRAMES frames without a handler */
static __attribute__((noinline)) int deep(volatile int n) { if (n) return deep(n - 1) + n; RaiseException(CODE, 0, 0, NULL); return n; }
int try_deep(void);
extern char try_deep_land[];
__asm__(".text\n.globl try_deep\n.def try_deep; .scl 2; .type 32; .endef\n.seh_proc try_deep\ntry_deep:\n"
        "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n\t.seh_handler deep_handler, @except\n"
        "\tcall deep_call\n\txorl %eax, %eax\n"
        ".globl try_deep_land\ntry_deep_land:\n\taddq $40, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) void deep_call(void) { deep(FRAMES); }
__attribute__((used)) EXCEPTION_DISPOSITION deep_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    at_handler();
    RtlUnwindEx(frame, try_deep_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
/* 32-bit code: a chain of FRAMES handlers */
struct reg { struct reg *prev; void *handler; };
static __thread jmp_buf deep_jb;
static EXCEPTION_DISPOSITION __cdecl pass(EXCEPTION_RECORD *r, struct reg *f, CONTEXT *c, void *d) { (void)r; (void)f; (void)c; (void)d; return ExceptionContinueSearch; }
static EXCEPTION_DISPOSITION __cdecl take(EXCEPTION_RECORD *r, struct reg *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    at_handler();
    RtlUnwind(f, NULL, r, 0);
    longjmp(deep_jb, 1);
}
static __attribute__((noinline)) int try_deep(void)
{
    volatile struct reg first = { (struct reg *)__readfsdword(0), take };
    struct reg *chain = alloca(FRAMES * sizeof *chain);
    chain[FRAMES - 1] = (struct reg){ (struct reg *)&first, pass };
    for (int i = FRAMES - 2; i >= 0; i--) chain[i] = (struct reg){ &chain[i + 1], pass };
    volatile int went_on = 1;
    if (!setjmp(deep_jb)) { __writefsdword(0, (DWORD)chain); RaiseException(CODE, 0, 0, NULL); went_on = 0; }
    __writefsdword(0, (DWORD)first.prev);
    return went_on;
}
#endif
static DWORD WINAPI raiser(void *p)
{
    char room[0x4000];
    (void)p;
    safe_sp = (ULONG_PTR)room + 0x2000;
    went = try_deep();
    while (!moved) YieldProcessor();
    in_target = 1;
    return 1;
}
static __thread jmp_buf jmp;
static volatile LONG quit, loops, came_back;
static void (*volatile jump)(jmp_buf, int) = (void *)longjmp;
static LONG CALLBACK jump_out(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == CODE + 1) { jump(jmp, 1); came_back |= 2; }
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI looper(void *p)
{
    char room[0x4000];
    (void)p;
    safe_sp = (ULONG_PTR)room + 0x2000;
    while (!quit) {
        if (!setjmp(jmp)) { RaiseException(CODE + 1, 0, 0, NULL); came_back |= 1; }
        if (!setjmp(jmp)) { jump(jmp, 1); came_back |= 4; }
        InterlockedIncrement(&loops);
    }
    return 1;
}
/* th: stopped, its context set with one flag changed that means nothing (ID), the program counter as shown, resumed */
static void touch(HANDLE th)
{
    CONTEXT c = { .ContextFlags = CONTEXT_CONTROL };
    CHECK(SuspendThread(th) == 0 && GetThreadContext(th, &c), "SuspendThread, GetThreadContext: %lu", GetLastError());
    c.EFlags ^= 0x200000;
    CHECK(SetThreadContext(th, &c), "SetThreadContext: %lu", GetLastError());
    moved = 1;
    CHECK(ResumeThread(th) == 1, "ResumeThread");
}
/* th: stopped, sent to landed(), resumed */
static void move(HANDLE th)
{
    CONTEXT c;
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_CONTROL;
    CHECK(SuspendThread(th) == 0 && GetThreadContext(th, &c), "SuspendThread, GetThreadContext: %lu", GetLastError());
    ULONG_PTR sp = (safe_sp & ~(ULONG_PTR)15) - sizeof(void *);
    *(void **)sp = NULL;
    SP(c) = sp; PC(c) = (ULONG_PTR)landed;
    CHECK(SetThreadContext(th, &c), "SetThreadContext: %lu", GetLastError());
    moved = 1;
    CHECK(ResumeThread(th) == 1, "ResumeThread");
}
static void group_raise(void)
{
    static const char *const phases[] = { "the search for a handler", "the unwind" };
    AddVectoredExceptionHandler(1, see);
    for (int ph = SEARCH; ph <= UNWIND; ph++)
        for (int i = 0; i < 8; i++) {
            DWORD code = 0;
            phase = ph;
            moved = in_phase = late_handlers = has_landed = in_target = 0;
            HANDLE th = CreateThread(NULL, 8 << 20, raiser, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
            while (!in_phase) YieldProcessor();
            spin_us(20 + i * 20);
            move(th);
            if (WaitForSingleObject(th, 10000) != WAIT_OBJECT_0) { printf("FAIL line %d: the thread hangs\n", __LINE__); TerminateProcess(GetCurrentProcess(), 1); }
            GetExitCodeThread(th, &code);
            CHECK(has_landed && code == 2 && !in_target, "SetThreadContext in %s, round %d: landed %ld, the raise went on to its handler %ld, to its target %ld, code %lx",
                  phases[phase], i, has_landed, late_handlers, in_target, code);
            CHECK(!late_handlers, "SetThreadContext in %s, round %d: a handler ran after it", phases[phase], i);
            CloseHandle(th);
        }
    for (int ph = SEARCH; ph <= UNWIND; ph++)
        for (int i = 0; i < 4; i++) {
            phase = ph;
            moved = in_phase = handled = went = has_landed = in_target = 0;
            HANDLE th = CreateThread(NULL, 8 << 20, raiser, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
            while (!in_phase) YieldProcessor();
            spin_us(20 + i * 20);
            touch(th);
            if (WaitForSingleObject(th, 10000) != WAIT_OBJECT_0) { printf("FAIL line %d: the thread hangs\n", __LINE__); TerminateProcess(GetCurrentProcess(), 1); }
            CHECK(handled && went == 1 && in_target, "a flag set in %s, round %d: its handler ran %ld, the raise went on to its target %ld", phases[ph], i, handled, went);
            CloseHandle(th);
        }
    AddVectoredExceptionHandler(1, jump_out);
    int lost = 0, rounds = 0;
    for (DWORD t0 = GetTickCount(); rounds < 150 && GetTickCount() - t0 < 1000; rounds++) {
        quit = loops = has_landed = 0;
        HANDLE th = CreateThread(NULL, 0, looper, NULL, 0, NULL);
        while (loops < 3 + rounds % 7) SwitchToThread();
        move(th);
        LONG n = loops;
        while (WaitForSingleObject(th, 20) != WAIT_OBJECT_0 && loops - n < 100) { }
        quit = 1;
        if (WaitForSingleObject(th, 10000) != WAIT_OBJECT_0) { printf("FAIL line %d: the thread hangs\n", __LINE__); TerminateProcess(GetCurrentProcess(), 1); }
        lost += !has_landed;
        CloseHandle(th);
    }
    CHECK(!lost, "a thread that raises all the time: %d of %d contexts were never applied", lost, rounds);
    quit = loops = 0;
    HANDLE th = CreateThread(NULL, 0, looper, NULL, 0, NULL);
    while (!loops) SwitchToThread();
    rounds = 0;
    for (DWORD t0 = GetTickCount(); !came_back && rounds < 4000 && GetTickCount() - t0 < 400; rounds++) touch(th);
    quit = 1;
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "the thread hangs");
    CHECK(!came_back, "a flag set in a thread that raises and jumps, after %d times: RaiseException returned %ld, longjmp out of a handler %ld, longjmp %ld", rounds, came_back & 1, came_back >> 1 & 1, came_back >> 2);
}

/* ---------------------------------------------------------------- overflow */
enum { DEEP = 48 };
#define OVERFLOWED 0xFD
static HANDLE let_go;
static struct at_end { SIZE_T room; volatile LONG there; } ends[DEEP];
static LONG CALLBACK on_overflow(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_STACK_OVERFLOW) ExitThread(OVERFLOWED);
    return EXCEPTION_CONTINUE_SEARCH;
}
static __attribute__((noinline)) DWORD hold(struct at_end *e) { e->there = 1; return WaitForSingleObject(let_go, INFINITE) + 1; }
static __attribute__((noinline)) DWORD WINAPI near_end(void *p)
{
    struct at_end *e = p;
    char here;
    /* the lowest address the program can use (tests/test_stack_growth_1440.c) */
    SIZE_T end = *(SIZE_T *)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x1478 : 0xE0C)) + 0x8000;
    volatile char *room = _alloca((SIZE_T)&here - end - e->room);
    DWORD r = hold(e);
    room[0] = 1;
    return r;
}
static void group_overflow(void)
{
    HANDLE th[DEEP];
    int wrong = 0, moved_pc = 0, overflows = 0;
    let_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    AddVectoredExceptionHandler(1, on_overflow);
    for (int i = 0; i < DEEP; i++) {
        ends[i].room = 256 + i * 64;
        th[i] = CreateThread(NULL, 0x20000, near_end, &ends[i], STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    }
    for (int i = 0; i < DEEP; i++) {
        CONTEXT c = { .ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER }, d = c;
        while (!ends[i].there && WaitForSingleObject(th[i], 0) == WAIT_TIMEOUT) SwitchToThread();
        spin_us(50);
        /* (a stop in hold() before the call shows its code too) */
        if (SuspendThread(th[i]) || !GetThreadContext(th[i], &c)) { CHECK(0, "thread %d: %lu", i, GetLastError()); continue; }
        ULONG_PTR pc = PC(c) - (ULONG_PTR)hold;
        if (pc - 1 > 200) { if (!wrong++) printf("  %u bytes above the end: pc %p, hold %p, near_end %p\n", (unsigned)ends[i].room, (void *)PC(c), (void *)hold, (void *)near_end); }
        CHECK(SetThreadContext(th[i], &c) && GetThreadContext(th[i], &d), "SetThreadContext: %lu", GetLastError());
        moved_pc += PC(d) != PC(c) || SP(d) != SP(c);
        ResumeThread(th[i]);
    }
    CHECK(!wrong && !moved_pc, "%d of %d threads near the end of their stack do not show the call they are in, %d show another one after the same context was set", wrong, DEEP, moved_pc);
    SetEvent(let_go);
    for (int i = 0; i < DEEP; i++) {
        DWORD code = 0;
        CHECK(WaitForSingleObject(th[i], 10000) == WAIT_OBJECT_0 && GetExitCodeThread(th[i], &code), "a thread does not end");
        CHECK(code == 1 || code == OVERFLOWED, "a thread near the end of its stack ends with %lx", code);
        overflows += code == OVERFLOWED;
        CloseHandle(th[i]);
    }
    printf("  %d of %d calls used up the stack\n", overflows, DEEP);
    CHECK(overflows, "no call used up the stack: nothing was tested");
}

/* ---------------------------------------------------------------- many */
enum { PARKED = 48, BUSY = 4 };
static volatile LONG at_wait;
static volatile LONG64 counters[BUSY * 16];
static __attribute__((noinline)) DWORD WINAPI parked(void *p) { (void)p; InterlockedIncrement(&at_wait); DWORD r = WaitForSingleObject(let_go, INFINITE); at_wait--; return r; }
static DWORD WINAPI busy(void *p) { volatile LONG *c = p; while (!quit) (*c)++; return 0; }
static void group_many(void)
{
    HANDLE th[PARKED + BUSY];
    LARGE_INTEGER f, t[4];
    int bad = 0, ran = 0;
    double best[3] = { 1e9, 1e9, 1e9 };
    let_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    QueryPerformanceFrequency(&f);
    for (int i = 0; i < PARKED; i++) th[i] = CreateThread(NULL, 0x10000, parked, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    while (at_wait < PARKED) SwitchToThread();
    Sleep(5);
    for (int round = 0; round < 15; round++) {
        CONTEXT c;
        QueryPerformanceCounter(&t[0]);
        for (int i = 0; i < PARKED; i++) bad += SuspendThread(th[i]) != 0;
        QueryPerformanceCounter(&t[1]);
        for (int i = 0; i < PARKED; i++) {
            c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
            bad += !GetThreadContext(th[i], &c) || PC(c) - (ULONG_PTR)parked - 1 > 200;
        }
        QueryPerformanceCounter(&t[2]);
        for (int i = 0; i < PARKED; i++) bad += ResumeThread(th[i]) != 1;
        QueryPerformanceCounter(&t[3]);
        for (int k = 0; k < 3; k++) {
            double us = (double)(t[k + 1].QuadPart - t[k].QuadPart) * 1e6 / f.QuadPart;
            if (us < best[k]) best[k] = us;
        }
    }
    printf("  %d parked threads, best of 15: suspend %.0f us, contexts %.0f us, resume %.0f us\n", PARKED, best[0], best[1], best[2]);
    for (int i = 0; i < BUSY; i++) th[PARKED + i] = CreateThread(NULL, 0x10000, busy, (void *)&counters[i * 16], STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    for (int k = 0; k < 300; k++) {
        const int i = k % BUSY;
        volatile LONG *n = (volatile LONG *)&counters[i * 16];
        bad += SuspendThread(th[PARKED + i]) != 0;
        LONG a = *n;
        spin_us(100);
        ran += a != *n;
        bad += ResumeThread(th[PARKED + i]) != 1;
    }
    CHECK(!bad, "%d calls failed or showed a wrong place", bad);
    CHECK(!ran, "%d of 300 times the thread ran after SuspendThread returned", ran);
    quit = 1;
    SetEvent(let_go);
    for (int i = 0; i < PARKED + BUSY; i++) { CHECK(WaitForSingleObject(th[i], 10000) == WAIT_OBJECT_0, "thread %d does not go on", i); CloseHandle(th[i]); }
}

/* ---------------------------------------------------------------- rights */
static void group_rights(void)
{
    static const struct { DWORD access; BOOL ok; } want[] = { { SYNCHRONIZE, FALSE }, { PROCESS_VM_READ, FALSE }, { PROCESS_QUERY_INFORMATION, TRUE }, { PROCESS_QUERY_LIMITED_INFORMATION, TRUE } };
    for (int i = 0; i < 4; i++) {
        HANDLE p = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &p, want[i].access, FALSE, 0), "DuplicateHandle: %lu", GetLastError());
        SetLastError(0xDEAD);
        DWORD pid = GetProcessId(p), e = GetLastError();
        CHECK(want[i].ok ? pid == GetCurrentProcessId() : !pid && e == ERROR_ACCESS_DENIED, "GetProcessId with access %lx: %lu, error %lu", want[i].access, pid, e);
        CloseHandle(p);
    }
    /* the calls that need another right: a handle with this right alone is the own process all the same */
    HANDLE me = GetCurrentProcess(), p = NULL;
    HMODULE k = GetModuleHandleA("kernel32.dll");
    CHECK(DuplicateHandle(me, me, me, &p, PROCESS_SET_INFORMATION, FALSE, 0), "DuplicateHandle: %lu", GetLastError());
    BOOL ok = SetPriorityClass(p, BELOW_NORMAL_PRIORITY_CLASS), off = FALSE;
    CHECK(ok && GetPriorityClass(me) == BELOW_NORMAL_PRIORITY_CLASS, "SetPriorityClass: %d, error %lu, then the class is %lx", ok, GetLastError(), GetPriorityClass(me));
    SetPriorityClass(me, NORMAL_PRIORITY_CLASS);
    DWORD_PTR had = 0, sys, now = 0;
    GetProcessAffinityMask(me, &had, &sys);
    ok = SetProcessAffinityMask(p, had & (0 - had));
    CHECK(ok && GetProcessAffinityMask(me, &now, &sys) && now == (had & (0 - had)), "SetProcessAffinityMask: %d, error %lu, then the mask is %llx of %llx", ok, GetLastError(), (ULONGLONG)now, (ULONGLONG)had);
    SetProcessAffinityMask(me, had);
    ok = SetProcessPriorityBoost(p, TRUE);
    CHECK(ok && GetProcessPriorityBoost(me, &off) && off, "SetProcessPriorityBoost: %d, error %lu, then off is %d", ok, GetLastError(), off);
    CloseHandle(p);
    SIZE_T least = 0, most = 0;
    CHECK(DuplicateHandle(me, me, me, &p, PROCESS_SET_QUOTA, FALSE, 0), "DuplicateHandle: %lu", GetLastError());
    ok = SetProcessWorkingSetSize(p, 0x50000, 0x300000);
    CHECK(ok && GetProcessWorkingSetSize(me, &least, &most) && least == 0x50000 && most == 0x300000, "SetProcessWorkingSetSize: %d, error %lu, then %zx, %zx", ok, GetLastError(), least, most);
    CloseHandle(p);
    /* (these three read the own process's memory: PROCESS_VM_READ, says their documentation) */
    HRESULT (WINAPI *restart)(PCWSTR, DWORD) = (void *)GetProcAddress(k, "RegisterApplicationRestart"), (WINAPI *settings)(HANDLE, PWSTR, PDWORD, PDWORD) = (void *)GetProcAddress(k, "GetApplicationRestartSettings");
    HRESULT (WINAPI *recovery)(PVOID, PVOID, DWORD, DWORD) = (void *)GetProcAddress(k, "RegisterApplicationRecoveryCallback"), (WINAPI *callback)(HANDLE, PVOID *, PVOID *, PDWORD, PDWORD) = (void *)GetProcAddress(k, "GetApplicationRecoveryCallback");
    HRESULT (WINAPI *set_wer)(DWORD) = (void *)GetProcAddress(k, "WerSetFlags"), (WINAPI *get_wer)(HANDLE, PDWORD) = (void *)GetProcAddress(k, "WerGetFlags");
    WCHAR line[64] = L"";
    DWORD n = 64, f = 0, wait = 0;
    PVOID cb = NULL, arg = NULL;
    CHECK(DuplicateHandle(me, me, me, &p, PROCESS_VM_READ, FALSE, 0), "DuplicateHandle: %lu", GetLastError());
    CHECK(restart(L"-again", 0) == S_OK && recovery((void *)spin_us, &n, 6000, 0) == S_OK && set_wer(4) == S_OK, "registering");
    HRESULT hr = settings(p, line, &n, &f);
    CHECK(hr == S_OK && !wcscmp(line, L"-again"), "GetApplicationRestartSettings: %lx, \"%ls\"", hr, line);
    hr = callback(p, &cb, &arg, &wait, &f);
    CHECK(hr == S_OK && cb == (void *)spin_us && arg == &n, "GetApplicationRecoveryCallback: %lx, %p", hr, cb);
    hr = get_wer(p, &f);
    CHECK(hr == S_OK && f == 4, "WerGetFlags: %lx, %lx", hr, f);
    CloseHandle(p);
}

/* ---------------------------------------------------------------- gap */
static LONGLONG (WINAPI *hook)(int, DWORD);
static volatile LONG clock_runs = -1;
static void after_gap(void) { clock_runs = (LONG)hook(58, 1); ExitThread(3); }
static void group_gap(void)
{
    static __attribute__((aligned(16))) char stack[0x8000];
    hook = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    int runs = 0, tried = 0;
    for (int i = 0; i < 3; i++) {
        CONTEXT c = { .ContextFlags = CONTEXT_CONTROL };
        clock_runs = -1;
        /* (no frame of the program's: the context is applied where the thread stands, not at the return of its call) */
        HANDLE th = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)hook, (void *)57, 0, NULL);
        LONGLONG slow = hook(58, 0);
        CHECK(SuspendThread(th) == 0 && GetThreadContext(th, &c), "SuspendThread, GetThreadContext: %lu", GetLastError());
        SP(c) = (ULONG_PTR)stack + sizeof stack - 0x100 - sizeof(void *);
        PC(c) = (ULONG_PTR)after_gap;
        CHECK(SetThreadContext(th, &c) && ResumeThread(th) == 1, "SetThreadContext, ResumeThread: %lu", GetLastError());
        DWORD code = 0;
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 3, "the thread ends with %lx", code);
        CloseHandle(th);
        tried += slow != 0;
        runs += clock_runs != 0;
    }
    CHECK(tried, "the clock never was slow: nothing was tested");
    CHECK(runs == 3, "%d of 3 times the clock did not run for a thread moved from the end of its wait (slow before: %d)", 3 - runs, tried);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *g = argc > 1 ? argv[1] : "";
    if (!strcmp(g, "raise")) group_raise();
    else if (!strcmp(g, "overflow")) group_overflow();
    else if (!strcmp(g, "many")) group_many();
    else if (!strcmp(g, "rights")) group_rights();
    else if (!strcmp(g, "gap")) group_gap();
    else { printf("unknown group %s\n", g); return 2; }
    if (!fails) printf("SUSPEND %s OK\n", g);
    return fails != 0;
}
