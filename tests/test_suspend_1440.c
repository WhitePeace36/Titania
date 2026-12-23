/* SuspendThread, SetThreadContext and ResumeThread on threads that are where a stop is difficult (batch SUSPEND). One group per run:
 *   raise     a context set while the thread is inside a raise is applied, and the raise is over (SC-1)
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
static volatile LONG in_phase, phase, late_handlers, has_landed, in_target, moved;   /* moved: the context is set */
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
    if (!setjmp(deep_jb)) { __writefsdword(0, (DWORD)chain); RaiseException(CODE, 0, 0, NULL); }
    __writefsdword(0, (DWORD)first.prev);
    return 1;
}
#endif
static DWORD WINAPI raiser(void *p)
{
    char room[0x4000];
    (void)p;
    safe_sp = (ULONG_PTR)room + 0x2000;
    try_deep();
    while (!moved) YieldProcessor();
    in_target = 1;
    return 1;
}
static __thread jmp_buf jmp;
static volatile LONG quit, loops;
static LONG CALLBACK jump_out(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == CODE + 1) longjmp(jmp, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI looper(void *p)
{
    char room[0x4000];
    (void)p;
    safe_sp = (ULONG_PTR)room + 0x2000;
    while (!quit) {
        if (!setjmp(jmp)) RaiseException(CODE + 1, 0, 0, NULL);
        InterlockedIncrement(&loops);
    }
    return 1;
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
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *g = argc > 1 ? argv[1] : "";
    if (!strcmp(g, "raise")) group_raise();
    else { printf("unknown group %s\n", g); return 2; }
    if (!fails) printf("SUSPEND %s OK\n", g);
    return fails != 0;
}
