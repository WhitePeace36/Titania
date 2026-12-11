/* Fibers: switching, fiber data, per-fiber FLS, floating-point state, stack bounds, recursion on a
 * fiber stack, deletion, and a fiber procedure that returns (its thread exits). */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static void *main_fiber, *f1, *f2;
static int trace[16], ntrace;
static DWORD fls;
static volatile int fls_destroyed;
static void WINAPI fls_cb(void *v) { if (v == (void *)0xF2) fls_destroyed++; }

static int deep(int n) { volatile char pad[256]; pad[0] = (char)n; return n ? deep(n - 1) + pad[0] - (char)n + 1 : 0; }

static void WINAPI proc1(void *p)
{
    CHECK(p == (void *)0x1111 && GetFiberData() == p && GetCurrentFiber() == f1);
    double x = 1.5;
    trace[ntrace++] = 1;
    FlsSetValue(fls, (void *)0xF1);
    SwitchToFiber(f2);
    CHECK(x * 2 == 3.0);                       /* floating-point registers survive */
    CHECK(FlsGetValue(fls) == (void *)0xF1);   /* our own FLS value, not fiber 2's */
    trace[ntrace++] = 3;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    volatile char here;
    CHECK((char *)&here < (char *)tib->StackBase && (char *)&here > (char *)tib->StackLimit);   /* bounds of this fiber's stack */
    CHECK(deep(1000) == 1000);                 /* ~300 KiB of recursion */
    SwitchToFiber(main_fiber);
}
static void WINAPI proc2(void *p)
{
    CHECK(p == (void *)0x2222 && GetFiberData() == p);
    CHECK(FlsGetValue(fls) == NULL);           /* a fresh fiber starts without values */
    FlsSetValue(fls, (void *)0xF2);
    trace[ntrace++] = 2;
    SwitchToFiber(f1);
    CHECK(0);                                  /* never resumed */
}

static volatile int returned_proc_ran;
static void WINAPI returning(void *p) { (void)p; returned_proc_ran = 1; }
static DWORD WINAPI thread_with_fiber(void *arg)
{
    (void)arg;
    void *me = ConvertThreadToFiber(NULL);
    void *f = CreateFiber(0, returning, NULL);
    if (!me || !f) return 1;
    SwitchToFiber(f);                          /* returning() returns: this thread ends here */
    return 2;
}

/* FlsAlloc/FlsFree/FlsGetValue/FlsSetValue (Wine's kernel32/tests/fiber.c values) */
static volatile LONG fls_free_cb_calls; static void *volatile fls_free_cb_last;
static void WINAPI fls_free_cb(void *v) { InterlockedIncrement(&fls_free_cb_calls); fls_free_cb_last = v; }
static void WINAPI fls_other_cb(void *v) { if (v) fls_free_cb_last = (void *)0xBAD; }
static HANDLE fls_set_ev, fls_go_ev; static DWORD fls_thread_index;
static DWORD WINAPI fls_thread(void *p)
{
    (void)p;
    FlsSetValue(fls_thread_index, (void *)0x7777);
    SetEvent(fls_set_ev);
    WaitForSingleObject(fls_go_ev, 10000);
    return FlsGetValue(fls_thread_index) == NULL ? 0 : 1;   /* cleared by FlsFree on the other thread */
}
static void test_fls_free(void)
{
    DWORD i;
    /* failures: index 0, out of range, not allocated */
    SetLastError(0xdeadbeef); CHECK(!FlsFree(0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!FlsFree(FLS_OUT_OF_INDEXES) && GetLastError() == ERROR_INVALID_PARAMETER);
    i = FlsAlloc(NULL);
    CHECK(i != FLS_OUT_OF_INDEXES && i != 0);
    CHECK(FlsFree(i));
    SetLastError(0xdeadbeef); CHECK(!FlsFree(i) && GetLastError() == ERROR_INVALID_PARAMETER);   /* freed twice */
    SetLastError(0xdeadbeef); CHECK(!FlsSetValue(0, (void *)1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(FlsGetValue(0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    /* success: FlsGetValue clears the last error */
    i = FlsAlloc(NULL);
    CHECK(FlsSetValue(i, (void *)0x1234));
    SetLastError(0xdeadbeef); CHECK(FlsGetValue(i) == (void *)0x1234 && GetLastError() == ERROR_SUCCESS);
    CHECK(FlsFree(i));

    /* bug: FlsFree neither ran the callback nor cleared the values, so the next FlsAlloc of the
     * index found another owner's stale pointer and its callback got it at thread exit */
    fls_free_cb_calls = 0; fls_free_cb_last = NULL;
    i = FlsAlloc(fls_free_cb);
    CHECK(FlsSetValue(i, (void *)0x1587));
    CHECK(FlsFree(i) && fls_free_cb_calls == 1 && fls_free_cb_last == (void *)0x1587);
    DWORD j = FlsAlloc(fls_other_cb);
    CHECK(j == i);                       /* the same index again (not a requirement, makes the check meaningful) */
    CHECK(FlsGetValue(j) == NULL);       /* starts out empty */
    CHECK(FlsFree(j));
    /* a NULL value: no callback */
    fls_free_cb_calls = 0;
    i = FlsAlloc(fls_free_cb);
    CHECK(FlsSetValue(i, NULL) && FlsFree(i) && fls_free_cb_calls == 0);
    /* values of other threads: their callbacks run here, the values are cleared */
    fls_free_cb_calls = 0; fls_free_cb_last = NULL;
    fls_thread_index = FlsAlloc(fls_free_cb);
    fls_set_ev = CreateEventA(NULL, FALSE, FALSE, NULL); fls_go_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, fls_thread, NULL, 0, NULL);
    CHECK(WaitForSingleObject(fls_set_ev, 10000) == WAIT_OBJECT_0);
    CHECK(FlsFree(fls_thread_index) && fls_free_cb_calls == 1 && fls_free_cb_last == (void *)0x7777);
    SetEvent(fls_go_ev);
    DWORD code = 99;
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 0);
    CHECK(fls_free_cb_calls == 1);       /* not again at the thread's exit */
    CloseHandle(t); CloseHandle(fls_set_ev); CloseHandle(fls_go_ev);
}

/* The stack at a fiber procedure's entry: x86 esp = 12 mod 16, as Proton 11 enters it (Windows promises 4-byte
 * alignment only; Linux code the procedure calls inherits it), x64 rsp = 8 mod 16. Bug: x86 entered it with esp = 4 mod
 * 16, the thread start's value (tests/stackalign.c checks the other entries). The probe records it and goes on in
 * sp_rest, as a tail call. */
volatile DWORD sp_mod[4] = { 99, 99, 99, 99 }, sp_args[4];
volatile int sp_n;
void WINAPI fiber_sp_probe(void *p);
void WINAPI fiber_sp_rest(void *p) { sp_args[sp_n++ & 3] = (DWORD)(ULONG_PTR)p; SwitchToFiber(main_fiber); }
#ifdef _WIN64
__asm__(".globl fiber_sp_probe\nfiber_sp_probe:\n    movq %rsp, %rax\n    andl $15, %eax\n    movl sp_n(%rip), %edx\n    andl $3, %edx\n"
        "    leaq sp_mod(%rip), %r8\n    movl %eax, (%r8,%rdx,4)\n    jmp fiber_sp_rest\n");
#else
__asm__(".globl _fiber_sp_probe@4\n_fiber_sp_probe@4:\n    movl %esp, %eax\n    andl $15, %eax\n    movl _sp_n, %edx\n    andl $3, %edx\n"
        "    movl %eax, _sp_mod(,%edx,4)\n    jmp _fiber_sp_rest@4\n");
#endif
static void fiber_stack_tests(void)
{
    DWORD want = sizeof(void *) == 8 ? 8 : 12;
    /* the default stack, sizes that are not multiples of 16, a large one: the same at every entry */
    static const SIZE_T sizes[4][2] = { { 0, 0 }, { 4100, 8196 }, { 65536 + 4, 65536 + 12 }, { 1 << 20, 4 << 20 } };
    for (int i = 0; i < 4; i++) {
        void *f = CreateFiberEx(sizes[i][0], sizes[i][1], 0, fiber_sp_probe, (void *)(ULONG_PTR)(0x5150 + i));
        CHECK(f != NULL);
        if (!f) continue;
        SwitchToFiber(f);
        if (sp_mod[i] != want) printf("FAIL fiber %d: entry stack %lu mod 16, want %lu\n", i, sp_mod[i], want);
        CHECK(sp_mod[i] == want && sp_args[i] == 0x5150u + i);
        DeleteFiber(f);
    }
}
int main(void)
{
    CHECK(!IsThreadAFiber());
    CHECK(!ConvertFiberToThread() && GetLastError() == ERROR_ALREADY_THREAD);
    fls = FlsAlloc(fls_cb);
    main_fiber = ConvertThreadToFiber((void *)0xABCD);
    CHECK(main_fiber && IsThreadAFiber() && GetFiberData() == (void *)0xABCD && GetCurrentFiber() == main_fiber);
    CHECK(ConvertThreadToFiber(NULL) == NULL && GetLastError() == ERROR_ALREADY_FIBER);
    /* FIBER_FLAG_FLOAT_SWITCH is the only flag (Windows: ERROR_INVALID_PARAMETER, checked first) */
    SetLastError(0);
    CHECK(ConvertThreadToFiberEx(NULL, 0x80000000u) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(CreateFiberEx(0, 0, 2, proc2, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    void *base = tib->StackBase;
    FlsSetValue(fls, (void *)0xF0);
    f1 = CreateFiber(0, proc1, (void *)0x1111);
    f2 = CreateFiberEx(64 << 10, 512 << 10, FIBER_FLAG_FLOAT_SWITCH, proc2, (void *)0x2222);
    CHECK(f1 && f2);
    double y = 2.25;
    SwitchToFiber(f1);
    CHECK(ntrace == 3 && trace[0] == 1 && trace[1] == 2 && trace[2] == 3);
    CHECK(y * 4 == 9.0);
    CHECK(GetCurrentFiber() == main_fiber && tib->StackBase == base);   /* our stack bounds are back */
    CHECK(FlsGetValue(fls) == (void *)0xF0);
    DeleteFiber(f2);
    CHECK(fls_destroyed == 1);                 /* FLS callbacks ran for the deleted fiber */
    DeleteFiber(f1);
    fiber_stack_tests();
    CHECK(ConvertFiberToThread() && !IsThreadAFiber());

    HANDLE t = CreateThread(NULL, 0, thread_with_fiber, NULL, 0, NULL);
    DWORD code = 99;
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 0 && returned_proc_ran);
    CloseHandle(t);

    test_fls_free();

    if (!fails) printf("FIBER OK\n");
    return fails;
}
