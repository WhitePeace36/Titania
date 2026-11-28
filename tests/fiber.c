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

int main(void)
{
    CHECK(!IsThreadAFiber());
    CHECK(!ConvertFiberToThread() && GetLastError() == ERROR_ALREADY_THREAD);
    fls = FlsAlloc(fls_cb);
    main_fiber = ConvertThreadToFiber((void *)0xABCD);
    CHECK(main_fiber && IsThreadAFiber() && GetFiberData() == (void *)0xABCD && GetCurrentFiber() == main_fiber);
    CHECK(ConvertThreadToFiber(NULL) == NULL && GetLastError() == ERROR_ALREADY_FIBER);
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
    CHECK(ConvertFiberToThread() && !IsThreadAFiber());

    HANDLE t = CreateThread(NULL, 0, thread_with_fiber, NULL, 0, NULL);
    DWORD code = 99;
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 0 && returned_proc_ran);
    CloseHandle(t);

    if (!fails) printf("FIBER OK\n");
    return fails;
}
