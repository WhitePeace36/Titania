#include <stdio.h>
#include <windows.h>
static int finally_ran = 0;
static LONG WINAPI veh(EXCEPTION_POINTERS *ep) { return EXCEPTION_CONTINUE_SEARCH; }
static int filter(DWORD code, int *seen) { *seen = code; return EXCEPTION_EXECUTE_HANDLER; }
__attribute__((noinline)) static void poke(volatile int *p, int v) { *p = v; }          /* faults */
__attribute__((noinline)) static int divide(volatile int *a, volatile int *b) { return *a / *b; }
__attribute__((noinline)) static void inner(volatile int *p) {
    __try { poke(p, 42); }             /* access violation in a callee */
    __finally { finally_ran++; }       /* must run during unwind */
}
int main(void) {
    AddVectoredExceptionHandler(1, veh);
    int seen = 0, ok = 1;
    __try { inner((volatile int *)0x10); printf("not reached\n"); ok = 0; }
    __except (filter(GetExceptionCode(), &seen)) { printf("caught AV: code=%#x finally_ran=%d\n", seen, finally_ran); }
    if (seen != (int)0xC0000005 || finally_ran != 1) ok = 0;
    __try { RaiseException(0xE0001234, 0, 0, NULL); ok = 0; }
    __except (GetExceptionCode() == 0xE0001234 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { printf("caught RaiseException 0xE0001234\n"); }
    volatile int zero = 0; int r = 0;
    volatile int ten = 10;
    __try { r = divide(&ten, &zero); ok = 0; }
    __except (EXCEPTION_EXECUTE_HANDLER) { printf("caught divide by zero: %#lx\n", GetExceptionCode()); if (GetExceptionCode() != EXCEPTION_INT_DIVIDE_BY_ZERO) ok = 0; }
    for (int i = 0; i < 1000; i++) { __try { poke((volatile int *)0, i); } __except (EXCEPTION_EXECUTE_HANDLER) { r++; } }
    printf("1000 faults handled: %d\n", r);
    if (r != 1000) ok = 0;
    printf("%s\n", ok ? "SEH OK" : "SEH FAIL");
    return !ok;
}
