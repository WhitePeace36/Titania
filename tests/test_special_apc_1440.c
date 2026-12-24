/* Wave 1440, CRR-1, W19-197: when the routine of QueueUserAPC2(QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC) runs (bug: TRUE, but never in a thread
 * that computes or sits in WaitOnAddress, a lock or ReadFile, and in the middle of Sleep and WaitForSingleObject).
 *   waits    recorded on Windows 11 26100 x64, q1440.special.special.* (sweep383): not while the thread is in a wait that is not alertable, which keeps
 *            its length and result, but when it is over; an alertable one ends at once with C0h; TIM2-10 (sweep: RUN21 EM 3): the timer stays signaled
 *   computes a thread that computes: at once; none is lost, the thread's registers stay
 * x86 (recorded): FALSE, ERROR_NOT_SUPPORTED. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { int ok_ = !!(c); printf("%s ", ok_ ? "    " : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!ok_) fails++; } while (0)
static BOOL (WINAPI *apc2)(PAPCFUNC, HANDLE, ULONG_PTR, ULONG);
static volatile LONG ran, wrong_thread;
static volatile DWORD target;
static void CALLBACK routine(ULONG_PTR p) { if (p != 7 || GetCurrentThreadId() != target) wrong_thread = 1; InterlockedIncrement(&ran); }

#ifdef _WIN64
enum { SLEEP, SLEEPEX0, SLEEPEX1, WAIT1, WAITNT, DELAY, ADDRESS, SRW, CS, READ, TIMER1, STATES };
static const struct { const char *name; DWORD result; int at_once; } states[] = {
    { "Sleep", 0, 0 }, { "SleepEx, not alertable", 0, 0 }, { "SleepEx, alertable", 0xC0, 1 }, { "WaitForSingleObject", 0x102, 0 }, { "NtWaitForSingleObject", 0x102, 0 },
    { "NtDelayExecution", 0, 0 }, { "WaitOnAddress", 0, 0 }, { "AcquireSRWLockExclusive", 0, 0 }, { "EnterCriticalSection", 0, 0 }, { "ReadFile of a pipe", 1, 0 },
    { "WaitForSingleObjectEx of a timer, alertable", 0xC0, 1 },
};
static SRWLOCK srw = SRWLOCK_INIT;
static CRITICAL_SECTION cs;
static HANDLE rd, wr, never, timer;
static volatile LONG word, about, over;
static volatile DWORD result;
static volatile LONG ran_after;
static volatile LONGLONG lasted;
static LONG (NTAPI *nt_delay)(BOOLEAN, LARGE_INTEGER *), (NTAPI *nt_wait)(HANDLE, BOOLEAN, LARGE_INTEGER *);
static BOOL (WINAPI *on_address)(volatile void *, void *, SIZE_T, DWORD);
static LONGLONG now_ms(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return c.QuadPart * 1000 / f.QuadPart; }
enum { LONG_MS = 150 };

static DWORD WINAPI in_state(void *p)
{
    LARGE_INTEGER t = { .QuadPart = -LONG_MS * 10000LL };
    LONG zero = 0;
    char b; DWORD n = 0, r = 0;
    target = GetCurrentThreadId();
    LONGLONG from = now_ms();
    about = 1;
    switch ((int)(INT_PTR)p) {
    case SLEEP: Sleep(LONG_MS); break;
    case SLEEPEX0: r = SleepEx(LONG_MS, FALSE); break;
    case SLEEPEX1: r = SleepEx(LONG_MS, TRUE); break;
    case WAIT1: r = WaitForSingleObject(never, LONG_MS); break;
    case WAITNT: r = (DWORD)nt_wait(never, FALSE, &t); break;
    case DELAY: r = (DWORD)nt_delay(FALSE, &t); break;
    case ADDRESS: r = (DWORD)on_address(&word, &zero, 4, LONG_MS); break;
    case SRW: AcquireSRWLockExclusive(&srw); ReleaseSRWLockExclusive(&srw); break;
    case CS: EnterCriticalSection(&cs); LeaveCriticalSection(&cs); break;
    case READ: r = (DWORD)ReadFile(rd, &b, 1, &n, NULL) && n == 1 && b == 'x'; break;
    case TIMER1: r = WaitForSingleObjectEx(timer, 2000, TRUE); break;
    }
    lasted = now_ms() - from;
    ran_after = ran; result = r;
    over = 1;
    return 0;
}
static void test_waits(void)
{
    never = CreateEventA(NULL, TRUE, FALSE, NULL);
    timer = CreateWaitableTimerA(NULL, TRUE, NULL);
    InitializeCriticalSection(&cs);
    CreatePipe(&rd, &wr, NULL, 0);
    for (int k = 0; k < STATES; k++) {
        DWORD n;
        ran = about = over = 0;
        AcquireSRWLockExclusive(&srw); EnterCriticalSection(&cs);
        HANDLE t = CreateThread(NULL, 0, in_state, (void *)(INT_PTR)k, 0, NULL);
        while (!about) Sleep(1);
        Sleep(30);
        BOOL ok = apc2(routine, t, 7, 1);
        for (int i = 0; i < 40 && !(states[k].at_once ? ran && over : 0); i++) Sleep(1);
        LONG while_waiting = ran, was_over = over;
        if (k == TIMER1) { LARGE_INTEGER due = { .QuadPart = -1 }; SetWaitableTimer(timer, &due, 0, NULL, NULL, FALSE); }
        LeaveCriticalSection(&cs); ReleaseSRWLockExclusive(&srw);
        if (k == READ) WriteFile(wr, "x", 1, &n, NULL);
        DWORD w = WaitForSingleObject(t, 3000);
        CHECK(ok && !w && while_waiting == states[k].at_once && was_over == states[k].at_once && ran_after == 1 && ran == 1 && !wrong_thread && result == states[k].result &&
              (states[k].at_once ? lasted < LONG_MS : k >= SRW || lasted >= LONG_MS - 2),
              "%s: QueueUserAPC2 %d, ran while it waits %ld, after the wait %ld, in the end %ld, result %lx, %lld ms", states[k].name, ok, while_waiting, ran_after, ran, result, lasted);
        CloseHandle(t);
    }
    CHECK(WaitForSingleObject(timer, 1000) == 0, "the timer is still signaled");
}
/* 40 threads in WaitOnAddress, each with one */
static volatile LONG each[40], many_in, many_word, early;
static void CALLBACK count_mine(ULONG_PTR p) { InterlockedIncrement(&each[p]); }
static DWORD WINAPI many(void *p)
{
    LONG zero = 0;
    InterlockedIncrement(&many_in);
    while (!many_word) on_address(&many_word, &zero, 4, INFINITE);
    return each[(INT_PTR)p] == 1;
}
static void test_many(void)
{
    void (WINAPI *wake)(void *) = (void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "WakeByAddressAll");
    HANDLE t[40];
    int good = 0;
    for (int i = 0; i < 40; i++) t[i] = CreateThread(NULL, 65536, many, (void *)(INT_PTR)i, 0, NULL);
    while (many_in < 40) Sleep(1);
    Sleep(20);
    for (int i = 0; i < 40; i++) if (!apc2(count_mine, t[i], i, 1)) fails++;
    Sleep(20);
    for (int i = 0; i < 40; i++) early += each[i];
    many_word = 1; wake((void *)&many_word);
    for (int i = 0; i < 40; i++) {
        DWORD code = 0;
        if (!WaitForSingleObject(t[i], 3000) && GetExitCodeThread(t[i], &code)) good += code;
        CloseHandle(t[i]);
    }
    CHECK(good == 40 && !early, "40 threads in WaitOnAddress: the routine had run when the wait came back in %d, during it in %ld", good, early);
}

/* every register but rcx and rsp holds its own value while the loop runs, the carry flag is set; the number that did not survive */
static volatile LONGLONG stop;
int registers_loop(volatile LONGLONG *stop, int avx);
__asm__(".text\n.globl registers_loop\nregisters_loop:\n"
        "    push %rbx\n    push %rbp\n    push %rsi\n    push %rdi\n    push %r12\n    push %r13\n    push %r14\n    push %r15\n    sub $0x128, %rsp\n"
        ".irp n,6,7,8,9,10,11,12,13,14,15\n    movups %xmm\\n, 0x20+(\\n-6)*16(%rsp)\n.endr\n"
        "    mov %rcx, 0x100(%rsp)\n    mov %rdx, 0x108(%rsp)\n"
        ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n    mov $(0xfff*(\\n+1)), %eax\n    movd %eax, %xmm\\n\n    pshufd $0, %xmm\\n, %xmm\\n\n.endr\n"
        "    test %edx, %edx\n    jz 1f\n"
        ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n    vinsertf128 $1, %xmm\\n, %ymm\\n, %ymm\\n\n.endr\n"
        "1:  mov %rcx, %rax\n    mov $0x102, %edx\n    mov $0x103, %ebx\n    mov $0x105, %ebp\n    mov $0x106, %esi\n    mov $0x107, %edi\n"
        ".irp n,8,9,10,11,12,13,14,15\n    mov $(0x100+\\n), %r\\n\n.endr\n"
        "    stc\n"
        "2:  mov (%rax), %rcx\n    jrcxz 2b\n"
        "    mov $0, %ecx\n    adc $0, %ecx\n    xor $1, %ecx\n"   /* rcx: the count */
        ".macro same r, v\n    cmp $\\v, \\r\n    je 77f\n    inc %ecx\n77:\n.endm\n"
        "    cmp 0x100(%rsp), %rax\n    je 3f\n    inc %ecx\n3:\n"
        "    same %rdx, 0x102\n    same %rbx, 0x103\n    same %rbp, 0x105\n    same %rsi, 0x106\n    same %rdi, 0x107\n"
        ".irp n,8,9,10,11,12,13,14,15\n    same %r\\n, 0x100+\\n\n.endr\n"
        ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n    movd %xmm\\n, %eax\n    same %eax, 0xfff*(\\n+1)\n    pextrw $7, %xmm\\n, %eax\n    same %eax, 0\n    pextrw $6, %xmm\\n, %eax\n    same %eax, (0xfff*(\\n+1))&0xffff\n.endr\n"
        "    cmpl $0, 0x108(%rsp)\n    je 4f\n"
        ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n    vextractf128 $1, %ymm\\n, %xmm\\n\n    vmovd %xmm\\n, %eax\n    same %eax, 0xfff*(\\n+1)\n.endr\n"
        "    vzeroupper\n"
        "4:  mov %ecx, %eax\n"
        ".irp n,6,7,8,9,10,11,12,13,14,15\n    movups 0x20+(\\n-6)*16(%rsp), %xmm\\n\n.endr\n"
        "    add $0x128, %rsp\n    pop %r15\n    pop %r14\n    pop %r13\n    pop %r12\n    pop %rdi\n    pop %rsi\n    pop %rbp\n    pop %rbx\n    ret\n");
static DWORD WINAPI compute(void *p)
{
    target = GetCurrentThreadId();
    about = 1;
    return (DWORD)registers_loop(&stop, (int)(INT_PTR)p);
}
static void CALLBACK dirty(ULONG_PTR p)
{
    __asm__ volatile("pcmpeqd %%xmm0, %%xmm0\n    movdqa %%xmm0, %%xmm1\n    movdqa %%xmm0, %%xmm5\n    mov $-1, %%r8\n    mov %%r8, %%r9\n    mov %%r8, %%r10\n    mov %%r8, %%r11\n    clc" ::: "r8", "r9", "r10", "r11", "xmm0", "xmm1", "xmm5");
    if (IsProcessorFeaturePresent(39)) __asm__ volatile("vxorps %%ymm3, %%ymm3, %%ymm3\n    vzeroall" ::: "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    routine(p);
}
/* a thread that computes, calls and allocates: it is met at every kind of place */
static DWORD WINAPI mixed(void *p)
{
    volatile double x = 1;
    (void)p;
    target = GetCurrentThreadId();
    about = 1;
    while (!stop) {
        for (int i = 0; i < 200; i++) x = x * 1.0000001 + 1;
        void *m = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 3000);
        if (!m || *(int *)m) return 1;
        HeapFree(GetProcessHeap(), 0, m);
        WaitForSingleObject(never, 0);
        Sleep(0);
    }
    return 0;
}
static void test_computes(void)
{
    enum { MANY = 1500 };
    int avx = IsProcessorFeaturePresent(39);   /* PF_AVX_INSTRUCTIONS_AVAILABLE */
    never = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int k = 0; k < 2; k++) {
        ran = about = 0; stop = 0;
        HANDLE t = CreateThread(NULL, 0, k ? mixed : compute, (void *)(INT_PTR)avx, 0, NULL);
        while (!about) Sleep(1);
        LONGLONG from = now_ms();
        BOOL ok = apc2(dirty, t, 7, 1);
        while (!ran && now_ms() - from < 1000) YieldProcessor();
        LONGLONG first = now_ms() - from;
        CHECK(ok && ran == 1 && first < 500, "%s: QueueUserAPC2 %d, ran %ld after %lld ms", k ? "a thread that computes, allocates, waits 0 ms" : "a thread that computes", ok, ran, first);
        int queued = 1;
        for (int i = 0; i < MANY; i++) { queued += apc2(dirty, t, 7, 1); if (i % 3 == 0) for (LONG seen = ran; ran == seen && ran < queued && now_ms() - from < 2000; ) YieldProcessor(); }
        while (ran < queued && now_ms() - from < 2500) YieldProcessor();
        LONG all = ran;
        stop = 1;
        DWORD w = WaitForSingleObject(t, 3000), bad = 99;
        GetExitCodeThread(t, &bad);
        CHECK(!w && !bad && !wrong_thread && queued == MANY + 1 && all == queued, "%d more: %ld ran, registers lost: %lu", MANY, all - 1, bad);
        CloseHandle(t);
    }
}
/* two threads that send each other one after the other */
static HANDLE pair[2];
static volatile LONG got[2], sent[2], start;
static void CALLBACK count_pair(ULONG_PTR p) { InterlockedIncrement(&got[p]); }
static DWORD WINAPI sender(void *p)
{
    int me = (int)(INT_PTR)p;
    while (!start) YieldProcessor();
    for (int i = 0; i < 300; i++) sent[me ^ 1] += apc2(count_pair, pair[me ^ 1], me ^ 1, 1);
    LONGLONG from = now_ms();
    InterlockedIncrement(&start);
    while (start < 3 && now_ms() - from < 2000) YieldProcessor();
    while (got[me] < sent[me] && now_ms() - from < 2000) YieldProcessor();
    return 0;
}
static void test_pair(void)
{
    for (int i = 0; i < 2; i++) pair[i] = CreateThread(NULL, 0, sender, (void *)(INT_PTR)i, 0, NULL);
    start = 1;
    DWORD w = WaitForMultipleObjects(2, pair, TRUE, 5000);
    CHECK(!w && got[0] == 300 && got[1] == 300, "two threads send each other 300: wait %lx, %ld and %ld ran", w, got[0], got[1]);
}
/* an exception in the routine is taken by a handler, and the routine goes on */
static volatile LONG handled;
static LONG WINAPI veh(EXCEPTION_POINTERS *e) { if (e->ExceptionRecord->ExceptionCode != 0xE0001440) return EXCEPTION_CONTINUE_SEARCH; handled++; return EXCEPTION_CONTINUE_EXECUTION; }
static void CALLBACK raises(ULONG_PTR p) { RaiseException(0xE0001440, 0, 0, NULL); routine(p); }
static void test_raise(void)
{
    void *h = AddVectoredExceptionHandler(1, veh);
    ran = about = 0; stop = 0;
    HANDLE t = CreateThread(NULL, 0, mixed, NULL, 0, NULL);
    while (!about) Sleep(1);
    BOOL ok = apc2(raises, t, 7, 1);
    LONGLONG from = now_ms();
    while (!ran && now_ms() - from < 1000) YieldProcessor();
    stop = 1;
    DWORD w = WaitForSingleObject(t, 3000), code = 99;
    GetExitCodeThread(t, &code);
    CHECK(ok && ran == 1 && handled == 1 && !w && !code, "an exception in the routine: handled %ld, ran %ld, thread %lx, code %lu", handled, ran, w, code);
    RemoveVectoredExceptionHandler(h);
}
/* the routine switches fibers and comes back on another thread: what waits for the first thread runs there, not on that one */
static void *f1, *f2, *fb;
static HANDLE go_on;
static volatile LONG in_f2, stop_f1;
static volatile DWORD f1_on, second_on;
static void CALLBACK to_f2(ULONG_PTR p) { (void)p; SwitchToFiber(f2); }
static void CALLBACK second(ULONG_PTR p) { (void)p; second_on = GetCurrentThreadId(); }
static void WINAPI fiber2(void *p) { (void)p; in_f2 = 1; WaitForSingleObject(go_on, 3000); ExitThread(5); }
static DWORD WINAPI first_thread(void *p)
{
    (void)p;
    f1 = ConvertThreadToFiber(NULL); f2 = CreateFiber(0, fiber2, NULL);
    while (!stop_f1) f1_on = GetCurrentThreadId();
    SwitchToFiber(fb);
    return 1;
}
static DWORD WINAPI other_thread(void *p) { (void)p; fb = ConvertThreadToFiber(NULL); SwitchToFiber(f1); return 6; }
static void test_fiber(void)
{
    DWORD a, b, ca = 0, cb = 0;
    go_on = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, first_thread, NULL, 0, &a);
    LONGLONG from = now_ms();
    while (!f1_on && now_ms() - from < 1000) Sleep(1);
    BOOL ok = apc2(to_f2, t, 0, 1);
    while (!in_f2 && now_ms() - from < 1000) Sleep(1);
    CHECK(ok && in_f2, "a routine that switches fibers: QueueUserAPC2 %d, there %ld", ok, in_f2);
    if (!in_f2) { TerminateThread(t, 0); return; }
    Sleep(20);   /* (so that it waits) */
    ok = apc2(second, t, 0, 1);
    HANDLE o = CreateThread(NULL, 0, other_thread, NULL, 0, &b);
    from = now_ms();
    while (f1_on != b && now_ms() - from < 1000) Sleep(1);
    CHECK(ok && f1_on == b && !second_on, "it comes back on another thread: goes on there %d, the first thread's next routine ran on %s", f1_on == b, !second_on ? "none yet" : second_on == b ? "the other" : "the first");
    stop_f1 = 1;
    DWORD wo = WaitForSingleObject(o, 1000);
    SetEvent(go_on);
    DWORD wt = WaitForSingleObject(t, 1000);
    GetExitCodeThread(t, &ca); GetExitCodeThread(o, &cb);
    CHECK(!wo && !wt && ca == 5 && cb == 6 && second_on == a, "both end: %lx %lx, codes %lu %lu, the next routine ran on the first: %d", wo, wt, ca, cb, second_on == a);
}
#endif

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "waits";
    setvbuf(stdout, NULL, _IONBF, 0);
    apc2 = (void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "QueueUserAPC2");
    if (!apc2) return 1;
#ifdef _WIN64
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_delay = (void *)GetProcAddress(nt, "NtDelayExecution"); nt_wait = (void *)GetProcAddress(nt, "NtWaitForSingleObject");
    on_address = (void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "WaitOnAddress");
    if (!strcmp(part, "waits")) { test_waits(); test_many(); }
    else { test_computes(); test_pair(); test_raise(); test_fiber(); }
#else
    HANDLE t = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(void *)Sleep, (void *)50, 0, NULL);
    SetLastError(0);
    BOOL ok = apc2(routine, t, 7, 1);
    CHECK(!ok && GetLastError() == ERROR_NOT_SUPPORTED, "QueueUserAPC2 %d, %lu", ok, GetLastError());
    WaitForSingleObject(t, 3000);
    CHECK(!ran, "ran %ld", ran);
#endif
    if (fails) printf("SPECIAL APC %s: %d failed\n", part, fails);
    else printf("SPECIAL APC %s OK\n", part);
    return fails != 0;
}
