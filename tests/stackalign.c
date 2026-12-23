/* i386 stack alignment at the crossings from Windows code into host code (missing-queue P1, topic 253).
 * Windows guarantees only 4-byte stack alignment on x86; GCC/glibc code expects esp = 12 mod 16 at a function's entry
 * and keeps SSE values on the stack with movaps (CachyOS lib32-glibc 2.44's fork: a general protection fault,
 * BattleBit's EAC launcher, topic 207e). The 32-bit runtime is built with -mincoming-stack-boundary=2, so every
 * function it compiles realigns before it calls on; the asm entries (WOW64 transition, unix calls) align too.
 * Here builtins are entered at every esp mod 16 (0, 4, 8, 12) straight from asm (tests/stackalign.h) on paths that
 * reach host code needing the alignment: process creation (fork/spawn), threads, files, printf of floating point,
 * large copies, locks (their contended slow paths too), TLS, library loading, and the callbacks a builtin runs
 * (qsort, exceptions, APCs, fibers, InitOnce), which enter builtins misaligned again. Without the realignment these crash (the build's own SSE spills fault
 * first). x64: the same calls at the ABI's alignment (sanity).
 * "stackalign.exe bench": ns per call of the hot exports (GetTickCount, TlsGetValue, Enter/LeaveCriticalSection, QPC). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <windows.h>
#include "stackalign.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d (mod %u): %s\n", __LINE__, cur_mod, #c); fails++; } } while (0)
static unsigned cur_mod;

#ifdef _WIN64
static uintptr_t call_n(const void *fn, unsigned n, const uintptr_t *a)
{
    switch (n) {
    case 0: return ((uintptr_t (*)(void))fn)();
    case 1: return ((uintptr_t (*)(uintptr_t))fn)(a[0]);
    case 2: return ((uintptr_t (*)(uintptr_t, uintptr_t))fn)(a[0], a[1]);
    case 3: return ((uintptr_t (*)(uintptr_t, uintptr_t, uintptr_t))fn)(a[0], a[1], a[2]);
    case 4: return ((uintptr_t (*)(uintptr_t, uintptr_t, uintptr_t, uintptr_t))fn)(a[0], a[1], a[2], a[3]);
    case 5: return ((uintptr_t (*)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t))fn)(a[0], a[1], a[2], a[3], a[4]);
    case 6: return ((uintptr_t (*)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t))fn)(a[0], a[1], a[2], a[3], a[4], a[5]);
    case 7: return ((uintptr_t (*)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t))fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6]);
    default: return ((uintptr_t (*)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t))fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9]);
    }
}
#define CALL(mod, fn, ...) ({ const uintptr_t a_[] = { 0, __VA_ARGS__ }; (void)(mod); call_n((const void *)(fn), sizeof a_ / sizeof *a_ - 1, a_ + 1); })
#else
#define CALL(mod, fn, ...) ({ const uintptr_t a_[] = { 0, __VA_ARGS__ }; call_at_sp((const void *)(fn), (mod), sizeof a_ / sizeof *a_ - 1, a_ + 1); })
#endif
#define P(x) ((uintptr_t)(x))

typedef int (__cdecl *sprintf_fn)(char *, const char *, ...);
typedef void *(__cdecl *memcpy_fn)(void *, const void *, size_t);
typedef void (__cdecl *qsort_fn)(void *, size_t, size_t, int (__cdecl *)(const void *, const void *));
static sprintf_fn crt_sprintf;
static memcpy_fn crt_memcpy;
static qsort_fn crt_qsort;
static volatile LONG cb_ok;

/* msvcrt's sprintf with doubles (two stack slots each on x86) entered at 'mod': the host printf's float path */
static int float_text(unsigned mod, char *buf)
{
    double d = 3.25, e = -1.5e10;
    uint32_t dw[2], ew[2];
    memcpy(dw, &d, 8);
    memcpy(ew, &e, 8);
#ifdef _WIN64
    (void)dw; (void)ew; (void)mod;
    crt_sprintf(buf, "%f %.3e %g", d, e, 0.5);
#else
    double h = 0.5; uint32_t hw[2]; memcpy(hw, &h, 8);
    CALL(mod, crt_sprintf, P(buf), P("%f %.3e %g"), dw[0], dw[1], ew[0], ew[1], hw[0], hw[1]);
#endif
    return !strcmp(buf, "3.250000 -1.500e+010 0.5") || !strcmp(buf, "3.250000 -1.500e+10 0.5");
}

static int __cdecl cmp_int(const void *a, const void *b)
{
    char buf[64];
    if (float_text((cur_mod + 4) & 15, buf)) InterlockedIncrement(&cb_ok);   /* a callback entering builtins misaligned again */
    return *(const int *)a - *(const int *)b;
}
static LONG CALLBACK veh(EXCEPTION_POINTERS *ep)
{
    char buf[64];
    if (ep->ExceptionRecord->ExceptionCode != 0xE0000253) return EXCEPTION_CONTINUE_SEARCH;
    if (float_text((cur_mod + 8) & 15, buf)) InterlockedIncrement(&cb_ok);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void CALLBACK apc(ULONG_PTR arg)
{
    char buf[64];
    if (arg == 253 && float_text((cur_mod + 12) & 15, buf)) InterlockedIncrement(&cb_ok);
}
#ifndef _WIN64
static EXCEPTION_DISPOSITION __cdecl unwind_cb(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d)
{
    char buf[64];
    (void)f; (void)c; (void)d;
    if ((r->ExceptionFlags & 2 /* EXCEPTION_UNWINDING */) && float_text((cur_mod + 4) & 15, buf))
        InterlockedIncrement(&cb_ok);
    return ExceptionContinueSearch;
}
#endif
static void *main_fiber;
static void CALLBACK fiber_proc(void *arg)
{
    char buf[64];
    for (;;) {
        if (arg == (void *)253 && float_text(cur_mod, buf)) InterlockedIncrement(&cb_ok);
        CALL(cur_mod, SwitchToFiber, P(main_fiber));
    }
}
static DWORD WINAPI thread_proc(void *arg)
{
    char buf[64];
    return float_text((unsigned)(uintptr_t)arg, buf) ? 0x253 : 1;
}

/* The lock exports' contended paths: a slow path called from asm (TT_COLD_CALL) out of an export that keeps no
 * aligned frame, which must realign itself before it reaches the host futex or the program's InitOnce callback
 * (review 253 M1: only the uncontended paths ran misaligned). A helper thread holds or waits on the lock. */
static struct {
    CRITICAL_SECTION cs;
    SRWLOCK srw;
    INIT_ONCE once;
    HANDLE ready;
    volatile LONG flag, word;
    BOOL (WINAPI *wait_on_address)(volatile void *, void *, SIZE_T, DWORD);
} lk;
enum { HOLD_CS, HOLD_SRW_EXCL, HOLD_SRW_SHARED, WAIT_CS, WAIT_SRW_EXCL, WAIT_SRW_SHARED, WAIT_ADDR, RUN_ONCE };
static BOOL CALLBACK once_cb(INIT_ONCE *o, void *p, void **c)
{
    char buf[64];
    (void)o;
    if (p == (void *)2) Sleep(60);   /* RUN_ONCE: the main thread meanwhile waits in the slow path */
    if (float_text((cur_mod + 4) & 15, buf)) InterlockedIncrement(&cb_ok);   /* entered from the slow path, misaligned */
    if (c) *c = (void *)0x2530;
    return p != (void *)1;   /* 1: the callback fails */
}
static DWORD WINAPI lock_thread(void *arg)
{
    LONG zero = 0;
    void *ctx = NULL;
    switch ((uintptr_t)arg) {
    case HOLD_CS: EnterCriticalSection(&lk.cs); SetEvent(lk.ready); Sleep(60); LeaveCriticalSection(&lk.cs); break;
    case HOLD_SRW_EXCL: AcquireSRWLockExclusive(&lk.srw); SetEvent(lk.ready); Sleep(60); ReleaseSRWLockExclusive(&lk.srw); break;
    case HOLD_SRW_SHARED: AcquireSRWLockShared(&lk.srw); SetEvent(lk.ready); Sleep(60); ReleaseSRWLockShared(&lk.srw); break;
    case WAIT_CS: SetEvent(lk.ready); EnterCriticalSection(&lk.cs); lk.flag = 1; LeaveCriticalSection(&lk.cs); break;
    case WAIT_SRW_EXCL: SetEvent(lk.ready); AcquireSRWLockExclusive(&lk.srw); lk.flag = 1; ReleaseSRWLockExclusive(&lk.srw); break;
    case WAIT_SRW_SHARED: SetEvent(lk.ready); AcquireSRWLockShared(&lk.srw); lk.flag = 1; ReleaseSRWLockShared(&lk.srw); break;
    case WAIT_ADDR:
        SetEvent(lk.ready);
        while (lk.word == 0) lk.wait_on_address(&lk.word, &zero, sizeof zero, 10000);
        lk.flag = 1;
        break;
    case RUN_ONCE: SetEvent(lk.ready); if (!InitOnceExecuteOnce(&lk.once, once_cb, (void *)2, &ctx)) return 1; break;
    }
    return 0;
}
static HANDLE start_lock_thread(unsigned op)
{
    ResetEvent(lk.ready);
    lk.flag = 0;
    HANDLE t = CreateThread(NULL, 0, lock_thread, (void *)(uintptr_t)op, 0, NULL);
    CHECK(t && WaitForSingleObject(lk.ready, 10000) == WAIT_OBJECT_0);
    return t;
}
static int join(HANDLE t)
{
    DWORD code = 1;
    int ok = t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 0;
    if (t) CloseHandle(t);
    return ok;
}
static void run_locks(unsigned mod)
{
    void *ctx;
    DWORD t0;
    HANDLE t;
    /* InitOnceExecuteOnce: the first run (callback from the slow path), the done path, a failing callback */
    InitOnceInitialize(&lk.once);
    cb_ok = 0; ctx = NULL;
    CHECK(CALL(mod, InitOnceExecuteOnce, P(&lk.once), P(once_cb), 0, P(&ctx)) == TRUE && cb_ok == 1 && ctx == (void *)0x2530);
    ctx = NULL;
    CHECK(CALL(mod, InitOnceExecuteOnce, P(&lk.once), P(once_cb), 0, P(&ctx)) == TRUE && cb_ok == 1 && ctx == (void *)0x2530);
    InitOnceInitialize(&lk.once);
    cb_ok = 0;
    CHECK(CALL(mod, InitOnceExecuteOnce, P(&lk.once), P(once_cb), 1, 0) == FALSE && cb_ok == 1);   /* failure path */
    CHECK(CALL(mod, InitOnceExecuteOnce, P(&lk.once), P(once_cb), 0, 0) == TRUE && cb_ok == 2);    /* not done: runs again */
    /* ... and waiting while another thread runs it */
    InitOnceInitialize(&lk.once);
    cb_ok = 0;
    t = start_lock_thread(RUN_ONCE);
    Sleep(20);
    ctx = NULL;
    CHECK(CALL(mod, InitOnceExecuteOnce, P(&lk.once), P(once_cb), 0, P(&ctx)) == TRUE && ctx == (void *)0x2530 && cb_ok == 1);
    CHECK(join(t));
    /* SRW locks, uncontended */
    InitializeSRWLock(&lk.srw);
    CALL(mod, AcquireSRWLockExclusive, P(&lk.srw));
    CHECK(!TryAcquireSRWLockShared(&lk.srw));
    CALL(mod, ReleaseSRWLockExclusive, P(&lk.srw));
    CALL(mod, AcquireSRWLockShared, P(&lk.srw));
    CALL(mod, AcquireSRWLockShared, P(&lk.srw));
    CHECK(!TryAcquireSRWLockExclusive(&lk.srw));
    CALL(mod, ReleaseSRWLockShared, P(&lk.srw));
    CALL(mod, ReleaseSRWLockShared, P(&lk.srw));
    CHECK(TryAcquireSRWLockExclusive(&lk.srw));
    ReleaseSRWLockExclusive(&lk.srw);
    /* contended: the caller sleeps in the slow path (futex wait) */
    t = start_lock_thread(HOLD_CS);
    t0 = GetTickCount();
    CALL(mod, EnterCriticalSection, P(&lk.cs));
    CHECK(GetTickCount() - t0 >= 20 && lk.cs.RecursionCount == 1 && lk.cs.OwningThread == (HANDLE)(uintptr_t)GetCurrentThreadId());
    CALL(mod, LeaveCriticalSection, P(&lk.cs));
    CHECK(join(t));
    t = start_lock_thread(HOLD_SRW_EXCL);
    t0 = GetTickCount();
    CALL(mod, AcquireSRWLockExclusive, P(&lk.srw));
    CHECK(GetTickCount() - t0 >= 20);
    CALL(mod, ReleaseSRWLockExclusive, P(&lk.srw));
    CHECK(join(t));
    t = start_lock_thread(HOLD_SRW_EXCL);
    t0 = GetTickCount();
    CALL(mod, AcquireSRWLockShared, P(&lk.srw));
    CHECK(GetTickCount() - t0 >= 20);
    CALL(mod, ReleaseSRWLockShared, P(&lk.srw));
    CHECK(join(t));
    t = start_lock_thread(HOLD_SRW_SHARED);
    t0 = GetTickCount();
    CALL(mod, AcquireSRWLockExclusive, P(&lk.srw));
    CHECK(GetTickCount() - t0 >= 20);
    CALL(mod, ReleaseSRWLockExclusive, P(&lk.srw));
    CHECK(join(t));
    /* a release that wakes a sleeper (the wake slow path) */
    CALL(mod, EnterCriticalSection, P(&lk.cs));
    t = start_lock_thread(WAIT_CS);
    Sleep(60);
    CHECK(lk.flag == 0);
    CALL(mod, LeaveCriticalSection, P(&lk.cs));
    CHECK(join(t) && lk.flag == 1);
    CALL(mod, AcquireSRWLockExclusive, P(&lk.srw));
    t = start_lock_thread(WAIT_SRW_EXCL);
    Sleep(60);
    CHECK(lk.flag == 0);
    CALL(mod, ReleaseSRWLockExclusive, P(&lk.srw));
    CHECK(join(t) && lk.flag == 1);
    CALL(mod, AcquireSRWLockShared, P(&lk.srw));
    t = start_lock_thread(WAIT_SRW_EXCL);
    Sleep(60);
    CHECK(lk.flag == 0);
    CALL(mod, ReleaseSRWLockShared, P(&lk.srw));   /* the last shared owner wakes the writer */
    CHECK(join(t) && lk.flag == 1);
    CALL(mod, AcquireSRWLockExclusive, P(&lk.srw));
    t = start_lock_thread(WAIT_SRW_SHARED);
    Sleep(60);
    CHECK(lk.flag == 0);
    CALL(mod, ReleaseSRWLockExclusive, P(&lk.srw));
    CHECK(join(t) && lk.flag == 1);
    /* WakeByAddressAll with a sleeper; with none it returns at once */
    CHECK(lk.wait_on_address != NULL);
    if (lk.wait_on_address) {
        lk.word = 0;
        t = start_lock_thread(WAIT_ADDR);
        Sleep(60);
        CHECK(lk.flag == 0);
        lk.word = 1;
        CALL(mod, WakeByAddressAll, P(&lk.word));
        CHECK(join(t) && lk.flag == 1);
        CALL(mod, WakeByAddressAll, P(&lk.word));
        CALL(mod, WakeByAddressSingle, P(&lk.word));
    }
}

#ifndef _WIN64
/* Direct WOW64 transition (call fs:[0xC0]) with esp = mod mod 16 at tt_wow64_transition entry, and ntdll!_alldvrm /
 * _aulldvrm with esp = mod mod 16 at entry (capturing EDX:EAX quotient and EBX:ECX remainder). */
extern LONG call_wow64_at_sp(uint32_t ssn, unsigned mod, unsigned n, const uintptr_t *args);
extern void call_dvrm_at_sp(const void *fn, unsigned mod, uint64_t a, uint64_t b, uint64_t *q, uint64_t *r);
__asm__(".text\n"
        ".globl _call_wow64_at_sp\n"
        "_call_wow64_at_sp:\n"
        "    pushl %ebp\n"
        "    movl %esp, %ebp\n"
        "    pushl %esi\n"
        "    pushl %edi\n"
        "    pushl %ebx\n"
        "    movl 16(%ebp), %ecx\n"          /* n */
        "    movl 20(%ebp), %esi\n"          /* args */
        "    andl $-16, %esp\n"
        "    subl $64, %esp\n"
        "    leal 8(,%ecx,4), %edx\n"        /* 4*n args + 4 dummy stub ret + 4 call ret */
        "    addl 12(%ebp), %edx\n"
        "    negl %edx\n"
        "    andl $15, %edx\n"
        "    subl %edx, %esp\n"
        "    testl %ecx, %ecx\n"
        "    jz 2f\n"
        "1:  pushl -4(%esi,%ecx,4)\n"
        "    decl %ecx\n"
        "    jnz 1b\n"
        "2:  pushl $0\n"                     /* dummy stub caller return address */
        "    movl 8(%ebp), %eax\n"           /* SSN */
        "    call *%fs:0xc0\n"
        "    leal -12(%ebp), %esp\n"
        "    popl %ebx\n"
        "    popl %edi\n"
        "    popl %esi\n"
        "    popl %ebp\n"
        "    ret\n"
        ".globl _call_dvrm_at_sp\n"
        "_call_dvrm_at_sp:\n"
        "    pushl %ebp\n"
        "    movl %esp, %ebp\n"
        "    pushl %esi\n"
        "    pushl %edi\n"
        "    pushl %ebx\n"
        "    movl 32(%ebp), %esi\n"          /* q */
        "    movl 36(%ebp), %edi\n"          /* r */
        "    andl $-16, %esp\n"
        "    subl $64, %esp\n"
        "    movl 12(%ebp), %edx\n"
        "    addl $20, %edx\n"               /* 16 bytes args + 4 bytes return addr */
        "    negl %edx\n"
        "    andl $15, %edx\n"
        "    subl %edx, %esp\n"
        "    pushl 28(%ebp)\n"               /* b_hi */
        "    pushl 24(%ebp)\n"               /* b_lo */
        "    pushl 20(%ebp)\n"               /* a_hi */
        "    pushl 16(%ebp)\n"               /* a_lo */
        "    call *8(%ebp)\n"
        "    movl %eax, (%esi)\n"
        "    movl %edx, 4(%esi)\n"
        "    movl %ecx, (%edi)\n"
        "    movl %ebx, 4(%edi)\n"
        "    leal -12(%ebp), %esp\n"
        "    popl %ebx\n"
        "    popl %edi\n"
        "    popl %esi\n"
        "    popl %ebp\n"
        "    ret\n");
#endif

static void run_mod(unsigned mod, const char *self, const char *tmpfile)
{
    char buf[64];
    cur_mod = mod;
    printf("entering builtins at esp = %u mod 16\n", mod);
#ifndef _WIN64
    CHECK(CALL(mod, sp_probe) == mod);   /* the helper itself */
#endif
    /* hot exports */
    DWORD t = GetTickCount();
    DWORD t2 = (DWORD)CALL(mod, GetTickCount);
    CHECK(t2 - t < 10000);
    DWORD idx = TlsAlloc();
    CHECK(idx != TLS_OUT_OF_INDEXES);
    TlsSetValue(idx, (void *)0x253);
    SetLastError(0xdead);
    CHECK(CALL(mod, TlsGetValue, idx) == 0x253 && GetLastError() == ERROR_SUCCESS);
    CHECK(CALL(mod, TlsGetValue, TLS_OUT_OF_INDEXES) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);   /* failure path */
    TlsFree(idx);
    CRITICAL_SECTION cs;
    InitializeCriticalSection(&cs);
    CALL(mod, EnterCriticalSection, P(&cs));
    CALL(mod, EnterCriticalSection, P(&cs));   /* recursion */
    CHECK(cs.RecursionCount == 2);
    CALL(mod, LeaveCriticalSection, P(&cs));
    CALL(mod, LeaveCriticalSection, P(&cs));
    CHECK(CALL(mod, TryEnterCriticalSection, P(&cs)) == TRUE);
    LeaveCriticalSection(&cs);
    DeleteCriticalSection(&cs);
    run_locks(mod);
    LARGE_INTEGER q = { { 0, 0 } };
    CHECK(CALL(mod, QueryPerformanceCounter, P(&q)) && q.QuadPart > 0);
    /* CRT: printf of floating point, a large copy */
    memset(buf, 0, sizeof buf);
    CHECK(float_text(mod, buf));
    size_t big = 4 << 20;
    char *src = malloc(big), *dst = malloc(big);
    if (src && dst) {
        for (size_t i = 0; i < big; i++) src[i] = (char)(i * 7);
        CHECK(CALL(mod, crt_memcpy, P(dst + 1), P(src + 3), big - 3) == P(dst + 1));   /* unaligned ends */
        CHECK(!memcmp(dst + 1, src + 3, big - 3));
        CHECK(CALL(mod, crt_memcpy, P(dst), P(src), 0) == P(dst));                     /* nothing */
    }
    free(src);
    free(dst);
    /* callbacks: a builtin calls the program back, which enters builtins misaligned again */
    int v[64];
    for (int i = 0; i < 64; i++) v[i] = (i * 37) % 64;
    cb_ok = 0;
    CALL(mod, crt_qsort, P(v), 64, sizeof *v, P(cmp_int));
    int sorted = 1;
    for (int i = 0; i < 64; i++) sorted &= v[i] == i;
    CHECK(sorted && cb_ok > 0);
    void *h = AddVectoredExceptionHandler(1, veh);
    cb_ok = 0;
    CALL(mod, RaiseException, 0xE0000253, 0, 0, 0);
    CHECK(cb_ok == 1);
    /* RtlRaiseException, RtlCaptureStackBackTrace, GetProcAddress wine-name path, RtlUnwind, longjmp at every esp mod 16 */
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll"), k32 = GetModuleHandleA("kernel32.dll"), crt = GetModuleHandleA("msvcrt.dll");
        void *p_rtl_raise = (void *)GetProcAddress(nt, "RtlRaiseException");
        void *p_bt = (void *)GetProcAddress(k32, "RtlCaptureStackBackTrace");
        void *p_gpa = (void *)GetProcAddress(k32, "GetProcAddress");
        void *p_lj = (void *)GetProcAddress(crt, "longjmp");
        if (p_rtl_raise) {
            EXCEPTION_RECORD er; memset(&er, 0, sizeof er); er.ExceptionCode = 0xE0000253;
            cb_ok = 0;
            CALL(mod, p_rtl_raise, P(&er));
            CHECK(cb_ok == 1);
        }
        if (p_bt) {
            void *frames[4] = { 0 };
            CHECK(CALL(mod, p_bt, 0, 4, P(frames), 0) > 0);
        }
        if (p_gpa) {
            HMODULE ogl = LoadLibraryA("opengl32.dll");
            CHECK(ogl && CALL(mod, p_gpa, P(ogl), P("wglWineExportDmaBufWINE")) == 0);
            CHECK(CALL(mod, p_gpa, P(nt), P("__wine_get_unix_env")) != 0);
            if (ogl) FreeLibrary(ogl);
        }
        if (p_lj) {
            jmp_buf jb;
            int jv = setjmp(jb);
            if (jv == 0) { CALL(mod, p_lj, P(jb), 9); CHECK(0); }
            else CHECK(jv == 9);
        }
#ifndef _WIN64
        void *p_unwind = (void *)GetProcAddress(nt, "RtlUnwind");
        if (p_unwind) {
            NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
            /* one struct: the inner record lies below the outer one, as a chain does (two variables: the compiler chose, and
             * the unwind to a frame below the head is C0000029 on Windows too: q1440.run.stackalign, x86) */
            struct { EXCEPTION_REGISTRATION_RECORD top, stop; } ch;
            ch.stop.Next = tib->ExceptionList; ch.stop.Handler = (PEXCEPTION_ROUTINE)unwind_cb;
            ch.top.Next = &ch.stop; ch.top.Handler = (PEXCEPTION_ROUTINE)unwind_cb;
            tib->ExceptionList = &ch.top;
            cb_ok = 0;
            CHECK(CALL(mod, p_unwind, P(&ch.stop), 0, 0, 0x1234) == 0x1234 && cb_ok == 1 && tib->ExceptionList == &ch.stop);
            tib->ExceptionList = ch.stop.Next;
        }
#endif
    }
    RemoveVectoredExceptionHandler(h);
    cb_ok = 0;
    CHECK(QueueUserAPC(apc, GetCurrentThread(), 253));
    CHECK(CALL(mod, SleepEx, 0, TRUE) == WAIT_IO_COMPLETION && cb_ok == 1);
    CHECK(CALL(mod, SleepEx, 0, TRUE) == 0);   /* nothing queued */
    main_fiber = ConvertThreadToFiber(NULL);
    CHECK(main_fiber != NULL);
    void *f = (void *)CALL(mod, CreateFiber, 0, P(fiber_proc), 253);
    CHECK(f != NULL);
    if (main_fiber && f) {
        cb_ok = 0;
        CALL(mod, SwitchToFiber, P(f));
        CALL(mod, SwitchToFiber, P(f));
        CHECK(cb_ok == 2);
        CALL(mod, DeleteFiber, P(f));
    }
    CHECK(CALL(mod, ConvertFiberToThread) == TRUE);
    /* threads, processes (fork/spawn in the host libc), files, library loading */
    HANDLE th = (HANDLE)CALL(mod, CreateThread, 0, 0, P(thread_proc), mod, 0, 0);
    DWORD code = 0;
    CHECK(th && WaitForSingleObject(th, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 0x253);
    if (th) CloseHandle(th);
    char cmd[MAX_PATH + 16];
    snprintf(cmd, sizeof cmd, "\"%s\" child", self);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CALL(mod, CreateProcessA, P(self), P(cmd), 0, 0, FALSE, 0, 0, 0, P(&si), P(&pi)));
    code = 0;
    CHECK(pi.hProcess && WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 42);
    if (pi.hProcess) { CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
    SetLastError(0);
    CHECK(!CALL(mod, CreateProcessA, P("C:\\no\\such\\program.exe"), 0, 0, 0, FALSE, 0, 0, 0, P(&si), P(&pi))
          && (GetLastError() == ERROR_PATH_NOT_FOUND || GetLastError() == ERROR_FILE_NOT_FOUND));   /* failure path */
    HANDLE fh = (HANDLE)CALL(mod, CreateFileA, P(tmpfile), GENERIC_READ | GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    CHECK(fh != INVALID_HANDLE_VALUE);
    DWORD done = 0;
    CHECK(CALL(mod, WriteFile, P(fh), P("stack"), 5, P(&done), 0) && done == 5);
    CHECK(CALL(mod, GetFileSize, P(fh), 0) == 5);
    CloseHandle(fh);
    CHECK(CALL(mod, DeleteFileA, P(tmpfile)));
    CHECK(!CALL(mod, DeleteFileA, P(tmpfile)) && GetLastError() == ERROR_FILE_NOT_FOUND);
    HMODULE m = (HMODULE)CALL(mod, LoadLibraryA, P("version.dll"));
    CHECK(m != NULL && CALL(mod, GetProcAddress, P(m), P("GetFileVersionInfoSizeW")) != 0);
    if (m) CALL(mod, FreeLibrary, P(m));
    CHECK(CALL(mod, LoadLibraryA, P("no_such_253.dll")) == 0 && GetLastError() == ERROR_MOD_NOT_FOUND);
    /* Vulkan i386/x64 thunks called at every esp mod 16 (topic 524) */
    {
        HMODULE vk = LoadLibraryA("vulkan-1.dll");
        if (vk) {
            void *p_ver = (void *)GetProcAddress(vk, "vkEnumerateInstanceVersion");
            void *p_gpa = (void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
            void *p_ext = (void *)GetProcAddress(vk, "vkEnumerateInstanceExtensionProperties");
            if (p_ver) {
                uint32_t ver = 0;
                CHECK((int)CALL(mod, p_ver, P(&ver)) == 0 && ver >= (1u << 22));
            }
            if (p_gpa) {
                void *resolved = (void *)CALL(mod, p_gpa, 0, P("vkEnumerateInstanceVersion"));
                CHECK(resolved != NULL);
            }
            if (p_ext) {
                uint32_t cnt = 0;
                int vr = (int)CALL(mod, p_ext, 0, P(&cnt), 0);
                CHECK(vr == 0 || vr == -13 /* VK_ERROR_INITIALIZATION_FAILED without ICD */);
            }
            FreeLibrary(vk);
        }
    }
#ifndef _WIN64
    /* Direct WOW64 syscall crossing (implemented, three arguments, out-of-range) and ntdll _alldvrm/_aulldvrm (topic 524) */
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        /* Windows 10 SSNs: NtClose = 0x0F, NtYieldExecution = 0x46, NtMapUserPhysicalPagesScatter = 0x03 (implemented since
         * ntdll wave 3; every ntdll number is now, so no STATUS_NOT_IMPLEMENTED crossing is left to enter) */
        const uintptr_t bad_h[] = { (uintptr_t)0xdead0 };
        CHECK(call_wow64_at_sp(0x0Fu, mod, 1, bad_h) == (LONG)0xC0000008L /* STATUS_INVALID_HANDLE */);
        LONG yst = call_wow64_at_sp(0x46u, mod, 0, NULL);
        CHECK(yst == 0 || yst == 0x40000024L /* STATUS_NO_YIELD_PERFORMED */);
        const uintptr_t ua[] = { 0, 0, 0 };
        CHECK(call_wow64_at_sp(0x03u, mod, 3, ua) == 0 /* no pages: STATUS_SUCCESS */);
        CHECK(call_wow64_at_sp(0x1FFEu, mod, 0, NULL) == (LONG)0xC000001CL /* STATUS_INVALID_SYSTEM_SERVICE */);
        void *p_sdvrm = (void *)GetProcAddress(nt, "_alldvrm");
        void *p_udvrm = (void *)GetProcAddress(nt, "_aulldvrm");
        CHECK(p_sdvrm && p_udvrm);
        if (p_sdvrm) {
            int64_t a = -1000000000007LL, b = 97LL;
            uint64_t q = 0, r = 0;
            call_dvrm_at_sp(p_sdvrm, mod, (uint64_t)a, (uint64_t)b, &q, &r);
            CHECK((int64_t)q == (a / b) && (int64_t)r == (a % b));
        }
        if (p_udvrm) {
            uint64_t a = 0xFEDCBA9876543210ULL, b = 1000000007ULL, q = 0, r = 0;
            call_dvrm_at_sp(p_udvrm, mod, a, b, &q, &r);
            CHECK(q == (a / b) && r == (a % b));
        }
    }
#endif
}

#ifndef _WIN64
/* esp mod 16 at the first instruction of a program routine the runtime starts on a stack of its own, as Proton 11
 * enters it (topic 264; Windows promises 4-byte alignment only, but Linux code the routine calls inherits the stack:
 * the EAC fork case, tests/threads.c). Each probe stores it in entry_sp and jumps on to its routine's _go body.
 * Bugs: fibers got 4 (want 12), _beginthreadex's routine 4 (want 8), QueueUserWorkItem's 12 (want 8), the program's TLS
 * callbacks 12 (want 4), SEH handlers 12 (want 0; the unwind pass 12 or 4 by the caller's stack); DllMain and a DLL's TLS callbacks (Proton 0) share the loader's path. */
volatile LONG entry_sp = -1;
#define ENTRY_PROBE(name, n) __asm__(".globl _" #name "@" #n "\n_" #name "@" #n ":\n    movl %esp, %eax\n    andl $15, %eax\n" \
                                     "    movl %eax, _entry_sp\n    jmp _" #name "_go@" #n "\n")
static volatile LONG got_sp;
static HANDLE entry_ev;
static void entry_seen(void) { got_sp = entry_sp; SetEvent(entry_ev); }
DWORD WINAPI ep_thread(void *); ENTRY_PROBE(ep_thread, 4); DWORD WINAPI ep_thread_go(void *p) { entry_seen(); return 0; }
void WINAPI ep_fiber(void *); ENTRY_PROBE(ep_fiber, 4); void WINAPI ep_fiber_go(void *p) { entry_seen(); SwitchToFiber(p); }
void WINAPI ep_wait(void *, BOOLEAN); ENTRY_PROBE(ep_wait, 8); void WINAPI ep_wait_go(void *p, BOOLEAN b) { entry_seen(); }
void WINAPI ep_simple(void *, void *); ENTRY_PROBE(ep_simple, 8); void WINAPI ep_simple_go(void *i, void *p) { entry_seen(); }
void WINAPI ep_tp3(void *, void *, void *); ENTRY_PROBE(ep_tp3, 12); void WINAPI ep_tp3_go(void *i, void *p, void *o) { entry_seen(); }
void WINAPI ep_tp4(void *, void *, void *, DWORD); ENTRY_PROBE(ep_tp4, 16); void WINAPI ep_tp4_go(void *i, void *p, void *o, DWORD r) { entry_seen(); }
static volatile LONG tls_attach_sp = -1;
void WINAPI ep_tls(void *, DWORD, void *); ENTRY_PROBE(ep_tls, 12);
void WINAPI ep_tls_go(void *h, DWORD r, void *x) { if (r == DLL_PROCESS_ATTACH) tls_attach_sp = entry_sp; }
const PIMAGE_TLS_CALLBACK ep_tls_cb __attribute__((section(".CRT$XLB"), used)) = (PIMAGE_TLS_CALLBACK)ep_tls;
EXCEPTION_DISPOSITION __cdecl ep_seh(EXCEPTION_RECORD *, void *, CONTEXT *, void *);
__asm__(".globl _ep_seh\n_ep_seh:\n    movl %esp, %eax\n    andl $15, %eax\n    movl %eax, _entry_sp\n    jmp _ep_seh_go\n");
EXCEPTION_DISPOSITION __cdecl ep_seh_go(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d)
{
    if (r->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) { entry_seen(); return ExceptionContinueSearch; }
    if (r->ExceptionCode != 0xE0000264) return ExceptionContinueSearch;
    entry_seen();
    return ExceptionContinueExecution;
}
static void entry_check(const char *what, LONG want)
{
    LONG got = WaitForSingleObject(entry_ev, 5000) == WAIT_OBJECT_0 ? got_sp : -1;
    if (got != want) { printf("FAIL %s: entry stack %ld mod 16, want %ld\n", what, got, want); fails++; }
}
static void entry_points(void)
{
    typedef uintptr_t (__cdecl *bt_fn)(void *, unsigned, void *, void *, unsigned, unsigned *);
    typedef uintptr_t (__cdecl *bt0_fn)(void *, unsigned, void *);
    HMODULE crt = LoadLibraryA("ucrtbase.dll");   /* Proton 11: 8 here, 12 in msvcrt/msvcr*; one builtin serves both */
    bt_fn bt = (bt_fn)GetProcAddress(crt, "_beginthreadex");
    bt0_fn bt0 = (bt0_fn)GetProcAddress(crt, "_beginthread");
    entry_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    got_sp = tls_attach_sp; SetEvent(entry_ev); entry_check("the program's TLS callback", 4);
    /* an SEH handler, raised at every esp mod 16: the dispatcher's own alignment */
    struct { void *prev, *handler; } reg; __asm__ volatile("movl %%fs:0, %0" : "=r"(reg.prev)); reg.handler = (void *)ep_seh;
    __asm__ volatile("movl %0, %%fs:0" :: "r"(&reg) : "memory");
    for (unsigned mod = 0; mod < 16; mod += 4) { call_at_sp((const void *)RaiseException, mod, 4, (const uintptr_t[]){ 0xE0000264, 0, 0, 0 }); entry_check("SEH handler", 0); }
    __asm__ volatile("movl %0, %%fs:0" :: "r"(reg.prev) : "memory");
    /* the unwind pass, RtlUnwind called at every esp mod 16: caller-relative on Proton (8-byte aligned) */
    for (unsigned mod = 0; mod < 16; mod += 4) {
        __asm__ volatile("movl %0, %%fs:0" :: "r"(&reg) : "memory");
        call_at_sp((const void *)RtlUnwind, mod, 4, (const uintptr_t[]){ (uintptr_t)reg.prev, 0, 0, 0 });
        entry_check("SEH handler (RtlUnwind)", mod < 8 ? 12 : 4);
        __asm__ volatile("movl %0, %%fs:0" :: "r"(reg.prev) : "memory");
    }
    HANDLE t = CreateThread(NULL, 0, ep_thread, NULL, 0, NULL);
    entry_check("CreateThread", 4); WaitForSingleObject(t, INFINITE); CloseHandle(t);
    t = (HANDLE)bt(NULL, 0, (void *)ep_thread, NULL, 0, NULL);
    entry_check("_beginthreadex", 8); WaitForSingleObject(t, INFINITE); CloseHandle(t);
    bt0((void *)ep_thread, 0, NULL);
    entry_check("_beginthread", 8);
    void *self = ConvertThreadToFiber(NULL), *f = CreateFiber(0, (LPFIBER_START_ROUTINE)ep_fiber, self);
    SwitchToFiber(f); entry_check("fiber", 12); DeleteFiber(f); ConvertFiberToThread();
    QueueUserWorkItem(ep_thread, NULL, 0); entry_check("QueueUserWorkItem", 8);
    HANDLE tq; CHECK(CreateTimerQueueTimer(&tq, NULL, ep_wait, NULL, 1, 0, 0)); entry_check("CreateTimerQueueTimer", 12);
    DeleteTimerQueueTimer(NULL, tq, INVALID_HANDLE_VALUE);
    HANDLE on = CreateEventA(NULL, TRUE, TRUE, NULL), rw;
    CHECK(RegisterWaitForSingleObject(&rw, on, ep_wait, NULL, INFINITE, WT_EXECUTEONLYONCE)); entry_check("RegisterWaitForSingleObject", 12);
    UnregisterWaitEx(rw, INVALID_HANDLE_VALUE);
    CHECK(TrySubmitThreadpoolCallback((PTP_SIMPLE_CALLBACK)ep_simple, NULL, NULL)); entry_check("TrySubmitThreadpoolCallback", 12);
    PTP_WORK w = CreateThreadpoolWork((PTP_WORK_CALLBACK)ep_tp3, NULL, NULL); SubmitThreadpoolWork(w); entry_check("thread pool work", 12);
    WaitForThreadpoolWorkCallbacks(w, FALSE); CloseThreadpoolWork(w);
    PTP_TIMER tm = CreateThreadpoolTimer((PTP_TIMER_CALLBACK)ep_tp3, NULL, NULL); FILETIME due = { (DWORD)-10000, (DWORD)-1 };
    SetThreadpoolTimer(tm, &due, 0, 0); entry_check("thread pool timer", 12); WaitForThreadpoolTimerCallbacks(tm, FALSE); CloseThreadpoolTimer(tm);
    PTP_WAIT pw = CreateThreadpoolWait((PTP_WAIT_CALLBACK)ep_tp4, NULL, NULL);
    SetThreadpoolWait(pw, on, NULL); entry_check("thread pool wait", 12); WaitForThreadpoolWaitCallbacks(pw, FALSE); CloseThreadpoolWait(pw);
    CloseHandle(on); CloseHandle(entry_ev);
}
#endif

static BOOL CALLBACK once_fn(INIT_ONCE *o, void *p, void **c) { (void)o; (void)p; (void)c; return TRUE; }
static void bench(void)
{
    enum { N = 10000000 };
    LARGE_INTEGER f, a, b, q;
    SRWLOCK srw = SRWLOCK_INIT;
    INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    QueryPerformanceFrequency(&f);
    DWORD idx = TlsAlloc();
    CRITICAL_SECTION cs;
    InitializeCriticalSection(&cs);
    volatile DWORD sink = 0;
#define B(name, stmt) do { QueryPerformanceCounter(&a); for (int i = 0; i < N; i++) { stmt; } QueryPerformanceCounter(&b); \
        printf("bench %-28s %6.2f ns/call\n", name, (double)(b.QuadPart - a.QuadPart) * 1e9 / (double)f.QuadPart / N); } while (0)
    for (int round = 0; round < 2; round++) {
        B("GetTickCount", sink += GetTickCount());
        B("TlsGetValue", sink += (DWORD)(uintptr_t)TlsGetValue(idx));
        B("Enter+LeaveCriticalSection", (EnterCriticalSection(&cs), LeaveCriticalSection(&cs)));
        B("QueryPerformanceCounter", (QueryPerformanceCounter(&q), sink += q.LowPart));
        B("Acquire+ReleaseSRWLockExclusive", (AcquireSRWLockExclusive(&srw), ReleaseSRWLockExclusive(&srw)));
        B("Acquire+ReleaseSRWLockShared", (AcquireSRWLockShared(&srw), ReleaseSRWLockShared(&srw)));
        B("InitOnceExecuteOnce (done)", sink += InitOnceExecuteOnce(&once, once_fn, NULL, NULL));
        B("GetCurrentThreadId", sink += GetCurrentThreadId());
    }
#undef B
    DeleteCriticalSection(&cs);
    TlsFree(idx);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) return 42;
    setvbuf(stdout, NULL, _IONBF, 0);   /* the lines before a crash */
    if (argc > 1 && !strcmp(argv[1], "bench")) { bench(); return 0; }
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    crt_sprintf = (sprintf_fn)GetProcAddress(crt, "sprintf");
    crt_memcpy = (memcpy_fn)GetProcAddress(crt, "memcpy");
    crt_qsort = (qsort_fn)GetProcAddress(crt, "qsort");
    CHECK(crt_sprintf && crt_memcpy && crt_qsort);
    InitializeCriticalSection(&lk.cs);
    lk.ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    lk.wait_on_address = (void *)GetProcAddress(LoadLibraryA("kernelbase.dll"), "WaitOnAddress");
    if (fails) return 1;
    char self[MAX_PATH], tmp[MAX_PATH], tmpfile[MAX_PATH + 32];
    GetModuleFileNameA(NULL, self, sizeof self);
    GetTempPathA(sizeof tmp, tmp);
    snprintf(tmpfile, sizeof tmpfile, "%sstackalign 253.tmp", tmp);   /* (a space in the path) */
#ifdef _WIN64
    run_mod(8, self, tmpfile);
#else
    for (unsigned mod = 0; mod < 16; mod += 4) run_mod(mod, self, tmpfile);
    entry_points();
#endif
    if (!fails) printf("STACKALIGN OK\n");
    return fails;
}
