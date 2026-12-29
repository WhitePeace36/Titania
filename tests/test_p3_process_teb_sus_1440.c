/* Focused dual-arch regression test for:
 *  - H32-PERF-15: 32-bit fresh + recycled TEB arena slots are zero-initialized across thread spawn/exit waves
 *  - SPB-1: stopping a thread inside exception dispatch never shows win32_start or an out-of-stack SP
 *  - CRR-1b: pe_frame/pe_find recognize executable JIT program memory (WaitOnAddress, SRW lock, ReadFile):
 *            GetThreadContext shows exact JIT return address, SetThreadContext applies on return, and
 *            x64 special APCs run immediately at the end of the wait
 *  - SAV-7: stopping a thread during APC storms (SleepEx, NtDelayExecution, WaitOnAddress+special APCs)
 *           never falls back to win32_start or an out-of-stack SP (tt_susp_ret_tramp disarm + prologue + apc_frame)
 *  - H34-DLK-01: lock-free tt_vm_program_prot_signal in SIG_SUSPEND / apc_place under heavy mem_lock contention
 *  - H34-DLK-02: off-signal tt_kuser_woke in susp_release + tt_in_fault_handler guard around tt_wait_unwound in SIG_SUSPEND */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c, ...) do { int ok_ = !!(c); printf("%s ", ok_ ? "PASS" : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!ok_) fails++; } while (0)

/* ---- 1. H32-PERF-15: fresh & recycled TEB arena zero-initialization across waves ---- */
enum { TEB_WAVE_THREADS = 32, TEB_WAVES = 3 };
static HANDLE teb_go, teb_done_ev;
static volatile LONG teb_ready, teb_bad_zero, teb_bad_teb64;
static ULONG_PTR teb_addrs[TEB_WAVES][TEB_WAVE_THREADS];
static int teb_cur_wave;

static DWORD WINAPI teb_wave_worker(void *arg)
{
    int idx = (int)(INT_PTR)arg;
    BYTE *teb = (BYTE *)NtCurrentTeb();
    teb_addrs[teb_cur_wave][idx] = (ULONG_PTR)teb;

    /* Verify clean initial TEB state before dirtying it. */
    if (GetLastError() != 0) InterlockedIncrement(&teb_bad_zero);
    void *arb = ((NT_TIB *)teb)->ArbitraryUserPointer;
    if (arb != NULL) InterlockedIncrement(&teb_bad_zero);
#ifndef _WIN64
    /* Check untouched TEB32 TLS slots (offset 0xE10, 64 slots) & TEB64 tail at teb - 0x2000. */
    DWORD *tls32 = (DWORD *)(teb + 0xE10);
    for (int i = 0; i < 64; i++) {
        if (tls32[i] == 0xDEADBEEFu) { InterlockedIncrement(&teb_bad_zero); break; }
    }
    BYTE *teb64 = teb - 0x2000;
    /* Unused TEB64 ArbitraryUserPointer at +0x28 and TlsSlots tail at +0x1600..+0x1678 */
    if (*(volatile ULONG64 *)(teb64 + 0x28) != 0) InterlockedIncrement(&teb_bad_teb64);
    for (size_t off = 0x1600; off < 0x1680; off += 8) {
        if (*(volatile ULONG64 *)(teb64 + off) == 0xCAFEBABEDEADBEEFull) {
            InterlockedIncrement(&teb_bad_teb64);
            break;
        }
    }
#else
    ULONG64 *tls64 = (ULONG64 *)(teb + 0x1480);
    for (int i = 0; i < 64; i++) {
        if (tls64[i] == 0xCAFEBABEDEADBEEFull) { InterlockedIncrement(&teb_bad_zero); break; }
    }
#endif

    InterlockedIncrement(&teb_ready);
    WaitForSingleObject(teb_go, 5000);

    /* Dirty TEB slots right before exit so recycled arena slots MUST come back zero-filled. */
    SetLastError(0x12345678u);
    ((NT_TIB *)teb)->ArbitraryUserPointer = (void *)(ULONG_PTR)0x13572468u;
#ifndef _WIN64
    for (int i = 0; i < 64; i++) {
        if (tls32[i] == 0) tls32[i] = 0xDEADBEEFu;
    }
    *(volatile ULONG64 *)(teb64 + 0x28) = 0x1122334455667788ull;
    for (size_t off = 0x1600; off < 0x1680; off += 8)
        *(volatile ULONG64 *)(teb64 + off) = 0xCAFEBABEDEADBEEFull;
#else
    for (int i = 0; i < 64; i++) {
        if (tls64[i] == 0) tls64[i] = 0xCAFEBABEDEADBEEFull;
    }
#endif
    return 0;
}

static void test_teb_arena_zero(void)
{
    teb_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    teb_bad_zero = 0;
    teb_bad_teb64 = 0;
    memset(teb_addrs, 0, sizeof teb_addrs);

    for (int w = 0; w < TEB_WAVES; w++) {
        HANDLE hs[TEB_WAVE_THREADS];
        teb_cur_wave = w;
        teb_ready = 0;
        ResetEvent(teb_go);
        for (int i = 0; i < TEB_WAVE_THREADS; i++)
            hs[i] = CreateThread(NULL, 65536, teb_wave_worker, (void *)(INT_PTR)i, 0, NULL);
        for (int tries = 0; teb_ready < TEB_WAVE_THREADS && tries < 5000; tries++) Sleep(1);
        SetEvent(teb_go);
        DWORD wr = WaitForMultipleObjects(TEB_WAVE_THREADS, hs, TRUE, 5000);
        for (int i = 0; i < TEB_WAVE_THREADS; i++) CloseHandle(hs[i]);
        if (wr != WAIT_OBJECT_0) InterlockedIncrement(&teb_bad_zero);
    }
    CloseHandle(teb_go);

    int reused = 0;
    for (int i = 0; i < TEB_WAVE_THREADS; i++) {
        for (int j = 0; j < TEB_WAVE_THREADS; j++) {
            if (teb_addrs[1][i] && teb_addrs[1][i] == teb_addrs[0][j]) { reused++; break; }
        }
    }
    CHECK(teb_bad_zero == 0 && teb_bad_teb64 == 0,
          "H32-PERF-15 TEB fresh+recycled zeroing across %d waves of %d threads: bad_zero=%ld bad_teb64=%ld reused=%d",
          TEB_WAVES, TEB_WAVE_THREADS, teb_bad_zero, teb_bad_teb64, reused);
#ifndef _WIN64
    CHECK(reused > 0, "H32-PERF-15 32-bit TEB arena actually recycled slots across waves: reused=%d", reused);
#endif
}

/* ---- 2. SPB-1: stopping inside exception dispatch never shows win32_start or bad SP ---- */
static volatile LONG spb_stop, spb_hits;
static volatile ULONG_PTR spb_stk_lo, spb_stk_hi;

static LONG CALLBACK spb_idle_veh(EXCEPTION_POINTERS *e) { (void)e; return EXCEPTION_CONTINUE_SEARCH; }
static LONG CALLBACK spb_veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
#ifdef _WIN64
    e->ContextRecord->Rip = (ULONG_PTR)e->ExceptionRecord->ExceptionAddress + 1;
#else
    e->ContextRecord->Eip = (DWORD)(ULONG_PTR)e->ExceptionRecord->ExceptionAddress + 1;
#endif
    InterlockedIncrement(&spb_hits);
    return EXCEPTION_CONTINUE_EXECUTION;
}

static DWORD WINAPI spb_worker(void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    VirtualQuery(&p, &mbi, sizeof mbi);
    spb_stk_lo = (ULONG_PTR)mbi.AllocationBase;
    spb_stk_hi = (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackBase;
    while (!spb_stop) {
        __asm__ volatile("int3" ::: "memory");
    }
    return 0;
}

static void test_spb1(void)
{
    void *extra[24];
    void *main_h = AddVectoredExceptionHandler(0, spb_veh);
    for (int i = 0; i < 24; i++) extra[i] = AddVectoredExceptionHandler(1, spb_idle_veh);

    spb_stop = 0; spb_hits = 0; spb_stk_lo = 0; spb_stk_hi = 0;
    HANDLE t = CreateThread(NULL, 0, spb_worker, NULL, 0, NULL);
    for (int i = 0; spb_hits < 20 && i < 2000; i++) Sleep(1);

    LONG stops = 0, at_start = 0, bad_sp = 0;
    for (int i = 0; i < 400; i++) {
        if (SuspendThread(t) == 0) {
            CONTEXT __attribute__((aligned(16))) c;
            memset(&c, 0, sizeof c);
            c.ContextFlags = CONTEXT_FULL;
            if (GetThreadContext(t, &c)) {
                stops++;
#ifdef _WIN64
                ULONG_PTR pc = c.Rip, sp = c.Rsp;
#else
                ULONG_PTR pc = c.Eip, sp = c.Esp;
#endif
                if (pc == (ULONG_PTR)spb_worker) at_start++;
                if (sp < spb_stk_lo || sp >= spb_stk_hi) bad_sp++;
            }
            ResumeThread(t);
        }
        for (int k = 0; k < (i & 15); k++) YieldProcessor();
    }
    spb_stop = 1;
    DWORD wr = WaitForSingleObject(t, 3000);
    CloseHandle(t);
    for (int i = 0; i < 24; i++) RemoveVectoredExceptionHandler(extra[i]);
    RemoveVectoredExceptionHandler(main_h);

    CHECK(wr == WAIT_OBJECT_0 && stops >= 300 && at_start == 0 && bad_sp == 0,
          "SPB-1 stops during exception dispatch: stops=%ld at_start=%ld bad_sp=%ld hits=%ld",
          stops, at_start, bad_sp, spb_hits);
}

/* ---- 3. CRR-1b: JIT-called waits (WaitOnAddress, SRW lock, ReadFile) + Get/SetThreadContext + special APC ---- */
static BOOL (WINAPI *pWaitOnAddress)(volatile void *, void *, SIZE_T, DWORD);
static void (WINAPI *pWakeByAddressAll)(void *);
#ifdef _WIN64
static BOOL (WINAPI *pQueueUserAPC2)(PAPCFUNC, HANDLE, ULONG_PTR, ULONG);
#endif

static volatile LONG crr_apc_ran;
static void CALLBACK crr_apc(ULONG_PTR p)
{
    (void)p;
    InterlockedIncrement(&crr_apc_ran);
}

#ifdef _WIN64
struct jit_call_ctx {
    void *fn;
    ULONG_PTR a1, a2, a3, a4, a5;
    volatile LONG *ran_ptr;
    ULONG_PTR observed_ran;
    ULONG_PTR observed_rbx;
    ULONG_PTR ret_val;
};

static BYTE *build_jit_wrapper64(ULONG_PTR *after_call_out)
{
    BYTE *code = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!code) return NULL;
    static const BYTE pre[] = {
        0x53,                               /* push rbx */
        0x41, 0x54,                         /* push r12 */
        0x48, 0x83, 0xEC, 0x38,             /* sub rsp, 0x38 */
        0x49, 0x89, 0xCC,                   /* mov r12, rcx */
        0x48, 0xC7, 0xC3, 0x44, 0x33, 0x22, 0x11, /* mov rbx, 0x11223344 */
        0x49, 0x8B, 0x44, 0x24, 0x28,       /* mov rax, [r12+0x28] */
        0x48, 0x89, 0x44, 0x24, 0x20,       /* mov [rsp+0x20], rax */
        0x49, 0x8B, 0x4C, 0x24, 0x08,       /* mov rcx, [r12+0x08] */
        0x49, 0x8B, 0x54, 0x24, 0x10,       /* mov rdx, [r12+0x10] */
        0x4D, 0x8B, 0x44, 0x24, 0x18,       /* mov r8,  [r12+0x18] */
        0x4D, 0x8B, 0x4C, 0x24, 0x20,       /* mov r9,  [r12+0x20] */
        0x49, 0x8B, 0x04, 0x24,             /* mov rax, [r12+0x00] */
        0xFF, 0xD0,                         /* call rax */
    };
    static const BYTE post[] = {
        0x49, 0x89, 0x44, 0x24, 0x48,       /* mov [r12+0x48], rax */
        0x49, 0x89, 0x5C, 0x24, 0x40,       /* mov [r12+0x40], rbx */
        0x49, 0x8B, 0x44, 0x24, 0x30,       /* mov rax, [r12+0x30] */
        0x8B, 0x00,                         /* mov eax, [rax] */
        0x49, 0x89, 0x44, 0x24, 0x38,       /* mov [r12+0x38], rax */
        0x48, 0x83, 0xC4, 0x38,             /* add rsp, 0x38 */
        0x41, 0x5C,                         /* pop r12 */
        0x5B,                               /* pop rbx */
        0xC3,                               /* ret */
    };
    memcpy(code, pre, sizeof pre);
    *after_call_out = (ULONG_PTR)(code + sizeof pre);
    memcpy(code + sizeof pre, post, sizeof post);
    return code;
}

typedef void (*jit_fn64_t)(struct jit_call_ctx *);
struct jit_thr_arg {
    jit_fn64_t jit;
    struct jit_call_ctx ctx;
    volatile LONG entered;
    SRWLOCK *srw_release;
};

static DWORD WINAPI jit_wait_thread64(void *p)
{
    struct jit_thr_arg *a = (struct jit_thr_arg *)p;
    InterlockedExchange(&a->entered, 1);
    a->jit(&a->ctx);
    if (a->srw_release) ReleaseSRWLockExclusive(a->srw_release);
    return 0;
}

static void test_crr1b_case64(const char *name, jit_fn64_t jit, ULONG_PTR after_call,
                              struct jit_call_ctx *tpl, SRWLOCK *srw_rel,
                              void (*wake_fn)(void *), void *wake_arg)
{
    struct jit_thr_arg arg;
    memset(&arg, 0, sizeof arg);
    arg.jit = jit;
    arg.ctx = *tpl;
    arg.ctx.ran_ptr = &crr_apc_ran;
    arg.srw_release = srw_rel;
    crr_apc_ran = 0;

    HANDLE t = CreateThread(NULL, 0, jit_wait_thread64, &arg, 0, NULL);
    for (int i = 0; !arg.entered && i < 2000; i++) Sleep(1);
    Sleep(30);

    /* 1. Verify GetThreadContext shows the exact JIT return address + RBX canary,
     *    and SetThreadContext mutating RBX takes effect at return to JIT code. */
    CONTEXT __attribute__((aligned(16))) c;
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_FULL;
    DWORD sc = SuspendThread(t);
    BOOL gok = GetThreadContext(t, &c);
    ULONG_PTR seen_rip = c.Rip;
    ULONG_PTR seen_rbx = c.Rbx;
    c.Rbx = 0x55667788ull;
    BOOL sok = SetThreadContext(t, &c);
    ResumeThread(t);

    /* 2. Queue special APC while still waiting; it must NOT run during the wait,
     *    and MUST run immediately upon return to the JIT code (observed_ran == 1). */
    BOOL aok = pQueueUserAPC2(crr_apc, t, 7, 1);
    Sleep(25);
    LONG ran_during = crr_apc_ran;

    wake_fn(wake_arg);
    DWORD wr = WaitForSingleObject(t, 3000);
    CloseHandle(t);

    CHECK(sc == 0 && gok && sok && aok && wr == WAIT_OBJECT_0 &&
          seen_rip == after_call && seen_rbx == 0x11223344ull &&
          arg.ctx.observed_rbx == 0x55667788ull &&
          ran_during == 0 && arg.ctx.observed_ran == 1 && crr_apc_ran == 1,
          "CRR-1b x64 JIT %s: rip=%llx (want %llx) rbx=%llx->%llx ran_during=%ld ran_at_ret=%llu total=%ld",
          name, (unsigned long long)seen_rip, (unsigned long long)after_call,
          (unsigned long long)seen_rbx, (unsigned long long)arg.ctx.observed_rbx,
          ran_during, (unsigned long long)arg.ctx.observed_ran, crr_apc_ran);
}
#else
struct jit_call_ctx32 {
    DWORD fn;
    DWORD a[4];
    DWORD observed_ebx;
    DWORD ret_val;
};

/* Builds a cdecl JIT wrapper taking (jit_call_ctx32 *) that pushes `nargs` (1 or 4) stdcall args and calls fn. */
static BYTE *build_jit_wrapper32(int nargs, ULONG_PTR *after_call_out)
{
    BYTE *code = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!code) return NULL;
    BYTE *p = code;
    /* push ebp; mov ebp, esp; push ebx; push esi; mov esi, [ebp+8]; mov ebx, 0x11223344 */
    static const BYTE pro[] = { 0x55, 0x89, 0xE5, 0x53, 0x56, 0x8B, 0x75, 0x08, 0xBB, 0x44, 0x33, 0x22, 0x11 };
    memcpy(p, pro, sizeof pro); p += sizeof pro;
    for (int i = nargs - 1; i >= 0; i--) {
        *p++ = 0xFF; *p++ = 0x76; *p++ = (BYTE)(4 + i * 4); /* push [esi + 4 + 4*i] */
    }
    *p++ = 0x8B; *p++ = 0x06; /* mov eax, [esi] */
    *p++ = 0xFF; *p++ = 0xD0; /* call eax */
    *after_call_out = (ULONG_PTR)p;
    static const BYTE epi[] = {
        0x89, 0x46, 0x18, /* mov [esi+0x18], eax (ret_val) */
        0x89, 0x5E, 0x14, /* mov [esi+0x14], ebx (observed_ebx) */
        0x5E, 0x5B, 0x5D, 0xC3 /* pop esi; pop ebx; pop ebp; ret */
    };
    memcpy(p, epi, sizeof epi);
    return code;
}

typedef void (__cdecl *jit_fn32_t)(struct jit_call_ctx32 *);
struct jit_thr_arg32 {
    jit_fn32_t jit;
    struct jit_call_ctx32 ctx;
    volatile LONG entered;
    SRWLOCK *srw_release;
};

static DWORD WINAPI jit_wait_thread32(void *p)
{
    struct jit_thr_arg32 *a = (struct jit_thr_arg32 *)p;
    InterlockedExchange(&a->entered, 1);
    a->jit(&a->ctx);
    if (a->srw_release) ReleaseSRWLockExclusive(a->srw_release);
    return 0;
}

static void test_crr1b_case32(const char *name, jit_fn32_t jit, ULONG_PTR after_call,
                              struct jit_call_ctx32 *tpl, SRWLOCK *srw_rel,
                              void (*wake_fn)(void *), void *wake_arg)
{
    struct jit_thr_arg32 arg;
    memset(&arg, 0, sizeof arg);
    arg.jit = jit;
    arg.ctx = *tpl;
    arg.srw_release = srw_rel;

    HANDLE t = CreateThread(NULL, 0, jit_wait_thread32, &arg, 0, NULL);
    for (int i = 0; !arg.entered && i < 2000; i++) Sleep(1);
    Sleep(30);

    CONTEXT c;
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_FULL;
    DWORD sc = SuspendThread(t);
    BOOL gok = GetThreadContext(t, &c);
    ULONG_PTR seen_eip = c.Eip;
    DWORD seen_ebx = c.Ebx;
    c.Ebx = 0x55667788u;
    BOOL sok = SetThreadContext(t, &c);
    ResumeThread(t);

    wake_fn(wake_arg);
    DWORD wr = WaitForSingleObject(t, 3000);
    CloseHandle(t);

    CHECK(sc == 0 && gok && sok && wr == WAIT_OBJECT_0 &&
          seen_eip == after_call && seen_ebx == 0x11223344u &&
          arg.ctx.observed_ebx == 0x55667788u,
          "CRR-1b i386 JIT %s: eip=%lx (want %lx) ebx=%lx->%lx",
          name, (unsigned long)seen_eip, (unsigned long)after_call,
          (unsigned long)seen_ebx, (unsigned long)arg.ctx.observed_ebx);
}
#endif

static volatile LONG crr_woa_word;
static void wake_woa(void *p) { (void)p; InterlockedExchange(&crr_woa_word, 1); pWakeByAddressAll((void *)&crr_woa_word); }
static void wake_srw(void *p) { ReleaseSRWLockExclusive((SRWLOCK *)p); }
static void wake_pipe(void *p) { DWORD n = 0; WriteFile((HANDLE)p, "Z", 1, &n, NULL); }

static void test_crr1b(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pWaitOnAddress = (void *)GetProcAddress(kb, "WaitOnAddress");
    pWakeByAddressAll = (void *)GetProcAddress(kb, "WakeByAddressAll");
    void *pAcqSrw = (void *)GetProcAddress(k32, "AcquireSRWLockExclusive");
#ifdef _WIN64
    pQueueUserAPC2 = (void *)GetProcAddress(kb, "QueueUserAPC2");
    void *pReadFile = (void *)GetProcAddress(k32, "ReadFile");
    ULONG_PTR after_call = 0;
    BYTE *jit_mem = build_jit_wrapper64(&after_call);
    CHECK(jit_mem && pWaitOnAddress && pWakeByAddressAll && pQueueUserAPC2 && pAcqSrw && pReadFile,
          "CRR-1b x64 JIT setup");
    if (!jit_mem) return;

    /* Case 1: WaitOnAddress from JIT */
    crr_woa_word = 0;
    LONG cmp = 0;
    struct jit_call_ctx ctx1 = { (void *)pWaitOnAddress, (ULONG_PTR)&crr_woa_word, (ULONG_PTR)&cmp, 4, 3000, 0, NULL, 0, 0, 0 };
    test_crr1b_case64("WaitOnAddress", (jit_fn64_t)jit_mem, after_call, &ctx1, NULL, wake_woa, NULL);

    /* Case 2: AcquireSRWLockExclusive from JIT */
    SRWLOCK srw = SRWLOCK_INIT;
    AcquireSRWLockExclusive(&srw);
    struct jit_call_ctx ctx2 = { pAcqSrw, (ULONG_PTR)&srw, 0, 0, 0, 0, NULL, 0, 0, 0 };
    test_crr1b_case64("AcquireSRWLockExclusive", (jit_fn64_t)jit_mem, after_call, &ctx2, &srw, wake_srw, &srw);

    /* Case 3: ReadFile on a pipe from JIT */
    HANDLE rd = NULL, wr = NULL;
    CreatePipe(&rd, &wr, NULL, 0);
    char ch = 0;
    DWORD nread = 0;
    struct jit_call_ctx ctx3 = { pReadFile, (ULONG_PTR)rd, (ULONG_PTR)&ch, 1, (ULONG_PTR)&nread, 0, NULL, 0, 0, 0 };
    test_crr1b_case64("ReadFile", (jit_fn64_t)jit_mem, after_call, &ctx3, NULL, wake_pipe, wr);
    CHECK(nread == 1 && ch == 'Z', "CRR-1b x64 JIT ReadFile byte received: n=%lu ch='%c'", nread, ch);
    CloseHandle(rd); CloseHandle(wr);
    VirtualFree(jit_mem, 0, MEM_RELEASE);
#else
    ULONG_PTR after4 = 0, after1 = 0;
    BYTE *jit4 = build_jit_wrapper32(4, &after4);
    BYTE *jit1 = build_jit_wrapper32(1, &after1);
    CHECK(jit4 && jit1 && pWaitOnAddress && pWakeByAddressAll && pAcqSrw, "CRR-1b i386 JIT setup");
    if (!jit4 || !jit1) return;

    crr_woa_word = 0;
    LONG cmp = 0;
    struct jit_call_ctx32 ctx1 = { (DWORD)(ULONG_PTR)pWaitOnAddress, { (DWORD)(ULONG_PTR)&crr_woa_word, (DWORD)(ULONG_PTR)&cmp, 4, 3000 }, 0, 0 };
    test_crr1b_case32("WaitOnAddress", (jit_fn32_t)jit4, after4, &ctx1, NULL, wake_woa, NULL);

    SRWLOCK srw = SRWLOCK_INIT;
    AcquireSRWLockExclusive(&srw);
    struct jit_call_ctx32 ctx2 = { (DWORD)(ULONG_PTR)pAcqSrw, { (DWORD)(ULONG_PTR)&srw, 0, 0, 0 }, 0, 0 };
    test_crr1b_case32("AcquireSRWLockExclusive", (jit_fn32_t)jit1, after1, &ctx2, &srw, wake_srw, &srw);

    VirtualFree(jit4, 0, MEM_RELEASE);
    VirtualFree(jit1, 0, MEM_RELEASE);
#endif
}

/* ---- 4. SAV-7: APC storm at end of wait never shows win32_start or bad SP ---- */
static LONG (NTAPI *pNtDelayExecution)(BOOLEAN, LARGE_INTEGER *);
static volatile LONG sav_ran, sav_stop, sav_sending;
static volatile ULONG_PTR sav_stk_lo, sav_stk_hi;

static void CALLBACK sav_apc_fn(ULONG_PTR p) { (void)p; InterlockedIncrement(&sav_ran); }

static DWORD WINAPI sav_waiter_sleepex(void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    VirtualQuery(&p, &mbi, sizeof mbi);
    sav_stk_lo = (ULONG_PTR)mbi.AllocationBase;
    sav_stk_hi = (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackBase;
    while (!sav_stop) SleepEx(0, TRUE);
    return 0;
}

static DWORD WINAPI sav_waiter_ntdelay(void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    VirtualQuery(&p, &mbi, sizeof mbi);
    sav_stk_lo = (ULONG_PTR)mbi.AllocationBase;
    sav_stk_hi = (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackBase;
    LARGE_INTEGER z = { .QuadPart = 0 };
    while (!sav_stop) pNtDelayExecution(TRUE, &z);
    return 0;
}

#ifdef _WIN64
static volatile LONG sav_woa_word;
static DWORD WINAPI sav_waiter_woa(void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    VirtualQuery(&p, &mbi, sizeof mbi);
    sav_stk_lo = (ULONG_PTR)mbi.AllocationBase;
    sav_stk_hi = (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackBase;
    LONG z = 0;
    while (!sav_stop) pWaitOnAddress(&sav_woa_word, &z, 4, 1);
    return 0;
}
#endif

struct sav_sender_arg { HANDLE target; int mode; };
static DWORD WINAPI sav_sender(void *p)
{
    struct sav_sender_arg *a = (struct sav_sender_arg *)p;
    while (sav_sending) {
        if (a->mode & 1) QueueUserAPC(sav_apc_fn, a->target, 0);
#ifdef _WIN64
        if (a->mode & 2) pQueueUserAPC2(sav_apc_fn, a->target, 0, 1);
#endif
    }
    return 0;
}

static void run_sav7_case(const char *name, LPTHREAD_START_ROUTINE fn, int mode, int nstops)
{
    sav_ran = 0; sav_stop = 0; sav_sending = 1; sav_stk_lo = 0; sav_stk_hi = 0;
    HANDLE t = CreateThread(NULL, 0, fn, NULL, 0, NULL);
    for (int i = 0; !sav_stk_hi && i < 2000; i++) Sleep(1);
    struct sav_sender_arg sa = { t, mode };
    HANDLE s = CreateThread(NULL, 0, sav_sender, &sa, 0, NULL);
    Sleep(5);

    LONG stops = 0, at_start = 0, bad_sp = 0;
    for (int i = 0; i < nstops; i++) {
        if (SuspendThread(t) == 0) {
            CONTEXT __attribute__((aligned(16))) c;
            memset(&c, 0, sizeof c);
            c.ContextFlags = CONTEXT_FULL;
            if (GetThreadContext(t, &c)) {
                stops++;
#ifdef _WIN64
                ULONG_PTR pc = c.Rip, sp = c.Rsp;
#else
                ULONG_PTR pc = c.Eip, sp = c.Esp;
#endif
                if (pc == (ULONG_PTR)fn) at_start++;
                if (sp < sav_stk_lo || sp >= sav_stk_hi) bad_sp++;
            }
            ResumeThread(t);
        }
    }
    sav_sending = 0;
    WaitForSingleObject(s, 3000);
    CloseHandle(s);
    sav_stop = 1;
    DWORD wr = WaitForSingleObject(t, 3000);
    CloseHandle(t);

    CHECK(wr == WAIT_OBJECT_0 && stops >= nstops - 5 && at_start == 0 && bad_sp == 0 && sav_ran > 1000,
          "SAV-7 %s: stops=%ld at_start=%ld bad_sp=%ld ran=%ld",
          name, stops, at_start, bad_sp, sav_ran);
}

static void test_sav7(void)
{
    pNtDelayExecution = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDelayExecution");
    run_sav7_case("SleepEx(0,T) + normal APC", sav_waiter_sleepex, 1, 3000);
    if (pNtDelayExecution)
        run_sav7_case("NtDelayExecution + normal APC", sav_waiter_ntdelay, 1, 3000);
#ifdef _WIN64
    if (pNtDelayExecution && pQueueUserAPC2)
        run_sav7_case("NtDelayExecution + normal+special APC", sav_waiter_ntdelay, 3, 3000);
    if (pWaitOnAddress && pQueueUserAPC2)
        run_sav7_case("WaitOnAddress + special APC storm", sav_waiter_woa, 2, 2000);
#endif
}

/* ---- 5. H34-DLK-01: lock-free tt_vm_program_prot_signal in SIG_SUSPEND under heavy mem_lock contention ---- */
static volatile LONG dlk1_stop, dlk1_entered, dlk1_apc_ran;
static BYTE *dlk1_jit;
static SIZE_T dlk1_jit_len;

static void CALLBACK dlk1_apc_fn(ULONG_PTR p) { (void)p; InterlockedIncrement(&dlk1_apc_ran); }

static DWORD WINAPI dlk1_vm_churn(void *p)
{
    (void)p;
    while (!dlk1_stop) {
        void *m = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (m) {
            DWORD old = 0;
            VirtualProtect(m, 65536, PAGE_EXECUTE_READ, &old);
            VirtualProtect(m, 65536, PAGE_READWRITE, &old);
            VirtualFree(m, 0, MEM_RELEASE);
        }
    }
    return 0;
}

static DWORD WINAPI dlk1_jit_spinner(void *p)
{
    (void)p;
    InterlockedExchange(&dlk1_entered, 1);
    typedef void (*spin_fn_t)(volatile LONG *);
    ((spin_fn_t)dlk1_jit)(&dlk1_stop);
    return 0;
}

static void test_h34_dlk01(void)
{
    dlk1_jit = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(dlk1_jit != NULL, "H34-DLK-01 JIT buffer alloc");
    if (!dlk1_jit) return;
#ifdef _WIN64
    /* while (!*rcx) pause; ret */
    static const BYTE code[] = {
        0x8B, 0x01,             /* mov eax, [rcx] */
        0x85, 0xC0,             /* test eax, eax */
        0x75, 0x04,             /* jnz +4 */
        0xF3, 0x90,             /* pause */
        0xEB, 0xF6,             /* jmp -10 */
        0xC3,                   /* ret */
    };
#else
    /* mov ecx, [esp+4]; loop: mov eax, [ecx]; test eax, eax; jnz +4; pause; jmp -10; ret */
    static const BYTE code[] = {
        0x8B, 0x4C, 0x24, 0x04, /* mov ecx, [esp+4] */
        0x8B, 0x01,             /* mov eax, [ecx] */
        0x85, 0xC0,             /* test eax, eax */
        0x75, 0x04,             /* jnz +4 */
        0xF3, 0x90,             /* pause */
        0xEB, 0xF6,             /* jmp -10 */
        0xC3,                   /* ret */
    };
#endif
    memcpy(dlk1_jit, code, sizeof code);
    dlk1_jit_len = sizeof code;
    dlk1_stop = 0; dlk1_entered = 0; dlk1_apc_ran = 0;

    HANDLE vm1 = CreateThread(NULL, 0, dlk1_vm_churn, NULL, 0, NULL);
    HANDLE vm2 = CreateThread(NULL, 0, dlk1_vm_churn, NULL, 0, NULL);
    HANDLE w = CreateThread(NULL, 0, dlk1_jit_spinner, NULL, 0, NULL);
    for (int i = 0; !dlk1_entered && i < 2000; i++) Sleep(1);
    Sleep(5);

    LONG stops = 0, in_jit = 0, apc_queued = 0;
    for (int i = 0; i < 250; i++) {
#ifdef _WIN64
        if (pQueueUserAPC2 && (i & 1) == 0) {
            if (pQueueUserAPC2(dlk1_apc_fn, w, 1, 1)) apc_queued++;
        }
#endif
        if (SuspendThread(w) == 0) {
            CONTEXT __attribute__((aligned(16))) c;
            memset(&c, 0, sizeof c);
            c.ContextFlags = CONTEXT_CONTROL;
            if (GetThreadContext(w, &c)) {
                stops++;
#ifdef _WIN64
                ULONG_PTR pc = c.Rip;
#else
                ULONG_PTR pc = c.Eip;
#endif
                if (pc >= (ULONG_PTR)dlk1_jit && pc < (ULONG_PTR)dlk1_jit + dlk1_jit_len) in_jit++;
            }
            ResumeThread(w);
        }
    }
    dlk1_stop = 1;
    DWORD wr_w = WaitForSingleObject(w, 5000);
    DWORD wr_1 = WaitForSingleObject(vm1, 5000);
    DWORD wr_2 = WaitForSingleObject(vm2, 5000);
    CloseHandle(w); CloseHandle(vm1); CloseHandle(vm2);
    VirtualFree(dlk1_jit, 0, MEM_RELEASE);
#ifdef _WIN64
    CHECK(wr_w == WAIT_OBJECT_0 && wr_1 == WAIT_OBJECT_0 && wr_2 == WAIT_OBJECT_0 &&
          stops >= 240 && in_jit > 0 && (!pQueueUserAPC2 || dlk1_apc_ran >= apc_queued),
          "H34-DLK-01 SIG_SUSPEND + special APC on JIT under mem_lock contention: stops=%ld in_jit=%ld apc=%ld/%ld",
          stops, in_jit, dlk1_apc_ran, apc_queued);
#else
    CHECK(wr_w == WAIT_OBJECT_0 && wr_1 == WAIT_OBJECT_0 && wr_2 == WAIT_OBJECT_0 &&
          stops >= 240 && in_jit > 0,
          "H34-DLK-01 SIG_SUSPEND on JIT under mem_lock contention: stops=%ld in_jit=%ld",
          stops, in_jit);
#endif
}

/* ---- 6. H34-DLK-02: SetThreadContext out of waits + ResumeThread racing TerminateThread & TZ lookups ---- */
static volatile LONG dlk2_stop, dlk2_ready, dlk2_woa_val;
static HANDLE dlk2_ev, dlk2_iocp;
static BYTE *dlk2_jit;

static void dlk2_land_exit(void)
{
    ExitThread(0x42);
}

static DWORD WINAPI dlk2_tz_churn(void *p)
{
    (void)p;
    while (!dlk2_stop) {
        SYSTEMTIME st;
        TIME_ZONE_INFORMATION tzi;
        GetLocalTime(&st);
        GetTimeZoneInformation(&tzi);
    }
    return 0;
}

struct dlk2_call {
    void *fn;
    ULONG_PTR a[5];
    int nargs;
};

static BYTE *build_dlk2_tail_stub(void)
{
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!buf) return NULL;
    /* Place an unreachable return target preceded by 16 NOPs so tt::call_before(ra) is false:
     * pe_find() returns false while blocked in the wait, forcing SetThreadContext to apply
     * immediately inside suspend_handler and execute tt_wait_unwound() in SIG_SUSPEND (H34-DLK-02). */
    memset(buf, 0x90, 16);
    BYTE *after = buf + 16;
    after[0] = 0xEB; after[1] = 0xFE; /* jmp $ (never reached) */
    BYTE *p = buf + 64;
#ifdef _WIN64
    /* void tail64(struct dlk2_call *c): rcx = c; push fake ret (after) and tail-jmp c->fn */
    static const BYTE stub[] = {
        0x48, 0x83, 0xEC, 0x38,             /* sub rsp, 0x38 (keep rsp%16==0; ret slot pushed below makes %16==8) */
        0x48, 0x89, 0xC8,                   /* mov rax, rcx */
        0x48, 0x8B, 0x48, 0x28,             /* mov rcx, [rax+0x28] (a[4]) */
        0x48, 0x89, 0x4C, 0x24, 0x20,       /* mov [rsp+0x20], rcx */
        0x48, 0x8B, 0x48, 0x08,             /* mov rcx, [rax+0x08] (a[0]) */
        0x48, 0x8B, 0x50, 0x10,             /* mov rdx, [rax+0x10] (a[1]) */
        0x4C, 0x8B, 0x40, 0x18,             /* mov r8,  [rax+0x18] (a[2]) */
        0x4C, 0x8B, 0x48, 0x20,             /* mov r9,  [rax+0x20] (a[3]) */
        0x48, 0x8B, 0x00,                   /* mov rax, [rax+0x00] (fn) */
        0x4C, 0x8D, 0x15,                   /* lea r10, [rip + disp32] -> after */
    };
    memcpy(p, stub, sizeof stub);
    p += sizeof stub;
    int32_t disp = (int32_t)((intptr_t)after - (intptr_t)(p + 4));
    memcpy(p, &disp, 4); p += 4;
    *p++ = 0x41; *p++ = 0x52;               /* push r10 (fake return address = after) */
    *p++ = 0xFF; *p++ = 0xE0;               /* jmp rax */
#else
    /* void __cdecl tail32(struct dlk2_call *c): push stdcall args, push after, jmp c->fn */
    /* mov eax, [esp+4]; mov ecx, [eax+24] (nargs); loop: push [eax+4*ecx]; dec ecx; jnz loop; push after; jmp [eax] */
    static const BYTE stub[] = {
        0x8B, 0x44, 0x24, 0x04,             /* mov eax, [esp+4] */
        0x8B, 0x48, 0x18,                   /* mov ecx, [eax+0x18] (nargs) */
        0xFF, 0x34, 0x88,                   /* push dword ptr [eax+ecx*4] */
        0x49,                               /* dec ecx */
        0x75, 0xFA,                         /* jnz -6 */
        0x68,                               /* push imm32 (after) */
    };
    memcpy(p, stub, sizeof stub);
    p += sizeof stub;
    uint32_t after32 = (uint32_t)(uintptr_t)after;
    memcpy(p, &after32, 4); p += 4;
    *p++ = 0xFF; *p++ = 0x20;               /* jmp dword ptr [eax] */
#endif
    return buf;
}

static DWORD WINAPI dlk2_waiter(void *p)
{
    int kind = (int)(INT_PTR)p;
    static void *pWFSO, *pGQCS;
    if (!pWFSO) {
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        pWFSO = (void *)GetProcAddress(k32, "WaitForSingleObject");
        pGQCS = (void *)GetProcAddress(k32, "GetQueuedCompletionStatus");
    }
    struct dlk2_call call;
    memset(&call, 0, sizeof call);
    LONG z = 0;
    DWORD nb = 0;
    ULONG_PTR key = 0;
    LPOVERLAPPED ov = NULL;
    if (kind == 0) {
        call.fn = pWFSO;
        call.a[0] = (ULONG_PTR)dlk2_ev;
        call.a[1] = INFINITE;
        call.nargs = 2;
    } else if (kind == 1 && pWaitOnAddress) {
        call.fn = (void *)pWaitOnAddress;
        call.a[0] = (ULONG_PTR)&dlk2_woa_val;
        call.a[1] = (ULONG_PTR)&z;
        call.a[2] = 4;
        call.a[3] = INFINITE;
        call.nargs = 4;
    } else {
        call.fn = pGQCS;
        call.a[0] = (ULONG_PTR)dlk2_iocp;
        call.a[1] = (ULONG_PTR)&nb;
        call.a[2] = (ULONG_PTR)&key;
        call.a[3] = (ULONG_PTR)&ov;
        call.a[4] = INFINITE;
        call.nargs = 5;
    }
    InterlockedExchange(&dlk2_ready, 1);
    ((void (*)(struct dlk2_call *))(dlk2_jit + 64))(&call);
    return 0x11;
}

static void test_h34_dlk02(void)
{
    static __attribute__((aligned(16))) BYTE land_stk[0x8000];
    dlk2_jit = build_dlk2_tail_stub();
    CHECK(dlk2_jit != NULL, "H34-DLK-02 tail stub alloc");
    if (!dlk2_jit) return;
    dlk2_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    dlk2_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    dlk2_stop = 0; dlk2_woa_val = 0;
    HANDLE tz = CreateThread(NULL, 0, dlk2_tz_churn, NULL, 0, NULL);

    int ok_rounds = 0;
    const int ROUNDS = 48;
    for (int i = 0; i < ROUNDS; i++) {
        dlk2_ready = 0;
        HANDLE w = CreateThread(NULL, 0, dlk2_waiter, (void *)(INT_PTR)(i % 3), 0, NULL);
        for (int k = 0; !dlk2_ready && k < 2000; k++) Sleep(1);
        Sleep(2);
        DWORD sc = SuspendThread(w);
        CONTEXT __attribute__((aligned(16))) c;
        memset(&c, 0, sizeof c);
        c.ContextFlags = CONTEXT_CONTROL;
        BOOL gok = (sc == 0) && GetThreadContext(w, &c);
        BOOL sok = FALSE;
        if (gok) {
            ULONG_PTR sp = ((ULONG_PTR)land_stk + sizeof land_stk - 0x100) & ~(ULONG_PTR)15;
            sp -= sizeof(void *);
            *(ULONG_PTR *)sp = 0;
#ifdef _WIN64
            c.Rip = (ULONG_PTR)dlk2_land_exit;
            c.Rsp = sp;
#else
            c.Eip = (DWORD)(ULONG_PTR)dlk2_land_exit;
            c.Esp = (DWORD)sp;
#endif
            sok = SetThreadContext(w, &c);
        }
        DWORD rc = ResumeThread(w);
        /* On odd rounds race TerminateThread right after ResumeThread to hit tt_wait_unwound() inside SIG_SUSPEND */
        if (i & 1) TerminateThread(w, 0x99);
        DWORD wr = WaitForSingleObject(w, 5000);
        DWORD ec = 0;
        GetExitCodeThread(w, &ec);
        CloseHandle(w);
        if (gok && sok && rc == 1 && wr == WAIT_OBJECT_0 &&
            (ec == 0x42 || ((i & 1) && ec == 0x99)))
            ok_rounds++;
    }

    /* Verify wait objects & IOCP remain healthy and uncorrupted after all unwound waits */
    BOOL post_ok = PostQueuedCompletionStatus(dlk2_iocp, 7, 0x1234, NULL);
    DWORD nb = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
    BOOL gqcs_ok = GetQueuedCompletionStatus(dlk2_iocp, &nb, &key, &ov, 2000);
    SetEvent(dlk2_ev);
    DWORD ev_wr = WaitForSingleObject(dlk2_ev, 1000);

    dlk2_stop = 1;
    DWORD tz_wr = WaitForSingleObject(tz, 5000);
    CloseHandle(tz); CloseHandle(dlk2_ev); CloseHandle(dlk2_iocp);
    VirtualFree(dlk2_jit, 0, MEM_RELEASE);

    CHECK(ok_rounds == ROUNDS && post_ok && gqcs_ok && nb == 7 && key == 0x1234 &&
          ev_wr == WAIT_OBJECT_0 && tz_wr == WAIT_OBJECT_0,
          "H34-DLK-02 SetThreadContext out of waits + TerminateThread/TZ race: ok=%d/%d gqcs=%d ev=%lu tz=%lu",
          ok_rounds, ROUNDS, gqcs_ok, ev_wr, tz_wr);
}

/* ---- 7. Dual-arch CRR-1b JIT call->ReadFile defer (Win11 parity) vs non-call tail-jump immediate redirect & tt_sio_on unwind ---- */
static HANDLE rd_land_ev;
static void rd_land_exit(void)
{
    SetEvent(rd_land_ev);
    ExitThread(0x77);
}

struct rd_stub_args {
    void *fn;
    ULONG_PTR a[5];
    volatile ULONG_PTR saved_sp;
    volatile LONG entered;
};

static BYTE *build_readfile_stub(int tail_nops, ULONG_PTR *after_call_out)
{
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!buf) return NULL;
    BYTE *p = buf;
#ifdef _WIN64
    /* void stub64(struct rd_stub_args *rcx): invoke rcx->fn(a[0..4]) via call or NOP-preceded tail-jmp */
    static const BYTE pre[] = {
        0x48, 0x83, 0xEC, 0x38,             /* sub rsp, 0x38 (rsp%16==0 before call/push) */
        0x49, 0x89, 0xCA,                   /* mov r10, rcx */
        0x49, 0x8B, 0x42, 0x28,             /* mov rax, [r10+0x28] (a[4]) */
        0x48, 0x89, 0x44, 0x24, 0x20,       /* mov [rsp+0x20], rax */
        0x49, 0x8B, 0x4A, 0x08,             /* mov rcx, [r10+0x08] (a[0]) */
        0x49, 0x8B, 0x52, 0x10,             /* mov rdx, [r10+0x10] (a[1]) */
        0x4D, 0x8B, 0x42, 0x18,             /* mov r8,  [r10+0x18] (a[2]) */
        0x4D, 0x8B, 0x4A, 0x20,             /* mov r9,  [r10+0x20] (a[3]) */
        0x49, 0x8B, 0x02,                   /* mov rax, [r10+0x00] (fn) */
    };
    memcpy(p, pre, sizeof pre); p += sizeof pre;
    if (tail_nops) {
        static const BYTE jmp_seq[] = {
            0x4C, 0x8D, 0x1D, 0x14, 0x00, 0x00, 0x00, /* lea r11, [rip+20] -> after_nops */
            0x41, 0x53,                               /* push r11 */
            0xFF, 0xE0,                               /* jmp rax */
        };
        memcpy(p, jmp_seq, sizeof jmp_seq); p += sizeof jmp_seq;
        memset(p, 0x90, 16); p += 16;
    } else {
        *p++ = 0xFF; *p++ = 0xD0;           /* call rax */
    }
    if (after_call_out) *after_call_out = (ULONG_PTR)p;
    static const BYTE post[] = { 0x48, 0x83, 0xC4, 0x38, 0xC3 }; /* add rsp, 0x38; ret */
    memcpy(p, post, sizeof post);
#else
    /* void __cdecl stub32(struct rd_stub_args *a): push a[4..0], call or push after_nops + jmp [eax] */
    static const BYTE pre[] = {
        0x8B, 0x44, 0x24, 0x04,             /* mov eax, [esp+4] */
        0xFF, 0x70, 0x14,                   /* push [eax+0x14] (a[4]) */
        0xFF, 0x70, 0x10,                   /* push [eax+0x10] (a[3]) */
        0xFF, 0x70, 0x0C,                   /* push [eax+0x0C] (a[2]) */
        0xFF, 0x70, 0x08,                   /* push [eax+0x08] (a[1]) */
        0xFF, 0x70, 0x04,                   /* push [eax+0x04] (a[0]) */
    };
    memcpy(p, pre, sizeof pre); p += sizeof pre;
    if (tail_nops) {
        *p++ = 0x68;                        /* push imm32 (patched -> after_nops) */
        BYTE *imm = p; p += 4;
        *p++ = 0xFF; *p++ = 0x20;           /* jmp dword ptr [eax] */
        memset(p, 0x90, 16); p += 16;
        uint32_t ret32 = (uint32_t)(uintptr_t)p;
        memcpy(imm, &ret32, 4);
    } else {
        *p++ = 0xFF; *p++ = 0x10;           /* call dword ptr [eax] */
    }
    if (after_call_out) *after_call_out = (ULONG_PTR)p;
    *p++ = 0xC3;                            /* ret */
#endif
    return buf;
}

struct rd_thr_ctx {
    BYTE *stub;
    struct rd_stub_args a;
};

static DWORD WINAPI rd_worker(void *p)
{
    volatile ULONG_PTR sp_anchor = 0;
    struct rd_thr_ctx *c = (struct rd_thr_ctx *)p;
    c->a.saved_sp = (ULONG_PTR)&sp_anchor;
    InterlockedExchange(&c->a.entered, 1);
    ((void (*)(struct rd_stub_args *))c->stub)(&c->a);
    return 0x11;
}

static void test_crr1b_readfile_redirect_parity(void)
{
    void *pReadFile = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ReadFile");
    ULONG_PTR after_jit = 0;
    BYTE *jit_call = build_readfile_stub(0, &after_jit);
    BYTE *tail_jmp = build_readfile_stub(1, NULL);
    rd_land_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(pReadFile && jit_call && tail_jmp && rd_land_ev, "CRR-1b ReadFile redirect parity setup");
    if (!pReadFile || !jit_call || !tail_jmp || !rd_land_ev) return;

    /* (a) JIT call -> ReadFile(pipe): SetThreadContext(Rip/Eip=new) MUST defer until pipe wakes (Win11 26100 parity). */
    {
        HANDLE pr = NULL, pw = NULL;
        CreatePipe(&pr, &pw, NULL, 0);
        char ch = 0;
        DWORD nread = 0;
        struct rd_thr_ctx tc;
        memset(&tc, 0, sizeof tc);
        tc.stub = jit_call;
        tc.a.fn = pReadFile;
        tc.a.a[0] = (ULONG_PTR)pr;
        tc.a.a[1] = (ULONG_PTR)&ch;
        tc.a.a[2] = 1;
        tc.a.a[3] = (ULONG_PTR)&nread;
        tc.a.a[4] = 0;
        ResetEvent(rd_land_ev);
        HANDLE th = CreateThread(NULL, 65536, rd_worker, &tc, 0, NULL);
        for (int i = 0; !tc.a.entered && i < 2000; i++) Sleep(1);
        Sleep(25);

        DWORD sc = SuspendThread(th);
        CONTEXT __attribute__((aligned(16))) ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_FULL;
        BOOL gok = (sc == 0) && GetThreadContext(th, &ctx);
#ifdef _WIN64
        ULONG_PTR seen_pc = ctx.Rip;
        ULONG_PTR new_sp = (tc.a.saved_sp & ~(ULONG_PTR)15) - 8;
        ctx.Rip = (ULONG_PTR)rd_land_exit;
        ctx.Rsp = new_sp;
#else
        ULONG_PTR seen_pc = ctx.Eip;
        ULONG_PTR new_sp = (tc.a.saved_sp & ~(ULONG_PTR)15) - 4;
        ctx.Eip = (DWORD)(ULONG_PTR)rd_land_exit;
        ctx.Esp = (DWORD)new_sp;
#endif
        BOOL sok = gok && SetThreadContext(th, &ctx);
        ResumeThread(th);

        /* Must still be waiting in ReadFile until pipe receives data! */
        DWORD pre_w = WaitForSingleObject(rd_land_ev, 60);
        DWORD nw = 0;
        WriteFile(pw, "Q", 1, &nw, NULL);
        DWORD post_w = WaitForSingleObject(rd_land_ev, 2000);
        DWORD thr_w = WaitForSingleObject(th, 2000);
        DWORD ec = 0;
        GetExitCodeThread(th, &ec);
        CloseHandle(th);
        CloseHandle(pr);
        CloseHandle(pw);
        CHECK(gok && sok && seen_pc == after_jit && pre_w == WAIT_TIMEOUT &&
              post_w == WAIT_OBJECT_0 && thr_w == WAIT_OBJECT_0 && ec == 0x77 &&
              nread == 1 && ch == 'Q',
              "CRR-1b JIT call->ReadFile SetThreadContext defers until woken: pc=%llx (want %llx) pre=%lu post=%lu ec=%lx ch='%c'",
              (unsigned long long)seen_pc, (unsigned long long)after_jit, pre_w, post_w, ec, ch ? ch : '?');
    }

    /* (b) Non-call tail-jump -> ReadFile(pipe): SetThreadContext(Rip/Eip=new) MUST redirect immediately & unwind tt_sio_on. */
    {
        HANDLE pr = NULL, pw = NULL;
        CreatePipe(&pr, &pw, NULL, 0);
        char ch = 0;
        DWORD nread = 0;
        struct rd_thr_ctx tc;
        memset(&tc, 0, sizeof tc);
        tc.stub = tail_jmp;
        tc.a.fn = pReadFile;
        tc.a.a[0] = (ULONG_PTR)pr;
        tc.a.a[1] = (ULONG_PTR)&ch;
        tc.a.a[2] = 1;
        tc.a.a[3] = (ULONG_PTR)&nread;
        tc.a.a[4] = 0;
        ResetEvent(rd_land_ev);
        HANDLE th = CreateThread(NULL, 65536, rd_worker, &tc, 0, NULL);
        for (int i = 0; !tc.a.entered && i < 2000; i++) Sleep(1);
        Sleep(25);

        DWORD sc = SuspendThread(th);
        CONTEXT __attribute__((aligned(16))) ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_FULL;
        BOOL gok = (sc == 0) && GetThreadContext(th, &ctx);
#ifdef _WIN64
        ULONG_PTR new_sp = (tc.a.saved_sp & ~(ULONG_PTR)15) - 8;
        ctx.Rip = (ULONG_PTR)rd_land_exit;
        ctx.Rsp = new_sp;
#else
        ULONG_PTR new_sp = (tc.a.saved_sp & ~(ULONG_PTR)15) - 4;
        ctx.Eip = (DWORD)(ULONG_PTR)rd_land_exit;
        ctx.Esp = (DWORD)new_sp;
#endif
        BOOL sok = gok && SetThreadContext(th, &ctx);
        ResumeThread(th);

        /* Must land IMMEDIATELY without waking pw, and CloseHandle(pr) before CloseHandle(pw) must not deadlock! */
        DWORD imm_w = WaitForSingleObject(rd_land_ev, 2000);
        DWORD thr_w = WaitForSingleObject(th, 2000);
        DWORD ec = 0;
        GetExitCodeThread(th, &ec);
        CloseHandle(pr);
        CloseHandle(pw);
        CloseHandle(th);
        CHECK(gok && sok && imm_w == WAIT_OBJECT_0 && thr_w == WAIT_OBJECT_0 && ec == 0x77,
              "Non-call tail-jump->ReadFile immediate redirect + tt_sio_on unwind: imm=%lu thr=%lu ec=%lx",
              imm_w, thr_w, ec);
    }

    CloseHandle(rd_land_ev);
    VirtualFree(jit_call, 0, MEM_RELEASE);
    VirtualFree(tail_jmp, 0, MEM_RELEASE);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_teb_arena_zero();
    test_spb1();
    test_crr1b();
    test_crr1b_readfile_redirect_parity();
    test_sav7();
    test_h34_dlk01();
    test_h34_dlk02();
    if (fails) {
        printf("TEST_P3_PROCESS_TEB_SUS_1440: %d FAILED\n", fails);
        return 1;
    }
    printf("TEST_P3_PROCESS_TEB_SUS_1440 OK\n");
    return 0;
}
