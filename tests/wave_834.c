/* Wave 834 regression test (game-log parity): x64 KiUserExceptionDispatcher's MACHINE_FRAME at rsp + 0x590 and its
 * UNWIND_INFO (UWOP_ALLOC_LARGE 0x590 + UWOP_PUSH_MACHFRAME: RtlVirtualUnwind through it reaches the faulting
 * Rip/Rsp), KiUserApcDispatcher's MACHINE_FRAME at +0x530 and its UNWIND_INFO (ALLOC_LARGE 0x530 +
 * PUSH_MACHFRAME), and (mode "offstack", run with TITANIA_DEBUG=1) NtTerminateProcess called on a stack outside the
 * TEB's bounds: the exit trace scans 4 KiB of it. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

#ifdef _WIN64
struct machine_frame { ULONG64 rip, cs, eflags, rsp, ss; };

static volatile LONG veh_hits;
static CONTEXT fault_ctx;
static struct machine_frame fault_mf;
static ULONG_PTR rec_off;

static LONG WINAPI veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT *ctx = ep->ContextRecord;
    veh_hits++;
    rec_off = (ULONG_PTR)ep->ExceptionRecord - (ULONG_PTR)ctx;
    fault_ctx = *ctx;
    memcpy(&fault_mf, (char *)ctx + 0x590, sizeof fault_mf);
    ctx->Rip++;   /* past the int3 */
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void test_kued_machine_frame(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    BYTE *kued = (BYTE *)GetProcAddress(nt, "KiUserExceptionDispatcher");
    CHECK(kued != NULL);
    void *h = AddVectoredExceptionHandler(1, veh);
    CHECK(h != NULL);
    __asm__ volatile("int3" ::: "memory");
    RemoveVectoredExceptionHandler(h);
    CHECK(veh_hits == 1);
    CHECK(rec_off == 0x4f0);
    /* Windows' kernel frame: the interrupted state, as Wine's test_kiuserexceptiondispatcher checks it */
    CHECK(fault_mf.rip == fault_ctx.Rip);
    CHECK(fault_mf.rsp == fault_ctx.Rsp);
    CHECK(fault_mf.cs == fault_ctx.SegCs && fault_mf.cs == 0x33);
    CHECK(fault_mf.ss == fault_ctx.SegSs && fault_mf.ss == 0x2b);
    CHECK((DWORD)fault_mf.eflags == fault_ctx.EFlags);
    if (!kued) return;

    /* its function entry: ALLOC_LARGE 0x590 then PUSH_MACHFRAME, no prolog */
    DWORD64 base = 0;
    RUNTIME_FUNCTION *rf = RtlLookupFunctionEntry((DWORD64)(ULONG_PTR)(kued + 0x10), &base, NULL);
    CHECK(rf != NULL);
    if (!rf) return;
    CHECK(base + rf->BeginAddress == (DWORD64)(ULONG_PTR)kued);
    const BYTE *ui = (const BYTE *)(ULONG_PTR)(base + rf->UnwindData);
    CHECK(ui[0] == 0x01 && ui[1] == 0 && ui[2] == 3 && ui[3] == 0);
    CHECK(ui[5] == 0x01 && ui[6] == 0x590 / 8 && ui[7] == 0);   /* UWOP_ALLOC_LARGE, size / 8 */
    CHECK(ui[9] == 0x0A);                                         /* UWOP_PUSH_MACHFRAME, no error code */

    /* a walk from inside the dispatcher (rsp = the CONTEXT) comes out at the fault */
    static BYTE frame_buf[0x5c0 + 16];
    BYTE *f = (BYTE *)(((ULONG_PTR)frame_buf + 15) & ~(ULONG_PTR)15);
    struct machine_frame mf = { 0x1234567890ull, 0x33, 0x246, (ULONG64)(ULONG_PTR)(f + 0x1000), 0x2b };
    memcpy(f + 0x590, &mf, sizeof mf);
    CONTEXT c;
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_FULL;
    c.Rip = (DWORD64)(ULONG_PTR)(kued + 0x10);
    c.Rsp = (DWORD64)(ULONG_PTR)f;
    void *data = NULL; DWORD64 est = 0;
    RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, c.Rip, rf, &c, &data, &est, NULL);
    CHECK(c.Rip == mf.rip);
    CHECK(c.Rsp == mf.rsp);
    CHECK(est == (DWORD64)(ULONG_PTR)f);   /* no frame register: the body's rsp */
}

static volatile LONG apc_ok = -1;
static void WINAPI apc_fn(ULONG_PTR arg, ULONG_PTR a2, ULONG_PTR a3, CONTEXT *ctx)
{
    (void)a2; (void)a3;
    /* the dispatcher's CONTEXT is the fourth argument only where it calls the routine directly (Titania; Windows goes
     * through kernelbase's wrapper first): there the MACHINE_FRAME follows it */
    if (arg != 0x834 || !ctx || ctx->P4Home != (DWORD64)(ULONG_PTR)apc_fn) { apc_ok = 2; return; }
    struct machine_frame mf;
    /* Win11 26100 KiUserApcDispatcher layout: CONTEXT (0x4D0) + CONTEXT_EX (0x20) + KCONTINUE_ARGUMENT (0x20) +
     * APC_CALLBACK_DATA (0x20) = 0x530 before MACHINE_FRAME (matches test_wave_ai_ntdll_exc64_1439.c:202). */
    memcpy(&mf, (const char *)ctx + 0x530, sizeof mf);
    apc_ok = mf.rip == ctx->Rip && mf.rsp == ctx->Rsp && mf.cs == ctx->SegCs && mf.ss == ctx->SegSs &&
             (DWORD)mf.eflags == ctx->EFlags;
}

static void test_kuad_machine_frame(void)
{
    /* its function entry: ALLOC_LARGE 0x530 (Win11 26100 APC frame) then PUSH_MACHFRAME; a walk from its entry
     * (rsp = the CONTEXT) comes out at the MACHINE_FRAME's Rip/Rsp */
    BYTE *kuad = (BYTE *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "KiUserApcDispatcher");
    DWORD64 base = 0;
    RUNTIME_FUNCTION *rf = kuad ? RtlLookupFunctionEntry((DWORD64)(ULONG_PTR)kuad, &base, NULL) : NULL;
    CHECK(rf != NULL);
    if (rf) {
        const BYTE *ui = (const BYTE *)(ULONG_PTR)(base + rf->UnwindData);
        CHECK(ui[0] == 0x01 && ui[2] == 3 && ui[5] == 0x01 && ui[6] == 0x530 / 8 && ui[7] == 0 && ui[9] == 0x0A);
        static BYTE buf[0x560 + 16];
        BYTE *f = (BYTE *)(((ULONG_PTR)buf + 15) & ~(ULONG_PTR)15);
        struct machine_frame mf = { 0xabcdef0123ull, 0x33, 0x202, (ULONG64)(ULONG_PTR)(f + 0x2000), 0x2b };
        memcpy(f + 0x530, &mf, sizeof mf);
        CONTEXT c;
        memset(&c, 0, sizeof c);
        c.ContextFlags = CONTEXT_FULL;
        c.Rip = (DWORD64)(ULONG_PTR)kuad;
        c.Rsp = (DWORD64)(ULONG_PTR)f;
        void *data = NULL; DWORD64 est = 0;
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, c.Rip, rf, &c, &data, &est, NULL);
        CHECK(c.Rip == mf.rip && c.Rsp == mf.rsp);
    }
    CHECK(QueueUserAPC((PAPCFUNC)(void *)apc_fn, GetCurrentThread(), 0x834));
    CHECK(SleepEx(0, TRUE) == WAIT_IO_COMPLETION);
    CHECK(apc_ok == 1);   /* (Titania calls the routine directly; on Windows 2: kernelbase's wrapper in between) */
}
#endif

/* NtTerminateProcess(-1, 77) on a heap stack (as BO4's trampoline): the return address into this module lies outside
 * the TEB's stack bounds; TITANIA_DEBUG=1's exit trace finds it there */
static void offstack_exit(void)
{
    void *fn = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtTerminateProcess");
    BYTE *stk = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!fn || !stk) ExitProcess(1);
    void *top = stk + 0x10000;
#ifdef _WIN64
    __asm__ volatile("movq %1, %%rsp\n\t"
                     "subq $0x20, %%rsp\n\t"
                     "movq $-1, %%rcx\n\t"
                     "movl $77, %%edx\n\t"
                     "call *%0\n\t"
                     "ud2" :: "a"(fn), "D"(top) : "memory");
#else
    __asm__ volatile("movl %1, %%esp\n\t"
                     "pushl $77\n\t"
                     "pushl $-1\n\t"
                     "call *%0\n\t"
                     "ud2" :: "a"(fn), "D"(top) : "memory");
#endif
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "offstack")) { offstack_exit(); return 1; }
#ifdef _WIN64
    test_kued_machine_frame();
    test_kuad_machine_frame();
#endif
    if (fails) { printf("WAVE_834 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_834 OK\n");
    return 0;
}
