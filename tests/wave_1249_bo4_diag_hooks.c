/* Wave 1249: Black Ops 4 TITANIA_DEBUG>=1 forensic diagnostics regression test (x64 + i386):
 *  1. trace_vp_exec: vp head + vp tail (sz > 0x200) across adjacent PAGE_NOACCESS boundary,
 *     plus sz <= 0x200 boundary safety, plus multi-frame [-0x80..+0x40] guest caller code dumps.
 *  2. call_veh + NtContinue: VEH-pre (code=0xC0000096 / 0xC000001D) + VEH-NtContinue
 *     (target rip/eip, regs, 64B code) when VEH exits via NtContinue instead of returning.
 *  3. NtTerminateProcess self-exit (diag mode): tt_trace_exit dumps caller code + 32-entry stack-hex.
 */
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG (WINAPI *nt_continue_t)(CONTEXT *, BOOLEAN);
typedef LONG (WINAPI *nt_term_proc_t)(HANDLE, LONG);

static nt_continue_t pNtContinue;
static nt_term_proc_t pNtTerminateProcess;
static jmp_buf g_cont_jb;
static CONTEXT g_cont_ctx;
static volatile int g_arm_veh;
static volatile int g_veh_hits;
static volatile DWORD g_expect_code;
static uintptr_t g_land_stack[4096] __attribute__((aligned(16)));

static void __attribute__((noinline)) cont_landing(void)
{
    /* Volatile barrier so compiler keeps a real function body for 64B code dump */
    volatile unsigned x = 0x1249u;
    x ^= (unsigned)g_veh_hits;
    (void)x;
    longjmp(g_cont_jb, 1);
}

static LONG CALLBACK veh_ntcontinue_handler(EXCEPTION_POINTERS *ep)
{
    if (g_arm_veh && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == g_expect_code) {
        g_arm_veh = 0;
        g_veh_hits++;
        pNtContinue(&g_cont_ctx, FALSE);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int __attribute__((noinline)) vp_inner(void *p, SIZE_T sz, DWORD prot, DWORD *oldp)
{
    volatile unsigned pad = 0x1111u;
    BOOL ok = VirtualProtect(p, sz, prot, oldp);
    return ok ? (int)(pad & 1u) : 0;
}

static int __attribute__((noinline)) vp_mid(void *p, SIZE_T sz, DWORD prot, DWORD *oldp)
{
    volatile unsigned pad = 0x2222u;
    int r = vp_inner(p, sz, prot, oldp);
    return r + (int)(pad & 0u);
}

static int __attribute__((noinline)) vp_outer(void *p, SIZE_T sz, DWORD prot, DWORD *oldp)
{
    volatile unsigned pad = 0x3333u;
    int r = vp_mid(p, sz, prot, oldp);
    return r + (int)(pad & 0u);
}

static int __attribute__((noinline)) run_veh_ntcontinue(DWORD code)
{
    memset(&g_cont_ctx, 0, sizeof g_cont_ctx);
    RtlCaptureContext(&g_cont_ctx);
    g_cont_ctx.ContextFlags = CONTEXT_FULL;
#ifdef _WIN64
    g_cont_ctx.Rip = (DWORD64)(ULONG_PTR)cont_landing;
    g_cont_ctx.Rsp = ((DWORD64)(ULONG_PTR)&g_land_stack[3840] & ~15ULL) - 8ULL;
    g_cont_ctx.Rax = 0x12490001ULL;
    g_cont_ctx.Rcx = 0x12490002ULL;
    g_cont_ctx.Rdx = 0x12490003ULL;
    g_cont_ctx.Rbx = 0x12490004ULL;
#else
    g_cont_ctx.Eip = (DWORD)(ULONG_PTR)cont_landing;
    g_cont_ctx.Esp = ((DWORD)(ULONG_PTR)&g_land_stack[3840] & ~15u) - 4u;
    g_cont_ctx.Eax = 0x12490001u;
    g_cont_ctx.Ecx = 0x12490002u;
    g_cont_ctx.Edx = 0x12490003u;
    g_cont_ctx.Ebx = 0x12490004u;
#endif
    int before = g_veh_hits;
    if (!setjmp(g_cont_jb)) {
        g_expect_code = code;
        g_arm_veh = 1;
        RaiseException(code, 0, 0, NULL);
        return 0;
    }
    g_arm_veh = 0;
    return g_veh_hits == before + 1;
}

static void __attribute__((noinline)) do_self_terminate(void)
{
    volatile uintptr_t marker = 0x12495a5au;
    (void)marker;
    pNtTerminateProcess((HANDLE)(LONG_PTR)-1, 0);
}

int main(int argc, char **argv)
{
    int diag = (argc > 1 && strcmp(argv[1], "diag") == 0);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtContinue = (nt_continue_t)(void *)GetProcAddress(nt, "NtContinue");
    pNtTerminateProcess = (nt_term_proc_t)(void *)GetProcAddress(nt, "NtTerminateProcess");
    if (!pNtContinue || !pNtTerminateProcess) {
        printf("FAIL: missing ntdll exports\n");
        return 1;
    }

    /* 1. VirtualProtect(PAGE_EXECUTE_READWRITE) head + tail across adjacent PAGE_NOACCESS page */
    uint8_t *blk = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!blk) { printf("FAIL: VirtualAlloc 1\n"); return 1; }
    static const uint8_t head_sig[8] = { 0xde, 0xad, 0x12, 0x49, 0xaa, 0xbb, 0xcc, 0xdd };
    static const uint8_t tail_sig[8] = { 0xca, 0xfe, 0x12, 0x49, 0xee, 0xff, 0x11, 0x22 };
    memset(blk, 0x90, 0x1000);
    memcpy(blk, head_sig, sizeof head_sig);
    memcpy(blk + 0xF80, tail_sig, sizeof tail_sig);
    DWORD oldp = 0;
    if (!VirtualProtect(blk + 0x1000, 0x1000, PAGE_NOACCESS, &oldp)) {
        printf("FAIL: guard PAGE_NOACCESS\n");
        return 1;
    }
    if (!vp_outer(blk, 0x1000, PAGE_EXECUTE_READWRITE, &oldp) || oldp != PAGE_READWRITE) {
        printf("FAIL: vp_outer 0x1000 old=%#lx\n", (unsigned long)oldp);
        return 1;
    }

    /* Small VP right up to an adjacent PAGE_NOACCESS page (sz <= 0x200 boundary check) */
    uint8_t *blk2 = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!blk2) { printf("FAIL: VirtualAlloc 2\n"); return 1; }
    memset(blk2 + 0xFC0, 0xC3, 0x40);
    if (!VirtualProtect(blk2 + 0x1000, 0x1000, PAGE_NOACCESS, &oldp)) {
        printf("FAIL: guard2 PAGE_NOACCESS\n");
        return 1;
    }
    if (!vp_outer(blk2 + 0xFC0, 0x40, PAGE_EXECUTE_READWRITE, &oldp) || oldp != PAGE_READWRITE) {
        printf("FAIL: vp_outer 0x40 old=%#lx\n", (unsigned long)oldp);
        return 1;
    }

    /* 2. VEH catching STATUS_PRIVILEGED_INSTRUCTION (0xC0000096) and STATUS_ILLEGAL_INSTRUCTION (0xC000001D)
     *    and exiting cleanly via NtContinue instead of returning EXCEPTION_CONTINUE_EXECUTION */
    void *vh = AddVectoredExceptionHandler(1, veh_ntcontinue_handler);
    if (!vh) { printf("FAIL: AddVectoredExceptionHandler\n"); return 1; }
    if (!run_veh_ntcontinue(0xC0000096u)) {
        printf("FAIL: VEH NtContinue 0xC0000096\n");
        return 1;
    }
    if (!run_veh_ntcontinue(0xC000001Du)) {
        printf("FAIL: VEH NtContinue 0xC000001D\n");
        return 1;
    }
    RemoveVectoredExceptionHandler(vh);

    VirtualFree(blk, 0, MEM_RELEASE);
    VirtualFree(blk2, 0, MEM_RELEASE);

    if (diag) {
        printf("WAVE_1249_DIAG OK\n");
        fflush(stdout);
        do_self_terminate();
        return 1;
    }
    printf("WAVE_1249 OK\n");
    return 0;
}
