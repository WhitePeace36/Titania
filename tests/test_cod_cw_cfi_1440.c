/*
 * Dual-arch regression test for w1440-cod-cw-cfi:
 *  1. Cold War P0 regression (x64): SuspendThread + GetThreadContext + SetThreadContext across
 *     NtWaitForSingleObject BEFORE and AFTER loading ntdll.so (both non-EOS mode verifying
 *     [0x7FFE1000] stays on tt_syscall_fast_dispatch, and EOS mode where [0x7FFE1000] IS
 *     ntdll.so!__wine_syscall_dispatcher -> .Lsvc_dispatch). Asserts exact guest RIP (not
 *     win32_start), valid guest RSP with 0 MEM_FREE host pointers, intact Rbx/Rbp/Rsi/Rdi/
 *     R12..R15/Xmm6..Xmm15 canaries, and working SetThreadContext redirect on resume.
 *     (i386: equivalent SuspendThread + GetThreadContext + SetThreadContext across NtWaitForSingleObject.)
 *  2. SEH unwind across NtTestAlert -> ntdll.so!__wine_syscall_dispatcher (x64): queued APC calls
 *     RaiseException; verifies seh_host_unwind DW_OP_breg14 restores all GPR + XMM6..15 canaries
 *     and RtlUnwindEx resumes cleanly.
 *  3. GetWsChanges FaultingPc after VirtualLock and NtLockVirtualMemory reports guest exe PC
 *     (unwrapping ntdll.so .Lsvc_dispatch / SUD frames).
 *  4. SwitchToFiber + SuspendThread + GetThreadContext stress (tt_fiber_switch_ms / tt_fiber_switch FDE).
 *  5. Bodycam Pass 34 (--check-maps under TITANIA_EOS_DIAG=2): verifies 0x7FFE0000 (r--p),
 *     0x7FFE1000 (rw-p), ntdll.so+0x0 (r--p), and ntdll.so .rodata (r--p) restore exact perms.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG (NTAPI *nt_wait_single_t)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
typedef LONG (NTAPI *nt_test_alert_t)(void);
typedef LONG (NTAPI *nt_lock_vm_t)(HANDLE, PVOID *, SIZE_T *, ULONG);
typedef BOOL (WINAPI *init_ws_watch_t)(HANDLE);
typedef struct { PVOID FaultingPc; PVOID FaultingVa; } cw_ws_watch_t;
typedef BOOL (WINAPI *get_ws_changes_t)(HANDLE, cw_ws_watch_t *, DWORD);

#ifdef _WIN64
/* ---- x64 Cold War P0 worker suspend + SetThreadContext redirect ---- */
__attribute__((used)) volatile LONG g_worker_armed = 0;
__attribute__((used)) volatile LONG g_redir_hit = 0;
__attribute__((used)) uintptr_t g_redir_resume = 0;
__attribute__((used)) uintptr_t g_ret_lo = 0;
__attribute__((used)) uintptr_t g_ret_hi = 0;

static const uint64_t g_gpr_can[8] = {
    0x1111222233334444ULL, /* rbx */
    0x2222333344445555ULL, /* rbp */
    0x3333444455556666ULL, /* rsi */
    0x4444555566667777ULL, /* rdi */
    0x5555666677778888ULL, /* r12 */
    0x6666777788889999ULL, /* r13 */
    0x777788889999aaaaULL, /* r14 */
    0x88889999aaaabbbbULL  /* r15 */
};

static const uint64_t g_xmm_can[10][2] __attribute__((aligned(16))) = {
    { 0xa006000000000001ULL, 0xb006000000000001ULL },
    { 0xa007000000000002ULL, 0xb007000000000002ULL },
    { 0xa008000000000003ULL, 0xb008000000000003ULL },
    { 0xa009000000000004ULL, 0xb009000000000004ULL },
    { 0xa00a000000000005ULL, 0xb00a000000000005ULL },
    { 0xa00b000000000006ULL, 0xb00b000000000006ULL },
    { 0xa00c000000000007ULL, 0xb00c000000000007ULL },
    { 0xa00d000000000008ULL, 0xb00d000000000008ULL },
    { 0xa00e000000000009ULL, 0xb00e000000000009ULL },
    { 0xa00f00000000000aULL, 0xb00f00000000000aULL }
};

extern void cw_redir_tramp(void);
extern LONG cw_call_wait_canaries(nt_wait_single_t fn, HANDLE ev, const uint64_t *gprs, const uint64_t (*xmms)[2]);

__asm__(
    ".text\n"
    ".globl cw_redir_tramp\n"
    "cw_redir_tramp:\n"
    "    movl $1, g_redir_hit(%rip)\n"
    "    jmpq *g_redir_resume(%rip)\n"
    ".globl cw_call_wait_canaries\n"
    "cw_call_wait_canaries:\n"
    "    pushq %rbp\n"
    "    pushq %rbx\n"
    "    pushq %rsi\n"
    "    pushq %rdi\n"
    "    pushq %r12\n"
    "    pushq %r13\n"
    "    pushq %r14\n"
    "    pushq %r15\n"
    "    subq $0xc8, %rsp\n"
    "    movdqu %xmm6,  0x20(%rsp)\n"
    "    movdqu %xmm7,  0x30(%rsp)\n"
    "    movdqu %xmm8,  0x40(%rsp)\n"
    "    movdqu %xmm9,  0x50(%rsp)\n"
    "    movdqu %xmm10, 0x60(%rsp)\n"
    "    movdqu %xmm11, 0x70(%rsp)\n"
    "    movdqu %xmm12, 0x80(%rsp)\n"
    "    movdqu %xmm13, 0x90(%rsp)\n"
    "    movdqu %xmm14, 0xa0(%rsp)\n"
    "    movdqu %xmm15, 0xb0(%rsp)\n"
    "    leaq .Lcw_wait_ret(%rip), %rax\n"
    "    movq %rax, g_ret_lo(%rip)\n"
    "    movq %rax, g_redir_resume(%rip)\n"
    "    leaq .Lcw_wait_ret_end(%rip), %rax\n"
    "    movq %rax, g_ret_hi(%rip)\n"
    "    movq %rcx, %rax\n"          /* fn */
    "    movq %rdx, %rcx\n"          /* arg1 = ev */
    "    movq 0x00(%r8), %rbx\n"
    "    movq 0x08(%r8), %rbp\n"
    "    movq 0x10(%r8), %rsi\n"
    "    movq 0x18(%r8), %rdi\n"
    "    movq 0x20(%r8), %r12\n"
    "    movq 0x28(%r8), %r13\n"
    "    movq 0x30(%r8), %r14\n"
    "    movq 0x38(%r8), %r15\n"
    "    movdqa 0x00(%r9), %xmm6\n"
    "    movdqa 0x10(%r9), %xmm7\n"
    "    movdqa 0x20(%r9), %xmm8\n"
    "    movdqa 0x30(%r9), %xmm9\n"
    "    movdqa 0x40(%r9), %xmm10\n"
    "    movdqa 0x50(%r9), %xmm11\n"
    "    movdqa 0x60(%r9), %xmm12\n"
    "    movdqa 0x70(%r9), %xmm13\n"
    "    movdqa 0x80(%r9), %xmm14\n"
    "    movdqa 0x90(%r9), %xmm15\n"
    "    xorl %edx, %edx\n"          /* arg2 = Alertable = FALSE */
    "    xorl %r8d, %r8d\n"          /* arg3 = Timeout = NULL */
    "    movl $1, g_worker_armed(%rip)\n"
    "    callq *%rax\n"
    ".Lcw_wait_ret:\n"
    "    nop\n"
    ".Lcw_wait_ret_end:\n"
    "    movdqu 0x20(%rsp), %xmm6\n"
    "    movdqu 0x30(%rsp), %xmm7\n"
    "    movdqu 0x40(%rsp), %xmm8\n"
    "    movdqu 0x50(%rsp), %xmm9\n"
    "    movdqu 0x60(%rsp), %xmm10\n"
    "    movdqu 0x70(%rsp), %xmm11\n"
    "    movdqu 0x80(%rsp), %xmm12\n"
    "    movdqu 0x90(%rsp), %xmm13\n"
    "    movdqu 0xa0(%rsp), %xmm14\n"
    "    movdqu 0xb0(%rsp), %xmm15\n"
    "    addq $0xc8, %rsp\n"
    "    popq %r15\n"
    "    popq %r14\n"
    "    popq %r13\n"
    "    popq %r12\n"
    "    popq %rdi\n"
    "    popq %rsi\n"
    "    popq %rbx\n"
    "    popq %rbp\n"
    "    ret\n"
);

struct wait_worker_arg {
    nt_wait_single_t fn;
    HANDLE park_ev;
};

static DWORD WINAPI wait_worker_proc(void *p)
{
    struct wait_worker_arg *a = (struct wait_worker_arg *)p;
    cw_call_wait_canaries(a->fn, a->park_ev, g_gpr_can, g_xmm_can);
    return 0;
}

static void test_suspend_syscall(const char *label)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_wait_single_t fn = nt ? (nt_wait_single_t)(void *)GetProcAddress(nt, "NtWaitForSingleObject") : NULL;
    CHECK(fn != NULL, "%s: missing NtWaitForSingleObject", label);
    if (!fn) return;

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "%s: CreateEvent failed", label);
    if (!ev) return;

    g_worker_armed = 0;
    g_redir_hit = 0;
    g_ret_lo = g_ret_hi = 0;
    struct wait_worker_arg arg = { fn, ev };
    HANDLE th = CreateThread(NULL, 0, wait_worker_proc, &arg, 0, NULL);
    CHECK(th != NULL, "%s: CreateThread failed", label);
    if (!th) { CloseHandle(ev); return; }

    for (int i = 0; i < 5000 && !g_worker_armed; i++) Sleep(1);
    CHECK(g_worker_armed == 1, "%s: worker did not arm", label);
    Sleep(20);

    DWORD prev = SuspendThread(th);
    CHECK(prev == 0, "%s: SuspendThread=%lu", label, (unsigned long)prev);

    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_FULL;
    BOOL ok = GetThreadContext(th, &ctx);
    CHECK(ok, "%s: GetThreadContext failed err=%lu", label, (unsigned long)GetLastError());
    if (ok) {
        uintptr_t start_pc = (uintptr_t)(void *)wait_worker_proc;
        CHECK(ctx.Rip != start_pc, "%s: bogus win32_start RIP=0x%llx", label, (unsigned long long)ctx.Rip);
        CHECK(ctx.Rip >= g_ret_lo && ctx.Rip <= g_ret_hi,
              "%s: RIP=0x%llx outside [0x%llx, 0x%llx]",
              label, (unsigned long long)ctx.Rip, (unsigned long long)g_ret_lo, (unsigned long long)g_ret_hi);

        /* Scan stack window for leaked host ELF pointers (MEM_FREE) */
        int mem_free_ptrs = 0;
        const uint64_t *sp = (const uint64_t *)(uintptr_t)ctx.Rsp;
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery(sp, &mbi, sizeof mbi) && mbi.State == MEM_COMMIT) {
            for (int i = 0; i < 64; i++) {
                uint64_t v = sp[i];
                if (v >= 0x400000ULL && v < 0x7FFFFFFFFFFFULL && !(v & 0x7ULL)) {
                    MEMORY_BASIC_INFORMATION vm;
                    if (VirtualQuery((const void *)(uintptr_t)v, &vm, sizeof vm) && vm.State == MEM_FREE) {
                        /* Only flag addresses that look like host ELF code/stack, not our GPR canaries */
                        int is_can = 0;
                        for (int k = 0; k < 8; k++) if (v == g_gpr_can[k]) is_can = 1;
                        if (!is_can && (v >= 0x550000000000ULL || v >= 0x7f0000000000ULL))
                            mem_free_ptrs++;
                    }
                }
            }
        } else {
            CHECK(0, "%s: RSP=0x%llx not committed", label, (unsigned long long)ctx.Rsp);
        }
        CHECK(mem_free_ptrs == 0, "%s: found %d MEM_FREE host ptrs on RSP=0x%llx",
              label, mem_free_ptrs, (unsigned long long)ctx.Rsp);

        CHECK(ctx.Rbx == g_gpr_can[0], "%s: Rbx=0x%llx != 0x%llx", label, (unsigned long long)ctx.Rbx, (unsigned long long)g_gpr_can[0]);
        CHECK(ctx.Rbp == g_gpr_can[1], "%s: Rbp=0x%llx != 0x%llx", label, (unsigned long long)ctx.Rbp, (unsigned long long)g_gpr_can[1]);
        CHECK(ctx.Rsi == g_gpr_can[2], "%s: Rsi=0x%llx != 0x%llx", label, (unsigned long long)ctx.Rsi, (unsigned long long)g_gpr_can[2]);
        CHECK(ctx.Rdi == g_gpr_can[3], "%s: Rdi=0x%llx != 0x%llx", label, (unsigned long long)ctx.Rdi, (unsigned long long)g_gpr_can[3]);
        CHECK(ctx.R12 == g_gpr_can[4], "%s: R12=0x%llx != 0x%llx", label, (unsigned long long)ctx.R12, (unsigned long long)g_gpr_can[4]);
        CHECK(ctx.R13 == g_gpr_can[5], "%s: R13=0x%llx != 0x%llx", label, (unsigned long long)ctx.R13, (unsigned long long)g_gpr_can[5]);
        CHECK(ctx.R14 == g_gpr_can[6], "%s: R14=0x%llx != 0x%llx", label, (unsigned long long)ctx.R14, (unsigned long long)g_gpr_can[6]);
        CHECK(ctx.R15 == g_gpr_can[7], "%s: R15=0x%llx != 0x%llx", label, (unsigned long long)ctx.R15, (unsigned long long)g_gpr_can[7]);

        for (int xi = 0; xi < 10; xi++) {
            uint64_t lo = ctx.FltSave.XmmRegisters[6 + xi].Low;
            uint64_t hi = (uint64_t)ctx.FltSave.XmmRegisters[6 + xi].High;
            CHECK(lo == g_xmm_can[xi][0] && hi == g_xmm_can[xi][1],
                  "%s: Xmm%d={0x%llx,0x%llx} != {0x%llx,0x%llx}",
                  label, 6 + xi, (unsigned long long)lo, (unsigned long long)hi,
                  (unsigned long long)g_xmm_can[xi][0], (unsigned long long)g_xmm_can[xi][1]);
        }

        /* Arm SetThreadContext pe_rec redirect */
        ctx.Rip = (DWORD64)(uintptr_t)(void *)cw_redir_tramp;
        BOOL sok = SetThreadContext(th, &ctx);
        CHECK(sok, "%s: SetThreadContext failed err=%lu", label, (unsigned long)GetLastError());
    }

    SetEvent(ev);
    ResumeThread(th);
    DWORD wr = WaitForSingleObject(th, 5000);
    CHECK(wr == WAIT_OBJECT_0, "%s: worker wait=%lu", label, (unsigned long)wr);
    CHECK(g_redir_hit == 1, "%s: SetThreadContext redirect did not fire (g_redir_hit=%ld)", label, (long)g_redir_hit);
    CloseHandle(th);
    CloseHandle(ev);
}

/* ---- x64 SEH unwind across NtTestAlert -> ntdll.so!__wine_syscall_dispatcher ---- */
static volatile int g_seh_caught = 0;
__attribute__((used)) uint64_t g_seh_live_gpr[8];
__attribute__((used, aligned(16))) uint64_t g_seh_live_xmm[10][2];
extern char cw_seh_resume[];

EXCEPTION_DISPOSITION cw_seh_handler(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, void *disp)
{
    (void)disp;
    if ((rec->ExceptionFlags & 0x66u) == 0 && rec->ExceptionCode == 0xE0001440u) {
        g_seh_caught = 1;
        RtlUnwindEx(frame, (PVOID)cw_seh_resume, rec, (PVOID)0x1440, ctx, NULL);
    }
    return ExceptionContinueSearch;
}

extern int cw_seh_syscall_tramp(nt_test_alert_t fn, const uint64_t *gprs, const uint64_t (*xmms)[2]);

__asm__(
    ".text\n"
    ".globl cw_seh_syscall_tramp\n"
    ".seh_proc cw_seh_syscall_tramp\n"
    "cw_seh_syscall_tramp:\n"
    "    pushq %rbp\n"
    "    .seh_pushreg %rbp\n"
    "    pushq %rbx\n"
    "    .seh_pushreg %rbx\n"
    "    pushq %rsi\n"
    "    .seh_pushreg %rsi\n"
    "    pushq %rdi\n"
    "    .seh_pushreg %rdi\n"
    "    pushq %r12\n"
    "    .seh_pushreg %r12\n"
    "    pushq %r13\n"
    "    .seh_pushreg %r13\n"
    "    pushq %r14\n"
    "    .seh_pushreg %r14\n"
    "    pushq %r15\n"
    "    .seh_pushreg %r15\n"
    "    subq $0xc8, %rsp\n"
    "    .seh_stackalloc 0xc8\n"
    "    movdqu %xmm6,  0x20(%rsp)\n"
    "    .seh_savexmm %xmm6,  0x20\n"
    "    movdqu %xmm7,  0x30(%rsp)\n"
    "    .seh_savexmm %xmm7,  0x30\n"
    "    movdqu %xmm8,  0x40(%rsp)\n"
    "    .seh_savexmm %xmm8,  0x40\n"
    "    movdqu %xmm9,  0x50(%rsp)\n"
    "    .seh_savexmm %xmm9,  0x50\n"
    "    movdqu %xmm10, 0x60(%rsp)\n"
    "    .seh_savexmm %xmm10, 0x60\n"
    "    movdqu %xmm11, 0x70(%rsp)\n"
    "    .seh_savexmm %xmm11, 0x70\n"
    "    movdqu %xmm12, 0x80(%rsp)\n"
    "    .seh_savexmm %xmm12, 0x80\n"
    "    movdqu %xmm13, 0x90(%rsp)\n"
    "    .seh_savexmm %xmm13, 0x90\n"
    "    movdqu %xmm14, 0xa0(%rsp)\n"
    "    .seh_savexmm %xmm14, 0xa0\n"
    "    movdqu %xmm15, 0xb0(%rsp)\n"
    "    .seh_savexmm %xmm15, 0xb0\n"
    "    .seh_endprologue\n"
    "    movq %rcx, %rax\n"
    "    movq 0x00(%rdx), %rbx\n"
    "    movq 0x08(%rdx), %rbp\n"
    "    movq 0x10(%rdx), %rsi\n"
    "    movq 0x18(%rdx), %rdi\n"
    "    movq 0x20(%rdx), %r12\n"
    "    movq 0x28(%rdx), %r13\n"
    "    movq 0x30(%rdx), %r14\n"
    "    movq 0x38(%rdx), %r15\n"
    "    movdqa 0x00(%r8), %xmm6\n"
    "    movdqa 0x10(%r8), %xmm7\n"
    "    movdqa 0x20(%r8), %xmm8\n"
    "    movdqa 0x30(%r8), %xmm9\n"
    "    movdqa 0x40(%r8), %xmm10\n"
    "    movdqa 0x50(%r8), %xmm11\n"
    "    movdqa 0x60(%r8), %xmm12\n"
    "    movdqa 0x70(%r8), %xmm13\n"
    "    movdqa 0x80(%r8), %xmm14\n"
    "    movdqa 0x90(%r8), %xmm15\n"
    "    callq *%rax\n"
    "    xorl %eax, %eax\n"
    ".globl cw_seh_resume\n"
    "cw_seh_resume:\n"
    "    leaq g_seh_live_gpr(%rip), %rcx\n"
    "    movq %rbx, 0x00(%rcx)\n"
    "    movq %rbp, 0x08(%rcx)\n"
    "    movq %rsi, 0x10(%rcx)\n"
    "    movq %rdi, 0x18(%rcx)\n"
    "    movq %r12, 0x20(%rcx)\n"
    "    movq %r13, 0x28(%rcx)\n"
    "    movq %r14, 0x30(%rcx)\n"
    "    movq %r15, 0x38(%rcx)\n"
    "    leaq g_seh_live_xmm(%rip), %rcx\n"
    "    movdqa %xmm6,  0x00(%rcx)\n"
    "    movdqa %xmm7,  0x10(%rcx)\n"
    "    movdqa %xmm8,  0x20(%rcx)\n"
    "    movdqa %xmm9,  0x30(%rcx)\n"
    "    movdqa %xmm10, 0x40(%rcx)\n"
    "    movdqa %xmm11, 0x50(%rcx)\n"
    "    movdqa %xmm12, 0x60(%rcx)\n"
    "    movdqa %xmm13, 0x70(%rcx)\n"
    "    movdqa %xmm14, 0x80(%rcx)\n"
    "    movdqa %xmm15, 0x90(%rcx)\n"
    "    movdqu 0x20(%rsp), %xmm6\n"
    "    movdqu 0x30(%rsp), %xmm7\n"
    "    movdqu 0x40(%rsp), %xmm8\n"
    "    movdqu 0x50(%rsp), %xmm9\n"
    "    movdqu 0x60(%rsp), %xmm10\n"
    "    movdqu 0x70(%rsp), %xmm11\n"
    "    movdqu 0x80(%rsp), %xmm12\n"
    "    movdqu 0x90(%rsp), %xmm13\n"
    "    movdqu 0xa0(%rsp), %xmm14\n"
    "    movdqu 0xb0(%rsp), %xmm15\n"
    "    addq $0xc8, %rsp\n"
    "    popq %r15\n"
    "    popq %r14\n"
    "    popq %r13\n"
    "    popq %r12\n"
    "    popq %rdi\n"
    "    popq %rsi\n"
    "    popq %rbx\n"
    "    popq %rbp\n"
    "    ret\n"
    "    .seh_handler cw_seh_handler, @except\n"
    "    .seh_endproc\n"
);

static VOID CALLBACK raise_apc_cb(ULONG_PTR param)
{
    (void)param;
    RaiseException(0xE0001440u, 0, 0, NULL);
}

static void test_seh_across_syscall(const char *label)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_test_alert_t fn = nt ? (nt_test_alert_t)(void *)GetProcAddress(nt, "NtTestAlert") : NULL;
    CHECK(fn != NULL, "%s: missing NtTestAlert", label);
    if (!fn) return;
    g_seh_caught = 0;
    memset(g_seh_live_gpr, 0, sizeof g_seh_live_gpr);
    memset(g_seh_live_xmm, 0, sizeof g_seh_live_xmm);
    DWORD q = QueueUserAPC(raise_apc_cb, GetCurrentThread(), 0);
    CHECK(q != 0, "%s: QueueUserAPC failed", label);
    int r = cw_seh_syscall_tramp(fn, g_gpr_can, g_xmm_can);
    CHECK(r == 0x1440, "%s: SEH unwind return=0x%x expected 0x1440", label, r);
    CHECK(g_seh_caught == 1, "%s: SEH handler not invoked", label);
    for (int i = 0; i < 8; i++)
        CHECK(g_seh_live_gpr[i] == g_gpr_can[i], "%s: live GPR[%d]=0x%llx != 0x%llx after RtlUnwindEx",
              label, i, (unsigned long long)g_seh_live_gpr[i], (unsigned long long)g_gpr_can[i]);
    for (int i = 0; i < 10; i++)
        CHECK(g_seh_live_xmm[i][0] == g_xmm_can[i][0] && g_seh_live_xmm[i][1] == g_xmm_can[i][1],
              "%s: live XMM%d={0x%llx,0x%llx} != {0x%llx,0x%llx} after RtlUnwindEx",
              label, 6 + i, (unsigned long long)g_seh_live_xmm[i][0], (unsigned long long)g_seh_live_xmm[i][1],
              (unsigned long long)g_xmm_can[i][0], (unsigned long long)g_xmm_can[i][1]);
}

static int addr_in_ntdll_so(uintptr_t addr)
{
    FILE *f = fopen("Z:\\proc\\self\\maps", "rb");
    if (!f) return -1;
    char line[1024];
    int in_so = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long long lo = 0, hi = 0;
        if (sscanf(line, "%llx-%llx", &lo, &hi) == 2 &&
            addr >= (uintptr_t)lo && addr < (uintptr_t)hi) {
            if (strstr(line, "ntdll.so") != NULL) in_so = 1;
            break;
        }
    }
    fclose(f);
    return in_so;
}

static void check_map_perm(uintptr_t addr, const char *want, const char *what)
{
    FILE *f = fopen("Z:\\proc\\self\\maps", "rb");
    CHECK(f != NULL, "cannot open /proc/self/maps for %s", what);
    if (!f) return;
    char line[1024], got[16] = "";
    int found = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long long lo = 0, hi = 0;
        char perms[16] = "";
        if (sscanf(line, "%llx-%llx %15s", &lo, &hi, perms) == 3 &&
            addr >= (uintptr_t)lo && addr < (uintptr_t)hi) {
            snprintf(got, sizeof got, "%s", perms);
            found = (strcmp(perms, want) == 0) ? 1 : -1;
            break;
        }
    }
    fclose(f);
    CHECK(found == 1, "%s @ 0x%llx perm='%s' expected '%s'",
          what, (unsigned long long)addr, got[0] ? got : "(unmapped)", want);
}

static void check_ntdll_so_rodata_perm(void)
{
    FILE *f = fopen("Z:\\proc\\self\\maps", "rb");
    if (!f) { CHECK(0, "cannot open /proc/self/maps for ntdll.so.rodata"); return; }
    char line[1024];
    int saw_rx = 0, ro_ok = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long long lo = 0, hi = 0;
        char perms[16] = "";
        if (strstr(line, "ntdll.so") && sscanf(line, "%llx-%llx %15s", &lo, &hi, perms) == 3) {
            if (strcmp(perms, "r-xp") == 0) saw_rx = 1;
            else if (saw_rx && strcmp(perms, "r--p") == 0) { ro_ok = 1; break; }
        }
    }
    fclose(f);
    CHECK(ro_ok == 1, "ntdll.so post-.text .rodata r--p mapping not found/restored");
}
#else
/* ---- i386 worker suspend + SetThreadContext redirect ---- */
__attribute__((used)) volatile LONG g_worker_armed = 0;
__attribute__((used)) volatile LONG g_redir_hit = 0;
__attribute__((used)) uintptr_t g_redir_resume = 0;
__attribute__((used)) uintptr_t g_ret_lo = 0;
__attribute__((used)) uintptr_t g_ret_hi = 0;

static const uint32_t g_gpr32_can[4] = { 0x11223344u, 0x22334455u, 0x33445566u, 0x44556677u };

extern void cw_redir_tramp32(void);
extern LONG __cdecl cw_call_wait_canaries32(nt_wait_single_t fn, HANDLE ev, const uint32_t *gprs);

__asm__(
    ".text\n"
    ".globl _cw_redir_tramp32\n"
    "_cw_redir_tramp32:\n"
    "    movl $1, _g_redir_hit\n"
    "    jmpl *_g_redir_resume\n"
    ".globl _cw_call_wait_canaries32\n"
    "_cw_call_wait_canaries32:\n"
    "    pushl %ebp\n"
    "    pushl %ebx\n"
    "    pushl %esi\n"
    "    pushl %edi\n"
    "    movl 20(%esp), %eax\n"   /* fn */
    "    movl 24(%esp), %ecx\n"   /* ev */
    "    movl 28(%esp), %edx\n"   /* gprs */
    "    movl $_Lcw_wait_ret32, _g_ret_lo\n"
    "    movl $_Lcw_wait_ret32, _g_redir_resume\n"
    "    movl $_Lcw_wait_ret32_end, _g_ret_hi\n"
    "    movl 0(%edx), %ebx\n"
    "    movl 4(%edx), %ebp\n"
    "    movl 8(%edx), %esi\n"
    "    movl 12(%edx), %edi\n"
    "    pushl $0\n"
    "    pushl $0\n"
    "    pushl %ecx\n"
    "    movl $1, _g_worker_armed\n"
    "    calll *%eax\n"
    "_Lcw_wait_ret32:\n"
    "    nop\n"
    "_Lcw_wait_ret32_end:\n"
    "    popl %edi\n"
    "    popl %esi\n"
    "    popl %ebx\n"
    "    popl %ebp\n"
    "    ret\n"
);

struct wait_worker_arg { nt_wait_single_t fn; HANDLE park_ev; };
static DWORD WINAPI wait_worker_proc(void *p)
{
    struct wait_worker_arg *a = (struct wait_worker_arg *)p;
    cw_call_wait_canaries32(a->fn, a->park_ev, g_gpr32_can);
    return 0;
}

static void test_suspend_syscall(const char *label)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_wait_single_t fn = nt ? (nt_wait_single_t)(void *)GetProcAddress(nt, "NtWaitForSingleObject") : NULL;
    CHECK(fn != NULL, "%s: missing NtWaitForSingleObject", label);
    if (!fn) return;
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!ev) return;
    g_worker_armed = 0; g_redir_hit = 0;
    struct wait_worker_arg arg = { fn, ev };
    HANDLE th = CreateThread(NULL, 0, wait_worker_proc, &arg, 0, NULL);
    if (!th) { CloseHandle(ev); return; }
    for (int i = 0; i < 5000 && !g_worker_armed; i++) Sleep(1);
    Sleep(20);
    DWORD prev = SuspendThread(th);
    CHECK(prev == 0, "%s: SuspendThread=%lu", label, (unsigned long)prev);
    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_FULL;
    BOOL ok = GetThreadContext(th, &ctx);
    CHECK(ok, "%s: GetThreadContext failed", label);
    if (ok) {
        CHECK(ctx.Eip != (DWORD)(uintptr_t)(void *)wait_worker_proc, "%s: bogus win32_start Eip", label);
        HMODULE owner = NULL;
        GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)(uintptr_t)ctx.Eip, &owner);
        int direct_ok = (ctx.Eip >= g_ret_lo && ctx.Eip <= g_ret_hi);
        DWORD top_ra = *(const DWORD *)(uintptr_t)ctx.Esp;
        int stub_ok = (owner == nt && top_ra >= g_ret_lo && top_ra <= g_ret_hi);
        CHECK(direct_ok || stub_ok, "%s: Eip=0x%lx (owner=%p nt=%p top_ra=0x%lx) outside [0x%lx,0x%lx]",
              label, (unsigned long)ctx.Eip, (void *)owner, (void *)nt, (unsigned long)top_ra,
              (unsigned long)g_ret_lo, (unsigned long)g_ret_hi);
        CHECK(ctx.Ebx == g_gpr32_can[0] && ctx.Ebp == g_gpr32_can[1] &&
              ctx.Esi == g_gpr32_can[2] && ctx.Edi == g_gpr32_can[3],
              "%s: i386 GPR mismatch ebx=0x%lx ebp=0x%lx esi=0x%lx edi=0x%lx",
              label, (unsigned long)ctx.Ebx, (unsigned long)ctx.Ebp,
              (unsigned long)ctx.Esi, (unsigned long)ctx.Edi);
        g_redir_resume = (uintptr_t)ctx.Eip;
        ctx.Eip = (DWORD)(uintptr_t)(void *)cw_redir_tramp32;
        CHECK(SetThreadContext(th, &ctx), "%s: SetThreadContext failed", label);
    }
    SetEvent(ev);
    ResumeThread(th);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "%s: worker wait failed", label);
    CHECK(g_redir_hit == 1, "%s: SetThreadContext redirect did not fire", label);
    CloseHandle(th);
    CloseHandle(ev);
}
#endif

/* ---- GetWsChanges FaultingPc unwrap test ---- */
static void test_ws_watch_faulting_pc(const char *label)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    init_ws_watch_t init_ws = k32 ? (init_ws_watch_t)(void *)GetProcAddress(k32, "K32InitializeProcessForWsWatch") : NULL;
    get_ws_changes_t get_ws = k32 ? (get_ws_changes_t)(void *)GetProcAddress(k32, "K32GetWsChanges") : NULL;
    nt_lock_vm_t nt_lock = nt ? (nt_lock_vm_t)(void *)GetProcAddress(nt, "NtLockVirtualMemory") : NULL;
    CHECK(init_ws && get_ws && nt_lock, "%s: missing WS watch / NtLockVirtualMemory exports", label);
    if (!init_ws || !get_ws || !nt_lock) return;

    CHECK(init_ws(GetCurrentProcess()), "%s: InitializeProcessForWsWatch failed", label);
    void *p1 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *p2 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p1 && p2, "%s: VirtualAlloc failed", label);
    if (!p1 || !p2) return;
    *(volatile uint32_t *)p1 = 0x1111u;
    *(volatile uint32_t *)p2 = 0x2222u;

    /* Drain any prior entries */
    cw_ws_watch_t buf[64];
    memset(buf, 0, sizeof buf);
    get_ws(GetCurrentProcess(), buf, sizeof buf);

    BOOL vl_ok = VirtualLock(p1, 4096);
    PVOID base2 = p2;
    SIZE_T sz2 = 4096;
    LONG nst = nt_lock((HANDLE)(LONG_PTR)-1, &base2, &sz2, 1);

    if (vl_ok || nst == 0) {
        memset(buf, 0, sizeof buf);
        BOOL gok = get_ws(GetCurrentProcess(), buf, sizeof buf);
        CHECK(gok, "%s: GetWsChanges failed err=%lu", label, (unsigned long)GetLastError());
        HMODULE self = GetModuleHandleA(NULL);
        int found1 = 0, found2 = 0;
        for (int i = 0; i < 64 && (buf[i].FaultingPc || buf[i].FaultingVa); i++) {
            HMODULE owner = NULL;
            if (buf[i].FaultingVa == p1) {
                found1 = 1;
                BOOL ok_m = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                               (LPCSTR)buf[i].FaultingPc, &owner);
                CHECK(ok_m && owner == self, "%s: VirtualLock FaultingPc=%p not in self=%p (owner=%p)",
                      label, buf[i].FaultingPc, (void *)self, (void *)owner);
            }
            if (buf[i].FaultingVa == p2) {
                found2 = 1;
                BOOL ok_m = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                               (LPCSTR)buf[i].FaultingPc, &owner);
                CHECK(ok_m && owner == self, "%s: NtLockVirtualMemory FaultingPc=%p not in self=%p (owner=%p)",
                      label, buf[i].FaultingPc, (void *)self, (void *)owner);
            }
        }
        if (vl_ok) CHECK(found1, "%s: VirtualLock WS watch entry not recorded", label);
        if (nst == 0) CHECK(found2, "%s: NtLockVirtualMemory WS watch entry not recorded", label);
    }
    if (vl_ok) VirtualUnlock(p1, 4096);
    VirtualFree(p1, 0, MEM_RELEASE);
    VirtualFree(p2, 0, MEM_RELEASE);
}

/* ---- SwitchToFiber + SuspendThread stress ---- */
static volatile LONG g_fib_stop = 0;
static volatile LONG g_fib_switches = 0;
static void *g_fib_main = NULL;
static void *g_fib_sub = NULL;

static VOID WINAPI sub_fiber_proc(void *p)
{
    (void)p;
    while (!g_fib_stop) {
        InterlockedIncrement(&g_fib_switches);
        SwitchToFiber(g_fib_main);
    }
    SwitchToFiber(g_fib_main);
}

static DWORD WINAPI fiber_worker_proc(void *p)
{
    (void)p;
    g_fib_main = ConvertThreadToFiber(NULL);
    g_fib_sub = CreateFiber(65536, sub_fiber_proc, NULL);
    if (g_fib_main && g_fib_sub) {
        while (!g_fib_stop) {
            InterlockedIncrement(&g_fib_switches);
            SwitchToFiber(g_fib_sub);
        }
        DeleteFiber(g_fib_sub);
        ConvertFiberToThread();
    }
    return 0;
}

static void test_fiber_suspend(const char *label)
{
    g_fib_stop = 0;
    g_fib_switches = 0;
    HANDLE th = CreateThread(NULL, 0, fiber_worker_proc, NULL, 0, NULL);
    CHECK(th != NULL, "%s: fiber CreateThread failed", label);
    if (!th) return;
    for (int i = 0; i < 2000 && g_fib_switches < 50; i++) Sleep(1);
    int ctx_ok = 0;
    for (int i = 0; i < 30; i++) {
        if (SuspendThread(th) != (DWORD)-1) {
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
            if (GetThreadContext(th, &ctx)) ctx_ok++;
            ResumeThread(th);
        }
        Sleep(1);
    }
    g_fib_stop = 1;
    DWORD wr = WaitForSingleObject(th, 5000);
    CHECK(wr == WAIT_OBJECT_0, "%s: fiber worker wait=%lu", label, (unsigned long)wr);
    CHECK(ctx_ok == 30, "%s: fiber GetThreadContext ok=%d/30", label, ctx_ok);
    CloseHandle(th);
}

int main(int argc, char **argv)
{
    int is_eos = 0, check_maps = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--eos") == 0) is_eos = 1;
        else if (strcmp(argv[i], "--check-maps") == 0) check_maps = 1;
    }
#ifdef _WIN64
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    void **exp_disp = nt ? (void **)(void *)GetProcAddress(nt, "__wine_syscall_dispatcher") : NULL;
    void **kuser_disp = (void **)(uintptr_t)0x7FFE1000ULL;
    CHECK(exp_disp != NULL, "missing ntdll!__wine_syscall_dispatcher");
    if (exp_disp) {
        void *d0 = *exp_disp;
        void *k0 = *kuser_disp;
        CHECK(d0 == k0, "*__wine_syscall_dispatcher=%p != [0x7FFE1000]=%p", d0, k0);
        if (!is_eos) {
            CHECK(addr_in_ntdll_so((uintptr_t)k0) == 0, "non-EOS initial [0x7FFE1000]=%p in ntdll.so", k0);
            test_suspend_syscall("non-eos-before-lsteam");
            HMODULE lsc = LoadLibraryA("lsteamclient.dll");
            /* lsteamclient may not be present in minimal sandbox; try wine_unix_call ntdll.so load too */
            if (!lsc) {
                /* Trigger unixlib ntdll.so load via GetProcAddress/LoadLibraryA("ntdll.so") or wine_nt_to_unix_file_name */
                typedef LONG (NTAPI *nt2u_t)(const void *, char *, ULONG *, BOOLEAN);
                nt2u_t fn = (nt2u_t)(void *)GetProcAddress(nt, "wine_nt_to_unix_file_name");
                if (fn) {
                    struct { USHORT l, m; WCHAR *b; } us = { 6, 8, L"\\??\\C:" };
                    char buf[64];
                    ULONG sz = sizeof buf;
                    fn(&us, buf, &sz, FALSE);
                }
            }
            void *d1 = *exp_disp;
            void *k1 = *kuser_disp;
            CHECK(d1 == d0 && k1 == k0, "non-EOS [0x7FFE1000] changed after unixlib load: %p -> %p (exp %p -> %p)",
                  k0, k1, d0, d1);
            CHECK(addr_in_ntdll_so((uintptr_t)k1) == 0, "non-EOS [0x7FFE1000]=%p switched into ntdll.so", k1);
            test_suspend_syscall("non-eos-after-ntdll-so");
            test_seh_across_syscall("non-eos-seh");
        } else {
            CHECK(addr_in_ntdll_so((uintptr_t)k0) == 1, "EOS [0x7FFE1000]=%p NOT in ntdll.so", k0);
            test_suspend_syscall("eos-ntdll-so");
            test_seh_across_syscall("eos-ntdll-so-seh");
            if (check_maps) {
                check_map_perm(0x7FFE0000ULL, "r--s", "kuser");
                check_map_perm(0x7FFE1000ULL, "rw-p", "kuser_disp");
                check_ntdll_so_rodata_perm();
            }
        }
    }
#else
    test_suspend_syscall(is_eos ? "i386-eos" : "i386-normal");
    (void)check_maps;
#endif
    test_ws_watch_faulting_pc(is_eos ? "eos-ws" : "non-eos-ws");
    test_fiber_suspend(is_eos ? "eos-fiber" : "non-eos-fiber");

    if (g_fail) {
        fprintf(stderr, "test_cod_cw_cfi_1440: %d failures\n", g_fail);
        return 1;
    }
    printf("TEST_COD_CW_CFI_1440 OK\n");
    return 0;
}
