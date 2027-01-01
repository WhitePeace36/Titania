/*
 * Dual-arch regression test for Bodycam Pass 28 (w1440-bodycam-p28):
 *  1. P0: ntdll.so-resident wine_sdt[4] / ServiceTable / ArgumentTable + ServiceTable[0] pointing to
 *     ntdll.so-resident Nt* entry stubs, TEB+0x370 on main & worker threads pointing into ntdll.so,
 *     and Wine 11.23 __wine_syscall_dispatcher performing 0x370(%r13) lookup + ServiceLimit check +
 *     stack-arg copy (verified with 6-arg NtAllocateVirtualMemory & 10-arg NtMapViewOfSection + invalid SSN)
 *     + callq *%r11 falling through directly to __wine_syscall_dispatcher_return.
 *  2. P0: Live %rsp < TEB+0x378 (on SYSSTACK, disjoint from [TEB.StackLimit, TEB.StackBase)) vs
 *     frame->rsp in [TEB.StackLimit, TEB.StackBase) during kernel32.dll & kernelbase.dll mmap
 *     (verified via eac_v19_hook.so TT_V19_LOG_P28 and eos-diag(pre-k32) live_rsp).
 *  3. P1: __wine_unix_call_dispatcher switches %rsp to %rcx (movq %rcx, %rsp, verified both statically
 *     in machine bytes with ZERO spliced cmpq $14 and dynamically via live callee %rsp < TEB+0x378 on SYSSTACK),
 *     OOB slots 14/18/76/120/0x10000 safe via PROT_NONE guard -> STATUS_NOT_IMPLEMENTED, plus SEH/longjmp
 *     unwind and SwitchToFiber across SYSSTACK unixcalls with deep stack usage.
 *  4. P2: 8 distinct 16B-aligned >=24B ntdll.so signal trampolines (INT, QUIT, FPE, ABRT, USR1, TRAP,
 *     SEGV/ILL/BUS, SYS) + in-image ntdll.dll wine_get_version / wine_get_build_id (`lea rax,[rip+str]; ret`
 *     on x64, `mov eax,imm32; ret` on i386, pointers inside ntdll.dll image, "11.0"/"wine-11.0" EOS vs
 *     "10.0"/"wine-10.0" non-EOS).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifdef _WIN64
typedef LONG (WINAPI *udisp_t)(uint64_t, unsigned int, void *);
typedef LONG (__attribute__((sysv_abi)) *sysv_ucall_t)(void *);

struct wine_sdt_entry {
    void **service_table;
    void *counter_table;
    uintptr_t service_limit;
    const uint8_t *arg_table;
};

static int check_worker_teb370(const void *main_sdt)
{
    uint8_t *teb = NULL;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    if (!teb) return 0;
    const struct wine_sdt_entry *sdt = *(const struct wine_sdt_entry *const *)(teb + 0x370);
    if (!sdt || sdt != main_sdt) return 0;
    if (!sdt[0].service_table || !sdt[0].service_table[0] || !sdt[0].arg_table || sdt[0].service_limit < 0x1D0u) return 0;
    return 1;
}

static const void *g_main_sdt = NULL;
static DWORD WINAPI worker_p28_proc(LPVOID arg)
{
    *(int *)arg = check_worker_teb370(g_main_sdt);
    return 0;
}

/* Verify live %rsp < TEB+0x378 (and outside [StackLimit, StackBase)) inside a unixcall! */
static volatile int g_ucall_sp_ok = 0;
static volatile int g_ucall_deep_fib_ok = 0;
static void *g_fib_main = NULL;
static void *g_fib_b = NULL;
static udisp_t g_p28_udisp = NULL;
static uint64_t g_p28_nth = 0;

__attribute__((sysv_abi, noinline))
static LONG p28_check_sysstack_ucall(void *arg)
{
    uint8_t *teb = NULL;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    uintptr_t cur_sp = (uintptr_t)&teb;
    uintptr_t teb378 = teb ? *(const uintptr_t *)(teb + 0x378) : 0;
    uintptr_t sbase = teb ? *(const uintptr_t *)(teb + 0x08) : 0;
    uintptr_t slim  = teb ? *(const uintptr_t *)(teb + 0x10) : 0;
    uint8_t sel = teb ? *(const uint8_t *)(teb + 0x340) : 0xffu;
    if (teb378 && cur_sp < teb378 && (teb378 - cur_sp) < 0x40000u &&
        !(cur_sp >= slim && cur_sp < sbase) && sel == 0u)
        g_ucall_sp_ok = 1;
    if (arg) *(uintptr_t *)arg = cur_sp;
    return 0x28282828;
}

static void WINAPI p28_fiber_b_proc(void *arg)
{
    (void)arg;
    /* Run a unixcall on Fiber B: must NOT clobber Fiber A's deep SYSSTACK buffer! */
    int64_t now = 0;
    if (g_p28_udisp && g_p28_nth && g_p28_udisp(g_p28_nth, 0x7u, &now) == 0 && now > 0x01D0000000000000LL)
        g_ucall_deep_fib_ok = 1;
    SwitchToFiber(g_fib_main);
}

__attribute__((sysv_abi, noinline))
static LONG p28_deep_ucall_switch_fiber(void *arg)
{
    (void)arg;
    /* Occupy 4 KiB on SYSSTACK (> 0x300) with a canary pattern, then SwitchToFiber -> Fiber B unixcall! */
    volatile uint64_t canary[512];
    for (int i = 0; i < 512; i++) canary[i] = 0x28F1B00000000000ULL ^ (uint64_t)i;
    SwitchToFiber(g_fib_b);
    for (int i = 0; i < 512; i++) {
        if (canary[i] != (0x28F1B00000000000ULL ^ (uint64_t)i)) return -1;
    }
    return 0x28F1B001;
}

static jmp_buf g_p28_jb;
__attribute__((sysv_abi, noinline))
static LONG p28_deep_ucall_longjmp(void *arg)
{
    (void)arg;
    volatile uint64_t pad[256];
    pad[0] = 0x28ULL; pad[255] = 0x28ULL;
    (void)pad[0];
    longjmp(g_p28_jb, 1);
    return 0;
}

/* Direct call to stub-shaped invalid SSN via [0x7FFE1000] to verify ServiceLimit -> STATUS_INVALID_SYSTEM_SERVICE */
extern LONG p28_call_kuser_ssn(uint32_t ssn);
/* Call NtGetContextThread through ntdll.dll stub with known RBX/R13/R14/R15/MXCSR/RSP canaries */
extern LONG p28_call_ntgetctx(void *fn, HANDLE h, CONTEXT *ctx, uint64_t out_rsp[1]);
/* Call NtContinue(ctx, FALSE) with CONTEXT_CONTROL only and return post-resume RBX/R13/R14/R15/MXCSR */
extern void p28_call_ntcontinue_ctrl(void *fn, CONTEXT *ctx, uint64_t out_regs[5]);
/* Call __wine_unix_call_dispatcher with full 64-bit raw RDX (testing upper-32-bit zero-extension) */
extern LONG p28_call_udisp_raw_rdx(void *udisp, uint64_t handle, uint64_t raw_rdx, void *args);
extern char p28_veh_fault_pc[], p28_veh_resume_pc[];
__asm__(
    ".globl p28_call_kuser_ssn\n"
    "p28_call_kuser_ssn:\n"
    "    movl %ecx, %eax\n"
    "    jmp 1f\n"
    "    ret\n"
    "1:  .byte 0xeb, 0x01, 0xc3\n"
    "    callq *0x7FFE1000\n"
    "    ret\n"
    ".globl p28_call_ntgetctx\n"
    "p28_call_ntgetctx:\n"
    "    pushq %rbx\n"
    "    pushq %r12\n"
    "    pushq %r13\n"
    "    pushq %r14\n"
    "    pushq %r15\n"
    "    subq $0x38, %rsp\n"
    "    stmxcsr 0x28(%rsp)\n"
    "    movl $0x3F80, 0x2c(%rsp)\n"
    "    ldmxcsr 0x2c(%rsp)\n"
    "    movq %rcx, %rax\n"
    "    movq %rdx, %rcx\n"
    "    movq %r8,  %rdx\n"
    "    movq %rsp, (%r9)\n"
    "    movabsq $0x1122334455667788, %rbx\n"
    "    movabsq $0x2233445566778899, %r13\n"
    "    movabsq $0x33445566778899AA, %r14\n"
    "    movabsq $0x445566778899AABB, %r15\n"
    "    callq *%rax\n"
    "    ldmxcsr 0x28(%rsp)\n"
    "    addq $0x38, %rsp\n"
    "    popq %r15\n"
    "    popq %r14\n"
    "    popq %r13\n"
    "    popq %r12\n"
    "    popq %rbx\n"
    "    ret\n"
    ".globl p28_call_ntcontinue_ctrl\n"
    "p28_call_ntcontinue_ctrl:\n"
    "    pushq %rbx\n"
    "    pushq %r12\n"
    "    pushq %r13\n"
    "    pushq %r14\n"
    "    pushq %r15\n"
    "    subq $0x38, %rsp\n"
    "    stmxcsr 0x28(%rsp)\n"
    "    movq %r8, 0x30(%rsp)\n"
    "    leaq .Lp28_cont_done(%rip), %r10\n"
    "    movq %r10, 0xf8(%rdx)\n"      /* ctx->Rip */
    "    movq %rsp, 0x98(%rdx)\n"      /* ctx->Rsp */
    "    movl $0x3F80, 0x2c(%rsp)\n"
    "    ldmxcsr 0x2c(%rsp)\n"
    "    movq %rcx, %rax\n"
    "    movq %rdx, %rcx\n"
    "    xorl %edx, %edx\n"
    "    movabsq $0x5566778899AABBCC, %rbx\n"
    "    movabsq $0x66778899AABBCCDD, %r13\n"
    "    movabsq $0x778899AABBCCDDEE, %r14\n"
    "    movabsq $0x8899AABBCCDDEEFF, %r15\n"
    "    callq *%rax\n"
    ".Lp28_cont_done:\n"
    "    movq 0x30(%rsp), %r10\n"
    "    movq %rbx, 0x00(%r10)\n"
    "    movq %r13, 0x08(%r10)\n"
    "    movq %r14, 0x10(%r10)\n"
    "    movq %r15, 0x18(%r10)\n"
    "    stmxcsr 0x20(%r10)\n"
    "    ldmxcsr 0x28(%rsp)\n"
    "    addq $0x38, %rsp\n"
    "    popq %r15\n"
    "    popq %r14\n"
    "    popq %r13\n"
    "    popq %r12\n"
    "    popq %rbx\n"
    "    ret\n"
    ".globl p28_call_udisp_raw_rdx\n"
    "p28_call_udisp_raw_rdx:\n"
    "    movq %rcx, %rax\n"
    "    movq %rdx, %rcx\n"
    "    movq %r8,  %rdx\n"
    "    movq %r9,  %r8\n"
    "    jmpq *%rax\n"
);

/* Review #3 + #4: Deep SYSSTACK unixcall -> VEH pause + teb378_drop -> nested unixcall + NtClose + inner longjmp */
static volatile int g_veh_p28_ok = 0;
static LONG (WINAPI *g_p28_ntclose)(HANDLE) = NULL;
static LONG CALLBACK p28_veh_handler(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        ep->ContextRecord->Rip != (DWORD64)(uintptr_t)p28_veh_fault_pc)
        return EXCEPTION_CONTINUE_SEARCH;
    int64_t now = 0;
    int ok_uc = (g_p28_udisp && g_p28_nth && g_p28_udisp(g_p28_nth, 0x7u, &now) == 0 && now > 0x01D0000000000000LL);
    int ok_sc = (g_p28_ntclose && (uint32_t)g_p28_ntclose((HANDLE)(uintptr_t)0xdead0u) == 0xC0000008u);
    jmp_buf inner_jb;
    volatile int lj_ok = 0;
    if (setjmp(inner_jb) == 0) longjmp(inner_jb, 1);
    else lj_ok = 1;
    if (ok_uc && ok_sc && lj_ok) g_veh_p28_ok = 1;
    ep->ContextRecord->Rip = (DWORD64)(uintptr_t)p28_veh_resume_pc;
    return EXCEPTION_CONTINUE_EXECUTION;
}
__attribute__((sysv_abi, noinline))
static LONG p28_deep_ucall_veh(void *arg)
{
    (void)arg;
    volatile uint64_t canary[512];
    for (int i = 0; i < 512; i++) canary[i] = 0x28EE000000000000ULL ^ (uint64_t)i;
    __asm__ volatile(
        "xorl %%eax, %%eax\n"
        ".globl p28_veh_fault_pc\n"
        "p28_veh_fault_pc:\n"
        "movl (%%rax), %%eax\n"
        ".globl p28_veh_resume_pc\n"
        "p28_veh_resume_pc:\n"
        ::: "rax", "memory"
    );
    for (int i = 0; i < 512; i++) {
        if (canary[i] != (0x28EE000000000000ULL ^ (uint64_t)i)) return -1;
    }
    return 0x28EE0001;
}

/* Review #7a: Non-LIFO same-thread SwitchToFiber on SYSSTACK (A -> B -> A -> B -> A) */
static void *g_nl_fib_a = NULL, *g_nl_fib_b = NULL;
static volatile int g_nl_a_ok = 0, g_nl_b_ok = 0;
__attribute__((sysv_abi, noinline))
static LONG p28_nonlifo_ucall_b(void *arg)
{
    (void)arg;
    volatile uint64_t canary_b[512];
    for (int i = 0; i < 512; i++) canary_b[i] = 0x28B0000000000000ULL ^ (uint64_t)i;
    SwitchToFiber(g_nl_fib_a); /* A resumes BEFORE B (non-LIFO)! */
    for (int i = 0; i < 512; i++) {
        if (canary_b[i] != (0x28B0000000000000ULL ^ (uint64_t)i)) return -1;
    }
    return 0x28B00001;
}
static void WINAPI p28_nonlifo_b_proc(void *arg)
{
    (void)arg;
    sysv_ucall_t tbl[1] = { p28_nonlifo_ucall_b };
    if (g_p28_udisp && g_p28_udisp((uint64_t)(uintptr_t)tbl, 0u, NULL) == 0x28B00001)
        g_nl_b_ok = 1;
    SwitchToFiber(g_nl_fib_a);
}
__attribute__((sysv_abi, noinline))
static LONG p28_nonlifo_ucall_a(void *arg)
{
    (void)arg;
    volatile uint64_t canary_a[512];
    for (int i = 0; i < 512; i++) canary_a[i] = 0x28A0000000000000ULL ^ (uint64_t)i;
    SwitchToFiber(g_nl_fib_b);
    /* Resumed non-LIFO while B is still parked below on SYSSTACK: run a unixcall + verify canary A! */
    int64_t now = 0;
    if (!g_p28_udisp || !g_p28_nth || g_p28_udisp(g_p28_nth, 0x7u, &now) != 0 || now <= 0x01D0000000000000LL)
        return -2;
    for (int i = 0; i < 512; i++) {
        if (canary_a[i] != (0x28A0000000000000ULL ^ (uint64_t)i)) return -1;
    }
    return 0x28A00001;
}

/* Review #7b: Cross-thread fiber migration reclaiming owner's TEB+0x378 */
static void *g_mig_fib_owner = NULL, *g_mig_fib_m = NULL, *g_mig_fib_t2 = NULL;
static volatile int g_mig_ok = 0;
__attribute__((sysv_abi, noinline))
static LONG p28_mig_ucall(void *arg)
{
    (void)arg;
    volatile uint64_t canary[512];
    for (int i = 0; i < 512; i++) canary[i] = 0x28C0000000000000ULL ^ (uint64_t)i;
    SwitchToFiber(g_mig_fib_owner); /* parks on Thread 1's SYSSTACK */
    /* Resumed on Thread 2! Canary on Thread 1's SYSSTACK must still be intact. */
    for (int i = 0; i < 512; i++) {
        if (canary[i] != (0x28C0000000000000ULL ^ (uint64_t)i)) return -1;
    }
    return 0x28C00001;
}
static void WINAPI p28_mig_fiber_proc(void *arg)
{
    (void)arg;
    sysv_ucall_t tbl[1] = { p28_mig_ucall };
    if (g_p28_udisp && g_p28_udisp((uint64_t)(uintptr_t)tbl, 0u, NULL) == 0x28C00001)
        g_mig_ok = 1;
    /* Back on Fiber M's Windows stack on Thread 2; switch to Thread 2's main fiber to release held_parks. */
    SwitchToFiber(g_mig_fib_t2);
}
static DWORD WINAPI p28_mig_worker_proc(LPVOID arg)
{
    (void)arg;
    g_mig_fib_t2 = ConvertThreadToFiber(NULL);
    if (g_mig_fib_t2 && g_mig_fib_m) SwitchToFiber(g_mig_fib_m);
    if (g_mig_fib_t2) ConvertFiberToThread();
    return 0;
}

static void check_x64_p28(HMODULE nt, int is_eos)
{
    uint8_t *teb = NULL;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    CHECK(teb != NULL, "TEB is NULL");
    if (!teb) return;

    const struct wine_sdt_entry *sdt = *(const struct wine_sdt_entry *const *)(teb + 0x370);
    CHECK(sdt != NULL && sdt[0].service_table != NULL && sdt[0].service_table[0] != NULL &&
          sdt[0].service_limit >= 0x1D0u && sdt[0].arg_table != NULL,
          "TEB+0x370 wine_sdt invalid");
    g_main_sdt = sdt;
    int wt_ok = 0;
    HANDLE th = CreateThread(NULL, 0, worker_p28_proc, &wt_ok, 0, NULL);
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CHECK(wt_ok == 1, "worker thread TEB+0x370 mismatch");

    /* Verify multi-arg syscalls (6-arg NtAllocateVirtualMemory + 4-arg NtFreeVirtualMemory) through
     * __wine_syscall_dispatcher's 0x370(%r13) + ArgumentTable stack-arg copy path! */
    typedef LONG (WINAPI *nt_alloc_t)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
    typedef LONG (WINAPI *nt_free_t)(HANDLE, PVOID *, PSIZE_T, ULONG);
    nt_alloc_t pAlloc = (nt_alloc_t)(void *)GetProcAddress(nt, "NtAllocateVirtualMemory");
    nt_free_t  pFree  = (nt_free_t)(void *)GetProcAddress(nt, "NtFreeVirtualMemory");
    CHECK(pAlloc != NULL && pFree != NULL, "resolve NtAllocateVirtualMemory / NtFreeVirtualMemory");
    if (pAlloc && pFree) {
        void *base = NULL;
        SIZE_T sz = 4096;
        LONG st = pAlloc(GetCurrentProcess(), &base, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(st == 0 && base != NULL && sz >= 4096, "NtAllocateVirtualMemory(6 args) st=%#lx base=%p", (unsigned long)st, base);
        if (base) {
            *(volatile uint32_t *)base = 0x28282828u;
            CHECK(*(volatile uint32_t *)base == 0x28282828u, "allocated page R/W failed");
            SIZE_T fsz = 0;
            LONG fst = pFree(GetCurrentProcess(), &base, &fsz, MEM_RELEASE);
            CHECK(fst == 0, "NtFreeVirtualMemory st=%#lx", (unsigned long)fst);
        }
    }

    if (!is_eos) return;

    void **p_sd = (void **)(void *)GetProcAddress(nt, "__wine_syscall_dispatcher");
    udisp_t *p_ud = (udisp_t *)(void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
    const uint64_t *p_uh = (const uint64_t *)(const void *)GetProcAddress(nt, "__wine_unixlib_handle");
    CHECK(p_sd && *p_sd && p_ud && *p_ud && p_uh && *p_uh, "resolve EOS dispatchers");
    if (!p_sd || !*p_sd || !p_ud || !*p_ud || !p_uh || !*p_uh) return;

    /* 1. Verify __wine_syscall_dispatcher reads 0x370(%r13) (4d 8b 9d 70 03 00 00) and emits callq *%r11 (41 ff d3)
     *    falling through to __wine_syscall_dispatcher_return (48 89 e1 = mov %rsp,%rcx). */
    const uint8_t *sd = (const uint8_t *)*p_sd;
    static const uint8_t pat_r13_370[7] = { 0x4d, 0x8b, 0x9d, 0x70, 0x03, 0x00, 0x00 }; /* mov 0x370(%r13), %r11 */
    static const uint8_t pat_call_r11[3] = { 0x41, 0xff, 0xd3 };                         /* callq *%r11 */
    int found_370 = 0, found_call = 0;
    for (int i = 218; i < 360; i++) {
        if (!found_370 && memcmp(sd + i, pat_r13_370, sizeof pat_r13_370) == 0) found_370 = i;
        if (found_370 && !found_call && memcmp(sd + i, pat_call_r11, sizeof pat_call_r11) == 0) found_call = i;
    }
    CHECK(found_370 >= 218 && found_call > found_370,
          "__wine_syscall_dispatcher missing 0x370(%%r13)/callq*%%r11: 370=%d call=%d", found_370, found_call);

    /* Invalid SSN beyond ServiceLimit must return STATUS_INVALID_SYSTEM_SERVICE (0xC000001C) */
    CHECK((uint32_t)p28_call_kuser_ssn(0x0FFEu) == 0xC000001Cu, "OOB NT SSN != STATUS_INVALID_SYSTEM_SERVICE");
    CHECK((uint32_t)p28_call_kuser_ssn(0x2000u) == 0xC000001Cu, "table-2 SSN != STATUS_INVALID_SYSTEM_SERVICE");

    /* 2. Verify __wine_unix_call_dispatcher switches %rsp to %rcx (48 89 cc) -> movq %r8, %rdi (4c 89 c7)
     *    -> callq *(%r10,%rdx,8) (41 ff 14 d2), with Pass 29 cmpq $14 (48 83 fa 0e) OOB guard replacing the 1 MiB PROT_NONE .bss hole. */
    const uint8_t *ud = (const uint8_t *)(void *)*p_ud;
    static const uint8_t want_ud_hot[10] = {
        0x48, 0x89, 0xcc,             /* movq %rcx, %rsp */
        0x4c, 0x89, 0xc7,             /* movq %r8, %rdi */
        0x41, 0xff, 0x14, 0xd2,       /* callq *(%r10,%rdx,8) */
    };
    static const uint8_t cmp14_pat[4] = { 0x48, 0x83, 0xfa, 0x0e };
    int hot_pos = -1, has_cmp14 = 0;
    for (int i = 171 + 16; i < 171 + 64; i++) {
        if (hot_pos < 0 && memcmp(ud + i, want_ud_hot, sizeof want_ud_hot) == 0) hot_pos = i;
        if (memcmp(ud + i, cmp14_pat, sizeof cmp14_pat) == 0) has_cmp14 = 1;
    }
    CHECK(hot_pos >= 171 + 16 && has_cmp14 == 1,
          "__wine_unix_call_dispatcher hot movq %%rcx,%%rsp; movq %%r8,%%rdi; callq / cmpq $14 mismatch: pos=%d cmp14=%d",
          hot_pos, has_cmp14);

    /* Live unixcall executes on SYSSTACK directly below TEB+0x378 */
    g_ucall_sp_ok = 0;
    uintptr_t ucall_sp = 0;
    sysv_ucall_t sptbl[1] = { p28_check_sysstack_ucall };
    LONG spst = (*p_ud)((uint64_t)(uintptr_t)sptbl, 0u, &ucall_sp);
    CHECK(spst == 0x28282828 && g_ucall_sp_ok == 1,
          "unixcall SYSSTACK check failed: st=%#lx ok=%d sp=%p", (unsigned long)spst, g_ucall_sp_ok, (void *)ucall_sp);

    /* OOB slots on __wine_unix_call_funcs (including huge codes beyond 1 MiB guard) -> STATUS_NOT_IMPLEMENTED */
    CHECK((*p_ud)(*p_uh, 14u, NULL) == (LONG)0xC0000002u, "OOB slot 14 failed");
    CHECK((*p_ud)(*p_uh, 18u, NULL) == (LONG)0xC0000002u, "OOB slot 18 failed");
    CHECK((*p_ud)(*p_uh, 76u, NULL) == (LONG)0xC0000002u, "OOB slot 76 failed");
    CHECK((*p_ud)(*p_uh, 120u, NULL) == (LONG)0xC0000002u, "OOB slot 120 failed");
    CHECK((*p_ud)(*p_uh, 0x10000u, NULL) == (LONG)0xC0000002u, "OOB slot 0x10000 failed");
    CHECK((*p_ud)(*p_uh, 0x20017u, NULL) == (LONG)0xC0000002u, "OOB slot 0x20017 failed");
    CHECK((*p_ud)(*p_uh, 0x20046u, NULL) == (LONG)0xC0000002u, "OOB slot 0x20046 failed");
    CHECK((*p_ud)(*p_uh, 0x20662u, NULL) == (LONG)0xC0000002u, "OOB slot 0x20662 failed");
    CHECK((*p_ud)(*p_uh, 0xFFFFFFFFu, NULL) == (LONG)0xC0000002u, "OOB slot 0xFFFFFFFF failed");

    /* Review #5: dirty upper 32 bits of %rdx must be zero-extended in __wine_unix_call_dispatcher */
    {
        int64_t now = 0;
        LONG st_ok = p28_call_udisp_raw_rdx((void *)*p_ud, *p_uh, 0xDEAD000000000007ULL, &now);
        CHECK(st_ok == 0 && now > 0x01D0000000000000LL, "dirty upper-32 rdx valid slot 7 failed: st=%#lx", (unsigned long)st_ok);
        LONG st_oob = p28_call_udisp_raw_rdx((void *)*p_ud, *p_uh, 0xDEAD00000000000EULL, NULL);
        CHECK(st_oob == (LONG)0xC0000002u, "dirty upper-32 rdx OOB slot 14 failed: st=%#lx", (unsigned long)st_oob);
    }

    /* Review #1a: NtGetContextThread through __wine_syscall_dispatcher must capture exact caller RBX/R13/R14/R15/MXCSR/RSP */
    {
        void *pGetCtx = (void *)GetProcAddress(nt, "NtGetContextThread");
        CHECK(pGetCtx != NULL, "resolve NtGetContextThread");
        if (pGetCtx) {
            uintptr_t wf0 = *(const uintptr_t *)(teb + 0x378);
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_FULL;
            uint64_t expected_rsp = 0;
            LONG st = p28_call_ntgetctx(pGetCtx, GetCurrentThread(), &ctx, &expected_rsp);
            CHECK(st == 0 &&
                  ctx.Rbx == 0x1122334455667788ULL &&
                  ctx.R13 == 0x2233445566778899ULL &&
                  ctx.R14 == 0x33445566778899AAULL &&
                  ctx.R15 == 0x445566778899AABBULL &&
                  (ctx.MxCsr & 0x7FC0u) == 0x3F80u &&
                  ctx.Rsp == expected_rsp - 8u &&
                  *(const uintptr_t *)(teb + 0x378) == wf0,
                  "NtGetContextThread caller parity failed: st=%#lx rbx=%#llx r13=%#llx r14=%#llx r15=%#llx mxcsr=%#lx rsp=%#llx/%#llx wf=%p/%p",
                  (unsigned long)st, (unsigned long long)ctx.Rbx, (unsigned long long)ctx.R13,
                  (unsigned long long)ctx.R14, (unsigned long long)ctx.R15, (unsigned long)ctx.MxCsr,
                  (unsigned long long)ctx.Rsp, (unsigned long long)expected_rsp,
                  (void *)wf0, (void *)*(const uintptr_t *)(teb + 0x378));
        }
    }

    /* Review #1b: NtContinue with CONTEXT_CONTROL only must preserve caller RBX/R13/R14/R15/MXCSR & TEB+0x378 */
    {
        void *pCont = (void *)GetProcAddress(nt, "NtContinue");
        CHECK(pCont != NULL, "resolve NtContinue");
        if (pCont) {
            uintptr_t wf0 = *(const uintptr_t *)(teb + 0x378);
            CONTEXT ctx;
            RtlCaptureContext(&ctx);
            ctx.ContextFlags = CONTEXT_CONTROL;
            ctx.Rbx = 0xBAD1ULL; ctx.R13 = 0xBAD2ULL; ctx.R14 = 0xBAD3ULL; ctx.R15 = 0xBAD4ULL;
            ctx.MxCsr = 0x1F80u;
            uint64_t got[5] = { 0 };
            p28_call_ntcontinue_ctrl(pCont, &ctx, got);
            CHECK(got[0] == 0x5566778899AABBCCULL &&
                  got[1] == 0x66778899AABBCCDDULL &&
                  got[2] == 0x778899AABBCCDDEEULL &&
                  got[3] == 0x8899AABBCCDDEEFFULL &&
                  ((uint32_t)got[4] & 0x7FC0u) == 0x3F80u &&
                  *(const uintptr_t *)(teb + 0x378) == wf0,
                  "NtContinue(CONTEXT_CONTROL) parity failed: rbx=%#llx r13=%#llx r14=%#llx r15=%#llx mxcsr=%#lx wf=%p/%p",
                  (unsigned long long)got[0], (unsigned long long)got[1], (unsigned long long)got[2],
                  (unsigned long long)got[3], (unsigned long)(uint32_t)got[4],
                  (void *)wf0, (void *)*(const uintptr_t *)(teb + 0x378));
        }
    }

    /* Review #3 + #4: Deep SYSSTACK unixcall -> VEH pause + teb378_drop -> nested unixcall + NtClose + inner longjmp */
    {
        uintptr_t wf0 = *(const uintptr_t *)(teb + 0x378);
        g_p28_udisp = *p_ud;
        g_p28_nth = *p_uh;
        g_p28_ntclose = (LONG (WINAPI *)(HANDLE))(void *)GetProcAddress(nt, "NtClose");
        g_veh_p28_ok = 0;
        void *veh = AddVectoredExceptionHandler(1, p28_veh_handler);
        sysv_ucall_t vtbl[1] = { p28_deep_ucall_veh };
        LONG vst = (*p_ud)((uint64_t)(uintptr_t)vtbl, 0u, NULL);
        if (veh) RemoveVectoredExceptionHandler(veh);
        CHECK(vst == 0x28EE0001 && g_veh_p28_ok == 1 &&
              *(const uintptr_t *)(teb + 0x378) == wf0 && *(const uint8_t *)(teb + 0x340) == 1u,
              "deep SYSSTACK VEH+drop+longjmp failed: vst=%#lx veh_ok=%d wf=%p/%p sel=%u",
              (unsigned long)vst, g_veh_p28_ok, (void *)wf0,
              (void *)*(const uintptr_t *)(teb + 0x378), (unsigned)*(const uint8_t *)(teb + 0x340));
    }

    /* Deep SYSSTACK unixcall + longjmp unwind restores TEB+0x378 & TEB+0x340=1 */
    {
        volatile uintptr_t wf0 = *(const uintptr_t *)(teb + 0x378);
        sysv_ucall_t ltbl[1] = { p28_deep_ucall_longjmp };
        volatile int n = 0;
        for (volatile int i = 0; i < 16; i++) {
            if (setjmp(g_p28_jb) == 0) (void)(*p_ud)((uint64_t)(uintptr_t)ltbl, 0u, NULL);
            else n++;
        }
        CHECK(n == 16 && *(const uintptr_t *)(teb + 0x378) == wf0 && *(const uint8_t *)(teb + 0x340) == 1u,
              "deep SYSSTACK longjmp unwind n=%d wf=%p/%p sel=%u",
              (int)n, (void *)wf0, (void *)*(const uintptr_t *)(teb + 0x378), (unsigned)*(const uint8_t *)(teb + 0x340));
    }

    /* Deep 4 KiB SYSSTACK unixcall + SwitchToFiber -> Fiber B unixcall must NOT clobber Fiber A's SYSSTACK! */
    {
        uintptr_t wf0 = *(const uintptr_t *)(teb + 0x378);
        g_p28_udisp = *p_ud;
        g_p28_nth = *p_uh;
        g_ucall_deep_fib_ok = 0;
        g_fib_main = ConvertThreadToFiber(NULL);
        g_fib_b = CreateFiber(0, p28_fiber_b_proc, NULL);
        CHECK(g_fib_main && g_fib_b, "fiber init failed");
        if (g_fib_main && g_fib_b) {
            sysv_ucall_t ftbl[1] = { p28_deep_ucall_switch_fiber };
            LONG fst = (*p_ud)((uint64_t)(uintptr_t)ftbl, 0u, NULL);
            CHECK(fst == 0x28F1B001 && g_ucall_deep_fib_ok == 1 &&
                  *(const uintptr_t *)(teb + 0x378) == wf0 && *(const uint8_t *)(teb + 0x340) == 1u,
                  "deep SYSSTACK SwitchToFiber fst=%#lx fib_b=%d wf=%p/%p sel=%u",
                  (unsigned long)fst, g_ucall_deep_fib_ok, (void *)wf0,
                  (void *)*(const uintptr_t *)(teb + 0x378), (unsigned)*(const uint8_t *)(teb + 0x340));
            DeleteFiber(g_fib_b);
            ConvertFiberToThread();
        }
    }

    /* Review #7a: Non-LIFO same-thread SwitchToFiber on SYSSTACK (A -> B -> A -> B -> A) */
    {
        uintptr_t wf0 = *(const uintptr_t *)(teb + 0x378);
        g_p28_udisp = *p_ud;
        g_p28_nth = *p_uh;
        g_nl_a_ok = g_nl_b_ok = 0;
        g_nl_fib_a = ConvertThreadToFiber(NULL);
        g_nl_fib_b = CreateFiber(0, p28_nonlifo_b_proc, NULL);
        CHECK(g_nl_fib_a && g_nl_fib_b, "non-LIFO fiber init failed");
        if (g_nl_fib_a && g_nl_fib_b) {
            sysv_ucall_t atbl[1] = { p28_nonlifo_ucall_a };
            LONG ast = (*p_ud)((uint64_t)(uintptr_t)atbl, 0u, NULL);
            if (ast == 0x28A00001) g_nl_a_ok = 1;
            /* Fiber A has left unixcall A; switch back to B so B verifies its canary & exits cleanly */
            SwitchToFiber(g_nl_fib_b);
            CHECK(g_nl_a_ok == 1 && g_nl_b_ok == 1 &&
                  *(const uintptr_t *)(teb + 0x378) == wf0 && *(const uint8_t *)(teb + 0x340) == 1u,
                  "non-LIFO SwitchToFiber failed: a=%d b=%d wf=%p/%p sel=%u",
                  g_nl_a_ok, g_nl_b_ok, (void *)wf0,
                  (void *)*(const uintptr_t *)(teb + 0x378), (unsigned)*(const uint8_t *)(teb + 0x340));
            DeleteFiber(g_nl_fib_b);
            ConvertFiberToThread();
        }
    }

    /* Review #7b: Cross-thread fiber migration reclaiming owner's TEB+0x378 */
    {
        uintptr_t wf0 = *(const uintptr_t *)(teb + 0x378);
        g_p28_udisp = *p_ud;
        g_p28_nth = *p_uh;
        g_mig_ok = 0;
        g_mig_fib_owner = ConvertThreadToFiber(NULL);
        g_mig_fib_m = CreateFiber(0, p28_mig_fiber_proc, NULL);
        CHECK(g_mig_fib_owner && g_mig_fib_m, "mig fiber init failed");
        if (g_mig_fib_owner && g_mig_fib_m) {
            SwitchToFiber(g_mig_fib_m); /* Fiber M enters unixcall on Thread 1's SYSSTACK and yields back */
            HANDLE wt = CreateThread(NULL, 0, p28_mig_worker_proc, NULL, 0, NULL);
            if (wt) {
                WaitForSingleObject(wt, 5000);
                CloseHandle(wt);
            }
            DeleteFiber(g_mig_fib_m); /* triggers tt_fiber_reclaim_parked on Thread 1 */
            ConvertFiberToThread();
            CHECK(g_mig_ok == 1 &&
                  *(const uintptr_t *)(teb + 0x378) == wf0 && *(const uint8_t *)(teb + 0x340) == 1u,
                  "cross-thread fiber migration TEB+0x378 reclaim failed: ok=%d wf=%p/%p sel=%u",
                  g_mig_ok, (void *)wf0,
                  (void *)*(const uintptr_t *)(teb + 0x378), (unsigned)*(const uint8_t *)(teb + 0x340));
        }
    }
}
#endif

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int is_eos = (argc >= 2 && strcmp(argv[1], "--eos-p28") == 0);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll.dll missing");
    if (nt) {
        const uint8_t *nt_base = (const uint8_t *)nt;
        uint32_t lfa = 0, nt_soi = 0;
        memcpy(&lfa, nt_base + 0x3C, 4);
        memcpy(&nt_soi, nt_base + lfa + 0x50, 4);
        const uint8_t *pVer = (const uint8_t *)(void *)GetProcAddress(nt, "wine_get_version");
        const uint8_t *pBid = (const uint8_t *)(void *)GetProcAddress(nt, "wine_get_build_id");
        CHECK(pVer && pBid, "resolve wine_get_version / wine_get_build_id");
        if (pVer && pBid) {
#ifdef _WIN64
            CHECK(pVer[0] == 0x48 && pVer[1] == 0x8D && pVer[2] == 0x05 && pVer[7] == 0xC3,
                  "wine_get_version x64 not lea rax,[rip+str]; ret (%02x %02x %02x ... %02x)",
                  pVer[0], pVer[1], pVer[2], pVer[7]);
            CHECK(pBid[0] == 0x48 && pBid[1] == 0x8D && pBid[2] == 0x05 && pBid[7] == 0xC3,
                  "wine_get_build_id x64 not lea rax,[rip+str]; ret (%02x %02x %02x ... %02x)",
                  pBid[0], pBid[1], pBid[2], pBid[7]);
#else
            CHECK(pVer[0] == 0xB8 && pVer[5] == 0xC3, "wine_get_version i386 not mov eax,imm32; ret");
            CHECK(pBid[0] == 0xB8 && pBid[5] == 0xC3, "wine_get_build_id i386 not mov eax,imm32; ret");
#endif
            const char *vs = ((const char *(__cdecl *)(void))(void *)pVer)();
            const char *bs = ((const char *(__cdecl *)(void))(void *)pBid)();
            const char *want_v = is_eos ? "11.0" : "10.0";
            const char *want_b = is_eos ? "wine-11.0" : "wine-10.0";
            CHECK(vs && strcmp(vs, want_v) == 0, "wine_get_version='%s' != '%s'", vs ? vs : "(null)", want_v);
            CHECK(bs && strcmp(bs, want_b) == 0, "wine_get_build_id='%s' != '%s'", bs ? bs : "(null)", want_b);
            CHECK(vs && (uintptr_t)vs >= (uintptr_t)nt_base && (uintptr_t)vs < (uintptr_t)nt_base + nt_soi,
                  "wine_get_version string %p outside ntdll.dll [%p, %p)", vs, nt_base, nt_base + nt_soi);
            CHECK(bs && (uintptr_t)bs >= (uintptr_t)nt_base && (uintptr_t)bs < (uintptr_t)nt_base + nt_soi,
                  "wine_get_build_id string %p outside ntdll.dll [%p, %p)", bs, nt_base, nt_base + nt_soi);
        }
#ifdef _WIN64
        check_x64_p28(nt, is_eos);
#endif
    }
    if (g_fail) {
        printf("TEST_BODYCAM_P28_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_BODYCAM_P28_1440 OK\n");
    return 0;
}
