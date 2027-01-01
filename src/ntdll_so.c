/*
 * Wine/Proton unix ntdll.so shim (SONAME ntdll.so, DT_SYMBOLIC, DT_NEEDED libc.so.6 only).
 * Exports Proton 11.0's unix ntdll.so dynamic symbol table (forwarding Titania's unixlib.dynlist
 * symbols to the host executable via dlsym(RTLD_DEFAULT, ...)) plus non-tail-called __tt_ntdll_mmap()
 * so EAC v1.9.0 sees libc!mmap return addresses strictly inside ntdll.so's r-x VMA.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

typedef uint16_t WCHAR;
typedef unsigned int NTSTATUS;
typedef struct { uint16_t Length; uint16_t MaximumLength; WCHAR *Buffer; } UNICODE_STRING;

static void *resolve_host(void **slot, const char *name, void *self)
{
    void *fn = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = dlsym(RTLD_DEFAULT, name);
        if (fn == self) fn = NULL;
        if (fn) __atomic_store_n(slot, fn, __ATOMIC_RELEASE);
    }
    return fn;
}

__attribute__((noinline, optimize("no-optimize-sibling-calls")))
void *__tt_ntdll_mmap(void *a, size_t n, int p, int f, int fd, off_t o)
{
    void *r = mmap(a, n, p, f, fd, o);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}

__attribute__((noinline, optimize("no-optimize-sibling-calls")))
int __tt_ntdll_mprotect(void *a, size_t n, int p)
{
    int r = mprotect(a, n, p);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}

__attribute__((noinline, optimize("no-optimize-sibling-calls")))
int __tt_ntdll_munmap(void *a, size_t n)
{
    int r = munmap(a, n);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}

__attribute__((noinline, optimize("no-optimize-sibling-calls")))
int __tt_ntdll_sigprocmask(int how, const sigset_t *set, sigset_t *old)
{
    int r = sigprocmask(how, set, old);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}

__attribute__((noinline, optimize("no-optimize-sibling-calls")))
int __tt_ntdll_sigaltstack(const stack_t *ss, stack_t *old_ss)
{
    int r = sigaltstack(ss, old_ss);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}

__attribute__((noinline, optimize("no-optimize-sibling-calls")))
int __tt_ntdll_prctl(int op, unsigned long a2, unsigned long a3, unsigned long a4, unsigned long a5)
{
    int r = prctl(op, a2, a3, a4, a5);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}

#ifdef __x86_64__
__attribute__((noinline, optimize("no-optimize-sibling-calls")))
long __tt_ntdll_arch_prctl(int code, unsigned long addr)
{
    long r = syscall(SYS_arch_prctl, code, addr);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}
__attribute__((noinline, optimize("no-optimize-sibling-calls")))
long __tt_ntdll_rt_sigaction(int sig, const void *act, void *old, size_t sigsetsize)
{
    long r = syscall(SYS_rt_sigaction, sig, act, old, sigsetsize);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}
#endif

__attribute__((noinline, optimize("no-optimize-sibling-calls")))
int __tt_ntdll_sigaction(int sig, const struct sigaction *act, struct sigaction *old)
{
    int r = sigaction(sig, act, old);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}

/* ---- Forwarders to Titania's exported unixlib.dynlist symbols ---- */
#define FWD_NT(name, params, args) \
    NTSTATUS name params { \
        static void *slot_; \
        typedef NTSTATUS (*fn_t) params; \
        fn_t fn = (fn_t)resolve_host(&slot_, #name, (void *)&name); \
        return fn ? fn args : 0xC0000002u; \
    }

#ifndef __x86_64__
FWD_NT(NtClose, (void *h), (h))
FWD_NT(NtCreateKey, (void **k, unsigned int a, void *oa, unsigned int ti, void *cls, unsigned int o, unsigned int *d), (k, a, oa, ti, cls, o, d))
FWD_NT(NtSetValueKey, (void *k, const void *n, unsigned int ti, unsigned int t, const void *d, unsigned int s), (k, n, ti, t, d, s))
FWD_NT(NtQuerySystemInformation, (int c, void *b, unsigned int l, unsigned int *r), (c, b, l, r))
FWD_NT(NtAllocateVirtualMemory, (void *p, void **a, uintptr_t z, size_t *s, unsigned int t, unsigned int pr), (p, a, z, s, t, pr))
FWD_NT(NtFreeVirtualMemory, (void *p, void **a, size_t *s, unsigned int t), (p, a, s, t))
FWD_NT(NtWaitForSingleObject, (void *h, unsigned char al, const void *t), (h, al, t))
FWD_NT(NtQueryPerformanceCounter, (void *c, void *f), (c, f))
FWD_NT(NtQueryInformationToken, (void *t, int c, void *b, unsigned int l, unsigned int *r), (t, c, b, l, r))
FWD_NT(NtQueryInformationProcess, (void *p, int c, void *b, unsigned int l, unsigned int *r), (p, c, b, l, r))
FWD_NT(NtOpenProcess, (void **h, unsigned int a, const void *oa, const void *cid), (h, a, oa, cid))
#endif
FWD_NT(RtlUTF8ToUnicodeN, (WCHAR *d, unsigned int dl, unsigned int *r, const char *s, unsigned int sl), (d, dl, r, s, sl))
FWD_NT(RtlUnicodeToUTF8N, (char *d, unsigned int dl, unsigned int *r, const WCHAR *s, unsigned int sl), (d, dl, r, s, sl))
FWD_NT(ntdll_get_unix_file_name, (const WCHAR *nt, char **u, unsigned int disp), (nt, u, disp))
FWD_NT(ntdll_get_dos_file_name, (const char *u, WCHAR **dos, unsigned int disp), (u, dos, disp))
FWD_NT(KeUserModeCallback, (unsigned int id, const void *args, unsigned int len, void **ret, unsigned int *ret_len), (id, args, len, ret, ret_len))

void *NtCurrentTeb(void)
{
    static void *slot_;
    typedef void *(*fn_t)(void);
    fn_t fn = (fn_t)resolve_host(&slot_, "NtCurrentTeb", (void *)&NtCurrentTeb);
    return fn ? fn() : NULL;
}
void *RtlGetCurrentPeb(void)
{
    uint8_t *teb = (uint8_t *)NtCurrentTeb();
    return teb ? *(void **)(teb + (sizeof(void *) == 8 ? 0x60u : 0x30u)) : NULL;
}
void *PsGetCurrentProcessId(void)
{
    uint8_t *teb = (uint8_t *)NtCurrentTeb();
    return teb ? *(void **)(teb + (sizeof(void *) == 8 ? 0x40u : 0x20u)) : NULL;
}
void *PsGetCurrentThreadId(void)
{
    uint8_t *teb = (uint8_t *)NtCurrentTeb();
    return teb ? *(void **)(teb + (sizeof(void *) == 8 ? 0x48u : 0x24u)) : NULL;
}
#ifdef __x86_64__
typedef struct {
    void *const *service_table;
    void *counter_table;
    uintptr_t service_limit;
    const uint8_t *arg_table;
} tt_wine_sdt_t;
#ifndef TT_64
#define TT_64 1
#endif
__attribute__((used, visibility("hidden"))) const uint8_t __tt_nt_arg_table[] = {
#define TT_SYSCALL(n, name, a) ((a) > 0 ? (uint8_t)((a) * 8) : 0u),
#define TT_SYSCALL_NOSTUB(n, name, a) ((a) > 0 ? (uint8_t)((a) * 8) : 0u),
#include "syscall_table.inc"
#undef TT_SYSCALL
#undef TT_SYSCALL_NOSTUB
};
__attribute__((used, visibility("hidden"))) const uint8_t __tt_w32_arg_table[] = {
#define TT_WIN32U(name, a) ((a) > 0 ? (uint8_t)((a) * 8) : 0u),
#include "win32u_table.inc"
#undef TT_WIN32U
};
#define TT_NT_NSYS  ((unsigned)(sizeof(__tt_nt_arg_table) / sizeof(__tt_nt_arg_table[0])))
#define TT_W32_NW32 ((unsigned)(sizeof(__tt_w32_arg_table) / sizeof(__tt_w32_arg_table[0])))
enum {
#define TT_SYSCALL(n, name, a) TT_SSN_##name = (n),
#define TT_SYSCALL_NOSTUB(n, name, a) TT_SSN_##name = (n),
#include "syscall_table.inc"
#undef TT_SYSCALL
#undef TT_SYSCALL_NOSTUB
};
/* Context/stack-sensitive NT syscalls must tail-jump with exact caller regs/MXCSR/RFLAGS/RSP and unstepped TEB+0x378. */
__attribute__((used, visibility("hidden"))) const uint8_t __tt_nt_tail_flags[TT_NT_NSYS] = {
    [TT_SSN_NtCallbackReturn]   = 1,
    [TT_SSN_NtContinue]         = 1,
    [TT_SSN_NtContinueEx]       = 1,
    [TT_SSN_NtGetContextThread] = 1,
    [TT_SSN_NtRaiseException]   = 1,
    [TT_SSN_NtSetContextThread] = 1,
};
#define TT_SYSCALL(n, name, a) extern void __tt_nt_stub_##name(void) __attribute__((visibility("hidden")));
#define TT_SYSCALL_NOSTUB(n, name, a) extern void __tt_nt_stub_##name(void) __attribute__((visibility("hidden")));
#include "syscall_table.inc"
#undef TT_SYSCALL
#undef TT_SYSCALL_NOSTUB
#define TT_WIN32U(name, a) extern void __tt_w32_stub_##name(void) __attribute__((visibility("hidden")));
#include "win32u_table.inc"
#undef TT_WIN32U
__asm__(
    ".pushsection .text\n"
#define TT_SYSCALL(n, name, a) \
    ".p2align 4\n" \
    ".globl " #name "\n" \
    ".type " #name ",@function\n" \
    ".globl __tt_nt_stub_" #name "\n" \
    ".hidden __tt_nt_stub_" #name "\n" \
    #name ":\n" \
    "__tt_nt_stub_" #name ":\n" \
    "    movl $" #n ", %eax\n" \
    "    jmp __tt_nt_svc_common\n" \
    ".size " #name ", . - " #name "\n"
#define TT_SYSCALL_NOSTUB(n, name, a) TT_SYSCALL(n, name, a)
#include "syscall_table.inc"
#undef TT_SYSCALL
#undef TT_SYSCALL_NOSTUB
    ".set __tt_w32_i, 0\n"
#define TT_WIN32U(name, a) \
    ".p2align 4\n" \
    ".globl __tt_w32_stub_" #name "\n" \
    ".hidden __tt_w32_stub_" #name "\n" \
    ".type __tt_w32_stub_" #name ",@function\n" \
    "__tt_w32_stub_" #name ":\n" \
    "    movl $__tt_w32_i, %eax\n" \
    "    jmp __tt_w32_svc_common\n" \
    ".size __tt_w32_stub_" #name ", . - __tt_w32_stub_" #name "\n" \
    ".set __tt_w32_i, __tt_w32_i + 1\n"
#include "win32u_table.inc"
#undef TT_WIN32U
    ".popsection\n"
);
/* Statically initialized in .data.rel.ro so dynamic relocations populate all tables BEFORE _dl_debug_state. */
static void *const nt_service_table[TT_NT_NSYS] = {
#define TT_SYSCALL(n, name, a) [n] = (void *)&__tt_nt_stub_##name,
#define TT_SYSCALL_NOSTUB(n, name, a) [n] = (void *)&__tt_nt_stub_##name,
#include "syscall_table.inc"
#undef TT_SYSCALL
#undef TT_SYSCALL_NOSTUB
};
static void *const w32_service_table[TT_W32_NW32] = {
#define TT_WIN32U(name, a) (void *)&__tt_w32_stub_##name,
#include "win32u_table.inc"
#undef TT_WIN32U
};
/* KeServiceDescriptorTable lives in RW .data (matching Proton 11.0); SDT[0] is statically relocated before
 * _dl_debug_state, while SDT[1] starts empty and is registered via KeAddSystemServiceTable when win32u loads. */
__attribute__((used, section(".data"))) static tt_wine_sdt_t __tt_wine_sdt[4] = {
    { nt_service_table, NULL, TT_NT_NSYS, __tt_nt_arg_table },
    { NULL, NULL, 0, NULL },
    { NULL, NULL, 0, NULL },
    { NULL, NULL, 0, NULL },
};
__attribute__((used, visibility("hidden"))) void *const *__tt_host_nt_table;
__attribute__((used, visibility("hidden"))) void *const *__tt_host_w32_table;
__attribute__((used, visibility("hidden"))) void *const *__tt_host_raw_nt_table;
__attribute__((used, visibility("hidden"))) void *const *__tt_host_raw_w32_table;
__attribute__((used, visibility("hidden"))) uint32_t __tt_host_nt_count;
__attribute__((used, visibility("hidden"))) uint32_t __tt_host_w32_count;
__attribute__((used, visibility("hidden"))) void *__tt_host_instr_fn;
__attribute__((used, visibility("hidden"))) void *__tt_host_ensure_fn;
static NTSTATUS uninit_syscall_dispatch(void) { return 0xC0000002u; }
__attribute__((used, visibility("hidden"))) void *__tt_syscall_dispatch_target = (void *)uninit_syscall_dispatch;
__attribute__((used, visibility("hidden"))) void *__tt_unix_call_dispatch_target = (void *)uninit_syscall_dispatch;
__attribute__((used, visibility("hidden"), section(".data"))) uint8_t __tt_diag_enabled = 0;
__attribute__((used, visibility("hidden"), aligned(64))) uint64_t __tt_syscall_disp_hits;
__attribute__((used, visibility("hidden"), aligned(64))) uint64_t __tt_unix_call_disp_hits;
extern char __tt_ucall_call_site[], __tt_ucall_call_ret[], __tt_ucall_fallback[];
void *__tt_get_syscall_table(void) { return (void *)__tt_wine_sdt; }
unsigned int KeAddSystemServiceTable(void *f, void *c, unsigned int lim, void *a, unsigned int idx);
void __tt_register_win32u_sdt(void)
{
    KeAddSystemServiceTable((void *)w32_service_table, NULL, TT_W32_NW32, (void *)__tt_w32_arg_table, 1u);
}
void __tt_init_syscall_tables(void *const *host_nt, uint32_t nt_cnt, void *const *host_w32, uint32_t w32_cnt,
                              void *instr_fn, void *const *raw_nt, void *const *raw_w32, void *ensure_fn)
{
    __atomic_store_n(&__tt_host_nt_count, nt_cnt < TT_NT_NSYS ? nt_cnt : TT_NT_NSYS, __ATOMIC_RELEASE);
    __atomic_store_n(&__tt_host_w32_count, w32_cnt < TT_W32_NW32 ? w32_cnt : TT_W32_NW32, __ATOMIC_RELEASE);
    __atomic_store_n(&__tt_host_instr_fn, instr_fn, __ATOMIC_RELEASE);
    __atomic_store_n(&__tt_host_ensure_fn, ensure_fn, __ATOMIC_RELEASE);
    __atomic_store_n(&__tt_host_raw_nt_table, raw_nt, __ATOMIC_RELEASE);
    __atomic_store_n(&__tt_host_raw_w32_table, raw_w32, __ATOMIC_RELEASE);
    __atomic_store_n(&__tt_host_nt_table, host_nt, __ATOMIC_RELEASE);
    __atomic_store_n(&__tt_host_w32_table, host_w32, __ATOMIC_RELEASE);
}
void __tt_set_diag_enabled(int on)
{
    __atomic_store_n(&__tt_diag_enabled, on ? (uint8_t)1 : (uint8_t)0, __ATOMIC_RELEASE);
}
void __tt_get_ucall_sites(void *out[3])
{
    if (!out) return;
    out[0] = (void *)__tt_ucall_call_site;
    out[1] = (void *)__tt_ucall_call_ret;
    out[2] = (void *)__tt_ucall_fallback;
}
void __tt_set_syscall_dispatcher(void *fn)
{
    if (fn) __atomic_store_n(&__tt_syscall_dispatch_target, fn, __ATOMIC_RELEASE);
}
__asm__(
    ".pushsection .text\n"
    ".p2align 4\n"
    ".globl __wine_syscall_dispatcher\n"
    ".type __wine_syscall_dispatcher,@function\n"
    "__wine_syscall_dispatcher:\n"
    "    .cfi_startproc\n"
    "    .cfi_def_cfa_offset 16\n"
    "    movq %gs:0x378, %rcx\n"
    "    popq 0x70(%rcx)\n"
    "    pushfq\n"
    "    popq 0x80(%rcx)\n"
    "    movl $0, 0xb4(%rcx)\n"
    "    movq %rbx, 0x08(%rcx)\n"
    "    movq %rdx, 0x18(%rcx)\n"
    "    movq %rsi, 0x20(%rcx)\n"
    "    movq %rdi, 0x28(%rcx)\n"
    "    movq %r12, 0x50(%rcx)\n"
    "    movq %r13, 0x58(%rcx)\n"
    "    movq %r14, 0x60(%rcx)\n"
    "    movq %r15, 0x68(%rcx)\n"
    "    movw %cs,  0x78(%rcx)\n"
    "    movq %rsp, 0x88(%rcx)\n"
    "    movw %ss,  0x90(%rcx)\n"
    "    movq %rbp, 0x98(%rcx)\n"
    "    movq %gs:0x30, %r13\n"
    "    movl %eax, 0xb0(%rcx)\n"
    "    subq $0xb, 0x70(%rcx)\n"
    "    movb $0, 0x340(%r13)\n"
    "    stmxcsr 0xd8(%rcx)\n"
    "    movdqa %xmm6,  0x1c0(%rcx)\n"
    "    movdqa %xmm7,  0x1d0(%rcx)\n"
    "    movdqa %xmm8,  0x1e0(%rcx)\n"
    "    movdqa %xmm9,  0x1f0(%rcx)\n"
    "    movdqa %xmm10, 0x200(%rcx)\n"
    "    movdqa %xmm11, 0x210(%rcx)\n"
    "    movdqa %xmm12, 0x220(%rcx)\n"
    "    movdqa %xmm13, 0x230(%rcx)\n"
    "    movdqa %xmm14, 0x240(%rcx)\n"
    "    movdqa %xmm15, 0x250(%rcx)\n"
    "    ldmxcsr 0x33c(%r13)\n"
    "    movq %rcx, %rsp\n"
    "    movq %rsp, %r14\n"
    "    movq 0x370(%r13), %r11\n"
    "    testq %r11, %r11\n"
    "    jz .Lsc_bad\n"
    "    movl %eax, %ebx\n"
    "    shrl $7, %ebx\n"
    "    andl $0x60, %ebx\n"
    "    addq %rbx, %r11\n"
    "    andl $0xfff, %eax\n"
    "    cmpq 0x10(%r11), %rax\n"
    "    jae .Lsc_bad\n"
    "    movq 0x18(%r11), %rbx\n"
    "    movzbl (%rbx,%rax), %ebx\n"
    "    subl $0x20, %ebx\n"
    "    ja 0f\n"
    "    xorl %ebx, %ebx\n"
    "0:  movq 0x00(%r11), %r11\n"
    "    movq (%r11,%rax,8), %r11\n"
    "    testq %r11, %r11\n"
    "    jz .Lsc_bad\n"
    "    leaq 0x28(%rbx), %rax\n"
    "    andq $-16, %rax\n"
    "    subq %rax, %rsp\n"
    "    testl %ebx, %ebx\n"
    "    jz 1f\n"
    "    movq 0x88(%r14), %rsi\n"
    "    leaq 0x28(%rsi), %rsi\n"
    "    leaq 0x20(%rsp), %rdi\n"
    "    movl %ebx, %ecx\n"
    "    shrl $3, %ecx\n"
    "    cld\n"
    "    rep movsq\n"
    "1:  cmpb $0, __tt_diag_enabled(%rip)\n"
    "    je 2f\n"
    "    lock addq $1, __tt_syscall_disp_hits(%rip)\n"
    "2:  movq %r10, %rcx\n"
    "    callq *%r11\n"
    "__tt_sc_call_ret:\n"
    "    movq %r14, %rsp\n"
    "    .cfi_endproc\n"
    ".size __wine_syscall_dispatcher, . - __wine_syscall_dispatcher\n"
    ".p2align 4\n"
    ".globl __wine_syscall_dispatcher_return\n"
    ".type __wine_syscall_dispatcher_return,@function\n"
    "__wine_syscall_dispatcher_return:\n"
    "    .cfi_startproc\n"
    "    movq %rsp, %rcx\n"
    "    movq %gs:0x30, %r13\n"
    "    ldmxcsr 0xd8(%rcx)\n"
    "    movdqa 0x1c0(%rcx), %xmm6\n"
    "    movdqa 0x1d0(%rcx), %xmm7\n"
    "    movdqa 0x1e0(%rcx), %xmm8\n"
    "    movdqa 0x1f0(%rcx), %xmm9\n"
    "    movdqa 0x200(%rcx), %xmm10\n"
    "    movdqa 0x210(%rcx), %xmm11\n"
    "    movdqa 0x220(%rcx), %xmm12\n"
    "    movdqa 0x230(%rcx), %xmm13\n"
    "    movdqa 0x240(%rcx), %xmm14\n"
    "    movdqa 0x250(%rcx), %xmm15\n"
    "    movq 0x08(%rcx), %rbx\n"
    "    movq 0x20(%rcx), %rsi\n"
    "    movq 0x28(%rcx), %rdi\n"
    "    movq 0x50(%rcx), %r12\n"
    "    movq 0x60(%rcx), %r14\n"
    "    movq 0x68(%rcx), %r15\n"
    "    movq 0x98(%rcx), %rbp\n"
    "    movq 0x88(%rcx), %rsp\n"
    "    movb $1, 0x340(%r13)\n"
    "    movq 0x58(%rcx), %r13\n"
    "    pushq 0x80(%rcx)\n"
    "    popfq\n"
    "    jmpq *0x70(%rcx)\n"
    ".Lsc_bad:\n"
    "    movl $0xC000001C, %eax\n"
    "    movq %r14, %rsp\n"
    "    jmp __wine_syscall_dispatcher_return\n"
    "    .cfi_endproc\n"
    ".size __wine_syscall_dispatcher_return, . - __wine_syscall_dispatcher_return\n"
    ".p2align 4\n"
    ".globl __tt_nt_svc_common\n.hidden __tt_nt_svc_common\n.type __tt_nt_svc_common,@function\n"
    "__tt_nt_svc_common:\n"
    "    .cfi_startproc\n"
    "    leaq __tt_sc_call_ret(%rip), %r10\n"
    "    cmpq (%rsp), %r10\n"
    "    jne .Lsvc_direct\n"
    "    cmpl __tt_host_nt_count(%rip), %eax\n"
    "    jae .Lsvc_bad\n"
    "    movq __tt_host_nt_table(%rip), %r11\n"
    "    testq %r11, %r11\n"
    "    jz .Lsvc_bad\n"
    "    movq (%r11,%rax,8), %r11\n"
    "    testq %r11, %r11\n"
    "    jz .Lsvc_bad\n"
    "    leaq __tt_nt_tail_flags(%rip), %r10\n"
    "    cmpb $0, (%r10,%rax)\n"
    "    jne .Lsvc_instr\n"
    "    jmp .Lsvc_dispatch\n"
    ".Lsvc_w32:\n"
    ".globl __tt_w32_svc_common\n.hidden __tt_w32_svc_common\n"
    "__tt_w32_svc_common:\n"
    "    leaq __tt_sc_call_ret(%rip), %r10\n"
    "    cmpq (%rsp), %r10\n"
    "    jne .Lsvc_w32_direct\n"
    "    cmpl __tt_host_w32_count(%rip), %eax\n"
    "    jae .Lsvc_bad\n"
    "    movq __tt_host_w32_table(%rip), %r11\n"
    "    testq %r11, %r11\n"
    "    jz .Lsvc_bad\n"
    "    movq (%r11,%rax,8), %r11\n"
    "    orl $0x1000, %eax\n"
    ".Lsvc_dispatch:\n"
    "    testq %r11, %r11\n"
    "    jz .Lsvc_bad\n"
    "    cmpq __tt_host_instr_fn(%rip), %r11\n"
    "    je .Lsvc_instr\n"
    "    movq %rsp, %r15\n"
    "    movl $0x10000, 0xb4(%r14)\n"
    "    movl 0x328(%r13), %eax\n"
    "    testl %eax, %eax\n"
    "    jnz .Lsvc_fsz_in\n"
    "    movl $0x300, %eax\n"
    ".Lsvc_fsz_in:\n"
    "    movq %r14, %r10\n"
    "    subq %rax, %r10\n"
    "    movq %r10, 0x378(%r13)\n"
    "    movb $1, 0x340(%r13)\n"
    "    movq 0x88(%r14), %r10\n"
    "    subq %r14, %r10\n"
    "    cmpq $0x40000, %r10\n"
    "    jb 5f\n"
    "    movq 0x88(%r14), %rsp\n"
    "5:  andq $-16, %rsp\n"
    "    leaq 0x28(%rbx), %r10\n"
    "    andq $-16, %r10\n"
    "    subq %r10, %rsp\n"
    "    testl %ebx, %ebx\n"
    "    jz 3f\n"
    "    movq %rcx, %r12\n"
    "    leaq 0x28(%r15), %rsi\n"
    "    leaq 0x20(%rsp), %rdi\n"
    "    movl %ebx, %ecx\n"
    "    shrl $3, %ecx\n"
    "    cld\n"
    "    rep movsq\n"
    "    movq %r12, %rcx\n"
    "3:  callq *%r11\n"
    "    movq %gs:0x30, %r13\n"
    "    movl $0, 0xb4(%r14)\n"
    "    movl 0x328(%r13), %r11d\n"
    "    testl %r11d, %r11d\n"
    "    jnz .Lsvc_fsz_out\n"
    "    movl $0x300, %r11d\n"
    ".Lsvc_fsz_out:\n"
    "    movq %r14, %r10\n"
    "    subq %r11, %r10\n"
    "    cmpq %r10, 0x378(%r13)\n"
    "    jne 4f\n"
    "    movq %r14, 0x378(%r13)\n"
    "4:  movq %r15, %rsp\n"
    "    ret\n"
    ".Lsvc_instr:\n"
    "    movq %r14, %r10\n"
    "    ldmxcsr 0xd8(%r10)\n"
    "    movdqa 0x1c0(%r10), %xmm6\n"
    "    movdqa 0x1d0(%r10), %xmm7\n"
    "    movdqa 0x1e0(%r10), %xmm8\n"
    "    movdqa 0x1f0(%r10), %xmm9\n"
    "    movdqa 0x200(%r10), %xmm10\n"
    "    movdqa 0x210(%r10), %xmm11\n"
    "    movdqa 0x220(%r10), %xmm12\n"
    "    movdqa 0x230(%r10), %xmm13\n"
    "    movdqa 0x240(%r10), %xmm14\n"
    "    movdqa 0x250(%r10), %xmm15\n"
    "    movq 0x08(%r10), %rbx\n"
    "    movq 0x20(%r10), %rsi\n"
    "    movq 0x28(%r10), %rdi\n"
    "    movq 0x50(%r10), %r12\n"
    "    movq 0x60(%r10), %r14\n"
    "    movq 0x68(%r10), %r15\n"
    "    movq 0x98(%r10), %rbp\n"
    "    movq 0x88(%r10), %rsp\n"
    "    movb $1, 0x340(%r13)\n"
    "    movq 0x58(%r10), %r13\n"
    "    pushq 0x80(%r10)\n"
    "    popfq\n"
    "    jmpq *%r11\n"
    ".Lsvc_direct:\n"
    "    cmpl __tt_host_nt_count(%rip), %eax\n"
    "    jae .Lsvc_unimpl\n"
    "    movq __tt_host_raw_nt_table(%rip), %r11\n"
    "    testq %r11, %r11\n"
    "    jz .Lsvc_unimpl\n"
    "    movq (%r11,%rax,8), %r11\n"
    "    testq %r11, %r11\n"
    "    jz .Lsvc_unimpl\n"
    "    leaq __tt_nt_arg_table(%rip), %r10\n"
    "    movzbl (%r10,%rax), %eax\n"
    "    jmp __tt_nt_svc_sysv\n"
    ".Lsvc_w32_direct:\n"
    "    cmpl __tt_host_w32_count(%rip), %eax\n"
    "    jae .Lsvc_unimpl\n"
    "    movq __tt_host_raw_w32_table(%rip), %r11\n"
    "    testq %r11, %r11\n"
    "    jz .Lsvc_unimpl\n"
    "    movq (%r11,%rax,8), %r11\n"
    "    testq %r11, %r11\n"
    "    jz .Lsvc_unimpl\n"
    "    leaq __tt_w32_arg_table(%rip), %r10\n"
    "    movzbl (%r10,%rax), %eax\n"
    "    jmp __tt_nt_svc_sysv\n"
    ".Lsvc_unimpl:\n"
    "    movl $0xC0000002, %eax\n"
    "    ret\n"
    ".Lsvc_bad:\n"
    "    movl $0xC000001C, %eax\n"
    "    ret\n"
    "    .cfi_endproc\n"
    ".size __tt_nt_svc_common, . - __tt_nt_svc_common\n"
    ".p2align 4\n"
    ".globl __tt_nt_svc_sysv\n.hidden __tt_nt_svc_sysv\n.type __tt_nt_svc_sysv,@function\n"
    "__tt_nt_svc_sysv:\n"
    "    .cfi_startproc\n"
    "    pushq %rbp\n"
    "    .cfi_def_cfa_offset 16\n"
    "    .cfi_offset %rbp, -16\n"
    "    movq %rsp, %rbp\n"
    "    .cfi_def_cfa_register %rbp\n"
    "    movq __tt_host_ensure_fn(%rip), %r10\n"
    "    testq %r10, %r10\n"
    "    jz 1f\n"
    "    pushq %rdi\n"
    "    pushq %rsi\n"
    "    pushq %rdx\n"
    "    pushq %rcx\n"
    "    pushq %r8\n"
    "    pushq %r9\n"
    "    pushq %r11\n"
    "    pushq %rax\n"
    "    callq *%r10\n"
    "    popq %rax\n"
    "    popq %r11\n"
    "    popq %r9\n"
    "    popq %r8\n"
    "    popq %rcx\n"
    "    popq %rdx\n"
    "    popq %rsi\n"
    "    popq %rdi\n"
    "1:  subl $0x20, %eax\n"
    "    ja 10f\n"
    "    xorl %eax, %eax\n"
    "10: leal 0x2f(%rax), %r10d\n"
    "    andl $-16, %r10d\n"
    "    subq %r10, %rsp\n"
    "    cmpl $8, %eax\n"
    "    jb 3f\n"
    "    movq %r8, 0x20(%rsp)\n"
    "    cmpl $16, %eax\n"
    "    jb 3f\n"
    "    movq %r9, 0x28(%rsp)\n"
    "    subl $16, %eax\n"
    "    jz 3f\n"
    "2:  subl $8, %eax\n"
    "    movq 16(%rbp,%rax), %r10\n"
    "    movq %r10, 0x30(%rsp,%rax)\n"
    "    jnz 2b\n"
    "3:  movq %rcx, %r9\n"
    "    movq %rdx, %r8\n"
    "    movq %rsi, %rdx\n"
    "    movq %rdi, %rcx\n"
    "    callq *%r11\n"
    "    leave\n"
    "    .cfi_def_cfa %rsp, 8\n"
    "    ret\n"
    "    .cfi_endproc\n"
    ".size __tt_nt_svc_sysv, . - __tt_nt_svc_sysv\n"
    ".popsection\n"
);
void __tt_set_unix_call_dispatcher(void *fn)
{
    if (fn) __atomic_store_n(&__tt_unix_call_dispatch_target, fn, __ATOMIC_RELEASE);
}
__asm__(
    ".pushsection .text\n"
    ".p2align 4\n"
    ".globl __wine_unix_call_dispatcher\n"
    ".type __wine_unix_call_dispatcher,@function\n"
    ".globl __tt_ucall_call_site\n.hidden __tt_ucall_call_site\n"
    ".globl __tt_ucall_call_ret\n.hidden __tt_ucall_call_ret\n"
    ".globl __tt_ucall_fallback\n.hidden __tt_ucall_fallback\n"
    "__wine_unix_call_dispatcher:\n"
    "    .cfi_startproc\n"
    "    movq %rcx, %r10\n"
    "    movq %gs:0x378, %rcx\n"
    "    popq 0x70(%rcx)\n"
    "    movl $0x20000, 0xb4(%rcx)\n"
    "    movq %rbx, 0x08(%rcx)\n"
    "    movq %rsi, 0x20(%rcx)\n"
    "    movq %rdi, 0x28(%rcx)\n"
    "    movq %r12, 0x50(%rcx)\n"
    "    movq %r13, 0x58(%rcx)\n"
    "    movq %r14, 0x60(%rcx)\n"
    "    movq %r15, 0x68(%rcx)\n"
    "    movq %rsp, 0x88(%rcx)\n"
    "    movq %rbp, 0x98(%rcx)\n"
    "    movq %gs:0x30, %r13\n"
    "    stmxcsr 0xd8(%rcx)\n"
    "    movdqa %xmm6,  0x1c0(%rcx)\n"
    "    movdqa %xmm7,  0x1d0(%rcx)\n"
    "    movdqa %xmm8,  0x1e0(%rcx)\n"
    "    movdqa %xmm9,  0x1f0(%rcx)\n"
    "    movdqa %xmm10, 0x200(%rcx)\n"
    "    movdqa %xmm11, 0x210(%rcx)\n"
    "    movdqa %xmm12, 0x220(%rcx)\n"
    "    movdqa %xmm13, 0x230(%rcx)\n"
    "    movdqa %xmm14, 0x240(%rcx)\n"
    "    movdqa %xmm15, 0x250(%rcx)\n"
    "    movb $0, 0x340(%r13)\n"
    "    ldmxcsr 0x33c(%r13)\n"
    "    movq %rcx, %r14\n"
    "    movl 0x328(%r13), %eax\n"
    "    testl %eax, %eax\n"
    "    jnz .Luc_fsz_in\n"
    "    movl $0x300, %eax\n"
    ".Luc_fsz_in:\n"
    "    subq %rax, %rcx\n"
    "    movq %rcx, 0x378(%r13)\n"
    "    movl %edx, %edx\n"
    "    cmpq $14, %rdx\n"
    "    jae 8f\n"
    "2:  movq %rcx, %rsp\n"
    "    movq %r8, %rdi\n"
    "__tt_ucall_call_site:\n"
    "    callq *(%r10,%rdx,8)\n"
    "__tt_ucall_call_ret:\n"
    "    movq %gs:0x30, %r13\n"
    "    movl 0x328(%r13), %r11d\n"
    "    testl %r11d, %r11d\n"
    "    jnz .Luc_fsz_ret\n"
    "    movl $0x300, %r11d\n"
    ".Luc_fsz_ret:\n"
    "    movq %r14, %rcx\n"
    "    subq %r11, %rcx\n"
    "    cmpq %rcx, 0x378(%r13)\n"
    "    jne 7f\n"
    "    movq %r14, 0x378(%r13)\n"
    "7:  cmpb $0, __tt_diag_enabled(%rip)\n"
    "    je 1f\n"
    "    lock addq $1, __tt_unix_call_disp_hits(%rip)\n"
    "1:  ldmxcsr 0xd8(%r14)\n"
    "    movdqa 0x1c0(%r14), %xmm6\n"
    "    movdqa 0x1d0(%r14), %xmm7\n"
    "    movdqa 0x1e0(%r14), %xmm8\n"
    "    movdqa 0x1f0(%r14), %xmm9\n"
    "    movdqa 0x200(%r14), %xmm10\n"
    "    movdqa 0x210(%r14), %xmm11\n"
    "    movdqa 0x220(%r14), %xmm12\n"
    "    movdqa 0x230(%r14), %xmm13\n"
    "    movdqa 0x240(%r14), %xmm14\n"
    "    movdqa 0x250(%r14), %xmm15\n"
    "    movq 0x08(%r14), %rbx\n"
    "    movq 0x20(%r14), %rsi\n"
    "    movq 0x28(%r14), %rdi\n"
    "    movq 0x50(%r14), %r12\n"
    "    movq 0x68(%r14), %r15\n"
    "    movq 0x98(%r14), %rbp\n"
    "    movq 0x88(%r14), %rsp\n"
    "    movb $1, 0x340(%r13)\n"
    "    movq 0x58(%r14), %r13\n"
    "    movq %r14, %rcx\n"
    "    movq 0x60(%rcx), %r14\n"
    "    jmpq *0x70(%rcx)\n"
    "__tt_ucall_fallback:\n"
    "    movq %gs:0x30, %r13\n"
    "    movl 0x328(%r13), %r11d\n"
    "    testl %r11d, %r11d\n"
    "    jnz .Luc_fsz_fb\n"
    "    movl $0x300, %r11d\n"
    ".Luc_fsz_fb:\n"
    "    movq %r14, %rcx\n"
    "    subq %r11, %rcx\n"
    "    cmpq %rcx, 0x378(%r13)\n"
    "    jne 6f\n"
    "    movq %r14, 0x378(%r13)\n"
    "6:  movb $1, 0x340(%r13)\n"
    "    ldmxcsr 0xd8(%r14)\n"
    "    movq 0x28(%r14), %rdi\n"
    "    movq 0x88(%r14), %rsp\n"
    "    movq 0x58(%r14), %r13\n"
    "    pushq 0x70(%r14)\n"
    "    movq %r14, %rax\n"
    "    movq 0x60(%rax), %r14\n"
    "    movq %r10, %rcx\n"
    "    movq __tt_unix_call_dispatch_target(%rip), %r11\n"
    "    jmpq *%r11\n"
    "8:  leaq __wine_unix_call_funcs(%rip), %rax\n"
    "    cmpq %rax, %r10\n"
    "    je __tt_ucall_fallback\n"
    "    jmp 2b\n"
    "    .cfi_endproc\n"
    ".size __wine_unix_call_dispatcher, . - __wine_unix_call_dispatcher\n"
    ".popsection\n"
);
static void uninit_sig_handler(int sig, siginfo_t *si, void *ucv) { (void)sig; (void)si; (void)ucv; }
__attribute__((used, visibility("hidden"))) void *__tt_sig_targets[8] = {
    (void *)uninit_sig_handler, (void *)uninit_sig_handler, (void *)uninit_sig_handler,
    (void *)uninit_sig_handler, (void *)uninit_sig_handler, (void *)uninit_sig_handler,
    (void *)uninit_sig_handler, (void *)uninit_sig_handler
};
void __tt_set_sig_handler(int slot, void *fn)
{
    if (slot >= 0 && slot < 8 && fn) __atomic_store_n(&__tt_sig_targets[slot], fn, __ATOMIC_RELEASE);
}
void __tt_set_sigsys_handler(void *fn) { __tt_set_sig_handler(0, fn); }
#define TT_SIG_TRAMP(sym, off) \
    ".p2align 4\n" \
    ".globl " #sym "\n" \
    ".type " #sym ",@function\n" \
    #sym ":\n" \
    "    .cfi_startproc\n" \
    "    pushq %rbp\n" \
    "    .cfi_def_cfa_offset 16\n" \
    "    .cfi_offset %rbp, -16\n" \
    "    movq %rsp, %rbp\n" \
    "    .cfi_def_cfa_register %rbp\n" \
    "    subq $0x20, %rsp\n" \
    "    movq %rdi, -0x08(%rbp)\n" \
    "    movq %rsi, -0x10(%rbp)\n" \
    "    movq %rdx, -0x18(%rbp)\n" \
    "    movq -0x08(%rbp), %rdi\n" \
    "    movq -0x10(%rbp), %rsi\n" \
    "    movq -0x18(%rbp), %rdx\n" \
    "    callq *__tt_sig_targets+" #off "(%rip)\n" \
    "    leave\n" \
    "    .cfi_def_cfa %rsp, 8\n" \
    "    ret\n" \
    "    .cfi_endproc\n" \
    ".size " #sym ", . - " #sym "\n"
__asm__(
    ".pushsection .text\n"
    TT_SIG_TRAMP(__tt_ntdll_sigsys_trampoline, 0)
    TT_SIG_TRAMP(__tt_ntdll_sigfault_trampoline, 8)
    TT_SIG_TRAMP(__tt_ntdll_sigtrap_trampoline, 16)
    TT_SIG_TRAMP(__tt_ntdll_sigctrl_trampoline, 24)
    TT_SIG_TRAMP(__tt_ntdll_sigusr1_trampoline, 32)
    TT_SIG_TRAMP(__tt_ntdll_sigquit_trampoline, 40)
    TT_SIG_TRAMP(__tt_ntdll_sigfpe_trampoline, 48)
    TT_SIG_TRAMP(__tt_ntdll_sigabrt_trampoline, 56)
    ".popsection\n"
);
#undef TT_SIG_TRAMP
#else
static uint64_t __tt_syscall_disp_hits;
static uint64_t __tt_unix_call_disp_hits;
void __wine_syscall_dispatcher(void) {}
void __wine_syscall_dispatcher_return(void) {}
void __wine_unix_call_dispatcher(void) {}
#endif
static void *__tt_ntdll_ucall_target;
static uint64_t ucall_hits_0xd;
static uint64_t ucall_hits_total;
void __tt_set_ntdll_unix_call(void *fn)
{
    if (fn) __atomic_store_n(&__tt_ntdll_ucall_target, fn, __ATOMIC_RELEASE);
}
void __tt_ntdll_get_counters(uint64_t out[4])
{
    if (!out) return;
    out[0] = __atomic_load_n(&ucall_hits_0xd, __ATOMIC_RELAXED);
    out[1] = __atomic_load_n(&ucall_hits_total, __ATOMIC_RELAXED);
    out[2] = __atomic_load_n(&__tt_syscall_disp_hits, __ATOMIC_RELAXED);
    out[3] = __atomic_load_n(&__tt_unix_call_disp_hits, __ATOMIC_RELAXED);
}
static NTSTATUS invoke_host_ucall(unsigned int code, void *args)
{
    typedef NTSTATUS (*ucall_fn_t)(unsigned int, void *);
    ucall_fn_t fn = (ucall_fn_t)resolve_host(&__tt_ntdll_ucall_target, "tt_ntdll_unix_call", NULL);
    return fn ? fn(code, args) : 0xC0000002u;
}
#define UCALL_STUB(name, id) \
    __attribute__((noinline, noclone)) static NTSTATUS name(void *args) { \
        __atomic_fetch_add(&ucall_hits_total, 1, __ATOMIC_RELAXED); \
        __asm__ __volatile__(".byte 0x3d, " #id ", 0x00, 0x00, 0x00" : "+r"(args) :: "cc", "memory"); \
        return 0xC0000002u; \
    }

UCALL_STUB(unixcall_load_so_dll, 0x0)
UCALL_STUB(unixcall_unwind_builtin_dll, 0x1)
__attribute__((noinline))
static NTSTATUS unixcall_wine_dbg_write(void *args)
{
    __atomic_fetch_add(&ucall_hits_total, 1, __ATOMIC_RELAXED);
    return invoke_host_ucall(0x2u, args);
}
UCALL_STUB(unixcall_wine_server_call, 0x3)
UCALL_STUB(unixcall_fd_to_handle, 0x4)
UCALL_STUB(unixcall_handle_to_fd, 0x5)
UCALL_STUB(unixcall_spawnvp, 0x6)
__attribute__((noinline))
static NTSTATUS unixcall_system_time_precise(void *args)
{
    __atomic_fetch_add(&ucall_hits_total, 1, __ATOMIC_RELAXED);
    return invoke_host_ucall(0x7u, args);
}
__attribute__((noinline))
static NTSTATUS unixcall_wine_get_unix_env(void *args)
{
    __atomic_fetch_add(&ucall_hits_total, 1, __ATOMIC_RELAXED);
    return invoke_host_ucall(0x8u, args);
}
__attribute__((noinline))
static NTSTATUS unixcall_wine_set_unix_env(void *args)
{
    __atomic_fetch_add(&ucall_hits_total, 1, __ATOMIC_RELAXED);
    return invoke_host_ucall(0x9u, args);
}
__attribute__((noinline))
static NTSTATUS unixcall_wine_dbg_ftrace(void *args)
{
    __atomic_fetch_add(&ucall_hits_total, 1, __ATOMIC_RELAXED);
    return invoke_host_ucall(0xau, args);
}
UCALL_STUB(unixcall_steamclient_setup_trampolines, 0xb)
UCALL_STUB(unixcall_debugstr_pc, 0xc)
__attribute__((noinline))
static NTSTATUS unixcall_compat_wine_nt_to_unix_file_name(void *args)
{
    __atomic_fetch_add(&ucall_hits_total, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&ucall_hits_0xd, 1, __ATOMIC_RELAXED);
    return invoke_host_ucall(0xdu, args);
}
/* Proton 11 unix ntdll.so 14-slot non-aliased __wine_unix_call_funcs table in .data.rel.ro
 * (populated by dynamic relocations before _dl_debug_state; slots 0x2,0x7,0x8,0x9,0xa,0xd wired to host). */
const void *const __wine_unix_call_funcs[14] = {
    (const void *)unixcall_load_so_dll,
    (const void *)unixcall_unwind_builtin_dll,
    (const void *)unixcall_wine_dbg_write,
    (const void *)unixcall_wine_server_call,
    (const void *)unixcall_fd_to_handle,
    (const void *)unixcall_handle_to_fd,
    (const void *)unixcall_spawnvp,
    (const void *)unixcall_system_time_precise,
    (const void *)unixcall_wine_get_unix_env,
    (const void *)unixcall_wine_set_unix_env,
    (const void *)unixcall_wine_dbg_ftrace,
    (const void *)unixcall_steamclient_setup_trampolines,
    (const void *)unixcall_debugstr_pc,
    (const void *)unixcall_compat_wine_nt_to_unix_file_name,
};
unsigned int ntdll_umbstowcs(const char *src, unsigned int srclen, WCHAR *dst, unsigned int dstlen)
{
    static void *slot_;
    typedef unsigned int (*fn_t)(const char *, unsigned int, WCHAR *, unsigned int);
    fn_t fn = (fn_t)resolve_host(&slot_, "ntdll_umbstowcs", (void *)&ntdll_umbstowcs);
    return fn ? fn(src, srclen, dst, dstlen) : 0;
}
int ntdll_wcstoumbs(const WCHAR *src, unsigned int srclen, char *dst, unsigned int dstlen, int strict)
{
    static void *slot_;
    typedef int (*fn_t)(const WCHAR *, unsigned int, char *, unsigned int, int);
    fn_t fn = (fn_t)resolve_host(&slot_, "ntdll_wcstoumbs", (void *)&ntdll_wcstoumbs);
    return fn ? fn(src, srclen, dst, dstlen, strict) : -1;
}
unsigned char __wine_dbg_get_channel_flags(void *ch)
{
    static void *slot_;
    typedef unsigned char (*fn_t)(void *);
    fn_t fn = (fn_t)resolve_host(&slot_, "__wine_dbg_get_channel_flags", (void *)&__wine_dbg_get_channel_flags);
    return fn ? fn(ch) : 0;
}
int __wine_dbg_header(int cls, void *ch, const char *function)
{
    static void *slot_;
    typedef int (*fn_t)(int, void *, const char *);
    fn_t fn = (fn_t)resolve_host(&slot_, "__wine_dbg_header", (void *)&__wine_dbg_header);
    return fn ? fn(cls, ch, function) : -1;
}
int __wine_dbg_output(const char *str)
{
    static void *slot_;
    typedef int (*fn_t)(const char *);
    fn_t fn = (fn_t)resolve_host(&slot_, "__wine_dbg_output", (void *)&__wine_dbg_output);
    return fn ? fn(str) : 0;
}
const char *__wine_dbg_strdup(const char *str)
{
    static void *slot_;
    typedef const char *(*fn_t)(const char *);
    fn_t fn = (fn_t)resolve_host(&slot_, "__wine_dbg_strdup", (void *)&__wine_dbg_strdup);
    return fn ? fn(str) : "(null)";
}

/* ---- Wine unix / Rtl / server helpers ---- */
void __wine_main(void) {}
int __wine_unix_spawnvp(char *const argv[], int wait) { (void)argv; (void)wait; return -1; }
void __wine_dbg_ftrace(const char *fmt, ...) { (void)fmt; }
unsigned int wine_server_call(void *r) { (void)r; return 0xC0000002u; }
NTSTATUS wine_server_alloc_object_attributes(const void *attr, void **ret, unsigned int *ret_len)
{
    (void)attr;
    if (ret) *ret = NULL;
    if (ret_len) *ret_len = 0;
    return 0xC0000002u;
}
unsigned int wine_server_fd_to_handle(int fd, unsigned int acc, unsigned int attr, void **h) { (void)fd; (void)acc; (void)attr; if (h) *h = NULL; return 0xC0000002u; }
int wine_server_handle_to_fd(void *h, unsigned int acc, int *fd, unsigned int *opts) { (void)h; (void)acc; if (fd) *fd = -1; if (opts) *opts = 0; return (int)0xC0000002u; }
int wine_server_send_fd(int fd) { (void)fd; return -1; }
NTSTATUS ntdll_unmount_device(void *h) { (void)h; return 0xC0000002u; }
unsigned int KeAddSystemServiceTable(void *f, void *c, unsigned int lim, void *a, unsigned int idx)
{
#ifdef __x86_64__
    if (idx >= 4u || !f || !lim || !a) return 0u;
    void *const *expected = NULL;
    if (!__atomic_compare_exchange_n(&__tt_wine_sdt[idx].service_table, &expected, (void *const *)f,
                                     0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return 0u;
    __tt_wine_sdt[idx].counter_table = c;
    __tt_wine_sdt[idx].arg_table = (const uint8_t *)a;
    __atomic_store_n(&__tt_wine_sdt[idx].service_limit, (uintptr_t)lim, __ATOMIC_RELEASE);
    return 1u;
#else
    (void)f; (void)c; (void)lim; (void)a; (void)idx;
    return 0u;
#endif
}
void ntdll_add_syscall_debug_info(unsigned int idx, const char *mod, const char *name) { (void)idx; (void)mod; (void)name; }
const char *ntdll_get_build_dir(void) { return NULL; }
const char *ntdll_get_data_dir(void) { return NULL; }
void ntdll_set_exception_jmp_buf(void *buf) { (void)buf; }
static WCHAR ascii_lo(WCHAR c) { return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + 32) : c; }
static WCHAR ascii_hi(WCHAR c) { return (c >= 'a' && c <= 'z') ? (WCHAR)(c - 32) : c; }
int ntdll_wcsicmp(const WCHAR *a, const WCHAR *b)
{
    while (*a && ascii_lo(*a) == ascii_lo(*b)) { a++; b++; }
    return (int)ascii_lo(*a) - (int)ascii_lo(*b);
}
int ntdll_wcsnicmp(const WCHAR *a, const WCHAR *b, size_t n)
{
    while (n && *a && ascii_lo(*a) == ascii_lo(*b)) { a++; b++; n--; }
    return n ? (int)ascii_lo(*a) - (int)ascii_lo(*b) : 0;
}
WCHAR RtlDowncaseUnicodeChar(WCHAR c) { return ascii_lo(c); }
WCHAR RtlUpcaseUnicodeChar(WCHAR c) { return ascii_hi(c); }
void RtlInitUnicodeString(UNICODE_STRING *dst, const WCHAR *src)
{
    if (!dst) return;
    if (!src) { dst->Length = dst->MaximumLength = 0; dst->Buffer = NULL; return; }
    size_t n = 0;
    while (src[n] && n < 0x7FFEu) n++;
    dst->Length = (uint16_t)(n * 2u);
    dst->MaximumLength = (uint16_t)((n + 1u) * 2u);
    dst->Buffer = (WCHAR *)src;
}
unsigned int RtlGetLastWin32Error(void)
{
    uint8_t *teb = (uint8_t *)NtCurrentTeb();
    return teb ? *(unsigned int *)(teb + (sizeof(void *) == 8 ? 0x68u : 0x34u)) : 0u;
}
void RtlSetLastWin32Error(unsigned int e)
{
    uint8_t *teb = (uint8_t *)NtCurrentTeb();
    if (teb) *(unsigned int *)(teb + (sizeof(void *) == 8 ? 0x68u : 0x34u)) = e;
}
unsigned int RtlNtStatusToDosError(NTSTATUS st) { return st ? 317u : 0u; }
void RtlInitCodePageTable(uint16_t *p, void *t) { (void)p; (void)t; }
NTSTATUS RtlCustomCPToUnicodeN(void *cp, WCHAR *d, unsigned int dl, unsigned int *r, const char *s, unsigned int sl) { (void)cp; (void)d; (void)dl; (void)r; (void)s; (void)sl; return 0xC0000002u; }
NTSTATUS RtlUnicodeToCustomCPN(void *cp, char *d, unsigned int dl, unsigned int *r, const WCHAR *s, unsigned int sl) { (void)cp; (void)d; (void)dl; (void)r; (void)s; (void)sl; return 0xC0000002u; }

/* ---- Proton 11.0 unix ntdll.so non-syscall / i386 Nt* exports ---- */
#define STUB_NT(name) __attribute__((noinline)) NTSTATUS name(void) { __asm__ __volatile__(""); return 0xC0000002u; }

STUB_NT(NtGetTickCount)
STUB_NT(PsCreateSystemThread)
STUB_NT(PsTerminateSystemThread)

#ifndef __x86_64__
STUB_NT(NtAcceptConnectPort)
STUB_NT(NtAccessCheck)
STUB_NT(NtAccessCheckAndAuditAlarm)
STUB_NT(NtAccessCheckByTypeAndAuditAlarm)
STUB_NT(NtAddAtom)
STUB_NT(NtAdjustGroupsToken)
STUB_NT(NtAdjustPrivilegesToken)
STUB_NT(NtAlertMultipleThreadByThreadId)
STUB_NT(NtAlertResumeThread)
STUB_NT(NtAlertThread)
STUB_NT(NtAlertThreadByThreadId)
STUB_NT(NtAllocateLocallyUniqueId)
STUB_NT(NtAllocateReserveObject)
STUB_NT(NtAllocateUuids)
STUB_NT(NtAllocateVirtualMemoryEx)
STUB_NT(NtAlpcAcceptConnectPort)
STUB_NT(NtAlpcConnectPort)
STUB_NT(NtAlpcCreatePort)
STUB_NT(NtAlpcDisconnectPort)
STUB_NT(NtAlpcImpersonateClientOfPort)
STUB_NT(NtAlpcSendWaitReceivePort)
STUB_NT(NtAreMappedFilesTheSame)
STUB_NT(NtAssignProcessToJobObject)
STUB_NT(NtCallbackReturn)
STUB_NT(NtCancelIoFile)
STUB_NT(NtCancelIoFileEx)
STUB_NT(NtCancelSynchronousIoFile)
STUB_NT(NtCancelTimer)
STUB_NT(NtClearEvent)
STUB_NT(NtCloseObjectAuditAlarm)
STUB_NT(NtCommitTransaction)
STUB_NT(NtCompareObjects)
STUB_NT(NtCompareTokens)
STUB_NT(NtCompleteConnectPort)
STUB_NT(NtConnectPort)
STUB_NT(NtContinue)
STUB_NT(NtContinueEx)
STUB_NT(NtConvertBetweenAuxiliaryCounterAndPerformanceCounter)
STUB_NT(NtCreateDebugObject)
STUB_NT(NtCreateDirectoryObject)
STUB_NT(NtCreateEvent)
STUB_NT(NtCreateFile)
STUB_NT(NtCreateIoCompletion)
STUB_NT(NtCreateJobObject)
STUB_NT(NtCreateKeyedEvent)
STUB_NT(NtCreateKeyTransacted)
STUB_NT(NtCreateLowBoxToken)
STUB_NT(NtCreateMailslotFile)
STUB_NT(NtCreateMutant)
STUB_NT(NtCreateNamedPipeFile)
STUB_NT(NtCreatePagingFile)
STUB_NT(NtCreatePort)
STUB_NT(NtCreateSection)
STUB_NT(NtCreateSectionEx)
STUB_NT(NtCreateSemaphore)
STUB_NT(NtCreateSymbolicLinkObject)
STUB_NT(NtCreateThread)
STUB_NT(NtCreateThreadEx)
STUB_NT(NtCreateTimer)
STUB_NT(NtCreateToken)
STUB_NT(NtCreateTransaction)
STUB_NT(NtCreateUserProcess)
STUB_NT(NtDebugActiveProcess)
STUB_NT(NtDebugContinue)
STUB_NT(NtDelayExecution)
STUB_NT(NtDeleteAtom)
STUB_NT(NtDeleteFile)
STUB_NT(NtDeleteKey)
STUB_NT(NtDeleteValueKey)
STUB_NT(NtDeviceIoControlFile)
STUB_NT(NtDisplayString)
STUB_NT(NtDuplicateObject)
STUB_NT(NtDuplicateToken)
STUB_NT(NtEnumerateKey)
STUB_NT(NtEnumerateValueKey)
STUB_NT(NtFilterToken)
STUB_NT(NtFindAtom)
STUB_NT(NtFlushBuffersFile)
STUB_NT(NtFlushBuffersFileEx)
STUB_NT(NtFlushInstructionCache)
STUB_NT(NtFlushKey)
STUB_NT(NtFlushProcessWriteBuffers)
STUB_NT(NtFlushVirtualMemory)
STUB_NT(NtFsControlFile)
STUB_NT(NtGetContextThread)
STUB_NT(NtGetCurrentProcessorNumber)
STUB_NT(NtGetNextProcess)
STUB_NT(NtGetNextThread)
STUB_NT(NtGetNlsSectionPtr)
STUB_NT(NtGetWriteWatch)
STUB_NT(NtImpersonateAnonymousToken)
STUB_NT(NtImpersonateClientOfPort)
STUB_NT(NtInitializeNlsFiles)
STUB_NT(NtInitiatePowerAction)
STUB_NT(NtIsProcessInJob)
STUB_NT(NtListenPort)
STUB_NT(NtLoadDriver)
STUB_NT(NtLoadKey)
STUB_NT(NtLoadKey2)
STUB_NT(NtLoadKeyEx)
STUB_NT(NtLockFile)
STUB_NT(NtLockVirtualMemory)
STUB_NT(NtMakePermanentObject)
STUB_NT(NtMakeTemporaryObject)
STUB_NT(NtMapViewOfSection)
STUB_NT(NtMapViewOfSectionEx)
STUB_NT(NtNotifyChangeDirectoryFile)
STUB_NT(NtNotifyChangeKey)
STUB_NT(NtNotifyChangeMultipleKeys)
STUB_NT(NtOpenDirectoryObject)
STUB_NT(NtOpenEvent)
STUB_NT(NtOpenFile)
STUB_NT(NtOpenIoCompletion)
STUB_NT(NtOpenJobObject)
STUB_NT(NtOpenKey)
STUB_NT(NtOpenKeyedEvent)
STUB_NT(NtOpenKeyEx)
STUB_NT(NtOpenKeyTransacted)
STUB_NT(NtOpenKeyTransactedEx)
STUB_NT(NtOpenMutant)
STUB_NT(NtOpenPrivateNamespace)
STUB_NT(NtOpenProcessToken)
STUB_NT(NtOpenProcessTokenEx)
STUB_NT(NtOpenSection)
STUB_NT(NtOpenSemaphore)
STUB_NT(NtOpenSymbolicLinkObject)
STUB_NT(NtOpenThread)
STUB_NT(NtOpenThreadToken)
STUB_NT(NtOpenThreadTokenEx)
STUB_NT(NtOpenTimer)
STUB_NT(NtPowerInformation)
STUB_NT(NtPrivilegeCheck)
STUB_NT(NtProtectVirtualMemory)
STUB_NT(NtPulseEvent)
STUB_NT(NtQueryAttributesFile)
STUB_NT(NtQueryDefaultLocale)
STUB_NT(NtQueryDefaultUILanguage)
STUB_NT(NtQueryDirectoryFile)
STUB_NT(NtQueryDirectoryObject)
STUB_NT(NtQueryEaFile)
STUB_NT(NtQueryEvent)
STUB_NT(NtQueryFullAttributesFile)
STUB_NT(NtQueryInformationAtom)
STUB_NT(NtQueryInformationFile)
STUB_NT(NtQueryInformationJobObject)
STUB_NT(NtQueryInformationThread)
STUB_NT(NtQueryInstallUILanguage)
STUB_NT(NtQueryIoCompletion)
STUB_NT(NtQueryKey)
STUB_NT(NtQueryLicenseValue)
STUB_NT(NtQueryMultipleValueKey)
STUB_NT(NtQueryMutant)
STUB_NT(NtQueryObject)
STUB_NT(NtQuerySection)
STUB_NT(NtQuerySecurityObject)
STUB_NT(NtQuerySemaphore)
STUB_NT(NtQuerySymbolicLinkObject)
STUB_NT(NtQuerySystemEnvironmentValue)
STUB_NT(NtQuerySystemEnvironmentValueEx)
STUB_NT(NtQuerySystemInformationEx)
STUB_NT(NtQuerySystemTime)
STUB_NT(NtQueryTimer)
STUB_NT(NtQueryTimerResolution)
STUB_NT(NtQueryValueKey)
STUB_NT(NtQueryVirtualMemory)
STUB_NT(NtQueryVolumeInformationFile)
STUB_NT(NtQueueApcThread)
STUB_NT(NtQueueApcThreadEx)
STUB_NT(NtQueueApcThreadEx2)
STUB_NT(NtRaiseException)
STUB_NT(NtRaiseHardError)
STUB_NT(NtReadFile)
STUB_NT(NtReadFileScatter)
STUB_NT(NtReadRequestData)
STUB_NT(NtReadVirtualMemory)
STUB_NT(NtRegisterThreadTerminatePort)
STUB_NT(NtReleaseKeyedEvent)
STUB_NT(NtReleaseMutant)
STUB_NT(NtReleaseSemaphore)
STUB_NT(NtRemoveIoCompletion)
STUB_NT(NtRemoveIoCompletionEx)
STUB_NT(NtRemoveProcessDebug)
STUB_NT(NtRenameKey)
STUB_NT(NtReplaceKey)
STUB_NT(NtReplyPort)
STUB_NT(NtReplyWaitReceivePort)
STUB_NT(NtReplyWaitReceivePortEx)
STUB_NT(NtRequestWaitReplyPort)
STUB_NT(NtResetEvent)
STUB_NT(NtResetWriteWatch)
STUB_NT(NtRestoreKey)
STUB_NT(NtResumeProcess)
STUB_NT(NtResumeThread)
STUB_NT(NtRollbackTransaction)
STUB_NT(NtSaveKey)
STUB_NT(NtSecureConnectPort)
STUB_NT(NtSetContextThread)
STUB_NT(NtSetDebugFilterState)
STUB_NT(NtSetDefaultLocale)
STUB_NT(NtSetDefaultUILanguage)
STUB_NT(NtSetEaFile)
STUB_NT(NtSetEvent)
STUB_NT(NtSetEventBoostPriority)
STUB_NT(NtSetInformationDebugObject)
STUB_NT(NtSetInformationFile)
STUB_NT(NtSetInformationJobObject)
STUB_NT(NtSetInformationKey)
STUB_NT(NtSetInformationObject)
STUB_NT(NtSetInformationProcess)
STUB_NT(NtSetInformationThread)
STUB_NT(NtSetInformationToken)
STUB_NT(NtSetInformationVirtualMemory)
STUB_NT(NtSetIntervalProfile)
STUB_NT(NtSetIoCompletion)
STUB_NT(NtSetIoCompletionEx)
STUB_NT(NtSetLdtEntries)
STUB_NT(NtSetSecurityObject)
STUB_NT(NtSetSystemInformation)
STUB_NT(NtSetSystemTime)
STUB_NT(NtSetThreadExecutionState)
STUB_NT(NtSetTimer)
STUB_NT(NtSetTimerResolution)
STUB_NT(NtSetVolumeInformationFile)
STUB_NT(NtShutdownSystem)
STUB_NT(NtSignalAndWaitForSingleObject)
STUB_NT(NtSuspendProcess)
STUB_NT(NtSuspendThread)
STUB_NT(NtSystemDebugControl)
STUB_NT(NtTerminateJobObject)
STUB_NT(NtTerminateProcess)
STUB_NT(NtTerminateThread)
STUB_NT(NtTestAlert)
STUB_NT(NtTraceControl)
STUB_NT(NtUnloadDriver)
STUB_NT(NtUnloadKey)
STUB_NT(NtUnlockFile)
STUB_NT(NtUnlockVirtualMemory)
STUB_NT(NtUnmapViewOfSection)
STUB_NT(NtUnmapViewOfSectionEx)
STUB_NT(NtWaitForAlertByThreadId)
STUB_NT(NtWaitForDebugEvent)
STUB_NT(NtWaitForKeyedEvent)
STUB_NT(NtWaitForMultipleObjects)
STUB_NT(NtWorkerFactoryWorkerReady)
STUB_NT(NtWriteFile)
STUB_NT(NtWriteFileGather)
STUB_NT(NtWriteRequestData)
STUB_NT(NtWriteVirtualMemory)
STUB_NT(NtYieldExecution)
#endif
