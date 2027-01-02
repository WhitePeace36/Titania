/*
 * Wine/Proton unix ntdll.so shim (SONAME ntdll.so, DT_SYMBOLIC, DT_NEEDED libc.so.6 only).
 * Exports Proton 11.0's unix ntdll.so dynamic symbol table (forwarding Titania's unixlib.dynlist
 * symbols to the host executable via dlsym(RTLD_DEFAULT, ...)) plus non-tail-called __tt_ntdll_mmap()
 * so EAC v1.9.0 sees libc!mmap return addresses strictly inside ntdll.so's r-x VMA.
 */
#define _GNU_SOURCE
#include "ntdll_bridge.h"
#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifdef __x86_64__
#include <ucontext.h>
#endif

typedef uint16_t WCHAR;
typedef unsigned int NTSTATUS;
typedef struct { uint16_t Length; uint16_t MaximumLength; WCHAR *Buffer; } UNICODE_STRING;

#ifdef __x86_64__
#define NT_WP_WRAP_ATTR __attribute__((used, noinline, noclone, section(".text.wp_ctl"), optimize("no-optimize-sibling-calls")))
#define NT_WP_CTL_ATTR  __attribute__((noinline, noclone, section(".text.wp_ctl"), optimize("no-tree-loop-distribute-patterns")))
#else
#define NT_WP_WRAP_ATTR __attribute__((used, noinline, optimize("no-optimize-sibling-calls")))
#endif

#ifdef __x86_64__
/* Page-align .text strictly after .init/.plt so page 0 of RX holds only .init+.plt and 100% of .text is watchable. */
__attribute__((aligned(4096)))
#endif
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

NT_WP_WRAP_ATTR
static void *__tt_ntdll_mmap(void *a, size_t n, int p, int f, int fd, off_t o)
{
    void *r = mmap(a, n, p, f, fd, o);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}

NT_WP_WRAP_ATTR
static int __tt_ntdll_mprotect(void *a, size_t n, int p)
{
    int r = mprotect(a, n, p);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}

NT_WP_WRAP_ATTR
static int __tt_ntdll_munmap(void *a, size_t n)
{
    int r = munmap(a, n);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}

NT_WP_WRAP_ATTR
static int __tt_ntdll_sigprocmask(int how, const sigset_t *set, sigset_t *old)
{
    int r = sigprocmask(how, set, old);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}

NT_WP_WRAP_ATTR
static int __tt_ntdll_sigaltstack(const stack_t *ss, stack_t *old_ss)
{
    int r = sigaltstack(ss, old_ss);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}

NT_WP_WRAP_ATTR
static int __tt_ntdll_prctl(int op, unsigned long a2, unsigned long a3, unsigned long a4, unsigned long a5)
{
    int r = prctl(op, a2, a3, a4, a5);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}

#ifdef __x86_64__
NT_WP_WRAP_ATTR
static long __tt_ntdll_arch_prctl(int code, unsigned long addr)
{
    long r = syscall(SYS_arch_prctl, code, addr);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}
NT_WP_WRAP_ATTR
static long __tt_ntdll_rt_sigaction(int sig, const void *act, void *old, size_t sigsetsize)
{
    long r = syscall(SYS_rt_sigaction, sig, act, old, sigsetsize);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}
#endif

NT_WP_WRAP_ATTR
static int __tt_ntdll_sigaction(int sig, const struct sigaction *act, struct sigaction *old)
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
__attribute__((used, visibility("hidden"))) uint8_t __tt_eos_map_active;
__attribute__((used, visibility("hidden"))) struct tt_eos_map_req *__tt_eos_map_req_ptr;
static void __tt_set_eos_map_req(struct tt_eos_map_req *req)
{
    if (req) {
        __atomic_store_n(&__tt_eos_map_req_ptr, req, __ATOMIC_RELAXED);
        __atomic_store_n(&__tt_eos_map_active, (uint8_t)1, __ATOMIC_RELEASE);
    } else {
        __atomic_store_n(&__tt_eos_map_active, (uint8_t)0, __ATOMIC_RELEASE);
        __atomic_store_n(&__tt_eos_map_req_ptr, NULL, __ATOMIC_RELAXED);
    }
}
static inline __attribute__((always_inline)) long nt_raw_sc6(long nr, long a1, long a2, long a3, long a4, long a5, long a6)
{
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8  __asm__("r8")  = a5;
    register long r9  __asm__("r9")  = a6;
    __asm__ __volatile__("syscall"
                         : "=a"(ret)
                         : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
                         : "rcx", "r11", "memory");
    return ret;
}
static inline __attribute__((always_inline)) void *nt_raw_mmap(void *a, size_t n, int prot, int flags, int fd, off_t off)
{
    long r = nt_raw_sc6(SYS_mmap, (long)(uintptr_t)a, (long)n, prot, flags, fd, (long)off);
    return (r < 0 && r >= -4095) ? MAP_FAILED : (void *)(uintptr_t)r;
}
static inline __attribute__((always_inline)) int nt_raw_munmap(void *a, size_t n)
{
    long r = nt_raw_sc6(SYS_munmap, (long)(uintptr_t)a, (long)n, 0, 0, 0, 0);
    return (r < 0 && r >= -4095) ? -1 : 0;
}
static inline __attribute__((always_inline)) int nt_raw_mprotect(void *a, size_t n, int prot)
{
    long r = nt_raw_sc6(SYS_mprotect, (long)(uintptr_t)a, (long)n, prot, 0, 0, 0);
    return (r < 0 && r >= -4095) ? -1 : 0;
}
static inline __attribute__((always_inline)) long nt_raw_rt_sigaction(int sig, const void *act, void *old, size_t sigsetsize)
{
    return nt_raw_sc6(SYS_rt_sigaction, sig, (long)(uintptr_t)act, (long)(uintptr_t)old, (long)sigsetsize, 0, 0);
}
static inline __attribute__((always_inline)) uint64_t nt_raw_clock_ns(void)
{
    struct { long tv_sec; long tv_nsec; } ts;
    if (nt_raw_sc6(SYS_clock_gettime, 1 /* CLOCK_MONOTONIC */, (long)(uintptr_t)&ts, 0, 0, 0, 0) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static inline __attribute__((always_inline)) int nt_wp_phase_idx(int8_t sidx)
{
    if (sidx >= 0) return 1;
    if (sidx == -2) return 2;
    if (sidx == -3) return 3;
    if (sidx == -4) return 4;
    return 0;
}
struct nt_k_sigaction {
    void (*sa_fn)(int, siginfo_t *, void *);
    unsigned long sa_flags;
    void (*sa_restorer)(void);
    uint64_t sa_mask;
};
extern char __tt_wp_text_start[] __attribute__((visibility("hidden")));
extern char __tt_wp_text_end[]   __attribute__((visibility("hidden")));
extern char __tt_wp_bss_start[]  __attribute__((visibility("hidden")));
extern char __tt_wp_bss_end[]    __attribute__((visibility("hidden")));
extern void __tt_wp_sigreturn(void) __attribute__((visibility("hidden")));
__asm__(
    ".pushsection .text.wp_ctl,\"ax\",@progbits\n"
    ".p2align 4\n"
    ".globl __tt_wp_sigreturn\n.hidden __tt_wp_sigreturn\n.type __tt_wp_sigreturn,@function\n"
    "__tt_wp_sigreturn:\n"
    "    movl $15, %eax\n"
    "    syscall\n"
    ".size __tt_wp_sigreturn, . - __tt_wp_sigreturn\n"
    ".popsection\n"
);
static struct {
    struct tt_eos_map_req *active_req;
    struct nt_k_sigaction orig_sa;
    struct nt_k_sigaction orig_trap_sa;
    int armed;
    int trap_installed;
    int8_t cur_sec;
    uintptr_t last_page;
    uintptr_t last_rip;
    long last_tid;
    long step_tid;
    uint32_t step_budget;
    uint32_t step_count;
    int step_n;
    int step_orig_tf;
    uintptr_t step_page[2];
    size_t step_bit[2];
    int step_prot[2];
    uintptr_t step_prev_rip;
    uintptr_t step_prev_addr;
    uint8_t sud_allow;
    int sud_swapped;
} wp_ctl __attribute__((section(".bss.wp_ctl"), aligned(4096)));

static void nt_wp_get_ctl_bounds(uintptr_t out[4])
{
    if (!out) return;
    out[0] = (uintptr_t)__tt_wp_text_start;
    out[1] = (uintptr_t)__tt_wp_text_end;
    out[2] = (uintptr_t)__tt_wp_bss_start;
    out[3] = (uintptr_t)__tt_wp_bss_end;
}

NT_WP_CTL_ATTR
static void nt_wp_restore_sud(struct tt_eos_map_req *req)
{
    if (req && req->wp_sud_sel && __atomic_exchange_n(&wp_ctl.sud_swapped, 0, __ATOMIC_ACQ_REL)) {
        nt_raw_sc6(SYS_prctl, 59 /* PR_SET_SYSCALL_USER_DISPATCH */, 1 /* PR_SYS_DISPATCH_ON */,
                   (long)req->wp_sud_lo, (long)req->wp_sud_len, (long)(uintptr_t)req->wp_sud_sel, 0);
    }
}

NT_WP_CTL_ATTR
static void nt_wp_disarm_pages(struct tt_eos_map_req *req)
{
    if (!req || !req->wp_ranges || !req->wp_armed_bits || !req->wp_armed_words) return;
    for (int i = 0; i < req->wp_n_ranges; i++) {
        const struct tt_eos_wp_range *r = &req->wp_ranges[i];
        size_t npages = (r->hi > r->lo) ? (size_t)((r->hi - r->lo) >> 12) : 0u;
        size_t run_start = 0, run_len = 0;
        for (size_t p = 0; p < npages; p++) {
            size_t bit = (size_t)r->bit_base + p;
            size_t w = bit >> 6;
            uint64_t mask = 1ULL << (bit & 63u);
            uint64_t prev = (w < req->wp_armed_words)
                ? __atomic_fetch_and(&req->wp_armed_bits[w], ~mask, __ATOMIC_ACQ_REL)
                : 0ULL;
            if (prev & mask) {
                if (!run_len) run_start = p;
                run_len++;
            } else if (run_len) {
                nt_raw_mprotect((void *)(r->lo + (run_start << 12)), run_len << 12, r->orig_prot);
                run_len = 0;
            }
        }
        if (run_len)
            nt_raw_mprotect((void *)(r->lo + (run_start << 12)), run_len << 12, r->orig_prot);
    }
}

NT_WP_CTL_ATTR
static void nt_wp_sigtrap_handler(int sig, siginfo_t *si, void *ucv)
{
    long tid = nt_raw_sc6(SYS_gettid, 0, 0, 0, 0, 0, 0);
    int is_step_tid = (tid == __atomic_load_n(&wp_ctl.step_tid, __ATOMIC_ACQUIRE));
    int n_pend = is_step_tid ? wp_ctl.step_n : 0;
    if (n_pend > 0 && ucv && si && si->si_code == 2 /* TRAP_TRACE */) {
        ucontext_t *uc = (ucontext_t *)ucv;
        int orig_tf = wp_ctl.step_orig_tf;
        struct tt_eos_map_req *req = __atomic_load_n(&wp_ctl.active_req, __ATOMIC_ACQUIRE);
        uintptr_t pages[2] = { wp_ctl.step_page[0], wp_ctl.step_page[1] };
        size_t bits[2] = { wp_ctl.step_bit[0], wp_ctl.step_bit[1] };
        int prots[2] = { wp_ctl.step_prot[0], wp_ctl.step_prot[1] };
        wp_ctl.step_n = 0;
        wp_ctl.step_orig_tf = 0;
        if (!orig_tf)
            uc->uc_mcontext.gregs[REG_EFL] &= ~(long)0x100L;
        if (__atomic_load_n(&wp_ctl.armed, __ATOMIC_ACQUIRE) && req && req->wp_armed_bits && req->wp_armed_words) {
            for (int i = 0; i < n_pend && i < 2; i++) {
                size_t bit = bits[i];
                size_t w = bit >> 6;
                uint64_t mask = 1ULL << (bit & 63u);
                if (pages[i] && w < req->wp_armed_words) {
                    __atomic_fetch_or(&req->wp_armed_bits[w], mask, __ATOMIC_ACQ_REL);
                    if (nt_raw_mprotect((void *)pages[i], 0x1000u, PROT_NONE) != 0) {
                        __atomic_fetch_and(&req->wp_armed_bits[w], ~mask, __ATOMIC_ACQ_REL);
                    } else if (!__atomic_load_n(&wp_ctl.armed, __ATOMIC_ACQUIRE)) {
                        __atomic_fetch_and(&req->wp_armed_bits[w], ~mask, __ATOMIC_ACQ_REL);
                        nt_raw_mprotect((void *)pages[i], 0x1000u, prots[i]);
                    }
                }
            }
            uint32_t b = __atomic_load_n(&wp_ctl.step_budget, __ATOMIC_ACQUIRE);
            if (b > 0) __atomic_compare_exchange_n(&wp_ctl.step_budget, &b, b - 1u, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
            __atomic_fetch_add(&req->wp_steps_used, 1u, __ATOMIC_RELAXED);
        }
        if (!orig_tf) return;
    } else if (n_pend > 0) {
        /* Unrelated SIGTRAP (e.g. int3) while stepping: clear pending step and TF before chaining. */
        int orig_tf = wp_ctl.step_orig_tf;
        wp_ctl.step_n = 0;
        wp_ctl.step_orig_tf = 0;
        if (ucv && !orig_tf)
            ((ucontext_t *)ucv)->uc_mcontext.gregs[REG_EFL] &= ~(long)0x100L;
    }
    void (*orig_fn)(int, siginfo_t *, void *) = wp_ctl.orig_trap_sa.sa_fn;
    if ((uintptr_t)orig_fn == (uintptr_t)SIG_IGN) return;
    if ((uintptr_t)orig_fn == (uintptr_t)SIG_DFL || !orig_fn) {
        struct tt_eos_map_req *req = __atomic_load_n(&wp_ctl.active_req, __ATOMIC_ACQUIRE);
        __atomic_store_n(&wp_ctl.armed, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&wp_ctl.step_budget, 0, __ATOMIC_RELEASE);
        if (req) {
            nt_wp_disarm_pages(req);
            nt_wp_restore_sud(req);
        }
        if (__atomic_exchange_n(&wp_ctl.trap_installed, 0, __ATOMIC_ACQ_REL))
            nt_raw_rt_sigaction(SIGTRAP, &wp_ctl.orig_trap_sa, NULL, 8u);
        nt_raw_rt_sigaction(SIGSEGV, &wp_ctl.orig_sa, NULL, 8u);
        __atomic_store_n(&wp_ctl.active_req, NULL, __ATOMIC_RELEASE);
        long pid = nt_raw_sc6(SYS_getpid, 0, 0, 0, 0, 0, 0);
        nt_raw_sc6(SYS_tgkill, pid, tid, sig, 0, 0, 0);
        return;
    }
    if (wp_ctl.orig_trap_sa.sa_flags & (unsigned long)SA_SIGINFO)
        orig_fn(sig, si, ucv);
    else
        ((void (*)(int))(uintptr_t)orig_fn)(sig);
}

NT_WP_CTL_ATTR
static void nt_wp_sigsegv_handler(int sig, siginfo_t *si, void *ucv)
{
    struct tt_eos_map_req *req = __atomic_load_n(&wp_ctl.active_req, __ATOMIC_ACQUIRE);
    if (req && si && ucv && si->si_code > 0 && req->wp_ranges && req->wp_armed_bits) {
        uintptr_t fault_addr = (uintptr_t)si->si_addr;
        uintptr_t fault_page = fault_addr & ~(uintptr_t)0xFFFULL;
        const ucontext_t *uc = (const ucontext_t *)ucv;
        uintptr_t rip = (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
        uint64_t err = (uint64_t)uc->uc_mcontext.gregs[REG_ERR];
        const struct tt_eos_wp_range *hit_r = NULL;
        for (int i = 0; i < req->wp_n_ranges; i++) {
            if (fault_addr >= req->wp_ranges[i].lo && fault_addr < req->wp_ranges[i].hi) {
                hit_r = &req->wp_ranges[i];
                break;
            }
        }
        if (hit_r) {
            int can_satisfy = (!(err & 2u) || (hit_r->orig_prot & PROT_WRITE)) &&
                              (!(err & 16u) || (hit_r->orig_prot & PROT_EXEC));
            size_t bit = (size_t)hit_r->bit_base + (size_t)((fault_page - hit_r->lo) >> 12);
            size_t w = bit >> 6;
            uint64_t mask = 1ULL << (bit & 63u);
            uint64_t prev = (w < req->wp_armed_words)
                ? __atomic_fetch_and(&req->wp_armed_bits[w], ~mask, __ATOMIC_ACQ_REL)
                : 0ULL;
            int mp_ok = (nt_raw_mprotect((void *)fault_page, 0x1000u, hit_r->orig_prot) == 0);
            if (prev & mask) {
                uint32_t idx = __atomic_fetch_add(&req->wp_total_hits, 1u, __ATOMIC_RELAXED);
                int8_t sidx = wp_ctl.cur_sec;
                __atomic_fetch_add(&req->wp_phase_hits[nt_wp_phase_idx(sidx)], 1u, __ATOMIC_RELAXED);
                long tid = nt_raw_sc6(SYS_gettid, 0, 0, 0, 0, 0, 0);
                uint32_t step_idx = 0;
                if (can_satisfy && mp_ok && !(err & 16u) &&
                    __atomic_load_n(&wp_ctl.armed, __ATOMIC_ACQUIRE) &&
                    __atomic_load_n(&wp_ctl.trap_installed, __ATOMIC_ACQUIRE) &&
                    tid == __atomic_load_n(&wp_ctl.step_tid, __ATOMIC_ACQUIRE) &&
                    __atomic_load_n(&wp_ctl.step_budget, __ATOMIC_ACQUIRE) > 0) {
                    uint64_t sm = 0;
                    __builtin_memcpy(&sm, &uc->uc_sigmask, sizeof sm);
                    int trap_unblocked = !(sm & (1ULL << (SIGTRAP - 1)));
                    int same_repeat = (wp_ctl.step_n == 0 &&
                                       rip == wp_ctl.step_prev_rip &&
                                       fault_addr == wp_ctl.step_prev_addr);
                    if (trap_unblocked && !same_repeat) {
                        ucontext_t *uc_rw = (ucontext_t *)ucv;
                        if (wp_ctl.step_n == 0) {
                            wp_ctl.step_orig_tf = ((uc_rw->uc_mcontext.gregs[REG_EFL] & 0x100L) != 0);
                            wp_ctl.step_prev_rip = rip;
                            wp_ctl.step_prev_addr = fault_addr;
                        }
                        if (wp_ctl.step_n < 2) {
                            int slot = wp_ctl.step_n++;
                            wp_ctl.step_page[slot] = fault_page;
                            wp_ctl.step_bit[slot] = bit;
                            wp_ctl.step_prot[slot] = hit_r->orig_prot;
                        }
                        uc_rw->uc_mcontext.gregs[REG_EFL] |= 0x100L;
                        step_idx = ++wp_ctl.step_count;
                    } else if (wp_ctl.step_n == 0) {
                        wp_ctl.step_prev_rip = 0;
                        wp_ctl.step_prev_addr = 0;
                    }
                }
                if (req->wp_hits && idx < req->wp_max_hits) {
                    req->wp_hits[idx].fault_addr = fault_addr;
                    req->wp_hits[idx].rip = rip;
                    req->wp_hits[idx].offset = fault_addr - hit_r->tag_base;
                    req->wp_hits[idx].err_code = err;
                    req->wp_hits[idx].tag_id = hit_r->tag_id;
                    req->wp_hits[idx].sec_idx = sidx;
                    req->wp_hits[idx].step_idx = step_idx;
                }
                if (can_satisfy && mp_ok) {
                    __atomic_store_n(&wp_ctl.last_page, fault_page, __ATOMIC_RELAXED);
                    __atomic_store_n(&wp_ctl.last_rip, rip, __ATOMIC_RELAXED);
                    __atomic_store_n(&wp_ctl.last_tid, tid, __ATOMIC_RELEASE);
                    return;
                }
            } else if (can_satisfy && mp_ok) {
                long tid = nt_raw_sc6(SYS_gettid, 0, 0, 0, 0, 0, 0);
                long ptid = __atomic_load_n(&wp_ctl.last_tid, __ATOMIC_ACQUIRE);
                uintptr_t pp = __atomic_load_n(&wp_ctl.last_page, __ATOMIC_RELAXED);
                uintptr_t pr = __atomic_load_n(&wp_ctl.last_rip, __ATOMIC_RELAXED);
                if (!(ptid == tid && pp == fault_page && pr == rip)) {
                    __atomic_store_n(&wp_ctl.last_page, fault_page, __ATOMIC_RELAXED);
                    __atomic_store_n(&wp_ctl.last_rip, rip, __ATOMIC_RELAXED);
                    __atomic_store_n(&wp_ctl.last_tid, tid, __ATOMIC_RELEASE);
                    return;
                }
            }
        }
    }
    long cur_tid = nt_raw_sc6(SYS_gettid, 0, 0, 0, 0, 0, 0);
    int is_step = (cur_tid == __atomic_load_n(&wp_ctl.step_tid, __ATOMIC_ACQUIRE));
    __atomic_store_n(&wp_ctl.armed, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&wp_ctl.step_budget, 0, __ATOMIC_RELEASE);
    if (is_step) {
        int was_stepping = (wp_ctl.step_n > 0);
        int orig_tf = wp_ctl.step_orig_tf;
        wp_ctl.step_n = 0;
        wp_ctl.step_orig_tf = 0;
        if (was_stepping && !orig_tf && ucv)
            ((ucontext_t *)ucv)->uc_mcontext.gregs[REG_EFL] &= ~(long)0x100L;
    }
    if (req) {
        nt_wp_disarm_pages(req);
        nt_wp_restore_sud(req);
    }
    if (is_step && __atomic_exchange_n(&wp_ctl.trap_installed, 0, __ATOMIC_ACQ_REL))
        nt_raw_rt_sigaction(SIGTRAP, &wp_ctl.orig_trap_sa, NULL, 8u);
    nt_raw_rt_sigaction(SIGSEGV, &wp_ctl.orig_sa, NULL, 8u);
    __atomic_store_n(&wp_ctl.active_req, NULL, __ATOMIC_RELEASE);
    if (!si || si->si_code <= 0) {
        long pid = nt_raw_sc6(SYS_getpid, 0, 0, 0, 0, 0, 0);
        nt_raw_sc6(SYS_tgkill, pid, cur_tid, sig, 0, 0, 0);
    }
}

NT_WP_CTL_ATTR
static void nt_wp_arm(struct tt_eos_map_req *req, int8_t sec_idx, uintptr_t skip_lo, uintptr_t skip_hi)
{
    if (!req || !req->wp_ranges || req->wp_n_ranges <= 0 || !req->wp_armed_bits || !req->wp_armed_words)
        return;
    for (size_t w = 0; w < req->wp_armed_words; w++)
        req->wp_armed_bits[w] = ~0ULL;
    if (req->wp_total_pages & 63u)
        req->wp_armed_bits[req->wp_armed_words - 1u] = (1ULL << (req->wp_total_pages & 63u)) - 1ULL;
    wp_ctl.cur_sec = sec_idx;
    wp_ctl.orig_sa.sa_fn = NULL;
    wp_ctl.orig_sa.sa_flags = 0;
    wp_ctl.orig_sa.sa_restorer = NULL;
    wp_ctl.orig_sa.sa_mask = 0;
    if (nt_raw_rt_sigaction(SIGSEGV, NULL, &wp_ctl.orig_sa, 8u) < 0) return;
    struct nt_k_sigaction new_sa;
    new_sa.sa_fn = nt_wp_sigsegv_handler;
    new_sa.sa_flags = (unsigned long)SA_SIGINFO | 0x04000000UL /* SA_RESTORER */ | (wp_ctl.orig_sa.sa_flags & (unsigned long)SA_ONSTACK);
    new_sa.sa_restorer = __tt_wp_sigreturn;
    new_sa.sa_mask = 0;
    __atomic_store_n(&wp_ctl.last_tid, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&wp_ctl.last_page, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&wp_ctl.last_rip, 0, __ATOMIC_RELAXED);
    wp_ctl.step_n = 0;
    wp_ctl.step_orig_tf = 0;
    wp_ctl.step_count = 0;
    wp_ctl.step_prev_rip = 0;
    wp_ctl.step_prev_addr = 0;
    wp_ctl.step_budget = req->wp_step_budget;
    __atomic_store_n(&wp_ctl.step_tid, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&wp_ctl.trap_installed, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&wp_ctl.active_req, req, __ATOMIC_RELEASE);
    if (nt_raw_rt_sigaction(SIGSEGV, &new_sa, &wp_ctl.orig_sa, 8u) < 0) {
        __atomic_store_n(&wp_ctl.active_req, NULL, __ATOMIC_RELEASE);
        return;
    }
    if (req->wp_step_budget > 0) {
        uint64_t cur_mask = 0;
        if (nt_raw_sc6(SYS_rt_sigprocmask, SIG_SETMASK, 0, (long)(uintptr_t)&cur_mask, 8, 0, 0) == 0 &&
            !(cur_mask & (1ULL << (SIGTRAP - 1)))) {
            wp_ctl.orig_trap_sa.sa_fn = NULL;
            wp_ctl.orig_trap_sa.sa_flags = 0;
            wp_ctl.orig_trap_sa.sa_restorer = NULL;
            wp_ctl.orig_trap_sa.sa_mask = 0;
            if (nt_raw_rt_sigaction(SIGTRAP, NULL, &wp_ctl.orig_trap_sa, 8u) == 0) {
                struct nt_k_sigaction trap_sa;
                trap_sa.sa_fn = nt_wp_sigtrap_handler;
                trap_sa.sa_flags = (unsigned long)SA_SIGINFO | 0x04000000UL /* SA_RESTORER */ |
                                   (wp_ctl.orig_trap_sa.sa_flags & (unsigned long)SA_ONSTACK);
                trap_sa.sa_restorer = __tt_wp_sigreturn;
                trap_sa.sa_mask = 0;
                __atomic_store_n(&wp_ctl.step_tid, nt_raw_sc6(SYS_gettid, 0, 0, 0, 0, 0, 0), __ATOMIC_RELEASE);
                if (nt_raw_rt_sigaction(SIGTRAP, &trap_sa, &wp_ctl.orig_trap_sa, 8u) == 0)
                    __atomic_store_n(&wp_ctl.trap_installed, 1, __ATOMIC_RELEASE);
            }
        }
    }
    __atomic_store_n(&wp_ctl.armed, 1, __ATOMIC_RELEASE);
    /* Temporarily point kernel SUD selector away from TEB+0x340 so mprotect(TEB, PROT_NONE) never causes kernel EFAULT -> force_sig(SIGSEGV). */
    __atomic_store_n(&wp_ctl.sud_swapped, 0, __ATOMIC_RELAXED);
    if (req->wp_sud_sel) {
        wp_ctl.sud_allow = 0;
        if (nt_raw_sc6(SYS_prctl, 59 /* PR_SET_SYSCALL_USER_DISPATCH */, 1 /* PR_SYS_DISPATCH_ON */,
                       (long)req->wp_sud_lo, (long)req->wp_sud_len, (long)(uintptr_t)&wp_ctl.sud_allow, 0) == 0)
            __atomic_store_n(&wp_ctl.sud_swapped, 1, __ATOMIC_RELEASE);
    }
    uintptr_t sud_sel_pg = (req->wp_sud_sel && !__atomic_load_n(&wp_ctl.sud_swapped, __ATOMIC_ACQUIRE))
        ? ((uintptr_t)req->wp_sud_sel & ~(uintptr_t)0xFFFull) : 0;
    uintptr_t live_rsp = (uintptr_t)&new_sa;
    uintptr_t wp_t_lo = (uintptr_t)__tt_wp_text_start;
    uintptr_t wp_t_hi = (uintptr_t)__tt_wp_text_end;
    uintptr_t wp_b_lo = (uintptr_t)__tt_wp_bss_start;
    uintptr_t wp_b_hi = (uintptr_t)__tt_wp_bss_end;
    int pidx = nt_wp_phase_idx(sec_idx);
    uint64_t armed_mask = 0;
    uint32_t tag_mask = 0;
    for (int i = 0; i < req->wp_n_ranges; i++) {
        if (!__atomic_load_n(&wp_ctl.armed, __ATOMIC_ACQUIRE)) break;
        const struct tt_eos_wp_range *r = &req->wp_ranges[i];
        if (r->hi <= r->lo) continue;
        int skipped = (skip_hi > skip_lo && r->lo < skip_hi && r->hi > skip_lo) ||
                      (r->tag_id == 11u && req->base && sec_idx == -1) ||
                      (r->tag_id == 11u && req->base && sec_idx >= 0 && r->lo != (uintptr_t)req->base);
        if (skipped) {
            size_t npages = (size_t)((r->hi - r->lo) >> 12);
            for (size_t p = 0; p < npages; p++) {
                size_t bit = (size_t)r->bit_base + p;
                size_t w = bit >> 6;
                if (w < req->wp_armed_words)
                    __atomic_fetch_and(&req->wp_armed_bits[w], ~(1ULL << (bit & 63u)), __ATOMIC_RELAXED);
            }
            continue;
        }
        uintptr_t guard_hi = (r->hi <= UINTPTR_MAX - 0x10000u) ? (r->hi + 0x10000u) : UINTPTR_MAX;
        /* Never protect active stack / altstack headroom or our own .text.wp_ctl / .bss.wp_ctl. */
        int unsafe = (live_rsp >= r->lo && live_rsp < guard_hi) ||
                     (r->lo < wp_b_hi && r->hi > wp_b_lo) ||
                     (r->lo < wp_t_hi && r->hi > wp_t_lo) ||
                     (sud_sel_pg && sud_sel_pg >= r->lo && sud_sel_pg < r->hi);
        if (unsafe || nt_raw_mprotect((void *)r->lo, (size_t)(r->hi - r->lo), PROT_NONE) != 0) {
            size_t npages = (size_t)((r->hi - r->lo) >> 12);
            for (size_t p = 0; p < npages; p++) {
                size_t bit = (size_t)r->bit_base + p;
                size_t w = bit >> 6;
                if (w < req->wp_armed_words)
                    __atomic_fetch_and(&req->wp_armed_bits[w], ~(1ULL << (bit & 63u)), __ATOMIC_RELAXED);
            }
            req->wp_phase_fails[pidx]++;
        } else if (!__atomic_load_n(&wp_ctl.armed, __ATOMIC_ACQUIRE)) {
            nt_raw_mprotect((void *)r->lo, (size_t)(r->hi - r->lo), r->orig_prot);
            break;
        } else {
            if (i < 64) armed_mask |= (1ULL << i);
            if (r->tag_id < 32u) tag_mask |= (1u << r->tag_id);
        }
    }
    req->wp_phase_armed[pidx] |= armed_mask;
    req->wp_phase_tags[pidx] |= tag_mask;
}

NT_WP_CTL_ATTR
static void nt_wp_disarm(struct tt_eos_map_req *req)
{
    int was_armed = __atomic_exchange_n(&wp_ctl.armed, 0, __ATOMIC_ACQ_REL);
    wp_ctl.step_n = 0;
    wp_ctl.step_orig_tf = 0;
    __atomic_store_n(&wp_ctl.step_budget, 0, __ATOMIC_RELEASE);
    if (was_armed) {
        nt_wp_disarm_pages(req);
        nt_wp_restore_sud(req);
        nt_raw_rt_sigaction(SIGSEGV, &wp_ctl.orig_sa, NULL, 8u);
        __atomic_store_n(&wp_ctl.active_req, NULL, __ATOMIC_RELEASE);
    }
    if (__atomic_exchange_n(&wp_ctl.trap_installed, 0, __ATOMIC_ACQ_REL))
        nt_raw_rt_sigaction(SIGTRAP, &wp_ctl.orig_trap_sa, NULL, 8u);
    __atomic_store_n(&wp_ctl.step_tid, 0, __ATOMIC_RELEASE);
}

NT_WP_CTL_ATTR
static void nt_wp_update_self_prot(struct tt_eos_map_req *req, uintptr_t lo, uintptr_t hi, int new_prot)
{
    if (!req || !req->wp_ranges) return;
    for (int i = 0; i < req->wp_n_ranges; i++) {
        struct tt_eos_wp_range *r = &req->wp_ranges[i];
        if (r->tag_id == 11u && r->lo >= lo && r->hi <= hi)
            r->orig_prot = new_prot;
    }
}
static ssize_t nt_raw_pread_eintr(int fd, void *buf, size_t len, off_t off)
{
    long r;
    do {
        r = nt_raw_sc6(SYS_pread64, fd, (long)(uintptr_t)buf, (long)len, (long)off, 0, 0);
    } while (r == -EINTR);
    return (r < 0 && r >= -4095) ? -1 : (ssize_t)r;
}
__attribute__((optimize("no-tree-loop-distribute-patterns")))
static void nt_memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n >= 8u) {
        uint64_t v;
        __builtin_memcpy(&v, s, 8u);
        __builtin_memcpy(d, &v, 8u);
        d += 8u; s += 8u; n -= 8u;
    }
    while (n--) *d++ = *s++;
}
__attribute__((optimize("no-tree-loop-distribute-patterns")))
static int nt_memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *p = (const uint8_t *)a, *q = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++)
        if (p[i] != q[i]) return (int)p[i] - (int)q[i];
    return 0;
}
__attribute__((optimize("no-tree-loop-distribute-patterns")))
static size_t nt_strlen(const char *s)
{
    size_t n = 0;
    while (s[n]) n++;
    return n;
}
static int nt_ascii_ieq(const char *a, const char *b)
{
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a++, cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + 32u);
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + 32u);
        if (ca != cb) return 0;
    }
    return *a == *b;
}
static int nt_restore_anon(const struct tt_eos_map_req *req, size_t rva, size_t len, int force_anon)
{
    if (!len) return 0;
    uint8_t *dst = req->base + rva;
    int rw_ok = (!force_anon && nt_raw_mprotect(dst, len, PROT_READ | PROT_WRITE) == 0);
    if (!rw_ok)
        rw_ok = (nt_raw_mmap(dst, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == (void *)dst);
    if (!rw_ok) return 0;
    size_t done = 0;
    while (done < len) {
        ssize_t r = nt_raw_pread_eintr(req->fd, dst + done, len - done, (off_t)(rva + done));
        if (r <= 0) break;
        done += (size_t)r;
    }
    return done == len;
}
static void nt_restore_eat(const struct tt_eos_map_req *req)
{
    if (!req->restore_eat_name) return;
    uint32_t name_rva = 0;
    /* offsetof(IMAGE_EXPORT_DIRECTORY, Name) == 12 */
    nt_memcpy(&name_rva, req->base + req->dir_rva + 12u, sizeof name_rva);
    size_t nlen = nt_strlen(req->restore_eat_name) + 1u;
    if (name_rva >= req->dir_rva && name_rva <= req->dir_end &&
        nlen <= (size_t)(req->dir_end - name_rva) &&
        nt_memcmp(req->base + name_rva, req->restore_eat_name, nlen) != 0 &&
        nt_ascii_ieq((const char *)(req->base + name_rva), req->restore_eat_name))
        nt_memcpy(req->base + name_rva, req->restore_eat_name, nlen);
}
static void nt_restore_saved_pages(const struct tt_eos_map_req *req)
{
    for (size_t i = 0; i < req->n_saved_pages; i++) {
        uint8_t *at = req->base + req->saved_pages[i].rva;
        if (nt_raw_mprotect(at, 0x1000u, PROT_READ | PROT_WRITE) == 0) {
            nt_memcpy(at, req->saved_pages[i].bytes, 0x1000u);
            __builtin___clear_cache((char *)at, (char *)at + 0x1000u);
            nt_raw_mprotect(at, 0x1000u, PROT_READ | PROT_EXEC);
        }
    }
}
__attribute__((used, noinline, noclone, section(".text.wp_ctl"), optimize("no-optimize-sibling-calls")))
static NTSTATUS map_pe_header(struct tt_eos_map_req *req) __asm__("map_pe_header");
static NTSTATUS map_pe_header(struct tt_eos_map_req *req)
{
    if (req->op == 1) {
        uint64_t wp_t0 = 0;
        if (req->watchpoint_diag) {
            uintptr_t slo = (uintptr_t)req->op_addr;
            uintptr_t shi = (req->op_len <= UINTPTR_MAX - slo) ? (slo + req->op_len) : UINTPTR_MAX;
            nt_wp_arm(req, -1, slo, shi);
            wp_t0 = nt_raw_clock_ns();
        }
        void *r = mmap(req->op_addr, req->op_len, req->op_prot, req->op_flags, req->fd, req->op_off);
        if (req->watchpoint_diag) {
            uint64_t wp_t1 = nt_raw_clock_ns();
            if (wp_t0 && wp_t1 >= wp_t0) req->wp_phase_dur_ns[0] += wp_t1 - wp_t0;
            nt_wp_disarm(req);
        }
        __asm__ __volatile__("" : "+r"(r) :: "memory");
        req->mmap_ret = r;
        req->err_out = (r == MAP_FAILED) ? errno : 0;
        req->ok = (r != MAP_FAILED);
        return req->ok ? 0u : 0xC0000001u;
    }
    if (req->op == 2) {
        int r = mprotect(req->op_addr, req->op_len, req->op_prot);
        __asm__ __volatile__("" : "+r"(r) :: "memory");
        req->err_out = (r != 0) ? errno : 0;
        req->ok = (r == 0);
        return req->ok ? 0u : 0xC0000001u;
    }
    uint8_t *const base = req->base;
    uint8_t *const p_hdr = base;
    uint8_t *const p_txt = base + req->txt_rva;
    uint8_t *const p_ro  = base + req->ro_rva;
    const size_t map_len = req->map_len;
    const size_t txt_len = req->txt_len;
    const size_t ro_len  = req->ro_len;
    const size_t data_len = req->data_len;

    if (req->do_reserve) {
        size_t res_len = req->saved_data ? req->total_size : map_len;
        int unmapped = (nt_raw_munmap(base, res_len) == 0);
        void *res_p = mmap(base, res_len, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | (unmapped ? MAP_FIXED_NOREPLACE : MAP_FIXED), -1, 0);
        if (res_p != base) {
            int e = (res_p == MAP_FAILED) ? errno : EEXIST;
            if (res_p != MAP_FAILED) nt_raw_munmap(res_p, res_len);
            if (unmapped && e == EEXIST) {
                res_p = mmap(base, res_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                if (res_p != base) {
                    e = (res_p == MAP_FAILED) ? errno : EEXIST;
                    if (res_p != MAP_FAILED) nt_raw_munmap(res_p, res_len);
                }
            }
            if (res_p != base) {
                req->err_out = e;
                if (nt_raw_mmap(base, res_len, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == (void *)base) {
                    if (req->saved_data) nt_memcpy(base + map_len, req->saved_data, data_len);
                    nt_memcpy(p_hdr, req->hdr, 0x1000u);
                    nt_raw_mprotect(p_hdr, 0x1000u, PROT_READ);
                    if (nt_restore_anon(req, req->txt_rva, map_len - req->txt_rva, 0)) {
                        if (req->iat_lo && req->iat_vals && req->iat_bytes)
                            nt_memcpy(base + req->iat_lo, req->iat_vals, req->iat_bytes);
                        nt_restore_eat(req);
                        if (req->n_saved_pages) nt_restore_saved_pages(req);
                        nt_raw_mprotect(p_ro, ro_len, PROT_READ);
                        nt_raw_mprotect(p_txt, txt_len, PROT_READ | PROT_EXEC);
                    }
                }
                req->ok = 0;
                return 0xC0000001u;
            }
        }
        if (req->saved_data) nt_memcpy(base + map_len, req->saved_data, data_len);
    }

    uint64_t wp_t0 = 0;
    if (req->watchpoint_diag) {
        nt_wp_arm(req, -1, (uintptr_t)p_hdr, (uintptr_t)p_hdr + 0x1000u);
        wp_t0 = nt_raw_clock_ns();
    }
    void *hp = mmap(p_hdr, 0x1000u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, req->fd, 0);
    if (req->watchpoint_diag) {
        uint64_t wp_t1 = nt_raw_clock_ns();
        if (wp_t0 && wp_t1 >= wp_t0) req->wp_phase_dur_ns[0] += wp_t1 - wp_t0;
        nt_wp_disarm(req);
    }
    if (hp != p_hdr) {
        int e = (hp == MAP_FAILED) ? errno : EIO;
        if (hp != MAP_FAILED) nt_raw_munmap(hp, 0x1000u);
        req->err_out = e;
        int hdr_ok = (req->do_reserve && nt_raw_mprotect(p_hdr, 0x1000u, PROT_READ | PROT_WRITE) == 0) ||
                     (nt_raw_mmap(p_hdr, 0x1000u, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == (void *)p_hdr);
        if (hdr_ok) {
            nt_memcpy(p_hdr, req->hdr, 0x1000u);
            nt_raw_mprotect(p_hdr, 0x1000u, PROT_READ);
        }
        if (req->do_reserve && nt_restore_anon(req, req->txt_rva, map_len - req->txt_rva, 0)) {
            if (req->iat_lo && req->iat_vals && req->iat_bytes)
                nt_memcpy(base + req->iat_lo, req->iat_vals, req->iat_bytes);
            nt_restore_eat(req);
            if (req->n_saved_pages) nt_restore_saved_pages(req);
            nt_raw_mprotect(p_ro, ro_len, PROT_READ);
            nt_raw_mprotect(p_txt, txt_len, PROT_READ | PROT_EXEC);
        }
        req->ok = 0;
        return 0xC0000001u;
    }

    for (int i = 0; i < req->nsecs; i++) {
        const struct tt_eos_map_sec *s = &req->secs[i];
        uint64_t sec_t0 = 0;
        if (req->watchpoint_diag >= 2) {
            nt_wp_arm(req, (int8_t)i, (uintptr_t)(base + s->rva), (uintptr_t)(base + s->rva + s->len));
            sec_t0 = nt_raw_clock_ns();
        }
        void *sp = mmap(base + s->rva, s->len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, req->fd, (off_t)s->rva);
        if (req->watchpoint_diag >= 2) {
            uint64_t sec_t1 = nt_raw_clock_ns();
            if (sec_t0 && sec_t1 >= sec_t0) req->wp_phase_dur_ns[1] += sec_t1 - sec_t0;
            nt_wp_disarm(req);
        }
        if (sp != base + s->rva) {
            int e = (sp == MAP_FAILED) ? errno : EIO;
            if (sp != MAP_FAILED) nt_raw_munmap(sp, s->len);
            req->err_out = e;
            if (s->is_data) {
                if (nt_raw_mmap(base + map_len, data_len, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == (void *)(base + map_len))
                    nt_memcpy(base + map_len, req->saved_data, data_len);
                if (req->iat_lo && req->iat_vals && req->iat_bytes)
                    nt_memcpy(base + req->iat_lo, req->iat_vals, req->iat_bytes);
                nt_restore_eat(req);
                nt_memcpy(p_hdr, req->hdr, 0x1000u);
                if (req->n_saved_pages) nt_restore_saved_pages(req);
                nt_raw_mprotect(p_hdr, 0x1000u, PROT_READ);
                nt_raw_mprotect(p_ro, ro_len, PROT_READ);
                if (mprotect(p_txt, txt_len, PROT_READ | PROT_EXEC) != 0) {
                    if (nt_restore_anon(req, req->txt_rva, txt_len, 1)) {
                        if (req->n_saved_pages) nt_restore_saved_pages(req);
                        mprotect(p_txt, txt_len, PROT_READ | PROT_EXEC);
                    }
                }
                req->ok = 0;
                return 0xC0000001u;
            }
            nt_memcpy(p_hdr, req->hdr, 0x1000u);
            nt_raw_mprotect(p_hdr, 0x1000u, PROT_READ);
            int cur_ok = nt_restore_anon(req, s->rva, s->len, 1);
            size_t tail_rva = (size_t)s->rva + s->len;
            int has_tail = req->do_reserve && tail_rva < map_len;
            int tail_ok = has_tail && nt_restore_anon(req, tail_rva, map_len - tail_rva, 0);
            int rdata_rw = (i >= 2) || (i == 1 && cur_ok) || (i == 0 && tail_ok);
            if (rdata_rw && req->iat_lo && req->iat_vals && req->iat_bytes)
                nt_memcpy(base + req->iat_lo, req->iat_vals, req->iat_bytes);
            if (rdata_rw) nt_restore_eat(req);
            for (int j = 1; j < i; j++) nt_raw_mprotect(base + req->secs[j].rva, req->secs[j].len, PROT_READ);
            if (i >= 1 && cur_ok) nt_raw_mprotect(base + s->rva, s->len, PROT_READ);
            if (tail_ok) nt_raw_mprotect(base + tail_rva, map_len - tail_rva, PROT_READ);
            if (i > 0 || cur_ok) {
                if (req->n_saved_pages) nt_restore_saved_pages(req);
                if (mprotect(p_txt, txt_len, PROT_READ | PROT_EXEC) != 0) {
                    if (nt_restore_anon(req, req->txt_rva, txt_len, 1)) {
                        if (req->n_saved_pages) nt_restore_saved_pages(req);
                        mprotect(p_txt, txt_len, PROT_READ | PROT_EXEC);
                    }
                }
            }
            req->ok = 0;
            return 0xC0000001u;
        }
        if (s->is_data && req->saved_data) nt_memcpy(base + map_len, req->saved_data, data_len);
    }

    if (req->iat_lo && req->iat_vals && req->iat_bytes)
        nt_memcpy(base + req->iat_lo, req->iat_vals, req->iat_bytes);
    nt_restore_eat(req);
    if (nt_memcmp(p_hdr, req->hdr, 0x1000u) != 0) nt_memcpy(p_hdr, req->hdr, 0x1000u);
    if (req->n_saved_pages) nt_restore_saved_pages(req);

    uint64_t mp_t0 = 0;
    if (req->watchpoint_diag) {
        nt_wp_arm(req, -3, (uintptr_t)p_hdr, (uintptr_t)p_hdr + 0x1000u);
        mp_t0 = nt_raw_clock_ns();
    }
    int hdr_mp_rc = mprotect(p_hdr, 0x1000u, PROT_READ);
    if (req->watchpoint_diag) {
        uint64_t mp_t1 = nt_raw_clock_ns();
        if (mp_t0 && mp_t1 >= mp_t0) req->wp_phase_dur_ns[3] += mp_t1 - mp_t0;
        nt_wp_disarm(req);
        if (hdr_mp_rc == 0)
            nt_wp_update_self_prot(req, (uintptr_t)p_hdr, (uintptr_t)p_hdr + 0x1000u, PROT_READ);
    }
    int txt_ok = 1;
    mp_t0 = 0;
    if (req->watchpoint_diag) {
        nt_wp_arm(req, -2, (uintptr_t)p_txt, (uintptr_t)p_txt + txt_len);
        mp_t0 = nt_raw_clock_ns();
    }
    int mp_rc = mprotect(p_txt, txt_len, PROT_READ | PROT_EXEC);
    if (req->watchpoint_diag) {
        uint64_t mp_t1 = nt_raw_clock_ns();
        if (mp_t0 && mp_t1 >= mp_t0) req->wp_phase_dur_ns[2] += mp_t1 - mp_t0;
        nt_wp_disarm(req);
    }
    if (mp_rc != 0) {
        req->err_out = errno;
        if (nt_restore_anon(req, req->txt_rva, txt_len, 1)) {
            if (req->n_saved_pages) nt_restore_saved_pages(req);
            mprotect(p_txt, txt_len, PROT_READ | PROT_EXEC);
        }
        txt_ok = 0;
    }
    if (data_len) {
        mp_t0 = 0;
        if (req->watchpoint_diag) {
            nt_wp_arm(req, -4, (uintptr_t)(base + map_len), (uintptr_t)(base + map_len + data_len));
            mp_t0 = nt_raw_clock_ns();
        }
        (void)mprotect(base + map_len, data_len, PROT_READ | PROT_WRITE);
        if (req->watchpoint_diag) {
            uint64_t mp_t1 = nt_raw_clock_ns();
            if (mp_t0 && mp_t1 >= mp_t0) req->wp_phase_dur_ns[4] += mp_t1 - mp_t0;
            nt_wp_disarm(req);
        }
    }
    for (int i = 0; i < req->nsecs; i++) {
        if (req->secs[i].prot == PROT_READ) {
            uintptr_t slo = (uintptr_t)(base + req->secs[i].rva);
            uintptr_t shi = slo + (size_t)req->secs[i].len;
            mp_t0 = 0;
            if (req->watchpoint_diag) {
                nt_wp_arm(req, -4, slo, shi);
                mp_t0 = nt_raw_clock_ns();
            }
            int ro_rc = mprotect((void *)slo, (size_t)req->secs[i].len, PROT_READ);
            if (req->watchpoint_diag) {
                uint64_t mp_t1 = nt_raw_clock_ns();
                if (mp_t0 && mp_t1 >= mp_t0) req->wp_phase_dur_ns[4] += mp_t1 - mp_t0;
                nt_wp_disarm(req);
                if (ro_rc == 0) nt_wp_update_self_prot(req, slo, shi, PROT_READ);
            }
        }
    }
    req->ok = txt_ok;
    NTSTATUS st = txt_ok ? 0u : 0xC0000001u;
    __asm__ __volatile__("" : "+r"(st) :: "memory");
    return st;
}
__attribute__((used, noinline, noclone, optimize("no-optimize-sibling-calls")))
static NTSTATUS map_image_into_view(struct tt_eos_map_req *req) __asm__("map_image_into_view");
static NTSTATUS map_image_into_view(struct tt_eos_map_req *req)
{
    if (!req) return 0xC000000Du;
    req->executed = 1;
    if (req->pre_mmap_diag) req->pre_mmap_diag(req->diag_teb);
    NTSTATUS st = map_pe_header(req);
    __asm__ __volatile__("" : "+r"(st) :: "memory");
    return st;
}
__asm__(
    ".pushsection .text\n"
    ".p2align 12\n"
#define TT_SYSCALL(n, name, a) \
    ".p2align 4\n" \
    ".globl " #name "\n" \
    ".type " #name ",@function\n" \
    ".globl __tt_nt_stub_" #name "\n" \
    ".hidden __tt_nt_stub_" #name "\n" \
    #name ":\n" \
    "__tt_nt_stub_" #name ":\n" \
    ".ifc " #name ",NtMapViewOfSection\n" \
    "    cmpb $0, __tt_eos_map_active(%rip)\n" \
    "    jne 1f\n" \
    "0:\n" \
    ".endif\n" \
    "    movl $" #n ", %eax\n" \
    "    jmp __tt_nt_svc_common\n" \
    ".ifc " #name ",NtMapViewOfSection\n" \
    "1:\n" \
    "    .cfi_startproc\n" \
    "    movabsq $0x5454454F534D4150, %rax\n" \
    "    cmpq %rax, %rcx\n" \
    "    jne 0b\n" \
    "    leaq __tt_sc_call_ret(%rip), %rax\n" \
    "    cmpq (%rsp), %rax\n" \
    "    jne 0b\n" \
    "    pushq %rbp\n" \
    "    .cfi_def_cfa_offset 16\n" \
    "    .cfi_offset %rbp, -16\n" \
    "    movq %rsp, %rbp\n" \
    "    .cfi_def_cfa_register %rbp\n" \
    "    movq __tt_eos_map_req_ptr(%rip), %rdi\n" \
    "    callq map_image_into_view\n" \
    "    popq %rbp\n" \
    "    .cfi_def_cfa %rsp, 8\n" \
    "    ret\n" \
    "    .cfi_endproc\n" \
    ".endif\n" \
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
/* KeServiceDescriptorTable lives in RW .data (matching Proton 11.0); page-align .data strictly after .got.plt
 * so 100% of .data (and regular .bss before .bss.wp_ctl) is watchable as 13=so_data without touching .got.plt. */
__attribute__((used, section(".data"), aligned(4096))) static tt_wine_sdt_t __tt_wine_sdt[4] = {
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
static void *__tt_get_syscall_table(void) { return (void *)__tt_wine_sdt; }
unsigned int KeAddSystemServiceTable(void *f, void *c, unsigned int lim, void *a, unsigned int idx);
static void __tt_register_win32u_sdt(void)
{
    KeAddSystemServiceTable((void *)w32_service_table, NULL, TT_W32_NW32, (void *)__tt_w32_arg_table, 1u);
}
static void __tt_init_syscall_tables(void *const *host_nt, uint32_t nt_cnt, void *const *host_w32, uint32_t w32_cnt,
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
static void __tt_set_diag_enabled(int on)
{
    __atomic_store_n(&__tt_diag_enabled, on ? (uint8_t)1 : (uint8_t)0, __ATOMIC_RELEASE);
}
static void __tt_get_ucall_sites(void *out[3])
{
    if (!out) return;
    out[0] = (void *)__tt_ucall_call_site;
    out[1] = (void *)__tt_ucall_call_ret;
    out[2] = (void *)__tt_ucall_fallback;
}
static void __tt_set_syscall_dispatcher(void *fn)
{
    if (fn) __atomic_store_n(&__tt_syscall_dispatch_target, fn, __ATOMIC_RELEASE);
}
__asm__(
    ".macro tt_load_fstep reg32\n"
    "    movl 0x328(%r13), \\reg32\n"
    "    testl $0x3f, \\reg32\n"
    "    jnz 99f\n"
    "    cmpl $0x300, \\reg32\n"
    "    jb 99f\n"
    "    cmpl $0x1000, \\reg32\n"
    "    jbe 98f\n"
    "99: movl $0x300, \\reg32\n"
    "98:\n"
    ".endm\n"
    ".pushsection .text\n"
    ".p2align 4\n"
    ".globl __wine_syscall_dispatcher\n"
    ".type __wine_syscall_dispatcher,@function\n"
    "__wine_syscall_dispatcher:\n"
    "    .cfi_startproc\n"
    "    .cfi_def_cfa_offset 16\n"
    "    movq %gs:0x378, %rcx\n"
    "    popq 0x70(%rcx)\n"
    "    .cfi_def_cfa_offset 8\n"
    "    pushfq\n"
    "    .cfi_adjust_cfa_offset 8\n"
    "    popq 0x80(%rcx)\n"
    "    .cfi_adjust_cfa_offset -8\n"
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
    "    .cfi_escape 0x0f,0x06,0x77,0x88,0x01,0x06,0x23,0x08\n"
    "    movq %rsp, %r14\n"
    "    .cfi_escape 0x0f,0x06,0x7e,0x88,0x01,0x06,0x23,0x08\n"
    "    .cfi_escape 0x10,3,2,0x7e,0x08\n"
    "    .cfi_escape 0x10,4,2,0x7e,0x20\n"
    "    .cfi_escape 0x10,5,2,0x7e,0x28\n"
    "    .cfi_escape 0x10,6,3,0x7e,0x98,0x01\n"
    "    .cfi_escape 0x10,12,3,0x7e,0xd0,0x00\n"
    "    .cfi_escape 0x10,13,3,0x7e,0xd8,0x00\n"
    "    .cfi_escape 0x10,14,3,0x7e,0xe0,0x00\n"
    "    .cfi_escape 0x10,15,3,0x7e,0xe8,0x00\n"
    "    .cfi_escape 0x10,23,3,0x7e,0xc0,0x03\n"
    "    .cfi_escape 0x10,24,3,0x7e,0xd0,0x03\n"
    "    .cfi_escape 0x10,25,3,0x7e,0xe0,0x03\n"
    "    .cfi_escape 0x10,26,3,0x7e,0xf0,0x03\n"
    "    .cfi_escape 0x10,27,3,0x7e,0x80,0x04\n"
    "    .cfi_escape 0x10,28,3,0x7e,0x90,0x04\n"
    "    .cfi_escape 0x10,29,3,0x7e,0xa0,0x04\n"
    "    .cfi_escape 0x10,30,3,0x7e,0xb0,0x04\n"
    "    .cfi_escape 0x10,31,3,0x7e,0xc0,0x04\n"
    "    .cfi_escape 0x10,32,3,0x7e,0xd0,0x04\n"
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
    "    .cfi_remember_state\n"
    "    .cfi_def_cfa %r15, 8\n"
    "    movl $0x10000, 0xb4(%r14)\n"
    "    tt_load_fstep %eax\n"
    "    movq %r14, %r12\n"
    "    subq %rax, %r12\n"
    "    movq %r12, 0x378(%r13)\n"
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
    "    movq %rcx, %rax\n"
    "    leaq 0x28(%r15), %rsi\n"
    "    leaq 0x20(%rsp), %rdi\n"
    "    movl %ebx, %ecx\n"
    "    shrl $3, %ecx\n"
    "    cld\n"
    "    rep movsq\n"
    "    movq %rax, %rcx\n"
    "3:  callq *%r11\n"
    "    movq %gs:0x30, %r13\n"
    "    movl $0, 0xb4(%r14)\n"
    "    cmpq %r12, 0x378(%r13)\n"
    "    jne 4f\n"
    "    movq %r14, 0x378(%r13)\n"
    "4:  movq %r15, %rsp\n"
    "    .cfi_def_cfa %rsp, 8\n"
    "    ret\n"
    ".Lsvc_instr:\n"
    "    .cfi_restore_state\n"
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
static void __tt_set_unix_call_dispatcher(void *fn)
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
    "    .cfi_def_cfa_offset 0\n"
    "    .cfi_escape 0x10,16,3,0x72,0xf0,0x00\n"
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
    "    .cfi_escape 0x0f,0x04,0x7e,0x88,0x01,0x06\n"
    "    .cfi_escape 0x10,16,3,0x7e,0xf0,0x00\n"
    "    .cfi_escape 0x10,3,2,0x7e,0x08\n"
    "    .cfi_escape 0x10,4,2,0x7e,0x20\n"
    "    .cfi_escape 0x10,5,2,0x7e,0x28\n"
    "    .cfi_escape 0x10,6,3,0x7e,0x98,0x01\n"
    "    .cfi_escape 0x10,12,3,0x7e,0xd0,0x00\n"
    "    .cfi_escape 0x10,13,3,0x7e,0xd8,0x00\n"
    "    .cfi_escape 0x10,14,3,0x7e,0xe0,0x00\n"
    "    .cfi_escape 0x10,15,3,0x7e,0xe8,0x00\n"
    "    .cfi_escape 0x10,23,3,0x7e,0xc0,0x03\n"
    "    .cfi_escape 0x10,24,3,0x7e,0xd0,0x03\n"
    "    .cfi_escape 0x10,25,3,0x7e,0xe0,0x03\n"
    "    .cfi_escape 0x10,26,3,0x7e,0xf0,0x03\n"
    "    .cfi_escape 0x10,27,3,0x7e,0x80,0x04\n"
    "    .cfi_escape 0x10,28,3,0x7e,0x90,0x04\n"
    "    .cfi_escape 0x10,29,3,0x7e,0xa0,0x04\n"
    "    .cfi_escape 0x10,30,3,0x7e,0xb0,0x04\n"
    "    .cfi_escape 0x10,31,3,0x7e,0xc0,0x04\n"
    "    .cfi_escape 0x10,32,3,0x7e,0xd0,0x04\n"
    "    tt_load_fstep %eax\n"
    "    subq %rax, %rcx\n"
    "    movq %rcx, %r15\n"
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
    "    cmpq %r15, 0x378(%r13)\n"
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
    "    cmpq %r15, 0x378(%r13)\n"
    "    jne 6f\n"
    "    movq %r14, 0x378(%r13)\n"
    "6:  movb $1, 0x340(%r13)\n"
    "    ldmxcsr 0xd8(%r14)\n"
    "    movq 0x28(%r14), %rdi\n"
    "    movq 0x68(%r14), %r15\n"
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
    ".purgem tt_load_fstep\n"
);
static void uninit_sig_handler(int sig, siginfo_t *si, void *ucv) { (void)sig; (void)si; (void)ucv; }
__attribute__((used, visibility("hidden"))) void *__tt_sig_targets[8] = {
    (void *)uninit_sig_handler, (void *)uninit_sig_handler, (void *)uninit_sig_handler,
    (void *)uninit_sig_handler, (void *)uninit_sig_handler, (void *)uninit_sig_handler,
    (void *)uninit_sig_handler, (void *)uninit_sig_handler
};
static void __tt_set_sig_handler(int slot, void *fn)
{
    if (slot >= 0 && slot < 8 && fn) __atomic_store_n(&__tt_sig_targets[slot], fn, __ATOMIC_RELEASE);
}
static void __tt_set_sigsys_handler(void *fn) { __tt_set_sig_handler(0, fn); }
extern char __tt_ntdll_sigsys_trampoline[]   __attribute__((visibility("hidden")));
extern char __tt_ntdll_sigfault_trampoline[] __attribute__((visibility("hidden")));
extern char __tt_ntdll_sigtrap_trampoline[]  __attribute__((visibility("hidden")));
extern char __tt_ntdll_sigctrl_trampoline[]  __attribute__((visibility("hidden")));
extern char __tt_ntdll_sigusr1_trampoline[]  __attribute__((visibility("hidden")));
extern char __tt_ntdll_sigquit_trampoline[]  __attribute__((visibility("hidden")));
extern char __tt_ntdll_sigfpe_trampoline[]   __attribute__((visibility("hidden")));
extern char __tt_ntdll_sigabrt_trampoline[]  __attribute__((visibility("hidden")));
#define TT_SIG_TRAMP(sym, off) \
    ".p2align 4\n" \
    ".globl " #sym "\n" \
    ".hidden " #sym "\n" \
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
static void __tt_set_ntdll_unix_call(void *fn)
{
    if (fn) __atomic_store_n(&__tt_ntdll_ucall_target, fn, __ATOMIC_RELEASE);
}
static void __tt_ntdll_get_counters(uint64_t out[4])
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
void __wine_main(int argc, char **argv, char **envp)
{
    if (argc == TT_NTDLL_BRIDGE_MAGIC && argv && (uintptr_t)envp == TT_NTDLL_BRIDGE_MAGIC2) {
        struct tt_ntdll_bridge *b = (struct tt_ntdll_bridge *)(void *)argv;
        if (b->size == sizeof(*b)) {
            b->nt_mmap = __tt_ntdll_mmap;
            b->nt_mprotect = __tt_ntdll_mprotect;
            b->nt_munmap = __tt_ntdll_munmap;
            b->nt_sigprocmask = __tt_ntdll_sigprocmask;
            b->nt_sigaltstack = __tt_ntdll_sigaltstack;
            b->nt_prctl = __tt_ntdll_prctl;
            b->nt_sigaction = __tt_ntdll_sigaction;
            b->get_counters = __tt_ntdll_get_counters;
            b->set_ntdll_unix_call = __tt_set_ntdll_unix_call;
#ifdef __x86_64__
            b->set_diag_enabled = __tt_set_diag_enabled;
            b->nt_arch_prctl = __tt_ntdll_arch_prctl;
            b->nt_rt_sigaction = __tt_ntdll_rt_sigaction;
            b->set_sigsys_handler = __tt_set_sigsys_handler;
            b->set_sig_handler = __tt_set_sig_handler;
            b->get_ucall_sites = __tt_get_ucall_sites;
            b->init_syscall_tables = __tt_init_syscall_tables;
            b->register_win32u_sdt = __tt_register_win32u_sdt;
            b->get_syscall_table = __tt_get_syscall_table;
            b->set_syscall_dispatcher = __tt_set_syscall_dispatcher;
            b->set_unix_call_dispatcher = __tt_set_unix_call_dispatcher;
            b->set_eos_map_req = __tt_set_eos_map_req;
            b->eos_map_image = map_image_into_view;
            b->get_wp_ctl_bounds = nt_wp_get_ctl_bounds;
            b->wp_arm_ext = nt_wp_arm;
            b->wp_disarm_ext = nt_wp_disarm;
            b->sig_trampolines[0] = (void *)__tt_ntdll_sigsys_trampoline;
            b->sig_trampolines[1] = (void *)__tt_ntdll_sigfault_trampoline;
            b->sig_trampolines[2] = (void *)__tt_ntdll_sigtrap_trampoline;
            b->sig_trampolines[3] = (void *)__tt_ntdll_sigctrl_trampoline;
            b->sig_trampolines[4] = (void *)__tt_ntdll_sigusr1_trampoline;
            b->sig_trampolines[5] = (void *)__tt_ntdll_sigquit_trampoline;
            b->sig_trampolines[6] = (void *)__tt_ntdll_sigfpe_trampoline;
            b->sig_trampolines[7] = (void *)__tt_ntdll_sigabrt_trampoline;
#else
            b->set_diag_enabled = NULL;
#endif
            b->ok = 1u;
        }
    }
}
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
