/* sig_entry.h: how a signal handler of Titania's starts.
 *
 * The host's thread data hang on a segment register, %fs on x64 and %gs on i386, that the program may write: "push fs; pop fs",
 * "mov fs, 0" or wrfsbase on x64 (FS means nothing there on Windows), "mov gs, ds" on i386. Titania's next access through it
 * then faults, a compiled function's first instructions (stack protector) included, the fault handler's own too (bug: it
 * faulted in itself until its stack was used up, and the process died without a word). So every handler that a thread of the
 * program can run is installed as tt_sig_entry<handler>: it puts the register right before anything reads it. The fault handler
 * then lets the host's instruction run again; a call of an API needs no check and pays nothing.
 * shortcut: a base written with wrfsbase that points at readable memory (i386: a selector whose segment has some at the
 * offsets of the host's data) does not fault: the call reads the program's bytes as thread data until the next signal. Only a
 * check on every API call would find it; add one if a program is seen that does this. */
#pragma once
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#define SIG_STACKDUMP (SIGRTMIN + 6)   /* a thread logs its stack (seh.cpp); with SI_TIMER: tt_fs_watch_tick */
/* Raw SYS_rt_sigaction for pre-PRCTL #3 EOS signal setup (syscall.cpp; plain sigaction on non-EOS / i386). */
int tt_eos_raw_sigaction(int sig, const struct sigaction *act, struct sigaction *old);
/* True only when x64 EOS armed Proton's sa_mask (0x10012a07, leaving SIG_SUSPEND unmasked on fault/SIGSYS handlers). */
bool tt_syscall_eos_sigsys_active(void);
/* What a handler needs to find the thread data again, right above the signal stack that thread_bind registers: the kernel names
 * that stack in every signal frame. A signal stack of this size with the mark above it is ours. */
struct alignas(16) tt_sig_top {
    uintptr_t base;    /* the base of the host's segment (FS on x64, GS on i386) */
    uint64_t mark;
    uintptr_t dtv;     /* what lay at base[1] when a handler last looked */
    int watch;         /* x64: the watchpoint at fs:0 (debugapi.cpp), its descriptor + 1; below 0: refused, -errno */
    int timer;         /* ... and what ends it, the last one's number; -1: there was none */
    int again;         /* ... unless there was a reason for it in the meantime */
    int site[3];       /* x64: the breakpoints at the known stores, descriptor + 1; -1: other code is there now */
    int guessed;       /* x64: the watchpoint was open for a store at address 0 that did not go through FS */
    uintptr_t trap;    /* x64: the ucontext of the SIGTRAP whose handler is at work, with no signal blocked: tt_sig_wait */
};
static constexpr uint64_t TT_SIG_TOP_MARK = 0x6B63615453676953ull;
static constexpr size_t TT_SIG_STACK_SIZE = 0x10000 - sizeof(tt_sig_top);
/* The mark of the thread that runs this handler; null: not a thread of the program's */
[[gnu::always_inline]] static inline tt_sig_top *tt_sig_top_of(const void *ucv)
{
    const stack_t *ss = &((const ucontext_t *)ucv)->uc_stack;
    if (ss->ss_size != TT_SIG_STACK_SIZE) return nullptr;
    tt_sig_top *top = (tt_sig_top *)(void *)((char *)ss->ss_sp + ss->ss_size);
    return top->mark == TT_SIG_TOP_MARK ? top : nullptr;
}
/* glibc keeps the segment's base in the segment itself, at 0 and 2 (in words): code that takes the address of a thread-local
 * variable reads it there ("mov %fs:0, %rax", errno too). The program can overwrite it, "mov fs:[0], rax" being a store at its
 * address 0 on Windows (bug: the next host code that read it computed a wrong address; the fault handler itself died of it). Outside of a
 * signal: util/tls_pointer.h. */
void tt_sig_tcb_back(tt_sig_top *top, const void *ucv);   /* seh.cpp, seh32.cpp */
void tt_sig_dtv(tt_sig_top *top);   /* debugapi.cpp: the word between them, which libc changes too */
[[gnu::always_inline]] static inline void tt_sig_tcb(tt_sig_top *top, const void *ucv)
{
    const uintptr_t *tcb = (const uintptr_t *)top->base;
    if (__builtin_expect(tcb[0] != top->base || tcb[2] != top->base, 0)) tt_sig_tcb_back(top, ucv);
    else if (__builtin_expect(tcb[1] != top->dtv, 0)) tt_sig_dtv(top);
}

#ifdef __x86_64__
#include <asm/prctl.h>
extern bool tt_fs_stored;   /* seh.cpp: a thread of this program has stored at fs:0 */
enum { TT_FS_WATCH = 5, TT_FS_SITE = 6 };   /* the SIGTRAP of its watchpoint, of a breakpoint at a known store (Dr0-3 are 1 to 4) */
enum { FS_WATCH_OPENING = -0x7FFFFFFF };    /* tt_sig_top::watch while a thread opens it */
void tt_fs_watch_open(tt_sig_top *top, pid_t tid = 0);   /* debugapi.cpp; for the calling thread, async-signal-safe */
void tt_fs_watch_start(tt_sig_top *top);  /* ... that starts, tt_fs_stored being set */
void tt_fs_site_add(tt_sig_top *top, uintptr_t pc);   /* ... that stored at fs:0 with the instruction at pc */
void tt_fs_site_gone(tt_sig_top *top, uintptr_t pc);
void tt_fs_site_missed(tt_sig_top *top);
bool tt_fs_resume(tt_sig_top *top, uintptr_t pc);
int tt_dr_exec(uintptr_t pc);
void tt_fs_lost_note(void);               /* seh.cpp: a line in the log, once */
void tt_fs_watch_tick(tt_sig_top *top);   /* ... its timer's signal (not SIGTRAP: the kernel keeps one waiting and drops a breakpoint's then) */
extern unsigned tt_fs_watch_ms;
extern int tt_fs_open_test;               /* TitaniaSehGuardTest 0x7E570009 */
void tt_fs_watch_end(tt_sig_top *top);    /* the thread is gone, its memory goes next */
extern "C" __attribute__((visibility("hidden"))) bool tt_has_fsgsbase;   /* seh.cpp */
[[gnu::noinline, gnu::cold, gnu::no_stack_protector]] static uintptr_t tt_fs_base_syscall(void)
{
    uintptr_t v = 0;
    syscall(SYS_arch_prctl, ARCH_GET_FS, &v);   /* (libc's syscall reads %fs only when the call fails) */
    return v;
}
[[gnu::always_inline]] static inline uintptr_t tt_fs_base(void)
{
    if (__builtin_expect(tt_has_fsgsbase, 1)) {
        uintptr_t v;
        __asm__ volatile("rdfsbase %0" : "=r"(v));
        return v;
    }
    return tt_fs_base_syscall();
}
#else
#include <asm/ldt.h>
extern "C" __attribute__((visibility("hidden"))) uint16_t tt_host_gs, tt_host_ds, tt_host_es;   /* seh32.cpp */
extern "C" __attribute__((visibility("hidden"))) uint16_t tt_teb_fs;                            /* process.cpp: the TEB's selector */
__attribute__((stdcall)) bool tt_thread_has_teb(void);
#endif

#ifdef __x86_64__
[[gnu::noinline, gnu::cold, gnu::no_stack_protector]] static void tt_fs_base_set_syscall(uintptr_t v)
{
    syscall(SYS_arch_prctl, ARCH_SET_FS, v);
}
[[gnu::always_inline]] static inline void tt_fs_base_set(uintptr_t v)
{
    if (__builtin_expect(tt_has_fsgsbase, 1)) __asm__ volatile("wrfsbase %0" : : "r"(v) : "memory");   /* (the program still reads its selector) */
    else tt_fs_base_set_syscall(v);
}
/* The thread's TEB as GS base again after a wrgsbase of the program's: an access violation and a thread switch do
 * that on Windows, a system call does not (recorded: q1440.gs.wrbase_own.*). Base 0 is fault_handler's, at the first access.
 * Uses host-FS TLS tt_sig_teb_base (set in thread_bind; %fs already restored by tt_sig_segments) since TEB may be decoupled from host_blk. */
extern "C" __attribute__((visibility("hidden"))) __thread uintptr_t tt_sig_teb_base __attribute__((tls_model("local-exec")));
static inline void tt_sig_teb(const void *ucv)
{
    const tt_sig_top *top = tt_has_fsgsbase ? tt_sig_top_of(ucv) : nullptr;
    uintptr_t teb = top ? tt_sig_teb_base : 0, gs = 0;
    if (!teb) return;
    __asm__ volatile("rdgsbase %0" : "=r"(gs));
    if (__builtin_expect(gs != teb, 0) && gs) __asm__ volatile("wrgsbase %0" : : "r"(teb) : "memory");
}
#endif

/* The registers and the thread pointer as the host needs them. true: the one with the thread data was wrong */
[[gnu::always_inline]] static inline bool tt_sig_segments(const void *ucv)
{
#ifdef __x86_64__
    tt_sig_top *top = tt_sig_top_of(ucv);
    if (!top) return false;
    const bool bad = __builtin_expect(tt_fs_base() != top->base, 0);
    if (bad) tt_fs_base_set(top->base);
    tt_sig_tcb(top, ucv);
    return bad;
#else
    uint16_t gs, ds, es, fs;
    bool bad = false;
    __asm__ volatile("movw %%gs, %0; movw %%ds, %1; movw %%es, %2; movw %%fs, %3" : "=rm"(gs), "=rm"(ds), "=rm"(es), "=rm"(fs));
    if (__builtin_expect(tt_host_gs && gs != tt_host_gs, 0)) { __asm__ volatile("movw %0, %%gs" : : "rm"(tt_host_gs) : "memory"); bad = true; }
    if (__builtin_expect(tt_host_ds && ds != tt_host_ds, 0)) __asm__ volatile("movw %0, %%ds" : : "rm"(tt_host_ds) : "memory");
    if (__builtin_expect(tt_host_es && es != tt_host_es, 0)) __asm__ volatile("movw %0, %%es" : : "rm"(tt_host_es) : "memory");
    if (__builtin_expect(tt_teb_fs && fs != tt_teb_fs, 0) && tt_thread_has_teb()) __asm__ volatile("movw %0, %%fs" : : "rm"(tt_teb_fs) : "memory");
    if (tt_sig_top *top = tt_sig_top_of(ucv)) tt_sig_tcb(top, ucv);
    return bad;
#endif
}

#ifdef __x86_64__
/* A signal between the hit of the breakpoint at a known store and the store itself put the host's base back: the breakpoint is to be
 * hit again (bug: the resume flag forbade that, the store went into the host's thread data) */
[[gnu::always_inline]] static inline void tt_sig_fs_site(void *ucv)
{
    greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
    if (__builtin_expect(!tt_fs_stored, 1) || !(g[REG_EFL] & 0x10000)) return;
    if (tt_sig_top *top = tt_sig_top_of(ucv)) if (tt_fs_resume(top, (uintptr_t)g[REG_RIP])) g[REG_EFL] &= ~(greg_t)0x10000;
}
#endif
#ifdef __x86_64__
/* SIGTRAP's handler blocks no signal: each change of the mask takes a lock of the whole process in the kernel, for every int3 of a program
 * (AI1-1). One that comes into it waits all the same: true, it is queued again and blocked until the handler is through. (seh.cpp) */
bool tt_sig_wait(int sig, siginfo_t *si, void *ucv);
#endif
/* Slow path for tt_sig_entry: handles tt_sig_wait, non-fsgsbase / bad FS / TCB repair, and tt_fs_stored post-check.
 * Kept out-of-line so the 99.999% host-FS NoWait+DirectNoInline hot path has zero non-tail calls, zero frame, and tail-jmps Handler. */
template <void (*Handler)(int, siginfo_t *, void *), bool NoWait, bool DirectNoInline>
[[gnu::noinline, gnu::cold, gnu::no_stack_protector]] void tt_sig_entry_slow(int sig, siginfo_t *si, void *ucv)
{
#ifdef __x86_64__
    if (!NoWait && __builtin_expect(sig != SIGSYS, 1) && tt_sig_wait(sig, si, ucv)) return;
#endif
    tt_sig_segments(ucv);
#ifdef __i386__
    /* the TEB again, for the program too: a thread switch does that on Windows (recorded: q1440.fs.mov_0.GetThreadContext.running, x86) */
    greg_t &fs = ((ucontext_t *)ucv)->uc_mcontext.gregs[REG_FS];
    if (__builtin_expect(tt_teb_fs && (fs & 0xffff) != tt_teb_fs, 0) && tt_thread_has_teb()) fs = tt_teb_fs;
#endif
    if constexpr (DirectNoInline) {
        __asm__ volatile("" ::: "memory");
        Handler(sig, si, ucv);
    } else {
        auto h = Handler;
        __asm__("" : "+r"(h));   /* never inlined: nothing of it may read the thread data before the line above */
        h(sig, si, ucv);
    }
#ifdef __x86_64__
    tt_sig_fs_site(ucv);
#endif
}
/* NoWait: watchdogs or SIGSYS that never wait on tt_sig_wait. DirectNoInline: Handler is [[gnu::noinline, gnu::noipa]],
 * allowing a direct call / tail jmp without risking TLS hoist above tt_sig_segments. */
template <void (*Handler)(int, siginfo_t *, void *), bool NoWait = false, bool DirectNoInline = false>
[[gnu::no_stack_protector]] void tt_sig_entry(int sig, siginfo_t *si, void *ucv)
{
#ifdef __x86_64__
    if constexpr (NoWait) {
        if (tt_sig_top *top = tt_sig_top_of(ucv)) {
            if (__builtin_expect(!tt_has_fsgsbase, 0)) {
                tt_sig_entry_slow<Handler, NoWait, DirectNoInline>(sig, si, ucv);
                return;
            }
            uintptr_t fs;
            __asm__ volatile("rdfsbase %0" : "=r"(fs));
            const uintptr_t base = top->base;
            const uintptr_t *tcb = (const uintptr_t *)base;
            if (__builtin_expect(fs != base || tcb[0] != base || tcb[2] != base || tcb[1] != top->dtv, 0)) {
                tt_sig_entry_slow<Handler, NoWait, DirectNoInline>(sig, si, ucv);
                return;
            }
        }
        if (__builtin_expect(__atomic_load_n(&tt_fs_stored, __ATOMIC_RELAXED), 0)) {
            tt_sig_entry_slow<Handler, NoWait, DirectNoInline>(sig, si, ucv);
            return;
        }
        if constexpr (DirectNoInline) {
            __asm__ volatile("" ::: "memory");
            Handler(sig, si, ucv);
        } else {
            auto h = Handler;
            __asm__("" : "+r"(h));
            h(sig, si, ucv);
        }
        return;
    }
    if (__builtin_expect(sig != SIGSYS, 1) && tt_sig_wait(sig, si, ucv)) return;
    tt_sig_segments(ucv);
    if (__builtin_expect(!__atomic_load_n(&tt_fs_stored, __ATOMIC_RELAXED), 1)) {
        if constexpr (DirectNoInline) {
            __asm__ volatile("" ::: "memory");
            Handler(sig, si, ucv);
        } else {
            auto h = Handler;
            __asm__("" : "+r"(h));
            h(sig, si, ucv);
        }
        return;
    }
    tt_sig_entry_slow<Handler, true, DirectNoInline>(sig, si, ucv);
#else
    tt_sig_segments(ucv);
    /* the TEB again, for the program too: a thread switch does that on Windows (recorded: q1440.fs.mov_0.GetThreadContext.running, x86) */
    greg_t &fs = ((ucontext_t *)ucv)->uc_mcontext.gregs[REG_FS];
    if (__builtin_expect(tt_teb_fs && (fs & 0xffff) != tt_teb_fs, 0) && tt_thread_has_teb()) fs = tt_teb_fs;
    if constexpr (DirectNoInline) {
        __asm__ volatile("" ::: "memory");
        Handler(sig, si, ucv);
    } else {
        auto h = Handler;
        __asm__("" : "+r"(h));   /* never inlined: nothing of it may read the thread data before the line above */
        h(sig, si, ucv);
    }
#endif
}

extern "C" char __ehdr_start[], etext[];
/* A fault handler that faults in itself again and again: this near the end of its signal stack */
[[gnu::always_inline]] static inline bool tt_sig_stack_low(const void *ucv)
{
    return (uintptr_t)__builtin_frame_address(0) - (uintptr_t)((const ucontext_t *)ucv)->uc_stack.ss_sp < 0x2000;
}
/* ... writes one line and leaves the signal at its default action, which the return meets. Nothing in it reads thread data. */
[[gnu::no_stack_protector, gnu::noinline, gnu::cold]] static inline void tt_sig_last_words(int sig, uintptr_t pc, uintptr_t addr, int fd)
{
    static char msg[] = "titania: the fault handler faulted in itself: signal 00 at 0x0000000000000000 (titania+0x00000000), address 0x0000000000000000\n";
    static const char digit[] = "0123456789abcdef";
    static const uintptr_t dfl[8] = {};   /* the kernel's sigaction: SIG_DFL, no flags, no mask */
    auto hex = [](char *end, uintptr_t v, int n) __attribute__((always_inline)) { for (; n--; v >>= 4) *--end = digit[v & 15]; };
    auto sys = [](long nr, uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) __attribute__((always_inline)) {
#ifdef __x86_64__
        syscall(nr, a, b, c, d);   /* (libc's: Syscall User Dispatch lets it through) */
#else
        long r;                    /* (libc's goes through %gs) */
        __asm__ volatile("int $0x80" : "=a"(r) : "0"(nr), "b"(a), "c"(b), "d"(c), "S"(d) : "memory");
#endif
    };
    sys(SYS_rt_sigaction, (uintptr_t)sig, (uintptr_t)dfl, 0, 8);
    sys(SYS_rt_sigaction, SIGSEGV, (uintptr_t)dfl, 0, 8);
    char *p = msg + sizeof "titania: the fault handler faulted in itself: signal " - 1;
    p[0] = (char)('0' + sig / 10 % 10); p[1] = (char)('0' + sig % 10);
    hex(p + sizeof "00 at 0x0000000000000000" - 1, pc, 16);
    hex(p + sizeof "00 at 0x0000000000000000 (titania+0x00000000" - 1, pc >= (uintptr_t)__ehdr_start && pc < (uintptr_t)etext ? pc - (uintptr_t)__ehdr_start : 0, 8);
    hex(msg + sizeof msg - 2, addr, 16);
    sys(SYS_write, (uintptr_t)(fd >= 0 ? fd : 2), (uintptr_t)msg, sizeof msg - 1, 0);
}
/* TitaniaSehGuardTest 0x7E570004 (tests/hostfault.c): the thread data out of reach and nothing that finds them again, so that the fault
 * handler faults in its own first access to them */
static inline void tt_test_lose_thread_data(void)
{
#ifdef __x86_64__
    stack_t ss;
    if (sigaltstack(NULL, &ss) != 0 || ss.ss_size != TT_SIG_STACK_SIZE) return;
    ((tt_sig_top *)(void *)((char *)ss.ss_sp + ss.ss_size))->mark = 0;
    syscall(SYS_arch_prctl, ARCH_SET_FS, 0ul);
#else
    struct user_desc d = {};
    d.entry_number = tt_host_gs >> 3; d.limit = 0xFFFFF; d.seg_32bit = 1; d.limit_in_pages = 1; d.useable = 1;
    if (syscall(SYS_set_thread_area, &d) == 0) __asm__ volatile("movw %0, %%gs" : : "rm"(tt_host_gs) : "memory");
#endif
}
