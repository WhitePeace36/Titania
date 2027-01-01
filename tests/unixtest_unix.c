/* The Linux half of tests/unixtest_pe.c: a Wine-style unix library (built like Proton's lsteamclient.so:
 * DT_NEEDED ntdll.so, __wine_unix_call_funcs, Linux calling convention) that uses the host functions. */
#define _GNU_SOURCE   /* REG_RIP, sysv_signal */
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <netdb.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

typedef int NTSTATUS;
typedef uint16_t WCHAR;
extern NTSTATUS NtClose(void *h);
extern void *NtCurrentTeb(void);
extern unsigned ntdll_umbstowcs(const char *src, unsigned srclen, WCHAR *dst, unsigned dstlen);
extern int ntdll_wcstoumbs(const WCHAR *src, unsigned srclen, char *dst, unsigned dstlen, int strict);
extern NTSTATUS ntdll_get_unix_file_name(const WCHAR *nt, char **unix_name, unsigned disposition);
extern NTSTATUS ntdll_get_dos_file_name(const char *unix_name, WCHAR **dos, unsigned disposition);
extern int __wine_dbg_output(const char *str);
extern const char *__wine_dbg_strdup(const char *str);
extern NTSTATUS KeUserModeCallback(uint32_t id, const void *args, uint32_t len, void **ret, uint32_t *ret_len);   /* ULONG is 32-bit */

struct add_params { int a, b, sum; };
static NTSTATUS add(void *args) { struct add_params *p = args; p->sum = p->a + p->b; return 0; }

struct host_params {
    void *teb;
    NTSTATUS close_status;
    unsigned wide_len;
    WCHAR wide[16];
    int narrow_len, strict_len;
    WCHAR nt_path[260];
    NTSTATUS unix_status;
    char unix_path[512];
    NTSTATUS dos_status;
    WCHAR dos[260];
    NTSTATUS cb_status, cb_plain_status;
    uint32_t cb_len;   /* the same layout on both sides */
    char cb_data[16];
    int dbg_ok;
};
static NTSTATUS host(void *args)
{
    struct host_params *p = args;
    static const WCHAR lone[] = { 'a', 0xD800 };
    char narrow[16];
    p->teb = NtCurrentTeb();
    p->close_status = NtClose((void *)(uintptr_t)0xdead0);
    p->wide_len = ntdll_umbstowcs("h\xC3\xA9llo", 6, p->wide, 16);
    p->narrow_len = ntdll_wcstoumbs(p->wide, p->wide_len, narrow, sizeof narrow, 1);
    p->strict_len = ntdll_wcstoumbs(lone, 2, narrow, sizeof narrow, 1);
    char *u = NULL;
    p->unix_status = ntdll_get_unix_file_name(p->nt_path, &u, 1 /* FILE_OPEN */);
    if (u) { strncpy(p->unix_path, u, sizeof p->unix_path - 1); free(u); }
    WCHAR *d = NULL;
    p->dos_status = ntdll_get_dos_file_name(p->unix_path, &d, 1);
    if (d) { for (int i = 0; i < 259 && d[i]; i++) p->dos[i] = d[i]; free(d); }
    void *ret = NULL; uint32_t len = 0;
    p->cb_status = KeUserModeCallback(0, "ping", 5, &ret, &len);
    p->cb_len = len;
    if (ret && len <= sizeof p->cb_data) memcpy(p->cb_data, ret, len);
    p->cb_plain_status = KeUserModeCallback(1, NULL, 0, &ret, &len);
    p->dbg_ok = __wine_dbg_output("") == 0 && !strcmp(__wine_dbg_strdup("dbg"), "dbg");
    return 0;
}
/* a thread of the library's own: it gets a TEB on its first host call */
struct thread_params { void *teb; NTSTATUS close_status; };
static void *thread_main(void *arg)
{
    struct thread_params *p = arg;
    p->teb = NtCurrentTeb();
    p->close_status = NtClose((void *)(uintptr_t)0xdead0);
    return NULL;
}
static NTSTATUS thread_call(void *args)
{
    pthread_t t;
    if (pthread_create(&t, NULL, thread_main, args)) return 1;
    pthread_join(t, NULL);
    return 0;
}
/* what the TEB of such a thread names as its stack: this frame lies in it, libc's own data (errno among the static thread
 * variables, struct pthread) does not; then a callback that clears it up to TEB.StackBase */
struct stack_params { int apart; NTSTATUS cb_status; };
static void *stack_main(void *arg)
{
    struct stack_params *p = arg;
    void *ret = NULL; uint32_t len = 0;
    volatile char here = 0;
    char *base = ((char **)NtCurrentTeb())[1];
    p->apart = (char *)&here < base && (char *)&errno >= base && (char *)pthread_self() >= base;
    p->cb_status = KeUserModeCallback(2, NULL, 0, &ret, &len);
    return NULL;
}
static NTSTATUS stack_call(void *args)
{
    pthread_t t;
    if (pthread_create(&t, NULL, stack_main, args)) return 1;
    pthread_join(t, NULL);
    return 0;
}
/* a callback on such a thread enters the MTA, and the thread ends in it */
static void *com_main(void *arg)
{
    void *ret = NULL; uint32_t len = 0;
    *(NTSTATUS *)arg = KeUserModeCallback(3, NULL, 0, &ret, &len);
    return NULL;
}
static NTSTATUS com_call(void *args)
{
    pthread_t t;
    if (pthread_create(&t, NULL, com_main, args)) return 1;
    pthread_join(t, NULL);
    return 0;
}
/* A signal handler of the library on top of a blocking system call it makes itself (outside libc: on x86-64 the
 * runtime repeats it with the selector at ALLOW): 1, the handler leaves it by siglongjmp; 2, the handler longjmps
 * inside itself (libpng-style error handling) and returns, so the read goes on and gets the handler's byte. */
struct jmp_params { int left, inner_read; };
static sigjmp_buf jmp_env;
static int jmp_fds[2];
static volatile int jmp_mode;
static void jmp_handler(int sig)
{
    (void)sig;
    if (jmp_mode == 1) siglongjmp(jmp_env, 1);
    sigjmp_buf inner;
    if (!sigsetjmp(inner, 0)) siglongjmp(inner, 1);
    char c = 'x';
    ssize_t w = write(jmp_fds[1], &c, 1); (void)w;
}
static long raw_read(int fd, void *buf, size_t n)
{
    long r;
#ifdef __x86_64__
    __asm__ volatile("syscall" : "=a"(r) : "a"((long)SYS_read), "D"((long)fd), "S"(buf), "d"(n) : "rcx", "r11", "memory");
#else
    __asm__ volatile("int $0x80" : "=a"(r) : "a"((long)SYS_read), "b"(fd), "c"(buf), "d"(n) : "memory");
#endif
    return r;
}
static void *kicker(void *arg)
{
    struct timespec ts = { 0, 50 * 1000000 };
    nanosleep(&ts, NULL);
    pthread_kill(*(pthread_t *)arg, SIGUSR2);
    return NULL;
}
static NTSTATUS jmp_call(void *args)
{
    struct jmp_params *p = args;
    struct sigaction sa, old;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = jmp_handler; sa.sa_flags = SA_RESTART; sigemptyset(&sa.sa_mask);
    if (pipe(jmp_fds)) return 1;
    if (sigaction(SIGUSR2, &sa, &old)) return 1;
    static pthread_t self;
    self = pthread_self();
    pthread_t k;
    char c;
    jmp_mode = 1;
    p->left = 0;
    pthread_create(&k, NULL, kicker, &self);
    if (!sigsetjmp(jmp_env, 1)) raw_read(jmp_fds[0], &c, 1);
    else p->left = 1;
    pthread_join(k, NULL);
    jmp_mode = 2;
    pthread_create(&k, NULL, kicker, &self);
    p->inner_read = (int)raw_read(jmp_fds[0], &c, 1);
    pthread_join(k, NULL);
    sigaction(SIGUSR2, &old, NULL);
    close(jmp_fds[0]); close(jmp_fds[1]);
    return 0;
}
/* "int 0x80" in the library's own executable memory (a host JIT): a Linux system call; 1 when it was */
static NTSTATUS jit_int80(void *args)
{
    int *ok = args;
    *ok = 1;
#ifdef __x86_64__
    static const unsigned char b[] = { 0xB8, 20, 0, 0, 0, 0xCD, 0x80, 0xC3 };   /* mov eax, 20 (i386 getpid); int 0x80; ret */
    void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return 1;
    memcpy(m, b, sizeof b);
    *ok = ((int (*)(void))m)() == getpid();
    munmap(m, 4096);
#endif
    return 0;
}
/* The same handler on the library's own system call, leaving by setcontext (1), by swapcontext to another context
 * that swaps back, after which the handler returns and the read goes on (2: the selector was reset under a call
 * still in flight, either form, x86-64's int 0x80 too), and by swapcontext for good (3) (bug: the selector stayed at
 * ALLOW after 1 and 3). */
struct ctx_params { int mode, ok; char *buf; };   /* mode 1 setcontext, 2 and 3 swapcontext and back (3: int 0x80, buf
                                                   * below 4 GiB), 4 swapcontext, 5 setcontext onto a stack above
                                                   * the thread's (mapped by 6) and back by setcontext */
static ucontext_t ctx_env, ctx_h, ctx_other;
static volatile int ctx_mode, ctx_back;
static char ctx_stack[65536] __attribute__((aligned(16)));
static void ctx_other_fn(void) { swapcontext(&ctx_other, &ctx_h); }
static volatile int ctx_went;
static void *ctx_high;
static void ctx_high_fn(void) { setcontext(&ctx_h); }
static void ctx_handler(int sig)
{
    (void)sig;
    if (ctx_mode == 1) setcontext(&ctx_env);
    if (ctx_mode == 3) { static ucontext_t dead; swapcontext(&dead, &ctx_env); }
    if (ctx_mode == 5) {   /* (review 185 M1: the window's slot was given up, and its call went on at a wild address) */
        ctx_went = 0;
        getcontext(&ctx_h);
        if (!ctx_went) { ctx_went = 1; setcontext(&ctx_other); }
        char c = 'y';
        ssize_t w = write(jmp_fds[1], &c, 1); (void)w;
        return;
    }
    swapcontext(&ctx_h, &ctx_other);
    char c = 'y';
    ssize_t w = write(jmp_fds[1], &c, 1); (void)w;
}
static long raw_read80(int fd, void *buf, size_t n)
{
#ifdef __x86_64__
    long r;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(3L /* i386 read */), "b"(fd), "c"(buf), "d"(n) : "memory");
    return r;
#else
    return raw_read(fd, buf, n);
#endif
}
static NTSTATUS ctx_call(void *args)
{
    struct ctx_params *p = args;
    if (p->mode == 6) {
        /* the first gap above the program's address space (its thread stacks are at its top; mmap(NULL) lands below) */
        ctx_high = NULL;
        FILE *f = fopen("/proc/self/maps", "r");
        char l[512];
        unsigned long prev = 0;
        while (f && !ctx_high && fgets(l, sizeof l, f)) {
            char *e;
            unsigned long lo = strtoul(l, &e, 16), hi = strtoul(e + 1, NULL, 16);
            if (prev >= 0x80000000000ul && lo - prev >= 0x20000) {
                void *r = mmap((void *)(prev + 0x10000), 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
                if (r != MAP_FAILED) ctx_high = r;
            }
            prev = hi;
        }
        if (f) fclose(f);
        p->ok = ctx_high != NULL;
        return 0;
    }
    struct sigaction sa, old;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = ctx_handler; sa.sa_flags = SA_RESTART; sigemptyset(&sa.sa_mask);
    char *buf = p->buf;
    if (pipe(jmp_fds) || sigaction(SIGUSR2, &sa, &old)) return 1;
    static pthread_t self;
    self = pthread_self();
    pthread_t k;
    int m = p->mode;
    p->ok = 0;
    ctx_mode = m == 4 ? 3 : m == 3 ? 2 : m;   /* (5: 5) */
    ctx_back = 0;
    void *high = NULL;   /* mode 5: a stack above this one, mapped (6) before the thread's (top-down) */
    if (m == 5) {
        if (!ctx_high || (uintptr_t)ctx_high < (uintptr_t)&k) return 2;
        high = ctx_high;
    }
    getcontext(&ctx_other);
    ctx_other.uc_stack.ss_sp = high ? high : ctx_stack; ctx_other.uc_stack.ss_size = high ? 65536 : sizeof ctx_stack; ctx_other.uc_link = NULL;
    makecontext(&ctx_other, m == 5 ? ctx_high_fn : ctx_other_fn, 0);
    pthread_create(&k, NULL, kicker, &self);
    getcontext(&ctx_env);
    if (!ctx_back) {
        ctx_back = 1;
        long r = m == 3 ? raw_read80(jmp_fds[0], buf, 1) : raw_read(jmp_fds[0], buf, 1);
        p->ok = (m == 2 || m == 3 || m == 5) && r == 1 && buf[0] == 'y';
    } else p->ok = m == 1 || m == 4;
    pthread_join(k, NULL);
    sigaction(SIGUSR2, &old, NULL);
    close(jmp_fds[0]); close(jmp_fds[1]);
    if (high) { munmap(high, 65536); ctx_high = NULL; }
    return 0;
}
/* A host handler that returns by sigreturn to another pc (bug: the selector stayed at ALLOW, and the program's next
 * system call ran as a Linux one; review 185 L4). mode 1 installed by sigaction, 2 with SA_RESETHAND (after it the
 * action is the default), 3 by signal(): each moves the saved pc past the library's own read, which "returns"
 * 0x5151. 4 injects a call (a frame pushed below the red zone that returns into the interrupted call): the call
 * keeps its slot and the read goes on. 5 the old actions of sigaction, signal and sysv_signal are the library's own
 * handlers, never the runtime's. 6 installs a SIGSEGV handler: the runtime's stays first (the old action is the
 * default; the program's access violations never reach the library's); 7 the library's own fault reaches it, and it
 * is taken out again. ok 1 when all held; stray: the program's faults the library's handler saw. */
struct sig_params { int mode, ok, stray; };
#ifdef __x86_64__
static uintptr_t sig_after, seg_pc, seg_after;
static volatile int sig_mode, sig_ran, seg_hit, seg_stray;
static struct sigaction seg_old;
__attribute__((visibility("hidden"))) volatile int inj_count;
extern char inj_stub[];
__asm__(".pushsection .text\n.type inj_stub,@function\ninj_stub:\n    lock incl inj_count(%rip)\n    ret $128\n.popsection\n");
static void sig_handler(int sig, siginfo_t *si, void *ucv)
{
    (void)sig; (void)si;
    greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
    sig_ran++;
    if (sig_mode == 4) {   /* (the signal frame is on the signal stack: SA_ONSTACK) */
        uintptr_t sp = (uintptr_t)g[REG_RSP];
        if ((uintptr_t)ucv < sp && (uintptr_t)ucv > sp - 65536) { sig_ran = 100; return; }
        sp -= 128 + 8;
        *(greg_t *)sp = g[REG_RIP];
        g[REG_RSP] = (greg_t)sp;
        g[REG_RIP] = (greg_t)(uintptr_t)inj_stub;
        char c = 'y';
        ssize_t w = write(jmp_fds[1], &c, 1); (void)w;
        return;
    }
    g[REG_RIP] = (greg_t)sig_after;
    g[REG_RAX] = 0x5151;
}
static void seg_handler(int sig, siginfo_t *si, void *ucv)
{
    (void)si;
    greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
    if ((uintptr_t)g[REG_RIP] == seg_pc) { seg_hit++; g[REG_RIP] = (greg_t)seg_after; g[REG_RAX] = 0x77; return; }
    seg_stray++;   /* (the runtime's handler, put back: the fault comes again there) */
    sigaction(sig, &seg_old, NULL);
}
static void plain_handler(int sig) { (void)sig; }
static volatile int sys_seen, sys_ok, usr1_pre;
static void sys_handler(int sig, siginfo_t *si, void *ucv)
{
    (void)sig; (void)si; (void)ucv;
    sigset_t cur;
    pthread_sigmask(SIG_BLOCK, NULL, &cur);
    sys_seen++;
    sys_ok = sigismember(&cur, SIGUSR2) && !sigismember(&cur, SIGSYS) && sigismember(&cur, SIGUSR1) == usr1_pre;
}
/* a forked child's end (mode 8: a SIGSYS from outside, 9: a fault behind a stale host_sig_entry): killed by sig, not
 * one that still runs (an endless loop) after 10 s is killed */
static int child_killed_by(int m, int sig)
{
    pid_t c = fork();
    if (c < 0) return 0;
    if (!c) {
        prctl(PR_SET_DUMPABLE, 0);   /* (no core) */
        if (m == 8) syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), SIGSYS);
        if (m == 9) {
            struct sigaction sa;
            memset(&sa, 0, sizeof sa);
            sa.sa_handler = SIG_DFL;
            sigaction(SIGSEGV, &sa, NULL);   /* (the runtime's: recorded) */
            sa.sa_sigaction = sys_handler; sa.sa_flags = SA_SIGINFO;
            sigaction(SIGUSR1, &sa, NULL);   /* the kernel's is host_sig_entry: on SIGSEGV with the default recorded */
            struct { void *h; unsigned long flags; void *restorer; uint64_t mask; } k;
            if (syscall(SYS_rt_sigaction, SIGUSR1, NULL, &k, 8) || syscall(SYS_rt_sigaction, SIGSEGV, &k, NULL, 8)) _exit(1);
            *(volatile int *)(uintptr_t)0 = 0;
        }
        _exit(0);
    }
    int st = 0;
    for (int i = 0; i < 200; i++) {   /* (10 s; the alarm may be blocked on this thread) */
        pid_t w = waitpid(c, &st, WNOHANG);
        if (w == c) return WIFSIGNALED(st) && WTERMSIG(st) == sig;
        if (w < 0 && errno != EINTR) return 0;
        struct timespec ts = { 0, 50000000 };
        nanosleep(&ts, NULL);
    }
    kill(c, SIGKILL);
    waitpid(c, &st, 0);
    printf("signal path %d: the child still ran\n", m);
    return 0;
}
static long raw_read_marked(int fd, void *buf, size_t n)
{
    long r;
    __asm__ volatile("leaq 1f(%%rip), %%rcx\n\tmovq %%rcx, %1\n\tsyscall\n1:"
                     : "=a"(r), "=m"(sig_after) : "0"((long)SYS_read), "D"((long)fd), "S"(buf), "d"(n) : "rcx", "r11", "memory");
    return r;
}
static long fault_marked(void)
{
    long r;
    __asm__ volatile("leaq 1f(%%rip), %%rcx\n\tmovq %%rcx, %1\n\tleaq 2f(%%rip), %%rcx\n\tmovq %%rcx, %2\n\txorl %%eax, %%eax\n"
                     "1:\tmovq (%%rax), %%rax\n2:" : "=a"(r), "=m"(seg_pc), "=m"(seg_after) : : "rcx", "memory");
    return r;
}
#endif
#ifdef __x86_64__
static volatile int timer_seen;
static void timer_handler(int sig, siginfo_t *si, void *uc) { (void)sig; (void)uc; if (si->si_code == SI_TIMER) timer_seen++; }
#endif
#ifdef __x86_64__
static pid_t int3_tid;
static volatile int shots;
static void one_shot(int sig) { (void)sig; shots++; }
#endif
static NTSTATUS sig_call(void *args)
{
    struct sig_params *p = args;
    p->ok = 0;
#ifdef __x86_64__
    int m = p->mode;
    struct sigaction sa, old, q;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    if (m == 5) {
        sa.sa_sigaction = sig_handler; sa.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK; sigaddset(&sa.sa_mask, SIGUSR1); sigaddset(&sa.sa_mask, SIGSYS);
        int ok = !sigaction(SIGUSR2, &sa, &old) && !sigaction(SIGUSR2, NULL, &q) && q.sa_sigaction == sig_handler &&
                 (q.sa_flags & (SA_SIGINFO | SA_RESTART | SA_ONSTACK)) == (SA_SIGINFO | SA_RESTART | SA_ONSTACK) &&
                 sigismember(&q.sa_mask, SIGUSR1) && sigismember(&q.sa_mask, SIGSYS) && !sigismember(&q.sa_mask, SIGUSR2);
        sa.sa_handler = plain_handler; sa.sa_flags = 0;
        ok = ok && !sigaction(SIGUSR2, &sa, &q) && q.sa_sigaction == sig_handler && !sigaction(SIGUSR2, NULL, &q) &&
             q.sa_handler == plain_handler && !(q.sa_flags & SA_SIGINFO);
        ok = ok && signal(SIGUSR2, SIG_IGN) == plain_handler && signal(SIGUSR2, plain_handler) == SIG_IGN &&
             sysv_signal(SIGUSR2, SIG_DFL) == plain_handler && sysv_signal(SIGUSR2, plain_handler) == SIG_DFL &&
             !sigaction(SIGUSR2, NULL, &q) && q.sa_handler == plain_handler && (q.sa_flags & SA_RESETHAND) && (q.sa_flags & SA_NODEFER);
        ok = ok && signal(SIGUSR2, SIG_ERR) == SIG_ERR && !sigaction(SIGUSR2, &old, &q) && q.sa_handler == plain_handler;
        p->ok = ok;
        return 0;
    }
    if (m == 6) {
        sa.sa_sigaction = seg_handler; sa.sa_flags = SA_SIGINFO;
        seg_hit = seg_stray = 0;
        p->ok = !sigaction(SIGSEGV, &sa, &seg_old) && seg_old.sa_handler == SIG_DFL && !sigaction(SIGSEGV, NULL, &q) &&
                q.sa_sigaction == seg_handler;
        return 0;
    }
    if (m == 8 || m == 9) {   /* (review 191 M1, L1: the process died, now it ended in an endless loop) */
        p->ok = child_killed_by(m, m == 8 ? SIGSYS : SIGSEGV);
        return 0;
    }
    if (m == 10) {   /* a host SIGSYS handler runs with the mask the kernel would give it (review 191 L2: every signal) */
        sigset_t cur;
        pthread_sigmask(SIG_BLOCK, NULL, &cur);
        usr1_pre = sigismember(&cur, SIGUSR1);
        sa.sa_sigaction = sys_handler; sa.sa_flags = SA_SIGINFO; sigaddset(&sa.sa_mask, SIGUSR2);
        sys_seen = sys_ok = 0;
        if (sigaction(SIGSYS, &sa, &old)) return 0;
        syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), SIGSYS);
        sigaction(SIGSYS, &old, NULL);
        p->ok = sys_seen == 1 && sys_ok;
        return 0;
    }
    if (m == 11) {   /* a library's timer on a signal that the runtime uses too (bug: taken for the runtime's own timer) */
        struct sigevent ev;
        struct itimerspec it = { { 0, 0 }, { 0, 1000000 } };
        struct timespec ts = { 0, 1000000 };
        timer_t t;
        memset(&ev, 0, sizeof ev);
        ev.sigev_notify = SIGEV_THREAD_ID; ev.sigev_signo = SIGRTMIN + 6; ev._sigev_un._tid = (pid_t)syscall(SYS_gettid);
        sa.sa_sigaction = timer_handler; sa.sa_flags = SA_SIGINFO;
        timer_seen = 0;
        if (sigaction(SIGRTMIN + 6, &sa, &old)) return 0;
        if (!timer_create(CLOCK_MONOTONIC, &ev, &t)) {
            timer_settime(t, 0, &it, NULL);
            for (int i = 0; i < 2000 && !timer_seen; i++) nanosleep(&ts, NULL);
            timer_delete(t);
        }
        p->ok = timer_seen == 1 && !sigaction(SIGRTMIN + 6, &old, &q) && q.sa_sigaction == timer_handler;
        return 0;
    }
    if (m == 13) { int3_tid = (pid_t)syscall(SYS_gettid); p->ok = 1; return 0; }
    if (m == 12) {   /* one-shot handlers on a thread that raises int3 all the time (bug IWR-3: the signal came into the runtime's handler of the
                      * int3, which has it delivered twice; the kernel had made the action the default by then: the end of the process) */
        int done = 0;
        for (; done < 400; done++) {
            sa.sa_handler = one_shot; sa.sa_flags = SA_RESETHAND;
            shots = 0;
            if (sigaction(SIGUSR2, &sa, done ? NULL : &old) || syscall(SYS_tgkill, getpid(), int3_tid, SIGUSR2)) break;
            for (int i = 0; i < 40000 && !shots; i++) usleep(50);
            if (shots != 1 || sigaction(SIGUSR2, NULL, &q) || q.sa_handler != SIG_DFL || !(q.sa_flags & SA_RESETHAND)) break;
        }
        sigaction(SIGUSR2, &old, NULL);
        p->ok = done == 400;
        if (!p->ok) printf("one-shot handler %d ran %d times\n", done, shots);
        return 0;
    }
    if (m == 7) {
        long r = fault_marked();
        p->ok = r == 0x77 && seg_hit == 1 && !sigaction(SIGSEGV, &seg_old, &q) && (seg_stray || q.sa_sigaction == seg_handler);
        p->stray = seg_stray;
        return 0;
    }
    sa.sa_sigaction = sig_handler; sa.sa_flags = SA_SIGINFO | SA_RESTART | (m == 2 ? SA_RESETHAND : 0) | (m == 4 ? SA_ONSTACK : 0);
    if (pipe(jmp_fds)) return 1;
    if (m == 3) { old.sa_handler = signal(SIGUSR2, (void (*)(int))(void *)sig_handler); if (old.sa_handler == SIG_ERR) return 1; }
    else if (sigaction(SIGUSR2, &sa, &old)) return 1;
    static pthread_t self;
    self = pthread_self();
    pthread_t k;
    char c = 0;
    sig_mode = m; sig_ran = 0; inj_count = 0;
    pthread_create(&k, NULL, kicker, &self);
    long r = raw_read_marked(jmp_fds[0], &c, 1);
    pthread_join(k, NULL);
    p->ok = sig_ran == 1 && (m == 4 ? r == 1 && c == 'y' && inj_count == 1 : r == 0x5151);
    if (m == 2) p->ok = p->ok && !sigaction(SIGUSR2, NULL, &q) && q.sa_handler == SIG_DFL;
    if (m == 3) p->ok = p->ok && signal(SIGUSR2, old.sa_handler) == (void (*)(int))(void *)sig_handler;
    else sigaction(SIGUSR2, &old, NULL);
    close(jmp_fds[0]); close(jmp_fds[1]);
#endif
    return 0;
}
typedef NTSTATUS (*unixlib_entry_t)(void *);
/* No libstdc++ in the runtime's global symbol scope (src/hostlibs.cpp), then a library with its own static libstdc++
 * that exports __once_proxy runs std::call_once (oncelib.so beside this file: tests/unixtest_once.cpp) */
struct scope_params { int once; char global[64]; };
static NTSTATUS scope_call(void *args)
{
    struct scope_params *p = args;
    static const char *const cxx[] = { "__once_proxy", "_ZSt9terminatev", "__cxa_guard_acquire", "_ZNSt6locale7classicEv" };
    for (unsigned i = 0; i < sizeof cxx / sizeof *cxx; i++)
        if (dlsym(RTLD_DEFAULT, cxx[i]) && !p->global[0]) snprintf(p->global, sizeof p->global, "%s", cxx[i]);
    Dl_info di;
    char path[4096];
    if (!dladdr((void *)scope_call, &di) || !di.dli_fname || !strrchr(di.dli_fname, '/')) return 0xC0000001;
    snprintf(path, sizeof path, "%.*s/oncelib.so", (int)(strrchr(di.dli_fname, '/') - di.dli_fname), di.dli_fname);
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h) return 0xC0000135;
    int (*f)(void) = (int (*)(void))dlsym(h, "lib_once");
    p->once = f ? f() : -1;
    return 0;
}
/* 8: the stack at a unix call's entry (i386 12 mod 16, x86-64 8 mod 16: the host ABI), whatever the PE caller had
 * (topic 253), then what needs it: an explicit aligned SSE movaps on the host stack, a fork (CachyOS lib32-glibc 2.44
 * keeps SSE values on the stack there) and printf of a double. align_call records the entry stack and jumps on with it
 * unchanged. */
struct align_params { unsigned entry_sp; int fork_status; int sse_ok; char text[16]; };
NTSTATUS align_call(void *args);
__attribute__((used)) static NTSTATUS align_call_c(void *args)
{
    struct align_params *p = args;
    /* Execute a real aligned 16-byte SSE movaps against a local stack buffer: faults with #GP/SIGSEGV if unaligned. */
    uint32_t __attribute__((aligned(16))) sse_in[4] = { 0x11223344u, 0x55667788u, 0x99AABBCCu, 0xDDEEFF00u };
    uint32_t __attribute__((aligned(16))) sse_out[4] = { 0, 0, 0, 0 };
    __asm__ volatile("movaps %1, %%xmm0\n\tmovaps %%xmm0, %0" : "=m"(sse_out) : "m"(sse_in) : "xmm0", "memory");
    p->sse_ok = (((uintptr_t)sse_in & 15) == 0 && ((uintptr_t)sse_out & 15) == 0 && memcmp(sse_in, sse_out, sizeof sse_in) == 0) ? 1 : 0;
    pid_t pid = fork();
    if (pid == 0) _exit(7);
    int st = 0;
    p->fork_status = pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    volatile double d = 2.5;
    snprintf(p->text, sizeof p->text, "%.2f", d);
    return 0;
}
#ifdef __i386__
__asm__(".text\n.globl align_call\n.hidden align_call\n.type align_call,@function\nalign_call:\n"
        "    movl 4(%esp), %eax\n    movl %esp, %ecx\n    andl $15, %ecx\n    movl %ecx, (%eax)\n    jmp align_call_c\n");
#else
__asm__(".text\n.globl align_call\n.hidden align_call\n.type align_call,@function\nalign_call:\n"
        "    movq %rsp, %rax\n    andl $15, %eax\n    movl %eax, (%rdi)\n    jmp align_call_c\n");
#endif
/* 9: a host function the PE side calls straight, with its own stack (topics 270, 275: EOS Easy Anti-Cheat's 32-bit
 * bootstrapper calls its Linux module that way, and the module calls libc): direct_fork returns the child's exit code
 * and, through fork_sp, the stack pointer mod 16 at the entry of the libc functions behind Titania's (tests/forkprobe.c,
 * preloaded): their common value, or 100 + the index of the first that differs. The exit code is -1 also when the
 * probe's constructor, which runs before Titania's, saw them fail */
struct fork_params { int (*fn)(unsigned *); };
static int direct_fork(unsigned *fork_sp)
{
    pid_t pid = fork();
    if (pid == 0) _exit(7);
    int st = 0;
    time_t now = 0; struct tm tm;
    struct addrinfo hints = { .ai_flags = AI_NUMERICHOST | AI_NUMERICSERV }, *ai = NULL;   /* (no lookup) */
    int ok = gmtime(&now) && localtime_r(&now, &tm) && getaddrinfo("127.0.0.1", "80", &hints, &ai) == 0;
    if (ai) freeaddrinfo(ai);
    unsigned *probe = dlsym(RTLD_DEFAULT, "forkprobe_entry_sp");
    *fork_sp = probe ? probe[0] : 98;
    for (int i = 1; probe && i < 4; i++) if (probe[i] != probe[0]) { *fork_sp = 100 + i; break; }
    int *early = dlsym(RTLD_DEFAULT, "forkprobe_early");
    if (early && *early != 1) ok = 0;
    return ok && pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}
static NTSTATUS fork_fn(void *args) { ((struct fork_params *)args)->fn = direct_fork; return 0; }
/* 12: KeUserModeCallback -> NtCallbackReturn stress (420x direct + 32x from inside inner unixcall) verifying zero TEB+0x378 drift */
struct kcb_stress_params { int iters; int inner_iters; int ok; };
static NTSTATUS kcb_stress(void *args)
{
    struct kcb_stress_params *p = args;
    uint8_t *teb = (uint8_t *)NtCurrentTeb();
#ifdef __x86_64__
    uintptr_t wf0 = teb ? *(const uintptr_t *)(teb + 0x378) : 0;
#endif
    int ok = 1;
    for (int i = 0; i < p->iters; i++) {
        void *ret = NULL; uint32_t len = 0;
        if (KeUserModeCallback(0, "loop", 5, &ret, &len) != 0x77 || len != 5 || !ret || memcmp(ret, "pong", 5) != 0) {
            ok = 0; break;
        }
    }
    for (int i = 0; ok && i < p->inner_iters; i++) {
        void *ret = NULL; uint32_t len = 0;
        if (KeUserModeCallback(1, "inner", 6, &ret, &len) != 0x78 || len != 4 || !ret || memcmp(ret, "inn", 4) != 0) {
            ok = 0; break;
        }
    }
#ifdef __x86_64__
    uintptr_t wf1 = teb ? *(const uintptr_t *)(teb + 0x378) : 0;
    if (!wf0 || wf0 != wf1) ok = 0;
#else
    (void)teb;
#endif
    p->ok = ok;
    return 0;
}
const unixlib_entry_t __wine_unix_call_funcs[] = { add, host, thread_call, jmp_call, jit_int80, ctx_call, sig_call, scope_call, align_call, fork_fn, stack_call, com_call, kcb_stress };
