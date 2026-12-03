/* The Linux half of tests/unixtest_pe.c: a Wine-style unix library (built like Proton's lsteamclient.so:
 * DT_NEEDED ntdll.so, __wine_unix_call_funcs, Linux calling convention) that uses the host functions. */
#include <pthread.h>
#include <stdio.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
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
typedef NTSTATUS (*unixlib_entry_t)(void *);
const unixlib_entry_t __wine_unix_call_funcs[] = { add, host, thread_call, jmp_call, jit_int80, ctx_call };
