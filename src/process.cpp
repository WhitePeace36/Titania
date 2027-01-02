/*
 * Process & thread runtime: TEB/PEB on the GS segment, thread creation, UTF-16 conversion, entry point.
 * The rest of the group (shared declarations in process_internal.h): process_env.cpp (Windows<->Unix
 * path mapping, the prefix, the environment, the command line), process_suspend.cpp (SuspendThread,
 * signal handler, no-suspend regions, thread contexts), process_thread.cpp (priorities, affinity,
 * ExitProcess/TerminateProcess/TerminateThread).
 */
#include "process_internal.h"
#include "util/nested_suspend.h"
#include "console_session.h"
#include "frame_trace.h"
#include "stack_room.h"
#include "prefix_tools.h"
#include "nt_io.h"
#include "util/wow64_mirror.h"
#include "util/runtime_exe.h"
#include "util/eos_mprotect.h"
#include "util/rwlock.h"
#include "util/sig_entry.h"
#include "util/tls_pointer.h"
#include "util/known_wait.h"
#include "util/fd_io.h"
#include "util/keep_errno.h"
#include "util/open_eintr.h"
#include "util/host_stat.h"
#include "util/home_dir.h"
#include "util/utf16.h"
#include "util/filetime.h"
#include "util/host_clock.h"
#include "util/pe_view.h"
#include "util/stack_sizes.h"
#include "util/guest_copy.h"
#include "util/reg_list.h"
#include "util/win_id.h"
#include "util/plain_lock.h"
#include "util/retire_obj.h"
#include "util/retire_drain.h"
#include "util/readlink_str.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/wine_frame.h"
#include "util/sysv_lock.h"
#include "proclist.h"
#include "thread_times.h"
#include "module_lookup.h"
#include <spawn.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <sys/auxv.h>
#include <fenv.h>
#include <termios.h>
#include <threads.h>
#include <link.h>
#include <memory>
#include <new>
uint8_t *tt_peb;
int tt_debug;
uint8_t tt_milestones_on;
bool tt_list_imports;
char *tt_prefix;
char *tt_cmdline_a;
WCHAR *tt_cmdline_w;
int tt_argc;
char **tt_argv;                 /* Windows-style argv (argv[0] = C:\... or Z:\... path) */
tt_thread *tt_threads;
#ifdef PTHREAD_RWLOCK_WRITER_NONRECURSIVE_INITIALIZER_NP
pthread_rwlock_t tt_threads_lock = PTHREAD_RWLOCK_WRITER_NONRECURSIVE_INITIALIZER_NP;
#else
pthread_rwlock_t tt_threads_lock = PTHREAD_RWLOCK_INITIALIZER;
#endif

/* With TITANIA_DEBUG or TITANIA_FRAME_TRACE every log line starts with the monotonic clock, "SSSSSSSS.mmm " (13 bytes, fixed width), so a
 * hang shows as a gap and a quick exit does not. CLOCK_MONOTONIC itself, not a per-process zero: the processes of a
 * run (launcher, game, anti-cheat) write one log and share one time base. Read only when a line is written, never
 * when logging is off. Async-signal-safe (the crash and relay writers use it). Returns the bytes written: 13 or 0 */
size_t tt_log_stamp(char *out)
{
    if (!tt_debug && !tt_frame_trace) return 0;
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    unsigned long s = (unsigned long)ts.tv_sec % 100000000ul;
    unsigned ms = (unsigned)(ts.tv_nsec / 1000000);
    for (int i = 7; i >= 0; i--) { out[i] = (char)('0' + s % 10); s /= 10; }
    out[8] = '.'; out[9] = (char)('0' + ms / 100); out[10] = (char)('0' + ms / 10 % 10); out[11] = (char)('0' + ms % 10); out[12] = ' ';
    return 13;
}
void tt_log(const char *fmt, ...)
{
    char out[2100];
    size_t m = tt_log_stamp(out);
    int p = snprintf(out + m, sizeof out - m, "[titania:%d] ", (int)syscall(SYS_gettid));
    if (p < 0) return;
    size_t avail = sizeof out - m;
    m += (size_t)p < avail ? (size_t)p : avail - 1;
    if (m + 1 < sizeof out) {
        va_list ap; va_start(ap, fmt);
        int n = vsnprintf(out + m, sizeof out - m, fmt, ap);
        va_end(ap);
        if (n < 0) return;
        avail = sizeof out - m;
        m += (size_t)n < avail ? (size_t)n : avail - 1;
    }
    /* TITANIA_LOG=<file>: every Titania process appends there, including children whose stderr
     * was redirected (the fd is opened once; O_APPEND keeps lines whole across processes) */
    tt_process::tt_log_write_raw(out, m);
}
/* a trace of a path a program can run in a tight loop (an anti-cheat's sweep over pids or memory: tens of MB of log):
 * true for the first `first` lines of counter n, then one line saying that further ones of `what` are left
 * out; a tenth as many again 10 s later, and so on, so that a late thread or failure is not hidden for good. Calls that fail
 * have a counter for each error, `n[err % 64]`: the frequent ones do not use up the lines of a rare one.
 * n: the number of lines while there are some left, then the second (CLOCK_MONOTONIC) at which they ran out */
bool tt_trace_budget_of(unsigned *n, const char *what, unsigned first)
{
    constexpr unsigned USED_UP = 0x80000000u;
    unsigned old = __atomic_load_n(n, __ATOMIC_RELAXED), lines;
    bool have_now = false;
    unsigned now = 0;
    auto get_now = [&]() -> unsigned {
        if (!have_now) {
            timespec ts = {};
            clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
            now = (unsigned)ts.tv_sec & ~USED_UP;
            have_now = true;
        }
        return now;
    };
    do {
        lines = old;
        if (old & USED_UP) {
            if (((get_now() - old) & ~USED_UP) < 10) return false;
            lines = first - std::max(first / 10, 1u);
        }
    } while (!__atomic_compare_exchange_n(n, &old, lines < first ? lines + 1 : USED_UP | get_now(), true, __ATOMIC_RELAXED, __ATOMIC_RELAXED));
    if (lines >= first) tt_log("%s: further lines are not logged for up to 10 s\n", what);
    return lines < first;
}
bool tt_trace_budget(unsigned *n, const char *what) { return tt_trace_budget_of(n, what, 200); }
int tt_process::log_fd_cached = -2;
int tt_process::tt_log_fd(void)
{
    int fd = __atomic_load_n(&log_fd_cached, __ATOMIC_ACQUIRE);
    if (fd == -2) {
        const char *p = getenv("TITANIA_LOG");
        int opened = p && *p ? tt_open_eintr(p, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644) : -1;
        int expected = -2;
        if (!__atomic_compare_exchange_n(&log_fd_cached, &expected, opened, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            if (opened >= 0) close(opened);
            return expected;
        }
        return opened;
    }
    return fd;
}
/* Async-signal-safe accessor: never calls getenv() or open(); returns cached fd or -1. */
int tt_process::tt_log_fd_cached(void)
{
    int fd = __atomic_load_n(&log_fd_cached, __ATOMIC_ACQUIRE);
    return fd >= 0 ? fd : -1;
}

/* Async buffered log writer: keeps hot runtime/DXVK/VKD3D threads off blocking write(log_fd) stalls
 * while preserving O_APPEND whole-line writes, zero threads when silent/CLI, and lossless flush on exit. */
struct log_chunk {
    log_chunk *next;
    size_t cap;
    size_t len;
    char *data() { return reinterpret_cast<char *>(this + 1); }
};
static constexpr size_t LOG_CHUNK_CAP = 64u << 10;
static constexpr unsigned LOG_MAX_SPARES = 2;
static int log_async_allowed;   /* 0 in early main / CLI; set to 1 in win_main_thread before tt_load_exe */
static int log_sync_mode;       /* 1 once flushing/exiting/signaled/forked child: direct write() */
static int log_started;         /* 0 = not started, 1 = writer running, -1 = pthread_create failed */
static pthread_mutex_t log_start_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t log_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t log_cv = PTHREAD_COND_INITIALIZER;
static pthread_cond_t log_done_cv = PTHREAD_COND_INITIALIZER;
static log_chunk *log_head, *log_tail, *log_spare;
static unsigned log_spare_cnt;
static bool log_writer_busy;
static unsigned log_flush_waiters;
static bool log_stop;

static void log_write_all(int fd, const char *buf, size_t n)
{
    while (n) {
        ssize_t w = write(fd, buf, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return;
        buf += w;
        n -= (size_t)w;
    }
}
static void log_write_direct(const char *buf, size_t n)
{
    int fd = tt_log_fd();
    log_write_all(fd >= 0 ? fd : 2, buf, n);
}
static log_chunk *log_chunk_alloc(size_t need)
{
    size_t cap = need > LOG_CHUNK_CAP ? need : LOG_CHUNK_CAP;
    if (cap > SIZE_MAX - sizeof(log_chunk)) return nullptr;
    auto *c = (log_chunk *)malloc(sizeof(log_chunk) + cap);
    if (!c) return nullptr;
    c->next = nullptr;
    c->cap = cap;
    c->len = 0;
    return c;
}
static void log_atfork_child(void)
{
    __atomic_store_n(&log_sync_mode, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&log_started, 0, __ATOMIC_RELAXED);
    log_head = log_tail = log_spare = nullptr;
    log_spare_cnt = 0;
    log_writer_busy = false;
    log_flush_waiters = 0;
    log_stop = false;
    log_mu = PTHREAD_MUTEX_INITIALIZER;
    log_cv = PTHREAD_COND_INITIALIZER;
    log_done_cv = PTHREAD_COND_INITIALIZER;
    log_start_mu = PTHREAD_MUTEX_INITIALIZER;
}
static void *log_writer_main(void *)
{
    extern int tt_anticheat_main_launcher(void);
    if (getenv("EAC_LAUNCHERDIR") || tt_anticheat_main_launcher() == 2)
        syscall(SYS_prctl, PR_SET_NAME, "tt-log-writer", 0, 0, 0);
    else
        pthread_setname_np(pthread_self(), "tt-log-writer");
    for (;;) {
        log_chunk *batch = nullptr;
        {
            tt::SysvScopedLock l(log_mu);
            while (!log_head && !log_stop) {
                log_writer_busy = false;
                if (log_flush_waiters) pthread_cond_broadcast(&log_done_cv);
                pthread_cond_wait(&log_cv, &log_mu);
            }
            if (!log_head && log_stop) {
                log_writer_busy = false;
                if (log_flush_waiters) pthread_cond_broadcast(&log_done_cv);
                break;
            }
            batch = log_head;
            log_head = log_tail = nullptr;
            log_writer_busy = true;
        }
        int fd = tt_log_fd();
        int target = fd >= 0 ? fd : 2;
        log_chunk *keep_head = nullptr, *keep_tail = nullptr, *to_free = nullptr;
        unsigned keep_cnt = 0;
        while (batch) {
            log_chunk *c = batch;
            batch = c->next;
            c->next = nullptr;
            if (c->len) log_write_all(target, c->data(), c->len);
            c->len = 0;
            if (c->cap == LOG_CHUNK_CAP && keep_cnt < LOG_MAX_SPARES) {
                if (keep_tail) keep_tail->next = c;
                else keep_head = c;
                keep_tail = c;
                keep_cnt++;
            } else {
                c->next = to_free;
                to_free = c;
            }
        }
        if (keep_head) {
            tt::SysvScopedLock l(log_mu);
            while (keep_head) {
                log_chunk *c = keep_head;
                keep_head = c->next;
                if (log_spare_cnt < LOG_MAX_SPARES) {
                    c->next = log_spare;
                    log_spare = c;
                    log_spare_cnt++;
                } else {
                    c->next = to_free;
                    to_free = c;
                }
            }
        }
        while (to_free) {
            log_chunk *c = to_free;
            to_free = c->next;
            free(c);
        }
    }
    return nullptr;
}
static int log_ensure_started(void)
{
    static pthread_once_t hooks_once = PTHREAD_ONCE_INIT;
    pthread_once(&hooks_once, [] {
        pthread_atfork(nullptr, nullptr, log_atfork_child);
        atexit(tt_process::tt_log_flush_sync);
    });
    tt::SysvScopedLock sl(log_start_mu);
    int st = __atomic_load_n(&log_started, __ATOMIC_ACQUIRE);
    if (st != 0) return st;
    if (__atomic_load_n(&log_sync_mode, __ATOMIC_ACQUIRE)) return -1;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    long min_stk = sysconf(_SC_THREAD_STACK_MIN);
    size_t stk_sz = (min_stk > 0 && (size_t)min_stk > (128u << 10)) ? (size_t)min_stk : (128u << 10);
    pthread_attr_setstacksize(&attr, stk_sz);
    sigset_t all, prev;
    sigfillset(&all);
    sigdelset(&all, SIGSEGV);
    sigdelset(&all, SIGBUS);
    sigdelset(&all, SIGFPE);
    sigdelset(&all, SIGILL);
    sigdelset(&all, SIGABRT);
    pthread_sigmask(SIG_SETMASK, &all, &prev);
    pthread_t th;
    int rc = pthread_create(&th, &attr, log_writer_main, nullptr);
    pthread_sigmask(SIG_SETMASK, &prev, nullptr);
    pthread_attr_destroy(&attr);
    if (rc == 0) {
        __atomic_store_n(&log_started, 1, __ATOMIC_SEQ_CST);
        return 1;
    }
    __atomic_store_n(&log_started, -1, __ATOMIC_RELEASE);
    return -1;
}
extern __thread int tt_in_fault_handler;
extern __thread bool tt_unwind_ending;
void tt_process::tt_log_write_raw(const char *buf, size_t n)
{
    if (!buf || !n) return;
    int saved_errno = errno;
    if (__builtin_expect(::tt_in_fault_handler != 0 || ::tt_unwind_ending, 0)) {
        int fd = tt_log_fd_cached();
        log_write_all(fd >= 0 ? fd : 2, buf, n);
        errno = saved_errno;
        return;
    }
    if (!__atomic_load_n(&log_async_allowed, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&log_sync_mode, __ATOMIC_ACQUIRE)) {
        log_write_direct(buf, n);
        errno = saved_errno;
        return;
    }
    int st = __atomic_load_n(&log_started, __ATOMIC_ACQUIRE);
    if (st == 0) st = log_ensure_started();
    if (st != 1) {
        log_write_direct(buf, n);
        errno = saved_errno;
        return;
    }
    log_chunk *fresh = nullptr;
    for (;;) {
        bool need_wake = false;
        bool fallback_direct = false;
        bool need_alloc = false;
        {
            tt::SysvScopedLock l(log_mu);
            if (__atomic_load_n(&log_sync_mode, __ATOMIC_SEQ_CST)) {
                fallback_direct = true;
            } else if (log_tail && log_tail->len + n <= log_tail->cap) {
                memcpy(log_tail->data() + log_tail->len, buf, n);
                log_tail->len += n;
            } else {
                log_chunk *c = nullptr;
                if (fresh && fresh->cap >= n) {
                    c = fresh;
                    fresh = nullptr;
                } else if (log_spare && log_spare->cap >= n) {
                    c = log_spare;
                    log_spare = c->next;
                    c->next = nullptr;
                    log_spare_cnt--;
                }
                if (!c) {
                    need_alloc = true;
                } else {
                    memcpy(c->data(), buf, n);
                    c->len = n;
                    c->next = nullptr;
                    if (log_tail) log_tail->next = c;
                    else { log_head = c; need_wake = true; }
                    log_tail = c;
                }
            }
        }
        if (fallback_direct) {
            free(fresh);
            log_write_direct(buf, n);
            errno = saved_errno;
            return;
        }
        if (need_alloc) {
            free(fresh);
            fresh = log_chunk_alloc(n);
            if (!fresh) {
                log_write_direct(buf, n);
                errno = saved_errno;
                return;
            }
            continue;
        }
        free(fresh);
        if (need_wake) pthread_cond_signal(&log_cv);
        errno = saved_errno;
        return;
    }
}
void tt_process::tt_log_flush_sync(void)
{
    __atomic_store_n(&log_sync_mode, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&log_started, __ATOMIC_SEQ_CST) != 1) return;
    struct timespec dl = {};
    clock_gettime(CLOCK_MONOTONIC, &dl);
    dl.tv_sec += 1;   /* bounded 1 s wait: well under shutdown_watchdog (5 s) and test_exit_waits_1440 (2 s) */
    tt::SysvScopedLock l(log_mu);
    log_stop = true;
    pthread_cond_signal(&log_cv);
    log_flush_waiters++;
    while (log_head || log_writer_busy) {
        if (pthread_cond_clockwait(&log_done_cv, &log_mu, CLOCK_MONOTONIC, &dl) == ETIMEDOUT)
            break;
    }
    log_flush_waiters--;
}

void tt_milestone_slow(int kind, const char *what)
{
    static int seen[TT_MS_COUNT];
    if (kind < 0 || kind >= TT_MS_COUNT || __atomic_exchange_n(&seen[kind], 1, __ATOMIC_RELAXED)) return;
    tt_log("milestone: %s\n", what);
}

#ifdef __x86_64__
extern "C" WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall3_ms(long nr, long a1, long a2, long a3);
extern long tt_kuser_wait(long nr, long a, long b, long c, long d, long e, long f);
static WINAPI __attribute__((noinline, cold)) int tt_futex_set_errno_ms(long r)
{
    errno = (int)-r;
    return -1;
}
static WINAPI __attribute__((noinline, cold)) void tt_kuser_woke_ms(void)
{
    tt_kuser_woke();
}
static WINAPI __attribute__((noinline, cold)) int tt_futex_wait_slow(uint32_t *addr, uint32_t val, const struct timespec *rel)
{
    return (int)tt_wait_syscall(SYS_futex, addr, FUTEX_WAIT_PRIVATE, val, rel, NULL, 0);
}
static WINAPI __attribute__((noinline, cold)) int tt_futex_wake_slow(uint32_t *addr, int n)
{
    return (int)tt_wake_syscall(SYS_futex, addr, FUTEX_WAKE_PRIVATE, n, NULL, NULL, 0);
}
#endif

WINAPI TT_NOSP int tt_futex_wait(uint32_t *addr, uint32_t val, const struct timespec *rel)
{
#ifdef __x86_64__
    if (__builtin_expect((void *)tt_wait_syscall == (void *)tt_kuser_wait, 1)) {
        uint32_t *mark = tt_own_wait_mark();
        if (mark && *mark == TT_WAIT_OWN) mark = nullptr;
        if (mark) __atomic_store_n(mark, 1, __ATOMIC_RELEASE);
        long r = tt_host_syscall6_ms(SYS_futex, (long)(uintptr_t)addr, FUTEX_WAIT_PRIVATE, (long)val, (long)(uintptr_t)rel, 0, 0);
        if (mark) {
            __atomic_store_n(mark, 0, __ATOMIC_RELEASE);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(!__atomic_load_n(&tt_kuser_mapped, __ATOMIC_ACQUIRE), 0)) tt_kuser_woke_ms();
        }
        if (__builtin_expect((unsigned long)r >= (unsigned long)-4095L, 0)) return tt_futex_set_errno_ms(r);
        return (int)r;
    }
    return tt_futex_wait_slow(addr, val, rel);
#else
    return (int)tt_wait_syscall(SYS_futex, addr, FUTEX_WAIT_PRIVATE, val, rel, NULL, 0);
#endif
}
WINAPI TT_NOSP int tt_futex_wake(uint32_t *addr, int n)
{
#ifdef __x86_64__
    if (__builtin_expect(tt_wake_syscall == syscall, 1)) {
        long r = tt_host_syscall6_ms(SYS_futex, (long)(uintptr_t)addr, FUTEX_WAKE_PRIVATE, (long)n, 0, 0, 0);
        if (__builtin_expect((unsigned long)r >= (unsigned long)-4095L, 0)) return tt_futex_set_errno_ms(r);
        return (int)r;
    }
    return tt_futex_wake_slow(addr, n);
#else
    return (int)tt_wake_syscall(SYS_futex, addr, FUTEX_WAKE_PRIVATE, n, NULL, NULL, 0);
#endif
}

WINAPI TT_NOSP uint64_t tt_monotonic_100ns_ms(void)
{
#ifdef __x86_64__
    struct timespec ts = {};
    tt_host_syscall3_ms(SYS_clock_gettime, CLOCK_MONOTONIC, (long)(uintptr_t)&ts, 0);
    return (uint64_t)ts.tv_sec * 10000000ull + (uint64_t)ts.tv_nsec / 100u;
#else
    return tt_host_monotonic_100ns();
#endif
}
__attribute__((no_stack_protector)) uint64_t tt_monotonic_100ns(void) { return tt_host_monotonic_100ns(); }
int32_t tt_suspend_test_ms;   /* kuser.cpp: TITANIA_TEST_SUSPEND_OFFSET_MS; written once, by one thread */
__attribute__((no_stack_protector)) uint64_t tt_boottime_100ns(void) { return tt_host_boottime_100ns(); }

/* CLOCK_BOOTTIME - CLOCK_MONOTONIC in ns (include/titania.h). The kernel keeps the difference constant between
 * two suspends, so it is measured once and cached: converted time stamps then differ by exactly what the
 * originals did. Every call checks the cache against one reading of both clocks (the caller's CLOCK_MONOTONIC
 * reading and a CLOCK_BOOTTIME read): a suspend lasts milliseconds at least, so a disagreement of more than
 * 0.5 ms is a resume (or a reading that is not fresh, the thread was preempted in between) and measures again.
 * The check does not depend on how fast the clocks are read: with a clocksource that is a system call (hpet,
 * acpi_pm, what the kernel falls back to when it marks the TSC unstable, often at a resume) the pair is a few
 * us apart, far below the threshold. The KUSER_SHARED_DATA updater (kuser.cpp) calls it for the page's
 * InterruptTimeBias when its tick's own two clock reads say the difference moved. */
uint32_t tt_test_clock_slow_ns;   /* TITANIA_TEST_SLOW_CLOCK_US (tests, kuser.cpp): the bias' clock reads take that long, as with hpet */
static WINAPI __attribute__((noinline, cold, no_stack_protector)) void clock_spin(uint32_t ns)
{
    struct timespec a, b; clock_gettime(CLOCK_MONOTONIC_RAW, &a);
    do { __builtin_ia32_pause(); clock_gettime(CLOCK_MONOTONIC_RAW, &b); } while ((b.tv_sec - a.tv_sec) * 1000000000LL + (b.tv_nsec - a.tv_nsec) < (long long)ns);
}
static inline __attribute__((no_stack_protector)) int64_t clock_ns(clockid_t id)
{
    uint32_t slow = tt_test_clock_slow_ns;
    struct timespec ts;
    if (__builtin_expect(slow != 0, 0)) clock_spin(slow / 2);   /* the reading falls somewhere inside the slow call */
    clock_gettime(id, &ts);
    if (__builtin_expect(slow != 0, 0)) clock_spin(slow / 2);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}
static inline TT_NOSP int64_t clock_ns_ms(clockid_t id)
{
#ifdef __x86_64__
    uint32_t slow = tt_test_clock_slow_ns;
    struct timespec ts = {};
    if (__builtin_expect(slow != 0, 0)) clock_spin(slow / 2);
    tt_host_syscall3_ms(SYS_clock_gettime, (long)id, (long)(uintptr_t)&ts, 0);
    if (__builtin_expect(slow != 0, 0)) clock_spin(slow / 2);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
#else
    return clock_ns(id);
#endif
}
static inline __attribute__((no_stack_protector)) int64_t boot_ns(void)
{
    int32_t ms = __atomic_load_n(&tt_suspend_test_ms, __ATOMIC_RELAXED);
    return clock_ns(CLOCK_BOOTTIME) + (int64_t)ms * 1000000 + (ms ? tt_suspend_test_sub_ns : 0);
}
static inline TT_NOSP int64_t boot_ns_ms(void)
{
    int32_t ms = __atomic_load_n(&tt_suspend_test_ms, __ATOMIC_RELAXED);
    return clock_ns_ms(CLOCK_BOOTTIME) + (int64_t)ms * 1000000 + (ms ? tt_suspend_test_sub_ns : 0);
}
static int64_t suspend_bias = INT64_MIN;   /* INT64_MIN: not measured yet */
/* The bias lies in [b - m2, b - m1] for every BOOTTIME reading b between two MONOTONIC readings m1 <= m2: the
 * intersection of a few such intervals (a few ns wide with vDSO clocks; as wide as a clock read otherwise, or
 * when the thread keeps being preempted). A resume between two tries moves the bias: the intervals no longer
 * intersect and the measurement starts over.
 * The result is the interval's lower end rounded down to QPC's tick (100 ns), or 0 when the interval holds 0:
 *  - never more than the true difference (but for the width of the interval when it holds 0), so a converted
 *    time is never ahead of what QueryPerformanceCounter reads at that instant (at most one tick plus the
 *    interval's width behind);
 *  - a multiple of the tick, so a grid of CLOCK_MONOTONIC times rounds in QPC ticks as it did unconverted;
 *  - exactly 0 on a host that never suspended (the difference is 0 there, the interval starts a few ns below);
 *  - negative, with its sign, when CLOCK_BOOTTIME is behind CLOCK_MONOTONIC: a time namespace can set them so
 *    (unshare -T, CRIU restores). Bug: that was clamped to 0, so converted times ran ahead of QPC by the
 *    difference and every conversion took the measuring path (the cache never agreed with the clocks). Only
 *    the page's unsigned InterruptTimeBias is clamped (kuser.cpp). */
static int64_t suspend_bias_measure(void)
{
    int64_t lo = INT64_MIN, hi = INT64_MAX;
    for (int i = 0; i < 8 || hi - lo > 1000; i++) {
        int64_t m1 = clock_ns(CLOCK_MONOTONIC), b = boot_ns(), m2 = clock_ns(CLOCK_MONOTONIC);
        if (b - m2 > hi || b - m1 < lo) { lo = b - m2; hi = b - m1; i = 0; continue; }
        if (b - m2 > lo) lo = b - m2;
        if (b - m1 < hi) hi = b - m1;
        if (i >= 24) break;   /* slow clock reads, or preempted every time: the best there is */
    }
    if (lo > 0) return lo - lo % 100;
    if (hi >= 0) return 0;
    return lo - (lo % 100 + 100) % 100;   /* rounded down, also below 0 */
}
uint32_t tt_suspend_bias_epoch;
static WINAPI __attribute__((noinline, cold)) int64_t suspend_bias_refresh(int64_t seen)
{
    int64_t bias = suspend_bias_measure();
    for (;;) {
        /* no resume, the caller's readings were only far apart: the cached value stays, to the ns */
        if (seen != INT64_MIN && bias - seen > -500000 && bias - seen < 500000) return seen;
        /* never regress a previously published suspend bias (e.g. concurrent thread already stored a newer resume) */
        if (seen != INT64_MIN && seen > bias) return seen;
        /* Bump epoch and invalidate TSC QPC cache BEFORE publishing the new suspend_bias so no reader
         * observing the post-resume bias can still see ready==1 with a stale pre-suspend TSC boot0_ns,
         * and kuser::update_clocks cannot re-arm ready=1 over a concurrent resume. */
        if (seen != INT64_MIN) {
            __atomic_add_fetch(&tt_suspend_bias_epoch, 1u, __ATOMIC_RELEASE);
            __atomic_store_n(&tt_qpc_tsc_state.ready, 0, __ATOMIC_RELEASE);
            __atomic_add_fetch(&tt_suspend_bias_epoch, 1u, __ATOMIC_RELEASE);
        }
        if (__atomic_compare_exchange_n(&suspend_bias, &seen, bias, false, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
            if (seen != INT64_MIN)
                __atomic_add_fetch(&tt_suspend_bias_epoch, 1u, __ATOMIC_RELEASE);
            return bias;
        }
        /* CAS failed: seen now holds the current suspend_bias; re-check against it. */
    }
}
static inline __attribute__((always_inline, no_stack_protector)) int64_t suspend_bias_at_inline(int64_t mono_ns)
{
    int64_t b = boot_ns_ms();
    int64_t cached = __atomic_load_n(&suspend_bias, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cached != INT64_MIN, 1)) {   /* the sentinel is tested first: b - mono_ns - INT64_MIN overflows */
        int64_t d = b - mono_ns - cached;
        if (__builtin_expect(d > -500000 && d < 500000, 1)) return cached;
    }
    return suspend_bias_refresh(cached);
}
WINAPI TT_NOSP int64_t tt_suspend_bias_ns_at(int64_t mono_ns) { return suspend_bias_at_inline(mono_ns); }
WINAPI TT_NOSP int64_t tt_suspend_bias_ns(void) { return suspend_bias_at_inline(clock_ns_ms(CLOCK_MONOTONIC)); }

/* ------------------------------------------------------------------ unicode */

WINAPI size_t tt_wcslen(const WCHAR *w) { return w ? tt_u16_len(w) : 0; }

static WINAPI __attribute__((noinline, no_stack_protector, optimize("no-tree-loop-distribute-patterns")))
int u8_to_u16(const char *s, int slen, WCHAR *out, int outlen, bool wtf8)
{
    size_t n;
    if (slen < 0) {
        size_t l = 0;
        while (s[l]) l++;
        if (l >= (size_t)INT_MAX) return -1;
        n = l + 1;
    } else {
        n = (size_t)slen;
    }
    return tt_u8_to_u16(s, n, out, outlen, wtf8);
}

WINAPI __attribute__((no_stack_protector)) int tt_utf8_to_utf16(const char *s, int slen, WCHAR *out, int outlen)
{
    return u8_to_u16(s, slen, out, outlen, false);
}

int tt_wtf8_to_utf16(const char *s, int slen, WCHAR *out, int outlen)
{
    return u8_to_u16(s, slen, out, outlen, true);
}

WINAPI __attribute__((no_stack_protector)) int tt_utf16_to_utf8(const WCHAR *w, int wlen, char *out, int outlen)
{
    size_t n;
    if (wlen < 0) {
        size_t l = tt_wcslen(w);
        if (l >= (size_t)(INT_MAX / 3)) return -1;
        n = l + 1;
    } else {
        n = (size_t)wlen;
        if (n > (size_t)(INT_MAX / 3)) return -1;
    }
    return tt_u16_to_wtf8(w, n, out, outlen);
}

WINAPI char *tt_w2u(const WCHAR *w, int len)
{
    if (!w) return NULL;
    size_t raw_wl = len < 0 ? tt_wcslen(w) : (size_t)len;
    if (raw_wl > (size_t)(INT_MAX / 3)) return NULL;
    int wl = (int)raw_wl;
    int n = tt_utf16_to_utf8(w, wl, NULL, 0);
    if (n < 0) return NULL;
    char *s = (char *)malloc((size_t)n + 1);
    if (!s) return NULL;
    if (n && __builtin_expect(tt_utf16_to_utf8(w, wl, s, n) != n, 0)) {   /* another thread changes the program's string since the count: from a copy */
        free(s); s = NULL;
        WCHAR *c = (WCHAR *)malloc(((size_t)wl + 1) * sizeof(WCHAR));
        if (!c) return NULL;
        for (int i = 0; i < wl; i++) c[i] = ((const volatile WCHAR *)w)[i];   /* (memcpy can go by bytes: a half of each of two characters, a 0 even) */
        n = tt_utf16_to_utf8(c, wl, NULL, 0);
        if (n >= 0 && (s = (char *)calloc((size_t)n + 1, 1)) && n) tt_utf16_to_utf8(c, wl, s, n);
        free(c);
        if (!s) return NULL;
    }
    s[n] = 0;
    return s;
}

/* the way back from tt_w2u, for half a surrogate pair too (bug: a name or environment value with one came back with three U+FFFD).
 * Text from outside (a server's, a certificate's): tt_a2w(s, len, 65001) */
WINAPI WCHAR *tt_u2w(const char *s, int len)
{
    if (!s) return NULL;
    size_t raw_sl = len < 0 ? strlen(s) : (size_t)len;
    if (raw_sl > (size_t)(INT_MAX - 1)) return NULL;
    int sl = (int)raw_sl;
    int n = tt_wtf8_to_utf16(s, sl, NULL, 0);
    if (n < 0 || (size_t)n > (SIZE_MAX / sizeof(WCHAR)) - 1) return NULL;
    WCHAR *w = (WCHAR *)malloc(((size_t)n + 1) * sizeof(WCHAR));
    if (!w) return NULL;
    if (n && __builtin_expect(tt_wtf8_to_utf16(s, sl, w, n) != n, 0)) {   /* as in tt_w2u */
        free(w); w = NULL;
        char *c = (char *)malloc((size_t)sl + 1);
        if (!c) return NULL;
        memcpy(c, s, (size_t)sl);
        n = tt_wtf8_to_utf16(c, sl, NULL, 0);
        if (n >= 0 && (size_t)n <= (SIZE_MAX / sizeof(WCHAR)) - 1 &&
            (w = (WCHAR *)calloc((size_t)n + 1, sizeof(WCHAR))) && n)
            tt_wtf8_to_utf16(c, sl, w, n);
        free(c);
        if (!w) return NULL;
    }
    w[n] = 0;
    return w;
}

/* ------------------------------------------------------------------ TEB / PEB */

/* Does this thread have a TEB of its own (a Windows thread)? A thread created by host code running on
 * a Windows thread inherits the creator's GS base (FS selector on i386), so that cannot tell; the
 * Windows thread this host thread is bound to (thread_bind; never unbound: a thread's TEB lives as
 * long as the host thread). Thread-local storage is the host thread's own, so unlike GS/FS it is not
 * inherited by threads host code creates: tt_thread_has_teb needs no system call (it made two,
 * arch_prctl and gettid, on every tt_ensure_thread: ~110 of PeekMessage's ~150 ns). Async-signal-safe
 * (local-exec TLS of the executable). */
__thread tt_thread *tt_process::bound_thread;
__thread bool tt_process::ensure_dtor_armed;
WINAPI __attribute__((no_stack_protector)) bool tt_thread_has_teb(void) { return bound_thread != NULL; }
#ifdef __x86_64__
static void set_gs(void *teb)
{
    extern long (*tt_unixlib_ntdll_arch_prctl(void))(int, unsigned long);
    auto ap = tt_unixlib_ntdll_arch_prctl();
    long r = ap ? ap(ARCH_SET_GS, (unsigned long)teb) : syscall(SYS_arch_prctl, ARCH_SET_GS, teb);
    if (r != 0) { perror("arch_prctl(ARCH_SET_GS)"); abort(); }
}
#else
/* 32-bit: the TEB is reached through %fs (glibc uses %gs). Each thread gets its own copy of a
 * GDT TLS entry (set_thread_area) whose base is its TEB; the selector goes into %fs. */
static int teb_gdt_entry = -1;
uint16_t tt_teb_fs;   /* the selector (util/sig_entry.h) */
static void set_gs(void *teb)
{
    struct user_desc d;
    memset(&d, 0, sizeof d);
    d.entry_number = (unsigned)__atomic_load_n(&teb_gdt_entry, __ATOMIC_ACQUIRE);
    d.base_addr = (unsigned)(uintptr_t)teb;
    d.limit = TEB_SIZE - 1;
    d.seg_32bit = 1;
    d.useable = 1;
    if (syscall(SYS_set_thread_area, &d) != 0) { perror("set_thread_area"); abort(); }
    __atomic_store_n(&teb_gdt_entry, (int)d.entry_number, __ATOMIC_RELEASE);
    unsigned short sel = (unsigned short)((d.entry_number << 3) | 3);
    __atomic_store_n(&tt_teb_fs, sel, __ATOMIC_RELAXED);
    __asm__ volatile("movw %0, %%fs" : : "r"(sel));
}
#endif

extern "C" void tt_crt_ioinfo_init(void);
extern "C" void *tt_gdi_shared_table_init(void);
extern "C" void tt_heap_peb_init(void);
extern "C" DWORD tt_nls_user_lcid(void);
static ULONG_PTR peb_affinity_mask(int n)
{
    int bits = (int)(sizeof(ULONG_PTR) * 8);
    if (n <= 0) return 1;
    if (n >= bits) return ~(ULONG_PTR)0;
    return ((ULONG_PTR)1 << n) - 1;
}
#if !TT_64
uint8_t *tt_peb64_shadow = nullptr;
static uint64_t peb_affinity_mask64(int n)
{
    if (n <= 0) return 1ull;
    if (n >= 64) return ~0ull;
    return (1ull << n) - 1ull;
}
#endif
#if TT_64
static bool eos_commit_main_teb_peb(void);
#endif
static void peb_init(void)
{
#if !TT_64
    /* Win11 WoW64 layout: PEB64 immediately precedes PEB32 (peb32 == peb64 + 0x1000). */
    uint8_t *peb_pair = (uint8_t *)tt_vm_mmap_user(2 * PEB_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (peb_pair && peb_pair != MAP_FAILED) {
        tt_peb64_shadow = peb_pair;
        tt_peb = peb_pair + PEB_SIZE;
    } else {
        tt_peb64_shadow = nullptr;
        tt_peb = (uint8_t *)tt_vm_mmap_user(PEB_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }
#else
    extern bool tt_eos_teb_arena_reserved;
    if (tt_eos_teb_arena_reserved && eos_commit_main_teb_peb()) {
        tt_peb = (uint8_t *)(uintptr_t)0x7FFDF000u;
    } else {
        tt_peb = ((uint8_t*)tt_vm_mmap_user(PEB_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    }
#endif
    *(HANDLE *)(tt_peb + PEB_Mutant) = (HANDLE)(LONG_PTR)-1;
    *(uint8_t *)(tt_peb + PEB_BitField) = 0x80u;   /* IsLongPathAwareProcess */
    *(uint32_t *)(tt_peb + PEB_CrossProcessFlags) = PEB_CPF_INITIALIZING;
    *(void **)(tt_peb + PEB_FastPebLock) = tt_fast_peb_lock_ptr();
    *(ULONG *)(tt_peb + PEB_OSMajorVersion) = TT_WIN_MAJOR;
    *(ULONG *)(tt_peb + PEB_OSMinorVersion) = TT_WIN_MINOR;
    *(USHORT *)(tt_peb + PEB_OSBuildNumber) = TT_WIN_BUILD;
    *(ULONG *)(tt_peb + PEB_OSPlatformId) = 2;
    int ncpu = tt_ncpus();
    *(ULONG *)(tt_peb + PEB_NumberOfProcessors) = (ULONG)ncpu;
    *(ULONG_PTR *)(tt_peb + PEB_ActiveProcessAffinityMask) = peb_affinity_mask(ncpu);
    *(LONGLONG *)(tt_peb + PEB_CriticalSectionTimeout) = -25920000000000LL;
    *(SIZE_T *)(tt_peb + PEB_HeapSegmentReserve) = 0x00100000;
    *(SIZE_T *)(tt_peb + PEB_HeapSegmentCommit) = 0x00002000;
    *(SIZE_T *)(tt_peb + PEB_HeapDeCommitTotalFreeThreshold) = 0x00010000;
    *(SIZE_T *)(tt_peb + PEB_HeapDeCommitFreeBlockThreshold) = 0x00001000;
    *(ULONG *)(tt_peb + PEB_GdiDCAttributeList) = 0x14u;
    *(ULONG *)(tt_peb + PEB_SessionId) = tt_session_id();   /* tt_session0_enter() updates it when session 0 is found later */
    void **tpp_list = (void **)(tt_peb + PEB_TppWorkerpList);
    tpp_list[0] = tpp_list;
    tpp_list[1] = tpp_list;
    uint8_t *ro_base = (uint8_t *)tt_vm_mmap_user(0x2000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ro_base && ro_base != MAP_FAILED) {
        /* Page 0: CSR read-only shared memory + static server data; Page 1: minimal ACTIVATION_CONTEXT_DATA ('Actx') */
        ULONG *actx = (ULONG *)(ro_base + 0x1000);
        actx[0] = 0x78746341u; /* Magic = 'Actx' */
        actx[1] = 0x20u;       /* HeaderSize */
        actx[2] = 1u;          /* FormatVersion */
        actx[3] = 0x44u;       /* TotalSize */
        actx[4] = 0x20u;       /* DefaultTocOffset */
        actx[6] = 0x30u;       /* AssemblyRosterOffset */
        actx[8] = 0x10u;       /* TOC.HeaderSize */
        actx[10] = 0x30u;      /* TOC.FirstEntryOffset */
        actx[12] = 0x14u;      /* Roster.HeaderSize (5 ULONGs) */
        /* actx[13]=HashAlgorithm, actx[14]=EntryCount stay 0 */
        actx[15] = 0x44u;      /* Roster.FirstEntryOffset */
        tt_eos_mprotect(ro_base, 0x2000, PROT_READ);
        *(void **)(tt_peb + PEB_ReadOnlySharedMemoryBase) = ro_base;
        *(void **)(tt_peb + PEB_ReadOnlyStaticServerData) = ro_base + 0x100;
        *(ULONGLONG *)(tt_peb + PEB_CsrServerReadOnlySharedMemoryBase) = (ULONGLONG)(uintptr_t)ro_base;
        *(void **)(tt_peb + PEB_SystemDefaultActivationContextData) = ro_base + 0x1000;
#if !TT_64
        tt_peb64_store_ptr(PEB64_ReadOnlySharedMemoryBase, ro_base);
        tt_peb64_store_ptr(PEB64_ReadOnlyStaticServerData, ro_base + 0x100);
        tt_peb64_store_u64(PEB64_CsrServerReadOnlySharedMemoryBase, (uint64_t)(uintptr_t)ro_base);
        tt_peb64_store_ptr(PEB64_SystemDefaultActivationContextData, ro_base + 0x1000);
#endif
    }
    /* TlsBitmap / TlsExpansionBitmap: programs (and debuggers) read the allocated TLS indexes from the PEB. The two
     * RTL_BITMAP headers are ntdll data on Windows; here they sit in the tail of the PEB page reserved for them (PEB_TlsBitmapHeaders). */
    tt_peb_bitmap *bm = (tt_peb_bitmap *)(tt_peb + PEB_TlsBitmapHeaders);
    bm[0] = { TLS_MINIMUM_AVAILABLE, (ULONG *)(tt_peb + PEB_TlsBitmapBits) };
    bm[1] = { TLS_EXPANSION_SLOTS, (ULONG *)(tt_peb + PEB_TlsExpansionBitmapBits) };
    *(void **)(tt_peb + PEB_TlsBitmap) = &bm[0];
    *(void **)(tt_peb + PEB_TlsExpansionBitmap) = &bm[1];
    { extern void tt_tls_init_peb(void); tt_tls_init_peb(); }
    tt_loader_publish_lock();
    tt_apiset_map_init();
    tt_nls_codepage_sync();
#if !TT_64
    /* WoW64 PEB64 shadow (at tt_peb - 0x1000) + embedded WOW64INFO at PEB32+0x480 (Win11 26100 layout). */
    if (tt_peb64_shadow) {
        *(uint8_t *)(tt_peb64_shadow + PEB64_BitField) = 0x80u; /* IsLongPathAwareProcess */
        *(uint64_t *)(tt_peb64_shadow + PEB64_Mutant) = (uint64_t)(int64_t)-1; /* Mutant */
        *(uint32_t *)(tt_peb64_shadow + PEB64_CrossProcessFlags) = PEB_CPF_INITIALIZING;  /* CrossProcessFlags */
        *(ULONG *)(tt_peb64_shadow + PEB64_NumberOfProcessors) = (ULONG)ncpu;
        *(LONGLONG *)(tt_peb64_shadow + PEB64_CriticalSectionTimeout) = -25920000000000LL;
        *(uint64_t *)(tt_peb64_shadow + PEB64_HeapSegmentReserve) = 0x00100000ull;
        *(uint64_t *)(tt_peb64_shadow + PEB64_HeapSegmentCommit) = 0x00002000ull;
        *(uint64_t *)(tt_peb64_shadow + PEB64_HeapDeCommitTotalFreeThreshold) = 0x00010000ull;
        *(uint64_t *)(tt_peb64_shadow + PEB64_HeapDeCommitFreeBlockThreshold) = 0x00001000ull;
        *(ULONG *)(tt_peb64_shadow + PEB64_GdiDCAttributeList) = 0x14u;
        *(ULONG *)(tt_peb64_shadow + PEB64_OSMajorVersion) = TT_WIN_MAJOR;
        *(ULONG *)(tt_peb64_shadow + PEB64_OSMinorVersion) = TT_WIN_MINOR;
        *(USHORT *)(tt_peb64_shadow + PEB64_OSBuildNumber) = TT_WIN_BUILD;
        *(ULONG *)(tt_peb64_shadow + PEB64_OSPlatformId) = 2;
        *(uint64_t *)(tt_peb64_shadow + PEB64_ActiveProcessAffinityMask) = peb_affinity_mask64(ncpu);
        *(ULONG *)(tt_peb64_shadow + PEB64_SessionId) = *(ULONG *)(tt_peb + PEB_SessionId);
        uint64_t tpp64 = (uint64_t)(uintptr_t)(tt_peb64_shadow + PEB64_TppWorkerpList);
        *(uint64_t *)(tt_peb64_shadow + PEB64_TppWorkerpList) = tpp64;
        *(uint64_t *)(tt_peb64_shadow + PEB64_TppWorkerpList + 8u) = tpp64;
    }
    struct {
        ULONG NativeSystemPageSize, CpuFlags, Wow64ExecuteFlags, unknown;
        alignas(8) uint64_t SectionHandle, CrossProcessWorkList;
        USHORT NativeMachineType, EmulatedMachineType;
        ULONG _pad;
    } wi{};
    static_assert(sizeof wi == 40, "WOW64INFO in PEB32");
    wi.NativeSystemPageSize = 4096;
    wi.CpuFlags = 1 /* WOW64_CPUFLAGS_MSFT64 */;
    wi.NativeMachineType = 0x8664;
    wi.EmulatedMachineType = 0x014C;
    memcpy(tt_peb + 0x480, &wi, sizeof wi);
#endif
    *(void **)(tt_peb + PEB_GdiSharedHandleTable) = tt_gdi_shared_table_init();
    HANDLE proc_heap = tt_get_process_heap();
    *(HANDLE *)(tt_peb + PEB_ProcessHeap) = proc_heap;
    tt_heap_peb_init();
    tt_crt_ioinfo_init();   /* block0 on the <8 TB process heap before tt_crt_inherit_fds */
    RTL_USER_PROCESS_PARAMETERS *pp = (RTL_USER_PROCESS_PARAMETERS *)tt_heap_alloc(sizeof *pp, true);
    if (!pp) pp = (RTL_USER_PROCESS_PARAMETERS *)calloc(1, sizeof *pp);
    pp->MaximumLength = pp->Length = sizeof *pp;
    *(RTL_USER_PROCESS_PARAMETERS **)(tt_peb + PEB_ProcessParameters) = pp;
}

/* PATH gets the directories of `dirs` (';'-separated) it does not have yet (any case, a trailing backslash
 * ignored), in one step under the environment lock (a SetEnvironmentVariable("PATH") of another thread is
 * not lost); true when it changed */
static bool env_path_merge(const std::string &dirs)
{
    pthread_mutex_lock(&tt_env_lock);
    int i = env_find("PATH", 4);
    const char *cur = i >= 0 ? tt_env[i] + 5 : "";
    size_t cur_len = strlen(cur);
    std::string path;
    if (!tt::try_str_reserve(path, cur_len)) { pthread_mutex_unlock(&tt_env_lock); return false; }
    path.assign(cur, cur_len);
    bool changed = false;
    for (size_t s = 0; s <= dirs.size();) {
        size_t e = dirs.find(';', s);
        if (e == std::string::npos) e = dirs.size();
        const char *dp = dirs.data() + s;
        size_t dlen = e - s;
        s = e + 1;
        if (!dlen) continue;
        size_t dn = dlen - (dp[dlen - 1] == '\\' ? 1 : 0);
        bool have = false;
        for (size_t q = 0; q <= path.size() && !have;) {
            size_t qe = path.find(';', q);
            if (qe == std::string::npos) qe = path.size();
            size_t pn = qe - q - (qe > q && path[qe - 1] == '\\' ? 1 : 0);
            have = pn == dn && !strncasecmp(path.c_str() + q, dp, pn);
            q = qe + 1;
        }
        if (have) continue;
        const bool need_sep = !path.empty() && path.back() != ';';
        size_t add = dlen + (need_sep ? 1u : 0u), need = 0;
        if (__builtin_add_overflow(path.size(), add, &need) || !tt::try_str_reserve(path, need)) {
            pthread_mutex_unlock(&tt_env_lock);
            return false;
        }
        if (need_sep) path += ';';
        path.append(dp, dlen);
        changed = true;
    }
    void *evict = changed ? env_set_locked("PATH", 4, path.c_str()) : NULL;
    pthread_mutex_unlock(&tt_env_lock);
    env_free_evict(evict);
    return changed;
}

/* The environment Windows gives a new logon's programs from the registry: the values of
 * HKLM\System\CurrentControlSet\Control\Session Manager\Environment, then those of HKCU\Environment, which
 * win (except Path: the system's followed by the user's). Per key the REG_SZ values first, then the
 * REG_EXPAND_SZ ones, expanded against what is known by then (Windows' order: an expandable Path may name
 * a plain variable of its key). The Path directories are appended to PATH when it does not have them yet
 * (installers put theirs there: the PhysX System Software, SDK tools); other variables are set when the
 * environment did not have them before (what the host passes in and Titania's defaults win). Values longer
 * than 32767 characters and names with '=' are skipped. Called by a process started from Linux (a child of
 * a Windows process inherits its parent's block) and, path_only, when a redistributable install added a
 * directory to the Path (src/redist.cpp): then only PATH changes, so a variable the program removed stays
 * removed. True when PATH changed. Needs a TEB. */
bool tt_registry_environment(bool path_only)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    auto open = (open_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    auto close = (close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    if (!open || !close) return false;
    DWORD saved = tt_get_last_error();
    struct var { std::string name, value; };
    std::vector<var> vars;   /* the registry's block: HKLM's, overlaid by HKCU's */
    auto find = [&](const std::string &n) -> var * {
        for (var &v : vars) if (!strcasecmp(v.name.c_str(), n.c_str())) return &v;
        return nullptr;
    };
    /* %NAME% from the registry's block so far, else the environment; unknown names stay as written */
    auto expand = [&](const std::string &in) {
        std::string out;
        for (size_t i = 0; i < in.size();) {
            size_t e = in[i] == '%' ? in.find('%', i + 1) : std::string::npos;
            if (e == std::string::npos || e == i + 1) { out += in[i++]; continue; }
            std::string n = in.substr(i + 1, e - i - 1);
            if (var *v = find(n)) out += v->value;
            else if (char *c = tt_env_get(n.c_str())) { out += c; free(c); }
            else out += in.substr(i, e - i + 1);
            i = e + 1;
        }
        return out;
    };
    static const struct { LONG_PTR root; const char16_t *path; } keys[] = {
        { (LONG)0x80000002, u"System\\CurrentControlSet\\Control\\Session Manager\\Environment" },
        { (LONG)0x80000001, u"Environment" },
    };
    const int nkeys = tt_service_name ? 1 : 2;   /* a service: the system environment, no user's (review 162 M4) */
    std::string sys_path, user_path;
    std::vector<tt_reg_item> values;
    for (int k = 0; k < nkeys; k++) {
        HANDLE h;
        if (open((HANDLE)keys[k].root, (const WCHAR *)keys[k].path, 0, 0x20019 /* KEY_READ */, &h)) continue;
        std::vector<std::pair<std::string, std::string>> expand_later;
        tt_reg_list_values(h, values);
        close(h);
        for (auto &i : values) {
            if ((i.type != 1 /* REG_SZ */ && i.type != 2 /* REG_EXPAND_SZ */) || i.name.empty()) continue;
            if (i.data.size() > 65534) continue;   /* longer than an environment variable can be */
            i.data.resize(i.data.size() / 2 * 2);
            i.data.resize(i.data.size() + 2);   /* a terminator, also after an odd number of bytes */
            char *n8 = tt_w2u((const WCHAR *)i.name.c_str(), -1), *v8 = tt_w2u((const WCHAR *)i.data.data(), -1);
            if (n8 && v8 && !strchr(n8, '=')) {
                if (i.type == 1) {
                    if (var *v = find(n8)) v->value = v8; else vars.push_back({ n8, v8 });
                } else expand_later.push_back({ n8, v8 });
            }
            free(n8); free(v8);
        }
        for (auto &x : expand_later) {
            std::string v = expand(x.second);
            if (var *o = find(x.first)) o->value = v; else vars.push_back({ x.first, v });
        }
        if (var *p = find("PATH")) { (k ? user_path : sys_path) = p->value; p->value.clear(); }
    }
    tt_set_last_error(saved);
    if (!path_only)
        for (var &v : vars) {
            if (!strcasecmp(v.name.c_str(), "PATH")) continue;
            if (char *cur = tt_env_get(v.name.c_str())) free(cur);
            else tt_env_set(v.name.c_str(), v.value.c_str());
        }
    return env_path_merge(sys_path + ";" + user_path);
}

#if !TT_64
struct UNICODE_STRING64_ {
    USHORT Length, MaximumLength;
    ULONG pad;
    alignas(8) uint64_t Buffer;
};
struct RTL_DRIVE_LETTER_CURDIR64_ {
    USHORT Flags;
    USHORT Length;
    ULONG TimeStamp;
    UNICODE_STRING64_ DosPath;
};
struct RTL_USER_PROCESS_PARAMETERS64_ {
    ULONG MaximumLength, Length, Flags, DebugFlags;
    alignas(8) uint64_t ConsoleHandle;
    ULONG ConsoleFlags, pad0;
    alignas(8) uint64_t StdInput, StdOutput, StdError;
    UNICODE_STRING64_ CurrentDirectoryPath;
    alignas(8) uint64_t CurrentDirectoryHandle;
    UNICODE_STRING64_ DllPath, ImagePathName, CommandLine;
    alignas(8) uint64_t Environment;
    ULONG StartingX, StartingY, CountX, CountY;
    ULONG CountCharsX, CountCharsY, FillAttribute, WindowFlags, ShowWindowFlags;
    ULONG pad1;
    UNICODE_STRING64_ WindowTitle, DesktopInfo, ShellInfo, RuntimeData;
    RTL_DRIVE_LETTER_CURDIR64_ CurrentDirectores[32];
    alignas(8) uint64_t EnvironmentSize;
    alignas(8) uint64_t EnvironmentVersion;
    alignas(8) uint64_t PackageDependencyData;
    ULONG ProcessGroupId;
    ULONG LoaderThreads;
};
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS64_, ConsoleHandle) == 0x10, "RUPP64.ConsoleHandle");
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS64_, ConsoleFlags) == 0x18, "RUPP64.ConsoleFlags");
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS64_, StdInput) == 0x20, "RUPP64.StdInput");
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS64_, StdOutput) == 0x28, "RUPP64.StdOutput");
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS64_, StdError) == 0x30, "RUPP64.StdError");
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS64_, ImagePathName) == 0x60, "RUPP64.ImagePathName");
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS64_, CommandLine) == 0x70, "RUPP64.CommandLine");
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS64_, Environment) == 0x80, "RUPP64.Environment");
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS64_, WindowFlags) == 0xA4, "RUPP64.WindowFlags");
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS64_, WindowTitle) == 0xB0, "RUPP64.WindowTitle");
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS64_, DesktopInfo) == 0xC0, "RUPP64.DesktopInfo");
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS64_, ShellInfo) == 0xD0, "RUPP64.ShellInfo");
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS64_, RuntimeData) == 0xE0, "RUPP64.RuntimeData");
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS64_, EnvironmentSize) == 0x3F0, "RUPP64.EnvironmentSize");
static_assert(sizeof(RTL_USER_PROCESS_PARAMETERS64_) == 0x410, "RUPP64.size");

static RTL_USER_PROCESS_PARAMETERS64_ *peb64_params_get(const RTL_USER_PROCESS_PARAMETERS **pp_out)
{
    if (!tt_peb64_shadow || !tt_peb) return nullptr;
    void *pp_raw = nullptr;
    if (!tt_peek_ptr(tt_peb + PEB_ProcessParameters, &pp_raw) || !pp_raw) return nullptr;
    const RTL_USER_PROCESS_PARAMETERS *pp = (const RTL_USER_PROCESS_PARAMETERS *)pp_raw;
    if (!tt_mem_readable(pp, sizeof *pp)) return nullptr;
    int64_t p64_raw = 0;
    if (!tt_peek_i64(tt_peb64_shadow + 0x20 /* PEB64_ProcessParameters */, &p64_raw)) return nullptr;
    uint64_t p64_addr = (uint64_t)p64_raw;
    if (!p64_addr || p64_addr > UINT32_MAX) return nullptr;
    RTL_USER_PROCESS_PARAMETERS64_ *p64 = (RTL_USER_PROCESS_PARAMETERS64_ *)(uintptr_t)p64_addr;
    if (!tt_mem_writable(p64, sizeof *p64)) return nullptr;
    *pp_out = pp;
    return p64;
}

static inline void peb64_poke_u64(uint64_t *dst, uint64_t val)
{
    uint32_t *w = (uint32_t *)dst;
    tt_poke<false>(&w[1], (uint32_t)(val >> 32));
    tt_poke<true>(&w[0], (uint32_t)val);
}

void tt_process::peb64_params_sync_cwd(void)
{
    const RTL_USER_PROCESS_PARAMETERS *pp = nullptr;
    RTL_USER_PROCESS_PARAMETERS64_ *p64 = peb64_params_get(&pp);
    if (!p64) return;
    void *buf = nullptr, *hdl = nullptr;
    uint32_t lens = 0;
    if (tt_peek_ptr(&pp->CurrentDirectoryPath.Buffer, &buf)) peb64_poke_u64(&p64->CurrentDirectoryPath.Buffer, (uint64_t)(uintptr_t)buf);
    if (tt_peek_u32(&pp->CurrentDirectoryPath.Length, &lens)) tt_poke<true>((uint32_t *)&p64->CurrentDirectoryPath.Length, lens);
    if (tt_peek_ptr(&pp->CurrentDirectoryHandle, &hdl)) peb64_poke_u64(&p64->CurrentDirectoryHandle, (uint64_t)(uintptr_t)hdl);
}

void tt_process::peb64_params_sync_env(void)
{
    const RTL_USER_PROCESS_PARAMETERS *pp = nullptr;
    RTL_USER_PROCESS_PARAMETERS64_ *p64 = peb64_params_get(&pp);
    if (!p64) return;
    void *env_raw = nullptr;
    uint32_t env_sz32 = 0, env_ver32 = 0;
    int64_t old_sz_raw = 0;
    if (!tt_peek_ptr(&pp->Environment, &env_raw) || !tt_peek_u32(&pp->EnvironmentSize, &env_sz32) ||
        !tt_peek_u32(&pp->EnvironmentVersion, &env_ver32) || !tt_peek_i64(&p64->EnvironmentSize, &old_sz_raw))
        return;
    uint64_t env_ptr = (uint64_t)(uintptr_t)env_raw;
    uint64_t env_sz = (uint64_t)env_sz32;
    if (env_sz > (uint64_t)old_sz_raw) {
        peb64_poke_u64(&p64->Environment, env_ptr);
        peb64_poke_u64(&p64->EnvironmentSize, env_sz);
    } else {
        peb64_poke_u64(&p64->EnvironmentSize, env_sz);
        peb64_poke_u64(&p64->Environment, env_ptr);
    }
    peb64_poke_u64(&p64->EnvironmentVersion, (uint64_t)env_ver32);
}

extern "C" void tt_peb64_params_sync_std_console(void)
{
    const RTL_USER_PROCESS_PARAMETERS *pp = nullptr;
    RTL_USER_PROCESS_PARAMETERS64_ *p64 = peb64_params_get(&pp);
    if (!p64) return;
    void *ch = nullptr, *si = nullptr, *so = nullptr, *se = nullptr;
    uint32_t cf = 0, wf = 0;
    if (tt_peek_ptr(&pp->ConsoleHandle, &ch)) peb64_poke_u64(&p64->ConsoleHandle, (uint64_t)(uintptr_t)ch);
    if (tt_peek_u32(&pp->ConsoleFlags, &cf))  tt_poke<true>((uint32_t *)&p64->ConsoleFlags, cf);
    if (tt_peek_ptr(&pp->StdInput, &si))      peb64_poke_u64(&p64->StdInput, (uint64_t)(uintptr_t)si);
    if (tt_peek_ptr(&pp->StdOutput, &so))     peb64_poke_u64(&p64->StdOutput, (uint64_t)(uintptr_t)so);
    if (tt_peek_ptr(&pp->StdError, &se))      peb64_poke_u64(&p64->StdError, (uint64_t)(uintptr_t)se);
    if (tt_peek_u32(&pp->WindowFlags, &wf))   tt_poke<true>((uint32_t *)&p64->WindowFlags, wf);
}

static void peb64_params_init(void)
{
    if (!tt_peb64_shadow || !tt_peb) return;
    const RTL_USER_PROCESS_PARAMETERS *pp = *(RTL_USER_PROCESS_PARAMETERS *const *)(tt_peb + PEB_ProcessParameters);
    if (!pp) return;
    const UNICODE_STRING *const src_fields[] = {
        &pp->ImagePathName, &pp->CommandLine, &pp->WindowTitle,
        &pp->DesktopInfo, &pp->ShellInfo, &pp->RuntimeData
    };
    size_t total_sz = sizeof(RTL_USER_PROCESS_PARAMETERS64_);
    for (const UNICODE_STRING *u : src_fields)
        if (u->MaximumLength && u->Buffer) total_sz += u->MaximumLength;
    RTL_USER_PROCESS_PARAMETERS64_ *p64 = (RTL_USER_PROCESS_PARAMETERS64_ *)tt_heap_alloc(total_sz, true);
    if (!p64) return;
    p64->MaximumLength = p64->Length = (ULONG)total_sz;
    p64->Flags = pp->Flags;
    p64->DebugFlags = pp->DebugFlags;
    p64->ConsoleHandle = (uint64_t)(uintptr_t)pp->ConsoleHandle;
    p64->ConsoleFlags = pp->ConsoleFlags;
    p64->StdInput = (uint64_t)(uintptr_t)pp->StdInput;
    p64->StdOutput = (uint64_t)(uintptr_t)pp->StdOutput;
    p64->StdError = (uint64_t)(uintptr_t)pp->StdError;
    p64->CurrentDirectoryPath.Length = pp->CurrentDirectoryPath.Length;
    p64->CurrentDirectoryPath.MaximumLength = pp->CurrentDirectoryPath.MaximumLength;
    p64->CurrentDirectoryPath.Buffer = (uint64_t)(uintptr_t)pp->CurrentDirectoryPath.Buffer;
    p64->CurrentDirectoryHandle = (uint64_t)(uintptr_t)pp->CurrentDirectoryHandle;
    p64->Environment = (uint64_t)(uintptr_t)pp->Environment;
    p64->StartingX = pp->StartingX; p64->StartingY = pp->StartingY;
    p64->CountX = pp->CountX; p64->CountY = pp->CountY;
    p64->CountCharsX = pp->CountCharsX; p64->CountCharsY = pp->CountCharsY;
    p64->FillAttribute = pp->FillAttribute;
    p64->WindowFlags = pp->WindowFlags;
    p64->ShowWindowFlags = pp->ShowWindowFlags;
    p64->EnvironmentSize = (uint64_t)pp->EnvironmentSize;
    p64->EnvironmentVersion = (uint64_t)pp->EnvironmentVersion;
    p64->PackageDependencyData = (uint64_t)(uintptr_t)pp->PackageDependencyData;
    p64->ProcessGroupId = pp->ProcessGroupId;
    p64->LoaderThreads = pp->LoaderThreads;
    UNICODE_STRING64_ *const dst_fields[] = {
        &p64->ImagePathName, &p64->CommandLine, &p64->WindowTitle,
        &p64->DesktopInfo, &p64->ShellInfo, &p64->RuntimeData
    };
    uint8_t *cur = (uint8_t *)p64 + sizeof(RTL_USER_PROCESS_PARAMETERS64_);
    for (size_t i = 0; i < 6; i++) {
        const UNICODE_STRING *s = src_fields[i];
        UNICODE_STRING64_ *d = dst_fields[i];
        if (s->MaximumLength && s->Buffer) {
            memcpy(cur, s->Buffer, s->MaximumLength);
            d->Length = s->Length;
            d->MaximumLength = s->MaximumLength;
            d->Buffer = (uint64_t)(uintptr_t)cur;
            cur += s->MaximumLength;
        }
    }
    __atomic_store_n((uint64_t *)(tt_peb64_shadow + 0x20 /* PEB64_ProcessParameters */), (uint64_t)(uintptr_t)p64, __ATOMIC_RELEASE);
}
#endif

static void process_params_fill(void)
{
    RTL_USER_PROCESS_PARAMETERS *pp = *(RTL_USER_PROCESS_PARAMETERS **)(tt_peb + PEB_ProcessParameters);
    pp->Flags |= 1;   /* RTL_USER_PROC_PARAMS_NORMALIZED: string buffers below are absolute pointers */
    if (!(tt_spawn_info && (tt_spawn_info->flags & TT_SPAWN_DEBUG))) {
        bool has_ifeo = false;
        const char *base = tt_argv[0] ? tt_argv[0] : "";
        if (const char *s1 = strrchr(base, '\\')) base = s1 + 1;
        if (const char *s2 = strrchr(base, '/')) base = s2 + 1;
        if (*base) {
            std::string sub = std::string("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\") + base;
            WCHAR *subw = tt_u2w(sub.c_str(), -1);
            if (subw) {
                DWORD saved_err = tt_get_last_error();
                typedef LONG (WINAPI *rok_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
                typedef LONG (WINAPI *rck_t)(HANDLE);
                rok_t rok = (rok_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
                rck_t rck = (rck_t)tt_builtin_lookup("advapi32", "RegCloseKey");
                HANDLE hk = NULL;
                if (rok && rck && !rok((HANDLE)(intptr_t)(LONG)0x80000002, subw, 0, 0x20019 /* KEY_READ */, &hk)) {
                    has_ifeo = true;
                    rck(hk);
                }
                tt_set_last_error(saved_err);
                free(subw);
            }
        }
        if (!has_ifeo) pp->Flags |= 0x4000u;   /* RTL_USER_PROC_PARAMS_IMAGE_KEY_MISSING */
    }
    auto set_ustr = [](UNICODE_STRING *u, WCHAR *s) {
        u->Buffer = s;
        u->Length = s ? (USHORT)(std::min<size_t>(tt_wcslen(s), 32766) * 2) : 0;   /* (from a Linux shell it can be longer; bug: the 16 bits wrapped) */
        u->MaximumLength = s ? (USHORT)(u->Length + 2) : 0;
    };
    set_ustr(&pp->CommandLine, tt_cmdline_w);
    set_ustr(&pp->ImagePathName, tt_u2w(tt_argv[0], -1));
    set_ustr(&pp->WindowTitle, tt_u2w(tt_argv[0], -1));
    set_ustr(&pp->DesktopInfo, tt_u2w("WinSta0\\Default", -1));
    pp->ShowWindowFlags = 1;   /* SW_SHOWNORMAL */
    { extern void tt_spawn_apply_startup(RTL_USER_PROCESS_PARAMETERS *pp); tt_spawn_apply_startup(pp); }
    pp->ProcessGroupId = tt_win_id(tt_console_ctrl_group());
    if (tt_ctrl_c_ignored()) pp->ConsoleFlags |= 1u;
    pp->StdInput = tt_std_handle(0); pp->StdOutput = tt_std_handle(1); pp->StdError = tt_std_handle(2);
    /* Pack the initial process parameters and all strings contiguously into a single process-heap
     * block (Win11 layout: header followed by ImagePathName, CommandLine, WindowTitle, DesktopInfo,
     * ShellInfo, RuntimeData). */
    UNICODE_STRING *const src_fields[] = {
        &pp->ImagePathName, &pp->CommandLine, &pp->WindowTitle,
        &pp->DesktopInfo, &pp->ShellInfo, &pp->RuntimeData
    };
    size_t total_sz = sizeof(RTL_USER_PROCESS_PARAMETERS);
    for (size_t i = 0; i < 6; i++) {
        const UNICODE_STRING *u = src_fields[i];
        /* Win11 RtlCreateProcessParametersEx always places a 2-byte NUL inside the block for
         * ImagePathName..ShellInfo (even when empty), while empty RuntimeData stays NULL. */
        if (u->MaximumLength && u->Buffer) total_sz += u->MaximumLength;
        else if (i < 5) total_sz += 2;
    }
    if (RTL_USER_PROCESS_PARAMETERS *packed = (RTL_USER_PROCESS_PARAMETERS *)tt_heap_alloc(total_sz, true)) {
        *packed = *pp;
        packed->MaximumLength = packed->Length = (ULONG)total_sz;
        uint8_t *cur = (uint8_t *)packed + sizeof(RTL_USER_PROCESS_PARAMETERS);
        UNICODE_STRING *const dst_fields[] = {
            &packed->ImagePathName, &packed->CommandLine, &packed->WindowTitle,
            &packed->DesktopInfo, &packed->ShellInfo, &packed->RuntimeData
        };
        for (size_t i = 0; i < 6; i++) {
            UNICODE_STRING *s = src_fields[i], *d = dst_fields[i];
            if (s->MaximumLength && s->Buffer) {
                if (s->Length) memcpy(cur, s->Buffer, s->Length);
                if (s->Length + 2 <= s->MaximumLength) memset(cur + s->Length, 0, s->MaximumLength - s->Length);
                d->Buffer = (WCHAR *)cur;
                cur += s->MaximumLength;
            } else if (i < 5) {
                cur[0] = 0; cur[1] = 0;
                d->Buffer = (WCHAR *)cur; d->Length = 0; d->MaximumLength = 2;
                cur += 2;
            } else {
                d->Buffer = NULL; d->Length = 0; d->MaximumLength = 0;
            }
        }
        /* Free temporary malloc buffers; point tt_cmdline_w at the packed PEB CommandLine.Buffer
         * so GetCommandLineW() == PEB->ProcessParameters->CommandLine.Buffer (Win11 parity). */
        if (packed->CommandLine.Buffer && tt_cmdline_w && (size_t)pp->CommandLine.Length == tt_wcslen(tt_cmdline_w) * 2) {
            free(tt_cmdline_w);
            tt_cmdline_w = packed->CommandLine.Buffer;
        }
        if (pp->ImagePathName.Buffer) free(pp->ImagePathName.Buffer);
        if (pp->WindowTitle.Buffer) free(pp->WindowTitle.Buffer);
        if (pp->DesktopInfo.Buffer) free(pp->DesktopInfo.Buffer);
        if (pp->ShellInfo.Buffer) free(pp->ShellInfo.Buffer);
        if (pp->RuntimeData.Buffer) free(pp->RuntimeData.Buffer);
        *(RTL_USER_PROCESS_PARAMETERS **)(tt_peb + PEB_ProcessParameters) = packed;
        tt_heap_free(pp);
    }
    tt_cwd_publish();
    peb_env_sync();
#if !TT_64
    peb64_params_init();
#endif
}

struct dead_tid_entry { DWORD tid, code; };
static dead_tid_entry dead_tid_ring[256];
static unsigned dead_tid_pos;
static uint16_t dead_tid_at[1024];   /* how many of them have an id with this remainder: nearly always 0 for a thread that starts or ends, and nothing is searched */
static pthread_mutex_t dead_tid_lock = PTHREAD_MUTEX_INITIALIZER;   /* leaf lock: never nest with tt_threads_lock */

/* (dead_tid_lock) */
static dead_tid_entry *dead_tid_find(DWORD tid)
{
    if (dead_tid_at[tid & 1023u]) for (auto &e : dead_tid_ring) if (e.tid == tid) return &e;
    return nullptr;
}
static void dead_tid_clear(DWORD tid)
{
    if (!tid) return;
    pthread_mutex_lock(&dead_tid_lock);
    if (dead_tid_entry *e = dead_tid_find(tid)) { e->tid = 0; dead_tid_at[tid & 1023u]--; }
    pthread_mutex_unlock(&dead_tid_lock);
}

static void dead_tid_record(DWORD tid, DWORD code)
{
    if (!tid) return;
    pthread_mutex_lock(&dead_tid_lock);
    if (dead_tid_entry *e = dead_tid_find(tid)) e->code = code;
    else {
        e = &dead_tid_ring[dead_tid_pos++ & 255u];
        if (e->tid) dead_tid_at[e->tid & 1023u]--;
        *e = { tid, code };
        dead_tid_at[tid & 1023u]++;
    }
    pthread_mutex_unlock(&dead_tid_lock);
}

struct live_teb_entry { uintptr_t teb; tt_thread *t; };
static constexpr size_t LIVE_TEB_CHUNK = 1024;
struct live_teb_chunk {
    live_teb_chunk *next;
    live_teb_chunk *prev;
    size_t hwm;
    live_teb_entry e[LIVE_TEB_CHUNK];
};
static live_teb_chunk live_tebs_head;
static live_teb_chunk *live_tebs_tail = &live_tebs_head;

/* O(1) side indexes under tt_threads_lock (keeps tt_thread ABI in titania.h untouched):
 * - tlist_nodes: tt_thread* -> doubly-linked prev, live_tebs slot, list membership, indexed tid
 * - live_tid_map / ended_tid_map: tid -> tt_thread* for O(1) OpenThread / tt_thread_object_by_id */
struct tlist_node {
    tt_thread *key;
    tt_thread *prev;
    live_teb_chunk *teb_chunk;
    uint16_t teb_idx;
    uint8_t ended;
    uint8_t tid_oom;
    DWORD indexed_tid;
};
struct tlist_node_map {
    tlist_node *tbl = nullptr;
    size_t cap = 0, count = 0;
    static size_t hash(tt_thread *k)
    {
        uintptr_t x = (uintptr_t)k;
        x ^= x >> 16;
        x *= (uintptr_t)0x45d9f3bu;
        return (size_t)(x ^ (x >> 16));
    }
    bool grow(size_t ncap)
    {
        tlist_node *nt = (tlist_node *)calloc(ncap, sizeof *nt);
        if (!nt) return false;
        size_t mask = ncap - 1;
        for (size_t i = 0; i < cap; i++) {
            if (!tbl[i].key) continue;
            size_t s = hash(tbl[i].key) & mask;
            while (nt[s].key) s = (s + 1) & mask;
            nt[s] = tbl[i];
        }
        free(tbl);
        tbl = nt;
        cap = ncap;
        return true;
    }
    tlist_node *find(tt_thread *k) const
    {
        if (!k || !cap) return nullptr;
        size_t mask = cap - 1;
        for (size_t s = hash(k) & mask; tbl[s].key; s = (s + 1) & mask)
            if (tbl[s].key == k) return &tbl[s];
        return nullptr;
    }
    tlist_node *insert(tt_thread *k)
    {
        if (!k) return nullptr;
        if ((count + 1) * 5 > cap * 3) {
            if (!grow(cap ? cap * 2 : 64)) return nullptr;
        }
        size_t mask = cap - 1;
        size_t s = hash(k) & mask;
        while (tbl[s].key) {
            if (tbl[s].key == k) return &tbl[s];
            s = (s + 1) & mask;
        }
        tbl[s] = {};
        tbl[s].key = k;
        count++;
        return &tbl[s];
    }
    void erase(tt_thread *k)
    {
        if (!k || !cap) return;
        size_t mask = cap - 1;
        for (size_t s = hash(k) & mask; tbl[s].key; s = (s + 1) & mask) {
            if (tbl[s].key != k) continue;
            size_t hole = s;
            for (size_t j = (hole + 1) & mask; tbl[j].key; j = (j + 1) & mask) {
                size_t home = hash(tbl[j].key) & mask;
                if (((j - home) & mask) >= ((j - hole) & mask)) {
                    tbl[hole] = tbl[j];
                    hole = j;
                }
            }
            tbl[hole] = {};
            count--;
            return;
        }
    }
};
struct tid_map_entry { DWORD tid; tt_thread *t; };
struct tid_hash_map {
    tid_map_entry *tbl = nullptr;
    size_t cap = 0, count = 0;
    static size_t hash(DWORD k)
    {
        uint32_t x = k;
        x ^= x >> 16;
        x *= 0x45d9f3bu;
        return (size_t)(x ^ (x >> 16));
    }
    bool grow(size_t ncap)
    {
        tid_map_entry *nt = (tid_map_entry *)calloc(ncap, sizeof *nt);
        if (!nt) return false;
        size_t mask = ncap - 1;
        for (size_t i = 0; i < cap; i++) {
            if (!tbl[i].tid) continue;
            size_t s = hash(tbl[i].tid) & mask;
            while (nt[s].tid) s = (s + 1) & mask;
            nt[s] = tbl[i];
        }
        free(tbl);
        tbl = nt;
        cap = ncap;
        return true;
    }
    bool insert(DWORD tid, tt_thread *t)
    {
        if (!tid || !t) return false;
        if ((count + 1) * 5 > cap * 3) {
            if (!grow(cap ? cap * 2 : 64)) return false;
        }
        size_t mask = cap - 1;
        size_t s = hash(tid) & mask;
        while (tbl[s].tid) s = (s + 1) & mask;
        tbl[s] = { tid, t };
        count++;
        return true;
    }
    void erase(DWORD tid, tt_thread *t)
    {
        if (!tid || !cap) return;
        size_t mask = cap - 1;
        for (size_t s = hash(tid) & mask; tbl[s].tid; s = (s + 1) & mask) {
            if (tbl[s].tid != tid || tbl[s].t != t) continue;
            size_t hole = s;
            for (size_t j = (hole + 1) & mask; tbl[j].tid; j = (j + 1) & mask) {
                size_t home = hash(tbl[j].tid) & mask;
                if (((j - home) & mask) >= ((j - hole) & mask)) {
                    tbl[hole] = tbl[j];
                    hole = j;
                }
            }
            tbl[hole] = {};
            count--;
            return;
        }
    }
    tt_object *find_live_ref(DWORD tid) const
    {
        if (!tid || !cap) return nullptr;
        size_t mask = cap - 1;
        for (size_t s = hash(tid) & mask; tbl[s].tid; s = (s + 1) & mask) {
            if (tbl[s].tid == tid && tbl[s].t->handle_obj) {
                tt_object *obj = tbl[s].t->handle_obj;
                __atomic_add_fetch(&obj->refs, 1, __ATOMIC_ACQ_REL);
                return obj;
            }
        }
        return nullptr;
    }
    tt_object *find_ended_ref(DWORD tid) const
    {
        if (!tid || !cap) return nullptr;
        size_t mask = cap - 1;
        for (size_t s = hash(tid) & mask; tbl[s].tid; s = (s + 1) & mask) {
            if (tbl[s].tid != tid || !tbl[s].t->handle_obj) continue;
            int n = __atomic_load_n(&tbl[s].t->handle_obj->refs, __ATOMIC_ACQUIRE);
            while (n > 0 && !__atomic_compare_exchange_n(&tbl[s].t->handle_obj->refs, &n, n + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { }
            if (n > 0) return tbl[s].t->handle_obj;
        }
        return nullptr;
    }
};
static tlist_node_map tlist_nodes;      /* tt_threads_lock */
static tid_hash_map live_tid_map;       /* tt_threads_lock */
static tid_hash_map ended_tid_map;      /* tt_threads_lock */
static size_t unindexed_live_threads;   /* tt_threads_lock: live threads awaiting thread_bind tid */
static size_t tlist_nodes_oom;          /* tt_threads_lock: fallback counter on OOM */
static size_t live_tid_oom;             /* tt_threads_lock: fallback counter on OOM */
static size_t ended_tid_oom;            /* tt_threads_lock: fallback counter on OOM */

static bool live_teb_add_locked(tt_thread *t, uintptr_t teb, live_teb_chunk **out_c, uint16_t *out_i)
{
    if (live_tebs_tail->hwm >= LIVE_TEB_CHUNK) {
        if (!live_tebs_tail->next) {
            live_teb_chunk *nc = (live_teb_chunk *)calloc(1, sizeof *nc);
            if (!nc) return false;
            nc->prev = live_tebs_tail;
            __atomic_store_n(&live_tebs_tail->next, nc, __ATOMIC_RELEASE);
        }
        live_tebs_tail = live_tebs_tail->next;
    }
    size_t i = live_tebs_tail->hwm;
    __atomic_store_n(&live_tebs_tail->e[i].t, t, __ATOMIC_RELAXED);
    __atomic_store_n(&live_tebs_tail->e[i].teb, teb, __ATOMIC_RELEASE);
    __atomic_store_n(&live_tebs_tail->hwm, i + 1, __ATOMIC_RELEASE);
    if (out_c) *out_c = live_tebs_tail;
    if (out_i) *out_i = (uint16_t)i;
    return true;
}

static void live_teb_remove_locked(live_teb_chunk *c, uint16_t idx)
{
    while (live_tebs_tail->hwm == 0 && live_tebs_tail != &live_tebs_head)
        live_tebs_tail = live_tebs_tail->prev;
    if (live_tebs_tail->hwm == 0) return;
    live_teb_chunk *tc = live_tebs_tail;
    size_t last = tc->hwm - 1;
    if (c != tc || (size_t)idx != last) {
        live_teb_entry mv = tc->e[last];
        __atomic_store_n(&c->e[idx].teb, (uintptr_t)0, __ATOMIC_RELEASE);
        __atomic_store_n(&c->e[idx].t, mv.t, __ATOMIC_RELAXED);
        __atomic_store_n(&c->e[idx].teb, mv.teb, __ATOMIC_RELEASE);
        if (tlist_node *mn = tlist_nodes.find(mv.t)) {
            mn->teb_chunk = c;
            mn->teb_idx = idx;
        }
    }
    __atomic_store_n(&tc->e[last].teb, (uintptr_t)0, __ATOMIC_RELEASE);
    __atomic_store_n(&tc->hwm, last, __ATOMIC_RELEASE);
    if (last == 0 && tc != &live_tebs_head) live_tebs_tail = tc->prev;
}

static void thread_list_index_tid(tt_thread *t, DWORD tid)
{
    if (!tid) return;
    tt::SysvScopedWrLock wlk(tt_threads_lock);
    tlist_node *node = tlist_nodes.find(t);
    if (!node || node->ended || node->indexed_tid || node->tid_oom) return;
    unindexed_live_threads--;
    if (live_tid_map.insert(tid, t)) node->indexed_tid = tid;
    else { node->tid_oom = 1; live_tid_oom++; }
}

void tt_thread_list_add(tt_thread *t)
{
    uintptr_t teb = (uintptr_t)__atomic_load_n(&t->teb, __ATOMIC_ACQUIRE);
    DWORD tid = (DWORD)__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE);
    struct Woke { ~Woke() { tt_kuser_woke(); } } woke;   /* the page's clock runs for it (after the lock) */
    tt::SysvScopedWrLock wlk(tt_threads_lock);
#if TT_64
    if (teb) {
        extern void *tt_wine_syscall_table(void);
        __atomic_store_n((void **)(teb + 0x370), tt_wine_syscall_table(), __ATOMIC_RELEASE);
    }
#endif
    tt_thread *old_head = tt_threads;
    t->next = old_head;
    tt_threads = t;
    tlist_node *node = tlist_nodes.insert(t);
    if (old_head) {
        if (tlist_node *on = tlist_nodes.find(old_head)) on->prev = t;
    }
    if (node) {
        node->prev = nullptr;
        node->ended = 0;
        if (tid) {
            if (live_tid_map.insert(tid, t)) node->indexed_tid = tid;
            else { node->tid_oom = 1; live_tid_oom++; }
        } else {
            unindexed_live_threads++;
        }
        if (teb) live_teb_add_locked(t, teb, &node->teb_chunk, &node->teb_idx);
    } else {
        tlist_nodes_oom++;
        live_tid_oom++;
        if (teb) live_teb_add_locked(t, teb, nullptr, nullptr);
    }
}

/* Threads that have ended and whose thread object still exists (open handles, waits): OpenThread finds them by
 * ID until the object goes, as on Windows, where the ID stays valid while the thread object lives. (Bug:
 * OpenThread on a thread that had exited failed although the program still held a handle to it.) */
static tt_thread *ended_threads;   /* tt_threads_lock */
void tt_process::thread_list_remove(tt_thread *t)
{
    bool self = tt_thread_has_teb() && t == tt_current();
    DWORD tid = (DWORD)__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE);
    uintptr_t teb = (uintptr_t)__atomic_load_n(&t->teb, __ATOMIC_ACQUIRE);
    dead_tid_record(tid, t->exit_code);
    /* An exiting thread unlinking itself from tt_threads can no longer be found by tt_unfreeze():
     * keep tt_nosuspend > 0 across the unlink, block SIG_SUSPEND, and clear tt_suspend_pending
     * before leaving so ~ScopedWrLock() never parks a dead, unlisted thread permanently. */
    if (self) tt_nosuspend_enter();
    {
        tt::SysvScopedWrLock wlk(tt_threads_lock);
        if (tlist_node *node = tlist_nodes.find(t)) {
            if (!node->ended) {
                tt_thread *prev = node->prev;
                tt_thread *nxt = t->next;
                if (prev) prev->next = nxt;
                else tt_threads = nxt;
                if (nxt) {
                    if (tlist_node *nn = tlist_nodes.find(nxt)) nn->prev = prev;
                }
                t->next = NULL;
                if (node->indexed_tid) {
                    live_tid_map.erase(node->indexed_tid, t);
                    node->indexed_tid = 0;
                } else if (node->tid_oom) {
                    live_tid_oom--;
                    node->tid_oom = 0;
                } else {
                    unindexed_live_threads--;
                }
                if (node->teb_chunk) {
                    live_teb_remove_locked(node->teb_chunk, node->teb_idx);
                    node->teb_chunk = nullptr;
                    node->teb_idx = 0;
                }
                if (t->handle_obj) {
                    tt_thread *old_head = ended_threads;
                    t->next = old_head;
                    ended_threads = t;
                    if (old_head) {
                        if (tlist_node *on = tlist_nodes.find(old_head)) on->prev = t;
                    }
                    node->prev = nullptr;
                    node->ended = 1;
                    if (tid) {
                        if (ended_tid_map.insert(tid, t)) node->indexed_tid = tid;
                        else { node->tid_oom = 1; ended_tid_oom++; }
                    }
                } else {
                    tlist_nodes.erase(t);
                }
            }
        } else if (tlist_nodes_oom) {
            for (tt_thread **pp = &tt_threads; *pp; pp = &(*pp)->next) if (*pp == t) {
                tt_thread *prev = (pp == &tt_threads) ? nullptr : (tt_thread *)((char *)pp - offsetof(tt_thread, next));
                tt_thread *nxt = t->next;
                *pp = nxt;
                if (nxt) {
                    if (tlist_node *nn = tlist_nodes.find(nxt)) nn->prev = prev;
                }
                t->next = NULL;
                tlist_nodes_oom--;
                if (live_tid_oom) live_tid_oom--;
                if (t->handle_obj) {
                    tt_thread *old_head = ended_threads;
                    t->next = old_head;
                    ended_threads = t;
                    if (old_head) {
                        if (tlist_node *on = tlist_nodes.find(old_head)) on->prev = t;
                    }
                    tlist_nodes_oom++;
                    ended_tid_oom++;
                }
                break;
            }
            if (teb) {
                for (live_teb_chunk *c = &live_tebs_head; c; c = c->next) {
                    bool found = false;
                    for (size_t i = 0; i < c->hwm; i++) {
                        if (c->e[i].teb == teb && c->e[i].t == t) {
                            live_teb_remove_locked(c, (uint16_t)i);
                            found = true;
                            break;
                        }
                    }
                    if (found) break;
                }
            }
        }
    }
    if (self) {
        sigset_t m; sigemptyset(&m); sigaddset(&m, SIG_SUSPEND);
        pthread_sigmask(SIG_BLOCK, &m, NULL);
        tt_suspend_pending = 0;
        tt_nosuspend_leave();
    }
}

bool tt_process::tt_thread_dead_exit_code(DWORD tid, DWORD *code)
{
    if (!tid) return false;
    pthread_mutex_lock(&dead_tid_lock);
    const dead_tid_entry *e = dead_tid_find(tid);
    if (e && code) *code = e->code;
    pthread_mutex_unlock(&dead_tid_lock);
    return e;
}
/* The tt_thread itself: recycled when the last reference goes -- the host thread's (dropped once reap_threads has
 * joined it: threads ended by TerminateThread or ExitProcess, the main thread and adopted host threads keep theirs)
 * and the thread objects' (OpenThread, handles, waits). (Bug: it was never freed, 320 bytes a thread, more with a
 * description or a suspension context: a program that starts threads for short jobs grew without end.) Pointers
 * kept elsewhere for good -- a window's or message queue's thread, an APC target -- pin it.
 * The memory is type-stable: it goes to thread_pool, never back to the heap, and the next thread_alloc reuses it
 * with wake_seq kept as it is. A signaller that published a wait's result and wakes the waiter afterwards
 * (sync.cpp wake_deferred, iocp.cpp wake_thread, tt_thread_wake) may still do that after the waiter saw the
 * result, ended and was recycled: its wake_seq++ and futex wake hit a live tt_thread word, a spurious wake that
 * every wait loop tolerates. (Review 100 F1: returned to malloc, that late wake wrote into freed heap memory.)
 * serial tells one use of the memory from the next: code that only compares a thread (CancelIo's "issued by
 * this thread") compares serials, never the pointer. */
static pthread_mutex_t thread_pool_lock = PTHREAD_MUTEX_INITIALIZER;   /* no-suspend region: thread_alloc needs it */
static tt_thread *thread_pool;   /* recycled tt_threads, linked through reap_next */
static uint64_t thread_serial;   /* (thread_pool_lock) */
void tt_thread_ref(tt_thread *t) { __atomic_add_fetch(&t->refs, 1, __ATOMIC_RELAXED); }
void tt_thread_unref(tt_thread *t)
{
    if (__atomic_sub_fetch(&t->refs, 1, __ATOMIC_ACQ_REL)) return;
    extern void tt_thread_boost_erase(uint64_t serial);
    tt_thread_boost_erase(t->serial);
    { extern void tt_thread_sd_erase(uint64_t serial); tt_thread_sd_erase(t->serial); }
    pe_thread_gone(t);
    tt_apc_drain_free(t);
    tt_dr_clear(t);   /* its breakpoints' descriptors, also when it did not end by itself (TerminateThread; review 157 L7) */
    free(t->susp_ctx); free(t->susp_shown); free(t->init_ctx); free(t->description);
    t->susp_ctx = NULL; t->susp_shown = NULL; t->init_ctx = NULL; t->description = NULL;
    pthread_mutex_lock(&thread_pool_lock);
    t->reap_next = thread_pool; thread_pool = t;
    pthread_mutex_unlock(&thread_pool_lock);
}
WINAPI void tt_thread_pin_slow(tt_thread *t) { if (!__atomic_exchange_n(&t->pinned, 1, __ATOMIC_ACQ_REL)) tt_thread_ref(t); }
/* the thread object is being destroyed (its last reference went): nothing names it through the thread any more */
void tt_thread_object_destroy(tt_object *o)
{
    tt_thread *t = o->u.thread.t;
    if (!t) {   /* a child's primary thread (spawn.cpp): its process object */
        if (o->u.thread.rtoken) { tt_token_release(o->u.thread.rtoken); o->u.thread.rtoken = NULL; }   /* SetThreadToken's */
        if (o->u.thread.end_fd >= 0) close(o->u.thread.end_fd);   /* (never registered: the monitor holds a reference while it is) */
        { extern void tt_spawn_forget_times(const tt_object *o); tt_spawn_forget_times(o); }
        if (o->u.thread.proc) tt_object_release(o->u.thread.proc);
        o->u.thread.proc = NULL;
        return;
    }
    {
        tt::SysvScopedWrLock wlk(tt_threads_lock);
        if (tlist_node *node = tlist_nodes.find(t)) {
            if (node->ended) {
                tt_thread *prev = node->prev;
                tt_thread *nxt = t->next;
                if (prev) prev->next = nxt;
                else ended_threads = nxt;
                if (nxt) {
                    if (tlist_node *nn = tlist_nodes.find(nxt)) nn->prev = prev;
                }
                t->next = NULL;
                if (node->indexed_tid) ended_tid_map.erase(node->indexed_tid, t);
                else if (node->tid_oom) ended_tid_oom--;
                tlist_nodes.erase(t);
            }
        } else if (tlist_nodes_oom) {
            for (tt_thread **pp = &ended_threads; *pp; pp = &(*pp)->next) if (*pp == t) {
                tt_thread *prev = (pp == &ended_threads) ? nullptr : (tt_thread *)((char *)pp - offsetof(tt_thread, next));
                tt_thread *nxt = t->next;
                *pp = nxt;
                if (nxt) {
                    if (tlist_node *nn = tlist_nodes.find(nxt)) nn->prev = prev;
                }
                t->next = NULL;
                tlist_nodes_oom--;
                if (ended_tid_oom) ended_tid_oom--;
                break;
            }
        }
        if (t->handle_obj == o) t->handle_obj = NULL;
    }
    o->u.thread.t = NULL;
    tt_thread_unref(t);   /* the object's */
}
/* OpenThread: the object of the thread with this ID, with a reference; NULL: no such thread */
tt_object *tt_thread_object_by_id(DWORD tid)
{
    tt_object *obj = NULL;
    if (!tid) return NULL;
    {
        tt::SysvScopedRdLock rlk(tt_threads_lock);
        obj = live_tid_map.find_live_ref(tid);
        if (!obj && (unindexed_live_threads || live_tid_oom)) {
            for (tt_thread *t = tt_threads; t && !obj; t = t->next)
                if ((DWORD)t->tid == tid && t->handle_obj) { obj = t->handle_obj; __atomic_add_fetch(&obj->refs, 1, __ATOMIC_ACQ_REL); }
        }
        /* an ended one (a running thread may have its ID again: that one was found above). Its object may be on its
         * way out: a reference only while one is left (the object is not reused before tt_thread_object_destroy
         * has taken this lock). */
        if (!obj) obj = ended_tid_map.find_ended_ref(tid);
        if (!obj && ended_tid_oom) {
            for (tt_thread *t = ended_threads; t && !obj; t = t->next) {
                if ((DWORD)t->tid != tid || !t->handle_obj) continue;
                int n = __atomic_load_n(&t->handle_obj->refs, __ATOMIC_ACQUIRE);
                while (n > 0 && !__atomic_compare_exchange_n(&t->handle_obj->refs, &n, n + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { }
                if (n > 0) obj = t->handle_obj;
            }
        }
    }
    return obj;
}
void tt_thread_enum_tids(std::vector<DWORD> &out)
{
    tt::SysvScopedRdLock rlk(tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next)
        if (t->tid) {
            if (!tt::try_vec_grow(out, out.size() + 1)) return;
            out.push_back((DWORD)t->tid);
        }
    for (tt_thread *t = ended_threads; t; t = t->next)
        if (t->tid && t->handle_obj && __atomic_load_n(&t->handle_obj->refs, __ATOMIC_ACQUIRE) > 0) {
            if (!tt::try_vec_grow(out, out.size() + 1)) return;
            out.push_back((DWORD)t->tid);
        }
}

/* A thread's memory is one mapping, [guard][host syscall stack (x64)][signal alt stack][TEB]
 * (an overflowing alt stack runs off into the syscall stack, an overflowing syscall stack hits the guard page,
 * never into the TEB), plus its TLS arrays. It is freed once the thread has ended (reap_threads); the small
 * tt_thread itself goes to thread_pool once nothing references it (tt_thread_unref).
 * Bug: nothing was ever freed (~90 KB a thread: TEB, alt stack, TLS arrays), and the mmap results were not
 * checked: a 32-bit process crashed in thread_alloc once ~50000 threads had used up its address space. */
#define SYSSTACK_GUARD 0x1000
#ifdef __x86_64__
#define SYSSTACK_SIZE  0x40000
#else
#define SYSSTACK_SIZE  0x4000   /* 16 KiB per-thread 64-bit WoW64 stack for Heaven's Gate (%r14) */
#endif
#define SYSSTACK_TOTAL (SYSSTACK_GUARD + SYSSTACK_SIZE)
#define ALTSTACK_SIZE 0x10000
#if !TT_64
#define WOW_TEB64_SIZE 0x2000
#define THREAD_BLOCK (SYSSTACK_TOTAL + ALTSTACK_SIZE)
#else
#define WOW_TEB64_SIZE 0
#define THREAD_BLOCK (SYSSTACK_TOTAL + ALTSTACK_SIZE + TEB_SIZE)
#endif
pthread_mutex_t tt_process::suspend_lock = PTHREAD_MUTEX_INITIALIZER;   /* SuspendThread/ResumeThread/TerminateThread */
/* dead_lock: the threads that ended but whose host thread may still run, and a few mappings kept for the
 * next threads (a program that starts and ends threads all the time pays no mmap/munmap and page faults) */
static pthread_mutex_t dead_lock = PTHREAD_MUTEX_INITIALIZER;
/* dead_lock is a no-suspend region, like every lock a later thread start needs: a thread stopped for good
 * while holding it (TerminateThread, ExitProcess) would block every CreateThread and every ending thread.
 * Bug: it was a plain mutex, taken on every CreateThread. */
static inline void dead_lock_enter(void) { pthread_mutex_lock(&dead_lock); }
static inline void dead_lock_leave(void) { pthread_mutex_unlock(&dead_lock); }
static tt_thread *dead_threads;
static uint8_t *block_pool[16];
static int block_pool_n;
/* Trailing private slot on tt_thread stores host_blk (SYSSTACK+ALTSTACK). */
struct thread_teb_host {
    uint8_t *host_blk;
};
static_assert(sizeof(tt_win_stack) % alignof(thread_teb_host) == 0);
static inline thread_teb_host *thread_teb_host_of(tt_thread *t) { return (thread_teb_host *)(tt_win_stack_of(t) + 1); }

#if TT_64
extern bool tt_eos_teb_arena_reserved;   /* kernel32_vm.cpp: [0x7FDE0000, 0x7FFE0000) PROT_NONE */
static constexpr uintptr_t EOS_TEB_ARENA_LO  = 0x7FDE0000u;
static constexpr uintptr_t EOS_TEB_MAIN_ADDR = 0x7FFC0000u;   /* 64 KiB-aligned main TEB (matching Proton) */
static constexpr uintptr_t EOS_TEB_MAIN_END  = 0x7FFE0000u;   /* 128 KiB contiguous RW main TEB + PEB block */
static constexpr unsigned  EOS_TEB_LO_SLOTS  = (unsigned)((EOS_TEB_MAIN_ADDR - EOS_TEB_ARENA_LO) / TEB_SIZE) + 1u;   /* 241 slots: [0x7FDE0000..0x7FFC0000] */
static constexpr unsigned  EOS_TEB_SLOTS     = EOS_TEB_LO_SLOTS;   /* slot 0 = 0x7FFC0000; workers strictly < 0x7FFC0000; overflow -> tt_vm_mmap_user */
static_assert(EOS_TEB_SLOTS == 241u && EOS_TEB_ARENA_LO + (uintptr_t)(EOS_TEB_SLOTS - 1u) * TEB_SIZE == EOS_TEB_MAIN_ADDR);
static_assert((EOS_TEB_MAIN_ADDR & 0xFFFFu) == 0u && EOS_TEB_MAIN_END - EOS_TEB_MAIN_ADDR == 0x20000u);
static inline uintptr_t eos_teb_slot_addr(unsigned si)
{
    return EOS_TEB_MAIN_ADDR - (uintptr_t)si * TEB_SIZE;
}
static inline int eos_teb_addr_slot(uintptr_t a)
{
    if (a < EOS_TEB_ARENA_LO || a > EOS_TEB_MAIN_ADDR || (a & (TEB_SIZE - 1u)) != 0u) return -1;
    return (int)((EOS_TEB_MAIN_ADDR - a) / TEB_SIZE);
}
static bool eos_main_teb_peb_committed;
static bool eos_commit_main_teb_peb(void)
{
    if (__atomic_load_n(&eos_main_teb_peb_committed, __ATOMIC_ACQUIRE)) return true;
    extern int (*tt_unixlib_ntdll_mprotect(void))(void *, size_t, int);
    auto nt_mprot = tt_unixlib_ntdll_mprotect();
    int rc = nt_mprot ? nt_mprot((void *)EOS_TEB_MAIN_ADDR, EOS_TEB_MAIN_END - EOS_TEB_MAIN_ADDR, PROT_READ | PROT_WRITE)
                      : tt_eos_mprotect((void *)EOS_TEB_MAIN_ADDR, EOS_TEB_MAIN_END - EOS_TEB_MAIN_ADDR, PROT_READ | PROT_WRITE);
    if (rc != 0) return false;
    __atomic_store_n(&eos_main_teb_peb_committed, true, __ATOMIC_RELEASE);
    extern void tt_vm_gen_bump(void);
    tt_vm_gen_bump();
    return true;
}
static pthread_mutex_t eos_teb_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t eos_teb_used[4];
static uint64_t eos_teb_dirty[4];

static inline size_t thread_block_size(void)
{
    return tt_eos_teb_arena_reserved ? (SYSSTACK_TOTAL + ALTSTACK_SIZE) : THREAD_BLOCK;
}

static uint8_t *eos_teb_slot_alloc(void)
{
    int si = -1;
    bool need_zero = false;
    tt_nosuspend_enter();
    pthread_mutex_lock(&eos_teb_lock);
    for (unsigned w = 0; w < 4u; w++) {
        uint64_t free_mask = ~eos_teb_used[w];
        if (w == 3u) free_mask &= (1ULL << (EOS_TEB_SLOTS - 192u)) - 1ULL;
        if (!free_mask) continue;
        int b = __builtin_ctzll(free_mask);
        eos_teb_used[w] |= 1ULL << b;
        need_zero = (eos_teb_dirty[w] & (1ULL << b)) != 0;
        eos_teb_dirty[w] &= ~(1ULL << b);
        si = (int)(w * 64u + (unsigned)b);
        break;
    }
    pthread_mutex_unlock(&eos_teb_lock);
    tt_nosuspend_leave();
    if (si >= 0) {
        uint8_t *teb = (uint8_t *)eos_teb_slot_addr((unsigned)si);
        bool ok = (si == 0) ? eos_commit_main_teb_peb()
                            : (tt_eos_mprotect(teb, TEB_SIZE, PROT_READ | PROT_WRITE) == 0);
        if (ok) {
            if (__builtin_expect(need_zero, 0)) memset(teb, 0, TEB_SIZE);
            extern void tt_vm_gen_bump(void);
            tt_vm_gen_bump();
            return teb;
        }
        tt_nosuspend_enter();
        pthread_mutex_lock(&eos_teb_lock);
        if (need_zero) eos_teb_dirty[(unsigned)si / 64u] |= 1ULL << ((unsigned)si & 63u);
        eos_teb_used[(unsigned)si / 64u] &= ~(1ULL << ((unsigned)si & 63u));
        pthread_mutex_unlock(&eos_teb_lock);
        tt_nosuspend_leave();
        return NULL;
    }
    /* No artificial thread limit: overflow cleanly outside the arena once all 241 slots are busy. */
    void *p = tt_vm_mmap_user(TEB_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : (uint8_t *)p;
}

static void eos_teb_slot_free(uint8_t *teb)
{
    if (!teb) return;
    extern bool tt_syscall_is_eos_orig_teb(const void *teb);
    if (tt_syscall_is_eos_orig_teb(teb)) {   /* pinned for TID==PID SUD selector (TEB+0x340) */
        __atomic_store_n(teb + 0x340, (uint8_t)0, __ATOMIC_RELEASE);
        return;
    }
    extern void tt_vm_gen_bump(void);
    uintptr_t a = (uintptr_t)teb;
    int slot = eos_teb_addr_slot(a);
    if (slot >= 0) {
        unsigned si = (unsigned)slot;
        if (si < EOS_TEB_SLOTS) {
            bool cleared = (madvise(teb, TEB_SIZE, MADV_DONTNEED) == 0);
            if (si != 0u && tt_eos_mprotect(teb, TEB_SIZE, PROT_NONE) != 0) cleared = false;
            tt_vm_gen_bump();
            tt_nosuspend_enter();
            pthread_mutex_lock(&eos_teb_lock);
            if (!cleared) eos_teb_dirty[si / 64u] |= 1ULL << (si & 63u);
            eos_teb_used[si / 64u] &= ~(1ULL << (si & 63u));
            pthread_mutex_unlock(&eos_teb_lock);
            tt_nosuspend_leave();
            return;
        }
    }
    syscall(SYS_munmap, teb, (size_t)TEB_SIZE);
    tt_vm_gen_bump();
}

tt_sig_top *tt_thread_sig_top(tt_thread *t)
{
    if (!t) return NULL;
    uint8_t *blk = __atomic_load_n(&thread_teb_host_of(t)->host_blk, __ATOMIC_ACQUIRE);
    return blk ? (tt_sig_top *)(blk + SYSSTACK_TOTAL + ALTSTACK_SIZE) - 1 : NULL;
}
#else
static inline size_t thread_block_size(void) { return THREAD_BLOCK; }
/* CORE-9: Win11 26100 x86 places TEB32+TEB64 pairs inside a shared reserved VM region (>=0x7E000 below main TEB,
 * [main_teb-0x4000, main_teb+0x2000) committed RW, [main_teb-0x10000, main_teb-0x4000) MEM_RESERVE), separate from
 * hidden SYSSTACK+ALTSTACK. */

static constexpr size_t TEB_ARENA_PREF0 = 0x80000u;    /* 512 KiB reserved below main TEB's 0x6000 commit */
static constexpr size_t TEB_ARENA_PREFN = 0x20000u;    /* 128 KiB reserved below extra-arena slots */
static constexpr size_t TEB_SLOT_MAIN   = 0x6000u;     /* [teb-0x4000, teb+0x2000) */
static constexpr size_t TEB_SLOT_STEP   = 0x4000u;     /* [teb-0x2000, teb+0x2000) */
struct teb_arena {
    uint8_t *base;
    size_t size, first_off;
    unsigned slots;
    bool is_primary;
    uint64_t used[8];    /* up to 512 slots per 8 MiB arena */
    uint64_t dirty[8];   /* slots whose MEM_DECOMMIT failed and must be memset before reuse */
};
static pthread_mutex_t teb_arena_lock = PTHREAD_MUTEX_INITIALIZER;
static teb_arena *teb_arenas;
static int teb_arena_n, teb_arena_cap;

static uint8_t *teb_slot_alloc(void)
{
    for (;;) {
        int ai = -1, si = -1;
        uint8_t *cbase = NULL;
        size_t csz = 0;
        uint8_t *teb = NULL;
        bool need_zero = false;
        pthread_mutex_lock(&teb_arena_lock);
        for (int i = 0; i < teb_arena_n && ai < 0; i++) {
            teb_arena &a = teb_arenas[i];
            unsigned words = (a.slots + 63u) / 64u;
            for (unsigned w = 0; w < words; w++) {
                uint64_t free_mask = ~a.used[w];
                if (w == words - 1 && (a.slots & 63u)) free_mask &= (1ULL << (a.slots & 63u)) - 1ULL;
                if (!free_mask) continue;
                int b = __builtin_ctzll(free_mask);
                unsigned idx = w * 64u + (unsigned)b;
                a.used[w] |= 1ULL << b;
                need_zero = (a.dirty[w] & (1ULL << b)) != 0;
                a.dirty[w] &= ~(1ULL << b);
                ai = i; si = (int)idx;
                if (a.is_primary && idx == 0) {
                    cbase = a.base + a.first_off;
                    csz = TEB_SLOT_MAIN;
                    teb = cbase + 0x4000u;
                } else {
                    size_t off = a.is_primary ? (a.first_off + TEB_SLOT_MAIN + (size_t)(idx - 1u) * TEB_SLOT_STEP)
                                              : (a.first_off + (size_t)idx * TEB_SLOT_STEP);
                    cbase = a.base + off;
                    csz = TEB_SLOT_STEP;
                    teb = cbase + WOW_TEB64_SIZE;
                }
                break;
            }
        }
        int seen = teb_arena_n;
        pthread_mutex_unlock(&teb_arena_lock);
        if (ai >= 0) {
            DWORD err = 0;
            if (tt_virtual_alloc(cbase, csz, 0x1000u /* MEM_COMMIT */, 0x04u /* PAGE_READWRITE */, &err) == cbase) {
                /* Freshly committed anonymous / MEM_DECOMMITted pages are kernel zero-filled; only zero on decommit fallback. */
                if (__builtin_expect(need_zero, 0)) memset(cbase, 0, csz);
                return teb;
            }
            pthread_mutex_lock(&teb_arena_lock);
            if (need_zero) teb_arenas[ai].dirty[(unsigned)si / 64u] |= 1ULL << ((unsigned)si & 63u);
            teb_arenas[ai].used[(unsigned)si / 64u] &= ~(1ULL << ((unsigned)si & 63u));
            pthread_mutex_unlock(&teb_arena_lock);
            return NULL;
        }
        static constexpr size_t try_sizes[] = { 4u << 20, 2u << 20, 1u << 20 };
        uint8_t *base = NULL;
        size_t got_sz = 0;
        for (size_t idx = seen == 0 ? 0 : 1; idx < 3; idx++) {
            DWORD err = 0;
            base = (uint8_t *)tt_virtual_alloc(NULL, try_sizes[idx], 0x2000u /* MEM_RESERVE */ | 0x100000u /* MEM_TOP_DOWN */, 0x04u /* PAGE_READWRITE */, &err);
            if (base) { got_sz = try_sizes[idx]; break; }
        }
        if (!base) return NULL;
        pthread_mutex_lock(&teb_arena_lock);
        bool keep = (teb_arena_n == seen);
        bool retry = (teb_arena_n > seen);
        if (keep && teb_arena_n == teb_arena_cap) {
            int ncap = teb_arena_cap ? (teb_arena_cap <= INT_MAX / 2 ? teb_arena_cap * 2 : 0) : 8;
            size_t nbytes = 0;
            teb_arena *na = (ncap > 0 && tt::checked_mul((size_t)ncap, sizeof *teb_arenas, &nbytes))
                                ? (teb_arena *)realloc(teb_arenas, nbytes) : NULL;
            if (na) { teb_arenas = na; teb_arena_cap = ncap; }
            else keep = false;
        }
        if (keep) {
            bool prim = (teb_arena_n == 0);
            size_t pref = prim ? TEB_ARENA_PREF0 : TEB_ARENA_PREFN;
            unsigned slots = prim ? (1u + (unsigned)((got_sz - pref - TEB_SLOT_MAIN) / TEB_SLOT_STEP))
                                  : (unsigned)((got_sz - pref) / TEB_SLOT_STEP);
            if (slots > 512u) slots = 512u;
            teb_arena &a = teb_arenas[teb_arena_n++];
            memset(&a, 0, sizeof a);
            a.base = base; a.size = got_sz; a.first_off = pref; a.slots = slots; a.is_primary = prim;
        }
        pthread_mutex_unlock(&teb_arena_lock);
        if (!keep) {
            tt_virtual_free(base, 0, 0x8000u /* MEM_RELEASE */);
            if (retry) continue;
            return NULL;
        }
    }
}

static void teb_slot_free(uint8_t *teb)
{
    if (!teb) return;
    int ai = -1, si = -1;
    uint8_t *cbase = NULL;
    size_t csz = 0;
    pthread_mutex_lock(&teb_arena_lock);
    for (int i = 0; i < teb_arena_n; i++) {
        teb_arena &a = teb_arenas[i];
        if (teb < a.base || teb >= a.base + a.size) continue;
        size_t rel = (size_t)(teb - a.base);
        if (a.is_primary && rel == a.first_off + 0x4000u) {
            ai = i; si = 0; cbase = a.base + a.first_off; csz = TEB_SLOT_MAIN;
        } else {
            size_t base_off = a.is_primary ? (a.first_off + TEB_SLOT_MAIN) : a.first_off;
            if (rel >= base_off + WOW_TEB64_SIZE && ((rel - base_off - WOW_TEB64_SIZE) % TEB_SLOT_STEP) == 0) {
                unsigned idx = (unsigned)((rel - base_off - WOW_TEB64_SIZE) / TEB_SLOT_STEP) + (a.is_primary ? 1u : 0u);
                if (idx < a.slots) { ai = i; si = (int)idx; cbase = teb - WOW_TEB64_SIZE; csz = TEB_SLOT_STEP; }
            }
        }
        break;
    }
    pthread_mutex_unlock(&teb_arena_lock);
    if (ai < 0) return;
    bool decommitted = (tt_virtual_free(cbase, csz, 0x4000u /* MEM_DECOMMIT */) == 0);
    pthread_mutex_lock(&teb_arena_lock);
    if (!decommitted) teb_arenas[ai].dirty[(unsigned)si / 64u] |= 1ULL << ((unsigned)si & 63u);
    teb_arenas[ai].used[(unsigned)si / 64u] &= ~(1ULL << ((unsigned)si & 63u));
    pthread_mutex_unlock(&teb_arena_lock);
}

uintptr_t tt_wow64_stack_top(tt_thread *t)
{
    uint8_t *hb = t ? thread_teb_host_of(t)->host_blk : NULL;
    return hb ? (uintptr_t)(hb + SYSSTACK_TOTAL) : 0;
}
#endif
static uint8_t *thread_block_alloc(void)
{
    uint8_t *blk = NULL;
    dead_lock_enter();
    if (block_pool_n) blk = block_pool[--block_pool_n];
    dead_lock_leave();
    if (blk) {
#if TT_64
        if (!tt_eos_teb_arena_reserved) memset(blk + SYSSTACK_TOTAL + ALTSTACK_SIZE, 0, TEB_SIZE);
#endif
        return blk;
    }
    blk = (uint8_t *)tt_vm_mmap_user(thread_block_size(), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (blk == MAP_FAILED) return NULL;
    tt_eos_mprotect(blk, SYSSTACK_GUARD, PROT_NONE);
    tt_vm_hide_range(blk, SYSSTACK_TOTAL + ALTSTACK_SIZE);
    return blk;
}
/* NULL when out of memory */
static tt_thread *thread_alloc(void)
{
    size_t sz = (sizeof(tt_thread) + sizeof(tt_thread_end) + sizeof(tt_win_stack) + sizeof(thread_teb_host) + 63) & ~(size_t)63;   /* own cache lines: other threads write wake_seq */
    void *exp = tt_heap_alloc(TLS_EXPANSION_SLOTS * sizeof(void *), true);
    uint8_t *blk = exp ? thread_block_alloc() : NULL;
#if !TT_64
    uint8_t *teb_mem = blk ? teb_slot_alloc() : NULL;
#else
    uint8_t *teb_mem = blk ? (tt_eos_teb_arena_reserved ? eos_teb_slot_alloc() : (blk + SYSSTACK_TOTAL + ALTSTACK_SIZE)) : NULL;
#endif
    if (!teb_mem) {
        if (blk) { tt_vm_unhide_range(blk, SYSSTACK_TOTAL + ALTSTACK_SIZE); syscall(SYS_munmap, blk, thread_block_size()); }
        tt_heap_free(exp);
        return NULL;
    }
    pthread_mutex_lock(&thread_pool_lock);
    tt_thread *t = thread_pool;
    if (t) thread_pool = t->reap_next;
    uint64_t serial = ++thread_serial;
    pthread_mutex_unlock(&thread_pool_lock);
    if (t) {   /* recycled (see tt_thread_unref): everything but wake_seq, which a late waker may still bump */
        size_t a = offsetof(tt_thread, wake_seq), b = a + sizeof t->wake_seq;
        memset(t, 0, a); memset((uint8_t *)t + b, 0, sz - b);
    } else if ((t = (tt_thread *)aligned_alloc(64, sz))) memset(t, 0, sz);
    else {   /* (the block goes back the way thread_free_memory hands it on) */
#if !TT_64
        teb_slot_free(teb_mem);
#else
        if (tt_eos_teb_arena_reserved) eos_teb_slot_free(teb_mem);
#endif
        tt_vm_unhide_range(blk, SYSSTACK_TOTAL + ALTSTACK_SIZE);
        syscall(SYS_munmap, blk, thread_block_size()); tt_heap_free(exp); return NULL;
    }
    t->serial = serial;
    __atomic_store_n(&thread_teb_host_of(t)->host_blk, blk, __ATOMIC_RELEASE);
    t->teb = teb_mem;
    *(void **)(t->teb + TEB_Self) = t->teb;
    *(void **)(t->teb + TEB_Peb) = tt_peb;
    *(void **)(t->teb + TEB_ExceptionList) = (void *)(intptr_t)(TT_64 ? 0 : -1);   /* x64 has no chain: 0, recorded */
    *(void **)(t->teb + (TT_64 ? 0x20 : 0x10)) = (void *)(uintptr_t)0x1e00;   /* NT_TIB.Version / FiberData */
    *(void **)(t->teb + TEB_TlsExpansionSlots) = exp;
    *(void **)(t->teb + TEB_ReservedForOle) = NULL;   /* a pooled block may hold the last thread's */
    ULONG init_lcid = tt_nls_user_lcid();
    *(ULONG *)(t->teb + (TT_64 ? 0x108 : 0xC4)) = init_lcid;   /* TEB.CurrentLocale */
    /* StaticUnicodeString: empty, its buffer the TEB's StaticUnicodeBuffer[261] (MaximumLength 522), as Windows sets it */
    *(uint16_t *)(t->teb + (TT_64 ? 0x1258 : 0xBF8)) = 0;
    *(uint16_t *)(t->teb + (TT_64 ? 0x125A : 0xBFA)) = 522;
    *(void **)(t->teb + (TT_64 ? 0x1260 : 0xBFC)) = t->teb + (TT_64 ? 0x1268 : 0xC00);
    *(tt_thread **)(t->teb + 0x1FF8) = t;
#if TT_64
    /* Wine/Proton ntdll_thread_data/amd64_thread_data fields: TEB+0x328 (frame_size),
     * TEB+0x33c (mxcsr = 0x1f80), TEB+0x340 (syscall_dispatch_selector = 1 BLOCK),
     * TEB+0x370 (syscall_table), TEB+0x378 (64-byte aligned syscall_frame on SYSSTACK),
     * TEB+0x3A0 (pthread_id, set in thread_bind), TEB+0x3A8 (kernel_stack base). */
    extern void *tt_wine_syscall_table(void);
    *(uint32_t *)(t->teb + 0x328) = (tt_xstate_flags() & TT_XS_AVX) ? 0x400u : 0x300u;
    *(uint32_t *)(t->teb + 0x33c) = 0x1f80u;
    *(uint8_t *)(t->teb + 0x340) = 1u;
    *(void **)(t->teb + 0x370) = tt_wine_syscall_table();
    uint8_t *wframe = blk + SYSSTACK_TOTAL - TT_WINE_FRAME_ROOT_SPAN;
    memset(wframe, 0, TT_WINE_FRAME_ROOT_SPAN);
    *(uint64_t *)(wframe + 0x78) = 0x33ull;
    *(uint64_t *)(wframe + 0x80) = 0x202ull;
    *(uint64_t *)(wframe + 0x90) = 0x2bull;
    *(uint16_t *)(wframe + 0xc0) = 0x037fu;
    *(uint32_t *)(wframe + 0xd8) = 0x1f80u;
    *(uint32_t *)(wframe + 0xdc) = 0xffffu;
    *(void **)(t->teb + 0x378) = wframe;
    *(void **)(t->teb + 0x3A8) = blk + SYSSTACK_GUARD;
#endif
#if !TT_64
    /* WoW64 TEB64 companion immediately below TEB32 (teb64 + 0x2000 == teb32). */
    uint8_t *teb64 = tt_teb64_of(t->teb);
    *(uint32_t *)(t->teb + 0xF70 /* TEB32.GdiBatchCount */) = (uint32_t)(uintptr_t)teb64;
    *(int32_t *)(t->teb + 0xFDC /* TEB32.WowTebOffset */) = -(int32_t)WOW_TEB64_SIZE;
    *(uint64_t *)(teb64 + 0x00 /* TEB64.Tib.ExceptionList */) = (uint64_t)(uintptr_t)t->teb;
    *(uint64_t *)(teb64 + TEB64_NtTibVersion) = 0x1E00ull;
    *(uint64_t *)(teb64 + 0x30 /* TEB64.Tib.Self */) = (uint64_t)(uintptr_t)teb64;
    *(uint64_t *)(teb64 + 0x60 /* TEB64.Peb */) = (uint64_t)(uintptr_t)tt_peb64_shadow;
    *(ULONG *)(teb64 + TEB64_CurrentLocale) = init_lcid;
    *(uint16_t *)(teb64 + 0x1258) = 0;
    *(uint16_t *)(teb64 + 0x125A) = 522;
    *(uint64_t *)(teb64 + 0x1260 /* TEB64.StaticUnicodeString.Buffer */) = (uint64_t)(uintptr_t)(teb64 + 0x1268);
    *(uint32_t *)(teb64 + 0x1740 /* TEB64.GdiBatchCount */) = 0;
    *(int32_t *)(teb64 + 0x180C /* TEB64.WowTebOffset */) = (int32_t)WOW_TEB64_SIZE;
#endif
    t->exit_code = STILL_ACTIVE;
    t->refs = 1;   /* the host thread's */
    t->create_time = tt_now_ft100();   /* (GetSystemTimePreciseAsFileTime's clock, as the exit time: sweep119 269-272) */
    return t;
}
/* the memory of a thread that never started, or whose host thread is gone (dead_lock not held: the heap
 * calls stay outside it) */
extern "C" { void tt_tls_free_thread(tt_thread *t); }
static void thread_free_memory(tt_thread *t)
{
    extern void tt_actctx_thread_cancel(uint64_t serial);
    tt_actctx_thread_cancel(t->serial);
    uint8_t *teb = t->teb;
    uint8_t *blk = thread_teb_host_of(t)->host_blk;
    tt_heap_free(*(void **)(teb + TEB_TlsExpansionSlots));
    *(void **)(teb + TEB_TlsExpansionSlots) = NULL;
    tt_heap_free(*(void **)(teb + TEB_ReservedForOle));   /* ole32's SOleTlsData (src/misc.cpp) */
    *(void **)(teb + TEB_ReservedForOle) = NULL;
    __atomic_store_n(&thread_teb_host_of(t)->host_blk, (uint8_t *)NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&t->teb, (uint8_t *)NULL, __ATOMIC_RELEASE);
#if !TT_64
    teb_slot_free(teb);
#else
    if (tt_eos_teb_arena_reserved) eos_teb_slot_free(teb);
#endif
#ifdef __x86_64__
    tt_fs_watch_end((tt_sig_top *)(blk + SYSSTACK_TOTAL + ALTSTACK_SIZE) - 1);
#endif
    tt_tls_free_thread(t);
    free(t->init_ctx); t->init_ctx = NULL;
    extern void tt_vm_gen_bump(void);
    if (t->owned_stack) {
        syscall(SYS_munmap, t->owned_stack, t->owned_stack_size);
        tt_vm_gen_bump();
        t->owned_stack = NULL;
        t->owned_stack_size = 0;
    }
    if (tt_win_stack_of(t)->base) {
        tt_vm_stack_free(tt_win_stack_of(t)->base);
        *tt_win_stack_of(t) = {};
    }
#ifdef __x86_64__
    if (t->ntb_stack) {
        tt_vm_unhide_range(t->ntb_stack, t->ntb_stack_size);
        syscall(SYS_munmap, t->ntb_stack, t->ntb_stack_size);
        tt_vm_gen_bump();
        t->ntb_stack = NULL;
        t->ntb_stack_size = 0;
    }
    extern bool tt_syscall_is_eos_orig_teb(const void *teb);
    if (!tt_eos_teb_arena_reserved && tt_syscall_is_eos_orig_teb(teb)) return;
#endif
    dead_lock_enter();
    if (block_pool_n < (int)(sizeof block_pool / sizeof block_pool[0])) { block_pool[block_pool_n++] = blk; blk = NULL; }
    dead_lock_leave();
    if (blk) {
        tt_vm_unhide_range(blk, SYSSTACK_TOTAL + ALTSTACK_SIZE);
        syscall(SYS_munmap, blk, thread_block_size());
        tt_vm_gen_bump();
    }
}
/* An ended CreateThread thread (ended: the caller, about to return from its start routine) is listed until
 * its host thread is really gone: that still runs on the TEB's selector and may take a signal on the alt
 * stack while libc winds it down. Every thread start and end frees the listed threads that are gone by
 * then (never waiting for one), so only the last few ended threads are held. Threads ended by
 * TerminateThread or ExitProcess stay parked and keep their memory (but the program's stack: tt_stopped_stack_free). */
static void dead_threads_push(tt_thread *t)
{
    dead_lock_enter();
    t->reap_next = dead_threads;
    __atomic_store_n(&dead_threads, t, __ATOMIC_RELEASE);
    dead_lock_leave();
}
extern "C" bool tt_fiber_owner_pinned(uint64_t serial);
static void reap_threads(tt_thread *ended, bool push = true)
{
    if (!ended && !__atomic_load_n(&dead_threads, __ATOMIC_ACQUIRE)) return;
    tt_thread *cand = NULL, *gone = NULL, *keep = NULL, *keep_tail = NULL;
    tt_nosuspend_enter();   /* also across the frees: the heap's lock is one a thread start needs, too */
    dead_lock_enter();
    cand = dead_threads;
    if (ended && push) {
        ended->reap_next = NULL;
        __atomic_store_n(&dead_threads, ended, __ATOMIC_RELEASE);
    } else {
        __atomic_store_n(&dead_threads, (tt_thread *)NULL, __ATOMIC_RELEASE);
    }
    dead_lock_leave();
    while (cand) {
        tt_thread *l = cand;
        cand = l->reap_next;
        if (l != ended && !tt_fiber_owner_pinned(l->serial) && pthread_tryjoin_np(l->pthread, NULL) == 0) {
            l->reap_next = gone;
            gone = l;
        } else {
            l->reap_next = keep;
            if (!keep_tail) keep_tail = l;
            keep = l;
        }
    }
    if (keep) {
        dead_lock_enter();
        keep_tail->reap_next = dead_threads;
        __atomic_store_n(&dead_threads, keep, __ATOMIC_RELEASE);
        dead_lock_leave();
    }
    while (gone) { tt_thread *l = gone; gone = l->reap_next; thread_free_memory(l); tt_thread_unref(l); }
    tt_nosuspend_leave();
}

int tt_process::bind_delay_ms, tt_process::create_delay_ms;   /* test hook: the next thread start sleeps this long right after publishing its tid */
int tt_process::create_fail_ms;   /* test hook (op 22): the next CreateThread's host thread fails to start; it sleeps this long before cleaning up */
/* The program is told that its stack ends at TEB.StackBase, and it may clear all of it down to its stack pointer (bug:
 * StackBase was the top of the host thread's stack, where the static TLS and libc's struct pthread lie; Wuthering Waves
 * cleared them). How far below the thread pointer the first function of a host thread runs, on every thread: those two lie
 * between (win_main_thread_early). */
static uintptr_t host_thread_top;
/* the stack pointer a thread starts with on a stack that ends at sb: as at the entry of a function */
static uintptr_t stack_entry_sp(uintptr_t sb) { return ((sb - 0x180u) & ~(uintptr_t)15) - sizeof(void *); }
static void teb_ids_fill(tt_thread *t, DWORD cur_pid, DWORD cur_tid)
{
    *(ULONG_PTR *)(t->teb + TEB_ClientId) = (ULONG_PTR)cur_pid;
    *(ULONG_PTR *)(t->teb + TEB_ClientId + sizeof(ULONG_PTR)) = (ULONG_PTR)cur_tid;
    memcpy(t->teb + (TT_64 ? 0x7D8 : 0x6B4) /* RealClientId: the same ids (Windows) */, t->teb + TEB_ClientId, 2 * sizeof(ULONG_PTR));
    *(DWORD *)(t->teb + (TT_64 ? 0x7F0 : 0x6C0)) = cur_pid;   /* GdiClientPID */
    *(DWORD *)(t->teb + (TT_64 ? 0x7F4 : 0x6C4)) = cur_tid;   /* GdiClientTID */
#if !TT_64
    uint8_t *teb64 = tt_teb64_of(t->teb);
    *(uint64_t *)(teb64 + 0x40 /* TEB64.ClientId.UniqueProcess */) = (uint64_t)cur_pid;
    *(uint64_t *)(teb64 + 0x48 /* TEB64.ClientId.UniqueThread */) = (uint64_t)cur_tid;
    *(uint64_t *)(teb64 + TEB64_RealClientId) = (uint64_t)cur_pid;
    *(uint64_t *)(teb64 + TEB64_RealClientId + 8u) = (uint64_t)cur_tid;
    *(DWORD *)(teb64 + TEB64_GdiClientPID) = cur_pid;
    *(DWORD *)(teb64 + TEB64_GdiClientTID) = cur_tid;
#endif
}
/* the stack bounds of the calling host thread, in t and its TEB. prog_sb: where the program's part of the host thread's stack
 * begins, below the frames of the runtime that stay; 0: a thread that is not started here (tt_ensure_thread), or the main
 * thread, whose stack comes with the program's image (tt_main_stack_start) */
static void thread_bind_stack(tt_thread *t, uintptr_t prog_sb)
{
    if (tt_win_stack_of(t)->base) {
        void *lo = tt_win_stack_of(t)->base;
        void *sb = (uint8_t *)lo + tt_win_stack_of(t)->size;
        void *sl = (uint8_t *)sb - tt_win_stack_of(t)->commit;
        *(void **)(t->teb + TEB_StackBase) = sb;
        *(void **)(t->teb + TEB_StackLimit) = sl;
        *(void **)(t->teb + TEB_DeallocationStack) = lo;
        __atomic_store_n(&t->stack_limit, sl, __ATOMIC_RELEASE);
        __atomic_store_n(&t->stack_base, sb, __ATOMIC_RELEASE);
        return;
    }
    pthread_attr_t a;
    if (pthread_getattr_np(pthread_self(), &a) == 0) {
        void *lo; size_t sz;
        pthread_attr_getstack(&a, &lo, &sz);
        pthread_attr_destroy(&a);
        void *sl = (uint8_t *)lo + 0x10000;   /* stay above the guard area */
        void *sb = (uint8_t *)lo + sz;
        const uintptr_t tp = (uintptr_t)pthread_self();
        if (prog_sb > (uintptr_t)sl + 0x10000u && prog_sb < (uintptr_t)sb) sb = (void *)prog_sb;
        else if (tp > (uintptr_t)lo && tp < (uintptr_t)sb) {   /* (the callers' frames stay in it, as a driver's do on Windows) */
            sb = (void *)((tp - host_thread_top) & ~(uintptr_t)15);
            if (sl >= sb) sl = lo;   /* (a small stack: no zone at its end) */
        }
        *(void **)(t->teb + TEB_StackBase) = sb;
        *(void **)(t->teb + TEB_StackLimit) = sl;
        *(void **)(t->teb + TEB_DeallocationStack) = lo;
        __atomic_store_n(&t->stack_limit, sl, __ATOMIC_RELEASE);
        __atomic_store_n(&t->stack_base, sb, __ATOMIC_RELEASE);
        /* STATUS_STACK_OVERFLOW at the end (not of the main thread's host stack, where no program code runs) */
        { extern void tt_stack_guard_arm(tt_thread *t, void *lo, size_t size); tt_stack_guard_arm(t, lo, main_thread ? sz : 0); }
    }
}
static constexpr size_t TRAMPOLINE_STACK = 256u << 10, OWN_CODE_STACK = TT_64 ? 8u << 20 : 2u << 20;   /* the host stacks thread_trampoline runs on (the least) */
/* bind the calling host thread to t: GS, ids, stack bounds (thread_bind_stack). All of it is there when the id is (bug: a
 * creator that read the TEB of its suspended thread at once found StackBase 0) */
#ifdef __x86_64__
extern "C" {
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sig_teb_base __attribute__((tls_model("local-exec"))) = 0;
__attribute__((visibility("hidden"))) extern __thread uintptr_t tt_wine_frame_root;
__attribute__((visibility("hidden"))) extern __thread uintptr_t tt_wine_frame_base;
}
#endif
static void thread_bind(tt_thread *t, uintptr_t prog_sb, bool already_listed = false)
{
    set_gs(t->teb);
#ifdef __x86_64__
    tt_sig_teb_base = (uintptr_t)t->teb;
    /* glibc makes a thread's random state at its first getrandom (arc4random, mkstemp), with every signal blocked: now, on
     * the host's stack, not below the guard page of the program's (touch_stack) */
    { char c; (void)!getrandom(&c, 1, GRND_NONBLOCK); }
#endif
    /* Bound before the tid is published (review F1): SuspendThread signals as soon as it sees the tid, and a
     * suspend_handler that finds no bound thread returns without acknowledging, so the suspender waited forever
     * holding suspend_lock (and ExitProcess with it). tt_current() is valid once GS is set. */
    bound_thread = t;
    /* signal alt stack: fault handlers build the SEH frame on the thread's own stack */
    uint8_t *hblk = thread_teb_host_of(t)->host_blk;
    stack_t ss = {}; ss.ss_sp = hblk + SYSSTACK_TOTAL; ss.ss_size = ALTSTACK_SIZE;
    static_assert(TT_SIG_STACK_SIZE + sizeof(tt_sig_top) == ALTSTACK_SIZE);
    ss.ss_size = TT_SIG_STACK_SIZE;
    tt_sig_top *top = (tt_sig_top *)((uint8_t *)ss.ss_sp + ss.ss_size);
    *top = { (uintptr_t)pthread_self(), TT_SIG_TOP_MARK, ((uintptr_t *)pthread_self())[1], 0, -1, 0, {}, 0 };   /* (the thread pointer: where %fs:0, %gs:0 is) */
    extern int (*tt_unixlib_ntdll_sigaltstack(void))(const stack_t *, stack_t *);
    if (auto sas = tt_unixlib_ntdll_sigaltstack()) sas(&ss, NULL);
    else sigaltstack(&ss, NULL);
#ifdef __x86_64__
    if (__builtin_expect(tt_fs_stored, 0)) tt_fs_watch_start(top);   /* (else from the thread's first store at address 0 on) */
    /* dedicated per-thread host syscall stack (guard-bounded, below alt stack; top 16 KiB holds nested
     * Wine syscall_frame slots starting at hblk + SYSSTACK_TOTAL - TT_WINE_FRAME_ROOT_SPAN). */
    tt_syscall_stack_init(hblk + SYSSTACK_GUARD, hblk + SYSSTACK_TOTAL - 0x4000);
    tt_wine_frame_root = (uintptr_t)(hblk + SYSSTACK_TOTAL - TT_WINE_FRAME_ROOT_SPAN);
    tt_wine_frame_base = tt_wine_frame_root;
#endif
    /* system calls the program makes itself (syscall.cpp): Syscall User Dispatch on x86-64, after the alt stack
     * (its SIGSYS handler runs there); WOW64's "call fs:[0xC0]" (WOW32Reserved) on i386 */
    {
        extern void tt_syscall_thread_init(size_t stack);
        tt_syscall_thread_init(!prog_sb ? 0 : tt_win_stack_of(t)->base ? TRAMPOLINE_STACK : OWN_CODE_STACK);
    }
    { extern void tt_relay_thread_init(void); tt_relay_thread_init(); }
#ifndef __x86_64__
    { extern void *tt_syscall_wow64_transition(void); *(void **)(t->teb + 0xC0) = tt_syscall_wow64_transition(); }
#endif
    t->pthread = pthread_self();
#if TT_64
    *(uint64_t *)(t->teb + 0x3A0) = (uint64_t)t->pthread;
#endif
    const pid_t tid = (pid_t)syscall(SYS_gettid);
    teb_ids_fill(t, tt_win_id(getpid()), tt_win_id(tid));
    thread_bind_stack(t, prog_sb);
    dead_tid_clear((DWORD)tid);
    tt_proclist_thread_add((DWORD)tid);
    __atomic_store_n(&t->tid, tid, __ATOMIC_RELEASE);   /* last: SuspendThread signals once it sees the tid, and its creator may read the TEB */
    if (__builtin_expect(bind_delay_ms, 0)) {   /* the test hook (TitaniaRegionTest op 20): widen the window after the tid store */
        int ms = __atomic_exchange_n(&bind_delay_ms, 0, __ATOMIC_ACQ_REL);
        struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000 };
        while (ms > 0 && nanosleep(&ts, &ts) < 0 && errno == EINTR) { }
    }
    tt_futex_wake((uint32_t *)&t->tid, INT32_MAX);   /* tt_thread_id() callers waiting for a new thread to start */
    if (already_listed) thread_list_index_tid(t, (DWORD)tid);
}

/* the thread's ID. Windows assigns it at creation; here it is the Linux tid, known once the new
 * thread runs: wait for that (a new thread binds before anything else, even CREATE_SUSPENDED) */
DWORD tt_thread_id(tt_thread *t)
{
    pid_t id = __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE);
    if (__builtin_expect(id != 0, 1)) return (DWORD)id;
    tt_nosuspend_enter();
    while (!(id = __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE))) {
        /* a thread whose host thread failed to start never gets one (CreateThread marks it finished before it
         * takes it off the list: a Toolhelp snapshot waits here holding the list lock). The timeout covers a
         * wake between the check and the wait. */
        /* (the tid is read again: a thread that started and ended between the two loads has one. Bug: CreateThread
         * returned thread ID 0 for a short thread when the creator was preempted right there; process.exe
         * threadlife's OpenThread race hit it about once in 150000 threads.) */
        if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
            id = __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE);
            break;
        }
        struct timespec ts = { 0, 10000000 };
        tt_ns_blocked++;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_promote_nested_suspend();
        tt_futex_wait((uint32_t *)&t->tid, 0, &ts);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked--;
    }
    tt_nosuspend_leave();
    return (DWORD)id;
}

tt_thread *tt_thread_setup(void *, void *)
{
    tt_thread *t = thread_alloc();
    if (!t) { tt_log("out of memory for a thread's TEB\n"); abort(); }
    t->resume_futex = START_RUNNING;   /* foreign/main threads never run thread_trampoline */
    thread_bind(t, 0);
    tt_thread_list_add(t);
    apply_pending(t);   /* (a process mask from before the main thread, or before a host thread became one of the program's) */
    tt_tls_alloc_for_thread(t);
    tt_fls_thread_init(t);
    return t;
}
#ifdef __x86_64__
void tt_process_update_wine_sdt(void *sdt)
{
    if (!sdt) return;
    tt::SysvScopedRdLock rlk(tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next)
        if (t->teb) __atomic_store_n((void **)(t->teb + 0x370), sdt, __ATOMIC_RELEASE);
}
#else
/* loader.cpp: once ntdll maps its in-image Wow64Transition stub, update TEB.WOW32Reserved on already-bound threads. */
void tt_process_update_wow64_transition(void *fn)
{
    if (!fn) return;
    tt::SysvScopedRdLock rlk(tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next)
        if (t->teb) __atomic_store_n((void **)(t->teb + 0xC0), fn, __ATOMIC_RELEASE);
}
#endif

/* Foreign host threads (driver/audio threads) that call into PE code get a TEB on demand, and
 * detach cleanly via a pthread_key destructor when the raw pthread exits so TEB/slots never leak. */
static pthread_key_t ensure_thread_key;
static pthread_once_t ensure_thread_key_once = PTHREAD_ONCE_INIT;
extern void tt_stack_guard_disarm(tt_thread *t);
extern void tt_loader_unlock_for_thread_exit(void);
extern "C" void tt_fiber_thread_exiting(tt_thread *t, uintptr_t cur_sp);
extern void tt_io_thread_exit(tt_thread *), tt_undo_thread_ended(tt_thread *), tt_port_thread_exit(tt_thread *);
extern void tt_com_thread_terminated(tt_thread *t);
extern void tt_gl_thread_exit(void), tt_gdi_thread_exit(void), tt_devenum_thread_exit(DWORD);
extern void tt_fls_thread_gone(tt_thread *), tt_reg_thread_exit(tt_thread *), tt_afd_thread_exit(uint64_t);
extern WINAPI void tt_retire_obj_drain(void);
extern void tt_tp_drain_retired(void), tt_state_drain_retired(void), tt_temp_resume_drain_retired(void);
static void park_retire_defer_undo(void *p)
{
    if (p) ::tt_retire_obj_defer_leave();
}
/* What the subsystems still know of a thread that ends: requests that would write into its memory, waits, locks and pins that
 * others wait for. The one list for every way a thread ends (bug: five copies, and TerminateThread before the first function
 * had half of one: the thread's reads wrote into its freed stack later). Before its stack is freed: what lies on it is told by
 * its bounds (registry.cpp on_thread_stack), and before the thread counts as ended. */
void tt_process::thread_let_go(tt_thread *t, thread_end how)
{
    tt_dbg_thread_teardown(t);   /* close TEB::DbgSsReserved[1] if this thread was a debugger */
    if (t->dr7 || how == THREAD_STOPPED) tt_dr_clear(t);   /* its hardware breakpoints */
    alignas(tt::UnwindUndo) unsigned char defer_buf[sizeof(tt::UnwindUndo)];
    tt::UnwindUndo *defer_undo = nullptr;
    if (how != THREAD_STOPPED && tt_undos.cap && tt_undos.top != tt_undos.e) {
        tt_nosuspend_enter();
        ::tt_retire_obj_defer_enter();
        tt_undo_thread_ended(t);   /* run before sock/io teardown, tt_fiber_thread_exiting, and tt_thread_finished */
        defer_undo = new (defer_buf) tt::UnwindUndo((void *)1, park_retire_defer_undo, /*at_end=*/true, /*record=*/false);
        tt_nosuspend_leave();
    }
    if (how == THREAD_PARKS) tt_com_thread_terminated(t);
    if (t->sock_pins || t->sock_waiters) tt_sock_thread_gone(t);   /* its Winsock pin table (and what an unwind left in it) */
    tt_io_thread_exit(t);   /* IoCancelThreadIo (iocp/uring/sock/pipe/dirwatch/comm/flocks/http/hid/xusb) */
    if (how != THREAD_STOPPED) {
        tt_gl_thread_exit();   /* opengl32: the context still current on it (no ERROR_BUSY for good) */
        tt_gdi_thread_exit();
    }
    tt_devenum_thread_exit((DWORD)t->tid);
    tt_port_thread_exit(t);   /* NtRegisterThreadTerminatePort: LPC_CLIENT_DIED */
    tt_fls_thread_gone(t);
    if (t->reg_watches) tt_reg_thread_exit(t);
    tt_afd_thread_exit(t->serial);
    if (defer_undo) {
        tt_nosuspend_enter();
        defer_undo->held(nullptr);
        defer_undo->end();
        ::tt_retire_obj_defer_leave();
        tt_nosuspend_leave();
        defer_undo->~UnwindUndo();
    }
    if (how != THREAD_STOPPED) { ::tt_retire_obj_drain(); ::tt_tp_drain_retired(); ::tt_state_drain_retired(); ::tt_temp_resume_drain_retired(); }
}
extern void tt_undo_tls_cleanup(void);
extern void tt_unwind_locks_end(void);
static void ensure_thread_dtor(void *p)
{
    ensure_dtor_armed = false;
    tt_thread *t = (tt_thread *)p;
    if (!t || t == main_thread || __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
        tt_undo_tls_cleanup();
        return;
    }
    t->exit_code = 0;
    tt_nosuspend = tt_ns_blocked = 0;
    tt_unwind_locks_end();
    tt_undo_thread_ended(t);
    { extern void tt_com_thread_exit(void); tt_com_thread_exit(); }   /* (bug: the MTA that a callback entered on it stayed for good) */
    { extern void tt_fls_thread_free(tt_thread *t); tt_fls_thread_free(t); }
    { extern void tt_ole_errorinfo_clear(bool allow_guest); tt_ole_errorinfo_clear(false); }
    { extern void tt_actctx_thread_exit(void); tt_actctx_thread_exit(); }
    if (t->msgq) { extern void tt_user_thread_exit(tt_thread *); tt_user_thread_exit(t); }
    thread_let_go(t, THREAD_ENDS);
    tt_fiber_thread_exiting(t, (uintptr_t)__builtin_frame_address(0));
    thread_list_remove(t);
    sigset_t m; sigemptyset(&m); sigaddset(&m, SIG_SUSPEND);
    pthread_sigmask(SIG_BLOCK, &m, NULL);
    tt_suspend_pending = 0;
    tt_stack_guard_disarm(t);
    tt_loader_unlock_for_thread_exit();
    tt_object *o = t->handle_obj;
    tt_thread_finished(t);
    if (__atomic_load_n(&t->susp_count, __ATOMIC_SEQ_CST) > 0) tt_futex_wake(&t->susp_ack, INT32_MAX);
    { extern void tt_susp_in_wake(tt_thread *t); tt_susp_in_wake(t); }
    if (o) tt_object_release(o);   /* drop creator ref that tt_ensure_thread never handed to a HANDLE */
    prctl(59 /* PR_SET_SYSCALL_USER_DISPATCH */, 0 /* PR_SYS_DISPATCH_OFF */, 0, 0, 0);
    stack_t ss = {}; ss.ss_flags = SS_DISABLE;
    extern int (*tt_unixlib_ntdll_sigaltstack(void))(const stack_t *, stack_t *);
    if (auto sas = tt_unixlib_ntdll_sigaltstack()) sas(&ss, NULL);
    else sigaltstack(&ss, NULL);
#ifdef __x86_64__
    tt_syscall_stack_init(NULL, NULL);
    tt_wine_frame_root = 0;
    tt_wine_frame_base = 0;
    extern long (*tt_unixlib_ntdll_arch_prctl(void))(int, unsigned long);
    if (auto ap = tt_unixlib_ntdll_arch_prctl()) ap(ARCH_SET_GS, 0ul);
    else syscall(SYS_arch_prctl, ARCH_SET_GS, (unsigned long)0);
#else
    unsigned short zero = 0;
    __asm__ volatile("movw %0, %%fs" : : "r"(zero));
#endif
    bound_thread = NULL;
    tt_nosuspend_enter();
    thread_free_memory(t);
    tt_thread_unref(t);
    tt_nosuspend_leave();
    tt_undo_tls_cleanup();
}
static void ensure_thread_key_init(void) { pthread_key_create(&ensure_thread_key, ensure_thread_dtor); }

static inline void reset_win_fpu(void)
{
    uint16_t fcw = 0x027Fu;
    uint32_t mxcsr = 0x1F80u;
    __asm__ __volatile__("fninit\n\tfldcw %0\n\tldmxcsr %1" : : "m"(fcw), "m"(mxcsr));
}

WINAPI __attribute__((noinline, cold)) tt_thread *tt_ensure_thread_slow(void)
{
    if (tt_thread_has_teb()) return tt_current();
    tt_thread *t = tt_thread_setup(NULL, NULL);
    reset_win_fpu();   /* (bug: a driver's thread ran the program's callback with 64-bit precision, x87 word 037Fh) */
    extern tt_object *tt_thread_object_new(tt_thread *t);
    t->handle_obj = tt_thread_object_new(t);
    if (!t->handle_obj) { tt_log("out of memory for a thread's object\n"); abort(); }   /* (no failure path: the host thread is already in PE code) */
    pthread_once(&ensure_thread_key_once, ensure_thread_key_init);
    if (pthread_setspecific(ensure_thread_key, t) == 0) ensure_dtor_armed = true;
    return t;
}

/* ------------------------------------------------------------------ CreateThread */

typedef struct tt_fls_cb { void (WINAPI *cb)(void *); } tt_fls_cb;

extern void tt_stack_guard_disarm(tt_thread *t);   /* kernel32.cpp */
/* Windows threads alive (CreateThread threads and the main thread): the process ends with the last
 * one, as ExitProcess with that thread's exit code (RtlExitUserThread) */
int tt_process::live_threads = 1;
tt_thread *tt_process::main_thread;
void __attribute__((noreturn)) tt_process_shutdown(UINT code);
/* t no longer keeps the process alive: once only, whether it ended itself or TerminateThread ended
 * it (a thread terminated while on its way out must not be dropped twice) */
static void thread_create_sd_drain(void);
void tt_process::drop_live(tt_thread *t, DWORD code)
{
    if (!tt_nosuspend && !tt_unwind_ending) thread_create_sd_drain();
    ::tt_thread_clear_nt_priority(t);
    if (__atomic_exchange_n(&t->counted, false, __ATOMIC_ACQ_REL) && __atomic_sub_fetch(&live_threads, 1, __ATOMIC_ACQ_REL) == 0)
        tt_process_shutdown(code);   /* the last thread */
}
/* ---- the initial context of a thread that was created suspended and has not run yet. Windows shows it at
 * RtlUserThreadStart with the start routine and its argument in rcx and rdx (x86: eax and ebx) and lets the
 * program change it before the first ResumeThread: another routine or argument, or another place to start at
 * altogether. */
#ifdef __x86_64__
#define TT_CTX_SP Rsp
#else
#define TT_CTX_SP Esp
#endif
#ifdef __x86_64__
extern "C" __attribute__((visibility("hidden"), noreturn)) WINAPI void tt_RtlUserThreadStart(DWORD (WINAPI *start)(void *), void *arg);
extern "C" WINAPI void tt_RtlUserThreadStart(DWORD (WINAPI *start)(void *), void *arg) { tt_ExitThread(start(arg)); }   /* (instrcb.cpp too) */
#else
/* x86: Windows' RtlUserThreadStart takes the start routine in eax and its argument in ebx, as the initial context
 * shows them. (Bug: it was a stdcall function of two arguments. A program that saves the initial Eip, points Eip
 * at a stub of its own and lets the stub end in a jump to the saved address, eax and ebx untouched, started a
 * function that read its arguments from a stack that held none.) */
extern "C" WINAPI void __attribute__((noreturn, used)) tt_rtl_user_thread_start(DWORD (WINAPI *start)(void *), void *arg) { tt_ExitThread(start(arg)); }
extern "C" void tt_RtlUserThreadStart(void);
__asm__(".pushsection .text\n.globl tt_RtlUserThreadStart\n.type tt_RtlUserThreadStart,@function\ntt_RtlUserThreadStart:\n"
        "    andl $-16, %esp\n    subl $8, %esp\n    pushl %ebx\n    pushl %eax\n    call tt_rtl_user_thread_start\n    ud2\n.size tt_RtlUserThreadStart,.-tt_RtlUserThreadStart\n.popsection\n");
#endif
extern "C" WINAPI void __attribute__((noreturn)) tt_thread_exit_thunk(DWORD code) { tt_ExitThread(code); }
/* where code started through a changed instruction pointer returns to: the thread ends with what it returned */
extern "C" char tt_thread_start_ret[];
#ifdef __x86_64__
__asm__(".pushsection .text\n.globl tt_thread_start_ret\ntt_thread_start_ret:\n    movl %eax, %ecx\n    andq $-16, %rsp\n    subq $32, %rsp\n    call tt_thread_exit_thunk\n    ud2\n.popsection\n");
#else
__asm__(".pushsection .text\n.globl tt_thread_start_ret\ntt_thread_start_ret:\n    andl $-16, %esp\n    subl $12, %esp\n    pushl %eax\n    call tt_thread_exit_thunk\n    ud2\n.popsection\n");
#endif
extern void *tt_ntdll_rtl_user_thread_start(void);
extern void *tt_ntdll_svc_thread_start(void);
#ifdef __x86_64__
extern void *tt_ntdll_entry_thunk(void);
extern void *tt_k32_btit_thunk(void);
static thread_local uintptr_t guest_entry_host_rsp;
extern "C" __attribute__((used, noinline)) uintptr_t tt_guest_thread_take_host_rsp(DWORD code)
{
    uintptr_t sp = guest_entry_host_rsp;
    guest_entry_host_rsp = 0;
    tt_thread *t = tt_thread_has_teb() ? tt_current() : nullptr;
    if (!sp) tt_ExitThread(code);
    if (t && tt_win_stack_of(t)->base) {
        uintptr_t cur_sp = (uintptr_t)__builtin_frame_address(0);
        uintptr_t ws = (uintptr_t)tt_win_stack_of(t)->base;
        if (cur_sp < ws || cur_sp >= ws + tt_win_stack_of(t)->size)
            tt_ExitThread(code);
    } else if (t) {
        uintptr_t lo = 0, hi = 0;
        uint8_t *teb = __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE);
        if (teb) {
            void *v = nullptr;
            if (tt_peek_ptr(teb + TEB_StackLimit, &v)) lo = (uintptr_t)v;
            if (tt_peek_ptr(teb + TEB_StackBase, &v)) hi = (uintptr_t)v;
        }
        if (!lo) lo = (uintptr_t)__atomic_load_n(&t->stack_limit, __ATOMIC_ACQUIRE);
        if (!hi) hi = (uintptr_t)__atomic_load_n(&t->stack_base, __ATOMIC_ACQUIRE);
        if (lo && hi && (t->init_sp < lo || t->init_sp >= hi))   /* (sp itself lies above the program's part) */
            tt_ExitThread(code);
    }
    return sp;
}
/* the program has cleared the first frame of this thread (RtlUserThreadStart's: loader.cpp, nt_body_code), whose handler
 * calls the top-level filter on Windows */
bool tt_thread_start_frame_gone(void)
{
    size_t ret;
    return guest_entry_host_rsp && tt_peek_word((const size_t *)(tt_current()->init_sp - 0x50u), &ret) && !ret;
}
/* From StackBase down to below the frames of ntdll and kernel32 that call a thread's first function: they leave most of their
 * room as it is (bug: only 0x100 bytes were cleared, and the entry point found the runtime's pointers) */
static void clear_first_frames(uintptr_t init_sp, uintptr_t sb) { memset((void *)(init_sp - 0x100u), 0, sb - init_sp + 0x100u); }
extern "C" DWORD tt_call_guest_thread_x64(void *nt_entry, void *start, void *arg, void *k32_btit, uintptr_t init_sp, uintptr_t *saved_rsp);
extern "C" void tt_guest_thread_return(void);
__asm__(".pushsection .text\n"
        ".globl tt_call_guest_thread_x64\n.hidden tt_call_guest_thread_x64\n.type tt_call_guest_thread_x64,@function\n"
        "tt_call_guest_thread_x64:\n    .cfi_startproc\n"
        "    pushq %rbp\n    .cfi_def_cfa_offset 16\n    .cfi_offset %rbp, -16\n"
        "    pushq %rbx\n    .cfi_def_cfa_offset 24\n    .cfi_offset %rbx, -24\n"
        "    pushq %r12\n    .cfi_def_cfa_offset 32\n    .cfi_offset %r12, -32\n"
        "    pushq %r13\n    .cfi_def_cfa_offset 40\n    .cfi_offset %r13, -40\n"
        "    pushq %r14\n    .cfi_def_cfa_offset 48\n    .cfi_offset %r14, -48\n"
        "    pushq %r15\n    .cfi_def_cfa_offset 56\n    .cfi_offset %r15, -56\n"
        "    movq %rsp, (%r9)\n"
        "    movq %rdi, %rax\n"
        "    movq %rcx, %r10\n"
        "    movq %rsi, %rcx\n"
        "    movq %r8, %rsp\n"
        "    movq %r10, %r8\n"
        "    xorl %ebx, %ebx\n    xorl %ebp, %ebp\n    xorl %esi, %esi\n    xorl %edi, %edi\n"
        "    xorl %r9d, %r9d\n    xorl %r10d, %r10d\n    xorl %r11d, %r11d\n"
        "    xorl %r12d, %r12d\n    xorl %r13d, %r13d\n    xorl %r14d, %r14d\n    xorl %r15d, %r15d\n"
        "    cld\n"
        "    jmp *%rax\n"
        "    .cfi_endproc\n.size tt_call_guest_thread_x64,.-tt_call_guest_thread_x64\n"
        ".globl tt_guest_thread_return\n.hidden tt_guest_thread_return\n.type tt_guest_thread_return,@function\n"
        "tt_guest_thread_return:\n    .cfi_startproc\n"
        "    .cfi_undefined %rip\n"
        "    movl %ecx, %ebx\n"
        "    andq $-16, %rsp\n"
        "    movl %ebx, %edi\n"
        "    call tt_guest_thread_take_host_rsp\n"
        "    movq %rax, %rsp\n"
        "    movl %ebx, %eax\n"
        "    popq %r15\n    popq %r14\n    popq %r13\n    popq %r12\n    popq %rbx\n    popq %rbp\n"
        "    ret\n"
        "    .cfi_endproc\n.size tt_guest_thread_return,.-tt_guest_thread_return\n"
        ".popsection\n");
#endif
extern void tt_loader_unlock_for_thread_exit(void);
static uintptr_t host_elf_lo, host_elf_len;
static pthread_once_t host_elf_once = PTHREAD_ONCE_INIT;
static void host_elf_init(void)
{
    struct dl_find_object o;
    if (_dl_find_object((void *)&host_elf_init, &o) == 0 && o.dlfo_map_end > o.dlfo_map_start) {
        host_elf_lo = (uintptr_t)o.dlfo_map_start;
        host_elf_len = (uintptr_t)o.dlfo_map_end - host_elf_lo;
    }
}
static bool is_host_titania_code(const void *p)
{
    pthread_once(&host_elf_once, host_elf_init);
    uintptr_t a = (uintptr_t)p;
    return host_elf_len && a >= host_elf_lo && (a - host_elf_lo) < host_elf_len;
}
static void *rtl_user_thread_start_addr(void)
{
    void *p = tt_ntdll_rtl_user_thread_start();
    return p ? p : (void *)tt_RtlUserThreadStart;
}
static void initial_context_at(CONTEXT *c, uintptr_t sp, const void *start, const void *arg)
{
    memset(c, 0, sizeof *c);
#ifdef __x86_64__
    c->ContextFlags = CONTEXT_FULL | CONTEXT_AMD64 | 0x4 | 0x10;   /* with the segments and the debug registers */
    c->Rip = (DWORD64)(uintptr_t)rtl_user_thread_start_addr(); c->Rsp = sp;
    c->Rcx = (DWORD64)(uintptr_t)start; c->Rdx = (DWORD64)(uintptr_t)arg;
    c->SegCs = 0x33; c->SegDs = c->SegEs = c->SegSs = c->SegGs = 0x2b; c->SegFs = 0x53;
    c->EFlags = 0x200; c->MxCsr = 0x1F80;
    c->FltSave.ControlWord = 0x27F; c->FltSave.MxCsr = 0x1F80;
#else
    c->ContextFlags = CONTEXT_FULL | CONTEXT_FLOATING_POINT | 0x10 | 0x20;
    c->Eip = (DWORD)(uintptr_t)rtl_user_thread_start_addr(); c->Esp = sp;
    c->Eax = (DWORD)(uintptr_t)start; c->Ebx = (DWORD)(uintptr_t)arg;
    c->SegCs = 0x23; c->SegDs = c->SegEs = c->SegSs = c->SegGs = 0x2b; c->SegFs = 0x53;   /* (gs: what a 32-bit thread shows under WoW64) */
    c->EFlags = 0x200;
    c->FloatSave.ControlWord = 0xFFFF027F; c->FloatSave.StatusWord = 0xFFFF0000; c->FloatSave.TagWord = 0xFFFFFFFF;
    const uint16_t fcw = 0x27F; const uint32_t mxcsr = 0x1F80;   /* the FXSAVE image (CONTEXT_EXTENDED_REGISTERS) has them too */
    memcpy(c->ExtendedRegisters, &fcw, sizeof fcw); memcpy(c->ExtendedRegisters + 24, &mxcsr, sizeof mxcsr);
#endif
}
void tt_process::initial_context(const tt_thread *t, CONTEXT *c) { initial_context_at(c, t->init_sp, t->win32_start ? t->win32_start : (const void *)t->start, t->arg); }
void tt_thread_initial_context(tt_thread *t, CONTEXT *c) { initial_context(t, c); }
/* the thread goes on at the context's instruction pointer with its registers (the general ones; the rest is as
 * new threads have it) */
#ifdef __x86_64__
extern "C" void __attribute__((noreturn)) tt_restore_context_ymm(CONTEXT *ctx, const uint8_t *ymmh);
#else
extern "C" void __attribute__((noreturn)) tt_restore_context_self32(CONTEXT *c, const uint8_t *ymmh);
#endif
/* the YMM upper halves a SetThreadContext gave the thread before its start (process_suspend.cpp), at its entry call.
 * shortcut: host code on the way to the entry (tt_call_entry's, thread_start_at's) may still clear them (glibc's
 * vzeroupper); upgrade if a program needs them at its first instruction. */
static void start_ymm(tt_thread *t)
{
    if (t->susp_ymm & 2) tt_ymmh_load(t->susp_ymmh);
    t->susp_ymm = 0;
}
static void __attribute__((noreturn)) thread_start_at(const CONTEXT *c, const uint8_t *ymmh = nullptr)
{
    alignas(16) CONTEXT sc = *c;
    sc.ContextFlags &= ~0x40u;   /* stack copy has no CONTEXT_EX/XSTATE behind it */
#ifdef __x86_64__
    sc.ContextFlags |= CONTEXT_FULL;
    tt_restore_context_ymm(&sc, ymmh);
#else
    sc.ContextFlags |= CONTEXT_FULL | CONTEXT_FLOATING_POINT | CONTEXT_EXTENDED_REGISTERS;
    tt_restore_context_self32(&sc, ymmh);
#endif
}
static inline uint16_t thread_same_teb_flags(const tt_thread *t)
{
    if (!t || !t->teb) return 0;
    const uint16_t *sf = (const uint16_t *)(t->teb + TEB_SameTebFlags);
    return __atomic_load_n(sf, __ATOMIC_ACQUIRE);
}
/* DBG-5 (Win11 26100 RUN27 IZ 1-2): the first thread that runs initializes the process (imported DLLs + EXE TLS
 * callbacks); later threads (including the main thread resumed after CreateRemoteThread) run DLL_THREAD_ATTACH instead.
 * Atomic + futex so no host mutex is ever held across guest DllMain callbacks. */
static uint32_t proc_init_state;   /* 0 = pending, 1 = running, 2 = done */
static void finish_process_init(void *armed)
{
    if (!armed) return;
    if (__atomic_exchange_n(&proc_init_state, 2u, __ATOMIC_RELEASE) != 2u)
        tt_futex_wake(&proc_init_state, INT32_MAX);
}
static bool ensure_process_init(void)
{
    uint32_t st = __atomic_load_n(&proc_init_state, __ATOMIC_ACQUIRE);
    if (__builtin_expect(st == 2u, 1)) return false;
    uint32_t exp = 0;
    /* CAS+arm and end+finish under tt_nosuspend: a TerminateThread between them left state 1 for good (H48-TER-05) */
    tt::UnwindUndo guard(nullptr, finish_process_init, true /* at_end */);
    tt_nosuspend_enter();
    const bool mine = __atomic_compare_exchange_n(&proc_init_state, &exp, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    if (mine) guard.held((void *)1);
    tt_nosuspend_leave();
    if (mine) {
        tt_suspended_peb_restore();
        tt_process_attach_all();
        tt_nosuspend_enter();
        guard.end();
        finish_process_init((void *)1);
        tt_nosuspend_leave();
        return true;
    }
    while (__atomic_load_n(&proc_init_state, __ATOMIC_ACQUIRE) == 1u)
        tt_futex_wait(&proc_init_state, 1u, nullptr);
    return false;
}
/* What a thread does before its start routine: TLS, pending priority and affinity, DLL_THREAD_ATTACH. */
static void thread_attach_calls(void *p)
{
    tt_thread *t = (tt_thread *)p;
    uint16_t sf = thread_same_teb_flags(t);
    const bool own = is_host_titania_code((const void *)t->start);
    const bool need_proc_init = !own && !(sf & TEB_STF_SKIP_LOADER_INIT) &&
                                __atomic_load_n(&proc_init_state, __ATOMIC_ACQUIRE) != 2u;
    /* Win11 26100: SKIP_THREAD_ATTACH skips both static .tls allocation (TEB->ThreadLocalStoragePointer stays NULL)
     * and DLL_THREAD_ATTACH notifications, unless this thread runs initial process init (RUN27 IZ 2).
     * Titania's own internal worker threads (own == true, e.g. tt_thread_create_native) still invoke guest
     * callbacks that may use PE static .tls / FLS, and tls_lock/fls_list_lock never take tt_loader_lock. */
    if (own || !(sf & (TEB_STF_SKIP_THREAD_ATTACH | TEB_STF_SKIP_LOADER_INIT)) || need_proc_init) {
        tt_tls_alloc_for_thread(t);
        tt_fls_thread_init(t);
    }
    apply_pending(t);   /* priority/affinity set before it ran */
    if (tt_dbg_on) tt_dbg_thread_start(t);   /* CREATE_THREAD_DEBUG_EVENT, before DLL_THREAD_ATTACH as on Windows */
    if (!own && !(sf & TEB_STF_SKIP_LOADER_INIT)) {
        if (ensure_process_init()) return;
    }
    if (!(sf & (TEB_STF_SKIP_THREAD_ATTACH | TEB_STF_SKIP_LOADER_INIT)))
        tt_thread_attach_all(t, 2 /* DLL_THREAD_ATTACH */);
}
static void thread_early_apcs(void *p)
{
    tt_thread *t = (tt_thread *)p;
    __atomic_store_n(&t->user_alerted, 0, __ATOMIC_RELEASE);
    tt_run_apcs();
}
static void thread_attach_and_apcs(void *p)
{
    tt_thread *t = (tt_thread *)p;
    thread_attach_calls(t);
    uint32_t st = START_GO;
    __atomic_compare_exchange_n(&t->resume_futex, &st, START_RUNNING, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    if (st != START_KILLED && !(thread_same_teb_flags(t) & TEB_STF_SKIP_LOADER_INIT))
        thread_early_apcs(t);
}
/* A thread's first way into user mode: x86-64 goes through ntdll!LdrInitializeThunk, which runs
 * thread_attach_and_apcs (TLS, DLL_THREAD_ATTACH, NtTestAlert) and then NtContinue LAST (matching Win11 26100). */
static void thread_init_calls(void *p)
{
    tt_thread *t = (tt_thread *)p;
    uint16_t sf = thread_same_teb_flags(t);
#ifdef __x86_64__
    if (!(sf & TEB_STF_SKIP_LOADER_INIT)) {
        extern void *tt_instr_callback;
        if (tt_win_stack_of(t)->base && !t->init_ctx && !tt_dbg_on &&
            !__atomic_load_n(&tt_instr_callback, __ATOMIC_RELAXED) &&
            !__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE)) {
            thread_attach_and_apcs(t);
            return;
        }
        extern void tt_instr_thread_start(ULONG_PTR regs[4], void (*on_enter)(void *), void *arg);
        CONTEXT *ic = t->init_ctx;
        const ULONG_PTR in[4] = { ic ? ic->Rcx : (ULONG_PTR)(t->win32_start ? t->win32_start : (void *)t->start), ic ? ic->Rdx : (ULONG_PTR)t->arg,
                                  ic ? ic->Rip : (ULONG_PTR)rtl_user_thread_start_addr(), ic ? ic->Rsp : t->init_sp };
        ULONG_PTR r[4] = { in[0], in[1], in[2], in[3] };
        tt_instr_thread_start(r, thread_attach_and_apcs, t);
        if (memcmp(r, in, sizeof in)) {
            if (!ic && (ic = (CONTEXT *)aligned_alloc(16, (sizeof(CONTEXT) + 15) & ~(size_t)15))) { initial_context(t, ic); t->init_ctx = ic; }
            if (ic) { ic->Rcx = r[0]; ic->Rdx = r[1]; ic->Rip = r[2]; ic->Rsp = r[3]; }
            else TT_TRACE("thread %d: LdrInitializeThunk context change lost (no memory)\n", (int)t->tid);
        }
        return;
    }
#else
    (void)sf;
#endif
    thread_attach_and_apcs(t);
}
/* fn(arg) with the stack pointer at sp (16-byte aligned) */
extern "C" void tt_call_at_sp(void (*fn)(void *), void *arg, uintptr_t sp);
#ifdef __x86_64__
__asm__(".pushsection .text\n.globl tt_call_at_sp\n.hidden tt_call_at_sp\n.type tt_call_at_sp,@function\ntt_call_at_sp:\n    .cfi_startproc\n"
        "    pushq %rbp\n    .cfi_def_cfa_offset 16\n    .cfi_offset %rbp, -16\n    movq %rsp, %rbp\n    .cfi_def_cfa_register %rbp\n"
        "    movq %rdx, %rsp\n    movq %rdi, %rax\n    movq %rsi, %rdi\n    call *%rax\n"
        "    movq %rbp, %rsp\n    popq %rbp\n    .cfi_def_cfa %rsp, 8\n    ret\n    .cfi_endproc\n.size tt_call_at_sp,.-tt_call_at_sp\n.popsection\n");
#else
__asm__(".pushsection .text\n.globl tt_call_at_sp\n.hidden tt_call_at_sp\n.type tt_call_at_sp,@function\ntt_call_at_sp:\n    .cfi_startproc\n"
        "    pushl %ebp\n    .cfi_def_cfa_offset 8\n    .cfi_offset %ebp, -8\n    movl %esp, %ebp\n    .cfi_def_cfa_register %ebp\n"
        "    movl 8(%ebp), %eax\n    movl 12(%ebp), %ecx\n    movl 16(%ebp), %esp\n    subl $12, %esp\n    pushl %ecx\n    call *%eax\n"
        "    movl %ebp, %esp\n    popl %ebp\n    .cfi_def_cfa %esp, 4\n    ret\n    .cfi_endproc\n.size tt_call_at_sp,.-tt_call_at_sp\n.popsection\n");
#endif
__thread sigjmp_buf *tt_teardown_exit_jmp;
__thread uintptr_t tt_exit_sp;   /* the stack pointer in ExitThread (process_suspend.cpp), 0: the thread's function returned */
/* A thread's start routine (and the program's entry point): x86-64 calls it as any call (rsp = 8 mod 16 at its
 * entry, as on Windows). x86 enters it with esp = 4 mod 16, Wine's layout (RtlUserThreadStart aligns to 16 and
 * BaseThreadInitThunk pushes ebp, ebx, its return address twice and the argument; Proton 11's i386 kernel32), not
 * the 12 mod 16 a plain call from Titania's code gives. Windows only promises 4-byte alignment, but Linux code that
 * a Windows program runs itself depends on the stack it inherits: Easy Anti-Cheat's EOS bootstrapper
 * (EasyAntiCheat.exe, 32-bit) calls into the Linux module it loaded on a thread it created, and the module's
 * fork() reached the host libc with the stack 8 bytes off Wine's; a libc that keeps SSE values on the stack
 * (movaps) took a general protection fault in the child, and the launcher gave up with "Unexpected error (#1)"
 * (BattleBit Remastered, CachyOS lib32-glibc 2.44). The other entries on a stack of the runtime's own use the same
 * trampoline with Proton 11's value (TT_ENTRY_*, include/titania.h). */
#ifdef __i386__
#include <netdb.h>
__asm__(".pushsection .text\n.globl tt_call_entry_n\n.hidden tt_call_entry_n\n.type tt_call_entry_n,@function\n"
        "tt_call_entry_n:\n    .cfi_startproc\n"   /* cdecl (fn, esp_mod, n, args) */
        "    pushl %ebp\n    .cfi_def_cfa_offset 8\n    .cfi_offset %ebp, -8\n    movl %esp, %ebp\n    .cfi_def_cfa_register %ebp\n"
        "    pushl %ebx\n    pushl %esi\n    pushl %edi\n    .cfi_offset %ebx, -12\n    .cfi_offset %esi, -16\n    .cfi_offset %edi, -20\n"
        "    movl 16(%ebp), %ecx\n    movl 20(%ebp), %esi\n    andl $-16, %esp\n"
        "    leal 4(,%ecx,4), %edx\n    addl 12(%ebp), %edx\n    negl %edx\n    andl $15, %edx\n    subl %edx, %esp\n"   /* esp = mod + 4n + 4 */
        "    testl %ecx, %ecx\n    jz 2f\n1:  pushl -4(%esi,%ecx,4)\n    decl %ecx\n    jnz 1b\n"
        "2:  call *8(%ebp)\n"   /* at the entry: esp = mod mod 16; stdcall or cdecl alike (esp comes back from ebp) */
        "    leal -12(%ebp), %esp\n    popl %edi\n    popl %esi\n    popl %ebx\n"
        "    popl %ebp\n    .cfi_def_cfa %esp, 4\n    ret\n    .cfi_endproc\n.size tt_call_entry_n,.-tt_call_entry_n\n.popsection\n");
/* A routine after which Windows ends the thread, fiber or process without relying on any register (kernel32's
 * BaseThreadInitThunk: call, then RtlExitUserThread(eax)): entered with esp = esp_mod mod 16 and `ret` as its return
 * address, a stub that needs only esp. tt_call_entry_n restores esp through ebp; Go's 32-bit thread start
 * (tstart_stdcall) returns with ebx, esi, edi and ebp clobbered, and the restore jumped into Go's heap (os.test.exe,
 * TestProgWideChdir: exception 0xc0000005 executing its StdCallInfo). Stubs: tt_thread_entry_ret, tt_main_entry_ret,
 * fiber.cpp's tt_fiber_entry_ret. */
__asm__(".pushsection .text\n.globl tt_call_entry_noreturn\n.hidden tt_call_entry_noreturn\n.type tt_call_entry_noreturn,@function\n"
        "tt_call_entry_noreturn:\n"   /* cdecl (fn, esp_mod, arg, ret) */
        "    movl 4(%esp), %eax\n    movl 8(%esp), %edx\n    movl 12(%esp), %ecx\n    movl 16(%esp), %esi\n"
        "    andl $-16, %esp\n    addl $8, %edx\n    negl %edx\n    andl $15, %edx\n    subl %edx, %esp\n"   /* esp = mod + 8 */
        "    pushl %ecx\n    pushl %esi\n    jmp *%eax\n.size tt_call_entry_noreturn,.-tt_call_entry_noreturn\n"
        ".globl tt_enter_frame\n.hidden tt_enter_frame\n.type tt_enter_frame,@function\ntt_enter_frame:\n"   /* cdecl (fn, esp, ebp) */
        "    movl 4(%esp), %eax\n    movl 12(%esp), %ebp\n    movl 8(%esp), %esp\n"
        "    xorl %ebx, %ebx\n    xorl %esi, %esi\n    xorl %edi, %edi\n    jmp *%eax\n.size tt_enter_frame,.-tt_enter_frame\n"
        ".globl tt_thread_entry_ret\n.hidden tt_thread_entry_ret\ntt_thread_entry_ret:\n"
        "    andl $-16, %esp\n    subl $12, %esp\n    pushl %eax\n    call tt_thread_entry_returned\n    ud2\n"
        ".globl tt_main_entry_ret\n.hidden tt_main_entry_ret\ntt_main_entry_ret:\n"
        "    andl $-16, %esp\n    subl $12, %esp\n    pushl %eax\n    call tt_main_entry_returned\n    ud2\n.popsection\n");
extern "C" void __attribute__((noreturn)) tt_call_entry_noreturn(const void *fn, unsigned esp_mod, void *arg, const void *ret);
extern "C" char tt_thread_entry_ret[], tt_main_entry_ret[];
extern "C" void __attribute__((noreturn)) tt_enter_frame(const void *fn, void *esp, void *ebp);
extern void *tt_ntdll_start_stub(unsigned i);   /* loader.cpp */
/* What lies between StackBase and a thread's first function, as on Windows: ntdll's two ebp frames and the first two records
 * of the exception chain, whose handlers are ntdll's; nothing of the runtime (bug: its frames, and an empty chain) */
static uintptr_t *first_frames(uintptr_t sb) { return (uintptr_t *)((sb - 0x180u) & ~(uintptr_t)15); }
static void first_frames_build(tt_thread *t, uintptr_t sb)
{
    uintptr_t *f = first_frames(sb), nt = (uintptr_t)tt_ntdll_start_stub(0);
    memset(f - 4, 0, sb - (uintptr_t)(f - 4));
    if (!nt) return;
    f[4] = (uintptr_t)&f[25]; f[5] = nt;
    f[21] = (uintptr_t)&f[27]; f[22] = nt;   /* the first record */
    f[25] = (uintptr_t)&f[30]; f[26] = nt;
    f[27] = ~(uintptr_t)0; f[28] = nt;       /* the last one */
    *(void **)(t->teb + TEB_ExceptionList) = &f[21];
}
/* starts fn(arg) below them, with esp = esp_mod mod 16 (4 or 8); stub: tt_ntdll_start_stub, where it returns to */
static void __attribute__((noreturn)) first_frames_enter(uintptr_t sb, const void *fn, unsigned esp_mod, void *arg, unsigned stub)
{
    uintptr_t *f = first_frames(sb), *sp = f + esp_mod / 4;
    void *ret = tt_ntdll_start_stub(stub);
    sp[0] = (uintptr_t)(ret ? ret : stub == 1 ? tt_thread_entry_ret : tt_main_entry_ret);
    sp[1] = (uintptr_t)arg;
    tt_enter_frame(fn, sp, f + 4);
}
/* a thread's start routine returned: what the CRT's thread start (crt_kind) does after it, then ExitThread */
extern "C" void __attribute__((noreturn, used)) tt_thread_entry_returned(DWORD code)
{
    tt_thread *t = tt_current();
    if (t->crt_kind == 2) { tt_crt_close_own(t); code = 0; }
    tt_crt_thread_module_release(t);
    tt_ExitThread(code);
}
/* the program's entry point returned: ExitProcess, as the CRT's exit() does */
extern "C" void __attribute__((noreturn, used)) tt_main_entry_returned(DWORD code) { tt_process_shutdown((UINT)code); }
/* That start alignment is not enough: what the program does on the way to the module moves the stack (the crash came
 * back on some launches only, topic 270). Host code called straight from Windows code may have any esp mod 4, so the
 * executable exports the libc functions the module calls whose x86-64-v3 build keeps SSE values on the stack with
 * aligned moves and does not realign (src/unixlib.dynlist; list and how it was found: docs/ANTICHEAT.md): a host
 * library's call comes here first and reaches libc's on the 16-byte boundary libc was built for. Titania's own calls
 * pass through too. fork's real one is resolved once at startup (dlsym is not async-signal-safe and takes the loader
 * lock); the others also resolve on first use, for a host library constructor that calls them before that. */
static pid_t (*real_fork)(void);
static int (*real_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static struct tm *(*real_gmtime)(const time_t *);
static struct tm *(*real_localtime_r)(const time_t *, struct tm *);
__attribute__((constructor)) static void load_real_libc(void)
{
    __atomic_store_n(&real_fork, (decltype(real_fork))dlsym(RTLD_NEXT, "fork"), __ATOMIC_RELEASE);
    __atomic_store_n(&real_getaddrinfo, (decltype(real_getaddrinfo))dlsym(RTLD_NEXT, "getaddrinfo"), __ATOMIC_RELEASE);
    __atomic_store_n(&real_gmtime, (decltype(real_gmtime))dlsym(RTLD_NEXT, "gmtime"), __ATOMIC_RELEASE);
    __atomic_store_n(&real_localtime_r, (decltype(real_localtime_r))dlsym(RTLD_NEXT, "localtime_r"), __ATOMIC_RELEASE);
}
/* glibc renames gmtime/localtime_r under _TIME_BITS=64: the module's calls would bypass these wrappers */
static_assert(sizeof(time_t) == 4, "i386 libc realign wrappers assume 32-bit time_t");
template <typename F> static F tt_libc_resolve(F &fn, const char *name)
{
    F p = (F)dlsym(RTLD_NEXT, name);
    __atomic_store_n(&fn, p, __ATOMIC_RELEASE);   /* racing threads store the same value */
    return p;
}
static void touch_stack(int pages);
#define TT_LIBC_REALIGN extern "C" __attribute__((visibility("default"), force_align_arg_pointer))
extern "C" uint8_t tt_sud32_allow_enter(void);
extern "C" void tt_sud32_allow_leave(uint8_t prev);
struct Sud32AllowGuard {
    uint8_t prev;
    Sud32AllowGuard() : prev(tt_sud32_allow_enter()) {}
    ~Sud32AllowGuard() { tt_sud32_allow_leave(prev); }
};
TT_LIBC_REALIGN pid_t fork(void) noexcept
{
    auto fn = __atomic_load_n(&real_fork, __ATOMIC_ACQUIRE);
    if (!fn) { errno = ENOSYS; return -1; }
    touch_stack(1);   /* (below) */
    start_mask cpus(true);
    Sud32AllowGuard sud_allow;
    return fn();
}
TT_LIBC_REALIGN int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res)
{
    auto fn = __atomic_load_n(&real_getaddrinfo, __ATOMIC_ACQUIRE);
    if (!fn) fn = tt_libc_resolve(real_getaddrinfo, "getaddrinfo");
    if (!fn) { errno = ENOSYS; return EAI_SYSTEM; }
    return fn(node, service, hints, res);
}
TT_LIBC_REALIGN struct tm *gmtime(const time_t *t) noexcept
{
    auto fn = __atomic_load_n(&real_gmtime, __ATOMIC_ACQUIRE);
    if (!fn) fn = tt_libc_resolve(real_gmtime, "gmtime");
    if (!fn) { errno = ENOSYS; return nullptr; }
    return fn(t);
}
TT_LIBC_REALIGN struct tm *localtime_r(const time_t *t, struct tm *out) noexcept
{
    auto fn = __atomic_load_n(&real_localtime_r, __ATOMIC_ACQUIRE);
    if (!fn) fn = tt_libc_resolve(real_localtime_r, "localtime_r");
    if (!fn) { errno = ENOSYS; return nullptr; }
    return fn(t, out);
}
#undef TT_LIBC_REALIGN
/* stat, lstat, fstat and fstatat: libc's fail with EOVERFLOW where a time of the file does not fit into the 32-bit time_t (bug: a
 * program could not start, load, map, copy or read a file dated after January 2038). The same system call, saturated times. */
static int stat_at(int dir, const char *path, struct stat *st, int flags)
{
    struct statx x;
    if (!statx(dir, path, flags | AT_NO_AUTOMOUNT, STATX_BASIC_STATS, &x)) { tt_stat_from_statx(x, st); return 0; }
    if (errno != ENOSYS) return -1;
    static int (*real)(int, const char *, struct stat *, int);
    auto fn = __atomic_load_n(&real, __ATOMIC_ACQUIRE);
    if (!fn) fn = tt_libc_resolve(real, "fstatat64");
    if (!fn) { errno = ENOSYS; return -1; }
    return fn(dir, path, st, flags);
}
extern "C" int stat64(const char *path, struct stat64 *st) noexcept { return stat_at(AT_FDCWD, path, (struct stat *)st, 0); }
extern "C" int lstat64(const char *path, struct stat64 *st) noexcept { return stat_at(AT_FDCWD, path, (struct stat *)st, AT_SYMLINK_NOFOLLOW); }
extern "C" int fstatat64(int dir, const char *path, struct stat64 *st, int flags) noexcept { return stat_at(dir, path, (struct stat *)st, flags); }
extern "C" int fstat64(int fd, struct stat64 *st) noexcept
{
    if (fd < 0) { errno = EBADF; return -1; }   /* (AT_FDCWD is no descriptor) */
    return stat_at(fd, "", (struct stat *)st, AT_EMPTY_PATH);
}
#endif
/* errno's address, for us and the host's libraries. libc's own makes it from the word that the program can overwrite (util/tls_pointer.h), and 1790
 * functions here keep it, in a register or on the stack (bug: SetThreadContext, _wfopen, tmpfile and CreateWindowEx after such a store
 * were an access violation, or the end of the process). libc's errno lies in the static block: as far from the pointer in every thread. */
static intptr_t errno_at;
static __attribute__((noinline, cold)) intptr_t errno_find(void)
{
    const uintptr_t is = (uintptr_t)((int *(*)(void))dlsym(RTLD_NEXT, "__errno_location"))();
    const intptr_t at = (intptr_t)(is - (uintptr_t)tt_tls_pointer());
    __atomic_store_n(&errno_at, at, __ATOMIC_RELAXED);
    return at;
}
__attribute__((constructor)) static void errno_init(void) { errno_find(); }   /* (dlsym is nothing for a signal handler) */
static __attribute__((noinline, cold)) int *errno_slow(void)
{
    tt_tls_pointer_check();
    intptr_t at = __atomic_load_n(&errno_at, __ATOMIC_RELAXED);
    if (!at) at = errno_find();
    return (int *)((char *)tt_tls_pointer() + at);
}
extern "C" __attribute__((visibility("default"))) int *__errno_location(void) noexcept
{
    void *p;
    if (__builtin_expect(tt_tls_pointer_same(&p), 1)) {
        const intptr_t at = __atomic_load_n(&errno_at, __ATOMIC_RELAXED);
        if (__builtin_expect(at != 0, 1)) return (int *)((char *)p + at);
    }
    return errno_slow();
}
/* A program's stack grows by the fault of its guard page (tt_vm_fault). glibc blocks every signal while it starts a
 * thread or a process and while it signals a thread: with one of its frames the first below the guard, nobody could
 * handle the fault and the kernel ended the program without a word (bug: a WriteFile on a pipe, from one position of
 * the stack in ten; graphics drivers start their threads on the program's stack, too). So the calls of the runtime and
 * of the host libraries (src/unixlib.dynlist) come here first, and the next page is touched while the fault can still
 * grow the stack, or be the program's STATUS_STACK_OVERFLOW. glibc needs less than 1.4 KB of it (system).
 * The second group gives the kernel a buffer in its own small frame, with nothing below it touched: a guard page there
 * is no fault but EFAULT (bug: isatty said that a console is none).
 * pthread_kill is hidden, for the runtime only: libc has two versions of it, and Steam's libraries ask the old one whether a
 * thread has ended (ESRCH; the new one answers 0). A function here has no version and would answer both. */
static __attribute__((noinline)) void touch_stack(int pages)
{
    for (char *at = (char *)__builtin_frame_address(0); pages--; ) {
        at -= 4096;
        (void)*(volatile char *)at;   /* (read: behind a small stack of a coroutine lies foreign memory) */
        /* a stack in the program's .bss: its pages are read-only until the first write (bug: that was glibc's, and the process ended).
         * Changes no byte, and memory that cannot be written stays as it is */
        tt_touch_write_byte(at);
    }
}
#define TT_THREAD_CALLS(X) \
    X(int, pthread_create, (pthread_t *th, const pthread_attr_t *at, void *(*fn)(void *), void *arg), (th, at, fn, arg), noexcept) \
    X(int, thrd_create, (thrd_t *th, thrd_start_t fn, void *arg), (th, fn, arg), )
#define TT_PROCESS_CALLS(X) \
    X(int, posix_spawn, (pid_t *pid, const char *path, const posix_spawn_file_actions_t *fa, const posix_spawnattr_t *at, char *const argv[], char *const env[]), (pid, path, fa, at, argv, env), ) \
    X(int, posix_spawnp, (pid_t *pid, const char *file, const posix_spawn_file_actions_t *fa, const posix_spawnattr_t *at, char *const argv[], char *const env[]), (pid, file, fa, at, argv, env), ) \
    X(FILE *, popen, (const char *command, const char *mode), (command, mode), ) \
    X(int, system, (const char *command), (command), ) \
    TT_ARCH_PROCESS_CALLS(X)
#define TT_BLOCKED_CALLS(X) \
    X(int, pthread_cancel, (pthread_t th), (th), ) \
    X(__attribute__((visibility("hidden"))) int, pthread_kill, (pthread_t th, int sig), (th, sig), noexcept) \
    TT_ARCH_CALLS(X) \
    X(int, isatty, (int fd), (fd), noexcept) \
    X(int, tcgetattr, (int fd, struct termios *t), (fd, t), noexcept) \
    X(int, tcsetattr, (int fd, int when, const struct termios *t), (fd, when, t), noexcept)
#ifdef __x86_64__
#define TT_ARCH_PROCESS_CALLS(X) X(pid_t, fork, (void), (), noexcept)
#define TT_ARCH_CALLS(X)   /* (sigaction: syscall.cpp, whose first call touches the stack) */
#else   /* (fork: above, with the alignment). For SIGABRT they block every signal */
#define TT_ARCH_PROCESS_CALLS(X)
#define TT_ARCH_CALLS(X) \
    X(int, sigaction, (int sig, const struct sigaction *act, struct sigaction *old), (sig, act, old), noexcept) \
    X(sighandler_t, signal, (int sig, sighandler_t h), (sig, h), noexcept)
#endif
/* where /sys cannot be read they let the kernel write to a buffer of a page in their own frame */
#define TT_PAGE_CALLS(X) \
    X(int, get_nprocs, (void), (), noexcept) \
    X(long, sysconf, (int name), (name), noexcept)
/* and nobody blocks SIGSEGV: under a driver's full mask any depth of its code would do (d3dkmt.cpp and shobj.cpp
 * start threads like that, and Mesa). The touch is for the sigaction that often follows: a small frame, too */
#define TT_MASK_CALLS(X) X(pthread_sigmask) X(sigprocmask)
#define X(ret, name, params, args, ex) static decltype(&::name) next_##name;
TT_THREAD_CALLS(X)
TT_PROCESS_CALLS(X)
TT_BLOCKED_CALLS(X)
TT_PAGE_CALLS(X)
#undef X
#define X(name) static decltype(&::name) next_##name;
TT_MASK_CALLS(X)
#undef X
#ifdef __x86_64__
extern "C" {
__attribute__((visibility("hidden"))) extern uintptr_t tt_ntdll_so_rx_lo;   /* unixlib.cpp */
__attribute__((visibility("hidden"))) extern uintptr_t tt_ntdll_so_rx_hi;   /* unixlib.cpp */
__attribute__((visibility("hidden"), used)) int (*tt_next_sigprocmask_ptr)(int, const sigset_t *, sigset_t *);
}
#endif
/* before main (fork's caller may be a signal handler, where dlsym is not allowed), or for a library's constructor */
__attribute__((constructor)) static void load_blocked_calls(void)
{
#define X(ret, name, params, args, ex) __atomic_store_n(&next_##name, (decltype(next_##name))dlsym(RTLD_NEXT, #name), __ATOMIC_RELEASE);
    TT_THREAD_CALLS(X)
    TT_PROCESS_CALLS(X)
    TT_BLOCKED_CALLS(X)
    TT_PAGE_CALLS(X)
#undef X
#define X(name) __atomic_store_n(&next_##name, (decltype(next_##name))dlsym(RTLD_NEXT, #name), __ATOMIC_RELEASE);
    TT_MASK_CALLS(X)
#undef X
#ifdef __x86_64__
    __atomic_store_n(&tt_next_sigprocmask_ptr, __atomic_load_n(&next_sigprocmask, __ATOMIC_RELAXED), __ATOMIC_RELEASE);
#endif
}
#define X(ret, name, params, args, ex) \
    extern "C" ret (name) params ex { auto tt_fn = __atomic_load_n(&next_##name, __ATOMIC_ACQUIRE); if (!tt_fn) { load_blocked_calls(); tt_fn = __atomic_load_n(&next_##name, __ATOMIC_ACQUIRE); } touch_stack(1); return tt_fn args; }
TT_BLOCKED_CALLS(X)
#undef X
/* A new thread starts with the control words of the one that made it: not with the exceptions, the precision and the rounding a
 * program has set (bug: the runtime's sound or a driver's thread died of the first one, signal 8) */
struct default_fenv { fenv_t e; default_fenv() { fegetenv(&e); fesetenv(FE_DFL_ENV); } ~default_fenv() { fesetenv(&e); } };
#ifdef __x86_64__
struct Sud32AllowGuard { Sud32AllowGuard() {} };
#endif
/* every thread and every process of the runtime and of the host libraries starts here */
#define X(ret, name, params, args, ex) \
    extern "C" ret (name) params ex { auto tt_fn = __atomic_load_n(&next_##name, __ATOMIC_ACQUIRE); if (!tt_fn) { load_blocked_calls(); tt_fn = __atomic_load_n(&next_##name, __ATOMIC_ACQUIRE); } touch_stack(1); start_mask cpus(false); default_fenv words; Sud32AllowGuard sud_allow; return tt_fn args; }
TT_THREAD_CALLS(X)
#undef X
#define X(ret, name, params, args, ex) \
    extern "C" ret (name) params ex { auto tt_fn = __atomic_load_n(&next_##name, __ATOMIC_ACQUIRE); if (!tt_fn) { load_blocked_calls(); tt_fn = __atomic_load_n(&next_##name, __ATOMIC_ACQUIRE); } touch_stack(1); start_mask cpus(true); Sud32AllowGuard sud_allow; return tt_fn args; }
TT_PROCESS_CALLS(X)
#undef X
#define X(ret, name, params, args, ex) \
    extern "C" ret (name) params ex { auto tt_fn = __atomic_load_n(&next_##name, __ATOMIC_ACQUIRE); if (!tt_fn) { load_blocked_calls(); tt_fn = __atomic_load_n(&next_##name, __ATOMIC_ACQUIRE); } touch_stack(2); return tt_fn args; }
TT_PAGE_CALLS(X)
#undef X
#ifdef __x86_64__
#define TT_UNBLOCK_SIGSYS(m) ((void)0)
#else
#define TT_UNBLOCK_SIGSYS(m) sigdelset(&(m), SIGSYS)
#endif
#ifdef __x86_64__
extern "C" __attribute__((visibility("hidden"), used, noinline)) int tt_sigprocmask_slow(int how, const sigset_t *set, sigset_t *old) noexcept
{
    sigset_t most;
    auto fn = __atomic_load_n(&next_sigprocmask, __ATOMIC_ACQUIRE);
    if (!fn) { load_blocked_calls(); fn = __atomic_load_n(&next_sigprocmask, __ATOMIC_ACQUIRE); }
    touch_stack(1);
    if (set && how != SIG_UNBLOCK) { most = *set; sigdelset(&most, SIGSEGV); set = &most; }
    return fn(how, set, old);
}
/* True tail-jump for ntdll.so callers (immune to -mincoming-stack-boundary=3 realignment) so libc/hook sees ntdll.so RA. */
__asm__(
    ".pushsection .text\n"
    ".p2align 4\n"
    ".globl sigprocmask\n"
    ".type sigprocmask,@function\n"
    "sigprocmask:\n"
    "    .cfi_startproc\n"
    "    movq (%rsp), %rcx\n"
    "    movq tt_ntdll_so_rx_lo(%rip), %rax\n"
    "    testq %rax, %rax\n"
    "    jz .Ltt_sp_slow\n"
    "    cmpq %rax, %rcx\n"
    "    jb .Ltt_sp_slow\n"
    "    cmpq tt_ntdll_so_rx_hi(%rip), %rcx\n"
    "    jae .Ltt_sp_slow\n"
    "    movq tt_next_sigprocmask_ptr(%rip), %rax\n"
    "    testq %rax, %rax\n"
    "    jz .Ltt_sp_slow\n"
    "    jmpq *%rax\n"
    ".Ltt_sp_slow:\n"
    "    jmp tt_sigprocmask_slow\n"
    "    .cfi_endproc\n"
    ".size sigprocmask, . - sigprocmask\n"
    ".popsection\n"
);
extern "C" __attribute__((visibility("default"))) int pthread_sigmask(int how, const sigset_t *set, sigset_t *old) noexcept
{
    sigset_t most;
    auto fn = __atomic_load_n(&next_pthread_sigmask, __ATOMIC_ACQUIRE);
    if (!fn) { load_blocked_calls(); fn = __atomic_load_n(&next_pthread_sigmask, __ATOMIC_ACQUIRE); }
    touch_stack(1);
    if (set && how != SIG_UNBLOCK) { most = *set; sigdelset(&most, SIGSEGV); set = &most; }
    return fn(how, set, old);
}
#else
#define X(name) \
    extern "C" __attribute__((visibility("default"))) int name(int how, const sigset_t *set, sigset_t *old) noexcept \
    { \
        sigset_t most; \
        auto fn = __atomic_load_n(&next_##name, __ATOMIC_ACQUIRE); \
        if (!fn) { load_blocked_calls(); fn = __atomic_load_n(&next_##name, __ATOMIC_ACQUIRE); } \
        touch_stack(1); \
        if (set && how != SIG_UNBLOCK) { most = *set; sigdelset(&most, SIGSEGV); TT_UNBLOCK_SIGSYS(most); set = &most; } \
        return fn(how, set, old); \
    }
TT_MASK_CALLS(X)
#undef X
#endif
#undef TT_UNBLOCK_SIGSYS
/* for tests/test_process_start_1440.c, from every position of a program's stack: 0 for done, or the number of processors */
static WINAPI LONG tt_TitaniaStackCallTest(DWORD which)
{
    static const bool on = [] { const char *e = getenv("TITANIA_TEST_HOOKS"); return e && *e == '1'; }();
    struct sigaction a;
    if (!on) return -1;
    if (which == 0) return sigaction(SIGABRT, nullptr, &a);
    if (which == 1) return signal(SIGABRT, SIG_DFL) == SIG_ERR;
    if (which == 4 || which == 5) {   /* tests/test_fp_unmasked_1440.c: x87 word << 16 | MXCSR a thread of the runtime starts with; 5: once it is a program's */
        pthread_t th;
        void *words = nullptr;
        if (pthread_create(&th, nullptr, [](void *attach) -> void * {
                if (attach) tt_ensure_thread();
                unsigned mxcsr; unsigned short cw;
                __asm__ volatile("stmxcsr %0\n\tfnstcw %1" : "=m"(mxcsr), "=m"(cw));
                return (void *)(uintptr_t)((unsigned)cw << 16 | (mxcsr & 0xffffu));
            }, which == 5 ? &th : nullptr) == 0) pthread_join(th, &words);
        return (LONG)(uintptr_t)words;
    }
    if (which == 6) {   /* tests/test_p135_cfblnk_1440.c: tt_w2u/tt_u2w overflow & edge guards */
        const WCHAR w1[2] = { 'A', 0 };
        const WCHAR sur[4] = { 0xD800, 'X', 0xDC00, 0 };
        if (tt_w2u(w1, INT_MAX / 3 + 1) != NULL) return 1;
        if (tt_u2w("A", INT_MAX) != NULL) return 2;
        if (tt_utf16_to_utf8(w1, INT_MAX / 3 + 1, NULL, 0) != -1) return 3;
        if (tt_w2u(NULL, -1) != NULL || tt_u2w(NULL, -1) != NULL) return 4;
        char *e8 = tt_w2u(w1, 0);
        WCHAR *e16 = tt_u2w("A", 0);
        bool ok_empty = e8 && e8[0] == 0 && e16 && e16[0] == 0;
        free(e8); free(e16);
        if (!ok_empty) return 5;
        char *su = tt_w2u(sur, -1);
        WCHAR *sw = su ? tt_u2w(su, -1) : NULL;
        bool ok_sur = sw && sw[0] == 0xD800 && sw[1] == 'X' && sw[2] == 0xDC00 && sw[3] == 0;
        free(su); free(sw);
        return ok_sur ? 0 : 6;
    }
    if (which == 7) {   /* H37-AC-05: verify ensure_thread_dtor disables SUD on both x64 and i386 before TLS/dtors finish */
        struct sud_probe { pthread_key_t key; int pass; pid_t got; };
        static auto probe_dtor = [](void *arg) {
            sud_probe *sp = (sud_probe *)arg;
            if (tt_thread_has_teb()) {
                if (sp->pass < 3) { sp->pass++; pthread_setspecific(sp->key, sp); }
                else sp->got = -4;
                return;
            }
            long r = -1;
#ifdef __x86_64__
            __asm__ volatile("syscall" : "=a"(r) : "a"((long)SYS_getpid) : "rcx", "r11", "memory");
#else
            __asm__ volatile("int $0x80" : "=a"(r) : "a"((long)SYS_getpid) : "memory");
#endif
            sp->got = (pid_t)r;
        };
        sud_probe sp = { 0, 0, -1 };
        if (pthread_key_create(&sp.key, probe_dtor) != 0) return -2;
        pthread_t th;
        if (pthread_create(&th, nullptr, [](void *arg) -> void * {
                sud_probe *p = (sud_probe *)arg;
                tt_ensure_thread();
                pthread_setspecific(p->key, p);
                return nullptr;
            }, &sp) == 0)
            pthread_join(th, nullptr);
        pthread_key_delete(sp.key);
        return sp.got == getpid() ? 0 : -3;
    }
    return which == 2 ? get_nprocs() : (LONG)sysconf(_SC_NPROCESSORS_ONLN);
}
struct tt_fiber_park;
extern "C" void tt_fiber_park_wait_and_release(struct tt_fiber_park *p);
extern "C" void tt_fiber_thread_exiting(tt_thread *t, uintptr_t cur_sp);

struct thread_exit_frame {
    sigjmp_buf jb;
    void *volatile off_stack_buf;
};
static_assert(offsetof(thread_exit_frame, jb) == 0);

extern "C" void tt_pe_stack_gone(const void *lo, const void *hi);
static uint8_t *win_stack_query_limit(uint8_t *lo, uint8_t *sb, uint8_t *fallback)
{
    extern SIZE_T tt_virtual_query(const void *addr, void *mbi, SIZE_T len, DWORD *err);
    struct MBI_ { void *Base, *AllocBase; DWORD AllocProt; SIZE_T Size; DWORD State, Protect, Type; };
    uint8_t *cur = sb;
    while (cur > lo) {
        MBI_ mbi{};
        DWORD err = 0;
        if (!tt_virtual_query(cur - 0x1000u, &mbi, sizeof mbi, &err)) break;
        if (mbi.State != 0x1000u /* MEM_COMMIT */ || (mbi.Protect & 0x100u /* PAGE_GUARD */)) break;
        uint8_t *base = (uint8_t *)mbi.Base;
        if (base >= cur) break;
        cur = base < lo ? lo : base;
    }
    return (cur >= lo && cur <= sb - 0x1000u) ? cur : fallback;
}
static void win_stack_restore_teb(tt_thread *t)
{
    uint8_t *lo = (uint8_t *)tt_win_stack_of(t)->base;
    uint8_t *sb = lo + tt_win_stack_of(t)->size;
    uint8_t *sl = *(uint8_t **)(t->teb + TEB_StackLimit);
    bool switched = *(void **)(t->teb + TEB_DeallocationStack) != lo || *(void **)(t->teb + TEB_StackBase) != sb;
    if (switched || sl < lo || sl > sb - 0x1000u) {
        if (switched) {
            *(void **)(t->teb + TEB_DeallocationStack) = lo;
            *(void **)(t->teb + TEB_StackBase) = sb;
            __atomic_store_n(&t->stack_base, sb, __ATOMIC_RELEASE);
        }
        sl = win_stack_query_limit(lo, sb, sb - tt_win_stack_of(t)->commit);
        *(void **)(t->teb + TEB_StackLimit) = sl;
        __atomic_store_n(&t->stack_limit, sl, __ATOMIC_RELEASE);
    }
}
static void win_stack_free(tt_thread *t)
{
    if (tt_win_stack_of(t)->base) {
        void *ws = tt_win_stack_of(t)->base;
        size_t sz = tt_win_stack_of(t)->size;
        *tt_win_stack_of(t) = {};
        tt_pe_stack_gone(ws, (uint8_t *)ws + sz);
        __atomic_store_n(&t->stack_limit, (void *)NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&t->stack_base, (void *)NULL, __ATOMIC_RELEASE);
        tt_vm_stack_free(ws);
    }
}
/* TerminateThread has stopped t for good and taken apart what it left: its stack goes at once, as on Windows (recorded,
 * q1440.terminate.2000_threads; bug, NTF-3: it stayed, 1.25 to 2.25 MB of a 32-bit program's 2 GB each time). The host thread
 * stays in the stop handler, on its signal stack. Kept: a stack that somebody else may still write to or go on with: stopped
 * in another call of the runtime than a plain wait (a job or a sent message in its frames; with ntdll patched any call may be around the program's code), a user32 thread, a fiber. */
void tt_stopped_stack_free(tt_thread *t)
{
    const tt_win_stack *ws = tt_win_stack_of(t);
    if (!ws->base || t == main_thread || __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE) != 1 || !ws->idle || t->msgq ||
        *(void **)(t->teb + TEB_DeallocationStack) != ws->base || (*(const uint16_t *)(t->teb + TEB_SameTebFlags) & TEB_STF_HAS_FIBER_DATA)) return;
    tt_nosuspend_enter();
    win_stack_free(t);
    tt_nosuspend_leave();
}
/* A stack for the program (tt_vm_stack_alloc), with room below it for the host's code: as much as the main thread of a Linux
 * program has. Below 4 GiB (i386, and x64 without the large-address-aware flag) the threads share that room with the program's
 * memory: with their stack 2 MB, and 1.25 MB once a program has more than 32 (bug: 100 to 300 threads took nearly twice the
 * addresses that Windows gives them, recorded: 1280 KB each). Mesa's shader compiler was measured with 40 KB, and 320 KB for
 * 150 nested loops. */
uintptr_t tt_vm_place_top(void);   /* kernel32_vm.cpp */
static NTSTATUS win_stack_alloc(void **base, SIZE_T rsv, SIZE_T com, ULONG_PTR zero_bits, bool initial = false)
{
    SIZE_T room = 8u << 20;
    if (!initial && tt_vm_place_top() <= 0xFFFFFFFFu) {
        const SIZE_T all = __atomic_load_n(&live_threads, __ATOMIC_RELAXED) <= 32 ? 0x200000u : 0x140000u;
        room = rsv < all - TT_STACK_ROOM_LEAST ? all - rsv : TT_STACK_ROOM_LEAST;
    }
    NTSTATUS st = tt_vm_stack_alloc(base, rsv, com, zero_bits, room);
    return st && room > TT_STACK_ROOM_LEAST ? tt_vm_stack_alloc(base, rsv, com, zero_bits, TT_STACK_ROOM_LEAST) : st;
}
size_t tt_program_stack_reserve, tt_program_stack_commit;
bool tt_program_nx;   /* the program is linked with /NXCOMPAT: DEP is on for a 32-bit one (seh32.cpp) */
NTSTATUS tt_program_stack_now(SIZE_T *rsv, SIZE_T *com)
{
    if (!tt_main_module || (*rsv && *com)) return 0;
    const uint8_t *mb = (const uint8_t *)tt_main_module->base;
    const size_t size = tt_main_module->size;
    uint32_t pe = 0;
    uint8_t opt[88];
    uint64_t r, c;
    if (!tt_peek_u32(mb + 0x3C, &pe) || (pe && pe < size && size - pe >= 24u + sizeof opt && !tt_peek_copy(opt, mb + pe + 24, sizeof opt)))
        return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : STATUS_ACCESS_VIOLATION;
    if (!pe || pe >= size || size - pe < 24u + sizeof opt || !tt_pe_stack_sizes(opt, &r, &c)) return (NTSTATUS)0xC000007B;
    if (!*rsv) *rsv = (SIZE_T)r;
    if (!*com) *com = (SIZE_T)c;
    return 0;
}
/* Where a thread's initialisation runs (TLS callbacks, DllMain): below the lower of its first stack pointer and the one that
 * another thread or the parent has given it before it ran (ctx, or NULL), as Windows' LdrInitializeThunk runs below the
 * initial context's. What was written above that is kept, and init_sp lies above tt_instr_kiuser_call's frame on every
 * thread. (Bug: the main thread's ran below its first one: arguments that a parent had pushed were gone.) */
static uintptr_t init_calls_sp(tt_thread *t, const CONTEXT *ctx)
{
    uintptr_t sp = t->init_sp, low = tt_win_stack_of(t)->base ? (uintptr_t)tt_win_stack_of(t)->base : (uintptr_t)__atomic_load_n(&t->stack_limit, __ATOMIC_ACQUIRE);
    if (ctx && (uintptr_t)ctx->TT_CTX_SP < sp && (uintptr_t)ctx->TT_CTX_SP > low + 0x4000u) sp = (uintptr_t)ctx->TT_CTX_SP;
    return (sp - (tt_win_stack_of(t)->base ? 0x80u : 1024u)) & ~(uintptr_t)15;
}
/* What the loader used of the stack before the program's first function is not the program's use */
static void win_stack_trim(tt_thread *t)
{
    uint8_t *lo = (uint8_t *)tt_win_stack_of(t)->base, *lim = lo + tt_win_stack_of(t)->size - tt_win_stack_of(t)->commit;
    if (*(uint8_t **)(t->teb + TEB_DeallocationStack) != lo || *(uint8_t **)(t->teb + TEB_StackLimit) >= lim) return;
    tt_vm_stack_trim(lo, lim);
    *(void **)(t->teb + TEB_StackLimit) = lim;
    __atomic_store_n(&t->stack_limit, (void *)lim, __ATOMIC_RELEASE);
}
/* the thread runs on this stack from now on, without a handler registered */
static void teb_set_stack(tt_thread *t, void *lo, void *limit, void *base)
{
#ifndef __x86_64__
    *(void **)(t->teb + TEB_ExceptionList) = (void *)-1;
#endif
    *(void **)(t->teb + TEB_StackBase) = base;
    *(void **)(t->teb + TEB_StackLimit) = limit;
    *(void **)(t->teb + TEB_DeallocationStack) = lo;
    __atomic_store_n(&t->stack_limit, limit, __ATOMIC_RELEASE);
    __atomic_store_n(&t->stack_base, base, __ATOMIC_RELEASE);
}
/* A stack of the runtime's own for what runs at a thread's end, when ExitThread was called on another stack than the thread's
 * (a coroutine's, a fiber's whose thread's own was deleted, x64: the runtime's for system calls) or near the end of its own:
 * nobody knows how much is left there, and the frames that wait on the thread's own stack are the program's too (bug: the
 * callbacks ran over one or the other). It grows and overflows as a thread's stack does. */
static constexpr SIZE_T END_STACK_SIZE = 0x100000u;
static uint8_t *end_stack_enter(tt_thread *t)
{
    void *lo;
    if (win_stack_alloc(&lo, END_STACK_SIZE, 0x10000u, 0)) return nullptr;
    uint8_t *base = (uint8_t *)lo + END_STACK_SIZE;
    teb_set_stack(t, lo, base - 0x10000u, base);
#ifndef __x86_64__
    first_frames_build(t, (uintptr_t)base);
#endif
    return (uint8_t *)lo;
}
/* The first address of t's own stack from which its end can run on it. 32 KiB: more than the runtime's own code needs there. Above
 * the end of the stack: the page and the room that stack_grow_locked (kernel32_vm.cpp) keeps for an overflow (bug: it came in a callback) */
static uintptr_t win_stack_end_low(tt_thread *t)
{
    const uint32_t want = *(uint32_t *)(t->teb + TEB_GuaranteedStackBytes);
    return (uintptr_t)tt_win_stack_of(t)->base + 0x1000u + (want > 0x7000u ? want : 0x7000u) + 0x8000u;
}
/* The main thread ended itself; fn does what is left and does not come back. (Bug, RRH-6: always on the stack that ExitThread was called
 * on. The callbacks wrote over what lies below a small one.) */
extern "C" void __attribute__((noreturn)) tt_main_thread_end(tt_thread *t, void (*fn)(void *), void *arg)
{
    const uintptr_t sp = (uintptr_t)__builtin_frame_address(0);
    if (sp < win_stack_end_low(t) || sp >= (uintptr_t)tt_win_stack_of(t)->base + tt_win_stack_of(t)->size)
        if (uint8_t *lo = end_stack_enter(t)) tt_call_at_sp(fn, arg, (stack_entry_sp((uintptr_t)lo + END_STACK_SIZE) - 0x80u) & ~(uintptr_t)15u);
    fn(arg);
    __builtin_unreachable();
}
/* The program's code that runs while a thread ends (FLS callbacks, DllMain, COM): on the stack the TEB describes, so
 * that its exception handlers count. i386: below thread_trampoline's frame, which lies above TEB.StackBase (bug: the
 * calls ran there, seh32's frame_ok refused every handler and an exception in such a callback ended the process).
 * sp: init_sp, or below the frames that ExitThread left, as on Windows: a TLS or FLS value may point to one of their
 * variables (bug: the calls ran from init_sp and wrote over them). Or the top of end_stack_enter's (own: false) */
static void win_stack_call(tt_thread *t, void (*fn)(void *), uintptr_t sp, bool own = true)
{
    if (own && tt_win_stack_of(t)->base) win_stack_restore_teb(t);
    tt_call_at_sp(fn, t, (sp - 0x80u) & ~(uintptr_t)15u);
}

static void *thread_trampoline(void *p)
{
    /* Titania never cancels a thread. For one that can be cancelled glibc makes read, poll, recvmsg, ... the slow
     * way (i386: "int $0x80" instead of the vDSO, about 1 us more per call) */
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, nullptr);
    tt_thread *t = ((tt_thread*)p);
    /* what its initial context shows as the stack pointer: below everything this function uses, on a stack of its own or
     * on this one */
    uintptr_t prog_sb = ((uintptr_t)__builtin_frame_address(0) - 0x2000u) & ~(uintptr_t)0xFFFFu;
    if (tt_win_stack_of(t)->base) prog_sb = (uintptr_t)tt_win_stack_of(t)->base + tt_win_stack_of(t)->size;
    t->init_sp = stack_entry_sp(prog_sb);
#ifndef __x86_64__
    /* before the thread has an id: from then on another thread may set its context and write to this stack (bug: a return
     * address pushed there was cleared again) */
    first_frames_build(t, prog_sb);
#endif
    thread_bind(t, prog_sb, true);
    reset_win_fpu();
    void *const orig_stack_base = t->stack_base;
    void *const orig_stack_limit = t->stack_limit;
    void *const orig_dealloc = *(void **)(t->teb + TEB_DeallocationStack);
#ifndef __x86_64__
    void *const orig_chain = *(void **)(t->teb + TEB_ExceptionList);   /* first_frames_build's records */
#endif
    /* the TEB describes the thread's own stack again */
    auto own_teb = [&] {
        if (tt_win_stack_of(t)->base) win_stack_restore_teb(t);
        else teb_set_stack(t, orig_dealloc, orig_stack_limit, orig_stack_base);
#ifndef __x86_64__
        *(void **)(t->teb + TEB_ExceptionList) = orig_chain;
#endif
    };
    uintptr_t end_sp = t->init_sp;   /* where the program's code runs at the thread's end (win_stack_call); 0: end_stack_enter */
    uint32_t st;
    while ((st = __atomic_load_n(&t->resume_futex, __ATOMIC_ACQUIRE)) == START_SUSPENDED) tt_futex_wait(&t->resume_futex, START_SUSPENDED, NULL);
    if (st != START_KILLED) { freeze_gate(t); st = __atomic_load_n(&t->resume_futex, __ATOMIC_ACQUIRE); }   /* a debugger's freeze */
    /* ended before it ran: by ExitProcess (it stays parked), or by a TerminateThread that came just after the
     * load above (it takes the kill path; it used to park here, keeping its stack and TEB) */
    if (st != START_KILLED && __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
        st = __atomic_load_n(&t->resume_futex, __ATOMIC_ACQUIRE);
        if (st != START_KILLED) for (;;) pause();
    }
    thread_exit_frame ef{};
    DWORD code = 0;
    if (st != START_KILLED) {
        tt_suspended_peb_restore();
        t->exit_jmp = &ef;
        int jret = sigsetjmp(ef.jb, 0);
        if (!jret) {
            tt_call_at_sp(thread_init_calls, t, init_calls_sp(t, t->init_ctx));
            st = START_GO;
            __atomic_compare_exchange_n(&t->resume_futex, &st, START_RUNNING, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
            if (st != START_KILLED) {
                DWORD (WINAPI *start)(void *) = t->start; void *arg = t->arg;
                if (const CONTEXT *ic = t->init_ctx) {   /* SetThreadContext before it ran */
#ifdef __x86_64__
                    bool moved = ic->Rip != (DWORD64)(uintptr_t)rtl_user_thread_start_addr() || ic->Rsp != t->init_sp;
                    if ((void *)(uintptr_t)ic->Rcx != t->win32_start) start = (DWORD (WINAPI *)(void *))(uintptr_t)ic->Rcx;
                    arg = (void *)(uintptr_t)ic->Rdx;
#else
                    bool moved = ic->Eip != (DWORD)(uintptr_t)rtl_user_thread_start_addr() || ic->Esp != t->init_sp;
                    if ((void *)(uintptr_t)ic->Eax != t->win32_start) start = (DWORD (WINAPI *)(void *))(uintptr_t)ic->Eax;
                    arg = (void *)(uintptr_t)ic->Ebx;
#endif
                    const uint8_t *ymmh = (t->susp_ymm & 2) ? t->susp_ymmh : nullptr;
                    t->susp_ymm = 0;
                    if (moved) {
                        /* on the stack this thread was given, a return ends the thread (Windows has no return address there) */
                        if ((uintptr_t)ic->TT_CTX_SP == t->init_sp) *(void **)t->init_sp = (void *)tt_thread_start_ret;
                        thread_start_at(ic, ymmh);
                    } else {
                        alignas(16) CONTEXT sc = *ic;
#ifdef __x86_64__
                        *(void **)t->init_sp = (void *)tt_thread_start_ret;
                        sc.Rip = (DWORD64)(uintptr_t)start;
                        sc.Rsp = (DWORD64)t->init_sp;
                        sc.Rcx = (DWORD64)(uintptr_t)arg;
#else
                        uintptr_t sp = ((t->init_sp - 16u) & ~(uintptr_t)15u) + 4u;
                        ((void **)sp)[0] = (void *)tt_thread_start_ret;
                        ((void **)sp)[1] = arg;
                        sc.Eip = (DWORD)(uintptr_t)start;
                        sc.Esp = (DWORD)sp;
#endif
                        thread_start_at(&sc, ymmh);
                    }
                }
#ifdef __x86_64__
                if (!is_host_titania_code((const void *)start) && tt_ntdll_rtl_user_thread_start()) {
                    void *ew = tt_ntdll_rtl_user_thread_start();
                    clear_first_frames(t->init_sp, prog_sb);
                    start_ymm(t);
                    code = tt_call_guest_thread_x64(ew, (void *)start, arg, nullptr, t->init_sp, &guest_entry_host_rsp);
                } else {
                    struct win_entry_arg { DWORD (WINAPI *start)(void *); void *arg; unsigned kind; DWORD code; } ea = {
                        start, arg, t->crt_kind ? (unsigned)TT_ENTRY_BEGINTHREAD : (unsigned)TT_ENTRY_THREAD, 0
                    };
                    if (tt_win_stack_of(t)->base) win_stack_restore_teb(t);
                    start_ymm(t);
                    tt_call_at_sp([](void *p) {
                        auto *a = (win_entry_arg *)p;
                        a->code = tt_call_entry(a->start, a->arg, a->kind);
                    }, &ea, (t->init_sp - 0x80u) & ~(uintptr_t)15u);
                    code = ea.code;
                }
#else
                const unsigned kind = t->crt_kind ? TT_ENTRY_BEGINTHREAD : TT_ENTRY_THREAD;
                start_ymm(t);
                if ((void *)prog_sb == __atomic_load_n(&t->stack_base, __ATOMIC_ACQUIRE)) first_frames_enter(prog_sb, (const void *)start, kind, arg, 1);
                tt_call_entry_noreturn((const void *)start, kind, arg, tt_thread_entry_ret);
#endif
                tt_unwind_locks_end();
                if (__builtin_expect(tt_undos.cap && tt_undos.top != tt_undos.e, 0)) {
                    tt_undo_thread_ended(t);
                    ::tt_retire_obj_drain();
                }
                if (t->crt_kind == 2) { tt_crt_close_own(t); code = 0; }
                win_stack_call(t, [](void *p) { tt_crt_thread_module_release((tt_thread *)p); }, end_sp);
            }
            t->exit_jmp = nullptr;
        } else if (jret == 2) {
            t->exit_jmp = nullptr;
#ifdef __x86_64__
            guest_entry_host_rsp = 0;
#endif
            /* Thread exited off-stack because its original pthread stack belonged to a live converted-thread
             * fiber; cleanup already ran on the scratch stack and DeleteFiber/borrower exit has released S1. */
            free(ef.off_stack_buf);
            ef.off_stack_buf = nullptr;
            if (tt_win_stack_of(t)->base) {
                win_stack_free(t);
            } else
            {
                if (orig_stack_base) {
                    __atomic_store_n(&t->stack_limit, orig_stack_limit, __ATOMIC_RELEASE);
                    __atomic_store_n(&t->stack_base, orig_stack_base, __ATOMIC_RELEASE);
                }
                tt_stack_guard_disarm(t);
            }
            reap_threads(t);
            return NULL;
        } else {
            t->exit_jmp = nullptr;
#ifdef __x86_64__
            guest_entry_host_rsp = 0;
#endif
            extern void tt_syscall_pc_set(uintptr_t pc);
            tt_syscall_pc_set(0);   /* (selector at BLOCK: DLL_THREAD_DETACH runs the program's code) */
#ifdef __x86_64__
            extern void tt_instr_ldr_clear(void);
            tt_instr_ldr_clear();
#endif
            const uintptr_t low = tt_win_stack_of(t)->base ? win_stack_end_low(t) : (uintptr_t)orig_stack_limit + 0x8000u;
            if (tt_exit_sp < low || tt_exit_sp >= (uintptr_t)orig_stack_base) end_sp = 0;
            else if (tt_exit_sp < end_sp) end_sp = tt_exit_sp;
            own_teb();   /* (i386: ExitThread left the frames of the handler chain) */
            st = START_GO;
            __atomic_compare_exchange_n(&t->resume_futex, &st, START_RUNNING, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
            code = t->exit_code;
        }
    }
    t->exit_jmp = nullptr;
    if (st == START_KILLED) {
        /* to the program it ended when TerminateThread returned (handle signalled with the exit code, no
         * DLL_THREAD_DETACH); holding no lock, the host thread really ends: a mutex its DllMain code took is
         * abandoned here, and its memory is freed */
        /* TerminateThread holds suspend_lock until the exit code is stored: nobody is told that the thread
         * ended (tt_thread_finished signals the handle again) while it still reads STILL_ACTIVE */
        pthread_mutex_lock(&suspend_lock); pthread_mutex_unlock(&suspend_lock);
        { extern void tt_fls_thread_free(tt_thread *); tt_fls_thread_free(t); }
        { extern void tt_ole_errorinfo_clear(bool allow_guest); tt_ole_errorinfo_clear(false); }
        thread_let_go(t, THREAD_ENDS);
        tt_fiber_thread_exiting(t, (uintptr_t)__builtin_frame_address(0));
        thread_list_remove(t);
        sigset_t m; sigemptyset(&m); sigaddset(&m, SIG_SUSPEND);
        pthread_sigmask(SIG_BLOCK, &m, NULL);
        if (tt_win_stack_of(t)->base) {
            win_stack_free(t);
        } else
        {
            if (orig_stack_base) {
                __atomic_store_n(&t->stack_limit, orig_stack_limit, __ATOMIC_RELEASE);
                __atomic_store_n(&t->stack_base, orig_stack_base, __ATOMIC_RELEASE);
            }
            tt_stack_guard_disarm(t);
        }
        dead_threads_push(t);
        tt_thread_finished(t);
        reap_threads(t, false);
        return NULL;
    }
    t->exit_code = code;
    {
        uint8_t *const volatile end_stack = end_sp ? nullptr : end_stack_enter(t);
        if (!end_sp) end_sp = end_stack ? stack_entry_sp((uintptr_t)end_stack + END_STACK_SIZE) : t->init_sp;
        sigjmp_buf td_jb;
        tt_teardown_exit_jmp = &td_jb;
        if (!sigsetjmp(td_jb, 0)) {
            /* (including last-thread DLL_PROCESS_DETACH in drop_live) */
            win_stack_call(t, [](void *p) {
                tt_thread *th = (tt_thread *)p;
                drop_live(th, th->exit_code);
                { extern void tt_ole_errorinfo_clear(bool allow_guest); tt_ole_errorinfo_clear(true); }
                { extern void tt_thread_shutdown_detach(tt_thread *t); tt_thread_shutdown_detach(th); }
            }, end_sp, !end_stack);
            if (tt_dbg_on) tt_dbg_thread_exit(t, t->exit_code);   /* EXIT_THREAD_DEBUG_EVENT (the last thread's is EXIT_PROCESS, from drop_live) */
            /* user32: message queue, raw input scratch */
            win_stack_call(t, [](void *p) { extern void tt_user_thread_exit(tt_thread *); tt_user_thread_exit((tt_thread *)p); }, end_sp, !end_stack);
        } else { extern void tt_user_thread_terminated(tt_thread *); tt_user_thread_terminated(t); }   /* ExitThread again in there: who waits for an answer hears of the end */
        tt_teardown_exit_jmp = nullptr;
        if (end_stack) {
            /* another stack in the TEB: a callback switched to a fiber that ended the thread, and what it left on this one may
             * be resumed as a fiber too. Then it stays */
            const bool left = *(void **)(t->teb + TEB_DeallocationStack) != end_stack;
            own_teb();
            if (!left) {
                tt_pe_stack_gone(end_stack, end_stack + END_STACK_SIZE);
                tt_vm_stack_free(end_stack);
            }
        }
    }
    thread_let_go(t, THREAD_ENDS);
    tt_fiber_thread_exiting(t, (uintptr_t)__builtin_frame_address(0));
    thread_list_remove(t);
    /* no SuspendThread/TerminateThread stop from here on: a thread that counts as ended must really end, or
     * its memory would never be freed. A suspender waiting for it gives up when it sees it finished, which
     * is certain to come: only object locks and the heaps' own (tt_heap_thread_end: never the one a HeapLock holds) are
     * taken until then, and nobody is stopped holding one (the heaps' are no-suspend regions). (After the list removal:
     * ExitProcess suspends the listed threads while it holds the list lock.) */
    sigset_t m; sigemptyset(&m); sigaddset(&m, SIG_SUSPEND);
    pthread_sigmask(SIG_BLOCK, &m, NULL);
    if (tt_win_stack_of(t)->base) {
        win_stack_free(t);
    } else
    {
        if (orig_stack_base) {
            __atomic_store_n(&t->stack_limit, orig_stack_limit, __ATOMIC_RELEASE);
            __atomic_store_n(&t->stack_base, orig_stack_base, __ATOMIC_RELEASE);
        }
        tt_stack_guard_disarm(t);   /* glibc gives this stack to the next thread: without the zone at its end (kernel32.cpp) */
    }
    tt_loader_unlock_for_thread_exit();
    dead_threads_push(t);
    tt_thread_finished(t);
    /* a SuspendThread that signalled after the mask waits for an answer that will not come */
    if (__atomic_load_n(&t->susp_count, __ATOMIC_SEQ_CST) > 0) tt_futex_wake(&t->susp_ack, INT32_MAX);
    { extern void tt_susp_in_wake(tt_thread *t); tt_susp_in_wake(t); }
    reap_threads(t, false);
    return NULL;
}

struct off_stack_park_arg {
    tt_thread *t;
    tt_fiber_park *park;
    thread_exit_frame *ef;
    bool killed;
    uint8_t *end_stack;
};

static void __attribute__((noreturn)) off_stack_finish_and_park(void *p)
{
    off_stack_park_arg a = *(off_stack_park_arg *)p;
    if (a.end_stack && tt_win_stack_of(a.t)->base && *(void **)(a.t->teb + TEB_DeallocationStack) == a.end_stack) {   /* (as thread_trampoline) */
        win_stack_restore_teb(a.t);
        tt_pe_stack_gone(a.end_stack, a.end_stack + END_STACK_SIZE);
        tt_vm_stack_free(a.end_stack);
    }
    tt_fiber_thread_exiting(a.t, (uintptr_t)__builtin_frame_address(0));
    tt_thread_finished(a.t);
    if (!a.killed && __atomic_load_n(&a.t->susp_count, __ATOMIC_SEQ_CST) > 0)
        tt_futex_wake(&a.t->susp_ack, INT32_MAX);
    { extern void tt_susp_in_wake(tt_thread *t); tt_susp_in_wake(a.t); }
    tt_fiber_park_wait_and_release(a.park);
    if (a.ef) tt_real_siglongjmp(a.ef->jb, 2);
    for (;;) pause();
}

struct off_stack_exit_arg { tt_thread *t; DWORD code; tt_fiber_park *park; void *exit_jmp; uint8_t *end_stack; };
static void __attribute__((noreturn)) off_stack_exit(void *p)
{
    const off_stack_exit_arg a = *(const off_stack_exit_arg *)p;
    tt_thread *const t = a.t;
    const DWORD code = a.code;
    tt_fiber_park *const park = a.park;
    thread_exit_frame *ef = (thread_exit_frame *)a.exit_jmp;
    t->exit_jmp = nullptr;
    tt_loader_unlock_for_thread_exit();
    extern void tt_syscall_pc_set(uintptr_t pc);
    tt_syscall_pc_set(0);
#ifdef __x86_64__
    extern void tt_instr_ldr_clear(void);
    tt_instr_ldr_clear();
#endif
    uint32_t st = START_GO;
    __atomic_compare_exchange_n(&t->resume_futex, &st, START_RUNNING, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    bool killed = (st == START_KILLED);
    if (killed) {
        pthread_mutex_lock(&suspend_lock); pthread_mutex_unlock(&suspend_lock);
        { extern void tt_fls_thread_free(tt_thread *); tt_fls_thread_free(t); }
        { extern void tt_ole_errorinfo_clear(bool allow_guest); tt_ole_errorinfo_clear(false); }
        thread_let_go(t, THREAD_PARKS);
        thread_list_remove(t);
    } else {
        t->exit_code = code;
        drop_live(t, code);
        sigjmp_buf td_jb;
        tt_teardown_exit_jmp = &td_jb;
        if (!sigsetjmp(td_jb, 0)) {
            { extern void tt_ole_errorinfo_clear(bool allow_guest); tt_ole_errorinfo_clear(true); }
            { extern void tt_thread_shutdown_detach(tt_thread *t); tt_thread_shutdown_detach(t); }
            if (tt_dbg_on) tt_dbg_thread_exit(t, code);
            { extern void tt_user_thread_exit(tt_thread *); tt_user_thread_exit(t); }
        } else { extern void tt_user_thread_terminated(tt_thread *); tt_user_thread_terminated(t); }
        tt_teardown_exit_jmp = nullptr;
        thread_let_go(t, THREAD_PARKS);
        thread_list_remove(t);
    }
    sigset_t m; sigemptyset(&m); sigaddset(&m, SIG_SUSPEND);
    pthread_sigmask(SIG_BLOCK, &m, NULL);
    /* Switch off the other fiber's stack onto a dedicated scratch stack BEFORE tt_thread_finished(t)
     * so DeleteFiber on the other fiber (munmap of its stack) cannot unmap our stack while parked. */
    constexpr size_t SCRATCH_SZ = 32768;
    void *scratch = malloc(SCRATCH_SZ);
    if (scratch) {
        if (ef) ef->off_stack_buf = scratch;
        auto *arg = (off_stack_park_arg *)(((uintptr_t)scratch + SCRATCH_SZ - sizeof(off_stack_park_arg)) & ~(uintptr_t)15);
        arg->t = t;
        arg->park = park;
        arg->ef = ef;
        arg->killed = killed;
        arg->end_stack = a.end_stack;
        uintptr_t sp = ((uintptr_t)arg - 16) & ~(uintptr_t)15;
        tt_call_at_sp((void (*)(void *))off_stack_finish_and_park, arg, sp);
        __builtin_unreachable();
    }
    off_stack_park_arg fallback = { t, park, ef, killed, nullptr };
    off_stack_finish_and_park(&fallback);
}
/* t's own stack belongs to a fiber that still exists, and it ends on some other stack: how much is left there nobody knows (RRH-6) */
extern "C" void __attribute__((noreturn)) tt_thread_exit_off_stack(tt_thread *t, DWORD code, struct tt_fiber_park *park, void *exit_jmp)
{
    off_stack_exit_arg a = { t, code, park, exit_jmp, end_stack_enter(t) };
    if (a.end_stack) tt_call_at_sp(off_stack_exit, &a, (stack_entry_sp((uintptr_t)a.end_stack + END_STACK_SIZE) - 0x80u) & ~(uintptr_t)15u);
    off_stack_exit(&a);
}

extern tt_object *tt_thread_object_new(tt_thread *t);

/* Win11 10.0.26100 (kernel32:process): a CREATE_SUSPENDED child has not run LdrInitializeThunk yet, so
 * PEB loader/heap/TLS pointers and TEB locale/TLS-expansion/FLS slots are NULL/0 until ResumeThread
 * (or until a non-suspended remote/debugger thread runs in the child). 3-state latch:
 * 0 = init, 1 = hidden, 2 = released (once released, hide() can never zero PEB/TEB under a live thread). */
struct suspended_peb_saved {
    pthread_mutex_t lock;
    uint8_t state;
    uint8_t *teb;
    void *ldr, *fast_peb_lock, *tls_bm, *tls_exp_bm, *loader_lock, *proc_heap;
    ULONG lcid;
    void *tls_exp_slots, *fls_slots;
#if !TT_64
    uint64_t ldr64;
#endif
};
static suspended_peb_saved susp_peb = { PTHREAD_MUTEX_INITIALIZER, 0, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, 0, nullptr, nullptr
#if !TT_64
    , 0
#endif
};
static constexpr size_t TEB_CurrentLocale_off_ = TT_64 ? 0x108 : 0xC4;
static constexpr size_t TEB_FlsSlots_off_ = TT_64 ? 0x17C8 : 0xFB4;

static void suspended_peb_hide(uint8_t *teb)
{
    if (!tt_peb) return;
    pthread_mutex_lock(&susp_peb.lock);
    if (__atomic_load_n(&susp_peb.state, __ATOMIC_RELAXED) != 0) {
        pthread_mutex_unlock(&susp_peb.lock);
        return;
    }
    susp_peb.teb = teb;
    susp_peb.ldr = *(void **)(tt_peb + PEB_Ldr);
    susp_peb.fast_peb_lock = *(void **)(tt_peb + PEB_FastPebLock);
    susp_peb.tls_bm = *(void **)(tt_peb + PEB_TlsBitmap);
    susp_peb.tls_exp_bm = *(void **)(tt_peb + PEB_TlsExpansionBitmap);
    susp_peb.loader_lock = *(void **)(tt_peb + PEB_LoaderLock);
    susp_peb.proc_heap = *(void **)(tt_peb + PEB_ProcessHeap);
    *(void **)(tt_peb + PEB_Ldr) = nullptr;
    *(void **)(tt_peb + PEB_FastPebLock) = nullptr;
    *(void **)(tt_peb + PEB_TlsBitmap) = nullptr;
    *(void **)(tt_peb + PEB_TlsExpansionBitmap) = nullptr;
    *(void **)(tt_peb + PEB_LoaderLock) = nullptr;
    *(void **)(tt_peb + PEB_ProcessHeap) = nullptr;
#if !TT_64
    if (tt_peb64_shadow) {
        susp_peb.ldr64 = __atomic_load_n((uint64_t *)(tt_peb64_shadow + 0x18), __ATOMIC_ACQUIRE);
        __atomic_store_n((uint64_t *)(tt_peb64_shadow + 0x18), (uint64_t)0, __ATOMIC_RELEASE);
    }
#endif
    if (teb) {
        susp_peb.lcid = *(ULONG *)(teb + TEB_CurrentLocale_off_);
        susp_peb.tls_exp_slots = *(void **)(teb + TEB_TlsExpansionSlots);
        susp_peb.fls_slots = *(void **)(teb + TEB_FlsSlots_off_);
        *(ULONG *)(teb + TEB_CurrentLocale_off_) = 0;
        *(void **)(teb + TEB_TlsExpansionSlots) = nullptr;
        *(void **)(teb + TEB_FlsSlots_off_) = nullptr;
#if !TT_64
        *(ULONG *)(tt_teb64_of(teb) + TEB64_CurrentLocale) = 0;
#endif
    }
    __atomic_store_n(&susp_peb.state, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&susp_peb.lock);
}

void tt_suspended_peb_restore(void)
{
    if (__builtin_expect(__atomic_load_n(&susp_peb.state, __ATOMIC_ACQUIRE) == 2, 1)) return;
    pthread_mutex_lock(&susp_peb.lock);
    if (__atomic_load_n(&susp_peb.state, __ATOMIC_RELAXED) == 1 && tt_peb) {
        if (!*(void **)(tt_peb + PEB_Ldr)) *(void **)(tt_peb + PEB_Ldr) = susp_peb.ldr;
        if (!*(void **)(tt_peb + PEB_FastPebLock)) *(void **)(tt_peb + PEB_FastPebLock) = susp_peb.fast_peb_lock;
        if (!*(void **)(tt_peb + PEB_TlsBitmap)) *(void **)(tt_peb + PEB_TlsBitmap) = susp_peb.tls_bm;
        if (!*(void **)(tt_peb + PEB_TlsExpansionBitmap)) *(void **)(tt_peb + PEB_TlsExpansionBitmap) = susp_peb.tls_exp_bm;
        if (!*(void **)(tt_peb + PEB_LoaderLock)) *(void **)(tt_peb + PEB_LoaderLock) = susp_peb.loader_lock;
        if (!*(void **)(tt_peb + PEB_ProcessHeap)) *(void **)(tt_peb + PEB_ProcessHeap) = susp_peb.proc_heap;
#if !TT_64
        if (tt_peb64_shadow && !__atomic_load_n((uint64_t *)(tt_peb64_shadow + 0x18), __ATOMIC_ACQUIRE))
            __atomic_store_n((uint64_t *)(tt_peb64_shadow + 0x18), susp_peb.ldr64, __ATOMIC_RELEASE);
#endif
        if (susp_peb.teb) {
            if (!*(ULONG *)(susp_peb.teb + TEB_CurrentLocale_off_)) *(ULONG *)(susp_peb.teb + TEB_CurrentLocale_off_) = susp_peb.lcid;
            if (!*(void **)(susp_peb.teb + TEB_TlsExpansionSlots)) *(void **)(susp_peb.teb + TEB_TlsExpansionSlots) = susp_peb.tls_exp_slots;
            if (!*(void **)(susp_peb.teb + TEB_FlsSlots_off_)) *(void **)(susp_peb.teb + TEB_FlsSlots_off_) = susp_peb.fls_slots;
#if !TT_64
            ULONG *lcid64 = (ULONG *)(tt_teb64_of(susp_peb.teb) + TEB64_CurrentLocale);
            if (!*lcid64) *lcid64 = susp_peb.lcid;
#endif
        }
    }
    { extern void tt_loader_commit_deferred_iat(void); tt_loader_commit_deferred_iat(); }
    __atomic_store_n(&susp_peb.state, 2, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&susp_peb.lock);
}

/* as pthread_create, but without start_mask: the thread sets its processors itself (apply_pending), and its creator, often a pinned
 * render or job thread, pays nothing for it (bug: two system calls more, twice the time) */
static int start_trampoline(pthread_t *th, const pthread_attr_t *a, tt_thread *t)
{
    auto fn = __atomic_load_n(&next_pthread_create, __ATOMIC_ACQUIRE);
    if (!fn) { load_blocked_calls(); fn = __atomic_load_n(&next_pthread_create, __ATOMIC_ACQUIRE); }
    touch_stack(1);
    Sud32AllowGuard sud_allow;
    return fn(th, a, thread_trampoline, t);
}
/* Kill an unstarted child thread whose creator failed or unwound during sa!=NULL SD/handle setup.
 * Always called outside tt_nosuspend (direct fail path or retired-drain hook, never from at_end=true unwind). */
static void thread_create_sd_kill_locked(tt_object *o)
{
    tt_thread *t = o->u.thread.t;
    bool killed = false;
    {
        tt::SysvScopedLock lk(suspend_lock);
        if (!__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
            uint32_t st = __atomic_load_n(&t->resume_futex, __ATOMIC_ACQUIRE);
            while (st != START_RUNNING &&
                   !(killed = __atomic_compare_exchange_n(&t->resume_futex, &st, START_KILLED, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))) { }
            if (killed) {
                tt_apc_drain_free(t);
                static const struct rusage none = {};
                tt_thread_end_stamp(t, &none);
                tt_obj_lock(o);
                t->exit_code = 0;
                __atomic_store_n(&t->finished, 1, __ATOMIC_RELEASE);
                tt_obj_wake_locked(o);
                tt_obj_unlock(o);
                tt_look_wake();
                DWORD ktid = (DWORD)__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE);
                if (ktid) {
                    tt_proclist_thread_remove(ktid);
                    tt_proclist_thread_ended(ktid, 0);
                }
                t->suspended = 0;
                t->dbg_frozen = 0;
                t->ctx_pins = 0;
                __atomic_store_n(&t->user_susp, 0, __ATOMIC_RELEASE);
                tt_futex_wake(&t->resume_futex, 1);
                if (__atomic_exchange_n(&t->susp_count, 0, __ATOMIC_ACQ_REL) > 0) susp_release(t);
            }
        }
    }
    if (killed && __atomic_exchange_n(&t->counted, false, __ATOMIC_ACQ_REL))
        __atomic_sub_fetch(&live_threads, 1, __ATOMIC_ACQ_REL);
}
static tt_retire_obj_node *g_thread_create_sd_retired;
static void thread_create_sd_drain(void);
TT_RETIRE_DRAIN_HOOK(g_thread_create_sd_drain_hook, thread_create_sd_drain)
static void thread_create_sd_repush(void *p)
{
    auto *list = static_cast<tt_retire_obj_node *>(p);
    if (!list) return;
    tt_retire_obj_node *tail = list;
    while (tail->next) tail = tail->next;
    tt_retire_obj_node *head = __atomic_load_n(&g_thread_create_sd_retired, __ATOMIC_RELAXED);
    do { tail->next = head; }
    while (!__atomic_compare_exchange_n(&g_thread_create_sd_retired, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_thread_create_sd_drain_hook);
}
static void thread_create_sd_drain(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_thread_create_sd_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_thread_create_sd_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, thread_create_sd_repush, /*at_end=*/true);
    tt_retire_obj_node *list = nullptr;
    {
        tt_nosuspend_enter();
        list = __atomic_exchange_n(&g_thread_create_sd_retired, (tt_retire_obj_node *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
        tt_nosuspend_leave();
    }
    while (list) {
        tt_retire_obj_node *rn = list;
        {
            tt_nosuspend_enter();
            list = rn->next;
            repush.held(list);
            rn->next = nullptr;
            tt_nosuspend_leave();
        }
        tt_object *o = __atomic_load_n(&rn->obj, __ATOMIC_ACQUIRE);
        if (o) {
            thread_create_sd_kill_locked(o);
            tt_object_release(o);
        }
        tt_retire_obj_free(rn);
    }
    repush.end();
}
/* at_end=true UnwindUndo: runs under tt_nosuspend >= 1 (tt_undo_take), so strictly lock-free/alloc-free retire. */
static void thread_create_sd_unwind(void *p)
{
    if (!p) return;
    auto *rn = (tt_retire_obj_node *)p;
    if (!__atomic_load_n(&rn->obj, __ATOMIC_ACQUIRE)) {
        tt_retire_obj_at_end(rn);
        return;
    }
    tt_retire_obj_node *head = __atomic_load_n(&g_thread_create_sd_retired, __ATOMIC_RELAXED);
    do { rn->next = head; }
    while (!__atomic_compare_exchange_n(&g_thread_create_sd_retired, &head, rn, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_thread_create_sd_drain_hook);
}
struct ThreadCreateSdGuard {
    tt_retire_obj_node *rn = nullptr;
    tt::UnwindUndo undo;
    [[gnu::always_inline]] ThreadCreateSdGuard()
        : undo(nullptr, thread_create_sd_unwind, /*at_end=*/true)
    {
        tt_nosuspend_enter();
        if ((rn = tt_retire_obj_alloc(nullptr))) undo.held(rn);
        tt_nosuspend_leave();
    }
    [[gnu::always_inline]] explicit operator bool() const noexcept { return rn != nullptr; }
    [[gnu::always_inline]] void arm(tt_object *o)
    {
        if (rn) __atomic_store_n(&rn->obj, o, __ATOMIC_RELEASE);
    }
    [[gnu::always_inline]] void disarm_under_nosuspend()
    {
        if (rn) __atomic_store_n(&rn->obj, (tt_object *)nullptr, __ATOMIC_RELEASE);
    }
    [[gnu::always_inline]] ~ThreadCreateSdGuard()
    {
        if (rn) {
            tt_nosuspend_enter();
            undo.end();
            tt_retire_obj_free(rn);
            rn = nullptr;
            tt_nosuspend_leave();
        }
    }
    ThreadCreateSdGuard(const ThreadCreateSdGuard &) = delete;
    ThreadCreateSdGuard &operator=(const ThreadCreateSdGuard &) = delete;
};
/* err: the error goes there, not to the TEB (a native thread: the debug port's, the handle broker's; review 157 L5).
 * sa/inherit/handle_access/hide_dbg/teb_bits: applied atomically before handle publication so no concurrent
 * observer can see a live thread handle with default SD, missing OBJ_INHERIT, or unrestricted rights. */
static HANDLE thread_create_nt_body(SIZE_T commit_req, SIZE_T reserve_req, ULONG zero_bits, DWORD (WINAPI *start)(void *), void *arg,
                                    DWORD flags, DWORD *tid, DWORD *err, NTSTATUS *nt_err, const void *sa, bool inherit,
                                    DWORD handle_access, bool hide_dbg, uint16_t teb_bits, void **teb_out,
                                    ThreadCreateSdGuard *sd_guard, bool publish_handle = true)
{
    auto fail = [err, nt_err](DWORD e, NTSTATUS nst = 0) {
        if (nt_err) *nt_err = nst;
        if (err) *err = e; else tt_set_last_error(e);
        return (HANDLE)NULL;
    };
    const bool own = is_host_titania_code((const void *)start);
    /* (nt_err: started by the program, NtCreateThreadEx) */
    if (NTSTATUS st = nt_err && !own ? tt_program_stack_now(&reserve_req, &commit_req) : 0) return fail(tt_ntstatus_to_dos_error(st), st);
    SIZE_T stack = (flags & 0x10000u) ? reserve_req : commit_req;
    /* The host side of a thread start (memory, object, handle; then the host thread) runs in no-suspend
     * regions: a thread that TerminateThread or ExitProcess stops for good must not be parked inside the heap,
     * the handle table or libc's thread-creation locks, which the next thread start needs. Bug: a thread
     * terminated while it was creating a thread hung every later CreateThread (seen parked in pthread_create).
     * One region from the allocation to the started host thread: a creator terminated after listing the new
     * thread and before starting it left a listed thread that never got a tid, and every Toolhelp snapshot
     * (tt_thread_id) and SuspendThread of it waited for good; it also kept the process alive (counted). The
     * thread list lock inside the region is safe: a creator blocked on it while ExitProcess holds it counts as
     * stopped at once (susp_in 4). */
    tt_nosuspend_enter();
    reap_threads(NULL);
    tt_thread *t = thread_alloc();
    if (!t) { TT_TRACE("CreateThread: thread_alloc failed (stack=%#zx)\n", (size_t)stack); tt_nosuspend_leave(); return fail(ERROR_NOT_ENOUGH_MEMORY); }
    void *const t_teb = t->teb;   /* snapshot before start_trampoline: fast-exiting child can be reaped and zero t->teb */
    t->start = start; t->win32_start = (void *)start;
    if (own) {
        if (void *svc = tt_ntdll_svc_thread_start()) t->win32_start = svc;
    }
    t->arg = arg;
    if (hide_dbg) __atomic_store_n(&t->dbg_hidden, true, __ATOMIC_RELEASE);
    if (teb_bits && t->teb) {
        __atomic_fetch_or((uint16_t *)(t->teb + TEB_SameTebFlags), teb_bits, __ATOMIC_RELEASE);
#if !TT_64
        __atomic_fetch_or((uint16_t *)(tt_teb64_of(t->teb) + TEB64_SameTebFlags), teb_bits, __ATOMIC_RELEASE);
#endif
    }
    { extern void tt_actctx_thread_prepare(const tt_thread *t); tt_actctx_thread_prepare(t); }
    /* a Linux thread inherits its creator's affinity: one Titania pinned is undone when this one starts */
    tt_thread *const cur = tt_thread_has_teb() ? tt_current() : nullptr;
    const bool inherited = cur && __atomic_load_n(&cur->affinity_applied, __ATOMIC_RELAXED);
    t->affinity_applied = inherited;
    const bool caller_suspended = (flags & 4) != 0;   /* CREATE_SUSPENDED */
    const bool hold_for_sd = (sa != nullptr) && !caller_suspended;
    t->suspended = caller_suspended || hold_for_sd;
    t->resume_futex = t->suspended ? START_SUSPENDED : START_GO;
    tt_object *o = tt_thread_object_new(t);
    if (!o) {
        TT_TRACE("CreateThread: out of memory for the thread object\n");
        thread_free_memory(t); tt_thread_unref(t);
        tt_nosuspend_leave();
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    t->handle_obj = o;
    extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
    const uint8_t hflags = inherit ? 1u : 0u;
    HANDLE h = NULL;
    if (!sa && publish_handle) {
        h = tt_handle_alloc_flags_access(o, hflags, handle_access);   /* handle holds a reference */
        if (!h) {   /* the handle table is full */
            TT_TRACE("CreateThread: handle table full\n");
            tt_object_release(o); tt_object_release(o);   /* the creator's and the thread's own reference */
            thread_free_memory(t); tt_thread_unref(t);
            tt_nosuspend_leave();
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
    }
    tt_thread_list_add(t);
    if (__builtin_expect(create_delay_ms, 0)) {   /* the test hook (TitaniaRegionTest op 21): listed, not started yet */
        int ms = __atomic_exchange_n(&create_delay_ms, 0, __ATOMIC_ACQ_REL);
        struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000 };
        while (ms > 0 && nanosleep(&ts, &ts) < 0 && errno == EINTR) { }
    }
    /* threads of the program count, Titania's own service threads (start in host code) do not, like
     * Windows' system worker threads */
    t->counted = tt::with_module_by_addr((void *)start, [](tt_module *sm) {
        return sm && !sm->builtin;
    });
    if (t->counted) __atomic_add_fetch(&live_threads, 1, __ATOMIC_ACQ_REL);
    pthread_attr_t a; pthread_attr_init(&a);
    /* A thread that is ending blocks SIG_SUSPEND, and so did what it started then (tt::UnwindUndo: a service thread's successor; bug:
     * nothing could stop that one, ExitProcess waited for its watchdog). Only such a creator, or a host thread, looks at its mask. */
    if (__builtin_expect(!cur || __atomic_load_n(&cur->finished, __ATOMIC_ACQUIRE), 0)) {
        sigset_t m;
        if (!pthread_sigmask(SIG_BLOCK, nullptr, &m) && sigismember(&m, SIG_SUSPEND) == 1) {
            sigdelset(&m, SIG_SUSPEND);
            pthread_attr_setsigmask_np(&a, &m);
        }
    }
    int fail_ms = __builtin_expect(create_fail_ms, 0) ? __atomic_exchange_n(&create_fail_ms, 0, __ATOMIC_ACQ_REL) : 0;
    pthread_t cth;
    int r = 0;
    NTSTATUS stack_ntst = 0;
    size_t ss;   /* the host thread's own stack */
    /* The program's code runs on a stack in the program's memory, as on Windows (once ntdll's start code is there); on the host
     * thread's stack only thread_trampoline does. Threads of the runtime's own stay on that one. */
    if (!own && (!TT_64 || tt_ntdll_rtl_user_thread_start())) {
        void *wbase;
        SIZE_T rsv = reserve_req, com = commit_req;
        /* a commit size that fills the reserve: committed as a whole, no guard page (recorded: q1440.place.*) */
        if (!tt_stack_sizes(&rsv, &com, TT_64 ? 0x2000u : 0x1000u)) {
            stack_ntst = (NTSTATUS)0xC000000Du;
            r = EINVAL;
        } else if ((stack_ntst = win_stack_alloc(&wbase, rsv, com, zero_bits))) {
            r = ENOMEM;
        } else {
            *tt_win_stack_of(t) = { (uint8_t *)wbase, rsv, com };
        }
        ss = TRAMPOLINE_STACK;
    } else {
        ss = OWN_CODE_STACK;
        if (stack > ss) ss = stack;
    }
#ifndef __x86_64__
    if (!r && tt_max_app_address() < 0xFFFEFFFFu) {
        /* 32-bit non-LAA: allocate the host thread's stack explicitly below user_limit and pass it to
         * pthread_attr_setstack(). This bypasses glibc's internal stack_cache (which may hold freed host
         * thread stacks above 0x7FFEFFFF from preloaded GPU/audio libraries) and guarantees ESP <= user_limit. */
        if (ss > (~(size_t)0 - 0x1FFF)) {
            r = ENOMEM;
        } else {
            ss = (ss + 0xFFFu) & ~(size_t)0xFFFu;
            size_t total = ss + 0x1000u;   /* bottom 4 KiB hard guard page, matching glibc's default */
            void *stk = tt_vm_mmap_user(total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_STACK, -1, 0);
            if (stk == MAP_FAILED) {
                r = ENOMEM;
            } else {
                mprotect(stk, 0x1000u, PROT_NONE);
                t->owned_stack = stk;
                t->owned_stack_size = total;
                r = pthread_attr_setstack(&a, (uint8_t *)stk + 0x1000u, ss);
                if (!r) r = fail_ms ? EAGAIN : start_trampoline(&cth, &a, t);
            }
        }
    } else
#endif
    if (!r) {
        pthread_attr_setstacksize(&a, ss);
        r = fail_ms ? EAGAIN : start_trampoline(&cth, &a, t);   /* joinable: reap_threads (thread_bind sets t->pthread) */
    }
    pthread_attr_destroy(&a);
    if (__builtin_expect(tt_frame_trace, 0)) tt_frame_count(TT_CALL_THREAD);
    if (r) {   /* no memory for the stack, or the system's thread limit. Bug: the TEB and the thread object leaked here */
        TT_TRACE("CreateThread: thread start failed r=%d ss=%#zx (fail_ms=%d)\n", r, ss, fail_ms);
        if (fail_ms > 0) {   /* the test hook: between the failed start and the cleanup */
            struct timespec ts = { fail_ms / 1000, (long)(fail_ms % 1000) * 1000000 };
            while (nanosleep(&ts, &ts) < 0 && errno == EINTR) { }
        }
        /* still inside the region (review R2: it was left before this cleanup, so a creator terminated here left
         * the listed, never-started thread the region is there to prevent) */
        /* never started: tt_thread_id callers (a snapshot waiting on it with the list lock held, which
         * thread_list_remove needs) stop waiting for its id */
        tt_thread_end_stamp(t, nullptr);
        __atomic_store_n(&t->finished, 1, __ATOMIC_RELEASE);
        tt_look_wake();
        tt_futex_wake((uint32_t *)&t->tid, INT32_MAX);
        if (t->counted) __atomic_sub_fetch(&live_threads, 1, __ATOMIC_ACQ_REL);
        thread_list_remove(t);
        if (h) tt_handle_close_if(h, o);
        else tt_object_release(o);
        tt_object_release(o);   /* the reference the thread would have held */
        thread_free_memory(t); tt_thread_unref(t);
        tt_nosuspend_leave();
        return fail(r == EINVAL ? ERROR_INVALID_PARAMETER : ERROR_NOT_ENOUGH_MEMORY, stack_ntst);
    }
    if (cur && !inherited) thread_started(t, cur);
    if (!t->suspended) tt_suspended_peb_restore();
    if (sd_guard) sd_guard->arm(o);
    tt_nosuspend_leave();
    if (sa) {
        /* Attach SD after tid is bound (own_thr_put waits on tt_thread_id) and BEFORE publishing h in the handle table. */
        tt_object_created(o, sa);
        DWORD bound_tid = tid ? tt_thread_id(t) : 0;
        tt_nosuspend_enter();
        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);   /* pin o across publication + internal resume */
        h = tt_handle_alloc_flags_access(o, hflags, handle_access);
        if (!h) {
            __atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);   /* drop pin while still under nosuspend */
            tt_nosuspend_leave();
            thread_create_sd_kill_locked(o);
            tt_nosuspend_enter();
            if (sd_guard) sd_guard->disarm_under_nosuspend();
            tt_nosuspend_leave();
            tt_object_release(o);   /* creator's ref */
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        if (hold_for_sd) {
            extern void tt_dr_ran(tt_thread *t);
            tt::SysvScopedLock lk(suspend_lock);
            if (t->suspended && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
                tt_suspended_peb_restore();
                t->suspended = 0;
                if (t->dr7) tt_dr_ran(t);
                uint32_t st = START_SUSPENDED;
                __atomic_compare_exchange_n(&t->resume_futex, &st, START_GO, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
                tt_futex_wake(&t->resume_futex, 1);
            }
        }
        tt_object_release(o);   /* pin */
        if (sd_guard) sd_guard->disarm_under_nosuspend();
        tt_nosuspend_leave();
        if (tid) *tid = bound_tid;
    } else if (!publish_handle) {
        if (tid) *tid = tt_thread_id(t);
        tt_object_release(o);   /* creator's ref; started thread holds its own ref until exit */
        h = (HANDLE)(uintptr_t)1;   /* non-null success sentinel (no handle published) */
    } else if (tid) {
        *tid = tt_thread_id(t);
    }
    if (teb_out) *teb_out = t_teb;
    return h;
}
/* Remote CreateRemoteThread (hbroker): apply hide_dbg before start and never publish a transient handle in the target's table. */
bool tt_thread_create_remote(SIZE_T commit_req, SIZE_T reserve_req, ULONG zero_bits, DWORD (WINAPI *start)(void *), void *arg,
                             DWORD flags, bool hide_dbg, DWORD *tid, DWORD *err, NTSTATUS *nt_err)
{
    return thread_create_nt_body(commit_req, reserve_req, zero_bits, start, arg, flags, tid, err, nt_err,
                                 nullptr, false, 0, hide_dbg, 0, nullptr, nullptr, false) != NULL;
}
HANDLE tt_thread_create_nt(SIZE_T commit_req, SIZE_T reserve_req, ULONG zero_bits, DWORD (WINAPI *start)(void *), void *arg,
                           DWORD flags, DWORD *tid, DWORD *err, NTSTATUS *nt_err, const void *sa, bool inherit,
                           DWORD handle_access, bool hide_dbg, uint16_t teb_bits, void **teb_out)
{
    if (sa) {
        tt_retire_obj_drain();
        ThreadCreateSdGuard sd_guard;
        if (!sd_guard) {
            if (nt_err) *nt_err = 0;
            if (err) *err = ERROR_NOT_ENOUGH_MEMORY; else tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return (HANDLE)NULL;
        }
        return thread_create_nt_body(commit_req, reserve_req, zero_bits, start, arg, flags, tid, err, nt_err,
                                     sa, inherit, handle_access, hide_dbg, teb_bits, teb_out, &sd_guard);
    }
    return thread_create_nt_body(commit_req, reserve_req, zero_bits, start, arg, flags, tid, err, nt_err,
                                 sa, inherit, handle_access, hide_dbg, teb_bits, teb_out, nullptr);
}
HANDLE tt_thread_create_ex(SIZE_T commit_req, SIZE_T reserve_req, ULONG zero_bits, DWORD (WINAPI *start)(void *), void *arg, DWORD flags, DWORD *tid, DWORD *err, NTSTATUS *nt_err)
{
    return tt_thread_create_nt(commit_req, reserve_req, zero_bits, start, arg, flags, tid, err, nt_err, nullptr, false, 0, false, 0, nullptr);
}
HANDLE tt_thread_create_internal(SIZE_T stack, DWORD (WINAPI *start)(void *), void *arg, DWORD flags, DWORD *tid, DWORD *err)
{
    SIZE_T commit = (flags & 0x10000u) ? 0 : stack;
    SIZE_T reserve = (flags & 0x10000u) ? stack : 0;
    return tt_thread_create_ex(commit, reserve, 0, start, arg, flags, tid, err);
}
static WINAPI HANDLE tt_CreateThread(void *sa, SIZE_T stack, DWORD (WINAPI *start)(void *), void *arg, DWORD flags, DWORD *tid)
{
    typedef HANDLE (WINAPI *crte_t)(HANDLE, void *, SIZE_T, void *, void *, DWORD, void *, DWORD *);
    static void *crte_slot_;
    crte_t const crte = (crte_t)tt_cached_builtin(&crte_slot_, "kernel32", "CreateRemoteThreadEx");
    return crte((HANDLE)(LONG_PTR)-1, sa, stack, (void *)start, arg, flags, NULL, tid);
}
/* a debugger's break-in thread, started by a thread without a TEB (the error in *err). No DLL hears of it, so it needs no loader lock
 * (recorded: RUN27 IZ 8, RUN28 JW 2) */
HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err)
{
    DWORD tid = 0, was;
    HANDLE h = tt_thread_create_nt(0, 0, 0, (DWORD (WINAPI *)(void *))start, arg, 4 /* CREATE_SUSPENDED */,
                                   &tid, err, nullptr, nullptr, false, 0, false, TEB_STF_SKIP_THREAD_ATTACH, nullptr);
    if (!h) return NULL;
    tt_thread_op_by_id(tid, TT_MT_RESUME, 0, NULL, &was, NULL);
    return h;
}

/* ------------------------------------------------------------------ entry point */

static const char *exe_path;
/* RH-26: open fd of the program file handed over by CreateProcess so an immediate rename cannot break startup. */
static int spawn_exe_fd = -1;
static dev_t spawn_exe_dev;
static ino_t spawn_exe_ino;
static void adopt_spawn_exe_fd(void)
{
    const char *v = getenv("TITANIA_SPAWN_EXE_FD");
    if (!v || !*v) return;
    int fd = -1;
    unsigned long long dev = 0, ino = 0;
    if (sscanf(v, "%d:%llu:%llu", &fd, &dev, &ino) != 3 || fd < 3) return;
    struct stat st;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && (unsigned long long)st.st_dev == dev && (unsigned long long)st.st_ino == ino) {
        spawn_exe_fd = fd;
        spawn_exe_dev = st.st_dev;
        spawn_exe_ino = st.st_ino;
    }
}
static const char *resolve_spawn_exe_path(const char *cur)
{
    if (spawn_exe_fd < 0) return cur;
    struct stat st;
    if (cur && !stat(cur, &st) && st.st_dev == spawn_exe_dev && st.st_ino == spawn_exe_ino) return cur;
    char fd_link[64];
    snprintf(fd_link, sizeof fd_link, "/proc/self/fd/%d", spawn_exe_fd);
    std::string target;
    if (tt_readlink_str(fd_link, target)) {
        if (!stat(target.c_str(), &st) && st.st_dev == spawn_exe_dev && st.st_ino == spawn_exe_ino)
            if (char *dup = strdup(target.c_str())) return dup;
    }
    return cur;
}
static int exit_status;
static bool steam_launcher;
static int steam_target_argc;
static char **steam_target_argv;
static int uri_cli_mode; /* 1 = --open-uri, 2 = --sync-uri-handlers */
static const char *uri_cli_arg;

/* A .NET Framework executable (an IL-only image: the loader mapped it without imports or entry point)
 * starts as on Windows, in the shim mscoree.dll's _CorExeMain, which picks the runtime the program
 * asks for (its metadata version, <supportedRuntime> in its .config) and runs it. mscoree.dll and the
 * runtime are Microsoft's: the .NET Framework installed into the prefix. Titania has no builtin
 * mscoree, so a prefix without the framework gets it installed now (src/redist.cpp, entry dotnet48,
 * trigger "mscoree"); without it the program cannot run. */
static const char *clr_metadata_version(const uint8_t *base, size_t size, uint32_t cor_rva, char *out, size_t n)
{
    out[0] = 0;
    if ((uint64_t)cor_rva + 16 > size) return out;
    const uint8_t *cor = base + cor_rva;
    uint32_t md = tt_pe_rd32(cor + 8);   /* IMAGE_COR20_HEADER.MetaData.VirtualAddress */
    if (!md || (uint64_t)md + 16 > size) return out;   /* a header pointing outside the image: no version to name */
    const uint8_t *root = base + md;
    if (tt_pe_rd32(root) != 0x424A5342u /* BSJB */) return out;
    uint32_t len = tt_pe_rd32(root + 12);
    if (len > 255 || (uint64_t)md + 16 + len > size) return out;
    snprintf(out, n, "%.*s", (int)len, (const char *)root + 16);
    return out;
}
static int clr_exe_main(const uint8_t *base, size_t size, uint32_t cor_rva)
{
    char ver[256];
    clr_metadata_version(base, size, cor_rva, ver, sizeof ver);
    TT_TRACE("%s is a .NET Framework program (runtime %s)\n", exe_path, ver[0] ? ver : "?");
    DWORD err = 0;
    extern tt_module *tt_load_library_at_start(const char *name, DWORD *err);   /* src/loader.cpp */
    tt_module *ee = tt_load_library_at_start("mscoree.dll", &err);
    if (!ee) {
        tt_log("%s is a .NET Framework program (runtime %s) and the .NET Framework is not installed in this prefix: it cannot run "
               "(titania --install-redist dotnet48 installs it)\n", exe_path, ver[0] ? ver : "?");
        return (int)0xC0000135;   /* STATUS_DLL_NOT_FOUND */
    }
    tt_process_attach_module(ee);
    if (ee->init_failed) {
        tt_free_library((HMODULE)ee->base);
        tt_log("%s: mscoree.dll failed to initialise\n", exe_path);
        return (int)0xC0000142;   /* STATUS_DLL_INIT_FAILED */
    }
    int (WINAPI *cor_exe_main)(void) = (int (WINAPI *)(void))tt_get_proc_address(ee, "_CorExeMain", 0);
    if (!cor_exe_main) {
        tt_log("%s: mscoree.dll has no _CorExeMain\n", exe_path);
        return (int)0xC0000139;   /* STATUS_ENTRYPOINT_NOT_FOUND */
    }
    return cor_exe_main();
}

/* TITANIA_DEBUG>=1 or TITANIA_LOG: capture guest thread stacks when killed externally with SIGTERM or SIGINT (e.g. Steam Stop).
 * Installed only after tt_seh_init() registers SIG_STACKDUMP so SIGTERM/SIGINT can never trigger default SIG_STACKDUMP.
 * Signal handlers only atomically record the signal and futex-wake the watcher (100% async-signal-safe);
 * duplicate SIGTERM/SIGINT signals (e.g. process-group + steam_sig_forward) are absorbed while the ~200 ms dump
 * runs, then debug_sig_dumping is cleared right before SIG_DFL is restored and sig is re-raised. */
static uint32_t debug_sig_ready;
static uint32_t debug_sig_num;
static uint32_t debug_sig_dumping;
extern "C" bool tt_debug_signal_dump(int sig)
{
    if (!__atomic_load_n(&debug_sig_ready, __ATOMIC_ACQUIRE)) return false;
    int e = errno;
    uint32_t expected = 0;
    uint32_t want = (uint32_t)(sig > 0 ? sig : SIGTERM);
    bool handled = __atomic_compare_exchange_n(&debug_sig_num, &expected, want, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    if (handled) tt_futex_wake(&debug_sig_num, 1);
    else handled = __atomic_load_n(&debug_sig_dumping, __ATOMIC_ACQUIRE) != 0;
    errno = e;
    return handled;
}
extern "C" void tt_audio_process_exit(void);   /* audio_pw.cpp */
static void sigterm_watcher_arm(void)
{
    static int armed;
    if (__atomic_exchange_n(&armed, 1, __ATOMIC_ACQ_REL)) return;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    long min_stk = sysconf(_SC_THREAD_STACK_MIN);
    size_t stk_sz = (min_stk > 0 && (size_t)min_stk > (128u << 10)) ? (size_t)min_stk : (128u << 10);
    pthread_attr_setstacksize(&attr, stk_sz);
    sigset_t all, prev;
    sigfillset(&all);
    sigdelset(&all, SIGSEGV);
    sigdelset(&all, SIGBUS);
    sigdelset(&all, SIGFPE);
    sigdelset(&all, SIGILL);
    sigdelset(&all, SIGABRT);
    pthread_sigmask(SIG_SETMASK, &all, &prev);
    pthread_t sth;
    int rc = pthread_create(&sth, &attr, [](void *) -> void * {
        while (!__atomic_load_n(&debug_sig_num, __ATOMIC_ACQUIRE))
            tt_futex_wait(&debug_sig_num, 0, NULL);
        int sig = (int)__atomic_load_n(&debug_sig_num, __ATOMIC_ACQUIRE);
        if (tt_debug >= 1 || tt_log_fd_cached() >= 0) {
            extern void tt_dump_thread_stacks(void);
            extern void tt_relay_dump_all(int n);
            tt_process::tt_log_flush_sync();
            tt_log("%s: thread stacks\n", sig == SIGINT ? "SIGINT" : sig == SIGHUP ? "SIGHUP" : "SIGTERM");
            tt_dump_thread_stacks();
            if (tt_debug >= 1) tt_relay_dump_all(60);
            fflush(stderr);
            struct timespec ts = { 0, 200000000 }, rem = {};   /* let SIG_STACKDUMP handlers flush to stderr */
            while (nanosleep(&ts, &rem) < 0 && errno == EINTR) ts = rem;
            fflush(stderr);
        }
        tt_audio_process_exit();
        __atomic_store_n(&debug_sig_dumping, 0, __ATOMIC_RELEASE);
        struct sigaction dfl = {};
        dfl.sa_handler = SIG_DFL;
        sigemptyset(&dfl.sa_mask);
        sigaction(sig, &dfl, NULL);
        sigset_t unb; sigemptyset(&unb); sigaddset(&unb, sig);
        pthread_sigmask(SIG_UNBLOCK, &unb, NULL);
        raise(sig);
        _exit(128 + sig);
    }, NULL);
    pthread_sigmask(SIG_SETMASK, &prev, NULL);
    pthread_attr_destroy(&attr);
    if (!rc) {
        __atomic_store_n(&debug_sig_dumping, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&debug_sig_ready, 1, __ATOMIC_RELEASE);
        struct sigaction prev_term = {};
        if (!tt_eos_raw_sigaction(SIGTERM, NULL, &prev_term) && !(prev_term.sa_flags & SA_SIGINFO) && prev_term.sa_handler == SIG_DFL) {
            struct sigaction sa = {};
            sa.sa_sigaction = tt_sig_entry<[](int, siginfo_t *, void *) {
                tt_console_exit();   /* the terminal's mode */
                if (!tt_debug_signal_dump(SIGTERM)) {
                    struct sigaction dfl = {};
                    dfl.sa_handler = SIG_DFL;
                    sigemptyset(&dfl.sa_mask);
                    sigaction(SIGTERM, &dfl, NULL);
                    sigset_t unb; sigemptyset(&unb); sigaddset(&unb, SIGTERM);
                    pthread_sigmask(SIG_UNBLOCK, &unb, NULL);
                    raise(SIGTERM);
                }
            }>;
            sa.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK;
            sigemptyset(&sa.sa_mask);
            tt_eos_raw_sigaction(SIGTERM, &sa, NULL);
        }
    }
}
static void sigterm_debug_init(void)
{
    if (tt_debug < 1 && tt_log_fd_cached() < 0) return;
    sigterm_watcher_arm();
}
extern "C" void tt_audio_signal_arm(void)
{
    sigterm_watcher_arm();
}

static pid_t main_early_tid;
static uint32_t main_registered;
void tt_wait_main_thread_registered(DWORD tid)
{
    pid_t early = __atomic_load_n(&main_early_tid, __ATOMIC_ACQUIRE);
    if (!early || (DWORD)early != tid) return;
    if (__atomic_load_n(&main_registered, __ATOMIC_ACQUIRE)) return;
    uint64_t end = tt_monotonic_100ns() + 5000000ULL; /* 500 ms */
    while (!__atomic_load_n(&main_registered, __ATOMIC_ACQUIRE)) {
        uint64_t now = tt_monotonic_100ns();
        if (now >= end) break;
        uint64_t rem = end - now;
        struct timespec ts = { (time_t)(rem / 10000000ULL), (long)((rem % 10000000ULL) * 100ULL) };
        tt_futex_wait(&main_registered, 0, &ts);
    }
}
/* The main thread's stack, as soon as the program's image is mapped (loader.cpp, tt_load_exe): its header has the sizes, and
 * a fixed base may need the address. All of the program's code runs there: its DllMain and TLS callbacks, the entry point,
 * and what ends the process. */
void tt_main_stack_start(void)
{
    tt_thread *t = main_thread;
    void *lo;
    SIZE_T rsv = 0, com = 0;
    const uint8_t *mb = (const uint8_t *)tt_main_module->base;
    const size_t size = tt_main_module->size, oh = size >= 0x40 ? (size_t)tt_pe_rd32(mb + 0x3C) + 24u : 0;
    uint64_t r, c;
    if (oh > 24u && oh < size && size - oh >= 88u && tt_pe_stack_sizes(mb + oh, &r, &c)) { tt_program_stack_reserve = (size_t)r; tt_program_stack_commit = (size_t)c; tt_program_nx = tt_pe_rd16(mb + oh + 70) & 0x100; }
    if (tt_program_stack_reserve < 0x100000u) rsv = 0x100000u;
    if (!tt_stack_sizes(&rsv, &com, 0x3000u) || win_stack_alloc(&lo, rsv, com, 0, true)) {   /* no room for that much: the usual size */
        rsv = 0x100000u; com = 0x3000u;
        if (win_stack_alloc(&lo, rsv, com, 0, true)) { tt_log("no memory for the main thread of %s\n", exe_path); _exit(2); }
    }
    *tt_win_stack_of(t) = { (uint8_t *)lo, rsv, com };
    teb_set_stack(t, lo, (uint8_t *)lo + rsv - com, (uint8_t *)lo + rsv);
    t->init_sp = stack_entry_sp((uintptr_t)lo + rsv);
}
/* Created by a debugger: the events. true: the debugger changed the context the thread starts with (recorded q1440.change.*.at_CREATE_PROCESS,
 * .at_first_LOAD_DLL) */
static __attribute__((noinline, cold)) bool main_debug_start(tt_module *m, CONTEXT *start_ctx)
{
    extern bool tt_dbg_process_start(tt_module *m, CONTEXT *start_ctx);
    if (!start_ctx->ContextFlags) initial_context_at(start_ctx, tt_current()->init_sp, tt_module_entry(m), tt_peb);
    start_ctx->ContextFlags &= ~0x10u;   /* (the debug registers are the thread's own by then: written again they would go over the debugger's) */
    return tt_dbg_process_start(m, start_ctx);
}
static int ac_process_started;   /* 1 once tt_anticheat_process_start() has run (prevents duplicate write / unlink) */
void tt_hbroker_ready(void);   /* hbroker.cpp */
static void *win_main_thread(void *p)
{
    (void)p;
    tt_thread *t = tt_thread_setup(NULL, NULL);
    if (t->teb) {
        __atomic_fetch_or((uint16_t *)(t->teb + TEB_SameTebFlags), (uint16_t)TEB_STF_INITIAL_THREAD, __ATOMIC_RELEASE);
#if !TT_64
        __atomic_fetch_or((uint16_t *)(tt_teb64_of(t->teb) + TEB64_SameTebFlags), (uint16_t)TEB_STF_INITIAL_THREAD, __ATOMIC_RELEASE);
#endif
    }
    t->handle_obj = tt_thread_object_new(t);
    if (!t->handle_obj) { tt_log("out of memory for the main thread's object\n"); abort(); }   /* (as its TEB) */
    t->resume_futex = 1;
    t->counted = true;   /* the 1 live_threads starts with */
    main_thread = t;
    { extern void tt_spawn_main_thread_sd(void); tt_spawn_main_thread_sd(); }   /* before others can open it */
    __atomic_store_n(&main_registered, 1, __ATOMIC_RELEASE);
    tt_futex_wake(&main_registered, INT32_MAX);
    process_params_fill();   /* before the parent learns our PEB (tt_load_exe publishes it): ProcessParameters complete then */
    if (!spawn_service && !getenv("TITANIA_SERVICE_LOCKFD") && !getenv("TITANIA_SERVICE")) {
        extern void tt_cred_session_process_init(void);
        tt_cred_session_process_init();
    }
    tt_seh_init();
    /* Acquire prefix-live.lock (and run cold-boot PFR if first user-session process) BEFORE waking
     * the parent's CreateProcess so a parent exiting right after CreateProcess cannot drop the prefix cold. */
    { extern void tt_prefix_boot_pending_renames(void); tt_prefix_boot_pending_renames(); }
    tt_spawn_main_started(t->tid, t->teb);   /* CreateProcess in the parent waits for the id */
    __atomic_store_n(&log_async_allowed, 1, __ATOMIC_RELEASE);
    sigterm_debug_init();
    /* about 2 ms in a small prefix, 4-6 ms with a 2 MB system.reg, nearly all of it the registry's load, which a
     * program that touches the registry pays anyway (review 77-78 F7: hello.exe +2.0 / +5.7 ms, a registry
     * user +0.5 / +0.4 ms) */
    const bool user_reg_env = getenv("TITANIA_USER_REG_ENV") != nullptr;
    if (user_reg_env) { extern void tt_unix_env_unset(const char *name); tt_unix_env_unset("TITANIA_USER_REG_ENV"); }
    if (!tt_spawn_info || spawn_service || user_reg_env) {   /* a child has its parent's block; a service the system's; Session-0->1 restores HKCU\Environment */
        tt_registry_environment(false);
        if (!tt_spawn_info || spawn_service) {
            /* the prefix's computer name (GetComputerName's, from the registry: only now readable), and a local account's
             * domain is the computer, as Windows sets it at logon (bug: COMPUTERNAME=TITANIA, no USERDOMAIN) */
            std::string cn = tt_fp::computer_name();
            tt_env_set("COMPUTERNAME", cn.c_str());
            tt_env_set("USERDOMAIN", cn.c_str()); tt_env_set("USERDOMAIN_ROAMINGPROFILE", cn.c_str());
            tt_env_set("LOGONSERVER", ("\\\\" + cn).c_str());
        }
    }
    if (const char *h = getenv("TITANIA_TEST_HOOKS"); h && h[0] == '1')
        if (char *d = tt_env_get("TT_TEST_LOAD_DELAY_MS")) { int ms = atoi(d); free(d); if (ms > 0 && ms <= 5000) usleep((useconds_t)ms * 1000); }
    exe_path = resolve_spawn_exe_path(exe_path);
    tt_module *m = tt_load_exe(exe_path);
    for (int tries = 0; !m && spawn_exe_fd >= 0 && tries < 3; tries++) {
        const char *next = resolve_spawn_exe_path(exe_path);
        if (next == exe_path) break;
        exe_path = next;
        m = tt_load_exe(exe_path);
    }
    if (spawn_exe_fd >= 0) { close(spawn_exe_fd); spawn_exe_fd = -1; }
    if (!m) {   /* a missing DLL: STATUS_DLL_NOT_FOUND, as a parent's GetExitCodeProcess sees it on Windows (review 120 L2) */
        extern DWORD tt_exe_load_status;
        tt_log("failed to load %s\n", exe_path);
        exit_status = (int)tt_exe_load_status;
        tt_own_exit_claim((uint32_t)exit_status);
        { extern void tt_anticheat_image_ready(bool mapped); tt_anticheat_image_ready(false); }
        tt_landlock_mark_done();
        return NULL;
    }
    if (tt_list_imports) { fflush(stdout); _exit(0); }   /* nothing from the PE side has run */
    __atomic_store_n(&t->win32_start, m->entry, __ATOMIC_RELEASE);
    {   /* the ANSI and OEM code pages, before any DLL or program code runs */
        extern const char *tt_main_manifest(size_t *len); extern void tt_codepage_init(const char *manifest, size_t len);
        size_t ml = 0; const char *man = tt_main_manifest(&ml);
        tt_codepage_init(man, ml);
        extern void tt_token_main_image(const WCHAR *win_path, const char *manifest, size_t len);   /* security.cpp: UAC */
        tt_token_main_image(m->win_path, man, ml);
    }
    if (steam_launcher) {
        extern void tt_steam_bridge_setup_launcher(const char *unix_exe);
        tt_steam_bridge_setup_launcher(steam_target_argc > 0 ? steam_target_argv[0] : NULL);
        extern WCHAR *tt_ldr_dup_win_path(const char *utf8);
        if (WCHAR *new_path = tt_ldr_dup_win_path("C:\\Program Files (x86)\\Steam\\steam.exe")) {
            WCHAR *old_path = m->win_path;
            if (m->ldr) {
                size_t fl = tt_wcslen(new_path);
                m->ldr->FullDllName.Buffer = new_path;
                m->ldr->FullDllName.Length = (USHORT)(fl * 2);
                m->ldr->FullDllName.MaximumLength = (USHORT)(fl * 2 + 2);
                const WCHAR *bn = new_path;
                for (const WCHAR *p = new_path; *p; p++) if (*p == '\\') bn = p + 1;
                size_t bl = tt_wcslen(bn);
                m->ldr->BaseDllName.Buffer = (WCHAR *)bn;
                m->ldr->BaseDllName.Length = (USHORT)(bl * 2);
                m->ldr->BaseDllName.MaximumLength = (USHORT)(bl * 2 + 2);
                extern void tt_ldr_rehash_module(tt_module *m);
                tt_ldr_rehash_module(m);
            }
            m->win_path = new_path;
            snprintf(m->name, sizeof m->name, "steam.exe");
            tt_heap_free(old_path);
        }
        if (char *su = tt_win_to_unix("C:\\Program Files (x86)\\Steam\\steam.exe")) {
            struct stat sst;
            if (!stat(su, &sst) && S_ISREG(sst.st_mode)) { free(m->unix_path); m->unix_path = su; }
            else free(su);
        }
    }
    { extern void tt_share_settle(bool own); tt_share_settle(false); }   /* PC-1: files left by killed DELETE_ON_CLOSE processes */
    tt_proclist_register();
    {
        extern bool tt_spawn_main_is_suspended(void);
        if (!__atomic_load_n(&ac_process_started, __ATOMIC_ACQUIRE) && !tt_spawn_main_is_suspended()) {
            extern void tt_anticheat_process_start(void);
            tt_anticheat_process_start();
            __atomic_store_n(&ac_process_started, 1, __ATOMIC_RELEASE);
        }
    }
    { extern void tt_anticheat_image_ready(bool mapped); tt_anticheat_image_ready(true); }   /* and the process's name: the original thread gives it (anticheat.cpp) */
    { extern void tt_loader_finish_d3d_vk_check(void); tt_loader_finish_d3d_vk_check(); }    /* deferred DXVK Vulkan probe (EOS startup timing) */
    if (!getenv("TITANIA_SERVICE_LOCKFD")) { extern void tt_fonts_dir_sync(void); tt_fonts_dir_sync(); }   /* after TEB/PEB/EAC dlopen, before Landlock & guest code */
    if (!steam_launcher && !uri_cli_mode) { extern void tt_services_process_start(void); tt_services_process_start(); }   /* the always-running services' svchost.exe, before any program code (services.cpp); not for steam.exe, Steam's launcher, not a program */
    if (!steam_launcher && !uri_cli_mode) { extern void tt_steam_bridge_setup(const char *unix_exe); tt_steam_bridge_setup(exe_path); }   /* src/steam.cpp: before any DllMain or entry point */
    /* Apply Linux Landlock containment before CREATE_SUSPENDED resume or any guest code (DllMain/TLS/EP/remote threads). */
    if (!tt_landlock_apply(exe_path)) {
        exit_status = 1;
        tt_own_exit_claim(1);
        return NULL;
    }
    /* CREATE_SUSPENDED: nothing of the program runs before ResumeThread (no DllMain, no TLS callback), as on Windows,
     * where the image is mapped and the thread waits at RtlUserThreadStart with the entry point in rcx (eax) and the
     * PEB in rdx (ebx). The parent may read and change that context (launchers, injectors); a changed one is where
     * the thread goes on after the DLL initialisation, which then runs below its stack pointer. */
    alignas(16) static CONTEXT start_ctx;   /* (not on this stack: thread_start_at pushes below the new stack pointer) */
    const uintptr_t init_sp = t->init_sp;
    static bool ctx_set;
#ifndef __x86_64__
    first_frames_build(t, (uintptr_t)t->stack_base);   /* (before the parent sees the stack pointer: it may write there) */
#endif
    if (tt_spawn_info) {
        /* test hook (TITANIA_TEST_HOOKS=1): TT_TEST_START_DELAY_MS in the environment holds the start this long before the
         * start wait (the thread id is out already), so a parent's call sees a child that has not started yet */
        if (const char *h = getenv("TITANIA_TEST_HOOKS"); h && h[0] == '1')
            if (char *d = tt_env_get("TT_TEST_START_DELAY_MS")) { int ms = atoi(d); free(d); if (ms > 0 && ms <= 5000) usleep((useconds_t)ms * 1000); }
        alignas(16) CONTEXT init;
        initial_context_at(&init, init_sp, tt_module_entry(m), tt_peb);
        extern bool tt_spawn_main_is_suspended(void);
        if (tt_spawn_main_is_suspended()) suspended_peb_hide(t->teb);
        ctx_set = tt_spawn_child_wait_resume(&init, &start_ctx);
        if (ctx_set && (start_ctx.Dr0 | start_ctx.Dr1 | start_ctx.Dr2 | start_ctx.Dr3 | (start_ctx.Dr7 & 0x55u)) != 0) {
            extern void tt_dr_set(tt_thread *t, const CONTEXT *c);
            tt_dr_set(t, &start_ctx);
        }
    }
    if (!__atomic_load_n(&ac_process_started, __ATOMIC_ACQUIRE)) {
        extern void tt_anticheat_process_start(void);
        tt_anticheat_process_start();
        __atomic_store_n(&ac_process_started, 1, __ATOMIC_RELEASE);
    }
    tt_hbroker_ready();   /* (started from Linux; else tt_spawn_child_wait_resume did it) */
    tt_suspended_peb_restore();
    tt_call_at_sp([](void *p) {
        tt_module *m = (tt_module *)p;
        /* created by a debugger (DEBUG_PROCESS): CREATE_PROCESS, LOAD_DLL for the static imports and the initial breakpoint,
         * before any DllMain or TLS callback runs (ntdll's LdrpDoDebuggerBreak) */
        if (tt_spawn_info && (tt_spawn_info->flags & TT_SPAWN_DEBUG)) ctx_set |= main_debug_start(m, &start_ctx);
        { extern void tt_vm_release_eos_page(void); tt_vm_release_eos_page(); }   /* release EOS syscall page after startup host mmaps, before guest entry */
        extern void tt_spawn_run_start_apcs(void);   /* early-bird APCs: after the DLL initialisation, before the entry point */
        if (!ensure_process_init())
            tt_thread_attach_all(tt_current(), 2 /* DLL_THREAD_ATTACH */);
        tt_spawn_run_start_apcs();
        if (steam_launcher) {
            extern int tt_steam_launcher_main(int argc, char **argv);
            tt_exit_process((UINT)tt_steam_launcher_main(steam_target_argc, steam_target_argv));
        }
        if (uri_cli_mode == 1) {
            extern int tt_uri_dispatch_in_prefix(const char *uri);
            tt_exit_process((UINT)tt_uri_dispatch_in_prefix(uri_cli_arg));
        }
        if (uri_cli_mode == 2) {
            extern int tt_uri_sync_live(bool verbose);
            tt_exit_process((UINT)tt_uri_sync_live(true));
        }
        extern int (*tt_builtin_program_entry(const void *base, const char *unix_exe))(void);
        if (int (*builtin)(void) = tt_builtin_program_entry(m->base, m->unix_path)) tt_exit_process((UINT)builtin());   /* msiexec.exe etc. */
        { extern void tt_sched_process_start(void); tt_sched_process_start(); }   /* the Task Scheduler's session start (src/taskschd_engine.cpp) */
        if (!tt_module_entry(m)) {
            const uint8_t *b = (const uint8_t *)m->base;
            tt_pe_view pv{};
            uint32_t clr_rva = 0;
            if (tt_pe_parse(b, m->size, &pv, false)) tt_pe_dir(&pv, 14u, &clr_rva, nullptr);
            if (!clr_rva) { tt_log("%s has no entry point\n", exe_path); tt_exit_process(0xC000007B /* STATUS_INVALID_IMAGE_FORMAT */); }
            tt_exit_process((UINT)clr_exe_main(b, m->size, clr_rva));
        }
    }, m, init_calls_sp(t, ctx_set ? &start_ctx : nullptr));
    if (!ctx_set) win_stack_trim(t);
    void *main_ep = tt_module_entry(m);
    TT_TRACE("calling entry point %p\n", main_ep);
    reset_win_fpu();
    int (WINAPI *entry)(void *) = ((int (WINAPI *)(void*))main_ep);
    void *entry_arg = tt_peb;
    if (ctx_set) {   /* the parent or the debugger changed the initial context */
        extern const uint8_t *tt_spawn_start_ymm(void);
        const uint8_t *ymmh = tt_spawn_start_ymm();
        const CONTEXT *ic = &start_ctx;
#ifdef __x86_64__
        bool moved = ic->Rip != (DWORD64)(uintptr_t)rtl_user_thread_start_addr() || ic->Rsp != init_sp;
        entry = (int (WINAPI *)(void *))(uintptr_t)ic->Rcx; entry_arg = (void *)(uintptr_t)ic->Rdx;
#else
        bool moved = ic->Eip != (DWORD)(uintptr_t)rtl_user_thread_start_addr() || ic->Esp != init_sp;
        entry = (int (WINAPI *)(void *))(uintptr_t)ic->Eax; entry_arg = (void *)(uintptr_t)ic->Ebx;
#endif
        if (moved) {
            /* a return on the stack it was given ends the thread (Windows has no return address there) */
            if ((uintptr_t)ic->TT_CTX_SP == init_sp) *(void **)init_sp = (void *)tt_thread_start_ret;
            thread_start_at(ic, ymmh);
        } else {
            alignas(16) CONTEXT sc = *ic;
#ifdef __x86_64__
            *(void **)init_sp = (void *)tt_thread_start_ret;
            sc.Rip = (DWORD64)(uintptr_t)entry;
            sc.Rsp = (DWORD64)init_sp;
            sc.Rcx = (DWORD64)(uintptr_t)entry_arg;
#else
            uintptr_t sp = ((init_sp - 16u) & ~(uintptr_t)15u) + 4u;
            ((void **)sp)[0] = (void *)tt_thread_start_ret;
            ((void **)sp)[1] = entry_arg;
            sc.Eip = (DWORD)(uintptr_t)entry;
            sc.Esp = (DWORD)sp;
#endif
            thread_start_at(&sc, ymmh);
        }
    }
#ifdef __x86_64__
    struct main_entry { DWORD (WINAPI *fn)(void *); void *arg; DWORD code; } me = { (DWORD (WINAPI *)(void *))entry, entry_arg, 0 };
    if (void *ew = tt_ntdll_rtl_user_thread_start()) {
        clear_first_frames(init_sp, (uintptr_t)t->stack_base);
        me.code = tt_call_guest_thread_x64(ew, (void *)entry, entry_arg, nullptr, init_sp, &guest_entry_host_rsp);
    } else {
        tt_call_at_sp([](void *p) { auto *e = (main_entry *)p; e->code = tt_call_entry(e->fn, e->arg, TT_ENTRY_THREAD); }, &me, (init_sp - 0x80u) & ~(uintptr_t)15u);
    }
    /* returning from the entry point: ExitProcess, as the CRT's exit() does */
    tt_call_at_sp([](void *p) { tt_process_shutdown(((main_entry *)p)->code); }, &me, (init_sp - 0x80u) & ~(uintptr_t)15u);
#else
    first_frames_enter((uintptr_t)tt_win_stack_of(t)->base + tt_win_stack_of(t)->size, (const void *)entry, TT_ENTRY_THREAD, entry_arg, 2);
#endif
    __builtin_unreachable();
}

/* glibc makes the heap of a thread bigger page by page: a system call each, in which no other thread can have a page fault (bug: 630 of
 * them at every start, 250 more for the first text). But a thread's first malloc makes it as big as the block, and how far it ever
 * reached stays writable. Nobody writes to the blocks, so they take no memory. The thread's first malloc is here. */
static void host_heap_ahead(void)
{
    void *(*volatile const take)(size_t) = malloc;   /* (the compiler leaves out a malloc whose block is only freed) */
#if TT_64
    constexpr size_t AHEAD = 6u << 20;
    void *p = take(AHEAD);
    if (p) madvise((void *)(((uintptr_t)p + 4095) & ~(uintptr_t)4095), AHEAD - 4096, MADV_NOHUGEPAGE);   /* 2 MB at the first touch */
    free(p);
#else
    constexpr size_t BLOCK = 480u << 10;   /* a heap is 1 MB here: one block fills the first, two each of the next three */
    void *first = take(1000u << 10), *b[6];
    free(take(BLOCK + 8192));   /* a mapping of its own: from here on smaller blocks are none; the start's own tables have that effect, too */
    for (void *&p : b) p = take(BLOCK);
    b[5] = realloc(b[5], 16);   /* stays: libc unmaps empty heaps */
    free(first);
    for (int i = 0; i < 5; i++) free(b[i]);
#endif
}
static uint32_t main_go;
static void *win_main_thread_early(void *p)
{
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, nullptr);   /* as thread_trampoline */
    host_thread_top = (uintptr_t)pthread_self() - (uintptr_t)__builtin_frame_address(0);   /* (before any thread is bound) */
    __atomic_store_n(&main_early_tid, (pid_t)syscall(SYS_gettid), __ATOMIC_RELEASE);
    tt_futex_wake((uint32_t *)&main_early_tid, 1);
    host_heap_ahead();
    while (!__atomic_load_n(&main_go, __ATOMIC_ACQUIRE)) tt_futex_wait(&main_go, 0, NULL);
    /* what the setup gave the original thread (PROTON_CPU_TOPOLOGY's CPUs) */
    cpu_set_t cs;
    if (!sched_getaffinity(getpid(), sizeof cs, &cs)) sched_setaffinity(0, sizeof cs, &cs);
    return win_main_thread(p);
}

/* EOS Easy Anti-Cheat's bootstrapper starts its game the way it would under Proton: its Linux module reads
 * /proc/self/exe, takes it for Wine's preloader and runs "<exe> <dir>/<exe without -preloader> Z:\...\game.exe"
 * (traced under Proton 11: .../wine64-preloader .../wine64 ...). With the runtime under its own name it gives up
 * and the game never starts. So the bootstrapper's process runs under the preloader name of its runtime: the
 * runtime's hard link beside it, "wine64-preloader" (64-bit) or "wine-preloader" (32-bit, as Proton's
 * i386-unix/wine-preloader runs a 32-bit bootstrapper; make, packaging/install.sh and the Steam tool ship both; a
 * different file under that name is never run). Only for the bootstrapper with TITANIA_EAC on (the default;
 * tt_anticheat_launcher: 2), in the runtime of its image (a 32-bit image is handed on first: review 117 L3), before
 * anything is set up; the game it starts arrives through wine_cli_drop_loader.
 * The file checked is the file run: execveat on the descriptor (review 117 L4: no stat-then-exec race). */
/* a byte-identical copy of this runtime (review 117 L5: a Steam tool unpacked from a zip, or copied with cp -r or rsync
 * without -H, has a copy, not the hard link). fd: the copy, read with pread (its offset stays for execveat) */
static bool same_bytes(int fd, const struct stat &st, const struct stat &me)
{
    if (!S_ISREG(st.st_mode) || st.st_size != me.st_size) return false;
    int sf = tt_open_eintr("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    if (sf < 0) return false;
    static char a[1 << 16], b[1 << 16];   /* (once, before any other thread) */
    bool same = true;
    for (uint64_t off = 0; same && off < (uint64_t)st.st_size;) {
        size_t chunk = (uint64_t)st.st_size - off < sizeof a ? (size_t)((uint64_t)st.st_size - off) : sizeof a;
        same = tt_pread_all(fd, a, chunk, off) && tt_pread_all(sf, b, chunk, off) && !memcmp(a, b, chunk);
        off += chunk;
    }
    close(sf);
    return same;
}
/* Verify fd is our static -nostdlib wine*-preloader ELF for this arch (no PT_INTERP, embedded marker). */
static bool is_titania_preloader(int fd, const struct stat &st)
{
    if (!S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(ElfW(Ehdr))) return false;
    const uint64_t fsz = (uint64_t)st.st_size;
    ElfW(Ehdr) eh{};
    if (!tt_pread_all(fd, &eh, sizeof eh, 0)) return false;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) ||
        eh.e_ident[EI_CLASS] != (TT_64 ? ELFCLASS64 : ELFCLASS32) ||
        eh.e_type != ET_EXEC || eh.e_machine != (TT_64 ? EM_X86_64 : EM_386) ||
        eh.e_phentsize != sizeof(ElfW(Phdr)))
        return false;
    const uint64_t ph_bytes = (uint64_t)eh.e_phnum * sizeof(ElfW(Phdr));
    if (eh.e_phoff > fsz || ph_bytes > fsz - eh.e_phoff) return false;
    ElfW(Phdr) ph[32];
    for (uint64_t done = 0; done < eh.e_phnum;) {
        const uint64_t batch = (eh.e_phnum - done) < 32u ? (eh.e_phnum - done) : 32u;
        if (!tt_pread_all(fd, ph, (size_t)(batch * sizeof(ElfW(Phdr))),
                          eh.e_phoff + done * sizeof(ElfW(Phdr))))
            return false;
        for (uint64_t i = 0; i < batch; i++)
            if (ph[i].p_type == PT_INTERP) return false;
        done += batch;
    }
    static constexpr char magic[] = "TITANIA_WINE_PRELOADER";
    constexpr size_t mlen = sizeof magic;
    constexpr size_t overlap = mlen - 1;
    char chunk[4096 + overlap];
    size_t carry = 0;
    for (uint64_t off = 0; off < fsz;) {
        const size_t want = (fsz - off) < 4096u ? (size_t)(fsz - off) : 4096u;
        if (!tt_pread_all(fd, chunk + carry, want, off)) return false;
        const size_t avail = carry + want;
        if (avail >= mlen && memmem(chunk, avail, magic, mlen) != nullptr) return true;
        carry = avail < overlap ? avail : overlap;
        if (carry) memmove(chunk, chunk + avail - carry, carry);
        off += want;
    }
    return false;
}
static void eos_bootstrapper_as_preloader(char **argv)
{
    std::string self;
    if (!tt_readlink_str("/proc/self/exe", self)) return;
    const size_t slash = self.rfind('/');
    if (slash == std::string::npos || self.find("-preloader", slash) != std::string::npos) return;   /* already */
    std::string dir = self.substr(0, slash);
    std::string pre = dir + (TT_64 ? "/wine64-preloader" : "/wine-preloader");
    std::string ldr = dir + (TT_64 ? "/wine64" : "/wine");
    struct stat me, st;
    int fd = tt_open_eintr(pre.c_str(), O_RDONLY | O_CLOEXEC);
    if (stat("/proc/self/exe", &me) || fd < 0 || fstat(fd, &st)) {
        fprintf(stderr, "titania: anticheat: %s is missing or not this runtime: Easy Anti-Cheat (EOS) cannot start the game "
                        "(make, make install and the Steam tool install it beside %s)\n", pre.c_str(), self.c_str());
        if (fd >= 0) close(fd);
        return;
    }
    extern char **environ;
    if (is_titania_preloader(fd, st)) {
        struct stat lst;
        int lfd = tt_open_eintr(ldr.c_str(), O_RDONLY | O_CLOEXEC);
        bool ldr_ok = lfd >= 0 && !fstat(lfd, &lst) &&
                      ((lst.st_dev == me.st_dev && lst.st_ino == me.st_ino) || same_bytes(lfd, lst, me));
        if (lfd >= 0) close(lfd);
        if (ldr_ok) {
            std::vector<char *> nargv;
            nargv.push_back((char *)pre.c_str());
            nargv.push_back((char *)ldr.c_str());
            for (int i = 1; argv[i]; i++) nargv.push_back(argv[i]);
            nargv.push_back(nullptr);
            syscall(SYS_execveat, fd, "", nargv.data(), environ, AT_EMPTY_PATH);
            int e = errno;
            close(fd);
            fprintf(stderr, "titania: anticheat: cannot run %s: %s\n", pre.c_str(), strerror(e));
            return;
        }
        fprintf(stderr, "titania: anticheat: %s is missing or not this runtime: Easy Anti-Cheat (EOS) cannot start the game "
                        "(make, make install and the Steam tool create it as a hard link of %s)\n", ldr.c_str(), self.c_str());
        close(fd);
        return;
    }
    if ((st.st_dev != me.st_dev || st.st_ino != me.st_ino) && !same_bytes(fd, st, me)) {
        fprintf(stderr, "titania: anticheat: %s is missing or not this runtime: Easy Anti-Cheat (EOS) cannot start the game "
                        "(make, make install and the Steam tool install it beside %s)\n", pre.c_str(), self.c_str());
        close(fd);
        return;
    }
    char *arg0 = argv[0];
    argv[0] = (char *)pre.c_str();
    syscall(SYS_execveat, fd, "", argv, environ, AT_EMPTY_PATH);
    int e = errno;
    argv[0] = arg0;   /* argv is used again; pre dies here (review 117 M1: argv[0] pointed into the freed string) */
    close(fd);
    fprintf(stderr, "titania: anticheat: cannot run %s: %s\n", pre.c_str(), strerror(e));
}

/* Wine's command line, as Proton's runtimes and programs that start a game the way Wine does use it. Wine's
 * preloader runs as "<dir>/wine64-preloader <dir>/wine64 PROGRAM ARGS..." (argv[1] is the loader it maps); EOS Easy
 * Anti-Cheat starts its game like that, built from /proc/self/exe (docs/ANTICHEAT.md). Under a "*-preloader" name a
 * following "wine"/"wine64" path is that loader: it is removed from argv (re-execs below then pass an ordinary
 * command line on). Returns the new argc. */
static int wine_cli_drop_loader(int argc, char **argv)
{
    auto base = [](const char *p) { const char *s = strrchr(p, '/'); return s ? s + 1 : p; };
    const char *me = argv[0] ? base(argv[0]) : "";
    size_t n = strlen(me), k = strlen("-preloader");
    if (argc < 2 || n <= k || strcmp(me + n - k, "-preloader")) return argc;
    const char *l = base(argv[1]);
    if (strcmp(l, "wine") && strcmp(l, "wine64")) return argc;
    memmove(argv + 1, argv + 2, (size_t)(argc - 1) * sizeof *argv);   /* with the terminating NULL */
    return argc - 1;
}

/* a program named by a DOS path ("Z:\games\x.exe", "C:/x.exe"), as Wine accepts it: its Linux path in the
 * prefix, or NULL when it is not one (a Linux path, even a relative "c:" file that exists, stays as it is) */
static char *wine_cli_dos_program(const char *exe)
{
    if (!isalpha((unsigned char)exe[0]) || exe[1] != ':' || (exe[2] != '\\' && exe[2] != '/') || !access(exe, F_OK)) return NULL;
    if (!tt_prefix) {
        char buf[PATH_MAX];
        const char *p = prefix_path(buf, sizeof buf);
        char *rp = realpath(p, NULL);
        tt_prefix = rp ? rp : strdup(p);
    }
    return tt_win_to_unix(exe);
}

/* A program of the other architecture runs in the other runtime: the 64-bit titania hands 32-bit
 * programs to the 32-bit one (and back). .NET IL-only images stay in the 64-bit runtime, which
 * maps them as PE32+. Found through TITANIA32/TITANIA64, then in the installed layout
 * (<libdir>/titania/i386/titania next to <libdir>/titania/x86_64/titania, packaging/install.sh),
 * next to this binary ("titania32" / "titania"), then in the build tree (build32/titania, build/titania).
 * tt_other_runtime_candidates: those paths (empty: unset); the handle broker accepts both runtimes as peers. */
bool tt_other_runtime_candidates(char cand[4][PATH_MAX])
{
    const char *env = getenv(TT_64 ? "TITANIA32" : "TITANIA64");
    std::string self;
    if (!tt_readlink_str("/proc/self/exe", self)) return false;
    const size_t slash = self.rfind('/');
    if (slash == std::string::npos) return false;
    self.resize(slash);
    snprintf(cand[0], PATH_MAX, "%s", env ? env : "");
    snprintf(cand[1], PATH_MAX, "%s/%s", self.c_str(), TT_64 ? "titania32" : "titania");
    snprintf(cand[2], PATH_MAX, "%s/../%s/titania", self.c_str(), TT_64 ? "i386" : "x86_64");
    snprintf(cand[3], PATH_MAX, "%s/../%s/titania", self.c_str(), TT_64 ? "build32" : "build");
    return true;
}
static void run_in_other_runtime(char **argv, const char *exe)
{
    bool close_fd = spawn_exe_fd < 0;
    int fd = close_fd ? tt_open_regular_ro(exe) : spawn_exe_fd;
    if (fd < 0) return;
    uint8_t h[4096];
    ssize_t n = tt_pread_some(fd, h, sizeof h, 0);
    tt_pe_view pv{};
    if (n < 0x40 || !tt_pe_parse(h, (size_t)n, &pv, false)) { if (close_fd) close(fd); return; }
    uint16_t machine = pv.machine;
    /* an IL-only PE32 image (AnyCPU) runs as 64-bit; one that requires 32 bits (COMIMAGE_FLAGS_32BITREQUIRED,
     * also set for "prefer 32-bit") or has native code (no COMIMAGE_FLAGS_ILONLY) runs in the 32-bit runtime */
    bool managed = false;
    uint32_t cor_rva = 0;
    if (machine == 0x14Cu && !pv.is_pe64 && tt_pe_dir(&pv, 14u, &cor_rva, nullptr) && cor_rva && pv.sections_in_buf) {
        struct stat st{};
        uint64_t fsize = (!fstat(fd, &st) && st.st_size > 0) ? (uint64_t)st.st_size : UINT64_MAX;
        uint64_t foff = 0;
        uint32_t flags = 0;
        if (tt_pe_rva_to_off_raw_sections(h + pv.sections_off, pv.num_sections, fsize, cor_rva, &foff)) {
            uint8_t fl[4];
            if (tt_pread_all(fd, fl, 4, foff + 16u)) flags = tt_pe_rd32(fl);
        }
        managed = (flags & 1u) && !(flags & 2u);
    }
    if (close_fd) close(fd);
    /* in the 32-bit runtime an AnyCPU program goes to the 64-bit one, as on 64-bit Windows; without a 64-bit
     * runtime it stays (as on 32-bit Windows) */
    bool other = TT_64 ? (machine == 0x14C && !managed) : (machine == 0x8664 || managed);
    if (!other) return;
    char cand[4][PATH_MAX];
    if (!tt_other_runtime_candidates(cand)) return;
    extern std::string tt_runtime_dir();
    struct stat me, own_rt;
    bool have_me = !stat("/proc/self/exe", &me);
    std::string rt_dir = tt_runtime_dir();
    bool have_own = !rt_dir.empty() && !stat((rt_dir + "/titania").c_str(), &own_rt);
    for (auto &c : cand) {
        if (!c[0] || access(c, X_OK)) continue;
        /* never this runtime itself: "<dir>/titania" next to the 32-bit runtime is the 32-bit runtime
         * (build32/titania, <libdir>/titania/i386/titania), and exec'ing it looped forever (bug: a
         * 32-bit program starting a 64-bit one, such as msiexec.exe, never ran); also match own_rt
         * when running under the static wine-preloader so 32->64 handoff skips i386/titania. */
        struct stat st;
        if (!stat(c, &st) &&
            ((have_me && st.st_dev == me.st_dev && st.st_ino == me.st_ino) ||
             (have_own && st.st_dev == own_rt.st_dev && st.st_ino == own_rt.st_ino)))
            continue;
        /* review 141 M1: the other runtime learns where this one is, so its handle broker accepts us (our parent: a
         * resume of its suspended start, DuplicateHandle into it) when we are not where it would look */
        char me_path[PATH_MAX];
        if (realpath("/proc/self/exe", me_path)) {
            /* under a preloader name (the EOS bootstrapper and the game it starts) the runtime's own name: later
             * children run as titania, not as Wine's preloader (review 184 L1) */
            char *sl = strrchr(me_path, '/');
            size_t bl = sl ? strlen(sl) : 0, k = strlen("-preloader");
            /* the runtime's own directory, not the preloader's: the 64-bit runtime also runs as the 32-bit
             * directory's wine64-preloader, whose "titania" is the 32-bit runtime (review 207 L1) */
            if (sl && bl > k && !strcmp(sl + bl - k, "-preloader")) {
                extern std::string tt_runtime_dir();
                std::string own = tt_runtime_dir() + "/titania";
                char rp[PATH_MAX];
                if (own.size() > 8 && !access(own.c_str(), X_OK) && realpath(own.c_str(), rp)) strcpy(me_path, rp);
            }
            setenv(TT_64 ? "TITANIA64" : "TITANIA32", me_path, 0);
        }
        argv[0] = c;
        execv(c, argv);
    }
    if (!TT_64 && managed) return;
    fprintf(stderr, "titania: %s is a %d-bit program and the %d-bit runtime was not found (make %s; or set %s)\n", exe,
            TT_64 ? 32 : 64, TT_64 ? 32 : 64, TT_64 ? "all32" : "runtime", TT_64 ? "TITANIA32" : "TITANIA64");
    if (tt_process::tt_log_fd() >= 0)
        tt_log("%s is a %d-bit program and the %d-bit runtime was not found (make %s; or set %s)\n", exe,
               TT_64 ? 32 : 64, TT_64 ? 32 : 64, TT_64 ? "all32" : "runtime", TT_64 ? "TITANIA32" : "TITANIA64");
    exit(2);
}

const char *tt_exe_path(void) { return exe_path; }

/* Wine/Proton process-identity protocol for EOS/EAC, ananicy-cpp-lunar & desktop process monitors:
 * rewrite the original Linux argv span in place with the resolved Windows .exe path (falling back to
 * basename only when even the full path alone exceeds the argv span, normalizing trailing .EXE to .exe
 * so ananicy-cpp-lunar's ends_with(".exe") splits on '/' and '\') plus as many full NUL-separated args
 * as fit. EOS EAC games defer this rewrite to tt_anticheat_name_process() right before PRCTL #3
 * (matching Wine's rebuild_argv() + set_process_name()). */
static char *proc_argv_buf;
static size_t proc_argv_span;

static std::string rewrite_process_cmdline(char *argv_buf, size_t argv_span)
{
    if (steam_launcher || uri_cli_mode) return {};
    /* Copy exe_path off the original argv buffer before any in-place overwrite (uintptr_t range check). */
    bool buf_safe = (argv_buf != nullptr && argv_span > 0);
    if (buf_safe && exe_path) {
        uintptr_t ep = (uintptr_t)exe_path;
        uintptr_t lo = (uintptr_t)argv_buf;
        if (ep >= lo && ep - lo < argv_span) {
            char *dup = strdup(exe_path);
            if (dup) exe_path = dup;
            else buf_safe = false;
        }
    }
    /* Derive from resolved exe_path (not tt_argv[0], which CreateProcess leaves empty/bare/flag-only). */
    std::string full_arg0;
    if (exe_path && *exe_path) {
        if (char *w = tt_unix_to_win(exe_path)) {
            full_arg0 = w;
            free(w);
        } else {
            full_arg0 = exe_path;
        }
    } else if (tt_argv && tt_argv[0] && tt_argv[0][0]) {
        full_arg0 = tt_argv[0];
    } else {
        return {};
    }
    if (full_arg0.size() >= 4 && !strcasecmp(full_arg0.c_str() + full_arg0.size() - 4, ".exe"))
        memcpy(&full_arg0[full_arg0.size() - 4], ".exe", 4);
    size_t slash = full_arg0.find_last_of("/\\");
    std::string base_arg0 = (slash != std::string::npos) ? full_arg0.substr(slash + 1) : full_arg0;
    if (base_arg0.empty()) return {};

    if (buf_safe && base_arg0.size() + 1 <= argv_span) {
        const std::string &arg0 = (full_arg0.size() + 1 <= argv_span) ? full_arg0 : base_arg0;
        size_t pos = arg0.size() + 1;
        memcpy(argv_buf, arg0.c_str(), pos);
        for (int i = 1; i < tt_argc && tt_argv && tt_argv[i]; i++) {
            size_t l = strlen(tt_argv[i]) + 1;
            if (l > argv_span - pos) break;
            memcpy(argv_buf + pos, tt_argv[i], l);
            pos += l;
        }
        if (pos < argv_span) memset(argv_buf + pos, 0, argv_span - pos);
    }
    return base_arg0;
}

void tt_process_rewrite_cmdline(void)
{
    (void)rewrite_process_cmdline(proc_argv_buf, proc_argv_span);
}

int main(int argc, char **argv, char **envp)
{
    /* signals the starter had blocked stay blocked over exec (bug: SuspendThread hung, a blocked SIGSYS or SIGSEGV killed the start),
     * keeping SIG_IOWAKE (SIG_SOCKWAKE) blocked so every child thread inherits it blocked without per-thread rt_sigprocmask */
    { sigset_t mask; sigemptyset(&mask); sigaddset(&mask, SIG_IOWAKE); sigprocmask(SIG_SETMASK, &mask, nullptr); }
    char *orig_argv_start = nullptr;
    size_t orig_argv_span = 0;
    if (argc > 0 && argv && argv[0]) {
        orig_argv_start = argv[0];
        char *end = argv[0] + strlen(argv[0]) + 1;
        bool contig = true;
        for (int i = 1; i < argc && argv[i]; i++) {
            if (argv[i] != end) { contig = false; break; }
            end = argv[i] + strlen(argv[i]) + 1;
        }
        /* Reclaim zeroed trailing argv slack left by wine*-preloader's shift_cmdline_and_name():
         * Linux packs argv immediately below envp[0] (or AT_EXECFN when envp is empty). */
        if (contig) {
            const char *bound = (envp && envp[0]) ? envp[0] : (const char *)(uintptr_t)getauxval(AT_EXECFN);
            uintptr_t u_end = (uintptr_t)end, u_bound = (uintptr_t)bound;
            if (u_bound > u_end) {
                const char *p = end;
                while ((uintptr_t)p < u_bound && *p == '\0') p++;
                if ((uintptr_t)p == u_bound) end = (char *)bound;
            }
        }
        orig_argv_span = (size_t)(end - orig_argv_start);
    }
    proc_argv_buf = orig_argv_start;
    proc_argv_span = orig_argv_span;
    if (argc == 2 && !strcmp(argv[1], "--send-rest")) { [[noreturn]] extern void tt_send_rest_main(); tt_send_rest_main(); }   /* (ws2_32_sock.cpp) */
    argc = wine_cli_drop_loader(argc, argv);
    if (const char *m = getenv("TITANIA_MILESTONES")) tt_milestones_on = (*m && strcmp(m, "0")) ? 1 : 0;
    /* host environment defaults, set before any thread runs (before glibc 2.40 a setenv of a new name could free the
     * array another thread's getenv walks); the user's environment wins:
     * - the resolver gives up on a silent server after 1 s, as Windows does, instead of glibc's 5 s per try
     * (Mesa's allow_glsl_extension_directive_midshader is NOT set here in main(): setting it globally makes Mesa
     * print an unconditional ATTENTION: line to stderr on Vulkan probes/startup; src/opengl.cpp:gl_init() sets it
     * lazily only when OpenGL is initialized and tt_set_driver_exe_name_path() clears it in non-GL child processes.) */
    setenv("RES_OPTIONS", "timeout:1 attempts:3", 0);
    tt_home_init();
    /* descriptors up to the hard limit, as Wine and Proton do: a Windows process has thousands of handles, and systemd's
     * soft limit of 1024 is far below that (host programs Titania starts inherit the raised limit) */
    if (struct rlimit rl; !getrlimit(RLIMIT_NOFILE, &rl)) {
        /* (all but 16, which hostlibs.cpp uses to load ICU: without a descriptor for it the program would end there) */
        const rlim_t most = rl.rlim_max > 64 ? rl.rlim_max - 16 : rl.rlim_max;
        if (rl.rlim_cur != most) { rl.rlim_cur = most; setrlimit(RLIMIT_NOFILE, &rl); }
        /* the kernel's table grows to 4096 (33 KB) now, before the first thread. Bug: with threads whoever opens a file that does not
         * fit waits for all processors, 3 to 11 ms at each doubling: a stutter while a game opened its files */
        if (const int any = tt_open_eintr("/", O_PATH | O_CLOEXEC); any >= 0) {
            const int high = fcntl(any, F_DUPFD_CLOEXEC, (int)std::min<rlim_t>(rl.rlim_cur, 4096) - 1);
            if (high >= 0) close(high);
            close(any);
        }
    }
    {
        struct sigaction sa_xfsz = {};
        sa_xfsz.sa_handler = SIG_IGN;
        sigemptyset(&sa_xfsz.sa_mask);
        tt_eos_raw_sigaction(SIGXFSZ, &sa_xfsz, NULL);   /* a write past RLIMIT_FSIZE fails with an error (bug: it ended the process); host programs get the default back */
    }
    int ai = 1;
    while (ai < argc && argv[ai][0] == '-') {
        if (!strcmp(argv[ai], "--debug") || !strcmp(argv[ai], "-d")) tt_debug = 1;
        else if (!strcmp(argv[ai], "--imports")) tt_list_imports = true;
        else if (!strcmp(argv[ai], "--version")) { printf("titania 0.1.0 (%s, Wayland-only)\n", TT_64 ? "x86-64" : "i386"); return 0; }
        else if (!strcmp(argv[ai], "--clean-cache")) {
            extern int tt_image_cache_clean(void); extern void tt_vcredist_cache_clean(void);
            tt_vcredist_cache_clean();
            return tt_image_cache_clean();
        }
        else if (!strcmp(argv[ai], "--install-vcredist") || !strcmp(argv[ai], "--vcredist-job") || !strcmp(argv[ai], "--install-redist") ||
                 !strcmp(argv[ai], "--list-redist")) {
            extern int tt_vcredist_main(int argc, char **argv, int ai);
            return tt_vcredist_main(argc, argv, ai);
        }
        else if (!strcmp(argv[ai], "--redist-ui")) {
            /* the window of runtime installs (src/redist_ui.cpp): the builtin titaniasetup.exe of this runtime's
             * architecture in the prefix named last, with the arguments before it */
            if (ai + 2 >= argc) { fprintf(stderr, "usage: titania --redist-ui [--for NAME] [--failed ID REASON]... IDS PREFIX\n"); return 2; }
            extern void tt_builtin_programs_install(const char *prefix);
            char pfx[PATH_MAX], dir[PATH_MAX + 64], stub[PATH_MAX + 64];
            mkdirs(argv[argc - 1]);
            if (!realpath(argv[argc - 1], pfx)) { fprintf(stderr, "titania: cannot use the prefix %s\n", argv[argc - 1]); return 2; }
            const char *p = pfx;   /* absolute: the window and the install it runs agree on it whatever their directories */
            tt_prefix_path(dir, sizeof dir, p, TT_64 ? "drive_c/windows/system32" : "drive_c/windows/SysWOW64");   /* the prefix's case (audit 6.6) */
            if (!*dir) { fprintf(stderr, "titania: the prefix's path is too long: %s\n", p); return 2; }   /* review 220 R-L2 */
            mkdirs(dir);
            tt_builtin_programs_install(p);
            snprintf(stub, sizeof stub, "%s/titaniasetup.exe", dir);
            setenv("TITANIA_PREFIX", p, 1);
            std::vector<char *> nargv;
            nargv.push_back(argv[0]);
            for (int i = 1; i < ai; i++) if (strcmp(argv[i], "--")) nargv.push_back(argv[i]);
            nargv.push_back((char *)"--"); nargv.push_back(stub);
            for (int i = ai + 1; i < argc - 1; i++) nargv.push_back(argv[i]);
            nargv.push_back(nullptr);
            char self[PATH_MAX]; execv(tt_runtime_exec(self), nargv.data());
            fprintf(stderr, "titania: cannot start the install window\n");
            return 2;
        }
        else if (!strcmp(argv[ai], "--builtin")) {
            /* a builtin program by name, as Wine's command line names one ("wine msiexec /i x.msi"; the Steam tool's
             * files/bin/wine): its stub in the prefix (put there first: a fresh prefix has none yet) runs with ARGS */
            if (ai + 1 >= argc) { fprintf(stderr, "usage: titania --builtin NAME [ARGS...]\n"); return 2; }
            extern void tt_builtin_programs_install(const char *prefix);
            extern bool tt_builtin_program_stub(const char *prefix, const char *name, char *buf, size_t n, bool restore);
            char buf[PATH_MAX], pfx[PATH_MAX], stub[PATH_MAX + 64];
            const char *p = prefix_path(buf, sizeof buf);
            if (!strcasecmp(argv[ai + 1], "steam") || !strcasecmp(argv[ai + 1], "steam.exe")) {
                int ti = ai + 2;
                if (ti < argc && !strcmp(argv[ti], "--")) ti++;
                if (ti >= argc) { fprintf(stderr, "usage: titania --builtin steam [--] program.exe [ARGS...]\n"); return 2; }
                mkdirs(p);
                if (!realpath(p, pfx)) { fprintf(stderr, "titania: cannot use the prefix %s\n", p); return 2; }
                tt_prefix_path(stub, sizeof stub, pfx, TT_64 ? "drive_c/windows/system32" : "drive_c/windows/SysWOW64");
                if (*stub) mkdirs(stub);
                tt_builtin_programs_install(pfx);
                tt_builtin_program_stub(pfx, "hostopen", stub, sizeof stub, true);
                if (!*stub) { fprintf(stderr, "titania: the prefix's path is too long: %s\n", pfx); return 2; }
                steam_launcher = true;
                steam_target_argc = argc - ti;
                steam_target_argv = argv + ti;
                exe_path = strdup(stub);
                break;
            }
            if (!tt_builtin_program_stub(p, argv[ai + 1], stub, sizeof stub, false)) {
                fprintf(stderr, "titania: no builtin program is called %s\n", argv[ai + 1]);
                return 2;
            }
            mkdirs(p);
            if (!realpath(p, pfx)) { fprintf(stderr, "titania: cannot use the prefix %s\n", p); return 2; }
            tt_prefix_path(stub, sizeof stub, pfx, TT_64 ? "drive_c/windows/system32" : "drive_c/windows/SysWOW64");   /* the prefix's case (audit 6.6) */
            if (*stub) mkdirs(stub);
            tt_builtin_programs_install(pfx);
            tt_builtin_program_stub(pfx, argv[ai + 1], stub, sizeof stub, true);
            if (!*stub) { fprintf(stderr, "titania: the prefix's path is too long: %s\n", pfx); return 2; }   /* review 220 R-L2 */
            std::vector<char *> nargv;
            nargv.push_back(argv[0]);
            for (int i = 1; i < ai; i++) if (strcmp(argv[i], "--")) nargv.push_back(argv[i]);
            nargv.push_back((char *)"--"); nargv.push_back(stub);
            for (int i = ai + 2; i < argc; i++) nargv.push_back(argv[i]);
            nargv.push_back(nullptr);
            char self[PATH_MAX]; execv(tt_runtime_exec(self), nargv.data());
            fprintf(stderr, "titania: cannot start %s\n", stub);
            return 2;
        }
        else if (!strcmp(argv[ai], "--open") || !strcmp(argv[ai], "--sync-shortcuts") || !strcmp(argv[ai], "--remove-shortcuts")) {
            extern int tt_shortcuts_main(int argc, char **argv, int ai);
            return tt_shortcuts_main(argc, argv, ai);
        }
        else if (!strcmp(argv[ai], "--clone-prefix") || !strcmp(argv[ai], "--reset-prefix") || !strcmp(argv[ai], "--kill-prefix")) {
            return tt_prefix_tools_main(argc, argv, ai);
        }
        else if (!strcmp(argv[ai], "--no-z-drive")) {
            setenv("TITANIA_NO_Z_DRIVE", "1", 1);
            tt_set_no_z_drive(true);
        }
        else if (!strcmp(argv[ai], "--sandbox")) {
            const char *cur = getenv("TITANIA_LANDLOCK");
            if (!cur || !*cur || !strcmp(cur, "0")) setenv("TITANIA_LANDLOCK", "1", 1);
        }
        else if (!strcmp(argv[ai], "--open-uri")) {
            if (ai + 1 >= argc) { fprintf(stderr, "usage: titania --open-uri URI\n"); return 2; }
            extern bool tt_uri_validate(const char *uri, std::string *scheme_out);
            if (!tt_uri_validate(argv[ai + 1], nullptr)) {
                fprintf(stderr, "titania: invalid URI: %s\n", argv[ai + 1]);
                return 2;
            }
            extern void tt_builtin_programs_install(const char *prefix);
            extern bool tt_builtin_program_stub(const char *prefix, const char *name, char *buf, size_t n, bool restore);
            char buf[PATH_MAX], pfx[PATH_MAX], stub[PATH_MAX + 64];
            const char *p = prefix_path(buf, sizeof buf);
            mkdirs(p);
            if (!realpath(p, pfx)) { fprintf(stderr, "titania: cannot use the prefix %s\n", p); return 2; }
            tt_prefix_path(stub, sizeof stub, pfx, TT_64 ? "drive_c/windows/system32" : "drive_c/windows/SysWOW64");
            if (*stub) mkdirs(stub);
            tt_builtin_programs_install(pfx);
            tt_builtin_program_stub(pfx, "hostopen", stub, sizeof stub, true);
            if (!*stub) { fprintf(stderr, "titania: the prefix's path is too long: %s\n", pfx); return 2; }
            uri_cli_mode = 1;
            uri_cli_arg = argv[ai + 1];
            exe_path = strdup(stub);
            break;
        }
        else if (!strcmp(argv[ai], "--sync-uri-handlers")) {
            if (ai + 1 < argc) setenv("TITANIA_PREFIX", argv[ai + 1], 1);
            extern void tt_builtin_programs_install(const char *prefix);
            extern bool tt_builtin_program_stub(const char *prefix, const char *name, char *buf, size_t n, bool restore);
            char buf[PATH_MAX], pfx[PATH_MAX], stub[PATH_MAX + 64];
            const char *p = prefix_path(buf, sizeof buf);
            mkdirs(p);
            if (!realpath(p, pfx)) { fprintf(stderr, "titania: cannot use the prefix %s\n", p); return 2; }
            tt_prefix_path(stub, sizeof stub, pfx, TT_64 ? "drive_c/windows/system32" : "drive_c/windows/SysWOW64");
            if (*stub) mkdirs(stub);
            tt_builtin_programs_install(pfx);
            tt_builtin_program_stub(pfx, "hostopen", stub, sizeof stub, true);
            if (!*stub) { fprintf(stderr, "titania: the prefix's path is too long: %s\n", pfx); return 2; }
            uri_cli_mode = 2;
            exe_path = strdup(stub);
            break;
        }
        else if (!strcmp(argv[ai], "--remove-uri-handlers")) {
            extern int tt_uri_remove_handlers(const char *prefix);
            return tt_uri_remove_handlers(ai + 1 < argc ? argv[ai + 1] : nullptr);
        }
        else if (!strcmp(argv[ai], "--ffmpeg")) {
#ifdef TT_HAVE_FFMPEG
            extern int tt_av_report(void);
            return tt_av_report();
#else
            fprintf(stderr, "titania: built without FFmpeg's headers: no video or compressed audio\n");
            return 1;
#endif
        }
        else if (!strcmp(argv[ai], "--check-prefix")) {
            /* what the prefix lacks of a fresh Windows 10 (src/skeleton.cpp); writes nothing */
            extern int tt_check_prefix_main(int argc, char **argv, int ai);
            return tt_check_prefix_main(argc, argv, ai);
        }
        else if (!strcmp(argv[ai], "--check-exports")) {
            tt_win32u_init();
            extern int tt_check_exports(void);
            return tt_check_exports();
        }
        else if (!strcmp(argv[ai], "--native-path")) {
            /* the Linux path of a Windows path in TITANIA_PREFIX, case resolved as a program's file
             * calls do; creates nothing (the Steam tool's getnativepath and run with C:\... paths) */
            if (ai + 1 >= argc) { fprintf(stderr, "titania: --native-path needs a path\n"); return 2; }
            char buf[PATH_MAX];
            const char *p = prefix_path(buf, sizeof buf);
            char *rp = realpath(p, NULL);
            tt_prefix = rp ? rp : strdup(p);
            char *r = tt_win_to_unix(argv[ai + 1]);
            if (!r) return 1;
            printf("%s\n", r);
            free(r);
            return 0;
        }
        else if (!strcmp(argv[ai], "--vk-devices")) {
            /* the host's Vulkan physical devices (amd_gpu.cpp tt_vk_has_device asks this in a child process); nothing when an error that may pass hides them */
            int n = tt_vk_device_count();
            if (n >= 0) printf("%d\n", n);
            return n < 0;
        }
        else if (!strcmp(argv[ai], "--vk-gpu-names")) {
            extern int tt_vk_gpu_names_main(void);
            return tt_vk_gpu_names_main();
        }
        else if (!strcmp(argv[ai], "--resolve")) {
            /* stdin: "dll!name" lines; stdout: the ones no builtin table resolves (gen/wine_gap.py) */
            tt_win32u_init();
            std::string line;
            while (tt_getline_str(stdin, line)) {
                size_t crlf = line.find_first_of("\r\n");
                if (crlf != std::string::npos) line.resize(crlf);
                size_t bang = line.find('!');
                if (bang == std::string::npos) continue;
                line[bang] = 0;
                const char *dll = line.c_str();
                const char *sym = line.c_str() + bang + 1;
                if (!tt_builtin_lookup(dll, sym)) printf("%s!%s\n", dll, sym);
            }
            return 0;
        }
        else if (!strcmp(argv[ai], "--")) { ai++; break; }
        else break;
        ai++;
    }
    if (getenv("TITANIA_DEBUG")) tt_debug = atoi(getenv("TITANIA_DEBUG"));
    if (getenv("TITANIA_SVCHOST_LIGHT")) {
        extern int tt_svchost_light_main(void);
        _exit(tt_svchost_light_main());
    }
    (void)tt_process::tt_log_fd();   /* pre-open TITANIA_LOG at startup so signal handlers never call getenv()/open() */
    if (!steam_launcher && !uri_cli_mode && ai >= argc) {
        fprintf(stderr, "usage: titania [--debug] program.exe [args...]\n"
                        "       titania --imports program.exe   (list unresolved imports of it and its DLLs, run nothing)\n"
                        "       titania --native-path WINPATH (the Linux path of a Windows path in TITANIA_PREFIX)\n"
                        "       titania --resolve < names       (print the dll!name lines no builtin resolves)\n"
                        "       titania --check-exports         (list names two builtin tables export for one DLL)\n"
                        "       titania --ffmpeg                (where this runtime's FFmpeg comes from; exit 1: none)\n"
                        "       titania --clean-cache           (delete the image cache and cached installers, ~/.cache/titania)\n"
                        "       titania --install-vcredist [PFX] (install Microsoft's Visual C++ runtime into PFX)\n"
                        "       titania --install-redist IDS|all [PFX] (install the named redistributables into PFX)\n"
                        "       titania --list-redist [PFX]     (the redistributables Titania can install, and their state in PFX)\n"
                        "       titania --builtin NAME [ARGS]   (run a builtin program: msiexec, regsvr32, explorer, netsh, schtasks, hostopen, steam)\n"
                        "       titania --open FILE             (run a .exe/.lnk from the desktop; the prefix is the one FILE is in)\n"
                        "       titania --open-uri URI          (dispatch a custom Windows URI scheme registered in TITANIA_PREFIX)\n"
                        "       titania --sync-shortcuts [PFX]  (menu entries for the Windows shortcuts of a prefix)\n"
                        "       titania --remove-shortcuts [PFX] (remove the menu entries Titania made, for PFX or all)\n"
                        "       titania --sync-uri-handlers [PFX] (register XDG URI handlers for custom URL protocols in PFX)\n"
                        "       titania --remove-uri-handlers [PFX] (remove Titania XDG URI handlers, for PFX or all)\n"
                        "       titania --clone-prefix SRC DST  (CoW reflink clone of prefix SRC to DST, with copy fallback)\n"
                        "       titania --reset-prefix [--keep-users] [PFX] (stop prefix processes and re-initialize PFX)\n"
                        "       titania --kill-prefix [PFX]     (cleanly terminate all Titania processes running in PFX)\n"
                        "       titania [--no-z-drive] [--sandbox] program.exe [args...] (disable Z: / enable Landlock containment)\n"
                        "env: TITANIA_PREFIX, TITANIA_DLL_PATH (dirs with native DLLs, e.g. DXVK), TITANIA_FFMPEG_PATH (a dir with FFmpeg's\n"
                        "     libraries; TITANIA_FFMPEG=0: none), TITANIA_DEBUG, TITANIA_STRICT, TITANIA_NO_Z_DRIVE, TITANIA_LANDLOCK\n");
        return 2;
    }
    int launcher = 0;
    if (!steam_launcher && !uri_cli_mode) {
    if (char *u = wine_cli_dos_program(argv[ai])) argv[ai] = u;   /* the program stays allocated for the process */
    exe_path = argv[ai];
    /* a Windows Installer package runs in msiexec.exe (the builtin stub in the prefix's system32) */
    if (strlen(exe_path) > 4 && !strcasecmp(exe_path + strlen(exe_path) - 4, ".msi") && !access(exe_path, R_OK)) {
        extern void tt_builtin_programs_install(const char *prefix);
        char buf[PATH_MAX], stub[PATH_MAX + 64], pkg[PATH_MAX];
        const char *p = prefix_path(buf, sizeof buf);
        mkdirs(p);
        if (*tt_prefix_path(stub, sizeof stub, p, "drive_c/windows/system32")) mkdirs(stub);
        tt_builtin_programs_install(p);
        tt_prefix_path(stub, sizeof stub, p, "drive_c/windows/system32/msiexec.exe");
        if (!realpath(exe_path, pkg)) snprintf(pkg, sizeof pkg, "%s", exe_path);
        std::vector<char *> nargv;
        nargv.push_back(argv[0]);
        for (int i = 1; i < ai; i++) if (strcmp(argv[i], "--")) nargv.push_back(argv[i]);   /* Titania's own options stay */
        nargv.push_back((char *)"--"); nargv.push_back(stub); nargv.push_back((char *)"/i"); nargv.push_back(pkg);
        for (int i = ai + 1; i < argc; i++) nargv.push_back(argv[i]);
        nargv.push_back(nullptr);
        char self[PATH_MAX]; execv(tt_runtime_exec(self), nargv.data());
        fprintf(stderr, "titania: cannot start msiexec for %s\n", exe_path);
        return 2;
    }
    /* a program is a regular file: a FIFO or device by that name blocked the first open() forever (review 88 L5) */
    adopt_spawn_exe_fd();
    if (const char *h = getenv("TITANIA_TEST_HOOKS"); h && h[0] == '1')
        if (const char *d = getenv("TT_TEST_PRE_STAT_DELAY_MS"); d && *d) { int ms = atoi(d); if (ms > 0 && ms <= 5000) usleep((useconds_t)ms * 1000); }
    exe_path = resolve_spawn_exe_path(exe_path);
    {
        struct stat st;
        int err = 0;
        if (spawn_exe_fd >= 0) {
            if (fstat(spawn_exe_fd, &st) != 0) err = errno;
            else if (!S_ISREG(st.st_mode)) err = S_ISDIR(st.st_mode) ? EISDIR : EINVAL;
        } else {
            if (access(exe_path, R_OK) != 0 || stat(exe_path, &st) != 0) err = errno;
            else if (!S_ISREG(st.st_mode)) err = S_ISDIR(st.st_mode) ? EISDIR : EINVAL;
        }
        if (err) {
            fprintf(stderr, "titania: cannot read %s\n", exe_path);
            if (tt_process::tt_log_fd() >= 0) {
                char *cwd = getcwd(nullptr, 0);
                tt_log("cannot read %s (errno=%d, cwd=%s)\n", exe_path, err, cwd ? cwd : "?");
                free(cwd);
            }
            return 2;
        }
    }
    /* a game's BattlEye launcher started directly (Steam's launch option): the builtin belauncher.exe runs in its
     * place, as CreateProcess does it for one a program starts (src/anticheat.cpp; with BattlEye on, the
     * default, and a BattlEye runtime). The original's path goes along via tt_unix_to_win (respecting --no-z-drive). */
    {
        extern int tt_anticheat_launcher(const char *unix_exe);
        extern void tt_anticheat_main_program(int kind);
        extern void tt_builtin_programs_install(const char *prefix);
        extern bool tt_belauncher_install(const char *prefix);
        char real[PATH_MAX];
        launcher = tt_anticheat_launcher(exe_path);   /* 0 at once with both switches off; else stat()s in the program's directory */
        tt_anticheat_main_program(launcher);          /* the EOS pieces are scoped by it (anticheat.cpp) */
        if (!getenv("PROTON_ORIG_LAUNCHER_NAME") && !getenv("TITANIA_SPAWN_FD") && launcher == 3 && realpath(exe_path, real)) {
            char buf[PATH_MAX], stub[PATH_MAX + 64];
            const char *p = prefix_path(buf, sizeof buf);
            mkdirs(p);
            if (*tt_prefix_path(stub, sizeof stub, p, "drive_c/windows/system32")) mkdirs(stub);
            tt_builtin_programs_install(p);
            tt_belauncher_install(p);
            tt_prefix_path(stub, sizeof stub, p, "drive_c/windows/system32/belauncher.exe");
            struct stat sst;
            if (stat(stub, &sst) || !S_ISREG(sst.st_mode)) {   /* a prefix that cannot take the stub: the launcher runs as before */
                tt_log("anticheat: cannot install belauncher.exe in %s: the game's BattlEye launcher runs as it is\n", p);
            } else {
                char *saved_prefix = tt_prefix;
                char *rp = realpath(p, NULL);
                tt_prefix = rp ? rp : strdup(p);
                const bool had_no_z_env = getenv("TITANIA_NO_Z_EXE_DRIVE") != nullptr;
                tt_no_z_register_exe_dir(real);
                tt::Malloc<char> orig(tt_unix_to_win(real));
                const bool orig_ok = orig && orig[0] && (!tt_no_z_drive() || ((orig[0] != 'Z' && orig[0] != 'z') || orig[1] != ':'));
                if (orig_ok) setenv("PROTON_ORIG_LAUNCHER_NAME", orig.get(), 1);
                setenv("TITANIA_ORIG_LAUNCHER_HOST", real, 1);
                std::vector<char *> nargv;
                nargv.push_back(argv[0]);
                for (int i = 1; i < ai; i++) if (strcmp(argv[i], "--")) nargv.push_back(argv[i]);   /* Titania's own options stay (review 88 L6) */
                nargv.push_back((char *)"--"); nargv.push_back(stub);
                for (int i = ai + 1; i < argc; i++) nargv.push_back(argv[i]);
                nargv.push_back(nullptr);
                char self[PATH_MAX]; execv(tt_runtime_exec(self), nargv.data());
                unsetenv("PROTON_ORIG_LAUNCHER_NAME");   /* could not start it: the game's launcher runs as it is */
                unsetenv("TITANIA_ORIG_LAUNCHER_HOST");
                if (!had_no_z_env) unsetenv("TITANIA_NO_Z_EXE_DRIVE");
                free(tt_prefix);
                tt_prefix = saved_prefix;
            }
        }
    }
    run_in_other_runtime(argv, exe_path);
    if (spawn_exe_fd >= 0) fcntl(spawn_exe_fd, F_SETFD, FD_CLOEXEC);
    unsetenv("TITANIA_SPAWN_EXE_FD");
    if (launcher == 2) eos_bootstrapper_as_preloader(argv);   /* the image stays in this runtime */
    }
    /* Set Mesa/driver process name & MESA_PROCESS_NAME before any host library preload or worker thread */
    { extern void tt_set_driver_exe_name_path(const char *path); tt_set_driver_exe_name_path(exe_path); }
#if !TT_64
    { extern void tt_address_space_prepare(const char *exe, char **argv); tt_address_space_prepare(exe_path, argv); }
    { extern void tt_proton_host_env_init(void); tt_proton_host_env_init(); }   /* host setenv: before GPU preload & first thread */
    { extern void tt_address_space_init(const char *exe, char **argv); tt_address_space_init(exe_path, argv); }   /* before anything is mapped for the program */
#else
    /* Preload ntdll.so before tt_address_space_init() on EOS games so ld-linux maps it in normal 47-bit
     * ELF space next to libc.so.6 and tt_address_space_init() naturally excludes its VMA. */
    {
        extern bool tt_eac_enabled(void);
        extern void tt_unixlib_preload_shim(void);
        if (tt_eac_enabled() && getenv("EAC_LAUNCHERDIR")) tt_unixlib_preload_shim();
    }
    { extern void tt_address_space_init(const char *exe, char **argv); tt_address_space_init(exe_path, argv); }   /* before anything is mapped for the program */
    /* The program's main thread starts now and waits until the process is set up: its id is what a parent's
     * CreateProcess reports, and the parent waits for it (the setup below takes 3-6 ms, the start before it 7) */
    { extern void tt_proton_host_env_init(void); tt_proton_host_env_init(); }   /* host setenv: before the first thread */
#endif
    /* Finalize tt_prefix + --no-z-drive exe-dir mapping (which calls setenv) BEFORE pthread_create for MT safety. */
    {
        char pbuf[PATH_MAX];
        const char *p = prefix_path(pbuf, sizeof pbuf);
        const int err = mkdirs(p) ? 0 : errno;
        char *old = tt_prefix;
        char *rp = realpath(p, NULL);
        if (!rp) { fprintf(stderr, "titania: cannot make the prefix %s: %s\n", p, strerror(err ? err : errno)); return 2; }
        tt_prefix = rp;
        free(old);
        tt_no_z_register_exe_dir(exe_path);
        tt_no_z_ensure_safe_cwd();
    }
    /* before the first thread and the EOS game's first prctl: its dlsym/dl_iterate_phdr scans stay out of the traced window */
    tt_suspend_init();
    { extern void tt_anticheat_name_prepare(void); tt_anticheat_name_prepare(); }   /* before the main thread reads it */
    const size_t main_ss = TT_64 ? 8u << 20 : 4u << 20;   /* (the loader's; the program has a stack of its own: tt_main_stack_start) */
    void *main_stk = NULL;
    pthread_t th;
    auto start_main = [&] {
        pthread_attr_t a; pthread_attr_init(&a);
#ifndef __x86_64__
        if (tt_max_app_address() < 0xFFFEFFFFu) {
            size_t total = main_ss + 0x1000u;
            void *stk = tt_vm_mmap_user(total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_STACK, -1, 0);
            if (stk != MAP_FAILED) {
                mprotect(stk, 0x1000u, PROT_NONE);
                if (pthread_attr_setstack(&a, (uint8_t *)stk + 0x1000u, main_ss) == 0)
                    main_stk = stk;
                else
                    munmap(stk, total);
            }
        }
#endif
        if (!main_stk) pthread_attr_setstacksize(&a, main_ss);
        const bool ok = pthread_create(&th, &a, win_main_thread_early, NULL) == 0;
        pthread_attr_destroy(&a);
        return ok;
    };
    if (!start_main()) { fprintf(stderr, "titania: no memory for the main thread of %s\n", exe_path); return 2; }
    pid_t early;
    while (!(early = __atomic_load_n(&main_early_tid, __ATOMIC_ACQUIRE))) tt_futex_wait((uint32_t *)&main_early_tid, 0, NULL);
    /* Hold prefix-live.lock LOCK_SH for CreateProcess children BEFORE tt_spawn_publish_tid_early() wakes
     * the parent, so a parent exiting right after CreateProcess cannot drop the prefix cold. */
    if (getenv("TITANIA_SPAWN_FD") && !getenv("TITANIA_SERVICE_LOCKFD") && !getenv("TITANIA_SERVICE")) {
        extern void tt_prefix_live_hold_shared(void);
        tt_prefix_live_hold_shared();
    }
    { extern void tt_proclist_publish(void); tt_proclist_publish(); }   /* before anybody knows the id */
    tt_spawn_publish_tid_early((DWORD)early);
    /* TITANIA_ABORT_AFTER=<seconds>: after that long, log every Windows thread's stack
     * (module+offset frames) and dump core (host stacks through coredumpctl; gdb cannot attach) */
    if (const char *s = getenv("TITANIA_ABORT_AFTER")) {
        static unsigned secs; secs = (unsigned)atoi(s);
        pthread_t th;
        if (secs) pthread_create(&th, NULL, [](void *) -> void * {
            sleep(secs);
            extern void tt_dump_thread_stacks(void);
            extern void tt_relay_dump_all(int n);
            tt_log("TITANIA_ABORT_AFTER: thread stacks\n");
            tt_dump_thread_stacks();
            if (getenv("TITANIA_RELAY")) tt_relay_dump_all(60);
            sleep(1);
            tt_log("TITANIA_ABORT_AFTER: aborting\n");
            tt_audio_process_exit();
            tt_console_exit();   /* the terminal's mode */
            signal(SIGABRT, SIG_DFL); abort();
        }, NULL);
    }
#if TT_64
    if (tt_eos_teb_arena_reserved) eos_commit_main_teb_peb();
#endif
    /* other processes of this user may read our memory (ReadProcessMemory: crash reporters,
     * debuggers, anti-cheat-free tools), as same-user processes can on Windows; under Yama
     * ptrace_scope 1 that otherwise works only from an ancestor */
    {
        extern bool tt_anticheat_eos_game(void);
        const unsigned long ptracer = tt_anticheat_eos_game() ? (unsigned long)getppid() : (unsigned long)PR_SET_PTRACER_ANY;
        extern int (*tt_unixlib_ntdll_prctl(void))(int, unsigned long, unsigned long, unsigned long, unsigned long);
        if (auto nt_prctl = tt_unixlib_ntdll_prctl())
            nt_prctl(PR_SET_PTRACER, ptracer, 0, 0, 0);
        else
            prctl(PR_SET_PTRACER, ptracer, 0, 0, 0);
    }
    {
        struct sigaction sa_pipe = {};
        sa_pipe.sa_handler = SIG_IGN;
        sigemptyset(&sa_pipe.sa_mask);
        extern bool tt_anticheat_eos_game(void);
        extern int (*tt_unixlib_ntdll_sigaction(void))(int, const struct sigaction *, struct sigaction *);
        auto nt_sa = tt_anticheat_eos_game() ? tt_unixlib_ntdll_sigaction() : nullptr;
        if (nt_sa) nt_sa(SIGPIPE, &sa_pipe, NULL);
        else sigaction(SIGPIPE, &sa_pipe, NULL);   /* a write to a closed pipe or socket fails with an error, as on Windows */
    }
#ifdef __x86_64__
    {
        extern bool tt_anticheat_eos_game(void);
        if (tt_anticheat_eos_game()) {
            /* Match Proton [665]: install a signal altstack on TID==PID right after PRCTL #2 -> SIGPIPE (SIGSYS uses SA_ONSTACK). */
            alignas(16) static unsigned char eos_orig_altstack[64 * 1024];
            stack_t ss = { eos_orig_altstack, 0, sizeof eos_orig_altstack };
            extern int (*tt_unixlib_ntdll_sigaltstack(void))(const stack_t *, stack_t *);
            if (auto nt_alt = tt_unixlib_ntdll_sigaltstack()) nt_alt(&ss, NULL);
            else sigaltstack(&ss, NULL);
        }
    }
#endif
    peb_init();
    tt_spawn_child_init();
    { extern void tt_proclist_handles_ready(void); tt_proclist_handles_ready(); }
    { extern void tt_hbroker_start(void); tt_hbroker_start(); }   /* after the inherited handles took their values */
    if (steam_launcher) {
        char *sargv[2] = { (char *)"C:\\Program Files (x86)\\Steam\\steam.exe", NULL };
        tt_init_environment(1, sargv, exe_path);
        free(tt_argv[0]); tt_argv[0] = strdup("C:\\Program Files (x86)\\Steam\\steam.exe");
        free(tt_cmdline_a); tt_cmdline_a = strdup("\"C:\\Program Files (x86)\\Steam\\steam.exe\"");
        free(tt_cmdline_w); tt_cmdline_w = tt_u2w(tt_cmdline_a, -1);
    } else if (uri_cli_mode) {
        char *uargv[2] = { (char *)"C:\\windows\\system32\\hostopen.exe", NULL };
        tt_init_environment(1, uargv, exe_path);
    } else {
        tt_init_environment(argc - ai, argv + ai, exe_path);
    }
    /* Match GE-Proton: publish early proclist entry + /tmp/eac_wine_pid_* right after PRCTL #2 and
     * tt_init_environment() on TID == PID so the EOS bootstrapper completes its handshake before PRCTL #3. */
    if (!tt_list_imports && !steam_launcher && !uri_cli_mode) {
        extern bool tt_anticheat_eos_game(void);
        extern bool tt_spawn_main_is_suspended(void);
        if (tt_anticheat_eos_game() && !tt_spawn_main_is_suspended()) {
            tt::KeepErrno keep_errno;
            extern void tt_proclist_register_early(const char *unix_exe, const WCHAR *cmdline, DWORD main_tid);
            extern void tt_anticheat_process_start(void);
            tt_proclist_register_early(exe_path, tt_cmdline_w, (DWORD)early);
            tt_anticheat_process_start();
            __atomic_store_n(&ac_process_started, 1, __ATOMIC_RELEASE);
        }
    }
    /* Map KUSER_SHARED_DATA at 0x7FFE0000 after /tmp/eac_wine_pid_* creation (matches Proton L68492 -> L68499). */
    { extern void tt_kuser_init(void); tt_kuser_init(); }
    /* a redistributable's installer (src/redist.cpp sets this for the installers it runs; their children inherit it):
     * the command line the program parses and its temp directories, into the install's log (its stderr) */
    if (const char *rl = getenv("TITANIA_REDIST_CMDLINE_LOG"); rl && !strcmp(rl, "1")) {
        char *t = tt_env_get("TMP"), *t2 = tt_env_get("TEMP"), *cwd = getcwd(nullptr, 0);
        fprintf(stderr, "titania: %s started: command line [%s], TMP=%s, TEMP=%s, directory %s\n", exe_path, tt_cmdline_a ? tt_cmdline_a : "",
                t ? t : "(unset)", t2 ? t2 : "(unset)", cwd ? cwd : "?");
        free(t); free(t2); free(cwd);
    }
    { extern void tt_proton_process_init(void); tt_proton_process_init(); }
    {   /* the process affinity is final now (PROTON_CPU_TOPOLOGY): the CPUs Windows reports, what an unpinned thread runs on */
        extern void tt_affinity_snapshot(void); tt_affinity_snapshot();
        int ncpu = tt_ncpus();
        char n[16]; snprintf(n, sizeof n, "%d", ncpu); if (!tt_spawn_info || spawn_service) tt_env_set("NUMBER_OF_PROCESSORS", n);   /* a child has its parent's block */
        *(ULONG *)(tt_peb + PEB_NumberOfProcessors) = (ULONG)ncpu;
        *(ULONG_PTR *)(tt_peb + PEB_ActiveProcessAffinityMask) = peb_affinity_mask(ncpu);
#if !TT_64
        tt_peb64_store_u32(PEB64_NumberOfProcessors, (ULONG)ncpu);
        tt_peb64_store_u64(PEB64_ActiveProcessAffinityMask, peb_affinity_mask64(ncpu));
#endif
        extern void tt_kuser_sync_cpus(int ncpu);
        tt_kuser_sync_cpus(ncpu);
        extern void tt_spawn_affinity_init(void);
        tt_spawn_affinity_init();
    }
    { extern void tt_syscall_init(const char *exe); tt_syscall_init(exe_path); }   /* after KUSER_SHARED_DATA, before the first Windows thread */
    /* the builtins' system32 files (src/builtin_programs.cpp): ntdll's has the system call stubs, known only now;
     * internal service hosts (TITANIA_SERVICE_LOCKFD) skip redundant cross-arch writes matching prefix_init() */
    { extern void tt_builtin_images_install(const char *prefix); if (tt_prefix && *tt_prefix && !getenv("TITANIA_SERVICE_LOCKFD")) tt_builtin_images_install(tt_prefix); }
    { extern void tt_proton_stage_init(void); tt_proton_stage_init(); }
    /* Detach exe_path off orig_argv_start before waking the main thread so deferred EOS cmdline rewriting
     * never races with readers of exe_path or aliases the overwritten argv buffer. */
    if (proc_argv_buf && proc_argv_span > 0 && exe_path) {
        uintptr_t ep = (uintptr_t)exe_path, lo = (uintptr_t)proc_argv_buf;
        if (ep >= lo && ep - lo < proc_argv_span) {
            if (char *dup = strdup(exe_path)) exe_path = dup;
            else proc_argv_buf = nullptr;
        }
    }
    {
        extern bool tt_anticheat_eos_game(void);
        if (!tt_anticheat_eos_game()) {
            std::string base_arg0 = rewrite_process_cmdline(proc_argv_buf, proc_argv_span);
            if (!base_arg0.empty()) {
                char comm[16];
                snprintf(comm, sizeof comm, "%.15s", base_arg0.c_str());
                prctl(PR_SET_NAME, comm, 0, 0, 0);
            }
        }
    }
    __atomic_store_n(&main_go, 1, __ATOMIC_RELEASE);
    tt_futex_wake(&main_go, 1);
    { extern void tt_anticheat_name_process(const char *exe); tt_anticheat_name_process(exe_path); }   /* EOS Easy Anti-Cheat's game (anticheat.cpp) */
    pthread_join(th, NULL);
    if (main_stk) munmap(main_stk, main_ss + 0x1000u);
    tt_own_exit_claim((uint32_t)exit_status);
    /* (the exe did not load) the process ends as ExitProcess ends it: proclist entry, broker socket and share locks
     * cleaned up, never libc's exit, whose static destructors run under the still running broker and KUSER threads */
    tt_exit_process(exit_status);
}

TT_EXPORTS("kernel32", process, TT_X(CreateThread), TT_X(TitaniaStackCallTest))

/* ntdll bits DXVK & CRTs look up with GetProcAddress */
/* TRUE from the start of ExitProcess's shutdown (Windows' LdrpShutdownInProgress) */
static WINAPI BOOLEAN tt_RtlDllShutdownInProgress(void) { return shutdown_in_progress != 0; }
extern "C" WINAPI uint32_t tt_kuser_period_100ns_ms(void);
/* timer resolution in 100ns units; kuser.cpp honors requests down to 5000 (0.5 ms). */
static WINAPI __attribute__((no_stack_protector)) NTSTATUS tt_NtQueryTimerResolution(ULONG *min, ULONG *max, ULONG *cur)
{
    NTSTATUS pst = STATUS_ACCESS_VIOLATION;
    if (!tt_probe_write_range(min, sizeof(ULONG), &pst) ||
        !tt_probe_write_range(max, sizeof(ULONG), &pst) ||
        !tt_probe_write_range(cur, sizeof(ULONG), &pst))
        return pst;
    ULONG v_min = 156250, v_max = 5000, v_cur = tt_kuser_period_100ns_ms();
    if (!tt_poke_copy(min, &v_min, sizeof v_min) ||
        !tt_poke_copy(max, &v_max, sizeof v_max) ||
        !tt_poke_copy(cur, &v_cur, sizeof v_cur))
        return STATUS_ACCESS_VIOLATION;
    return 0;
}
/* a request drives the KUSER clock period like timeBeginPeriod (misc.cpp), down to 0.5 ms (5000) */
static WINAPI NTSTATUS tt_NtSetTimerResolution(ULONG want, BOOLEAN set, ULONG *cur)
{
    extern LONG tt_timer_resolution_request(ULONG want, bool set);
    extern uint32_t tt_kuser_period_100ns(void);
    NTSTATUS pst = STATUS_ACCESS_VIOLATION;
    if (!tt_probe_write_range(cur, sizeof(ULONG), &pst)) return pst;
    NTSTATUS st = (NTSTATUS)tt_timer_resolution_request(want, set != 0);
    ULONG v_cur = tt_kuser_period_100ns();
    if (!tt_poke_copy(cur, &v_cur, sizeof v_cur)) return STATUS_ACCESS_VIOLATION;
    return st;
}
TT_EXPORTS("ntdll", ntdll_misc, TT_X(RtlUserThreadStart), TT_X(RtlDllShutdownInProgress), TT_X(NtQueryTimerResolution), TT_X(NtSetTimerResolution))

/* TITANIA_DEBUG: catch unmaps (from Titania code: libc's internal ones are not interposed) that
 * would take a live thread's TEB with them (lock-free atomic scan: safe in signal/munmap paths).
 * Hidden visibility keeps munmap out of titania's .dynsym so ntdll.so's munmap@plt binds to libc / hooks. */
extern "C" __attribute__((visibility("hidden"))) int munmap(void *addr, size_t len)
{
    if (__builtin_expect(tt_debug && len, 0)) {
        uintptr_t a = (uintptr_t)addr;
        uintptr_t e = (len > ~(uintptr_t)0 - a) ? ~(uintptr_t)0 : a + len;
        for (live_teb_chunk *c = &live_tebs_head; c; c = __atomic_load_n(&c->next, __ATOMIC_ACQUIRE)) {
            size_t hwm = __atomic_load_n(&c->hwm, __ATOMIC_ACQUIRE);
            if (hwm > LIVE_TEB_CHUNK) hwm = LIVE_TEB_CHUNK;
            for (size_t i = 0; i < hwm; i++) {
                uintptr_t teb = __atomic_load_n(&c->e[i].teb, __ATOMIC_ACQUIRE);
                if (!teb || teb >= e || teb + TEB_SIZE <= a) continue;
                tt_thread *t = __atomic_load_n(&c->e[i].t, __ATOMIC_RELAXED);
                if (t && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) &&
                    __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE) == (uint8_t *)teb) {
                    void *c0 = __builtin_return_address(0);
                    Dl_info di = {};
                    dladdr(c0, &di);
                    tt_log("munmap(%p, %#zx) would unmap the TEB of thread %d; caller %p (%s+%#lx)\n", addr, len,
                           (int)__atomic_load_n(&t->tid, __ATOMIC_RELAXED), c0,
                           di.dli_sname ? di.dli_sname : "titania",
                           (unsigned long)((uint8_t *)c0 - (uint8_t *)(di.dli_sname ? di.dli_saddr : di.dli_fbase)));
                    errno = EINVAL;
                    return -1;
                }
            }
        }
    }
    int r = (int)syscall(SYS_munmap, addr, len);
    if (r == 0) {
        extern void tt_vm_gen_bump(void);
        tt_vm_gen_bump();
    }
    return r;
}
