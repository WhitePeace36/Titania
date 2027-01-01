/*
 * Guards for function-local statics with a dynamic initialiser (Itanium C++ ABI
 * __cxa_guard_acquire/release/abort), used instead of libstdc++'s.
 *
 *  - The compiler checks byte 0 of the 64-bit guard inline (an acquire load); these functions
 *    run only until the static is initialised.
 *  - The 32-bit word at offset 4 is a futex: 0, or the initialising thread's tid with bit 31
 *    set once another thread waits. Waiters sleep on it (private futex) until release/abort.
 *  - A thread that re-enters the initialisation of the same static (the initialiser calls back
 *    into its own function, or a signal handler on that thread needs the static) would wait for
 *    itself forever with libstdc++'s guard. Here it writes a message and aborts.
 *  - Only syscalls (gettid, futex, write): usable from signal handlers and native threads.
 *  - The initialising thread holds a lock others wait for: it is in a no-suspend region from acquire to
 *    release (titania.h), so SuspendThread/TerminateThread never park it there while the suspender (a GC, a
 *    profiler) then needs the same static. A waiter sleeps as a blocked thread (tt_ns_blocked).
 *  - fork() while another thread initialises: the child waits forever on that static (as with libstdc++);
 *    the runtime's fork children only exec.
 * Hidden visibility: the runtime's own statics bind here; host C++ libraries (and libstdc++
 * itself) keep libstdc++'s guards, so no guard object is used by both implementations.
 */
#include <stdint.h>
#include <limits.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include "titania.h"
#include "util/nested_suspend.h"
namespace tt_process { int tt_log_fd(void); }
/* a fatal message: into TITANIA_LOG when set (Steam's logs hold no stderr), else stderr. tt_log_fd only does getenv
 * and open the first time: no locks, no statics with guards (this runs inside static initialisation) */
static void guard_fatal_log(const char *msg, size_t n)
{
    int fd = tt_process::tt_log_fd();
    (void)!write(fd >= 0 ? fd : 2, msg, n);
}

__attribute__((visibility("hidden"))) DWORD tt_self_pid_cache;

namespace {
constexpr uint32_t WAITERS = 0x80000000u;
static __thread uint32_t g_guard_tid __attribute__((tls_model("local-exec")));
static pthread_once_t cxa_atfork_once = PTHREAD_ONCE_INIT;
static void cxa_atfork_child(void)
{
    __atomic_store_n(&tt_self_pid_cache, 0, __ATOMIC_RELAXED);
    g_guard_tid = 0;
}
static void cxa_atfork_reg(void) { pthread_atfork(nullptr, nullptr, cxa_atfork_child); }
__attribute__((constructor)) static void cxa_atfork_init(void) { pthread_once(&cxa_atfork_once, cxa_atfork_reg); }

inline uint8_t *done_byte(void *g) { return (uint8_t *)g; }
inline uint32_t *word(void *g) { return (uint32_t *)g + 1; }
inline uint32_t self_tid()
{
    uint32_t t = g_guard_tid;
    if (__builtin_expect(!t, 0)) g_guard_tid = t = (uint32_t)syscall(SYS_gettid);
    return t;
}
inline void futex_wait(uint32_t *w, uint32_t v) { syscall(SYS_futex, w, FUTEX_WAIT_PRIVATE, v, nullptr, nullptr, 0); }
inline void futex_wake_all(uint32_t *w) { syscall(SYS_futex, w, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0); }
void unlock(void *g)
{
    if (__atomic_exchange_n(word(g), 0u, __ATOMIC_RELEASE) & WAITERS) futex_wake_all(word(g));
}
}

extern "C" {
__attribute__((visibility("hidden"))) int __cxa_guard_acquire(int64_t *guard)
{
    void *g = guard;
    if (__atomic_load_n(done_byte(g), __ATOMIC_ACQUIRE)) return 0;
    uint32_t self = self_tid();
    for (;;) {
        uint32_t cur = 0;
        /* Enter no-suspend before winning the CAS so SuspendThread cannot park the owner while holding the guard. */
        tt_nosuspend_enter();
        if (__atomic_compare_exchange_n(word(g), &cur, self, false, __ATOMIC_ACQUIRE, __ATOMIC_ACQUIRE)) {
            /* another thread may have finished between the check above and the lock */
            if (__atomic_load_n(done_byte(g), __ATOMIC_ACQUIRE)) { unlock(g); tt_nosuspend_leave(); return 0; }
            return 1;   /* left in release/abort */
        }
        tt_nosuspend_leave();
        if ((cur & ~WAITERS) == self) {
            static const char msg[] = "titania: recursive initialisation of a function-local static (it waits for itself)\n";
            guard_fatal_log(msg, sizeof msg - 1);
            abort();
        }
        if (!(cur & WAITERS) && !__atomic_compare_exchange_n(word(g), &cur, cur | WAITERS, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
            continue;   /* the owner finished or another waiter set the bit: look again */
        /* as a contended region mutex (tt_mutex_lock_ns): the wait is a region of its own, so a waiter that
         * holds nothing else is stopped in the kernel and one that holds a region (a mutex, an outer static it
         * initialises) stops only when it leaves that */
        tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
            tt_ns_blocked--;
            tt_nosuspend_leave();
            continue;
        }
        tt_promote_nested_suspend();
        futex_wait(word(g), cur | WAITERS);
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
        if (__atomic_load_n(done_byte(g), __ATOMIC_ACQUIRE)) return 0;
    }
}

__attribute__((visibility("hidden"))) void __cxa_guard_release(int64_t *guard)
{
    __atomic_store_n(done_byte(guard), (uint8_t)1, __ATOMIC_RELEASE);
    unlock(guard);
    tt_nosuspend_leave();
}

/* only an initialiser that throws calls this (never with -fno-exceptions): the next caller retries */
__attribute__((visibility("hidden"))) void __cxa_guard_abort(int64_t *guard) { unlock(guard); tt_nosuspend_leave(); }
}

static_assert(sizeof(pthread_once_t) == sizeof(uint32_t) && PTHREAD_ONCE_INIT == 0, "glibc pthread_once_t layout");

WINAPI int tt_pthread_once_slow(pthread_once_t *o, void (*fn)(void))
{
    for (;;) {
        int st = __atomic_load_n(o, __ATOMIC_ACQUIRE);
        if (st == 2) return 0;
        if (st == 0) {
            /* Enter no-suspend before winning the CAS so SuspendThread cannot park the runner before fn(). */
            tt_nosuspend_enter();
            int zero = 0;
            if (__atomic_compare_exchange_n(o, &zero, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                fn();
                if (__atomic_exchange_n(o, 2, __ATOMIC_RELEASE) == 3) futex_wake_all((uint32_t *)o);
                tt_nosuspend_leave();
                return 0;
            }
            tt_nosuspend_leave();
            continue;
        }
        if (st == 1) {
            if (!__atomic_compare_exchange_n(o, &st, 3, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) continue;
            st = 3;
        }
        tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
            tt_ns_blocked--;
            tt_nosuspend_leave();
            continue;
        }
        tt_promote_nested_suspend();
        futex_wait((uint32_t *)o, (uint32_t)st);
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
    }
}

WINAPI __attribute__((noinline, cold)) DWORD tt_self_pid_slow(void)
{
    pthread_once(&cxa_atfork_once, cxa_atfork_reg);
    DWORD p = (DWORD)getpid();
    __atomic_store_n(&tt_self_pid_cache, p, __ATOMIC_RELEASE);
    return p;
}
