/*
 * KUSER_SHARED_DATA: the read-only page Windows maps at 0x7FFE0000 in every process.
 *
 * Code reads it directly, without calling anything: inlined tick counts and interrupt time,
 * version checks (NtMajorVersion, NtBuildNumber), processor features, the system root.
 * Statically linked runtimes, game engines and protection code do this; without the page
 * such a read faults.
 *
 *  - A memfd is mapped twice: read-only at 0x7FFE0000 for the application, read-write for
 *    the updater, so a stray write faults as on Windows.
 *  - A native updater thread refreshes the clocks at the timer resolution, as the Windows
 *    clock interrupt does. The default is 1 ms, deliberately finer than Windows: there the page's
 *    TickCount (and so GetTickCount) steps by ~15.6 ms at every timer resolution, InterruptTime and
 *    SystemTime by 0.3 to 2 ms, by 1 ms under timeBeginPeriod(1) (recorded on 26100); Wine's wineserver refreshes TickCount on a 16 ms
 *    timeout and at every server wake-up. A game that moves objects by tick deltas then pans in
 *    64 Hz steps at 200 fps. No program can depend on the tick being coarse (Windows only bounds
 *    the resolution from above), so the finer tick is harmless and smoother.
 *    TITANIA_TICK_MS=15.625 (1..15.625) sets the period of Windows' TickCount;
 *    timeBeginPeriod/NtSetTimerResolution can only make it finer than the default. Cost at 1 ms:
 *    ~4 us of CPU per wake-up, 0.4% of one core per process. The thread sleeps until absolute
 *    deadlines on the period grid (no drift from wake-up latency) with 1 us timer slack.
 *  - A program that pauses does not need that. While every one of its threads is in a wait that the clock knows
 *    (util/known_wait.h), and they used less than 0.1 ms of CPU in 15.6 ms, the clock is slow: it ticks at the timer
 *    resolution NtQueryTimerResolution names, 15.625 ms or what it asked for with timeBeginPeriod (bug: every idle
 *    process woke 1000 times a second, ten of them in a session with one program). It never stands still, and the
 *    program does not see the pause: a known wait that ends, a new thread and the first call that reads the page bring
 *    it up to date and make the clock run again (tt_kuser_woke). One thread in any other wait keeps the clock at its
 *    pace, so a wait that is missing there costs wake-ups and never gives a late time (bug: the clock looked at the CPU
 *    time only, and the page was up to 15 ms old after each wait that did not call tt_kuser_woke). The flag for all of
 *    them is tt_kuser_mapped, which the calls that read the page test anyway. A service host runs none of the
 *    program's code: it has no clock (tt_kuser_stop).
 *  - The page serves code that reads 0x7FFE0000 itself, and QueryInterruptTime and
 *    QueryUnbiasedInterruptTime. GetTickCount(64) and timeGetTime do not depend on the updater
 *    being scheduled: they read CLOCK_BOOTTIME through the vDSO (tt_tick_ms), the clock the
 *    page is filled from, so the page trails them by at most one period plus the updater's
 *    wake-up latency and never leads them.
 *  - Suspend: InterruptTime and TickCount count the time the host spent suspended, as Windows'
 *    count sleep and hibernation (CLOCK_BOOTTIME). InterruptTimeBias holds that time
 *    (CLOCK_BOOTTIME - CLOCK_MONOTONIC, at least 0: each tick compares the difference of its two clock
 *    reads with it and asks tt_suspend_bias_ns, the validated cache QPC conversions use, only when that
 *    moved by more than 100 us; so a resume is noticed whatever a clock read costs, and a normal tick makes
 *    no extra clock read), so InterruptTime - InterruptTimeBias is the unbiased interrupt time on CLOCK_MONOTONIC.
 *    TITANIA_TEST_SUSPEND_OFFSET_MS=N simulates N ms of suspend before the process started, N@T one that
 *    ends T ms after the start, -N a CLOCK_BOOTTIME N ms behind CLOCK_MONOTONIC (a time namespace); TITANIA_TEST_SLOW_CLOCK_US=N makes the bias' clock reads take N us;
 *    TITANIA_TEST_NO_TICK_UPDATER=1 starts no updater thread (tests only).
 *  - KSYSTEM_TIME values are written High2Time first, then LowPart and High1Time (one 64-bit
 *    store); readers retry until High1Time == High2Time, and a native 64-bit load of the first
 *    two fields is never torn.
 *  - TickCountMultiplier is 1 << 24, so TickCountQuad is in milliseconds (as Wine does).
 *  - QPC bypass is off: QPC callers go through QueryPerformanceCounter (10 MHz).
 */
#include "titania.h"
#include "util/fd_io.h"
#include "util/secureboot.h"
#include "util/filetime.h"
#include "util/clock_sync.h"
#include "util/file_stamp.h"
#include "util/win_id.h"
#include "util/open_eintr.h"
#include "nt_due.h"
#include "util/muldiv64.h"
#include "util/random.h"
#include "util/readlink_str.h"
#include "fingerprint.h"
#include "util/keep_errno.h"
#include "util/sysv_lock.h"
#include "util/known_wait.h"
#include "util/time64.h"
#include <linux/membarrier.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/resource.h>
#include <linux/futex.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>

static const uintptr_t KUSER = 0x7FFE0000;
static uint8_t *rw;                              /* writable alias of the page */
enum clock_state { CLOCK_NONE, CLOCK_RUNS, CLOCK_SLOW };
static clock_state state;                       /* under update_lock */
bool tt_kuser_mapped;                            /* CLOCK_RUNS: the page is at 0x7FFE0000 and current */
static const uint32_t TICK_US = 15625;          /* the timer resolution while nobody asks for a finer one, and the step of Windows' TickCount */
static volatile uint32_t period_us = TICK_US;   /* timer resolution */
static volatile uint32_t slow_us = TICK_US;     /* the same while the program pauses */
/* TITANIA_TICK_START_MS (tests only): what the tick count is at process start, to reach the 2^32 ms
 * wrap-around without 49.7 days of uptime. Shifts GetTickCount(64), timeGetTime, message times and
 * the page's TickCount and InterruptTime together; QueryPerformanceCounter is not shifted. */
uint64_t tt_tick_offset_100ns;
/* What the updater writes at every tick has cache lines of its own (bug: the lock lay on the line of tt_kuser_mapped and
 * tt_tick_offset_100ns, which every reading of a clock looks at: a cache miss per core and tick) */
static struct alignas(64) {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    uint64_t it_last;
    uint64_t prev_tsc0, prev_boot0_ns, prev_mul_ns;
    uint64_t st_raised;
    uint32_t prev_frac;
} ticking;
static_assert(sizeof ticking % 64 == 0);
static constexpr uint64_t &it_last = ticking.it_last;   /* under update_lock */
static constexpr uint64_t &st_raised = ticking.st_raised;   /* under update_lock: a file's stamp the SystemTime went up to, 0: none */
static uint64_t bias_100ns;                     /* under update_lock */
static uint32_t default_us = 1000;              /* the period while nobody asks for a finer one */
static uint32_t period_wake;                    /* futex: the period changed */
tt_qpc_tsc tt_qpc_tsc_state;                    /* seqlock for leaf ms_abi invariant-TSC QPC */
extern uint64_t tt_qpc_tsc_mono0_ns;
uint64_t tt_qpc_tsc_mono0_ns;                   /* CLOCK_MONOTONIC (ns) at its tsc0, under the same seqlock (tt_awake_fast_100ns, kernel32.cpp) */

static bool tsc_enabled;                        /* invariant TSC + Linux clocksource "tsc" + no test overrides */
static bool tsc_cal_anchored;                   /* bracketed startup baseline acquired */
static uint64_t tsc_cal0, boot_ns_cal0;         /* rolling calibration baseline (CLOCK_BOOTTIME) */
static uint64_t tsc_base_mul_ns, tsc_max_dtsc;  /* calibrated (1e9 << 32) / tsc_hz and validity window */
static uint64_t tsc_max_bracket = 15000;        /* max (t1 - t0) cycles for an un-preempted clock bracket (~4 us) */
static uint32_t tsc_cal_bracket_misses;         /* consecutive startup bracket rejects before relaxing for slow clocksources */
static constexpr uint64_t &tsc_prev_tsc0 = ticking.prev_tsc0, &tsc_prev_boot0_ns = ticking.prev_boot0_ns, &tsc_prev_mul_ns = ticking.prev_mul_ns;
static constexpr uint32_t &tsc_prev_frac = ticking.prev_frac;
static int tsc_refine_stage;                    /* 0: uncalibrated, 1..4: 5ms/50ms/250ms/1s, 4+: rolling 4s NTP tracking */
static bool tsc_unfit;                          /* the counter does not keep time: measured again, or given up, once the kernel's clock is reached */
static bool tsc_test_hold;                      /* tests: every 8th update is interrupted while it writes */
static uint64_t tsc_jump_ns;                    /* CLOCK_BOOTTIME when the counter was last 1 ms or more behind it */

static bool has_invariant_tsc(void)
{
    uint32_t eax, ebx, ecx, edx;
    __asm__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0x80000000u));
    if (eax < 0x80000007u) return false;
    __asm__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0x80000007u));
    return (edx & (1u << 8)) != 0;
}
/* Not with kvm-clock (CLK-1): Linux in a virtual machine takes the counter itself as soon as the virtual processor says that it
 * is invariant. Where Linux stays with kvm-clock the processor does not say so (or Linux has found it unstable): nothing at the
 * start proves that the two keep together, and the guest can move to a computer whose counter runs at another rate. */
static bool clocksource_is_tsc(void)
{
    /* (no stdio: the updater asks under update_lock, and a suspended thread may hold the heap's lock) */
    char buf[32] = "";
    int fd = tt_open_eintr("/sys/devices/system/clocksource/clocksource0/current_clocksource", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    if (tt_read_some_fd(fd, buf, sizeof buf - 1) < 0) buf[0] = 0;
    close(fd);
    return !strcmp(buf, "tsc\n") || !strcmp(buf, "tsc");
}
static pthread_once_t tsc_test_once = PTHREAD_ONCE_INIT;
static char tsc_test_val = 0;
static bool tsc_test_ready = false;
static void tsc_test_init(void)
{
    const char *e = getenv("TITANIA_TEST_TSC_CLOCK");
    __atomic_store_n(&tsc_test_val, e ? e[0] : '0', __ATOMIC_RELAXED);
    __atomic_store_n(&tsc_test_ready, true, __ATOMIC_RELEASE);
}
static __attribute__((noinline, cold)) char tsc_test_slow(void)
{
    pthread_once(&tsc_test_once, tsc_test_init);
    return __atomic_load_n(&tsc_test_val, __ATOMIC_RELAXED);
}
static bool tsc_clock_allowed(void)
{
    /* TITANIA_TEST_TSC_CLOCK=1: tests, on a PC whose Linux has another clocksource (kvm-clock in a virtual machine);
     * =2: only when it is asked for the first time, Linux changes its clocksource then */
    char test = __builtin_expect(__atomic_load_n(&tsc_test_ready, __ATOMIC_ACQUIRE), 1)
                ? __atomic_load_n(&tsc_test_val, __ATOMIC_RELAXED) : tsc_test_slow();
    if (test == '2') { __atomic_store_n(&tsc_test_val, '3', __ATOMIC_RELAXED); return true; }
    return test == '1' || (test != '3' && has_invariant_tsc() && clocksource_is_tsc());
}
static inline uint64_t read_tsc_ordered(void)
{
    uint32_t lo, hi;
    __asm__ volatile("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) : : "memory");
    return ((uint64_t)hi << 32) | lo;
}
/* Sample a Linux clock bracketed by ordered rdtsc reads. Picks the tightest bracket out of up to
 * 6 tries and returns true only if the bracket span is <= max_span (rejecting preempted reads).
 * Returns the trailing rdtsc t1 so boot_ns never runs ahead of the true clock at t1. */
static bool sample_clock_bracketed(clockid_t clk, uint64_t *tsc_out, uint64_t *ns_out, uint64_t max_span)
{
    uint64_t best_span = UINT64_MAX, best_t1 = 0, best_ns = 0;
    for (int i = 0; i < 6; i++) {
        uint64_t t0 = read_tsc_ordered();
        struct timespec ts;
        clock_gettime(clk, &ts);
        uint64_t t1 = read_tsc_ordered();
        uint64_t span = t1 - t0;
        if (span < best_span) {
            best_span = span;
            best_t1 = t1;
            best_ns = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
            if (span <= 2000) break;   /* < ~0.5 us: un-preempted vDSO read */
        }
    }
    if (best_span > max_span) return false;
    *tsc_out = best_t1;
    *ns_out = best_ns;
    return true;
}
extern uint32_t tt_suspend_bias_epoch;
static uint32_t tsc_last_epoch;
static __attribute__((noinline, cold)) void qpc_tsc_calibrate_locked(uint64_t tsc_now, uint64_t boot_ns, uint64_t dns)
{
    uint64_t dtsc = tsc_now - tsc_cal0;
    for (; dns >> 32; dns >>= 1) dtsc >>= 1;   /* (1 in 2^31 at worst; no 128-bit division on i386) */
    uint64_t new_mul = dtsc ? (dns << 32) / dtsc : 0, hz = new_mul ? (1000000000ull << 32) / new_mul : 0;
    if (hz >= 100000000ull && hz <= 20000000000ull) {
        /* Stage 1 allows 0.5% to absorb any stage-0 bracket error without accepting a 1% rate jump;
         * stages 2+ enforce 0.2% to ignore windows spanning a host suspend. */
        uint32_t rem;
        uint64_t tol = tt_div64_32(tsc_base_mul_ns, tsc_refine_stage == 1 ? 200u : 500u, &rem);
        bool sane = !tsc_base_mul_ns || !tsc_refine_stage ||   /* (stage 0 again: the rate was wrong) */
            (new_mul <= tsc_base_mul_ns + tol &&
             tsc_base_mul_ns <= new_mul + tol);
        if (sane) {
            tsc_base_mul_ns = new_mul;
            uint64_t win_ms = (uint64_t)(default_us / 1000u) * 4u;
            if (win_ms < 100) win_ms = 100;
            if (win_ms > 2000) win_ms = 2000;
            tsc_max_dtsc = tt_div64_32(hz, 1000u, &rem) * win_ms;
            if (tsc_max_dtsc > UINT32_MAX) tsc_max_dtsc = UINT32_MAX;   /* the readers multiply 32 bits */
            uint64_t br = tt_div64_32(hz, 100000u, &rem);   /* ~10 us bracket budget */
            tsc_max_bracket = br < 4000 ? 4000 : br;
            if (tsc_refine_stage < 4) tsc_refine_stage++;
            else { tsc_cal0 = tsc_now; boot_ns_cal0 = boot_ns; }
            return;
        }
    }
    /* Rejected window (suspend or transient spike): re-anchor without advancing tsc_refine_stage
     * so stages 1..4 are never permanently locked out by a noisy initial measurement. */
    tsc_cal0 = tsc_now;
    boot_ns_cal0 = boot_ns;
}
static uint64_t qpc_tsc_update_locked(uint64_t tsc_now, uint64_t boot_ns, uint32_t ep0)
{
    if (!tsc_enabled || __atomic_load_n(&tt_suspend_test_ms, __ATOMIC_RELAXED)) return boot_ns;
    if (!tsc_cal_anchored) {
        tsc_cal0 = tsc_now;
        boot_ns_cal0 = boot_ns;
        tsc_cal_anchored = true;
        return boot_ns;
    }
    /* Calibrate directly against CLOCK_BOOTTIME (the same domain QPC anchors to) so NTP-slewed
     * CLOCK_BOOTTIME never fights a frozen CLOCK_MONOTONIC_RAW rate. Stages 0..3 converge quickly
     * over the first 1 s; thereafter a rolling 4 s window tracks slow NTP frequency changes. */
    static const uint64_t stage_ns[4] = { 5000000ull, 50000000ull, 250000000ull, 1000000000ull };
    uint64_t target_dns = tsc_refine_stage < 4 ? stage_ns[tsc_refine_stage] : 4000000000ull;
    if (boot_ns > boot_ns_cal0 && tsc_now > tsc_cal0) {
        uint64_t dns = boot_ns - boot_ns_cal0;
        if (__builtin_expect(dns >= target_dns, 0))
            qpc_tsc_calibrate_locked(tsc_now, boot_ns, dns);
    }
    if (!tsc_base_mul_ns) return boot_ns;
    uint64_t new_boot0_ns = boot_ns;
    uint32_t new_frac = 0;
    uint64_t cur_mul_ns = tsc_base_mul_ns;
    bool continuous = false;
    bool invalidated = tsc_prev_mul_ns &&
        (!__atomic_load_n(&tt_qpc_tsc_state.ready, __ATOMIC_ACQUIRE) || ep0 != tsc_last_epoch);
    if (invalidated) {
        /* Host resume (invalidated by suspend_bias_refresh, including 0.5-10 ms micro-suspends):
         * snap to CLOCK_BOOTTIME immediately and re-anchor frequency calibration cleanly. */
        tsc_cal0 = tsc_now;
        boot_ns_cal0 = boot_ns;
    } else if (tsc_prev_mul_ns && tsc_now >= tsc_prev_tsc0) {
        uint64_t dtsc = tsc_now - tsc_prev_tsc0;
        if (dtsc <= tsc_max_dtsc) {
            /* Exact sub-nanosecond accumulator: zero systematic rounding bias across 1 ms ticks. */
            uint32_t pred_frac = tsc_prev_frac;
            uint64_t pred_ns = tsc_prev_boot0_ns + tt_mul_q32(dtsc, tsc_prev_mul_ns, &pred_frac);
            int64_t err_ns = (boot_ns >= pred_ns)
                ? (boot_ns - pred_ns > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)(boot_ns - pred_ns))
                : -(pred_ns - boot_ns > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)(pred_ns - boot_ns));
            /* 1 ms off although it was steered every ms (the two are read within 10 us of each other): ahead, or behind again
             * within 5 s, the rate is wrong. (Once behind: a suspend that nobody has noticed yet.) Bug: one more than 0.2 %
             * off was never corrected, QPC ran away for good. */
            if (err_ns >= 1000000) {
                if (tsc_jump_ns && boot_ns - tsc_jump_ns < 5000000000) tsc_unfit = true;
                tsc_jump_ns = boot_ns;
            } else if (err_ns <= -1000000) tsc_unfit = true;
            bool again = false;
            if (tsc_unfit && err_ns >= 0) {   /* and the kernel's clock is reached: it is not behind what was read before */
                tsc_unfit = false;
                again = tsc_clock_allowed();
                if (again) tsc_refine_stage = 0;   /* Linux still keeps time with the counter, a time service corrects its clock, by up
                                                    * to 8 %: from here on the rate is measured again, in 5 ms */
                else {
                    /* Linux has found it unstable: the kernel's clock from now on. No reader, however long it was
                     * interrupted after its look at `ready`, takes the old numbers any more */
                    uint32_t s = __atomic_load_n(&tt_qpc_tsc_state.seq, __ATOMIC_RELAXED);
                    __atomic_store_n(&tt_qpc_tsc_state.seq, s + 1, __ATOMIC_RELAXED);
                    __atomic_thread_fence(__ATOMIC_RELEASE);
                    __atomic_store_n(&tt_qpc_tsc_state.max_dtsc, 0, __ATOMIC_RELAXED);
                    __atomic_store_n(&tt_qpc_tsc_state.seq, s + 2, __ATOMIC_RELEASE);
                    __atomic_store_n(&tt_qpc_tsc_state.ready, 0, __ATOMIC_RELEASE);
                    tsc_enabled = false;
                    TT_TRACE("the time stamp counter does not keep time, back to the kernel's clock\n");
                    return boot_ns;
                }
            }
            if (again || err_ns >= 1000000) {
                /* Forward jump (host suspend/resume): follow CLOCK_BOOTTIME immediately
                 * and re-anchor frequency calibration cleanly. */
                new_boot0_ns = boot_ns;
                new_frac = 0;
                tsc_cal0 = tsc_now;
                boot_ns_cal0 = boot_ns;
            } else {
                /* Continuous phase: never step backwards and never snap forward under load/bracket
                 * jitter; apply gentle NTP-bounded proportional frequency discipline (max +-500 ppm). */
                new_boot0_ns = pred_ns;
                new_frac = pred_frac;
                continuous = true;
                int32_t ppm = err_ns >= 100000 ? 500 : (err_ns <= -100000 ? -500 : (int32_t)err_ns / 200);   /* ~200 ms convergence time constant */
                uint32_t prem;
                uint64_t delta = tt_div64_32(tsc_base_mul_ns * (uint32_t)(ppm < 0 ? -ppm : ppm), 1000000u, &prem);   /* (the product: below 2^45) */
                cur_mul_ns = ppm < 0 ? tsc_base_mul_ns - delta : tsc_base_mul_ns + delta;
                if (tsc_unfit) cur_mul_ns = tsc_base_mul_ns / 2;   /* ahead: slower, 2 ms for each, until the exact clock is there; never back */
            }
        }
    }
    static int64_t asleep_ns;   /* constant from one resume to the next; a resume just found here clears `ready` until the next tick */
    if (!continuous) asleep_ns = tt_suspend_bias_ns();
    uint32_t s = __atomic_load_n(&tt_qpc_tsc_state.seq, __ATOMIC_RELAXED);
    __atomic_store_n(&tt_qpc_tsc_state.seq, s + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    if (__builtin_expect(tsc_test_hold, 0) && !(s & 14)) usleep(300);
    if (continuous) {
        /* The new rate starts at a TSC read once the odd seq is visible: a reader that still got the old parameters
         * read its TSC before that, so it got at most this anchor's value, which the new parameters start from.
         * Anchored at the sample (taken before, the updater maybe preempted since) a slower new rate gave a later
         * reader on another thread less than an earlier one got (QPC is monotonic across threads on Windows). */
        uint32_t lo, hi;
        __asm__ volatile("mfence\n\tlfence\n\trdtsc" : "=a"(lo), "=d"(hi) : : "memory");
        uint64_t tsc_pub = ((uint64_t)hi << 32) | lo;
        if (tsc_pub < tsc_now) tsc_pub = tsc_now;   /* (migrated to a CPU whose TSC lags) */
        new_frac = tsc_prev_frac;
        new_boot0_ns = tsc_prev_boot0_ns + tt_mul_q32(tsc_pub - tsc_prev_tsc0, tsc_prev_mul_ns, &new_frac);
        tsc_now = tsc_pub;
    }
    tsc_prev_tsc0 = tsc_now;
    tsc_prev_boot0_ns = new_boot0_ns;
    tsc_prev_mul_ns = cur_mul_ns;
    tsc_prev_frac = new_frac;
    __atomic_store_n(&tt_qpc_tsc_state.tsc0, tsc_now, __ATOMIC_RELAXED);
    __atomic_store_n(&tt_qpc_tsc_state.boot0_ns, new_boot0_ns, __ATOMIC_RELAXED);
    __atomic_store_n(&tt_qpc_tsc_mono0_ns, new_boot0_ns - (uint64_t)asleep_ns, __ATOMIC_RELAXED);
    __atomic_store_n(&tt_qpc_tsc_state.mul_ns, cur_mul_ns, __ATOMIC_RELAXED);
    __atomic_store_n(&tt_qpc_tsc_state.max_dtsc, tsc_max_dtsc, __ATOMIC_RELAXED);
    __atomic_store_n(&tt_qpc_tsc_state.seq, s + 2, __ATOMIC_RELEASE);
    /* Only re-arm ready=1 if no concurrent suspend_bias_refresh bumped the epoch while sampling. */
    if (__atomic_load_n(&tt_suspend_bias_epoch, __ATOMIC_ACQUIRE) == ep0) {
        tsc_last_epoch = ep0;
        __atomic_store_n(&tt_qpc_tsc_state.ready, 1, __ATOMIC_RELEASE);
    }
    return new_boot0_ns;
}

template <typename T> static void put(size_t off, T v) { memcpy(rw + off, &v, sizeof v); }
/* KSYSTEM_TIME { LowPart, High1Time, High2Time }: High2Time, then LowPart and High1Time in one 64-bit
 * store. A reader using the retry protocol sees High1Time != High2Time while a write is under way; a
 * native reader that loads the first eight bytes at once (x64 code does, for InterruptTime, SystemTime
 * and TickCountQuad) gets the old or the new value, never the new LowPart with the old High1Time, which
 * at the carry out of LowPart would be 2^32 too small. */
typedef uint64_t __attribute__((aligned(4))) tt_u64_a4;
static void ks_store(volatile uint32_t *k, uint64_t v)
{
    __atomic_store_n(&k[2], (uint32_t)(v >> 32), __ATOMIC_RELEASE);
    __atomic_store_n((volatile tt_u64_a4 *)k, v, __ATOMIC_RELEASE);
}
static void ks_write(size_t off, uint64_t v) { ks_store((volatile uint32_t *)(rw + off), v); }
/* SystemTime is the time of the kernel's last tick: it stamps a file with nothing earlier, so what a program makes after it
 * has read the page is never older than that (bug: the exact clock; a file made right afterwards was up to a tick older).
 * The stamp can be later, up to the exact time: util/file_stamp.h.
 * With ticks longer than 1 ms (HZ below 1000) that time would be older than Windows' ever is, 2 ms: the exact clock there.
 * shortcut: files can still be up to a tick older on such a kernel, until it stamps them with a finer clock itself */
static pthread_once_t tick_100ns_once = PTHREAD_ONCE_INIT;
static uint32_t tick_100ns_val = 0;
static bool tick_100ns_ready = false;
static void tick_100ns_init(void)
{
    struct timespec r;
    tick_100ns_val = !clock_getres(CLOCK_REALTIME_COARSE, &r) && !r.tv_sec && r.tv_nsec <= 1000000 ? (uint32_t)(r.tv_nsec + 99) / 100 : 0;
    __atomic_store_n(&tick_100ns_ready, true, __ATOMIC_RELEASE);
}
static __attribute__((noinline, cold)) uint64_t tick_100ns_slow(void)
{
    pthread_once(&tick_100ns_once, tick_100ns_init);
    return tick_100ns_val;
}
static inline uint64_t tick_100ns(void)   /* the kernel's tick, 0: the exact clock is used */
{
    return __builtin_expect(__atomic_load_n(&tick_100ns_ready, __ATOMIC_ACQUIRE), 1)
           ? tick_100ns_val : tick_100ns_slow();
}
static uint64_t coarse_filetime_now(void)
{
    struct timespec ts = {};
    clock_gettime(tick_100ns() ? CLOCK_REALTIME_COARSE : CLOCK_REALTIME, &ts);
    return tt_unix_timespec_to_ft100(ts);
}
/* Smooth 1 ns CLOCK_REALTIME shifted back by 2 * tick (2 ms on HZ=1000) so it stays <= Linux's
 * CLOCK_REALTIME_COARSE jiffy floor (preserving the file-stamp invariant without 0 ms / 2 ms beat jitter). */
static uint64_t filetime_now(void)
{
    uint64_t now = tt_now_ft100();
    uint64_t lag = tick_100ns() * 2u;
    return now > lag ? now - lag : 0;
}
/* two writers (the updater, a timeBeginPeriod caller): the clocks are read and written under one lock,
 * so the page never steps backwards and a KSYSTEM_TIME is never a mix of two writes */
static constexpr pthread_mutex_t &update_lock = ticking.lock;
uint32_t tt_kuser_bias_seq;                     /* odd: the page's bias and InterruptTime do not belong together (under update_lock) */
uint64_t tt_kuser_resume_unbiased;
static uint64_t tz_updated;                     /* InterruptTime of the last TimeZoneBias refresh */
static uint32_t tz_changes;                     /* tt_zone_changes then */
static uint64_t tz_bias;                        /* last TimeZoneBias written to 0x020 */
static uint32_t tz_id;                          /* last TimeZoneId written to 0x240 */
extern uint32_t tt_zone_changes; bool tt_zone_news(void); void tt_zone_look(void); void tt_host_zone_look(void);   /* kernel32.cpp */
/* by_program: a thread of the program whose wait ended: the updater, woken next, looks at the time zone (glibc asks
 * the file system for it) */
static void update_clocks_locked(bool by_program)
{
    /* the bias of this tick's InterruptTime. The tick's two reads give it - ub, the suspended time give or take
     * the time between them: a normal tick reads no other clock. Only when that moved by more than 100 us (a
     * resume, or a preemption between the reads) is the bias asked for, from the cache every QPC conversion
     * validates (tt_suspend_bias_ns: a resume is noticed whatever a clock read costs; it measures again only
     * when the cache disagrees with the clocks). Bugs: the check needed two MONOTONIC/BOOTTIME/MONOTONIC
     * readings within 200 ns each, which a clocksource that is a system call never delivers (the bias then
     * kept its value of before the suspend for good), and made up to 78 clock reads every tick there. */
    uint64_t it = 0;
    if (tsc_enabled && !__atomic_load_n(&tt_suspend_test_ms, __ATOMIC_RELAXED)) {
        uint32_t ep0 = __atomic_load_n(&tt_suspend_bias_epoch, __ATOMIC_ACQUIRE);
        uint64_t tsc_sample = 0, boot_ns = 0;
        if (sample_clock_bracketed(CLOCK_BOOTTIME, &tsc_sample, &boot_ns, tsc_max_bracket)) {
            tsc_cal_bracket_misses = 0;
            uint64_t pub_ns = qpc_tsc_update_locked(tsc_sample, boot_ns, ep0);
            uint32_t rem;
            it = tt_div64_32(pub_ns, 100u, &rem) + tt_tick_offset_100ns;
        } else {
            if (!tsc_base_mul_ns && ++tsc_cal_bracket_misses >= 8 && tsc_max_bracket < 50000)
                tsc_max_bracket = 50000;
            it = tt_interrupt_time_precise_100ns();   /* (QPC's clock, too: CLOCK_BOOTTIME itself can be a little ahead of it) */
        }
    } else {
        it = tt_tick_100ns();
    }
    uint64_t ub = tt_unbiased_100ns();
    uint64_t est = it > ub ? it - ub : 0;
    if (est > bias_100ns + 1000 || est + 1000 < bias_100ns) {
        int64_t bias = tt_suspend_bias_ns();
        uint32_t brem;
        uint64_t b100 = bias > 0 ? tt_div64_32((uint64_t)bias, 100u, &brem) : 0;   /* the page's bias is unsigned (a time namespace may make it negative) */
        if (b100 != bias_100ns) {   /* resumed */
            /* until this tick's InterruptTime is stored too, our readers get the last tick's unbiased time */
            __atomic_store_n(&tt_kuser_resume_unbiased, it_last > bias_100ns ? it_last - bias_100ns : 0, __ATOMIC_RELAXED);
            __atomic_store_n(&tt_kuser_bias_seq, tt_kuser_bias_seq + 1, __ATOMIC_SEQ_CST);
            bias_100ns = b100;
            __atomic_store_n((uint64_t *)(rw + 0x3B0), bias_100ns, __ATOMIC_RELEASE);   /* InterruptTimeBias, right before InterruptTime */
        }
    }
    if (it < it_last) it = it_last;
    it_last = it;
    bool tz = !by_program && (!tz_updated || it - tz_updated >= 10000000 ||   /* once a second, whatever the period */
                              tz_changes != __atomic_load_n(&tt_zone_changes, __ATOMIC_ACQUIRE) || tt_zone_news());
    ks_write(0x008, it);                            /* InterruptTime */
    if (tt_kuser_bias_seq & 1) __atomic_store_n(&tt_kuser_bias_seq, tt_kuser_bias_seq + 1, __ATOMIC_RELEASE);
    uint64_t st = filetime_now();
    if (__builtin_expect(st < st_raised, 0)) {      /* a file's stamp is ahead of the tick: no way back, unless the clock was set back */
        if (st_raised <= tt_now_ft100()) st = st_raised;
        else st_raised = 0;
    }
    ks_write(0x014, st);                            /* SystemTime */
    uint32_t mrem;
    uint64_t ms = tt_div64_32(it, 10000u, &mrem);
    __atomic_store_n((uint32_t *)(rw + 0x000), (uint32_t)ms, __ATOMIC_RELEASE);   /* TickCountLowDeprecated */
    ks_write(0x320, ms);                            /* TickCount / TickCountQuad */
    if (tz) {
        tt_zone_look(); tt_host_zone_look();
        uint32_t new_changes = __atomic_load_n(&tt_zone_changes, __ATOMIC_ACQUIRE);
        uint64_t new_bias = (uint64_t)(-(int64_t)tt_local_offset(time(NULL)) * 10000000);
        extern DWORD tt_tz_id_now(void);   /* kernel32.cpp */
        uint32_t new_id = tt_tz_id_now();
        ks_write(0x020, new_bias);   /* TimeZoneBias: UTC - local */
        __atomic_store_n((uint32_t *)(rw + 0x240), new_id, __ATOMIC_RELEASE);   /* TimeZoneId */
        uint32_t stamp = __atomic_load_n((uint32_t *)(rw + 0x25C), __ATOMIC_RELAXED);
        if (!tz_updated) {
            if (!stamp) __atomic_store_n((uint32_t *)(rw + 0x25C), 1u, __ATOMIC_RELEASE);   /* TimeZoneBiasStamp */
        } else if (new_bias != tz_bias || new_id != tz_id || new_changes != tz_changes) {
            uint32_t next = stamp + 1u;
            if (!next) next = 1u;
            __atomic_store_n((uint32_t *)(rw + 0x25C), next, __ATOMIC_RELEASE);   /* TimeZoneBiasStamp */
        }
        tz_bias = new_bias;
        tz_id = new_id;
        tz_changes = new_changes;
        tz_updated = it;
    }
}

static void update_clocks(void) { tt::SysvScopedLock l(update_lock); update_clocks_locked(false); }
/* this process changed the zone: the page has it when the call returns */
void tt_kuser_zone_changed(void) { tt::SysvScopedLock l(update_lock); if (rw) update_clocks_locked(false); }
static void set_state_locked(clock_state s) { __atomic_store_n(&state, s, __ATOMIC_RELEASE); __atomic_store_n(&tt_kuser_mapped, s == CLOCK_RUNS, __ATOMIC_RELEASE); }
static void kick(void)   /* the updater looks at the state and the periods again */
{
    tt::KeepErrno ke;
    __atomic_add_fetch(&period_wake, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, &period_wake, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
}
/* The program runs (again): a slow clock's page is brought up to date first. false: nobody keeps the page's clocks */
static WINAPI __attribute__((noinline, cold)) bool resume_clock(void)
{
    const int e = errno;
    bool was_slow, kept;
    {
        tt::SysvScopedLock l(update_lock);
        was_slow = state == CLOCK_SLOW;
        kept = state != CLOCK_NONE;
        if (was_slow) { update_clocks_locked(true); set_state_locked(CLOCK_RUNS); }
    }
    if (was_slow) kick();
    errno = e;
    return kept;
}
/* never a reading of the clock itself while the page is kept: the next one, from the page, could be earlier */
WINAPI __attribute__((cold)) uint64_t tt_kuser_interrupt_time_fallback(void) { return resume_clock() ? tt_kuser_interrupt_time() : tt_interrupt_time_precise_100ns(); }
WINAPI __attribute__((cold)) uint64_t tt_kuser_system_time_fallback(void) { return resume_clock() ? tt_kuser_system_time() : coarse_filetime_now(); }
WINAPI __attribute__((cold)) uint64_t tt_kuser_unbiased_time_fallback(void) { return resume_clock() ? tt_kuser_unbiased_time() : tt_unbiased_interrupt_time_precise_100ns(); }
void tt_kuser_woke(void) { if (__atomic_load_n(&state, __ATOMIC_ACQUIRE) == CLOCK_SLOW) resume_clock(); }
/* syscall(2) for a futex wait of a program's thread (frame_trace.h tt_wait_syscall) */
long tt_kuser_wait(long nr, long a, long b, long c, long d, long e, long f)
{
    tt_known_wait known;
    return syscall(nr, a, b, c, d, e, f);
}
/* a service host (services.exe, svchost.exe, the session's explorer.exe): no code of the program's reads the page */
void tt_kuser_stop(void)
{
    { tt::SysvScopedLock l(update_lock); set_state_locked(CLOCK_NONE); }
    kick();
}
/* The page's SystemTime goes up to t, a time that is over: the next reading is not before it */
static void raise_system_time(uint64_t t)
{
    if (!rw) return;
    tt::SysvScopedLock l(update_lock);
    if (t > tt_ksystem_time((const volatile uint32_t *)(rw + 0x014))) { st_raised = t; ks_write(0x014, t); }
}
/* t, the stamp of a file, is after the page's SystemTime (util/file_stamp.h). One after the exact time was set by hand, or
 * by another computer: not ours to follow */
__attribute__((noinline, cold)) void tt_kuser_stamp_ahead(uint64_t t) { if (t <= tt_now_ft100()) raise_system_time(t); }
/* No file made from now on is older than ft, a time that is over: Linux (6.13 and newer) stamps none before the last exact
 * stamp it gave, and gives an exact one when the last was looked at and is of the same tick. false: it does not */
static int stamp_fd = -2;
static __attribute__((noinline, cold)) bool files_reach(uint64_t ft)
{
    tt::KeepErrno ke;
    int fd = __atomic_load_n(&stamp_fd, __ATOMIC_ACQUIRE);
    if (__builtin_expect(fd == -2, 0)) {
        tt_nosuspend_enter();
        int nfd = memfd_create("titania-stamp", MFD_CLOEXEC);
        int exp = -2;
        if (!__atomic_compare_exchange_n(&stamp_fd, &exp, nfd >= 0 ? nfd : -1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            if (nfd >= 0) close(nfd);
            fd = exp;
        } else {
            fd = nfd >= 0 ? nfd : -1;
        }
        tt_nosuspend_leave();
    }
    if (fd < 0) return false;
    struct stat s;
    for (int i = 0; i < 4 && !fchmod(fd, 0600) && !fstat(fd, &s); i++) if (tt_unix_timespec_to_ft100(s.st_ctim) >= ft) return true;
    return false;
}
/* How long (100 ns) until the SystemTime a program reads is at the absolute due time ft; 0: it is. Windows signals a timer
 * and ends a wait in the tick that reaches the due time, so the program never reads an earlier one afterwards (recorded: 0 of
 * 1800), and no file is older (0 of 200). Bugs: the exact clock decided, and the page was up to a few ms behind it; then every
 * wait took until the kernel's next tick was shown, 1.3 ms, now only where files would be older. */
static __attribute__((noinline, cold)) uint64_t kuser_until_100ns_slow_sysv(uint64_t ft)
{
    uint64_t now = tt_now_ft100();
    if (now < ft) return ft - now;
    if (tt_kuser_system_time() >= ft) return 0;
    uint64_t t = coarse_filetime_now(), tick = tick_100ns();
    raise_system_time(t < ft && files_reach(ft) ? ft : t);
    if (tt_kuser_system_time() >= ft) return 0;
    if (!tick || t >= ft) return ft > t ? ft - t : 1;
    /* The kernel's clock goes on in whole ticks and shows one up to a whole tick after its own time, always about as late: every
     * look narrows that down. 50 us for the tick to be served. Bug: a look every 50 us, 11 for each wait */
    static uint32_t shown_late;
    uint64_t off = now > t ? now - t : 0, late = __atomic_load_n(&shown_late, __ATOMIC_RELAXED), least = tick / 3;
    if (off < 2 * tick && (off < late || off > late + tick)) {   /* (more: interrupted between the two clocks) */
        late = off < late ? off : off - tick;
        __atomic_store_n(&shown_late, (uint32_t)late, __ATOMIC_RELAXED);
    }
    uint64_t at = t + (ft - t + tick - 1) / tick * tick + late + 500;
    return at > now + least ? at - now : least;
}
static inline uint64_t kuser_until_100ns_sysv(uint64_t ft)
{
    if (__builtin_expect(tt_kuser_system_time() >= ft, 1)) return 0;
    return kuser_until_100ns_slow_sysv(ft);
}
static WINAPI __attribute__((noinline, cold)) uint64_t kuser_until_100ns_slow_ms(uint64_t ft)
{
    return kuser_until_100ns_slow_sysv(ft);
}
WINAPI __attribute__((noinline, no_stack_protector)) uint64_t tt_kuser_until_100ns(uint64_t ft)
{
    if (__builtin_expect(tt_kuser_system_time() >= ft, 1)) return 0;
    return kuser_until_100ns_slow_ms(ft);
}
/* A wait with the absolute timeout ft is over: until the SystemTime is there. (Longer than a tick or two: the clock was set
 * back meanwhile; the wait ends all the same, its timeout is converted once) */
static WINAPI __attribute__((noinline, cold)) void kuser_reach_slow_ms(int64_t ft)
{
    tt::KeepErrno ke;
    for (uint64_t left; (left = kuser_until_100ns_sysv((uint64_t)ft)) && left <= 100000;) {
        struct timespec d = { 0, (long)left * 100 };
        clock_nanosleep(CLOCK_MONOTONIC, 0, &d, nullptr);
    }
}
WINAPI __attribute__((noinline, no_stack_protector)) void tt_kuser_reach(int64_t ft)
{
    if (__builtin_expect(tt_kuser_system_time() >= (uint64_t)ft, 1)) return;
    kuser_reach_slow_ms(ft);
}

/* each thread of the program is in a wait that calls tt_kuser_woke when it ends, or has ended (one that TerminateThread
 * stopped stays in the list, unmarked. Bug: the clock never slowed down again) */
static bool all_wait(void)
{
    if (pthread_rwlock_tryrdlock(&tt_threads_lock)) return false;   /* (who holds it may wait for update_lock) */
    bool all = true;
    for (tt_thread *t = tt_threads; t && all; t = t->next) all = __atomic_load_n(tt_wait_mark(t), __ATOMIC_ACQUIRE) || __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE);
    pthread_rwlock_unlock(&tt_threads_lock);
    return all;
}
/* A thread whose wait ends clears its mark, then looks at tt_kuser_mapped, without a barrier in between; here the flag
 * is written, then the marks are read. The barrier for both sides is membarrier: either the thread sees the flag, or its
 * cleared mark is seen here. A new thread is in the list, unmarked, before it looks (tt_thread_list_add). */
static void slow_down(void)
{
    if (!all_wait()) return;
    tt::SysvScopedLock l(update_lock);
    if (state != CLOCK_RUNS || slow_us <= period_us) return;
    set_state_locked(CLOCK_SLOW);
    if (syscall(SYS_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0) || !all_wait()) set_state_locked(CLOCK_RUNS);
}
static int64_t cpu_ns(clockid_t id) { struct timespec ts = {}; clock_gettime(id, &ts); return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec; }
extern bool tt_tp_starved;   /* threadpool.cpp */
void tt_tp_tick(void);
extern bool tt_apc_late;     /* process_suspend.cpp */
void tt_special_apc_tick(void);
/* our own threads (known_wait.h tt_own_thread), and their CPU time: sound that plays does not mean that the program runs.
 * One without a place counts as the program's here: the clock runs on */
static pid_t own_tids[16];
void tt_kuser_own_thread(bool begins)
{
    const pid_t self = tt_process::bound_thread->tid;
    for (pid_t &t : own_tids) {
        pid_t was = begins ? 0 : self;
        if (__atomic_compare_exchange_n(&t, &was, begins ? self : 0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return;
    }
}
static int64_t own_cpu_ns(void)
{
    int64_t ns = 0;
    for (const pid_t &t : own_tids)
        if (pid_t tid = __atomic_load_n(&t, __ATOMIC_ACQUIRE)) ns += cpu_ns((clockid_t)(~(unsigned)tid << 3 | 6));   /* (the kernel's number for a thread's CPU clock; 0: it was terminated) */
    return ns;
}
static void *updater(void *)
{
    extern bool tt_anticheat_eos_process(void);
    if (tt_anticheat_eos_process() || getenv("EAC_LAUNCHERDIR")) {
        syscall(SYS_prctl, PR_SET_NAME, "tt-kuser", 0, 0, 0);
        syscall(SYS_prctl, PR_SET_TIMERSLACK, 1000UL, 0, 0, 0);   /* 1 us: ticks land on time */
    } else {
        pthread_setname_np(pthread_self(), "tt-kuser");
        prctl(PR_SET_TIMERSLACK, 1000UL, 0, 0, 0);   /* 1 us: ticks land on time */
    }
    syscall(SYS_membarrier, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0);   /* (refused: the clock never slows down) */
    const uint64_t LOOK = (uint64_t)TICK_US * 1000;
    uint64_t look = tt_monotonic_100ns() * 100 + LOOK;   /* when to ask next whether the program pauses */
    int64_t used = 0, own_used = 0;                      /* the CPU time of its threads and of ours at the last look */
    for (;;) {
        uint32_t seen = __atomic_load_n(&period_wake, __ATOMIC_ACQUIRE);
        clock_state st = __atomic_load_n(&state, __ATOMIC_ACQUIRE);
        if (st == CLOCK_NONE) return nullptr;
        /* the next point on the period grid of CLOCK_MONOTONIC: late wake-ups do not accumulate */
        uint32_t cur_us = __atomic_load_n(st == CLOCK_SLOW ? &slow_us : &period_us, __ATOMIC_ACQUIRE);
        uint32_t per = cur_us * 1000u;
        uint64_t now = tt_monotonic_100ns() * 100;
        uint32_t prem, nsec;
        uint64_t next = (tt_div64_32(now, per, &prem) + 1) * (uint64_t)per;
        uint64_t sec = tt_div64_32(next, 1000000000u, &nsec);
        struct timespec abs = { (time_t)sec, (long)nsec };
        syscall(SYS_futex, &period_wake, FUTEX_WAIT_BITSET_PRIVATE, seen, &abs, NULL, FUTEX_BITSET_MATCH_ANY);
        update_clocks();
        if (__builtin_expect(__atomic_load_n(&tt_tp_starved, __ATOMIC_ACQUIRE), 0)) tt_tp_tick();   /* (the pool can make no thread: this one is there and awake) */
        if (__builtin_expect(__atomic_load_n(&tt_apc_late, __ATOMIC_ACQUIRE), 0)) tt_special_apc_tick();
        if (__atomic_load_n(&period_wake, __ATOMIC_ACQUIRE) != seen) { look = tt_monotonic_100ns() * 100 + LOOK; continue; }   /* the program runs */
        if (st == CLOCK_RUNS && next < look) continue;
        look = next + LOOK;
        /* a thread that wakes once uses some 10 us, an interrupt between the two readings adds up to 30 us. (The kernel
         * counts a running thread's time at its own ticks, 10 ms apart at worst: no shorter windows) */
        int64_t cpu = cpu_ns(CLOCK_PROCESS_CPUTIME_ID) - cpu_ns(CLOCK_THREAD_CPUTIME_ID), own = own_cpu_ns();
        bool pauses = cpu - used - std::max<int64_t>(own - own_used, 0) < 100000;   /* (below 0: one of ours has ended) */
        used = cpu; own_used = own;
        if (st == CLOCK_RUNS) { if (pauses) slow_down(); }
        else if (!pauses || !all_wait()) resume_clock();   /* (a thread that left its wait in no regular way) */
    }
}

/* winmm timeBeginPeriod/timeEndPeriod and NtSetTimerResolution: the clocks in the page tick at
 * the finest period asked for (0: none), down to 500 us (0.5 ms), never coarser than the default */
void tt_kuser_set_period_us(uint32_t req_us)
{
    uint32_t slow = req_us && req_us < TICK_US ? (req_us < 500u ? 500u : req_us) : TICK_US;
    uint32_t us = slow > default_us ? default_us : slow;
    bool changed;
    {
        tt::SysvScopedLock l(update_lock);
        changed = us != period_us;
        __atomic_store_n(&period_us, us, __ATOMIC_RELEASE);
        __atomic_store_n(&slow_us, slow, __ATOMIC_RELEASE);
        if (changed && rw) update_clocks_locked(true);   /* a finer period starts now, not at the next coarse tick */
    }
    if (changed) kick();
    if (!__atomic_load_n(&tt_kuser_mapped, __ATOMIC_ACQUIRE)) resume_clock();
}
uint32_t tt_kuser_period_100ns(void)
{
    return __atomic_load_n(&period_us, __ATOMIC_ACQUIRE) * 10u;
}
extern "C" WINAPI uint32_t tt_kuser_period_100ns_ms(void)
{
    return __atomic_load_n(&period_us, __ATOMIC_ACQUIRE) * 10u;
}

extern BOOL tt_processor_feature(DWORD f);

/* TITANIA_TEST_SUSPEND_OFFSET_MS=N@T: the simulated suspend ends T ms after the start (a native thread) */
static int32_t suspend_n; static uint32_t suspend_at;
static void *suspend_test(void *)
{
    struct timespec d = { (time_t)(suspend_at / 1000), (long)(suspend_at % 1000) * 1000000 };
    while (clock_nanosleep(CLOCK_MONOTONIC, 0, &d, &d) == EINTR) {}
    __atomic_store_n(&tt_suspend_test_ms, suspend_n, __ATOMIC_RELAXED);
    return nullptr;
}
static bool parse_ms(const char *s, const char *end, uint32_t *out)   /* digits only, below 2^32 */
{
    if (s == end || end - s > 10) return false;
    uint64_t v = 0;
    for (; s < end; s++) { if (*s < '0' || *s > '9') return false; v = v * 10 + (uint64_t)(*s - '0'); }
    if (v > UINT32_MAX) return false;
    *out = (uint32_t)v;
    return true;
}
static void suspend_test_init(void)
{
    if (const char *slow = getenv("TITANIA_TEST_SLOW_CLOCK_US")) {   /* 1..10000 us per bias clock read */
        uint32_t us = 0;
        if (parse_ms(slow, slow + strlen(slow), &us) && us >= 1 && us <= 10000) tt_test_clock_slow_ns = us * 1000;
        else tt_log("TITANIA_TEST_SLOW_CLOCK_US=%s ignored (1..10000)\n", slow);
    }
    const char *e = getenv("TITANIA_TEST_SUSPEND_OFFSET_MS");
    if (!e) return;
    /* -N: CLOCK_BOOTTIME N ms behind CLOCK_MONOTONIC from the start, as a time namespace can set them */
    const char *at = strchr(e, '@'), *end = e + strlen(e), *num = e[0] == '-' && !at ? e + 1 : e;
    uint32_t n, t = 0;
    if (!parse_ms(num, at ? at : end, &n) || n > INT32_MAX || (at && !parse_ms(at + 1, end, &t))) { tt_log("TITANIA_TEST_SUSPEND_OFFSET_MS=%s ignored (N, -N or N@T, in ms)\n", e); return; }
    if (!at) { tt_suspend_test_ms = num != e ? -(int32_t)n : (int32_t)n; return; }
    suspend_n = (int32_t)n; suspend_at = t;
    pthread_t th; pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 64 << 10);
    if (pthread_create(&th, &a, suspend_test, nullptr)) tt_log("TITANIA_TEST_SUSPEND_OFFSET_MS: no thread\n");
    pthread_attr_destroy(&a);
}

/* syscall.cpp: the page is there (tt_kuser_init mapped it), and a field set once at start (SystemCall) */
WINAPI __attribute__((no_stack_protector)) bool tt_kuser_page(void) { return rw != nullptr; }
void tt_kuser_put32(size_t off, uint32_t v) { if (rw && off + 4 <= 4096) __atomic_store_n((uint32_t *)(rw + off), v, __ATOMIC_RELEASE); }

/* process start, before the image is loaded */
static uint32_t g_system_cookie;
static WINAPI __attribute__((noinline, cold)) uint32_t system_cookie_init_ms(void)
{
    tt::KeepErrno ke;
    /* per boot, the same in every process, as on Windows (was random per process): from the host's boot id */
    std::string id;
    if (FILE *f = fopen("/proc/sys/kernel/random/boot_id", "re")) { (void)tt_getline_str(f, id); fclose(f); }
    uint64_t h = tt_fp::fnv(id.c_str(), tt_fp::fnv("kuser-cookie"));
    uint32_t gen = !id.empty() ? (uint32_t)(h ^ (h >> 32)) : 0;
    if (!gen && !tt_getrandom_full(&gen, sizeof gen)) gen = 0x5A5A1235u;
    gen |= 1u;
    uint32_t zero = 0;
    if (__atomic_compare_exchange_n(&g_system_cookie, &zero, gen, false, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) return gen;
    return zero;
}
extern "C" WINAPI __attribute__((no_stack_protector)) uint32_t tt_system_cookie_ms(void)
{
    uint32_t c = __atomic_load_n(&g_system_cookie, __ATOMIC_ACQUIRE);
    return __builtin_expect(c != 0, 1) ? c : system_cookie_init_ms();
}
extern "C" uint32_t tt_system_cookie(void) { return tt_system_cookie_ms(); }
#ifdef __x86_64__
extern "C" void *(*tt_unixlib_ntdll_mmap(void))(void *, size_t, int, int, int, off_t);   /* unixlib.cpp */
#endif
void tt_kuser_init(void)
{
    suspend_test_init();
    if (const char *e = getenv("TITANIA_TICK_START_MS")) {   /* tests: the tick count now, in ms (digits only) */
        char *end; errno = 0; unsigned long long v = strtoull(e, &end, 10);
        if (*e >= '0' && *e <= '9' && !*end && !errno && v <= UINT64_MAX / 10000 / 2) tt_tick_offset_100ns = v * 10000 - tt_boottime_100ns();
    }
    { extern void tt_ntdll_record_proc_start(void); tt_ntdll_record_proc_start(); }
    extern bool tt_kuser_reserved;   /* kernel32.cpp: tt_address_space_init keeps the address free for us */
    const bool reserved = tt_kuser_reserved;
    if (reserved) tt_vm_hide_range((void *)(KUSER + 4096), 0xF000);   /* hide the 60 KiB PROT_NONE tail [0x7FFE1000, 0x7FFF0000) */
    int fd = memfd_create("titania-kuser", MFD_CLOEXEC);
    if (fd < 0 || !tt_fd_fill(fd, 4096)) { if (fd >= 0) close(fd); if (reserved) tt_vm_hide_range((void *)KUSER, 4096); return; }
#ifdef __x86_64__
    extern bool tt_anticheat_eos_game(void);
    const bool eos = tt_anticheat_eos_game();
    auto nt_mmap = eos ? tt_unixlib_ntdll_mmap() : nullptr;
    const int ro_flags = MAP_SHARED | (reserved ? MAP_FIXED : MAP_FIXED_NOREPLACE);
    /* Route 0x7FFE0000 through ntdll.so's __tt_ntdll_mmap on EOS (after PRCTL #2 -> SIGPIPE -> sigaltstack, matching Proton);
     * keep the separate internal RW writer mapping on raw SYS_mmap so EAC sees only the guest RO view. */
    void *ro = nt_mmap ? nt_mmap((void *)KUSER, 4096, PROT_READ, ro_flags, fd, 0)
             : eos     ? (void *)syscall(SYS_mmap, (void *)KUSER, 4096, PROT_READ, ro_flags, fd, (off_t)0)
                       : mmap((void *)KUSER, 4096, PROT_READ, ro_flags, fd, 0);
    rw = (uint8_t *)(eos ? (void *)syscall(SYS_mmap, (void *)NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)0)
                         : mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
#else
    void *ro = mmap((void *)KUSER, 4096, PROT_READ, MAP_SHARED | (reserved ? MAP_FIXED : MAP_FIXED_NOREPLACE), fd, 0);
    rw = (uint8_t *)mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
#endif
    close(fd);
    if (ro != (void *)KUSER || rw == MAP_FAILED) {
        TT_TRACE("KUSER_SHARED_DATA: 0x7FFE0000 not available\n");
#ifdef __x86_64__
        if (eos) {
            if (ro != MAP_FAILED) syscall(SYS_munmap, ro, (size_t)4096);
            if (rw != MAP_FAILED) syscall(SYS_munmap, rw, (size_t)4096);
        } else
#endif
        {
            if (ro != MAP_FAILED) munmap(ro, 4096);
            if (rw != MAP_FAILED) munmap(rw, 4096);
        }
        if (reserved) tt_vm_hide_range((void *)KUSER, 4096);
        rw = nullptr;
        return;
    }
    if (const char *e = getenv("TITANIA_TICK_MS")) {   /* the default period in ms, 0.5..15.625 */
        char *end; double v = strtod(e, &end);
        if (end != e && v >= 0.5 && v <= 1000) default_us = v >= 15 ? TICK_US : (uint32_t)(v * 1000 + 0.5);
    }
    __atomic_store_n(&period_us, default_us, __ATOMIC_RELEASE);   /* no timeBeginPeriod can have run yet */
    { int64_t bias = tt_suspend_bias_ns(); bias_100ns = bias > 0 ? (uint64_t)bias / 100 : 0; }   /* a suspend before the start */
    __atomic_store_n((uint64_t *)(rw + 0x3B0), bias_100ns, __ATOMIC_RELEASE);   /* InterruptTimeBias */
    put<uint32_t>(0x004, 1u << 24);                 /* TickCountMultiplier: TickCountQuad is in ms */
    put<uint16_t>(0x02C, 0x8664); put<uint16_t>(0x02E, 0x8664);   /* ImageNumberLow/High */
    static const char16_t root[] = u"C:\\Windows";
    memcpy(rw + 0x030, root, sizeof root);           /* NtSystemRoot */
    put<uint32_t>(0x23C, 0x10001);                  /* CryptoExponent */
    put<uint32_t>(0x244, 2 << 20);                  /* LargePageMinimum */
    put<uint32_t>(0x260, TT_WIN_BUILD);             /* NtBuildNumber */
    put<uint32_t>(0x264, 1);                        /* NtProductType: VER_NT_WORKSTATION */
    put<uint8_t>(0x268, 1);                         /* ProductTypeIsValid */
    put<uint16_t>(0x26A, 9);                        /* NativeProcessorArchitecture: AMD64 */
    put<uint32_t>(0x26C, TT_WIN_MAJOR); put<uint32_t>(0x270, TT_WIN_MINOR);   /* NtMajorVersion, NtMinorVersion */
    for (DWORD i = 0; i < 64; i++) put<uint8_t>(0x274 + i, tt_processor_feature(i) ? 1 : 0);   /* ProcessorFeatures */
    put<uint32_t>(0x2C4, 1);                        /* BootId */
    put<uint32_t>(0x2D0, 0x100);                    /* SuiteMask: VER_SUITE_SINGLEUSERTS */
    /* MitigationPolicies: NXSupportPolicy (bits 0-1) 1 = NX_SUPPORT_POLICY_ALWAYSON (= GetSystemDEPPolicy), SEHValidationPolicy
     * (bits 2-3) 0 = SEH_VALIDATION_POLICY_ON (WDK: ON 0, OFF 1, TELEMETRY 2, DEFER 3), CurDirDevicesSkippedForDlls 0 */
    put<uint8_t>(0x2D5, 1);
    put<uint16_t>(0x2D6, 1);                        /* CyclesPerYield */
    put<uint32_t>(0x2D8, 1);                        /* ActiveConsoleId */
    put<uint32_t>(0x2E8, (uint32_t)(tt_phys_total() / 4096));   /* NumberOfPhysicalPages */
    put<uint32_t>(0x2F0, 0x6Fu | (tt_efi_secureboot_enabled() ? 0x80u : 0u));   /* SharedDataFlags (+DbgSecureBootEnabled when host Secure Boot is active) */
    put<uint64_t>(0x2F8, 0xC3);                     /* TestRetInstruction: ret */
    { extern void tt_xstate_config_to(uint8_t *); tt_xstate_config_to(rw + 0x3D8); }   /* XState (824 bytes, to 0x710) */
    put<int64_t>(0x300, 10000000);                  /* QpcFrequency */
    put<uint32_t>(0x330, tt_system_cookie());       /* Cookie */
    put<int64_t>(0x338, (int64_t)tt_win_id(tt_self_pid()));   /* ConsoleSessionForegroundProcessId */
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    put<uint16_t>(0x36A, (uint16_t)cpus);           /* UnparkedProcessorCount */
    put<uint32_t>(0x3C0, (uint32_t)cpus);           /* ActiveProcessorCount */
    put<uint8_t>(0x3C4, 1);                         /* ActiveGroupCount */
    update_clocks();
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 256 << 10);   /* (tt_tp_tick starts threads) */
    /* without the updater the page keeps its constants (version, features) but its clocks stand still:
     * the API then reads the clock itself (tt_kuser_mapped stays false) */
    const char *no = getenv("TITANIA_TEST_NO_TICK_UPDATER");   /* tests: the paths that cannot rely on the updater */
    if (no && no[0] == '1' && !no[1]) TT_TRACE("KUSER_SHARED_DATA: TITANIA_TEST_NO_TICK_UPDATER\n");
    else {
        if (tsc_clock_allowed() &&
            !getenv("TITANIA_TEST_SUSPEND_OFFSET_MS") && !getenv("TITANIA_TEST_SLOW_CLOCK_US")) {
            tsc_cal_anchored = sample_clock_bracketed(CLOCK_BOOTTIME, &tsc_cal0, &boot_ns_cal0, tsc_max_bracket);
            tsc_enabled = true;
        }
        { tt::SysvScopedLock l(update_lock); set_state_locked(CLOCK_RUNS); }
        if (pthread_create(&t, &a, updater, nullptr)) {
            { tt::SysvScopedLock l(update_lock); set_state_locked(CLOCK_NONE); }
            tsc_enabled = false;
            TT_TRACE("KUSER_SHARED_DATA: no updater thread, the clocks in the page are not kept current\n");
        }
    }
    pthread_attr_destroy(&a);
}

void tt_kuser_sync_cpus(int ncpu)
{
    if (!rw || ncpu <= 0) return;
    if (ncpu > 64) ncpu = 64;
    put<uint16_t>(0x36A, (uint16_t)ncpu);           /* UnparkedProcessorCount */
    put<uint32_t>(0x3C0, (uint32_t)ncpu);           /* ActiveProcessorCount */
}

/* test hook (TITANIA_TEST_HOOKS=1, tests/test_clocks_1440.c): from now on the time stamp counter runs so many 1/1000 too fast
 * (slow: below 0), and the updater is interrupted now and then while it writes; FALSE when the clocks do not read it */
static WINAPI BOOL tt_TitaniaTestCounterRate(LONG permille)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return FALSE;
    tt::SysvScopedLock l(update_lock);
    if (!tsc_enabled || !tsc_base_mul_ns || !__atomic_load_n(&tt_qpc_tsc_state.ready, __ATOMIC_ACQUIRE)) return FALSE;
    tsc_base_mul_ns += (uint64_t)((int64_t)tsc_base_mul_ns / 1000 * permille);
    tsc_test_hold = permille != 0;
    return TRUE;
}
TT_EXPORTS("kernel32", kuser_test, TT_X(TitaniaTestCounterRate))
