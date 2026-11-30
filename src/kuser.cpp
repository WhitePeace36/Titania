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
 *    clock interrupt does: 15.625 ms by default, down to 1 ms while timeBeginPeriod(1) is
 *    active. It sleeps until absolute deadlines on the period grid (no drift from wake-up
 *    latency) with 1 us timer slack. GetTickCount(64), QueryInterruptTime and
 *    QueryUnbiasedInterruptTime read the page, like Windows (a load instead of a vDSO call
 *    through an ms_abi -> SysV transition); timeGetTime does too while the period is 1 ms.
 *  - KSYSTEM_TIME values are written in Windows' order (High2Time, LowPart, High1Time);
 *    readers retry until High1Time == High2Time.
 *  - TickCountMultiplier is 1 << 24, so TickCountQuad is in milliseconds (as Wine does).
 *  - QPC bypass is off: QPC callers go through QueryPerformanceCounter (10 MHz).
 */
#include "titania.h"
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <time.h>
#include <unistd.h>

static const uintptr_t KUSER = 0x7FFE0000;
static uint8_t *rw;                              /* writable alias of the page */
bool tt_kuser_mapped;                            /* the page is at 0x7FFE0000 and kept current */
volatile uint32_t tt_kuser_period_us = 15625;   /* timer resolution */
#define period_us tt_kuser_period_us
static uint32_t period_wake;                    /* futex: the period changed */

template <typename T> static void put(size_t off, T v) { memcpy(rw + off, &v, sizeof v); }
static void ks_write(size_t off, uint64_t v)    /* KSYSTEM_TIME { LowPart, High1Time, High2Time } */
{
    volatile uint32_t *k = (volatile uint32_t *)(rw + off);
    k[2] = (uint32_t)(v >> 32);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    k[0] = (uint32_t)v;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    k[1] = (uint32_t)(v >> 32);
}

static uint64_t filetime_now(void)
{
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 10000000ull + ts.tv_nsec / 100 + 116444736000000000ull;
}
/* two writers (the updater, a timeBeginPeriod caller): the clocks are read and written under one lock,
 * so the page never steps backwards and a KSYSTEM_TIME is never a mix of two writes */
static pthread_mutex_t update_lock = PTHREAD_MUTEX_INITIALIZER;
static void update_clocks(bool tz)
{
    tt::ScopedLock l(update_lock);
    uint64_t it = tt_monotonic_100ns();
    ks_write(0x008, it);                            /* InterruptTime */
    ks_write(0x014, filetime_now());                /* SystemTime */
    uint64_t ms = it / 10000;
    put<uint32_t>(0x000, (uint32_t)ms);             /* TickCountLowDeprecated */
    volatile uint32_t *tc = (volatile uint32_t *)(rw + 0x320);   /* TickCount / TickCountQuad */
    tc[2] = (uint32_t)(ms >> 32);
    __atomic_store_n((uint64_t *)(rw + 0x320), ms, __ATOMIC_RELEASE);
    (void)tc;
    if (tz) {
        time_t now = time(NULL); struct tm lt; localtime_r(&now, &lt);
        ks_write(0x020, (uint64_t)(-(int64_t)lt.tm_gmtoff * 10000000));   /* TimeZoneBias: UTC - local */
    }
}

static void *updater(void *)
{
    pthread_setname_np(pthread_self(), "tt-kuser");
    prctl(PR_SET_TIMERSLACK, 1000UL, 0, 0, 0);   /* 1 us: ticks land on time */
    unsigned n = 0;
    for (;;) {
        uint32_t seen = __atomic_load_n(&period_wake, __ATOMIC_ACQUIRE);
        /* the next point on the period grid of CLOCK_MONOTONIC: late wake-ups do not accumulate */
        uint64_t per = (uint64_t)period_us * 1000, now = tt_monotonic_100ns() * 100;
        uint64_t next = (now / per + 1) * per;
        struct timespec abs = { (time_t)(next / 1000000000), (long)(next % 1000000000) };
        syscall(SYS_futex, &period_wake, FUTEX_WAIT_BITSET_PRIVATE, seen, &abs, NULL, FUTEX_BITSET_MATCH_ANY);
        update_clocks(++n % 64 == 0);
    }
    return nullptr;
}

/* winmm timeBeginPeriod/timeEndPeriod: the clocks in the page tick at the finest period asked for */
void tt_kuser_set_period(UINT ms)
{
    uint32_t us = ms ? (ms >= 15 ? 15625 : ms * 1000) : 15625;
    if (us == period_us) return;
    period_us = us;
    if (rw) update_clocks(false);   /* a finer period starts now, not at the next coarse tick */
    __atomic_add_fetch(&period_wake, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, &period_wake, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
}

extern BOOL tt_processor_feature(DWORD f);

/* process start, before the image is loaded */
void tt_kuser_init(void)
{
    int fd = memfd_create("titania-kuser", MFD_CLOEXEC);
    if (fd < 0 || ftruncate(fd, 4096)) { if (fd >= 0) close(fd); return; }
    void *ro = mmap((void *)KUSER, 4096, PROT_READ, MAP_SHARED | MAP_FIXED_NOREPLACE, fd, 0);
    rw = (uint8_t *)mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (ro != (void *)KUSER || rw == MAP_FAILED) {
        TT_TRACE("KUSER_SHARED_DATA: 0x7FFE0000 not available\n");
        if (ro != MAP_FAILED) munmap(ro, 4096);
        if (rw != MAP_FAILED) munmap(rw, 4096);
        rw = nullptr;
        return;
    }
    put<uint32_t>(0x004, 1u << 24);                 /* TickCountMultiplier: TickCountQuad is in ms */
    put<uint16_t>(0x02C, 0x8664); put<uint16_t>(0x02E, 0x8664);   /* ImageNumberLow/High */
    static const char16_t root[] = u"C:\\Windows";
    memcpy(rw + 0x030, root, sizeof root);           /* NtSystemRoot */
    put<uint32_t>(0x23C, 0x10001);                  /* CryptoExponent */
    put<uint32_t>(0x244, 2 << 20);                  /* LargePageMinimum */
    put<uint32_t>(0x260, 19045);                    /* NtBuildNumber */
    put<uint32_t>(0x264, 1);                        /* NtProductType: VER_NT_WORKSTATION */
    put<uint8_t>(0x268, 1);                         /* ProductTypeIsValid */
    put<uint16_t>(0x26A, 9);                        /* NativeProcessorArchitecture: AMD64 */
    put<uint32_t>(0x26C, 10); put<uint32_t>(0x270, 0);   /* NtMajorVersion, NtMinorVersion */
    for (DWORD i = 0; i < 64; i++) put<uint8_t>(0x274 + i, tt_processor_feature(i) ? 1 : 0);   /* ProcessorFeatures */
    put<uint32_t>(0x2D0, 0x100);                    /* SuiteMask: VER_SUITE_SINGLEUSERTS */
    put<uint16_t>(0x2D6, 1);                        /* CyclesPerYield */
    put<uint32_t>(0x2D8, 1);                        /* ActiveConsoleId */
    long pages = sysconf(_SC_PHYS_PAGES);
    put<uint32_t>(0x2E8, (uint32_t)(pages > 0 ? pages : 0));   /* NumberOfPhysicalPages */
    put<uint64_t>(0x2F8, 0xC3);                     /* TestRetInstruction: ret */
    put<int64_t>(0x300, 10000000);                  /* QpcFrequency */
    uint32_t cookie = 0; if (getrandom(&cookie, sizeof cookie, 0) != sizeof cookie) cookie = 0x5A5A1234;
    put<uint32_t>(0x330, cookie);                   /* Cookie */
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    put<uint16_t>(0x36A, (uint16_t)cpus);           /* UnparkedProcessorCount */
    put<uint32_t>(0x3C0, (uint32_t)cpus);           /* ActiveProcessorCount */
    put<uint8_t>(0x3C4, 1);                         /* ActiveGroupCount */
    update_clocks(true);
    tt_kuser_mapped = true;
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 64 << 10);
    pthread_create(&t, &a, updater, nullptr);
    pthread_attr_destroy(&a);
}
