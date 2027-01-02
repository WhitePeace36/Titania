/*
 * kernel32 / ntdll: last error, time, NLS, strings, console, misc.
 * The rest of the group (shared declarations in kernel32_internal.h): kernel32_vm.cpp (virtual memory,
 * the address space layout), kernel32_heap.cpp (heaps, Local/Global memory), kernel32_sysinfo.cpp (system
 * information, versions, processor topology).
 */
#include <emmintrin.h>
#include "kernel32_internal.h"
#include "util/nested_suspend.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "console_session.h"
#include "util/filetime.h"
#include "util/clock_sync.h"
#include "util/host_clock.h"
#include "util/muldiv64.h"
#include "util/wow64_mirror.h"
#include "nt_internal.h"
#include "nt_hook_call.h"
#include "proclist.h"
#include "module_lookup.h"
#include "nls.h"
#include "timezones.h"
#include "nt_io.h"   /* tt_poke */
#include "util/guest_copy.h"
#include "util/guest_raise.h"
#include "util/keep_errno.h"
#include <algorithm>
#include <memory>
#include <new>
#include <signal.h>
#include "util/random.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/byte_lock.h"
#include "util/nosuspend.h"
#include "util/handle_rights.h"
#include "util/time64.h"
#include "util/walk_module.h"
#include "util/win_id.h"
#include "util/leaf.h"
#include "util/mem_block.h"
#include "util/page_scan.h"
#include <atomic>
#include <poll.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include "fingerprint.h"
/* ------------------------------------------------------------------ last error */

static WINAPI DWORD tt_GetLastError(void) { TT_LEAF(); return tt_get_last_error(); }
static WINAPI void tt_SetLastError(DWORD e) { TT_LEAF(); tt_set_last_error(e); }
static WINAPI void tt_RestoreLastError(DWORD e) { TT_LEAF(); tt_set_last_error(e); }
/* error modes only control which dialogs Windows shows; Titania shows none, but the values round-trip */
static UINT process_error_mode;
UINT tt_error_mode_get(void) { return __atomic_load_n(&process_error_mode, __ATOMIC_RELAXED); }
UINT tt_error_mode_set(UINT m) { return __atomic_exchange_n(&process_error_mode, m, __ATOMIC_RELAXED); }
static WINAPI __attribute__((noinline, cold)) UINT set_error_mode_via_nt(UINT m)
{
    static void *s_qip, *s_sip;
    void *qip = tt_ntdll_export_in_image(&s_qip, "NtQueryInformationProcess");
    void *sip = tt_ntdll_export_in_image(&s_sip, "NtSetInformationProcess");
    tt::GuestScratch<ULONG> sc;
    UINT old_win = tt_error_mode_get();
    if (sc && qip) {
        *sc.get() = 0;
        if (tt_hooked_nt(qip, (HANDLE)(LONG_PTR)-1, 12 /* ProcessDefaultHardErrorMode */, sc.get(), (ULONG)sizeof(ULONG), (ULONG *)NULL) >= 0)
            old_win = (UINT)(*sc.get() ^ 1u);
    }
    if (sc && sip) {
        *sc.get() = (ULONG)(m ^ 1u);
        tt_hooked_nt(sip, (HANDLE)(LONG_PTR)-1, 12 /* ProcessDefaultHardErrorMode */, sc.get(), (ULONG)sizeof(ULONG));
    } else {
        tt_error_mode_set(m);
    }
    return old_win;
}
static WINAPI __attribute__((noinline, cold)) UINT get_error_mode_via_nt(void *fn)
{
    tt::GuestScratch<ULONG> sc;
    if (sc && tt_hooked_nt(fn, (HANDLE)(LONG_PTR)-1, 12 /* ProcessDefaultHardErrorMode */, sc.get(), (ULONG)sizeof(ULONG), (ULONG *)NULL) >= 0)
        return (UINT)(*sc.get() ^ 1u);
    return tt_error_mode_get();
}
static WINAPI __attribute__((no_stack_protector)) UINT tt_SetErrorMode(UINT m)
{
    static void *s_qip, *s_sip;
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_RELAXED) != 0, 0)) {
        if (tt_ntdll_hooked_slow(&s_sip, "NtSetInformationProcess") ||
            tt_ntdll_hooked_slow(&s_qip, "NtQueryInformationProcess"))
            return set_error_mode_via_nt(m);
    }
    return __atomic_exchange_n(&process_error_mode, m, __ATOMIC_RELAXED);
}
static WINAPI __attribute__((no_stack_protector)) UINT tt_GetErrorMode(void)
{
    static void *s_qip;
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_RELAXED) != 0, 0)) {
        if (void *fn = tt_ntdll_hooked_slow(&s_qip, "NtQueryInformationProcess"))
            return get_error_mode_via_nt(fn);
    }
    return __atomic_load_n(&process_error_mode, __ATOMIC_RELAXED);
}
static inline DWORD rtl_err_to_win32(DWORD r)
{
    DWORD w = 0;
    if (r & 0x10u) w |= 0x0001u;
    if (r & 0x20u) w |= 0x0002u;
    if (r & 0x40u) w |= 0x8000u;
    return w;
}
static DWORD win32_err_to_rtl(DWORD w)
{
    DWORD r = 0;
    if (w & 0x0001u) r |= 0x10u;
    if (w & 0x0002u) r |= 0x20u;
    if (w & 0x8000u) r |= 0x40u;
    return r;
}
extern DWORD tt_rtl_get_thread_error_mode(void);
extern NTSTATUS tt_rtl_set_thread_error_mode(DWORD mode, DWORD *old_out);
extern "C" WINAPI bool tt_thread_has_teb_ms(void);   /* process_thread.cpp: leaf ms_abi TLS check */
static WINAPI __attribute__((no_stack_protector)) DWORD tt_GetThreadErrorMode(void)
{
    if (__builtin_expect(!tt_thread_has_teb_ms(), 0)) return 0u;
    DWORD r = *(volatile DWORD *)(tt_teb() + (TT_64 ? 0x16B0 : 0x0F28));
    return rtl_err_to_win32(r);
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_SetThreadErrorMode(DWORD m, DWORD *old)
{
    if (m & ~0x8003u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* FAILCRITICALERRORS | NOGPFAULTERRORBOX | NOOPENFILEERRORBOX */
    NTSTATUS pst = 0;
    if (old && !tt_probe_write_range(old, sizeof *old, &pst)) { tt_set_last_nt_error(pst); return FALSE; }
    DWORD prev_r = 0;
    volatile DWORD *teb_em = tt_thread_has_teb_ms() ? (volatile DWORD *)(tt_teb() + (TT_64 ? 0x16B0 : 0x0F28)) : nullptr;
    if (teb_em) {
        prev_r = *teb_em;
        *teb_em = win32_err_to_rtl(m);
    }
    if (old) {
        DWORD prev = rtl_err_to_win32(prev_r);
        if (!tt_probe_write_val(old, prev, &pst)) {
            if (teb_em) *teb_em = prev_r;
            tt_set_last_nt_error(pst);
            return FALSE;
        }
    }
    return TRUE;
}
/* NTSTATUS -> Win32 error with Windows' table; ERROR_MR_MID_NOT_FOUND (317) for unmapped codes */
#include "ntstatus_map.inc"
extern "C" WINAPI __attribute__((no_stack_protector)) DWORD tt_ntstatus_to_dos_error_ms(NTSTATUS s)
{
    TT_LEAF();
    uint32_t u = (uint32_t)s;
    if (!u || (u & 0x20000000)) return u;                     /* customer codes pass through */
    if (u == 0x000000FFu) return 0;                           /* Win11 26100 RtlNtStatusToDosError(0xFF) -> 0 */
    if ((u & 0xF0000000) == 0xD0000000) u &= ~0x10000000u;    /* 0xD... is 0xC... */
    uint32_t hi = u >> 16;
    if (hi == 0xC001 || hi == 0x8007 || hi == 0xC007) return u & 0xFFFF;   /* FACILITY_NTWIN32 / HRESULT_FROM_WIN32 */
    size_t lo = 0, n = sizeof nt2dos_ranges / sizeof *nt2dos_ranges;
    while (lo < n) {
        size_t m = (lo + n) / 2;
        if (u < nt2dos_ranges[m].start) n = m;
        else if (u > nt2dos_ranges[m].end) lo = m + 1;
        else return nt2dos_errors[nt2dos_ranges[m].offset + (u - nt2dos_ranges[m].start)];
    }
    return 317;   /* ERROR_MR_MID_NOT_FOUND */
}
static WINAPI __attribute__((no_stack_protector)) DWORD tt_RtlNtStatusToDosError(NTSTATUS s)
{
    if (__builtin_expect(tt_thread_has_teb_ms(), 1)) TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) = s;   /* TEB LastStatusValue (RtlGetLastNtStatus) */
    return tt_ntstatus_to_dos_error_ms(s);
}
/* BaseSetLastNTError: record NTSTATUS in TEB.LastStatusValue and its mapped Win32 error in TEB.LastErrorValue */
WINAPI __attribute__((no_stack_protector)) DWORD tt_set_last_nt_error(NTSTATUS s)
{
    DWORD e = tt_ntstatus_to_dos_error_ms(s);
    if (__builtin_expect(tt_thread_has_teb_ms(), 1)) {
        TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) = s;
        tt_set_last_error(e);
    }
    return e;
}

/* ------------------------------------------------------------------ time */

typedef struct { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; } SYSTEMTIME;

extern uint64_t tt_qpc_tsc_mono0_ns;   /* kuser.cpp */
#define TT_K32_NOSP __attribute__((no_stack_protector))
#define TT_K32_AI inline __attribute__((always_inline))
/* The kernel's clock, for each reading where the counter cannot be used (kvm-clock). Not cold: that is compiled for size, with a
 * division for each reading */
#ifdef __i386__
#define TT_K32_CLOCK_SLOW TT_K32_AI
#else
#define TT_K32_CLOCK_SLOW WINAPI TT_K32_NOSP __attribute__((noinline))
#endif
static TT_K32_CLOCK_SLOW uint64_t ms_qpc_ns_slow(void)
{
    tt_host_time t = tt_host_clock(CLOCK_BOOTTIME);
    uint64_t ns = (uint64_t)t.sec * 1000000000ull + t.nsec;
    int32_t ms = __atomic_load_n(&tt_suspend_test_ms, __ATOMIC_RELAXED);
    if (__builtin_expect(ms != 0, 0)) ns += (uint64_t)((int64_t)ms * 1000000 + tt_suspend_test_sub_ns);
    return ns;
}
static TT_K32_CLOCK_SLOW uint64_t ms_awake_ns_slow(void)
{
    tt_host_time t = tt_host_clock(CLOCK_MONOTONIC);
    return (uint64_t)t.sec * 1000000000ull + t.nsec;
}
/* The updater writes: until it has. It can be interrupted there (bug: given up after 256 pauses). At most some 10 ms: a forked
 * process has no updater */
static WINAPI __attribute__((noinline, cold)) bool ms_qpc_updated(void)
{
    for (int i = 0; i < 20000; i++) {
        if (!(__atomic_load_n(&tt_qpc_tsc_state.seq, __ATOMIC_ACQUIRE) & 1)) return true;
        if (i < 256) __builtin_ia32_pause();
        else sched_yield();
    }
    return false;
}
static WINAPI TT_K32_NOSP __attribute__((noinline)) uint64_t ms_now_filetime_slow(void)
{
    tt_host_time t = tt_host_clock(CLOCK_REALTIME);
    return tt_unix_sec_to_ft100(t.sec) + t.nsec / 100;
}

/* Per-thread monotonic clock floor (ns): guarantees zero single-thread regressions across fast/slow
 * fallback transitions or inter-core TSC skew at zero cross-core cache-line cost. Read and written in one piece, also on
 * i386: a signal between two halves would leave a floor ahead. */
alignas(8) static __thread uint64_t clock_thread_floor_ns[2];

/* a field of tt_qpc_tsc_state (the sequence number says whether the halves belong together) */
static TT_K32_AI uint64_t tsc_field(const uint64_t *p)
{
#ifdef __i386__
    const uint32_t *h = (const uint32_t *)p;
    return (uint64_t)__atomic_load_n(h + 1, __ATOMIC_RELAXED) << 32 | __atomic_load_n(h, __ATOMIC_RELAXED);
#else
    return __atomic_load_n(p, __ATOMIC_RELAXED);
#endif
}
template <bool awake> static TT_K32_AI uint64_t clock_clamp_ns(uint64_t ns)
{
    uint64_t prev = __atomic_load_n(&clock_thread_floor_ns[awake], __ATOMIC_RELAXED);
    if (__builtin_expect(ns < prev, 0)) return prev;
    __atomic_store_n(&clock_thread_floor_ns[awake], ns, __ATOMIC_RELAXED);
    return ns;
}
/* Lock-free ms_abi single-attempt invariant-TSC clock in ns, synced every 1 ms by kuser.cpp.
 * Zero XMM6-15 spills, zero SysV calls, zero vDSO calls, zero callee-saved regs / stack-realign on the fast path;
 * retries, suspend tests, calibration, and non-tsc fallbacks live out-of-line in clock_slow_100ns. */
template <bool awake> static TT_K32_AI bool clock_try_fast_ns(uint64_t *out_ns)
{
    if (__builtin_expect(!__atomic_load_n(&tt_qpc_tsc_state.ready, __ATOMIC_ACQUIRE) ||
                         __atomic_load_n(&tt_suspend_test_ms, __ATOMIC_RELAXED), 0))
        return false;
    uint32_t s1 = __atomic_load_n(&tt_qpc_tsc_state.seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect(s1 & 1, 0)) return false;
    uint32_t lo, hi;
    __asm__ volatile("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) : : "memory");
    uint64_t dtsc = (((uint64_t)hi << 32) | lo) - tsc_field(&tt_qpc_tsc_state.tsc0);
    if (__builtin_expect(dtsc > tsc_field(&tt_qpc_tsc_state.max_dtsc), 0)) return false;
    uint64_t t0_ns = tsc_field(awake ? &tt_qpc_tsc_mono0_ns : &tt_qpc_tsc_state.boot0_ns);
    uint64_t mul_ns = tsc_field(&tt_qpc_tsc_state.mul_ns);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (__builtin_expect(__atomic_load_n(&tt_qpc_tsc_state.seq, __ATOMIC_RELAXED) != s1, 0))
        return false;
    uint32_t frac = 0;
    *out_ns = clock_clamp_ns<awake>(t0_ns + tt_mul_q32((uint32_t)dtsc, mul_ns, &frac));
    return true;
}
template <bool awake> static TT_K32_AI bool clock_try_fast_100ns(uint64_t *out)
{
    uint64_t ns;
    if (__builtin_expect(!clock_try_fast_ns<awake>(&ns), 0)) return false;
    uint32_t rem;
    *out = tt_div64_32(ns, 100u, &rem);
    return true;
}
/* Single-divide ns -> ms fast path when no TITANIA_TICK_START_MS offset is active (all normal runs). */
static TT_K32_AI bool clock_try_fast_tick_ms(uint64_t *out)
{
    if (__builtin_expect(tt_tick_offset_100ns != 0, 0)) return false;
    uint64_t ns;
    if (__builtin_expect(!clock_try_fast_ns<false>(&ns), 0)) return false;
    uint32_t rem;
    *out = tt_div64_32(ns, 1000000u, &rem);
    return true;
}
template <bool awake> static TT_K32_AI uint64_t clock_slow_ns(void)
{
    if (!__atomic_load_n(&tt_suspend_test_ms, __ATOMIC_RELAXED) &&
        __atomic_load_n(&tt_qpc_tsc_state.ready, __ATOMIC_ACQUIRE)) {
        /* an update under way (odd seq: ~100 cycles) is waited out: the slow path's CLOCK_BOOTTIME differs from the disciplined
         * TSC value by up to 1 ms, so another thread could read less there */
        for (int tries = 0; tries < 4; tries++) {
            uint32_t s1 = __atomic_load_n(&tt_qpc_tsc_state.seq, __ATOMIC_ACQUIRE);
            if (__builtin_expect(s1 & 1, 0)) {
                if (ms_qpc_updated()) continue;
                break;
            }
            uint32_t lo, hi;
            __asm__ volatile("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) : : "memory");
            uint64_t tsc = ((uint64_t)hi << 32) | lo;
            uint64_t tsc0 = tsc_field(&tt_qpc_tsc_state.tsc0);
            uint64_t t0_ns = tsc_field(awake ? &tt_qpc_tsc_mono0_ns : &tt_qpc_tsc_state.boot0_ns);
            uint64_t mul_ns = tsc_field(&tt_qpc_tsc_state.mul_ns);
            uint64_t max_dtsc = tsc_field(&tt_qpc_tsc_state.max_dtsc);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__builtin_expect(__atomic_load_n(&tt_qpc_tsc_state.seq, __ATOMIC_RELAXED) == s1, 1)) {
                uint64_t dtsc = tsc - tsc0;
                /* Tiny inter-core TSC skew right after an update: clamp to t0_ns instead of falling
                 * back to CLOCK_BOOTTIME (which steps by err_ns and latches clock_thread_floor_ns). */
                if (__builtin_expect((int64_t)dtsc < 0 && (tsc0 - tsc) <= 4096u, 0)) dtsc = 0;
                if (__builtin_expect(dtsc <= max_dtsc, 1)) {   /* (max_dtsc: 0.1 s, less than 2^32) */
                    uint32_t frac = 0;
                    return clock_clamp_ns<awake>(t0_ns + tt_mul_q32((uint32_t)dtsc, mul_ns, &frac));
                }
                break;
            }
        }
    }
    return clock_clamp_ns<awake>(awake ? ms_awake_ns_slow() : ms_qpc_ns_slow());
}
template <bool awake> static WINAPI TT_K32_NOSP __attribute__((noinline)) uint64_t clock_slow_100ns(void)
{
    uint32_t rem;
    return tt_div64_32(clock_slow_ns<awake>(), 100u, &rem);
}
static WINAPI TT_K32_NOSP __attribute__((noinline)) BOOL qpc_slow_ms(LONGLONG *c)
{
    uint32_t rem;
    *c = (LONGLONG)tt_div64_32(clock_slow_ns<false>(), 100u, &rem);
    return TRUE;
}
static WINAPI TT_K32_NOSP __attribute__((noinline)) uint64_t tick_slow_ms(void)
{
    uint64_t ns = clock_slow_ns<false>();
    uint32_t rem;
    if (__builtin_expect(tt_tick_offset_100ns == 0, 1)) return tt_div64_32(ns, 1000000u, &rem);
    return tt_div64_32(tt_div64_32(ns, 100u, &rem) + tt_tick_offset_100ns, 10000u, &rem);
}
static WINAPI TT_K32_NOSP __attribute__((noinline)) NTSTATUS nt_qpc_slow_ms(LONGLONG *c, LONGLONG *f)
{
    LONGLONG v = (LONGLONG)clock_slow_100ns<false>();
    if (!tt_poke_copy(c, &v, sizeof v)) return STATUS_ACCESS_VIOLATION;
    if (f) {
        LONGLONG freq = 10000000;
        if (!tt_poke_copy(f, &freq, sizeof freq)) return STATUS_ACCESS_VIOLATION;
    }
    return 0;
}
/* Direct leaf WINAPI entry point for the other files, so that they and QueryPerformanceCounter enforce one per-thread
 * monotonic floor. */
extern "C" WINAPI TT_K32_NOSP uint64_t tt_qpc_fast_100ns(void)
{
    uint64_t v;
    return __builtin_expect(clock_try_fast_100ns<false>(&v), 1) ? v : clock_slow_100ns<false>();
}
extern "C" WINAPI TT_K32_NOSP uint64_t tt_awake_fast_100ns(void)   /* user32's timers and time limits */
{
    uint64_t v;
    return __builtin_expect(clock_try_fast_100ns<true>(&v), 1) ? v : clock_slow_100ns<true>();
}
/* QueryPerformanceCounter: CLOCK_BOOTTIME in 100 ns ticks (10 MHz, QueryPerformanceFrequency).
 * Like Windows' it keeps counting while the machine sleeps or hibernates, so it stays in step with GetTickCount
 * and the interrupt time across a suspend. Only the unbiased interrupt time leaves the suspended time out.
 * A bad pointer raises an access violation, NULL too (recorded on Windows 26100 for kernel32, kernelbase and ntdll). */
static WINAPI TT_K32_NOSP BOOL tt_QueryPerformanceCounter(LONGLONG *c)
{
    uint64_t v;
    if (__builtin_expect(clock_try_fast_100ns<false>(&v), 1)) { *c = (LONGLONG)v; return TRUE; }
    return qpc_slow_ms(c);
}
static WINAPI TT_K32_NOSP BOOL tt_QueryPerformanceFrequency(LONGLONG *f) { TT_LEAF(); *f = 10000000; return TRUE; }
/* GetTickCount, GetTickCount64 and timeGetTime derive milliseconds from the same CLOCK_BOOTTIME /
 * invariant-TSC clock plus tt_tick_offset_100ns: 1 ms resolution, zero XMM spills, zero vDSO calls. */
static WINAPI TT_K32_NOSP __attribute__((no_icf)) DWORD tt_GetTickCount(void)
{
    uint64_t ms;
    return __builtin_expect(clock_try_fast_tick_ms(&ms), 1) ? (DWORD)ms : (DWORD)tick_slow_ms();
}
static WINAPI __attribute__((noinline, no_icf)) TT_K32_NOSP ULONGLONG tt_GetTickCount64(void)
{
    uint64_t ms;
    return __builtin_expect(clock_try_fast_tick_ms(&ms), 1) ? ms : tick_slow_ms();
}
extern "C" WINAPI TT_K32_NOSP __attribute__((no_icf)) uint64_t tt_tick_fast_ms(void)
{
    uint64_t ms;
    return __builtin_expect(clock_try_fast_tick_ms(&ms), 1) ? ms : tick_slow_ms();
}
static WINAPI TT_K32_NOSP __attribute__((no_icf)) DWORD tt_timeGetTime(void)
{
    uint64_t ms;
    return __builtin_expect(clock_try_fast_tick_ms(&ms), 1) ? (DWORD)ms : (DWORD)tick_slow_ms();
}
static WINAPI TT_K32_NOSP void tt_GetSystemTimeAsFileTime(FILETIME *ft)
{
    if (__builtin_expect(!ft, 0)) return;
    uint64_t t = tt_kuser_system_time();
    ft->dwLowDateTime = (DWORD)t; ft->dwHighDateTime = (DWORD)(t >> 32);
}
static WINAPI TT_K32_NOSP void tt_GetSystemTimePreciseAsFileTime(FILETIME *ft)
{
    if (__builtin_expect(!ft, 0)) return;
    uint64_t t = ms_now_filetime_slow();
    ft->dwLowDateTime = (DWORD)t; ft->dwHighDateTime = (DWORD)(t >> 32);
}
/* the interrupt time at the clock tick, as on Windows (the *Precise variants read the clock): with the
 * suspended time; the unbiased one without it (InterruptTime - InterruptTimeBias), on CLOCK_MONOTONIC */
static WINAPI TT_K32_NOSP void tt_QueryInterruptTime(ULONGLONG *t) { if (__builtin_expect(!t, 0)) return; *t = tt_kuser_interrupt_time(); }
static WINAPI TT_K32_NOSP BOOL tt_QueryUnbiasedInterruptTime(ULONGLONG *t)
{
    if (!t) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *t = tt_kuser_unbiased_time();
    return TRUE;
}
static WINAPI TT_K32_NOSP NTSTATUS tt_NtQuerySystemTime(LONGLONG *t)
{
    NTSTATUS pst = STATUS_ACCESS_VIOLATION;
    if (__builtin_expect(!tt_probe_write_range(t, sizeof(LONGLONG), &pst), 0)) return pst;
    LONGLONG v = (LONGLONG)(tt_kuser_system_time());
    return tt_poke_copy(t, &v, sizeof v) ? 0 : STATUS_ACCESS_VIOLATION;
}
/* the frequency is optional; NULL/unwritable pointers return STATUS_ACCESS_VIOLATION / STATUS_GUARD_PAGE_VIOLATION
 * before writing either output (Windows probes both). */
static WINAPI TT_K32_NOSP NTSTATUS tt_NtQueryPerformanceCounter(LONGLONG *c, LONGLONG *f)
{
    NTSTATUS pst = STATUS_ACCESS_VIOLATION;
    if (__builtin_expect(!tt_probe_write_range(c, sizeof(LONGLONG), &pst), 0)) return pst;
    if (f && __builtin_expect(!tt_probe_write_range(f, sizeof(LONGLONG), &pst), 0)) return pst;
    uint64_t v;
    if (__builtin_expect(clock_try_fast_100ns<false>(&v), 1)) {
        LONGLONG lv = (LONGLONG)v;
        if (!tt_poke_copy(c, &lv, sizeof lv)) return STATUS_ACCESS_VIOLATION;
        if (f) {
            LONGLONG freq = 10000000;
            if (!tt_poke_copy(f, &freq, sizeof freq)) return STATUS_ACCESS_VIOLATION;
        }
        return 0;
    }
    return nt_qpc_slow_ms(c, f);
}

static TT_K32_AI bool ticks_to_systemtime_inline(int64_t t, WORD *f)
{
    if (t < 0) return false;
    uint32_t sub, rem, days = (uint32_t)tt_div64_32(tt_div64_32((uint64_t)t, 10000, &sub), 86400000, &rem);   /* the rest fits 32 bits */
    uint32_t z = days + 584694, era = z / 146097, doe = z % 146097;
    uint32_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365, doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    uint32_t mp = (5 * doy + 2) / 153, m = mp < 10 ? mp + 3 : mp - 9;
    f[0] = (WORD)(yoe + era * 400 + (m <= 2)); f[1] = (WORD)m; f[2] = (WORD)((days + 1) % 7);   /* 1601-01-01: Monday */
    f[3] = (WORD)(doy - (153 * mp + 2) / 5 + 1);
    f[4] = (WORD)(rem / 3600000); f[5] = (WORD)(rem / 60000 % 60); f[6] = (WORD)(rem / 1000 % 60); f[7] = (WORD)(rem % 1000);
    return true;
}
/* Lock-free minute-keyed UTC->local offset cache: high 32 bits = UTC minute since 1601 (0 = invalid),
 * low 32 bits = signed offset in seconds (tt_local_offset). Cleared by tt_tz_invalidate_cache(). */
extern uint32_t tt_zone_changes; void tt_zone_look(void);   /* below */
alignas(8) static uint64_t g_local_tz_cache;
static_assert(alignof(g_local_tz_cache) >= 8, "g_local_tz_cache must be 8-byte aligned");
static WINAPI __attribute__((noinline, cold)) int64_t local_gmtoff_100ns_slow(uint64_t utc_ticks, uint32_t min_key)
{
    tt_zone_look();
    const uint32_t changes = __atomic_load_n(&tt_zone_changes, __ATOMIC_ACQUIRE);
    const int32_t off = tt_local_offset((int64_t)(utc_ticks / 10000000ULL) - TT_FT_EPOCH_SEC);
    if (min_key) {
        uint64_t packed = ((uint64_t)min_key << 32) | (uint32_t)off;
        __atomic_store_n(&g_local_tz_cache, packed, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&tt_zone_changes, __ATOMIC_SEQ_CST) != changes) __atomic_store_n(&g_local_tz_cache, 0, __ATOMIC_RELAXED);
    }
    return (int64_t)off * 10000000LL;
}
static TT_K32_AI int64_t local_gmtoff_100ns(uint64_t utc_ticks)
{
    uint32_t rem;
    uint64_t min64 = tt_div64_32(utc_ticks, 600000000, &rem);
    uint32_t min_key = (min64 > 0 && min64 <= 0xFFFFFFFFULL) ? (uint32_t)min64 : 0u;
    uint64_t cached = __atomic_load_n(&g_local_tz_cache, __ATOMIC_ACQUIRE);
    if (__builtin_expect(min_key != 0 && (uint32_t)(cached >> 32) == min_key, 1))
        return (int64_t)(int32_t)(uint32_t)cached * 10000000LL;
    return local_gmtoff_100ns_slow(utc_ticks, min_key);
}
static WINAPI TT_K32_NOSP void tt_GetSystemTime(SYSTEMTIME *st)
{
    if (__builtin_expect(!st, 0)) return;
    uint64_t t = tt_kuser_system_time();
    ticks_to_systemtime_inline((int64_t)t, (WORD *)st);
}
static WINAPI TT_K32_NOSP void tt_GetLocalTime(SYSTEMTIME *st)
{
    if (__builtin_expect(!st, 0)) return;
    uint64_t t = tt_kuser_system_time();
    int64_t lt = (int64_t)t + local_gmtoff_100ns(t);
    if (__builtin_expect(lt < 0, 0)) lt = 0;
    ticks_to_systemtime_inline(lt, (WORD *)st);
}
/* SYSTEMTIME <-> FILETIME in plain arithmetic (proleptic Gregorian; no time_t, which is 32 bits on i386).
 * f is a SYSTEMTIME as WORD[8]: year, month, day of week (ignored), day, hour, minute, second, ms. As
 * RtlTimeFieldsToTime: years 1601-30827 and every field in range, else false and nothing written (bug: an
 * unchecked timegm turned an all-zero SYSTEMTIME into the FILETIME 0xf8fcf928ed208000 of -0001-11-30, which
 * Guild Wars 2 asserted on: "Time value ... is out of range for unix format"). */
static TT_K32_AI bool systemtime_to_ticks_inline(const WORD *f, int64_t *t)
{
    static const int mdays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int y = f[0], m = f[1], d = f[3];
    if (y < 1601 || y > 30827 || m < 1 || m > 12 || d < 1 || f[4] > 23 || f[5] > 59 || f[6] > 59 || f[7] > 999) return false;
    bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    if (d > mdays[m - 1] + (m == 2 && leap)) return false;
    y -= m <= 2;
    int64_t era = y / 400, yoe = y - era * 400;   /* y >= 1600 */
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1, doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = era * 146097 + doe - 584694;   /* 584694: days from 0000-03-01 to 1601-01-01 */
    *t = ((days * 86400 + f[4] * 3600 + f[5] * 60 + f[6]) * 1000 + f[7]) * 10000;
    return true;
}
bool tt_systemtime_to_ticks(const WORD *f, int64_t *t) { return systemtime_to_ticks_inline(f, t); }
/* false (nothing written) for negative times, as FileTimeToSystemTime */
bool tt_ticks_to_systemtime(int64_t t, WORD *f) { return ticks_to_systemtime_inline(t, f); }
static WINAPI TT_K32_NOSP BOOL tt_FileTimeToSystemTime(const FILETIME *ft, SYSTEMTIME *st)
{
    if (__builtin_expect(!ft || !st, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    int64_t t = (int64_t)(((uint64_t)ft->dwHighDateTime << 32) | ft->dwLowDateTime);
    if (__builtin_expect(!ticks_to_systemtime_inline(t, (WORD *)st), 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI TT_K32_NOSP BOOL tt_SystemTimeToFileTime(const SYSTEMTIME *st, FILETIME *ft)
{
    if (__builtin_expect(!st || !ft, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    int64_t t;
    if (__builtin_expect(!systemtime_to_ticks_inline((const WORD *)st, &t), 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ft->dwLowDateTime = (DWORD)t; ft->dwHighDateTime = (DWORD)((uint64_t)t >> 32);
    return TRUE;
}
static WINAPI TT_K32_NOSP BOOL tt_FileTimeToLocalFileTime(const FILETIME *in, FILETIME *out)
{
    if (!in || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    uint64_t now = tt_kuser_system_time();
    uint64_t t = (((uint64_t)in->dwHighDateTime << 32) | in->dwLowDateTime) + local_gmtoff_100ns(now);
    out->dwLowDateTime = (DWORD)t; out->dwHighDateTime = (DWORD)(t >> 32);
    return TRUE;
}
/* the inverse of FileTimeToLocalFileTime: the current UTC offset */
static WINAPI TT_K32_NOSP BOOL tt_LocalFileTimeToFileTime(const FILETIME *in, FILETIME *out)
{
    if (!in || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    uint64_t now = tt_kuser_system_time();
    uint64_t t = (((uint64_t)in->dwHighDateTime << 32) | in->dwLowDateTime) - (uint64_t)local_gmtoff_100ns(now);
    out->dwLowDateTime = (DWORD)t; out->dwHighDateTime = (DWORD)(t >> 32);
    return TRUE;
}
static WINAPI TT_K32_NOSP LONG tt_CompareFileTime(const FILETIME *a, const FILETIME *b)
{
    TT_LEAF();
    if (!a || !b) return a ? 1 : (b ? -1 : 0);
    uint64_t x = ((uint64_t)a->dwHighDateTime << 32) | a->dwLowDateTime, y = ((uint64_t)b->dwHighDateTime << 32) | b->dwLowDateTime;
    return x < y ? -1 : x > y;
}
typedef struct { LONG Bias; WCHAR StandardName[32]; SYSTEMTIME StandardDate; LONG StandardBias; WCHAR DaylightName[32]; SYSTEMTIME DaylightDate; LONG DaylightBias; } TIME_ZONE_INFORMATION;
typedef struct { TIME_ZONE_INFORMATION tz; WCHAR TimeZoneKeyName[128]; BOOLEAN DynamicDaylightTimeDisabled; } DYNAMIC_TIME_ZONE_INFORMATION;
/* The host's zone (libc's tz database) as Windows describes it: Bias is the standard offset (UTC =
 * local + bias, minutes), StandardDate/DaylightDate the year's transitions as "n-th weekday of the
 * month" rules (wYear 0, wDay 1-5 with 5 = last) in the local time in effect before each one, and
 * the names are the Windows zone's ("W. Europe Standard Time", from ICU's IANA-to-Windows map). */
int tt_nls_tz_key(WCHAR *buf, int n);
static bool wcs_eq(const WCHAR *a, const WCHAR *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
/* ---- the zone in use: the PC's, or one that a program set (timezones.h) */
extern bool tt_get_tz_override(void *tzi_out), tt_get_dtz_override(void *dtzi_out);   /* kernelbase_p3_ext.cpp, kernelbase_nls_ext.cpp */
extern void tt_set_tz_override(const void *tzi), tt_clear_tz_override(void), tt_set_dtz_override(const void *dtzi), tt_clear_dtz_override(void);
extern bool tt_tz_utc_ticks_to_local_for_year(const void *tz_in, int64_t u, int year, WORD *local_out);   /* kernel32_ext.cpp */
extern void tt_crt_zone_changed(void);       /* msvcrt_time.cpp */
extern "C" uint32_t tt_system_cookie(void);  /* kuser.cpp: one number per start of the PC */
extern void tt_kuser_zone_changed(void);     /* kuser.cpp */
bool tt_tz_is_set;                           /* a program set it */
uint32_t tt_zone_changes;                    /* goes up with every change of the zone; then the caches are emptied. Who fills one looks at it before and after */
static bool zone_in_use(TIME_ZONE_INFORMATION *tz)   /* false: the PC's */
{
    DYNAMIC_TIME_ZONE_INFORMATION d;
    if (!tt_get_dtz_override(&d)) return tt_get_tz_override(tz);
    *tz = d.tz;
    if (d.DynamicDaylightTimeDisabled) tz->StandardDate.wMonth = tz->DaylightDate.wMonth = 0;
    return true;
}
static int32_t set_zone_offset(const TIME_ZONE_INFORMATION &tz, int64_t t, bool *daylight)
{
    const int64_t u = (int64_t)tt_unix_sec_to_ft100(t), std_bias = (int64_t)tz.Bias + tz.StandardBias;
    int64_t off = -(int64_t)tz.Bias * 60, local; WORD f[8];
    if (ticks_to_systemtime_inline(u - std_bias * 600000000, f) && tt_tz_utc_ticks_to_local_for_year(&tz, u, f[0], f) && systemtime_to_ticks_inline(f, &local))
        off = (local - u) / 10000000;
    if (daylight) *daylight = tz.StandardDate.wMonth && tz.DaylightDate.wMonth && tz.DaylightBias != tz.StandardBias && off == -((int64_t)tz.Bias + tz.DaylightBias) * 60;
    return (int32_t)off;
}
static long gmtoff_at(int64_t t) { struct tm tm; return tt_localtime64(t, &tm) ? tm.tm_gmtoff : 0; }
/* For each year from 1900 on (the last one: every later year): is tm_isdst of the PC's zone set in winter? 0: not looked at yet,
 * 1: no, 2: yes, the time with the flag is behind the one without it (Ireland, Morocco since 2019). Bug: the flag was taken for
 * Windows' daylight time. */
static uint8_t year_flag[256];
static __attribute__((noinline, cold)) uint8_t look_at_year(unsigned i)
{
    const uint32_t changes = __atomic_load_n(&tt_zone_changes, __ATOMIC_ACQUIRE);
    const int64_t start = tt_days_from_civil(1900 + (int)i, 1, 1) * 86400;
    bool ahead = false, behind = false; struct tm a = {}, b;
    for (int d = 0; d < 366; d += 14) {   /* (Ramadan, the shortest such time, takes a month) */
        if (!tt_localtime64(start + d * 86400, &b)) break;
        if (d && (a.tm_isdst > 0) != (b.tm_isdst > 0)) {
            const struct tm &on = b.tm_isdst > 0 ? b : a, &no = b.tm_isdst > 0 ? a : b;
            if (on.tm_gmtoff > no.tm_gmtoff) ahead = true; else if (on.tm_gmtoff < no.tm_gmtoff) behind = true;
        }
        a = b;
    }
    const uint8_t v = behind && !ahead ? 2 : 1;
    __atomic_store_n(&year_flag[i], v, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&tt_zone_changes, __ATOMIC_SEQ_CST) != changes) __atomic_store_n(&year_flag[i], 0, __ATOMIC_RELAXED);
    return v;
}
static __attribute__((noinline, cold)) bool local_offset_set(int64_t t, bool *daylight, int32_t *off)
{
    TIME_ZONE_INFORMATION tz;
    if (!zone_in_use(&tz)) return false;
    *off = set_zone_offset(tz, t, daylight);
    return true;
}
int32_t tt_local_offset(int64_t t, bool *daylight)   /* util/time64.h */
{
    int32_t off;
    if (__builtin_expect(__atomic_load_n(&tt_tz_is_set, __ATOMIC_RELAXED), 0) && local_offset_set(t, daylight, &off)) return off;
    struct tm tm;
    if (!tt_localtime64(t, &tm)) { if (daylight) *daylight = false; return 0; }
    if (daylight) {
        const unsigned i = tm.tm_year < 0 ? 0 : tm.tm_year > 255 ? 255 : (unsigned)tm.tm_year;
        uint8_t v = __atomic_load_n(&year_flag[i], __ATOMIC_RELAXED);
        if (__builtin_expect(!v, 0)) v = look_at_year(i);
        *daylight = (tm.tm_isdst > 0) != (v == 2);
    }
    return (int32_t)tm.tm_gmtoff;
}
/* the first second in (a, b] whose offset differs from a's */
static int64_t offset_change(int64_t a, int64_t b)
{
    long o = gmtoff_at(a);
    while (b - a > 1) { int64_t m = a + (b - a) / 2; if (gmtoff_at(m) == o) a = m; else b = m; }
    return b;
}
static void rule_date(int64_t utc, long off_before, SYSTEMTIME *st)
{
    int64_t l = (utc + off_before + TT_FT_EPOCH_SEC) * 10000000;
    ticks_to_systemtime_inline(l, (WORD *)st);
    /* Win11: midnight transitions on non-Jan-1 days are encoded as 23:59:59.999 of the prior day. */
    if (!st->wHour && !st->wMinute && !st->wSecond && !(st->wMonth == 1 && st->wDay == 1)) ticks_to_systemtime_inline(l - 10000, (WORD *)st);
    st->wDay = (WORD)(st->wDay + 7 > tt_days_in_month(st->wYear, st->wMonth) ? 5 : (st->wDay - 1) / 7 + 1);
    st->wYear = 0;
}
static void copy_name(WCHAR *dst, const WCHAR *src) { size_t n = tt_wcslen(src); if (n > 31) n = 31; memcpy(dst, src, n * 2); dst[n] = 0; }
/* a year's offsets: segment k from beg[k] with off[k]; change k (k >= 1) at beg[k], from off[k - 1]; Windows' year is
 * the segments bi to bj */
struct year_offsets {
    enum { MAXSEG = 32 };
    long off[MAXSEG]; int64_t beg[MAXSEG + 1];   /* (not time_t: bug, a 32-bit program had no daylight saving time after 2037) */
    int bi, bj;
};
static void scan_year(int year, year_offsets *y)
{
    enum { MAXSEG = year_offsets::MAXSEG };
    long *off = y->off; int64_t *beg = y->beg;
    const int64_t start = tt_days_from_civil(year, 1, 1) * 86400, end = tt_days_from_civil(year + 1, 1, 1) * 86400;
    int n = 1;
    off[0] = gmtoff_at(start); beg[0] = start;
    for (int64_t t = start; t < end && n < MAXSEG; ) {      /* day steps; DST periods are never shorter than a day */
        int64_t nx = t + 86400 < end ? t + 86400 : end - 1;
        if (gmtoff_at(nx) != off[n - 1]) {
            t = offset_change(t, nx);                       /* on from the change: two changes may share a day */
            off[n] = gmtoff_at(t); beg[n++] = t;
            continue;
        }
        t = nx == end - 1 ? end : nx;
    }
    beg[n] = end;
    /* Windows holds two offsets a year: with more (Samoa 2011) the longest run with at most two stands for the year */
    int bi = 0, bj = 0; int64_t best = 0;
    for (int i = 0; i < n; i++) {
        long a = off[i], b = off[i];
        for (int j = i; j < n; j++) {
            if (off[j] != a && off[j] != b) { if (a != b) break; b = off[j]; }
            if (beg[j + 1] - beg[i] > best) { best = beg[j + 1] - beg[i]; bi = i; bj = j; }
        }
    }
    y->bi = bi; y->bj = bj;
}
/* TIME_ZONE_ID_STANDARD (1) / DAYLIGHT (2) at time now of that year, TIME_ZONE_ID_UNKNOWN (0) without DST */
static DWORD year_zone_id(const year_offsets &y, int64_t now)
{
    if (y.bi == y.bj) return 0;
    long dst = y.off[y.bi];   /* a single change (a new offset): the old one is the daylight time, whatever its sign */
    if (y.bj - y.bi > 1) for (int k = y.bi + 1; k <= y.bj; k++) if (y.off[k] > dst) dst = y.off[k];
    return gmtoff_at(now) == dst ? 2 : 1;
}
/* fills tz for a year; returns its id for now. The same rules as gen/gen_timezones.py year_tzi (the Time Zones keys): keep
 * both in step. */
static DWORD zone_for_year_uncached(int year, TIME_ZONE_INFORMATION *tz, WCHAR *key)
{
    year = std::clamp(year, 1901, 30827);   /* before: the local time of a town, to the second; after: no SYSTEMTIME has it */
    memset(tz, 0, sizeof *tz);
    year_offsets y; scan_year(year, &y);
    const long *off = y.off; const int64_t *beg = y.beg; const int bi = y.bi, bj = y.bj;
    const DWORD id = year_zone_id(y, tt_host_clock(CLOCK_REALTIME).sec);
    long first = off[bi], std_off = first, dst_off = first;
    int std_first = 0, std_last = 0, dst_first = 0, dst_last = 0;   /* the changes to each offset (0: none) */
    for (int k = bi + 1; k <= bj; k++) {
        if (off[k] < std_off) std_off = off[k];
        if (off[k] > dst_off) dst_off = off[k];
    }
    for (int k = bi + 1; k <= bj; k++) {
        int &f = off[k] == std_off ? std_first : dst_first, &l = off[k] == std_off ? std_last : dst_last;
        if (!f) f = k;
        l = k;
    }
    tz->Bias = (LONG)(-std_off / 60);
    WCHAR k[128] = {};
    if (!tt_nls_tz_key(k, 128)) { WCHAR *nm = tt_u2w(tzname[0], -1); copy_name(k, nm); free(nm); }
    if (key) memcpy(key, k, sizeof k);
    copy_name(tz->StandardName, k);
    WCHAR d[128]; memcpy(d, k, sizeof d);
    size_t kl = tt_wcslen(d);
    static const WCHAR std_w[] = { ' ', 'S', 't', 'a', 'n', 'd', 'a', 'r', 'd', ' ', 'T', 'i', 'm', 'e' };
    if (kl >= 14 && !memcmp(d + kl - 14, std_w, sizeof std_w)) {        /* "X Standard Time" -> "X Daylight Time" */
        static const WCHAR day_w[] = { 'D', 'a', 'y', 'l', 'i', 'g', 'h', 't' };
        memcpy(d + kl - 13, day_w, sizeof day_w);
    }
    copy_name(tz->DaylightName, d);
    if (bi == bj) {                                                    /* no DST this year */
        static const WCHAR utc[] = { 'U', 'T', 'C', 0 };
        tz->DaylightBias = wcs_eq(k, utc) ? 0 : -60;                   /* as Windows' Time Zones keys */
        return id;
    }
    SYSTEMTIME jan1 = {}; jan1.wMonth = 1; jan1.wDay = 1;                /* one change (a new offset): Windows' 1 January form */
    jan1.wDayOfWeek = (WORD)(((beg[0] / 86400 + 4) % 7 + 7) % 7);   /* 1970-01-01: Thursday */
    if (bj - bi == 1) {
        /* Single transition in the year (e.g. permanent offset change): new offset is Bias,
         * transition is StandardDate, DaylightDate is Jan 1, DaylightBias = -(old - new). */
        tz->Bias = (LONG)(-off[bj] / 60);
        tz->DaylightBias = (LONG)(-(off[bi] - off[bj]) / 60);
        rule_date(beg[bj], off[bi], &tz->StandardDate);
        tz->DaylightDate = jan1;
        return id;
    }
    tz->DaylightBias = (LONG)(-(dst_off - std_off) / 60);
    /* more than two changes (Ramadan breaks): the other offset's period from its first start to its last end */
    int to_std = first == std_off ? std_last : std_first, to_dst = first == std_off ? dst_first : dst_last;
    if (to_std) rule_date(beg[to_std], off[to_std - 1], &tz->StandardDate); else tz->StandardDate = jan1;
    if (to_dst) rule_date(beg[to_dst], off[to_dst - 1], &tz->DaylightDate); else tz->DaylightDate = jan1;
    return id;
}
/* the year's rules take a scan of the year (~370 localtime calls + ICU): programs that ask per log line
 * get the answer of the last minute for the same year and TZ; whether DST is on now is worked out each time */
struct zone_cache { int year; int64_t at; DWORD id; TIME_ZONE_INFORMATION tz; WCHAR key[128]; char tzenv[128]; };
static zone_cache zcache[2];
static pthread_rwlock_t zcache_lock = PTHREAD_RWLOCK_INITIALIZER;
/* the zone changed: every cache of it, together (bug: each was renewed at its own time, or never) */
void tt_tz_invalidate_cache(void)
{
    __atomic_add_fetch(&tt_zone_changes, 1, __ATOMIC_SEQ_CST);
    for (uint8_t &v : year_flag) __atomic_store_n(&v, 0, __ATOMIC_RELAXED);
    { tt::SysvScopedWrLock l(zcache_lock); memset(zcache, 0, sizeof(zcache)); }
    tt_crt_zone_changed();
    __atomic_store_n(&g_local_tz_cache, 0, __ATOMIC_SEQ_CST);
}
/* The PC's zone, asked for once a second (kuser.cpp) and before a year's rules are worked out: another /etc/localtime? With TZ
 * set Linux does not look at that file. Uses an inotify watch on /etc and /etc/localtime so warm queries do 0 stat() syscalls. */
static const char *host_zone_look(void)
{
    static pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
    static bool known, inotify_tried;
    static int ifd = -1, wd_etc = -1, wd_target = -1;
    static dev_t dev; static ino_t ino; static time_t mtime; static long mtime_ns; static off_t size; static char env[128];
    const char *e = getenv("TZ");
    if (!e) e = "";
    {
        tt::SysvScopedRdLock l(lock);
        if (known && !strncmp(env, e, sizeof env - 1)) {
            if (e[0]) return e;
            if (ifd >= 0 && wd_etc >= 0 && wd_target >= 0) {
                struct pollfd pfd = { ifd, POLLIN, 0 };
                if (poll(&pfd, 1, 0) == 0) return e;
            }
        }
    }
    tt::SysvScopedWrLock l(lock);
    if (known && !strncmp(env, e, sizeof env - 1)) {
        if (e[0]) return e;
        if (ifd >= 0 && wd_etc >= 0 && wd_target >= 0) {
            struct pollfd pfd = { ifd, POLLIN, 0 };
            if (poll(&pfd, 1, 0) == 0) return e;
        }
    }
    if (!e[0]) {
        if (!inotify_tried) { inotify_tried = true; ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC); }
        if (ifd >= 0) {
            if (wd_etc < 0)
                wd_etc = inotify_add_watch(ifd, "/etc", IN_CREATE | IN_MOVED_TO | IN_DELETE | IN_MOVED_FROM | IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_ONLYDIR);
            int nwd = inotify_add_watch(ifd, "/etc/localtime", IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVE_SELF | IN_DELETE_SELF);
            if (wd_target >= 0 && wd_target != nwd) inotify_rm_watch(ifd, wd_target);
            wd_target = nwd;
            alignas(struct inotify_event) char evbuf[1024];
            for (;;) {
                ssize_t r = read(ifd, evbuf, sizeof evbuf);
                if (r > 0 || (r < 0 && errno == EINTR)) continue;
                break;
            }
        }
    }
    struct stat st = {};
    if (!e[0] && stat("/etc/localtime", &st)) { if (known) return e; st = {}; }   /* just being replaced; none at the start: one may come */
    if (known && dev == st.st_dev && ino == st.st_ino && mtime == st.st_mtim.tv_sec && mtime_ns == st.st_mtim.tv_nsec && size == st.st_size && !strncmp(env, e, sizeof env - 1)) return e;
    dev = st.st_dev; ino = st.st_ino; mtime = st.st_mtim.tv_sec; mtime_ns = st.st_mtim.tv_nsec; size = st.st_size; snprintf(env, sizeof env, "%s", e);
    if (!known) { known = true; return e; }            /* localtime_r reads it with its first call */
    tzset();
    tt_tz_invalidate_cache();
    return e;
}
void tt_host_zone_look(void) { host_zone_look(); }
/* what a program of this prefix set (timezones.h) */
static uint32_t zone_seen;   /* changes of the page that this process has taken over */
static void zone_apply(const tt_set_zone &z)
{
    if (z.kind == 2) tt_set_dtz_override(z.zone); else tt_clear_dtz_override();
    if (z.kind) tt_set_tz_override(z.zone); else tt_clear_tz_override();
    tt_tz_invalidate_cache();
}
bool tt_zone_news(void)
{
    const tt_zone_page *p = tt_reg_zone_page();
    return p && __atomic_load_n(&p->changes, __ATOMIC_ACQUIRE) != __atomic_load_n(&zone_seen, __ATOMIC_ACQUIRE);
}
void tt_zone_look(void)
{
    if (!tt_zone_news()) return;
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    const tt_zone_page *p = tt_reg_zone_page();
    tt_set_zone z; uint32_t n;
    tt::SysvScopedLock l(lock);
    do {   /* once more when the slot was filled anew meanwhile */
        n = __atomic_load_n(&p->changes, __ATOMIC_ACQUIRE);
        memcpy(&z, &p->slot[n & 1], sizeof z);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
    } while (__atomic_load_n(&p->changes, __ATOMIC_RELAXED) != n);
    if (n == zone_seen) return;
    if (z.boot != tt_system_cookie() || z.kind > 2) z.kind = 0;
    zone_apply(z);
    __atomic_store_n(&zone_seen, n, __ATOMIC_RELEASE);
}
/* the id of the host's zone now (year_zone_id): the year is looked at again when it, the offset or the zone changes */
static DWORD host_zone_id(void)
{
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static uint32_t gen; static int year = -1; static long off; static DWORD id;
    int64_t now = tt_host_clock(CLOCK_REALTIME).sec; struct tm tm = {}; tt_localtime64(now, &tm);
    uint32_t g = __atomic_load_n(&tt_zone_changes, __ATOMIC_ACQUIRE);
    tt::SysvScopedLock l(lock);
    if (gen != g || year != tm.tm_year || off != tm.tm_gmtoff) {
        year_offsets y; scan_year(tm.tm_year + 1900, &y);
        id = year_zone_id(y, now);
        gen = g; year = tm.tm_year; off = tm.tm_gmtoff;
    }
    return id;
}
/* a zone the program set: without the dates it has no daylight saving time */
static DWORD set_zone_id(const TIME_ZONE_INFORMATION &tz)
{
    if (tz.StandardDate.wMonth == 0 || tz.DaylightDate.wMonth == 0) return 0 /* TIME_ZONE_ID_UNKNOWN */;
    bool daylight; set_zone_offset(tz, tt_host_clock(CLOCK_REALTIME).sec, &daylight);   /* (bug: whether the PC's zone has it now) */
    return daylight ? 2u /* TIME_ZONE_ID_DAYLIGHT */ : 1u /* TIME_ZONE_ID_STANDARD */;
}
/* What GetTimeZoneInformation returns, for the page (kuser.cpp) and NtQuerySystemInformation: without the zone's names, for
 * which ICU would be loaded at every start. Bug: tm_isdst, which does not tell a zone without daylight saving time
 * (Windows: 0) and is the other way round in Ireland. */
DWORD tt_tz_id_now(void)
{
    TIME_ZONE_INFORMATION tz;
    return zone_in_use(&tz) ? set_zone_id(tz) : host_zone_id();
}
static DWORD zone_for_year(int year, TIME_ZONE_INFORMATION *tz, WCHAR *key,
                           const int64_t *now_in = nullptr, const long *gmtoff_in = nullptr, const char *tz_env_in = nullptr)
{
    const char *e = tz_env_in ? tz_env_in : host_zone_look();
    int64_t now = now_in ? *now_in : tt_host_clock(CLOCK_REALTIME).sec;
    zone_cache hit = {};
    bool found = false;
    {
        tt::SysvScopedRdLock l(zcache_lock);
        for (zone_cache &c : zcache)
            if (c.at && c.year == year && now - c.at < 60 && now >= c.at && !strncmp(c.tzenv, e, sizeof c.tzenv - 1)) {
                hit = c;
                found = true;
                break;
            }
    }
    if (found) {
        *tz = hit.tz; if (key) memcpy(key, hit.key, sizeof hit.key);
        DWORD id = hit.id;
        if (id) {
            long off = gmtoff_in ? *gmtoff_in : gmtoff_at(now);
            id = off == -(long)(hit.tz.Bias + hit.tz.DaylightBias) * 60 && hit.tz.DaylightBias ? 2 : 1;
        }
        return id;
    }
    const uint32_t changes = __atomic_load_n(&tt_zone_changes, __ATOMIC_ACQUIRE);
    zone_cache c = {}; c.year = year; c.at = now; snprintf(c.tzenv, sizeof c.tzenv, "%s", e);
    c.id = zone_for_year_uncached(year, &c.tz, c.key);
    {
        tt::SysvScopedWrLock l(zcache_lock);
        if (__atomic_load_n(&tt_zone_changes, __ATOMIC_ACQUIRE) == changes) { zcache[1] = zcache[0]; zcache[0] = c; }
    }
    *tz = c.tz; if (key) memcpy(key, c.key, sizeof c.key);
    return c.id;
}
static void pack_tzi(const TIME_ZONE_INFORMATION &tz, uint8_t tzi[44])
{
    memcpy(tzi, &tz.Bias, 4); memcpy(tzi + 4, &tz.StandardBias, 4); memcpy(tzi + 8, &tz.DaylightBias, 4);
    memcpy(tzi + 12, &tz.StandardDate, 16); memcpy(tzi + 28, &tz.DaylightDate, 16);
}
/* the host zone as the registry keeps it (src/registry.cpp seed_zone; plain code, no TEB): REG_TZI_FORMAT (Bias,
 * StandardBias, DaylightBias, StandardDate, DaylightDate: 44 bytes) of this year and of TT_TZ_FIRST..TT_TZ_LAST (its
 * Time Zones key, from the tzdata of now), the key, standard and daylight names */
bool tt_tz_host_registry(uint8_t tzi[44], uint8_t years[][44], WCHAR key[128], WCHAR std_name[32], WCHAR dlt_name[32])
{
    int64_t now = tt_host_clock(CLOCK_REALTIME).sec; struct tm tm = {}; tt_localtime64(now, &tm);
    TIME_ZONE_INFORMATION tz;
    for (int y = TT_TZ_FIRST; y <= TT_TZ_LAST; y++) { zone_for_year_uncached(y, &tz, nullptr); pack_tzi(tz, years[y - TT_TZ_FIRST]); }
    zone_for_year(tm.tm_year + 1900, &tz, key, &now, &tm.tm_gmtoff);
    pack_tzi(tz, tzi);
    memcpy(std_name, tz.StandardName, sizeof tz.StandardName); memcpy(dlt_name, tz.DaylightName, sizeof tz.DaylightName);
    WCHAR win[128];
    return tt_nls_tz_key(win, 128) > 0;   /* false: the key is tzname's ("+03"), not a Windows zone ID */
}
static bool same_zone(const TIME_ZONE_INFORMATION &a, const TIME_ZONE_INFORMATION &b)
{
    return a.Bias == b.Bias && a.StandardBias == b.StandardBias && a.DaylightBias == b.DaylightBias && !memcmp(&a.StandardDate, &b.StandardDate, sizeof a.StandardDate)
        && !memcmp(&a.DaylightDate, &b.DaylightDate, sizeof a.DaylightDate) && wcs_eq(a.StandardName, b.StandardName) && wcs_eq(a.DaylightName, b.DaylightName);
}
/* F_OFD_SETLK on TT_ZONE_PAGE_AT serializes concurrent tt_zone_set writers independently of REGSP-1's flock(LOCK_SH). */
static bool zone_page_lock_for(int fd, unsigned ms)
{
    const uint64_t end = tt_host_monotonic_100ns() + (uint64_t)ms * 10000u;
    for (;;) {
        if (tt_byte_lock(fd, TT_ZONE_PAGE_AT, F_WRLCK)) return true;
        if (errno != EAGAIN && errno != EACCES) return false;
        if (tt_host_monotonic_100ns() >= end) return false;
        struct timespec ts = { 0, 1000000 };
        tt_nosuspend_enter();
        tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_promote_nested_suspend();
        nanosleep(&ts, nullptr);
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
        tt_nosuspend_leave();
    }
}
/* timezones.h. The PC's own zone set again: the zone follows the PC's from then on */
void tt_zone_set(uint32_t kind, const void *zone)
{
    tt::KeepErrno keep_errno;
    tt_set_zone z = {}; DYNAMIC_TIME_ZONE_INFORMATION d = {}; TIME_ZONE_INFORMATION host; WCHAR key[128];
    memcpy(&d, zone, kind == 2 ? sizeof z.zone : sizeof d.tz);
    d.tz.StandardName[31] = d.tz.DaylightName[31] = d.TimeZoneKeyName[127] = 0;
    static_assert(sizeof d == sizeof z.zone, "DYNAMIC_TIME_ZONE_INFORMATION");
    memcpy(z.zone, &d, sizeof d);
    int64_t now = tt_host_clock(CLOCK_REALTIME).sec; struct tm tm = {}; tt_localtime64(now, &tm);
    zone_for_year(tm.tm_year + 1900, &host, key, &now, &tm.tm_gmtoff);
    const bool own = same_zone(d.tz, host) && (kind == 1 || (!d.DynamicDaylightTimeDisabled && wcs_eq(d.TimeZoneKeyName, key)));
    z.kind = own ? 0 : kind; z.boot = tt_system_cookie();
    tt_zone_page *p = tt_reg_zone_page();
    int fd = -1;
    if (p && tt_prefix) {
        size_t plen = strlen(tt_prefix) + sizeof("/registry.gen");
        std::unique_ptr<char[]> path(new (std::nothrow) char[plen]);
        if (path) {
            snprintf(path.get(), plen, "%s/registry.gen", tt_prefix);
            do { fd = open(path.get(), O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
            if (fd >= 0) {
                struct stat st;
                if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
                    close(fd);
                    fd = -1;
                }
            }
        }
    }
    bool shared_ok = false;
    if (fd >= 0) {
        tt::NoSuspend ns;
        if (zone_page_lock_for(fd, 1000)) {
            const uint32_t n = __atomic_load_n(&p->changes, __ATOMIC_ACQUIRE) + 1;
            memcpy(&p->slot[n & 1], &z, sizeof z);
            __atomic_store_n(&p->changes, n, __ATOMIC_RELEASE);
            shared_ok = true;
        }
        close(fd);
    }
    if (shared_ok) tt_zone_look();
    else zone_apply(z);   /* a prefix that cannot be written: for this process only */
    tt_kuser_zone_changed();
}
/* Lock-free seqlock snapshot for GetTimeZoneInformation / GetDynamicTimeZoneInformation:
 * invalidated immediately by tt_zone_changes (tt_tz_invalidate_cache / tt_zone_set), tt_tz_is_set,
 * cross-process registry.gen zone_page->changes, or after 1 s (aligned with kuser.cpp). */
struct tz_fast_snap {
    uint32_t seq;                         /* 0 = empty, odd = writing, even = stable */
    uint32_t zone_gen;                    /* tt_zone_changes when built */
    uint32_t zone_seen_snap;              /* zone_seen when built */
    uint32_t tz_override_active;          /* tt_tz_is_set when built */
    DWORD tz_id;                          /* TIME_ZONE_ID_* */
    const uint32_t *zone_page_changes;    /* &tt_reg_zone_page()->changes (or nullptr) */
    alignas(8) uint64_t valid_from_ft;    /* UTC FILETIME (100ns) when built */
    alignas(8) uint64_t valid_until_ft;   /* valid_from_ft + 1s (10000000 ticks) */
    DYNAMIC_TIME_ZONE_INFORMATION dtz;    /* prefix dtz.tz == TIME_ZONE_INFORMATION */
};
static tz_fast_snap g_tz_snap;
static pthread_mutex_t g_tz_snap_lock = PTHREAD_MUTEX_INITIALIZER;
static_assert(sizeof(TIME_ZONE_INFORMATION) % 4 == 0 && sizeof(DYNAMIC_TIME_ZONE_INFORMATION) % 4 == 0, "tz dword size");
static TT_K32_AI void tz_snap_store_u64(uint64_t *p, uint64_t v)
{
#ifdef __i386__
    uint32_t *h = (uint32_t *)p;
    __atomic_store_n(h, (uint32_t)v, __ATOMIC_RELAXED);
    __atomic_store_n(h + 1, (uint32_t)(v >> 32), __ATOMIC_RELAXED);
#else
    __atomic_store_n(p, v, __ATOMIC_RELAXED);
#endif
}
static WINAPI __attribute__((noinline, cold)) DWORD tz_get_slow_ms(void *out, bool dynamic)
{
    tt_zone_look();
    const bool ov0 = __atomic_load_n(&tt_tz_is_set, __ATOMIC_ACQUIRE);
    const char *tz_env = ov0 ? nullptr : host_zone_look();
    const uint32_t gen = __atomic_load_n(&tt_zone_changes, __ATOMIC_ACQUIRE);
    const uint32_t zseen = __atomic_load_n(&zone_seen, __ATOMIC_ACQUIRE);
    const tt_zone_page *zp = tt_reg_zone_page();
    const bool ov = __atomic_load_n(&tt_tz_is_set, __ATOMIC_ACQUIRE);
    const uint64_t now_ft = tt_kuser_system_time();
    DYNAMIC_TIME_ZONE_INFORMATION d = {};
    DWORD id;
    if (tt_get_dtz_override(&d)) id = d.DynamicDaylightTimeDisabled ? 0u /* TIME_ZONE_ID_UNKNOWN */ : set_zone_id(d.tz);
    else if (tt_get_tz_override(&d.tz)) id = set_zone_id(d.tz);
    else {
        if (!tz_env) tz_env = host_zone_look();
        int64_t now = tt_host_clock(CLOCK_REALTIME).sec; struct tm tm = {}; tt_localtime64(now, &tm);
        id = zone_for_year(tm.tm_year + 1900, &d.tz, d.TimeZoneKeyName, &now, &tm.tm_gmtoff, tz_env);
    }
    {
        tt::SysvScopedLock l(g_tz_snap_lock);
        if (__atomic_load_n(&tt_zone_changes, __ATOMIC_SEQ_CST) == gen &&
            __atomic_load_n(&tt_tz_is_set, __ATOMIC_ACQUIRE) == ov &&
            (!zp || __atomic_load_n(&zp->changes, __ATOMIC_ACQUIRE) == zseen)) {
            uint32_t s = __atomic_load_n(&g_tz_snap.seq, __ATOMIC_RELAXED);
            __atomic_store_n(&g_tz_snap.seq, s + 1u, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_RELEASE);
            __atomic_store_n(&g_tz_snap.zone_gen, gen, __ATOMIC_RELAXED);
            __atomic_store_n(&g_tz_snap.zone_seen_snap, zseen, __ATOMIC_RELAXED);
            __atomic_store_n(&g_tz_snap.tz_override_active, ov ? 1u : 0u, __ATOMIC_RELAXED);
            __atomic_store_n(&g_tz_snap.tz_id, id, __ATOMIC_RELAXED);
            __atomic_store_n(&g_tz_snap.zone_page_changes, zp ? &zp->changes : nullptr, __ATOMIC_RELAXED);
            tz_snap_store_u64(&g_tz_snap.valid_from_ft, now_ft);
            tz_snap_store_u64(&g_tz_snap.valid_until_ft, now_ft + 10000000ull);
            const uint32_t *src = (const uint32_t *)&d;
            uint32_t *dst = (uint32_t *)&g_tz_snap.dtz;
            for (size_t i = 0; i < sizeof(d) / 4; i++) __atomic_store_n(dst + i, src[i], __ATOMIC_RELAXED);
            __atomic_store_n(&g_tz_snap.seq, s + 2u, __ATOMIC_RELEASE);
        }
    }
    const size_t sz = dynamic ? sizeof(DYNAMIC_TIME_ZONE_INFORMATION) : sizeof(TIME_ZONE_INFORMATION);
    if (!tt_poke_copy(out, &d, sz)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return (DWORD)-1; }
    return id;
}
template <typename T> static TT_K32_AI bool tz_try_fast(T *out_local, DWORD *id_out)
{
    uint32_t s1 = __atomic_load_n(&g_tz_snap.seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect(s1 == 0 || (s1 & 1u), 0)) return false;
    uint32_t gen = __atomic_load_n(&g_tz_snap.zone_gen, __ATOMIC_RELAXED);
    uint32_t zseen = __atomic_load_n(&g_tz_snap.zone_seen_snap, __ATOMIC_RELAXED);
    uint32_t ov = __atomic_load_n(&g_tz_snap.tz_override_active, __ATOMIC_RELAXED);
    DWORD id = __atomic_load_n(&g_tz_snap.tz_id, __ATOMIC_RELAXED);
    const uint32_t *zpc = __atomic_load_n(&g_tz_snap.zone_page_changes, __ATOMIC_RELAXED);
    uint64_t vfrom = tsc_field(&g_tz_snap.valid_from_ft);
    uint64_t vuntil = tsc_field(&g_tz_snap.valid_until_ft);
    if (__builtin_expect(gen != __atomic_load_n(&tt_zone_changes, __ATOMIC_ACQUIRE) ||
                         (ov != 0) != __atomic_load_n(&tt_tz_is_set, __ATOMIC_ACQUIRE), 0))
        return false;
    uint64_t now_ft = tt_kuser_system_time();
    if (__builtin_expect(now_ft < vfrom || now_ft >= vuntil, 0)) return false;
    const uint32_t *src = (const uint32_t *)&g_tz_snap.dtz;
    uint32_t *dst = (uint32_t *)out_local;
    for (size_t i = 0; i < sizeof(T) / 4; i++) dst[i] = __atomic_load_n(src + i, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (__builtin_expect(__atomic_load_n(&g_tz_snap.seq, __ATOMIC_RELAXED) != s1, 0)) return false;
    if (__builtin_expect(zpc && __atomic_load_n(zpc, __ATOMIC_ACQUIRE) != zseen, 0)) return false;
    *id_out = id;
    return true;
}
static WINAPI TT_K32_NOSP DWORD tt_GetTimeZoneInformation(TIME_ZONE_INFORMATION *tz)
{
    if (__builtin_expect(!tz, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (DWORD)-1; }
    if (__builtin_expect(!tt_mem_writable(tz, sizeof *tz), 0)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return (DWORD)-1; }
    TIME_ZONE_INFORMATION local;
    DWORD res;
    if (__builtin_expect(tz_try_fast(&local, &res), 1)) {
        if (__builtin_expect(!tt_poke_copy(tz, &local, sizeof local), 0)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return (DWORD)-1; }
        return res;
    }
    return tz_get_slow_ms(tz, false);
}
static WINAPI TT_K32_NOSP DWORD tt_GetDynamicTimeZoneInformation(DYNAMIC_TIME_ZONE_INFORMATION *dtz)
{
    if (__builtin_expect(!dtz, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (DWORD)-1; }
    if (__builtin_expect(!tt_mem_writable(dtz, sizeof *dtz), 0)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return (DWORD)-1; }
    DYNAMIC_TIME_ZONE_INFORMATION local;
    DWORD res;
    if (__builtin_expect(tz_try_fast(&local, &res), 1)) {
        if (__builtin_expect(!tt_poke_copy(dtz, &local, sizeof local), 0)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return (DWORD)-1; }
        return res;
    }
    return tz_get_slow_ms(dtz, true);
}
/* the rules for one year: the host zone's (dtz NULL, or its key name) from the host's tz database; another
 * zone's from its Time Zones key (Dynamic DST, src/timezones.cpp); a key the registry lacks keeps the rules
 * given by value */
static WINAPI BOOL tt_GetTimeZoneInformationForYear(USHORT year, DYNAMIC_TIME_ZONE_INFORMATION *dtz, TIME_ZONE_INFORMATION *out)
{
    if (!out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(out, sizeof *out)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    DYNAMIC_TIME_ZONE_INFORMATION dtz_snap = {};
    const DYNAMIC_TIME_ZONE_INFORMATION *pdtz = nullptr;
    if (dtz) {
        if (!tt_peek_copy(&dtz_snap, dtz, sizeof dtz_snap)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        dtz_snap.TimeZoneKeyName[127] = 0;
        pdtz = &dtz_snap;
    }
    WCHAR key[128] = {};
    TIME_ZONE_INFORMATION tz; DYNAMIC_TIME_ZONE_INFORMATION set;
    tt_zone_look();
    if (!pdtz && tt_get_dtz_override(&set)) pdtz = &set;
    else if (!pdtz && tt_get_tz_override(&tz)) {
        if (!tt_poke_copy(out, &tz, sizeof tz)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        return TRUE;
    }
    zone_for_year(year, &tz, key);
    if (pdtz && (pdtz == &set || pdtz->TimeZoneKeyName[0]) && !wcs_eq(pdtz->TimeZoneKeyName, key)) {
        uint8_t tzi[44];
        if (tt_tz_registry_year(pdtz->TimeZoneKeyName, year, tzi, tz.StandardName, tz.DaylightName)) {
            memcpy(&tz.Bias, tzi, 4); memcpy(&tz.StandardBias, tzi + 4, 4); memcpy(&tz.DaylightBias, tzi + 8, 4);
            memcpy(&tz.StandardDate, tzi + 12, 16); memcpy(&tz.DaylightDate, tzi + 28, 16);
            if (!tt_poke_copy(out, &tz, sizeof tz)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
            return TRUE;
        }
        if (pdtz != &set && (pdtz->DynamicDaylightTimeDisabled || !pdtz->tz.StandardName[0])) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
        if (!tt_poke_copy(out, &pdtz->tz, sizeof pdtz->tz)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        return TRUE;
    }
    if (!tt_poke_copy(out, &tz, sizeof tz)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
/* the zone key's Dynamic DST years (FirstEntry..LastEntry); ERROR_FILE_NOT_FOUND for a zone without (one whose
 * rules never changed, W. Europe) or an unknown key, as on Windows */
static WINAPI DWORD tt_GetDynamicTimeZoneInformationEffectiveYears(const DYNAMIC_TIME_ZONE_INFORMATION *dtz, DWORD *first, DWORD *last)
{
    if (!dtz || !first || !last) return ERROR_INVALID_PARAMETER;
    DYNAMIC_TIME_ZONE_INFORMATION dtz_snap = {};
    if (!tt_peek_copy(&dtz_snap, dtz, sizeof dtz_snap) || !tt_mem_writable(first, sizeof *first) || !tt_mem_writable(last, sizeof *last))
        return 998 /* ERROR_NOACCESS */;
    dtz_snap.TimeZoneKeyName[127] = 0;
    DWORD f = 0, l = 0;
    DWORD err = tt_tz_registry_years(dtz_snap.TimeZoneKeyName, &f, &l);
    if (err) return err;
    if (!tt_poke(first, f) || !tt_poke(last, l)) return 998 /* ERROR_NOACCESS */;
    return 0;
}

/* ------------------------------------------------------------------ NLS / strings */
/* The code page tables, GetACP and the code page queries live in codepage.cpp; UTF-8 is here. */
#define CP_ACP 0
#define CP_UTF8 65001


/* ---- UTF-8 <-> UTF-16 with Windows' rules (the RtlUTF8ToUnicodeN / RtlUnicodeToUTF8N vectors in Wine's
 * ntdll rtlstr.c tests, observed on Windows 10): an unpaired surrogate becomes U+FFFD (EF BF BD); an
 * invalid UTF-8 sequence (overlong, encoded surrogate, beyond U+10FFFF, stray continuation byte, cut
 * short) becomes one U+FFFD per invalid prefix and decoding resumes at the first byte that does not
 * belong to it. MB_ERR_INVALID_CHARS / WC_ERR_INVALID_CHARS turn either into ERROR_NO_UNICODE_TRANSLATION.
 * A too-small buffer gets what fits (never half a character) and ERROR_INSUFFICIENT_BUFFER. Before, an
 * unpaired surrogate came out as CESU bytes (ED A0 80) and invalid UTF-8 decoded as garbage code points. */
static unsigned utf8_decode(unsigned char ch, const unsigned char **str, const unsigned char *end)
{
    /* continuation bytes after a lead byte 0xC0-0xFF */
    static const unsigned char follow[64] = {
        0,0,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
        2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2, 3,3,3,3,3,0,0,0,0,0,0,0,0,0,0,0 };
    static const unsigned char mask[4] = { 0x7f, 0x1f, 0x0f, 0x07 };
    if (ch < 0xC0) return ~0u;                       /* a continuation byte on its own */
    unsigned len = follow[ch - 0xC0], res = ch & mask[len], c;
    const unsigned char *s = *str;
    auto next = [&]() { return s < end && (c = *s ^ 0x80u) < 0x40; };
    switch (len) {
    case 3:
        if (!next()) break;
        res = (res << 6) | c; s++;
        if (res < 0x10) break;                        /* overlong */
        /* fall through */
    case 2:
        if (!next()) break;
        res = (res << 6) | c;
        if (res >= 0x110000 >> 6) break;              /* beyond U+10FFFF: this byte starts anew */
        s++;
        if (res < 0x20) break;                        /* overlong */
        if (res >= 0xd800 >> 6 && res <= 0xdfff >> 6) break;   /* an encoded surrogate */
        /* fall through */
    case 1:
        if (!next()) break;
        res = (res << 6) | c; s++;
        if (res < 0x80) break;                        /* overlong */
        *str = s;
        return res;
    }
    *str = s;
    return ~0u;
}
/* ASCII runs go 8 characters at a time with SSE2 (the common case; the conversions run on every A-API call
 * of a program and must not be slower than the old lenient ones). Locals instead of *invalid: stores
 * through the char/WCHAR output may alias it and would force reloads. */
/* no_sanitize_address/thread: len_a/len_w read whole aligned words past the terminator on purpose (make asan/tsan) */
__attribute__((no_sanitize_address, no_sanitize_thread)) static inline uint64_t load8(const void *p) { uint64_t v; memcpy(&v, p, 8); return v; }
/* strlen / wcslen for srclen -1 without a call into SysV libc (which would make the ms_abi exports
 * spill xmm6-15 on every call): aligned 8-byte words never cross into an unmapped page */
static inline int len_a(const char *s)
{
    const char *p = s;
    for (; (uintptr_t)p & 7; p++) if (!*p) return (int)(p - s);
    for (;; p += 8) {
        uint64_t v = load8(p);
        if ((v - 0x0101010101010101ull) & ~v & 0x8080808080808080ull) break;
    }
    while (*p) p++;
    return (int)(p - s);
}
static inline int len_w(const WCHAR *s)
{
    const WCHAR *p = s;
    if ((uintptr_t)p & 1) { while (*p) p++; return (int)(p - s); }   /* a misaligned string: plain loop */
    for (; (uintptr_t)p & 7; p++) if (!*p) return (int)(p - s);
    for (;; p += 4) {
        uint64_t v = load8(p);
        if ((v - 0x0001000100010001ull) & ~v & 0x8000800080008000ull) break;
    }
    while (*p) p++;
    return (int)(p - s);
}
/* the UTF-16 length (out NULL) or the converted text; -1: out too small (what fits is written) */
static int utf8_to_wide(const char *src, int n, WCHAR *out, int outlen, bool *invalid)
{
    const unsigned char *p = (const unsigned char *)src, *e = p + n;
    int k = 0;
    bool bad = false;
    while (p < e) {
        if (e - p >= 8) {
            __m128i v = _mm_loadl_epi64((const __m128i *)p);
            if (!(_mm_movemask_epi8(v) & 0xFF)) {
                if (out) {
                    if (outlen - k < 8) { for (; k < outlen; k++) out[k] = *p++; return -1; }
                    _mm_storeu_si128((__m128i *)(out + k), _mm_unpacklo_epi8(v, _mm_setzero_si128()));
                }
                p += 8; k += 8;
                continue;
            }
        }
        unsigned char ch = *p++;
        unsigned cp = ch < 0x80 ? ch : utf8_decode(ch, &p, e);
        if (cp == ~0u) { cp = 0xFFFD; bad = true; }
        if (cp < 0x10000) {
            if (out) { if (k >= outlen) { *invalid |= bad; return -1; } out[k] = (WCHAR)cp; }
            k++;
        } else {
            if (out) {
                if (outlen - k < 2) { if (k < outlen) out[k] = (WCHAR)(0xD800 + ((cp - 0x10000) >> 10)); *invalid |= bad; return -1; }   /* the high surrogate fits: written (Win11) */
                out[k] = (WCHAR)(0xD800 + ((cp - 0x10000) >> 10)); out[k + 1] = (WCHAR)(0xDC00 + (cp & 0x3FF));
            }
            k += 2;
        }
    }
    *invalid |= bad;
    return k;
}
static int wide_to_utf8(const WCHAR *w, int n, char *out, int outlen, bool *invalid)
{
    int k = 0, i = 0;
    bool bad = false;
    while (i < n) {
        if (n - i >= 8) {
            __m128i v = _mm_loadu_si128((const __m128i *)(w + i));
            if (_mm_movemask_epi8(_mm_cmpeq_epi16(_mm_and_si128(v, _mm_set1_epi16((short)0xFF80)), _mm_setzero_si128())) == 0xFFFF) {
                if (out) {
                    if (outlen - k < 8) { while (k < outlen) out[k++] = (char)w[i++]; return -1; }
                    _mm_storel_epi64((__m128i *)(out + k), _mm_packus_epi16(v, v));
                }
                i += 8; k += 8;
                continue;
            }
        }
        unsigned c = w[i++];
        int m;
        if (c < 0x80) m = 1;
        else if (c < 0x800) m = 2;
        else if (c < 0xD800 || c >= 0xE000) m = 3;
        else if (c < 0xDC00 && i < n && w[i] >= 0xDC00 && w[i] < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (w[i++] - 0xDC00u); m = 4; }
        else { c = 0xFFFD; bad = true; m = 3; }   /* unpaired surrogate */
        if (out) {
            if (outlen - k < m) { *invalid |= bad; return -1; }
            char *o = out + k;
            switch (m) {
            case 1: o[0] = (char)c; break;
            case 2: o[0] = (char)(0xC0 | (c >> 6)); o[1] = (char)(0x80 | (c & 0x3F)); break;
            case 3: o[0] = (char)(0xE0 | (c >> 12)); o[1] = (char)(0x80 | ((c >> 6) & 0x3F)); o[2] = (char)(0x80 | (c & 0x3F)); break;
            default: o[0] = (char)(0xF0 | (c >> 18)); o[1] = (char)(0x80 | ((c >> 12) & 0x3F)); o[2] = (char)(0x80 | ((c >> 6) & 0x3F)); o[3] = (char)(0x80 | (c & 0x3F));
            }
        }
        k += m;
    }
    *invalid |= bad;
    return k;
}

#define MB_ERR_INVALID_CHARS_ 0x08
#ifndef ERROR_NO_UNICODE_TRANSLATION
#define ERROR_NO_UNICODE_TRANSLATION 1113
#endif
#define WC_ERR_INVALID_CHARS_ 0x80
/* Checks in Windows' order (Wine's codepage.c tests): parameters, the code page, then the flags. The
 * flags every code page knows are accepted for UTF-8 too (Windows 10 1709+): programs pass
 * WC_NO_BEST_FIT_CHARS or MB_PRECOMPOSED with CP_ACP, which may be UTF-8. Table code pages are in
 * codepage.cpp; CP_SYMBOL (42) maps bytes from 0x20 up to U+F020-U+F0FF. */
static WINAPI __attribute__((noinline)) int mb2wc_other(UINT cp, DWORD flags, const char *s, int n, LPWSTR out, int outlen)
{
    if (cp == 42) {
        if (flags) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
        if (!outlen) return n;
        int k = n < outlen ? n : outlen;
        for (int i = 0; i < k; i++) { unsigned char c = (unsigned char)s[i]; out[i] = c < 0x20 ? c : (WCHAR)(c + 0xF000); }
        if (k < n) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        return k;
    }
    if (cp == 65000) {   /* UTF-7: no flags at all, not even MB_PRECOMPOSED */
        if (flags) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
        int k = tt_utf7_mbstowcs(s, n, out, outlen);
        if (k < 0) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        return k;
    }
    const cp_table *t = tt_cp_find(cp);
    if (!t) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if ((flags & ~0xFu) || (flags & 3) == 3) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }   /* MB_PRECOMPOSED with MB_COMPOSITE too (bug: accepted) */
    int k = tt_cp_mbstowcs(t, flags, s, n, out, outlen);
    if (k == -1) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (k == -2) { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION); return 0; }
    return k;
}
static WINAPI int tt_MultiByteToWideChar(UINT cp, DWORD flags, LPCSTR s, int slen, LPWSTR out, int outlen)
{
    if (!s || !slen || (!out && outlen) || outlen < 0 || (outlen && (const void *)s == (const void *)out)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    int n = slen < 0 ? len_a(s) + 1 : slen;
    if (cp <= 3) cp = tt_cp_resolve(cp);
    if (cp != CP_UTF8) {
        if (const cp_table *t = cp == tt_acp ? tt_acp_table : nullptr) {   /* the ANSI code page: no lookup */
            if ((flags & ~0xFu) || (flags & 3) == 3) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }   /* MB_PRECOMPOSED with MB_COMPOSITE too */
            int k = tt_cp_mbstowcs(t, flags, s, n, out, outlen);
            if (k >= 0) return k;
            tt_set_last_error(k == -1 ? ERROR_INSUFFICIENT_BUFFER : ERROR_NO_UNICODE_TRANSLATION);
            return 0;
        }
        return mb2wc_other(cp, flags, s, n, out, outlen);
    }
    if (flags & ~0xFu /* PRECOMPOSED COMPOSITE USEGLYPHCHARS ERR_INVALID_CHARS */) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    bool invalid = false;
    int k = utf8_to_wide(s, n, outlen ? out : NULL, outlen, &invalid);
    if (k < 0) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (invalid && (flags & MB_ERR_INVALID_CHARS_)) { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION); return 0; }
    return k;
}
/* DISCARDNS SEPCHARS DEFAULTCHAR ERR_INVALID_CHARS COMPOSITECHECK NO_BEST_FIT_CHARS */
#define WC_FLAGS_ (0x10u | 0x20u | 0x40u | 0x80u | 0x200u | 0x400u)
static WINAPI __attribute__((noinline)) int wc2mb_other(UINT cp, DWORD flags, LPCWSTR w, int n, LPSTR out, int outlen, LPCSTR def, BOOL *used)
{
    if (cp == 42) {
        if (flags) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
        if (def || used) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (!outlen) {
            for (int i = 0; i < n; i++) {
                if (w[i] >= 0x20 && (w[i] < 0xF020 || w[i] >= 0xF100)) {
                    tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION);
                    return 0;
                }
            }
            return n;
        }
        int k = n < outlen ? n : outlen;
        for (int i = 0; i < k; i++) {
            if (w[i] < 0x20) out[i] = (char)w[i];
            else if (w[i] >= 0xF020 && w[i] < 0xF100) out[i] = (char)(w[i] - 0xF000);
            else { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION); return 0; }
        }
        if (k < n) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        return k;
    }
    if (cp == 65000) {   /* UTF-7: no default character, no flags */
        if (def || used) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (flags) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
        int k = tt_utf7_wcstombs(w, n, out, outlen);
        if (k < 0) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        return k;
    }
    const cp_table *t = tt_cp_find(cp);
    if (!t) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (flags & ~(cp == 54936 ? WC_FLAGS_ : (WC_FLAGS_ & ~WC_ERR_INVALID_CHARS_))) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    int k = tt_cp_wcstombs(t, flags, w, n, out, outlen, def, used);
    if (k < 0) { tt_set_last_error(k == -3 ? 8 /* ERROR_NOT_ENOUGH_MEMORY */ : ERROR_INSUFFICIENT_BUFFER); return 0; }
    return k;
}
static WINAPI int tt_WideCharToMultiByte(UINT cp, DWORD flags, LPCWSTR w, int wlen, LPSTR out, int outlen, LPCSTR def, BOOL *used)
{
    if (!w || !wlen || (!out && outlen) || outlen < 0 || (outlen && (const void *)w == (const void *)out)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    int n = wlen < 0 ? len_w(w) + 1 : wlen;
    if (cp <= 3) cp = tt_cp_resolve(cp);
    if (cp != CP_UTF8) {
        if (const cp_table *t = cp == tt_acp ? tt_acp_table : nullptr) {
            if (flags & ~(cp == 54936 ? WC_FLAGS_ : (WC_FLAGS_ & ~WC_ERR_INVALID_CHARS_))) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
            int k = tt_cp_wcstombs(t, flags, w, n, out, outlen, def, used);
            if (k >= 0) return k;
            tt_set_last_error(k == -3 ? 8 /* ERROR_NOT_ENOUGH_MEMORY */ : ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        return wc2mb_other(cp, flags, w, n, out, outlen, def, used);
    }
    if (flags & ~WC_FLAGS_) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    bool invalid = false;
    int k = wide_to_utf8(w, n, outlen ? out : NULL, outlen, &invalid);
    if (k < 0) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }   /* *used untouched (Win11 26100) */
    if (invalid && (flags & WC_ERR_INVALID_CHARS_)) { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION); return 0; }
    if (used) *used = invalid;
    return k;
}

/* the locale functions live in nls.cpp */

static inline int wcsncmp_ci(const WCHAR *a, int la, const WCHAR *b, int lb, bool ci)
{
    int n = la < lb ? la : lb;
    for (int i = 0; i < n; i++) {
        WCHAR x = a[i], y = b[i];
        if (ci && x != y) { x = tt_upcase16_hot(x); y = tt_upcase16_hot(y); }   /* bug: lower case; Windows compares RtlUpcaseUnicodeChar ('_' < 'a') */
        if (x != y) return x < y ? -1 : 1;
    }
    return la < lb ? -1 : la > lb;
}
static WINAPI TT_NOSP __attribute__((noinline)) bool peek_wchars_len_ms(const WCHAR *s, int len, int *out)
{
    if (len == 0) { *out = 0; return true; }
    if (len < 0) {
        size_t n = 0;
        if (!tt_safe_cwcsnlen(s, (size_t)INT_MAX, &n)) return false;
        *out = (int)n;
        return true;
    }
    uint16_t u;
    if (!tt_peek_u16(s, &u)) return false;
    if (len > 1) {
        size_t bytes = (size_t)len * sizeof(WCHAR);
        for (size_t off = 4096; off < bytes; off += 4096) {
            if (!tt_peek_u16((const char *)s + off, &u)) return false;
        }
        if (!tt_peek_u16(s + len - 1, &u)) return false;
    }
    *out = len;
    return true;
}
static WINAPI TT_K32_NOSP int tt_CompareStringOrdinal(LPCWSTR a, int la, LPCWSTR b, int lb, BOOL ci)
{
    if (__builtin_expect(!a || !b || la < -1 || lb < -1 || (unsigned)ci > 1u ||
                         !peek_wchars_len_ms(a, la, &la) || !peek_wchars_len_ms(b, lb, &lb), 0)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return wcsncmp_ci(a, la, b, lb, ci) + 2;
}
/* ntdll's single-character case mapping (CompareStringOrdinal's ignore-case is RtlUpcaseUnicodeChar) */
static WINAPI WCHAR tt_RtlUpcaseUnicodeChar(WCHAR c) { return tt_upcase16_hot(c); }
static WINAPI WCHAR tt_RtlDowncaseUnicodeChar(WCHAR c) { return tt_downcase16_hot(c); }
static WINAPI LPWSTR tt_CharUpperW(LPWSTR s) { if ((uintptr_t)s >> 16) { for (WCHAR *p = s; *p; p++) *p = tt_upcase16_hot(*p); return s; } return (LPWSTR)(uintptr_t)tt_upcase16_hot((WCHAR)(uintptr_t)s); }
static WINAPI LPWSTR tt_CharLowerW(LPWSTR s) { if ((uintptr_t)s >> 16) { for (WCHAR *p = s; *p; p++) *p = tt_downcase16_hot(*p); return s; } return (LPWSTR)(uintptr_t)tt_downcase16_hot((WCHAR)(uintptr_t)s); }
extern "C" {
WINAPI unsigned char tt_acp_upper_ms(unsigned char b);   /* codepage.cpp */
WINAPI unsigned char tt_acp_lower_ms(unsigned char b);
WINAPI void tt_acp_case_ms(char *s, size_t n, bool upper);
}
/* the ANSI code page's case pairs (a single character when the high word is 0) */
static WINAPI TT_NOSP LPSTR tt_CharUpperA(LPSTR s) { if ((uintptr_t)s >> 16) { size_t len = 0; if (tt_safe_cstrnlen(s, SIZE_MAX, &len)) tt_acp_case_ms(s, len, true); return s; } return (LPSTR)(uintptr_t)tt_acp_upper_ms((unsigned char)(uintptr_t)s); }
static WINAPI TT_NOSP LPSTR tt_CharLowerA(LPSTR s) { if ((uintptr_t)s >> 16) { size_t len = 0; if (tt_safe_cstrnlen(s, SIZE_MAX, &len)) tt_acp_case_ms(s, len, false); return s; } return (LPSTR)(uintptr_t)tt_acp_lower_ms((unsigned char)(uintptr_t)s); }

/* The lstr functions run under an exception handler on Windows: a string that cannot be read has length 0, a copy
 * from or to memory that cannot be used returns NULL (ERROR_INVALID_PARAMETER) instead of raising the access
 * violation. Here without a handler and without system calls: a fault-safe read of the first character in each page
 * (the rest of the page is then readable), a fault-safe touch of each page written. Bug: they faulted in host code,
 * and lstrcpynA filled the whole buffer with zeros (strncpy), past the end of one smaller than n. */
static inline bool lstr_peek(const char *p, char *c) { return tt_peek_u8(p, (uint8_t *)c); }
static inline bool lstr_peek(const WCHAR *p, WCHAR *c) { return tt_peek_u16(p, (uint16_t *)c); }
/* libc's strnlen behind an ms_abi call: it is a SysV function, and a WINAPI function that calls one directly saves
 * xmm6-15 on every call, also for the short strings that never get there */
#if defined(__SSE2__) && !defined(__SANITIZE_ADDRESS__)
#ifdef __x86_64__
static __attribute__((ms_abi, noinline)) size_t lstr_strnlen(const char *p, size_t n) { return strnlen(p, n); }
#else
static __attribute__((noinline)) size_t lstr_strnlen(const char *p, size_t n) { return strnlen(p, n); }
#endif
#endif
/* the characters before a NUL in p[0..room), all in one readable page: two vectors inline (short strings, most of
 * them), then libc's scan for bytes and, as it has none for 16-bit units, four vectors a step for those.
 * Bug: a byte loop, where strlen took 32-64 bytes a step. Measured: docs/BENCHMARKS.md. */
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
template <typename C> static __attribute__((noinline, no_sanitize_address, no_sanitize_thread)) size_t lstr_scan(const C *p, size_t room)
#else
template <typename C> static inline __attribute__((always_inline)) size_t lstr_scan(const C *p, size_t room)
#endif
{
    size_t n = 0;
#if defined(__SSE2__) && !defined(__SANITIZE_ADDRESS__)
    enum : size_t { V = 16 / sizeof(C) };   /* characters in a vector */
    const __m128i z = _mm_setzero_si128();
    auto nul = [&](size_t i) __attribute__((no_sanitize_address, no_sanitize_thread)) {
        __m128i v = _mm_loadu_si128((const __m128i *)(const void *)(p + i));
        return sizeof(C) == 1 ? _mm_cmpeq_epi8(v, z) : _mm_cmpeq_epi16(v, z);
    };
    auto first = [](__m128i m) { return (size_t)__builtin_ctz((unsigned)_mm_movemask_epi8(m)) / sizeof(C); };
    for (; n < 2 * V && n + V <= room; n += V) { __m128i m = nul(n); if (_mm_movemask_epi8(m)) return n + first(m); }
    if (sizeof(C) == 1) return n + lstr_strnlen((const char *)p + n, room - n);
    for (; n + 4 * V <= room; n += 4 * V)
        if (_mm_movemask_epi8(_mm_or_si128(_mm_or_si128(nul(n), nul(n + V)), _mm_or_si128(nul(n + 2 * V), nul(n + 3 * V))))) break;
    for (; n + V <= room; n += V) { __m128i m = nul(n); if (_mm_movemask_epi8(m)) return n + first(m); }
#endif
    while (n < room && p[n]) n++;
    return n;
}
/* the length, at most max characters; -1: not readable */
template <typename C> static inline __attribute__((always_inline)) intptr_t lstr_len(const C *s, size_t max = 0x7fffffff)
{
    const C *p = s;
    while ((size_t)(p - s) < max) {
        C c;
        if (!lstr_peek(p, &c)) return -1;
        if (!c) break;
        size_t room = (4096 - ((uintptr_t)p & 4095)) / sizeof(C), left = max - (size_t)(p - s);
        if (room > left) room = left;
        if (!room) { p++; continue; }   /* a WCHAR across two pages, read above */
        size_t n = lstr_scan(p, room);
        p += n;
        if (n < room) break;   /* the NUL */
    }
    return p - s;
}
static WINAPI __attribute__((noinline)) void rtl_memmove_large_ms(void *d, const void *s, SIZE_T n);
#define K32_BLOCK_FN __attribute__((no_stack_protector, no_icf, optimize("no-tree-loop-distribute-patterns")))
/* n characters of s and a NUL to d; NULL when s (n < 0) or d cannot be used */
template <typename C, bool set_err = true> static inline __attribute__((always_inline)) C *lstr_put(C *d, C *at, const C *s, intptr_t n)
{
    NTSTATUS st;
    if (__builtin_expect(n < 0 || !tt_probe_write_range(at, ((size_t)n + 1) * sizeof(C), &st), 0)) { if constexpr (set_err) tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */); return NULL; }
    size_t bytes = (size_t)n * sizeof(C);
    if (bytes) {
        if (__builtin_expect(bytes <= TT_BLOCK_MAX, 1)) tt_block_move(at, s, bytes);
        else rtl_memmove_large_ms(at, s, bytes);
    }
    at[n] = 0;
    return d;
}
template <typename C> static inline __attribute__((always_inline)) C *lstr_cat(C *d, const C *s)
{
    intptr_t dl = lstr_len(d);
    if (__builtin_expect(dl < 0, 0)) { tt_set_last_error(87); return NULL; }
    return lstr_put(d, d + dl, s, lstr_len(s));
}
static WINAPI TT_K32_NOSP int tt_lstrlenA(LPCSTR s) { intptr_t n = s ? lstr_len(s) : 0; return n < 0 ? 0 : (int)n; }
static WINAPI TT_K32_NOSP int tt_lstrlenW(LPCWSTR s) { TT_LEAF(); intptr_t n = s ? lstr_len(s) : 0; return n < 0 ? 0 : (int)n; }
static WINAPI TT_K32_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns"))) LPSTR tt_lstrcpyA(LPSTR d, LPCSTR s) { return lstr_put(d, d, s, lstr_len(s)); }
static WINAPI TT_K32_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns"))) LPWSTR tt_lstrcpyW(LPWSTR d, LPCWSTR s) { return lstr_put(d, d, s, lstr_len(s)); }
static WINAPI TT_K32_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns"))) LPSTR tt_lstrcpynA(LPSTR d, LPCSTR s, int n) { return n == 0 ? d : (n < 0 || !s) ? NULL : lstr_put<char, false>(d, d, s, lstr_len(s, (size_t)n - 1)); }
static WINAPI TT_K32_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns"))) LPWSTR tt_lstrcpynW(LPWSTR d, LPCWSTR s, int n) { return n == 0 ? d : (n < 0 || !s) ? NULL : lstr_put<WCHAR, false>(d, d, s, lstr_len(s, (size_t)n - 1)); }
static WINAPI __attribute__((noinline)) TT_K32_NOSP intptr_t lstr_len_a_ms(const char *s) { return lstr_len(s); }
static WINAPI TT_K32_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns"))) LPSTR tt_lstrcatA(LPSTR d, LPCSTR s)
{
    intptr_t dl = lstr_len_a_ms(d);
    if (__builtin_expect(dl < 0, 0)) { tt_set_last_error(87); return NULL; }
    return lstr_put(d, d + dl, s, lstr_len(s));
}
static WINAPI TT_K32_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns"))) LPWSTR tt_lstrcatW(LPWSTR d, LPCWSTR s) { return lstr_cat(d, s); }

/* ------------------------------------------------------------------ debugging / console */

static void debug_string(const char *u)   /* UTF-8 */
{
    tt_log("OutputDebugString: %s%s", u ? u : "(null)", (u && *u && u[strlen(u) - 1] == '\n') ? "" : "\n");
    static const bool relay_on = getenv("TITANIA_RELAY") != nullptr;
    static int dumps;
    if (relay_on && dumps++ < 3) { extern void tt_relay_dump(int n); tt_relay_dump(60); }
}
/* with a debugger attached the string reaches it (OUTPUT_DEBUG_STRING_EVENT, debugapi.cpp) */
static __attribute__((noinline)) bool ods_debugger(LPCSTR a, LPCWSTR w) { return tt_dbg_output(a, w); }
extern void tt_dbg_ods_swap(const void *&a, const void *&w);
struct ods_skip_guard {
    const void *a = nullptr, *w = nullptr;
    ods_skip_guard() { tt_dbg_ods_swap(a, w); }
    ~ods_skip_guard() { tt_dbg_ods_swap(a, w); }
};
/* Without a debugger that takes it, Windows raises the string in a frame of its own that catches it: a vectored handler
 * sees it first, a program's frame handlers never (DBG_PRINTEXCEPTION_C {length + 1, string}; the _WIDE_C one adds the
 * ANSI copy). Bug (Black Ops 4): nothing was raised. True: a handler continued it, nobody else sees the string. */
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
struct ods_raise { DWORD code, n; ULONG_PTR args[4]; };
static void ods_raise_call(void *p) { ods_raise *r = (ods_raise *)p; tt_RaiseException(r->code, 0, r->n, r->args); }
static bool ods_filter(const EXCEPTION_RECORD *rec, void *p) { return rec->ExceptionCode == ((ods_raise *)p)->code; }
static bool ods_raised(ods_raise r) { DWORD code; return tt_seh_guard(ods_raise_call, &r, ods_filter, &r, &code); }
/* the ANSI string (w: the string OutputDebugStringW had, for the log) */
static void ods_ansi(LPCSTR s, size_t n, LPCWSTR w)
{
    if (ods_raised({ 0x40010006 /* DBG_PRINTEXCEPTION_C */, 2, { (ULONG_PTR)n + 1, (ULONG_PTR)s } })) return;
    if (tt_dbg_on) {   /* the debugger refused it: DbgPrint raises it again, to the debugger too (recorded: q1440.later.*.answered_NOT_HANDLED, exception.c:13128) */
        static void *slot;
        if (auto print = (ULONG (CDECL *)(const char *, ...))tt_cached_builtin(&slot, "ntdll", "DbgPrint")) print("%s", s);
    }
    if (!tt_debug) return;
    char *u = w ? tt_w2u(w, -1) : nullptr;   /* bug: OutputDebugStringW's text was converted from the ANSI code page again */
    debug_string(w ? u : (const char *)tt::AU(s));   /* the ANSI code page, logged as UTF-8 */
    free(u);
}
/* NULL is "" (no fault); an unreadable non-NULL string faults with STATUS_ACCESS_VIOLATION (Win 10.0.26100) */
static WINAPI void tt_OutputDebugStringA(LPCSTR s)
{
    if (!s) s = "";
    const volatile char *p = s;
    size_t n = 0;
    while (p[n]) n++;
    ods_skip_guard g;
    if (tt_dbg_on && ods_debugger(s, nullptr)) { if (__builtin_expect(tt_debug, 0)) debug_string(tt::AU(s)); return; }
    ods_ansi(s, n, nullptr);
}
static WINAPI void tt_OutputDebugStringW(LPCWSTR s)
{
    static const WCHAR empty[1] = {};
    if (!s) s = empty;
    const volatile WCHAR *p = s;
    size_t n = 0;
    while (p[n]) n++;
    ods_skip_guard g;
    if (tt_dbg_on && ods_debugger(nullptr, s)) { if (__builtin_expect(tt_debug, 0)) { char *u = tt_w2u(s, -1); debug_string(u); free(u); } return; }
    char *a = tt_w2acp(s, -1);
    if (!a) return;
    size_t an = strlen(a);
    if (!ods_raised({ 0x4001000A /* DBG_PRINTEXCEPTION_WIDE_C */, 4, { (ULONG_PTR)n + 1, (ULONG_PTR)s, (ULONG_PTR)an + 1, (ULONG_PTR)a } }))
        ods_ansi(a, an, s);   /* not continued: the ANSI one, as Windows */
    free(a);
}
/* PEB.BeingDebugged, as Windows reads it: Win11 kernelbase!IsDebuggerPresent zero-extends the raw byte
 * (movzx eax, byte ptr [peb+2]) without booleanizing != 0 (BO4 canary check writes 0x1d and checks eax == 0x1d). */
static WINAPI __attribute__((noinline, cold)) BOOL is_debugger_present_slow_ms(void)
{
    uint8_t *peb = tt_current_peb();
    uint8_t v = 0;
    return (peb && tt_peek_u8(peb + PEB_BeingDebugged, &v)) ? v : 0;
}
static WINAPI TT_K32_NOSP BOOL tt_IsDebuggerPresent(void)
{
    uint8_t *teb = tt_teb();
    uint8_t *peb = teb ? *(uint8_t *volatile *)(teb + TEB_Peb) : tt_peb;
    if (__builtin_expect(peb == tt_peb && peb != NULL, 1))
        return *(const volatile uint8_t *)(peb + PEB_BeingDebugged);
    return is_debugger_present_slow_ms();
}
/* ProcessDebugPort of the process (via NtQueryInformationProcess so PROCESS_QUERY_INFORMATION is enforced) */
static WINAPI BOOL tt_CheckRemoteDebuggerPresent(HANDLE h, BOOL *p)
{
    if (!h || !p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(p, sizeof *p)) { tt_set_last_nt_error(STATUS_ACCESS_VIOLATION); return FALSE; }
    ULONG_PTR port = 0;
    NTSTATUS st = tt_nt_query_info_process_internal(h, 7 /* ProcessDebugPort */, &port, (ULONG)sizeof port, nullptr);
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    BOOL v = port != 0;
    if (!tt_poke_copy(p, &v, sizeof v)) { tt_set_last_nt_error(STATUS_ACCESS_VIOLATION); return FALSE; }
    return TRUE;
}
/* kernel32's: jumps to kernelbase's DebugBreak (loader.cpp raise_page_code), whose int3 is the exception's address for both exports, as on
 * Windows (recorded, q1440.brk.*); the next frame is the program's. (Bug: an int3 of this code, "fatal signal 5 in host code": no handler and no debugger saw it) */
asm(".text\n.p2align 4\n.globl tt_DebugBreak\n.hidden tt_DebugBreak\n.type tt_DebugBreak, @function\ntt_DebugBreak:\n"
#ifdef __x86_64__
    "movq tt_kb_debugbreak_pc(%rip), %rax\ntestq %rax, %rax\njz tt_DbgBreakPoint\njmp *%rax\n"
#else
    "call 1f\n1: popl %eax\naddl $_GLOBAL_OFFSET_TABLE_+(.-1b), %eax\n"
    "movl tt_kb_debugbreak_pc@GOTOFF(%eax), %eax\ntestl %eax, %eax\njz tt_DbgBreakPoint\njmp *%eax\n"
#endif
    ".size tt_DebugBreak, . - tt_DebugBreak\n");
extern "C" void WINAPI tt_DebugBreak(void);
/* A handle is a console only when it refers to a terminal: 'i' for the input side, 'o' for output.
 * Redirected handles (files, pipes) must fail the console calls, as on Windows: runtimes such as
 * CPython and .NET pick console or file I/O from GetConsoleMode/GetNumberOfConsoleInputEvents. */
static WINAPI int console_kind_ref(HANDLE h, tt_object **out_obj);
WINAPI __attribute__((no_stack_protector)) int tt_console_kind(HANDLE h) { return console_kind_ref(h, nullptr); }
int tt_console_kind_ref(HANDLE h, tt_object **out_obj) { return console_kind_ref(h, out_obj); }
/* a terminal handle ('i'/'o') */
static int console_tty_kind_ref(HANDLE h, tt_object **out_obj)
{
    if (out_obj) *out_obj = nullptr;
    if (h == (HANDLE)(LONG_PTR)-10 || h == (HANDLE)(LONG_PTR)-11 || h == (HANDLE)(LONG_PTR)-12) h = tt_std_handle(-(int)(LONG_PTR)h - 10);
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    if (!o || o->u.file.fd < 0 || o->u.file.comm || !isatty(o->u.file.fd)) return 0;
    int k;
    if (o->u.file.fd == 0) k = 'i';
    else if (o->u.file.fd <= 2) k = 'o';
    else {
        int fl = fcntl(o->u.file.fd, F_GETFL);
        k = (fl & O_ACCMODE) == O_RDONLY ? 'i' : 'o';
    }
    if (out_obj) *out_obj = o.release();
    return k;
}
int tt_console_tty_kind(HANDLE h) { return console_tty_kind_ref(h, nullptr); }
/* terminal handles and off-screen screen buffers (console_output.cpp) */
static WINAPI __attribute__((noinline, cold)) int console_kind_ref_attached(HANDLE h, tt_object **out_obj)
{
    extern int tt_console_buffer_kind_ref(HANDLE h, tt_object **out_obj);
    if (int k = tt_console_buffer_kind_ref(h, out_obj)) return k;
    return console_tty_kind_ref(h, out_obj);
}
static WINAPI int console_kind_ref(HANDLE h, tt_object **out_obj)
{
    if (!tt_console_attached()) { if (out_obj) *out_obj = nullptr; return 0; }
    return console_kind_ref_attached(h, out_obj);
}
static DWORD console_input_mode = 0x1F7, console_output_mode = 0x7;   /* defaults; output includes VIRTUAL_TERMINAL_PROCESSING */
DWORD tt_console_input_mode(void)
{
    DWORD m = console_input_mode;
    tt_console_input_mode_io(&m, nullptr);
    return m;
}
static WINAPI __attribute__((noinline, cold)) BOOL get_console_mode_attached_ms(HANDLE h, DWORD *m)
{
    int k = console_kind_ref_attached(h, nullptr);
    if (!k) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    extern bool tt_console_buffer_mode(HANDLE h, DWORD *get, const DWORD *set);
    DWORD v = 0;
    if (!(k == 'o' ? tt_console_buffer_mode(h, &v, nullptr) : tt_console_input_mode_io(&v, nullptr)))
        v = k == 'i' ? console_input_mode : console_output_mode;
    return tt_console_report(m, v, TRUE);   /* (sweep119: GetConsoleMode.null raises) */
}
static WINAPI TT_K32_NOSP BOOL tt_GetConsoleMode(HANDLE h, DWORD *m)
{
    if (!tt_console_attached()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return get_console_mode_attached_ms(h, m);
}
static WINAPI __attribute__((noinline, cold)) BOOL set_console_mode_attached_ms(HANDLE h, DWORD m)
{
    int k = console_kind_ref_attached(h, nullptr);
    if (!k) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    /* modes conhost does not know are refused: input ENABLE_PROCESSED_INPUT..ENABLE_VIRTUAL_TERMINAL_INPUT,
     * output ENABLE_PROCESSED_OUTPUT..ENABLE_LVB_GRID_WORLDWIDE */
    if (m & (k == 'i' ? ~0x3FFu : ~0x1Fu)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    extern bool tt_console_buffer_mode(HANDLE h, DWORD *get, const DWORD *set);
    if (k == 'i') { console_input_mode = m; tt_console_input_mode_io(nullptr, &m); tt_tty_mode_changed(); }
    else { console_output_mode = m; tt_console_buffer_mode(h, nullptr, &m); }
    return TRUE;
}
static WINAPI TT_K32_NOSP BOOL tt_SetConsoleMode(HANDLE h, DWORD m)
{
    if (!tt_console_attached()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return set_console_mode_attached_ms(h, m);
}
static pthread_mutex_t console_attach_lock = PTHREAD_MUTEX_INITIALIZER;
static int console_attach_init = 0;   /* atomic: 0 uninit, 1 initing, 2 done */
static bool console_attached = false;
static HWND console_hwnd = nullptr;
static HANDLE console_owned_std[3];
static tt_object *console_owned_std_obj[3];
/* console_attached for the SIGINT handler (kernel32_more.cpp ctrl_signal) and lock-free readers */
int tt_has_console;
static void update_peb_console_handle(bool on)
{
    uint8_t *peb = tt_current_peb();
    void *pp_raw = nullptr;
    if (!peb || !tt_peek_ptr(peb + PEB_ProcessParameters, &pp_raw) || !pp_raw) return;
    RTL_USER_PROCESS_PARAMETERS *pp = (RTL_USER_PROCESS_PARAMETERS *)pp_raw;
    if (tt_poke(&pp->ConsoleHandle, on ? (HANDLE)(uintptr_t)0x3u : (HANDLE)NULL)) {   /* (no fault when another thread makes them read-only) */
#if !TT_64
        if (peb == tt_peb) tt_peb64_params_sync_std_console();
#endif
    }
}
static void set_console_attached_locked(bool on)
{
    console_attached = on;
    __atomic_store_n(&tt_has_console, on ? 1 : 0, __ATOMIC_RELEASE);
}
static bool console_has_tty(void)
{
    return tt_console_tty_kind(tt_std_handle(0)) != 0 ||
           tt_console_tty_kind(tt_std_handle(1)) != 0 ||
           tt_console_tty_kind(tt_std_handle(2)) != 0;
}
/* a console program (IMAGE_SUBSYSTEM_WINDOWS_CUI) has a console from its start, redirected stdio or not, unless its
 * creator started it without one (DETACHED_PROCESS; CREATE_NO_WINDOW gives one without a window); a GUI program only with a terminal as stdio
 * or once it allocates or attaches one (its host SIGINT is the default end, kernel32_more.cpp ctrl_signal) */
static bool console_from_start(void)
{
    if (tt_spawn_info && (tt_spawn_info->flags & TT_SPAWN_NO_CONSOLE)) return false;
    uint32_t sflags = 0; int pw = 0, ph = 0;
    if (tt_spawn_console_info(&sflags, &pw, &ph) && (sflags & (TT_SCON_OWN_CONSOLE | TT_SCON_INHERIT_CON | TT_SCON_PSEUDOCONSOLE)))
        return true;
    if (console_has_tty()) return true;
    uint32_t subsystem = 0;
    if (uint8_t *peb = tt_current_peb())
        tt_peek_u32(peb + PEB_OSMajorVersion + 0x10 /* ImageSubsystem */, &subsystem);
    return subsystem == 3 /* IMAGE_SUBSYSTEM_WINDOWS_CUI */;
}
static void adopt_console_std_handles(bool force_all, bool replace_console_only, HANDLE *owned_out = nullptr, tt::Ref *owned_obj_out = nullptr)
{
    extern HANDLE tt_console_open_conin(void);
    extern HANDLE tt_console_open_conout(void);
    extern void tt_std_handle_adopt(int i, HANDLE h);
    auto open_in = [&]() -> HANDLE {
        HANDLE h = tt_console_open_conin();
        if (!h || h == INVALID_HANDLE_VALUE) h = tt_console_open_condrv(TT_CONDRV_IN_KIND, true, 0x0012019Fu);
        return h;
    };
    auto open_out = [&]() -> HANDLE {
        HANDLE h = tt_console_open_conout();
        if (!h || h == INVALID_HANDLE_VALUE) h = tt_console_open_condrv(TT_CONDRV_OUT_KIND, true, 0x0012019Fu);
        return h;
    };
    bool use_std = false;
    if (uint8_t *peb = tt_current_peb()) {
        void *pp_raw = nullptr;
        uint32_t wf = 0;
        if (tt_peek_ptr(peb + PEB_ProcessParameters, &pp_raw) && pp_raw &&
            tt_peek_u32(&((RTL_USER_PROCESS_PARAMETERS *)pp_raw)->WindowFlags, &wf) &&
            (wf & 0x100u /* STARTF_USESTDHANDLES */))
            use_std = true;
    }
    auto sync_peb_std = [](int idx, HANDLE h) {
        uint8_t *peb = tt_current_peb();
        void *pp_raw = nullptr;
        if (!peb || !tt_peek_ptr(peb + PEB_ProcessParameters, &pp_raw) || !pp_raw) return;
        RTL_USER_PROCESS_PARAMETERS *pp = (RTL_USER_PROCESS_PARAMETERS *)pp_raw;
        if (!tt_poke(idx == 0 ? &pp->StdInput : idx == 1 ? &pp->StdOutput : &pp->StdError, h)) return;
#if !TT_64
        if (peb == tt_peb) tt_peb64_params_sync_std_console();
#endif
    };
    HANDLE out_h = nullptr;
    for (int s = 0; s < 3; s++) {
        HANDLE cur = tt_std_handle(s);
        bool need = force_all;
        if (!need) {
            if (replace_console_only) {
                need = (!cur || cur == INVALID_HANDLE_VALUE || tt_console_raw_kind(cur) != 0);
                if (s == 2 && cur == INVALID_HANDLE_VALUE && use_std) need = false;
            } else {
                need = (!use_std || !cur);
            }
        }
        if (!need) continue;
        if (s == 0) {
            if (HANDLE h = open_in()) {
                tt::Ref ho = owned_obj_out && !use_std ? tt::handle(h, 0) : tt::Ref();
                tt_std_handle_adopt(0, h);
                sync_peb_std(0, h);
                if (owned_out && !use_std) owned_out[0] = h;
                if (owned_obj_out && !use_std) owned_obj_out[0] = std::move(ho);
            }
        } else {
            if (!out_h) out_h = open_out();
            else {
                HANDLE dup = nullptr;
                out_h = tt_duplicate_handle_internal((HANDLE)(LONG_PTR)-1, out_h, (HANDLE)(LONG_PTR)-1, &dup, 0, TRUE, 2)
                            ? dup
                            : open_out();
            }
            if (out_h) {
                tt::Ref ho = owned_obj_out && !use_std ? tt::handle(out_h, 0) : tt::Ref();
                tt_std_handle_adopt(s, out_h);
                sync_peb_std(s, out_h);
                if (owned_out && !use_std) owned_out[s] = out_h;
                if (owned_obj_out && !use_std) owned_obj_out[s] = std::move(ho);
            }
        }
    }
}
static __thread bool console_initing = false;
static WINAPI __attribute__((noinline, cold)) void console_ensure_init(void)
{
    if (__atomic_load_n(&console_attach_init, __ATOMIC_ACQUIRE) == 2 || console_initing) return;
    pthread_mutex_lock(&console_attach_lock);
    if (__atomic_load_n(&console_attach_init, __ATOMIC_ACQUIRE) == 2) {
        pthread_mutex_unlock(&console_attach_lock);
        return;
    }
    console_initing = true;
    __atomic_store_n(&console_attach_init, 1, __ATOMIC_RELEASE);
    bool attached = console_from_start();
    bool need_adopt = false;
    set_console_attached_locked(attached);
    if (attached) {
        uint32_t sflags = 0; int pw = 0, ph = 0;
        bool has_si = tt_spawn_console_info(&sflags, &pw, &ph);
        if (has_si && (sflags & TT_SCON_INHERIT_CON) && tt_spawn_info && tt_spawn_info->parent_pid) {
            int cfd = tt_hbroker_console_fd((pid_t)tt_spawn_info->parent_pid, nullptr);
            if (cfd >= 0) tt_console_sess_attach_fd(cfd);
        } else if (has_si && (sflags & (TT_SCON_OWN_CONSOLE | TT_SCON_PSEUDOCONSOLE))) {
            int w = (sflags & TT_SCON_PSEUDOCONSOLE) && pw > 0 ? pw : 80;
            int h = (sflags & TT_SCON_PSEUDOCONSOLE) && ph > 0 ? ph : 25;
            tt_console_sess_alloc_new(w, h, !(sflags & TT_SCON_NO_WINDOW));
            if (!(sflags & TT_SCON_PSEUDOCONSOLE))
                need_adopt = true;
        } else {
            tt_console_sess *s = tt_console_sess_current();
            tt_console_sess_release(s);
        }
    }
    __atomic_store_n(&console_attach_init, 2, __ATOMIC_RELEASE);
    console_initing = false;
    pthread_mutex_unlock(&console_attach_lock);
    update_peb_console_handle(__atomic_load_n(&tt_has_console, __ATOMIC_ACQUIRE) != 0);
    if (need_adopt) {
        HANDLE owned[3] = {};
        tt::Ref owned_obj[3];
        adopt_console_std_handles(false, true, owned, owned_obj);
        pthread_mutex_lock(&console_attach_lock);
        if (console_attached) {
            for (int s = 0; s < 3; s++) {
                if (owned[s]) {
                    if (console_owned_std_obj[s]) tt_object_release(console_owned_std_obj[s]);
                    console_owned_std[s] = owned[s];
                    console_owned_std_obj[s] = owned_obj[s].release();
                }
            }
        }
        pthread_mutex_unlock(&console_attach_lock);
    }
}
void tt_console_init_peb(void)
{
    console_ensure_init();
    update_peb_console_handle(__atomic_load_n(&tt_has_console, __ATOMIC_ACQUIRE) != 0);
}
/* the process has a console (lock-free after initial one-time setup) */
WINAPI __attribute__((no_stack_protector)) bool tt_console_attached(void)
{
    if (__atomic_load_n(&console_attach_init, __ATOMIC_ACQUIRE) != 2 && !console_initing) console_ensure_init();
    return __atomic_load_n(&tt_has_console, __ATOMIC_ACQUIRE) != 0;
}
static void destroy_console_hwnd(void)
{
    HWND h = __atomic_exchange_n(&console_hwnd, (HWND)nullptr, __ATOMIC_ACQ_REL);
    if (!h) return;
    typedef BOOL (WINAPI *dw_t)(HWND);
    static void *dw_slot_ = nullptr;
    if (auto dw = (dw_t)tt_cached_builtin(&dw_slot_, "user32", "DestroyWindow")) dw(h);
}
static WINAPI HWND tt_GetConsoleWindow(void)
{
    if (!tt_console_attached()) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    if (!tt_console_sess_has_window()) return NULL;
    HWND cur = __atomic_load_n(&console_hwnd, __ATOMIC_ACQUIRE);
    if (cur) return cur;
    typedef HWND (WINAPI *cw_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HANDLE, void *);
    static void *cw_slot_ = nullptr;
    cw_t cw = (cw_t)tt_cached_builtin(&cw_slot_, "user32", "CreateWindowExW");
    if (!cw) return NULL;
    int ww = 80, wh = 25;
    extern bool tt_console_get_win_dims(HANDLE h, int *win_w, int *win_h, int *max_w, int *max_h);
    extern bool tt_console_font_cell(HANDLE h, SHORT *x, SHORT *y);
    HANDLE out = tt_std_handle(1);
    tt_console_get_win_dims(out, &ww, &wh, nullptr, nullptr);
    SHORT fx = 8, fy = 16;
    tt_console_font_cell(out, &fx, &fy);
    if (fx <= 0) fx = 8;
    if (fy <= 0) fy = 16;
    static const WCHAR cls[] = { 'S','T','A','T','I','C',0 };
    static const WCHAR empty[] = { 0 };
    HWND h = cw(0, cls, empty, 0x80100000u /* WS_POPUP | WS_HSCROLL */, 0, 0, ww * fx, wh * fy, NULL, NULL, NULL, NULL);
    if (!h) return NULL;
    HWND expected = nullptr;
    if (!__atomic_compare_exchange_n(&console_hwnd, &expected, h, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        typedef BOOL (WINAPI *dw_t)(HWND);
        static void *dw_slot_ = nullptr;
        if (auto dw = (dw_t)tt_cached_builtin(&dw_slot_, "user32", "DestroyWindow")) dw(h);
        return expected;
    }
    return h;
}
static WINAPI BOOL tt_AllocConsole(void)
{
    console_ensure_init();
    pthread_mutex_lock(&console_attach_lock);
    if (console_attached) {
        pthread_mutex_unlock(&console_attach_lock);
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    tt_console_sess_alloc_new(80, 25, true);
    tt_ctrl_handlers_reset();
    set_console_attached_locked(true);
    pthread_mutex_unlock(&console_attach_lock);
    update_peb_console_handle(__atomic_load_n(&tt_has_console, __ATOMIC_ACQUIRE) != 0);
    adopt_console_std_handles(false, false);
    return TRUE;
}
static WINAPI BOOL tt_FreeConsole(void)
{
    destroy_console_hwnd();
    HANDLE to_close[3] = {};
    tt_object *to_close_obj[3] = {};
    pthread_mutex_lock(&console_attach_lock);
    __atomic_store_n(&console_attach_init, 2, __ATOMIC_RELEASE);
    for (int s = 0; s < 3; s++) {
        if (console_owned_std[s] && tt_std_handle(s) == console_owned_std[s]) to_close[s] = console_owned_std[s];
        to_close_obj[s] = console_owned_std_obj[s];
        console_owned_std[s] = nullptr;
        console_owned_std_obj[s] = nullptr;
    }
    tt_console_sess_detach();
    set_console_attached_locked(false);
    pthread_mutex_unlock(&console_attach_lock);
    update_peb_console_handle(__atomic_load_n(&tt_has_console, __ATOMIC_ACQUIRE) != 0);
    for (int s = 0; s < 3; s++) {
        if (to_close[s] && to_close_obj[s]) tt_handle_close_if(to_close[s], to_close_obj[s]);
        if (to_close_obj[s]) tt_object_release(to_close_obj[s]);
    }
    return TRUE;
}
static WINAPI BOOL tt_AttachConsole(DWORD dwProcessId)
{
    console_ensure_init();
    pthread_mutex_lock(&console_attach_lock);
    if (console_attached) {
        pthread_mutex_unlock(&console_attach_lock);
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    if (dwProcessId == 0) {
        pthread_mutex_unlock(&console_attach_lock);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    pid_t target_pid = 0;
    bool is_parent = (dwProcessId == (DWORD)-1 /* ATTACH_PARENT_PROCESS */);
    if (is_parent) {
        target_pid = (tt_spawn_info && tt_spawn_info->parent_pid) ? (pid_t)tt_spawn_info->parent_pid : getppid();
    } else if (tt_linux_id(dwProcessId) == getpid()) {
        pthread_mutex_unlock(&console_attach_lock);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    } else {
        target_pid = tt_linux_id(dwProcessId);
    }
    pthread_mutex_unlock(&console_attach_lock);
    if (!is_parent && !tt_process_scope(target_pid)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD herr = 0;
    int cfd = target_pid > 0 ? tt_hbroker_console_fd(target_pid, &herr) : -1;
    pthread_mutex_lock(&console_attach_lock);
    if (console_attached) {
        if (cfd >= 0) close(cfd);
        pthread_mutex_unlock(&console_attach_lock);
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    bool attached_ok = false;
    if (cfd >= 0 && tt_console_sess_attach_fd(cfd)) {
        tt_ctrl_handlers_reset();
        set_console_attached_locked(true);
        attached_ok = true;
    } else if (is_parent && console_has_tty()) {
        tt_ctrl_handlers_reset();
        set_console_attached_locked(true);
        attached_ok = true;
    }
    pthread_mutex_unlock(&console_attach_lock);
    if (attached_ok) {
        update_peb_console_handle(__atomic_load_n(&tt_has_console, __ATOMIC_ACQUIRE) != 0);
        adopt_console_std_handles(true, false);
        return TRUE;
    }
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}
/* terminals select text themselves: the console never has a selection (CONSOLE_SELECTION_INFO) */
static WINAPI BOOL tt_GetConsoleSelectionInfo(void *info)
{
    TT_LEAF();
    if (!info) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_poke_zero(info, 16)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; } /* dwFlags = CONSOLE_NO_SELECTION */
    return TRUE;
}

/* ------------------------------------------------------------------ misc */

extern "C" uint32_t tt_system_cookie(void);
extern "C" WINAPI uint32_t tt_system_cookie_ms(void);   /* kuser.cpp: 0-spill ms_abi leaf */
static uint32_t g_proc_cookie;
static WINAPI __attribute__((noinline, cold)) uint32_t proc_cookie_init_ms(void)
{
    uint32_t gen = 0;
    if (!tt_getrandom_full(&gen, sizeof gen, 0)) gen = (uint32_t)getpid() * 2654435761u;
    gen |= 1u;
    uint32_t zero = 0;
    if (__atomic_compare_exchange_n(&g_proc_cookie, &zero, gen, false, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) return gen;
    return zero;
}
static TT_K32_AI uint32_t proc_cookie_fast(void)
{
    uint32_t c = __atomic_load_n(&g_proc_cookie, __ATOMIC_ACQUIRE);
    return __builtin_expect(c != 0, 1) ? c : proc_cookie_init_ms();
}
extern "C" uint32_t tt_process_cookie(void) { return proc_cookie_fast(); }
static TT_K32_AI void *encode_ptr_inline(void *p, uint32_t c)
{
    constexpr unsigned bits = (unsigned)(sizeof(uintptr_t) * 8u);
    unsigned s = c & (bits - 1u);
    uintptr_t v = (uintptr_t)p ^ (uintptr_t)c;
    return (void *)(s ? ((v >> s) | (v << (bits - s))) : v);
}
static TT_K32_AI void *decode_ptr_inline(void *p, uint32_t c)
{
    constexpr unsigned bits = (unsigned)(sizeof(uintptr_t) * 8u);
    unsigned s = c & (bits - 1u);
    uintptr_t v = (uintptr_t)p;
    return (void *)((s ? ((v << s) | (v >> (bits - s))) : v) ^ (uintptr_t)c);
}
extern "C" void *tt_encode_pointer_with(void *p, uint32_t c) { return encode_ptr_inline(p, c); }
extern "C" void *tt_decode_pointer_with(void *p, uint32_t c) { return decode_ptr_inline(p, c); }
extern "C" void *tt_encode_pointer(void *p) { return encode_ptr_inline(p, proc_cookie_fast()); }
extern "C" void *tt_decode_pointer(void *p) { return decode_ptr_inline(p, proc_cookie_fast()); }
static WINAPI __attribute__((noinline, cold)) void maybe_query_hooked_cookie_slow(void)
{
    static int queried;
    static void *s_qip;
    if (!tt_ntdll_hooked(&s_qip, "NtQueryInformationProcess")) {
        if (__atomic_load_n(&queried, __ATOMIC_RELAXED))
            __atomic_store_n(&queried, 0, __ATOMIC_RELEASE);
        return;
    }
    if (!__atomic_load_n(&queried, __ATOMIC_ACQUIRE) &&
        __atomic_exchange_n(&queried, 1, __ATOMIC_ACQ_REL) == 0) {
        ULONG cookie = 0;
        NTSTATUS st = 0;
        if (!tt_ntdll_hooked_qip_slow((HANDLE)(LONG_PTR)-1, 36 /* ProcessCookie */, &cookie, sizeof cookie, nullptr, &st))
            __atomic_store_n(&queried, 0, __ATOMIC_RELEASE);
    }
}
static TT_K32_AI void maybe_query_hooked_cookie(void)
{
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_RELAXED), 0))
        maybe_query_hooked_cookie_slow();
}
static WINAPI __attribute__((noinline, cold)) void *encode_ptr_slow_ms(void *p)
{
    maybe_query_hooked_cookie();
    return encode_ptr_inline(p, proc_cookie_fast());
}
static WINAPI __attribute__((noinline, cold)) void *decode_ptr_slow_ms(void *p)
{
    maybe_query_hooked_cookie();
    return decode_ptr_inline(p, proc_cookie_fast());
}
static WINAPI TT_K32_NOSP __attribute__((no_icf)) void *tt_EncodePointer(void *p)
{
    uint32_t c = __atomic_load_n(&g_proc_cookie, __ATOMIC_ACQUIRE);
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_RELAXED) || !c, 0)) return encode_ptr_slow_ms(p);
    return encode_ptr_inline(p, c);
}
static WINAPI TT_K32_NOSP __attribute__((no_icf)) void *tt_DecodePointer(void *p)
{
    uint32_t c = __atomic_load_n(&g_proc_cookie, __ATOMIC_ACQUIRE);
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_RELAXED) || !c, 0)) return decode_ptr_slow_ms(p);
    return decode_ptr_inline(p, c);
}
static WINAPI TT_K32_NOSP void *tt_EncodeSystemPointer(void *p) { return encode_ptr_inline(p, tt_system_cookie_ms()); }
static WINAPI TT_K32_NOSP void *tt_DecodeSystemPointer(void *p) { return decode_ptr_inline(p, tt_system_cookie_ms()); }
static WINAPI TT_K32_NOSP __attribute__((no_icf)) void *tt_RtlEncodePointer(void *p)
{
    uint32_t c = __atomic_load_n(&g_proc_cookie, __ATOMIC_ACQUIRE);
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_RELAXED) || !c, 0)) return encode_ptr_slow_ms(p);
    return encode_ptr_inline(p, c);
}
static WINAPI TT_K32_NOSP __attribute__((no_icf)) void *tt_RtlDecodePointer(void *p)
{
    uint32_t c = __atomic_load_n(&g_proc_cookie, __ATOMIC_ACQUIRE);
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_RELAXED) || !c, 0)) return decode_ptr_slow_ms(p);
    return decode_ptr_inline(p, c);
}
__thread tt_exc_bt_stack tt_exc_bt = {};

/* RtlCaptureStackBackTrace: seh_asm.S captures the caller's registers and calls this. x86-64 unwinds
 * through the PE unwind tables (a frame without one is a leaf); i386 follows the EBP chain like Windows.
 * The walk stays inside the thread's stack and stops at the first frame outside any module. */
extern "C" uintptr_t tt_real_return(uintptr_t ret, uintptr_t slot);   /* kernel32_vm.cpp */
extern "C" WINAPI USHORT tt_backtrace_from(void *ctxp, ULONG skip, ULONG n, void **frames, ULONG *hash)
{
    if (!tt_thread_has_teb()) return 0;
    ULONG_PTR lo = TEB_FIELD(ULONG_PTR, TEB_StackLimit), hi = TEB_FIELD(ULONG_PTR, TEB_StackBase);
    USHORT got = 0;
    ULONG sum = 0;
    tt_walk_module in;
    if (!frames) n = 0;
    auto emit_frame = [&](void *addr) -> bool {
        NTSTATUS pst = 0;
        if (!tt_probe_write_val(&frames[got], addr, &pst)) return false;
        got++;
        uint64_t h = (uint64_t)(uintptr_t)addr;
        sum += (ULONG)(h & 0xFFFFFFFFu);
        return true;
    };
    extern void *tt_instr_kued;
    int ex_i = tt_exc_bt.n;
    auto take_exc = [&](ULONG_PTR cur_sp) -> const CONTEXT * {
        while (ex_i > 0) {
            const tt_exc_bt_slot &s = tt_exc_bt.slots[--ex_i];
            if (s.sp >= lo && s.sp <= hi && s.sp > cur_sp && s.ctx &&
                (uintptr_t)s.ctx >= lo && (uintptr_t)s.ctx + sizeof(CONTEXT) <= hi)
                return s.ctx;
        }
        return nullptr;
    };
#ifdef __x86_64__
    CONTEXT *ctx = (CONTEXT *)ctxp;
    uint64_t limit = (uint64_t)skip + n;
    for (uint64_t i = 0; got < n && i < limit; i++) {
        DWORD64 old_rsp = ctx->Rsp;
        DWORD64 pc = ctx->Rip = tt_real_return(ctx->Rip, old_rsp - 8);
        if (!tt_pc_is_guest_code((uintptr_t)pc, in)) {
            const CONTEXT *fctx = take_exc((ULONG_PTR)ctx->Rsp);
            if (!fctx) break;
            void *kued = __atomic_load_n(&tt_instr_kued, __ATOMIC_ACQUIRE);
            if (kued && tt_pc_is_guest_code((uintptr_t)kued, in)) {
                if (i >= skip && !emit_frame(kued)) break;
            } else {
                i--;
            }
            *ctx = *fctx;
            continue;
        }
        if (i >= skip && !emit_frame((void *)pc)) break;
        if (!tt_seh_unwind_step(ctx, lo, hi, in)) break;
        if (ctx->Rsp < lo || ctx->Rsp > hi || ctx->Rsp < old_rsp) break;
        if (ctx->Rsp == old_rsp && ctx->Rip == pc) break;
    }
#else
    ULONG_PTR *r = (ULONG_PTR *)ctxp;                    /* [0] = caller's EBP, [1] = return address */
    ULONG_PTR cur_sp = (ULONG_PTR)ctxp;
    ULONG_PTR ebp = r[0], pc = tt_real_return(r[1], (uintptr_t)&r[1]);
    uint64_t limit = (uint64_t)skip + n;
    for (uint64_t i = 0; got < n && i < limit; i++) {
        if (!tt_pc_is_guest_code((uintptr_t)pc, in)) {
            const CONTEXT *fctx = take_exc(cur_sp);
            if (!fctx) break;
            void *kued = __atomic_load_n(&tt_instr_kued, __ATOMIC_ACQUIRE);
            if (kued && tt_pc_is_guest_code((uintptr_t)kued, in)) {
                if (i >= skip && !emit_frame(kued)) break;
            } else {
                i--;
            }
            pc = fctx->Eip;
            ebp = fctx->Ebp;
            cur_sp = fctx->Esp;
            continue;
        }
        if (i >= skip && !emit_frame((void *)pc)) break;
        if (ebp < lo || ebp > hi || hi - ebp < 8 || (ebp & 3)) { pc = 0; continue; }
        size_t next_w = 0, pc_w = 0;
        if (!tt_peek_word((const size_t *)ebp, &next_w) || !tt_peek_word((const size_t *)(ebp + 4), &pc_w)) { pc = 0; continue; }
        cur_sp = ebp;
        if (next_w <= ebp) { pc = 0; continue; }            /* frames grow upwards */
        pc = (ULONG_PTR)tt_real_return(pc_w, ebp + 4);
        ebp = (ULONG_PTR)next_w;
    }
#endif
    if (hash && got) {   /* Win11 26100: leave *BackTraceHash untouched when 0 frames are captured */
        NTSTATUS pst = 0;
        (void)tt_probe_write_val(hash, sum, &pst);
    }
    return got;
}
extern "C" WINAPI USHORT tt_RtlCaptureStackBackTrace(ULONG skip, ULONG n, void **bt, ULONG *hash);   /* seh_asm.S */
static WINAPI __attribute__((noinline)) void rtl_memset_large_ms(void *d, int v, SIZE_T n) { memset(d, v, n); }
static WINAPI __attribute__((noinline)) void rtl_memmove_large_ms(void *d, const void *s, SIZE_T n) { memmove(d, s, n); }
static WINAPI K32_BLOCK_FN void tt_RtlZeroMemory(void *d, SIZE_T n)
{
    if (__builtin_expect(!d || !n, 0)) return;
    if (__builtin_expect(n > TT_BLOCK_MAX, 0)) { rtl_memset_large_ms(d, 0, n); return; }
    tt_block_fill(d, 0, n);
}
static WINAPI K32_BLOCK_FN void tt_RtlFillMemory(void *d, SIZE_T n, BYTE v)
{
    if (__builtin_expect(!d || !n, 0)) return;
    if (__builtin_expect(n > TT_BLOCK_MAX, 0)) { rtl_memset_large_ms(d, v, n); return; }
    tt_block_fill(d, v, n);
}
static WINAPI K32_BLOCK_FN void tt_RtlMoveMemory(void *d, const void *s, SIZE_T n)
{
    if (__builtin_expect(!d || !s || !n, 0)) return;
    if (__builtin_expect(n > TT_BLOCK_MAX, 0)) { rtl_memmove_large_ms(d, s, n); return; }
    tt_block_move(d, s, n);
}
static WINAPI K32_BLOCK_FN void tt_RtlCopyMemory(void *d, const void *s, SIZE_T n)
{
    if (__builtin_expect(!d || !s || !n, 0)) return;
    if (__builtin_expect(n > TT_BLOCK_MAX, 0)) { rtl_memmove_large_ms(d, s, n); return; }
    tt_block_move(d, s, n);
}
static WINAPI TT_SCAN_FN SIZE_T tt_RtlCompareMemory(const void *a, const void *b, SIZE_T n)
{
    TT_LEAF();
    if (__builtin_expect(!n, 0)) return 0;
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    if (x[0] != y[0]) return 0;
    return tt_mismatch(x, y, n, [](__m128i u, __m128i v) TT_SCAN_FN { return _mm_cmpeq_epi8(u, v); });
}
/* a string over 0x7FFE characters is cut to Length 0xFFFC / MaximumLength 0xFFFE (Win11 26100; RtlInitUnicodeStringEx
 * fails with STATUS_NAME_TOO_LONG instead). */
static WINAPI TT_K32_NOSP void tt_RtlInitUnicodeString(UNICODE_STRING *u, LPCWSTR s)
{
    TT_LEAF();
    if (__builtin_expect(!u, 0)) return;
    size_t n = 0;
    if (s) {
        while (s[n]) n++;
        n *= 2;
        if (n > 0xFFFC) n = 0xFFFC;
    }
    u->Buffer = (WCHAR *)s; u->Length = (USHORT)n; u->MaximumLength = s ? (USHORT)(n + 2) : 0;
}
/* QueryThreadCycleTime / QueryProcessCycleTime: the CPU time of the handle's thread or process in cycles, as
 * ThreadCycleTime / ProcessCycleTime report it (bug: the TSC, whatever the handle) */
#if TT_64
extern "C" WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall3_ms(long nr, long a1, long a2, long a3);
static std::atomic<uint32_t> g_cycle_mhz{0};
static WINAPI __attribute__((noinline, cold)) uint32_t cycle_mhz_init(void)
{
    unsigned m = tt_fp::cpu_mhz();
    uint32_t v = m ? (uint32_t)m : 1000u;
    g_cycle_mhz.store(v, std::memory_order_release);
    return v;
}
#endif
static WINAPI __attribute__((noinline)) BOOL cycle_time_slow(bool thread, HANDLE h, ULONG64 *c)
{
    ULONG64 v[2] = {};
    NTSTATUS st = thread ? tt_nt_query_info_thread_internal(h, 23, v, sizeof v, nullptr)
                         : tt_nt_query_info_process_internal(h, 38, v, sizeof v, nullptr);
    if (st) { tt_set_last_nt_error(st); return FALSE; }
    NTSTATUS pst = 0;
    if (__builtin_expect(!tt_probe_write_val(c, v[0], &pst), 0)) { tt_set_last_nt_error(pst); return FALSE; }
    return TRUE;
}
static inline __attribute__((always_inline)) BOOL cycle_time(bool thread, HANDLE h, ULONG64 *c)
{
    if (__builtin_expect(!c, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
#if TT_64
    if (__builtin_expect(h == (HANDLE)(LONG_PTR)(thread ? -2 : -1), 1)) {
        struct timespec ts;
        long r = tt_host_syscall3_ms(SYS_clock_gettime,
                                     (long)(thread ? CLOCK_THREAD_CPUTIME_ID : CLOCK_PROCESS_CPUTIME_ID),
                                     (long)(uintptr_t)&ts, 0L);
        uint64_t cyc = 0;
        if (__builtin_expect(r == 0, 1)) {
            uint32_t mhz = g_cycle_mhz.load(std::memory_order_acquire);
            if (__builtin_expect(!mhz, 0)) mhz = cycle_mhz_init();
            cyc = (uint64_t)ts.tv_sec * (uint64_t)mhz * 1000000ull + (uint64_t)ts.tv_nsec * (uint64_t)mhz / 1000ull;
        }
        NTSTATUS pst = 0;
        if (__builtin_expect(!tt_probe_write_val(c, cyc, &pst), 0)) { tt_set_last_nt_error(pst); return FALSE; }
        return TRUE;
    }
#endif
    return cycle_time_slow(thread, h, c);
}
static WINAPI TT_NOSP BOOL tt_QueryThreadCycleTime(HANDLE h, ULONG64 *c) { return cycle_time(true, h, c); }
static WINAPI TT_NOSP BOOL tt_QueryProcessCycleTime(HANDLE h, ULONG64 *c) { return cycle_time(false, h, c); }
/* the installed memory in kB: at least what the system reports usable (tt_phys_total; Windows' installed figure is
 * the SMBIOS one, never below it); NULL fails with ERROR_INVALID_PARAMETER (bug: wrote through NULL) */
static WINAPI BOOL tt_GetPhysicallyInstalledSystemMemory(ULONGLONG *kb)
{
    if (!kb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ULONGLONG v = tt_phys_total() / 1024;
    NTSTATUS pst = 0;
    if (!tt_probe_write_val(kb, v, &pst)) { tt_set_last_nt_error(pst); return FALSE; }
    return TRUE;
}
/* not booted from a VHD; Wine's version reports failure instead */
static WINAPI BOOL tt_IsNativeVhdBoot(BOOL *native)
{
    if (!native) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BOOL v = FALSE;
    NTSTATUS pst = 0;
    if (!tt_probe_write_val(native, v, &pst)) { tt_set_last_nt_error(pst); return FALSE; }
    return TRUE;
}
/* DEP is always on (data pages are never executable: Titania has no switch that would make them so), and it is
 * permanent, as under the AlwaysOn system policy: a 64-bit process cannot change it (ERROR_NOT_SUPPORTED), a
 * 32-bit one is refused (ERROR_ACCESS_DENIED), but one linked without /NXCOMPAT may turn it on, once: from then on its handler
 * records count as those of a program with DEP (recorded: sweep441 q1440.no_dep.*) */
extern bool tt_program_nx;   /* process.cpp */
static DWORD dep_flags;   /* atomic; what the program turned on */
static WINAPI BOOL tt_SetProcessDEPPolicy(DWORD f)
{
    TT_LEAF();
    if (TT_64) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    if (f & ~3u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD none = 0;
    if ((f & 1) && !__atomic_load_n(&tt_program_nx, __ATOMIC_ACQUIRE) &&
        __atomic_compare_exchange_n(&dep_flags, &none, f, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&tt_program_nx, true, __ATOMIC_RELEASE);
        return TRUE;
    }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI TT_NOSP BOOL tt_GetProcessDEPPolicy(HANDLE h, DWORD *flags, BOOL *permanent)
{
    bool own = h == (HANDLE)(LONG_PTR)-1;
    if (!own) {
        DWORD rights = 0;
        const auto o = tt_ref_rights(h, TT_OBJ_PROCESS, &rights);
        if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (!tt_rights_any(rights, 0x0400 /* PROCESS_QUERY_INFORMATION */)) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        own = tt_process_is_self(o.get());
    }
    /* PROCESS_DEP_ENABLE, with DISABLE_ATL_THUNK_EMULATION for a 32-bit program linked with /NXCOMPAT (recorded: q1440.table.*, "dep=3,1"). 1
     * for a 64-bit program and for another process: not recorded */
    const DWORD set = __atomic_load_n(&dep_flags, __ATOMIC_ACQUIRE);
    const DWORD fv = TT_64 || !own ? 1 : set ? set : tt_program_nx ? 3 : 1;
    /* Windows writes both outputs directly without a NULL guard, faulting with STATUS_ACCESS_VIOLATION (Win11 26100) */
    if (__builtin_expect(!tt_poke(flags, fv), 0)) { tt_raise_guest_fault(true); return FALSE; }
    if (__builtin_expect(!tt_poke(permanent, (BOOL)TRUE), 0)) { tt_raise_guest_fault(true); return FALSE; }
    return TRUE;
}
static WINAPI int tt_GetSystemDEPPolicy(void) { TT_LEAF(); return 1; }       /* AlwaysOn */

/* bcrypt / advapi32 RNG used by CRTs and DXVK's hashing seeds. A bad buffer: FALSE */
#ifdef __x86_64__
extern "C" WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall3_ms(long nr, long a1, long a2, long a3);
static WINAPI __attribute__((noinline, cold)) void k32_getrandom_cow_materialize(void *addr, size_t len)
{
    int saved = errno;
    (void)tt_vm_cow_materialize(addr, len);
    errno = saved;
}
static WINAPI TT_NOSP bool k32_getrandom_ms(void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    bool cow_retried = false;
    while (off < len) {
        long r = tt_host_syscall3_ms(SYS_getrandom, (long)(uintptr_t)(p + off), (long)(len - off), 0L);
        if (__builtin_expect(r < 0, 0)) {
            if (r == -(long)EINTR) continue;
            if (r == -(long)EFAULT && !cow_retried) {
                cow_retried = true;
                k32_getrandom_cow_materialize(p + off, len - off);   /* PRACE-2: retry once even if another thread materialized first */
                continue;
            }
            return false;
        }
        if (__builtin_expect(r == 0, 0)) return false;
        off += (size_t)r;
        cow_retried = false;
    }
    return true;
}
#else
static WINAPI TT_NOSP bool k32_getrandom_ms(void *buf, size_t len)
{
    int saved = errno;
    bool ok = tt_getrandom_full(buf, len);
    errno = saved;
    return ok;
}
#endif
static WINAPI TT_NOSP BOOLEAN tt_SystemFunction036(void *buf, ULONG n) { return k32_getrandom_ms(buf, n) ? TRUE : FALSE; }
static WINAPI TT_NOSP BOOL tt_ProcessPrng(BYTE *buf, SIZE_T n) { return k32_getrandom_ms(buf, n) ? TRUE : FALSE; }

TT_NT_BRIDGE(SetErrorMode)
TT_NT_BRIDGE(GetErrorMode)
TT_EXPORTS("kernel32", k32misc, TT_X(GetLastError), TT_X(SetLastError), TT_X(RestoreLastError), TT_XNT(SetErrorMode), TT_XNT(GetErrorMode),
    TT_X(GetThreadErrorMode), TT_X(SetThreadErrorMode), TT_X(RtlNtStatusToDosError), TT_X(QueryPerformanceCounter), TT_X(QueryPerformanceFrequency),
    TT_X(GetTickCount), TT_X(GetTickCount64), TT_X(timeGetTime), TT_X(GetSystemTimeAsFileTime), TT_X(GetSystemTimePreciseAsFileTime),
    TT_X(QueryInterruptTime), TT_X(QueryUnbiasedInterruptTime), TT_X(NtQuerySystemTime), TT_X(NtQueryPerformanceCounter), TT_X(GetSystemTime),
    TT_X(GetLocalTime), TT_X(FileTimeToSystemTime), TT_X(SystemTimeToFileTime), TT_X(FileTimeToLocalFileTime), TT_X(LocalFileTimeToFileTime), TT_X(CompareFileTime),
    TT_X(GetTimeZoneInformation), TT_X(GetDynamicTimeZoneInformation), TT_X(GetTimeZoneInformationForYear),
    TT_X(GetDynamicTimeZoneInformationEffectiveYears), TT_X(MultiByteToWideChar), TT_X(WideCharToMultiByte), TT_X(CompareStringOrdinal),
    TT_X(RtlUpcaseUnicodeChar), TT_X(RtlDowncaseUnicodeChar), TT_X(CharUpperW), TT_X(CharLowerW), TT_X(CharUpperA), TT_X(CharLowerA), TT_X(lstrlenA),
    TT_X(lstrlenW), TT_X(lstrcpyA), TT_X(lstrcpyW), TT_X(lstrcpynA), TT_X(lstrcpynW), TT_X(lstrcatA), TT_X(lstrcatW), TT_X(OutputDebugStringA),
    TT_X(OutputDebugStringW), TT_X(IsDebuggerPresent), TT_X(CheckRemoteDebuggerPresent), TT_X(DebugBreak), TT_X(GetConsoleMode), TT_X(SetConsoleMode),
    TT_X(GetConsoleWindow), TT_X(AllocConsole), TT_X(FreeConsole), TT_X(AttachConsole), TT_X(GetConsoleSelectionInfo), TT_X(EncodePointer),
    TT_X(DecodePointer), TT_X(EncodeSystemPointer), TT_X(DecodeSystemPointer), TT_X(RtlEncodePointer), TT_X(RtlDecodePointer),
    TT_X(RtlCaptureStackBackTrace), TT_X(RtlZeroMemory), TT_X(RtlFillMemory), TT_X(RtlMoveMemory), TT_X(RtlCopyMemory), TT_X(RtlCompareMemory),
    TT_X(RtlInitUnicodeString), TT_X(QueryThreadCycleTime), TT_X(QueryProcessCycleTime), TT_X(GetPhysicallyInstalledSystemMemory),
    TT_X(IsNativeVhdBoot), TT_X(SetProcessDEPPolicy), TT_X(GetProcessDEPPolicy), TT_X(GetSystemDEPPolicy),
    TT_X(SystemFunction036), TT_X(ProcessPrng))

/* overridden by the Wayland / portal drivers when linked in */
__attribute__((weak)) void tt_wl_idle_inhibit(bool on) { (void)on; }
__attribute__((weak)) void tt_portal_idle_inhibit(bool display, bool system) { (void)display; (void)system; }

/* user32 exports these on Windows (they live here with the other NLS code) */
TT_EXPORTS("user32", k32_char_user32, TT_X(CharUpperW), TT_X(CharLowerW), TT_X(CharUpperA), TT_X(CharLowerA))
/* ntdll exports forwarded by kernel32/kernelbase on Windows */
TT_EXPORTS("ntdll", k32misc_nt,
    { "RtlRestoreLastWin32Error", (void *)tt_RestoreLastError },
    { "RtlQueryPerformanceCounter", (void *)tt_QueryPerformanceCounter },
    { "RtlQueryPerformanceFrequency", (void *)tt_QueryPerformanceFrequency },
    { "RtlEncodeSystemPointer", (void *)tt_EncodeSystemPointer },
    { "RtlDecodeSystemPointer", (void *)tt_DecodeSystemPointer })
