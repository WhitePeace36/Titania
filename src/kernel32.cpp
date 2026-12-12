/*
 * kernel32 / ntdll: last error, time, NLS, strings, console, misc.
 * The rest of the group (shared declarations in kernel32_internal.h): kernel32_vm.cpp (virtual memory,
 * the address space layout), kernel32_heap.cpp (heaps, Local/Global memory), kernel32_sysinfo.cpp (system
 * information, versions, processor topology).
 */
#include <emmintrin.h>
#include "kernel32_internal.h"
#include "nt_internal.h"
#include "proclist.h"
#include "module_lookup.h"
#include "nls.h"
#include "timezones.h"
#include <signal.h>
/* ------------------------------------------------------------------ last error */

static WINAPI DWORD tt_GetLastError(void) { return tt_get_last_error(); }
static WINAPI void tt_SetLastError(DWORD e) { tt_set_last_error(e); }
static WINAPI void tt_RestoreLastError(DWORD e) { tt_set_last_error(e); }
/* error modes only control which dialogs Windows shows; Titania shows none, but the values round-trip */
static UINT process_error_mode;
static thread_local DWORD thread_error_mode;
static WINAPI UINT tt_SetErrorMode(UINT m) { UINT o = process_error_mode; process_error_mode = m; return o; }
static WINAPI UINT tt_GetErrorMode(void) { return process_error_mode; }
static WINAPI DWORD tt_GetThreadErrorMode(void) { return thread_error_mode; }
static WINAPI BOOL tt_SetThreadErrorMode(DWORD m, DWORD *old)
{
    if (m & ~0x8003u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* FAILCRITICALERRORS | NOGPFAULTERRORBOX | NOOPENFILEERRORBOX */
    if (old) *old = thread_error_mode;
    thread_error_mode = m;
    return TRUE;
}
/* NTSTATUS -> Win32 error for the statuses Titania and applications produce; Windows answers
 * ERROR_MR_MID_NOT_FOUND (317) for unmapped codes. FACILITY_NTWIN32 statuses carry the error itself. */
DWORD tt_ntstatus_to_dos_error(NTSTATUS s)
{
    static const struct { DWORD st; WORD err; } map[] = {
        { 0x00000103, 997 },  /* PENDING -> IO_PENDING */
        { 0x80000002, 998 },  /* DATATYPE_MISALIGNMENT -> NOACCESS */
        { 0x80000005, 234 },  /* BUFFER_OVERFLOW -> MORE_DATA */
        { 0x80000006, 18 },   /* NO_MORE_FILES */
        { 0x80000011, 170 },  /* DEVICE_BUSY -> BUSY */
        { 0x8000001A, 259 },  /* NO_MORE_ENTRIES -> NO_MORE_ITEMS */
        { 0xC0000001, 31 },   /* UNSUCCESSFUL -> GEN_FAILURE */
        { 0xC0000002, 1 },    /* NOT_IMPLEMENTED -> INVALID_FUNCTION */
        { 0xC0000003, 87 },   /* INVALID_INFO_CLASS -> INVALID_PARAMETER */
        { 0xC0000004, 24 },   /* INFO_LENGTH_MISMATCH -> BAD_LENGTH */
        { 0xC0000005, 998 },  /* ACCESS_VIOLATION -> NOACCESS */
        { 0xC0000008, 6 },    /* INVALID_HANDLE */
        { 0xC000000B, 87 }, /* INVALID_CID -> INVALID_PARAMETER */
        { 0xC000000D, 87 },   /* INVALID_PARAMETER */
        { 0xC000000E, 2 },    /* NO_SUCH_DEVICE -> FILE_NOT_FOUND */
        { 0xC000000F, 2 },    /* NO_SUCH_FILE -> FILE_NOT_FOUND */
        { 0xC0000010, 1 },    /* INVALID_DEVICE_REQUEST -> INVALID_FUNCTION */
        { 0xC0000011, 38 },   /* END_OF_FILE -> HANDLE_EOF */
        { 0xC0000017, 8 },    /* NO_MEMORY -> NOT_ENOUGH_MEMORY */
        { 0xC0000018, 487 }, /* CONFLICTING_ADDRESSES -> INVALID_ADDRESS */
        { 0xC0000019, 487 }, /* NOT_MAPPED_VIEW -> INVALID_ADDRESS */
        { 0xC000001A, 87 }, /* UNABLE_TO_FREE_VM -> INVALID_PARAMETER */
        { 0xC000001F, 5 }, /* INVALID_VIEW_SIZE -> ACCESS_DENIED */
        { 0xC0000022, 5 },    /* ACCESS_DENIED */
        { 0xC0000023, 122 },  /* BUFFER_TOO_SMALL -> INSUFFICIENT_BUFFER */
        { 0xC0000024, 6 },    /* OBJECT_TYPE_MISMATCH -> INVALID_HANDLE */
        { 0xC000002A, 158 }, /* NOT_LOCKED */
        { 0xC000002D, 487 }, /* NOT_COMMITTED -> INVALID_ADDRESS */
        { 0xC0000033, 123 },  /* OBJECT_NAME_INVALID -> INVALID_NAME */
        { 0xC0000034, 2 },    /* OBJECT_NAME_NOT_FOUND -> FILE_NOT_FOUND */
        { 0xC0000035, 183 },  /* OBJECT_NAME_COLLISION -> ALREADY_EXISTS */
        { 0xC0000039, 161 },  /* OBJECT_PATH_INVALID -> BAD_PATHNAME */
        { 0xC000003A, 3 },    /* OBJECT_PATH_NOT_FOUND -> PATH_NOT_FOUND */
        { 0xC000003B, 161 },  /* OBJECT_PATH_SYNTAX_BAD -> BAD_PATHNAME */
        { 0xC0000040, 8 }, /* SECTION_TOO_BIG -> NOT_ENOUGH_MEMORY */
        { 0xC0000043, 32 },   /* SHARING_VIOLATION */
        { 0xC0000044, 1816 }, /* QUOTA_EXCEEDED -> NOT_ENOUGH_QUOTA */
        { 0xC0000045, 87 }, /* INVALID_PAGE_PROTECTION -> INVALID_PARAMETER */
        { 0xC0000046, 288 },  /* MUTANT_NOT_OWNED -> NOT_OWNER */
        { 0xC0000047, 298 },  /* SEMAPHORE_LIMIT_EXCEEDED -> TOO_MANY_POSTS */
        { 0xC000004E, 87 }, /* SECTION_PROTECTION -> INVALID_PARAMETER */
        { 0xC0000054, 33 },   /* FILE_LOCK_CONFLICT -> LOCK_VIOLATION */
        { 0xC0000055, 33 },   /* LOCK_NOT_GRANTED -> LOCK_VIOLATION */
        { 0xC0000056, 5 },    /* DELETE_PENDING -> ACCESS_DENIED */
        { 0xC000005F, 1312 }, /* NO_SUCH_LOGON_SESSION */
        { 0xC0000061, 1314 }, /* PRIVILEGE_NOT_HELD */
        { 0xC000006D, 1326 }, /* LOGON_FAILURE */
        { 0xC0000073, 1332 }, /* NONE_MAPPED */
        { 0xC000007E, 158 },  /* RANGE_NOT_LOCKED -> NOT_LOCKED */
        { 0xC000007F, 112 },  /* DISK_FULL */
        { 0xC0000098, 1006 }, /* FILE_INVALID */
        { 0xC000009A, 1450 }, /* INSUFFICIENT_RESOURCES -> NO_SYSTEM_RESOURCES */
        { 0xC000009D, 1167 }, /* DEVICE_NOT_CONNECTED */
        { 0xC00000A0, 487 },  /* MEMORY_NOT_ALLOCATED -> INVALID_ADDRESS */
        { 0xC00000A1, 1453 }, /* WORKING_SET_QUOTA */
        { 0xC00000AE, 231 },  /* PIPE_BUSY */
        { 0xC00000B0, 233 },  /* PIPE_DISCONNECTED */
        { 0xC00000B1, 232 },  /* PIPE_CLOSING -> NO_DATA */
        { 0xC00000B2, 535 },  /* PIPE_CONNECTED */
        { 0xC00000B3, 536 },  /* PIPE_LISTENING */
        { 0xC00000B4, 1 },    /* INVALID_READ_MODE -> INVALID_FUNCTION */
        { 0xC00000B5, 121 },  /* IO_TIMEOUT -> SEM_TIMEOUT */
        { 0xC00000BA, 5 },    /* FILE_IS_A_DIRECTORY -> ACCESS_DENIED */
        { 0xC00000BB, 50 },   /* NOT_SUPPORTED */
        { 0xC00000CC, 67 },   /* BAD_NETWORK_NAME */
        { 0xC00000D4, 17 },   /* NOT_SAME_DEVICE */
        { 0xC00000D9, 232 },  /* PIPE_EMPTY -> NO_DATA */
        { 0xC00000E8, 1784 }, /* INVALID_USER_BUFFER */
        { 0xC00000EF, 87 }, /* INVALID_PARAMETER_1 */
        { 0xC00000F0, 87 }, /* INVALID_PARAMETER_2 */
        { 0xC00000F1, 87 }, /* INVALID_PARAMETER_3 */
        { 0xC00000F2, 87 }, /* INVALID_PARAMETER_4 */
        { 0xC00000F3, 87 }, /* INVALID_PARAMETER_5 */
        { 0xC00000F4, 87 }, /* INVALID_PARAMETER_6 */
        { 0xC00000F5, 87 }, /* INVALID_PARAMETER_7 */
        { 0xC00000F6, 87 }, /* INVALID_PARAMETER_8 */
        { 0xC00000FD, 1001 }, /* STACK_OVERFLOW */
        { 0xC0000101, 145 },  /* DIRECTORY_NOT_EMPTY -> DIR_NOT_EMPTY */
        { 0xC0000103, 267 },  /* NOT_A_DIRECTORY -> DIRECTORY */
        { 0xC000010A, 5 },    /* PROCESS_IS_TERMINATING -> ACCESS_DENIED */
        { 0xC000011E, 1006 }, /* MAPPED_FILE_SIZE_ZERO -> FILE_INVALID */
        { 0xC000011F, 4 },    /* TOO_MANY_OPENED_FILES -> TOO_MANY_OPEN_FILES */
        { 0xC0000120, 995 },  /* CANCELLED -> OPERATION_ABORTED */
        { 0xC0000121, 5 },    /* CANNOT_DELETE -> ACCESS_DENIED */
        { 0xC0000135, 126 },  /* DLL_NOT_FOUND -> MOD_NOT_FOUND */
        { 0xC0000138, 182 },  /* ORDINAL_NOT_FOUND -> INVALID_ORDINAL */
        { 0xC0000139, 127 },  /* ENTRYPOINT_NOT_FOUND -> PROC_NOT_FOUND */
        { 0xC0000141, 487 }, /* INVALID_ADDRESS */
        { 0xC000014B, 109 },  /* PIPE_BROKEN -> BROKEN_PIPE */
        { 0xC0000184, 31 },   /* INVALID_DEVICE_STATE -> GEN_FAILURE */
        { 0xC0000194, 1131 }, /* POSSIBLE_DEADLOCK */
        { 0xC00001A4, 1656 }, /* NOT_SAME_OBJECT */
        { 0xC0000206, 1784 }, /* INVALID_BUFFER_SIZE -> INVALID_USER_BUFFER */
        { 0xC000020A, 52 },   /* ADDRESS_ALREADY_EXISTS -> DUP_NAME */
        { 0xC000020C, 64 },   /* CONNECTION_DISCONNECTED -> NETNAME_DELETED */
        { 0xC000020D, 64 },   /* CONNECTION_RESET -> NETNAME_DELETED */
        { 0xC0000220, 1132 }, /* MAPPED_ALIGNMENT */
        { 0xC0000225, 1168 }, /* NOT_FOUND */
        { 0xC0000236, 1225 }, /* CONNECTION_REFUSED */
        { 0xC000023A, 1229 }, /* CONNECTION_INVALID */
        { 0xC000023C, 1231 }, /* NETWORK_UNREACHABLE */
        { 0xC000023D, 1232 }, /* HOST_UNREACHABLE */
        { 0xC0000241, 1236 }, /* CONNECTION_ABORTED */
        { 0xC0000275, 4390 }, /* NOT_A_REPARSE_POINT */
        { 0xC0000276, 4393 }, /* IO_REPARSE_TAG_INVALID -> REPARSE_TAG_INVALID */
        { 0xC0000277, 4394 }, /* IO_REPARSE_TAG_MISMATCH -> REPARSE_TAG_MISMATCH */
        { 0xC0000278, 4392 }, /* IO_REPARSE_DATA_INVALID -> INVALID_REPARSE_DATA */
    };
    DWORD u = (DWORD)s;
    if (!u) return 0;
    if ((u & 0xFFFF0000) == 0xC0070000 || (u & 0xFFFF0000) == 0x80070000) return u & 0xFFFF;   /* FACILITY_NTWIN32 / HRESULT_FROM_WIN32 */
    size_t lo = 0, hi = sizeof map / sizeof *map;
    while (lo < hi) { size_t m = (lo + hi) / 2; if (map[m].st == u) return map[m].err; if (map[m].st < u) lo = m + 1; else hi = m; }
    return 317;   /* ERROR_MR_MID_NOT_FOUND */
}
static WINAPI DWORD tt_RtlNtStatusToDosError(NTSTATUS s)
{
    if (tt_thread_has_teb()) TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) = s;   /* TEB LastStatusValue (RtlGetLastNtStatus) */
    return tt_ntstatus_to_dos_error(s);
}

/* ------------------------------------------------------------------ time */

#define TICKS_1601_TO_1970 116444736000000000ULL
typedef struct { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; } SYSTEMTIME;

static uint64_t now_filetime(void)
{
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 10000000ull + ts.tv_nsec / 100 + TICKS_1601_TO_1970;
}
#define TT_K32_NOSP __attribute__((no_stack_protector))
#define TT_K32_AI inline __attribute__((always_inline))
static WINAPI __attribute__((noinline, cold)) uint64_t ms_qpc_100ns_slow(void) { return tt_boottime_100ns(); }
static WINAPI __attribute__((noinline, cold)) uint64_t ms_now_filetime_slow(void) { return now_filetime(); }
static WINAPI __attribute__((noinline, cold)) uint64_t ms_tick_100ns(void) { return tt_tick_100ns(); }
static WINAPI __attribute__((noinline, cold)) uint64_t ms_unbiased_100ns(void) { return tt_unbiased_100ns(); }

/* Per-thread monotonic QPC floor: guarantees zero single-thread regressions across fast/slow
 * fallback transitions or inter-core TSC skew at zero cross-core cache-line cost. */
static __thread uint64_t qpc_thread_floor;

/* Lock-free ms_abi leaf invariant-TSC QPC (10 MHz, 100 ns ticks), synced every 1 ms by kuser.cpp.
 * Zero XMM6-15 spills, zero SysV calls, zero vDSO calls on the fast path; falls back to CLOCK_BOOTTIME
 * on non-invariant/non-tsc clocksource, before calibration, during suspend tests, or out-of-window dtsc. */
static TT_K32_AI uint64_t qpc_fast_100ns(void)
{
    uint64_t v = 0;
#ifdef __x86_64__
    if (__builtin_expect(__atomic_load_n(&tt_qpc_tsc_state.ready, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&tt_suspend_test_ms, __ATOMIC_RELAXED), 1)) {
        for (int tries = 0; tries < 4; tries++) {
            uint32_t s1 = __atomic_load_n(&tt_qpc_tsc_state.seq, __ATOMIC_ACQUIRE);
            if (__builtin_expect(s1 & 1, 0)) { __builtin_ia32_pause(); continue; }
            uint32_t lo, hi;
            __asm__ volatile("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) : : "memory");
            uint64_t tsc = ((uint64_t)hi << 32) | lo;
            uint64_t tsc0 = __atomic_load_n(&tt_qpc_tsc_state.tsc0, __ATOMIC_RELAXED);
            uint64_t boot0_ns = __atomic_load_n(&tt_qpc_tsc_state.boot0_ns, __ATOMIC_RELAXED);
            uint64_t mul_ns = __atomic_load_n(&tt_qpc_tsc_state.mul_ns, __ATOMIC_RELAXED);
            uint64_t max_dtsc = __atomic_load_n(&tt_qpc_tsc_state.max_dtsc, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__builtin_expect(__atomic_load_n(&tt_qpc_tsc_state.seq, __ATOMIC_RELAXED) == s1, 1)) {
                uint64_t dtsc = tsc - tsc0;
                if (__builtin_expect(dtsc <= max_dtsc, 1)) {
                    v = (boot0_ns + (uint64_t)(((__uint128_t)dtsc * mul_ns) >> 32)) / 100;
                    goto clamp;
                }
                break;
            }
        }
    }
#endif
    v = ms_qpc_100ns_slow();
#ifdef __x86_64__
clamp:
#endif
    uint64_t prev = qpc_thread_floor;
    if (__builtin_expect(v < prev, 0)) v = prev;
    else qpc_thread_floor = v;
    return v;
}
/* Direct leaf WINAPI entry point shared with src/rtl_sync.cpp so RtlQueryPerformanceCounter,
 * QueryPerformanceCounter, and NtQueryPerformanceCounter enforce one per-thread monotonic floor. */
extern "C" WINAPI TT_K32_NOSP uint64_t tt_qpc_fast_100ns(void) { return qpc_fast_100ns(); }
/* QueryPerformanceCounter: CLOCK_BOOTTIME in 100 ns ticks (10 MHz, QueryPerformanceFrequency).
 * Like Windows' it keeps counting while the machine sleeps or hibernates, so it stays in step with GetTickCount
 * and the interrupt time across a suspend. Only the unbiased interrupt time leaves the suspended time out. */
static WINAPI TT_K32_NOSP BOOL tt_QueryPerformanceCounter(LONGLONG *c) { if (__builtin_expect(!c, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } *c = (LONGLONG)qpc_fast_100ns(); return TRUE; }
static WINAPI TT_K32_NOSP BOOL tt_QueryPerformanceFrequency(LONGLONG *f) { if (__builtin_expect(!f, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } *f = 10000000; return TRUE; }
/* GetTickCount, GetTickCount64 and timeGetTime derive milliseconds from the same CLOCK_BOOTTIME /
 * invariant-TSC clock plus tt_tick_offset_100ns: 1 ms resolution, zero XMM spills, zero vDSO calls. */
static WINAPI TT_K32_NOSP DWORD tt_GetTickCount(void) { return (DWORD)((qpc_fast_100ns() + tt_tick_offset_100ns) / 10000); }
static WINAPI TT_K32_NOSP ULONGLONG tt_GetTickCount64(void) { return (qpc_fast_100ns() + tt_tick_offset_100ns) / 10000; }
static WINAPI TT_K32_NOSP DWORD tt_timeGetTime(void) { return (DWORD)((qpc_fast_100ns() + tt_tick_offset_100ns) / 10000); }
static WINAPI TT_K32_NOSP void tt_GetSystemTimeAsFileTime(FILETIME *ft)
{
    if (__builtin_expect(!ft, 0)) return;
    uint64_t t = __builtin_expect(tt_kuser_mapped, 1) ? tt_kuser_system_time() : ms_now_filetime_slow();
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
static WINAPI TT_K32_NOSP void tt_QueryInterruptTime(ULONGLONG *t) { if (__builtin_expect(!t, 0)) return; *t = tt_kuser_mapped ? tt_kuser_interrupt_time() : ms_tick_100ns(); }
static WINAPI TT_K32_NOSP BOOL tt_QueryUnbiasedInterruptTime(ULONGLONG *t)
{
    if (!t) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *t = tt_kuser_mapped ? tt_kuser_unbiased_time() : ms_unbiased_100ns();
    return TRUE;
}
static WINAPI TT_K32_NOSP NTSTATUS tt_NtQuerySystemTime(LONGLONG *t)
{
    NTSTATUS pst = STATUS_ACCESS_VIOLATION;
    if (__builtin_expect(!tt_probe_write_range(t, sizeof(LONGLONG), &pst), 0)) return pst;
    LONGLONG v = (LONGLONG)(__builtin_expect(tt_kuser_mapped, 1) ? tt_kuser_system_time() : ms_now_filetime_slow());
    memcpy(t, &v, sizeof v);
    return 0;
}
/* the frequency is optional; NULL/unwritable pointers return STATUS_ACCESS_VIOLATION / STATUS_GUARD_PAGE_VIOLATION
 * before writing either output (Windows probes both). */
static WINAPI TT_K32_NOSP NTSTATUS tt_NtQueryPerformanceCounter(LONGLONG *c, LONGLONG *f)
{
    NTSTATUS pst = STATUS_ACCESS_VIOLATION;
    if (__builtin_expect(!tt_probe_write_range(c, sizeof(LONGLONG), &pst), 0)) return pst;
    if (f && __builtin_expect(!tt_probe_write_range(f, sizeof(LONGLONG), &pst), 0)) return pst;
    LONGLONG v = (LONGLONG)qpc_fast_100ns();
    memcpy(c, &v, sizeof v);
    if (f) { LONGLONG freq = 10000000; memcpy(f, &freq, sizeof freq); }
    return 0;
}

static void tm_to_st(const struct tm *tm, int ms, SYSTEMTIME *st)
{
    st->wYear = (WORD)(tm->tm_year + 1900); st->wMonth = (WORD)(tm->tm_mon + 1); st->wDayOfWeek = (WORD)tm->tm_wday;
    st->wDay = (WORD)tm->tm_mday; st->wHour = (WORD)tm->tm_hour; st->wMinute = (WORD)tm->tm_min; st->wSecond = (WORD)tm->tm_sec; st->wMilliseconds = (WORD)ms;
}
static WINAPI void tt_GetSystemTime(SYSTEMTIME *st) { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); struct tm tm; gmtime_r(&ts.tv_sec, &tm); tm_to_st(&tm, (int)(ts.tv_nsec / 1000000), st); }
static WINAPI void tt_GetLocalTime(SYSTEMTIME *st) { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); struct tm tm; localtime_r(&ts.tv_sec, &tm); tm_to_st(&tm, (int)(ts.tv_nsec / 1000000), st); }
/* SYSTEMTIME <-> FILETIME in plain arithmetic (proleptic Gregorian; no time_t, which is 32 bits on i386).
 * f is a SYSTEMTIME as WORD[8]: year, month, day of week (ignored), day, hour, minute, second, ms. As
 * RtlTimeFieldsToTime: years 1601-30827 and every field in range, else false and nothing written (bug: an
 * unchecked timegm turned an all-zero SYSTEMTIME into the FILETIME 0xf8fcf928ed208000 of -0001-11-30, which
 * Guild Wars 2 asserted on: "Time value ... is out of range for unix format"). */
bool tt_systemtime_to_ticks(const WORD *f, int64_t *t)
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
/* false (nothing written) for negative times, as FileTimeToSystemTime */
bool tt_ticks_to_systemtime(int64_t t, WORD *f)
{
    if (t < 0) return false;
    int64_t ms = t / 10000, days = ms / 86400000, rem = ms % 86400000;
    int64_t z = days + 584694, era = z / 146097, doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365, doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153, m = mp < 10 ? mp + 3 : mp - 9;
    f[0] = (WORD)(yoe + era * 400 + (m <= 2)); f[1] = (WORD)m; f[2] = (WORD)((days + 1) % 7);   /* 1601-01-01: Monday */
    f[3] = (WORD)(doy - (153 * mp + 2) / 5 + 1);
    f[4] = (WORD)(rem / 3600000); f[5] = (WORD)(rem / 60000 % 60); f[6] = (WORD)(rem / 1000 % 60); f[7] = (WORD)(rem % 1000);
    return true;
}
static WINAPI BOOL tt_FileTimeToSystemTime(const FILETIME *ft, SYSTEMTIME *st)
{
    if (!ft || !st) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    int64_t t = (int64_t)(((uint64_t)ft->dwHighDateTime << 32) | ft->dwLowDateTime);
    if (!tt_ticks_to_systemtime(t, (WORD *)st)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SystemTimeToFileTime(const SYSTEMTIME *st, FILETIME *ft)
{
    if (!st || !ft) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    int64_t t;
    if (!tt_systemtime_to_ticks((const WORD *)st, &t)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ft->dwLowDateTime = (DWORD)t; ft->dwHighDateTime = (DWORD)((uint64_t)t >> 32);
    return TRUE;
}
static WINAPI BOOL tt_FileTimeToLocalFileTime(const FILETIME *in, FILETIME *out)
{
    if (!in || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    time_t now = time(NULL); struct tm tm; localtime_r(&now, &tm);
    uint64_t t = (((uint64_t)in->dwHighDateTime << 32) | in->dwLowDateTime) + (int64_t)tm.tm_gmtoff * 10000000;
    out->dwLowDateTime = (DWORD)t; out->dwHighDateTime = (DWORD)(t >> 32);
    return TRUE;
}
static WINAPI LONG tt_CompareFileTime(const FILETIME *a, const FILETIME *b)
{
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
static long gmtoff_at(time_t t) { struct tm tm; localtime_r(&t, &tm); return tm.tm_gmtoff; }
/* the first second in (a, b] whose offset differs from a's */
static time_t offset_change(time_t a, time_t b)
{
    long o = gmtoff_at(a);
    while (b - a > 1) { time_t m = a + (b - a) / 2; if (gmtoff_at(m) == o) a = m; else b = m; }
    return b;
}
static void rule_date(time_t utc, long off_before, SYSTEMTIME *st)
{
    time_t l = utc + off_before; struct tm tm; gmtime_r(&l, &tm);
    static const int mdays[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int y = tm.tm_year + 1900, dim = mdays[tm.tm_mon] + (tm.tm_mon == 1 && ((y % 4 == 0 && y % 100) || y % 400 == 0));
    memset(st, 0, sizeof *st);
    st->wMonth = (WORD)(tm.tm_mon + 1); st->wDayOfWeek = (WORD)tm.tm_wday;
    st->wDay = (WORD)(tm.tm_mday + 7 > dim ? 5 : (tm.tm_mday - 1) / 7 + 1);
    st->wHour = (WORD)tm.tm_hour; st->wMinute = (WORD)tm.tm_min; st->wSecond = (WORD)tm.tm_sec;
}
static void copy_name(WCHAR *dst, const WCHAR *src) { size_t n = tt_wcslen(src); if (n > 31) n = 31; memcpy(dst, src, n * 2); dst[n] = 0; }
/* fills tz for a year; returns TIME_ZONE_ID_STANDARD (1) / DAYLIGHT (2) for now, TIME_ZONE_ID_UNKNOWN (0) without DST.
 * The same rules as gen/gen_timezones.py year_tzi (the Time Zones keys): keep both in step. */
static DWORD zone_for_year_uncached(int year, TIME_ZONE_INFORMATION *tz, WCHAR *key)
{
    tzset();
    memset(tz, 0, sizeof *tz);
    struct tm jan = {}; jan.tm_year = year - 1900; jan.tm_mday = 1;
    struct tm dec = jan; dec.tm_year++;
    time_t start = timegm(&jan), end = timegm(&dec);
    /* the year's offsets: segment k from beg[k] with off[k]; change k (k >= 1) at beg[k], from off[k - 1] */
    enum { MAXSEG = 32 };
    long off[MAXSEG]; time_t beg[MAXSEG + 1];
    int n = 1;
    off[0] = gmtoff_at(start); beg[0] = start;
    for (time_t t = start; t < end && n < MAXSEG; ) {       /* day steps; DST periods are never shorter than a day */
        time_t nx = t + 86400 < end ? t + 86400 : end - 1;
        if (gmtoff_at(nx) != off[n - 1]) {
            t = offset_change(t, nx);                       /* on from the change: two changes may share a day */
            off[n] = gmtoff_at(t); beg[n++] = t;
            continue;
        }
        t = nx == end - 1 ? end : nx;
    }
    beg[n] = end;
    /* Windows holds two offsets a year: with more (Samoa 2011) the longest run with at most two stands for the year */
    int bi = 0, bj = 0; time_t best = 0;
    for (int i = 0; i < n; i++) {
        long a = off[i], b = off[i];
        for (int j = i; j < n; j++) {
            if (off[j] != a && off[j] != b) { if (a != b) break; b = off[j]; }
            if (beg[j + 1] - beg[i] > best) { best = beg[j + 1] - beg[i]; bi = i; bj = j; }
        }
    }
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
        return 0;
    }
    tz->DaylightBias = (LONG)(-(dst_off - std_off) / 60);
    /* more than two changes (Ramadan breaks): the other offset's period from its first start to its last end */
    int to_std = first == std_off ? std_last : std_first, to_dst = first == std_off ? dst_first : dst_last;
    SYSTEMTIME jan1 = {}; jan1.wMonth = 1; jan1.wDay = 1;                /* one change (a new offset): Windows' 1 January form */
    struct tm j1; gmtime_r(&start, &j1); jan1.wDayOfWeek = (WORD)j1.tm_wday;
    if (to_std) rule_date(beg[to_std], off[to_std - 1], &tz->StandardDate); else tz->StandardDate = jan1;
    if (to_dst) rule_date(beg[to_dst], off[to_dst - 1], &tz->DaylightDate); else tz->DaylightDate = jan1;
    return gmtoff_at(time(NULL)) == dst_off ? 2 : 1;
}
/* the year's rules take a scan of the year (~370 localtime calls + ICU): programs that ask per log line
 * get the answer of the last minute for the same year and TZ; whether DST is on now is worked out each time */
struct zone_cache { int year; time_t at; DWORD id; TIME_ZONE_INFORMATION tz; WCHAR key[128]; char tzenv[128]; };
static zone_cache zcache[2];
static pthread_mutex_t zcache_lock = PTHREAD_MUTEX_INITIALIZER;
void tt_tz_invalidate_cache(void)
{
    pthread_mutex_lock(&zcache_lock);
    memset(zcache, 0, sizeof(zcache));
    pthread_mutex_unlock(&zcache_lock);
}
static DWORD zone_for_year(int year, TIME_ZONE_INFORMATION *tz, WCHAR *key)
{
    time_t now = time(NULL);
    const char *e = getenv("TZ"); char env[128]; snprintf(env, sizeof env, "%s", e ? e : "");
    pthread_mutex_lock(&zcache_lock);
    for (zone_cache &c : zcache)
        if (c.at && c.year == year && now - c.at < 60 && now >= c.at && !strcmp(c.tzenv, env)) {
            *tz = c.tz; if (key) memcpy(key, c.key, sizeof c.key);
            DWORD id = c.id;
            pthread_mutex_unlock(&zcache_lock);
            if (id) id = gmtoff_at(now) == -(long)(tz->Bias + tz->DaylightBias) * 60 && tz->DaylightBias ? 2 : 1;
            return id;
        }
    pthread_mutex_unlock(&zcache_lock);
    zone_cache c = {}; c.year = year; c.at = now; snprintf(c.tzenv, sizeof c.tzenv, "%s", env);
    c.id = zone_for_year_uncached(year, &c.tz, c.key);
    *tz = c.tz; if (key) memcpy(key, c.key, sizeof c.key);
    pthread_mutex_lock(&zcache_lock);
    zcache[1] = zcache[0]; zcache[0] = c;
    pthread_mutex_unlock(&zcache_lock);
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
    time_t now = time(NULL); struct tm tm; localtime_r(&now, &tm);
    TIME_ZONE_INFORMATION tz;
    for (int y = TT_TZ_FIRST; y <= TT_TZ_LAST; y++) { zone_for_year_uncached(y, &tz, nullptr); pack_tzi(tz, years[y - TT_TZ_FIRST]); }
    zone_for_year(tm.tm_year + 1900, &tz, key);
    pack_tzi(tz, tzi);
    memcpy(std_name, tz.StandardName, sizeof tz.StandardName); memcpy(dlt_name, tz.DaylightName, sizeof tz.DaylightName);
    WCHAR win[128];
    return tt_nls_tz_key(win, 128) > 0;   /* false: the key is tzname's ("+03"), not a Windows zone ID */
}
static WINAPI DWORD tt_GetTimeZoneInformation(TIME_ZONE_INFORMATION *tz)
{
    if (!tz) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (DWORD)-1; }
    extern bool tt_get_tz_override(void *tzi_out);
    if (tt_get_tz_override(tz)) {
        if (tz->StandardDate.wMonth == 0 || tz->DaylightDate.wMonth == 0) return 0 /* TIME_ZONE_ID_UNKNOWN */;
        time_t now = time(NULL); struct tm tm; localtime_r(&now, &tm);
        return tm.tm_isdst > 0 ? 2u /* TIME_ZONE_ID_DAYLIGHT */ : 1u /* TIME_ZONE_ID_STANDARD */;
    }
    time_t now = time(NULL); struct tm tm; localtime_r(&now, &tm);
    return zone_for_year(tm.tm_year + 1900, tz, nullptr);
}
static WINAPI DWORD tt_GetDynamicTimeZoneInformation(DYNAMIC_TIME_ZONE_INFORMATION *dtz)
{
    if (!dtz) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (DWORD)-1; }
    memset(dtz, 0, sizeof *dtz);
    extern bool tt_get_dtz_override(void *dtzi_out);
    if (tt_get_dtz_override(dtz)) {
        if (dtz->DynamicDaylightTimeDisabled || dtz->tz.StandardDate.wMonth == 0 || dtz->tz.DaylightDate.wMonth == 0)
            return 0 /* TIME_ZONE_ID_UNKNOWN */;
        time_t now = time(NULL); struct tm tm; localtime_r(&now, &tm);
        return tm.tm_isdst > 0 ? 2u /* TIME_ZONE_ID_DAYLIGHT */ : 1u /* TIME_ZONE_ID_STANDARD */;
    }
    extern bool tt_get_tz_override(void *tzi_out);
    if (tt_get_tz_override(&dtz->tz)) {
        if (dtz->tz.StandardDate.wMonth == 0 || dtz->tz.DaylightDate.wMonth == 0) return 0 /* TIME_ZONE_ID_UNKNOWN */;
        time_t now = time(NULL); struct tm tm; localtime_r(&now, &tm);
        return tm.tm_isdst > 0 ? 2u /* TIME_ZONE_ID_DAYLIGHT */ : 1u /* TIME_ZONE_ID_STANDARD */;
    }
    time_t now = time(NULL); struct tm tm; localtime_r(&now, &tm);
    return zone_for_year(tm.tm_year + 1900, &dtz->tz, dtz->TimeZoneKeyName);
}
/* the rules for one year: the host zone's (dtz NULL, or its key name) from the host's tz database; another
 * zone's from its Time Zones key (Dynamic DST, src/timezones.cpp); a key the registry lacks keeps the rules
 * given by value */
static WINAPI BOOL tt_GetTimeZoneInformationForYear(USHORT year, DYNAMIC_TIME_ZONE_INFORMATION *dtz, TIME_ZONE_INFORMATION *out)
{
    if (!out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    WCHAR key[128] = {};
    TIME_ZONE_INFORMATION tz;
    zone_for_year(year, &tz, key);
    if (dtz && dtz->TimeZoneKeyName[0] && !wcs_eq(dtz->TimeZoneKeyName, key)) {
        uint8_t tzi[44];
        if (tt_tz_registry_year(dtz->TimeZoneKeyName, year, tzi, tz.StandardName, tz.DaylightName)) {
            memcpy(&tz.Bias, tzi, 4); memcpy(&tz.StandardBias, tzi + 4, 4); memcpy(&tz.DaylightBias, tzi + 8, 4);
            memcpy(&tz.StandardDate, tzi + 12, 16); memcpy(&tz.DaylightDate, tzi + 28, 16);
            *out = tz;
            return TRUE;
        }
        if (dtz->DynamicDaylightTimeDisabled || !dtz->tz.StandardName[0]) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
        *out = dtz->tz;
        return TRUE;
    }
    *out = tz;
    return TRUE;
}
/* the zone key's Dynamic DST years (FirstEntry..LastEntry); ERROR_FILE_NOT_FOUND for a zone without (one whose
 * rules never changed, W. Europe) or an unknown key, as on Windows */
static WINAPI DWORD tt_GetDynamicTimeZoneInformationEffectiveYears(const DYNAMIC_TIME_ZONE_INFORMATION *dtz, DWORD *first, DWORD *last)
{
    if (!dtz || !first || !last) return ERROR_INVALID_PARAMETER;
    return tt_tz_registry_years(dtz->TimeZoneKeyName, first, last);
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
/* no_sanitize_address: len_a/len_w read whole aligned words past the terminator on purpose (make asan) */
__attribute__((no_sanitize_address)) static inline uint64_t load8(const void *p) { uint64_t v; memcpy(&v, p, 8); return v; }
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
                if (outlen - k < 2) { *invalid |= bad; return -1; }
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
    if (!s || !slen || (!out && outlen) || outlen < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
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
    if (flags & ~WC_FLAGS_) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    int k = tt_cp_wcstombs(t, flags, w, n, out, outlen, def, used);
    if (k < 0) { tt_set_last_error(k == -3 ? 8 /* ERROR_NOT_ENOUGH_MEMORY */ : ERROR_INSUFFICIENT_BUFFER); return 0; }
    return k;
}
static WINAPI int tt_WideCharToMultiByte(UINT cp, DWORD flags, LPCWSTR w, int wlen, LPSTR out, int outlen, LPCSTR def, BOOL *used)
{
    if (!w || !wlen || (!out && outlen) || outlen < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    int n = wlen < 0 ? len_w(w) + 1 : wlen;
    if (cp <= 3) cp = tt_cp_resolve(cp);
    if (cp != CP_UTF8) {
        if (const cp_table *t = cp == tt_acp ? tt_acp_table : nullptr) {
            if (flags & ~WC_FLAGS_) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
            int k = tt_cp_wcstombs(t, flags, w, n, out, outlen, def, used);
            if (k >= 0) return k;
            tt_set_last_error(k == -3 ? 8 /* ERROR_NOT_ENOUGH_MEMORY */ : ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        return wc2mb_other(cp, flags, w, n, out, outlen, def, used);
    }
    if (flags & ~WC_FLAGS_) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    if (used) *used = FALSE;
    bool invalid = false;
    int k = wide_to_utf8(w, n, outlen ? out : NULL, outlen, &invalid);
    if (k < 0) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (invalid && (flags & WC_ERR_INVALID_CHARS_)) { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION); return 0; }
    if (invalid && used) *used = TRUE;
    return k;
}

/* the locale functions live in nls.cpp */

static int wcsncmp_ci(const WCHAR *a, int la, const WCHAR *b, int lb, bool ci)
{
    int n = la < lb ? la : lb;
    for (int i = 0; i < n; i++) {
        WCHAR x = a[i], y = b[i];
        if (ci && x != y) { x = tt_upcase16_hot(x); y = tt_upcase16_hot(y); }   /* bug: lower case; Windows compares RtlUpcaseUnicodeChar ('_' < 'a') */
        if (x != y) return x < y ? -1 : 1;
    }
    return la < lb ? -1 : la > lb;
}
static WINAPI int tt_CompareStringOrdinal(LPCWSTR a, int la, LPCWSTR b, int lb, BOOL ci)
{
    if (!a || !b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }   /* crashed on NULL before */
    if (la < 0) la = (int)tt_wcslen(a);
    if (lb < 0) lb = (int)tt_wcslen(b);
    return wcsncmp_ci(a, la, b, lb, ci) + 2;
}
/* ntdll's single-character case mapping (CompareStringOrdinal's ignore-case is RtlUpcaseUnicodeChar) */
static WINAPI WCHAR tt_RtlUpcaseUnicodeChar(WCHAR c) { return tt_upcase16_hot(c); }
static WINAPI WCHAR tt_RtlDowncaseUnicodeChar(WCHAR c) { return tt_downcase16_hot(c); }
static WINAPI LPWSTR tt_CharUpperW(LPWSTR s) { if ((uintptr_t)s >> 16) { for (WCHAR *p = s; *p; p++) *p = tt_upcase16_hot(*p); return s; } return (LPWSTR)(uintptr_t)tt_upcase16_hot((WCHAR)(uintptr_t)s); }
static WINAPI LPWSTR tt_CharLowerW(LPWSTR s) { if ((uintptr_t)s >> 16) { for (WCHAR *p = s; *p; p++) *p = tt_downcase16_hot(*p); return s; } return (LPWSTR)(uintptr_t)tt_downcase16_hot((WCHAR)(uintptr_t)s); }
/* the ANSI code page's case pairs (a single character when the high word is 0) */
static WINAPI LPSTR tt_CharUpperA(LPSTR s) { if ((uintptr_t)s >> 16) { size_t len = 0; if (tt_safe_cstrnlen(s, 0x1000000, &len)) tt_acp_case(s, len, true); return s; } return (LPSTR)(uintptr_t)tt_acp_upper((unsigned char)(uintptr_t)s); }
static WINAPI LPSTR tt_CharLowerA(LPSTR s) { if ((uintptr_t)s >> 16) { size_t len = 0; if (tt_safe_cstrnlen(s, 0x1000000, &len)) tt_acp_case(s, len, false); return s; } return (LPSTR)(uintptr_t)tt_acp_lower((unsigned char)(uintptr_t)s); }

/* The lstr functions run under an exception handler on Windows: a string that cannot be read has length 0, a copy
 * from or to memory that cannot be used returns NULL (ERROR_INVALID_PARAMETER) instead of raising the access
 * violation. Here without a handler and without system calls: a fault-safe read of the first character in each page
 * (the rest of the page is then readable), a fault-safe touch of each page written. Bug: they faulted in host code,
 * and lstrcpynA filled the whole buffer with zeros (strncpy), past the end of one smaller than n. */
static inline bool lstr_peek(const char *p, char *c) { return tt_peek_u8(p, (uint8_t *)c); }
static inline bool lstr_peek(const WCHAR *p, WCHAR *c) { return tt_peek_u16(p, (uint16_t *)c); }
/* libc's strnlen behind an ms_abi call: it is a SysV function, and a WINAPI function that calls one directly saves
 * xmm6-15 on every call, also for the short strings that never get there */
#ifdef __x86_64__
static __attribute__((ms_abi, noinline)) size_t lstr_strnlen(const char *p, size_t n) { return strnlen(p, n); }
#else
static __attribute__((noinline)) size_t lstr_strnlen(const char *p, size_t n) { return strnlen(p, n); }
#endif
/* the characters before a NUL in p[0..room), all in one readable page: two vectors inline (short strings, most of
 * them), then libc's scan for bytes and, as it has none for 16-bit units, four vectors a step for those.
 * Bug: a byte loop, where strlen took 32-64 bytes a step. Measured: docs/BENCHMARKS.md. */
template <typename C> static inline __attribute__((always_inline)) size_t lstr_scan(const C *p, size_t room)
{
    size_t n = 0;
#ifdef __SSE2__
    enum : size_t { V = 16 / sizeof(C) };   /* characters in a vector */
    const __m128i z = _mm_setzero_si128();
    auto nul = [&](size_t i) {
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
/* n characters of s and a NUL to d; NULL when s (n < 0) or d cannot be used */
template <typename C> static C *lstr_put(C *d, C *at, const C *s, intptr_t n)
{
    NTSTATUS st;
    if (n < 0 || !tt_probe_write_range(at, ((size_t)n + 1) * sizeof(C), &st)) { tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */); return NULL; }
    memmove(at, s, (size_t)n * sizeof(C));
    at[n] = 0;
    return d;
}
template <typename C> static C *lstr_cat(C *d, const C *s)
{
    intptr_t dl = lstr_len(d);
    if (dl < 0) { tt_set_last_error(87); return NULL; }
    return lstr_put(d, d + dl, s, lstr_len(s));
}
static WINAPI int tt_lstrlenA(LPCSTR s) { intptr_t n = s ? lstr_len(s) : 0; return n < 0 ? 0 : (int)n; }
static WINAPI int tt_lstrlenW(LPCWSTR s) { intptr_t n = s ? lstr_len(s) : 0; return n < 0 ? 0 : (int)n; }
static WINAPI LPSTR tt_lstrcpyA(LPSTR d, LPCSTR s) { return lstr_put(d, d, s, lstr_len(s)); }
static WINAPI LPWSTR tt_lstrcpyW(LPWSTR d, LPCWSTR s) { return lstr_put(d, d, s, lstr_len(s)); }
static WINAPI LPSTR tt_lstrcpynA(LPSTR d, LPCSTR s, int n) { return n <= 0 ? d : lstr_put(d, d, s, lstr_len(s, (size_t)n - 1)); }
static WINAPI LPWSTR tt_lstrcpynW(LPWSTR d, LPCWSTR s, int n) { return n <= 0 ? d : lstr_put(d, d, s, lstr_len(s, (size_t)n - 1)); }
static WINAPI LPSTR tt_lstrcatA(LPSTR d, LPCSTR s) { return lstr_cat(d, s); }
static WINAPI LPWSTR tt_lstrcatW(LPWSTR d, LPCWSTR s) { return lstr_cat(d, s); }

/* ------------------------------------------------------------------ debugging / console */

static void debug_string(const char *u)   /* UTF-8 */
{
    tt_log("OutputDebugString: %s%s", u ? u : "(null)", (u && *u && u[strlen(u) - 1] == '\n') ? "" : "\n");
    static int dumps;
    if (getenv("TITANIA_RELAY") && dumps++ < 3) { extern void tt_relay_dump(int n); tt_relay_dump(60); }
}
/* with a debugger attached the string reaches it (OUTPUT_DEBUG_STRING_EVENT, debugapi.cpp) */
static __attribute__((noinline)) void ods_debugger(LPCSTR a, LPCWSTR w) { tt_dbg_output(a, w); }
static WINAPI void tt_OutputDebugStringA(LPCSTR s) { if (tt_dbg_on && s) ods_debugger(s, nullptr); if (tt_debug) debug_string(tt::AU(s)); }   /* the ANSI code page, logged as UTF-8 */
/* bug: the UTF-8 copy went through the A function and was converted from the ANSI code page again */
static WINAPI void tt_OutputDebugStringW(LPCWSTR s) { if (tt_dbg_on && s) ods_debugger(nullptr, s); if (tt_debug) { char *a = s ? tt_w2u(s, -1) : nullptr; debug_string(a); free(a); } }
/* PEB.BeingDebugged, as Windows reads it: set while a Windows debugger is attached through the debugger API (never for
 * a Linux tracer) */
static WINAPI BOOL tt_IsDebuggerPresent(void) { return *(volatile uint8_t *)(tt_peb + PEB_BeingDebugged) != 0; }
/* ProcessDebugPort of the process (another Titania process answers for itself) */
static WINAPI BOOL tt_CheckRemoteDebuggerPresent(HANDLE h, BOOL *p)
{
    if (!h || !p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    bool dbg, only;
    if (!tt_dbg_query(h, &dbg, &only)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    *p = dbg;
    return TRUE;
}
static WINAPI void tt_DebugBreak(void) { __asm__ volatile("int3"); }
/* A handle is a console only when it refers to a terminal: 'i' for the input side, 'o' for output.
 * Redirected handles (files, pipes) must fail the console calls, as on Windows: runtimes such as
 * CPython and .NET pick console or file I/O from GetConsoleMode/GetNumberOfConsoleInputEvents. */
static int console_kind_ref(HANDLE h, tt_object **out_obj);
int tt_console_kind(HANDLE h) { return console_kind_ref(h, nullptr); }
int tt_console_kind_ref(HANDLE h, tt_object **out_obj) { return console_kind_ref(h, out_obj); }
/* a terminal handle ('i'/'o') */
static int console_tty_kind_ref(HANDLE h, tt_object **out_obj)
{
    if (out_obj) *out_obj = nullptr;
    if (h == (HANDLE)(LONG_PTR)-10 || h == (HANDLE)(LONG_PTR)-11 || h == (HANDLE)(LONG_PTR)-12) h = tt_std_handle(-(int)(LONG_PTR)h - 10);
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    if (!o || o->u.file.fd < 0 || !isatty(o->u.file.fd)) return 0;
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
static int console_kind_ref(HANDLE h, tt_object **out_obj)
{
    extern int tt_console_buffer_kind_ref(HANDLE h, tt_object **out_obj);
    if (int k = tt_console_buffer_kind_ref(h, out_obj)) return k;
    return console_tty_kind_ref(h, out_obj);
}
static int console_kind(HANDLE h) { return console_kind_ref(h, nullptr); }
static DWORD console_input_mode = 0x1F7, console_output_mode = 0x7;   /* defaults; output includes VIRTUAL_TERMINAL_PROCESSING */
DWORD tt_console_input_mode(void) { return console_input_mode; }
static WINAPI BOOL tt_GetConsoleMode(HANDLE h, DWORD *m)
{
    int k = console_kind(h);
    if (!k || !m) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    extern bool tt_console_buffer_mode(HANDLE h, DWORD *get, const DWORD *set);
    if (k == 'o' && tt_console_buffer_mode(h, m, nullptr)) return TRUE;
    *m = k == 'i' ? console_input_mode : console_output_mode;
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleMode(HANDLE h, DWORD m)
{
    int k = console_kind(h);
    if (!k) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    /* modes conhost does not know are refused: input ENABLE_PROCESSED_INPUT..ENABLE_VIRTUAL_TERMINAL_INPUT,
     * output ENABLE_PROCESSED_OUTPUT..ENABLE_LVB_GRID_WORLDWIDE */
    if (m & (k == 'i' ? ~0x3FFu : ~0x1Fu)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    extern bool tt_console_buffer_mode(HANDLE h, DWORD *get, const DWORD *set);
    if (k == 'i') console_input_mode = m; else { console_output_mode = m; tt_console_buffer_mode(h, nullptr, &m); }
    return TRUE;
}
static pthread_mutex_t console_attach_lock = PTHREAD_MUTEX_INITIALIZER;
static bool console_attach_init = false;
static bool console_attached = false;
/* console_attached for the SIGINT handler (kernel32_more.cpp ctrl_signal): written with it, under console_attach_lock */
int tt_has_console;
static void set_console_attached(bool on) { console_attached = on; __atomic_store_n(&tt_has_console, on ? 1 : 0, __ATOMIC_RELEASE); }
static bool console_has_tty(void)
{
    return tt_console_tty_kind(tt_std_handle(0)) != 0 ||
           tt_console_tty_kind(tt_std_handle(1)) != 0 ||
           tt_console_tty_kind(tt_std_handle(2)) != 0;
}
/* a console program (IMAGE_SUBSYSTEM_WINDOWS_CUI) has a console from its start, redirected stdio or not, unless its
 * creator started it without one (DETACHED_PROCESS / CREATE_NO_WINDOW); a GUI program only with a terminal as stdio
 * or once it allocates or attaches one (its host SIGINT is the default end, kernel32_more.cpp ctrl_signal) */
static bool console_from_start(void)
{
    if (console_has_tty()) return true;
    if (tt_spawn_info && (tt_spawn_info->flags & TT_SPAWN_NO_CONSOLE)) return false;
    ULONG subsystem = 0;
    if (tt_peb) memcpy(&subsystem, tt_peb + PEB_OSMajorVersion + 0x10 /* ImageSubsystem */, sizeof subsystem);
    return subsystem == 3 /* IMAGE_SUBSYSTEM_WINDOWS_CUI */;
}
static void console_ensure_init_locked(void)
{
    if (!console_attach_init) {
        console_attach_init = true;
        set_console_attached(console_from_start());
    }
}
/* the process has a console (initialised before the Ctrl+C service thread reads tt_has_console) */
bool tt_console_attached(void)
{
    tt::ScopedLock l(console_attach_lock);
    console_ensure_init_locked();
    return console_attached;
}
static WINAPI HWND tt_GetConsoleWindow(void) { return NULL; }
static WINAPI BOOL tt_AllocConsole(void)
{
    pthread_mutex_lock(&console_attach_lock);
    console_ensure_init_locked();
    if (console_attached) {
        pthread_mutex_unlock(&console_attach_lock);
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    set_console_attached(true);
    pthread_mutex_unlock(&console_attach_lock);
    return TRUE;
}
static WINAPI BOOL tt_FreeConsole(void)
{
    pthread_mutex_lock(&console_attach_lock);
    console_attach_init = true;
    set_console_attached(false);
    pthread_mutex_unlock(&console_attach_lock);
    return TRUE;
}
static WINAPI BOOL tt_AttachConsole(DWORD dwProcessId)
{
    pthread_mutex_lock(&console_attach_lock);
    console_ensure_init_locked();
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
    if (dwProcessId == (DWORD)-1 /* ATTACH_PARENT_PROCESS */) {
        if (console_has_tty()) {
            set_console_attached(true);
            pthread_mutex_unlock(&console_attach_lock);
            return TRUE;
        }
        pthread_mutex_unlock(&console_attach_lock);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (dwProcessId == (DWORD)getpid()) {
        pthread_mutex_unlock(&console_attach_lock);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    pthread_mutex_unlock(&console_attach_lock);
    if (!tt_process_scope(dwProcessId)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}
/* terminals select text themselves: the console never has a selection (CONSOLE_SELECTION_INFO) */
static WINAPI BOOL tt_GetConsoleSelectionInfo(void *info)
{
    if (!info) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memset(info, 0, 16);                  /* dwFlags = CONSOLE_NO_SELECTION, anchor and rectangle 0 */
    return TRUE;
}

/* ------------------------------------------------------------------ misc */

static WINAPI void *tt_EncodePointer(void *p) { return p; }
static WINAPI void *tt_DecodePointer(void *p) { return p; }
static WINAPI void *tt_EncodeSystemPointer(void *p) { return p; }
static WINAPI void *tt_DecodeSystemPointer(void *p) { return p; }
static WINAPI void *tt_RtlEncodePointer(void *p) { return p; }
static WINAPI void *tt_RtlDecodePointer(void *p) { return p; }
__thread tt_exc_bt_stack tt_exc_bt = {};

/* RtlCaptureStackBackTrace: seh_asm.S captures the caller's registers and calls this. x86-64 unwinds
 * through the PE unwind tables (a frame without one is a leaf); i386 follows the EBP chain like Windows.
 * The walk stays inside the thread's stack and stops at the first frame outside any module. */
extern "C" WINAPI USHORT tt_backtrace_from(void *ctxp, ULONG skip, ULONG n, void **frames, ULONG *hash)
{
    ULONG_PTR lo = TEB_FIELD(ULONG_PTR, TEB_StackLimit), hi = TEB_FIELD(ULONG_PTR, TEB_StackBase);
    USHORT got = 0;
    ULONG sum = 0;
    if (!frames) n = 0;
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
    auto lookup = TT_BUILTIN_FN("kernel32", RtlLookupFunctionEntry, RUNTIME_FUNCTION *, DWORD64, DWORD64 *, void *);
    auto unwind = TT_BUILTIN_FN("kernel32", RtlVirtualUnwind, void *, DWORD, DWORD64, DWORD64, RUNTIME_FUNCTION *, CONTEXT *, void **, DWORD64 *, void *);
    uint64_t limit = (uint64_t)skip + n;
    for (uint64_t i = 0; got < n && i < limit; i++) {
        DWORD64 pc = ctx->Rip;
        if (!pc || !tt::with_module_by_addr((void *)pc, [](tt_module *m) { return m != nullptr; })) {
            const CONTEXT *fctx = take_exc((ULONG_PTR)ctx->Rsp);
            if (!fctx) break;
            void *kued = __atomic_load_n(&tt_instr_kued, __ATOMIC_ACQUIRE);
            if (kued && tt::with_module_by_addr(kued, [](tt_module *m) { return m != nullptr; })) {
                DWORD64 kpc = (DWORD64)(uintptr_t)kued;
                if (i >= skip) { frames[got++] = kued; sum += (ULONG)kpc; }
            } else {
                i--;
            }
            *ctx = *fctx;
            continue;
        }
        if (i >= skip) { frames[got++] = (void *)pc; sum += (ULONG)pc; }
        DWORD64 base = 0, frame = 0; void *data;
        RUNTIME_FUNCTION *fe = lookup ? lookup(pc, &base, nullptr) : nullptr;
        if (fe && unwind) unwind(0, base, pc, fe, ctx, &data, &frame, nullptr);
        else { if (ctx->Rsp < lo || ctx->Rsp > hi || hi - ctx->Rsp < 8) break; ctx->Rip = *(DWORD64 *)ctx->Rsp; ctx->Rsp += 8; }
        if (ctx->Rsp < lo || ctx->Rsp > hi) break;
    }
#else
    ULONG_PTR *r = (ULONG_PTR *)ctxp;                    /* [0] = caller's EBP, [1] = return address */
    ULONG_PTR cur_sp = (ULONG_PTR)ctxp;
    ULONG_PTR ebp = r[0], pc = r[1];
    uint64_t limit = (uint64_t)skip + n;
    for (uint64_t i = 0; got < n && i < limit; i++) {
        if (!pc || !tt::with_module_by_addr((void *)pc, [](tt_module *m) { return m != nullptr; })) {
            const CONTEXT *fctx = take_exc(cur_sp);
            if (!fctx) break;
            void *kued = __atomic_load_n(&tt_instr_kued, __ATOMIC_ACQUIRE);
            if (kued && tt::with_module_by_addr(kued, [](tt_module *m) { return m != nullptr; })) {
                DWORD64 kpc = (DWORD64)(uintptr_t)kued;
                if (i >= skip) { frames[got++] = kued; sum += (ULONG)kpc; }
            } else {
                i--;
            }
            pc = fctx->Eip;
            ebp = fctx->Ebp;
            cur_sp = fctx->Esp;
            continue;
        }
        if (i >= skip) { frames[got++] = (void *)pc; sum += (ULONG)pc; }
        if (ebp < lo || ebp > hi || hi - ebp < 8 || (ebp & 3)) { pc = 0; continue; }
        pc = ((ULONG_PTR *)ebp)[1];
        ULONG_PTR next = ((ULONG_PTR *)ebp)[0];
        cur_sp = ebp;
        if (next <= ebp) { pc = 0; continue; }            /* frames grow upwards */
        ebp = next;
    }
#endif
    if (hash) *hash = sum;
    return got;
}
extern "C" WINAPI USHORT tt_RtlCaptureStackBackTrace(ULONG skip, ULONG n, void **bt, ULONG *hash);   /* seh_asm.S */
static WINAPI void tt_RtlZeroMemory(void *d, SIZE_T n) { if (d && n) memset(d, 0, n); }
static WINAPI void tt_RtlFillMemory(void *d, SIZE_T n, BYTE v) { if (d && n) memset(d, v, n); }
static WINAPI void tt_RtlMoveMemory(void *d, const void *s, SIZE_T n) { if (d && s && n) memmove(d, s, n); }
static WINAPI void tt_RtlCopyMemory(void *d, const void *s, SIZE_T n) { if (d && s && n) memmove(d, s, n); }
static WINAPI SIZE_T tt_RtlCompareMemory(const void *a, const void *b, SIZE_T n) { SIZE_T i = 0; while (i < n && ((const BYTE *)a)[i] == ((const BYTE *)b)[i]) i++; return i; }
static WINAPI void tt_RtlInitUnicodeString(UNICODE_STRING *u, LPCWSTR s) { if (!u) return; u->Buffer = (WCHAR *)s; u->Length = (USHORT)(tt_wcslen(s) * 2); u->MaximumLength = s ? u->Length + 2 : 0; }
/* QueryThreadCycleTime / QueryProcessCycleTime: the CPU time of the handle's thread or process in cycles, as
 * ThreadCycleTime / ProcessCycleTime report it (bug: the TSC, whatever the handle) */
static BOOL cycle_time(bool thread, HANDLE h, ULONG64 *c)
{
    if (!c) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ULONG64 v[2] = {};
    NTSTATUS st = thread ? tt_nt_query_info_thread_internal(h, 23, v, sizeof v, nullptr)
                         : tt_nt_query_info_process_internal(h, 38, v, sizeof v, nullptr);
    if (st) { tt_set_last_error(tt_ntstatus_to_dos_error(st)); return FALSE; }
    *c = v[0];
    return TRUE;
}
static WINAPI BOOL tt_QueryThreadCycleTime(HANDLE h, ULONG64 *c) { return cycle_time(true, h, c); }
static WINAPI BOOL tt_QueryProcessCycleTime(HANDLE h, ULONG64 *c) { return cycle_time(false, h, c); }
/* the installed memory in kB: at least what the system reports usable (tt_phys_total; Windows' installed figure is
 * the SMBIOS one, never below it); NULL fails with ERROR_INVALID_PARAMETER (bug: wrote through NULL) */
static WINAPI BOOL tt_GetPhysicallyInstalledSystemMemory(ULONGLONG *kb)
{
    if (!kb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *kb = tt_phys_total() / 1024;
    return TRUE;
}
/* not booted from a VHD; Wine's version reports failure instead */
static WINAPI BOOL tt_IsNativeVhdBoot(BOOL *native)
{
    if (!native) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *native = FALSE;
    return TRUE;
}
/* DEP is always on (data pages are never executable: Titania has no switch that would make them so), and it is
 * permanent, as under the AlwaysOn system policy: a 64-bit process cannot change it (ERROR_NOT_SUPPORTED), a
 * 32-bit one is refused (ERROR_ACCESS_DENIED) */
static WINAPI BOOL tt_SetProcessDEPPolicy(DWORD f)
{
    if (TT_64) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    if (f & ~3u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOL tt_GetProcessDEPPolicy(HANDLE h, DWORD *flags, BOOL *permanent)
{
    if (!flags || !permanent) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (h != (HANDLE)(LONG_PTR)-1 && !tt::handle(h, TT_OBJ_PROCESS)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    *flags = 1;                                                    /* PROCESS_DEP_ENABLE */
    *permanent = TRUE;
    return TRUE;
}
static WINAPI int tt_GetSystemDEPPolicy(void) { return 1; }       /* AlwaysOn */

/* bcrypt / advapi32 RNG used by CRTs and DXVK's hashing seeds. getrandom until all n bytes are there: a request over
 * 32 MiB returns short and a signal can interrupt a large one (bug: either failed the call). A bad buffer: FALSE */
static bool fill_random(void *buf, size_t n)
{
    for (uint8_t *p = (uint8_t *)buf; n;) {
        long r = syscall(SYS_getrandom, p, n, 0);
        if (r > 0) { p += r; n -= (size_t)r; }
        else if (r < 0 && errno == EINTR) continue;
        else return false;
    }
    return true;
}
static WINAPI BOOLEAN tt_SystemFunction036(void *buf, ULONG n) { return fill_random(buf, n); }
static WINAPI BOOL tt_ProcessPrng(BYTE *buf, SIZE_T n) { return fill_random(buf, n); }

TT_EXPORTS("kernel32", k32misc, TT_X(GetLastError), TT_X(SetLastError), TT_X(RestoreLastError), TT_X(SetErrorMode), TT_X(GetErrorMode),
    TT_X(GetThreadErrorMode), TT_X(SetThreadErrorMode), TT_X(RtlNtStatusToDosError), TT_X(QueryPerformanceCounter), TT_X(QueryPerformanceFrequency),
    TT_X(GetTickCount), TT_X(GetTickCount64), TT_X(timeGetTime), TT_X(GetSystemTimeAsFileTime), TT_X(GetSystemTimePreciseAsFileTime),
    TT_X(QueryInterruptTime), TT_X(QueryUnbiasedInterruptTime), TT_X(NtQuerySystemTime), TT_X(NtQueryPerformanceCounter), TT_X(GetSystemTime),
    TT_X(GetLocalTime), TT_X(FileTimeToSystemTime), TT_X(SystemTimeToFileTime), TT_X(FileTimeToLocalFileTime), TT_X(CompareFileTime),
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

/* overridden by the Wayland driver when it is linked in */
__attribute__((weak)) void tt_wl_idle_inhibit(bool on) { (void)on; }

/* user32 exports these on Windows (they live here with the other NLS code) */
TT_EXPORTS("user32", k32_char_user32, TT_X(CharUpperW), TT_X(CharLowerW), TT_X(CharUpperA), TT_X(CharLowerA))
/* ntdll exports forwarded by kernel32/kernelbase on Windows */
TT_EXPORTS("ntdll", k32misc_nt,
    { "RtlRestoreLastWin32Error", (void *)tt_RestoreLastError },
    { "RtlEncodeSystemPointer", (void *)tt_EncodeSystemPointer },
    { "RtlDecodeSystemPointer", (void *)tt_DecodeSystemPointer })
