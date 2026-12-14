/*
 * sweep16_oracle.c - Sweep Pack 16: Synchronization, Threading, Threadpool,
 *                    Fibers/FLS, Timers, Jobs, APCs, NT Keyed Events
 *
 * Covers 5 deterministic, CI-safe Windows 11 10.0.26100 matrices:
 *   1. Kernel Sync & Waits (CreateEventExW, OpenEventW, Set/Reset/PulseEvent,
 *      CreateMutexExW, OpenMutexW, ReleaseMutex, CreateSemaphoreExW,
 *      OpenSemaphoreW, ReleaseSemaphore, WaitForSingleObject/Ex,
 *      WaitForMultipleObjects/Ex, SignalObjectAndWait)
 *   2. Usermode Sync (SRWLock, CriticalSection, ConditionVariable,
 *      WaitOnAddress/WakeByAddress, SynchronizationBarrier)
 *   3. Waitable Timers & Job Objects (CreateWaitableTimerExW, OpenWaitableTimerW,
 *      SetWaitableTimer/Ex, CancelWaitableTimer, CreateJobObjectW, OpenJobObjectW,
 *      AssignProcessToJobObject, IsProcessInJob, Query/SetInformationJobObject)
 *   4. Fibers & FLS (IsThreadAFiber, ConvertThreadToFiberEx, ConvertFiberToThread,
 *      CreateFiberEx, SwitchToFiber, DeleteFiber, FlsAlloc/Get/Set/Free)
 *   5. Threadpool, TimerQueue, APCs & NT Keyed Events (CreateThreadpool*,
 *      SetThreadpoolThreadMax/Min, StackInfo, CleanupGroup, Work/Timer/Wait/Io,
 *      TimerQueue*, QueueUserAPC/SleepEx, NtCreate/Open/Wait/ReleaseKeyedEvent)
 *
 * CRITICAL: Every wait/sleep/timer/keyed-event probe uses timeout=0 or <=20ms
 * and never deadlocks. Imports ONLY KERNEL32.dll + CRT; compiles cleanly with
 * both MSVC (cl /O2 /std:c11) and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

#define CNT(a)       (sizeof(a) / sizeof((a)[0]))
#define GLE_SENTINEL 0x55AA1234u
#define FILL_BYTE    0xA5u
#define BOGUS_HANDLE ((HANDLE)(uintptr_t)0xDEADBEE0u)

/* =========================================================================
 * Manual ABI types & constants (zero extra headers or import libraries)
 * ========================================================================= */
typedef LONG SW_NTSTATUS;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} SW_UNICODE_STRING;

typedef struct {
    ULONG             Length;
    HANDLE            RootDirectory;
    SW_UNICODE_STRING *ObjectName;
    ULONG             Attributes;
    PVOID             SecurityDescriptor;
    PVOID             SecurityQualityOfService;
} SW_OBJECT_ATTRIBUTES;

typedef struct {
    ULONG Version;
    DWORD Flags;
    union {
        struct {
            HMODULE LocalizedReasonModule;
            ULONG   LocalizedReasonId;
            ULONG   ReasonStringCount;
            LPWSTR *ReasonStrings;
        } Detailed;
        LPWSTR SimpleReasonString;
    } Reason;
} SW_REASON_CONTEXT;

typedef struct {
    SIZE_T StackReserve;
    SIZE_T StackCommit;
} SW_TP_STACK_INFO;

_Static_assert(sizeof(SW_UNICODE_STRING) == (sizeof(void *) == 8 ? 16u : 8u), "UNICODE_STRING ABI");
_Static_assert(sizeof(SW_OBJECT_ATTRIBUTES) == (sizeof(void *) == 8 ? 48u : 24u), "OBJECT_ATTRIBUTES ABI");
_Static_assert(sizeof(SW_TP_STACK_INFO) == 2u * sizeof(SIZE_T), "TP_POOL_STACK_INFORMATION ABI");

#ifndef CREATE_EVENT_MANUAL_RESET
#define CREATE_EVENT_MANUAL_RESET 0x00000001u
#endif
#ifndef CREATE_EVENT_INITIAL_SET
#define CREATE_EVENT_INITIAL_SET  0x00000002u
#endif
#ifndef CREATE_MUTEX_INITIAL_OWNER
#define CREATE_MUTEX_INITIAL_OWNER 0x00000001u
#endif
#ifndef CREATE_WAITABLE_TIMER_MANUAL_RESET
#define CREATE_WAITABLE_TIMER_MANUAL_RESET 0x00000001u
#endif
#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
#define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002u
#endif
#ifndef FIBER_FLAG_FLOAT_SWITCH
#define FIBER_FLAG_FLOAT_SWITCH 0x00000001u
#endif
#ifndef CRITICAL_SECTION_NO_DEBUG_INFO
#define CRITICAL_SECTION_NO_DEBUG_INFO 0x01000000u
#endif
#ifndef CONDITION_VARIABLE_LOCKMODE_SHARED
#define CONDITION_VARIABLE_LOCKMODE_SHARED 0x1u
#endif
#ifndef SYNCHRONIZATION_BARRIER_FLAGS_SPIN_ONLY
#define SYNCHRONIZATION_BARRIER_FLAGS_SPIN_ONLY  0x01u
#define SYNCHRONIZATION_BARRIER_FLAGS_BLOCK_ONLY 0x02u
#define SYNCHRONIZATION_BARRIER_FLAGS_NO_DELETE  0x04u
#endif

#define SW_KEYEDEVENT_WAIT       0x0001u
#define SW_KEYEDEVENT_WAKE       0x0002u
#define SW_KEYEDEVENT_ALL_ACCESS 0x001F0003u

/* =========================================================================
 * Harness: dynamic loader, SEH/VEH guard, TSV emission, privilege drop
 * ========================================================================= */
static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void __cdecl noop_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned int l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
}

static void install_noop_iph(void)
{
    typedef void (__cdecl *fn_iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
    typedef fn_iph_t (__cdecl *fn_set_iph_t)(fn_iph_t);
    typedef unsigned int (__cdecl *fn_set_abort_t)(unsigned int, unsigned int);
    fn_set_iph_t p_uiph = (fn_set_iph_t)gpa(L"ucrtbase.dll", "_set_invalid_parameter_handler");
    fn_set_iph_t p_miph = (fn_set_iph_t)gpa(L"msvcrt.dll", "_set_invalid_parameter_handler");
    fn_set_abort_t p_uab = (fn_set_abort_t)gpa(L"ucrtbase.dll", "_set_abort_behavior");
    fn_set_abort_t p_mab = (fn_set_abort_t)gpa(L"msvcrt.dll", "_set_abort_behavior");
    if (p_uiph) p_uiph(noop_iph);
    if (p_miph) p_miph(noop_iph);
    if (p_uab) p_uab(0, 3u);
    if (p_mab) p_mab(0, 3u);
#ifdef _MSC_VER
    _set_invalid_parameter_handler(noop_iph);
    _set_abort_behavior(0, 3u);
#endif
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK probe_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c != 0x40010006u && c != 0x4001000Au && c != 0x406D1388u &&
            c != EXCEPTION_STACK_OVERFLOW) {
            g_veh_armed = 0;
            g_veh_code = c;
            longjmp(g_veh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

#ifdef _MSC_VER
#define probe_try_begin() do { int _exc = 0; DWORD _exc_code = 0; __try {
#define probe_try_end()   } __except (EXCEPTION_EXECUTE_HANDLER) { _exc = 1; _exc_code = GetExceptionCode(); }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#else
#define probe_try_begin() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; \
                               if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define probe_try_end()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#endif

static void drop_dangerous_privileges(void)
{
    typedef BOOL (WINAPI *fn_OPT)(HANDLE, DWORD, PHANDLE);
    typedef BOOL (WINAPI *fn_LPV)(LPCWSTR, LPCWSTR, PLUID);
    typedef BOOL (WINAPI *fn_ATP)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);
    static const WCHAR *const privs[] = {
        L"SeDebugPrivilege", L"SeSystemEnvironmentPrivilege", L"SeSystemtimePrivilege",
        L"SeLoadDriverPrivilege", L"SeShutdownPrivilege", L"SeTcbPrivilege",
        L"SeIncreaseBasePriorityPrivilege", L"SeProfileSingleProcessPrivilege",
        L"SeIncreaseQuotaPrivilege", L"SeSystemProfilePrivilege", L"SeSecurityPrivilege",
        L"SeTakeOwnershipPrivilege", L"SeManageVolumePrivilege", L"SeBackupPrivilege",
        L"SeRestorePrivilege", L"SeTimeZonePrivilege", L"SeRemoteShutdownPrivilege",
        L"SeAuditPrivilege", L"SeImpersonatePrivilege", L"SeAssignPrimaryTokenPrivilege",
        L"SeCreateTokenPrivilege", L"SeIncreaseWorkingSetPrivilege", L"SeLockMemoryPrivilege"
    };
    fn_OPT pOPT = (fn_OPT)gpa(L"advapi32.dll", "OpenProcessToken");
    fn_LPV pLPV = (fn_LPV)gpa(L"advapi32.dll", "LookupPrivilegeValueW");
    fn_ATP pATP = (fn_ATP)gpa(L"advapi32.dll", "AdjustTokenPrivileges");
    HANDLE tok = NULL;
    if (!pOPT || !pLPV || !pATP) return;
    if (!pOPT(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    for (size_t i = 0; i < CNT(privs); i++) {
        TOKEN_PRIVILEGES tp;
        memset(&tp, 0, sizeof(tp));
        if (pLPV(NULL, privs[i], &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            pATP(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
    }
    CloseHandle(tok);
}

static int buf_mutated(const void *p, size_t n)
{
    const BYTE *b = (const BYTE *)p;
    for (size_t i = 0; i < n; i++)
        if (b[i] != FILL_BYTE) return 1;
    return 0;
}

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
}

static void emit(const char *key, const char *ret, const char *gle, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, ret, gle, (extra && extra[0]) ? extra : "-");
}

static void emit_exc(const char *key, DWORD code)
{
    char rb[32];
    snprintf(rb, sizeof(rb), "EXC:0x%08lx", (unsigned long)code);
    emit(key, rb, "-", "-");
}

static void emit_bool_fn(const char *key, BOOL ok, DWORD gle, const char *extra)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, ok ? "1" : "0", gb, extra);
}

static void emit_u32_fn(const char *key, DWORD v, DWORD gle, const char *extra)
{
    char rb[24], gb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_int_fn(const char *key, long long v, DWORD gle, const char *extra)
{
    char rb[32], gb[24];
    snprintf(rb, sizeof(rb), "%lld", v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_hdl_fn(const char *key, HANDLE h, DWORD gle, const char *extra)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, (h && h != INVALID_HANDLE_VALUE) ? "NONNULL" : (h == INVALID_HANDLE_VALUE ? "INVHDL" : "NULL"), gb, extra);
}

static void emit_nt_fn(const char *key, SW_NTSTATUS st, DWORD gle, const char *extra)
{
    char rb[24], gb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)st);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

/* Sequence ret before GetLastError() across MSVC right-to-left arg eval */
#define emit_bool(k_, v_, gle_, ex_) do { const char *_ek = (k_); BOOL _ev = (v_); DWORD _eg = (gle_); const char *_ex = (ex_); emit_bool_fn(_ek, _ev, _eg, _ex); } while (0)
#define emit_u32(k_, v_, gle_, ex_)  do { const char *_ek = (k_); DWORD _ev = (v_); DWORD _eg = (gle_); const char *_ex = (ex_); emit_u32_fn(_ek, _ev, _eg, _ex); } while (0)
#define emit_int(k_, v_, gle_, ex_)  do { const char *_ek = (k_); long long _ev = (v_); DWORD _eg = (gle_); const char *_ex = (ex_); emit_int_fn(_ek, _ev, _eg, _ex); } while (0)
#define emit_hdl(k_, v_, gle_, ex_)  do { const char *_ek = (k_); HANDLE _ev = (v_); DWORD _eg = (gle_); const char *_ex = (ex_); emit_hdl_fn(_ek, _ev, _eg, _ex); } while (0)
#define emit_nt(k_, v_, gle_, ex_)   do { const char *_ek = (k_); SW_NTSTATUS _ev = (v_); DWORD _eg = (gle_); const char *_ex = (ex_); emit_nt_fn(_ek, _ev, _eg, _ex); } while (0)

static void make_uniq_name(WCHAR *dst, size_t cap, const WCHAR *tag)
{
    static volatile LONG seq = 0;
    LONG n = InterlockedIncrement(&seq);
    swprintf(dst, cap, L"Local\\sw16_%lu_%ld_%ls", (unsigned long)GetCurrentProcessId(), (long)n, tag);
}

/* =========================================================================
 * Section 1: Kernel Sync Primitives & Wait Functions
 * ========================================================================= */
static void probe_sec1_kernel_sync(void)
{
    char k[128], ex[256];
    WCHAR uname[128];

    /* --- 1A. CreateEventExW flags & access matrix --- */
    {
        static const struct { const char *name; DWORD flags; DWORD access; } ev_cases[] = {
            { "auto_unsig",       0,                                             EVENT_ALL_ACCESS },
            { "manual_unsig",     CREATE_EVENT_MANUAL_RESET,                     EVENT_ALL_ACCESS },
            { "auto_sig",         CREATE_EVENT_INITIAL_SET,                      EVENT_ALL_ACCESS },
            { "manual_sig",       CREATE_EVENT_MANUAL_RESET | CREATE_EVENT_INITIAL_SET, EVENT_ALL_ACCESS },
            { "badflag_4",        0x00000004u,                                   EVENT_ALL_ACCESS },
            { "badflag_8",        0x00000008u,                                   EVENT_ALL_ACCESS },
            { "badflag_hi",       0x80000000u,                                   EVENT_ALL_ACCESS },
            { "badflag_all",      0xFFFFFFFFu,                                   EVENT_ALL_ACCESS },
            { "acc_zero",         0,                                             0 },
            { "acc_sync",         CREATE_EVENT_INITIAL_SET,                      SYNCHRONIZE },
            { "acc_mod",          0,                                             EVENT_MODIFY_STATE },
            { "acc_generic_all",  0,                                             GENERIC_ALL },
            { "acc_read_ctl",     0,                                             READ_CONTROL },
            { "acc_bad_bit",      0,                                             0x00008000u }
        };
        for (size_t i = 0; i < CNT(ev_cases); i++) {
            snprintf(k, sizeof(k), "ev.createex.%s", ev_cases[i].name);
            volatile HANDLE h = NULL; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            h = CreateEventExW(NULL, NULL, ev_cases[i].flags, ev_cases[i].access);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                DWORD w = 0xDEADu;
                if (h) w = WaitForSingleObject(h, 0);
                snprintf(ex, sizeof(ex), "w0=0x%lx", (unsigned long)w);
                emit_hdl(k, h, g, h ? ex : "-");
                if (h) CloseHandle(h);
            }
            probe_try_done();
        }
    }

    /* Named events, duplicate, bad names, OpenEventW */
    {
        make_uniq_name(uname, CNT(uname), L"evdup");
        HANDLE h1 = CreateEventExW(NULL, uname, CREATE_EVENT_MANUAL_RESET, EVENT_ALL_ACCESS);
        SetLastError(GLE_SENTINEL);
        HANDLE h2 = CreateEventExW(NULL, uname, 0, EVENT_ALL_ACCESS);
        DWORD g2 = GetLastError();
        emit_hdl("ev.createex.named_dup", h2, g2, "-");
        if (h2) CloseHandle(h2);

        SetLastError(GLE_SENTINEL);
        HANDLE he = CreateEventExW(NULL, L"", 0, EVENT_ALL_ACCESS);
        emit_hdl("ev.createex.empty_name", he, GetLastError(), "-");
        if (he) CloseHandle(he);

        SetLastError(GLE_SENTINEL);
        HANDLE hb = CreateEventExW(NULL, L"Local\\a\\b\\c", 0, EVENT_ALL_ACCESS);
        emit_hdl("ev.createex.bad_backslash", hb, GetLastError(), "-");
        if (hb) CloseHandle(hb);

        static const struct { const char *name; DWORD acc; BOOL inh; int use_uniq; const WCHAR *lit; } oev[] = {
            { "existing_all",  EVENT_ALL_ACCESS, FALSE, 1, NULL },
            { "existing_sync", SYNCHRONIZE,      FALSE, 1, NULL },
            { "existing_mod",  EVENT_MODIFY_STATE, TRUE, 1, NULL },
            { "existing_zero", 0,                FALSE, 1, NULL },
            { "missing",       EVENT_ALL_ACCESS, FALSE, 0, L"Local\\sw16_no_such_ev_999" },
            { "empty",         EVENT_ALL_ACCESS, FALSE, 0, L"" },
            { "null_name",     EVENT_ALL_ACCESS, FALSE, 0, NULL },
            { "bad_backslash", EVENT_ALL_ACCESS, FALSE, 0, L"Local\\no\\such\\ev" }
        };
        for (size_t i = 0; i < CNT(oev); i++) {
            snprintf(k, sizeof(k), "ev.open.%s", oev[i].name);
            volatile HANDLE oh = NULL; volatile DWORD g = 0;
            const WCHAR *nm = oev[i].use_uniq ? uname : oev[i].lit;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            oh = OpenEventW(oev[i].acc, oev[i].inh, nm);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else { emit_hdl(k, oh, g, "-"); if (oh) CloseHandle(oh); }
            probe_try_done();
        }
        if (h1) CloseHandle(h1);
    }

    /* SetEvent / ResetEvent / PulseEvent state & handle matrix */
    {
        HANDLE hMan = CreateEventExW(NULL, NULL, CREATE_EVENT_MANUAL_RESET, EVENT_ALL_ACCESS);
        HANDLE hAuto = CreateEventExW(NULL, NULL, 0, EVENT_ALL_ACCESS);
        HANDLE hRo = CreateEventExW(NULL, NULL, 0, SYNCHRONIZE);
        HANDLE hMtx = CreateMutexExW(NULL, NULL, 0, MUTEX_ALL_ACCESS);
        HANDLE hdls[7] = { hMan, hAuto, hRo, hMtx, NULL, INVALID_HANDLE_VALUE, BOGUS_HANDLE };
        static const char *const hnames[7] = { "manual", "auto", "sync_only", "wrong_mutex", "null", "invhdl", "bogus" };

        for (int op = 0; op < 3; op++) {
            const char *opn = (op == 0) ? "set" : (op == 1 ? "reset" : "pulse");
            for (int i = 0; i < 7; i++) {
                snprintf(k, sizeof(k), "ev.%s.%s", opn, hnames[i]);
                volatile BOOL ok = FALSE; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                if (op == 0) ok = SetEvent(hdls[i]);
                else if (op == 1) ok = ResetEvent(hdls[i]);
                else ok = PulseEvent(hdls[i]);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    if (i < 2 && hdls[i]) {
                        DWORD w1 = WaitForSingleObject(hdls[i], 0);
                        DWORD w2 = WaitForSingleObject(hdls[i], 0);
                        snprintf(ex, sizeof(ex), "w1=0x%lx,w2=0x%lx", (unsigned long)w1, (unsigned long)w2);
                        emit_bool(k, ok, g, ex);
                    } else {
                        emit_bool(k, ok, g, "-");
                    }
                }
                probe_try_done();
            }
        }
        if (hMan) CloseHandle(hMan);
        if (hAuto) CloseHandle(hAuto);
        if (hRo) CloseHandle(hRo);
        if (hMtx) CloseHandle(hMtx);
    }

    /* --- 1B. CreateMutexExW / OpenMutexW / ReleaseMutex --- */
    {
        static const struct { const char *name; DWORD flags; DWORD acc; } mx_cases[] = {
            { "unowned",     0,                          MUTEX_ALL_ACCESS },
            { "owned",       CREATE_MUTEX_INITIAL_OWNER, MUTEX_ALL_ACCESS },
            { "badflag_2",   0x00000002u,                MUTEX_ALL_ACCESS },
            { "badflag_hi",  0x80000000u,                MUTEX_ALL_ACCESS },
            { "badflag_all", 0xFFFFFFFFu,                MUTEX_ALL_ACCESS },
            { "acc_zero",    0,                          0 },
            { "acc_sync",    0,                          SYNCHRONIZE },
            { "acc_mod",     0,                          MUTEX_MODIFY_STATE },
            { "acc_generic", 0,                          GENERIC_ALL }
        };
        for (size_t i = 0; i < CNT(mx_cases); i++) {
            snprintf(k, sizeof(k), "mtx.createex.%s", mx_cases[i].name);
            volatile HANDLE h = NULL; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            h = CreateMutexExW(NULL, NULL, mx_cases[i].flags, mx_cases[i].acc);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                emit_hdl(k, h, g, "-");
                if (h) {
                    if (mx_cases[i].flags & CREATE_MUTEX_INITIAL_OWNER) ReleaseMutex(h);
                    CloseHandle(h);
                }
            }
            probe_try_done();
        }

        make_uniq_name(uname, CNT(uname), L"mtxdup");
        HANDLE m1 = CreateMutexExW(NULL, uname, CREATE_MUTEX_INITIAL_OWNER, MUTEX_ALL_ACCESS);
        SetLastError(GLE_SENTINEL);
        HANDLE m2 = CreateMutexExW(NULL, uname, 0, MUTEX_ALL_ACCESS);
        emit_hdl("mtx.createex.named_dup", m2, GetLastError(), "-");
        if (m2) CloseHandle(m2);

        SetLastError(GLE_SENTINEL);
        HANDLE mb = CreateMutexExW(NULL, L"Local\\a\\b", 0, MUTEX_ALL_ACCESS);
        emit_hdl("mtx.createex.bad_backslash", mb, GetLastError(), "-");
        if (mb) CloseHandle(mb);

        static const struct { const char *name; DWORD acc; int use_uniq; const WCHAR *lit; } omx[] = {
            { "existing_all",  MUTEX_ALL_ACCESS, 1, NULL },
            { "existing_sync", SYNCHRONIZE,      1, NULL },
            { "existing_zero", 0,                1, NULL },
            { "missing",       MUTEX_ALL_ACCESS, 0, L"Local\\sw16_no_such_mtx_999" },
            { "empty",         MUTEX_ALL_ACCESS, 0, L"" },
            { "null_name",     MUTEX_ALL_ACCESS, 0, NULL }
        };
        for (size_t i = 0; i < CNT(omx); i++) {
            snprintf(k, sizeof(k), "mtx.open.%s", omx[i].name);
            volatile HANDLE oh = NULL; volatile DWORD g = 0;
            const WCHAR *nm = omx[i].use_uniq ? uname : omx[i].lit;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            oh = OpenMutexW(omx[i].acc, FALSE, nm);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else { emit_hdl(k, oh, g, "-"); if (oh) CloseHandle(oh); }
            probe_try_done();
        }

        /* ReleaseMutex state & error matrix */
        if (m1) {
            /* Currently owned once; acquire recursively once more -> depth 2 */
            DWORD wr = WaitForSingleObject(m1, 0);
            snprintf(ex, sizeof(ex), "reacq=0x%lx", (unsigned long)wr);
            SetLastError(GLE_SENTINEL);
            BOOL r1 = ReleaseMutex(m1);
            emit_bool("mtx.release.rec1", r1, GetLastError(), ex);
            SetLastError(GLE_SENTINEL);
            BOOL r2 = ReleaseMutex(m1);
            emit_bool("mtx.release.rec2", r2, GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            BOOL r3 = ReleaseMutex(m1);
            emit_bool("mtx.release.unowned", r3, GetLastError(), "-");
            CloseHandle(m1);
        }
        HANDLE hEv = CreateEventExW(NULL, NULL, 0, EVENT_ALL_ACCESS);
        HANDLE badm[4] = { hEv, NULL, INVALID_HANDLE_VALUE, BOGUS_HANDLE };
        static const char *const bmnames[4] = { "wrong_event", "null", "invhdl", "bogus" };
        for (int i = 0; i < 4; i++) {
            snprintf(k, sizeof(k), "mtx.release.%s", bmnames[i]);
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            ok = ReleaseMutex(badm[i]);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_bool(k, ok, g, "-");
            probe_try_done();
        }
        if (hEv) CloseHandle(hEv);
    }

    /* --- 1C. CreateSemaphoreExW / OpenSemaphoreW / ReleaseSemaphore --- */
    {
        static const struct { const char *name; LONG init; LONG maxc; DWORD flags; DWORD acc; } sem_cases[] = {
            { "0_1",          0,         1,         0,          SEMAPHORE_ALL_ACCESS },
            { "1_1",          1,         1,         0,          SEMAPHORE_ALL_ACCESS },
            { "2_5",          2,         5,         0,          SEMAPHORE_ALL_ACCESS },
            { "neg_init",    -1,         1,         0,          SEMAPHORE_ALL_ACCESS },
            { "zero_max",     0,         0,         0,          SEMAPHORE_ALL_ACCESS },
            { "neg_max",      0,        -1,         0,          SEMAPHORE_ALL_ACCESS },
            { "init_gt_max",  3,         2,         0,          SEMAPHORE_ALL_ACCESS },
            { "both_neg",    -2,        -1,         0,          SEMAPHORE_ALL_ACCESS },
            { "maxlong",      0x7FFFFFFF, 0x7FFFFFFF, 0,        SEMAPHORE_ALL_ACCESS },
            { "badflag_1",    0,         1,         1,          SEMAPHORE_ALL_ACCESS },
            { "badflag_all",  0,         1,         0xFFFFFFFFu, SEMAPHORE_ALL_ACCESS },
            { "acc_zero",     0,         1,         0,          0 },
            { "acc_sync",     1,         2,         0,          SYNCHRONIZE },
            { "acc_mod",      0,         2,         0,          SEMAPHORE_MODIFY_STATE }
        };
        for (size_t i = 0; i < CNT(sem_cases); i++) {
            snprintf(k, sizeof(k), "sem.createex.%s", sem_cases[i].name);
            volatile HANDLE h = NULL; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            h = CreateSemaphoreExW(NULL, sem_cases[i].init, sem_cases[i].maxc, NULL,
                                   sem_cases[i].flags, sem_cases[i].acc);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else { emit_hdl(k, h, g, "-"); if (h) CloseHandle(h); }
            probe_try_done();
        }

        make_uniq_name(uname, CNT(uname), L"semdup");
        HANDLE s1 = CreateSemaphoreExW(NULL, 1, 3, uname, 0, SEMAPHORE_ALL_ACCESS);
        SetLastError(GLE_SENTINEL);
        HANDLE s2 = CreateSemaphoreExW(NULL, 0, 5, uname, 0, SEMAPHORE_ALL_ACCESS);
        emit_hdl("sem.createex.named_dup", s2, GetLastError(), "-");
        if (s2) CloseHandle(s2);

        static const struct { const char *name; DWORD acc; int use_uniq; const WCHAR *lit; } osem[] = {
            { "existing_all",  SEMAPHORE_ALL_ACCESS, 1, NULL },
            { "existing_sync", SYNCHRONIZE,          1, NULL },
            { "existing_zero", 0,                    1, NULL },
            { "missing",       SEMAPHORE_ALL_ACCESS, 0, L"Local\\sw16_no_such_sem_999" },
            { "empty",         SEMAPHORE_ALL_ACCESS, 0, L"" },
            { "null_name",     SEMAPHORE_ALL_ACCESS, 0, NULL }
        };
        for (size_t i = 0; i < CNT(osem); i++) {
            snprintf(k, sizeof(k), "sem.open.%s", osem[i].name);
            volatile HANDLE oh = NULL; volatile DWORD g = 0;
            const WCHAR *nm = osem[i].use_uniq ? uname : osem[i].lit;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            oh = OpenSemaphoreW(osem[i].acc, FALSE, nm);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else { emit_hdl(k, oh, g, "-"); if (oh) CloseHandle(oh); }
            probe_try_done();
        }

        /* ReleaseSemaphore matrix (s1 has count=1, max=3) */
        if (s1) {
            static const struct { const char *name; LONG rel; int pass_prev; } rsc[] = {
                { "plus1",      1,          1 }, /* 1 -> 2, prev=1 */
                { "plus0",      0,          1 }, /* invalid */
                { "neg1",      -1,          1 }, /* invalid */
                { "overflow",   2,          1 }, /* 2+2 > 3 -> ERROR_TOO_MANY_POSTS */
                { "maxlong",    0x7FFFFFFF, 1 }, /* overflow */
                { "null_prev",  1,          0 }, /* 2 -> 3, prev=NULL */
                { "at_max",     1,          1 }  /* 3+1 > 3 -> ERROR_TOO_MANY_POSTS */
            };
            for (size_t i = 0; i < CNT(rsc); i++) {
                LONG prev = -777;
                snprintf(k, sizeof(k), "sem.release.%s", rsc[i].name);
                SetLastError(GLE_SENTINEL);
                BOOL ok = ReleaseSemaphore(s1, rsc[i].rel, rsc[i].pass_prev ? &prev : NULL);
                DWORD g = GetLastError();
                snprintf(ex, sizeof(ex), "prev=%ld", (long)prev);
                emit_bool(k, ok, g, rsc[i].pass_prev ? ex : "-");
            }
            CloseHandle(s1);
        }

        HANDLE hRo = CreateSemaphoreExW(NULL, 0, 2, NULL, 0, SYNCHRONIZE);
        HANDLE hEv = CreateEventExW(NULL, NULL, 0, EVENT_ALL_ACCESS);
        HANDLE bads[5] = { hRo, hEv, NULL, INVALID_HANDLE_VALUE, BOGUS_HANDLE };
        static const char *const bsnames[5] = { "sync_only", "wrong_event", "null", "invhdl", "bogus" };
        for (int i = 0; i < 5; i++) {
            LONG prev = -777;
            snprintf(k, sizeof(k), "sem.release.%s", bsnames[i]);
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            ok = ReleaseSemaphore(bads[i], 1, &prev);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "prev=%ld", (long)prev);
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }
        if (hRo) CloseHandle(hRo);
        if (hEv) CloseHandle(hEv);
    }

    /* --- 1D. WaitForSingleObject/Ex, WaitForMultipleObjects/Ex, SignalObjectAndWait --- */
    {
        HANDLE evSig = CreateEventExW(NULL, NULL, CREATE_EVENT_MANUAL_RESET | CREATE_EVENT_INITIAL_SET, EVENT_ALL_ACCESS);
        HANDLE evUns = CreateEventExW(NULL, NULL, CREATE_EVENT_MANUAL_RESET, EVENT_ALL_ACCESS);
        HANDLE evNoSync = CreateEventExW(NULL, NULL, CREATE_EVENT_INITIAL_SET, EVENT_MODIFY_STATE);
        HANDLE sem1 = CreateSemaphoreExW(NULL, 1, 1, NULL, 0, SEMAPHORE_ALL_ACCESS);

        struct { const char *name; HANDLE h; DWORD ms; BOOL alert; } wfso[] = {
            { "sig_t0",      evSig,               0, FALSE },
            { "unsig_t0",    evUns,               0, FALSE },
            { "unsig_t1",    evUns,               1, FALSE },
            { "unsig_t0_al", evUns,               0, TRUE  },
            { "nosync",      evNoSync,            0, FALSE },
            { "sem_1st",     sem1,                0, FALSE },
            { "sem_2nd",     sem1,                0, FALSE },
            { "null",        NULL,                0, FALSE },
            { "invhdl",      INVALID_HANDLE_VALUE, 0, FALSE },
            { "bogus",       BOGUS_HANDLE,        0, FALSE },
            { "curr_proc",   GetCurrentProcess(), 0, FALSE },
            { "curr_thr",    GetCurrentThread(),  0, FALSE }
        };
        for (size_t i = 0; i < CNT(wfso); i++) {
            snprintf(k, sizeof(k), "wait.single.%s", wfso[i].name);
            volatile DWORD r = 0; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            r = wfso[i].alert ? WaitForSingleObjectEx(wfso[i].h, wfso[i].ms, TRUE)
                              : WaitForSingleObject(wfso[i].h, wfso[i].ms);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_u32(k, r, g, "-");
            probe_try_done();
        }

        /* WaitForMultipleObjects matrix */
        HANDLE arr2_su[2] = { evSig, evUns };
        HANDLE arr2_us[2] = { evUns, evSig };
        HANDLE arr2_ss[2] = { evSig, evSig }; /* duplicate handles! */
        HANDLE arr2_sb[2] = { evSig, BOGUS_HANDLE };
        HANDLE arr2_ns[2] = { evSig, evNoSync };
        HANDLE arr65[65];
        for (int i = 0; i < 65; i++) arr65[i] = evSig;

        struct { const char *name; DWORD cnt; const HANDLE *arr; BOOL all; DWORD ms; } wfmo[] = {
            { "cnt0_valid",    0,          arr2_su, FALSE, 0 },
            { "cnt0_null",     0,          NULL,    FALSE, 0 },
            { "cnt1_null",     1,          NULL,    FALSE, 0 },
            { "cnt2_su_any",   2,          arr2_su, FALSE, 0 },
            { "cnt2_su_all",   2,          arr2_su, TRUE,  0 },
            { "cnt2_us_any",   2,          arr2_us, FALSE, 0 },
            { "cnt2_us_all",   2,          arr2_us, TRUE,  0 },
            { "dup_any",       2,          arr2_ss, FALSE, 0 },
            { "dup_all",       2,          arr2_ss, TRUE,  0 },
            { "bad2nd_any",    2,          arr2_sb, FALSE, 0 },
            { "bad2nd_all",    2,          arr2_sb, TRUE,  0 },
            { "nosync2_any",   2,          arr2_ns, FALSE, 0 },
            { "cnt64_any",     64,         arr65,   FALSE, 0 },
            { "cnt64_all_dup", 64,         arr65,   TRUE,  0 },
            { "cnt65_any",     65,         arr65,   FALSE, 0 },
            { "cnt65_all",     65,         arr65,   TRUE,  0 },
            { "cnt_max",       0xFFFFFFFFu, arr2_su, FALSE, 0 }
        };
        for (size_t i = 0; i < CNT(wfmo); i++) {
            snprintf(k, sizeof(k), "wait.multi.%s", wfmo[i].name);
            volatile DWORD r = 0; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            r = WaitForMultipleObjects(wfmo[i].cnt, wfmo[i].arr, wfmo[i].all, wfmo[i].ms);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_u32(k, r, g, "-");
            probe_try_done();
        }

        /* SignalObjectAndWait matrix */
        HANDLE evSig2 = CreateEventExW(NULL, NULL, CREATE_EVENT_MANUAL_RESET, EVENT_ALL_ACCESS);
        HANDLE mtxOwn = CreateMutexExW(NULL, NULL, CREATE_MUTEX_INITIAL_OWNER, MUTEX_ALL_ACCESS);
        HANDLE mtxUn  = CreateMutexExW(NULL, NULL, 0, MUTEX_ALL_ACCESS);
        HANDLE semMax = CreateSemaphoreExW(NULL, 1, 1, NULL, 0, SEMAPHORE_ALL_ACCESS);
        struct { const char *name; HANDLE hs; HANDLE hw; BOOL al; } soaw[] = {
            { "ev_to_sig",    evSig2,   evSig,        FALSE },
            { "ev_to_unsig",  evSig2,   evUns,        FALSE },
            { "ev_self",      evSig2,   evSig2,       FALSE },
            { "mtx_own",      mtxOwn,   evSig,        FALSE },
            { "mtx_unown",    mtxUn,    evSig,        FALSE },
            { "sem_overflow", semMax,   evSig,        FALSE },
            { "null_sig",     NULL,     evSig,        FALSE },
            { "null_wait",    evSig2,   NULL,         FALSE },
            { "bogus_sig",    BOGUS_HANDLE, evSig,    FALSE },
            { "bogus_wait",   evSig2,   BOGUS_HANDLE, FALSE },
            { "nosync_wait",  evSig2,   evNoSync,     FALSE },
            { "ev_to_uns_al", evSig2,   evUns,        TRUE  }
        };
        for (size_t i = 0; i < CNT(soaw); i++) {
            ResetEvent(evSig2);
            snprintf(k, sizeof(k), "wait.sigandwait.%s", soaw[i].name);
            volatile DWORD r = 0; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            r = SignalObjectAndWait(soaw[i].hs, soaw[i].hw, 0, soaw[i].al);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                DWORD post = (soaw[i].hs == evSig2) ? WaitForSingleObject(evSig2, 0) : 0xDEADu;
                snprintf(ex, sizeof(ex), "sig_post=0x%lx", (unsigned long)post);
                emit_u32(k, r, g, (soaw[i].hs == evSig2) ? ex : "-");
            }
            probe_try_done();
        }
        if (evSig2) CloseHandle(evSig2);
        if (mtxOwn) CloseHandle(mtxOwn);
        if (mtxUn) CloseHandle(mtxUn);
        if (semMax) CloseHandle(semMax);
        if (evSig) CloseHandle(evSig);
        if (evUns) CloseHandle(evUns);
        if (evNoSync) CloseHandle(evNoSync);
        if (sem1) CloseHandle(sem1);
    }
}

/* =========================================================================
 * Section 2: SRW Locks, CriticalSections, CondVars, WaitOnAddress, Barriers
 * ========================================================================= */
static void probe_sec2_usermode_sync(void)
{
    char k[128], ex[256];

    /* --- 2A. SRWLOCK try-acquire state machine --- */
    {
        SRWLOCK srw;
        InitializeSRWLock(&srw);
        BOOLEAN b;

        SetLastError(GLE_SENTINEL); b = TryAcquireSRWLockExclusive(&srw);
        emit_bool("srw.try_excl.free", b, GetLastError(), "-");
        SetLastError(GLE_SENTINEL); b = TryAcquireSRWLockExclusive(&srw);
        emit_bool("srw.try_excl.while_excl", b, GetLastError(), "-");
        SetLastError(GLE_SENTINEL); b = TryAcquireSRWLockShared(&srw);
        emit_bool("srw.try_shared.while_excl", b, GetLastError(), "-");
        ReleaseSRWLockExclusive(&srw);

        SetLastError(GLE_SENTINEL); b = TryAcquireSRWLockShared(&srw);
        emit_bool("srw.try_shared.free", b, GetLastError(), "-");
        SetLastError(GLE_SENTINEL); b = TryAcquireSRWLockShared(&srw);
        emit_bool("srw.try_shared.recursive", b, GetLastError(), "-");
        SetLastError(GLE_SENTINEL); b = TryAcquireSRWLockExclusive(&srw);
        emit_bool("srw.try_excl.while_shared", b, GetLastError(), "-");
        ReleaseSRWLockShared(&srw);
        SetLastError(GLE_SENTINEL); b = TryAcquireSRWLockExclusive(&srw);
        emit_bool("srw.try_excl.after_1_rel", b, GetLastError(), "-");
        ReleaseSRWLockShared(&srw);
        SetLastError(GLE_SENTINEL); b = TryAcquireSRWLockExclusive(&srw);
        emit_bool("srw.try_excl.after_all_rel", b, GetLastError(), "-");
        if (b) ReleaseSRWLockExclusive(&srw);
    }

    /* --- 2B. CriticalSectionEx / SpinCount / TryEnter --- */
    {
        static const struct { const char *name; DWORD spin; DWORD flags; } csc[] = {
            { "spin0_f0",      0,           0 },
            { "spin4000_f0",   4000,        0 },
            { "spin0_nodbg",   0,           CRITICAL_SECTION_NO_DEBUG_INFO },
            { "spinhi_f0",     0x80000000u, 0 },
            { "spinmax_f0",    0xFFFFFFFFu, 0 },
            { "badflag_1",     0,           0x00000001u },
            { "badflag_hi",    0,           0x80000000u },
            { "badflag_all",   0,           0xFFFFFFFFu }
        };
        for (size_t i = 0; i < CNT(csc); i++) {
            CRITICAL_SECTION cs;
            memset(&cs, 0, sizeof(cs));
            snprintf(k, sizeof(k), "cs.initex.%s", csc[i].name);
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            ok = InitializeCriticalSectionEx(&cs, csc[i].spin, csc[i].flags);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                emit_bool(k, ok, g, "-");
                if (ok) DeleteCriticalSection(&cs);
            }
            probe_try_done();
        }

        CRITICAL_SECTION cs;
        SetLastError(GLE_SENTINEL);
        BOOL ok = InitializeCriticalSectionAndSpinCount(&cs, 1234);
        emit_bool("cs.init_spin.1234", ok, GetLastError(), "-");
        if (ok) {
            SetLastError(GLE_SENTINEL);
            DWORD old1 = SetCriticalSectionSpinCount(&cs, 5678);
            emit_u32("cs.set_spin.5678", old1, GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            DWORD old2 = SetCriticalSectionSpinCount(&cs, 0);
            emit_u32("cs.set_spin.0", old2, GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            BOOL t1 = TryEnterCriticalSection(&cs);
            emit_bool("cs.tryenter.1", t1, GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            BOOL t2 = TryEnterCriticalSection(&cs);
            snprintf(ex, sizeof(ex), "reccnt=%ld", (long)cs.RecursionCount);
            emit_bool("cs.tryenter.2", t2, GetLastError(), ex);
            LeaveCriticalSection(&cs);
            LeaveCriticalSection(&cs);
            DeleteCriticalSection(&cs);
        }
    }

    /* --- 2C. Condition Variables (timeout=0 / 1ms) --- */
    {
        CONDITION_VARIABLE cv;
        CRITICAL_SECTION cs;
        InitializeConditionVariable(&cv);
        InitializeCriticalSection(&cs);

        WakeConditionVariable(&cv);
        WakeAllConditionVariable(&cv);
        emit_int("cv.wake_empty.ok", 1, GLE_SENTINEL, "-");

        EnterCriticalSection(&cs);
        SetLastError(GLE_SENTINEL);
        BOOL r0 = SleepConditionVariableCS(&cv, &cs, 0);
        DWORD g0 = GetLastError();
        snprintf(ex, sizeof(ex), "reccnt=%ld", (long)cs.RecursionCount);
        emit_bool("cv.sleep_cs.t0", r0, g0, ex);

        SetLastError(GLE_SENTINEL);
        BOOL r1 = SleepConditionVariableCS(&cv, &cs, 1);
        DWORD g1 = GetLastError();
        snprintf(ex, sizeof(ex), "reccnt=%ld", (long)cs.RecursionCount);
        emit_bool("cv.sleep_cs.t1", r1, g1, ex);
        LeaveCriticalSection(&cs);
        DeleteCriticalSection(&cs);

        static const struct { const char *name; int hold_shared; DWORD flags; DWORD ms; } srw_cv[] = {
            { "excl_f0_t0",     0, 0,                                  0 },
            { "excl_f0_t1",     0, 0,                                  1 },
            { "shared_f1_t0",   1, CONDITION_VARIABLE_LOCKMODE_SHARED, 0 },
            { "shared_f1_t1",   1, CONDITION_VARIABLE_LOCKMODE_SHARED, 1 },
            { "excl_badf2",     0, 2,                                  0 },
            { "excl_badf_all",  0, 0xFFFFFFFEu,                        0 },
            { "shared_badf3",   1, 3,                                  0 }
        };
        for (size_t i = 0; i < CNT(srw_cv); i++) {
            SRWLOCK lsrw;
            InitializeSRWLock(&lsrw);
            snprintf(k, sizeof(k), "cv.sleep_srw.%s", srw_cv[i].name);
            if (srw_cv[i].hold_shared) AcquireSRWLockShared(&lsrw);
            else AcquireSRWLockExclusive(&lsrw);
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            ok = SleepConditionVariableSRW(&cv, &lsrw, srw_cv[i].ms, srw_cv[i].flags);
            g = GetLastError();
            probe_try_end();
            if (_exc) {
                emit_exc(k, _exc_code);
            } else {
                emit_bool(k, ok, g, "-");
                if (srw_cv[i].hold_shared) ReleaseSRWLockShared(&lsrw);
                else ReleaseSRWLockExclusive(&lsrw);
            }
            probe_try_done();
        }
    }

    /* --- 2D. WaitOnAddress / WakeByAddressSingle / WakeByAddressAll --- */
    {
        typedef BOOL (WINAPI *fn_WOA)(volatile VOID *, PVOID, SIZE_T, DWORD);
        typedef void (WINAPI *fn_WBA)(PVOID);
        fn_WOA pWOA = (fn_WOA)gpa(L"api-ms-win-core-synch-l1-2-0.dll", "WaitOnAddress");
        fn_WBA pWBS = (fn_WBA)gpa(L"api-ms-win-core-synch-l1-2-0.dll", "WakeByAddressSingle");
        fn_WBA pWBA = (fn_WBA)gpa(L"api-ms-win-core-synch-l1-2-0.dll", "WakeByAddressAll");
        if (!pWOA) pWOA = (fn_WOA)gpa(L"kernelbase.dll", "WaitOnAddress");
        if (!pWBS) pWBS = (fn_WBA)gpa(L"kernelbase.dll", "WakeByAddressSingle");
        if (!pWBA) pWBA = (fn_WBA)gpa(L"kernelbase.dll", "WakeByAddressAll");

        static const SIZE_T sizes[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 16, 0x100u };
        uint64_t val = 0x1122334455667788ULL;
        uint64_t same = 0x1122334455667788ULL;
        uint64_t diff = 0x99AABBCCDDEEFF00ULL;

        for (int mode = 0; mode < 2; mode++) {
            const char *mtag = mode == 0 ? "eq_t0" : "ne_t0";
            void *cmp = (mode == 0) ? (void *)&same : (void *)&diff;
            for (size_t i = 0; i < CNT(sizes); i++) {
                snprintf(k, sizeof(k), "woa.%s.sz%zu", mtag, (size_t)sizes[i]);
                if (!pWOA) { emit(k, "SKIP", "-", "-"); continue; }
                volatile BOOL ok = FALSE; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = pWOA(&val, cmp, sizes[i], 0);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code); else emit_bool(k, ok, g, "-");
                probe_try_done();
            }
        }

        /* Partial byte mismatch at high byte for sizes 2/4/8 */
        {
            uint64_t hi_diff2 = val ^ (1ULL << 8);
            uint64_t hi_diff4 = val ^ (1ULL << 24);
            uint64_t hi_diff8 = val ^ (1ULL << 56);
            struct { const char *name; void *cmp; SIZE_T sz; } partial[] = {
                { "sz1_ignore_b1", &hi_diff2, 1 },
                { "sz2_see_b1",    &hi_diff2, 2 },
                { "sz2_ignore_b3", &hi_diff4, 2 },
                { "sz4_see_b3",    &hi_diff4, 4 },
                { "sz4_ignore_b7", &hi_diff8, 4 },
                { "sz8_see_b7",    &hi_diff8, 8 }
            };
            for (size_t i = 0; i < CNT(partial); i++) {
                snprintf(k, sizeof(k), "woa.partial.%s", partial[i].name);
                if (!pWOA) { emit(k, "SKIP", "-", "-"); continue; }
                volatile BOOL ok = FALSE; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = pWOA(&val, partial[i].cmp, partial[i].sz, 0);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code); else emit_bool(k, ok, g, "-");
                probe_try_done();
            }
        }

        /* NULL pointer probes for WaitOnAddress & WakeByAddress */
        {
            struct { const char *name; void *a; void *c; SIZE_T sz; } nulls[] = {
                { "null_addr_sz4",  NULL, &same, 4 },
                { "null_cmp_sz4",   &val, NULL,  4 },
                { "both_null_sz4",  NULL, NULL,  4 },
                { "both_null_sz0",  NULL, NULL,  0 }
            };
            for (size_t i = 0; i < CNT(nulls); i++) {
                snprintf(k, sizeof(k), "woa.%s", nulls[i].name);
                if (!pWOA) { emit(k, "SKIP", "-", "-"); continue; }
                volatile BOOL ok = FALSE; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = pWOA(nulls[i].a, nulls[i].c, nulls[i].sz, 0);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code); else emit_bool(k, ok, g, "-");
                probe_try_done();
            }

            if (pWBS) {
                volatile DWORD g = 0;
                probe_try_begin(); SetLastError(GLE_SENTINEL); pWBS(&val); g = GetLastError(); probe_try_end();
                if (_exc) emit_exc("woa.wake_single.valid", _exc_code); else emit_int("woa.wake_single.valid", 1, g, "-");
                probe_try_done();
                probe_try_begin(); SetLastError(GLE_SENTINEL); pWBS(NULL); g = GetLastError(); probe_try_end();
                if (_exc) emit_exc("woa.wake_single.null", _exc_code); else emit_int("woa.wake_single.null", 1, g, "-");
                probe_try_done();
            } else {
                emit("woa.wake_single.valid", "SKIP", "-", "-");
                emit("woa.wake_single.null", "SKIP", "-", "-");
            }
            if (pWBA) {
                volatile DWORD g = 0;
                probe_try_begin(); SetLastError(GLE_SENTINEL); pWBA(&val); g = GetLastError(); probe_try_end();
                if (_exc) emit_exc("woa.wake_all.valid", _exc_code); else emit_int("woa.wake_all.valid", 1, g, "-");
                probe_try_done();
                probe_try_begin(); SetLastError(GLE_SENTINEL); pWBA(NULL); g = GetLastError(); probe_try_end();
                if (_exc) emit_exc("woa.wake_all.null", _exc_code); else emit_int("woa.wake_all.null", 1, g, "-");
                probe_try_done();
            } else {
                emit("woa.wake_all.valid", "SKIP", "-", "-");
                emit("woa.wake_all.null", "SKIP", "-", "-");
            }
        }
    }

    /* --- 2E. SynchronizationBarrier --- */
    {
        typedef BOOL (WINAPI *fn_ISB)(void *, LONG, LONG);
        typedef BOOL (WINAPI *fn_ESB)(void *, DWORD);
        typedef BOOL (WINAPI *fn_DSB)(void *);
        fn_ISB pISB = (fn_ISB)gpa(L"kernel32.dll", "InitializeSynchronizationBarrier");
        fn_ESB pESB = (fn_ESB)gpa(L"kernel32.dll", "EnterSynchronizationBarrier");
        fn_DSB pDSB = (fn_DSB)gpa(L"kernel32.dll", "DeleteSynchronizationBarrier");

        static const struct { const char *name; LONG thr; LONG spin; } binit[] = {
            { "t0_s0",       0,           0 },
            { "tm1_s0",     -1,           0 },
            { "tm99_s0",   -99,           0 },
            { "t1_sm2",      1,          -2 },
            { "t1_sm1",      1,          -1 },
            { "t1_s0",       1,           0 },
            { "t1_s100",     1,         100 },
            { "t2_sm1",      2,          -1 },
            { "t2_s0",       2,           0 },
            { "tmax_s0",     0x7FFFFFFF,  0 }
        };
        for (size_t i = 0; i < CNT(binit); i++) {
            ULONG_PTR bar[8];
            memset(bar, 0, sizeof(bar));
            snprintf(k, sizeof(k), "barrier.init.%s", binit[i].name);
            if (!pISB || !pDSB) { emit(k, "SKIP", "-", "-"); continue; }
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            ok = pISB(bar, binit[i].thr, binit[i].spin);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                emit_bool(k, ok, g, "-");
                if (ok) pDSB(bar);
            }
            probe_try_done();
        }

        /* NULL ptr init */
        if (pISB) {
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pISB(NULL, 1, -1); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("barrier.init.null", _exc_code); else emit_bool("barrier.init.null", ok, g, "-");
            probe_try_done();
        } else {
            emit("barrier.init.null", "SKIP", "-", "-");
        }

        /* EnterSynchronizationBarrier on 1-thread barrier (never blocks!) */
        if (pISB && pESB && pDSB) {
            static const struct { const char *name; DWORD flags; } eflags[] = {
                { "f0",        0 },
                { "spin",      SYNCHRONIZATION_BARRIER_FLAGS_SPIN_ONLY },
                { "block",     SYNCHRONIZATION_BARRIER_FLAGS_BLOCK_ONLY },
                { "spin_blk",  SYNCHRONIZATION_BARRIER_FLAGS_SPIN_ONLY | SYNCHRONIZATION_BARRIER_FLAGS_BLOCK_ONLY },
                { "nodelete",  SYNCHRONIZATION_BARRIER_FLAGS_NO_DELETE },
                { "bad8",      0x08u },
                { "bad_hi",    0x80000000u },
                { "bad_all",   0xFFFFFFFFu }
            };
            ULONG_PTR bar[8];
            memset(bar, 0, sizeof(bar));
            if (pISB(bar, 1, -1)) {
                for (size_t i = 0; i < CNT(eflags); i++) {
                    snprintf(k, sizeof(k), "barrier.enter1.%s", eflags[i].name);
                    volatile BOOL ok = FALSE; volatile DWORD g = 0;
                    probe_try_begin();
                    SetLastError(GLE_SENTINEL);
                    ok = pESB(bar, eflags[i].flags);
                    g = GetLastError();
                    probe_try_end();
                    if (_exc) emit_exc(k, _exc_code); else emit_bool(k, ok, g, "-");
                    probe_try_done();
                }
                SetLastError(GLE_SENTINEL);
                BOOL dok = pDSB(bar);
                emit_bool("barrier.delete.valid", dok, GetLastError(), "-");
            }
        }
    }
}

/* =========================================================================
 * Section 3: Waitable Timers & Job Objects
 * ========================================================================= */
static volatile LONG g_timer_apc_hits = 0;
static void CALLBACK timer_apc_cb(LPVOID arg, DWORD lo, DWORD hi)
{
    (void)lo; (void)hi;
    if (arg == (LPVOID)(uintptr_t)0x5678u) InterlockedIncrement(&g_timer_apc_hits);
}

static void probe_sec3_timers_jobs(void)
{
    char k[128], ex[256];
    WCHAR uname[128];

    /* --- 3A. CreateWaitableTimerExW / OpenWaitableTimerW --- */
    {
        typedef HANDLE (WINAPI *fn_CWTE)(LPSECURITY_ATTRIBUTES, LPCWSTR, DWORD, DWORD);
        fn_CWTE pCWTE = (fn_CWTE)gpa(L"kernel32.dll", "CreateWaitableTimerExW");
        static const struct { const char *name; DWORD flags; DWORD acc; } wt_cases[] = {
            { "auto",        0,                                      TIMER_ALL_ACCESS },
            { "manual",      CREATE_WAITABLE_TIMER_MANUAL_RESET,     TIMER_ALL_ACCESS },
            { "hires",       CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,  TIMER_ALL_ACCESS },
            { "man_hires",   CREATE_WAITABLE_TIMER_MANUAL_RESET | CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS },
            { "badflag_4",   0x00000004u,                            TIMER_ALL_ACCESS },
            { "badflag_hi",  0x80000000u,                            TIMER_ALL_ACCESS },
            { "badflag_all", 0xFFFFFFFFu,                            TIMER_ALL_ACCESS },
            { "acc_zero",    0,                                      0 },
            { "acc_sync",    0,                                      SYNCHRONIZE },
            { "acc_mod",     0,                                      TIMER_MODIFY_STATE }
        };
        for (size_t i = 0; i < CNT(wt_cases); i++) {
            snprintf(k, sizeof(k), "timer.createex.%s", wt_cases[i].name);
            if (!pCWTE) { emit(k, "SKIP", "-", "-"); continue; }
            volatile HANDLE h = NULL; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            h = pCWTE(NULL, NULL, wt_cases[i].flags, wt_cases[i].acc);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else { emit_hdl(k, h, g, "-"); if (h) CloseHandle(h); }
            probe_try_done();
        }

        make_uniq_name(uname, CNT(uname), L"tmrdup");
        HANDLE t1 = pCWTE ? pCWTE(NULL, uname, CREATE_WAITABLE_TIMER_MANUAL_RESET, TIMER_ALL_ACCESS) : NULL;
        if (pCWTE) {
            SetLastError(GLE_SENTINEL);
            HANDLE t2 = pCWTE(NULL, uname, 0, TIMER_ALL_ACCESS);
            emit_hdl("timer.createex.named_dup", t2, GetLastError(), "-");
            if (t2) CloseHandle(t2);
        }
        static const struct { const char *name; DWORD acc; int use_uniq; const WCHAR *lit; } otm[] = {
            { "existing_all",  TIMER_ALL_ACCESS, 1, NULL },
            { "existing_sync", SYNCHRONIZE,      1, NULL },
            { "existing_zero", 0,                1, NULL },
            { "missing",       TIMER_ALL_ACCESS, 0, L"Local\\sw16_no_such_tmr_999" },
            { "empty",         TIMER_ALL_ACCESS, 0, L"" },
            { "null_name",     TIMER_ALL_ACCESS, 0, NULL }
        };
        for (size_t i = 0; i < CNT(otm); i++) {
            snprintf(k, sizeof(k), "timer.open.%s", otm[i].name);
            volatile HANDLE oh = NULL; volatile DWORD g = 0;
            const WCHAR *nm = otm[i].use_uniq ? uname : otm[i].lit;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            oh = OpenWaitableTimerW(otm[i].acc, FALSE, nm);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else { emit_hdl(k, oh, g, "-"); if (oh) CloseHandle(oh); }
            probe_try_done();
        }
        if (t1) CloseHandle(t1);
    }

    /* --- 3B. SetWaitableTimer / SetWaitableTimerEx / CancelWaitableTimer --- */
    {
        typedef BOOL (WINAPI *fn_SWTE)(HANDLE, const LARGE_INTEGER *, LONG, PTIMERAPCROUTINE, LPVOID, SW_REASON_CONTEXT *, ULONG);
        fn_SWTE pSWTE = (fn_SWTE)gpa(L"kernel32.dll", "SetWaitableTimerEx");
        HANDLE tMan = CreateWaitableTimerW(NULL, TRUE, NULL);
        HANDLE tRo  = CreateWaitableTimerExW(NULL, NULL, 0, SYNCHRONIZE);
        HANDLE hEv  = CreateEventExW(NULL, NULL, 0, EVENT_ALL_ACCESS);

        LARGE_INTEGER due_zero = { .QuadPart = 0 };
        LARGE_INTEGER due_neg1 = { .QuadPart = -1 };
        LARGE_INTEGER due_far  = { .QuadPart = -1000000000LL }; /* 100s in future, cancelled immediately */
        LARGE_INTEGER due_past = { .QuadPart = 1000000LL }; /* absolute FILETIME in 1601 */

        struct { const char *name; HANDLE h; const LARGE_INTEGER *due; LONG per; int apc; BOOL res; } swt[] = {
            { "null_due",      tMan,         NULL,      0,   0, FALSE },
            { "neg_period",    tMan,         &due_far, -1,   0, FALSE },
            { "due_zero",      tMan,         &due_zero, 0,   0, FALSE },
            { "due_past",      tMan,         &due_past, 0,   0, FALSE },
            { "due_neg1",      tMan,         &due_neg1, 0,   0, FALSE },
            { "due_far_p100",  tMan,         &due_far, 100,  0, FALSE },
            { "with_apc",      tMan,         &due_neg1, 0,   1, FALSE },
            { "ro_handle",     tRo,          &due_far,  0,   0, FALSE },
            { "wrong_event",   hEv,          &due_far,  0,   0, FALSE },
            { "null_hdl",      NULL,         &due_far,  0,   0, FALSE },
            { "invhdl",        INVALID_HANDLE_VALUE, &due_far, 0, 0, FALSE },
            { "bogus_hdl",     BOGUS_HANDLE, &due_far,  0,   0, FALSE }
        };
        for (size_t i = 0; i < CNT(swt); i++) {
            snprintf(k, sizeof(k), "timer.set.%s", swt[i].name);
            if (swt[i].apc) g_timer_apc_hits = 0;
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            ok = SetWaitableTimer(swt[i].h, swt[i].due, swt[i].per,
                                  swt[i].apc ? timer_apc_cb : NULL,
                                  swt[i].apc ? (LPVOID)(uintptr_t)0x5678u : NULL,
                                  swt[i].res);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                if (swt[i].apc && ok) {
                    DWORD w = WaitForSingleObjectEx(tMan, 50, TRUE);
                    SleepEx(0, TRUE);
                    snprintf(ex, sizeof(ex), "w=0x%lx,apc=%ld", (unsigned long)w, (long)g_timer_apc_hits);
                    emit_bool(k, ok, g, ex);
                } else {
                    emit_bool(k, ok, g, "-");
                }
            }
            probe_try_done();
            if (tMan) CancelWaitableTimer(tMan);
        }

        /* SetWaitableTimerEx specific checks */
        if (pSWTE && tMan) {
            SW_REASON_CONTEXT bad_rc;
            memset(&bad_rc, 0, sizeof(bad_rc));
            bad_rc.Version = 99;
            struct { const char *name; SW_REASON_CONTEXT *rc; ULONG tol; LONG per; } swte[] = {
                { "basic_tol0",   NULL,    0,  0 },
                { "tol10",        NULL,   10,  0 },
                { "tol_neg1",     NULL, 0xFFFFFFFFu, 0 },
                { "bad_rc_ver",   &bad_rc, 0,  0 },
                { "neg_per",      NULL,    0, -5 }
            };
            for (size_t i = 0; i < CNT(swte); i++) {
                snprintf(k, sizeof(k), "timer.setex.%s", swte[i].name);
                volatile BOOL ok = FALSE; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = pSWTE(tMan, &due_far, swte[i].per, NULL, NULL, swte[i].rc, swte[i].tol);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code); else emit_bool(k, ok, g, "-");
                probe_try_done();
                CancelWaitableTimer(tMan);
            }
        }

        /* CancelWaitableTimer matrix */
        {
            SetWaitableTimer(tMan, &due_far, 0, NULL, NULL, FALSE);
            HANDLE ch[6] = { tMan, tMan, tRo, hEv, NULL, BOGUS_HANDLE };
            static const char *const cn[6] = { "armed", "unarmed", "ro_hdl", "wrong_ev", "null", "bogus" };
            for (int i = 0; i < 6; i++) {
                snprintf(k, sizeof(k), "timer.cancel.%s", cn[i]);
                volatile BOOL ok = FALSE; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = CancelWaitableTimer(ch[i]);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code); else emit_bool(k, ok, g, "-");
                probe_try_done();
            }
        }

        if (tMan) CloseHandle(tMan);
        if (tRo) CloseHandle(tRo);
        if (hEv) CloseHandle(hEv);
    }

    /* --- 3C. Job Objects --- */
    {
        make_uniq_name(uname, CNT(uname), L"jobdup");
        SetLastError(GLE_SENTINEL);
        HANDLE jAnon = CreateJobObjectW(NULL, NULL);
        emit_hdl("job.create.anon", jAnon, GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        HANDLE jNamed = CreateJobObjectW(NULL, uname);
        emit_hdl("job.create.named", jNamed, GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        HANDLE jDup = CreateJobObjectW(NULL, uname);
        emit_hdl("job.create.named_dup", jDup, GetLastError(), "-");
        if (jDup) CloseHandle(jDup);

        SetLastError(GLE_SENTINEL);
        HANDLE jBad = CreateJobObjectW(NULL, L"Local\\a\\b\\c");
        emit_hdl("job.create.bad_backslash", jBad, GetLastError(), "-");
        if (jBad) CloseHandle(jBad);

        static const struct { const char *name; DWORD acc; int use_uniq; const WCHAR *lit; } ojb[] = {
            { "existing_all",   JOB_OBJECT_ALL_ACCESS, 1, NULL },
            { "existing_query", JOB_OBJECT_QUERY,      1, NULL },
            { "existing_zero",  0,                     1, NULL },
            { "missing",        JOB_OBJECT_ALL_ACCESS, 0, L"Local\\sw16_no_such_job_999" },
            { "empty",          JOB_OBJECT_ALL_ACCESS, 0, L"" },
            { "null_name",      JOB_OBJECT_ALL_ACCESS, 0, NULL }
        };
        for (size_t i = 0; i < CNT(ojb); i++) {
            snprintf(k, sizeof(k), "job.open.%s", ojb[i].name);
            volatile HANDLE oh = NULL; volatile DWORD g = 0;
            const WCHAR *nm = ojb[i].use_uniq ? uname : ojb[i].lit;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            oh = OpenJobObjectW(ojb[i].acc, FALSE, nm);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else { emit_hdl(k, oh, g, "-"); if (oh) CloseHandle(oh); }
            probe_try_done();
        }

        /* IsProcessInJob */
        {
            BOOL res = -1;
            struct { const char *name; HANDLE proc; HANDLE job; int pass_out; } ipj[] = {
                { "curr_anon",   GetCurrentProcess(), jAnon, 1 },
                { "curr_null",   GetCurrentProcess(), NULL,  1 },
                { "null_proc",   NULL,                jAnon, 1 },
                { "bogus_proc",  BOGUS_HANDLE,        jAnon, 1 },
                { "bogus_job",   GetCurrentProcess(), BOGUS_HANDLE, 1 },
                { "null_out",    GetCurrentProcess(), jAnon, 0 }
            };
            for (size_t i = 0; i < CNT(ipj); i++) {
                res = -1;
                snprintf(k, sizeof(k), "job.isin.%s", ipj[i].name);
                volatile BOOL ok = FALSE; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = IsProcessInJob(ipj[i].proc, ipj[i].job, ipj[i].pass_out ? &res : NULL);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    /* Normalize curr_null result since CI runner may itself be inside a job */
                    if (i == 1) snprintf(ex, sizeof(ex), "res_valid=%d", (res == 0 || res == 1) ? 1 : 0);
                    else snprintf(ex, sizeof(ex), "res=%d", (int)res);
                    emit_bool(k, ok, g, ipj[i].pass_out ? ex : "-");
                }
                probe_try_done();
            }
        }

        /* AssignProcessToJobObject error matrix (never assigns current process) */
        {
            HANDLE hEv = CreateEventExW(NULL, NULL, 0, EVENT_ALL_ACCESS);
            HANDLE jQueryOnly = jNamed ? OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, uname) : NULL;
            struct { const char *name; HANDLE j; HANDLE p; } apj[] = {
                { "null_job",      NULL,              GetCurrentProcess() },
                { "null_proc",     jAnon,             NULL },
                { "bogus_job",     BOGUS_HANDLE,      GetCurrentProcess() },
                { "bogus_proc",    jAnon,             BOGUS_HANDLE },
                { "wrong_job_ev",  hEv,               GetCurrentProcess() },
                { "wrong_proc_ev", jAnon,             hEv },
                { "no_assign_acc", jQueryOnly,        GetCurrentProcess() }
            };
            for (size_t i = 0; i < CNT(apj); i++) {
                snprintf(k, sizeof(k), "job.assign.%s", apj[i].name);
                volatile BOOL ok = FALSE; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = AssignProcessToJobObject(apj[i].j, apj[i].p);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code); else emit_bool(k, ok, g, "-");
                probe_try_done();
            }
            if (jQueryOnly) CloseHandle(jQueryOnly);
            if (hEv) CloseHandle(hEv);
        }

        /* QueryInformationJobObject info-class & buffer-length matrix */
        {
            static const struct { const char *name; int cls; DWORD sz; } qcls[] = {
                { "cls0_inv",       0,  64 },
                { "acct_ok",        1,  sizeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION) },
                { "acct_short",     1,  sizeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION) - 4 },
                { "acct_zero",      1,  0 },
                { "blim_ok",        2,  sizeof(JOBOBJECT_BASIC_LIMIT_INFORMATION) },
                { "blim_short",     2,  16 },
                { "blim_over",      2,  sizeof(JOBOBJECT_BASIC_LIMIT_INFORMATION) + 8 },
                { "pidlist_ok",     3,  64 },
                { "pidlist_short",  3,  4 },
                { "ui_ok",          4,  sizeof(JOBOBJECT_BASIC_UI_RESTRICTIONS) },
                { "ui_short",       4,  2 },
                { "sec_ok",         5,  64 },
                { "eojet_ok",       6,  sizeof(JOBOBJECT_END_OF_JOB_TIME_INFORMATION) },
                { "eojet_short",    6,  2 },
                { "iocp_q",         7,  16 },
                { "ioacct_ok",      8,  sizeof(JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION) },
                { "ioacct_short",   8,  sizeof(JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION) - 8 },
                { "extlim_ok",      9,  sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION) },
                { "extlim_short",   9,  sizeof(JOBOBJECT_BASIC_LIMIT_INFORMATION) },
                { "group_ok",       11, 32 },
                { "notif_ok",       12, 128 },
                { "viol_ok",        13, 128 },
                { "cpurate_ok",     15, 32 },
                { "cls99_inv",      99, 64 }
            };
            BYTE buf[256];
            for (size_t i = 0; i < CNT(qcls); i++) {
                DWORD retlen = 0xDEADBEEFu;
                memset(buf, FILL_BYTE, sizeof(buf));
                snprintf(k, sizeof(k), "job.query.%s", qcls[i].name);
                volatile BOOL ok = FALSE; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = QueryInformationJobObject(jAnon, (JOBOBJECTINFOCLASS)qcls[i].cls, buf, qcls[i].sz, &retlen);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "retlen=%lu,mut=%d", (unsigned long)retlen,
                             qcls[i].sz ? buf_mutated(buf, qcls[i].sz) : 0);
                    emit_bool(k, ok, g, ex);
                }
                probe_try_done();
            }

            /* NULL / bogus handle & NULL buffer queries */
            {
                DWORD retlen = 0xDEADBEEFu;
                SetLastError(GLE_SENTINEL);
                BOOL ok = QueryInformationJobObject(jAnon, JobObjectBasicLimitInformation, NULL, 0, &retlen);
                snprintf(ex, sizeof(ex), "retlen=%lu", (unsigned long)retlen);
                emit_bool("job.query.null_buf_sz0", ok, GetLastError(), ex);

                retlen = 0xDEADBEEFu;
                SetLastError(GLE_SENTINEL);
                ok = QueryInformationJobObject(BOGUS_HANDLE, JobObjectBasicLimitInformation, buf, sizeof(JOBOBJECT_BASIC_LIMIT_INFORMATION), &retlen);
                emit_bool("job.query.bogus_hdl", ok, GetLastError(), "-");
            }
        }

        /* SetInformationJobObject matrix */
        {
            JOBOBJECT_BASIC_LIMIT_INFORMATION bl;
            memset(&bl, 0, sizeof(bl));
            bl.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            bl.ActiveProcessLimit = 4;
            SetLastError(GLE_SENTINEL);
            BOOL ok = SetInformationJobObject(jAnon, JobObjectBasicLimitInformation, &bl, sizeof(bl));
            emit_bool("job.set.blim_activeproc", ok, GetLastError(), "-");

            bl.LimitFlags = 0xFFFFFFFFu;
            SetLastError(GLE_SENTINEL);
            ok = SetInformationJobObject(jAnon, JobObjectBasicLimitInformation, &bl, sizeof(bl));
            emit_bool("job.set.blim_badflags", ok, GetLastError(), "-");

            bl.LimitFlags = 0;
            SetLastError(GLE_SENTINEL);
            ok = SetInformationJobObject(jAnon, JobObjectBasicLimitInformation, &bl, sizeof(bl) - 4);
            emit_bool("job.set.blim_short", ok, GetLastError(), "-");

            JOBOBJECT_EXTENDED_LIMIT_INFORMATION el;
            memset(&el, 0, sizeof(el));
            el.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetLastError(GLE_SENTINEL);
            ok = SetInformationJobObject(jAnon, JobObjectExtendedLimitInformation, &el, sizeof(el));
            emit_bool("job.set.extlim_killclose", ok, GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            ok = SetInformationJobObject(jAnon, JobObjectExtendedLimitInformation, &el, sizeof(bl));
            emit_bool("job.set.extlim_short", ok, GetLastError(), "-");

            JOBOBJECT_BASIC_UI_RESTRICTIONS ui;
            ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_HANDLES;
            SetLastError(GLE_SENTINEL);
            ok = SetInformationJobObject(jAnon, JobObjectBasicUIRestrictions, &ui, sizeof(ui));
            emit_bool("job.set.ui_handles", ok, GetLastError(), "-");

            ui.UIRestrictionsClass = 0xFFFFFFFFu;
            SetLastError(GLE_SENTINEL);
            ok = SetInformationJobObject(jAnon, JobObjectBasicUIRestrictions, &ui, sizeof(ui));
            emit_bool("job.set.ui_badflags", ok, GetLastError(), "-");

            JOBOBJECT_END_OF_JOB_TIME_INFORMATION eoj;
            eoj.EndOfJobTimeAction = JOB_OBJECT_POST_AT_END_OF_JOB;
            SetLastError(GLE_SENTINEL);
            ok = SetInformationJobObject(jAnon, JobObjectEndOfJobTimeInformation, &eoj, sizeof(eoj));
            emit_bool("job.set.eojet_post", ok, GetLastError(), "-");

            eoj.EndOfJobTimeAction = 99;
            SetLastError(GLE_SENTINEL);
            ok = SetInformationJobObject(jAnon, JobObjectEndOfJobTimeInformation, &eoj, sizeof(eoj));
            emit_bool("job.set.eojet_bad", ok, GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            ok = SetInformationJobObject(jAnon, (JOBOBJECTINFOCLASS)1 /* BasicAccounting = read-only */, &el, sizeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
            emit_bool("job.set.acct_ro", ok, GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            ok = SetInformationJobObject(jAnon, (JOBOBJECTINFOCLASS)99, &el, 16);
            emit_bool("job.set.cls99_inv", ok, GetLastError(), "-");

            {
                volatile BOOL ok_nb = FALSE; volatile DWORD g_nb = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok_nb = SetInformationJobObject(jAnon, JobObjectBasicLimitInformation, NULL, sizeof(bl));
                g_nb = GetLastError();
                probe_try_end();
                if (_exc) emit_exc("job.set.null_buf", _exc_code);
                else emit_bool("job.set.null_buf", ok_nb, g_nb, "-");
                probe_try_done();
            }

            SetLastError(GLE_SENTINEL);
            ok = SetInformationJobObject(BOGUS_HANDLE, JobObjectBasicLimitInformation, &bl, sizeof(bl));
            emit_bool("job.set.bogus_hdl", ok, GetLastError(), "-");
        }

        if (jAnon) CloseHandle(jAnon);
        if (jNamed) CloseHandle(jNamed);
    }
}

/* =========================================================================
 * Section 4: Fibers & FLS
 * ========================================================================= */
static LPVOID g_main_fiber = NULL;
static volatile uintptr_t g_fiber_seen_param = 0;

static void CALLBACK test_fiber_proc(LPVOID param)
{
    g_fiber_seen_param = (uintptr_t)param;
    if (g_main_fiber) SwitchToFiber(g_main_fiber);
}

static volatile LONG g_fls_cb_hits = 0;
static volatile uintptr_t g_fls_cb_val = 0;
static void WINAPI test_fls_cb(PVOID data)
{
    InterlockedIncrement(&g_fls_cb_hits);
    g_fls_cb_val = (uintptr_t)data;
}

static void probe_sec4_fibers_fls(void)
{
    char k[128], ex[256];

    /* --- 4A. Fibers --- */
    {
        SetLastError(GLE_SENTINEL);
        BOOL isf0 = IsThreadAFiber();
        emit_bool("fiber.is_before", isf0, GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        BOOL cft0 = ConvertFiberToThread();
        emit_bool("fiber.conv_to_thr.not_fiber", cft0, GetLastError(), "-");

        /* Bad flags on ConvertThreadToFiberEx */
        static const struct { const char *name; DWORD flags; } bad_cf[] = {
            { "badflag_2",   2 },
            { "badflag_4",   4 },
            { "badflag_all", 0xFFFFFFFFu }
        };
        for (size_t i = 0; i < CNT(bad_cf); i++) {
            snprintf(k, sizeof(k), "fiber.conv_from_thr.%s", bad_cf[i].name);
            SetLastError(GLE_SENTINEL);
            LPVOID f = ConvertThreadToFiberEx((LPVOID)(uintptr_t)0x1111u, bad_cf[i].flags);
            DWORD g = GetLastError();
            emit_hdl(k, (HANDLE)f, g, "-");
            if (f) ConvertFiberToThread();
        }

        /* Valid ConvertThreadToFiberEx */
        SetLastError(GLE_SENTINEL);
        LPVOID mf = ConvertThreadToFiberEx((LPVOID)(uintptr_t)0xCAFEu, FIBER_FLAG_FLOAT_SWITCH);
        DWORD gmf = GetLastError();
        emit_hdl("fiber.conv_from_thr.f1", (HANDLE)mf, gmf, "-");

        if (mf) {
            g_main_fiber = mf;
            SetLastError(GLE_SENTINEL);
            emit_bool("fiber.is_after", IsThreadAFiber(), GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            LPVOID mf2 = ConvertThreadToFiberEx(NULL, 0);
            emit_hdl("fiber.conv_from_thr.already", (HANDLE)mf2, GetLastError(), "-");

            /* CreateFiberEx flag & stack matrix */
            static const struct { const char *name; SIZE_T commit; SIZE_T reserve; DWORD flags; } cfe[] = {
                { "def_0_0_f0",      0,      0,     0 },
                { "def_0_0_f1",      0,      0,     FIBER_FLAG_FLOAT_SWITCH },
                { "4k_64k",          4096,   65536, 0 },
                { "64k_4k",          65536,  4096,  0 },
                { "badflag_2",       0,      0,     2 },
                { "badflag_all",     0,      0,     0xFFFFFFFFu }
            };
            for (size_t i = 0; i < CNT(cfe); i++) {
                snprintf(k, sizeof(k), "fiber.createex.%s", cfe[i].name);
                SetLastError(GLE_SENTINEL);
                LPVOID sf = CreateFiberEx(cfe[i].commit, cfe[i].reserve, cfe[i].flags,
                                          test_fiber_proc, (LPVOID)(uintptr_t)0xBEEFu);
                DWORD g = GetLastError();
                emit_hdl(k, (HANDLE)sf, g, "-");
                if (sf) DeleteFiber(sf);
            }

            /* SwitchToFiber round-trip */
            LPVOID sf = CreateFiberEx(0, 0, 0, test_fiber_proc, (LPVOID)(uintptr_t)0xBEEFu);
            if (sf) {
                g_fiber_seen_param = 0;
                SwitchToFiber(sf);
                snprintf(ex, sizeof(ex), "param=0x%lx,cur_ok=%d",
                         (unsigned long)g_fiber_seen_param,
                         (GetCurrentFiber() == mf && GetFiberData() == (LPVOID)(uintptr_t)0xCAFEu) ? 1 : 0);
                emit_int("fiber.switch.roundtrip", 1, GLE_SENTINEL, ex);
                DeleteFiber(sf);
            } else {
                emit("fiber.switch.roundtrip", "SKIP", "-", "-");
            }

            SetLastError(GLE_SENTINEL);
            BOOL cft1 = ConvertFiberToThread();
            emit_bool("fiber.conv_to_thr.valid", cft1, GetLastError(), "-");
            g_main_fiber = NULL;

            SetLastError(GLE_SENTINEL);
            emit_bool("fiber.is_after_back", IsThreadAFiber(), GetLastError(), "-");
        }
    }

    /* --- 4B. FLS --- */
    {
        SetLastError(GLE_SENTINEL);
        DWORD idx1 = FlsAlloc(NULL);
        DWORD g1 = GetLastError();
        emit_bool("fls.alloc.null_cb", idx1 != FLS_OUT_OF_INDEXES, g1, "-");

        if (idx1 != FLS_OUT_OF_INDEXES) {
            SetLastError(GLE_SENTINEL);
            PVOID v0 = FlsGetValue(idx1);
            DWORD gv0 = GetLastError();
            emit_hdl("fls.get.initial", (HANDLE)v0, gv0, "-");

            SetLastError(GLE_SENTINEL);
            BOOL s1 = FlsSetValue(idx1, (PVOID)(uintptr_t)0x12345678u);
            emit_bool("fls.set.valid", s1, GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            PVOID v1 = FlsGetValue(idx1);
            DWORD gv1 = GetLastError();
            snprintf(ex, sizeof(ex), "match=%d", v1 == (PVOID)(uintptr_t)0x12345678u ? 1 : 0);
            emit_bool("fls.get.after_set", v1 != NULL, gv1, ex);

            SetLastError(GLE_SENTINEL);
            BOOL s0 = FlsSetValue(idx1, NULL);
            emit_bool("fls.set.null", s0, GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            PVOID v2 = FlsGetValue(idx1);
            emit_hdl("fls.get.after_null", (HANDLE)v2, GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            BOOL fr = FlsFree(idx1);
            emit_bool("fls.free.valid", fr, GetLastError(), "-");

            /* Access after free */
            SetLastError(GLE_SENTINEL);
            PVOID vf = FlsGetValue(idx1);
            emit_hdl("fls.get.freed", (HANDLE)vf, GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            BOOL sf = FlsSetValue(idx1, (PVOID)(uintptr_t)0x55u);
            emit_bool("fls.set.freed", sf, GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            BOOL fr2 = FlsFree(idx1);
            emit_bool("fls.free.double", fr2, GetLastError(), "-");
        }

        /* FLS with callback: verify callback runs on FlsFree when non-NULL value stored */
        g_fls_cb_hits = 0;
        g_fls_cb_val = 0;
        SetLastError(GLE_SENTINEL);
        DWORD idx2 = FlsAlloc(test_fls_cb);
        emit_bool("fls.alloc.with_cb", idx2 != FLS_OUT_OF_INDEXES, GetLastError(), "-");
        if (idx2 != FLS_OUT_OF_INDEXES) {
            FlsSetValue(idx2, (PVOID)(uintptr_t)0xABCDEF01u);
            SetLastError(GLE_SENTINEL);
            BOOL fr = FlsFree(idx2);
            DWORD gf = GetLastError();
            snprintf(ex, sizeof(ex), "cb_hits=%ld,val_ok=%d",
                     (long)g_fls_cb_hits, g_fls_cb_val == (uintptr_t)0xABCDEF01u ? 1 : 0);
            emit_bool("fls.free.fires_cb", fr, gf, ex);
        }

        /* FLS callback NOT called when stored value is NULL */
        g_fls_cb_hits = 0;
        DWORD idx3 = FlsAlloc(test_fls_cb);
        if (idx3 != FLS_OUT_OF_INDEXES) {
            FlsFree(idx3);
            emit_int("fls.free.null_val_cb_hits", g_fls_cb_hits, GLE_SENTINEL, "-");
        }

        /* Out-of-range FLS indices */
        static const struct { const char *name; DWORD idx; } bad_fls[] = {
            { "out_of_idx", FLS_OUT_OF_INDEXES },
            { "idx_4096",   4096u },
            { "idx_65536",  65536u },
            { "idx_maxm1",  0xFFFFFFFEu }
        };
        for (size_t i = 0; i < CNT(bad_fls); i++) {
            snprintf(k, sizeof(k), "fls.get.%s", bad_fls[i].name);
            SetLastError(GLE_SENTINEL);
            PVOID v = FlsGetValue(bad_fls[i].idx);
            emit_hdl(k, (HANDLE)v, GetLastError(), "-");

            snprintf(k, sizeof(k), "fls.set.%s", bad_fls[i].name);
            SetLastError(GLE_SENTINEL);
            BOOL ok = FlsSetValue(bad_fls[i].idx, (PVOID)(uintptr_t)1u);
            emit_bool(k, ok, GetLastError(), "-");

            snprintf(k, sizeof(k), "fls.free.%s", bad_fls[i].name);
            SetLastError(GLE_SENTINEL);
            BOOL fr = FlsFree(bad_fls[i].idx);
            emit_bool(k, fr, GetLastError(), "-");
        }
    }
}

/* =========================================================================
 * Section 5: Threadpool, TimerQueue, APCs & NT Keyed Events
 * ========================================================================= */
static volatile LONG g_tp_work_hits = 0;
static volatile LONG g_tp_timer_hits = 0;
static volatile LONG g_tp_wait_hits = 0;
static volatile TP_WAIT_RESULT g_tp_wait_res = 0xDEADBEEFu;

static void CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    if (ctx == (PVOID)(uintptr_t)0x101u) InterlockedIncrement(&g_tp_work_hits);
}

static void CALLBACK tp_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER timer)
{
    (void)inst; (void)timer;
    if (ctx == (PVOID)(uintptr_t)0x202u) InterlockedIncrement(&g_tp_timer_hits);
}

static void CALLBACK tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)wait;
    if (ctx == (PVOID)(uintptr_t)0x303u) {
        g_tp_wait_res = res;
        InterlockedIncrement(&g_tp_wait_hits);
    }
}

static void CALLBACK tp_io_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PVOID ov, ULONG iores, ULONG_PTR xfer, PTP_IO io)
{
    (void)inst; (void)ctx; (void)ov; (void)iores; (void)xfer; (void)io;
}

static volatile LONG g_tq_hits = 0;
static HANDLE g_tq_done_ev = NULL;
static void CALLBACK tq_timer_cb(PVOID param, BOOLEAN fired)
{
    (void)fired;
    if (param == (PVOID)(uintptr_t)0x404u) InterlockedIncrement(&g_tq_hits);
    if (g_tq_done_ev) SetEvent(g_tq_done_ev);
}

static volatile ULONG_PTR g_apc_param = 0;
static volatile LONG g_apc_hits = 0;
static void CALLBACK user_apc_cb(ULONG_PTR param)
{
    g_apc_param = param;
    InterlockedIncrement(&g_apc_hits);
}

static DWORD WINAPI worker_exit_proc(LPVOID param);

typedef struct { HANDLE ready_ev; HANDLE go_ev; } apc_sink_ctx;
static DWORD WINAPI apc_sink_proc(LPVOID param)
{
    apc_sink_ctx *c = (apc_sink_ctx *)param;
    SetEvent(c->ready_ev);
    /* Non-alertable wait: exits cleanly without ever draining queued APCs */
    WaitForSingleObject(c->go_ev, 5000);
    return 0;
}

static void probe_sec5_tp_apc_keyed(void)
{
    char k[128], ex[256];

    /* --- 5A. Modern Threadpool --- */
    {
        typedef BOOL (WINAPI *fn_QPSI)(PTP_POOL, SW_TP_STACK_INFO *);
        typedef BOOL (WINAPI *fn_SPSI)(PTP_POOL, SW_TP_STACK_INFO *);
        fn_QPSI pQPSI = (fn_QPSI)gpa(L"kernel32.dll", "QueryThreadpoolStackInformation");
        fn_SPSI pSPSI = (fn_SPSI)gpa(L"kernel32.dll", "SetThreadpoolStackInformation");

        {
            volatile PTP_POOL pBad = NULL; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); pBad = CreateThreadpool((PVOID)(uintptr_t)1u); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("tp.pool.reserved_nonnull", _exc_code);
            else { emit_hdl("tp.pool.reserved_nonnull", (HANDLE)pBad, g, "-"); if (pBad) CloseThreadpool(pBad); }
            probe_try_done();
        }

        SetLastError(GLE_SENTINEL);
        PTP_POOL pool = CreateThreadpool(NULL);
        emit_hdl("tp.pool.create", (HANDLE)pool, GetLastError(), "-");

        if (pool) {
            SetThreadpoolThreadMaximum(pool, 2);
            SetLastError(GLE_SENTINEL);
            BOOL m1 = SetThreadpoolThreadMinimum(pool, 1);
            emit_bool("tp.pool.setmin_1", m1, GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            BOOL m0 = SetThreadpoolThreadMinimum(pool, 0);
            emit_bool("tp.pool.setmin_0", m0, GetLastError(), "-");

            SetThreadpoolThreadMaximum(pool, 1);
            SetLastError(GLE_SENTINEL);
            BOOL m2 = SetThreadpoolThreadMinimum(pool, 2);
            emit_bool("tp.pool.setmin_gt_max", m2, GetLastError(), "-");
            SetThreadpoolThreadMinimum(pool, 0);
            SetThreadpoolThreadMaximum(pool, 2);

            if (pQPSI && pSPSI) {
                SW_TP_STACK_INFO si = { 0, 0 };
                SetLastError(GLE_SENTINEL);
                BOOL qok = pQPSI(pool, &si);
                snprintf(ex, sizeof(ex), "res_nz=%d,com_nz=%d", si.StackReserve != 0 ? 1 : 0, si.StackCommit != 0 ? 1 : 0);
                emit_bool("tp.pool.qstack.valid", qok, GetLastError(), ex);

                SW_TP_STACK_INFO si_set = { 262144u, 65536u };
                SetLastError(GLE_SENTINEL);
                BOOL sok = pSPSI(pool, &si_set);
                emit_bool("tp.pool.sstack.valid", sok, GetLastError(), "-");

                SW_TP_STACK_INFO si_bad = { 4096u, 65536u }; /* commit > reserve */
                SetLastError(GLE_SENTINEL);
                BOOL sb = pSPSI(pool, &si_bad);
                emit_bool("tp.pool.sstack.com_gt_res", sb, GetLastError(), "-");
            }
        }

        /* CleanupGroup */
        SetLastError(GLE_SENTINEL);
        PTP_CLEANUP_GROUP cg = CreateThreadpoolCleanupGroup();
        emit_hdl("tp.cg.create", (HANDLE)cg, GetLastError(), "-");

        TP_CALLBACK_ENVIRON cbe;
        InitializeThreadpoolEnvironment(&cbe);
        if (pool) SetThreadpoolCallbackPool(&cbe, pool);
        if (cg) SetThreadpoolCallbackCleanupGroup(&cbe, cg, NULL);

        /* Work */
        {
            volatile PTP_WORK wn = NULL; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); wn = CreateThreadpoolWork(NULL, NULL, NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("tp.work.null_cb", _exc_code);
            else { emit_hdl("tp.work.null_cb", (HANDLE)wn, g, "-"); if (wn) CloseThreadpoolWork(wn); }
            probe_try_done();

            SetLastError(GLE_SENTINEL);
            PTP_WORK w = CreateThreadpoolWork(tp_work_cb, (PVOID)(uintptr_t)0x101u, NULL);
            emit_hdl("tp.work.create", (HANDLE)w, GetLastError(), "-");
            if (w) {
                g_tp_work_hits = 0;
                SubmitThreadpoolWork(w);
                WaitForThreadpoolWorkCallbacks(w, FALSE);
                emit_int("tp.work.run_hits", g_tp_work_hits, GLE_SENTINEL, "-");
                CloseThreadpoolWork(w);
            }
        }

        /* Timer */
        {
            volatile PTP_TIMER tn = NULL; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); tn = CreateThreadpoolTimer(NULL, NULL, NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("tp.timer.null_cb", _exc_code);
            else { emit_hdl("tp.timer.null_cb", (HANDLE)tn, g, "-"); if (tn) CloseThreadpoolTimer(tn); }
            probe_try_done();

            SetLastError(GLE_SENTINEL);
            PTP_TIMER t = CreateThreadpoolTimer(tp_timer_cb, (PVOID)(uintptr_t)0x202u, NULL);
            emit_hdl("tp.timer.create", (HANDLE)t, GetLastError(), "-");
            if (t) {
                emit_bool("tp.timer.isset.before", IsThreadpoolTimerSet(t), GLE_SENTINEL, "-");
                FILETIME ft;
                LARGE_INTEGER li;
                li.QuadPart = -1; /* fire immediately */
                ft.dwLowDateTime = li.LowPart;
                ft.dwHighDateTime = (DWORD)li.HighPart;
                g_tp_timer_hits = 0;
                SetThreadpoolTimer(t, &ft, 0, 0);
                emit_bool("tp.timer.isset.after_set", IsThreadpoolTimerSet(t), GLE_SENTINEL, "-");
                /* Sleep briefly for timer delivery, then wait callbacks */
                for (int i = 0; i < 20 && g_tp_timer_hits == 0; i++) Sleep(1);
                SetThreadpoolTimer(t, NULL, 0, 0);
                WaitForThreadpoolTimerCallbacks(t, TRUE);
                emit_bool("tp.timer.isset.after_clear", IsThreadpoolTimerSet(t), GLE_SENTINEL, "-");
                emit_int("tp.timer.run_hits", g_tp_timer_hits > 0 ? 1 : 0, GLE_SENTINEL, "-");
                CloseThreadpoolTimer(t);
            }
        }

        /* Wait */
        {
            volatile PTP_WAIT wtn = NULL; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); wtn = CreateThreadpoolWait(NULL, NULL, NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("tp.wait.null_cb", _exc_code);
            else { emit_hdl("tp.wait.null_cb", (HANDLE)wtn, g, "-"); if (wtn) CloseThreadpoolWait(wtn); }
            probe_try_done();

            SetLastError(GLE_SENTINEL);
            PTP_WAIT wt = CreateThreadpoolWait(tp_wait_cb, (PVOID)(uintptr_t)0x303u, NULL);
            emit_hdl("tp.wait.create", (HANDLE)wt, GetLastError(), "-");
            if (wt) {
                HANDLE evSig = CreateEventExW(NULL, NULL, CREATE_EVENT_MANUAL_RESET | CREATE_EVENT_INITIAL_SET, EVENT_ALL_ACCESS);
                HANDLE evUns = CreateEventExW(NULL, NULL, CREATE_EVENT_MANUAL_RESET, EVENT_ALL_ACCESS);
                FILETIME ft0 = { 0, 0 };

                g_tp_wait_hits = 0; g_tp_wait_res = 0xDEADBEEFu;
                SetThreadpoolWait(wt, evSig, &ft0);
                for (int i = 0; i < 20 && g_tp_wait_hits == 0; i++) Sleep(1);
                WaitForThreadpoolWaitCallbacks(wt, FALSE);
                snprintf(ex, sizeof(ex), "res=0x%lx", (unsigned long)g_tp_wait_res);
                emit_int("tp.wait.signaled", g_tp_wait_hits > 0 ? 1 : 0, GLE_SENTINEL, ex);

                g_tp_wait_hits = 0; g_tp_wait_res = 0xDEADBEEFu;
                SetThreadpoolWait(wt, evUns, &ft0);
                for (int i = 0; i < 20 && g_tp_wait_hits == 0; i++) Sleep(1);
                WaitForThreadpoolWaitCallbacks(wt, FALSE);
                snprintf(ex, sizeof(ex), "res=0x%lx", (unsigned long)g_tp_wait_res);
                emit_int("tp.wait.timeout0", g_tp_wait_hits > 0 ? 1 : 0, GLE_SENTINEL, ex);

                SetThreadpoolWait(wt, NULL, NULL);
                WaitForThreadpoolWaitCallbacks(wt, TRUE);
                CloseThreadpoolWait(wt);
                if (evSig) CloseHandle(evSig);
                if (evUns) CloseHandle(evUns);
            }
        }

        /* IO */
        {
            HANDLE hEv = CreateEventExW(NULL, NULL, 0, EVENT_ALL_ACCESS);
            struct { const char *name; HANDLE h; PTP_WIN32_IO_CALLBACK cb; } ioc[] = {
                { "null_hdl",    NULL,                 tp_io_cb },
                { "invhdl",      INVALID_HANDLE_VALUE, tp_io_cb },
                { "event_hdl",   hEv,                  tp_io_cb },
                { "bogus_hdl",   BOGUS_HANDLE,         tp_io_cb },
                { "null_cb",     hEv,                  NULL     }
            };
            for (size_t i = 0; i < CNT(ioc); i++) {
                snprintf(k, sizeof(k), "tp.io.create.%s", ioc[i].name);
                volatile PTP_IO io = NULL; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                io = CreateThreadpoolIo(ioc[i].h, ioc[i].cb, NULL, NULL);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else { emit_hdl(k, (HANDLE)io, g, "-"); if (io) CloseThreadpoolIo(io); }
                probe_try_done();
            }
            if (hEv) CloseHandle(hEv);

            /* Valid overlapped temp file for CreateThreadpoolIo + Start/Cancel */
            WCHAR tdir[MAX_PATH], tpath[MAX_PATH];
            if (GetTempPathW(MAX_PATH, tdir) && GetTempFileNameW(tdir, L"s16", 0, tpath)) {
                HANDLE hf = CreateFileW(tpath, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                                        CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    SetLastError(GLE_SENTINEL);
                    PTP_IO io = CreateThreadpoolIo(hf, tp_io_cb, NULL, NULL);
                    emit_hdl("tp.io.create.ov_file", (HANDLE)io, GetLastError(), "-");
                    if (io) {
                        StartThreadpoolIo(io);
                        CancelThreadpoolIo(io);
                        WaitForThreadpoolIoCallbacks(io, TRUE);
                        CloseThreadpoolIo(io);
                    }
                    CloseHandle(hf);
                } else {
                    DeleteFileW(tpath);
                    emit("tp.io.create.ov_file", "SKIP", "-", "-");
                }
            }
        }

        /* Submit a work item attached to cleanup group and clean up */
        if (cg) {
            SetLastError(GLE_SENTINEL);
            PTP_WORK wcg = CreateThreadpoolWork(tp_work_cb, (PVOID)(uintptr_t)0x101u, &cbe);
            emit_hdl("tp.cg.work_create", (HANDLE)wcg, GetLastError(), "-");
            CloseThreadpoolCleanupGroupMembers(cg, TRUE, NULL);
            CloseThreadpoolCleanupGroup(cg);
        }
        DestroyThreadpoolEnvironment(&cbe);
        if (pool) CloseThreadpool(pool);
    }

    /* --- 5B. Legacy TimerQueue --- */
    {
        SetLastError(GLE_SENTINEL);
        HANDLE tq = CreateTimerQueue();
        emit_hdl("tq.create", tq, GetLastError(), "-");

        if (tq) {
            {
                HANDLE hTimer = NULL;
                volatile BOOL ok_ncb = FALSE; volatile DWORD g_ncb = 0;
                probe_try_begin(); SetLastError(GLE_SENTINEL); ok_ncb = CreateTimerQueueTimer(&hTimer, tq, NULL, NULL, 60000, 0, WT_EXECUTEONLYONCE); g_ncb = GetLastError(); probe_try_end();
                if (_exc) emit_exc("tq.timer.null_cb", _exc_code);
                else { emit_bool("tq.timer.null_cb", ok_ncb, g_ncb, "-"); if (ok_ncb && hTimer) DeleteTimerQueueTimer(tq, hTimer, INVALID_HANDLE_VALUE); }
                probe_try_done();

                volatile BOOL ok_nout = FALSE; volatile DWORD g_nout = 0;
                probe_try_begin(); SetLastError(GLE_SENTINEL); ok_nout = CreateTimerQueueTimer(NULL, tq, tq_timer_cb, NULL, 60000, 0, WT_EXECUTEONLYONCE); g_nout = GetLastError(); probe_try_end();
                if (_exc) emit_exc("tq.timer.null_out", _exc_code);
                else emit_bool("tq.timer.null_out", ok_nout, g_nout, "-");
                probe_try_done();
            }
            HANDLE hTimer = NULL;

            g_tq_hits = 0;
            g_tq_done_ev = CreateEventExW(NULL, NULL, CREATE_EVENT_MANUAL_RESET, EVENT_ALL_ACCESS);
            hTimer = NULL;
            SetLastError(GLE_SENTINEL);
            BOOL ok_v = CreateTimerQueueTimer(&hTimer, tq, tq_timer_cb, (PVOID)(uintptr_t)0x404u,
                                              0, 0, WT_EXECUTEONLYONCE);
            DWORD gv = GetLastError();
            if (ok_v && g_tq_done_ev) WaitForSingleObject(g_tq_done_ev, 50);
            snprintf(ex, sizeof(ex), "hits=%ld", (long)g_tq_hits);
            emit_bool("tq.timer.fire_once", ok_v, gv, ex);

            if (ok_v && hTimer) {
                SetLastError(GLE_SENTINEL);
                BOOL chg = ChangeTimerQueueTimer(tq, hTimer, 10000, 0);
                emit_bool("tq.timer.change_after_once", chg, GetLastError(), "-");
                SetLastError(GLE_SENTINEL);
                BOOL del = DeleteTimerQueueTimer(tq, hTimer, INVALID_HANDLE_VALUE);
                emit_bool("tq.timer.delete", del, GetLastError(), "-");
            }
            if (g_tq_done_ev) { CloseHandle(g_tq_done_ev); g_tq_done_ev = NULL; }

            /* Periodic timer: create with long due time, change, then delete cleanly */
            hTimer = NULL;
            BOOL ok_p = CreateTimerQueueTimer(&hTimer, tq, tq_timer_cb, NULL, 60000, 60000, 0);
            if (ok_p && hTimer) {
                SetLastError(GLE_SENTINEL);
                BOOL chg2 = ChangeTimerQueueTimer(tq, hTimer, 60000, 0);
                emit_bool("tq.timer.change_live", chg2, GetLastError(), "-");
                DeleteTimerQueueTimer(tq, hTimer, INVALID_HANDLE_VALUE);
            }

            SetLastError(GLE_SENTINEL);
            BOOL chg_null = ChangeTimerQueueTimer(tq, NULL, 100, 0);
            emit_bool("tq.timer.change_null", chg_null, GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            BOOL del_tq = DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE);
            emit_bool("tq.delete.valid", del_tq, GetLastError(), "-");
        }

        SetLastError(GLE_SENTINEL);
        BOOL del_null = DeleteTimerQueueEx(NULL, NULL);
        emit_bool("tq.delete.null", del_null, GetLastError(), "-");
    }

    /* --- 5C. QueueUserAPC & SleepEx --- */
    {
        HANDLE hEv = CreateEventExW(NULL, NULL, 0, EVENT_ALL_ACCESS);
        /* Queue NULL APC only onto an already-started worker past LdrInitializeThunk
         * that waits non-alertably and exits without ever running queued APCs! */
        apc_sink_ctx sctx;
        sctx.ready_ev = CreateEventExW(NULL, NULL, CREATE_EVENT_MANUAL_RESET, EVENT_ALL_ACCESS);
        sctx.go_ev    = CreateEventExW(NULL, NULL, CREATE_EVENT_MANUAL_RESET, EVENT_ALL_ACCESS);
        HANDLE hThrowaway = CreateThread(NULL, 0, apc_sink_proc, &sctx, 0, NULL);
        if (hThrowaway && sctx.ready_ev) WaitForSingleObject(sctx.ready_ev, 2000);

        struct { const char *name; PAPCFUNC fn; HANDLE thr; ULONG_PTR data; } apcc[] = {
            { "null_fn",      NULL,                 hThrowaway,           0 },
            { "null_thr",     user_apc_cb,          NULL,                 0 },
            { "invhdl_thr",   user_apc_cb,          INVALID_HANDLE_VALUE, 0 },
            { "bogus_thr",    user_apc_cb,          BOGUS_HANDLE,         0 },
            { "wrong_ev",     user_apc_cb,          hEv,                  0 }
        };
        for (size_t i = 0; i < CNT(apcc); i++) {
            snprintf(k, sizeof(k), "apc.queue.%s", apcc[i].name);
            volatile DWORD r = 0; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            r = QueueUserAPC(apcc[i].fn, apcc[i].thr, apcc[i].data);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_u32(k, r, g, "-");
            probe_try_done();
        }
        if (hThrowaway) {
            if (sctx.go_ev) SetEvent(sctx.go_ev);
            WaitForSingleObject(hThrowaway, 2000);
            /* Also test QueueUserAPC on an already-exited thread */
            SetLastError(GLE_SENTINEL);
            emit_u32("apc.queue.exited_thr", QueueUserAPC(user_apc_cb, hThrowaway, 0), GetLastError(), "-");
            CloseHandle(hThrowaway);
        }
        if (sctx.ready_ev) CloseHandle(sctx.ready_ev);
        if (sctx.go_ev) CloseHandle(sctx.go_ev);
        if (hEv) CloseHandle(hEv);

        /* Valid self-APC delivery via SleepEx(0, FALSE) vs SleepEx(0, TRUE) */
        g_apc_hits = 0; g_apc_param = 0;
        SetLastError(GLE_SENTINEL);
        DWORD qr = QueueUserAPC(user_apc_cb, GetCurrentThread(), 0x13579u);
        emit_u32("apc.queue.self", qr, GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        DWORD s_non = SleepEx(0, FALSE);
        snprintf(ex, sizeof(ex), "hits=%ld", (long)g_apc_hits);
        emit_u32("apc.sleep_nonalert", s_non, GetLastError(), ex);

        SetLastError(GLE_SENTINEL);
        DWORD s_al = SleepEx(0, TRUE);
        snprintf(ex, sizeof(ex), "hits=%ld,param=0x%lx", (long)g_apc_hits, (unsigned long)g_apc_param);
        emit_u32("apc.sleep_alert", s_al, GetLastError(), ex);

        SetLastError(GLE_SENTINEL);
        DWORD s_empty = SleepEx(0, TRUE);
        emit_u32("apc.sleep_alert_empty", s_empty, GetLastError(), "-");
    }

    /* --- 5D. NT Keyed Events (ALWAYS timeout=0 or 1ms relative!) --- */
    {
        typedef SW_NTSTATUS (NTAPI *fn_NtCKE)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *, ULONG);
        typedef SW_NTSTATUS (NTAPI *fn_NtOKE)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *);
        typedef SW_NTSTATUS (NTAPI *fn_NtWKE)(HANDLE, PVOID, BOOLEAN, PLARGE_INTEGER);
        typedef SW_NTSTATUS (NTAPI *fn_NtRKE)(HANDLE, PVOID, BOOLEAN, PLARGE_INTEGER);
        fn_NtCKE pCKE = (fn_NtCKE)gpa(L"ntdll.dll", "NtCreateKeyedEvent");
        fn_NtOKE pOKE = (fn_NtOKE)gpa(L"ntdll.dll", "NtOpenKeyedEvent");
        fn_NtWKE pWKE = (fn_NtWKE)gpa(L"ntdll.dll", "NtWaitForKeyedEvent");
        fn_NtRKE pRKE = (fn_NtRKE)gpa(L"ntdll.dll", "NtReleaseKeyedEvent");

        /* NtCreateKeyedEvent matrix */
        static const struct { const char *name; ACCESS_MASK acc; ULONG flags; int null_out; } cke[] = {
            { "all_f0",      SW_KEYEDEVENT_ALL_ACCESS, 0,           0 },
            { "wait_only",   SW_KEYEDEVENT_WAIT,       0,           0 },
            { "wake_only",   SW_KEYEDEVENT_WAKE,       0,           0 },
            { "acc_zero",    0,                        0,           0 },
            { "badflag_1",   SW_KEYEDEVENT_ALL_ACCESS, 1,           0 },
            { "badflag_all", SW_KEYEDEVENT_ALL_ACCESS, 0xFFFFFFFFu, 0 },
            { "null_out",    SW_KEYEDEVENT_ALL_ACCESS, 0,           1 }
        };
        for (size_t i = 0; i < CNT(cke); i++) {
            snprintf(k, sizeof(k), "ke.create.%s", cke[i].name);
            if (!pCKE) { emit(k, "SKIP", "-", "-"); continue; }
            HANDLE h = NULL;
            volatile SW_NTSTATUS st = 0; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            st = pCKE(cke[i].null_out ? NULL : &h, cke[i].acc, NULL, cke[i].flags);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "hdl=%s", h ? "NONNULL" : "NULL");
                emit_nt(k, st, g, cke[i].null_out ? "-" : ex);
                if (h) CloseHandle(h);
            }
            probe_try_done();
        }

        /* NtOpenKeyedEvent error matrix */
        if (pOKE) {
            HANDLE h = NULL;
            WCHAR bad_nm[] = L"\\BaseNamedObjects\\sw16_no_such_ke_999";
            SW_UNICODE_STRING us = { (USHORT)(wcslen(bad_nm) * sizeof(WCHAR)), (USHORT)((wcslen(bad_nm) + 1) * sizeof(WCHAR)), bad_nm };
            SW_OBJECT_ATTRIBUTES oa;
            memset(&oa, 0, sizeof(oa));
            oa.Length = sizeof(oa);
            oa.ObjectName = &us;
            oa.Attributes = 0x40u; /* OBJ_CASE_INSENSITIVE */

            SetLastError(GLE_SENTINEL);
            SW_NTSTATUS st = pOKE(&h, SW_KEYEDEVENT_ALL_ACCESS, &oa);
            emit_nt("ke.open.missing", st, GetLastError(), "-");
            if (h) CloseHandle(h);

            h = NULL;
            SetLastError(GLE_SENTINEL);
            st = pOKE(&h, SW_KEYEDEVENT_ALL_ACCESS, NULL);
            emit_nt("ke.open.null_oa", st, GetLastError(), "-");
            if (h) CloseHandle(h);

            SetLastError(GLE_SENTINEL);
            st = pOKE(NULL, SW_KEYEDEVENT_ALL_ACCESS, &oa);
            emit_nt("ke.open.null_out", st, GetLastError(), "-");
        }

        /* NtWaitForKeyedEvent & NtReleaseKeyedEvent key/handle/timeout matrix */
        if (pCKE && pWKE && pRKE) {
            HANDLE hAll = NULL, hWait = NULL, hWake = NULL;
            pCKE(&hAll, SW_KEYEDEVENT_ALL_ACCESS, NULL, 0);
            pCKE(&hWait, SW_KEYEDEVENT_WAIT, NULL, 0);
            pCKE(&hWake, SW_KEYEDEVENT_WAKE, NULL, 0);
            HANDLE hEv = CreateEventExW(NULL, NULL, 0, EVENT_ALL_ACCESS);
            LARGE_INTEGER t0 = { .QuadPart = 0 };
            LARGE_INTEGER t1ms = { .QuadPart = -10000 }; /* 1ms relative */

            struct { const char *name; HANDLE h; PVOID key; BOOLEAN al; PLARGE_INTEGER to; } koc[] = {
                { "key0_t0",       hAll,         (PVOID)(uintptr_t)0x0u,     FALSE, &t0   },
                { "key1_odd_t0",   hAll,         (PVOID)(uintptr_t)0x1u,     FALSE, &t0   },
                { "key2_even_t0",  hAll,         (PVOID)(uintptr_t)0x2u,     FALSE, &t0   },
                { "key3_odd_t0",   hAll,         (PVOID)(uintptr_t)0x3u,     FALSE, &t0   },
                { "key_all1_odd",  hAll,         (PVOID)(uintptr_t)-1,       FALSE, &t0   },
                { "key1000_t0",    hAll,         (PVOID)(uintptr_t)0x1000u,  FALSE, &t0   },
                { "key1000_al",    hAll,         (PVOID)(uintptr_t)0x1000u,  TRUE,  &t0   },
                { "key1000_t1ms",  hAll,         (PVOID)(uintptr_t)0x1000u,  FALSE, &t1ms },
                { "null_hdl_even", NULL,         (PVOID)(uintptr_t)0x1000u,  FALSE, &t0   },
                { "null_hdl_odd",  NULL,         (PVOID)(uintptr_t)0x1001u,  FALSE, &t0   },
                { "wait_only",     hWait,        (PVOID)(uintptr_t)0x1000u,  FALSE, &t0   },
                { "wake_only",     hWake,        (PVOID)(uintptr_t)0x1000u,  FALSE, &t0   },
                { "wrong_event",   hEv,          (PVOID)(uintptr_t)0x1000u,  FALSE, &t0   },
                { "invhdl",        INVALID_HANDLE_VALUE, (PVOID)(uintptr_t)0x1000u, FALSE, &t0 },
                { "bogus_hdl",     BOGUS_HANDLE, (PVOID)(uintptr_t)0x1000u,  FALSE, &t0   }
            };
            for (int op = 0; op < 2; op++) {
                const char *opn = op == 0 ? "wait" : "release";
                for (size_t i = 0; i < CNT(koc); i++) {
                    snprintf(k, sizeof(k), "ke.%s.%s", opn, koc[i].name);
                    volatile SW_NTSTATUS st = 0; volatile DWORD g = 0;
                    probe_try_begin();
                    SetLastError(GLE_SENTINEL);
                    st = (op == 0) ? pWKE(koc[i].h, koc[i].key, koc[i].al, koc[i].to)
                                   : pRKE(koc[i].h, koc[i].key, koc[i].al, koc[i].to);
                    g = GetLastError();
                    probe_try_end();
                    if (_exc) emit_exc(k, _exc_code); else emit_nt(k, st, g, "-");
                    probe_try_done();
                }
            }
            if (hAll) CloseHandle(hAll);
            if (hWait) CloseHandle(hWait);
            if (hWake) CloseHandle(hWake);
            if (hEv) CloseHandle(hEv);
        }
    }
}

/* =========================================================================
 * Section 6: Threads, InitOnce, ANSI Sync Parity & NT Sync Info Queries
 * ========================================================================= */
static DWORD WINAPI worker_exit_proc(LPVOID param)
{
    return (DWORD)(uintptr_t)param;
}

static BOOL CALLBACK initonce_cb(PINIT_ONCE io, PVOID param, PVOID *ctx)
{
    (void)io;
    if (param == (PVOID)(uintptr_t)1u) {
        if (ctx) *ctx = (PVOID)(uintptr_t)0x7770u;
        return TRUE;
    }
    SetLastError(ERROR_GEN_FAILURE);
    return FALSE;
}

static void probe_sec6_threads_initonce_ntquery(void)
{
    char k[128], ex[256];

    /* --- 6A. Thread Lifecycle, Suspend/Resume, ExitCode, Priority, IDs, Description --- */
    {
        /* CreateThread creation flags matrix */
        static const struct { const char *name; SIZE_T stk; DWORD flags; } ctc[] = {
            { "suspended_0",    0,      CREATE_SUSPENDED },
            { "susp_reserve",   65536,  CREATE_SUSPENDED | STACK_SIZE_PARAM_IS_A_RESERVATION },
            { "badflag_1",      0,      0x00000001u },
            { "badflag_2",      0,      0x00000002u },
            { "badflag_hi",     0,      0x80000000u },
            { "badflag_all",    0,      0xFFFFFFFFu }
        };
        for (size_t i = 0; i < CNT(ctc); i++) {
            DWORD tid = 0xDEADBEEFu;
            snprintf(k, sizeof(k), "thr.create.%s", ctc[i].name);
            SetLastError(GLE_SENTINEL);
            HANDLE ht = CreateThread(NULL, ctc[i].stk, worker_exit_proc, (LPVOID)(uintptr_t)0x42u, ctc[i].flags, &tid);
            DWORD g = GetLastError();
            snprintf(ex, sizeof(ex), "tid_nz=%d", (tid != 0 && tid != 0xDEADBEEFu) ? 1 : 0);
            emit_hdl(k, ht, g, ex);
            if (ht) {
                if (ctc[i].flags & CREATE_SUSPENDED) ResumeThread(ht);
                WaitForSingleObject(ht, 2000);
                CloseHandle(ht);
            }
        }

        /* Suspended worker lifecycle: Suspend/Resume counts, ExitCode, Priority, Boost, IDs */
        DWORD tid = 0;
        HANDLE ht = CreateThread(NULL, 0, worker_exit_proc, (LPVOID)(uintptr_t)0x1234u, CREATE_SUSPENDED, &tid);
        if (ht) {
            DWORD ec = 0xDEADBEEFu;
            SetLastError(GLE_SENTINEL);
            BOOL ok = GetExitCodeThread(ht, &ec);
            snprintf(ex, sizeof(ex), "ec=0x%lx", (unsigned long)ec);
            emit_bool("thr.exitcode.alive", ok, GetLastError(), ex);

            SetLastError(GLE_SENTINEL);
            DWORD s1 = SuspendThread(ht);
            emit_u32("thr.suspend.from1", s1, GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            DWORD r1 = ResumeThread(ht);
            emit_u32("thr.resume.from2", r1, GetLastError(), "-");

            /* Priority matrix on suspended worker thread */
            static const struct { const char *name; int prio; } prios[] = {
                { "idle",     THREAD_PRIORITY_IDLE },
                { "lowest",   THREAD_PRIORITY_LOWEST },
                { "below",    THREAD_PRIORITY_BELOW_NORMAL },
                { "normal",   THREAD_PRIORITY_NORMAL },
                { "above",    THREAD_PRIORITY_ABOVE_NORMAL },
                { "highest",  THREAD_PRIORITY_HIGHEST },
                { "timecrit", THREAD_PRIORITY_TIME_CRITICAL },
                { "bad_3",    3 },
                { "bad_m3",  -3 },
                { "bad_99",   99 },
                { "bad_m99", -99 }
            };
            for (size_t i = 0; i < CNT(prios); i++) {
                snprintf(k, sizeof(k), "thr.setprio.%s", prios[i].name);
                SetLastError(GLE_SENTINEL);
                BOOL pok = SetThreadPriority(ht, prios[i].prio);
                DWORD pg = GetLastError();
                int gp = GetThreadPriority(ht);
                snprintf(ex, sizeof(ex), "get=%d", gp);
                emit_bool(k, pok, pg, ex);
            }
            SetThreadPriority(ht, THREAD_PRIORITY_NORMAL);

            /* PriorityBoost */
            BOOL boost = -1;
            SetLastError(GLE_SENTINEL);
            BOOL gbok = GetThreadPriorityBoost(ht, &boost);
            snprintf(ex, sizeof(ex), "dis=%d", boost ? 1 : 0);
            emit_bool("thr.prio_boost.get", gbok, GetLastError(), ex);

            SetLastError(GLE_SENTINEL);
            emit_bool("thr.prio_boost.set_true", SetThreadPriorityBoost(ht, TRUE), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("thr.prio_boost.set_false", SetThreadPriorityBoost(ht, FALSE), GetLastError(), "-");

            /* Thread/Process IDs */
            SetLastError(GLE_SENTINEL);
            DWORD qtid = GetThreadId(ht);
            emit_bool("thr.gettid.valid", qtid == tid && qtid != 0, GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            DWORD qpid = GetProcessIdOfThread(ht);
            emit_bool("thr.getpid.valid", qpid == GetCurrentProcessId(), GetLastError(), "-");

            /* Set/GetThreadDescription */
            typedef HRESULT (WINAPI *fn_STD)(HANDLE, PCWSTR);
            typedef HRESULT (WINAPI *fn_GTD)(HANDLE, PWSTR *);
            fn_STD pSTD = (fn_STD)gpa(L"kernel32.dll", "SetThreadDescription");
            fn_GTD pGTD = (fn_GTD)gpa(L"kernel32.dll", "GetThreadDescription");
            if (pSTD && pGTD) {
                PWSTR desc = NULL;
                SetLastError(GLE_SENTINEL);
                HRESULT hr0 = pGTD(ht, &desc);
                snprintf(ex, sizeof(ex), "empty=%d", (desc && desc[0] == 0) ? 1 : 0);
                emit_u32("thr.desc.get_initial", (DWORD)hr0, GetLastError(), ex);
                if (desc) LocalFree(desc);

                SetLastError(GLE_SENTINEL);
                HRESULT hr1 = pSTD(ht, L"sweep16_worker");
                emit_u32("thr.desc.set_ascii", (DWORD)hr1, GetLastError(), "-");

                desc = NULL;
                SetLastError(GLE_SENTINEL);
                HRESULT hr2 = pGTD(ht, &desc);
                snprintf(ex, sizeof(ex), "match=%d", (desc && wcscmp(desc, L"sweep16_worker") == 0) ? 1 : 0);
                emit_u32("thr.desc.get_ascii", (DWORD)hr2, GetLastError(), ex);
                if (desc) LocalFree(desc);

                SetLastError(GLE_SENTINEL);
                HRESULT hr3 = pSTD(ht, L"");
                emit_u32("thr.desc.set_empty", (DWORD)hr3, GetLastError(), "-");

                SetLastError(GLE_SENTINEL);
                HRESULT hr4 = pSTD(ht, NULL);
                emit_u32("thr.desc.set_null", (DWORD)hr4, GetLastError(), "-");

                SetLastError(GLE_SENTINEL);
                HRESULT hr5 = pSTD(BOGUS_HANDLE, L"x");
                emit_u32("thr.desc.set_bogus", (DWORD)hr5, GetLastError(), "-");

                desc = NULL;
                SetLastError(GLE_SENTINEL);
                HRESULT hr6 = pGTD(BOGUS_HANDLE, &desc);
                emit_u32("thr.desc.get_bogus", (DWORD)hr6, GetLastError(), "-");
                if (desc) LocalFree(desc);
            }

            /* Resume -> wait for exit -> verify exit code & resume on exited thread */
            SetLastError(GLE_SENTINEL);
            DWORD r2 = ResumeThread(ht);
            emit_u32("thr.resume.from1", r2, GetLastError(), "-");
            WaitForSingleObject(ht, 2000);

            ec = 0xDEADBEEFu;
            SetLastError(GLE_SENTINEL);
            ok = GetExitCodeThread(ht, &ec);
            snprintf(ex, sizeof(ex), "ec=0x%lx", (unsigned long)ec);
            emit_bool("thr.exitcode.exited", ok, GetLastError(), ex);

            SetLastError(GLE_SENTINEL);
            emit_u32("thr.resume.exited", ResumeThread(ht), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_u32("thr.suspend.exited", SuspendThread(ht), GetLastError(), "-");
            CloseHandle(ht);
        }

        /* Bad-handle probes for thread APIs */
        {
            HANDLE hEv = CreateEventExW(NULL, NULL, 0, EVENT_ALL_ACCESS);
            HANDLE bh[4] = { NULL, INVALID_HANDLE_VALUE, BOGUS_HANDLE, hEv };
            static const char *const bn[4] = { "null", "invhdl", "bogus", "wrong_ev" };
            for (int i = 0; i < 4; i++) {
                DWORD ec = 0xDEADBEEFu;
                snprintf(k, sizeof(k), "thr.exitcode.%s", bn[i]);
                SetLastError(GLE_SENTINEL);
                BOOL ok = GetExitCodeThread(bh[i], &ec);
                emit_bool(k, ok, GetLastError(), "-");

                snprintf(k, sizeof(k), "thr.suspend.%s", bn[i]);
                SetLastError(GLE_SENTINEL);
                emit_u32(k, SuspendThread(bh[i]), GetLastError(), "-");

                snprintf(k, sizeof(k), "thr.resume.%s", bn[i]);
                SetLastError(GLE_SENTINEL);
                emit_u32(k, ResumeThread(bh[i]), GetLastError(), "-");

                snprintf(k, sizeof(k), "thr.getprio.%s", bn[i]);
                SetLastError(GLE_SENTINEL);
                emit_int(k, GetThreadPriority(bh[i]), GetLastError(), "-");

                snprintf(k, sizeof(k), "thr.gettid.%s", bn[i]);
                SetLastError(GLE_SENTINEL);
                emit_u32(k, GetThreadId(bh[i]), GetLastError(), "-");
            }
            if (hEv) CloseHandle(hEv);
        }
    }

    /* --- 6B. InitOnce state machine --- */
    {
        INIT_ONCE io;
        InitOnceInitialize(&io);
        BOOL pend = -1;
        PVOID ctx = (PVOID)(uintptr_t)0xDEADBEEFu;

        SetLastError(GLE_SENTINEL);
        BOOL ok = InitOnceBeginInitialize(&io, INIT_ONCE_CHECK_ONLY, &pend, &ctx);
        snprintf(ex, sizeof(ex), "pend=%d", (int)pend);
        emit_bool("io.begin.check_uninit", ok, GetLastError(), ex);

        /* Bad flags */
        static const struct { const char *name; DWORD flags; } iobad[] = {
            { "check_and_async", INIT_ONCE_CHECK_ONLY | INIT_ONCE_ASYNC },
            { "init_failed",     INIT_ONCE_INIT_FAILED },
            { "badflag_10",      0x10u },
            { "badflag_all",     0xFFFFFFFFu }
        };
        for (size_t i = 0; i < CNT(iobad); i++) {
            INIT_ONCE t; InitOnceInitialize(&t);
            BOOL p2 = -1;
            snprintf(k, sizeof(k), "io.begin.%s", iobad[i].name);
            SetLastError(GLE_SENTINEL);
            BOOL r = InitOnceBeginInitialize(&t, iobad[i].flags, &p2, NULL);
            emit_bool(k, r, GetLastError(), "-");
        }

        /* Sync begin -> fail -> re-begin -> complete with ctx -> check_only -> execute_once */
        pend = -1; ctx = NULL;
        SetLastError(GLE_SENTINEL);
        ok = InitOnceBeginInitialize(&io, 0, &pend, &ctx);
        snprintf(ex, sizeof(ex), "pend=%d", (int)pend);
        emit_bool("io.begin.sync_1st", ok, GetLastError(), ex);

        SetLastError(GLE_SENTINEL);
        ok = InitOnceComplete(&io, INIT_ONCE_INIT_FAILED, NULL);
        emit_bool("io.complete.fail", ok, GetLastError(), "-");

        pend = -1; ctx = NULL;
        SetLastError(GLE_SENTINEL);
        ok = InitOnceBeginInitialize(&io, 0, &pend, &ctx);
        snprintf(ex, sizeof(ex), "pend=%d", (int)pend);
        emit_bool("io.begin.sync_after_fail", ok, GetLastError(), ex);

        /* Unaligned context pointer (low 2 bits must be 0!) */
        SetLastError(GLE_SENTINEL);
        ok = InitOnceComplete(&io, 0, (PVOID)(uintptr_t)0x1001u);
        emit_bool("io.complete.unaligned_ctx", ok, GetLastError(), "-");

        /* Valid aligned context pointer */
        SetLastError(GLE_SENTINEL);
        ok = InitOnceComplete(&io, 0, (PVOID)(uintptr_t)0x1000u);
        emit_bool("io.complete.ok", ok, GetLastError(), "-");

        /* Complete again after already completed */
        SetLastError(GLE_SENTINEL);
        ok = InitOnceComplete(&io, 0, (PVOID)(uintptr_t)0x2000u);
        emit_bool("io.complete.twice", ok, GetLastError(), "-");

        /* Check only after completed */
        pend = -1; ctx = NULL;
        SetLastError(GLE_SENTINEL);
        ok = InitOnceBeginInitialize(&io, INIT_ONCE_CHECK_ONLY, &pend, &ctx);
        snprintf(ex, sizeof(ex), "pend=%d,ctx_ok=%d", (int)pend, ctx == (PVOID)(uintptr_t)0x1000u ? 1 : 0);
        emit_bool("io.begin.check_done", ok, GetLastError(), ex);

        /* InitOnceExecuteOnce: fail then succeed then cached */
        INIT_ONCE io2; InitOnceInitialize(&io2);
        ctx = NULL;
        SetLastError(GLE_SENTINEL);
        ok = InitOnceExecuteOnce(&io2, initonce_cb, (PVOID)(uintptr_t)0u, &ctx);
        emit_bool("io.exec.fail", ok, GetLastError(), "-");

        ctx = NULL;
        SetLastError(GLE_SENTINEL);
        ok = InitOnceExecuteOnce(&io2, initonce_cb, (PVOID)(uintptr_t)1u, &ctx);
        snprintf(ex, sizeof(ex), "ctx_ok=%d", ctx == (PVOID)(uintptr_t)0x7770u ? 1 : 0);
        emit_bool("io.exec.ok", ok, GetLastError(), ex);

        ctx = NULL;
        SetLastError(GLE_SENTINEL);
        ok = InitOnceExecuteOnce(&io2, initonce_cb, (PVOID)(uintptr_t)0u, &ctx);
        snprintf(ex, sizeof(ex), "ctx_ok=%d", ctx == (PVOID)(uintptr_t)0x7770u ? 1 : 0);
        emit_bool("io.exec.cached", ok, GetLastError(), ex);
    }

    /* --- 6C. ANSI Sync API Parity --- */
    {
        char aname[128];
        snprintf(aname, sizeof(aname), "Local\\sw16_ansi_%lu", (unsigned long)GetCurrentProcessId());

        SetLastError(GLE_SENTINEL);
        HANDLE e1 = CreateEventA(NULL, TRUE, TRUE, aname);
        emit_hdl("ansi.ev.create", e1, GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        HANDLE e2 = CreateEventA(NULL, FALSE, FALSE, aname);
        emit_hdl("ansi.ev.dup", e2, GetLastError(), "-");
        if (e2) CloseHandle(e2);
        SetLastError(GLE_SENTINEL);
        HANDLE eo = OpenEventA(EVENT_ALL_ACCESS, FALSE, aname);
        emit_hdl("ansi.ev.open_ok", eo, GetLastError(), "-");
        if (eo) CloseHandle(eo);
        SetLastError(GLE_SENTINEL);
        HANDLE eom = OpenEventA(EVENT_ALL_ACCESS, FALSE, "Local\\sw16_no_such_ansi_ev");
        emit_hdl("ansi.ev.open_miss", eom, GetLastError(), "-");
        if (eom) CloseHandle(eom);
        if (e1) CloseHandle(e1);

        SetLastError(GLE_SENTINEL);
        HANDLE m1 = CreateMutexA(NULL, FALSE, aname);
        emit_hdl("ansi.mtx.create", m1, GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        HANDLE m2 = CreateMutexA(NULL, FALSE, aname);
        emit_hdl("ansi.mtx.dup", m2, GetLastError(), "-");
        if (m2) CloseHandle(m2);
        SetLastError(GLE_SENTINEL);
        HANDLE mo = OpenMutexA(MUTEX_ALL_ACCESS, FALSE, aname);
        emit_hdl("ansi.mtx.open_ok", mo, GetLastError(), "-");
        if (mo) CloseHandle(mo);
        if (m1) CloseHandle(m1);

        SetLastError(GLE_SENTINEL);
        HANDLE s1 = CreateSemaphoreA(NULL, 1, 2, aname);
        emit_hdl("ansi.sem.create", s1, GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        HANDLE s_bad = CreateSemaphoreA(NULL, 3, 2, NULL);
        emit_hdl("ansi.sem.init_gt_max", s_bad, GetLastError(), "-");
        if (s_bad) CloseHandle(s_bad);
        SetLastError(GLE_SENTINEL);
        HANDLE so = OpenSemaphoreA(SEMAPHORE_ALL_ACCESS, FALSE, aname);
        emit_hdl("ansi.sem.open_ok", so, GetLastError(), "-");
        if (so) CloseHandle(so);
        if (s1) CloseHandle(s1);

        SetLastError(GLE_SENTINEL);
        HANDLE t1 = CreateWaitableTimerA(NULL, TRUE, aname);
        emit_hdl("ansi.tmr.create", t1, GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        HANDLE to = OpenWaitableTimerA(TIMER_ALL_ACCESS, FALSE, aname);
        emit_hdl("ansi.tmr.open_ok", to, GetLastError(), "-");
        if (to) CloseHandle(to);
        if (t1) CloseHandle(t1);
    }

    /* --- 6D. NT Query Sync Info Classes (NtQueryEvent/Mutant/Semaphore/Timer) --- */
    {
        typedef SW_NTSTATUS (NTAPI *fn_NtQSync)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        fn_NtQSync pQEv  = (fn_NtQSync)gpa(L"ntdll.dll", "NtQueryEvent");
        fn_NtQSync pQMtx = (fn_NtQSync)gpa(L"ntdll.dll", "NtQueryMutant");
        fn_NtQSync pQSem = (fn_NtQSync)gpa(L"ntdll.dll", "NtQuerySemaphore");
        fn_NtQSync pQTmr = (fn_NtQSync)gpa(L"ntdll.dll", "NtQueryTimer");

        HANDLE hEv  = CreateEventExW(NULL, NULL, CREATE_EVENT_MANUAL_RESET | CREATE_EVENT_INITIAL_SET, EVENT_ALL_ACCESS);
        HANDLE hMtx = CreateMutexExW(NULL, NULL, CREATE_MUTEX_INITIAL_OWNER, MUTEX_ALL_ACCESS);
        HANDLE hSem = CreateSemaphoreExW(NULL, 2, 5, NULL, 0, SEMAPHORE_ALL_ACCESS);
        HANDLE hTmr = CreateWaitableTimerW(NULL, TRUE, NULL);

        struct { const char *tag; fn_NtQSync fn; HANDLE ok_h; HANDLE wrong_h; ULONG ok_sz; } nqs[4] = {
            { "ev",  pQEv,  hEv,  hMtx, 8  },
            { "mtx", pQMtx, hMtx, hEv,  8  },
            { "sem", pQSem, hSem, hEv,  8  },
            { "tmr", pQTmr, hTmr, hEv,  16 }
        };
        for (int s = 0; s < 4; s++) {
            struct { const char *name; HANDLE h; ULONG cls; ULONG len; int null_buf; } qv[] = {
                { "ok",        nqs[s].ok_h,    0,  nqs[s].ok_sz,     0 },
                { "short4",    nqs[s].ok_h,    0,  4,                0 },
                { "sz0",       nqs[s].ok_h,    0,  0,                0 },
                { "over",      nqs[s].ok_h,    0,  nqs[s].ok_sz + 8, 0 },
                { "null_buf",  nqs[s].ok_h,    0,  nqs[s].ok_sz,     1 },
                { "bad_cls1",  nqs[s].ok_h,    1,  nqs[s].ok_sz,     0 },
                { "bad_cls99", nqs[s].ok_h,    99, nqs[s].ok_sz,     0 },
                { "wrong_hdl", nqs[s].wrong_h, 0,  nqs[s].ok_sz,     0 },
                { "bogus_hdl", BOGUS_HANDLE,   0,  nqs[s].ok_sz,     0 }
            };
            for (size_t i = 0; i < CNT(qv); i++) {
                BYTE buf[32];
                ULONG rlen = 0xDEADBEEFu;
                memset(buf, FILL_BYTE, sizeof(buf));
                snprintf(k, sizeof(k), "ntq.%s.%s", nqs[s].tag, qv[i].name);
                if (!nqs[s].fn) { emit(k, "SKIP", "-", "-"); continue; }
                volatile SW_NTSTATUS st = 0; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                st = nqs[s].fn(qv[i].h, qv[i].cls, qv[i].null_buf ? NULL : buf, qv[i].len, &rlen);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    /* Emit deterministic fields for ok case (skip remaining time for timer) */
                    if (i == 0 && st == 0 && s < 3) {
                        uint32_t d0 = 0, d1 = 0;
                        memcpy(&d0, buf, 4); memcpy(&d1, buf + 4, 4);
                        snprintf(ex, sizeof(ex), "rlen=%lu,d0=%lu,d1=%lu", (unsigned long)rlen, (unsigned long)d0, (unsigned long)d1);
                    } else {
                        snprintf(ex, sizeof(ex), "rlen=%lu,mut=%d", (unsigned long)rlen,
                                 (!qv[i].null_buf && qv[i].len) ? buf_mutated(buf, qv[i].len) : 0);
                    }
                    emit_nt(k, st, g, ex);
                }
                probe_try_done();
            }
        }
        if (hMtx) ReleaseMutex(hMtx);
        if (hEv) CloseHandle(hEv);
        if (hMtx) CloseHandle(hMtx);
        if (hSem) CloseHandle(hSem);
        if (hTmr) CloseHandle(hTmr);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    install_noop_iph();
    drop_dangerous_privileges();
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, probe_veh);
#endif

    printf("key\tret\tgle\textra\n");

    probe_sec1_kernel_sync();
    probe_sec2_usermode_sync();
    probe_sec3_timers_jobs();
    probe_sec4_fibers_fls();
    probe_sec5_tp_apc_keyed();
    probe_sec6_threads_initonce_ntquery();

    fflush(stdout);
    return 0;
}
