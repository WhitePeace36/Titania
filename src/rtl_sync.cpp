/*
 * ntdll's names and NTSTATUS forms of the synchronisation primitives (tests/sync.c):
 *
 *   RtlRunOnce*                    INIT_ONCE as RTL_RUN_ONCE (STATUS_PENDING = "initialise now")
 *   RtlInitializeCriticalSection*  NTSTATUS forms; ReinitializeCriticalSection
 *   RtlFls*                        NTSTATUS forms of FlsAlloc/Free/GetValue/SetValue
 *   RTL_RWLOCK                     RtlInitializeResource, RtlAcquireResourceExclusive/Shared,
 *                                  RtlReleaseResource, RtlConvertSharedToExclusive/ExclusiveToShared,
 *                                  RtlDeleteResource, RtlDumpResource (Windows' layout and rules:
 *                                  shared holders may re-enter, the exclusive owner may take it
 *                                  shared or exclusive again)
 *   barriers                       RtlInitBarrier/RtlBarrier/RtlDeleteBarrier and kernel32's
 *                                  Initialize/Enter/DeleteSynchronizationBarrier: the last thread
 *                                  to arrive releases a phase and gets TRUE
 *   clocks                         RtlQueryPerformanceCounter/Frequency, RtlGetSystemTimePrecise,
 *                                  RtlQueryUnbiasedInterruptTime
 */
#include "titania.h"
#include "nt_due.h"
#include <errno.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <time.h>
#include <unistd.h>

#define TT_AI inline __attribute__((always_inline))
#define TT_NOSP __attribute__((no_stack_protector))

extern "C" {
WINAPI BOOL tt_sync_init_once_begin(void *once, DWORD flags, BOOL *pending, void **ctx);
WINAPI BOOL tt_sync_init_once_complete(void *once, DWORD flags, void *ctx);
WINAPI BOOL tt_sync_init_once_execute(void *once, void *fn, void *param, void **ctx);
WINAPI void tt_sync_init_cs(void *cs);
WINAPI BOOL tt_sync_init_cs_ex(void *cs, DWORD spin, DWORD flags);
WINAPI void tt_sync_delete_cs(void *cs);
WINAPI void tt_sync_enter_cs(void *cs);
WINAPI void tt_sync_leave_cs(void *cs);
WINAPI DWORD tt_sync_fls_alloc(void *cb);
WINAPI BOOL tt_sync_fls_free(DWORD i);
WINAPI void *tt_sync_fls_get(DWORD i);
WINAPI BOOL tt_sync_fls_set(DWORD i, void *v);
WINAPI HANDLE tt_sync_create_sem(void *sa, LONG init, LONG max, const WCHAR *name);
WINAPI BOOL tt_sync_release_sem(HANDLE h, LONG n, LONG *prev);
}

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_TIMEOUT = 0x102, ST_PENDING = 0x103, ST_UNSUCCESSFUL = (NTSTATUS)0xC0000001,
    ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D, ST_NO_MEMORY = (NTSTATUS)0xC0000017, ST_NOT_OWNER = (NTSTATUS)0xC0000046;

struct KeepLastError { DWORD e; KeepLastError() : e(tt_get_last_error()) {} ~KeepLastError() { tt_set_last_error(e); } };

uint64_t realtime_100ns(void) { struct timespec t; clock_gettime(CLOCK_REALTIME, &t); return (uint64_t)t.tv_sec * 10000000 + (uint64_t)t.tv_nsec / 100 + 116444736000000000ULL; }
inline DWORD my_tid(void) { return (DWORD)*(ULONG_PTR *)(tt_teb() + TEB_ClientId + sizeof(ULONG_PTR)); }

} // namespace

/* ================================================================== run once */

static WINAPI __attribute__((noinline, cold)) NTSTATUS rtl_run_once_begin_slow(void *once, ULONG flags, void **ctx)
{
    KeepLastError keep;
    if (!once || (flags & ~3u)) return ST_INVALID_PARAMETER;
    BOOL pending = FALSE;
    if (!tt_sync_init_once_begin(once, flags, &pending, ctx))
        return tt_get_last_error() == ERROR_INVALID_PARAMETER ? ST_INVALID_PARAMETER : ST_UNSUCCESSFUL;
    return pending ? ST_PENDING : ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlRunOnceBeginInitialize(void *once, ULONG flags, void **ctx)
{
    if (__builtin_expect(!(flags & ~3u) && (flags & 3u) != 3u && once != nullptr, 1)) {
        uintptr_t v = __atomic_load_n((uintptr_t *)once, __ATOMIC_ACQUIRE);
        if (__builtin_expect((v & 3) == 2, 1)) {
            if (ctx) *ctx = (void *)(v & ~(uintptr_t)3);
            return ST_SUCCESS;
        }
    }
    return rtl_run_once_begin_slow(once, flags, ctx);
}
static WINAPI TT_NOSP NTSTATUS tt_RtlRunOnceComplete(void *once, ULONG flags, void *ctx)
{
    KeepLastError keep;
    if (flags & ~6u) return ST_INVALID_PARAMETER;
    if (tt_sync_init_once_complete(once, flags, ctx)) return ST_SUCCESS;
    return tt_get_last_error() == ERROR_INVALID_PARAMETER ? ST_INVALID_PARAMETER : ST_UNSUCCESSFUL;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlRunOnceExecuteOnce(void *once, void *fn, void *param, void **ctx)
{
    KeepLastError keep;
    return tt_sync_init_once_execute(once, fn, param, ctx) ? ST_SUCCESS : ST_UNSUCCESSFUL;
}

/* ================================================================== critical sections */

static WINAPI TT_NOSP NTSTATUS tt_RtlInitializeCriticalSectionEx(void *cs, ULONG spin, ULONG flags)
{
    KeepLastError keep;
    return tt_sync_init_cs_ex(cs, spin, flags) ? ST_SUCCESS : ST_INVALID_PARAMETER;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlInitializeCriticalSectionAndSpinCount(void *cs, ULONG spin) { return tt_RtlInitializeCriticalSectionEx(cs, spin, 0); }
static WINAPI TT_NOSP void tt_ReinitializeCriticalSection(void *cs) { tt_sync_init_cs(cs); }

/* ================================================================== fiber local storage */

static WINAPI TT_NOSP NTSTATUS tt_RtlFlsAlloc(void *callback, ULONG *index)
{
    KeepLastError keep;
    if (!index) return ST_INVALID_PARAMETER;
    DWORD i = tt_sync_fls_alloc(callback);
    if (i == 0xFFFFFFFF) return ST_NO_MEMORY;
    *index = i;
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlFlsFree(ULONG index)
{
    KeepLastError keep;
    return tt_sync_fls_free(index) ? ST_SUCCESS : ST_INVALID_PARAMETER;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlFlsGetValue(ULONG index, void **value)
{
    KeepLastError keep;
    if (!value) return ST_INVALID_PARAMETER;
    tt_set_last_error(0);
    void *v = tt_sync_fls_get(index);
    if (!v && tt_get_last_error()) return ST_INVALID_PARAMETER;
    *value = v;
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlFlsSetValue(ULONG index, void *value)
{
    KeepLastError keep;
    return tt_sync_fls_set(index, value) ? ST_SUCCESS : ST_INVALID_PARAMETER;
}

/* ================================================================== RTL_RWLOCK */

namespace {
struct CRITICAL_SECTION { void *DebugInfo; LONG LockCount, RecursionCount; HANDLE OwningThread, LockSemaphore; ULONG_PTR SpinCount; };
struct RWLOCK {
    CRITICAL_SECTION rtlCS;
    HANDLE hSharedReleaseSemaphore;
    UINT uSharedWaiters;
    HANDLE hExclusiveReleaseSemaphore;
    UINT uExclusiveWaiters;
    INT iNumberActive;                 /* > 0: shared holders; < 0: -(exclusive recursion) */
    HANDLE hOwningThreadId;
    DWORD dwTimeoutBoost;
    void *DebugInfo;
};
TT_AI void cs_enter(CRITICAL_SECTION *cs) { tt_sync_enter_cs(cs); }
TT_AI void cs_leave(CRITICAL_SECTION *cs) { tt_sync_leave_cs(cs); }
TT_COLD_FN static uintptr_t cold_wait_sem(uintptr_t h, uintptr_t) { tt_wait_single((HANDLE)h, INFINITE, false); return 0; }
}

static WINAPI TT_NOSP void tt_RtlInitializeResource(RWLOCK *r)
{
    if (!r) return;
    KeepLastError keep;
    tt_sync_init_cs(&r->rtlCS);
    r->hSharedReleaseSemaphore = tt_sync_create_sem(NULL, 0, 0xFFFF, NULL);
    r->hExclusiveReleaseSemaphore = tt_sync_create_sem(NULL, 0, 0xFFFF, NULL);
    r->uSharedWaiters = r->uExclusiveWaiters = 0;
    r->iNumberActive = 0;
    r->hOwningThreadId = 0;
    r->dwTimeoutBoost = 0;
    r->DebugInfo = NULL;
}
static WINAPI void tt_RtlDeleteResource(RWLOCK *r)
{
    if (!r) return;
    cs_enter(&r->rtlCS);
    if (r->hSharedReleaseSemaphore) tt_handle_close(r->hSharedReleaseSemaphore);
    if (r->hExclusiveReleaseSemaphore) tt_handle_close(r->hExclusiveReleaseSemaphore);
    r->hSharedReleaseSemaphore = r->hExclusiveReleaseSemaphore = NULL;
    r->iNumberActive = 0; r->hOwningThreadId = 0;
    cs_leave(&r->rtlCS);
    tt_sync_delete_cs(&r->rtlCS);
}
/* wait: block until it is ours; FALSE without waiting when it is busy */
static WINAPI TT_NOSP BOOLEAN tt_RtlAcquireResourceExclusive(RWLOCK *r, BOOLEAN wait)
{
    if (!r) return FALSE;
    HANDLE me = (HANDLE)(ULONG_PTR)my_tid();
    for (;;) {
        cs_enter(&r->rtlCS);
        if (r->iNumberActive == 0) { r->iNumberActive = -1; r->hOwningThreadId = me; cs_leave(&r->rtlCS); return TRUE; }
        if (r->iNumberActive < 0 && r->hOwningThreadId == me) { r->iNumberActive--; cs_leave(&r->rtlCS); return TRUE; }
        if (!wait) { cs_leave(&r->rtlCS); return FALSE; }
        r->uExclusiveWaiters++;
        cs_leave(&r->rtlCS);
        TT_COLD_CALL(cold_wait_sem, r->hExclusiveReleaseSemaphore, 0);
    }
}
static WINAPI TT_NOSP BOOLEAN tt_RtlAcquireResourceShared(RWLOCK *r, BOOLEAN wait)
{
    if (!r) return FALSE;
    HANDLE me = (HANDLE)(ULONG_PTR)my_tid();
    for (;;) {
        cs_enter(&r->rtlCS);
        if (r->iNumberActive < 0) {
            if (r->hOwningThreadId == me) { r->iNumberActive--; cs_leave(&r->rtlCS); return TRUE; }   /* the exclusive owner re-enters */
        } else if (!r->uExclusiveWaiters || r->iNumberActive > 0) {   /* waiting writers hold back new readers only when idle */
            r->iNumberActive++; cs_leave(&r->rtlCS); return TRUE;
        }
        if (!wait) { cs_leave(&r->rtlCS); return FALSE; }
        r->uSharedWaiters++;
        cs_leave(&r->rtlCS);
        TT_COLD_CALL(cold_wait_sem, r->hSharedReleaseSemaphore, 0);
    }
}
static WINAPI TT_NOSP void tt_RtlReleaseResource(RWLOCK *r)
{
    if (!r) return;
    KeepLastError keep;
    cs_enter(&r->rtlCS);
    if (r->iNumberActive > 0) r->iNumberActive--;
    else if (r->iNumberActive < 0) { if (++r->iNumberActive == 0) r->hOwningThreadId = 0; }
    if (r->iNumberActive == 0) {   /* a writer first, else all readers */
        if (r->uExclusiveWaiters) { r->uExclusiveWaiters--; tt_sync_release_sem(r->hExclusiveReleaseSemaphore, 1, NULL); }
        else if (r->uSharedWaiters) { UINT n = r->uSharedWaiters; r->uSharedWaiters = 0; tt_sync_release_sem(r->hSharedReleaseSemaphore, (LONG)n, NULL); }
    }
    cs_leave(&r->rtlCS);
}
/* the only shared holder becomes the exclusive owner; with other holders it gives its share up and
 * waits for exclusive ownership like any writer */
static WINAPI TT_NOSP void tt_RtlConvertSharedToExclusive(RWLOCK *r)
{
    if (!r) return;
    cs_enter(&r->rtlCS);
    if (r->iNumberActive == 1) { r->iNumberActive = -1; r->hOwningThreadId = (HANDLE)(ULONG_PTR)my_tid(); cs_leave(&r->rtlCS); return; }
    if (r->iNumberActive > 1) r->iNumberActive--;
    cs_leave(&r->rtlCS);
    tt_RtlAcquireResourceExclusive(r, TRUE);
}
static WINAPI TT_NOSP void tt_RtlConvertExclusiveToShared(RWLOCK *r)
{
    if (!r) return;
    KeepLastError keep;
    cs_enter(&r->rtlCS);
    if (r->iNumberActive == -1) {
        r->iNumberActive = 1; r->hOwningThreadId = 0;
        if (r->uSharedWaiters) { UINT n = r->uSharedWaiters; r->uSharedWaiters = 0; tt_sync_release_sem(r->hSharedReleaseSemaphore, (LONG)n, NULL); }
    }
    cs_leave(&r->rtlCS);
}
static WINAPI void tt_RtlDumpResource(RWLOCK *r)
{
    if (r) tt_log("RTL_RWLOCK %p: active %d, owner %p, shared waiters %u, exclusive waiters %u\n", (void *)r, r->iNumberActive,
                  r->hOwningThreadId, r->uSharedWaiters, r->uExclusiveWaiters);
}

/* ================================================================== barriers */

namespace {
/* SYNCHRONIZATION_BARRIER / RTL_BARRIER: { DWORD Reserved1 (left in this phase), Reserved2 (total);
 * ULONG_PTR Reserved3[2] (phase futex, threads inside); DWORD Reserved4 (spin count), Reserved5 } */
struct BARRIER { DWORD left, total; ULONG_PTR phase, inside; DWORD spin, deleted; };
constexpr DWORD SPIN_ONLY = 1, BLOCK_ONLY = 2, NO_DELETE = 4;
constexpr uint32_t PHASE_SLEEPER = 1u, PHASE_STEP = 2u;
constexpr uint32_t INSIDE_DELETE_WAIT = 0x80000000u;
static WINAPI __attribute__((noinline, cold)) void ms_futex_wait(uint32_t *w, uint32_t v)
{
    syscall(SYS_futex, w, FUTEX_WAIT_PRIVATE, v, NULL, NULL, 0);
}
static WINAPI __attribute__((noinline, cold)) void ms_futex_wake_all(uint32_t *w)
{
    syscall(SYS_futex, w, FUTEX_WAKE_PRIVATE, INT32_MAX, NULL, NULL, 0);
}
static WINAPI TT_AI BOOL barrier_enter(BARRIER *b, DWORD flags)
{
    uint32_t *phase = (uint32_t *)&b->phase, *inside = (uint32_t *)&b->inside;
    bool counted = !(flags & NO_DELETE);   /* DeleteSynchronizationBarrier waits for these to leave */
    if (counted) __atomic_add_fetch(inside, 1, __ATOMIC_ACQ_REL);
    uint32_t mine = __atomic_load_n(phase, __ATOMIC_ACQUIRE) & ~PHASE_SLEEPER;
    BOOL last = FALSE;
    if (__atomic_sub_fetch(&b->left, 1, __ATOMIC_ACQ_REL) == 0) {   /* the last one: the next phase starts */
        __atomic_store_n(&b->left, b->total, __ATOMIC_RELAXED);
        uint32_t prev = __atomic_exchange_n(phase, mine + PHASE_STEP, __ATOMIC_ACQ_REL);
        if (__builtin_expect(prev & PHASE_SLEEPER, 0)) ms_futex_wake_all(phase);
        last = TRUE;
    } else if ((flags & SPIN_ONLY) && !(flags & BLOCK_ONLY)) {
        while ((__atomic_load_n(phase, __ATOMIC_ACQUIRE) & ~PHASE_SLEEPER) == mine) __builtin_ia32_pause();
    } else {
        DWORD spin = (flags & BLOCK_ONLY) ? 0 : b->spin;
        for (DWORD i = 0; i < spin; i++) {
            if ((__atomic_load_n(phase, __ATOMIC_ACQUIRE) & ~PHASE_SLEEPER) != mine) goto done;
            __builtin_ia32_pause();
        }
        for (;;) {
            uint32_t cur = __atomic_load_n(phase, __ATOMIC_ACQUIRE);
            if ((cur & ~PHASE_SLEEPER) != mine) break;
            if (!(cur & PHASE_SLEEPER)) {
                uint32_t exp = mine;
                if (!__atomic_compare_exchange_n(phase, &exp, mine | PHASE_SLEEPER, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                    continue;
            }
            ms_futex_wait(phase, mine | PHASE_SLEEPER);
        }
    }
done:
    if (counted) {
        uint32_t rem = __atomic_sub_fetch(inside, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(rem == INSIDE_DELETE_WAIT, 0)) ms_futex_wake_all(inside);
    }
    return last;
}
}

static WINAPI NTSTATUS tt_RtlInitBarrier(BARRIER *b, LONG count, LONG spin)
{
    if (!b || count <= 0 || spin < -1) return ST_INVALID_PARAMETER;
    b->left = b->total = (DWORD)count;
    b->phase = 0; b->inside = 0;
    b->spin = spin == -1 ? 2000 : (DWORD)spin;   /* -1: the system default */
    b->deleted = 0;
    return ST_SUCCESS;
}
static WINAPI TT_NOSP BOOLEAN tt_RtlBarrier(BARRIER *b, ULONG flags) { return (BOOLEAN)barrier_enter(b, flags); }
/* returns once no thread is inside any more (threads that entered with NO_DELETE are not waited for) */
static WINAPI TT_NOSP void tt_RtlDeleteBarrier(BARRIER *b)
{
    if (!b) return;
    uint32_t *inside = (uint32_t *)&b->inside;
    uint32_t n = __atomic_or_fetch(inside, INSIDE_DELETE_WAIT, __ATOMIC_ACQ_REL);
    while ((n & ~INSIDE_DELETE_WAIT) != 0) {
        ms_futex_wait(inside, n);
        n = __atomic_load_n(inside, __ATOMIC_ACQUIRE);
    }
    b->deleted = 1;
}
static WINAPI BOOL tt_InitializeSynchronizationBarrier(BARRIER *b, LONG count, LONG spin)
{
    if (tt_RtlInitBarrier(b, count, spin)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_EnterSynchronizationBarrier(BARRIER *b, DWORD flags) { return barrier_enter(b, flags); }
static WINAPI TT_NOSP BOOL tt_DeleteSynchronizationBarrier(BARRIER *b) { tt_RtlDeleteBarrier(b); return TRUE; }

/* ================================================================== clocks */

static WINAPI __attribute__((noinline, cold)) ULONGLONG ms_unbiased_100ns_rtl(void) { return tt_unbiased_100ns(); }
static WINAPI __attribute__((noinline, cold)) uint64_t ms_realtime_100ns_rtl(void) { return realtime_100ns(); }
static WINAPI __attribute__((noinline, cold)) uint64_t ms_qpc_100ns_rtl_slow(void) { return tt_boottime_100ns(); }
static __thread uint64_t rtl_qpc_thread_floor;
static TT_AI uint64_t rtl_qpc_fast_100ns(void)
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
    v = ms_qpc_100ns_rtl_slow();
#ifdef __x86_64__
clamp:
#endif
    uint64_t prev = rtl_qpc_thread_floor;
    if (__builtin_expect(v < prev, 0)) v = prev;
    else rtl_qpc_thread_floor = v;
    return v;
}
static WINAPI TT_NOSP BOOLEAN tt_RtlQueryPerformanceCounter(LONGLONG *c) { if (__builtin_expect(!c, 0)) return FALSE; *c = (LONGLONG)rtl_qpc_fast_100ns(); return TRUE; }
static WINAPI TT_NOSP BOOLEAN tt_RtlQueryPerformanceFrequency(LONGLONG *f) { if (f) *f = 10000000; return TRUE; }
static WINAPI TT_NOSP LONGLONG tt_RtlGetSystemTimePrecise(void) { return (LONGLONG)ms_realtime_100ns_rtl(); }
static WINAPI TT_NOSP BOOLEAN tt_RtlQueryUnbiasedInterruptTime(ULONGLONG *t)
{
    if (!t) return FALSE;
    *t = tt_kuser_mapped ? tt_kuser_unbiased_time() : ms_unbiased_100ns_rtl();   /* kernel32's QueryUnbiasedInterruptTime */
    return TRUE;
}

TT_EXPORTS("ntdll", rtl_sync,
    TT_X(RtlRunOnceBeginInitialize), TT_X(RtlRunOnceComplete), TT_X(RtlRunOnceExecuteOnce),
    TT_X(RtlInitializeCriticalSectionEx),
    TT_X(RtlInitializeCriticalSectionAndSpinCount), TT_X(RtlFlsAlloc), TT_X(RtlFlsFree), TT_X(RtlFlsGetValue), TT_X(RtlFlsSetValue),
    TT_X(RtlInitializeResource), TT_X(RtlDeleteResource), TT_X(RtlAcquireResourceExclusive), TT_X(RtlAcquireResourceShared),
    TT_X(RtlReleaseResource), TT_X(RtlConvertSharedToExclusive), TT_X(RtlConvertExclusiveToShared), TT_X(RtlDumpResource),
    TT_X(RtlInitBarrier), TT_X(RtlBarrier), TT_X(RtlDeleteBarrier),
    TT_X(RtlQueryPerformanceCounter), TT_X(RtlQueryPerformanceFrequency), TT_X(RtlGetSystemTimePrecise), TT_X(RtlQueryUnbiasedInterruptTime))
TT_EXPORTS("kernel32", rtl_sync_k32, TT_X(ReinitializeCriticalSection), TT_X(InitializeSynchronizationBarrier),
    TT_X(EnterSynchronizationBarrier), TT_X(DeleteSynchronizationBarrier))
