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
 *   clocks                         RtlGetSystemTimePrecise, RtlQueryUnbiasedInterruptTime
 */
#include "titania.h"
#include "util/keep_last_error.h"
#include "frame_trace.h"
#include "util/filetime.h"
#include "util/clock_sync.h"
#include "util/leaf.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/unwind_undo.h"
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
#if TT_64
WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall6_ms(long nr, long a1, long a2, long a3, long a4, long a5, long a6);
#endif
}

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_TIMEOUT = 0x102, ST_PENDING = 0x103, ST_UNSUCCESSFUL = (NTSTATUS)0xC0000001,
    ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005, ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D,
    ST_NO_MEMORY = (NTSTATUS)0xC0000017, ST_NOT_OWNER = (NTSTATUS)0xC0000046;

using tt::KeepLastError;

uint64_t realtime_100ns(void) { return tt_now_ft100(); }
inline DWORD my_tid(void) { return (DWORD)*(ULONG_PTR *)(tt_teb() + TEB_ClientId + sizeof(ULONG_PTR)); }

} // namespace

/* ================================================================== run once */

static constexpr NTSTATUS ST_INVALID_PARAMETER_2 = (NTSTATUS)0xC00000F0u;
static constexpr NTSTATUS ST_INVALID_PARAMETER_3 = (NTSTATUS)0xC00000F1u;

static WINAPI __attribute__((noinline, cold)) NTSTATUS rtl_run_once_begin_slow(void *once, ULONG flags, void **ctx)
{
    KeepLastError keep;
    if (!once) return ST_INVALID_PARAMETER;
    if ((flags & ~3u) || (flags & 3u) == 3u) return ST_INVALID_PARAMETER_2;
    tt::GuestScratch<BOOL> pending;
    if (!pending) return ST_NO_MEMORY;
    *pending.get() = FALSE;
    void *out_ctx = nullptr;
    tt::UnwindUndo pending_undo(pending.heap ? (void *)pending.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    BOOL ok = tt_sync_init_once_begin(once, flags, pending.get(), ctx ? &out_ctx : nullptr);
    pending_undo.end();
    if (!ok)
        return tt_get_last_error() == ERROR_INVALID_PARAMETER ? ST_INVALID_PARAMETER_2 : ST_UNSUCCESSFUL;
    if (!*pending.get() && ctx && !tt_poke(ctx, out_ctx))
        return ST_ACCESS_VIOLATION;
    return *pending.get() ? ST_PENDING : ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlRunOnceBeginInitialize(void *once, ULONG flags, void **ctx)
{
    if (__builtin_expect(!(flags & ~3u) && (flags & 3u) != 3u && once != nullptr, 1)) {
        void *raw_v = nullptr;
        if (__builtin_expect(!tt_peek_ptr(once, &raw_v), 0))
            return ST_ACCESS_VIOLATION;
        uintptr_t v = (uintptr_t)raw_v;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__builtin_expect((v & 3) == 2, 1)) {
            if (ctx && __builtin_expect(!tt_poke(ctx, (void *)(v & ~(uintptr_t)3)), 0))
                return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
    }
    return rtl_run_once_begin_slow(once, flags, ctx);
}
static WINAPI TT_NOSP NTSTATUS tt_RtlRunOnceComplete(void *once, ULONG flags, void *ctx)
{
    KeepLastError keep;
    if (!once) return ST_INVALID_PARAMETER;
    if ((flags & ~6u) || (flags & 6u) == 6u) return ST_INVALID_PARAMETER_2;
    if (((uintptr_t)ctx & 3) || ((flags & 4u) && ctx)) return ST_INVALID_PARAMETER_3;
    if (tt_sync_init_once_complete(once, flags, ctx)) return ST_SUCCESS;
    return tt_get_last_error() == ERROR_INVALID_PARAMETER ? ST_INVALID_PARAMETER_2 : ST_UNSUCCESSFUL;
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
static WINAPI TT_NOSP NTSTATUS tt_RtlInitializeCriticalSectionAndSpinCount(void *cs, ULONG spin) { return tt_RtlInitializeCriticalSectionEx(cs, spin & 0x00FFFFFFu, 0); }
static WINAPI TT_NOSP void tt_ReinitializeCriticalSection(void *cs) { tt_sync_init_cs(cs); }

/* ================================================================== fiber local storage */

static WINAPI TT_NOSP NTSTATUS tt_RtlFlsAlloc(void *callback, ULONG *index)
{
    KeepLastError keep;
    if (!index) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_obj(index)) return ST_ACCESS_VIOLATION;
    DWORD i = tt_sync_fls_alloc(callback);
    if (i == 0xFFFFFFFF) return ST_NO_MEMORY;
    if (!tt_poke(index, (ULONG)i)) {
        tt_sync_fls_free(i);
        return ST_ACCESS_VIOLATION;
    }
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
    if (!tt_poke(value, v)) return ST_ACCESS_VIOLATION;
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
TT_COLD_FN static uintptr_t cold_wait_sem(uintptr_t h, uintptr_t) { return (uintptr_t)tt_wait_single((HANDLE)h, INFINITE, false); }
TT_COLD_FN static uintptr_t cold_close_handle(uintptr_t h, uintptr_t) { tt_handle_close((HANDLE)h); return 0; }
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
static WINAPI TT_NOSP void tt_RtlDeleteResource(RWLOCK *r)
{
    if (!r) return;
    cs_enter(&r->rtlCS);
    HANDLE hs = r->hSharedReleaseSemaphore;
    HANDLE he = r->hExclusiveReleaseSemaphore;
    r->hSharedReleaseSemaphore = r->hExclusiveReleaseSemaphore = NULL;
    r->iNumberActive = 0; r->hOwningThreadId = 0;
    cs_leave(&r->rtlCS);
    if (hs) TT_COLD_CALL(cold_close_handle, hs, 0);
    if (he) TT_COLD_CALL(cold_close_handle, he, 0);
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
        HANDLE sem = r->hExclusiveReleaseSemaphore;
        if (!sem) { cs_leave(&r->rtlCS); return FALSE; }
        r->uExclusiveWaiters++;
        cs_leave(&r->rtlCS);
        if (__builtin_expect(TT_COLD_CALL(cold_wait_sem, sem, 0) != 0, 0)) {
            cs_enter(&r->rtlCS);
            if (r->uExclusiveWaiters) r->uExclusiveWaiters--;
            cs_leave(&r->rtlCS);
            return FALSE;
        }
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
        HANDLE sem = r->hSharedReleaseSemaphore;
        if (!sem) { cs_leave(&r->rtlCS); return FALSE; }
        r->uSharedWaiters++;
        cs_leave(&r->rtlCS);
        if (__builtin_expect(TT_COLD_CALL(cold_wait_sem, sem, 0) != 0, 0)) {
            cs_enter(&r->rtlCS);
            if (r->uSharedWaiters) r->uSharedWaiters--;
            cs_leave(&r->rtlCS);
            return FALSE;
        }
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
        if (r->uExclusiveWaiters) { r->uExclusiveWaiters--; if (r->hExclusiveReleaseSemaphore) tt_sync_release_sem(r->hExclusiveReleaseSemaphore, 1, NULL); }
        else if (r->uSharedWaiters) { UINT n = r->uSharedWaiters; r->uSharedWaiters = 0; if (r->hSharedReleaseSemaphore) tt_sync_release_sem(r->hSharedReleaseSemaphore, (LONG)n, NULL); }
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
        if (r->uSharedWaiters) { UINT n = r->uSharedWaiters; r->uSharedWaiters = 0; if (r->hSharedReleaseSemaphore) tt_sync_release_sem(r->hSharedReleaseSemaphore, (LONG)n, NULL); }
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
/* SYNCHRONIZATION_BARRIER / RTL_BARRIER: { DWORD Reserved1..2 -> packed 64-bit state (low32=phase futex, high32=left);
 * ULONG_PTR Reserved3[2] (threads inside, total); DWORD Reserved4 (spin count), Reserved5 (deleted) } */
struct BARRIER { uint64_t state; ULONG_PTR inside, total; DWORD spin, deleted; };
static_assert(sizeof(BARRIER) == (sizeof(void *) == 8 ? 32 : 24), "BARRIER ABI size");
constexpr DWORD SPIN_ONLY = 1, BLOCK_ONLY = 2, NO_DELETE = 4, RTL_WAIT_ON_DELETE = 0x10000;
constexpr uint32_t PHASE_SLEEPER = 1u, PHASE_STEP = 2u;
constexpr uint32_t INSIDE_DELETE_WAIT = 0x80000000u;
static WINAPI __attribute__((noinline, cold)) void ms_futex_wait(uint32_t *w, uint32_t v)
{
    tt_wait_syscall(SYS_futex, w, FUTEX_WAIT_PRIVATE, v, NULL, NULL, 0);
}
#if TT_64
static WINAPI __attribute__((noinline, cold)) void ms_futex_wake_all_trace(uint32_t *w)
{
    tt_wake_syscall(SYS_futex, w, FUTEX_WAKE_PRIVATE, INT32_MAX, NULL, NULL, 0);
}
#endif
static WINAPI TT_NOSP __attribute__((noinline, cold)) void ms_futex_wake_all(uint32_t *w)
{
#if TT_64
    if (__builtin_expect(tt_frame_trace != 0, 0)) { ms_futex_wake_all_trace(w); return; }
    tt_host_syscall6_ms(SYS_futex, (long)(uintptr_t)w, FUTEX_WAKE_PRIVATE, INT32_MAX, 0, 0, 0);
#else
    tt_wake_syscall(SYS_futex, w, FUTEX_WAKE_PRIVATE, INT32_MAX, NULL, NULL, 0);
#endif
}
#if !TT_64
/* i386: Windows aligns a barrier to 4 only, so state may straddle a cache line, where lock cmpxchg8b is a split
 * lock (SIGBUS under split_lock_detect=fatal) and a 64-bit load tears. Such a barrier claims its slot under a lock;
 * the phase stays a 32-bit futex word, updated atomically, in both layouts. */
static uint32_t unaligned_barrier_lock;
static inline __attribute__((always_inline)) int barrier_cas_u32(uint32_t *p, uint32_t *exp, uint32_t des)
{
    unsigned char eq;
    __asm__ goto(
        "1: lock cmpxchgl %3, (%2)\n\t"
        "sete %1\n"
        ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
        : "+a"(*exp), "=qm"(eq) : "r"(p), "r"(des) : "memory", "cc" : fault);
    return eq ? 1 : 0;
fault:
    return -1;
}
static WINAPI __attribute__((noinline, cold)) BOOL barrier_claim_locked(BARRIER *b, uint32_t total, uint32_t *mine)
{
    uint32_t *phase = (uint32_t *)&b->state, *left = phase + 1;
    for (;;) {
        /* Probe first and last bytes of b->state writable (atomic no-op OR) outside tt_nosuspend + unaligned_barrier_lock
         * so RO/NOACCESS/PAGE_GUARD raises the exact guest SEH fault (incl. STATUS_GUARD_PAGE_VIOLATION) without wedging. */
        __atomic_fetch_or((uint8_t *)&b->state, 0, __ATOMIC_RELAXED);
        __atomic_fetch_or((uint8_t *)&b->state + sizeof(b->state) - 1, 0, __ATOMIC_RELAXED);
        tt_nosuspend_enter();
        while (__atomic_exchange_n(&unaligned_barrier_lock, 1u, __ATOMIC_ACQUIRE))
            while (__atomic_load_n(&unaligned_barrier_lock, __ATOMIC_RELAXED)) __builtin_ia32_pause();
        uint32_t l = 0, p = 0;
        bool ok = tt_peek_u32(left, &l) && tt_peek_u32(phase, &p);
        BOOL last = FALSE;
        if (ok) {
            last = l == 1;
            if (last) {
                ok = tt_poke(left, total);
                if (ok) {
                    /* (waiters only set PHASE_SLEEPER meanwhile) */
                    for (;;) {
                        int r = barrier_cas_u32(phase, &p, (p & ~PHASE_SLEEPER) + PHASE_STEP);
                        if (r == 1) break;
                        if (r < 0) { (void)tt_poke(left, 1u); ok = false; break; }
                    }
                }
            } else {
                ok = tt_poke(left, l - 1);
                if (ok) *mine = p & ~PHASE_SLEEPER;
            }
        }
        __atomic_store_n(&unaligned_barrier_lock, 0u, __ATOMIC_RELEASE);
        tt_nosuspend_leave();
        if (!ok) continue;
        if (last && (p & PHASE_SLEEPER)) ms_futex_wake_all(phase);
        return last;
    }
}
#endif
/* Probe a page-straddling BARRIER before incrementing b->inside so a PAGE_GUARD / RO / NOACCESS fault
 * unwound via VEH never leaks b->inside and deadlocks RtlDeleteBarrier. */
static WINAPI __attribute__((noinline, cold)) void barrier_probe_straddle(BARRIER *b)
{
    __atomic_fetch_or((uint8_t *)&b->state, 0, __ATOMIC_RELAXED);
    __atomic_fetch_or((uint8_t *)&b->state + sizeof(b->state) - 1, 0, __ATOMIC_RELAXED);
    (void)*(const volatile uint8_t *)((const uint8_t *)b + sizeof(BARRIER) - 1);
}
static __thread unsigned barrier_spin_misses, barrier_spin_skips;
static WINAPI __attribute__((noinline, cold)) void ms_barrier_wait(uint32_t *phase, uint32_t mine, DWORD raw_spin)
{
    if (raw_spin > 0) {
        int base = tt_wait_spin_budget();
        int cap = 0;
        if (base > 0) {
            if (barrier_spin_misses >= 3u) {
                if (++barrier_spin_skips >= 16u) { barrier_spin_skips = 0; cap = (base + 3) >> 2; }
            } else {
                barrier_spin_skips = 0;
                cap = barrier_spin_misses == 2u ? ((base + 3) >> 2)
                    : barrier_spin_misses == 1u ? ((base + 1) >> 1) : base;
            }
        }
        DWORD spin = cap > 0 ? (raw_spin < (DWORD)cap ? raw_spin : (DWORD)cap) : 0u;
        if (spin > 0) {
            for (DWORD i = 0; i < spin; i++) {
                uint32_t p = __atomic_load_n(phase, __ATOMIC_ACQUIRE);
                if ((p & ~PHASE_SLEEPER) != mine) {
                    if (barrier_spin_misses) barrier_spin_misses--;
                    return;
                }
                if (p & PHASE_SLEEPER) break;
                __builtin_ia32_pause();
            }
            if (barrier_spin_misses < 3u) barrier_spin_misses++;
        }
    }
    for (;;) {
        uint32_t p = __atomic_load_n(phase, __ATOMIC_ACQUIRE);
        if ((p & ~PHASE_SLEEPER) != mine) break;
        if (!(p & PHASE_SLEEPER)) {
            if (!__atomic_compare_exchange_n(phase, &p, p | PHASE_SLEEPER, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                continue;
        }
        ms_futex_wait(phase, mine | PHASE_SLEEPER);
    }
}
static WINAPI TT_AI BOOL barrier_enter(BARRIER *b, DWORD flags)
{
    uint32_t *phase = (uint32_t *)&b->state, *inside = (uint32_t *)&b->inside;
    bool counted = (flags & RTL_WAIT_ON_DELETE) != 0;   /* RtlDeleteBarrier waits for threads that entered with 0x10000 */
    if (counted) {
        if (__builtin_expect(((uintptr_t)b & 4095u) > 4096u - sizeof(BARRIER), 0))
            barrier_probe_straddle(b);
        __atomic_add_fetch(inside, 1, __ATOMIC_ACQ_REL);
    }
    uint32_t total = (uint32_t)b->total;
    uint32_t mine = 0;
    BOOL last = FALSE;
#if !TT_64
    if (__builtin_expect((uintptr_t)b & 7, 0)) last = barrier_claim_locked(b, total, &mine);
    else
#endif
    {
        uint64_t cur = __atomic_load_n(&b->state, __ATOMIC_ACQUIRE);
        /* Atomically claim a slot in the current phase, or advance that exact phase and reload left = total. */
        for (;;) {
            uint32_t p = (uint32_t)cur;
            uint32_t l = (uint32_t)(cur >> 32);
            if (l == 1) {
                uint64_t next = ((uint64_t)total << 32) | ((p & ~PHASE_SLEEPER) + PHASE_STEP);
                if (__atomic_compare_exchange_n(&b->state, &cur, next, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                    if (__builtin_expect(p & PHASE_SLEEPER, 0)) ms_futex_wake_all(phase);
                    last = TRUE;
                    break;
                }
            } else {
                uint64_t next = ((uint64_t)(l - 1) << 32) | p;
                if (__atomic_compare_exchange_n(&b->state, &cur, next, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                    mine = p & ~PHASE_SLEEPER;
                    break;
                }
            }
        }
    }
    if (!last) {
        if ((flags & SPIN_ONLY) && !(flags & BLOCK_ONLY)) {
            while ((__atomic_load_n(phase, __ATOMIC_ACQUIRE) & ~PHASE_SLEEPER) == mine) __builtin_ia32_pause();
        } else {
            ms_barrier_wait(phase, mine, (flags & BLOCK_ONLY) ? 0u : b->spin);
        }
    }
    if (counted) {
        uint32_t rem = __atomic_sub_fetch(inside, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(rem == INSIDE_DELETE_WAIT, 0)) ms_futex_wake_all(inside);
    }
    return last;
}
}

/* ntdll takes any count and spin count (Windows 10 1607+): only a NULL barrier is invalid. A count below 1 gives a
 * barrier no thread completes. */
static WINAPI NTSTATUS tt_RtlInitBarrier(BARRIER *b, LONG count, LONG spin)
{
    TT_LEAF();
    if (!b) return ST_INVALID_PARAMETER;
    b->state = (uint64_t)(uint32_t)count << 32;
    b->inside = 0; b->total = (DWORD)count;
    b->spin = spin < 0 ? 2000 : (DWORD)spin;   /* negative: the system default */
    b->deleted = 0;
    return ST_SUCCESS;
}
/* (a NULL barrier: FALSE, as Windows; bug: a write through NULL in the runtime) */
static WINAPI TT_NOSP BOOLEAN tt_RtlBarrier(BARRIER *b, ULONG flags) { return __builtin_expect(!b, 0) ? FALSE : (BOOLEAN)barrier_enter(b, flags); }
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
    TT_LEAF();
    if (count <= 0 || spin < -1 || tt_RtlInitBarrier(b, count, spin)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
static WINAPI TT_NOSP BOOL tt_EnterSynchronizationBarrier(BARRIER *b, DWORD flags)
{
    /* Windows raises STATUS_INVALID_PARAMETER (RtlRaiseStatus) for an unknown flag */
    if (__builtin_expect(flags & ~(SPIN_ONLY | BLOCK_ONLY | NO_DELETE), 0))
        tt_RaiseException(0xC000000D, 1 /* EXCEPTION_NONCONTINUABLE */, 0, NULL);
    ULONG rtl_flags = (flags & (SPIN_ONLY | BLOCK_ONLY)) | ((flags & NO_DELETE) ? 0u : RTL_WAIT_ON_DELETE);
    return tt_RtlBarrier(b, rtl_flags);
}
static WINAPI TT_NOSP BOOL tt_DeleteSynchronizationBarrier(BARRIER *b) { tt_RtlDeleteBarrier(b); return TRUE; }

/* ================================================================== clocks */

static WINAPI __attribute__((noinline, cold)) uint64_t ms_realtime_100ns_rtl(void) { return realtime_100ns(); }
static WINAPI TT_NOSP LONGLONG tt_RtlGetSystemTimePrecise(void) { return (LONGLONG)ms_realtime_100ns_rtl(); }
static WINAPI __attribute__((noinline, cold)) BOOL unbiased_null_err(void)
{
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}
/* BOOL: kernelbase forwards QueryUnbiasedInterruptTime here, and its callers look at all of eax */
static WINAPI TT_NOSP BOOL tt_RtlQueryUnbiasedInterruptTime(ULONGLONG *t)
{
    if (__builtin_expect(!t, 0)) return unbiased_null_err();
    *t = tt_kuser_unbiased_time();   /* kernel32's QueryUnbiasedInterruptTime */
    return TRUE;
}

TT_EXPORTS("ntdll", rtl_sync,
    TT_X(RtlRunOnceBeginInitialize), TT_X(RtlRunOnceComplete), TT_X(RtlRunOnceExecuteOnce),
    TT_X(RtlInitializeCriticalSectionEx),
    TT_X(RtlInitializeCriticalSectionAndSpinCount), TT_X(RtlFlsAlloc), TT_X(RtlFlsFree), TT_X(RtlFlsGetValue), TT_X(RtlFlsSetValue),
    TT_X(RtlInitializeResource), TT_X(RtlDeleteResource), TT_X(RtlAcquireResourceExclusive), TT_X(RtlAcquireResourceShared),
    TT_X(RtlReleaseResource), TT_X(RtlConvertSharedToExclusive), TT_X(RtlConvertExclusiveToShared), TT_X(RtlDumpResource),
    TT_X(RtlInitBarrier), TT_X(RtlBarrier), TT_X(RtlDeleteBarrier),
    TT_X(RtlGetSystemTimePrecise), TT_X(RtlQueryUnbiasedInterruptTime))
TT_EXPORTS("kernel32", rtl_sync_k32, TT_X(ReinitializeCriticalSection), TT_X(InitializeSynchronizationBarrier),
    TT_X(EnterSynchronizationBarrier), TT_X(DeleteSynchronizationBarrier))
