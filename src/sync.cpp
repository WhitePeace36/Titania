/*
 * Handles, kernel objects and synchronization.
 *
 * Kernel objects (events, mutexes, semaphores, threads, processes) have per-object locks and
 * per-thread futex wake words; signallers hand objects to waiters directly, and
 * WaitForMultipleObjects (any/all) is exact (see "object locks and waits" below and
 * docs/arch/sync.md). User-mode primitives (CRITICAL_SECTION, SRWLOCK,
 * CONDITION_VARIABLE, WaitOnAddress, InitOnce) are plain futex code on the caller's memory, as
 * on Windows.
 */
#include "stack_room.h"
#include "titania.h"
#include "util/nested_suspend.h"
#include "custom_kinds.h"
static_assert(tt_custom_kind_unique_check(TT_CK_TOOLHELP), "TT_OBJ_CUSTOM kind tags must be unique");
#include "frame_trace.h"
#include "nt_io.h"
#include "console_session.h"
#include "util/muldiv64.h"
#include "util/apc_hold.h"
#include "util/filetime.h"
#include "util/count_lock.h"
#include "util/leaf.h"
#include "util/parked_stop.h"
#include "util/apc_due.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/sa_copy.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/code_ptr.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/handle_rights.h"
#include "util/io_threads.h"
#include "util/named_object.h"
#include "util/wine_frame.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/retire_drain.h"
#include "util/keep_errno.h"
#include "util/io_closed.h"
#include "util/counting_bloom.h"
#include <stddef.h>
#include <sys/stat.h>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include "nt_due.h"
#include "thread_times.h"
#include <sys/resource.h>
#include "nt_hook_call.h"
#include "proclist.h"
#include "handle_table.h"
#include <unistd.h>
#include <limits.h>
#include <errno.h>
#include <time.h>
#include <sched.h>
#include <setjmp.h>


/* ------------------------------------------------------------------ handle table */

#define MAX_HANDLES TT_HANDLE_BLOCK   /* slots in the arrays here; those behind them: "more handles" below */
static constexpr uint32_t HSTRIPE_CNT = TT_HANDLE_STRIPES;
static constexpr uint32_t HSTRIPE_MASK = HSTRIPE_CNT - 1;
static constexpr uint32_t HSTRIPE_SLOTS = MAX_HANDLES / HSTRIPE_CNT;   /* 1024 slots per stripe */
static constexpr uint32_t HSTRIPE_CHUNK = 64;
static constexpr uint32_t HSTRIPE_CHUNK_SHIFT = 6;
static constexpr uint32_t HSTRIPE_CHUNK_MASK = HSTRIPE_CHUNK - 1;
static_assert(TT_HANDLE_BLOCK % (HSTRIPE_CNT * HSTRIPE_CHUNK) == 0, "HandleBlock must hold whole stripe rounds");
alignas(64) static tt_object *handles[MAX_HANDLES];
alignas(64) static uint8_t handle_flags[MAX_HANDLES];   /* low 2 bits: HANDLE_FLAG_INHERIT 1, HANDLE_FLAG_PROTECT_FROM_CLOSE 2; upper bits: internal per-slot flags (ws2_32) */
alignas(64) static DWORD handle_access[MAX_HANDLES];    /* granted access; 0: unrestricted (only sections track it) */
alignas(64) static uint16_t handle_free_ring[HSTRIPE_CNT][HSTRIPE_SLOTS];   /* per-stripe FIFO ring of closed indices < next_fresh */

static inline __attribute__((always_inline)) uint32_t hstripe_of(uint32_t idx)
{
    return (idx >> HSTRIPE_CHUNK_SHIFT) & HSTRIPE_MASK;
}
static inline __attribute__((always_inline)) uint32_t hstripe_first(uint32_t s)
{
    return s ? (s << HSTRIPE_CHUNK_SHIFT) : 1u;
}
static inline __attribute__((always_inline)) uint32_t hstripe_next(uint32_t idx)
{
    return ((idx + 1u) & HSTRIPE_CHUNK_MASK) ? (idx + 1u) : (idx + 1u + ((HSTRIPE_CNT - 1u) << HSTRIPE_CHUNK_SHIFT));
}

/* Forward declarations for zero-SysV-call WINAPI handle-table fast paths (defined below). */
static WINAPI __attribute__((noinline, cold)) int ms_futex_wait(uint32_t *a, uint32_t v, const struct timespec *t);
static WINAPI __attribute__((noinline, cold)) int ms_futex_wake(uint32_t *a, int n);
static WINAPI __attribute__((noinline, cold)) void ms_nosuspend_slow(void);
static WINAPI __attribute__((noinline)) void ms_object_destroy(tt_object *o);

/* 64-stripe handle allocator: each stripe s owns contiguous 64-slot chunks where ((i >> 6) & 63) == s
 * (skipping slot 0), giving each stripe exclusive cache lines in handles[], handle_access[], handle_flags[],
 * and HandleBlock while eliminating global handle_lock contention across concurrent threads. */
struct alignas(64) HandleStripe {
    uint32_t lock = 0;         /* bit 0 = locked, bits 1..31 = sleeper count (Waiter-Count futex lock) */
    uint32_t free_head = 0, free_tail = 0;
    uint32_t next_fresh = 0;   /* 0 => lazy-init to hstripe_first(s) */
    uint32_t high_water = 1;   /* max(next_fresh, max installed inherited idx + 1) in this stripe */
    uint32_t count = 0;        /* exact open handles in this stripe */
    /* the same for the slots behind the arrays: a list of closed ones < block_fresh (closed_tail: with a closed_head only) */
    uint32_t closed_head = 0, closed_tail = 0, block_fresh = 0;
    uint32_t inherit_count = 0; /* exact open inheritable handles in this stripe */
};
static HandleStripe g_hstripes[HSTRIPE_CNT];
static uint32_t g_hstripe_rr = 0;
static __thread uint32_t tls_hstripe_p1 = 0;
static tt_open_handles g_open_first[HSTRIPE_CNT];   /* until the process has registered */
static tt_open_handles *g_open = g_open_first;      /* the counts again, for other processes (proclist.cpp's page; changed under all stripe locks) */

static inline __attribute__((always_inline)) uint32_t my_hstripe(void)
{
    uint32_t p = tls_hstripe_p1;
    if (__builtin_expect(p == 0, 0)) {
        p = (__atomic_fetch_add(&g_hstripe_rr, 1u, __ATOMIC_RELAXED) & HSTRIPE_MASK) + 1u;
        tls_hstripe_p1 = p;
    }
    return p - 1u;
}
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
WINAPI TT_NOSP __attribute__((noinline, cold)) void tt_count_lock_acquire_slow(uint32_t *l, int max_spin);
static WINAPI __attribute__((noinline, cold)) void handle_lock_slow(uint32_t *l)
{
    tt_count_lock_acquire_slow(l, 64);
}
static inline __attribute__((always_inline)) void hstripe_lock(uint32_t s)
{
    tt_nosuspend_enter();
    uint32_t *l = &g_hstripes[s].lock, z = 0;
    if (__builtin_expect(!__atomic_compare_exchange_n(l, &z, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0))
        handle_lock_slow(l);
}
static inline __attribute__((always_inline)) void hstripe_unlock(uint32_t s)
{
    uint32_t *l = &g_hstripes[s].lock;
    if (__builtin_expect(__atomic_sub_fetch(l, 1u, __ATOMIC_RELEASE) != 0, 0))
        ms_futex_wake(l, 1);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(--tt_nosuspend == 0, 0)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) ms_nosuspend_slow();
    }
}
/* (bug: the shared count was one for all stripes, brought up to date by 16s: a process with few handles showed none of those
 * it opened later) */
static inline __attribute__((always_inline)) void stripe_count_add(HandleStripe &st, int32_t d)
{
    const uint32_t n = st.count + (uint32_t)d;
    __atomic_store_n(&st.count, n, __ATOMIC_RELAXED);
    __atomic_store_n(&g_open[&st - g_hstripes].n, n, __ATOMIC_RELAXED);
}
static inline __attribute__((always_inline)) void stripe_inherit_add(HandleStripe &st, int32_t d)
{
    __atomic_store_n(&st.inherit_count, st.inherit_count + (uint32_t)d, __ATOMIC_RELAXED);
}
static inline __attribute__((always_inline)) int stripe_pop_slot(uint32_t s)
{
    HandleStripe &st = g_hstripes[s];
    if (__builtin_expect(!st.next_fresh, 0)) st.next_fresh = hstripe_first(s);
    /* Reuse FIFO-quarantined closed slots once >64 have queued in this stripe so
     * short-lived handle churn stays in a few pages instead of faulting all 832 KiB
     * while preserving a 64-handle no-immediate-reuse quarantine window. */
    if (__builtin_expect(st.free_tail - st.free_head > 64u, 0))
        return (int)handle_free_ring[s][st.free_head++ & (HSTRIPE_SLOTS - 1)];
    while (st.next_fresh < MAX_HANDLES) {
        uint32_t cand = st.next_fresh;
        st.next_fresh = hstripe_next(cand);
        if (__builtin_expect(cand >= 0x1380u && cand < 0x1390u, 0)) continue;   /* reserved for user objects 0x4E00..0x4E3F */
        if (!handles[cand]) return (int)cand;
    }
    if (st.free_head != st.free_tail)
        return (int)handle_free_ring[s][st.free_head++ & (HSTRIPE_SLOTS - 1)];
    return 0;
}
/* ---- more handles: slots 65536 and up ----
 * Blocks of 65536 slots. The next one is made when all slots before it are taken, and it stays where it is until the process
 * ends, so a look-up needs no lock here either. Same stripes, same locks as the arrays above. A program that never has so
 * many handles pays nothing: all of this hangs on the branch that finds a value too large for the arrays. */
struct HandleBlock {
    tt_object *obj[TT_HANDLE_BLOCK];
    DWORD access[TT_HANDLE_BLOCK];
    uint32_t next[TT_HANDLE_BLOCK];   /* of a closed slot: the one of its stripe closed after it (0: none) */
    uint8_t flags[TT_HANDLE_BLOCK];
};
static HandleBlock *g_hblocks[TT_MAX_HANDLES / TT_HANDLE_BLOCK];   /* [0] stays NULL: the arrays */
static uint32_t g_hlimit = TT_HANDLE_BLOCK;                        /* new handles get slots below it */
struct HandleSlot { tt_object **obj; DWORD *access; uint8_t *flags; };
/* any slot, obj NULL: there is none (yet) */
static HandleSlot slot_at(uintptr_t i)
{
    if (i < MAX_HANDLES) return { &handles[i], &handle_access[i], &handle_flags[i] };
    HandleBlock *b = i < TT_MAX_HANDLES ? __atomic_load_n(&g_hblocks[i / TT_HANDLE_BLOCK], __ATOMIC_ACQUIRE) : nullptr;
    if (!b) return {};
    i %= TT_HANDLE_BLOCK;
    return { &b->obj[i], &b->access[i], &b->flags[i] };
}
static uint32_t &next_closed(uint32_t i) { return g_hblocks[i / TT_HANDLE_BLOCK]->next[i % TT_HANDLE_BLOCK]; }
static bool block_make(uint32_t b)
{
    if (__atomic_load_n(&g_hblocks[b], __ATOMIC_ACQUIRE)) return true;
    HandleBlock *n = nullptr, *none = nullptr;
    if (posix_memalign((void **)&n, 64, sizeof *n) != 0 || !n) return false;
    memset(n, 0, sizeof *n);
    if (!__atomic_compare_exchange_n(&g_hblocks[b], &none, n, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) free(n);   /* another thread's */
    return true;
}
/* every slot below limit was taken: one block more (true also when another thread did it). Test hook (TITANIA_TEST_HOOKS=1,
 * TT_TEST_HANDLE_BLOCKS=n): the table ends after n blocks, the arrays included */
static bool blocks_grow(uint32_t limit)
{
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static const uint32_t most = [] {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *n = getenv("TT_TEST_HANDLE_BLOCKS");
        return h && h[0] == '1' && n ? (uint32_t)atoi(n) * TT_HANDLE_BLOCK : TT_MAX_HANDLES;
    }();
    tt::SysvScopedLock l(lock);
    if (g_hlimit != limit) return true;
    if (limit >= most || !block_make(limit / TT_HANDLE_BLOCK)) return false;
    __atomic_store_n(&g_hlimit, limit + TT_HANDLE_BLOCK, __ATOMIC_RELEASE);
    return true;
}
/* a free slot of stripe s (locked) in the blocks, 0: none. Closed ones first: opening and closing touches no new memory */
static uint32_t block_pop_slot(uint32_t s, uint32_t limit)
{
    HandleStripe &st = g_hstripes[s];
    if (const uint32_t i = st.closed_head) { st.closed_head = next_closed(i); return i; }
    if (!st.block_fresh) st.block_fresh = TT_HANDLE_BLOCK + (s << HSTRIPE_CHUNK_SHIFT);
    while (st.block_fresh < limit) {
        const uint32_t i = st.block_fresh;
        st.block_fresh = hstripe_next(i);
        if (!*slot_at(i).obj) return i;   /* (an inherited handle can have it) */
    }
    return 0;
}
/* The hot calls look at this once and give a value behind the arrays, and a pseudo handle, to a second copy of themselves
 * (..._behind): in the first one the compiler then knows that it is an index of the arrays wherever that matters. */
#define BEHIND_ARRAYS(h) __builtin_expect((uintptr_t)(h) / 4 >= MAX_HANDLES, 0)
#define TT_BEHIND static __attribute__((noinline, cold)) WINAPI
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
/* the rights of an open handle there (0 for all others). It is called from the middle of hot functions: it saves every register
 * it uses, so that the compiler makes the same code around it as without it */
static WINAPI __attribute__((noinline, cold, no_caller_saved_registers, target("general-regs-only"))) DWORD block_access(uintptr_t v)
{
    const HandleBlock *b = v / 4 < TT_MAX_HANDLES ? __atomic_load_n(&g_hblocks[v / 4 / TT_HANDLE_BLOCK], __ATOMIC_ACQUIRE) : nullptr;
    const uint32_t i = v / 4 % TT_HANDLE_BLOCK;
    return b && __atomic_load_n(&b->obj[i], __ATOMIC_ACQUIRE) ? __atomic_load_n(&b->access[i], __ATOMIC_ACQUIRE) : 0;
}
/* the same for any handle */
static __attribute__((noinline, cold)) TT_NOSP DWORD access_behind(HANDLE h)
{
    const HandleSlot e = slot_at((uintptr_t)h / 4);
    return e.obj && __atomic_load_n(e.obj, __ATOMIC_ACQUIRE) ? __atomic_load_n(e.access, __ATOMIC_ACQUIRE) : 0;
}
template <uint8_t mask> static __attribute__((noinline, cold)) TT_NOSP uint8_t flags_behind(HANDLE h)
{
    const HandleSlot e = slot_at((uintptr_t)h / 4);
    if (!e.obj) return 0;
    tt_object *o = __atomic_load_n(e.obj, __ATOMIC_ACQUIRE);
    if (!o) return 0;
    uint8_t fl = (uint8_t)(__atomic_load_n(e.flags, __ATOMIC_ACQUIRE) & mask);
    return __atomic_load_n(e.obj, __ATOMIC_ACQUIRE) == o ? fl : (uint8_t)0;
}
void tt_handles_publish(tt_handle_table *t, tt_open_handles *open)
{
    static_assert(sizeof(HandleStripe) == 64 && sizeof(tt_object) <= 1024 && sizeof(tt_thread) < 65536 && TT_OBJ_FILE == 1 && TT_OBJ_CUSTOM == 13,
                  "what remote_handles (ntdll.cpp) reads; other type numbers need another PAGE_MAGIC (proclist.cpp)");
    *t = { (uintptr_t)handles, (uintptr_t)handle_flags, (uintptr_t)handle_access, (uintptr_t)g_hstripes,
           sizeof(void *), sizeof(tt_object), sizeof(HandleStripe), offsetof(HandleStripe, high_water),
           offsetof(tt_object, type), offsetof(tt_object, refs), offsetof(tt_object, handles), offsetof(tt_object, sh),
           offsetof(tt_object, u.custom.kind), offsetof(tt_object, u.custom.data), offsetof(tt_object, u.timer.is_ir_timer),
           offsetof(tt_object, u.file.fd), offsetof(tt_object, u.file.is_dir), offsetof(tt_object, u.process.pid),
           offsetof(tt_object, u.thread.t), offsetof(tt_object, u.thread.tid), offsetof(tt_shobj, id), offsetof(tt_thread, tid), {},
           (uintptr_t)g_hblocks, offsetof(HandleBlock, access), offsetof(HandleBlock, flags) };
    for (uint32_t s = 0; s < HSTRIPE_CNT; s++) { hstripe_lock(s); open[s].n = g_hstripes[s].count; }
    g_open = open;
    for (int s = (int)HSTRIPE_CNT - 1; s >= 0; s--) hstripe_unlock((uint32_t)s);
}
/* the rights a new handle gets: to a host process (proclist.h TT_SCOPE_HOST) never more than the query ones, however it comes about */
static inline DWORD grant(const tt_object *o, DWORD access)
{
    if (__builtin_expect(o->type != TT_OBJ_PROCESS || !o->u.process.host, 1)) return access;
    return ((access ? access : ~0u) & TT_HOST_PROCESS_RIGHTS) | TT_PROCESS_ACCESS_TRACKED;
}

/* Objects are type-stable: freed ones go to a free list and are reused as objects, never handed
 * back to malloc. tt_handle_get reads handle slots without a lock, so it can race with a close;
 * a stale pointer still points at a tt_object, whose reference count it only increments when
 * non-zero, and it re-checks the slot afterwards. */
struct alignas(64) FreeObjectsState {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    tt_object *head = nullptr;
};
static FreeObjectsState g_free_objs;
#define free_objects      (g_free_objs.head)
#define free_objects_lock (g_free_objs.lock)
/* Per-thread small cache of type-stable tt_object slots (flushed on overflow and thread exit):
 * eliminates global free_objects_lock contention on high-rate open/close workloads (registry, files). */
static constexpr uint32_t TLS_OBJ_CAP = 16;
static __thread tt_object *tls_free_objs = nullptr;
static __thread uint32_t tls_free_objs_n = 0;
static pthread_key_t tls_free_objs_key;
static pthread_once_t tls_free_objs_once = PTHREAD_ONCE_INIT;
static bool tls_free_objs_key_ready = false;
static void tls_multi_ref_flush(void);
static void tls_apc_flush(void);
static void tls_free_objs_flush(void)
{
    tls_multi_ref_flush();
    tls_apc_flush();
    if (!tls_free_objs) return;
    tt_object *head = tls_free_objs, *tail = head;
    while (*(tt_object **)&tail->name) tail = *(tt_object **)&tail->name;
    tls_free_objs = nullptr;
    tls_free_objs_n = 0;
    pthread_mutex_lock(&free_objects_lock);
    *(tt_object **)&tail->name = free_objects;
    free_objects = head;
    pthread_mutex_unlock(&free_objects_lock);
}
static void tls_free_objs_dtor(void *) { tls_free_objs_flush(); }
static void tls_free_objs_key_init(void)
{
    if (pthread_key_create(&tls_free_objs_key, tls_free_objs_dtor) == 0)
        __atomic_store_n(&tls_free_objs_key_ready, true, __ATOMIC_RELEASE);
}
static __attribute__((noinline, cold)) bool tls_free_objs_arm(void)
{
    pthread_once(&tls_free_objs_once, tls_free_objs_key_init);
    if (__atomic_load_n(&tls_free_objs_key_ready, __ATOMIC_ACQUIRE))
        return pthread_setspecific(tls_free_objs_key, (void *)1) == 0;
    return false;
}
static WINAPI __attribute__((noinline, cold)) tt_object *object_new_slow(int type)
{
    pthread_mutex_lock(&free_objects_lock);
    tt_object *o = free_objects;
    if (o) {
        tt_object *next = *(tt_object **)&o->name;
        tt_object *batch = next, *tail = nullptr;
        uint32_t taken = 0;
        while (next && taken < 7) {
            tail = next;
            next = *(tt_object **)&next->name;
            taken++;
        }
        free_objects = next;
        if (tail) {
            *(tt_object **)&tail->name = nullptr;
            tls_free_objs = batch;
            tls_free_objs_n = taken;
        }
    }
    pthread_mutex_unlock(&free_objects_lock);
    if (tls_free_objs_n) tls_free_objs_arm();
    if (o) {
        /* refs_handles stays 0 until the rest is clear: a racing tt_handle_get / tt_object_handle_pin never revives it early;
         * preserve life_seq (odd) across the clear before transitioning it odd -> even below. */
        memset((char *)o + offsetof(tt_object, name_released), 0, sizeof *o - offsetof(tt_object, name_released));
        o->type = type;
        __atomic_store_n(&o->life_seq, o->life_seq + 1u, __ATOMIC_RELEASE);   /* odd -> even: live with initialized type & u */
        __atomic_store_n(&o->refs_handles, 1ULL, __ATOMIC_RELEASE);
        return o;
    }
    /* cache-line aligned and padded: the lock and state of objects used by different threads
     * never share a line */
    size_t sz = (sizeof *o + 63) & ~(size_t)63;
    o = (tt_object *)aligned_alloc(64, sz);
    if (!o) return NULL;
    memset(o, 0, sz);
    o->type = type; o->refs = 1;
    return o;
}
WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns"))) tt_object *tt_object_new(int type)
{
    tt_object *o = tls_free_objs;
    if (__builtin_expect(!o, 0)) return object_new_slow(type);
    tls_free_objs = *(tt_object **)&o->name;
    tls_free_objs_n--;
    /* refs_handles stays 0 until the rest is clear: a racing tt_handle_get / tt_object_handle_pin never revives it early;
     * preserve life_seq (odd) across the clear before transitioning it odd -> even below. */
    static_assert(offsetof(tt_object, name_released) == 12 && (sizeof(tt_object) % 8) == 0,
                  "tt_object inline zero assumes name_released at +12 and 8-byte-multiple size");
    typedef uint32_t __attribute__((may_alias)) u32_ma;
    typedef uint64_t __attribute__((may_alias)) u64_ma;
    *(u32_ma *)((char *)o + 12) = 0;
    u64_ma *z = (u64_ma *)((char *)o + 16);
    for (size_t i = 0; i < (sizeof *o - 16) / 8; i++) z[i] = 0;
    o->type = type;
    __atomic_store_n(&o->life_seq, o->life_seq + 1u, __ATOMIC_RELEASE);   /* odd -> even: live with initialized type & u */
    __atomic_store_n(&o->refs_handles, 1ULL, __ATOMIC_RELEASE);
    return o;
}
static void object_recycle(tt_object *o)
{
    if (__builtin_expect(tls_free_objs_n < TLS_OBJ_CAP, 1)) {
        if (__builtin_expect(tls_free_objs_n == 0, 0)) tls_free_objs_arm();
        *(tt_object **)&o->name = tls_free_objs;
        tls_free_objs = o;
        tls_free_objs_n++;
        return;
    }
    /* Flush half the TLS cache (8 objects) + o in one batch lock acquisition. */
    tt_object *flush_head = o, *tail = o;
    for (uint32_t k = 0; k < 8 && tls_free_objs; k++) {
        tt_object *x = tls_free_objs;
        tls_free_objs = *(tt_object **)&x->name;
        tls_free_objs_n--;
        *(tt_object **)&tail->name = x;
        tail = x;
    }
    pthread_mutex_lock(&free_objects_lock);
    *(tt_object **)&tail->name = free_objects;
    free_objects = flush_head;
    pthread_mutex_unlock(&free_objects_lock);
}

static void named_unregister(tt_object *o);
/* Windows takes a name out of the namespace when the object's last handle closes, though references (a
 * thread waiting on it, a mapped view, a timer firing) keep the object: OpenX then fails and CreateX makes
 * a new object. Also the shared namespace hold (shobj.cpp) and a named section's hold. */
static void name_last_close(tt_object *o)
{
    if (__atomic_exchange_n(&o->name_released, true, __ATOMIC_ACQ_REL)) return;
    if (o->name) named_unregister(o);
    if (o->sh) tt_shobj_unname(o);
    if (o->type == TT_OBJ_MAPPING && o->u.mapping.held) tt_named_section_unhold(o->u.mapping.hold, o->u.mapping.slot, o->name);   /* file-backed */
    else if (o->type == TT_OBJ_MAPPING && o->u.mapping.fd >= 0 && o->name) { extern void tt_named_section_release(int fd, const char *name); tt_named_section_release(o->u.mapping.fd, o->name); }
}
static WINAPI __attribute__((noinline, cold)) void object_destroy(tt_object *o)
{
    __atomic_store_n(&o->life_seq, o->life_seq + 1u, __ATOMIC_RELEASE);   /* even -> odd: tearing down u.* */
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (o->name) named_unregister(o);
    extern void tt_file_object_destroy(tt_object *o);
    if (o->type == TT_OBJ_FILE || o->type == TT_OBJ_FIND || o->type == TT_OBJ_MAPPING) tt_file_object_destroy(o);
    if (o->type == TT_OBJ_CUSTOM && o->u.custom.destroy) o->u.custom.destroy(o->u.custom.data);
    if (o->type == TT_OBJ_PROCESS) tt_process_object_destroy(o);
    if (o->type == TT_OBJ_THREAD) { extern void tt_thread_object_destroy(tt_object *o); tt_thread_object_destroy(o); }
    if (o->type == TT_OBJ_IOCP) tt_iocp_destroy(o);
    if (o->type == TT_OBJ_TIMER) { extern void tt_timer_destroy(tt_object *o); tt_timer_destroy(o); }
    if (o->type == TT_OBJ_KEY) {
        extern void tt_reg_key_closed(tt_object *o);   /* registry.cpp */
        if (o->u.key.watched) tt_reg_key_closed(o);
        free(o->u.key.pend);
    }
    if (o->port) { tt_iocp_file_gone(o); tt_object_release(o->port); }
    else if (__atomic_load_n(&o->port_flags, __ATOMIC_RELAXED) & TT_PORT_RETIRED /* FileReplaceCompletionInformation took ports off it (iocp.cpp) */) tt_iocp_file_gone(o);
    if (o->sh) tt_shobj_destroy(o);
    extern void tt_object_sd_free(void *sd);
    if (o->sd) tt_object_sd_free(o->sd);
    free(o->name);
    object_recycle(o);
}

WINAPI TT_NOSP void tt_object_release(tt_object *o)
{
    if (o && __builtin_expect(__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0, 0)) object_destroy(o);
}

/* a reference unless the object is already being destroyed (refs 0): for objects found in a list their destroy
 * unlists them from (the memory is recycled, never freed, so the read is safe) */
bool tt_object_try_ref(tt_object *o)
{
    if (!o) return false;
    int r = __atomic_load_n(&o->refs, __ATOMIC_RELAXED);
    while (r > 0)
        if (__atomic_compare_exchange_n(&o->refs, &r, r + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return true;
    return false;
}

HANDLE tt_handle_alloc(tt_object *o) { return tt_handle_alloc_access(o, 0); }
static inline void handle_count_drop(tt_object *o);
/* this thread's stripe has no free slot in the arrays: the other stripes and the blocks, then a new block. The thread stays at
 * the stripe that had one, or each of its next handles would look through all of them again */
static __attribute__((noinline, cold)) HANDLE handle_alloc_elsewhere(tt_object *o, uint8_t flags, DWORD access, bool reserved)
{
    const uint32_t start = my_hstripe();
    for (;;) {
        const uint32_t limit = __atomic_load_n(&g_hlimit, __ATOMIC_ACQUIRE);
        for (uint32_t off = 0; off < HSTRIPE_CNT; off++) {
            const uint32_t s = (start + off) & HSTRIPE_MASK;
            hstripe_lock(s);
            uint32_t i = (uint32_t)stripe_pop_slot(s);
            if (!i) i = block_pop_slot(s, limit);
            if (i) {
                HandleStripe &st = g_hstripes[s];
                const HandleSlot e = slot_at(i);
                if (i + 1 > st.high_water) st.high_water = i + 1;
                __atomic_store_n(e.flags, flags, __ATOMIC_RELAXED);
                __atomic_store_n(e.access, grant(o, access), __ATOMIC_RELAXED);
                stripe_count_add(st, 1);
                if (flags & 1u) stripe_inherit_add(st, 1);
                if (!reserved) __atomic_add_fetch(&o->handles, 1, __ATOMIC_ACQ_REL);
                __atomic_store_n(e.obj, o, __ATOMIC_RELEASE);
                hstripe_unlock(s);
                tls_hstripe_p1 = s + 1;
                return (HANDLE)(uintptr_t)(i * 4);
            }
            hstripe_unlock(s);
        }
        if (!blocks_grow(limit)) break;
    }
    if (reserved) handle_count_drop(o);
    return NULL;
}
/* reserved: the handle is counted already (util/named_object.h; dropped again when no slot is free) */
static HANDLE handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access, bool reserved = false)
{
    uint32_t s = my_hstripe();
    hstripe_lock(s);
    int i = stripe_pop_slot(s);
    if (__builtin_expect(i != 0, 1)) {
        HandleStripe &st = g_hstripes[s];
        if ((uint32_t)i + 1 > st.high_water) st.high_water = (uint32_t)i + 1;
        __atomic_store_n(&handle_flags[i], flags, __ATOMIC_RELAXED);
        __atomic_store_n(&handle_access[i], grant(o, access), __ATOMIC_RELAXED);
        stripe_count_add(st, 1);
        if (flags & 1u) stripe_inherit_add(st, 1);
        if (!reserved) __atomic_add_fetch(&o->handles, 1, __ATOMIC_ACQ_REL);
        __atomic_store_n(&handles[i], o, __ATOMIC_RELEASE);
        hstripe_unlock(s);
        return (HANDLE)(uintptr_t)(i * 4);
    }
    hstripe_unlock(s);
    return handle_alloc_elsewhere(o, flags, access, reserved);
}
/* tt_handle_get and href of a value behind the arrays, or a pseudo handle */
static __attribute__((noinline, cold)) tt_object *href_behind_sysv(HANDLE h, int type)
{
    uintptr_t v = (uintptr_t)h;
    if (h == (HANDLE)(LONG_PTR)-2) {   /* current thread pseudo handle */
        tt_object *o = tt_current()->handle_obj;
        if (!o || (type && type != TT_OBJ_THREAD)) return NULL;
        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
        return o;
    }
    tt_object **const slot = slot_at(v / 4).obj;
    if (!slot) return NULL;
    for (;;) {
        tt_object *o = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
        if (!o) return NULL;
        int n = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
        do { if (n <= 0) break; } while (!__atomic_compare_exchange_n(&o->refs, &n, n + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
        if (n <= 0) return NULL;
        if (__atomic_load_n(slot, __ATOMIC_ACQUIRE) != o) { tt_object_release(o); continue; }
        if (type && o->type != type) { tt_object_release(o); return NULL; }
        return o;
    }
}
TT_BEHIND tt_object *href_behind(HANDLE h, int type) { return href_behind_sysv(h, type); }
HANDLE tt_handle_alloc_access(tt_object *o, DWORD access) { return handle_alloc_flags_access(o, 0, access); }
HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access) { return handle_alloc_flags_access(o, flags, access); }
HANDLE tt_handle_alloc_counted(tt_object *o, DWORD access, bool inherit, bool counted) { return handle_alloc_flags_access(o, inherit ? 1 : 0, access, counted); }

WINAPI TT_NOSP tt_object *tt_handle_get(HANDLE h, int type)
{
    uintptr_t v = (uintptr_t)h;
    /* The low two bits of a handle value are tag bits the kernel ignores: h, h|1, h|2 and h|3 name the same
     * handle in every call (programs keep flags there, as GetQueuedCompletionStatus documents for hEvent).
     * Bug: a handle with a tag bit set was invalid. The pseudo handles (-1, -2, ...) index far outside the table. */
    if (BEHIND_ARRAYS(h)) return href_behind(h, type);
    /* lock-free: every wait, signal and I/O call looks a handle up, from every thread */
    for (;;) {
        tt_object *o = __atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE);
        if (!o) return NULL;
        int n = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
        do { if (n <= 0) break; } while (!__atomic_compare_exchange_n(&o->refs, &n, n + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
        if (n <= 0) return NULL;   /* being destroyed: its handle is already closed */
        if (__atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE) != o) { tt_object_release(o); continue; }   /* closed (and maybe reused) meanwhile */
        if (type && o->type != type) { tt_object_release(o); return NULL; }
        return o;
    }
}

/* User object handles (0x4E00..0x4E3F and 0x4E000000..0x4FFFFFFF, user32_misc.cpp): window stations & desktops */
static inline bool is_user_object_handle_val(uintptr_t v)
{
    return (v - 0x4E00u < 64u) || (v >= 0x4E000000u && v < 0x50000000u);
}
extern NTSTATUS tt_user_object_close_handle(HANDLE h);
extern NTSTATUS tt_user_object_close_handle_force(HANDLE h);
extern bool tt_user_object_dup_handle(pid_t spid, HANDLE src, pid_t tpid, HANDLE *dst, DWORD access, BOOL inherit, DWORD opts, pid_t *dead_pid_out);
extern bool tt_user_object_get_flags(HANDLE h, DWORD *flags_out);
extern bool tt_user_object_set_flags(HANDLE h, uint8_t mask, uint8_t value);

static WINAPI __attribute__((noinline, cold)) NTSTATUS ms_user_object_close_handle(HANDLE h, bool force_unprotect)
{
    return force_unprotect ? tt_user_object_close_handle_force(h) : tt_user_object_close_handle(h);
}
static WINAPI __attribute__((noinline, cold)) void ms_handle_last_close_cleanup(tt_object *o);
static WINAPI __attribute__((noinline, cold)) void ms_handle_count_drop_named(tt_object *o)
{
    handle_count_drop(o);
}
static WINAPI __attribute__((noinline, cold)) void ms_handle_unpin(tt_object *o)
{
    tt_object_handle_unpin(o);
}
/* handle_close_impl for a value behind the arrays */
static WINAPI __attribute__((noinline, cold)) NTSTATUS block_close(uintptr_t v, tt_object *expect, bool force_unprotect)
{
    const uintptr_t i = v / 4;
    const HandleSlot e = slot_at(i);
    if (!e.obj) {
        if (!expect && v >= 0x4E000000u && v < 0x50000000u)
            return force_unprotect ? tt_user_object_close_handle_force((HANDLE)v) : tt_user_object_close_handle((HANDLE)v);
        return (NTSTATUS)0xC0000008;
    }
    const uint32_t idx = (uint32_t)i, s = hstripe_of(idx);
    hstripe_lock(s);
    tt_object *o = *e.obj;
    NTSTATUS st = !o || (expect && o != expect) ? (NTSTATUS)0xC0000008 : (*e.flags & 2) && !force_unprotect ? (NTSTATUS)0xC0000235 : 0;
    if (!st) {
        HandleStripe &hs = g_hstripes[s];
        const uint8_t fl = *e.flags;
        __atomic_store_n(e.obj, (tt_object *)NULL, __ATOMIC_RELEASE);
        stripe_count_add(hs, -1);
        if (fl & 1u) stripe_inherit_add(hs, -1);
        if (idx < hs.block_fresh) {
            next_closed(idx) = 0;
            (hs.closed_head ? next_closed(hs.closed_tail) : hs.closed_head) = idx;
            hs.closed_tail = idx;
        }
    }
    hstripe_unlock(s);
    if (!st) { handle_count_drop(o); tt_object_release(o); }
    return st;
}
/* expect: close h only while it still refers to that object (a sweep that found it earlier).
 * Returns 0 on close, STATUS_HANDLE_NOT_CLOSABLE (0xC0000235) if HANDLE_FLAG_PROTECT_FROM_CLOSE
 * is set on a live handle, or STATUS_INVALID_HANDLE (0xC0000008) otherwise. */
static WINAPI __attribute__((no_stack_protector)) NTSTATUS handle_close_impl(HANDLE h, tt_object *expect, bool force_unprotect = false)
{
    uintptr_t v = (uintptr_t)h;
    if (__builtin_expect(v / 4 >= MAX_HANDLES || v < 4, 0)) return block_close(v, expect, force_unprotect);   /* (slot 0 is never taken) */
    uint32_t idx = (uint32_t)(v / 4);
    uint32_t s = hstripe_of(idx);
    hstripe_lock(s);
    tt_object *o = handles[idx];
    if (__builtin_expect(!o || (expect && o != expect), 0)) {
        hstripe_unlock(s);
        if (!expect && !o && v - 0x4E00u < 64u) return ms_user_object_close_handle(h, force_unprotect);
        return (NTSTATUS)0xC0000008;
    }
    if (__builtin_expect((handle_flags[idx] & 2) && !force_unprotect, 0)) {   /* HANDLE_FLAG_PROTECT_FROM_CLOSE */
        hstripe_unlock(s);
        return (NTSTATUS)0xC0000235;   /* STATUS_HANDLE_NOT_CLOSABLE */
    }
    const uint8_t fl = handle_flags[idx];
    __atomic_store_n(&handles[idx], (tt_object *)NULL, __ATOMIC_RELEASE);
    HandleStripe &st = g_hstripes[s];
    stripe_count_add(st, -1);
    if (fl & 1u) stripe_inherit_add(st, -1);
    if (st.next_fresh && idx < st.next_fresh)
        handle_free_ring[s][st.free_tail++ & (HSTRIPE_SLOTS - 1)] = (uint16_t)idx;
    hstripe_unlock(s);
    if (__builtin_expect(o->name != nullptr, 0)) {
        ms_handle_count_drop_named(o);
    } else if (__builtin_expect(__atomic_sub_fetch(&o->handles, 1, __ATOMIC_ACQ_REL) == 0, 0)) {
        ms_handle_last_close_cleanup(o);
    }
    if (__builtin_expect(__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0, 0)) ms_object_destroy(o);
    return 0;
}
static WINAPI __attribute__((noinline, cold)) void handle_count_drop_named_last(tt_object *o);
/* the last handle: Windows cleans the object up (pending I/O ends cancelled; threads waiting
 * on a completion port return), even while references (pending operations) keep it alive */
static pthread_mutex_t perm_obj_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<tt_object *> *perm_objs;
static uint32_t perm_obj_count = 0;
bool tt_object_is_permanent(tt_object *o)
{
    if (!o || !__atomic_load_n(&perm_obj_count, __ATOMIC_ACQUIRE)) return false;
    tt::SysvScopedLock l(perm_obj_lock);
    return perm_objs && perm_objs->count(o) != 0;
}
void tt_object_set_permanent(tt_object *o, bool on)
{
    if (!o) return;
    bool drop_ref = false;
    {
        tt::SysvScopedLock l(perm_obj_lock);
        if (on) {
            if (!perm_objs) perm_objs = new (std::nothrow) std::unordered_set<tt_object *>();
            if (perm_objs && perm_objs->find(o) == perm_objs->end() &&
                tt::try_hash_insert_probe(*perm_objs) &&
                perm_objs->insert(o).second) {
                __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
                __atomic_add_fetch(&perm_obj_count, 1, __ATOMIC_RELEASE);
            }
        } else if (perm_objs && perm_objs->erase(o)) {
            __atomic_sub_fetch(&perm_obj_count, 1, __ATOMIC_RELEASE);
            drop_ref = true;
        }
    }
    if (drop_ref) tt_object_release(o);
}
static void handle_last_close_cleanup(tt_object *o)
{
    if (o->type == TT_OBJ_FILE || o->type == TT_OBJ_SOCKET) tt_io_last_close(o);
    else if (o->type == TT_OBJ_IOCP) tt_iocp_last_close(o);
    else if (o->type == TT_OBJ_EVENT) tt_dirwatch_event_last_close(o);   /* FindFirstChangeNotification closed by CloseHandle */
    else if (o->type == TT_OBJ_CUSTOM) {
        if (o->u.custom.kind == 0x48545450 /* TT_HTTP_QUEUE_KIND */) tt_io_last_close(o);
        if (o->u.custom.last_close) o->u.custom.last_close(o->u.custom.data);
    }
    if ((o->name || (o->type == TT_OBJ_MAPPING && o->u.mapping.held)) && !tt_object_is_permanent(o)) name_last_close(o);   /* (an inherited named section: no name, a hold) */
}
static WINAPI __attribute__((noinline, cold)) void ms_handle_last_close_cleanup(tt_object *o)
{
    handle_last_close_cleanup(o);
}
static inline void handle_count_drop(tt_object *o)
{
    if (__builtin_expect(!o->name, 1)) {
        if (__builtin_expect(__atomic_sub_fetch(&o->handles, 1, __ATOMIC_ACQ_REL) == 0, 0))
            ms_handle_last_close_cleanup(o);
        return;
    }
    int h = __atomic_load_n(&o->handles, __ATOMIC_ACQUIRE);
    while (h > 1) {
        if (__atomic_compare_exchange_n(&o->handles, &h, h - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return;
    }
    handle_count_drop_named_last(o);
}
bool tt_object_handle_pin(tt_object *o)
{
    if (!o) return false;
    uint64_t cur = __atomic_load_n(&o->refs_handles, __ATOMIC_ACQUIRE);
    for (;;) {
        int r = (int)(uint32_t)cur;
        int h = (int)(uint32_t)(cur >> 32);
        if (r <= 0 || h <= 0 || r == INT_MAX || h == INT_MAX) return false;
        uint64_t next = ((uint64_t)(uint32_t)(h + 1) << 32) | (uint32_t)(r + 1);
        if (__atomic_compare_exchange_n(&o->refs_handles, &cur, next, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return true;
    }
}
WINAPI TT_NOSP void tt_object_handle_unpin(tt_object *o)
{
    if (__builtin_expect(!o, 0)) return;
    handle_count_drop(o);
    tt_object_release(o);
}
WINAPI TT_NOSP bool tt_handle_close_if(HANDLE h, tt_object *expect) { return expect && handle_close_impl(h, expect) == 0; }
WINAPI TT_NOSP bool tt_handle_close_if_ms(HANDLE h, tt_object *expect) { return expect && handle_close_impl(h, expect) == 0; }
bool tt_handle_close_if_force(HANDLE h, tt_object *expect) { return expect && handle_close_impl(h, expect, true) == 0; }
NTSTATUS tt_handle_close_if_nt(HANDLE h, tt_object *expect) { return expect ? handle_close_impl(h, expect) : (NTSTATUS)0xC0000008; }
bool tt_handle_close_force(HANDLE h) { return handle_close_impl(h, nullptr, true) == 0; }
bool tt_handle_close(HANDLE h) { return handle_close_impl(h, nullptr) == 0; }
extern bool tt_fd_path(int fd, std::string *out);
extern "C" bool tt_any_open_file_under(const char *dir_unix)
{
    if (!dir_unix || !*dir_unix) return false;
    tt::Malloc<char> rd(realpath(dir_unix, nullptr));
    const char *base = rd ? rd.get() : dir_unix;
    size_t dlen = strlen(base);
    while (dlen > 1 && base[dlen - 1] == '/') dlen--;
    std::vector<tt_object *> snap;
    for (uint32_t s = 0; s < HSTRIPE_CNT; s++) {
        hstripe_lock(s);
        const uint32_t lim = g_hstripes[s].high_water;
        for (uint32_t i = hstripe_first(s); i < lim; i = hstripe_next(i)) {
            const HandleSlot e = slot_at(i);
            tt_object *o = e.obj ? *e.obj : nullptr;
            if (o && o->type == TT_OBJ_FILE && o->u.file.fd >= 0 && !o->u.file.pipe && !o->u.file.sock) {
                if (tt::try_vec_grow(snap, snap.size() + 1)) {
                    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
                    snap.push_back(o);
                }
            }
        }
        hstripe_unlock(s);
    }
    bool found = false;
    for (tt_object *o : snap) {
        if (!found) {
            std::string p;
            if (tt_fd_path(o->u.file.fd, &p) && p.size() > dlen + 1 && !memcmp(p.c_str(), base, dlen) && p[dlen] == '/')
                found = true;
        }
        tt_object_release(o);
    }
    return found;
}
extern ULONG tt_mitigation_flags(int policy);
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
static WINAPI __attribute__((noinline, cold)) void handle_close_maybe_raise(HANDLE h, NTSTATUS st)
{
    if (!h) return;   /* never for NULL (recorded, sweep335; exception.c:13157) */
    if ((st == (NTSTATUS)0xC0000008 || st == (NTSTATUS)0xC0000235) &&
        (__atomic_load_n(&tt_dbg_on, __ATOMIC_RELAXED) || (tt_mitigation_flags(3) & 1u)))
        tt_RaiseException((DWORD)st, 0, 0, nullptr);
}
NTSTATUS tt_handle_close_nt(HANDLE h) { return handle_close_impl(h, nullptr); }
extern "C" WINAPI __attribute__((noinline)) NTSTATUS tt_handle_close_nt_ms(HANDLE h)
{
    NTSTATUS st = handle_close_impl(h, nullptr);
    if (__builtin_expect(st != 0, 0)) handle_close_maybe_raise(h, st);
    return st;
}

void tt_handle_set_flags(HANDLE h, uint8_t mask, uint8_t value)
{
    uintptr_t v = (uintptr_t)h;
    mask &= 3u;
    const HandleSlot e = slot_at(v / 4);
    if (!mask || !e.obj) return;
    uint32_t s = hstripe_of((uint32_t)(v / 4));
    hstripe_lock(s);
    if (*e.obj) {
        const uint8_t old_fl = *e.flags, new_fl = (uint8_t)((old_fl & ~mask) | (value & mask));
        __atomic_store_n(e.flags, new_fl, __ATOMIC_RELAXED);
        if ((old_fl ^ new_fl) & 1u) stripe_inherit_add(g_hstripes[s], (new_fl & 1u) ? 1 : -1);
    }
    hstripe_unlock(s);
}
uint8_t tt_handle_flags(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    if (v / 4 >= MAX_HANDLES || v < 4) return flags_behind<3>(h);
    tt_object *o = __atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE);
    if (!o) return 0;
    uint8_t fl = (uint8_t)(__atomic_load_n(&handle_flags[v / 4], __ATOMIC_ACQUIRE) & 3u);
    return __atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE) == o ? fl : (uint8_t)0;
}
void tt_handle_set_internal_flags(HANDLE h, uint8_t mask, uint8_t value)
{
    uintptr_t v = (uintptr_t)h;
    mask &= (uint8_t)~3u;
    const HandleSlot e = slot_at(v / 4);
    if (!mask || !e.obj) return;
    uint32_t s = hstripe_of((uint32_t)(v / 4));
    hstripe_lock(s);
    if (*e.obj) {
        const uint8_t old_fl = *e.flags, new_fl = (uint8_t)((old_fl & ~mask) | (value & mask));
        __atomic_store_n(e.flags, new_fl, __ATOMIC_RELAXED);
        if ((old_fl ^ new_fl) & 1u) stripe_inherit_add(g_hstripes[s], (new_fl & 1u) ? 1 : -1);
    }
    hstripe_unlock(s);
}
uint8_t tt_handle_get_internal_flags(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    if (v / 4 >= MAX_HANDLES || v < 4) return flags_behind<(uint8_t)~3u>(h);
    tt_object *o = __atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE);
    if (!o) return 0;
    uint8_t fl = (uint8_t)(__atomic_load_n(&handle_flags[v / 4], __ATOMIC_ACQUIRE) & ~3u);
    return __atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE) == o ? fl : (uint8_t)0;
}
static WINAPI __attribute__((noinline, cold)) uint8_t handle_get_internal_flags_ms_behind(HANDLE h)
{
    return flags_behind<(uint8_t)~3u>(h);
}
WINAPI __attribute__((no_stack_protector)) uint8_t tt_handle_get_internal_flags_ms(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    if (__builtin_expect(v < 4, 0)) return 0;
    if (__builtin_expect(v / 4 >= MAX_HANDLES, 0)) return handle_get_internal_flags_ms_behind(h);
    tt_object *o = __atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE);
    if (!o) return 0;
    uint8_t fl = (uint8_t)(__atomic_load_n(&handle_flags[v / 4], __ATOMIC_ACQUIRE) & ~3u);
    return __atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE) == o ? fl : (uint8_t)0;
}
/* Zero-RMW read-only peeks for exited local processes and local thread priority (H46-RMW-09),
 * gated on even life_seq seqlock + slot/access/refs re-verification. */
WINAPI TT_NOSP bool tt_handle_peek_proc_exit_ms(HANDLE h, DWORD *status_out)
{
    uintptr_t v = (uintptr_t)h;
    if (__builtin_expect(v < 4 || v / 4 >= MAX_HANDLES, 0)) return false;
    uint32_t idx = (uint32_t)(v / 4);
    tt_object *o = __atomic_load_n(&handles[idx], __ATOMIC_ACQUIRE);
    if (__builtin_expect(!o, 0)) return false;
    uint32_t seq0 = __atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect(seq0 & 1u, 0)) return false;
    DWORD acc = __atomic_load_n(&handle_access[idx], __ATOMIC_ACQUIRE);
    if (__builtin_expect(acc && !(acc & 0x1400u /* PROCESS_QUERY_(LIMITED_)INFORMATION */), 0)) return false;
    if (__builtin_expect(__atomic_load_n(&o->type, __ATOMIC_ACQUIRE) != TT_OBJ_PROCESS, 0)) return false;
    if (!__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE)) return false;
    DWORD st = __atomic_load_n(&o->u.process.status, __ATOMIC_RELAXED);
    __atomic_signal_fence(__ATOMIC_ACQ_REL);
    if (__builtin_expect(__atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE) != seq0 ||
                         __atomic_load_n(&handles[idx], __ATOMIC_ACQUIRE) != o ||
                         __atomic_load_n(&handle_access[idx], __ATOMIC_ACQUIRE) != acc ||
                         __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) <= 0, 0))
        return false;
    *status_out = st;
    return true;
}
WINAPI TT_NOSP bool tt_handle_peek_thread_prio_ms(HANDLE h, int *prio_out)
{
    uintptr_t v = (uintptr_t)h;
    if (__builtin_expect(v < 4 || v / 4 >= MAX_HANDLES, 0)) return false;
    uint32_t idx = (uint32_t)(v / 4);
    tt_object *o = __atomic_load_n(&handles[idx], __ATOMIC_ACQUIRE);
    if (__builtin_expect(!o, 0)) return false;
    uint32_t seq0 = __atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect(seq0 & 1u, 0)) return false;
    DWORD acc = __atomic_load_n(&handle_access[idx], __ATOMIC_ACQUIRE);
    if (__builtin_expect(acc && !(acc & 0x840u /* THREAD_QUERY_(LIMITED_)INFORMATION */), 0)) return false;
    if (__builtin_expect(__atomic_load_n(&o->type, __ATOMIC_ACQUIRE) != TT_OBJ_THREAD, 0)) return false;
    tt_thread *t = __atomic_load_n(&o->u.thread.t, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!t, 0)) return false;
    /* Verify life_seq + slot + liveness BEFORE dereferencing type-stable tt_thread* (prevents cross-type union ABA). */
    __atomic_signal_fence(__ATOMIC_ACQ_REL);
    if (__builtin_expect(__atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE) != seq0 ||
                         __atomic_load_n(&handles[idx], __ATOMIC_ACQUIRE) != o ||
                         __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) <= 0, 0))
        return false;
    int p = __atomic_load_n(&t->priority, __ATOMIC_RELAXED);
    __atomic_signal_fence(__ATOMIC_ACQ_REL);
    if (__builtin_expect(__atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE) != seq0 ||
                         __atomic_load_n(&handles[idx], __ATOMIC_ACQUIRE) != o ||
                         __atomic_load_n(&handle_access[idx], __ATOMIC_ACQUIRE) != acc ||
                         __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) <= 0, 0))
        return false;
    *prio_out = p;
    return true;
}
/* SECURITY_ATTRIBUTES { DWORD nLength; void *lpSecurityDescriptor; BOOL bInheritHandle; } */
bool tt_sa_inherit(const void *sa)
{
    struct SA { DWORD nLength; void *lpSecurityDescriptor; BOOL bInheritHandle; };   /* 24 / 12 bytes */
    const SA *a = (const SA *)sa;
    /* Windows does not look at nLength: WiX Burn passes { 0, NULL, TRUE } for its inherited file handle */
    return a && a->bInheritHandle;
}
HANDLE tt_handle_alloc_sa(tt_object *o, const void *sa)
{
    if (!o) return NULL;
    uint8_t flags = 0;
    if (sa) {
        if (tt_sa_inherit(sa)) flags = 1;
        if (o->type == TT_OBJ_FILE && !o->u.file.pipe && !o->sd && o->u.file.fd >= 0) {
            bool is_fifo = false;
            {
                tt::KeepErrno ke;
                struct stat st;
                is_fifo = (fstat(o->u.file.fd, &st) == 0 && S_ISFIFO(st.st_mode));
            }
            if (is_fifo) tt_object_created(o, sa);
        }
    }
    return handle_alloc_flags_access(o, flags, 0);
}
/* a process started by CreateProcess: inherited handles keep their values */
bool tt_handle_install(HANDLE h, tt_object *o, uint8_t flags)
{
    uintptr_t v = (uintptr_t)h;
    if (v & 3 || v / 4 >= TT_MAX_HANDLES || !v) return false;
    if (v / 4 >= MAX_HANDLES && !block_make((uint32_t)(v / 4 / TT_HANDLE_BLOCK))) return false;
    uint8_t fl = (uint8_t)(flags & 3u);
    if (o->type == TT_OBJ_SOCKET) fl |= 4u;
    else if (o->type == TT_OBJ_FILE && o->u.file.fd >= 0) {
        if (o->u.file.sock) fl |= 4u;
        else if (!o->u.file.pipe) {
            tt::KeepErrno ke;
            struct stat st;
            if (!fstat(o->u.file.fd, &st) && S_ISSOCK(st.st_mode)) fl |= 4u;
        }
    }
    uint32_t idx = (uint32_t)(v / 4), s = hstripe_of(idx);
    const HandleSlot e = slot_at(idx);
    hstripe_lock(s);
    HandleStripe &st = g_hstripes[s];
    bool ok = !*e.obj;
    /* Do not bump next_fresh past inherited values: child allocations should fill low free slots
     * instead of landing directly on max_inherited+1 (which often collides with parent's next non-inheritable handle). */
    if (ok) {
        if (idx + 1 > st.high_water) st.high_water = idx + 1;
        if (idx >= MAX_HANDLES) {
            uint32_t *p = &st.closed_head, before = 0;
            while (idx < st.block_fresh && *p && *p != idx) p = &next_closed(before = *p);
            if (*p == idx) { *p = next_closed(idx); if (st.closed_tail == idx) st.closed_tail = before; }
        } else if (st.next_fresh && idx < st.next_fresh) {
            for (uint32_t p = st.free_head; p != st.free_tail; p++) {
                if (handle_free_ring[s][p & (HSTRIPE_SLOTS - 1)] == (uint16_t)idx) {
                    for (uint32_t q = p; q + 1 != st.free_tail; q++)
                        handle_free_ring[s][q & (HSTRIPE_SLOTS - 1)] = handle_free_ring[s][(q + 1) & (HSTRIPE_SLOTS - 1)];
                    st.free_tail--;
                    break;
                }
            }
        }
        __atomic_store_n(e.flags, fl, __ATOMIC_RELAXED); __atomic_store_n(e.access, grant(o, 0), __ATOMIC_RELAXED); stripe_count_add(st, 1);
        if (fl & 1u) stripe_inherit_add(st, 1);
        __atomic_add_fetch(&o->handles, 1, __ATOMIC_ACQ_REL);
        __atomic_store_n(e.obj, o, __ATOMIC_RELEASE);
    }
    hstripe_unlock(s);
    return ok;
}
/* o (one reference taken) replaces expect at h in one step: the object's handle count never passes 0 on the way, so
 * DUPLICATE_CLOSE_SOURCE of its last handle runs no last-close cleanup; false: h is not expect's or is protected */
static bool handle_replace(HANDLE h, tt_object *expect, tt_object *o, uint8_t flags, DWORD access, bool reserved = false)
{
    uintptr_t v = (uintptr_t)h;
    const HandleSlot e = slot_at(v / 4);
    if (!e.obj) return false;
    uint32_t s = hstripe_of((uint32_t)(v / 4));
    hstripe_lock(s);
    bool ok = *e.obj == expect && !(*e.flags & 2);
    if (ok) {
        const uint8_t old_fl = *e.flags;
        __atomic_store_n(e.flags, flags, __ATOMIC_RELAXED);
        if ((old_fl ^ flags) & 1u) stripe_inherit_add(g_hstripes[s], (flags & 1u) ? 1 : -1);
        __atomic_store_n(e.access, grant(o, access), __ATOMIC_RELAXED); if (!reserved) __atomic_add_fetch(&o->handles, 1, __ATOMIC_ACQ_REL); __atomic_store_n(e.obj, o, __ATOMIC_RELEASE);
    }
    hstripe_unlock(s);
    if (ok) { handle_count_drop(expect); tt_object_release(expect); }
    return ok;
}
int tt_handle_enum(HANDLE *out, int max, bool inheritable_only)
{
    int n = 0;
    if (!out) {
        for (uint32_t s = 0; s < HSTRIPE_CNT; s++)
            n += (int)__atomic_load_n(inheritable_only ? &g_hstripes[s].inherit_count : &g_hstripes[s].count, __ATOMIC_RELAXED);
        return n;
    }
    for (uint32_t s = 0; s < HSTRIPE_CNT && n < max; s++) {
        if (__atomic_load_n(&g_hstripes[s].count, __ATOMIC_RELAXED) == 0) continue;
        if (inheritable_only && __atomic_load_n(&g_hstripes[s].inherit_count, __ATOMIC_RELAXED) == 0) continue;
        hstripe_lock(s);
        const HandleStripe &st = g_hstripes[s];
        uint32_t rem = inheritable_only ? st.inherit_count : st.count;
        const uint32_t lim = st.high_water;
        for (uint32_t i = hstripe_first(s); rem && i < lim && n < max; i = hstripe_next(i)) {
            const HandleSlot e = slot_at(i);
            if (e.obj && *e.obj && (!inheritable_only || (*e.flags & 1))) {
                out[n++] = (HANDLE)(uintptr_t)(i * 4);
                rem--;
            }
        }
        hstripe_unlock(s);
    }
    return n;
}

static __attribute__((noinline)) WINAPI BOOL close_handle_via_nt(void *fn, HANDLE h)
{
    NTSTATUS st = tt_hooked_nt(fn, h);
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_CloseHandle(HANDLE h);
/* CloseHandle(STD_*_HANDLE) closes that std handle and leaves it NULL (kernelbase swaps the process parameters' hStd*
 * with 0; bug: ERROR_INVALID_HANDLE) */
void tt_std_handle_adopt(int i, HANDLE h);   /* file.cpp (SetStdHandle's slot) */
/* STD_INPUT_HANDLE (-10) .. STD_ERROR_HANDLE (-12): as DWORD constants they arrive zero- or sign-extended */
static inline __attribute__((always_inline)) int std_index(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
#ifdef __x86_64__
    if ((v >> 32) != 0 && (v >> 32) != 0xFFFFFFFFu) return -1;
#endif
    uint32_t lo = (uint32_t)v;
    if (lo < 0xFFFFFFF4u || lo > 0xFFFFFFF6u) return -1;
    return (int)(0xFFFFFFF6u - lo);
}
static WINAPI __attribute__((noinline, cold)) BOOL close_std_handle(int i)
{
    HANDLE h = tt_std_handle(i);
    tt_std_handle_adopt(i, NULL);
    return tt_CloseHandle(h);
}
static WINAPI __attribute__((noinline, cold)) BOOL close_handle_fail_ms(HANDLE h, NTSTATUS st)
{
    handle_close_maybe_raise(h, st);
    tt_set_last_nt_error(st);
    return FALSE;
}
static WINAPI __attribute__((noinline, no_stack_protector)) BOOL close_handle_local_ms(HANDLE h)
{
    NTSTATUS st = handle_close_impl(h, nullptr);
    if (__builtin_expect(st != 0, 0)) return close_handle_fail_ms(h, st);
    return TRUE;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_CloseHandle(HANDLE h)
{
    if ((ULONG_PTR)h >= (ULONG_PTR)-6) return TRUE;   /* (-3 too: recorded, sweep335) */
    int si = std_index(h);
    if (__builtin_expect(si >= 0, 0)) return close_std_handle(si);
    static void *s_ntclose;
    if (void *fn = tt_ntdll_hooked(&s_ntclose, "NtClose")) return close_handle_via_nt(fn, h);
    return close_handle_local_ms(h);
}

void tt_handle_set_access(HANDLE h, DWORD access)
{
    uintptr_t v = (uintptr_t)h;
    const HandleSlot e = slot_at(v / 4);
    if (!e.obj) return;
    uint32_t s = hstripe_of((uint32_t)(v / 4));
    hstripe_lock(s);
    if (*e.obj) __atomic_store_n(e.access, grant(*e.obj, access), __ATOMIC_RELAXED);
    hstripe_unlock(s);
}
tt_object *tt_handle_get_rights_flags(HANDLE h, int type, DWORD *access_out, uint8_t *flags_out)
{
    if (access_out) *access_out = 0;
    if (flags_out) *flags_out = 0;
    uintptr_t v = (uintptr_t)h;
    if (v < 4) return NULL;
    const HandleSlot e = slot_at(v / 4);
    if (!e.obj) return tt_handle_get_ms(h, type, access_out);
    uint32_t s = hstripe_of((uint32_t)(v / 4));
    hstripe_lock(s);
    tt_object *o = *e.obj;
    if (o) {
        if (type && o->type != type) o = NULL;
        else {
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
            if (access_out) *access_out = *e.access;
            if (flags_out) *flags_out = (uint8_t)(*e.flags & 3u);
        }
    }
    hstripe_unlock(s);
    return o;
}
/* section rights: generic rights mapped, masked to Section ValidAccessMask (0x001F001F) */
DWORD tt_section_access(DWORD a)
{
    DWORD r = a & 0x001F001Fu;
    if (a & 0x80000000u) r |= 0x20005u;   /* GENERIC_READ: query, map read */
    if (a & 0x40000000u) r |= 0x20002u;   /* GENERIC_WRITE: map write */
    if (a & 0x20000000u) r |= 0x20008u;   /* GENERIC_EXECUTE: map execute */
    if (a & (0x10000000u | 0x02000000u)) r |= 0xF001Fu;   /* GENERIC_ALL / MAXIMUM_ALLOWED */
    return r;
}
extern uint32_t tt_hbroker_put_flags(pid_t pid, HANDLE h, DWORD access, uint8_t hflags, DWORD *err);
extern uint32_t tt_hbroker_put_checked(pid_t pid, HANDLE h, DWORD access, uint8_t hflags, DWORD check_desired, DWORD max_imp_cap, DWORD *err);
extern tt_object *tt_hbroker_get(pid_t pid, uint32_t handle, bool close_source, DWORD *access, DWORD *err, uint8_t *hflags);
extern bool tt_hbroker_close(pid_t pid, uint32_t handle, DWORD *err);
extern bool tt_hbroker_close_force(pid_t pid, uint32_t handle, DWORD *err);
/* file rights: generic rights mapped (FILE_GENERIC_READ/WRITE/EXECUTE, FILE_ALL_ACCESS) */
DWORD tt_file_access(DWORD a)
{
    DWORD r = a & 0x001F01FFu;
    if (a & 0x80000000u) r |= 0x00120089u;
    if (a & 0x40000000u) r |= 0x00120116u;
    if (a & 0x20000000u) r |= 0x001200A0u;
    if (a & (0x10000000u | 0x02000000u)) r |= 0x001F01FFu;   /* GENERIC_ALL / MAXIMUM_ALLOWED */
    return r;
}
static constexpr DWORD TT_ACCESS_TRACKED_ = 0x00800000u;   /* matches handle_granted_access() in ntdll.cpp */
static DWORD map_sync_access(DWORD a, DWORD gr, DWORD gw, DWORD gx, DWORD ga)
{
    DWORD r = a & ga;
    if (a & 0x80000000u) r |= gr;
    if (a & 0x40000000u) r |= gw;
    if (a & 0x20000000u) r |= gx;
    if (a & 0x10000000u) r |= ga;   /* GENERIC_ALL */
    if (a & 0x02000000u) r = (r | ga) & ga;   /* MAXIMUM_ALLOWED */
    return r | TT_ACCESS_TRACKED_;
}
static DWORD event_rights(DWORD a) { return map_sync_access(a, 0x00020001u, 0x00020002u, 0x00120000u, 0x001F0003u); }
static DWORD mutex_rights(DWORD a) { return map_sync_access(a, 0x00020001u, 0x00020000u, 0x00120000u, 0x001F0001u); }
static DWORD sem_rights(DWORD a)   { return map_sync_access(a, 0x00020001u, 0x00020002u, 0x00120000u, 0x001F0003u); }
static DWORD timer_rights(DWORD a) { return map_sync_access(a, 0x00020001u, 0x00020002u, 0x00120000u, 0x001F0003u); }
static DWORD iocp_rights(DWORD a)  { return map_sync_access(a, 0x00020001u, 0x00020002u, 0x00120000u, 0x001F0003u); }
static DWORD job_rights(DWORD a)   { return map_sync_access(a, 0x00020004u, 0x0002000Bu, 0x00120000u, 0x001F003Fu); }
/* the access a duplicate gets. Sections: never more than the source has. Regular files: what
 * was asked for, so a read-only duplicate of a read-write file reports (and is) read-only;
 * Chromium hands its code-cache files to renderers this way and checks NtQueryObject. */
/* Win11 ObDuplicateObject dual-token widening check: caller's thread impersonation token (if impersonating)
 * AND target process's primary token (checked locally for tpid==me, or deferred to target HB_PUT for tpid!=me). */
struct dup_chk_out {
    bool need_target = false;
    bool max_allowed = false;
    DWORD desired = 0;
    DWORD have = 0;
    DWORD imp_cap = 0;
};
static bool dup_access(tt_object *o, DWORD granted, DWORD access, DWORD opts, DWORD *want, HANDLE own_src = NULL,
                       bool remote_target = false, dup_chk_out *tchk = nullptr, DWORD *err_out = nullptr)
{
    extern DWORD tt_object_access_check_tok(tt_object *o, DWORD desired, int tok_mode, DWORD *granted_out);
    *want = 0;
    if (tchk) *tchk = {};
    if (err_out) *err_out = ERROR_ACCESS_DENIED;
    auto check_widen = [&](DWORD desired) -> bool {
        if (DWORD e = tt_object_access_check_tok(o, desired, -5, nullptr)) {
            if (err_out) *err_out = e;
            return false;
        }
        if (remote_target) {
            if (tchk) { tchk->need_target = true; tchk->max_allowed = false; tchk->desired = desired; }
            return true;
        }
        if (DWORD e = tt_object_access_check_tok(o, desired, -4, nullptr)) {
            if (err_out) *err_out = e;
            return false;
        }
        return true;
    };
    auto check_max = [&](DWORD explicit_req, DWORD sacl, DWORD have, bool have_sacl, DWORD valid, DWORD default_all, DWORD *out_eff) -> bool {
        bool need_sacl = sacl && !have_sacl;
        DWORD des = explicit_req | 0x02000000u | sacl;
        DWORD imp_g = 0;
        DWORD ie = tt_object_access_check_tok(o, des, -5, &imp_g);
        if (ie) {
            if (!(explicit_req & ~have) && (have || o->type == TT_OBJ_FILE) && !need_sacl) {
                *out_eff = have;
                return true;
            }
            if (err_out) *err_out = ie;
            return false;
        }
        DWORD cap = imp_g ? (imp_g & valid) : default_all;
        if (remote_target) {
            if (!(cap & ~have) && !need_sacl) {
                *out_eff = have;
                return true;
            }
            if (tchk) {
                tchk->need_target = true;
                tchk->max_allowed = true;
                tchk->desired = des;
                tchk->have = have | (have_sacl ? 0x01000000u : 0u);
                tchk->imp_cap = cap;
            }
            *out_eff = have;
            return true;
        }
        DWORD prim_g = 0;
        DWORD pe = tt_object_access_check_tok(o, des, -4, &prim_g);
        if (pe) {
            if (!(explicit_req & ~have) && (have || o->type == TT_OBJ_FILE) && !need_sacl) {
                *out_eff = have;
                return true;
            }
            if (err_out) *err_out = pe;
            return false;
        }
        DWORD eff = ((prim_g & cap) | have) & valid;
        if (!eff && !sacl && o->type != TT_OBJ_FILE) {
            if (err_out) *err_out = ERROR_ACCESS_DENIED;
            return false;
        }
        *out_eff = eff;
        return true;
    };
    if (__builtin_expect(o->type == TT_OBJ_PROCESS && o->u.process.host, 0)) {   /* Windows checks a duplicate's new rights against the process */
        *want = (opts & 2) || ((access & 0x02000000 /* MAXIMUM_ALLOWED */) && !(access & ~(0x02000000u | TT_HOST_PROCESS_RIGHTS))) ? granted : tt_process_rights(access);
        return *want && !(*want & ~(TT_HOST_PROCESS_RIGHTS | TT_PROCESS_ACCESS_TRACKED));
    }
    if (o->type == TT_OBJ_KEY) {   /* registry.cpp: the source's rights, or a check against the key's descriptor */
        extern bool tt_key_dup_access(HANDLE src, DWORD granted, DWORD access, DWORD opts, DWORD *want);
        return tt_key_dup_access(own_src, granted, access, opts, want);
    }
    if (o->type == TT_OBJ_FILE) {
        if (opts & 2 /* DUPLICATE_SAME_ACCESS */) { *want = granted; return true; }
        /* Win11 ObDuplicateObject: reject reserved high bits (0x0CE00000); tt_file_access masks specific bits to ValidAccessMask. */
        if (access & 0x0CE00000u) return false;
        DWORD have = granted ? (granted & 0x001F01FFu) : (o->u.file.access ? (o->u.file.access & 0x001F01FFu) : 0x001F01FFu);
        DWORD sacl = access & 0x01000000u;
        bool have_sacl = (granted & 0x01000000u) || (!granted && (o->u.file.access & 0x01000000u));
        bool need_sacl = sacl && !have_sacl;
        if (access & 0x02000000u /* MAXIMUM_ALLOWED */) {
            DWORD explicit_req = tt_file_access(access & ~0x02000000u);
            if (o->u.file.pipe || o->sd || need_sacl) {
                DWORD eff = 0;
                if (!check_max(explicit_req, sacl, have, have_sacl, 0x001F01FFu, 0x001F01FFu, &eff)) return false;
                *want = (eff & 0x001F01FFu) | sacl | TT_ACCESS_TRACKED_;
                return true;
            }
            if (!(explicit_req & ~have)) { *want = have | sacl | TT_ACCESS_TRACKED_; return true; }
            return false;
        }
        DWORD req = tt_file_access(access);
        if ((req & ~have) || need_sacl) {
            if (((req & ~have) && !o->u.file.pipe && !o->sd) || !check_widen(req | sacl))
                return false;
        }
        *want = req | sacl | TT_ACCESS_TRACKED_;
        return true;
    }
    auto dup_checked = [&](auto map_fn, DWORD all_mask, DWORD valid_extra = 0) -> bool {
        if (opts & 2 /* DUPLICATE_SAME_ACCESS */) { *want = granted; return true; }
        DWORD valid = all_mask | valid_extra;
        /* Win11 ObDuplicateObject: reject reserved high bits (0x0CE00000), mask specific bits to ValidAccessMask. */
        if (access & 0x0CE00000u) return false;
        DWORD m = map_fn(access);
        DWORD have = granted ? (granted & valid) : all_mask;
        DWORD sacl = access & 0x01000000u;
        bool have_sacl = (granted & 0x01000000u) != 0;
        bool need_sacl = sacl && !have_sacl;
        if (access & 0x02000000u /* MAXIMUM_ALLOWED */) {
            DWORD explicit_req = map_fn(access & ~0x02000000u) & valid;
            DWORD eff = 0;
            if (!check_max(explicit_req, sacl, have, have_sacl, valid, m & valid, &eff)) return false;
            *want = (eff & valid) | sacl | TT_ACCESS_TRACKED_;
            return true;
        }
        DWORD req = m & valid;
        if (((req & ~have) || need_sacl) && !check_widen(req | sacl)) return false;
        *want = req | sacl | TT_ACCESS_TRACKED_;
        return true;
    };
    if (o->type == TT_OBJ_CUSTOM) {
        if (o->u.custom.kind == 'K') {   /* tokens: the rights asked for, by the token mapping */
            extern DWORD tt_token_rights(DWORD access);   /* security.cpp */
            if (opts & 2) { *want = granted; return true; }
            if (access & 0x0CE00000u) return false;
            DWORD have = !granted ? 0x000F01FFu : (granted == 0x80000000u ? 0u : (granted & 0x001F01FFu));
            DWORD sacl = access & 0x01000000u;
            bool have_sacl = (granted & 0x01000000u) != 0;
            bool need_sacl = sacl && !have_sacl;
            if (access & 0x02000000u /* MAXIMUM_ALLOWED */) {
                DWORD explicit_req = tt_token_rights(access & ~0x02000000u);
                DWORD eff = 0;
                if (!check_max(explicit_req, sacl, have, have_sacl, 0x001F01FFu, 0x000F01FFu, &eff)) return false;
                *want = (eff & 0x001F01FFu) | sacl;
                if (!*want) *want = 0x80000000u;
                return true;
            }
            DWORD req = tt_token_rights(access);
            if (((req & ~have) || need_sacl) && !check_widen(req | sacl)) return false;
            DWORD r = req | sacl;
            *want = r ? r : 0x80000000u;
            return true;
        }
        if (o->u.custom.kind == 'J')
            return dup_checked(job_rights, 0x001F003Fu);
        {
            extern bool tt_ktm_map_rights(const tt_object *o, DWORD access, DWORD *out); /* ntdll_ktm_syscalls.cpp */
            DWORD mapped = 0;
            if (tt_ktm_map_rights(o, access, &mapped)) {
                auto ktm_fn = [&](DWORD a) -> DWORD { DWORD r = 0; tt_ktm_map_rights(o, a, &r); return r; };
                return dup_checked(ktm_fn, 0x001F007Fu);
            }
        }
        if (o->u.custom.kind == 0x50534348 /* KIND_PROC_STATE_CHANGE */ ||
            o->u.custom.kind == 0x54534348 /* KIND_THR_STATE_CHANGE */ ||
            o->u.custom.kind == 0x43505550 /* KIND_CPU_PARTITION */ ||
            o->u.custom.kind == 0x494F5247 /* KIND_IORING */) {
            extern DWORD tt_sysadmin_rw_rights(DWORD access); /* ntdll_sysadmin_syscalls.cpp */
            return dup_checked(tt_sysadmin_rw_rights, 0x001F0003u);
        }
        if (o->u.custom.kind == 0x4B4D5453 /* TT_KMT_NT_KIND */) {
            extern DWORD tt_kmt_nt_rights(DWORD access); /* d3dkmt.cpp */
            return dup_checked(tt_kmt_nt_rights, 0x001F0003u);
        }
        if (o->u.custom.kind == 0x4E544B45 /* KEYED_KIND */) {
            extern DWORD tt_keyed_rights(DWORD access);   /* ntdll_obj.cpp */
            return dup_checked(tt_keyed_rights, 0x000F0003u, 0x00100000u);
        }
        if (o->u.custom.kind == 0x4E544449 /* DIR_KIND */ || o->u.custom.kind == 0x504E53 /* PNS_KIND */) {
            extern DWORD tt_dir_rights(DWORD access);     /* ntdll_obj.cpp */
            return dup_checked(tt_dir_rights, 0x000F000Fu);
        }
        if (o->u.custom.kind == 0x4E54534C /* SYMLINK_KIND */) {
            extern DWORD tt_symlink_rights(DWORD access); /* ntdll_obj.cpp */
            return dup_checked(tt_symlink_rights, 0x000F0003u);
        }
        if (o->u.custom.kind == 0x4E544442 /* DBG_OBJ_KIND */) {
            extern DWORD tt_dbg_rights(DWORD access);     /* debugapi.cpp */
            return dup_checked(tt_dbg_rights, 0x001F000Fu);
        }
        if (o->u.custom.kind == TT_WCP_KIND)
            return dup_checked(tt_wcp_rights, 0x000F0001u, 0x00100000u);
        if (o->u.custom.kind == 0x57464143 /* WF_OBJ_KIND */) {
            extern DWORD tt_wf_rights(DWORD access); /* ntdll_workerfactory.cpp */
            return dup_checked(tt_wf_rights, 0x001F00FFu);
        }
        if (o->u.custom.kind == 0x4D505254 /* PART_OBJ_KIND */) {
            extern DWORD tt_part_rights(DWORD access); /* ntdll_vm.cpp */
            return dup_checked(tt_part_rights, 0x001F0003u);
        }
        if (o->u.custom.kind == 0x4C504343 || o->u.custom.kind == 0x4C50434D || o->u.custom.kind == 0x4C504357) {
            extern DWORD tt_port_rights(DWORD access); /* ntdll_syscalls_ext.cpp */
            return dup_checked(tt_port_rights, 0x001F0001u);
        }
        if (o->u.custom.kind == 0x45565052 /* EVENTPAIR_KIND */) {
            extern DWORD tt_eventpair_rights(DWORD access); /* ntdll_eventpair.cpp */
            return dup_checked(tt_eventpair_rights, 0x001F0000u);
        }
        if (o->u.custom.kind == 0x50524F46 /* PROFILE_KIND */) {
            extern DWORD tt_profile_rights(DWORD access); /* ntdll_prof_enclave.cpp */
            return dup_checked(tt_profile_rights, 0x000F0001u);
        }
        if (o->u.custom.kind == 0x53455353 /* SESSION_KIND */) {
            extern DWORD tt_session_rights(DWORD access); /* ntdll_obj.cpp */
            return dup_checked(tt_session_rights, 0x000F0003u);
        }
        if (o->u.custom.kind == 0x50414354 /* PACT_KIND */) {
            extern DWORD tt_pact_rights(DWORD access); /* ntdll_obj.cpp */
            return dup_checked(tt_pact_rights, 0x001F0003u);
        }
        if (o->u.custom.kind == TT_CK_RESERVE || o->u.custom.kind == TT_CK_POWER_REQ ||
            o->u.custom.kind == TT_CK_DCOMP_SURF || o->u.custom.kind == TT_CK_DCOMP_BC) {
            return dup_checked([](DWORD a) { return map_sync_access(a, 0x00020001u, 0x00020002u, 0x00020000u, 0x001F0003u); }, 0x001F0003u);
        }
        if (o->u.custom.kind == TT_CK_TOOLHELP || o->u.custom.kind == TT_CK_PSS_SNAP)
            return dup_checked(tt_section_access, 0x000F001Fu, 0x00100000u);
        if (o->u.custom.kind == TT_CSB_KIND || o->u.custom.kind == TT_CIB_KIND ||
            o->u.custom.kind == TT_CONDRV_IN_KIND || o->u.custom.kind == TT_CONDRV_OUT_KIND ||
            o->u.custom.kind == TT_CONDRV_SRV_KIND ||
            o->u.custom.kind == TT_CK_HTTP_QUEUE ||
            o->u.custom.kind == TT_CK_VIRTDISK) {
            return dup_checked(tt_file_access, 0x001F01FFu);
        }
        return dup_checked([](DWORD a) { return map_sync_access(a, 0x0012FFFFu, 0x0012FFFFu, 0x0012FFFFu, 0x001FFFFFu); }, 0x001FFFFFu);
    }
    if (o->type == TT_OBJ_PROCESS || o->type == TT_OBJ_THREAD) {
        if (opts & 2 /* DUPLICATE_SAME_ACCESS */) { *want = granted; return true; }
        /* Win11 ObDuplicateObject: reject reserved high bits (0x0CE00000). */
        if (access & 0x0CE00000u) return false;
        auto pt_fn = o->type == TT_OBJ_PROCESS ? tt_process_rights : tt_thread_rights;
        DWORD have = (granted & TT_PROCESS_ACCESS_TRACKED) ? (granted & 0x001FFFFFu) : 0x001FFFFFu;
        DWORD sacl = access & 0x01000000u;
        bool have_sacl = (granted & 0x01000000u) != 0;
        bool need_sacl = sacl && !have_sacl;
        if (access & 0x02000000u /* MAXIMUM_ALLOWED */) {
            DWORD er = pt_fn(access & ~0x02000000u);
            DWORD explicit_req = er ? (er & 0x001FFFFFu) : 0x001FFFFFu;
            DWORD eff = 0;
            if (!check_max(explicit_req, sacl, have, have_sacl, 0x001FFFFFu, 0x001FFFFFu, &eff)) return false;
            *want = ((eff & 0x001FFFFFu) == 0x001FFFFFu && !sacl) ? 0u : ((eff & 0x001FFFFFu) | sacl | TT_PROCESS_ACCESS_TRACKED);
            return true;
        }
        DWORD m = pt_fn(access);
        DWORD req = m ? (m & 0x001FFFFFu) : 0x001FFFFFu;
        if (((req & ~have) || need_sacl) && !check_widen(req | sacl)) return false;
        *want = (m ? m : (sacl ? (0x001FFFFFu | TT_PROCESS_ACCESS_TRACKED) : 0u)) | sacl;
        return true;
    }
    if (o->type == TT_OBJ_EVENT || o->type == TT_OBJ_MUTEX || o->type == TT_OBJ_SEMAPHORE || o->type == TT_OBJ_TIMER || o->type == TT_OBJ_IOCP) {
        auto sync_fn = o->type == TT_OBJ_EVENT ? event_rights
                     : o->type == TT_OBJ_MUTEX ? mutex_rights
                     : o->type == TT_OBJ_SEMAPHORE ? sem_rights
                     : o->type == TT_OBJ_TIMER ? timer_rights : iocp_rights;
        DWORD all_mask = o->type == TT_OBJ_MUTEX ? 0x001F0001u : 0x001F0003u;
        return dup_checked(sync_fn, all_mask);
    }
    if (o->type != TT_OBJ_MAPPING) { if (opts & 2) *want = granted; return true; }
    return dup_checked(tt_section_access, 0x000F001Fu, 0x00100000u);
}
static tt_object *handle_get_access_flags(HANDLE h, DWORD *access_out, uint8_t *flags_out, bool *pinned_out)
{
    *access_out = 0;
    *flags_out = 0;
    *pinned_out = false;
    if (h == (HANDLE)(LONG_PTR)-2) return tt_handle_get_ms(h, 0, access_out);
    uintptr_t v = (uintptr_t)h;
    if (v < 4) return NULL;
    const HandleSlot e = slot_at(v / 4);
    if (!e.obj) return NULL;
    uint32_t s = hstripe_of((uint32_t)(v / 4));
    hstripe_lock(s);
    tt_object *o = *e.obj;
    if (o) {
        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
        __atomic_add_fetch(&o->handles, 1, __ATOMIC_ACQ_REL);
        *pinned_out = true;
        *access_out = *e.access;
        *flags_out = (uint8_t)(*e.flags & 3u);
    }
    hstripe_unlock(s);
    return o;
}
/* Handles of other Titania processes go through the handle broker (hbroker.cpp): pushed into
 * the target (DuplicateHandle(self, h, child, ...), Chromium hands its children shared memory and
 * pipes this way) or pulled from the source. */
static __thread bool tt_dup_not_closable;
bool tt_duplicate_handle_ref(HANDLE sp, HANDLE src, HANDLE tp, HANDLE *dst, DWORD access, BOOL inherit, DWORD opts, tt::Ref *out_ref)
{
    if (out_ref) *out_ref = tt::Ref();
    extern bool tt_spawn_obj_ended(tt_object *o);
    extern void tt_spawn_sync_exited(HANDLE h, bool wait_if_dying);
    extern __thread bool tt_hb_peer_dead;
    tt_hb_peer_dead = false;
    tt_dup_not_closable = false;
    pid_t me = (pid_t)tt_self_pid();
    DWORD sp_rights = 0, tp_rights = 0;
    tt::Ref sp_ref, tp_ref;
    pid_t spid = 0, tpid = 0;
    if (sp == (HANDLE)(LONG_PTR)-1) spid = me;
    else { sp_ref = tt_ref_rights(sp, TT_OBJ_PROCESS, &sp_rights); if (sp_ref) spid = sp_ref->u.process.pid; }
    if (tp == (HANDLE)(LONG_PTR)-1) tpid = me;
    else if (tp) { tp_ref = tt_ref_rights(tp, TT_OBJ_PROCESS, &tp_rights); if (tp_ref) tpid = tp_ref->u.process.pid; }
    if (!spid) { tt_set_last_error(ERROR_INVALID_HANDLE); return false; }
    /* a NULL target handle is allowed (Windows, Wine's om.c): the duplicate is made but its value is
     * not returned. In our own process it would be unreachable, so it is not made at all. B1: every
     * write through dst below is guarded (the pseudo-handle branch wrote through NULL) */
    HANDLE zero_h = NULL;
    if (dst && !tt_poke_copy(dst, &zero_h, sizeof zero_h)) {
        tt_set_last_error(ERROR_NOACCESS);
        return false;
    }
    /* S1: source process PROCESS_DUP_HANDLE & rundown protection checked BEFORE any DUPLICATE_CLOSE_SOURCE
     * (Win11 ObDuplicateObject references SourceProcess first; without PROCESS_DUP_HANDLE or on a terminated
     * source process, nothing is closed). */
    if (sp_ref && !tt_rights_any(sp_rights, 0x40 /* PROCESS_DUP_HANDLE */)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return false;
    }
    if (sp_ref && tt_spawn_obj_ended(sp_ref.get())) {
        tt_spawn_sync_exited(sp, false);
        tt_hb_peer_dead = true;
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return false;
    }
    /* pseudo handles (current process/thread: -1, -2) name the caller's own objects ONLY when sp is self;
     * token pseudo-handles (-4/-5/-6) are NOT duplicatable in Windows ObDuplicateObject (STATUS_INVALID_HANDLE). */
    LONG_PTR src_v = (LONG_PTR)src;
    bool is_pseudo = (spid == me) && (src_v == -1 || src_v == -2);
    if (is_pseudo && (opts & 4)) inherit = FALSE;   /* DUPLICATE_SAME_ATTRIBUTES: pseudo handles have none (Win11) */
    bool close_src = opts & 1;
    DWORD err = 0;
    tt::Ref src_hold;
    /* DUPLICATE_CLOSE_SOURCE closes the source handle (local or remote) even when the duplication fails (Windows) */
    auto fail = [&](DWORD e) -> bool {
        if (close_src && !is_pseudo) {
            if (spid == me) {
                if (src_hold) tt_handle_close_if(src, src_hold.get());
                else tt_handle_close(src);
            } else {
                bool saved_dead = tt_hb_peer_dead;
                DWORD cerr = 0;
                tt_hbroker_close(spid, (uint32_t)(uintptr_t)src, &cerr);
                tt_hb_peer_dead = saved_dead;
            }
        }
        tt_set_last_error(e);
        return false;
    };
    /* no target process: only closing, with no target handle (a NULL one: the close-only form). A NULL target
     * process otherwise is ERROR_INVALID_PARAMETER (NtDuplicateObject's STATUS_INVALID_PARAMETER, Win11 26100) */
    if (!tpid && (tp || dst || !close_src)) return fail(tp ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER);
    if (tpid && tp_ref && !tt_rights_any(tp_rights, 0x40)) return fail(ERROR_ACCESS_DENIED);
    if (tpid && !(opts & 2 /* DUPLICATE_SAME_ACCESS */)) {
        if (access & 0x0CE00000u) return fail(ERROR_ACCESS_DENIED);
        if (tpid == me && (access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
            return fail(1314 /* ERROR_PRIVILEGE_NOT_HELD */);
    }

    /* the object: ours, or pulled out of the source process */
    tt_object *o = NULL; DWORD granted = 0; uint8_t src_flags = 0;
    bool pinned = false;
    bool pseudo_self = is_pseudo && src_v == -1;
    if (spid == me) {
        if (pseudo_self) {   /* the current-process pseudo handle duplicates into a real handle */
            /* nothing to make for ourselves, and a pseudo handle is never closed */
            if (!dst && (tpid == me || !tpid)) return true;
            /* the rights asked for (DUPLICATE_SAME_ACCESS: all, as the pseudo handle has them). Review 106 R5: always all */
            DWORD sacl = (!(opts & 2) && (access & 0x01000000u)) ? 0x01000000u : 0u;
            DWORD want = (opts & 2) ? 0 : tt_process_rights(access);
            if (sacl) want = (want ? want : (0x001FFFFFu | TT_PROCESS_ACCESS_TRACKED)) | sacl;
            tt_object *so = tt_object_new(TT_OBJ_PROCESS);
            if (!so) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
            so->u.process.pid = me;
            so->u.process.ppid = (pid_t)tt_parent_pid();
            so->u.process.pidfd = (int)syscall(SYS_pidfd_open, me, 0);
            so->u.process.status = 259 /* STILL_ACTIVE */;
            so->u.process.wow64 = TT_64 ? 1 : 2;
            if (sacl) {
                extern DWORD tt_object_access_check_tok(tt_object *o, DWORD desired, int tok_mode, DWORD *granted_out);
                if (DWORD se = tt_object_access_check_tok(so, sacl, tpid == me ? -4 : -5, nullptr)) {
                    tt_object_release(so);
                    tt_set_last_error(se);
                    return false;
                }
            }
            if (tpid == me) {
                __atomic_add_fetch(&so->refs, 1, __ATOMIC_ACQ_REL);
                tt::Ref self_hold(so);
                HANDLE self = handle_alloc_flags_access(so, inherit ? 1u : 0u, want);
                if (!self) { tt_object_release(so); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
                if (!tt_poke_copy(dst, &self, sizeof self)) {
                    tt_handle_close_if_force(self, self_hold.get());
                    tt_set_last_error(ERROR_NOACCESS);
                    return false;
                }
                if (out_ref) *out_ref = std::move(self_hold);
                return true;
            }
            if (tp_ref && tt_spawn_obj_ended(tp_ref.get())) {
                tt_object_release(so);
                tt_spawn_sync_exited(tp, false);
                tt_hb_peer_dead = true;
                tt_set_last_error(ERROR_ACCESS_DENIED);
                return false;
            }
            __atomic_add_fetch(&so->refs, 1, __ATOMIC_ACQ_REL);
            tt::Ref self_hold(so);
            HANDLE self = handle_alloc_flags_access(so, 0, want);
            if (!self) { tt_object_release(so); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
            uint32_t v = sacl
                ? tt_hbroker_put_checked(tpid, self, want, (uint8_t)((inherit ? 1u : 0u) | 0x04u), sacl, 0, &err)
                : tt_hbroker_put_flags(tpid, self, want, inherit ? 1 : 0, &err);
            tt_handle_close_if(self, self_hold.get());
            if (!v) {
                if (tt_hb_peer_dead) tt_spawn_sync_exited(tp, true);
                tt_set_last_error(err);
                return false;
            }
            if (dst) {
                HANDLE out_h = (HANDLE)(uintptr_t)v;
                if (!tt_poke_copy(dst, &out_h, sizeof out_h)) {
                    bool saved_dead = tt_hb_peer_dead;
                    DWORD cerr = 0;
                    tt_hbroker_close_force(tpid, v, &cerr);
                    tt_hb_peer_dead = saved_dead;
                    tt_set_last_error(ERROR_NOACCESS);
                    return false;
                }
            }
            return true;
        }
        o = handle_get_access_flags(src, &granted, &src_flags, &pinned);
        if (!o) {
            if (is_user_object_handle_val((uintptr_t)src)) {
                if (tpid && tpid != me && tp_ref && tt_spawn_obj_ended(tp_ref.get())) {
                    tt_spawn_sync_exited(tp, false);
                    tt_hb_peer_dead = true;
                    if (close_src && tt_user_object_close_handle(src) == (NTSTATUS)0xC0000235) {
                        tt_dup_not_closable = true;
                        tt_set_last_error(ERROR_INVALID_HANDLE);
                        return false;
                    }
                    tt_set_last_error(ERROR_ACCESS_DENIED);
                    return false;
                }
                bool has_teb = tt_thread_has_teb();
                NTSTATUS prev_nt = has_teb ? TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) : 0;
                if (has_teb) TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) = 0;
                pid_t dead_pid = 0;
                bool uok = tt_user_object_dup_handle(me, src, tpid, dst, access, inherit, opts, &dead_pid);
                if (!uok && dead_pid && dead_pid == tpid && tp_ref) tt_spawn_sync_exited(tp, true);
                if (has_teb) {
                    if (!uok && TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) == (NTSTATUS)0xC0000235)
                        tt_dup_not_closable = true;
                    if (uok) TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) = prev_nt;
                }
                return uok;
            }
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return false;
        }   /* (nothing to close) */
        if (close_src) {
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
            src_hold = tt::Ref(o);
        }
    } else if (!tpid) {   /* only close it, over there */
        if (!tt_hbroker_close(spid, (uint32_t)(uintptr_t)src, &err)) {
            if (tt_hb_peer_dead) tt_spawn_sync_exited(sp, true);
            if (err == 0xC0000235u) { tt_dup_not_closable = true; err = ERROR_INVALID_HANDLE; }
            tt_set_last_error(err);
            return false;
        }
        return true;
    } else {
        if (is_user_object_handle_val((uintptr_t)src)) {
            if (tpid != me && tp_ref && tt_spawn_obj_ended(tp_ref.get())) {
                tt_spawn_sync_exited(tp, false);
                tt_hb_peer_dead = true;
                if (close_src) {
                    DWORD cerr = 0;
                    tt_hbroker_close(spid, (uint32_t)(uintptr_t)src, &cerr);
                    tt_hb_peer_dead = true;
                    if (cerr == 0xC0000235u) {
                        tt_dup_not_closable = true;
                        tt_set_last_error(ERROR_INVALID_HANDLE);
                        return false;
                    }
                }
                tt_set_last_error(ERROR_ACCESS_DENIED);
                return false;
            }
            bool has_teb = tt_thread_has_teb();
            NTSTATUS prev_nt = has_teb ? TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) : 0;
            if (has_teb) TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) = 0;
            pid_t dead_pid = 0;
            bool uok = tt_user_object_dup_handle(spid, src, tpid, dst, access, inherit, opts, &dead_pid);
            if (!uok && dead_pid) {
                if (dead_pid == spid && sp_ref) tt_spawn_sync_exited(sp, true);
                if (dead_pid == tpid && tp_ref) tt_spawn_sync_exited(tp, true);
            }
            if (has_teb) {
                if (!uok && TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) == (NTSTATUS)0xC0000235)
                    tt_dup_not_closable = true;
                if (uok) TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) = prev_nt;
            }
            return uok;
        }
        o = tt_hbroker_get(spid, (uint32_t)(uintptr_t)src, close_src, &granted, &err, &src_flags);
        if (!o) {
            if (tt_hb_peer_dead) tt_spawn_sync_exited(sp, true);
            if (err == 0xC0000235u) { tt_dup_not_closable = true; err = ERROR_INVALID_HANDLE; }
            tt_set_last_error(err);
            return false;
        }
        close_src = false;   /* done over there */
    }
    auto drop_o = [&]() {
        if (pinned) tt_object_handle_unpin(o);
        else tt_object_release(o);
    };
    DWORD want, dup_err = ERROR_ACCESS_DENIED;
    dup_chk_out tchk;
    if (!dup_access(o, granted, access, opts, &want, spid == me ? src : NULL, tpid != 0 && tpid != me, &tchk, &dup_err)) {
        drop_o();
        return fail(dup_err);
    }

    /* DUPLICATE_SAME_ATTRIBUTES: the source's inherit and protect-from-close flags (local or cross-process) */
    uint8_t flags = (opts & 4) ? src_flags : (inherit ? 1 : 0);
    if (!tpid) drop_o();
    else if (tpid == me) {
        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
        tt::Ref out_hold(o);
        HANDLE nh = nullptr;
        /* DUPLICATE_CLOSE_SOURCE in our own process: the copy takes the source's canonical value (Windows),
         * even when lpTargetHandle == NULL (Win11 26100 S144-WO-09, S145-RP-04). */
        if (close_src && spid == me && src_hold && handle_replace(src, src_hold.get(), o, flags, want, pinned)) { close_src = false; nh = (HANDLE)((uintptr_t)src & ~(uintptr_t)3); }
        if (!dst) {
            if (!nh) drop_o();
        } else {
            if (!nh) nh = handle_alloc_flags_access(o, flags, want, pinned);
            if (!nh) { tt_object_release(o); return fail(ERROR_NOT_ENOUGH_MEMORY); } /* handle_alloc_elsewhere already dropped reserved o->handles pin */
            if (!tt_poke_copy(dst, &nh, sizeof nh)) {
                tt_handle_close_if_force(nh, out_hold.get());
                return fail(ERROR_NOACCESS);
            }
            if (out_ref) *out_ref = std::move(out_hold);
        }
    } else {   /* into another process: through a temporary handle of ours */
        if (tp_ref && tt_spawn_obj_ended(tp_ref.get())) {
            drop_o();
            tt_spawn_sync_exited(tp, false);
            tt_hb_peer_dead = true;
            return fail(ERROR_ACCESS_DENIED);
        }
        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
        tt::Ref hold(o);   /* keep o alive across tt_hbroker_put even if tmp is closed concurrently (e.g. WSACleanup) */
        HANDLE tmp = handle_alloc_flags_access(o, 0, want, pinned);
        if (!tmp) { tt_object_release(o); return fail(ERROR_NOT_ENOUGH_MEMORY); } /* handle_alloc_elsewhere already dropped reserved o->handles pin */
        if (o->type == TT_OBJ_FILE && o->u.file.sock) {
            extern void tt_sock_mark_shared(tt_object *o);
            tt_sock_mark_shared(o);
        }
        uint32_t v = tchk.need_target
            ? tt_hbroker_put_checked(tpid, tmp, tchk.max_allowed ? tchk.have : want,
                                     (uint8_t)((flags & 3u) | 0x04u | (tchk.max_allowed ? 0x08u : 0u)),
                                     tchk.desired, tchk.imp_cap, &err)
            : tt_hbroker_put_flags(tpid, tmp, want, flags, &err);
        tt_handle_close_if(tmp, hold.get());
        if (!v) {
            if (tt_hb_peer_dead) tt_spawn_sync_exited(tp, true);
            return fail(err);
        }
        if (dst) {
            HANDLE out_h = (HANDLE)(uintptr_t)v;
            if (!tt_poke_copy(dst, &out_h, sizeof out_h)) {
                bool saved_dead = tt_hb_peer_dead;
                DWORD cerr = 0;
                tt_hbroker_close_force(tpid, v, &cerr);
                tt_hb_peer_dead = saved_dead;
                return fail(ERROR_NOACCESS);
            }
        }
    }
    if (close_src) {
        /* Win11 26100 (S123-NFP-39, own-tests wave_1374a:707-720): DuplicateHandle/NtDuplicateObject with
         * DUPLICATE_CLOSE_SOURCE on a HANDLE_FLAG_PROTECT_FROM_CLOSE source succeeds while keeping src open
         * (with or without target). */
        (void)(src_hold ? tt_handle_close_if_nt(src, src_hold.get()) : tt_handle_close_nt(src));
    }
    return true;
}
bool tt_duplicate_handle_internal(HANDLE sp, HANDLE src, HANDLE tp, HANDLE *dst, DWORD access, BOOL inherit, DWORD opts)
{
    return tt_duplicate_handle_ref(sp, src, tp, dst, access, inherit, opts, nullptr);
}
NTSTATUS tt_dup_error_status(DWORD err)
{
    extern __thread bool tt_hb_peer_dead;
    if (tt_dup_not_closable) return (NTSTATUS)0xC0000235;   /* STATUS_HANDLE_NOT_CLOSABLE */
    if (err == ERROR_ACCESS_DENIED) return tt_hb_peer_dead ? (NTSTATUS)0xC000010A /* STATUS_PROCESS_IS_TERMINATING */ : (NTSTATUS)0xC0000022;
    if (err == 1314 /* ERROR_PRIVILEGE_NOT_HELD */) return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    if (err == ERROR_NOT_ENOUGH_MEMORY) return (NTSTATUS)0xC0000017;     /* STATUS_NO_MEMORY */
    if (err == ERROR_TOO_MANY_OPEN_FILES) return (NTSTATUS)0xC000011F;   /* STATUS_TOO_MANY_OPENED_FILES */
    if (err == 1008 /* ERROR_NO_TOKEN */) return (NTSTATUS)0xC000007C;    /* STATUS_NO_TOKEN */
    if (err == 998 /* ERROR_NOACCESS */) return (NTSTATUS)0xC0000005;     /* STATUS_ACCESS_VIOLATION */
    if (err == ERROR_INVALID_PARAMETER) return (NTSTATUS)0xC000000D;     /* STATUS_INVALID_PARAMETER */
    return (NTSTATUS)0xC0000008;                                         /* STATUS_INVALID_HANDLE */
}
/* the TEB's LastStatusValue (RtlGetLastNtStatus), as BaseSetLastNTError records it next to the error code */
static void set_last_ntstatus(NTSTATUS st)
{
    if (tt_thread_has_teb()) TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) = st;
}
extern "C" { int tt_vm_program_prot(const void *addr); }
static inline bool dst_has_guard(const void *p, size_t n)
{
    int p0 = tt_vm_program_prot(p);
    if (p0 >= 0 && (p0 & 0x100)) return true;
    if (n > 1) {
        int p1 = tt_vm_program_prot((const uint8_t *)p + n - 1);
        if (p1 >= 0 && (p1 & 0x100)) return true;
    }
    return false;
}
static WINAPI __attribute__((noinline, cold)) BOOL ms_dup_fail_nt(NTSTATUS st)
{
    tt_set_last_nt_error(st);
    return FALSE;
}
static WINAPI __attribute__((noinline, cold)) BOOL ms_dup_writeback_fail(HANDLE nh, tt_object *o)
{
    tt_handle_close_if_force(nh, o);
    tt_object_release(o);
    return ms_dup_fail_nt((NTSTATUS)0xC0000005u);
}
static WINAPI __attribute__((noinline)) BOOL duplicate_handle_slow(HANDLE sp, HANDLE src, HANDLE tp, HANDLE *dst, DWORD access, BOOL inherit, DWORD opts)
{
    /* Validate sp / tp / src (and process rights / rundown) BEFORE probing dst so invalid/denied calls never lift PAGE_GUARD on dst. */
    extern bool tt_spawn_obj_ended(tt_object *o);
    extern void tt_spawn_sync_exited(HANDLE h, bool wait_if_dying);
    pid_t me = (pid_t)tt_self_pid();
    DWORD sp_rights = 0, tp_rights = 0;
    tt::Ref sp_ref, tp_ref;
    pid_t spid = 0, tpid = 0;
    if (sp == (HANDLE)(LONG_PTR)-1) spid = me;
    else { sp_ref = tt_ref_rights(sp, TT_OBJ_PROCESS, &sp_rights); if (sp_ref) spid = sp_ref->u.process.pid; }
    if (tp == (HANDLE)(LONG_PTR)-1) tpid = me;
    else if (tp) { tp_ref = tt_ref_rights(tp, TT_OBJ_PROCESS, &tp_rights); if (tp_ref) tpid = tp_ref->u.process.pid; }
    if (!spid) { tt_set_last_nt_error((NTSTATUS)0xC0000008 /* STATUS_INVALID_HANDLE */); return FALSE; }
    if (sp_ref && !tt_rights_any(sp_rights, 0x40 /* PROCESS_DUP_HANDLE */)) {
        tt_set_last_nt_error((NTSTATUS)0xC0000022 /* STATUS_ACCESS_DENIED */);
        return FALSE;
    }
    if (sp_ref && tt_spawn_obj_ended(sp_ref.get())) {
        tt_spawn_sync_exited(sp, false);
        tt_set_last_nt_error((NTSTATUS)0xC000010A /* STATUS_PROCESS_IS_TERMINATING */);
        return FALSE;
    }
    if (!tpid && (tp || dst || !(opts & 1))) {
        if (opts & 1) {
            /* DUPLICATE_CLOSE_SOURCE still closes src on bad target process without touching dst */
            (void)tt_duplicate_handle_internal(sp, src, tp ? tp : (HANDLE)(LONG_PTR)-4, NULL, access, inherit, opts);
            DWORD err = tt_get_last_error();
            if (!tp && err == ERROR_INVALID_HANDLE) tt_set_last_nt_error((NTSTATUS)0xC000000D);
            else set_last_ntstatus(tt_dup_error_status(err));
            return FALSE;
        }
        tt_set_last_nt_error(tp ? (NTSTATUS)0xC0000008 : (NTSTATUS)0xC000000D);
        return FALSE;
    }
    if (tpid && tp_ref && !tt_rights_any(tp_rights, 0x40 /* PROCESS_DUP_HANDLE */)) {
        if (opts & 1) {
            (void)tt_duplicate_handle_internal(sp, src, tp, NULL, access, inherit, opts);
            set_last_ntstatus(tt_dup_error_status(tt_get_last_error()));
        } else {
            tt_set_last_nt_error((NTSTATUS)0xC0000022 /* STATUS_ACCESS_DENIED */);
        }
        return FALSE;
    }
    if (spid == me) {
        LONG_PTR sv = (LONG_PTR)src;
        if (sv != -1 && sv != -2 && !is_user_object_handle_val((uintptr_t)src)) {
            if (!tt::handle(src, 0)) {
                if (dst && !dst_has_guard(dst, sizeof(HANDLE))) {
                    HANDLE zero_h = NULL;
                    (void)tt_poke_copy(dst, &zero_h, sizeof zero_h);
                }
                tt_set_last_nt_error((NTSTATUS)0xC0000008 /* STATUS_INVALID_HANDLE */);
                return FALSE;
            }
        }
    }
    if (dst) {
        NTSTATUS pst = 0;
        if (!tt_probe_write_range(dst, sizeof(HANDLE), &pst)) {
            tt_set_last_nt_error(pst);
            return FALSE;
        }
    }
    bool ok = tt_duplicate_handle_internal(sp, src, tp, dst, access, inherit, opts);
    /* BaseSetLastNTError: Windows records the status too, and Chromium's mojo TransferHandle tolerates a dead peer only
     * as ERROR_ACCESS_DENIED with RtlGetLastNtStatus() == STATUS_PROCESS_IS_TERMINATING (else PLOG(FATAL): Battle.net) */
    if (!ok) set_last_ntstatus(tt_dup_error_status(tt_get_last_error()));
    if (__builtin_expect(!ok && tt_debug >= 2, 0)) {
        HANDLE self = (HANDLE)(LONG_PTR)-1;
        if (sp != self || (tp && tp != self)) {
            DWORD saved_err = tt_get_last_error();
            int saved_errno = errno;
            extern __thread bool tt_hb_peer_dead;
            TT_TRACE("DuplicateHandle(sp=%p src=%p tp=%p acc=%#x opts=%#x) failed err=%u peer_dead=%d\n",
                     sp, src, tp, (unsigned)access, (unsigned)opts, (unsigned)saved_err, (int)tt_hb_peer_dead);
            errno = saved_errno;
            tt_set_last_error(saved_err);
        }
    }
    return ok ? TRUE : FALSE;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_DuplicateHandle(HANDLE sp, HANDLE src, HANDLE tp, HANDLE *dst, DWORD access, BOOL inherit, DWORD opts)
{
    /* Fast path for same-process DUPLICATE_SAME_ACCESS (non-pseudo, non-key, non-host-process):
     * validates src before probing dst (preserving PAGE_GUARD semantics), then allocates in this
     * thread's own handle stripe with zero getpid() syscalls, zero SysV calls, and zero cross-thread
     * handle-lock contention. */
    if (__builtin_expect(sp == (HANDLE)(LONG_PTR)-1 && tp == (HANDLE)(LONG_PTR)-1 &&
                         dst != nullptr && (opts & 2u) && !(opts & 1u), 1)) {
        uintptr_t sv = (uintptr_t)src;
        if (__builtin_expect(sv >= 4 && sv / 4 < MAX_HANDLES, 1)) {
            uint32_t sidx = (uint32_t)(sv / 4);
            tt_object *o = nullptr;
            DWORD src_acc = 0;
            uint8_t src_fl = 0;
            for (;;) {
                tt_object *cand = __atomic_load_n(&handles[sidx], __ATOMIC_ACQUIRE);
                if (!cand) break;
                int n = __atomic_load_n(&cand->refs, __ATOMIC_ACQUIRE);
                do { if (n <= 0) break; } while (!__atomic_compare_exchange_n(&cand->refs, &n, n + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
                if (n <= 0) break;
                int hc = __atomic_load_n(&cand->handles, __ATOMIC_ACQUIRE);
                do { if (hc <= 0) break; } while (!__atomic_compare_exchange_n(&cand->handles, &hc, hc + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
                if (hc <= 0) {
                    if (__builtin_expect(__atomic_sub_fetch(&cand->refs, 1, __ATOMIC_ACQ_REL) == 0, 0)) ms_object_destroy(cand);
                    if (__atomic_load_n(&handles[sidx], __ATOMIC_ACQUIRE) != cand) continue;
                    break;
                }
                src_acc = __atomic_load_n(&handle_access[sidx], __ATOMIC_ACQUIRE);
                src_fl = __atomic_load_n(&handle_flags[sidx], __ATOMIC_ACQUIRE);
                if (__atomic_load_n(&handles[sidx], __ATOMIC_ACQUIRE) != cand) {
                    ms_handle_unpin(cand);
                    continue;
                }
                o = cand;
                break;
            }
            if (__builtin_expect(o != nullptr, 1)) {
                if (__builtin_expect(o->type != TT_OBJ_KEY && (o->type != TT_OBJ_PROCESS || !o->u.process.host), 1)) {
                    NTSTATUS pst = 0;
                    if (__builtin_expect(!tt_probe_write_range(dst, sizeof(HANDLE), &pst), 0)) {
                        ms_handle_unpin(o);
                        return ms_dup_fail_nt(pst);
                    }
                    DWORD want = src_acc;
                    uint8_t flags = (opts & 4u)
                                    ? (uint8_t)(src_fl & 3u)
                                    : (uint8_t)(inherit ? 1u : 0u);
                    uint32_t ds = my_hstripe();
                    hstripe_lock(ds);
                    int i = stripe_pop_slot(ds);
                    if (__builtin_expect(i != 0, 1)) {
                        HandleStripe &st = g_hstripes[ds];
                        if ((uint32_t)i + 1 > st.high_water) st.high_water = (uint32_t)i + 1;
                        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
                        __atomic_store_n(&handle_flags[i], flags, __ATOMIC_RELAXED);
                        __atomic_store_n(&handle_access[i], want, __ATOMIC_RELAXED);
                        stripe_count_add(st, 1);
                        if (flags & 1u) stripe_inherit_add(st, 1);
                        __atomic_store_n(&handles[i], o, __ATOMIC_RELEASE);
                        hstripe_unlock(ds);
                        HANDLE nh = (HANDLE)(uintptr_t)(i * 4);
                        if (__builtin_expect(!tt_poke_copy(dst, &nh, sizeof nh), 0))
                            return ms_dup_writeback_fail(nh, o);
                        if (__builtin_expect(__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0, 0))
                            ms_object_destroy(o);
                        return TRUE;
                    }
                    hstripe_unlock(ds);
                }
                ms_handle_unpin(o);
            }
        }
    }
    return duplicate_handle_slow(sp, src, tp, dst, access, inherit, opts);
}

static WINAPI __attribute__((noinline, cold)) BOOL get_handle_info_slow(HANDLE h, DWORD *f)
{
    if (!f) { tt_set_last_nt_error((NTSTATUS)0xC0000008); return FALSE; }
    if (h == (HANDLE)(LONG_PTR)-1 || h == (HANDLE)(LONG_PTR)-2) { *f = 0; return TRUE; }   /* not the tokens, -4 to -6 (q1440.close.plain.*) */
    uintptr_t v = (uintptr_t)h;
    if (v >= 4) {
        const HandleSlot e = slot_at(v / 4);
        if (e.obj) {
            uint32_t s = hstripe_of((uint32_t)(v / 4));
            hstripe_lock(s);
            tt_object *o = *e.obj;
            DWORD fl = o ? (*e.flags & 3u) : 0;
            hstripe_unlock(s);
            if (o) { *f = fl; return TRUE; }
        }
    }
    if (is_user_object_handle_val((uintptr_t)h) && tt_user_object_get_flags(h, f)) return TRUE;
    tt_set_last_nt_error((NTSTATUS)0xC0000008);
    return FALSE;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_GetHandleInformation(HANDLE h, DWORD *f)
{
    uintptr_t v = (uintptr_t)h;
    if (__builtin_expect(!f || v < 4 || v / 4 >= MAX_HANDLES, 0)) return get_handle_info_slow(h, f);
    tt_object *o = __atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE);
    if (__builtin_expect(!o, 0)) return get_handle_info_slow(h, f);
    DWORD fl = __atomic_load_n(&handle_flags[v / 4], __ATOMIC_ACQUIRE) & 3u;
    if (__builtin_expect(__atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE) != o, 0)) return get_handle_info_slow(h, f);
    *f = fl;
    return TRUE;
}
static WINAPI __attribute__((noinline, cold)) BOOL set_handle_info_slow(HANDLE h, DWORD m, DWORD f)
{
    if (h == (HANDLE)(LONG_PTR)-1 || h == (HANDLE)(LONG_PTR)-2) { tt_set_last_nt_error((NTSTATUS)0xC0000022 /* STATUS_ACCESS_DENIED */); return FALSE; }
    uintptr_t v = (uintptr_t)h;
    if (v >= 4) {
        const HandleSlot e = slot_at(v / 4);
        if (e.obj) {
            uint32_t s = hstripe_of((uint32_t)(v / 4));
            hstripe_lock(s);
            bool ok = (*e.obj != nullptr);
            if (ok) {
                uint8_t mask = (uint8_t)(m & 3u);
                if (mask) {
                    const uint8_t old_fl = *e.flags, new_fl = (uint8_t)((old_fl & ~mask) | ((uint8_t)f & mask));
                    __atomic_store_n(e.flags, new_fl, __ATOMIC_RELAXED);
                    if ((old_fl ^ new_fl) & 1u) stripe_inherit_add(g_hstripes[s], (new_fl & 1u) ? 1 : -1);
                }
            }
            hstripe_unlock(s);
            if (ok) return TRUE;
        }
    }
    if (is_user_object_handle_val(v) && tt_user_object_set_flags(h, (uint8_t)(m & 3u), (uint8_t)(f & 3u))) return TRUE;
    tt_set_last_nt_error((NTSTATUS)0xC0000008);
    return FALSE;
}
static WINAPI TT_NOSP BOOL tt_SetHandleInformation(HANDLE h, DWORD m, DWORD f)
{
    /* H44-SCW-05: validate slot and update flags atomically under one hstripe_lock to eliminate handle-slot ABA. */
    uintptr_t v = (uintptr_t)h;
    if (__builtin_expect(v < 4 || v / 4 >= MAX_HANDLES, 0)) return set_handle_info_slow(h, m, f);
    uint32_t idx = (uint32_t)(v / 4);
    uint32_t s = hstripe_of(idx);
    hstripe_lock(s);
    bool ok = (handles[idx] != nullptr);
    if (__builtin_expect(ok, 1)) {
        uint8_t mask = (uint8_t)(m & 3u);
        if (mask) {
            const uint8_t old_fl = handle_flags[idx], new_fl = (uint8_t)((old_fl & ~mask) | ((uint8_t)f & mask));
            __atomic_store_n(&handle_flags[idx], new_fl, __ATOMIC_RELAXED);
            if ((old_fl ^ new_fl) & 1u) stripe_inherit_add(g_hstripes[s], (new_fl & 1u) ? 1 : -1);
        }
    }
    hstripe_unlock(s);
    if (__builtin_expect(ok, 1)) return TRUE;
    return set_handle_info_slow(h, m, f);
}

/* named objects: an index of this process's named objects (the shared namespace behind it is
 * shobj.cpp). A lookup is a hash probe; it used to walk all 65536 handle slots under
 * handle_lock (30 us, and every other thread's handle lookups waited) - Godot asks for
 * OpenMutex("NarratorRunning") every frame. Entries are weak: an object being destroyed
 * (refs 0) is skipped, and object_destroy removes its entry before freeing it. */
struct NamedHash {
    using is_transparent = void;
    size_t operator()(std::string_view sv) const noexcept { return std::hash<std::string_view>{}(sv); }
    size_t operator()(const std::string &s) const noexcept { return std::hash<std::string_view>{}(s); }
    size_t operator()(const char *s) const noexcept { return std::hash<std::string_view>{}(s); }
};
struct NamedEq {
    using is_transparent = void;
    bool operator()(std::string_view a, std::string_view b) const noexcept { return a == b; }
};
static std::unordered_map<std::string, tt_object *, NamedHash, NamedEq> named_index;
static pthread_rwlock_t named_lock = PTHREAD_RWLOCK_INITIALIZER;

/* Proton's lsteamclient signals the named manual-reset event "__wine_steamclient_GameOverlayActivated" while
 * the Steam overlay is open; builtin xinput and dinput test this counter with a relaxed atomic load
 * (zero lock / syscall cost on input hot paths). It is odd while open and grows at each open and close, so input
 * can tell a transition happened (catch-up events, packet numbers, motors). Changed under named_lock
 * (registration) or plock (state), hence the compare-exchange. */
uint32_t tt_steam_overlay_gen;
static tt_object *steam_overlay_ev;
static WINAPI __attribute__((noinline, cold)) void overlay_set(bool on)
{
    uint32_t g = __atomic_load_n(&tt_steam_overlay_gen, __ATOMIC_RELAXED);
    while ((g & 1) != on && !__atomic_compare_exchange_n(&tt_steam_overlay_gen, &g, g + 1, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {}
}
static bool is_steam_overlay_event(const tt_object *o)
{
    if (!o || o->type != TT_OBJ_EVENT || !o->name) return false;
    const char *n = o->name;
    if (!strncmp(n, "Global\\", 7)) n += 7;
    else if (!strncmp(n, "Local\\", 6)) n += 6;
    return !strcasecmp(n, "__wine_steamclient_GameOverlayActivated");
}
/* only the registered object counts: named_index holds one object per name (no per-op name compare) */
static inline __attribute__((always_inline)) void overlay_sync(const tt_object *o, bool sig)
{
    if (__builtin_expect(o == __atomic_load_n(&steam_overlay_ev, __ATOMIC_RELAXED), 0))
        overlay_set(sig);
}

/* test hook (TITANIA_TEST_HOOKS=1, test_named_objects_1440.exe gap): the next thread that comes between a name and the handle of
 * its object sets *gap to 1 and waits (at most 10 s) until the test sets 2 */
static volatile LONG *named_gap;
static __attribute__((noinline, cold)) void named_gap_wait()
{
    volatile LONG *g = __atomic_exchange_n(&named_gap, nullptr, __ATOMIC_ACQ_REL);
    if (!g) return;
    __atomic_store_n(g, 1, __ATOMIC_RELEASE);
    for (int t = 0; t < 10000 && __atomic_load_n(g, __ATOMIC_ACQUIRE) != 2; t++) usleep(1000);
}
static inline void named_gap_test() { if (__builtin_expect(__atomic_load_n(&named_gap, __ATOMIC_RELAXED) != nullptr, 0)) named_gap_wait(); }
struct NamedGap { ~NamedGap() { named_gap_test(); } };
static WINAPI BOOL tt_TitaniaTestNamedGap(volatile LONG *gap)   /* NULL turns it off; FALSE without test hooks */
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return FALSE;
    __atomic_store_n(&named_gap, gap, __ATOMIC_RELEASE);
    return TRUE;
}

static void named_unregister(tt_object *o)
{
    tt::SysvScopedWrLock l(named_lock);
    auto it = named_index.find(std::string_view(o->name));
    if (it != named_index.end() && it->second == o) named_index.erase(it);
    if (o == __atomic_load_n(&steam_overlay_ev, __ATOMIC_RELAXED)) {
        __atomic_store_n(&steam_overlay_ev, NULL, __ATOMIC_RELEASE);
        overlay_set(false);
    }
}
/* A named object's handle count drops to 0 under named_lock (write-locked), together with its name: a named_find
 * that reserves a handle (n -> n + 1 under the shared read lock) either comes first, and this is not the last handle,
 * or finds no name (bug: an OpenEvent racing the last CloseHandle got a handle to an object already out of the namespace).
 * true: the last handle */
static WINAPI __attribute__((noinline, cold)) void handle_count_drop_named_last(tt_object *o)
{
    bool last = false;
    {
        tt::SysvScopedWrLock l(named_lock);
        if (__atomic_sub_fetch(&o->handles, 1, __ATOMIC_ACQ_REL) == 0) {
            if (!tt_object_is_permanent(o)) {
                auto it = named_index.find(std::string_view(o->name));
                if (it != named_index.end() && it->second == o) named_index.erase(it);   /* (the rest in name_last_close) */
            }
            last = true;
        }
    }
    if (last) handle_last_close_cleanup(o);
}
/* reserve: an object of that type (a timer: with that is_ir_timer; -1: of any type) also counts the handle the caller makes with
 * handle_alloc_flags_access(..., true); another type gets no count */
static tt_object *named_find(const char *name, int type, int reserve = 0, bool ir = false)
{
    if (!name) return NULL;
    tt_object *r = NULL;
    tt::SysvScopedRdLock l(named_lock);
    auto it = named_index.find(std::string_view(name));
    if (it != named_index.end() && (!type || it->second->type == type)) {
        tt_object *o = it->second;
        auto n = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
        while (n > 0 && !__atomic_compare_exchange_n(&o->refs, &n, n + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
        if (n > 0) {
            if (reserve && ((o->type == reserve && (reserve != TT_OBJ_TIMER || o->u.timer.is_ir_timer == ir)) || reserve < 0)) __atomic_add_fetch(&o->handles, 1, __ATOMIC_ACQ_REL);
            r = o;
        }
    }
    return r;
}
tt_object *tt_named_lookup(const char *name) { return named_find(name, 0); }
tt_object *tt_named_open(const char *name) { tt_object *o = named_find(name, 0, -1); if (o) named_gap_test(); return o; }
void tt_named_enumerate(std::vector<std::tuple<std::string, int, int>> &out)
{
    tt::SysvScopedRdLock l(named_lock);
    if (!tt::try_vec_grow(out, out.size() + named_index.size())) return;
    for (const auto &kv : named_index) {
        tt_object *o = kv.second;
        if (__atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) > 0) {
            std::string name;
            if (!tt::try_str_reserve(name, kv.first.size())) break;
            name.assign(kv.first);
            out.emplace_back(std::move(name), o->type,
                             o->type == TT_OBJ_CUSTOM ? o->u.custom.kind
                                                      : (o->type == TT_OBJ_TIMER && o->u.timer.is_ir_timer ? 1 : 0));
        }
    }
}
tt_object *tt_named_insert(tt_object *o)
{
    NamedGap gap;
    tt::SysvScopedWrLock l(named_lock);
    auto it = named_index.find(std::string_view(o->name));
    if (it == named_index.end()) {
        std::string key;
        if (!tt::try_str_reserve(key, strlen(o->name)) ||
            !tt::try_hash_insert_probe(named_index)) {
            o->handles = 1;
            return NULL;
        }
        key.assign(o->name);
        named_index.emplace(std::move(key), o);
        o->handles = 1;
        if (is_steam_overlay_event(o)) {
            __atomic_store_n(&steam_overlay_ev, o, __ATOMIC_RELEASE);
            overlay_set(__atomic_load_n(&tt_evs(o)->signaled, __ATOMIC_ACQUIRE));
        }
        return NULL;
    }
    tt_object *ex = it->second;
    auto n = __atomic_load_n(&ex->refs, __ATOMIC_ACQUIRE);
    while (n > 0 && !__atomic_compare_exchange_n(&ex->refs, &n, n + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    if (n > 0) { __atomic_add_fetch(&ex->handles, 1, __ATOMIC_ACQ_REL); return ex; }
    o->handles = 1;
    it->second = o;   /* the old one is being destroyed (its unregister skips an entry that is no longer its own) */
    if (is_steam_overlay_event(o)) {
        __atomic_store_n(&steam_overlay_ev, o, __ATOMIC_RELEASE);
        overlay_set(__atomic_load_n(&tt_evs(o)->signaled, __ATOMIC_ACQUIRE));
    }
    return NULL;
}
tt_object *tt_named_publish(tt_object *o)
{
    if (!o->name) { o->handles = 1; return o; }   /* (no memory for the name: nobody finds it) */
    tt_object *ex = tt_named_insert(o);
    if (!ex) return o;
    const bool same = ex->type == o->type &&
        (o->type != TT_OBJ_CUSTOM || ex->u.custom.kind == o->u.custom.kind) &&
        (o->type != TT_OBJ_TIMER || ex->u.timer.is_ir_timer == o->u.timer.is_ir_timer);
    tt_object_release(o);
    if (!same) { tt_object_handle_unpin(ex); return NULL; }
    return ex;
}

/* Small helpers are always inlined: an outlined part of a SysV helper (GCC's partial inlining)
 * would be a SysV call from the ms_abi hot paths and bring back the xmm6-15 spills */
#define TT_AI inline __attribute__((always_inline))
/* no stack protector on the wait paths: __stack_chk_fail is a SysV call (spills, as above); the
 * stack arrays there are bounded by the 64-object limit checked on entry (TT_NOSP defined above) */

/* ------------------------------------------------------------------ object locks and waits
 *
 * Every waitable object has its own lock (tt_object.lock, a 3-state futex mutex) guarding its
 * state and its list of waiters; there is no process-wide lock. A waiting thread puts one wait
 * entry per object on the objects' lists (entries live on its stack) and sleeps on its own wake
 * word. A thread that changes an object's state walks the waiters oldest first and satisfies
 * them itself, the way the NT dispatcher does: it claims the waiter's wait block with a CAS on
 * q->signaled, consumes the object for it (auto-reset, semaphore count, mutex ownership) and
 * wakes it. So an auto-reset event or a semaphore unit wakes exactly one waiter, PulseEvent
 * reaches exactly the threads waiting at that moment, and a woken thread never finds its object
 * stolen. The waiter claims its own wait block the same way when it finds a signaled object,
 * times out, is alerted by an APC or sees message-queue input, so exactly one outcome wins.
 *
 * Wait-all: the waiter takes the locks of all its objects in address order (then the shared
 * pages in inode order), checks them all and consumes them all at once, so it acquires all or
 * none. A signaller holds only its own object's lock: it trylocks the other objects of a wait-all
 * waiter and satisfies it when all are signaled; when a trylock fails it wakes the waiter to
 * retry under its own ordered locking. Nobody blocks on a second lock out of order, so there is
 * no deadlock.
 *
 * After it has been satisfied a waiter removes its entries under each object's lock, which
 * orders everything the signaller did for it (mutex ownership lists included) before the wait
 * returns.
 *
 * Shared objects (shobj.cpp) keep their state in a page under a process-shared lock: the local
 * object lock is taken first, then the page lock. Other processes see changes through the relay
 * thread, which runs the same wake logic for this process's waiters.
 *
 * Hot paths are ms_abi; calls to SysV code force xmm6-15 spills in their prologues, so the slow
 * paths (futex calls, clocks, shared pages) go through ms_abi noinline trampolines
 * (docs/arch/process.md). Everything here is plain futex code: native threads without a TEB may
 * signal objects. */

static WINAPI __attribute__((noinline, cold)) int ms_futex_wait(uint32_t *a, uint32_t v, const struct timespec *t) { return tt_futex_wait(a, v, t); }
static WINAPI __attribute__((noinline, cold)) int ms_futex_wait_abs(uint32_t *a, uint32_t v, const struct timespec *abs)
{
    return (int)tt_wait_syscall(SYS_futex, a, FUTEX_WAIT_BITSET_PRIVATE, v, abs, NULL, FUTEX_BITSET_MATCH_ANY);
}
static WINAPI __attribute__((noinline, cold)) int ms_futex_wake(uint32_t *a, int n) { return tt_futex_wake(a, n); }
static WINAPI __attribute__((noinline, cold)) int ms_errno(void) { return errno; }
/* An error path that calls, instead of storing in line: a WINAPI function without any call realigns its stack at entry on
 * x86-64 (GCC, -mincoming-stack-boundary=3); with the call the frame moves into the cold block and the hot path has none. */
static WINAPI __attribute__((noinline, cold)) void ms_bad_param(void) { tt_set_last_error(ERROR_INVALID_PARAMETER); }
static WINAPI __attribute__((noinline, cold)) void ms_nosuspend_slow(void) { tt_nosuspend_leave_slow(); }
static WINAPI __attribute__((noinline)) void ms_now(struct timespec *ts) { clock_gettime(CLOCK_MONOTONIC, ts); }

/* Convert an NT timeout value (negative: relative 100 ns, 0: immediate, positive: absolute FILETIME)
 * into a relative nanosecond timespec (or NULL for far-future / infinite). */
static TT_AI const struct timespec *nt_timeout_val_to_rel(LONGLONG v, struct timespec *ts)
{
    uint64_t rel;
    if (v < 0) rel = 0 - (uint64_t)v;   /* unsigned: INT64_MIN has no positive counterpart */
    else if (v == 0) { ts->tv_sec = 0; ts->tv_nsec = 0; return ts; }
    else rel = tt_kuser_until_100ns((uint64_t)v);   /* (its end: tt_kuser_reach) */
    uint32_t rem;
    uint64_t sec = tt_div64_32(rel, 10000000u, &rem);   /* no libgcc division on i386 (H9A-5) */
    /* "forever" (INT64_MIN or far-future): cap before 32-bit time_t or 64-bit ktime_t can wrap. */
    if (sec >= (sizeof(time_t) == 4 ? 0x3FFFFFFFull : 0x100000000ull)) return NULL;
    ts->tv_sec = (time_t)sec;
    ts->tv_nsec = (long)rem * 100;
    return ts;
}
/* *v: the timeout, read once, for nt_timed_out */
static TT_AI const struct timespec *nt_timeout_to_rel(const LONGLONG *timeout, struct timespec *ts, LONGLONG *v)
{
    *v = timeout ? *timeout : 0;
    return timeout ? nt_timeout_val_to_rel(*v, ts) : NULL;
}
/* the end of a wait with that timeout: its status */
static TT_AI NTSTATUS nt_timed_out(LONGLONG v)
{
    if (v > 0) tt_kuser_reach(v);
    return 0x102;   /* STATUS_TIMEOUT */
}
static TT_AI const struct timespec *ms_to_rel(DWORD ms, struct timespec *ts)
{
    if (ms == INFINITE) return NULL;
    ts->tv_sec = (time_t)(ms / 1000);
    ts->tv_nsec = (long)(ms % 1000) * 1000000L;
    return ts;
}
static TT_AI bool deadline_passed(const struct timespec &deadline)
{
    struct timespec now;
    ms_now(&now);
    return now.tv_sec > deadline.tv_sec || (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec);
}
extern "C" WINAPI uint64_t tt_qpc_fast_100ns(void);   /* kernel32.cpp: leaf invariant-TSC QPC (0 XMM spills) */
struct tt_wait_deadline {
    struct timespec mono;
    uint64_t qpc_target;
    bool armed;
    bool has_qpc;
};
static WINAPI __attribute__((noinline, cold)) bool deadline_rearm_or_spin_qpc(tt_wait_deadline *d, uint64_t qnow)
{
    /* Small shortfall (<= 20 us from negative TSC slew or 100 ns truncation): spin briefly
     * instead of re-arming a second kernel futex sleep (+20-150 us wakeup jitter). */
    constexpr uint64_t SHORT_SPIN_100NS = 200u;
    if (d->qpc_target - qnow <= SHORT_SPIN_100NS) {
        for (int i = 0; i < 100000; i++) {
            __builtin_ia32_pause();
            qnow = tt_qpc_fast_100ns();
            if (qnow >= d->qpc_target) return true;
        }
    }
    uint32_t rem;
    uint64_t sec = tt_div64_32(d->qpc_target - qnow, 10000000u, &rem);   /* no libgcc division on i386 (H9A-5) */
    ms_now(&d->mono);
    d->mono.tv_sec += (time_t)sec;
    d->mono.tv_nsec += (long)rem * 100;
    if (d->mono.tv_nsec >= 1000000000L) { d->mono.tv_sec++; d->mono.tv_nsec -= 1000000000L; }
    return false;
}
/* Anchor a relative wait deadline on BOTH CLOCK_MONOTONIC (for FUTEX_WAIT_BITSET) and QPC/GetTickCount64
 * so disciplined-TSC rate slew (-ppm) or clock skew can never let Sleep(ms) or timed waits return while
 * GetTickCount64() - t0 < ms. */
static TT_AI void wait_deadline_init(tt_wait_deadline *d, const struct timespec *rel)
{
    uint64_t rel_100ns = (uint64_t)rel->tv_sec * 10000000ull + (uint64_t)((uint32_t)(rel->tv_nsec + 99) / 100u);
    uint64_t q0 = tt_qpc_fast_100ns();
    d->qpc_target = q0 + rel_100ns;
    d->has_qpc = d->qpc_target >= q0;
    ms_now(&d->mono);
    d->mono.tv_sec += rel->tv_sec;
    d->mono.tv_nsec += rel->tv_nsec;
    if (d->mono.tv_nsec >= 1000000000L) { d->mono.tv_sec++; d->mono.tv_nsec -= 1000000000L; }
    d->armed = true;
}
static TT_AI bool wait_deadline_expired(tt_wait_deadline *d, bool mono_expired)
{
    if (!mono_expired && !deadline_passed(d->mono)) return false;
    if (!d->has_qpc) return true;
    uint64_t qnow = tt_qpc_fast_100ns();
    if (__builtin_expect(qnow >= d->qpc_target, 1)) return true;
    return deadline_rearm_or_spin_qpc(d, qnow);
}

/* Waiter-count futex lock: bit 0 = locked, bits 1..31 = sleeper count (+2 per sleeper). */
static WINAPI __attribute__((noinline)) void lock_slow(uint32_t *l)
{
    tt_count_lock_acquire_slow(l, 64);
}
static TT_AI void lk(uint32_t *l)
{
    uint32_t z = 0;
    if (!__atomic_compare_exchange_n(l, &z, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) lock_slow(l);
}
static TT_AI bool trylk(uint32_t *l)
{
    uint32_t v = __atomic_load_n(l, __ATOMIC_RELAXED);
    return !(v & 1u) && __atomic_compare_exchange_n(l, &v, v | 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}
static TT_AI void unlk(uint32_t *l) { if (__builtin_expect(__atomic_sub_fetch(l, 1u, __ATOMIC_RELEASE) != 0, 0)) ms_futex_wake(l, 1); }

/* Wakes are deferred to the object unlock so the woken thread does not run into a held lock.
 * The waiter may have seen its result, ended and been recycled by then (wake_deferred runs after the store, too):
 * tt_thread memory is type-stable (process.cpp tt_thread_unref), so the late wake_seq++ and futex wake land on a
 * live word, a spurious wake for whichever thread uses the memory now; its wait loops on its sequence word. */
struct tt_wcp;
static __thread tt_thread *pend_wake[16];
static __thread int npend_wake;
static __thread int olock_depth;
static __thread tt_wcp *pend_wcp_head, *pend_wcp_tail;
static WINAPI __attribute__((noinline, cold)) void flush_wcp_list(void);
static WINAPI __attribute__((noinline)) void flush_wakes(void)
{
    int n = npend_wake; npend_wake = 0;
    for (int i = 0; i < n; i++) ms_futex_wake(&pend_wake[i]->wake_seq, 1);
    if (olock_depth == 0 && pend_wcp_head) flush_wcp_list();
}
/* the thread sleeps in wait_core (wake_sleeping protocol: skip the syscall when it is awake) */
static TT_AI void wake_deferred(tt_thread *t)
{
    __atomic_add_fetch(&t->wake_seq, 1, __ATOMIC_SEQ_CST);
    if (!__atomic_load_n(&t->wake_sleeping, __ATOMIC_SEQ_CST)) return;
    if (npend_wake < 16) pend_wake[npend_wake++] = t;
    else ms_futex_wake(&t->wake_seq, 1);
}

/* the object lock is a no-suspend region: SuspendThread never stops a thread holding one */
static TT_AI void olock(tt_object *o) { tt_nosuspend_enter(); olock_depth++; lk(&o->lock); }
static TT_AI void ounlock(tt_object *o)
{
    unlk(&o->lock);
    bool outermost = (--olock_depth == 0);
    if (__builtin_expect(npend_wake != 0 || (outermost && pend_wcp_head != NULL), 0)) flush_wakes();
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(--tt_nosuspend == 0, 0)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) ms_nosuspend_slow();
    }
}
WINAPI TT_NOSP void tt_obj_lock(tt_object *o) { olock(o); }
WINAPI TT_NOSP void tt_obj_unlock(tt_object *o) { ounlock(o); }
WINAPI void tt_mutex_lock_ms(pthread_mutex_t *m) { tt_mutex_lock_ns(m); }
WINAPI void tt_mutex_unlock_ms(pthread_mutex_t *m) { tt_mutex_unlock_ns(m); }
static __attribute__((noinline, cold)) void rwlock_rdlock_ns_slow(pthread_rwlock_t *l)
{
    tt_nosuspend_enter();
    tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_promote_nested_suspend();
    pthread_rwlock_rdlock(l);
    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
    tt_nosuspend_leave();
}
static __attribute__((noinline, cold)) void rwlock_wrlock_ns_slow(pthread_rwlock_t *l)
{
    tt_nosuspend_enter();
    tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_promote_nested_suspend();
    pthread_rwlock_wrlock(l);
    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
    tt_nosuspend_leave();
}
WINAPI void tt_rwlock_rdlock_ns_ms(pthread_rwlock_t *l)
{
    tt_nosuspend_enter();
    if (__builtin_expect(pthread_rwlock_tryrdlock(l) != 0, 0)) rwlock_rdlock_ns_slow(l);
}
WINAPI void tt_rwlock_wrlock_ns_ms(pthread_rwlock_t *l)
{
    tt_nosuspend_enter();
    if (__builtin_expect(pthread_rwlock_trywrlock(l) != 0, 0)) rwlock_wrlock_ns_slow(l);
}
WINAPI void tt_rwlock_unlock_ns_ms(pthread_rwlock_t *l)
{
    pthread_rwlock_unlock(l);
    tt_nosuspend_leave();
}

/* shared pages (shobj.cpp is SysV code): SysV & shared-path helpers call tt_shobj_* directly;
 * 0-spill local fast paths delegate shared objects to a single noinline WINAPI helper. */
static WINAPI __attribute__((noinline)) void ms_pages_lock(tt_object *const *pages, int n)
{ for (int i = 0; i < n; i++) tt_shobj_lock(pages[i]); }
static WINAPI __attribute__((noinline)) void ms_pages_unlock(tt_object *const *pages, int n)
{ for (int i = n - 1; i >= 0; i--) tt_shobj_unlock(pages[i]); }

struct tt_wait_q;
struct sync_multi_refs;
struct tt_wait_entry { tt_wait_entry *next, *prev; tt_wait_q *q; int index; bool linked; uint16_t pulses; /* ev_page: how many it is too late for (a shared event) */ };
struct tt_wait_q {
    tt_thread *thread;
    pid_t tid;                /* mutex owner id */
    int signaled;             /* Q_PENDING until one outcome claims it (CAS) */
    uint8_t all;              /* 0: any, 1: all, 2: MWMO_WAITALL (all + extra) */
    uint8_t owns_refs;        /* bit 0: cancel_wait/unwound owns objs[0], bit 1: owns sig, bit 2: owns mr */
    uint8_t mutex_polled;     /* 1 once POLL_MUTEX is armed (SJ-SCHED-4) */
    DWORD count;
    tt_object **objs;
    tt_object *sig;
    sync_multi_refs *mr;
    tt_wait_entry *ents;      /* its entries: ents[0 .. nlinked-1] were queued */
    DWORD nlinked;
    void *outer;              /* enclosing wait block (tt_wait_q* or tagged addr_waiter*) */
};
/* WaitOnAddress stack waiters also chain onto tt_thread::wait_q with low bit 1 so TerminateThread
 * and SEH/longjmp unwind unlink them cleanly without touching include/titania.h. */
static void addr_waiter_cancel(void *w, void **outer_out);
extern void tt_iocp_wait_cancel(void *block, void **outer);   /* iocp.cpp: a wait for a completion port has low bits 2 */
static bool addr_waiter_linked(void *w);
/* A signaller claims a wait block with Q_CLAIMING, consumes the object(s), unlinks the entries
 * whose objects it holds locked and only then publishes the result (release): the waiter needs
 * no lock round trip for those entries, and sees everything done for it. */
enum { Q_PENDING = -1, Q_ABANDONED = 0x80, Q_TIMEOUT = 0x100, Q_ALERTED, Q_USER_ALERTED, Q_EXTRA, Q_CLAIMING = 0x200 };

extern "C" WINAPI void tt_console_wait_changed(tt_object *o, bool starts);   /* console_input.cpp, as the two below */
extern "C" WINAPI bool tt_console_file_signaled(const tt_object *o);
extern "C" WINAPI bool tt_console_look(const tt_object *o);
static TT_AI bool maybe_console(const tt_object *o)   /* stdin, or a custom object */
{
    return __builtin_expect((o->type == TT_OBJ_FILE && !o->u.file.fd) || o->type == TT_OBJ_CUSTOM, 0);
}
static TT_AI void entry_link(tt_object *o, tt_wait_entry *e)
{
    e->linked = true;
    e->next = NULL; e->prev = o->wait_tail;
    if (o->wait_tail) o->wait_tail->next = e;
    else if (__builtin_expect(o->type == TT_OBJ_IOCP, 0))
        (void)__atomic_exchange_n(&o->wait_head, e, __ATOMIC_SEQ_CST);   /* Dekker pair with iocp.cpp port_unlock */
    else __atomic_store_n(&o->wait_head, e, __ATOMIC_RELEASE);
    o->wait_tail = e;
    if (maybe_console(o)) tt_console_wait_changed(o, true);
}
static TT_AI void entry_unlink(tt_object *o, tt_wait_entry *e)
{
    if (e->prev) e->prev->next = e->next; else __atomic_store_n(&o->wait_head, e->next, __ATOMIC_RELEASE);
    if (e->next) e->next->prev = e->prev; else o->wait_tail = e->prev;
    e->linked = false;
    if (maybe_console(o)) tt_console_wait_changed(o, false);
}
/* o locked by the caller, who claimed q */
static TT_AI void q_unlink_held(tt_wait_q *q, tt_object *o, DWORD i)
{
    if (i < q->nlinked && q->ents[i].linked) entry_unlink(o, &q->ents[i]);
}
static TT_AI bool q_claim(tt_wait_q *q, int v)
{
    int exp = Q_PENDING;
    return __atomic_compare_exchange_n(&q->signaled, &exp, v, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

/* a shared mutex whose owner thread is gone (another process died) is free and abandoned; the
 * owners are Linux tids, unique across processes. Process-local mutexes are abandoned exactly
 * when their owner thread exits (abandon_mutexes). */
static bool owner_gone(pid_t tid)
{
    tt::KeepErrno ke;
    char p[32]; snprintf(p, sizeof p, "/proc/self/task/%d", (int)tid);
    if (!access(p, F_OK)) return false;
    snprintf(p, sizeof p, "/proc/%d", (int)tid);   /* a thread of another process: /proc/<tid> resolves too */
    return access(p, F_OK) != 0;
}
static void check_owner_sysv(tt_mutex_state *m)
{
    if (owner_gone(m->owner)) { __atomic_store_n(&m->recursion, (DWORD)0, __ATOMIC_RELAXED); __atomic_store_n(&m->abandoned, true, __ATOMIC_RELEASE); __atomic_store_n(&m->owner, (pid_t)0, __ATOMIC_RELEASE); }
}
static WINAPI __attribute__((noinline)) void ms_check_owner(tt_mutex_state *m) { check_owner_sysv(m); }
static WINAPI __attribute__((noinline, cold)) bool ms_rthread_ended(tt_object *o)
{
    return tt_rthread_ended(o, NULL);
}

/* object (and page) locked */
WINAPI bool tt_pipe_busy(tt_object *o);   /* pipe.cpp; WINAPI: the wait functions stay free of SysV calls */
/* custom objects are signaled, except a console input buffer without events (console_input.cpp CIB_KIND: its data
 * is the event count, changed under the object lock) */
extern "C" WINAPI bool tt_console_obj_signaled(const tt_object *o);   /* console_output.cpp; WINAPI: 0-spill */
static TT_AI bool obj_custom_signaled(const tt_object *o)
{
    int k = o->u.custom.kind;
    if (k == 0x43494231 /* CIB_KIND */ || k == 0x43534231 /* CSB_KIND */ ||
        k == 0x43444931 /* CONDRV_IN */ || k == 0x43444F31 /* CONDRV_OUT */)
        return tt_console_obj_signaled(o);
    return true;
}
extern "C" WINAPI bool tt_job_signaled(const void *data);   /* spawn.cpp; WINAPI: same, obj_signaled inlines into waits */   /* spawn.cpp */
template <bool sysv = false>
static TT_AI bool obj_signaled(tt_object *o, pid_t tid)
{
    switch (o->type) {
    case TT_OBJ_EVENT: return tt_evs(o)->signaled;
    case TT_OBJ_TIMER: return tt_tms(o)->signaled;
    case TT_OBJ_MUTEX: {
        tt_mutex_state *m = tt_mxs(o);
        if (o->sh && m->owner && m->owner != tid && __atomic_load_n(&o->sh->p->tm_pad, __ATOMIC_ACQUIRE) > 1u) {
            if constexpr (sysv) check_owner_sysv(m);
            else ms_check_owner(m);
        }
        return m->owner == 0 || m->owner == tid;
    }
    case TT_OBJ_SEMAPHORE: return tt_sms(o)->count > 0;
    case TT_OBJ_THREAD:
        if (o->u.thread.t) return o->u.thread.t->finished == 1;
        if constexpr (sysv) return tt_rthread_ended(o, NULL);
        else return ms_rthread_ended(o);   /* (a child's primary thread: no tt_thread; 2: tt_thread_told) */
    case TT_OBJ_PROCESS: return o->u.process.exited;
    case TT_OBJ_IOCP: return __atomic_load_n(&o->u.iocp.queued, __ATOMIC_SEQ_CST) != 0;   /* a wait does not take the packet (Dekker pair with iocp.cpp) */
    case TT_OBJ_FILE: {
        uint8_t pf = __atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE);
        if (pf & 2u) return false;
        if (__builtin_expect(!o->u.file.fd, 0) && !tt_console_file_signaled(o)) return false;
        return (pf & 0x20u) || (!__atomic_load_n(&o->nt_busy, __ATOMIC_ACQUIRE) && (!o->u.file.pipe || !tt_pipe_busy(o)));
    }
    case TT_OBJ_CUSTOM: return o->u.custom.kind == 'J' ? tt_job_signaled(o->u.custom.data) : obj_custom_signaled(o);
    default: return true;
    }
}
/* can the object satisfy another waiter after this one? */
static TT_AI bool obj_has_more(tt_object *o)
{
    switch (o->type) {
    case TT_OBJ_EVENT: return tt_evs(o)->signaled;
    case TT_OBJ_TIMER: return tt_tms(o)->signaled;
    case TT_OBJ_MUTEX: return tt_mxs(o)->owner == 0;
    case TT_OBJ_SEMAPHORE: return tt_sms(o)->count > 0;
    case TT_OBJ_IOCP: return __atomic_load_n(&o->u.iocp.queued, __ATOMIC_ACQUIRE) != 0;
    default: return true;
    }
}
/* a lock-free look: may the object be signaled for tid? Used to skip locking objects that are
 * clearly not signaled (a racing change is the same as looking a moment earlier) */
template <bool sysv = false>
static TT_AI bool obj_maybe_signaled(tt_object *o, pid_t tid)
{
    switch (o->type) {
    case TT_OBJ_EVENT: return __atomic_load_n(&tt_evs(o)->signaled, __ATOMIC_RELAXED);
    case TT_OBJ_TIMER: return __atomic_load_n(&tt_tms(o)->signaled, __ATOMIC_RELAXED);
    case TT_OBJ_MUTEX: { pid_t ow = __atomic_load_n(&tt_mxs(o)->owner, __ATOMIC_RELAXED); return ow == 0 || ow == tid || (o->sh && __atomic_load_n(&o->sh->p->tm_pad, __ATOMIC_ACQUIRE) > 1u); }
    case TT_OBJ_SEMAPHORE: return __atomic_load_n(&tt_sms(o)->count, __ATOMIC_RELAXED) > 0;
    case TT_OBJ_THREAD:
        if (o->u.thread.t) return __atomic_load_n(&o->u.thread.t->finished, __ATOMIC_RELAXED) == 1;
        if constexpr (sysv) return tt_rthread_ended(o, NULL);
        else return ms_rthread_ended(o);
    case TT_OBJ_PROCESS: return __atomic_load_n(&o->u.process.exited, __ATOMIC_RELAXED);
    case TT_OBJ_IOCP: return __atomic_load_n(&o->u.iocp.queued, __ATOMIC_RELAXED) != 0;
    case TT_OBJ_FILE: {
        uint8_t pf = __atomic_load_n(&o->port_flags, __ATOMIC_RELAXED);
        if (pf & 2u) return false;
        if (__builtin_expect(!o->u.file.fd, 0) && !tt_console_look(o)) return false;
        return (pf & 0x20u) || (!__atomic_load_n(&o->nt_busy, __ATOMIC_RELAXED) && (!o->u.file.pipe || !tt_pipe_busy(o)));
    }
    case TT_OBJ_CUSTOM: return obj_custom_signaled(o) || tt_console_look(o);
    default: return true;
    }
}
static TT_AI bool obj_abandoned(tt_object *o) { return o->type == TT_OBJ_MUTEX && tt_mxs(o)->abandoned; }

/* a no-suspend region: SuspendThread never stops a thread holding a thread's APC / owned-mutex lock
 * (the target's own waits and every other queuer would wait for it). Uses ms_nosuspend_slow so
 * inlining into WINAPI wait/mutex hot paths stays free of SysV calls and XMM6-15 spills. */
static TT_AI void apc_lock(tt_thread *t) { tt_nosuspend_enter(); lk(&t->apc_lock); }
static TT_AI void apc_unlock(tt_thread *t)
{
    unlk(&t->apc_lock);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(--tt_nosuspend == 0, 0)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) ms_nosuspend_slow();
    }
}
/* the thread's owned-mutex list holds a reference; guarded by t->apc_lock (pure leaf lock inside
 * tt_nosuspend) so Special User APCs running during wait_core cannot race with signallers handing
 * over a mutex on another thread */
static TT_AI void own_link(tt_thread *t, tt_object *o)
{
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    apc_lock(t);
    o->own_prev = NULL; o->own_next = t->owned_mutexes;
    if (o->own_next) o->own_next->own_prev = o;
    t->owned_mutexes = o;
    apc_unlock(t);
}
static TT_AI bool own_unlink(tt_thread *t, tt_object *o)   /* true: the caller drops the reference */
{
    apc_lock(t);
    bool was = (o->own_prev != NULL || t->owned_mutexes == o);
    if (was) {
        if (o->own_prev) o->own_prev->own_next = o->own_next; else t->owned_mutexes = o->own_next;
        if (o->own_next) o->own_next->own_prev = o->own_prev;
        o->own_next = o->own_prev = NULL;
    }
    apc_unlock(t);
    return was;
}

/* consume the object for a satisfied waiter */
static TT_AI void satisfy(tt_object *o, pid_t tid, tt_thread *t)
{
    switch (o->type) {
    case TT_OBJ_EVENT: if (!tt_evs(o)->manual) { __atomic_store_n(&tt_evs(o)->signaled, false, __ATOMIC_RELAXED); overlay_sync(o, false); } break;
    case TT_OBJ_TIMER: if (!tt_tms(o)->manual) __atomic_store_n(&tt_tms(o)->signaled, false, __ATOMIC_RELAXED); break;   /* synchronization timer */
    case TT_OBJ_MUTEX: {
        tt_mutex_state *m = tt_mxs(o);
        DWORD next_rec = (m->owner == tid) ? m->recursion + 1 : 1;
        __atomic_store_n(&m->recursion, next_rec, __ATOMIC_RELAXED);
        if (m->owner != tid) __atomic_store_n(&m->owner, tid, __ATOMIC_RELEASE);
        __atomic_store_n(&m->abandoned, false, __ATOMIC_RELEASE);
        if (next_rec == 1) own_link(t, o);
        break;
    }
    case TT_OBJ_SEMAPHORE: __atomic_store_n(&tt_sms(o)->count, tt_sms(o)->count - 1, __ATOMIC_RELAXED); break;
    default: break;
    }
}

/* a wait-all waiter, seen from one of its objects (o, locked with its page); true iff satisfied */
static WINAPI __attribute__((noinline)) bool wake_all_try_shared_ms(tt_wait_q *q, tt_object *o, bool pulse, DWORD start_i)
{
    tt_object **objs = q->objs;
    tt_thread *th = q->thread;
    DWORD n = q->count, i = start_i, k;
    bool ok = true;
    int result = Q_PENDING;
    if (!tt_shobj_trylock(objs[i])) { unlk(&objs[i]->lock); ok = false; }
    else {
        for (i = start_i + 1; i < n; i++) {
            if (objs[i] == o) continue;
            if (!trylk(&objs[i]->lock)) { ok = false; break; }
            if (objs[i]->sh && !tt_shobj_trylock(objs[i])) { unlk(&objs[i]->lock); ok = false; break; }
        }
    }
    if (ok) {
        bool all = true, ab = false;
        for (k = 0; k < n && all; k++) {
            all = (pulse && objs[k] == o) ? true : obj_signaled<true>(objs[k], q->tid);
            ab |= obj_abandoned(objs[k]);
        }
        if (all && q_claim(q, Q_CLAIMING)) {
            for (k = 0; k < n; k++) {
                if (!(pulse && objs[k] == o)) satisfy(objs[k], q->tid, th);
                q_unlink_held(q, objs[k], k);
            }
            result = ab ? Q_ABANDONED : 0;
        }
    }
    for (k = 0; k < i; k++) {
        if (objs[k] == o) continue;
        if (objs[k]->sh) tt_shobj_unlock(objs[k]);
        unlk(&objs[k]->lock);
    }
    if (result != Q_PENDING) __atomic_store_n(&q->signaled, result, __ATOMIC_RELEASE);
    if (result != Q_PENDING || !ok) wake_deferred(th);
    return result != Q_PENDING;
}
static WINAPI __attribute__((noinline)) bool wake_all_try(tt_wait_q *q, tt_object *o, bool pulse = false)
{
    /* q, its objs array and the other objects belong to the waiter: once the result is published
     * it may return, close the handles and free the objects, so everything of q is read and every
     * other lock released before the store, and only the tt_thread (type-stable memory: a late wake on a
     * recycled one is a harmless spurious wake, process.cpp tt_thread_unref) is touched after it */
    tt_object **objs = q->objs;
    tt_thread *th = q->thread;
    DWORD n = q->count, i, k;
    bool ok = true;
    int result = Q_PENDING;
    for (i = 0; i < n; i++) {
        if (objs[i] == o) continue;
        if (!trylk(&objs[i]->lock)) { ok = false; break; }
        if (__builtin_expect(objs[i]->sh != nullptr, 0)) return wake_all_try_shared_ms(q, o, pulse, i);
    }
    if (ok) {
        bool all = true, ab = false;
        for (k = 0; k < n && all; k++) {
            all = (pulse && objs[k] == o) ? true : obj_signaled(objs[k], q->tid);
            ab |= obj_abandoned(objs[k]);
        }
        if (all && q_claim(q, Q_CLAIMING)) {
            for (k = 0; k < n; k++) {
                if (!(pulse && objs[k] == o)) satisfy(objs[k], q->tid, th);
                q_unlink_held(q, objs[k], k);
            }
            result = ab ? Q_ABANDONED : 0;
        }
    }
    for (k = 0; k < i; k++) {
        if (objs[k] == o) continue;
        unlk(&objs[k]->lock);
    }
    if (result != Q_PENDING) __atomic_store_n(&q->signaled, result, __ATOMIC_RELEASE);
    if (result != Q_PENDING || !ok) wake_deferred(th);   /* !ok: contended, it retries under its own ordered locking */
    return result != Q_PENDING;
}

/* WaitCompletionPacket (WCP) entry hooked directly onto a waitable object's wait list
 * (e->q low bit 1 distinguishes WCP entries from thread tt_wait_q entries). */
static WINAPI __attribute__((noinline, cold)) bool wcp_wake_entry_locked(tt_object *o, tt_wait_entry *e, bool pulse = false);

/* What a stopped thread does not take, others can have it: events, semaphores, synchronization timers (q1440.susp.*) and mutexes
 * (q1440.suspended.mutex.released); all of them for a wait for several, which takes the lowest index when it looks. The other kinds are not used up by a wait: it gets them as before. */
static __thread bool to_stopped;   /* tt_event_set_own */
static TT_AI bool stopped_takes(const tt_wait_q *q, tt_object *o)
{
    if (to_stopped) return true;
    return q->count == 1 && !q->all && o->type != TT_OBJ_EVENT && o->type != TT_OBJ_SEMAPHORE && o->type != TT_OBJ_MUTEX && (o->type != TT_OBJ_TIMER || tt_tms(o)->manual);
}
/* o (and its page) locked: offer it to this waiter (e may be unlinked then); false: passed over */
static TT_AI bool wake_entry(tt_object *o, tt_wait_entry *e)
{
    if (__builtin_expect(((uintptr_t)e->q & 1u) != 0, 0)) { wcp_wake_entry_locked(o, e); return true; }
    tt_wait_q *q = e->q;
    if (__atomic_load_n(&q->signaled, __ATOMIC_ACQUIRE) != Q_PENDING) return false;
    /* a stopped thread is passed over: it looks itself when it goes on (wait_core `stops`; suspend_handler and susp_release clear
     * susp_in, count the stop, then wake it) */
    if (__builtin_expect((__atomic_load_n(&q->thread->susp_in, __ATOMIC_ACQUIRE) & 3) == 1, 0) && !stopped_takes(q, o)) return false;
    if (q->all == 2) wake_deferred(q->thread);
    else if (q->all) wake_all_try(q, o);
    else if (obj_signaled(o, q->tid) && q_claim(q, Q_CLAIMING)) {
        int v = e->index | (obj_abandoned(o) ? Q_ABANDONED : 0);
        tt_thread *th = q->thread;   /* q is the waiter's: not touched after the store (see wake_all_try) */
        satisfy(o, q->tid, th);
        entry_unlink(o, e);
        __atomic_store_n(&q->signaled, v, __ATOMIC_RELEASE);
        wake_deferred(th);
    }
    return true;
}
/* o (and its page) locked: hand it to its waiters, oldest first */
static WINAPI void wake_locked(tt_object *o)
{
    for (tt_wait_entry *e = o->wait_head, *next; e; e = next) {
        next = e->next;   /* e may be unlinked below (only entries of e's own wait block are) */
        if (wake_entry(o, e) && !obj_has_more(o)) break;
    }
}
/* o locked, local TT_OBJ_EVENT, signaled already false: pulse currently queued waiters without
 * ever flipping o->u.event.signaled to true (prevents spurious zero-RMW WAIT_OBJECT_0 and lost SetEvent). */
static WINAPI __attribute__((noinline, cold)) void wake_pulse_locked(tt_object *o)
{
    const bool manual = o->u.event.manual;
    for (tt_wait_entry *e = o->wait_head, *next; e; e = next) {
        next = e->next;
        bool consumed = false;
        if (__builtin_expect(((uintptr_t)e->q & 1u) != 0, 0)) {
            consumed = wcp_wake_entry_locked(o, e, true);
        } else {
            tt_wait_q *q = e->q;
            if (__atomic_load_n(&q->signaled, __ATOMIC_ACQUIRE) != Q_PENDING) continue;
            if (__builtin_expect((__atomic_load_n(&q->thread->susp_in, __ATOMIC_ACQUIRE) & 3) == 1, 0) && !stopped_takes(q, o)) continue;
            if (q->all == 2) {
                wake_deferred(q->thread);
            } else if (q->all) {
                consumed = wake_all_try(q, o, true);
            } else if (q_claim(q, Q_CLAIMING)) {
                int v = e->index;
                tt_thread *th = q->thread;
                entry_unlink(o, e);
                __atomic_store_n(&q->signaled, v, __ATOMIC_RELEASE);
                wake_deferred(th);
                consumed = true;
            }
        }
        if (consumed && !manual) break;
    }
}
/* PulseEvent of an event that other processes share: they look at the page when the event is reset already, so the page counts
 * the pulses. A waiter notes the count when it starts to wait (its entry): what came later is for it. An automatic event's
 * pulse releases one thread of them all: bit n of `open` is set while nobody took the pulse before the last n. */
struct ev_page { tt_event_state ev; uint16_t pulses; uint32_t open; };
static_assert(sizeof(ev_page) <= sizeof(tt_mutex_state) && offsetof(ev_page, pulses) == 2 && offsetof(ev_page, open) == 4, "in the page's union, one layout for both");
static TT_AI ev_page *evp(tt_object *o) { return (ev_page *)&o->sh->p->ev; }
/* o, a shared event, and its page locked */
static WINAPI __attribute__((noinline, cold)) void pulses_look(tt_object *o)
{
    ev_page *p = evp(o);
    const bool was = p->ev.signaled;
    for (tt_wait_entry *e = o->wait_head, *next; e; e = next) {
        next = e->next;
        const uint16_t since = (uint16_t)(p->pulses - e->pulses);
        const uint32_t mine = since < 32 ? p->open & ((1u << since) - 1) : p->open;
        e->pulses = p->pulses;   /* (whoever stays on the list has missed them: suspended, or it waits for others too) */
        if (!since || (!p->ev.manual && !mine)) continue;
        __atomic_store_n(&p->ev.signaled, true, __ATOMIC_RELAXED);
        wake_entry(o, e);
        if (!p->ev.manual && !p->ev.signaled) p->open &= ~(1u << (31 - __builtin_clz(mine)));   /* the oldest one it was there for */
    }
    __atomic_store_n(&p->ev.signaled, was, __ATOMIC_RELAXED);
}
void tt_obj_wake_locked(tt_object *o) { if (o->wait_head) wake_locked(o); }
/* o locked, a mutex that has just been shared: its waiters look at it again, from now on its owner can die in another process (SHE-5).
 * An event: no pulse has been counted yet */
void tt_waiters_shared(tt_object *o)
{
    if (o->type == TT_OBJ_EVENT) { for (tt_wait_entry *e = o->wait_head; e; e = e->next) e->pulses = 0; return; }
    for (tt_wait_entry *e = o->wait_head; e; e = e->next) if (!((uintptr_t)e->q & 1u)) wake_deferred(e->q->thread);
}
/* changes made by another process (the shobj relay thread) */
void tt_obj_wake(tt_object *o)
{
    if (o->type == TT_OBJ_TIMER) tt_timer_sync(o);   /* set or cancelled there: this process's timer list follows */
    olock(o);
    if (o->wait_head || __builtin_expect(o == __atomic_load_n(&steam_overlay_ev, __ATOMIC_RELAXED), 0)) {
        if (o->sh) tt_shobj_lock(o);
        if (o->type == TT_OBJ_EVENT) {
            overlay_sync(o, tt_evs(o)->signaled);
            if (o->sh) pulses_look(o);
        }
        if (o->wait_head) {
            wake_locked(o);
            if (o->type == TT_OBJ_MUTEX) {
                for (tt_wait_entry *e = o->wait_head; e; e = e->next)
                    if (!((uintptr_t)e->q & 1u) && !__atomic_load_n(&e->q->mutex_polled, __ATOMIC_ACQUIRE))
                        wake_deferred(e->q->thread);
            }
        }
        if (o->sh) tt_shobj_unlock(o);
    }
    ounlock(o);
}

/* ---- handle references without SysV calls (the hot paths are ms_abi) ---- */
static WINAPI __attribute__((noinline)) void ms_object_destroy(tt_object *o) { object_destroy(o); }
WINAPI __attribute__((noinline, cold)) void tt_object_destroy_ms(tt_object *o) { object_destroy(o); }
static TT_AI void oref_drop(tt_object *o) { if (__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0) ms_object_destroy(o); }
template <bool sysv = false>
static TT_AI tt_object *href(HANDLE h, int type)
{
    uintptr_t v = (uintptr_t)h;
    if (BEHIND_ARRAYS(h)) {
        if constexpr (sysv) return href_behind_sysv(h, type);
        else return href_behind(h, type);   /* tag bits ignored, as in tt_handle_get */
    }
    for (;;) {
        tt_object *o = __atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE);
        if (!o) return NULL;
        int n = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
        do { if (n <= 0) break; } while (!__atomic_compare_exchange_n(&o->refs, &n, n + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
        if (n <= 0) return NULL;
        if (__atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE) != o) {
            if constexpr (sysv) tt_object_release(o); else oref_drop(o);
            continue;
        }
        if (type && o->type != type) {
            if constexpr (sysv) tt_object_release(o); else oref_drop(o);
            return NULL;
        }
        return o;
    }
}
/* the handle was closed, and maybe opened again, while its rights were read: once more, with the slot held still */
static WINAPI __attribute__((noinline, cold)) tt_object *href_rights_locked(HANDLE h, int type, tt_object *stale, DWORD *access_out)
{
    const uint32_t idx = (uint32_t)((uintptr_t)h / 4), s = hstripe_of(idx);
    oref_drop(stale);
    hstripe_lock(s);
    tt_object *o = handles[idx];
    if (o) { __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL); *access_out = handle_access[idx]; }
    hstripe_unlock(s);
    if (o && type && o->type != type) { oref_drop(o); o = NULL; }
    return o;
}
/* of a value behind the arrays: object and rights of one and the same handle (the object again after its rights); a pseudo
 * handle has all (0) */
static __attribute__((noinline, cold)) tt_object *tt_handle_get_ms_behind_sysv(HANDLE h, int type, DWORD *access_out)
{
    for (;;) {
        tt_object *o = href<true>(h, type);
        if (!o || !access_out) return o;
        *access_out = access_behind(h);
        const HandleSlot e = slot_at((uintptr_t)h / 4);
        if (!e.obj || __atomic_load_n(e.obj, __ATOMIC_ACQUIRE) == o) return o;
        tt_object_release(o);   /* closed (and maybe reused) meanwhile */
    }
}
TT_BEHIND tt_object *tt_handle_get_ms_behind(HANDLE h, int type, DWORD *access_out) { return tt_handle_get_ms_behind_sysv(h, type, access_out); }
WINAPI TT_NOSP tt_object *tt_handle_get_ms(HANDLE h, int type, DWORD *access_out)
{
    if (BEHIND_ARRAYS(h)) return tt_handle_get_ms_behind(h, type, access_out);
    tt_object *o = href(h, type);
    if (o && access_out) {
        uintptr_t v = (uintptr_t)h;
        *access_out = __atomic_load_n(&handle_access[v / 4], __ATOMIC_ACQUIRE);
        /* a slot is emptied before its rights change and filled after: still o, so these are the rights of o's handle */
        if (__builtin_expect(__atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE) != o, 0)) return href_rights_locked(h, type, o, access_out);
    }
    return o;
}
/* Zero-RMW empty-port check for timeout==0 IOCP dequeues and NtQueryIoCompletion (H46-RMW-04).
 * Gated on even life_seq seqlock + handles[idx]/handle_access[idx]/refs re-check; reads only
 * inline scalars in tt_object::u.iocp (never dereferences non-type-stable u.iocp.port). */
WINAPI TT_NOSP bool tt_handle_iocp_empty_ms(HANDLE h, DWORD need_right, uint32_t slow_mask, uint64_t *id_out)
{
    uintptr_t v = (uintptr_t)h;
    if (__builtin_expect(v < 4 || v / 4 >= MAX_HANDLES, 0)) return false;
    uint32_t idx = (uint32_t)(v / 4);
    tt_object *o = __atomic_load_n(&handles[idx], __ATOMIC_ACQUIRE);
    if (__builtin_expect(!o, 0)) return false;
    uint32_t seq0 = __atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect(seq0 & 1u, 0)) return false;
    DWORD acc = __atomic_load_n(&handle_access[idx], __ATOMIC_ACQUIRE);
    if (need_right && __builtin_expect(acc && !(acc & need_right), 0)) return false;
    if (__builtin_expect(__atomic_load_n(&o->type, __ATOMIC_ACQUIRE) != TT_OBJ_IOCP, 0)) return false;
    /* slow_flags before queued: an announced post publishes queued before it drops its unit (message passing) */
    if (__builtin_expect((__atomic_load_n(&o->u.iocp.slow_flags, __ATOMIC_ACQUIRE) & slow_mask) != 0, 0)) return false;
    if (__builtin_expect(__atomic_load_n(&o->u.iocp.queued, __ATOMIC_ACQUIRE) != 0, 0)) return false;
    uint64_t pid = 0;
    if (id_out) {
        /* 32-bit loads avoid lock cmpxchg8b RMW on i386; guarded by life_seq seqlock below. */
        uint32_t lo = __atomic_load_n(&o->u.iocp.port_id_lo, __ATOMIC_RELAXED);
        uint32_t hi = __atomic_load_n(&o->u.iocp.port_id_hi, __ATOMIC_RELAXED);
        pid = ((uint64_t)hi << 32) | lo;
    }
    __atomic_signal_fence(__ATOMIC_ACQ_REL);
    if (__builtin_expect(__atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE) != seq0 ||
                         __atomic_load_n(&handles[idx], __ATOMIC_ACQUIRE) != o ||
                         __atomic_load_n(&handle_access[idx], __ATOMIC_ACQUIRE) != acc ||
                         __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) <= 0, 0))
        return false;
    if (id_out) *id_out = pid;
    return true;
}

/* ---- state changes ---- */
/* Local or shared is decided under the object lock, not before (SHE-1: another thread shared the event meanwhile, the change went into
 * the old state). This is the shared way: o is locked, and unlocked at the end. -> the state before */
static WINAPI __attribute__((noinline)) bool event_op_shared_locked(tt_object *o, int op)
{
    tt_shobj_lock(o);
    if (op == 2 && o->wait_head) pulses_look(o);   /* another process' pulse first, which the relay thread has not looked at yet (SDR2-2) */
    bool prev = tt_evs(o)->signaled;
    __atomic_store_n(&tt_evs(o)->signaled, op != 1, __ATOMIC_RELEASE);
    if (op != 1 && o->wait_head) wake_locked(o);
    if (op == 2) {
        ev_page *p = evp(o);
        p->pulses++;
        p->open = p->open << 1 | (!p->ev.manual && p->ev.signaled);
        for (tt_wait_entry *e = o->wait_head; e; e = e->next) e->pulses = p->pulses;   /* (this process's have had it) */
        __atomic_store_n(&p->ev.signaled, false, __ATOMIC_RELEASE);
    }
    overlay_sync(o, tt_evs(o)->signaled);
    tt_shobj_unlock(o);
    ounlock(o);
    if (op != 1) tt_shobj_notify(o);
    return prev;
}
void tt_event_set(tt_object *o)
{
    if (__builtin_expect(!to_stopped && !__atomic_load_n(&o->sh, __ATOMIC_ACQUIRE) &&
                         __atomic_load_n(&o->u.event.manual, __ATOMIC_RELAXED) &&
                         __atomic_load_n(&o->u.event.signaled, __ATOMIC_RELAXED) &&
                         o != __atomic_load_n(&steam_overlay_ev, __ATOMIC_RELAXED), 0)) {
        __atomic_thread_fence(__ATOMIC_SEQ_CST);   /* Dekker pair with wait_core entry_link */
        if (__atomic_load_n(&o->u.event.signaled, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&o->wait_head, __ATOMIC_ACQUIRE) == NULL) {
            __atomic_signal_fence(__ATOMIC_ACQ_REL);
            if (__builtin_expect(!__atomic_load_n(&o->sh, __ATOMIC_ACQUIRE), 1)) return;
        }
    }
    olock(o);
    if (__builtin_expect(o->sh != NULL, 0)) { event_op_shared_locked(o, 0); return; }
    __atomic_store_n(&o->u.event.signaled, true, __ATOMIC_RELEASE);
    if (o->wait_head) wake_locked(o);
    ounlock(o);
}
/* an event of the runtime itself, for the one thread that waits for it: that wait ends now, also while the thread is suspended */
void tt_event_set_own(tt_object *o) { to_stopped = true; tt_event_set(o); to_stopped = false; }
void tt_event_reset(tt_object *o)
{
    if (__builtin_expect(!__atomic_load_n(&o->sh, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&o->u.event.signaled, __ATOMIC_ACQUIRE) &&
                         o != __atomic_load_n(&steam_overlay_ev, __ATOMIC_RELAXED), 1)) {
        __atomic_signal_fence(__ATOMIC_ACQ_REL);
        if (__builtin_expect(!__atomic_load_n(&o->sh, __ATOMIC_ACQUIRE), 1)) return;
    }
    olock(o);
    if (__builtin_expect(o->sh != NULL, 0)) { event_op_shared_locked(o, 1); return; }
    __atomic_store_n(&o->u.event.signaled, false, __ATOMIC_RELEASE);
    ounlock(o);
}

/* SignalObjectAndWait's signal on a locked object (and page); false + *err when it fails.
 * *freed: a mutex was released (the caller drops the owned list's reference after unlocking) */
static WINAPI bool signal_apply_locked(tt_object *o, tt_thread *me, DWORD *err, bool *freed)
{
    switch (o->type) {
    case TT_OBJ_EVENT: __atomic_store_n(&tt_evs(o)->signaled, true, __ATOMIC_RELEASE); overlay_sync(o, true); return true;
    case TT_OBJ_SEMAPHORE: {
        tt_sem_state *s = tt_sms(o);
        if (s->count >= s->max) { *err = ERROR_TOO_MANY_POSTS; return false; }
        __atomic_store_n(&s->count, s->count + 1, __ATOMIC_RELAXED);
        return true;
    }
    case TT_OBJ_MUTEX: {
        tt_mutex_state *m = tt_mxs(o);
        if (m->owner != me->tid) { *err = ERROR_NOT_OWNER; return false; }
        DWORD next_rec = m->recursion - 1;
        __atomic_store_n(&m->recursion, next_rec, __ATOMIC_RELAXED);
        if (next_rec == 0) { __atomic_store_n(&m->owner, (pid_t)0, __ATOMIC_RELEASE); *freed = own_unlink(me, o); }
        return true;
    }
    default: *err = ERROR_INVALID_HANDLE; return false;
    }
}

/* ---- APCs ---- */
/* the queue's head keeps its tail: appending is O(1) without a field in tt_thread */
struct tt_apc { void (WINAPI *fn)(ULONG_PTR); ULONG_PTR arg; void (*drop)(ULONG_PTR); struct tt_apc *next, *tail;
                uint32_t held; };   /* atomic, futex: util/apc_hold.h */
enum { APC_HELD = 1, APC_AWAITED, APC_DROPPED, APC_POOL_CAP = 64, TLS_APC_CAP = 4 };   /* the thread sleeps on it; it has ended, the completer frees it */
struct alignas(64) ApcPoolState {
    uint32_t lock = 0;
    struct tt_apc *head = NULL;
    size_t n = 0;
};
static ApcPoolState g_apc_pool;
static __thread struct tt_apc *tls_free_apcs = nullptr;
static __thread uint32_t tls_free_apcs_n = 0;
static __thread bool tls_apc_armed = false;
static TT_AI void apc_pool_lock(void) { tt_nosuspend_enter(); lk(&g_apc_pool.lock); }
static TT_AI void apc_pool_unlock(void)
{
    unlk(&g_apc_pool.lock);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(--tt_nosuspend == 0, 0)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) ms_nosuspend_slow();
    }
}
static void tls_apc_flush(void)
{
    tls_apc_armed = false;
    struct tt_apc *head = tls_free_apcs;
    if (!head) return;
    tls_free_apcs = nullptr;
    tls_free_apcs_n = 0;
    struct tt_apc *excess = nullptr;
    apc_pool_lock();
    while (head) {
        struct tt_apc *a = head;
        head = a->next;
        if (g_apc_pool.n < APC_POOL_CAP) {
            a->next = g_apc_pool.head;
            g_apc_pool.head = a;
            __atomic_store_n(&g_apc_pool.n, g_apc_pool.n + 1, __ATOMIC_RELAXED);
        } else {
            a->next = excess;
            excess = a;
        }
    }
    apc_pool_unlock();
    while (excess) {
        struct tt_apc *a = excess;
        excess = a->next;
        free(a);
    }
}
static WINAPI __attribute__((noinline, cold)) struct tt_apc *apc_alloc_slow_ms(void)
{
    struct tt_apc *a = nullptr;
    if (__atomic_load_n(&g_apc_pool.n, __ATOMIC_RELAXED) > 0) {
        apc_pool_lock();
        if ((a = g_apc_pool.head)) {
            g_apc_pool.head = a->next;
            __atomic_store_n(&g_apc_pool.n, g_apc_pool.n - 1, __ATOMIC_RELAXED);
        }
        apc_pool_unlock();
    }
    if (a) { memset(a, 0, sizeof *a); return a; }
    return (struct tt_apc *)calloc(1, sizeof *a);
}
static struct tt_apc *apc_alloc(void)
{
    struct tt_apc *a = tls_free_apcs;
    if (__builtin_expect(a != nullptr, 1)) {
        tls_free_apcs = a->next;
        tls_free_apcs_n--;
        memset(a, 0, sizeof *a);
        return a;
    }
    return apc_alloc_slow_ms();
}
static void apc_free(struct tt_apc *a)
{
    if (!a) return;
    if (__builtin_expect(tls_free_apcs_n < TLS_APC_CAP && !tt_unwind_ending, 1)) {
        if (__builtin_expect(tls_apc_armed, 1) || (tls_apc_armed = tls_free_objs_arm())) {
            a->next = tls_free_apcs;
            tls_free_apcs = a;
            tls_free_apcs_n++;
            return;
        }
    }
    if (__atomic_load_n(&g_apc_pool.n, __ATOMIC_RELAXED) < APC_POOL_CAP) {
        apc_pool_lock();
        if (g_apc_pool.n < APC_POOL_CAP) {
            a->next = g_apc_pool.head;
            g_apc_pool.head = a;
            __atomic_store_n(&g_apc_pool.n, g_apc_pool.n + 1, __ATOMIC_RELAXED);
            apc_pool_unlock();
            return;
        }
        apc_pool_unlock();
    }
    free(a);
}
/* The one APC of a waitable timer, as the one KAPC in Windows' timer object (sweep114 timer.*): while it is queued another
 * expiry queues nothing, so the routine runs once, with the time of the first; a cancel or a new set takes it out again;
 * after CloseHandle it still runs. u.timer.apc is it, or NULL without a routine. */
struct timer_call { void (WINAPI *fn)(void *, DWORD, DWORD); void *arg; uint64_t ft; };
struct timer_apc : tt_apc {
    timer_call call;
    tt_thread *on;   /* the thread it is queued on, or NULL; cleared under that thread's apc_lock */
    bool orphan;     /* the timer is gone: whoever takes it off the queue frees it (apc_lock) */
};
static WINAPI void timer_apc_run(ULONG_PTR p)
{
    const timer_call *c = (const timer_call *)p;
    if (c->fn && tt_code_callable((const void *)c->fn))
        c->fn(c->arg, (DWORD)c->ft, (DWORD)(c->ft >> 32));   /* PTIMERAPCROUTINE(arg, low, high): when it fired */
}

static __attribute__((noinline, cold)) void apc_await(struct tt_apc *a)
{
    uint32_t v = APC_HELD;
    if (__atomic_compare_exchange_n(&a->held, &v, (uint32_t)APC_AWAITED, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) v = APC_AWAITED;
    while (v) { tt_futex_wait(&a->held, v, NULL); v = __atomic_load_n(&a->held, __ATOMIC_ACQUIRE); }
}
extern bool tt_apc_late;   /* process_suspend.cpp */
static WINAPI __attribute__((noinline)) void run_apc_list(tt_thread *t, struct tt_apc **slot)
{
    for (;;) {
        timer_call tc;
        apc_lock(t);
        struct tt_apc *a = *slot;
        if (a) {
            if (a->next) a->next->tail = a->tail;
            __atomic_store_n(slot, a->next, __ATOMIC_RELEASE);
        } else { apc_unlock(t); return; }
        void (WINAPI *fn)(ULONG_PTR) = a->fn;
        ULONG_PTR arg = a->arg;
        if (fn == timer_apc_run) {   /* from here on the timer can queue it again, or free it */
            timer_apc *k = static_cast<timer_apc *>(a);
            tc = k->call; arg = (ULONG_PTR)&tc;
            if (!k->orphan) { a = NULL; __atomic_store_n(&k->on, (tt_thread *)NULL, __ATOMIC_RELEASE); }   /* (last: the timer may free it now) */
        }
        apc_unlock(t);
        if (a) {
            if (__builtin_expect(__atomic_load_n(&a->held, __ATOMIC_ACQUIRE) != 0, 0)) apc_await(a);
            if (fn == timer_apc_run) free(a);
            else apc_free(a);
        }
        /* (this one may never return, and only the first in the list brings a signal: the clock thread asks for the others) */
        if (slot == &t->special_apcs && __atomic_load_n(slot, __ATOMIC_ACQUIRE)) __atomic_store_n(&tt_apc_late, true, __ATOMIC_RELEASE);
        /* through ntdll!KiUserApcDispatcher, as Windows delivers it: its hooks and the instrumentation callback see it
         * (instrcb.cpp) */
#ifdef __x86_64__
        extern void tt_instr_apc(void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg);
        tt_instr_apc(fn, arg);
#else
        extern bool tt_instr_apc(void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg);
        if (!tt_instr_apc(fn, arg)) return;   /* NtContinue without its alertable flag: the next one waits */
#endif
        if (tt_current() != t) return;   /* it switched fibers and came back on another thread: the others stay with t */
    }
}
static WINAPI __attribute__((noinline)) void run_apcs(tt_thread *t) { run_apc_list(t, &t->apcs); }
__thread uintptr_t tt_special_run;   /* &run of the innermost run_special_now on this stack: a jump out of it (seh.cpp) and a fiber switch take it along */
/* one routine after the other: none starts inside another one's (SAV-5) */
static WINAPI __attribute__((noinline)) void run_special_now(tt_thread *t)
{
    volatile uintptr_t run = (uintptr_t)&run;
    while (__atomic_load_n(&t->special_apcs, __ATOMIC_ACQUIRE)) {   /* (again: one came between the last look at the list and the end of the mark) */
        if (tt_special_apc_busy((uintptr_t)&run)) { __atomic_store_n(&tt_apc_late, true, __ATOMIC_RELEASE); return; }
        tt_special_run = (uintptr_t)&run;
        run_apc_list(t, &t->special_apcs);
        tt_special_run = 0;
        t = tt_current();
    }
    run = 0;
}
static WINAPI __attribute__((noinline)) void run_special_apcs(tt_thread *t)
{
    if (tt_nosuspend) __atomic_store_n(&tt_apc_late, true, __ATOMIC_RELEASE);   /* a wait of the runtime's own under one of its locks: later */
    else run_special_now(t);
}
void tt_run_special_apcs(void) { run_special_apcs(tt_current()); }
static TT_AI bool apc_pending(tt_thread *t) { return __atomic_load_n(&t->apcs, __ATOMIC_ACQUIRE) != NULL; }
static TT_AI bool special_apc_pending(tt_thread *t) { return __atomic_load_n(&t->special_apcs, __ATOMIC_ACQUIRE) != NULL; }
static TT_AI bool alert_pending(tt_thread *t) { return __atomic_load_n(&t->user_alerted, __ATOMIC_ACQUIRE) != 0; }
static TT_AI bool alert_take(tt_thread *t) { return __atomic_exchange_n(&t->user_alerted, 0, __ATOMIC_ACQ_REL) != 0; }

void tt_apc_drop_free(ULONG_PTR p) { free((void *)p); }
void tt_sock_apc_kick(tt_thread *t);   /* ws2_32.cpp */
static WINAPI __attribute__((noinline, cold)) void apc_free_ms(struct tt_apc *a) { apc_free(a); }
static WINAPI __attribute__((noinline, cold)) void ms_sock_apc_kick(tt_thread *t) { tt_sock_apc_kick(t); }
static TT_AI int apc_append(tt_thread *t, struct tt_apc **slot, struct tt_apc *a)   /* 0: t has ended; 2: it is the only one in the list */
{
    a->next = NULL; a->tail = a;
    apc_lock(t);
    if (tt_apc_closed(t)) { apc_unlock(t); return 0; }
    struct tt_apc *head = *slot;
    if (head) { head->tail->next = a; head->tail = a; }
    else __atomic_store_n(slot, a, __ATOMIC_RELEASE);
    apc_unlock(t);
    return head ? 1 : 2;
}
/* 0-spill local user-APC enqueue for tt_QueueUserAPC (TLS-pooled fast path, cold WINAPI fallbacks). */
static TT_AI bool queue_user_apc_local(tt_thread *t, void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg)
{
    if (__builtin_expect(tt_apc_closed(t), 0)) return false;
    struct tt_apc *a = tls_free_apcs;
    if (__builtin_expect(a != nullptr, 1)) {
        tls_free_apcs = a->next;
        tls_free_apcs_n--;
    } else {
        a = apc_alloc_slow_ms();
        if (__builtin_expect(!a, 0)) return false;
    }
    a->fn = fn;
    a->arg = arg;
    a->drop = nullptr;
    a->held = 0;
    if (__builtin_expect(!apc_append(t, &t->apcs, a), 0)) {
        apc_free_ms(a);
        return false;
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(__atomic_load_n(&t->sock_wait, __ATOMIC_RELAXED) != 0, 0)) ms_sock_apc_kick(t);
    tt_thread_wake(t);
    return true;
}
/* first: whether it is the only one in the list */
static struct tt_apc *queue_apc_link(tt_thread *t, struct tt_apc **slot, void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg, void (*drop)(ULONG_PTR) = nullptr, uint32_t held = 0,
                                     bool *first = nullptr)
{
    if (tt_apc_closed(t)) {
        if (drop) drop(arg);
        return NULL;
    }
    struct tt_apc *a = apc_alloc();
    if (!a) {
        if (drop) drop(arg);
        return NULL;
    }
    a->fn = fn; a->arg = arg; a->drop = drop; a->held = held;
    if (int r = apc_append(t, slot, a)) { if (first) *first = r == 2; return a; }
    apc_free(a);
    if (drop) drop(arg);
    return NULL;
}
static void apc_wake_thread(tt_thread *t)
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);   /* pairs with the waiter's sock_wait store before it looks at apcs */
    /* (The kick may land after the waiter cleared sock_wait: SIG_SOCKWAKE stays blocked outside the
       Winsock ppolls, so it costs one spurious EINTR in the thread's next Winsock wait, which retries.
       Nothing may unblock that signal elsewhere.) */
    if (__atomic_load_n(&t->sock_wait, __ATOMIC_RELAXED)) tt_sock_apc_kick(t);
    tt_thread_wake(t);
}
/* as apc_append */
static int queue_apc_to(tt_thread *t, struct tt_apc **slot, void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg, void (*drop)(ULONG_PTR) = nullptr)
{
    bool first = false;
    if (!queue_apc_link(t, slot, fn, arg, drop, 0, &first)) return 0;
    apc_wake_thread(t);
    return first ? 2 : 1;
}
/* also from native threads (socket completion routines, timers): touches no TEB */
bool tt_queue_apc(tt_thread *t, void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg, void (*drop)(ULONG_PTR))
{
    if (!t) { if (drop) drop(arg); return false; }
    return queue_apc_to(t, &t->apcs, fn, arg, drop);
}
bool tt_queue_special_apc(tt_thread *t, void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg, void (*drop)(ULONG_PTR))
{
    if (!t) { if (drop) drop(arg); return false; }
    extern bool tt_special_apc_ready(tt_thread *t);   /* process_suspend.cpp */
    extern void tt_special_apc_lead(tt_thread *t);
    const bool self = t == tt_current(), lead = !self && tt_special_apc_ready(t);
    tt_nosuspend_enter();   /* (stopped or ended between the two it would hold up the routines of all others: they send no signal) */
    const int r = queue_apc_to(t, &t->special_apcs, fn, arg, drop);
    if (r == 2 && lead) tt_special_apc_lead(t);   /* (one signal for the whole list. Bug: one each; a thread that got them faster ran nothing but the handler) */
    tt_nosuspend_leave();
    if (r && self) run_special_now(t);
    return r != 0;
}
struct tt_apc *tt_apc_hold_raw(tt_thread *t, void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg)
{
    tt_nosuspend_enter();
    struct tt_apc *a = queue_apc_link(t, &t->apcs, fn, arg, tt_apc_drop_free, APC_HELD);
    if (!a) tt_nosuspend_leave();
    return a;
}
void tt_apc_let_go(tt_thread *t, struct tt_apc *a)
{
    if (!a) return;
    tt_test_io_pause_if_on(11);
    const uint32_t was = __atomic_exchange_n(&a->held, 0u, __ATOMIC_ACQ_REL);   /* (from here on it is the thread's, which frees it) */
    if (was == APC_DROPPED) { a->drop(a->arg); apc_free(a); }
    else {
        if (was == APC_AWAITED) tt_futex_wake(&a->held, 1);
        apc_wake_thread(t);
    }
    tt_nosuspend_leave();
}
static void drop_apc_chain(struct tt_apc *a)
{
    while (a) {
        struct tt_apc *next = a->next;
        if (__atomic_load_n(&a->held, __ATOMIC_ACQUIRE) && __atomic_exchange_n(&a->held, (uint32_t)APC_DROPPED, __ATOMIC_ACQ_REL)) { a = next; continue; }
        if (a->drop) a->drop(a->arg);
        if (a->fn == timer_apc_run) free(a);
        else apc_free(a);
        a = next;
    }
}
/* takes k (the timer locked, or gone) off the queue it is on */
static void timer_apc_dequeue(timer_apc *k)
{
    tt_thread *t = __atomic_load_n(&k->on, __ATOMIC_ACQUIRE);   /* (pinned: SetWaitableTimer) */
    if (!t) return;
    apc_lock(t);
    if (k->on) {
        struct tt_apc *head = t->apcs, *prev = NULL;
        for (struct tt_apc *a = head; a != k; a = a->next) prev = a;
        if (prev) {
            prev->next = k->next;
            if (head->tail == k) head->tail = prev;
        } else {
            if (k->next) k->next->tail = k->tail;
            __atomic_store_n(&t->apcs, k->next, __ATOMIC_RELEASE);
        }
        k->on = NULL;
    }
    apc_unlock(t);
}
/* apc_lock held, the queue taken from the thread: the timers' APCs leave the chain */
static struct tt_apc *timer_apcs_leave(struct tt_apc *chain)
{
    for (struct tt_apc **pp = &chain; struct tt_apc *a = *pp; ) {
        if (a->fn != timer_apc_run) { pp = &a->next; continue; }
        *pp = a->next;
        timer_apc *k = static_cast<timer_apc *>(a);
        if (k->orphan) free(k);
        else __atomic_store_n(&k->on, (tt_thread *)NULL, __ATOMIC_RELEASE);   /* (last: the timer may free it now) */
    }
    return chain;
}
void tt_apc_drain_free(tt_thread *t)
{
    if (!t) return;
    apc_lock(t);
    __atomic_store_n(&t->apc_closed, 1, __ATOMIC_RELEASE);
    struct tt_apc *a1 = timer_apcs_leave(__atomic_exchange_n(&t->apcs, (struct tt_apc *)NULL, __ATOMIC_ACQ_REL));
    struct tt_apc *a2 = __atomic_exchange_n(&t->special_apcs, (struct tt_apc *)NULL, __ATOMIC_ACQ_REL);
    apc_unlock(t);
    drop_apc_chain(a1);
    drop_apc_chain(a2);
}
WINAPI void tt_alert_thread(tt_thread *t)
{
    __atomic_store_n(&t->user_alerted, 1, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (__atomic_load_n(&t->sock_wait, __ATOMIC_RELAXED)) tt_sock_apc_kick(t);
    tt_thread_wake(t);
}
WINAPI void tt_run_apcs(void)
{
    tt_thread *me = tt_current();
    if (!me) return;
    if (special_apc_pending(me)) run_special_apcs(me);
    if (apc_pending(me)) run_apcs(me);
}

/* wake a thread blocked in a wait or in GetMessage (used when posting messages and APCs) */
static WINAPI __attribute__((noinline, cold)) void thread_wake_fd(tt_thread *t)
{
    tt_nosuspend_enter();
    __atomic_add_fetch(&t->msg_wake_busy, 1, __ATOMIC_SEQ_CST);
    int f = __atomic_load_n(&t->msg_wake_fd1, __ATOMIC_SEQ_CST);
    if (f) {
        uint64_t one = 1;
        ssize_t w;
        do { w = write(f - 1, &one, sizeof one); } while (w < 0 && errno == EINTR);
    }
    __atomic_sub_fetch(&t->msg_wake_busy, 1, __ATOMIC_SEQ_CST);
    tt_nosuspend_leave();
}
WINAPI void tt_thread_wake(tt_thread *t)
{
    __atomic_add_fetch(&t->wake_seq, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&t->wake_sleeping, __ATOMIC_SEQ_CST))
        ms_futex_wake(&t->wake_seq, 1);
    if (__builtin_expect(__atomic_load_n(&t->msg_wake_fd1, __ATOMIC_RELAXED) != 0, 0)) thread_wake_fd(t);   /* orpc.cpp's STA wait */
}
/* Message-queue wake: only bumps wake_seq / wakes futex when the target thread is actually in a
 * message wait (msg_waiting > 0) or an STA COM modal wait (msg_wake_fd1 != 0). Paired with SEQ_CST
 * increments of msg_waiting before checking the queue so no message wake can be lost, while
 * 1000 Hz WM_MOUSEMOVE never spuriously wakes threads out of WaitOnAddress / WaitFor*Objects. */
WINAPI void tt_thread_wake_msg(tt_thread *t)
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (__atomic_load_n(&t->msg_waiting, __ATOMIC_ACQUIRE) ||
        __builtin_expect(__atomic_load_n(&t->msg_wake_fd1, __ATOMIC_ACQUIRE) != 0, 0))
        tt_thread_wake(t);
}

/* ---- waiting ---- */
__thread uint32_t tt_stops;   /* how often this thread was stopped and went on (process_suspend.cpp) */
/* stops: tt_stops when the caller's wait began to look at its objects, now if it is in none */
static __attribute__((noinline)) int64_t timer_look_sysv(tt_object *o, uint32_t stops = tt_stops);
static WINAPI __attribute__((noinline)) int64_t timer_look(tt_object *o, uint32_t stops = tt_stops);
/* o->sock_ev_dirty is set: look at the object before it is waited for. When it has to be looked at again (CLOCK_MONOTONIC ns);
 * INT64_MAX: whoever changes it wakes its waiters */
static __attribute__((noinline, cold)) int64_t look_first_sysv(tt_object *o, uint32_t stops = tt_stops)
{
    if (o->type == TT_OBJ_TIMER) return timer_look_sysv(o, stops);
    tt_sock_ev_flush(o);
    return INT64_MAX;
}
static WINAPI __attribute__((noinline, cold)) int64_t ms_look_first(tt_object *o, uint32_t stops = tt_stops)
{
    return look_first_sysv(o, stops);
}
static WINAPI __attribute__((noinline, cold)) void ms_proc_sync(tt_object *o) { tt_spawn_sync_obj(o); }
static WINAPI __attribute__((noinline, cold)) bool ms_call_extra(bool (*f)(void)) { return f(); }
/* Spinning before sleeping. A thread about to sleep in a wait first watches its wait block for
 * a few microseconds: when the object comes within that time (thread ping-pong, job queues, a
 * short critical section), neither side pays a context switch, and the signaller skips the futex
 * wake (the waiter is not marked sleeping). Windows does not do this. The waiter is queued while
 * it spins, so the semantics are unchanged. Adaptive per thread: after 2 spins in a row that
 * came to nothing (long waits: idle workers, UI threads), it only probes every 32nd wait, so a
 * thread whose waits are long pays negligible spin overhead. 20 us is enough for two-thread
 * ping-pong and LIFO spinning-waiter handoff without double-spinning on top of app spin loops.
 * TITANIA_WAIT_SPIN_US sets the budget (0 turns it off). */
int wait_spin = -1;   /* pause iterations (iocp.cpp reads it, too) */
/* Separate per-thread adaptive spin trackers for kernel-object waits, user-mode
 * WaitOnAddress/CONDITION_VARIABLE, CRITICAL_SECTION, and SRWLOCK so long waits never disable
 * spinning on short handoffs. Gradual miss decay (if (m) m-- on hit), capped at skip threshold 3:
 * 1 miss -> n>>1, 2 misses -> n>>2, >=3 misses -> skip 15/16 and probe at n>>2 (always >= 1). */
struct spin_adapt { unsigned misses, skips; };
/* Direct-mapped TLS cache keyed by objs[0] so one long GPU/present wait per frame does not disable
 * spinning on tight intra-frame handoff objects on the same thread (SJ-SCHED-3). */
struct obj_spin_slot { const tt_object *key; spin_adapt st; };
static constexpr unsigned OBJ_SPIN_SLOTS = 16;
static __thread obj_spin_slot obj_spin_cache[OBJ_SPIN_SLOTS];
static TT_AI spin_adapt *obj_spin_for(const tt_object *o)
{
    uintptr_t h = (uintptr_t)o;
    h = (h >> 6) ^ (h >> 10) ^ (h >> 14);
    obj_spin_slot *s = &obj_spin_cache[h & (OBJ_SPIN_SLOTS - 1u)];
    if (s->key != o) {
        s->key = o;
        s->st.misses = 0;
        s->st.skips = 0;
    }
    return &s->st;
}
static __thread spin_adapt addr_spin_state;
static __thread spin_adapt cs_spin_state;
static __thread spin_adapt srw_spin_state;
static TT_AI int spin_adapt_budget(spin_adapt *st, int n)
{
    if (n <= 0) return 0;
    unsigned m = st->misses;
    if (m >= 3u) {
        if (++st->skips < 16u) return 0;
        st->skips = 0;
        return (n + 3) >> 2;
    }
    st->skips = 0;
    if (m == 2u) return (n + 3) >> 2;
    if (m == 1u) return (n + 1) >> 1;
    return n;
}
static TT_AI void spin_adapt_hit(spin_adapt *st) { if (st->misses) st->misses--; }
static TT_AI void spin_adapt_miss(spin_adapt *st) { if (st->misses < 3u) st->misses++; }
static WINAPI __attribute__((noinline, cold)) int ms_wait_spin_init(void)
{
    const char *e = getenv("TITANIA_WAIT_SPIN_US");
    int us = e ? atoi(e) : 20, v = 0;
    extern bool tt_process_one_cpu(void);
    const bool one = tt_process_one_cpu();   /* who it would wait for cannot run meanwhile */
    if (us > 0 && !one) {
        /* Take the minimum of 5 un-preempted samples so startup scheduling jitter cannot
         * collapse wait_spin to 1 for the entire process lifetime. */
        int64_t best_ns = INT64_MAX;
        for (int s = 0; s < 5; s++) {
            struct timespec a, b;
            clock_gettime(CLOCK_MONOTONIC, &a);
            for (int i = 0; i < 500; i++) __builtin_ia32_pause();
            clock_gettime(CLOCK_MONOTONIC, &b);
            int64_t ns = (int64_t)(b.tv_sec - a.tv_sec) * 1000000000LL + (int64_t)(b.tv_nsec - a.tv_nsec);
            if (ns > 0 && ns < best_ns) best_ns = ns;
        }
        if (best_ns == INT64_MAX || best_ns < 500) best_ns = 500;
        int64_t it = (int64_t)us * 500000LL / best_ns;
        v = it < 1 ? 1 : it > 1000000 ? 1000000 : (int)it;
    }
    __atomic_store_n(&wait_spin, v, __ATOMIC_SEQ_CST);
    if (tt_process_one_cpu() != one) __atomic_store_n(&wait_spin, -1, __ATOMIC_RELAXED);   /* (changed meanwhile: again) */
    return v;
}
void tt_wait_spin_reset(void) { __atomic_store_n(&wait_spin, -1, __ATOMIC_RELAXED); }   /* the process mask has one processor now, or more again */

/* the spin budget in pause iterations (iocp.cpp spins the same way before a port wait sleeps) */
WINAPI __attribute__((no_stack_protector)) int tt_wait_spin_budget(void)
{
    int n = __atomic_load_n(&wait_spin, __ATOMIC_RELAXED);
    return n < 0 ? ms_wait_spin_init() : n;
}
/* H8LP-1: Fair contended path for waiter-count futex locks (handle_lock_slow, lock_slow, port_lock_slow).
 * Respects single-CPU spin skip (wait_spin == 0), breaks immediately without spin-stealing when kernel
 * sleepers are queued ((v & ~1u) != 0), and yields briefly (<= 100 us) when the lock just unlocked with
 * sleepers queued so a waking sleeper acquires before a busy re-locker can barge ahead. */
WINAPI TT_NOSP __attribute__((noinline, cold)) void tt_count_lock_acquire_slow(uint32_t *l, int max_spin)
{
    int budget = __atomic_load_n(&wait_spin, __ATOMIC_RELAXED);
    if (__builtin_expect(budget < 0, 0)) budget = ms_wait_spin_init();
    int spin = budget <= 0 ? 0 : (budget < max_spin ? budget : max_spin);
    bool yield_once = false;
    for (int i = 0; i < spin; i++) {
        uint32_t v = __atomic_load_n(l, __ATOMIC_RELAXED);
        if (__builtin_expect((v & ~1u) != 0, 0)) { yield_once = !(v & 1u); break; }
        if (!(v & 1u)) {
            if (__atomic_compare_exchange_n(l, &v, 1u, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
            continue;
        }
        __builtin_ia32_pause();
    }
    if (!yield_once && spin == 0) {
        uint32_t v = __atomic_load_n(l, __ATOMIC_RELAXED);
        yield_once = ((v & ~1u) != 0 && !(v & 1u));
    }
    uint32_t v = __atomic_add_fetch(l, 2u, __ATOMIC_RELAXED);
    for (;;) {
        if (!(v & 1u)) {
            if (!yield_once || (v & ~1u) <= 2u) {
                if (__atomic_compare_exchange_n(l, &v, (v - 2u) | 1u, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
                continue;
            }
            yield_once = false;
            struct timespec rel = { 0, 100000L };   /* 100 us bound: dead/suspended waiter cannot deadlock */
            tt_count_lock_wait = l;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_ns_blocked++;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_count_lock_stop(l)) { v = __atomic_load_n(l, __ATOMIC_RELAXED); continue; }
            tt_promote_nested_suspend();
            ms_futex_wait(l, v, &rel);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_ns_blocked--;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_count_lock_wait = NULL;
            v = __atomic_load_n(l, __ATOMIC_RELAXED);
            continue;
        }
        yield_once = false;
        tt_count_lock_wait = l;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked++;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_count_lock_stop(l)) { v = __atomic_load_n(l, __ATOMIC_RELAXED); continue; }
        tt_promote_nested_suspend();
        ms_futex_wait(l, v, NULL);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked--;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_count_lock_wait = NULL;
        v = __atomic_load_n(l, __ATOMIC_RELAXED);
    }
}

/* H64-PRF-01: Compact 4-byte suspend-safe, 0-spill reader-writer lock (tt::FastRwLock).
 * Bit layout of state:
 *   bit  0      (FRW_EXCL):       exclusive writer holds the lock
 *   bit  1      (FRW_RWAIT):      >= 1 reader may be sleeping on FRW_BIT_READ
 *   bit  2      (FRW_RTURN):      readers' turn after exclusive unlock with both readers & writers queued
 *   bits 3..14  (FRW_WWAIT_MASK): queued writer count (+FRW_WWAIT_ONE each, up to 4095)
 *   bits 15..31 (FRW_RD_MASK):    active reader count (+FRW_RD_ONE each, up to 131071)
 * Global invariant: FRW_RWAIT != 0 ==> (FRW_EXCL != 0 || FRW_WWAIT_MASK != 0).
 * Contended sleeps run under nested tt_nosuspend_enter() + tt_ns_blocked++ so SuspendThread never
 * parks a thread mid-wait (preventing leaked waiter counts or lock-holder deadlocks) and preserve errno. */
#define FRW_EXCL        1u
#define FRW_RWAIT       2u
#define FRW_RTURN       4u
#define FRW_WWAIT_ONE   (1u << 3)
#define FRW_WWAIT_MASK  (0xFFFu << 3)
#define FRW_RD_ONE      (1u << 15)
#define FRW_RD_MASK     (0x1FFFFu << 15)
#define FRW_BIT_EXCL    1u
#define FRW_BIT_READ    2u

static TT_AI void fast_rwlock_ns_leave(void)
{
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(--tt_nosuspend == 0, 1)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) ms_nosuspend_slow();
    }
}
static TT_AI int fast_rwlock_spin_limit(void)
{
    int budget = __atomic_load_n(&wait_spin, __ATOMIC_RELAXED);
    if (__builtin_expect(budget < 0, 0)) budget = ms_wait_spin_init();
    if (budget <= 0) return 0;
    return budget < 64 ? budget : 64;
}
static WINAPI __attribute__((noinline, cold)) void fast_rwlock_rdlock_slow(tt::FastRwLock *l)
{
    int saved_errno = errno;
    int spin = fast_rwlock_spin_limit();
    for (int i = 0; i < spin; i++) {
        uint32_t v = __atomic_load_n(&l->state, __ATOMIC_RELAXED);
        if (__builtin_expect((v & (FRW_RWAIT | FRW_WWAIT_MASK)) != 0, 0)) break;
        if (!(v & FRW_EXCL) && (v & FRW_RD_MASK) != FRW_RD_MASK) {
            if (__atomic_compare_exchange_n(&l->state, &v, v + FRW_RD_ONE, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                errno = saved_errno;
                return;
            }
            continue;
        }
        __builtin_ia32_pause();
    }
    tt_nosuspend_enter();
    tt_ns_blocked++;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_promote_nested_suspend();
    bool slept = false;
    for (;;) {
        uint32_t v = __atomic_load_n(&l->state, __ATOMIC_RELAXED);
        bool can_enter = !(v & FRW_EXCL) && (!(v & FRW_WWAIT_MASK) || (slept && (v & FRW_RTURN)));
        if (can_enter && (v & FRW_RD_MASK) != FRW_RD_MASK) {
            if (__atomic_compare_exchange_n(&l->state, &v, v + FRW_RD_ONE, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                break;
            continue;
        }
        if ((v & FRW_RD_MASK) == FRW_RD_MASK) { __builtin_ia32_pause(); continue; }
        if (!(v & FRW_RWAIT)) {
            if (!__atomic_compare_exchange_n(&l->state, &v, v | FRW_RWAIT, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                continue;
            v |= FRW_RWAIT;
        }
        tt_wait_syscall(SYS_futex, &l->state, FUTEX_WAIT_BITSET_PRIVATE, v, NULL, NULL, FRW_BIT_READ);
        slept = true;
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_ns_blocked--;
    tt_nosuspend_leave();
    errno = saved_errno;
}
static WINAPI __attribute__((noinline, cold)) void fast_rwlock_wrlock_slow(tt::FastRwLock *l, bool ns)
{
    int saved_errno = errno;
    int spin = fast_rwlock_spin_limit();
    for (int i = 0; i < spin; i++) {
        uint32_t v = __atomic_load_n(&l->state, __ATOMIC_RELAXED);
        if (__builtin_expect((v & FRW_WWAIT_MASK) != 0, 0)) break;
        if ((v & (FRW_EXCL | FRW_RD_MASK | FRW_RTURN)) == 0) {
            if (__atomic_compare_exchange_n(&l->state, &v, v | FRW_EXCL, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                errno = saved_errno;
                return;
            }
            continue;
        }
        __builtin_ia32_pause();
    }
    if (ns) {
        tt_nosuspend_enter();
        tt_ns_blocked++;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_promote_nested_suspend();
    }
    bool registered = false;
    for (;;) {
        uint32_t v = __atomic_load_n(&l->state, __ATOMIC_RELAXED);
        if ((v & (FRW_EXCL | FRW_RD_MASK | FRW_RTURN)) == 0) {
            uint32_t nv = (registered ? (v - FRW_WWAIT_ONE) : v) | FRW_EXCL;
            if (__atomic_compare_exchange_n(&l->state, &v, nv, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                break;
            continue;
        }
        if (!registered) {
            if ((v & FRW_WWAIT_MASK) == FRW_WWAIT_MASK) { __builtin_ia32_pause(); continue; }
            uint32_t nv = v + FRW_WWAIT_ONE;
            if (!__atomic_compare_exchange_n(&l->state, &v, nv, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                continue;
            registered = true;
            v = nv;
        }
        if ((v & (FRW_EXCL | FRW_RD_MASK | FRW_RTURN)) == FRW_RTURN) {
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            ts.tv_nsec += 2000000;
            if (ts.tv_nsec >= 1000000000) { ts.tv_sec++; ts.tv_nsec -= 1000000000; }
            if (tt_wait_syscall(SYS_futex, &l->state, FUTEX_WAIT_BITSET_PRIVATE, v, &ts, NULL, FRW_BIT_EXCL) < 0 && errno == ETIMEDOUT)
                __atomic_compare_exchange_n(&l->state, &v, v & ~FRW_RTURN, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
            continue;
        }
        tt_wait_syscall(SYS_futex, &l->state, FUTEX_WAIT_BITSET_PRIVATE, v, NULL, NULL, FRW_BIT_EXCL);
    }
    if (ns) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked--;
        tt_nosuspend_leave();
    }
    errno = saved_errno;
}
#if defined(__x86_64__)
extern "C" WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall6_ms(long nr, long a1, long a2, long a3, long a4, long a5, long a6);
static WINAPI __attribute__((noinline, cold)) long frw_futex_wake_bitset_trace(uint32_t *addr, int n, uint32_t mask)
{
    int saved_errno = errno;
    long r = tt_wake_syscall(SYS_futex, addr, FUTEX_WAKE_BITSET_PRIVATE, n, NULL, NULL, mask);
    errno = saved_errno;
    return r;
}
#endif
static WINAPI TT_NOSP __attribute__((noinline, cold)) long frw_futex_wake_bitset(uint32_t *addr, int n, uint32_t mask)
{
#if defined(__x86_64__)
    if (__builtin_expect(tt_wake_syscall == syscall, 1)) {
        long r = tt_host_syscall6_ms(SYS_futex, (long)(uintptr_t)addr, FUTEX_WAKE_BITSET_PRIVATE, (long)n, 0, 0, (long)mask);
        return (unsigned long)r >= (unsigned long)-4095L ? -1 : r;
    }
    return frw_futex_wake_bitset_trace(addr, n, mask);
#else
    int saved_errno = errno;
    long r = tt_wake_syscall(SYS_futex, addr, FUTEX_WAKE_BITSET_PRIVATE, n, NULL, NULL, mask);
    errno = saved_errno;
    return r;
#endif
}
static WINAPI TT_NOSP __attribute__((noinline, cold)) void fast_rwlock_rdunlock_slow(tt::FastRwLock *l)
{
    uint32_t v = __atomic_load_n(&l->state, __ATOMIC_ACQUIRE);
    while ((v & FRW_RTURN) && !(v & (FRW_EXCL | FRW_RD_MASK))) {
        if (__atomic_compare_exchange_n(&l->state, &v, v & ~FRW_RTURN, true, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
            v &= ~FRW_RTURN;
            break;
        }
    }
    if ((v & FRW_WWAIT_MASK) && !(v & (FRW_EXCL | FRW_RD_MASK)))
        frw_futex_wake_bitset(&l->state, 1, FRW_BIT_EXCL);
}
static WINAPI TT_NOSP __attribute__((noinline, cold)) void fast_rwlock_wrunlock_slow(tt::FastRwLock *l)
{
    uint32_t v = __atomic_load_n(&l->state, __ATOMIC_RELAXED);
    for (;;) {
        if ((v & FRW_WWAIT_MASK) && (v & FRW_RWAIT)) {
            if (__atomic_compare_exchange_n(&l->state, &v, (v & ~(FRW_EXCL | FRW_RWAIT)) | FRW_RTURN, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
                if (frw_futex_wake_bitset(&l->state, INT32_MAX, FRW_BIT_READ) <= 0) {
                    v = __atomic_load_n(&l->state, __ATOMIC_ACQUIRE);
                    while ((v & FRW_RTURN) && !(v & (FRW_EXCL | FRW_RD_MASK))) {
                        if (__atomic_compare_exchange_n(&l->state, &v, v & ~FRW_RTURN, true, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
                            v &= ~FRW_RTURN;
                            break;
                        }
                    }
                    if ((v & FRW_WWAIT_MASK) && !(v & (FRW_EXCL | FRW_RD_MASK)))
                        frw_futex_wake_bitset(&l->state, 1, FRW_BIT_EXCL);
                }
                break;
            }
        } else if (v & FRW_WWAIT_MASK) {
            if (__atomic_compare_exchange_n(&l->state, &v, v & ~FRW_EXCL, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
                frw_futex_wake_bitset(&l->state, 1, FRW_BIT_EXCL);
                break;
            }
        } else {
            if (__atomic_compare_exchange_n(&l->state, &v, v & ~(FRW_EXCL | FRW_RWAIT), true, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
                if (v & FRW_RWAIT)
                    frw_futex_wake_bitset(&l->state, INT32_MAX, FRW_BIT_READ);
                break;
            }
        }
    }
}
WINAPI TT_NOSP void tt_fast_rwlock_rdlock_ns(tt::FastRwLock *l)
{
    tt_nosuspend_enter();
    uint32_t v = __atomic_load_n(&l->state, __ATOMIC_RELAXED);
    while (__builtin_expect(!(v & (FRW_EXCL | FRW_WWAIT_MASK)) && (v & FRW_RD_MASK) != FRW_RD_MASK, 1)) {
        if (__builtin_expect(__atomic_compare_exchange_n(&l->state, &v, v + FRW_RD_ONE, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 1))
            return;
    }
    fast_rwlock_rdlock_slow(l);
}
WINAPI TT_NOSP void tt_fast_rwlock_wrlock_ns(tt::FastRwLock *l)
{
    tt_nosuspend_enter();
    uint32_t z = 0;
    if (__builtin_expect(__atomic_load_n(&l->state, __ATOMIC_RELAXED) == 0 &&
                         __atomic_compare_exchange_n(&l->state, &z, FRW_EXCL, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 1))
        return;
    fast_rwlock_wrlock_slow(l, true);
}
WINAPI TT_NOSP void tt_fast_rwlock_rdunlock_ns(tt::FastRwLock *l)
{
    uint32_t v = __atomic_sub_fetch(&l->state, FRW_RD_ONE, __ATOMIC_RELEASE);
    if (__builtin_expect((v & FRW_RD_MASK) == 0 && (v & (FRW_RTURN | FRW_WWAIT_MASK)) != 0, 0))
        fast_rwlock_rdunlock_slow(l);
    fast_rwlock_ns_leave();
}
WINAPI TT_NOSP void tt_fast_rwlock_wrunlock_ns(tt::FastRwLock *l)
{
    uint32_t exp = FRW_EXCL;
    if (__builtin_expect(!__atomic_compare_exchange_n(&l->state, &exp, 0u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED), 0))
        fast_rwlock_wrunlock_slow(l);
    fast_rwlock_ns_leave();
}
WINAPI TT_NOSP void tt_fast_rwlock_unlock_ns(tt::FastRwLock *l)
{
    if (__atomic_load_n(&l->state, __ATOMIC_RELAXED) & FRW_EXCL) {
        uint32_t exp = FRW_EXCL;
        if (__builtin_expect(!__atomic_compare_exchange_n(&l->state, &exp, 0u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED), 0))
            fast_rwlock_wrunlock_slow(l);
    } else {
        uint32_t v = __atomic_sub_fetch(&l->state, FRW_RD_ONE, __ATOMIC_RELEASE);
        if (__builtin_expect((v & FRW_RD_MASK) == 0 && (v & (FRW_RTURN | FRW_WWAIT_MASK)) != 0, 0))
            fast_rwlock_rdunlock_slow(l);
    }
    fast_rwlock_ns_leave();
}
WINAPI TT_NOSP void tt_fast_rwlock_wrlock_plain(tt::FastRwLock *l)
{
    uint32_t z = 0;
    if (__builtin_expect(__atomic_load_n(&l->state, __ATOMIC_RELAXED) == 0 &&
                         __atomic_compare_exchange_n(&l->state, &z, FRW_EXCL, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 1))
        return;
    fast_rwlock_wrlock_slow(l, false);
}
WINAPI TT_NOSP void tt_fast_rwlock_unlock_plain(tt::FastRwLock *l)
{
    if (__atomic_load_n(&l->state, __ATOMIC_RELAXED) & FRW_EXCL) {
        uint32_t exp = FRW_EXCL;
        if (__builtin_expect(!__atomic_compare_exchange_n(&l->state, &exp, 0u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED), 0))
            fast_rwlock_wrunlock_slow(l);
    } else {
        uint32_t v = __atomic_sub_fetch(&l->state, FRW_RD_ONE, __ATOMIC_RELEASE);
        if (__builtin_expect((v & FRW_RD_MASK) == 0 && (v & (FRW_RTURN | FRW_WWAIT_MASK)) != 0, 0))
            fast_rwlock_rdunlock_slow(l);
    }
}

/* lock all objects of a wait-all in address order, then the pages of those that are shared by now (SHE-4) in inode order */
struct all_locks { tt_object *sorted[64]; tt_object *pages[64]; int n, npages; };
static WINAPI __attribute__((noinline)) void all_lock(all_locks *l)
{
    for (int i = 0; i < l->n; i++) olock(l->sorted[i]);
    l->npages = 0;
    for (int i = 0; i < l->n; i++) {
        tt_object *o = l->sorted[i];
        if (!o->sh) continue;
        bool dup = false;
        for (int j = 0; j < l->npages; j++) if (l->pages[j]->sh->p == o->sh->p) dup = true;
        if (dup) continue;
        int k = l->npages++;
        while (k > 0 && l->pages[k - 1]->sh->id > o->sh->id) { l->pages[k] = l->pages[k - 1]; k--; }
        l->pages[k] = o;
    }
    if (__builtin_expect(l->npages > 0, 0)) ms_pages_lock(l->pages, l->npages);
}
static WINAPI __attribute__((noinline)) void all_unlock(all_locks *l)
{
    if (__builtin_expect(l->npages > 0, 0)) ms_pages_unlock(l->pages, l->npages);
    for (int i = l->n - 1; i >= 0; i--) ounlock(l->sorted[i]);
}
/* all locks held */
static TT_AI void all_try_locked(tt_wait_q *q)
{
    if (__atomic_load_n(&q->signaled, __ATOMIC_ACQUIRE) != Q_PENDING) return;
    bool ab = false;
    for (DWORD i = 0; i < q->count; i++) { if (!obj_signaled(q->objs[i], q->tid)) return; ab |= obj_abandoned(q->objs[i]); }
    if (q_claim(q, ab ? Q_ABANDONED : 0))
        for (DWORD i = 0; i < q->count; i++) { satisfy(q->objs[i], q->tid, q->thread); q_unlink_held(q, q->objs[i], i); }
}
/* wait-any: try object i (not linked or linked, either way) */
static WINAPI __attribute__((noinline)) void any_try_shared_locked_ms(tt_wait_q *q, tt_object *o, DWORD i)
{
    tt_shobj_lock(o);
    if (__atomic_load_n(&q->signaled, __ATOMIC_ACQUIRE) == Q_PENDING && obj_signaled<true>(o, q->tid)
        && q_claim(q, (int)i | (obj_abandoned(o) ? Q_ABANDONED : 0))) {
        satisfy(o, q->tid, q->thread);
        q_unlink_held(q, o, i);
    }
    tt_shobj_unlock(o);
    ounlock(o);
}
static TT_AI void any_try(tt_wait_q *q, DWORD i)
{
    tt_object *o = q->objs[i];
    olock(o);
    if (__builtin_expect(o->sh != nullptr, 0)) { any_try_shared_locked_ms(q, o, i); return; }
    if (__atomic_load_n(&q->signaled, __ATOMIC_ACQUIRE) == Q_PENDING && obj_signaled(o, q->tid)
        && q_claim(q, (int)i | (obj_abandoned(o) ? Q_ABANDONED : 0))) {
        satisfy(o, q->tid, q->thread);
        q_unlink_held(q, o, i);
    }
    ounlock(o);
}

/* the end of one slice of a wait: 100 ms (a shared mutex) or a timer's due time, a day at most (32-bit time_t) */
static WINAPI __attribute__((noinline)) void wait_slice(struct timespec *end, bool mutex, int64_t timer_due)
{
    ms_now(end);
    int64_t now = (int64_t)end->tv_sec * 1000000000 + end->tv_nsec, at = now + (mutex ? 100000000 : TT_DUE_MAX_SLEEP_NS);
    if (timer_due < at) at = timer_due;
    if (at < 0) at = 0;   /* long past: as good as now */
    uint32_t ns;
    end->tv_sec = (time_t)tt_div64_32((uint64_t)at, 1000000000u, &ns); end->tv_nsec = (long)ns;   /* no libgcc division on i386 (H9A-5) */
}
/* the next due time of those timers among objs that nobody else watches */
static WINAPI __attribute__((noinline)) int64_t timers_look(tt_object **objs, DWORD count, uint32_t stops)
{
    int64_t next = INT64_MAX;
    for (DWORD i = 0; i < count; i++)
        if (objs[i]->type == TT_OBJ_TIMER) { int64_t due = timer_look(objs[i], stops); if (due < next) next = due; }
    return next;
}

/* the sleep of wait_core ended and its word was not as it left it: suspended meanwhile (util/parked_stop.h) */
static WINAPI __attribute__((noinline, cold)) void sleep_stopped(uint32_t was)
{
    const int e = errno;
    if (was == TT_SLEEP_STOPPED) tt_stop_self();
    __atomic_add_fetch(&tt_stops, 1, __ATOMIC_SEQ_CST);   /* (the handler too, unless the wait is in a no-suspend region) */
    errno = e;
}

struct sync_multi_refs {
    sync_multi_refs *next;
    DWORD count;
    tt_object *objs[64];
};
static tt_object *sync_retired_objs = nullptr;
static sync_multi_refs *sync_retired_multi = nullptr;
static pthread_mutex_t sync_multi_pool_lock = PTHREAD_MUTEX_INITIALIZER;
static sync_multi_refs *sync_multi_pool_head = nullptr;
static uint32_t sync_multi_pool_cnt = 0;
static __thread sync_multi_refs *tls_multi_ref = nullptr;
static __thread bool tls_multi_armed = false;

static WINAPI __attribute__((noinline, cold)) sync_multi_refs *sync_multi_alloc_ms(void)
{
    sync_multi_refs *mr = nullptr;
    {
        tt::SysvScopedLock l(sync_multi_pool_lock);
        if (!sync_multi_pool_head && __atomic_load_n(&sync_retired_multi, __ATOMIC_ACQUIRE)) {
            sync_multi_refs *ml = __atomic_exchange_n(&sync_retired_multi, (sync_multi_refs *)nullptr, __ATOMIC_ACQ_REL);
            while (ml) {
                sync_multi_refs *next = ml->next;
                ml->next = sync_multi_pool_head;
                sync_multi_pool_head = ml;
                sync_multi_pool_cnt++;
                ml = next;
            }
        }
        if (sync_multi_pool_head) {
            mr = sync_multi_pool_head;
            sync_multi_pool_head = mr->next;
            sync_multi_pool_cnt--;
        }
    }
    if (!mr) mr = (sync_multi_refs *)malloc(sizeof *mr);
    if (mr) {
        mr->next = nullptr;
        mr->count = 0;
        if (!tls_multi_armed && !tt_unwind_ending && tls_free_objs_arm()) tls_multi_armed = true;
    }
    return mr;
}
static WINAPI __attribute__((noinline, cold)) void sync_multi_free_ms(sync_multi_refs *mr)
{
    if (!mr) return;
    {
        tt::SysvScopedLock l(sync_multi_pool_lock);
        if (sync_multi_pool_cnt < 32) {
            mr->count = 0;
            mr->next = sync_multi_pool_head;
            sync_multi_pool_head = mr;
            sync_multi_pool_cnt++;
            return;
        }
    }
    free(mr);
}
static void tls_multi_ref_flush(void)
{
    sync_multi_refs *mr = tls_multi_ref;
    tls_multi_ref = nullptr;
    tls_multi_armed = false;
    if (mr) sync_multi_free_ms(mr);
}
static TT_AI sync_multi_refs *sync_multi_alloc(void)
{
    sync_multi_refs *mr = tls_multi_ref;
    if (__builtin_expect(mr != nullptr, 1)) {
        tls_multi_ref = nullptr;
        mr->next = nullptr;
        mr->count = 0;
        return mr;
    }
    return sync_multi_alloc_ms();
}
static TT_AI void sync_multi_free(sync_multi_refs *mr)
{
    if (!mr) return;
    if (__builtin_expect(tls_multi_ref == nullptr && tls_multi_armed && !tt_unwind_ending, 1)) {
        mr->next = nullptr;
        mr->count = 0;
        tls_multi_ref = mr;
        return;
    }
    sync_multi_free_ms(mr);
}
static void sync_drain_retired_objs(void);
TT_RETIRE_DRAIN_HOOK(g_sync_obj_drain_hook, sync_drain_retired_objs)
static void sync_drain_retired_objs(void)
{
    if (__builtin_expect(!__atomic_load_n(&sync_retired_objs, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&sync_retired_multi, __ATOMIC_ACQUIRE), 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_sync_obj_drain_hook);
        return;
    }
    tt::UnwindUndo repush_objs(nullptr, [](void *p) {
        auto *rem = static_cast<tt_object *>(p);
        if (!rem) return;
        tt_object *tail = rem;
        while (tail->own_next) tail = tail->own_next;
        tt_object *h = __atomic_load_n(&sync_retired_objs, __ATOMIC_RELAXED);
        do { tail->own_next = h; }
        while (!__atomic_compare_exchange_n(&sync_retired_objs, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_sync_obj_drain_hook);
    }, /*at_end=*/true);
    tt::UnwindUndo repush_multi(nullptr, [](void *p) {
        auto *rem = static_cast<sync_multi_refs *>(p);
        if (!rem) return;
        sync_multi_refs *tail = rem;
        while (tail->next) tail = tail->next;
        sync_multi_refs *h = __atomic_load_n(&sync_retired_multi, __ATOMIC_RELAXED);
        do { tail->next = h; }
        while (!__atomic_compare_exchange_n(&sync_retired_multi, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_sync_obj_drain_hook);
    }, /*at_end=*/true);
    tt_object *list = nullptr;
    sync_multi_refs *ml = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&sync_retired_objs, (tt_object *)nullptr, __ATOMIC_ACQ_REL);
        repush_objs.held(list);
        ml = __atomic_exchange_n(&sync_retired_multi, (sync_multi_refs *)nullptr, __ATOMIC_ACQ_REL);
        repush_multi.held(ml);
    }
    while (list) {
        tt_object *cur = list;
        {
            tt::NoStop ns;
            list = cur->own_next;
            repush_objs.held(list);
            cur->own_next = nullptr;
        }
        tt_object_release(cur);
    }
    repush_objs.end();
    while (ml) {
        sync_multi_refs *cur = ml;
        {
            tt::NoStop ns;
            ml = cur->next;
            repush_multi.held(ml);
            cur->next = nullptr;
        }
        DWORD n = __atomic_load_n(&cur->count, __ATOMIC_ACQUIRE);
        for (DWORD i = 0; i < n; i++)
            if (cur->objs[i]) tt_object_release(cur->objs[i]);
        sync_multi_free_ms(cur);
    }
    repush_multi.end();
}
/* Safe inside at_end=true / tt_nosuspend: drops non-last ref atomically, or retires exclusive last ref via own_next. */
static void sync_retire_obj_one(tt_object *o)
{
    if (!o) return;
    int r = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
    while (r > 1 && !__atomic_compare_exchange_n(&o->refs, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    if (r == 1) {
        tt_object *head = __atomic_load_n(&sync_retired_objs, __ATOMIC_RELAXED);
        do { o->own_next = head; }
        while (!__atomic_compare_exchange_n(&sync_retired_objs, &head, o, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_sync_obj_drain_hook);
    }
}
static void sync_retire_obj_cb(void *p) { sync_retire_obj_one((tt_object *)p); }
static void sync_retire_multi_cb(void *p)
{
    auto *mr = (sync_multi_refs *)p;
    if (!mr) return;
    DWORD n = __atomic_load_n(&mr->count, __ATOMIC_ACQUIRE);
    for (DWORD i = 0; i < n; i++) {
        tt_object *o = mr->objs[i];
        mr->objs[i] = nullptr;
        if (o) sync_retire_obj_one(o);
    }
    __atomic_store_n(&mr->count, 0, __ATOMIC_RELEASE);
    sync_multi_refs *head = __atomic_load_n(&sync_retired_multi, __ATOMIC_RELAXED);
    do { mr->next = head; }
    while (!__atomic_compare_exchange_n(&sync_retired_multi, &head, mr, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_sync_obj_drain_hook);
}
static TT_AI void sync_oref_drop_unguard(tt_object *o, tt::UnwindUndo &undo)
{
    tt_nosuspend_enter();
    undo.end();
    bool last = __atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0;
    tt_nosuspend_leave();
    if (__builtin_expect(last, 0)) ms_object_destroy(o);
}
static TT_AI void sync_multi_drop_unguard(sync_multi_refs *mr, tt::UnwindUndo &undo)
{
    tt_object *to_destroy[64];
    DWORD nd = 0;
    tt_nosuspend_enter();
    undo.end();
    DWORD n = mr->count;
    for (DWORD i = 0; i < n; i++) {
        if (__atomic_sub_fetch(&mr->objs[i]->refs, 1, __ATOMIC_ACQ_REL) == 0)
            to_destroy[nd++] = mr->objs[i];
    }
    mr->count = 0;
    sync_multi_free(mr);
    tt_nosuspend_leave();
    for (DWORD i = 0; i < nd; i++) ms_object_destroy(to_destroy[i]);
}

/* Single-spill shared-object paths for wait_core (olock(s) already held on entry, unlocked on exit). */
static WINAPI __attribute__((noinline)) bool wait_core_sig_only_shared_locked_ms(tt_object *sig, tt_thread *me, DWORD *err, bool *freed_last)
{
    bool failed = false, freed = false;
    tt_shobj_lock(sig);
    if (!signal_apply_locked(sig, me, err, &freed)) failed = true;
    else if (sig->wait_head) wake_locked(sig);
    if (freed) *freed_last = (__atomic_sub_fetch(&sig->refs, 1, __ATOMIC_ACQ_REL) == 0);
    tt_shobj_unlock(sig);
    ounlock(sig);
    if (!failed) tt_shobj_notify(sig);
    return failed;
}
static WINAPI __attribute__((noinline)) bool wait_core_sig_pair_shared_locked_ms(
    tt_wait_q *q, tt_wait_entry *ent, tt_object *sig, tt_object *w, tt_object *a, tt_object *b,
    tt_thread *me, DWORD *err, bool *freed_last)
{
    bool failed = false, freed = false;
    tt_object *pa = a->sh ? a : NULL, *pb = b->sh ? b : NULL;
    if (pa && pb && pa->sh->p == pb->sh->p) pb = NULL;
    if (pa && pb && pa->sh->id > pb->sh->id) { tt_object *t = pa; pa = pb; pb = t; }
    if (!pa) { pa = pb; pb = NULL; }
    if (pa) tt_shobj_lock(pa);
    if (pb) tt_shobj_lock(pb);
    if (!signal_apply_locked(sig, me, err, &freed)) failed = true;
    else {
        ent->q = q; ent->index = 0;
        if (w->sh && w->type == TT_OBJ_EVENT) ent->pulses = evp(w)->pulses;
        entry_link(w, ent);
        q->nlinked = 1;
        if (sig->wait_head) wake_locked(sig);
        if (__atomic_load_n(&q->signaled, __ATOMIC_ACQUIRE) == Q_PENDING && obj_signaled<true>(w, q->tid) && q_claim(q, obj_abandoned(w) ? Q_ABANDONED : 0)) {
            satisfy(w, q->tid, me);
            q_unlink_held(q, w, 0);
        }
    }
    bool is_shared = sig->sh != nullptr;
    if (freed) *freed_last = (__atomic_sub_fetch(&sig->refs, 1, __ATOMIC_ACQ_REL) == 0);
    if (pb) tt_shobj_unlock(pb);
    if (pa) tt_shobj_unlock(pa);
    if (b != a) ounlock(b);
    ounlock(a);
    if (!failed && is_shared) tt_shobj_notify(sig);
    return failed;
}
static WINAPI __attribute__((noinline)) void wait_core_link_shared_from_ms(
    tt_wait_q *q, tt_object **objs, tt_wait_entry *ents, DWORD start_i, DWORD count, bool all, tt_thread *me)
{
    for (DWORD i = start_i; i < count; i++) {
        if (i != start_i && !all && __atomic_load_n(&q->signaled, __ATOMIC_ACQUIRE) != Q_PENDING) break;
        tt_object *o = objs[i];
        if (i != start_i) {
            ents[i].q = q; ents[i].index = (int)i;
            olock(o);
        }
        bool is_sh = o->sh != nullptr;
        if (is_sh) { tt_shobj_lock(o); if (o->type == TT_OBJ_EVENT) ents[i].pulses = evp(o)->pulses; }
        entry_link(o, &ents[i]);
        q->nlinked = i + 1;
        if (!all && __atomic_load_n(&q->signaled, __ATOMIC_ACQUIRE) == Q_PENDING && obj_signaled<true>(o, q->tid) && q_claim(q, (int)i | (obj_abandoned(o) ? Q_ABANDONED : 0))) {
            satisfy(o, q->tid, me);
            entry_unlink(o, &ents[i]);
        }
        if (is_sh) tt_shobj_unlock(o);
        ounlock(o);
    }
}

/* The wait itself. objs hold references (released by the caller); count may be 0 (a pure sleep
 * on the current-process pseudo handle). sig: SignalObjectAndWait's object, signaled after this
 * thread is on the wait list, so a PulseEvent provoked by the signal still reaches it.
 * timeout_rel: NULL = infinite, {0,0} = immediate, else relative nanosecond timeout.
 * Returns the WAIT_* code; WAIT_FAILED with *err. */
static WINAPI __attribute__((noinline)) TT_NOSP DWORD wait_core(tt_object **objs, DWORD count, bool all, const struct timespec *timeout_rel, bool alertable,
                                                        bool (*extra)(void), tt_object *sig, DWORD *err, bool skip_try = false,
                                                        tt::UnwindUndo *u_obj = nullptr, tt::UnwindUndo *u_sig = nullptr,
                                                        sync_multi_refs *mr = nullptr)
{
    if (timeout_rel && timeout_rel->tv_sec >= (time_t)(sizeof(time_t) == 4 ? 0x3FFFFFFF : 0x100000000LL))
        timeout_rel = NULL;
    bool has_timeout = timeout_rel != NULL;
    bool immediate = has_timeout && !timeout_rel->tv_sec && !timeout_rel->tv_nsec;
    tt_thread *me = tt_current();
    tt_wait_q q;
    q.thread = me; q.tid = me->tid; q.signaled = Q_PENDING; q.all = all ? (extra && count ? 2 : 1) : 0; q.owns_refs = 0; q.mutex_polled = 0; q.count = count; q.objs = objs; q.sig = sig; q.mr = NULL; q.ents = NULL; q.nlinked = 0; q.outer = NULL;
    all_locks al;
    enum : uint32_t { POLL_MUTEX = 1, POLL_TIMER = 2 };
    uint32_t poll = 0;   /* a shared mutex: its owner may die in another process without telling us; a timer nobody else watches */
    int64_t timer_due;   /* POLL_TIMER */
    __asm__("" : "=m"(timer_due));   /* (without it no value: a store would be one more instruction for every other wait) */
    if (all) {
        al.n = (int)count;
        for (DWORD i = 0; i < count; i++) {   /* insertion sorts: count <= 64 */
            int k = (int)i;
            while (k > 0 && al.sorted[k - 1] > objs[i]) { al.sorted[k] = al.sorted[k - 1]; k--; }
            al.sorted[k] = objs[i];
        }
    }

    /* one try without queueing (skip_try: the caller just tried; queueing checks again) */
    if (!sig && !skip_try) {
        /* Windows: a queued user APC ends an alertable wait before a signaled object is taken (it stays signaled) */
        if (alertable && apc_pending(me)) { q.signaled = Q_ALERTED; goto done; }
        if (all) {
            if (count && (!extra || ms_call_extra(extra))) {
                bool maybe_all = true;
                for (DWORD i = 0; i < count; i++)
                    if (!obj_maybe_signaled(objs[i], q.tid)) { maybe_all = false; break; }
                if (maybe_all) { all_lock(&al); all_try_locked(&q); all_unlock(&al); }
            }
        }
        else for (DWORD i = 0; i < count && q.signaled == Q_PENDING; i++) if (obj_maybe_signaled(objs[i], q.tid)) any_try(&q, i);
        if (q.signaled != Q_PENDING) goto done;
        if (alertable) {
            if (alert_take(me)) { q.signaled = Q_USER_ALERTED; goto done; }
            if (apc_pending(me)) { q.signaled = Q_ALERTED; goto done; }
        }
        if (extra && (!all || !count) && ms_call_extra(extra)) { q.signaled = Q_EXTRA; goto done; }
        if (immediate) { q.signaled = Q_TIMEOUT; goto done; }
    }
    {
        tt_wait_entry ents[64];
        q.ents = ents;
        /* from here until the entries are off the lists again TerminateThread finds the wait block (cancel_wait).
         * Waits nest: `extra` runs sent messages, whose window procedures wait themselves, while this wait's
         * entries stay queued. The blocks form a chain, innermost first. Bug: the inner wait cleared wait_q,
         * so a thread terminated after it (any message-pump thread) kept its entries queued. */
        q.outer = me->wait_q;
        uint32_t stops = __atomic_load_n(&tt_stops, __ATOMIC_ACQUIRE);   /* before it is on any list: a signal may pass over it from then on */
        tt_nosuspend_enter();
        if (u_obj && mr) { u_obj->held(nullptr); q.mr = mr; q.owns_refs |= 4u; }
        else if (u_obj && count == 1) { u_obj->held(nullptr); q.owns_refs |= 1u; }
        if (u_sig && sig) { u_sig->held(nullptr); q.owns_refs |= 2u; }
        __atomic_store_n(&me->wait_q, (void *)&q, __ATOMIC_RELEASE);
        tt_nosuspend_leave();
        if (extra) __atomic_add_fetch(&me->msg_waiting, 1, __ATOMIC_SEQ_CST);
        bool failed = false;
        if (sig) {
            bool freed = false, freed_last = false;
            if (!count) {
                /* waiting on the current-process pseudo handle (-1): signal sig, then wait/timeout */
                olock(sig);
                if (__builtin_expect(sig->sh != nullptr, 0)) {
                    failed = wait_core_sig_only_shared_locked_ms(sig, me, err, &freed_last);
                } else {
                    if (!signal_apply_locked(sig, me, err, &freed)) failed = true;
                    else if (sig->wait_head) wake_locked(sig);
                    if (freed) freed_last = (__atomic_sub_fetch(&sig->refs, 1, __ATOMIC_ACQ_REL) == 0);
                    ounlock(sig);
                }
            } else {
                /* one wait object: both objects locked (address order, pages in inode order) while
                 * this thread joins the wait list and the signal happens */
                tt_object *w = objs[0], *a = sig < w ? sig : w, *b = sig < w ? w : sig;
                olock(a); if (b != a) olock(b);
                if (__builtin_expect(a->sh != nullptr || b->sh != nullptr, 0)) {
                    failed = wait_core_sig_pair_shared_locked_ms(&q, &ents[0], sig, w, a, b, me, err, &freed_last);
                } else {
                    if (!signal_apply_locked(sig, me, err, &freed)) failed = true;
                    else {
                        ents[0].q = &q; ents[0].index = 0;
                        entry_link(w, &ents[0]);
                        q.nlinked = 1;
                        if (sig->wait_head) wake_locked(sig);   /* may satisfy this very wait when sig == w */
                        if (__atomic_load_n(&q.signaled, __ATOMIC_ACQUIRE) == Q_PENDING && obj_signaled(w, q.tid) && q_claim(&q, obj_abandoned(w) ? Q_ABANDONED : 0)) {
                            satisfy(w, q.tid, me);
                            q_unlink_held(&q, w, 0);
                        }
                    }
                    if (freed) freed_last = (__atomic_sub_fetch(&sig->refs, 1, __ATOMIC_ACQ_REL) == 0);
                    if (b != a) ounlock(b);
                    ounlock(a);
                }
            }
            if (__builtin_expect(freed_last, 0)) ms_object_destroy(sig);
            if (failed) {
                if (extra) __atomic_sub_fetch(&me->msg_waiting, 1, __ATOMIC_RELEASE);
                tt_nosuspend_enter();
                __atomic_store_n(&me->wait_q, (void *)q.outer, __ATOMIC_RELEASE);
                if (q.owns_refs & 4u) { u_obj->held(mr); q.owns_refs &= ~4u; }
                if (q.owns_refs & 1u) { u_obj->held(objs[0]); q.owns_refs &= ~1u; }
                if (q.owns_refs & 2u) { u_sig->held(sig); q.owns_refs &= ~2u; }
                tt_nosuspend_leave();
                return WAIT_FAILED;
            }
        } else {
            for (DWORD i = 0; i < count; i++) {
                /* wait-any: once satisfied (by an object found here or by a signaller through an
                 * entry already queued) the rest need not be queued */
                if (!all && __atomic_load_n(&q.signaled, __ATOMIC_ACQUIRE) != Q_PENDING) break;
                tt_object *o = objs[i];
                ents[i].q = &q; ents[i].index = (int)i;
                olock(o);
                if (__builtin_expect(o->sh != nullptr, 0)) {
                    wait_core_link_shared_from_ms(&q, objs, ents, i, count, all, me);
                    break;
                }
                entry_link(o, &ents[i]);
                q.nlinked = i + 1;
                if (!all && __atomic_load_n(&q.signaled, __ATOMIC_ACQUIRE) == Q_PENDING && obj_signaled(o, q.tid) && q_claim(&q, (int)i | (obj_abandoned(o) ? Q_ABANDONED : 0))) {
                    satisfy(o, q.tid, me);
                    entry_unlink(o, &ents[i]);
                }
                ounlock(o);
            }
        }
        /* Dekker handshake with ws2_32 reenable() (C2): after wait_head is published and all object
         * locks are released, check sock_ev_dirty with SEQ_CST so a deferred FD_READ/FD_OOB cannot
         * race past our pre-wait check and strand this waiter. */
        if (count && __atomic_load_n(&q.signaled, __ATOMIC_ACQUIRE) == Q_PENDING) {
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            for (DWORD i = 0; i < count; i++) {
                if (__builtin_expect(__atomic_load_n(&objs[i]->sock_ev_dirty, __ATOMIC_SEQ_CST) != 0, 0)) {
                    int64_t due = ms_look_first(objs[i], stops);
                    if (due == INT64_MAX) continue;
                    if (!(poll & POLL_TIMER)) { poll |= POLL_TIMER; timer_due = INT64_MAX; }
                    if (due < timer_due) timer_due = due;
                }
            }
        }
        bool spun = false, timed_out = false;
        tt_wait_deadline dl;
        dl.armed = false;
        for (;;) {
            uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
            if (__atomic_load_n(&q.signaled, __ATOMIC_ACQUIRE) != Q_PENDING) break;
            if (!(poll & POLL_MUTEX)) {
                for (DWORD i = 0; i < count; i++)
                    if (objs[i]->sh && objs[i]->type == TT_OBJ_MUTEX &&
                        __atomic_load_n(&objs[i]->sh->p->tm_pad, __ATOMIC_ACQUIRE) > 1u) {
                        poll |= POLL_MUTEX;
                        __atomic_store_n(&q.mutex_polled, 1, __ATOMIC_RELEASE);
                        break;
                    }
            }
            if (uint32_t now = __atomic_load_n(&tt_stops, __ATOMIC_ACQUIRE); __builtin_expect(now != stops, 0)) {   /* it was suspended: signals passed over it (wake_locked) */
                if (poll & POLL_TIMER) timer_due = timers_look(objs, count, stops);
                stops = now;
                if (alertable && tt_apc_due(me)) { q_claim(&q, Q_ALERTED); continue; }   /* first, as for a new wait: the signal stays (q1440.ways.*) */
                if (!all) for (DWORD i = 0; i < count && __atomic_load_n(&q.signaled, __ATOMIC_ACQUIRE) == Q_PENDING; i++) any_try(&q, i);
                if (__atomic_load_n(&q.signaled, __ATOMIC_ACQUIRE) != Q_PENDING) break;
            }
            if (all && count && (!extra || ms_call_extra(extra))) {
                all_lock(&al); all_try_locked(&q); all_unlock(&al);
                if (__atomic_load_n(&q.signaled, __ATOMIC_ACQUIRE) != Q_PENDING) break;
            }
            if (alertable) {
                if (alert_pending(me) && q_claim(&q, Q_USER_ALERTED)) { alert_take(me); continue; }
                /* (a special one ends an alertable wait, and runs after another one: q1440.special.special.*) */
                if (tt_apc_due(me)) { q_claim(&q, Q_ALERTED); continue; }
            }
            if (extra && (!all || !count) && ms_call_extra(extra)) { q_claim(&q, Q_EXTRA); continue; }
            if (immediate || timed_out) { q_claim(&q, Q_TIMEOUT); continue; }
            if (!spun && count) {
                spun = true;
                int n = __atomic_load_n(&wait_spin, __ATOMIC_RELAXED);
                if (__builtin_expect(n < 0, 0)) n = ms_wait_spin_init();
                spin_adapt *st = obj_spin_for(objs[0]);
                n = spin_adapt_budget(st, n);
                if (n) {
                    bool woke = false;
                    for (int i = 0; i < n; i++) {
                        if (__atomic_load_n(&q.signaled, __ATOMIC_RELAXED) != Q_PENDING ||
                            __atomic_load_n(&me->wake_seq, __ATOMIC_RELAXED) != seq) {
                            woke = true;
                            break;
                        }
                        __builtin_ia32_pause();
                    }
                    if (woke) { spin_adapt_hit(st); continue; }
                    spin_adapt_miss(st);
                }
            }
            struct timespec slice_abs, *pabs = NULL;
            bool slice = false;
            if (has_timeout) {
                if (!dl.armed) {
                    wait_deadline_init(&dl, timeout_rel);
                } else if (wait_deadline_expired(&dl, false)) {
                    if (poll & POLL_TIMER) timers_look(objs, count, stops);   /* (due before the limit, and this thread was busy: a special APC) */
                    if (__atomic_load_n(&tt_stops, __ATOMIC_ACQUIRE) != stops) continue;   /* (just suspended: it was not given what came) */
                    q_claim(&q, Q_TIMEOUT);
                    continue;
                }
                pabs = &dl.mono;
            }
            if (poll) {
                wait_slice(&slice_abs, poll & POLL_MUTEX, poll & POLL_TIMER ? timer_due : INT64_MAX);
                if (!pabs || slice_abs.tv_sec < pabs->tv_sec || (slice_abs.tv_sec == pabs->tv_sec && slice_abs.tv_nsec < pabs->tv_nsec)) {
                    pabs = &slice_abs;
                    slice = true;
                }
            }
            const uint32_t sleep = __builtin_expect(tt_nosuspend != 0, 0) ? TT_SLEEP : TT_SLEEP_STOPPABLE;   /* (in a region it has a lock to give back first) */
            __atomic_exchange_n(&me->wake_sleeping, sleep, __ATOMIC_SEQ_CST);
            int r = 0;
            if (__atomic_load_n(&q.signaled, __ATOMIC_ACQUIRE) == Q_PENDING && __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE) == seq)
                r = pabs ? ms_futex_wait_abs(&me->wake_seq, seq, pabs) : ms_futex_wait(&me->wake_seq, seq, NULL);
            if (uint32_t was = __atomic_exchange_n(&me->wake_sleeping, 0, __ATOMIC_SEQ_CST); __builtin_expect(was != sleep, 0)) sleep_stopped(was);
            if (has_timeout && !slice && r != 0 && ms_errno() == ETIMEDOUT && wait_deadline_expired(&dl, true)) timed_out = true;
            if (slice && (poll & POLL_TIMER)) {
                timer_due = timers_look(objs, count, stops);   /* (hands a due one to its waiters, this wait too) */
                if (timer_due == INT64_MAX) poll &= ~(uint32_t)POLL_TIMER;
            }
            if (slice && !all) for (DWORD i = 0; i < count && __atomic_load_n(&q.signaled, __ATOMIC_ACQUIRE) == Q_PENDING; i++) any_try(&q, i);
        }
        /* a signaller that claimed us is still publishing: a few instructions */
        while (__atomic_load_n(&q.signaled, __ATOMIC_ACQUIRE) == Q_CLAIMING) __builtin_ia32_pause();
        /* the entries nobody unlinked for us (only the claimer unlinks, before publishing) */
        for (DWORD i = 0; i < q.nlinked; i++) {
            if (!ents[i].linked) continue;
            olock(objs[i]);
            if (ents[i].linked) entry_unlink(objs[i], &ents[i]);
            ounlock(objs[i]);
        }
        if (extra) __atomic_sub_fetch(&me->msg_waiting, 1, __ATOMIC_RELEASE);
        tt_nosuspend_enter();
        __atomic_store_n(&me->wait_q, (void *)q.outer, __ATOMIC_RELEASE);
        if (q.owns_refs & 4u) { u_obj->held(mr); q.owns_refs &= ~4u; }
        if (q.owns_refs & 1u) { u_obj->held(objs[0]); q.owns_refs &= ~1u; }
        if (q.owns_refs & 2u) { u_sig->held(sig); q.owns_refs &= ~2u; }
        tt_nosuspend_leave();
    }
done:
    if (__builtin_expect(special_apc_pending(me), 0)) run_special_apcs(me);
    int s = __atomic_load_n(&q.signaled, __ATOMIC_ACQUIRE);
    if (s == Q_TIMEOUT) return WAIT_TIMEOUT;
    if (s == Q_USER_ALERTED) return 0x101 /* STATUS_ALERTED */;
    if (s == Q_ALERTED) { run_apcs(me); return WAIT_IO_COMPLETION; }
    if (s == Q_EXTRA) return WAIT_OBJECT_0 + count;
    return ((s & Q_ABANDONED) ? WAIT_ABANDONED_0 : WAIT_OBJECT_0) + (DWORD)(s & 0x7F);
}

/* Waiting needs SYNCHRONIZE, and modify ops (SetEvent, ReleaseSemaphore, Set/CancelWaitableTimer) need
 * *_MODIFY_STATE. Inline read of handle_access[] keeps hot waits and signals at 0 SysV calls / 0 XMM spills. */
static TT_AI bool handle_has_right(HANDLE h, DWORD right)
{
    uintptr_t v = (uintptr_t)h;
    DWORD a = __builtin_expect(v / 4 >= MAX_HANDLES, 0) ? block_access(v) /* 0 for pseudo handles (-1, -2) */ : __atomic_load_n(&handle_access[v / 4], __ATOMIC_RELAXED);
    return __builtin_expect(!a || (a & right) != 0, 1);
}
/* Waitable NT object types: dispatcher objects (Event, Mutant, Semaphore, Timer, Thread, Process,
 * File/Socket, IoCompletion), sections (always signaled, as KeyedEvent: ObpDefaultObject) plus waitable
 * custom objects (Job, DebugObject, KeyedEvent, console screen buffer, mailslot, HTTP request queue), and always signaled
 * registry keys and wait completion packets (q1440.nowait.RegCreateKeyExW.with_SYNCHRONIZE, .wait_completion_packet).
 * The others (Find, Token, Directory, SymbolicLink, etc.) fail (wait_refused) instead of returning signaled. */
static TT_AI bool obj_waitable(const tt_object *o)
{
    constexpr uint32_t mask = (1u << TT_OBJ_FILE) | (1u << TT_OBJ_EVENT) | (1u << TT_OBJ_MUTEX) |
                              (1u << TT_OBJ_SEMAPHORE) | (1u << TT_OBJ_THREAD) | (1u << TT_OBJ_PROCESS) |
                              (1u << TT_OBJ_TIMER) | (1u << TT_OBJ_IOCP) | (1u << TT_OBJ_SOCKET) | (1u << TT_OBJ_MAPPING) |
                              (1u << TT_OBJ_KEY);
    unsigned t = (unsigned)o->type;
    if (__builtin_expect(t < 32 && ((mask >> t) & 1u), 1)) return true;
    if (t == TT_OBJ_CUSTOM) {
        switch (o->u.custom.kind) {
        case TT_CK_JOB:           /* Job */
        case TT_CK_DBG_OBJ:       /* DBG_OBJ_KIND (DebugObject) */
        case TT_CK_KEYED_EVENT:   /* KEYED_KIND (KeyedEvent: Windows ObpDefaultObject, waitable with SYNCHRONIZE) */
        case TT_CK_CSB:           /* CSB_KIND (Console screen buffer) */
        case TT_CK_CIB:           /* CIB_KIND (Console input buffer without a terminal) */
        case TT_CK_CONDRV_IN:     /* TT_CONDRV_IN_KIND (\Device\ConDrv\Input) */
        case TT_CK_CONDRV_OUT:    /* TT_CONDRV_OUT_KIND (\Device\ConDrv\Output) */
        case TT_CK_HTTP_QUEUE:    /* TT_HTTP_QUEUE_KIND (HTTP request queue) */
        case TT_CK_PORT_WAITABLE: /* KIND_PORT_WAITABLE (Waitable LPC port) */
        case TT_CK_WCP:           /* WaitCompletionPacket */
            return true;
        default:
            return false;
        }
    }
    return false;
}
/* !obj_waitable(o). A directory and a symbolic link object have no SYNCHRONIZE right to give, whatever their handle was opened
 * with (q1440.nowait.directory_object, .symbolic_link_object). Inline and marked unlikely: else the waits that succeed take one more instruction */
static TT_AI NTSTATUS wait_refused(const tt_object *o)
{
    if (__builtin_expect(o->type == TT_OBJ_CUSTOM && (o->u.custom.kind == TT_CK_DIR || o->u.custom.kind == TT_CK_PNS || o->u.custom.kind == TT_CK_SYMLINK), 0)) return (NTSTATUS)0xC0000022;
    return o->type == TT_OBJ_FIND ? (NTSTATUS)0xC0000008 : (NTSTATUS)0xC0000024;
}
static TT_AI bool wait_access_ok(HANDLE h) { return handle_has_right(h, 0x100000u /* SYNCHRONIZE */); }
/* handles -> referenced objects. single: WaitForSingleObject rules (pseudo handles allowed).
 * Returns false with *err; on success *count_out objects hold references. */
static WINAPI __attribute__((noinline)) HANDLE ms_std_handle(int fd) { return tt_std_handle(fd); }
/* STD_INPUT_HANDLE etc. (as DWORD constants they arrive zero- or sign-extended): kernel32 maps
 * them to the standard handles */
static TT_AI HANDLE std_translate(HANDLE h)
{
    int i = std_index(h);
    return i >= 0 ? ms_std_handle(i) : h;
}
HANDLE tt_std_translate(HANDLE h) { return std_translate(h); }
static TT_AI void drop_all(tt_object **objs, DWORD n) { for (DWORD i = 0; i < n; i++) oref_drop(objs[i]); }

static TT_AI void wait_deadline(DWORD timeout, struct timespec *end)
{
    ms_now(end);
    end->tv_sec += (time_t)(timeout / 1000);
    end->tv_nsec += (long)(timeout % 1000) * 1000000L;
    if (end->tv_nsec >= 1000000000L) { end->tv_sec++; end->tv_nsec -= 1000000000L; }
}

/* Win32 WaitFor{Single,Multiple}Object(s)Ex retries on STATUS_ALERTED (0x101), which is NT-only. */
static WINAPI TT_NOSP __attribute__((noinline, cold)) DWORD wait_retry_alerted(tt_object **objs, DWORD count, bool all, DWORD timeout, const struct timespec *end, bool alertable, bool (*extra)(void), DWORD *err, tt::UnwindUndo *u_obj = nullptr, sync_multi_refs *mr = nullptr)
{
    struct timespec rel = {};
    DWORD r;
    do {
        const struct timespec *prel = NULL;
        if (timeout == 0) {
            rel = { 0, 0 };
            prel = &rel;
        } else if (timeout != INFINITE) {
            struct timespec now;
            ms_now(&now);
            time_t ds = end->tv_sec - now.tv_sec;
            long dn = end->tv_nsec - now.tv_nsec;
            if (dn < 0) { ds--; dn += 1000000000L; }
            if (ds < 0) { rel = { 0, 0 }; } else { rel = { ds, dn }; }
            prel = &rel;
        }
        r = wait_core(objs, count, all, prel, alertable, extra, NULL, err, false, u_obj, nullptr, mr);
    } while (r == 0x101 /* STATUS_ALERTED */);
    return r;
}

static WINAPI __attribute__((noinline, cold)) DWORD ms_wait_fail_nt(NTSTATUS st)
{
    tt_set_last_nt_error(st);
    return WAIT_FAILED;
}
static WINAPI __attribute__((noinline, cold)) DWORD ms_wait_fail_err(DWORD err)
{
    NTSTATUS st = err == ERROR_ACCESS_DENIED ? (NTSTATUS)0xC0000022 :
                  err == ERROR_INVALID_PARAMETER ? (NTSTATUS)0xC000000D :
                  err == ERROR_NOT_ENOUGH_MEMORY ? (NTSTATUS)0xC0000017 : (NTSTATUS)0xC0000008;
    tt_set_last_nt_error(st);
    return WAIT_FAILED;
}
/* a wait on several handles, for one behind the arrays or a translated standard handle (no pseudo handles here): *o has a reference if the answer is 0 */
static __attribute__((noinline, cold)) NTSTATUS wait_ref_behind_sysv(HANDLE h, tt_object **o)
{
    DWORD rights = 0;
    *o = h == (HANDLE)(LONG_PTR)-2 ? NULL : tt_handle_get_ms_behind_sysv(h, 0, &rights);
    if (!*o) return (NTSTATUS)0xC0000008;
    if (!rights || (rights & 0x100000u /* SYNCHRONIZE */)) return 0;
    tt_object_release(*o);
    return (NTSTATUS)0xC0000022;
}
TT_BEHIND NTSTATUS wait_ref_behind(HANDLE h, tt_object **o) { return wait_ref_behind_sysv(h, o); }
/* Zero-RMW read-only state evaluation for a local, type-stable tt_object at handles[idx]
 * (H45-SIB-10, H46-RMW-02, H46-RMW-03). Gated on even life_seq seqlock + slot/access/refs
 * re-verification to prevent cross-type ABA and handle-access TOCTOU. Never dereferences
 * non-type-stable heap pointers (u.iocp.port, u.file.sock, u.custom.data).
 * *state_out: 0 = signaled non-consuming, 1 = unsignaled. */
static TT_AI bool obj_ro_eval(tt_object *o, uint32_t idx, uint32_t seq0, DWORD acc, pid_t tid, bool immediate, int *state_out)
{
    if (__builtin_expect(__atomic_load_n(&o->sh, __ATOMIC_ACQUIRE) != NULL, 0)) return false;
    if (__builtin_expect(__atomic_load_n(&o->sock_ev_dirty, __ATOMIC_ACQUIRE) != 0, 0)) return false;
    int type = __atomic_load_n(&o->type, __ATOMIC_ACQUIRE);
    int st = -1;
    switch (type) {
    case TT_OBJ_EVENT: {
        bool sig = __atomic_load_n(&o->u.event.signaled, __ATOMIC_ACQUIRE);
        bool man = __atomic_load_n(&o->u.event.manual, __ATOMIC_RELAXED);
        if (sig) { if (man) st = 0; }
        else if (immediate) st = 1;
        break;
    }
    case TT_OBJ_SEMAPHORE:
        if (immediate && __atomic_load_n(&o->u.sem.count, __ATOMIC_ACQUIRE) <= 0) st = 1;
        break;
    case TT_OBJ_MUTEX:
        if (immediate) {
            pid_t ow = __atomic_load_n(&o->u.mutex.owner, __ATOMIC_ACQUIRE);
            if (ow != 0 && ow != tid) st = 1;
        }
        break;
    case TT_OBJ_IOCP: {
        uint32_t q = __atomic_load_n(&o->u.iocp.queued, __ATOMIC_ACQUIRE);
        if (q != 0) st = 0;
        else if (immediate) st = 1;
        break;
    }
    case TT_OBJ_PROCESS:
        if (__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE)) st = 0;
        break;
    case TT_OBJ_THREAD: {
        tt_thread *t = __atomic_load_n(&o->u.thread.t, __ATOMIC_ACQUIRE);
        if (!t) return false;
        /* Verify life_seq + slot + liveness BEFORE dereferencing type-stable tt_thread* (prevents cross-type union ABA). */
        __atomic_signal_fence(__ATOMIC_ACQ_REL);
        if (__builtin_expect(__atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE) != seq0 ||
                             __atomic_load_n(&handles[idx], __ATOMIC_ACQUIRE) != o ||
                             __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) <= 0, 0))
            return false;
        int fin = __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE);
        if (fin == 1) st = 0;
        else if (immediate) st = 1;
        break;
    }
    case TT_OBJ_TIMER: {
        bool sig = __atomic_load_n(&o->u.timer.st.signaled, __ATOMIC_ACQUIRE);
        bool man = __atomic_load_n(&o->u.timer.st.manual, __ATOMIC_RELAXED);
        if (sig) { if (man) st = 0; }
        else if (immediate) st = 1;
        break;
    }
    default:
        return false;
    }
    if (st < 0) return false;
    __atomic_signal_fence(__ATOMIC_ACQ_REL);
    if (__builtin_expect(__atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE) != seq0 ||
                         __atomic_load_n(&handles[idx], __ATOMIC_ACQUIRE) != o ||
                         __atomic_load_n(&handle_access[idx], __ATOMIC_ACQUIRE) != acc ||
                         __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) <= 0 ||
                         __atomic_load_n(&o->sh, __ATOMIC_ACQUIRE) != NULL ||
                         __atomic_load_n(&o->sock_ev_dirty, __ATOMIC_ACQUIRE) != 0, 0))
        return false;
    *state_out = st;
    return true;
}

static TT_AI bool wait_single_ro_fast(HANDLE h, bool immediate, bool alertable, DWORD *out)
{
    uintptr_t v = (uintptr_t)h;
    if (__builtin_expect(v < 4 || v / 4 >= MAX_HANDLES, 0)) return false;
    tt_thread *me = tt_current();
    if (__builtin_expect(!me || special_apc_pending(me), 0)) return false;
    if (alertable && __builtin_expect(apc_pending(me) || alert_pending(me), 0)) return false;
    uint32_t idx = (uint32_t)(v / 4);
    tt_object *o = __atomic_load_n(&handles[idx], __ATOMIC_ACQUIRE);
    if (__builtin_expect(!o, 0)) return false;
    uint32_t seq0 = __atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect(seq0 & 1u, 0)) return false;
    DWORD acc = __atomic_load_n(&handle_access[idx], __ATOMIC_ACQUIRE);
    if (__builtin_expect(acc && !(acc & 0x100000u /* SYNCHRONIZE */), 0)) return false;
    int st;
    if (!obj_ro_eval(o, idx, seq0, acc, me->tid, immediate, &st)) return false;
    *out = st == 0 ? WAIT_OBJECT_0 : WAIT_TIMEOUT;
    return true;
}

static WINAPI __attribute__((noinline)) TT_NOSP bool wait_multi_ro_fast(DWORD count, const HANDLE *hs, bool peek_hs, bool all, bool immediate, bool alertable, bool has_extra, DWORD *out)
{
    tt_thread *me = tt_current();
    if (__builtin_expect(!me || special_apc_pending(me), 0)) return false;
    if (alertable && __builtin_expect(apc_pending(me) || alert_pending(me), 0)) return false;
    tt_object *objs[64];
    uint32_t idxs[64];
    uint32_t seqs[64];
    DWORD accs[64];
    int first_sig = -1;
    bool any_unsig = false;
    for (DWORD i = 0; i < count; i++) {
        HANDLE h;
        if (peek_hs) {
            void *hv = NULL;
            if (__builtin_expect(!tt_peek_ptr(&hs[i], &hv), 0)) return false;
            h = (HANDLE)hv;
        } else {
            h = hs[i];
        }
        uintptr_t v = (uintptr_t)h;
        if (__builtin_expect(v < 4 || v / 4 >= MAX_HANDLES, 0)) return false;
        uint32_t idx = (uint32_t)(v / 4);
        tt_object *o = __atomic_load_n(&handles[idx], __ATOMIC_ACQUIRE);
        if (__builtin_expect(!o, 0)) return false;
        uint32_t seq0 = __atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect(seq0 & 1u, 0)) return false;
        DWORD acc = __atomic_load_n(&handle_access[idx], __ATOMIC_ACQUIRE);
        if (__builtin_expect(acc && !(acc & 0x100000u /* SYNCHRONIZE */), 0)) return false;
        if (all) {
            for (DWORD k = 0; k < i; k++)
                if (__builtin_expect(objs[k] == o, 0)) return false;
        }
        int st;
        if (!obj_ro_eval(o, idx, seq0, acc, me->tid, true, &st)) return false;
        objs[i] = o;
        idxs[i] = idx;
        seqs[i] = seq0;
        accs[i] = acc;
        if (st == 0) { if (first_sig < 0) first_sig = (int)i; }
        else any_unsig = true;
    }
    DWORD res;
    if (all) {
        if (any_unsig && immediate) res = WAIT_TIMEOUT;
        else if (!any_unsig && count == 1 && !has_extra) res = WAIT_OBJECT_0;
        else return false;   /* WaitAll signaled for count > 1 requires simultaneous check under all_lock */
    } else {
        if (has_extra) return false;
        if (first_sig >= 0) res = WAIT_OBJECT_0 + (DWORD)first_sig;
        else if (immediate) res = WAIT_TIMEOUT;
        else return false;
    }
    __atomic_signal_fence(__ATOMIC_ACQ_REL);
    for (DWORD i = 0; i < count; i++) {
        tt_object *o = objs[i];
        uint32_t idx = idxs[i];
        if (__builtin_expect(__atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE) != seqs[i] ||
                             __atomic_load_n(&handles[idx], __ATOMIC_ACQUIRE) != o ||
                             __atomic_load_n(&handle_access[idx], __ATOMIC_ACQUIRE) != accs[i] ||
                             __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) <= 0, 0))
            return false;
    }
    *out = res;
    return true;
}

/* the MS ABI core of WaitForMultipleObjects(Ex), NtWaitForMultipleObjects, MsgWaitForMultipleObjects */
static WINAPI __attribute__((noinline)) TT_NOSP DWORD wait_multi(DWORD count, const HANDLE *hs, bool all, DWORD timeout, bool alertable, bool (*extra)(void), bool kernel32)
{
    if (count == 0 && !extra) return ms_wait_fail_nt((NTSTATUS)0xC00000EF /* STATUS_INVALID_PARAMETER_1 */);
    if (count > 64) return ms_wait_fail_nt((NTSTATUS)0xC000000D /* STATUS_INVALID_PARAMETER */);
    if (count) {
        uintptr_t a = (uintptr_t)hs, bytes = (uintptr_t)count * sizeof(HANDLE);
        if (__builtin_expect(!a || a > UINTPTR_MAX - bytes, 0))
            return ms_wait_fail_nt((NTSTATUS)0xC0000005 /* STATUS_ACCESS_VIOLATION */);
        DWORD fast_r = 0;
        if ((!extra || (all && timeout == 0)) &&
            wait_multi_ro_fast(count, hs, true, all, timeout == 0, alertable, extra != NULL, &fast_r))
            return fast_r;
    }
    tt::UnwindUndo mr_undo((void *)nullptr, sync_retire_multi_cb, /*at_end=*/true);
    sync_multi_refs *mr = nullptr;
    if (count) {
        tt_nosuspend_enter();
        mr = sync_multi_alloc();
        if (mr) mr_undo.held(mr);
        tt_nosuspend_leave();
        if (!mr) return ms_wait_fail_nt((NTSTATUS)0xC0000017 /* STATUS_NO_MEMORY */);
    }
    tt_object **objs = mr ? mr->objs : NULL;
    for (DWORD i = 0; i < count; i++) {
        void *hv = NULL;
        if (__builtin_expect(!tt_peek_ptr(&hs[i], &hv), 0)) {
            sync_multi_drop_unguard(mr, mr_undo);
            return ms_wait_fail_nt((NTSTATUS)0xC0000005 /* STATUS_ACCESS_VIOLATION */);
        }
        HANDLE h = (HANDLE)hv;
        if (BEHIND_ARRAYS(h)) {   /* (the values of the standard handles too) */
            tt_nosuspend_enter();
            NTSTATUS st = wait_ref_behind(kernel32 ? std_translate(h) : h, &objs[i]);
            if (!st) __atomic_store_n(&mr->count, i + 1, __ATOMIC_RELEASE);
            tt_nosuspend_leave();
            if (st) { sync_multi_drop_unguard(mr, mr_undo); return ms_wait_fail_nt(st); }
        } else {
            tt_nosuspend_enter();
            objs[i] = href(h, 0);
            if (objs[i]) __atomic_store_n(&mr->count, i + 1, __ATOMIC_RELEASE);
            tt_nosuspend_leave();
            if (!objs[i]) { sync_multi_drop_unguard(mr, mr_undo); return ms_wait_fail_nt((NTSTATUS)0xC0000008); }
            if (!wait_access_ok(h)) { sync_multi_drop_unguard(mr, mr_undo); return ms_wait_fail_nt((NTSTATUS)0xC0000022); }
        }
        if (__builtin_expect(!obj_waitable(objs[i]), 0)) {
            NTSTATUS st = wait_refused(objs[i]);
            sync_multi_drop_unguard(mr, mr_undo);
            return ms_wait_fail_nt(st);
        }
    }
    if (all)   /* the same object twice: STATUS_INVALID_PARAMETER_MIX */
        for (DWORD i = 1; i < count; i++)
            for (DWORD k = 0; k < i; k++)
                if (objs[i] == objs[k]) { sync_multi_drop_unguard(mr, mr_undo); return ms_wait_fail_nt((NTSTATUS)0xC0000030); }
    for (DWORD i = 0; i < count; i++) {
        if (__builtin_expect(__atomic_load_n(&objs[i]->sock_ev_dirty, __ATOMIC_ACQUIRE) != 0, 0)) ms_look_first(objs[i]);
        if (__builtin_expect(objs[i]->type == TT_OBJ_PROCESS && !__atomic_load_n(&objs[i]->u.process.exited, __ATOMIC_ACQUIRE), 0))
            ms_proc_sync(objs[i]);
    }
    DWORD err = 0;
    struct timespec ts, end = {};
    if (kernel32 && alertable && timeout != INFINITE && timeout != 0) wait_deadline(timeout, &end);
    DWORD r = wait_core(objs, count, all, ms_to_rel(timeout, &ts), alertable, extra, NULL, &err, false, mr ? &mr_undo : nullptr, nullptr, mr);
    if (__builtin_expect(kernel32 && alertable && r == 0x101, 0))
        r = wait_retry_alerted(objs, count, all, timeout, &end, alertable, extra, &err, mr ? &mr_undo : nullptr, mr);
    if (mr) sync_multi_drop_unguard(mr, mr_undo);
    if (r == WAIT_FAILED) return ms_wait_fail_err(err);
    return r;
}

/* WaitForSingleObject(Ex): the uncontended paths stay inline and lock one object */
template <bool sysv = false>
static TT_AI DWORD wait_single(HANDLE h, DWORD timeout, bool alertable, bool kernel32)
{
    DWORD fast_r;
    if (wait_single_ro_fast(h, timeout == 0, alertable, &fast_r)) return fast_r;
    tt::UnwindUndo o_undo((void *)nullptr, sync_retire_obj_cb, /*at_end=*/true);
    tt_nosuspend_enter();
    tt_object *o = href<sysv>(h, 0);
    if (o) o_undo.held(o);
    tt_nosuspend_leave();
    if (!o) {
        if (kernel32) {
            HANDLE t = std_translate(h);
            if (t != h) {
                tt_nosuspend_enter();
                o = href<sysv>(t, 0);
                if (o) o_undo.held(o);
                tt_nosuspend_leave();
                h = t;
            }
        }
        if (!o) {
            if (h == (HANDLE)(LONG_PTR)-1) {   /* the current process: never signaled while we run */
                DWORD err;
                struct timespec ts, end = {};
                if (kernel32 && alertable && timeout != INFINITE && timeout != 0) wait_deadline(timeout, &end);
                DWORD r = wait_core(NULL, 0, false, ms_to_rel(timeout, &ts), alertable, NULL, NULL, &err);
                if (__builtin_expect(kernel32 && alertable && r == 0x101, 0))
                    r = wait_retry_alerted(NULL, 0, false, timeout, &end, alertable, NULL, &err);
                return r;
            }
            return ms_wait_fail_nt((NTSTATUS)0xC0000008);
        }
    }
    if (!wait_access_ok(h)) { sync_oref_drop_unguard(o, o_undo); return ms_wait_fail_nt((NTSTATUS)0xC0000022); }
    if (__builtin_expect(!obj_waitable(o), 0)) {
        NTSTATUS st = wait_refused(o);
        sync_oref_drop_unguard(o, o_undo);
        return ms_wait_fail_nt(st);
    }
    if (__builtin_expect(__atomic_load_n(&o->sock_ev_dirty, __ATOMIC_ACQUIRE) != 0, 0)) {
        if constexpr (sysv) look_first_sysv(o); else ms_look_first(o);
    }
    if (__builtin_expect(o->type == TT_OBJ_PROCESS && !__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE), 0)) {
        if constexpr (sysv) tt_spawn_sync_obj(o); else ms_proc_sync(o);
    }
    bool tried = false;
    if (!o->sh) {
        tt_thread *me = tt_current();
        if (__builtin_expect(special_apc_pending(me), 0)) run_special_apcs(me);
        bool apc_first = alertable && apc_pending(me);   /* wait_core ends the wait for it before taking the object */
        if (!apc_first && obj_maybe_signaled<sysv>(o, me->tid)) {
            olock(o);
            const bool shared = o->sh != NULL;   /* (meanwhile, SHE-4) */
            if (__builtin_expect(!shared, 1) && obj_signaled<sysv>(o, me->tid)) {
                bool ab = obj_abandoned(o);
                satisfy(o, me->tid, me);
                ounlock(o);
                sync_oref_drop_unguard(o, o_undo);
                return ab ? WAIT_ABANDONED_0 : WAIT_OBJECT_0;
            }
            ounlock(o);
            if (shared) goto queue;
        }
        if (timeout == 0 && !(alertable && (apc_pending(me) || alert_pending(me)))) { sync_oref_drop_unguard(o, o_undo); return WAIT_TIMEOUT; }
        tried = timeout != 0 && !apc_first;   /* wait_core queues and checks under one lock */
    }
queue:
    DWORD err = 0;
    struct timespec ts, end = {};
    if (kernel32 && alertable && timeout != INFINITE && timeout != 0) wait_deadline(timeout, &end);
    DWORD r = wait_core(&o, 1, false, ms_to_rel(timeout, &ts), alertable, NULL, NULL, &err, tried, &o_undo, nullptr);
    if (__builtin_expect(kernel32 && alertable && r == 0x101, 0))
        r = wait_retry_alerted(&o, 1, false, timeout, &end, alertable, NULL, &err, &o_undo);
    sync_oref_drop_unguard(o, o_undo);
    if (r == WAIT_FAILED) return ms_wait_fail_err(err);
    return r;
}

/* NtWaitForSingleObject core: probes optional Timeout BEFORE validating handle and SYNCHRONIZE
 * access (Windows 10/11 ntoskrnl PreviousMode probe order), preserves exact 100 ns precision, and
 * leaves LastError untouched. */
template <bool sysv = false>
static TT_AI NTSTATUS tt_wait_single_nt_any(HANDLE h, bool alertable, const LONGLONG *timeout)
{
    struct timespec ts;
    const struct timespec *prel = NULL;
    int64_t v = 0;
    if (timeout) {
        NTSTATUS pst = 0;
        if (!tt_probe_read_i64(timeout, &v, &pst)) return pst;
    }
    DWORD fast_r;
    if (wait_single_ro_fast(h, timeout != NULL && v == 0, alertable, &fast_r)) return (NTSTATUS)fast_r;
    if (timeout) prel = nt_timeout_val_to_rel(v, &ts);
    LONG_PTR hv = (LONG_PTR)h;
    if (__builtin_expect(hv == -4 || hv == -5 || hv == -6, 0))
        return (NTSTATUS)0xC0000008;   /* STATUS_INVALID_HANDLE (Win11 26100: token pseudo-handles not valid for wait) */
    tt::UnwindUndo o_undo((void *)nullptr, sync_retire_obj_cb, /*at_end=*/true);
    tt_nosuspend_enter();
    tt_object *o = href<sysv>(h, 0);
    if (o) o_undo.held(o);
    tt_nosuspend_leave();
    if (!o && hv != -1) return (NTSTATUS)0xC0000008;   /* STATUS_INVALID_HANDLE */
    if (o && !wait_access_ok(h)) { sync_oref_drop_unguard(o, o_undo); return (NTSTATUS)0xC0000022; }   /* STATUS_ACCESS_DENIED */
    if (__builtin_expect(o && !obj_waitable(o), 0)) {
        NTSTATUS st = wait_refused(o);
        sync_oref_drop_unguard(o, o_undo);
        return st;
    }
    if (!o) {   /* current process pseudo handle (-1): never signaled while we run */
        DWORD err = 0, r = wait_core(NULL, 0, false, prel, alertable, NULL, NULL, &err);
        if (r == WAIT_TIMEOUT && v > 0) tt_kuser_reach(v);
        return (NTSTATUS)r;
    }
    if (__builtin_expect(__atomic_load_n(&o->sock_ev_dirty, __ATOMIC_ACQUIRE) != 0, 0)) {
        if constexpr (sysv) look_first_sysv(o); else ms_look_first(o);
    }
    if (__builtin_expect(o->type == TT_OBJ_PROCESS && !__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE), 0)) {
        if constexpr (sysv) tt_spawn_sync_obj(o); else ms_proc_sync(o);
    }
    bool tried = false;
    if (!o->sh) {
        tt_thread *me = tt_current();
        if (__builtin_expect(special_apc_pending(me), 0)) run_special_apcs(me);
        bool apc_first = alertable && apc_pending(me);   /* wait_core ends the wait for it before taking the object */
        if (!apc_first && obj_maybe_signaled<sysv>(o, me->tid)) {
            olock(o);
            const bool shared = o->sh != NULL;   /* (meanwhile, SHE-4) */
            if (__builtin_expect(!shared, 1) && obj_signaled<sysv>(o, me->tid)) {
                bool ab = obj_abandoned(o);
                satisfy(o, me->tid, me);
                ounlock(o);
                sync_oref_drop_unguard(o, o_undo);
                return (NTSTATUS)(ab ? WAIT_ABANDONED_0 : WAIT_OBJECT_0);
            }
            ounlock(o);
            if (shared) goto queue;
        }
        bool immediate = prel && !prel->tv_sec && !prel->tv_nsec;
        if (immediate && !(alertable && (apc_pending(me) || alert_pending(me)))) {
            sync_oref_drop_unguard(o, o_undo);
            return (NTSTATUS)WAIT_TIMEOUT;
        }
        tried = !immediate && !apc_first;
    }
queue:
    DWORD err = 0;
    DWORD r = wait_core(&o, 1, false, prel, alertable, NULL, NULL, &err, tried, &o_undo, nullptr);
    sync_oref_drop_unguard(o, o_undo);
    if (__builtin_expect(r == WAIT_TIMEOUT && v > 0, 0)) tt_kuser_reach(v);
    return (NTSTATUS)r;
}
TT_BEHIND NTSTATUS tt_wait_single_nt_behind(HANDLE h, bool alertable, const LONGLONG *timeout) { return tt_wait_single_nt_any<true>(h, alertable, timeout); }
WINAPI TT_NOSP NTSTATUS tt_wait_single_nt(HANDLE h, bool alertable, const LONGLONG *timeout) { return BEHIND_ARRAYS(h) ? tt_wait_single_nt_behind(h, alertable, timeout) : tt_wait_single_nt_any(h, alertable, timeout); }
/* NtWaitForMultipleObjects core: exact 100 ns timeout precision, LastError untouched. */
WINAPI TT_NOSP NTSTATUS tt_wait_multi_nt(DWORD count, const HANDLE *hs, bool all, bool alertable, const LONGLONG *timeout)
{
    if (count == 0 || count > 64) return (NTSTATUS)0xC00000EF;   /* STATUS_INVALID_PARAMETER_1 */
    struct timespec ts;
    const struct timespec *prel = NULL;
    int64_t v = 0;
    if (timeout) {
        NTSTATUS pst = 0;
        if (!tt_probe_read_i64(timeout, &v, &pst)) return pst;
    }
    DWORD fast_r = 0;
    if (wait_multi_ro_fast(count, hs, false, all, timeout != NULL && v == 0, alertable, false, &fast_r))
        return (NTSTATUS)fast_r;
    if (timeout) prel = nt_timeout_val_to_rel(v, &ts);
    tt::UnwindUndo mr_undo((void *)nullptr, sync_retire_multi_cb, /*at_end=*/true);
    tt_nosuspend_enter();
    sync_multi_refs *mr = sync_multi_alloc();
    if (mr) mr_undo.held(mr);
    tt_nosuspend_leave();
    if (!mr) return (NTSTATUS)0xC0000017;   /* STATUS_NO_MEMORY */
    tt_object **objs = mr->objs;
    for (DWORD i = 0; i < count; i++) {
        HANDLE h = hs[i];
        if (BEHIND_ARRAYS(h)) {
            tt_nosuspend_enter();
            NTSTATUS st = wait_ref_behind(h, &objs[i]);
            if (!st) __atomic_store_n(&mr->count, i + 1, __ATOMIC_RELEASE);
            tt_nosuspend_leave();
            if (st) { sync_multi_drop_unguard(mr, mr_undo); return st; }
        } else {
            tt_nosuspend_enter();
            objs[i] = href(h, 0);
            if (objs[i]) __atomic_store_n(&mr->count, i + 1, __ATOMIC_RELEASE);
            tt_nosuspend_leave();
            if (!objs[i]) { sync_multi_drop_unguard(mr, mr_undo); return (NTSTATUS)0xC0000008; }
            if (!wait_access_ok(h)) { sync_multi_drop_unguard(mr, mr_undo); return (NTSTATUS)0xC0000022; }
        }
        if (__builtin_expect(!obj_waitable(objs[i]), 0)) {
            NTSTATUS st = wait_refused(objs[i]);
            sync_multi_drop_unguard(mr, mr_undo);
            return st;
        }
    }
    if (all)
        for (DWORD i = 1; i < count; i++)
            for (DWORD k = 0; k < i; k++)
                if (objs[i] == objs[k]) { sync_multi_drop_unguard(mr, mr_undo); return (NTSTATUS)0xC0000030; }   /* STATUS_INVALID_PARAMETER_MIX */
    for (DWORD i = 0; i < count; i++) {
        if (__builtin_expect(__atomic_load_n(&objs[i]->sock_ev_dirty, __ATOMIC_ACQUIRE) != 0, 0)) ms_look_first(objs[i]);
        if (__builtin_expect(objs[i]->type == TT_OBJ_PROCESS && !__atomic_load_n(&objs[i]->u.process.exited, __ATOMIC_ACQUIRE), 0))
            ms_proc_sync(objs[i]);
    }
    DWORD err = 0;
    DWORD r = wait_core(objs, count, all, prel, alertable, NULL, NULL, &err, false, &mr_undo, nullptr, mr);
    sync_multi_drop_unguard(mr, mr_undo);
    if (__builtin_expect(r == WAIT_TIMEOUT && v > 0, 0)) tt_kuser_reach(v);
    return (NTSTATUS)r;
}

/* Internal multi-wait appending a host-owned waitable object (e.g. D3DKMTWaitForVerticalBlankEvent2)
 * directly to objs[count] without allocating a guest-visible handle table entry. */
NTSTATUS tt_wait_multi_nt_extra(DWORD count, const HANDLE *hs, tt_object *extra_obj, const LONGLONG *timeout)
{
    if (!extra_obj || count == 0 || count > 63) return (NTSTATUS)0xC00000EF;   /* STATUS_INVALID_PARAMETER_1 */
    struct timespec ts;
    const struct timespec *prel = NULL;
    int64_t v = 0;
    if (timeout) {
        NTSTATUS pst = 0;
        if (!tt_probe_read_i64(timeout, &v, &pst)) return pst;
        prel = nt_timeout_val_to_rel(v, &ts);
    }
    tt::UnwindUndo mr_undo((void *)nullptr, sync_retire_multi_cb, /*at_end=*/true);
    tt_nosuspend_enter();
    sync_multi_refs *mr = sync_multi_alloc();
    if (mr) mr_undo.held(mr);
    tt_nosuspend_leave();
    if (!mr) return (NTSTATUS)0xC0000017;   /* STATUS_NO_MEMORY */
    tt_object **objs = mr->objs;
    for (DWORD i = 0; i < count; i++) {
        HANDLE h = hs[i];
        if (BEHIND_ARRAYS(h)) {
            tt_nosuspend_enter();
            NTSTATUS st = wait_ref_behind_sysv(h, &objs[i]);
            if (!st) __atomic_store_n(&mr->count, i + 1, __ATOMIC_RELEASE);
            tt_nosuspend_leave();
            if (st) { sync_multi_drop_unguard(mr, mr_undo); return st; }
        } else {
            tt_nosuspend_enter();
            objs[i] = href<true>(h, 0);
            if (objs[i]) __atomic_store_n(&mr->count, i + 1, __ATOMIC_RELEASE);
            tt_nosuspend_leave();
            if (!objs[i]) { sync_multi_drop_unguard(mr, mr_undo); return (NTSTATUS)0xC0000008; }
            if (!wait_access_ok(h)) { sync_multi_drop_unguard(mr, mr_undo); return (NTSTATUS)0xC0000022; }
        }
        if (__builtin_expect(!obj_waitable(objs[i]), 0)) {
            NTSTATUS st = wait_refused(objs[i]);
            sync_multi_drop_unguard(mr, mr_undo);
            return st;
        }
    }
    tt_nosuspend_enter();
    __atomic_add_fetch(&extra_obj->refs, 1, __ATOMIC_ACQ_REL);
    objs[count] = extra_obj;
    __atomic_store_n(&mr->count, count + 1, __ATOMIC_RELEASE);
    tt_nosuspend_leave();
    for (DWORD i = 0; i < count; i++) {
        if (__builtin_expect(__atomic_load_n(&objs[i]->sock_ev_dirty, __ATOMIC_ACQUIRE) != 0, 0)) look_first_sysv(objs[i]);
        if (__builtin_expect(objs[i]->type == TT_OBJ_PROCESS && !__atomic_load_n(&objs[i]->u.process.exited, __ATOMIC_ACQUIRE), 0))
            tt_spawn_sync_obj(objs[i]);
    }
    DWORD err = 0;
    DWORD r = wait_core(objs, count + 1, false, prel, false, NULL, NULL, &err, false, &mr_undo, nullptr, mr);
    sync_multi_drop_unguard(mr, mr_undo);
    if (__builtin_expect(r == WAIT_TIMEOUT && v > 0, 0)) tt_kuser_reach(v);
    return (NTSTATUS)r;
}

/* SysV entry points for other subsystems (user32 MsgWaitForMultipleObjectsEx, ntdll) */
DWORD tt_wait_ex(DWORD count, const HANDLE *hs, bool wait_all, DWORD timeout, bool alertable, bool (*extra)(void))
{
    return wait_multi(count, hs, wait_all, timeout, alertable, extra, false);
}
DWORD tt_wait(DWORD count, const HANDLE *hs, bool wait_all, DWORD timeout, bool alertable)
{
    return wait_multi(count, hs, wait_all, timeout, alertable, NULL, false);
}
/* NtWaitForSingleObject: pseudo handles yes, std handles no */
DWORD tt_wait_single(HANDLE h, DWORD timeout, bool alertable) { return wait_single(h, timeout, alertable, false); }

/* test hook (TITANIA_TEST_HOOKS=1): how many wait-list entries the thread has queued in its innermost wait
 * (0: not in a queued wait); -1 without the hook or for a bad handle. Tests wait for "the waiter is queued"
 * with it instead of sleeping. The count is read from the other thread's wait block: for tests only. */
static WINAPI int tt_TitaniaTestWaitQueued(HANDLE thread)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return -1;
    tt::Ref o = tt::handle(thread);
    if (o && o->type != TT_OBJ_THREAD) {   /* sleepers counted in the locks of an object, its port and its handle */
        extern uint32_t tt_iocp_lock_sleepers(tt_object *o);   /* iocp.cpp */
        return (int)((__atomic_load_n(&o->lock, __ATOMIC_ACQUIRE) >> 1) + tt_iocp_lock_sleepers(o.get()) +
                     (__atomic_load_n(&g_hstripes[hstripe_of((uint32_t)((uintptr_t)thread / 4))].lock, __ATOMIC_ACQUIRE) >> 1));
    }
    if (!o || !o->u.thread.t) return -1;
    void *p = __atomic_load_n(&o->u.thread.t->wait_q, __ATOMIC_ACQUIRE);
    if (!p) return 0;
    if ((uintptr_t)p & 2) return 1;   /* in a completion port */
    if ((uintptr_t)p & 1) return addr_waiter_linked((void *)((uintptr_t)p & ~(uintptr_t)1)) ? 1 : 0;
    return (int)((tt_wait_q *)p)->nlinked;
}
/* test hook: sleeps for the held lock *l, which a stop reaches after the thread has gone to sleep for it and before it
 * counts as blocked */
static WINAPI BOOL tt_TitaniaTestCountLockSleep(uint32_t *l, LONG *ready)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return FALSE;
    tt_nosuspend_enter();
    __atomic_store_n(ready, 1, __ATOMIC_RELEASE);
    while (!*(volatile int *)&tt_suspend_pending) __builtin_ia32_pause();
    tt_count_lock_sleep(l, ms_futex_wait);
    tt_nosuspend_leave();
    return TRUE;
}
/* test hook: holds the lock of an object until *go: a wait that comes to it is queued at the objects before it and goes no further */
static WINAPI BOOL tt_TitaniaTestHoldObject(HANDLE h, LONG *ready, LONG *go)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    tt::Ref o = tt::handle(h);
    if (!e || e[0] != '1' || !o) return FALSE;
    olock(o.get());
    __atomic_store_n(ready, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(go, __ATOMIC_ACQUIRE)) __builtin_ia32_pause();
    ounlock(o.get());
    return TRUE;
}
/* test hook: shares the object as its way into another process does, and has its page locked until *go, as if that process used it */
static WINAPI BOOL tt_TitaniaTestShareObject(HANDLE h, LONG *held, LONG *go)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    tt::Ref o = tt::handle(h);
    if (!e || e[0] != '1' || !o) return FALSE;
    tt_nosuspend_enter();
    olock(o.get());
    const bool ok = tt_shobj_promote(o.get());
    if (o->sh) tt_shobj_lock(o.get());
    ounlock(o.get());
    __atomic_store_n(held, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(go, __ATOMIC_ACQUIRE)) __builtin_ia32_pause();
    if (o->sh) tt_shobj_unlock(o.get());
    tt_nosuspend_leave();
    return ok;
}
TT_BEHIND DWORD wait_single_behind(HANDLE h, DWORD ms, bool alertable) { return wait_single<true>(h, ms, alertable, true); }
static WINAPI TT_NOSP DWORD tt_WaitForSingleObject(HANDLE h, DWORD ms) { return BEHIND_ARRAYS(h) ? wait_single_behind(h, ms, false) : wait_single(h, ms, false, true); }
static WINAPI TT_NOSP DWORD tt_WaitForSingleObjectEx(HANDLE h, DWORD ms, BOOL alertable) { return BEHIND_ARRAYS(h) ? wait_single_behind(h, ms, alertable) : wait_single(h, ms, alertable, true); }
static WINAPI DWORD tt_WaitForMultipleObjects(DWORD n, const HANDLE *h, BOOL all, DWORD ms) { return wait_multi(n, h, all, ms, false, NULL, true); }
static WINAPI DWORD tt_WaitForMultipleObjectsEx(DWORD n, const HANDLE *h, BOOL all, DWORD ms, BOOL alertable) { return wait_multi(n, h, all, ms, alertable, NULL, true); }
/* Cold MS-ABI helpers so tt_SignalObjectAndWait keeps 0 XMM spills on the fast path while preserving
 * Win32 ERROR_INVALID_HANDLE and ntdll_obj.cpp's ERROR_INVALID_PARAMETER -> STATUS_OBJECT_TYPE_MISMATCH. */
static WINAPI __attribute__((noinline, cold)) DWORD ms_soaw_type_mismatch(const void *ra)
{
    return tt_code_is_titania(ra) ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE;
}
static WINAPI __attribute__((noinline, cold)) bool ms_caller_is_titania(const void *ra)
{
    return tt_code_is_titania(ra);
}
/* Both handles are checked before anything happens. The signal comes after this thread is on
 * the wait list (Windows only promises "more efficient than two calls"; this is the stronger
 * guarantee programs written against Wine's server-side implementation rely on). */
template <bool sysv = false>
static TT_AI DWORD signal_and_wait(HANDLE sig, HANDLE w, DWORD ms, BOOL alertable, const void *caller)
{
    LONG_PTR sv = (LONG_PTR)sig, wv = (LONG_PTR)w;
    if (__builtin_expect(sv == -1 || sv == -2 || sv == -4 || sv == -5 || sv == -6, 0)) {
        tt_set_last_error(sysv ? (tt_code_is_titania(caller) ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE) : ms_soaw_type_mismatch(caller));
        return WAIT_FAILED;
    }
    tt::UnwindUndo s_undo((void *)nullptr, sync_retire_obj_cb, /*at_end=*/true);
    tt_nosuspend_enter();
    tt_object *s = href<sysv>(sig, 0);
    if (s) s_undo.held(s);
    tt_nosuspend_leave();
    if (!s) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return WAIT_FAILED;
    }
    if (s->type != TT_OBJ_EVENT && s->type != TT_OBJ_SEMAPHORE && s->type != TT_OBJ_MUTEX) {
        sync_oref_drop_unguard(s, s_undo);
        tt_set_last_error(sysv ? (tt_code_is_titania(caller) ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE) : ms_soaw_type_mismatch(caller));
        return WAIT_FAILED;
    }
    if ((s->type == TT_OBJ_EVENT || s->type == TT_OBJ_SEMAPHORE) && !handle_has_right(sig, 0x2u /* *_MODIFY_STATE */)) {
        sync_oref_drop_unguard(s, s_undo);
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return WAIT_FAILED;
    }
    if (__builtin_expect(wv == -4 || wv == -5 || wv == -6, 0)) {
        sync_oref_drop_unguard(s, s_undo);
        tt_set_last_error(sysv ? (tt_code_is_titania(caller) ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE) : ms_soaw_type_mismatch(caller));
        return WAIT_FAILED;
    }
    tt::UnwindUndo o_undo((void *)nullptr, sync_retire_obj_cb, /*at_end=*/true);
    tt_nosuspend_enter();
    tt_object *o = href<sysv>(w, 0);
    if (o) o_undo.held(o);
    tt_nosuspend_leave();
    if (!o && wv != -1) {
        HANDLE t = std_translate(w);
        if (t != w && !(sysv ? tt_code_is_titania(caller) : ms_caller_is_titania(caller))) {
            tt_nosuspend_enter();
            o = href<sysv>(t, 0);
            if (o) o_undo.held(o);
            tt_nosuspend_leave();
            w = t;
        }
    }
    if (!o && wv != -1) { sync_oref_drop_unguard(s, s_undo); tt_set_last_error(ERROR_INVALID_HANDLE); return WAIT_FAILED; }
    if (o && !wait_access_ok(w)) { sync_oref_drop_unguard(o, o_undo); sync_oref_drop_unguard(s, s_undo); tt_set_last_error(ERROR_ACCESS_DENIED); return WAIT_FAILED; }
    if (__builtin_expect(o && !obj_waitable(o), 0)) {
        DWORD err = o->type == TT_OBJ_FIND ? ERROR_INVALID_HANDLE : (sysv ? (tt_code_is_titania(caller) ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE) : ms_soaw_type_mismatch(caller));
        sync_oref_drop_unguard(o, o_undo); sync_oref_drop_unguard(s, s_undo); tt_set_last_error(err); return WAIT_FAILED;
    }
    if (o && __builtin_expect(__atomic_load_n(&o->sock_ev_dirty, __ATOMIC_ACQUIRE) != 0, 0)) {
        if constexpr (sysv) look_first_sysv(o); else ms_look_first(o);
    }
    if (o && __builtin_expect(o->type == TT_OBJ_PROCESS && !__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE), 0)) {
        if constexpr (sysv) tt_spawn_sync_obj(o); else ms_proc_sync(o);
    }
    DWORD err = 0;
    struct timespec ts, end = {};
    if (__builtin_expect(alertable && ms != INFINITE && ms != 0, 0)) wait_deadline(ms, &end);
    DWORD r = wait_core(o ? &o : NULL, o ? 1 : 0, false, ms_to_rel(ms, &ts), alertable, NULL, s, &err, false, o ? &o_undo : nullptr, &s_undo);
    if (__builtin_expect(alertable && r == 0x101 && !(sysv ? tt_code_is_titania(caller) : ms_caller_is_titania(caller)), 0))
        r = wait_retry_alerted(o ? &o : NULL, o ? 1 : 0, false, ms, &end, alertable, NULL, &err, o ? &o_undo : nullptr);
    if (o) sync_oref_drop_unguard(o, o_undo);
    sync_oref_drop_unguard(s, s_undo);
    if (r == WAIT_FAILED) tt_set_last_error(err);
    return r;
}
TT_BEHIND DWORD signal_and_wait_behind(HANDLE sig, HANDLE w, DWORD ms, BOOL alertable, const void *caller) { return signal_and_wait<true>(sig, w, ms, alertable, caller); }
static WINAPI TT_NOSP DWORD tt_SignalObjectAndWait(HANDLE sig, HANDLE w, DWORD ms, BOOL alertable)
{
    if (BEHIND_ARRAYS(sig) || BEHIND_ARRAYS(w)) return signal_and_wait_behind(sig, w, ms, alertable, __builtin_return_address(0));
    return signal_and_wait(sig, w, ms, alertable, __builtin_return_address(0));
}

/* NtSignalAndWaitForSingleObject core (ntdll_obj.cpp): Win11 probe-before-handle order, single atomic ref+rights
 * per handle (no cross-call ABA), exact 100ns timeout precision, single atomic wait_core, leaves LastError alone. */
WINAPI TT_NOSP NTSTATUS tt_signal_and_wait_nt(HANDLE sig, HANDLE w, bool alertable, const LONGLONG *timeout)
{
    struct timespec ts;
    const struct timespec *prel = NULL;
    int64_t v = 0;
    if (timeout) {
        NTSTATUS pst = 0;
        if (!tt_probe_read_i64(timeout, &v, &pst)) return pst;
        prel = nt_timeout_val_to_rel(v, &ts);
        if (!prel) {
            /* Non-NULL finite timeout past time_t/ktime_t cap stays finite (H10K-13). */
            ts.tv_sec = (time_t)(sizeof(time_t) == 4 ? 0x3FFFFFFE : 0xFFFFFFFF);
            ts.tv_nsec = 0;
            prel = &ts;
        }
    }
    LONG_PTR sv = (LONG_PTR)sig, wv = (LONG_PTR)w;
    if (__builtin_expect(sv == -1 || sv == -2 || sv == -4 || sv == -5 || sv == -6, 0))
        return (NTSTATUS)0xC0000024;   /* STATUS_OBJECT_TYPE_MISMATCH */
    tt::UnwindUndo s_undo((void *)nullptr, sync_retire_obj_cb, /*at_end=*/true);
    DWORD srights = 0;
    tt_nosuspend_enter();
    tt_object *s = tt_handle_get_ms(sig, 0, &srights);
    if (s) s_undo.held(s);
    tt_nosuspend_leave();
    if (!s) return (NTSTATUS)0xC0000008;   /* STATUS_INVALID_HANDLE */
    if (s->type != TT_OBJ_EVENT && s->type != TT_OBJ_SEMAPHORE && s->type != TT_OBJ_MUTEX) {
        sync_oref_drop_unguard(s, s_undo);
        return (NTSTATUS)0xC0000024;
    }
    if ((s->type == TT_OBJ_EVENT || s->type == TT_OBJ_SEMAPHORE) && srights && !(srights & 0x2u /* *_MODIFY_STATE */)) {
        sync_oref_drop_unguard(s, s_undo);
        return (NTSTATUS)0xC0000022;   /* STATUS_ACCESS_DENIED */
    }
    if (__builtin_expect(wv == -4 || wv == -5 || wv == -6, 0)) {
        sync_oref_drop_unguard(s, s_undo);
        return (NTSTATUS)0xC0000024;
    }
    tt::UnwindUndo o_undo((void *)nullptr, sync_retire_obj_cb, /*at_end=*/true);
    DWORD wrights = 0;
    tt_object *o = NULL;
    if (wv != -1) {
        tt_nosuspend_enter();
        o = tt_handle_get_ms(w, 0, &wrights);
        if (o) o_undo.held(o);
        tt_nosuspend_leave();
    }
    if (!o && wv != -1) {
        sync_oref_drop_unguard(s, s_undo);
        return (NTSTATUS)0xC0000008;
    }
    if (o && wrights && !(wrights & 0x100000u /* SYNCHRONIZE */)) {
        sync_oref_drop_unguard(o, o_undo);
        sync_oref_drop_unguard(s, s_undo);
        return (NTSTATUS)0xC0000022;
    }
    if (__builtin_expect(o && !obj_waitable(o), 0)) {
        NTSTATUS st = o->type == TT_OBJ_FIND ? (NTSTATUS)0xC0000008 : (NTSTATUS)0xC0000024;
        sync_oref_drop_unguard(o, o_undo);
        sync_oref_drop_unguard(s, s_undo);
        return st;
    }
    if (o && __builtin_expect(__atomic_load_n(&o->sock_ev_dirty, __ATOMIC_ACQUIRE) != 0, 0)) ms_look_first(o);
    if (o && __builtin_expect(o->type == TT_OBJ_PROCESS && !__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE), 0))
        ms_proc_sync(o);
    DWORD err = 0;
    DWORD r = wait_core(o ? &o : NULL, o ? 1 : 0, false, prel, alertable, NULL, s, &err, false, o ? &o_undo : nullptr, &s_undo);
    if (o) sync_oref_drop_unguard(o, o_undo);
    sync_oref_drop_unguard(s, s_undo);
    if (r == WAIT_TIMEOUT && v > 0) tt_kuser_reach(v);
    if (r != WAIT_FAILED) return (NTSTATUS)r;   /* 0, 0x80 abandoned, 0xC0 user APC, 0x101 alerted, 0x102 timeout */
    switch (err) {
    case ERROR_NOT_OWNER: return (NTSTATUS)0xC0000046;       /* STATUS_MUTANT_NOT_OWNED */
    case ERROR_TOO_MANY_POSTS: return (NTSTATUS)0xC0000047;  /* STATUS_SEMAPHORE_LIMIT_EXCEEDED */
    case ERROR_INVALID_PARAMETER: return (NTSTATUS)0xC0000024;
    case 5 /* ERROR_ACCESS_DENIED */: return (NTSTATUS)0xC0000022;
    default: return (NTSTATUS)0xC0000008;
    }
}

static WINAPI __attribute__((noinline, cold)) DWORD ms_spawn_queue_start_apc(tt_object *t, void *fn, ULONG_PTR arg)
{
    extern DWORD tt_spawn_queue_start_apc(tt_object *t, void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, bool user);
    return tt_spawn_queue_start_apc(t, fn, arg, 0, 0, true);
}
static WINAPI TT_NOSP DWORD tt_QueueUserAPC(void (WINAPI *fn)(ULONG_PTR), HANDLE th, ULONG_PTR arg)
{
    DWORD rights = 0;
    tt::Ref o = tt_ref_rights(th, TT_OBJ_THREAD, &rights);
    if (__builtin_expect(!o, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (__builtin_expect(!tt_rights_any(rights, 0x10 /* THREAD_SET_CONTEXT */), 0)) { tt_set_last_error(ERROR_ACCESS_DENIED); return 0; }
    tt_thread *t = o->u.thread.t;
    if (__builtin_expect(!t, 0)) {   /* another process's thread: only a child's primary thread before it starts (early-bird) */
        if (DWORD e = ms_spawn_queue_start_apc(o.get(), (void *)fn, arg)) { tt_set_last_error(e); return 0; }
        return 1;
    }
    if (__builtin_expect(tt_apc_closed(t), 0)) { tt_set_last_error(31 /* ERROR_GEN_FAILURE */); return 0; }   /* STATUS_UNSUCCESSFUL */
    if (__builtin_expect(!queue_user_apc_local(t, fn, arg), 0)) {
        tt_set_last_error(tt_apc_closed(t) ? 31 /* ERROR_GEN_FAILURE */ : ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------ sleep */

static WINAPI __attribute__((noinline, noipa, used)) DWORD ms_sched_yield(void) { sched_yield(); return 0; }
static WINAPI TT_NOSP __attribute__((noinline, cold)) DWORD sleep_ex_slow(DWORD ms, BOOL alertable)
{
    if (!alertable && ms == 0) {
        tt_thread *me = tt_current();
        if (me && __builtin_expect(special_apc_pending(me), 0)) run_special_apcs(me);
        ms_sched_yield();
        return 0;
    }
    DWORD err = 0;
    struct timespec ts, end = {};
    if (alertable && ms != INFINITE && ms != 0) wait_deadline(ms, &end);
    DWORD r = wait_core(NULL, 0, false, ms_to_rel(ms, &ts), alertable != 0, NULL, NULL, &err);
    if (__builtin_expect(alertable && r == 0x101, 0))
        r = wait_retry_alerted(NULL, 0, false, ms, &end, true, NULL, &err);
    return (alertable && r == WAIT_IO_COMPLETION) ? r : 0;
}
struct tt_sleep_trace_rec {
    const void *pc;
    uint32_t ms;
    uint32_t repeat;
};
static constexpr size_t TT_SLEEP_RING_CAP = 8;
struct tt_sleep_ring {
    tt_sleep_trace_rec ent[TT_SLEEP_RING_CAP];
    uint64_t count;
    const void *last_enumwin_pc;
};
static pthread_key_t g_sleep_ring_key;
static pthread_once_t g_sleep_ring_once = PTHREAD_ONCE_INIT;
static int g_sleep_ring_ready;

static void sleep_ring_key_init(void)
{
    if (pthread_key_create(&g_sleep_ring_key, free) == 0)
        __atomic_store_n(&g_sleep_ring_ready, 1, __ATOMIC_RELEASE);
}

static __attribute__((cold)) tt_sleep_ring *sleep_ring_get_or_alloc(void)
{
    pthread_once(&g_sleep_ring_once, sleep_ring_key_init);
    if (!__atomic_load_n(&g_sleep_ring_ready, __ATOMIC_ACQUIRE)) return nullptr;
    tt_sleep_ring *r = (tt_sleep_ring *)pthread_getspecific(g_sleep_ring_key);
    if (!r) {
        r = (tt_sleep_ring *)calloc(1, sizeof *r);
        if (!r) return nullptr;
        if (pthread_setspecific(g_sleep_ring_key, r) != 0) { free(r); return nullptr; }
    }
    return r;
}

static WINAPI __attribute__((noinline, cold)) void trace_sleep_caller(const void *ra, DWORD ms)
{
    if (tt_debug < 1) return;
    const void *pc = tt_sud_unwrap_caller(ra);
    if (!pc || tt_code_is_titania(pc)) return;
    tt_sleep_ring *r = sleep_ring_get_or_alloc();
    if (!r) return;
    if (r->count > 0) {
        tt_sleep_trace_rec &last = r->ent[(r->count - 1) & (TT_SLEEP_RING_CAP - 1)];
        if (last.pc == pc) {
            if (last.repeat != UINT32_MAX) last.repeat++;
            last.ms = (uint32_t)ms;
            return;
        }
    }
    r->ent[r->count & (TT_SLEEP_RING_CAP - 1)] = { pc, (uint32_t)ms, 1u };
    r->count++;
}

WINAPI __attribute__((noinline, cold)) void tt_diag_record_enumwin_caller(const void *ra)
{
    const void *pc = tt_sud_unwrap_caller(ra);
    if (!pc || tt_code_is_titania(pc)) return;
    tt_sleep_ring *r = sleep_ring_get_or_alloc();
    if (!r) return;
    r->last_enumwin_pc = pc;
}

const void *tt_diag_last_enumwin_caller(void)
{
    if (!__atomic_load_n(&g_sleep_ring_ready, __ATOMIC_ACQUIRE)) return nullptr;
    const tt_sleep_ring *r = (const tt_sleep_ring *)pthread_getspecific(g_sleep_ring_key);
    return r ? r->last_enumwin_pc : nullptr;
}

size_t tt_recent_sleeps_copy(const void **pcs, uint32_t *ms, uint32_t *repeats, size_t cap)
{
    if (!pcs || !ms || !cap || !__atomic_load_n(&g_sleep_ring_ready, __ATOMIC_ACQUIRE)) return 0;
    const tt_sleep_ring *r = (const tt_sleep_ring *)pthread_getspecific(g_sleep_ring_key);
    if (!r) return 0;
    uint64_t total = r->count;
    size_t n = total < TT_SLEEP_RING_CAP ? (size_t)total : TT_SLEEP_RING_CAP;
    if (n > cap) n = cap;
    uint64_t start = total - n;
    for (size_t i = 0; i < n; i++) {
        const tt_sleep_trace_rec &e = r->ent[(start + i) & (TT_SLEEP_RING_CAP - 1)];
        pcs[i] = e.pc;
        ms[i] = e.ms;
        if (repeats) repeats[i] = e.repeat;
    }
    return n;
}

/* Call libc sched_yield() via ms_sched_yield() (zero raw syscall -> zero SUD SIGSYS traps).
 * On x64, invoking the 0-arg ms_abi helper via asm call lets GCC shrink-wrap tt_Sleep/tt_SleepEx
 * so the Sleep(0) fast path has zero stack-realign/frame/XMM6-15 spill overhead. */
static WINAPI __attribute__((noinline, cold)) DWORD sleep_ex_cold_ms(DWORD ms, BOOL alertable, const void *ra)
{
    if (__builtin_expect(!ms && __atomic_load_n(&tt_frame_late_active, __ATOMIC_RELAXED), 0))
        tt_frame_zero_sleep();
    if (__builtin_expect(tt_debug >= 1, 0))
        trace_sleep_caller(ra, ms);
    if (ms == 0) {
        tt_thread *me = tt_current();
        if (!alertable) {
            if (!me || !__builtin_expect(special_apc_pending(me), 0)) return ms_sched_yield();
        } else if (me && !apc_pending(me) && !alert_pending(me) && !special_apc_pending(me)) {
            return ms_sched_yield();
        }
    }
    return sleep_ex_slow(ms, alertable);
}
static WINAPI __attribute__((noinline, noipa)) TT_NOSP DWORD tt_SleepEx(DWORD ms, BOOL alertable)
{
    if (__builtin_expect(!__atomic_load_n(&tt_frame_late_active, __ATOMIC_RELAXED) && tt_debug <= 0 && ms == 0, 1)) {
        tt_thread *me = tt_current();
        bool fast = !alertable
            ? (!me || !__builtin_expect(special_apc_pending(me), 0))
            : (me && !apc_pending(me) && !alert_pending(me) && !special_apc_pending(me));
        if (__builtin_expect(fast, 1)) {
#ifdef __x86_64__
            DWORD ret;
            __asm__ __volatile__("call %P[fn]" : "=a"(ret) : [fn] "X"(ms_sched_yield)
                                 : "rcx", "rdx", "r8", "r9", "r10", "r11",
                                   "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "memory", "cc");
            return ret;
#else
            return ms_sched_yield();
#endif
        }
    }
    return sleep_ex_cold_ms(ms, alertable, __builtin_return_address(0));
}
static WINAPI __attribute__((noinline, noipa)) TT_NOSP void tt_Sleep(DWORD ms)
{
    if (__builtin_expect(!__atomic_load_n(&tt_frame_late_active, __ATOMIC_RELAXED) && tt_debug <= 0 && ms == 0, 1)) {
        tt_thread *me = tt_current();
        if (!me || !__builtin_expect(special_apc_pending(me), 0)) {
#ifdef __x86_64__
            __asm__ __volatile__("call %P[fn]" : : [fn] "X"(ms_sched_yield)
                                 : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
                                   "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "memory", "cc");
#else
            ms_sched_yield();
#endif
            return;
        }
    }
    sleep_ex_cold_ms(ms, FALSE, __builtin_return_address(0));
}

/* NtDelayExecution: interval in 100ns, negative = relative. Used by games for precise sleeps. */
/* Alertable: queued APCs run and the call returns STATUS_USER_APC (exact 100 ns precision). */
static WINAPI __attribute__((noinline)) NTSTATUS delay_wait(int64_t v, bool alertable)
{
    struct timespec ts;
    const struct timespec *prel = nt_timeout_val_to_rel(v, &ts);
    DWORD err;
    DWORD wr = wait_core(NULL, 0, false, prel, alertable, NULL, NULL, &err);
    if (wr == WAIT_TIMEOUT && v > 0) tt_kuser_reach(v);
    if (!alertable) return 0;
    return wr == WAIT_IO_COMPLETION ? 0xC0 /* STATUS_USER_APC */ : wr == 0x101 ? 0x101 /* STATUS_ALERTED */ : 0;
}
static WINAPI TT_NOSP NTSTATUS tt_NtDelayExecution(BOOLEAN alertable, const LONGLONG *interval)
{
    int64_t v = 0; NTSTATUS st = 0;
    if (!tt_probe_read_i64(interval, &v, &st)) return st;
    if (!alertable && v == 0) {
        tt_thread *me = tt_current();
        if (me && __builtin_expect(special_apc_pending(me), 0)) run_special_apcs(me);
        ms_sched_yield();
        return 0;
    }
    return delay_wait(v, alertable != 0);
}

/* Is fn (a function's start), which called `called`, a wait of this file as the program calls it? Its frames hold nothing that
 * another thread uses once cancel_wait has run (process.cpp tt_stopped_stack_free). (Sleep calls sleep_ex_slow from its cold
 * part, which starts elsewhere.) In the stop handler. */
bool tt_wait_called(uintptr_t fn, uintptr_t called)
{
    for (const void *f : { (void *)tt_WaitForSingleObject, (void *)tt_WaitForSingleObjectEx, (void *)tt_WaitForMultipleObjects, (void *)tt_WaitForMultipleObjectsEx,
                           (void *)sleep_ex_slow, (void *)sleep_ex_cold_ms, (void *)tt_NtDelayExecution, (void *)delay_wait })
        if (fn == (uintptr_t)f) return true;
    return called == (uintptr_t)sleep_ex_slow || called == (uintptr_t)sleep_ex_cold_ms || called == (uintptr_t)wait_single_behind;
}

/* ------------------------------------------------------------------ thread objects */

tt_object *tt_thread_object_new(tt_thread *t)
{
    tt_object *o = tt_object_new(TT_OBJ_THREAD);
    if (!o) return NULL;   /* each caller (process.cpp) handles it */
    o->u.thread.t = t;
    tt_thread_ref(t);   /* the object's reference to the tt_thread (tt_thread_object_destroy drops it) */
    o->refs++;   /* the running thread keeps one reference */
    return o;
}

/* the mutexes of an exiting thread are released and abandoned: their waiters get WAIT_ABANDONED */
static void abandon_mutexes(tt_thread *t)
{
    for (;;) {
        apc_lock(t);
        tt_object *m = t->owned_mutexes;
        if (m) __atomic_add_fetch(&m->refs, 1, __ATOMIC_ACQ_REL);
        apc_unlock(t);
        if (!m) break;
        olock(m); if (m->sh) tt_shobj_lock(m);
        bool linked = own_unlink(t, m);
        tt_mutex_state *s = tt_mxs(m);
        bool mine = s->owner == t->tid;
        if (mine) { __atomic_store_n(&s->recursion, (DWORD)0, __ATOMIC_RELAXED); __atomic_store_n(&s->abandoned, true, __ATOMIC_RELEASE); __atomic_store_n(&s->owner, (pid_t)0, __ATOMIC_RELEASE); if (m->wait_head) wake_locked(m); }
        if (m->sh) tt_shobj_unlock(m);
        if (mine && m->sh) tt_shobj_notify(m);
        ounlock(m);
        if (linked) tt_object_release(m);
        tt_object_release(m);
    }
}

/* t was stopped for good (TerminateThread, ExitProcess) outside every object lock, maybe in the middle
 * of a wait: its wait block leaves the wait lists, as the NT dispatcher unwaits a terminated thread.
 * Bug: the entries stayed queued, so the dead thread went on taking SetEvent/ReleaseSemaphore signals
 * and mutex ownership (never abandoned) from the live waiters behind it. */
static void cancel_wait(tt_thread *t)
{
    /* every wait it is in: the innermost and the ones that wait around it */
    for (void *p = __atomic_load_n(&t->wait_q, __ATOMIC_ACQUIRE); p;) {
        if ((uintptr_t)p & 1) {
            void *outer;
            addr_waiter_cancel((void *)((uintptr_t)p & ~(uintptr_t)1), &outer);
            p = outer;
            continue;
        }
        if ((uintptr_t)p & 2) { tt_iocp_wait_cancel((void *)((uintptr_t)p & ~(uintptr_t)3), &p); continue; }
        tt_wait_q *q = (tt_wait_q *)p;
        /* nobody satisfies it from now on. A signaller that claimed it first finishes under its object lock
         * (never a stopped thread: object locks are no-suspend regions): what it consumed went to the thread
         * just before it died, and a mutex it handed over is on t's list for abandon_mutexes */
        q_claim(q, Q_TIMEOUT);
        while (__atomic_load_n(&q->signaled, __ATOMIC_ACQUIRE) == Q_CLAIMING) __builtin_ia32_pause();
        for (DWORD i = 0; i < q->nlinked; i++) {
            tt_object *o = q->objs[i];
            olock(o);
            if (q->ents[i].linked) entry_unlink(o, &q->ents[i]);
            ounlock(o);
        }
        uint8_t own = q->owns_refs;
        q->owns_refs = 0;
        if ((own & 4u) && q->mr) sync_retire_multi_cb(q->mr);
        if ((own & 1u) && q->count == 1) sync_retire_obj_one(q->objs[0]);
        if ((own & 2u) && q->sig) sync_retire_obj_one(q->sig);
        p = q->outer;
    }
    __atomic_store_n(&t->wait_q, (void *)NULL, __ATOMIC_RELEASE);
}

extern "C" void tt_wait_cancel(tt_thread *t) { cancel_wait(t); }

/* SEH / C++ unwind or longjmp to frame sp: unlink any stack-allocated wait frames on this stack below sp
 * (e.g. WndProc inside MsgWaitForMultipleObjects throwing/longjmping out). */
#ifdef __x86_64__
extern "C" { __attribute__((visibility("hidden"))) extern __thread uintptr_t tt_wine_frame_root; }
#else
extern "C" { uintptr_t tt_syscall_stack_cur(void); }
#endif
extern "C" void tt_wait_unwound(tt_thread *t, uintptr_t sp)
{
    uint8_t *teb = (uint8_t *)t->teb;
    if (!teb) return;
#ifdef __x86_64__
    uintptr_t lo = tt_low_in_room(*(uintptr_t *)(teb + TEB_DeallocationStack)), hi = *(uintptr_t *)(teb + TEB_StackBase);
    uintptr_t slo = 0, shi = 0, nlo = 0, nhi = 0;
    bool has_sys = tt_syscall_stack_bounds(&slo, &shi);
    if (has_sys && tt_wine_frame_root && tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN > shi)
        shi = tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN;
    bool has_ntb = tt_ntb_stack_bounds(&nlo, &nhi);
    bool on_sys = has_sys && sp >= slo && sp <= shi;
    bool on_ntb = has_ntb && sp >= nlo && sp <= nhi;
    bool on_guest = (!lo || !hi || (sp >= lo && sp <= hi));
    if (!on_sys && !on_ntb && !on_guest) return;   /* cross-stack target (another fiber/stack) */
#else
    uintptr_t lo = tt_low_in_room(*(uintptr_t *)(teb + TEB_DeallocationStack)), hi = *(uintptr_t *)(teb + TEB_StackBase);
    uintptr_t slo = 0, shi = 0;
    bool has_sys = tt_syscall_stack_bounds(&slo, &shi);
    bool on_sys = has_sys && sp >= slo && sp <= shi;
    bool on_guest = (!lo || !hi || (sp >= lo && sp <= hi));
    if (!on_sys && !on_guest) return;   /* cross-stack target (another fiber/stack) */
#endif
    void *p = __atomic_load_n(&t->wait_q, __ATOMIC_ACQUIRE);
    while (p) {
        uintptr_t qa = (uintptr_t)p & ~(uintptr_t)3;
#ifdef __x86_64__
        bool drop = on_sys
            ? (qa >= slo && qa <= shi && qa < sp)
            : on_ntb
            ? (qa >= nlo && qa <= nhi && qa < sp)
            : ((has_sys && qa >= slo && qa < tt_sys_stack_cur) || (has_ntb && qa >= nlo && qa < tt_ntb_stack_cur) ||
               ((!lo || !hi || (qa >= lo && qa < hi)) && qa < sp));
        if (!drop) break;
#else
        bool drop = on_sys
            ? (qa >= slo && qa <= shi && qa < sp)
            : ((has_sys && qa >= slo && qa < tt_syscall_stack_cur()) ||
               ((!lo || !hi || (qa >= lo && qa < hi)) && qa < sp));
        if (!drop) break;
#endif
        void *outer;
        if ((uintptr_t)p & 1) {
            addr_waiter_cancel((void *)qa, &outer);
        } else if ((uintptr_t)p & 2) {
            tt_iocp_wait_cancel((void *)qa, &outer);
        } else {
            tt_wait_q *q = (tt_wait_q *)p;
            outer = q->outer;
            q_claim(q, Q_TIMEOUT);
            while (__atomic_load_n(&q->signaled, __ATOMIC_ACQUIRE) == Q_CLAIMING) __builtin_ia32_pause();
            for (DWORD i = 0; i < q->nlinked; i++) {
                tt_object *o = q->objs[i];
                olock(o);
                if (q->ents[i].linked) entry_unlink(o, &q->ents[i]);
                ounlock(o);
            }
            uint8_t own = q->owns_refs;
            q->owns_refs = 0;
            if ((own & 4u) && q->mr) sync_retire_multi_cb(q->mr);
            if ((own & 1u) && q->count == 1) sync_retire_obj_one(q->objs[0]);
            if ((own & 2u) && q->sig) sync_retire_obj_one(q->sig);
        }
        p = outer;
        __atomic_store_n(&t->wait_q, p, __ATOMIC_RELEASE);
    }
}

/* (bug: the exit time was the time of the first GetThreadTimes: sweep119 272, never after a clock read in between) */
void tt_thread_end_stamp(tt_thread *t, const struct rusage *cpu)
{
    tt_thread_end *e = tt_thread_end_of(t);
    if (e->exit_ft) return;   /* (TerminateThread before its start: it ended then) */
    if (cpu) {
        e->kernel = (uint64_t)cpu->ru_stime.tv_sec * 10000000ull + (uint64_t)cpu->ru_stime.tv_usec * 10u;
        e->user = (uint64_t)cpu->ru_utime.tv_sec * 10000000ull + (uint64_t)cpu->ru_utime.tv_usec * 10u;
        e->cpu = true;
    }
    uint64_t now = tt_now_ft100();   /* (GetSystemTimePreciseAsFileTime's clock) */
    e->exit_ft = now >= t->create_time ? now : t->create_time;
}
void tt_thread_end_self(tt_thread *t)
{
    struct rusage ru = {};
    {
        tt::KeepErrno ke;
        getrusage(RUSAGE_THREAD, &ru);
    }
    tt_thread_end_stamp(t, &ru);
}
/* t: the calling thread */
extern void tt_look_wake(void);
void tt_thread_finished(tt_thread *t)
{
    /* before its code is published: ExitProcess that stops waiting for it from here on keeps that code (tt_thread_terminated_at_exit;
     * bug: it published the code of the process behind it) */
    if (!tt_thread_end_of(t)->exit_ft) tt_thread_end_self(t);
    tt_proclist_thread_remove((DWORD)t->tid);
    cancel_wait(t);
    abandon_mutexes(t);
    extern void tt_token_thread_exit(tt_thread *t);   /* security.cpp: its impersonation token (after finished: no token is set on it later) */
    extern void tt_heap_thread_end(void);   /* kernel32_heap.cpp */
    tt_heap_thread_end();
    tt_apc_drain_free(t);
#if TT_64
    /* Pass 25's Wine 11.23 __wine_syscall_dispatcher sets TEB+0x340=1 on Windows return; restore
     * TID==PID's pinned SUD selector (main TEB+0x340) to ALLOW (0) before signalling the thread handle. */
    {
        extern bool tt_syscall_is_eos_orig_teb(const void *teb);
        if (t->teb && tt_syscall_is_eos_orig_teb(t->teb))
            __atomic_store_n((uint8_t *)t->teb + 0x340, (uint8_t)0, __ATOMIC_RELEASE);
    }
#endif
    tt_object *o = t->handle_obj;
    if (!o) {
        __atomic_store_n(&t->finished, 1, __ATOMIC_SEQ_CST);
        tt_look_wake();
        tt_proclist_thread_ended((DWORD)t->tid, t->exit_code);
        { extern void tt_user_thread_terminated(tt_thread *); tt_user_thread_terminated(t); }
        if (__atomic_load_n(&t->susp_count, __ATOMIC_SEQ_CST) > 0) tt_futex_wake(&t->susp_ack, INT32_MAX);
        tt_token_thread_exit(t);
        tt_timer_rundown(t);
        tls_free_objs_flush();
        return;
    }
    olock(o);
    __atomic_store_n(&t->finished, 1, __ATOMIC_RELEASE);
    tt_proclist_thread_ended((DWORD)t->tid, t->exit_code);
    if (o->wait_head) wake_locked(o);
    ounlock(o);
    tt_look_wake();
    { extern void tt_user_thread_terminated(tt_thread *); tt_user_thread_terminated(t); }   /* who sent to a window it left before it counted as ended */
    if (__atomic_load_n(&t->susp_count, __ATOMIC_SEQ_CST) > 0) tt_futex_wake(&t->susp_ack, INT32_MAX);
    tt_token_thread_exit(t);
    tt_timer_rundown(t);
    tt_object_release(o);
    tls_free_objs_flush();
}
/* ExitProcess stopped t for good (Windows terminates the other threads there): it ends with the
 * process exit code, its mutexes are abandoned and its handle is signalled, so a DLL_PROCESS_DETACH
 * that joins a thread or reads its exit code sees what Windows shows. The stopped thread keeps its
 * own reference (it never runs again). */
/* the part that takes t's wait blocks and mutexes apart: only once t no longer runs */
void tt_thread_teardown(tt_thread *t) { cancel_wait(t); abandon_mutexes(t); }
/* t, stopped for good, has ended for everybody: its handles are signalled, here and in other processes */
void tt_thread_told(tt_thread *t)
{
#if TT_64
    {
        extern bool tt_syscall_is_eos_orig_teb(const void *teb);
        if (t->teb && tt_syscall_is_eos_orig_teb(t->teb))
            __atomic_store_n((uint8_t *)t->teb + 0x340, (uint8_t)0, __ATOMIC_RELEASE);
    }
#endif
    extern void tt_susp_in_wake(tt_thread *t);
    tt_object *o = t->handle_obj;
    if (o) olock(o);
    __atomic_store_n(&t->finished, 1, __ATOMIC_RELEASE);
    tt_proclist_thread_ended((DWORD)t->tid, t->exit_code);
    if (!o) { tt_susp_in_wake(t); tt_look_wake(); return; }
    if (o->wait_head) wake_locked(o);
    ounlock(o);
    tt_susp_in_wake(t);
    tt_look_wake();
}
static bool thread_terminated(tt_thread *t, DWORD code, bool later)
{
    /* A thread the suspender gave up waiting for (250 ms inside a no-suspend region, susp_in 2 or 4) still runs
     * Titania's code until it leaves the region: its wait blocks and its mutex list are its own until then, and it
     * takes them apart itself when it stops (suspend_handler). (Bug: they were taken apart under the running
     * thread, and a mutex it owned was handed on while it still ran.) The flag is set before susp_in is read and
     * the thread reads it after it set susp_in to 1: one of the two always sees the other. */
    uint32_t in = __atomic_load_n(&t->susp_in, __ATOMIC_SEQ_CST);
    bool own = false;
    if (in == 2 || in == 4 || in == 5) {
        __atomic_store_n(&t->term_deferred, 1, __ATOMIC_SEQ_CST);
        uint32_t one = 1;
        if (__atomic_load_n(&t->susp_in, __ATOMIC_SEQ_CST) != 1 ||
            !__atomic_compare_exchange_n(&t->term_deferred, &one, 0, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            own = true;
            __atomic_add_fetch(&t->susp_req, 1, __ATOMIC_SEQ_CST);   /* (stopped meanwhile with locks to give back, susp_in 5) */
            tt_futex_wake(&t->susp_req, INT32_MAX);
        }
    }
    if (!own) { tt_thread_teardown(t); tt_apc_drain_free(t); }
    tt_proclist_thread_remove((DWORD)t->tid);
    extern void tt_reg_thread_exit(tt_thread *t);   /* registry.cpp */
    if (t->reg_watches) tt_reg_thread_exit(t);
    extern void tt_afd_thread_exit(uint64_t issuer_serial);   /* ws2_32_afd.cpp */
    tt_afd_thread_exit(t->serial);
    /* a thread stopped after it took its own times keeps its exit code: the creator of a primary thread has it already
     * (bug: the program itself then read `code`) */
    if (tt_thread_end_of(t)->cpu) code = t->exit_code;
    tt_thread_end_stamp(t, nullptr);
    t->exit_code = code;
    if (later && !own) {
        extern void tt_susp_in_wake(tt_thread *t);
        __atomic_store_n(&t->finished, 2, __ATOMIC_RELEASE);
        tt_susp_in_wake(t);
        tt_look_wake();
    } else tt_thread_told(t);
    return own;
}
bool tt_thread_terminated_at_exit(tt_thread *t, DWORD code) { return thread_terminated(t, code, false); }
/* TerminateThread: finished stays 2, "ended, its handle is not signalled yet", unless t ends itself (true); the caller calls
 * tt_thread_told once nothing of t is left. As Windows (RUN28 JY 3): whoever waits for the handle finds its I/O cancelled and its stack free */
bool tt_thread_terminated_later(tt_thread *t, DWORD code) { return thread_terminated(t, code, true); }

/* ------------------------------------------------------------------ events / mutexes / semaphores */

/* Unnamed objects stay process-local (they become shared only when a child inherits them).
 * Named events, mutexes and semaphores live in the per-user namespace shared by all Titania
 * processes of the prefix; one name has one type (another type: ERROR_INVALID_HANDLE). */
static NTSTATUS sync_named_nt(DWORD err)
{
    switch (err) {
    case ERROR_FILE_NOT_FOUND: return (NTSTATUS)0xC0000034;      /* STATUS_OBJECT_NAME_NOT_FOUND */
    case 1450: return (NTSTATUS)0xC000009A;                      /* ERROR_NO_SYSTEM_RESOURCES -> STATUS_INSUFFICIENT_RESOURCES */
    case ERROR_PATH_NOT_FOUND: return (NTSTATUS)0xC000003A;      /* STATUS_OBJECT_PATH_NOT_FOUND */
    case ERROR_INVALID_NAME: return (NTSTATUS)0xC0000033;        /* STATUS_OBJECT_NAME_INVALID */
    case ERROR_INVALID_HANDLE: return (NTSTATUS)0xC0000024;      /* STATUS_OBJECT_TYPE_MISMATCH */
    case ERROR_ACCESS_DENIED: return (NTSTATUS)0xC0000022;       /* STATUS_ACCESS_DENIED */
    case ERROR_NOT_ENOUGH_MEMORY: return (NTSTATUS)0xC0000017;   /* STATUS_NO_MEMORY */
    case ERROR_TOO_MANY_OPEN_FILES: return (NTSTATUS)0xC000011F; /* STATUS_TOO_MANY_OPENED_FILES */
    default: return tt_sa_status(err, (NTSTATUS)0xC000000D);     /* STATUS_INVALID_PARAMETER */
    }
}
/* a handle that takes o's reference; the handle table full: o released, NULL with STATUS_NO_MEMORY */
static HANDLE sync_handle(tt_object *o, uint8_t flags, DWORD access, bool reserved = false)
{
    HANDLE h = handle_alloc_flags_access(o, flags, access, reserved);
    if (!h) { tt_object_release(o); tt_set_last_nt_error((NTSTATUS)0xC0000017); }
    return h;
}
__thread bool tt_nt_create_no_openif;
void tt_mutex_give_back(tt_object *o, bool abandoned);
static HANDLE create_named_(tt_object *o, const char *name, int type, const void *sa, DWORD tracked_access, DWORD raw_access)
{
    tt_sa_copy own;
    const DWORD refused = own.check(sa);
    if (refused && !(name && *name && tt_sa_refuses_new(refused, sa))) { tt_object_release(o); tt_set_last_nt_error(sync_named_nt(refused)); return NULL; }
    uint8_t flags = tt_sa_inherit(sa) ? 1 : 0;
    const DWORD valid_mask = (type == TT_OBJ_MUTEX) ? 0x001F0001u : 0x001F0003u;
    if ((raw_access & ~0xF31FFFFFu) || ((raw_access & 0x001FFFFFu) & ~valid_mask)) {
        tt_object_release(o);
        tt_set_last_nt_error((NTSTATUS)0xC0000022 /* STATUS_ACCESS_DENIED */);
        return NULL;
    }
    if ((raw_access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */)) {
        tt_object_release(o);
        tt_set_last_nt_error((NTSTATUS)0xC0000061 /* STATUS_PRIVILEGE_NOT_HELD */);
        return NULL;
    }
    const bool link_owned = (type == TT_OBJ_MUTEX && tt_mxs(o)->owner != 0);
    auto finish_owned = [](tt_object *m, HANDLE h) {
        tt_thread *me = tt_current();
        if (h) {
            olock(m); if (m->sh) tt_shobj_lock(m);
            if (tt_mxs(m)->owner == me->tid) own_link(me, m);
            if (m->sh) tt_shobj_unlock(m);
            ounlock(m);
        } else {
            tt_mutex_give_back(m, false);
        }
    };
    if (!name || !*name) {
        tt_object_created(o, sa);
        tt_set_last_error(0);
        if (!link_owned) return sync_handle(o, flags, tracked_access | (raw_access & 0x01000000u));
        tt_nosuspend_enter();
        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
        HANDLE h = sync_handle(o, flags, tracked_access | (raw_access & 0x01000000u));
        finish_owned(o, h);
        tt_object_release(o);
        tt_nosuspend_leave();
        return h;
    }
    extern DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);
    extern tt_object *tt_shobj_named(int type, const char *name, const tt_object *init, bool create, bool *existed, DWORD *err, const void *sa);
    bool is_ir = (type == TT_OBJ_TIMER) && o->u.timer.is_ir_timer;
    tt_object *ex = named_find(name, 0, type, is_ir);
    if (ex && (ex->type != type || (type == TT_OBJ_TIMER && ex->u.timer.is_ir_timer != is_ir))) {   /* (not reserved) */
        tt_object_release(ex); tt_object_release(o); tt_set_last_nt_error((NTSTATUS)0xC0000024); return NULL;
    }
    if (ex) {
        tt_object_release(o);
        if (tt_nt_create_no_openif) {
            handle_count_drop(ex); tt_object_release(ex);
            tt_set_last_nt_error((NTSTATUS)0xC0000035 /* STATUS_OBJECT_NAME_COLLISION */);
            return NULL;
        }
        DWORD granted_sd = 0;
        if (!raw_access) {
            handle_count_drop(ex); tt_object_release(ex);
            tt_set_last_nt_error((NTSTATUS)0xC0000022 /* STATUS_ACCESS_DENIED */);
            return NULL;
        }
        if (DWORD se = tt_object_access_check(ex, raw_access, false, &granted_sd)) {
            handle_count_drop(ex); tt_object_release(ex);
            tt_set_last_nt_error(sync_named_nt(se));
            return NULL;
        }
        DWORD eff = ((raw_access & 0x02000000u) && granted_sd) ? (granted_sd | (raw_access & 0x01000000u) | TT_ACCESS_TRACKED_) : (tracked_access | (raw_access & 0x01000000u));
        HANDLE h = sync_handle(ex, flags, eff, true);
        if (h) tt_set_last_error(ERROR_ALREADY_EXISTS);
        return h;
    }
    /* Hold tt_nosuspend across named-mutex publication through own_link so TerminateThread cannot strand ownership. */
    if (link_owned) tt_nosuspend_enter();
    bool existed = false; DWORD err = 0;
    tt_object *sh = tt_shobj_named(type, name, o, !refused, &existed, &err, sa);
    tt_object_release(o);
    if (!sh) {
        if (link_owned) tt_nosuspend_leave();
        tt_set_last_nt_error(sync_named_nt(refused && err == ERROR_FILE_NOT_FOUND ? refused : err));
        return NULL;
    }
    if (type == TT_OBJ_TIMER && !existed) sh->u.timer.is_ir_timer = is_ir;
    DWORD eff = tracked_access | (raw_access & 0x01000000u);
    if (existed) {
        if (link_owned) tt_nosuspend_leave();
        if (tt_nt_create_no_openif) {
            tt_object_handle_unpin(sh);
            tt_set_last_nt_error((NTSTATUS)0xC0000035 /* STATUS_OBJECT_NAME_COLLISION */);
            return NULL;
        }
        DWORD granted_sd = 0;
        if (!raw_access) {
            tt_object_handle_unpin(sh);
            tt_set_last_nt_error((NTSTATUS)0xC0000022 /* STATUS_ACCESS_DENIED */);
            return NULL;
        }
        if (DWORD se = tt_object_access_check(sh, raw_access, false, &granted_sd)) {
            tt_object_handle_unpin(sh);
            tt_set_last_nt_error(sync_named_nt(se));
            return NULL;
        }
        if ((raw_access & 0x02000000u) && granted_sd) eff = granted_sd | (raw_access & 0x01000000u) | TT_ACCESS_TRACKED_;
    }
    if (link_owned && !existed) {
        __atomic_add_fetch(&sh->refs, 1, __ATOMIC_ACQ_REL);
        HANDLE h = sync_handle(sh, flags, eff, true);
        finish_owned(sh, h);
        tt_object_release(sh);
        tt_nosuspend_leave();
        if (h) tt_set_last_error(0);
        return h;
    }
    HANDLE h = sync_handle(sh, flags, eff, true);
    if (h) tt_set_last_error(existed ? ERROR_ALREADY_EXISTS : 0);
    return h;
}
static HANDLE open_named_(const char *name, int type, BOOL inherit, DWORD tracked_access, DWORD raw_access)
{
    if (!name) { tt_set_last_nt_error((NTSTATUS)0xC000000D); return NULL; }
    /* Empty name opens the BaseNamedObjects directory itself -> STATUS_OBJECT_TYPE_MISMATCH (ERROR_INVALID_HANDLE). */
    if (!*name) { tt_set_last_nt_error((NTSTATUS)0xC0000024); return NULL; }
    tt_object *o = named_find(name, 0, type, false);
    if (o && (o->type != type || (type == TT_OBJ_TIMER && o->u.timer.is_ir_timer))) {   /* (not reserved) */
        tt_object_release(o); tt_set_last_nt_error((NTSTATUS)0xC0000024); return NULL;
    }
    if (!o) {
        bool existed; DWORD err = ERROR_FILE_NOT_FOUND;
        o = tt_shobj_named(type, name, NULL, false, &existed, &err);
        if (!o) { tt_set_last_nt_error(sync_named_nt(err)); return NULL; }
    }
    DWORD req = tracked_access & ~TT_ACCESS_TRACKED_;
    if (!req && !(raw_access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */)) {
        tt_object_handle_unpin(o);
        tt_set_last_nt_error((NTSTATUS)0xC0000022);
        return NULL;
    }
    extern DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);
    DWORD granted_sd = 0;
    if (DWORD se = tt_object_access_check(o, raw_access, false, &granted_sd)) {
        tt_object_handle_unpin(o);
        tt_set_last_nt_error(sync_named_nt(se));
        return NULL;
    }
    if ((raw_access & 0x02000000u) && granted_sd) tracked_access = granted_sd | TT_ACCESS_TRACKED_;
    else if (raw_access & 0x01000000u) tracked_access |= 0x01000000u;
    return sync_handle(o, inherit ? 1 : 0, tracked_access, true);
}

/* TITANIA_DEBUG=1: the named kernel objects a program opens, and the ones it creates that already exist or fail (a protector
 * that checks for another instance's or a tool's mutex shows here what it looked for): the function, the name as passed
 * (UTF-8; quotes, control characters, NULs and lone surrogates escaped as \xNN / \uNNNN, a backslash itself is not), the access, the handle, the last error (kernel32)
 * or NTSTATUS (ntdll) and the caller. Titania's own calls (ntdll's go through kernel32) are left out; the first 2000.
 * n: the name's length in WCHARs, (size_t)-1 for a NUL-terminated one. Callers test tt_debug first. */
static thread_local int trace_obj_count;
void tt_trace_obj(const char *fn, const WCHAR *name, size_t n, DWORD access, HANDLE h, DWORD code, bool nt, bool create,
                  const void *caller)
{
    if (!tt_debug || trace_obj_count >= 2000) return;
    caller = tt_sud_unwrap_caller(caller);
    if (tt_code_is_titania(caller)) return;
    WCHAR snap[1024];
    size_t slen = 0;
    bool bad_name = false;
    if (name) {
        if (n == (size_t)-1) {
            while (slen < 1024) {
                WCHAR ch = 0;
                if (!tt_peek_u16(&name[slen], &ch)) { bad_name = (slen == 0); break; }
                if (!ch) break;
                snap[slen++] = ch;
            }
        } else {
            size_t want = n < 1024 ? n : 1024;
            while (slen < want) {
                WCHAR ch = 0;
                if (!tt_peek_u16(&name[slen], &ch)) { bad_name = (slen == 0); break; }
                snap[slen++] = ch;
            }
        }
    }
    if (create && (!name || (!bad_name && slen == 0))) return;   /* unnamed */
    if (create && (nt ? !code : h && code != ERROR_ALREADY_EXISTS)) return;   /* a new object */
    trace_obj_count++;
    DWORD keep = tt_get_last_error();
    std::string q;
    if (!name) q = "NULL";
    else if (bad_name) {
        char b[32];
        snprintf(b, sizeof b, "<bad %p>", (const void *)name);
        q = b;
    } else {
        q = "\"";
        for (size_t i = 0; i < slen; i++) {
            uint32_t c = snap[i];
            char e[16];
            if (c >= 0xD800 && c < 0xDC00 && i + 1 < slen && snap[i + 1] >= 0xDC00 && snap[i + 1] < 0xE000)
                c = 0x10000 + ((c - 0xD800) << 10) + (snap[++i] - 0xDC00);
            else if (c >= 0xD800 && c < 0xE000) { snprintf(e, sizeof e, "\\u%04X", c); q += e; continue; }
            if (c < 0x20 || c == 0x7F || c == '"') { snprintf(e, sizeof e, "\\x%02X", c); q += e; }
            else if (c < 0x80) q += (char)c;
            else if (c < 0x800) { q += (char)(0xC0 | c >> 6); q += (char)(0x80 | (c & 0x3F)); }
            else if (c < 0x10000) { q += (char)(0xE0 | c >> 12); q += (char)(0x80 | (c >> 6 & 0x3F)); q += (char)(0x80 | (c & 0x3F)); }
            else { q += (char)(0xF0 | c >> 18); q += (char)(0x80 | (c >> 12 & 0x3F)); q += (char)(0x80 | (c >> 6 & 0x3F)); q += (char)(0x80 | (c & 0x3F)); }
        }
        q += '"';
    }
    void tt_code_name(const void *pc, char *out, size_t n);   /* loader.cpp */
    char c[96];
    tt_code_name(caller, c, sizeof c);
    tt_log("%s(%s, access %#x) = %p, %s %#x from %s\n", fn, q.c_str(), (unsigned)access, h, nt ? "status" : "error",
           (unsigned)code, c);
    tt_set_last_error(keep);
}
void tt_trace_objA(const char *fn, const char *name, DWORD access, HANDLE h, bool create, const void *caller)
{
    if (!tt_debug || trace_obj_count >= 2000) return;
    DWORD e = tt_get_last_error();
    if (!name) {
        tt_trace_obj(fn, NULL, 0, access, h, e, false, create, caller);
        tt_set_last_error(e);
        return;
    }
    char abuf[1024];
    size_t alen = 0;
    bool bad = false;
    while (alen < sizeof(abuf) - 1) {
        uint8_t ch = 0;
        if (!tt_peek_u8(&name[alen], &ch)) { bad = (alen == 0); break; }
        if (!ch) break;
        abuf[alen++] = (char)ch;
    }
    abuf[alen] = '\0';
    if (bad) {
        tt_trace_obj(fn, (const WCHAR *)name, (size_t)-1, access, h, e, false, create, caller);
        tt_set_last_error(e);
        return;
    }
    WCHAR *w = alen ? tt_acp2w(abuf, (int)alen) : NULL;
    static const WCHAR empty_w[1] = { 0 };
    tt_trace_obj(fn, w ? w : empty_w, w ? (size_t)-1 : 0, access, h, e, false, create, caller);
    free(w);
    tt_set_last_error(e);
}
/* the ntdll calls: oa an OBJECT_ATTRIBUTES (its name counted, NULs included), *out the handle when st succeeded. Read
 * through process_vm_readv: a call can fail before it looked at oa (no out pointer, a bad root handle), and a
 * program's garbage must not crash the trace (review 265 L4). Names past 1024 WCHARs are cut. */
static bool trace_read(const void *src, void *dst, size_t n)
{
    struct iovec l = { dst, n }, r = { const_cast<void *>(src), n };
    return src && process_vm_readv(getpid(), &l, 1, &r, 1, 0) == (ssize_t)n;
}
void tt_trace_obj_nt(const char *fn, const void *oa, DWORD access, const HANDLE *out, NTSTATUS st, bool create, const void *caller)
{
    if (!tt_debug || trace_obj_count >= 2000) return;
    if (create && !st) return;   /* new object: tt_trace_obj would drop it */
    caller = tt_sud_unwrap_caller(caller);
    if (tt_code_is_titania(caller)) return;
    struct US { USHORT Length, MaximumLength; const WCHAR *Buffer; };
    struct O { ULONG Length; HANDLE RootDirectory; const US *ObjectName; };
    O o = {}; US us = {};
    WCHAR buf[1024];
    const WCHAR *n = NULL; size_t len = 0;
    if (trace_read(oa, &o, sizeof o) && trace_read(o.ObjectName, &us, sizeof us)) {
        len = us.Length / 2 < 1024 ? us.Length / 2 : 1024;
        if (trace_read(us.Buffer, buf, len * 2)) n = buf;
        else len = 0;
    }
    char f[96];
    if (o.RootDirectory) { snprintf(f, sizeof f, "%s[root %p]", fn, o.RootDirectory); fn = f; }
    HANDLE h = NULL;
    if (st >= 0) trace_read(out, &h, sizeof h);
    tt_trace_obj(fn, n, len, access, h, (DWORD)st, true, create, caller);
}
#define TRACE_OBJ(fn, name, access, h, create) do { \
    if (__builtin_expect(tt_debug, 0)) tt_trace_obj(fn, name, (size_t)-1, access, h, tt_get_last_error(), false, create, __builtin_return_address(0)); \
} while (0)
#define TRACE_OBJA(fn, name, access, h, create) do { \
    if (__builtin_expect(tt_debug, 0)) tt_trace_objA(fn, name, access, h, create, __builtin_return_address(0)); \
} while (0)

/* "alias\\name": an object in a private namespace this process opened (shobj.cpp) */
static HANDLE create_named(tt_object *o, const char *name, int type, const void *sa, DWORD tracked_access, DWORD raw_access)
{
    DWORD e; char *pn = tt_pns_translate(name, &e);
    if (e) { tt_object_release(o); tt_set_last_nt_error(sync_named_nt(e)); return NULL; }
    HANDLE h = create_named_(o, pn ? pn : name, type, sa, tracked_access, raw_access);
    free(pn);
    return h;
}
static HANDLE open_named(const char *name, int type, BOOL inherit, DWORD tracked_access, DWORD raw_access)
{
    DWORD e; char *pn = tt_pns_translate(name, &e);
    if (e) { tt_set_last_nt_error(sync_named_nt(e)); return NULL; }
    HANDLE h = open_named_(pn ? pn : name, type, inherit, tracked_access, raw_access);
    free(pn);
    return h;
}

static HANDLE u8_CreateEvent(void *sa, BOOL manual, BOOL initial, LPCSTR name, DWORD access)
{
    tt_object *o = tt_object_new(TT_OBJ_EVENT);
    if (!o) { tt_set_last_nt_error((NTSTATUS)0xC0000017); return NULL; }   /* STATUS_NO_MEMORY */
    tt_evs(o)->manual = manual; tt_evs(o)->signaled = initial;
    return create_named(o, name, TT_OBJ_EVENT, sa, event_rights(access), access);
}
static TT_TRACE_NI WINAPI HANDLE tt_CreateEventW(void *sa, BOOL manual, BOOL initial, LPCWSTR name)
{
    char *n = name ? tt_w2u(name, -1) : NULL;
    if (name && !n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_CreateEvent(sa, manual, initial, n, 0x001F0003u); free(n); TRACE_OBJ("CreateEventW", name, 0, h, true); return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_CreateEventExW(void *sa, LPCWSTR name, DWORD flags, DWORD access)
{
    if (flags & ~3u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    char *n = name ? tt_w2u(name, -1) : NULL;
    if (name && !n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_CreateEvent(sa, (flags & 1) != 0, (flags & 2) != 0, n, access); free(n);
    TRACE_OBJ("CreateEventExW", name, access, h, true);
    return h;
}
/* the A functions: object names in the ANSI code page */
static TT_TRACE_NI WINAPI HANDLE tt_CreateEventA(void *sa, BOOL manual, BOOL initial, LPCSTR name)
{
    tt::AU n(name);
    if (name && !n.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_CreateEvent(sa, manual, initial, n, 0x001F0003u); TRACE_OBJA("CreateEventA", name, 0, h, true); return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_CreateEventExA(void *sa, LPCSTR name, DWORD flags, DWORD access)
{
    if (flags & ~3u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    tt::AU n(name);
    if (name && !n.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_CreateEvent(sa, (flags & 1) != 0, (flags & 2) != 0, n, access);
    TRACE_OBJA("CreateEventExA", name, access, h, true);
    return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_OpenEventA(DWORD access, BOOL inherit, LPCSTR name);
static HANDLE u8_OpenEvent(DWORD access, BOOL inherit, LPCSTR name)
{ return open_named(name, TT_OBJ_EVENT, inherit, event_rights(access), access); }
static TT_TRACE_NI WINAPI HANDLE tt_OpenEventW(DWORD access, BOOL inherit, LPCWSTR name)
{
    char *n = name ? tt_w2u(name, -1) : NULL;
    if (name && !n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_OpenEvent(access, inherit, n); free(n); TRACE_OBJ("OpenEventW", name, access, h, false); return h;
}

static WINAPI __attribute__((noinline, cold)) BOOL ms_bool_fail_nt(NTSTATUS st)
{
    tt_set_last_nt_error(st);
    return FALSE;
}
/* Zero-RMW no-op fast path for local ResetEvent/NtResetEvent/NtClearEvent (op == 1, already
 * unsignaled) and SetEvent/NtSetEvent (op == 0, already signaled manual-reset with wait_head == NULL)
 * (H46-RMW-05). Caller must have probed prev (NT) first. */
static TT_AI bool event_op_noop_fast(HANDLE h, int op, LONG *prev_out)
{
    if (op != 0 && op != 1) return false;
    uintptr_t v = (uintptr_t)h;
    if (__builtin_expect(v < 4 || v / 4 >= MAX_HANDLES, 0)) return false;
    uint32_t idx = (uint32_t)(v / 4);
    tt_object *o = __atomic_load_n(&handles[idx], __ATOMIC_ACQUIRE);
    if (__builtin_expect(!o, 0)) return false;
    uint32_t seq0 = __atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect(seq0 & 1u, 0)) return false;
    DWORD acc = __atomic_load_n(&handle_access[idx], __ATOMIC_ACQUIRE);
    if (__builtin_expect(acc && !(acc & 0x2u /* EVENT_MODIFY_STATE */), 0)) return false;
    if (__builtin_expect(__atomic_load_n(&o->type, __ATOMIC_ACQUIRE) != TT_OBJ_EVENT, 0)) return false;
    if (__builtin_expect(__atomic_load_n(&o->sh, __ATOMIC_ACQUIRE) != NULL, 0)) return false;
    if (__builtin_expect(o == __atomic_load_n(&steam_overlay_ev, __ATOMIC_RELAXED), 0)) return false;
    if (op == 1) {
        if (__atomic_load_n(&o->u.event.signaled, __ATOMIC_ACQUIRE)) return false;
    } else {
        if (!__atomic_load_n(&o->u.event.manual, __ATOMIC_RELAXED) ||
            !__atomic_load_n(&o->u.event.signaled, __ATOMIC_RELAXED))
            return false;
        __atomic_thread_fence(__ATOMIC_SEQ_CST);   /* Dekker pair with wait_core entry_link */
        if (!__atomic_load_n(&o->u.event.signaled, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&o->wait_head, __ATOMIC_ACQUIRE) != NULL)
            return false;
    }
    __atomic_signal_fence(__ATOMIC_ACQ_REL);
    if (__builtin_expect(__atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE) != seq0 ||
                         __atomic_load_n(&handles[idx], __ATOMIC_ACQUIRE) != o ||
                         __atomic_load_n(&handle_access[idx], __ATOMIC_ACQUIRE) != acc ||
                         __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) <= 0 ||
                         __atomic_load_n(&o->sh, __ATOMIC_ACQUIRE) != NULL, 0))
        return false;
    if (prev_out) *prev_out = (op == 0) ? 1 : 0;
    return true;
}
/* op: 0 SetEvent, 1 ResetEvent, 2 PulseEvent (satisfies the threads waiting right now, then resets) */
static TT_AI BOOL event_op(HANDLE h, int op)
{
    if (event_op_noop_fast(h, op, NULL)) return TRUE;
    tt_object *o = href(h, TT_OBJ_EVENT);
    if (!o) return ms_bool_fail_nt((NTSTATUS)0xC0000008);
    if (!handle_has_right(h, 0x2u /* EVENT_MODIFY_STATE */)) { oref_drop(o); return ms_bool_fail_nt((NTSTATUS)0xC0000022); }
    olock(o);
    if (__builtin_expect(o->sh != NULL, 0)) event_op_shared_locked(o, op);
    else {
        if (op == 2) {
            __atomic_store_n(&o->u.event.signaled, false, __ATOMIC_RELEASE);
            if (o->wait_head) wake_pulse_locked(o);
        } else {
            __atomic_store_n(&o->u.event.signaled, op == 0, __ATOMIC_RELEASE);
            if (op == 0 && o->wait_head) wake_locked(o);
        }
        ounlock(o);
    }
    oref_drop(o);
    return TRUE;
}
TT_BEHIND BOOL event_op_behind(HANDLE h, int op) { return event_op(h, op); }
static WINAPI BOOL tt_SetEvent(HANDLE h) { return BEHIND_ARRAYS(h) ? event_op_behind(h, 0) : event_op(h, 0); }
static WINAPI BOOL tt_ResetEvent(HANDLE h) { return BEHIND_ARRAYS(h) ? event_op_behind(h, 1) : event_op(h, 1); }
static WINAPI BOOL tt_PulseEvent(HANDLE h) { return BEHIND_ARRAYS(h) ? event_op_behind(h, 2) : event_op(h, 2); }

static HANDLE u8_CreateMutex(void *sa, BOOL owned, LPCSTR name, DWORD access)
{
    tt_object *o = tt_object_new(TT_OBJ_MUTEX);
    if (!o) { tt_set_last_nt_error((NTSTATUS)0xC0000017); return NULL; }   /* STATUS_NO_MEMORY */
    tt_thread *me = tt_current();
    if (owned) { tt_mxs(o)->owner = me->tid; tt_mxs(o)->recursion = 1; }   /* ignored when the name exists */
    return create_named(o, name, TT_OBJ_MUTEX, sa, mutex_rights(access), access);
}
static TT_TRACE_NI WINAPI HANDLE tt_CreateMutexW(void *sa, BOOL owned, LPCWSTR name)
{
    char *n = name ? tt_w2u(name, -1) : NULL;
    if (name && !n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_CreateMutex(sa, owned, n, 0x001F0001u); free(n); TRACE_OBJ("CreateMutexW", name, 0, h, true); return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_CreateMutexExW(void *sa, LPCWSTR name, DWORD flags, DWORD access)
{
    if (flags & ~1u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    char *n = name ? tt_w2u(name, -1) : NULL;
    if (name && !n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_CreateMutex(sa, flags & 1, n, access); free(n);
    TRACE_OBJ("CreateMutexExW", name, access, h, true);
    return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_OpenMutexW(DWORD a, BOOL i, LPCWSTR name)
{
    char *n = name ? tt_w2u(name, -1) : NULL;
    if (name && !n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = open_named(n, TT_OBJ_MUTEX, i, mutex_rights(a), a); free(n);
    TRACE_OBJ("OpenMutexW", name, a, h, false);
    return h;
}
static HANDLE u8_OpenMutex(DWORD a, BOOL i, LPCSTR name) { return open_named(name, TT_OBJ_MUTEX, i, mutex_rights(a), a); }
static HANDLE u8_OpenSemaphore(DWORD a, BOOL i, LPCSTR name) { return open_named(name, TT_OBJ_SEMAPHORE, i, sem_rights(a), a); }
static TT_TRACE_NI WINAPI HANDLE tt_OpenSemaphoreW(DWORD a, BOOL i, LPCWSTR name)
{
    char *n = name ? tt_w2u(name, -1) : NULL;
    if (name && !n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_OpenSemaphore(a, i, n); free(n); TRACE_OBJ("OpenSemaphoreW", name, a, h, false); return h;
}
/* Returns 0 on not-owned, else (1ULL << 32) | (uint32_t)prev_count (register-only return: no &local canary in callers). */
static WINAPI __attribute__((noinline)) uint64_t release_mutex_shared_locked_ms(tt_object *o, tt_thread *me)
{
    tt_shobj_lock(o);
    tt_mutex_state *m = tt_mxs(o);
    bool ok = true, freed = false, notify = false, freed_last = false;
    LONG prev = 0;
    if (__builtin_expect(m->owner != me->tid, 0)) {
        ok = false;
    } else {
        prev = 1 - (LONG)m->recursion;
        DWORD next_rec = m->recursion - 1;
        __atomic_store_n(&m->recursion, next_rec, __ATOMIC_RELAXED);
        if (next_rec == 0) {
            __atomic_store_n(&m->owner, (pid_t)0, __ATOMIC_RELEASE);
            freed = own_unlink(me, o);
            if (o->wait_head) wake_locked(o);
            notify = true;
        }
    }
    if (freed) freed_last = (__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0);
    tt_shobj_unlock(o);
    ounlock(o);
    if (notify) tt_shobj_notify(o);
    if (__builtin_expect(freed_last, 0)) object_destroy(o);
    return ok ? ((1ULL << 32) | (uint32_t)prev) : 0ULL;
}
static TT_AI BOOL tt_ReleaseMutex_any(HANDLE h)
{
    tt_object *o = href(h, TT_OBJ_MUTEX);
    if (!o) return ms_bool_fail_nt((NTSTATUS)0xC0000008);
    tt_thread *me = tt_current();
    bool ok = true, freed = false;
    olock(o);
    if (__builtin_expect(o->sh != nullptr, 0)) {
        ok = release_mutex_shared_locked_ms(o, me) != 0;
    } else {
        tt_mutex_state *m = &o->u.mutex;
        if (m->owner != me->tid) ok = false;
        else {
            DWORD next_rec = m->recursion - 1;
            __atomic_store_n(&m->recursion, next_rec, __ATOMIC_RELAXED);
            if (next_rec == 0) {
                __atomic_store_n(&m->owner, (pid_t)0, __ATOMIC_RELEASE);
                freed = own_unlink(me, o);
                if (o->wait_head) wake_locked(o);
            }
        }
        ounlock(o);
    }
    if (freed) oref_drop(o);   /* the owned list's reference */
    oref_drop(o);
    if (!ok) return ms_bool_fail_nt((NTSTATUS)0xC0000046 /* STATUS_MUTANT_NOT_OWNED */);
    return TRUE;
}
TT_BEHIND BOOL tt_ReleaseMutex_behind(HANDLE h) { return tt_ReleaseMutex_any(h); }
static WINAPI TT_NOSP BOOL tt_ReleaseMutex(HANDLE h) { return BEHIND_ARRAYS(h) ? tt_ReleaseMutex_behind(h) : tt_ReleaseMutex_any(h); }

/* the threadpool's waiter gives back a mutex its wait acquired for nobody (threadpool.cpp): released by the waiter
 * thread, its owner; abandoned again if the wait took it abandoned, so the next owner still sees WAIT_ABANDONED
 * (review 237 L1: ReleaseMutex cleared it) */
void tt_mutex_give_back(tt_object *o, bool abandoned)
{
    tt_thread *me = tt_current();
    bool freed = false, changed = false;
    olock(o); if (o->sh) tt_shobj_lock(o);
    tt_mutex_state *m = tt_mxs(o);
    if (m->owner == me->tid) {
        DWORD next_rec = m->recursion - 1;
        __atomic_store_n(&m->recursion, next_rec, __ATOMIC_RELAXED);
        if (next_rec == 0) {
            __atomic_store_n(&m->abandoned, abandoned, __ATOMIC_RELEASE);
            __atomic_store_n(&m->owner, (pid_t)0, __ATOMIC_RELEASE);
            freed = own_unlink(me, o);
            if (o->wait_head) wake_locked(o);
            changed = true;
        }
    }
    bool is_shared = o->sh != nullptr;
    if (is_shared) tt_shobj_unlock(o);
    ounlock(o);
    if (changed && is_shared) tt_shobj_notify(o);
    if (freed) oref_drop(o);   /* the owned list's reference */
}

static HANDLE u8_CreateSemaphore(void *sa, LONG init, LONG max, LPCSTR name, DWORD access)
{
    if (max <= 0 || init < 0 || init > max) { tt_set_last_nt_error((NTSTATUS)0xC000000D); return NULL; }
    tt_object *o = tt_object_new(TT_OBJ_SEMAPHORE);
    if (!o) { tt_set_last_nt_error((NTSTATUS)0xC0000017); return NULL; }   /* STATUS_NO_MEMORY */
    tt_sms(o)->count = init; tt_sms(o)->max = max;
    return create_named(o, name, TT_OBJ_SEMAPHORE, sa, sem_rights(access), access);
}
static TT_TRACE_NI WINAPI HANDLE tt_CreateSemaphoreW(void *sa, LONG init, LONG max, LPCWSTR name)
{
    char *n = name ? tt_w2u(name, -1) : NULL;
    if (name && !n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_CreateSemaphore(sa, init, max, n, 0x001F0003u); free(n); TRACE_OBJ("CreateSemaphoreW", name, 0, h, true); return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_OpenEventA(DWORD access, BOOL inherit, LPCSTR name)
{
    tt::AU n(name);
    if (name && !n.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_OpenEvent(access, inherit, n); TRACE_OBJA("OpenEventA", name, access, h, false); return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_CreateMutexA(void *sa, BOOL owned, LPCSTR name)
{
    tt::AU n(name);
    if (name && !n.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_CreateMutex(sa, owned, n, 0x001F0001u); TRACE_OBJA("CreateMutexA", name, 0, h, true); return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_OpenMutexA(DWORD a, BOOL i, LPCSTR name)
{
    tt::AU n(name);
    if (name && !n.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_OpenMutex(a, i, n); TRACE_OBJA("OpenMutexA", name, a, h, false); return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_CreateSemaphoreA(void *sa, LONG init, LONG max, LPCSTR name)
{
    tt::AU n(name);
    if (name && !n.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_CreateSemaphore(sa, init, max, n, 0x001F0003u); TRACE_OBJA("CreateSemaphoreA", name, 0, h, true); return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_OpenSemaphoreA(DWORD a, BOOL i, LPCSTR name)
{
    tt::AU n(name);
    if (name && !n.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_OpenSemaphore(a, i, n); TRACE_OBJA("OpenSemaphoreA", name, a, h, false); return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_CreateSemaphoreExW(void *sa, LONG init, LONG max, LPCWSTR name, DWORD f, DWORD a)
{
    if (f != 0 || max <= 0 || init < 0 || init > max) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    char *n = name ? tt_w2u(name, -1) : NULL;
    if (name && !n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_CreateSemaphore(sa, init, max, n, a); free(n);
    TRACE_OBJ("CreateSemaphoreExW", name, a, h, true);
    return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_CreateSemaphoreExA(void *sa, LONG init, LONG max, LPCSTR name, DWORD f, DWORD a)
{
    if (f != 0 || max <= 0 || init < 0 || init > max) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    tt::AU n(name);
    if (name && !n.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_CreateSemaphore(sa, init, max, n, a);
    TRACE_OBJA("CreateSemaphoreExA", name, a, h, true);
    return h;
}
/* CREATE_MUTEX_INITIAL_OWNER (1): owned by the caller */
static TT_TRACE_NI WINAPI HANDLE tt_CreateMutexExA(void *sa, LPCSTR name, DWORD flags, DWORD access)
{
    if (flags & ~1u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    tt::AU n(name);
    if (name && !n.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_CreateMutex(sa, flags & 1, n, access);
    TRACE_OBJA("CreateMutexExA", name, access, h, true);
    return h;
}
/* Returns -1 on limit exceeded, else old count >= 0 (register-only return: no &local canary in callers). */
static WINAPI __attribute__((noinline)) int64_t release_sem_shared_locked_ms(tt_object *o, LONG n)
{
    tt_shobj_lock(o);
    tt_sem_state *s = tt_sms(o);
    LONG old = s->count;
    bool ok = (LONGLONG)s->count + n <= s->max;
    if (ok) {
        __atomic_store_n(&s->count, s->count + n, __ATOMIC_RELAXED);
        if (o->wait_head) wake_locked(o);
    }
    tt_shobj_unlock(o);
    ounlock(o);
    if (ok) tt_shobj_notify(o);
    return ok ? (int64_t)old : -1LL;
}
/* n <= 0: ERROR_INVALID_PARAMETER, above the maximum: ERROR_TOO_MANY_POSTS; *prev is only
 * written on success */
static TT_AI BOOL tt_ReleaseSemaphore_any(HANDLE h, LONG n, LONG *prev)
{
    tt_object *o = href(h, TT_OBJ_SEMAPHORE);
    if (!o) return ms_bool_fail_nt((NTSTATUS)0xC0000008);
    if (!handle_has_right(h, 0x2u /* SEMAPHORE_MODIFY_STATE */)) { oref_drop(o); return ms_bool_fail_nt((NTSTATUS)0xC0000022); }
    if (n <= 0) { oref_drop(o); return ms_bool_fail_nt((NTSTATUS)0xC000000D); }
    bool ok = true;
    LONG old = 0;
    olock(o);
    if (__builtin_expect(o->sh != nullptr, 0)) {
        int64_t r = release_sem_shared_locked_ms(o, n);
        ok = r >= 0;
        old = (LONG)r;
    } else {
        tt_sem_state *s = &o->u.sem;
        old = s->count;
        if ((LONGLONG)s->count + n > s->max) ok = false;
        else {
            __atomic_store_n(&s->count, s->count + n, __ATOMIC_RELAXED);
            if (o->wait_head) wake_locked(o);
        }
        ounlock(o);
    }
    oref_drop(o);
    if (!ok) return ms_bool_fail_nt((NTSTATUS)0xC0000047 /* STATUS_SEMAPHORE_LIMIT_EXCEEDED */);
    if (prev) *prev = old;
    return TRUE;
}
TT_BEHIND BOOL tt_ReleaseSemaphore_behind(HANDLE h, LONG n, LONG *prev) { return tt_ReleaseSemaphore_any(h, n, prev); }
static WINAPI TT_NOSP BOOL tt_ReleaseSemaphore(HANDLE h, LONG n, LONG *prev) { return BEHIND_ARRAYS(h) ? tt_ReleaseSemaphore_behind(h, n, prev) : tt_ReleaseSemaphore_any(h, n, prev); }

/* Zero-XMM-spill MS-ABI core helpers for ntdll_obj.cpp (NtSet/Reset/Clear/PulseEvent, NtReleaseMutant, NtReleaseSemaphore):
 * single href()/oref_drop(), zero LastError save/restore churn, zero SysV calls on hot path. */
static WINAPI __attribute__((noinline, cold)) NTSTATUS ms_nt_bad_handle(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    if (v == -1 || v == -2 || v == -4 || v == -5 || v == -6) return (NTSTATUS)0xC0000024; /* STATUS_OBJECT_TYPE_MISMATCH */
    return (NTSTATUS)0xC0000008; /* STATUS_INVALID_HANDLE */
}
template <bool sysv = false>
static TT_AI NTSTATUS tt_nt_event_op_any(HANDLE h, int op, LONG *prev)
{
    NTSTATUS pst = 0;
    if (prev && __builtin_expect(!tt_probe_write_aligned(prev, sizeof(LONG), 4, &pst), 0)) return pst;
    LONG prev_val = 0;
    if (event_op_noop_fast(h, op, prev ? &prev_val : NULL)) {
        if (prev && __builtin_expect(!tt_poke(prev, prev_val), 0)) return (NTSTATUS)0xC0000005;
        return 0;
    }
    tt_object *o = href<sysv>(h, 0);
    if (__builtin_expect(!o, 0)) return ms_nt_bad_handle(h);
    if (__builtin_expect(o->type != TT_OBJ_EVENT, 0)) {
        if constexpr (sysv) tt_object_release(o); else oref_drop(o);
        return (NTSTATUS)0xC0000024;
    }
    if (__builtin_expect(!handle_has_right(h, 0x2u /* EVENT_MODIFY_STATE */), 0)) {
        if constexpr (sysv) tt_object_release(o); else oref_drop(o);
        return (NTSTATUS)0xC0000022;
    }
    bool was;
    olock(o);
    if (__builtin_expect(o->sh != NULL, 0)) {
        was = event_op_shared_locked(o, op);
    } else {
        was = o->u.event.signaled;
        if (op == 2) {
            __atomic_store_n(&o->u.event.signaled, false, __ATOMIC_RELEASE);
            if (o->wait_head) wake_pulse_locked(o);
        } else {
            __atomic_store_n(&o->u.event.signaled, op == 0, __ATOMIC_RELEASE);
            if (op == 0 && o->wait_head) wake_locked(o);
        }
        overlay_sync(o, o->u.event.signaled);
        ounlock(o);
    }
    if constexpr (sysv) tt_object_release(o); else oref_drop(o);
    if (prev) { LONG w = was ? 1 : 0; if (__builtin_expect(!tt_poke(prev, w), 0)) return (NTSTATUS)0xC0000005; }
    return 0;
}
TT_BEHIND NTSTATUS tt_nt_event_op_behind(HANDLE h, int op, LONG *prev) { return tt_nt_event_op_any<true>(h, op, prev); }
WINAPI TT_NOSP NTSTATUS tt_nt_event_op(HANDLE h, int op, LONG *prev) { return BEHIND_ARRAYS(h) ? tt_nt_event_op_behind(h, op, prev) : tt_nt_event_op_any(h, op, prev); }
static TT_AI NTSTATUS tt_nt_release_mutant_any(HANDLE h, LONG *prev)
{
    NTSTATUS pst = 0;
    if (prev && __builtin_expect(!tt_probe_write_aligned(prev, sizeof(LONG), 4, &pst), 0)) return pst;
    tt_object *o = href(h, 0);
    if (__builtin_expect(!o, 0)) return ms_nt_bad_handle(h);
    if (__builtin_expect(o->type != TT_OBJ_MUTEX, 0)) { oref_drop(o); return (NTSTATUS)0xC0000024; }
    tt_thread *me = tt_current();
    bool ok = true, freed = false, freed_last = false;
    LONG prev_count = 0;
    olock(o);
    if (__builtin_expect(o->sh != nullptr, 0)) {
        uint64_t r = release_mutex_shared_locked_ms(o, me);
        ok = r != 0;
        prev_count = (LONG)(uint32_t)r;
    } else {
        tt_mutex_state *m = &o->u.mutex;
        if (__builtin_expect(m->owner != me->tid, 0)) {
            ok = false;
        } else {
            prev_count = 1 - (LONG)m->recursion;
            DWORD next_rec = m->recursion - 1;
            __atomic_store_n(&m->recursion, next_rec, __ATOMIC_RELAXED);
            if (next_rec == 0) {
                __atomic_store_n(&m->owner, (pid_t)0, __ATOMIC_RELEASE);
                freed = own_unlink(me, o);
                if (o->wait_head) wake_locked(o);
            }
        }
        if (freed) freed_last = (__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0);
        ounlock(o);
    }
    if (__builtin_expect(freed_last, 0)) ms_object_destroy(o);
    oref_drop(o);
    if (__builtin_expect(!ok, 0)) return (NTSTATUS)0xC0000046; /* STATUS_MUTANT_NOT_OWNED */
    if (prev && __builtin_expect(!tt_poke(prev, prev_count), 0)) return (NTSTATUS)0xC0000005;
    return 0;
}
TT_BEHIND NTSTATUS tt_nt_release_mutant_behind(HANDLE h, LONG *prev) { return tt_nt_release_mutant_any(h, prev); }
WINAPI TT_NOSP NTSTATUS tt_nt_release_mutant(HANDLE h, LONG *prev) { return BEHIND_ARRAYS(h) ? tt_nt_release_mutant_behind(h, prev) : tt_nt_release_mutant_any(h, prev); }
static TT_AI NTSTATUS tt_nt_release_semaphore_any(HANDLE h, LONG n, LONG *prev)
{
    if (__builtin_expect(n <= 0, 0)) return (NTSTATUS)0xC000000D; /* STATUS_INVALID_PARAMETER */
    NTSTATUS pst = 0;
    if (prev && __builtin_expect(!tt_probe_write_aligned(prev, sizeof(LONG), 4, &pst), 0)) return pst;
    tt_object *o = href(h, 0);
    if (__builtin_expect(!o, 0)) return ms_nt_bad_handle(h);
    if (__builtin_expect(o->type != TT_OBJ_SEMAPHORE, 0)) { oref_drop(o); return (NTSTATUS)0xC0000024; }
    if (__builtin_expect(!handle_has_right(h, 0x2u /* SEMAPHORE_MODIFY_STATE */), 0)) { oref_drop(o); return (NTSTATUS)0xC0000022; }
    bool ok = true;
    LONG old = 0;
    olock(o);
    if (__builtin_expect(o->sh != nullptr, 0)) {
        int64_t r = release_sem_shared_locked_ms(o, n);
        ok = r >= 0;
        old = (LONG)r;
    } else {
        tt_sem_state *s = &o->u.sem;
        old = s->count;
        if (__builtin_expect((LONGLONG)s->count + n > s->max, 0)) ok = false;
        else {
            __atomic_store_n(&s->count, s->count + n, __ATOMIC_RELAXED);
            if (o->wait_head) wake_locked(o);
        }
        ounlock(o);
    }
    oref_drop(o);
    if (__builtin_expect(!ok, 0)) return (NTSTATUS)0xC0000047; /* STATUS_SEMAPHORE_LIMIT_EXCEEDED */
    if (prev) memcpy(prev, &old, sizeof old);
    return 0;
}
TT_BEHIND NTSTATUS tt_nt_release_semaphore_behind(HANDLE h, LONG n, LONG *prev) { return tt_nt_release_semaphore_any(h, n, prev); }
WINAPI TT_NOSP NTSTATUS tt_nt_release_semaphore(HANDLE h, LONG n, LONG *prev) { return BEHIND_ARRAYS(h) ? tt_nt_release_semaphore_behind(h, n, prev) : tt_nt_release_semaphore_any(h, n, prev); }

/* ------------------------------------------------------------------ waitable timers
 * One native timer thread per process serves all armed timers: a list sorted by due time (CLOCK_MONOTONIC
 * ns, the key copied to u.timer.ldue) under timer_lock, and a futex it sleeps on with an absolute deadline.
 * Lock order: object lock, page lock (shared timers), timer_lock. The list holds no reference: a timer whose
 * last reference goes away is unlinked by object_destroy (closing a periodic timer stops it, as on Windows);
 * the thread only takes a reference while a timer is still alive. An expiry fires only if the timer is still
 * armed and due (a re-arm or cancel that raced with it wins), signals the timer (handing it to waiters) and
 * queues the completion routine as an APC to the thread that armed it.
 * Named and inherited timers keep their state (tt_timer_state) in a shared page (shobj.cpp): every process
 * holding one has it on its own list (a set or cancel elsewhere reaches it through the relay, tt_timer_sync),
 * the first to see it due fires it under the page lock and the others find it fired, so a timer keeps running
 * after the process that set it ended, as Windows' kernel timers do. The setter's process queues the
 * completion routine (timer_apc) for the expiries of its set (fires), whoever fired it. CLOCK_MONOTONIC is one
 * clock for all processes. Unnamed timers stay process-local: no page, no extra cost.
 * Those that the timer thread is not needed for are not on the list: a process-local timer with a relative due time and no
 * completion routine, set while nobody waits for it. Its sock_ev_dirty says "look at it first": every wait, poll, query, set
 * and cancel calls timer_look, which makes a due one expire, and the thread that waits for it sleeps until the due time and
 * looks again. So a frame limiter's wait costs one wake-up and its set none (bug: three, two of them the timer thread's).
 * It goes on the list when a second waiter or a wait completion packet joins, or when another process gets it; one that is set
 * while somebody waits is on it from the start. */
static pthread_mutex_t timer_lock = PTHREAD_MUTEX_INITIALIZER;
/* Intrusive O(log N) binary min-heap of armed timers (u.timer.next stores the heap index when u.timer.listed). */
static tt_object **timer_heap;
static size_t timer_heap_n, timer_heap_cap;
static uint32_t timer_seq;
static bool timer_started;

static int64_t mono_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec; }
static void *timer_main(void *);

/* ---- wall-clock changes (audit2 9.13): absolute due times follow them, relative ones do not ----
 * Windows re-evaluates its absolute timers when the system time is set (NTP step, manual change, resume); a timer
 * set for 03:00 fires at 03:00 of the new clock. Here an absolute due time is kept as a FILETIME next to its
 * CLOCK_MONOTONIC deadline; a native thread, started with the first absolute timer of the process, sleeps in read()
 * on a CLOCK_REALTIME timerfd armed with TFD_TIMER_CANCEL_ON_SET, which a clock set cancels (ECANCELED): it then runs
 * the handlers (waitable timers here, threadpool timers), which re-convert their deadlines. Nothing on the wait
 * paths; no thread without absolute timers.
 * clock_skew: the test hook's simulated clock set (TitaniaTestClockStep), added to the wall clock timers read. */
static int64_t clock_skew_100ns;
uint64_t tt_timer_left_100ns(int64_t due)
{
    if (due <= 0) return 0 - (uint64_t)due;   /* (relative: no wall clock read, the frame limiters' path) */
    return tt_kuser_until_100ns((uint64_t)due - (uint64_t)__atomic_load_n(&clock_skew_100ns, __ATOMIC_RELAXED));
}
static pthread_mutex_t clock_lock = PTHREAD_MUTEX_INITIALIZER;
static void (*clock_handlers[4])(void);
static bool clock_started;
/* bumped before the handlers take their snapshots: a setter that converted an absolute due time before a set and
 * stored it after a handler's snapshot sees the change and converts again (tt_clock_set_seq) */
static uint32_t clock_set_seq;
uint32_t tt_clock_set_seq(void) { return __atomic_load_n(&clock_set_seq, __ATOMIC_SEQ_CST); }
static int clock_arm(int fd)
{
    /* a far-future expiry: only a clock set ends the read. 64-bit time_t: far beyond any clock (the kernel saturates
     * it; bug: 0x7FFFFFF0, which a clock past 2038 has passed, so every arm expired at once and this thread spun).
     * i386's 32-bit time_t: the last second it holds (its clock cannot read past it anyway; clock_main stops then) */
    struct itimerspec it = {};
    it.it_value.tv_sec = sizeof(time_t) == 8 ? (time_t)(INT64_MAX / 2) : (time_t)0x7FFFFFF0;
    return timerfd_settime(fd, TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET, &it, NULL);
}
static void clock_run_handlers(void)
{
    __atomic_add_fetch(&clock_set_seq, 1, __ATOMIC_SEQ_CST);
    void (*h[4])(void);
    pthread_mutex_lock(&clock_lock); memcpy(h, clock_handlers, sizeof h); pthread_mutex_unlock(&clock_lock);
    for (int i = 0; i < 4 && h[i]; i++) h[i]();
}
static void *clock_main(void *arg)
{
    pthread_setname_np(pthread_self(), "tt-clock");
    int fd = (int)(intptr_t)arg;
    for (;;) {
        uint64_t n;
        ssize_t r = read(fd, &n, sizeof n);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0 && errno != ECANCELED) return NULL;   /* (not seen: EBADF/EINVAL) */
        if (r > 0) {   /* expired: the clock is past the far expiry (i386 after 2038), re-arming would spin */
            fprintf(stderr, "titania: tt-clock: wall clock past the timerfd's range, absolute timers stop following clock sets\n");
            close(fd); return NULL;
        }
        clock_arm(fd);   /* first: a set while the handlers run cancels it again */
        if (r < 0) clock_run_handlers();
    }
}
/* fn re-converts its absolute due times (called on a native thread, no locks held); the first call starts the
 * watcher. Callers keep a flag of their own: this is for their first absolute timer only */
void tt_clock_watch(void (*fn)(void))
{
    pthread_mutex_lock(&clock_lock);
    int i = 0;
    while (i < 4 && clock_handlers[i] && clock_handlers[i] != fn) i++;
    if (i < 4) clock_handlers[i] = fn;
    else fprintf(stderr, "titania: tt_clock_watch: no room for a 5th clock-set handler\n");   /* (2 callers) */
    if (!clock_started) {
        int fd = timerfd_create(CLOCK_REALTIME, TFD_CLOEXEC);
        if (fd >= 0 && clock_arm(fd) == 0) {
            pthread_t th; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
            pthread_attr_setstacksize(&a, 64 << 10);
            if (pthread_create(&th, &a, clock_main, (void *)(intptr_t)fd) == 0) clock_started = true;
            pthread_attr_destroy(&a);
        }
        if (!clock_started && fd >= 0) close(fd);
    }
    pthread_mutex_unlock(&clock_lock);
}
/* test hook (TITANIA_TEST_HOOKS=1, tests/sync.c): the timers' wall clock jumps by step (100 ns) and the handlers run
 * as after a real clock set (which needs CAP_SYS_TIME); returns the total skew, -1 without the hook */
static WINAPI LONGLONG tt_TitaniaTestClockStep(LONGLONG step)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return -1;
    LONGLONG t = __atomic_add_fetch(&clock_skew_100ns, step, __ATOMIC_RELAXED);
    clock_run_handlers();
    return t;
}

/* timer_lock held */
static inline size_t timer_heap_idx(const tt_object *o) { return (size_t)(uintptr_t)o->u.timer.next; }
static inline void timer_heap_set_idx(tt_object *o, size_t idx) { o->u.timer.next = (tt_object *)(uintptr_t)idx; }
static inline void timer_heap_swap(size_t i, size_t j)
{
    tt_object *a = timer_heap[i], *b = timer_heap[j];
    timer_heap[i] = b; timer_heap[j] = a;
    timer_heap_set_idx(b, i); timer_heap_set_idx(a, j);
}
static void timer_heap_sift_up(size_t i)
{
    while (i > 0) {
        size_t p = (i - 1) >> 1;
        if (timer_heap[p]->u.timer.ldue <= timer_heap[i]->u.timer.ldue) break;
        timer_heap_swap(i, p);
        i = p;
    }
}
static void timer_heap_sift_down(size_t i)
{
    for (;;) {
        size_t l = (i << 1) + 1, r = l + 1, s = i;
        if (l < timer_heap_n && timer_heap[l]->u.timer.ldue < timer_heap[s]->u.timer.ldue) s = l;
        if (r < timer_heap_n && timer_heap[r]->u.timer.ldue < timer_heap[s]->u.timer.ldue) s = r;
        if (s == i) break;
        timer_heap_swap(i, s);
        i = s;
    }
}
static void timer_unlink_locked(tt_object *o)
{
    if (!o->u.timer.listed) return;
    size_t idx = timer_heap_idx(o);
    size_t last = --timer_heap_n;
    if (idx != last) {
        timer_heap[idx] = timer_heap[last];
        timer_heap_set_idx(timer_heap[idx], idx);
    }
    o->u.timer.next = NULL;
    if (idx < timer_heap_n) {
        timer_heap_sift_up(idx);
        timer_heap_sift_down(idx);
    }
    __atomic_store_n(&o->u.timer.listed, false, __ATOMIC_RELEASE);
}
static __thread bool on_timer_thread;
static void timer_wake_locked(void)
{
    if (!on_timer_thread) {
        __atomic_add_fetch(&timer_seq, 1, __ATOMIC_RELEASE);
        syscall(SYS_futex, &timer_seq, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    }
}
/* A thread that cannot be made is tried again at the next arming of any timer (bug: it was taken for started, and no timer of
 * the process signalled any more) */
static void timer_start_locked(void)
{
    pthread_t th; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 128 << 10);
    timer_started = !pthread_create(&th, &a, timer_main, NULL);
    pthread_attr_destroy(&a);
}
static void timer_insert_locked(tt_object *o)
{
    if (timer_heap_n == timer_heap_cap) {
        if (timer_heap_cap > SIZE_MAX / 2) return;
        size_t ncap = timer_heap_cap ? timer_heap_cap * 2 : 64;
        size_t bytes = 0;
        if (!tt::checked_mul(ncap, sizeof *timer_heap, &bytes)) return;
        tt_object **nh = (tt_object **)realloc(timer_heap, bytes);
        if (!nh) return;
        timer_heap = nh;
        timer_heap_cap = ncap;
    }
    int64_t old_root = timer_heap_n ? timer_heap[0]->u.timer.ldue : INT64_MAX;
    size_t idx = timer_heap_n++;
    timer_heap[idx] = o;
    timer_heap_set_idx(o, idx);
    __atomic_store_n(&o->u.timer.listed, true, __ATOMIC_RELEASE);
    timer_heap_sift_up(idx);
    if (timer_heap[0]->u.timer.ldue < old_root) timer_wake_locked();
}
/* object (and page) locked: put o on this process's heap for its state's due time, or take it off */
static void timer_sched_locked(tt_object *o)
{
    tt_timer_state *s = tt_tms(o);
    const bool looked_at = s->armed && !o->sh && !s->due_ft && !o->u.timer.apc && !o->wait_head;   /* (above: not on the list) */
    __atomic_store_n(&o->sock_ev_dirty, looked_at, __ATOMIC_RELEASE);
    if ((!s->armed || looked_at) && !__atomic_load_n(&o->u.timer.listed, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&timer_lock);
    if (s->armed && !looked_at && !timer_started) timer_start_locked();
    if (!s->armed || looked_at) timer_unlink_locked(o);
    else if (!o->u.timer.listed) {
        o->u.timer.ldue = s->due;
        timer_insert_locked(o);
    } else if (o->u.timer.ldue != s->due) {
        int64_t old_root = timer_heap[0]->u.timer.ldue;
        o->u.timer.ldue = s->due;
        size_t idx = timer_heap_idx(o);
        timer_heap_sift_up(idx);
        timer_heap_sift_down(timer_heap_idx(o));
        if (timer_heap[0]->u.timer.ldue < old_root) timer_wake_locked();
    }
    pthread_mutex_unlock(&timer_lock);
}
static size_t g_apc_timer_count;   /* atomic count of timers with non-null apc_thread */
static inline void timer_set_apc_thread_locked(tt_object *o, tt_thread *th)
{
    tt_thread *old = o->u.timer.apc_thread;
    __atomic_store_n(&o->u.timer.apc_thread, th, __ATOMIC_RELEASE);
    if (!old && th) __atomic_add_fetch(&g_apc_timer_count, 1, __ATOMIC_SEQ_CST);
    else if (old && !th) __atomic_sub_fetch(&g_apc_timer_count, 1, __ATOMIC_SEQ_CST);
}
/* object locked: no completion routine any more, also not one that is due and has not run */
static void timer_apc_drop_locked(tt_object *o)
{
    timer_apc *k = (timer_apc *)o->u.timer.apc;
    if (!k) return;
    timer_apc_dequeue(k);
    free(k);
    o->u.timer.apc = NULL;
}
void tt_timer_destroy(tt_object *o)   /* object_destroy: refs are 0 */
{
    timer_set_apc_thread_locked(o, NULL);
    if (__atomic_load_n(&o->u.timer.listed, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&timer_lock);
        timer_unlink_locked(o);
        pthread_mutex_unlock(&timer_lock);
    }
    timer_apc *k = (timer_apc *)o->u.timer.apc;
    if (!k) return;
    if (tt_thread *t = __atomic_load_n(&k->on, __ATOMIC_ACQUIRE)) {
        apc_lock(t);
        k->orphan = k->on != NULL;
        bool queued = k->orphan;
        apc_unlock(t);
        if (queued) return;   /* a due routine still runs */
    }
    free(k);
}

/* object (and page) locked: an expiry of this process's set (another process may have fired it) queues the completion
 * routine, unless it is queued already. The thread to wake (apc_wake_thread) once the locks are gone, or NULL */
static tt_thread *timer_apc_fire_locked(tt_object *o)
{
    tt_timer_state *s = tt_tms(o);
    timer_apc *k = (timer_apc *)o->u.timer.apc;
    if (!k || s->gen != o->u.timer.apc_gen || s->fires == o->u.timer.fires_seen) return NULL;
    o->u.timer.fires_seen = s->fires;
    tt_thread *t = o->u.timer.apc_thread;
    if (!t || __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) || __atomic_load_n(&k->on, __ATOMIC_ACQUIRE)) return NULL;
    k->call.ft = tt_kuser_system_time();   /* (bug: the exact time, which the program reads up to a tick later) */
    k->on = t;
    if (apc_append(t, &t->apcs, k)) return t;
    k->on = NULL;
    return NULL;
}
/* the wall clock was set (tt_clock_watch): every listed absolute timer's deadline from its FILETIME again. Shared
 * ones: each holder's watcher re-converts (to the same instant), the others are told by the notify */
static void timer_clock_set(void)
{
    pthread_mutex_lock(&timer_lock);
    size_t n = 0, cap = timer_heap_n;
    tt_object **v = cap ? (tt_object **)malloc(cap * sizeof *v) : NULL;
    for (size_t i = 0; i < timer_heap_n && v; i++) {
        tt_object *o = timer_heap[i];
        int r = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
        while (r > 0 && !__atomic_compare_exchange_n(&o->refs, &r, r + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
        if (r > 0) v[n++] = o;
    }
    pthread_mutex_unlock(&timer_lock);
    for (size_t i = 0; i < n; i++) {
        tt_object *o = v[i];
        tt_obj_lock(o); tt_shobj_lock(o);
        tt_timer_state *s = tt_tms(o);
        bool moved = false;
        if (s->armed && s->due_ft) {
            int64_t due = tt_due_mono_ns(tt_timer_left_100ns(s->due_ft), mono_ns());
            if (due != s->due) { s->due = due; moved = true; timer_sched_locked(o); }
        }
        tt_shobj_unlock(o);
        if (moved) tt_shobj_notify(o);
        tt_obj_unlock(o);
        tt_object_release(o);
    }
    free(v);
}
static bool timer_watching;
static void timer_clock_watch(void)
{
    if (__atomic_load_n(&timer_watching, __ATOMIC_ACQUIRE)) return;
    tt_clock_watch(timer_clock_set);
    __atomic_store_n(&timer_watching, true, __ATOMIC_RELEASE);
}
/* a shared timer changed in another process (the relay, tt_obj_wake) or arrived here (shobj.cpp): follow it */
void tt_timer_sync(tt_object *o)
{
    tt_obj_lock(o); tt_shobj_lock(o);
    timer_sched_locked(o);
    bool absolute = tt_tms(o)->armed && tt_tms(o)->due_ft;
    if (timer_apc *k = (timer_apc *)o->u.timer.apc; k && tt_tms(o)->gen != o->u.timer.apc_gen) timer_apc_dequeue(k);   /* set or cancelled there */
    tt_thread *th = timer_apc_fire_locked(o);
    tt_shobj_unlock(o); tt_obj_unlock(o);
    if (absolute) timer_clock_watch();   /* set absolute in another process: this one follows clock sets too */
    if (th) apc_wake_thread(th);
}

/* object (and page) locked: ExTimerRundown. A timer whose completion routine targets a thread that ended is
 * cancelled (an event-style timer, without a routine, runs on). true: it was, other processes must follow */
static bool timer_ran_down_locked(tt_object *o)
{
    tt_thread *t = o->u.timer.apc_thread;
    if (!t || !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return false;
    tt_timer_state *s = tt_tms(o);
    timer_set_apc_thread_locked(o, NULL); timer_apc_drop_locked(o);
    if (s->gen != o->u.timer.apc_gen || !s->armed) return false;   /* set again since (maybe elsewhere): not its timer */
    __atomic_store_n(&s->armed, false, __ATOMIC_RELEASE);
    s->gen++;
    timer_sched_locked(o);
    return true;
}
/* t ended (tt_thread_finished), or the process exits (NULL, ExitProcess): cancel the armed timers whose
 * completion routine targets it (all with one, for NULL); a shared one stops in every process */
void tt_timer_rundown(tt_thread *t)
{
    if (!__atomic_load_n(&g_apc_timer_count, __ATOMIC_ACQUIRE)) return;
    for (;;) {
        tt_object *v[32]; int n = 0;
        pthread_mutex_lock(&timer_lock);
        for (size_t i = 0; i < timer_heap_n && n < 32; i++) {
            tt_object *o = timer_heap[i];
            tt_thread *at = __atomic_load_n(&o->u.timer.apc_thread, __ATOMIC_RELAXED);
            if (!at || (t && at != t)) continue;
            int r = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
            while (r > 0 && !__atomic_compare_exchange_n(&o->refs, &r, r + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            if (r > 0) v[n++] = o;
        }
        pthread_mutex_unlock(&timer_lock);
        if (!n) return;
        for (int i = 0; i < n; i++) {
            tt_object *o = v[i];
            tt_obj_lock(o); tt_shobj_lock(o);
            bool changed = false;
            tt_thread *at = o->u.timer.apc_thread;
            if (at && (!t || at == t)) {
                tt_timer_state *s = tt_tms(o);
                timer_set_apc_thread_locked(o, NULL); timer_apc_drop_locked(o);
                if (s->gen == o->u.timer.apc_gen && s->armed) { __atomic_store_n(&s->armed, false, __ATOMIC_RELEASE); s->gen++; changed = true; }
                timer_sched_locked(o);
            }
            tt_shobj_unlock(o);
            if (changed) tt_shobj_notify(o);
            tt_obj_unlock(o);
            tt_object_release(o);
        }
        if (n < 32) return;   /* else more may match (those taken no longer do) */
    }
}

static int64_t timer_period_ns(tt_object *o)
{
    int64_t t2_pns = o->sh ? o->sh->p->tm_period_ns : o->u.timer.period_ns;
    int32_t ms = tt_tms(o)->period;
    return t2_pns > 0 ? t2_pns : ms > 0 ? (int64_t)ms * 1000000 : 0;
}
/* object (and page) locked, armed and due: it expires */
static void timer_expire_locked(tt_object *o, int64_t now)
{
    tt_timer_state *s = tt_tms(o);
    __atomic_store_n(&s->signaled, true, __ATOMIC_RELEASE);
    s->fires++;
    int64_t pns = timer_period_ns(o);
    if (pns > 0) {   /* drift-free: from the previous due time */
        s->due = s->due > INT64_MAX - pns ? INT64_MAX : s->due + pns;
        /* relative from now on: Windows re-inserts a periodic timer with a relative interval, only its
         * first expiry follows a clock set (bug: due_ft advanced by the period, so a clock set back by
         * an hour stalled a running 16 ms timer for that hour) */
        s->due_ft = 0;
        /* late by a period or more (load, a stopped process): one period after this expiry, as
         * Windows re-queues it. Bug: due = now, which every holder (this one too) saw due at
         * once again: a burst of back-to-back expiries */
        if (s->due <= now) s->due = now > INT64_MAX - pns ? INT64_MAX : now + pns;
    } else __atomic_store_n(&s->armed, false, __ATOMIC_RELEASE);
}
/* A timer that is not on the list (sock_ev_dirty): makes it expire when it is due. When it is due next; INT64_MAX: it does not
 * run, or from now on the timer thread watches it */
static __attribute__((noinline)) int64_t timer_look_sysv(tt_object *o, uint32_t stops)
{
    if (!__atomic_load_n(&o->sock_ev_dirty, __ATOMIC_ACQUIRE)) return INT64_MAX;
    int64_t next = INT64_MAX;
    bool expired = false;
    tt_obj_lock(o); tt_shobj_lock(o);
    if (o->sock_ev_dirty) {   /* (so it is armed, or another process has it now) */
        tt_timer_state *s = tt_tms(o);
        int64_t now = mono_ns();
        if (s->armed && s->due <= now) {
            /* nobody looked for some periods: on Windows it expired at each of them, so the next one is on the same beat */
            int64_t pns = timer_period_ns(o), missed = pns > 0 ? (now - s->due) / pns : 0;
            s->due += missed * pns;
            timer_expire_locked(o, now);
            expired = true;
            /* (suspended in its wait meanwhile: that looks at all its objects next and takes the lowest index) */
            if (tt_stops == stops || o->wait_head != o->wait_tail) tt_obj_wake_locked(o);
            /* the first one was for a waiter (a busy one), the others are still to be had. Not when this thread was suspended in its wait
             * meanwhile: nobody took the first one, so they are one signal (a stop cannot come under the lock) */
            if (missed && !s->signaled && tt_stops == stops) {
                __atomic_store_n(&s->signaled, true, __ATOMIC_RELEASE);
                tt_obj_wake_locked(o);
            }
        }
        if (!s->armed || o->sh || o->wait_head != o->wait_tail) timer_sched_locked(o);
        else next = s->due;
    }
    tt_shobj_unlock(o);
    if (expired) tt_shobj_notify(o);
    tt_obj_unlock(o);
    return next;
}
static WINAPI __attribute__((noinline)) int64_t timer_look(tt_object *o, uint32_t stops) { return timer_look_sysv(o, stops); }
void tt_timer_look(tt_object *o) { timer_look_sysv(o); }

static void *timer_main(void *)
{
    on_timer_thread = true;
    pthread_setname_np(pthread_self(), "tt-timers");
    /* waitable timers are high resolution (frame limiters pace on them): without this the kernel's
     * default 50 us timer slack makes every expiry late by about that much (a 280 Hz limiter
     * reached 274 fps) */
    prctl(PR_SET_TIMERSLACK, 1000UL, 0, 0, 0);
    /* test knob: TITANIA_TEST_TIMER_LAG_MS=N makes this thread N ms late for the first expiry it serves (a loaded
     * or stopped process; tests/shared.c) */
    char *lag_env = tt_env_get("TITANIA_TEST_TIMER_LAG_MS");   /* (the Windows environment: a test sets it for a child) */
    int lag_ms = lag_env ? atoi(lag_env) : 0;
    free(lag_env);
    for (;;) {
        tt_object *fire[32]; int n = 0;
        pthread_mutex_lock(&timer_lock);
        if (__builtin_expect(lag_ms > 0, 0) && timer_heap_n && timer_heap[0]->u.timer.ldue <= mono_ns()) {
            pthread_mutex_unlock(&timer_lock);
            usleep((useconds_t)lag_ms * 1000); lag_ms = 0;
            continue;
        }
        int64_t now = mono_ns();
        while (timer_heap_n && timer_heap[0]->u.timer.ldue <= now && n < 32) {
            tt_object *o = timer_heap[0];
            int r = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
            while (r > 0 && !__atomic_compare_exchange_n(&o->refs, &r, r + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            if (r > 0) fire[n++] = o;
            timer_unlink_locked(o);
        }
        int64_t next = timer_heap_n ? timer_heap[0]->u.timer.ldue : -1;
        uint32_t seq = __atomic_load_n(&timer_seq, __ATOMIC_ACQUIRE);
        pthread_mutex_unlock(&timer_lock);
        for (int i = 0; i < n; i++) {
            tt_object *o = fire[i];
            bool fired = false, expired = false;
            tt_obj_lock(o); tt_shobj_lock(o);
            tt_timer_state *s = tt_tms(o);
            if (timer_ran_down_locked(o)) fired = true;   /* (notify) its APC thread ended while it was off the list */
            else if (uint64_t left = s->armed && s->due <= now && s->due_ft ? tt_timer_left_100ns(s->due_ft) : 0) {
                /* absolute, and the program does not read that time yet: the next tick; or the wall clock was set back while
                 * this timer was off the list, where timer_clock_set did not see it. (Other processes' lists follow when
                 * they get here: the due time is in the shared state) */
                s->due = tt_due_mono_ns(left, mono_ns());
            }
            else if (s->armed && s->due <= now) {   /* not re-armed, cancelled or fired elsewhere meanwhile */
                timer_expire_locked(o, now);
                fired = true;
                expired = true;
            }
            timer_sched_locked(o);   /* periodic, or moved by another process */
            /* Link the timer APC before waking waiters so WaitForSingleObject(Ex)+SleepEx(0,TRUE) never misses it. */
            tt_thread *apc_thread = timer_apc_fire_locked(o);
            if (expired) tt_obj_wake_locked(o);
            tt_shobj_unlock(o);
            if (fired) tt_shobj_notify(o);
            tt_obj_unlock(o);
            if (apc_thread) apc_wake_thread(apc_thread);
            tt_object_release(o);
        }
        if (n > 0) continue;   /* recompute next/seq after firing or re-queuing timers */
        /* INT64_MAX: due never (a "forever" due time). A far one is slept for a day at a time: its deadline's seconds
         * must fit i386's time_t (bug, audit2 9.10: they wrapped) */
        if (next < 0 || next == INT64_MAX) { syscall(SYS_futex, &timer_seq, FUTEX_WAIT_PRIVATE, seq, NULL, NULL, 0); continue; }
        if (next - now > TT_DUE_MAX_SLEEP_NS) next = now + TT_DUE_MAX_SLEEP_NS;
        struct timespec abs = { (time_t)(next / 1000000000), (long)(next % 1000000000) };
        syscall(SYS_futex, &timer_seq, FUTEX_WAIT_BITSET_PRIVATE, seq, &abs, NULL, FUTEX_BITSET_MATCH_ANY);
    }
    return NULL;
}

/* Named timers live in the shared namespace with events, mutexes and semaphores (create_named): a name another
 * type holds fails with ERROR_INVALID_HANDLE, an existing timer is opened with ERROR_ALREADY_EXISTS */
static HANDLE create_timer_w(void *sa, BOOL manual, LPCWSTR name, DWORD access)
{
    char *n = name ? tt_w2u(name, -1) : NULL;
    if (name && !n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    tt_object *o = tt_object_new(TT_OBJ_TIMER);
    if (!o) { free(n); tt_set_last_nt_error((NTSTATUS)0xC0000017); return NULL; }   /* STATUS_NO_MEMORY */
    o->u.timer.st.manual = manual != 0;
    HANDLE h = create_named(o, n, TT_OBJ_TIMER, sa, timer_rights(access), access);
    free(n);
    return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_CreateWaitableTimerW(void *sa, BOOL manual, LPCWSTR name)
{
    HANDLE h = create_timer_w(sa, manual, name, 0x001F0003u);
    TRACE_OBJ("CreateWaitableTimerW", name, 0, h, true);
    return h;
}
static HANDLE open_timer(DWORD access, BOOL inherit, LPCWSTR name)
{
    if (!name) { tt_set_last_nt_error((NTSTATUS)0xC000000D); return NULL; }
    if (!*name) { tt_set_last_nt_error((NTSTATUS)0xC0000024); return NULL; }
    char *n = tt_w2u(name, -1);
    if (!n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = open_named(n, TT_OBJ_TIMER, inherit, timer_rights(access), access);
    free(n);
    return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_OpenWaitableTimerW(DWORD access, BOOL inherit, LPCWSTR name)
{ HANDLE h = open_timer(access, inherit, name); TRACE_OBJ("OpenWaitableTimerW", name, access, h, false); return h; }
static __attribute__((noinline)) WINAPI bool peek_timer_name_a(LPCSTR name, WCHAR **out)
{
    *out = NULL;
    if (!name) return true;
    std::string snap;
    bool oom = false;
    if (!tt_peek_guest_astr(name, snap, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return false;
    }
    WCHAR *w = tt_acp2w(snap.c_str(), -1);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    *out = w;
    return true;
}
static TT_TRACE_NI WINAPI HANDLE tt_OpenWaitableTimerA(DWORD access, BOOL inherit, LPCSTR name)
{
    WCHAR *w = NULL;
    if (!peek_timer_name_a(name, &w)) return NULL;
    HANDLE h = open_timer(access, inherit, w); free(w);
    TRACE_OBJA("OpenWaitableTimerA", name, access, h, false);
    return h;
}
static HANDLE timer2_create(void *sa, bool manual, LPCWSTR name, DWORD access, bool high_res);
/* CREATE_WAITABLE_TIMER_MANUAL_RESET 1, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 2 (Win10/11 creates an IRTimer) */
static TT_TRACE_NI WINAPI HANDLE tt_CreateWaitableTimerExW(void *sa, LPCWSTR name, DWORD flags, DWORD access)
{
    HANDLE h = NULL;
    if (flags & ~3u) tt_set_last_error(ERROR_INVALID_PARAMETER);
    else if (flags & 2u) h = timer2_create(sa, (flags & 1u) != 0, name, access, true);
    else h = create_timer_w(sa, flags & 1, name, access);
    TRACE_OBJ("CreateWaitableTimerExW", name, access, h, true);
    return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_CreateWaitableTimerA(void *sa, BOOL manual, LPCSTR name)
{
    WCHAR *w = NULL;
    if (!peek_timer_name_a(name, &w)) return NULL;
    HANDLE h = create_timer_w(sa, manual, w, 0x001F0003u); free(w);
    TRACE_OBJA("CreateWaitableTimerA", name, 0, h, true);
    return h;
}
static __attribute__((noinline)) WINAPI HANDLE create_timer_ex_a_slow(void *sa, LPCSTR name, DWORD flags, DWORD access)
{
    WCHAR *w = NULL;
    if (!peek_timer_name_a(name, &w)) return NULL;
    HANDLE h = (flags & 2u) ? timer2_create(sa, (flags & 1u) != 0, w, access, true) : create_timer_w(sa, flags & 1, w, access);
    free(w);
    TRACE_OBJA("CreateWaitableTimerExA", name, access, h, true);
    return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_CreateWaitableTimerExA(void *sa, LPCSTR name, DWORD flags, DWORD access)
{
    if (flags & ~3u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    return create_timer_ex_a_slow(sa, name, flags, access);
}

/* due: 100 ns units, negative = relative, positive = absolute UTC FILETIME; period in ms */
static WINAPI __attribute__((noinline)) void timer_sched_ms(tt_object *o) { timer_sched_locked(o); }
static WINAPI __attribute__((noinline, cold)) void timer_clock_watch_ms(void) { timer_clock_watch(); }
static WINAPI __attribute__((noinline, cold)) uint64_t timer_abs_left_ms(int64_t v) { return tt_timer_left_100ns(v); }
static WINAPI __attribute__((noinline, cold)) bool timer_apc_setup_ms(tt_object *o, void *cb, void *arg)
{
    if (!cb) {
        timer_apc_drop_locked(o);
        return true;
    }
    timer_apc *k = (timer_apc *)o->u.timer.apc;
    if (k) timer_apc_dequeue(k);
    else if (!(k = (timer_apc *)calloc(1, sizeof *k))) return false;
    k->fn = timer_apc_run;
    k->call.fn = (void (WINAPI *)(void *, DWORD, DWORD))cb;
    k->call.arg = arg;
    o->u.timer.apc = k;
    return true;
}
static WINAPI __attribute__((noinline, cold)) void timer_apc_thread_ms(tt_object *o, void *cb)
{
    if (cb) tt_thread_pin(tt_current());   /* the timer's APC goes to it for as long as the timer lives */
    timer_set_apc_thread_locked(o, cb ? tt_current() : NULL);
}
static WINAPI __attribute__((noinline, cold)) void timer_due_recheck_ms(tt_object *o, int64_t due_ft)
{
    tt_timer_state *s = tt_tms(o);
    s->due = tt_due_mono_ns(tt_timer_left_100ns(due_ft), mono_ns());
    timer_sched_locked(o);
}
static WINAPI __attribute__((noinline)) void set_timer_shared_locked_ms(
    tt_object *o, int64_t when, int64_t due_ft, LONG period, void *cb, uint32_t seq)
{
    tt_shobj_lock(o);
    tt_timer_state *s = tt_tms(o);
    __atomic_store_n(&s->armed, true, __ATOMIC_RELEASE);
    __atomic_store_n(&s->signaled, false, __ATOMIC_RELEASE);
    s->gen++;
    s->due = when;
    s->due_ft = due_ft;
    s->period = period;
    o->u.timer.period_ns = 0;
    o->sh->p->tm_period_ns = 0;
    o->u.timer.apc_gen = s->gen; o->u.timer.fires_seen = s->fires;
    if (__builtin_expect(cb != NULL || o->u.timer.apc_thread != NULL, 0)) {
        if (cb) tt_thread_pin(tt_current());
        timer_set_apc_thread_locked(o, cb ? tt_current() : NULL);
    }
    timer_sched_locked(o);
    if (__builtin_expect(due_ft != 0 && __atomic_load_n(&clock_set_seq, __ATOMIC_SEQ_CST) != seq, 0)) {
        s->due = tt_due_mono_ns(tt_timer_left_100ns(due_ft), mono_ns());
        timer_sched_locked(o);
    }
    tt_shobj_unlock(o);
    tt_shobj_notify(o);
    ounlock(o);
}
static WINAPI TT_NOSP BOOL set_waitable_timer_impl(HANDLE h, const LONGLONG *due, LONG period, void *cb, void *arg, BOOL resume, bool has_wc)
{
    DWORD rights = 0;
    tt_object *o = tt_handle_get_ms(h, TT_OBJ_TIMER, &rights);
    if (__builtin_expect(!o, 0)) return ms_bool_fail_nt((NTSTATUS)0xC0000008);
    if (__builtin_expect(rights && !(rights & 0x2u /* TIMER_MODIFY_STATE */), 0)) {
        oref_drop(o);
        return ms_bool_fail_nt((NTSTATUS)0xC0000022);
    }
    if (__builtin_expect(!due || period < 0, 0)) {
        oref_drop(o);
        return ms_bool_fail_nt((NTSTATUS)0xC000000D);
    }
    /* Win11 26100: high-res IRTimer rejects APC completion routines and resume/wake contexts. */
    if (__builtin_expect(o->u.timer.is_ir_timer && (cb || resume || has_wc), 0)) {
        oref_drop(o);
        return ms_bool_fail_nt((NTSTATUS)0xC000000D);
    }
    /* saturating (bug, audit2 9.10: `now + (-*due) * 100` negated INT64_MIN and wrapped for due times past ~29 years
     * or a FILETIME past ~2630, so "never" fired at once); INT64_MAX: never due */
    uint32_t seq = __atomic_load_n(&clock_set_seq, __ATOMIC_SEQ_CST);
    struct timespec ts;
    ms_now(&ts);
    int64_t now = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    const LONGLONG v = *due;
    const uint64_t left = __builtin_expect(v <= 0, 1) ? (0 - (uint64_t)v) : timer_abs_left_ms(v);
    int64_t when = tt_due_mono_ns(left, now);
    /* a future absolute one: remembered as a FILETIME, a wall-clock set moves it. 0 and past ones are due now, as
     * relative ones (bug: 0 counted as absolute, so a "now, then every 16 ms" timer followed clock sets) */
    int64_t due_ft = v > 0 && left ? v : 0;
    if (__builtin_expect(due_ft != 0, 0)) timer_clock_watch_ms();
    if (__builtin_expect(__atomic_load_n(&o->sock_ev_dirty, __ATOMIC_ACQUIRE), 0)) timer_look(o);   /* due already: whoever waits for it has its expiry, though it is set again now */
    olock(o);
    if (__builtin_expect(cb != NULL || o->u.timer.apc != NULL, 0)) {
        if (!timer_apc_setup_ms(o, cb, arg)) {
            ounlock(o);
            oref_drop(o);
            return ms_bool_fail_nt((NTSTATUS)0xC0000017);
        }
    }
    if (__builtin_expect(o->sh != NULL, 0)) {
        set_timer_shared_locked_ms(o, when, due_ft, period, cb, seq);
    } else {
        tt_timer_state *s = &o->u.timer.st;
        __atomic_store_n(&s->armed, true, __ATOMIC_RELEASE);
        __atomic_store_n(&s->signaled, false, __ATOMIC_RELEASE);   /* setting a timer resets it */
        s->gen++;
        s->due = when;
        s->due_ft = due_ft;
        s->period = period;
        o->u.timer.period_ns = 0;
        o->u.timer.apc_gen = s->gen; o->u.timer.fires_seen = s->fires;
        if (__builtin_expect(cb != NULL || o->u.timer.apc_thread != NULL, 0)) timer_apc_thread_ms(o, cb);
        timer_sched_ms(o);
        if (__builtin_expect(due_ft != 0 && __atomic_load_n(&clock_set_seq, __ATOMIC_SEQ_CST) != seq, 0))
            timer_due_recheck_ms(o, due_ft);
        ounlock(o);
    }
    oref_drop(o);
    tt_set_last_error(resume ? ERROR_NOT_SUPPORTED : 0);   /* Windows reports ERROR_SUCCESS; no wake from suspend: still TRUE */
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_SetWaitableTimer(HANDLE h, const LONGLONG *due, LONG period, void *cb, void *arg, BOOL resume)
{ return set_waitable_timer_impl(h, due, period, cb, arg, resume, false); }
static WINAPI TT_NOSP BOOL tt_SetWaitableTimerEx(HANDLE h, const LONGLONG *due, LONG period, void *cb, void *arg, void *wc, ULONG delay)
{
    (void)delay;
    if (__builtin_expect(wc != NULL, 0)) {
        NTSTATUS pst = 0;
        struct { ULONG ver; DWORD fl; } hdr = {};
        if (!tt_probe_read_val((const decltype(hdr) *)wc, &hdr, &pst)) return ms_bool_fail_nt(pst);
        /* POWER_REQUEST_CONTEXT_VERSION == 0; valid flags are SIMPLE_STRING (1) or DETAILED_STRING (2). */
        if (hdr.ver != 0 || (hdr.fl != 1u && hdr.fl != 2u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    return set_waitable_timer_impl(h, due, period, cb, arg, FALSE, wc != NULL);
}
/* disarms it and takes back a due routine that has not run; the signaled state stays as it is. The state NtCancelTimer
 * reports: signaled, but not for a running periodic timer with a routine, whatever it had expired (sweep114
 * timer.NtSetTimer.periodic5_cancel_after100; without one sweep157 timer.NtCancelTimer.*.periodic.fired) */
static WINAPI __attribute__((noinline, cold)) void timer_sched_unlink_ms(tt_object *o) { timer_sched_locked(o); }
static WINAPI __attribute__((noinline, cold)) void timer_apc_dequeue_ms(timer_apc *k) { timer_apc_dequeue(k); }
static WINAPI __attribute__((noinline)) bool timer_cancel_shared_locked_ms(tt_object *o)
{
    tt_shobj_lock(o);
    tt_timer_state *s = tt_tms(o);
    bool state = s->signaled && !(s->armed && s->period > 0 && o->u.timer.apc);
    __atomic_store_n(&s->armed, false, __ATOMIC_RELEASE);
    s->gen++;
    __atomic_store_n(&o->sock_ev_dirty, false, __ATOMIC_RELEASE);
    if (__builtin_expect(__atomic_load_n(&o->u.timer.listed, __ATOMIC_ACQUIRE), 0)) timer_sched_locked(o);
    if (__builtin_expect(o->u.timer.apc != NULL, 0)) timer_apc_dequeue((timer_apc *)o->u.timer.apc);
    tt_shobj_unlock(o);
    tt_shobj_notify(o);
    ounlock(o);
    return state;
}
static WINAPI TT_NOSP bool timer_cancel_ms(tt_object *o)
{
    if (__builtin_expect(__atomic_load_n(&o->sock_ev_dirty, __ATOMIC_ACQUIRE), 0)) timer_look(o);
    olock(o);
    if (__builtin_expect(o->sh != NULL, 0)) return timer_cancel_shared_locked_ms(o);
    tt_timer_state *s = &o->u.timer.st;
    bool state = s->signaled && !(s->armed && s->period > 0 && o->u.timer.apc);
    __atomic_store_n(&s->armed, false, __ATOMIC_RELEASE);
    s->gen++;
    __atomic_store_n(&o->sock_ev_dirty, false, __ATOMIC_RELEASE);
    if (__builtin_expect(__atomic_load_n(&o->u.timer.listed, __ATOMIC_ACQUIRE), 0)) timer_sched_unlink_ms(o);
    if (__builtin_expect(o->u.timer.apc != NULL, 0)) timer_apc_dequeue_ms((timer_apc *)o->u.timer.apc);
    ounlock(o);
    return state;
}
WINAPI TT_NOSP bool tt_timer_cancel(tt_object *o) { return timer_cancel_ms(o); }
static WINAPI TT_NOSP BOOL tt_CancelWaitableTimer(HANDLE h)
{
    DWORD rights = 0;
    tt_object *o = tt_handle_get_ms(h, TT_OBJ_TIMER, &rights);
    if (__builtin_expect(!o, 0)) return ms_bool_fail_nt((NTSTATUS)0xC0000008);
    if (__builtin_expect(rights && !(rights & 0x2u /* TIMER_MODIFY_STATE */), 0)) {
        oref_drop(o);
        return ms_bool_fail_nt((NTSTATUS)0xC0000022);
    }
    timer_cancel_ms(o);
    oref_drop(o);
    return TRUE;
}

/* ---- Timer2 / IRTimer helpers (ntdll_obj.cpp) ---- */
static HANDLE timer2_create(void *sa, bool manual, LPCWSTR name, DWORD access, bool high_res)
{
    if (high_res && name && *name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    char *n = name ? tt_w2u(name, -1) : NULL;
    if (name && !n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    tt_object *o = tt_object_new(TT_OBJ_TIMER);
    if (!o) { free(n); tt_set_last_nt_error((NTSTATUS)0xC0000017); return NULL; }   /* STATUS_NO_MEMORY */
    o->u.timer.st.manual = manual;
    o->u.timer.st.pad_ = high_res;   /* made with CREATE_WAITABLE_TIMER_HIGH_RESOLUTION: tt_timer_no_nt */
    o->u.timer.is_ir_timer = true;
    HANDLE h = create_named(o, n, TT_OBJ_TIMER, sa, timer_rights(access), access);
    free(n);
    return h;
}
HANDLE tt_timer2_create(void *sa, bool manual, LPCWSTR name, DWORD access) { return timer2_create(sa, manual, name, access, false); }
/* what NtSetTimer and NtCancelTimer say to an IRTimer: C000000D to a high-resolution one (q1440.timer.CreateWaitableTimerExW_
 * high_resolution.*); the kinds that only NtCreateTimer2 and NtCreateIRTimer make are not recorded */
NTSTATUS tt_timer_no_nt(tt_object *o) { return tt_tms(o)->pad_ ? (NTSTATUS)0xC000000D : (NTSTATUS)0xC0000024; }
void tt_timer2_set(tt_object *o, int64_t due, int64_t period_100ns)
{
    uint32_t seq = tt_clock_set_seq();
    int64_t now = mono_ns();
    const uint64_t left = tt_timer_left_100ns(due);
    int64_t when = tt_due_mono_ns(left, now);
    int64_t due_ft = due > 0 && left ? due : 0;
    if (due_ft) timer_clock_watch();
    int64_t period_ns = 0;
    int32_t period_ms = 0;
    if (period_100ns > 0) {
        period_ns = period_100ns >= (INT64_MAX / 2) / 100 ? (INT64_MAX / 2) : period_100ns * 100;
        int64_t ms = period_100ns / 10000;
        if (!ms) ms = 1;
        period_ms = ms > INT32_MAX ? INT32_MAX : (int32_t)ms;
    }
    timer_look(o);
    tt_obj_lock(o); tt_shobj_lock(o);
    tt_timer_state *s = tt_tms(o);
    __atomic_store_n(&s->armed, true, __ATOMIC_RELEASE);
    __atomic_store_n(&s->signaled, false, __ATOMIC_RELEASE);
    s->gen++;
    s->due = when;
    s->due_ft = due_ft;
    s->period = period_ms;
    o->u.timer.period_ns = period_ns;
    if (o->sh) o->sh->p->tm_period_ns = period_ns;
    timer_apc_drop_locked(o); timer_set_apc_thread_locked(o, NULL);
    o->u.timer.apc_gen = s->gen; o->u.timer.fires_seen = s->fires;
    timer_sched_locked(o);
    if (due_ft && tt_clock_set_seq() != seq) {
        s->due = tt_due_mono_ns(tt_timer_left_100ns(due_ft), mono_ns());
        timer_sched_locked(o);
    }
    tt_shobj_unlock(o);
    tt_shobj_notify(o);
    tt_obj_unlock(o);
}
void tt_timer2_cancel(tt_object *o)
{
    timer_look(o);
    tt_obj_lock(o); tt_shobj_lock(o);
    if (timer_apc *k = (timer_apc *)o->u.timer.apc) timer_apc_dequeue(k);
    tt_timer_state *s = tt_tms(o);
    __atomic_store_n(&s->armed, false, __ATOMIC_RELEASE);
    s->gen++;
    o->u.timer.period_ns = 0;
    if (o->sh) o->sh->p->tm_period_ns = 0;
    timer_sched_locked(o);
    tt_shobj_unlock(o);
    tt_shobj_notify(o);
    tt_obj_unlock(o);
}

/* ---- WaitCompletionPacket (WCP) core (iocp.cpp Nt*WaitCompletionPacket) ---- */
/* WCP_FIRING_WAITED: firing, and a thread sleeps on the state until it is over (wcp_wait_fired) */
enum { WCP_IDLE = 0, WCP_WAITING = 1, WCP_FIRING = 2, WCP_QUEUED = 3, WCP_CANCELLING = 4, WCP_FIRING_WAITED = 5 };
struct tt_wcp {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    int refs = 1;
    uint32_t state = WCP_IDLE;
    tt_object *owner_obj = nullptr;
    bool (*last_close_cb)(tt_object *) = nullptr;
    tt_object *target = nullptr;
    tt_object *iocp = nullptr;
    ULONG_PTR key = 0;
    void *apc = nullptr;
    NTSTATUS status = 0;
    ULONG_PTR info = 0;
    uint64_t queued_tag = 0;
    tt_wait_entry wait_ent{};
    tt_wcp *pend_next = nullptr;
    ~tt_wcp() { pthread_mutex_destroy(&lock); }
};
static uint64_t g_wcp_tag_seq;

static void wcp_release(tt_wcp *w)
{
    if (w && __atomic_sub_fetch(&w->refs, 1, __ATOMIC_ACQ_REL) == 0) delete w;
}
/* w->lock held, w firing: the firing ends; whether a thread sleeps for that */
static bool wcp_fired(tt_wcp *w, uint32_t st) { return __atomic_exchange_n(&w->state, st, __ATOMIC_SEQ_CST) == (uint32_t)WCP_FIRING_WAITED; }
/* w->lock held, w firing: lets go of the lock and sleeps until this firing is over. The mark is in the state and not in a
 * count beside it, which a terminated waiter would leave up */
static void wcp_wait_fired(tt_wcp *w)
{
    __atomic_store_n(&w->state, (uint32_t)WCP_FIRING_WAITED, __ATOMIC_SEQ_CST);
    pthread_mutex_unlock(&w->lock);
    tt_futex_wait(&w->state, (uint32_t)WCP_FIRING_WAITED, NULL);
}
static WINAPI __attribute__((noinline, cold)) bool wcp_wake_entry_locked(tt_object *o, tt_wait_entry *e, bool pulse)
{
    tt_wcp *w = (tt_wcp *)((uintptr_t)e->q & ~(uintptr_t)1u);
    if (!pulse && !obj_signaled(o, 0)) return false;
    uint32_t exp = WCP_WAITING;
    if (!__atomic_compare_exchange_n(&w->state, &exp, (uint32_t)WCP_FIRING, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return false;
    if (!pulse) satisfy(o, 0, NULL);
    entry_unlink(o, e);
    w->pend_next = NULL;
    if (pend_wcp_tail) pend_wcp_tail->pend_next = w;
    else pend_wcp_head = w;
    pend_wcp_tail = w;
    return true;
}
static WINAPI __attribute__((noinline, cold)) void flush_wcp_list(void)
{
    tt_wcp *list = pend_wcp_head;
    pend_wcp_head = pend_wcp_tail = NULL;
    while (list) {
        tt_wcp *w = list;
        list = w->pend_next;
        w->pend_next = NULL;
        tt_object *iocp = w->iocp;
        tt_object *target = w->target;
        ULONG_PTR key = w->key;
        void *apc = w->apc;
        NTSTATUS st = w->status;
        ULONG_PTR info = w->info;
        uint64_t tag = __atomic_add_fetch(&g_wcp_tag_seq, 1, __ATOMIC_RELAXED);
        bool in_ring = iocp ? tt_iocp_post_wcp(iocp, key, apc, (DWORD)st, info, tag) : false;
        pthread_mutex_lock(&w->lock);
        bool waited;
        w->target = nullptr;
        if (in_ring) {
            w->queued_tag = tag;
            waited = wcp_fired(w, WCP_QUEUED);
            iocp = nullptr;   /* ownership stays in w->iocp */
        } else {
            w->iocp = nullptr;
            w->queued_tag = 0;
            waited = wcp_fired(w, WCP_IDLE);
        }
        pthread_mutex_unlock(&w->lock);
        if (__builtin_expect(waited, 0)) tt_futex_wake(&w->state, INT32_MAX);
        if (target) tt_object_release(target);
        if (iocp) tt_object_release(iocp);
        wcp_release(w);   /* drop wait-list / deferred-delivery ref */
    }
}
static NTSTATUS wcp_cancel_impl(tt_wcp *w, bool remove_signaled, bool closing)
{
    for (;;) {
        pthread_mutex_lock(&w->lock);
        uint32_t st = __atomic_load_n(&w->state, __ATOMIC_ACQUIRE);
        if (st == WCP_FIRING || st == WCP_FIRING_WAITED) {
            wcp_wait_fired(w);
            continue;
        }
        if (st == WCP_IDLE) {
            pthread_mutex_unlock(&w->lock);
            return (NTSTATUS)0xC0000120;   /* STATUS_CANCELLED */
        }
        if (st == WCP_WAITING) {
            uint32_t exp = WCP_WAITING;
            if (!__atomic_compare_exchange_n(&w->state, &exp, (uint32_t)WCP_CANCELLING, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                pthread_mutex_unlock(&w->lock);
                continue;
            }
            tt_object *target = w->target;
            tt_object *iocp = w->iocp;
            bool drop_wait_ref = false;
            if (target) {
                olock(target);
                if (w->wait_ent.linked) {
                    entry_unlink(target, &w->wait_ent);
                    drop_wait_ref = true;
                }
                ounlock(target);
            }
            w->target = nullptr;
            w->iocp = nullptr;
            w->queued_tag = 0;
            __atomic_store_n(&w->state, (uint32_t)WCP_IDLE, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&w->lock);
            if (target) tt_object_release(target);
            if (iocp) tt_object_release(iocp);
            if (drop_wait_ref) wcp_release(w);
            return 0;   /* STATUS_SUCCESS */
        }
        if (st == WCP_QUEUED) {
            tt_object *iocp = w->iocp;
            uint64_t tag = w->queued_tag;
            if (closing) {
                w->iocp = nullptr;
                w->queued_tag = 0;
                __atomic_store_n(&w->state, (uint32_t)WCP_IDLE, __ATOMIC_RELEASE);
                pthread_mutex_unlock(&w->lock);
                if (iocp) tt_object_release(iocp);
                return 0;
            }
            int qr = iocp ? tt_iocp_wcp_queue_op(iocp, tag, remove_signaled) : 0;
            if (qr == 1) {
                w->iocp = nullptr;
                w->queued_tag = 0;
                __atomic_store_n(&w->state, (uint32_t)WCP_IDLE, __ATOMIC_RELEASE);
                pthread_mutex_unlock(&w->lock);
                if (iocp) tt_object_release(iocp);
                return 0;   /* STATUS_SUCCESS: removed signaled packet */
            }
            if (qr == 2) {
                pthread_mutex_unlock(&w->lock);
                return (NTSTATUS)0x00000103;   /* STATUS_PENDING: queued and not removed */
            }
            /* qr == 0: already dequeued by NtRemoveIoCompletion */
            w->iocp = nullptr;
            w->queued_tag = 0;
            __atomic_store_n(&w->state, (uint32_t)WCP_IDLE, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&w->lock);
            if (iocp) tt_object_release(iocp);
            return (NTSTATUS)0xC0000120;   /* STATUS_CANCELLED: no longer associated */
        }
        pthread_mutex_unlock(&w->lock);
        return (NTSTATUS)0xC0000120;
    }
}
static void wcp_last_close(void *p)
{
    tt_wcp *w = (tt_wcp *)p;
    if (!w) return;
    if (w->last_close_cb && !w->last_close_cb(w->owner_obj)) return;
    wcp_cancel_impl(w, false, true);
}
static void wcp_destroy(void *p)
{
    tt_wcp *w = (tt_wcp *)p;
    if (!w) return;
    wcp_cancel_impl(w, false, true);
    wcp_release(w);
}

DWORD tt_wcp_rights(DWORD access)
{
    /* SYNCHRONIZE can be had by asking for it (q1440.nowait.wait_completion_packet: 1 | SYNCHRONIZE), including with MAXIMUM_ALLOWED */
    return map_sync_access(access, 0x00020001u, 0x00020001u, 0x00020000u, 0x000F0001u) | (access & 0x00100000u);
}
tt_object *tt_wcp_object_new(void)
{
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return nullptr;
    tt_wcp *w = new (std::nothrow) tt_wcp();
    if (!w) { tt_object_release(o); return nullptr; }
    w->owner_obj = o;
    o->u.custom.kind = TT_WCP_KIND;
    o->u.custom.data = w;
    o->u.custom.destroy = wcp_destroy;
    o->u.custom.last_close = wcp_last_close;
    return o;
}
void tt_wcp_set_last_close_cb(tt_object *o, bool (*cb)(tt_object *))
{
    if (o && o->type == TT_OBJ_CUSTOM && o->u.custom.kind == TT_WCP_KIND && o->u.custom.data)
        ((tt_wcp *)o->u.custom.data)->last_close_cb = cb;
}
WINAPI NTSTATUS tt_wcp_associate_ms(tt_object *wcp_obj, tt_object *iocp_obj, tt_object *target_obj,
                                    ULONG_PTR key, void *apc, NTSTATUS status, ULONG_PTR info, bool *already_signaled)
{
    if (!wcp_obj) return (NTSTATUS)0xC0000008;
    if (wcp_obj->type != TT_OBJ_CUSTOM || wcp_obj->u.custom.kind != TT_WCP_KIND) return (NTSTATUS)0xC0000024;
    tt_wcp *w = (tt_wcp *)wcp_obj->u.custom.data;
    if (!w) return (NTSTATUS)0xC0000008;
    if (target_obj && __builtin_expect(__atomic_load_n(&target_obj->sock_ev_dirty, __ATOMIC_ACQUIRE) != 0, 0))
        look_first_sysv(target_obj);
    tt_object *stale_iocp = nullptr;
    for (;;) {
        pthread_mutex_lock(&w->lock);
        uint32_t st = __atomic_load_n(&w->state, __ATOMIC_ACQUIRE);
        if (st == WCP_FIRING || st == WCP_FIRING_WAITED) {
            wcp_wait_fired(w);
            continue;
        }
        if (st == WCP_WAITING || st == WCP_CANCELLING) {
            pthread_mutex_unlock(&w->lock);
            return (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER: already associated */
        }
        if (st == WCP_QUEUED) {
            int qr = w->iocp ? tt_iocp_wcp_queue_op(w->iocp, w->queued_tag, false) : 0;
            if (qr == 2) {
                pthread_mutex_unlock(&w->lock);
                return (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER: packet still queued in IOCP */
            }
            stale_iocp = w->iocp;
            w->iocp = nullptr;
            w->queued_tag = 0;
            __atomic_store_n(&w->state, (uint32_t)WCP_IDLE, __ATOMIC_RELEASE);
        }
        break;
    }
    if (!target_obj) {
        /* Current-process pseudo handle (-1): never signals while process runs, cancellable */
        __atomic_add_fetch(&iocp_obj->refs, 1, __ATOMIC_ACQ_REL);
        w->target = nullptr;
        w->iocp = iocp_obj;
        w->key = key; w->apc = apc; w->status = status; w->info = info;
        w->queued_tag = 0;
        __atomic_store_n(&w->state, (uint32_t)WCP_WAITING, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&w->lock);
        if (stale_iocp) tt_object_release(stale_iocp);
        *already_signaled = false;
        return 0;
    }
    bool signaled_now = false;
    olock(target_obj);
    if (target_obj->sh) tt_shobj_lock(target_obj);
    if (obj_signaled<true>(target_obj, 0)) {
        satisfy(target_obj, 0, NULL);
        signaled_now = true;
    } else {
        __atomic_add_fetch(&target_obj->refs, 1, __ATOMIC_ACQ_REL);
        __atomic_add_fetch(&iocp_obj->refs, 1, __ATOMIC_ACQ_REL);
        __atomic_add_fetch(&w->refs, 1, __ATOMIC_ACQ_REL);
        w->target = target_obj;
        w->iocp = iocp_obj;
        w->key = key; w->apc = apc; w->status = status; w->info = info;
        w->queued_tag = 0;
        w->wait_ent = {};
        w->wait_ent.q = (tt_wait_q *)((uintptr_t)w | 1u);
        __atomic_store_n(&w->state, (uint32_t)WCP_WAITING, __ATOMIC_RELEASE);
        if (target_obj->sh && target_obj->type == TT_OBJ_EVENT) w->wait_ent.pulses = evp(target_obj)->pulses;
        entry_link(target_obj, &w->wait_ent);
        if (target_obj->type == TT_OBJ_TIMER) timer_sched_locked(target_obj);   /* no thread sleeps for it: the timer thread does */
    }
    bool is_shared = target_obj->sh != nullptr;
    if (is_shared) tt_shobj_unlock(target_obj);
    ounlock(target_obj);
    if (signaled_now && is_shared) tt_shobj_notify(target_obj);
    if (signaled_now) {
        __atomic_add_fetch(&iocp_obj->refs, 1, __ATOMIC_ACQ_REL);
        w->target = nullptr;
        w->iocp = iocp_obj;
        w->queued_tag = 0;
        tt_nosuspend_enter();   /* (ended while the packet fires, it stayed so: every later cancel and association waited for good) */
        __atomic_store_n(&w->state, (uint32_t)WCP_FIRING, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&w->lock);
        if (stale_iocp) tt_object_release(stale_iocp);
        uint64_t tag = __atomic_add_fetch(&g_wcp_tag_seq, 1, __ATOMIC_RELAXED);
        bool in_ring = tt_iocp_post_wcp(iocp_obj, key, apc, (DWORD)status, info, tag);
        tt_object *drop_iocp = nullptr;
        bool waited;
        pthread_mutex_lock(&w->lock);
        if (in_ring) {
            w->queued_tag = tag;
            waited = wcp_fired(w, WCP_QUEUED);
        } else {
            drop_iocp = w->iocp;
            w->iocp = nullptr;
            w->queued_tag = 0;
            waited = wcp_fired(w, WCP_IDLE);
        }
        pthread_mutex_unlock(&w->lock);
        if (__builtin_expect(waited, 0)) tt_futex_wake(&w->state, INT32_MAX);
        tt_nosuspend_leave();
        if (drop_iocp) tt_object_release(drop_iocp);
        *already_signaled = true;
        return 0;
    }
    pthread_mutex_unlock(&w->lock);
    if (stale_iocp) tt_object_release(stale_iocp);
    if (__builtin_expect(__atomic_load_n(&target_obj->sock_ev_dirty, __ATOMIC_SEQ_CST) != 0, 0))
        look_first_sysv(target_obj);
    *already_signaled = false;
    return 0;
}
NTSTATUS tt_wcp_associate(tt_object *wcp_obj, tt_object *iocp_obj, tt_object *target_obj,
                          ULONG_PTR key, void *apc, NTSTATUS status, ULONG_PTR info, bool *already_signaled)
{
    return tt_wcp_associate_ms(wcp_obj, iocp_obj, target_obj, key, apc, status, info, already_signaled);
}
WINAPI NTSTATUS tt_wcp_cancel_ms(tt_object *wcp_obj, bool remove_signaled)
{
    if (!wcp_obj) return (NTSTATUS)0xC0000008;
    if (wcp_obj->type != TT_OBJ_CUSTOM || wcp_obj->u.custom.kind != TT_WCP_KIND) return (NTSTATUS)0xC0000024;
    tt_wcp *w = (tt_wcp *)wcp_obj->u.custom.data;
    if (!w) return (NTSTATUS)0xC0000008;
    return wcp_cancel_impl(w, remove_signaled, false);
}
NTSTATUS tt_wcp_cancel(tt_object *wcp_obj, bool remove_signaled)
{
    return tt_wcp_cancel_ms(wcp_obj, remove_signaled);
}

/* ------------------------------------------------------------------ CRITICAL_SECTION */

typedef struct {
    void *DebugInfo; LONG LockCount; LONG RecursionCount; HANDLE OwningThread; HANDLE LockSemaphore; ULONG_PTR SpinCount;
} CRITICAL_SECTION;
#define CS_FUTEX(cs) ((uint32_t *)&(cs)->LockSemaphore)

static inline DWORD cur_tid(void) { return (DWORD)*(ULONG_PTR *)(tt_teb() + TEB_ClientId + sizeof(ULONG_PTR)); }

/* the Rtl* names return NTSTATUS (STATUS_SUCCESS in EAX/RAX); the kernel32 void forms share these bodies */
static WINAPI TT_NOSP NTSTATUS tt_InitializeCriticalSection(CRITICAL_SECTION *cs)
{
    TT_LEAF();
    if (!cs) return 0;
    memset(cs, 0, sizeof *cs); cs->LockCount = -1; cs->DebugInfo = (void *)(LONG_PTR)-1; cs->SpinCount = 4000;
    return 0;
}
static WINAPI TT_NOSP BOOL tt_InitializeCriticalSectionAndSpinCount(CRITICAL_SECTION *cs, DWORD spin)
{
    TT_LEAF();
    if (!cs) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memset(cs, 0, sizeof *cs); cs->LockCount = -1; cs->DebugInfo = (void *)(LONG_PTR)-1;
    DWORD low = spin & 0x00FFFFFFu;
    cs->SpinCount = low ? low : 0x020007D0u;   /* Win11 26100: 2000 | RTL_CRITICAL_SECTION_FLAG_DYNAMIC_SPIN */
    return TRUE;
}
/* RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO: a real RTL_CRITICAL_SECTION_DEBUG block (Wine's DLLs name
 * their locks through DebugInfo->Spare[0]). Ours carry a tag so DeleteCriticalSection frees only them. */
#define CS_DEBUG_TAG 0x5454435344424755ull   /* "UGBDSCTT" */
TT_COLD_FN static uintptr_t cs_debug_info_slow(uintptr_t csp, uintptr_t)
{
    CRITICAL_SECTION *cs = (CRITICAL_SECTION *)csp;
    uint64_t *d = (uint64_t *)tt_heap_alloc(64 + 8, true);
    if (d) { ((void **)d)[1] = cs; d[8] = CS_DEBUG_TAG; cs->DebugInfo = d; }   /* CriticalSection at offset sizeof(void *) */
    return 0;
}
static WINAPI TT_NOSP BOOL tt_InitializeCriticalSectionEx(CRITICAL_SECTION *cs, DWORD spin, DWORD flags)
{
    /* the spin count's high byte holds the RTL_CRITICAL_SECTION_FLAG_* bits: Ex takes them only in flags (Win11 26100) */
    if (!cs || (spin & 0xFF000000u) || (flags & 0xE0000000u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_InitializeCriticalSectionAndSpinCount(cs, spin);
    if (flags & 0x10000000) TT_COLD_CALL(cs_debug_info_slow, cs, 0);   /* tt_heap_alloc: a SysV call would save xmm6-15 on every call (H9A-12) */
    return TRUE;
}
TT_COLD_FN static uintptr_t cs_delete_debug_slow(uintptr_t csp, uintptr_t dp)
{
    CRITICAL_SECTION *cs = (CRITICAL_SECTION *)csp;
    uintptr_t a = dp;
#ifdef __x86_64__
    if (a < 0x10000u || a > (uintptr_t)0x7FFFFFFEFFFFull || a + 72 < a) return 0;
#else
    if (a < 0x10000u || a + 72 < a) return 0;
#endif
    void *cs_back = NULL;
    int64_t tag = 0;
    if (tt_peek_ptr((const uint8_t *)a + sizeof(void *), &cs_back) &&
        cs_back == cs &&
        tt_peek_i64((const uint8_t *)a + 64, &tag) &&
        (uint64_t)tag == CS_DEBUG_TAG) {
        uint64_t *d = (uint64_t *)a;
        __atomic_store_n(&d[8], 0, __ATOMIC_RELAXED);
        tt_heap_free(d);
    }
    return 0;
}
struct alignas(64) cs_rtl_sem { uint32_t count; uint32_t refs; };
static_assert(sizeof(cs_rtl_sem) == 64 && alignof(cs_rtl_sem) == 64, "cs_rtl_sem cacheline aligned");

static constexpr size_t CS_SEM_SHARDS = 64u;
struct alignas(64) CsSemShard {
    tt::CountingBloom<256> bloom;
    pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
    std::unordered_map<CRITICAL_SECTION *, cs_rtl_sem *> map;
};
static CsSemShard g_cs_sem_shards[CS_SEM_SHARDS];
alignas(64) static uint32_t g_cs_sem_count = 0;

static inline __attribute__((always_inline)) uint64_t cs_sem_hash(const CRITICAL_SECTION *cs)
{
    return tt::CountingBloom<256>::hash_key((uintptr_t)cs);
}
static inline __attribute__((always_inline)) size_t cs_sem_shard_idx(uint64_t h)
{
    return (size_t)((h >> 24) & (CS_SEM_SHARDS - 1u));
}

static void cs_sem_release(cs_rtl_sem *s)
{
    if (__atomic_sub_fetch(&s->refs, 1, __ATOMIC_ACQ_REL) == 0) free(s);
}
static cs_rtl_sem *cs_sem_get(CRITICAL_SECTION *cs)
{
    uint64_t h = cs_sem_hash(cs);
    CsSemShard &shard = g_cs_sem_shards[cs_sem_shard_idx(h)];
    {
        tt::SysvScopedRdLock rl(shard.lock);
        auto it = shard.map.find(cs);
        if (it != shard.map.end()) {
            cs_rtl_sem *s = it->second;
            __atomic_add_fetch(&s->refs, 1, __ATOMIC_RELAXED);
            return s;
        }
    }
    tt::SysvScopedWrLock wl(shard.lock);
    auto it = shard.map.find(cs);
    if (it != shard.map.end()) {
        cs_rtl_sem *s = it->second;
        __atomic_add_fetch(&s->refs, 1, __ATOMIC_RELAXED);
        return s;
    }
    void *raw = nullptr;
    if (posix_memalign(&raw, 64, sizeof(cs_rtl_sem)) != 0 || !raw) return nullptr;
    memset(raw, 0, sizeof(cs_rtl_sem));
    cs_rtl_sem *s = (cs_rtl_sem *)raw;
    if (!tt::try_hash_insert_probe(shard.map)) {
        free(s);
        return nullptr;
    }
    s->refs = 2; /* 1 for map + 1 for caller */
    shard.map.emplace(cs, s);
    shard.bloom.add_hash_locked(h);
    __atomic_fetch_add(&g_cs_sem_count, 1, __ATOMIC_RELEASE);
    return s;
}
TT_COLD_FN static uintptr_t cs_delete_sem_slow(uintptr_t csp, uintptr_t)
{
    CRITICAL_SECTION *cs = (CRITICAL_SECTION *)csp;
    uint64_t h = cs_sem_hash(cs);
    CsSemShard &shard = g_cs_sem_shards[cs_sem_shard_idx(h)];
    cs_rtl_sem *drop = nullptr;
    {
        tt::SysvScopedWrLock wl(shard.lock);
        auto it = shard.map.find(cs);
        if (it != shard.map.end()) {
            drop = it->second;
            shard.map.erase(it);
            shard.bloom.remove_hash_locked(h);
            __atomic_fetch_sub(&g_cs_sem_count, 1, __ATOMIC_RELEASE);
        }
    }
    if (drop) cs_sem_release(drop);
    return 0;
}

static WINAPI TT_NOSP NTSTATUS tt_DeleteCriticalSection(CRITICAL_SECTION *cs)
{
    if (!cs) return 0;
    if (__builtin_expect(__atomic_load_n(&g_cs_sem_count, __ATOMIC_ACQUIRE) != 0, 0)) {
        uint64_t h = cs_sem_hash(cs);
        if (__builtin_expect(g_cs_sem_shards[cs_sem_shard_idx(h)].bloom.may_match_hash(h), 0))
            TT_COLD_CALL(cs_delete_sem_slow, cs, 0);
    }
    void *d = cs->DebugInfo;
    if (__builtin_expect(d && d != (void *)(LONG_PTR)-1, 0))
        TT_COLD_CALL(cs_delete_debug_slow, cs, d);
    cs->DebugInfo = NULL; cs->LockCount = -1; cs->RecursionCount = 0; cs->OwningThread = NULL;
    return 0;
}
static WINAPI TT_NOSP DWORD tt_SetCriticalSectionSpinCount(CRITICAL_SECTION *cs, DWORD s) { TT_LEAF(); if (!cs) return 0; DWORD o = (DWORD)cs->SpinCount; cs->SpinCount = s; return o; }

static inline void teb_owned_cs_delta(LONG delta)
{
    uint8_t *teb = tt_teb();
    if (__builtin_expect(teb != NULL, 1))
        *(ULONG *)(teb + (TT_64 ? 0x6C : 0x38)) += (ULONG)delta;
}
/* the futex word is taken: this thread is the owner */
static TT_AI void cs_take(CRITICAL_SECTION *cs, DWORD tid)
{
    __atomic_store_n(&cs->OwningThread, (HANDLE)(uintptr_t)tid, __ATOMIC_RELAXED); __atomic_store_n(&cs->RecursionCount, 1, __ATOMIC_RELAXED); cs->LockCount = -2;
    teb_owned_cs_delta(1);
}
static WINAPI BOOL tt_TryEnterCriticalSection(CRITICAL_SECTION *cs)
{
    if (__builtin_expect(!cs, 0)) { ms_bad_param(); return FALSE; }
    DWORD tid = cur_tid();
    if ((DWORD)(uintptr_t)__atomic_load_n(&cs->OwningThread, __ATOMIC_RELAXED) == tid) { __atomic_store_n(&cs->RecursionCount, cs->RecursionCount + 1, __ATOMIC_RELAXED); return TRUE; }
    if (__atomic_load_n(CS_FUTEX(cs), __ATOMIC_RELAXED) != 0) return FALSE;
    uint32_t z = 0;
    if (!__atomic_compare_exchange_n(CS_FUTEX(cs), &z, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return FALSE;
    cs_take(cs, tid);
    return TRUE;
}

/* the contended paths, out of line: the exports stay leaf functions (no stack realignment on i386, TT_COLD_FN).
 * Sleeping goes through ms_futex_wait (WINAPI) so spun acquires spill zero XMM6-15 registers. */
/* LockSemaphore is the futex word here (0 free, 1 locked, 2 locked with waiters). Any other value was put there
 * by the program; Windows would wait on it as an event handle and raises STATUS_INVALID_HANDLE for a bad one
 * (bug: the thread slept forever on a word nobody wakes). */
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
namespace tt_process { extern volatile int shutdown_in_progress; }
extern bool tt_process_orphaned_cs_exit(void);
extern "C" void *tt_fast_peb_lock_ptr(void);
static WINAPI __attribute__((noinline, cold)) BOOL ms_cs_shutdown_orphaned(CRITICAL_SECTION *cs)
{
    if (cs == (CRITICAL_SECTION *)tt_fast_peb_lock_ptr()) return FALSE;
    return tt_process_orphaned_cs_exit() ? TRUE : FALSE;
}
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;
TT_COLD_FN static TT_NOSP uintptr_t cs_enter_slow(uintptr_t csp, uintptr_t)
{
    CRITICAL_SECTION *cs = (CRITICAL_SECTION *)csp;
    uint32_t *f = CS_FUTEX(cs), c = 0;
    uint32_t cur = __atomic_load_n(f, __ATOMIC_RELAXED);
    if (__builtin_expect(cur > 2, 0)) {
        __atomic_sub_fetch(&cs->LockCount, 4, __ATOMIC_RELAXED);   /* Windows has counted the waiter by then: the program sees it */
        tt_RaiseException(0xC0000008 /* STATUS_INVALID_HANDLE */, 1 /* EXCEPTION_NONCONTINUABLE */, 0, nullptr);
    }
    if (__builtin_expect(__atomic_load_n(&tt_process::shutdown_in_progress, __ATOMIC_RELAXED), 0) &&
        ms_cs_shutdown_orphaned(cs))
        return 0;
    /* Bounded adaptive spin before sleeping: respect SpinCount == 0 (zero spins), skip when sleepers
     * are already queued (*f == 2), and cap to a short calibrated slice with gradual miss decay. */
    ULONG_PTR spin_req = (cur == 2) ? 0 : (cs->SpinCount & 0xFFFFFF);
    int spin = 0;
    if (spin_req > 0) {
        int budget = __atomic_load_n(&wait_spin, __ATOMIC_RELAXED);
        if (__builtin_expect(budget < 0, 0)) budget = ms_wait_spin_init();
        if (budget > 0) {
            int base = (budget + 3) >> 2;
            if (base > 128) base = 128;
            if (spin_req < (ULONG_PTR)base) base = (int)spin_req;
            spin = spin_adapt_budget(&cs_spin_state, base);
        }
    }
    if (spin > 0) {
        for (int i = 0; i < spin; i++) {
            uint32_t v = __atomic_load_n(f, __ATOMIC_RELAXED);
            if (v == 0) {
                c = 0;
                if (__atomic_compare_exchange_n(f, &c, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                    spin_adapt_hit(&cs_spin_state);
                    return 0;
                }
            } else if (v == 2) {
                break;
            }
            __builtin_ia32_pause();
        }
        spin_adapt_miss(&cs_spin_state);
    }
    /* Drepper mutex: 2 = locked with waiters */
    if (c != 2) c = __atomic_exchange_n(f, 2, __ATOMIC_ACQUIRE);
    if (c != 0) {
        uintptr_t prev_futex = tt_blocked_futex;
        tt_blocked_futex = ((uintptr_t)f & 3u) ? 0u : (uintptr_t)f;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        do {
            ms_futex_wait(f, 2, NULL);
            c = __atomic_exchange_n(f, 2, __ATOMIC_ACQUIRE);
        } while (c != 0);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_blocked_futex = prev_futex;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
    return 0;
}
TT_COLD_FN static uintptr_t cold_futex_wake_one(uintptr_t f, uintptr_t) { tt_futex_wake((uint32_t *)f, 1); return 0; }

static WINAPI NTSTATUS tt_EnterCriticalSection(CRITICAL_SECTION *cs)
{
    if (__builtin_expect(!cs, 0)) return 0;
    DWORD tid = cur_tid();
    if ((DWORD)(uintptr_t)__atomic_load_n(&cs->OwningThread, __ATOMIC_RELAXED) == tid) { __atomic_store_n(&cs->RecursionCount, cs->RecursionCount + 1, __ATOMIC_RELAXED); return 0; }
    uint32_t c = 0;
    if (__builtin_expect(__atomic_load_n(CS_FUTEX(cs), __ATOMIC_RELAXED) != 0 ||
                         !__atomic_compare_exchange_n(CS_FUTEX(cs), &c, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0)) {
        TT_COLD_CALL(cs_enter_slow, cs, 0);
        cs_take(cs, tid);   /* here and below, not behind the if: the uncontended path needs no stack frame */
        return 0;
    }
    cs_take(cs, tid);
    return 0;
}

static WINAPI NTSTATUS tt_LeaveCriticalSection(CRITICAL_SECTION *cs)
{
    if (__builtin_expect(!cs, 0)) return 0;
    LONG rc = cs->RecursionCount - 1;
    __atomic_store_n(&cs->RecursionCount, rc, __ATOMIC_RELAXED);
    if (rc > 0) return 0;
    if (rc == 0) teb_owned_cs_delta(-1);
    __atomic_store_n(&cs->OwningThread, (HANDLE)0, __ATOMIC_RELAXED); cs->LockCount = -1;
    if (__atomic_exchange_n(CS_FUTEX(cs), 0, __ATOMIC_RELEASE) == 2) TT_COLD_CALL(cold_futex_wake_one, CS_FUTEX(cs), 0);
    return 0;
}

static CRITICAL_SECTION g_fast_peb_lock_fallback = { (void *)(LONG_PTR)-1, -1, 0, NULL, NULL, 4000 };
static CRITICAL_SECTION *g_fast_peb_lock_ptr;
static CRITICAL_SECTION *fast_peb_lock(void)
{
    CRITICAL_SECTION *p = __atomic_load_n(&g_fast_peb_lock_ptr, __ATOMIC_ACQUIRE);
    if (__builtin_expect(p != NULL, 1)) return p;
    void *m = tt_vm_mmap_user(0x1000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CRITICAL_SECTION *cand = (m && m != MAP_FAILED) ? (CRITICAL_SECTION *)m : &g_fast_peb_lock_fallback;
    if (cand != &g_fast_peb_lock_fallback) {
        cand->DebugInfo = (void *)(LONG_PTR)-1;
        cand->LockCount = -1;
        cand->SpinCount = 4000;
    }
    CRITICAL_SECTION *exp = NULL;
    if (__atomic_compare_exchange_n(&g_fast_peb_lock_ptr, &exp, cand, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return cand;
    if (cand != &g_fast_peb_lock_fallback) munmap(cand, 0x1000);
    return exp;
}
extern "C" void *tt_fast_peb_lock_ptr(void) { return fast_peb_lock(); }
extern "C" void tt_fast_peb_lock_relocate(void *dst)
{
    if (!dst) return;
    CRITICAL_SECTION *nc = (CRITICAL_SECTION *)dst;
    CRITICAL_SECTION *old = __atomic_load_n(&g_fast_peb_lock_ptr, __ATOMIC_ACQUIRE);
    if (old == nc) return;
    if (old) {
        *nc = *old;
    } else {
        memset(nc, 0, sizeof *nc);
        nc->DebugInfo = (void *)(LONG_PTR)-1;
        nc->LockCount = -1;
        nc->SpinCount = 4000;
    }
    __atomic_store_n(&g_fast_peb_lock_ptr, nc, __ATOMIC_RELEASE);
    if (tt_peb) *(void **)(tt_peb + PEB_FastPebLock) = nc;
    if (old && old != &g_fast_peb_lock_fallback) munmap(old, 0x1000);
}
static WINAPI __attribute__((noinline, cold)) CRITICAL_SECTION *live_peb_lock_slow_ms(uint8_t *peb)
{
    void *p = NULL;
    NTSTATUS pst = 0;
    if (peb && tt_peek_ptr(peb + PEB_FastPebLock, &p) && p && tt_probe_write_range(p, sizeof(CRITICAL_SECTION), &pst))
        return (CRITICAL_SECTION *)p;
    CRITICAL_SECTION *fb = __atomic_load_n(&g_fast_peb_lock_ptr, __ATOMIC_ACQUIRE);
    return fb ? fb : fast_peb_lock();
}
static inline __attribute__((always_inline)) CRITICAL_SECTION *live_peb_lock_ms(void)
{
    uint8_t *teb = tt_teb();
    uint8_t *peb = teb ? *(uint8_t *volatile *)(teb + TEB_Peb) : tt_peb;
    if (__builtin_expect(peb == tt_peb && peb != NULL, 1)) {
        CRITICAL_SECTION *p = *(CRITICAL_SECTION *volatile *)(peb + PEB_FastPebLock);
        if (__builtin_expect(p != NULL && p == __atomic_load_n(&g_fast_peb_lock_ptr, __ATOMIC_ACQUIRE), 1))
            return p;
    }
    return live_peb_lock_slow_ms(peb);
}
extern "C" WINAPI __attribute__((no_stack_protector)) void tt_fast_peb_lock_acquire_ms(void)
{
    tt_EnterCriticalSection(live_peb_lock_ms());
}
extern "C" WINAPI __attribute__((no_stack_protector)) void tt_fast_peb_lock_release_ms(void)
{
    tt_LeaveCriticalSection(live_peb_lock_ms());
}
extern "C" void tt_fast_peb_lock_acquire(void) { tt_fast_peb_lock_acquire_ms(); }
extern "C" void tt_fast_peb_lock_release(void) { tt_fast_peb_lock_release_ms(); }
extern "C" BOOLEAN tt_fast_peb_lock_try(void) { return tt_TryEnterCriticalSection(live_peb_lock_ms()) ? TRUE : FALSE; }

static WINAPI NTSTATUS tt_RtlpWaitForCriticalSection(CRITICAL_SECTION *cs)
{
    NTSTATUS st = 0;
    if (!cs) return (NTSTATUS)0xC000000D;
    if (!tt_probe_write_range(cs, sizeof(*cs), &st)) return st;
    cs_rtl_sem *s = cs_sem_get(cs);
    if (!s) return (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */
    uintptr_t prev_futex = tt_blocked_futex;
    tt_blocked_futex = (uintptr_t)&s->count;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    for (;;) {
        uint32_t cur = __atomic_load_n(&s->count, __ATOMIC_ACQUIRE);
        if (cur > 0) {
            if (__atomic_compare_exchange_n(&s->count, &cur, cur - 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_blocked_futex = prev_futex;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                cs_sem_release(s);
                return 0;
            }
            continue;
        }
        if (__builtin_expect(__atomic_load_n(&tt_process::shutdown_in_progress, __ATOMIC_RELAXED), 0))
            tt_process_orphaned_cs_exit();
        ms_futex_wait(&s->count, 0, NULL);
    }
}

static WINAPI NTSTATUS tt_RtlpUnWaitCriticalSection(CRITICAL_SECTION *cs)
{
    NTSTATUS st = 0;
    if (!cs) return (NTSTATUS)0xC000000D;
    if (!tt_probe_write_range(cs, sizeof(*cs), &st)) return st;
    cs_rtl_sem *s = cs_sem_get(cs);
    if (!s) return (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */
    __atomic_fetch_add(&s->count, 1, __ATOMIC_RELEASE);
    TT_COLD_CALL(cold_futex_wake_one, &s->count, 0);
    cs_sem_release(s);
    return 0;
}

/* ------------------------------------------------------------------ SRWLOCK */
/* 32-bit state in the first half of the pointer-sized lock (fits 32-bit i386 SRWLOCK too):
 *  bit  0      = SRW_EXCL: exclusive owner active
 *  bit  1      = SRW_SWAIT: shared reader(s) sleeping on SRW_BIT_SHARED
 *  bit  2      = SRW_RTURN: the sleeping readers' turn (writers wait)
 *  bits 3..15  = SRW_WWAIT count (13 bits): queued exclusive writers sleeping on SRW_BIT_EXCL
 *  bits 16..31 = SRW_SHARED count (16 bits): active shared readers
 *
 * Writer fairness & selective wake:
 *  - Shared acquirers (including TryAcquireSRWLockShared) yield whenever SRW_WWAIT != 0,
 *    preventing continuous readers from starving a queued writer (but see srw_waiter_stopped).
 *  - Reader fairness: an exclusive release with both readers sleeping and writers waiting gives the readers a
 *    turn (SRW_RTURN, readers woken, no writer): readers that have slept enter despite SRW_WWAIT, writers stay
 *    out until the last of them leaves (it clears SRW_RTURN and wakes a writer). So writer after writer cannot
 *    starve the readers (a render thread reading shared state), as on Windows, whose SRW lock queues in order.
 *    A turn nobody took (no reader was asleep any more, or one was terminated) is cleared by the releaser or,
 *    after 2 ms, by a waiting writer.
 *  - Exclusive waiters sleep on futex bitset SRW_BIT_EXCL; shared waiters sleep on SRW_BIT_SHARED.
 *    Releasing to a waiting writer wakes exactly 1 writer (no thundering herd); releasing with no
 *    waiting writers clears SRW_SWAIT and wakes all shared readers.
 *  - Global invariant: SRW_SWAIT != 0 ==> (SRW_EXCL != 0 || SRW_WWAIT != 0), so the last shared
 *    reader only ever needs to wake an exclusive writer (never shared readers). */
#define SRW_EXCL        1u
#define SRW_SWAIT       2u
#define SRW_RTURN       4u
#define SRW_WBARRIER    8u          /* spinning exclusive writer draining active readers (no futex_wake) */
#define SRW_WWAIT_ONE   (1u << 4)
#define SRW_WWAIT_MASK  (0xFFFu << 4)
#define SRW_SHARED_ONE  (1u << 16)
#define SRW_SHARED_MASK (0xFFFFu << 16)
#define SRW_BIT_EXCL    1u
#define SRW_BIT_SHARED  2u
typedef struct { void *Ptr; } SRWLOCK;

/* A lock an ended thread holds ends the process at once, as a critical section does (RUN26 IF 1; bug: a DLL's destructor stood until the
 * watchdog). Called before a sleep only */
static TT_AI void srw_shutdown_look(void)
{
    if (__builtin_expect(__atomic_load_n(&tt_process::shutdown_in_progress, __ATOMIC_RELAXED), 0)) tt_process_orphaned_cs_exit();
}
TT_COLD_FN static uintptr_t cold_srw_wait_excl(uintptr_t a, uintptr_t v)
{
    srw_shutdown_look();
    tt_wait_syscall(SYS_futex, (uint32_t *)a, FUTEX_WAIT_BITSET_PRIVATE, (uint32_t)v, NULL, NULL, SRW_BIT_EXCL);
    return 0;
}
/* H8LP-1: brief (100 us bounded) futex yield when lock is free with queued exclusive waiters resuming */
TT_COLD_FN static uintptr_t cold_srw_wait_excl_yield(uintptr_t a, uintptr_t v)
{
    srw_shutdown_look();
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_nsec += 100000;
    if (ts.tv_nsec >= 1000000000) { ts.tv_sec++; ts.tv_nsec -= 1000000000; }
    tt_wait_syscall(SYS_futex, (uint32_t *)a, FUTEX_WAIT_BITSET_PRIVATE, (uint32_t)v, &ts, NULL, SRW_BIT_EXCL);
    return 0;
}
/* a writer waiting through a readers' turn (on SRW_BIT_EXCL, so the readers' wake does not count it): 1 if 2 ms passed */
TT_COLD_FN static uintptr_t cold_srw_wait_excl_turn(uintptr_t a, uintptr_t v)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);   /* FUTEX_WAIT_BITSET takes an absolute time */
    ts.tv_nsec += 2000000;
    if (ts.tv_nsec >= 1000000000) { ts.tv_sec++; ts.tv_nsec -= 1000000000; }
    return tt_wait_syscall(SYS_futex, (uint32_t *)a, FUTEX_WAIT_BITSET_PRIVATE, (uint32_t)v, &ts, NULL, SRW_BIT_EXCL) < 0 && errno == ETIMEDOUT;
}
TT_COLD_FN static uintptr_t cold_srw_wait_shared(uintptr_t a, uintptr_t v)
{
    srw_shutdown_look();
    tt_wait_syscall(SYS_futex, (uint32_t *)a, FUTEX_WAIT_BITSET_PRIVATE, (uint32_t)v, NULL, NULL, SRW_BIT_SHARED);
    return 0;
}
/* H18D-2: brief (100 us bounded) futex yield while only SRW_WBARRIER is set (preserving SRW_SWAIT invariant) */
TT_COLD_FN static uintptr_t cold_srw_wait_shared_yield(uintptr_t a, uintptr_t v)
{
    srw_shutdown_look();
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_nsec += 100000;
    if (ts.tv_nsec >= 1000000000) { ts.tv_sec++; ts.tv_nsec -= 1000000000; }
    tt_wait_syscall(SYS_futex, (uint32_t *)a, FUTEX_WAIT_BITSET_PRIVATE, (uint32_t)v, &ts, NULL, SRW_BIT_SHARED);
    return 0;
}
/* The threads stopped, some for good, while they wait for a SRW lock as a writer, by lock (two locks may share a place: then readers of
 * one may pass its writers while a writer of the other is stopped). tt_srw_writer: the calling thread waits like that (process_suspend.cpp) */
static uint32_t stopped_writers[256];
static TT_AI uint32_t *stopped_writers_of(const uint32_t *s) { uintptr_t a = (uintptr_t)s; return &stopped_writers[(a >> 3 ^ a >> 11) & 255]; }
TT_COLD_FN static uintptr_t cold_srw_wake_excl(uintptr_t a, uintptr_t)
{
    uint32_t *s = (uint32_t *)a;
    if (tt_wake_syscall(SYS_futex, s, FUTEX_WAKE_BITSET_PRIVATE, 1, NULL, NULL, SRW_BIT_EXCL) == 0 &&
        __atomic_load_n(stopped_writers_of(s), __ATOMIC_ACQUIRE) != 0)
        tt_wake_syscall(SYS_futex, s, FUTEX_WAKE_BITSET_PRIVATE, INT32_MAX, NULL, NULL, SRW_BIT_SHARED);
    return 0;
}
TT_COLD_FN static uintptr_t cold_srw_wake_shared(uintptr_t a, uintptr_t)
{
    long n = tt_wake_syscall(SYS_futex, (uint32_t *)a, FUTEX_WAKE_BITSET_PRIVATE, INT32_MAX, NULL, NULL, SRW_BIT_SHARED);
    return n > 0 ? (uintptr_t)n : 0;   /* the readers woken */
}

static WINAPI void tt_InitializeSRWLock(SRWLOCK *l) { TT_LEAF(); if (l) l->Ptr = NULL; }

/* Outlined contended SRWLOCK paths: ~400-iter (~4 us) spin before registering SRW_WWAIT_ONE /
 * SRW_SWAIT prevents short holds from triggering early writer sleeps that stall incoming readers,
 * while keeping uncontended AcquireSRWLockExclusive/Shared 3-instruction leaf fast paths (0 XMM spills). */
__thread uint32_t *tt_srw_writer;
__thread uint32_t *tt_srw_writer_lock;
static TT_AI uintptr_t srw_writer_done(void)
{
    __atomic_store_n(&tt_srw_writer, (uint32_t *)NULL, __ATOMIC_RELEASE);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    __atomic_store_n(&tt_srw_writer_lock, (uint32_t *)NULL, __ATOMIC_RELEASE);
    return 0;
}
static TT_AI bool srw_waiter_stopped(const uint32_t *s, uint32_t v)
{
    return !(v & (SRW_EXCL | SRW_SHARED_MASK)) && __atomic_load_n(stopped_writers_of(s), __ATOMIC_ACQUIRE) != 0;
}
TT_COLD_FN static TT_NOSP uintptr_t srw_acquire_excl_slow(uintptr_t lp, uintptr_t)
{
    __atomic_store_n(&tt_srw_writer_lock, (uint32_t *)lp, __ATOMIC_RELAXED);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    __atomic_store_n(&tt_srw_writer, stopped_writers_of((const uint32_t *)lp), __ATOMIC_RELAXED);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);   /* before the lock word shows it */
    uint32_t *s = (uint32_t *)lp;
    int budget = __atomic_load_n(&wait_spin, __ATOMIC_RELAXED);
    if (__builtin_expect(budget < 0, 0)) budget = ms_wait_spin_init();
    int spin_lim = 0;
    if (budget > 0) {
        int base = (budget + 3) >> 2;
        if (base > 128) base = 128;
        spin_lim = spin_adapt_budget(&srw_spin_state, base);
    }
    bool yield_once = false;
    if (spin_lim > 0) {
        for (int spin = 0; spin < spin_lim; spin++) {
            uint32_t v = __atomic_load_n(s, __ATOMIC_RELAXED);
            if (__builtin_expect((v & SRW_WWAIT_MASK) != 0, 0)) {
                yield_once = ((v & (SRW_EXCL | SRW_SHARED_MASK | SRW_RTURN)) == 0);
                break;
            }
            if ((v & (SRW_EXCL | SRW_SHARED_MASK | SRW_RTURN)) == 0) {
                if (__atomic_compare_exchange_n(s, &v, (v & ~SRW_WBARRIER) | SRW_EXCL, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                    spin_adapt_hit(&srw_spin_state);
                    return srw_writer_done();
                }
                continue;
            }
            __builtin_ia32_pause();
        }
        spin_adapt_miss(&srw_spin_state);
    }
    if (!yield_once && spin_lim == 0) {
        uint32_t v = __atomic_load_n(s, __ATOMIC_RELAXED);
        yield_once = ((v & SRW_WWAIT_MASK) != 0 && (v & (SRW_EXCL | SRW_SHARED_MASK | SRW_RTURN)) == 0);
    }
    bool registered = false;
    for (;;) {
        uint32_t v = __atomic_load_n(s, __ATOMIC_RELAXED);
        if ((v & (SRW_EXCL | SRW_SHARED_MASK | SRW_RTURN)) == 0) {
            if (!yield_once || (v & SRW_WWAIT_MASK) <= (registered ? SRW_WWAIT_ONE : 0u) || srw_waiter_stopped(s, v)) {
                uint32_t nv = ((registered ? v - SRW_WWAIT_ONE : (v & ~SRW_WBARRIER)) | SRW_EXCL);
                if (__atomic_compare_exchange_n(s, &v, nv, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return srw_writer_done();
                continue;
            }
            if (!registered) {
                if ((v & SRW_WWAIT_MASK) == SRW_WWAIT_MASK) { yield_once = false; continue; }
                uint32_t nv = (v & ~SRW_WBARRIER) + SRW_WWAIT_ONE;
                if (!__atomic_compare_exchange_n(s, &v, nv, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) continue;
                registered = true;
                v = nv;
            }
            yield_once = false;
            TT_COLD_CALL(cold_srw_wait_excl_yield, s, v);
            continue;
        }
        yield_once = false;
        if (!registered) {
            if ((v & SRW_WWAIT_MASK) == SRW_WWAIT_MASK) { __builtin_ia32_pause(); continue; }
            uint32_t nv = (v & ~SRW_WBARRIER) + SRW_WWAIT_ONE;
            if (!__atomic_compare_exchange_n(s, &v, nv, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) continue;
            registered = true;
            v = nv;
        }
        if ((v & (SRW_EXCL | SRW_SHARED_MASK | SRW_RTURN)) == SRW_RTURN) {   /* a turn no reader has entered yet */
            if (TT_COLD_CALL(cold_srw_wait_excl_turn, s, v)) __atomic_compare_exchange_n(s, &v, v & ~SRW_RTURN, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
            continue;
        }
        TT_COLD_CALL(cold_srw_wait_excl, s, v);
    }
}
TT_COLD_FN static TT_NOSP uintptr_t srw_acquire_shared_slow(uintptr_t lp, uintptr_t)
{
    uint32_t *s = (uint32_t *)lp;
    int budget = __atomic_load_n(&wait_spin, __ATOMIC_RELAXED);
    if (__builtin_expect(budget < 0, 0)) budget = ms_wait_spin_init();
    int spin_lim = 0;
    if (budget > 0) {
        int base = (budget + 3) >> 2;
        if (base > 128) base = 128;
        spin_lim = spin_adapt_budget(&srw_spin_state, base);
    }
    bool slept = false;   /* a reader that has slept may enter in a readers' turn */
    bool spin_missed = false;
    for (int spin = 0;; spin += spin < spin_lim) {   /* saturates: retries after waits never overflow it */
        uint32_t v = __atomic_load_n(s, __ATOMIC_RELAXED);
        /* Windows encodes an uncontended shared SRWLOCK as (count << 4) | 1 (bit 0 + upper count, no waiters);
         * Titania never sets SRW_EXCL and SRW_SHARED_MASK together, so both set without wait bits is shared. */
        bool win_shared = (v & SRW_EXCL) && (v & SRW_SHARED_MASK) && !(v & (SRW_SWAIT | SRW_WBARRIER | SRW_WWAIT_MASK));
        if ((!(v & SRW_EXCL) && (!(v & (SRW_WBARRIER | SRW_WWAIT_MASK)) || (slept && (v & SRW_RTURN)))) || win_shared) {
            if ((v & SRW_SHARED_MASK) == SRW_SHARED_MASK) { __builtin_ia32_pause(); continue; }
            if (__atomic_compare_exchange_n(s, &v, (v & ~SRW_EXCL) + SRW_SHARED_ONE, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                if (spin_lim > 0 && !spin_missed) spin_adapt_hit(&srw_spin_state);
                return 0;
            }
            continue;
        }
        if (!spin_missed && spin < spin_lim && !(v & (SRW_SWAIT | SRW_WWAIT_MASK))) { __builtin_ia32_pause(); continue; }
        if (spin_lim > 0 && !spin_missed) { spin_missed = true; spin_adapt_miss(&srw_spin_state); }
        if (srw_waiter_stopped(s, v)) {
            if (__atomic_compare_exchange_n(s, &v, (v & ~SRW_WBARRIER) + SRW_SHARED_ONE, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return 0;
            continue;
        }
        /* Preserve SRW_SWAIT != 0 ==> (SRW_EXCL != 0 || SRW_WWAIT != 0): never set SRW_SWAIT while only SRW_WBARRIER is set. */
        if (!(v & (SRW_EXCL | SRW_WWAIT_MASK))) {
            TT_COLD_CALL(cold_srw_wait_shared_yield, s, v);
            continue;
        }
        if (!(v & SRW_SWAIT)) {
            if (!__atomic_compare_exchange_n(s, &v, v | SRW_SWAIT, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) continue;
            v |= SRW_SWAIT;
        }
        TT_COLD_CALL(cold_srw_wait_shared, s, v);
        slept = true;
    }
}

static WINAPI TT_NOSP void tt_AcquireSRWLockExclusive(SRWLOCK *l)
{
    uint32_t *s = (uint32_t *)l, z = 0;
    if (__builtin_expect(__atomic_load_n(s, __ATOMIC_RELAXED) == 0 &&
                         __atomic_compare_exchange_n(s, &z, SRW_EXCL, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 1))
        return;
    TT_COLD_CALL(srw_acquire_excl_slow, s, 0);
}
static WINAPI TT_NOSP void tt_AcquireSRWLockShared(SRWLOCK *l)
{
    uint32_t *s = (uint32_t *)l;
    uint32_t v = __atomic_load_n(s, __ATOMIC_RELAXED);
    while (__builtin_expect(!(v & (SRW_EXCL | SRW_WBARRIER | SRW_WWAIT_MASK)) && (v & SRW_SHARED_MASK) != SRW_SHARED_MASK, 1)) {
        if (__builtin_expect(__atomic_compare_exchange_n(s, &v, v + SRW_SHARED_ONE, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 1))
            return;
    }
    TT_COLD_CALL(srw_acquire_shared_slow, s, 0);
}
static WINAPI TT_NOSP void tt_ReleaseSRWLockExclusive(SRWLOCK *l)
{
    uint32_t *s = (uint32_t *)l;
    uint32_t v = SRW_EXCL;
    if (__atomic_compare_exchange_n(s, &v, 0, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) return;
    for (;;) {
        if ((v & SRW_WWAIT_MASK) && (v & SRW_SWAIT)) {   /* readers asleep and writers waiting: the readers' turn */
            if (__atomic_compare_exchange_n(s, &v, (v & ~(SRW_EXCL | SRW_SWAIT)) | SRW_RTURN, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
                if (TT_COLD_CALL(cold_srw_wake_shared, s, 0)) return;
                v = __atomic_and_fetch(s, ~SRW_RTURN, __ATOMIC_RELEASE);   /* nobody was asleep any more: the writers' */
                if (!(v & (SRW_EXCL | SRW_SHARED_MASK)) && (v & SRW_WWAIT_MASK)) TT_COLD_CALL(cold_srw_wake_excl, s, 0);
                return;
            }
        } else if (v & SRW_WWAIT_MASK) {
            if (__atomic_compare_exchange_n(s, &v, v & ~SRW_EXCL, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
                TT_COLD_CALL(cold_srw_wake_excl, s, 0);
                return;
            }
        } else {
            if (__atomic_compare_exchange_n(s, &v, v & ~(SRW_EXCL | SRW_SWAIT), true, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
                if (v & SRW_SWAIT) TT_COLD_CALL(cold_srw_wake_shared, s, 0);
                return;
            }
        }
    }
}
TT_COLD_FN static uintptr_t cold_srw_release_shared_excl(uintptr_t a, uintptr_t)
{
    uint32_t *s = (uint32_t *)a;
    if (__atomic_load_n(s, __ATOMIC_RELAXED) & SRW_RTURN)
        __atomic_and_fetch(s, ~SRW_RTURN, __ATOMIC_RELEASE);
    tt_ReleaseSRWLockExclusive((SRWLOCK *)s);
    return 0;
}
static WINAPI TT_NOSP void tt_ReleaseSRWLockShared(SRWLOCK *l)
{
    uint32_t *s = (uint32_t *)l;
    uint32_t v = __atomic_sub_fetch(s, SRW_SHARED_ONE, __ATOMIC_RELEASE);
    if (__builtin_expect((v & SRW_SHARED_MASK) == 0, 0)) {
        if (__builtin_expect((v & SRW_EXCL) != 0, 0)) {
            TT_COLD_CALL(cold_srw_release_shared_excl, s, 0);
            return;
        }
        if (v & SRW_RTURN) v = __atomic_and_fetch(s, ~SRW_RTURN, __ATOMIC_RELEASE);   /* the readers' turn ends */
        if (v & SRW_WWAIT_MASK)
            TT_COLD_CALL(cold_srw_wake_excl, s, 0);
    }
}
static WINAPI BOOLEAN tt_TryAcquireSRWLockExclusive(SRWLOCK *l)
{
    TT_LEAF();
    uint32_t *s = (uint32_t *)l, v = __atomic_load_n(s, __ATOMIC_RELAXED);
    return (v & (SRW_EXCL | SRW_SHARED_MASK | SRW_RTURN)) == 0 &&
           __atomic_compare_exchange_n(s, &v, (v & ~SRW_WBARRIER) | SRW_EXCL, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}
/* (a call: the address of stopped_writers would cost the hot path of i386 four instructions) */
TT_COLD_FN static uintptr_t cold_srw_try_shared_stopped(uintptr_t a, uintptr_t v0)
{
    uint32_t *s = (uint32_t *)a, v = (uint32_t)v0;
    return srw_waiter_stopped(s, v) && __atomic_compare_exchange_n(s, &v, (v & ~SRW_WBARRIER) + SRW_SHARED_ONE, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}
static WINAPI TT_NOSP BOOLEAN tt_TryAcquireSRWLockShared(SRWLOCK *l)
{
    uint32_t *s = (uint32_t *)l, v = __atomic_load_n(s, __ATOMIC_RELAXED);
    bool win_shared = (v & SRW_EXCL) && (v & SRW_SHARED_MASK) && !(v & (SRW_SWAIT | SRW_WBARRIER | SRW_WWAIT_MASK));
    if (__builtin_expect((!(v & (SRW_EXCL | SRW_WBARRIER | SRW_WWAIT_MASK)) || win_shared) && (v & SRW_SHARED_MASK) != SRW_SHARED_MASK, 1))
        return __atomic_compare_exchange_n(s, &v, (v & ~SRW_EXCL) + SRW_SHARED_ONE, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
    return v & (SRW_EXCL | SRW_SHARED_MASK | SRW_SWAIT) ? FALSE : (BOOLEAN)TT_COLD_CALL(cold_srw_try_shared_stopped, s, v);
}
void tt_srw_convert_excl_to_shared(void *lp)
{
    if (!lp) return;
    uint32_t *s = (uint32_t *)lp;
    uint32_t v = SRW_EXCL;
    if (__atomic_compare_exchange_n(s, &v, SRW_SHARED_ONE, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED))
        return;
    for (;;) {
        if ((v & SRW_WWAIT_MASK) && (v & SRW_SWAIT)) {
            uint32_t nv = ((v & ~(SRW_EXCL | SRW_SWAIT)) | SRW_RTURN) + SRW_SHARED_ONE;
            if (__atomic_compare_exchange_n(s, &v, nv, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
                if (!TT_COLD_CALL(cold_srw_wake_shared, s, 0))
                    __atomic_and_fetch(s, ~SRW_RTURN, __ATOMIC_RELEASE);
                return;
            }
        } else if (v & SRW_WWAIT_MASK) {
            uint32_t nv = (v & ~SRW_EXCL) + SRW_SHARED_ONE;
            if (__atomic_compare_exchange_n(s, &v, nv, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED))
                return;
        } else {
            uint32_t nv = (v & ~(SRW_EXCL | SRW_SWAIT)) + SRW_SHARED_ONE;
            if (__atomic_compare_exchange_n(s, &v, nv, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
                if (v & SRW_SWAIT) TT_COLD_CALL(cold_srw_wake_shared, s, 0);
                return;
            }
        }
    }
}
/* the calling thread owns the section */
static WINAPI TT_NOSP BOOL tt_RtlIsCriticalSectionLockedByThread(CRITICAL_SECTION *cs)
{ TT_LEAF(); return cs && (DWORD)(uintptr_t)__atomic_load_n(&cs->OwningThread, __ATOMIC_RELAXED) == cur_tid() && __atomic_load_n(&cs->RecursionCount, __ATOMIC_RELAXED) > 0; }
static WINAPI TT_NOSP BOOL tt_RtlIsCriticalSectionLocked(CRITICAL_SECTION *cs) { TT_LEAF(); return cs && __atomic_load_n(&cs->RecursionCount, __ATOMIC_RELAXED) > 0; }

/* ------------------------------------------------------------------ Shared per-key FIFO waiter queues (CONDITION_VARIABLE & WaitOnAddress) */

/* Spin before sleeping for WaitOnAddress/CV: decaying adaptive budget independent of kernel-object
 * waits so occasional long waits only halve the spin window and recover quickly on the next short wait. */
static TT_AI bool spin_for_change(const uint32_t *word, uint32_t v)
{
    int n = __atomic_load_n(&wait_spin, __ATOMIC_RELAXED);
    if (__builtin_expect(n < 0, 0)) n = ms_wait_spin_init();
    n = spin_adapt_budget(&addr_spin_state, n);
    if (!n) return false;
    for (int i = 0; i < n; i++) {
        if (__atomic_load_n(word, __ATOMIC_ACQUIRE) != v) { spin_adapt_hit(&addr_spin_state); return true; }
        __builtin_ia32_pause();
    }
    spin_adapt_miss(&addr_spin_state);
    return false;
}

/* 1024 cache-line-aligned buckets per table (separate tables for WaitOnAddress and CONDITION_VARIABLE so
 * they never collide), each holding a doubly-linked list of per-key waiters guarded by a 3-state
 * futex mutex. Wakers have a read-only lockless fast path (b->count == 0 after a seq_cst fence) that
 * never dirties the bucket cache line; single-wake wakes strictly 1 matching waiter (the oldest, or
 * one that still spins), and wake-all wakes all pre-existing matching waiters (FIFO from b->head) in bounded
 * batches without disturbing colliding keys. */
struct addr_bucket;
struct addr_waiter {
    const volatile void *addr;
    addr_bucket *bucket;
    tt_thread *thread;          /* owning Win32 thread (woken via wake_seq); NULL for native fallback */
    addr_waiter *prev, *next;
    void *outer;                /* enclosing wait_q entry (for TerminateThread / SEH unwind) */
    uint32_t woken;             /* private per-waiter flag: 0 = waiting, 1 = woken, 2 = native futex done */
    bool linked;
    uint16_t passed;            /* single wake-ups that went to a later waiter (bucket lock) */
};
static_assert(alignof(addr_waiter) >= 2, "addr_waiter must be at least 2-byte aligned for wait_q tagging");
struct alignas(64) addr_bucket {
    uint32_t count;                  /* queued waiters in this bucket (isolated cache line for lockless WakeByAddress* reads) */
    alignas(64) uint32_t lock;       /* 3-state Drepper futex mutex (lk/unlk inside tt_nosuspend) */
    addr_waiter *head, *tail;        /* FIFO queue */
};
static addr_bucket addr_buckets[1024];
static addr_bucket cv_buckets[1024];
/* what the calling thread sleeps for on `word`, for the frame trace (the wait block is linked until the wait is over); "": time, or a
 * wake that has no block (Sleep, a keyed event); NULL: no wait of this kind */
__attribute__((noinline, cold)) const char *tt_waited_for(const void *word)
{
    tt_thread *me = tt_thread_has_teb() ? tt_current() : NULL;
    if (!me || word != &me->wake_seq) return NULL;
    uintptr_t block = (uintptr_t)__atomic_load_n(&me->wait_q, __ATOMIC_RELAXED);
    if (block & 1) {
        const addr_bucket *b = ((const addr_waiter *)(block - 1))->bucket;
        return b >= cv_buckets && b < cv_buckets + 1024 ? "a condition variable" : "an address";
    }
    if (block & 2) return "a completion port";
    const tt_wait_q *q = (const tt_wait_q *)block;
    if (__atomic_load_n(&me->msg_waiting, __ATOMIC_RELAXED)) return "a message";
    if (!q || !q->count) return "";
    if (q->count > 1) return "one of several objects";
    switch (q->objs[0]->type) {
    case TT_OBJ_EVENT: return "an event";
    case TT_OBJ_MUTEX: return "a mutex";
    case TT_OBJ_SEMAPHORE: return "a semaphore";
    case TT_OBJ_THREAD: return "a thread to end";
    case TT_OBJ_PROCESS: return "a process to end";
    case TT_OBJ_TIMER: return "a timer";
    case TT_OBJ_IOCP: return "a completion port";
    case TT_OBJ_FILE: return "a file";
    default: return "an object";
    }
}

static TT_AI void ab_nosuspend_leave(void)
{
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(--tt_nosuspend == 0, 0)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) ms_nosuspend_slow();
    }
}
static TT_AI void ablock(addr_bucket *b) { tt_nosuspend_enter(); lk(&b->lock); }
static TT_AI void abunlock(addr_bucket *b) { unlk(&b->lock); ab_nosuspend_leave(); }
static TT_AI void addr_link(addr_bucket *b, addr_waiter *w)
{
    w->next = NULL; w->prev = b->tail;
    if (b->tail) b->tail->next = w; else b->head = w;
    b->tail = w;
    __atomic_store_n(&w->linked, true, __ATOMIC_RELEASE);
}
static TT_AI void addr_unlink(addr_bucket *b, addr_waiter *w)
{
    if (w->prev) w->prev->next = w->next; else b->head = w->next;
    if (w->next) w->next->prev = w->prev; else b->tail = w->prev;
    __atomic_store_n(&w->linked, false, __ATOMIC_RELEASE);
}
static void addr_waiter_cancel(void *vp, void **outer_out)
{
    addr_waiter *w = (addr_waiter *)vp;
    *outer_out = w->outer;
    addr_bucket *b = w->bucket;
    ablock(b);
    if (w->linked) {
        addr_unlink(b, w);
        __atomic_store_n(&b->count, b->count - 1, __ATOMIC_RELAXED);
    }
    abunlock(b);
}
static bool addr_waiter_linked(void *vp)
{
    addr_waiter *w = (addr_waiter *)vp;
    return __atomic_load_n(&w->linked, __ATOMIC_ACQUIRE);
}
/* a hash in the pointer's width: a 64-bit multiply on i386 would cost Wake* their leaf frame */
static TT_AI uint32_t ptr_bucket_idx(const volatile void *a)
{
#ifdef __x86_64__
    uint64_t x = (uintptr_t)a; x ^= x >> 17; x *= 0x9E3779B97F4A7C15ull; return (uint32_t)(x >> 54);
#else
    uint32_t x = (uintptr_t)a; x ^= x >> 17; x *= 0x9E3779B1u; return x >> 22;
#endif
}
static TT_AI addr_bucket *bucket(const volatile void *a) { return &addr_buckets[ptr_bucket_idx(a)]; }
static TT_AI addr_bucket *cv_bucket(const volatile void *a) { return &cv_buckets[ptr_bucket_idx(a)]; }
static TT_AI bool addr_differs(const volatile void *addr, const void *cmp, SIZE_T size)
{
    switch (size) {   /* the sizes Windows accepts: one load instead of a memcmp call */
    case 1: return *(const volatile uint8_t *)addr != *(const uint8_t *)cmp;
    case 2: return *(const volatile uint16_t *)addr != *(const uint16_t *)cmp;
    case 4: return *(const volatile uint32_t *)addr != *(const uint32_t *)cmp;
    default: return *(const volatile uint64_t *)addr != *(const uint64_t *)cmp;
    }
}
static TT_AI bool addr_peek(const volatile void *addr, SIZE_T size, uint64_t *val)
{
    const void *p = (const void *)addr;
    switch (size) {
    case 1: { uint8_t v; if (!tt_peek_u8(p, &v)) return false; *val = v; return true; }
    case 2: { uint16_t v; if (!tt_peek_u16(p, &v)) return false; *val = v; return true; }
    case 4: { uint32_t v; if (!tt_peek_u32(p, &v)) return false; *val = v; return true; }
    default: { int64_t v; if (!tt_peek_i64(p, &v)) return false; *val = (uint64_t)v; return true; }
    }
}
/* Zero-XMM inline refcount helpers for ms_abi wake paths (tt_thread_ref/unref are SysV). */
static WINAPI __attribute__((noinline, cold)) void ms_thread_free(tt_thread *t)
{
    __atomic_store_n(&t->refs, 1, __ATOMIC_RELAXED);
    tt_thread_unref(t);
}
static TT_AI void thread_ref_inline(tt_thread *t) { __atomic_add_fetch(&t->refs, 1, __ATOMIC_RELAXED); }
static TT_AI void thread_unref_inline(tt_thread *t)
{
    if (__builtin_expect(__atomic_sub_fetch(&t->refs, 1, __ATOMIC_ACQ_REL) == 0, 0)) ms_thread_free(t);
}
static TT_AI void wake_addr_thread(tt_thread *t)
{
    __atomic_add_fetch(&t->wake_seq, 1, __ATOMIC_SEQ_CST);
    if (__builtin_expect(__atomic_load_n(&t->wake_sleeping, __ATOMIC_SEQ_CST) != 0, 0))
        ms_futex_wake(&t->wake_seq, 1);
}
/* Cold slow paths for WakeByAddressSingle / WakeByAddressAll / Wake*ConditionVariable (entered only
 * when b->count != 0). Single-wake takes the waiter that has waited longest, as Windows does (q1440.order.*;
 * bug: the newest). Only a waiter that still spins (!wake_sleeping, within the newest 4) goes before one that
 * sleeps, 1000 times at most: hot workers hand off with zero futex syscalls while idle workers stay deeply asleep.
 * (Strictly by age all workers of a pool take turns and spin: three times the processor time with 8 of them.)
 * Waker unlinks w, decrements b->count under b->lock, pins t via thread_ref_inline(t), and publishes
 * w->woken = 1 BEFORE unlocking b->lock; w is never touched after storing w->woken = 1. */
TT_COLD_FN static TT_NOSP uintptr_t cold_wake_address_single(uintptr_t bp, uintptr_t ap)
{
    addr_bucket *b = (addr_bucket *)bp;
    const void *addr = (const void *)ap;
    tt_thread *t = NULL;
    ablock(b);
    addr_waiter *pick = b->head;
    while (pick && pick->addr != addr) pick = pick->next;
    if (pick && pick->passed < 1000) {
        int seen = 0;
        for (addr_waiter *w = b->tail; w != pick; w = w->prev) {
            if (w->addr != addr) continue;
            if (w->thread && !__atomic_load_n(&w->thread->wake_sleeping, __ATOMIC_RELAXED)) {
                pick->passed++;
                pick = w;
                break;
            }
            if (++seen >= 4) break;
        }
    }
    if (pick) {
        addr_unlink(b, pick);
        __atomic_store_n(&b->count, b->count - 1, __ATOMIC_RELAXED);
        t = pick->thread;
        if (t) {
            thread_ref_inline(t);
            __atomic_store_n(&pick->woken, 1, __ATOMIC_RELEASE);
        } else {
            __atomic_store_n(&pick->woken, 1, __ATOMIC_RELEASE);
            ms_futex_wake(&pick->woken, 1);
            __atomic_store_n(&pick->woken, 2, __ATOMIC_RELEASE);
        }
    }
    /* Keep tt_nosuspend active across wake_addr_thread + thread_unref_inline so SuspendThread /
     * TerminateThread cannot strand the unlinked waiter or leak t->refs (same invariant as ounlock). */
    unlk(&b->lock);
    if (t) {
        wake_addr_thread(t);
        thread_unref_inline(t);
    }
    ab_nosuspend_leave();
    return 0;
}
TT_COLD_FN static TT_NOSP uintptr_t cold_wake_address_all(uintptr_t bp, uintptr_t ap)
{
    addr_bucket *b = (addr_bucket *)bp;
    const void *addr = (const void *)ap;
    tt_thread *wake[64];
    uint32_t budget = 0;
    bool have_budget = false;
    for (;;) {
        int n = 0;
        bool more = false;
        ablock(b);
        if (!have_budget) { budget = __atomic_load_n(&b->count, __ATOMIC_RELAXED); have_budget = true; }
        /* Scan FIFO from b->head so woken threads that re-enqueue at b->tail between 64-waiter batches
         * never steal budget from pre-existing waiters still ahead in the queue. */
        addr_waiter *w = b->head;
        while (w && budget > 0) {
            addr_waiter *next = w->next;
            if (w->addr == addr) {
                if (n == 64) { more = true; break; }
                addr_unlink(b, w);
                __atomic_store_n(&b->count, b->count - 1, __ATOMIC_RELAXED);
                budget--;
                tt_thread *t = w->thread;
                if (t) {
                    thread_ref_inline(t);
                    wake[n++] = t;
                    __atomic_store_n(&w->woken, 1, __ATOMIC_RELEASE);
                } else {
                    __atomic_store_n(&w->woken, 1, __ATOMIC_RELEASE);
                    ms_futex_wake(&w->woken, 1);
                    __atomic_store_n(&w->woken, 2, __ATOMIC_RELEASE);
                }
            }
            w = next;
        }
        unlk(&b->lock);
        for (int i = 0; i < n; i++) {
            wake_addr_thread(wake[i]);
            thread_unref_inline(wake[i]);
        }
        ab_nosuspend_leave();
        if (!more) break;
    }
    return 0;
}

/* ------------------------------------------------------------------ CONDITION_VARIABLE */

typedef struct { void *Ptr; } CONDITION_VARIABLE;
enum { CV_CS = 0, CV_SRW_EXCL = 1, CV_SRW_SHARED = 2 };

static TT_AI void cv_unlock(void *lock, int kind)
{
    if (kind == CV_CS) tt_LeaveCriticalSection((CRITICAL_SECTION *)lock);
    else if (kind == CV_SRW_SHARED) tt_ReleaseSRWLockShared((SRWLOCK *)lock);
    else tt_ReleaseSRWLockExclusive((SRWLOCK *)lock);
}
static TT_AI void cv_lock(void *lock, int kind)
{
    if (kind == CV_CS) tt_EnterCriticalSection((CRITICAL_SECTION *)lock);
    else if (kind == CV_SRW_SHARED) tt_AcquireSRWLockShared((SRWLOCK *)lock);
    else tt_AcquireSRWLockExclusive((SRWLOCK *)lock);
}

/* Outlined CV sleep path: enqueues waiter on cv_bucket(cv) BEFORE unlocking the caller's lock
 * (lock order: CS/SRW -> b->lock; wakers never take CS/SRW under b->lock), spins on private
 * w.woken with adaptive spin_misses, sleeps on ref-pinned tt_thread::wake_seq/wake_sleeping,
 * anchors finite deadline lazily once before the first futex wait, and re-acquires the lock. */
static WINAPI __attribute__((noinline)) TT_NOSP bool cv_sleep_slow(CONDITION_VARIABLE *cv, void *lock, int kind, const struct timespec *rel)
{
    LONG rec = 0;
    if (kind == CV_CS) { rec = ((CRITICAL_SECTION *)lock)->RecursionCount; ((CRITICAL_SECTION *)lock)->RecursionCount = 1; }
    if (rel && !rel->tv_sec && !rel->tv_nsec) {
        cv_unlock(lock, kind);
        cv_lock(lock, kind);
        if (kind == CV_CS) ((CRITICAL_SECTION *)lock)->RecursionCount = rec;
        return false;
    }
    if (rel && rel->tv_sec >= (time_t)(sizeof(time_t) == 4 ? 0x3FFFFFFF : 0x100000000LL)) rel = NULL;
    addr_bucket *b = cv_bucket(cv);
    tt_thread *me = tt_current();
    addr_waiter w;
    w.addr = cv;
    w.bucket = b;
    w.thread = me;
    w.prev = NULL;
    w.next = NULL;
    w.outer = me ? me->wait_q : NULL;
    w.woken = 0;
    w.linked = false;
    w.passed = 0;

    ablock(b);
    __atomic_add_fetch(&b->count, 1, __ATOMIC_SEQ_CST);
    addr_link(b, &w);
    if (me) __atomic_store_n(&me->wait_q, (void *)((uintptr_t)&w | 1), __ATOMIC_RELEASE);
    abunlock(b);

    cv_unlock(lock, kind);

    bool spun = false, woke = false;
    tt_wait_deadline dl;
    dl.armed = false;
    for (;;) {
        uint32_t seq = me ? __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE) : 0;
        if (__atomic_load_n(&w.woken, __ATOMIC_ACQUIRE)) {
            if (me) __atomic_store_n(&me->wait_q, w.outer, __ATOMIC_RELEASE);
            else while (__atomic_load_n(&w.woken, __ATOMIC_ACQUIRE) == 1) __builtin_ia32_pause();
            woke = true;
            goto relock;
        }
        if (!spun) {
            spun = true;
            if (spin_for_change(&w.woken, 0)) {
                if (me) __atomic_store_n(&me->wait_q, w.outer, __ATOMIC_RELEASE);
                else while (__atomic_load_n(&w.woken, __ATOMIC_ACQUIRE) == 1) __builtin_ia32_pause();
                woke = true;
                goto relock;
            }
        }
        const struct timespec *pabs = NULL;
        if (rel) {
            if (!dl.armed) {
                wait_deadline_init(&dl, rel);
            } else if (wait_deadline_expired(&dl, false)) {
                break;
            }
            pabs = &dl.mono;
        }
        int r = 0;
        if (me) {
            __atomic_exchange_n(&me->wake_sleeping, 1, __ATOMIC_SEQ_CST);
            if (!__atomic_load_n(&w.woken, __ATOMIC_ACQUIRE) && __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE) == seq)
                r = pabs ? ms_futex_wait_abs(&me->wake_seq, seq, pabs) : ms_futex_wait(&me->wake_seq, seq, NULL);
            __atomic_store_n(&me->wake_sleeping, 0, __ATOMIC_RELAXED);
        } else {
            if (!__atomic_load_n(&w.woken, __ATOMIC_ACQUIRE))
                r = pabs ? ms_futex_wait_abs(&w.woken, 0, pabs) : ms_futex_wait(&w.woken, 0, NULL);
        }
        if (__atomic_load_n(&w.woken, __ATOMIC_ACQUIRE)) {
            if (me) __atomic_store_n(&me->wait_q, w.outer, __ATOMIC_RELEASE);
            else while (__atomic_load_n(&w.woken, __ATOMIC_ACQUIRE) == 1) __builtin_ia32_pause();
            woke = true;
            goto relock;
        }
        if (rel && r != 0 && ms_errno() == ETIMEDOUT && wait_deadline_expired(&dl, true)) break;
    }
    ablock(b);
    woke = !w.linked;
    if (w.linked) {
        addr_unlink(b, &w);
        __atomic_store_n(&b->count, b->count - 1, __ATOMIC_RELAXED);
    }
    if (me) __atomic_store_n(&me->wait_q, w.outer, __ATOMIC_RELEASE);
    abunlock(b);
relock:
    cv_lock(lock, kind);
    if (kind == CV_CS) ((CRITICAL_SECTION *)lock)->RecursionCount = rec;
    return woke;
}

static WINAPI TT_NOSP void tt_InitializeConditionVariable(CONDITION_VARIABLE *cv) { TT_LEAF(); if (cv) cv->Ptr = NULL; }
static WINAPI TT_NOSP BOOL tt_SleepConditionVariableSRW(CONDITION_VARIABLE *cv, SRWLOCK *l, DWORD ms, ULONG flags)
{
    if (__builtin_expect(flags & ~1u, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    int kind = (flags & 1 /* CONDITION_VARIABLE_LOCKMODE_SHARED */) ? CV_SRW_SHARED : CV_SRW_EXCL;
    struct timespec ts;
    const struct timespec *prel = NULL;
    if (ms != INFINITE) {
        ts.tv_sec = (time_t)(ms / 1000);
        ts.tv_nsec = (long)(ms % 1000) * 1000000L;
        prel = &ts;
    }
    if (cv_sleep_slow(cv, l, kind, prel)) { tt_set_last_error(0); return TRUE; }
    tt_set_last_error(ERROR_TIMEOUT);
    return FALSE;
}
static WINAPI TT_NOSP BOOL tt_SleepConditionVariableCS(CONDITION_VARIABLE *cv, CRITICAL_SECTION *cs, DWORD ms)
{
    struct timespec ts;
    const struct timespec *prel = NULL;
    if (ms != INFINITE) {
        ts.tv_sec = (time_t)(ms / 1000);
        ts.tv_nsec = (long)(ms % 1000) * 1000000L;
        prel = &ts;
    }
    if (cv_sleep_slow(cv, cs, CV_CS, prel)) { tt_set_last_error(0); return TRUE; }
    tt_set_last_error(ERROR_TIMEOUT);
    return FALSE;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlSleepConditionVariableSRW(CONDITION_VARIABLE *cv, SRWLOCK *l, const LONGLONG *timeout, ULONG flags)
{
    if (__builtin_expect(flags & ~1u, 0)) return (NTSTATUS)0xC000000D;
    int kind = (flags & 1 /* CONDITION_VARIABLE_LOCKMODE_SHARED */) ? CV_SRW_SHARED : CV_SRW_EXCL;
    struct timespec ts; LONGLONG v;
    return cv_sleep_slow(cv, l, kind, nt_timeout_to_rel(timeout, &ts, &v)) ? 0 : nt_timed_out(v);
}
static WINAPI TT_NOSP NTSTATUS tt_RtlSleepConditionVariableCS(CONDITION_VARIABLE *cv, CRITICAL_SECTION *cs, const LONGLONG *timeout)
{
    struct timespec ts; LONGLONG v;
    return cv_sleep_slow(cv, cs, CV_CS, nt_timeout_to_rel(timeout, &ts, &v)) ? 0 : nt_timed_out(v);
}
static WINAPI TT_NOSP void tt_WakeConditionVariable(CONDITION_VARIABLE *cv)
{
    addr_bucket *b = cv_bucket(cv);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!__atomic_load_n(&b->count, __ATOMIC_ACQUIRE)) return;
    TT_COLD_CALL(cold_wake_address_single, b, cv);
}
static WINAPI TT_NOSP void tt_WakeAllConditionVariable(CONDITION_VARIABLE *cv)
{
    addr_bucket *b = cv_bucket(cv);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!__atomic_load_n(&b->count, __ATOMIC_ACQUIRE)) return;
    TT_COLD_CALL(cold_wake_address_all, b, cv);
}

/* ------------------------------------------------------------------ WaitOnAddress */

/* Outlined slow path: called only when *addr == *cmp. Returns true if woken or value changed;
 * false on timeout. rel == NULL means infinite; zero rel returns false immediately. */
static WINAPI __attribute__((noinline)) TT_NOSP bool wait_on_address_slow(volatile void *addr, const void *cmp, SIZE_T size, const struct timespec *rel)
{
    if (rel && !rel->tv_sec && !rel->tv_nsec) return false;
    if (rel && rel->tv_sec >= (time_t)(sizeof(time_t) == 4 ? 0x3FFFFFFF : 0x100000000LL)) rel = NULL;
    addr_bucket *b = bucket(addr);
    tt_thread *me = tt_current();
    addr_waiter w;
    w.addr = addr;
    w.bucket = b;
    w.thread = me;
    w.prev = NULL;
    w.next = NULL;
    w.outer = me ? me->wait_q : NULL;
    w.woken = 0;
    w.linked = false;
    w.passed = 0;

    /* Snapshot *cmp before taking b->lock (tt_nosuspend) so we never dereference cmp under the lock */
    uint64_t cmp_val = 0;
    switch (size) {
    case 1: cmp_val = *(const uint8_t *)cmp; break;
    case 2: cmp_val = *(const uint16_t *)cmp; break;
    case 4: cmp_val = *(const uint32_t *)cmp; break;
    default: cmp_val = *(const uint64_t *)cmp; break;
    }

    ablock(b);
    __atomic_add_fetch(&b->count, 1, __ATOMIC_SEQ_CST);
    uint64_t cur_val = 0;
    bool ok = addr_peek(addr, size, &cur_val);
    if (!ok || cur_val != cmp_val) {
        __atomic_store_n(&b->count, b->count - 1, __ATOMIC_RELAXED);
        abunlock(b);
        if (!ok) (void)addr_differs(addr, &cmp_val, size);   /* re-read outside lock/nosuspend so real AV unwinds cleanly */
        return true;
    }
    addr_link(b, &w);
    if (me) __atomic_store_n(&me->wait_q, (void *)((uintptr_t)&w | 1), __ATOMIC_RELEASE);
    abunlock(b);

    bool spun = false;
    tt_wait_deadline dl;
    dl.armed = false;
    for (;;) {
        uint32_t seq = me ? __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE) : 0;
        if (__atomic_load_n(&w.woken, __ATOMIC_ACQUIRE)) {
            if (me) __atomic_store_n(&me->wait_q, w.outer, __ATOMIC_RELEASE);
            else while (__atomic_load_n(&w.woken, __ATOMIC_ACQUIRE) == 1) __builtin_ia32_pause();
            return true;
        }
        if (!spun) {
            spun = true;
            if (spin_for_change(&w.woken, 0)) {
                if (me) __atomic_store_n(&me->wait_q, w.outer, __ATOMIC_RELEASE);
                else while (__atomic_load_n(&w.woken, __ATOMIC_ACQUIRE) == 1) __builtin_ia32_pause();
                return true;
            }
        }
        const struct timespec *pabs = NULL;
        if (rel) {
            if (!dl.armed) {
                wait_deadline_init(&dl, rel);
            } else if (wait_deadline_expired(&dl, false)) {
                break;
            }
            pabs = &dl.mono;
        }
        int r = 0;
        if (me) {
            __atomic_exchange_n(&me->wake_sleeping, 1, __ATOMIC_SEQ_CST);
            if (!__atomic_load_n(&w.woken, __ATOMIC_ACQUIRE) && __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE) == seq)
                r = pabs ? ms_futex_wait_abs(&me->wake_seq, seq, pabs) : ms_futex_wait(&me->wake_seq, seq, NULL);
            __atomic_store_n(&me->wake_sleeping, 0, __ATOMIC_RELAXED);
        } else {
            if (!__atomic_load_n(&w.woken, __ATOMIC_ACQUIRE))
                r = pabs ? ms_futex_wait_abs(&w.woken, 0, pabs) : ms_futex_wait(&w.woken, 0, NULL);
        }
        if (__atomic_load_n(&w.woken, __ATOMIC_ACQUIRE)) {
            if (me) __atomic_store_n(&me->wait_q, w.outer, __ATOMIC_RELEASE);
            else while (__atomic_load_n(&w.woken, __ATOMIC_ACQUIRE) == 1) __builtin_ia32_pause();
            return true;
        }
        if (rel && r != 0 && ms_errno() == ETIMEDOUT && wait_deadline_expired(&dl, true)) break;
    }
    ablock(b);
    bool woke = !w.linked;
    if (w.linked) {
        addr_unlink(b, &w);
        __atomic_store_n(&b->count, b->count - 1, __ATOMIC_RELAXED);
    }
    if (me) __atomic_store_n(&me->wait_q, w.outer, __ATOMIC_RELEASE);
    abunlock(b);
    return woke;
}
static WINAPI __attribute__((noinline)) TT_NOSP bool wait_on_address_ms_slow(volatile void *addr, const void *cmp, SIZE_T size, DWORD ms)
{
    if (ms == INFINITE) return wait_on_address_slow(addr, cmp, size, NULL);
    struct timespec ts = { (time_t)(ms / 1000), (long)(ms % 1000) * 1000000L };
    return wait_on_address_slow(addr, cmp, size, &ts);
}
/* AddressSize 1, 2, 4 or 8 (and non-NULL pointers); anything else: ERROR_INVALID_PARAMETER */
static WINAPI TT_NOSP BOOL tt_WaitOnAddress(volatile void *addr, void *cmp, SIZE_T size, DWORD ms)
{
    if (__builtin_expect(!addr || !cmp || (size != 1 && size != 2 && size != 4 && size != 8), 0)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (addr_differs(addr, cmp, size)) return TRUE;
    if (ms != 0 && wait_on_address_ms_slow(addr, cmp, size, ms)) return TRUE;
    tt_set_last_error(ERROR_TIMEOUT);
    return FALSE;
}
static WINAPI __attribute__((noinline)) TT_NOSP NTSTATUS wait_on_address_nt_slow(volatile void *addr, const void *cmp, SIZE_T size, const LONGLONG *timeout)
{
    struct timespec ts; LONGLONG v;
    return wait_on_address_slow(addr, cmp, size, nt_timeout_to_rel(timeout, &ts, &v)) ? 0 : nt_timed_out(v);
}
/* ntdll's form: an NT timeout (NULL: none, negative: relative 100 ns units, positive: absolute system time)
 * and an NTSTATUS. Bug: the export was an alias of kernel32's WaitOnAddress, so the timeout pointer was
 * taken for a millisecond count, a wrong size was not rejected with a status, and the BOOL came back as
 * the status: a timeout read as STATUS_SUCCESS and a wake as 1. */
static WINAPI TT_NOSP NTSTATUS tt_RtlWaitOnAddress(volatile void *addr, void *cmp, SIZE_T size, const LONGLONG *timeout)
{
    if (__builtin_expect(!addr || !cmp || (size != 1 && size != 2 && size != 4 && size != 8), 0))
        return (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    if (addr_differs(addr, cmp, size)) return 0;
    return wait_on_address_nt_slow(addr, cmp, size, timeout);
}
static WINAPI TT_NOSP void tt_WakeByAddressAll(void *addr)
{
    addr_bucket *b = bucket(addr);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!__atomic_load_n(&b->count, __ATOMIC_ACQUIRE)) return;
    TT_COLD_CALL(cold_wake_address_all, b, addr);
}
static WINAPI TT_NOSP void tt_WakeByAddressSingle(void *addr)
{
    addr_bucket *b = bucket(addr);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!__atomic_load_n(&b->count, __ATOMIC_ACQUIRE)) return;
    TT_COLD_CALL(cold_wake_address_single, b, addr);
}

/* ------------------------------------------------------------------ InitOnce */
/* state: 0 = uninit, 1 = in progress, 2 = done (context in upper bits), 3 = in progress (async:
 * several threads may race to initialise, the first InitOnceComplete wins). Flags:
 * INIT_ONCE_CHECK_ONLY 1, INIT_ONCE_ASYNC 2, INIT_ONCE_INIT_FAILED 4. */
typedef union { void *Ptr; } INIT_ONCE;
TT_COLD_FN static uintptr_t init_once_wait(uintptr_t p, uintptr_t v) { return (uintptr_t)tt_WaitOnAddress((void *)p, &v, sizeof v, INFINITE); }

TT_COLD_FN TT_NOSP static uintptr_t init_once_bad_fault(uintptr_t write, uintptr_t)
{
    const bool gp = tt_peek_fault_vm < 0;
    ULONG_PTR info[2] = { !gp && write, gp ? ~(ULONG_PTR)0 : (ULONG_PTR)tt_peek_fault_addr };
    tt_RaiseException(tt_peek_fault_vm == 1 ? 0x80000001u : 0xC0000005u, 0, 2, info);
    return FALSE;
}

/* Fault-safe CAS on guest INIT_ONCE::Ptr: 1 = swapped, 0 = mismatch (*exp updated), -1 = fault. */
static inline int init_once_try_cas(uintptr_t *a, uintptr_t *exp, uintptr_t des)
{
#ifdef __SANITIZE_THREAD__
    if (!tt_touch_write_byte(a)) return -1;
    return __atomic_compare_exchange_n(a, exp, des, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) ? 1 : 0;
#else
    bool ok;
    __asm__ goto("1: lock cmpxchg %3, %1\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : "=@ccz"(ok), "+m"(*a), "+a"(*exp)
                 : "r"(des)
                 : "cc", "memory"
                 : fault);
    return ok ? 1 : 0;
fault:
    return -1;
#endif
}

/* Fault-safe InitOnceComplete (no LastError clobber, safe under tt_nosuspend):
 * 1 = transitioned & woke waiters, 0 = not in progress / mode mismatch, -1 = guest fault. */
static inline int init_once_complete_safe(INIT_ONCE *once, DWORD flags, void *ctx)
{
    uintptr_t *p = (uintptr_t *)&once->Ptr;
    uintptr_t nv = (flags & 4) ? 0 : ((uintptr_t)ctx | 2);
    void *vp = NULL;
    if (!tt_peek_ptr(p, &vp)) return -1;
    __atomic_signal_fence(__ATOMIC_ACQUIRE);
    uintptr_t v = (uintptr_t)vp;
    for (;;) {
        if ((v & 3) == 1 || (v & 3) == 3) {
            if (((v & 3) == 3 && !(flags & 2)) || ((v & 3) == 1 && (flags & 2))) return 0;
            int r = init_once_try_cas(p, &v, nv);
            if (r == 1) { tt_WakeByAddressAll(p); return 1; }
            if (r < 0) return -1;
            continue;
        }
        return 0;
    }
}

static inline BOOL init_once_store_pending(BOOL *pending, BOOL val, bool probe_pending)
{
    if (probe_pending) {
        NTSTATUS st = 0;
        if (__builtin_expect(!tt_probe_write_range(pending, sizeof(BOOL), &st), 0))
            return (BOOL)TT_COLD_CALL(init_once_bad_fault, 1, 0);
        if (__builtin_expect(!tt_poke(pending, val), 0))
            return (BOOL)TT_COLD_CALL(init_once_bad_fault, 1, 0);
        return TRUE;
    }
    *pending = val;
    return TRUE;
}

static WINAPI BOOL init_once_begin_impl(INIT_ONCE *once, DWORD flags, BOOL *pending, void **ctx, bool probe_pending)
{
    if (!once || (flags & ~3u) || (flags & 3u) == 3u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    uintptr_t *p = (uintptr_t *)&once->Ptr;
    if (flags & 1 /* CHECK_ONLY: never begins an initialisation */) {
        void *vp = NULL;
        if (__builtin_expect(!tt_peek_ptr(p, &vp), 0))
            return (BOOL)TT_COLD_CALL(init_once_bad_fault, 0, 0);
        __atomic_signal_fence(__ATOMIC_ACQUIRE);
        uintptr_t v = (uintptr_t)vp;
        if ((v & 3) != 2) { tt_set_last_error(31 /* ERROR_GEN_FAILURE: STATUS_UNSUCCESSFUL */); return FALSE; }
        if (ctx && __builtin_expect(!tt_poke(ctx, (void *)(v & ~(uintptr_t)3)), 0))
            return (BOOL)TT_COLD_CALL(init_once_bad_fault, 1, 0);
        return init_once_store_pending(pending, FALSE, probe_pending);
    }
    for (;;) {
        void *vp = NULL;
        if (__builtin_expect(!tt_peek_ptr(p, &vp), 0))
            return (BOOL)TT_COLD_CALL(init_once_bad_fault, 0, 0);
        __atomic_signal_fence(__ATOMIC_ACQUIRE);
        uintptr_t v = (uintptr_t)vp;
        switch (v & 3) {
        case 0:
            if (probe_pending) {
                NTSTATUS st = 0;
                if (__builtin_expect(!tt_probe_write_range(pending, sizeof(BOOL), &st), 0))
                    return (BOOL)TT_COLD_CALL(init_once_bad_fault, 1, 0);
            }
            {
                int cr = init_once_try_cas(p, &v, (flags & 2) ? 3 : 1);
                if (__builtin_expect(cr < 0, 0))
                    return (BOOL)TT_COLD_CALL(init_once_bad_fault, 1, 0);
                if (cr == 1) {
                    if (probe_pending) {
                        if (__builtin_expect(!tt_poke(pending, (BOOL)TRUE), 0)) {
                            const int fvm = tt_peek_fault_vm;
                            const uintptr_t fa = tt_peek_fault_addr;
                            if (!(flags & 2)) {
                                uintptr_t exp = 1;
                                if (init_once_try_cas(p, &exp, 0) == 1)
                                    tt_WakeByAddressAll(p);
                            }
                            tt_peek_fault_vm = fvm;
                            tt_peek_fault_addr = fa;
                            return (BOOL)TT_COLD_CALL(init_once_bad_fault, 1, 0);
                        }
                        return TRUE;
                    }
                    *pending = TRUE;
                    return TRUE;
                }
            }
            continue;
        case 1:   /* a synchronous initialisation in progress: wait for it */
            if (flags & 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            TT_COLD_CALL(init_once_wait, p, v);
            continue;
        case 2:
            if (ctx && __builtin_expect(!tt_poke(ctx, (void *)(v & ~(uintptr_t)3)), 0))
                return (BOOL)TT_COLD_CALL(init_once_bad_fault, 1, 0);
            return init_once_store_pending(pending, FALSE, probe_pending);
        default:  /* an asynchronous one: only async callers may join */
            if (!(flags & 2)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            return init_once_store_pending(pending, TRUE, probe_pending);
        }
    }
}

static WINAPI BOOL tt_InitOnceBeginInitialize(INIT_ONCE *once, DWORD flags, BOOL *pending, void **ctx)
{
    return init_once_begin_impl(once, flags, pending, ctx, true);
}
static WINAPI BOOL tt_InitOnceComplete(INIT_ONCE *once, DWORD flags, void *ctx)
{
    if (!once || (flags & ~6u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    uintptr_t *p = (uintptr_t *)&once->Ptr, nv;
    if ((uintptr_t)ctx & 3) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags & 4 /* INIT_FAILED */) {
        if (ctx || (flags & 2)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        nv = 0;
    } else nv = (uintptr_t)ctx | 2;
    for (;;) {
        void *vp = NULL;
        if (__builtin_expect(!tt_peek_ptr(p, &vp), 0))
            return (BOOL)TT_COLD_CALL(init_once_bad_fault, 0, 0);
        __atomic_signal_fence(__ATOMIC_ACQUIRE);
        uintptr_t v = (uintptr_t)vp;
        if ((v & 3) == 1 || (v & 3) == 3) {
            if (((v & 3) == 3 && !(flags & 2)) || ((v & 3) == 1 && (flags & 2))) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            int cr = init_once_try_cas(p, &v, nv);
            if (__builtin_expect(cr < 0, 0))
                return (BOOL)TT_COLD_CALL(init_once_bad_fault, 1, 0);
            if (cr == 0) continue;
            tt_WakeByAddressAll(p);
            return TRUE;
        }
        tt_set_last_error(31 /* ERROR_GEN_FAILURE: nothing in progress */);
        return FALSE;
    }
}
typedef BOOL (WINAPI *init_once_fn)(INIT_ONCE *, void *, void **);
struct init_once_call { INIT_ONCE *once; init_once_fn fn; void *param; void **ctx; };
TT_COLD_FN static uintptr_t init_once_slow(uintptr_t a, uintptr_t)   /* not done yet: wait, or run the function */
{
    const init_once_call *c = (const init_once_call *)a;
    INIT_ONCE *once = c->once;
    init_once_fn fn = c->fn;
    void *param = c->param;
    void **ctx = c->ctx;
    BOOL pending;
    if (!init_once_begin_impl(once, 0, &pending, ctx, false)) return FALSE;
    if (!pending) return TRUE;
    if (!tt_code_callable((const void *)fn)) {
        init_once_complete_safe(once, 4, NULL);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    void *v = NULL;
    if (ctx && __builtin_expect(!tt_peek_ptr(ctx, &v), 0)) {
        const int fvm = tt_peek_fault_vm;
        const uintptr_t fa = tt_peek_fault_addr;
        init_once_complete_safe(once, 4, NULL);
        tt_peek_fault_vm = fvm;
        tt_peek_fault_addr = fa;
        return TT_COLD_CALL(init_once_bad_fault, 0, 0);
    }
    BOOL ok;
    /* Win11 26100 parity (callback_exceptions_1440 NEVER_BACK): no SEH/thread-end unwind cleanup;
     * if InitFn unwinds or terminates, INIT_ONCE remains in-progress (state 1). */
    { tt::AppCall app; ok = fn(once, param, &v); }
    if (ok) {
        if ((uintptr_t)v & 3) {
            /* Win11 26100: low 2 bits reserved (INIT_ONCE_CTX_RESERVED_BITS == 2); RtlRunOnceComplete
             * returns STATUS_INVALID_PARAMETER_3 and RtlRunOnceExecuteOnce raises it via RtlRaiseStatus. */
            init_once_complete_safe(once, 4, NULL);
            tt_RaiseException(0xC00000F1u /* STATUS_INVALID_PARAMETER_3 */, 1 /* EXCEPTION_NONCONTINUABLE */, 0, nullptr);
            return FALSE;
        }
        int r = init_once_complete_safe(once, 0, v);
        if (__builtin_expect(r < 0, 0))
            return TT_COLD_CALL(init_once_bad_fault, 1, 0);
        if (ctx && __builtin_expect(!tt_poke(ctx, v), 0))
            return TT_COLD_CALL(init_once_bad_fault, 1, 0);
        return TRUE;
    }
    init_once_complete_safe(once, 4, NULL);
    return FALSE;
}
/* (no stack protector: its check would be a call; the struct is only read by the callee) */
__attribute__((no_stack_protector)) static WINAPI BOOL tt_InitOnceExecuteOnce(INIT_ONCE *once, init_once_fn fn, void *param, void **ctx)
{
    if (__builtin_expect(!once, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    void *vp = NULL;
    if (__builtin_expect(!tt_peek_ptr(&once->Ptr, &vp), 0))
        return (BOOL)TT_COLD_CALL(init_once_bad_fault, 0, 0);
    __atomic_signal_fence(__ATOMIC_ACQUIRE);
    uintptr_t v = (uintptr_t)vp;
    if ((v & 3) == 2) {   /* done: the common case, a leaf (TT_COLD_CALL) */
        if (ctx && __builtin_expect(!tt_poke(ctx, (void *)(v & ~(uintptr_t)3)), 0))
            return (BOOL)TT_COLD_CALL(init_once_bad_fault, 1, 0);
        return TRUE;
    }
    if (__builtin_expect(!fn, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    init_once_call c = { once, fn, param, ctx };
    return (BOOL)TT_COLD_CALL(init_once_slow, &c, 0);
}
static WINAPI TT_NOSP void tt_InitOnceInitialize(INIT_ONCE *once) { TT_LEAF(); if (once) once->Ptr = NULL; }

/* ------------------------------------------------------------------ TLS / FLS */

static uint8_t tls_used_fallback[TLS_MINIMUM_AVAILABLE + TLS_EXPANSION_SLOTS];
static pthread_mutex_t tls_lock = PTHREAD_MUTEX_INITIALIZER;

static inline uint8_t *tls_live_peb(void)
{
    uint8_t *teb = tt_teb();
    if (!teb) return tt_peb;
    void *p = NULL;
    return tt_peek_ptr(teb + TEB_Peb, &p) ? (uint8_t *)p : NULL;
}
static ULONG *tls_bitmap_words(uint8_t *peb, bool expansion, DWORD *bits_out)
{
    if (!peb) return NULL;
    void *bm_ptr = NULL;
    if (!tt_peek_ptr(peb + (expansion ? PEB_TlsExpansionBitmap : PEB_TlsBitmap), &bm_ptr)) return NULL;
    DWORD max_bits = expansion ? TLS_EXPANSION_SLOTS : TLS_MINIMUM_AVAILABLE;
    if (bm_ptr) {
        tt_peb_bitmap bm{};
        if (!tt_peek_copy(&bm, bm_ptr, sizeof bm)) return NULL;
        if (bm.buf && bm.bits) {
            if (bits_out) *bits_out = bm.bits < max_bits ? bm.bits : max_bits;
            return (ULONG *)bm.buf;
        }
    }
    if (bits_out) *bits_out = max_bits;
    return (ULONG *)(peb + (expansion ? PEB_TlsExpansionBitmapBits : PEB_TlsBitmapBits));
}
static bool tls_bit_get(DWORD i)
{
    uint8_t *peb = tls_live_peb();
    if (!peb) return tls_used_fallback[i] != 0;
    bool exp = i >= TLS_MINIMUM_AVAILABLE;
    DWORD idx = exp ? i - TLS_MINIMUM_AVAILABLE : i, cap = 0;
    ULONG *w = tls_bitmap_words(peb, exp, &cap);
    if (!w || idx >= cap) return true;
    ULONG word = 0;
    if (!tt_peek_u32(&w[idx / 32], &word)) return true;
    return (word & (1u << (idx % 32))) != 0;
}
static void tls_bit_set_peb(uint8_t *peb, DWORD i, bool set)
{
    tls_used_fallback[i] = set ? 1 : 0;
    if (!peb) return;
    bool exp = i >= TLS_MINIMUM_AVAILABLE;
    DWORD idx = exp ? i - TLS_MINIMUM_AVAILABLE : i, cap = 0;
    ULONG *w = tls_bitmap_words(peb, exp, &cap);
    if (!w || idx >= cap) return;
    ULONG word = 0;
    if (!tt_peek_u32(&w[idx / 32], &word)) return;
    if (set) word |= 1u << (idx % 32); else word &= ~(1u << (idx % 32));
    tt_poke(&w[idx / 32], word);
}
static void tls_bit_set(DWORD i, bool set) { tls_bit_set_peb(tls_live_peb(), i, set); }
/* ntdll!_errno lives in TLS slot 16 on Windows; slot 0 is reserved on WinXP SP2+ / Win11 */
void tt_tls_init_peb(void)
{
    pthread_mutex_lock(&tls_lock);
    tls_bit_set_peb(tt_peb, 0, true);
    tls_bit_set_peb(tt_peb, 16, true);
    pthread_mutex_unlock(&tls_lock);
}
static constexpr DWORD TLS_TOTAL = TLS_MINIMUM_AVAILABLE + TLS_EXPANSION_SLOTS;
/* the first index that is not in use, 32 at a time (bug: each was asked for by itself, 1000 used ones cost 1000 guarded copies);
 * TLS_TOTAL: none */
static DWORD tls_first_free(void)
{
    uint8_t *peb = tls_live_peb();
    if (!peb) {
        const void *f = memchr(tls_used_fallback, 0, TLS_TOTAL);
        return f ? (DWORD)((const uint8_t *)f - tls_used_fallback) : TLS_TOTAL;
    }
    for (DWORD base : { (DWORD)0, (DWORD)TLS_MINIMUM_AVAILABLE }) {
        DWORD cap = 0;
        ULONG *w = tls_bitmap_words(peb, base != 0, &cap), word;
        for (DWORD i = 0; w && i < cap; i += 32) {
            if (!tt_peek_u32(&w[i / 32], &word) || word == ~0u) continue;
            DWORD bit = i + (DWORD)__builtin_ctz(~word);
            if (bit < cap) return base + bit;
        }
    }
    return TLS_TOTAL;
}
static WINAPI __attribute__((noinline)) DWORD tls_alloc_slow_ms(void)
{
    pthread_mutex_lock(&tls_lock);
    if (DWORD i = tls_first_free(); i < TLS_TOTAL) {
        tls_bit_set(i, true);
        pthread_mutex_unlock(&tls_lock);
        /* new slots start out zero in every thread */
        {
            tt::SysvScopedRdLock rlk(tt_threads_lock);
            for (tt_thread *t = tt_threads; t; t = t->next) {
                uint8_t *teb = __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE);
                if (!teb) continue;
                void *zero = NULL;
                if (i < TLS_MINIMUM_AVAILABLE) {
                    tt_poke((void **)(teb + TEB_TlsSlots) + i, zero);
                } else {
                    void *exp = NULL;
                    if (tt_peek_ptr(teb + TEB_TlsExpansionSlots, &exp) && exp)
                        tt_poke((void **)exp + (i - TLS_MINIMUM_AVAILABLE), zero);
                }
            }
        }
        return i;
    }
    pthread_mutex_unlock(&tls_lock);
    tt_set_last_error(ERROR_NO_MORE_ITEMS);
    return 0xFFFFFFFF;
}
static WINAPI TT_NOSP DWORD tt_TlsAlloc(void) { return tls_alloc_slow_ms(); }
/* an index that is not allocated (out of range, freed already): ERROR_INVALID_PARAMETER */
static WINAPI __attribute__((noinline)) BOOL tls_free_slow_ms(DWORD i)
{
    pthread_mutex_lock(&tls_lock);
    bool ok = tls_bit_get(i);
    if (ok) tls_bit_set(i, false);
    pthread_mutex_unlock(&tls_lock);
    if (!ok) tt_set_last_error(ERROR_INVALID_PARAMETER);
    return ok;
}
static WINAPI TT_NOSP BOOL tt_TlsFree(DWORD i)
{
    if (__builtin_expect(i >= TLS_TOTAL || i == 16, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return tls_free_slow_ms(i);
}
static WINAPI TT_NOSP void *tt_TlsGetValue(DWORD i)
{
    tt_set_last_error(0);
    uint8_t *teb = tt_teb();
    if (i < TLS_MINIMUM_AVAILABLE) return ((void **)(teb + TEB_TlsSlots))[i];
    if (i < TLS_MINIMUM_AVAILABLE + TLS_EXPANSION_SLOTS) {
        void **exp = *(void ***)(teb + TEB_TlsExpansionSlots);
        return exp ? exp[i - TLS_MINIMUM_AVAILABLE] : NULL;
    }
    ms_bad_param();
    return NULL;
}
TT_COLD_FN static TT_NOSP uintptr_t tls_alloc_expansion_slow(uintptr_t teb_p, uintptr_t)
{
    void **exp = (void **)tt_heap_alloc(TLS_EXPANSION_SLOTS * sizeof(void *), true);
    if (!exp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    *(void ***)((uint8_t *)teb_p + TEB_TlsExpansionSlots) = exp;
    return (uintptr_t)exp;
}
static WINAPI TT_NOSP BOOL tt_TlsSetValue(DWORD i, void *v)
{
    uint8_t *teb = tt_teb();
    if (i < TLS_MINIMUM_AVAILABLE) { ((void **)(teb + TEB_TlsSlots))[i] = v; return TRUE; }
    if (i < TLS_MINIMUM_AVAILABLE + TLS_EXPANSION_SLOTS) {
        void **exp = *(void ***)(teb + TEB_TlsExpansionSlots);
        if (__builtin_expect(!exp, 0)) {
            exp = (void **)TT_COLD_CALL(tls_alloc_expansion_slow, (uintptr_t)teb, 0);
            if (!exp) return FALSE;
        }
        exp[i - TLS_MINIMUM_AVAILABLE] = v;
        return TRUE;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

/* FLS: Win10 18312+ / Win11 chunked GLOBAL_FLS_DATA + TEB_FLS_DATA layout (8 chunks of sizes
 * 0x10 << c = 4080 total slots, max index 0xFEF; slot 0 permanently reserved with callback ~0).
 * Every thread/fiber with values has a TEB_FLS_DATA on the process heap pointed to by TEB::FlsSlots
 * and linked on g_fls_data.fls_list_head, so FlsFree runs callbacks and clears values across all
 * fibers and guest code inspecting TEB::FlsSlots sees the exact Win11 structure. */
#define FLS_CHUNKS 8
#define FLS_MAX 0xFF0u
typedef void (WINAPI *fls_cb_t)(void *);
struct FLS_LIST_ENTRY_ { FLS_LIST_ENTRY_ *Flink, *Blink; };
struct FLS_CALLBACK_ { void *unknown; void *callback; }; /* ~0 = NULL cb, NULL = free */
struct FLS_INFO_CHUNK_ {
    ULONG count;
    FLS_CALLBACK_ callbacks[1];
};
struct GLOBAL_FLS_DATA_ {
    FLS_INFO_CHUNK_ *fls_callback_chunks[FLS_CHUNKS];
    FLS_LIST_ENTRY_  fls_list_head;
    ULONG            fls_high_index;
};
struct TEB_FLS_DATA_ {
    FLS_LIST_ENTRY_  fls_list_entry;
    void           **fls_data_chunks[FLS_CHUNKS];
    bool             unlinked;   /* host-private trailing flag (preserves Win11 offsets & Flink/Blink invariant) */
};
static_assert(offsetof(FLS_INFO_CHUNK_, callbacks) == sizeof(ULONG_PTR), "FLS_INFO_CHUNK layout");
static_assert(offsetof(TEB_FLS_DATA_, fls_list_entry) == 0, "TEB_FLS_DATA list entry offset");

static GLOBAL_FLS_DATA_ g_fls_data = {
    { nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr },
    { &g_fls_data.fls_list_head, &g_fls_data.fls_list_head },
    0
};
static pthread_mutex_t fls_list_lock = PTHREAD_MUTEX_INITIALIZER;   /* after tls_lock */
static constexpr size_t TEB_FlsSlots_off = TT_64 ? 0x17C8 : 0xFB4;

static TT_AI unsigned fls_chunk_size(unsigned c) { return 0x10u << c; }
static TT_AI unsigned fls_chunk_of(DWORD idx, unsigned *in_c)
{
    unsigned c = (31u ^ (unsigned)__builtin_clz(idx + 0x10u)) - 4u;   /* chunk c starts at index 16 * (2^c - 1) */
    *in_c = idx + 0x10u - (0x10u << c);
    return c;
}
static TT_AI TEB_FLS_DATA_ *fls_cur_get(void) { return TEB_FIELD(TEB_FLS_DATA_ *, TEB_FlsSlots_off); }
static inline void fls_cur_set(TEB_FLS_DATA_ *d) { TEB_FIELD(TEB_FLS_DATA_ *, TEB_FlsSlots_off) = d; }
static FLS_LIST_ENTRY_ *fls_retired_head = nullptr;   /* fls_list_lock */
static uint32_t fls_retired_pending = 0;
struct fls_free_ctx;
static fls_free_ctx *g_fls_retired_ctxs = nullptr;
static void fls_drain_retired_ctxs(void);
static void fls_free_chunks_and_block(TEB_FLS_DATA_ *d)
{
    for (unsigned c = 0; c < FLS_CHUNKS; c++) {
        if (d->fls_data_chunks[c]) {
            tt_heap_free(d->fls_data_chunks[c]);
            d->fls_data_chunks[c] = NULL;
        }
    }
    tt_heap_free(d);
}
static void fls_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_fls_drain_hook, fls_drain_retired)
static void fls_repush_retired(void *p)
{
    auto *list = static_cast<FLS_LIST_ENTRY_ *>(p);
    if (!list) return;
    FLS_LIST_ENTRY_ *tail = list;
    while (tail->Flink) tail = tail->Flink;
    {
        tt::PlainLock l(fls_list_lock);
        tail->Flink = fls_retired_head;
        fls_retired_head = list;
        __atomic_store_n(&fls_retired_pending, 1u, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_fls_drain_hook);
}
static void fls_drain_retired(void)
{
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        if (__atomic_load_n(&fls_retired_pending, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&g_fls_retired_ctxs, __ATOMIC_ACQUIRE))
            tt_retire_drain_mark(&g_fls_drain_hook);
        return;
    }
    fls_drain_retired_ctxs();
    if (__builtin_expect(!__atomic_load_n(&fls_retired_pending, __ATOMIC_ACQUIRE), 1)) return;
    tt::UnwindUndo repush(nullptr, fls_repush_retired, /*at_end=*/true);
    FLS_LIST_ENTRY_ *list = nullptr;
    {
        tt::SysvScopedLock l(fls_list_lock);
        list = fls_retired_head;
        fls_retired_head = nullptr;
        __atomic_store_n(&fls_retired_pending, 0u, __ATOMIC_RELEASE);
        repush.held(list);
    }
    while (list) {
        FLS_LIST_ENTRY_ *cur = list;
        {
            tt::NoStop ns;
            list = cur->Flink;
            repush.held(list);
            cur->Flink = nullptr;
        }
        fls_free_chunks_and_block((TEB_FLS_DATA_ *)cur);
    }
    repush.end();
}
static void fls_drain_retired_undo(void *) { fls_drain_retired(); }
static WINAPI __attribute__((noinline, cold)) TEB_FLS_DATA_ *ms_fls_block_new(void)
{
    fls_drain_retired();
    TEB_FLS_DATA_ *d = (TEB_FLS_DATA_ *)tt_heap_alloc(sizeof *d, true);
    if (!d) return NULL;
    pthread_mutex_lock(&fls_list_lock);
    d->fls_list_entry.Flink = &g_fls_data.fls_list_head;
    d->fls_list_entry.Blink = g_fls_data.fls_list_head.Blink;
    g_fls_data.fls_list_head.Blink->Flink = &d->fls_list_entry;
    g_fls_data.fls_list_head.Blink = &d->fls_list_entry;
    pthread_mutex_unlock(&fls_list_lock);
    fls_cur_set(d);
    return d;
}
static WINAPI __attribute__((noinline, cold)) void **ms_fls_chunk_new(TEB_FLS_DATA_ *d, unsigned c)
{
    void **dc = (void **)tt_heap_alloc(sizeof(void *) * (fls_chunk_size(c) + 1), true);
    if (dc) __atomic_store_n(&d->fls_data_chunks[c], dc, __ATOMIC_RELEASE);
    return dc;
}

static WINAPI __attribute__((noinline)) DWORD fls_alloc_slow_ms(fls_cb_t cb)
{
    if (cb && !tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0xFFFFFFFF; }
    for (;;) {
        pthread_mutex_lock(&tls_lock);
        if (!g_fls_data.fls_callback_chunks[0]) {
            pthread_mutex_unlock(&tls_lock);
            FLS_INFO_CHUNK_ *c0 = (FLS_INFO_CHUNK_ *)tt_heap_alloc(
                sizeof(ULONG_PTR) + sizeof(FLS_CALLBACK_) * fls_chunk_size(0), true);
            if (!c0) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0xFFFFFFFF; }
            c0->count = 1;
            c0->callbacks[0].callback = (void *)~(ULONG_PTR)0;
            pthread_mutex_lock(&tls_lock);
            if (!g_fls_data.fls_callback_chunks[0]) {
                __atomic_store_n(&g_fls_data.fls_callback_chunks[0], c0, __ATOMIC_RELEASE);
            } else {
                pthread_mutex_unlock(&tls_lock);
                tt_heap_free(c0);
                continue;
            }
        }
        DWORD base = 0;
        unsigned need_chunk = FLS_CHUNKS;
        for (unsigned c = 0; c < FLS_CHUNKS; c++) {
            unsigned sz = fls_chunk_size(c);
            FLS_INFO_CHUNK_ *ch = g_fls_data.fls_callback_chunks[c];
            if (!ch) { need_chunk = c; break; }
            if (ch->count < sz) {
                unsigned start = (c == 0) ? 1u : 0u;
                for (unsigned j = start; j < sz; j++) {
                    if (!ch->callbacks[j].callback) {
                        ch->callbacks[j].unknown = NULL;
                        __atomic_store_n(&ch->callbacks[j].callback, cb ? (void *)cb : (void *)~(ULONG_PTR)0, __ATOMIC_RELEASE);
                        ch->count++;
                        DWORD idx = base + j;
                        if (idx > g_fls_data.fls_high_index)
                            __atomic_store_n(&g_fls_data.fls_high_index, idx, __ATOMIC_RELEASE);
                        pthread_mutex_unlock(&tls_lock);
                        if (!fls_cur_get()) ms_fls_block_new();
                        return idx;
                    }
                }
            }
            base += sz;
        }
        pthread_mutex_unlock(&tls_lock);
        if (need_chunk < FLS_CHUNKS) {
            unsigned sz = fls_chunk_size(need_chunk);
            FLS_INFO_CHUNK_ *nch = (FLS_INFO_CHUNK_ *)tt_heap_alloc(sizeof(ULONG_PTR) + sizeof(FLS_CALLBACK_) * sz, true);
            if (!nch) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0xFFFFFFFF; }
            pthread_mutex_lock(&tls_lock);
            if (!g_fls_data.fls_callback_chunks[need_chunk]) {
                __atomic_store_n(&g_fls_data.fls_callback_chunks[need_chunk], nch, __ATOMIC_RELEASE);
                pthread_mutex_unlock(&tls_lock);
            } else {
                pthread_mutex_unlock(&tls_lock);
                tt_heap_free(nch);
            }
            continue;
        }
        tt_set_last_error(ERROR_NO_MORE_ITEMS);
        return 0xFFFFFFFF;
    }
}
static WINAPI TT_NOSP DWORD tt_FlsAlloc(fls_cb_t cb) { return fls_alloc_slow_ms(cb); }
static constexpr ULONG_PTR FLS_CB_FREEING_ = ~(ULONG_PTR)1;
/* The callbacks in progress of ending threads and deleted fibers (tls_lock): FlsFree waits for those of its slot (recorded,
 * q1440.fls.while_the_callback_runs.*; bug: a DLL unloaded right after its FlsFree was executed after its unmap) */
struct fls_run { DWORD slot; uint64_t thread; TEB_FLS_DATA_ *data; uint64_t seq; bool pinned; };
static std::vector<fls_run> fls_runs;
static uint64_t fls_run_seq;
static uint32_t fls_runs_n, fls_waits;
static pthread_cond_t fls_cond = PTHREAD_COND_INITIALIZER;
static inline void *fls_slot_pin_key(DWORD slot)
{
    unsigned in_c = 0, c = fls_chunk_of(slot, &in_c);
    FLS_INFO_CHUNK_ *ch = g_fls_data.fls_callback_chunks[c];
    return ch ? (void *)&ch->callbacks[in_c] : nullptr;
}
static uint64_t fls_run_begin(DWORD slot, TEB_FLS_DATA_ *data)
{
    if (!tt::try_vec_grow(fls_runs, fls_runs.size() + 1)) return 0;
    void *key = fls_slot_pin_key(slot);
    bool pinned = key && tt_pin_add(key);
    if (!(uintptr_t)++fls_run_seq) ++fls_run_seq;
    uint64_t seq = fls_run_seq;
    fls_runs.push_back({ slot, tt_current()->serial, data, seq, pinned });
    __atomic_store_n(&fls_runs_n, (uint32_t)fls_runs.size(), __ATOMIC_RELEASE);
    return seq;
}
static bool fls_run_active(DWORD slot, TEB_FLS_DATA_ *data)
{
    for (const fls_run &r : fls_runs) if (r.slot == slot && r.data == data) return true;
    return false;
}
static bool fls_run_pop_at(size_t k, bool drop_pin)
{
    bool freed = false;
    if (drop_pin && fls_runs[k].pinned) {
        if (void *key = fls_slot_pin_key(fls_runs[k].slot)) tt_pin_drop(key);
    }
    if (TEB_FLS_DATA_ *d = fls_runs[k].data) {
        unsigned in_c = 0, c = fls_chunk_of(fls_runs[k].slot, &in_c);
        if (void **dc = __atomic_load_n(&d->fls_data_chunks[c], __ATOMIC_ACQUIRE))
            __atomic_store_n(&dc[in_c + 1], (void *)NULL, __ATOMIC_RELEASE);
    } else {
        freed = true;
    }
    fls_runs[k] = fls_runs.back();
    fls_runs.pop_back();
    return freed;
}
static bool fls_run_end_seq(uint64_t seq)   /* pop by exact seq; true if entry's block was already freed */
{
    bool freed = false;
    for (size_t k = 0; k < fls_runs.size(); k++) {
        if (fls_runs[k].seq == seq) {
            freed = fls_run_pop_at(k, true);
            break;
        }
    }
    __atomic_store_n(&fls_runs_n, (uint32_t)fls_runs.size(), __ATOMIC_RELEASE);
    if (fls_waits) pthread_cond_broadcast(&fls_cond);
    return freed;
}
static void fls_run_end_undo(void *p)
{
    if (!p) return;
    tt::PlainLock l(tls_lock);
    uintptr_t tag = (uintptr_t)p;
#if TT_64
    fls_run_end_seq((uint64_t)tag);
#else
    for (size_t k = 0; k < fls_runs.size(); k++) {
        if ((uintptr_t)fls_runs[k].seq == tag) {
            fls_run_end_seq(fls_runs[k].seq);
            break;
        }
    }
#endif
}
void tt_fls_thread_gone(tt_thread *t)   /* it ended, perhaps in a callback */
{
    if (__builtin_expect(!__atomic_load_n(&fls_runs_n, __ATOMIC_ACQUIRE), 1)) return;
    tt::SysvScopedLock l(tls_lock);
    for (size_t k = 0; k < fls_runs.size(); ) {
        if (!fls_runs[k].pinned && fls_runs[k].thread == t->serial) fls_run_pop_at(k, false);
        else k++;
    }
    __atomic_store_n(&fls_runs_n, (uint32_t)fls_runs.size(), __ATOMIC_RELEASE);
    if (fls_waits) pthread_cond_broadcast(&fls_cond);
}
/* not for the thread's own (a callback that frees its slot), and not at the process's end: the threads are stopped then */
static void fls_wait_finish(void *p)
{
    if (!p) return;
    tt::PlainLock l(tls_lock);
    if (fls_waits > 0) fls_waits--;
}
static void fls_wait_runs(DWORD slot)
{
    const uint64_t me = tt_current()->serial;
    void *key = fls_slot_pin_key(slot);
    auto runs = [&] {
        unsigned own = key ? tt_pin_count(key) : 0;
        unsigned active = 0;
        for (const fls_run &r : fls_runs) {
            if (r.slot != slot) continue;
            if (!r.pinned && r.thread == me) continue;
            active++;
        }
        return active > own;
    };
    tt::UnwindUndo wait_u((void *)nullptr, fls_wait_finish, /*at_end=*/true);
    while (runs() && !tt_process_is_terminating()) {
        fls_waits++;
        wait_u.held((void *)1);
        tt_cond_wait_look(&fls_cond, &tls_lock);
        wait_u.held(nullptr);
        fls_waits--;
    }
    wait_u.end();
}
struct fls_free_ctx {
    FLS_INFO_CHUNK_ *ch;
    fls_free_ctx *next_retired;
    unsigned in_c;
    void *vals[];
};
static void fls_repush_retired_ctxs(void *p)
{
    auto *rem = static_cast<fls_free_ctx *>(p);
    if (!rem) return;
    fls_free_ctx *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(tls_lock);
        tail->next_retired = g_fls_retired_ctxs;
        __atomic_store_n(&g_fls_retired_ctxs, rem, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_fls_drain_hook);
}
static void fls_drain_retired_ctxs(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_fls_retired_ctxs, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_fls_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, fls_repush_retired_ctxs, /*at_end=*/true);
    fls_free_ctx *list = nullptr;
    {
        tt::SysvScopedLock l(tls_lock);
        list = g_fls_retired_ctxs;
        __atomic_store_n(&g_fls_retired_ctxs, (fls_free_ctx *)nullptr, __ATOMIC_RELEASE);
        repush.held(list);
    }
    while (list) {
        fls_free_ctx *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            cur->next_retired = nullptr;
            repush.held(list);
        }
        free(cur);
    }
    repush.end();
}
static void fls_free_finish(void *p)
{
    if (!p) return;
    FLS_INFO_CHUNK_ *ch;
    unsigned in_c = 0;
    fls_free_ctx *ctx = NULL;
    if ((uintptr_t)p & 1u) {
        ch = g_fls_data.fls_callback_chunks[fls_chunk_of((DWORD)((uintptr_t)p >> 1), &in_c)];
    } else {
        ctx = (fls_free_ctx *)p;
        ch = ctx->ch;
        in_c = ctx->in_c;
    }
    {
        tt::PlainLock l(tls_lock);
        __atomic_store_n(&ch->callbacks[in_c].callback, (void *)NULL, __ATOMIC_RELEASE);
        if (ch->count > 0) ch->count--;
        if (ctx) {
            ctx->next_retired = g_fls_retired_ctxs;
            __atomic_store_n(&g_fls_retired_ctxs, ctx, __ATOMIC_RELEASE);
        }
    }
    if (ctx) tt_retire_drain_mark(&g_fls_drain_hook);
}
static int8_t g_fls_hooks = -1;
static WINAPI __attribute__((noinline, cold)) bool fls_free_test_oom_cold(void)
{
    int8_t h = __atomic_load_n(&g_fls_hooks, __ATOMIC_RELAXED);
    if (h < 0) {
        const char *e = getenv("TITANIA_TEST_HOOKS");
        h = (e && e[0] == '1') ? 1 : 0;
        __atomic_store_n(&g_fls_hooks, h, __ATOMIC_RELAXED);
    }
    if (!h) return false;
    char *v = tt_env_get("TITANIA_TEST_FLS_OOM");
    bool on = v && v[0] == '1';
    free(v);
    return on;
}
static inline bool fls_free_test_oom(void)
{
    if (__builtin_expect(__atomic_load_n(&g_fls_hooks, __ATOMIC_RELAXED) == 0, 1))
        return false;
    return fls_free_test_oom_cold();
}
/* the slot's callback runs (on this thread) for every non-NULL value of every thread and fiber;
 * keep the slot reserved (FLS_CB_FREEING_) until callbacks finish so FlsAlloc cannot reuse it mid-callback */
static WINAPI __attribute__((noinline)) BOOL fls_free_slow_ms(DWORD i)
{
    const bool test_oom = fls_free_test_oom();
    /* Guard FLS_CB_FREEING_ cleanup and vals against SEH unwind, longjmp, or thread exit in fls_wait_runs / cb */
    tt::UnwindUndo undo(nullptr, fls_free_finish, true);
    pthread_mutex_lock(&tls_lock);
    if (!i || i > g_fls_data.fls_high_index) { pthread_mutex_unlock(&tls_lock); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    unsigned in_c = 0;
    unsigned c = fls_chunk_of(i, &in_c);
    FLS_INFO_CHUNK_ *ch = g_fls_data.fls_callback_chunks[c];
    void *raw_cb = ch ? ch->callbacks[in_c].callback : NULL;
    if (!raw_cb || raw_cb == (void *)FLS_CB_FREEING_) { pthread_mutex_unlock(&tls_lock); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    fls_cb_t cb = (raw_cb == (void *)~(ULONG_PTR)0) ? NULL : (fls_cb_t)raw_cb;
    __atomic_store_n(&ch->callbacks[in_c].callback, (void *)FLS_CB_FREEING_, __ATOMIC_RELEASE);
    ch->callbacks[in_c].unknown = NULL;
    size_t n = 0, cap = 0;
    fls_free_ctx *ctx = NULL;
    bool oom = false;
    pthread_mutex_lock(&fls_list_lock);
    for (FLS_LIST_ENTRY_ *e = g_fls_data.fls_list_head.Flink; e && e != &g_fls_data.fls_list_head; e = e->Flink) {
        TEB_FLS_DATA_ *d = (TEB_FLS_DATA_ *)e;
        if (fls_run_active(i, d)) continue;   /* callback already running on this block; fls_run_end clears slot & wakes fls_wait_runs */
        void **dc = __atomic_load_n(&d->fls_data_chunks[c], __ATOMIC_ACQUIRE);
        if (!dc) continue;
        void *v = __atomic_exchange_n(&dc[in_c + 1], (void *)NULL, __ATOMIC_ACQ_REL);
        if (!v || !cb || oom) continue;
        if (n == cap) {
            if (cap > SIZE_MAX / 2) { oom = true; continue; }
            size_t ncap = cap ? cap * 2 : 16;
            size_t vbytes = 0, total = 0;
            if (!tt::checked_mul(ncap, sizeof(void *), &vbytes) ||
                !tt::checked_add(offsetof(fls_free_ctx, vals), vbytes, &total)) { oom = true; continue; }
            auto *nv = (cap && __builtin_expect(test_oom, 0)) ? nullptr :
                (fls_free_ctx *)realloc(ctx, total);
            if (!nv) { oom = true; continue; }
            ctx = nv;
            cap = ncap;
        }
        ctx->vals[n++] = v;
    }
    pthread_mutex_unlock(&fls_list_lock);
    /* Arm UnwindUndo BEFORE fls_wait_runs(): pthread_cond_wait drops tls_lock & tt_nosuspend while sleeping */
    if (ctx) {
        ctx->ch = ch;
        ctx->in_c = in_c;
        undo.held(ctx);
    } else {
        undo.held((void *)(((uintptr_t)i << 1) | 1u));
    }
    fls_wait_runs(i);
    if (!n) {
        undo.end();
        __atomic_store_n(&ch->callbacks[in_c].callback, (void *)NULL, __ATOMIC_RELEASE);
        if (ch->count > 0) ch->count--;
        pthread_mutex_unlock(&tls_lock);
        free(ctx);
        fls_drain_retired_ctxs();
        return TRUE;
    }
    pthread_mutex_unlock(&tls_lock);
    for (size_t k = 0; k < n; k++) {
        if (!tt_code_callable((const void *)cb)) break;
        tt::AppCall app;
        cb(ctx->vals[k]);
    }
    undo.back();
    pthread_mutex_lock(&tls_lock);
    undo.end();
    __atomic_store_n(&ch->callbacks[in_c].callback, (void *)NULL, __ATOMIC_RELEASE);
    if (ch->count > 0) ch->count--;
    pthread_mutex_unlock(&tls_lock);
    free(ctx);
    fls_drain_retired_ctxs();
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_FlsFree(DWORD i)
{
    if (__builtin_expect(!i || i > __atomic_load_n(&g_fls_data.fls_high_index, __ATOMIC_ACQUIRE), 0)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return fls_free_slow_ms(i);
}
/* Windows looks only at the range of the index, not whether it is allocated: 1 to FLS_MAX - 1 can be read and set, also
 * never allocated or freed again (26100, sweep130 fls.never_allocated, fls.freed); ERROR_INVALID_PARAMETER for the others
 * and for a read on a thread or fiber without values yet (fls.fresh_fiber) */
static TT_AI bool fls_in_range(DWORD i) { return i - 1u < FLS_MAX - 1u; }
static WINAPI TT_NOSP void *tt_FlsGetValue(DWORD i)
{
    TEB_FLS_DATA_ *d = fls_cur_get();
    if (__builtin_expect(!fls_in_range(i) || !d, 0)) {
        ms_bad_param();
        return NULL;
    }
    unsigned in_c, c = fls_chunk_of(i, &in_c);
    tt_set_last_error(0);
    void **dc = d->fls_data_chunks[c];
    return dc ? dc[in_c + 1] : NULL;
}
/* Win11 24H2 FlsGetValue2: identical to FlsGetValue without modifying LastError. */
static WINAPI TT_NOSP void *tt_FlsGetValue2(DWORD i)
{
    TT_LEAF();
    TEB_FLS_DATA_ *d = fls_cur_get();
    if (__builtin_expect(!fls_in_range(i) || !d, 0)) return NULL;
    unsigned in_c, c = fls_chunk_of(i, &in_c);
    void **dc = d->fls_data_chunks[c];
    return dc ? dc[in_c + 1] : NULL;
}
/* a bad index, or the first value of this thread or fiber in the index's chunk */
static WINAPI __attribute__((noinline, cold)) bool ms_fls_set_slow(DWORD i, void *v)
{
    if (!fls_in_range(i)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    unsigned in_c, c = fls_chunk_of(i, &in_c);
    TEB_FLS_DATA_ *d = fls_cur_get();
    if (!d) d = ms_fls_block_new();
    void **dc = d ? d->fls_data_chunks[c] : NULL;
    if (d && !dc) dc = ms_fls_chunk_new(d, c);
    if (!dc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    __atomic_store_n(&dc[in_c + 1], v, __ATOMIC_RELEASE);
    return true;
}
static WINAPI TT_NOSP BOOL tt_FlsSetValue(DWORD i, void *v)
{
    TEB_FLS_DATA_ *d = fls_cur_get();
    if (__builtin_expect(fls_in_range(i) && d, 1)) {
        unsigned in_c, c = fls_chunk_of(i, &in_c);
        if (void **dc = d->fls_data_chunks[c]; __builtin_expect(dc != NULL, 1)) {
            __atomic_store_n(&dc[in_c + 1], v, __ATOMIC_RELEASE);
            return TRUE;
        }
    }
    if (!ms_fls_set_slow(i, v)) return FALSE;
    return TRUE;
}
/* fibers: each has its own FLS values; SwitchToFiber swaps the thread's TEB::FlsSlots pointer */
void **tt_fls_swap(void **values)
{
    TEB_FLS_DATA_ *old = fls_cur_get();
    fls_cur_set((TEB_FLS_DATA_ *)values);
    return (void **)old;
}
static void fls_unlink_locked(TEB_FLS_DATA_ *d)
{
    if (d->unlinked) return;
    /* RemoveEntryList without clobbering d->fls_list_entry.Flink/Blink (Win11 invariant) */
    if (d->fls_list_entry.Blink && d->fls_list_entry.Flink) {
        d->fls_list_entry.Blink->Flink = d->fls_list_entry.Flink;
        d->fls_list_entry.Flink->Blink = d->fls_list_entry.Blink;
    }
    d->unlinked = true;
}
static void fls_run_callbacks(TEB_FLS_DATA_ *d)
{
    tt::UnwindUndo left((void *)nullptr, fls_run_end_undo, /*at_end=*/true);
    pthread_mutex_lock(&tls_lock);
    /* one pass upwards, each slot read at its turn: a value a callback sets in a higher slot gets its callback too, one in
     * a lower slot does not (26100: q1440.fls.callback_sets_other_slot.*). Unlinked only after it: an FlsFree meanwhile
     * must find the values that are still to come, or the slot's next owner gets them (wave_847) */
    for (unsigned c = 0; c < FLS_CHUNKS; c++) {
        void **dc = __atomic_load_n(&d->fls_data_chunks[c], __ATOMIC_ACQUIRE);
        if (!dc) continue;
        FLS_INFO_CHUNK_ *ch = g_fls_data.fls_callback_chunks[c];
        for (unsigned j = c == 0, sz = fls_chunk_size(c); j < sz; j++) {
            void *v = __atomic_load_n(&dc[j + 1], __ATOMIC_ACQUIRE);
            if (!v) continue;
            void *cb = ch ? ch->callbacks[j].callback : NULL;
            if (!cb || cb == (void *)~(ULONG_PTR)0 || cb == (void *)FLS_CB_FREEING_) {
                __atomic_store_n(&dc[j + 1], (void *)NULL, __ATOMIC_RELEASE);
                continue;
            }
            /* Win11 26100 (sweep120 S120-NSC-43): keep slot readable via FlsGetValue during cb, clear in fls_run_end */
            DWORD slot = (0x10u << c) - 0x10u + j;
            if (fls_run_active(slot, d)) continue;
            uint64_t seq = fls_run_begin(slot, d);
            left.held((void *)(uintptr_t)seq);
            pthread_mutex_unlock(&tls_lock);
            if (tt_code_callable(cb)) { tt::AppCall app; ((fls_cb_t)cb)(v); }   /* (at the process's end the loader lock is held: a fault it handles was fatal) */
            pthread_mutex_lock(&tls_lock);
            left.held(nullptr);
            if (seq && fls_run_end_seq(seq)) {
                pthread_mutex_unlock(&tls_lock);
                left.end();
                return;
            }
        }
    }
    pthread_mutex_lock(&fls_list_lock);
    fls_unlink_locked(d);
    pthread_mutex_unlock(&fls_list_lock);
    pthread_mutex_unlock(&tls_lock);
    left.end();
}
/* at_end=true cleanup: strictly PlainLock + intrusive retire (zero tt_heap_free/ScopedLock). */
static void fls_retire_at_end(void *p)
{
    TEB_FLS_DATA_ *d = (TEB_FLS_DATA_ *)p;
    if (!d) return;
    {
        tt::PlainLock tl(tls_lock);
        tt::PlainLock ll(fls_list_lock);
        fls_unlink_locked(d);
        for (fls_run &r : fls_runs)
            if (r.data == d) r.data = NULL;
        d->fls_list_entry.Flink = fls_retired_head;
        fls_retired_head = &d->fls_list_entry;
        __atomic_store_n(&fls_retired_pending, 1u, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_fls_drain_hook);
}
/* RtlProcessFlsData(teb_fls_data, flags): bit 0 = run FLS callbacks and unlink from global list
 * (preserving entry Flink/Blink); bit 1 = unlink (if still linked) and free data chunks and TEB_FLS_DATA. */
static WINAPI void tt_RtlProcessFlsData(void *teb_fls_data, ULONG flags)
{
    fls_drain_retired();
    TEB_FLS_DATA_ *d = (TEB_FLS_DATA_ *)teb_fls_data;
    if (!d) return;
    tt::UnwindUndo u_seh(nullptr, (flags & 3) == 3 ? fls_drain_retired_undo : [](void *) {}, /*at_end=*/false);
    tt::UnwindUndo u_end((flags & 3) == 3 ? d : nullptr, fls_retire_at_end, /*at_end=*/true);
    if (flags & 1) fls_run_callbacks(d);
    if (flags & 2) {
        tt_nosuspend_enter();
        pthread_mutex_lock(&tls_lock);
        pthread_mutex_lock(&fls_list_lock);
        fls_unlink_locked(d);
        pthread_mutex_unlock(&fls_list_lock);
        for (fls_run &r : fls_runs)
            if (r.data == d) r.data = NULL;
        u_end.end();
        u_seh.end();
        pthread_mutex_unlock(&tls_lock);
        fls_free_chunks_and_block(d);
        tt_nosuspend_leave();
    } else {
        u_end.end();
        u_seh.end();
    }
}
void tt_fls_destroy(void **values) { tt_RtlProcessFlsData(values, 3); }

void tt_fls_thread_init(tt_thread *t)
{
    if (!t || !t->teb) return;
    if (*(TEB_FLS_DATA_ **)(t->teb + TEB_FlsSlots_off)) return;
    TEB_FLS_DATA_ *d = (TEB_FLS_DATA_ *)tt_heap_alloc(sizeof *d, true);
    if (!d) return;
    pthread_mutex_lock(&fls_list_lock);
    d->fls_list_entry.Flink = &g_fls_data.fls_list_head;
    d->fls_list_entry.Blink = g_fls_data.fls_list_head.Blink;
    g_fls_data.fls_list_head.Blink->Flink = &d->fls_list_entry;
    g_fls_data.fls_list_head.Blink = &d->fls_list_entry;
    pthread_mutex_unlock(&fls_list_lock);
    *(TEB_FLS_DATA_ **)(t->teb + TEB_FlsSlots_off) = d;
}

void tt_fls_thread_callbacks(tt_thread *t)
{
    (void)t;
    if (TEB_FLS_DATA_ *d = fls_cur_get()) fls_run_callbacks(d);
}

void tt_fls_thread_free(tt_thread *t)
{
    (void)t;
    if (TEB_FLS_DATA_ *d = fls_cur_get()) {
        fls_cur_set(NULL);
        tt_RtlProcessFlsData(d, 2);
    }
}

/* ------------------------------------------------------------------ interlocked SLIST */

typedef struct SLIST_ENTRY { struct SLIST_ENTRY *Next; } SLIST_ENTRY;
/* Windows layouts. x64: 16 bytes { Alignment = depth(16) | sequence(48), Region = first entry },
 * updated with cmpxchg16b (-mcx16). x86: 8 bytes { Next, Depth(16), Sequence(16) }, cmpxchg8b. */
#ifdef __x86_64__
typedef union { struct { ULONGLONG Alignment, Region; } s; unsigned __int128 v; } __attribute__((aligned(16))) SLIST_HEADER;
/* two halves and a compare-exchange by hand: with unsigned __int128 GCC compares the 16 bytes again instead of looking at
 * ZF, and saves up to six registers for the shuffling */
struct slist_raw { uint64_t lo, hi; };
static inline SLIST_ENTRY *raw_first(slist_raw v) { return (SLIST_ENTRY *)(uintptr_t)v.hi; }
static inline uint32_t raw_depth(slist_raw v) { return (uint32_t)(v.lo & 0xFFFF); }
static inline uint64_t raw_seq(slist_raw v) { return v.lo >> 16; }
static inline slist_raw raw_make(SLIST_ENTRY *f, uint32_t depth, uint64_t seq)
{ return { (uint64_t)((depth & 0xFFFF) | (seq << 16)), (uint64_t)(uintptr_t)f }; }
/* a torn initial read is caught by the CAS */
static inline slist_raw raw_load(SLIST_HEADER *h)
{ return { __atomic_load_n(&h->s.Alignment, __ATOMIC_RELAXED), __atomic_load_n(&h->s.Region, __ATOMIC_RELAXED) }; }
static inline bool raw_cas(SLIST_HEADER *h, slist_raw *expected, slist_raw desired)
{
    bool ok;
    __asm__ volatile("lock cmpxchg16b %1" : "=@ccz"(ok), "+m"(h->v), "+a"(expected->lo), "+d"(expected->hi)
                     : "b"(desired.lo), "c"(desired.hi) : "memory");
    return ok;
}
#else
typedef union { struct { SLIST_ENTRY *Next; WORD Depth, Sequence; } s; uint64_t v; } __attribute__((aligned(8))) SLIST_HEADER;
typedef uint64_t slist_raw;
static inline SLIST_ENTRY *raw_first(slist_raw v) { return (SLIST_ENTRY *)(uintptr_t)(uint32_t)v; }
static inline uint32_t raw_depth(slist_raw v) { return (uint32_t)(v >> 32) & 0xFFFF; }
static inline uint64_t raw_seq(slist_raw v) { return v >> 48; }
static inline slist_raw raw_make(SLIST_ENTRY *f, uint32_t depth, uint64_t seq)
{ return (uint64_t)(uintptr_t)f | (uint64_t)(depth & 0xFFFF) << 32 | (seq & 0xFFFF) << 48; }
static inline slist_raw raw_load(SLIST_HEADER *h) { return __atomic_load_n(&h->v, __ATOMIC_ACQUIRE); }
static inline bool raw_cas(SLIST_HEADER *h, slist_raw *expected, slist_raw desired)
{ return __atomic_compare_exchange_n(&h->v, expected, desired, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); }
#endif
static WINAPI void tt_InitializeSListHead(SLIST_HEADER *h) { TT_LEAF(); if (h) h->v = 0; }
static WINAPI SLIST_ENTRY *tt_InterlockedPushEntrySList(SLIST_HEADER *h, SLIST_ENTRY *e)
{
    if (!h || !e) return NULL;
    slist_raw o = raw_load(h);
    do e->Next = raw_first(o);
    while (!raw_cas(h, &o, raw_make(e, raw_depth(o) + 1, raw_seq(o) + 1)));
    return raw_first(o);
}
static WINAPI __attribute__((noinline, noclone)) SLIST_ENTRY *tt_InterlockedPopEntrySList(SLIST_HEADER *h)
{
    slist_raw o = raw_load(h);
    SLIST_ENTRY *first, *next;
again:
    do {
        first = raw_first(o);
        if (!first) return NULL;
        /* first->Next, with an entry in the fault handlers' table (kernel32_heap.cpp, tt_peek_resume) */
        __asm__ goto(".globl tt_slist_pop_read\n.hidden tt_slist_pop_read\ntt_slist_pop_read:\n1: mov (%1), %0\n"
                     ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                     : "=r"(next) : "r"(first) : "memory" : fault);
    } while (!raw_cas(h, &o, raw_make(next, raw_depth(o) - 1, raw_seq(o) + 1)));
    return first;
fault:
    /* Another thread popped the entry and freed it: again with the new head, as the Windows kernel does
     * (ExpInterlockedPopEntrySListFault). The same head: the program's own fault, by a read outside the table; the first
     * one left a PAGE_GUARD as it is (seh.cpp). (No call here: it would cost the path above a frame.) */
    uint64_t seq = raw_seq(o);
    o = raw_load(h);
    if (raw_first(o) == first && raw_seq(o) == seq) {
        __asm__ volatile(".globl tt_slist_pop_fault\n.hidden tt_slist_pop_fault\ntt_slist_pop_fault: mov (%1), %0" : "=r"(next) : "r"(first) : "memory");
        o = raw_load(h);
    }
    goto again;
}
static WINAPI SLIST_ENTRY *tt_InterlockedFlushSList(SLIST_HEADER *h)
{
    slist_raw o = raw_load(h);
    while (!raw_cas(h, &o, raw_make(NULL, 0, raw_seq(o) + 1))) {}
    return raw_first(o);
}
static WINAPI USHORT tt_QueryDepthSList(SLIST_HEADER *h) { TT_LEAF(); return (USHORT)raw_depth(raw_load(h)); }
/* a chain first..last of count entries pushed at once; the previous first entry */
static WINAPI SLIST_ENTRY *tt_InterlockedPushListSListEx(SLIST_HEADER *h, SLIST_ENTRY *first, SLIST_ENTRY *last, ULONG count)
{
    if (!h || !first || !last) return NULL;
    slist_raw o = raw_load(h);
    do last->Next = raw_first(o);
    while (!raw_cas(h, &o, raw_make(first, raw_depth(o) + count, raw_seq(o) + 1)));
    return raw_first(o);
}
#ifdef __x86_64__
static WINAPI SLIST_ENTRY *tt_InterlockedPushListSList(SLIST_HEADER *h, SLIST_ENTRY *first, SLIST_ENTRY *last, ULONG count)
{ return tt_InterlockedPushListSListEx(h, first, last, count); }
#else   /* __fastcall on x86: head in ecx, first in edx */
static __attribute__((fastcall)) SLIST_ENTRY *tt_InterlockedPushListSList(SLIST_HEADER *h, SLIST_ENTRY *first, SLIST_ENTRY *last, ULONG count)
{ return tt_InterlockedPushListSListEx(h, first, last, count); }
#endif
static WINAPI SLIST_ENTRY *tt_RtlFirstEntrySList(SLIST_HEADER *h) { TT_LEAF(); return raw_first(raw_load(h)); }

/* Direct WINAPI internal bridges for src/rtl_sync.cpp (avoids tt_cached_builtin / SysV XMM spills on hot ntdll paths). */
extern "C" WINAPI BOOL tt_sync_init_once_begin(void *once, DWORD flags, BOOL *pending, void **ctx) { return init_once_begin_impl((INIT_ONCE *)once, flags, pending, ctx, false); }
extern "C" WINAPI BOOL tt_sync_init_once_complete(void *once, DWORD flags, void *ctx) { return tt_InitOnceComplete((INIT_ONCE *)once, flags, ctx); }
extern "C" WINAPI TT_NOSP BOOL tt_sync_init_once_execute(void *once, void *fn, void *param, void **ctx) { return tt_InitOnceExecuteOnce((INIT_ONCE *)once, (init_once_fn)fn, param, ctx); }
extern "C" WINAPI void tt_sync_init_cs(void *cs) { tt_InitializeCriticalSection((CRITICAL_SECTION *)cs); }
extern "C" WINAPI BOOL tt_sync_init_cs_ex(void *cs, DWORD spin, DWORD flags) { return tt_InitializeCriticalSectionEx((CRITICAL_SECTION *)cs, spin, flags); }
extern "C" WINAPI void tt_sync_delete_cs(void *cs) { tt_DeleteCriticalSection((CRITICAL_SECTION *)cs); }
extern "C" WINAPI void tt_sync_enter_cs(void *cs) { tt_EnterCriticalSection((CRITICAL_SECTION *)cs); }
extern "C" WINAPI void tt_sync_leave_cs(void *cs) { tt_LeaveCriticalSection((CRITICAL_SECTION *)cs); }
extern "C" WINAPI DWORD tt_sync_fls_alloc(void *cb) { return tt_FlsAlloc((fls_cb_t)cb); }
extern "C" WINAPI BOOL tt_sync_fls_free(DWORD i) { return tt_FlsFree(i); }
extern "C" WINAPI void *tt_sync_fls_get(DWORD i) { return tt_FlsGetValue(i); }
extern "C" WINAPI BOOL tt_sync_fls_set(DWORD i, void *v) { return tt_FlsSetValue(i, v); }
extern "C" WINAPI HANDLE tt_sync_create_sem(void *sa, LONG init, LONG max, const WCHAR *name) { return tt_CreateSemaphoreW(sa, init, max, name); }
extern "C" WINAPI BOOL tt_sync_release_sem(HANDLE h, LONG n, LONG *prev) { return tt_ReleaseSemaphore(h, n, prev); }

/* x86-64: through tt_ntb_bridge while ntdll is patched (they may call a program hook on an ntdll export) */
TT_NT_BRIDGE(CloseHandle)
TT_EXPORTS("kernel32", sync, TT_X(TitaniaTestNamedGap), TT_X(TitaniaTestWaitQueued), TT_X(TitaniaTestCountLockSleep), TT_X(TitaniaTestHoldObject), TT_X(TitaniaTestShareObject), TT_X(TitaniaTestClockStep),
    TT_XNT(CloseHandle), TT_X(DuplicateHandle), TT_X(GetHandleInformation), TT_X(SetHandleInformation),
    TT_X(WaitForSingleObject), TT_X(WaitForSingleObjectEx), TT_X(WaitForMultipleObjects), TT_X(WaitForMultipleObjectsEx),
    TT_X(SignalObjectAndWait), TT_X(QueueUserAPC), TT_X(Sleep), TT_X(SleepEx), TT_X(NtDelayExecution),
    TT_X(CreateEventA), TT_X(CreateEventW), TT_X(CreateEventExA), TT_X(CreateEventExW), TT_X(OpenEventA), TT_X(OpenEventW),
    TT_X(SetEvent), TT_X(ResetEvent), TT_X(PulseEvent),
    TT_X(CreateMutexA), TT_X(CreateMutexW), TT_X(CreateMutexExW), TT_X(OpenMutexW), TT_X(OpenMutexA), TT_X(OpenSemaphoreA), TT_X(OpenSemaphoreW), TT_X(ReleaseMutex),
    TT_X(CreateSemaphoreA), TT_X(CreateSemaphoreW), TT_X(CreateSemaphoreExW), TT_X(CreateSemaphoreExA), TT_X(CreateMutexExA), TT_X(ReleaseSemaphore),
    TT_X(CreateWaitableTimerW), TT_X(OpenWaitableTimerW), TT_X(OpenWaitableTimerA), TT_X(CreateWaitableTimerExW), TT_X(CreateWaitableTimerA), TT_X(CreateWaitableTimerExA), TT_X(SetWaitableTimer), TT_X(SetWaitableTimerEx), TT_X(CancelWaitableTimer),
    TT_X(InitializeCriticalSection), TT_X(InitializeCriticalSectionAndSpinCount), TT_X(InitializeCriticalSectionEx),
    TT_X(DeleteCriticalSection), TT_X(EnterCriticalSection), TT_X(LeaveCriticalSection), TT_X(TryEnterCriticalSection),
    TT_X(SetCriticalSectionSpinCount),
    TT_X(InitializeSRWLock), TT_X(AcquireSRWLockExclusive), TT_X(AcquireSRWLockShared), TT_X(ReleaseSRWLockExclusive),
    TT_X(ReleaseSRWLockShared), TT_X(TryAcquireSRWLockExclusive), TT_X(TryAcquireSRWLockShared),
    TT_X(InitializeConditionVariable), TT_X(SleepConditionVariableSRW), TT_X(SleepConditionVariableCS),
    TT_X(WakeConditionVariable), TT_X(WakeAllConditionVariable),
    TT_X(WaitOnAddress), TT_X(WakeByAddressAll), TT_X(WakeByAddressSingle),
    TT_X(InitOnceBeginInitialize), TT_X(InitOnceComplete), TT_X(InitOnceExecuteOnce), TT_X(InitOnceInitialize),
    TT_X(TlsAlloc), TT_X(TlsFree), TT_X(TlsGetValue), TT_X(TlsSetValue),
    TT_X(FlsAlloc), TT_X(FlsFree), TT_X(FlsGetValue), TT_X(FlsGetValue2), TT_X(FlsSetValue), { "FlsSetValue2", (void *)tt_FlsSetValue },
    TT_X(InitializeSListHead), TT_X(InterlockedPushEntrySList), TT_X(InterlockedPopEntrySList),
    TT_X(InterlockedFlushSList), TT_X(QueryDepthSList), TT_X(InterlockedPushListSList), TT_X(InterlockedPushListSListEx))

/* ntdll names for the same primitives (DXVK & MSVC CRT import some of these directly) */
TT_EXPORTS("ntdll", sync_nt,
    { "RtlInitializeCriticalSection", (void *)tt_InitializeCriticalSection },
    { "RtlEnterCriticalSection", (void *)tt_EnterCriticalSection },
    TT_X(RtlIsCriticalSectionLockedByThread), TT_X(RtlIsCriticalSectionLocked),
    { "RtlLeaveCriticalSection", (void *)tt_LeaveCriticalSection },
    { "RtlDeleteCriticalSection", (void *)tt_DeleteCriticalSection },
    { "RtlTryEnterCriticalSection", (void *)tt_TryEnterCriticalSection },
    { "RtlAcquireSRWLockExclusive", (void *)tt_AcquireSRWLockExclusive },
    { "RtlAcquireSRWLockShared", (void *)tt_AcquireSRWLockShared },
    { "RtlReleaseSRWLockExclusive", (void *)tt_ReleaseSRWLockExclusive },
    { "RtlReleaseSRWLockShared", (void *)tt_ReleaseSRWLockShared },
    { "RtlInitializeSRWLock", (void *)tt_InitializeSRWLock },
    { "RtlWakeAllConditionVariable", (void *)tt_WakeAllConditionVariable },
    { "RtlWakeConditionVariable", (void *)tt_WakeConditionVariable },
    TT_X(RtlSleepConditionVariableSRW), TT_X(RtlSleepConditionVariableCS),
    TT_X(RtlWaitOnAddress),
    { "RtlWakeAddressAll", (void *)tt_WakeByAddressAll },
    { "RtlWakeAddressSingle", (void *)tt_WakeByAddressSingle },
    { "RtlInitializeSListHead", (void *)tt_InitializeSListHead },
    { "RtlInterlockedPushEntrySList", (void *)tt_InterlockedPushEntrySList },
    { "RtlInterlockedPopEntrySList", (void *)tt_InterlockedPopEntrySList },
    { "RtlInterlockedFlushSList", (void *)tt_InterlockedFlushSList },
    { "RtlQueryDepthSList", (void *)tt_QueryDepthSList }, TT_X(RtlFirstEntrySList),
    { "RtlInterlockedPushListSList", (void *)tt_InterlockedPushListSList }, { "RtlInterlockedPushListSListEx", (void *)tt_InterlockedPushListSListEx },
    { "RtlTryAcquireSRWLockExclusive", (void *)tt_TryAcquireSRWLockExclusive }, { "RtlTryAcquireSRWLockShared", (void *)tt_TryAcquireSRWLockShared },
    { "RtlInitializeConditionVariable", (void *)tt_InitializeConditionVariable },
    { "RtlSetCriticalSectionSpinCount", (void *)tt_SetCriticalSectionSpinCount }, { "RtlRunOnceInitialize", (void *)tt_InitOnceInitialize },
    TT_X(RtlpWaitForCriticalSection), TT_X(RtlpUnWaitCriticalSection),
    TT_X(RtlProcessFlsData), { "RtlFlsGetValue2", (void *)tt_FlsGetValue2 })
