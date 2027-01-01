/*
 * Vista+ thread pool (CreateThreadpoolWork/Timer/Wait/Io, cleanup groups, callback instances) and
 * the legacy QueueUserWorkItem / timer-queue / RegisterWaitForSingleObject / BindIoCompletionCallback APIs built on it.
 *
 * Workers are ordinary Titania threads (CreateThread), so callbacks run with a TEB like any PE
 * thread. Each pool (the default one, CreateThreadpool's) has its own queue and workers, started on demand
 * up to its maximum (512 by default, as on Windows, the default pool's included; SetThreadpoolThreadMaximum).
 * One host timer thread keeps
 * the due timers and queues their callbacks; armed waits share waiter threads (63 objects each).
 * All callbacks are ms_abi function pointers.
 */
#include "titania.h"
#include "util/nested_suspend.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/code_ptr.h"
#include "util/fiber_tls.h"
#include "util/handle_rights.h"
#include "nt_due.h"
#include "nt_io.h"
#include "util/fd_io.h"
#include "util/io_threads.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/random.h"
#include "util/retire_drain.h"
#include "util/retire_obj.h"
#include "util/rwlock.h"
#include "util/stack_sizes.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/loader_lock.h"
#include "util/unwind_undo.h"
#include <fcntl.h>
#include <sched.h>
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;   /* process_suspend.cpp */
extern bool tt_process_is_shutting_down(void);
#include <sys/prctl.h>
#include <sys/sysinfo.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <deque>
#include <unordered_map>
#include <vector>

void tt_mutex_give_back(tt_object *o, bool abandoned);   /* sync.cpp: the owner releases it once; abandoned: WAIT_ABANDONED for the next */
void tt_event_set_own(tt_object *o);   /* sync.cpp: its waiter comes, also when it is suspended */
void *tt_ntdll_tpp_worker_thread(void);   /* loader.cpp: ntdll!TppWorkerThread in-image thunk */
void *tt_ntdll_tpp_waiter_thread(void);   /* loader.cpp: ntdll!TppWaiterpThread in-image thunk */
void tt_token_thread_exit(tt_thread *t);   /* security.cpp: takes its impersonation token off */
int tt_module_hold(HMODULE h, int d);   /* loader_api.cpp: a reference on a DLL, without the loader lock */
void tt_module_free(HMODULE h);
bool tt_tp_runs_own_callback(void);
extern __thread bool tt_actctx_used;   /* actctx.cpp */
void *tt_actctx_hold(void *h);
void tt_actctx_unhold(void *c);
void *tt_actctx_active(void);
int tt_actctx_enter(void *c);
bool tt_actctx_alone(int depth, void *c);
void tt_actctx_leave(int depth);
extern __thread int tt_thread_nlangs;   /* kernel32_ext.cpp: SetThreadPreferredUILanguages */
bool tt_tp_starved;   /* atomic: jobs or waits need a thread, and the injector's own cannot be made: kuser.cpp's updater calls tt_tp_tick */
void tt_tp_tick(void);

struct timer_queue;
struct legacy_timer;
struct legacy_wait;
static void tq_drain_retired();
static void tp_drain_pin_free(bool force = false);
namespace {

#define TT_CACHED_FN(dll, name) ({ static void *slot_ = nullptr; tt_cached_builtin(&slot_, "" dll, "" name); })
#define K32_FN(name) TT_CACHED_FN("kernel32", name)
typedef HANDLE (WINAPI *CreateEventW_fn)(void *, BOOL, BOOL, const WCHAR *);
typedef BOOL (WINAPI *Handle_fn)(HANDLE);
typedef BOOL (WINAPI *ReleaseSemaphore_fn)(HANDLE, LONG, LONG *);
typedef void (WINAPI *CS_fn)(void *);
typedef BOOL (WINAPI *FreeLibrary_fn)(HMODULE);
typedef DWORD (WINAPI *WaitMulti_fn)(DWORD, const HANDLE *, BOOL, DWORD);
typedef DWORD (WINAPI *WaitMultiEx_fn)(DWORD, const HANDLE *, BOOL, DWORD, BOOL);

/* ntdll!Tp* never touch LastError; internal k32 calls (CreateThread, CreateEventW, DuplicateHandle, CloseHandle, SetEvent) can */
struct keep_last_error {
    bool has_teb;
    DWORD err;
    explicit keep_last_error(bool active = true) : has_teb(active && tt_thread_has_teb()), err(has_teb ? tt_get_last_error() : 0) {}
    ~keep_last_error() { if (has_teb) tt_set_last_error(err); }
};

/* Lock-free per-object magic header at offset 0 of every TP handle/object so hostile/bogus/freed guest
 * pointers fail safely via tt_peek_i64 without acquiring a global registry lock. */
enum : uint8_t {
    TP_KIND_POOL = 1, TP_KIND_WORK = 2, TP_KIND_TIMER = 3, TP_KIND_WAIT = 4,
    TP_KIND_IO = 5, TP_KIND_GROUP = 6, TP_KIND_TQUEUE = 7, TP_KIND_LTIMER = 8, TP_KIND_LWAIT = 9
};
uint64_t g_tp_cookie = 0;
pthread_once_t g_tp_cookie_once = PTHREAD_ONCE_INIT;
/* the test hook (TITANIA_TEST_HOOKS=1): TITANIA_TEST_TP_REAP=1 holds the threads that meet at the end of an object in the
 * order that once freed it twice (test_pool_close_1440). Read before the first object exists */
bool tp_test_reap;
inline void tp_test_hold(int ms) { if (__builtin_expect(tp_test_reap, 0)) usleep(ms * 1000); }
void tp_cookie_init(void)
{
    const char *h = getenv("TITANIA_TEST_HOOKS"), *r = getenv("TITANIA_TEST_TP_REAP");
    tp_test_reap = h && h[0] == '1' && r && r[0] == '1';
    uint64_t v = 0;
    if (!tt_getrandom_full(&v, sizeof v, 0)) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        v = ((uint64_t)ts.tv_nsec << 32) ^ (uint64_t)ts.tv_sec ^ ((uint64_t)(uintptr_t)&g_tp_cookie * 0x9e3779b97f4a7c15ULL);
    }
    if (!v) v = 0x54504d4147494321ULL;
    __atomic_store_n(&g_tp_cookie, v, __ATOMIC_RELEASE);
}
static WINAPI __attribute__((noinline, cold)) uint64_t tp_cookie_init_ms(void)
{
    pthread_once(&g_tp_cookie_once, tp_cookie_init);
    return __atomic_load_n(&g_tp_cookie, __ATOMIC_ACQUIRE);
}
static inline uint64_t tp_magic_val_ms(const void *p, uint8_t kind)
{
    uint64_t c = __atomic_load_n(&g_tp_cookie, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!c, 0)) c = tp_cookie_init_ms();
    return ((uint64_t)(uintptr_t)p ^ c ^ ((uint64_t)kind * 0x9e3779b97f4a7c15ULL)) | 0x0000000100000001ULL;
}
static inline uint64_t tp_magic_val(const void *p, uint8_t kind)
{
    uint64_t c = __atomic_load_n(&g_tp_cookie, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!c, 0)) {
        pthread_once(&g_tp_cookie_once, tp_cookie_init);
        c = __atomic_load_n(&g_tp_cookie, __ATOMIC_ACQUIRE);
    }
    /* Both 32-bit halves forced non-zero so a torn i386 read during zeroing can never match. */
    return ((uint64_t)(uintptr_t)p ^ c ^ ((uint64_t)kind * 0x9e3779b97f4a7c15ULL)) | 0x0000000100000001ULL;
}
struct alignas(64) TpPinStripe {
    uint32_t in_use = 0;
};
TpPinStripe g_tp_pin_stripes[64];
alignas(64) uint32_t g_tp_pin_excl = 0;
uint32_t g_tp_pin_next = 0;
__thread int g_tp_pin_stripe = -1;

static WINAPI __attribute__((noinline, cold)) int tp_pin_enter_slow_ms(int s)
{
    if (s < 0) {
        s = (int)(__atomic_fetch_add(&g_tp_pin_next, 1u, __ATOMIC_RELAXED) & 63u);
        g_tp_pin_stripe = s;
    }
    for (;;) {
        uint32_t v;
        while (__builtin_expect((v = __atomic_load_n(&g_tp_pin_excl, __ATOMIC_ACQUIRE)) != 0u, 0)) {
            if (v == 1u) __atomic_compare_exchange_n(&g_tp_pin_excl, &v, 2u, false, __ATOMIC_ACQUIRE, __ATOMIC_ACQUIRE);
            if (__atomic_load_n(&g_tp_pin_excl, __ATOMIC_ACQUIRE) == 2u) {
                tt_nosuspend_enter();
                uintptr_t prev_futex = tt_blocked_futex;
                tt_blocked_futex = (uintptr_t)&g_tp_pin_excl;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_ns_blocked++;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
                    tt_ns_blocked--;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt_blocked_futex = prev_futex;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt_nosuspend_leave();
                    continue;
                }
                tt_promote_nested_suspend();
                tt_futex_wait(&g_tp_pin_excl, 2u, nullptr);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_ns_blocked--;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_blocked_futex = prev_futex;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_nosuspend_leave();
            }
        }
        tt_nosuspend_enter();
        __atomic_fetch_add(&g_tp_pin_stripes[s].in_use, 1u, __ATOMIC_SEQ_CST);
        if (__builtin_expect(__atomic_load_n(&g_tp_pin_excl, __ATOMIC_SEQ_CST) == 0u, 1))
            return s;
        __atomic_fetch_sub(&g_tp_pin_stripes[s].in_use, 1u, __ATOMIC_SEQ_CST);
        tt_nosuspend_leave();
    }
}
static inline __attribute__((always_inline)) int tp_pin_enter_ms(void)
{
    int s = g_tp_pin_stripe;
    if (__builtin_expect(s >= 0 && __atomic_load_n(&g_tp_pin_excl, __ATOMIC_ACQUIRE) == 0u, 1)) {
        tt_nosuspend_enter();
        __atomic_fetch_add(&g_tp_pin_stripes[s].in_use, 1u, __ATOMIC_SEQ_CST);
        if (__builtin_expect(__atomic_load_n(&g_tp_pin_excl, __ATOMIC_SEQ_CST) == 0u, 1))
            return s;
        __atomic_fetch_sub(&g_tp_pin_stripes[s].in_use, 1u, __ATOMIC_SEQ_CST);
        tt_nosuspend_leave();
    }
    return tp_pin_enter_slow_ms(s);
}
static inline __attribute__((always_inline)) void tp_pin_leave_ms(int s)
{
    __atomic_fetch_sub(&g_tp_pin_stripes[s].in_use, 1u, __ATOMIC_SEQ_CST);
    tt_nosuspend_leave();
}
static WINAPI void tp_pin_drain(bool plain = false)
{
    if (!plain) tt_nosuspend_enter();
    uint32_t z = 0u;
    while (!__atomic_compare_exchange_n(&g_tp_pin_excl, &z, 1u, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) {
        if (z == 1u) {
            if (!__atomic_compare_exchange_n(&g_tp_pin_excl, &z, 2u, false, __ATOMIC_ACQUIRE, __ATOMIC_ACQUIRE))
                continue;
            z = 2u;
        }
        if (z == 2u) {
            if (!plain) {
                uintptr_t prev_futex = tt_blocked_futex;
                tt_blocked_futex = (uintptr_t)&g_tp_pin_excl;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_ns_blocked++;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
                    tt_ns_blocked--;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt_blocked_futex = prev_futex;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt_nosuspend_leave();
                    tt_nosuspend_enter();
                    z = 0u;
                    continue;
                }
                tt_promote_nested_suspend();
                tt_futex_wait(&g_tp_pin_excl, 2u, nullptr);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_ns_blocked--;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_blocked_futex = prev_futex;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
            } else {
                tt_futex_wait(&g_tp_pin_excl, 2u, nullptr);
            }
        }
        z = 0u;
    }
    const uint32_t spin_cap = tt_wait_spin_budget() > 0 ? 32u : 0u;
    for (int k = 0; k < 64; k++) {
        uint32_t spins = 0;
        while (__atomic_load_n(&g_tp_pin_stripes[k].in_use, __ATOMIC_SEQ_CST) != 0u) {
            if (spins < spin_cap) {
                __builtin_ia32_pause();
                ++spins;
            } else {
                sched_yield();
            }
        }
    }
    if (__atomic_exchange_n(&g_tp_pin_excl, 0u, __ATOMIC_RELEASE) == 2u)
        tt_futex_wake(&g_tp_pin_excl, INT_MAX);
    if (!plain) tt_nosuspend_leave();
}
void tp_reg(void *p, uint8_t kind)
{
    if (!p) return;
    __atomic_store_n((uint64_t *)p, tp_magic_val(p, kind), __ATOMIC_RELEASE);
}
static inline __attribute__((always_inline)) bool tp_valid_ms(const void *p, uint8_t kind)
{
    if (!p || (((uintptr_t)p & 7u) != 0)) return false;
    int64_t m = 0;
    if (!tt_peek_i64(p, &m)) return false;
    return (uint64_t)m == tp_magic_val_ms(p, kind);
}
static inline void tp_signal_event(HANDLE h)
{
    if (!h) return;
    if (tt::Ref ev = tt::handle(h, TT_OBJ_EVENT)) tt_event_set(ev.get());
}

WINAPI bool tp_unreg(void *p, uint8_t kind, bool plain = false)
{
    if (!p || (((uintptr_t)p & 7u) != 0)) return false;
    uint64_t expected = tp_magic_val(p, kind);
    int64_t m = 0;
    if (!tt_peek_i64(p, &m) || (uint64_t)m != expected) return false;
    bool ok = false;
    if (!plain) {
        /* Pin around CAS so racing CloseThreadpoolCleanupGroup/UnregisterWaitEx cannot fault on freed memory.
         * Memory reclamation is deferred behind batched tp_pin_drain() (PH1-ION-02). */
        int s = tp_pin_enter_ms();
        if (tt_peek_i64(p, &m) && (uint64_t)m == expected)
            ok = __atomic_compare_exchange_n((uint64_t *)p, &expected, (uint64_t)0, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE);
        tp_pin_leave_ms(s);
    } else {
        ok = __atomic_compare_exchange_n((uint64_t *)p, &expected, (uint64_t)0, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE);
    }
    return ok;
}
bool tp_valid(const void *p, uint8_t kind)
{
    return tp_valid_ms(p, kind);
}

enum : uint8_t {
    TP_CB_OWN          = 1u << 0,
    TP_CB_SIMPLE       = 1u << 1,
    TP_CB_LET_GO       = 1u << 2,
    TP_CB_OWN_DISASSOC = 1u << 3,
};
extern "C" {
void tt_fiber_run_watch_set(uint64_t *state_ptr, uint32_t gen, void (*dtor)(void *), void *ctx);
void tt_fiber_run_watch_clear(void *ctx, uint32_t gen);
}
struct item_owner;
struct cleanup_group;
struct tp_worker_cb {
    item_owner *current = nullptr;
    cleanup_group *disassoc_group = nullptr;
    uint8_t flags = 0;
    uint32_t refs = 1;            /* 1 for worker_main/waiter_main; +1 while bound to callback fiber's run_watch */
    uintptr_t gen = 0;
    pid_t tid = 0;                /* originating OS thread holding tp_thr_cb, or 0 once cleared on that thread */
    alignas(8) uint64_t cb_run_state = 0; /* hi32: (uint32_t)gen, lo32: active OS tid or 0 while parked/inactive */
    tp_worker_cb *next_retired = nullptr;
};
static __thread tp_worker_cb *tp_thr_cb = nullptr;
static tp_worker_cb *retired_worker_cbs = nullptr;
static void tp_worker_cb_unref(tp_worker_cb *cb, bool at_end = false);
static void tp_worker_cb_fiber_dtor(void *p) { tp_worker_cb_unref((tp_worker_cb *)p, /*at_end=*/true); }
/* True while the callback fiber for this worker slot is either parked (0) or running on this OS thread;
 * false once that fiber has migrated and is actively executing on a different OS thread. */
static inline bool tp_slot_is_local(const tp_worker_cb *slot)
{
    uint32_t rtid = (uint32_t)__atomic_load_n(&slot->cb_run_state, __ATOMIC_ACQUIRE);
    return rtid == 0u || rtid == (uint32_t)__atomic_load_n(&slot->tid, __ATOMIC_RELAXED);
}
static inline void tp_thr_cb_clear(tp_worker_cb *slot, uintptr_t gen)
{
    if (!slot || __atomic_load_n(&slot->gen, __ATOMIC_ACQUIRE) != gen) return;
    __atomic_store_n(&slot->current, (item_owner *)nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&slot->disassoc_group, (cleanup_group *)nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&slot->flags, (uint8_t)0, __ATOMIC_RELEASE);
    /* Clear lo32 tid via gen-checked CAS last so readers acquiring cb_run_state before
     * current/disassoc_group/flags never observe tid==0 paired with a stale owner, and a
     * stale fiber from an earlier generation cannot clobber a reused slot. */
    uint32_t g32 = (uint32_t)gen;
    uint64_t cur = __atomic_load_n(&slot->cb_run_state, __ATOMIC_ACQUIRE);
    while ((uint32_t)(cur >> 32) == g32 && (uint32_t)cur != 0u) {
        uint64_t next = (uint64_t)g32 << 32;
        if (__atomic_compare_exchange_n(&slot->cb_run_state, &cur, next, true, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE))
            break;
    }
}

struct disassoc_frame { struct cleanup_group *g; disassoc_frame *prev; tp_worker_cb *thr_cb; uintptr_t thr_cb_gen; };
struct fin_unwind {
    disassoc_frame df{ nullptr, nullptr, nullptr, 0 };
    struct item_owner *owner = nullptr;
    struct cleanup_group *disassoc_group = nullptr;
    struct tp_pool *long_pool = nullptr;
    tp_worker_cb *thr_cb = nullptr;
    uintptr_t thr_cb_gen = 0;
    fin_unwind *next_retired = nullptr;
};
static tt::FiberVal<disassoc_frame *> tp_disassoc_head;
static inline void tp_disassoc_unlink(disassoc_frame *node)
{
    disassoc_frame *head = tp_disassoc_head.get();
    if (head == node) { tp_disassoc_head.set(node->prev); return; }
    for (disassoc_frame *f = head; f; f = f->prev)
        if (f->prev == node) { f->prev = node->prev; return; }
}
static inline void tp_disassoc_replace(disassoc_frame *old_n, disassoc_frame *new_n)
{
    disassoc_frame *head = tp_disassoc_head.get();
    if (head == old_n) { tp_disassoc_head.set(new_n); return; }
    for (disassoc_frame *f = head; f; f = f->prev)
        if (f->prev == old_n) { f->prev = new_n; return; }
}
static int self_disassoc_count(const struct cleanup_group *g)
{
    int n = 0;
    bool saw_slot = false;
    tp_worker_cb *slot = tp_thr_cb;
    bool local = slot && tp_slot_is_local(slot);
    uintptr_t slot_gen = local ? __atomic_load_n(&slot->gen, __ATOMIC_ACQUIRE) : 0;
    cleanup_group *sg = local ? __atomic_load_n(&slot->disassoc_group, __ATOMIC_ACQUIRE) : nullptr;
    for (const disassoc_frame *f = tp_disassoc_head.get(); f; f = f->prev) {
        if (f->g == g) {
            n++;
            if (local && f->thr_cb == slot && f->thr_cb_gen == slot_gen) saw_slot = true;
        }
    }
    if (sg == g && !saw_slot) n++;
    return n;
}
/* ---- callback instances: actions run after the callback returns ---- */
struct instance {
    HANDLE set_event = nullptr, release_mutex = nullptr, release_sem = nullptr; LONG sem_count = 0;
    void *leave_cs = nullptr; HMODULE free_lib = nullptr;
    HMODULE held = nullptr;               /* this callback's reference on SetThreadpoolCallbackLibrary's DLL */
    struct item_owner *owner = nullptr;   /* for DisassociateCurrentThreadFromCallback */
    struct tp_pool *pool = nullptr;       /* the pool running it (CallbackMayRunLong) */
    struct cleanup_group *disassoc_group = nullptr;
    disassoc_frame *disassoc_node = nullptr;
    fin_unwind *fin_guard = nullptr;
    tp_worker_cb *thr_cb = nullptr;
    uintptr_t thr_cb_gen = 0;
    tt::UnwindUndo *long_undo = nullptr;
    void *finalization_cb = nullptr;
    void *finalization_ctx = nullptr;
    bool disassociated = false;
    bool at_end = false;                  /* one of the actions, held or finalization_cb is set: a plain callback asks once, not for each */
    bool may_run_long = false;            /* CallbackMayRunLong ran: later calls succeed (Windows, Wine) */
    uint64_t fire_gen = 0;                /* 'T': exact timer expiry generation for atomic claim */
};

/* a pool (see "pools" below): its queue, workers and limits */
struct item_owner;
struct io_packet { void *ov; DWORD status; ULONG_PTR bytes; };
struct job { item_owner *owner; void *arg; int64_t queued_ns; io_packet io; uint64_t fire_gen = 0; };
/* a worker's entry in its pool's idle list. On the heap: a worker that an APC ends (ExitThread) while idle leaves it in
 * the list, where it only costs one job a late start (tt_thread memory stays valid: a late wake is harmless) */
struct idle_worker { tt_thread *t; idle_worker *next; bool woken; };
struct JobQueue {
    job *buf = nullptr;
    size_t head = 0, count = 0, cap = 0;   /* cap is 0 or power of 2 */
    ~JobQueue() { free(buf); }
    bool empty() const noexcept { return count == 0; }
    size_t size() const noexcept { return count; }
    job &operator[](size_t i) noexcept { return buf[(head + i) & (cap - 1u)]; }
    job &front() noexcept { return buf[head]; }
    job &back() noexcept { return buf[(head + count - 1u) & (cap - 1u)]; }
    void pop_front() noexcept { head = (head + 1u) & (cap - 1u); count--; }
    void erase_at(size_t idx) noexcept
    {
        if (idx == 0) { pop_front(); return; }
        size_t mask = cap - 1u;
        for (size_t i = idx; i + 1u < count; i++)
            buf[(head + i) & mask] = buf[(head + i + 1u) & mask];
        count--;
    }
    WINAPI __attribute__((noinline, cold)) bool grow() noexcept
    {
        size_t ncap = cap ? cap * 2u : 16u;
        if (ncap < cap || ncap > SIZE_MAX / sizeof(job)) return false;
        job *nb = (job *)malloc(ncap * sizeof(job));
        if (!nb) return false;
        for (size_t i = 0; i < count; i++) nb[i] = buf[(head + i) & (cap - 1u)];
        free(buf);
        buf = nb; head = 0; cap = ncap;
        return true;
    }
    __attribute__((always_inline)) bool ensure_space() noexcept
    {
        return __builtin_expect(count < cap, 1) || grow();
    }
    __attribute__((always_inline)) void push_back_unchecked(const job &j) noexcept
    {
        buf[(head + count) & (cap - 1u)] = j;
        count++;
    }
};
struct tp_pool {
    alignas(8) uint64_t magic = 0;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    JobQueue jobs;
    bool jobs_empty() const noexcept { return jobs.empty(); }
    size_t jobs_size() const noexcept { return jobs.size(); }
    int workers = 0, idle = 0;   /* idle: waiting workers no submit has claimed yet */
    int claimed = 0;             /* idle workers a submit took for its job that have not woken yet */
    int unwoken = 0;             /* the claimed ones not signalled yet (due_wakes_locked) */
    int64_t wake_ns = 0;         /* when one was last signalled */
    idle_worker *idle_list = nullptr;   /* the `idle` and `unwoken` ones (lock) */
    int long_running = 0;        /* callbacks that declared a long run (CallbackMayRunLong, WT_EXECUTELONGFUNCTION):
                                    not counted against the burst cap, so the queue behind them gets workers at once */
    int refs = 1;                /* atomic refcount: handle + bound objects + workers */
    DWORD max = 512, min = 0;    /* Windows' defaults for a new pool */
    int64_t grown_ns = 0;        /* when the injector last added a worker */
    bool closed = false, is_default = false, closing_drain = false;   /* CloseThreadpool: idle workers leave, queued simple/'P' callbacks are dropped */
    SIZE_T stack_reserve = 0, stack_commit = 0;   /* SetThreadpoolStackInformation; from the program image at first */
    tp_pool *next_retired = nullptr;
};

/* Packed atomic state for item_owner so normal submit -> dequeue -> owner_done transitions need zero o->lock:
 *   bits  0..19: queued   (max 1,048,575)
 *   bits 20..39: running  (max 1,048,575)
 *   bits 40..59: started  (TP_IO started operations, max 1,048,575)
 *   bit  60:     closed   (Close* called; reap when outstanding drops to 0)
 *   bit  61:     drop     (queued callbacks are dropped, not run)
 *   bit  62:     waiters  (idle_waiters > 0 under o->lock) */
static constexpr uint64_t ST_Q_ONE    = 1ULL << 0;
static constexpr uint64_t ST_Q_MASK   = 0xFFFFFULL << 0;
static constexpr uint64_t ST_R_ONE    = 1ULL << 20;
static constexpr uint64_t ST_R_MASK   = 0xFFFFFULL << 20;
static constexpr uint64_t ST_S_ONE    = 1ULL << 40;
static constexpr uint64_t ST_S_MASK   = 0xFFFFFULL << 40;
static constexpr uint64_t ST_OUT_MASK = ST_Q_MASK | ST_R_MASK | ST_S_MASK;
static constexpr uint64_t ST_CLOSED   = 1ULL << 60;
static constexpr uint64_t ST_DROP     = 1ULL << 61;
static constexpr uint64_t ST_WAITERS  = 1ULL << 62;
static constexpr uint64_t ST_SLOW     = ST_CLOSED | ST_DROP | ST_WAITERS;
static inline int st_queued(uint64_t s)       { return (int)((s & ST_Q_MASK) >> 0); }
static inline int st_running(uint64_t s)      { return (int)((s & ST_R_MASK) >> 20); }
static inline int st_started(uint64_t s)      { return (int)((s & ST_S_MASK) >> 40); }
static inline bool st_outstanding(uint64_t s) { return (s & ST_OUT_MASK) != 0; }

/* every pool object counts queued and running callbacks so the WaitFor*Callbacks calls work */
struct item_owner {
    alignas(8) uint64_t magic = 0;
    alignas(8) uint64_t state = 0;   /* atomic packed queued/running/started + closed/drop/waiters */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t idle = PTHREAD_COND_INITIALIZER;
    uint32_t idle_waiters = 0;       /* under lock; mirrors ST_WAITERS bit in state */
    void (*free_arg)(void *) = nullptr;   /* frees a dropped job's argument (thread-pool I/O: its completion) */
    struct cleanup_group *group = nullptr;
    struct cleanup_group *owner_group = nullptr;   /* refcounted group for disassociated-callback wait */
    item_owner *grp_prev = nullptr, *grp_next = nullptr;   /* intrusive list under group->lock */
    bool in_group_list = false;
    HMODULE race_dll = nullptr;                               /* see "the DLL of a callback" */
    void *actctx = nullptr;                                   /* the activation context of the environment, held */
    void (*run)(item_owner *, instance *, void *) = nullptr;   /* invoke the PE callback (run_env: with what the environment names) */
    void (*run_bare)(item_owner *, instance *, void *) = nullptr;   /* what run_env calls */
    void *cb = nullptr, *ctx = nullptr, *cancel_cb = nullptr, *finalization_cb = nullptr;
    int kind = 0;                                             /* 'W'ork, 'T'imer, 'A'wait, 'S'imple, 'P'osted */
    bool auto_close = false;                                  /* 'P': reap on completion when not claimed by group */
    bool simple_ran = false;                                  /* 'P': callback actually ran (do not fire cancel_cb) */
    alignas(8) uint64_t due_gen = 0;                          /* 'T' (atomic): bit 0 = due, bits 1..63 = monotonic expiry/cancel gen */
    bool ctx_unasked = false;                                 /* a timer queue's or registered wait's flags are none of those of sweep439 */
    bool actctx_made = false;                                 /* actctx is the one that was active when the object was made */
    tp_pool *pool = nullptr;                           /* CallbackEnvironment's pool; null: the default pool */
    void (WINAPI *destroy)(item_owner *, bool plain) = nullptr;      /* unregisters + cleans up (Close*) */
    void (*free_mem)(item_owner *) = nullptr;                 /* deletes memory when refs hits 0 */
    int refs = 1;                                             /* owning refcount (1 = live; pinned under tp_reg_lock) */
    void (*free_legacy)(void *, bool plain) = nullptr; void *legacy = nullptr;   /* timer-queue timer / registered wait */
    HANDLE done_event = nullptr;                              /* signalled when a deferred close frees it */
    item_owner *next_retired = nullptr;
    ~item_owner();
};
struct group_batch_item { item_owner *o; int claim; void *cancel_cb; void *obj_ctx; };
struct group_batch_state {
    struct cleanup_group *g;
    std::vector<group_batch_item> items;
    size_t next = 0;
    group_batch_state *next_retired = nullptr;
};
struct stale_handle;
struct worker_spawn_tok {
    tp_pool *p;
    int workers_left;
    int refs_left;
    worker_spawn_tok *next_retired;
};
struct waiter;
static constexpr int32_t TP_PIN_FREE_BATCH = 64;
static int32_t g_tp_pin_free_count = 0;
static item_owner *retired_owners = nullptr;
static item_owner *retired_free_owners = nullptr;
static struct cleanup_group *retired_free_groups = nullptr;
static ::timer_queue *retired_free_tqueues = nullptr;
static ::legacy_timer *retired_free_ltimers = nullptr;
static ::legacy_wait *retired_free_lwaits = nullptr;
static fin_unwind *retired_fins = nullptr;
static group_batch_state *retired_batches = nullptr;
static stale_handle *retired_stales = nullptr;
static tp_pool *retired_pools = nullptr;
static worker_spawn_tok *retired_spawn_toks = nullptr;
static waiter *retired_waiters = nullptr;
static WINAPI void tp_drain_retired_pools(bool force_pin = false);
static void tp_drain_retired_hook() { tp_drain_retired_pools(true); }
TT_RETIRE_DRAIN_HOOK(g_tp_pool_drain_hook, tp_drain_retired_hook)
static void tp_free_retired_waiters(waiter *list, tt::UnwindUndo *ws_u);
static void tp_repush_retired_waiters(void *arg);
template <class T> static inline void tp_retire_push(T *&head, T *node)
{
    T *cur = __atomic_load_n(&head, __ATOMIC_RELAXED);
    do { node->next_retired = cur; }
    while (!__atomic_compare_exchange_n(&head, &cur, node, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
template <class T> static inline void tp_retire_pin_free(T *&head, T *node, bool plain = false)
{
    int32_t cnt = __atomic_add_fetch(&g_tp_pin_free_count, 1, __ATOMIC_ACQ_REL);
    tp_retire_push(head, node);
    if (__builtin_expect(cnt >= TP_PIN_FREE_BATCH, 0)) {
        if (!plain && tt_nosuspend == 0 && !tt_unwind_ending)
            tp_drain_pin_free(false);
        else
            tt_retire_drain_mark(&g_tp_pool_drain_hook);
    }
}
static void tp_drain_retired(bool force_pin = false);
static WINAPI void pool_unref(tp_pool *p, int n = 1, bool plain = false);
inline void owner_ref(item_owner *o) { __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL); }
static WINAPI __attribute__((noinline, cold)) void owner_unref_free_ms(item_owner *o, bool plain)
{
    /* Release o->pool immediately when refs hits 0 so a closed pool's magic clears right away
     * (test_pool_close_1440), while deferring memory frees behind batched tp_pin_drain(). */
    if (o->pool) { tp_pool *p = o->pool; o->pool = nullptr; pool_unref(p, 1, plain); }
    if (o->kind == 'P') {
        o->free_mem(o);
        return;
    }
    tp_retire_pin_free(retired_free_owners, o, plain);
}
inline void owner_unref(item_owner *o, bool plain = false)
{
    if (__builtin_expect(__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0 && o->free_mem, 0))
        owner_unref_free_ms(o, plain);
}
static inline __attribute__((always_inline)) item_owner *tp_pin_owner_ms(void *p, uint8_t kind)
{
    if (__builtin_expect(!p || (((uintptr_t)p & 7u) != 0), 0)) return nullptr;
    uint64_t expected = tp_magic_val_ms(p, kind);
    int64_t m = 0;
    if (__builtin_expect(!tt_peek_i64(p, &m) || (uint64_t)m != expected, 0)) return nullptr;
    int s = tp_pin_enter_ms();
    item_owner *o = nullptr;
    if (__builtin_expect(tt_peek_i64(p, &m) && (uint64_t)m == expected, 1)) {
        item_owner *cand = (item_owner *)p;
        int cur = __atomic_load_n(&cand->refs, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&cand->refs, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                o = cand;
                break;
            }
        }
    }
    tp_pin_leave_ms(s);
    return o;
}
WINAPI item_owner *tp_pin_owner(void *p, uint8_t kind)
{
    return tp_pin_owner_ms(p, kind);
}
/* the pool object whose callback this thread runs (Close* from inside it must not wait for itself) */
static tt::FiberVal<item_owner *> tp_current;
static tt::FiberVal<uint8_t> tp_cb_flags;
static tt::FiberVal<tp_worker_cb *> tp_cb_slot;
static tt::FiberVal<uintptr_t> tp_cb_gen;
static inline bool is_self_owner(const item_owner *o)
{
    tp_worker_cb *slot = tp_thr_cb;
    if (slot && tp_slot_is_local(slot) && __atomic_load_n(&slot->current, __ATOMIC_ACQUIRE) == o) return true;
    if (tp_current.get() != o) return false;
    /* Still on originating worker OS thread whose slot was cleared by a sibling fiber's Disassociate: not self. */
    if (slot && tp_cb_slot.get() == slot && __atomic_load_n(&slot->gen, __ATOMIC_ACQUIRE) == tp_cb_gen.get())
        return false;
    return true;
}
struct waiter;
static tt::FiberVal<waiter *> tp_in_waiter;   /* a waiter fiber: what runs on it is a WT_EXECUTEINWAITTHREAD callback */
__thread idle_worker *tp_idle_self;   /* a worker's entry in its pool's idle list */
enum { DONE_QUEUED, DONE_RUNNING, DONE_STARTED };
void owner_done(item_owner *o, int what, bool plain = false)
{
    if (what != DONE_STARTED) {
        uint64_t dec = (what == DONE_RUNNING) ? ST_R_ONE : ST_Q_ONE;
        uint64_t cur = __atomic_load_n(&o->state, __ATOMIC_ACQUIRE);
        /* Fast lockless path: when neither closed, drop, nor any waiter is present at the moment
         * of decrement, nobody can be waiting or about to reap o -> single CAS and never touch o again.
         * If any ST_SLOW bit appears before CAS succeeds, leave count intact (pinning o) and finish under o->lock. */
        /* So too, unless dropping, when others stay outstanding: they pin o, and the last one wakes the waiters and reaps. */
        while (!o->auto_close && ((cur & ST_SLOW) == 0 || (!(cur & ST_DROP) && st_outstanding(cur - dec)))) {
            if (__atomic_compare_exchange_n(&o->state, &cur, cur - dec, true, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE))
                return;
        }
        if (plain) tt_mutex_lock_plain(&o->lock); else pthread_mutex_lock(&o->lock);
        uint64_t after = __atomic_sub_fetch(&o->state, dec, __ATOMIC_SEQ_CST);
        bool idle = !st_outstanding(after);
        /* A thread waiting for idle (wait_idle) is woken and frees a closed object itself (bug: a callback that
         * closed its own object while CloseThreadpoolCleanupGroupMembers waited for it freed the object here,
         * without a wake: the waiter slept for good on freed memory). */
        bool reap = idle && ((after & ST_CLOSED) || o->auto_close) && !o->idle_waiters;
        if (reap) __atomic_fetch_or(&o->state, ST_CLOSED, __ATOMIC_SEQ_CST);
        /* (drop: an unregister from the object's own callback waits for the others to return, not for idle) */
        if ((idle || (after & ST_DROP)) && o->idle_waiters > 0)
            pthread_cond_broadcast(&o->idle);   /* under the lock: a closer woken by it frees o */
        if (plain) tt_mutex_unlock_plain(&o->lock); else pthread_mutex_unlock(&o->lock);
        if (reap) {
            if (plain) tp_retire_push(retired_owners, o);
            else { tp_test_hold(200); o->destroy(o, false); }
        }
        return;
    }
    if (plain) tt_mutex_lock_plain(&o->lock); else pthread_mutex_lock(&o->lock);
    uint64_t after;
    /* CancelThreadpoolIo: a started operation first, as io_sink (bug: a skip left by an earlier cancelling wait was
     * taken instead, the start stayed counted and WaitForThreadpoolIoCallbacks hung). With none started: nothing (a
     * cancelling wait took the start already; skips are not counted, a completion with none started is dropped) */
    {
        uint64_t cur = __atomic_load_n(&o->state, __ATOMIC_ACQUIRE);
        for (;;) {
            if (st_started(cur) == 0) { if (plain) tt_mutex_unlock_plain(&o->lock); else pthread_mutex_unlock(&o->lock); return; }   /* (bug: freed a closed idle one again) */
            if (__atomic_compare_exchange_n(&o->state, &cur, cur - ST_S_ONE, true, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) {
                after = cur - ST_S_ONE;
                break;
            }
        }
    }
    bool idle = !st_outstanding(after);
    bool reap = idle && (after & ST_CLOSED) && !o->idle_waiters;   /* (a waiter frees it, as above) */
    if ((idle || (after & ST_DROP)) && o->idle_waiters > 0)
        pthread_cond_broadcast(&o->idle);
    if (plain) tt_mutex_unlock_plain(&o->lock); else pthread_mutex_unlock(&o->lock);
    if (reap) {
        if (plain) tp_retire_push(retired_owners, o);
        else o->destroy(o, false);
    }
}
/* Close* (CloseThreadpoolWork/Timer/Wait, DeleteTimerQueueTimer, UnregisterWait): Windows does not
 * wait. The object is freed now when nothing is outstanding, otherwise when its last queued or running
 * callback returns (also when the closer is that callback). *others: callbacks outstanding besides the
 * caller's own. Returns true when it was freed now. */
bool close_async(item_owner *o, int *others = nullptr, bool *closed_first = nullptr, bool plain = false)
{
    if (plain) tt_mutex_lock_plain(&o->lock); else pthread_mutex_lock(&o->lock);
    uint64_t prev = __atomic_fetch_or(&o->state, ST_CLOSED, __ATOMIC_SEQ_CST);
    bool was = (prev & ST_CLOSED) != 0;   /* closed before: owner_done reaps it (review 246 M1: a second close of an idle one freed it twice) */
    if (closed_first) *closed_first = !was;
    /* (a registered waiter, CloseThreadpoolCleanupGroupMembers' claim included, frees it: the last one, wait_idle_keep) */
    bool idle = !was && !st_outstanding(prev) && !o->idle_waiters;
    if (others) *others = st_queued(prev) + st_running(prev) + st_started(prev) - (is_self_owner(o) ? 1 : 0);
    if (plain) tt_mutex_unlock_plain(&o->lock); else pthread_mutex_unlock(&o->lock);
    if (idle) {
        if (plain) tp_retire_push(retired_owners, o);
        else o->destroy(o, false);
    }
    return idle;
}
/* ---- pools, their work queues and workers ----
 * Each pool (CreateThreadpool, or the process's default pool) has its own lock, queue and workers, started on
 * demand up to its maximum (SetThreadpoolThreadMaximum: a private pool of 1 runs its callbacks one at a time,
 * and callbacks of one pool that block never starve another pool, as on Windows; bug: every pool shared the
 * default pool's max(4, CPUs) workers and ignored the limits, DirectStorage's three pools of 14 included).
 * The default pool is one of them (bug: it stopped at max(4, CPUs) workers and was never grown, so callbacks that
 * blocked on work queued behind them, Media Foundation's or a timer's, hung the pool for good; Windows' max is 512).
 * A submit with no idle worker starts one at once only up to max(4, CPUs) (or the minimum); beyond that, as
 * Windows injects threads gradually, the injector thread adds one worker per pool every INJECT_NS while the
 * oldest queued callback has waited that long (bug: a burst of short callbacks started a thread each, up to
 * 512). The minimum (SetThreadpoolThreadMinimum) is started at once and kept; other idle workers leave after
 * 30 s, and at once when the maximum drops below the count.
 * A pool lives while its handle, a pool object bound to it or a worker holds an atomic reference.
 * Lock order: pools_lock -> p->lock -> o->lock; pools_lock -> wq_lock; t_lock -> p->lock. */
pthread_mutex_t pools_lock = PTHREAD_MUTEX_INITIALIZER;
constexpr int64_t INJECT_NS = 25000000;
static inline int64_t pool_now_ns(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec * 1000000000LL + ts.tv_nsec; }
static WINAPI __attribute__((noinline)) int64_t pool_now_ns_ms(void) { return pool_now_ns(); }
static WINAPI __attribute__((noinline, cold)) void tp_mutex_lock_plain_ms(pthread_mutex_t *m) { tt_mutex_lock_plain(m); }
static WINAPI __attribute__((noinline, cold)) void tp_mutex_unlock_plain_ms(pthread_mutex_t *m) { tt_mutex_unlock_plain(m); }
std::vector<tp_pool *> *live_pools;   /* private pools (pools_lock): the injector scans them and the default pool */
WINAPI tp_pool *default_pool_get(void)
{
    static tp_pool *cached = nullptr;
    tp_pool *d = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (__builtin_expect(d != nullptr, 1)) return d;
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, [] {
        alignas(tp_pool) static unsigned char buf[sizeof(tp_pool)];
        tp_pool *p = new (buf) tp_pool();
        p->is_default = true;   /* max: 512, as a new pool's */
        __atomic_store_n(&cached, p, __ATOMIC_RELEASE);
    });
    return __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
}
static inline void pool_ref(tp_pool *p, int n = 1)
{
    if (!p->is_default) __atomic_add_fetch(&p->refs, n, __ATOMIC_RELAXED);
}
static WINAPI tp_pool *tp_pin_pool(tp_pool *p)
{
    if (!tp_valid_ms(p, TP_KIND_POOL)) return nullptr;
    int s = tp_pin_enter_ms();
    tp_pool *res = nullptr;
    if (tp_valid_ms(p, TP_KIND_POOL)) {
        if (p->is_default) res = p;
        else {
            int cur = __atomic_load_n(&p->refs, __ATOMIC_ACQUIRE);
            while (cur > 0) {
                if (__atomic_compare_exchange_n(&p->refs, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                    res = p;
                    break;
                }
            }
        }
    }
    tp_pin_leave_ms(s);
    return res;
}
/* Must be called WITHOUT p->lock or pools_lock held */
static WINAPI void pool_unref(tp_pool *p, int n, bool plain)
{
    if (p->is_default) return;
    int old = __atomic_load_n(&p->refs, __ATOMIC_ACQUIRE);
    for (;;) {
        if (old > n) {
            if (__atomic_compare_exchange_n(&p->refs, &old, old - n, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return;
            continue;
        }
        if (!__atomic_compare_exchange_n(&p->refs, &old, 0, true, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE))
            continue;
        __atomic_store_n(&p->magic, (uint64_t)0, __ATOMIC_SEQ_CST);
        tp_retire_pin_free(retired_pools, p, plain);
        if (plain || tt_unwind_ending || tt_nosuspend)
            tt_retire_drain_mark(&g_tp_pool_drain_hook);
        return;
    }
}
/* (the pool goes with the memory, not in destroy: a thread that pinned the object can be about to lock it, cancel_queued) */
inline item_owner::~item_owner() { if (pool) pool_unref(pool); pthread_mutex_destroy(&lock); pthread_cond_destroy(&idle); }
/* workers a submit may start at once: max(4, CPUs), at least the minimum, at most the maximum */
DWORD burst_cap(const tp_pool *p)
{
    DWORD n = (DWORD)tt_ncpus(); if (n < 4) n = 4;
    if (n < p->min) n = p->min;
    return n < p->max ? n : p->max;
}

/* the test hook (TITANIA_TEST_HOOKS=1): TITANIA_TEST_TP_WAKE_MS ms between a worker's wake-up and its count
 * update, the window of review 140's stale idle count */
int tp_wake_delay_ms(void)
{
    static int cached = -1;
    int v = __atomic_load_n(&cached, __ATOMIC_RELAXED);
    if (__builtin_expect(v >= 0, 1)) return v;
    const char *h = getenv("TITANIA_TEST_HOOKS"), *s = getenv("TITANIA_TEST_TP_WAKE_MS");
    v = (h && h[0] == '1' && s) ? atoi(s) : 0;
    if (v < 0) v = 0;
    __atomic_store_n(&cached, v, __ATOMIC_RELAXED);
    return v;
}

void run_instance_actions(instance &in)
{
    if (in.set_event) { auto se = (Handle_fn)K32_FN("SetEvent"); se(in.set_event); }
    if (in.release_sem) { auto rs = (ReleaseSemaphore_fn)K32_FN("ReleaseSemaphore"); rs(in.release_sem, in.sem_count, nullptr); }
    if (in.release_mutex) { auto rm = (Handle_fn)K32_FN("ReleaseMutex"); rm(in.release_mutex); }
    if (in.leave_cs) { auto lcs = (CS_fn)K32_FN("LeaveCriticalSection"); lcs(in.leave_cs); }
    if (in.free_lib) { auto fl = (FreeLibrary_fn)K32_FN("FreeLibrary"); fl(in.free_lib); }
}

static void group_disassoc_done(struct cleanup_group *g, bool plain = false);
WINAPI void raise_status(NTSTATUS st);

/* ---- the DLL of a callback (SetThreadpoolCallbackLibrary) ----
 * As recorded (RUN23 FX 1, RUN25 HX 3, RUN26 IK 4, sweep413 group.*): queued work and a callback that runs (all kinds) hold one reference on
 * it; an object, a timer, a wait or a queued simple callback does not, and is not called once the DLL is gone.
 * Who holds it when: submit takes it, the queued job carries it (job.arg), run_env takes it over (instance.held); for the other kinds
 * run_env takes it. It is given back in two steps (race_give, race_free): before the waiters are woken if it is not the last one,
 * so that who has waited unloads the DLL with a FreeLibrary of its own; the last one after they are woken, for then DllMain runs here
 * and may wait for this very callback. Until the waiters are woken nothing waits for the loader lock: a DllMain that has it may be the waiter. */
inline bool race_queued(const item_owner *o) { return o->kind == 'W'; }
/* a callback takes its reference -> h; NULL: goes on without one (the DLL stays for good); RACE_GONE: the DLL is gone */
const HMODULE RACE_GONE = (HMODULE)(LONG_PTR)-1;
__attribute__((noinline, cold)) HMODULE race_take(HMODULE h)
{
    const int r = tt_module_hold(h, 1);
    return r > 0 ? h : r ? nullptr : RACE_GONE;
}
/* -> h when it may be the last reference: race_free it once the waiters are woken */
__attribute__((noinline, cold)) HMODULE race_give(HMODULE h) { return tt_module_hold(h, -1) == 1 ? nullptr : h; }
__attribute__((noinline, cold)) void race_free(HMODULE h, int n = 1) { while (n-- > 0) tt_module_free(h); }
inline HMODULE race_of_job(const item_owner *o, void *arg) { return __builtin_expect(o->race_dll != nullptr, 0) && race_queued(o) ? (HMODULE)arg : nullptr; }
/* A callback is over that ran with the context ctx, above `depth` others that callbacks before it left. As recorded (RUN28 JS 1, 4; sweep439
 * left.*, many.*) it must be on top, once, or the process ends. all: not I/O, the wait thread and the old functions with flags, which were asked
 * only with another one on top (sweep423 left.*), nor our own callbacks, which are not asked (PCV-2); above others only that was asked, too, and
 * only for work. made: the object was made with ctx */
void ctx_end(void *ctx, int depth, bool all, bool made, bool work)
{
    if (!tt_actctx_alone(depth, ctx)) {
        void *const top = tt_actctx_active();
        if ((all && !depth) || (made && top && top != ctx))
            raise_status(all && depth && work ? (NTSTATUS)0xC015000F /* STATUS_SXS_EARLY_DEACTIVATION */ : (NTSTATUS)0xC0150010 /* STATUS_SXS_INVALID_DEACTIVATION */);
    }
    tt_actctx_leave(depth);
}
/* the callback of an object whose environment names a DLL, an activation context or a finalization callback */
__attribute__((cold)) void run_env(item_owner *o, instance *in, void *arg)
{
    if (o->race_dll) {
        HMODULE h = race_queued(o) && arg ? (HMODULE)arg : race_take(o->race_dll);   /* (submit may have got none) */
        if (h == RACE_GONE) {
            if (in->fire_gen) {
                uint64_t expect = in->fire_gen;
                __atomic_compare_exchange_n(&o->due_gen, &expect, expect & ~1ULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
            }
            if (o->free_arg) o->free_arg(arg);
            return;
        }
        in->held = h;
    }
    in->finalization_cb = o->finalization_cb;
    in->finalization_ctx = o->ctx;
    in->at_end = true;
    void *const ctx = o->actctx;
    const int depth = ctx ? tt_actctx_enter(ctx) : -1;
    const bool all = o->kind != 'I' && !tp_in_waiter.get() && !o->ctx_unasked && !tt_tp_runs_own_callback(), made = o->actctx_made, work = o->kind == 'W';
    o->run_bare(o, in, arg);   /* (o may be gone) */
    if (depth >= 0) ctx_end(ctx, depth, all, made, work);
}

/* what a callback left on its thread (sweep199, 200 state.*). Other state (priority, affinity, MXCSR, TLS, locks) stays for the
 * next callback on Windows, too */
inline bool in_transaction(void) { return TEB_FIELD(HANDLE volatile, TT_64 ? 0x17B8 : 0x0FAC) != nullptr; }   /* RtlGetCurrentTransaction */
inline bool leaves_state(const tt_thread *t)
{
    return __atomic_load_n(&t->imp_token, __ATOMIC_RELAXED) || t->background || tt_loader_cm.owned_by_self() || in_transaction() || tt_thread_nlangs || tt_actctx_used;
}
void left_behind(item_owner *o, tt_thread *t) __attribute__((noinline, cold));
static void disassociate_impl(instance *in, bool from_owner_fiber);
WINAPI void tt_DisassociateCurrentThreadFromCallback(instance *in);

struct cb_run_state {
    disassoc_frame df{ nullptr, nullptr, nullptr, 0 };
    tp_worker_cb *slot = nullptr;
    uintptr_t gen = 0;
    cb_run_state *next_retired = nullptr;
};
struct cb_run_cache {
    cb_run_state *head = nullptr;
    uint32_t cnt = 0;
    ~cb_run_cache()
    {
        while (head) {
            cb_run_state *n = head->next_retired;
            delete head;
            head = n;
        }
    }
};
static tt::FiberObj<cb_run_cache> tp_cb_run_cache;
static cb_run_state *retired_cb_runs = nullptr;
static void tp_drain_retired_cb_runs(void);
TT_RETIRE_DRAIN_HOOK(g_tp_cb_run_drain_hook, tp_drain_retired_cb_runs)
static void tp_drain_retired_cb_runs(void)
{
    if (__builtin_expect(__atomic_load_n(&retired_cb_runs, __ATOMIC_RELAXED) == nullptr, 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_tp_cb_run_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, [](void *arg) {
        auto *l = static_cast<cb_run_state *>(arg);
        if (!l) return;
        while (l) { auto *n = l->next_retired; tp_retire_push(retired_cb_runs, l); l = n; }
        tt_retire_drain_mark(&g_tp_cb_run_drain_hook);
    }, /*at_end=*/true);
    cb_run_state *c = nullptr;
    {
        tt::NoStop ns;
        c = __atomic_exchange_n(&retired_cb_runs, (cb_run_state *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(c);
    }
    while (c) {
        tt::NoStop ns;
        auto *n = c->next_retired;
        repush.held(n);
        delete c;
        c = n;
    }
    repush.end();
}
static inline cb_run_state *cb_run_alloc(void)
{
    if (cb_run_cache *c = tp_cb_run_cache.peek(); __builtin_expect(c && c->head, 1)) {
        cb_run_state *s = c->head;
        c->head = s->next_retired;
        c->cnt--;
        s->df = { nullptr, nullptr, nullptr, 0 };
        s->slot = nullptr;
        s->gen = 0;
        s->next_retired = nullptr;
        return s;
    }
    return new (std::nothrow) cb_run_state{};
}
static inline void cb_run_release(cb_run_state *s)
{
    if (!s) return;
    if (cb_run_cache *c = tp_cb_run_cache.get(); c && c->cnt < 4) {
        s->df = { nullptr, nullptr, nullptr, 0 };
        s->slot = nullptr;
        s->gen = 0;
        s->next_retired = c->head;
        c->head = s;
        c->cnt++;
        return;
    }
    delete s;
}

/* one callback of o counted queued already, on this thread (a worker's, or for WT_EXECUTEINWAITTHREAD its waiter's);
 * -> CallbackMayRunLong ran in it. noinline keeps cb_undo's frame distinct from worker_main/waiter_main's cb_slot_undo. */
__attribute__((noinline)) bool run_counted(item_owner *o, void *arg, tp_pool *p, uint64_t fire_gen = 0)
{
    tp_drain_retired();
    uint64_t prev = __atomic_fetch_add(&o->state, ST_R_ONE - ST_Q_ONE, __ATOMIC_SEQ_CST);
    if ((prev & ST_DROP) || (o->kind == 'T' && fire_gen && __atomic_load_n(&o->due_gen, __ATOMIC_ACQUIRE) != fire_gen)) {
        HMODULE last = race_of_job(o, arg);
        if (last) last = race_give(last);
        if (o->free_arg) o->free_arg(arg);
        owner_done(o, DONE_RUNNING);   /* (may free o) */
        if (last) race_free(last);
        return false;
    }
    instance in; in.owner = o; in.pool = p; in.fire_gen = fire_gen;
    tp_worker_cb *slot = tp_thr_cb;
    uintptr_t slot_gen = 0;
    uint8_t init_flags = (o->kind == 'P') ? TP_CB_SIMPLE : 0;
    if (o->kind != 'S' && !o->free_legacy && tt_code_is_titania(o->cb))
        init_flags |= TP_CB_OWN;
    /* Heap/pooled invocation state (never stack &cus/&df): safe across silent longjmp, fiber switch, DeleteFiber, ExitThread. */
    tt::UnwindUndo cb_undo(nullptr, [](void *ptr) {
        auto *u = (cb_run_state *)ptr;
        if (!tt_unwind_ending) {
            tp_worker_cb *s = u ? u->slot : tp_cb_slot.get();
            uintptr_t g = u ? u->gen : tp_cb_gen.get();
            if (s && s == tp_thr_cb) tp_thr_cb_clear(s, g);
            if (s) tt_fiber_run_watch_clear(s, (uint32_t)g);
            if (u && u->df.g) { tp_disassoc_unlink(&u->df); u->df.g = nullptr; }
            tp_current.set(nullptr);
            tp_cb_flags.set(0);
            tp_cb_slot.set(nullptr);
            tp_cb_gen.set(0);
        } else if (u && u->slot && u->slot == tp_thr_cb) {
            tp_thr_cb_clear(u->slot, u->gen);
        }
        if (u) {
            tp_retire_push(retired_cb_runs, u);
            tt_retire_drain_mark(&g_tp_cb_run_drain_hook);
        }
    }, /*at_end=*/true);
    cb_run_state *crs = nullptr;
    {
        tt::NoStop ns;
        crs = cb_run_alloc();
        if (slot) {
            slot_gen = __atomic_add_fetch(&slot->gen, 1, __ATOMIC_RELAXED);
            if ((uint32_t)slot_gen == 0u) slot_gen = __atomic_add_fetch(&slot->gen, 1, __ATOMIC_RELAXED);
            __atomic_store_n(&slot->disassoc_group, (cleanup_group *)nullptr, __ATOMIC_RELAXED);
            __atomic_store_n(&slot->flags, init_flags, __ATOMIC_RELAXED);
            __atomic_add_fetch(&slot->refs, 1u, __ATOMIC_RELAXED);
            tt_fiber_run_watch_set(&slot->cb_run_state, (uint32_t)slot_gen, tp_worker_cb_fiber_dtor, slot);
            __atomic_store_n(&slot->current, o, __ATOMIC_RELEASE);
            in.thr_cb = slot;
            in.thr_cb_gen = slot_gen;
        }
        if (crs) {
            crs->slot = slot;
            crs->gen = slot_gen;
            in.disassoc_node = &crs->df;
            cb_undo.held(crs);
        }
    }
    tp_current.set(o);
    tp_cb_flags.set(init_flags);
    tp_cb_slot.set(slot);
    tp_cb_gen.set(slot_gen);
    o->run(o, &in, arg);
    tp_current.set(nullptr);
    tp_cb_flags.set((uint8_t)(tp_cb_flags.get() & (TP_CB_LET_GO | TP_CB_OWN_DISASSOC)));
    if (slot && __atomic_load_n(&slot->gen, __ATOMIC_ACQUIRE) == slot_gen) {
        __atomic_store_n(&slot->current, (item_owner *)nullptr, __ATOMIC_RELEASE);
        uint8_t keep = (uint8_t)(__atomic_load_n(&slot->flags, __ATOMIC_ACQUIRE) & (TP_CB_LET_GO | TP_CB_OWN_DISASSOC));
        __atomic_store_n(&slot->flags, keep, __ATOMIC_RELEASE);
    }
    tt_thread *t = tt_current();
    if (__builtin_expect(leaves_state(t), 0)) left_behind(in.disassociated ? nullptr : o, t);
    HMODULE last = nullptr;
    if (__builtin_expect(in.at_end, 0)) {
        run_instance_actions(in);
        const int given = in.held ? tt_module_hold(in.held, -1) : 1;
        if (given != 1) last = in.held;
        if (in.finalization_cb && (!last || given == -2) && tt_code_callable(in.finalization_cb)) {   /* (-2: not known) */
            /* WaitForThreadpoolWorkCallbacks returns before it (sweep440 dll.finalization_only, *.program_keeps_the_DLL); the close of a
             * cleanup group still waits for it, as for a callback that let go of its object */
            if (!in.disassociated && o->kind == 'W') disassociate_impl(&in, true);
            tt::UnwindUndo dll_undo(nullptr, [](void *ptr) { if (ptr) race_free((HMODULE)ptr); }, /*at_end=*/false);
            tt::UnwindUndo wait_undo(nullptr, [](void *ptr) {
                auto *s = (fin_unwind *)ptr;
                if (!s) return;
                if (s->disassoc_group) group_disassoc_done(s->disassoc_group, true);
                if (s->owner) owner_done(s->owner, DONE_RUNNING, true);
                if (s->long_pool) {
                    tt_mutex_lock_plain(&s->long_pool->lock);
                    s->long_pool->long_running--;
                    tt_mutex_unlock_plain(&s->long_pool->lock);
                }
                tp_retire_push(retired_fins, s);
            }, /*at_end=*/true);
            tt::UnwindUndo tls_undo(nullptr, [](void *ptr) {
                auto *s = (fin_unwind *)ptr;
                if (!s) return;
                if (s->df.g) {
                    tp_disassoc_unlink(&s->df);
                    s->df.g = nullptr;
                }
                tp_thr_cb_clear(s->thr_cb, s->thr_cb_gen);
                if (s->thr_cb) tt_fiber_run_watch_clear(s->thr_cb, (uint32_t)s->thr_cb_gen);
                tp_cb_flags.set(0);
                tp_cb_slot.set(nullptr);
                tp_cb_gen.set(0);
            }, /*at_end=*/false);
            fin_unwind *fs = new (std::nothrow) fin_unwind{};
            tt_nosuspend_enter();
            if (fs) {
                if (crs && crs->df.g) {
                    fs->df = crs->df;
                    tp_disassoc_replace(&crs->df, &fs->df);
                    crs->df.g = nullptr;
                }
                fs->owner = in.disassociated ? nullptr : o;
                fs->disassoc_group = in.disassoc_group;
                fs->long_pool = in.may_run_long ? p : nullptr;
                fs->thr_cb = slot;
                fs->thr_cb_gen = slot_gen;
                in.disassoc_node = &fs->df;
                in.fin_guard = fs;
                wait_undo.held(fs);
                tls_undo.held(fs);
            }
            if (last) dll_undo.held(last);
            tt_nosuspend_leave();
            {
                tt::AppCall ac;
                ((void (WINAPI *)(instance *, void *))in.finalization_cb)(&in, in.finalization_ctx);
            }
            tls_undo.back();
            tt_nosuspend_enter();
            tls_undo.end();
            wait_undo.end();
            dll_undo.end();
            if (fs) {
                in.fin_guard = nullptr;
                if (fs->df.g) {
                    if (crs) {
                        crs->df = fs->df;
                        tp_disassoc_replace(&fs->df, &crs->df);
                    } else {
                        tp_disassoc_unlink(&fs->df);
                    }
                    fs->df.g = nullptr;
                }
                in.disassoc_node = crs ? &crs->df : nullptr;
                tp_retire_push(retired_fins, fs);
            }
            tt_nosuspend_leave();
            if (fs) tp_drain_retired();
            in.finalization_cb = nullptr;
        }
    }
    if (in.disassociated) {
        if (crs && crs->df.g) {
            tp_disassoc_unlink(&crs->df);
            crs->df.g = nullptr;
        }
        if (in.disassoc_group) group_disassoc_done(in.disassoc_group);
    } else {
        owner_done(o, DONE_RUNNING);
    }
    tp_thr_cb_clear(slot, slot_gen);
    if (slot) tt_fiber_run_watch_clear(slot, (uint32_t)slot_gen);
    tp_cb_flags.set(0);
    tp_cb_slot.set(nullptr);
    tp_cb_gen.set(0);
    {
        tt::NoStop ns;
        cb_undo.end();
        cb_run_release(crs);
        crs = nullptr;
    }
    if (__builtin_expect(in.at_end, 0) && in.held) {
        tp_test_hold(200);
        in.owner = nullptr;   /* (it may be freed) */
        if (last) {
            race_free(last);
            if (in.finalization_cb && tt_code_callable(in.finalization_cb)) {
                tt::UnwindUndo long_undo(in.may_run_long ? p : nullptr, [](void *ptr) {
                    if (!ptr) return;
                    auto *pool = (tp_pool *)ptr;
                    tt_mutex_lock_plain(&pool->lock);
                    pool->long_running--;
                    tt_mutex_unlock_plain(&pool->lock);
                }, /*at_end=*/true);
                in.long_undo = &long_undo;
                {
                    tt::AppCall ac;
                    ((void (WINAPI *)(instance *, void *))in.finalization_cb)(&in, in.finalization_ctx);   /* as recorded: after DllMain */
                }
                long_undo.back();
                tt_nosuspend_enter();
                in.long_undo = nullptr;
                long_undo.end();
                tt_nosuspend_leave();
            }
        }
    }
    return in.may_run_long;
}

/* p->lock held: takes a worker off the idle list, for the caller to tt_thread_wake. TEB-free: the timer thread submits too. */
tt_thread *pop_idle_locked(tp_pool *p)
{
    idle_worker *w = p->idle_list;
    p->idle_list = w->next;
    __atomic_store_n(&w->woken, true, __ATOMIC_RELEASE);
    return w->t;
}
/* p->lock held: the claimed workers to signal now. Every job claims its own worker (callbacks may wait for each other),
 * but only WAKES of them are on their way at a time and each that arrives passes it on: a burst of short callbacks is
 * done by the first few, and the claims left without a job are taken back here (a futex wake and two context switches
 * per callback before). The injector goes on when a signalled worker does not come (ended by an APC, suspended).
 * WAKES: with 2, eight 500 us callbacks took half as long again (workers started one after the other); 8 is as before. */
constexpr int WAKES = 8;
void claim_idle_locked(tp_pool *p) { p->idle--; p->claimed++; p->unwoken++; }
template <bool ms = false>
int due_wakes_locked(tp_pool *p, tt_thread *(&out)[WAKES])
{
    while (p->unwoken && (size_t)p->claimed > p->jobs_size()) { p->unwoken--; p->claimed--; p->idle++; }
    int n = 0;
    while (p->unwoken && p->claimed - p->unwoken < WAKES) { p->unwoken--; out[n++] = pop_idle_locked(p); }
    if (n) p->wake_ns = ms ? pool_now_ns_ms() : pool_now_ns();
    return n;
}
/* Unlocks p->lock (a worker of a closing private pool may free p from then on), then wakes the n workers in wk (a
 * tt_thread is never freed): woken under the lock they ran straight into it. No suspension in between, as under the
 * lock: they may be other submits' workers. */
WINAPI void unlock_and_wake(tp_pool *p, tt_thread *const *wk, int n, bool plain = false)
{
    if (!plain) tt_nosuspend_enter();
    if (__builtin_expect(plain, 0)) tp_mutex_unlock_plain_ms(&p->lock);
    else tt_mutex_unlock_ms(&p->lock);
    for (int i = 0; i < n; i++) tt_thread_wake(wk[i]);
    if (!plain) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(--tt_nosuspend == 0, 1)) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0)) tt_unwind_leave_ms();
        }
    }
}
/* p->lock held: every idle worker rechecks the pool */
void wake_all_idle_locked(tp_pool *p)
{
    p->claimed += p->idle;
    p->idle = p->unwoken = 0;
    while (p->idle_list) tt_thread_wake(pop_idle_locked(p));
}
bool idle_woken(void)
{
    idle_worker *w = tp_idle_self;
    return !w || __atomic_load_n(&w->woken, __ATOMIC_ACQUIRE);
}
/* p->lock held: an idle worker waits up to 30 s for a job. The wait is alertable, as Windows' workers' (Vista and
 * later): an APC queued to an idle worker runs (Wine's threadpool.c 387 and 413 expect XP's non-alertable wait).
 * -> false: timed out */
bool idle_wait_locked(tp_pool *p, idle_worker *self)
{
    self->t = tt_current();
    self->woken = false;
    self->next = p->idle_list; p->idle_list = self;
    p->idle++;
    int64_t end = pool_now_ns() + 30000000000LL;   /* (monotonic, audit2 9.12: a wall-clock step changes nothing) */
    for (;;) {
        int64_t left = end - pool_now_ns();
        DWORD ms = left <= 0 ? 0 : (DWORD)((left + 999999) / 1000000);
        idle_worker *prev_idle = tp_idle_self;
        tp_idle_self = self;
        pthread_mutex_unlock(&p->lock);
        DWORD r = tt_wait_ex(0, nullptr, false, ms, true, idle_woken);
        tp_idle_self = prev_idle;
        pthread_mutex_lock(&p->lock);
        if (__atomic_load_n(&self->woken, __ATOMIC_ACQUIRE)) return true;
        if (r == WAIT_IO_COMPLETION || r == 0x101 /* STATUS_ALERTED */) {
            self->t = tt_current();
            continue;   /* (still in the list and counted idle) */
        }
        for (idle_worker **pp = &p->idle_list; *pp; pp = &(*pp)->next) if (*pp == self) { *pp = self->next; break; }
        if (p->idle) p->idle--;
        else { p->unwoken--; p->claimed--; }   /* (claimed meanwhile: it takes that job now) */
        return false;
    }
}
static void tp_worker_cb_unref(tp_worker_cb *cb, bool at_end)
{
    if (!cb) return;
    if (__atomic_sub_fetch(&cb->refs, 1u, __ATOMIC_ACQ_REL) != 0) return;
    if (!at_end && __atomic_load_n(&cb->tid, __ATOMIC_ACQUIRE) == 0) {
        delete cb;
        return;
    }
    tp_retire_push(retired_worker_cbs, cb);
    tt_retire_drain_mark(&g_tp_pool_drain_hook);
}
static void tp_worker_cb_end_undo(void *p)
{
    auto *cb = (tp_worker_cb *)p;
    if (!cb) return;
    __atomic_store_n(&cb->current, (item_owner *)nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&cb->disassoc_group, (cleanup_group *)nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&cb->flags, (uint8_t)0, __ATOMIC_RELEASE);
    if (tp_thr_cb == cb) {
        tp_thr_cb = nullptr;
        __atomic_store_n(&cb->tid, (pid_t)0, __ATOMIC_RELEASE);
    }
    tp_worker_cb_unref(cb, /*at_end=*/true);
}
static inline void tp_worker_cb_leave(tp_worker_cb *cb, tt::UnwindUndo &undo)
{
    if (!cb) return;
    __atomic_store_n(&cb->current, (item_owner *)nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&cb->disassoc_group, (cleanup_group *)nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&cb->flags, (uint8_t)0, __ATOMIC_RELEASE);
    if (tp_thr_cb == cb) {
        tp_thr_cb = nullptr;
        __atomic_store_n(&cb->tid, (pid_t)0, __ATOMIC_RELEASE);
    }
    {
        tt::NoStop ns;
        undo.end();
    }
    tp_worker_cb_unref(cb, /*at_end=*/false);
}
DWORD WINAPI worker_main(void *arg)
{
    tp_pool *p = (tp_pool *)arg;   /* the worker's reference was taken by its starter */
    tt::UnwindUndo cb_slot_undo(nullptr, tp_worker_cb_end_undo, /*at_end=*/true);
    tp_worker_cb *cb_slot = nullptr;
    {
        tt::NoStop ns;
        cb_slot = new (std::nothrow) tp_worker_cb();
        if (cb_slot) { cb_slot->tid = tt_current()->tid; tp_thr_cb = cb_slot; cb_slot_undo.held(cb_slot); }
    }
    idle_worker local = { tt_current(), nullptr, false };
    idle_worker *self = new (std::nothrow) idle_worker(local);
    if (!self) self = &local;   /* (out of memory: on the stack, as long as no APC ends the thread) */
    item_owner *last_owner = nullptr;
    tt_thread *wk[WAKES];
    pthread_mutex_lock(&p->lock);
    for (;;) {
        bool leave = !p->closing_drain && (DWORD)p->workers > p->max;   /* the maximum was lowered */
        while (!leave && (p->closing_drain || p->jobs_empty())) {
            /* closed, or the maximum lowered while waiting (bug: rechecked only after a callback, so surplus idle
             * workers stayed 30 s); hold workers off p->jobs while CloseThreadpool drains 'S'/'P' batches */
            if (!p->closing_drain && (p->closed || (DWORD)p->workers > p->max)) { leave = true; break; }
            last_owner = nullptr;
            if (!p->closing_drain) due_wakes_locked(p, wk);   /* (no job: takes claims back, signals nobody) */
            bool woken = idle_wait_locked(p, self);
            if (int d = tp_wake_delay_ms()) { pthread_mutex_unlock(&p->lock); usleep(d * 1000); pthread_mutex_lock(&p->lock); }
            /* a submit that counted on an idle worker took it off `idle` already (bug: `idle` dropped only here, so a
             * second submit before this wake-up saw the same worker idle, started nobody and its job waited for the
             * first callback: a deadlock when that callback waited for it) */
            if (woken && p->claimed > p->unwoken) p->claimed--;   /* (else the injector gave this one up) */
            DWORD keep = p->is_default && p->min < 1 ? 1 : p->min;
            if (!p->closing_drain && !woken && p->jobs_empty() && (DWORD)p->workers > keep) leave = true;
        }
        if (leave) {
            p->workers--; pthread_mutex_unlock(&p->lock); pool_unref(p);
            if (self != &local) delete self;
            tp_worker_cb_leave(cb_slot, cb_slot_undo);
            return 0;
        }
        auto &jq = p->jobs;
        job j = jq.front();
        if (last_owner && j.owner == last_owner && jq.size() > 1 && jq.back().owner != last_owner) {
            /* Fair round-robin across work objects (Win11: one TP_WORK burst cannot starve another on 1-thread pool) */
            size_t lim = jq.size() < 64 ? jq.size() : 64;
            size_t pick = 0;
            for (size_t k = 1; k < lim; k++) {
                if (jq[k].owner != last_owner) { pick = k; break; }
            }
            if (pick) {
                j = jq[pick];
                jq.erase_at(pick);
            } else {
                jq.pop_front();
            }
        } else {
            jq.pop_front();
        }
        last_owner = j.owner;
        int nwk = due_wakes_locked(p, wk);
        unlock_and_wake(p, wk, nwk);
        bool long_run = run_counted(j.owner, j.owner->kind == 'I' ? (void *)&j.io : j.arg, p, j.fire_gen);
        pthread_mutex_lock(&p->lock);
        if (long_run) p->long_running--;
    }
}
static void pool_pin_unwind(void *arg)
{
    if (arg) pool_unref(static_cast<tp_pool *>(arg), 1, /*plain=*/true);
}
static void start_workers_unwind(void *arg)
{
    auto *tok = static_cast<worker_spawn_tok *>(arg);
    if (!tok) return;
    if (tok->workers_left > 0 && tok->p) {
        tt::PlainLock l(tok->p->lock);
        tok->p->workers -= tok->workers_left;
    }
    if (tok->refs_left > 0 && tok->p)
        pool_unref(tok->p, tok->refs_left, /*plain=*/true);
    if (tok->workers_left > 0 || tok->refs_left > 0)
        __atomic_store_n(&tt_tp_starved, true, __ATOMIC_RELEASE);
    tp_retire_push(retired_spawn_toks, tok);
    tt_retire_drain_mark(&g_tp_pool_drain_hook);
}
void injector_kick(bool plain = false);
/* starts n workers of p (p->lock not held; their count and references are taken already).
 * H82-DLK-02 #4: spawn_u is constructed by the caller before taking p->lock / tt_nosuspend_enter(). */
void start_workers(tp_pool *p, int n, bool plain = false, worker_spawn_tok *tok = nullptr, tt::UnwindUndo *spawn_u = nullptr)
{
    keep_last_error kle(!plain);
    if (plain) tt_mutex_lock_plain(&p->lock); else pthread_mutex_lock(&p->lock);
    const SIZE_T reserve = p->stack_reserve, commit = p->stack_commit;   /* (0, the default pool: as the program was loaded) */
    if (plain) tt_mutex_unlock_plain(&p->lock); else pthread_mutex_unlock(&p->lock);
    typedef DWORD (WINAPI *start_fn)(void *);
    start_fn entry = (start_fn)tt_ntdll_tpp_worker_thread();
    for (int i = 0; i < n; i++) {
        /* (not CreateThread, which calls ntdll!NtCreateThreadEx and with it a program's hook: a completion in a no-suspend
         * region comes here. On Windows the kernel starts these threads, no hook sees them) */
        DWORD err;
        HANDLE h = nullptr;
        {
            tt::NoStop ns;
            h = tt_thread_create_ex(commit, reserve, 0, entry ? entry : worker_main, p, reserve ? 0x10000 /* STACK_SIZE_PARAM_IS_A_RESERVATION */ : 0, nullptr, &err);
            if (h) {
                if (tok) { tok->workers_left--; tok->refs_left--; }
                if (tt::Ref ho = tt::handle(h, TT_OBJ_THREAD)) tt_handle_close_if(h, ho.get());
            }
        }
        if (!h) {
            int left = n - i;
            tp_test_hold(50);
            if (plain) tt_mutex_lock_plain(&p->lock); else pthread_mutex_lock(&p->lock);
            p->workers -= left;
            if (tok) tok->workers_left = 0;
            if (plain) tt_mutex_unlock_plain(&p->lock); else pthread_mutex_unlock(&p->lock);
            if (tok) {
                { tt::NoStop ns; tok->refs_left = 0; if (spawn_u) spawn_u->end(); pool_unref(p, left, /*plain=*/true); }
                delete tok;
                tok = nullptr;
            } else {
                pool_unref(p, left, plain);
            }
            if (!__atomic_load_n(&tt_tp_starved, __ATOMIC_ACQUIRE)) injector_kick(plain);   /* it tries again while jobs wait */
            else {   /* tt_tp_tick does: the first free place is the worker's. Set again: a look that still counted the worker may be about to clear it */
                if (plain) tt_mutex_lock_plain(&pools_lock); else pthread_mutex_lock(&pools_lock);
                __atomic_store_n(&tt_tp_starved, true, __ATOMIC_RELEASE);
                if (plain) tt_mutex_unlock_plain(&pools_lock); else pthread_mutex_unlock(&pools_lock);
            }
            break;
        }
    }
    if (tok) {
        { tt::NoStop ns; if (spawn_u) spawn_u->end(); }
        delete tok;
    }
}
/* p->lock held: how many workers to start (counted and referenced now) */
int reserve_workers_locked(tp_pool *p, int want)
{
    int n = 0;
    while (n < want && (DWORD)p->workers < p->max) { p->workers++; n++; }
    if (n) pool_ref(p, n);
    return n;
}
/* p->lock held: reserve workers together with a pre-allocated unwind token armed into caller-owned spawn_u. */
int reserve_workers_guarded_locked(tp_pool *p, int want, bool plain, worker_spawn_tok **tok_out, tt::UnwindUndo *spawn_u)
{
    *tok_out = nullptr;
    int can = 0;
    if ((DWORD)p->workers < p->max) {
        DWORD avail = p->max - (DWORD)p->workers;
        can = (DWORD)want < avail ? want : (int)avail;
    }
    if (can <= 0) return 0;
    worker_spawn_tok *tok = nullptr;
    if (!plain && spawn_u && tt_thread_has_teb()) {
        tok = new (std::nothrow) worker_spawn_tok{ p, can, can, nullptr };
        if (!tok) return 0;   /* OOM before reserving: zero p->workers / p->refs leak */
    }
    int n;
    if (tok) {
        tt::NoStop ns;
        n = reserve_workers_locked(p, can);
        tok->workers_left = tok->refs_left = n;
        spawn_u->held(tok);
        *tok_out = tok;
    } else {
        n = reserve_workers_locked(p, can);
    }
    return n;
}
/* the injector: a host thread that adds workers to pools whose queue does not move, and wait threads that could not be made at once */
pthread_cond_t inject_cond = PTHREAD_COND_INITIALIZER;
bool injector_started;
bool injector_ticking;   /* atomic: it looks at every pool again within INJECT_NS / 2, no kick needed */
struct waiter;
waiter *waiter_unstarted(void);
void waiter_start(waiter *t, tt::UnwindUndo *ext_su = nullptr);
/* one look at every pool. pools_lock held, given up while it starts threads. -> something still waits, look again */
bool inject_round(bool set_proc_comm = false)
{
    bool backlog = false;
    tp_pool *grow[16]; int ng = 0;
    int64_t now = pool_now_ns();
    size_t np = live_pools ? live_pools->size() : 0;
    for (size_t i = 0; i <= np; i++) {
        tp_pool *p = i < np ? (*live_pools)[i] : default_pool_get();
        pthread_mutex_lock(&p->lock);
        if (!p->jobs_empty() && (p->idle || p->unwoken)) {   /* the jobs count on workers signalled before */
            backlog = true;
            tt_thread *wk[WAKES];
            int nwk = 0;
            if (now - p->wake_ns >= INJECT_NS) {   /* which do not come: given up, others instead */
                p->claimed = p->unwoken;
                while (p->idle && (size_t)p->claimed < p->jobs_size()) claim_idle_locked(p);
                nwk = due_wakes_locked(p, wk);
            }
            unlock_and_wake(p, wk, nwk);
            continue;
        }
        if (p->jobs_empty() || (DWORD)p->workers >= p->max) {   /* (a closed one with jobs is alive through their objects) */
            pthread_mutex_unlock(&p->lock);
            continue;
        }
        backlog = true;
        if (!p->jobs.front().queued_ns) p->jobs.front().queued_ns = now;
        if (ng < 16 && now - p->jobs.front().queued_ns >= INJECT_NS && now - p->grown_ns >= INJECT_NS && reserve_workers_locked(p, 1)) {
            p->grown_ns = now; grow[ng++] = p;
        }
        pthread_mutex_unlock(&p->lock);
    }
    waiter *w = waiter_unstarted();
    if (!ng && !w) return backlog;
    pthread_mutex_unlock(&pools_lock);
    char own[16] = {};
    if (set_proc_comm) {
        /* a thread takes over the name of the one that starts it: the program's meanwhile, as the others have (PLU-4: tt-kuser) */
        char name[16] = {};
        prctl(PR_GET_NAME, own, 0, 0, 0);
        int fd;
        do { fd = open("/proc/self/comm", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
        if (fd >= 0) { ssize_t k = tt_read_some_fd(fd, name, sizeof name - 1); close(fd); if (k > 0 && name[k - 1] == '\n') name[k - 1] = 0; }
        if (name[0]) prctl(PR_SET_NAME, name, 0, 0, 0);
    }
    for (int i = 0; i < ng; i++) start_workers(grow[i], 1);
    if (w) waiter_start(w);
    if (set_proc_comm) prctl(PR_SET_NAME, own, 0, 0, 0);
    pthread_mutex_lock(&pools_lock);
    return true;
}
void *injector_main(void *)
{
    pthread_mutex_lock(&pools_lock);
    for (;;) {
        __atomic_store_n(&injector_ticking, false, __ATOMIC_SEQ_CST);   /* before the scan: a submit that still read true is seen by it */
        if (!inject_round()) { pthread_cond_wait(&inject_cond, &pools_lock); continue; }
        __atomic_store_n(&injector_ticking, true, __ATOMIC_SEQ_CST);
        struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);   /* (as worker_main) */
        ts.tv_nsec += INJECT_NS / 2; if (ts.tv_nsec >= 1000000000) { ts.tv_sec++; ts.tv_nsec -= 1000000000; }
        pthread_cond_clockwait(&inject_cond, &pools_lock, CLOCK_MONOTONIC, &ts);
    }
    return nullptr;
}
/* Must be called WITHOUT p->lock or wq_lock held */
void injector_kick(bool plain)
{
    if (__atomic_load_n(&injector_ticking, __ATOMIC_SEQ_CST)) return;
    if (plain) tt_mutex_lock_plain(&pools_lock); else pthread_mutex_lock(&pools_lock);
    if (!injector_started) {
        pthread_t th; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        injector_started = !(plain ? (pthread_create)(&th, &a, injector_main, nullptr) : pthread_create(&th, &a, injector_main, nullptr)); pthread_attr_destroy(&a);   /* (else at the next kick) */
        __atomic_store_n(&tt_tp_starved, !injector_started, __ATOMIC_RELEASE);   /* (tt_tp_tick clears it, under pools_lock too) */
    }
    pthread_cond_signal(&inject_cond);
    if (plain) tt_mutex_unlock_plain(&pools_lock); else pthread_mutex_unlock(&pools_lock);
}
static void submit_drop_sysv(tp_pool *p, item_owner *o, void *arg, bool plain)
{
    if (plain) tt_mutex_unlock_plain(&p->lock); else pthread_mutex_unlock(&p->lock);
    HMODULE last = race_of_job(o, arg);
    if (last) last = race_give(last);
    if (o->free_arg) o->free_arg(arg);
    else if (o->kind == 'S') free(arg);
    owner_done(o, DONE_QUEUED, plain);
    if (last) race_free(last);
}
static WINAPI __attribute__((noinline, cold)) void submit_drop_ms(tp_pool *p, item_owner *o, void *arg, bool plain)
{
    submit_drop_sysv(p, o, arg, plain);
}
static WINAPI __attribute__((noinline, cold)) void submit_kick_ms(bool plain)
{
    injector_kick(plain);
}
static WINAPI __attribute__((noinline, cold)) void submit_cold_ms(item_owner *o, void *arg, tp_pool *p, bool counted, bool plain, const io_packet *io, uint64_t fire_gen)
{
    alignas(tt::UnwindUndo) unsigned char su_buf[sizeof(tt::UnwindUndo)];
    tt::UnwindUndo *spawn_u = nullptr;
    if (!plain && tt_nosuspend == 0 && tt_thread_has_teb())
        spawn_u = new (su_buf) tt::UnwindUndo(nullptr, start_workers_unwind, /*at_end=*/true);
    struct SpawnUndoGuard {
        tt::UnwindUndo *&u;
        __attribute__((always_inline)) ~SpawnUndoGuard() { if (u) u->~UnwindUndo(); }
    } spawn_u_guard{ spawn_u };
    if (__builtin_expect(plain, 0)) tt_mutex_lock_plain(&p->lock);
    else pthread_mutex_lock(&p->lock);
    if (__builtin_expect(
            (p->closed && (o->kind == 'S' || o->kind == 'P')) ||
            (counted && ((__atomic_load_n(&o->state, __ATOMIC_ACQUIRE) & ST_DROP) || (o->kind == 'T' && fire_gen && __atomic_load_n(&o->due_gen, __ATOMIC_ACQUIRE) != fire_gen))) ||
            !p->jobs.ensure_space(), 0)) {
        submit_drop_sysv(p, o, arg, plain);
        return;
    }
    bool kick = false;
    int spawn = 0, nwk = 0;
    worker_spawn_tok *spawn_tok = nullptr;
    tt_thread *wk[WAKES];
    int64_t qns = 0;
    if (p->idle > 0) claim_idle_locked(p);
    else if ((DWORD)(p->workers - p->long_running) < burst_cap(p)) {
        spawn = reserve_workers_guarded_locked(p, 1, plain, &spawn_tok, spawn_u);
        if (!spawn && (DWORD)p->workers < p->max) { qns = pool_now_ns(); kick = true; }
    } else if ((DWORD)p->workers < p->max) {
        qns = pool_now_ns();
        kick = true;
    }
    p->jobs.push_back_unchecked({ o, arg, qns, io ? *io : io_packet{}, fire_gen });
    if (p->unwoken) { nwk = due_wakes_locked<true>(p, wk); kick |= !nwk; }
    unlock_and_wake(p, wk, nwk, plain);
    if (spawn) start_workers(p, spawn, plain, spawn_tok, spawn_u);
    if (kick) injector_kick(plain);
}
/* counted: the caller counted the callback queued already (it pinned the object) */
WINAPI TT_NOSP void submit(item_owner *o, void *arg, tp_pool *pool = nullptr, bool counted = false, bool plain = false, const io_packet *io = nullptr, uint64_t fire_gen = 0)
{
    if (!counted) __atomic_fetch_add(&o->state, ST_Q_ONE, __ATOMIC_ACQ_REL);
    tp_pool *p = pool ? pool : o->pool ? o->pool : default_pool_get();
    if (__builtin_expect(__atomic_load_n(&p->idle, __ATOMIC_RELAXED) == 0, 0)) {
        submit_cold_ms(o, arg, p, counted, plain, io, fire_gen);
        return;
    }
    if (__builtin_expect(plain, 0)) tp_mutex_lock_plain_ms(&p->lock);
    else tt_mutex_lock_ms(&p->lock);
    /* a fire counted before a cancel (review 235 L3), or a simple callback on an already-closed pool (WNN-2): dropped here */
    if (__builtin_expect(
            (p->closed && (o->kind == 'S' || o->kind == 'P')) ||
            (counted && ((__atomic_load_n(&o->state, __ATOMIC_ACQUIRE) & ST_DROP) || (o->kind == 'T' && fire_gen && __atomic_load_n(&o->due_gen, __ATOMIC_ACQUIRE) != fire_gen))) ||
            !p->jobs.ensure_space(), 0)) {
        submit_drop_ms(p, o, arg, plain);
        return;
    }
    if (__builtin_expect(p->idle == 0, 0)) {
        if (__builtin_expect(plain, 0)) tp_mutex_unlock_plain_ms(&p->lock);
        else tt_mutex_unlock_ms(&p->lock);
        submit_cold_ms(o, arg, p, counted, plain, io, fire_gen);
        return;
    }
    bool kick = false;
    int nwk = 0;
    tt_thread *wk[WAKES];
    claim_idle_locked(p);   /* this job's worker (a later submit does not count on it) */
    p->jobs.push_back_unchecked({ o, arg, 0, io ? *io : io_packet{}, fire_gen });
    if (p->unwoken) { nwk = due_wakes_locked<true>(p, wk); kick |= !nwk; }   /* (none signalled: the injector watches those on their way) */
    unlock_and_wake(p, wk, nwk, plain);
    if (__builtin_expect(kick, 0)) submit_kick_ms(plain);
}
/* takes this owner's queued (not yet running) jobs out -> how many: the caller tells jobs_dropped */
int jobs_remove(item_owner *o, HMODULE *last = nullptr, int *nlast = nullptr, uint64_t max_fire_gen = 0)
{
    tp_pool *p = o->pool ? o->pool : default_pool_get();
    int removed = 0;
    pthread_mutex_lock(&p->lock);
    if (!p->jobs.empty()) {
        auto &jq = p->jobs;
        const size_t n = jq.size();
        size_t dst = 0;
        for (size_t i = 0; i < n; i++) {
            job &j = jq[i];
            if (j.owner == o && (!max_fire_gen || j.fire_gen < max_fire_gen)) {
                HMODULE held = race_of_job(o, j.arg);
                if (held && race_give(held)) { *last = held; ++*nlast; }
                if (o->free_arg) o->free_arg(j.arg);
                removed++;
            } else {
                if (dst != i) jq[dst] = j;
                dst++;
            }
        }
        jq.count = dst;
    }
    pthread_mutex_unlock(&p->lock);
    return removed;
}
/* n queued jobs of o are gone; true if o was closed, became idle, and was reaped */
bool jobs_dropped(item_owner *o, int n)
{
    pthread_mutex_lock(&o->lock);
    uint64_t after = __atomic_sub_fetch(&o->state, ST_Q_ONE * (uint64_t)n, __ATOMIC_SEQ_CST);
    bool idle = !st_outstanding(after);
    bool reap = idle && (after & ST_CLOSED) && !o->idle_waiters;
    if ((idle || (after & ST_DROP)) && o->idle_waiters > 0)
        pthread_cond_broadcast(&o->idle);
    pthread_mutex_unlock(&o->lock);
    if (reap) o->destroy(o, false);
    return reap;
}
bool cancel_queued(item_owner *o)
{
    HMODULE last = nullptr;
    int nlast = 0;
    tp_test_hold(500);
    int removed = jobs_remove(o, &last, &nlast);
    if (!removed) return false;
    bool reap = jobs_dropped(o, removed);
    if (nlast) race_free(last, nlast);
    return reap;
}
/* queued callbacks of o never run from now on (closing for good) */
void owner_drop(item_owner *o)
{
    pthread_mutex_lock(&o->lock);
    __atomic_fetch_or(&o->state, ST_DROP, __ATOMIC_SEQ_CST);
    pthread_mutex_unlock(&o->lock);
}
/* o->lock held. false: ExitProcess has ended the threads of the callbacks, which are not waited for (RUN26 IF 2; bug: a DLL's destructor
 * stood until the watchdog). o then stays as it is */
static bool wait_idle_locked(item_owner *o)
{
    while (st_outstanding(__atomic_load_n(&o->state, __ATOMIC_SEQ_CST))) {
        if (tt_process_only_exiter()) return false;
        tt_cond_wait_look(&o->idle, &o->lock);
    }
    return true;
}
static void idle_waiter_at_end(void *arg)
{
    if (!arg) return;
    auto *o = (item_owner *)arg;
    bool reap = false;
    {
        tt::PlainLock l(o->lock);
        if (o->idle_waiters && --o->idle_waiters == 0) {
            uint64_t prev = __atomic_fetch_and(&o->state, ~ST_WAITERS, __ATOMIC_SEQ_CST);
            reap = !st_outstanding(prev) && (prev & ST_CLOSED);
        }
    }
    if (reap) tp_retire_push(retired_owners, o);
}
/* true: o was closed while the caller waited (by one of its callbacks) and is the caller's, the last waiter's, to free */
bool wait_idle_keep(item_owner *o, bool cancel)
{
    if (cancel && cancel_queued(o)) return false;
    if (!st_outstanding(__atomic_load_n(&o->state, __ATOMIC_ACQUIRE))) return false;
    tp_test_hold(100);
    tt::UnwindUndo wait_undo(nullptr, idle_waiter_at_end, /*at_end=*/true);
    pthread_mutex_lock(&o->lock);
    /* idle by now: whoever ended the last callback or closed o has decided under the lock whether it frees o (bug: both did,
     * the late one hit the next object at that address, whose submit then did nothing) */
    if (!st_outstanding(__atomic_load_n(&o->state, __ATOMIC_SEQ_CST))) { pthread_mutex_unlock(&o->lock); return false; }
    {
        tt::NoStop ns;
        if (++o->idle_waiters == 1) __atomic_fetch_or(&o->state, ST_WAITERS, __ATOMIC_SEQ_CST);
        wait_undo.held(o);
    }
    const bool idle = wait_idle_locked(o);
    bool last, closed;
    {
        tt::NoStop ns;
        last = --o->idle_waiters == 0;
        closed = last && (__atomic_fetch_and(&o->state, ~ST_WAITERS, __ATOMIC_SEQ_CST) & ST_CLOSED);
        wait_undo.end();
    }
    pthread_mutex_unlock(&o->lock);
    return closed && idle;
}
void wait_idle(item_owner *o, bool cancel) { if (wait_idle_keep(o, cancel)) o->destroy(o, false); }
static WINAPI __attribute__((noinline)) void wait_idle_ms(item_owner *o, bool cancel) { wait_idle(o, cancel); }

/* ---- cleanup groups ---- */
struct cleanup_group {
    alignas(8) uint64_t magic = 0;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t disassoc_cv = PTHREAD_COND_INITIALIZER;
    item_owner *members_head = nullptr, *members_tail = nullptr;
    int active_disassoc = 0;
    int refs = 1;
    cleanup_group *next_retired = nullptr;
};
static inline void group_list_push_back(cleanup_group *g, item_owner *o)
{
    o->grp_prev = g->members_tail;
    o->grp_next = nullptr;
    if (g->members_tail) g->members_tail->grp_next = o;
    else g->members_head = o;
    g->members_tail = o;
    o->in_group_list = true;
}
static inline void group_list_unlink(cleanup_group *g, item_owner *o)
{
    if (!o->in_group_list) return;
    if (o->grp_prev) o->grp_prev->grp_next = o->grp_next;
    else g->members_head = o->grp_next;
    if (o->grp_next) o->grp_next->grp_prev = o->grp_prev;
    else g->members_tail = o->grp_prev;
    o->grp_prev = o->grp_next = nullptr;
    o->in_group_list = false;
}
static inline void group_ref(cleanup_group *g) { if (g) __atomic_add_fetch(&g->refs, 1, __ATOMIC_ACQ_REL); }
static inline void group_unref(cleanup_group *g, bool plain = false)
{
    if (g && __atomic_sub_fetch(&g->refs, 1, __ATOMIC_ACQ_REL) == 0)
        tp_retire_pin_free(retired_free_groups, g, plain);
}
static WINAPI void tp_drain_retired_pools(bool force_pin)
{
    bool has_t = __atomic_load_n(&retired_spawn_toks, __ATOMIC_RELAXED) != nullptr;
    bool has_w = __atomic_load_n(&retired_waiters, __ATOMIC_RELAXED) != nullptr;
    bool has_cb = __atomic_load_n(&retired_worker_cbs, __ATOMIC_RELAXED) != nullptr;
    int32_t pin_cnt = __atomic_load_n(&g_tp_pin_free_count, __ATOMIC_RELAXED);
    bool want_pin = pin_cnt > 0 && (force_pin || pin_cnt >= TP_PIN_FREE_BATCH);
    if (__builtin_expect(!has_t && !has_w && !has_cb && !want_pin, 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending, 0)) {
        tt_retire_drain_mark(&g_tp_pool_drain_hook);
        return;
    }
    if (has_cb) {
        tt::UnwindUndo cb_u(nullptr, [](void *arg) {
            auto *l = static_cast<tp_worker_cb *>(arg);
            if (!l) return;
            while (l) { auto *n = l->next_retired; tp_retire_push(retired_worker_cbs, l); l = n; }
            tt_retire_drain_mark(&g_tp_pool_drain_hook);
        }, /*at_end=*/true);
        tp_worker_cb *cbs = nullptr;
        {
            tt::NoStop ns;
            cbs = __atomic_exchange_n(&retired_worker_cbs, (tp_worker_cb *)nullptr, __ATOMIC_ACQ_REL);
            cb_u.held(cbs);
        }
        pid_t self_tid = tt_thread_has_teb() ? tt_current()->tid : 0;
        bool requeued = false;
        while (cbs) {
            tp_worker_cb *cur = cbs;
            pid_t ctid = __atomic_load_n(&cur->tid, __ATOMIC_ACQUIRE);
            bool can_free = !ctid || ctid == self_tid || tt_thread_tid_stopped(ctid, false);
            tt::NoStop ns;
            cbs = cur->next_retired;
            cb_u.held(cbs);
            cur->next_retired = nullptr;
            if (can_free) {
                if (ctid == self_tid && tp_thr_cb == cur) tp_thr_cb = nullptr;
                delete cur;
            } else {
                tp_retire_push(retired_worker_cbs, cur);
                requeued = true;
            }
        }
        cb_u.end();
        if (requeued) tt_retire_drain_mark(&g_tp_pool_drain_hook);
    }
    if (has_t) {
        tt::UnwindUndo tok_u(nullptr, [](void *arg) {
            auto *l = static_cast<worker_spawn_tok *>(arg);
            if (!l) return;
            while (l) { auto *n = l->next_retired; tp_retire_push(retired_spawn_toks, l); l = n; }
            tt_retire_drain_mark(&g_tp_pool_drain_hook);
        }, /*at_end=*/true);
        worker_spawn_tok *toks = nullptr;
        {
            tt::NoStop ns;
            toks = __atomic_exchange_n(&retired_spawn_toks, (worker_spawn_tok *)nullptr, __ATOMIC_ACQ_REL);
            tok_u.held(toks);
        }
        while (toks) {
            tt::NoStop ns;
            auto *n = toks->next_retired;
            tok_u.held(n);
            delete toks;
            toks = n;
        }
        tok_u.end();
    }
    if (has_w) {
        tt::UnwindUndo ws_u(nullptr, tp_repush_retired_waiters, /*at_end=*/true);
        waiter *ws = nullptr;
        {
            tt::NoStop ns;
            ws = __atomic_exchange_n(&retired_waiters, (waiter *)nullptr, __ATOMIC_ACQ_REL);
            ws_u.held(ws);
        }
        tp_free_retired_waiters(ws, &ws_u);
        ws_u.end();
    }
    if (want_pin) tp_drain_pin_free(force_pin);
}
template <class T, T *&Head, T *T::*Next = &T::next_retired, class Fn>
static inline void tp_drain_list_safe(Fn &&fn)
{
    if (__builtin_expect(!__atomic_load_n(&Head, __ATOMIC_ACQUIRE), 1)) return;
    tt::UnwindUndo repush(nullptr, [](void *arg) {
        auto *l = static_cast<T *>(arg);
        if (!l) return;
        while (l) {
            T *n = l->*Next;
            l->*Next = nullptr;
            T *h = __atomic_load_n(&Head, __ATOMIC_RELAXED);
            do { l->*Next = h; }
            while (!__atomic_compare_exchange_n(&Head, &h, l, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            l = n;
        }
        tt_retire_drain_mark(&g_tp_pool_drain_hook);
    }, /*at_end=*/true);
    T *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&Head, (T *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        T *cur = list;
        {
            tt::NoStop ns;
            list = cur->*Next;
            cur->*Next = nullptr;
            repush.held(list);
        }
        fn(cur);
    }
    repush.end();
}
static void tp_drain_retired_stales();
static void tp_drain_retired(bool force_pin)
{
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_tp_pool_drain_hook);
        return;
    }
    tp_drain_list_safe<group_batch_state, retired_batches>([](group_batch_state *b) { delete b; });
    tp_drain_retired_cb_runs();
    tp_drain_list_safe<fin_unwind, retired_fins>([](fin_unwind *f) { delete f; });
    tp_drain_retired_stales();
    tq_drain_retired();
    tp_drain_list_safe<item_owner, retired_owners>([](item_owner *o) { o->destroy(o, false); });
    tp_drain_retired_pools(force_pin);
}
static void group_disassoc_done(cleanup_group *g, bool plain)
{
    if (plain) tt_mutex_lock_plain(&g->lock); else pthread_mutex_lock(&g->lock);
    --g->active_disassoc;
    pthread_cond_broadcast(&g->disassoc_cv);
    if (plain) tt_mutex_unlock_plain(&g->lock); else pthread_mutex_unlock(&g->lock);
    group_unref(g, plain);
}
static cleanup_group *tp_pin_group(cleanup_group *g)
{
    if (!tp_valid_ms(g, TP_KIND_GROUP)) return nullptr;
    int s = tp_pin_enter_ms();
    cleanup_group *res = nullptr;
    if (tp_valid_ms(g, TP_KIND_GROUP)) {
        int cur = __atomic_load_n(&g->refs, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&g->refs, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                res = g;
                break;
            }
        }
    }
    tp_pin_leave_ms(s);
    return res;
}
void group_add(item_owner *o, cleanup_group *g)
{
    if (!g) return;
    o->group = g;
    o->owner_group = g;   /* takes caller's pinned ref */
    pthread_mutex_lock(&g->lock); group_list_push_back(g, o); pthread_mutex_unlock(&g->lock);
}
void group_remove(item_owner *o, bool plain = false)
{
    if (o->group) {
        if (plain) tt_mutex_lock_plain(&o->group->lock); else pthread_mutex_lock(&o->group->lock);
        group_list_unlink(o->group, o);
        if (plain) tt_mutex_unlock_plain(&o->group->lock); else pthread_mutex_unlock(&o->group->lock);
        o->group = nullptr;
    }
    if (o->owner_group) { cleanup_group *g = o->owner_group; o->owner_group = nullptr; group_unref(g, plain); }
}

/* TP_CALLBACK_ENVIRON v1 / v3 */
struct callback_env {
    DWORD Version;
    TT_PAD64(pad0)
    tp_pool *Pool;
    cleanup_group *CleanupGroup;
    void *CancelCallback;
    HMODULE RaceDll;
    void *ActivationContext;
    void *FinalizationCallback;
    DWORD Flags;
    DWORD CallbackPriority;   /* v3 only */
    DWORD Size;               /* v3 only */
};
static constexpr size_t ENV_V1_CORE = offsetof(callback_env, ActivationContext);
static constexpr size_t ENV_V1_FIN  = offsetof(callback_env, FinalizationCallback) + sizeof(void *);
struct env_snap { callback_env e; uint8_t level; };
static WINAPI __attribute__((noinline, cold)) void env_snapshot_partial(const callback_env *env, env_snap *out)
{
    out->level = 0;
    if (!tt_peek_copy(&out->e.Version, &env->Version, sizeof(DWORD))) return;
    out->level = 1;
    if (out->e.Version != 1u && out->e.Version != 3u) return;
    if (!tt_peek_copy(&out->e, env, ENV_V1_CORE)) return;
    out->level = 2;
    if (!tt_peek_copy(&out->e, env, ENV_V1_FIN)) return;
    out->level = 3;
    if (out->e.Version == 3u && tt_peek_copy(&out->e, env, sizeof(callback_env))) out->level = 4;
}
static inline void env_snapshot(const callback_env *env, env_snap *out)
{
    if (!env) { out->level = 0; return; }
    if (__builtin_expect(((uintptr_t)env & 4095u) <= 4096u - sizeof(callback_env), 1) &&
        tt_peek_copy(&out->e, env, sizeof(callback_env))) { out->level = 4; return; }
    env_snapshot_partial(env, out);
}
static WINAPI bool env_snap_valid(const env_snap &s)
{
    if (s.level == 0) return true;
    if (s.e.Version != 1u && s.e.Version != 3u) return false;
    if (s.level >= 2 && s.e.CancelCallback && !tt_code_callable(s.e.CancelCallback)) return false;
    if (s.level >= 3 && s.e.FinalizationCallback && !tt_code_callable(s.e.FinalizationCallback)) return false;
    if (s.e.Version == 3u && s.level >= 4 && s.e.CallbackPriority > 2u /* TP_CALLBACK_PRIORITY_LOW */) return false;
    return true;
}
void apply_env(item_owner *o, const env_snap &s)
{
    void *actctx = nullptr;
    cleanup_group *grp = nullptr;
    if (s.level >= 2) {
        if (s.e.Pool) o->pool = tp_pin_pool(s.e.Pool);
        if (s.e.CleanupGroup) grp = tp_pin_group(s.e.CleanupGroup);
        o->cancel_cb = s.e.CancelCallback;
        o->race_dll = s.e.RaceDll;   /* (no module, or one that goes right now: not called, as recorded) */
        if (s.level >= 3) { o->finalization_cb = s.e.FinalizationCallback; actctx = s.e.ActivationContext; }
    }
    /* sweep413 where.*, sweep423 which.*, environment.*: NULL: the one that is active now; -1 (TpSetCallbackNoActivationContext): none */
    o->actctx = tt_actctx_hold(actctx);
    o->actctx_made = o->actctx && !actctx && o->kind != 'P';
    if (o->race_dll || o->actctx || o->finalization_cb) { o->run_bare = o->run; o->run = run_env; }
    group_add(o, grp);   /* last: from here on another thread may close it */
}

/* ---- timers (host thread; queues callbacks) ---- */
/* due_ns: CLOCK_MONOTONIC, INT64_MAX never; due_ft: an absolute timer's next expiry (UTC FILETIME, 0: relative), which
 * a wall-clock set re-converts (timer_clock_set) */
struct timer_entry { item_owner *owner = nullptr; int64_t due_ns = 0; DWORD period_ms = 0; bool armed = false; bool is_set = false; int64_t due_ft = 0; bool dead = false; int heap_idx = -1; };
pthread_mutex_t t_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t t_cond = PTHREAD_COND_INITIALIZER;
struct TimerHeap {
    timer_entry **buf = nullptr;
    size_t n = 0, cap = 0;
    bool empty() const noexcept { return n == 0; }
    size_t size() const noexcept { return n; }
    timer_entry *&operator[](size_t i) noexcept { return buf[i]; }
    WINAPI __attribute__((noinline, cold)) bool grow() noexcept
    {
        size_t ncap = cap ? cap * 2u : 16u;
        if (ncap < cap || ncap > SIZE_MAX / sizeof(timer_entry *)) return false;
        timer_entry **nb = (timer_entry **)realloc(buf, ncap * sizeof(timer_entry *));
        if (!nb) return false;
        buf = nb;
        cap = ncap;
        return true;
    }
    __attribute__((always_inline)) bool push_back(timer_entry *t) noexcept
    {
        if (__builtin_expect(n == cap, 0) && !grow()) return false;
        buf[n++] = t;
        return true;
    }
    void pop_back() noexcept { n--; }
};
TimerHeap timers;   /* intrusive binary min-heap of armed timers (ordered by due_ns) */
bool timer_thread_started;
int64_t mono_ns(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec * 1000000000LL + ts.tv_nsec; }
inline void theap_swap(TimerHeap &h, int i, int j)
{
    timer_entry *a = h[i], *b = h[j];
    h[i] = b; h[j] = a;
    b->heap_idx = i; a->heap_idx = j;
}
WINAPI void theap_sift_up(TimerHeap &h, int i)
{
    while (i > 0) {
        int p = (i - 1) >> 1;
        if (h[p]->due_ns <= h[i]->due_ns) break;
        theap_swap(h, i, p);
        i = p;
    }
}
WINAPI void theap_sift_down(TimerHeap &h, int i)
{
    int n = (int)h.size();
    for (;;) {
        int l = (i << 1) + 1, r = l + 1, s = i;
        if (l < n && h[l]->due_ns < h[s]->due_ns) s = l;
        if (r < n && h[r]->due_ns < h[s]->due_ns) s = r;
        if (s == i) break;
        theap_swap(h, i, s);
        i = s;
    }
}
WINAPI bool theap_push(TimerHeap &h, timer_entry *t)
{
    int idx = (int)h.size();
    if (!h.push_back(t)) return false;
    t->heap_idx = idx;
    theap_sift_up(h, idx);
    return true;
}
WINAPI void theap_remove(TimerHeap &h, timer_entry *t)
{
    int idx = t->heap_idx;
    if (idx < 0) return;
    int last = (int)h.size() - 1;
    if (idx != last) {
        h[idx] = h[last];
        h[idx]->heap_idx = idx;
    }
    h.pop_back();
    t->heap_idx = -1;
    if (idx < (int)h.size()) {
        theap_sift_up(h, idx);
        theap_sift_down(h, idx);
    }
}
WINAPI void theap_update(TimerHeap &h, timer_entry *t)
{
    int idx = t->heap_idx;
    if (idx < 0) return;
    theap_sift_up(h, idx);
    theap_sift_down(h, t->heap_idx);
}
void *timer_main(void *)
{
    struct TimerFire { item_owner *o; uint64_t gen; };
    std::vector<TimerFire> fire;
    pthread_mutex_lock(&t_lock);
    for (;;) {
        int64_t now = mono_ns();
        bool kick = false;
        while (!timers.empty() && timers[0]->due_ns <= now) {
            timer_entry *t = timers[0];
            if (uint64_t left = t->due_ft ? tt_timer_left_100ns(t->due_ft) : 0) {   /* the program does not read that time yet: the next tick */
                t->due_ns = tt_due_mono_ns(left, mono_ns());
                theap_sift_down(timers, 0);
                continue;
            }
            /* A periodic timer whose last callback still waits for a thread: this period is dropped, as on Windows (sweep214
             * periodic.*; bug: all missed ones were called one after another once a thread was free, also after the stop). */
            if (!t->period_ms || !(__atomic_load_n(&t->owner->due_gen, __ATOMIC_ACQUIRE) & 1ULL)) {
                if (!tt::try_vec_grow(fire, fire.size() + 1)) {
                    if (!fire.empty()) break;
                } else {
                    uint64_t cur = __atomic_load_n(&t->owner->due_gen, __ATOMIC_RELAXED);
                    uint64_t next;
                    do { next = ((cur + 2ULL) & ~1ULL) | 1ULL; }
                    while (!__atomic_compare_exchange_n(&t->owner->due_gen, &cur, next, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED));
                    /* Pin owner before unlocking t_lock (as waiter_fire_locked) so a racing CloseThreadpoolTimer cannot free it. */
                    __atomic_fetch_add(&t->owner->state, ST_Q_ONE, __ATOMIC_ACQ_REL);
                    fire.push_back({ t->owner, next });
                }
            } else if (__atomic_load_n(&tt_tp_starved, __ATOMIC_RELAXED)) kick = true;   /* it waits for a thread */
            if (t->period_ms) {
                int64_t period_ns = (int64_t)t->period_ms * 1000000LL;
                t->due_ns = (t->due_ns > INT64_MAX - period_ns) ? INT64_MAX : t->due_ns + period_ns;
                t->due_ft = 0;   /* relative from now on, as Windows re-inserts it: only the first expiry follows a clock set */
                if (t->due_ns <= now)
                    t->due_ns = (now > INT64_MAX - period_ns) ? INT64_MAX : now + period_ns;
                theap_sift_down(timers, 0);
            } else {
                t->armed = false;
                theap_remove(timers, t);
            }
        }
        if (!fire.empty() || kick) {
            pthread_mutex_unlock(&t_lock);
            if (kick) tt_tp_tick();
            for (const TimerFire &fi : fire) submit(fi.o, nullptr, nullptr, true, false, nullptr, fi.gen);
            fire.clear();
            pthread_mutex_lock(&t_lock);
        }   /* (now is a little old then: a deadline since passed ends the wait below at once) */
        int64_t next = !timers.empty() ? timers[0]->due_ns : INT64_MAX;
        /* on CLOCK_MONOTONIC, as the deadlines (bug, audit2 9.12: a CLOCK_REALTIME wait, so setting the clock back
         * by an hour stopped every threadpool and timer-queue timer for that hour). INT64_MAX: none due ever (a
         * "forever" due time). A far one is slept for a day at a time (bug, audit2 9.11: realtime + a due time
         * centuries out wrapped negative, the wait returned at once and this thread spun a core) */
        if (next == INT64_MAX) pthread_cond_wait(&t_cond, &t_lock);
        else if (next > now) {
            if (next - now > TT_DUE_MAX_SLEEP_NS) next = now + TT_DUE_MAX_SLEEP_NS;
            struct timespec ts = { (time_t)(next / 1000000000LL), (long)(next % 1000000000LL) };
            pthread_cond_clockwait(&t_cond, &t_lock, CLOCK_MONOTONIC, &ts);
        }
    }
    return nullptr;
}
static WINAPI __attribute__((noinline, cold)) int64_t timer_abs_due_ms(int64_t due_ft)
{
    return tt_due_mono_ns(tt_timer_left_100ns(due_ft), mono_ns());
}
static WINAPI __attribute__((noinline, cold)) void timer_cancel_queued_ms(item_owner *o, uint64_t cancel_gen)
{
    int queued = jobs_remove(o, nullptr, nullptr, cancel_gen);
    if (queued) jobs_dropped(o, queued);
}
/* set (SetThreadpoolTimer, a cancelling wait): cancels what was set before, an expiry too whose callback has not begun. -> whether there was
 * something to cancel (sweep404 cancel.*, race.*, fired.*): TRUE to one of several callers, and never followed by that callback (SHE-2); a
 * one-shot timer has nothing from the start of its callback on (SHE-3), a periodic one always. Null: the callback on its way still comes */
static void timer_arm_sysv(timer_entry *t, int64_t due_ns, DWORD period, bool armed, int64_t due_ft = 0, bool *set = nullptr)
{
    uint64_t cancel_gen = 0;
    tt_mutex_lock_ms(&t_lock);
    if (set) {
        uint64_t cur = __atomic_load_n(&t->owner->due_gen, __ATOMIC_ACQUIRE);
        bool due = false;
        while (cur & 1ULL) {
            uint64_t next = (cur + 2ULL) & ~1ULL;
            if (__atomic_compare_exchange_n(&t->owner->due_gen, &cur, next, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                due = true;
                cancel_gen = next;
                break;
            }
        }
        *set = t->is_set && (t->armed || due);
    }
    if (!armed || t->dead) {
        t->armed = false; __atomic_store_n(&t->is_set, false, __ATOMIC_RELEASE); t->due_ft = 0;
        if (t->heap_idx >= 0) theap_remove(timers, t);
        tt_mutex_unlock_ms(&t_lock);
        if (__builtin_expect(cancel_gen != 0, 0)) {
            /* Drop t_lock before jobs_remove (PH1-ION-08): cancel_gen bounds removal to pre-cancel expiries. */
            timer_cancel_queued_ms(t->owner, cancel_gen);
        }
        return;
    }
    int64_t old_root = timers.empty() ? INT64_MAX : timers[0]->due_ns;
    int64_t eff_due = __builtin_expect(due_ft != 0, 0) ? timer_abs_due_ms(due_ft) : due_ns;
    t->due_ns = eff_due; t->period_ms = period; t->due_ft = due_ft;
    bool ok = true;
    if (t->heap_idx >= 0) {
        t->armed = true; __atomic_store_n(&t->is_set, true, __ATOMIC_RELEASE);
        theap_update(timers, t);
    } else if (theap_push(timers, t)) {
        t->armed = true; __atomic_store_n(&t->is_set, true, __ATOMIC_RELEASE);
    } else {
        t->armed = false; __atomic_store_n(&t->is_set, false, __ATOMIC_RELEASE); t->due_ft = 0;
        ok = false;
    }
    bool wake = ok && !timers.empty() && timers[0]->due_ns < old_root;
    tt_mutex_unlock_ms(&t_lock);
    if (wake) pthread_cond_signal(&t_cond);
    if (__builtin_expect(cancel_gen != 0, 0))
        timer_cancel_queued_ms(t->owner, cancel_gen);
}
/* false: no thread can be made (bug: it was taken for started, and no pool timer of the process fired from then on) */
bool timer_thread_start(void)
{
    if (__atomic_load_n(&timer_thread_started, __ATOMIC_ACQUIRE)) return true;
    tt::ScopedLock l(t_lock);
    if (!timer_thread_started) {
        pthread_t th; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        __atomic_store_n(&timer_thread_started, !pthread_create(&th, &a, timer_main, nullptr), __ATOMIC_RELEASE); pthread_attr_destroy(&a);
    }
    return timer_thread_started;
}
void timer_forget(timer_entry *t, bool plain = false)
{
    if (plain) tt_mutex_lock_plain(&t_lock); else pthread_mutex_lock(&t_lock);
    t->dead = true;
    t->armed = false;
    __atomic_store_n(&t->is_set, false, __ATOMIC_RELEASE);
    t->due_ft = 0;
    if (t->heap_idx >= 0) theap_remove(timers, t);
    if (plain) tt_mutex_unlock_plain(&t_lock); else pthread_mutex_unlock(&t_lock);
}
/* the wall clock was set (tt_clock_watch): absolute timers' deadlines from their FILETIMEs again */
void timer_clock_set(void)
{
    pthread_mutex_lock(&t_lock);
    int64_t now = mono_ns();
    bool any = false;
    if (!timers.empty()) {
        for (size_t i = 0; i < timers.size(); i++) {
            timer_entry *t = timers[i];
            if (t->due_ft) {
                t->due_ns = tt_due_mono_ns(tt_timer_left_100ns(t->due_ft), now);
                any = true;
            }
        }
        if (any) {
            for (int i = (int)timers.size() / 2 - 1; i >= 0; i--) theap_sift_down(timers, i);
        }
    }
    pthread_mutex_unlock(&t_lock);
    if (any) pthread_cond_signal(&t_cond);
}
bool timer_watching;
/* FILETIME due time: negative = relative 100 ns units, positive = absolute UTC, 0 = now; a CLOCK_MONOTONIC deadline,
 * INT64_MAX never (saturating, bug audit2 9.11: `(-v) * 100` negated INT64_MIN and wrapped for far due times, so
 * "never" fired at once). abs_ft: a future absolute one's FILETIME, 0 for a relative or past one (due now: nothing
 * to follow, no clock watcher). Wait timeouts (wait_arm) pass none: an absolute one does not follow a clock set
 * (audit2 L4) */
int64_t due_from_filetime(const int64_t *ft, int64_t *abs_ft = nullptr)
{
    int64_t v;
    memcpy(&v, ft, sizeof v);   /* a caller's FILETIME: 4-byte aligned only */
    uint64_t left = tt_timer_left_100ns(v);
    if (abs_ft) {
        *abs_ft = v > 0 && left ? v : 0;
        if (*abs_ft && !__atomic_load_n(&timer_watching, __ATOMIC_ACQUIRE)) {
            tt_clock_watch(timer_clock_set);
            __atomic_store_n(&timer_watching, true, __ATOMIC_RELEASE);
        }
    }
    return tt_due_mono_ns(left, mono_ns());
}

/* ---- waits ----
 * Armed waits share waiter threads, up to 63 objects each plus the waiter's wake event (one WaitForMultipleObjects),
 * as Windows' wait threads do (bug, audit2 10.8: every SetThreadpoolWait and every signal of a registered wait
 * created and ended a Windows thread, with DLL_THREAD_ATTACH/DETACH to every DLL: 100 a second for a 10 ms audio
 * event). A waiter idle for 30 s ends. Arming, disarming and closing change the waiter's list under wq_lock and
 * wake it; nothing waits for the waiter. An arm waits on its own duplicate of the handle (Windows references the
 * object: closing the handle does not end the wait), which only the waiter closes, after its wait returned. */
struct waiter;
struct stale_handle { HANDLE h; stale_handle *next; };
static constexpr unsigned STALE_HANDLE_POOL_CAP = 64;
static stale_handle *g_stale_handle_pool[STALE_HANDLE_POOL_CAP];
static int32_t g_stale_handle_pool_n = 0;
static uint32_t g_stale_handle_pool_hint = 0;
static stale_handle *stale_handle_pool_try_pop(void)
{
    if (__atomic_load_n(&g_stale_handle_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_stale_handle_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < STALE_HANDLE_POOL_CAP; i++) {
        unsigned idx = (start + i) & (STALE_HANDLE_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_stale_handle_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (stale_handle *s = __atomic_exchange_n(&g_stale_handle_pool[idx], (stale_handle *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_stale_handle_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_stale_handle_pool_hint, idx, __ATOMIC_RELAXED);
            return s;
        }
    }
    return nullptr;
}
static bool stale_handle_pool_try_push(stale_handle *s)
{
    if (!s || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_stale_handle_pool_n, __ATOMIC_RELAXED) >= (int32_t)STALE_HANDLE_POOL_CAP) return false;
    s->h = nullptr;
    s->next = nullptr;
    unsigned start = __atomic_load_n(&g_stale_handle_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < STALE_HANDLE_POOL_CAP; i++) {
        unsigned idx = (start + i) & (STALE_HANDLE_POOL_CAP - 1u);
        if (__atomic_load_n(&g_stale_handle_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        stale_handle *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_stale_handle_pool[idx], &exp, s, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_stale_handle_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_stale_handle_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}
static void stale_handle_recycle(stale_handle *s)
{
    if (!s) return;
    if (!stale_handle_pool_try_push(s)) delete s;
}
static void tp_drain_retired_stales()
{
    tp_drain_list_safe<stale_handle, retired_stales, &stale_handle::next>([](stale_handle *s) { stale_handle_recycle(s); });
}
struct wait_state { item_owner owner; HANDLE handle = nullptr; int64_t deadline = INT64_MAX, due_ft = 0;   /* wq_lock; due_ft: an absolute timeout */
                    uint64_t id = 0; waiter *wt = nullptr; tt_io_threads arming; uint32_t arming_waiters = 0; bool dead = false; uint8_t kind = 0;   /* kind: give_back */
                    bool repeat = false; DWORD repeat_ms = 0xFFFFFFFF;   /* registered waits: re-armed by the waiter */
                    bool in_waiter = false; stale_handle *stale_node = nullptr; };   /* WT_EXECUTEINWAITTHREAD: the waiter runs it, its waits' callbacks one by one */
/* what a satisfied wait took from its object, to give back when nobody gets the callback */
enum give_back : uint8_t { GB_NONE, GB_EVENT, GB_SEMAPHORE, GB_MUTEX, GB_TIMER };
constexpr int WAITER_MAX = 63;   /* MAXIMUM_WAIT_OBJECTS - the wake event */
struct waiter { HANDLE wake = nullptr; tt_object *wake_obj = nullptr; int n = 0; bool registered = false, started = false, spawning = false;   /* started (wq_lock): its thread is there or being made; spawning: waiter_start in flight */
                wait_state *ents[WAITER_MAX]; std::vector<HANDLE> stale; stale_handle *stale_head = nullptr;
                /* its wait now (wq_lock): from the snapshot of ents (arm ids up to snap) until what it took is given out or back */
                bool waiting = false; uint64_t round = 0, snap = 0; int fences = 0; tt_thread *thread = nullptr;
                waiter *next_retired = nullptr; };
static void tp_repush_retired_waiters(void *arg)
{
    auto *l = static_cast<waiter *>(arg);
    if (!l) return;
    while (l) { auto *n = l->next_retired; tp_retire_push(retired_waiters, l); l = n; }
    tt_retire_drain_mark(&g_tp_pool_drain_hook);
}
static void tp_free_retired_waiters(waiter *list, tt::UnwindUndo *ws_u)
{
    while (list) {
        tt::NoStop ns;
        waiter *n = list->next_retired;
        if (ws_u) ws_u->held(n);
        if (list->wake_obj) {
            if (list->wake) tt_handle_close_if(list->wake, list->wake_obj);
            tt_object_release(list->wake_obj);
        }
        delete list;
        list = n;
    }
}
static void waiter_orphan_undo(void *arg)
{
    auto *w = static_cast<waiter *>(arg);
    if (!w) return;
    tp_retire_push(retired_waiters, w);
    tt_retire_drain_mark(&g_tp_pool_drain_hook);
}
pthread_mutex_t wq_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t wq_spawn_cv = PTHREAD_COND_INITIALIZER;
pthread_cond_t wq_fence_cv = PTHREAD_COND_INITIALIZER;   /* a waiter that somebody fences left its wait */
bool waiter_spawning = false;     /* wq_lock: serializes CreateThread without holding wq_lock */
uint32_t wq_spawn_waiters = 0;    /* wq_lock: threads sleeping on waiter_spawning */
std::vector<waiter *> *waiters;   /* wq_lock */
uint64_t wait_seq;                /* wq_lock: arm ids (a fired snapshot entry is matched by id, never by pointer) */
typedef BOOL (WINAPI *DupHandle_fn)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD);
typedef DWORD (WINAPI *WaitOne_fn)(HANDLE, DWORD);

/* a waiter with waits, or with handles of waits given up meanwhile, whose thread could not be made: marked started, for waiter_start */
waiter *waiter_unstarted(void)
{
    tt::ScopedLock l(wq_lock);
    if (waiters) for (waiter *t : *waiters) if (!t->started && !t->spawning && (t->n || !t->stale.empty() || t->stale_head)) { t->started = true; return t; }
    return nullptr;
}
/* Move w's disarmed duplicate handle onto t's stale list under wq_lock without risking -fno-exceptions OOM abort. */
static void waiter_push_stale_locked(waiter *t, wait_state *w, HANDLE h)
{
    if (!h) return;
    if (stale_handle *sn = w->stale_node) {
        w->stale_node = nullptr;
        sn->h = h;
        sn->next = t->stale_head;
        t->stale_head = sn;
        return;
    }
    if (tt::try_vec_grow(t->stale, t->stale.size() + 1))
        t->stale.push_back(h);
}
/* off its waiter's list (wq_lock held). -> the waiter, when its wait may still take a signal of the object: for waiter_fence_locked */
waiter *waiter_remove_locked(wait_state *w)
{
    waiter *t = w->wt;
    if (!t) return nullptr;
    bool takes = w->handle && w->kind != GB_NONE && t->waiting && w->id <= t->snap && tp_in_waiter.get() != t &&
                 !__atomic_load_n(&t->thread->finished, __ATOMIC_ACQUIRE);   /* (ExitProcess ends it inside its wait; bug: the cancel in a DLL's detach hung) */
    for (int i = 0; i < t->n; i++) if (t->ents[i] == w) { memmove(&t->ents[i], &t->ents[i + 1], (t->n - i - 1) * sizeof *t->ents); t->n--; break; }
    if (w->handle) waiter_push_stale_locked(t, w, w->handle);
    w->handle = nullptr; w->wt = nullptr;
    /* asleep, all its objects queued: the wake event ends the wait at once, on this thread (then it is reset again) */
    bool asleep = takes && __atomic_load_n(&t->thread->wake_sleeping, __ATOMIC_SEQ_CST);
    tt::Ref o = tt::handle(t->wake, TT_OBJ_EVENT);
    if (o) tt_event_set_own(o.get());   /* (SetEvent would pass over a suspended waiter) */
    if (asleep && o) if (!__atomic_load_n(&tt_evs(o.get())->signaled, __ATOMIC_ACQUIRE)) t->waiting = takes = false;   /* (for the next cancel, too; bug: it hung while the thread was suspended) */
    return takes ? t : nullptr;
}
/* Until t has left the wait it was in and given back what that took (bug: a wait on its way to sleep took the signal of an
 * auto-reset event after it was cancelled, and the program's own wait of 0 ms right after found nothing). */
static void wq_spawn_wait_undo(void *p)
{
    if (!p) return;
    tt::PlainLock l(wq_lock);
    if (wq_spawn_waiters > 0) wq_spawn_waiters--;
}
static void waiter_spawning_undo(void *p)
{
    if (!p) return;
    tt::PlainLock l(wq_lock);
    waiter_spawning = false;
    if (wq_spawn_waiters) pthread_cond_broadcast(&wq_spawn_cv);
}
static void waiter_fence_undo(void *p)
{
    auto *t = (waiter *)p;
    if (!t) return;
    tt::PlainLock l(wq_lock);
    if (t->fences > 0) t->fences--;
}
void waiter_fence_locked(waiter *t, tt::UnwindUndo &fu)
{
    if (!t) return;
    t->fences++;   /* (it does not end meanwhile) */
    fu.held(t);
    for (uint64_t r = t->round; t->waiting && t->round == r; ) {
        if (tt_process_only_exiter() || (t->thread && __atomic_load_n(&t->thread->finished, __ATOMIC_ACQUIRE))) break;
        tt_cond_wait_look(&wq_fence_cv, &wq_lock);
    }
    t->fences--;
    fu.held(nullptr);
}
struct fired { wait_state *w; DWORD result; };
/* the wait is satisfied (wq_lock held): pin the object by counting its callback queued, re-arm a registered
 * wait (at the end of the list: a busy object does not starve the others), otherwise disarm it */
void waiter_fire_locked(waiter *t, int i, DWORD result, int64_t now, fired *out, int &nout)
{
    wait_state *w = t->ents[i];
    __atomic_fetch_add(&w->owner.state, ST_Q_ONE, __ATOMIC_ACQ_REL);
    out[nout++] = { w, result };
    memmove(&t->ents[i], &t->ents[i + 1], (t->n - i - 1) * sizeof *t->ents); t->n--;
    w->due_ft = 0;
    if (w->repeat) {
        w->deadline = w->repeat_ms == 0xFFFFFFFF ? INT64_MAX : now + (int64_t)w->repeat_ms * 1000000;
        t->ents[t->n++] = w;
        return;
    }
    if (w->handle) waiter_push_stale_locked(t, w, w->handle);
    w->handle = nullptr; w->wt = nullptr;
}
/* undoes what a satisfied wait took from h (the waiter's own duplicate). Through the objects, not SetEvent/
 * ReleaseSemaphore (review 237 L2: those need EVENT_MODIFY_STATE/SEMAPHORE_MODIFY_STATE, and a wait on a handle
 * opened with SYNCHRONIZE only must not lose its signal); abandoned: a mutex nobody got stays abandoned (237 L1) */
void give_back_signal(HANDLE h, uint8_t kind, bool abandoned = false)
{
    switch (kind) {
    case GB_MUTEX:
        if (tt::Ref o = tt::handle(h, TT_OBJ_MUTEX)) tt_mutex_give_back(o.get(), abandoned);
        break;
    case GB_EVENT:
        if (tt::Ref o = tt::handle(h, TT_OBJ_EVENT)) tt_event_set(o.get());
        break;
    case GB_SEMAPHORE:
        if (tt::Ref o = tt::handle(h, TT_OBJ_SEMAPHORE)) {
            tt_obj_lock(o.get()); tt_shobj_lock(o.get());
            tt_sem_state *st = tt_sms(o.get());
            bool more = st->count < st->max;   /* (released up to the maximum meanwhile: that count stands for it) */
            if (more) { st->count++; tt_obj_wake_locked(o.get()); }
            tt_shobj_unlock(o.get());
            if (more && o->sh) tt_shobj_notify(o.get());
            tt_obj_unlock(o.get());
        }
        break;
    case GB_TIMER:
        if (tt::Ref o = tt::handle(h, TT_OBJ_TIMER)) {   /* a synchronization timer: signalled again, as it was */
            tt_obj_lock(o.get()); tt_shobj_lock(o.get());
            tt_tms(o.get())->signaled = true;
            tt_obj_wake_locked(o.get());
            tt_shobj_unlock(o.get());
            if (o->sh) tt_shobj_notify(o.get());
            tt_obj_unlock(o.get());
        }
        break;
    }
}
DWORD WINAPI waiter_main(void *arg)
{
    waiter *t = (waiter *)arg;
    tt::UnwindUndo cb_slot_undo(nullptr, tp_worker_cb_end_undo, /*at_end=*/true);
    tp_worker_cb *cb_slot = nullptr;
    {
        tt::NoStop ns;
        cb_slot = new (std::nothrow) tp_worker_cb();
        if (cb_slot) { cb_slot->tid = tt_current()->tid; tp_thr_cb = cb_slot; cb_slot_undo.held(cb_slot); }
    }
    tp_in_waiter.set(t);
    tt_thread_ref(t->thread = tt_current());
    auto wmo = (WaitMulti_fn)K32_FN("WaitForMultipleObjects");
    auto wmo_ex = (WaitMultiEx_fn)K32_FN("WaitForMultipleObjectsEx");
    auto ch = (Handle_fn)K32_FN("CloseHandle");
    HANDLE hs[WAITER_MAX + 1]; uint64_t ids[WAITER_MAX + 1]; uint8_t kinds[WAITER_MAX + 1];
    fired fire[WAITER_MAX * 2]; int nfire = 0;
    std::vector<HANDLE> stale;
    int no_progress = 0;   /* failed multi-object waits in a row with no handle found, on the same set of waits */
    uint64_t prev_ids[WAITER_MAX + 1]; int prev_cnt = 0;
    pthread_mutex_lock(&wq_lock);
    for (;;) {
        stale.swap(t->stale);
        stale_handle *sn_list = t->stale_head;
        t->stale_head = nullptr;
        int cnt = 0; int64_t next = INT64_MAX;
        for (int i = 0; i < t->n; i++) {
            wait_state *w = t->ents[i];
            if (w->handle) { hs[cnt] = w->handle; kinds[cnt] = w->kind; ids[cnt++] = w->id; }
            if (w->deadline < next) next = w->deadline;
        }
        hs[cnt] = t->wake;   /* last so already-signaled wait handles win over wake notifications */
        bool empty = !t->n;
        /* another set of waits: failures of the previous ones do not count against it (review 242 L2) */
        if (cnt != prev_cnt || memcmp(ids, prev_ids, cnt * sizeof *ids)) {
            no_progress = 0; prev_cnt = cnt; memcpy(prev_ids, ids, cnt * sizeof *ids);
        }
        t->waiting = true; t->round++; t->snap = wait_seq;
        pthread_mutex_unlock(&wq_lock);
        for (HANDLE h : stale) ch(h);   /* handles of disarmed waits: no wait of this thread uses them now */
        stale.clear();
        while (sn_list) { stale_handle *nx = sn_list->next; ch(sn_list->h); stale_handle_recycle(sn_list); sn_list = nx; }
        DWORD ms = 0xFFFFFFFF;
        if (empty) ms = 30000;
        else if (next != INT64_MAX) { int64_t left = next - mono_ns(); ms = left <= 0 ? 0 : left >= 0xFFFFFFFELL * 1000000 ? 0xFFFFFFFE : (DWORD)((left + 999999) / 1000000); }
        /* alertable: APCs queued to a wait thread run (Vista and later; WAIT_IO_COMPLETION fires nothing) */
        DWORD r = wmo_ex((DWORD)(cnt + 1), hs, FALSE, ms, TRUE);
        pthread_mutex_lock(&wq_lock);
        if (r == WAIT_TIMEOUT && empty && !t->n && t->registered && !t->fences && !t->spawning) {   /* idle: leave (arms find waiters only in the list) */
            for (auto it = waiters->begin(); it != waiters->end(); ++it) if (*it == t) { waiters->erase(it); break; }
            sn_list = t->stale_head; t->stale_head = nullptr;
            pthread_mutex_unlock(&wq_lock);
            for (HANDLE h : t->stale) ch(h);
            while (sn_list) { stale_handle *nx = sn_list->next; ch(sn_list->h); stale_handle_recycle(sn_list); sn_list = nx; }
            if (t->wake_obj) tt_object_release(t->wake_obj);
            tp_in_waiter.set(nullptr);
            ch(t->wake); tt_thread_unref(t->thread); delete t;
            tp_worker_cb_leave(cb_slot, cb_slot_undo);
            return 0;
        }
        int64_t now = mono_ns();
        auto fire_id = [&](uint64_t id, DWORD result) {
            for (int i = 0; i < t->n; i++) if (t->ents[i]->id == id) {
                /* the waiter acquired a mutex: give it back (bug: the waiter owned it; a registered wait then
                 * re-acquired it recursively at once, other threads never again) */
                if (t->ents[i]->kind == GB_MUTEX) give_back_signal(t->ents[i]->handle, GB_MUTEX);   /* (never WAIT_TIMEOUT here) */
                waiter_fire_locked(t, i, result, now, fire, nfire); return;
            }
            /* disarmed or re-armed meanwhile: nobody gets this signal; give back what the wait consumed (bug, 235 L1:
             * an auto-reset event or a semaphore count was lost, and an app re-arming on it hung) */
            for (int k = 0; k < cnt; k++) if (ids[k] == id) { give_back_signal(hs[k], kinds[k], result == WAIT_ABANDONED_0); break; }
        };
        if (r < WAIT_OBJECT_0 + (DWORD)cnt) fire_id(ids[r - WAIT_OBJECT_0], WAIT_OBJECT_0);
        /* an abandoned mutex: WAIT_ABANDONED_0 (bug: reported as WAIT_TIMEOUT) */
        else if (r >= WAIT_ABANDONED_0 && r < WAIT_ABANDONED_0 + (DWORD)cnt) fire_id(ids[r - WAIT_ABANDONED_0], WAIT_ABANDONED_0);
        else if (r == WAIT_FAILED) {
            /* an object that cannot be waited for fails the whole wait: find it, each handle alone through the same
             * multi-object wait (review 235 L5: WaitForSingleObject accepts handles the multi-object wait rejects, and
             * none was found: a 1 kHz poll for good); it only times out (bug: a failed wait was reported as a timeout) */
            bool progress = false;
            for (int k = 0; k < cnt; k++) {
                DWORD s = wmo(1, &hs[k], FALSE, 0);
                if (s == WAIT_FAILED) {
                    progress = true;
                    for (int i = 0; i < t->n; i++) if (t->ents[i]->id == ids[k] && t->ents[i]->handle == hs[k]) { waiter_push_stale_locked(t, t->ents[i], hs[k]); t->ents[i]->handle = nullptr; }
                } else if (s == WAIT_OBJECT_0 || s == WAIT_ABANDONED_0) { progress = true; fire_id(ids[k], s); }
            }
            if (!progress && ++no_progress >= 50) {
                /* still failing as a whole, every handle fine alone (a transient failure that lasts): this snapshot's
                 * waits only time out from now on, rather than polling for good */
                TT_FIXME("threadpool: a wait on %d handles keeps failing; they only time out\n", cnt);
                for (int k = 0; k < cnt; k++)
                    for (int i = 0; i < t->n; i++) if (t->ents[i]->id == ids[k] && t->ents[i]->handle == hs[k]) { waiter_push_stale_locked(t, t->ents[i], hs[k]); t->ents[i]->handle = nullptr; }
                progress = true;
            }
            if (progress) no_progress = 0;
            else { pthread_mutex_unlock(&wq_lock); usleep(1000); pthread_mutex_lock(&wq_lock); }   /* no spin */
        } else no_progress = 0;
        uint64_t due[WAITER_MAX]; int nd = 0;   /* timeouts (by id: a fired registered wait moves to the end) */
        for (int i = 0; i < t->n; i++) {
            wait_state *w = t->ents[i];
            if (w->deadline > now) continue;
            uint64_t left = w->due_ft ? tt_kuser_until_100ns((uint64_t)w->due_ft) : 0;   /* (as tt_kuser_reach) */
            if (left && left <= 100000) w->deadline = tt_due_mono_ns(left, now);
            else due[nd++] = w->id;
        }
        for (int d = 0; d < nd; d++) for (int i = 0; i < t->n; i++) if (t->ents[i]->id == due[d]) {
            wait_state *w = t->ents[i];
            DWORD res = WAIT_TIMEOUT;
            if (w->handle) {
                DWORD s = wmo(1, &w->handle, FALSE, 0);
                if (s == WAIT_OBJECT_0 || s == WAIT_ABANDONED_0) {
                    if (w->kind == GB_MUTEX) give_back_signal(w->handle, GB_MUTEX);
                    res = s;
                }
            }
            waiter_fire_locked(t, i, res, now, fire, nfire);
            break;
        }
        t->waiting = false;
        if (t->fences) pthread_cond_broadcast(&wq_fence_cv);
        if (!nfire) continue;
        pthread_mutex_unlock(&wq_lock);
        /* Submit non-inline waits before running inline callbacks so an inline callback blocking on a non-inline
         * wait from the same batch never deadlocks waiting for this waiter thread to submit it. */
        for (int fi = 0; fi < nfire; fi++) {
            if (!fire[fi].w->in_waiter) {
                submit(&fire[fi].w->owner, (void *)(uintptr_t)fire[fi].result, nullptr, true);
                fire[fi].w = nullptr;
            }
        }
        for (int fi = 0; fi < nfire; fi++)
            if (fire[fi].w) run_counted(&fire[fi].w->owner, (void *)(uintptr_t)fire[fi].result, nullptr);   /* (may free fire[fi].w) */
        nfire = 0;
        pthread_mutex_lock(&wq_lock);
    }
}
static void waiter_start_unwind(void *arg)
{
    auto *t = static_cast<waiter *>(arg);
    if (!t) return;
    {
        tt::PlainLock l(wq_lock);
        t->started = false;
        t->spawning = false;
    }
    __atomic_store_n(&tt_tp_starved, true, __ATOMIC_RELEASE);
}
/* makes the thread of t, marked started before (no lock held) */
void waiter_start(waiter *t, tt::UnwindUndo *ext_su)
{
    typedef DWORD (WINAPI *start_fn)(void *);
    start_fn entry = (start_fn)tt_ntdll_tpp_waiter_thread();
    DWORD err;
    tt::UnwindUndo local_su((!ext_su && tt_thread_has_teb()) ? (void *)t : nullptr, waiter_start_unwind, /*at_end=*/true);
    tt::UnwindUndo *su = ext_su ? ext_su : &local_su;
    HANDLE th = nullptr;
    {
        tt::NoStop ns;
        th = tt_thread_create_internal(0, entry ? entry : waiter_main, t, 0, nullptr, &err);   /* (as start_workers) */
        if (th) {
            su->end();
            if (tt::Ref ho = tt::handle(th, TT_OBJ_THREAD)) tt_handle_close_if(th, ho.get());
        }
    }
    if (th) return;
    {
        tt::ScopedLock l(wq_lock);
        su->end();
        t->started = false;
    }
}
static void wait_arming_out_locked(wait_state *w)
{
    w->arming.drop_ended([](pid_t) {});
    if (w->arming.idle()) return;
    w->arming_waiters++;
    w->arming.wait_out(&wq_spawn_cv, &wq_lock);
    w->arming_waiters--;
}
static inline void wait_arming_leave_locked(wait_state *w)
{
    w->arming.leave(tt_current()->tid);
    if (w->arming.idle() && w->arming_waiters) pthread_cond_broadcast(&wq_spawn_cv);
}
/* arm: arms w (h: the duplicate it now owns, or null: only the deadline fires) unless it is closed; otherwise
 * disarms it. Returns whether it was armed. */
static bool wait_set_sysv(wait_state *w, bool arm, HANDLE h = nullptr, int64_t deadline = INT64_MAX, uint8_t kind = GB_NONE, int64_t due_ft = 0, tt::ObjRetireGuard *h_guard = nullptr, bool *handed_out = nullptr)
{
    keep_last_error kle;
    tt_retire_obj_drain();
    tp_drain_retired();
    tt::UnwindUndo sn_undo((void *)nullptr, [](void *p) {
        if (auto *s = (stale_handle *)p) {
            stale_handle *cur = __atomic_load_n(&retired_stales, __ATOMIC_RELAXED);
            do { s->next = cur; }
            while (!__atomic_compare_exchange_n(&retired_stales, &cur, s, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        }
    }, /*at_end=*/true);
    stale_handle *sn = nullptr;
    if (arm && h) {
        tt::NoStop ns;
        sn = stale_handle_pool_try_pop();
        if (!sn) sn = new (std::nothrow) stale_handle{ nullptr, nullptr };
        if (sn) {
            sn->h = nullptr;
            sn->next = nullptr;
            sn_undo.held(sn);
        }
    }
    tt::UnwindUndo fence_undo(nullptr, waiter_fence_undo, /*at_end=*/true);
    auto ce = (CreateEventW_fn)K32_FN("CreateEventW");
    auto se = (Handle_fn)K32_FN("SetEvent");
    auto drop_local = [&]() {
        stale_handle *s = sn;
        sn = nullptr;
        if (!s) { sn_undo.end(); return; }
        bool pushed = false;
        {
            tt::NoStop ns;
            sn_undo.end();
            pushed = stale_handle_pool_try_push(s);
        }
        if (!pushed) delete s;
    };
    pthread_mutex_lock(&wq_lock);
    bool was = w->wt != nullptr;
    if (!arm || w->dead) {
        waiter *fence = waiter_remove_locked(w);
        w->id = ++wait_seq;   /* invalidate any in-flight synchronous probe after snapshot check */
        waiter_fence_locked(fence, fence_undo);
        wait_arming_out_locked(w);
        pthread_mutex_unlock(&wq_lock);
        drop_local();
        return was;
    }
    /* Win11 26100 (S149-OPEN-1): SetThreadpoolWait on an already-signaled handle or expired timeout
     * queues the callback synchronously before returning so an immediate WaitForThreadpoolWaitCallbacks(FALSE)
     * observes the pending callback instead of seeing state==0 and returning early. */
    if (!w->repeat && !w->in_waiter && kind != GB_MUTEX) {
        while (w->wt && !w->dead) waiter_fence_locked(waiter_remove_locked(w), fence_undo);
        if (w->dead) {
            pthread_mutex_unlock(&wq_lock);
            drop_local();
            return was;
        }
        w->arming.enter();
        uint64_t my_id = ++wait_seq;
        w->id = my_id;
        pthread_mutex_unlock(&wq_lock);
        DWORD res = WAIT_TIMEOUT;
        bool fired_now = false;
        if (h) {
            auto wmo = (WaitMulti_fn)K32_FN("WaitForMultipleObjects");
            DWORD s = wmo(1, &h, FALSE, 0);
            if (s == WAIT_OBJECT_0 || s == WAIT_ABANDONED_0) { res = s; fired_now = true; }
        }
        if (!fired_now && deadline <= mono_ns()) {
            uint64_t left = due_ft ? tt_kuser_until_100ns((uint64_t)due_ft) : 0;
            if (!left) { res = WAIT_TIMEOUT; fired_now = true; }
        }
        pthread_mutex_lock(&wq_lock);
        if (w->dead || w->id != my_id) {
            if (fired_now && res != WAIT_TIMEOUT) give_back_signal(h, kind, res == WAIT_ABANDONED_0);
            wait_arming_leave_locked(w);
            pthread_mutex_unlock(&wq_lock);
            drop_local();
            return was;
        }
        if (fired_now) {
            __atomic_fetch_add(&w->owner.state, ST_Q_ONE, __ATOMIC_ACQ_REL);
            wait_arming_leave_locked(w);
            pthread_mutex_unlock(&wq_lock);
            drop_local();
            submit(&w->owner, (void *)(uintptr_t)res, nullptr, true);
            return was;
        }
        wait_arming_leave_locked(w);
        was = was || (w->wt != nullptr);
    }
    if (!waiters) waiters = new (std::nothrow) std::vector<waiter *>();
    if (!waiters) {
        waiter_fence_locked(waiter_remove_locked(w), fence_undo);
        pthread_mutex_unlock(&wq_lock);
        drop_local();
        return was;
    }
    waiter *t = w->wt, *fence = nullptr;
    if (t) {
        fence = waiter_remove_locked(w);   /* reuse w's existing waiter directly (now has n < WAITER_MAX) */
        if (t->thread && __atomic_load_n(&t->thread->finished, __ATOMIC_ACQUIRE)) t = nullptr;
    }
    if (!t) {
        auto usable = [](waiter *x) {
            return !x->spawning && x->n < WAITER_MAX && !(x->thread && __atomic_load_n(&x->thread->finished, __ATOMIC_ACQUIRE));
        };
        for (waiter *x : *waiters) if (usable(x)) { t = x; break; }
        if (!t) {
            w->arming.enter();
            for (;;) {
                for (waiter *x : *waiters) if (usable(x)) { t = x; break; }
                if (t) break;
                if (waiter_spawning) {
                    if (tt_process_only_exiter()) break;
                    tt::UnwindUndo sw_undo(nullptr, wq_spawn_wait_undo, /*at_end=*/true);
                    {
                        tt::NoStop ns;
                        wq_spawn_waiters++;
                        sw_undo.held((void *)1);
                    }
                    tt_cond_wait_look(&wq_spawn_cv, &wq_lock);
                    {
                        tt::NoStop ns;
                        sw_undo.end();
                        wq_spawn_waiters--;
                    }
                    if (w->dead || tt_process_only_exiter()) break;
                    continue;
                }
                /* clear waiter_spawning via at_end=true undo if terminated while spawning; hold tt_nosuspend across
                 * waiter_spawning so SuspendThread never parks the spawner in the gaps around new/CreateEventW */
                tt::UnwindUndo spawn_flag_undo(nullptr, waiter_spawning_undo, /*at_end=*/true);
                tt::UnwindUndo nt_undo(nullptr, waiter_orphan_undo, /*at_end=*/true);
                tt::UnwindUndo start_u(nullptr, waiter_start_unwind, /*at_end=*/true);
                {
                    tt::NoStop ns;
                    waiter_spawning = true;
                    spawn_flag_undo.held((void *)1);
                    tt_nosuspend_enter();
                }
                pthread_mutex_unlock(&wq_lock);
                waiter *nt = new (std::nothrow) waiter();
                if (nt) nt_undo.held(nt);
                HANDLE wake = nullptr;
                if (nt) {
                    wake = ce(nullptr, FALSE, FALSE, nullptr);
                    if (wake) {
                        nt->wake = wake;
                        if (tt::Ref wr = tt::handle(wake, TT_OBJ_EVENT)) nt->wake_obj = wr.release();
                    }
                }
                pthread_mutex_lock(&wq_lock);
                bool pushed = wake && tt::try_vec_grow(*waiters, waiters->size() + 1);
                if (!pushed) {
                    {
                        tt::NoStop ns;
                        spawn_flag_undo.end();
                        waiter_spawning = false;
                        tt_nosuspend_leave();
                    }
                    if (wq_spawn_waiters) pthread_cond_broadcast(&wq_spawn_cv);
                    was = was || (w->wt != nullptr);
                    waiter_fence_locked(waiter_remove_locked(w), fence_undo);
                    wait_arming_leave_locked(w);
                    pthread_mutex_unlock(&wq_lock);
                    if (nt) {
                        tt::NoStop ns;
                        nt_undo.end();
                        if (nt->wake_obj) { tt_handle_close_if(nt->wake, nt->wake_obj); tt_object_release(nt->wake_obj); }
                        delete nt;
                    }
                    drop_local();
                    return was;
                }
                {
                    tt::NoStop ns;
                    nt->registered = true;
                    nt->started = true;
                    nt->spawning = true;
                    waiters->push_back(nt);
                    nt_undo.end();
                    start_u.held(nt);
                }
                pthread_mutex_unlock(&wq_lock);
                waiter_start(nt, &start_u);
                pthread_mutex_lock(&wq_lock);
                {
                    tt::NoStop ns;
                    nt->spawning = false;
                    spawn_flag_undo.end();
                    waiter_spawning = false;
                    tt_nosuspend_leave();
                }
                if (wq_spawn_waiters) pthread_cond_broadcast(&wq_spawn_cv);
                if (w->dead || tt_process_only_exiter()) break;
                continue;
            }
            if (w->dead || !t) {
                was = was || (w->wt != nullptr);
                waiter_fence_locked(waiter_remove_locked(w), fence_undo);
                wait_arming_leave_locked(w);
                pthread_mutex_unlock(&wq_lock);
                drop_local();
                return was;
            }
            wait_arming_leave_locked(w);
            was = was || (w->wt != nullptr);
            if (w->wt) fence = waiter_remove_locked(w);
        }
    }
    if (sn && !w->stale_node) {
        tt::NoStop ns;
        w->stale_node = sn;
        sn = nullptr;
        sn_undo.end();
    }
    w->handle = h;
    if (h_guard) h_guard->clear_handle_under_lock();
    if (handed_out) *handed_out = true;
    w->deadline = deadline; w->due_ft = due_ft; w->kind = kind; w->id = ++wait_seq; w->wt = t;
    t->ents[t->n++] = w;
    se(t->wake);
    const bool kick = !t->started;
    waiter_fence_locked(fence, fence_undo);
    pthread_mutex_unlock(&wq_lock);
    drop_local();
    if (__builtin_expect(kick, 0)) injector_kick();
    return was;
}
/* Close*, UnregisterWait*: disarm for good */
void wait_shutdown(wait_state *w)
{
    keep_last_error kle;
    tt::UnwindUndo fence_undo(nullptr, waiter_fence_undo, /*at_end=*/true);
    pthread_mutex_lock(&wq_lock);
    w->dead = true;
    wait_arming_out_locked(w);
    waiter_fence_locked(waiter_remove_locked(w), fence_undo);
    pthread_mutex_unlock(&wq_lock);
}

} // namespace

/* a look at the pools in place of the injector's, at its pace (the clocks' updater and the timer thread) */
void tt_tp_tick(void)
{
    alignas(8) static int64_t last;   /* atomic */
    int64_t now = pool_now_ns();
    if (now - __atomic_load_n(&last, __ATOMIC_RELAXED) < INJECT_NS / 2) return;
    __atomic_store_n(&last, now, __ATOMIC_RELAXED);
    tt::ScopedLock l(pools_lock);
    if (!inject_round(true)) { tp_test_hold(100); __atomic_store_n(&tt_tp_starved, false, __ATOMIC_RELEASE); }
}

WINAPI DWORD tt_tp_worker_main(void *arg) { return worker_main(arg); }
WINAPI DWORD tt_tp_waiter_main(void *arg) { return waiter_main(arg); }
/* t is a thread of a pool (worker, wait thread, WT_EXECUTEINTIMERTHREAD's), for TpCheckTerminateWorker */
bool tt_tp_owns_thread(const tt_thread *t)
{
    void *s = (void *)t->start;
    return s && (s == tt_ntdll_tpp_worker_thread() || s == tt_ntdll_tpp_waiter_thread() || s == (void *)worker_main || s == (void *)waiter_main);
}

/* the blocking close: CloseThreadpoolCleanupGroupMembers, DeleteTimerQueueTimer/UnregisterWaitEx with
 * INVALID_HANDLE_VALUE (from the object's own callback it cannot wait for itself: freed afterwards) */
static void close_wait(item_owner *o)
{
    if (is_self_owner(o)) { close_async(o); return; }
    tt::UnwindUndo wait_undo(nullptr, idle_waiter_at_end, /*at_end=*/true);
    pthread_mutex_lock(&o->lock);
    uint64_t prev = __atomic_fetch_or(&o->state, ST_CLOSED, __ATOMIC_SEQ_CST);
    if (prev & ST_CLOSED) { pthread_mutex_unlock(&o->lock); return; }
    bool idle = true;
    if (st_outstanding(prev)) {
        {
            tt::NoStop ns;
            if (++o->idle_waiters == 1) __atomic_fetch_or(&o->state, ST_WAITERS, __ATOMIC_SEQ_CST);
            wait_undo.held(o);
        }
        idle = wait_idle_locked(o);
        {
            tt::NoStop ns;
            if (--o->idle_waiters == 0) __atomic_fetch_and(&o->state, ~ST_WAITERS, __ATOMIC_SEQ_CST);
            wait_undo.end();
        }
    }
    bool reap = idle && !o->idle_waiters;
    pthread_mutex_unlock(&o->lock);
    if (reap) o->destroy(o, false);
}

/* ------------------------------------------------------------------ work */

typedef void (WINAPI *TP_WORK_CALLBACK)(instance *, void *, item_owner *);
typedef void (WINAPI *TP_SIMPLE_CALLBACK)(instance *, void *);
static void run_work(item_owner *o, instance *in, void *) { ((TP_WORK_CALLBACK)o->cb)(in, o->ctx, o); }
/* the end of a pool object: its legacy wrapper, the cleanup group, a deferred close's event */
static void destroy_common(item_owner *o, bool plain)
{
    group_remove(o, plain);
    if (o->actctx) { tt_actctx_unhold(o->actctx); o->actctx = nullptr; }
    if (o->free_legacy) o->free_legacy(o->legacy, plain);
    tp_signal_event(o->done_event);
}
static void free_work(item_owner *o) { delete o; }
static WINAPI void destroy_work(item_owner *o, bool plain) { tp_unreg(o, TP_KIND_WORK, plain); destroy_common(o, plain); owner_unref(o, plain); }

/* ntdll's thread pool raises for a misused argument instead of failing (no lock and no reference held: it unwinds) */
namespace {
__attribute__((noinline)) WINAPI void raise_status(NTSTATUS st)
{
    typedef void (WINAPI *raise_st_t)(NTSTATUS);
    static void *slot_, *hslot_;
    if (void *hfn = tt_ntdll_hooked(&hslot_, "RtlRaiseStatus")) { ((raise_st_t)hfn)(st); return; }
    if (auto fn = (raise_st_t)tt_cached_builtin(&slot_, "ntdll", "RtlRaiseStatus")) fn(st);
}
} // namespace
static WINAPI void raise_invalid_parameter() { raise_status((NTSTATUS)0xC000000D /* STATUS_INVALID_PARAMETER */); }
static WINAPI __attribute__((noinline)) item_owner *create_work_snap(TP_WORK_CALLBACK cb, void *ctx, const env_snap *s)
{
    tp_drain_retired();
    item_owner *o = new (std::nothrow) item_owner();
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    o->kind = 'W'; o->cb = (void *)cb; o->ctx = ctx; o->run = run_work; o->destroy = destroy_work; o->free_mem = free_work;
    tp_reg(o, TP_KIND_WORK);
    apply_env(o, *s);
    return o;
}
static WINAPI TT_NOSP item_owner *tt_CreateThreadpoolWork(TP_WORK_CALLBACK cb, void *ctx, const callback_env *env)
{
    if (!cb) {
        raise_invalid_parameter();
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    env_snap s; env_snapshot(env, &s);
    if (!env_snap_valid(s)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return create_work_snap(cb, ctx, &s);
}
static WINAPI __attribute__((noinline)) void submit_work_counted_ms(item_owner *o, tp_pool *p)
{
    submit(o, nullptr, p, /*counted=*/true);
}
static WINAPI __attribute__((noinline, cold)) void submit_work_slow_ms(item_owner *w)
{
    item_owner *o = tp_pin_owner_ms(w, TP_KIND_WORK);
    if (!o) return;
    HMODULE held = __builtin_expect(o->race_dll != nullptr, 0) ? race_take(o->race_dll) : nullptr;
    if (held != RACE_GONE) submit(o, held);   /* (its DLL is gone: never called) */
    owner_unref(o);
}
static WINAPI __attribute__((no_stack_protector)) void tt_SubmitThreadpoolWork(item_owner *w)
{
    if (__builtin_expect(!w || (((uintptr_t)w & 7u) != 0), 0)) return;
    uint64_t expected = tp_magic_val_ms(w, TP_KIND_WORK);
    int64_t m = 0;
    if (__builtin_expect(!tt_peek_i64(w, &m) || (uint64_t)m != expected, 0)) return;
    int s = tp_pin_enter_ms();
    item_owner *pinned = nullptr;
    tp_pool *pool = nullptr;
    bool slow = false;
    if (__builtin_expect(tt_peek_i64(w, &m) && (uint64_t)m == expected, 1)) {
        if (__builtin_expect(w->race_dll != nullptr, 0)) {
            slow = true;
        } else {
            uint64_t cur = __atomic_load_n(&w->state, __ATOMIC_ACQUIRE);
            for (;;) {
                if (__builtin_expect((cur & ST_CLOSED) != 0 || st_queued(cur) >= 0xFFFFF, 0)) { slow = true; break; }
                if (__atomic_compare_exchange_n(&w->state, &cur, cur + ST_Q_ONE, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                    pinned = w;
                    pool = w->pool;
                    break;
                }
            }
        }
    }
    tp_pin_leave_ms(s);
    if (__builtin_expect(pinned != nullptr, 1)) { submit_work_counted_ms(pinned, pool); return; }
    if (__builtin_expect(slow, 0)) submit_work_slow_ms(w);
}
static WINAPI void tt_WaitForThreadpoolWorkCallbacks(item_owner *w, BOOL cancel)
{
    item_owner *o = tp_pin_owner(w, TP_KIND_WORK);
    if (!o) return;
    wait_idle_ms(o, cancel);
    owner_unref(o);
}
/* asynchronous, as on Windows (bug: it waited for the outstanding callbacks): queued callbacks still
 * run, the object goes after the last one */
static WINAPI __attribute__((noinline)) void close_work_pinned_ms(item_owner *o)
{
    close_async(o);
    owner_unref(o);
}
static WINAPI __attribute__((no_stack_protector)) void tt_CloseThreadpoolWork(item_owner *w)
{
    item_owner *o = tp_pin_owner_ms(w, TP_KIND_WORK);
    if (__builtin_expect(o != nullptr, 1)) close_work_pinned_ms(o);
}
/* TrySubmitThreadpoolCallback and QueueUserWorkItem share one owner each; the callback travels with
 * the job. Set up before main (bug: a lazy init stored the "initialised" flag before the run pointer,
 * so a second thread's first call could queue a job whose worker called a null pointer) */
struct simple_pair { union { void *fn; simple_pair *free_next; }; void *ctx; ULONG flags; void *actctx; };   /* flags: QueueUserWorkItem; actctx (held): both */
struct SimplePairPool {
    static constexpr unsigned CAP = 128u;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    simple_pair *head = nullptr;
    unsigned cnt = 0;
    ~SimplePairPool()
    {
        while (head) { simple_pair *p = head; head = p->free_next; free(p); }
        cnt = 0;
    }
    simple_pair *alloc(bool plain = false)
    {
        simple_pair *p = nullptr;
        if (plain) {
            if (tt_mutex_trylock_plain(&mu) == 0) {
                if (head) { p = head; head = p->free_next; cnt--; }
                tt_mutex_unlock_plain(&mu);
            }
        } else {
            tt::ScopedLock lk(mu);
            if (head) { p = head; head = p->free_next; cnt--; }
        }
        return p ? p : (simple_pair *)malloc(sizeof *p);
    }
    void release(simple_pair *p)
    {
        if (!p) return;
        if (tt_unwind_ending) {
            if (tt_mutex_trylock_plain(&mu) == 0) {
                if (cnt < CAP) { p->free_next = head; head = p; cnt++; tt_mutex_unlock_plain(&mu); return; }
                tt_mutex_unlock_plain(&mu);
            }
            free(p);
            return;
        }
        {
            tt::ScopedLock lk(mu);
            if (cnt < CAP) { p->free_next = head; head = p; cnt++; return; }
        }
        free(p);
    }
};
static SimplePairPool simple_pair_pool;
static void free_simple_pair(void *arg)
{
    if (!arg) return;
    simple_pair *q = (simple_pair *)arg;
    if (q->actctx) tt_actctx_unhold(q->actctx);
    simple_pair_pool.release(q);
}
#define WT_EXECUTELONGFUNCTION 0x10
static WINAPI TT_NOSP BOOL tt_CallbackMayRunLong(instance *in);
typedef DWORD (WINAPI *LPTHREAD_START)(void *);
static inline void tp_mark_shared_flags(instance *in, void *fn, uint8_t extra)
{
    uint8_t add = (uint8_t)(extra | (tt_code_is_titania(fn) ? TP_CB_OWN : 0));
    if (!add) return;
    tp_cb_flags.set((uint8_t)(tp_cb_flags.get() | add));
    if (in->thr_cb && __atomic_load_n(&in->thr_cb->gen, __ATOMIC_ACQUIRE) == in->thr_cb_gen)
        __atomic_fetch_or(&in->thr_cb->flags, add, __ATOMIC_RELEASE);
}
static __attribute__((noinline, cold)) void run_simple_ctx(TP_SIMPLE_CALLBACK f, instance *in, void *c, void *actctx)
{
    const int depth = tt_actctx_enter(actctx);
    tt_actctx_unhold(actctx);
    const bool all = !tt_code_is_titania((void *)f);
    f(in, c);
    if (depth >= 0) ctx_end(actctx, depth, all, false, false);
}
static void run_simple(item_owner *, instance *in, void *arg)
{
    simple_pair *q = (simple_pair *)arg;
    TP_SIMPLE_CALLBACK f = (TP_SIMPLE_CALLBACK)q->fn;
    void *c = q->ctx, *actctx = q->actctx;
    simple_pair_pool.release(q);
    tp_mark_shared_flags(in, (void *)f, TP_CB_SIMPLE);
    if (__builtin_expect(actctx != nullptr, 0)) { run_simple_ctx(f, in, c, actctx); return; }
    f(in, c);
}
static __thread bool tp_old_left;   /* the contexts active on this thread were left by a callback of a timer queue or a registered wait */
static __attribute__((noinline, cold)) void run_legacy_ctx(LPTHREAD_START f, void *c, void *actctx, ULONG fl)
{
    const bool asked = !fl && !tt_code_is_titania((void *)f);   /* (others, and our own work items: not recorded) */
    if (asked && tp_old_left) tt_actctx_leave(0);   /* as recorded: a work item after it has none (sweep439 left_old.*.no_context.*) */
    const int depth = actctx ? tt_actctx_enter(actctx) : -1;
    if (actctx) tt_actctx_unhold(actctx);
    tt_call_entry(f, c, TT_ENTRY_WORKITEM);
    if (depth >= 0) ctx_end(actctx, depth, asked, false, false);
}
static void run_legacy(item_owner *, instance *in, void *arg)
{
    simple_pair *q = (simple_pair *)arg; LPTHREAD_START f = (LPTHREAD_START)q->fn; void *c = q->ctx, *actctx = q->actctx; ULONG fl = q->flags; simple_pair_pool.release(q);
    tp_mark_shared_flags(in, (void *)f, 0);
    if (fl & WT_EXECUTELONGFUNCTION) tt_CallbackMayRunLong(in);   /* may block: callbacks queued behind it get workers */
    if (__builtin_expect(actctx || tt_actctx_used, 0)) { run_legacy_ctx(f, c, actctx, fl); return; }
    tt_call_entry(f, c, TT_ENTRY_WORKITEM);
}
static item_owner make_simple_owner(void (*run)(item_owner *, instance *, void *)) { item_owner o; o.kind = 'S'; o.run = run; o.free_arg = free_simple_pair; return o; }
static item_owner simple_owner = make_simple_owner(run_simple), legacy_owner = make_simple_owner(run_legacy);
inline bool is_simple(const item_owner *o) { return o == &simple_owner || o->kind == 'P'; }
/* this thread runs a callback of one of our own DLLs (rtworkq's queues, rtutils, cfgmgr32, comsvcs ...): what it calls of the program is no
 * callback of a pool object of the program. (A registered wait or timer queue timer has our function in cb, but is the program's) */
bool tt_tp_runs_own_callback(void)
{
    if (tp_cb_flags.get() & (TP_CB_OWN | TP_CB_OWN_DISASSOC)) return true;
    tp_worker_cb *slot = tp_thr_cb;
    return slot && tp_slot_is_local(slot) && (__atomic_load_n(&slot->flags, __ATOMIC_ACQUIRE) & (TP_CB_OWN | TP_CB_OWN_DISASSOC)) != 0;
}
/* ... or a simple callback of the program: NtTerminateThread (ntdll_thread.cpp); the others are not recorded */
bool tt_tp_in_simple_callback(void)
{
    if (!tt_tp_owns_thread(tt_current())) return false;
    if (tt_tp_runs_own_callback()) return false;
    if (tp_cb_flags.get() & (TP_CB_SIMPLE | TP_CB_LET_GO)) return true;
    tp_worker_cb *slot = tp_thr_cb;
    return slot && tp_slot_is_local(slot) && (__atomic_load_n(&slot->flags, __ATOMIC_ACQUIRE) & (TP_CB_SIMPLE | TP_CB_LET_GO)) != 0;
}
/* Every kind loses the token. The rest only for the kinds that were recorded: work, timer, simple callbacks and work items;
 * nothing else happens in the wait thread. Waits, I/O and timer queues were not. o null: the callback let go of its object. */
namespace {
void left_behind(item_owner *o, tt_thread *t)
{
    /* what a callback left active stays for the next one, not after QueueUserWorkItem (sweep413 where.left_active_by_a_callback.*,
     * sweep423 left.*.made_while_none; made with a context: run_env) */
    waiter *in_w = tp_in_waiter.get();
    if (tt_actctx_used) {
        tp_old_left = o && o->free_legacy && !in_w && !o->ctx_unasked;
        if (o == &legacy_owner) tt_actctx_leave(0);
    }
    bool ours = o && !in_w && (o == &simple_owner || ((o->kind == 'W' || o->kind == 'T' || o->kind == 'P') && !o->free_legacy));
    if (t->imp_token) {
        tt_token_thread_exit(t);
        DWORD code;   /* (a frame of the pool catches it; a vectored handler sees it) */
        if (ours) tt_seh_guard([](void *) { raise_status((NTSTATUS)0xC0000710 /* STATUS_CALLBACK_RETURNED_WHILE_IMPERSONATING */); }, nullptr,
                               [](const EXCEPTION_RECORD *r, void *) { return r->ExceptionCode == 0xC0000710; }, nullptr, &code);
    }
    if (in_w || (!ours && o != &legacy_owner)) return;
    /* nobody handles these: the process ends, as on Windows */
    if (t->background) raise_status((NTSTATUS)0xC0000720 /* STATUS_CALLBACK_RETURNED_PRI_BACK */);
    if (tt_thread_nlangs) raise_status((NTSTATUS)0xC000071F /* STATUS_CALLBACK_RETURNED_LANG */);
    if (in_transaction()) raise_status((NTSTATUS)0xC000071D /* STATUS_CALLBACK_RETURNED_TRANSACTION */);
    if (tt_loader_cm.owned_by_self()) raise_status((NTSTATUS)0xC000071E /* STATUS_CALLBACK_RETURNED_LDR_LOCK */);
}
} // namespace
static void run_simple_owned(item_owner *o, instance *in, void *)
{
    __atomic_store_n(&o->simple_ran, true, __ATOMIC_RELEASE);
    ((TP_SIMPLE_CALLBACK)o->cb)(in, o->ctx);
}
static void free_simple_owned(item_owner *o) { delete o; }
static WINAPI void destroy_simple_owned(item_owner *o, bool plain) { destroy_common(o, plain); owner_unref(o, plain); }

static WINAPI __attribute__((noinline)) BOOL try_submit_cb_snap(TP_SIMPLE_CALLBACK cb, void *ctx, const env_snap *sp)
{
    const env_snap &s = *sp;
    bool need_owned = false;
    tp_pool *pool_hint = nullptr;
    void *env_actctx = nullptr;
    if (s.level >= 2) {
        pool_hint = s.e.Pool;
        if ((s.e.CleanupGroup && tp_valid(s.e.CleanupGroup, TP_KIND_GROUP)) || s.e.RaceDll) need_owned = true;
        if (!need_owned && s.level >= 3) {
            if (s.e.FinalizationCallback) need_owned = true;
            else env_actctx = s.e.ActivationContext;
        }
    }
    if (need_owned) {
        item_owner *o = new (std::nothrow) item_owner();
        if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        o->kind = 'P'; o->auto_close = true; o->cb = (void *)cb; o->ctx = ctx;
        o->run = run_simple_owned; o->destroy = destroy_simple_owned; o->free_mem = free_simple_owned;
        o->state = ST_Q_ONE;
        apply_env(o, s);
        submit(o, nullptr, nullptr, true);
        return TRUE;
    }
    simple_pair *p = simple_pair_pool.alloc();
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    /* Pass SxS ActCtx in simple_pair instead of allocating a full item_owner + mutex/cond (PH1-ION-08). */
    void *held_actctx = (env_actctx || __builtin_expect(tt_actctx_used, 0)) ? tt_actctx_hold(env_actctx) : nullptr;
    p->fn = (void *)cb; p->ctx = ctx; p->flags = 0; p->actctx = held_actctx;
    if (pool_hint) {
        tt::UnwindUndo pin_u(nullptr, pool_pin_unwind, /*at_end=*/true);
        tp_pool *pool = nullptr;
        {
            tt::NoStop ns;
            pool = tp_pin_pool(pool_hint);
            if (pool) pin_u.held(pool);
        }
        submit(&simple_owner, p, pool);
        if (pool) {
            { tt::NoStop ns; pin_u.end(); pool_unref(pool, 1, /*plain=*/true); }
            tp_drain_retired_pools();
        }
        return TRUE;
    }
    submit(&simple_owner, p, nullptr);
    return TRUE;
}
static WINAPI __attribute__((noinline)) TT_NOSP BOOL try_submit_cb_slow_ms(TP_SIMPLE_CALLBACK cb, void *ctx, const callback_env *env)
{
    if (!cb || !tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    env_snap s; env_snapshot(env, &s);
    if (!env_snap_valid(s)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return try_submit_cb_snap(cb, ctx, &s);
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_TrySubmitThreadpoolCallback(TP_SIMPLE_CALLBACK cb, void *ctx, const callback_env *env)
{
    return try_submit_cb_slow_ms(cb, ctx, env);
}

/* legacy QueueUserWorkItem: DWORD WINAPI fn(void *) */
static WINAPI __attribute__((noinline)) BOOL queue_user_work_item_slow_ms(LPTHREAD_START fn, void *ctx, ULONG flags)
{
    if (!fn || !tt_code_callable((const void *)fn)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    simple_pair *p = simple_pair_pool.alloc();
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    p->fn = (void *)fn; p->ctx = ctx; p->flags = flags; p->actctx = __builtin_expect(tt_actctx_used, 0) ? tt_actctx_hold(nullptr) : nullptr;
    submit(&legacy_owner, p);
    return TRUE;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_QueueUserWorkItem(LPTHREAD_START fn, void *ctx, ULONG flags)
{
    return queue_user_work_item_slow_ms(fn, ctx, flags);
}
/* Host-only internal threadpool submit for at_end=true unwinds (rtworkq.cpp): no TEB ActCtx, no LastError, plain locks. */
extern "C" bool tt_tp_queue_work_internal(LPTHREAD_START fn, void *ctx)
{
    simple_pair *p = simple_pair_pool.alloc(/*plain=*/true);
    if (!p) return false;
    p->fn = (void *)fn; p->ctx = ctx; p->flags = 0; p->actctx = nullptr;
    submit(&legacy_owner, p, nullptr, false, /*plain=*/true);
    return true;
}

/* ------------------------------------------------------------------ callback instance actions */

static WINAPI void tt_SetEventWhenCallbackReturns(instance *in, HANDLE e) { if (in) { in->set_event = e; in->at_end = true; } }
static WINAPI void tt_ReleaseSemaphoreWhenCallbackReturns(instance *in, HANDLE s, DWORD n) { if (in) { in->release_sem = s; in->sem_count = (LONG)n; in->at_end = true; } }
static WINAPI void tt_ReleaseMutexWhenCallbackReturns(instance *in, HANDLE m) { if (in) { in->release_mutex = m; in->at_end = true; } }
static WINAPI void tt_LeaveCriticalSectionWhenCallbackReturns(instance *in, void *cs) { if (in) { in->leave_cs = cs; in->at_end = true; } }
static WINAPI void tt_FreeLibraryWhenCallbackReturns(instance *in, HMODULE m) { if (in) { in->free_lib = m; in->at_end = true; } }
/* TRUE when the pool can run its other callbacks meanwhile: a worker is idle or another can start (one starts now
 * when callbacks are queued); FALSE at the maximum, as on Windows */
static WINAPI tp_pool *tp_pin_instance_pool(instance *in)
{
    if (!in || !tt_mem_writable(in, sizeof *in)) return nullptr;
    tp_pool *p = in->pool;
    if (!p) return nullptr;
    return p == default_pool_get() ? p : tp_pin_pool(p);
}
static WINAPI BOOL callback_may_run_long(instance *in, tp_pool *p)
{
    if (in->may_run_long) return TRUE;
    in->may_run_long = true;   /* also when it fails: a repeat does not ask again (Wine sets it unconditionally too) */
    tt::UnwindUndo spawn_u(nullptr, start_workers_unwind, /*at_end=*/true);
    tt_mutex_lock_ms(&p->lock);
    p->long_running++;   /* until it returns (worker_main): later submits start workers past it */
    if (in->fin_guard) in->fin_guard->long_pool = p;
    else if (in->long_undo) in->long_undo->held(p);
    bool ok = (DWORD)p->workers < p->max || (p->idle && (DWORD)p->workers == p->max);   /* workers above it are leaving */
    worker_spawn_tok *spawn_tok = nullptr;
    int spawn = !p->idle && !p->jobs_empty() ? reserve_workers_guarded_locked(p, 1, false, &spawn_tok, &spawn_u) : 0;
    tt_mutex_unlock_ms(&p->lock);
    if (__builtin_expect(spawn != 0, 0)) start_workers(p, spawn, false, spawn_tok, &spawn_u);
    return ok;
}
static WINAPI TT_NOSP BOOL tt_CallbackMayRunLong(instance *in)
{
    tt::UnwindUndo pin_u(nullptr, pool_pin_unwind, /*at_end=*/true);
    tp_pool *p = nullptr;
    {
        tt::NoStop ns;
        p = tp_pin_instance_pool(in);
        if (p) pin_u.held(p);
    }
    if (!p) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    BOOL ok = callback_may_run_long(in, p);
    { tt::NoStop ns; pin_u.end(); pool_unref(p, 1, /*plain=*/true); }
    tp_drain_retired_pools();
    return ok;
}
namespace {
static void disassociate_impl(instance *in, bool from_owner_fiber)
{
    if (!in || in->disassociated || !in->owner) return;
    tt_nosuspend_enter();
    in->disassociated = true;
    item_owner *o = in->owner;
    in->owner = nullptr;
    bool on_owner_fiber = from_owner_fiber || tp_current.get() == o;
    bool own_cb = tt_tp_runs_own_callback();
    uint8_t dis_flags = (uint8_t)((own_cb ? TP_CB_OWN_DISASSOC : 0) | (is_simple(o) ? TP_CB_LET_GO : 0));
    if (tp_current.get() == o) {
        tp_cb_flags.set(dis_flags);
        tp_current.set(nullptr);
    }
    if (in->thr_cb && __atomic_load_n(&in->thr_cb->gen, __ATOMIC_ACQUIRE) == in->thr_cb_gen &&
        __atomic_load_n(&in->thr_cb->current, __ATOMIC_ACQUIRE) == o) {
        __atomic_store_n(&in->thr_cb->flags, dis_flags, __ATOMIC_RELEASE);
        __atomic_store_n(&in->thr_cb->current, (item_owner *)nullptr, __ATOMIC_RELEASE);
    }
    /* Win11: TpReleaseCleanupGroupMembers still waits for active disassociated callbacks,
     * while WaitForThreadpool*Callbacks returns immediately on owner_done(DONE_RUNNING). */
    if (o->owner_group) {
        cleanup_group *g = o->owner_group;
        group_ref(g);
        pthread_mutex_lock(&g->lock);
        g->active_disassoc++;
        pthread_mutex_unlock(&g->lock);
        in->disassoc_group = g;
        if (in->fin_guard) in->fin_guard->disassoc_group = g;
        if (in->thr_cb && __atomic_load_n(&in->thr_cb->gen, __ATOMIC_ACQUIRE) == in->thr_cb_gen)
            __atomic_store_n(&in->thr_cb->disassoc_group, g, __ATOMIC_RELEASE);
        if (on_owner_fiber && in->disassoc_node) {
            in->disassoc_node->prev = tp_disassoc_head.get();
            in->disassoc_node->thr_cb = in->thr_cb;
            in->disassoc_node->thr_cb_gen = in->thr_cb_gen;
            if (tp_disassoc_head.set(in->disassoc_node))
                in->disassoc_node->g = g;
        }
    }
    if (in->fin_guard) in->fin_guard->owner = nullptr;
    owner_done(o, DONE_RUNNING);
    tt_nosuspend_leave();
}
WINAPI void tt_DisassociateCurrentThreadFromCallback(instance *in)
{
    disassociate_impl(in, false);
}
} // namespace

/* ------------------------------------------------------------------ timers */

struct tp_timer { item_owner owner; timer_entry entry; };
typedef void (WINAPI *TP_TIMER_CALLBACK)(instance *, void *, tp_timer *);
static void run_timer(item_owner *o, instance *in, void *)
{
    uint64_t expect = in->fire_gen;
    if (!expect || !__atomic_compare_exchange_n(&o->due_gen, &expect, expect & ~1ULL, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        in->finalization_cb = nullptr;
        return;   /* cancelled on the way here */
    }
    ((TP_TIMER_CALLBACK)o->cb)(in, o->ctx, (tp_timer *)o);
}
static void free_timer(item_owner *o)
{
    delete (tp_timer *)((uint8_t *)o - offsetof(tp_timer, owner));
}
static WINAPI void destroy_timer(item_owner *o, bool plain)
{
    tp_timer *t = (tp_timer *)((uint8_t *)o - offsetof(tp_timer, owner));
    tp_unreg(t, TP_KIND_TIMER, plain);
    destroy_common(o, plain);
    owner_unref(o, plain);
}
static tp_timer *create_timer_sysv(TP_TIMER_CALLBACK cb, void *ctx, const env_snap *s)
{
    tp_timer *t = timer_thread_start() ? new (std::nothrow) tp_timer() : nullptr;
    if (!t) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    t->owner.kind = 'T'; t->owner.cb = (void *)cb; t->owner.ctx = ctx; t->owner.run = run_timer; t->owner.destroy = destroy_timer; t->owner.free_mem = free_timer;
    t->entry.owner = &t->owner;
    tp_reg(t, TP_KIND_TIMER);
    apply_env(&t->owner, *s);
    return t;
}
static WINAPI __attribute__((noinline)) tp_timer *create_timer_snap(TP_TIMER_CALLBACK cb, void *ctx, const env_snap *s)
{
    return create_timer_sysv(cb, ctx, s);
}
static WINAPI TT_NOSP tp_timer *tt_CreateThreadpoolTimer(TP_TIMER_CALLBACK cb, void *ctx, const callback_env *env)
{
    if (!cb || !tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    env_snap s; env_snapshot(env, &s);
    if (!env_snap_valid(s)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return create_timer_snap(cb, ctx, &s);
}
static WINAPI BOOL tt_IsThreadpoolTimerSet(tp_timer *t);
static WINAPI __attribute__((noinline)) void timer_arm(timer_entry *t, int64_t due_ns, DWORD period, bool armed, int64_t due_ft = 0, bool *set = nullptr)
{
    timer_arm_sysv(t, due_ns, period, armed, due_ft, set);
}
static WINAPI __attribute__((noinline)) BOOL set_timer_ex_pinned_ms(tp_timer *t, bool has_due, bool due_ok, int64_t at, DWORD period)
{
    bool was;
    if (!has_due) timer_arm_sysv(&t->entry, 0, 0, false, 0, &was);   /* cancels */
    else if (due_ok) { int64_t ft; int64_t ns = due_from_filetime(&at, &ft); timer_arm_sysv(&t->entry, ns, period, true, ft, &was); }
    else was = __atomic_load_n(&t->entry.is_set, __ATOMIC_ACQUIRE);
    owner_unref(&t->owner);
    return was;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_SetThreadpoolTimerEx(tp_timer *t, const int64_t *due, DWORD period, DWORD window)
{
    (void)window;
    item_owner *o = tp_pin_owner_ms(t, TP_KIND_TIMER);
    if (__builtin_expect(!o, 0)) return FALSE;
    int64_t at = 0;
    bool has_due = due != nullptr;
    bool due_ok = has_due && tt_peek_i64(due, &at);
    return set_timer_ex_pinned_ms(t, has_due, due_ok, at, period);
}
static WINAPI __attribute__((no_stack_protector)) void tt_SetThreadpoolTimer(tp_timer *t, const int64_t *due, DWORD period, DWORD window) { tt_SetThreadpoolTimerEx(t, due, period, window); }
static WINAPI __attribute__((no_stack_protector)) BOOL tt_IsThreadpoolTimerSet(tp_timer *t)
{
    if (__builtin_expect(!t || (((uintptr_t)t & 7u) != 0), 0)) return FALSE;
    uint64_t expected = tp_magic_val_ms(t, TP_KIND_TIMER);
    int64_t m = 0;
    if (__builtin_expect(!tt_peek_i64(t, &m) || (uint64_t)m != expected, 0)) return FALSE;
    int s = tp_pin_enter_ms();
    BOOL a = FALSE;
    if (__builtin_expect(tt_peek_i64(t, &m) && (uint64_t)m == expected, 1))
        a = __atomic_load_n(&t->entry.is_set, __ATOMIC_ACQUIRE) ? TRUE : FALSE;
    tp_pin_leave_ms(s);
    return a;
}
ULONG tt_tp_timer_outstanding_callbacks(void *t)
{
    if (!t) {
        raise_invalid_parameter();
        return (ULONG)0xC000000Du;
    }
    item_owner *o = tp_pin_owner(t, TP_KIND_TIMER);
    if (!o) {
        raise_invalid_parameter();
        return (ULONG)0xC000000Du;
    }
    uint64_t s = __atomic_load_n(&o->state, __ATOMIC_ACQUIRE);
    ULONG cnt = (ULONG)(st_queued(s) + st_running(s));
    owner_unref(o);
    return cnt;
}
static WINAPI TT_NOSP void tt_WaitForThreadpoolTimerCallbacks(tp_timer *t, BOOL cancel)
{
    if (!t) return;
    item_owner *o = tp_pin_owner(t, TP_KIND_TIMER);
    if (!o) return;
    bool was;
    if (cancel) timer_arm(&t->entry, 0, 0, false, 0, &was);
    wait_idle_ms(o, false);
    owner_unref(o);
}
/* stops the timer; frees it now or after its outstanding callbacks (asynchronous, as on Windows). was: as timer_arm's set */
static bool close_timer_async(tp_timer *t, int *others, bool *was = nullptr)
{
    timer_arm_sysv(&t->entry, 0, 0, false, 0, was);
    timer_forget(&t->entry);
    return close_async(&t->owner, others);
}
static WINAPI __attribute__((noinline)) void close_timer_pinned_ms(tp_timer *t)
{
    bool was;
    close_timer_async(t, nullptr, &was);   /* takes a queued expiry back, too (sweep440 timer.queued_behind_a_busy_pool.CloseThreadpoolTimer) */
    owner_unref(&t->owner);
}
static WINAPI __attribute__((no_stack_protector)) void tt_CloseThreadpoolTimer(tp_timer *t)
{
    item_owner *o = tp_pin_owner_ms(t, TP_KIND_TIMER);
    if (__builtin_expect(o != nullptr, 1)) close_timer_pinned_ms(t);
}

/* ------------------------------------------------------------------ waits */

typedef void (WINAPI *TP_WAIT_CALLBACK)(instance *, void *, wait_state *, DWORD);
static void run_wait(item_owner *o, instance *in, void *arg)
{
    ((TP_WAIT_CALLBACK)o->cb)(in, o->ctx, (wait_state *)o, (DWORD)(uintptr_t)arg);
}
static void free_wait(item_owner *o)
{
    wait_state *w = (wait_state *)((uint8_t *)o - offsetof(wait_state, owner));
    stale_handle_recycle(w->stale_node);
    delete w;
}
static WINAPI void destroy_wait(item_owner *o, bool plain)
{
    wait_state *w = (wait_state *)((uint8_t *)o - offsetof(wait_state, owner));
    tp_unreg(w, TP_KIND_WAIT, plain);
    destroy_common(o, plain);   /* disarmed for good (wait_shutdown): its waiter does not know it */
    owner_unref(o, plain);
}
static wait_state *create_wait_sysv(TP_WAIT_CALLBACK cb, void *ctx, const env_snap *s)
{
    wait_state *w = new (std::nothrow) wait_state();
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    w->owner.kind = 'A'; w->owner.cb = (void *)cb; w->owner.ctx = ctx; w->owner.run = run_wait; w->owner.destroy = destroy_wait; w->owner.free_mem = free_wait;
    tp_reg(w, TP_KIND_WAIT);
    apply_env(&w->owner, *s);
    return w;
}
static WINAPI __attribute__((noinline)) wait_state *create_wait_snap(TP_WAIT_CALLBACK cb, void *ctx, const env_snap *s)
{
    return create_wait_sysv(cb, ctx, s);
}
static WINAPI TT_NOSP wait_state *tt_CreateThreadpoolWait(TP_WAIT_CALLBACK cb, void *ctx, const callback_env *env)
{
    if (!cb || !tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    env_snap s; env_snapshot(env, &s);
    if (!env_snap_valid(s)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return create_wait_snap(cb, ctx, &s);
}
/* h null: disarm. Returns whether it was armed, or WAIT_REFUSED (disarmed, too) for a handle that is closed, lacks
 * SYNCHRONIZE or is a registry key or a mutex: the caller raises for it, as Windows does (sweep118 nosync.*, sweep145
 * waits.*, sweep157 regwait.*). mutexes: RtwqPutWaitingWorkItem still waits for one (not recorded) */
constexpr int WAIT_REFUSED = -1;
static int wait_arm_sysv(wait_state *w, HANDLE h, bool has_timeout, int64_t due, bool mutexes = false)
{
    keep_last_error kle;
    if (!h) return wait_set_sysv(w, false);
    tt_retire_obj_drain();
    tp_drain_retired();
    int64_t deadline = has_timeout ? due_from_filetime(&due) : INT64_MAX;
    HANDLE self = (HANDLE)(LONG_PTR)-1, dup = nullptr;
    tt::Ref dup_pin;
    DWORD access = 0;
    tt_nosuspend_enter();
    if (!tt_duplicate_handle_internal(self, h, self, &dup, 0, FALSE, 2 /* DUPLICATE_SAME_ACCESS */)) dup = nullptr;
    if (dup) dup_pin = tt_ref_rights(dup, 0, &access);
    tt::ObjRetireGuard dup_guard(dup_pin.get(), dup);
    tt_nosuspend_leave();
    auto drop_pin_only = [&]() {
        tt_object *o = dup_pin.get();
        if (!o) { dup_guard.disarm(); return; }
        bool drop_out = false;
        tt_nosuspend_enter();
        int r = __atomic_load_n(&o->refs, __ATOMIC_RELAXED);
        while (r > 1 && !__atomic_compare_exchange_n(&o->refs, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {}
        dup_guard.disarm();
        if (r > 1) (void)dup_pin.release();
        else drop_out = true;
        tt_nosuspend_leave();
        if (drop_out) dup_pin = tt::Ref();
    };
    auto drop_dup = [&]() {
        dup_guard.clear_handle_under_lock();
        if (dup) tt_handle_close_if(dup, dup_pin.get());
        drop_pin_only();
    };
    if (!dup && !tt::handle(h)) { wait_set_sysv(w, false); return WAIT_REFUSED; }
    uint8_t kind = GB_NONE;   /* what a satisfied wait consumes (manual-reset objects: nothing) */
    if (dup_pin) {
        if (dup_pin->type == TT_OBJ_KEY || (dup_pin->type == TT_OBJ_MUTEX && !mutexes) || (access && !(access & 0x100000 /* SYNCHRONIZE */))) {
            wait_set_sysv(w, false);
            drop_dup();
            return WAIT_REFUSED;
        }
        switch (dup_pin->type) {
        case TT_OBJ_MUTEX: kind = GB_MUTEX; break;
        case TT_OBJ_SEMAPHORE: kind = GB_SEMAPHORE; break;
        case TT_OBJ_EVENT: if (!tt_evs(dup_pin.get())->manual) kind = GB_EVENT; break;
        case TT_OBJ_TIMER: if (!tt_tms(dup_pin.get())->manual) kind = GB_TIMER; break;
        }
    }
    bool handed = false;
    bool was = wait_set_sysv(w, true, dup, deadline, kind, has_timeout && due > 0 ? due : 0, &dup_guard, &handed);
    if (!handed) drop_dup();
    else drop_pin_only();
    return was;
}
static WINAPI __attribute__((noinline)) bool wait_set(wait_state *w, bool arm)
{
    return wait_set_sysv(w, arm);
}
static WINAPI __attribute__((noinline)) int wait_arm(wait_state *w, HANDLE h, bool has_timeout, int64_t due, bool mutexes = false)
{
    return wait_arm_sysv(w, h, has_timeout, due, mutexes);
}
static WINAPI __attribute__((noinline)) void set_wait_slow_ms(wait_state *w, HANDLE h, const int64_t *timeout)
{
    item_owner *o = tp_pin_owner(w, TP_KIND_WAIT);
    if (!o) return;
    int64_t due = 0;
    bool has_due = h && timeout != nullptr;
    int r = (!has_due || tt_peek_i64(timeout, &due)) ? wait_arm(w, h, has_due, due) : FALSE;
    owner_unref(o);
    if (r == WAIT_REFUSED) raise_status((NTSTATUS)0xC000070A /* STATUS_THREADPOOL_HANDLE_EXCEPTION */);
}
static WINAPI __attribute__((no_stack_protector)) void tt_SetThreadpoolWait(wait_state *w, HANDLE h, const int64_t *timeout)
{
    if (!w || (((uintptr_t)w & 7u) != 0)) return;
    int64_t m = 0;
    if (!tt_peek_i64(w, &m) || (uint64_t)m != tp_magic_val_ms(w, TP_KIND_WAIT)) return;
    set_wait_slow_ms(w, h, timeout);
}
/* SetThreadpoolWait for a caller of our own that holds a lock: a handle Windows raises for is a wait that never signals */
void tt_threadpool_wait_quiet(void *w, HANDLE h)
{
    item_owner *o = tp_pin_owner(w, TP_KIND_WAIT);
    if (!o) return;
    wait_arm((wait_state *)w, h, false, 0, true);
    owner_unref(o);
}
/* test hook (TITANIA_TEST_HOOKS=1, kernelext.exe tp-waits) */
static WINAPI void tt_TitaniaTestWaitQuiet(wait_state *w, HANDLE h) { tt_threadpool_wait_quiet(w, h); }
static WINAPI __attribute__((noinline)) BOOL set_wait_ex_slow_ms(wait_state *w, HANDLE h, const int64_t *timeout)
{
    item_owner *o = tp_pin_owner(w, TP_KIND_WAIT);
    if (!o) return FALSE;
    int64_t due = 0;
    bool has_due = h && timeout != nullptr;
    int r = (!has_due || tt_peek_i64(timeout, &due)) ? wait_arm(w, h, has_due, due) : FALSE;
    owner_unref(o);
    if (r == WAIT_REFUSED) { raise_status((NTSTATUS)0xC000070A /* STATUS_THREADPOOL_HANDLE_EXCEPTION */); return FALSE; }
    return r;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_SetThreadpoolWaitEx(wait_state *w, HANDLE h, const int64_t *timeout, void *reserved)
{
    (void)reserved;
    if (!w || (((uintptr_t)w & 7u) != 0)) return FALSE;
    int64_t m = 0;
    if (!tt_peek_i64(w, &m) || (uint64_t)m != tp_magic_val_ms(w, TP_KIND_WAIT)) return FALSE;
    return set_wait_ex_slow_ms(w, h, timeout);
}
static WINAPI void tt_WaitForThreadpoolWaitCallbacks(wait_state *w, BOOL cancel)
{
    item_owner *o = tp_pin_owner(w, TP_KIND_WAIT);
    if (!o) return;
    if (cancel) wait_set(w, false);
    wait_idle_ms(o, cancel);
    owner_unref(o);
}
/* asynchronous, as on Windows: disarmed now, the object goes once its outstanding callbacks are done */
static void close_wait_async(wait_state *w, int *others) { wait_shutdown(w); close_async(&w->owner, others); }
static WINAPI __attribute__((noinline)) void close_wait_pinned_ms(wait_state *w)
{
    item_owner *o = &w->owner;
    wait_shutdown(w);
    /* a queued callback does not come any more (sweep439 wait.queued_behind_a_busy_pool.CloseThreadpoolWait) */
    if (st_queued(__atomic_load_n(&o->state, __ATOMIC_ACQUIRE))) { owner_drop(o); cancel_queued(o); }
    close_async(o);
    owner_unref(o);
}
static WINAPI __attribute__((no_stack_protector)) void tt_CloseThreadpoolWait(wait_state *w)
{
    item_owner *o = tp_pin_owner_ms(w, TP_KIND_WAIT);
    if (__builtin_expect(o != nullptr, 1)) close_wait_pinned_ms(w);
}

/* ------------------------------------------------------------------ I/O (CreateThreadpoolIo, BindIoCompletionCallback)
 * Every bound handle is associated with one handle-less completion port (iocp.cpp tt_iocp_new_sink) whose packets
 * come to io_sink on the completing thread, which queues the callback to the object's pool. The key is a binding id,
 * never a pointer: a completion for a handle whose TP_IO is gone (an I/O never started, Windows' undefined case) finds
 * nothing and is dropped instead of touching freed memory.
 * TP_IO counts: StartThreadpoolIo adds one started operation, its completion (or CancelThreadpoolIo, for an
 * operation that failed or completed synchronously without a packet) takes it. A completion with nothing started
 * runs nothing (Windows: "the thread pool ignores the I/O completion"). Started operations count as outstanding:
 * WaitForThreadpoolIoCallbacks(FALSE) waits for their callbacks, and CloseThreadpoolIo frees the object only after
 * them (their callbacks still run); WaitForThreadpoolIoCallbacks(TRUE) cancels the queued callbacks and the started
 * operations (their completions are dropped when they come). */

struct tp_io { item_owner owner; uint64_t id = 0; bool native = false; int pending_ops = 0; bool destroyed = false; };   /* native: TpAllocIoCompletion's callback */
struct io_binding { tp_io *io; void *legacy_fn; };   /* one of them */
typedef void (WINAPI *TP_IO_CALLBACK)(instance *, void *, void *, ULONG, ULONG_PTR, tp_io *);
/* ntdll's PTP_IO_CALLBACK: (instance, ctx, ApcContext, IO_STATUS_BLOCK *, io); kernel32 converts the IOSB to the above */
struct tp_iosb { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; };
static_assert(sizeof(tp_iosb) == 2 * sizeof(void *), "IO_STATUS_BLOCK: 16 bytes on x64, 8 on i386");
typedef void (WINAPI *TP_NATIVE_IO_CALLBACK)(instance *, void *, void *, tp_iosb *, tp_io *);
typedef void (WINAPI *OVERLAPPED_COMPLETION)(DWORD, DWORD, void *);
struct alignas(64) TpIoShard {
    tt::FastRwLock lock;
    std::unordered_map<uint64_t, io_binding> *bindings = nullptr;   /* lock order: sh.lock -> o->lock */
};
static TpIoShard io_shards[64];
static inline TpIoShard &io_shard(uint64_t key)
{
    uint64_t h = key ^ (key >> 6) ^ (key >> 12);
    return io_shards[h & 63u];
}
static pthread_mutex_t io_port_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t io_next_id = 1;
static tt_object *io_port;

static DWORD io_error(DWORD status)   /* the Win32 error of an NTSTATUS (0 / STATUS_PENDING: 0) */
{
    if (!status || status == 0x103 /* STATUS_PENDING */) return 0;
    return tt_ntstatus_to_dos_error((NTSTATUS)status);
}
static void run_io(item_owner *o, instance *in, void *arg)
{
    io_packet pk = *(const io_packet *)arg;
    tp_io *io = (tp_io *)o;
    if (io->native) {
        tp_iosb iosb = {};
        iosb.Pointer = nullptr;   /* zero all bytes of the Status/Pointer union on x64 before writing 32-bit Status */
        iosb.Status = (NTSTATUS)pk.status;
        iosb.Information = pk.bytes;   /* pk.status: the NTSTATUS */
        ((TP_NATIVE_IO_CALLBACK)o->cb)(in, o->ctx, pk.ov, &iosb, io);
    } else ((TP_IO_CALLBACK)o->cb)(in, o->ctx, pk.ov, io_error(pk.status), pk.bytes, io);
}
/* BindIoCompletionCallback's callbacks share one owner; the routine travels with the packet */
struct legacy_io_packet { io_packet pk; union { void *fn; legacy_io_packet *free_next; }; };
struct LegacyIoPool {
    static constexpr unsigned CAP = 64u;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    legacy_io_packet *head = nullptr;
    unsigned cnt = 0;
    ~LegacyIoPool()
    {
        while (head) { legacy_io_packet *p = head; head = p->free_next; delete p; }
        cnt = 0;
    }
    legacy_io_packet *alloc(const io_packet &pk, void *fn)
    {
        legacy_io_packet *p = nullptr;
        if (tt_unwind_ending) {
            if (tt_mutex_trylock_plain(&mu) == 0) {
                if (head) { p = head; head = p->free_next; cnt--; }
                tt_mutex_unlock_plain(&mu);
            }
        } else {
            tt::ScopedLock lk(mu);
            if (head) { p = head; head = p->free_next; cnt--; }
        }
        if (!p) p = new (std::nothrow) legacy_io_packet{};
        if (p) { p->pk = pk; p->fn = fn; }
        return p;
    }
    void release(legacy_io_packet *p)
    {
        if (!p) return;
        if (tt_unwind_ending) {
            if (tt_mutex_trylock_plain(&mu) == 0) {
                if (cnt < CAP) { p->free_next = head; head = p; cnt++; tt_mutex_unlock_plain(&mu); return; }
                tt_mutex_unlock_plain(&mu);
            }
            delete p;
            return;
        }
        {
            tt::ScopedLock lk(mu);
            if (cnt < CAP) { p->free_next = head; head = p; cnt++; return; }
        }
        delete p;
    }
};
static LegacyIoPool legacy_io_pool;
static void free_legacy_io_packet(void *arg) { legacy_io_pool.release((legacy_io_packet *)arg); }
static void run_legacy_io(item_owner *, instance *, void *arg)
{
    legacy_io_packet q = *(legacy_io_packet *)arg; legacy_io_pool.release((legacy_io_packet *)arg);
    ((OVERLAPPED_COMPLETION)q.fn)(io_error(q.pk.status), (DWORD)q.pk.bytes, q.pk.ov);
}
static item_owner make_legacy_io_owner(void) { item_owner o; o.kind = 'S'; o.run = run_legacy_io; o.free_arg = free_legacy_io_packet; return o; }
static item_owner legacy_io_owner = make_legacy_io_owner();

/* a completion of a bound handle (any thread, also a native one) */
static void io_erase_if_drained(tp_io *io)
{
    TpIoShard &sh = io_shard(io->id);
    tt::ScopedFastWrLock wl(sh.lock);
    if (!sh.bindings) return;
    auto eit = sh.bindings->find(io->id);
    if (eit != sh.bindings->end() && eit->second.io == io) {
        pthread_mutex_lock(&io->owner.lock);
        if (io->destroyed && io->pending_ops == 0) sh.bindings->erase(eit);
        pthread_mutex_unlock(&io->owner.lock);
    }
}
static void io_sink(ULONG_PTR key, void *ov, DWORD status, ULONG_PTR bytes)
{
    tp_io *io = nullptr;
    item_owner *o = nullptr;
    {
        TpIoShard &sh = io_shard((uint64_t)key);
        tt::ScopedFastRdLock rl(sh.lock);
        if (!sh.bindings) return;
        auto it = sh.bindings->find((uint64_t)key);
        if (it == sh.bindings->end()) return;
        io_binding b = it->second;
        if (b.legacy_fn) {
            rl.unlock();
            if (auto *pkt = legacy_io_pool.alloc({ ov, status, bytes }, b.legacy_fn))
                submit(&legacy_io_owner, pkt);
            return;
        }
        /* Pin o under sh.lock and drop sh.lock before acquiring o->lock (zero sh.lock -> o->lock nesting). */
        io = b.io;
        o = &io->owner;
        owner_ref(o);
    }
    bool run = false, drop_op_ref = false, need_erase = false;
    pthread_mutex_lock(&o->lock);
    /* a started operation takes the completion, with none started it is dropped: an operation started after a cancelling wait calls
     * back (bug: its completion was eaten by the skip of a start that never issued I/O, and the next wait hung) */
    uint64_t cur = __atomic_load_n(&o->state, __ATOMIC_ACQUIRE);
    while (st_started(cur) > 0) {
        if (__atomic_compare_exchange_n(&o->state, &cur, cur - ST_S_ONE + ST_Q_ONE, true, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) {
            run = true;   /* stays outstanding: started -> queued */
            break;
        }
    }
    if (io->pending_ops > 0) {
        io->pending_ops--;
        drop_op_ref = true;
        if (io->destroyed && io->pending_ops == 0) need_erase = true;
    }
    pthread_mutex_unlock(&o->lock);
    if (need_erase) io_erase_if_drained(io);
    if (run) {
        io_packet pk{ ov, status, bytes };
        submit(o, nullptr, nullptr, true, false, &pk);
    }
    if (drop_op_ref) owner_unref(o);
    owner_unref(o);
}
/* a bound file object was destroyed (its last reference went). A BindIoCompletionCallback binding has no object to close, so it goes
 * now (review 251 L2: they stayed in the map for good, one node per socket a server ever accepted). A TP_IO's stays
 * until CloseThreadpoolIo frees the TP_IO (destroy_io); no completion of the file can come any more either way */
static void io_unbind(ULONG_PTR key)
{
    tp_io *unref_io = nullptr;
    int unref_n = 0;
    {
        TpIoShard &sh = io_shard((uint64_t)key);
        tt::ScopedFastWrLock wl(sh.lock);
        if (sh.bindings) {
            auto it = sh.bindings->find((uint64_t)key);
            if (it != sh.bindings->end()) {
                if (it->second.legacy_fn) {
                    sh.bindings->erase(it);
                } else if (it->second.io) {
                    tp_io *io = it->second.io;
                    pthread_mutex_lock(&io->owner.lock);
                    if (io->destroyed) {
                        unref_io = io;
                        unref_n = io->pending_ops;
                        io->pending_ops = 0;
                        sh.bindings->erase(it);
                    }
                    pthread_mutex_unlock(&io->owner.lock);
                }
            }
        }
    }
    while (unref_n-- > 0) owner_unref(&unref_io->owner);
}
/* test hook (TITANIA_TEST_HOOKS=1): the number of thread-pool I/O bindings; -1 without the hook */
static WINAPI LONG tt_TitaniaTestIoBindings(void)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return -1;
    LONG total = 0;
    for (int i = 0; i < 64; i++) {
        tt::ScopedFastRdLock rl(io_shards[i].lock);
        if (io_shards[i].bindings) total += (LONG)io_shards[i].bindings->size();
    }
    return total;
}
/* binds h to the thread-pool port: 0 or the Win32 error */
static DWORD io_bind(HANDLE h, io_binding b, uint64_t *id_out)
{
    tt_object *port = __atomic_load_n(&io_port, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!port, 0)) {
        pthread_mutex_lock(&io_port_lock);
        port = io_port;
        if (!port) {
            port = tt_iocp_new_sink(io_sink, io_unbind);
            if (port) __atomic_store_n(&io_port, port, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&io_port_lock);
        if (!port) return ERROR_NOT_ENOUGH_MEMORY;   /* the next bind tries again */
    }
    uint64_t id = __atomic_fetch_add(&io_next_id, 1, __ATOMIC_RELAXED);
    TpIoShard &sh = io_shard(id);
    {
        tt::ScopedFastWrLock wl(sh.lock);
        if (!sh.bindings) sh.bindings = new (std::nothrow) std::unordered_map<uint64_t, io_binding>();
        if (!sh.bindings || !tt::try_hash_insert_probe(*sh.bindings)) return ERROR_NOT_ENOUGH_MEMORY;
        (*sh.bindings)[id] = b;   /* before the bind: a completion may come at once */
    }
    DWORD err = tt_iocp_bind(h, port, (ULONG_PTR)id);
    if (err) { tt::ScopedFastWrLock wl(sh.lock); sh.bindings->erase(id); }
    else if (id_out) *id_out = id;
    return err;
}
static void free_io(item_owner *o)
{
    tp_io *io = (tp_io *)((uint8_t *)o - offsetof(tp_io, owner));
    io->~tp_io();
    tt_heap_free(io);
}
static WINAPI void destroy_io(item_owner *o, bool plain)
{
    tp_io *io = (tp_io *)((uint8_t *)o - offsetof(tp_io, owner));
    tp_unreg(io, TP_KIND_IO, plain);
    {
        TpIoShard &sh = io_shard(io->id);
        if (plain) tt_fast_rwlock_wrlock_plain(&sh.lock); else tt_fast_rwlock_wrlock_ns(&sh.lock);
        if (plain) tt_mutex_lock_plain(&o->lock); else pthread_mutex_lock(&o->lock);
        io->destroyed = true;
        if (sh.bindings && io->pending_ops == 0) sh.bindings->erase(io->id);
        if (plain) tt_mutex_unlock_plain(&o->lock); else pthread_mutex_unlock(&o->lock);
        if (plain) tt_fast_rwlock_unlock_plain(&sh.lock); else tt_fast_rwlock_wrunlock_ns(&sh.lock);
    }
    destroy_common(o, plain);
    owner_unref(o, plain);
}
/* the TP_IO of h, or null with the Win32 error in *err (no SetLastError: ntdll's TpAllocIoCompletion shares it) */
static tp_io *io_alloc(HANDLE h, void *cb, bool native, void *ctx, const callback_env *env, DWORD *err)
{
    if (!cb || !tt_code_callable(cb)) { *err = ERROR_INVALID_PARAMETER; return nullptr; }
    env_snap s; env_snapshot(env, &s);
    if (!env_snap_valid(s)) { *err = ERROR_INVALID_PARAMETER; return nullptr; }
    void *mem = tt_heap_alloc(sizeof(tp_io), true);
    if (!mem) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
    tp_io *io = new (mem) tp_io();
    io->native = native;
    io->owner.kind = 'I'; io->owner.cb = (void *)cb; io->owner.ctx = ctx; io->owner.run = run_io;
    io->owner.destroy = destroy_io; io->owner.free_mem = free_io;
    if ((*err = io_bind(h, { io, nullptr }, &io->id))) { io->~tp_io(); tt_heap_free(io); return nullptr; }
    tp_reg(io, TP_KIND_IO);
    apply_env(&io->owner, s);
    return io;
}
static WINAPI tp_io *tt_CreateThreadpoolIo(HANDLE h, TP_IO_CALLBACK cb, void *ctx, const callback_env *env)
{
    DWORD err;
    tp_io *io = io_alloc(h, (void *)cb, false, ctx, env, &err);
    if (!io) tt_set_last_error(err);
    return io;
}
static WINAPI __attribute__((noinline)) void start_io_pinned_ms(tp_io *io)
{
    item_owner *o = &io->owner;
    bool keep_ref = false;
    pthread_mutex_lock(&o->lock);
    if (!io->destroyed && !(__atomic_load_n(&o->state, __ATOMIC_ACQUIRE) & ST_CLOSED)) {
        io->pending_ops++;
        keep_ref = true;   /* transfer caller's pinned ref directly to pending_ops */
        __atomic_fetch_add(&o->state, ST_S_ONE, __ATOMIC_ACQ_REL);
    }
    pthread_mutex_unlock(&o->lock);
    if (!keep_ref) owner_unref(o);
}
static WINAPI __attribute__((no_stack_protector)) void tt_StartThreadpoolIo(tp_io *io)
{
    item_owner *o = tp_pin_owner_ms(io, TP_KIND_IO);
    if (__builtin_expect(o != nullptr, 1)) start_io_pinned_ms(io);
}
/* an operation StartThreadpoolIo counted will not complete to the port (it failed, or completed synchronously on a
 * FILE_SKIP_COMPLETION_PORT_ON_SUCCESS handle). Takes a started one; with none (a cancelling wait came
 * between the Start and this Cancel): nothing (no count below 0) */
static WINAPI __attribute__((noinline)) void cancel_io_slow_ms(tp_io *io)
{
    item_owner *o = tp_pin_owner(io, TP_KIND_IO);
    if (!o) return;
    bool drop_op_ref = false, need_erase = false, reap = false;
    tp_test_hold(200);
    pthread_mutex_lock(&o->lock);
    if (io->pending_ops > 0) {
        io->pending_ops--;
        drop_op_ref = true;
        if (io->destroyed && io->pending_ops == 0) need_erase = true;
    }
    uint64_t cur = __atomic_load_n(&o->state, __ATOMIC_ACQUIRE);
    for (;;) {
        if (st_started(cur) == 0) break;
        if (__atomic_compare_exchange_n(&o->state, &cur, cur - ST_S_ONE, true, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) {
            uint64_t after = cur - ST_S_ONE;
            bool idle = !st_outstanding(after);
            reap = idle && (after & ST_CLOSED) && !o->idle_waiters;
            if ((idle || (after & ST_DROP)) && o->idle_waiters > 0)
                pthread_cond_broadcast(&o->idle);
            break;
        }
    }
    pthread_mutex_unlock(&o->lock);
    if (need_erase) io_erase_if_drained(io);
    if (reap) o->destroy(o, false);
    if (drop_op_ref) owner_unref(o);
    owner_unref(o);
}
static WINAPI __attribute__((no_stack_protector)) void tt_CancelThreadpoolIo(tp_io *io)
{
    if (!io || (((uintptr_t)io & 7u) != 0)) return;
    int64_t m = 0;
    if (!tt_peek_i64(io, &m) || (uint64_t)m != tp_magic_val_ms(io, TP_KIND_IO)) return;
    cancel_io_slow_ms(io);
}
/* the started operations' completions are dropped when they come (o->lock taken here) */
static WINAPI bool io_skip_started(item_owner *o)
{
    bool reap = false;
    pthread_mutex_lock(&o->lock);
    uint64_t cur = __atomic_load_n(&o->state, __ATOMIC_ACQUIRE);
    for (;;) {
        int s = st_started(cur);
        if (!s) break;
        if (__atomic_compare_exchange_n(&o->state, &cur, cur & ~ST_S_MASK, true, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) {
            uint64_t after = cur & ~ST_S_MASK;
            /* Wake concurrent WaitForThreadpoolIoCallbacks(io, FALSE) waiters when started drops to 0 (review 359 H2) */
            if ((!st_outstanding(after) || (after & ST_DROP)) && o->idle_waiters > 0)
                pthread_cond_broadcast(&o->idle);
            reap = !st_outstanding(after) && (after & ST_CLOSED) && !o->idle_waiters;
            break;
        }
    }
    pthread_mutex_unlock(&o->lock);
    if (reap) o->destroy(o, false);
    return reap;
}
static WINAPI void tt_WaitForThreadpoolIoCallbacks(tp_io *io, BOOL cancel)
{
    item_owner *o = tp_pin_owner(io, TP_KIND_IO);
    if (!o) return;
    if (!(cancel && io_skip_started(o))) wait_idle_ms(o, cancel);
    owner_unref(o);
}
/* asynchronous: started operations still call back; the object goes after the last one */
static WINAPI __attribute__((noinline)) void close_io_pinned_ms(item_owner *o)
{
    close_async(o);
    owner_unref(o);
}
static WINAPI __attribute__((no_stack_protector)) void tt_CloseThreadpoolIo(tp_io *io)
{
    item_owner *o = tp_pin_owner_ms(io, TP_KIND_IO);
    if (__builtin_expect(o != nullptr, 1)) close_io_pinned_ms(o);
}

/* the legacy pool: func(error, bytes, overlapped) for every completion of h; flags is reserved */
static WINAPI BOOL tt_BindIoCompletionCallback(HANDLE h, OVERLAPPED_COMPLETION fn, ULONG flags)
{
    if (flags != 0 || !fn || !tt_code_callable((const void *)fn)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD err = io_bind(h, { nullptr, (void *)fn }, nullptr);
    if (err) { tt_set_last_error(err); return FALSE; }
    return TRUE;
}

/* ------------------------------------------------------------------ pools and cleanup groups */

static WINAPI tp_pool *tt_CreateThreadpool(void *reserved)
{
    if (reserved) { raise_invalid_parameter(); tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }   /* TpAllocPool raises */
    SIZE_T reserve = 0, commit = 0;
    if (tt_program_stack_now(&reserve, &commit)) { tt_set_last_error(193); return nullptr; }   /* ERROR_BAD_EXE_FORMAT */
    tp_pool *p = new (std::nothrow) tp_pool();
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    p->stack_reserve = reserve; p->stack_commit = commit;   /* a new pool's workers get the program's stack sizes, as threads do */
    pthread_mutex_lock(&pools_lock);
    if (!live_pools) live_pools = new (std::nothrow) std::vector<tp_pool *>();
    if (!live_pools || !tt::try_vec_grow(*live_pools, live_pools->size() + 1u)) { pthread_mutex_unlock(&pools_lock); delete p; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    live_pools->push_back(p);
    pthread_mutex_unlock(&pools_lock);
    tp_reg(p, TP_KIND_POOL);
    return p;
}
/* the pool goes once its pool objects are closed and its running workers finish; queued simple callbacks are dropped (Win11 26100 RUN30 KY.8) */
static void close_drain_unwind(void *arg)
{
    auto *p = static_cast<tp_pool *>(arg);
    if (!p) return;
    {
        tt::PlainLock l(p->lock);
        p->closing_drain = false;
        wake_all_idle_locked(p);
    }
    pool_unref(p, 2, /*plain=*/true);
}
static WINAPI void tt_CloseThreadpool(tp_pool *p)
{
    if (!tp_pin_pool(p)) return;
    if (p->is_default) return;
    tt::UnwindUndo drain_u(nullptr, close_drain_unwind, /*at_end=*/true);
    pthread_mutex_lock(&p->lock);
    if (p->closed) { pthread_mutex_unlock(&p->lock); pool_unref(p); return; }
    p->closed = true;
    p->closing_drain = true;
    drain_u.held(p);
    for (;;) {
        void *dropped_args[32];
        std::pair<item_owner *, void *> dropped_owned[32];
        size_t na = 0, no = 0;
        if (!p->jobs.empty()) {
            auto &jq = p->jobs;
            const size_t n = jq.size();
            size_t dst = 0;
            for (size_t i = 0; i < n; i++) {
                job &j = jq[i];
                if (j.owner == &simple_owner && na < 32) {
                    dropped_args[na++] = j.arg;
                } else if (j.owner->kind == 'P' && no < 32) {
                    dropped_owned[no++] = { j.owner, j.arg };
                } else {
                    if (dst != i) jq[dst] = j;
                    dst++;
                }
            }
            jq.count = dst;
        }
        if (!na && !no) {
            p->closing_drain = false;
            wake_all_idle_locked(p);
            drain_u.end();
            pthread_mutex_unlock(&p->lock);
            break;
        }
        pthread_mutex_unlock(&p->lock);
        if (na) {
            for (size_t i = 0; i < na; i++) free_simple_pair(dropped_args[i]);
            __atomic_sub_fetch(&simple_owner.state, ST_Q_ONE * (uint64_t)na, __ATOMIC_SEQ_CST);
        }
        for (size_t i = 0; i < no; i++) {
            item_owner *o = dropped_owned[i].first;
            void *a = dropped_owned[i].second;
            HMODULE held = race_of_job(o, a);
            if (held) held = race_give(held);
            if (o->free_arg) o->free_arg(a);
            owner_done(o, DONE_QUEUED);
            if (held) race_free(held);
        }
        pthread_mutex_lock(&p->lock);
    }
    pool_unref(p, 2);   /* handle ref + our pin ref */
}
/* as Windows: a maximum of 0 is 1; the minimum follows a lower maximum (busy workers above it leave when done) */
static WINAPI void tt_SetThreadpoolThreadMaximum(tp_pool *p, DWORD n)
{
    TT_TRACE("SetThreadpoolThreadMaximum(%p, %lu)\n", (void *)p, (unsigned long)n);
    tt::UnwindUndo pin_u(nullptr, pool_pin_unwind, /*at_end=*/true);
    {
        tt::NoStop ns;
        if (!tp_pin_pool(p)) return;
        pin_u.held(p);
    }
    tt::UnwindUndo spawn_u(nullptr, start_workers_unwind, /*at_end=*/true);
    pthread_mutex_lock(&p->lock);
    p->max = n ? n : 1;
    if (p->min > p->max) p->min = p->max;
    wake_all_idle_locked(p);
    /* a backlog that waited for the old maximum gets workers (bug: nothing started until the next submit): up to the
     * burst cap at once, as submit starts them, the rest through the injector (review 172 L7) */
    int spawn = 0;
    worker_spawn_tok *spawn_tok = nullptr;
    bool kick = false;
    if (!p->jobs_empty() && !p->idle) {
        size_t backlog = p->jobs_size() > (size_t)p->claimed ? p->jobs_size() - (size_t)p->claimed : 0;
        DWORD cap = burst_cap(p);
        if (backlog && (DWORD)p->workers < cap)
            spawn = reserve_workers_guarded_locked(p, (int)(backlog < cap - (DWORD)p->workers ? backlog : cap - (DWORD)p->workers), false, &spawn_tok, &spawn_u);
        if ((DWORD)p->workers < p->max) kick = true;
    }
    pthread_mutex_unlock(&p->lock);
    if (spawn) start_workers(p, spawn, false, spawn_tok, &spawn_u);
    if (kick) injector_kick();
    { tt::NoStop ns; pin_u.end(); pool_unref(p, 1, /*plain=*/true); }
    tp_drain_retired_pools();
}
#ifndef STATUS_INVALID_HANDLE   /* (titania.h has only the SEH ones) */
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#endif
#ifndef STATUS_NO_MEMORY
#define STATUS_NO_MEMORY ((NTSTATUS)0xC0000017)
#endif
#ifndef STATUS_TOO_MANY_THREADS
#define STATUS_TOO_MANY_THREADS ((NTSTATUS)0xC0000129)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005)
#endif

/* starts the minimum at once (a higher minimum raises the maximum); NTSTATUS without touching LastError
 * (Windows' ntdll!TpSetPoolMinThreads returns NTSTATUS; kernelbase!SetThreadpoolThreadMinimum wraps it) */
static NTSTATUS pool_set_min(tp_pool *p, DWORD n)
{
    tt::UnwindUndo pin_u(nullptr, pool_pin_unwind, /*at_end=*/true);
    {
        tt::NoStop ns;
        if (!tp_pin_pool(p)) return STATUS_INVALID_PARAMETER;
        pin_u.held(p);
    }
    if (n > (DWORD)INT32_MAX) {
        { tt::NoStop ns; pin_u.end(); pool_unref(p, 1, /*plain=*/true); }
        tp_drain_retired_pools();
        return STATUS_NO_MEMORY;
    }
    tt::UnwindUndo spawn_u(nullptr, start_workers_unwind, /*at_end=*/true);
    pthread_mutex_lock(&p->lock);
    p->min = n;
    if (p->max < n) p->max = n;
    worker_spawn_tok *spawn_tok = nullptr;
    int spawn = (DWORD)p->workers < n ? reserve_workers_guarded_locked(p, (int)(n - (DWORD)p->workers), false, &spawn_tok, &spawn_u) : 0;
    pthread_mutex_unlock(&p->lock);
    if (spawn) start_workers(p, spawn, false, spawn_tok, &spawn_u);
    pthread_mutex_lock(&p->lock);
    bool ok = (DWORD)p->workers >= n;
    pthread_mutex_unlock(&p->lock);
    { tt::NoStop ns; pin_u.end(); pool_unref(p, 1, /*plain=*/true); }
    tp_drain_retired_pools();
    return ok ? STATUS_SUCCESS : STATUS_NO_MEMORY;
}
static WINAPI BOOL tt_SetThreadpoolThreadMinimum(tp_pool *p, DWORD n)
{
    TT_TRACE("SetThreadpoolThreadMinimum(%p, %lu)\n", (void *)p, (unsigned long)n);
    NTSTATUS st = pool_set_min(p, n);
    if (st < 0) { tt_set_last_error(io_error((DWORD)st)); return FALSE; }
    return TRUE;
}
/* TP_POOL_STACK_INFORMATION { StackReserve, StackCommit }: the stacks of the workers started from now on */
static WINAPI BOOL tt_SetThreadpoolStackInformation(tp_pool *p, const SIZE_T *info)
{
    SIZE_T vals[2];
    if (!info || !tt_peek_copy(vals, info, sizeof vals) || !tp_pin_pool(p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    pthread_mutex_lock(&p->lock);
    p->stack_reserve = vals[0];
    p->stack_commit = vals[1];
    pthread_mutex_unlock(&p->lock);
    pool_unref(p);
    return TRUE;
}
static WINAPI BOOL tt_QueryThreadpoolStackInformation(tp_pool *p, SIZE_T *info)
{
    if (!info || !tt_mem_writable(info, 2 * sizeof(SIZE_T)) || !tp_pin_pool(p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    SIZE_T vals[2];
    pthread_mutex_lock(&p->lock);
    vals[0] = p->stack_reserve;
    vals[1] = p->stack_commit;
    pthread_mutex_unlock(&p->lock);
    pool_unref(p);
    if (!tt_poke_copy(info, vals, sizeof vals)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
/* CloseThreadpoolCleanupGroupMembers takes its member while g->lock is still held (o->lock inside g->lock; nothing
 * takes them the other way round), so an object that closes itself in its callback cannot be freed between the pop
 * and the wait (review 583 M3: owner_done saw no waiter yet, freed it, and the group close used freed memory).
 * CLAIM_RETRY: closed with nothing outstanding, its closer is about to free it and waits for g->lock in
 * group_remove: it stays a member. CLAIM_WAIT: registered as an idle waiter, which keeps owner_done and
 * close_async from freeing it. */
enum { CLAIM_NONE, CLAIM_SELF, CLAIM_WAIT, CLAIM_RETRY };
static int group_claim(item_owner *o)
{
    if (o->kind != 'W' && o->kind != 'T' && o->kind != 'I' && o->kind != 'A' && o->kind != 'P') return CLAIM_NONE;
    if (is_self_owner(o)) return CLAIM_SELF;   /* from its own callback: cannot wait for itself */
    pthread_mutex_lock(&o->lock);
    uint64_t s = __atomic_load_n(&o->state, __ATOMIC_SEQ_CST);
    int r = CLAIM_RETRY;
    if (!(s & ST_CLOSED) || st_outstanding(s)) {
        if (++o->idle_waiters == 1) __atomic_fetch_or(&o->state, ST_WAITERS, __ATOMIC_SEQ_CST);
        r = CLAIM_WAIT;
    }
    pthread_mutex_unlock(&o->lock);
    return r;
}
/* Non-blocking release of a claimed member on unwind/thread-end (safe in at_end=true).
 * Disarms TP_TIMER/TP_WAIT non-blockingly so unwinding or termination during Pass 1
 * cannot destroy a timer/wait still linked in timers[] or waiter::ents[]. */
static void release_claimed_async(item_owner *o, int claim)
{
    if (o->kind == 'T') {
        tp_timer *t = (tp_timer *)((uint8_t *)o - offsetof(tp_timer, owner));
        timer_forget(&t->entry, true);
    } else if (o->kind == 'A') {
        wait_state *w = (wait_state *)((uint8_t *)o - offsetof(wait_state, owner));
        tt_mutex_lock_plain(&wq_lock);
        w->dead = true;
        if (waiter *t = w->wt) {
            for (int i = 0; i < t->n; i++)
                if (t->ents[i] == w) { memmove(&t->ents[i], &t->ents[i + 1], (t->n - i - 1) * sizeof *t->ents); t->n--; break; }
            if (w->handle) {
                if (stale_handle *sn = w->stale_node) {
                    w->stale_node = nullptr;
                    sn->h = w->handle;
                    sn->next = t->stale_head;
                    t->stale_head = sn;
                }
            }
            w->handle = nullptr;
            w->wt = nullptr;
            if (t->wake_obj) tt_event_set_own(t->wake_obj);
        }
        tt_mutex_unlock_plain(&wq_lock);
    }
    if (claim != CLAIM_WAIT) {
        close_async(o, nullptr, nullptr, true);
        return;
    }
    tt_mutex_lock_plain(&o->lock);
    bool last = --o->idle_waiters == 0;
    uint64_t prev = __atomic_fetch_or(&o->state, ST_CLOSED, __ATOMIC_SEQ_CST);
    if (last) __atomic_fetch_and(&o->state, ~ST_WAITERS, __ATOMIC_SEQ_CST);
    bool idle = !st_outstanding(prev);
    tt_mutex_unlock_plain(&o->lock);
    if (last && idle) tp_retire_push(retired_owners, o);
}
/* waits for the callbacks and closes; the last registered waiter frees the object.
 * Returns true if this call closed the object (false if the callback already closed it while waiting). */
static bool close_claimed(item_owner *o, int claim, size_t *done_idx = nullptr)
{
    if (claim != CLAIM_WAIT) {
        bool first = false;
        bool ran = o->kind == 'P' && __atomic_load_n(&o->simple_ran, __ATOMIC_ACQUIRE);
        tt_nosuspend_enter();
        close_async(o, nullptr, &first);
        if (done_idx) ++*done_idx;
        tt_nosuspend_leave();
        return first && !ran;
    }
    pthread_mutex_lock(&o->lock);
    const bool idle = wait_idle_locked(o);
    tt_nosuspend_enter();
    bool last = --o->idle_waiters == 0;
    uint64_t prev = __atomic_fetch_or(&o->state, ST_CLOSED, __ATOMIC_SEQ_CST);
    if (last) __atomic_fetch_and(&o->state, ~ST_WAITERS, __ATOMIC_SEQ_CST);
    bool ran = o->kind == 'P' && __atomic_load_n(&o->simple_ran, __ATOMIC_ACQUIRE);
    if (done_idx) ++*done_idx;
    pthread_mutex_unlock(&o->lock);
    if (last && idle) o->destroy(o, false);
    tt_nosuspend_leave();
    return !(prev & ST_CLOSED) && !ran;
}
static WINAPI cleanup_group *tt_CreateThreadpoolCleanupGroup(void)
{
    tp_drain_retired();
    cleanup_group *g = new (std::nothrow) cleanup_group();
    if (!g) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    tp_reg(g, TP_KIND_GROUP);
    return g;
}
static inline void tp_spin_backoff(unsigned &spins)
{
    if (spins < 16) { __builtin_ia32_pause(); }
    else if (spins < 32) { sched_yield(); }
    else { struct timespec ts = { 0, 50000 }; nanosleep(&ts, nullptr); }
    if (spins < 32) spins++;
}
static WINAPI void tt_CloseThreadpoolCleanupGroupMembers(cleanup_group *g, BOOL cancel, void *ctx)
{
    tp_drain_retired();
    if (!tp_pin_group(g)) return;
    group_batch_state *bs = new (std::nothrow) group_batch_state{ g, {}, 0 };
    if (!bs) { group_unref(g); return; }
    (void)tt::try_vec_grow(bs->items, 16);
    tt::UnwindUndo group_undo(bs, [](void *p) {
        auto *s = (group_batch_state *)p;
        for (size_t i = s->next; i < s->items.size(); i++)
            release_claimed_async(s->items[i].o, s->items[i].claim);
        cleanup_group *grp = s->g;
        tp_retire_push(retired_batches, s);
        group_unref(grp, true);
    }, /*at_end=*/true);
    unsigned retry_spins = 0;
    for (;;) {
        tt_nosuspend_enter();
        bs->items.clear();
        bs->next = 0;
        tt_nosuspend_leave();
        bool retry = false;
        pthread_mutex_lock(&g->lock);
        while (g->members_head) {
            if (!tt::try_vec_grow(bs->items, bs->items.size() + 1)) {
                if (!bs->items.empty()) break;
                retry = true;
                break;
            }
            item_owner *o = g->members_head;
            int claim = group_claim(o);
            if (claim == CLAIM_RETRY) { retry = true; break; }
            group_list_unlink(g, o);
            o->group = nullptr;
            bs->items.push_back({ o, claim, o->cancel_cb, o->ctx });
        }
        pthread_mutex_unlock(&g->lock);
        if (bs->items.empty()) {
            if (retry) { tp_spin_backoff(retry_spins); continue; }
            break;
        }
        retry_spins = 0;
        /* Pass 1: when cancelling, drop & cancel ALL queued members before waiting on any running one */
        for (const group_batch_item &bi : bs->items) {
            item_owner *o = bi.o;
            switch (o->kind) {
            case 'W': case 'P':
                if (cancel) { owner_drop(o); cancel_queued(o); }
                break;
            case 'T': {
                tp_timer *t = (tp_timer *)((uint8_t *)o - offsetof(tp_timer, owner));
                timer_arm_sysv(&t->entry, 0, 0, false); timer_forget(&t->entry);
                owner_drop(o); cancel_queued(o);   /* also without cancel (sweep212 tpgroup.timer.queued_behind_another) */
                break;
            }
            case 'I':
                if (cancel) { owner_drop(o); cancel_queued(o); io_skip_started(o); }
                break;
            case 'A': {
                wait_state *w = (wait_state *)((uint8_t *)o - offsetof(wait_state, owner));
                wait_shutdown(w);
                if (cancel) { owner_drop(o); cancel_queued(o); }
                break;
            }
            default: break;
            }
        }
        /* Pass 2: wait for running callbacks, close/reap each member, invoke cancel callbacks */
        while (bs->next < bs->items.size()) {
            const group_batch_item bi = bs->items[bs->next];
            bool closed_by_group = close_claimed(bi.o, bi.claim, &bs->next);
            if (bi.cancel_cb && closed_by_group && tt_code_callable(bi.cancel_cb)) {   /* also without cancel (sweep212 tpgroup.*; bug: the contexts leaked) */
                tt::AppCall ac;
                ((void (WINAPI *)(void *, void *))bi.cancel_cb)(bi.obj_ctx, ctx);
            }
        }
        if (retry) tp_spin_backoff(retry_spins);
    }
    group_undo.back();
    pthread_mutex_lock(&g->lock);
    while (g->active_disassoc > self_disassoc_count(g) && !tt_process_only_exiter())
        tt_cond_wait_look(&g->disassoc_cv, &g->lock);
    pthread_mutex_unlock(&g->lock);
    tt_nosuspend_enter();
    group_undo.end();
    tp_retire_push(retired_batches, bs);
    group_unref(g, true);
    tt_nosuspend_leave();
    tp_drain_retired();
}
static WINAPI void tt_CloseThreadpoolCleanupGroup(cleanup_group *g)
{
    tp_drain_retired();
    if (!tp_unreg(g, TP_KIND_GROUP)) return;
    group_unref(g);
}

/* ------------------------------------------------------------------ ntdll's Tp* functions
 * The same objects as kernel32's (a TP_POOL from CreateThreadpool goes to TpSetPoolMaxThreads: AION 2's NCGuard finds
 * them in ntdll's export directory). Where kernel32's function is a forwarder to ntdll on Windows the export is the same
 * function (table below); the others return an NTSTATUS and never touch the last error. */

static WINAPI NTSTATUS tt_TpAllocPool(tp_pool **out, void *reserved)
{
    if (reserved) raise_invalid_parameter();
    if (!out || reserved || !tt_mem_writable(out, sizeof(*out))) return STATUS_INVALID_PARAMETER;
    keep_last_error kle;
    tp_pool *p = tt_CreateThreadpool(reserved);
    if (!p) return tt_get_last_error() == 193 /* ERROR_BAD_EXE_FORMAT */ ? (NTSTATUS)0xC000007B : STATUS_NO_MEMORY;
    if (!tt_poke_copy(out, &p, sizeof p)) { tt_CloseThreadpool(p); return STATUS_ACCESS_VIOLATION; }
    return 0;
}
static WINAPI TT_NOSP NTSTATUS tt_TpAllocWork(item_owner **out, TP_WORK_CALLBACK cb, void *ctx, const callback_env *env)
{
    if (!out || !cb || !tt_code_callable((const void *)cb) || !tt_mem_writable(out, sizeof(*out))) return STATUS_INVALID_PARAMETER;
    env_snap s; env_snapshot(env, &s);
    if (!env_snap_valid(s)) return STATUS_INVALID_PARAMETER;
    keep_last_error kle;
    item_owner *w = create_work_snap(cb, ctx, &s);
    if (!w) return STATUS_NO_MEMORY;
    if (!tt_poke_copy(out, &w, sizeof w)) { tt_CloseThreadpoolWork(w); return STATUS_ACCESS_VIOLATION; }
    return 0;
}
static WINAPI TT_NOSP NTSTATUS tt_TpAllocTimer(tp_timer **out, TP_TIMER_CALLBACK cb, void *ctx, const callback_env *env)
{
    if (!out || !cb || !tt_code_callable((const void *)cb) || !tt_mem_writable(out, sizeof(*out))) return STATUS_INVALID_PARAMETER;
    env_snap s; env_snapshot(env, &s);
    if (!env_snap_valid(s)) return STATUS_INVALID_PARAMETER;
    keep_last_error kle;
    tp_timer *t = create_timer_snap(cb, ctx, &s);
    if (!t) return STATUS_NO_MEMORY;
    if (!tt_poke_copy(out, &t, sizeof t)) { tt_CloseThreadpoolTimer(t); return STATUS_ACCESS_VIOLATION; }
    return 0;
}
static WINAPI TT_NOSP NTSTATUS tt_TpAllocWait(wait_state **out, TP_WAIT_CALLBACK cb, void *ctx, const callback_env *env)
{
    if (!out || !cb || !tt_code_callable((const void *)cb) || !tt_mem_writable(out, sizeof(*out))) return STATUS_INVALID_PARAMETER;
    env_snap s; env_snapshot(env, &s);
    if (!env_snap_valid(s)) return STATUS_INVALID_PARAMETER;
    keep_last_error kle;
    wait_state *w = create_wait_snap(cb, ctx, &s);
    if (!w) return STATUS_NO_MEMORY;
    if (!tt_poke_copy(out, &w, sizeof w)) { tt_CloseThreadpoolWait(w); return STATUS_ACCESS_VIOLATION; }
    return 0;
}
static WINAPI TT_NOSP NTSTATUS tt_TpAllocCleanupGroup(cleanup_group **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return STATUS_INVALID_PARAMETER;
    keep_last_error kle;
    cleanup_group *g = tt_CreateThreadpoolCleanupGroup();
    if (!g) return STATUS_NO_MEMORY;
    if (!tt_poke_copy(out, &g, sizeof g)) { tt_CloseThreadpoolCleanupGroup(g); return STATUS_ACCESS_VIOLATION; }
    return 0;
}
/* the file handle comes second here (CreateThreadpoolIo: first) */
static WINAPI NTSTATUS tt_TpAllocIoCompletion(tp_io **out, HANDLE h, TP_NATIVE_IO_CALLBACK cb, void *ctx, const callback_env *env)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return STATUS_INVALID_PARAMETER;
    DWORD err;
    tp_io *io = io_alloc(h, (void *)cb, true, ctx, env, &err);
    if (!io) return err == ERROR_INVALID_HANDLE ? STATUS_INVALID_HANDLE
                  : err == ERROR_NOT_ENOUGH_MEMORY ? STATUS_NO_MEMORY : STATUS_INVALID_PARAMETER;
    if (!tt_poke_copy(out, &io, sizeof io)) { tt_CloseThreadpoolIo(io); return STATUS_ACCESS_VIOLATION; }
    return 0;
}
static WINAPI TT_NOSP NTSTATUS tt_TpSimpleTryPost(TP_SIMPLE_CALLBACK cb, void *ctx, const callback_env *env)
{
    if (!cb || !tt_code_callable((const void *)cb)) return STATUS_INVALID_PARAMETER;
    env_snap s; env_snapshot(env, &s);
    if (!env_snap_valid(s)) return STATUS_INVALID_PARAMETER;
    keep_last_error kle;
    return try_submit_cb_snap(cb, ctx, &s) ? 0 : STATUS_NO_MEMORY;
}
static WINAPI NTSTATUS tt_TpCallbackMayRunLong(instance *in)
{
    tp_pool *p = tp_pin_instance_pool(in);
    if (!p) return STATUS_INVALID_PARAMETER;
    keep_last_error kle;
    BOOL ok = callback_may_run_long(in, p);
    pool_unref(p);
    return ok ? STATUS_SUCCESS : STATUS_TOO_MANY_THREADS;
}
static WINAPI NTSTATUS tt_TpSetPoolMinThreads(tp_pool *p, DWORD n)
{
    TT_TRACE("TpSetPoolMinThreads(%p, %lu)\n", (void *)p, (unsigned long)n);
    return pool_set_min(p, n);
}
static WINAPI NTSTATUS tt_TpSetPoolStackInformation(tp_pool *p, const SIZE_T *info)
{
    if (!p || !info || !tp_pin_pool(p)) return STATUS_INVALID_PARAMETER;
    SIZE_T vals[2];
    if (!tt_peek_copy(vals, info, sizeof vals)) { pool_unref(p); return STATUS_ACCESS_VIOLATION; }
    pthread_mutex_lock(&p->lock);
    p->stack_reserve = vals[0];
    p->stack_commit = vals[1];
    pthread_mutex_unlock(&p->lock);
    pool_unref(p);
    return STATUS_SUCCESS;
}
static WINAPI NTSTATUS tt_TpQueryPoolStackInformation(tp_pool *p, SIZE_T *info)
{
    if (!p || !info || !tp_pin_pool(p)) return STATUS_INVALID_PARAMETER;
    if (!tt_mem_writable(info, 2 * sizeof(SIZE_T))) { pool_unref(p); return STATUS_ACCESS_VIOLATION; }
    SIZE_T vals[2];
    pthread_mutex_lock(&p->lock);
    vals[0] = p->stack_reserve;
    vals[1] = p->stack_commit;
    pthread_mutex_unlock(&p->lock);
    pool_unref(p);
    if (!tt_poke_copy(info, vals, sizeof vals)) return STATUS_ACCESS_VIOLATION;
    return STATUS_SUCCESS;
}

#define TP_ALIAS(tp, k32) { #tp, (void *)tt_##k32 }
TT_EXPORTS("ntdll", threadpool_ntdll,
    TT_X(TpAllocPool), TT_X(TpAllocWork), TT_X(TpAllocTimer), TT_X(TpAllocWait), TT_X(TpAllocCleanupGroup),
    TT_X(TpAllocIoCompletion), TT_X(TpSimpleTryPost), TT_X(TpCallbackMayRunLong), TT_X(TpSetPoolMinThreads),
    TT_X(TpSetPoolStackInformation), TT_X(TpQueryPoolStackInformation),
    TP_ALIAS(TpReleasePool, CloseThreadpool), TP_ALIAS(TpSetPoolMaxThreads, SetThreadpoolThreadMaximum),
    TP_ALIAS(TpPostWork, SubmitThreadpoolWork), TP_ALIAS(TpWaitForWork, WaitForThreadpoolWorkCallbacks),
    TP_ALIAS(TpReleaseWork, CloseThreadpoolWork),
    TP_ALIAS(TpSetTimer, SetThreadpoolTimer), TP_ALIAS(TpSetTimerEx, SetThreadpoolTimerEx), TP_ALIAS(TpIsTimerSet, IsThreadpoolTimerSet),
    TP_ALIAS(TpWaitForTimer, WaitForThreadpoolTimerCallbacks), TP_ALIAS(TpReleaseTimer, CloseThreadpoolTimer),
    TP_ALIAS(TpSetWait, SetThreadpoolWait), TP_ALIAS(TpSetWaitEx, SetThreadpoolWaitEx),
    TP_ALIAS(TpWaitForWait, WaitForThreadpoolWaitCallbacks), TP_ALIAS(TpReleaseWait, CloseThreadpoolWait),
    TP_ALIAS(TpReleaseCleanupGroup, CloseThreadpoolCleanupGroup), TP_ALIAS(TpReleaseCleanupGroupMembers, CloseThreadpoolCleanupGroupMembers),
    TP_ALIAS(TpStartAsyncIoOperation, StartThreadpoolIo), TP_ALIAS(TpCancelAsyncIoOperation, CancelThreadpoolIo),
    TP_ALIAS(TpWaitForIoCompletion, WaitForThreadpoolIoCallbacks), TP_ALIAS(TpReleaseIoCompletion, CloseThreadpoolIo),
    TP_ALIAS(TpCallbackSetEventOnCompletion, SetEventWhenCallbackReturns),
    TP_ALIAS(TpCallbackReleaseSemaphoreOnCompletion, ReleaseSemaphoreWhenCallbackReturns),
    TP_ALIAS(TpCallbackReleaseMutexOnCompletion, ReleaseMutexWhenCallbackReturns),
    TP_ALIAS(TpCallbackLeaveCriticalSectionOnCompletion, LeaveCriticalSectionWhenCallbackReturns),
    TP_ALIAS(TpCallbackUnloadDllOnCompletion, FreeLibraryWhenCallbackReturns),
    TP_ALIAS(TpDisassociateCallback, DisassociateCurrentThreadFromCallback))

/* ------------------------------------------------------------------ legacy timer queues and registered waits */

#define WT_EXECUTEINTIMERTHREAD 0x20
/* WT_EXECUTEINTIMERTHREAD: one thread runs these callbacks of all timer queues, one after another (sweep214 queue.*; bug: the
 * flag was ignored, callbacks written without a lock ran on several threads at once) */
static tp_pool *timer_thread_pool(void)
{
    static tp_pool *cached = nullptr;
    tp_pool *d = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (__builtin_expect(d != nullptr, 1)) return d;
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, [] {
        alignas(tp_pool) static unsigned char buf[sizeof(tp_pool)];
        tp_pool *p = new (buf) tp_pool();
        p->is_default = true;   /* never freed, keeps its thread */
        p->max = 1;
        tp_reg(p, TP_KIND_POOL);
        {
            tt::ScopedLock l(pools_lock);
            if (!live_pools) live_pools = new (std::nothrow) std::vector<tp_pool *>();
            if (live_pools && tt::try_vec_grow(*live_pools, live_pools->size() + 1u)) live_pools->push_back(p);
        }
        __atomic_store_n(&cached, p, __ATOMIC_RELEASE);
    });
    return __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
}

typedef void (WINAPI *WAITORTIMER)(void *, BOOLEAN);
/* a timer queue: its timers, so DeleteTimerQueueEx deletes them (bug: they kept firing, with contexts
 * the program had freed); NULL is the default queue */
struct timer_queue {
    alignas(8) uint64_t magic = 0;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    struct legacy_timer *timers_head = nullptr, *timers_tail = nullptr;
    size_t timers_count = 0;
    bool deleting = false;
    HANDLE done = nullptr;   /* DeleteTimerQueueEx's event: set when the last timer is gone */
    struct legacy_timer *keep = nullptr;   /* a blocking DeleteTimerQueueEx from this timer's callback: */
    HANDLE others_done = nullptr;          /* set when only keep is left */
    int refs = 1;                          /* owning refcount (pinned under tp_reg_lock) */
    timer_queue *next_retired = nullptr;
};
/* deleted (q->lock): claimed by a delete; only the claimer closes it (review 246 M1: DeleteTimerQueueEx closed a timer a
 * DeleteTimerQueueTimer had closed already, freed meanwhile: a use-after-free, or a double free) */
struct legacy_timer {
    alignas(8) uint64_t magic;
    tp_timer *tp;
    WAITORTIMER cb;
    void *ctx;
    timer_queue *q;
    bool deleted;
    uint8_t one_shot;
    ULONG flags;
    int refs;
    legacy_timer *q_prev = nullptr, *q_next = nullptr;
    bool in_q_list = false;
    legacy_timer *next_retired = nullptr;
};
static inline void tq_list_push_back(timer_queue *q, legacy_timer *l)
{
    l->q_prev = q->timers_tail;
    l->q_next = nullptr;
    if (q->timers_tail) q->timers_tail->q_next = l;
    else q->timers_head = l;
    q->timers_tail = l;
    l->in_q_list = true;
    q->timers_count++;
}
static inline void tq_list_unlink(timer_queue *q, legacy_timer *l)
{
    if (!l->in_q_list) return;
    if (l->q_prev) l->q_prev->q_next = l->q_next;
    else q->timers_head = l->q_next;
    if (l->q_next) l->q_next->q_prev = l->q_prev;
    else q->timers_tail = l->q_prev;
    l->q_prev = l->q_next = nullptr;
    l->in_q_list = false;
    q->timers_count--;
}
static timer_queue default_queue;
static inline bool tp_try_ref(int *refs)
{
    int cur = __atomic_load_n(refs, __ATOMIC_ACQUIRE);
    while (cur > 0) {
        if (__atomic_compare_exchange_n(refs, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return true;
    }
    return false;
}
static inline void tq_ref(timer_queue *q) { if (q && q != &default_queue) __atomic_add_fetch(&q->refs, 1, __ATOMIC_ACQ_REL); }
static inline void tq_unref(timer_queue *q, bool plain = false)
{
    if (q && q != &default_queue && __atomic_sub_fetch(&q->refs, 1, __ATOMIC_ACQ_REL) == 0)
        tp_retire_pin_free(retired_free_tqueues, q, plain);
}
static inline void lt_ref(legacy_timer *l) { __atomic_add_fetch(&l->refs, 1, __ATOMIC_ACQ_REL); }
static inline void lt_unref(legacy_timer *l, bool plain = false)
{
    if (__atomic_sub_fetch(&l->refs, 1, __ATOMIC_ACQ_REL) == 0)
        tp_retire_pin_free(retired_free_ltimers, l, plain);
}
static timer_queue *tp_pin_tqueue(HANDLE queue)
{
    if (!tp_valid_ms(queue, TP_KIND_TQUEUE)) return nullptr;
    int s = tp_pin_enter_ms();
    timer_queue *q = nullptr;
    if (tp_valid_ms(queue, TP_KIND_TQUEUE)) {
        timer_queue *cand = (timer_queue *)queue;
        if (cand == &default_queue || tp_try_ref(&cand->refs)) q = cand;
    }
    tp_pin_leave_ms(s);
    return q;
}
static legacy_timer *tp_pin_ltimer(HANDLE timer, timer_queue **q_out, tp_timer **tp_out)
{
    if (!tp_valid_ms(timer, TP_KIND_LTIMER)) return nullptr;
    int s = tp_pin_enter_ms();
    legacy_timer *l_res = nullptr;
    timer_queue *q_pinned = nullptr;
    tp_timer *tp_pinned = nullptr;
    bool ok = false;
    if (tp_valid_ms(timer, TP_KIND_LTIMER)) {
        legacy_timer *cand = (legacy_timer *)timer;
        if (tp_try_ref(&cand->refs)) {
            l_res = cand;
            ok = true;
            if (q_out) {
                timer_queue *qc = cand->q;
                if (qc == &default_queue || tp_try_ref(&qc->refs)) q_pinned = qc;
                else ok = false;
            }
            if (ok && tp_out) {
                tp_timer *tc = cand->tp;
                if (tp_try_ref(&tc->owner.refs)) tp_pinned = tc;
                else ok = false;
            }
        }
    }
    tp_pin_leave_ms(s);
    if (!ok) {
        if (tp_pinned) owner_unref(&tp_pinned->owner);
        if (q_pinned) tq_unref(q_pinned);
        if (l_res) lt_unref(l_res);
        return nullptr;
    }
    if (q_out) *q_out = q_pinned;
    if (tp_out) *tp_out = tp_pinned;
    return l_res;
}
static bool legacy_claim(legacy_timer *l)
{
    pthread_mutex_lock(&l->q->lock); bool first = !l->deleted; l->deleted = true; pthread_mutex_unlock(&l->q->lock);
    return first;
}
static void WINAPI legacy_timer_cb(instance *in, void *ctx, tp_timer *t)
{
    (void)t; legacy_timer *l = (legacy_timer *)ctx;
    uint8_t expect = 1;
    __atomic_compare_exchange_n(&l->one_shot, &expect, (uint8_t)2, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    if (l->flags & WT_EXECUTELONGFUNCTION) tt_CallbackMayRunLong(in);
    if (l->cb) l->cb(l->ctx, TRUE);
}
/* the timer's pool object is gone: out of its queue; a queue being deleted goes with its last timer */
static void legacy_timer_free(void *p, bool plain)
{
    legacy_timer *l = (legacy_timer *)p;
    tp_unreg(l, TP_KIND_LTIMER, plain);
    timer_queue *q = l->q;
    if (plain) tt_mutex_lock_plain(&q->lock); else pthread_mutex_lock(&q->lock);
    tq_list_unlink(q, l);
    bool last = q->deleting && q->timers_count == 0;
    HANDLE done = q->done;
    HANDLE od = q->others_done && q->timers_count == 1 && q->timers_head == q->keep ? q->others_done : nullptr;
    if (od) q->others_done = nullptr;
    if (plain) tt_mutex_unlock_plain(&q->lock); else pthread_mutex_unlock(&q->lock);
    lt_unref(l, plain);
    tp_signal_event(od);
    if (!last) return;
    tp_unreg(q, TP_KIND_TQUEUE, plain);
    tq_unref(q, plain);
    tp_signal_event(done);
}
static WINAPI HANDLE tt_CreateTimerQueue(void)
{
    timer_queue *q = new (std::nothrow) timer_queue();
    if (!q) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    tp_reg(q, TP_KIND_TQUEUE);
    return (HANDLE)q;
}
static WINAPI __attribute__((noinline)) BOOL create_timer_queue_timer_ms(HANDLE *out, HANDLE queue, WAITORTIMER cb, void *ctx, DWORD due, DWORD period, ULONG flags)
{
    timer_queue *q = queue ? tp_pin_tqueue(queue) : &default_queue;
    if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    legacy_timer *l = new (std::nothrow) legacy_timer{ 0, nullptr, cb, ctx, q, false, (uint8_t)(period == 0 ? 1 : 0), flags, 1 };
    if (!l) { tq_unref(q); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    env_snap s = {};
    l->tp = create_timer_sysv(legacy_timer_cb, l, &s);
    if (!l->tp) { delete l; tq_unref(q); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (flags & WT_EXECUTEINTIMERTHREAD) l->tp->owner.pool = timer_thread_pool();
    pthread_mutex_lock(&q->lock);
    if (q->deleting) {   /* a queue being deleted takes no timer (it would never go) */
        pthread_mutex_unlock(&q->lock);
        close_async(&l->tp->owner); delete l; tq_unref(q);
        tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE;
    }
    l->tp->owner.legacy = l; l->tp->owner.free_legacy = legacy_timer_free; l->tp->owner.ctx_unasked = flags & ~0x8u /* WT_EXECUTEONLYONCE */;
    tq_list_push_back(q, l);
    tp_reg(l, TP_KIND_LTIMER);
    /* the handle first: a due time of 0 runs the callback at once, and one that deletes its timer through the
     * caller's variable must find it there (bug: it read the previous timer's freed handle, a use-after-free).
     * memcpy: the caller's HANDLE may sit unaligned in a packed struct. Armed under q->lock (order q->lock ->
     * t_lock, never the reverse): a DeleteTimerQueueEx in between would free l before the arm */
    HANDLE h = (HANDLE)l;
    if (!tt_poke_copy(out, &h, sizeof h)) {
        tp_unreg(l, TP_KIND_LTIMER);
        tq_list_unlink(q, l);
        l->tp->owner.legacy = nullptr;
        l->tp->owner.free_legacy = nullptr;
        pthread_mutex_unlock(&q->lock);
        close_async(&l->tp->owner); lt_unref(l); tq_unref(q);
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    int64_t rel = -(int64_t)due * 10000;
    int64_t ft;
    int64_t ns = due_from_filetime(&rel, &ft);
    timer_arm_sysv(&l->tp->entry, ns, period, true, ft);
    pthread_mutex_unlock(&q->lock);
    tq_unref(q);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_CreateTimerQueueTimer(HANDLE *out, HANDLE queue, WAITORTIMER cb, void *ctx, DWORD due, DWORD period, ULONG flags)
{
    if (!out || (cb && !tt_code_callable((const void *)cb)) || !tt_mem_writable(out, sizeof(HANDLE))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return create_timer_queue_timer_ms(out, queue, cb, ctx, due, period, flags);
}
static WINAPI BOOL tt_ChangeTimerQueueTimer(HANDLE queue, HANDLE timer, ULONG due, ULONG period)
{
    (void)queue;
    if (!timer) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    timer_queue *q = nullptr;
    tp_timer *t = nullptr;
    legacy_timer *l = tp_pin_ltimer(timer, &q, &t);
    if (!l) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    uint8_t cur = __atomic_load_n(&l->one_shot, __ATOMIC_ACQUIRE);
    uint8_t next = (uint8_t)(period == 0 ? 1 : 0);
    while (cur != 2 && !__atomic_compare_exchange_n(&l->one_shot, &cur, next, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    if (cur != 2) {
        int64_t rel = -(int64_t)due * 10000;
        int64_t ft;
        int64_t ns = due_from_filetime(&rel, &ft);
        timer_arm_sysv(&t->entry, ns, period, true, ft);
    }
    owner_unref(&t->owner);
    tq_unref(q);
    lt_unref(l);
    return TRUE;
}
/* completion INVALID_HANDLE_VALUE: wait for a running callback, TRUE. Otherwise asynchronous, as on
 * Windows (bug: it blocked until a running callback returned, from any thread): TRUE when the timer
 * is gone at once, else FALSE with ERROR_IO_PENDING and the timer goes (and the event is set) when
 * its callback returns. claimed: the caller claimed l (DeleteTimerQueueEx), else it is claimed here; a timer another
 * delete claimed fails with ERROR_INVALID_HANDLE (a deleted handle) */
static BOOL delete_timer(legacy_timer *l, HANDLE completion, bool claimed)
{
    tp_timer *t = l->tp;
    item_owner *o = &t->owner;
    bool own = is_self_owner(o), in_timer_thread = l->flags & WT_EXECUTEINTIMERTHREAD;   /* (one callback at a time) */
    if (completion == (HANDLE)(LONG_PTR)-1 && own) {
        /* the blocking form from the timer's own callback (review 242 M1, as UnregisterWaitEx): nothing of it may run
         * after this returns (bug: FALSE with ERROR_IO_PENDING while a periodic timer's other callbacks still ran or
         * were queued, and the caller freed their context). Disarmed under t_lock first, so no new fire is queued;
         * queued ones are dropped; callbacks running on other threads are waited for (running == 1 is only this
         * one, so it never waits for itself). A second blocking delete racing from another callback of it does not
         * wait (both would wait for each other): it fails as the handle is going. Claimed by another delete (an
         * asynchronous one, which closes it): still waited for, but not closed again (this callback keeps l alive). */
        bool mine = claimed || legacy_claim(l);
        timer_arm_sysv(&t->entry, 0, 0, false);
        timer_forget(&t->entry);
        tt::UnwindUndo wait_undo(nullptr, idle_waiter_at_end, /*at_end=*/true);
        pthread_mutex_lock(&o->lock);
        if (!in_timer_thread && (__atomic_load_n(&o->state, __ATOMIC_ACQUIRE) & ST_DROP)) { pthread_mutex_unlock(&o->lock); tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        {
            tt::NoStop ns;
            o->idle_waiters++;
            wait_undo.held(o);
        }
        __atomic_fetch_or(&o->state, ST_DROP | ST_WAITERS, __ATOMIC_SEQ_CST);
        while (st_running(__atomic_load_n(&o->state, __ATOMIC_SEQ_CST)) > 1 && !tt_process_only_exiter())
            tt_cond_wait_look(&o->idle, &o->lock);
        {
            tt::NoStop ns;
            if (--o->idle_waiters == 0) __atomic_fetch_and(&o->state, ~ST_WAITERS, __ATOMIC_SEQ_CST);
            wait_undo.end();
        }
        pthread_mutex_unlock(&o->lock);
        cancel_queued(o);
        if (mine) close_async(o);   /* freed when this callback returns: may free l and t then */
        return TRUE;
    }
    if (!claimed && !legacy_claim(l)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (in_timer_thread) {   /* its queued callback goes: a callback that deletes another timer of its thread would wait for ever */
        timer_arm_sysv(&t->entry, 0, 0, false);
        timer_forget(&t->entry);
        owner_drop(o);
        cancel_queued(o);
    }
    if (completion == (HANDLE)(LONG_PTR)-1) {
        timer_arm_sysv(&t->entry, 0, 0, false);
        timer_forget(&t->entry);
        close_wait(o);
        return TRUE;
    }
    o->done_event = completion;
    /* Disarm first under t_lock (close_timer_async), then sample idle atomically under o->lock via close_async
     * so a timer firing between sampling and disarming can never cause a premature TRUE return. */
    if (!close_timer_async(t, nullptr)) { tt_set_last_error(997 /* ERROR_IO_PENDING */); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_DeleteTimerQueueTimer(HANDLE queue, HANDLE timer, HANDLE completion)
{
    (void)queue;
    timer_queue *q = nullptr;
    tp_timer *t = nullptr;
    legacy_timer *l = tp_pin_ltimer(timer, &q, &t);
    if (!l) { tt_set_last_error(timer ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER); return FALSE; }
    BOOL r = delete_timer(l, completion, false);
    owner_unref(&t->owner);
    tq_unref(q);
    lt_unref(l);
    return r;
}
/* deletes the queue's timers; INVALID_HANDLE_VALUE waits for their callbacks. Otherwise TRUE when all
 * are gone at once, else FALSE with ERROR_IO_PENDING (the event is set when the last one goes) */
struct tq_wait_retire {
    timer_queue *q;
    HANDLE ev;
    tt_object *ev_obj;
    tq_wait_retire *next_retired = nullptr;
};
static tq_wait_retire *retired_tq_waits = nullptr;
static void tq_drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&retired_tq_waits, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_tp_pool_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, [](void *arg) {
        auto *l = static_cast<tq_wait_retire *>(arg);
        if (!l) return;
        while (l) {
            auto *n = l->next_retired;
            l->next_retired = nullptr;
            tp_retire_push(retired_tq_waits, l);
            l = n;
        }
        tt_retire_drain_mark(&g_tp_pool_drain_hook);
    }, /*at_end=*/true);
    tq_wait_retire *r = nullptr;
    {
        tt::NoStop ns;
        r = __atomic_exchange_n(&retired_tq_waits, (tq_wait_retire *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(r);
    }
    while (r) {
        tq_wait_retire *cur = r;
        if (HANDLE ev = cur->ev) {
            tt_object *ev_obj = cur->ev_obj;
            cur->ev = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_handle_close_if(ev, ev_obj);
        }
        if (tt_object *ev_obj = cur->ev_obj) {
            cur->ev_obj = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_object_release(ev_obj);
        }
        if (timer_queue *q = cur->q) {
            cur->q = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tq_unref(q);
        }
        {
            tt::NoStop ns;
            r = cur->next_retired;
            cur->next_retired = nullptr;
            repush.held(r);
        }
        delete cur;
    }
    repush.end();
}
static void tq_wait_undo(void *p)
{
    auto *r = (tq_wait_retire *)p;
    if (!r) return;
    if (r->ev) {
        tt::PlainLock l(r->q->lock);
        if (r->q->done == r->ev) r->q->done = nullptr;
        if (r->q->others_done == r->ev) r->q->others_done = nullptr;
    }
    tp_retire_push(retired_tq_waits, r);
}
static WINAPI BOOL tt_DeleteTimerQueueEx(HANDLE queue, HANDLE completion)
{
    tp_drain_retired();
    tt_retire_obj_drain();
    timer_queue *q = tp_pin_tqueue(queue);
    if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    bool wait = completion == (HANDLE)(LONG_PTR)-1;
    auto wmo = (WaitMulti_fn)K32_FN("WaitForMultipleObjects");
    DWORD err = tt_get_last_error();   /* (a success leaves it: CreateEventW and the timers' deletes set it) */
    tt::UnwindUndo tq_undo(nullptr, tq_wait_undo, /*at_end=*/true);
    HANDLE ev = nullptr;
    tq_wait_retire *tr = nullptr;
    tt::Ref ev_pin;
    if (wait) {
        ev = ((CreateEventW_fn)K32_FN("CreateEventW"))(nullptr, TRUE, FALSE, nullptr);
        if (!ev) { tq_unref(q); return FALSE; }   /* (CreateEventW's error; review 246 L3: TRUE without waiting) */
        ev_pin = tt::handle(ev, TT_OBJ_EVENT);
        tr = new (std::nothrow) tq_wait_retire{ q, ev, nullptr, nullptr };
        if (tr) {
            tt::NoSuspend ns;
            tr->ev_obj = ev_pin.release();
            tq_undo.held(tr);
        }
    }
    pthread_mutex_lock(&q->lock);
    /* blocking, from the callback of one of its timers (review 242 M1): this timer cannot go before its callback
     * returns, so the call waits for the others only and deletes this one as its own blocking delete does; the queue
     * goes when the callback returns (bug: it waited for the queue's last timer, its own: a hang) */
    legacy_timer *self = nullptr;
    if (wait) { for (legacy_timer *l = q->timers_head; l; l = l->q_next) if (is_self_owner(&l->tp->owner)) self = l; }
    bool self_dropping = false;   /* another callback of self is in its blocking self-delete, waiting for this one */
    if (self && !(self->flags & WT_EXECUTEINTIMERTHREAD)) self_dropping = (__atomic_load_n(&self->tp->owner.state, __ATOMIC_ACQUIRE) & ST_DROP) != 0;
    /* a queue being deleted already (a second DeleteTimerQueueEx; review 246 L2: it replaced the first one's event,
     * which then waited for ever), or self's other callback waits for this one (review 246 L1): fails at once */
    size_t ts_n = 0;
    if (!q->deleting && !self_dropping) {
        for (legacy_timer *l = q->timers_head; l; l = l->q_next)
            if (l != self && !l->deleted) ts_n++;
    }
    std::vector<legacy_timer *> ts;
    const bool ts_oom = !q->deleting && !self_dropping && ts_n && !tt::try_vec_grow(ts, ts_n);
    if (q->deleting || self_dropping || ts_oom) {
        pthread_mutex_unlock(&q->lock);
        if (tr) {
            tt_object *ev_obj = nullptr;
            {
                tt::NoSuspend ns;
                tq_undo.end();
                ev_obj = tr->ev_obj;
            }
            delete tr;
            if (ev) tt_handle_close_if(ev, ev_obj);
            if (ev_obj) tt_object_release(ev_obj);
            tq_unref(q);
        } else {
            if (ev) tt_handle_close_if(ev, ev_pin.get());
            ev_pin = tt::Ref();
            tq_unref(q);
        }
        tt_set_last_error(ts_oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_HANDLE); return FALSE;
    }
    /* the timers this call deletes: those no DeleteTimerQueueTimer claimed (review 246 M1); the others are already
     * going and only waited for (they stay in q->timers until freed) */
    for (legacy_timer *l = q->timers_head; l; l = l->q_next) if (l != self && !l->deleted) { l->deleted = true; ts.push_back(l); }
    size_t live = q->timers_count;
    bool going = live > ts.size() + (self ? 1 : 0);   /* claimed by others, not gone yet */
    q->deleting = true; q->done = wait ? (self ? nullptr : ev) : completion;
    if (self) { q->keep = self; q->others_done = live > 1 ? ev : nullptr; }
    pthread_mutex_unlock(&q->lock);
    if (!live) {
        tp_unreg(q, TP_KIND_TQUEUE);
        tq_unref(q);   /* live ref */
        if (tr) {
            tt_object *ev_obj = nullptr;
            {
                tt::NoSuspend ns;
                tq_undo.end();
                ev_obj = tr->ev_obj;
            }
            delete tr;
            if (ev) tt_handle_close_if(ev, ev_obj);
            if (ev_obj) tt_object_release(ev_obj);
            tq_unref(q);   /* our pin ref */
        } else {
            tq_unref(q);   /* our pin ref */
            if (wait) {
                if (ev) tt_handle_close_if(ev, ev_pin.get());
                ev_pin = tt::Ref();
            } else if (completion) { auto se = (Handle_fn)K32_FN("SetEvent"); se(completion); }
        }
        tt_set_last_error(err);
        return TRUE;
    }
    if (wait) {
        bool others = !self || live > 1;
        for (legacy_timer *l : ts) delete_timer(l, nullptr, true);   /* (the last one drops q's live ref, without self) */
        if (others) wmo(1, &ev, FALSE, INFINITE);   /* the last one gone (self: all but this one) */
        if (tr) {
            HANDLE ev_close = nullptr;
            tt_object *ev_obj = nullptr;
            {
                tt::NoSuspend ns;
                ev_close = tr->ev;
                ev_obj = tr->ev_obj;
                tr->ev = nullptr;
                tr->ev_obj = nullptr;
            }
            if (ev_close) tt_handle_close_if(ev_close, ev_obj);
            if (ev_obj) tt_object_release(ev_obj);
        } else {
            if (ev) tt_handle_close_if(ev, ev_pin.get());
            ev_pin = tt::Ref();
        }
        /* self: q and self go when this callback returns. FALSE: another callback of it began its own blocking
         * delete meanwhile and waits for this one, so something of it can still run (review 246 L1) */
        if (self && !delete_timer(self, completion, false)) {
            {
                tt::NoSuspend ns;
                tq_undo.end();
            }
            delete tr;
            tq_unref(q);
            return FALSE;
        }
        {
            tt::NoSuspend ns;
            tq_undo.end();
        }
        delete tr;
        tq_unref(q);
        tt_set_last_error(err);
        return TRUE;
    }
    bool pending = going;
    for (legacy_timer *l : ts) if (!delete_timer(l, nullptr, true)) pending = true;
    tq_unref(q);
    if (pending) { tt_set_last_error(997 /* ERROR_IO_PENDING */); return FALSE; }
    tt_set_last_error(err);
    return TRUE;
}
static WINAPI BOOL tt_DeleteTimerQueue(HANDLE queue) { return tt_DeleteTimerQueueEx(queue, nullptr); }

/* a registered wait: its waiter re-arms it when it fires unless WT_EXECUTEONLYONCE (bug, audit2 10.7: the callback
 * re-armed it, racing with UnregisterWait), so as on Windows a new signal can queue a callback while one runs */
struct legacy_wait { alignas(8) uint64_t magic; wait_state *w; WAITORTIMER cb; void *ctx; legacy_wait *next_retired = nullptr; };
template <class T, T **Head>
static void tp_repush_pin_free_list(void *p)
{
    auto *rem = static_cast<T *>(p);
    if (!rem) return;
    int32_t n = 0;
    T *tail = rem;
    for (;;) {
        n++;
        if (!tail->next_retired) break;
        tail = tail->next_retired;
    }
    T *h = __atomic_load_n(Head, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(Head, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    __atomic_fetch_add(&g_tp_pin_free_count, n, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_tp_pool_drain_hook);
}

static void tp_drain_pin_free(bool force)
{
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending, 0)) return;
    int32_t cnt = __atomic_load_n(&g_tp_pin_free_count, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cnt <= 0 || (!force && cnt < TP_PIN_FREE_BATCH), 1)) return;
    tt::UnwindUndo u_pools(nullptr, tp_repush_pin_free_list<tp_pool, &retired_pools>, /*at_end=*/true);
    tt::UnwindUndo u_owners(nullptr, tp_repush_pin_free_list<item_owner, &retired_free_owners>, /*at_end=*/true);
    tt::UnwindUndo u_groups(nullptr, tp_repush_pin_free_list<cleanup_group, &retired_free_groups>, /*at_end=*/true);
    tt::UnwindUndo u_tqueues(nullptr, tp_repush_pin_free_list<timer_queue, &retired_free_tqueues>, /*at_end=*/true);
    tt::UnwindUndo u_ltimers(nullptr, tp_repush_pin_free_list<legacy_timer, &retired_free_ltimers>, /*at_end=*/true);
    tt::UnwindUndo u_lwaits(nullptr, tp_repush_pin_free_list<legacy_wait, &retired_free_lwaits>, /*at_end=*/true);
    tp_pool *pools = nullptr;
    item_owner *owners = nullptr;
    cleanup_group *groups = nullptr;
    timer_queue *tqueues = nullptr;
    legacy_timer *ltimers = nullptr;
    legacy_wait *lwaits = nullptr;
    int32_t popped = 0;
    {
        tt::NoStop ns;
        pools   = __atomic_exchange_n(&retired_pools, (tp_pool *)nullptr, __ATOMIC_ACQ_REL);
        u_pools.held(pools);
        owners  = __atomic_exchange_n(&retired_free_owners, (item_owner *)nullptr, __ATOMIC_ACQ_REL);
        u_owners.held(owners);
        groups  = __atomic_exchange_n(&retired_free_groups, (cleanup_group *)nullptr, __ATOMIC_ACQ_REL);
        u_groups.held(groups);
        tqueues = __atomic_exchange_n(&retired_free_tqueues, (timer_queue *)nullptr, __ATOMIC_ACQ_REL);
        u_tqueues.held(tqueues);
        ltimers = __atomic_exchange_n(&retired_free_ltimers, (legacy_timer *)nullptr, __ATOMIC_ACQ_REL);
        u_ltimers.held(ltimers);
        lwaits  = __atomic_exchange_n(&retired_free_lwaits, (legacy_wait *)nullptr, __ATOMIC_ACQ_REL);
        u_lwaits.held(lwaits);
        for (auto *x = pools; x; x = x->next_retired) popped++;
        for (auto *x = owners; x; x = x->next_retired) popped++;
        for (auto *x = groups; x; x = x->next_retired) popped++;
        for (auto *x = tqueues; x; x = x->next_retired) popped++;
        for (auto *x = ltimers; x; x = x->next_retired) popped++;
        for (auto *x = lwaits; x; x = x->next_retired) popped++;
        if (popped) __atomic_fetch_sub(&g_tp_pin_free_count, popped, __ATOMIC_ACQ_REL);
    }
    if (!popped) {
        u_lwaits.end(); u_ltimers.end(); u_tqueues.end(); u_groups.end(); u_owners.end(); u_pools.end();
        return;
    }
    tp_pin_drain(false);
    if (pools) {
        pthread_mutex_lock(&pools_lock);
        if (live_pools) {
            for (tp_pool *p = pools; p; p = p->next_retired) {
                for (auto it = live_pools->begin(); it != live_pools->end(); ++it)
                    if (*it == p) { live_pools->erase(it); break; }
            }
        }
        pthread_mutex_unlock(&pools_lock);
    }
    while (pools) {
        tt::NoStop ns;
        tp_pool *p = pools; pools = p->next_retired; p->next_retired = nullptr;
        u_pools.held(pools);
        pthread_mutex_destroy(&p->lock);
        delete p;
    }
    u_pools.end();
    while (owners) {
        tt::NoStop ns;
        item_owner *o = owners; owners = o->next_retired; o->next_retired = nullptr;
        u_owners.held(owners);
        o->free_mem(o);
    }
    u_owners.end();
    while (groups) {
        tt::NoStop ns;
        cleanup_group *g = groups; groups = g->next_retired; g->next_retired = nullptr;
        u_groups.held(groups);
        pthread_cond_destroy(&g->disassoc_cv);
        pthread_mutex_destroy(&g->lock);
        delete g;
    }
    u_groups.end();
    while (tqueues) {
        tt::NoStop ns;
        timer_queue *q = tqueues; tqueues = q->next_retired; q->next_retired = nullptr;
        u_tqueues.held(tqueues);
        pthread_mutex_destroy(&q->lock);
        delete q;
    }
    u_tqueues.end();
    while (ltimers) {
        tt::NoStop ns;
        legacy_timer *l = ltimers; ltimers = l->next_retired; l->next_retired = nullptr;
        u_ltimers.held(ltimers);
        delete l;
    }
    u_ltimers.end();
    while (lwaits) {
        tt::NoStop ns;
        legacy_wait *l = lwaits; lwaits = l->next_retired; l->next_retired = nullptr;
        u_lwaits.held(lwaits);
        delete l;
    }
    u_lwaits.end();
}
static_assert(offsetof(tp_pool, magic) == 0, "tp_pool magic at offset 0");
static_assert(offsetof(item_owner, magic) == 0, "item_owner magic at offset 0");
static_assert(offsetof(tp_timer, owner) == 0, "tp_timer owner at offset 0");
static_assert(offsetof(wait_state, owner) == 0, "wait_state owner at offset 0");
static_assert(offsetof(tp_io, owner) == 0, "tp_io owner at offset 0");
static_assert(offsetof(cleanup_group, magic) == 0, "cleanup_group magic at offset 0");
static_assert(offsetof(timer_queue, magic) == 0, "timer_queue magic at offset 0");
static_assert(offsetof(legacy_timer, magic) == 0, "legacy_timer magic at offset 0");
static_assert(offsetof(legacy_wait, magic) == 0, "legacy_wait magic at offset 0");
static void WINAPI legacy_wait_cb(instance *in, void *ctx, wait_state *w, DWORD result)
{
    (void)in; (void)w;
    legacy_wait *l = (legacy_wait *)ctx;
    l->cb(l->ctx, result == 0x102 /* WAIT_TIMEOUT: TimerOrWaitFired */);
}
static BOOL register_wait(HANDLE *out, HANDLE h, WAITORTIMER cb, void *ctx, ULONG ms, ULONG flags)
{
    if (!out || !cb || !tt_code_callable((const void *)cb) || !h || h == (HANDLE)(LONG_PTR)-1 || h == (HANDLE)(LONG_PTR)-2 /* GetCurrentThread() */ || !tt_mem_writable(out, sizeof(HANDLE))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    legacy_wait *l = new (std::nothrow) legacy_wait{ 0, nullptr, cb, ctx };
    if (!l) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    env_snap s = {};
    l->w = create_wait_sysv(legacy_wait_cb, l, &s);
    if (!l->w) { delete l; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    l->w->owner.legacy = l; l->w->owner.free_legacy = [](void *p, bool plain) { tp_unreg(p, TP_KIND_LWAIT, plain); tp_retire_pin_free(retired_free_lwaits, (legacy_wait *)p, plain); };
    l->w->owner.ctx_unasked = flags & ~0x8u;
    l->w->repeat = !(flags & 0x8 /* WT_EXECUTEONLYONCE */); l->w->repeat_ms = ms;   /* before it is armed: no lock */
    l->w->in_waiter = flags & 0x4 /* WT_EXECUTEINWAITTHREAD */;
    tp_reg(l, TP_KIND_LWAIT);
    HANDLE hl = (HANDLE)l;   /* before the arm: a signalled object runs the callback at once (as CreateTimerQueueTimer) */
    if (!tt_poke_copy(out, &hl, sizeof hl)) {
        tp_unreg(l, TP_KIND_LWAIT);
        l->w->owner.legacy = nullptr;
        l->w->owner.free_legacy = nullptr;
        close_async(&l->w->owner);
        tp_retire_pin_free(retired_free_lwaits, l, false);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    int64_t rel = -(int64_t)ms * 10000;
    if (wait_arm_sysv(l->w, h, ms != 0xFFFFFFFF, rel) == WAIT_REFUSED)   /* (*out stays a wait that never fires) */
        raise_status((NTSTATUS)0xC000070A /* STATUS_THREADPOOL_HANDLE_EXCEPTION */);
    return TRUE;
}
static WINAPI BOOL tt_RegisterWaitForSingleObject(HANDLE *out, HANDLE h, WAITORTIMER cb, void *ctx, ULONG ms, ULONG flags)
{
    extern HANDLE tt_std_translate(HANDLE h);   /* sync.cpp */
    if (register_wait(out, tt_std_translate(h), cb, ctx, ms, flags)) return TRUE;   /* (STD_INPUT_HANDLE etc.: kernel32 only, not RtlRegisterWait) */
    if (out) { HANDLE none = nullptr; (void)tt_poke_copy(out, &none, sizeof none); }   /* (RtlRegisterWait leaves it: sweep193 tpwait.*) */
    return FALSE;
}
/* completion INVALID_HANDLE_VALUE: waits for a running callback. Otherwise asynchronous, as on Windows
 * (bug: it blocked until a running callback returned): FALSE with ERROR_IO_PENDING while a callback of
 * another thread is outstanding, the wait goes (and the event is set) when it returns. From its own
 * callback it succeeds. */
static WINAPI BOOL tt_UnregisterWaitEx(HANDLE wait, HANDLE completion)
{
    if (!tp_unreg(wait, TP_KIND_LWAIT)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    legacy_wait *l = (legacy_wait *)wait;
    wait_state *w = l->w;
    bool self = is_self_owner(&w->owner);
    /* from a callback a waiter runs, of a WT_EXECUTEINWAITTHREAD wait: its fires this waiter has queued cannot run
     * before the call returns, so they are dropped (as its own are) rather than waited for (a deadlock) */
    bool waiter_peer = !self && tp_in_waiter.get() && w->in_waiter;
    if (completion == (HANDLE)(LONG_PTR)-1 && !self && !waiter_peer) {
        wait_shutdown(w);
        close_wait(&w->owner);
        return TRUE;
    }
    if (completion == (HANDLE)(LONG_PTR)-1) {
        /* the blocking form from its own callback: a fire queued meanwhile (a repeating wait re-arms while its callback
         * runs) is dropped, it must not run after the unregister anyway, and the call succeeds (review 235 L2: FALSE
         * with ERROR_IO_PENDING, which callers of the blocking form take as a failure). It cannot wait for itself. */
        item_owner *o = &w->owner;
        wait_shutdown(w);
        /* review 242 M1: nothing of it may run after this returns. Fires queued, or counted by the waiter and not yet
         * submitted, are dropped (drop); callbacks already running on other threads (a repeating wait re-arms while
         * its callback runs) are waited for: running == 1 is only this one. They run on other threads, so this never
         * waits for itself. A second unregister racing from another callback of it does not wait (both would wait
         * for each other): it fails as the handle is going. */
        tt::UnwindUndo wait_undo(nullptr, idle_waiter_at_end, /*at_end=*/true);
        pthread_mutex_lock(&o->lock);
        if (__atomic_load_n(&o->state, __ATOMIC_ACQUIRE) & ST_DROP) { pthread_mutex_unlock(&o->lock); tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        {
            tt::NoStop ns;
            o->idle_waiters++;
            wait_undo.held(o);
        }
        __atomic_fetch_or(&o->state, ST_DROP | ST_WAITERS, __ATOMIC_SEQ_CST);
        while (st_running(__atomic_load_n(&o->state, __ATOMIC_SEQ_CST)) > (self ? 1 : 0) && !tt_process_only_exiter())
            tt_cond_wait_look(&o->idle, &o->lock);
        {
            tt::NoStop ns;
            if (--o->idle_waiters == 0) __atomic_fetch_and(&o->state, ~ST_WAITERS, __ATOMIC_SEQ_CST);
            wait_undo.end();
        }
        pthread_mutex_unlock(&o->lock);
        cancel_queued(o);
        close_async(o);   /* may free l and w */
        return TRUE;
    }
    if (completion != (HANDLE)(LONG_PTR)-1) w->owner.done_event = completion;
    int others = 0;
    close_wait_async(w, &others);   /* may free l and w */
    if (others > 0) { tt_set_last_error(997 /* ERROR_IO_PENDING */); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_UnregisterWait(HANDLE wait) { return tt_UnregisterWaitEx(wait, nullptr); }

static NTSTATUS tp_win32_to_nt(BOOL ok, DWORD saved_err)
{
    DWORD e = tt_get_last_error();
    tt_set_last_error(saved_err);
    if (ok) return STATUS_SUCCESS;
    if (e == 997 /* ERROR_IO_PENDING */) return (NTSTATUS)0x00000103; /* STATUS_PENDING */
    if (e == ERROR_INVALID_HANDLE) return STATUS_INVALID_HANDLE;
    if (e == ERROR_NOT_ENOUGH_MEMORY) return (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */
    return STATUS_INVALID_PARAMETER;
}
static WINAPI NTSTATUS tt_RtlCreateTimerQueue(HANDLE *out)
{
    NTSTATUS pst = 0;
    if (!out) return STATUS_INVALID_PARAMETER;
    keep_last_error kle;
    HANDLE q = tt_CreateTimerQueue();
    if (!q) return (NTSTATUS)0xC0000017;
    if (!tt_probe_write_val(out, q, &pst)) { tt_DeleteTimerQueueEx(q, nullptr); return pst; }
    return STATUS_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlDeleteTimerQueueEx(HANDLE queue, HANDLE completion)
{
    DWORD saved = tt_get_last_error();
    return tp_win32_to_nt(tt_DeleteTimerQueueEx(queue, completion), saved);
}
static WINAPI NTSTATUS tt_RtlCreateTimer(HANDLE queue, HANDLE *out, WAITORTIMER cb, void *ctx, DWORD due, DWORD period, ULONG flags)
{
    NTSTATUS pst = 0;
    if (!out || !cb) return STATUS_INVALID_PARAMETER;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    DWORD saved = tt_get_last_error();
    return tp_win32_to_nt(tt_CreateTimerQueueTimer(out, queue, cb, ctx, due, period, flags), saved);
}
static WINAPI NTSTATUS tt_RtlUpdateTimer(HANDLE queue, HANDLE timer, DWORD due, DWORD period)
{
    DWORD saved = tt_get_last_error();
    return tp_win32_to_nt(tt_ChangeTimerQueueTimer(queue, timer, due, period), saved);
}
static WINAPI NTSTATUS tt_RtlDeleteTimer(HANDLE queue, HANDLE timer, HANDLE completion)
{
    DWORD saved = tt_get_last_error();
    return tp_win32_to_nt(tt_DeleteTimerQueueTimer(queue, timer, completion), saved);
}
static WINAPI NTSTATUS tt_RtlRegisterWait(HANDLE *out, HANDLE h, WAITORTIMER cb, void *ctx, ULONG ms, ULONG flags)
{
    NTSTATUS pst = 0;
    if (!out || !cb) return STATUS_INVALID_PARAMETER;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    DWORD saved = tt_get_last_error();
    return tp_win32_to_nt(register_wait(out, h, cb, ctx, ms, flags), saved);
}
static WINAPI NTSTATUS tt_RtlDeregisterWaitEx(HANDLE wait, HANDLE completion)
{
    DWORD saved = tt_get_last_error();
    return tp_win32_to_nt(tt_UnregisterWaitEx(wait, completion), saved);
}
static WINAPI NTSTATUS tt_RtlDeregisterWait(HANDLE wait)
{
    return tt_RtlDeregisterWaitEx(wait, nullptr);
}
static WINAPI NTSTATUS tt_RtlQueueWorkItem(LPTHREAD_START fn, void *ctx, ULONG flags)
{
    if (!fn) return STATUS_INVALID_PARAMETER;
    DWORD saved = tt_get_last_error();
    return tp_win32_to_nt(tt_QueueUserWorkItem(fn, ctx, flags), saved);
}
static WINAPI NTSTATUS tt_RtlSetIoCompletionCallback(HANDLE h, OVERLAPPED_COMPLETION fn, ULONG flags)
{
    if (!fn) return STATUS_INVALID_PARAMETER;
    DWORD saved = tt_get_last_error();
    return tp_win32_to_nt(tt_BindIoCompletionCallback(h, fn, flags), saved);
}

TT_EXPORTS("ntdll", threadpool_ntdll_legacy,
    TT_X(RtlCreateTimerQueue), TT_X(RtlDeleteTimerQueueEx), TT_X(RtlCreateTimer), TT_X(RtlUpdateTimer),
    TT_X(RtlDeleteTimer), TT_X(RtlRegisterWait), TT_X(RtlDeregisterWait), TT_X(RtlDeregisterWaitEx),
    TT_X(RtlQueueWorkItem), TT_X(RtlSetIoCompletionCallback))

TT_EXPORTS("kernel32", threadpool,
    TT_X(CreateThreadpoolWork), TT_X(SubmitThreadpoolWork), TT_X(WaitForThreadpoolWorkCallbacks), TT_X(CloseThreadpoolWork),
    TT_X(TrySubmitThreadpoolCallback), TT_X(QueueUserWorkItem), TT_X(SetEventWhenCallbackReturns),
    TT_X(ReleaseSemaphoreWhenCallbackReturns), TT_X(ReleaseMutexWhenCallbackReturns), TT_X(LeaveCriticalSectionWhenCallbackReturns),
    TT_X(FreeLibraryWhenCallbackReturns), TT_X(CallbackMayRunLong), TT_X(DisassociateCurrentThreadFromCallback),
    TT_X(CreateThreadpoolTimer), TT_X(SetThreadpoolTimer), TT_X(SetThreadpoolTimerEx), TT_X(IsThreadpoolTimerSet),
    TT_X(WaitForThreadpoolTimerCallbacks), TT_X(CloseThreadpoolTimer), TT_X(CreateThreadpoolWait), TT_X(SetThreadpoolWait),
    TT_X(SetThreadpoolWaitEx), TT_X(WaitForThreadpoolWaitCallbacks), TT_X(CloseThreadpoolWait), TT_X(CreateThreadpool),
    TT_X(CloseThreadpool), TT_X(SetThreadpoolThreadMaximum), TT_X(SetThreadpoolThreadMinimum), TT_X(SetThreadpoolStackInformation), TT_X(QueryThreadpoolStackInformation),
    TT_X(CreateThreadpoolCleanupGroup), TT_X(CloseThreadpoolCleanupGroupMembers), TT_X(CloseThreadpoolCleanupGroup),
    TT_X(CreateTimerQueue), TT_X(CreateTimerQueueTimer), TT_X(ChangeTimerQueueTimer), TT_X(DeleteTimerQueueTimer),
    TT_X(DeleteTimerQueueEx), TT_X(DeleteTimerQueue), TT_X(RegisterWaitForSingleObject), TT_X(UnregisterWaitEx), TT_X(UnregisterWait),
    TT_X(CreateThreadpoolIo), TT_X(StartThreadpoolIo), TT_X(CancelThreadpoolIo), TT_X(WaitForThreadpoolIoCallbacks),
    TT_X(CloseThreadpoolIo), TT_X(BindIoCompletionCallback), TT_X(TitaniaTestIoBindings), TT_X(TitaniaTestWaitQuiet))

void tt_tp_drain_retired(void)
{
    tp_drain_retired(true);
}
