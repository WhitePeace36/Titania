/*
 * Real-Time Work Queue (rtworkq.dll): unified work-queue, timer, wait, periodic-callback,
 * deadline, handle-join and MMCSS engine shared with mfplat.dll.
 *
 * System queues (0..7, 0xFFFFFFFF) dispatch on the Windows thread pool. Private queues
 * (0x10000+, MFASYNC_CALLBACK_QUEUE_PRIVATE_MASK) support:
 *   - RTWQ_STANDARD_WORKQUEUE (0): FIFO serialized on the thread pool via a drain job.
 *   - RTWQ_WINDOW_WORKQUEUE (1): dedicated Windows thread with a Win32 message loop.
 *   - RTWQ_MULTITHREADED_WORKQUEUE (2): concurrent execution on the thread pool.
 *   - Serial queues (AllocateSerialWorkQueue): strictly FIFO serialized items dispatched
 *     one-at-a-time onto their locked target queue (standard, multithreaded, window, system,
 *     or chained serial).
 *   - Shared queues (LockSharedWorkQueue): reference-counted multithreaded queues shared by
 *     case-insensitive (usageClass, basePriority) with MMCSS class/taskId/priority metadata.
 */
#include "rtworkq.h"
#include "mmcss.h"
#include "com_server.h"
extern void tt_com_mta_retire_drop(bool drain_now);
extern void tt_com_mta_drain_retired(void);
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/code_ptr.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_slots.h"
#include "util/far_call.h"
#include "util/fiber_tls.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/leaf.h"
#include "util/nosuspend.h"
#include "util/peek_len.h"
#include "util/random.h"
#include "util/retire_drain.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/sent_messages.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <pthread.h>
#include <limits.h>
#include <new>
#include <deque>
#include <unordered_map>
#include <unordered_set>
#include <vector>
extern bool tt_thread_tid_stopped(pid_t tid, bool suspended_too);

extern bool tt_process_is_shutting_down(void);   /* process_thread.cpp */

void tt_threadpool_wait_quiet(void *w, HANDLE h);   /* threadpool.cpp */

namespace tt_rtworkq {   /* named, not anonymous: no GCC IPA devirtualisation of the COM classes the guest calls */

/* ================================================================== async results */

static inline __attribute__((always_inline)) bool probe_out_ptr(void **p) { return tt_probe_out_ptr_ms(p); }
static WINAPI __attribute__((noinline, no_stack_protector)) bool com_slot1_addref_ms(tt::IUnknown *u)
{
    uintptr_t oa = (uintptr_t)u;
    if (!oa || oa + sizeof(void *) - 1u < oa) return false;
    void *vtbl = nullptr;
    if (!tt_probe_peek_copy(&vtbl, u, sizeof(void *)) || !vtbl) return false;
    uintptr_t va = (uintptr_t)vtbl;
    void *v2[2];
    if (va + sizeof(v2) - 1u < va || !tt_probe_peek_copy(v2, vtbl, sizeof(v2))) return false;
    if (!tt_code_callable(v2[1])) return false;
    { tt::AppCall app; reinterpret_cast<ULONG (WINAPI *)(void *)>(v2[1])(u); }
    return true;
}

class AsyncResult final : public IMFAsyncResult_ {
public:
    /* Exact binary layout of Windows MFASYNCRESULT / RTWQASYNCRESULT:
     * vptr at +0, followed by OVERLAPPED, pCallback, hrStatusResult, dwBytesTransferred, hEvent. */
    ULONG_PTR internal = 0, internal_high = 0;
    union { struct { DWORD offset, offset_high; } s; void *pointer; } u = {};
    HANDLE overlapped_event = nullptr;
    IMFAsyncCallback_ *pCallback = nullptr;
    HRESULT hrStatusResult = S_OK;
    DWORD dwBytesTransferred = 0;
    HANDLE hEvent = nullptr;
    /* Internal state after the public MFASYNCRESULT prefix. */
    LONG refs_ = 1;
    tt::IUnknown *object = nullptr, *state = nullptr;
    bool tracked_lock = false;
    uint64_t own_tag_ = 0;
    AsyncResult *pool_next = nullptr;   /* typed slab freelist; vptr stays async_result_vtbl forever */
    AsyncResult() = default;
    ~AsyncResult() = default;
    static AsyncResult *create_sysv(tt::IUnknown *o, IMFAsyncCallback_ *cb, tt::IUnknown *s, bool track_platform);
    void publish_sysv();
    void unreg();
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    static TT_FAR_FN uintptr_t destroy_self(uintptr_t p, uintptr_t);
    ULONG WINAPI AddRef() override { TT_LEAF(); return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        ULONG n = (ULONG)__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!n, 0)) TT_COLD_CALL(destroy_self, this, 0);
        return n;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IMFAsyncResult) {
            *out = this; AddRef(); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetState(tt::IUnknown **s) override
    {
        if (!s || !probe_out_ptr(reinterpret_cast<void **>(s))) return E_POINTER;
        tt::IUnknown *st = state;
        if (!st) return E_POINTER;
        if (!com_slot1_addref_ms(st)) return E_INVALIDARG;
        if (!tt_probe_poke_copy(s, &st, sizeof(st))) { tt_com_release_safe_ms(st); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetStatus() override { TT_LEAF(); return __atomic_load_n(&hrStatusResult, __ATOMIC_ACQUIRE); }
    HRESULT WINAPI SetStatus(HRESULT hr) override { TT_LEAF(); __atomic_store_n(&hrStatusResult, hr, __ATOMIC_RELEASE); return S_OK; }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetObject(tt::IUnknown **o) override
    {
        if (!o || !probe_out_ptr(reinterpret_cast<void **>(o))) return E_POINTER;
        tt::IUnknown *obj = object;
        if (!obj) return E_POINTER;
        if (!com_slot1_addref_ms(obj)) return E_INVALIDARG;
        if (!tt_probe_poke_copy(o, &obj, sizeof(obj))) { tt_com_release_safe_ms(obj); return E_POINTER; }
        return S_OK;
    }
    tt::IUnknown *WINAPI GetStateNoAddRef() override { TT_LEAF(); return state; }
};

/* Application-allocated results derive from MFASYNCRESULT / RTWQASYNCRESULT: pCallback follows OVERLAPPED. */
struct RTWQASYNCRESULT_ {
    void *vtbl;
    ULONG_PTR internal, internal_high;
    union { struct { DWORD offset, offset_high; } s; void *pointer; } u;
    HANDLE overlapped_event;
    IMFAsyncCallback_ *pCallback;
    HRESULT hrStatusResult;
    DWORD dwBytesTransferred;
    HANDLE hEvent;
};
static_assert(offsetof(RTWQASYNCRESULT_, pCallback) == (TT_64 ? 40 : 24), "RTWQASYNCRESULT/MFASYNCRESULT layout");
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Winvalid-offsetof"
static_assert(offsetof(AsyncResult, internal) == sizeof(void *), "AsyncResult OVERLAPPED offset");
static_assert(offsetof(AsyncResult, pCallback) == offsetof(RTWQASYNCRESULT_, pCallback), "AsyncResult pCallback offset");
static_assert(offsetof(AsyncResult, hrStatusResult) == offsetof(RTWQASYNCRESULT_, hrStatusResult), "AsyncResult hrStatusResult offset");
static_assert(offsetof(AsyncResult, dwBytesTransferred) == offsetof(RTWQASYNCRESULT_, dwBytesTransferred), "AsyncResult dwBytesTransferred offset");
static_assert(offsetof(AsyncResult, hEvent) == offsetof(RTWQASYNCRESULT_, hEvent), "AsyncResult hEvent offset");
#pragma GCC diagnostic pop

/* Sharded, spoof-resistant AsyncResult identification: checks both the class vtable pointer and
 * an address-bound keyed 64-bit tag (OS-random secret, both 32-bit halves non-zero for i386
 * torn-read safety, cleared under the shard write lock before delete to fence concurrent readers). */
struct ArSecret { uint64_t k0, k1; };
static ArSecret g_ar_secret_val = {};
static uint32_t g_ar_secret_ready = 0;
static pthread_mutex_t g_ar_secret_mu = PTHREAD_MUTEX_INITIALIZER;
static WINAPI __attribute__((noinline, cold)) const ArSecret *ar_secret_init_cold(void)
{
    tt::SysvScopedLock l(g_ar_secret_mu);
    if (!__atomic_load_n(&g_ar_secret_ready, __ATOMIC_RELAXED)) {
        ArSecret r = { 0x9e3779b97f4a7c15ull, 0xbf58476d1ce4e5b9ull };
        uint64_t rnd[2] = {};
        if (tt_getrandom_full_ms(rnd, sizeof(rnd))) { r.k0 ^= rnd[0]; r.k1 ^= rnd[1]; }
        if (!r.k0) r.k0 = 1;
        g_ar_secret_val = r;
        __atomic_store_n(&g_ar_secret_ready, 1u, __ATOMIC_RELEASE);
    }
    return &g_ar_secret_val;
}
static inline __attribute__((always_inline)) const ArSecret &ar_secret()
{
    if (__builtin_expect(__atomic_load_n(&g_ar_secret_ready, __ATOMIC_ACQUIRE) != 0u, 1))
        return g_ar_secret_val;
    return *ar_secret_init_cold();
}
inline uint64_t ar_tag(const void *p)
{
    const ArSecret &s = ar_secret();
    uint64_t x = (uint64_t)(uintptr_t)p ^ s.k1;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
    return ((x ^ (x >> 31)) ^ s.k0) | 0x0000000100000001ull;
}
void *async_result_vtbl = nullptr;
struct alignas(64) ArRegShard { pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER; };
ArRegShard ar_reg_shards[64];
static inline pthread_rwlock_t &ar_reg_shard(const void *p)
{
    uintptr_t h = (uintptr_t)p >> 4;
    h ^= h >> 6;
    return ar_reg_shards[h & 63].lock;
}

enum OwnArKind { AR_FOREIGN = 0, AR_OWN = 1, AR_INVALID = 2 };
AsyncResult *acquire_own_async_result(IMFAsyncResult_ *r, OwnArKind *kind_out)
{
    if (!r) { *kind_out = AR_INVALID; return nullptr; }
    void *own_vtbl = __atomic_load_n(&async_result_vtbl, __ATOMIC_ACQUIRE);
    tt::SysvScopedRdLock l(ar_reg_shard(r));
    void *vtbl = nullptr;
    if (!tt_peek_ptr(r, &vtbl)) { *kind_out = AR_INVALID; return nullptr; }
    if (own_vtbl && vtbl == own_vtbl) {
        int64_t tag = 0;
        if (!tt_peek_i64(&static_cast<const AsyncResult *>(r)->own_tag_, &tag) || (uint64_t)tag != ar_tag(r)) {
            *kind_out = AR_INVALID;
            return nullptr;
        }
        AsyncResult *own = static_cast<AsyncResult *>(r);
        if (!own->try_addref()) { *kind_out = AR_INVALID; return nullptr; }
        *kind_out = AR_OWN;
        return own;
    }
    *kind_out = AR_FOREIGN;
    return nullptr;
}

/* Validates `r`, resolves its callback (probing Invoke slot 4), and acquires a reference on `r`
 * atomically with validation on the own-AsyncResult path so a racing Release cannot UAF. */
bool acquire_result_for_dispatch(IMFAsyncResult_ *r, IMFAsyncCallback_ **cb_out)
{
    OwnArKind kind = AR_INVALID;
    if (AsyncResult *own = acquire_own_async_result(r, &kind)) {
        IMFAsyncCallback_ *cb = own->pCallback;
        if (!cb || !tt_probe_com_slots(cb, { 4 }, false)) { own->Release(); return false; }
        *cb_out = cb;
        return true;
    }
    if (kind == AR_INVALID) return false;
    if (!tt_probe_read(r, sizeof(RTWQASYNCRESULT_)) || !tt_probe_com_iface(r, 8, true)) return false;
    void *vt = nullptr;
    void *own_vtbl = __atomic_load_n(&async_result_vtbl, __ATOMIC_ACQUIRE);
    if (!tt_peek_ptr(r, &vt) || (own_vtbl && vt == own_vtbl)) return false;
    IMFAsyncCallback_ *cb = nullptr;
    memcpy(&cb, &((const RTWQASYNCRESULT_ *)r)->pCallback, sizeof(cb));
    if (!cb || !tt_probe_com_slots(cb, { 4 }, false)) return false;
    { tt::AppCall app; r->AddRef(); }
    *cb_out = cb;
    return true;
}

IMFAsyncCallback_ *result_callback(IMFAsyncResult_ *r)
{
    OwnArKind kind = AR_INVALID;
    if (AsyncResult *own = acquire_own_async_result(r, &kind)) {
        IMFAsyncCallback_ *cb = own->pCallback;
        own->Release();
        if (!cb || !tt_probe_com_slots(cb, { 4 }, false)) return nullptr;
        return cb;
    }
    if (kind == AR_INVALID) return nullptr;
    if (!tt_probe_read(r, sizeof(RTWQASYNCRESULT_)) || !tt_probe_com_iface(r, 8, true)) return nullptr;
    IMFAsyncCallback_ *cb = nullptr;
    memcpy(&cb, &((const RTWQASYNCRESULT_ *)r)->pCallback, sizeof(cb));
    if (!cb || !tt_probe_com_slots(cb, { 4 }, false)) return nullptr;
    return cb;
}

pthread_mutex_t ar_pool_lock = PTHREAD_MUTEX_INITIALIZER;
AsyncResult *ar_free_head = nullptr;

AsyncResult *ar_pool_alloc(void)
{
    tt::SysvScopedLock l(ar_pool_lock);
    if (!ar_free_head) {
        AsyncResult *slab = new (std::nothrow) AsyncResult[64];
        if (!slab) return nullptr;
        if (__builtin_expect(!__atomic_load_n(&async_result_vtbl, __ATOMIC_RELAXED), 0))
            __atomic_store_n(&async_result_vtbl, *(void *const *)&slab[0], __ATOMIC_RELEASE);
        for (int i = 0; i < 64; i++) {
            slab[i].refs_ = 0;
            slab[i].own_tag_ = 0;
            slab[i].pool_next = (i + 1 < 64) ? &slab[i + 1] : nullptr;
        }
        ar_free_head = &slab[0];
    }
    AsyncResult *r = ar_free_head;
    ar_free_head = r->pool_next;
    r->pool_next = nullptr;
    return r;
}

void ar_pool_free(AsyncResult *self)
{
    tt::SysvScopedLock l(ar_pool_lock);
    self->pool_next = ar_free_head;
    ar_free_head = self;
}

static void rtwq_mta_defer_drop(void *p)
{
    if (p) tt_com_mta_retire_drop(false);
}

extern "C" {
WINAPI bool tt_thread_has_teb_ms(void);   /* process_thread.cpp */
}
static void *g_coinit_slot = nullptr;
static void *g_couninit_slot = nullptr;
bool rtwq_com_mta_enter(void)
{
    if (!tt_thread_has_teb_ms()) return false;
    typedef HRESULT (WINAPI *coinit_t)(void *, DWORD);
    auto fn = (coinit_t)tt_cached_builtin(&g_coinit_slot, "ole32", "CoInitializeEx");
    return fn && fn(nullptr, 0 /* COINIT_MULTITHREADED */) >= 0;
}
void rtwq_com_mta_leave(void *p)
{
    if (!p || !tt_thread_has_teb_ms()) return;
    typedef void (WINAPI *couninit_t)(void);
    auto fn = (couninit_t)tt_cached_builtin(&g_couninit_slot, "ole32", "CoUninitialize");
    if (fn) fn();
}

template <typename T, uint32_t Cap = 128>
struct NodePool {
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    T *head = nullptr;
    uint32_t cnt = 0;

    T *alloc()
    {
        T *p = nullptr;
        {
            tt::SysvScopedLock l(m);
            if (head) {
                p = head;
                head = p->free_next;
                cnt--;
            }
        }
        if (p) { p->free_next = nullptr; return p; }
        return new (std::nothrow) T();
    }
    void free(T *p)
    {
        if (!p) return;
        {
            tt::SysvScopedLock l(m);
            if (cnt < Cap) {
                p->free_next = head;
                head = p;
                cnt++;
                return;
            }
        }
        delete p;
    }
    void drain()
    {
        T *h = nullptr;
        {
            tt::SysvScopedLock l(m);
            h = head;
            head = nullptr;
            cnt = 0;
        }
        while (h) {
            T *next = h->free_next;
            delete h;
            h = next;
        }
    }
};

struct Work { Work *free_next = nullptr; void (*fn)(void *) = nullptr; void *ctx = nullptr; };
static NodePool<Work, 128> work_pool;

WINAPI DWORD work_thunk(void *p)
{
    Work *w = (Work *)p;
    void (*fn)(void *) = w->fn;
    void *ctx = w->ctx;
    work_pool.free(w);
    bool com_ok = rtwq_com_mta_enter();
    tt::UnwindUndo com_undo(com_ok ? (void *)1 : nullptr, rtwq_com_mta_leave);
    fn(ctx);
    if (com_ok) { com_undo.end(); rtwq_com_mta_leave((void *)1); }
    return 0;
}

extern "C" bool tt_tp_queue_work_internal(DWORD (WINAPI *fn)(void *), void *ctx);   /* threadpool.cpp */

static void *g_quwi_slot = nullptr;
bool queue_work_raw(DWORD (WINAPI *thunk)(void *), void *arg)
{
    typedef BOOL (WINAPI *quwi_t)(DWORD (WINAPI *)(void *), void *, ULONG);
    auto quwi = (quwi_t)tt_cached_builtin(&g_quwi_slot, "kernel32", "QueueUserWorkItem");
    return quwi && quwi(thunk, arg, 0);
}

bool queue_work(void (*fn)(void *), void *ctx)
{
    Work *w = work_pool.alloc();
    if (!w) return false;
    w->fn = fn;
    w->ctx = ctx;
    if (queue_work_raw(work_thunk, w)) return true;
    work_pool.free(w);
    return false;
}

/* Host-only handover submit for at_end=true unwinds: no TEB ActCtx read, no LastError clobber, plain locks. */
bool queue_work_host(void (*fn)(void *), void *ctx)
{
    Work *w = work_pool.alloc();
    if (!w) return false;
    w->fn = fn;
    w->ctx = ctx;
    if (tt_tp_queue_work_internal(work_thunk, w)) return true;
    work_pool.free(w);
    return false;
}

void invoke_result(void *p)
{
    IMFAsyncResult_ *r = (IMFAsyncResult_ *)p;
    tt::UnwindUndo r_u(r, [](void *x) { tt::com_release_safe(static_cast<IMFAsyncResult_ *>(x)); });
    if (IMFAsyncCallback_ *cb = result_callback(r)) { tt::AppCall app; cb->Invoke(r); }
    r_u.end();
    if (tt_probe_com_slots(r, { 2 }, false)) { tt::AppCall app; r->Release(); }
}

/* ================================================================== platform state & events */

pthread_mutex_t platform_lock_m = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t platform_cv = PTHREAD_COND_INITIALIZER;
int startup_count = 0;
int platform_lock_count = 0;
uint32_t platform_active_flag = 0;   /* atomic mirror of (startup_count > 0 && platform_lock_count > 0) */
int live_async_results = 0;
int async_result_locks = 0;
bool platform_starting_up = false;
bool platform_shutting_down = false;
pid_t platform_start_tid = 0;
pid_t platform_shut_tid = 0;

inline void sync_platform_active_locked(void)
{
    __atomic_store_n(&platform_active_flag, (startup_count > 0 && platform_lock_count > 0) ? 1u : 0u, __ATOMIC_RELEASE);
}

void AsyncResult::publish_sysv()
{
    if (__builtin_expect(!__atomic_load_n(&async_result_vtbl, __ATOMIC_RELAXED), 0))
        __atomic_store_n(&async_result_vtbl, *(void *const *)this, __ATOMIC_RELEASE);
    tt::SysvScopedWrLock l(ar_reg_shard(this));
    __atomic_store_n(&own_tag_, ar_tag(this), __ATOMIC_RELEASE);
}

void AsyncResult::unreg()
{
    if (!__atomic_load_n(&own_tag_, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedWrLock l(ar_reg_shard(this));
    __atomic_store_n(&own_tag_, 0, __ATOMIC_RELEASE);
}

AsyncResult *AsyncResult::create_sysv(tt::IUnknown *o, IMFAsyncCallback_ *cb, tt::IUnknown *s, bool track_platform)
{
    auto rel_com = [](void *p) { if (p && tt_probe_com_slots(p, { 2 }, false)) { tt::AppCall app; static_cast<tt::IUnknown *>(p)->Release(); } };
    tt::CallRefs refs;
    if (o) { { tt::AppCall app; o->AddRef(); } refs.hold(o, rel_com); }
    if (s) { { tt::AppCall app; s->AddRef(); } refs.hold(s, rel_com); }
    if (cb) { { tt::AppCall app; cb->AddRef(); } refs.hold(cb, rel_com); }
    AsyncResult *r = ar_pool_alloc();
    if (!r) return nullptr;
    r->internal = 0;
    r->internal_high = 0;
    r->u = {};
    r->overlapped_event = nullptr;
    r->pCallback = cb;
    r->hrStatusResult = S_OK;
    r->dwBytesTransferred = 0;
    r->hEvent = nullptr;
    r->object = o;
    r->state = s;
    r->tracked_lock = false;
    __atomic_store_n(&r->own_tag_, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&r->refs_, 1, __ATOMIC_RELEASE);
    if (cb) refs.give(cb);
    if (s) refs.give(s);
    if (o) refs.give(o);
    if (track_platform) {
        tt::SysvScopedLock l(platform_lock_m);
        if (startup_count > 0) {
            r->tracked_lock = true;
            live_async_results++;
            if (live_async_results > async_result_locks) {
                async_result_locks++;
                platform_lock_count++;
            }
            sync_platform_active_locked();
        }
    }
    r->publish_sysv();
    return r;
}

static WINAPI __attribute__((noinline)) AsyncResult *create_async_result_tracked_ms(tt::IUnknown *o, IMFAsyncCallback_ *cb, tt::IUnknown *s)
{
    return AsyncResult::create_sysv(o, cb, s, true);
}

TT_FAR_FN uintptr_t AsyncResult::destroy_self(uintptr_t p, uintptr_t)
{
    AsyncResult *self = (AsyncResult *)p;
    self->unreg();
    if (self->tracked_lock) {
        self->tracked_lock = false;
        tt::SysvScopedLock l(platform_lock_m);
        if (live_async_results > 0) live_async_results--;
        if (startup_count <= 0 && async_result_locks > live_async_results) {
            int drop = async_result_locks - live_async_results;
            async_result_locks = live_async_results;
            platform_lock_count -= drop;
        }
        sync_platform_active_locked();
    }
    HANDLE ev = self->hEvent;
    self->hEvent = nullptr;
    if (ev) {
        typedef BOOL (WINAPI *close_t)(HANDLE);
        static void *s_close = nullptr;
        auto fn = (close_t)tt_cached_builtin(&s_close, "kernel32", "CloseHandle");
        if (fn) fn(ev);
    }
    tt::IUnknown *o = self->object; self->object = nullptr;
    tt::IUnknown *s = self->state; self->state = nullptr;
    IMFAsyncCallback_ *cb = self->pCallback; self->pCallback = nullptr;
    /* Return to typed slab without running ~AsyncResult/free so *(void **)self stays async_result_vtbl
     * and concurrent Release vs InvokeCallback/PutWorkItem can never fall through to AR_FOREIGN. */
    ar_pool_free(self);
    auto rel_com = [](void *q) { if (q && tt_probe_com_slots(q, { 2 }, false)) { tt::AppCall app; static_cast<tt::IUnknown *>(q)->Release(); } };
    tt::UnwindUndo cb_u(cb, rel_com);
    tt::UnwindUndo s_u(s, rel_com);
    rel_com(o);
    s_u.end();
    rel_com(s);
    cb_u.end();
    rel_com(cb);
    return 0;
}
tt::FiberVal<int> in_platform_transition;
using PlatformEvBox = tt::ComBoxNode<IRtwqPlatformEvents_>;
std::vector<PlatformEvBox *> platform_events;

inline bool platform_active(void)
{
    return __atomic_load_n(&platform_active_flag, __ATOMIC_ACQUIRE) != 0;
}

/* ================================================================== MMCSS helpers */

constexpr size_t MMCSS_CLASS_MAX = 128;

struct MmcssInfo {
    WCHAR cls[MMCSS_CLASS_MAX] = {};
    DWORD task_id = 0;
    LONG priority = 0;
    bool registered = false;
};

DWORD next_mmcss_task_id = 1;
DWORD alloc_mmcss_task_id(void)
{
    for (;;) {
        DWORD id = __atomic_fetch_add(&next_mmcss_task_id, 1, __ATOMIC_RELAXED);
        if (id != 0) return id;
    }
}

void copy_wstr_trunc(WCHAR *dst, size_t cap, const WCHAR *src)
{
    if (!cap) return;
    if (!src) { dst[0] = 0; return; }
    size_t i = 0;
    while (i + 1 < cap && src[i]) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}

void read_guest_wstr_trunc_raise(WCHAR *dst, size_t cap, const WCHAR *src)
{
    if (!cap) return;
    size_t i = 0;
    while (i + 1 < cap) {
        uint16_t ch = 0;
        while (__builtin_expect(!tt_peek_u16(src + i, &ch), 0)) tt_raise_guest_fault(false);
        if (!ch) break;
        dst[i++] = (WCHAR)ch;
    }
    dst[i] = 0;
}

WCHAR *read_guest_wstr_alloc_raise(const WCHAR *src)
{
    for (;;) {
        size_t len = 0;
        while (__builtin_expect(!tt_peek_len(src, &len), 0)) tt_raise_guest_fault(false);
        if (len >= SIZE_MAX / sizeof(WCHAR)) return nullptr;
        WCHAR *buf = (WCHAR *)malloc((len + 1) * sizeof(WCHAR));
        if (!buf) return nullptr;
        if (!len || tt_peek_copy(buf, src, len * sizeof(WCHAR))) {
            buf[len] = 0;
            return buf;
        }
        free(buf);
        tt_raise_guest_fault(false);
    }
}

bool wcs_ieq(const WCHAR *a, const WCHAR *b)
{
    static const WCHAR empty_w[1] = { 0 };
    if (!a) a = empty_w;
    if (!b) b = empty_w;
    for (; *a && *b; a++, b++) {
        WCHAR ca = (*a >= 'A' && *a <= 'Z') ? (WCHAR)(*a + 32) : *a;
        WCHAR cb = (*b >= 'A' && *b <= 'Z') ? (WCHAR)(*b + 32) : *b;
        if (ca != cb) return false;
    }
    return *a == *b;
}

pthread_mutex_t mmcss_op_live_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<const void *> live_mmcss_ops;

class MmcssOp final : public tt::IUnknown {
    LONG refs_ = 1;
    MmcssOp(DWORD tid, bool reg) : task_id(tid), is_register(reg) {}
public:
    DWORD task_id;
    bool is_register;
    static MmcssOp *create(DWORD tid, bool reg)
    {
        MmcssOp *op = new (std::nothrow) MmcssOp(tid, reg);
        if (!op) return nullptr;
        bool ok = false;
        {
            tt::SysvScopedLock l(mmcss_op_live_lock);
            if (tt::try_hash_insert_probe(live_mmcss_ops)) {
                live_mmcss_ops.insert(static_cast<tt::IUnknown *>(op));
                ok = true;
            }
        }
        if (!ok) { delete op; return nullptr; }
        return op;
    }
    void unreg()
    {
        tt::SysvScopedLock l(mmcss_op_live_lock);
        live_mmcss_ops.erase(static_cast<tt::IUnknown *>(this));
    }
    ~MmcssOp() { unreg(); }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { TT_LEAF(); return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(unreg(); delete this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown) {
            *out = static_cast<tt::IUnknown *>(this); AddRef(); return S_OK;
        }
        return E_NOINTERFACE;
    }
};

MmcssOp *acquire_own_mmcss_op(tt::IUnknown *obj)
{
    if (!obj) return nullptr;
    tt::SysvScopedLock l(mmcss_op_live_lock);
    if (!live_mmcss_ops.count(obj)) return nullptr;
    MmcssOp *op = static_cast<MmcssOp *>(obj);
    return op->try_addref() ? op : nullptr;
}

/* ================================================================== work queues */

enum QueueType { WQ_STANDARD = 0, WQ_WINDOW = 1, WQ_MULTITHREADED = 2, WQ_SERIAL = 3 };

struct WorkEntry {
    IMFAsyncResult_ *r;
    LONG priority;
};

struct QueueRunner { uintptr_t id; uint64_t fid; pid_t tid; };
struct UserQueue;
struct QueueRunTok { QueueRunTok *free_next = nullptr; UserQueue *q = nullptr; uintptr_t id = 0; QueueRunTok *next_retired = nullptr; };
static NodePool<QueueRunTok, 128> run_tok_pool;
uintptr_t next_runner_id = 0;
QueueRunTok *retired_run_toks = nullptr;
void drain_retired_run_toks(void);
TT_RETIRE_DRAIN_HOOK(g_rtworkq_runtok_drain_hook, drain_retired_run_toks)
inline uintptr_t alloc_runner_id(void)
{
    for (;;) {
        uintptr_t id = __atomic_add_fetch(&next_runner_id, 1u, __ATOMIC_RELAXED);
        if (id > 1u) return id;   /* 0 = none, 1 = periodic OOM fallback */
    }
}
inline void retire_run_tok(QueueRunTok *t)
{
    if (!t) return;
    QueueRunTok *h = __atomic_load_n(&retired_run_toks, __ATOMIC_RELAXED);
    do { t->next_retired = h; }
    while (!__atomic_compare_exchange_n(&retired_run_toks, &h, t, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_rtworkq_runtok_drain_hook);
}
void drain_retired_run_toks(void)
{
    if (__builtin_expect(!__atomic_load_n(&retired_run_toks, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_rtworkq_runtok_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, [](void *arg) {
        auto *l = static_cast<QueueRunTok *>(arg);
        if (!l) return;
        while (l) { auto *n = l->next_retired; retire_run_tok(l); l = n; }
    }, /*at_end=*/true);
    QueueRunTok *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&retired_run_toks, (QueueRunTok *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        tt::NoStop ns;
        QueueRunTok *n = list->next_retired;
        repush.held(n);
        list->next_retired = nullptr;
        list->q = nullptr;
        list->id = 0;
        run_tok_pool.free(list);
        list = n;
    }
    repush.end();
}
struct UserQueue {
    DWORD id = 0;
    int type = WQ_STANDARD;
    DWORD target_id = 0;      /* WQ_SERIAL: locked target queue */
    int locks = 1;            /* under queues_lock */
    int refs = 1;             /* table's, drain job's / window thread's, in-flight puts */
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t idle = PTHREAD_COND_INITIALIZER;
    std::deque<WorkEntry> items;
    int running = 0;          /* items currently inside Invoke */
    std::vector<QueueRunner> runners;      /* active runners protected by m */
    bool draining = false;    /* WQ_STANDARD: drain job active; WQ_SERIAL: item dispatched to target */
    bool dead = false;
    bool closing = false;     /* unlocked: drain remaining items, then exit */
    HANDLE wake = nullptr;    /* WQ_WINDOW: auto-reset event */
    int long_running_refs = 0; /* Win11: RtwqSetLongRunning is reference-counted */
    /* shared work queue identity & MMCSS metadata (protected by queues_lock) */
    bool is_shared = false;
    WCHAR *shared_class = nullptr;
    LONG shared_priority = 0;
    MmcssInfo mmcss;
    int mmcss_active = 0;     /* atomic mirror of mmcss.registered for lock-free fast path */
    UserQueue *ho_next = nullptr;
    uint8_t ho_kind = 0;      /* intrusive handover queue link (under ho_lock) */
    ~UserQueue() { free(shared_class); }
};

enum HandoverKind : uint8_t { HO_NONE = 0, HO_DRAIN = 1, HO_WINDOW = 2, HO_SERIAL = 3 };
pthread_mutex_t ho_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t ho_cv = PTHREAD_COND_INITIALIZER;
UserQueue *ho_head = nullptr, *ho_tail = nullptr;
bool ho_started = false;

pthread_rwlock_t queues_lock = PTHREAD_RWLOCK_INITIALIZER;
std::unordered_map<DWORD, UserQueue *> user_queues;
DWORD next_queue = 0x10000;   /* private queues: MFASYNC_CALLBACK_QUEUE_PRIVATE_MASK (0xFFFF0000) */
MmcssInfo sys_mmcss[8];       /* MMCSS metadata for system queues 0..7 (under queues_lock) */
int sys_mmcss_active[8];      /* atomic mirror of sys_mmcss[i].registered */
MmcssInfo platform_mmcss;     /* platform-level MMCSS (under queues_lock) */
LONG platform_mmcss_refs = 0; /* nested RegisterPlatformWithMMCSS count (under queues_lock) */
int sys_long_running_refs[8];

template <typename T>
static inline bool rtwq_try_deque_probe(const std::deque<T> &dq, size_t add = 1) noexcept
{
    if (!add) return true;
    constexpr size_t chunk = sizeof(T) < 512u ? 512u : sizeof(T);
    constexpr size_t per_chunk = chunk / sizeof(T) ? chunk / sizeof(T) : 1u;
    size_t add_chunks = 0, bytes = 0, total_chunks = 0, map_slots = 0, map_bytes = 0, total = 0;
    if (!tt::checked_add((add - 1u) / per_chunk, (size_t)2u, &add_chunks) ||
        !tt::checked_mul(add_chunks, chunk, &bytes) ||
        !tt::checked_add(dq.size() / per_chunk + 1u, add_chunks, &total_chunks) ||
        !tt::checked_add(total_chunks, (size_t)8u, &total_chunks) ||
        !tt::checked_mul(total_chunks, (size_t)4u, &map_slots) ||
        !tt::checked_add(map_slots, (size_t)2u, &map_slots) ||
        !tt::checked_mul(map_slots, sizeof(void *), &map_bytes) ||
        !tt::checked_add(bytes, map_bytes, &total) ||
        !tt::checked_add(total, (size_t)128u, &total))
        return false;
    return tt::try_alloc_probe(total);
}

/* Priority-ordered insertion: higher priority runs first; equal priority preserves FIFO order. */
bool insert_work_locked(UserQueue *q, IMFAsyncResult_ *r, LONG priority)
{
    if (!rtwq_try_deque_probe(q->items, 1)) return false;
    if (q->items.empty() || priority <= q->items.back().priority) {
        q->items.push_back({ r, priority });
        return true;
    }
    auto it = q->items.begin();
    while (it != q->items.end() && it->priority >= priority) ++it;
    q->items.insert(it, { r, priority });
    return true;
}

bool snapshot_queue_mmcss(UserQueue *q, MmcssInfo *out)
{
    if (!__atomic_load_n(&q->mmcss_active, __ATOMIC_ACQUIRE)) return false;
    tt::SysvScopedRdLock l(queues_lock);
    if (!q->mmcss.registered || !q->mmcss.cls[0]) return false;
    *out = q->mmcss;
    return true;
}

bool snapshot_sys_mmcss(DWORD queue, MmcssInfo *out)
{
    DWORD idx = queue <= 7 ? queue : 1;
    if (!__atomic_load_n(&sys_mmcss_active[idx], __ATOMIC_ACQUIRE)) return false;
    tt::SysvScopedRdLock l(queues_lock);
    if (!sys_mmcss[idx].registered || !sys_mmcss[idx].cls[0]) return false;
    *out = sys_mmcss[idx];
    return true;
}

/* Active queue runners tracked per-queue (and globally for periodic callbacks) so
 * self-unlock/shutdown never deadlocks on same-thread fiber switches or off-fiber exits. */
static inline bool runner_push_locked(std::vector<QueueRunner> &v, uintptr_t id, uint64_t fid, pid_t tid)
{
    if (!tt::try_vec_grow(v, v.size() + 1)) return false;
    v.push_back({ id, fid, tid });
    return true;
}
static inline void runner_pop_locked(std::vector<QueueRunner> &v, uintptr_t id)
{
    if (id <= 1u) return;
    for (size_t i = v.size(); i-- > 0; ) {
        if (v[i].id == id) {
            v[i] = v.back();
            v.pop_back();
            return;
        }
    }
}
static int count_skippable_runners_locked(const std::vector<QueueRunner> &v)
{
    uint64_t my_fid = tt_cur_fiber_tls ? tt_cur_fiber_tls->id : 0;
    pid_t me = tt_current()->tid;
    int n = 0;
    for (const QueueRunner &r : v) {
        if ((my_fid && r.fid == my_fid) || r.tid == me || (r.tid && tt_thread_tid_stopped(r.tid, false)))
            n++;
    }
    return n;
}

struct Win32 {
    HANDLE (WINAPI *CreateEventW)(void *, BOOL, BOOL, const WCHAR *);
    BOOL (WINAPI *SetEvent)(HANDLE);
    BOOL (WINAPI *CloseHandle)(HANDLE);
    DWORD (WINAPI *MsgWaitForMultipleObjectsEx)(DWORD, const HANDLE *, DWORD, DWORD, DWORD);
    BOOL (WINAPI *PeekMessageW)(void *, void *, UINT, UINT, UINT);
    BOOL (WINAPI *TranslateMessage)(const void *);
    LRESULT (WINAPI *DispatchMessageW)(const void *);
};

#define RTWQ_CACHED_BUILTIN(dll, name) ({ static void *tt_cached_slot_ = nullptr; tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); })
static Win32 g_w32_val = {};
static uint32_t g_w32_ready = 0;
static pthread_mutex_t g_w32_mu = PTHREAD_MUTEX_INITIALIZER;
static WINAPI __attribute__((noinline, cold)) const Win32 *w32_init_cold(void)
{
    tt::SysvScopedLock l(g_w32_mu);
    if (!__atomic_load_n(&g_w32_ready, __ATOMIC_RELAXED)) {
        g_w32_val = {
            (decltype(Win32::CreateEventW))RTWQ_CACHED_BUILTIN("kernel32", "CreateEventW"),
            (decltype(Win32::SetEvent))RTWQ_CACHED_BUILTIN("kernel32", "SetEvent"),
            (decltype(Win32::CloseHandle))RTWQ_CACHED_BUILTIN("kernel32", "CloseHandle"),
            (decltype(Win32::MsgWaitForMultipleObjectsEx))RTWQ_CACHED_BUILTIN("user32", "MsgWaitForMultipleObjectsEx"),
            (decltype(Win32::PeekMessageW))RTWQ_CACHED_BUILTIN("user32", "PeekMessageW"),
            (decltype(Win32::TranslateMessage))RTWQ_CACHED_BUILTIN("user32", "TranslateMessage"),
            (decltype(Win32::DispatchMessageW))RTWQ_CACHED_BUILTIN("user32", "DispatchMessageW"),
        };
        __atomic_store_n(&g_w32_ready, 1u, __ATOMIC_RELEASE);
    }
    return &g_w32_val;
}
static inline __attribute__((always_inline)) const Win32 &w32()
{
    if (__builtin_expect(__atomic_load_n(&g_w32_ready, __ATOMIC_ACQUIRE) != 0u, 1))
        return g_w32_val;
    return *w32_init_cold();
}

void finish_destroy_user_queue(void *p)
{
    UserQueue *q = (UserQueue *)p;
    if (!q || tt_unwind_ending) return;
    tt::UnwindUndo retry(q, finish_destroy_user_queue);
    while (!q->items.empty()) {
        IMFAsyncResult_ *r = q->items.front().r;
        q->items.pop_front();
        if (r && tt_probe_com_slots(r, { 2 }, false)) { tt::AppCall app; r->Release(); }
    }
    DWORD target = (q->type == WQ_SERIAL) ? q->target_id : 0;
    retry.end();
    if (q->wake) w32().CloseHandle(q->wake);
    pthread_cond_destroy(&q->idle);
    pthread_mutex_destroy(&q->m);
    delete q;
    if (target) tt_rtwq_unlock_work_queue(target);
}

void unref_queue_finish_last(UserQueue *q)
{
    tt::UnwindUndo u(q, finish_destroy_user_queue);
    while (!q->items.empty()) {
        IMFAsyncResult_ *r = q->items.front().r;
        q->items.pop_front();
        if (r && tt_probe_com_slots(r, { 2 }, false)) { tt::AppCall app; r->Release(); }
    }
    DWORD target = (q->type == WQ_SERIAL) ? q->target_id : 0;
    u.end();
    if (q->wake) w32().CloseHandle(q->wake);
    pthread_cond_destroy(&q->idle);
    pthread_mutex_destroy(&q->m);
    delete q;
    if (target) tt_rtwq_unlock_work_queue(target);
}

void unref_queue(UserQueue *q)
{
    if (__atomic_sub_fetch(&q->refs, 1, __ATOMIC_ACQ_REL)) return;
    unref_queue_finish_last(q);
}
void unref_queue_host_only(UserQueue *q)
{
    LONG cur = __atomic_load_n(&q->refs, __ATOMIC_ACQUIRE);
    while (cur > 1 && !__atomic_compare_exchange_n(&q->refs, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
}

WINAPI UserQueue *find_queue_locked(DWORD id)
{
    auto it = user_queues.find(id);
    return it != user_queues.end() ? it->second : nullptr;
}

UserQueue *find_queue(DWORD id)
{
    tt::SysvScopedRdLock l(queues_lock);
    UserQueue *q = find_queue_locked(id);
    if (q) __atomic_add_fetch(&q->refs, 1, __ATOMIC_ACQ_REL);
    return q;
}

DWORD alloc_queue_id_locked(void)
{
    for (;;) {
        DWORD id = next_queue++;
        if (next_queue == 0xFFFFFFFF) next_queue = 0x10000;
        if (!find_queue_locked(id)) return id;
    }
}

void ensure_handover_helper(void);
DWORD publish_queue(UserQueue *q)
{
    ensure_handover_helper();
    tt::SysvScopedWrLock l(queues_lock);
    if (!tt::try_hash_insert_probe(user_queues)) return 0;
    q->id = alloc_queue_id_locked();
    user_queues.emplace(q->id, q);
    return q->id;
}

/* runs r, or q's next item (r null); false: there was none, or the queue is gone. The callback may end its thread (bug: the
 * queue then counted it as running for ever, and what destroys the queue waited for it) */
bool call_item(UserQueue *q, IMFAsyncResult_ *r)
{
    static constexpr auto done = [](UserQueue *p) { p->running--; if (p->dead) pthread_cond_broadcast(&p->idle); };   /* p->m held */
    drain_retired_run_toks();
    uint64_t my_fid = tt_fiber_id();
    pid_t my_tid = tt_current()->tid;
    uintptr_t run_id = alloc_runner_id();
    tt::UnwindUndo tok_u(nullptr, [](void *p) { retire_run_tok((QueueRunTok *)p); }, true);
    QueueRunTok *tok = nullptr;
    {
        tt::NoStop ns;
        tok = run_tok_pool.alloc();
        if (tok) {
            tok->q = q;
            tok->id = run_id;
            tok->next_retired = nullptr;
            tok_u.held(tok);
        }
    }
    tt::UnwindUndo ended(nullptr, [](void *p) {
        if (!p) return;
        uintptr_t raw = (uintptr_t)p;
        QueueRunTok *t = (raw & 1u) ? nullptr : (QueueRunTok *)p;
        UserQueue *uq = t ? t->q : (UserQueue *)(raw & ~(uintptr_t)1u);
        tt_mutex_lock_plain(&uq->m);
        if (t) runner_pop_locked(uq->runners, t->id);
        done(uq);
        tt_mutex_unlock_plain(&uq->m);
        if (t) retire_run_tok(t);
    }, true);
    bool pushed = false, run = false;
    {
        tt::SysvScopedLock l(q->m);
        if (!r && (q->dead || q->items.empty())) { q->draining = false; }
        else if (!q->dead) {
            if (!r) { r = q->items.front().r; q->items.pop_front(); }
            q->running++;
            pushed = tok && runner_push_locked(q->runners, run_id, my_fid, my_tid);
            tt::NoStop ns;
            if (pushed) { tok_u.held(nullptr); ended.held(tok); }
            else ended.held((void *)((uintptr_t)q | 1u));
            run = true;
        }
    }
    if (tok && !pushed) {
        tt::NoStop ns;
        tok_u.end();
        tok->q = nullptr;
        tok->id = 0;
        run_tok_pool.free(tok);
        tok = nullptr;
    }
    if (!run) return false;
    MmcssInfo info;
    void *mmcss_tok = snapshot_queue_mmcss(q, &info) ? tt_mmcss_begin_w(info.cls, info.priority) : nullptr;
    tt::UnwindUndo mmcss_undo(mmcss_tok, tt_mmcss_end);
    invoke_result(r);
    if (mmcss_tok) { mmcss_undo.end(); tt_mmcss_end(mmcss_tok); }
    {
        tt::SysvScopedLock l(q->m);
        if (pushed) runner_pop_locked(q->runners, run_id);
        done(q);
        tt::NoStop ns;
        if (pushed) tok_u.held(tok);
        ended.end();
    }
    if (tok) {
        tt::NoStop ns;
        tok_u.end();
        tok->q = nullptr;
        tok->id = 0;
        run_tok_pool.free(tok);
    }
    return true;
}

struct SysItem { SysItem *free_next = nullptr; DWORD queue = 0; IMFAsyncResult_ *r = nullptr; };
static NodePool<SysItem, 128> sys_item_pool;
void run_sys(void *p)
{
    SysItem *it = (SysItem *)p;
    DWORD queue = it->queue;
    IMFAsyncResult_ *r = it->r;
    sys_item_pool.free(it);
    MmcssInfo info;
    void *mmcss_tok = snapshot_sys_mmcss(queue, &info) ? tt_mmcss_begin_w(info.cls, info.priority) : nullptr;
    tt::UnwindUndo mmcss_undo(mmcss_tok, tt_mmcss_end);
    invoke_result(r);
    if (mmcss_tok) { mmcss_undo.end(); tt_mmcss_end(mmcss_tok); }
}
WINAPI DWORD sys_work_thunk(void *p)
{
    bool com_ok = rtwq_com_mta_enter();
    tt::UnwindUndo com_undo(com_ok ? (void *)1 : nullptr, rtwq_com_mta_leave);
    run_sys(p);
    if (com_ok) { com_undo.end(); rtwq_com_mta_leave((void *)1); }
    return 0;
}

struct MtItem { MtItem *free_next = nullptr; UserQueue *q = nullptr; IMFAsyncResult_ *r = nullptr; };
static NodePool<MtItem, 128> mt_item_pool;
void run_mt(void *p)
{
    tt::UnwindUndo ended(nullptr, [](void *x) { if (x) unref_queue((UserQueue *)x); });
    tt::UnwindUndo end_host(nullptr, [](void *x) { if (x && tt_unwind_ending) unref_queue_host_only((UserQueue *)x); }, true);
    MtItem *it = (MtItem *)p;
    UserQueue *q = it->q;
    IMFAsyncResult_ *r = it->r;
    {
        tt::NoSuspend ns;
        ended.held(q);
        end_host.held(q);
    }
    mt_item_pool.free(it);
    if (!call_item(q, r) && tt_probe_com_slots(r, { 2 }, false)) { tt::AppCall app; r->Release(); }
    bool last = false;
    {
        tt::NoSuspend ns;
        end_host.end();
        ended.end();
        last = (__atomic_sub_fetch(&q->refs, 1, __ATOMIC_ACQ_REL) == 0);
    }
    if (last) unref_queue_finish_last(q);
}
WINAPI DWORD mt_work_thunk(void *p)
{
    bool com_ok = rtwq_com_mta_enter();
    tt::UnwindUndo com_undo(com_ok ? (void *)1 : nullptr, rtwq_com_mta_leave);
    run_mt(p);
    if (com_ok) { com_undo.end(); rtwq_com_mta_leave((void *)1); }
    return 0;
}

static int g_rtwq_fail_handover = -1;
static WINAPI __attribute__((noinline, cold)) bool rtwq_test_fail_handover_init(void)
{
    int v = (getenv("TITANIA_TEST_HOOKS") && getenv("TITANIA_TEST_RTWQ_FAIL_HANDOVER")) ? 1 : 0;
    __atomic_store_n(&g_rtwq_fail_handover, v, __ATOMIC_RELEASE);
    return v != 0;
}
static inline bool rtwq_test_fail_handover(void)
{
    int v = __atomic_load_n(&g_rtwq_fail_handover, __ATOMIC_ACQUIRE);
    if (__builtin_expect(v >= 0, 1)) return v != 0;
    return rtwq_test_fail_handover_init();
}

void drain_queue(void *p);
bool start_window_thread(UserQueue *q);
void serial_advance(UserQueue *sq);

/* Dedicated host handover helper: started once on a clean thread so at_end=true TerminateThread unwinds
 * never allocate (new Work) or spawn threads inside tt_unwind_ending / tt_nosuspend. */
void *rtwq_handover_thread(void *)
{
    for (;;) {
        UserQueue *uq = nullptr;
        uint8_t kind = HO_NONE;
        {
            tt::SysvScopedLock l(ho_lock);
            while (!ho_head) pthread_cond_wait(&ho_cv, &ho_lock);
            uq = ho_head;
            ho_head = uq->ho_next;
            if (!ho_head) ho_tail = nullptr;
            uq->ho_next = nullptr;
            kind = uq->ho_kind;
            uq->ho_kind = HO_NONE;
        }
        bool ok = false;
        if (!tt_process_is_terminating() && !rtwq_test_fail_handover()) {
            if (kind == HO_DRAIN) {
                ok = queue_work_host(drain_queue, uq);
            } else if (kind == HO_WINDOW) {
                ok = queue_work_host([](void *o) {
                    UserQueue *q = (UserQueue *)o;
                    bool dead = false;
                    { tt::SysvScopedLock l(q->m); dead = q->dead; }
                    if (dead || tt_process_is_terminating() || rtwq_test_fail_handover() || !start_window_thread(q))
                        unref_queue(q);
                }, uq);
            } else if (kind == HO_SERIAL) {
                ok = queue_work_host([](void *o) {
                    UserQueue *q = (UserQueue *)o;
                    if (!tt_process_is_terminating()) serial_advance(q);
                    unref_queue(q);
                }, uq);
            }
        }
        if (!ok) {
            if (kind == HO_DRAIN || kind == HO_SERIAL) {
                tt::SysvScopedLock l(uq->m);
                uq->draining = false;
                if (uq->dead) pthread_cond_broadcast(&uq->idle);
            }
            unref_queue_host_only(uq);
        }
    }
    return nullptr;
}

void ensure_handover_helper(void)
{
    if (__atomic_load_n(&ho_started, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock l(ho_lock);
    if (ho_started || tt_process_is_terminating()) return;
    pthread_t t;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 256 << 10);
    int rc = pthread_create(&t, &a, rtwq_handover_thread, nullptr);
    pthread_attr_destroy(&a);
    if (rc == 0) __atomic_store_n(&ho_started, true, __ATOMIC_RELEASE);
}

bool enqueue_handover_plain(UserQueue *uq, uint8_t kind)
{
    tt_mutex_lock_plain(&ho_lock);
    if (!ho_started || uq->ho_kind != HO_NONE) {
        tt_mutex_unlock_plain(&ho_lock);
        return false;
    }
    uq->ho_kind = kind;
    uq->ho_next = nullptr;
    if (ho_tail) ho_tail->ho_next = uq;
    else ho_head = uq;
    ho_tail = uq;
    pthread_cond_broadcast(&ho_cv);
    tt_mutex_unlock_plain(&ho_lock);
    return true;
}

void drain_queue(void *p)
{
    UserQueue *q = (UserQueue *)p;
    /* a callback ended the thread or unwound: another worker runs the other items with this one's reference;
     * on handover failure (OOM or process exit), clear draining and drop the reference cleanly */
    tt::UnwindUndo guest_ended(q, [](void *o) {
        UserQueue *uq = (UserQueue *)o;
        if (tt_process_is_terminating() || rtwq_test_fail_handover() || !queue_work(drain_queue, o)) {
            { tt::SysvScopedLock l(uq->m); uq->draining = false; if (uq->dead) pthread_cond_broadcast(&uq->idle); }
            unref_queue(uq);
        }
    });
    tt::UnwindUndo host_ended(q, [](void *o) {
        if (!tt_unwind_ending) return;
        UserQueue *uq = (UserQueue *)o;
        if (tt_process_is_terminating() || rtwq_test_fail_handover() || !enqueue_handover_plain(uq, HO_DRAIN)) {
            tt_mutex_lock_plain(&uq->m);
            uq->draining = false;
            if (uq->dead) pthread_cond_broadcast(&uq->idle);
            tt_mutex_unlock_plain(&uq->m);
            unref_queue_host_only(uq);
        }
    }, true);
    while (call_item(q, nullptr)) {}
    host_ended.end();
    guest_ended.end();
    unref_queue(q);
}

void window_queue(void *p)
{
    UserQueue *q = (UserQueue *)p;
    tt::UnwindUndo guest_ended(q, [](void *o) {
        UserQueue *uq = (UserQueue *)o;
        if (tt_process_is_terminating() || rtwq_test_fail_handover() || !start_window_thread(uq))
            unref_queue(uq);
    });
    tt::UnwindUndo host_ended(q, [](void *o) {
        if (!tt_unwind_ending) return;
        UserQueue *uq = (UserQueue *)o;
        if (tt_process_is_terminating() || rtwq_test_fail_handover() || !enqueue_handover_plain(uq, HO_WINDOW))
            unref_queue_host_only(uq);
    }, true);
    const Win32 &w = w32();
    bool com_ok = rtwq_com_mta_enter();
    tt::UnwindUndo com_undo(com_ok ? (void *)1 : nullptr, rtwq_com_mta_leave);
    struct MsgBuf { alignas(8) unsigned char b[64]; };   /* MSG */
    {
        tt::GuestScratch<MsgBuf> msg;
        if (msg) {
            tt::UnwindUndo msg_undo(msg.heap ? (void *)msg.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
            w.PeekMessageW(msg.get(), nullptr, 0, 0, 0);
            for (;;) {
                while (call_item(q, nullptr)) {}
                {
                    tt::SysvScopedLock l(q->m);
                    if (q->dead || (q->closing && q->items.empty())) break;
                }
                w.MsgWaitForMultipleObjectsEx(1, &q->wake, 0xFFFFFFFF, 0x04FF /* QS_ALLINPUT */, 4 /* MWMO_INPUTAVAILABLE */);
                while (w.PeekMessageW(msg.get(), nullptr, 0, 0, 1 /* PM_REMOVE */)) { w.TranslateMessage(msg.get()); w.DispatchMessageW(msg.get()); }
            }
        }
    }
    if (com_ok) { com_undo.end(); rtwq_com_mta_leave((void *)1); }
    host_ended.end();
    guest_ended.end();
    unref_queue(q);
}
WINAPI DWORD window_thread(void *q) { window_queue(q); return 0; }
bool start_window_thread(UserQueue *q)
{
    ensure_handover_helper();
    DWORD err;
    HANDLE t = tt_thread_create_internal(0, window_thread, q, 0, nullptr, &err);
    if (t) {
        if (tt::Ref ho = tt::handle(t, TT_OBJ_THREAD)) tt_handle_close_if(t, ho.get());
    }
    return t != nullptr;
}

HRESULT put_result(DWORD queue, IMFAsyncResult_ *r, LONG priority = 0);
HRESULT dispatch_serial_item(UserQueue *sq, IMFAsyncResult_ *inner, LONG priority, bool release_on_fail);
/* Advances sq after sq->running was already decremented: pops and dispatches the next queued item,
 * or clears sq->draining if empty/dead. Must run off tt_nosuspend (may release guest COM on failure). */
void serial_advance(UserQueue *sq)
{
    WorkEntry next = { nullptr, 0 };
    {
        tt::SysvScopedLock l(sq->m);
        if (sq->dead) {
            sq->draining = false;
            pthread_cond_broadcast(&sq->idle);
        } else if (!sq->items.empty()) {
            next = sq->items.front();
            sq->items.pop_front();
            __atomic_add_fetch(&sq->refs, 1, __ATOMIC_ACQ_REL);
        } else {
            sq->draining = false;
        }
    }
    if (next.r) (void)dispatch_serial_item(sq, next.r, next.priority, true);
}
/* an item of the serial queue sq is over: the next one's turn. ended guards end with the count, under the lock */
void serial_done(UserQueue *sq, uintptr_t run_id, QueueRunTok *tok, tt::UnwindUndo *tok_u, tt::UnwindUndo *host_ended, tt::UnwindUndo *guest_ended)
{
    WorkEntry next = { nullptr, 0 };
    {
        tt::SysvScopedLock l(sq->m);
        if (run_id > 1u) runner_pop_locked(sq->runners, run_id);
        sq->running--;
        if (sq->dead) {
            sq->draining = false;
            pthread_cond_broadcast(&sq->idle);
        } else if (!sq->items.empty()) {
            next = sq->items.front();
            sq->items.pop_front();
            __atomic_add_fetch(&sq->refs, 1, __ATOMIC_ACQ_REL);
        } else {
            sq->draining = false;
        }
        tt::NoStop ns;
        if (tok && tok_u) tok_u->held(tok);
        if (host_ended) host_ended->end();
        if (guest_ended) guest_ended->end();
    }
    if (tok && tok_u) {
        tt::NoStop ns;
        tok_u->end();
        tok->q = nullptr;
        tok->id = 0;
        run_tok_pool.free(tok);
    }
    if (next.r) (void)dispatch_serial_item(sq, next.r, next.priority, true);
}

/* Bounded lock-free raw-block pool for SerialStepCallback (fallback to ::operator new/delete). */
static constexpr unsigned SERIAL_STEP_POOL_CAP = 64;
static void *g_serial_step_pool[SERIAL_STEP_POOL_CAP];
static int32_t g_serial_step_pool_n = 0;
static uint32_t g_serial_step_pool_hint = 0;
static void *serial_step_pool_try_pop(void)
{
    if (__atomic_load_n(&g_serial_step_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_serial_step_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < SERIAL_STEP_POOL_CAP; i++) {
        unsigned idx = (start + i) & (SERIAL_STEP_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_serial_step_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (void *p = __atomic_exchange_n(&g_serial_step_pool[idx], (void *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_serial_step_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_serial_step_pool_hint, idx, __ATOMIC_RELAXED);
            return p;
        }
    }
    return nullptr;
}
static bool serial_step_pool_try_push(void *p)
{
    if (!p || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_serial_step_pool_n, __ATOMIC_RELAXED) >= (int32_t)SERIAL_STEP_POOL_CAP) return false;
    unsigned start = __atomic_load_n(&g_serial_step_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < SERIAL_STEP_POOL_CAP; i++) {
        unsigned idx = (start + i) & (SERIAL_STEP_POOL_CAP - 1u);
        if (__atomic_load_n(&g_serial_step_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        void *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_serial_step_pool[idx], &exp, p, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_serial_step_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_serial_step_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}
static void serial_step_pool_drain(void)
{
    while (void *p = serial_step_pool_try_pop()) ::operator delete(p);
}

/* Serial-queue bridge: executes one serial item on the serial queue's target queue, then
 * advances to the next queued item in priority-then-FIFO order. Holds a reference on `sq` and
 * owns `inner` until invoked or dropped. */
class SerialStepCallback final : public IMFAsyncCallback_ {
    LONG refs_ = 1;
    UserQueue *sq_;
    IMFAsyncResult_ *inner_;
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector, visibility("hidden"))) destroy_cold(uintptr_t self_raw, uintptr_t)
    {
        /* If the target queue was shut down before Invoke ran, delete self first (100% host-only),
         * then clear draining and guard sq_ unref so a guest SEH unwind inside drop->Release()
         * cannot leak self, leak sq_, or stall destroy_queue. */
        auto *self = reinterpret_cast<SerialStepCallback *>(self_raw);
        UserQueue *sq = self->sq_;
        IMFAsyncResult_ *drop = self->inner_;
        self->sq_ = nullptr;
        self->inner_ = nullptr;
        delete self;
        if (drop) {
            tt::UnwindUndo q_u(nullptr, [](void *p) { if (p) unref_queue((UserQueue *)p); });
            tt::UnwindUndo q_hu(nullptr, [](void *p) { if (p && tt_unwind_ending) unref_queue_host_only((UserQueue *)p); }, true);
            {
                tt::SysvScopedLock l(sq->m);
                sq->draining = false;
                if (sq->dead) pthread_cond_broadcast(&sq->idle);
                q_u.held(sq);
                q_hu.held(sq);
            }
            if (tt_probe_com_slots(drop, { 2 }, false)) { tt::AppCall app; drop->Release(); }
            bool last = false;
            {
                tt::NoSuspend ns;
                q_hu.end();
                q_u.end();
                last = (__atomic_sub_fetch(&sq->refs, 1, __ATOMIC_ACQ_REL) == 0);
            }
            if (last) unref_queue_finish_last(sq);
            return 0;
        }
        if (sq) unref_queue(sq);
        return 0;
    }
public:
    static void *operator new(size_t n, const std::nothrow_t &) noexcept
    {
        if (n == sizeof(SerialStepCallback)) {
            if (void *p = serial_step_pool_try_pop()) return p;
        }
        return ::operator new(n, std::nothrow);
    }
    static void operator delete(void *p) noexcept
    {
        if (!p) return;
        if (!serial_step_pool_try_push(p)) ::operator delete(p);
    }
    static void operator delete(void *p, size_t n) noexcept
    {
        if (!p) return;
        if (n == sizeof(SerialStepCallback) && serial_step_pool_try_push(p)) return;
        ::operator delete(p);
    }
    static void operator delete(void *p, const std::nothrow_t &) noexcept
    {
        operator delete(p);
    }
    SerialStepCallback(UserQueue *sq, IMFAsyncResult_ *inner) : sq_(sq), inner_(inner) {}
    void detach_inner() { inner_ = nullptr; }
    ~SerialStepCallback() = default;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = tt_com_qi_check1(tt_refiid_ptr(iid), out, &IID_IMFAsyncCallback, true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<IMFAsyncCallback_ *>(this), static_cast<IMFAsyncCallback_ *>(this));
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(destroy_cold, this, 0);
        return (ULONG)r;
    }
    HRESULT WINAPI GetParameters(DWORD *flags, DWORD *queue) override
    {
        if (flags) *flags = 0;
        if (queue) *queue = sq_->target_id;
        return S_OK;
    }
    HRESULT WINAPI Invoke(IMFAsyncResult_ *wrapper) override
    {
        (void)wrapper;
        IMFAsyncResult_ *inner = inner_;
        inner_ = nullptr;
        if (!inner) return S_OK;
        /* On normal SEH unwind: host_ended drops running (host-only), then guest_ended advances & unrefs off tt_nosuspend.
         * On TerminateThread (tt_unwind_ending): only host_ended runs, handing advance+unref off to a clean worker thread. */
        tt::UnwindUndo guest_ended(nullptr, [](void *p) {
            if (!p) return;
            UserQueue *sq = (UserQueue *)p;
            tt::UnwindUndo q_u(sq, [](void *x) { unref_queue((UserQueue *)x); });
            if (!tt_process_is_terminating()) serial_advance(sq);
            q_u.end();
            unref_queue(sq);
        });
        drain_retired_run_toks();
        uint64_t my_fid = tt_fiber_id();
        pid_t my_tid = tt_current()->tid;
        uintptr_t run_id = alloc_runner_id();
        tt::UnwindUndo tok_u(nullptr, [](void *p) { retire_run_tok((QueueRunTok *)p); }, true);
        QueueRunTok *tok = nullptr;
        {
            tt::NoStop ns;
            tok = run_tok_pool.alloc();
            if (tok) {
                tok->q = sq_;
                tok->id = run_id;
                tok->next_retired = nullptr;
                tok_u.held(tok);
            }
        }
        tt::UnwindUndo host_ended(nullptr, [](void *p) {
            if (!p) return;
            uintptr_t raw = (uintptr_t)p;
            QueueRunTok *t = (raw & 1u) ? nullptr : (QueueRunTok *)p;
            UserQueue *sq = t ? t->q : (UserQueue *)(raw & ~(uintptr_t)1u);
            bool need_worker = false;
            tt_mutex_lock_plain(&sq->m);
            if (t) runner_pop_locked(sq->runners, t->id);
            sq->running--;
            if (sq->dead) {
                sq->draining = false;
                pthread_cond_broadcast(&sq->idle);
            } else if (tt_unwind_ending) {
                if (!tt_process_is_terminating() && !sq->items.empty()) need_worker = true;
                else sq->draining = false;
            }
            tt_mutex_unlock_plain(&sq->m);
            if (t) retire_run_tok(t);
            if (tt_unwind_ending) {
                if (need_worker) {
                    if (rtwq_test_fail_handover() || !enqueue_handover_plain(sq, HO_SERIAL)) {
                        tt_mutex_lock_plain(&sq->m);
                        sq->draining = false;
                        if (sq->dead) pthread_cond_broadcast(&sq->idle);
                        tt_mutex_unlock_plain(&sq->m);
                        unref_queue_host_only(sq);
                    }
                } else {
                    unref_queue_host_only(sq);
                }
            }
        }, true);
        bool dead, pushed = false;
        {
            tt::SysvScopedLock l(sq_->m);
            dead = sq_->dead;
            if (!dead) {
                sq_->running++;
                pushed = tok && runner_push_locked(sq_->runners, run_id, my_fid, my_tid);
                tt::NoStop ns;
                guest_ended.held(sq_);
                if (pushed) { tok_u.held(nullptr); host_ended.held(tok); }
                else host_ended.held((void *)((uintptr_t)sq_ | 1u));
            } else {
                sq_->draining = false;
                pthread_cond_broadcast(&sq_->idle);
            }
        }
        if (tok && !pushed) {
            tt::NoStop ns;
            tok_u.end();
            tok->q = nullptr;
            tok->id = 0;
            run_tok_pool.free(tok);
            tok = nullptr;
        }
        if (dead) {
            if (tt_probe_com_slots(inner, { 2 }, false)) { tt::AppCall app; inner->Release(); }
            return S_OK;
        }
        MmcssInfo info;
        void *mmcss_tok = snapshot_queue_mmcss(sq_, &info) ? tt_mmcss_begin_w(info.cls, info.priority) : nullptr;
        tt::UnwindUndo mmcss_undo(mmcss_tok, tt_mmcss_end);
        invoke_result(inner);
        if (mmcss_tok) { mmcss_undo.end(); tt_mmcss_end(mmcss_tok); }
        serial_done(sq_, pushed ? run_id : 0u, pushed ? tok : nullptr, &tok_u, &host_ended, &guest_ended);
        return S_OK;
    }
};

/* Caller already incremented sq->refs and owns `inner`. */
HRESULT dispatch_serial_item(UserQueue *sq, IMFAsyncResult_ *inner, LONG priority, bool release_on_fail)
{
    SerialStepCallback *cb = new (std::nothrow) SerialStepCallback(sq, inner);
    if (!cb) {
        {
            tt::SysvScopedLock l(sq->m);
            sq->draining = false;
            if (sq->dead) pthread_cond_broadcast(&sq->idle);
        }
        unref_queue(sq);
        if (release_on_fail && inner && tt_probe_com_slots(inner, { 2 }, false)) { tt::AppCall app; inner->Release(); }
        return E_OUTOFMEMORY;
    }
    AsyncResult *wrap = AsyncResult::create_sysv(nullptr, cb, nullptr, false);
    if (!wrap) {
        if (!release_on_fail) {
            cb->detach_inner();
            tt::SysvScopedLock l(sq->m);
            sq->draining = false;
            if (sq->dead) pthread_cond_broadcast(&sq->idle);
        }
        cb->Release();
        return E_OUTOFMEMORY;
    }
    cb->Release();   /* wrap holds cb */
    HRESULT hr = put_result(sq->target_id, wrap, priority);
    if (hr < 0) wrap->Release();   /* ~SerialStepCallback releases inner & clears draining */
    return S_OK;
}

HRESULT put_result(DWORD queue, IMFAsyncResult_ *r, LONG priority)
{
    if (queue <= 0xFFFFu || queue == 0xFFFFFFFFu) {
        DWORD sys_q = (queue <= 7u || queue == 0xFFFFFFFFu) ? queue : 1u;
        SysItem *si = sys_item_pool.alloc();
        if (!si) return E_OUTOFMEMORY;
        si->queue = sys_q;
        si->r = r;
        if (!queue_work_raw(sys_work_thunk, si)) run_sys(si);
        return S_OK;
    }
    UserQueue *q = find_queue(queue);
    if (!q) return RTWQ_E_INVALID_WORKQUEUE;
    bool start = false;
    IMFAsyncResult_ *serial_first = nullptr;
    {
        tt::SysvScopedLock l(q->m);
        if (q->dead) { l.unlock(); unref_queue(q); return RTWQ_E_INVALID_WORKQUEUE; }
        if (q->type == WQ_MULTITHREADED) {
            l.unlock();
            MtItem *mi = mt_item_pool.alloc();
            if (!mi) { unref_queue(q); return E_OUTOFMEMORY; }
            mi->q = q;
            mi->r = r;
            if (!queue_work_raw(mt_work_thunk, mi)) run_mt(mi);
            return S_OK;
        }
        if (q->type == WQ_SERIAL) {
            if (!q->draining) {
                q->draining = true;
                serial_first = r;
                __atomic_add_fetch(&q->refs, 1, __ATOMIC_ACQ_REL);
            } else if (!insert_work_locked(q, r, priority)) {
                l.unlock();
                unref_queue(q);
                return E_OUTOFMEMORY;
            }
        } else {
            if (!insert_work_locked(q, r, priority)) {
                l.unlock();
                unref_queue(q);
                return E_OUTOFMEMORY;
            }
            if (q->type == WQ_STANDARD && !q->draining) {
                q->draining = start = true;
                __atomic_add_fetch(&q->refs, 1, __ATOMIC_ACQ_REL);
            }
        }
    }
    HRESULT hr = S_OK;
    if (serial_first) hr = dispatch_serial_item(q, serial_first, priority, false);
    else if (start) tt_mf_queue_work(drain_queue, q);
    else if (q->type == WQ_WINDOW) w32().SetEvent(q->wake);
    unref_queue(q);
    return hr;
}

void invoke_async_take(IMFAsyncResult_ *r, LONG priority = 0, IMFAsyncCallback_ *cb_hint = nullptr)
{
    tt::UnwindUndo r_u(r, [](void *x) { tt::com_release_safe(static_cast<IMFAsyncResult_ *>(x)); });
    DWORD flags = 0, queue = 1 /* RTWQ_CALLBACK_QUEUE_STANDARD */;
    IMFAsyncCallback_ *cb = cb_hint ? cb_hint : result_callback(r);
    HRESULT hr = E_FAIL;
    if (cb && tt_probe_com_slots(cb, { 3 }, false)) { tt::AppCall app; hr = cb->GetParameters(&flags, &queue); }   /* callers can hold their own locks */
    r_u.end();
    if (hr < 0) queue = 1;
    if (put_result(queue, r, priority) < 0 && put_result(1, r, priority) < 0) {
        if (tt_probe_com_slots(r, { 2 }, false)) { tt::AppCall app; r->Release(); }
    }
}

void drop_work_entries(std::deque<WorkEntry> *d)
{
    while (!d->empty()) {
        IMFAsyncResult_ *r = d->front().r;
        d->pop_front();
        if (r && tt_probe_com_slots(r, { 2 }, false)) { tt::AppCall app; r->Release(); }
    }
}

void destroy_queue(UserQueue *q, bool drop_items = true)
{
    if (!drop_items) {
        {
            tt::SysvScopedLock l(q->m);
            q->closing = true;
            if (q->wake) w32().SetEvent(q->wake);
        }
        unref_queue(q);
        return;
    }
    tt::UnwindUndo q_undo(q, [](void *p) { unref_queue((UserQueue *)p); });
    tt::UnwindUndo q_host_undo(q, [](void *p) { if (tt_unwind_ending) unref_queue_host_only((UserQueue *)p); }, true);
    {
        constexpr size_t dq_probe = sizeof(std::deque<WorkEntry>) + (sizeof(WorkEntry) > 512u ? sizeof(WorkEntry) : 512u) + 16u * sizeof(void *);
        bool drained = false;
        if (tt::try_alloc_probe(dq_probe)) {
            tt::Box<std::deque<WorkEntry>, drop_work_entries> dropped;
            if (dropped) {
                {
                    tt::SysvScopedLock l(q->m);
                    q->dead = true;
                    dropped->swap(q->items);
                    if (q->wake) w32().SetEvent(q->wake);
                }
                drop_work_entries(dropped.p);
                drained = true;
            }
        }
        if (!drained) {
            {
                tt::SysvScopedLock l(q->m);
                q->dead = true;
                if (q->wake) w32().SetEvent(q->wake);
            }
            for (;;) {
                IMFAsyncResult_ *r = nullptr;
                {
                    tt::SysvScopedLock l(q->m);
                    if (q->items.empty()) break;
                    r = q->items.front().r;
                    q->items.pop_front();
                }
                if (r && tt_probe_com_slots(r, { 2 }, false)) { tt::AppCall app; r->Release(); }
            }
        }
    }
    tt_undo_left_below();
    bool last = false;
    {
        tt::SysvScopedLock l(q->m);
        while (q->running > count_skippable_runners_locked(q->runners) && !tt_process_is_shutting_down())
            tt::cond_wait_answering(&q->idle, &q->m);
        q_host_undo.end();
        q_undo.end();
        last = (__atomic_sub_fetch(&q->refs, 1, __ATOMIC_ACQ_REL) == 0);
    }
    if (last) unref_queue_finish_last(q);
}

/* ================================================================== scheduled, waiting, periodic items */

constexpr ULONGLONG KEY_SCHEDULED = 1ull << 32, KEY_WAITING = 2ull << 32, KEY_PERIODIC = 4ull << 32;
constexpr int PERIODIC_STOPPED = 1 << 30;

struct TimedItem {
    ULONGLONG key = 0;
    IMFAsyncResult_ *r = nullptr;      /* one-shot items */
    void *tp = nullptr;                /* PTP_TIMER or PTP_WAIT (nullable for wait with hEvent == NULL) */
    void *cb = nullptr;                /* periodic callback pointer */
    tt::IUnknown *ctx = nullptr;
    int refs = 0;                      /* periodic items: atomic table + active callbacks (bit 30 = PERIODIC_STOPPED) */
    LONG priority = 0;                 /* waiting work item priority */
    int mem_refs = 0;                  /* periodic items: atomic 1 for payload + 1 for timer teardown */
    TimedItem *next_retired = nullptr;
};

static constexpr unsigned TIMED_ITEM_POOL_CAP = 64;
static TimedItem *g_timed_item_pool[TIMED_ITEM_POOL_CAP];
static int32_t g_timed_item_pool_n = 0;
static uint32_t g_timed_item_pool_hint = 0;
static TimedItem *timed_item_pool_try_pop(void)
{
    if (__atomic_load_n(&g_timed_item_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_timed_item_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < TIMED_ITEM_POOL_CAP; i++) {
        unsigned idx = (start + i) & (TIMED_ITEM_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_timed_item_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (TimedItem *it = __atomic_exchange_n(&g_timed_item_pool[idx], (TimedItem *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_timed_item_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_timed_item_pool_hint, idx, __ATOMIC_RELAXED);
            return it;
        }
    }
    return nullptr;
}
static bool timed_item_pool_try_push(TimedItem *it)
{
    if (!it || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_timed_item_pool_n, __ATOMIC_RELAXED) >= (int32_t)TIMED_ITEM_POOL_CAP) return false;
    *it = {};
    unsigned start = __atomic_load_n(&g_timed_item_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < TIMED_ITEM_POOL_CAP; i++) {
        unsigned idx = (start + i) & (TIMED_ITEM_POOL_CAP - 1u);
        if (__atomic_load_n(&g_timed_item_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        TimedItem *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_timed_item_pool[idx], &exp, it, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_timed_item_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_timed_item_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}
static TimedItem *timed_item_alloc(ULONGLONG key, IMFAsyncResult_ *r, void *cb, tt::IUnknown *ctx, int refs, LONG prio, int mem_refs)
{
    TimedItem *it = timed_item_pool_try_pop();
    if (!it) it = new (std::nothrow) TimedItem();
    if (it) *it = { key, r, nullptr, cb, ctx, refs, prio, mem_refs, nullptr };
    return it;
}
static void timed_item_recycle(TimedItem *it)
{
    if (!it) return;
    if (!timed_item_pool_try_push(it)) delete it;
}
static void timed_item_pool_drain(void)
{
    while (TimedItem *it = timed_item_pool_try_pop()) delete it;
}

pthread_mutex_t timed_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t periodic_idle = PTHREAD_COND_INITIALIZER;
int active_periodic = 0;
int periodic_waiters = 0;
std::vector<TimedItem *> timed_items;
DWORD next_timed_key = 0;

std::vector<QueueRunner> active_periodic_runners;   /* protected by timed_lock */

/* (waits are set with tt_threadpool_wait_quiet: SetThreadpoolWait raises for a bad handle, and timed_lock is held) */
struct Tp {
    void *(WINAPI *create_timer)(void *cb, void *ctx, void *env);
    void (WINAPI *set_timer)(void *t, const LONGLONG *due, DWORD period, DWORD window);
    void (WINAPI *wait_timer)(void *t, BOOL cancel);
    void (WINAPI *close_timer)(void *t);
    void *(WINAPI *create_wait)(void *cb, void *ctx, void *env);
    void (WINAPI *wait_wait)(void *w, BOOL cancel);
    void (WINAPI *close_wait)(void *w);
    void (WINAPI *disassociate)(void *inst);
};

static Tp g_tp_val = {};
static uint32_t g_tp_ready = 0;
static pthread_mutex_t g_tp_mu = PTHREAD_MUTEX_INITIALIZER;
static WINAPI __attribute__((noinline, cold)) const Tp *tp_init_cold(void)
{
    tt::SysvScopedLock l(g_tp_mu);
    if (!__atomic_load_n(&g_tp_ready, __ATOMIC_RELAXED)) {
        g_tp_val = {
            (decltype(Tp::create_timer))RTWQ_CACHED_BUILTIN("kernel32", "CreateThreadpoolTimer"),
            (decltype(Tp::set_timer))RTWQ_CACHED_BUILTIN("kernel32", "SetThreadpoolTimer"),
            (decltype(Tp::wait_timer))RTWQ_CACHED_BUILTIN("kernel32", "WaitForThreadpoolTimerCallbacks"),
            (decltype(Tp::close_timer))RTWQ_CACHED_BUILTIN("kernel32", "CloseThreadpoolTimer"),
            (decltype(Tp::create_wait))RTWQ_CACHED_BUILTIN("kernel32", "CreateThreadpoolWait"),
            (decltype(Tp::wait_wait))RTWQ_CACHED_BUILTIN("kernel32", "WaitForThreadpoolWaitCallbacks"),
            (decltype(Tp::close_wait))RTWQ_CACHED_BUILTIN("kernel32", "CloseThreadpoolWait"),
            (decltype(Tp::disassociate))RTWQ_CACHED_BUILTIN("kernel32", "DisassociateCurrentThreadFromCallback"),
        };
        __atomic_store_n(&g_tp_ready, 1u, __ATOMIC_RELEASE);
    }
    return &g_tp_val;
}
static inline __attribute__((always_inline)) const Tp &tp()
{
    if (__builtin_expect(__atomic_load_n(&g_tp_ready, __ATOMIC_ACQUIRE) != 0u, 1))
        return g_tp_val;
    return *tp_init_cold();
}

DWORD alloc_timed_seq(void)
{
    for (;;) {
        DWORD s = __atomic_add_fetch(&next_timed_key, 1, __ATOMIC_RELAXED);
        if (s != 0) return s;
    }
}

bool take_item(TimedItem *it)
{
    tt::SysvScopedLock l(timed_lock);
    for (size_t i = 0; i < timed_items.size(); i++)
        if (timed_items[i] == it) { timed_items[i] = timed_items.back(); timed_items.pop_back(); return true; }
    return false;
}

void free_item(TimedItem *it)
{
    IMFAsyncResult_ *r = it->r;
    tt::IUnknown *ctx = it->ctx;
    timed_item_recycle(it);
    auto rel_com = [](void *q) { if (q && tt_probe_com_slots(q, { 2 }, false)) { tt::AppCall app; static_cast<tt::IUnknown *>(q)->Release(); } };
    tt::UnwindUndo ctx_u(ctx, rel_com);
    rel_com(r);
    ctx_u.end();
    rel_com(ctx);
}

TimedItem *retired_periodic_head = nullptr;
void drain_retired_periodic(void);
TT_RETIRE_DRAIN_HOOK(g_rtworkq_periodic_drain_hook, drain_retired_periodic)

void repush_retired_periodic(void *p)
{
    auto *list = static_cast<TimedItem *>(p);
    if (!list) return;
    TimedItem *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    TimedItem *head = __atomic_load_n(&retired_periodic_head, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&retired_periodic_head, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_rtworkq_periodic_drain_hook);
}

void drain_retired_periodic(void)
{
    if (__builtin_expect(!__atomic_load_n(&retired_periodic_head, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_rtworkq_periodic_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_periodic, /*at_end=*/true);
    TimedItem *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&retired_periodic_head, (TimedItem *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        TimedItem *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        timed_item_recycle(cur);
    }
    repush.end();
}

void periodic_mem_unref(TimedItem *it)
{
    if (__atomic_sub_fetch(&it->mem_refs, 1, __ATOMIC_ACQ_REL) == 0) {
        if (tt_unwind_ending || tt_nosuspend) {
            TimedItem *head = __atomic_load_n(&retired_periodic_head, __ATOMIC_RELAXED);
            do { it->next_retired = head; }
            while (!__atomic_compare_exchange_n(&retired_periodic_head, &head, it, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&g_rtworkq_periodic_drain_hook);
        } else {
            timed_item_recycle(it);
            drain_retired_periodic();
        }
    }
}

void periodic_dec_active(bool plain)
{
    __atomic_sub_fetch(&active_periodic, 1, __ATOMIC_SEQ_CST);
    if (__builtin_expect(__atomic_load_n(&periodic_waiters, __ATOMIC_SEQ_CST) > 0, 0)) {
        if (plain) tt_mutex_lock_plain(&timed_lock);
        else tt_mutex_lock_ns(&timed_lock);
        pthread_cond_broadcast(&periodic_idle);
        if (plain) tt_mutex_unlock_plain(&timed_lock);
        else tt_mutex_unlock_ns(&timed_lock);
    }
}

void release_periodic(TimedItem *it)
{
    tt::UnwindUndo mem_u(nullptr, [](void *p) { if (p) periodic_mem_unref((TimedItem *)p); }, true);
    {
        tt::NoSuspend ns;
        if ((__atomic_sub_fetch(&it->refs, 1, __ATOMIC_SEQ_CST) & ~PERIODIC_STOPPED) != 0) return;
        mem_u.held(it);
    }
    tt::IUnknown *ctx = it->ctx;
    it->ctx = nullptr;
    if (ctx && tt_probe_com_slots(ctx, { 2 }, false)) { tt::AppCall app; ctx->Release(); }
    {
        tt::NoSuspend ns;
        mem_u.end();
        periodic_mem_unref(it);
    }
    drain_retired_periodic();
}

void fire_item(TimedItem *it, bool wait)
{
    if (!take_item(it)) return;
    if (it->tp) {
        if (wait) tp().close_wait(it->tp);
        else tp().close_timer(it->tp);
    }
    IMFAsyncResult_ *r = it->r;
    LONG prio = it->priority;
    it->r = nullptr;
    free_item(it);
    invoke_async_take(r, prio);
}

WINAPI void timer_cb(void *, void *ctx, void *) { fire_item((TimedItem *)ctx, false); }
WINAPI void wait_cb(void *, void *ctx, void *, DWORD) { fire_item((TimedItem *)ctx, true); }

/* On i386, periodic callbacks may be __stdcall (CALLBACK, matching MSDN/Windows/Wine) or __cdecl
 * (MinGW/Windows SDK mfapi.h under /Gd). Save and restore %esp across the call so both work cleanly.
 * noipa is required so GCC's IPA-modref does not conclude the inline asm cannot re-enter rtworkq.cpp
 * and dead-store-eliminate periodic_frames updates around the call! */
[[gnu::noinline, gnu::noipa]] void invoke_periodic_callback(void *cb, tt::IUnknown *ctx)
{
#if defined(__i386__)
    struct { void *fn; tt::IUnknown *ctx; } a = { cb, ctx };
    __asm__ volatile("movl %%esp, %%esi\n\t"
                     "andl $-16, %%esp\n\tsubl $12, %%esp\n\t"
                     "pushl 4(%0)\n\t"
                     "call *(%0)\n\t"
                     "movl %%esi, %%esp"
                     :: "D"(&a) : "eax", "ecx", "edx", "esi", "memory", "cc");
#else
    ((RTWQPERIODICCALLBACK_)cb)(ctx);
#endif
}

WINAPI void periodic_cb(void *inst, void *ctx, void *)
{
    TimedItem *it = (TimedItem *)ctx;
    if (!it) return;
    /* Increment active_periodic BEFORE try_addref (Dekker seq_cst pair with cancel_all_timed_items) so
     * RtwqShutdown never observes active_periodic == 0 while a tick is entering the callback. */
    uint64_t my_fid = tt_fiber_id();
    pid_t my_tid = tt_current()->tid;
    uintptr_t run_id = alloc_runner_id();
    tt::UnwindUndo active_undo(nullptr, [](void *p) {
        if (!p) return;
        uintptr_t rid = (uintptr_t)p;
        if (rid > 1u) {
            tt_mutex_lock_plain(&timed_lock);
            runner_pop_locked(active_periodic_runners, rid);
            tt_mutex_unlock_plain(&timed_lock);
        }
        periodic_dec_active(true);
    }, true);
    tt::UnwindUndo ref_undo_guest(nullptr, [](void *p) { if (p) release_periodic((TimedItem *)p); });
    tt::UnwindUndo ref_undo_host(nullptr, [](void *p) {
        if (p && tt_unwind_ending) {
            TimedItem *ti = (TimedItem *)p;
            if ((__atomic_sub_fetch(&ti->refs, 1, __ATOMIC_SEQ_CST) & ~PERIODIC_STOPPED) == 0)
                periodic_mem_unref(ti);
        }
    }, true);
    {
        tt::NoSuspend ns;
        __atomic_add_fetch(&active_periodic, 1, __ATOMIC_SEQ_CST);
        active_undo.held((void *)(uintptr_t)1u);
        int cur = __atomic_load_n(&it->refs, __ATOMIC_ACQUIRE);
        for (;;) {
            if (cur <= 0 || (cur & PERIODIC_STOPPED)) {
                active_undo.end();
                periodic_dec_active(false);
                return;
            }
            if (__atomic_compare_exchange_n(&it->refs, &cur, cur + 1, true, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE))
                break;
        }
        ref_undo_guest.held(it);
        ref_undo_host.held(it);
    }
    /* Disassociate from the TP_TIMER now that it->refs + active_periodic own the callback lifetime:
     * wait_timer only drains ticks that have not yet loaded it->refs, never the guest callback itself
     * (so RemovePeriodicCallback cannot deadlock on caller locks and RtwqShutdown cannot hang if
     * the guest callback exits its thread via ExitThread / TerminateThread). */
    tp().disassociate(inst);
    bool pushed = false;
    {
        tt::SysvScopedLock l(timed_lock);
        pushed = runner_push_locked(active_periodic_runners, run_id, my_fid, my_tid);
        if (pushed) active_undo.held((void *)run_id);
    }
    {
        bool com_ok = rtwq_com_mta_enter();
        tt::UnwindUndo com_undo(com_ok ? (void *)1 : nullptr, rtwq_com_mta_leave);
        { tt::AppCall app; invoke_periodic_callback(it->cb, it->ctx); }
        tt::UnwindUndo mem_u(nullptr, [](void *p) { if (p) periodic_mem_unref((TimedItem *)p); }, true);
        bool release_last = false;
        {
            tt::NoSuspend ns;
            ref_undo_host.end();
            ref_undo_guest.end();
            if ((__atomic_sub_fetch(&it->refs, 1, __ATOMIC_SEQ_CST) & ~PERIODIC_STOPPED) == 0) {
                release_last = true;
                mem_u.held(it);
            }
        }
        if (release_last) {
            /* Release it->ctx before signaling RtwqShutdown() so callers can inspect/free ctx immediately after Shutdown. */
            tt::IUnknown *c = it->ctx;
            it->ctx = nullptr;
            if (c && tt_probe_com_slots(c, { 2 }, false)) { tt::AppCall app; c->Release(); }
            {
                tt::NoSuspend ns;
                mem_u.end();
                periodic_mem_unref(it);
            }
            drain_retired_periodic();
        }
        if (com_ok) { com_undo.end(); rtwq_com_mta_leave((void *)1); }
    }
    if (pushed) {
        tt::SysvScopedLock l(timed_lock);
        runner_pop_locked(active_periodic_runners, run_id);
        active_undo.held((void *)(uintptr_t)1u);
    }
    {
        tt::NoSuspend ns;
        active_undo.end();
        periodic_dec_active(false);
    }
}

void stop_item(TimedItem *it)
{
    if (!it->tp) return;
    if (it->key & KEY_WAITING) {
        tt_threadpool_wait_quiet(it->tp, nullptr);
        tp().wait_wait(it->tp, TRUE);
        tp().close_wait(it->tp);
        it->tp = nullptr;
        return;
    }
    void *timer = it->tp;
    it->tp = nullptr;
    if (it->key & KEY_PERIODIC)
        __atomic_fetch_or(&it->refs, PERIODIC_STOPPED, __ATOMIC_SEQ_CST);
    tp().set_timer(timer, nullptr, 0, 0);
    /* For KEY_PERIODIC, periodic_cb disassociates before invoking guest code, so wait_timer only
     * drains ticks that may still read it->refs (no deadlock on caller locks, no hang on ExitThread). */
    tp().wait_timer(timer, TRUE);
    tp().close_timer(timer);
    if (it->key & KEY_PERIODIC) periodic_mem_unref(it);
}

void drop_item(TimedItem *it)
{
    if (it->key & KEY_PERIODIC) release_periodic(it);
    else free_item(it);
}

HRESULT cancel_item(bool (*match)(const TimedItem *, ULONGLONG), ULONGLONG key)
{
    TimedItem *it = nullptr;
    {
        tt::SysvScopedLock l(timed_lock);
        for (size_t i = 0; i < timed_items.size(); i++)
            if (match(timed_items[i], key)) { it = timed_items[i]; timed_items[i] = timed_items.back(); timed_items.pop_back(); break; }
    }
    if (!it) return RTWQ_E_NOT_FOUND;
    stop_item(it);
    if (it->key & KEY_WAITING) {
        IMFAsyncResult_ *r = it->r;
        LONG prio = it->priority;
        it->r = nullptr;
        drop_item(it);
        tt::UnwindUndo r_u(r, [](void *x) { tt::com_release_safe(static_cast<IMFAsyncResult_ *>(x)); });
        if (tt_probe_com_slots(r, { 5 }, false)) { tt::AppCall app; r->SetStatus(RTWQ_E_OPERATION_CANCELLED); }
        r_u.end();
        invoke_async_take(r, prio);
        return S_OK;
    }
    drop_item(it);
    return S_OK;
}

void drop_all_timed_items(std::vector<TimedItem *> *v)
{
    for (size_t i = 0; i < v->size(); i++) {
        TimedItem *it = (*v)[i];
        if (!it) continue;
        (*v)[i] = nullptr;
        stop_item(it);
        /* On Windows, RtwqShutdown() stops pending scheduled timers without releasing their
         * IRtwqAsyncResult reference (rtworkq/tests/rtworkq.c expects refcount == 1 after Release). */
        if (!(it->key & (KEY_PERIODIC | KEY_WAITING))) it->r = nullptr;
        drop_item(it);
    }
}

void cancel_all_timed_items(void)
{
    {
        tt::Box<std::vector<TimedItem *>, drop_all_timed_items> all;
        if (all) {
            {
                tt::SysvScopedLock l(timed_lock);
                all->swap(timed_items);
            }
            drop_all_timed_items(all.p);
        } else {
            for (;;) {
                TimedItem *it = nullptr;
                {
                    tt::SysvScopedLock l(timed_lock);
                    if (timed_items.empty()) break;
                    it = timed_items.back();
                    timed_items.pop_back();
                }
                stop_item(it);
                if (!(it->key & (KEY_PERIODIC | KEY_WAITING))) it->r = nullptr;
                drop_item(it);
            }
        }
    }
    /* Also wait for any periodic callback that was removed just before Shutdown and is still running. */
    tt_undo_left_below();
    tt::UnwindUndo pw_undo(nullptr, [](void *p) { if (p) __atomic_sub_fetch(&periodic_waiters, 1, __ATOMIC_SEQ_CST); }, true);
    tt::SysvScopedLock l(timed_lock);
    __atomic_add_fetch(&periodic_waiters, 1, __ATOMIC_SEQ_CST);
    pw_undo.held((void *)1);
    while (__atomic_load_n(&active_periodic, __ATOMIC_SEQ_CST) > count_skippable_runners_locked(active_periodic_runners) && !tt_process_is_shutting_down())
        tt::cond_wait_answering(&periodic_idle, &timed_lock);
    pw_undo.end();
    __atomic_sub_fetch(&periodic_waiters, 1, __ATOMIC_SEQ_CST);
}

/* ================================================================== join & deadline tables */

struct JoinEntry { HANDLE cookie; DWORD queue; HANDLE file; };
struct DeadlineEntry { HANDLE handle; DWORD queue; LONGLONG deadline; LONGLONG predeadline; };

pthread_mutex_t aux_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<JoinEntry> join_entries;
std::vector<DeadlineEntry> deadline_entries;
DWORD next_join_seq = 1;
DWORD next_deadline_seq = 1;

bool valid_queue_id(DWORD queue)
{
    if (queue <= 7) return true;
    tt::SysvScopedRdLock l(queues_lock);
    return find_queue_locked(queue) != nullptr;
}

/* Looks up the effective MMCSS info for a queue (queues_lock held). Serial queues fall back
 * to their target queue if they have no registration of their own. */
MmcssInfo *queue_mmcss_locked(DWORD queue, bool follow_serial)
{
    if (queue <= 7) return &sys_mmcss[queue];
    UserQueue *q = find_queue_locked(queue);
    if (!q) return nullptr;
    if (follow_serial && q->type == WQ_SERIAL && !q->mmcss.registered)
        return queue_mmcss_locked(q->target_id, true);
    return &q->mmcss;
}

void unpin_platform_events(std::vector<PlatformEvBox *> *v)
{
    if (tt_unwind_ending) return;
    for (size_t i = 0; i < v->size(); i++) {
        PlatformEvBox *ev = (*v)[i];
        if (!ev) continue;
        (*v)[i] = nullptr;
        ev->unpin();
    }
}

void destroy_remaining_queues(std::vector<UserQueue *> *v)
{
    for (size_t i = 0; i < v->size(); i++) {
        UserQueue *q = (*v)[i];
        if (!q) continue;
        (*v)[i] = nullptr;
        destroy_queue(q);
    }
}

}   /* namespace tt_rtworkq */
using namespace tt_rtworkq;

/* ================================================================== internal C++ API */

void tt_mf_queue_work(void (*fn)(void *), void *ctx) { if (!queue_work(fn, ctx)) fn(ctx); }

bool tt_rtwq_started(void) { return platform_active(); }

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_startup(void)
{
    tt_undo_left();
    tt::Box<std::vector<PlatformEvBox *>, unpin_platform_events> listeners;
    bool set_starting = false;
    tt::UnwindUndo start_undo(nullptr, [](void *p) {
        if (!p) return;
        tt_mutex_lock_plain(&platform_lock_m);
        platform_starting_up = false;
        platform_start_tid = 0;
        pthread_cond_broadcast(&platform_cv);
        tt_mutex_unlock_plain(&platform_lock_m);
    }, true);
    {
        tt::SysvScopedLock l(platform_lock_m);
        if (!in_platform_transition.get()) {
            pid_t me = tt_current()->tid;
            while (platform_shutting_down && !tt_process_is_shutting_down()) {
                if (platform_shut_tid == me) break;
                if (platform_shut_tid && tt_thread_tid_stopped(platform_shut_tid, false)) {
                    platform_shutting_down = false;
                    platform_shut_tid = 0;
                    break;
                }
                tt::cond_wait_answering(&platform_cv, &platform_lock_m);
            }
        }
        int prev = startup_count++;
        if (prev == 0) {
            tt_com_mta_usage(1);   /* to the last shutdown: work queue callbacks are in the MTA */
            platform_lock_count++;
            if (!platform_starting_up) {
                platform_starting_up = true;
                platform_start_tid = tt_current()->tid;
                set_starting = true;
                start_undo.held((void *)1);
            }
            if (listeners && !platform_events.empty() && tt::try_vec_grow(*listeners, platform_events.size())) {
                listeners->assign(platform_events.begin(), platform_events.end());
                for (auto *ev : *listeners) ev->pin();
            }
        }
        sync_platform_active_locked();
    }
    if ((listeners && !listeners->empty()) || set_starting) {
        int prev_tr = 0;
        tt::UnwindUndo tr_undo([&]() -> void * { return (void *)(intptr_t)(prev_tr = in_platform_transition.get()); },
                               [](void *p) { in_platform_transition.set((int)(intptr_t)p); });
        in_platform_transition.set(prev_tr + 1);
        if (listeners) {
            for (size_t i = 0; i < listeners->size(); i++) {
                tt::ComBoxPin<IRtwqPlatformEvents_> ev((*listeners)[i]);
                (*listeners)[i] = nullptr;
                if (ev && tt_probe_com_slots(ev.get(), { 3 }, false)) { tt::AppCall app; ev->InitializationComplete(); }
            }
        }
        tr_undo.back();
        in_platform_transition.set(prev_tr);
        if (set_starting) {
            tt::SysvScopedLock l(platform_lock_m);
            platform_starting_up = false;
            platform_start_tid = 0;
            pthread_cond_broadcast(&platform_cv);
            start_undo.end();
        }
    }
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_shutdown(void)
{
    tt_undo_left();
    tt::Box<std::vector<PlatformEvBox *>, unpin_platform_events> listeners;
    bool set_shutting = false;
    tt::UnwindUndo mta_undo(nullptr, rtwq_mta_defer_drop, /*at_end=*/true);
    tt::UnwindUndo shut_undo(nullptr, [](void *p) {
        if (!p) return;
        tt_mutex_lock_plain(&platform_lock_m);
        platform_shutting_down = false;
        platform_shut_tid = 0;
        pthread_cond_broadcast(&platform_cv);
        tt_mutex_unlock_plain(&platform_lock_m);
    }, true);
    {
        tt::SysvScopedLock l(platform_lock_m);
        if (!in_platform_transition.get()) {
            pid_t me = tt_current()->tid;
            while ((platform_shutting_down || (platform_starting_up && startup_count == 1)) && !tt_process_is_shutting_down()) {
                if (platform_shutting_down && platform_shut_tid == me) break;
                if (platform_starting_up && platform_start_tid == me) break;
                if (platform_shutting_down && platform_shut_tid && tt_thread_tid_stopped(platform_shut_tid, false)) {
                    platform_shutting_down = false;
                    platform_shut_tid = 0;
                    continue;
                }
                if (platform_starting_up && platform_start_tid && tt_thread_tid_stopped(platform_start_tid, false)) {
                    platform_starting_up = false;
                    platform_start_tid = 0;
                    continue;
                }
                tt::cond_wait_answering(&platform_cv, &platform_lock_m);
            }
        }
        if (startup_count <= 0) return S_OK;
        if (--startup_count > 0) return S_OK;
        mta_undo.held((void *)1);
        platform_lock_count--;
        if (async_result_locks > live_async_results) {
            int drop = async_result_locks - live_async_results;
            async_result_locks = live_async_results;
            platform_lock_count -= drop;
        }
        sync_platform_active_locked();
        if (!platform_shutting_down) {
            platform_shutting_down = true;
            platform_shut_tid = tt_current()->tid;
            set_shutting = true;
            shut_undo.held((void *)1);
        }
        if (listeners && !platform_events.empty() && tt::try_vec_grow(*listeners, platform_events.size())) {
            listeners->assign(platform_events.begin(), platform_events.end());
            for (auto *ev : *listeners) ev->pin();
        }
    }
    {
        int prev_tr = 0;
        tt::UnwindUndo tr_undo([&]() -> void * { return (void *)(intptr_t)(prev_tr = in_platform_transition.get()); },
                               [](void *p) { in_platform_transition.set((int)(intptr_t)p); });
        in_platform_transition.set(prev_tr + 1);
        if (listeners) {
            for (auto *ev : *listeners)
                if (ev && tt_probe_com_slots(ev->ptr, { 4 }, false)) { tt::AppCall app; ev->ptr->ShutdownStart(); }
        }
        bool still_down = false;
        {
            tt::SysvScopedLock l(platform_lock_m);
            still_down = (startup_count == 0);
        }
        if (still_down) {
            cancel_all_timed_items();
            {
                tt::SysvScopedLock al(aux_lock);
                join_entries.clear();
                deadline_entries.clear();
            }
            {
                tt::Box<std::vector<UserQueue *>, destroy_remaining_queues> remaining;
                bool batched = false;
                {
                    tt::SysvScopedWrLock l(queues_lock);
                    size_t n = user_queues.size();
                    if (remaining && (!n || tt::try_vec_grow(*remaining, n))) {
                        for (auto &kv : user_queues) remaining->push_back(kv.second);
                        user_queues.clear();
                        batched = true;
                    }
                    platform_mmcss = {};
                    platform_mmcss_refs = 0;
                    for (int i = 0; i < 8; i++) {
                        sys_mmcss[i] = {};
                        __atomic_store_n(&sys_mmcss_active[i], 0, __ATOMIC_RELEASE);
                        sys_long_running_refs[i] = 0;
                    }
                }
                if (batched) {
                    destroy_remaining_queues(remaining.p);
                } else {
                    for (;;) {
                        UserQueue *q = nullptr;
                        {
                            tt::SysvScopedWrLock l(queues_lock);
                            if (user_queues.empty()) break;
                            auto it = user_queues.begin();
                            q = it->second;
                            user_queues.erase(it);
                        }
                        destroy_queue(q);
                    }
                }
            }
            work_pool.drain();
            sys_item_pool.drain();
            mt_item_pool.drain();
            drain_retired_run_toks();
            run_tok_pool.drain();
            serial_step_pool_drain();
            drain_retired_periodic();
            timed_item_pool_drain();
        }
        if (listeners) {
            for (size_t i = 0; i < listeners->size(); i++) {
                tt::ComBoxPin<IRtwqPlatformEvents_> ev((*listeners)[i]);
                (*listeners)[i] = nullptr;
                if (ev && tt_probe_com_slots(ev.get(), { 5 }, false)) { tt::AppCall app; ev->ShutdownComplete(); }
            }
        }
        tr_undo.back();
        in_platform_transition.set(prev_tr);
        if (set_shutting) {
            tt::SysvScopedLock l(platform_lock_m);
            platform_shutting_down = false;
            platform_shut_tid = 0;
            pthread_cond_broadcast(&platform_cv);
            shut_undo.end();
        }
    }
    {
        tt::NoStop ns;
        mta_undo.end();
        tt_com_mta_retire_drop(false);
    }
    tt_com_mta_drain_retired();
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_lock_platform(void)
{
    tt::ScopedLock l(platform_lock_m);
    platform_lock_count++;
    sync_platform_active_locked();
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_unlock_platform(void)
{
    tt::ScopedLock l(platform_lock_m);
    platform_lock_count--;
    sync_platform_active_locked();
    return S_OK;
}

WINAPI __attribute__((noinline, no_stack_protector)) HRESULT tt_rtwq_create_async_result(tt::IUnknown *obj, IMFAsyncCallback_ *cb, tt::IUnknown *state, IMFAsyncResult_ **out)
{
    IMFAsyncResult_ *null_p = nullptr;
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke_copy(out, &null_p, sizeof(null_p))) return E_POINTER;
    AsyncResult *r = create_async_result_tracked_ms(obj, cb, state);
    if (!r) return E_OUTOFMEMORY;
    IMFAsyncResult_ *res = r;
    if (!tt_poke_copy(out, &res, sizeof(res))) {
        r->Release();
        return E_POINTER;
    }
    return S_OK;
}

void tt_rtwq_set_async_object_take(IMFAsyncResult_ *r, tt::IUnknown *obj)
{
    OwnArKind kind = AR_INVALID;
    if (AsyncResult *own = acquire_own_async_result(r, &kind)) {
        tt::IUnknown *old = own->object;
        own->object = obj;   /* takes ownership of caller's reference */
        own->Release();
        if (old && tt_probe_com_slots(old, { 2 }, false)) { tt::AppCall app; old->Release(); }
        return;
    }
    if (obj && tt_probe_com_slots(obj, { 2 }, false)) { tt::AppCall app; obj->Release(); }
}

void tt_rtwq_invoke_callback_take(IMFAsyncResult_ *r)
{
    if (!r) return;
    invoke_async_take(r);
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_invoke_callback(IMFAsyncResult_ *result)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!result) return E_INVALIDARG;
    IMFAsyncCallback_ *cb = nullptr;
    if (!acquire_result_for_dispatch(result, &cb)) return E_INVALIDARG;
    invoke_async_take(result, 0, cb);
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_put_work_item(DWORD queue, LONG priority, IMFAsyncResult_ *result)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!result) return E_INVALIDARG;
    IMFAsyncCallback_ *cb = nullptr;
    if (!acquire_result_for_dispatch(result, &cb)) return E_INVALIDARG;
    HRESULT hr = put_result(queue, result, priority);
    if (hr < 0 && tt_probe_com_slots(result, { 2 }, false)) { tt::AppCall app; result->Release(); }
    return hr;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_put_work_item_cb(DWORD queue, LONG priority, IMFAsyncCallback_ *cb, tt::IUnknown *state)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!cb) return E_INVALIDARG;
    AsyncResult *r = AsyncResult::create_sysv(nullptr, cb, state, false);
    if (!r) return E_OUTOFMEMORY;
    HRESULT hr = put_result(queue, r, priority);
    if (hr < 0) r->Release();
    return hr;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_allocate_work_queue(int type, DWORD *queue)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!queue) return E_POINTER;
    if (type < WQ_STANDARD || type > WQ_MULTITHREADED) return E_INVALIDARG;
    tt_guest_touch(queue, sizeof(*queue));   /* Win11 26100 raises C0000005 before creating a queue */
    constexpr size_t uq_probe = sizeof(UserQueue) +
        (sizeof(WorkEntry) > 512u ? sizeof(WorkEntry) : 512u) + 32u * sizeof(void *);
    UserQueue *q = tt::try_alloc_probe(uq_probe) ? new (std::nothrow) UserQueue : nullptr;
    if (!q) return E_OUTOFMEMORY;
    q->type = type;
    if (type == WQ_WINDOW) {
        q->wake = w32().CreateEventW(nullptr, FALSE, FALSE, nullptr);
        q->refs++;   /* the window thread's reference */
        if (!q->wake || !start_window_thread(q)) { q->refs = 1; unref_queue(q); return E_OUTOFMEMORY; }
    }
    DWORD id = publish_queue(q);
    if (!id) {
        if (type == WQ_WINDOW) destroy_queue(q, true);
        else unref_queue(q);
        return E_OUTOFMEMORY;
    }
    tt_guest_write(queue, &id, sizeof(id));
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_allocate_serial_work_queue(DWORD target_queue, DWORD *queue)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!queue) return E_POINTER;
    tt_guest_touch(queue, sizeof(*queue));   /* Win11 26100 raises C0000005 before locking target */
    HRESULT hr = tt_rtwq_lock_work_queue(target_queue);
    if (hr < 0) return hr;
    constexpr size_t uq_probe = sizeof(UserQueue) +
        (sizeof(WorkEntry) > 512u ? sizeof(WorkEntry) : 512u) + 32u * sizeof(void *);
    UserQueue *q = tt::try_alloc_probe(uq_probe) ? new (std::nothrow) UserQueue : nullptr;
    if (!q) { tt_rtwq_unlock_work_queue(target_queue); return E_OUTOFMEMORY; }
    q->type = WQ_SERIAL;
    q->target_id = target_queue;
    DWORD id = publish_queue(q);
    if (!id) {
        unref_queue(q);   /* unlocks target_queue via WQ_SERIAL */
        return E_OUTOFMEMORY;
    }
    tt_guest_write(queue, &id, sizeof(id));
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_lock_work_queue(DWORD queue)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (queue <= 7) return S_OK;
    tt::ScopedWrLock l(queues_lock);
    UserQueue *q = find_queue_locked(queue);
    if (!q) return RTWQ_E_INVALID_WORKQUEUE;
    q->locks++;
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_unlock_work_queue(DWORD queue)
{
    if (queue <= 7) return S_OK;
    UserQueue *q = nullptr;
    {
        tt::SysvScopedWrLock l(queues_lock);
        auto it = user_queues.find(queue);
        if (it != user_queues.end()) {
            if (--it->second->locks) return S_OK;
            q = it->second;
            user_queues.erase(it);
        }
    }
    if (!q) return RTWQ_E_INVALID_WORKQUEUE;
    destroy_queue(q, false);
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_lock_shared_work_queue(const WCHAR *usageclass, LONG priority, DWORD *taskid, DWORD *queue)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!usageclass || !queue) return E_POINTER;
    size_t ulen = 0;
    while (__builtin_expect(!tt_peek_len(usageclass, &ulen), 0)) tt_raise_guest_fault(false);
    if (!ulen && taskid) return E_INVALIDARG;
    DWORD tid = 0;
    if (taskid) {
        tt_guest_read(&tid, taskid, sizeof(tid));   /* raises access=read on unmapped taskid */
        tt_guest_touch(taskid, sizeof(*taskid));    /* raises access=write on RO taskid before locking */
    }
    tt_guest_touch(queue, sizeof(*queue));
    WCHAR *cls = read_guest_wstr_alloc_raise(usageclass);
    if (!cls) return E_OUTOFMEMORY;
    const bool mmcss = cls[0] != 0;
    if (!mmcss && taskid) { free(cls); return E_INVALIDARG; }
    DWORD id = 0;
    {
        tt::SysvScopedWrLock l(queues_lock);
        for (auto &kv : user_queues) {
            UserQueue *q = kv.second;
            if (!q->is_shared || q->shared_priority != priority || !wcs_ieq(q->shared_class, cls)) continue;
            q->locks++;
            id = q->id;
            tid = q->mmcss.task_id;
            break;
        }
        if (!id) {
            constexpr size_t uq_probe = sizeof(UserQueue) +
                (sizeof(WorkEntry) > 512u ? sizeof(WorkEntry) : 512u) + 32u * sizeof(void *);
            UserQueue *q = tt::try_alloc_probe(uq_probe) ? new (std::nothrow) UserQueue : nullptr;
            if (!q) { l.unlock(); free(cls); return E_OUTOFMEMORY; }
            q->type = WQ_MULTITHREADED;
            q->is_shared = true;
            q->shared_class = cls;
            cls = nullptr;
            q->shared_priority = priority;
            if (mmcss) {
                if (!tid) tid = alloc_mmcss_task_id();
                copy_wstr_trunc(q->mmcss.cls, MMCSS_CLASS_MAX, q->shared_class);
                q->mmcss.priority = priority;
                q->mmcss.task_id = tid;
                q->mmcss.registered = true;
                __atomic_store_n(&q->mmcss_active, 1, __ATOMIC_RELEASE);
            }
            if (!tt::try_hash_insert_probe(user_queues)) {
                l.unlock();
                unref_queue(q);
                return E_OUTOFMEMORY;
            }
            id = q->id = alloc_queue_id_locked();
            user_queues.emplace(id, q);
        }
    }
    free(cls);
    if (taskid) tt_guest_write(taskid, &tid, sizeof(tid));
    tt_guest_write(queue, &id, sizeof(id));
    return S_OK;
}

static HRESULT schedule_work_item_sysv(IMFAsyncResult_ *result, LONGLONG timeout, ULONGLONG *key)
{
    if (!tt_probe_com_slots(result, { 1, 2 }, false)) return E_INVALIDARG;
    const ULONGLONG k = KEY_SCHEDULED | alloc_timed_seq();
    if (key) tt_guest_write(key, &k, sizeof(k));   /* before anything is made: a bad pointer raises here */
    tt::CallRefs r_ref;
    { tt::AppCall app; result->AddRef(); }
    r_ref.hold(result, [](void *p) { tt::com_release_safe(static_cast<IMFAsyncResult_ *>(p)); });
    TimedItem *it = timed_item_alloc(k, result, nullptr, nullptr, 1, 0, 0);
    if (!it) return E_OUTOFMEMORY;
    r_ref.give(result);
    it->tp = tp().create_timer((void *)timer_cb, it, nullptr);
    if (!it->tp) { free_item(it); return E_OUTOFMEMORY; }

    LONGLONG clamped = timeout;
    if (clamped < LLONG_MIN / 10000) clamped = LLONG_MIN / 10000;
    else if (clamped > LLONG_MAX / 10000) clamped = LLONG_MAX / 10000;
    LONGLONG due = clamped * 10000;

    {
        tt::SysvScopedLock l(timed_lock);
        if (!platform_active()) {
            l.unlock();
            tp().close_timer(it->tp);
            free_item(it);
            return RTWQ_E_SHUTDOWN;
        }
        if (!tt::try_vec_grow(timed_items, timed_items.size() + 1)) {
            l.unlock();
            tp().close_timer(it->tp);
            free_item(it);
            return E_OUTOFMEMORY;
        }
        timed_items.push_back(it);
        tp().set_timer(it->tp, &due, 0, 0);
    }
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_schedule_work_item(IMFAsyncResult_ *result, LONGLONG timeout, ULONGLONG *key)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!result) return E_POINTER;
    return schedule_work_item_sysv(result, timeout, key);
}

static WINAPI __attribute__((noinline)) HRESULT schedule_work_item_cb_ms(IMFAsyncCallback_ *cb, tt::IUnknown *state, LONGLONG timeout, ULONGLONG *key)
{
    AsyncResult *r = AsyncResult::create_sysv(nullptr, cb, state, false);
    if (!r) return E_OUTOFMEMORY;
    HRESULT hr = schedule_work_item_sysv(r, timeout, key);
    r->Release();
    return hr;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_schedule_work_item_cb(IMFAsyncCallback_ *cb, tt::IUnknown *state, LONGLONG timeout, ULONGLONG *key)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!cb) return E_INVALIDARG;
    return schedule_work_item_cb_ms(cb, state, timeout, key);
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_put_waiting_work_item(HANDLE event, LONG priority, IMFAsyncResult_ *result, ULONGLONG *key)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!result) return E_POINTER; /* (sweep157 regwait.MFPutWaitingWorkItem.*) */
    if (!tt_probe_com_slots(result, { 1, 2 }, false)) return E_INVALIDARG;
    const ULONGLONG k = KEY_WAITING | alloc_timed_seq();
    if (key) *key = k;
    tt::CallRefs r_ref;
    { tt::AppCall app; result->AddRef(); }
    r_ref.hold(result, [](void *p) { tt::com_release_safe(static_cast<IMFAsyncResult_ *>(p)); });
    TimedItem *it = timed_item_alloc(k, result, nullptr, nullptr, 1, priority, 0);
    if (!it) return E_OUTOFMEMORY;
    r_ref.give(result);
    if (event) {
        it->tp = tp().create_wait((void *)wait_cb, it, nullptr);
        if (!it->tp) { free_item(it); return E_OUTOFMEMORY; }
    }
    {
        tt::SysvScopedLock l(timed_lock);
        if (!platform_active()) {
            l.unlock();
            if (it->tp) tp().close_wait(it->tp);
            free_item(it);
            return RTWQ_E_SHUTDOWN;
        }
        if (!tt::try_vec_grow(timed_items, timed_items.size() + 1)) {
            l.unlock();
            if (it->tp) tp().close_wait(it->tp);
            free_item(it);
            return E_OUTOFMEMORY;
        }
        timed_items.push_back(it);
        if (it->tp) tt_threadpool_wait_quiet(it->tp, event);
    }
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_cancel_work_item(ULONGLONG key)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    return cancel_item([](const TimedItem *it, ULONGLONG k) { return it->key == k && !(k & KEY_PERIODIC); }, key);
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_add_periodic_callback(RTWQPERIODICCALLBACK_ cb, tt::IUnknown *ctx, DWORD *key)
{
    if (!cb) return E_POINTER;
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!tt_code_callable((const void *)cb)) return E_INVALIDARG;
    if (ctx && !tt_probe_com_slots(ctx, { 1, 2 }, false)) return E_INVALIDARG;
    DWORD seq = alloc_timed_seq();
    tt::CallRefs c_ref;
    if (ctx) {
        { tt::AppCall app; ctx->AddRef(); }
        c_ref.hold(ctx, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    }
    TimedItem *it = timed_item_alloc(KEY_PERIODIC | seq, nullptr, (void *)cb, ctx, 1, 0, 2);
    if (!it) return E_OUTOFMEMORY;
    if (ctx) c_ref.give(ctx);
    it->tp = tp().create_timer((void *)periodic_cb, it, nullptr);
    if (!it->tp) { it->mem_refs = 1; release_periodic(it); return E_OUTOFMEMORY; }
    LONGLONG due = -10 * 10000;
    {
        tt::SysvScopedLock l(timed_lock);
        if (!platform_active()) {
            l.unlock();
            tp().close_timer(it->tp);
            it->tp = nullptr;
            it->mem_refs = 1;
            release_periodic(it);
            return RTWQ_E_SHUTDOWN;
        }
        if (!tt::try_vec_grow(timed_items, timed_items.size() + 1)) {
            l.unlock();
            tp().close_timer(it->tp);
            it->tp = nullptr;
            it->mem_refs = 1;
            release_periodic(it);
            return E_OUTOFMEMORY;
        }
        timed_items.push_back(it);
        tp().set_timer(it->tp, &due, 10, 0);
    }
    if (key) tt_guest_write(key, &seq, sizeof(seq));   /* a bad pointer raises, and the callback runs all the same (Win11 26100) */
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_remove_periodic_callback(DWORD key)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    return cancel_item([](const TimedItem *it, ULONGLONG k) { return (it->key & KEY_PERIODIC) && (DWORD)it->key == (DWORD)k; }, key);
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_join_work_queue(DWORD queue, HANDLE hFile, HANDLE *cookie)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!hFile || hFile == (HANDLE)(intptr_t)-1 || !cookie) return E_INVALIDARG;
    if (!tt_mem_writable(cookie, sizeof(*cookie))) return E_POINTER;
    HRESULT hr = tt_rtwq_lock_work_queue(queue);
    if (hr < 0) return hr;
    HANDLE tok = nullptr;
    bool oom = false;
    {
        tt::SysvScopedLock l(aux_lock);
        if (!tt::try_vec_grow(join_entries, join_entries.size() + 1)) {
            oom = true;
        } else {
            do {
                DWORD seq = next_join_seq++;
                tok = (HANDLE)(uintptr_t)(0x4A570000u ^ seq);
            } while (!tok || tok == (HANDLE)(intptr_t)-1);
            join_entries.push_back({ tok, queue, hFile });
        }
    }
    if (oom) { tt_rtwq_unlock_work_queue(queue); return E_OUTOFMEMORY; }
    if (!tt_poke(cookie, tok)) {
        bool removed = false;
        {
            tt::SysvScopedLock l(aux_lock);
            for (size_t i = join_entries.size(); i-- > 0;) {
                if (join_entries[i].cookie == tok && join_entries[i].queue == queue) {
                    join_entries[i] = join_entries.back();
                    join_entries.pop_back();
                    removed = true;
                    break;
                }
            }
        }
        if (removed) tt_rtwq_unlock_work_queue(queue);
        return E_POINTER;
    }
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_unjoin_work_queue(DWORD queue, HANDLE cookie)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!cookie) return E_INVALIDARG;
    if (!valid_queue_id(queue)) return queue < 0x10000u ? RTWQ_E_NOT_FOUND : RTWQ_E_INVALID_WORKQUEUE;
    bool found = false;
    {
        tt::SysvScopedLock l(aux_lock);
        for (size_t i = 0; i < join_entries.size(); i++) {
            if (join_entries[i].queue == queue && join_entries[i].cookie == cookie) {
                join_entries[i] = join_entries.back();
                join_entries.pop_back();
                found = true;
                break;
            }
        }
    }
    if (!found) return E_INVALIDARG;
    tt_rtwq_unlock_work_queue(queue);
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_get_work_queue_mmcss_class(DWORD queue, WCHAR *mmcss_class, DWORD *length)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!length) return E_POINTER;
    WCHAR tmp[MMCSS_CLASS_MAX];
    {
        tt::SysvScopedRdLock l(queues_lock);
        MmcssInfo *info = queue_mmcss_locked(queue, true);
        if (!info) return RTWQ_E_INVALID_WORKQUEUE;
        copy_wstr_trunc(tmp, MMCSS_CLASS_MAX, info->cls);
    }
    DWORD needed = (DWORD)tt_wcslen(tmp) + 1;   /* WCHARs including NUL */
    if (!mmcss_class) {
        *length = needed;
        return S_OK;
    }
    if (*length < needed) {
        *length = needed;
        return RTWQ_E_BUFFERTOOSMALL;   /* == MF_E_BUFFERTOOSMALL (0xC00D36B1) */
    }
    memcpy(mmcss_class, tmp, needed * sizeof(WCHAR));
    *length = needed;
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_get_work_queue_mmcss_priority(DWORD queue, LONG *priority)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!priority) return E_POINTER;
    LONG p;
    {
        tt::ScopedRdLock l(queues_lock);
        MmcssInfo *info = queue_mmcss_locked(queue, true);
        if (!info) return RTWQ_E_INVALID_WORKQUEUE;
        p = info->priority;
    }
    *priority = p;
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_get_work_queue_mmcss_task_id(DWORD queue, DWORD *taskid)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!taskid) return E_POINTER;
    DWORD id;
    {
        tt::ScopedRdLock l(queues_lock);
        MmcssInfo *info = queue_mmcss_locked(queue, true);
        if (!info) return RTWQ_E_INVALID_WORKQUEUE;
        if (!info->registered || !info->task_id) return E_FAIL;
        id = info->task_id;
    }
    *taskid = id;
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_begin_register_work_queue_with_mmcss(DWORD queue, const WCHAR *mmcss_class, DWORD taskid, LONG priority,
                                                     IMFAsyncCallback_ *cb, tt::IUnknown *state)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!mmcss_class) return E_INVALIDARG;
    WCHAR cls[MMCSS_CLASS_MAX];
    read_guest_wstr_trunc_raise(cls, MMCSS_CLASS_MAX, mmcss_class);
    if (!cls[0]) return (HRESULT)0x8007060Eu; /* HRESULT_FROM_WIN32(ERROR_INVALID_TASK_NAME) */
    if (!cb) return E_INVALIDARG;
    if (!valid_queue_id(queue)) return RTWQ_E_INVALID_WORKQUEUE;
    MmcssOp *op = MmcssOp::create(0, true);
    if (!op) return E_OUTOFMEMORY;
    tt::CallRefs op_ref;
    op_ref.hold(op);
    AsyncResult *r = AsyncResult::create_sysv(op, cb, state, false);
    if (!r) return E_OUTOFMEMORY;
    DWORD tid = taskid;
    {
        tt::SysvScopedWrLock l(queues_lock);
        MmcssInfo *info = queue_mmcss_locked(queue, false);
        if (!info) { l.unlock(); r->Release(); return RTWQ_E_INVALID_WORKQUEUE; }
        if (!tid) tid = alloc_mmcss_task_id();
        op->task_id = tid;
        copy_wstr_trunc(info->cls, MMCSS_CLASS_MAX, cls);
        info->task_id = tid;
        info->priority = priority;
        info->registered = true;
        if (queue <= 7) __atomic_store_n(&sys_mmcss_active[queue], 1, __ATOMIC_RELEASE);
        else if (UserQueue *uq = find_queue_locked(queue)) __atomic_store_n(&uq->mmcss_active, 1, __ATOMIC_RELEASE);
    }
    op_ref.undo(op);
    r->SetStatus(S_OK);
    /* Complete asynchronously through the queue's / callback's work queue. */
    invoke_async_take(r);
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_end_register_work_queue_with_mmcss(IMFAsyncResult_ *result, DWORD *taskid)
{
    if (!result) return E_POINTER;
    if (taskid && !tt_mem_writable(taskid, sizeof(*taskid))) return E_POINTER;
    if (!tt_probe_com_iface(result, 8, true)) return E_INVALIDARG;
    tt::IUnknown *obj = nullptr;
    HRESULT ghr;
    { tt::AppCall ac; ghr = result->GetObject(&obj); }
    if (ghr < 0 || !obj) return E_INVALIDARG;
    tt::CallRefs refs;
    MmcssOp *op = acquire_own_mmcss_op(obj);
    if (op) refs.hold(op);
    if (tt_probe_com_iface(obj, 3, true)) { tt::AppCall ac; obj->Release(); }
    if (!op) return E_INVALIDARG;
    if (!op->is_register) return E_INVALIDARG;
    DWORD tid = op->task_id;
    refs.undo(op);
    if (taskid && !tt_poke_copy(taskid, &tid, sizeof(tid))) return E_POINTER;
    if (!tt_probe_com_slots(result, { 4 }, false)) return E_INVALIDARG;
    { tt::AppCall ac; return result->GetStatus(); }
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_begin_unregister_work_queue_with_mmcss(DWORD queue, IMFAsyncCallback_ *cb, tt::IUnknown *state)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    {
        tt::SysvScopedRdLock l(queues_lock);
        MmcssInfo *info = queue_mmcss_locked(queue, false);
        if (!info || !info->registered) return (HRESULT)0xC00D36B6u; /* MF_E_NOT_INITIALIZED */
        if (!cb) return E_INVALIDARG;
    }
    MmcssOp *op = MmcssOp::create(0, false);
    if (!op) return E_OUTOFMEMORY;
    tt::CallRefs op_ref;
    op_ref.hold(op);
    AsyncResult *r = AsyncResult::create_sysv(op, cb, state, false);
    if (!r) return E_OUTOFMEMORY;
    {
        tt::SysvScopedWrLock l(queues_lock);
        MmcssInfo *info = queue_mmcss_locked(queue, false);
        if (!info || !info->registered) { l.unlock(); r->Release(); return (HRESULT)0xC00D36B6u; }
        *info = {};
        if (queue <= 7) __atomic_store_n(&sys_mmcss_active[queue], 0, __ATOMIC_RELEASE);
        else if (UserQueue *uq = find_queue_locked(queue)) __atomic_store_n(&uq->mmcss_active, 0, __ATOMIC_RELEASE);
    }
    op_ref.undo(op);
    r->SetStatus(S_OK);
    invoke_async_take(r);
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_end_unregister_work_queue_with_mmcss(IMFAsyncResult_ *result)
{
    if (!result) return E_POINTER;
    if (!tt_probe_com_iface(result, 8, true)) return E_INVALIDARG;
    tt::IUnknown *obj = nullptr;
    HRESULT ghr;
    { tt::AppCall ac; ghr = result->GetObject(&obj); }
    if (ghr < 0 || !obj) return E_INVALIDARG;
    tt::CallRefs refs;
    MmcssOp *op = acquire_own_mmcss_op(obj);
    if (op) refs.hold(op);
    if (tt_probe_com_iface(obj, 3, true)) { tt::AppCall ac; obj->Release(); }
    if (!op) return E_INVALIDARG;
    if (op->is_register) return E_INVALIDARG;
    refs.undo(op);
    if (!tt_probe_com_slots(result, { 4 }, false)) return E_INVALIDARG;
    { tt::AppCall ac; return result->GetStatus(); }
}

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

WINAPI TT_NOSP __attribute__((noinline)) HRESULT tt_rtwq_register_platform_with_mmcss(const WCHAR *mmcss_class, DWORD *taskid, LONG priority)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (!mmcss_class || !taskid) return E_INVALIDARG;
    WCHAR cls[MMCSS_CLASS_MAX];
    read_guest_wstr_trunc_raise(cls, MMCSS_CLASS_MAX, mmcss_class);
    DWORD tid = 0;
    if (cls[0]) tt_guest_read(&tid, taskid, sizeof(tid));
    tt_guest_touch(taskid, sizeof(*taskid));
    if (cls[0] && !tid) tid = alloc_mmcss_task_id();
    LONG prio = cls[0] ? priority : 0;
    {
        tt::ScopedWrLock l(queues_lock);
        copy_wstr_trunc(platform_mmcss.cls, MMCSS_CLASS_MAX, cls);
        platform_mmcss.task_id = tid;
        platform_mmcss.priority = prio;
        platform_mmcss.registered = cls[0] != 0;
        platform_mmcss_refs++;
        for (int i = 1; i <= 7; i++) {
            copy_wstr_trunc(sys_mmcss[i].cls, MMCSS_CLASS_MAX, cls);
            sys_mmcss[i].task_id = tid;
            sys_mmcss[i].priority = prio;
            sys_mmcss[i].registered = cls[0] != 0;
            __atomic_store_n(&sys_mmcss_active[i], sys_mmcss[i].registered ? 1 : 0, __ATOMIC_RELEASE);
        }
    }
    tt_guest_write(taskid, &tid, sizeof(tid));
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_unregister_platform_from_mmcss(void)
{
    tt::SysvScopedWrLock l(queues_lock);
    if (platform_mmcss_refs <= 0) return (HRESULT)0xC00D36B6u; /* MF_E_NOT_INITIALIZED */
    if (--platform_mmcss_refs > 0) return platform_active() ? S_OK : RTWQ_E_SHUTDOWN;
    platform_mmcss = {};
    for (int i = 1; i <= 7; i++) {
        sys_mmcss[i] = {};
        __atomic_store_n(&sys_mmcss_active[i], 0, __ATOMIC_RELEASE);
    }
    return platform_active() ? S_OK : RTWQ_E_SHUTDOWN;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_set_deadline(DWORD queue_id, LONGLONG deadline, LONGLONG predeadline, HANDLE *request)
{
    if (!request || !tt_mem_writable(request, sizeof(*request))) return E_POINTER;
    if (deadline < 0 || predeadline < 0) return E_INVALIDARG;
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    if (queue_id >= 0x10000u && !valid_queue_id(queue_id)) return RTWQ_E_INVALID_WORKQUEUE;
    HANDLE h = nullptr;
    bool oom = false;
    {
        tt::SysvScopedLock l(aux_lock);
        if (!tt::try_vec_grow(deadline_entries, deadline_entries.size() + 1)) {
            oom = true;
        } else {
            do {
                DWORD seq = next_deadline_seq++;
                h = (HANDLE)(uintptr_t)(0x444C0000u ^ seq);
            } while (!h || h == (HANDLE)(intptr_t)-1);
            deadline_entries.push_back({ h, queue_id, deadline, predeadline });
        }
    }
    if (oom) return E_OUTOFMEMORY;
    if (!tt_poke(request, h)) {
        struct Cold {
            [[gnu::noinline, gnu::cold]] static void rollback(HANDLE h)
            {
                tt::SysvScopedLock l(aux_lock);
                for (size_t i = deadline_entries.size(); i-- > 0;) {
                    if (deadline_entries[i].handle == h) {
                        deadline_entries[i] = deadline_entries.back();
                        deadline_entries.pop_back();
                        break;
                    }
                }
            }
        };
        Cold::rollback(h);
        return E_POINTER;
    }
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_cancel_deadline(HANDLE request)
{
    if (!request) return E_INVALIDARG;
    tt::SysvScopedLock l(aux_lock);
    for (size_t i = 0; i < deadline_entries.size(); i++) {
        if (deadline_entries[i].handle == request) {
            deadline_entries[i] = deadline_entries.back();
            deadline_entries.pop_back();
            return S_OK;
        }
    }
    return E_INVALIDARG;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_set_long_running(DWORD queue_id, BOOL enable)
{
    if (!platform_active()) return RTWQ_E_SHUTDOWN;
    tt::ScopedWrLock l(queues_lock);
    int *refs = nullptr;
    if (queue_id <= 7) refs = &sys_long_running_refs[queue_id];
    else if (UserQueue *q = find_queue_locked(queue_id)) refs = &q->long_running_refs;
    else return RTWQ_E_INVALID_WORKQUEUE;
    if (enable) { (*refs)++; return S_OK; }
    if (*refs <= 0) return E_INVALIDARG;
    (*refs)--;
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_register_platform_events(IRtwqPlatformEvents_ *events)
{
    if (!events) return E_POINTER;
    {
        tt::SysvScopedLock l(platform_lock_m);
        if (startup_count > 0) return (HRESULT)0x8000FFFFu; /* E_UNEXPECTED: platform already started */
    }
    if (!tt_probe_com_slots(events, { 1, 2, 3, 4, 5 }, false)) return E_INVALIDARG;
    PlatformEvBox *box = PlatformEvBox::retain(events);
    if (!box) return E_OUTOFMEMORY;
    bool dup = false;
    bool started = false;
    bool oom = false;
    {
        tt::SysvScopedLock l(platform_lock_m);
        if (startup_count > 0) {
            started = true;
        } else {
            for (auto *e : platform_events) if (e->ptr == events) { dup = true; break; }
            if (!dup) {
                if (!tt::try_vec_grow(platform_events, platform_events.size() + 1)) oom = true;
                else platform_events.push_back(box);
            }
        }
    }
    if (started) { box->unpin(); return (HRESULT)0x8000FFFFu; }
    if (oom) { box->unpin(); return E_OUTOFMEMORY; }
    if (dup) box->unpin();
    return S_OK;
}

WINAPI __attribute__((noinline)) HRESULT tt_rtwq_unregister_platform_events(IRtwqPlatformEvents_ *events)
{
    if (!events) return E_POINTER;
    PlatformEvBox *drop = nullptr;
    {
        tt::SysvScopedLock l(platform_lock_m);
        for (size_t i = 0; i < platform_events.size(); i++) {
            if (platform_events[i]->ptr == events) {
                drop = platform_events[i];
                platform_events.erase(platform_events.begin() + (long)i);
                break;
            }
        }
    }
    if (!drop) return RTWQ_E_NOT_FOUND;
    drop->unpin();
    return S_OK;
}

/* ================================================================== rtworkq.dll exports */

static WINAPI TT_NOSP HRESULT tt_RtwqStartup(void) { return tt_rtwq_startup(); }
static WINAPI TT_NOSP HRESULT tt_RtwqShutdown(void) { return tt_rtwq_shutdown(); }
static WINAPI TT_NOSP HRESULT tt_RtwqLockPlatform(void) { return tt_rtwq_lock_platform(); }
static WINAPI TT_NOSP HRESULT tt_RtwqUnlockPlatform(void) { return tt_rtwq_unlock_platform(); }
static WINAPI TT_NOSP HRESULT tt_RtwqCreateAsyncResult(tt::IUnknown *obj, IMFAsyncCallback_ *cb, tt::IUnknown *state, IMFAsyncResult_ **out)
{
    if (__builtin_expect(!out, 0)) return E_POINTER;
    return tt_rtwq_create_async_result(obj, cb, state, out);
}
static WINAPI TT_NOSP HRESULT tt_RtwqInvokeCallback(IMFAsyncResult_ *result)
{
    if (__builtin_expect(!platform_active(), 0)) return RTWQ_E_SHUTDOWN;
    if (__builtin_expect(!result, 0)) return E_INVALIDARG;
    return tt_rtwq_invoke_callback(result);
}
static WINAPI TT_NOSP HRESULT tt_RtwqPutWorkItem(DWORD queue, LONG priority, IMFAsyncResult_ *result)
{
    if (__builtin_expect(!platform_active(), 0)) return RTWQ_E_SHUTDOWN;
    if (__builtin_expect(!result, 0)) return E_INVALIDARG;
    return tt_rtwq_put_work_item(queue, priority, result);
}
static WINAPI TT_NOSP HRESULT tt_RtwqAllocateWorkQueue(int queue_type, DWORD *queue) { return tt_rtwq_allocate_work_queue(queue_type, queue); }
static WINAPI TT_NOSP HRESULT tt_RtwqAllocateSerialWorkQueue(DWORD target_queue, DWORD *queue) { return tt_rtwq_allocate_serial_work_queue(target_queue, queue); }
static WINAPI TT_NOSP HRESULT tt_RtwqLockWorkQueue(DWORD queue)
{
    if (__builtin_expect(!platform_active(), 0)) return RTWQ_E_SHUTDOWN;
    if (__builtin_expect(queue <= 7, 1)) return S_OK;
    return tt_rtwq_lock_work_queue(queue);
}
static WINAPI TT_NOSP HRESULT tt_RtwqUnlockWorkQueue(DWORD queue)
{
    if (__builtin_expect(queue <= 7, 1)) return S_OK;
    return tt_rtwq_unlock_work_queue(queue);
}
static WINAPI TT_NOSP HRESULT tt_RtwqLockSharedWorkQueue(const WCHAR *usageclass, LONG priority, DWORD *taskid, DWORD *queue) { return tt_rtwq_lock_shared_work_queue(usageclass, priority, taskid, queue); }
static WINAPI TT_NOSP HRESULT tt_RtwqScheduleWorkItem(IMFAsyncResult_ *result, LONGLONG timeout, ULONGLONG *key) { return tt_rtwq_schedule_work_item(result, timeout, key); }
static WINAPI TT_NOSP HRESULT tt_RtwqPutWaitingWorkItem(HANDLE event, LONG priority, IMFAsyncResult_ *result, ULONGLONG *key) { return tt_rtwq_put_waiting_work_item(event, priority, result, key); }
static WINAPI TT_NOSP HRESULT tt_RtwqCancelWorkItem(ULONGLONG key) { return tt_rtwq_cancel_work_item(key); }
static WINAPI TT_NOSP HRESULT tt_RtwqAddPeriodicCallback(RTWQPERIODICCALLBACK_ cb, tt::IUnknown *ctx, DWORD *key) { return tt_rtwq_add_periodic_callback(cb, ctx, key); }
static WINAPI TT_NOSP HRESULT tt_RtwqRemovePeriodicCallback(DWORD key) { return tt_rtwq_remove_periodic_callback(key); }
static WINAPI TT_NOSP HRESULT tt_RtwqJoinWorkQueue(DWORD queue, HANDLE hFile, HANDLE *cookie) { return tt_rtwq_join_work_queue(queue, hFile, cookie); }
static WINAPI TT_NOSP HRESULT tt_RtwqUnjoinWorkQueue(DWORD queue, HANDLE cookie) { return tt_rtwq_unjoin_work_queue(queue, cookie); }
static WINAPI TT_NOSP HRESULT tt_RtwqGetWorkQueueMMCSSClass(DWORD queue, WCHAR *mmcss_class, DWORD *length) { return tt_rtwq_get_work_queue_mmcss_class(queue, mmcss_class, length); }
static WINAPI TT_NOSP HRESULT tt_RtwqGetWorkQueueMMCSSPriority(DWORD queue, LONG *priority) { return tt_rtwq_get_work_queue_mmcss_priority(queue, priority); }
static WINAPI TT_NOSP HRESULT tt_RtwqGetWorkQueueMMCSSTaskId(DWORD queue, DWORD *taskid) { return tt_rtwq_get_work_queue_mmcss_task_id(queue, taskid); }
static WINAPI TT_NOSP HRESULT tt_RtwqBeginRegisterWorkQueueWithMMCSS(DWORD queue, const WCHAR *mmcss_class, DWORD taskid, LONG priority, IMFAsyncCallback_ *cb, tt::IUnknown *state) { return tt_rtwq_begin_register_work_queue_with_mmcss(queue, mmcss_class, taskid, priority, cb, state); }
static WINAPI TT_NOSP HRESULT tt_RtwqEndRegisterWorkQueueWithMMCSS(IMFAsyncResult_ *result, DWORD *taskid) { return tt_rtwq_end_register_work_queue_with_mmcss(result, taskid); }
static WINAPI TT_NOSP HRESULT tt_RtwqBeginUnregisterWorkQueueWithMMCSS(DWORD queue, IMFAsyncCallback_ *cb, tt::IUnknown *state) { return tt_rtwq_begin_unregister_work_queue_with_mmcss(queue, cb, state); }
static WINAPI TT_NOSP HRESULT tt_RtwqEndUnregisterWorkQueueWithMMCSS(IMFAsyncResult_ *result) { return tt_rtwq_end_unregister_work_queue_with_mmcss(result); }
static WINAPI TT_NOSP HRESULT tt_RtwqRegisterPlatformWithMMCSS(const WCHAR *mmcss_class, DWORD *taskid, LONG priority) { return tt_rtwq_register_platform_with_mmcss(mmcss_class, taskid, priority); }
static WINAPI TT_NOSP HRESULT tt_RtwqUnregisterPlatformFromMMCSS(void) { return tt_rtwq_unregister_platform_from_mmcss(); }
static WINAPI TT_NOSP HRESULT tt_RtwqSetDeadline(DWORD queue_id, LONGLONG deadline, HANDLE *request) { return tt_rtwq_set_deadline(queue_id, deadline, 0, request); }
static WINAPI TT_NOSP HRESULT tt_RtwqSetDeadline2(DWORD queue_id, LONGLONG deadline, LONGLONG predeadline, HANDLE *request) { return tt_rtwq_set_deadline(queue_id, deadline, predeadline, request); }
static WINAPI TT_NOSP HRESULT tt_RtwqCancelDeadline(HANDLE request) { return tt_rtwq_cancel_deadline(request); }
static WINAPI TT_NOSP HRESULT tt_RtwqSetLongRunning(DWORD queue_id, BOOL enable) { return tt_rtwq_set_long_running(queue_id, enable); }
static WINAPI TT_NOSP HRESULT tt_RtwqRegisterPlatformEvents(IRtwqPlatformEvents_ *events) { return tt_rtwq_register_platform_events(events); }
static WINAPI TT_NOSP HRESULT tt_RtwqUnregisterPlatformEvents(IRtwqPlatformEvents_ *events) { return tt_rtwq_unregister_platform_events(events); }

static int32_t g_rtwq_clean_shutdown = 0;

static WINAPI DWORD tt_RtwqDebugGetOutstandingRefs(void)
{
    tt::ScopedLock l(platform_lock_m);
    int refs = platform_lock_count + live_async_results;
    return refs > 0 ? (DWORD)refs : 0u;
}

static WINAPI HRESULT tt_RtwqDebugSetCleanShutdown(BOOL fClean)
{
    __atomic_store_n(&g_rtwq_clean_shutdown, fClean ? 1 : 0, __ATOMIC_RELEASE);
    return S_OK;
}

static WINAPI DWORD tt_RtwqGetPlatform(void)
{
    TT_LEAF();
    return 0x0002u; /* RTWQ / MF desktop platform */
}

TT_EXPORTS("rtworkq", rtworkq,
    TT_X(RtwqStartup), TT_X(RtwqShutdown), TT_X(RtwqLockPlatform), TT_X(RtwqUnlockPlatform),
    TT_X(RtwqCreateAsyncResult), TT_X(RtwqInvokeCallback), TT_X(RtwqPutWorkItem),
    TT_X(RtwqAllocateWorkQueue), TT_X(RtwqAllocateSerialWorkQueue),
    TT_X(RtwqLockWorkQueue), TT_X(RtwqUnlockWorkQueue), TT_X(RtwqLockSharedWorkQueue),
    TT_X(RtwqScheduleWorkItem), TT_X(RtwqPutWaitingWorkItem), TT_X(RtwqCancelWorkItem),
    TT_X(RtwqAddPeriodicCallback), TT_X(RtwqRemovePeriodicCallback),
    TT_X(RtwqJoinWorkQueue), TT_X(RtwqUnjoinWorkQueue),
    TT_X(RtwqGetWorkQueueMMCSSClass), TT_X(RtwqGetWorkQueueMMCSSPriority), TT_X(RtwqGetWorkQueueMMCSSTaskId),
    TT_X(RtwqBeginRegisterWorkQueueWithMMCSS), TT_X(RtwqEndRegisterWorkQueueWithMMCSS),
    TT_X(RtwqBeginUnregisterWorkQueueWithMMCSS), TT_X(RtwqEndUnregisterWorkQueueWithMMCSS),
    TT_X(RtwqRegisterPlatformWithMMCSS), TT_X(RtwqUnregisterPlatformFromMMCSS),
    TT_X(RtwqSetDeadline), TT_X(RtwqSetDeadline2), TT_X(RtwqCancelDeadline),
    TT_X(RtwqSetLongRunning), TT_X(RtwqRegisterPlatformEvents), TT_X(RtwqUnregisterPlatformEvents),
    TT_X(RtwqDebugGetOutstandingRefs), TT_X(RtwqDebugSetCleanShutdown), TT_X(RtwqGetPlatform))
