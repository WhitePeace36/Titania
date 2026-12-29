/* NT asynchronous I/O requests, see nt_io.h. Completions come on native threads too: nothing here touches a TEB. */
#include "nt_io.h"
#include "iocp_post.h"
#include "util/apc_hold.h"
#include "util/code_ptr.h"

extern void tt_iocp_post_deferred(tt_object *o, ULONG_PTR key, void *ov, DWORD status, ULONG_PTR bytes, void *deferred_iosb);
extern void tt_ov_wake_if_needed(void *ovp);
extern void tt_pipe_transfer_pends(tt_object *o);
extern void tt_pipe_transfer_done(tt_object *o);

tt_nt_req tt_nt_reqs[TT_NT_REQS];   /* .bss: only the slots in use cost memory */
LONG tt_nt_req_live;                /* requests begun and not done (atomic) */
static constexpr size_t REQ_SHARDS = 64;
static constexpr size_t REQ_BUCKETS_PER_SHARD = 4;
static constexpr size_t REQ_SLOTS_PER_SHARD = TT_NT_REQS / REQ_SHARDS;
static_assert(TT_NT_REQS % REQ_SHARDS == 0, "TT_NT_REQS must divide evenly into REQ_SHARDS");

struct alignas(64) req_shard {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    tt_nt_req *free_list = nullptr;
    size_t used = 0;                /* slots handed out at least once from this shard's slice */
    tt_nt_req *buckets[REQ_BUCKETS_PER_SHARD] = {};
};
static req_shard req_shards[REQ_SHARDS];

static inline size_t iosb_hash(const void *p)
{
    uintptr_t h = (uintptr_t)p >> 4;
    h ^= h >> 8;
    h ^= h >> 16;
    return (size_t)h;
}
static inline tt_nt_req *req_pop_locked(size_t si)
{
    req_shard &sh = req_shards[si];
    if (sh.free_list) {
        tt_nt_req *r = sh.free_list;
        sh.free_list = r->next;
        return r;
    }
    if (sh.used < REQ_SLOTS_PER_SHARD)
        return &tt_nt_reqs[si * REQ_SLOTS_PER_SHARD + sh.used++];
    return nullptr;
}

static void req_clear_busy(tt_nt_req *r)
{
    tt_object *f = __atomic_exchange_n(&r->file, nullptr, __ATOMIC_ACQ_REL);
    if (!f) return;
    tt_obj_lock(f);
    if (__atomic_sub_fetch(&f->nt_busy, 1, __ATOMIC_ACQ_REL) == 0) tt_obj_wake_locked(f);
    tt_obj_unlock(f);
    tt_object_release(f);
}

tt_nt_req *tt_nt_req_begin(tt_object *o, void *iosb, tt_object *ev, void *apc, void *ctx, int64_t off)
{
    size_t h = iosb ? iosb_hash(iosb) : ((uintptr_t)o >> 6);
    size_t si = h & (REQ_SHARDS - 1);
    size_t bi = (h >> 6) & (REQ_BUCKETS_PER_SHARD - 1);
    tt_nt_req *r = nullptr;
    pthread_mutex_lock(&req_shards[si].lock);
    r = req_pop_locked(si);
    if (!r) {
        pthread_mutex_unlock(&req_shards[si].lock);
        for (size_t k = 1; k < REQ_SHARDS && !r; k++) {
            size_t di = (si + k) & (REQ_SHARDS - 1);
            pthread_mutex_lock(&req_shards[di].lock);
            r = req_pop_locked(di);
            pthread_mutex_unlock(&req_shards[di].lock);
        }
        if (!r) return nullptr;
        pthread_mutex_lock(&req_shards[si].lock);
    }
    r->shard = (uint8_t)si;
    r->iosb = iosb;                 /* under the shard lock, as tt_nt_req_find_pin reads it */
    r->refs = 2;
    r->completed = false;
    if (iosb) {
        tt_nt_req **hd = &req_shards[si].buckets[bi];
        r->hnext = *hd;
        if (*hd) (*hd)->hpprev = &r->hnext;
        r->hpprev = hd;
        *hd = r;
    } else {
        r->hnext = nullptr;
        r->hpprev = nullptr;
    }
    pthread_mutex_unlock(&req_shards[si].lock);
    r->ov.Internal = r->ov.InternalHigh = 0;
    r->ov.Offset = (DWORD)off; r->ov.OffsetHigh = (DWORD)((uint64_t)off >> 32);
    r->ov.hEvent = nullptr;         /* the event and the packet are tt_nt_req_complete's */
    r->ev = ev; r->file = nullptr; r->apc = apc; r->ctx = ctx; r->thread = nullptr;
    if (ev) {
        __atomic_add_fetch(&ev->refs, 1, __ATOMIC_ACQ_REL);
        tt_event_reset(ev);
        if (o && o->type == TT_OBJ_FILE && o->u.file.pipe) tt_pipe_transfer_pends(o);
    } else if (o && o->type == TT_OBJ_FILE && !(__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & 2)) {
        __atomic_and_fetch(&o->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
        __atomic_add_fetch(&o->nt_busy, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&r->file, o, __ATOMIC_RELEASE);
    }
    if (apc) { r->thread = tt_current(); tt_thread_pin(r->thread); }
    __atomic_add_fetch(&tt_nt_req_live, 1, __ATOMIC_RELAXED);
    return r;
}
static void req_unref(tt_nt_req *r, LONG n)
{
    if (__atomic_sub_fetch(&r->refs, n, __ATOMIC_ACQ_REL)) return;
    req_clear_busy(r);
    if (r->ev) tt_object_release(r->ev);
    __atomic_sub_fetch(&tt_nt_req_live, 1, __ATOMIC_RELAXED);
    req_shard &sh = req_shards[r->shard];
    tt::ScopedLock l(sh.lock);
    if (r->hpprev) {
        *r->hpprev = r->hnext;
        if (r->hnext) r->hnext->hpprev = r->hpprev;
        r->hpprev = nullptr;
        r->hnext = nullptr;
    }
    r->iosb = nullptr; r->next = sh.free_list; sh.free_list = r;
}
NTSTATUS tt_nt_req_end(tt_nt_req *r, bool ok, DWORD error, NTSTATUS failed)
{
    NTSTATUS st = ok ? 0 : error == 997 /* ERROR_IO_PENDING */ ? (NTSTATUS)0x103 /* STATUS_PENDING */ : failed;
    bool pending = !ok && error == 997;
    /* failed at once without a completion: nothing will drop the completion's reference */
    req_unref(r, pending || __atomic_load_n(&r->completed, __ATOMIC_ACQUIRE) ? 1 : 2);
    return st;
}
struct nt_apc { void (WINAPI *fn)(void *, void *, ULONG); void *ctx, *iosb; };
static WINAPI void nt_apc_thunk(ULONG_PTR p)
{
    nt_apc a = *(nt_apc *)p;
    free((void *)p);
    if (a.fn && tt_code_callable((const void *)a.fn)) a.fn(a.ctx, a.iosb, 0);
}
void tt_nt_queue_apc(tt_thread *t, void *fn, void *ctx, void *iosb)
{
    if (!t || __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return;
    nt_apc *a = (nt_apc *)malloc(sizeof *a);
    if (!a) return;
    *a = { (void (WINAPI *)(void *, void *, ULONG))fn, ctx, iosb };
    tt_queue_apc(t, nt_apc_thunk, (ULONG_PTR)a, tt_apc_drop_free);
}

static __attribute__((noinline, cold)) void trace_nt_io_done(const void *iosb, const void *ctx, DWORD status, ULONG_PTR bytes, const void *ev, const void *port)
{
    static __thread uint32_t s_cnt;
    if (status == 0) {
        if (s_cnt >= 256u) return;
        s_cnt++;
    }
    tt_log("nt_io_done: iosb=%p ctx=%p st=0x%x bytes=%lu ev=%p port=%p\n",
           iosb, ctx, (unsigned)status, (unsigned long)bytes, ev, port);
}

void tt_nt_req_complete(tt_object *o, tt_nt_req *r, DWORD status, ULONG_PTR bytes, bool sync_success)
{
    tt_object *port = nullptr;
    ULONG_PTR key = 0;
    if (o && !r->apc && r->ctx && !(sync_success && (__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & 1)))
        tt_iocp_load_binding(o, &port, &key);
    char *io = (char *)r->iosb;
    struct tt_apc *a = r->apc ? tt_apc_hold(r->thread, nt_apc_thunk, nt_apc{ (void (WINAPI *)(void *, void *, ULONG))r->apc, r->ctx, r->iosb }) : nullptr;
    tt_iocp_announce(port);
    if (tt_poke((ULONG_PTR *)(io + sizeof(void *)), bytes)) tt_poke<true>((DWORD *)io, status);
    tt_ov_wake_if_needed(r->iosb);
    r->ov.InternalHigh = bytes;
    req_clear_busy(r);
    __atomic_store_n(&r->completed, true, __ATOMIC_RELEASE);
    __atomic_store_n(&r->ov.Internal, (ULONG_PTR)status, __ATOMIC_SEQ_CST);
    tt_ov_wake_if_needed(&r->ov);
    if (!r->ev && o && o->type == TT_OBJ_FILE && o->u.file.pipe) tt_pipe_transfer_done(o);
    if (r->ev) tt_event_set(r->ev);
    if (r->apc) tt_apc_let_go(r->thread, a);
    else if (port) {
        if (__builtin_expect(tt_debug >= 1, 0)) trace_nt_io_done(r->iosb, r->ctx, status, bytes, r->ev, port);
        tt_iocp_post_announced(port, key, r->ctx, status, bytes);
    }
    req_unref(r, 1);
}
void tt_nt_req_complete_iocp_only(tt_object *o, tt_nt_req *r, DWORD status, ULONG_PTR bytes)
{
    tt_object *port = nullptr;
    ULONG_PTR key = 0;
    if (o && !r->apc && r->ctx) tt_iocp_load_binding(o, &port, &key);
    r->ov.InternalHigh = bytes;
    __atomic_store_n(&r->completed, true, __ATOMIC_RELEASE);
    __atomic_store_n(&r->ov.Internal, (ULONG_PTR)status, __ATOMIC_SEQ_CST);
    tt_ov_wake_if_needed(&r->ov);
    req_clear_busy(r);
    if (port) {
        if (__builtin_expect(tt_debug >= 1, 0)) trace_nt_io_done(r->iosb, r->ctx, status, bytes, r->ev, port);
        tt_iocp_post_deferred(port, key, r->ctx, status, bytes, r->iosb);
    }
    req_unref(r, 1);
}
void tt_nt_req_abandon(tt_nt_req *r)
{
    __atomic_store_n(&r->completed, true, __ATOMIC_RELEASE);
    __atomic_store_n(&r->ov.Internal, (ULONG_PTR)0xC0000120u, __ATOMIC_SEQ_CST);
    tt_ov_wake_if_needed(&r->ov);
    req_clear_busy(r);
    req_unref(r, 1);
}
void *tt_nt_req_find_pin(void *iosb, tt_nt_req **pin)
{
    *pin = nullptr;
    if (!iosb || !__atomic_load_n(&tt_nt_req_live, __ATOMIC_RELAXED)) return iosb;
    size_t h = iosb_hash(iosb);
    req_shard &sh = req_shards[h & (REQ_SHARDS - 1)];
    tt::ScopedLock l(sh.lock);
    for (tt_nt_req *r = sh.buckets[(h >> 6) & (REQ_BUCKETS_PER_SHARD - 1)]; r; r = r->hnext) {
        if (r->iosb != iosb || __atomic_load_n(&r->completed, __ATOMIC_ACQUIRE)) continue;
        LONG rc = __atomic_load_n(&r->refs, __ATOMIC_RELAXED);
        while (rc > 0 && !__atomic_compare_exchange_n(&r->refs, &rc, rc + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {}
        if (rc > 0) { *pin = r; return r; }
    }
    return iosb;
}
size_t tt_nt_req_find_pin_all(void *iosb, tt_nt_req **out, size_t max)
{
    if (!iosb || !out || !max || !__atomic_load_n(&tt_nt_req_live, __ATOMIC_RELAXED)) return 0;
    size_t n = 0;
    size_t h = iosb_hash(iosb);
    req_shard &sh = req_shards[h & (REQ_SHARDS - 1)];
    tt::ScopedLock l(sh.lock);
    for (tt_nt_req *r = sh.buckets[(h >> 6) & (REQ_BUCKETS_PER_SHARD - 1)]; r && n < max; r = r->hnext) {
        if (r->iosb != iosb || __atomic_load_n(&r->completed, __ATOMIC_ACQUIRE)) continue;
        LONG rc = __atomic_load_n(&r->refs, __ATOMIC_RELAXED);
        while (rc > 0 && !__atomic_compare_exchange_n(&r->refs, &rc, rc + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {}
        if (rc > 0) out[n++] = r;
    }
    return n;
}
void tt_nt_req_unpin(tt_nt_req *r)
{
    if (r) req_unref(r, 1);
}
