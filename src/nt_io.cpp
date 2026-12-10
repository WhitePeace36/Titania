/* NT asynchronous I/O requests, see nt_io.h. Completions come on native threads too: nothing here touches a TEB. */
#include "nt_io.h"

extern void tt_iocp_post(tt_object *o, ULONG_PTR key, void *ov, DWORD status, ULONG_PTR bytes);

tt_nt_req tt_nt_reqs[TT_NT_REQS];   /* .bss: only the slots in use cost memory */
LONG tt_nt_req_live;                /* requests begun and not done (atomic) */
static pthread_mutex_t req_lock = PTHREAD_MUTEX_INITIALIZER;
static tt_nt_req *req_free;
static size_t req_used;             /* slots handed out at least once */

tt_nt_req *tt_nt_req_begin(void *iosb, tt_object *ev, void *apc, void *ctx, int64_t off)
{
    tt_nt_req *r;
    {
        tt::ScopedLock l(req_lock);
        if (req_free) { r = req_free; req_free = r->next; }
        else if (req_used < TT_NT_REQS) r = &tt_nt_reqs[req_used++];
        else return nullptr;
        r->iosb = iosb;             /* under the lock, as tt_nt_req_find reads it */
    }
    r->ov.Internal = r->ov.InternalHigh = 0;
    r->ov.Offset = (DWORD)off; r->ov.OffsetHigh = (DWORD)((uint64_t)off >> 32);
    r->ov.hEvent = nullptr;         /* the event and the packet are tt_nt_req_complete's */
    r->ev = ev; r->apc = apc; r->ctx = ctx; r->thread = nullptr;
    r->refs = 2; r->completed = false;
    if (ev) { __atomic_add_fetch(&ev->refs, 1, __ATOMIC_ACQ_REL); tt_event_reset(ev); }
    if (apc) { r->thread = tt_current(); tt_thread_pin(r->thread); }
    __atomic_add_fetch(&tt_nt_req_live, 1, __ATOMIC_RELAXED);
    return r;
}
static void req_unref(tt_nt_req *r, LONG n)
{
    if (__atomic_sub_fetch(&r->refs, n, __ATOMIC_ACQ_REL)) return;
    if (r->ev) tt_object_release(r->ev);
    __atomic_sub_fetch(&tt_nt_req_live, 1, __ATOMIC_RELAXED);
    tt::ScopedLock l(req_lock);
    r->iosb = nullptr; r->next = req_free; req_free = r;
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
static WINAPI void nt_apc_thunk(ULONG_PTR p) { nt_apc a = *(nt_apc *)p; free((void *)p); a.fn(a.ctx, a.iosb, 0); }
void tt_nt_queue_apc(tt_thread *t, void *fn, void *ctx, void *iosb)
{
    nt_apc *a = (nt_apc *)malloc(sizeof *a);
    if (!a) return;
    *a = { (void (WINAPI *)(void *, void *, ULONG))fn, ctx, iosb };
    tt_queue_apc(t, nt_apc_thunk, (ULONG_PTR)a);
}

void tt_nt_req_complete(tt_object *o, tt_nt_req *r, DWORD status, ULONG_PTR bytes, bool sync_success)
{
    tt_object *port = o && !r->apc && r->ctx && !(sync_success && (o->port_flags & 1)) ? o->port : nullptr;
    ULONG_PTR key = port ? o->port_key : 0;
    r->ov.InternalHigh = bytes;
    __atomic_store_n(&r->ov.Internal, (ULONG_PTR)status, __ATOMIC_RELEASE);
    char *io = (char *)r->iosb;
    if (tt_poke((ULONG_PTR *)(io + sizeof(void *)), bytes)) tt_poke<true>((DWORD *)io, status);
    __atomic_store_n(&r->completed, true, __ATOMIC_RELEASE);
    if (r->ev) tt_event_set(r->ev);
    if (r->apc) tt_nt_queue_apc(r->thread, r->apc, r->ctx, r->iosb);
    else if (port) tt_iocp_post(port, key, r->ctx, status, bytes);
    req_unref(r, 1);
}
void *tt_nt_req_find(void *iosb)
{
    if (!iosb || !__atomic_load_n(&tt_nt_req_live, __ATOMIC_RELAXED)) return iosb;
    tt::ScopedLock l(req_lock);
    for (size_t i = 0; i < req_used; i++)
        if (tt_nt_reqs[i].iosb == iosb && !__atomic_load_n(&tt_nt_reqs[i].completed, __ATOMIC_ACQUIRE)) return &tt_nt_reqs[i];
    return iosb;
}
