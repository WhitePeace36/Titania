/*
 * \Device\Afd: the ioctls of Windows' socket driver, which programs with their own event loop call directly
 * (IOCTL_AFD_POLL: wepoll, libuv, Rust's mio, so Node, Electron and many launchers). All of them run on the sockets'
 * one reactor and operation queues (ws2_32.cpp); a request is a tt_nt_req (nt_io.h).
 *
 * A poll is one-shot: it completes once one of its sockets has one of the wanted events, with the sockets that have
 * any, or when its time is over (STATUS_TIMEOUT), it is cancelled, or its handle is closed. The handle it is issued on
 * is a socket or \Device\Afd itself, which is a socket object of no family here, so cancelling and closing it work alike.
 *
 * Lock ordering (strictly tt_sock.m -> leaf locks; leaf locks never nest with each other or acquire tt_sock.m):
 *   - tt_sock.m: guards s->afd_polls, s->afd_main, s->afd_want, and each afd_ent's in_sock link on s.
 *     (Single-socket IOCTL_AFD_POLL fast path holds s->m across owner/issuer/timer/pool leaf locks to avoid a second lock/probe.)
 *   - Leaf locks:
 *     - owner_shards[64].m: guards intrusive per-owner handle buckets (afd_cancel, \Device\Afd close).
 *     - issuer_shards[64].m: guards intrusive per-issuer thread buckets (tt_afd_thread_exit, cancel_on_exit only).
 *     - timer_lock: guards timed_heap and afd_next (timed polls only).
 *     - afd_pool_lock: guards the recycled afd_poll/afd_ent free lists.
 * Atomic afd_poll::claim (0 -> 1, paired with finishing_begin() before CAS) picks the single winner; detach_poll
 * unlinks all remaining structures with no lock nesting before complete() runs.
 */
#include "ws2_32_internal.h"
#include "util/filetime.h"
#include "util/nosuspend.h"
#include "util/open_eintr.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include "nt_due.h"
#include "nt_io.h"
#include <poll.h>

extern bool tt_process_is_shutting_down(void);

namespace {
enum { P_READ = 1, P_OOB = 2, P_WRITE = 4, P_HUP = 8, P_RESET = 0x10, P_CLOSE = 0x20, P_CONNECT = 0x40, P_ACCEPT = 0x80, P_CONNECT_ERR = 0x100 };
#pragma pack(push, 4)
struct poll_sock { ULONG_PTR socket; int flags, status; };
struct poll_params { int64_t timeout; ULONG count; BYTE exclusive, pad[3]; };
#pragma pack(pop)
static_assert(sizeof(poll_params) == 16 && sizeof(poll_sock) == sizeof(ULONG_PTR) + 8);
constexpr NTSTATUS STATUS_INVALID_PARAMETER = (NTSTATUS)0xC000000D;
struct afd_nt_req_retire { tt_nt_req *q; afd_nt_req_retire *next; };
constexpr unsigned AFD_NT_REQ_POOL_CAP = 64;
afd_nt_req_retire *g_afd_nt_req_pool[AFD_NT_REQ_POOL_CAP];
int32_t g_afd_nt_req_pool_n = 0;
uint32_t g_afd_nt_req_pool_hint = 0;
afd_nt_req_retire *afd_nt_req_pool_try_pop(void)
{
    if (__atomic_load_n(&g_afd_nt_req_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_afd_nt_req_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < AFD_NT_REQ_POOL_CAP; i++) {
        unsigned idx = (start + i) & (AFD_NT_REQ_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_afd_nt_req_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (afd_nt_req_retire *n = __atomic_exchange_n(&g_afd_nt_req_pool[idx], (afd_nt_req_retire *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_afd_nt_req_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_afd_nt_req_pool_hint, idx, __ATOMIC_RELAXED);
            return n;
        }
    }
    return nullptr;
}
bool afd_nt_req_pool_try_push(afd_nt_req_retire *n)
{
    if (!n || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_afd_nt_req_pool_n, __ATOMIC_RELAXED) >= (int32_t)AFD_NT_REQ_POOL_CAP) return false;
    n->q = nullptr;
    n->next = nullptr;
    unsigned start = __atomic_load_n(&g_afd_nt_req_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < AFD_NT_REQ_POOL_CAP; i++) {
        unsigned idx = (start + i) & (AFD_NT_REQ_POOL_CAP - 1u);
        if (__atomic_load_n(&g_afd_nt_req_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        afd_nt_req_retire *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_afd_nt_req_pool[idx], &exp, n, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_afd_nt_req_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_afd_nt_req_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}
afd_nt_req_retire *g_afd_nt_req_retired = nullptr;
void afd_nt_req_drain(void);
TT_RETIRE_DRAIN_HOOK(g_afd_nt_req_drain_hook, afd_nt_req_drain)
void afd_nt_req_repush(void *p)
{
    auto *list = static_cast<afd_nt_req_retire *>(p);
    if (!list) return;
    afd_nt_req_retire *tail = list;
    while (tail->next) tail = tail->next;
    afd_nt_req_retire *h = __atomic_load_n(&g_afd_nt_req_retired, __ATOMIC_RELAXED);
    do { tail->next = h; }
    while (!__atomic_compare_exchange_n(&g_afd_nt_req_retired, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_afd_nt_req_drain_hook);
}
void afd_nt_req_drain(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_afd_nt_req_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_afd_nt_req_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, afd_nt_req_repush, /*at_end=*/true);
    afd_nt_req_retire *list = nullptr;
    {
        tt::NoSuspend ns;
        list = __atomic_exchange_n(&g_afd_nt_req_retired, (afd_nt_req_retire *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        afd_nt_req_retire *cur = list;
        {
            tt::NoSuspend ns;
            list = cur->next;
            repush.held(list);
            cur->next = nullptr;
        }
        tt_nt_req_unpin(cur->q);
        if (!afd_nt_req_pool_try_push(cur)) delete cur;
    }
    repush.end();
}
void afd_nt_req_at_end(void *p)
{
    auto *n = (afd_nt_req_retire *)p;
    if (!n) return;
    afd_nt_req_retire *h = __atomic_load_n(&g_afd_nt_req_retired, __ATOMIC_RELAXED);
    do { n->next = h; }
    while (!__atomic_compare_exchange_n(&g_afd_nt_req_retired, &h, n, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_afd_nt_req_drain_hook);
}
}
struct tt_ws2::afd_ent { tt_ws2::afd_poll *p; tt_object *o; ULONG_PTR h; int mask, flags, status; afd_ent *next; bool in_sock; bool detached; };
struct tt_ws2::afd_poll {
    void *ov; tt_object *owner;            /* the request and the handle it was issued on (a reference) */
    uint64_t issuer;                       /* tt_issuer(): CancelIo + synchronous thread-exit cancellation */
    void *out; poll_params head;
    uint64_t deadline;                     /* CLOCK_MONOTONIC ns, 0: none */
    size_t n; afd_ent *e;
    uint32_t claim;                        /* atomic: 0 = live, 1 = claimed by single winner */
    int32_t refs;                          /* atomic: 2 while afd_poll_ioctl registers, 1 for winner */
    bool cancel_on_exit;                   /* true unless IOCP + apc_context + !event (Windows async thread-exit rule) */
    uint8_t done_mode;                     /* 0: normal, 1: IOCP-only cancel (keep IOSB), 2: silent abandon */
    DWORD status;
    bool in_owner, owner_detached;
    bool in_issuer, issuer_detached;
    bool timer_detached;
    afd_poll *owner_next, *owner_prev;
    afd_poll *issuer_next, *issuer_prev;
    afd_poll *done_next;
    size_t heap_idx;                       /* index in timed_heap, SIZE_MAX if untimed/unlinked */
    afd_ent inline_ent;                    /* inline entry when n == 1 (avoids 2nd heap alloc) */
};
namespace {
constexpr size_t AFD_SHARDS = 64;
constexpr size_t OWNER_BUCKETS = 64;
constexpr size_t ISSUER_BUCKETS = 16;
struct alignas(64) afd_owner_shard {
    alignas(64) uint32_t count = 0;        /* atomic: active polls in this shard */
    alignas(64) pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    afd_poll *buckets[OWNER_BUCKETS] = {};
};
struct alignas(64) afd_issuer_shard {
    alignas(64) uint32_t count = 0;        /* atomic: active cancel_on_exit polls in this shard */
    alignas(64) pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    afd_poll *buckets[ISSUER_BUCKETS] = {};
};
static_assert(offsetof(afd_owner_shard, m) >= 64 && offsetof(afd_issuer_shard, m) >= 64);
afd_owner_shard owner_shards[AFD_SHARDS];
afd_issuer_shard issuer_shards[AFD_SHARDS];
alignas(64) pthread_mutex_t timer_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<afd_poll *> timed_heap;        /* min-heap of live timed polls by deadline (timer_lock) */
alignas(64) uint32_t afd_exit_watch;       /* atomic count of active polls with cancel_on_exit */

static inline size_t owner_hash(const tt_object *o)
{
    uintptr_t v = (uintptr_t)o;
    v ^= v >> 16;
    v *= (uintptr_t)0x9E3779B9u;
    return (size_t)(v ^ (v >> 16));
}
static inline size_t owner_shard_idx(const tt_object *o) { return owner_hash(o) & (AFD_SHARDS - 1); }
static inline size_t owner_bucket_idx(const tt_object *o) { return (owner_hash(o) >> 6) & (OWNER_BUCKETS - 1); }
static inline size_t issuer_shard_idx(uint64_t issuer) { return (size_t)(issuer & (AFD_SHARDS - 1)); }
static inline size_t issuer_bucket_idx(uint64_t issuer) { return (size_t)((issuer >> 6) & (ISSUER_BUCKETS - 1)); }
}
uint64_t tt_ws2::afd_next;                 /* atomic: the earliest deadline, 0: none (the reactor's timeout) */

static int wsa_err_status(int wsa, int fallback_errno)
{
    switch (wsa) {
    case 0: return 0;
    case WSAECONNREFUSED:  return (int)errno_status(ECONNREFUSED);
    case WSAETIMEDOUT:     return (int)errno_status(ETIMEDOUT);
    case WSAENETUNREACH:   return (int)errno_status(ENETUNREACH);
    case WSAENETDOWN:      return (int)errno_status(ENETDOWN);
    case WSAEHOSTUNREACH:  return (int)errno_status(EHOSTUNREACH);
    case WSAECONNRESET:    return (int)errno_status(ECONNRESET);
    case WSAECONNABORTED:  return (int)errno_status(ECONNABORTED);
    case WSAEACCES:        return (int)errno_status(EACCES);
    case WSAEADDRNOTAVAIL: return (int)errno_status(EADDRNOTAVAIL);
    case WSAEADDRINUSE:    return (int)errno_status(EADDRINUSE);
    case WSAENOBUFS:       return (int)errno_status(ENOBUFS);
    case WSAESHUTDOWN:     return (int)errno_status(ESHUTDOWN);
    case WSAENOTCONN:      return (int)errno_status(ENOTCONN);
    case WSAEINVAL:        return (int)errno_status(EINVAL);
    case WSAEFAULT:        return (int)errno_status(EFAULT);
    default:               return (int)errno_status(fallback_errno);
    }
}
static int connect_err_status(int wsa) { return wsa_err_status(wsa, ECONNREFUSED); }
/* s->m held: the poll events the socket has now; *status: of a failed connection; *rev_out: host poll revents */
static int afd_flags(tt_sock *s, int *status, int *rev_out = nullptr)
{
    int fd = s->o->u.file.fd, f = 0;
    *status = 0;
    if (rev_out) *rev_out = 0;
    if (fd < 0) return P_CLOSE;
    bool stream = s->type == SOCK_STREAM;
    if (stream && s->state == ST_FRESH) {
        if (!s->errs[4]) return 0;
        *status = connect_err_status(s->errs[4]);
        return P_CONNECT_ERR;
    }
    pollfd pf = { fd, POLLIN | POLLPRI | POLLOUT | POLLRDHUP, 0 };
    int pr;
    do { pr = poll(&pf, 1, 0); } while (pr < 0 && errno == EINTR);
    if (pr < 0) return 0;
    int r = pf.revents;
    if (rev_out) *rev_out = r;
    if (s->state == ST_LISTENING) return (r & POLLIN) || __atomic_load_n(&s->deferred_fd, __ATOMIC_ACQUIRE) >= 0 ? P_ACCEPT : 0;
    if (!stream) return ((r & (POLLIN | POLLERR)) || (is_udp(s) && udp_readable_pending(s)) ? P_READ : 0) | (r & POLLOUT ? P_WRITE : 0) | (s->state == ST_CONNECTED ? P_CONNECT : 0);
    if (s->state == ST_CONNECTING) {
        if (!(r & (POLLOUT | POLLERR | POLLHUP))) return 0;
        int cerr = connect_result_locked(s);
        if (selected(s)) post_events(s, cerr ? WS_FD_CONNECT : WS_FD_CONNECT | WS_FD_WRITE);
        if (cerr) {
            *status = connect_err_status(s->errs[4]);
            return P_CONNECT_ERR;
        }
    }
    f = P_CONNECT;
    bool reset = s->dead || s->peek_err != 0 || __atomic_load_n(&s->reset_err, __ATOMIC_ACQUIRE) != 0;
    if (r & (POLLIN | POLLERR | POLLHUP | POLLRDHUP)) {
        char c;
        ssize_t k;
        do { k = recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT); } while (k < 0 && errno == EINTR);
        if (k > 0) {
            f |= P_READ;
            if (r & POLLERR) reset = true;
        } else if (k < 0 && errno != EAGAIN) {
            int e = errno;
            note_stream_rst(s, e);
            if (!s->peek_err) s->peek_err = e;
            reset = true;
        } else if (k == 0 && (r & POLLERR)) {
            note_stream_rst(s, ECONNRESET);
            reset = true;
        }
        if (k == 0 || (r & POLLRDHUP)) f |= P_HUP;
    }
    if (s->rd_shut) f &= ~P_HUP;   /* (its own shutdown(SD_RECEIVE), which the host reports like the peer's) */
    if (reset) return (f & ~P_HUP) | P_RESET | P_WRITE;
    for (auto &kv : s->emu) if (kv.first == 0x7FFF5555u && kv.second) { f |= P_OOB; break; }
    if (r & POLLPRI) {
        __atomic_store_n(&s->oob_used, true, __ATOMIC_RELAXED);
        int in = 0; socklen_t l = sizeof in;
        getsockopt(fd, SOL_SOCKET, SO_OOBINLINE, &in, &l);
        f |= in ? P_READ : P_OOB;
    }
    return r & POLLOUT ? f | P_WRITE : f;
}
/* s->m held: pure userspace readiness flags that epoll won't wake for (zero syscalls) */
static int afd_synthetic_flags(tt_sock *s, int *status)
{
    int fd = s->o->u.file.fd, f = 0;
    *status = 0;
    if (fd < 0) return P_CLOSE;
    bool stream = s->type == SOCK_STREAM;
    if (stream && s->state == ST_FRESH) {
        if (!s->errs[4]) return 0;
        *status = connect_err_status(s->errs[4]);
        return P_CONNECT_ERR;
    }
    if (s->state == ST_LISTENING) return __atomic_load_n(&s->deferred_fd, __ATOMIC_ACQUIRE) >= 0 ? P_ACCEPT : 0;
    if (!stream) return ((is_udp(s) && udp_readable_pending(s)) ? P_READ : 0) | (s->state == ST_CONNECTED ? P_CONNECT : 0);
    if (s->state == ST_CONNECTING) return 0;
    f = P_CONNECT;
    bool reset = s->dead || s->peek_err != 0 || __atomic_load_n(&s->reset_err, __ATOMIC_ACQUIRE) != 0;
    if (reset) return f | P_RESET | P_WRITE;
    for (auto &kv : s->emu) if (kv.first == 0x7FFF5555u && kv.second) { f |= P_OOB; break; }
    return f;
}
/* s->m held: what the reactor has to watch for the polls on a socket (precise bits to avoid spinning on idle sockets) */
static void want_locked(tt_sock *s)
{
    uint32_t w = 0;
    const bool stream = s->type == SOCK_STREAM;
    for (afd_ent *e = s->afd_polls; e; e = e->next) {
        if (e->mask & (P_READ | P_ACCEPT)) w |= EPOLLIN | (stream ? (uint32_t)EPOLLRDHUP : 0u);
        if (e->mask & P_HUP) w |= EPOLLRDHUP;
        if (e->mask & P_OOB) w |= EPOLLPRI;
        if (e->mask & P_WRITE) w |= EPOLLOUT;
        if (e->mask & (P_RESET | P_CONNECT | P_CONNECT_ERR)) w |= EPOLLERR;
    }
    __atomic_store_n(&s->afd_want, w, __ATOMIC_RELEASE);
}
/* s->m held */
static void unlink_ent_locked(tt_sock *s, afd_ent *e)
{
    if (!e->in_sock) return;
    e->in_sock = false;
    for (afd_ent **p = &s->afd_polls; *p; p = &(*p)->next) if (*p == e) { *p = e->next; break; }
    e->next = nullptr;
    if (s->afd_main == e->p) s->afd_main = nullptr;
    want_locked(s);
}
/* Atomically claim a poll; publishes finishing_begin() before CAS so concurrent cancel/exit drains cleanly. */
static bool claim_poll(afd_poll *p)
{
    finishing_begin();
    uint32_t expected = 0;
    if (__atomic_compare_exchange_n(&p->claim, &expected, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return true;
    finishing_end();
    return false;
}
static void owner_unlink_locked(afd_owner_shard &sh, afd_poll *p)
{
    if (!p->in_owner) return;
    p->in_owner = false;
    size_t b = owner_bucket_idx(p->owner);
    if (p->owner_prev) p->owner_prev->owner_next = p->owner_next; else sh.buckets[b] = p->owner_next;
    if (p->owner_next) p->owner_next->owner_prev = p->owner_prev;
    p->owner_prev = p->owner_next = nullptr;
    __atomic_sub_fetch(&sh.count, 1u, __ATOMIC_RELEASE);
}
static void issuer_unlink_locked(afd_issuer_shard &sh, afd_poll *p)
{
    if (!p->in_issuer) return;
    p->in_issuer = false;
    size_t b = issuer_bucket_idx(p->issuer);
    if (p->issuer_prev) p->issuer_prev->issuer_next = p->issuer_next; else sh.buckets[b] = p->issuer_next;
    if (p->issuer_next) p->issuer_next->issuer_prev = p->issuer_prev;
    p->issuer_prev = p->issuer_next = nullptr;
    __atomic_sub_fetch(&sh.count, 1u, __ATOMIC_RELEASE);
}
static void heap_swap(size_t a, size_t b)
{
    std::swap(timed_heap[a], timed_heap[b]);
    timed_heap[a]->heap_idx = a;
    timed_heap[b]->heap_idx = b;
}
static void heap_sift_up(size_t i)
{
    while (i > 0) {
        size_t p = (i - 1) >> 1;
        if (timed_heap[p]->deadline <= timed_heap[i]->deadline) break;
        heap_swap(i, p);
        i = p;
    }
}
static void heap_sift_down(size_t i)
{
    size_t n = timed_heap.size();
    for (;;) {
        size_t l = (i << 1) + 1, r = l + 1, sm = i;
        if (l < n && timed_heap[l]->deadline < timed_heap[sm]->deadline) sm = l;
        if (r < n && timed_heap[r]->deadline < timed_heap[sm]->deadline) sm = r;
        if (sm == i) break;
        heap_swap(i, sm);
        i = sm;
    }
}
static bool timed_push_locked(afd_poll *p)
{
    if (!tt::try_vec_grow(timed_heap, timed_heap.size() + 1u)) return false;
    p->heap_idx = timed_heap.size();
    timed_heap.push_back(p);
    heap_sift_up(p->heap_idx);
    __atomic_store_n(&afd_next, timed_heap[0]->deadline, __ATOMIC_RELEASE);
    return true;
}
static void timed_erase_locked(afd_poll *p)
{
    size_t i = p->heap_idx;
    if (i == SIZE_MAX) return;
    p->heap_idx = SIZE_MAX;
    size_t last = timed_heap.size() - 1;
    if (i != last) {
        timed_heap[i] = timed_heap[last];
        timed_heap[i]->heap_idx = i;
        timed_heap.pop_back();
        if (i > 0 && timed_heap[i]->deadline < timed_heap[(i - 1) >> 1]->deadline) heap_sift_up(i);
        else heap_sift_down(i);
    } else {
        timed_heap.pop_back();
    }
    __atomic_store_n(&afd_next, timed_heap.empty() ? 0 : timed_heap[0]->deadline, __ATOMIC_RELEASE);
}
/* no lock held: detach a claimed poll from every remaining index and socket before completing/freeing */
static void detach_poll(afd_poll *p)
{
    for (size_t i = 0; i < p->n; i++) {
        afd_ent &ent = p->e[i];
        if (ent.detached) continue;
        tt_sock *s = ent.o ? ent.o->u.file.sock : nullptr;
        if (!s) continue;
        pthread_mutex_lock(&s->m);
        unlink_ent_locked(s, &ent);
        pthread_mutex_unlock(&s->m);
        ent.detached = true;
    }
    if (!p->owner_detached) {
        afd_owner_shard &sh = owner_shards[owner_shard_idx(p->owner)];
        tt::SysvScopedLock l(sh.m);
        owner_unlink_locked(sh, p);
        p->owner_detached = true;
    }
    if (p->cancel_on_exit && !p->issuer_detached) {
        afd_issuer_shard &sh = issuer_shards[issuer_shard_idx(p->issuer)];
        tt::SysvScopedLock l(sh.m);
        issuer_unlink_locked(sh, p);
        p->issuer_detached = true;
    }
    if (p->deadline && !p->timer_detached) {
        tt::SysvScopedLock l(timer_lock);
        timed_erase_locked(p);
        p->timer_detached = true;
    }
}
alignas(64) static pthread_mutex_t afd_pool_lock = PTHREAD_MUTEX_INITIALIZER;
static constexpr size_t AFD_POOL_MAX = 64;
static constexpr ULONG AFD_PROBE_POOL_ITEMS = 8;
static afd_poll *afd_poll_pool = nullptr;
static size_t afd_poll_pool_n = 0;
static afd_poll *afd_poll_alloc()
{
    {
        tt::SysvScopedLock l(afd_pool_lock);
        if (afd_poll_pool) {
            afd_poll *p = afd_poll_pool;
            afd_poll_pool = p->owner_next;
            afd_poll_pool_n--;
            return p;
        }
    }
    return new (std::nothrow) afd_poll{};
}
static void afd_poll_recycle(afd_poll *p)
{
    afd_poll *to_free = p;
    {
        tt::SysvScopedLock l(afd_pool_lock);
        if (afd_poll_pool_n < AFD_POOL_MAX) {
            p->owner_next = afd_poll_pool;
            afd_poll_pool = p;
            afd_poll_pool_n++;
            to_free = nullptr;
        }
    }
    delete to_free;
}
static void free_poll(afd_poll *p)
{
    for (size_t i = 0; i < p->n; i++) if (p->e[i].o) tt_object_release(p->e[i].o);
    tt_object_release(p->owner);
    if (p->e != &p->inline_ent) free(p->e);
    afd_poll_recycle(p);
}
static inline void poll_release(afd_poll *p)
{
    if (__atomic_sub_fetch(&p->refs, 1, __ATOMIC_ACQ_REL) == 0) free_poll(p);
}
/* any thread, no lock held */
static void complete(afd_poll *p, bool sync)
{
    if (p->done_mode == 1 && tt_is_nt_req(p->ov)) {
        tt_nt_req_complete_iocp_only(p->owner, (tt_nt_req *)p->ov, p->status, 0);
        poll_release(p);
        return;
    }
    if (p->done_mode == 2 && tt_is_nt_req(p->ov)) {
        tt_nt_req_abandon((tt_nt_req *)p->ov);
        poll_release(p);
        return;
    }
    ULONG_PTR len = 0;
    if (p->status != S_CANCELLED) {
        ULONG k = 0;
        poll_sock *os = (poll_sock *)((poll_params *)p->out + 1);
        for (size_t i = 0; i < p->n; i++) k += p->e[i].flags != 0;
        len = sizeof(poll_params) + k * sizeof(poll_sock);
        poll_params h = p->head; h.count = k;
        if (tt_poke_copy(p->out, &h, sizeof h)) {
            for (size_t i = 0; i < p->n; i++)
                if (p->e[i].flags) {
                    poll_sock x = { p->e[i].h, p->e[i].flags, p->e[i].status };
                    if (!tt_poke_copy(os++, &x, sizeof x)) break;
                }
        }
    }
    tt_overlapped_complete(p->owner, p->ov, p->status, len, sync);
    poll_release(p);
}
void tt_ws2::afd_finish_list(afd_poll *head)
{
    while (head) {
        afd_poll *p = head;
        head = p->done_next;
        p->done_next = nullptr;
        detach_poll(p);
        bool coe = p->cancel_on_exit;
        complete(p, false);
        if (coe) __atomic_sub_fetch(&afd_exit_watch, 1, __ATOMIC_RELEASE);
        finishing_end();
    }
}
void tt_ws2::afd_finish(std::vector<afd_poll *> &v)
{
    if (v.empty()) return;
    for (afd_poll *p : v) {
        detach_poll(p);
        bool coe = p->cancel_on_exit;
        complete(p, false);
        if (coe) __atomic_sub_fetch(&afd_exit_watch, 1, __ATOMIC_RELEASE);
        finishing_end();
    }
    v.clear();
}

static inline void afd_ready_mute_locked(tt_sock *s, int rev, uint32_t ev, bool fired)
{
    if (ev && !fired) {
        uint32_t w = __atomic_load_n(&s->afd_want, __ATOMIC_ACQUIRE);
        uint32_t still = (rev & POLLIN ? (uint32_t)EPOLLIN : 0u) | (rev & POLLPRI ? (uint32_t)EPOLLPRI : 0u) |
                         (rev & POLLOUT ? (uint32_t)EPOLLOUT : 0u) | (rev & POLLRDHUP ? (uint32_t)EPOLLRDHUP : 0u);
        s->afd_mute |= ev & w & still;
    }
    if (ev & (EPOLLERR | EPOLLHUP)) s->afd_mute = ~0u;   /* cannot be masked in epoll: stop arming AFD on this socket */
}
/* s->m held: no global lock needed on readiness */
static void afd_ready_flags(tt_sock *s, int f, int status, int rev, uint32_t ev, std::vector<afd_poll *> &out)
{
    size_t before = out.size();
    if (f) {
        for (afd_ent *e = s->afd_polls, *nx; e; e = nx) {
            nx = e->next;
            if (!(f & e->mask)) continue;
            afd_poll *p = e->p;
            if (!tt::try_vec_grow(out, out.size() + 1u)) break;
            if (!claim_poll(p)) continue;
            e->flags = f & e->mask; e->status = status;
            p->status = 0;
            e->detached = true;
            unlink_ent_locked(s, e);
            out.push_back(p);
        }
    }
    afd_ready_mute_locked(s, rev, ev, out.size() != before);
}
static void afd_ready_flags_list(tt_sock *s, int f, int status, int rev, uint32_t ev, afd_poll *&out)
{
    afd_poll *before = out;
    if (f) {
        for (afd_ent *e = s->afd_polls, *nx; e; e = nx) {
            nx = e->next;
            if (!(f & e->mask)) continue;
            afd_poll *p = e->p;
            if (!claim_poll(p)) continue;
            e->flags = f & e->mask; e->status = status;
            p->status = 0;
            e->detached = true;
            unlink_ent_locked(s, e);
            p->done_next = out;
            out = p;
        }
    }
    afd_ready_mute_locked(s, rev, ev, out != before);
}
static inline void afd_ready_eval_locked(tt_sock *s, uint32_t ev, bool rq_ran, int &f, int &status, int &rev)
{
    /* Fast path: derive readiness directly from epoll ev without poll(0) or recv(MSG_PEEK) when no
     * error/HUP/OOB/state-transition requires kernel probing and no concurrent WSARecv drained the socket. */
    if (ev && s->o->u.file.fd >= 0 && !(ev & (EPOLLERR | EPOLLHUP | EPOLLRDHUP | EPOLLPRI)) &&
        (!rq_ran || !(ev & EPOLLIN))) {
        if (s->state == ST_LISTENING && !s->dead) {
            f = ((ev & EPOLLIN) || __atomic_load_n(&s->deferred_fd, __ATOMIC_ACQUIRE) >= 0) ? P_ACCEPT : 0;
            status = 0;
            rev = (ev & EPOLLIN) ? POLLIN : 0;
            return;
        } else if (s->type == SOCK_STREAM) {
            if (s->state == ST_CONNECTED && !s->dead && !s->peek_err &&
                !__atomic_load_n(&s->reset_err, __ATOMIC_ACQUIRE) && s->emu.empty()) {
                f = P_CONNECT | ((ev & EPOLLIN) ? P_READ : 0) | ((ev & EPOLLOUT) ? P_WRITE : 0);
                status = 0;
                rev = ((ev & EPOLLIN) ? POLLIN : 0) | ((ev & EPOLLOUT) ? POLLOUT : 0);
                return;
            }
        } else {
            f = (((ev & EPOLLIN) || (is_udp(s) && udp_readable_pending(s))) ? P_READ : 0) |
                ((ev & EPOLLOUT) ? P_WRITE : 0) |
                (s->state == ST_CONNECTED ? P_CONNECT : 0);
            status = 0;
            rev = ((ev & EPOLLIN) ? POLLIN : 0) | ((ev & EPOLLOUT) ? POLLOUT : 0);
            return;
        }
    }
    rev = 0;
    f = afd_flags(s, &status, &rev);
}
/* s->m held, something happened on a socket some poll watches (afd_polls) */
namespace tt_ws2 { void afd_ready_ex(tt_sock *s, uint32_t ev, bool rq_ran, std::vector<afd_poll *> &out); }
void tt_ws2::afd_ready_ex(tt_sock *s, uint32_t ev, bool rq_ran, std::vector<afd_poll *> &out)
{
    int f, status, rev;
    afd_ready_eval_locked(s, ev, rq_ran, f, status, rev);
    afd_ready_flags(s, f, status, rev, ev, out);
}
void tt_ws2::afd_ready(tt_sock *s, uint32_t ev, std::vector<afd_poll *> &out)
{
    afd_ready_ex(s, ev, true, out);
}
void tt_ws2::afd_ready(tt_sock *s, uint32_t ev, afd_poll *&out)
{
    int f, status, rev;
    afd_ready_eval_locked(s, ev, true, f, status, rev);
    afd_ready_flags_list(s, f, status, rev, ev, out);
}
/* the reactor: polls whose time is over; nanoseconds until next, -1 none */
int64_t tt_ws2::afd_timeouts_ns(std::vector<afd_poll *> &out)
{
    uint64_t next = __atomic_load_n(&afd_next, __ATOMIC_ACQUIRE);
    if (!next) return -1;
    uint64_t now = mono_ns();
    if (next > now) {
        uint64_t d = next - now;
        return d > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)d;
    }
    tt::SysvScopedLock l(timer_lock);
    bool oom = false;
    while (!timed_heap.empty() && timed_heap[0]->deadline <= now) {
        if (!tt::try_vec_grow(out, out.size() + 1u)) { oom = true; break; }
        afd_poll *p = timed_heap[0];
        bool won = claim_poll(p);
        timed_erase_locked(p);
        if (won) {
            p->timer_detached = true;
            p->status = 0x102 /* STATUS_TIMEOUT */;
            out.push_back(p);
        }
    }
    if (oom && out.empty()) return 1000000;
    uint64_t t = timed_heap.empty() ? 0 : timed_heap[0]->deadline;
    if (!t) return -1;
    if (t <= now) return 0;
    uint64_t d = t - now;
    return d > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)d;
}
/* synchronous thread-exit hook (called from tt_thread_finished / tt_thread_terminated_at_exit before waking joiners) */
void tt_afd_thread_exit(uint64_t issuer_serial)
{
    if (!issuer_serial || !__atomic_load_n(&afd_exit_watch, __ATOMIC_ACQUIRE)) return;
    afd_issuer_shard &sh = issuer_shards[issuer_shard_idx(issuer_serial)];
    if (!__atomic_load_n(&sh.count, __ATOMIC_ACQUIRE)) {
        wait_reactor_finishing();
        return;
    }
    afd_poll *out_head = nullptr;
    {
        tt::SysvScopedLock l(sh.m);
        size_t b = issuer_bucket_idx(issuer_serial);
        for (afd_poll *p = sh.buckets[b], *nx; p; p = nx) {
            nx = p->issuer_next;
            if (p->cancel_on_exit && p->issuer == issuer_serial && claim_poll(p)) {
                issuer_unlink_locked(sh, p);
                p->issuer_detached = true;
                p->status = S_CANCELLED;
                p->done_next = out_head;
                out_head = p;
            }
        }
    }
    afd_finish_list(out_head);
    wait_reactor_finishing();
}
static void afd_cancel_owner(tt_object *o, void *ov, tt_thread *only, afd_poll *&out_head)
{
    afd_owner_shard &sh = owner_shards[owner_shard_idx(o)];
    if (!__atomic_load_n(&sh.count, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock l(sh.m);
    size_t b = owner_bucket_idx(o);
    for (afd_poll *p = sh.buckets[b], *nx; p; p = nx) {
        nx = p->owner_next;
        if (p->owner == o && (!ov || p->ov == ov) && (!only || p->issuer == only->serial) && claim_poll(p)) {
            owner_unlink_locked(sh, p);
            p->owner_detached = true;
            p->status = S_CANCELLED;
            p->done_next = out_head;
            out_head = p;
        }
    }
}
/* the polls issued on a handle (CancelIo(Ex), or its last close: all) */
bool tt_ws2::afd_cancel(tt_object *o, void *ov, tt_thread *only)
{
    afd_poll *out_head = nullptr;
    afd_cancel_owner(o, ov, only, out_head);
    bool any = out_head != nullptr;
    afd_finish_list(out_head);
    return any;
}
/* s->m held: arming the socket failed: the polls watching it end with the error */
void tt_ws2::afd_failed(tt_sock *s, DWORD status, afd_poll *&out)
{
    for (afd_ent *e = s->afd_polls, *nx; e; e = nx) {
        nx = e->next;
        afd_poll *p = e->p;
        bool won = claim_poll(p);
        if (won) {
            e->detached = true;
            p->status = status;
        }
        unlink_ent_locked(s, e);
        if (won) { p->done_next = out; out = p; }
    }
}
/* s->m held: the socket is closed under the polls watching it */
void tt_ws2::afd_closed(tt_sock *s, afd_poll *&out)
{
    for (afd_ent *e = s->afd_polls, *nx; e; e = nx) {
        nx = e->next;
        afd_poll *p = e->p;
        bool won = claim_poll(p);
        if (won) {
            e->detached = true;
            e->flags = P_CLOSE;
            p->status = 0;
        }
        unlink_ent_locked(s, e);
        if (won) { p->done_next = out; out = p; }
    }
}
/* s->m held: this process closed its last handle while another process still holds the socket */
void tt_ws2::afd_close_shared(tt_sock *s, tt_object *owner, afd_poll *&out)
{
    for (afd_ent *e = s->afd_polls, *nx; e; e = nx) {
        nx = e->next;
        afd_poll *p = e->p;
        bool won = claim_poll(p);
        if (won) {
            e->detached = true;
            bool iocp_only = (p->owner == owner && tt_is_nt_req(p->ov) && owner->port != nullptr &&
                              ((tt_nt_req *)p->ov)->ctx != nullptr && ((tt_nt_req *)p->ov)->ev == nullptr);
            p->done_mode = iocp_only ? 1 : 2;
            p->status = S_CANCELLED;
        }
        unlink_ent_locked(s, e);
        if (won) { p->done_next = out; out = p; }
    }
}
struct afd_probe_item { tt_object *o; ULONG_PTR h; int mask, flags, status, init_f; };
struct afd_probe_batch {
    afd_probe_batch *next_retired;
    ULONG probed;
    bool pooled;
    afd_probe_item items[1];
};
static afd_probe_batch *afd_probe_pool = nullptr;
static size_t afd_probe_pool_n = 0;
static afd_probe_batch *afd_probe_alloc(ULONG count)
{
    if (count <= AFD_PROBE_POOL_ITEMS) {
        {
            tt::SysvScopedLock l(afd_pool_lock);
            if (afd_probe_pool) {
                afd_probe_batch *b = afd_probe_pool;
                afd_probe_pool = b->next_retired;
                afd_probe_pool_n--;
                b->next_retired = nullptr;
                b->probed = 0;
                return b;
            }
        }
        auto *b = (afd_probe_batch *)malloc(offsetof(afd_probe_batch, items) + AFD_PROBE_POOL_ITEMS * sizeof(afd_probe_item));
        if (!b) return nullptr;
        b->next_retired = nullptr;
        b->probed = 0;
        b->pooled = true;
        return b;
    }
    size_t ibytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(afd_probe_item), &ibytes) ||
        ibytes > SIZE_MAX - offsetof(afd_probe_batch, items))
        return nullptr;
    auto *b = (afd_probe_batch *)malloc(offsetof(afd_probe_batch, items) + ibytes);
    if (!b) return nullptr;
    b->next_retired = nullptr;
    b->probed = 0;
    b->pooled = false;
    return b;
}
static void afd_probe_free(afd_probe_batch *b)
{
    if (b->pooled) {
        tt::SysvScopedLock l(afd_pool_lock);
        if (afd_probe_pool_n < AFD_POOL_MAX) {
            b->next_retired = afd_probe_pool;
            afd_probe_pool = b;
            afd_probe_pool_n++;
            return;
        }
    }
    free(b);
}
static afd_probe_batch *g_retired_afd_probes = nullptr;
static void afd_drain_retired_probes();
TT_RETIRE_DRAIN_HOOK(g_afd_probe_drain_hook, afd_drain_retired_probes)
static void afd_retire_probe_batch(afd_probe_batch *b)
{
    afd_probe_batch *head = __atomic_load_n(&g_retired_afd_probes, __ATOMIC_RELAXED);
    do { b->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_afd_probes, &head, b, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_afd_probe_drain_hook);
}
static void afd_probe_repush(void *p)
{
    auto *list = static_cast<afd_probe_batch *>(p);
    if (!list) return;
    afd_probe_batch *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    afd_probe_batch *head = __atomic_load_n(&g_retired_afd_probes, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_afd_probes, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_afd_probe_drain_hook);
}
static void afd_drain_retired_probes()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_afd_probes, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_afd_probe_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, afd_probe_repush, /*at_end=*/true);
    afd_probe_batch *list = nullptr;
    {
        tt::NoSuspend ns;
        list = __atomic_exchange_n(&g_retired_afd_probes, (afd_probe_batch *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        afd_probe_batch *cur = list;
        ULONG n = __atomic_load_n(&cur->probed, __ATOMIC_ACQUIRE);
        for (ULONG i = 0; i < n; i++) {
            tt_object *so = nullptr;
            {
                tt::NoStop ns;
                so = cur->items[i].o;
                cur->items[i].o = nullptr;
            }
            if (so) tt_object_release(so);
        }
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
            afd_probe_free(cur);
        }
    }
    repush.end();
}
static void afd_probe_undo(void *p)
{
    auto *b = static_cast<afd_probe_batch *>(p);
    if (b) afd_retire_probe_batch(b);
}
static NTSTATUS afd_poll_ioctl(tt_object *o, tt_nt_req *r, const void *in, ULONG inl, void *out, ULONG outl, DWORD *err)
{
    afd_drain_retired_probes();
    poll_params h;
    if (inl < sizeof h + sizeof(poll_sock) || outl < inl) return STATUS_INVALID_PARAMETER;
    memcpy(&h, in, sizeof h);
    if (!h.count || (inl - sizeof h) / sizeof(poll_sock) < h.count) return STATUS_INVALID_PARAMETER;
    /* Single-socket fast path (99% of libuv/wepoll/tokio/Chromium calls): one s->m lock, one afd_flags, zero afd_probe_batch. */
    if (h.count == 1) {
        poll_sock x;
        memcpy(&x, (const char *)in + sizeof h, sizeof x);
        tt::Ref so_ref = tt::handle((HANDLE)x.socket, TT_OBJ_FILE);
        tt_object *so = so_ref.get();
        tt_sock *s = so ? __atomic_load_n(&so->u.file.sock, __ATOMIC_ACQUIRE) : nullptr;
        if (so && !s) s = adopt(so);
        if (!s || !s->type || s->closed) {
            tt::Ref any_obj;
            NTSTATUS st = so ? 0 : tt_nt_ref((HANDLE)x.socket, TT_OBJ_FILE, any_obj);
            return st ? st : (NTSTATUS)0xC0000008;   /* STATUS_INVALID_HANDLE */
        }
        int mask = x.flags | P_CLOSE;
        uint64_t rel = 0;
        bool timeout_zero = (h.timeout == 0);
        if (!timeout_zero && h.timeout != INT64_MAX) {
            rel = h.timeout < 0 ? tt_due_100ns(h.timeout, 0) : tt_kuser_until_100ns((uint64_t)h.timeout);
            if (rel == 0) timeout_zero = true;
        }
        if (!timeout_zero && !reactor_ensure()) return (NTSTATUS)0xC000009A;
        bool keep_on_exit = (o->port != nullptr && r->ctx != nullptr && r->ev == nullptr);
        uint64_t issuer = tt_issuer();
        bool cancel_on_exit = !keep_on_exit && issuer != 0;
        int f_status = 0;
        int f_hit = 0;
        afd_poll *p = nullptr;
        std::vector<afd_poll *> done;
        afd_poll *done_head = nullptr;
        bool wake = false;
        {
            tt::NoSuspend ns;
            pthread_mutex_lock(&s->m);
            if (s->closed) {
                pthread_mutex_unlock(&s->m);
                return (NTSTATUS)0xC0000008;
            }
            int f_raw = afd_flags(s, &f_status);
            f_hit = f_raw & mask;
            if (f_hit || timeout_zero) {
                pthread_mutex_unlock(&s->m);
                if (!f_hit) f_status = 0;
            } else {
                p = afd_poll_alloc();
                if (!p) {
                    pthread_mutex_unlock(&s->m);
                    return (NTSTATUS)0xC000009A;
                }
                *p = { &r->ov, o, issuer, out, h, 0, 1, nullptr, 0, 2, cancel_on_exit, 0, 0,
                       false, false, false, false, false, nullptr, nullptr, nullptr, nullptr, nullptr, SIZE_MAX, {} };
                p->e = &p->inline_ent;
                __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
                __atomic_add_fetch(&so->refs, 1, __ATOMIC_ACQ_REL);
                p->e[0] = { p, so, x.socket, mask, 0, 0, nullptr, false, false };
                if (h.timeout != INT64_MAX) {
                    uint64_t capped = rel > (uint64_t)(INT64_MAX / 400) ? (uint64_t)(INT64_MAX / 400) : rel;
                    p->deadline = mono_ns() + capped * 100;
                }
                __atomic_store_n(&r->ov.Internal, (ULONG_PTR)0x103 /* STATUS_PENDING */, __ATOMIC_RELEASE);
                if (p->cancel_on_exit) __atomic_add_fetch(&afd_exit_watch, 1, __ATOMIC_ACQ_REL);
                {
                    afd_owner_shard &sh = owner_shards[owner_shard_idx(o)];
                    tt::SysvScopedLock l(sh.m);
                    size_t b = owner_bucket_idx(o);
                    p->owner_next = sh.buckets[b];
                    if (sh.buckets[b]) sh.buckets[b]->owner_prev = p;
                    sh.buckets[b] = p;
                    p->in_owner = true;
                    __atomic_add_fetch(&sh.count, 1u, __ATOMIC_RELEASE);
                }
                if (p->cancel_on_exit) {
                    afd_issuer_shard &sh = issuer_shards[issuer_shard_idx(issuer)];
                    tt::SysvScopedLock l(sh.m);
                    if (__atomic_load_n(&p->claim, __ATOMIC_ACQUIRE) == 0) {
                        size_t b = issuer_bucket_idx(issuer);
                        p->issuer_next = sh.buckets[b];
                        if (sh.buckets[b]) sh.buckets[b]->issuer_prev = p;
                        sh.buckets[b] = p;
                        p->in_issuer = true;
                        __atomic_add_fetch(&sh.count, 1u, __ATOMIC_RELEASE);
                    }
                }
                if (p->deadline) {
                    tt::SysvScopedLock l(timer_lock);
                    if (__atomic_load_n(&p->claim, __ATOMIC_ACQUIRE) == 0) {
                        uint64_t prev_next = afd_next;
                        if (timed_push_locked(p)) {
                            if (!prev_next || p->deadline < prev_next) wake = true;
                        } else if (claim_poll(p)) {
                            p->timer_detached = true;
                            p->status = 0xC0000017u /* STATUS_NO_MEMORY */;
                            p->done_next = done_head;
                            done_head = p;
                        }
                    }
                }
                if (__atomic_load_n(&p->claim, __ATOMIC_ACQUIRE) == 0) {
                    if (s->afd_main && s->afd_main != p && s->afd_main->head.exclusive && h.exclusive) {
                        afd_poll *old = s->afd_main;
                        if (claim_poll(old)) {
                            for (afd_ent *e = s->afd_polls, *nx; e; e = nx) {
                                nx = e->next;
                                if (e->p == old) { e->detached = true; unlink_ent_locked(s, e); }
                            }
                            old->status = 0;
                            old->done_next = done_head;
                            done_head = old;
                        } else {
                            s->afd_main = nullptr;
                        }
                    }
                    if (!s->afd_main) s->afd_main = p;
                    p->e[0].next = s->afd_polls;
                    s->afd_polls = &p->e[0];
                    p->e[0].in_sock = true;
                    want_locked(s);
                    s->afd_mute = 0;
                    arm_unlock(s);
                } else {
                    pthread_mutex_unlock(&s->m);
                }
                if (o->u.file.sock && !o->u.file.sock->type && __atomic_load_n(&o->u.file.sock->closed, __ATOMIC_SEQ_CST))
                    afd_cancel_owner(o, nullptr, nullptr, done_head);
                poll_release(p);
                if (wake) {
                    uint64_t one = 1;
                    ssize_t w;
                    do { w = write(ep_wake, &one, 8); } while (w < 0 && errno == EINTR);
                    (void)w;
                }
                afd_finish_list(done_head);
                afd_finish(done);
                *err = 997;
                return 0x103;
            }
        }
        ULONG k = f_hit ? 1u : 0u;
        ULONG_PTR len = sizeof(poll_params) + k * sizeof(poll_sock);
        poll_params oh = h; oh.count = k;
        if (tt_poke_copy(out, &oh, sizeof oh) && k) {
            poll_sock ox = { x.socket, f_hit, f_status };
            (void)tt_poke_copy((poll_sock *)((poll_params *)out + 1), &ox, sizeof ox);
        }
        tt_overlapped_complete(o, &r->ov, 0, len, true);
        *err = 0;
        return 0;
    }
    auto *batch = afd_probe_alloc(h.count);
    if (!batch) return (NTSTATUS)0xC000009A;   /* STATUS_INSUFFICIENT_RESOURCES */
    afd_probe_item *items = batch->items;
    struct probe_guard {
        afd_probe_batch *batch;
        tt::UnwindUndo undo;
        __attribute__((always_inline)) explicit probe_guard(afd_probe_batch *b)
            : batch(b), undo(b, afd_probe_undo, /*at_end=*/true) {}
        __attribute__((always_inline)) ~probe_guard() {
            afd_probe_batch *b = batch;
            batch = nullptr;
            if (!b) return;
            if (tt_unwind_ending || tt_nosuspend) {
                tt::NoStop ns;
                undo.end();
                afd_retire_probe_batch(b);
                return;
            }
            ULONG n = __atomic_load_n(&b->probed, __ATOMIC_ACQUIRE);
            bool any_last = false;
            for (ULONG i = 0; i < n; i++) {
                tt::NoStop ns;
                tt_object *so = b->items[i].o;
                if (!so) continue;
                int r = __atomic_load_n(&so->refs, __ATOMIC_RELAXED);
                while (r > 1 && !__atomic_compare_exchange_n(&so->refs, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {}
                if (r > 1) b->items[i].o = nullptr;
                else any_last = true;
            }
            if (__builtin_expect(any_last, 0)) {
                {
                    tt::NoStop ns;
                    undo.end();
                    afd_retire_probe_batch(b);
                }
                afd_drain_retired_probes();
                return;
            }
            {
                tt::NoStop ns;
                undo.end();
                afd_probe_free(b);
            }
        }
        probe_guard(const probe_guard &) = delete;
        probe_guard &operator=(const probe_guard &) = delete;
    } guard(batch);
    bool any = false;
    for (ULONG i = 0; i < h.count; i++) {
        poll_sock x;
        memcpy(&x, (const char *)in + sizeof h + i * sizeof x, sizeof x);
        tt_object *so = nullptr;
        {
            tt::NoStop ns;
            so = tt_handle_get((HANDLE)x.socket, TT_OBJ_FILE);
            items[i] = { so, x.socket, x.flags | P_CLOSE, 0, 0, 0 };
            __atomic_store_n(&batch->probed, i + 1, __ATOMIC_RELEASE);
        }
        tt_sock *s = so ? __atomic_load_n(&so->u.file.sock, __ATOMIC_ACQUIRE) : nullptr;
        if (so && !s) s = adopt(so);
        if (!s || !s->type || s->closed) {
            tt::Ref any_obj;
            NTSTATUS st = so ? 0 : tt_nt_ref((HANDLE)x.socket, TT_OBJ_FILE, any_obj);   /* another type of handle: STATUS_OBJECT_TYPE_MISMATCH (Win11 26100) */
            return st ? st : (NTSTATUS)0xC0000008;   /* STATUS_INVALID_HANDLE */
        }
        pthread_mutex_lock(&s->m);
        int f_raw = afd_flags(s, &items[i].status);
        pthread_mutex_unlock(&s->m);
        int f = f_raw & items[i].mask;
        items[i].init_f = f_raw;
        if ((items[i].flags = f)) any = true; else items[i].status = 0;
    }
    uint64_t rel = 0;
    bool immediate = any || h.timeout == 0;
    if (!immediate && h.timeout != INT64_MAX) {
        rel = h.timeout < 0 ? tt_due_100ns(h.timeout, 0) : tt_kuser_until_100ns((uint64_t)h.timeout);
        if (rel == 0) immediate = true;
    }
    if (immediate) {
        ULONG k = 0;
        poll_sock *os = (poll_sock *)((poll_params *)out + 1);
        for (ULONG i = 0; i < h.count; i++) k += items[i].flags != 0;
        ULONG_PTR len = sizeof(poll_params) + k * sizeof(poll_sock);
        poll_params oh = h; oh.count = k;
        if (tt_poke_copy(out, &oh, sizeof oh)) {
            for (ULONG i = 0; i < h.count; i++)
                if (items[i].flags) {
                    poll_sock x = { items[i].h, items[i].flags, items[i].status };
                    if (!tt_poke_copy(os++, &x, sizeof x)) break;
                }
        }
        tt_overlapped_complete(o, &r->ov, 0, len, true);
        *err = 0;
        return 0;
    }
    if (!reactor_ensure()) return (NTSTATUS)0xC000009A;   /* (its timeout needs the reactor too) */
    bool keep_on_exit = (o->port != nullptr && r->ctx != nullptr && r->ev == nullptr);
    uint64_t issuer = tt_issuer();
    bool cancel_on_exit = !keep_on_exit && issuer != 0;
    afd_poll *p = afd_poll_alloc();
    if (!p) return (NTSTATUS)0xC000009A;
    *p = { &r->ov, o, issuer, out, h, 0, h.count, nullptr, 0, 2, cancel_on_exit, 0, 0,
           false, false, false, false, false, nullptr, nullptr, nullptr, nullptr, nullptr, SIZE_MAX, {} };
    if (h.count == 1) {
        p->e = &p->inline_ent;
    } else {
        p->e = (afd_ent *)calloc(h.count, sizeof *p->e);
        if (!p->e) { afd_poll_recycle(p); return (NTSTATUS)0xC000009A; }
    }
    tt::NoSuspend ns;   /* keep registration, afd_exit_watch, claim_poll/finishing, poll_release & afd_finish atomic vs TerminateThread/SuspendThread */
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    for (ULONG i = 0; i < h.count; i++) {
        p->e[i] = { p, items[i].o, items[i].h, items[i].mask, 0, 0, nullptr, false, false };
        __atomic_add_fetch(&items[i].o->refs, 1, __ATOMIC_ACQ_REL);   /* 2nd ref: p->e[i] owns 1, arm loop below owns 1 */
    }
    if (h.timeout != INT64_MAX) {
        uint64_t capped = rel > (uint64_t)(INT64_MAX / 400) ? (uint64_t)(INT64_MAX / 400) : rel;
        p->deadline = mono_ns() + capped * 100;
    }
    std::vector<afd_poll *> done;
    afd_poll *done_head = nullptr;
    bool wake = false;
    __atomic_store_n(&r->ov.Internal, (ULONG_PTR)0x103 /* STATUS_PENDING */, __ATOMIC_RELEASE);
    if (p->cancel_on_exit) __atomic_add_fetch(&afd_exit_watch, 1, __ATOMIC_ACQ_REL);
    {
        afd_owner_shard &sh = owner_shards[owner_shard_idx(o)];
        tt::SysvScopedLock l(sh.m);
        size_t b = owner_bucket_idx(o);
        p->owner_next = sh.buckets[b];
        if (sh.buckets[b]) sh.buckets[b]->owner_prev = p;
        sh.buckets[b] = p;
        p->in_owner = true;
        __atomic_add_fetch(&sh.count, 1u, __ATOMIC_RELEASE);
    }
    if (p->cancel_on_exit) {
        afd_issuer_shard &sh = issuer_shards[issuer_shard_idx(issuer)];
        tt::SysvScopedLock l(sh.m);
        if (__atomic_load_n(&p->claim, __ATOMIC_ACQUIRE) == 0) {
            size_t b = issuer_bucket_idx(issuer);
            p->issuer_next = sh.buckets[b];
            if (sh.buckets[b]) sh.buckets[b]->issuer_prev = p;
            sh.buckets[b] = p;
            p->in_issuer = true;
            __atomic_add_fetch(&sh.count, 1u, __ATOMIC_RELEASE);
        }
    }
    if (p->deadline) {
        tt::SysvScopedLock l(timer_lock);
        if (__atomic_load_n(&p->claim, __ATOMIC_ACQUIRE) == 0) {
            uint64_t prev_next = afd_next;
            if (timed_push_locked(p)) {
                if (!prev_next || p->deadline < prev_next) wake = true;
            } else if (claim_poll(p)) {
                p->timer_detached = true;
                p->status = 0xC0000017u /* STATUS_NO_MEMORY */;
                p->done_next = done_head;
                done_head = p;
            }
        }
    }
    /* (level-triggered from here: link each socket under its own s->m, re-check readiness, and arm) */
    for (ULONG i = 0; i < h.count; i++) {
        tt_object *so = items[i].o;
        tt_sock *s = so->u.file.sock;
        pthread_mutex_lock(&s->m);
        if (__atomic_load_n(&p->claim, __ATOMIC_ACQUIRE) != 0) {
            pthread_mutex_unlock(&s->m);
        } else if (s->closed) {
            if (claim_poll(p)) {
                if (__atomic_load_n(&s->dup_other_proc, __ATOMIC_ACQUIRE)) {
                    bool iocp_only = (p->owner == so && tt_is_nt_req(p->ov) && so->port != nullptr &&
                                      ((tt_nt_req *)p->ov)->ctx != nullptr && ((tt_nt_req *)p->ov)->ev == nullptr);
                    p->done_mode = iocp_only ? 1 : 2;
                    p->status = S_CANCELLED;
                } else {
                    p->e[i].flags = P_CLOSE;
                    p->status = 0;
                }
                p->done_next = done_head;
                done_head = p;
            }
            pthread_mutex_unlock(&s->m);
        } else {
            /* a socket's first exclusive poll ends when the next exclusive one comes */
            if (s->afd_main && s->afd_main != p && s->afd_main->head.exclusive && h.exclusive) {
                afd_poll *old = s->afd_main;
                if (claim_poll(old)) {
                    for (afd_ent *e = s->afd_polls, *nx; e; e = nx) {
                        nx = e->next;
                        if (e->p == old) { e->detached = true; unlink_ent_locked(s, e); }
                    }
                    old->status = 0;
                    old->done_next = done_head;
                    done_head = old;
                } else {
                    s->afd_main = nullptr;
                }
            }
            if (!s->afd_main) s->afd_main = p;
            p->e[i].next = s->afd_polls;
            s->afd_polls = &p->e[i];
            p->e[i].in_sock = true;
            want_locked(s);
            s->afd_mute = 0;
            /* Level-triggered EPOLLONESHOT catches any newly arrived kernel readiness; only re-check pure synthetic flags. */
            int st = 0;
            int f = afd_synthetic_flags(s, &st);
            if (f & ~items[i].init_f) afd_ready_flags(s, f, st, 0, 0, done);
            arm_unlock(s);
        }
        items[i].o = nullptr;
        tt_object_release(so);
    }
    /* if \Device\Afd's last handle closed concurrently while linking, cancel the poll now */
    if (o->u.file.sock && !o->u.file.sock->type && __atomic_load_n(&o->u.file.sock->closed, __ATOMIC_SEQ_CST))
        afd_cancel_owner(o, nullptr, nullptr, done_head);
    poll_release(p);
    if (wake) {
        uint64_t one = 1;
        ssize_t w;
        do { w = write(ep_wake, &one, 8); } while (w < 0 && errno == EINTR);
        (void)w;
    }
    afd_finish_list(done_head);
    afd_finish(done);
    *err = 997;
    return 0x103;
}
/* NtOpenFile/NtCreateFile of \Device\Afd, \Device\Afd\anything */
HANDLE tt_afd_open(bool inherit)
{
    int fd = tt_open_eintr("/dev/null", O_RDWR | O_CLOEXEC);
    if (fd < 0) return nullptr;
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) { close(fd); return nullptr; }
    o->u.file.fd = fd;
    if (!sock_new(o, 0, 0, 0)) { o->u.file.fd = -1; close(fd); tt_object_release(o); return nullptr; }
    extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
    HANDLE h = tt_handle_alloc_flags_access(o, inherit ? 1u : 0u, 0);
    if (!h) { tt_object_release(o); return nullptr; }
    return h;
}
struct recv_params { WSABUF *bufs; ULONG n; int afd, tdi; };
static const ULONG AFD_BASE = 0x12000;
enum { A_BIND = 0x03, A_LISTEN = 0x0B, A_RECV = 0x17, A_SEND = 0x1F, A_POLL = 0x24, A_DISCONNECT = 0x2B, A_GETSOCKNAME = 0x2F, A_EVENT_SELECT = 0x87, A_GET_EVENTS = 0x8B };

/* { unknown, address }: what is wrong with the arguments fails the call, anything else completes the request */
static NTSTATUS afd_bind(sref &r, const BYTE *in, ULONG inl, void *out, ULONG outl, ULONG *info, bool *completes)
{
    const int need = r.s->family == AF_INET6 ? 28 : r.s->family == AF_INET ? 16 : 2;   /* (AF_UNIX: unnamed, autobind) */
    if (inl < 4 + 2) return STATUS_INVALID_PARAMETER;
    USHORT fam;
    memcpy(&fam, in + 4, sizeof fam);
    if (fam != (USHORT)family_to_win(r.s->family) || (int)(inl - 4) < need) return (NTSTATUS)0xC0000141;   /* STATUS_INVALID_ADDRESS */
    if (outl < (ULONG)need) return STATUS_INVALID_PARAMETER;
    sockaddr_storage ss;
    socklen_t n = addr_in(in + 4, (int)inl - 4, &ss);
    un_host uh;
    if (ss.ss_family == AF_UNIX && un_path_in(ss, n, &uh)) return (NTSTATUS)0xC0000141;   /* STATUS_INVALID_ADDRESS */
    auto *a6 = (sockaddr_in6 *)&ss;   /* a link-local zone no interface has: checked first, as bind() does */
    if (ss.ss_family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&a6->sin6_addr) && unbound(r.s, r.fd) && !(a6->sin6_scope_id = link_local_zone(a6->sin6_addr, a6->sin6_scope_id))) {
        *completes = true;
        return (NTSTATUS)0xC0000207;   /* STATUS_INVALID_ADDRESS_COMPONENT (WSAEADDRNOTAVAIL) */
    }
    int e = bind(r.fd, (sockaddr *)&ss, n) ? errno : 0;
    if (e == EINVAL) return (NTSTATUS)0xC0000238;   /* STATUS_ADDRESS_ALREADY_ASSOCIATED */
    *completes = true;
    if (e) return (NTSTATUS)(e == EADDRINUSE ? 0xC0000043 /* STATUS_SHARING_VIOLATION */ : e == EADDRNOTAVAIL ? 0xC0000207 /* STATUS_INVALID_ADDRESS_COMPONENT */ : errno_status(e));
    mark_bound(r.s, r.fd);
    if (ss.ss_family == AF_UNIX) un_path_set(r.s, uh, false);
    socklen_t l = sizeof ss;
    if (!getsockname(r.fd, (sockaddr *)&ss, &l)) {
        char b[sizeof ss]; int bl = sizeof b;
        addr_out(&ss, l, b, &bl, &r.s->un_name);
        if ((ULONG)bl > outl) bl = (int)outl;
        memcpy(out, b, (size_t)bl); *info = (ULONG)bl;
    }
    return 0;
}
static NTSTATUS afd_getsockname(sref &r, void *out, ULONG outl, ULONG *info)
{
    sockaddr_storage ss; socklen_t l = sizeof ss;
    if (getsockname(r.fd, (sockaddr *)&ss, &l)) return (NTSTATUS)errno_status(errno);
    bool unbound = ss.ss_family == AF_INET ? !((sockaddr_in *)&ss)->sin_port : ss.ss_family == AF_INET6 && !((sockaddr_in6 *)&ss)->sin6_port;
    if (unbound) return STATUS_INVALID_PARAMETER;
    char b[sizeof ss]; int bl = sizeof b;
    addr_out(&ss, l, b, &bl, &r.s->un_name);
    if (outl < (ULONG)bl) return (NTSTATUS)0xC0000023;   /* STATUS_BUFFER_TOO_SMALL */
    memcpy(out, b, (size_t)bl); *info = (ULONG)bl;
    return 0;
}
/* 13 NTSTATUSes by poll bit, against Winsock's network events */
static const struct { int poll, fd_bit; } EVS[] = { { P_READ, WS_FD_READ }, { P_OOB, WS_FD_OOB }, { P_WRITE, WS_FD_WRITE }, { P_HUP, WS_FD_CLOSE }, { P_RESET, WS_FD_CLOSE },
                                                   { P_CONNECT, WS_FD_CONNECT }, { P_CONNECT_ERR, WS_FD_CONNECT }, { P_ACCEPT, WS_FD_ACCEPT } };
static NTSTATUS afd_event_select(SOCKET h, const void *in, ULONG inl)
{
    struct { HANDLE ev; int mask; } x;
    if (inl < sizeof x) return STATUS_INVALID_PARAMETER;
    memcpy(&x, in, sizeof x);
    LONG mask = 0;
    for (auto &m : EVS) if (x.mask & m.poll) mask |= m.fd_bit;
    static void *sel_slot = nullptr;
    auto sel = (int (WINAPI *)(SOCKET, HANDLE, LONG))tt_cached_builtin(&sel_slot, "ws2_32", "WSAEventSelect");
    if (!x.ev && x.mask) return STATUS_INVALID_PARAMETER;
    if (!x.ev || !x.mask) return sel(h, nullptr, 0) ? STATUS_INVALID_PARAMETER : 0;
    return sel(h, x.ev, mask) ? STATUS_INVALID_PARAMETER : 0;
}
static NTSTATUS afd_get_events(tt_sock *s, HANDLE ev, void *out, ULONG outl, ULONG *info)
{
    struct { int flags, status[13]; } x = {};
    if (outl < sizeof x) return STATUS_INVALID_PARAMETER;
    tt::Ref e;
    if (ev) e = tt::handle(ev, TT_OBJ_EVENT);
    pthread_mutex_lock(&s->m);
    if (s->deferred_reenable) flush_deferred_locked(s);
    LONG got = s->ev ? s->recorded & s->mask : 0;
    for (auto &m : EVS) {
        if (!(got & m.fd_bit)) continue;
        int err = s->errs[__builtin_ctz((unsigned)m.fd_bit)];
        if (m.fd_bit == WS_FD_CLOSE && (m.poll == P_RESET) != (err != 0)) continue;
        if (m.poll == P_CONNECT_ERR && !err) continue;
        if (m.poll == P_CONNECT && err) continue;
        x.flags |= m.poll;
        if (err) {
            int idx = __builtin_ctz((unsigned)m.poll);
            x.status[idx] = m.poll == P_CONNECT_ERR ? connect_err_status(err) : wsa_err_status(err, ECONNABORTED);
        }
    }
    __atomic_store_n(&s->recorded, s->recorded & ~got, __ATOMIC_RELAXED);
    if (e) tt_event_reset(e.get());
    pthread_mutex_unlock(&s->m);
    memcpy(out, &x, sizeof x);
    if (info) *info = sizeof x;
    return 0;
}
/* Synchronous Winsock error -> AFD NTSTATUS when submit_recv_ov/submit_send_ov fails before touching ov->Internal */
static NTSTATUS wsa_to_ntstatus(DWORD err)
{
    switch (err) {
    case WSAENOTCONN:      return (NTSTATUS)0xC0000140;   /* STATUS_INVALID_CONNECTION */
    case WSAENOTSOCK:      return (NTSTATUS)0xC0000008;   /* STATUS_INVALID_HANDLE */
    case WSAEFAULT:        return (NTSTATUS)0xC0000005;   /* STATUS_ACCESS_VIOLATION */
    case WSAEACCES:        return (NTSTATUS)0xC0000022;   /* STATUS_ACCESS_DENIED */
    case WSAEADDRNOTAVAIL: return (NTSTATUS)0xC0000207;   /* STATUS_INVALID_ADDRESS_COMPONENT */
    case WSAENOBUFS:       return (NTSTATUS)0xC000009A;   /* STATUS_INSUFFICIENT_RESOURCES */
    case WSAESHUTDOWN:     return (NTSTATUS)0xC00000B0;   /* STATUS_PIPE_DISCONNECTED */
    case WSAEWOULDBLOCK:   return (NTSTATUS)0xC00000A3;   /* STATUS_DEVICE_NOT_READY */
    case WSAECONNRESET:    return (NTSTATUS)0xC000020D;   /* STATUS_CONNECTION_RESET */
    case WSAECONNABORTED:  return (NTSTATUS)0xC000013B;   /* STATUS_LOCAL_DISCONNECT */
    case WSAEOPNOTSUPP:    return (NTSTATUS)0xC00000BB;   /* STATUS_NOT_SUPPORTED */
    case WSAEMSGSIZE:      return (NTSTATUS)0xC0000206;   /* STATUS_INVALID_BUFFER_SIZE */
    case WSAECONNREFUSED:  return (NTSTATUS)0xC0000236;   /* STATUS_CONNECTION_REFUSED */
    default:               return STATUS_INVALID_PARAMETER;
    }
}
/* NtDeviceIoControlFile on a socket or \Device\Afd; the buffers are probed. False: not AFD's */
bool tt_afd_ioctl(HANDLE h, tt_object *o, tt_object *ev, void *apc, void *ctx, void *iosb, ULONG code, void *in, ULONG inl,
                  void *out, ULONG outl, NTSTATUS *res)
{
    if (o->type != TT_OBJ_FILE || (code & ~0xFFFu) != AFD_BASE) return false;
    if (!__atomic_load_n(&o->u.file.sock, __ATOMIC_ACQUIRE) && !adopt(o)) return false;
    ULONG fn = code - AFD_BASE;
    if (apc && o->port) { *res = STATUS_INVALID_PARAMETER; return true; }
    if (fn != A_POLL && !o->u.file.sock->type) {
        if (__builtin_expect(tt_debug >= 2, 0))
            TT_TRACE("afd_ioctl: non-poll fn=%#x on non-socket AFD handle %p -> STATUS_INVALID_HANDLE\n", (unsigned)fn, h);
        *res = (NTSTATUS)0xC0000008;
        return true;
    }
    DWORD saved = tt_get_last_error(), err = 1;
    tt_nt_req *q = tt_nt_req_begin(o, iosb, ev, apc, ctx, 0);
    if (!q) {
        if (__builtin_expect(tt_debug >= 2, 0))
            TT_TRACE("afd_ioctl: tt_nt_req_begin failed fn=%#x h=%p -> STATUS_INSUFFICIENT_RESOURCES\n", (unsigned)fn, h);
        *res = (NTSTATUS)0xC000009A;
        return true;
    }
    NTSTATUS st = 0x103;
    if (fn == A_POLL) st = afd_poll_ioctl(o, q, in, inl, out, outl, &err);
    else {
        sref r;
        ULONG info = 0;
        if (!r.get((SOCKET)h)) st = (NTSTATUS)0xC0000008;
        else switch (fn) {
        case A_RECV: case A_SEND: {
            recv_params x;
            st = STATUS_INVALID_PARAMETER;
            if (r.s->type == SOCK_STREAM && r.s->state == ST_LISTENING) { st = (NTSTATUS)0xC0000140; break; }   /* STATUS_INVALID_CONNECTION */
            if (fn == A_RECV && r.s->type != SOCK_STREAM && unbound(r.s, r.fd)) break;   /* (no address yet) */
            if (fn == A_RECV) if (int e = recv_refused(r.s, r.fd, 0)) { st = (NTSTATUS)(e == WSAECONNABORTED ? 0xC000013B : 0xC00000B0); break; }   /* STATUS_LOCAL_DISCONNECT, _PIPE_DISCONNECTED */
            if (inl < sizeof x) break;
            memcpy(&x, in, sizeof x);
            size_t bbytes = 0;
            NTSTATUS pst = 0;
            if (x.n && (!tt::checked_mul((size_t)x.n, sizeof(WSABUF), &bbytes) || !tt_probe_read_range(x.bufs, bbytes, &pst))) { st = pst ? pst : (NTSTATUS)0xC0000005; break; }
            int fl = 0;
            if (fn == A_RECV) {
                if (!(x.tdi & 0x60) || (x.tdi & 0x60) == 0x60) break;   /* TDI_RECEIVE_NORMAL or _EXPEDITED */
                fl = (x.tdi & 0x40 ? MSG_OOB : 0) | (x.tdi & 0x80 ? MSG_PEEK : 0) | (x.tdi & 0x4000 ? MSG_WAITALL : 0);
            } else fl = x.tdi & 0x20 /* TDI_SEND_EXPEDITED */ ? MSG_OOB : 0;
            DWORD n = 0;
            /* without AFD_OVERLAPPED a non-blocking socket says at once that it would have to wait */
            if (!(x.afd & 2) && r.s->nonblock) {
                pollfd pf = { r.fd, (short)(fn == A_SEND ? POLLOUT : fl & MSG_OOB ? POLLPRI : POLLIN), 0 };
                int pr;
                do { pr = poll(&pf, 1, 0); } while (pr < 0 && errno == EINTR);
                if (pr == 0) { st = (NTSTATUS)0xC00000A3; break; }   /* STATUS_DEVICE_NOT_READY */
            }
            int k = fn == A_RECV ? submit_recv_ov(r.o.get(), r.s, x.bufs, x.n, fl, nullptr, nullptr, nullptr, (WSAOV *)&q->ov, nullptr, &n)
                                 : submit_send_ov(r.o.get(), r.s, x.bufs, x.n, fl | MSG_NOSIGNAL, nullptr, 0, nullptr, 0, (WSAOV *)&q->ov, nullptr, &n);
            err = k ? tt_get_last_error() : 0;
            st = k ? (NTSTATUS)q->ov.Internal : 0;
            if (k && err != 997 && (!st || st == 0x103)) st = wsa_to_ntstatus(err);
            break;
        }
        case A_BIND: {
            bool completes = false;
            st = afd_bind(r, (const BYTE *)in, inl, out, outl, &info, &completes);
            if (completes) { tt_overlapped_complete(o, &q->ov, (DWORD)st, info, false); err = 997; }
            break;
        }
        case A_GETSOCKNAME: st = afd_getsockname(r, out, outl, &info); goto now;
        case A_LISTEN: {
            static void *lis_slot = nullptr;
            auto lis = (int (WINAPI *)(SOCKET, int))tt_cached_builtin(&lis_slot, "ws2_32", "listen");
            int backlog = 0;
            if (inl >= 12) memcpy(&backlog, (const char *)in + 4, sizeof backlog);
            st = inl < 12 ? STATUS_INVALID_PARAMETER : !lis((SOCKET)h, backlog) ? 0 : (NTSTATUS)0xC000000D;
            goto now;
        }
        case A_DISCONNECT: {   /* { flags: 1 send, 2 receive, 4 abort; timeout } */
            if (inl < 4) { st = STATUS_INVALID_PARAMETER; break; }
            static void *shut_slot = nullptr;
            auto shut = (int (WINAPI *)(SOCKET, int))tt_cached_builtin(&shut_slot, "ws2_32", "shutdown");
            int df = 0;
            memcpy(&df, in, sizeof df);
            int f = df & 3;
            if (df & 4) {   /* AFD_DISCONNECT_ABORT: linger {1,0} + full disconnect */
                struct linger lg = { 1, 0 };
                sock_linger(r.s, r.fd, &lg, true);
                f = 3;
            }
            st = !f ? 0 : !shut((SOCKET)h, f == 1 ? SHUT_WR : f == 2 ? SHUT_RD : SHUT_RDWR) ? 0 : (NTSTATUS)0xC000020C /* STATUS_CONNECTION_DISCONNECTED */;
            goto now;
        }
        case A_EVENT_SELECT:
            st = afd_event_select((SOCKET)h, in, inl);
            if (st) { char *io = (char *)iosb; if (tt_poke((ULONG_PTR *)(io + sizeof(void *)), (ULONG_PTR)0)) tt_poke((DWORD *)io, (DWORD)st); }   /* (this one says so there too) */
            goto now;
        case A_GET_EVENTS: st = afd_get_events(r.s, inl ? nullptr : (HANDLE)in /* (an event to clear) */, out, outl, &info); goto now;
        default:
            st = (NTSTATUS)0xC0000010;   /* STATUS_INVALID_DEVICE_REQUEST */
            if (__builtin_expect(tt_debug, 0)) {
                static unsigned afd_unsup_n;
                extern bool tt_trace_budget(unsigned *n, const char *what);
                if (tt_trace_budget(&afd_unsup_n, "AFD unsupported ioctl"))
                    TT_TRACE("AFD ioctl %#x on socket %p not supported\n", (unsigned)code, (void *)h);
            }
            break;
        now:
            if (!st) { tt_overlapped_complete(o, &q->ov, 0, info, true); err = 0; }
        }
    }
    bool sync_handle = o->u.file.sock->sync_io || !o->u.file.overlapped;
    if (sync_handle && err == 997) {
        afd_nt_req_drain();
        tt::UnwindUndo q_undo((void *)nullptr, afd_nt_req_at_end, /*at_end=*/true);
        afd_nt_req_retire *qn = nullptr;
        {
            tt::NoStop ns;
            qn = afd_nt_req_pool_try_pop();
            if (!qn) qn = new (std::nothrow) afd_nt_req_retire{ q, nullptr };
            if (qn) {
                qn->q = q;
                qn->next = nullptr;
                q_undo.held(qn);
            }
        }
        tt_ov_wait_sync(&q->ov);
        /* Ensure tt_nt_req_complete has finished signaling ev/APC/IOCP before returning synchronously. */
        for (unsigned spin = 0; __atomic_load_n(&q->refs, __ATOMIC_ACQUIRE) > 1; spin++) {
            if (spin < 64) __builtin_ia32_pause();
            else if (spin < 128) sched_yield();
            else { struct timespec ts = { 0, 50000 }; nanosleep(&ts, nullptr); }
        }
        st = (NTSTATUS)__atomic_load_n(&q->ov.Internal, __ATOMIC_ACQUIRE);
        if (qn) {
            {
                tt::NoStop ns;
                q_undo.end();
                afd_nt_req_at_end(qn);
            }
            afd_nt_req_drain();
            *res = st;
        } else {
            *res = tt_nt_req_end(q, st == 0, 0, st);
        }
        tt_set_last_error(saved);
        return true;
    }
    *res = tt_nt_req_end(q, err == 0, err, st);
    tt_set_last_error(saved);
    return true;
}
