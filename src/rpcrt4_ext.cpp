/*
 * rpcrt4 runtime extensions:
 *  - DCE error text lookup (DceErrorInqTextA/W)
 *  - Asynchronous RPC call state management (RpcAsync* + legacy Rpc*Async* aliases, I_RpcAsync*)
 *  - Client/server authentication inquiry & registration (RpcBindingInqAuthInfo*, RpcBindingInqAuthClientEx*,
 *    RpcBindingServerFromClient, RpcServerInqDefaultPrincNameA/W, RpcServerRegisterAuthInfoA/W)
 *  - Extended error info enumeration & serialization (RpcError*)
 *  - RPC management, protocol sequences, object type mapping, server listening (RpcIfInqId, RpcMgmt*,
 *    RpcNetwork*, RpcProtseqVectorFree*, RpcObjectSetType, RpcServerUseProtseqEpEx*, RpcSsDontSerializeContext)
 *  - DCE 1.1 protocol tower construction & explosion (TowerConstruct, TowerExplode)
 *  - Low-level I_Rpc* transport/memory/async/status/window/UUID helpers
 */
#include "ndr.h"
#include "util/call_refs.h"
#include "util/code_ptr.h"
#include "util/fiber_tls.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/guid.h"
#include "util/guid_hash.h"
#include "util/io_threads.h"
#include "util/nosuspend.h"
#include "util/peek_len.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/stack_room.h"
#include "util/str_conv.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/builtin_api.h"
#include "util/try_shared.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <arpa/inet.h>
#include <atomic>
#include <cstddef>
#include <cstdlib>
#include <errno.h>
#include <fcntl.h>
#include <memory>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <string>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <new>
#include "util/com_publish.h"
#include "util/com_slots.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

using namespace ndr;
struct tt_rpc_async_conn { void *binding; int fd; uint64_t tok_serial; uint32_t imp_level; bool reused; };
struct tt_rpc_async_rx {
    uint8_t hdr[16] = {};
    uint32_t hdr_got = 0;
    uint32_t body_len = 0;
    uint32_t body_got = 0;
    uint32_t rep_type = 0;
    uint32_t rep_status = 0;
    uint8_t *buf = nullptr;
};
namespace ndr {
void *rpc_alloc_buf(size_t len);
void rpc_free_buf(void *p);
DWORD tt_ndr_async_client_start(const MIDL_STUB_DESC_ *desc, const uint8_t *types, const uint8_t *f, uint8_t *frame,
                                bool varargs, void **state_out, tt_rpc_async_conn *conn_out);
DWORD tt_ndr_async_client_finish(void *state_ptr, DWORD wire_st, DWORD fault, uint8_t *reply_buf, uint32_t reply_len, void *reply_out);
}
extern int tt_rpc_async_recv_step(tt_rpc_async_conn *conn, tt_rpc_async_rx *rx, bool cancel_now,
                                  DWORD *wire_st_out, DWORD *fault_out, int *finish_mode_out);
extern void tt_rpc_async_conn_finish(tt_rpc_async_conn *conn, int finish_mode);
extern uint8_t *tt_rpc_adopt_reply_buf(const uint8_t *raw, uint32_t len);
extern void tt_rpc_async_conn_close(tt_rpc_async_conn *conn);
extern void tt_rpc_set_dont_serialize_ctx(void);
extern LONG tt_rpc_sctx_lock(void *binding, void *user_ctx, bool exclusive);
extern bool tt_process_is_shutting_down(void);
extern bool tt_process_in_exit_process(void);
extern HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

namespace {

TT_DEFINE_CACHED_API(api)

constexpr ULONG RPC_S_ASYNC_CALL_PENDING_ = 997;
constexpr ULONG RPC_S_CALL_CANCELLED_ = 1818;
constexpr ULONG RPC_S_OK_LOCAL = 0;
constexpr ULONG RPC_S_ENTRY_NOT_FOUND_ = 1761;
constexpr ULONG RPC_S_NOT_CANCELLED_ = 1826;
constexpr ULONG RPC_S_INVALID_TIMEOUT_ = 1709;
constexpr ULONG RPC_S_NO_MORE_ENTRIES_ = 1772;
constexpr ULONG RPC_S_OUT_OF_MEMORY_ = 14;

char *rpc_dup_a(const std::string &s)
{
    char *p = (char *)tt_heap_alloc(s.size() + 1, false);
    if (p) memcpy(p, s.c_str(), s.size() + 1);
    return p;
}
WCHAR *rpc_dup_w(const std::string &s)
{
    int n = tt_utf8_to_utf16(s.c_str(), -1, nullptr, 0);
    WCHAR *p = (WCHAR *)tt_heap_alloc((size_t)(n > 0 ? n : 1) * sizeof(WCHAR), false);
    if (p) { if (n > 0) tt_utf8_to_utf16(s.c_str(), -1, p, n); else p[0] = 0; }
    return p;
}
std::string rpc_from_w(const WCHAR *w)
{
    if (!w) return std::string();
    tt::U8 u(w);
    return u.c_str() ? std::string(u.c_str()) : std::string();
}
std::string rpc_lower(std::string s)
{
    for (char &c : s) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    return s;
}

/* ---- RPC_ASYNC_STATE ---- */
struct RPC_ASYNC_STATE_ {
    unsigned int Size;
    ULONG Signature;
    LONG Lock;
    ULONG Flags;
    void *StubInfo;
    void *UserInfo;
    void *RuntimeInfo;
    int Event;
    int NotificationType;
    union {
        struct { void *NotificationRoutine; HANDLE hThread; } APC;
        struct { HANDLE hIOPort; DWORD dwNumberOfBytesTransferred; DWORD_PTR dwCompletionKey; void *lpOverlapped; } IOC;
        struct { HWND hWnd; UINT Msg; } Hwnd;
        HANDLE hEvent;
        void *NotificationRoutine;
    } u;
    LONG_PTR Reserved[4];
};
constexpr ULONG RPC_ASYNC_SIG = 0x43595341u; /* 'ASYC' */
constexpr LONG_PTR ASYNC_ST_PENDING = (LONG_PTR)RPC_S_ASYNC_CALL_PENDING_;

void async_notify_snap(RPC_ASYNC_STATE_ *as, int notif_type, const decltype(RPC_ASYNC_STATE_::u) &u, int ev, HANDLE apc_thread)
{
    if (notif_type == 1 /* RpcNotificationTypeEvent */ && u.hEvent) {
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(u.hEvent);
    } else if (notif_type == 2 /* RpcNotificationTypeApc */ && u.APC.NotificationRoutine) {
        HANDLE th = apc_thread ? apc_thread : (u.APC.hThread ? u.APC.hThread : (HANDLE)(LONG_PTR)-2);
        auto qa = api<NTSTATUS (WINAPI *)(HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR)>("ntdll", "NtQueueApcThread");
        if (qa) qa(th, u.APC.NotificationRoutine, (ULONG_PTR)as, 0, (ULONG_PTR)ev);
    } else if (notif_type == 3 /* RpcNotificationTypeIoc */ && u.IOC.hIOPort) {
        api<BOOL (WINAPI *)(HANDLE, DWORD, ULONG_PTR, void *)>("kernel32", "PostQueuedCompletionStatus")(
            u.IOC.hIOPort, u.IOC.dwNumberOfBytesTransferred, u.IOC.dwCompletionKey, u.IOC.lpOverlapped);
    } else if (notif_type == 4 /* RpcNotificationTypeHwnd */ && u.Hwnd.hWnd) {
        api<BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>("user32", "PostMessageW")(u.Hwnd.hWnd, u.Hwnd.Msg, 0, (LPARAM)as);
    } else if (notif_type == 5 /* RpcNotificationTypeCallback */ && u.NotificationRoutine) {
        if (!tt_code_callable(u.NotificationRoutine)) return;
        struct CbArg { void (WINAPI *fn)(RPC_ASYNC_STATE_ *, void *, int); RPC_ASYNC_STATE_ *as; int ev; };
        CbArg ca = { (void (WINAPI *)(RPC_ASYNC_STATE_ *, void *, int))u.NotificationRoutine, as, ev };
        DWORD code = 0;
        tt_seh_guard([](void *arg) { CbArg *a = (CbArg *)arg; tt::AppCall app; a->fn(a->as, nullptr, a->ev); }, &ca, nullptr, nullptr, &code);
    }
}
void async_notify(RPC_ASYNC_STATE_ *as, HANDLE apc_thread = nullptr)
{
    int nt = 0, ev = 0;
    decltype(RPC_ASYNC_STATE_::u) u = {};
    if (!as || !tt_peek_copy(&nt, &as->NotificationType, sizeof(nt)) ||
        !tt_peek_copy(&u, &as->u, sizeof(u)) || !tt_peek_copy(&ev, &as->Event, sizeof(ev)))
        return;
    async_notify_snap(as, nt, u, ev, apc_thread);
}

struct AsyncNotifyPool;
struct AsyncRpcReactor;

struct AsyncCall {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    int refs = 2;   /* 1 for g_async_calls / CompleteCall, 1 for reactor -> completion worker */
    RPC_ASYNC_STATE_ *as = nullptr;
    int notif_type = 0;
    decltype(RPC_ASYNC_STATE_::u) notif_u = {};
    tt_rpc_async_conn conn = { nullptr, -1, 0, 2, false };
    tt_rpc_async_rx rx;
    HANDLE apc_thread = nullptr;
    tt::Ref apc_thread_obj;
    void *ndr_state = nullptr;
    AsyncNotifyPool *notify_pool = nullptr;
    AsyncRpcReactor *reactor = nullptr;
    AsyncCall *rx_prev = nullptr;   /* intrusive link in add_q / active list / notify_q */
    AsyncCall *rx_next = nullptr;
    bool in_flight_counted = false;
    bool in_cb_counted = false;
    uint32_t cancel_flag = 0;       /* atomic: 1 once abort_cancel requested */
    bool worker_done = false;
    bool completing = false;
    bool notifying = false;
    uint64_t notify_fid = 0;
    bool cancelled = false;
    bool abort_cancel = false;
    DWORD cancel_code = 0;
    DWORD rx_wire_st = 0;
    DWORD rx_fault = 0;
    DWORD wire_st = 0;
    DWORD fault = 0;
    uint8_t *reply_buf = nullptr;
    uint32_t reply_len = 0;
    AsyncCall *retired_next = nullptr;
    ~AsyncCall()
    {
        if (rx.buf) { free(rx.buf); rx.buf = nullptr; }
        if (apc_thread) tt_handle_close_if(apc_thread, apc_thread_obj.get());
        tt_rpc_async_conn_close(&conn);
        if (reply_buf) rpc_free_buf(reply_buf);
        pthread_cond_destroy(&cv);
        pthread_mutex_destroy(&lock);
    }
};
static void async_call_delete(AsyncCall *ac)
{
    if (!ac) return;
    void *ns = ac->ndr_state;
    ac->ndr_state = nullptr;
    delete ac;
    if (ns) ndr::tt_ndr_async_client_finish(ns, RPC_S_CALL_CANCELLED_, 0, nullptr, 0, nullptr);
}
template <class M>
static inline bool rpc_map_can_insert(const M &m, size_t extra_bytes = 0)
{
    return tt::try_hash_insert_probe(m, extra_bytes);
}

std::unordered_map<void *, AsyncCall *> g_async_calls;   /* protected by g_rpc_ext_lock */
AsyncCall *g_async_retired = nullptr;
void async_retire_push(AsyncCall *c)
{
    AsyncCall *h = __atomic_load_n(&g_async_retired, __ATOMIC_RELAXED);
    do {
        c->retired_next = h;
    } while (!__atomic_compare_exchange_n(&g_async_retired, &h, c, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
void async_retire_push_list(AsyncCall *list)
{
    if (!list) return;
    AsyncCall *tail = list;
    while (tail->retired_next) tail = tail->retired_next;
    AsyncCall *h = __atomic_load_n(&g_async_retired, __ATOMIC_RELAXED);
    do {
        tail->retired_next = h;
    } while (!__atomic_compare_exchange_n(&g_async_retired, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static WINAPI __attribute__((noinline, cold)) void async_drain_retired_slow()
{
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo repush((void *)nullptr, [](void *p) {
        async_retire_push_list(static_cast<AsyncCall *>(p));
    }, /*at_end=*/true);
    AsyncCall *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_async_retired, (AsyncCall *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        AsyncCall *cur = list;
        {
            tt::NoStop ns;
            list = cur->retired_next;
            cur->retired_next = nullptr;
            repush.held(list);
        }
        async_call_delete(cur);
    }
    repush.end();
}
static inline void async_drain_retired()
{
    if (__builtin_expect(__atomic_load_n(&g_async_retired, __ATOMIC_ACQUIRE) != nullptr, 0))
        async_drain_retired_slow();
}
void async_call_unref(AsyncCall *ac)
{
    if (!ac) return;
    bool del = false;
    {
        tt::SysvScopedLock l(ac->lock);
        del = (--ac->refs == 0);
    }
    if (del) async_call_delete(ac);
    async_drain_retired();
}
/* at_end=true unwind path for tt_RpcAsyncCompleteCall: PlainLock-only, always retires without delete */
void async_one_ref_unwind(void *arg)
{
    AsyncCall *c = (AsyncCall *)arg;
    if (!c) return;
    bool del = false;
    {
        tt::PlainLock l(c->lock);
        del = (--c->refs == 0);
    }
    if (del) async_retire_push(c);
}

/* Shared pooled Win32 completion worker(s) + single native epoll reactor for async RPC:
 * eliminates per-call pipe2() and per-call tt_thread_create_internal() spawns while
 * preserving Win32 TEB notifications (Event/APC/IOCP/HWND/Callback) and ExitProcess safety. */
struct AsyncNotifyPool {
    static constexpr int MAX_IDLE = 4;
    static constexpr int IDLE_SEC = 30;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    AsyncCall *q_head = nullptr;
    AsyncCall *q_tail = nullptr;
    AsyncRpcReactor *reactor = nullptr;
    int idle = 0;
    int total = 0;
    int spawning = 0;
    int in_flight = 0;
    int in_cb = 0;
};

struct AsyncRpcReactor {
    int epfd = -1;
    int wake_efd = -1;
    uint32_t kicked = 0;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    AsyncCall *add_head = nullptr;
    AsyncCall *add_tail = nullptr;
    uint64_t cancel_epoch = 0;
    AsyncNotifyPool *notify_pool = nullptr;
};

std::atomic<AsyncNotifyPool *> g_async_notify_pool{ nullptr };
std::atomic<AsyncRpcReactor *> g_async_reactor{ nullptr };
pthread_mutex_t g_async_sys_init_mu = PTHREAD_MUTEX_INITIALIZER;
pthread_once_t g_async_fork_once = PTHREAD_ONCE_INIT;

void async_sys_atfork_child()
{
    g_async_notify_pool.store(nullptr, std::memory_order_relaxed);
    g_async_reactor.store(nullptr, std::memory_order_relaxed);
    pthread_mutex_init(&g_async_sys_init_mu, nullptr);
}

void async_reactor_wake(AsyncRpcReactor *r)
{
    if (!r || r->wake_efd < 0) return;
    if (__atomic_exchange_n(&r->kicked, 1u, __ATOMIC_SEQ_CST)) return;
    uint64_t one = 1;
    while (write(r->wake_efd, &one, sizeof(one)) < 0 && errno == EINTR) {}
}

DWORD WINAPI async_notify_worker_main(void *arg);
bool async_notify_spawn_worker(AsyncNotifyPool *p);

void async_notify_drain_stranded(AsyncNotifyPool *p)
{
    if (!p) return;
    AsyncCall *stranded = nullptr;
    pthread_mutex_lock(&p->mu);
    if (p->total == 0) {
        stranded = p->q_head;
        p->q_head = p->q_tail = nullptr;
    }
    pthread_mutex_unlock(&p->mu);
    while (stranded) {
        AsyncCall *cur = stranded;
        stranded = cur->rx_next;
        cur->rx_prev = cur->rx_next = nullptr;
        bool del = false, drop_if = false;
        {
            tt::SysvScopedLock l(cur->lock);
            if (!cur->worker_done) {
                cur->wire_st = RPC_S_OUT_OF_MEMORY_;
                cur->fault = 0;
                cur->completing = true;
                cur->worker_done = true;
            }
            if (cur->in_flight_counted) { cur->in_flight_counted = false; drop_if = true; }
            pthread_cond_broadcast(&cur->cv);
            del = (--cur->refs == 0);
        }
        if (drop_if) {
            pthread_mutex_lock(&p->mu);
            if (p->in_flight > 0) p->in_flight--;
            pthread_mutex_unlock(&p->mu);
        }
        if (del) async_retire_push(cur);
    }
}

void async_notify_enqueue(AsyncNotifyPool *p, AsyncCall *ac)
{
    if (!p || !ac) return;
    ac->rx_prev = nullptr;
    ac->rx_next = nullptr;
    bool need_spawn = false;
    pthread_mutex_lock(&p->mu);
    if (p->q_tail) p->q_tail->rx_next = ac;
    else p->q_head = ac;
    p->q_tail = ac;
    need_spawn = (p->total == 0 || (p->idle == 0 && p->in_cb > 0 && p->in_cb >= p->total));
    pthread_cond_signal(&p->cv);
    pthread_mutex_unlock(&p->mu);
    if (need_spawn) (void)async_notify_spawn_worker(p);
}

void async_notify_drop_inflight_plain(AsyncNotifyPool *p)
{
    if (!p) return;
    tt::PlainLock lk(p->mu);
    if (p->in_flight > 0) p->in_flight--;
    if (p->in_flight == 0) pthread_cond_broadcast(&p->cv);
}

void async_notify_drop_inflight(AsyncNotifyPool *p)
{
    if (!p) return;
    tt::SysvScopedLock lk(p->mu);
    if (p->in_flight > 0) p->in_flight--;
    if (p->in_flight == 0) pthread_cond_broadcast(&p->cv);
}

/* at_end=true unwind path for tt_rpc_async_dispatch before publishing ac: PlainLock-only, retires ac */
void async_dispatch_unwind(void *arg)
{
    AsyncCall *c = (AsyncCall *)arg;
    if (!c) return;
    AsyncNotifyPool *p = nullptr;
    if (c->in_flight_counted) {
        c->in_flight_counted = false;
        p = c->notify_pool;
    }
    if (p) async_notify_drop_inflight_plain(p);
    async_retire_push(c);
}

/* at_end=true unwind path for completion worker while delivering ac: PlainLock-only, zero delete/alloc */
void async_worker_unwind(void *arg)
{
    AsyncCall *c = (AsyncCall *)arg;
    if (!c) return;
    AsyncNotifyPool *p = nullptr;
    bool drop_if = false, drop_cb = false;
    bool del = false;
    {
        tt::PlainLock l(c->lock);
        if (c->in_flight_counted) {
            c->in_flight_counted = false;
            drop_if = true;
            p = c->notify_pool;
        }
        if (c->in_cb_counted) {
            c->in_cb_counted = false;
            drop_cb = true;
            p = c->notify_pool;
        }
        if (!c->worker_done) {
            if (!c->completing) {
                c->wire_st = c->cancel_code ? c->cancel_code : RPC_S_CALL_CANCELLED_;
                c->fault = 0;
                c->completing = true;
            }
            c->worker_done = true;
        }
        c->notifying = false;
        pthread_cond_broadcast(&c->cv);
        del = (--c->refs == 0);
    }
    if (p && (drop_if || drop_cb)) {
        tt::PlainLock plk(p->mu);
        if (drop_cb && p->in_cb > 0) p->in_cb--;
        if (drop_if && p->in_flight > 0) p->in_flight--;
        if (p->in_flight == 0) pthread_cond_broadcast(&p->cv);
    }
    if (del) async_retire_push(c);
}

void async_pool_idle_unwind(void *arg)
{
    auto *p = static_cast<AsyncNotifyPool *>(arg);
    if (!p) return;
    tt::PlainLock lk(p->mu);
    if (p->idle > 0) p->idle--;
}

void async_pool_worker_unwind(void *arg)
{
    auto *p = static_cast<AsyncNotifyPool *>(arg);
    if (!p) return;
    AsyncRpcReactor *wake_r = nullptr;
    {
        tt::PlainLock lk(p->mu);
        if (p->total > 0) p->total--;
        if (p->total == 0 && p->q_head != nullptr) wake_r = p->reactor;
    }
    if (wake_r) async_reactor_wake(wake_r);
}

bool async_notify_spawn_worker(AsyncNotifyPool *p)
{
    DWORD err = 0;
    HANDLE th = nullptr;
    {
        tt::NoStop ns;
        {
            pthread_mutex_lock(&p->mu);
            p->total++;
            p->spawning++;
            pthread_mutex_unlock(&p->mu);
        }
        th = tt_thread_create_native((void *)async_notify_worker_main, p, &err);
        if (th) {
            pthread_mutex_lock(&p->mu);
            if (p->spawning > 0) p->spawning--;
            pthread_mutex_unlock(&p->mu);
            if (tt::Ref ho = tt::handle(th, TT_OBJ_THREAD)) tt_handle_close_if(th, ho.get());
            return true;
        }
        bool live_other = false;
        bool need_drain = false;
        pthread_mutex_lock(&p->mu);
        if (p->total > 0) p->total--;
        if (p->spawning > 0) p->spawning--;
        live_other = (p->total > p->spawning);
        need_drain = (p->total == 0 && p->q_head != nullptr);
        pthread_mutex_unlock(&p->mu);
        if (need_drain) async_notify_drain_stranded(p);
        return live_other;
    }
}

void async_notify_deliver_one(AsyncNotifyPool *pool, AsyncCall *ac)
{
    tt::UnwindUndo worker_undo(ac, async_worker_unwind, /*at_end=*/true);
    DWORD wst = ac->rx_wire_st;
    DWORD fault = ac->rx_fault;
    uint8_t *adopted_buf = nullptr;
    uint32_t adopted_len = 0;
    bool already_cancelled = false;
    {
        tt::SysvScopedLock l(ac->lock);
        already_cancelled = ac->abort_cancel;
    }
    if (!already_cancelled && !wst && !fault) {
        adopted_buf = tt_rpc_adopt_reply_buf(ac->rx.buf, ac->rx.body_len);
        if (adopted_buf) adopted_len = ac->rx.body_len;
        else wst = RPC_S_OUT_OF_MEMORY_;
    }
    uint8_t *raw_buf = nullptr;
    {
        tt::NoStop ns;
        raw_buf = ac->rx.buf;
        ac->rx.buf = nullptr;
    }
    if (raw_buf) free(raw_buf);

    RPC_ASYNC_STATE_ *as = nullptr;
    int ntype = 0;
    decltype(RPC_ASYNC_STATE_::u) nu = {};
    HANDLE apc_th = nullptr;
    DWORD final_st = 0;
    {
        tt::SysvScopedLock l(ac->lock);
        if (ac->abort_cancel) {
            if (adopted_buf) { rpc_free_buf(adopted_buf); adopted_buf = nullptr; }
            ac->reply_buf = nullptr;
            ac->reply_len = 0;
            ac->wire_st = ac->cancel_code ? ac->cancel_code : RPC_S_CALL_CANCELLED_;
            ac->fault = 0;
        } else {
            ac->reply_buf = adopted_buf;
            ac->reply_len = adopted_len;
            ac->wire_st = wst;
            ac->fault = fault;
        }
        final_st = ac->wire_st ? ac->wire_st : ac->fault;
        ac->completing = true;
        as = ac->as;
        ntype = ac->notif_type;
        nu = ac->notif_u;
        apc_th = ac->apc_thread;
    }
    /* Write guest RPC_ASYNC_STATE via fault-safe tt_poke BEFORE publishing worker_done */
    if (as) {
        tt_poke(&as->Event, 0); /* RpcCallComplete */
        tt_poke(&as->Reserved[1], (LONG_PTR)final_st);
    }
    const bool is_cb = (ntype == 5 && nu.NotificationRoutine != nullptr);
    bool need_cb_helper = false;
    {
        tt::SysvScopedLock l(ac->lock);
        ac->worker_done = true;
        ac->notifying = true;
        ac->notify_fid = tt_fiber_id();
        if (is_cb) {
            ac->in_cb_counted = true;
            tt::SysvScopedLock plk(pool->mu);
            pool->in_cb++;
            need_cb_helper = (pool->q_head != nullptr && pool->idle == 0 && pool->in_cb >= pool->total);
        }
        pthread_cond_broadcast(&ac->cv);
    }
    if (need_cb_helper) (void)async_notify_spawn_worker(pool);
    async_notify_snap(as, ntype, nu, 0, apc_th);
    bool del = false;
    bool drop_if = false;
    bool drop_cb = false;
    {
        tt::NoStop ns;
        {
            tt::SysvScopedLock l(ac->lock);
            ac->notifying = false;
            if (ac->in_cb_counted) {
                ac->in_cb_counted = false;
                drop_cb = true;
            }
            if (ac->in_flight_counted) {
                ac->in_flight_counted = false;
                drop_if = true;
            }
            pthread_cond_broadcast(&ac->cv);
            del = (--ac->refs == 0);
            worker_undo.end();
        }
        if (drop_if || drop_cb) {
            tt::SysvScopedLock plk(pool->mu);
            if (drop_cb && pool->in_cb > 0) pool->in_cb--;
            if (drop_if && pool->in_flight > 0) pool->in_flight--;
            if (pool->in_flight == 0) pthread_cond_broadcast(&pool->cv);
        }
    }
    if (del) async_call_delete(ac);
    async_drain_retired();
}

DWORD WINAPI async_notify_worker_main(void *arg)
{
    auto *p = static_cast<AsyncNotifyPool *>(arg);
    if (!p) return 0;
    tt::UnwindUndo pool_undo(p, async_pool_worker_unwind, /*at_end=*/true);
    tt::UnwindUndo idle_undo(nullptr, async_pool_idle_unwind, /*at_end=*/true);
    for (;;) {
        AsyncCall *ac = nullptr;
        {
            tt::SysvScopedLock lk(p->mu);
            int64_t deadline_ns = -1;
            while (!p->q_head) {
                if (tt_process_is_shutting_down() || tt_process_in_exit_process() || tt_process_only_exiter()) {
                    if (p->total > 0) p->total--;
                    idle_undo.end();
                    pool_undo.end();
                    return 0;
                }
                if (p->idle >= AsyncNotifyPool::MAX_IDLE) {
                    if (p->total > 0) p->total--;
                    idle_undo.end();
                    pool_undo.end();
                    return 0;
                }
                if (deadline_ns < 0) {
                    struct timespec ts{};
                    clock_gettime(CLOCK_MONOTONIC, &ts);
                    deadline_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec + (int64_t)AsyncNotifyPool::IDLE_SEC * 1000000000LL;
                }
                p->idle++;
                idle_undo.held(p);
                bool ok = tt_cond_wait_look(&p->cv, &p->mu, deadline_ns);
                p->idle--;
                idle_undo.held(nullptr);
                if (!ok && !p->q_head) {
                    /* Keep the last Win32 worker alive while any RPC call is still in-flight */
                    if (p->total > 1 || p->in_flight == 0) {
                        if (p->total > 0) p->total--;
                        idle_undo.end();
                        pool_undo.end();
                        return 0;
                    }
                    deadline_ns = -1;
                }
            }
            ac = p->q_head;
            p->q_head = ac->rx_next;
            if (!p->q_head) p->q_tail = nullptr;
            ac->rx_prev = ac->rx_next = nullptr;
        }
        async_notify_deliver_one(p, ac);
    }
}

void *async_rpc_reactor_main(void *arg)
{
    auto *r = static_cast<AsyncRpcReactor *>(arg);
    AsyncCall *active_head = nullptr;
    uint64_t seen_cancel_epoch = 0;

    auto unlink_active = [&](AsyncCall *ac) {
        if (ac->rx_prev) ac->rx_prev->rx_next = ac->rx_next;
        else active_head = ac->rx_next;
        if (ac->rx_next) ac->rx_next->rx_prev = ac->rx_prev;
        ac->rx_prev = ac->rx_next = nullptr;
    };

    struct epoll_event evs[64];
    for (;;) {
        int n = epoll_wait(r->epfd, evs, 64, -1);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (tt_process_in_exit_process()) break;

        bool woke = false;
        /* Process socket events BEFORE wake_efd so every evs[i].data.ptr stays valid in active_head */
        for (int i = 0; i < n; ++i) {
            if (!evs[i].data.ptr) {
                woke = true;
                continue;
            }
            auto *ac = static_cast<AsyncCall *>(evs[i].data.ptr);
            bool cancel_now = __atomic_load_n(&ac->cancel_flag, __ATOMIC_ACQUIRE) != 0;
            int finish_mode = 0;
            int step = tt_rpc_async_recv_step(&ac->conn, &ac->rx, cancel_now, &ac->rx_wire_st, &ac->rx_fault, &finish_mode);
            if (step == 0) {
                if (ac->conn.fd >= 0) (void)epoll_ctl(r->epfd, EPOLL_CTL_DEL, ac->conn.fd, nullptr);
                unlink_active(ac);
                tt_rpc_async_conn_finish(&ac->conn, finish_mode);
                async_notify_enqueue(r->notify_pool, ac);
            }
        }

        if (woke) {
            uint64_t v = 0;
            while (read(r->wake_efd, &v, sizeof(v)) < 0 && errno == EINTR) {}
            __atomic_store_n(&r->kicked, 0u, __ATOMIC_SEQ_CST);

            AsyncCall *added = nullptr;
            pthread_mutex_lock(&r->mu);
            added = r->add_head;
            r->add_head = r->add_tail = nullptr;
            pthread_mutex_unlock(&r->mu);

            while (added) {
                AsyncCall *ac = added;
                added = ac->rx_next;
                ac->rx_prev = ac->rx_next = nullptr;
                if (__atomic_load_n(&ac->cancel_flag, __ATOMIC_ACQUIRE)) {
                    int fm = 0;
                    tt_rpc_async_recv_step(&ac->conn, &ac->rx, true, &ac->rx_wire_st, &ac->rx_fault, &fm);
                    tt_rpc_async_conn_finish(&ac->conn, 0);
                    async_notify_enqueue(r->notify_pool, ac);
                    continue;
                }
                struct epoll_event ev{};
                ev.events = EPOLLIN;
                ev.data.ptr = ac;
                if (ac->conn.fd >= 0 && epoll_ctl(r->epfd, EPOLL_CTL_ADD, ac->conn.fd, &ev) == 0) {
                    ac->rx_next = active_head;
                    if (active_head) active_head->rx_prev = ac;
                    active_head = ac;
                } else {
                    tt_rpc_async_conn_finish(&ac->conn, 0);
                    ac->rx_wire_st = RPC_S_OUT_OF_MEMORY_;
                    async_notify_enqueue(r->notify_pool, ac);
                }
            }

            uint64_t ce = __atomic_load_n(&r->cancel_epoch, __ATOMIC_ACQUIRE);
            if (ce != seen_cancel_epoch) {
                seen_cancel_epoch = ce;
                for (AsyncCall *ac = active_head; ac; ) {
                    AsyncCall *next = ac->rx_next;
                    if (__atomic_load_n(&ac->cancel_flag, __ATOMIC_ACQUIRE)) {
                        if (ac->conn.fd >= 0) (void)epoll_ctl(r->epfd, EPOLL_CTL_DEL, ac->conn.fd, nullptr);
                        unlink_active(ac);
                        int fm = 0;
                        tt_rpc_async_recv_step(&ac->conn, &ac->rx, true, &ac->rx_wire_st, &ac->rx_fault, &fm);
                        tt_rpc_async_conn_finish(&ac->conn, 0);
                        async_notify_enqueue(r->notify_pool, ac);
                    }
                    ac = next;
                }
            }

            /* If the last Win32 completion worker exited/terminated while completions remain queued,
             * respawn a replacement (or drain stranded entries if thread creation fails). */
            bool respawn_notify = false;
            pthread_mutex_lock(&r->notify_pool->mu);
            respawn_notify = (r->notify_pool->total == 0 && r->notify_pool->q_head != nullptr);
            pthread_mutex_unlock(&r->notify_pool->mu);
            if (respawn_notify) (void)async_notify_spawn_worker(r->notify_pool);
        }
    }
    return nullptr;
}

bool async_rpc_sys_ensure(AsyncRpcReactor **r_out, AsyncNotifyPool **p_out)
{
    pthread_once(&g_async_fork_once, [] { pthread_atfork(nullptr, nullptr, async_sys_atfork_child); });
    AsyncRpcReactor *r = g_async_reactor.load(std::memory_order_acquire);
    AsyncNotifyPool *p = g_async_notify_pool.load(std::memory_order_acquire);
    if (__builtin_expect(!r || !p, 0)) {
        tt::SysvScopedLock lk(g_async_sys_init_mu);
        r = g_async_reactor.load(std::memory_order_relaxed);
        p = g_async_notify_pool.load(std::memory_order_relaxed);
        if (!p) {
            p = new (std::nothrow) AsyncNotifyPool();
            if (!p) return false;
            g_async_notify_pool.store(p, std::memory_order_release);
        }
        if (!r) {
            auto *nr = new (std::nothrow) AsyncRpcReactor();
            if (!nr) return false;
            nr->notify_pool = p;
            nr->epfd = epoll_create1(EPOLL_CLOEXEC);
            nr->wake_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
            struct epoll_event wev{};
            wev.events = EPOLLIN;
            wev.data.ptr = nullptr;
            bool ok = nr->epfd >= 0 && nr->wake_efd >= 0 &&
                      epoll_ctl(nr->epfd, EPOLL_CTL_ADD, nr->wake_efd, &wev) == 0;
            if (ok) {
                {
                    tt::SysvScopedLock plk(p->mu);
                    p->reactor = nr;
                }
                pthread_t th{};
                pthread_attr_t a;
                pthread_attr_init(&a);
                size_t sz = 128u << 10;
                long pmin = sysconf(_SC_THREAD_STACK_MIN);
                if (pmin > 0 && sz < (size_t)pmin) sz = (size_t)pmin;
                pthread_attr_setstacksize(&a, sz);
                pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
                sigset_t all, prev;
                sigfillset(&all);
                sigdelset(&all, SIGSEGV);
                sigdelset(&all, SIGBUS);
                sigdelset(&all, SIGFPE);
                sigdelset(&all, SIGILL);
                sigdelset(&all, SIGABRT);
                pthread_sigmask(SIG_SETMASK, &all, &prev);
                ok = (pthread_create(&th, &a, async_rpc_reactor_main, nr) == 0);
                pthread_sigmask(SIG_SETMASK, &prev, nullptr);
                pthread_attr_destroy(&a);
                if (!ok) {
                    tt::SysvScopedLock plk(p->mu);
                    p->reactor = nullptr;
                }
            }
            if (!ok) {
                if (nr->wake_efd >= 0) close(nr->wake_efd);
                if (nr->epfd >= 0) close(nr->epfd);
                delete nr;
                return false;
            }
            r = nr;
            g_async_reactor.store(r, std::memory_order_release);
        }
    }
    *r_out = r;
    *p_out = p;
    return true;
}

bool async_notify_reserve_inflight(AsyncNotifyPool *p, AsyncCall *ac)
{
    bool need_spawn = false;
    {
        tt::NoStop ns;
        tt::SysvScopedLock lk(p->mu);
        p->in_flight++;
        ac->in_flight_counted = true;
        need_spawn = (p->total == 0);
    }
    if (!need_spawn) return true;
    if (async_notify_spawn_worker(p)) return true;
    {
        tt::NoStop ns;
        if (ac->in_flight_counted) {
            ac->in_flight_counted = false;
            async_notify_drop_inflight(p);
        }
    }
    return false;
}

/* ---- Extended Error Info ---- */
struct RPC_ERROR_ENUM_HANDLE_ {
    ULONG Signature;
    void *CurrentPos;
    void *Head;
};
struct RPC_EE_INFO_PARAM_ {
    int ParameterType;
    union {
        char *AnsiString;
        WCHAR *UnicodeString;
        LONG LVal;
        SHORT SVal;
        alignas(8) ULONGLONG PVal;
        struct { void *Buffer; SHORT Size; } BVal;
    } u;
};
struct RPC_EXTENDED_ERROR_INFO_ {
    ULONG Version;
    WCHAR *ComputerName;
    ULONG ProcessID;
    union {
        struct { WORD y, m, dow, d, h, min, s, ms; } SystemTime;
        struct { DWORD lo, hi; } FileTime;
    } u;
    ULONG GeneratingComponent;
    ULONG Status;
    USHORT DetectionLocation;
    USHORT Flags;
    int NumberOfParameters;
    RPC_EE_INFO_PARAM_ Parameters[4];
};
static_assert(sizeof(RPC_EE_INFO_PARAM_) == (TT_64 ? 24 : 16) &&
              offsetof(RPC_EXTENDED_ERROR_INFO_, Parameters) == (TT_64 ? 56 : 48) &&
              sizeof(RPC_EXTENDED_ERROR_INFO_) == (TT_64 ? 152 : 112),
              "RPC_EXTENDED_ERROR_INFO ABI");
struct EeRecord {
    ULONG process_id;
    ULONG component;
    ULONG status;
    USHORT location;
    USHORT flags;
    std::string computer;
};
struct EeChain {
    uint32_t magic;
    size_t idx;
    std::vector<EeRecord> recs;
};
constexpr uint32_t EE_MAGIC = 0x45455052u; /* 'RPEE' */
thread_local std::vector<EeRecord> t_ee_records;

/* ---- Server auth / object types / mgmt state ---- */
pthread_mutex_t g_rpc_ext_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<GUID, GUID, tt::GuidHash> g_obj_types;
struct ServerAuthEntry { std::string princ; void *get_key_fn; void *arg; };
std::unordered_map<ULONG, ServerAuthEntry> g_server_auth;
void *g_authz_fn = nullptr;
LONG g_cancel_timeout = -1; /* RPC_C_CANCEL_INFINITE_TIMEOUT */
bool g_dont_serialize_ctx = false;
std::unordered_map<void *, void *> g_async_bindings;
std::atomic<bool> g_async_bindings_used{false};
std::unordered_set<void *> g_live_ee;
void *g_rpc_listen_hwnd = nullptr;

/* ---- DCE Tower binary helpers ---- */
struct TWR_ { ULONG tower_length; uint8_t tower_octet_string[1]; };
void put_le16(std::vector<uint8_t> &v, uint16_t x) { v.push_back((uint8_t)(x & 0xFF)); v.push_back((uint8_t)(x >> 8)); }
bool rd_le16(const uint8_t *&p, const uint8_t *end, uint16_t *out)
{
    if ((size_t)(end - p) < 2) return false;
    *out = (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
    p += 2;
    return true;
}

void push_uuid_floor(std::vector<uint8_t> &v, const RPC_SYNTAX_IDENTIFIER_ &id)
{
    /* LHS: 1 byte proto (0x0D) + 16 byte UUID + 2 byte major ver = 19 bytes */
    put_le16(v, 19);
    v.push_back(0x0D);
    const uint8_t *g = (const uint8_t *)&id.guid;
    v.insert(v.end(), g, g + 16);
    put_le16(v, id.ver.major);
    /* RHS: 2 byte minor ver */
    put_le16(v, 2);
    put_le16(v, id.ver.minor);
}
void push_simple_floor(std::vector<uint8_t> &v, uint8_t proto, const void *rhs, uint16_t rhs_len)
{
    put_le16(v, 1);
    v.push_back(proto);
    put_le16(v, rhs_len);
    const uint8_t *r = (const uint8_t *)rhs;
    if (rhs_len) v.insert(v.end(), r, r + rhs_len);
}

const char *rpc_status_fallback(ULONG st)
{
    switch (st) {
    case 0: return "The operation completed successfully.";
    case 5: return "Access is denied.";
    case 14: return "Not enough storage is available to complete this operation.";
    case 87: return "The parameter is incorrect.";
    case 997: return "Overlapped I/O operation is in progress.";
    case 1700: return "The string binding is invalid.";
    case 1701: return "The binding handle is not the correct type.";
    case 1702: return "The binding handle is invalid.";
    case 1703: return "The RPC protocol sequence is not supported.";
    case 1704: return "The RPC protocol sequence is invalid.";
    case 1705: return "The string universal unique identifier (UUID) is invalid.";
    case 1706: return "The endpoint format is invalid.";
    case 1707: return "The network address is invalid.";
    case 1708: return "No endpoint was found.";
    case 1715: return "The RPC server is not listening.";
    case 1717: return "The interface is unknown.";
    case 1718: return "There are no bindings.";
    case 1722: return "The RPC server is unavailable.";
    case 1725: return "There is not a remote procedure call active in this thread.";
    case 1726: return "The remote procedure call failed.";
    case 1753: return "There are no more endpoints available from the endpoint mapper.";
    case 1764: return "The requested operation is not supported.";
    case 1780: return "A null reference pointer was passed to the stub.";
    case 1783: return "The stub received bad data.";
    case 1818: return "The remote procedure call was cancelled.";
    case 1914: return "Invalid asynchronous remote procedure call handle.";
    default: return nullptr;
    }
}

} // namespace

/* ================================================================== DceErrorInqTextA/W */

static size_t dce_error_text_w(ULONG status, WCHAR buf[256])
{
    constexpr DWORD MAX_LEN = 256; /* DCE_C_ERROR_STRING_LEN */
    typedef DWORD (WINAPI *fmw_t)(DWORD, const void *, DWORD, DWORD, WCHAR *, DWORD, void *);
    DWORD n = api<fmw_t>("kernel32", "FormatMessageW")(0x1200 /* FROM_SYSTEM | IGNORE_INSERTS */, nullptr, status, 0, buf, MAX_LEN - 1, nullptr);
    if (n > 0) {
        size_t len = n < MAX_LEN ? (size_t)n : (size_t)(MAX_LEN - 1);
        buf[len] = 0;
        return len;
    }
    const char *fb = rpc_status_fallback(status);
    tt_utf8_to_utf16(fb ? fb : "Not an RPC error.\r\n", -1, buf, (int)MAX_LEN);
    buf[MAX_LEN - 1] = 0;
    size_t len = 0;
    while (len < MAX_LEN - 1 && buf[len]) len++;
    return len;
}

static WINAPI LONG tt_DceErrorInqTextW(ULONG status, WCHAR *out)
{
    if (!out) return RPC_S_INVALID_ARG;
    WCHAR buf[256] = {};
    size_t len = dce_error_text_w(status, buf);
    if (!tt_poke_copy(out, buf, (len + 1) * sizeof(WCHAR))) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}

static WINAPI LONG tt_DceErrorInqTextA(ULONG status, unsigned char *out)
{
    if (!out) return RPC_S_INVALID_ARG;
    WCHAR w[256] = {};
    dce_error_text_w(status, w);
    tt::U8 u(w);
    char buf[256] = {};
    int n = snprintf(buf, sizeof(buf), "%s", u.c_str() ? u.c_str() : "");
    size_t len = n > 0 ? ((size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1) : 0;
    buf[len] = '\0';
    if (!tt_poke_copy(out, buf, len + 1)) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}

/* ================================================================== RpcAsync* */

void tt_rpc_async_notify(void *as) { async_notify((RPC_ASYNC_STATE_ *)as); }

DWORD tt_rpc_async_dispatch(void *as_raw, const MIDL_STUB_DESC_ *desc, const uint8_t *types, const uint8_t *f, uint8_t *frame, bool varargs)
{
    async_drain_retired();
    RPC_ASYNC_STATE_ *as = (RPC_ASYNC_STATE_ *)as_raw;
    uint8_t oi_flags = 0;
    if (!as || !desc || !f || !tt_mem_writable(as, sizeof(*as)) || !tt_peek_u8(f + 1, &oi_flags)) return RPC_S_INVALID_ARG;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        if (g_async_calls.count(as)) return RPC_S_INVALID_ASYNC_HANDLE;
    }
    if (oi_flags & 4 /* OI_OBJECT */) {
        uint64_t r = tt_ndr_client_entry(desc, types, f, frame, varargs);
        if (!tt_poke(&as->Lock, (LONG)0) ||
            !tt_poke(&as->Reserved[0], (LONG_PTR)r) ||
            !tt_poke(&as->Reserved[1], (LONG_PTR)RPC_S_OK_LOCAL) ||
            !tt_poke(&as->Reserved[2], (LONG_PTR)sizeof(DWORD)) ||
            !tt_poke(&as->RuntimeInfo, (void *)as))
            return RPC_S_INVALID_ARG;
        async_notify(as);
        return 0;
    }
    auto *ac = new (std::nothrow) AsyncCall;
    if (!ac) return RPC_S_OUT_OF_MEMORY_;
    if (!tt_peek_copy(&ac->notif_type, &as->NotificationType, sizeof(ac->notif_type)) ||
        !tt_peek_copy(&ac->notif_u, &as->u, sizeof(ac->notif_u))) {
        delete ac;
        return RPC_S_INVALID_ARG;
    }
    AsyncRpcReactor *reactor = nullptr;
    AsyncNotifyPool *pool = nullptr;
    if (!async_rpc_sys_ensure(&reactor, &pool)) { delete ac; return RPC_S_OUT_OF_MEMORY_; }
    if (ac->notif_type == 2 /* RpcNotificationTypeApc */ && ac->notif_u.APC.NotificationRoutine) {
        extern bool tt_duplicate_handle_ref(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD, tt::Ref *);
        HANDLE h_proc = (HANDLE)(LONG_PTR)-1;
        HANDLE src = ac->notif_u.APC.hThread ? ac->notif_u.APC.hThread : (HANDLE)(LONG_PTR)-2;
        if (!tt_duplicate_handle_ref(h_proc, src, h_proc, &ac->apc_thread, 0x0010 /* THREAD_SET_CONTEXT */, FALSE, 0, &ac->apc_thread_obj)) {
            delete ac;
            return RPC_S_INVALID_ARG;
        }
    }
    DWORD st = ndr::tt_ndr_async_client_start(desc, types, f, frame, varargs, &ac->ndr_state, &ac->conn);
    if (st) { delete ac; return st; }
    ac->as = as;
    ac->reactor = reactor;
    ac->notify_pool = pool;
    tt::UnwindUndo dispatch_undo(ac, async_dispatch_unwind, /*at_end=*/true);
    if (!async_notify_reserve_inflight(pool, ac)) {
        {
            tt::NoStop ns;
            dispatch_undo.held(nullptr);
            dispatch_undo.end();
        }
        async_call_delete(ac);
        return RPC_S_OUT_OF_MEMORY_;
    }
    bool poke_ok = tt_poke(&as->Lock, (LONG)0) &&
                   tt_poke(&as->Event, 0) &&
                   tt_poke(&as->Reserved[0], (LONG_PTR)0) &&
                   tt_poke(&as->Reserved[1], ASYNC_ST_PENDING) &&
                   tt_poke(&as->Reserved[2], (LONG_PTR)sizeof(DWORD)) &&
                   tt_poke(&as->RuntimeInfo, (void *)ac);
    bool inserted = false;
    bool dup = false;
    bool oom = false;
    if (poke_ok) {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        if (g_async_calls.find(as) != g_async_calls.end()) {
            dup = true;
        } else if (!rpc_map_can_insert(g_async_calls, 64u)) {
            oom = true;
        } else {
            inserted = g_async_calls.emplace(as, ac).second;
            if (inserted) {
                tt::NoStop ns;
                ac->rx_prev = ac->rx_next = nullptr;
                {
                    tt::SysvScopedLock rl(reactor->mu);
                    if (reactor->add_tail) reactor->add_tail->rx_next = ac;
                    else reactor->add_head = ac;
                    reactor->add_tail = ac;
                }
                dispatch_undo.held(nullptr);
                dispatch_undo.end();
            }
        }
    }
    if (inserted) {
        async_reactor_wake(reactor);
        return 0;
    }
    if (!dup) {
        void *nul = nullptr;
        tt_poke(&as->RuntimeInfo, nul);
        tt_poke(&as->Reserved[1], (LONG_PTR)0);
    }
    {
        tt::NoStop ns;
        dispatch_undo.held(nullptr);
        dispatch_undo.end();
        if (ac->in_flight_counted) {
            ac->in_flight_counted = false;
            async_notify_drop_inflight(pool);
        }
    }
    async_call_delete(ac);
    return !poke_ok ? RPC_S_INVALID_ARG : (oom ? RPC_S_OUT_OF_MEMORY_ : RPC_S_INVALID_ASYNC_HANDLE);
}

static AsyncCall *async_find_ref(RPC_ASYNC_STATE_ *as)
{
    void *rt = nullptr;
    if (!as || !tt_peek_ptr(&as->RuntimeInfo, &rt) || !rt) return nullptr;
    tt::SysvScopedLock l(g_rpc_ext_lock);
    auto it = g_async_calls.find(as);
    if (it == g_async_calls.end() || it->second != rt) return nullptr;
    AsyncCall *ac = it->second;
    { tt::SysvScopedLock al(ac->lock); ac->refs++; }
    return ac;
}

static WINAPI TT_NOSP LONG tt_RpcAsyncInitializeHandle(RPC_ASYNC_STATE_ *as, unsigned int size)
{
    async_drain_retired();
    if (!as || size != sizeof(RPC_ASYNC_STATE_) || !tt_mem_writable(as, size)) return RPC_S_INVALID_ARG;
    /* the caller's own fields (UserInfo, Event, NotificationType, u) stay as they are */
    unsigned long sig = RPC_ASYNC_SIG, zero_ul = 0;
    void *null_p = nullptr;
    if (!tt_probe_poke_copy(&as->Size, &size, sizeof as->Size) ||
        !tt_probe_poke_copy(&as->Signature, &sig, sizeof as->Signature) ||
        !tt_probe_poke_copy(&as->Lock, &zero_ul, sizeof as->Lock) ||
        !tt_probe_poke_copy(&as->Flags, &zero_ul, sizeof as->Flags) ||
        !tt_probe_poke_copy(&as->StubInfo, &null_p, sizeof as->StubInfo) ||
        !tt_probe_poke_copy(&as->RuntimeInfo, &null_p, sizeof as->RuntimeInfo) ||
        !tt_poke_zero(as->Reserved, sizeof as->Reserved))
        return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcAsyncGetCallStatus(RPC_ASYNC_STATE_ *as)
{
    async_drain_retired();
    RPC_ASYNC_STATE_ snap{};
    if (!as || !tt_mem_readable(as, sizeof(RPC_ASYNC_STATE_)) || !tt_probe_peek_copy(&snap, as, sizeof snap))
        return RPC_S_INVALID_ASYNC_HANDLE;
    if (snap.Signature != RPC_ASYNC_SIG || !snap.RuntimeInfo) return RPC_S_INVALID_BINDING;   /* no call runs on it */
    if (AsyncCall *ac = async_find_ref(as)) {
        LONG st;
        {
            tt::SysvScopedLock l(ac->lock);
            st = ac->worker_done ? (LONG)(ac->wire_st ? ac->wire_st : ac->fault)
                 : ac->abort_cancel ? (LONG)(ac->cancel_code ? ac->cancel_code : RPC_S_CALL_CANCELLED_)
                 : (LONG)RPC_S_ASYNC_CALL_PENDING_;
        }
        async_call_unref(ac);
        return st;
    }
    return (LONG)snap.Reserved[1];
}
[[gnu::noinline]] static WINAPI TT_NOSP LONG rpc_async_complete_slow(RPC_ASYNC_STATE_ *as, void *reply)
{
    tt::UnwindUndo lookup_undo((void *)nullptr, async_one_ref_unwind, /*at_end=*/true);
    AsyncCall *ac = nullptr;
    {
        tt::NoStop ns;
        ac = async_find_ref(as);
        if (ac) lookup_undo.held(ac);
    }
    if (ac) {
        uint64_t self = tt_fiber_id();
        bool pending = false;
        {
            tt::SysvScopedLock l(ac->lock);
            if (!ac->worker_done) {
                if (!ac->abort_cancel) {
                    pending = true;
                } else {
                    while (!ac->worker_done && !tt_process_is_shutting_down() && !tt_process_only_exiter())
                        tt_cond_wait_look(&ac->cv, &ac->lock);
                    if (!ac->worker_done) pending = true;
                }
            }
            if (!pending) {
                while (ac->notifying && ac->notify_fid != self && !tt_process_is_shutting_down() && !tt_process_only_exiter())
                    tt_cond_wait_look(&ac->cv, &ac->lock);
            }
        }
        if (pending) {
            bool del = false;
            {
                tt::NoStop ns;
                lookup_undo.end();
                tt::SysvScopedLock l(ac->lock);
                del = (--ac->refs == 0);
            }
            if (del) async_call_delete(ac);
            async_drain_retired();
            return RPC_S_ASYNC_CALL_PENDING_;
        }
        tt::UnwindUndo map_undo((void *)nullptr, async_one_ref_unwind, /*at_end=*/true);
        bool claimed = false;
        {
            tt::SysvScopedLock l(g_rpc_ext_lock);
            auto it = g_async_calls.find(as);
            if (it != g_async_calls.end() && it->second == ac) { g_async_calls.erase(it); map_undo.held(ac); claimed = true; }
        }
        if (!claimed) {
            bool del = false;
            {
                tt::NoStop ns;
                lookup_undo.end();
                tt::SysvScopedLock l(ac->lock);
                del = (--ac->refs == 0);
            }
            if (del) async_call_delete(ac);
            async_drain_retired();
            return 1915;
        }
        uint8_t *rbuf = ac->reply_buf;
        uint32_t rlen = ac->reply_len;
        ac->reply_buf = nullptr;
        ac->reply_len = 0;
        void *ndr_st = ac->ndr_state;
        ac->ndr_state = nullptr;
        DWORD wst = ac->wire_st, flt = ac->fault;
        LONG st = (LONG)ndr::tt_ndr_async_client_finish(ndr_st, wst, flt, rbuf, rlen, reply);
        ULONG zero_sig = 0;
        void *null_rt = nullptr;
        bool ok_sig = tt_poke_copy((BYTE *)as + offsetof(RPC_ASYNC_STATE_, Signature), &zero_sig, sizeof zero_sig);
        bool ok_rt = tt_poke_copy((BYTE *)as + offsetof(RPC_ASYNC_STATE_, RuntimeInfo), &null_rt, sizeof null_rt);
        bool del = false;
        {
            tt::NoStop ns;
            map_undo.end();
            lookup_undo.end();
            {
                tt::SysvScopedLock l(ac->lock);
                ac->refs -= 2;
                del = (ac->refs == 0);
            }
        }
        if (del) async_call_delete(ac);
        async_drain_retired();
        if (!ok_sig || !ok_rt) return RPC_S_INVALID_ASYNC_HANDLE;
        return st;
    }
    LONG_PTR res[3] = {};
    if (!tt_peek_copy(res, &as->Reserved[0], sizeof(res)))
        return RPC_S_INVALID_ASYNC_HANDLE;
    LONG st = (LONG)res[1];
    if (st == (LONG)RPC_S_ASYNC_CALL_PENDING_) return RPC_S_ASYNC_CALL_PENDING_;
    if (reply) {
        size_t rsz = (res[2] == (LONG_PTR)sizeof(LONG_PTR)) ? sizeof(LONG_PTR) : sizeof(DWORD);
        if (!tt_mem_writable(reply, rsz)) return RPC_S_INVALID_ARG;
        if (rsz == sizeof(DWORD)) {
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(reply), static_cast<uint32_t>(res[0]))) return RPC_S_INVALID_ARG;
        } else {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(reply), reinterpret_cast<void *>(res[0]))) return RPC_S_INVALID_ARG;
        }
    }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&as->Signature), 0u)) return RPC_S_INVALID_ASYNC_HANDLE;
    return st;
}
static WINAPI TT_NOSP LONG tt_RpcAsyncCompleteCall(RPC_ASYNC_STATE_ *as, void *reply)
{
    async_drain_retired();
    ULONG sig = 0;
    void *rt_info = nullptr;
    if (!as || !tt_mem_writable(as, sizeof(RPC_ASYNC_STATE_)) ||
        !tt_peek_copy(&sig, &as->Signature, sizeof(sig)) || sig != RPC_ASYNC_SIG ||
        !tt_peek_copy(&rt_info, &as->RuntimeInfo, sizeof(rt_info)))
        return RPC_S_INVALID_ASYNC_HANDLE;
    if (!rt_info) return 1915;   /* RPC_S_INVALID_ASYNC_CALL: no call was made */
    return rpc_async_complete_slow(as, reply);
}
static void async_signal_cancel(AsyncCall *ac)
{
    if (!ac) return;
    __atomic_store_n(&ac->cancel_flag, 1u, __ATOMIC_RELEASE);
    if (AsyncRpcReactor *r = ac->reactor) {
        __atomic_add_fetch(&r->cancel_epoch, 1ull, __ATOMIC_ACQ_REL);
        async_reactor_wake(r);
    }
}
static WINAPI LONG tt_RpcAsyncAbortCall(RPC_ASYNC_STATE_ *as, ULONG code)
{
    async_drain_retired();
    ULONG sig = 0;
    if (!as || !tt_mem_writable(as, sizeof(RPC_ASYNC_STATE_)) ||
        !tt_peek_u32(&as->Signature, &sig) || sig != RPC_ASYNC_SIG)
        return RPC_S_INVALID_ASYNC_HANDLE;
    DWORD err = code ? code : RPC_S_CALL_FAILED;
    if (AsyncCall *ac = async_find_ref(as)) {
        bool do_cancel = false;
        {
            tt::SysvScopedLock l(ac->lock);
            if (!ac->worker_done && !ac->completing) {
                ac->cancelled = true;
                ac->abort_cancel = true;
                ac->cancel_code = err;
                do_cancel = true;
            }
        }
        if (do_cancel) async_signal_cancel(ac);
        async_call_unref(ac);
        return RPC_S_OK_LOCAL;
    }
    if (!tt_poke(&as->RuntimeInfo, (void *)as) || !tt_poke(&as->Reserved[1], (LONG_PTR)err))
        return RPC_S_INVALID_ASYNC_HANDLE;
    async_notify(as);
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcAsyncCancelCall(RPC_ASYNC_STATE_ *as, BOOL abort_call)
{
    async_drain_retired();
    RPC_ASYNC_STATE_ snap{};
    if (!as || !tt_mem_writable(as, sizeof(RPC_ASYNC_STATE_)) ||
        !tt_probe_peek_copy(&snap, as, sizeof snap) || snap.Signature != RPC_ASYNC_SIG)
        return RPC_S_INVALID_ASYNC_HANDLE;
    if (AsyncCall *ac = async_find_ref(as)) {
        bool do_cancel = false;
        {
            tt::SysvScopedLock l(ac->lock);
            if (!ac->worker_done && !ac->completing) {
                ac->cancelled = true;
                if (abort_call) {
                    ac->abort_cancel = true;
                    ac->cancel_code = RPC_S_CALL_CANCELLED_;
                    do_cancel = true;
                }
            }
        }
        if (do_cancel) async_signal_cancel(ac);
        async_call_unref(ac);
        return RPC_S_OK_LOCAL;
    }
    if (!snap.RuntimeInfo) return 1915;   /* RPC_S_INVALID_ASYNC_CALL */
    if (snap.Reserved[1] == ASYNC_ST_PENDING) {
        if (!tt_poke(&as->Reserved[1], (LONG_PTR)RPC_S_CALL_CANCELLED_))
            return RPC_S_INVALID_ASYNC_HANDLE;
        if (abort_call) async_notify(as);
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI TT_NOSP LONG tt_RpcInitializeAsyncHandle(RPC_ASYNC_STATE_ *as, unsigned int size) { return tt_RpcAsyncInitializeHandle(as, size); }
static WINAPI LONG tt_RpcGetAsyncCallStatus(RPC_ASYNC_STATE_ *as) { return tt_RpcAsyncGetCallStatus(as); }
static WINAPI TT_NOSP LONG tt_RpcCompleteAsyncCall(RPC_ASYNC_STATE_ *as, void *reply) { return tt_RpcAsyncCompleteCall(as, reply); }
static WINAPI LONG tt_RpcAbortAsyncCall(RPC_ASYNC_STATE_ *as, ULONG code) { return tt_RpcAsyncAbortCall(as, code); }
static WINAPI LONG tt_RpcCancelAsyncCall(RPC_ASYNC_STATE_ *as, BOOL abort_call) { return tt_RpcAsyncCancelCall(as, abort_call); }

/* ================================================================== Binding Auth & Client/Server */

static WINAPI LONG tt_RpcBindingInqAuthClientExW(void *h, void **privs, WCHAR **princ, ULONG *level, ULONG *svc, ULONG *authz, ULONG flags)
{
    (void)flags;
    return api<LONG (WINAPI *)(void *, void **, WCHAR **, ULONG *, ULONG *, ULONG *)>("rpcrt4", "RpcBindingInqAuthClientW")(h, privs, princ, level, svc, authz);
}
static WINAPI LONG tt_RpcBindingInqAuthClientExA(void *h, void **privs, char **princ, ULONG *level, ULONG *svc, ULONG *authz, ULONG flags)
{
    (void)flags;
    return api<LONG (WINAPI *)(void *, void **, char **, ULONG *, ULONG *, ULONG *)>("rpcrt4", "RpcBindingInqAuthClientA")(h, privs, princ, level, svc, authz);
}

struct RPC_SECURITY_QOS_ { ULONG Version, Capabilities, IdentityTracking, ImpersonationType; };

static WINAPI LONG tt_RpcBindingInqAuthInfoExA(void *h, char **princ, ULONG *level, ULONG *svc, void **ident, ULONG *authz, ULONG qos_ver, RPC_SECURITY_QOS_ *qos)
{
    if ((princ && !tt_mem_writable(princ, sizeof(*princ))) ||
        (level && !tt_mem_writable(level, sizeof(*level))) ||
        (svc && !tt_mem_writable(svc, sizeof(*svc))) ||
        (ident && !tt_mem_writable(ident, sizeof(*ident))) ||
        (authz && !tt_mem_writable(authz, sizeof(*authz))) ||
        (qos && !tt_mem_writable(qos, sizeof(*qos))))
        return RPC_S_INVALID_ARG;
    tt_rpc_auth_snapshot s = {};
    LONG st = tt_rpc_binding_inq_auth(h, &s);
    if (st) return st;
    if (qos && (qos_ver < 1 || qos_ver > 5)) return RPC_S_INVALID_ARG;
    char *pdup = nullptr;
    if (princ) {
        tt::UA a(s.princ);
        pdup = a ? rpc_dup_a(a.c_str()) : nullptr;
        if (!pdup) return RPC_S_OUT_OF_MEMORY_;
    }
    if (level && !tt_poke(level, s.level)) { if (pdup) tt_heap_free(pdup); return RPC_S_INVALID_ARG; }
    if (svc && !tt_poke(svc, s.svc)) { if (pdup) tt_heap_free(pdup); return RPC_S_INVALID_ARG; }
    if (ident && !tt_poke(ident, s.identity)) { if (pdup) tt_heap_free(pdup); return RPC_S_INVALID_ARG; }
    if (authz && !tt_poke(authz, s.authz)) { if (pdup) tt_heap_free(pdup); return RPC_S_INVALID_ARG; }
    if (qos) {
        RPC_SECURITY_QOS_ q{};
        q.Version = s.qos_ver ? s.qos_ver : 1;
        q.Capabilities = s.qos_caps;
        q.IdentityTracking = s.qos_tracking;
        q.ImpersonationType = s.qos_impersonation;
        if (!tt_poke_copy(qos, &q, sizeof(q))) { if (pdup) tt_heap_free(pdup); return RPC_S_INVALID_ARG; }
    }
    if (princ && !tt_poke(princ, pdup)) { tt_heap_free(pdup); return RPC_S_INVALID_ARG; }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcBindingInqAuthInfoExW(void *h, WCHAR **princ, ULONG *level, ULONG *svc, void **ident, ULONG *authz, ULONG qos_ver, RPC_SECURITY_QOS_ *qos)
{
    if ((princ && !tt_mem_writable(princ, sizeof(*princ))) ||
        (level && !tt_mem_writable(level, sizeof(*level))) ||
        (svc && !tt_mem_writable(svc, sizeof(*svc))) ||
        (ident && !tt_mem_writable(ident, sizeof(*ident))) ||
        (authz && !tt_mem_writable(authz, sizeof(*authz))) ||
        (qos && !tt_mem_writable(qos, sizeof(*qos))))
        return RPC_S_INVALID_ARG;
    tt_rpc_auth_snapshot s = {};
    LONG st = tt_rpc_binding_inq_auth(h, &s);
    if (st) return st;
    if (qos && (qos_ver < 1 || qos_ver > 5)) return RPC_S_INVALID_ARG;
    WCHAR *pdup = nullptr;
    if (princ) {
        pdup = rpc_dup_w(s.princ);
        if (!pdup) return RPC_S_OUT_OF_MEMORY_;
    }
    if (level && !tt_poke(level, s.level)) { if (pdup) tt_heap_free(pdup); return RPC_S_INVALID_ARG; }
    if (svc && !tt_poke(svc, s.svc)) { if (pdup) tt_heap_free(pdup); return RPC_S_INVALID_ARG; }
    if (ident && !tt_poke(ident, s.identity)) { if (pdup) tt_heap_free(pdup); return RPC_S_INVALID_ARG; }
    if (authz && !tt_poke(authz, s.authz)) { if (pdup) tt_heap_free(pdup); return RPC_S_INVALID_ARG; }
    if (qos) {
        RPC_SECURITY_QOS_ q{};
        q.Version = s.qos_ver ? s.qos_ver : 1;
        q.Capabilities = s.qos_caps;
        q.IdentityTracking = s.qos_tracking;
        q.ImpersonationType = s.qos_impersonation;
        if (!tt_poke_copy(qos, &q, sizeof(q))) { if (pdup) tt_heap_free(pdup); return RPC_S_INVALID_ARG; }
    }
    if (princ && !tt_poke(princ, pdup)) { tt_heap_free(pdup); return RPC_S_INVALID_ARG; }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcBindingInqAuthInfoA(void *h, char **princ, ULONG *level, ULONG *svc, void **ident, ULONG *authz)
{
    return tt_RpcBindingInqAuthInfoExA(h, princ, level, svc, ident, authz, 0, nullptr);
}
static WINAPI LONG tt_RpcBindingInqAuthInfoW(void *h, WCHAR **princ, ULONG *level, ULONG *svc, void **ident, ULONG *authz)
{
    return tt_RpcBindingInqAuthInfoExW(h, princ, level, svc, ident, authz, 0, nullptr);
}
static WINAPI LONG tt_RpcBindingServerFromClient(void *client, void **server)
{
    return tt_rpc_binding_server_from_client(client, server);
}

/* ================================================================== Thread Cancellation */

static std::unordered_set<uint64_t> g_cancelled_serials;
static std::atomic<uint32_t> g_cancelled_serials_count{ 0 };

extern "C" {
void tt_rpcrt4_thread_exit(uint64_t serial)
{
    if (!serial || g_cancelled_serials_count.load(std::memory_order_acquire) == 0) return;
    tt::SysvScopedLock l(g_rpc_ext_lock);
    if (g_cancelled_serials.erase(serial))
        g_cancelled_serials_count.fetch_sub(1, std::memory_order_release);
}
void tt_rpcrt4_ext_binding_freed(void *binding)
{
    if (!binding || !g_async_bindings_used.load(std::memory_order_acquire)) return;
    tt::SysvScopedLock l(g_rpc_ext_lock);
    g_async_bindings.erase(binding);
}
}

static WINAPI LONG tt_RpcCancelThreadEx(void *thread_handle, LONG timeout)
{
    (void)timeout;
    uint64_t serial = 0;
    if (thread_handle == (void *)(intptr_t)-2) {
        serial = tt_issuer();
    } else if (thread_handle) {
        tt::Ref o = tt::handle((HANDLE)thread_handle, TT_OBJ_THREAD);
        if (o && o->u.thread.t) serial = o->u.thread.t->serial;
    }
    if (!serial) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return ERROR_ACCESS_DENIED;
    }
    tt::SysvScopedLock l(g_rpc_ext_lock);
    if (g_cancelled_serials.find(serial) == g_cancelled_serials.end()) {
        if (!rpc_map_can_insert(g_cancelled_serials, 64u)) return RPC_S_OUT_OF_MEMORY_;
        if (g_cancelled_serials.insert(serial).second)
            g_cancelled_serials_count.fetch_add(1, std::memory_order_release);
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcCancelThread(void *thread_handle)
{
    return tt_RpcCancelThreadEx(thread_handle, 0);
}

/* ================================================================== Extended Error Info */

static LONG ee_publish_handle(EeChain *c, RPC_ERROR_ENUM_HANDLE_ *h)
{
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        if (!rpc_map_can_insert(g_live_ee, 64u)) {
            delete c;
            return RPC_S_OUT_OF_MEMORY_;
        }
        g_live_ee.insert(c);
    }
    RPC_ERROR_ENUM_HANDLE_ out = { EE_MAGIC, c, c };
    if (!tt_poke_copy(h, &out, sizeof(out))) {
        bool owned = false;
        {
            tt::SysvScopedLock l(g_rpc_ext_lock);
            if (g_live_ee.erase(c)) {
                c->magic = 0;
                owned = true;
            }
        }
        if (owned) delete c;
        return RPC_S_INVALID_ARG;
    }
    return RPC_S_OK_LOCAL;
}

static WINAPI LONG tt_RpcErrorStartEnumeration(RPC_ERROR_ENUM_HANDLE_ *h)
{
    if (t_ee_records.empty()) {
        if (h) { RPC_ERROR_ENUM_HANDLE_ z{}; (void)tt_probe_poke_copy(h, &z, sizeof z); }
        return RPC_S_ENTRY_NOT_FOUND_;
    }
    if (!h || !tt_mem_writable(h, sizeof *h)) return RPC_S_INVALID_ARG;
    EeChain *c = new (std::nothrow) EeChain{ EE_MAGIC, 0, t_ee_records };
    if (!c) return (LONG)RPC_S_OUT_OF_MEMORY_;
    return ee_publish_handle(c, h);
}
static WINAPI LONG tt_RpcErrorGetNextRecord(RPC_ERROR_ENUM_HANDLE_ *h, BOOL copy_strings, RPC_EXTENDED_ERROR_INFO_ *info)
{
    ULONG ver = 0;
    if (!h || !info || !tt_mem_readable(h, sizeof(*h)) || !tt_mem_writable(info, sizeof(*info)) ||
        !tt_probe_peek_copy(&ver, &info->Version, sizeof(ver)) || ver != 1)
        return RPC_S_INVALID_ARG;
    RPC_ERROR_ENUM_HANDLE_ snap{};
    if (!tt_peek_copy(&snap, h, sizeof(snap)) || snap.Signature != EE_MAGIC || !snap.Head)
        return RPC_S_INVALID_ARG;
    EeRecord r{};
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        EeChain *c = (EeChain *)snap.Head;
        if (g_live_ee.find(c) == g_live_ee.end() || c->magic != EE_MAGIC)
            return RPC_S_INVALID_ARG;
        if (c->idx >= c->recs.size()) return RPC_S_NO_MORE_ENTRIES_;
        r = c->recs[c->idx++];
    }
    RPC_EXTENDED_ERROR_INFO_ out{};
    out.Version = 1;
    out.ProcessID = r.process_id;
    out.GeneratingComponent = r.component;
    out.Status = r.status;
    out.DetectionLocation = r.location;
    out.Flags = r.flags;
    WCHAR *comp = nullptr;
    if (copy_strings && !r.computer.empty()) {
        comp = rpc_dup_w(r.computer);
        if (!comp) return RPC_S_OUT_OF_MEMORY_;
        out.ComputerName = comp;
    }
    if (!tt_probe_poke_copy(info, &out, sizeof out)) {
        if (comp) tt_heap_free(comp);
        return RPC_S_INVALID_ARG;
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcErrorEndEnumeration(RPC_ERROR_ENUM_HANDLE_ *h)
{
    if (!h || !tt_mem_writable(h, sizeof *h)) return RPC_S_INVALID_ARG;
    RPC_ERROR_ENUM_HANDLE_ snap{};
    if (!tt_peek_copy(&snap, h, sizeof(snap))) return RPC_S_INVALID_ARG;
    EeChain *c = nullptr;
    if (snap.Head && snap.Signature == EE_MAGIC) {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        auto it = g_live_ee.find(snap.Head);
        if (it != g_live_ee.end()) {
            g_live_ee.erase(it);
            c = (EeChain *)snap.Head;
            c->magic = 0;
        }
    }
    if (!c) return RPC_S_INVALID_ARG;
    delete c;
    RPC_ERROR_ENUM_HANDLE_ zero{};
    (void)tt_probe_poke_copy(h, &zero, sizeof zero);
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcErrorSaveErrorInfo(RPC_ERROR_ENUM_HANDLE_ *h, void **blob, SIZE_T *blob_size)
{
    void *nul = nullptr;
    SIZE_T zsz = 0;
    if (!h || !blob || !blob_size || !tt_mem_readable(h, sizeof *h) ||
        !tt_probe_poke_copy(blob, &nul, sizeof nul) ||
        !tt_probe_poke_copy(blob_size, &zsz, sizeof zsz))
        return RPC_S_INVALID_ARG;
    RPC_ERROR_ENUM_HANDLE_ snap{};
    if (!tt_peek_copy(&snap, h, sizeof(snap)) || snap.Signature != EE_MAGIC || !snap.Head)
        return RPC_S_INVALID_ARG;
    std::vector<uint8_t> buf;
    auto push_u32 = [&](uint32_t v) { const uint8_t *p = (const uint8_t *)&v; buf.insert(buf.end(), p, p + 4); };
    auto push_u16 = [&](uint16_t v) { const uint8_t *p = (const uint8_t *)&v; buf.insert(buf.end(), p, p + 2); };
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        EeChain *c = (EeChain *)snap.Head;
        if (g_live_ee.find(c) == g_live_ee.end() || c->magic != EE_MAGIC)
            return RPC_S_INVALID_ARG;
        size_t total = 8u;
        for (const EeRecord &r : c->recs) {
            if (!tt::checked_add(total, (size_t)20u, &total) ||
                !tt::checked_add(total, r.computer.size(), &total))
                return (LONG)RPC_S_OUT_OF_MEMORY_;
        }
        if (!tt::try_vec_grow(buf, total)) return (LONG)RPC_S_OUT_OF_MEMORY_;
        push_u32(EE_MAGIC);
        push_u32((uint32_t)c->recs.size());
        for (const EeRecord &r : c->recs) {
            push_u32(r.process_id);
            push_u32(r.component);
            push_u32(r.status);
            push_u16(r.location);
            push_u16(r.flags);
            uint32_t clen = (uint32_t)r.computer.size();
            push_u32(clen);
            if (clen) buf.insert(buf.end(), r.computer.begin(), r.computer.end());
        }
    }
    void *out = tt_heap_alloc(buf.size(), false);
    if (!out) return RPC_S_OUT_OF_MEMORY_;
    memcpy(out, buf.data(), buf.size());
    SIZE_T out_sz = buf.size();
    if (!tt_probe_poke_copy(blob_size, &out_sz, sizeof out_sz) ||
        !tt_probe_poke_copy(blob, &out, sizeof out)) {
        (void)tt_probe_poke_copy(blob_size, &zsz, sizeof zsz);
        tt_heap_free(out);
        return RPC_S_INVALID_ARG;
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcErrorLoadErrorInfo(void *blob, SIZE_T blob_size, RPC_ERROR_ENUM_HANDLE_ *h)
{
    if (!blob || blob_size < 8 || !h ||
        !tt_mem_readable(blob, blob_size) || !tt_mem_writable(h, sizeof(*h)))
        return RPC_S_INVALID_ARG;
    std::unique_ptr<uint8_t[]> copy(new (std::nothrow) uint8_t[blob_size]);
    if (!copy) return (LONG)RPC_S_OUT_OF_MEMORY_;
    if (!tt_peek_copy(copy.get(), blob, blob_size)) return RPC_S_INVALID_ARG;
    const uint8_t *p = copy.get(), *end = p + blob_size;
    auto rd_u32 = [&](uint32_t *v) -> bool {
        if ((size_t)(end - p) < 4) return false;
        memcpy(v, p, 4); p += 4; return true;
    };
    auto rd_u16 = [&](uint16_t *v) -> bool {
        if ((size_t)(end - p) < 2) return false;
        memcpy(v, p, 2); p += 2; return true;
    };
    uint32_t magic = 0, count = 0;
    if (!rd_u32(&magic) || magic != EE_MAGIC || !rd_u32(&count) || (size_t)count > (size_t)(end - p) / 20u)
        return RPC_S_INVALID_ARG;
    EeChain *c = new (std::nothrow) EeChain{ EE_MAGIC, 0, {} };
    if (!c) return (LONG)RPC_S_OUT_OF_MEMORY_;
    for (uint32_t i = 0; i < count; i++) {
        EeRecord r{};
        uint32_t clen = 0;
        if (!rd_u32(&r.process_id) || !rd_u32(&r.component) || !rd_u32(&r.status) ||
            !rd_u16(&r.location) || !rd_u16(&r.flags) || !rd_u32(&clen) || clen > (size_t)(end - p)) {
            delete c;
            return RPC_S_INVALID_ARG;
        }
        if (clen) r.computer.assign((const char *)p, clen);
        p += clen;
        c->recs.push_back(std::move(r));
    }
    return ee_publish_handle(c, h);
}

/* ================================================================== Management / Network / Server */

struct RPC_IF_ID_ { GUID Uuid; USHORT VersMajor, VersMinor; };
struct RPC_STATS_VECTOR_ { ULONG Count; ULONG Stats[4]; };
struct RPC_PROTSEQ_VECTORA_ { ULONG Count; unsigned char *Protseq[3]; };
struct RPC_PROTSEQ_VECTORW_ { ULONG Count; WCHAR *Protseq[3]; };

static WINAPI TT_NOSP LONG tt_RpcIfInqId(const RPC_INTERFACE_ *if_handle, RPC_IF_ID_ *if_id)
{
    if (!if_handle || !if_id ||
        !tt_mem_readable(if_handle, sizeof(*if_handle)) ||
        !tt_mem_writable(if_id, sizeof(*if_id)))
        return RPC_S_INVALID_ARG;
    RPC_INTERFACE_ snap{};
    if (!tt_peek_copy(&snap, if_handle, sizeof(snap))) return RPC_S_INVALID_ARG;
    RPC_IF_ID_ out{};
    out.Uuid = snap.InterfaceId.guid;
    out.VersMajor = snap.InterfaceId.ver.major;
    out.VersMinor = snap.InterfaceId.ver.minor;
    return tt_poke_copy(if_id, &out, sizeof(out)) ? RPC_S_OK_LOCAL : RPC_S_INVALID_ARG;
}

struct EpInqCtx { uint32_t magic; ULONG inquiry_type; ULONG vers_option; GUID obj; RPC_IF_ID_ ifid; bool has_ifid; };
static std::vector<EpInqCtx *> g_ep_inq_ctxs;
static bool ep_inq_valid(void *ctx)
{
    if (!ctx) return false;
    tt::ScopedLock l(g_rpc_ext_lock);
    for (EpInqCtx *p : g_ep_inq_ctxs) if (p == ctx) return true;
    return false;
}
static WINAPI LONG tt_RpcMgmtEpEltInqBegin(void *ep_binding, ULONG inquiry_type, const RPC_IF_ID_ *if_id, ULONG vers_opt, const GUID *obj_uuid, void **ctx_out)
{
    void *nul = nullptr;
    if (!ctx_out || !tt_probe_poke_copy(ctx_out, &nul, sizeof nul)) return RPC_S_INVALID_ARG;
    if (ep_binding && tt_rpc_server_is_valid_binding(ep_binding) != 0) return RPC_S_INVALID_BINDING;
    if (inquiry_type > 3) return RPC_S_INVALID_ARG;
    GUID obj_snap{};
    if (obj_uuid && !tt_probe_peek_copy(&obj_snap, obj_uuid, sizeof obj_snap)) return RPC_S_INVALID_ARG;
    RPC_IF_ID_ if_snap{};
    if (if_id && !tt_probe_peek_copy(&if_snap, if_id, sizeof if_snap)) return RPC_S_INVALID_ARG;
    EpInqCtx *c = new (std::nothrow) EpInqCtx{};
    if (!c) return (LONG)RPC_S_OUT_OF_MEMORY_;
    c->magic = 0x51495045u;
    c->inquiry_type = inquiry_type;
    c->vers_option = vers_opt;
    if (obj_uuid) c->obj = obj_snap;
    if (if_id) { c->ifid = if_snap; c->has_ifid = true; }
    bool oom = false;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        if (!tt::try_vec_grow(g_ep_inq_ctxs, g_ep_inq_ctxs.size() + 1u))
            oom = true;
        else
            g_ep_inq_ctxs.push_back(c);
    }
    if (oom) { delete c; return (LONG)RPC_S_OUT_OF_MEMORY_; }
    void *out_p = c;
    if (!tt_probe_poke_copy(ctx_out, &out_p, sizeof out_p)) {
        bool erased = false;
        {
            tt::SysvScopedLock l(g_rpc_ext_lock);
            for (auto it = g_ep_inq_ctxs.begin(); it != g_ep_inq_ctxs.end(); ++it) {
                if (*it == c) { g_ep_inq_ctxs.erase(it); erased = true; break; }
            }
        }
        if (erased) delete c;
        return RPC_S_INVALID_ARG;
    }
    return RPC_S_OK_LOCAL;
}

static WINAPI LONG tt_RpcMgmtInqIfIds(void *binding, void **vec_out)
{
    if (!vec_out || !tt_mem_writable(vec_out, sizeof(*vec_out))) return RPC_S_INVALID_ARG;
    if (binding && tt_rpc_server_is_valid_binding(binding) != 0) return RPC_S_INVALID_BINDING;
    return tt_rpc_server_inq_if_ids(vec_out);
}

static WINAPI LONG tt_RpcMgmtInqStats(void *binding, RPC_STATS_VECTOR_ **stats_out)
{
    if (!stats_out || !tt_mem_writable(stats_out, sizeof(*stats_out))) return RPC_S_INVALID_ARG;
    RPC_STATS_VECTOR_ *nul = nullptr;
    if (!tt_poke(stats_out, nul)) return RPC_S_INVALID_ARG;
    if (binding && tt_rpc_server_is_valid_binding(binding) != 0) return RPC_S_INVALID_BINDING;
    RPC_STATS_VECTOR_ *v = (RPC_STATS_VECTOR_ *)tt_heap_alloc(sizeof(RPC_STATS_VECTOR_), true);
    if (!v) return RPC_S_OUT_OF_MEMORY_;
    v->Count = 4; /* calls_in, calls_out, pkts_in, pkts_out */
    if (!tt_poke(stats_out, v)) { tt_heap_free(v); return RPC_S_INVALID_ARG; }
    return RPC_S_OK_LOCAL;
}
static WINAPI TT_NOSP LONG tt_RpcMgmtStatsVectorFree(RPC_STATS_VECTOR_ **stats)
{
    if (!stats || !tt_mem_writable(stats, sizeof(*stats))) return RPC_S_INVALID_ARG;
    RPC_STATS_VECTOR_ *v = nullptr;
    if (!tt_peek_copy(&v, stats, sizeof(v))) return RPC_S_INVALID_ARG;
    if (v) {
        RPC_STATS_VECTOR_ *nul = nullptr;
        if (!tt_poke(stats, nul)) return RPC_S_INVALID_ARG;
        tt_heap_free(v);
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcMgmtSetAuthorizationFn(void *fn)
{
    tt::ScopedLock l(g_rpc_ext_lock);
    g_authz_fn = fn;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcMgmtSetCancelTimeout(LONG timeout)
{
    if (timeout < -1) return RPC_S_INVALID_TIMEOUT_;
    tt::ScopedLock l(g_rpc_ext_lock);
    g_cancel_timeout = timeout;
    return RPC_S_OK_LOCAL;
}

static WINAPI LONG tt_RpcNetworkIsProtseqValidA(const char *ps)
{
    if (!ps) return RPC_S_INVALID_RPC_PROTSEQ;
    std::string s;
    bool oom = false;
    if (!tt_peek_guest_astr(ps, s, false, &oom))
        return oom ? RPC_S_OUT_OF_MEMORY_ : RPC_S_INVALID_RPC_PROTSEQ;
    if (s.empty()) return RPC_S_INVALID_RPC_PROTSEQ;
    std::string l = rpc_lower(s.c_str());
    /* Win11 26100 knows ncacn_http; ncadg_ip_udp (gone) and anything else is RPC_S_INVALID_RPC_PROTSEQ */
    if (l == "ncalrpc" || l == "ncacn_np" || l == "ncacn_ip_tcp" || l == "ncacn_http") return RPC_S_OK_LOCAL;
    return RPC_S_INVALID_RPC_PROTSEQ;
}
static WINAPI LONG tt_RpcNetworkIsProtseqValidW(const WCHAR *ps)
{
    /* Win11 26100 reads the string unchecked: NULL or unmapped faults */
    if (!ps) { ULONG_PTR info[2] = { 0, 0 }; tt_RaiseException(0xC0000005u, 0, 2, info); return RPC_S_INVALID_RPC_PROTSEQ; }
    for (;;) {
        {
            std::u16string ws;
            bool oom = false;
            if (tt_peek_guest_wstr(ps, ws, false, &oom)) {
                if (ws.empty()) return RPC_S_INVALID_RPC_PROTSEQ;
                return tt_RpcNetworkIsProtseqValidA(rpc_from_w(reinterpret_cast<const WCHAR *>(ws.c_str())).c_str());
            }
            if (oom) return RPC_S_OUT_OF_MEMORY_;
        }
        tt_raise_guest_fault(false);
    }
}
static WINAPI LONG tt_RpcNetworkInqProtseqsA(RPC_PROTSEQ_VECTORA_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return RPC_S_INVALID_ARG;
    RPC_PROTSEQ_VECTORA_ *nul = nullptr;
    if (!tt_poke(out, nul)) return RPC_S_INVALID_ARG;
    RPC_PROTSEQ_VECTORA_ *v = (RPC_PROTSEQ_VECTORA_ *)tt_heap_alloc(sizeof(RPC_PROTSEQ_VECTORA_), true);
    if (!v) return RPC_S_OUT_OF_MEMORY_;
    static const char *const names[] = { "ncacn_np", "ncalrpc", "ncacn_ip_tcp" };
    for (v->Count = 0; v->Count < 3; v->Count++)
        if (!(v->Protseq[v->Count] = (unsigned char *)rpc_dup_a(names[v->Count]))) {
            while (v->Count) tt_heap_free(v->Protseq[--v->Count]);
            tt_heap_free(v);
            return RPC_S_OUT_OF_MEMORY_;
        }
    if (!tt_poke(out, v)) {
        while (v->Count) tt_heap_free(v->Protseq[--v->Count]);
        tt_heap_free(v);
        return RPC_S_INVALID_ARG;
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcNetworkInqProtseqsW(RPC_PROTSEQ_VECTORW_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return RPC_S_INVALID_ARG;
    RPC_PROTSEQ_VECTORW_ *nul = nullptr;
    if (!tt_poke(out, nul)) return RPC_S_INVALID_ARG;
    RPC_PROTSEQ_VECTORW_ *v = (RPC_PROTSEQ_VECTORW_ *)tt_heap_alloc(sizeof(RPC_PROTSEQ_VECTORW_), true);
    if (!v) return RPC_S_OUT_OF_MEMORY_;
    static const char *const names[] = { "ncacn_np", "ncalrpc", "ncacn_ip_tcp" };
    for (v->Count = 0; v->Count < 3; v->Count++)
        if (!(v->Protseq[v->Count] = rpc_dup_w(names[v->Count]))) {
            while (v->Count) tt_heap_free(v->Protseq[--v->Count]);
            tt_heap_free(v);
            return RPC_S_OUT_OF_MEMORY_;
        }
    if (!tt_poke(out, v)) {
        while (v->Count) tt_heap_free(v->Protseq[--v->Count]);
        tt_heap_free(v);
        return RPC_S_INVALID_ARG;
    }
    return RPC_S_OK_LOCAL;
}
static LONG rpc_protseq_vector_free_impl(void **vec, size_t protseq_off)
{
    if (!vec || !tt_mem_writable(vec, sizeof(*vec))) return RPC_S_INVALID_ARG;
    void *v = nullptr;
    if (!tt_peek_ptr(vec, &v)) return RPC_S_INVALID_ARG;
    if (v) {
        ULONG cnt = 0;
        size_t pbytes = 0, total = 0;
        if (!tt_peek_u32(v, &cnt) ||
            !tt::checked_mul((size_t)cnt, sizeof(void *), &pbytes) ||
            !tt::checked_add(protseq_off, pbytes, &total) ||
            !tt_mem_readable(v, total))
            return RPC_S_INVALID_ARG;
        void *nul = nullptr;
        if (!tt_poke(vec, nul)) return RPC_S_INVALID_ARG;
        uint8_t *base = (uint8_t *)v + protseq_off;
        for (ULONG i = 0; i < cnt; i++) {
            void *p = nullptr;
            if (!tt_peek_ptr(base + (size_t)i * sizeof(void *), &p)) break;
            if (p) tt_heap_free(p);
        }
        tt_heap_free(v);
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcProtseqVectorFreeA(RPC_PROTSEQ_VECTORA_ **vec)
{
    static_assert(offsetof(RPC_PROTSEQ_VECTORA_, Count) == 0);
    return rpc_protseq_vector_free_impl((void **)vec, offsetof(RPC_PROTSEQ_VECTORA_, Protseq));
}
static WINAPI LONG tt_RpcProtseqVectorFreeW(RPC_PROTSEQ_VECTORW_ **vec)
{
    static_assert(offsetof(RPC_PROTSEQ_VECTORW_, Count) == 0);
    return rpc_protseq_vector_free_impl((void **)vec, offsetof(RPC_PROTSEQ_VECTORW_, Protseq));
}

static WINAPI LONG tt_RpcObjectSetType(const GUID *obj, const GUID *type)
{
    static const GUID nil_g = {};
    GUID o = nil_g;
    if (!tt_probe_read_guid(obj, &o)) return RPC_S_INVALID_OBJECT;
    if (o == nil_g) return RPC_S_INVALID_OBJECT;
    GUID t = nil_g;
    if (type && !tt_probe_read_guid(type, &t)) return RPC_S_INVALID_ARG;
    tt::SysvScopedLock l(g_rpc_ext_lock);
    if (t == nil_g) {
        g_obj_types.erase(o);
    } else {
        auto it = g_obj_types.find(o);
        if (it != g_obj_types.end()) {
            it->second = t;
        } else {
            if (!rpc_map_can_insert(g_obj_types, 64u)) return RPC_S_OUT_OF_MEMORY_;
            g_obj_types.emplace(o, t);
        }
    }
    return RPC_S_OK_LOCAL;
}

const WCHAR *tt_rpc_account_name(void);   /* src/rpc_rt.cpp */
static WINAPI LONG tt_RpcServerInqDefaultPrincNameA(ULONG authn_svc, char **princ)
{
    if (authn_svc != 9 && authn_svc != 10 && authn_svc != 16) return RPC_S_UNKNOWN_AUTHN_SERVICE;   /* negotiate, NTLM, Kerberos */
    if (!princ || !tt_mem_writable(princ, sizeof(void *))) return RPC_S_INVALID_ARG;
    tt::A8 a(tt_rpc_account_name());
    char *p = a ? rpc_dup_a(a.c_str()) : nullptr;
    if (!p) { tt_poke(princ, (char *)nullptr); return RPC_S_OUT_OF_MEMORY_; }
    if (!tt_poke(princ, p)) { tt_heap_free(p); return RPC_S_INVALID_ARG; }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcServerInqDefaultPrincNameW(ULONG authn_svc, WCHAR **princ)
{
    if (authn_svc != 9 && authn_svc != 10 && authn_svc != 16) return RPC_S_UNKNOWN_AUTHN_SERVICE;
    if (!princ || !tt_mem_writable(princ, sizeof(void *))) return RPC_S_INVALID_ARG;
    WCHAR *p = rpc_dup_w(rpc_from_w(tt_rpc_account_name()));
    if (!p) { tt_poke(princ, (WCHAR *)nullptr); return RPC_S_OUT_OF_MEMORY_; }
    if (!tt_poke(princ, p)) { tt_heap_free(p); return RPC_S_INVALID_ARG; }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcServerRegisterAuthInfoA(const char *princ, ULONG authn_svc, void *get_key_fn, void *arg)
{
    if (authn_svc != 9 && authn_svc != 10 && authn_svc != 14 && authn_svc != 16) return RPC_S_UNKNOWN_AUTHN_SERVICE;   /* those and Schannel */
    std::string ps;
    bool oom = false;
    if (princ && !tt_peek_guest_astr(princ, ps, false, &oom))
        return oom ? RPC_S_OUT_OF_MEMORY_ : RPC_S_INVALID_ARG;
    tt::SysvScopedLock l(g_rpc_ext_lock);
    auto it = g_server_auth.find(authn_svc);
    if (it != g_server_auth.end()) {
        it->second = { std::move(ps), get_key_fn, arg };
    } else {
        if (!rpc_map_can_insert(g_server_auth, 128u)) return RPC_S_OUT_OF_MEMORY_;
        g_server_auth.emplace(authn_svc, ServerAuthEntry{ std::move(ps), get_key_fn, arg });
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcServerRegisterAuthInfoW(const WCHAR *princ, ULONG authn_svc, void *get_key_fn, void *arg)
{
    if (authn_svc != 9 && authn_svc != 10 && authn_svc != 14 && authn_svc != 16) return RPC_S_UNKNOWN_AUTHN_SERVICE;
    std::u16string pw;
    bool oom = false;
    if (princ && !tt_peek_guest_wstr(princ, pw, false, &oom))
        return oom ? RPC_S_OUT_OF_MEMORY_ : RPC_S_INVALID_ARG;
    std::string p;
    if (princ && !tt_u16_to_utf8(pw, p)) return RPC_S_OUT_OF_MEMORY_;
    return tt_RpcServerRegisterAuthInfoA(princ ? p.c_str() : nullptr, authn_svc, get_key_fn, arg);
}
static WINAPI LONG tt_RpcServerUseProtseqEpExA(const char *ps, unsigned max_calls, const char *ep, void *sd, void *policy)
{
    unsigned plen = 0;
    if (policy && (!tt_mem_readable(policy, 12) || !tt_peek_u32(policy, &plen) || plen != 12u)) return 1734 /* RPC_S_INVALID_BOUND */;
    if (!ps) return RPC_S_INVALID_RPC_PROTSEQ;
    LONG st = api<LONG (WINAPI *)(const char *, unsigned, const char *, void *)>("rpcrt4", "RpcServerUseProtseqEpA")(ps, max_calls, ep, sd);
    if (st == 1703 /* RPC_S_PROTSEQ_NOT_SUPPORTED */) tt_set_last_error(0);
    return st;
}
static WINAPI LONG tt_RpcServerUseProtseqEpExW(const WCHAR *ps, unsigned max_calls, const WCHAR *ep, void *sd, void *policy)
{
    unsigned plen = 0;
    if (policy && (!tt_mem_readable(policy, 12) || !tt_peek_u32(policy, &plen) || plen != 12u)) return 1734 /* RPC_S_INVALID_BOUND */;
    if (!ps) return RPC_S_INVALID_RPC_PROTSEQ;
    LONG st = api<LONG (WINAPI *)(const WCHAR *, unsigned, const WCHAR *, void *)>("rpcrt4", "RpcServerUseProtseqEpW")(ps, max_calls, ep, sd);
    if (st == 1703 /* RPC_S_PROTSEQ_NOT_SUPPORTED */) tt_set_last_error(0);
    return st;
}
static WINAPI void tt_RpcSsDontSerializeContext(void)
{
    tt::SysvScopedLock l(g_rpc_ext_lock);
    g_dont_serialize_ctx = true;
    tt_rpc_set_dont_serialize_ctx();
}

/* ================================================================== TowerConstruct / TowerExplode */

static WINAPI LONG tt_TowerConstruct(const RPC_SYNTAX_IDENTIFIER_ *object, const RPC_SYNTAX_IDENTIFIER_ *syntax,
                                     const char *protseq, const char *endpoint, const char *address, TWR_ **tower_out)
{
    if (!tower_out || !tt_mem_writable(tower_out, sizeof(*tower_out)) || !protseq)
        return RPC_S_INVALID_ARG;
    std::string ps_raw;
    bool oom = false;
    if (!tt_peek_guest_astr(protseq, ps_raw, false, &oom))
        return oom ? RPC_S_OUT_OF_MEMORY_ : RPC_S_INVALID_ARG;
    TWR_ *nul = nullptr;
    if (!tt_poke(tower_out, nul)) return RPC_S_INVALID_ARG;
    static const RPC_SYNTAX_IDENTIFIER_ default_ndr = {
        { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, { 2, 0 }
    };
    static const RPC_SYNTAX_IDENTIFIER_ nil_id = {};
    RPC_SYNTAX_IDENTIFIER_ obj_id = nil_id;
    RPC_SYNTAX_IDENTIFIER_ syn_id = default_ndr;
    if (object && (!tt_mem_readable(object, sizeof(*object)) || !tt_peek_copy(&obj_id, object, sizeof(obj_id))))
        return RPC_S_INVALID_ARG;
    if (syntax && (!tt_mem_readable(syntax, sizeof(*syntax)) || !tt_peek_copy(&syn_id, syntax, sizeof(syn_id))))
        return RPC_S_INVALID_ARG;
    std::string ep_s, ad_s;
    if (endpoint) {
        tt_probe_str_status st = tt_peek_cstr_u8(endpoint, ep_s, 0x10000u, false);
        if (st == TT_PROBE_STR_TOO_LONG) return RPC_S_STRING_TOO_LONG;
        if (st == TT_PROBE_STR_OOM) return RPC_S_OUT_OF_MEMORY_;
        if (st != TT_PROBE_STR_OK) return RPC_S_INVALID_ARG;
    }
    if (address) {
        tt_probe_str_status st = tt_peek_cstr_u8(address, ad_s, 0x10000u, false);
        if (st == TT_PROBE_STR_TOO_LONG) return RPC_S_STRING_TOO_LONG;
        if (st == TT_PROBE_STR_OOM) return RPC_S_OUT_OF_MEMORY_;
        if (st != TT_PROBE_STR_OK) return RPC_S_INVALID_ARG;
    }
    std::string ps = rpc_lower(std::move(ps_raw));
    std::vector<uint8_t> data;
    uint16_t floors = 0;
    if (ps == "ncalrpc") floors = 4;
    else if (ps == "ncacn_np" || ps == "ncacn_ip_tcp" || ps == "ncadg_ip_udp") floors = 5;
    else return RPC_S_PROTSEQ_NOT_SUPPORTED;
    put_le16(data, floors);
    push_uuid_floor(data, obj_id);
    push_uuid_floor(data, syn_id);
    uint16_t zero16 = 0;
    if (ps == "ncalrpc") {
        push_simple_floor(data, 0x0C /* EPM_PROTOCOL_NCALRPC */, &zero16, 2);
        size_t eplen = ep_s.size() + 1;
        if (eplen > 0xFFFFu) return RPC_S_STRING_TOO_LONG;
        push_simple_floor(data, 0x10 /* EPM_PROTOCOL_LRPC */, ep_s.c_str(), (uint16_t)eplen);
    } else if (ps == "ncacn_np") {
        push_simple_floor(data, 0x0B /* EPM_PROTOCOL_NCACN */, &zero16, 2);
        size_t eplen = ep_s.size() + 1, adlen = ad_s.size() + 1;
        if (eplen > 0xFFFFu || adlen > 0xFFFFu) return RPC_S_STRING_TOO_LONG;
        push_simple_floor(data, 0x0F /* EPM_PROTOCOL_SMB */, ep_s.c_str(), (uint16_t)eplen);
        push_simple_floor(data, 0x11 /* EPM_PROTOCOL_NETBIOS */, ad_s.c_str(), (uint16_t)adlen);
    } else if (ps == "ncacn_ip_tcp" || ps == "ncadg_ip_udp") {
        bool tcp = (ps == "ncacn_ip_tcp");
        push_simple_floor(data, tcp ? 0x0B : 0x0A, &zero16, 2);
        uint16_t port = (uint16_t)(endpoint ? atoi(ep_s.c_str()) : 0);
        uint8_t pbe[2] = { (uint8_t)(port >> 8), (uint8_t)(port & 0xFF) };
        push_simple_floor(data, tcp ? 0x07 : 0x08, pbe, 2);
        struct in_addr ia{};
        if (!ad_s.empty()) inet_pton(AF_INET, ad_s.c_str(), &ia);
        push_simple_floor(data, 0x09 /* EPM_PROTOCOL_IP */, &ia.s_addr, 4);
    }
    TWR_ *twr = (TWR_ *)tt_heap_alloc(sizeof(ULONG) + data.size(), false);
    if (!twr) return RPC_S_OUT_OF_MEMORY_;
    twr->tower_length = (ULONG)data.size();
    memcpy(twr->tower_octet_string, data.data(), data.size());
    if (!tt_poke(tower_out, twr)) { tt_heap_free(twr); return RPC_S_INVALID_ARG; }
    return RPC_S_OK_LOCAL;
}

static WINAPI LONG tt_TowerExplode(const TWR_ *tower, RPC_SYNTAX_IDENTIFIER_ *object, RPC_SYNTAX_IDENTIFIER_ *syntax,
                                   char **protseq, char **endpoint, char **address)
{
    if ((object && !tt_mem_writable(object, sizeof(*object))) ||
        (syntax && !tt_mem_writable(syntax, sizeof(*syntax))) ||
        (protseq && !tt_mem_writable(protseq, sizeof(*protseq))) ||
        (endpoint && !tt_mem_writable(endpoint, sizeof(*endpoint))) ||
        (address && !tt_mem_writable(address, sizeof(*address))))
        return RPC_S_INVALID_ARG;
    char *nul = nullptr;
    if ((protseq && !tt_poke_copy(protseq, &nul, sizeof nul)) ||
        (endpoint && !tt_poke_copy(endpoint, &nul, sizeof nul)) ||
        (address && !tt_poke_copy(address, &nul, sizeof nul)))
        return RPC_S_INVALID_ARG;
    ULONG tlen = 0;
    if (!tower || !tt_mem_readable(tower, sizeof(ULONG)) ||
        !tt_peek_copy(&tlen, &tower->tower_length, sizeof tlen) ||
        tlen < 2 || !tt_mem_readable(tower->tower_octet_string, tlen))
        return RPC_S_INVALID_ARG;
    tt::Malloc<uint8_t> snap_buf(tt::can_alloc_hw(tlen) ? (uint8_t *)malloc(tlen) : nullptr);
    if (!snap_buf) return RPC_S_OUT_OF_MEMORY_;
    if (!tt_peek_copy(snap_buf, tower->tower_octet_string, tlen))
        return RPC_S_INVALID_ARG;
    const uint8_t *p = snap_buf, *end = p + tlen;
    uint16_t floors = 0;
    if (!rd_le16(p, end, &floors) || floors < 4 || floors > 64) return RPC_S_INVALID_ARG;
    struct Floor { uint8_t proto; const uint8_t *lhs; uint16_t lhs_len; const uint8_t *rhs; uint16_t rhs_len; };
    std::vector<Floor> fl;
    if (!tt::try_vec_grow(fl, floors)) return RPC_S_OUT_OF_MEMORY_;
    for (uint16_t i = 0; i < floors; i++) {
        uint16_t ll = 0, rl = 0;
        if (!rd_le16(p, end, &ll) || ll < 1 || (size_t)(end - p) < ll) return RPC_S_INVALID_ARG;
        const uint8_t *lp = p; p += ll;
        if (!rd_le16(p, end, &rl) || (size_t)(end - p) < rl) return RPC_S_INVALID_ARG;
        const uint8_t *rp = p; p += rl;
        fl.push_back({ lp[0], lp, ll, rp, rl });
    }
    auto decode_uuid = [](const Floor &f, RPC_SYNTAX_IDENTIFIER_ &out) -> bool {
        if (f.proto != 0x0D || f.lhs_len < 19 || f.rhs_len < 2) return false;
        memcpy(&out.guid, f.lhs + 1, 16);
        memcpy(&out.ver.major, f.lhs + 17, 2);
        memcpy(&out.ver.minor, f.rhs, 2);
        return true;
    };
    RPC_SYNTAX_IDENTIFIER_ obj_val{}, syn_val{};
    if (!decode_uuid(fl[0], obj_val) || !decode_uuid(fl[1], syn_val)) return RPC_S_INVALID_ARG;
    std::string ps, ep, ad;
    if (fl[2].proto == 0x0C && fl[3].proto == 0x10) {
        ps = "ncalrpc";
        size_t n = strnlen((const char *)fl[3].rhs, fl[3].rhs_len);
        ep.assign((const char *)fl[3].rhs, n);
    } else if (fl[2].proto == 0x0B && fl[3].proto == 0x0F && floors >= 5) {
        ps = "ncacn_np";
        ep.assign((const char *)fl[3].rhs, strnlen((const char *)fl[3].rhs, fl[3].rhs_len));
        ad.assign((const char *)fl[4].rhs, strnlen((const char *)fl[4].rhs, fl[4].rhs_len));
    } else if ((fl[3].proto == 0x07 || fl[3].proto == 0x08) && fl[3].rhs_len >= 2 && floors >= 5 && fl[4].proto == 0x09 && fl[4].rhs_len >= 4) {
        ps = (fl[3].proto == 0x07) ? "ncacn_ip_tcp" : "ncadg_ip_udp";
        uint16_t port = (uint16_t)(((uint16_t)fl[3].rhs[0] << 8) | fl[3].rhs[1]);
        char pb[16], ab[64] = {};
        snprintf(pb, sizeof pb, "%u", (unsigned)port);
        ep = pb;
        struct in_addr ia{};
        memcpy(&ia.s_addr, fl[4].rhs, 4);
        inet_ntop(AF_INET, &ia, ab, sizeof ab);
        ad = ab;
    } else {
        return RPC_S_PROTSEQ_NOT_SUPPORTED;
    }
    char *ops = protseq ? rpc_dup_a(ps) : nullptr;
    char *oep = endpoint ? rpc_dup_a(ep) : nullptr;
    char *oad = address ? rpc_dup_a(ad) : nullptr;
    if ((protseq && !ops) || (endpoint && !oep) || (address && !oad)) {
        if (ops) tt_heap_free(ops);
        if (oep) tt_heap_free(oep);
        if (oad) tt_heap_free(oad);
        return RPC_S_OUT_OF_MEMORY_;
    }
    bool wrote_ps = false, wrote_ep = false;
    if ((object && !tt_poke_copy(object, &obj_val, sizeof obj_val)) ||
        (syntax && !tt_poke_copy(syntax, &syn_val, sizeof syn_val)) ||
        (protseq && !(wrote_ps = tt_poke_copy(protseq, &ops, sizeof ops))) ||
        (endpoint && !(wrote_ep = tt_poke_copy(endpoint, &oep, sizeof oep))) ||
        (address && !tt_poke_copy(address, &oad, sizeof oad))) {
        if (wrote_ps) tt_poke_copy(protseq, &nul, sizeof nul);
        if (wrote_ep) tt_poke_copy(endpoint, &nul, sizeof nul);
        if (ops) tt_heap_free(ops);
        if (oep) tt_heap_free(oep);
        if (oad) tt_heap_free(oad);
        return RPC_S_INVALID_ARG;
    }
    return RPC_S_OK_LOCAL;
}

/* ================================================================== I_Rpc* & I_UuidCreate */

static WINAPI void *tt_I_RpcAllocate(unsigned int size) { return tt_heap_alloc(size ? size : 1, false); }
static WINAPI void tt_I_RpcFree(void *p) { if (p) tt_heap_free(p); }
static WINAPI LONG tt_I_RpcAsyncAbortCall(RPC_ASYNC_STATE_ *as, ULONG code) { return tt_RpcAsyncAbortCall(as, code); }
static WINAPI LONG tt_I_RpcAbortAsyncCall(RPC_ASYNC_STATE_ *as, ULONG code) { return tt_RpcAsyncAbortCall(as, code); }
static WINAPI LONG tt_I_RpcAsyncSetHandle(RPC_MESSAGE_ *msg, RPC_ASYNC_STATE_ *as)
{
    async_drain_retired();
    RPC_MESSAGE_ msnap{};
    ULONG sig = 0;
    if (!msg || !as || !tt_mem_writable(msg, sizeof(*msg)) ||
        !tt_probe_peek_copy(&msnap, msg, sizeof msnap) ||
        !tt_mem_readable(as, sizeof(RPC_ASYNC_STATE_)) ||
        !tt_peek_u32(&as->Signature, &sig))
        return RPC_S_INVALID_ARG;
    if (tt_rpc_server_is_valid_binding(msnap.Handle) != 0) return RPC_S_INVALID_BINDING;
    if (sig != RPC_ASYNC_SIG) return RPC_S_INVALID_ARG;
    ULONG nflags = msnap.RpcFlags | 0x00008000u; /* RPC_BUFFER_ASYNC */
    if (!tt_poke(&msg->ReservedForRuntime, (void *)as) || !tt_poke(&msg->RpcFlags, nflags))
        return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcBindingInqTransportType(void *binding, unsigned int *type)
{
    return tt_rpc_binding_transport_type(binding, type);
}
static WINAPI LONG tt_I_RpcBindingSetAsync(void *binding, void *blocking_fn)
{
    if (!binding || tt_rpc_server_is_valid_binding(binding) != 0) return RPC_S_INVALID_BINDING;
    tt::SysvScopedLock l(g_rpc_ext_lock);
    auto it = g_async_bindings.find(binding);
    if (it != g_async_bindings.end()) {
        it->second = blocking_fn;
    } else {
        if (!rpc_map_can_insert(g_async_bindings, 64u)) return RPC_S_OUT_OF_MEMORY_;
        g_async_bindings.emplace(binding, blocking_fn);
    }
    g_async_bindings_used.store(true, std::memory_order_release);
    return RPC_S_OK_LOCAL;
}
static WINAPI void *tt_I_RpcGetCurrentCallHandle(void) { return tt_rpc_current_call_handle(); }
/* Win32 RPC errors as NT statuses (sorted; every other error is STATUS_UNSUCCESSFUL) */
static constexpr struct { uint16_t win32; uint32_t nt; } RPC_NT[] = {
    {0, 0}, {1, 1}, {5, 0xC0000022}, {6, 0xC0030005}, {14, 0xC0000017}, {87, 0xC000000D}, {122, 0xC0000023}, {164, 0xC0000017},
    {998, 0xC0000005}, {1130, 0xC0000205}, {1323, 0xC000006A}, {1328, 0xC000006F}, {1330, 0xC0000071},
    {1331, 0xC0000072}, {1338, 0xC0000079}, {1700, 0xC0020001}, {1701, 0xC0020002}, {1702, 0xC0020003},
    {1703, 0xC0020004}, {1704, 0xC0020005}, {1705, 0xC0020006}, {1706, 0xC0020007}, {1707, 0xC0020008},
    {1708, 0xC0020009}, {1709, 0xC002000A}, {1710, 0xC002000B}, {1711, 0xC002000C}, {1712, 0xC002000D},
    {1713, 0xC002000E}, {1714, 0xC002000F}, {1715, 0xC0020010}, {1716, 0xC0020011}, {1717, 0xC0020012},
    {1718, 0xC0020013}, {1719, 0xC0020014}, {1720, 0xC0020015}, {1721, 0xC0020016}, {1722, 0xC0020017},
    {1723, 0xC0020018}, {1724, 0xC0020019}, {1725, 0xC002001A}, {1726, 0xC002001B}, {1727, 0xC002001C},
    {1728, 0xC002001D}, {1730, 0xC002001F}, {1732, 0xC0020021}, {1733, 0xC0020022}, {1734, 0xC0020023},
    {1735, 0xC0020024}, {1736, 0xC0020025}, {1737, 0xC0020026}, {1739, 0xC0020028}, {1740, 0xC0020029},
    {1741, 0xC002002A}, {1742, 0xC002002B}, {1743, 0xC002002C}, {1744, 0xC002002D}, {1745, 0xC002002E},
    {1746, 0xC002002F}, {1747, 0xC0020030}, {1748, 0xC0020031}, {1749, 0xC0020032}, {1750, 0xC0020033},
    {1751, 0xC0020034}, {1752, 0xC0020035}, {1753, 0xC0020036}, {1754, 0xC0020037}, {1755, 0xC0020038},
    {1756, 0xC0020039}, {1757, 0xC002003A}, {1758, 0xC002003B}, {1759, 0xC002003C}, {1760, 0xC002003D},
    {1761, 0xC002003E}, {1762, 0xC002003F}, {1763, 0xC0020040}, {1764, 0xC0020041}, {1765, 0xC0020042},
    {1766, 0xC0020043}, {1767, 0xC0020044}, {1768, 0xC0020045}, {1769, 0xC0020046}, {1770, 0xC0020047},
    {1771, 0xC0020048}, {1772, 0xC0030001}, {1773, 0xC0030002}, {1774, 0xC0030003}, {1775, 0xC0030004},
    {1777, 0xC0030006}, {1778, 0xC0030007}, {1779, 0xC0030008}, {1780, 0xC0030009}, {1781, 0xC003000A},
    {1782, 0xC003000B}, {1783, 0xC003000C}, {1791, 0xC0020049}, {1806, 0xC002004A}, {1818, 0xC0020050},
    {1898, 0xC002004B}, {1899, 0xC002004C}, {1900, 0xC002004D}, {1914, 0xC0020062}, {1915, 0xC0020063},
    {1907, 0xC0000224}, {1909, 0xC0000234},
    {1916, 0xC003005F}, {1917, 0xC0030060}, {1918, 0xC0030061},
};
static WINAPI LONG tt_I_RpcMapWin32Status(LONG status)
{
    for (const auto &e : RPC_NT) if (e.win32 == status) return (LONG)e.nt;
    if (((DWORD)status >> 30) == 3) return status;   /* already an NTSTATUS error: unchanged (Win11 26100: 0xFFFFFFFF) */
    return (LONG)0xC0000001;
}
static WINAPI TT_NOSP LONG tt_I_RpcNegotiateTransferSyntax(RPC_MESSAGE_ *msg)
{
    if (!msg || !tt_mem_writable(msg, sizeof(*msg))) return RPC_S_INVALID_ARG;
    static std::atomic<RPC_SYNTAX_IDENTIFIER_ *> g_ndr20{nullptr};
    RPC_SYNTAX_IDENTIFIER_ *p = g_ndr20.load(std::memory_order_acquire);
    if (!p) {
        auto *fresh = static_cast<RPC_SYNTAX_IDENTIFIER_ *>(tt_heap_alloc(sizeof(RPC_SYNTAX_IDENTIFIER_), false));
        if (!fresh) return RPC_S_OUT_OF_MEMORY_;
        *fresh = { { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, { 2, 0 } };
        RPC_SYNTAX_IDENTIFIER_ *expected = nullptr;
        if (!g_ndr20.compare_exchange_strong(expected, fresh, std::memory_order_acq_rel, std::memory_order_acquire)) {
            tt_heap_free(fresh);
            p = expected;
        } else {
            p = fresh;
        }
    }
    if (!tt_probe_poke_copy(&msg->TransferSyntax, &p, sizeof p)) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcSendReceive(RPC_MESSAGE_ *msg)
{
    void *h = nullptr;
    if (!msg || !tt_mem_writable(msg, sizeof(*msg)) || !tt_peek_ptr(&msg->Handle, &h)) return RPC_S_INVALID_ARG;
    DWORD fault = 0;
    DWORD st = tt_rpc_send_receive(h, msg, &fault);
    if (st) return (LONG)st;
    return (LONG)fault;
}
static WINAPI LONG tt_I_RpcSend(RPC_MESSAGE_ *msg) { return tt_I_RpcSendReceive(msg); }
static WINAPI LONG tt_I_RpcReceive(RPC_MESSAGE_ *msg, unsigned int size)
{
    (void)size;
    void *buf = nullptr;
    if (!msg || !tt_mem_readable(msg, sizeof(*msg)) || !tt_peek_ptr(&msg->Buffer, &buf)) return RPC_S_INVALID_ARG;
    return buf ? RPC_S_OK_LOCAL : RPC_S_NO_CALL_ACTIVE;
}
static WINAPI LONG tt_I_RpcServerStartListening(void *hwnd)
{
    tt::ScopedLock l(g_rpc_ext_lock);
    g_rpc_listen_hwnd = hwnd;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcServerStopListening(void)
{
    tt::ScopedLock l(g_rpc_ext_lock);
    g_rpc_listen_hwnd = nullptr;
    return RPC_S_OK_LOCAL;
}
static WINAPI UINT tt_I_RpcWindowProc(void *hwnd, UINT message, UINT wparam, ULONG lparam)
{
    return (UINT)api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>("user32", "DefWindowProcW")((HWND)hwnd, message, (WPARAM)wparam, (LPARAM)lparam);
}
static WINAPI LONG tt_I_UuidCreate(GUID *u)
{
    return api<LONG (WINAPI *)(GUID *)>("rpcrt4", "UuidCreateSequential")(u);
}

/* ================================================================== Remaining rpcrt4 exports (+214 -> 530/530) */

namespace {
struct RpcMutexObj {
    pthread_mutex_t mu;
    RpcMutexObj() {
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&mu, &attr);
        pthread_mutexattr_destroy(&attr);
    }
    ~RpcMutexObj() { pthread_mutex_destroy(&mu); }
};
RpcMutexObj &rpc_global_mu()
{
    alignas(RpcMutexObj) static unsigned char storage[sizeof(RpcMutexObj)];
    static RpcMutexObj *m = new (storage) RpcMutexObj();
    return *m;
}
void *g_obj_inq_fn = nullptr;
void *g_addr_change_fn = nullptr;
void *g_forward_fn = nullptr;
bool g_ee_propagation = false;
ULONG g_sock_send_buf = 65536;
ULONG g_sock_recv_buf = 65536;
uint16_t g_next_ip_port = 49152;
std::unordered_map<void *, std::shared_ptr<RpcMutexObj>> g_rpc_mutexes;

struct RpcSsThreadState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    bool enabled = false;
    void *(WINAPI *alloc_fn)(SIZE_T) = nullptr;
    void (WINAPI *free_fn)(void *) = nullptr;
    std::unordered_set<void *> allocs;
    ~RpcSsThreadState() { pthread_mutex_destroy(&mu); }
};
static std::unordered_map<void *, std::weak_ptr<RpcSsThreadState>> g_live_rpcss;

struct RpcSsThreadSlot {
    std::shared_ptr<RpcSsThreadState> own;
    std::weak_ptr<RpcSsThreadState> active;
    RpcSsThreadSlot() : own(tt::try_make_shared<RpcSsThreadState>()) {
        if (own) {
            tt::SysvScopedLock l(g_rpc_ext_lock);
            if (rpc_map_can_insert(g_live_rpcss, 64u))
                g_live_rpcss[own.get()] = own;
        }
    }
    ~RpcSsThreadSlot() {
        if (own) {
            tt::SysvScopedLock l(g_rpc_ext_lock);
            g_live_rpcss.erase(own.get());
        }
    }
};
thread_local RpcSsThreadSlot t_rpcss;
static std::shared_ptr<RpcSsThreadState> rpcss_cur(void)
{
    if (auto sp = t_rpcss.active.lock()) return sp;
    t_rpcss.active.reset();
    if (!t_rpcss.own) {
        if (auto sp = tt::try_make_shared<RpcSsThreadState>()) {
            tt::SysvScopedLock l(g_rpc_ext_lock);
            if (rpc_map_can_insert(g_live_rpcss, 64u))
                g_live_rpcss[sp.get()] = sp;
            t_rpcss.own = std::move(sp);
        }
    }
    return t_rpcss.own;
}
struct TransEventSlot {
    tt_thread *owner = nullptr;   /* pinned via tt_thread_ref */
    uint64_t serial = 0;
    HANDLE ev = nullptr;
    tt_object *ev_obj = nullptr;  /* pinned for tt_handle_close_if */
    TransEventSlot *prev = nullptr, *next = nullptr;
};
static pthread_mutex_t g_trans_ev_lock = PTHREAD_MUTEX_INITIALIZER;
static TransEventSlot *g_trans_ev_head = nullptr;
static void trans_ev_drain_hook(void);
TT_RETIRE_DRAIN_HOOK(g_rpc_trans_ev_drain_hook, trans_ev_drain_hook)

static void trans_ev_destroy_slot(TransEventSlot *s)
{
    if (!s) return;
    HANDLE ev = s->ev;
    tt_object *obj = s->ev_obj;
    tt_thread *ow = s->owner;
    s->ev = nullptr;
    s->ev_obj = nullptr;
    s->owner = nullptr;
    delete s;
    if (ev && obj) tt_handle_close_if(ev, obj);
    if (obj) tt_object_release(obj);
    if (ow) tt_thread_unref(ow);
}
static void trans_ev_repush(void *p)
{
    auto *list = static_cast<TransEventSlot *>(p);
    if (!list) return;
    {
        tt::PlainLock l(g_trans_ev_lock);
        while (list) {
            TransEventSlot *s = list;
            list = s->next;
            s->prev = nullptr;
            s->next = g_trans_ev_head;
            if (g_trans_ev_head) g_trans_ev_head->prev = s;
            g_trans_ev_head = s;
        }
    }
    tt_retire_drain_mark(&g_rpc_trans_ev_drain_hook);
}
/* 100% host-only drain hook: closes per-thread NT Event handles of finished/terminated threads. */
static void trans_ev_drain_hook(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_trans_ev_head, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_rpc_trans_ev_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, trans_ev_repush, /*at_end=*/true);
    TransEventSlot *dead = nullptr;
    bool any_live = false;
    {
        tt::SysvScopedLock l(g_trans_ev_lock);
        for (TransEventSlot *s = g_trans_ev_head; s; ) {
            TransEventSlot *nx = s->next;
            if (s->owner && __atomic_load_n(&s->owner->finished, __ATOMIC_ACQUIRE) != 0) {
                if (s->prev) s->prev->next = s->next; else g_trans_ev_head = s->next;
                if (s->next) s->next->prev = s->prev;
                s->prev = nullptr;
                s->next = dead;
                dead = s;
            }
            s = nx;
        }
        any_live = (g_trans_ev_head != nullptr);
        repush.held(dead);
    }
    while (dead) {
        TransEventSlot *s = dead;
        {
            tt::NoStop ns;
            dead = s->next;
            repush.held(dead);
            s->next = nullptr;
        }
        trans_ev_destroy_slot(s);
    }
    repush.end();
    if (any_live) tt_retire_drain_mark(&g_rpc_trans_ev_drain_hook);
}
struct TransEventTls {
    uint64_t serial = 0;
    HANDLE ev = nullptr;
    ~TransEventTls()
    {
        if (!ev) return;
        HANDLE want = ev;
        ev = nullptr;
        TransEventSlot *found = nullptr;
        {
            tt::SysvScopedLock l(g_trans_ev_lock);
            for (TransEventSlot *s = g_trans_ev_head; s; s = s->next) {
                if (s->serial == serial && s->ev == want) {
                    if (s->prev) s->prev->next = s->next; else g_trans_ev_head = s->next;
                    if (s->next) s->next->prev = s->prev;
                    s->prev = s->next = nullptr;
                    found = s;
                    break;
                }
            }
        }
        trans_ev_destroy_slot(found);
    }
};
thread_local TransEventTls t_trans_event;

struct NdrPipeState {
    tt::TryBuf data;
    size_t read_pos = 0;
    bool closed = false;
    unsigned int active_dir = 0;
    void *stub_msg = nullptr;
};
struct TypeGenCookieObj {
    uint32_t magic = 0x5447434Bu; /* 'TGCK' */
    std::vector<uint8_t> fmt;
};
struct RpcLogEventRec {
    unsigned char sub;
    unsigned char verb;
    void *obj;
    void *sub_obj;
    ULONG status;
    int ext;
    ULONG flags;
};
struct RpcSysHandleEntry {
    HANDLE dup = nullptr;
    BYTE type = 0;
    ULONG access = 0;
};
struct RpcSysHandleTable {
    ULONG next_idx = 1;
    std::unordered_map<ULONG, RpcSysHandleEntry> items;
};
static std::unordered_map<void *, NdrPipeState> g_ndr_pipes;
static std::unordered_set<void *> g_typegen_cookies;
static std::unordered_set<void *> g_typegen_fmts;
static std::unordered_map<void *, RpcSysHandleTable> g_sys_handles;
static void *g_wmi_trace_fn = nullptr;
static void *g_wmi_trace_arg = nullptr;
static std::vector<RpcLogEventRec> g_rpc_event_log;
static std::unordered_map<std::string, std::unordered_set<void *>> g_ns_exported_ifs;

static void *WINAPI default_rpcss_alloc(SIZE_T sz) { return tt_heap_alloc(sz ? sz : 1, false); }
static void WINAPI default_rpcss_free(void *p) { if (p) tt_heap_free(p); }

static void init_simple_tables(unsigned char align[256], unsigned char bsz[256], unsigned char msz[256], ULONG flags[256])
{
    memset(align, 0, 256); memset(bsz, 0, 256); memset(msz, 0, 256); memset(flags, 0, 256 * sizeof(ULONG));
    auto set = [&](unsigned char fc, unsigned char a, unsigned char b, unsigned char m, ULONG fl) {
        align[fc] = a; bsz[fc] = b; msz[fc] = m; flags[fc] = fl;
    };
    set(0x01, 0, 1, 1, 0x01); /* FC_BYTE */
    set(0x02, 0, 1, 1, 0x01); /* FC_CHAR */
    set(0x03, 0, 1, 1, 0x01); /* FC_SMALL */
    set(0x04, 0, 1, 1, 0x01); /* FC_USMALL */
    set(0x05, 1, 2, 2, 0x01); /* FC_WCHAR */
    set(0x06, 1, 2, 2, 0x01); /* FC_SHORT */
    set(0x07, 1, 2, 2, 0x01); /* FC_USHORT */
    set(0x08, 3, 4, 4, 0x01); /* FC_LONG */
    set(0x09, 3, 4, 4, 0x01); /* FC_ULONG */
    set(0x0A, 3, 4, 4, 0x01); /* FC_FLOAT */
    set(0x0B, 7, 8, 8, 0x01); /* FC_HYPER */
    set(0x0C, 7, 8, 8, 0x01); /* FC_DOUBLE */
    set(0x0D, 1, 2, 4, 0x01); /* FC_ENUM16 */
    set(0x0E, 3, 4, 4, 0x01); /* FC_ENUM32 */
    set(0x0F, 0, 0, 0, 0x00); /* FC_IGNORE */
    set(0x10, 3, 4, 4, 0x01); /* FC_ERROR_STATUS_T */
    set(0xB8, 3, 4, (unsigned char)sizeof(LONG_PTR), 0x01); /* FC_INT3264 */
    set(0xB9, 3, 4, (unsigned char)sizeof(ULONG_PTR), 0x01); /* FC_UINT3264 */
}

struct NdrSimpleTablesInit {
    unsigned char align[256];
    unsigned char bsz[256];
    unsigned char msz[256];
    ULONG flags[256];
    void *marshall[64];
    void *unmarshall[64];
    void *size[64];
    void *free_fns[64];
    NdrSimpleTablesInit() {
        init_simple_tables(align, bsz, msz, flags);
        memset(marshall, 0, sizeof(marshall));
        memset(unmarshall, 0, sizeof(unmarshall));
        memset(size, 0, sizeof(size));
        memset(free_fns, 0, sizeof(free_fns));
    }
};
#ifdef __x86_64__
static NdrSimpleTablesInit g_ndr_tables;
#else
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
static NdrSimpleTablesInit *g_ndr_tables_low = nullptr;
static NdrSimpleTablesInit *ndr_tables_low(void)
{
    NdrSimpleTablesInit *cur = __atomic_load_n(&g_ndr_tables_low, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    void *mem = tt_low_data_alloc(sizeof(NdrSimpleTablesInit), alignof(NdrSimpleTablesInit));
    if (!mem) return nullptr;
    auto *p = new (mem) NdrSimpleTablesInit();
    NdrSimpleTablesInit *expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_ndr_tables_low, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return expected;
    return p;
}
#endif

} /* anonymous namespace */

/* ---- GlobalMutex* & MIDL_wchar* & NDRcopy ---- */
[[maybe_unused]] static RpcMutexObj &(*const g_rpc_global_mu_keep_)() = &rpc_global_mu;
static pthread_mutex_t g_rpc_ext_global_mu = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
static WINAPI TT_NOSP void tt_GlobalMutexRequestExternal(void) { tt_mutex_lock_ms(&g_rpc_ext_global_mu); }
static WINAPI TT_NOSP void tt_GlobalMutexClearExternal(void) { tt_mutex_unlock_ms(&g_rpc_ext_global_mu); }

static WINAPI TT_NOSP SIZE_T tt_MIDL_wchar_strlen(const WCHAR *s)
{
    size_t len = 0;
    if (!s || !tt_safe_cwcsnlen(s, 0x3FFFFFFF, &len)) return 0;
    return len;
}
static WINAPI void tt_MIDL_wchar_strcpy(WCHAR *dst, const WCHAR *src)
{
    std::u16string snap;
    size_t bytes = 0;
    if (!dst || !src || !tt_peek_guest_wstr(src, snap) ||
        !tt::checked_mul(snap.size() + 1, sizeof(WCHAR), &bytes)) return;
    (void)tt_poke_copy(dst, snap.c_str(), bytes);
}
static WINAPI void *tt_NDRcopy(void *dst, const void *src, unsigned int cb)
{
    if (!dst || !src) return dst;
    if (cb) (void)tt_copy_guest(dst, src, cb);
    return dst;
}

/* ---- NDR Simple Type Accessors ---- */
#ifdef __x86_64__
static WINAPI unsigned char tt_NdrGetSimpleTypeBufferAlignment(unsigned char fc) { return g_ndr_tables.align[fc]; }
static WINAPI unsigned char tt_NdrGetSimpleTypeBufferSize(unsigned char fc) { return g_ndr_tables.bsz[fc]; }
static WINAPI unsigned char tt_NdrGetSimpleTypeMemorySize(unsigned char fc) { return g_ndr_tables.msz[fc]; }
static WINAPI ULONG tt_NdrGetTypeFlags(unsigned char fc) { return g_ndr_tables.flags[fc]; }
#else
static WINAPI unsigned char tt_NdrGetSimpleTypeBufferAlignment(unsigned char fc) { auto *t = ndr_tables_low(); return t ? t->align[fc] : 0; }
static WINAPI unsigned char tt_NdrGetSimpleTypeBufferSize(unsigned char fc) { auto *t = ndr_tables_low(); return t ? t->bsz[fc] : 0; }
static WINAPI unsigned char tt_NdrGetSimpleTypeMemorySize(unsigned char fc) { auto *t = ndr_tables_low(); return t ? t->msz[fc] : 0; }
static WINAPI ULONG tt_NdrGetTypeFlags(unsigned char fc) { auto *t = ndr_tables_low(); return t ? t->flags[fc] : 0; }
#endif

/* ---- DCE 1.0 *_from_ndr / *_array_from_ndr / data_*_ndr / tree_*_ndr ---- */
static inline unsigned char *ndr_align_ptr(void *buf, size_t align)
{
    uintptr_t p = (uintptr_t)buf;
    uintptr_t aligned = (p + align - 1u) & ~(align - 1u);
    if (aligned < p) return nullptr;
    return (unsigned char *)aligned;
}
static inline void scalar_from_ndr(RPC_MESSAGE_ *msg, void *target, size_t sz, size_t align)
{
    if (!msg || !target || !tt_mem_writable(&msg->Buffer, sizeof(msg->Buffer))) return;
    void *raw_buf = nullptr;
    if (!tt_peek_copy(&raw_buf, &msg->Buffer, sizeof(raw_buf)) || !raw_buf) return;
    unsigned char *buf = ndr_align_ptr(raw_buf, align);
    if (!buf || (uintptr_t)buf + sz < (uintptr_t)buf) return;
    unsigned char tmp[8];
    if (!tt_peek_copy(tmp, buf, sz) || !tt_poke_copy(target, tmp, sz)) return;
    void *next = buf + sz;
    tt_poke_copy(&msg->Buffer, &next, sizeof(next));
}
static WINAPI TT_NOSP void tt_char_from_ndr(RPC_MESSAGE_ *msg, unsigned char *target) { scalar_from_ndr(msg, target, 1, 1); }
static WINAPI TT_NOSP void tt_short_from_ndr(RPC_MESSAGE_ *msg, unsigned short *target) { scalar_from_ndr(msg, target, 2, 2); }
static WINAPI TT_NOSP void tt_short_from_ndr_temp(unsigned char **src, unsigned short *target, ULONG fmt)
{
    (void)fmt;
    if (!src || !target || !tt_mem_writable(src, sizeof(*src))) return;
    unsigned char *p = nullptr;
    unsigned short v = 0;
    if (!tt_peek_copy(&p, src, sizeof(p)) || !p || (uintptr_t)p + 2u < (uintptr_t)p) return;
    if (!tt_peek_copy(&v, p, 2) || !tt_poke_copy(target, &v, 2)) return;
    p += 2;
    tt_poke_copy(src, &p, sizeof(p));
}
static WINAPI TT_NOSP void tt_long_from_ndr(RPC_MESSAGE_ *msg, ULONG *target) { scalar_from_ndr(msg, target, 4, 4); }
static WINAPI TT_NOSP void tt_long_from_ndr_temp(unsigned char **src, ULONG *target, ULONG fmt)
{
    (void)fmt;
    if (!src || !target || !tt_mem_writable(src, sizeof(*src))) return;
    unsigned char *p = nullptr;
    ULONG v = 0;
    if (!tt_peek_copy(&p, src, sizeof(p)) || !p || (uintptr_t)p + 4u < (uintptr_t)p) return;
    if (!tt_peek_copy(&v, p, 4) || !tt_poke_copy(target, &v, 4)) return;
    p += 4;
    tt_poke_copy(src, &p, sizeof(p));
}
static WINAPI TT_NOSP void tt_enum_from_ndr(RPC_MESSAGE_ *msg, unsigned int *target)
{
    if (!msg || !target || !tt_mem_writable(&msg->Buffer, sizeof(msg->Buffer))) return;
    void *raw_buf = nullptr;
    if (!tt_peek_copy(&raw_buf, &msg->Buffer, sizeof(raw_buf)) || !raw_buf) return;
    unsigned char *buf = ndr_align_ptr(raw_buf, 2);
    if (!buf || (uintptr_t)buf + 2u < (uintptr_t)buf) return;
    uint16_t v = 0;
    if (!tt_peek_copy(&v, buf, 2)) return;
    unsigned int out_v = v;
    if (!tt_poke_copy(target, &out_v, sizeof(out_v))) return;
    void *next = buf + 2;
    tt_poke_copy(&msg->Buffer, &next, sizeof(next));
}
static WINAPI TT_NOSP void tt_float_from_ndr(RPC_MESSAGE_ *msg, void *target) { scalar_from_ndr(msg, target, 4, 4); }
static WINAPI TT_NOSP void tt_double_from_ndr(RPC_MESSAGE_ *msg, void *target) { scalar_from_ndr(msg, target, 8, 8); }
static WINAPI void array_from_ndr_impl(RPC_MESSAGE_ *msg, ULONG lo, ULONG hi, void *arr, size_t elem)
{
    if (!msg || !arr || hi <= lo || !tt_mem_writable(&msg->Buffer, sizeof(msg->Buffer))) return;
    void *raw_buf = nullptr;
    if (!tt_peek_copy(&raw_buf, &msg->Buffer, sizeof(raw_buf)) || !raw_buf) return;
    unsigned char *buf = ndr_align_ptr(raw_buf, elem);
    if (!buf) return;
    size_t cnt = (size_t)(hi - lo);
    size_t bytes = 0, lo_bytes = 0;
    if (!tt::checked_mul<size_t>(cnt, elem, &bytes)) return;
    if (!tt::checked_mul<size_t>((size_t)lo, elem, &lo_bytes)) return;
    uintptr_t base = (uintptr_t)arr;
    if (base + lo_bytes < base) return;
    unsigned char *dst = (unsigned char *)(base + lo_bytes);
    if ((uintptr_t)dst + bytes < (uintptr_t)dst || (uintptr_t)buf + bytes < (uintptr_t)buf) return;
    if (!tt_mem_readable(buf, bytes) || !tt_mem_writable(dst, bytes)) return;
    unsigned char chunk[4096];
    size_t off = 0;
    while (off < bytes) {
        size_t n = bytes - off;
        if (n > sizeof(chunk)) n = sizeof(chunk);
        if (!tt_peek_copy(chunk, buf + off, n) || !tt_poke_copy_raw(dst + off, chunk, n)) return;
        off += n;
    }
    void *next = buf + bytes;
    tt_poke_copy(&msg->Buffer, &next, sizeof(next));
}
static WINAPI void tt_char_array_from_ndr(RPC_MESSAGE_ *m, ULONG lo, ULONG hi, unsigned char *a) { array_from_ndr_impl(m, lo, hi, a, 1); }
static WINAPI void tt_short_array_from_ndr(RPC_MESSAGE_ *m, ULONG lo, ULONG hi, unsigned short *a) { array_from_ndr_impl(m, lo, hi, a, 2); }
static WINAPI void tt_long_array_from_ndr(RPC_MESSAGE_ *m, ULONG lo, ULONG hi, ULONG *a) { array_from_ndr_impl(m, lo, hi, a, 4); }
static WINAPI void tt_float_array_from_ndr(RPC_MESSAGE_ *m, ULONG lo, ULONG hi, float *a) { array_from_ndr_impl(m, lo, hi, a, 4); }
static WINAPI void tt_double_array_from_ndr(RPC_MESSAGE_ *m, ULONG lo, ULONG hi, double *a) { array_from_ndr_impl(m, lo, hi, a, 8); }
/* Legacy DCE 1.0 NDR format-string walker: 'c'/'b'=1B, 's'=2B, 'l'/'f'=4B, 'd'/'h'=8B */
static WINAPI TT_NOSP void ndr1_walk(RPC_MESSAGE_ *msg, void *mem, const char *fmt, int mode, unsigned char **peek_out)
{
    /* mode: 0=from_ndr, 1=into_ndr, 2=size_ndr, 3=peek_ndr */
    if (!msg || !fmt || !tt_mem_writable(msg, sizeof(*msg))) return;
    char fbuf[257] = {};
    size_t flen = 0;
    if (!tt_safe_cstrnlen(fmt, 256, &flen) || flen == 0 || !tt_peek_copy(fbuf, fmt, flen)) return;
    unsigned char *mp = (unsigned char *)mem;
    size_t mem_off = 0;
    for (size_t i = 0; i < flen; i++) {
        size_t sz = 0;
        switch (fbuf[i]) {
        case 'c': case 'b': case 'B': sz = 1; break;
        case 's': case 'S': sz = 2; break;
        case 'l': case 'L': case 'f': case 'F': sz = 4; break;
        case 'd': case 'D': case 'h': case 'H': sz = 8; break;
        case '(': case ')': case ' ': continue;
        default: continue;
        }
        mem_off = (mem_off + sz - 1) & ~(sz - 1);
        if (mode == 2) {
            ULONG cur_bl = 0;
            if (!tt_peek_u32(&msg->BufferLength, &cur_bl)) return;
            ULONG bl = (ULONG)(((uint64_t)cur_bl + sz - 1) & ~(uint64_t)(sz - 1)) + (ULONG)sz;
            if (!tt::com_poke_u32_ms(&msg->BufferLength, bl)) return;
            mem_off += sz;
            continue;
        }
        void *raw_buf = nullptr;
        if (!tt_peek_ptr(&msg->Buffer, &raw_buf) || !raw_buf) return;
        unsigned char *bp = ndr_align_ptr(raw_buf, sz);
        if (!bp || (uintptr_t)bp + sz < (uintptr_t)bp) return;
        if (mode == 3) {
            if (peek_out) (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(peek_out), bp);
            (void)tt::com_poke_ptr_ms(&msg->Buffer, bp + sz);
            return;
        }
        if (!mp || (uintptr_t)mp + mem_off < (uintptr_t)mp) return;
        unsigned char *dst_m = mp + mem_off;
        if ((uintptr_t)dst_m + sz < (uintptr_t)dst_m) return;
        if (mode == 0) {
            if (!tt_copy_guest(dst_m, bp, sz)) return;
        } else {
            if (!tt_copy_guest(bp, dst_m, sz)) return;
        }
        if (!tt::com_poke_ptr_ms(&msg->Buffer, bp + sz)) return;
        mem_off += sz;
    }
}
static WINAPI void tt_data_from_ndr(RPC_MESSAGE_ *m, void *t, char *fmt, unsigned char fl) { (void)fl; ndr1_walk(m, t, fmt, 0, nullptr); }
static WINAPI void tt_data_into_ndr(void *s, RPC_MESSAGE_ *m, char *fmt, unsigned char fl) { (void)fl; ndr1_walk(m, s, fmt, 1, nullptr); }
static WINAPI void tt_data_size_ndr(void *s, RPC_MESSAGE_ *m, char *fmt, unsigned char fl) { (void)fl; ndr1_walk(m, s, fmt, 2, nullptr); }
static WINAPI void tt_tree_into_ndr(void *s, RPC_MESSAGE_ *m, char *fmt, unsigned char fl) { (void)fl; ndr1_walk(m, s, fmt, 1, nullptr); }
static WINAPI void tt_tree_peek_ndr(RPC_MESSAGE_ *m, unsigned char **b, char *fmt, unsigned char fl) { (void)fl; ndr1_walk(m, nullptr, fmt, 3, b); }
static WINAPI TT_NOSP void tt_tree_size_ndr(void *s, RPC_MESSAGE_ *m, char *fmt, unsigned char fl)
{
    /* DCE 1.0 tree_size_ndr sizes only pointer/tree referents; inline scalars are sized by data_size_ndr. */
    (void)s; (void)fl;
    if (!m || !fmt || !tt_mem_writable(m, sizeof(*m))) return;
    size_t flen = 0;
    (void)tt_safe_cstrnlen(fmt, 256, &flen);
}

/* ---- RpcSs* / RpcSm* / NdrRpcS* memory allocator family ---- */
static WINAPI void tt_RpcSsEnableAllocate(void)
{
    auto st = rpcss_cur();
    if (!st) return;
    tt::SysvScopedLock l(st->mu);
    st->enabled = true;
}
static WINAPI void tt_RpcSsDisableAllocate(void)
{
    void **ptrs = nullptr;
    size_t n = 0;
    void (WINAPI *fn)(void *) = nullptr;
    {
        auto st = rpcss_cur();
        if (!st) return;
        tt::SysvScopedLock l(st->mu);
        n = st->allocs.size();
        if (n) {
            ptrs = (void **)malloc(n * sizeof(void *));
            if (ptrs) {
                size_t i = 0;
                for (void *p : st->allocs) ptrs[i++] = p;
            } else {
                n = 0;
            }
        }
        st->allocs.clear();
        fn = st->free_fn;
        st->enabled = false;
    }
    if (!ptrs) return;
    tt::UnwindUndo arr_undo(ptrs, free);
    for (size_t i = 0; i < n; i++) {
        if (fn) {
            if (tt_code_callable((const void *)fn)) { tt::AppCall app; fn(ptrs[i]); }
        } else {
            tt_heap_free(ptrs[i]);
        }
    }
    arr_undo.end();
    free(ptrs);
}
static WINAPI void *tt_RpcSsAllocate(SIZE_T sz)
{
    void *(WINAPI *af)(SIZE_T) = nullptr;
    {
        auto st = rpcss_cur();
        if (!st) return nullptr;
        tt::SysvScopedLock l(st->mu);
        af = st->alloc_fn;
    }
    void *p = nullptr;
    if (af) {
        if (!tt_code_callable((const void *)af)) return nullptr;
        tt::AppCall app;
        p = af(sz);
    } else {
        p = tt_heap_alloc(sz ? sz : 1, false);
    }
    if (p) {
        auto st = rpcss_cur();
        if (st) {
            tt::SysvScopedLock l(st->mu);
            if (st->enabled) {
                if (rpc_map_can_insert(st->allocs, 64u))
                    st->allocs.insert(p);
            }
        }
    }
    return p;
}
static WINAPI void tt_RpcSsFree(void *p)
{
    if (!p) return;
    void (WINAPI *ff)(void *) = nullptr;
    {
        auto st = rpcss_cur();
        if (!st) { tt_heap_free(p); return; }
        tt::SysvScopedLock l(st->mu);
        st->allocs.erase(p);
        ff = st->free_fn;
    }
    if (ff) {
        if (tt_code_callable((const void *)ff)) { tt::AppCall app; ff(p); }
    } else {
        tt_heap_free(p);
    }
}
static WINAPI void *tt_RpcSsGetThreadHandle(void) { return rpcss_cur().get(); }
static WINAPI void tt_RpcSsSetThreadHandle(void *id)
{
    if (!id) { t_rpcss.active.reset(); return; }
    std::shared_ptr<RpcSsThreadState> target;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        auto it = g_live_rpcss.find(id);
        if (it != g_live_rpcss.end()) target = it->second.lock();
    }
    if (target) t_rpcss.active = target;
}
static WINAPI void tt_RpcSsSetClientAllocFree(void *(WINAPI *af)(SIZE_T), void (WINAPI *ff)(void *))
{
    auto st = rpcss_cur();
    if (!st) return;
    tt::SysvScopedLock l(st->mu);
    st->alloc_fn = af;
    st->free_fn = ff;
}
static WINAPI void tt_RpcSsSwapClientAllocFree(void *(WINAPI *af)(SIZE_T), void (WINAPI *ff)(void *),
                                               void *(WINAPI **old_af)(SIZE_T), void (WINAPI **old_ff)(void *))
{
    auto st = rpcss_cur();
    void *(WINAPI *prev_a)(SIZE_T) = default_rpcss_alloc;
    void (WINAPI *prev_f)(void *) = default_rpcss_free;
    if (st) {
        tt::SysvScopedLock l(st->mu);
        prev_a = st->alloc_fn ? st->alloc_fn : default_rpcss_alloc;
        prev_f = st->free_fn ? st->free_fn : default_rpcss_free;
        st->alloc_fn = af;
        st->free_fn = ff;
    }
    if (old_af) (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(old_af), reinterpret_cast<void *>(prev_a));
    if (old_ff) (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(old_ff), reinterpret_cast<void *>(prev_f));
}
static WINAPI LONG tt_RpcSmEnableAllocate(void)
{
    auto st = rpcss_cur();
    if (!st) return (LONG)RPC_S_OUT_OF_MEMORY_;
    tt::SysvScopedLock l(st->mu);
    st->enabled = true;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcSmDisableAllocate(void) { tt_RpcSsDisableAllocate(); return RPC_S_OK_LOCAL; }
static WINAPI void *tt_RpcSmAllocate(SIZE_T sz, LONG *st)
{
    void *p = tt_RpcSsAllocate(sz);
    if (st) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(st), static_cast<uint32_t>(p ? RPC_S_OK_LOCAL : (LONG)RPC_S_OUT_OF_MEMORY_));
    return p;
}
static WINAPI LONG tt_RpcSmFree(void *p) { tt_RpcSsFree(p); return RPC_S_OK_LOCAL; }
static WINAPI LONG tt_RpcSmClientFree(void *p) { tt_RpcSsFree(p); return RPC_S_OK_LOCAL; }
static WINAPI void *tt_RpcSmGetThreadHandle(LONG *st)
{
    void *h = tt_RpcSsGetThreadHandle();
    if (st) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(st), static_cast<uint32_t>(h ? RPC_S_OK_LOCAL : (LONG)RPC_S_OUT_OF_MEMORY_));
    return h;
}
static WINAPI LONG tt_RpcSmSetThreadHandle(void *id) { tt_RpcSsSetThreadHandle(id); return RPC_S_OK_LOCAL; }
static WINAPI LONG tt_RpcSmSetClientAllocFree(void *(WINAPI *af)(SIZE_T), void (WINAPI *ff)(void *))
{
    auto st = rpcss_cur();
    if (!st) return (LONG)RPC_S_OUT_OF_MEMORY_;
    tt::SysvScopedLock l(st->mu);
    st->alloc_fn = af;
    st->free_fn = ff;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcSmSwapClientAllocFree(void *(WINAPI *af)(SIZE_T), void (WINAPI *ff)(void *),
                                               void *(WINAPI **old_af)(SIZE_T), void (WINAPI **old_ff)(void *))
{
    auto st = rpcss_cur();
    if (!st) return (LONG)RPC_S_OUT_OF_MEMORY_;
    void *(WINAPI *prev_a)(SIZE_T) = default_rpcss_alloc;
    void (WINAPI *prev_f)(void *) = default_rpcss_free;
    {
        tt::SysvScopedLock l(st->mu);
        prev_a = st->alloc_fn ? st->alloc_fn : default_rpcss_alloc;
        prev_f = st->free_fn ? st->free_fn : default_rpcss_free;
        st->alloc_fn = af;
        st->free_fn = ff;
    }
    if (old_af) (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(old_af), reinterpret_cast<void *>(prev_a));
    if (old_ff) (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(old_ff), reinterpret_cast<void *>(prev_f));
    return RPC_S_OK_LOCAL;
}
static WINAPI void *tt_NdrRpcSmClientAllocate(SIZE_T sz) { return tt_RpcSsAllocate(sz); }
static WINAPI void tt_NdrRpcSmClientFree(void *p) { tt_RpcSsFree(p); }
static WINAPI void tt_NdrRpcSmSetClientToOsf(void *pmsg)
{
    if (!pmsg || !tt_mem_writable(pmsg, sizeof(MIDL_STUB_MESSAGE_))) return;
    MIDL_STUB_MESSAGE_ *sm = (MIDL_STUB_MESSAGE_ *)pmsg;
    (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(&sm->pfnAllocate), reinterpret_cast<void *>(tt_NdrRpcSmClientAllocate));
    (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(&sm->pfnFree), reinterpret_cast<void *>(tt_NdrRpcSmClientFree));
}
static WINAPI void *tt_NdrRpcSsDefaultAllocate(SIZE_T sz) { return default_rpcss_alloc(sz); }
static WINAPI void tt_NdrRpcSsDefaultFree(void *p) { default_rpcss_free(p); }
static WINAPI void tt_NdrRpcSsEnableAllocate(void *pmsg) { (void)pmsg; tt_RpcSsEnableAllocate(); }
static WINAPI void tt_NdrRpcSsDisableAllocate(void *pmsg) { (void)pmsg; tt_RpcSsDisableAllocate(); }
static WINAPI void tt_NdrpSetRpcSsDefaults(void *(WINAPI *af)(SIZE_T), void (WINAPI *ff)(void *))
{
    tt_RpcSsSetClientAllocFree(af, ff);
}
static WINAPI void tt_RpcUserFree(void *async_h, void *p) { (void)async_h; if (p) tt_heap_free(p); }
static WINAPI LONG tt_RpcSsContextLockShared(void *binding, void *ctx) { return tt_rpc_sctx_lock(binding, ctx, false); }
static WINAPI LONG tt_RpcSsContextLockExclusive(void *binding, void *ctx) { return tt_rpc_sctx_lock(binding, ctx, true); }
static WINAPI LONG tt_RpcSsGetContextBinding(void *ctx, void **binding)
{
    if (!tt::com_clear(binding)) return RPC_S_INVALID_ARG;
    return ctx ? RPC_S_OK_LOCAL : RPC_S_INVALID_ARG;
}

/* ---- Documented Rpc* Error / Binding / Object / Server / Mgmt / Cert / Async ---- */
static WINAPI LONG tt_RpcErrorAddRecord(const RPC_EXTENDED_ERROR_INFO_ *info)
{
    if (!info) return RPC_S_INVALID_ARG;
    RPC_EXTENDED_ERROR_INFO_ snap{};
    if (!tt_peek_copy(&snap, info, sizeof(snap))) return RPC_S_INVALID_ARG;
    EeRecord r{};
    r.process_id = snap.ProcessID;
    r.component = snap.GeneratingComponent;
    r.status = snap.Status;
    r.location = snap.DetectionLocation;
    r.flags = snap.Flags;
    const WCHAR *cn = snap.ComputerName;
    if (cn) {
        size_t clen = 0;
        if (!tt_peek_len(cn, &clen)) return RPC_S_INVALID_ARG;
        if (clen > 0) {
            size_t clen1 = 0, wbytes = 0, abytes = 0;
            if (!tt::checked_add(clen, (size_t)1u, &clen1) ||
                !tt::checked_mul(clen, sizeof(WCHAR), &wbytes) ||
                !tt::checked_mul(clen1, sizeof(WCHAR), &abytes))
                return (LONG)RPC_S_OUT_OF_MEMORY_;
            tt::guest_array<WCHAR, 256> tmp(clen1);
            if (!tmp.p) return (LONG)RPC_S_OUT_OF_MEMORY_;
            if (!tt_peek_copy(tmp.p, cn, wbytes)) return RPC_S_INVALID_ARG;
            tmp.p[clen] = 0;
            size_t u8_probe = 0;
            if (!tt::checked_mul(clen, (size_t)3u, &u8_probe) ||
                !tt::checked_add(u8_probe, (size_t)32u, &u8_probe) ||
                !tt::try_alloc_probe(u8_probe))
                return (LONG)RPC_S_OUT_OF_MEMORY_;
            r.computer = rpc_from_w(tmp.p);
        }
    }
    if (!tt::try_vec_grow(t_ee_records, t_ee_records.size() + 1u))
        return (LONG)RPC_S_OUT_OF_MEMORY_;
    t_ee_records.push_back(std::move(r));
    return RPC_S_OK_LOCAL;
}
static WINAPI void tt_RpcErrorClearInformation(void) { t_ee_records.clear(); }
static WINAPI TT_NOSP LONG tt_RpcErrorNumberOfRecords(RPC_ERROR_ENUM_HANDLE_ *h, int *n)
{
    if (!h || !n || !tt_mem_readable(h, sizeof(*h)) || !tt_mem_writable(n, sizeof(int))) return RPC_S_INVALID_ARG;
    RPC_ERROR_ENUM_HANDLE_ snap{};
    if (!tt_peek_copy(&snap, h, sizeof(snap)) || snap.Signature != EE_MAGIC || !snap.Head) return RPC_S_INVALID_ARG;
    int count = 0;
    {
        tt::ScopedLock l(g_rpc_ext_lock);
        if (!g_live_ee.count(snap.Head)) return RPC_S_INVALID_ARG;
        EeChain *ch = (EeChain *)snap.Head;
        count = (int)ch->recs.size();
    }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), static_cast<uint32_t>(count))) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI TT_NOSP LONG tt_RpcErrorResetEnumeration(RPC_ERROR_ENUM_HANDLE_ *h)
{
    if (!h || !tt_mem_writable(h, sizeof(*h))) return RPC_S_INVALID_ARG;
    RPC_ERROR_ENUM_HANDLE_ snap{};
    if (!tt_peek_copy(&snap, h, sizeof(snap)) || snap.Signature != EE_MAGIC || !snap.Head) return RPC_S_INVALID_ARG;
    EeChain *ch = (EeChain *)snap.Head;
    {
        tt::ScopedLock l(g_rpc_ext_lock);
        if (!g_live_ee.count(ch)) return RPC_S_INVALID_ARG;
        ch->idx = 0;
    }
    if (!tt::com_poke_ptr_ms(&h->CurrentPos, ch)) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcAsyncRegisterInfo(RPC_ASYNC_STATE_ *as)
{
    async_drain_retired();
    ULONG sig = 0;
    if (!as || !tt_mem_readable(as, sizeof(RPC_ASYNC_STATE_)) || !tt_peek_u32(&as->Signature, &sig) || sig != RPC_ASYNC_SIG)
        return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcRegisterAsyncInfo(RPC_ASYNC_STATE_ *as) { return tt_RpcAsyncRegisterInfo(as); }
static WINAPI LONG tt_RpcBindingInqOption(void *binding, ULONG opt, ULONG_PTR *val)
{
    if (!val || !tt_mem_writable(val, sizeof(ULONG_PTR))) return RPC_S_INVALID_ARG;
    if (!binding || tt_rpc_server_is_valid_binding(binding) != 0) return RPC_S_INVALID_BINDING;
    ULONG_PTR v = (opt == 12 /* RPC_C_OPT_CALL_TIMEOUT */) ? (ULONG_PTR)0xFFFFFFFFu : (ULONG_PTR)0;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(val), reinterpret_cast<void *>(v))) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcCertGeneratePrincipalNameW(const void *cert_ctx, DWORD flags, WCHAR **princ)
{
    (void)flags;
    if (!cert_ctx || !princ || !tt_mem_readable(cert_ctx, sizeof(void *)) || !tt_mem_writable(princ, sizeof(WCHAR *)))
        return RPC_S_INVALID_ARG;
    WCHAR *p = rpc_dup_w("msstd:localhost");
    if (!p) { tt_poke(princ, (WCHAR *)nullptr); return (LONG)RPC_S_OUT_OF_MEMORY_; }
    if (!tt_poke(princ, p)) { tt_heap_free(p); return RPC_S_INVALID_ARG; }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcCertGeneratePrincipalNameA(const void *cert_ctx, DWORD flags, char **princ)
{
    (void)flags;
    if (!cert_ctx || !princ || !tt_mem_readable(cert_ctx, sizeof(void *)) || !tt_mem_writable(princ, sizeof(char *)))
        return RPC_S_INVALID_ARG;
    char *p = rpc_dup_a("msstd:localhost");
    if (!p) { tt_poke(princ, (char *)nullptr); return (LONG)RPC_S_OUT_OF_MEMORY_; }
    if (!tt_poke(princ, p)) { tt_heap_free(p); return RPC_S_INVALID_ARG; }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcFreeAuthorizationContext(void **ctx)
{
    if (!tt::com_clear(ctx)) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI TT_NOSP LONG tt_RpcIfIdVectorFree(void **vec)
{
    void *old_p = nullptr;
    if (!vec || !tt_mem_writable(vec, sizeof(void *)) || !tt_peek_copy(&old_p, vec, sizeof old_p))
        return RPC_S_INVALID_ARG;
    if (old_p) {
        if (!tt::com_clear(vec)) return RPC_S_INVALID_ARG;
        tt_heap_free(old_p);
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcMgmtEpEltInqDone(void **ctx)
{
    void *p = nullptr;
    if (!ctx || !tt_mem_writable(ctx, sizeof(void *)) || !tt_peek_ptr(ctx, &p)) return RPC_S_INVALID_ARG;
    if (!p) return RPC_S_OK_LOCAL;
    EpInqCtx *found = nullptr;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        for (auto it = g_ep_inq_ctxs.begin(); it != g_ep_inq_ctxs.end(); ++it) {
            if (*it == p) {
                found = *it;
                g_ep_inq_ctxs.erase(it);
                break;
            }
        }
    }
    if (!found) return RPC_S_INVALID_ARG;
    found->magic = 0;
    delete found;
    (void)tt::com_clear(ctx);
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcMgmtEpEltInqNextW(void *ctx, void *if_id, void **binding, GUID *obj_uuid, WCHAR **annot)
{
    (void)if_id; (void)obj_uuid;
    if (!ep_inq_valid(ctx)) return RPC_S_INVALID_ARG;
    if (binding) (void)tt::com_clear(binding);
    if (annot) (void)tt::com_clear(annot);
    return (LONG)RPC_S_NO_MORE_ENTRIES_;
}
static WINAPI LONG tt_RpcMgmtEpEltInqNextA(void *ctx, void *if_id, void **binding, GUID *obj_uuid, char **annot)
{
    (void)if_id; (void)obj_uuid;
    if (!ep_inq_valid(ctx)) return RPC_S_INVALID_ARG;
    if (binding) (void)tt::com_clear(binding);
    if (annot) (void)tt::com_clear(annot);
    return (LONG)RPC_S_NO_MORE_ENTRIES_;
}
static WINAPI LONG tt_RpcMgmtEpUnregister(void *ep_binding, void *if_id, void *binding, GUID *obj_uuid)
{
    (void)ep_binding; (void)binding; (void)obj_uuid;
    if (!if_id) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcMgmtInqComTimeout(void *binding, unsigned int *timeout)
{
    (void)binding;
    if (!tt::com_poke_u32_ms(timeout, 5u /* RPC_C_BINDING_DEFAULT_TIMEOUT */)) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcMgmtInqDefaultProtectLevel(ULONG authn_svc, ULONG *level)
{
    (void)authn_svc;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(level), 2u /* RPC_C_PROTECT_LEVEL_CONNECT */)) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcMgmtInqServerPrincNameW(void *binding, ULONG authn_svc, WCHAR **princ)
{
    (void)binding;
    return tt_RpcServerInqDefaultPrincNameW(authn_svc, princ);
}
static WINAPI LONG tt_RpcMgmtInqServerPrincNameA(void *binding, ULONG authn_svc, char **princ)
{
    (void)binding;
    return tt_RpcServerInqDefaultPrincNameA(authn_svc, princ);
}
static WINAPI LONG tt_RpcNsBindingInqEntryNameW(void *binding, ULONG syntax, WCHAR **entry)
{
    (void)syntax;
    if (!entry || !tt::com_clear(entry)) return RPC_S_INVALID_ARG;
    if (!binding || tt_rpc_server_is_valid_binding(binding) != 0) return RPC_S_INVALID_BINDING;
    return 1735 /* RPC_S_NO_ENTRY_NAME */;
}
static WINAPI LONG tt_RpcNsBindingInqEntryNameA(void *binding, ULONG syntax, char **entry)
{
    (void)syntax;
    if (!entry || !tt::com_clear(entry)) return RPC_S_INVALID_ARG;
    if (!binding || tt_rpc_server_is_valid_binding(binding) != 0) return RPC_S_INVALID_BINDING;
    return 1735 /* RPC_S_NO_ENTRY_NAME */;
}
static WINAPI TT_NOSP LONG tt_RpcObjectInqType(const GUID *obj_uuid, GUID *type_uuid)
{
    if (!type_uuid || !tt_mem_writable(type_uuid, sizeof(GUID))) return RPC_S_INVALID_ARG;
    GUID found{};
    if (obj_uuid) {
        GUID key{};
        if (!tt_probe_read_guid(obj_uuid, &key)) return RPC_S_INVALID_ARG;
        tt::ScopedLock l(g_rpc_ext_lock);
        auto it = g_obj_types.find(key);
        if (it != g_obj_types.end()) found = it->second;
    }
    return tt_probe_poke_copy(type_uuid, &found, sizeof(found)) ? RPC_S_OK_LOCAL : RPC_S_INVALID_ARG;
}
static WINAPI LONG tt_RpcObjectSetInqFn(void *fn)
{
    tt::ScopedLock l(g_rpc_ext_lock);
    g_obj_inq_fn = fn;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcServerInqCallAttributesW(void *binding, void *attr)
{
    (void)binding;
    if (!attr || !tt_mem_writable(attr, sizeof(ULONG) * 2)) return RPC_S_INVALID_ARG;
    return RPC_S_NO_CALL_ACTIVE;
}
static WINAPI LONG tt_RpcServerInqCallAttributesA(void *binding, void *attr) { return tt_RpcServerInqCallAttributesW(binding, attr); }
static WINAPI LONG tt_RpcServerInqIf(const GUID *if_uuid, const GUID *mgr_type, void **epv)
{
    (void)if_uuid; (void)mgr_type;
    if (!tt::com_clear(epv)) return RPC_S_INVALID_ARG;
    return 1717 /* RPC_S_UNKNOWN_IF */;
}
static WINAPI LONG tt_RpcServerTestCancel(void *binding)
{
    if (binding && tt_rpc_server_is_valid_binding(binding) != 0) return RPC_S_INVALID_BINDING;
    uint64_t serial = tt_issuer();
    if (!serial) return RPC_S_NO_CALL_ACTIVE;
    tt::SysvScopedLock l(g_rpc_ext_lock);
    if (g_cancelled_serials.erase(serial)) {
        g_cancelled_serials_count.fetch_sub(1, std::memory_order_release);
        return RPC_S_OK_LOCAL;
    }
    return RPC_S_NO_CALL_ACTIVE;
}
static WINAPI LONG tt_RpcTestCancel(void) { return tt_RpcServerTestCancel(nullptr); }
static WINAPI void tt_RpcServerYield(void) {}

static WINAPI LONG tt_RpcServerUseProtseqExA(char *protseq, unsigned int max_calls, void *sd, void *policy)
{
    (void)policy;
    auto fn = api<LONG (WINAPI *)(char *, unsigned int, void *)>("rpcrt4", "RpcServerUseProtseqA");
    return fn ? fn(protseq, max_calls, sd) : RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcServerUseProtseqExW(WCHAR *protseq, unsigned int max_calls, void *sd, void *policy)
{
    (void)policy;
    auto fn = api<LONG (WINAPI *)(WCHAR *, unsigned int, void *)>("rpcrt4", "RpcServerUseProtseqW");
    return fn ? fn(protseq, max_calls, sd) : RPC_S_OK_LOCAL;
}
static bool rpc_policy_valid(const void *policy)
{
    if (!policy) return true;
    unsigned len = 0;
    if (!tt_mem_readable(policy, 12) || !tt_peek_copy(&len, policy, sizeof len)) return false;
    return len == 12u;
}
/* protseq != nullptr: register matching interface endpoints; nullptr: register all supported interface endpoints */
static LONG use_protseq_if_impl(const char *protseq, unsigned int max_calls, void *if_spec, void *sd, void *policy)
{
    if (!rpc_policy_valid(policy)) return 1734 /* RPC_S_INVALID_BOUND */;
    std::string want;
    bool oom = false;
    if (protseq) {
        if (!tt_peek_guest_astr(protseq, want, false, &oom))
            return oom ? RPC_S_OUT_OF_MEMORY_ : RPC_S_INVALID_ARG;
    }
    RPC_INTERFACE_ sp{};
    if (!if_spec || !tt_peek_copy(&sp, if_spec, sizeof sp)) return RPC_S_INVALID_ARG;
    if (sp.Length != sizeof(sp)) return RPC_S_UNKNOWN_IF;
    if (!sp.RpcProtseqEndpointCount || !sp.RpcProtseqEndpoint) return RPC_S_PROTSEQ_NOT_SUPPORTED;
    size_t ep_bytes = 0;
    if (!tt::checked_mul((size_t)sp.RpcProtseqEndpointCount, sizeof(RPC_PROTSEQ_ENDPOINT_), &ep_bytes) ||
        !tt_mem_readable(sp.RpcProtseqEndpoint, ep_bytes))
        return RPC_S_INVALID_ARG;
    auto ieq_ascii = [](const std::string &a, const std::string &b) {
        if (a.size() != b.size()) return false;
        for (size_t k = 0; k < a.size(); k++) {
            unsigned char ca = (unsigned char)a[k], cb = (unsigned char)b[k];
            if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
            if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
            if (ca != cb) return false;
        }
        return true;
    };
    bool any_ok = false;
    LONG last_err = RPC_S_PROTSEQ_NOT_SUPPORTED;
    for (unsigned i = 0; i < sp.RpcProtseqEndpointCount; i++) {
        RPC_PROTSEQ_ENDPOINT_ pe{};
        if (!tt_peek_copy(&pe, &sp.RpcProtseqEndpoint[i], sizeof pe)) return RPC_S_INVALID_ARG;
        if (!pe.RpcProtocolSequence || !pe.Endpoint) continue;
        std::string ps_s, ep_s;
        if (!tt_peek_guest_astr((const char *)pe.RpcProtocolSequence, ps_s, false, &oom) ||
            !tt_peek_guest_astr((const char *)pe.Endpoint, ep_s, false, &oom))
            return oom ? RPC_S_OUT_OF_MEMORY_ : RPC_S_INVALID_ARG;
        if (protseq && !ieq_ascii(ps_s, want)) continue;
        LONG st = tt_RpcServerUseProtseqEpExA(ps_s.c_str(), max_calls, ep_s.c_str(), sd, policy);
        if (!st) any_ok = true;
        else if (protseq || st != RPC_S_PROTSEQ_NOT_SUPPORTED) return st;
        else last_err = st;
    }
    return any_ok ? RPC_S_OK_LOCAL : last_err;
}
static WINAPI LONG tt_RpcServerUseProtseqIfA(char *protseq, unsigned int max_calls, void *if_spec, void *sd)
{
    if (!protseq) return RPC_S_INVALID_RPC_PROTSEQ;
    return use_protseq_if_impl(protseq, max_calls, if_spec, sd, nullptr);
}
static WINAPI LONG tt_RpcServerUseProtseqIfW(WCHAR *protseq, unsigned int max_calls, void *if_spec, void *sd)
{
    if (!protseq) return RPC_S_INVALID_RPC_PROTSEQ;
    std::u16string pw;
    bool oom = false;
    if (!tt_peek_guest_wstr(protseq, pw, false, &oom))
        return oom ? RPC_S_OUT_OF_MEMORY_ : RPC_S_INVALID_ARG;
    std::string ps;
    if (!tt_u16_to_utf8(pw, ps)) return RPC_S_OUT_OF_MEMORY_;
    return use_protseq_if_impl(ps.c_str(), max_calls, if_spec, sd, nullptr);
}
static WINAPI LONG tt_RpcServerUseProtseqIfExA(char *protseq, unsigned int max_calls, void *if_spec, void *sd, void *policy)
{
    if (!rpc_policy_valid(policy)) return 1734 /* RPC_S_INVALID_BOUND */;
    if (!protseq) return RPC_S_INVALID_RPC_PROTSEQ;
    return use_protseq_if_impl(protseq, max_calls, if_spec, sd, policy);
}
static WINAPI LONG tt_RpcServerUseProtseqIfExW(WCHAR *protseq, unsigned int max_calls, void *if_spec, void *sd, void *policy)
{
    if (!rpc_policy_valid(policy)) return 1734 /* RPC_S_INVALID_BOUND */;
    if (!protseq) return RPC_S_INVALID_RPC_PROTSEQ;
    std::u16string pw;
    bool oom = false;
    if (!tt_peek_guest_wstr(protseq, pw, false, &oom))
        return oom ? RPC_S_OUT_OF_MEMORY_ : RPC_S_INVALID_ARG;
    std::string ps;
    if (!tt_u16_to_utf8(pw, ps)) return RPC_S_OUT_OF_MEMORY_;
    return use_protseq_if_impl(ps.c_str(), max_calls, if_spec, sd, policy);
}
static WINAPI TT_NOSP LONG tt_RpcServerUseAllProtseqs(unsigned int max_calls, void *sd)
{
    char lrpc[] = "ncalrpc";
    return tt_RpcServerUseProtseqExA(lrpc, max_calls, sd, nullptr);
}
static WINAPI TT_NOSP LONG tt_RpcServerUseAllProtseqsEx(unsigned int max_calls, void *sd, void *policy)
{
    char lrpc[] = "ncalrpc";
    return tt_RpcServerUseProtseqExA(lrpc, max_calls, sd, policy);
}
static WINAPI LONG tt_RpcServerUseAllProtseqsIf(unsigned int max_calls, void *if_spec, void *sd)
{
    return use_protseq_if_impl(nullptr, max_calls, if_spec, sd, nullptr);
}
static WINAPI LONG tt_RpcServerUseAllProtseqsIfEx(unsigned int max_calls, void *if_spec, void *sd, void *policy)
{
    return use_protseq_if_impl(nullptr, max_calls, if_spec, sd, policy);
}

/* ---- Mes & Ndr missing exports (NdrHardStruct, NdrType, NdrMes, NdrDcomAsync, NdrServer, NdrPartialIgnoreClient live in src/ndr_ext.cpp) ---- */
static WINAPI LONG tt_I_RpcReallocPipeBuffer(RPC_MESSAGE_ *msg, unsigned int new_sz);
static WINAPI LONG tt_MesInqProcEncodingId(void *h, void *if_id, ULONG *proc_num)
{
    (void)if_id;
    if (!h) return RPC_S_INVALID_ARG;
    if (proc_num) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(proc_num), 0u);
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_NdrGetDcomProtocolVersion(void *pmsg, void *ver_out)
{
    (void)pmsg;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ver_out), 0x00070005u) ? RPC_S_OK_LOCAL : RPC_S_INVALID_ARG;
}
static WINAPI void tt_NdrClientInitialize(RPC_MESSAGE_ *msg, void *stub_msg, const void *stub_desc, unsigned int proc_num)
{
    auto fn = api<void (WINAPI *)(RPC_MESSAGE_ *, void *, const void *, unsigned int)>("rpcrt4", "NdrClientInitializeNew");
    if (fn) fn(msg, stub_msg, stub_desc, proc_num);
}
static WINAPI unsigned char *tt_NdrNsGetBuffer(void *sm, ULONG len, void *h)
{
    auto fn = api<unsigned char *(WINAPI *)(void *, ULONG, void *)>("rpcrt4", "NdrGetBuffer");
    return fn ? fn(sm, len, h) : nullptr;
}
static WINAPI unsigned char *tt_NdrNsSendReceive(void *sm, unsigned char *end, void *h)
{
    (void)h;
    auto fn = api<unsigned char *(WINAPI *)(void *, unsigned char *)>("rpcrt4", "NdrSendReceive");
    return fn ? fn(sm, end) : nullptr;
}
static WINAPI void tt_NdrOutInit(void *sm, const unsigned char *fmt, unsigned char **pp)
{
    (void)sm; (void)fmt;
    if (pp) (void)tt::com_clear(pp);
}
static WINAPI void tt_NdrPartialIgnoreServerInitialize(void *sm, void **pp, const unsigned char *fmt)
{
    (void)sm; (void)fmt;
    if (pp) (void)tt::com_clear(pp);
}
static WINAPI TT_NOSP void tt_NdrGetPartialBuffer(void *sm_v)
{
    if (!sm_v || !tt_mem_writable(sm_v, sizeof(MIDL_STUB_MESSAGE_))) return;
    MIDL_STUB_MESSAGE_ *sm = (MIDL_STUB_MESSAGE_ *)sm_v;
    void *rpc_msg_p = nullptr;
    ULONG req = 0;
    if (!tt_peek_ptr(&sm->RpcMsg, &rpc_msg_p) || !tt_peek_u32(&sm->BufferLength, &req)) return;
    RPC_MESSAGE_ *rmsg = (RPC_MESSAGE_ *)rpc_msg_p;
    if (!rmsg || !tt_mem_writable(rmsg, sizeof(RPC_MESSAGE_))) return;
    if (tt_I_RpcReallocPipeBuffer(rmsg, req ? req : 4096u) == RPC_S_OK_LOCAL) {
        void *rbuf = nullptr;
        ULONG rlen = 0;
        if (!tt_peek_ptr(&rmsg->Buffer, &rbuf) || !tt_peek_u32(&rmsg->BufferLength, &rlen)) return;
        uint8_t *buf = (uint8_t *)rbuf;
        uint8_t *end = buf + rlen;
        (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(&sm->Buffer), buf);
        (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(&sm->BufferStart), buf);
        (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(&sm->BufferEnd), end);
        (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&sm->BufferLength), rlen);
    }
}
static WINAPI TT_NOSP void tt_NdrGetPipeBuffer(void *sm_v, ULONG len, void *h)
{
    if (!sm_v || !tt_mem_writable(sm_v, sizeof(MIDL_STUB_MESSAGE_))) return;
    MIDL_STUB_MESSAGE_ *sm = (MIDL_STUB_MESSAGE_ *)sm_v;
    void *rpc_msg_p = nullptr;
    if (!tt_peek_ptr(&sm->RpcMsg, &rpc_msg_p)) return;
    RPC_MESSAGE_ *rmsg = (RPC_MESSAGE_ *)rpc_msg_p;
    if (!rmsg || !tt_mem_writable(rmsg, sizeof(RPC_MESSAGE_))) return;
    if (!tt::com_poke_ptr_ms(&rmsg->Handle, h)) return;
    if (tt_I_RpcReallocPipeBuffer(rmsg, len ? len : 4096u) == RPC_S_OK_LOCAL) {
        void *rbuf = nullptr;
        ULONG rlen = 0;
        if (!tt_peek_ptr(&rmsg->Buffer, &rbuf) || !tt_peek_u32(&rmsg->BufferLength, &rlen)) return;
        uint8_t *buf = (uint8_t *)rbuf;
        uint8_t *end = buf + rlen;
        (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(&sm->Buffer), buf);
        (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(&sm->BufferStart), buf);
        (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(&sm->BufferEnd), end);
        (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&sm->BufferLength), rlen);
    }
}
static WINAPI void tt_NdrPipesInitialize(void *sm_v, void *pipes, const void *desc, char *stack)
{
    (void)desc; (void)stack;
    if (!sm_v || !pipes || !tt_mem_writable(sm_v, sizeof(MIDL_STUB_MESSAGE_))) return;
    tt::SysvScopedLock l(g_rpc_ext_lock);
    NdrPipeState ps;
    ps.stub_msg = sm_v;
    auto it = g_ndr_pipes.find(pipes);
    if (it != g_ndr_pipes.end()) {
        it->second = std::move(ps);
    } else if (rpc_map_can_insert(g_ndr_pipes, 128u)) {
        g_ndr_pipes.emplace(pipes, std::move(ps));
    }
}
static WINAPI void tt_NdrPipesDone(void *sm_v)
{
    if (!sm_v) return;
    tt::SysvScopedLock l(g_rpc_ext_lock);
    for (auto it = g_ndr_pipes.begin(); it != g_ndr_pipes.end(); ) {
        if (it->second.stub_msg == sm_v || it->first == sm_v) {
            it = g_ndr_pipes.erase(it);
        } else ++it;
    }
}
static WINAPI void tt_NdrIsAppDoneWithPipes(void *pipes)
{
    if (!pipes) return;
    bool unfinished = false;
    {
        tt::ScopedLock l(g_rpc_ext_lock);
        auto it = g_ndr_pipes.find(pipes);
        if (it != g_ndr_pipes.end()) {
            if (!it->second.closed && it->second.read_pos < it->second.data.size())
                unfinished = true;
        }
    }
    if (unfinished) {
        auto fn = api<void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *)>("kernel32", "RaiseException");
        if (fn) fn(1831u /* RPC_X_WRONG_PIPE_ORDER */, 0, 0, nullptr);
    }
}
static WINAPI void tt_NdrMarkNextActivePipe(void *pipes, unsigned int dir)
{
    if (!pipes) return;
    tt::ScopedLock l(g_rpc_ext_lock);
    auto it = g_ndr_pipes.find(pipes);
    if (it == g_ndr_pipes.end()) return;
    it->second.active_dir = dir;
    it->second.closed = false;
}
static WINAPI void tt_NdrPipePull(char *state, void *buf, ULONG max_cnt, ULONG *act_cnt)
{
    ULONG zero = 0;
    if (act_cnt && tt_mem_writable(act_cnt, sizeof(ULONG))) (void)tt_poke_copy(act_cnt, &zero, sizeof(zero));
    if (!state || !max_cnt || !buf || !tt_mem_writable(buf, max_cnt)) return;
    tt::TryBuf out;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        auto it = g_ndr_pipes.find(state);
        if (it == g_ndr_pipes.end()) return;
        size_t avail = it->second.data.size() - it->second.read_pos;
        size_t take = avail < (size_t)max_cnt ? avail : (size_t)max_cnt;
        if (take) {
            if (!out.append(it->second.data.data() + it->second.read_pos, take)) return;
            it->second.read_pos += take;
            if (it->second.read_pos == it->second.data.size()) {
                it->second.data = tt::TryBuf{};
                it->second.read_pos = 0;
            }
        }
    }
    if (out.size() && !tt_poke_copy(buf, out.data(), out.size())) return;
    ULONG got = (ULONG)out.size();
    if (act_cnt) (void)tt_poke_copy(act_cnt, &got, sizeof(got));
}
static WINAPI void tt_NdrPipePush(char *state, void *buf, ULONG cnt)
{
    if (!state) return;
    if (cnt > 0 && (!buf || !tt_mem_readable(buf, cnt))) return;
    tt::TryBuf chunk;
    if (cnt > 0) {
        if (!chunk.resize(cnt) || !tt_peek_copy(chunk.data(), buf, cnt)) return;
    }
    tt::SysvScopedLock l(g_rpc_ext_lock);
    auto it = g_ndr_pipes.find(state);
    if (it == g_ndr_pipes.end()) return;
    if (cnt == 0) {
        it->second.closed = true;
    } else {
        (void)it->second.data.append(chunk.data(), chunk.size());
    }
}
static WINAPI void tt_NdrPipeSendReceive(void *sm_v, void *pipes)
{
    if (!sm_v || !tt_mem_writable(sm_v, sizeof(MIDL_STUB_MESSAGE_))) return;
    MIDL_STUB_MESSAGE_ snap;
    if (!tt_peek_copy(&snap, sm_v, sizeof(snap))) return;
    if (snap.RpcMsg) {
        if (!tt_mem_readable(snap.RpcMsg, sizeof(*snap.RpcMsg))) return;
        void *handle = nullptr;
        if (!tt_peek_ptr(&snap.RpcMsg->Handle, &handle)) return;
        if (handle && tt_rpc_server_is_valid_binding(handle) == 0) {
            auto fn = api<unsigned char *(WINAPI *)(void *, unsigned char *)>("rpcrt4", "NdrSendReceive");
            if (fn) fn(sm_v, snap.Buffer);
            return;
        }
    }
    if (!pipes || !snap.BufferStart || !snap.Buffer || snap.Buffer < snap.BufferStart) return;
    size_t len = (size_t)(snap.Buffer - snap.BufferStart);
    if (len == 0 || !tt_mem_readable(snap.BufferStart, len)) return;
    std::unique_ptr<uint8_t[]> payload(new (std::nothrow) uint8_t[len]);
    if (!payload || !tt_peek_copy(payload.get(), snap.BufferStart, len)) return;
    bool reset_buf = false;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        auto it = g_ndr_pipes.find(pipes);
        if (it != g_ndr_pipes.end()) {
            if (it->second.data.append(payload.get(), len)) reset_buf = true;
        }
    }
    if (reset_buf) tt_poke(&((MIDL_STUB_MESSAGE_ *)sm_v)->Buffer, snap.BufferStart);
}
static WINAPI unsigned char *tt_NdrServerInitialize(RPC_MESSAGE_ *msg, void *sm, const void *desc)
{
    auto fn = api<unsigned char *(WINAPI *)(RPC_MESSAGE_ *, void *, const void *)>("rpcrt4", "NdrServerInitializeNew");
    return fn ? fn(msg, sm, desc) : nullptr;
}
static WINAPI void tt_NdrServerInitializePartial(RPC_MESSAGE_ *msg, void *sm, const void *desc, ULONG req) { (void)req; tt_NdrServerInitialize(msg, sm, desc); }
static WINAPI void tt_NdrServerInitializeUnmarshall(void *sm, const void *desc, RPC_MESSAGE_ *msg) { tt_NdrServerInitialize(msg, sm, desc); }
namespace ttrpc_ext_com {
struct IPSF_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateProxy(void *, const GUID &, void **, void **) = 0;
    virtual HRESULT WINAPI CreateStub(const GUID &, void *, void **) = 0;
};
struct TYPEDESC_rpc_ {
    union {
        TYPEDESC_rpc_ *lptdesc;
        void *lpadesc;
        DWORD hreftype;
    };
    WORD vt;
};
struct ARRAYDESC_rpc_ {
    TYPEDESC_rpc_ tdescElem;
    USHORT cDims;
};
struct TYPEATTR_rpc_ {
    GUID guid;
    DWORD lcid;
    DWORD dwReserved;
    LONG memidConstructor;
    LONG memidDestructor;
    WCHAR *lpstrSchema;
    ULONG cbSizeInstance;
    DWORD typekind;
    WORD cFuncs;
    WORD cVars;
    WORD cImplTypes;
    WORD cbSizeVft;
    WORD cbAlignment;
    WORD wTypeFlags;
    WORD wMajorVerNum;
    WORD wMinorVerNum;
    TYPEDESC_rpc_ tdescAlias;
};
struct PARAMDESC_rpc_ {
    void *pparamdescex;
    USHORT wParamFlags;
};
struct ELEMDESC_rpc_ {
    TYPEDESC_rpc_ tdesc;
    PARAMDESC_rpc_ paramdesc;
};
struct FUNCDESC_rpc_ {
    LONG memid;
    LONG *lprgscode;
    ELEMDESC_rpc_ *lprgelemdescParam;
    DWORD funckind;
    DWORD invkind;
    DWORD callconv;
    SHORT cParams;
    SHORT cParamsOpt;
    SHORT oVft;
    SHORT cScodes;
    ELEMDESC_rpc_ elemdescFunc;
    WORD wFuncFlags;
};
struct ITypeInfo_rpc_ : tt::IUnknown {
    virtual HRESULT WINAPI GetTypeAttr(TYPEATTR_rpc_ **ppTypeAttr) = 0;
    virtual HRESULT WINAPI GetTypeComp(void **) = 0;
    virtual HRESULT WINAPI GetFuncDesc(UINT, void **) = 0;
    virtual HRESULT WINAPI GetVarDesc(UINT, void **) = 0;
    virtual HRESULT WINAPI GetNames(LONG, WCHAR **, UINT, UINT *) = 0;
    virtual HRESULT WINAPI GetRefTypeOfImplType(UINT, DWORD *) = 0;
    virtual HRESULT WINAPI GetImplTypeFlags(UINT, INT *) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(WCHAR **, UINT, LONG *) = 0;
    virtual HRESULT WINAPI Invoke(void *, LONG, WORD, void *, void *, void *, UINT *) = 0;
    virtual HRESULT WINAPI GetDocumentation(LONG, WCHAR **, WCHAR **, DWORD *, WCHAR **) = 0;
    virtual HRESULT WINAPI GetDllEntry(LONG, DWORD, WCHAR **, WCHAR **, WORD *) = 0;
    virtual HRESULT WINAPI GetRefTypeInfo(DWORD hRefType, ITypeInfo_rpc_ **ppTInfo) = 0;
    virtual HRESULT WINAPI AddressOfMember(LONG, DWORD, void **) = 0;
    virtual HRESULT WINAPI CreateInstance(void *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI GetMops(LONG, WCHAR **) = 0;
    virtual HRESULT WINAPI GetContainingTypeLib(void **, UINT *) = 0;
    virtual void    WINAPI ReleaseTypeAttr(TYPEATTR_rpc_ *pTypeAttr) = 0;
};
} // namespace ttrpc_ext_com

static WINAPI TT_NOSP HRESULT tt_NdrpCreateProxy(const GUID *riid, void *outer, void **proxy, void **pv)
{
    bool proxy_ok = tt::com_clear(proxy);
    bool pv_ok = tt::com_clear(pv);
    if (!proxy_ok || !pv_ok) return (HRESULT)0x80004003u /* E_POINTER */;
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid)) return (HRESULT)0x80070057u;
    GUID clsid{};
    auto pGetPS = api<HRESULT (WINAPI *)(const GUID &, GUID *)>("ole32", "CoGetPSClsid");
    if (!pGetPS) return (HRESULT)0x80004002u;
    HRESULT hr = pGetPS(iid, &clsid);
    if (hr < 0) return hr;
    static const GUID IID_IPSFactoryBuffer_ = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A } };
    ttrpc_ext_com::IPSF_ *psf = nullptr;
    auto pGetCO = api<HRESULT (WINAPI *)(const GUID &, DWORD, void *, const GUID &, void **)>("ole32", "CoGetClassObject");
    if (!pGetCO) return (HRESULT)0x80004002u;
    hr = pGetCO(clsid, 1, nullptr, IID_IPSFactoryBuffer_, (void **)&psf);
    if (hr < 0 || !psf) return hr < 0 ? hr : (HRESULT)0x80004002u;
    tt::CallRefs refs;
    refs.hold(psf, [](void *p) {
        if (tt_probe_com_slots(p, {2}, false)) {
            tt::AppCall app;
            ((ttrpc_ext_com::IPSF_ *)p)->Release();
        }
    });
    if (tt_probe_com_slots(psf, {3}, false)) {
        tt::AppCall app;
        hr = psf->CreateProxy(outer, iid, proxy, pv);
    } else {
        hr = E_FAIL;
    }
    return hr;
}
static WINAPI TT_NOSP HRESULT tt_rpc_ndr_create_sbuf(const GUID *riid, void *server, void **stub)
{
    if (!tt::com_clear(stub)) return (HRESULT)0x80004003u /* E_POINTER */;
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid)) return (HRESULT)0x80070057u;
    GUID clsid{};
    auto pGetPS = api<HRESULT (WINAPI *)(const GUID &, GUID *)>("ole32", "CoGetPSClsid");
    if (!pGetPS) return (HRESULT)0x80004002u;
    HRESULT hr = pGetPS(iid, &clsid);
    if (hr < 0) return hr;
    static const GUID IID_IPSFactoryBuffer_ = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A } };
    ttrpc_ext_com::IPSF_ *psf = nullptr;
    auto pGetCO = api<HRESULT (WINAPI *)(const GUID &, DWORD, void *, const GUID &, void **)>("ole32", "CoGetClassObject");
    if (!pGetCO) return (HRESULT)0x80004002u;
    hr = pGetCO(clsid, 1, nullptr, IID_IPSFactoryBuffer_, (void **)&psf);
    if (hr < 0 || !psf) return hr < 0 ? hr : (HRESULT)0x80004002u;
    tt::CallRefs refs;
    refs.hold(psf, [](void *p) {
        if (tt_probe_com_slots(p, {2}, false)) {
            tt::AppCall app;
            ((ttrpc_ext_com::IPSF_ *)p)->Release();
        }
    });
    if (tt_probe_com_slots(psf, {4}, false)) {
        tt::AppCall app;
        hr = psf->CreateStub(iid, server, stub);
    } else {
        hr = E_FAIL;
    }
    return hr;
}
struct NdrpTypeCycleKey {
    uintptr_t ti;
    DWORD href;
    bool operator==(const NdrpTypeCycleKey &o) const { return ti == o.ti && href == o.href; }
};
struct NdrpTypeCycleHash {
    size_t operator()(const NdrpTypeCycleKey &k) const {
        return std::hash<uintptr_t>{}(k.ti) ^ (std::hash<DWORD>{}(k.href) * 0x9E3779B9u);
    }
};
struct NdrpResolveState {
    std::unordered_set<uintptr_t> seen_td;
    std::unordered_set<NdrpTypeCycleKey, NdrpTypeCycleHash> seen_alias;
};

static HRESULT ndrp_resolve_typedesc_impl(void *ti, const ttrpc_ext_com::TYPEDESC_rpc_ *td, WORD *vt_out,
                                          NdrpResolveState &st, bool is_guest_td)
{
    if (!td || !vt_out) return (HRESULT)0x80070057u;
    if (tt_stack_ends(65536u)) return (HRESULT)0x80004005u;
    uintptr_t td_key = (uintptr_t)td;
    bool tracked_td = false;
    if (is_guest_td) {
        if (st.seen_td.count(td_key)) return (HRESULT)0x80004005u;
        if (!tt::try_hash_insert_probe(st.seen_td)) return (HRESULT)0x8007000Eu;
        st.seen_td.insert(td_key);
        tracked_td = true;
    }
    struct TdErase {
        NdrpResolveState &st; uintptr_t k; bool on;
        ~TdErase() { if (on) st.seen_td.erase(k); }
    } td_guard{ st, td_key, tracked_td };

    ttrpc_ext_com::TYPEDESC_rpc_ cur{};
    if (is_guest_td) {
        if (!tt_peek_copy(&cur, td, sizeof(cur))) return (HRESULT)0x80070057u;
    } else {
        cur = *td;
    }
    switch (cur.vt) {
    case 0 /* VT_EMPTY */: case 1 /* VT_NULL */: case 2 /* VT_I2 */: case 3 /* VT_I4 */:
    case 4 /* VT_R4 */: case 5 /* VT_R8 */: case 6 /* VT_CY */: case 7 /* VT_DATE */:
    case 8 /* VT_BSTR */: case 9 /* VT_DISPATCH */: case 10 /* VT_ERROR */: case 11 /* VT_BOOL */:
    case 12 /* VT_VARIANT */: case 13 /* VT_UNKNOWN */: case 14 /* VT_DECIMAL */:
    case 16 /* VT_I1 */: case 17 /* VT_UI1 */: case 18 /* VT_UI2 */: case 19 /* VT_UI4 */:
    case 20 /* VT_I8 */: case 21 /* VT_UI8 */: case 24 /* VT_VOID */: case 25 /* VT_HRESULT */:
    case 30 /* VT_LPSTR */: case 31 /* VT_LPWSTR */:
        *vt_out = cur.vt;
        return S_OK;
    case 22 /* VT_INT */: *vt_out = 3 /* VT_I4 */; return S_OK;
    case 23 /* VT_UINT */: *vt_out = 19 /* VT_UI4 */; return S_OK;
    case 26 /* VT_PTR */: {
        ttrpc_ext_com::TYPEDESC_rpc_ pt_copy{};
        if (!cur.lptdesc || !tt_peek_copy(&pt_copy, cur.lptdesc, sizeof(pt_copy)))
            return (HRESULT)0x80070057u;
        uintptr_t child_key = (uintptr_t)cur.lptdesc;
        if (st.seen_td.count(child_key)) return (HRESULT)0x80004005u;
        if (!tt::try_hash_insert_probe(st.seen_td)) return (HRESULT)0x8007000Eu;
        st.seen_td.insert(child_key);
        TdErase child_guard{ st, child_key, true };
        WORD inner = 0;
        HRESULT hr = ndrp_resolve_typedesc_impl(ti, &pt_copy, &inner, st, false);
        if (hr < 0) return hr;
        if (pt_copy.vt == 29 /* VT_USERDEFINED */ && (inner == 9 /* VT_DISPATCH */ || inner == 13 /* VT_UNKNOWN */)) {
            *vt_out = inner;
            return S_OK;
        }
        *vt_out = (WORD)(inner | 0x4000u /* VT_BYREF */);
        return S_OK;
    }
    case 27 /* VT_SAFEARRAY */: {
        if (!cur.lptdesc) return (HRESULT)0x80070057u;
        WORD inner = 0;
        HRESULT hr = ndrp_resolve_typedesc_impl(ti, cur.lptdesc, &inner, st, true);
        if (hr < 0) return hr;
        *vt_out = (WORD)((inner & 0x0FFFu) | 0x2000u /* VT_ARRAY */);
        return S_OK;
    }
    case 28 /* VT_CARRAY */: {
        ttrpc_ext_com::ARRAYDESC_rpc_ ad{};
        if (!cur.lpadesc || !tt_peek_copy(&ad, cur.lpadesc, sizeof(ad)))
            return (HRESULT)0x80070057u;
        uintptr_t elem_key = (uintptr_t)&((const ttrpc_ext_com::ARRAYDESC_rpc_ *)cur.lpadesc)->tdescElem;
        if (st.seen_td.count(elem_key)) return (HRESULT)0x80004005u;
        if (!tt::try_hash_insert_probe(st.seen_td)) return (HRESULT)0x8007000Eu;
        st.seen_td.insert(elem_key);
        TdErase elem_guard{ st, elem_key, true };
        WORD inner = 0;
        HRESULT hr = ndrp_resolve_typedesc_impl(ti, &ad.tdescElem, &inner, st, false);
        if (hr < 0) return hr;
        *vt_out = (WORD)((inner & 0x0FFFu) | 0x2000u /* VT_ARRAY */);
        return S_OK;
    }
    case 29 /* VT_USERDEFINED */: {
        void *grti_fn = nullptr;
        if (!ti || !tt_peek_com_slot(ti, 14, &grti_fn, false)) return (HRESULT)0x80070057u;
        NdrpTypeCycleKey akey{ (uintptr_t)ti, cur.hreftype };
        if (st.seen_alias.count(akey)) return (HRESULT)0x80004005u;
        if (!tt::try_hash_insert_probe(st.seen_alias)) return (HRESULT)0x8007000Eu;
        st.seen_alias.insert(akey);
        struct AliasErase {
            NdrpResolveState &st; NdrpTypeCycleKey k;
            ~AliasErase() { st.seen_alias.erase(k); }
        } alias_guard{ st, akey };
        ttrpc_ext_com::ITypeInfo_rpc_ *ref_ti = nullptr;
        HRESULT hr;
        {
            tt::AppCall app;
            hr = ((HRESULT (WINAPI *)(void *, DWORD, ttrpc_ext_com::ITypeInfo_rpc_ **))grti_fn)(ti, cur.hreftype, &ref_ti);
        }
        if (hr < 0 || !ref_ti) return hr < 0 ? hr : (HRESULT)0x80004005u;
        tt::CallRefs refs;
        refs.hold(ref_ti, [](void *p) {
            void *rf = nullptr;
            if (tt_peek_com_slot(p, 2, &rf, false)) {
                tt::AppCall app;
                ((ULONG (WINAPI *)(void *))rf)(p);
            }
        });
        void *gta_fn = nullptr, *rta_fn = nullptr;
        if (!tt_peek_com_slot(ref_ti, 3, &gta_fn, false) || !tt_peek_com_slot(ref_ti, 19, &rta_fn, false))
            return (HRESULT)0x80004005u;
        ttrpc_ext_com::TYPEATTR_rpc_ *ta = nullptr;
        {
            tt::AppCall app;
            hr = ((HRESULT (WINAPI *)(void *, ttrpc_ext_com::TYPEATTR_rpc_ **))gta_fn)(ref_ti, &ta);
        }
        if (hr < 0 || !ta) return hr < 0 ? hr : (HRESULT)0x80004005u;
        ttrpc_ext_com::TYPEATTR_rpc_ ta_snap{};
        bool ta_ok = tt_peek_copy(&ta_snap, ta, sizeof(ta_snap));
        {
            tt::AppCall app;
            ((void (WINAPI *)(void *, ttrpc_ext_com::TYPEATTR_rpc_ *))rta_fn)(ref_ti, ta);
        }
        if (!ta_ok) return (HRESULT)0x80004005u;
        DWORD tk = ta_snap.typekind;
        ttrpc_ext_com::TYPEDESC_rpc_ alias = ta_snap.tdescAlias;
        if (tk == 0 /* TKIND_ENUM */) { *vt_out = 3 /* VT_I4 */; return S_OK; }
        if (tk == 1 /* TKIND_RECORD */) { *vt_out = 36 /* VT_RECORD */; return S_OK; }
        if (tk == 3 /* TKIND_INTERFACE */) { *vt_out = 13 /* VT_UNKNOWN */; return S_OK; }
        if (tk == 4 /* TKIND_DISPATCH */) { *vt_out = 9 /* VT_DISPATCH */; return S_OK; }
        if (tk == 6 /* TKIND_ALIAS */) return ndrp_resolve_typedesc_impl(ref_ti, &alias, vt_out, st, false);
        return (HRESULT)0x80028019u /* TYPE_E_BADMODULEKIND */;
    }
    default:
        return (HRESULT)0x80020008u /* DISP_E_BADVARTYPE */;
    }
}
static HRESULT ndrp_resolve_typedesc(void *ti, const ttrpc_ext_com::TYPEDESC_rpc_ *td, WORD *vt_out)
{
    NdrpResolveState st;
    return ndrp_resolve_typedesc_impl(ti, td, vt_out, st, true);
}

static uint8_t ndrp_vt_to_fc(WORD vt)
{
    switch (vt & 0x0FFFu) {
    case 16 /* VT_I1 */: case 17 /* VT_UI1 */: return 0x02u; /* FC_CHAR */
    case 2  /* VT_I2 */: case 18 /* VT_UI2 */: case 11 /* VT_BOOL */: return 0x06u; /* FC_SHORT */
    case 4  /* VT_R4 */: return 0x0Au; /* FC_FLOAT */
    case 5  /* VT_R8 */: case 7 /* VT_DATE */: return 0x0Cu; /* FC_DOUBLE */
    case 20 /* VT_I8 */: case 21 /* VT_UI8 */: case 6 /* VT_CY */: return 0x0Bu; /* FC_HYPER */
    default: return 0x08u; /* FC_LONG */
    }
}

static WINAPI HRESULT tt_NdrpGetProcFormatString(void *cookie, void *ti, void *fd_p, USHORT m, void *p1, USHORT *p2)
{
    USHORT zero = 0;
    if (p2) tt_poke_copy(p2, &zero, sizeof(zero));
    if (!cookie || !fd_p || !p1 || !p2 || !tt_mem_writable(p2, sizeof(USHORT)))
        return (HRESULT)0x80070057u;
    ttrpc_ext_com::FUNCDESC_rpc_ fd{};
    if (!tt_peek_copy(&fd, fd_p, sizeof(fd)))
        return (HRESULT)0x80070057u;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        if (!g_typegen_cookies.count(cookie)) return (HRESULT)0x80070057u;
    }
    if (fd.cParams < 0) return (HRESULT)0x80070057u;
    size_t nparams = (size_t)fd.cParams;
    size_t elem_bytes = 0;
    std::vector<ttrpc_ext_com::ELEMDESC_rpc_> param_snap;
    if (nparams) {
        if (!fd.lprgelemdescParam ||
            !tt::checked_mul(nparams, sizeof(ttrpc_ext_com::ELEMDESC_rpc_), &elem_bytes) ||
            !tt_mem_readable(fd.lprgelemdescParam, elem_bytes))
            return (HRESULT)0x80070057u;
        if (!tt::try_vec_grow(param_snap, nparams)) return (HRESULT)0x8007000Eu;
        param_snap.resize(nparams);
        if (!tt_probe_peek_copy(param_snap.data(), fd.lprgelemdescParam, elem_bytes))
            return (HRESULT)0x80070057u;
    }

    /* Compact /Oicf object proc format: 16B header + 8B ext + 6B*(nparams+1) */
    std::vector<uint8_t> out;
    size_t est = 0;
    if (!tt::checked_mul(nparams + 1u, (size_t)6u, &est) || !tt::checked_add(est, (size_t)24u, &est) ||
        est > 0xFFFFu || !tt::try_vec_grow(out, est))
        return (HRESULT)0x8007000Eu;
    auto push8  = [&](uint8_t v)  { out.push_back(v); };
    auto push16 = [&](uint16_t v) { out.push_back((uint8_t)(v & 0xFFu)); out.push_back((uint8_t)(v >> 8)); };
    auto push32 = [&](uint32_t v) { push16((uint16_t)(v & 0xFFFFu)); push16((uint16_t)(v >> 16)); };

    size_t slot_sz = sizeof(void *);
    uint16_t stack_sz = (uint16_t)((1u + nparams + 1u) * slot_sz);
    push8(0x33u /* FC_AUTO_HANDLE */);
    push8(0x6Cu /* Oi_OBJECT_PROC | Oi_OBJ_USE_V2_INTERPRETER | Oi_HAS_RPCFLAGS */);
    push32(0u /* RpcFlags */);
    push16(m /* ProcNum */);
    push16(stack_sz);
    push16(0u /* ClientBuf */);
    push16(0u /* ServerBuf */);
    push8(0x47u /* ServerMustSize | ClientMustSize | HasReturn | HasExtensions */);
    push8((uint8_t)(nparams + 1u > 255u ? 255u : nparams + 1u));
    /* Win32/64 extension header (8 bytes) */
    push8(8u); push8(0u); push16(0u); push16(0u); push16(0u);

    uint16_t cur_off = (uint16_t)slot_sz; /* offset 0 is 'this' */
    for (size_t i = 0; i < nparams; i++) {
        const auto &el = param_snap[i];
        WORD vt = 3 /* VT_I4 */;
        HRESULT thr = ndrp_resolve_typedesc(ti, &el.tdesc, &vt);
        if (thr < 0) return thr;
        USHORT pf = el.paramdesc.wParamFlags;
        uint16_t attr = 0x0040u /* IsBasetype */;
        if ((pf & 0x01u /* PARAMFLAG_FIN */) || !(pf & 0x02u)) attr |= 0x0008u /* IsIn */;
        if (pf & 0x02u /* PARAMFLAG_FOUT */) attr |= 0x0010u /* IsOut */;
        if (vt & 0x4000u /* VT_BYREF */) attr |= 0x0100u /* IsSimpleRef */;
        push16(attr);
        push16(cur_off);
        push16((uint16_t)ndrp_vt_to_fc(vt));
        cur_off = (uint16_t)(cur_off + slot_sz);
    }
    /* Return value descriptor */
    WORD ret_vt = 25 /* VT_HRESULT */;
    HRESULT rthr = ndrp_resolve_typedesc(ti, &fd.elemdescFunc.tdesc, &ret_vt);
    if (rthr < 0) return rthr;
    push16(0x0070u /* IsOut | IsReturn | IsBasetype */);
    push16(cur_off);
    push16((uint16_t)ndrp_vt_to_fc(ret_vt));

    if (!tt_probe_poke_copy(p1, out.data(), out.size())) return (HRESULT)0x80070057u;
    USHORT out_len = (USHORT)out.size();
    if (!tt_poke_copy(p2, &out_len, sizeof(out_len))) return (HRESULT)0x80070057u;
    return S_OK;
}
static WINAPI HRESULT tt_NdrpGetTypeFormatString(void *cookie, void **fmt, USHORT *len)
{
    void *nul = nullptr;
    USHORT zlen = 0;
    bool fmt_ok = fmt && tt_probe_poke_copy(fmt, &nul, sizeof nul);
    bool len_ok = len && tt_probe_poke_copy(len, &zlen, sizeof zlen);
    if (!fmt_ok || !len_ok) return (HRESULT)0x80004003u /* E_POINTER */;
    if (!cookie) return (HRESULT)0x80070057u;
    std::vector<uint8_t> copy;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        if (!g_typegen_cookies.count(cookie)) return (HRESULT)0x80070057u;
        const auto &src = ((TypeGenCookieObj *)cookie)->fmt;
        if (!src.empty()) {
            if (!tt::try_vec_grow(copy, src.size())) return (HRESULT)0x8007000Eu;
            copy.assign(src.begin(), src.end());
        }
    }
    size_t sz = copy.empty() ? 2u : copy.size();
    void *buf = tt_heap_alloc(sz, true);
    if (!buf) return (HRESULT)0x8007000Eu;
    if (!copy.empty()) memcpy(buf, copy.data(), copy.size());
    bool reg_ok = false;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        if (rpc_map_can_insert(g_typegen_fmts, 64u)) {
            g_typegen_fmts.insert(buf);
            reg_ok = true;
        }
    }
    if (!reg_ok) { tt_heap_free(buf); return (HRESULT)0x8007000Eu; }
    USHORT out_len = (USHORT)(sz > 0xFFFFu ? 0xFFFFu : sz);
    if (!tt_probe_poke_copy(len, &out_len, sizeof out_len) ||
        !tt_probe_poke_copy(fmt, &buf, sizeof buf)) {
        (void)tt_probe_poke_copy(len, &zlen, sizeof zlen);
        bool erased = false;
        {
            tt::SysvScopedLock l(g_rpc_ext_lock);
            erased = g_typegen_fmts.erase(buf) > 0;
        }
        if (erased) tt_heap_free(buf);
        return (HRESULT)0x80004003u /* E_POINTER */;
    }
    return S_OK;
}
static WINAPI HRESULT tt_NdrpGetTypeGenCookie(void **cookie)
{
    void *nul = nullptr;
    if (!cookie || !tt_probe_poke_copy(cookie, &nul, sizeof nul)) return (HRESULT)0x80070057u;
    TypeGenCookieObj *c = new (std::nothrow) TypeGenCookieObj{};
    if (!c) return (HRESULT)0x8007000Eu;
    bool reg_ok = false;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        if (rpc_map_can_insert(g_typegen_cookies, 64u)) {
            g_typegen_cookies.insert(c);
            reg_ok = true;
        }
    }
    if (!reg_ok) { delete c; return (HRESULT)0x8007000Eu; }
    void *out_p = c;
    if (!tt_probe_poke_copy(cookie, &out_p, sizeof out_p)) {
        bool erased = false;
        {
            tt::SysvScopedLock l(g_rpc_ext_lock);
            erased = g_typegen_cookies.erase(c) > 0;
        }
        if (erased) delete c;
        return (HRESULT)0x80070057u;
    }
    return S_OK;
}
static WINAPI HRESULT tt_NdrpReleaseTypeFormatString(void *fmt)
{
    if (!fmt) return S_OK;
    bool owned = false;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        auto it = g_typegen_fmts.find(fmt);
        if (it != g_typegen_fmts.end()) { g_typegen_fmts.erase(it); owned = true; }
    }
    if (owned) tt_heap_free(fmt);
    return S_OK;
}
static WINAPI HRESULT tt_NdrpReleaseTypeGenCookie(void *cookie)
{
    if (!cookie) return (HRESULT)0x80070057u;
    bool owned = false;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        auto it = g_typegen_cookies.find(cookie);
        if (it != g_typegen_cookies.end()) { g_typegen_cookies.erase(it); owned = true; }
    }
    if (!owned) return (HRESULT)0x80070057u;
    TypeGenCookieObj *c = (TypeGenCookieObj *)cookie;
    c->magic = 0;
    delete c;
    return S_OK;
}
static WINAPI HRESULT tt_NdrpVarVtOfTypeDesc(void *ti, void *td, WORD *vt)
{
    WORD zero = 0;
    if (!vt || !tt_poke_copy(vt, &zero, sizeof(zero))) return (HRESULT)0x80004003u /* E_POINTER */;
    if (!td) return (HRESULT)0x80070057u;
    WORD v = 0;
    HRESULT hr = ndrp_resolve_typedesc(ti, (const ttrpc_ext_com::TYPEDESC_rpc_ *)td, &v);
    if (hr >= 0 && !tt_poke_copy(vt, &v, sizeof(v))) return (HRESULT)0x80004003u;
    return hr;
}

/* ---- Remaining 54 I_Rpc* internal exports (exact librpcrt4.a @N) ---- */
static WINAPI void *tt_I_RpcBCacheAllocate(unsigned int sz) { return tt_I_RpcAllocate(sz); }
static WINAPI void tt_I_RpcBCacheFree(void *p) { tt_I_RpcFree(p); }
static WINAPI LONG tt_I_RpcBindingCopy(void *src, void **dst)
{
    auto fn = api<LONG (WINAPI *)(void *, void **)>("rpcrt4", "RpcBindingCopy");
    return fn ? fn(src, dst) : RPC_S_INVALID_BINDING;
}
static WINAPI LONG tt_I_RpcBindingInqConnId(void *binding, void **conn_id, int *pf_first)
{
    if (conn_id) (void)tt::com_poke_ptr_ms(conn_id, binding);
    if (pf_first) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pf_first), 0u);
    return binding ? RPC_S_OK_LOCAL : RPC_S_INVALID_BINDING;
}
static WINAPI LONG tt_I_RpcBindingInqDynamicEndPointW(void *binding, WCHAR **ep)
{
    (void)binding;
    if (!tt::com_clear(ep)) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcBindingInqDynamicEndPointA(void *binding, char **ep)
{
    (void)binding;
    if (!tt::com_clear(ep)) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcBindingInqDynamicEndPoint(void *binding, char **ep) { return tt_I_RpcBindingInqDynamicEndPointA(binding, ep); }
static WINAPI LONG tt_I_RpcBindingInqSecurityContext(void *binding, void **sec_ctx)
{
    if (!tt::com_clear(sec_ctx)) return RPC_S_INVALID_ARG;
    return binding ? RPC_S_NO_CALL_ACTIVE : RPC_S_INVALID_BINDING;
}
static WINAPI LONG tt_I_RpcBindingInqWireIdForSnego(void *binding, unsigned char *wire_id)
{
    if (!wire_id || !tt_poke_zero(wire_id, 1)) return RPC_S_INVALID_ARG;
    return binding ? RPC_S_OK_LOCAL : RPC_S_INVALID_BINDING;
}
static WINAPI LONG tt_I_RpcBindingIsClientLocal(void *binding, unsigned int *is_local)
{
    (void)binding;
    if (!tt::com_poke_u32_ms(is_local, 1u)) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcBindingToStaticStringBindingW(void *binding, WCHAR **str_binding)
{
    auto fn = api<LONG (WINAPI *)(void *, WCHAR **)>("rpcrt4", "RpcBindingToStringBindingW");
    return fn ? fn(binding, str_binding) : RPC_S_INVALID_BINDING;
}
static WINAPI void tt_I_RpcRequestMutex(void **m)
{
    if (!m || !tt_mem_writable(m, sizeof(void *))) return;
    std::shared_ptr<RpcMutexObj> obj;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        void *cur = nullptr;
        if (!tt_peek_ptr(m, &cur)) return;
        if (!cur) {
            obj = tt::try_make_shared<RpcMutexObj>();
            if (!obj || !rpc_map_can_insert(g_rpc_mutexes, 64u)) return;
            void *key = obj.get();
            if (!tt_poke(m, key)) return;
            g_rpc_mutexes.emplace(key, obj);
        } else {
            auto it = g_rpc_mutexes.find(cur);
            if (it != g_rpc_mutexes.end()) obj = it->second;
        }
    }
    if (obj) pthread_mutex_lock(&obj->mu);
}
static WINAPI void tt_I_RpcClearMutex(void *m)
{
    std::shared_ptr<RpcMutexObj> obj;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        auto it = g_rpc_mutexes.find(m);
        if (it != g_rpc_mutexes.end()) obj = it->second;
    }
    if (obj) pthread_mutex_unlock(&obj->mu);
}
static WINAPI void tt_I_RpcDeleteMutex(void *m)
{
    std::shared_ptr<RpcMutexObj> obj;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        auto it = g_rpc_mutexes.find(m);
        if (it != g_rpc_mutexes.end()) { obj = std::move(it->second); g_rpc_mutexes.erase(it); }
    }
    /* obj destroys outside g_rpc_ext_lock once all concurrent Request/Clear refs drop */
}
static WINAPI LONG tt_I_RpcConnectionInqSockBuffSize(ULONG *recv_sz, ULONG *send_sz)
{
    ULONG r = 0, s = 0;
    {
        tt::ScopedLock l(g_rpc_ext_lock);
        r = g_sock_recv_buf;
        s = g_sock_send_buf;
    }
    if (recv_sz) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(recv_sz), r);
    if (send_sz) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(send_sz), s);
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcConnectionSetSockBuffSize(ULONG recv_sz, ULONG send_sz)
{
    tt::ScopedLock l(g_rpc_ext_lock);
    if (recv_sz) g_sock_recv_buf = recv_sz;
    if (send_sz) g_sock_send_buf = send_sz;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcEnableWmiTrace(void *fn, void *arg)
{
    tt::ScopedLock l(g_rpc_ext_lock);
    g_wmi_trace_fn = fn;
    g_wmi_trace_arg = arg;
    return RPC_S_OK_LOCAL;
}
static WINAPI void tt_I_RpcFreePipeBuffer(RPC_MESSAGE_ *msg)
{
    void *buf = nullptr;
    if (!msg || !tt_probe_peek_copy(&buf, &msg->Buffer, sizeof buf) || !buf) return;
    void *nul = nullptr;
    unsigned int zlen = 0;
    if (tt_probe_poke_copy(&msg->Buffer, &nul, sizeof nul)) {
        (void)tt_probe_poke_copy(&msg->BufferLength, &zlen, sizeof zlen);
        ndr::rpc_free_buf(buf);
    }
}
static WINAPI LONG tt_I_RpcReallocPipeBuffer(RPC_MESSAGE_ *msg, unsigned int new_sz)
{
    if (!msg) return RPC_S_INVALID_ARG;
    RPC_MESSAGE_ snap{};
    if (!tt_peek_copy(&snap, msg, sizeof(snap)) || !tt_mem_writable(msg, sizeof(*msg))) return RPC_S_INVALID_ARG;
    if (new_sz > 0x7FFFFFF0u) return (LONG)RPC_S_OUT_OF_MEMORY_;
    void *old_buf = snap.Buffer;
    unsigned int cp = 0;
    if (old_buf) {
        cp = snap.BufferLength < new_sz ? snap.BufferLength : new_sz;
        if (cp && !tt_mem_readable(old_buf, cp)) return RPC_S_INVALID_ARG;
    }
    void *nb = ndr::rpc_alloc_buf((size_t)new_sz + 8);
    if (!nb) return (LONG)RPC_S_OUT_OF_MEMORY_;
    if (old_buf && cp && !tt_peek_copy(nb, old_buf, cp)) {
        ndr::rpc_free_buf(nb);
        return RPC_S_INVALID_ARG;
    }
    if (!tt_poke_copy(&msg->BufferLength, &new_sz, sizeof(new_sz))) {
        ndr::rpc_free_buf(nb);
        return RPC_S_INVALID_ARG;
    }
    if (!tt_poke_copy(&msg->Buffer, &nb, sizeof(nb))) {
        tt_poke_copy(&msg->BufferLength, &snap.BufferLength, sizeof(snap.BufferLength));
        ndr::rpc_free_buf(nb);
        return RPC_S_INVALID_ARG;
    }
    if (old_buf) ndr::rpc_free_buf(old_buf);
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcGetBufferWithObject(RPC_MESSAGE_ *msg, GUID *obj_uuid)
{
    (void)obj_uuid;
    auto fn = api<LONG (WINAPI *)(RPC_MESSAGE_ *)>("rpcrt4", "I_RpcGetBuffer");
    return fn ? fn(msg) : RPC_S_INVALID_ARG;
}
static WINAPI LONG tt_I_RpcGetExtendedError(void)
{
    return t_ee_records.empty() ? RPC_S_OK_LOCAL : (LONG)t_ee_records.back().status;
}
static WINAPI LONG tt_I_RpcIfInqTransferSyntaxes(void *if_h, RPC_SYNTAX_IDENTIFIER_ *syntaxes, unsigned int sz, unsigned int *cnt)
{
    (void)if_h; (void)syntaxes; (void)sz;
    if (cnt) (void)tt::com_poke_u32_ms(cnt, 0u);
    return RPC_S_OK_LOCAL;
}
static WINAPI void tt_I_RpcLogEvent(unsigned char sub, unsigned char verb, void *obj, void *sub_obj, ULONG status, int ext, ULONG flags)
{
    tt::SysvScopedLock l(g_rpc_ext_lock);
    if (tt::try_vec_grow(g_rpc_event_log, g_rpc_event_log.size() + 1))
        g_rpc_event_log.push_back(RpcLogEventRec{ sub, verb, obj, sub_obj, status, ext, flags });
}
static WINAPI LONG tt_I_RpcNsBindingSetEntryNameW(void *binding, ULONG syntax, WCHAR *name)
{
    /* RPC Name Service was removed in Vista+; Win11 returns RPC_S_CANNOT_SUPPORT (1764). */
    (void)binding; (void)syntax; (void)name;
    return RPC_S_CANNOT_SUPPORT;
}
static WINAPI LONG tt_I_RpcNsBindingSetEntryNameA(void *binding, ULONG syntax, char *name)
{
    (void)binding; (void)syntax; (void)name;
    return RPC_S_CANNOT_SUPPORT;
}
static WINAPI LONG tt_I_RpcNsBindingSetEntryName(void *binding, ULONG syntax, WCHAR *name)
{
    return tt_I_RpcNsBindingSetEntryNameW(binding, syntax, name);
}
static WINAPI LONG tt_I_RpcNsInterfaceExported(ULONG syntax, WCHAR *name, void *if_spec)
{
    if (!name || !if_spec || !tt_mem_readable(if_spec, sizeof(ULONG))) return RPC_S_INVALID_ARG;
    std::u16string ws;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, ws, false, &oom))
        return oom ? RPC_S_OUT_OF_MEMORY_ : RPC_S_INVALID_ARG;
    if (ws.empty()) return RPC_S_INVALID_ARG;
    tt::U8 u8((const WCHAR *)ws.c_str());
    if (!u8.c_str()) return RPC_S_OUT_OF_MEMORY_;
    char pfx[24];
    int pn = snprintf(pfx, sizeof pfx, "%u:", (unsigned)syntax);
    size_t ulen = strlen(u8.c_str()), klen = 0;
    std::string key;
    if (pn < 0 || !tt::checked_add((size_t)pn, ulen, &klen) || !tt::try_str_reserve(key, klen))
        return RPC_S_OUT_OF_MEMORY_;
    key.assign(pfx, (size_t)pn);
    key.append(u8.c_str(), ulen);
    tt::SysvScopedLock l(g_rpc_ext_lock);
    auto it = g_ns_exported_ifs.find(key);
    if (it == g_ns_exported_ifs.end()) {
        std::unordered_set<void *> s;
        if (!rpc_map_can_insert(s, 64u)) return RPC_S_OUT_OF_MEMORY_;
        s.insert(if_spec);
        size_t kb = 0;
        if (!tt::checked_add(key.size(), (size_t)65u, &kb) ||
            !rpc_map_can_insert(g_ns_exported_ifs, kb))
            return RPC_S_OUT_OF_MEMORY_;
        g_ns_exported_ifs.emplace(std::move(key), std::move(s));
    } else if (it->second.find(if_spec) == it->second.end()) {
        if (!rpc_map_can_insert(it->second, 64u)) return RPC_S_OUT_OF_MEMORY_;
        it->second.insert(if_spec);
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcNsInterfaceUnexported(ULONG syntax, WCHAR *name, void *if_spec)
{
    if (!name || !if_spec) return RPC_S_INVALID_ARG;
    std::u16string ws;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, ws, false, &oom))
        return oom ? RPC_S_OUT_OF_MEMORY_ : RPC_S_INVALID_ARG;
    if (ws.empty()) return RPC_S_INVALID_ARG;
    tt::U8 u8((const WCHAR *)ws.c_str());
    if (!u8.c_str()) return RPC_S_OUT_OF_MEMORY_;
    char pfx[24];
    int pn = snprintf(pfx, sizeof pfx, "%u:", (unsigned)syntax);
    size_t ulen = strlen(u8.c_str()), klen = 0;
    std::string key;
    if (pn < 0 || !tt::checked_add((size_t)pn, ulen, &klen) || !tt::try_str_reserve(key, klen))
        return RPC_S_OUT_OF_MEMORY_;
    key.assign(pfx, (size_t)pn);
    key.append(u8.c_str(), ulen);
    tt::SysvScopedLock l(g_rpc_ext_lock);
    auto it = g_ns_exported_ifs.find(key);
    if (it == g_ns_exported_ifs.end() || !it->second.erase(if_spec))
        return 1735 /* RPC_S_NO_ENTRY_NAME */;
    if (it->second.empty()) g_ns_exported_ifs.erase(it);
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcParseSecurity(WCHAR *sec, void *qos)
{
    (void)sec;
    if (!qos || !tt_mem_writable(qos, sizeof(ULONG))) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI void tt_I_RpcPauseExecution(ULONG ms)
{
    auto fn = api<void (WINAPI *)(DWORD)>("kernel32", "Sleep");
    if (fn) fn((DWORD)ms);
}
static WINAPI LONG tt_I_RpcProxyNewConnection(DWORD flags, WCHAR *srv, WCHAR *port, void *ctx, void *cb, void **conn)
{
    (void)flags; (void)srv; (void)port; (void)ctx; (void)cb;
    if (conn) (void)tt::com_clear(conn);
    return RPC_S_CANNOT_SUPPORT;
}
static WINAPI LONG tt_I_RpcSetAsyncHandle(RPC_MESSAGE_ *msg, RPC_ASYNC_STATE_ *as) { return tt_I_RpcAsyncSetHandle(msg, as); }
static WINAPI void tt_I_RpcSsDontSerializeContext(void) { tt_RpcSsDontSerializeContext(); }
static WINAPI LONG tt_I_RpcSystemFunction001(unsigned char *data, unsigned char *key, unsigned char *out)
{
    /* Win11 26100 rpcrt4!I_RpcSystemFunction001 returns RPC_S_CANNOT_SUPPORT (0x6E4) without modifying out. */
    (void)data; (void)key; (void)out;
    return RPC_S_CANNOT_SUPPORT;
}
static WINAPI TT_NOSP LONG tt_I_RpcServerAllocateIpPort(DWORD flags, USHORT *port)
{
    (void)flags;
    if (!port || !tt_mem_writable(port, sizeof(USHORT))) return RPC_S_INVALID_ARG;
    USHORT p = 0;
    {
        tt::ScopedLock l(g_rpc_ext_lock);
        p = g_next_ip_port++;
        if (g_next_ip_port < 49152) g_next_ip_port = 49152;
    }
    return tt_probe_poke_copy(port, &p, sizeof p) ? RPC_S_OK_LOCAL : RPC_S_INVALID_ARG;
}
static WINAPI void *tt_I_RpcServerInqAddressChangeFn(void) { tt::ScopedLock l(g_rpc_ext_lock); return g_addr_change_fn; }
static WINAPI LONG tt_I_RpcServerSetAddressChangeFn(void *fn) { tt::ScopedLock l(g_rpc_ext_lock); g_addr_change_fn = fn; return RPC_S_OK_LOCAL; }
static WINAPI LONG tt_I_RpcServerInqLocalConnAddress(void *binding, void *buf, ULONG *sz, ULONG *fmt)
{
    (void)binding; (void)buf;
    if (sz) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(sz), 0u);
    if (fmt) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fmt), 0u);
    return RPC_S_NO_CALL_ACTIVE;
}
static WINAPI LONG tt_I_RpcServerInqTransportType(unsigned int *type)
{
    if (!tt::com_poke_u32_ms(type, 4u /* TRANSPORT_TYPE_LPC */)) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcServerRegisterForwardFunction(void *fn) { tt::ScopedLock l(g_rpc_ext_lock); g_forward_fn = fn; return RPC_S_OK_LOCAL; }
static WINAPI LONG tt_I_RpcServerUseProtseq2A(char *net_addr, char *protseq, unsigned int max_calls, void *sd, void *policy)
{
    (void)net_addr;
    return tt_RpcServerUseProtseqExA(protseq, max_calls, sd, policy);
}
static WINAPI LONG tt_I_RpcServerUseProtseq2W(WCHAR *net_addr, WCHAR *protseq, unsigned int max_calls, void *sd, void *policy)
{
    (void)net_addr;
    return tt_RpcServerUseProtseqExW(protseq, max_calls, sd, policy);
}
static WINAPI LONG tt_I_RpcServerUseProtseqEp2A(char *net_addr, char *protseq, unsigned int max_calls, char *ep, void *sd, void *policy)
{
    (void)net_addr;
    return tt_RpcServerUseProtseqEpExA(protseq, max_calls, ep, sd, policy);
}
static WINAPI LONG tt_I_RpcServerUseProtseqEp2W(WCHAR *net_addr, WCHAR *protseq, unsigned int max_calls, WCHAR *ep, void *sd, void *policy)
{
    (void)net_addr;
    return tt_RpcServerUseProtseqEpExW(protseq, max_calls, ep, sd, policy);
}
static WINAPI void *tt_I_RpcTransConnectionAllocatePacket(void *conn, unsigned int sz) { (void)conn; return tt_I_RpcAllocate(sz); }
static WINAPI void tt_I_RpcTransConnectionFreePacket(void *conn, void *pkt) { (void)conn; tt_I_RpcFree(pkt); }
static WINAPI TT_NOSP LONG tt_I_RpcTransConnectionReallocPacket(void *conn, void **pkt, unsigned int old_sz, unsigned int new_sz)
{
    (void)conn;
    void *old_p = nullptr;
    if (!pkt || !tt_mem_writable(pkt, sizeof(void *)) || !tt_peek_copy(&old_p, pkt, sizeof old_p))
        return RPC_S_INVALID_ARG;
    unsigned int cp = 0;
    if (old_p) {
        cp = old_sz < new_sz ? old_sz : new_sz;
        if (cp && !tt_mem_readable(old_p, cp)) return RPC_S_INVALID_ARG;
    }
    void *nb = tt_I_RpcAllocate(new_sz);
    if (!nb) return (LONG)RPC_S_OUT_OF_MEMORY_;
    if (old_p && cp && !tt_peek_copy(nb, old_p, cp)) {
        tt_I_RpcFree(nb);
        return RPC_S_INVALID_ARG;
    }
    if (!tt_poke(pkt, nb)) {
        tt_I_RpcFree(nb);
        return RPC_S_INVALID_ARG;
    }
    if (old_p) tt_I_RpcFree(old_p);
    return RPC_S_OK_LOCAL;
}
static WINAPI TT_NOSP LONG tt_I_RpcTransDatagramAllocate(void *ep, void **buf, unsigned int *len, void **addr)
{
    (void)ep;
    unsigned int req = 0;
    if (!buf || !len || !tt_peek_copy(&req, len, sizeof(req)) ||
        !tt_mem_writable(buf, sizeof(void *)) || !tt_mem_writable(len, sizeof(unsigned int)) ||
        (addr && !tt_mem_writable(addr, sizeof(void *))))
        return RPC_S_INVALID_ARG;
    unsigned int sz = req ? req : 1024;
    void *p = tt_I_RpcAllocate(sz);
    if (!p) {
        (void)tt::com_clear(buf);
        if (addr) (void)tt::com_clear(addr);
        return (LONG)RPC_S_OUT_OF_MEMORY_;
    }
    if ((addr && !tt::com_clear(addr)) ||
        !tt::com_poke_u32_ms(len, sz) ||
        !tt::com_poke_ptr_ms(buf, p)) {
        (void)tt::com_poke_u32_ms(len, req);
        tt_I_RpcFree(p);
        return RPC_S_INVALID_ARG;
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcTransDatagramAllocate2(void *ep, void **buf, unsigned int *len, void **addr)
{
    return tt_I_RpcTransDatagramAllocate(ep, buf, len, addr);
}
static WINAPI LONG tt_I_RpcTransDatagramFree(void *ep, void *buf) { (void)ep; tt_I_RpcFree(buf); return RPC_S_OK_LOCAL; }
static WINAPI HANDLE tt_I_RpcTransGetThreadEvent(void)
{
    trans_ev_drain_hook();
    if (!t_trans_event.ev) {
        auto *s = new (std::nothrow) TransEventSlot();
        if (!s) return nullptr;
        auto fn = api<HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *)>("kernel32", "CreateEventW");
        HANDLE h = fn ? fn(nullptr, TRUE, FALSE, nullptr) : nullptr;
        if (!h) {
            delete s;
            return nullptr;
        }
        tt::Ref obj = tt::handle(h, TT_OBJ_EVENT);
        if (!obj) {
            delete s;
            return nullptr;
        }
        bool mark_hook = false;
        {
            tt::NoSuspend ns;
            tt_thread *me = tt_thread_has_teb() ? tt_current() : nullptr;
            if (me) tt_thread_ref(me);
            uint64_t ser = me ? me->serial : ((uint64_t)(uintptr_t)pthread_self() | (1ull << 63));
            s->owner = me;
            s->serial = ser;
            s->ev = h;
            s->ev_obj = obj.release();
            {
                tt::SysvScopedLock l(g_trans_ev_lock);
                s->next = g_trans_ev_head;
                if (g_trans_ev_head) g_trans_ev_head->prev = s;
                g_trans_ev_head = s;
            }
            t_trans_event.serial = ser;
            t_trans_event.ev = h;
            mark_hook = (me != nullptr);
        }
        if (mark_hook) tt_retire_drain_mark(&g_rpc_trans_ev_drain_hook);
    }
    return t_trans_event.ev;
}
static WINAPI LONG tt_I_RpcTransIoCancelled(void *conn, DWORD *nbytes)
{
    (void)conn;
    if (nbytes) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(nbytes), 0u);
    return RPC_S_OK_LOCAL;
}
static WINAPI void *tt_I_RpcTransServerNewConnection(void *addr)
{
    (void)addr;
    return nullptr;
}
static WINAPI LONG tt_I_RpcTurnOnEEInfoPropagation(void)
{
    tt::ScopedLock l(g_rpc_ext_lock);
    g_ee_propagation = true;
    return RPC_S_OK_LOCAL;
}

/* ================================================================== Win26100 RPCRT4 Extensions (89) */

static WINAPI HRESULT tt_rpc_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
}
static WINAPI HRESULT tt_rpc_DllRegisterServer(void) { return S_OK; }

/* ---- RpcBindingCreateA/W, Bind, Unbind, InqMaxCalls ---- */
struct RPC_BINDING_HANDLE_TEMPLATE_V1_A_ {
    ULONG Version;
    ULONG Flags;
    ULONG ProtocolSequence;
    char *NetworkAddress;
    char *StringEndpoint;
    union { char *Reserved; } u1;
    GUID ObjectUuid;
};
struct RPC_BINDING_HANDLE_TEMPLATE_V1_W_ {
    ULONG Version;
    ULONG Flags;
    ULONG ProtocolSequence;
    WCHAR *NetworkAddress;
    WCHAR *StringEndpoint;
    union { WCHAR *Reserved; } u1;
    GUID ObjectUuid;
};
struct RPC_BINDING_HANDLE_SECURITY_V1_A_ {
    ULONG Version;
    char *ServerPrincName;
    ULONG AuthnLevel;
    ULONG AuthnSvc;
    void *AuthIdentity;
    void *SecurityQos;
};
struct RPC_BINDING_HANDLE_SECURITY_V1_W_ {
    ULONG Version;
    WCHAR *ServerPrincName;
    ULONG AuthnLevel;
    ULONG AuthnSvc;
    void *AuthIdentity;
    void *SecurityQos;
};
struct RPC_BINDING_HANDLE_OPTIONS_V1_ {
    ULONG Version;
    ULONG Flags;
    ULONG ComTimeout;
    ULONG CallTimeout;
};

static const char *protseq_name_a(ULONG ps)
{
    switch (ps) {
    case 1: return "ncacn_ip_tcp";
    case 2: return "ncacn_np";
    case 3: return "ncalrpc";
    case 4: return "ncacn_http";
    default: return nullptr;
    }
}
static WINAPI LONG tt_RpcBindingCreateA(const RPC_BINDING_HANDLE_TEMPLATE_V1_A_ *tmpl,
    const RPC_BINDING_HANDLE_SECURITY_V1_A_ *sec, const RPC_BINDING_HANDLE_OPTIONS_V1_ *opts, void **out)
{
    if (!tt::com_clear(out)) return RPC_S_INVALID_ARG;
    RPC_BINDING_HANDLE_TEMPLATE_V1_A_ ts{};
    if (!tmpl || !tt_probe_peek_copy(&ts, tmpl, sizeof ts) || ts.Version != 1) return RPC_S_INVALID_ARG;
    RPC_BINDING_HANDLE_SECURITY_V1_A_ ss{};
    if (sec && (!tt_probe_peek_copy(&ss, sec, sizeof ss) || ss.Version != 1)) return RPC_S_INVALID_ARG;
    RPC_BINDING_HANDLE_OPTIONS_V1_ os{};
    if (opts && (!tt_probe_peek_copy(&os, opts, sizeof os) || os.Version != 1)) return RPC_S_INVALID_ARG;
    std::string net_a, ep_a, princ_a;
    bool oom = false;
    if ((ts.NetworkAddress && !tt_peek_guest_astr(ts.NetworkAddress, net_a, false, &oom)) ||
        (ts.StringEndpoint && !tt_peek_guest_astr(ts.StringEndpoint, ep_a, false, &oom)) ||
        (sec && ss.ServerPrincName && !tt_peek_guest_astr(ss.ServerPrincName, princ_a, false, &oom)))
        return oom ? (LONG)RPC_S_OUT_OF_MEMORY_ : RPC_S_INVALID_ARG;
    const char *ps = protseq_name_a(ts.ProtocolSequence);
    if (!ps) return RPC_S_PROTSEQ_NOT_SUPPORTED;
    auto compose = api<LONG (WINAPI *)(char *, char *, char *, char *, char *, char **)>("rpcrt4", "RpcStringBindingComposeA");
    auto from_str = api<LONG (WINAPI *)(char *, void **)>("rpcrt4", "RpcBindingFromStringBindingA");
    auto str_free = api<LONG (WINAPI *)(char **)>("rpcrt4", "RpcStringFreeA");
    if (!compose || !from_str || !str_free) return RPC_S_CANNOT_SUPPORT;
    char uuid_a[40] = {};
    char *uuid_ptr = nullptr;
    if (ts.Flags & 1u /* RPC_BHT_OBJECT_UUID_VALID */) {
        tt_guid_format_a(ts.ObjectUuid, uuid_a, sizeof uuid_a, false, false);
        uuid_ptr = uuid_a;
    }
    char *sb = nullptr;
    LONG st = compose(uuid_ptr, (char *)ps,
                      ts.NetworkAddress ? const_cast<char *>(net_a.c_str()) : nullptr,
                      ts.StringEndpoint ? const_cast<char *>(ep_a.c_str()) : nullptr, nullptr, &sb);
    if (st != 0 || !sb) return st ? st : (LONG)RPC_S_OUT_OF_MEMORY_;
    void *bh = nullptr;
    st = from_str(sb, &bh);
    str_free(&sb);
    if (st == 0 && bh && sec && ss.AuthnSvc) {
        auto set_auth = api<LONG (WINAPI *)(void *, char *, ULONG, ULONG, void *, ULONG)>("rpcrt4", "RpcBindingSetAuthInfoA");
        if (set_auth) set_auth(bh, ss.ServerPrincName ? const_cast<char *>(princ_a.c_str()) : nullptr, ss.AuthnLevel, ss.AuthnSvc, ss.AuthIdentity, 0);
    }
    if (st == 0 && !tt::com_poke_ptr_ms(out, bh)) {
        if (bh) {
            auto bfree = api<LONG (WINAPI *)(void **)>("rpcrt4", "RpcBindingFree");
            if (bfree) bfree(&bh);
        }
        return RPC_S_INVALID_ARG;
    }
    return st;
}
static WINAPI LONG tt_RpcBindingCreateW(const RPC_BINDING_HANDLE_TEMPLATE_V1_W_ *tmpl,
    const RPC_BINDING_HANDLE_SECURITY_V1_W_ *sec, const RPC_BINDING_HANDLE_OPTIONS_V1_ *opts, void **out)
{
    if (!tt::com_clear(out)) return RPC_S_INVALID_ARG;
    RPC_BINDING_HANDLE_TEMPLATE_V1_W_ ts{};
    if (!tmpl || !tt_probe_peek_copy(&ts, tmpl, sizeof ts) || ts.Version != 1) return RPC_S_INVALID_ARG;
    RPC_BINDING_HANDLE_SECURITY_V1_W_ ss{};
    if (sec && (!tt_probe_peek_copy(&ss, sec, sizeof ss) || ss.Version != 1)) return RPC_S_INVALID_ARG;
    RPC_BINDING_HANDLE_OPTIONS_V1_ os{};
    if (opts && (!tt_probe_peek_copy(&os, opts, sizeof os) || os.Version != 1)) return RPC_S_INVALID_ARG;
    std::u16string net_w, ep_w, princ_w;
    bool oom = false;
    if ((ts.NetworkAddress && !tt_peek_guest_wstr(ts.NetworkAddress, net_w, false, &oom)) ||
        (ts.StringEndpoint && !tt_peek_guest_wstr(ts.StringEndpoint, ep_w, false, &oom)) ||
        (sec && ss.ServerPrincName && !tt_peek_guest_wstr(ss.ServerPrincName, princ_w, false, &oom)))
        return oom ? (LONG)RPC_S_OUT_OF_MEMORY_ : RPC_S_INVALID_ARG;
    const char *ps_a = protseq_name_a(ts.ProtocolSequence);
    if (!ps_a) return RPC_S_PROTSEQ_NOT_SUPPORTED;
    WCHAR ps_w[32] = {};
    tt_utf8_to_utf16(ps_a, -1, ps_w, 32);
    auto compose = api<LONG (WINAPI *)(WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR **)>("rpcrt4", "RpcStringBindingComposeW");
    auto from_str = api<LONG (WINAPI *)(WCHAR *, void **)>("rpcrt4", "RpcBindingFromStringBindingW");
    auto str_free = api<LONG (WINAPI *)(WCHAR **)>("rpcrt4", "RpcStringFreeW");
    if (!compose || !from_str || !str_free) return RPC_S_CANNOT_SUPPORT;
    WCHAR uuid_w[40] = {};
    WCHAR *uuid_ptr = nullptr;
    if (ts.Flags & 1u /* RPC_BHT_OBJECT_UUID_VALID */) {
        tt_guid_format_w(ts.ObjectUuid, uuid_w, sizeof uuid_w / sizeof *uuid_w, false, false);
        uuid_ptr = uuid_w;
    }
    WCHAR *sb = nullptr;
    LONG st = compose(uuid_ptr, ps_w,
                      ts.NetworkAddress ? reinterpret_cast<WCHAR *>(const_cast<char16_t *>(net_w.c_str())) : nullptr,
                      ts.StringEndpoint ? reinterpret_cast<WCHAR *>(const_cast<char16_t *>(ep_w.c_str())) : nullptr, nullptr, &sb);
    if (st != 0 || !sb) return st ? st : (LONG)RPC_S_OUT_OF_MEMORY_;
    void *bh = nullptr;
    st = from_str(sb, &bh);
    str_free(&sb);
    if (st == 0 && bh && sec && ss.AuthnSvc) {
        auto set_auth = api<LONG (WINAPI *)(void *, WCHAR *, ULONG, ULONG, void *, ULONG)>("rpcrt4", "RpcBindingSetAuthInfoW");
        if (set_auth) set_auth(bh, ss.ServerPrincName ? reinterpret_cast<WCHAR *>(const_cast<char16_t *>(princ_w.c_str())) : nullptr, ss.AuthnLevel, ss.AuthnSvc, ss.AuthIdentity, 0);
    }
    if (st == 0 && !tt::com_poke_ptr_ms(out, bh)) {
        if (bh) {
            auto bfree = api<LONG (WINAPI *)(void **)>("rpcrt4", "RpcBindingFree");
            if (bfree) bfree(&bh);
        }
        return RPC_S_INVALID_ARG;
    }
    return st;
}
static WINAPI LONG tt_RpcBindingBind(RPC_ASYNC_STATE_ *pAsync, void *binding, void *if_spec)
{
    (void)pAsync;
    if (!binding) return RPC_S_INVALID_BINDING;
    if (!if_spec) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcBindingUnbind(void *binding)
{
    if (!binding) return RPC_S_INVALID_BINDING;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcBindingInqMaxCalls(void *binding, unsigned int *max_calls)
{
    if (!binding) return RPC_S_INVALID_BINDING;
    if (!tt::com_poke_u32_ms(max_calls, 1234u /* RPC_C_LISTEN_MAX_CALLS_DEFAULT */)) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}

/* ---- RpcServerInterfaceGroup* ---- */
namespace {
struct RpcIfGroup_ {
    uint32_t magic;
    bool active;
    void *idle_cb;
    void *idle_ctx;
};
constexpr uint32_t RPC_IFGROUP_MAGIC = 0x52494731u;
std::vector<RpcIfGroup_ *> g_rpc_if_groups;
bool g_dedicated_thread_pool = false;
bool g_disable_exc_filter = false;
GUID g_dcom_app_id = {};
}
static WINAPI LONG tt_RpcServerInterfaceGroupCreateA(void *if_arr, ULONG num_if, void *ep_arr, ULONG num_ep,
    ULONG idle_period, void *idle_cb, void *idle_ctx, void **out_group)
{
    (void)if_arr; (void)ep_arr; (void)idle_period;
    void *nul = nullptr;
    if (!out_group || !tt_probe_poke_copy(out_group, &nul, sizeof nul)) return RPC_S_INVALID_ARG;
    if ((num_if && !if_arr) || (num_ep && !ep_arr)) return RPC_S_INVALID_ARG;
    auto *g = new (std::nothrow) RpcIfGroup_{ RPC_IFGROUP_MAGIC, false, idle_cb, idle_ctx };
    if (!g) return (LONG)RPC_S_OUT_OF_MEMORY_;
    bool oom = false;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        if (!tt::try_vec_grow(g_rpc_if_groups, g_rpc_if_groups.size() + 1u))
            oom = true;
        else
            g_rpc_if_groups.push_back(g);
    }
    if (oom) { delete g; return (LONG)RPC_S_OUT_OF_MEMORY_; }
    void *out_p = g;
    if (!tt_probe_poke_copy(out_group, &out_p, sizeof out_p)) {
        bool erased = false;
        {
            tt::SysvScopedLock l(g_rpc_ext_lock);
            for (auto it = g_rpc_if_groups.begin(); it != g_rpc_if_groups.end(); ++it) {
                if (*it == g) { g_rpc_if_groups.erase(it); erased = true; break; }
            }
        }
        if (erased) delete g;
        return RPC_S_INVALID_ARG;
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI TT_NOSP LONG tt_RpcServerInterfaceGroupCreateW(void *if_arr, ULONG num_if, void *ep_arr, ULONG num_ep,
    ULONG idle_period, void *idle_cb, void *idle_ctx, void **out_group)
{
    return tt_RpcServerInterfaceGroupCreateA(if_arr, num_if, ep_arr, num_ep, idle_period, idle_cb, idle_ctx, out_group);
}
static WINAPI LONG tt_RpcServerInterfaceGroupActivate(void *group)
{
    if (!group) return RPC_S_INVALID_ARG;
    tt::ScopedLock l(g_rpc_ext_lock);
    for (auto *g : g_rpc_if_groups) {
        if (g == group && g->magic == RPC_IFGROUP_MAGIC) { g->active = true; return RPC_S_OK_LOCAL; }
    }
    return RPC_S_INVALID_ARG;
}
static WINAPI LONG tt_RpcServerInterfaceGroupDeactivate(void *group, ULONG force_close)
{
    (void)force_close;
    if (!group) return RPC_S_INVALID_ARG;
    tt::ScopedLock l(g_rpc_ext_lock);
    for (auto *g : g_rpc_if_groups) {
        if (g == group && g->magic == RPC_IFGROUP_MAGIC) { g->active = false; return RPC_S_OK_LOCAL; }
    }
    return RPC_S_INVALID_ARG;
}
static WINAPI LONG tt_RpcServerInterfaceGroupClose(void *group)
{
    if (!group) return RPC_S_INVALID_ARG;
    RpcIfGroup_ *dead = nullptr;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        for (size_t i = 0; i < g_rpc_if_groups.size(); i++) {
            if (g_rpc_if_groups[i] == group && g_rpc_if_groups[i]->magic == RPC_IFGROUP_MAGIC) {
                dead = g_rpc_if_groups[i];
                dead->magic = 0;
                g_rpc_if_groups.erase(g_rpc_if_groups.begin() + (long)i);
                break;
            }
        }
    }
    if (!dead) return RPC_S_INVALID_ARG;
    delete dead;
    return RPC_S_OK_LOCAL;
}
static WINAPI TT_NOSP LONG tt_RpcServerInterfaceGroupInqBindings(void *group, void **binding_vec)
{
    if (!binding_vec || !tt::com_clear(binding_vec)) return RPC_S_INVALID_ARG;
    if (!group) return RPC_S_INVALID_ARG;
    bool valid = false;
    {
        tt::ScopedLock l(g_rpc_ext_lock);
        for (auto *g : g_rpc_if_groups) if (g == group && g->magic == RPC_IFGROUP_MAGIC) { valid = true; break; }
    }
    if (!valid) return RPC_S_INVALID_ARG;
    auto fn = api<LONG (WINAPI *)(void **)>("rpcrt4", "RpcServerInqBindings");
    if (!fn) return RPC_S_NO_BINDINGS;
    void *bv = nullptr;
    LONG st = fn(&bv);
    if (st == 0 && !tt::com_poke_ptr_ms(binding_vec, bv)) {
        if (bv) {
            auto vfree = api<LONG (WINAPI *)(void **)>("rpcrt4", "RpcBindingVectorFree");
            if (vfree) vfree(&bv);
        }
        return RPC_S_INVALID_ARG;
    }
    return st;
}

/* ---- Other Rpc* exports ---- */
struct LUID_rpc_ { DWORD LowPart; LONG HighPart; };
constexpr LONG RPC_S_NO_PRINC_NAME_ = 1822;
static WINAPI LONG tt_RpcCertMatchPrincipalName(const void *cert_ctx, const WCHAR *princ_name)
{
    if (!cert_ctx || !princ_name || !tt_mem_readable(princ_name, sizeof(WCHAR))) return RPC_S_INVALID_ARG;
    return RPC_S_NO_PRINC_NAME_;
}
static WINAPI LONG tt_RpcGetAuthorizationContextForClient(void *binding, BOOL impersonate, void *reserved1,
    void *pExpTime, LUID_rpc_ reserved2, DWORD reserved3, void *reserved4, void **pAuthzCtx)
{
    (void)binding; (void)impersonate; (void)reserved1; (void)pExpTime; (void)reserved2; (void)reserved3; (void)reserved4;
    if (!tt::com_clear(pAuthzCtx)) return RPC_S_INVALID_ARG;
    return RPC_S_NO_CALL_ACTIVE;
}
static WINAPI LONG tt_RpcImpersonateClient2(void *binding)
{
    auto fn = api<LONG (WINAPI *)(void *)>("rpcrt4", "RpcImpersonateClient");
    return fn ? fn(binding) : RPC_S_NO_CALL_ACTIVE;
}
static WINAPI LONG tt_RpcImpersonateClientContainer(void *binding)
{
    return tt_RpcImpersonateClient2(binding);
}
static WINAPI LONG tt_RpcRevertContainerImpersonation(void)
{
    auto fn = api<LONG (WINAPI *)(void)>("rpcrt4", "RpcRevertToSelf");
    return fn ? fn() : RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcServerCompleteSecurityCallback(void *binding, LONG status)
{
    (void)status;
    return binding ? RPC_S_OK_LOCAL : RPC_S_INVALID_BINDING;
}
static WINAPI LONG tt_RpcServerInqBindingHandle(void **binding)
{
    if (!binding || !tt_mem_writable(binding, sizeof(void *))) return RPC_S_INVALID_ARG;
    void *h = tt_I_RpcGetCurrentCallHandle();
    if (!tt_poke(binding, h)) return RPC_S_INVALID_ARG;
    return h ? RPC_S_OK_LOCAL : RPC_S_NO_CALL_ACTIVE;
}
static WINAPI TT_NOSP LONG tt_RpcServerInqBindingsEx(void *sd, void **binding_vec)
{
    (void)sd;
    if (!binding_vec || !tt::com_clear(binding_vec)) return RPC_S_INVALID_ARG;
    auto fn = api<LONG (WINAPI *)(void **)>("rpcrt4", "RpcServerInqBindings");
    if (!fn) return RPC_S_NO_BINDINGS;
    void *bv = nullptr;
    LONG st = fn(&bv);
    if (st == 0 && !tt::com_poke_ptr_ms(binding_vec, bv)) {
        if (bv) {
            auto vfree = api<LONG (WINAPI *)(void **)>("rpcrt4", "RpcBindingVectorFree");
            if (vfree) vfree(&bv);
        }
        return RPC_S_INVALID_ARG;
    }
    return st;
}
static WINAPI LONG tt_RpcServerSubscribeForNotification(void *binding, DWORD notification, DWORD type, void *state)
{
    (void)notification; (void)type;
    if (!state || !tt_mem_readable(state, sizeof(DWORD))) return RPC_S_INVALID_ARG;
    return binding ? RPC_S_OK_LOCAL : RPC_S_NO_CALL_ACTIVE;
}
static WINAPI LONG tt_RpcServerUnsubscribeForNotification(void *binding, DWORD notification, ULONG *notifications_queued)
{
    (void)notification;
    if (notifications_queued) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(notifications_queued), 0u);
    return binding ? RPC_S_OK_LOCAL : RPC_S_NO_CALL_ACTIVE;
}

/* ---- Ndr64* / NdrMes*3/All / Ndr*Stub exports ---- */
static WINAPI void tt_Ndr64AsyncServerCall64(RPC_MESSAGE_ *msg)
{
    auto fn = api<void (WINAPI *)(RPC_MESSAGE_ *)>("rpcrt4", "NdrServerCallAll");
    if (fn) fn(msg);
}
static WINAPI void tt_Ndr64AsyncServerCallAll(RPC_MESSAGE_ *msg) { tt_Ndr64AsyncServerCall64(msg); }
static WINAPI void tt_NdrServerCallNdr64(RPC_MESSAGE_ *msg) { tt_Ndr64AsyncServerCall64(msg); }
#if TT_64
static constexpr GUID kNdr20SyntaxMes3 = {
    0x8a885d04u, 0x1cebu, 0x11c9u, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 }
};
static constexpr DWORD kRpcUnsupportedTransSyn = 1730u; /* RPC_S_UNSUPPORTED_TRANS_SYN (0x6C2) */

static void ndr_mes_raise(DWORD status)
{
    auto fn = api<void (WINAPI *)(LONG)>("rpcrt4", "RpcRaiseException");
    if (fn) fn((LONG)status);
    else tt_RaiseException(status, 0, 0, nullptr);
}

static LONG_PTR ndr_mes_proc3_dispatch(void *h, const void *proxy_info_p, ULONG proc_num, uint8_t *args_after_proc)
{
    MIDL_STUBLESS_PROXY_INFO_ pi{};
    if (!h || !proxy_info_p || !tt_probe_peek_copy(&pi, proxy_info_p, sizeof(pi)))
        return 0;
    if (!pi.pStubDesc) return 0;

    const uint8_t *proc_str = nullptr;
    const uint16_t *fmt_offs = nullptr;
    const uint8_t *type_str = nullptr;
    if (pi.pSyntaxInfo && pi.nCount) {
        size_t syn_bytes = 0;
        if (!tt::checked_mul((size_t)pi.nCount, sizeof(MIDL_SYNTAX_INFO_), &syn_bytes) ||
            !tt_mem_readable(pi.pSyntaxInfo, syn_bytes)) {
            ndr_mes_raise(kRpcUnsupportedTransSyn);
            return 0;
        }
        for (ULONG_PTR i = 0; i < pi.nCount; ++i) {
            MIDL_SYNTAX_INFO_ si{};
            if (!tt_probe_peek_copy(&si, pi.pSyntaxInfo + i, sizeof(si))) {
                ndr_mes_raise(kRpcUnsupportedTransSyn);
                return 0;
            }
            if (si.TransferSyntax.guid == kNdr20SyntaxMes3) {
                proc_str = si.ProcString;
                fmt_offs = si.FmtStringOffset;
                type_str = si.TypeString;
                break;
            }
        }
        if (!proc_str || !fmt_offs) {
            ndr_mes_raise(kRpcUnsupportedTransSyn);
            return 0;
        }
    } else if (pi.pTransferSyntax) {
        RPC_SYNTAX_IDENTIFIER_ ts{};
        if (!tt_probe_peek_copy(&ts, pi.pTransferSyntax, sizeof(ts))) {
            ndr_mes_raise(kRpcUnsupportedTransSyn);
            return 0;
        }
        if (!(ts.guid == kNdr20SyntaxMes3)) {
            ndr_mes_raise(kRpcUnsupportedTransSyn);
            return 0;
        }
        proc_str = pi.ProcFormatString;
        fmt_offs = pi.FormatStringOffset;
    } else {
        /* Win11 26100 x64: missing transfer syntax raises RPC_S_UNSUPPORTED_TRANS_SYN (0x6C2). */
        ndr_mes_raise(kRpcUnsupportedTransSyn);
        return 0;
    }

    if (!proc_str || !fmt_offs) return 0;
    size_t idx_cnt = 0, idx_bytes = 0;
    uint16_t off = 0;
    if (!tt::checked_add((size_t)proc_num, (size_t)1u, &idx_cnt) ||
        !tt::checked_mul(idx_cnt, sizeof(uint16_t), &idx_bytes) ||
        !tt_mem_readable(fmt_offs, idx_bytes) ||
        !tt_peek_u16(fmt_offs + proc_num, &off))
        return 0;
    const uint8_t *fmt = proc_str + off;
    if (!tt_mem_readable(fmt, 2u)) return 0;
    /* args_after_proc[0] is pReturnValue; actual procedure args start at +sizeof(void*) */
    uint8_t *frame = args_after_proc + sizeof(void *);
    void *a0 = nullptr;
    if (!tt_peek_ptr(frame, &a0)) return 0;
    auto fn2 = api<LONG_PTR (WINAPI *)(void *, const void *, const void *, ...)>("rpcrt4", "NdrMesProcEncodeDecode2");
    if (!fn2) return 0;
    const void *stub_desc = pi.pStubDesc;
    MIDL_STUB_DESC_ sd_copy{};
    if (type_str && tt_probe_peek_copy(&sd_copy, pi.pStubDesc, sizeof(sd_copy))) {
        sd_copy.pFormatTypes = type_str;
        stub_desc = &sd_copy;
    }
    void *a1 = nullptr, *a2 = nullptr, *a3 = nullptr, *a4 = nullptr, *a5 = nullptr;
    (void)tt_peek_ptr(frame + 1 * sizeof(void *), &a1);
    (void)tt_peek_ptr(frame + 2 * sizeof(void *), &a2);
    (void)tt_peek_ptr(frame + 3 * sizeof(void *), &a3);
    (void)tt_peek_ptr(frame + 4 * sizeof(void *), &a4);
    (void)tt_peek_ptr(frame + 5 * sizeof(void *), &a5);
    return fn2(h, stub_desc, fmt, a0, a1, a2, a3, a4, a5);
}
static WINAPI LONG_PTR tt_Ndr64DcomAsyncClientCall(const void *stub_desc, const void *fmt, ...)
{
    (void)stub_desc; (void)fmt;
    return (LONG_PTR)(HRESULT)0x80004001u;
}
static WINAPI LONG_PTR tt_NdrMesProcEncodeDecode3(void *h, const void *stub_desc, ULONG proc_num, ...)
{
    __builtin_ms_va_list ap;
    __builtin_ms_va_start(ap, proc_num);
    uint8_t *frame = (uint8_t *)ap;
    LONG_PTR r = ndr_mes_proc3_dispatch(h, stub_desc, proc_num, frame);
    __builtin_ms_va_end(ap);
    return r;
}
#else
static __attribute__((cdecl)) LONG_PTR tt_Ndr64DcomAsyncClientCall(const void *stub_desc, const void *fmt, ...)
{
    (void)stub_desc; (void)fmt;
    return (LONG_PTR)(HRESULT)0x80004001u;
}
#endif
static WINAPI LONG tt_Ndr64DcomAsyncStubCall(void *pThis, void *chan, RPC_MESSAGE_ *msg, DWORD *phase)
{
    auto fn = api<LONG (WINAPI *)(void *, void *, RPC_MESSAGE_ *, DWORD *)>("rpcrt4", "NdrDcomAsyncStubCall");
    return fn ? fn(pThis, chan, msg, phase) : (LONG)0x80004001u;
}
static WINAPI LONG tt_NdrCreateServerInterfaceFromStub(void *pStub, void *pServerIf)
{
    if (!pStub || !pServerIf || !tt_mem_writable(pServerIf, sizeof(DWORD))) return RPC_S_INVALID_ARG;
    return RPC_S_CANNOT_SUPPORT;
}
static WINAPI HRESULT tt_NdrGetBaseInterfaceFromStub(void *pStub, void **ppBaseStub, GUID *pBaseIID)
{
    bool stub_ok = !ppBaseStub || tt::com_clear(ppBaseStub);
    bool iid_ok = !pBaseIID || tt_poke_zero(pBaseIID, sizeof(GUID));
    if (!stub_ok || !iid_ok) return E_POINTER;
    if (!pStub || !ppBaseStub) return E_INVALIDARG;
    return E_NOINTERFACE;
}
static WINAPI SIZE_T tt_NdrMesSimpleTypeAlignSizeAll(void *h, const void *proxy_info)
{
    (void)proxy_info;
    auto fn = api<SIZE_T (WINAPI *)(void *)>("rpcrt4", "NdrMesSimpleTypeAlignSize");
    return fn ? fn(h) : 0;
}
static WINAPI void tt_NdrMesSimpleTypeDecodeAll(void *h, const void *proxy_info, void *obj, short size)
{
    (void)proxy_info;
    auto fn = api<void (WINAPI *)(void *, void *, short)>("rpcrt4", "NdrMesSimpleTypeDecode");
    if (fn) fn(h, obj, size);
}
static WINAPI void tt_NdrMesSimpleTypeEncodeAll(void *h, const void *stub_desc, const void *obj, short size)
{
    auto fn = api<void (WINAPI *)(void *, const void *, const void *, short)>("rpcrt4", "NdrMesSimpleTypeEncode");
    if (fn) fn(h, stub_desc, obj, size);
}
static const void *ndr_mes_type_offset(const void **type_offset, ULONG index)
{
    if (!type_offset) return nullptr;
    size_t count = 0, bytes = 0;
    uintptr_t end = 0;
    if (__builtin_add_overflow((size_t)index, (size_t)1, &count)) return nullptr;
    if (!tt::checked_mul(count, sizeof(void *), &bytes)) return nullptr;
    if (__builtin_add_overflow((uintptr_t)type_offset, bytes, &end)) return nullptr;
    if (!tt_mem_readable(type_offset, bytes)) return nullptr;
    void *entry = nullptr;
    return tt_peek_ptr(type_offset + index, &entry) ? entry : nullptr;
}
static WINAPI void ndr_mes3_raise_av(uintptr_t addr)
{
    ULONG_PTR info[2] = { 0, addr };
    tt_RaiseException(0xC0000005u, 0, 2, info);
}
static WINAPI TT_NOSP const void *ndr_mes3_resolve(void *h, const void *pickling_info, const void *stub_desc, const void **type_offset, ULONG index)
{
    if (!h || !tt_mem_readable(h, sizeof(void *))) { ndr_mes3_raise_av((uintptr_t)h); return nullptr; }
    if (!pickling_info || !tt_mem_readable(pickling_info, sizeof(ULONG) * 2)) { ndr_mes3_raise_av((uintptr_t)pickling_info); return nullptr; }
    if (!stub_desc || !tt_mem_readable(stub_desc, sizeof(void *))) { ndr_mes3_raise_av((uintptr_t)stub_desc); return nullptr; }
    const void *fmt = ndr_mes_type_offset(type_offset, index);
    if (!fmt) { ndr_mes3_raise_av((uintptr_t)type_offset); return nullptr; }
    return fmt;
}
static WINAPI SIZE_T tt_NdrMesTypeAlignSize3(void *h, const void *pickling_info, const void *stub_desc, const void **type_offset, ULONG index, const void *obj)
{
    const void *fmt = ndr_mes3_resolve(h, pickling_info, stub_desc, type_offset, index);
    auto fn = api<SIZE_T (WINAPI *)(void *, const void *, const void *, const void *, const void *)>("rpcrt4", "NdrMesTypeAlignSize2");
    return (fn && fmt) ? fn(h, pickling_info, stub_desc, fmt, obj) : 0;
}
static WINAPI void tt_NdrMesTypeDecode3(void *h, const void *pickling_info, const void *stub_desc, const void **type_offset, ULONG index, void *obj)
{
    const void *fmt = ndr_mes3_resolve(h, pickling_info, stub_desc, type_offset, index);
    auto fn = api<void (WINAPI *)(void *, const void *, const void *, const void *, void *)>("rpcrt4", "NdrMesTypeDecode2");
    if (fn && fmt) fn(h, pickling_info, stub_desc, fmt, obj);
}
static WINAPI void tt_NdrMesTypeEncode3(void *h, const void *pickling_info, const void *stub_desc, const void **type_offset, ULONG index, const void *obj)
{
    const void *fmt = ndr_mes3_resolve(h, pickling_info, stub_desc, type_offset, index);
    auto fn = api<void (WINAPI *)(void *, const void *, const void *, const void *, const void *)>("rpcrt4", "NdrMesTypeEncode2");
    if (fn && fmt) fn(h, pickling_info, stub_desc, fmt, obj);
}
static WINAPI void tt_NdrMesTypeFree3(void *h, const void *pickling_info, const void *stub_desc, const void **type_offset, ULONG index, void *obj)
{
    const void *fmt = ndr_mes3_resolve(h, pickling_info, stub_desc, type_offset, index);
    auto fn = api<void (WINAPI *)(void *, const void *, const void *, const void *, void *)>("rpcrt4", "NdrMesTypeFree2");
    if (fn && fmt) fn(h, pickling_info, stub_desc, fmt, obj);
}

/* ---- I_Rpc* remaining exports (47 + 3 DynamicEndpoint aliases = 50) ---- */
static WINAPI LONG tt_I_RpcBindingCreateNP(WCHAR *server_name, WCHAR *service_name, WCHAR *network_options, void **out)
{
    if (!tt::com_clear(out)) return RPC_S_INVALID_ARG;
    if (!service_name) return RPC_S_INVALID_ARG;
    std::u16string srv_w, svc_w, opt_w;
    bool oom = false;
    if ((server_name && !tt_peek_guest_wstr(server_name, srv_w, false, &oom)) ||
        !tt_peek_guest_wstr(service_name, svc_w, false, &oom) ||
        (network_options && !tt_peek_guest_wstr(network_options, opt_w, false, &oom)))
        return oom ? (LONG)RPC_S_OUT_OF_MEMORY_ : RPC_S_INVALID_ARG;
    WCHAR ps[] = { 'n','c','a','c','n','_','n','p',0 };
    auto compose = api<LONG (WINAPI *)(WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR **)>("rpcrt4", "RpcStringBindingComposeW");
    auto from_str = api<LONG (WINAPI *)(WCHAR *, void **)>("rpcrt4", "RpcBindingFromStringBindingW");
    auto str_free = api<LONG (WINAPI *)(WCHAR **)>("rpcrt4", "RpcStringFreeW");
    if (!compose || !from_str || !str_free) return RPC_S_CANNOT_SUPPORT;
    WCHAR *sb = nullptr;
    LONG st = compose(nullptr, ps,
                      server_name ? reinterpret_cast<WCHAR *>(const_cast<char16_t *>(srv_w.c_str())) : nullptr,
                      reinterpret_cast<WCHAR *>(const_cast<char16_t *>(svc_w.c_str())),
                      network_options ? reinterpret_cast<WCHAR *>(const_cast<char16_t *>(opt_w.c_str())) : nullptr, &sb);
    if (st != 0 || !sb) return st ? st : (LONG)RPC_S_OUT_OF_MEMORY_;
    void *bh = nullptr;
    st = from_str(sb, &bh);
    str_free(&sb);
    if (st == 0 && !tt::com_poke_ptr_ms(out, bh)) {
        if (bh) {
            auto bfree = api<LONG (WINAPI *)(void **)>("rpcrt4", "RpcBindingFree");
            if (bfree) bfree(&bh);
        }
        return RPC_S_INVALID_ARG;
    }
    return st;
}
static WINAPI LONG tt_I_RpcBindingHandleToAsyncHandle(void *binding, void **async_handle)
{
    if (!tt::com_clear(async_handle)) return RPC_S_INVALID_ARG;
    return binding ? RPC_S_NO_CALL_ACTIVE : RPC_S_INVALID_BINDING;
}
static WINAPI LONG tt_I_RpcBindingInqClientTokenAttributes(void *binding, LUID_rpc_ *token_id, LUID_rpc_ *auth_id, LUID_rpc_ *modified_id)
{
    (void)binding;
    if (token_id) (void)tt_poke_zero(token_id, sizeof(LUID_rpc_));
    if (auth_id) (void)tt_poke_zero(auth_id, sizeof(LUID_rpc_));
    if (modified_id) (void)tt_poke_zero(modified_id, sizeof(LUID_rpc_));
    return RPC_S_NO_CALL_ACTIVE;
}
static WINAPI LONG tt_I_RpcBindingInqCurrentModifiedId(void *binding, LUID_rpc_ *modified_id)
{
    (void)binding;
    if (!modified_id || !tt_poke_zero(modified_id, sizeof(LUID_rpc_))) return RPC_S_INVALID_ARG;
    return RPC_S_NO_CALL_ACTIVE;
}
static WINAPI LONG tt_I_RpcBindingInqMarshalledTargetInfo(void *binding, ULONG *len, unsigned char **buf)
{
    (void)binding;
    if (len) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), 0u);
    if (buf) (void)tt::com_clear(buf);
    return RPC_S_CANNOT_SUPPORT;
}
static WINAPI LONG tt_I_RpcBindingInqSecurityContextKeyInfo(void *binding, void *key_info)
{
    (void)binding;
    if (!key_info || !tt_mem_writable(key_info, sizeof(DWORD))) return RPC_S_INVALID_ARG;
    return RPC_S_NO_CALL_ACTIVE;
}
static WINAPI LONG tt_I_RpcBindingIsServerLocal(void *binding, unsigned int *is_local)
{
    return tt_I_RpcBindingIsClientLocal(binding, is_local);
}
static WINAPI LONG tt_I_RpcBindingSetPrivateOption(void *binding, ULONG option, ULONG_PTR value)
{
    (void)option; (void)value;
    return binding ? RPC_S_OK_LOCAL : RPC_S_INVALID_BINDING;
}
static WINAPI LONG tt_I_RpcCertProcessAndProvision(const void *cert_ctx, ULONG flags, void *reserved, void **out_ctx)
{
    (void)flags; (void)reserved;
    if (out_ctx) (void)tt::com_clear(out_ctx);
    return cert_ctx ? RPC_S_CANNOT_SUPPORT : RPC_S_INVALID_ARG;
}
static WINAPI LONG tt_I_RpcCompleteAndFree(RPC_MESSAGE_ *msg, void *arg2, void *arg3)
{
    (void)arg2; (void)arg3;
    void *buf = nullptr;
    if (!msg || !tt_mem_readable(msg, sizeof(RPC_MESSAGE_)) || !tt_peek_ptr(&msg->Buffer, &buf)) return RPC_S_INVALID_ARG;
    if (buf) {
        auto fn = api<LONG (WINAPI *)(RPC_MESSAGE_ *)>("rpcrt4", "I_RpcFreeBuffer");
        if (fn) return fn(msg);
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcFilterDCOMActivation(const GUID *clsid, void *ctx, DWORD *action, void *arg4, void *arg5)
{
    (void)clsid; (void)ctx; (void)arg4; (void)arg5;
    if (action) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(action), 0u);
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcFixTransferSyntax(RPC_MESSAGE_ *msg)
{
    return msg ? RPC_S_OK_LOCAL : RPC_S_INVALID_ARG;
}
static WINAPI LONG tt_I_RpcSetSystemHandle(void *handle, BYTE type, ULONG access_mask, void *call_obj, ULONG *index)
{
    extern bool tt_duplicate_handle_ref(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD, tt::Ref *);
    ULONG zero_idx = 0;
    if (!index || !tt_mem_writable(index, sizeof(ULONG)) || !tt_poke_copy(index, &zero_idx, sizeof zero_idx))
        return RPC_S_INVALID_ARG;
    if (!handle) return RPC_S_INVALID_ARG;
    HANDLE me = (HANDLE)(LONG_PTR)-1;
    HANDLE dup = nullptr;
    tt::Ref dup_hold;
    if (!tt_duplicate_handle_ref(me, (HANDLE)handle, me, &dup, access_mask, FALSE, access_mask ? 0u : 2u /* DUPLICATE_SAME_ACCESS */, &dup_hold))
        return RPC_S_INVALID_ARG;
    ULONG idx = 0;
    bool oom = false;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        auto it = g_sys_handles.find(call_obj);
        if (it == g_sys_handles.end()) {
            RpcSysHandleTable tbl;
            if (!rpc_map_can_insert(tbl.items, 64u)) {
                oom = true;
            } else {
                idx = tbl.next_idx++;
                if (idx == 0) idx = tbl.next_idx++;
                tbl.items.emplace(idx, RpcSysHandleEntry{ dup, type, access_mask });
                if (!rpc_map_can_insert(g_sys_handles, 128u)) {
                    oom = true;
                } else {
                    g_sys_handles.emplace(call_obj, std::move(tbl));
                }
            }
        } else {
            auto &tbl = it->second;
            ULONG cand = tbl.next_idx;
            if (cand == 0) cand = 1;
            if (tbl.items.find(cand) == tbl.items.end() && !rpc_map_can_insert(tbl.items, 64u)) {
                oom = true;
            } else {
                idx = cand;
                tbl.next_idx = idx + 1;
                tbl.items[idx] = { dup, type, access_mask };
            }
        }
    }
    if (oom) {
        if (dup_hold) tt_handle_close_if(dup, dup_hold.get());
        return RPC_S_OUT_OF_MEMORY_;
    }
    if (!tt_poke_copy(index, &idx, sizeof idx)) {
        bool erased = false;
        {
            tt::SysvScopedLock l(g_rpc_ext_lock);
            auto tit = g_sys_handles.find(call_obj);
            if (tit != g_sys_handles.end()) {
                auto eit = tit->second.items.find(idx);
                if (eit != tit->second.items.end() && eit->second.dup == dup) {
                    tit->second.items.erase(eit);
                    if (tit->second.items.empty()) g_sys_handles.erase(tit);
                    erased = true;
                }
            }
        }
        if (erased) {
            if (dup_hold) tt_handle_close_if(dup, dup_hold.get());
        }
        return RPC_S_INVALID_ARG;
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcGetSystemHandle(BYTE *pMem, BYTE type, ULONG access_mask, ULONG index, void *call_obj)
{
    extern bool tt_duplicate_handle_ref(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD, tt::Ref *);
    HANDLE zero_h = nullptr;
    if (!pMem || !tt_mem_writable(pMem, sizeof(HANDLE)) || !tt_poke_copy(pMem, &zero_h, sizeof zero_h))
        return RPC_S_INVALID_ARG;
    if (index == 0) return RPC_S_OK_LOCAL;
    HANDLE me = (HANDLE)(LONG_PTR)-1;
    HANDLE dup = nullptr;
    tt::Ref dup_hold;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        auto tit = g_sys_handles.find(call_obj);
        if (tit == g_sys_handles.end()) return RPC_S_INVALID_ARG;
        auto it = tit->second.items.find(index);
        if (it == tit->second.items.end()) return RPC_S_INVALID_ARG;
        if (type != 0 && it->second.type != 0 && it->second.type != type) return RPC_S_INVALID_ARG;
        DWORD mask = access_mask ? access_mask : it->second.access;
        if (!tt_duplicate_handle_ref(me, it->second.dup, me, &dup, mask, FALSE, mask ? 0u : 2u /* DUPLICATE_SAME_ACCESS */, &dup_hold))
            return RPC_S_INVALID_ARG;
    }
    if (!tt_poke_copy(pMem, &dup, sizeof dup)) {
        if (dup_hold) tt_handle_close_if(dup, dup_hold.get());
        return RPC_S_INVALID_ARG;
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI void tt_I_RpcFreeSystemHandle(BYTE type, void *handle)
{
    (void)type;
    if (!handle) return;
    auto pClose = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    if (pClose) pClose((HANDLE)handle);
}
static WINAPI LONG tt_I_RpcFreeSystemHandleCollection(void *call_obj, ULONG flags)
{
    (void)flags;
    RpcSysHandleTable moved;
    {
        tt::SysvScopedLock l(g_rpc_ext_lock);
        auto it = g_sys_handles.find(call_obj);
        if (it != g_sys_handles.end()) {
            moved = std::move(it->second);
            g_sys_handles.erase(it);
        }
    }
    auto pClose = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    if (pClose) {
        for (auto &kv : moved.items)
            if (kv.second.dup) pClose(kv.second.dup);
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcSystemHandleTypeSpecificWork(void *handle, BYTE actual_type, BYTE idl_type, DWORD op)
{
    (void)handle; (void)actual_type; (void)idl_type; (void)op;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcFwThisIsTheManager(void) { return RPC_S_OK_LOCAL; }
static WINAPI LONG tt_I_RpcGetDefaultSD(void **ppSD)
{
    void *nul = nullptr;
    if (!ppSD || !tt_probe_poke_copy(ppSD, &nul, sizeof nul)) return RPC_S_INVALID_ARG;
    auto pInitSD   = api<BOOL (WINAPI *)(void *, DWORD)>("advapi32", "InitializeSecurityDescriptor");
    auto pInitAcl  = api<BOOL (WINAPI *)(void *, DWORD, DWORD)>("advapi32", "InitializeAcl");
    auto pAddAce   = api<BOOL (WINAPI *)(void *, DWORD, DWORD, void *)>("advapi32", "AddAccessAllowedAce");
    auto pSetOwner = api<BOOL (WINAPI *)(void *, void *, BOOL)>("advapi32", "SetSecurityDescriptorOwner");
    auto pSetGroup = api<BOOL (WINAPI *)(void *, void *, BOOL)>("advapi32", "SetSecurityDescriptorGroup");
    auto pSetDacl  = api<BOOL (WINAPI *)(void *, BOOL, void *, BOOL)>("advapi32", "SetSecurityDescriptorDacl");
    auto pMakeSR   = api<BOOL (WINAPI *)(void *, void *, DWORD *)>("advapi32", "MakeSelfRelativeSD");
    auto pAllocSid = api<BOOL (WINAPI *)(const void *, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, void **)>("advapi32", "AllocateAndInitializeSid");
    auto pFreeSid  = api<void *(WINAPI *)(void *)>("advapi32", "FreeSid");
    if (!pInitSD || !pInitAcl || !pAddAce || !pSetOwner || !pSetGroup || !pSetDacl || !pMakeSR || !pAllocSid || !pFreeSid)
        return RPC_S_CANNOT_SUPPORT;

    const BYTE nt_auth[6] = { 0, 0, 0, 0, 0, 5 };
    void *sid_sys = nullptr, *sid_adm = nullptr;
    if (!pAllocSid(nt_auth, 1, 18u /* SECURITY_LOCAL_SYSTEM_RID */, 0, 0, 0, 0, 0, 0, 0, &sid_sys))
        return (LONG)RPC_S_OUT_OF_MEMORY_;
    if (!pAllocSid(nt_auth, 2, 32u /* SECURITY_BUILTIN_DOMAIN_RID */, 544u /* DOMAIN_ALIAS_RID_ADMINS */, 0, 0, 0, 0, 0, 0, &sid_adm)) {
        pFreeSid(sid_sys);
        return (LONG)RPC_S_OUT_OF_MEMORY_;
    }

    /* Try to also include current process token user SID as owner */
    void *owner_sid = sid_sys;
    std::vector<BYTE> tok_buf;
    auto pOpenTok = api<BOOL (WINAPI *)(HANDLE, DWORD, HANDLE *)>("advapi32", "OpenProcessToken");
    auto pGetTok  = api<BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD, DWORD *)>("advapi32", "GetTokenInformation");
    auto pCurProc = api<HANDLE (WINAPI *)(void)>("kernel32", "GetCurrentProcess");
    auto pCloseH  = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    if (pOpenTok && pGetTok && pCurProc && pCloseH) {
        HANDLE tok = nullptr;
        if (pOpenTok(pCurProc(), 0x0008u /* TOKEN_QUERY */, &tok) && tok) {
            DWORD need = 0;
            pGetTok(tok, 1 /* TokenUser */, nullptr, 0, &need);
            if (need >= sizeof(void *) && tt::try_vec_grow(tok_buf, need)) {
                tok_buf.resize(need);
                if (pGetTok(tok, 1, tok_buf.data(), need, &need)) {
                    void *u = nullptr;
                    memcpy(&u, tok_buf.data(), sizeof(u));
                    if (u) owner_sid = u;
                }
            }
            pCloseH(tok);
        }
    }

    BYTE abs_sd[64] = {};
    BYTE acl_buf[256] = {};
    LONG rc = RPC_S_CANNOT_SUPPORT;
    if (pInitSD(abs_sd, 1u) && pInitAcl(acl_buf, sizeof(acl_buf), 2u /* ACL_REVISION */) &&
        pAddAce(acl_buf, 2u, 0x10000000u /* GENERIC_ALL */, sid_sys) &&
        pAddAce(acl_buf, 2u, 0x10000000u, sid_adm) &&
        (owner_sid == sid_sys || pAddAce(acl_buf, 2u, 0x10000000u, owner_sid)) &&
        pSetOwner(abs_sd, owner_sid, FALSE) &&
        pSetGroup(abs_sd, sid_sys, FALSE) &&
        pSetDacl(abs_sd, TRUE, acl_buf, FALSE)) {
        DWORD sr_len = 0;
        pMakeSR(abs_sd, nullptr, &sr_len);
        if (sr_len > 0) {
            void *sr = tt_I_RpcAllocate(sr_len);
            if (!sr) {
                rc = (LONG)RPC_S_OUT_OF_MEMORY_;
            } else if (pMakeSR(abs_sd, sr, &sr_len)) {
                if (tt_probe_poke_copy(ppSD, &sr, sizeof sr)) {
                    rc = RPC_S_OK_LOCAL;
                } else {
                    tt_I_RpcFree(sr);
                    rc = RPC_S_INVALID_ARG;
                }
            } else {
                tt_I_RpcFree(sr);
            }
        }
    }
    pFreeSid(sid_adm);
    pFreeSid(sid_sys);
    return rc;
}
static WINAPI LONG tt_I_RpcGetPortAllocationData(void **ppData)
{
    if (!tt::com_clear(ppData)) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcInitFwImports(void *imports) { (void)imports; return RPC_S_OK_LOCAL; }
static WINAPI LONG tt_I_RpcInitHttpImports(void *imports) { (void)imports; return RPC_S_OK_LOCAL; }
static WINAPI LONG tt_I_RpcInitImports(void *imports) { (void)imports; return RPC_S_OK_LOCAL; }
static WINAPI LONG tt_I_RpcInitNdrImports(void *imports) { (void)imports; return RPC_S_OK_LOCAL; }
static WINAPI LONG tt_I_RpcMarshalBindingHandleAndInterfaceForNDF(void *binding, ULONG flags, void *if_id, void *arg4, void **out_buf, ULONG *out_len)
{
    (void)binding; (void)flags; (void)if_id; (void)arg4;
    if (out_buf) (void)tt::com_clear(out_buf);
    if (out_len) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out_len), 0u);
    return RPC_S_CANNOT_SUPPORT;
}
static WINAPI LONG tt_I_RpcMgmtEnableDedicatedThreadPool(void)
{
    tt::ScopedLock l(g_rpc_ext_lock);
    g_dedicated_thread_pool = true;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcMgmtQueryDedicatedThreadPool(void)
{
    tt::ScopedLock l(g_rpc_ext_lock);
    return g_dedicated_thread_pool ? TRUE : FALSE;
}
static WINAPI LONG tt_I_RpcNDRCGetWireRepresentation(void *ctx, void *wire_rep)
{
    if (!ctx || !wire_rep || !tt_poke_zero(wire_rep, 20)) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI void tt_I_RpcNDRSContextEmergencyCleanup(void *binding, void *ctx_handle)
{
    (void)binding; (void)ctx_handle;
}
static WINAPI LONG tt_I_RpcOpenClientProcess(void *binding, ULONG desired_access, void **client_proc)
{
    (void)binding; (void)desired_access;
    if (!tt::com_clear(client_proc)) return RPC_S_INVALID_ARG;
    return RPC_S_NO_CALL_ACTIVE;
}
static WINAPI LONG tt_I_RpcOpenClientThread(void *binding, ULONG desired_access, void **client_thread)
{
    (void)binding; (void)desired_access;
    if (!tt::com_clear(client_thread)) return RPC_S_INVALID_ARG;
    return RPC_S_NO_CALL_ACTIVE;
}
static WINAPI void tt_I_RpcRecordCalloutFailure(LONG status, void *callout_state, WCHAR *dll_name)
{
    (void)status; (void)callout_state; (void)dll_name;
}
static WINAPI LONG tt_I_RpcSNCHOption(DWORD option, void *value)
{
    (void)option; (void)value;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcServerCheckClientRestriction(void *binding)
{
    (void)binding;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcServerDisableExceptionFilter(void)
{
    tt::ScopedLock l(g_rpc_ext_lock);
    g_disable_exc_filter = true;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcServerGetAssociationID(void *binding, ULONG *assoc_id)
{
    (void)binding;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(assoc_id), 0u)) return RPC_S_INVALID_ARG;
    return RPC_S_NO_CALL_ACTIVE;
}
static WINAPI LONG tt_I_RpcServerInqRemoteConnAddress(void *binding, void *buf, ULONG *sz, ULONG *fmt)
{
    return tt_I_RpcServerInqLocalConnAddress(binding, buf, sz, fmt);
}
static WINAPI LONG tt_I_RpcServerIsClientDisconnected(void *binding, BOOL *disconnected)
{
    (void)binding;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(disconnected), 0u)) return RPC_S_INVALID_ARG;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcServerStartService(WCHAR *protseq, WCHAR *endpoint, void *if_spec)
{
    (void)if_spec;
    return tt_RpcServerUseProtseqEpExW(protseq, 1234, endpoint, nullptr, nullptr);
}
static WINAPI LONG tt_I_RpcServerSubscribeForDisconnectNotification(void *binding, void *event_handle)
{
    if (!event_handle) return RPC_S_INVALID_ARG;
    return binding ? RPC_S_OK_LOCAL : RPC_S_NO_CALL_ACTIVE;
}
static WINAPI LONG tt_I_RpcServerSubscribeForDisconnectNotification2(void *binding, void *event_handle, GUID *notif_id)
{
    if (notif_id) (void)tt_poke_zero(notif_id, sizeof(GUID));
    return tt_I_RpcServerSubscribeForDisconnectNotification(binding, event_handle);
}
static WINAPI LONG tt_I_RpcServerTurnOnOffKeepalives(void *binding, int turn_on, int b_idle, void *params)
{
    (void)turn_on; (void)b_idle; (void)params;
    return binding ? RPC_S_OK_LOCAL : RPC_S_INVALID_BINDING;
}
static WINAPI LONG tt_I_RpcServerUnsubscribeForDisconnectNotification(void *binding, GUID notif_id)
{
    (void)notif_id;
    return binding ? RPC_S_OK_LOCAL : RPC_S_NO_CALL_ACTIVE;
}
static WINAPI LONG tt_I_RpcSessionStrictContextHandle(void) { return RPC_S_OK_LOCAL; }
static WINAPI TT_NOSP LONG tt_I_RpcSetDCOMAppId(const GUID *app_id)
{
    if (!app_id || !tt_mem_readable(app_id, sizeof(GUID))) return RPC_S_INVALID_ARG;
    GUID tmp{};
    if (!tt_peek_copy(&tmp, app_id, sizeof(tmp))) return RPC_S_INVALID_ARG;
    tt::ScopedLock l(g_rpc_ext_lock);
    g_dcom_app_id = tmp;
    return RPC_S_OK_LOCAL;
}
static WINAPI HANDLE tt_I_RpcTransGetThreadEventThreadOptional(void)
{
    return tt_I_RpcTransGetThreadEvent();
}
static WINAPI BOOL tt_I_RpcVerifierCorruptionExpected(void) { return FALSE; }

TT_EXPORTS("rpcrt4", rpcrt4_ext,
    TT_X(DceErrorInqTextA), TT_X(DceErrorInqTextW),
    TT_X(RpcAsyncInitializeHandle), TT_X(RpcAsyncGetCallStatus), TT_X(RpcAsyncCompleteCall), TT_X(RpcAsyncAbortCall), TT_X(RpcAsyncCancelCall),
    TT_X(RpcInitializeAsyncHandle), TT_X(RpcGetAsyncCallStatus), TT_X(RpcCompleteAsyncCall), TT_X(RpcAbortAsyncCall), TT_X(RpcCancelAsyncCall),
    TT_X(RpcBindingInqAuthClientExA), TT_X(RpcBindingInqAuthClientExW),
    TT_X(RpcBindingInqAuthInfoA), TT_X(RpcBindingInqAuthInfoW), TT_X(RpcBindingInqAuthInfoExA), TT_X(RpcBindingInqAuthInfoExW),
    TT_X(RpcBindingServerFromClient),
    TT_X(RpcCancelThread), TT_X(RpcCancelThreadEx),
    TT_X(RpcErrorStartEnumeration), TT_X(RpcErrorGetNextRecord), TT_X(RpcErrorEndEnumeration), TT_X(RpcErrorSaveErrorInfo), TT_X(RpcErrorLoadErrorInfo),
    TT_X(RpcIfInqId), TT_X(RpcMgmtEpEltInqBegin), TT_X(RpcMgmtInqIfIds), TT_X(RpcMgmtInqStats), TT_X(RpcMgmtStatsVectorFree),
    TT_X(RpcMgmtSetAuthorizationFn), TT_X(RpcMgmtSetCancelTimeout),
    TT_X(RpcNetworkIsProtseqValidA), TT_X(RpcNetworkIsProtseqValidW),
    TT_X(RpcNetworkInqProtseqsA), TT_X(RpcNetworkInqProtseqsW),
    TT_X(RpcProtseqVectorFreeA), TT_X(RpcProtseqVectorFreeW),
    TT_X(RpcObjectSetType),
    TT_X(RpcServerInqDefaultPrincNameA), TT_X(RpcServerInqDefaultPrincNameW),
    TT_X(RpcServerRegisterAuthInfoA), TT_X(RpcServerRegisterAuthInfoW),
    TT_X(RpcServerUseProtseqEpExA), TT_X(RpcServerUseProtseqEpExW),
    TT_X(RpcSsDontSerializeContext),
    TT_X(TowerConstruct), TT_X(TowerExplode),
    TT_X(I_RpcAllocate), TT_X(I_RpcFree),
    TT_X(I_RpcAsyncAbortCall), TT_X(I_RpcAbortAsyncCall), TT_X(I_RpcAsyncSetHandle),
    TT_X(I_RpcBindingInqTransportType), TT_X(I_RpcBindingSetAsync), TT_X(I_RpcGetCurrentCallHandle),
    TT_X(I_RpcMapWin32Status), TT_X(I_RpcNegotiateTransferSyntax),
    TT_X(I_RpcSend), TT_X(I_RpcReceive), TT_X(I_RpcSendReceive),
    TT_X(I_RpcServerStartListening), TT_X(I_RpcServerStopListening),
    TT_X(I_RpcWindowProc), TT_X(I_UuidCreate),
    TT_X(GlobalMutexClearExternal), TT_X(GlobalMutexRequestExternal),
    TT_X(I_RpcBCacheAllocate), TT_X(I_RpcBCacheFree),
    TT_X(I_RpcBindingCopy), TT_X(I_RpcBindingInqConnId),
    TT_X(I_RpcBindingInqDynamicEndPoint), TT_X(I_RpcBindingInqDynamicEndPointA), TT_X(I_RpcBindingInqDynamicEndPointW),
    TT_X(I_RpcBindingInqSecurityContext), TT_X(I_RpcBindingInqWireIdForSnego),
    TT_X(I_RpcBindingIsClientLocal), TT_X(I_RpcBindingToStaticStringBindingW),
    TT_X(I_RpcClearMutex), TT_X(I_RpcConnectionInqSockBuffSize), TT_X(I_RpcConnectionSetSockBuffSize),
    TT_X(I_RpcDeleteMutex), TT_X(I_RpcEnableWmiTrace), TT_X(I_RpcFreePipeBuffer),
    TT_X(I_RpcGetBufferWithObject), TT_X(I_RpcGetExtendedError), TT_X(I_RpcIfInqTransferSyntaxes),
    TT_X(I_RpcLogEvent), TT_X(I_RpcNsBindingSetEntryName), TT_X(I_RpcNsBindingSetEntryNameA),
    TT_X(I_RpcNsBindingSetEntryNameW), TT_X(I_RpcNsInterfaceExported), TT_X(I_RpcNsInterfaceUnexported),
    TT_X(I_RpcParseSecurity), TT_X(I_RpcPauseExecution), TT_X(I_RpcProxyNewConnection),
    TT_X(I_RpcReallocPipeBuffer), TT_X(I_RpcRequestMutex),
    TT_X(I_RpcServerAllocateIpPort), TT_X(I_RpcServerInqAddressChangeFn), TT_X(I_RpcServerInqLocalConnAddress),
    TT_X(I_RpcServerInqTransportType), TT_X(I_RpcServerRegisterForwardFunction), TT_X(I_RpcServerSetAddressChangeFn),
    TT_X(I_RpcServerUseProtseq2A), TT_X(I_RpcServerUseProtseq2W),
    TT_X(I_RpcServerUseProtseqEp2A), TT_X(I_RpcServerUseProtseqEp2W),
    TT_X(I_RpcSetAsyncHandle), TT_X(I_RpcSsDontSerializeContext), TT_X(I_RpcSystemFunction001),
    TT_X(I_RpcTransConnectionAllocatePacket), TT_X(I_RpcTransConnectionFreePacket), TT_X(I_RpcTransConnectionReallocPacket),
    TT_X(I_RpcTransDatagramAllocate), TT_X(I_RpcTransDatagramAllocate2), TT_X(I_RpcTransDatagramFree),
    TT_X(I_RpcTransGetThreadEvent), TT_X(I_RpcTransIoCancelled), TT_X(I_RpcTransServerNewConnection),
    TT_X(I_RpcTurnOnEEInfoPropagation),
    TT_X(MIDL_wchar_strcpy), TT_X(MIDL_wchar_strlen), TT_X(MesInqProcEncodingId), TT_X(NDRcopy),
    TT_X(NdrClientInitialize),
    TT_X(NdrGetDcomProtocolVersion), TT_X(NdrGetPartialBuffer), TT_X(NdrGetPipeBuffer),
    TT_X(NdrGetSimpleTypeBufferAlignment), TT_X(NdrGetSimpleTypeBufferSize),
    TT_X(NdrGetSimpleTypeMemorySize), TT_X(NdrGetTypeFlags),
    TT_X(NdrIsAppDoneWithPipes), TT_X(NdrMarkNextActivePipe),
    TT_X(NdrNsGetBuffer), TT_X(NdrNsSendReceive), TT_X(NdrOutInit),
    TT_X(NdrPartialIgnoreServerInitialize),
    TT_X(NdrPipePull), TT_X(NdrPipePush), TT_X(NdrPipeSendReceive), TT_X(NdrPipesDone), TT_X(NdrPipesInitialize),
    TT_X(NdrRpcSmClientAllocate), TT_X(NdrRpcSmClientFree), TT_X(NdrRpcSmSetClientToOsf),
    TT_X(NdrRpcSsDefaultAllocate), TT_X(NdrRpcSsDefaultFree), TT_X(NdrRpcSsDisableAllocate), TT_X(NdrRpcSsEnableAllocate),
    TT_X(NdrServerInitialize), TT_X(NdrServerInitializePartial),
    TT_X(NdrServerInitializeUnmarshall),
#ifdef __x86_64__
    { "NdrTypeFlags", (void *)g_ndr_tables.flags },
#endif
    TT_X(NdrpCreateProxy), { "NdrpCreateStub", (void *)tt_rpc_ndr_create_sbuf }, TT_X(NdrpGetProcFormatString), TT_X(NdrpGetTypeFormatString),
    TT_X(NdrpGetTypeGenCookie), TT_X(NdrpReleaseTypeFormatString),
    TT_X(NdrpReleaseTypeGenCookie), TT_X(NdrpSetRpcSsDefaults), TT_X(NdrpVarVtOfTypeDesc),
    TT_X(RpcAsyncRegisterInfo), TT_X(RpcBindingInqOption),
    TT_X(RpcCertGeneratePrincipalNameA), TT_X(RpcCertGeneratePrincipalNameW),
    TT_X(RpcErrorAddRecord), TT_X(RpcErrorClearInformation), TT_X(RpcErrorNumberOfRecords), TT_X(RpcErrorResetEnumeration),
    TT_X(RpcFreeAuthorizationContext), TT_X(RpcIfIdVectorFree),
    TT_X(RpcMgmtEpEltInqDone), TT_X(RpcMgmtEpEltInqNextA), TT_X(RpcMgmtEpEltInqNextW),
    TT_X(RpcMgmtEpUnregister), TT_X(RpcMgmtInqComTimeout), TT_X(RpcMgmtInqDefaultProtectLevel),
    TT_X(RpcMgmtInqServerPrincNameA), TT_X(RpcMgmtInqServerPrincNameW),
    TT_X(RpcNsBindingInqEntryNameA), TT_X(RpcNsBindingInqEntryNameW),
    TT_X(RpcObjectInqType), TT_X(RpcObjectSetInqFn), TT_X(RpcRegisterAsyncInfo),
    TT_X(RpcServerInqCallAttributesA), TT_X(RpcServerInqCallAttributesW),
    TT_X(RpcServerInqIf), TT_X(RpcServerTestCancel),
    TT_X(RpcServerUseAllProtseqs), TT_X(RpcServerUseAllProtseqsEx),
    TT_X(RpcServerUseAllProtseqsIf), TT_X(RpcServerUseAllProtseqsIfEx),
    TT_X(RpcServerUseProtseqExA), TT_X(RpcServerUseProtseqExW),
    TT_X(RpcServerUseProtseqIfA), TT_X(RpcServerUseProtseqIfExA),
    TT_X(RpcServerUseProtseqIfExW), TT_X(RpcServerUseProtseqIfW),
    TT_X(RpcServerYield),
    TT_X(RpcSmAllocate), TT_X(RpcSmClientFree), TT_X(RpcSmDisableAllocate), TT_X(RpcSmEnableAllocate),
    TT_X(RpcSmFree), TT_X(RpcSmGetThreadHandle), TT_X(RpcSmSetClientAllocFree),
    TT_X(RpcSmSetThreadHandle), TT_X(RpcSmSwapClientAllocFree),
    TT_X(RpcSsAllocate), TT_X(RpcSsContextLockExclusive), TT_X(RpcSsContextLockShared),
    TT_X(RpcSsDisableAllocate), TT_X(RpcSsEnableAllocate), TT_X(RpcSsFree),
    TT_X(RpcSsGetContextBinding), TT_X(RpcSsGetThreadHandle),
    TT_X(RpcSsSetClientAllocFree), TT_X(RpcSsSetThreadHandle), TT_X(RpcSsSwapClientAllocFree),
    TT_X(RpcTestCancel), TT_X(RpcUserFree),
#ifdef __x86_64__
    { "SimpleTypeAlignment", (void *)g_ndr_tables.align },
    { "SimpleTypeBufferSize", (void *)g_ndr_tables.bsz },
    { "SimpleTypeMemorySize", (void *)g_ndr_tables.msz },
#endif
    TT_X(char_array_from_ndr), TT_X(char_from_ndr),
    TT_X(data_from_ndr), TT_X(data_into_ndr), TT_X(data_size_ndr),
    TT_X(double_array_from_ndr), TT_X(double_from_ndr), TT_X(enum_from_ndr),
    TT_X(float_array_from_ndr), TT_X(float_from_ndr),
    TT_X(long_array_from_ndr), TT_X(long_from_ndr), TT_X(long_from_ndr_temp),
#ifdef __x86_64__
    { "pfnFreeRoutines", (void *)g_ndr_tables.free_fns },
    { "pfnMarshallRoutines", (void *)g_ndr_tables.marshall },
    { "pfnSizeRoutines", (void *)g_ndr_tables.size },
    { "pfnUnmarshallRoutines", (void *)g_ndr_tables.unmarshall },
#endif
    TT_X(short_array_from_ndr), TT_X(short_from_ndr), TT_X(short_from_ndr_temp),
    TT_X(tree_into_ndr), TT_X(tree_peek_ndr), TT_X(tree_size_ndr),
    /* Win26100 RPCRT4 Extensions (89) */
    { "DllGetClassObject", (void *)tt_rpc_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_rpc_DllRegisterServer },
    TT_X(RpcBindingCreateA), TT_X(RpcBindingCreateW), TT_X(RpcBindingBind), TT_X(RpcBindingUnbind), TT_X(RpcBindingInqMaxCalls),
    TT_X(RpcServerInterfaceGroupCreateA), TT_X(RpcServerInterfaceGroupCreateW),
    TT_X(RpcServerInterfaceGroupActivate), TT_X(RpcServerInterfaceGroupDeactivate),
    TT_X(RpcServerInterfaceGroupClose), TT_X(RpcServerInterfaceGroupInqBindings),
    TT_X(RpcCertMatchPrincipalName),
    { "RpcErrorGetNumberOfRecords", (void *)tt_RpcErrorNumberOfRecords },
    TT_X(RpcGetAuthorizationContextForClient),
    TT_X(RpcImpersonateClient2), TT_X(RpcImpersonateClientContainer), TT_X(RpcRevertContainerImpersonation),
    TT_X(RpcServerCompleteSecurityCallback), TT_X(RpcServerInqBindingHandle), TT_X(RpcServerInqBindingsEx),
    TT_X(RpcServerSubscribeForNotification), TT_X(RpcServerUnsubscribeForNotification),
    TT_X(Ndr64AsyncServerCall64), TT_X(Ndr64AsyncServerCallAll), TT_X(NdrServerCallNdr64),
    TT_X(Ndr64DcomAsyncClientCall), TT_X(Ndr64DcomAsyncStubCall),
    TT_X(NdrCreateServerInterfaceFromStub), TT_X(NdrGetBaseInterfaceFromStub),
#if TT_64
    TT_X(NdrMesProcEncodeDecode3),
#endif
    TT_X(NdrMesSimpleTypeAlignSizeAll), TT_X(NdrMesSimpleTypeDecodeAll), TT_X(NdrMesSimpleTypeEncodeAll),
    TT_X(NdrMesTypeAlignSize3), TT_X(NdrMesTypeDecode3), TT_X(NdrMesTypeEncode3), TT_X(NdrMesTypeFree3),
    TT_X(I_RpcBindingCreateNP), TT_X(I_RpcBindingHandleToAsyncHandle),
    TT_X(I_RpcBindingInqClientTokenAttributes), TT_X(I_RpcBindingInqCurrentModifiedId),
    { "I_RpcBindingInqDynamicEndpoint",  (void *)tt_I_RpcBindingInqDynamicEndPointW },
    { "I_RpcBindingInqDynamicEndpointA", (void *)tt_I_RpcBindingInqDynamicEndPointA },
    { "I_RpcBindingInqDynamicEndpointW", (void *)tt_I_RpcBindingInqDynamicEndPointW },
    TT_X(I_RpcBindingInqMarshalledTargetInfo), TT_X(I_RpcBindingInqSecurityContextKeyInfo),
    TT_X(I_RpcBindingIsServerLocal), TT_X(I_RpcBindingSetPrivateOption),
    TT_X(I_RpcCertProcessAndProvision), TT_X(I_RpcCompleteAndFree),
    TT_X(I_RpcFilterDCOMActivation), TT_X(I_RpcFixTransferSyntax),
    TT_X(I_RpcFreeSystemHandle), TT_X(I_RpcFreeSystemHandleCollection),
    TT_X(I_RpcFwThisIsTheManager), TT_X(I_RpcGetDefaultSD), TT_X(I_RpcGetPortAllocationData),
    TT_X(I_RpcGetSystemHandle), TT_X(I_RpcInitFwImports), TT_X(I_RpcInitHttpImports),
    TT_X(I_RpcInitImports), TT_X(I_RpcInitNdrImports),
    TT_X(I_RpcMarshalBindingHandleAndInterfaceForNDF),
    TT_X(I_RpcMgmtEnableDedicatedThreadPool), TT_X(I_RpcMgmtQueryDedicatedThreadPool),
    TT_X(I_RpcNDRCGetWireRepresentation), TT_X(I_RpcNDRSContextEmergencyCleanup),
    TT_X(I_RpcOpenClientProcess), TT_X(I_RpcOpenClientThread),
    TT_X(I_RpcRecordCalloutFailure), TT_X(I_RpcSNCHOption),
    TT_X(I_RpcServerCheckClientRestriction), TT_X(I_RpcServerDisableExceptionFilter),
    TT_X(I_RpcServerGetAssociationID), TT_X(I_RpcServerInqRemoteConnAddress),
    TT_X(I_RpcServerIsClientDisconnected), TT_X(I_RpcServerStartService),
    TT_X(I_RpcServerSubscribeForDisconnectNotification), TT_X(I_RpcServerSubscribeForDisconnectNotification2),
    TT_X(I_RpcServerTurnOnOffKeepalives), TT_X(I_RpcServerUnsubscribeForDisconnectNotification),
    TT_X(I_RpcSessionStrictContextHandle), TT_X(I_RpcSetDCOMAppId),
    TT_X(I_RpcSetSystemHandle), TT_X(I_RpcSystemHandleTypeSpecificWork),
    TT_X(I_RpcTransGetThreadEventThreadOptional), TT_X(I_RpcVerifierCorruptionExpected))

#ifndef __x86_64__
static tt_export rpcrt4_ndr_data_exp[8];
static tt_export_table rpcrt4_ndr_data_tab = { "rpcrt4", rpcrt4_ndr_data_exp, 8, NULL };
__attribute__((constructor)) static void rpcrt4_ndr_data_init(void)
{
    NdrSimpleTablesInit *t = ndr_tables_low();
    if (!t) return;
    rpcrt4_ndr_data_exp[0] = { "NdrTypeFlags",         (void *)t->flags };
    rpcrt4_ndr_data_exp[1] = { "SimpleTypeAlignment",  (void *)t->align };
    rpcrt4_ndr_data_exp[2] = { "SimpleTypeBufferSize", (void *)t->bsz };
    rpcrt4_ndr_data_exp[3] = { "SimpleTypeMemorySize", (void *)t->msz };
    rpcrt4_ndr_data_exp[4] = { "pfnFreeRoutines",      (void *)t->free_fns };
    rpcrt4_ndr_data_exp[5] = { "pfnMarshallRoutines",  (void *)t->marshall };
    rpcrt4_ndr_data_exp[6] = { "pfnSizeRoutines",      (void *)t->size };
    rpcrt4_ndr_data_exp[7] = { "pfnUnmarshallRoutines",(void *)t->unmarshall };
    tt_register_exports(&rpcrt4_ndr_data_tab);
}
#endif
