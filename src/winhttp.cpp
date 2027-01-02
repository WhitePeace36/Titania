/*
 * WinHTTP on the engine in http.cpp (libcurl): sessions, connections, requests (sync and async),
 * header queries, options, credentials, URL helpers; and the proxy configuration side. Proxy
 * settings come from the usual Linux environment variables (https_proxy, http_proxy, no_proxy);
 * there is no WPAD, so automatic discovery fails the way it does on a network without a PAC script.
 *
 * Async sessions (WINHTTP_FLAG_ASYNC): calls return at once and complete with the documented
 * callbacks (SENDREQUEST_COMPLETE, HEADERS_AVAILABLE, DATA_AVAILABLE, READ_COMPLETE, WRITE_COMPLETE,
 * REQUEST_ERROR) on the request's worker thread, in order; a callback may issue the next call.
 * HANDLE_CLOSING is the last callback a handle gets.
 *
 * WebSockets: WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET makes the request a ws/wss upgrade (libcurl does the
 * handshake); WinHttpWebSocketCompleteUpgrade takes the connection, and the framing (RFC 6455:
 * masking, fragments, ping/pong, the close handshake) is done here, as Windows' winhttp does it.
 */
#include "http.h"
#include "util/sysv_lock.h"
#include "util/vm_probe.h"
#define TT_BUILTIN_CACHED(dll, name) __extension__ ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })
void tt_http_set_upload_size(tt_http_req *r, uint64_t optlen, DWORD total, bool allow_ignore_ff);   /* src/http.cpp */
void tt_http_set_resp_timeout(tt_http_req *r, long ms);                                            /* src/http.cpp */
void tt_http_set_http_protocols(tt_http_req *r, DWORD flags);                                      /* src/http.cpp */
DWORD tt_http_protocol_used(const tt_http_req *r);                                                 /* src/http.cpp */
bool tt_ws_send_begin(tt_ws_conn *c);                                                              /* src/http.cpp */
void tt_ws_send_end(tt_ws_conn *c);                                                                /* src/http.cpp */
DWORD tt_ws_send_built(tt_ws_conn *c, char *f, size_t len);                                        /* src/http.cpp */
DWORD tt_ws_send_close(tt_ws_conn *c, USHORT status, const void *reason, DWORD len);               /* src/http.cpp */
DWORD tt_ws_send_sync(tt_ws_conn *c, DWORD type, const void *snap, DWORD len);                     /* src/http.cpp */
DWORD tt_ws_send_async_begin(tt_ws_conn *c, DWORD type, const void *snap, DWORD len, char **out_f, size_t *out_flen, int *out_prev_frag,
                             tt::UnwindUndo *arm_u = nullptr, void *arm_obj = nullptr); /* src/http.cpp */
void tt_ws_send_async_abort_plain(tt_ws_conn *c, int prev_frag);                                   /* src/http.cpp */
void tt_ws_send_async_abort(tt_ws_conn *c, char *f, int prev_frag);                                /* src/http.cpp */
void tt_ws_send_async_done(tt_ws_conn *c);                                                         /* src/http.cpp */
DWORD tt_ws_recv_try_begin(tt_ws_conn *c);                                                         /* src/http.cpp */
void tt_ws_recv_end(tt_ws_conn *c);                                                                /* src/http.cpp */
DWORD tt_ws_recv_frame(tt_ws_conn *c, void *buf, DWORD len, DWORD *got, DWORD *type, bool guest);  /* src/http.cpp */
DWORD tt_ws_shutdown_try_begin(tt_ws_conn *c);                                                     /* src/http.cpp */
void tt_ws_shutdown_undo(tt_ws_conn *c);                                                           /* src/http.cpp */
int tt_ws_close_exchange(tt_ws_conn *c);                                                           /* src/http.cpp */
DWORD tt_ws_close_sync(tt_ws_conn *c, USHORT status, const void *reason, DWORD len);               /* src/http.cpp */
DWORD tt_ws_close_wait(tt_ws_conn *c);                                                             /* src/http.cpp */
DWORD tt_ws_query_close(tt_ws_conn *c, USHORT *status, std::string &reason);                       /* src/http.cpp */
int tt_http_add_headers_sv(std::vector<std::pair<std::string, std::string>> &h, const char *data, size_t len, DWORD flags, bool keep_trailing = false); /* src/http.cpp */
#include "util/unwind_undo.h"
#include "util/call_refs.h"
#include "util/fiber_tls.h"
#include "util/unwind_lock.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/box_vec.h"
#include "util/try_alloc.h"
#include "util/readlink_str.h"
#include "crypt_int.h"
#include "util/tls_certs.h"
#include "nt_io.h"
#include "util/ascii.h"
#include <openssl/crypto.h>
#include "util/base64.h"
#include "util/code_ptr.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/keep_errno.h"
#include "util/peek_len.h"
#include "util/http_url.h"
#include "util/http_verb.h"
#include "util/io_threads.h"
#include "util/proxy_list.h"
#include "util/random.h"
#include "util/rwlock.h"
#include "util/stack_room.h"
#include "util/url_pct.h"
#include "util/k32_alloc.h"
#include "util/wipe.h"
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <atomic>
#include <unordered_map>
#include <string_view>
#include <unistd.h>
#include <new>
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#define TT_NOSP __attribute__((no_stack_protector))


#define ERROR_WINHTTP(n) (12000 + (n))
#define ERROR_WINHTTP_INCORRECT_HANDLE_TYPE ERROR_WINHTTP(18)
#define ERROR_WINHTTP_INCORRECT_HANDLE_STATE ERROR_WINHTTP(19)
#define ERROR_WINHTTP_AUTODETECTION_FAILED ERROR_WINHTTP(180)
#define ERROR_WINHTTP_HEADER_NOT_FOUND ERROR_WINHTTP(150)
#define ERROR_WINHTTP_INVALID_QUERY_REQUEST ERROR_WINHTTP(154)
#define ERROR_WINHTTP_INVALID_OPTION ERROR_WINHTTP(9)
#define ERROR_WINHTTP_CANNOT_CALL_BEFORE_SEND ERROR_WINHTTP(101)
#define ERROR_INSUFFICIENT_BUFFER 122

namespace {
const char *env(const char *a, const char *b) { const char *v = getenv(a); if (!v || !*v) v = getenv(b); return v && *v ? v : nullptr; }
/* "http://user@host:port/" -> "host:port" */
std::string host_port(const char *url)
{
    std::string s = url;
    size_t p = s.find("://"); if (p != std::string::npos) s = s.substr(p + 3);
    p = s.rfind('@'); if (p != std::string::npos) s = s.substr(p + 1);
    p = s.find('/'); if (p != std::string::npos) s.resize(p);
    return s;
}
WCHAR *wdup(const std::string &s)   /* GlobalFree-able, as WinHTTP documents */
{
    tt::U16 w(s.c_str());
    if (!w.c_str()) return nullptr;
    size_t n = (tt_wcslen(w.c_str()) + 1) * 2;
    WCHAR *r = (WCHAR *)tt_local_alloc(n, false);
    if (!r) return nullptr;
    memcpy(r, w.c_str(), n);
    return r;
}

typedef void (WINAPI *status_cb)(void *h, DWORD_PTR ctx, DWORD status, void *info, DWORD len);
struct async_result { DWORD_PTR dwResult; DWORD dwError; };
constexpr uint32_t MAGIC = 0x57485454;
enum { K_SESSION = 1, K_CONNECT = 2, K_REQUEST = 3, K_RESOLVER = 4, K_SOCKET = 5 };

struct whandle;
void unref(whandle *h);
struct resolved_proxy_entry {
    bool is_proxy = false, is_bypass = false;
    int scheme = 0;
    std::string host;
    WORD port = 0;
};

struct whandle {
    uint32_t magic = MAGIC; int kind = 0;
    void *self = nullptr;
    std::atomic<int> refs{ 1 };
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    whandle *parent = nullptr;
    bool async = false, closed = false, closing_worker = false;
    bool left = false;   /* an exception or a jump left a status callback of a synchronous call */
    status_cb cb = nullptr; DWORD mask = 0; DWORD_PTR ctx = 0;
    DWORD resolve_ms = ~0u /* run1/sweep111 q1440.winhttp.1fresh.* */, connect_ms = 60000, send_ms = 30000, recv_ms = 30000;
    DWORD resp_ms = 90000;   /* RECEIVE_RESPONSE_TIMEOUT as set; read with resp_timeout() */
    DWORD connect_retries = 5, max_conns = 0xffffffffu, max_conns_1_0 = 0xffffffffu;
    DWORD autologon_policy = 0, max_redirects = 10, max_status_continue = 10;
    DWORD max_resp_hdr = 65536, max_resp_drain = 1048576, reject_userpwd = 0;
    bool revocation = false, revocation_offline_ok = false;   /* ENABLE_FEATURE(SSL_REVOCATION), IGNORE_CERT_REVOCATION_OFFLINE */
    DWORD ws_recv_buf = 32768, ws_send_buf = 32768, opt132 = 0;
    DWORD sec_flags = 0, decompress = 0, redirect_policy = 1, disabled = 0, passport_auth = 0;
    DWORD http_protocols = 0;
    bool has_http_protocols = false;
    DWORD secure_protocols = 0x0800u | 0x2000u;           /* TLS 1.2 | TLS 1.3 default */
    std::string agent, proxy, bypass; DWORD access = 0;   /* session (or per-request override) */
    bool auto_proxy = false;
    bool has_proxy_override = false;                      /* request: per-request WINHTTP_OPTION_PROXY */
    uint32_t autoproxy_gen = 0;
    tt_http_share *share = nullptr;
    bool proxy_resolved = false;                          /* resolver */
    DWORD proxy_resolve_err = 0;
    DWORD proxy_affinity = 0;
    std::vector<resolved_proxy_entry> proxy_entries;
    std::string host; WORD port = 0;                      /* connect */
    std::string verb, url; bool secure = false;           /* request */
    bool refresh = false;                                 /* request: WINHTTP_FLAG_REFRESH, no-cache headers added at send */
    std::string user, pass, proxy_user, proxy_pass;
    std::string opt_cred[4];   /* WINHTTP_OPTION_(PROXY_)USERNAME/PASSWORD as set; WinHttpSetCredentials does not show here */
    DWORD auth = 0, proxy_auth = 0;                       /* WinHttpSetCredentials' scheme; 0: options, any scheme */
    std::vector<std::pair<std::string, std::string>> headers;
    tt_http_req *req = nullptr;
    tt_http_worker *worker = nullptr;
    bool ws_upgrade = false;                              /* request: WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET */
    bool received = false;   /* request: WinHttpReceiveResponse got the headers; cleared by the next send (__atomic) */
    bool writing = false;    /* request: a WinHttpWriteData waits for the network in its job (__atomic) */
    bool send_failed = false;   /* request: the last send failed, nothing to receive (__atomic; cleared by the next send) */
    HANDLE unload_event = nullptr;                        /* session: WINHTTP_OPTION_UNLOAD_NOTIFY_EVENT */
    struct wsock *ws = nullptr;                           /* socket handle (WinHttpWebSocketCompleteUpgrade) */
    pthread_cond_t ws_cv = PTHREAD_COND_INITIALIZER;      /* mu: signalled when ws_busy becomes idle */
    tt_io_threads ws_busy;                                /* mu: the threads in a call on the socket handle */
    ~whandle() {
        tt_wipe(pass);
        tt_wipe(proxy_pass);
        tt_wipe(opt_cred[1]);
        tt_wipe(opt_cred[3]);
        if (req) delete req;
        if (worker) delete worker;
        if (kind == K_SESSION && share) tt_http_share_free(share);
        if (kind == K_SESSION && unload_event) {
            static void *s_set_ev, *s_close_h;
            auto set_ev = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_set_ev, "kernel32", "SetEvent");
            auto close_h = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_close_h, "kernel32", "CloseHandle");
            if (set_ev) set_ev(unload_event);
            if (close_h) close_h(unload_event);
        }
        if (parent) unref(parent);
        pthread_cond_destroy(&ws_cv);
        pthread_mutex_destroy(&mu);
    }
};
/* Win11 (win-26100-q1440 run1/sweep111 q1440.winhttp.*.response, run5/sweep118 q1440.timeouts.*): the larger of the two,
 * infinite if either is */
DWORD resp_timeout(const whandle *h)
{
    return !h->recv_ms || h->recv_ms == ~0u || h->resp_ms == ~0u ? ~0u : std::max(h->resp_ms, h->recv_ms);
}
pthread_rwlock_t hmap_mu = PTHREAD_RWLOCK_INITIALIZER;
std::unordered_map<uintptr_t, whandle *> *hmap;
std::atomic<bool> hmap_inited{ false };
uintptr_t hnext = 0x10000;
void ensure_inited()
{
    if (__builtin_expect(hmap_inited.load(std::memory_order_acquire), 1)) return;
    tt::SysvScopedWrLock l(hmap_mu);
    if (!hmap) hmap = new (std::nothrow) std::unordered_map<uintptr_t, whandle *>();
    if (hmap) hmap_inited.store(true, std::memory_order_release);
}

whandle *ref(whandle *h) { if (h) h->refs.fetch_add(1, std::memory_order_relaxed); return h; }
void unref(whandle *h) { if (h && h->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) { tt::kill_magic(h->magic); delete h; } }
struct href {
    whandle *p = nullptr;
    href() = default;
    explicit href(whandle *h) : p(h) {}
    href(const href &) = delete;
    href &operator=(const href &) = delete;
    href(href &&o) noexcept : p(o.p) { o.p = nullptr; }
    href &operator=(href &&o) noexcept { if (this != &o) { unref(p); p = o.p; o.p = nullptr; } return *this; }
    ~href() { unref(p); }
    explicit operator bool() const { return p != nullptr; }
    whandle *operator->() const { return p; }
    whandle *get() const { return p; }
};
href get_quiet(void *hh, int kind, DWORD *out_err)
{
    whandle *w = nullptr;
    bool inited = false;
    {
        tt::SysvScopedRdLock l(hmap_mu);
        inited = hmap != nullptr;
        if (hmap) {
            auto it = hmap->find((uintptr_t)hh);
            if (it != hmap->end() && !__atomic_load_n(&it->second->closed, __ATOMIC_ACQUIRE)) {
                w = it->second;
                if (!kind || w->kind == kind) ref(w);
                else { if (out_err) *out_err = ERROR_WINHTTP_INCORRECT_HANDLE_TYPE; return {}; }
            }
        }
    }
    /* before the first WinHttpOpen Windows has no handle table yet: ERROR_WINHTTP_NOT_INITIALIZED */
    if (!w) { if (out_err) *out_err = inited ? 6u /* ERROR_INVALID_HANDLE */ : ERROR_WINHTTP(172); return {}; }
    return href(w);
}
href get(void *hh, int kind = 0)
{
    DWORD err = 0;
    href r = get_quiet(hh, kind, &err);
    if (!r) tt_set_last_error(err);
    return r;
}
whandle *detach(void *hh)
{
    whandle *w = nullptr;
    bool inited = false;
    {
        tt::SysvScopedWrLock l(hmap_mu);
        inited = (hmap != nullptr);
        if (hmap) {
            auto it = hmap->find((uintptr_t)hh);
            if (it != hmap->end()) {
                w = it->second;
                hmap->erase(it);
                __atomic_store_n(&w->closed, true, __ATOMIC_SEQ_CST);
            }
        }
    }
    if (!w) tt_set_last_error(inited ? 6 /* ERROR_INVALID_HANDLE */ : 5023 /* ERROR_INVALID_STATE */);
    return w;
}
href create(int kind, whandle *parent)
{
    whandle *h = new (std::nothrow) whandle;   /* refs = 1 */
    if (!h) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return {}; }
    h->kind = kind; h->parent = ref(parent);
    if (kind == K_REQUEST) {
        h->req = new (std::nothrow) tt_http_req;
        if (!h->req) { unref(h); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return {}; }
    }
    if (parent) {
        pthread_mutex_lock(&parent->mu);
        h->cb = parent->cb; h->mask = parent->mask; h->ctx = parent->ctx;
        pthread_mutex_unlock(&parent->mu);
        h->async = parent->async;
        h->max_conns = parent->max_conns; h->max_conns_1_0 = parent->max_conns_1_0;
        h->autologon_policy = parent->autologon_policy;
        h->max_redirects = parent->max_redirects; h->max_status_continue = parent->max_status_continue;
        h->max_resp_hdr = parent->max_resp_hdr; h->max_resp_drain = parent->max_resp_drain;
        h->reject_userpwd = parent->reject_userpwd; h->revocation_offline_ok = parent->revocation_offline_ok; h->opt132 = parent->opt132;
        h->decompress = parent->decompress; h->redirect_policy = parent->redirect_policy; h->disabled = parent->disabled;
        /* what a connect handle cannot hold (timeouts, WebSocket buffers, protocols): a request takes the session's current
         * values, so a change to the session after WinHttpConnect reaches it (Windows) */
        whandle *tp = kind == K_REQUEST && parent->kind == K_CONNECT && parent->parent ? parent->parent : parent;
        h->resolve_ms = tp->resolve_ms; h->connect_ms = tp->connect_ms; h->connect_retries = tp->connect_retries;
        h->send_ms = tp->send_ms; h->recv_ms = tp->recv_ms; h->resp_ms = tp->resp_ms;
        h->ws_recv_buf = tp->ws_recv_buf; h->ws_send_buf = tp->ws_send_buf;
        h->sec_flags = tp->sec_flags; h->secure_protocols = tp->secure_protocols;
    }
    return href(h);   /* caller ref keeps h alive while publishing and firing HANDLE_CREATED */
}
bool assign_str_safe(std::string &dst, const std::string &src) noexcept
{
    if (!tt::try_str_reserve(dst, src.size())) return false;
    dst.assign(src);
    return true;
}
bool copy_headers_safe(std::vector<std::pair<std::string, std::string>> &dst,
                       const std::vector<std::pair<std::string, std::string>> &src,
                       size_t extra = 0) noexcept
{
    dst.clear();
    size_t want = 0;
    if (!tt::checked_add(src.size(), extra, &want) || !tt::try_vec_grow(dst, want)) return false;
    for (const auto &kv : src) {
        std::string k, v;
        if (!tt::try_str_reserve(k, kv.first.size()) || !tt::try_str_reserve(v, kv.second.size())) {
            dst.clear();
            return false;
        }
        k.assign(kv.first);
        v.assign(kv.second);
        dst.emplace_back(std::move(k), std::move(v));
    }
    return true;
}
void wh_local_free(void *p)
{
    if (p) tt_LocalFree(p);
}
void wh_local_free_wstr_secret(WCHAR *p)
{
    if (!p) return;
    size_t n = 0, bytes = 0;
    if (tt_peek_len(p, &n) && tt::checked_mul(n + 1, sizeof(WCHAR), &bytes))
        (void)tt_poke_zero(p, bytes);
    wh_local_free(p);
}
void *publish(whandle *h)
{
    tt::SysvScopedWrLock l(hmap_mu);
    if (!hmap) hmap = new (std::nothrow) std::unordered_map<uintptr_t, whandle *>();
    if (!hmap) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    hmap_inited.store(true, std::memory_order_release);
    if (!tt::try_hash_insert_probe(*hmap)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    uintptr_t id = ++hnext;
    h->self = (void *)id;
    hmap->emplace(id, ref(h));
    return h->self;
}
whandle *session_of(whandle *h) { while (h && h->kind != K_SESSION) h = h->parent; return h; }
static tt::FiberVal<int> winhttp_cb_depth;
constexpr int WINHTTP_MAX_INLINE_DEPTH = 5;
struct WinHttpDepthGuard {
    tt::UnwindUndo on_unwind;
    bool bumped;
    __attribute__((always_inline)) WinHttpDepthGuard()
        : on_unwind(nullptr, [](void *p) { if (p) winhttp_cb_depth.dec(); }),
          bumped(winhttp_cb_depth.inc())
    {
        if (bumped) on_unwind.held((void *)1);
    }
    ~WinHttpDepthGuard() { if (bumped) winhttp_cb_depth.dec(); }
};
[[gnu::noinline]] void notify(whandle *h, DWORD status, void *info, DWORD len)
{
    pthread_mutex_lock(&h->mu);
    status_cb cb = h->cb;
    DWORD mask = h->mask;
    DWORD_PTR ctx = h->ctx;
    pthread_mutex_unlock(&h->mu);
    if (cb && (mask & status) && tt_code_callable((const void *)cb)) {
        tt_undo_left();
        if (tt_stack_ends(64 * 1024)) return;
        tt::AppCall app;
        WinHttpDepthGuard dg;
        /* the call that was left keeps the handle on Windows 11: WinHttpCloseHandle works, HANDLE_CLOSING never comes (recorded
         * for synchronous requests) */
        tt::UnwindUndo on_unwind(h->async ? nullptr : h, [](void *p) { if (p) __atomic_store_n(&((whandle *)p)->left, true, __ATOMIC_RELEASE); }, true);
        cb(h->self, ctx, status, info, len);
    }
}
void created(whandle *h) { void *self = h->self; notify(h, 0x400 /* HANDLE_CREATED */, &self, sizeof self); }
DWORD map_err(tt_http_err e)
{
    switch (e) {
    case TT_HTTP_OK: return 0;
    case TT_HTTP_URL: return ERROR_WINHTTP(5);
    case TT_HTTP_SCHEME: return ERROR_WINHTTP(6);
    case TT_HTTP_RESOLVE: return ERROR_WINHTTP(7);
    case TT_HTTP_CONNECT: return ERROR_WINHTTP(29);
    case TT_HTTP_TIMEOUT: return ERROR_WINHTTP(2);
    case TT_HTTP_TLS: case TT_HTTP_CERT: case TT_HTTP_CERT_REVOKED: case TT_HTTP_CERT_REV_UNKNOWN: return ERROR_WINHTTP(175);   /* SECURE_FAILURE */
    case TT_HTTP_RESET: return ERROR_WINHTTP(30);   /* CONNECTION_ERROR */
    case TT_HTTP_PROTOCOL: return ERROR_WINHTTP(152);
    case TT_HTTP_REDIRECT:
    case TT_HTTP_HTTPS_TO_HTTP: return ERROR_WINHTTP(156);
    case TT_HTTP_CANCELLED: return ERROR_WINHTTP(17);
    default: return ERROR_WINHTTP(4);
    }
}
[[gnu::noinline]] bool post_job(whandle *h, std::function<void()> f, tt::UnwindUndo *disarm_on_push = nullptr)
{
    if (disarm_on_push) tt_undo_left_below();
    else tt_undo_left();   /* a strand that a jump out of an inline callback left claimed (bug: no job of the request ran any more) */
    pthread_mutex_lock(&h->mu);
    if (h->closing_worker) { pthread_mutex_unlock(&h->mu); return false; }
    if (!h->worker) {
        constexpr size_t hw_probe = sizeof(tt_http_worker) + (sizeof(std::function<void()>) > 512u ? sizeof(std::function<void()>) : 512u) + 32u * sizeof(void *);
        h->worker = tt::try_alloc_probe(hw_probe) ? new (std::nothrow) tt_http_worker : nullptr;
    }
    if (!h->worker) { pthread_mutex_unlock(&h->mu); return false; }
    ref(h);
    bool ok = h->worker->post([h, fn = std::move(f)]() mutable { fn(); unref(h); }, disarm_on_push);
    pthread_mutex_unlock(&h->mu);
    if (!ok) unref(h);
    return ok;
}
/* the request's error; a program learns from the callback why a connection is not secure, also for a synchronous request */
DWORD secure_failure(whandle *h, DWORD err)
{
    if (err == ERROR_WINHTTP(175)) {
        tt_http_err e = h->req ? tt_http_get_err(h->req) : TT_HTTP_TLS;
        DWORD f = e == TT_HTTP_CERT ? 0x8 /* INVALID_CA */ : e == TT_HTTP_CERT_REVOKED ? 0x4 /* CERT_REVOKED */ :
                  e == TT_HTTP_CERT_REV_UNKNOWN ? 0x1 /* CERT_REV_FAILED */ : 0x80000000u /* SECURITY_CHANNEL_ERROR */;
        notify(h, 0x10000 /* SECURE_FAILURE */, &f, sizeof f);
    }
    return err;
}
void fail_async(whandle *h, DWORD api, DWORD err)
{
    if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) return;
    secure_failure(h, err);
    async_result r{ api, err };
    notify(h, 0x200000 /* REQUEST_ERROR */, &r, sizeof r);
}
/* proxy for a request: "" = environment, "-" = none */
std::string proxy_for(whandle *h, bool secure, std::string *noproxy_out = nullptr, bool *oom_out = nullptr)
{
    if (oom_out) *oom_out = false;
    if (!h) return "";
    DWORD access = 0;
    std::string list;
    bool got = false, oom = false;
    if (h->kind == K_REQUEST) {
        pthread_mutex_lock(&h->mu);
        if (h->has_proxy_override) {
            access = h->access;
            if (!assign_str_safe(list, h->proxy)) oom = true;
            if (!oom && noproxy_out) {
                if (access == 3) { if (!assign_str_safe(*noproxy_out, h->bypass)) oom = true; }
                else noproxy_out->clear();
            }
            got = true;
        }
        pthread_mutex_unlock(&h->mu);
        if (oom) { if (oom_out) *oom_out = true; return ""; }
    }
    if (!got) {
        whandle *s = session_of(h);
        if (!s) return "";
        pthread_mutex_lock(&s->mu);
        access = s->access;
        if (!assign_str_safe(list, s->proxy)) oom = true;
        if (!oom && noproxy_out) {
            if (access == 3) { if (!assign_str_safe(*noproxy_out, s->bypass)) oom = true; }
            else noproxy_out->clear();
        }
        pthread_mutex_unlock(&s->mu);
        if (oom) { if (oom_out) *oom_out = true; return ""; }
    }
    if (access == 1 /* NO_PROXY */) return "-";
    if (access != 3 /* NAMED_PROXY */ || list.empty()) return "";
    std::string pick = tt_proxy_pick(list, secure);
    if (pick.empty()) return "";
    return pick.find("://") == std::string::npos ? "http://" + pick : pick;
}
} // namespace

/* ---- proxy configuration ---- */
struct IE_PROXY_CONFIG { BOOL fAutoDetect; WCHAR *lpszAutoConfigUrl, *lpszProxy, *lpszProxyBypass; };
static std::string env_proxy_list(void)
{
    const char *https = env("https_proxy", "HTTPS_PROXY"), *http = env("http_proxy", "HTTP_PROXY");
    std::string list;
    if (http) list += "http=" + host_port(http);
    if (https) list += (list.empty() ? "" : ";") + std::string("https=") + host_port(https);
    return list;
}
static std::string env_bypass(void) { const char *no = env("no_proxy", "NO_PROXY"); std::string b = no ? no : ""; for (char &ch : b) if (ch == ',') ch = ';'; return b; }
static WINAPI BOOL tt_WinHttpGetIEProxyConfigForCurrentUser(IE_PROXY_CONFIG *c)
{
    if (!c || !tt_mem_writable(c, sizeof *c)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    IE_PROXY_CONFIG out{};
    std::string list = env_proxy_list(), b = env_bypass();
    if (!list.empty()) {
        out.lpszProxy = wdup(list);
        if (!out.lpszProxy) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    if (!b.empty()) {
        out.lpszProxyBypass = wdup(b);
        if (!out.lpszProxyBypass) { wh_local_free(out.lpszProxy); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    if (!tt_poke_copy(c, &out, sizeof out)) {
        wh_local_free(out.lpszProxy);
        wh_local_free(out.lpszProxyBypass);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}
struct PROXY_INFO { DWORD dwAccessType; WCHAR *lpszProxy, *lpszProxyBypass; };

namespace {
/* The default proxy configuration (WinHttpSetDefaultProxyConfiguration, "netsh winhttp set proxy"): HKLM's
 * Connections\WinHttpSettings, a header (version 0x18, a DWORD written as 0, PROXY_TYPE_DIRECT 1 / PROXY_TYPE_PROXY 2)
 * then the proxy list and the bypass list, each a DWORD length and that many ANSI bytes. Writing it needs
 * administrator rights, as on Windows (the registry's access check decides). */
typedef void *HKEY_;
#define HKLM_ ((HKEY_)(ULONG_PTR)(LONG)0x80000002)
const char16_t CONN_KEY[] = u"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections";
const char16_t SETTINGS_VALUE[] = u"WinHttpSettings";
typedef LONG (WINAPI *reg_create_t)(HKEY_, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY_ *, DWORD *);
typedef LONG (WINAPI *reg_open_t)(HKEY_, const WCHAR *, DWORD, DWORD, HKEY_ *);
typedef LONG (WINAPI *reg_close_t)(HKEY_);
typedef LONG (WINAPI *reg_set_t)(HKEY_, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *reg_get_t)(HKEY_, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
void *s_reg_create, *s_reg_open, *s_reg_close, *s_reg_set, *s_reg_get;
struct stored_proxy { bool found = false, direct = true; std::string proxy, bypass; };
stored_proxy read_default_proxy(void)
{
    stored_proxy r;
    auto ropen = (reg_open_t)tt_cached_builtin(&s_reg_open, "advapi32", "RegOpenKeyExW");
    auto rget = (reg_get_t)tt_cached_builtin(&s_reg_get, "advapi32", "RegQueryValueExW");
    auto rclose = (reg_close_t)tt_cached_builtin(&s_reg_close, "advapi32", "RegCloseKey");
    HKEY_ k = nullptr;
    if (!ropen || !rget || !rclose || ropen(HKLM_, (const WCHAR *)CONN_KEY, 0, 0x20019 /* KEY_READ */, &k)) return r;
    std::vector<BYTE> b(4096);
    DWORD type = 0, n = (DWORD)b.size();
    LONG e = rget(k, (const WCHAR *)SETTINGS_VALUE, nullptr, &type, b.data(), &n);
    if (e == 234 /* ERROR_MORE_DATA: a long bypass list */) { b.resize(n); e = rget(k, (const WCHAR *)SETTINGS_VALUE, nullptr, &type, b.data(), &n); }
    rclose(k);
    if (e || type != 3 /* REG_BINARY */ || n < 12) return r;
    DWORD hdr[3]; memcpy(hdr, b.data(), 12);
    if (hdr[0] != 0x18) return r;
    size_t off = 12;
    auto str = [&](std::string &out) {   /* a DWORD length and the bytes; a short or missing field reads as empty */
        DWORD len = 0;
        if (off + 4 > n) return;
        memcpy(&len, b.data() + off, 4); off += 4;
        if (len > n - off) { off = n; return; }
        if (len) out.assign((const char *)(b.data() + off), len); else out.clear();
        off += len;
    };
    str(r.proxy); str(r.bypass);
    r.found = true;
    r.direct = !(hdr[2] & 2) || r.proxy.empty();
    return r;
}
bool write_default_proxy(DWORD flags, const std::string &proxy, const std::string &bypass, LONG *err)
{
    auto rcreate = (reg_create_t)tt_cached_builtin(&s_reg_create, "advapi32", "RegCreateKeyExW");
    auto rset = (reg_set_t)tt_cached_builtin(&s_reg_set, "advapi32", "RegSetValueExW");
    auto rclose = (reg_close_t)tt_cached_builtin(&s_reg_close, "advapi32", "RegCloseKey");
    if (!rcreate || !rset || !rclose) { *err = 120 /* ERROR_CALL_NOT_IMPLEMENTED */; return false; }
    HKEY_ k = nullptr;
    *err = rcreate(HKLM_, (const WCHAR *)CONN_KEY, 0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &k, nullptr);
    if (*err) return false;
    std::vector<BYTE> b(12 + 4 + proxy.size() + 4 + bypass.size());
    DWORD hdr[3] = { 0x18, 0, flags };
    DWORD pl = (DWORD)proxy.size(), bl = (DWORD)bypass.size();
    memcpy(b.data(), hdr, 12);
    memcpy(b.data() + 12, &pl, 4); if (pl) memcpy(b.data() + 16, proxy.data(), pl);
    memcpy(b.data() + 16 + pl, &bl, 4); if (bl) memcpy(b.data() + 20 + pl, bypass.data(), bl);
    *err = rset(k, (const WCHAR *)SETTINGS_VALUE, 0, 3 /* REG_BINARY */, b.data(), (DWORD)b.size());
    rclose(k);
    return !*err;
}
/* a proxy or bypass list: printable ASCII (WinHTTP rejects control and non-ASCII characters) */
bool valid_ascii_list(const std::string &s)
{
    for (unsigned char c : s) if (c < 0x20 || c > 0x7E) return false;
    return true;
}
}
static WINAPI BOOL tt_WinHttpGetDefaultProxyConfiguration(PROXY_INFO *p)
{
    if (!p || !tt_mem_writable(p, sizeof *p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    stored_proxy st = read_default_proxy();
    std::string list = st.found ? (st.direct ? "" : st.proxy) : env_proxy_list(), b = st.found ? st.bypass : env_bypass();
    PROXY_INFO out{};
    out.dwAccessType = list.empty() ? 1 /* NO_PROXY */ : 3 /* NAMED_PROXY */;
    if (!list.empty()) {
        out.lpszProxy = wdup(list);
        if (!out.lpszProxy) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (!b.empty()) {
            out.lpszProxyBypass = wdup(b);
            if (!out.lpszProxyBypass) { wh_local_free(out.lpszProxy); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        }
    }
    if (!tt_poke_copy(p, &out, sizeof out)) {
        wh_local_free(out.lpszProxy);
        wh_local_free(out.lpszProxyBypass);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}
static void sync_default_proxy_settings(DWORD flags, const std::string &proxy, const std::string &bypass);
static bool safe_wstr_u8(const WCHAR *w, std::string &out);
static WINAPI BOOL tt_WinHttpSetDefaultProxyConfiguration(PROXY_INFO *p)
{
    PROXY_INFO pi{};
    if (!p || !tt_peek_copy(&pi, p, sizeof pi)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD flags = 1 /* PROXY_TYPE_DIRECT */;
    std::string proxy, bypass;
    if (pi.dwAccessType == 3 /* NAMED_PROXY */) {
        if (!pi.lpszProxy || !safe_wstr_u8(pi.lpszProxy, proxy) || proxy.empty() || !valid_ascii_list(proxy) ||
            (pi.lpszProxyBypass && (!safe_wstr_u8(pi.lpszProxyBypass, bypass) || !valid_ascii_list(bypass)))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        flags |= 2 /* PROXY_TYPE_PROXY */;
    } else if (pi.dwAccessType != 1 /* NO_PROXY */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    LONG err = 0;
    if (!write_default_proxy(flags, proxy, bypass, &err)) { tt_set_last_error((DWORD)err); return FALSE; }
    sync_default_proxy_settings(flags, proxy, bypass);
    tt_set_last_error(0);
    return TRUE;
}
static bool detect_wpad_dns_a(std::string &url_out, tt::TryBuf *body_out = nullptr);
static WINAPI BOOL tt_WinHttpDetectAutoProxyConfigUrl(DWORD flags, WCHAR **url)
{
    WCHAR *nil = nullptr;
    if (!flags || (flags & ~3u) || !url || !tt_poke(url, nil)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags & 2u /* WINHTTP_AUTO_DETECT_TYPE_DNS_A */) {
        std::string found;
        if (detect_wpad_dns_a(found)) {
            WCHAR *w = wdup(found);
            if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            if (!tt_poke(url, w)) { wh_local_free(w); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            tt_set_last_error(0);
            return TRUE;
        }
    }
    tt_set_last_error(ERROR_WINHTTP_AUTODETECTION_FAILED);
    return FALSE;
}
static WINAPI BOOL tt_WinHttpGetProxyForUrl(void *h, const WCHAR *url, void *opts, void *info);
static WINAPI TT_NOSP DWORD tt_WinHttpCreateProxyResolver(void *session, void **out)
{
    if (!session) return ERROR_INVALID_HANDLE;
    bool inited = false;
    {
        tt::ScopedRdLock l(hmap_mu);
        inited = (hmap != nullptr);
    }
    if (!inited) return ERROR_WINHTTP(172) /* ERROR_WINHTTP_NOT_INITIALIZED */;
    DWORD err = 0;
    href s = get_quiet(session, K_SESSION, &err);
    if (!s) return err;
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERROR_INVALID_PARAMETER;
    if (!s->async) return ERROR_WINHTTP_INCORRECT_HANDLE_TYPE;   /* only for an asynchronous session (Win11 26100) */
    href h = create(K_RESOLVER, s.get());
    if (!h) return ERROR_NOT_ENOUGH_MEMORY;
    void *ret = publish(h.get());
    if (!ret) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_poke(out, ret)) {
        if (whandle *d = detach(ret)) unref(d);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
struct PROXY_RESULT_ENTRY { BOOL fProxy, fBypass; int ProxyScheme; WCHAR *pwszProxy; WORD ProxyPort; };
struct PROXY_RESULT { DWORD cEntries; PROXY_RESULT_ENTRY *pEntries; };
struct PROXY_RESULT_EX {
    DWORD cEntries;
    PROXY_RESULT_ENTRY *pEntries;
    HANDLE hProxyDetectionHandle;
    DWORD dwProxyInterfaceAffinity;
};
struct PROXY_NETWORKING_KEY { BYTE pbBuffer[128]; };
struct PROXY_SETTINGS_FT { DWORD dwLowDateTime, dwHighDateTime; };
struct PROXY_SETTINGS {
    DWORD dwStructSize;
    DWORD dwFlags;
    DWORD dwCurrentSettingsVersion;
    WCHAR *pwszConnectionName;
    WCHAR *pwszProxy;
    WCHAR *pwszProxyBypass;
    WCHAR *pwszAutoconfigUrl;
    WCHAR *pwszAutoconfigSecondaryUrl;
    DWORD dwAutoDiscoveryFlags;
    WCHAR *pwszLastKnownGoodAutoConfigUrl;
    DWORD dwAutoconfigReloadDelayMins;
    PROXY_SETTINGS_FT ftLastKnownDetectTime;
    DWORD dwDetectedInterfaceIpCount;
    DWORD *pdwDetectedInterfaceIp;
    DWORD cNetworkKeys;
    PROXY_NETWORKING_KEY *pNetworkKeys;
};
struct AUTOPROXY_OPTIONS {
    DWORD dwFlags;
    DWORD dwAutoDetectFlags;
    const WCHAR *lpszAutoConfigUrl;
    void *lpvReserved;
    DWORD dwReserved;
    BOOL fAutoLogonIfChallenged;
};
static_assert(sizeof(PROXY_RESULT_ENTRY) == (TT_64 ? 32 : 20), "WINHTTP_PROXY_RESULT_ENTRY ABI");
static_assert(sizeof(PROXY_RESULT) == (TT_64 ? 16 : 8), "WINHTTP_PROXY_RESULT ABI");
static_assert(sizeof(PROXY_RESULT_EX) == (TT_64 ? 32 : 16), "WINHTTP_PROXY_RESULT_EX ABI");
static_assert(sizeof(PROXY_SETTINGS) == (TT_64 ? 112 : 68), "WINHTTP_PROXY_SETTINGS ABI");
static_assert(sizeof(AUTOPROXY_OPTIONS) == (TT_64 ? 32 : 24), "WINHTTP_AUTOPROXY_OPTIONS ABI");

namespace {
struct saved_proxy_settings {
    DWORD flags = 1 /* PROXY_TYPE_DIRECT */;
    DWORD version = 1;
    std::string conn_name, proxy, bypass, pac_url, pac_url2, lkg_pac_url;
    DWORD autodiscover_flags = 0, reload_delay_mins = 0;
    PROXY_SETTINGS_FT last_detect = {};
    std::vector<DWORD> detected_ips;
    std::vector<PROXY_NETWORKING_KEY> net_keys;
};
pthread_mutex_t g_proxy_settings_mu = PTHREAD_MUTEX_INITIALIZER;
DWORD g_proxy_settings_version = 1;
std::unordered_map<std::string, saved_proxy_settings> *g_proxy_settings_map = nullptr;
} // namespace

static void sync_default_proxy_settings(DWORD flags, const std::string &proxy, const std::string &bypass)
{
    std::string px, bp;
    if (!assign_str_safe(px, proxy) || !assign_str_safe(bp, bypass)) {
        pthread_mutex_lock(&g_proxy_settings_mu);
        ++g_proxy_settings_version;
        pthread_mutex_unlock(&g_proxy_settings_mu);
        return;
    }
    pthread_mutex_lock(&g_proxy_settings_mu);
    if (g_proxy_settings_map) {
        auto it = g_proxy_settings_map->find("");
        if (it != g_proxy_settings_map->end()) {
            it->second.flags = flags;
            it->second.proxy.swap(px);
            it->second.bypass.swap(bp);
            it->second.version = ++g_proxy_settings_version;
        } else if (tt::try_hash_insert_probe(*g_proxy_settings_map)) {
            saved_proxy_settings st;
            st.flags = flags;
            st.proxy.swap(px);
            st.bypass.swap(bp);
            st.version = ++g_proxy_settings_version;
            g_proxy_settings_map->emplace(std::string(), std::move(st));
        } else {
            ++g_proxy_settings_version;
        }
    } else {
        ++g_proxy_settings_version;
    }
    pthread_mutex_unlock(&g_proxy_settings_mu);
}

namespace {

bool try_buf_to_str(const tt::TryBuf &tb, std::string &out, bool *oom = nullptr)
{
    out.clear();
    if (!tb.size()) return true;
    if (tb.size() > 15) {
        size_t need = 0;
        if (!tt::checked_add(tb.size(), (size_t)1, &need) || !tt::try_alloc_probe(need)) {
            if (oom) *oom = true;
            return false;
        }
    }
    std::string(tb.data(), tb.size()).swap(out);
    return true;
}
bool w_to_u8_buf(const WCHAR *w, size_t n, tt::TryBuf &out, bool *oom = nullptr)
{
    if (oom) *oom = false;
    tt::TryBuf tb;
    if (!w || !n) { out.swap(tb); return true; }
    constexpr size_t HEAP_CHUNK = 65536;
    WCHAR *heap = (WCHAR *)malloc((HEAP_CHUNK + 1) * sizeof(WCHAR));
    WCHAR stk[1025];
    WCHAR *tmp = heap ? heap : stk;
    size_t chunk = heap ? HEAP_CHUNK : 1024;
    size_t off = 0;
    while (off < n) {
        size_t take = (n - off) < chunk ? (n - off) : chunk;
        if (!tt_peek_copy(tmp, w + off, take * sizeof(WCHAR))) { free(heap); return false; }
        size_t eff = take;
        for (size_t k = 0; k < take; k++) { if (tmp[k] == 0) { eff = k; break; } }
        if (eff == take && off + take < n && tmp[take - 1] >= 0xD800 && tmp[take - 1] <= 0xDBFF) {
            if (!tt_peek_copy(tmp + take, w + off + take, sizeof(WCHAR))) { free(heap); return false; }
            if (tmp[take] != 0) eff = take + 1;
        }
        if (eff) {
            char *s = tt_w2u(tmp, (int)eff);
            if (!s) { free(heap); if (oom) *oom = true; return false; }
            bool ok = tb.append(s, strlen(s));
            free(s);
            if (!ok) { free(heap); if (oom) *oom = true; return false; }
        }
        if (eff < take) break;
        off += eff;
    }
    free(heap);
    out.swap(tb);
    return true;
}
bool w_to_u8_fallible(const WCHAR *w, size_t n, std::string &out, bool *oom = nullptr)
{
    tt::TryBuf tb;
    if (!w_to_u8_buf(w, n, tb, oom)) { out.clear(); return false; }
    return try_buf_to_str(tb, out, oom);
}

} // namespace

static bool safe_wstr_u8(const WCHAR *w, std::string &out)
{
    if (!w) { out.clear(); return true; }
    size_t n = 0;
    if (!tt_peek_len(w, &n)) return false;
    return w_to_u8_fallible(w, n, out);
}

namespace {

bool parse_proxy_spec(const std::string &list, bool secure, std::string &out_host, WORD &out_port, int &out_scheme)
{
    std::string pick = tt_proxy_pick(list, secure);
    if (pick.empty()) return false;
    out_scheme = 1; /* INTERNET_SCHEME_HTTP */
    size_t sp = pick.find("://");
    if (sp != std::string::npos) {
        if (pick.compare(0, sp, "https") == 0) out_scheme = 2;
        pick = pick.substr(sp + 3);
    }
    size_t sl = pick.find('/');
    if (sl != std::string::npos) pick.resize(sl);
    out_port = (out_scheme == 2) ? 443 : 80;
    size_t col = pick.rfind(':');
    if (col != std::string::npos && pick.find(']') == std::string::npos) {
        tt::KeepErrno ke;
        unsigned long pv = strtoul(pick.c_str() + col + 1, nullptr, 10);
        if (pv > 0 && pv <= 65535) out_port = (WORD)pv;
        pick.resize(col);
    }
    if (pick.empty()) return false;
    out_host = std::move(pick);
    return true;
}

std::vector<resolved_proxy_entry> resolve_entries_for_url(whandle *resolver, const std::string &url_u8, bool *oom_out = nullptr)
{
    if (oom_out) *oom_out = false;
    bool secure = (url_u8.size() >= 8 && strncasecmp(url_u8.c_str(), "https://", 8) == 0);
    std::string target_host;
    size_t sp = url_u8.find("://");
    if (sp != std::string::npos) {
        size_t hs = sp + 3;
        size_t he = url_u8.find_first_of(":/?#", hs);
        target_host = url_u8.substr(hs, he == std::string::npos ? std::string::npos : he - hs);
    }
    std::string plist, bypass;
    bool explicit_direct = false, oom = false;
    whandle *s = session_of(resolver);
    if (s) {
        pthread_mutex_lock(&s->mu);
        if (s->access == 1 /* NO_PROXY */) explicit_direct = true;
        else if (s->access == 3 /* NAMED_PROXY */)
            oom = !assign_str_safe(plist, s->proxy) || !assign_str_safe(bypass, s->bypass);
        pthread_mutex_unlock(&s->mu);
        if (oom) { if (oom_out) *oom_out = true; return {}; }
    }
    if (!explicit_direct && plist.empty()) {
        pthread_mutex_lock(&g_proxy_settings_mu);
        if (g_proxy_settings_map) {
            auto it = g_proxy_settings_map->find("");
            if (it != g_proxy_settings_map->end()) {
                if (it->second.flags & 2 /* PROXY_TYPE_PROXY */) {
                    oom = !assign_str_safe(plist, it->second.proxy) || !assign_str_safe(bypass, it->second.bypass);
                } else if (it->second.flags & 1 /* PROXY_TYPE_DIRECT */) {
                    explicit_direct = true;
                }
            }
        }
        pthread_mutex_unlock(&g_proxy_settings_mu);
        if (oom) { if (oom_out) *oom_out = true; return {}; }
    }
    if (!explicit_direct && plist.empty()) {
        stored_proxy st = read_default_proxy();
        if (st.found && !st.direct) { plist = st.proxy; bypass = st.bypass; }
        else if (!st.found) { plist = env_proxy_list(); bypass = env_bypass(); }
    }
    std::vector<resolved_proxy_entry> out;
    std::string ph; WORD pp = 80; int ps = 1;
    if (!plist.empty() && !tt_proxy_bypassed(target_host, bypass) && parse_proxy_spec(plist, secure, ph, pp, ps)) {
        out.push_back({ true, false, ps, ph, pp });
    } else {
        out.push_back({ false, tt_proxy_bypassed(target_host, bypass), 0, "", 0 });
    }
    return out;
}

DWORD start_proxy_resolve(void *resolver, const WCHAR *url, AUTOPROXY_OPTIONS *opts,
                          DWORD sel_len, const BYTE *sel, DWORD_PTR ctx)
{
    if (!resolver) return ERROR_INVALID_HANDLE;
    AUTOPROXY_OPTIONS ov{};
    if (!url || !opts || !tt_peek_copy(&ov, opts, sizeof ov)) return ERROR_INVALID_PARAMETER;
    if (!(ov.dwFlags & 3u)) return ERROR_INVALID_PARAMETER;
    if (sel_len && (!sel || !tt_mem_readable(sel, sel_len))) return ERROR_INVALID_PARAMETER;
    std::string url_u8;
    if (!safe_wstr_u8(url, url_u8) || url_u8.empty()) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    href w = get_quiet(resolver, K_RESOLVER, &err);
    if (!w) return err;
    if (url_u8.find("://") == std::string::npos) return ERROR_WINHTTP(5) /* UNRECOGNIZED_SCHEME / INVALID_URL */;
    if ((ov.dwFlags & 0x2u /* WINHTTP_AUTOPROXY_CONFIG_URL */)) {
        std::string pac;
        if (!ov.lpszAutoConfigUrl || !safe_wstr_u8(ov.lpszAutoConfigUrl, pac) || pac.empty())
            return ERROR_INVALID_PARAMETER;
    }
    whandle *raw = w.get();
    ref(raw);
    bool posted = post_job(raw, [raw, url_u8, ctx]() {
        if (!__atomic_load_n(&raw->closed, __ATOMIC_ACQUIRE)) {
            bool oom = false;
            auto entries = resolve_entries_for_url(raw, url_u8, &oom);
            status_cb cb = nullptr;
            DWORD mask = 0;
            void *self = raw->self;
            pthread_mutex_lock(&raw->mu);
            raw->proxy_entries = std::move(entries);
            raw->proxy_resolve_err = oom ? ERROR_NOT_ENOUGH_MEMORY : 0;
            raw->proxy_resolved = true;
            cb = raw->cb;
            mask = raw->mask;
            pthread_mutex_unlock(&raw->mu);
            if (cb && (mask & 0x01000000u /* WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE */) && tt_code_callable((const void *)cb)) {
                tt::AppCall app;
                cb(self, ctx, 0x01000000u, nullptr, 0);
            }
        }
        unref(raw);
    });
    if (!posted) { unref(raw); return ERROR_WINHTTP_INCORRECT_HANDLE_STATE; }
    return 997 /* ERROR_IO_PENDING */;
}

DWORD fill_proxy_entries(whandle *w, DWORD *out_count, PROXY_RESULT_ENTRY **out_entries)
{
    std::vector<resolved_proxy_entry> snap;
    bool oom = false;
    pthread_mutex_lock(&w->mu);
    if (!w->proxy_resolved) { pthread_mutex_unlock(&w->mu); return ERROR_WINHTTP_INCORRECT_HANDLE_STATE; }
    if (w->proxy_resolve_err) { DWORD e = w->proxy_resolve_err; pthread_mutex_unlock(&w->mu); return e; }
    if (!tt::try_vec_grow(snap, w->proxy_entries.size())) {
        oom = true;
    } else {
        for (const auto &e : w->proxy_entries) {
            resolved_proxy_entry cp{ e.is_proxy, e.is_bypass, e.scheme, {}, e.port };
            if (!assign_str_safe(cp.host, e.host)) { oom = true; break; }
            snap.push_back(std::move(cp));
        }
    }
    pthread_mutex_unlock(&w->mu);
    if (oom) return ERROR_NOT_ENOUGH_MEMORY;

    *out_count = 0;
    *out_entries = nullptr;
    if (snap.empty()) return 0;
    auto *arr = (PROXY_RESULT_ENTRY *)tt_local_alloc(snap.size() * sizeof(PROXY_RESULT_ENTRY), true);
    if (!arr) return ERROR_NOT_ENOUGH_MEMORY;
    for (size_t i = 0; i < snap.size(); i++) {
        arr[i].fProxy = snap[i].is_proxy ? TRUE : FALSE;
        arr[i].fBypass = snap[i].is_bypass ? TRUE : FALSE;
        arr[i].ProxyScheme = snap[i].scheme;
        arr[i].pwszProxy = snap[i].host.empty() ? nullptr : wdup(snap[i].host);
        arr[i].ProxyPort = snap[i].port;
    }
    *out_count = (DWORD)snap.size();
    *out_entries = arr;
    return 0;
}
} // namespace

static WINAPI DWORD tt_WinHttpGetProxyForUrlEx(void *resolver, const WCHAR *url, AUTOPROXY_OPTIONS *opts, DWORD_PTR ctx)
{
    return start_proxy_resolve(resolver, url, opts, 0, nullptr, ctx);
}
static WINAPI DWORD tt_WinHttpGetProxyForUrlEx2(void *resolver, const WCHAR *url, AUTOPROXY_OPTIONS *opts,
                                                DWORD sel_len, BYTE *sel, DWORD_PTR ctx)
{
    return start_proxy_resolve(resolver, url, opts, sel_len, sel, ctx);
}
static void free_proxy_entries_arr(DWORD count, PROXY_RESULT_ENTRY *entries)
{
    if (!entries) return;
    for (DWORD i = 0; i < count; i++) tt_LocalFree(entries[i].pwszProxy);
    tt_LocalFree(entries);
}
static WINAPI DWORD tt_WinHttpGetProxyResult(void *resolver, PROXY_RESULT *result)
{
    DWORD err = 0;
    href w = get_quiet(resolver, K_RESOLVER, &err);
    if (!w) return err;
    if (!result || !tt_mem_writable(result, sizeof *result)) return ERROR_INVALID_PARAMETER;
    PROXY_RESULT out{};
    err = fill_proxy_entries(w.get(), &out.cEntries, &out.pEntries);
    if (err) return err;
    if (!tt_probe_poke_copy(result, &out, sizeof out)) {
        free_proxy_entries_arr(out.cEntries, out.pEntries);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_WinHttpGetProxyResultEx(void *resolver, PROXY_RESULT_EX *result)
{
    DWORD err = 0;
    href w = get_quiet(resolver, K_RESOLVER, &err);
    if (!w) return err;
    if (!result || !tt_mem_writable(result, sizeof *result)) return ERROR_INVALID_PARAMETER;
    PROXY_RESULT_EX out{};
    err = fill_proxy_entries(w.get(), &out.cEntries, &out.pEntries);
    if (!err) {
        pthread_mutex_lock(&w->mu);
        out.dwProxyInterfaceAffinity = w->proxy_affinity;
        pthread_mutex_unlock(&w->mu);
        if (!tt_probe_poke_copy(result, &out, sizeof out)) {
            free_proxy_entries_arr(out.cEntries, out.pEntries);
            return ERROR_INVALID_PARAMETER;
        }
    } else {
        void *z = nullptr;
        DWORD za = 0;
        tt_probe_poke_copy(&result->hProxyDetectionHandle, &z, sizeof z);
        tt_probe_poke_copy(&result->dwProxyInterfaceAffinity, &za, sizeof za);
    }
    return err;
}
static void free_guest_proxy_result_entries(DWORD count, PROXY_RESULT_ENTRY *entries)
{
    if (!entries) return;
    size_t bytes = 0;
    if (count &&
        !__builtin_mul_overflow((size_t)count, sizeof(PROXY_RESULT_ENTRY), &bytes) &&
        tt_mem_readable(entries, bytes)) {
        for (DWORD i = 0; i < count; i++) {
            void *p = nullptr;
            if (!tt_peek_ptr(&entries[i].pwszProxy, &p)) break;
            if (p) {
                WCHAR *nil = nullptr;
                (void)tt_poke(&entries[i].pwszProxy, nil);
                tt_LocalFree(p);
            }
        }
    }
    tt_LocalFree(entries);
}
static WINAPI void tt_WinHttpFreeProxyResult(PROXY_RESULT *result)
{
    PROXY_RESULT snap{};
    if (!result || !tt_peek_copy(&snap, result, sizeof snap) || !tt_poke_zero(result, sizeof *result)) return;
    free_guest_proxy_result_entries(snap.cEntries, snap.pEntries);
}
static WINAPI void tt_WinHttpFreeProxyResultEx(PROXY_RESULT_EX *result)
{
    PROXY_RESULT_EX snap{};
    if (!result || !tt_peek_copy(&snap, result, sizeof snap) || !tt_poke_zero(result, sizeof *result)) return;
    free_guest_proxy_result_entries(snap.cEntries, snap.pEntries);
}
static WINAPI DWORD tt_WinHttpGetProxySettingsVersion(void *session, DWORD *version)
{
    if (!version || !tt_mem_writable(version, sizeof *version)) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    href s = get_quiet(session, K_SESSION, &err);
    if (!s) return err;
    pthread_mutex_lock(&g_proxy_settings_mu);
    DWORD v = g_proxy_settings_version;
    pthread_mutex_unlock(&g_proxy_settings_mu);
    return tt_poke(version, v) ? 0u : (DWORD)ERROR_INVALID_PARAMETER;
}
static void free_proxy_settings_snap(const PROXY_SETTINGS &s)
{
    wh_local_free(s.pwszConnectionName);
    wh_local_free(s.pwszProxy);
    wh_local_free(s.pwszProxyBypass);
    wh_local_free(s.pwszAutoconfigUrl);
    wh_local_free(s.pwszAutoconfigSecondaryUrl);
    wh_local_free(s.pwszLastKnownGoodAutoConfigUrl);
    wh_local_free(s.pdwDetectedInterfaceIp);
    wh_local_free(s.pNetworkKeys);
}
static WINAPI void tt_WinHttpFreeProxySettings(PROXY_SETTINGS *settings)
{
    PROXY_SETTINGS snap{};
    if (!settings || !tt_peek_copy(&snap, settings, sizeof snap) || !tt_poke_zero(settings, sizeof *settings)) return;
    free_proxy_settings_snap(snap);
}
static WINAPI DWORD tt_WinHttpReadProxySettings(void *session, const WCHAR *connection, BOOL use_defaults,
                                                 BOOL set_autodiscover, DWORD *version, BOOL *defaults_returned,
                                                 PROXY_SETTINGS *settings)
{
    if (!settings || !tt_mem_writable(settings, sizeof *settings)) return ERROR_INVALID_PARAMETER;
    if (version && !tt_mem_writable(version, sizeof *version)) return ERROR_INVALID_PARAMETER;
    if (defaults_returned && !tt_mem_writable(defaults_returned, sizeof *defaults_returned)) return ERROR_INVALID_PARAMETER;
    std::string conn_key;
    if (!safe_wstr_u8(connection, conn_key)) return ERROR_INVALID_PARAMETER;
    href s = get_quiet(session, K_SESSION, nullptr);
    if (!s) return ERROR_INVALID_PARAMETER;

    saved_proxy_settings snap;
    bool found = false, oom = false;
    DWORD cur_ver = 1;
    pthread_mutex_lock(&g_proxy_settings_mu);
    cur_ver = g_proxy_settings_version;
    if (!use_defaults && g_proxy_settings_map) {
        auto it = g_proxy_settings_map->find(conn_key);
        if (it != g_proxy_settings_map->end()) {
            const saved_proxy_settings &src = it->second;
            snap.flags = src.flags;
            snap.version = src.version;
            snap.autodiscover_flags = src.autodiscover_flags;
            snap.reload_delay_mins = src.reload_delay_mins;
            snap.last_detect = src.last_detect;
            if (!assign_str_safe(snap.conn_name, src.conn_name) ||
                !assign_str_safe(snap.proxy, src.proxy) ||
                !assign_str_safe(snap.bypass, src.bypass) ||
                !assign_str_safe(snap.pac_url, src.pac_url) ||
                !assign_str_safe(snap.pac_url2, src.pac_url2) ||
                !assign_str_safe(snap.lkg_pac_url, src.lkg_pac_url) ||
                !tt::try_vec_grow(snap.detected_ips, src.detected_ips.size()) ||
                !tt::try_vec_grow(snap.net_keys, src.net_keys.size())) {
                oom = true;
            } else {
                snap.detected_ips.assign(src.detected_ips.begin(), src.detected_ips.end());
                snap.net_keys.assign(src.net_keys.begin(), src.net_keys.end());
                found = true;
            }
        }
    }
    pthread_mutex_unlock(&g_proxy_settings_mu);
    if (oom) return ERROR_NOT_ENOUGH_MEMORY;

    bool is_default = !found;
    if (!found) {
        snap.conn_name = conn_key;
        snap.version = cur_ver;
        if (!use_defaults && conn_key.empty()) {
            stored_proxy st = read_default_proxy();
            if (st.found) {
                snap.flags = st.direct ? 1u : (1u | 2u);
                snap.proxy = st.proxy;
                snap.bypass = st.bypass;
                is_default = false;
            } else {
                std::string el = env_proxy_list(), eb = env_bypass();
                snap.flags = el.empty() ? 1u : (1u | 2u);
                snap.proxy = el;
                snap.bypass = eb;
            }
        } else {
            snap.flags = 1u /* PROXY_TYPE_DIRECT */;
        }
        if (set_autodiscover) snap.flags |= 8u /* PROXY_TYPE_AUTO_DETECT */;
    }

    PROXY_SETTINGS out{};
    out.dwStructSize = sizeof out;
    out.dwFlags = snap.flags;
    out.dwCurrentSettingsVersion = cur_ver;
    auto dup_into = [&](const std::string &src, WCHAR *&dst) -> bool {
        if (src.empty()) return true;
        dst = wdup(src);
        return dst != nullptr;
    };
    if (!dup_into(snap.conn_name, out.pwszConnectionName) ||
        !dup_into(snap.proxy, out.pwszProxy) ||
        !dup_into(snap.bypass, out.pwszProxyBypass) ||
        !dup_into(snap.pac_url, out.pwszAutoconfigUrl) ||
        !dup_into(snap.pac_url2, out.pwszAutoconfigSecondaryUrl) ||
        !dup_into(snap.lkg_pac_url, out.pwszLastKnownGoodAutoConfigUrl)) {
        free_proxy_settings_snap(out);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    out.dwAutoDiscoveryFlags = snap.autodiscover_flags;
    out.dwAutoconfigReloadDelayMins = snap.reload_delay_mins;
    out.ftLastKnownDetectTime = snap.last_detect;
    if (!snap.detected_ips.empty()) {
        size_t ip_bytes = 0;
        if (!tt::checked_mul(snap.detected_ips.size(), sizeof(DWORD), &ip_bytes)) {
            free_proxy_settings_snap(out);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        auto *ips = (DWORD *)tt_local_alloc(ip_bytes, false);
        if (!ips) { free_proxy_settings_snap(out); return ERROR_NOT_ENOUGH_MEMORY; }
        memcpy(ips, snap.detected_ips.data(), ip_bytes);
        out.dwDetectedInterfaceIpCount = (DWORD)snap.detected_ips.size();
        out.pdwDetectedInterfaceIp = ips;
    }
    if (!snap.net_keys.empty()) {
        size_t key_bytes = 0;
        if (!tt::checked_mul(snap.net_keys.size(), sizeof(PROXY_NETWORKING_KEY), &key_bytes)) {
            free_proxy_settings_snap(out);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        auto *keys = (PROXY_NETWORKING_KEY *)tt_local_alloc(key_bytes, false);
        if (!keys) { free_proxy_settings_snap(out); return ERROR_NOT_ENOUGH_MEMORY; }
        memcpy(keys, snap.net_keys.data(), key_bytes);
        out.cNetworkKeys = (DWORD)snap.net_keys.size();
        out.pNetworkKeys = keys;
    }
    if (!tt_mem_writable(settings, sizeof *settings) ||
        (version && !tt_mem_writable(version, sizeof *version)) ||
        (defaults_returned && !tt_mem_writable(defaults_returned, sizeof *defaults_returned))) {
        free_proxy_settings_snap(out);
        return ERROR_INVALID_PARAMETER;
    }
    BOOL def_val = is_default ? TRUE : FALSE;
    if (!tt_poke_copy(settings, &out, sizeof out)) {
        free_proxy_settings_snap(out);
        return ERROR_INVALID_PARAMETER;
    }
    if ((version && !tt_poke(version, cur_ver)) ||
        (defaults_returned && !tt_poke(defaults_returned, def_val))) {
        (void)tt_poke_zero(settings, sizeof *settings);
        free_proxy_settings_snap(out);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_WinHttpWriteProxySettings(void *session, BOOL force, PROXY_SETTINGS *settings)
{
    PROXY_SETTINGS sv{};
    if (!settings || !tt_peek_copy(&sv, settings, sizeof sv) || sv.dwStructSize != sizeof sv)
        return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    href s = get_quiet(session, K_SESSION, &err);
    if (!s) return err;
    if (sv.dwFlags & ~0x0Fu) return ERROR_INVALID_PARAMETER;
    size_t ip_bytes = 0, key_bytes = 0;
    if (sv.dwDetectedInterfaceIpCount &&
        (!sv.pdwDetectedInterfaceIp ||
         !tt::checked_mul((size_t)sv.dwDetectedInterfaceIpCount, sizeof(DWORD), &ip_bytes) ||
         !tt_mem_readable(sv.pdwDetectedInterfaceIp, ip_bytes)))
        return ERROR_INVALID_PARAMETER;
    if (sv.cNetworkKeys &&
        (!sv.pNetworkKeys ||
         !tt::checked_mul((size_t)sv.cNetworkKeys, sizeof(PROXY_NETWORKING_KEY), &key_bytes) ||
         !tt_mem_readable(sv.pNetworkKeys, key_bytes)))
        return ERROR_INVALID_PARAMETER;

    saved_proxy_settings st;
    st.flags = sv.dwFlags ? sv.dwFlags : 1u;
    if (!safe_wstr_u8(sv.pwszConnectionName, st.conn_name) ||
        !safe_wstr_u8(sv.pwszProxy, st.proxy) ||
        !safe_wstr_u8(sv.pwszProxyBypass, st.bypass) ||
        !safe_wstr_u8(sv.pwszAutoconfigUrl, st.pac_url) ||
        !safe_wstr_u8(sv.pwszAutoconfigSecondaryUrl, st.pac_url2) ||
        !safe_wstr_u8(sv.pwszLastKnownGoodAutoConfigUrl, st.lkg_pac_url))
        return ERROR_INVALID_PARAMETER;
    if ((st.flags & 2u) && st.proxy.empty()) return ERROR_INVALID_PARAMETER;
    if (sv.pwszProxy && !valid_ascii_list(st.proxy)) return ERROR_INVALID_PARAMETER;
    if (sv.pwszProxyBypass && !valid_ascii_list(st.bypass)) return ERROR_INVALID_PARAMETER;
    st.autodiscover_flags = sv.dwAutoDiscoveryFlags;
    st.reload_delay_mins = sv.dwAutoconfigReloadDelayMins;
    st.last_detect = sv.ftLastKnownDetectTime;
    if (sv.dwDetectedInterfaceIpCount) {
        if (!tt::try_alloc_probe(ip_bytes)) return ERROR_NOT_ENOUGH_MEMORY;
        st.detected_ips.resize(sv.dwDetectedInterfaceIpCount);
        if (!tt_peek_copy(st.detected_ips.data(), sv.pdwDetectedInterfaceIp, ip_bytes))
            return ERROR_INVALID_PARAMETER;
    }
    if (sv.cNetworkKeys) {
        if (!tt::try_alloc_probe(key_bytes)) return ERROR_NOT_ENOUGH_MEMORY;
        st.net_keys.resize(sv.cNetworkKeys);
        if (!tt_peek_copy(st.net_keys.data(), sv.pNetworkKeys, key_bytes))
            return ERROR_INVALID_PARAMETER;
    }

    bool is_default = st.conn_name.empty();
    DWORD def_flags = st.flags & 3u;
    std::string def_proxy = is_default ? st.proxy : std::string();
    std::string def_bypass = is_default ? st.bypass : std::string();
    std::string map_key = st.conn_name;

    pthread_mutex_lock(&g_proxy_settings_mu);
    if (!force && sv.dwCurrentSettingsVersion != 0 && sv.dwCurrentSettingsVersion != g_proxy_settings_version) {
        pthread_mutex_unlock(&g_proxy_settings_mu);
        return 13 /* ERROR_INVALID_DATA */;
    }
    if (!g_proxy_settings_map) {
        g_proxy_settings_map = new (std::nothrow) std::unordered_map<std::string, saved_proxy_settings>();
        if (!g_proxy_settings_map) {
            pthread_mutex_unlock(&g_proxy_settings_mu);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
    }
    auto it = g_proxy_settings_map->find(map_key);
    if (it != g_proxy_settings_map->end()) {
        st.version = ++g_proxy_settings_version;
        it->second = std::move(st);
    } else {
        if (!tt::try_hash_insert_probe(*g_proxy_settings_map)) {
            pthread_mutex_unlock(&g_proxy_settings_mu);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        st.version = ++g_proxy_settings_version;
        g_proxy_settings_map->emplace(std::move(map_key), std::move(st));
    }
    pthread_mutex_unlock(&g_proxy_settings_mu);

    if (is_default) {
        LONG err = 0;
        write_default_proxy(def_flags, def_proxy, def_bypass, &err);
    }
    return 0;
}
static std::atomic<uint32_t> g_autoproxy_gen{ 0 };
static WINAPI DWORD tt_WinHttpResetAutoProxy(void *session, DWORD flags)
{
    (void)flags;   /* 0 and unknown flags are accepted (Win11 26100) */
    DWORD err = 0;
    href w = get_quiet(session, K_SESSION, &err);
    if (!w) return err;

    g_autoproxy_gen.fetch_add(1, std::memory_order_acq_rel);
    bool refresh_default = false;
    pthread_mutex_lock(&w->mu);
    w->autoproxy_gen++;
    refresh_default = w->auto_proxy;
    pthread_mutex_unlock(&w->mu);

    if (refresh_default) {
        stored_proxy st = read_default_proxy();
        std::string new_proxy = st.direct ? std::string() : std::move(st.proxy);
        std::string new_bypass = std::move(st.bypass);
        for (char &c : new_bypass) if (c == ';' || c == ' ') c = ',';
        pthread_mutex_lock(&w->mu);
        if (w->auto_proxy) {
            if (st.found) {
                w->access = st.direct ? 1 : 3;
                w->proxy.swap(new_proxy);
                w->bypass.swap(new_bypass);
            } else {
                w->access = 0;
                w->proxy.clear();
                w->bypass.clear();
            }
        }
        pthread_mutex_unlock(&w->mu);
    }
    return ERROR_SUCCESS;
}
static WINAPI BOOL tt_WinHttpCheckPlatform(void) { return TRUE; }

/* ---- sessions, connections, requests ---- */
[[gnu::noinline]] static void ensure_wsa(void)
{
    static int started = 0;
    if (__builtin_expect(__atomic_load_n(&started, __ATOMIC_ACQUIRE), 1)) return;
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    tt::SysvScopedLock lk(mu);
    if (__atomic_load_n(&started, __ATOMIC_RELAXED)) return;
    if (auto fn = (int (WINAPI *)(WORD, void *))TT_BUILTIN_CACHED("ws2_32", "WSAStartup")) {
        alignas(8) uint8_t wd[512];
        if (fn(0x0202, wd) == 0) __atomic_store_n(&started, 1, __ATOMIC_RELEASE);
    }
}
static WINAPI void *tt_WinHttpOpen(const WCHAR *agent, DWORD access, const WCHAR *proxy, const WCHAR *bypass, DWORD flags)
{
    if (flags & ~0x30000000u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (access != 0 && access != 1 && access != 3 && access != 4) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::string s_agent, s_proxy, s_bypass;
    if (!safe_wstr_u8(agent, s_agent) || !safe_wstr_u8(proxy, s_proxy) || !safe_wstr_u8(bypass, s_bypass)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    if (access == 3 && s_proxy.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    href h = create(K_SESSION, nullptr);
    if (!h) return nullptr;
    h->agent = std::move(s_agent); h->access = access; h->proxy = std::move(s_proxy); h->bypass = std::move(s_bypass);
    h->auto_proxy = (access == 0 /* DEFAULT_PROXY */ || access == 4 /* AUTOMATIC_PROXY */);
    if (h->auto_proxy) {   /* the configuration WinHttpSetDefaultProxyConfiguration stored, else the environment's */
        stored_proxy st = read_default_proxy();
        if (st.found) { h->access = st.direct ? 1 : 3; h->proxy = st.direct ? "" : st.proxy; h->bypass = st.bypass; }
    }
    for (char &c : h->bypass) if (c == ';' || c == ' ') c = ',';
    h->async = flags & 0x10000000;   /* WINHTTP_FLAG_ASYNC */
    h->share = tt_http_share_new();  /* cookies and connections per session, as on Windows */
    if (!tt_http_available()) TT_FIXME("WinHTTP: no libcurl; requests will fail\n");
    void *ret = publish(h.get());
    if (ret) { ensure_wsa(); tt_set_last_error(0); }
    return ret;
}
static WINAPI void *tt_WinHttpConnect(void *s, const WCHAR *server, WORD port, DWORD reserved)
{
    if (reserved || !server) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::string srv;
    if (!safe_wstr_u8(server, srv)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (srv.empty()) { tt_set_last_error(ERROR_WINHTTP(5)); return nullptr; }
    href sh = get(s, K_SESSION);
    if (!sh) return nullptr;
    href h = create(K_CONNECT, sh.get());
    if (!h) return nullptr;
    h->host = std::move(srv); h->port = port;
    if (h->host.size() > 1 && h->host[0] == '[') h->host = h->host.substr(1, h->host.size() - 2);
    void *ret = publish(h.get());
    if (!ret) return nullptr;
    created(h.get());
    tt_set_last_error(0);
    return ret;
}
static WINAPI void *tt_WinHttpOpenRequest(void *c, const WCHAR *verb, const WCHAR *object, const WCHAR *version, const WCHAR *referrer, const WCHAR **accept, DWORD flags)
{
    (void)version;
    if (flags & ~0x008003CCu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    href ch = get(c, K_CONNECT);
    if (!ch) return nullptr;
    if (ch->parent && __atomic_load_n(&ch->parent->closed, __ATOMIC_ACQUIRE)) {
        tt_set_last_error(ERROR_WINHTTP(17) /* ERROR_WINHTTP_OPERATION_CANCELLED */);
        return nullptr;
    }
    std::string v, obj_in, ref_in, acc;
    if (!safe_wstr_u8(verb, v) || !safe_wstr_u8(object, obj_in) || !safe_wstr_u8(referrer, ref_in)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    if (accept) {
        for (size_t i = 0;; i++) {
            void *ap_raw = nullptr;
            if (!tt_peek_ptr(accept + i, &ap_raw)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
            const WCHAR *ap = (const WCHAR *)ap_raw;
            if (!ap) break;
            std::string t;
            if (!safe_wstr_u8(ap, t)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
            if (!t.empty()) acc += (acc.empty() ? "" : ", ") + t;
        }
    }
    if (!tt_http_verb(v, true)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }   /* (the referrer goes out as it is) */
    href h = create(K_REQUEST, ch.get());
    if (!h) return nullptr;
    h->verb = std::move(v);
    h->secure = flags & 0x00800000;   /* WINHTTP_FLAG_SECURE */
    WORD port = ch->port ? ch->port : h->secure ? 443 : 80;
    std::string host = ch->host.find(':') != std::string::npos ? "[" + ch->host + "]" : ch->host;
    std::string obj = !obj_in.empty() ? std::move(obj_in) : "/";
    if (obj[0] != '/' && obj[0] != '*') obj = "/" + obj;
    bool def = port == (h->secure ? 443 : 80);
    std::string esc_obj;
    {
        bool esc_pct = (flags & 0x00000004u) != 0;      /* WINHTTP_FLAG_ESCAPE_PERCENT */
        bool dis_all = (flags & 0x00000040u) != 0;      /* WINHTTP_FLAG_ESCAPE_DISABLE */
        bool dis_qry = (flags & 0x00000080u) != 0;      /* WINHTTP_FLAG_ESCAPE_DISABLE_QUERY */
        bool in_q = false;
        for (unsigned char c : obj) {
            if (c == '?' && !in_q) { in_q = true; esc_obj += '?'; continue; }
            bool disable = dis_all || (in_q && dis_qry);
            if (disable) {
                if (c == '\r' || c == '\n') continue;
                if (c == ' ' || c >= 0x80) tt_pct_append_byte(esc_obj, c);
                else esc_obj += (char)c;
            } else {
                bool need = c <= 0x20 || c >= 0x7F || c == '"' || c == '#' || c == '<' || c == '>' ||
                            c == '[' || c == '\\' || c == ']' || c == '^' || c == '`' || c == '{' || c == '|' || c == '}' ||
                            (esc_pct && c == '%');
                if (need) tt_pct_append_byte(esc_obj, c);
                else esc_obj += (char)c;
            }
        }
    }
    h->url = std::string(h->secure ? "https://" : "http://") + host + (def ? "" : ":" + std::to_string(port)) + esc_obj;
    if (!ref_in.empty()) h->headers.emplace_back("Referer", std::move(ref_in));
    if (!acc.empty()) h->headers.emplace_back("Accept", std::move(acc));
    h->refresh = flags & 0x100;   /* Windows adds Pragma/Cache-Control when sending; WinHttpQueryHeaders does not show them before */
    void *ret = publish(h.get());
    if (!ret) return nullptr;
    created(h.get());
    TT_TRACE("WinHTTP: %s %s\n", h->verb.c_str(), h->url.c_str());
    tt_set_last_error(0);
    return ret;
}
static WINAPI BOOL tt_WinHttpAddRequestHeaders(void *r, const WCHAR *hd, DWORD n, DWORD mod)
{
    if (!hd || !n || (mod & ~0xF1000000u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t slen = 0;
    if (n == (DWORD)-1) {
        if (!tt_peek_len(hd, &slen) || slen == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    } else {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes) || !tt_mem_readable(hd, bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        slen = n;
    }
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    tt::TryBuf text;
    bool oom = false;
    if (!w_to_u8_buf(hd, slen, text, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    pthread_mutex_lock(&h->mu);
    int rerr = tt_http_add_headers_sv(h->headers, text.data(), text.size(), mod, true);
    pthread_mutex_unlock(&h->mu);
    if (rerr) {
        DWORD err = rerr == -1 ? ERROR_NOT_ENOUGH_MEMORY
                  : rerr == 2 ? ERROR_WINHTTP(155)
                  : rerr == 3 ? ERROR_WINHTTP_HEADER_NOT_FOUND
                  : ERROR_INVALID_PARAMETER;
        tt_set_last_error(err);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static bool start(whandle *h, const void *opt, DWORD optlen, DWORD total)
{
    if (__atomic_load_n(&h->closed, __ATOMIC_SEQ_CST)) { tt_set_last_error(ERROR_WINHTTP(17) /* OPERATION_CANCELLED */); return false; }
    tt::TryBuf up_copy;
    if (optlen) {
        if (!opt || !tt_mem_readable(opt, optlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
        if (!up_copy.resize(optlen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
        if (!tt_peek_copy(up_copy.data(), opt, optlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    }
    tt_http_req *r = h->req;
    pthread_mutex_lock(&r->start_mu);
    if (__atomic_load_n(&h->closed, __ATOMIC_SEQ_CST)) { pthread_mutex_unlock(&r->start_mu); tt_set_last_error(ERROR_WINHTTP(17) /* OPERATION_CANCELLED */); return false; }
    tt_http_stop(r);
    __atomic_store_n(&h->received, false, __ATOMIC_RELEASE);
    __atomic_store_n(&h->send_failed, false, __ATOMIC_RELEASE);
    whandle *s = session_of(h);
    if (!assign_str_safe(r->method, h->verb) || !assign_str_safe(r->url, h->url)) {
        pthread_mutex_unlock(&r->start_mu);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    DWORD s_hp = 0;
    if (s) {
        pthread_mutex_lock(&s->mu);
        bool ok_ag = assign_str_safe(r->agent, s->agent);
        s_hp = s->http_protocols;
        pthread_mutex_unlock(&s->mu);
        if (!ok_ag) { pthread_mutex_unlock(&r->start_mu); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    } else {
        r->agent.clear();
    }
    bool proxy_oom = false;
    r->proxy = proxy_for(h, h->secure, &r->noproxy, &proxy_oom);
    if (proxy_oom) { pthread_mutex_unlock(&r->start_mu); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    DWORD h_hp = 0;
    bool h_has_hp = false;
    bool ok_creds = true;
    pthread_mutex_lock(&h->mu);   /* WinHttpSetCredentials / WinHttpSetOption may race the send */
    tt_wipe(r->pass); tt_wipe(r->proxy_pass);
    ok_creds = assign_str_safe(r->user, h->user) && assign_str_safe(r->pass, h->pass) &&
               assign_str_safe(r->proxy_user, h->proxy_user) && assign_str_safe(r->proxy_pass, h->proxy_pass);
    r->auth = h->auth;
    if ((h->passport_auth | (s ? s->passport_auth : 0)) & 0x10000000u) r->auth |= 0x10000000u;
    r->proxy_auth = h->proxy_auth;
    h_hp = h->http_protocols;
    h_has_hp = h->has_http_protocols;
    pthread_mutex_unlock(&h->mu);
    if (!ok_creds) { tt_wipe(r->pass); tt_wipe(r->proxy_pass); pthread_mutex_unlock(&r->start_mu); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    r->follow = h->redirect_policy != 0 && !(h->disabled & 2);
    r->https_to_http = h->redirect_policy == 2;
    r->refused_is_answer = true;
    r->max_redirects = (long)h->max_redirects;
    DWORD mc = s ? s->max_conns : h->max_conns;
    r->max_conns = (mc && mc != 0xffffffffu) ? mc : 0;
    r->secure_protocols = s ? s->secure_protocols : h->secure_protocols;
    r->cookies = !(h->disabled & 1);
    tt_http_apply_sec_flags(r, h->sec_flags);
    r->decompress = h->decompress != 0;
    r->decompress_mask = h->decompress & 3u;
    r->decompress_inject_ae = true;
    r->resolve_ms = (h->resolve_ms == 0 || h->resolve_ms == 0xFFFFFFFFu) ? 0 : (long)std::min(h->resolve_ms, (DWORD)INT_MAX);
    r->connect_ms = (h->connect_ms == 0 || h->connect_ms == 0xFFFFFFFFu) ? 0 : (long)std::min(h->connect_ms, (DWORD)INT_MAX);
    r->send_ms = (h->send_ms == 0 || h->send_ms == 0xFFFFFFFFu) ? 0 : (long)std::min(h->send_ms, (DWORD)INT_MAX);
    r->recv_ms = (h->recv_ms == 0 || h->recv_ms == 0xFFFFFFFFu) ? 0 : (long)std::min(h->recv_ms, (DWORD)INT_MAX);
    DWORD rto = resp_timeout(h);
    tt_http_set_resp_timeout(r, (rto == 0 || rto == 0xFFFFFFFFu) ? 0 : (long)std::min(rto, (DWORD)INT_MAX));
    tt_http_set_http_protocols(r, h_has_hp ? h_hp : s_hp);
    r->max_resp_hdr = h->max_resp_hdr ? (size_t)h->max_resp_hdr : SIZE_MAX;
    r->share = s ? s->share : nullptr;
    r->websocket = h->ws_upgrade;
    r->want_tls = h->secure;
    r->check_revocation = h->revocation;
    r->revocation_offline_ok = h->revocation_offline_ok;
    {
        std::string ws_hdr;
        if (h->ws_upgrade) {
            uint8_t nonce[16] = {};
            { tt::KeepErrno ke; tt_getrandom_full(nonce, sizeof nonce); }
            ws_hdr = "Sec-WebSocket-Key: " + tt_base64_encode(nonce, sizeof nonce) + "\r\nSec-WebSocket-Version: 13\r\n";
        }
        bool ok_hdrs = true;
        pthread_mutex_lock(&h->mu);
        if (h->ws_upgrade && tt_http_add_headers_sv(h->headers, ws_hdr.data(), ws_hdr.size(), 0xA0000000u, true) == -1)
            ok_hdrs = false;
        if (ok_hdrs)
            ok_hdrs = copy_headers_safe(r->headers, h->headers, h->refresh ? 2u : 0u);
        r->hold_send = h->cb && (h->mask & 0x10 /* SENDING_REQUEST */);   /* tt_http_send_go once the callback returned */
        pthread_mutex_unlock(&h->mu);
        if (!ok_hdrs) {
            pthread_mutex_unlock(&r->start_mu);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }
        if (h->refresh) {
            for (const char *n : { "Pragma", "Cache-Control" }) {
                bool have = false;
                for (auto &kv : r->headers) have = have || !strcasecmp(kv.first.c_str(), n);
                if (!have) {
                    std::string k, v;
                    if (!tt::try_vec_grow(r->headers, r->headers.size() + 1u) ||
                        !tt::try_str_reserve(k, strlen(n)) || !tt::try_str_reserve(v, 8u)) {
                        pthread_mutex_unlock(&r->start_mu);
                        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                        return false;
                    }
                    k.assign(n);
                    v.assign("no-cache", 8u);
                    r->headers.emplace_back(std::move(k), std::move(v));
                }
            }
        }
    }
    /* WINHTTP_IGNORE_REQUEST_TOTAL_LENGTH is 0 in winhttp.h (also accept 0xFFFFFFFFu): honor chunked or explicit Content-Length */
    tt_http_set_upload_size(r, optlen, total, true);
    r->up = std::move(up_copy);
    r->up_pos = 0;
    bool ok = tt_http_start(r);
    pthread_mutex_unlock(&r->start_mu);
    if (!ok) { TT_TRACE("WinHTTP: %s %s: %s\n", h->verb.c_str(), h->url.c_str(), r->errtext.c_str()); tt_set_last_error(ERROR_WINHTTP(4)); return false; }
    if (__atomic_load_n(&h->closed, __ATOMIC_SEQ_CST)) { tt_http_cancel(r); tt_set_last_error(ERROR_WINHTTP(17) /* OPERATION_CANCELLED */); return false; }
    return true;
}
/* waits until `bytes` of the request went out; a failure marks the send failed (WinHttpReceiveResponse then says
 * ERROR_WINHTTP_INCORRECT_HANDLE_STATE, as Win11 26100) */
static bool wait_sent(whandle *h, uint64_t bytes)
{
    if (tt_http_wait_sent(h->req, bytes)) return true;
    __atomic_store_n(&h->send_failed, true, __ATOMIC_RELEASE);
    return false;
}
static WINAPI BOOL tt_WinHttpSendRequest(void *r, const WCHAR *hd, DWORD hlen, void *opt, DWORD optlen, DWORD total, DWORD_PTR ctx)
{
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    size_t slen = 0;
    if (hd) {
        if (hlen == 0 || hlen == (DWORD)-1) {
            if (!tt_peek_len(hd, &slen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        } else {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)hlen, sizeof(WCHAR), &bytes) || !tt_mem_readable(hd, bytes)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
            }
            slen = hlen;
        }
    }
    if (optlen) {
        if (!opt) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!tt_mem_readable(opt, optlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    /* a WebSocket send buffer under 16 bytes cannot hold a frame: Win10+ fails the upgrade request before connecting */
    if (h->ws_upgrade && h->ws_send_buf < 16) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    /* On Windows, non-NULL lpszHeaders with dwHeadersLength == 0 (or -1) is treated as NUL-terminated
     * (Wine winhttp:test_not_modified passes dwHeadersLength = 0 for If-Modified-Since). */
    if (hd && slen) {
        tt::TryBuf htext;
        bool oom = false;
        if (!w_to_u8_buf(hd, slen, htext, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        pthread_mutex_lock(&h->mu);
        int rerr = tt_http_add_headers_sv(h->headers, htext.data(), htext.size(), 0xA0000000u, true);
        pthread_mutex_unlock(&h->mu);
        if (rerr == -1) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    if (ctx) { pthread_mutex_lock(&h->mu); h->ctx = ctx; pthread_mutex_unlock(&h->mu); }
    if (!start(h.get(), opt, optlen, total)) return FALSE;
    uint64_t first = opt ? optlen : 0;   /* the rest comes through WinHttpWriteData */
    if (!h->async) {
        if (h->parent && !h->parent->host.empty()) {
            tt::U16 wh(h->parent->host.c_str());
            if (wh.c_str()) notify(h.get(), 0x1 /* RESOLVING_NAME */, (void *)wh.c_str(), (DWORD)(tt_wcslen(wh.c_str()) + 1));
            if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) { tt_set_last_error(ERROR_WINHTTP(17) /* OPERATION_CANCELLED */); return FALSE; }
        }
        /* as async: SENDING_REQUEST once connected (pinning may close the handle), REQUEST_SENT after the send */
        if (!wait_sent(h.get(), 0)) { tt_set_last_error(secure_failure(h.get(), map_err(tt_http_get_err(h->req)))); return FALSE; }
        if (h->parent && !h->parent->host.empty()) {
            tt::U16 wh(h->parent->host.c_str());
            if (wh.c_str()) {
                DWORD wlen = (DWORD)(tt_wcslen(wh.c_str()) + 1);
                notify(h.get(), 0x2 /* NAME_RESOLVED */, (void *)wh.c_str(), wlen);
                if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) { tt_set_last_error(ERROR_WINHTTP(17) /* OPERATION_CANCELLED */); return FALSE; }
                notify(h.get(), 0x4 /* CONNECTING_TO_SERVER */, (void *)wh.c_str(), wlen);
                if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) { tt_set_last_error(ERROR_WINHTTP(17) /* OPERATION_CANCELLED */); return FALSE; }
                notify(h.get(), 0x8 /* CONNECTED_TO_SERVER */, (void *)wh.c_str(), wlen);
                if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) { tt_set_last_error(ERROR_WINHTTP(17) /* OPERATION_CANCELLED */); return FALSE; }
            }
        }
        notify(h.get(), 0x10 /* SENDING_REQUEST */, nullptr, 0);
        if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) { tt_set_last_error(ERROR_WINHTTP(17) /* OPERATION_CANCELLED */); return FALSE; }
        tt_http_send_go(h->req);
        if (!wait_sent(h.get(), first)) { tt_set_last_error(secure_failure(h.get(), map_err(tt_http_get_err(h->req)))); return FALSE; }
        DWORD n = (DWORD)tt_http_up_sent(h->req);
        notify(h.get(), 0x20 /* REQUEST_SENT */, &n, sizeof n);
        if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) { tt_set_last_error(ERROR_WINHTTP(17) /* OPERATION_CANCELLED */); return FALSE; }
        tt_set_last_error(0);
        return TRUE;
    }
    whandle *hp = h.get();
    if (!post_job(hp, [hp, first] {
        if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) return;
        if (hp->parent && !hp->parent->host.empty()) {
            tt::U16 wh(hp->parent->host.c_str());
            if (wh.c_str()) notify(hp, 0x1 /* RESOLVING_NAME */, (void *)wh.c_str(), (DWORD)(tt_wcslen(wh.c_str()) + 1));
            if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) return;
        }
        /* as on Windows, SENDING_REQUEST comes once connected and the TLS handshake is done, before anything is
         * sent (hold_send): the callback may check the server certificate (SERVER_CERT_CONTEXT, pinning) and close
         * the handle, whose cancel then aborts the transfer */
        if (!wait_sent(hp, 0)) { fail_async(hp, 5 /* API_SEND_REQUEST */, map_err(tt_http_get_err(hp->req))); return; }
        if (hp->parent && !hp->parent->host.empty()) {
            tt::U16 wh(hp->parent->host.c_str());
            if (wh.c_str()) {
                DWORD wlen = (DWORD)(tt_wcslen(wh.c_str()) + 1);
                notify(hp, 0x2 /* NAME_RESOLVED */, (void *)wh.c_str(), wlen);
                if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) return;
                notify(hp, 0x4 /* CONNECTING_TO_SERVER */, (void *)wh.c_str(), wlen);
                if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) return;
                notify(hp, 0x8 /* CONNECTED_TO_SERVER */, (void *)wh.c_str(), wlen);
                if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) return;
            }
        }
        notify(hp, 0x10 /* SENDING_REQUEST */, nullptr, 0);
        if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) return;
        tt_http_send_go(hp->req);
        if (!wait_sent(hp, first)) { fail_async(hp, 5 /* API_SEND_REQUEST */, map_err(tt_http_get_err(hp->req))); return; }
        DWORD n = (DWORD)tt_http_up_sent(hp->req);
        notify(hp, 0x20 /* REQUEST_SENT */, &n, sizeof n);
        if (!__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) notify(hp, 0x400000 /* SENDREQUEST_COMPLETE */, nullptr, 0);
    })) {
        tt_http_cancel(hp->req);
        tt_set_last_error(__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE) ? ERROR_WINHTTP(17) : ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_WinHttpWriteData(void *r, const void *buf, DWORD n, DWORD *written)
{
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    if (written && !tt_mem_writable(written, sizeof *written)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (n && !buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (n && !tt_mem_readable(buf, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!h->req || !tt_http_is_started(h->req)) { tt_set_last_error(ERROR_WINHTTP_CANNOT_CALL_BEFORE_SEND); return FALSE; }
    const long send_ms = h->send_ms == ~0u ? 0 : (long)std::min(h->send_ms, (DWORD)INT_MAX);
    whandle *hp = h.get();
    auto write = [hp, buf, n, send_ms] {
        tt_http_err e;
        return tt_http_write(hp->req, buf, n, send_ms, &e) ? 0 : e == TT_HTTP_OK ? ERROR_NOT_ENOUGH_MEMORY : (DWORD)map_err(e);
    };
    if (h->async && __atomic_load_n(&hp->writing, __ATOMIC_ACQUIRE)) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); return FALSE; }   /* run21 sweep330 q1440.write.asynchronous.* */
    if (h->async && tt_http_write_waits(h->req, n)) {   /* the job reads the program's buffer, which stays until WRITE_COMPLETE */
        tt_undo_left();
        auto clear_writing = [](void *p) { if (p) __atomic_store_n(&static_cast<whandle *>(p)->writing, false, __ATOMIC_RELEASE); };
        tt::UnwindUndo wr_u(nullptr, clear_writing, /*at_end=*/true);
        {
            tt::NoStop ns;
            if (__atomic_exchange_n(&hp->writing, true, __ATOMIC_ACQ_REL)) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); return FALSE; }
            wr_u.held(hp);
        }
        if (post_job(hp, [hp, n, write] {
            tt::UnwindUndo jwr_u(hp, [](void *p) { if (p) __atomic_store_n(&static_cast<whandle *>(p)->writing, false, __ATOMIC_RELEASE); }, /*at_end=*/true);
            const DWORD e = __atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE) ? ERROR_WINHTTP(17) : write();
            {
                tt::NoStop ns;
                __atomic_store_n(&hp->writing, false, __ATOMIC_RELEASE);
                jwr_u.end();
            }
            DWORD w = n;
            if (e) fail_async(hp, 4 /* API_WRITE_DATA */, e);
            else if (!__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) notify(hp, 0x100000 /* WRITE_COMPLETE */, &w, sizeof w);
        }, &wr_u)) return TRUE;
        {
            tt::NoStop ns;
            __atomic_store_n(&hp->writing, false, __ATOMIC_RELEASE);
            wr_u.end();
        }
        tt_set_last_error(__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE) ? 6 /* ERROR_INVALID_HANDLE */ : ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (DWORD e = write()) { tt_set_last_error(e); return FALSE; }
    if (!h->async) {
        if (written && !tt_poke(written, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt_set_last_error(0);
        return TRUE;
    }
    if (!post_job(hp, [hp, n] { DWORD w = n; if (!__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) notify(hp, 0x100000 /* WRITE_COMPLETE */, &w, sizeof w); })) {
        tt_set_last_error(__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE) ? 6 /* ERROR_INVALID_HANDLE */ : ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return TRUE;
}
static bool wh_notify_redirect_hop(whandle *hp, DWORD raw_n, const std::string &eff)
{
    auto is_closed = [hp] { return __atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE); };
    if (is_closed()) return false;
    notify(hp, 0x80 /* RESPONSE_RECEIVED */, &raw_n, sizeof raw_n);
    if (is_closed()) return false;
    tt::U16 weff(eff.c_str());
    if (weff.c_str()) {
        DWORD wlen = (DWORD)(tt_wcslen(weff.c_str()) + 1);
        notify(hp, 0x4000 /* REDIRECT */, (void *)weff.c_str(), wlen);
    }
    if (is_closed()) return false;
    notify(hp, 0x10 /* SENDING_REQUEST */, nullptr, 0);
    if (is_closed()) return false;
    DWORD sent_n = (DWORD)tt_http_up_sent(hp->req);
    notify(hp, 0x20 /* REQUEST_SENT */, &sent_n, sizeof sent_n);
    if (is_closed()) return false;
    notify(hp, 0x40 /* RECEIVING_RESPONSE */, nullptr, 0);
    return !is_closed();
}

static WINAPI BOOL tt_WinHttpReceiveResponse(void *r, void *reserved)
{
    if (reserved) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    /* not sent yet: ERROR_WINHTTP_INCORRECT_HANDLE_STATE (Win11 26100), not CANNOT_CALL_BEFORE_SEND */
    if (!h->req || !tt_http_is_started(h->req) || __atomic_load_n(&h->send_failed, __ATOMIC_ACQUIRE)) {
        tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); return FALSE;
    }
    if (!h->async) {
        tt_http_end_upload(h->req);
        notify(h.get(), 0x40 /* RECEIVING_RESPONSE */, nullptr, 0);
        if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) { tt_set_last_error(ERROR_WINHTTP(17)); return FALSE; }
        if (!tt_http_wait_headers(h->req)) { tt_set_last_error(secure_failure(h.get(), map_err(tt_http_get_err(h->req)))); return FALSE; }
        if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) { tt_set_last_error(ERROR_WINHTTP(17)); return FALSE; }
        __atomic_store_n(&h->received, true, __ATOMIC_RELEASE);
        DWORD n = (DWORD)tt_http_raw_size(h->req);
        std::string eff = tt_http_effective_url(h->req);
        if (h->req->follow && !eff.empty() && tt_canonical_http_url(eff) != tt_canonical_http_url(h->url)) {
            if (!wh_notify_redirect_hop(h.get(), n, eff)) { tt_set_last_error(ERROR_WINHTTP(17)); return FALSE; }
        }
        notify(h.get(), 0x80 /* RESPONSE_RECEIVED */, &n, sizeof n);   /* closed in this callback: TRUE (recorded on Windows 11), unlike the others */
        tt_set_last_error(0);
        return TRUE;
    }
    whandle *hp = h.get();
    if (!post_job(hp, [hp] {
        if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) return;
        tt_http_end_upload(hp->req);
        notify(hp, 0x40 /* RECEIVING_RESPONSE */, nullptr, 0);
        if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) return;
        if (!tt_http_wait_headers(hp->req)) { fail_async(hp, 1 /* API_RECEIVE_RESPONSE */, map_err(tt_http_get_err(hp->req))); return; }
        if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) return;
        __atomic_store_n(&hp->received, true, __ATOMIC_RELEASE);
        DWORD n = (DWORD)tt_http_raw_size(hp->req);
        std::string eff = tt_http_effective_url(hp->req);
        if (hp->req->follow && !eff.empty() && tt_canonical_http_url(eff) != tt_canonical_http_url(hp->url)) {
            if (!wh_notify_redirect_hop(hp, n, eff)) return;
        }
        notify(hp, 0x80 /* RESPONSE_RECEIVED */, &n, sizeof n);
        if (!__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) notify(hp, 0x20000 /* HEADERS_AVAILABLE */, nullptr, 0);
    })) {
        tt_set_last_error(__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE) ? 6 /* ERROR_INVALID_HANDLE */ : ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return TRUE;
}
/* Windows: response calls fail until WinHttpReceiveResponse got the headers, even if they already arrived */
static bool response_received(whandle *h) { return h->req && __atomic_load_n(&h->received, __ATOMIC_ACQUIRE); }
static bool have_response(whandle *h)
{
    if (!response_received(h)) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); return false; }
    return true;
}
struct WinHttpInlineStrand {
    tt::UnwindUndo drain_u;
    tt::UnwindUndo strand_u;
    tt_http_worker *claimed = nullptr;
    void *undo_state = nullptr;
    bool ok = false;
    [[gnu::always_inline]] explicit WinHttpInlineStrand(whandle *h)
        : drain_u((void *)1, [](void *) { tt_http_worker::drain_rescued(); }, /*at_end=*/false),
          strand_u(nullptr, tt_http_worker::inline_undo, /*at_end=*/true)
    {
        tt_undo_left_below();
        void *st = tt_http_worker::inline_state_alloc();
        {
            tt::SysvScopedLock hlk(h->mu);
            if (!h->closing_worker) {
                if (!h->worker) {
                    constexpr size_t hw_probe = sizeof(tt_http_worker) + (sizeof(std::function<void()>) > 512u ? sizeof(std::function<void()>) : 512u) + 32u * sizeof(void *);
                    h->worker = tt::try_alloc_probe(hw_probe) ? new (std::nothrow) tt_http_worker : nullptr;
                }
                if (h->worker) {
                    int rc = h->worker->try_enter_inline();
                    if (rc == 2) {
                        claimed = h->worker;
                        if (st) {
                            undo_state = st;
                            st = nullptr;
                            tt_http_worker::inline_state_bind(undo_state, claimed);
                            strand_u.held(undo_state);
                        } else {
                            strand_u.held((void *)((uintptr_t)claimed | 1u));
                        }
                    }
                    ok = rc != 0;
                }
            }
        }
        if (st) tt_http_worker::inline_state_free(st);
    }
    void release()
    {
        if (claimed) {
            tt_http_worker *w = claimed;
            void *st = undo_state;
            claimed = nullptr;
            undo_state = nullptr;
            w->leave_inline_guarded(&strand_u, st);
        }
        drain_u.end();
    }
    [[gnu::always_inline]] ~WinHttpInlineStrand() { release(); }
};
static BOOL finish_async_inline(whandle *hp, [[maybe_unused]] WinHttpInlineStrand &strand, int max_depth, std::function<void()> fn)
{
    if (winhttp_cb_depth.get() < max_depth) {
        tt_set_last_error(0);
        fn();
        tt_set_last_error(0);
        return TRUE;
    }
    if (!post_job(hp, std::move(fn))) {
        tt_set_last_error(__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE) ? 6 /* ERROR_INVALID_HANDLE */ : ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    tt_set_last_error(997 /* ERROR_IO_PENDING */);
    return TRUE;
}
static WINAPI BOOL tt_WinHttpQueryDataAvailable(void *r, DWORD *avail)
{
    href h = get(r, K_REQUEST);
    if (!h || !have_response(h.get())) return FALSE;
    if (avail && !tt_mem_writable(avail, sizeof *avail)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!h->async) {
        size_t k = tt_http_avail(h->req, true);
        tt_http_err e = !k ? tt_http_get_err(h->req) : TT_HTTP_OK;
        if (!k && e != TT_HTTP_OK && e != TT_HTTP_CANCELLED) { tt_set_last_error(map_err(e)); return FALSE; }
        if (avail && !tt_poke(avail, (DWORD)k)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt_set_last_error(0);
        return TRUE;
    }
    whandle *hp = h.get();
    /* Windows completes async WinHttpQueryDataAvailable synchronously inline when buffered data (or EOF) is
     * already ready. Cap QDA at WINHTTP_MAX_INLINE_DEPTH - 1 (4) and ReadData at 5 so any QDA->DA->Read->RC
     * loop breaks on QDA (by-value DWORD) rather than deferring READ_COMPLETE with a caller stack buffer. */
    {
        WinHttpInlineStrand strand(hp);
        if (strand.ok) {
            size_t k = 0;
            tt_http_err e = TT_HTTP_OK;
            if (tt_http_try_avail(hp->req, &k, &e)) {
                if (!k && e != TT_HTTP_OK) {
                    DWORD err = map_err(e);
                    return finish_async_inline(hp, strand, WINHTTP_MAX_INLINE_DEPTH - 1, [hp, err] { fail_async(hp, 2 /* API_QUERY_DATA_AVAILABLE */, err); });
                }
                DWORD dn = (DWORD)k;
                if (avail && !tt_poke(avail, dn)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
                return finish_async_inline(hp, strand, WINHTTP_MAX_INLINE_DEPTH - 1, [hp, dn] {
                    DWORD v = dn;
                    if (!__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) notify(hp, 0x40000 /* DATA_AVAILABLE */, &v, sizeof v);
                });
            }
        }
    }
    if (avail && !tt_poke(avail, (DWORD)0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!post_job(hp, [hp] {
        size_t k = tt_http_avail(hp->req, true);
        tt_http_err e = !k ? tt_http_get_err(hp->req) : TT_HTTP_OK;
        if (!k && e != TT_HTTP_OK) { fail_async(hp, 2 /* API_QUERY_DATA_AVAILABLE */, map_err(e)); return; }
        DWORD n = (DWORD)k;
        if (!__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) notify(hp, 0x40000 /* DATA_AVAILABLE */, &n, sizeof n);
    })) {
        tt_set_last_error(__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE) ? 6 /* ERROR_INVALID_HANDLE */ : ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    tt_set_last_error(997 /* ERROR_IO_PENDING */);
    return TRUE;
}
static WINAPI BOOL tt_WinHttpReadData(void *r, void *buf, DWORD n, DWORD *got)
{
    href h = get(r, K_REQUEST);
    if (!h || !have_response(h.get())) return FALSE;
    if (got && !tt_mem_writable(got, sizeof *got)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (n && (!buf || !tt_vm_buf_writable(buf, n))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!h->async) {
        long k = tt_http_read(h->req, buf, n, true);   /* Win11 26100 fills across chunks up to n or EOF (sweep162) */
        if (k < 0) {
            DWORD err = map_err(tt_http_get_err(h->req));
            tt_set_last_error(err ? err : ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (got && !tt_poke(got, (DWORD)k)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt_set_last_error(0);
        return TRUE;
    }
    whandle *hp = h.get();
    /* Windows completes async WinHttpReadData synchronously inline when data (or EOF) is already buffered
     * (e.g. inside a DATA_AVAILABLE callback using a local stack buffer, as Black Desert Online does), firing
     * READ_COMPLETE inline up to recursion depth 5; beyond that buf and *got are still filled before returning
     * and only the READ_COMPLETE notification is posted asynchronously with ERROR_IO_PENDING. */
    {
        WinHttpInlineStrand strand(hp);
        if (strand.ok) {
            long k = tt_http_try_read(hp->req, buf, n);
            if (k != -2) {
                if (k < 0) {
                    DWORD err = map_err(tt_http_get_err(hp->req));
                    if (!err) err = ERROR_INVALID_PARAMETER;
                    return finish_async_inline(hp, strand, WINHTTP_MAX_INLINE_DEPTH, [hp, err] { fail_async(hp, 3 /* API_READ_DATA */, err); });
                }
                DWORD dn = (DWORD)k;
                if (got && !tt_poke(got, dn)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
                return finish_async_inline(hp, strand, WINHTTP_MAX_INLINE_DEPTH, [hp, buf, dn] {
                    if (!__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) notify(hp, 0x80000 /* READ_COMPLETE */, buf, dn);
                });
            }
        }
    }
    if (got && !tt_poke(got, (DWORD)0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!post_job(hp, [hp, buf, n] {
        long k = tt_http_read(hp->req, buf, n, false);
        if (k < 0) {
            DWORD err = map_err(tt_http_get_err(hp->req));
            fail_async(hp, 3 /* API_READ_DATA */, err ? err : ERROR_INVALID_PARAMETER);
            return;
        }
        if (!__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) notify(hp, 0x80000 /* READ_COMPLETE */, buf, (DWORD)k);
    })) {
        tt_set_last_error(__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE) ? 6 /* ERROR_INVALID_HANDLE */ : ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    tt_set_last_error(997 /* ERROR_IO_PENDING */);
    return TRUE;
}

/* ---- headers ---- */
static BOOL put_wstring(const std::string &s, void *buf, DWORD *len,
                        const DWORD *in_len_opt = nullptr, DWORD *index = nullptr, DWORD idx_val = 0)
{
    DWORD in_len = 0;
    if (in_len_opt) {
        in_len = *in_len_opt;
    } else if (!len || !tt_peek_u32(len, &in_len) || !tt_mem_writable(len, sizeof *len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<WCHAR> w;
    if (s.find('\0') != std::string::npos) {   /* RAW_HEADERS: NUL-separated */
        if (!tt::try_vec_grow(w, s.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        for (unsigned char c : s) w.push_back(c);
    } else {
        tt::U16 x(s.c_str());
        size_t wn = x.c_str() ? tt_wcslen(x.c_str()) : 0;
        if (!tt::try_vec_grow(w, wn + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (wn) w.assign(x.c_str(), x.c_str() + wn);
    }
    w.push_back(0);
    size_t need = 0;
    if (!tt::checked_mul(w.size(), sizeof(WCHAR), &need) || need > UINT32_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!buf || in_len < need) {
        if (!tt_poke(len, (DWORD)need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(buf, need) || !tt_mem_writable(len, sizeof *len) ||
        (index && !tt_mem_writable(index, sizeof *index))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD out_bytes = (DWORD)((w.size() - 1u) * sizeof(WCHAR));
    if (!tt_poke_copy(buf, w.data(), need) || !tt_poke(len, out_bytes) ||
        (index && !tt_poke(index, idx_val))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}
/* Windows WinHTTP emits known response headers in HTTP_RESPONSE_HEADERS.KnownHeaders[] order before unknown ones */
static int wh_known_resp_hdr_id(const std::string &line)
{
    size_t col = line.find(':');
    if (col == std::string::npos || !col) return 30;
    static const char *const k_known[30] = {
        "Cache-Control", "Connection", "Date", "Keep-Alive", "Pragma",
        "Trailer", "Transfer-Encoding", "Upgrade", "Via", "Warning",
        "Allow", "Content-Length", "Content-Type", "Content-Encoding", "Content-Language",
        "Content-Location", "Content-MD5", "Content-Range", "Expires", "Last-Modified",
        "Accept-Ranges", "Age", "ETag", "Location", "Proxy-Authenticate",
        "Retry-After", "Server", "Set-Cookie", "Vary", "WWW-Authenticate",
    };
    for (int i = 0; i < 30; i++)
        if (strlen(k_known[i]) == col && !strncasecmp(line.c_str(), k_known[i], col)) return i;
    return 30;
}
static bool wh_is_decompressed(tt_http_req *q)
{
    return tt_http_decompressed(q);
}
static bool wh_is_decomp_stripped_line(const std::string &line)
{
    size_t col = line.find(':');
    if (col == std::string::npos || !col) return false;
    return (col == 14 && !tt_ascii_strncasecmp(line.c_str(), "Content-Length", 14)) ||
           (col == 16 && !tt_ascii_strncasecmp(line.c_str(), "Content-Encoding", 16));
}
static void wh_sort_raw_resp_headers(std::string &v, bool nul_sep, bool strip_decomp)
{
    std::vector<std::string> lines;
    size_t a = 0;
    while (a < v.size()) {
        size_t e = nul_sep ? v.find('\0', a) : v.find("\r\n", a);
        if (e == std::string::npos) e = v.size();
        if (e > a) lines.emplace_back(v, a, e - a);
        a = e + (nul_sep ? 1 : 2);
    }
    bool dropped = false;
    if (strip_decomp && lines.size() > 1) {
        auto it = std::remove_if(lines.begin() + 1, lines.end(), wh_is_decomp_stripped_line);
        if (it != lines.end()) { lines.erase(it, lines.end()); dropped = true; }
    }
    if (lines.size() <= 2 && !dropped) return;
    if (lines.size() > 2) {
        std::stable_sort(lines.begin() + 1, lines.end(), [](const std::string &x, const std::string &y) {
            return wh_known_resp_hdr_id(x) < wh_known_resp_hdr_id(y);
        });
    }
    v.clear();
    if (nul_sep) {
        for (const auto &l : lines) { v += l; v += '\0'; }
    } else {
        for (const auto &l : lines) { v += l; v += "\r\n"; }
        v += "\r\n";
    }
}
static WINAPI BOOL tt_WinHttpQueryHeaders(void *r, DWORD level, const WCHAR *name, void *buf, DWORD *len, DWORD *index)
{
    DWORD in_len = 0, idx = 0;
    if (!len || !tt_peek_u32(len, &in_len) || !tt_mem_writable(len, sizeof *len) ||
        (index && (!tt_peek_u32(index, &idx) || !tt_mem_writable(index, sizeof *index)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    /* the request's own method needs no response (Windows answers it before WinHttpSendRequest) */
    DWORD qid = level & 0xFFFFu;
    bool reqh = (level & 0x80000000u) || qid == 45 /* WINHTTP_QUERY_REQUEST_METHOD */;
    if ((qid == 21 /* WINHTTP_QUERY_RAW_HEADERS */ || qid == 22 /* WINHTTP_QUERY_RAW_HEADERS_CRLF */) &&
        (level & 0x68000000u /* WINHTTP_QUERY_FLAG_NUMBER | NUMBER64 | SYSTEMTIME */)) {
        tt_set_last_error(ERROR_WINHTTP_INVALID_QUERY_REQUEST); return FALSE;
    }
    if (!reqh && !have_response(h.get())) return FALSE;
    if (qid != 0xFFFFu /* WINHTTP_QUERY_CUSTOM */ && qid > 78 /* WINHTTP_QUERY_MAX */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if ((level & 0x08000000u /* WINHTTP_QUERY_FLAG_NUMBER64 */) && qid != 5 /* WINHTTP_QUERY_CONTENT_LENGTH */ && qid != 0xFFFFu) {
        tt_set_last_error(ERROR_WINHTTP_INVALID_QUERY_REQUEST); return FALSE;
    }
    std::string custom;
    if ((level & 0xFFFF) == 0xFFFF && name) {
        if (!safe_wstr_u8(name, custom)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    tt_http_req tmp, *q = h->req;
    if (reqh) {
        tmp.method = h->verb; tmp.url = h->url;
        pthread_mutex_lock(&h->mu);
        bool ok_hdrs = copy_headers_safe(tmp.headers, h->headers);
        pthread_mutex_unlock(&h->mu);
        if (!ok_hdrs) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        q = &tmp;
    }
    bool decomp = !reqh && wh_is_decompressed(q);
    if (decomp && (qid == 5 || qid == 29 ||
                   (qid == 0xFFFFu && (!tt_ascii_strcasecmp(custom.c_str(), "Content-Length") ||
                                       !tt_ascii_strcasecmp(custom.c_str(), "Content-Encoding"))))) {
        tt_set_last_error(ERROR_WINHTTP_HEADER_NOT_FOUND);
        return FALSE;
    }
    std::string v;
    int rc = tt_http_query(q, level, custom.c_str(), &idx, v);
    if (rc) { tt_set_last_error(rc == 2 ? ERROR_WINHTTP_INVALID_QUERY_REQUEST : ERROR_WINHTTP_HEADER_NOT_FOUND); return FALSE; }
    /* Win11 26100: wire keeps trailing blanks (sweep162), QueryHeaders trims them on request headers (wave_1008:305) */
    if (reqh && qid != 21 && qid != 22 && qid != 45) {
        while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.pop_back();
    } else if (!reqh && (qid == 21 || qid == 22)) {
        wh_sort_raw_resp_headers(v, qid == 21, decomp);
    }
    auto put_fixed = [&](const void *src, DWORD need) -> BOOL {
        if (!tt_mem_writable(buf, need) || !tt_mem_writable(len, sizeof *len) ||
            (index && !tt_mem_writable(index, sizeof *index))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        if (!tt_poke_copy(buf, src, need) || !tt_poke(len, need) ||
            (index && !tt_poke(index, idx))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        return TRUE;
    };
    BOOL ok;
    if (level & 0x20000000u) {   /* FLAG_NUMBER */
        if (!buf || in_len < 4) {
            if (!tt_poke(len, (DWORD)4)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE;
        }
        DWORD num;
        { tt::KeepErrno ke; num = (DWORD)strtoul(v.c_str(), nullptr, 10); }
        ok = put_fixed(&num, 4);
    } else if (level & 0x08000000u) {   /* FLAG_NUMBER64 */
        if (!buf || in_len < 8) {
            if (!tt_poke(len, (DWORD)8)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE;
        }
        uint64_t n;
        { tt::KeepErrno ke; n = strtoull(v.c_str(), nullptr, 10); }
        ok = put_fixed(&n, 8);
    } else if (level & 0x40000000u) {   /* FLAG_SYSTEMTIME */
        if (!buf || in_len < sizeof(tt_systemtime)) {
            if (!tt_poke(len, (DWORD)sizeof(tt_systemtime))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE;
        }
        if (!tt_mem_writable(buf, sizeof(tt_systemtime))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt_systemtime st{};
        if (!tt_http_parse_date(v.c_str(), &st)) { tt_set_last_error(ERROR_WINHTTP_HEADER_NOT_FOUND); return FALSE; }
        ok = put_fixed(&st, (DWORD)sizeof st);
    } else ok = put_wstring(v, buf, len, &in_len, index, idx);
    if (ok) tt_set_last_error(0);
    return ok;
}
static WINAPI BOOL tt_WinHttpQueryAuthSchemes(void *r, DWORD *supported, DWORD *first, DWORD *target)
{
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    if (!supported || !first || !target ||
        !tt_mem_writable(supported, sizeof *supported) ||
        !tt_mem_writable(first, sizeof *first) ||
        !tt_mem_writable(target, sizeof *target)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!response_received(h.get())) {
        tt_set_last_error(4317 /* ERROR_INVALID_OPERATION */);
        return FALSE;
    }
    bool proxy = tt_http_status(h->req) == 407;
    DWORD level = proxy ? 41 : 40, idx = 0, sup = 0, fst = 0;
    std::string v;
    while (!tt_http_query(h->req, level, "", &idx, v)) {
        size_t pos = 0, n = v.size();
        while (pos < n) {
            /* Split top-level comma-separated items, ignoring commas inside quoted-strings. */
            size_t end = pos;
            bool in_q = false;
            while (end < n) {
                char ch = v[end];
                if (in_q) {
                    if (ch == '\\' && end + 1 < n) end += 2;
                    else { if (ch == '"') in_q = false; end++; }
                } else {
                    if (ch == '"') { in_q = true; end++; }
                    else if (ch == ',') break;
                    else end++;
                }
            }
            size_t a = pos, b = end;
            while (a < b && (v[a] == ' ' || v[a] == '\t')) a++;
            while (b > a && (v[b - 1] == ' ' || v[b - 1] == '\t')) b--;
            if (a < b) {
                size_t t = a;
                while (t < b && v[t] != ' ' && v[t] != '\t' && v[t] != '=') t++;
                size_t after = t;
                while (after < b && (v[after] == ' ' || v[after] == '\t')) after++;
                /* Skip auth-param entries ("key=value"); everything else begins with an auth-scheme token. */
                if (after >= b || v[after] != '=') {
                    std::string s = v.substr(a, t - a);
                    DWORD bit = !tt_ascii_strcasecmp(s.c_str(), "Basic") ? 1 :
                                !tt_ascii_strcasecmp(s.c_str(), "NTLM") ? 2 :
                                !tt_ascii_strcasecmp(s.c_str(), "Passport1.4") ? 4 :
                                !tt_ascii_strcasecmp(s.c_str(), "Digest") ? 8 :
                                !tt_ascii_strcasecmp(s.c_str(), "Negotiate") ? 16 : 0;
                    if (bit && !fst) fst = bit;
                    sup |= bit;
                }
            }
            pos = end < n ? end + 1 : n;
        }
    }
    if (!sup) { tt_set_last_error(4317 /* ERROR_INVALID_OPERATION */); return FALSE; }
    DWORD tgt = proxy ? 1 : 0;
    if (!tt_poke(supported, sup) || !tt_poke(first, fst) || !tt_poke(target, tgt)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_WinHttpSetCredentials(void *r, DWORD target, DWORD scheme, const WCHAR *user, const WCHAR *pass, void *params)
{
    (void)params;
    /* one known scheme; Basic and Digest need both strings (Windows: ERROR_INVALID_PARAMETER) */
    bool one = scheme == 1 || scheme == 2 || scheme == 4 || scheme == 8 || scheme == 0x10;
    if (target > 1 || !one || ((scheme == 1 || scheme == 8) && (!user || !pass))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    std::string u, pw;
    tt_wipe_on_exit wipe_pw{ pw };
    if (!safe_wstr_u8(user, u) || !safe_wstr_u8(pass, pw)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    pthread_mutex_lock(&h->mu);
    if (target == 1) { h->proxy_user.swap(u); h->proxy_pass.swap(pw); h->proxy_auth = scheme; }   /* never sent to the server */
    else { h->user.swap(u); h->pass.swap(pw); h->auth = scheme; }
    pthread_mutex_unlock(&h->mu);   /* old strings wiped and freed outside the lock */
    tt_set_last_error(0);
    return TRUE;
}

/* ---- options ---- */
static WINAPI BOOL tt_WinHttpSetTimeouts(void *hh, int resolve, int connect, int send, int receive)
{
    if (resolve < -1 || connect < -1 || send < -1 || receive < -1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!hh) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return FALSE; }
    href h = get(hh);
    if (!h) return FALSE;
    if (h->kind == K_CONNECT) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return FALSE; }
    h->resolve_ms = (DWORD)resolve;
    h->connect_ms = (DWORD)connect;
    h->send_ms = (DWORD)send;
    h->recv_ms = (DWORD)receive;
    tt_set_last_error(0);
    return TRUE;
}
/* the TLS options of a request, from the handshake its connection made (tt_http_tls) */
struct CERTIFICATE_INFO { cr::FT ftExpiry, ftStart; WCHAR *lpszSubjectInfo, *lpszIssuerInfo, *lpszProtocolName, *lpszSignatureAlgName,
                          *lpszEncryptionAlgName; DWORD dwKeySize; };   /* WINHTTP_CERTIFICATE_INFO */
static_assert(sizeof(CERTIFICATE_INFO) == (TT_64 ? 64 : 40), "WINHTTP_CERTIFICATE_INFO");
struct SECURITY_INFO {   /* WINHTTP_SECURITY_INFO: SecPkgContext_ConnectionInfo, SecPkgContext_CipherInfo */
    DWORD dwProtocol, aiCipher, dwCipherStrength, aiHash, dwHashStrength, aiExch, dwExchStrength;
    DWORD dwVersion, dwCipherProtocol, dwCipherSuite, dwBaseCipherSuite; WCHAR szCipherSuite[64], szCipher[64];
    DWORD dwCipherLen, dwCipherBlockLen; WCHAR szHash[64]; DWORD dwHashLen; WCHAR szExchange[64];
    DWORD dwMinExchangeLen, dwMaxExchangeLen; WCHAR szCertificate[64]; DWORD dwKeyType;
};
static_assert(sizeof(SECURITY_INFO) == 708, "WINHTTP_SECURITY_INFO");
static WCHAR *local_wstr(const std::vector<WCHAR> &v)   /* LocalAlloc'd, NUL-terminated */
{
    WCHAR *w = (WCHAR *)tt_local_alloc((v.size() + 1) * sizeof(WCHAR), false);
    if (w) { if (!v.empty()) memcpy(w, v.data(), v.size() * sizeof(WCHAR)); w[v.size()] = 0; }
    return w;
}
static void put_ascii(WCHAR (&dst)[64], const std::string &s) { size_t i = 0; for (; i < 63 && i < s.size(); i++) dst[i] = (unsigned char)s[i]; dst[i] = 0; }
/* SecPkgContext_ConnectionInfo/_CipherInfo from the IANA suite name, as Windows 11 Schannel reports them */
static void fill_security_info(SECURITY_INFO &si, const tt_http_tls &t)
{
    const std::string &n = t.suite_name;
    auto has = [&](const char *x) { return n.find(x) != std::string::npos; };
    si.dwProtocol = t.version == 0x0304 ? 0x2000 : t.version == 0x0303 ? 0x800 : t.version == 0x0302 ? 0x200 : t.version == 0x0301 ? 0x80 : 0;   /* SP_PROT_TLS1_x_CLIENT */
    si.dwCipherStrength = si.dwCipherLen = t.bits;
    bool is_chacha = has("CHACHA20");
    si.aiCipher = has("AES_256") ? 0x6610 : has("AES_128") ? 0x660e : has("3DES") ? 0x6603 : 0;   /* CALG_AES_256, _AES_128, _3DES */
    /* AEAD suites (GCM, CCM, ChaCha20, and all TLS 1.3 suites) have no separate MAC hash in Schannel */
    bool is_aead = is_chacha || has("GCM") || has("CCM") || t.version == 0x0304;
    bool sha384 = !is_aead && has("SHA384"), sha256 = !is_aead && has("SHA256");
    si.aiHash = is_aead ? 0u : (sha384 ? 0x800du : sha256 ? 0x800cu : has("_SHA") ? 0x8004u : 0u);   /* CALG_SHA_384, _SHA_256, _SHA1 */
    si.dwHashStrength = si.dwHashLen = is_aead ? 0u : (sha384 ? 384u : sha256 ? 256u : si.aiHash ? 160u : 0u);
    bool ecdhe = t.version == 0x0304 || has("ECDHE") || has("ECDH");   /* TLS 1.3 suites: (EC)DHE always */
    bool dhe = !ecdhe && (has("_DHE_") || has("_DH_"));
    si.aiExch = ecdhe ? 0xae06u : dhe ? 0xaa02u : n.empty() ? 0u : 0xa400u;   /* CALG_ECDH_EPHEM, _DH_EPHEM, _RSA_KEYX */
    si.dwExchStrength = ecdhe ? 256u : si.aiExch ? 2048u : 0u;
    si.dwVersion = 1; si.dwCipherProtocol = t.version; si.dwCipherSuite = si.dwBaseCipherSuite = t.suite;
    put_ascii(si.szCipherSuite, n);
    put_ascii(si.szCipher, si.aiCipher == 0x6603 ? "3DES" : si.aiCipher ? "AES" : is_chacha ? "CHACHA20" : "");
    si.dwCipherBlockLen = is_chacha ? 1u : si.aiCipher == 0x6603 ? 8u : si.aiCipher ? 16u : 0u;
    put_ascii(si.szHash, is_aead ? "" : sha384 ? "SHA384" : sha256 ? "SHA256" : si.aiHash ? "SHA1" : "");
    put_ascii(si.szExchange, ecdhe ? "ECDH" : dhe ? "DH" : si.aiExch ? "RSA" : "");
    if (si.aiExch) { si.dwMinExchangeLen = 0; si.dwMaxExchangeLen = 65536; }
    put_ascii(si.szCertificate, has("ECDSA") ? "ECDSA" : n.empty() ? "" : "RSA");
}
struct SEC_CHANNEL_BINDINGS_ {
    DWORD dwInitiatorAddrType;
    DWORD cbInitiatorLength;
    DWORD dwInitiatorOffset;
    DWORD dwAcceptorAddrType;
    DWORD cbAcceptorLength;
    DWORD dwAcceptorOffset;
    DWORD cbApplicationDataLength;
    DWORD dwApplicationDataOffset;
};
static_assert(sizeof(SEC_CHANNEL_BINDINGS_) == 32, "SEC_CHANNEL_BINDINGS ABI");
struct SEC_PKG_BINDINGS_ {
    DWORD BindingsLength;
    SEC_CHANNEL_BINDINGS_ *Bindings;
};
static_assert(sizeof(SEC_PKG_BINDINGS_) == (TT_64 ? 16 : 8), "SecPkgContext_Bindings ABI");

#if !TT_64
#pragma pack(push, 4)
#endif
struct alignas(TT_64 ? 8 : 4) WIN_SOCKADDR_STORAGE_ {
    uint16_t ss_family;
    uint8_t pad[126];
};
static_assert(sizeof(WIN_SOCKADDR_STORAGE_) == 128 && alignof(WIN_SOCKADDR_STORAGE_) == (TT_64 ? 8 : 4), "SOCKADDR_STORAGE ABI");
struct alignas(TT_64 ? 8 : 4) WINHTTP_CONNECTION_INFO_ {
    DWORD cbSize;
    WIN_SOCKADDR_STORAGE_ LocalAddress;
    WIN_SOCKADDR_STORAGE_ RemoteAddress;
};
#if !TT_64
#pragma pack(pop)
#endif
static_assert(sizeof(WINHTTP_CONNECTION_INFO_) == (TT_64 ? 264 : 260) &&
              offsetof(WINHTTP_CONNECTION_INFO_, LocalAddress) == (TT_64 ? 8 : 4) &&
              offsetof(WINHTTP_CONNECTION_INFO_, RemoteAddress) == (TT_64 ? 136 : 132),
              "WINHTTP_CONNECTION_INFO ABI");

static void fill_win_sockaddr(WIN_SOCKADDR_STORAGE_ &dst, const std::string &ip, int port)
{
    tt::KeepErrno ke;
    memset(&dst, 0, sizeof dst);
    if (ip.empty()) return;
    uint16_t net_port = htons((uint16_t)(port > 0 && port <= 65535 ? port : 0));
    uint8_t addr4[4];
    if (inet_pton(AF_INET, ip.c_str(), addr4) == 1) {
        dst.ss_family = 2; /* Windows AF_INET */
        memcpy(dst.pad, &net_port, 2);
        memcpy(dst.pad + 2, addr4, 4);
        return;
    }
    uint8_t addr6[16];
    if (inet_pton(AF_INET6, ip.c_str(), addr6) == 1) {
        dst.ss_family = 23; /* Windows AF_INET6 */
        memcpy(dst.pad, &net_port, 2);
        memcpy(dst.pad + 6, addr6, 16);
    }
}

static BOOL query_tls(whandle *h, DWORD opt, void *buf, DWORD *len, DWORD in_len)
{
    if (h->kind != K_REQUEST) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return FALSE; }
    auto poke_out = [&](const void *src, DWORD need) -> BOOL {
        if (!tt_mem_writable(buf, need) || !tt_mem_writable(len, sizeof *len)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        if (!tt_poke_copy(buf, src, need)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        if (!tt_poke(len, need)) {
            (void)tt_poke_zero(buf, need);
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        return TRUE;
    };
    if (opt == 108 /* WINHTTP_OPTION_SERVER_CBT */) {
        tt_http_tls t;
        if (h->secure && (!h->req || !tt_http_is_started(h->req))) { tt_set_last_error(1168 /* ERROR_NOT_FOUND */); return FALSE; }   /* (Win11 26100) */
        if (!h->req || !tt_http_is_started(h->req) || !tt_http_tls_peer(h->req, t) || t.certs.empty()) {
            tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_STATE);
            return FALSE;
        }
        const EVP_MD *md = EVP_sha256();
        const unsigned char *der = (const unsigned char *)t.certs[0].data();
        if (X509 *x = d2i_X509(nullptr, &der, (long)t.certs[0].size())) {
            int md_nid = NID_undef;
            if (X509_get_signature_info(x, &md_nid, nullptr, nullptr, nullptr)) {
                if (md_nid == NID_sha384) md = EVP_sha384();
                else if (md_nid == NID_sha512) md = EVP_sha512();
            }
            X509_free(x);
        }
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int dlen = 0;
        if (!EVP_Digest(t.certs[0].data(), t.certs[0].size(), digest, &dlen, md, nullptr) || !dlen) {
            tt_set_last_error(ERROR_WINHTTP(175) /* SECURE_FAILURE */);
            return FALSE;
        }
        static const char prefix[] = "tls-server-end-point:";
        const DWORD prefix_len = sizeof(prefix) - 1;
        const DWORD app_len = prefix_len + dlen;
        const DWORD need = (DWORD)(sizeof(SEC_PKG_BINDINGS_) + sizeof(SEC_CHANNEL_BINDINGS_) + app_len);
        if (!buf || in_len < need) {
            if (!tt_poke(len, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE;
        }
        uint8_t staged[sizeof(SEC_PKG_BINDINGS_) + sizeof(SEC_CHANNEL_BINDINGS_) + sizeof(prefix) + EVP_MAX_MD_SIZE];
        SEC_PKG_BINDINGS_ hdr{};
        hdr.BindingsLength = (DWORD)(sizeof(SEC_CHANNEL_BINDINGS_) + app_len);
        hdr.Bindings = (SEC_CHANNEL_BINDINGS_ *)((uint8_t *)buf + sizeof(SEC_PKG_BINDINGS_));
        SEC_CHANNEL_BINDINGS_ cb{};
        cb.cbApplicationDataLength = app_len;
        cb.dwApplicationDataOffset = sizeof(SEC_CHANNEL_BINDINGS_);
        memcpy(staged, &hdr, sizeof hdr);
        memcpy(staged + sizeof(SEC_PKG_BINDINGS_), &cb, sizeof cb);
        memcpy(staged + sizeof(SEC_PKG_BINDINGS_) + sizeof(SEC_CHANNEL_BINDINGS_), prefix, prefix_len);
        memcpy(staged + sizeof(SEC_PKG_BINDINGS_) + sizeof(SEC_CHANNEL_BINDINGS_) + prefix_len, digest, dlen);
        return poke_out(staged, need);
    }
    DWORD need = opt == 32 ? sizeof(CERTIFICATE_INFO) : opt == 36 ? 4 : opt == 151 ? sizeof(SECURITY_INFO) : sizeof(void *);
    if (!buf || in_len < need) {
        if (!tt_poke(len, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE;
    }
    if (!tt_mem_writable(buf, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_http_tls t;
    bool tls = h->req && tt_http_is_started(h->req) && tt_http_tls_peer(h->req, t);
    if (opt == 36 || opt == 151) {   /* no TLS (yet): zero, as Windows */
        if (opt == 36) { DWORD v = tls ? t.bits : 0; return poke_out(&v, 4); }
        SECURITY_INFO si{}; if (tls) fill_security_info(si, t);
        return poke_out(&si, sizeof si);
    }
    if (!tls) { if (opt != 32) (void)tt_poke_zero(buf, sizeof(void *)); tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); return FALSE; }
    if (opt == 78) {
        const void *leaf_ctx = tt_tls_cert_context_from_ders(t.certs);
        if (!leaf_ctx) { (void)tt_poke_zero(buf, sizeof(void *)); tt_set_last_error(ERROR_WINHTTP(175) /* SECURE_FAILURE */); return FALSE; }
        if (!poke_out(&leaf_ctx, sizeof leaf_ctx)) { cr::cert_free((const cr::CERT_CONTEXT *)leaf_ctx); return FALSE; }
        return TRUE;   /* the caller's to CertFreeCertificateContext */
    }
    const cr::CERT_CONTEXT *leaf = cr::cert_create((const BYTE *)t.certs[0].data(), t.certs[0].size());
    if (!leaf) { if (opt != 32) (void)tt_poke_zero(buf, sizeof(void *)); tt_set_last_error(ERROR_WINHTTP(175) /* SECURE_FAILURE */); return FALSE; }
    if (opt == 32) {
        CERTIFICATE_INFO ci{};
        ci.ftExpiry = leaf->pCertInfo->NotAfter; ci.ftStart = leaf->pCertInfo->NotBefore;
        ci.lpszSubjectInfo = local_wstr(cr::name_to_str(leaf->pCertInfo->Subject, 1 | 0x08000000 /* SIMPLE_NAME_STR | CRLF */));
        ci.lpszIssuerInfo = local_wstr(cr::name_to_str(leaf->pCertInfo->Issuer, 1 | 0x08000000));
        ci.dwKeySize = t.bits;   /* protocol, signature and encryption names: "not used", always null on Windows */
        cr::cert_free(leaf);
        if (!ci.lpszSubjectInfo || !ci.lpszIssuerInfo) {
            wh_local_free(ci.lpszSubjectInfo);
            wh_local_free(ci.lpszIssuerInfo);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
        }
        if (!poke_out(&ci, sizeof ci)) {
            wh_local_free(ci.lpszSubjectInfo);
            wh_local_free(ci.lpszIssuerInfo);
            return FALSE;
        }
        return TRUE;
    }
    /* SERVER_CERT_CHAIN_CONTEXT: chained over what the server sent, as Windows' winhttp asks crypt32 */
    void *extra = cr::store_new_memory();
    for (size_t i = 1; i < t.certs.size(); i++) cr::store_add_der(extra, (const BYTE *)t.certs[i].data(), t.certs[i].size());
    struct { DWORD cbSize, dwType, cUsage; void *rgpszUsage; } para = { sizeof para, 0, 0, nullptr };   /* CERT_CHAIN_PARA: any usage */
    typedef BOOL (WINAPI *chain_t)(void *, const cr::CERT_CONTEXT *, const cr::FT *, void *, const void *, DWORD, void *, const void **);
    const void *chain = nullptr;
    static void *s_get_chain;
    auto get_chain = (chain_t)tt_cached_builtin(&s_get_chain, "crypt32", "CertGetCertificateChain");
    BOOL ok = get_chain && get_chain(nullptr, leaf, nullptr, extra, &para, 0, nullptr, &chain) && chain;
    DWORD err = ok ? 0 : tt_get_last_error();
    cr::cert_free(leaf); cr::store_close(extra);
    if (!ok) { (void)tt_poke_zero(buf, sizeof(void *)); tt_set_last_error(err ? err : ERROR_WINHTTP(175)); return FALSE; }
    if (!poke_out(&chain, sizeof chain)) {
        static void *s_free_chain;
        auto free_chain = (void (WINAPI *)(const void *))tt_cached_builtin(&s_free_chain, "crypt32", "CertFreeCertificateChain");
        if (free_chain) free_chain(chain);
        return FALSE;
    }
    return TRUE;   /* the caller's to CertFreeCertificateChain */
}
enum WhQOpt : uint8_t {
    WQ_INVAL = 0, WQ_ZERO, WQ_G_INVAL, WQ_G_ONLY_DW, WQ_G_DW, WQ_G_VER,
    WQ_G_PROXY, WQ_H_DW, WQ_H_PTR, WQ_S_DW, WQ_S_UA, WQ_S_EMPTY, WQ_REQ
};
struct WhOptTab { uint8_t v[151]; };
static constexpr WhOptTab k_wh_qopt = [] {
    WhOptTab t{};
    t.v[0] = WQ_ZERO;
    for (int o : { 97, 98, 121, 149 }) t.v[o] = WQ_G_INVAL;
    t.v[85] = WQ_G_ONLY_DW;
    for (int o : { 24, 80 }) t.v[o] = WQ_G_DW;
    for (int o : { 40, 59 }) t.v[o] = WQ_G_VER;
    t.v[38] = WQ_G_PROXY;
    for (int o : { 2, 3, 4, 5, 6, 7, 9 }) t.v[o] = WQ_H_DW;
    for (int o : { 1, 21, 45 }) t.v[o] = WQ_H_PTR;
    for (int o : { 73, 74, 77, 88, 89, 90, 91, 92, 100, 122, 123, 132 }) t.v[o] = WQ_S_DW;
    t.v[41] = WQ_S_UA;
    t.v[119] = WQ_S_EMPTY;
    for (int o : { 12, 13, 31, 32, 34, 36, 58, 78, 81, 82, 87, 93, 94,
                   104, 106, 107, 108, 126, 134, 141, 142, 146, 147, 150 }) t.v[o] = WQ_REQ;
    return t;
}();

static BOOL query_proxy_opt(whandle *h, void *buf, DWORD *len, DWORD in_len)
{
    std::string px, bp;
    DWORD access = 1; /* WINHTTP_ACCESS_TYPE_NO_PROXY */
    if (h && (h->kind == K_SESSION || h->kind == K_REQUEST)) {
        bool use_req = false, oom = false;
        if (h->kind == K_REQUEST) {
            pthread_mutex_lock(&h->mu);
            if (h->has_proxy_override) {
                access = h->access;
                if (access == 3) oom = !assign_str_safe(px, h->proxy) || !assign_str_safe(bp, h->bypass);
                use_req = true;
            }
            pthread_mutex_unlock(&h->mu);
            if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        }
        if (!use_req) {
            if (whandle *s = session_of(h)) {
                pthread_mutex_lock(&s->mu);
                access = s->access;
                if (access == 3) oom = !assign_str_safe(px, s->proxy) || !assign_str_safe(bp, s->bypass);
                pthread_mutex_unlock(&s->mu);
                if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            }
        }
    }
    std::vector<WCHAR> pw, bw;
    auto conv = [](const std::string &u, std::vector<WCHAR> &out) -> bool {
        if (u.empty()) return true;
        tt::U16 x(u.c_str());
        size_t wn = x.c_str() ? tt_wcslen(x.c_str()) : 0;
        if (!tt::try_vec_grow(out, wn + 1u)) return false;
        if (wn) out.assign(x.c_str(), x.c_str() + wn);
        out.push_back(0);
        return true;
    };
    if (!conv(px, pw) || !conv(bp, bw)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t str_chars = 0, str_bytes = 0, total = 0;
    if (!tt::checked_add(pw.size(), bw.size(), &str_chars) ||
        !tt::checked_mul(str_chars, sizeof(WCHAR), &str_bytes) ||
        !tt::checked_add(sizeof(PROXY_INFO), str_bytes, &total) || total > UINT32_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    DWORD need = (DWORD)total;
    if (!buf || in_len < need) {
        if (!tt_poke(len, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (h && h->kind != K_SESSION && h->kind != K_REQUEST) {
        tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE);
        return FALSE;
    }
    if (!tt_mem_writable(buf, need) || !tt_mem_writable(len, sizeof *len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::TryBuf staged;
    if (!staged.resize(need)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    WCHAR *guest_str = (WCHAR *)((char *)buf + sizeof(PROXY_INFO));
    char *dst_str = staged.data() + sizeof(PROXY_INFO);
    PROXY_INFO pi = { pw.empty() ? (access ? access : 1u) : 3u, nullptr, nullptr };
    if (!pw.empty()) {
        memcpy(dst_str, pw.data(), pw.size() * sizeof(WCHAR));
        pi.lpszProxy = guest_str;
        guest_str += pw.size();
        dst_str += pw.size() * sizeof(WCHAR);
    }
    if (!bw.empty()) {
        memcpy(dst_str, bw.data(), bw.size() * sizeof(WCHAR));
        pi.lpszProxyBypass = guest_str;
    }
    memcpy(staged.data(), &pi, sizeof pi);
    if (!tt_poke_copy(buf, staged.data(), need) || !tt_poke(len, need)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_WinHttpQueryOption(void *hh, DWORD opt, void *buf, DWORD *len)
{
    ensure_inited();   /* Win11 26100: GlobalDataInitialize() runs before NULL/handle checks */
    DWORD in_len = 0;
    if (!len || !tt_peek_u32(len, &in_len) || !tt_mem_writable(len, sizeof *len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    auto put_bytes = [&](const void *src, DWORD n) -> BOOL {
        if (!buf || in_len < n) {
            if (!tt_poke(len, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE;
        }
        if (!tt_mem_writable(buf, n) || !tt_mem_writable(len, sizeof *len)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        if (!tt_poke_copy(buf, src, n) || !tt_poke(len, n)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        tt_set_last_error(0); return TRUE;
    };
    auto dword = [&](DWORD v) -> BOOL { return put_bytes(&v, 4); };
    auto ptrval = [&](uintptr_t v) -> BOOL { return put_bytes(&v, (DWORD)sizeof(void *)); };

    uint8_t cls = opt <= 150 ? k_wh_qopt.v[opt] : (opt == 151 ? (uint8_t)WQ_REQ : (uint8_t)WQ_INVAL);
    if (!hh) {
        if (opt > 211 /* WINHTTP_LAST_OPTION */) { tt_set_last_error(ERROR_WINHTTP_INVALID_OPTION); return FALSE; }
        switch (cls) {
        case WQ_ZERO: tt_set_last_error(ERROR_WINHTTP_INVALID_OPTION); return FALSE;
        case WQ_G_INVAL: tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        case WQ_G_ONLY_DW: case WQ_G_DW: return dword(0);
        case WQ_G_VER: { DWORD ver[2] = { opt == 40 ? 5u : 1u, 1u }; return put_bytes(ver, 8); }
        case WQ_G_PROXY: return query_proxy_opt(nullptr, buf, len, in_len);
        default: tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return FALSE;
        }
    }
    href h = get(hh);
    if (!h) return FALSE;
    if (opt >= 0x1000 && opt <= 0x1003) {   /* USERNAME, PASSWORD, PROXY_USERNAME, PROXY_PASSWORD */
        std::string cred;
        tt_wipe_on_exit wipe_cred{ cred };
        pthread_mutex_lock(&h->mu); bool ok_c = assign_str_safe(cred, h->opt_cred[opt - 0x1000]); pthread_mutex_unlock(&h->mu);
        if (!ok_c) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        BOOL r = put_wstring(cred, buf, len, &in_len);
        if (r) tt_set_last_error(0);
        return r;
    }
    if (opt == 200 || opt == 202 || opt == 206 || opt == 208 || opt == 209) {
        /* Win11 26100 (run18/p24_sweep261): session/connect -> 12018, request -> 12019 */
        tt_set_last_error(h->kind == K_REQUEST ? ERROR_WINHTTP_INCORRECT_HANDLE_STATE : ERROR_WINHTTP_INCORRECT_HANDLE_TYPE);
        return FALSE;
    }
    whandle *tmo_src = (h->kind == K_CONNECT && session_of(h.get())) ? session_of(h.get()) : h.get();
    switch (cls) {
    case WQ_G_DW: return dword(0);
    case WQ_G_VER: { DWORD ver[2] = { opt == 40 ? 5u : 1u, 1u }; return put_bytes(ver, 8); }
    case WQ_G_PROXY: return query_proxy_opt(h.get(), buf, len, in_len);
    case WQ_H_DW:
        switch (opt) {
        case 2: return dword(tmo_src->resolve_ms);
        case 3: return dword(tmo_src->connect_ms);
        case 4: return dword(tmo_src->connect_retries);
        case 5: return dword(tmo_src->send_ms);
        case 6: return dword(tmo_src->recv_ms);
        case 7: return dword(resp_timeout(tmo_src));
        case 9: return dword(h->kind == K_SESSION ? 1 : h->kind == K_CONNECT ? 2 : h->kind == K_RESOLVER ? 4 : h->kind == K_SOCKET ? 5 : 3);
        }
        break;
    case WQ_H_PTR:
        if (opt == 1) { status_cb cb; pthread_mutex_lock(&h->mu); cb = h->cb; pthread_mutex_unlock(&h->mu); return ptrval((uintptr_t)cb); }
        if (opt == 21) return ptrval((uintptr_t)(h->parent ? h->parent->self : nullptr));
        { DWORD_PTR cv; pthread_mutex_lock(&h->mu); cv = h->ctx; pthread_mutex_unlock(&h->mu); return ptrval((uintptr_t)cv); }
    case WQ_S_DW: {
        bool allow_req = (opt == 77 || (opt >= 88 && opt <= 92) || opt == 122 || opt == 123);
        if (h->kind != K_SESSION && !(allow_req && h->kind == K_REQUEST)) {
            tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE);
            return FALSE;
        }
        switch (opt) {
        case 73: return dword(h->max_conns);
        case 74: return dword(h->max_conns_1_0);
        case 77: return dword(h->autologon_policy);
        case 88: return dword(h->redirect_policy);
        case 89: return dword(h->max_redirects);
        case 90: return dword(h->max_status_continue);
        case 91: return dword(h->max_resp_hdr);
        case 92: return dword(h->max_resp_drain);
        case 100: return dword(h->reject_userpwd);
        case 122: return dword(h->ws_recv_buf);
        case 123: return dword(h->ws_send_buf);
        default: return dword(h->opt132);
        }
    }
    case WQ_S_UA: {
        if (h->kind != K_SESSION) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return FALSE; }
        std::string ag;
        pthread_mutex_lock(&h->mu); bool ok_ag = assign_str_safe(ag, h->agent); pthread_mutex_unlock(&h->mu);
        if (!ok_ag) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        BOOL r = put_wstring(ag, buf, len, &in_len);
        if (r) tt_set_last_error(0);
        return r;
    }
    case WQ_S_EMPTY:
        if (h->kind != K_SESSION) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return FALSE; }
        if (!tt_poke(len, (DWORD)0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt_set_last_error(0); return TRUE;
    case WQ_REQ:
        if (h->kind != K_REQUEST) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return FALSE; }
        switch (opt) {
        case 12: case 13: return dword(8192);
        case 31: {
            tt_http_tls t;
            bool tls = h->secure && h->req && tt_http_is_started(h->req) && tt_http_tls_peer(h->req, t);
            return dword((tls ? (1u | 0x20000000u) : 0u) | h->sec_flags);
        }
        case 34: { BOOL r = put_wstring(h->req && tt_http_is_started(h->req) ? tt_http_effective_url(h->req) : h->url, buf, len, &in_len); if (r) tt_set_last_error(0); return r; }
        case 58: case 104: return dword(0);
        case 134: return dword(h->req && tt_http_is_started(h->req) ? tt_http_protocol_used(h->req) : 0u);
        case 93: { /* WINHTTP_OPTION_CONNECTION_INFO */
            tt_http_conn_info ci;
            if (!h->req || !tt_http_is_started(h->req) || !tt_http_conn_peer(h->req, ci)) {
                tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_STATE);
                return FALSE;
            }
            WINHTTP_CONNECTION_INFO_ wci{};
            wci.cbSize = sizeof wci;
            fill_win_sockaddr(wci.LocalAddress, ci.local_ip, ci.local_port);
            fill_win_sockaddr(wci.RemoteAddress, ci.remote_ip, ci.remote_port);
            return put_bytes(&wci, sizeof wci);
        }
        case 78: case 108: case 147: case 32: case 36: case 151: { BOOL r = query_tls(h.get(), opt, buf, len, in_len); if (r) tt_set_last_error(0); return r; }
        default: tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
    default:
        break;
    }
    TT_TRACE("WinHttpQueryOption(%p, %u): not supported\n", hh, opt);
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

enum WhSOpt : uint8_t {
    WS_INVAL_OPT = 0, WS_INVAL_PARAM, WS_INSUFF_BUF, WS_REQ_TYPE,
    WS_NOT_SETTABLE, WS_NOT_SUP, WS_OK_EMPTY, WS_SAFE_PARAM
};
static constexpr WhOptTab k_wh_sopt = [] {
    WhOptTab t{};
    for (int o : { 34, 38, 39, 41, 63, 79, 99, 100, 101, 103, 105, 109, 110, 112, 118,
                   127, 128, 129, 133, 135, 136, 138, 139, 140, 144, 145, 149 }) t.v[o] = WS_INVAL_PARAM;
    for (int o : { 2, 3, 4, 5, 6, 7, 31, 45, 59, 68, 73, 74, 77, 80, 84, 88, 89, 90,
                   91, 92, 111, 113, 122, 123, 132, 137 }) t.v[o] = WS_INSUFF_BUF;
    for (int o : { 12, 13, 47, 58, 96, 114, 115, 116, 124, 125, 130, 131, 143, 148 }) t.v[o] = WS_REQ_TYPE;
    for (int o : { 1, 9 }) t.v[o] = WS_NOT_SETTABLE;
    for (int o : { 102, 120 }) t.v[o] = WS_NOT_SUP;
    for (int o : { 86, 119 }) t.v[o] = WS_OK_EMPTY;
    for (int o : { 83, 121 }) t.v[o] = WS_SAFE_PARAM;
    return t;
}();

static bool safe_opt_wstr(const void *buf, DWORD len, std::string &out)
{
    if (!buf) { if (len) return false; out.clear(); return true; }
    if (len) {
        size_t bytes = 0;
        if (len > 0x7fffffffu || !tt::checked_mul((size_t)len, sizeof(WCHAR), &bytes) ||
            !tt_mem_readable(buf, bytes)) return false;
        return w_to_u8_fallible((const WCHAR *)buf, len, out);
    }
    return safe_wstr_u8((const WCHAR *)buf, out);
}

DWORD tt_http_set_client_cert_ctx(tt_http_req *r, const void *buf, DWORD len);
static WINAPI BOOL tt_WinHttpSetOption(void *hh, DWORD opt, void *buf, DWORD len)
{
    ensure_inited();   /* Win11 26100: GlobalDataInitialize() runs at entry */
    if (opt == 85 /* WINHTTP_OPTION_ENABLETRACING */) {
        if (hh || !buf || len != sizeof(DWORD) || !tt_mem_readable(buf, sizeof(DWORD))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        tt_set_last_error(0);
        return TRUE;
    }
    /* Windows rejects an empty buffer before it looks at the handle (strings: length 0 = NUL-terminated) */
    if (buf && !len && !(opt >= 0x1000 && opt <= 0x1003)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    href h;
    if (hh) {
        h = get(hh);
        if (!h) return FALSE;
    } else {
        if (!opt || opt > 211 /* WINHTTP_LAST_OPTION */) { tt_set_last_error(ERROR_WINHTTP_INVALID_OPTION); return FALSE; }
        tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE);
        return FALSE;
    }
    if (!buf && len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (opt >= 0x1000 && opt <= 0x1003) {
        std::string s;
        tt_wipe_on_exit wipe_s{ s };
        if (!safe_opt_wstr(buf, len, s)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        std::string t = s;
        tt_wipe_on_exit wipe_t{ t };
        pthread_mutex_lock(&h->mu);
        std::string &live = opt == 0x1000 ? h->user : opt == 0x1001 ? h->pass : opt == 0x1002 ? h->proxy_user : h->proxy_pass;
        if (!(opt <= 0x1001 ? h->auth : h->proxy_auth)) live.swap(s);   /* WinHttpSetCredentials' take precedence (Win11) */
        h->opt_cred[opt - 0x1000].swap(t);
        pthread_mutex_unlock(&h->mu);   /* old strings wiped and freed outside the lock */
        tt_set_last_error(0);
        return TRUE;
    }
    if (opt > 150) {
        if (opt < 200) {
            if (!buf || !len || !tt_mem_readable(buf, len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (opt == 155 /* WINHTTP_OPTION_IGNORE_CERT_REVOCATION_OFFLINE */ && len >= sizeof(BOOL)) {
                BOOL on = FALSE;
                if (!tt_peek_copy(&on, buf, sizeof on)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
                h->revocation_offline_ok = on != 0;
            }
            tt_set_last_error(0);
            return TRUE;
        }
        /* Win11 26100 recorded option matrix for 200..215 (run18/p24_sweep261) */
        switch (opt) {
        case 201: case 203:
            if (h->kind != K_SESSION) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return FALSE; }
            if (len != sizeof(DWORD)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
            tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_STATE);
            return FALSE;
        case 204: case 207:
            tt_set_last_error(h->kind == K_REQUEST ? ERROR_INVALID_PARAMETER : ERROR_WINHTTP_INCORRECT_HANDLE_TYPE);
            return FALSE;
        case 205:
            if (len != sizeof(DWORD)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
            if (!buf || !tt_mem_readable(buf, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            tt_set_last_error(0);
            return TRUE;
        case 210:
            if (len != 1 || !buf || !tt_mem_readable(buf, 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            tt_set_last_error(0);
            return TRUE;
        case 211:
            if (len != sizeof(DWORD) || !buf || !tt_mem_readable(buf, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            tt_set_last_error(0);
            return TRUE;
        default:
            tt_set_last_error(ERROR_WINHTTP_INVALID_OPTION);
            return FALSE;
        }
    }

    DWORD v = 0;
    bool readable4 = buf && len >= 4 && tt_peek_copy(&v, buf, 4);

    switch (k_wh_sopt.v[opt]) {
    case WS_INVAL_OPT:
        tt_set_last_error(ERROR_WINHTTP_INVALID_OPTION);
        return FALSE;
    case WS_NOT_SETTABLE:
        tt_set_last_error(ERROR_WINHTTP(11) /* ERROR_WINHTTP_OPTION_NOT_SETTABLE */);
        return FALSE;
    case WS_NOT_SUP:
        tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */);
        return FALSE;
    case WS_OK_EMPTY:
        tt_set_last_error(0);
        return TRUE;
    case WS_SAFE_PARAM:
        /* Windows AV-crashes on NULL/0 here; fail safely with ERROR_INVALID_PARAMETER. */
        if (!readable4 || len < sizeof(DWORD)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (opt == 83 /* WINHTTP_OPTION_CONFIGURE_PASSPORT_AUTH */) h->passport_auth = v;
        tt_set_last_error(0);
        return TRUE;
    case WS_REQ_TYPE: {
        if (opt == 115 || opt == 116) {
            if (h->kind != K_SOCKET) {
                tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE);
                return FALSE;
            }
            if (!readable4 || len != sizeof(DWORD)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            tt_set_last_error(0);
            return TRUE;
        }
        if (h->kind != K_REQUEST) {
            tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE);
            return FALSE;
        }
        if (opt == 47 /* CLIENT_CERT_CONTEXT */) {
            if (!h->secure) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); return FALSE; }
            if (DWORD ce = tt_http_set_client_cert_ctx(h->req, buf, len)) { tt_set_last_error(ce); return FALSE; }
        } else if (opt == 114 /* UPGRADE_TO_WEB_SOCKET */) {
            h->ws_upgrade = true;
        }
        tt_set_last_error(0);
        return TRUE;
    }
    case WS_INSUFF_BUF: {
        DWORD need = (opt == 45) ? (DWORD)sizeof(DWORD_PTR) : (opt == 59) ? 8u : (DWORD)sizeof(DWORD);
        if (len != need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!buf || !tt_mem_readable(buf, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        switch (opt) {
        case 2: case 3: case 4: case 5: case 6: case 7:
            if (h->kind == K_CONNECT) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return FALSE; }
            if (opt == 2) h->resolve_ms = v;
            else if (opt == 3) h->connect_ms = v;
            else if (opt == 4) h->connect_retries = v;
            else if (opt == 5) h->send_ms = v;
            else if (opt == 6) h->recv_ms = v;
            else h->resp_ms = v;
            break;
        case 31:   /* request-only, like its query */
            if (h->kind != K_REQUEST) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return FALSE; }
            if (v & ~0x3300u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            h->sec_flags = v;
            break;
        case 45: {
            DWORD_PTR nc = 0;
            if (!tt_peek_copy(&nc, buf, sizeof nc)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            pthread_mutex_lock(&h->mu); h->ctx = nc; pthread_mutex_unlock(&h->mu);
        } break;
        case 84: {
            if (h->kind != K_SESSION) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return FALSE; }
            constexpr DWORD SECURE_PROTO_VALID = 0x0008u | 0x0020u | 0x0080u | 0x0200u | 0x0800u | 0x2000u;
            if (v & ~SECURE_PROTO_VALID) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            h->secure_protocols = v ? v : (0x0800u | 0x2000u);
        } break;
        case 73: h->max_conns = v; break;
        case 74: h->max_conns_1_0 = v; break;
        case 77: h->autologon_policy = v; break;
        case 88: h->redirect_policy = v; break;
        case 89: h->max_redirects = v; break;
        case 90: h->max_status_continue = v; break;
        case 91: h->max_resp_hdr = v; break;
        case 92: h->max_resp_drain = v; break;
        case 122: case 123:
            if (h->kind != K_SESSION && h->kind != K_REQUEST) {
                tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE);
                return FALSE;
            }
            if (opt == 122) h->ws_recv_buf = v;
            else h->ws_send_buf = v;
            break;
        case 132: h->opt132 = v; break;
        default: break;
        }
        tt_set_last_error(0);
        return TRUE;
    }
    case WS_INVAL_PARAM:
        switch (opt) {
        case 38: {
            if (buf && len < sizeof(PROXY_INFO)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }   /* (Win11 26100) */
            PROXY_INFO pi{};
            if (!buf || !tt_peek_copy(&pi, buf, sizeof pi)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
            }
            if (h->kind != K_SESSION && h->kind != K_REQUEST) {
                tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return FALSE;
            }
            std::string px, bp;
            if (!safe_wstr_u8(pi.lpszProxy, px) || !safe_wstr_u8(pi.lpszProxyBypass, bp)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
            }
            for (char &c : bp) if (c == ';' || c == ' ') c = ',';
            whandle *dst = (h->kind == K_REQUEST) ? h.get() : session_of(h.get());
            if (dst) {
                pthread_mutex_lock(&dst->mu);
                if (h->kind == K_REQUEST) dst->has_proxy_override = true;
                dst->access = pi.dwAccessType;
                dst->auto_proxy = (pi.dwAccessType == 0 || pi.dwAccessType == 4);
                dst->proxy.swap(px);
                dst->bypass.swap(bp);
                pthread_mutex_unlock(&dst->mu);
            }
        } break;
        case 41: {
            std::string ag;
            if (!buf || !len || !safe_opt_wstr(buf, len, ag)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
            }
            if (whandle *s = session_of(h.get())) {
                pthread_mutex_lock(&s->mu); s->agent.swap(ag); pthread_mutex_unlock(&s->mu);
            }
        } break;
        case 63:
            if (!readable4 || len != sizeof(DWORD)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (h->kind != K_REQUEST) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return FALSE; }
            h->disabled |= v;
            break;
        case 79:
            if (!readable4 || len != sizeof(DWORD)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (h->kind != K_REQUEST && h->kind != K_SESSION) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return FALSE; }
            if (h->kind == K_SESSION || v > 1u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* q1440.revoke.*.WinHTTP.option_79_* */
            if (v) h->revocation = true;
            break;
        case 100:
            if (!readable4 || len != sizeof(DWORD)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            h->reject_userpwd = v;
            break;
        case 99: { /* WINHTTP_OPTION_UNLOAD_NOTIFY_EVENT */
            if (h->kind != K_SESSION) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return FALSE; }
            HANDLE ev = nullptr;
            if (!buf || len != sizeof(HANDLE) || !tt_peek_copy(&ev, buf, sizeof ev)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
            }
            HANDLE dup = nullptr;
            if (ev) {
                if (!tt_duplicate_handle_internal((HANDLE)(LONG_PTR)-1, ev, (HANDLE)(LONG_PTR)-1, &dup, 0, FALSE, 2 /* DUPLICATE_SAME_ACCESS */)) {
                    tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
                }
            }
            pthread_mutex_lock(&h->mu);
            HANDLE old = h->unload_event;
            h->unload_event = dup;
            pthread_mutex_unlock(&h->mu);
            if (old) {
                static void *s_close_h;
                auto close_h = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_close_h, "kernel32", "CloseHandle");
                if (close_h) close_h(old);
            }
        } break;
        case 118:
            if (!readable4 || len != sizeof(DWORD) || (v & ~3u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            h->decompress = v;
            break;
        case 133: /* WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL */
            if (!readable4 || len != sizeof(DWORD)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (h->kind != K_SESSION && h->kind != K_REQUEST) {
                tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return FALSE;
            }
            pthread_mutex_lock(&h->mu);
            h->http_protocols = v;
            h->has_http_protocols = true;
            pthread_mutex_unlock(&h->mu);
            break;
        default:
            if (!buf || !len || !tt_mem_readable(buf, len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            TT_TRACE("WinHttpSetOption(%p, %u, %u bytes): ignored\n", hh, opt, len);
            break;
        }
        tt_set_last_error(0);
        return TRUE;
    }
    tt_set_last_error(ERROR_WINHTTP_INVALID_OPTION);
    return FALSE;
}
static WINAPI void *tt_WinHttpSetStatusCallback(void *hh, void *cb, DWORD flags, DWORD_PTR reserved)
{
    if (reserved) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (void *)(LONG_PTR)-1; }
    if (!hh) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return (void *)(LONG_PTR)-1; }
    if (cb && !tt_code_callable(cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (void *)(LONG_PTR)-1; }
    href h = get(hh);
    if (!h) return (void *)(LONG_PTR)-1;   /* WINHTTP_INVALID_STATUS_CALLBACK */
    pthread_mutex_lock(&h->mu);
    void *old = (void *)h->cb;
    h->cb = (status_cb)cb; h->mask = flags;
    pthread_mutex_unlock(&h->mu);
    return old;
}
static void ws_close_handle(whandle *h);   /* below */
static WINAPI BOOL tt_WinHttpCloseHandle(void *hh)
{
    tt_undo_left();
    whandle *h = detach(hh);
    if (!h) return FALSE;
    if (__builtin_expect(tt_debug != 0, 0) && h->req) {
        pthread_mutex_lock(&h->req->mu);
        bool busy = h->req->started && !h->req->done;
        pthread_mutex_unlock(&h->req->mu);
        if (busy) TT_TRACE("WinHttpCloseHandle(%p): cancels %s %s in flight\n", hh, h->verb.c_str(), h->url.c_str());
    }
    if (h->req) tt_http_cancel(h->req);
    if (h->ws) { ws_close_handle(h); tt_set_last_error(ERROR_SUCCESS); return TRUE; }
    pthread_mutex_lock(&h->mu);
    h->closing_worker = true;
    tt_http_worker *w = h->worker;
    h->worker = nullptr;
    pthread_mutex_unlock(&h->mu);
    auto release = [h, w] {
        tt::CallRefs r;
        r.hold(h, [](void *p) { unref(static_cast<whandle *>(p)); });
        if (w) r.hold(w, [](void *p) { delete static_cast<tt_http_worker *>(p); });
        void *self = h->self;
        if (!__atomic_load_n(&h->left, __ATOMIC_ACQUIRE)) notify(h, 0x800 /* HANDLE_CLOSING */, &self, sizeof self);   /* the handle's last callback */
    };
    if (w) w->finish(release); else release();
    tt_set_last_error(ERROR_SUCCESS);
    return TRUE;
}

/* ---- WebSockets ---- */
#define ERROR_INVALID_OPERATION 4317
#define ERROR_INVALID_USER_BUFFER 1784
#define ERROR_WINHTTP_CONNECTION_ERROR ERROR_WINHTTP(30)
#define ERROR_WINHTTP_INVALID_SERVER_RESPONSE ERROR_WINHTTP(152)
#define ERROR_WINHTTP_OPERATION_CANCELLED ERROR_WINHTTP(17)
enum ws_type { WS_BINARY_MESSAGE = 0, WS_BINARY_FRAGMENT = 1, WS_UTF8_MESSAGE = 2, WS_UTF8_FRAGMENT = 3, WS_CLOSE = 4 };
enum { WS_OP_CONT = 0, WS_OP_TEXT = 1, WS_OP_BINARY = 2, WS_OP_CLOSE = 8, WS_OP_PING = 9, WS_OP_PONG = 10 };
enum { WS_OPEN, WS_SHUTDOWN, WS_CLOSED };   /* WinHttpWebSocketShutdown sent our close; WinHttpWebSocketClose called */
struct ws_status { DWORD bytes; DWORD type; };                               /* WINHTTP_WEB_SOCKET_STATUS */
struct ws_async_result { async_result r; DWORD op; };                        /* WINHTTP_WEB_SOCKET_ASYNC_RESULT: SEND 0, RECEIVE 1, CLOSE 2, SHUTDOWN 3 */
namespace {
struct wsock {
    tt_ws_conn *conn = nullptr;
    pthread_mutex_t worker_mu = PTHREAD_MUTEX_INITIALIZER;
    tt_http_worker *rworker = nullptr, *sworker = nullptr;
    std::atomic<int> close_n{ 0 };
    ~wsock() { delete rworker; delete sworker; tt_ws_free(conn); pthread_mutex_destroy(&worker_mu); }
};
tt_http_worker *ws_sworker(wsock *w)
{
    pthread_mutex_lock(&w->worker_mu);
    if (!w->sworker) {
        constexpr size_t hw_probe = sizeof(tt_http_worker) + (sizeof(std::function<void()>) > 512u ? sizeof(std::function<void()>) : 512u) + 32u * sizeof(void *);
        w->sworker = tt::try_alloc_probe(hw_probe) ? new (std::nothrow) tt_http_worker : nullptr;
    }
    tt_http_worker *r = w->sworker;
    pthread_mutex_unlock(&w->worker_mu);
    return r;
}
tt_http_worker *ws_rworker(wsock *w)
{
    pthread_mutex_lock(&w->worker_mu);
    if (!w->rworker) {
        constexpr size_t hw_probe = sizeof(tt_http_worker) + (sizeof(std::function<void()>) > 512u ? sizeof(std::function<void()>) : 512u) + 32u * sizeof(void *);
        w->rworker = tt::try_alloc_probe(hw_probe) ? new (std::nothrow) tt_http_worker : nullptr;
    }
    tt_http_worker *r = w->rworker;
    pthread_mutex_unlock(&w->worker_mu);
    return r;
}
}
/* a call on a socket handle: CloseHandle waits until the calls inside have left before it frees */
/* (The count is in the handle, which is never freed, and taken before closed and ws are read: bug: it
 * was in the wsock, read from h->ws first, so a close in between freed it under the call.) */
struct ws_use {
    whandle *h; wsock *w = nullptr; bool ok = false, oom = false;
    explicit ws_use(whandle *hh) : h(hh)
    {
        tt::SysvScopedLock l(h->mu);
        bool alive = !__atomic_load_n(&h->closed, __ATOMIC_SEQ_CST) && (w = __atomic_load_n(&h->ws, __ATOMIC_ACQUIRE));
        if (alive) {
            if (!tt::try_vec_grow(h->ws_busy.tids, h->ws_busy.tids.size() + 1u)) { oom = true; return; }
            h->ws_busy.enter();
            ok = true;
        }
    }
    ~ws_use()
    {
        if (ok) {
            tt::SysvScopedLock l(h->mu);
            h->ws_busy.leave(tt_current()->tid);
            if (h->ws_busy.idle()) pthread_cond_broadcast(&h->ws_cv);
        }
    }
};
static href get_socket(void *hh, DWORD *err)
{
    whandle *w = nullptr;
    {
        tt::SysvScopedRdLock l(hmap_mu);
        if (hmap) {
            auto it = hmap->find((uintptr_t)hh);
            if (it != hmap->end() && !__atomic_load_n(&it->second->closed, __ATOMIC_ACQUIRE)) {
                w = it->second;
                if (w->kind == K_SOCKET) ref(w);
                else { *err = ERROR_WINHTTP_INCORRECT_HANDLE_TYPE; return {}; }
            }
        }
    }
    if (!w) { *err = 6 /* ERROR_INVALID_HANDLE */; return {}; }
    return href(w);
}
static void ws_error(whandle *h, DWORD op, DWORD err)
{
    ws_async_result r{ { 0, err }, op };
    notify(h, 0x200000 /* REQUEST_ERROR */, &r, sizeof r);
}
static WINAPI void *tt_WinHttpWebSocketCompleteUpgrade(void *r, DWORD_PTR ctx)
{
    href h = get(r, K_REQUEST);
    if (!h) return nullptr;
    /* Win11 26100: upgrade request without a 101 response -> ERROR_INVALID_OPERATION (4317); plain/already-upgraded -> 12019 */
    if (!h->ws_upgrade) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); return nullptr; }
    if (!h->req || !tt_http_is_started(h->req) || !response_received(h.get()) || tt_http_status(h->req) != 101) {
        tt_set_last_error(4317 /* ERROR_INVALID_OPERATION */); return nullptr;
    }
    tt_ws_conn *c = tt_ws_take(h->req);
    if (!c) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); return nullptr; }
    wsock *ws = new (std::nothrow) wsock;
    if (!ws) { tt_ws_free(c); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    href sh = create(K_SOCKET, h.get());
    if (!sh) { tt_ws_free(c); delete ws; return nullptr; }
    unref(sh->parent); sh->parent = nullptr;   /* the request may be closed first */
    if (ctx) sh->ctx = ctx;
    sh->ws = ws;
    sh->ws->conn = c;
    void *ret = publish(sh.get());
    if (!ret) { sh->ws = nullptr; delete ws; return nullptr; }
    notify(h.get(), 0x400 /* HANDLE_CREATED */, &ret, sizeof ret);
    return ret;
}
extern bool tt_process_is_shutting_down(void);
struct WsAsyncUndo {
    tt_ws_conn *conn = nullptr;
    whandle *hp = nullptr;
    char *f = nullptr;
    int prev_frag = 0;
    bool is_recv = false;
    bool is_worker = false;
    bool pending = true;
    WsAsyncUndo *next = nullptr;
};
static constexpr unsigned WS_ASYNC_UNDO_POOL_CAP = 64;
static WsAsyncUndo *g_ws_async_undo_pool[WS_ASYNC_UNDO_POOL_CAP];
static int32_t g_ws_async_undo_pool_n = 0;
static uint32_t g_ws_async_undo_pool_hint = 0;

static WsAsyncUndo *ws_async_undo_try_pop()
{
    if (__atomic_load_n(&g_ws_async_undo_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_ws_async_undo_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < WS_ASYNC_UNDO_POOL_CAP; i++) {
        unsigned idx = (start + i) & (WS_ASYNC_UNDO_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_ws_async_undo_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (WsAsyncUndo *u = __atomic_exchange_n(&g_ws_async_undo_pool[idx], (WsAsyncUndo *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_ws_async_undo_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_ws_async_undo_pool_hint, idx, __ATOMIC_RELAXED);
            return u;
        }
    }
    return nullptr;
}

static bool ws_async_undo_try_push(WsAsyncUndo *u)
{
    if (!u || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_ws_async_undo_pool_n, __ATOMIC_RELAXED) >= (int32_t)WS_ASYNC_UNDO_POOL_CAP) return false;
    *u = { nullptr, nullptr, nullptr, 0, false, false, false, nullptr };
    unsigned start = __atomic_load_n(&g_ws_async_undo_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < WS_ASYNC_UNDO_POOL_CAP; i++) {
        unsigned idx = (start + i) & (WS_ASYNC_UNDO_POOL_CAP - 1u);
        if (__atomic_load_n(&g_ws_async_undo_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        WsAsyncUndo *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_ws_async_undo_pool[idx], &exp, u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_ws_async_undo_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_ws_async_undo_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}
static pthread_mutex_t g_wh_ws_retire_mu = PTHREAD_MUTEX_INITIALIZER;
static WsAsyncUndo *g_wh_ws_retired = nullptr;
static std::atomic<uint32_t> g_wh_ws_has_retired{ 0 };
static void wh_drain_retired_ws(void);
TT_RETIRE_DRAIN_HOOK(g_wh_ws_retire_hook, wh_drain_retired_ws)
static void wh_repush_ws(void *arg)
{
    auto *list = static_cast<WsAsyncUndo *>(arg);
    if (!list) return;
    WsAsyncUndo *tail = list;
    while (tail->next) tail = tail->next;
    tt::PlainLock lk(g_wh_ws_retire_mu);
    tail->next = g_wh_ws_retired;
    g_wh_ws_retired = list;
    g_wh_ws_has_retired.store(1u, std::memory_order_release);
    tt_retire_drain_mark(&g_wh_ws_retire_hook);
}
static void wh_drain_retired_ws(void)
{
    if (!g_wh_ws_has_retired.load(std::memory_order_acquire)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_wh_ws_retire_hook);
        return;
    }
    tt::UnwindUndo repush_u(nullptr, wh_repush_ws, /*at_end=*/true);
    WsAsyncUndo *list = nullptr;
    {
        tt::SysvScopedLock lk(g_wh_ws_retire_mu);
        list = g_wh_ws_retired;
        g_wh_ws_retired = nullptr;
        g_wh_ws_has_retired.store(0u, std::memory_order_release);
        repush_u.held(list);
    }
    while (list) {
        WsAsyncUndo *cur = list;
        if (cur->f) {
            char *f = nullptr;
            { tt::NoStop ns; f = cur->f; cur->f = nullptr; }
            free(f);
        }
        if (cur->hp) {
            whandle *hp = nullptr;
            { tt::NoStop ns; hp = cur->hp; cur->hp = nullptr; }
            unref(hp);
        }
        bool pushed = false;
        {
            tt::NoStop ns;
            list = cur->next;
            cur->next = nullptr;
            repush_u.held(list);
            pushed = ws_async_undo_try_push(cur);
        }
        if (!pushed) delete cur;
    }
    repush_u.end();
}
static void ws_async_undo_at_end(void *arg)
{
    auto *un = static_cast<WsAsyncUndo *>(arg);
    if (!un) return;
    if (un->pending && un->conn) {
        un->pending = false;
        if (un->is_recv) tt_ws_recv_end(un->conn);
        else if (un->is_worker) tt_ws_send_async_done(un->conn);
        else if (un->f) tt_ws_send_async_abort_plain(un->conn, un->prev_frag);
    }
    tt::PlainLock lk(g_wh_ws_retire_mu);
    un->next = g_wh_ws_retired;
    g_wh_ws_retired = un;
    g_wh_ws_has_retired.store(1u, std::memory_order_release);
    tt_retire_drain_mark(&g_wh_ws_retire_hook);
}
static void ws_recv_end_undo(void *arg)
{
    if (arg) tt_ws_recv_end(static_cast<tt_ws_conn *>(arg));
}
static WINAPI DWORD tt_WinHttpWebSocketSend(void *s, DWORD type, void *buf, DWORD len)
{
    if (len && !buf) return ERROR_INVALID_PARAMETER;
    DWORD err; href h = get_socket(s, &err);
    if (!h) return err;
    if (len && !tt_mem_readable(buf, len)) return ERROR_INVALID_PARAMETER;
    ws_use use(h.get());
    if (!use.ok) return use.oom ? ERROR_NOT_ENOUGH_MEMORY : 6 /* ERROR_INVALID_HANDLE */;
    wsock *w = use.w;
    if (!h->async) return tt_ws_send_sync(w->conn, type, buf, len);
    tt::UnwindUndo send_u(nullptr, ws_async_undo_at_end, /*at_end=*/true);
    WsAsyncUndo *un = nullptr;
    {
        tt::NoStop ns;
        un = ws_async_undo_try_pop();
        if (!un) un = new (std::nothrow) WsAsyncUndo();
        if (un) {
            *un = { w->conn, nullptr, nullptr, 0, false, false, true, nullptr };
            send_u.held(un);
        }
    }
    if (!un) return ERROR_NOT_ENOUGH_MEMORY;
    size_t flen = 0;
    if (DWORD e = tt_ws_send_async_begin(w->conn, type, buf, len, &un->f, &flen, &un->prev_frag, &send_u, un)) {
        bool pushed = false;
        {
            tt::NoStop ns;
            send_u.end();
            pushed = ws_async_undo_try_push(un);
        }
        if (!pushed) delete un;
        return e;
    }
    whandle *hp = nullptr;
    {
        tt::NoStop ns;
        hp = ref(h.get());
        un->hp = hp;
    }
    char *f = un->f;
    int prev_frag = un->prev_frag;
    tt_http_worker *sw = ws_sworker(w);
    if (!sw || !sw->post([hp, w, f, flen, len, type, un] {
        un->f = nullptr;
        un->is_worker = true;
        tt::UnwindUndo lu(un, ws_async_undo_at_end, /*at_end=*/true);
        DWORD e = tt_ws_send_built(w->conn, f, flen);
        {
            tt::NoStop ns;
            tt_ws_send_async_done(w->conn);
            un->pending = false;
        }
        if (!__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) {
            if (e) ws_error(hp, 0 /* SEND */, e);
            else { ws_status st{ len, type }; notify(hp, 0x100000 /* WRITE_COMPLETE */, &st, sizeof st); }
        }
        bool pushed = false;
        {
            tt::NoStop ns;
            lu.end();
            un->hp = nullptr;
            pushed = ws_async_undo_try_push(un);
        }
        unref(hp);
        if (!pushed) delete un;
    }, &send_u)) {
        bool pushed = false;
        {
            tt::NoStop ns;
            tt_ws_send_async_abort(w->conn, f, prev_frag);
            un->pending = false;
            un->f = nullptr;
            un->hp = nullptr;
            send_u.end();
            pushed = ws_async_undo_try_push(un);
        }
        unref(hp);
        if (!pushed) delete un;
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    return 0;
}
static WINAPI DWORD tt_WinHttpWebSocketReceive(void *s, void *buf, DWORD len, DWORD *got, DWORD *type)
{
    DWORD err; href h = get_socket(s, &err);
    if (!h) return err;
    if (!buf || !len) return ERROR_INVALID_PARAMETER;
    if (!h->async) {
        if (!got || !type || !tt_mem_writable(got, sizeof *got) || !tt_mem_writable(type, sizeof *type))
            return ERROR_INVALID_PARAMETER;
        if (!tt_vm_buf_writable(buf, len)) return ERROR_INVALID_PARAMETER;
        DWORD g = 0, t = 0, e = 0;
        {
            ws_use use(h.get());
            if (!use.ok) return use.oom ? ERROR_NOT_ENOUGH_MEMORY : 6 /* ERROR_INVALID_HANDLE */;
            wsock *w = use.w;
            tt::UnwindUndo rx_u(nullptr, ws_recv_end_undo, /*at_end=*/true);
            {
                tt::NoStop ns;
                if (DWORD be = tt_ws_recv_try_begin(w->conn)) return be;
                rx_u.held(w->conn);
            }
            e = tt_ws_recv_frame(w->conn, buf, len, &g, &t, true);
            {
                tt::NoStop ns;
                tt_ws_recv_end(w->conn);
                rx_u.end();
            }
            if (e == ERROR_WINHTTP_CONNECTION_ERROR && __atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) e = ERROR_WINHTTP_OPERATION_CANCELLED;
        }
        if (!e && (!tt_mem_writable(got, sizeof *got) || !tt_mem_writable(type, sizeof *type) ||
                   !tt_poke(got, g) || !tt_poke(type, t)))
            return ERROR_INVALID_PARAMETER;
        return e;
    }
    if (!tt_vm_buf_writable(buf, len)) return ERROR_INVALID_PARAMETER;
    ws_use use(h.get());
    if (!use.ok) return use.oom ? ERROR_NOT_ENOUGH_MEMORY : 6 /* ERROR_INVALID_HANDLE */;
    wsock *w = use.w;
    tt::UnwindUndo rx_u(nullptr, ws_async_undo_at_end, /*at_end=*/true);
    WsAsyncUndo *un = nullptr;
    whandle *hp = nullptr;
    {
        tt::NoStop ns;
        if (DWORD be = tt_ws_recv_try_begin(w->conn)) return be;
        un = ws_async_undo_try_pop();
        if (!un) un = new (std::nothrow) WsAsyncUndo();
        if (!un) { tt_ws_recv_end(w->conn); return ERROR_NOT_ENOUGH_MEMORY; }
        hp = ref(h.get());
        *un = { w->conn, hp, nullptr, 0, true, false, true, nullptr };
        rx_u.held(un);
    }
    tt_http_worker *rw = ws_rworker(w);
    if (!rw || !rw->post([hp, w, buf, len, un] {
        un->is_worker = true;
        tt::UnwindUndo lu(un, ws_async_undo_at_end, /*at_end=*/true);
        DWORD g = 0, t = 0, e = tt_ws_recv_frame(w->conn, buf, len, &g, &t, true);
        {
            tt::NoStop ns;
            tt_ws_recv_end(w->conn);
            un->pending = false;
        }
        if (!__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) {
            if (e) ws_error(hp, 1 /* RECEIVE */, e);
            else { ws_status st{ g, t }; notify(hp, 0x80000 /* READ_COMPLETE */, &st, sizeof st); }
        }
        bool pushed = false;
        {
            tt::NoStop ns;
            lu.end();
            un->hp = nullptr;
            pushed = ws_async_undo_try_push(un);
        }
        unref(hp);
        if (!pushed) delete un;
    }, &rx_u)) {
        bool pushed = false;
        {
            tt::NoStop ns;
            tt_ws_recv_end(w->conn);
            un->pending = false;
            un->hp = nullptr;
            rx_u.end();
            pushed = ws_async_undo_try_push(un);
        }
        unref(hp);
        if (!pushed) delete un;
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    return 0;
}
static WINAPI DWORD tt_WinHttpWebSocketShutdown(void *s, USHORT status, void *reason, DWORD len)
{
    DWORD err; href h = get_socket(s, &err);
    if (!h) return err;
    if ((len && !reason) || len > 123) return ERROR_INVALID_PARAMETER;
    std::string r;
    if (len) {
        if (!tt::try_str_reset_resize(r, len)) return ERROR_NOT_ENOUGH_MEMORY;
        if (!tt_peek_copy(r.data(), reason, len)) return ERROR_INVALID_PARAMETER;
    }
    ws_use use(h.get());
    if (!use.ok) return use.oom ? ERROR_NOT_ENOUGH_MEMORY : 6 /* ERROR_INVALID_HANDLE */;
    wsock *w = use.w;
    if (DWORD se = tt_ws_shutdown_try_begin(w->conn)) return se;
    if (!h->async) return tt_ws_send_close(w->conn, status, r.data(), (DWORD)r.size());
    whandle *hp = ref(h.get());
    tt_http_worker *sw = ws_sworker(w);
    if (!sw || !sw->post([hp, w, status, r] {
        DWORD e = tt_ws_send_close(w->conn, status, r.data(), (DWORD)r.size());
        if (!__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) {
            if (e) ws_error(hp, 3 /* SHUTDOWN */, e);
            else notify(hp, 0x04000000 /* SHUTDOWN_COMPLETE */, nullptr, 0);
        }
        unref(hp);
    })) {
        tt_ws_shutdown_undo(w->conn);
        unref(hp);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    return 0;
}
static WINAPI DWORD tt_WinHttpWebSocketClose(void *s, USHORT status, void *reason, DWORD len)
{
    DWORD err; href h = get_socket(s, &err);
    if (!h) return err;
    if ((len && !reason) || len > 123) return ERROR_INVALID_PARAMETER;
    std::string r;
    if (len) {
        if (!tt::try_str_reset_resize(r, len)) return ERROR_NOT_ENOUGH_MEMORY;
        if (!tt_peek_copy(r.data(), reason, len)) return ERROR_INVALID_PARAMETER;
    }
    ws_use use(h.get());
    if (!use.ok) return use.oom ? ERROR_NOT_ENOUGH_MEMORY : 6 /* ERROR_INVALID_HANDLE */;
    wsock *w = use.w;
    if (!h->async) return tt_ws_close_sync(w->conn, status, r.data(), (DWORD)r.size());
    int prev = tt_ws_close_exchange(w->conn);
    if (prev == WS_CLOSED) return ERROR_INVALID_OPERATION;
    /* our close goes out now (a pending receive must not hold it back: the peer answers it, which
       ends that receive); the wait for the peer's close queues behind the receive */
    DWORD sent = prev == WS_OPEN ? tt_ws_send_close(w->conn, status, r.data(), (DWORD)r.size()) : 0;
    whandle *hp = ref(h.get());
    tt_http_worker *rw = ws_rworker(w);
    if (!rw || !rw->post([hp, w, sent] {
        DWORD e = sent ? sent : tt_ws_close_wait(w->conn);
        if (!__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) {
            if (e) ws_error(hp, 2 /* CLOSE */, e);
            else notify(hp, 0x02000000 /* CLOSE_COMPLETE */, nullptr, 0);
        }
        unref(hp);
    })) {
        unref(hp);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    return 0;
}
static WINAPI DWORD tt_WinHttpWebSocketQueryCloseStatus(void *s, USHORT *status, void *reason, DWORD len, DWORD *got)
{
    DWORD err; href h = get_socket(s, &err);
    if (!h) return err;
    if (!status || (len && !reason) || !got) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(status, sizeof *status) || !tt_mem_writable(got, sizeof *got) ||
        (len && !tt_mem_writable(reason, 1)))
        return ERROR_INVALID_PARAMETER;
    USHORT st = 0;
    std::string r;
    {
        ws_use use(h.get());
        if (!use.ok) return use.oom ? ERROR_NOT_ENOUGH_MEMORY : 6 /* ERROR_INVALID_HANDLE */;
        if (DWORD ce = tt_ws_query_close(use.w->conn, &st, r)) return ce;
    }
    if (!tt_mem_writable(status, sizeof *status) || !tt_mem_writable(got, sizeof *got) ||
        (r.size() <= len && !r.empty() && !tt_mem_writable(reason, r.size())))
        return ERROR_INVALID_PARAMETER;
    if (!tt_poke_copy(status, &st, sizeof st) || !tt_poke(got, (DWORD)r.size()))
        return ERROR_INVALID_PARAMETER;
    if (r.size() > len) return ERROR_INSUFFICIENT_BUFFER;
    if (!r.empty() && !tt_poke_copy(reason, r.data(), r.size()))
        return ERROR_INVALID_PARAMETER;
    return 0;
}

static void ws_close_handle(whandle *h)   /* blocked receives/sends end; after both workers' queued jobs the handle goes */
{
        wsock *w = h->ws;
        tt_ws_cancel(w->conn);
        /* closed is set: no call enters any more; those inside see the cancel and leave. Only then are
           the workers counted (bug: a call still inside could make one and post a job that ran after
           the free). */
        bool abandoned = false;
        {
            tt::SysvScopedLock l(h->mu);
            for (;;) {
                h->ws_busy.drop_ended([](pid_t) {});   /* (bug: a thread ended in a send or receive was waited for, for good) */
                if (h->ws_busy.idle()) break;
                if (tt_process_only_exiter() || tt_process_is_terminating()) {
                    abandoned = true;
                    break;
                }
                tt_cond_wait_look(&h->ws_cv, &h->mu);
            }
        }
        if (abandoned) {
            void *self = h->self;
            notify(h, 0x800 /* HANDLE_CLOSING */, &self, sizeof self);
            return;
        }
        w->close_n.store(1 + (w->rworker ? 1 : 0) + (w->sworker ? 1 : 0), std::memory_order_relaxed);
        auto drop = [h, w] {
            if (--w->close_n) return;
            tt::CallRefs r;
            r.hold(h, [](void *p) {
                auto *hp = static_cast<whandle *>(p);
                __atomic_store_n(&hp->ws, nullptr, __ATOMIC_RELEASE);
                unref(hp);
            });
            r.hold(w, [](void *p) { delete static_cast<wsock *>(p); });
            void *self = h->self;
            notify(h, 0x800 /* HANDLE_CLOSING */, &self, sizeof self);
        };
        if (w->rworker) w->rworker->finish(drop);
        if (w->sworker) w->sworker->finish(drop);
        drop();
}

/* ---- PAC auto-proxy evaluation ---- */
static bool pac_unescape_str(const std::string &s, size_t &i, std::string &out)
{
    if (i >= s.size() || (s[i] != '\'' && s[i] != '"')) return false;
    char q = s[i++];
    out.clear();
    while (i < s.size() && s[i] != q) {
        if (s[i] == '\\' && i + 1 < s.size()) { i++; out.push_back(s[i++]); }
        else out.push_back(s[i++]);
    }
    if (i >= s.size() || s[i] != q) return false;
    i++;
    return true;
}
static bool eval_pac_script(std::string_view script, std::string v_url, std::string v_host, std::string &out)
{
    auto tb_to_str = [](const tt::TryBuf &tb, std::string &dst) -> bool {
        if (tb.size() > (size_t)INT_MAX) return false;
        return try_buf_to_str(tb, dst);
    };
    size_t fn = script.find("FindProxyForURL");
    if (fn == std::string::npos) return false;
    size_t open = script.find('{', fn);
    if (open == std::string::npos) return false;
    int depth = 0;
    size_t close = std::string::npos;
    for (size_t i = open; i < script.size(); i++) {
        char c = script[i];
        if (c == '\'' || c == '"') {
            char q = c; i++;
            while (i < script.size() && script[i] != q) { if (script[i] == '\\' && i + 1 < script.size()) i++; i++; }
            continue;
        }
        if (c == '{') depth++;
        else if (c == '}' && --depth == 0) { close = i; break; }
    }
    if (close == std::string::npos) return false;
    std::string_view body = script.substr(open + 1, close - open - 1);
    auto trim = [](std::string s) {
        size_t a = 0, b = s.size();
        while (a < b && (unsigned char)s[a] <= ' ') a++;
        while (b > a && (unsigned char)s[b - 1] <= ' ') b--;
        return s.substr(a, b - a);
    };
    size_t pos = 0;
    while (pos < body.size()) {
        std::string raw_st;
        size_t end = pos;
        while (end < body.size() && body[end] != ';') {
            char c = body[end];
            if (c == '\'' || c == '"') {
                size_t start = end;
                char q = c; end++;
                while (end < body.size() && body[end] != q) { if (body[end] == '\\' && end + 1 < body.size()) end++; end++; }
                if (end < body.size()) end++;
                raw_st.append(body.data() + start, end - start);
                continue;
            }
            if (c == '/' && end + 1 < body.size() && body[end + 1] == '/') {
                end += 2;
                while (end < body.size() && body[end] != '\n') end++;
                raw_st.push_back(' ');
                continue;
            }
            if (c == '/' && end + 1 < body.size() && body[end + 1] == '*') {
                end += 2;
                while (end + 1 < body.size() && !(body[end] == '*' && body[end + 1] == '/')) end++;
                end = (end + 1 < body.size()) ? end + 2 : body.size();
                raw_st.push_back(' ');
                continue;
            }
            if (c == '/') {
                size_t start = end;
                end++;
                bool in_class = false;
                while (end < body.size() && (in_class || body[end] != '/')) {
                    if (body[end] == '\\' && end + 1 < body.size()) end += 2;
                    else {
                        if (body[end] == '[') in_class = true;
                        else if (body[end] == ']') in_class = false;
                        end++;
                    }
                }
                if (end < body.size()) end++;
                raw_st.append(body.data() + start, end - start);
                continue;
            }
            raw_st.push_back(c);
            end++;
        }
        std::string st = trim(raw_st);
        pos = end < body.size() ? end + 1 : body.size();
        if (st.empty()) continue;

        /* Handle "<var> = <var>.replace(/.../<flags>, '<rep>')" */
        size_t rep_pos = st.find(".replace(");
        if (rep_pos != std::string::npos) {
            size_t eq = st.find('=');
            if (eq != std::string::npos && eq < rep_pos) {
                std::string lhs = trim(st.substr(0, eq));
                std::string rhs = trim(st.substr(eq + 1, rep_pos - eq - 1));
                std::string *target = lhs == "url" ? &v_url : lhs == "host" ? &v_host : nullptr;
                const std::string *src = rhs == "url" ? &v_url : rhs == "host" ? &v_host : nullptr;
                size_t p = rep_pos + 9;
                while (p < st.size() && (unsigned char)st[p] <= ' ') p++;
                if (target && src && p < st.size() && st[p] == '/') {
                    p++;
                    std::string pat;
                    bool in_class = false;
                    while (p < st.size() && (in_class || st[p] != '/')) {
                        if (st[p] == '\\' && p + 1 < st.size()) { p++; pat.push_back(st[p++]); }
                        else {
                            if (st[p] == '[') in_class = true;
                            else if (st[p] == ']') in_class = false;
                            pat.push_back(st[p++]);
                        }
                    }
                    if (p < st.size() && st[p] == '/') {
                        p++;
                        bool global = false;
                        while (p < st.size() && isalpha((unsigned char)st[p])) {
                            if (st[p] == 'g') global = true;
                            p++;
                        }
                        while (p < st.size() && (st[p] == ',' || (unsigned char)st[p] <= ' ')) p++;
                        std::string repl;
                        if (pac_unescape_str(st, p, repl)) {
                            const std::string &cur = *src;
                            auto alloc_exact = [](uint64_t len, std::string &dst) -> bool {
                                if (len > (uint64_t)INT_MAX) return false;
                                if (!len) { dst.clear(); return true; }
                                size_t need = 0;
                                if (!tt::checked_add((size_t)len, (size_t)1, &need) || !tt::try_alloc_probe(need)) return false;
                                std::string((size_t)len, '\0').swap(dst);
                                return true;
                            };
                            std::string next;
                            if (pat.size() >= 2 && pat.front() == '[' && pat.back() == ']') {
                                std::string cls = pat.substr(1, pat.size() - 2);
                                uint64_t out_len = 0;
                                bool done = false;
                                for (char ch : cur) {
                                    if (!done && cls.find(ch) != std::string::npos) {
                                        out_len += repl.size();
                                        if (!global) done = true;
                                    } else {
                                        out_len += 1;
                                    }
                                    if (out_len > (uint64_t)INT_MAX) return false;
                                }
                                if (!alloc_exact(out_len, next)) return false;
                                char *wp = next.data();
                                done = false;
                                for (char ch : cur) {
                                    if (!done && cls.find(ch) != std::string::npos) {
                                        if (!repl.empty()) { memcpy(wp, repl.data(), repl.size()); wp += repl.size(); }
                                        if (!global) done = true;
                                    } else {
                                        *wp++ = ch;
                                    }
                                }
                            } else if (!pat.empty()) {
                                uint64_t out_len = 0;
                                if (global && pat.size() == 1) {
                                    char pc = pat[0];
                                    uint64_t cnt = 0;
                                    for (char ch : cur) cnt += (ch == pc);
                                    if (repl.size() && cnt > ((uint64_t)INT_MAX - (cur.size() - cnt)) / repl.size())
                                        return false;
                                    out_len = (cur.size() - cnt) + cnt * repl.size();
                                    if (!alloc_exact(out_len, next)) return false;
                                    char *wp = next.data();
                                    const char *rp = repl.data();
                                    size_t rsz = repl.size();
                                    for (char ch : cur) {
                                        if (ch == pc) { if (rsz) { memcpy(wp, rp, rsz); wp += rsz; } }
                                        else *wp++ = ch;
                                    }
                                } else {
                                    size_t k = 0;
                                    while (k < cur.size()) {
                                        size_t hit = cur.find(pat, k);
                                        if (hit == std::string::npos) { out_len += cur.size() - k; break; }
                                        out_len += (hit - k) + repl.size();
                                        if (out_len > (uint64_t)INT_MAX) return false;
                                        k = hit + pat.size();
                                        if (!global) { out_len += cur.size() - k; break; }
                                    }
                                    if (!alloc_exact(out_len, next)) return false;
                                    char *wp = next.data();
                                    k = 0;
                                    while (k < cur.size()) {
                                        size_t hit = cur.find(pat, k);
                                        if (hit == std::string::npos) {
                                            memcpy(wp, cur.data() + k, cur.size() - k);
                                            break;
                                        }
                                        if (hit > k) { memcpy(wp, cur.data() + k, hit - k); wp += hit - k; }
                                        if (!repl.empty()) { memcpy(wp, repl.data(), repl.size()); wp += repl.size(); }
                                        k = hit + pat.size();
                                        if (!global) {
                                            memcpy(wp, cur.data() + k, cur.size() - k);
                                            break;
                                        }
                                    }
                                }
                            } else {
                                if (!alloc_exact(cur.size(), next)) return false;
                                if (!cur.empty()) memcpy(next.data(), cur.data(), cur.size());
                            }
                            target->swap(next);
                        }
                    }
                }
            }
            continue;
        }

        if (st.size() >= 6 && st.compare(0, 6, "return") == 0 && (st.size() == 6 || (unsigned char)st[6] <= ' ')) {
            std::string expr = trim(st.substr(6));
            tt::TryBuf acc;
            size_t i = 0;
            bool ok = true;
            while (i < expr.size()) {
                while (i < expr.size() && ((unsigned char)expr[i] <= ' ' || expr[i] == '+')) i++;
                if (i >= expr.size()) break;
                if (expr[i] == '\'' || expr[i] == '"') {
                    std::string lit;
                    if (!pac_unescape_str(expr, i, lit)) { ok = false; break; }
                    if (!acc.append(lit.data(), lit.size())) return false;
                } else {
                    size_t j = i;
                    while (j < expr.size() && (isalnum((unsigned char)expr[j]) || expr[j] == '_')) j++;
                    std::string id = expr.substr(i, j - i);
                    i = j;
                    if (id == "url") { if (!acc.append(v_url.data(), v_url.size())) return false; }
                    else if (id == "host") { if (!acc.append(v_host.data(), v_host.size())) return false; }
                    else { ok = false; break; }
                }
            }
            if (ok) return tb_to_str(acc, out);
        }
    }
    return false;
}

static bool read_guest_wstr_u8(const WCHAR *w, std::string &out)
{
    return w && safe_wstr_u8(w, out);
}

static bool fetch_pac_url(const std::string &u, tt::TryBuf &body_out)
{
    tt_url_parts p;
    if (!tt_url_split(u.c_str(), u.size(), p) || !p.authority || p.host[1] == p.host[0]) return false;
    std::string scheme = u.substr(p.scheme[0], p.scheme[1] - p.scheme[0]);
    for (char &c : scheme) c = (char)tolower((unsigned char)c);
    if (scheme != "http" && scheme != "https") return false;
    bool secure = scheme == "https";
    std::string host = u.substr(p.host[0], p.host[1] - p.host[0]);
    WORD port = secure ? 443 : 80;
    if (p.port[1] > p.port[0]) {
        unsigned v = 0;
        for (size_t i = p.port[0]; i < p.port[1]; i++) {
            if (u[i] < '0' || u[i] > '9') return false;
            v = v * 10u + (unsigned)(u[i] - '0');
            if (v > 65535u) return false;
        }
        port = (WORD)v;
    }
    std::string obj = u.substr(p.path[0], p.extra[1] > p.path[0] ? p.extra[1] - p.path[0] : 0);
    if (obj.empty()) obj = "/";

    tt::U16 wagent("WinHttp-Autoproxy-Service/5.1");
    if (!wagent.c_str()) return false;
    void *ses = tt_WinHttpOpen(wagent.c_str(), 1 /* NO_PROXY */, nullptr, nullptr, 0);
    if (!ses) return false;
    tt_WinHttpSetTimeouts(ses, 2000, 2000, 2000, 2000);
    tt::U16 whost(host.c_str()), wobj(obj.c_str());
    if (!whost.c_str() || !wobj.c_str()) { tt_WinHttpCloseHandle(ses); return false; }
    void *con = tt_WinHttpConnect(ses, whost.c_str(), port, 0);
    if (!con) { tt_WinHttpCloseHandle(ses); return false; }
    static const WCHAR kGet[] = { 'G', 'E', 'T', 0 };
    void *req = tt_WinHttpOpenRequest(con, kGet, wobj.c_str(), nullptr, nullptr, nullptr, secure ? 0x00800000u : 0u);
    if (!req) { tt_WinHttpCloseHandle(con); tt_WinHttpCloseHandle(ses); return false; }
    bool ok = tt_WinHttpSendRequest(req, nullptr, 0, nullptr, 0, 0, 0) &&
              tt_WinHttpReceiveResponse(req, nullptr);
    if (ok) {
        DWORD status = 0, slen = sizeof status;
        if (tt_WinHttpQueryHeaders(req, 0x20000013u /* STATUS_CODE | NUMBER */, nullptr, &status, &slen, nullptr))
            ok = (status >= 200 && status < 300);
    }
    tt::TryBuf tmp;
    if (ok) {
        char chunk[2048];
        for (;;) {
            DWORD got = 0;
            if (!tt_WinHttpReadData(req, chunk, sizeof chunk, &got)) { ok = false; break; }
            if (got == 0) break;
            if (!tmp.append(chunk, got)) { ok = false; break; }
        }
    }
    if (ok) body_out.swap(tmp);
    tt_WinHttpCloseHandle(req);
    tt_WinHttpCloseHandle(con);
    tt_WinHttpCloseHandle(ses);
    return ok;
}

static bool parse_pac_directive(const std::string &pac_res, bool &is_direct, std::string &proxy_out)
{
    size_t semi = pac_res.find(';');
    std::string dir = semi == std::string::npos ? pac_res : pac_res.substr(0, semi);
    size_t a = 0, b = dir.size();
    while (a < b && (unsigned char)dir[a] <= ' ') a++;
    while (b > a && (unsigned char)dir[b - 1] <= ' ') b--;
    dir = dir.substr(a, b - a);

    std::string up = dir;
    for (char &c : up) c = (char)toupper((unsigned char)c);
    if (up == "DIRECT" || (up.size() > 6 && up.compare(0, 6, "DIRECT") == 0 && (unsigned char)up[6] <= ' ')) {
        is_direct = true;
        proxy_out.clear();
        return true;
    }
    size_t kw = 0;
    bool is_https = false;
    if (up.size() > 6 && up.compare(0, 5, "PROXY") == 0 && (unsigned char)up[5] <= ' ') kw = 5;
    else if (up.size() > 5 && up.compare(0, 4, "HTTP") == 0 && (unsigned char)up[4] <= ' ') kw = 4;
    else if (up.size() > 6 && up.compare(0, 5, "HTTPS") == 0 && (unsigned char)up[5] <= ' ') { kw = 5; is_https = true; }
    if (kw) {
        size_t k = kw;
        while (k < dir.size() && (unsigned char)dir[k] <= ' ') k++;
        std::string px = dir.substr(k);
        if (!px.empty()) {
            is_direct = false;
            proxy_out = (is_https && px.find("://") == std::string::npos) ? ("https://" + px) : std::move(px);
            return true;
        }
    }
    return false;
}

static bool detect_wpad_dns_a(std::string &url_out, tt::TryBuf *body_out)
{
    const char *th = getenv("TITANIA_TEST_HOOKS");
    if (th && *th && strcmp(th, "0")) {
        char wp_buf[32] = {};
        const char *wp = getenv("TITANIA_TEST_WPAD_PORT");
        if (!wp || !*wp) {
            typedef DWORD (WINAPI *geva_t)(const char *, char *, DWORD);
            auto geva = (geva_t)TT_BUILTIN_CACHED("kernel32", "GetEnvironmentVariableA");
            DWORD saved_err = tt_get_last_error();
            DWORD n = geva ? geva("TITANIA_TEST_WPAD_PORT", wp_buf, sizeof wp_buf) : 0;
            tt_set_last_error(saved_err);
            if (n > 0 && n < sizeof wp_buf) wp = wp_buf;
        }
        if (wp && *wp) {
            char *endp = nullptr;
            unsigned long port = 0;
            { tt::KeepErrno ke; port = strtoul(wp, &endp, 10); }
            if (endp != wp && *endp == '\0' && port > 0 && port <= 65535) {
                bool resolved = false;
                {
                    tt::KeepErrno ke;
                    struct addrinfo hints{}, *res = nullptr;
                    hints.ai_family = AF_INET;
                    hints.ai_socktype = SOCK_STREAM;
                    if (getaddrinfo("127.0.0.1", nullptr, &hints, &res) == 0 && res) {
                        freeaddrinfo(res);
                        resolved = true;
                    }
                }
                if (resolved) {
                    std::string cand_url = "http://127.0.0.1:" + std::to_string(port) + "/wpad.dat";
                    tt::TryBuf body;
                    if (fetch_pac_url(cand_url, body)) {
                        url_out = std::move(cand_url);
                        if (body_out) body_out->swap(body);
                        return true;
                    }
                }
            }
            return false;
        }
    }

    std::vector<std::string> cands;
    auto add_cand = [&](const std::string &h) {
        for (const auto &e : cands) if (!tt_ascii_strcasecmp(e.c_str(), h.c_str())) return;
        cands.push_back(h);
    };
    auto add_domain_walk = [&](std::string d) {
        while (!d.empty() && d.back() == '.') d.pop_back();
        while (!d.empty()) {
            size_t dot = d.find('.');
            if (dot == std::string::npos) break;   /* stop before single-label TLD */
            add_cand("wpad." + d);
            d.erase(0, dot + 1);
        }
    };
    {
        tt::KeepErrno ke;
        if (FILE *f = fopen("/etc/resolv.conf", "re")) {
            std::string line;
            while (tt_getline_str(f, line)) {
                const char *p = line.c_str();
                while (*p == ' ' || *p == '\t') p++;
                if (!strncmp(p, "search", 6) && (p[6] == ' ' || p[6] == '\t')) p += 6;
                else if (!strncmp(p, "domain", 6) && (p[6] == ' ' || p[6] == '\t')) p += 6;
                else continue;
                while (*p && *p != '#' && *p != ';' && *p != '\n' && *p != '\r') {
                    while (*p == ' ' || *p == '\t') p++;
                    const char *s = p;
                    while (*p && *p != ' ' && *p != '\t' && *p != '#' && *p != ';' && *p != '\n' && *p != '\r') p++;
                    if (p > s) add_domain_walk(std::string(s, (size_t)(p - s)));
                }
            }
            fclose(f);
        }
        char hn[256] = {};
        if (gethostname(hn, sizeof hn - 1) == 0) {
            if (const char *dot = strchr(hn, '.')) add_domain_walk(std::string(dot + 1));
        }
    }
    add_cand("wpad");

    for (const auto &host : cands) {
        bool resolved = false;
        {
            tt::KeepErrno ke;
            struct addrinfo hints{}, *res = nullptr;
            hints.ai_family = AF_INET;
            hints.ai_socktype = SOCK_STREAM;
            if (getaddrinfo(host.c_str(), "80", &hints, &res) == 0 && res) {
                freeaddrinfo(res);
                resolved = true;
            }
        }
        if (resolved) {
            std::string cand_url = "http://" + host + "/wpad.dat";
            tt::TryBuf body;
            if (fetch_pac_url(cand_url, body)) {
                url_out = std::move(cand_url);
                if (body_out) body_out->swap(body);
                return true;
            }
        }
    }
    return false;
}

DWORD tt_http_set_client_cert_ctx(tt_http_req *r, const void *buf, DWORD len)
{
    if (!r) return ERROR_WINHTTP_INCORRECT_HANDLE_STATE;
    if (!buf) {
        if (len != 0) return ERROR_INVALID_PARAMETER;
        tt_http_set_client_cert(r, nullptr, 0, nullptr, 0);
        return 0;
    }
    cr::CERT_CONTEXT cc{};
    if (len != sizeof(cr::CERT_CONTEXT) || !tt_peek_copy(&cc, buf, sizeof cc))
        return ERROR_INVALID_PARAMETER;
    if (!cc.pbCertEncoded || !cc.cbCertEncoded ||
        (sizeof(long) < 8 && cc.cbCertEncoded > (DWORD)LONG_MAX) ||
        !tt_mem_readable(cc.pbCertEncoded, cc.cbCertEncoded))
        return ERROR_INVALID_PARAMETER;

    std::string cert_der;
    if (!tt::try_str_reset_resize(cert_der, cc.cbCertEncoded)) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_peek_copy(cert_der.data(), cc.pbCertEncoded, cc.cbCertEncoded)) return ERROR_INVALID_PARAMETER;

    typedef BOOL (WINAPI *acpk_t)(const void *, DWORD, void *, ULONG_PTR *, DWORD *, BOOL *);
    typedef BOOL (WINAPI *crc_t)(ULONG_PTR, DWORD);
    typedef LONG (WINAPI *nfo_t)(ULONG_PTR);
    auto acpk = (acpk_t)TT_BUILTIN_CACHED("crypt32", "CryptAcquireCertificatePrivateKey");
    auto crc = (crc_t)TT_BUILTIN_CACHED("advapi32", "CryptReleaseContext");
    auto nfo = (nfo_t)TT_BUILTIN_CACHED("ncrypt", "NCryptFreeObject");
    if (!acpk) return ERROR_INVALID_PARAMETER;

    ULONG_PTR hkey = 0;
    DWORD key_spec = 0;
    BOOL free_key = FALSE;
    DWORD saved_err = tt_get_last_error();
    BOOL ok = acpk(buf, 0x00010000u /* CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG */, nullptr, &hkey, &key_spec, &free_key);
    EVP_PKEY *pk = nullptr;
    if (ok) {
        pk = (key_spec == 0xFFFFFFFFu /* CERT_NCRYPT_KEY_SPEC */)
            ? cr::ncrypt_key_pkey(hkey)
            : cr::capi_prov_key(hkey, key_spec ? key_spec : 1u);
        if (!pk && key_spec != 0xFFFFFFFFu && key_spec != 2u)
            pk = cr::capi_prov_key(hkey, 2u);
        if (free_key && hkey) {
            if (key_spec == 0xFFFFFFFFu) { if (nfo) nfo(hkey); }
            else { if (crc) crc(hkey, 0); }
        }
    }
    tt_set_last_error(saved_err);
    if (!pk) return ERROR_INVALID_PARAMETER;

    int klen = i2d_PrivateKey(pk, nullptr);
    std::string key_der;
    tt_wipe_on_exit wipe_k{ key_der };
    if (klen <= 0 || !tt::try_str_reset_resize(key_der, (size_t)klen)) {
        EVP_PKEY_free(pk);
        return klen <= 0 ? ERROR_INVALID_PARAMETER : ERROR_NOT_ENOUGH_MEMORY;
    }
    unsigned char *kp = (unsigned char *)key_der.data();
    int wrote = i2d_PrivateKey(pk, &kp);
    EVP_PKEY_free(pk);
    if (wrote != klen) return ERROR_INVALID_PARAMETER;

    std::vector<std::string> chain_ders;
    {
        const unsigned char *cp = (const unsigned char *)cert_der.data();
        if (X509 *leaf_x = d2i_X509(nullptr, &cp, (long)cert_der.size())) {
            chain_ders = tt_cert_store_intermediates_der(buf, leaf_x);
            X509_free(leaf_x);
        }
    }

    if (!tt_http_set_client_cert(r, (const uint8_t *)cert_der.data(), cert_der.size(),
                                 (const uint8_t *)key_der.data(), key_der.size(), &chain_ders))
        return ERROR_NOT_ENOUGH_MEMORY;
    return 0;
}

bool tt_winhttp_eval_pac_url(const std::string &pac_url, const std::string &target_url, bool &is_direct, std::string &proxy_out)
{
    tt_url_parts p;
    if (!tt_url_split(target_url.c_str(), target_url.size(), p) || !p.authority || p.host[1] == p.host[0])
        return false;
    tt::TryBuf pac_body;
    if (!fetch_pac_url(pac_url, pac_body)) return false;
    std::string norm_url = target_url;
    for (size_t i = p.scheme[0]; i < p.scheme[1]; i++)
        norm_url[i] = (char)tolower((unsigned char)norm_url[i]);
    std::string host = target_url.substr(p.host[0], p.host[1] - p.host[0]);
    std::string pac_res;
    std::string_view pac_sv = pac_body.size() ? std::string_view(pac_body.data(), pac_body.size()) : std::string_view();
    if (!eval_pac_script(pac_sv, norm_url, host, pac_res)) return false;
    return parse_pac_directive(pac_res, is_direct, proxy_out);
}

static WINAPI BOOL tt_WinHttpGetProxyForUrl(void *h, const WCHAR *url, void *opts, void *info)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    std::string u;
    AUTOPROXY_OPTIONS ov{};
    if (!read_guest_wstr_u8(url, u) || u.empty() || !opts || !info ||
        !tt_peek_copy(&ov, opts, sizeof ov) ||
        !tt_mem_writable(info, sizeof(PROXY_INFO))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto *pi = (PROXY_INFO *)info;
    constexpr DWORD F_AUTODETECT   = 0x00000001u;
    constexpr DWORD F_CONFIG_URL   = 0x00000002u;
    constexpr DWORD F_HOST_KEEP    = 0x00000004u;   /* WINHTTP_AUTOPROXY_HOST_KEEPCASE */
    constexpr DWORD F_HOST_LOWER   = 0x00000008u;   /* WINHTTP_AUTOPROXY_HOST_LOWERCASE */
    constexpr DWORD F_ALLOW_STATIC = 0x00000200u;

    if (!(ov.dwFlags & (F_AUTODETECT | F_CONFIG_URL))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((ov.dwFlags & F_AUTODETECT) && !ov.dwAutoDetectFlags) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string pac_u;
    if ((ov.dwFlags & F_CONFIG_URL) && (!read_guest_wstr_u8(ov.lpszAutoConfigUrl, pac_u) || pac_u.empty())) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!get(h, K_SESSION)) return FALSE;

    tt_url_parts p;
    if (!tt_url_split(u.c_str(), u.size(), p)) {
        tt_set_last_error(12006 /* ERROR_WINHTTP_UNRECOGNIZED_SCHEME */);
        return FALSE;
    }
    std::string scheme = u.substr(p.scheme[0], p.scheme[1] - p.scheme[0]);
    for (char &c : scheme) c = (char)tolower((unsigned char)c);
    if (scheme != "http" && scheme != "https" && scheme != "ftp") {
        tt_set_last_error(0x8000FFFFu /* E_UNEXPECTED */);
        return FALSE;
    }
    if (!p.authority || p.host[1] == p.host[0]) {
        tt_set_last_error(12005 /* ERROR_WINHTTP_INVALID_URL */);
        return FALSE;
    }

    tt::TryBuf pac_body;
    bool have_body = false;
    bool use_pac = (ov.dwFlags & F_CONFIG_URL) != 0;
    if (!use_pac && (ov.dwFlags & F_AUTODETECT) && (ov.dwAutoDetectFlags & 2u /* WINHTTP_AUTO_DETECT_TYPE_DNS_A */)) {
        use_pac = detect_wpad_dns_a(pac_u, &pac_body);
        have_body = use_pac;
    }

    if (use_pac) {
        if (!have_body && !fetch_pac_url(pac_u, pac_body)) {
            tt_set_last_error(12167 /* ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT */);
            return FALSE;
        }
        bool lower_host = (ov.dwFlags & F_HOST_LOWER) && !(ov.dwFlags & F_HOST_KEEP);
        std::string norm_url = u;
        for (size_t i = p.scheme[0]; i < p.scheme[1]; i++)
            norm_url[i] = (char)tolower((unsigned char)norm_url[i]);
        std::string host = u.substr(p.host[0], p.host[1] - p.host[0]);
        if (lower_host) {
            for (char &c : host) c = (char)tolower((unsigned char)c);
            for (size_t i = p.host[0]; i < p.host[1]; i++)
                norm_url[i] = (char)tolower((unsigned char)norm_url[i]);
        }
        std::string pac_res;
        std::string_view pac_sv = pac_body.size() ? std::string_view(pac_body.data(), pac_body.size()) : std::string_view();
        if (!eval_pac_script(pac_sv, norm_url, host, pac_res)) {
            tt_set_last_error(12166 /* ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT */);
            return FALSE;
        }
        bool is_direct = false;
        std::string px;
        if (!parse_pac_directive(pac_res, is_direct, px)) {
            tt_set_last_error(12166 /* ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT */);
            return FALSE;
        }
        PROXY_INFO out{};
        if (is_direct) {
            out.dwAccessType = 1 /* WINHTTP_ACCESS_TYPE_NO_PROXY */;
        } else {
            WCHAR *pxw = wdup(px);
            if (!pxw) {
                tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
                return FALSE;
            }
            out.dwAccessType = 3 /* WINHTTP_ACCESS_TYPE_NAMED_PROXY */;
            out.lpszProxy = pxw;
        }
        if (!tt_poke_copy(pi, &out, sizeof out)) {
            wh_local_free(out.lpszProxy);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        tt_set_last_error(0);
        return TRUE;
    }

    if (ov.dwFlags & F_ALLOW_STATIC) {
        BOOL ok = tt_WinHttpGetDefaultProxyConfiguration(pi);
        if (ok) tt_set_last_error(0);
        return ok;
    }

    tt_set_last_error(ERROR_WINHTTP_AUTODETECTION_FAILED);
    return FALSE;
}

/* ---- URL and time helpers ---- */
static bool winhttp_escape_u16(const std::u16string &in, std::u16string &out);
static WINAPI BOOL tt_WinHttpCrackUrl(const WCHAR *url, DWORD n, DWORD flags, tt_url_components<WCHAR> *uc)
{
    tt_url_components<WCHAR> ucv{};
    if (!url || !uc || !tt_peek_copy(&ucv, uc, sizeof ucv) || !tt_mem_writable(uc, sizeof *uc) || ucv.dwStructSize != sizeof ucv) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t ulen = 0;
    if (n == 0 ? !tt_peek_len(url, &ulen) : !tt_safe_wcsnlen(url, n, &ulen)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((ucv.lpszScheme && !ucv.dwSchemeLength) ||
        (ucv.lpszHostName && !ucv.dwHostNameLength) ||
        (ucv.lpszUserName && !ucv.dwUserNameLength) ||
        (ucv.lpszPassword && !ucv.dwPasswordLength) ||
        (ucv.lpszUrlPath && !ucv.dwUrlPathLength) ||
        (ucv.lpszExtraInfo && !ucv.dwExtraInfoLength)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((flags & 0x80000000u /* ICU_ESCAPE */) && !ucv.lpszUrlPath && ucv.dwUrlPathLength) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);   /* ICU_ESCAPE needs a caller buffer to write the escaped path to */
        return FALSE;
    }
    WCHAR *in_path = ucv.lpszUrlPath;
    DWORD in_path_cap = in_path ? ucv.dwUrlPathLength : 0;
    WCHAR *in_extra = ucv.lpszExtraInfo;
    DWORD in_extra_cap = in_extra ? ucv.dwExtraInfoLength : 0;
    bool want_extra = in_extra || ucv.dwExtraInfoLength;
    const DWORD kEsc = 0x80000000u; /* ICU_ESCAPE */
    DWORD crack_flags = (flags & kEsc) ? (flags & ~kEsc) : flags;
    DWORD e = tt_crack_url(url, n, crack_flags, &ucv, true);
    if (e) {
        if ((flags & kEsc) && e == ERROR_INSUFFICIENT_BUFFER && (in_path || in_extra)) {
            tt_url_components<WCHAR> pu = {};
            pu.dwStructSize = sizeof pu;
            if (in_path) pu.dwUrlPathLength = 1;
            if (want_extra) pu.dwExtraInfoLength = 1;
            if (tt_crack_url(url, n, 0, &pu, true) == 0) {
                auto esc_need = [&](WCHAR *buf, DWORD cap, const WCHAR *src, DWORD slen, DWORD &out_len) {
                    if (!buf || !src) return;
                    std::u16string s, esc;
                    size_t sb = 0;
                    if (!tt::checked_mul((size_t)slen, sizeof(WCHAR), &sb) || !tt::try_str_reset_resize(s, slen)) return;
                    if (sb && !tt_peek_copy(s.data(), src, sb)) return;
                    if (winhttp_escape_u16(s, esc) && cap < esc.size() + 1) {
                        WCHAR z = 0;
                        if (cap > 0) (void)tt_poke_copy(buf, &z, sizeof z);
                        out_len = (DWORD)esc.size() + 1;
                    }
                };
                esc_need(in_path, in_path_cap, pu.lpszUrlPath, pu.dwUrlPathLength, ucv.dwUrlPathLength);
                esc_need(in_extra, in_extra_cap, pu.lpszExtraInfo, pu.dwExtraInfoLength, ucv.dwExtraInfoLength);
            }
        }
        if (e == ERROR_INSUFFICIENT_BUFFER) (void)tt_poke_copy(uc, &ucv, sizeof ucv);
        tt_set_last_error(e);
        return FALSE;
    }
    WCHAR qch = 0;
    if (!in_path && !in_extra && ucv.dwUrlPathLength == 0 &&
        ucv.lpszExtraInfo && ucv.dwExtraInfoLength == 1 && tt_peek_u16(ucv.lpszExtraInfo, &qch) && qch == (WCHAR)'?') {
        ucv.lpszExtraInfo++;
        ucv.dwExtraInfoLength = 0;
        if (ucv.lpszUrlPath && ucv.lpszUrlPath == ucv.lpszExtraInfo - 1) ucv.lpszUrlPath++;
    }
    if (flags & kEsc) {
        auto re_escape = [](WCHAR *buf, DWORD cap, DWORD &len) -> bool {
            if (!buf || !len) return true;
            std::u16string src, esc;
            size_t sb = 0;
            if (!tt::checked_mul((size_t)len, sizeof(WCHAR), &sb) || !tt::try_str_reset_resize(src, len)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false;
            }
            if (!tt_peek_copy(src.data(), buf, sb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
            if (!winhttp_escape_u16(src, esc)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
            if (cap < esc.size() + 1) {
                WCHAR z = 0;
                if (cap > 0) (void)tt_poke_copy(buf, &z, sizeof z);
                len = (DWORD)esc.size() + 1;
                tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
                return false;
            }
            if (!tt::try_str_reserve(esc, esc.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
            esc.push_back(0);
            if (!tt_poke_copy(buf, esc.data(), esc.size() * sizeof(WCHAR))) {
                tt_set_last_error(ERROR_INVALID_PARAMETER); return false;
            }
            len = (DWORD)(esc.size() - 1u);
            return true;
        };
        if (!re_escape(in_path, in_path_cap, ucv.dwUrlPathLength)) {
            (void)tt_poke_copy(uc, &ucv, sizeof ucv);
            return FALSE;
        }
        if (!re_escape(in_extra, in_extra_cap, ucv.dwExtraInfoLength)) {
            (void)tt_poke_copy(uc, &ucv, sizeof ucv);
            return FALSE;
        }
    }
    if (!tt_poke_copy(uc, &ucv, sizeof ucv)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}
static bool winhttp_escape_u16(const std::u16string &in, std::u16string &out)
{
    for (char16_t ch : in) if (ch > 0x7Fu) { out.clear(); return false; }
    out = tt_pct_encode_pred(in, [](char16_t ch) {
        return ch <= 0x20u || ch >= 0x7Fu ||
               ch == '"' || ch == '#' || ch == '%' || ch == '<' || ch == '>' ||
               ch == '[' || ch == '\\' || ch == ']' || ch == '^' || ch == '`' ||
               ch == '{' || ch == '|' || ch == '}' || ch == '~';
    });
    return true;
}
static WINAPI BOOL tt_WinHttpCreateUrl(tt_url_components<WCHAR> *uc, DWORD flags, WCHAR *out, DWORD *len)
{
    if (!uc || !len || !tt_mem_readable(uc, sizeof *uc) || !tt_mem_writable(len, sizeof *len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    tt_url_components<WCHAR> ucv{};
    DWORD cap = 0;
    if (!tt_peek_copy(&ucv, uc, sizeof ucv) || !tt_peek_copy(&cap, len, sizeof cap) || ucv.dwStructSize != sizeof ucv) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (!out && cap > 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!ucv.lpszUserName && ucv.lpszPassword) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto comp_u16 = [](const WCHAR *s, DWORD n, tt::TryBuf &r, bool *oom) -> bool {
        tt::TryBuf tb;
        if (!s) { r.swap(tb); return true; }
        size_t k = 0;
        if (n) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes) || !tt_mem_readable(s, bytes)) return false;
            if (!tt_safe_wcsnlen(s, n, &k)) return false;
        } else {
            if (!tt_peek_len(s, &k)) return false;
        }
        if (k) {
            constexpr size_t HEAP_CHUNK = 65536;
            WCHAR *heap = (WCHAR *)malloc(HEAP_CHUNK * sizeof(WCHAR));
            WCHAR stk[1024];
            WCHAR *tmp = heap ? heap : stk;
            size_t chunk = heap ? HEAP_CHUNK : 1024;
            size_t off = 0;
            while (off < k) {
                size_t take = (k - off) < chunk ? (k - off) : chunk;
                if (!tt_peek_copy(tmp, s + off, take * sizeof(WCHAR))) { free(heap); return false; }
                if (!tb.append(tmp, take * sizeof(WCHAR))) { free(heap); *oom = true; return false; }
                off += take;
            }
            free(heap);
        }
        r.swap(tb);
        return true;
    };
    auto cnt = [](const tt::TryBuf &b) -> size_t { return b.size() / sizeof(WCHAR); };
    auto ptr = [](const tt::TryBuf &b) -> const WCHAR * { return (const WCHAR *)b.data(); };
    auto put_w = [](tt::TryBuf &dst, WCHAR ch) -> bool { return dst.append(&ch, sizeof(WCHAR)); };
    auto put_ascii = [](tt::TryBuf &dst, const char *s, size_t n) -> bool {
        for (size_t i = 0; i < n; i++) { WCHAR ch = (unsigned char)s[i]; if (!dst.append(&ch, sizeof(WCHAR))) return false; }
        return true;
    };
    bool oom = false;
    tt::TryBuf scheme, user, pass, host, path, extra;
    if (!comp_u16(ucv.lpszScheme, ucv.dwSchemeLength, scheme, &oom) ||
        !comp_u16(ucv.lpszHostName, ucv.dwHostNameLength, host, &oom) ||
        !comp_u16(ucv.lpszUrlPath, ucv.dwUrlPathLength, path, &oom) ||
        !comp_u16(ucv.lpszExtraInfo, ucv.dwExtraInfoLength, extra, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE;
    }
    bool explicit_scheme = cnt(scheme) != 0;
    if (!explicit_scheme) {
        const char *ds = ucv.nScheme == 2 ? "https" : ucv.nScheme == 3 ? "ftp" : "http";
        if (!put_ascii(scheme, ds, strlen(ds))) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    std::string scheme_lo;
    if (cnt(scheme) <= 16) {
        const WCHAR *sp = ptr(scheme);
        for (size_t i = 0; i < cnt(scheme); i++)
            scheme_lo.push_back(sp[i] < 128u ? (char)tolower((unsigned char)sp[i]) : '\xFF');
    }
    tt::TryBuf u;
    if (!u.append(scheme.data(), scheme.size()) || !put_ascii(u, "://", 3)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
    }
    /* Win11 26100: ICU_REJECT_USERPWD drops the user and password of an http(s) URL instead of failing */
    bool drop_userpwd = (flags & 0x4000u /* ICU_REJECT_USERPWD */) && (scheme_lo == "http" || scheme_lo == "https");
    if (ucv.lpszUserName && !drop_userpwd) {
        if (!comp_u16(ucv.lpszUserName, ucv.dwUserNameLength, user, &oom) ||
            (ucv.lpszPassword && !comp_u16(ucv.lpszPassword, ucv.dwPasswordLength, pass, &oom))) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE;
        }
        if (!u.append(user.data(), user.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (ucv.lpszPassword && (!put_w(u, u':') || !u.append(pass.data(), pass.size()))) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
        }
        if (!put_w(u, u'@')) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    bool v6 = false;
    if (cnt(host) && ptr(host)[0] != u'[') {
        const WCHAR *hp = ptr(host);
        for (size_t i = 0; i < cnt(host); i++) if (hp[i] == u':') { v6 = true; break; }
    }
    if (v6) {
        if (!put_w(u, u'[') || !u.append(host.data(), host.size()) || !put_w(u, u']')) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
        }
    } else if (!u.append(host.data(), host.size())) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
    }   /* Win11 26100: an IPv6 literal gets its brackets back */
    int def = scheme_lo == "https" ? 443 : scheme_lo == "http" ? 80 : 0;   /* ftp's 21 is written out (Win11 26100) */
    /* Win11 26100: "h:0" without a scheme string (except nScheme FTP) or with nScheme HTTP/HTTPS; no host, no port */
    bool emit_port = cnt(host) != 0 && ((ucv.nPort && ucv.nPort != def) ||
                                        (ucv.nPort == 0 && ((!explicit_scheme && ucv.nScheme != 3) || ucv.nScheme == 1 || ucv.nScheme == 2)));
    if (emit_port) {
        std::string ps = std::to_string(ucv.nPort);
        if (!put_w(u, u':') || !put_ascii(u, ps.data(), ps.size())) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
        }
    }
    auto esc_part = [&](const tt::TryBuf &in, tt::TryBuf &dst, bool *esc_oom) -> bool {
        *esc_oom = false;
        const WCHAR *p = ptr(in);
        size_t pn = cnt(in);
        for (size_t i = 0; i < pn; i++) if (p[i] > 0x7Fu) return false;
        static constexpr char hex[] = "0123456789ABCDEF";
        for (size_t i = 0; i < pn; i++) {
            WCHAR ch = p[i];
            bool enc = ch <= 0x20u || ch >= 0x7Fu ||
                       ch == '"' || ch == '#' || ch == '%' || ch == '<' || ch == '>' ||
                       ch == '[' || ch == '\\' || ch == ']' || ch == '^' || ch == '`' ||
                       ch == '{' || ch == '|' || ch == '}' || ch == '~';
            if (enc) {
                WCHAR seq[3] = { u'%', (WCHAR)hex[(ch >> 4) & 0xFu], (WCHAR)hex[ch & 0xFu] };
                if (!dst.append(seq, sizeof seq)) { *esc_oom = true; return false; }
            } else if (!dst.append(&ch, sizeof(WCHAR))) {
                *esc_oom = true; return false;
            }
        }
        return true;
    };
    if (flags & 0x80000000u /* ICU_ESCAPE */) {
        tt::TryBuf ep, ee;
        bool eoom = false;
        if (!esc_part(path, ep, &eoom) || !esc_part(extra, ee, &eoom)) {
            tt_set_last_error(eoom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        path.swap(ep);
        extra.swap(ee);
    }
    /* Win11 26100: after a user or host, a given path ("" too) starts with '/'; no path, no slash */
    if (cnt(u) > cnt(scheme) + 3 && ucv.lpszUrlPath && (!cnt(path) || ptr(path)[0] != u'/')) {
        if (!put_w(u, u'/')) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    if (!u.append(path.data(), path.size()) || !u.append(extra.data(), extra.size())) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
    }
    size_t wl = cnt(u);
    if (wl >= UINT32_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!out || cap < wl + 1) {
        if (!tt_poke(len, (DWORD)(wl + 1))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE;
    }
    size_t out_bytes = 0;
    if (!tt::checked_mul(wl + 1, sizeof(WCHAR), &out_bytes) ||
        !tt_mem_writable(out, out_bytes) || !tt_mem_writable(len, sizeof *len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (!put_w(u, 0)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt_poke_copy(out, u.data(), out_bytes) || !tt_poke(len, (DWORD)wl)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_WinHttpTimeFromSystemTime(const tt_systemtime *st, WCHAR *out)
{
    tt_systemtime stv{};
    if (!st || !out || !tt_peek_copy(&stv, st, sizeof stv) || !tt_mem_writable(out, 62) ||
        stv.wYear < 1601 || stv.wMonth < 1 || stv.wMonth > 12 || stv.wDay < 1 || stv.wDay > 31 ||
        stv.wHour > 23 || stv.wMinute > 59 || stv.wSecond > 59 || stv.wDayOfWeek > 6) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    char b[64]; tt_http_format_date(&stv, b);
    WCHAR wout[31] = {};
    size_t i = 0; for (; b[i] && i < 30; i++) wout[i] = (WCHAR)b[i];
    wout[i] = 0;
    if (!tt_poke_copy(out, wout, (i + 1) * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);   /* WinHTTP reports ERROR_SUCCESS on success */
    return TRUE;
}
static WINAPI BOOL tt_WinHttpTimeToSystemTime(const WCHAR *s, tt_systemtime *st)
{
    std::string a;
    if (!s || !st || !tt_mem_writable(st, sizeof *st) || !safe_wstr_u8(s, a)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_systemtime stv{};
    if (a.empty()) {
        tt_http_parse_time_api("", &stv);
        stv.wMilliseconds = 0;
    } else if (!tt_http_parse_date(a.c_str(), &stv)) {
        if (!tt_http_lone_word(a.c_str())) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt_http_parse_time_api("", &stv);   /* Win11 26100: a lone word ("garbage") is the current time */
        stv.wMilliseconds = 0;
    }
    if (!tt_poke_copy(st, &stv, sizeof stv)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

/* ------------------------------------------------------------------ Win10/11 WinHTTP completion (44 exports) */

namespace {
struct WinHttpExtHeader_ { const void *name; const void *value; };
struct WinHttpConnProxyInfo_ {
    DWORD version;
    WCHAR *friendly_name;
    DWORD flags;
    DWORD sw; /* 1=CONFIG, 2=SCRIPT, 3=WPAD */
    union {
        struct {
            WCHAR *server;
            WCHAR *user;
            WCHAR *pass;
            WCHAR *excep;
            WCHAR *extra;
            WORD port;
        } config;
        struct {
            WCHAR *script;
            WCHAR *user;
            WCHAR *pass;
        } script;
    };
};
struct WinHttpConnName_ { WCHAR wszName[65]; };
struct WinHttpConnNameList_ { DWORD count; WinHttpConnName_ *names; };
struct WinHttpConnProxyElement_ { DWORD type; WinHttpConnProxyInfo_ info; };
struct WinHttpConnProxyList_ { DWORD count; WinHttpConnProxyElement_ *proxies; };
#if !TT_64
#pragma pack(push, 4)
#endif
struct alignas(TT_64 ? 8 : 4) WinHttpProxySettingsEx_ {
    uint64_t generation_id;
    uint64_t flags;
    WCHAR *pac_url;
    WCHAR *proxy;
    WCHAR *secure_proxy;
    DWORD bypass_count;
    WCHAR **bypasses;
    DWORD if_index;
    WCHAR *conn_name;
};
#if !TT_64
#pragma pack(pop)
#endif
static_assert(sizeof(WinHttpProxySettingsEx_) == (TT_64 ? 72 : 44) &&
              offsetof(WinHttpProxySettingsEx_, pac_url) == 16 &&
              offsetof(WinHttpProxySettingsEx_, bypasses) == (TT_64 ? 48 : 32) &&
              offsetof(WinHttpProxySettingsEx_, conn_name) == (TT_64 ? 64 : 40),
              "WINHTTP_PROXY_SETTINGS_EX ABI");
struct WinHttpQueryConnGroupResult_ { DWORD count; void *groups; };

struct ConnProxyStore {
    DWORD type = 0, flags = 0, sw = 1;
    WORD port = 0;
    std::string friendly, server, user, pass, excep, extra, script;
    ConnProxyStore() = default;
    ConnProxyStore(const ConnProxyStore &) = default;
    ConnProxyStore(ConnProxyStore &&o) noexcept
        : type(o.type), flags(o.flags), sw(o.sw), port(o.port),
          friendly(std::move(o.friendly)), server(std::move(o.server)), user(std::move(o.user)),
          excep(std::move(o.excep)), extra(std::move(o.extra)), script(std::move(o.script))
    {
        pass.swap(o.pass);
        tt_wipe(o.pass);
    }
    ConnProxyStore &operator=(const ConnProxyStore &o)
    {
        if (this != &o) {
            tt_wipe(pass);
            type = o.type; flags = o.flags; sw = o.sw; port = o.port;
            friendly = o.friendly; server = o.server; user = o.user; pass = o.pass;
            excep = o.excep; extra = o.extra; script = o.script;
        }
        return *this;
    }
    ConnProxyStore &operator=(ConnProxyStore &&o) noexcept
    {
        if (this != &o) {
            tt_wipe(pass);
            type = o.type; flags = o.flags; sw = o.sw; port = o.port;
            friendly = std::move(o.friendly); server = std::move(o.server); user = std::move(o.user);
            pass.swap(o.pass); tt_wipe(o.pass);
            excep = std::move(o.excep); extra = std::move(o.extra); script = std::move(o.script);
        }
        return *this;
    }
    ~ConnProxyStore() { tt_wipe(pass); }
};
struct ConnPolicyStore {
    std::vector<std::string> entries;
};
struct ProxyChangeReg {
    uint64_t id = 0;
    uint64_t flags = 0;
    void *ctx = nullptr;
    void (WINAPI *cb)(uint64_t, void *) = nullptr;
};
pthread_mutex_t g_wh_ext_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<std::string, ConnProxyStore> *g_conn_proxies;
std::unordered_map<std::string, ConnPolicyStore> *g_conn_policies;
std::unordered_map<std::string, std::pair<std::string, std::string>> *g_proxy_creds;
std::vector<ProxyChangeReg> *g_proxy_change_regs;
uint64_t g_proxy_change_next = 1;
std::atomic<int> g_proxy_per_user{ 1 };
void *g_wh_svchost_globals;

void notify_proxy_change(uint64_t flags)
{
    tt::BoxVec<ProxyChangeReg> snap;
    if (!snap.v) return;
    pthread_mutex_lock(&g_wh_ext_mu);
    if (g_proxy_change_regs && tt::try_vec_grow(*snap.v, g_proxy_change_regs->size()))
        snap.v->assign(g_proxy_change_regs->begin(), g_proxy_change_regs->end());
    pthread_mutex_unlock(&g_wh_ext_mu);
    for (const auto &r : *snap.v) if (r.cb && tt_code_callable((const void *)r.cb)) { tt::AppCall app; r.cb(flags, r.ctx); }
}
} // namespace

static WINAPI DWORD tt_WinHttpAddRequestHeadersEx(void *req, DWORD modifiers, uint64_t flags, uint64_t extra,
                                                  DWORD count, const WinHttpExtHeader_ *headers)
{
    (void)extra;
    href h = get(req, K_REQUEST);
    if (!h) return tt_get_last_error();
    if (!count) return 0;
    if (!headers || (modifiers & ~0xF1000000u)) return ERROR_INVALID_PARAMETER;
    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)count, sizeof(WinHttpExtHeader_), &bytes) || !tt_mem_readable(headers, bytes))
        return ERROR_INVALID_PARAMETER;
    bool ansi = (flags & 1u /* WINHTTP_EXTENDED_HEADER_FLAG_UNICODE == 0 */) == 0;
    tt::TryBuf combined;
    for (DWORD i = 0; i < count; i++) {
        WinHttpExtHeader_ hdr{};
        if (!tt_peek_copy(&hdr, &headers[i], sizeof hdr) || !hdr.name) return ERROR_INVALID_PARAMETER;
        if (ansi) {
            size_t nl = 0, vl = 0;
            if (!tt_peek_len((const char *)hdr.name, &nl)) return ERROR_INVALID_PARAMETER;
            if (hdr.value && !tt_peek_len((const char *)hdr.value, &vl)) return ERROR_INVALID_PARAMETER;
            tt::guest_array<char, 256> nb(nl);
            if (!nb.p) return ERROR_NOT_ENOUGH_MEMORY;
            if (nl && !tt_peek_copy(nb.p, hdr.name, nl)) return ERROR_INVALID_PARAMETER;
            if (!combined.append(nb.p, nl) || !combined.append(": ", 2)) return ERROR_NOT_ENOUGH_MEMORY;
            if (vl) {
                tt::guest_array<char, 256> vb(vl);
                if (!vb.p) return ERROR_NOT_ENOUGH_MEMORY;
                if (!tt_peek_copy(vb.p, hdr.value, vl)) return ERROR_INVALID_PARAMETER;
                if (!combined.append(vb.p, vl)) return ERROR_NOT_ENOUGH_MEMORY;
            }
            if (!combined.append("\r\n", 2)) return ERROR_NOT_ENOUGH_MEMORY;
        } else {
            tt::TryBuf n8, v8;
            bool oom = false;
            size_t nl = 0, vl = 0;
            if (!tt_peek_len((const WCHAR *)hdr.name, &nl)) return ERROR_INVALID_PARAMETER;
            if (!w_to_u8_buf((const WCHAR *)hdr.name, nl, n8, &oom))
                return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
            if (hdr.value) {
                if (!tt_peek_len((const WCHAR *)hdr.value, &vl)) return ERROR_INVALID_PARAMETER;
                if (!w_to_u8_buf((const WCHAR *)hdr.value, vl, v8, &oom))
                    return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
            }
            if (!combined.append(n8.data(), n8.size()) || !combined.append(": ", 2) ||
                !combined.append(v8.data(), v8.size()) || !combined.append("\r\n", 2))
                return ERROR_NOT_ENOUGH_MEMORY;
        }
    }
    if (!combined.size()) return 0;
    pthread_mutex_lock(&h->mu);
    int rerr = tt_http_add_headers_sv(h->headers, combined.data(), combined.size(), modifiers, true);
    pthread_mutex_unlock(&h->mu);
    if (rerr) {
        return rerr == -1 ? ERROR_NOT_ENOUGH_MEMORY
             : rerr == 2 ? ERROR_WINHTTP(155)
             : rerr == 3 ? ERROR_WINHTTP_HEADER_NOT_FOUND
             : ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_WinHttpQueryHeadersEx(void *req, DWORD level, uint64_t flags, UINT cp, DWORD *index,
                                             const void *hdr_name, void *buf, DWORD *buf_len,
                                             WinHttpExtHeader_ **out_hdrs, DWORD *out_cnt)
{
    (void)flags; (void)cp;
    href h = get(req, K_REQUEST);
    if (!h) return tt_get_last_error();
    if (!buf_len || !tt_mem_writable(buf_len, sizeof *buf_len) ||
        (out_hdrs && !tt_mem_writable(out_hdrs, sizeof *out_hdrs)) ||
        (out_cnt && !tt_mem_writable(out_cnt, sizeof *out_cnt)))
        return ERROR_INVALID_PARAMETER;
    if (out_hdrs && !tt_poke(out_hdrs, (WinHttpExtHeader_ *)nullptr)) return ERROR_INVALID_PARAMETER;
    if (out_cnt && !tt_poke(out_cnt, (DWORD)0)) return ERROR_INVALID_PARAMETER;
    const WCHAR *wname = nullptr;
    std::u16string name_u16;
    if (hdr_name) {
        void *pv = nullptr;
        if (!tt_peek_ptr(hdr_name, &pv)) return ERROR_INVALID_PARAMETER;
        const void *p = pv;
        if (p) {
            bool wire_ansi = (level & 0x01000000u /* WINHTTP_QUERY_FLAG_WIRE_ENCODING */) != 0;
            if (!wire_ansi) {
                size_t nl = 0, bytes = 0;
                if (!tt_peek_len((const WCHAR *)p, &nl)) return ERROR_INVALID_PARAMETER;
                if (!tt::checked_mul(nl, sizeof(WCHAR), &bytes) || !tt::try_str_reset_resize(name_u16, nl))
                    return ERROR_NOT_ENOUGH_MEMORY;
                if (nl && !tt_peek_copy(name_u16.data(), p, bytes)) return ERROR_INVALID_PARAMETER;
            } else {
                size_t nl = 0;
                if (!tt_peek_len((const char *)p, &nl)) return ERROR_INVALID_PARAMETER;
                if (nl > (size_t)INT_MAX) return ERROR_NOT_ENOUGH_MEMORY;
                std::string s;
                if (!tt::try_str_reset_resize(s, nl)) return ERROR_NOT_ENOUGH_MEMORY;
                if (nl && !tt_peek_copy(s.data(), p, nl)) return ERROR_INVALID_PARAMETER;
                int wn = nl ? tt_utf8_to_utf16(s.data(), (int)nl, nullptr, 0) : 0;
                if (wn < 0) return ERROR_INVALID_PARAMETER;
                if (!tt::try_str_reset_resize(name_u16, (size_t)wn)) return ERROR_NOT_ENOUGH_MEMORY;
                if (wn > 0) tt_utf8_to_utf16(s.data(), (int)nl, (WCHAR *)name_u16.data(), wn);
            }
            wname = (const WCHAR *)name_u16.c_str();
        }
    }
    return tt_WinHttpQueryHeaders(req, level, wname, buf, buf_len, index) ? 0 : tt_get_last_error();
}
static WINAPI BOOL tt_WinHttpReadDataEx(void *req, void *buf, DWORD len, DWORD *got, uint64_t flags, DWORD extra_len, void *extra)
{
    (void)extra_len; (void)extra;
    if (flags & ~1ull) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return tt_WinHttpReadData(req, buf, len, got);
}

static WINAPI __attribute__((noinline)) void *tt_WinHttpProtocolCompleteUpgrade(void *req, DWORD_PTR ctx)
{
    href h = get(req, K_REQUEST);
    if (!h) return nullptr;
    if (!response_received(h.get()) || tt_http_status(h->req) != 101) {
        tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); return nullptr;
    }
    tt_ws_conn *c = tt_ws_take(h->req);
    if (!c) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); return nullptr; }
    wsock *ws = new (std::nothrow) wsock;
    if (!ws) { tt_ws_free(c); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    href sh = create(K_SOCKET, h.get());
    if (!sh) { tt_ws_free(c); delete ws; return nullptr; }
    unref(sh->parent); sh->parent = nullptr;
    if (ctx) sh->ctx = ctx;
    sh->ws = ws;
    sh->ws->conn = c;
    void *ret = publish(sh.get());
    if (!ret) { sh->ws = nullptr; delete ws; return nullptr; }
    notify(h.get(), 0x400 /* HANDLE_CREATED */, &ret, sizeof ret);
    return ret;
}
static WINAPI DWORD tt_WinHttpProtocolSend(void *s, uint64_t flags, void *buf, DWORD len)
{
    (void)flags;
    if (len && !buf) return ERROR_INVALID_PARAMETER;
    if (len && !tt_mem_readable(buf, len)) return ERROR_INVALID_PARAMETER;
    DWORD err; href h = get_socket(s, &err);
    if (!h) return err;
    ws_use use(h.get());
    if (!use.ok || !use.w || !use.w->conn) return use.oom ? ERROR_NOT_ENOUGH_MEMORY : 6 /* ERROR_INVALID_HANDLE */;
    bool ok = false;
    if (tt_ws_send_begin(use.w->conn)) {
        ok = tt_ws_send_all(use.w->conn, buf, len);
        tt_ws_send_end(use.w->conn);
    }
    return ok ? 0 : ERROR_WINHTTP(30);
}
static WINAPI __attribute__((noinline)) DWORD tt_WinHttpProtocolReceive(void *s, uint64_t flags, void *buf, DWORD len, DWORD *got)
{
    (void)flags;
    if (!buf || !len || !tt_mem_writable(buf, len) || !got || !tt_mem_writable(got, sizeof *got)) return ERROR_INVALID_PARAMETER;
    if (!tt_poke(got, (DWORD)0)) return ERROR_INVALID_PARAMETER;
    DWORD err; href h = get_socket(s, &err);
    if (!h) return err;
    size_t want = std::min<size_t>(len, 65536);
    std::unique_ptr<BYTE, decltype(&free)> tmp((BYTE *)malloc(want), &free);
    if (!tmp) return ERROR_NOT_ENOUGH_MEMORY;
    long r = 0;
    {
        ws_use use(h.get());
        if (!use.ok || !use.w || !use.w->conn) return use.oom ? ERROR_NOT_ENOUGH_MEMORY : 6 /* ERROR_INVALID_HANDLE */;
        r = tt_ws_recv_some(use.w->conn, tmp.get(), want);
    }
    if (r < 0) return ERROR_WINHTTP(30);
    if ((r > 0 && !tt_mem_writable(buf, (size_t)r)) || !tt_mem_writable(got, sizeof *got))
        return ERROR_INVALID_USER_BUFFER;
    if (r > 0 && !tt_poke_copy(buf, tmp.get(), (size_t)r)) return ERROR_INVALID_USER_BUFFER;
    if (!tt_poke(got, (DWORD)r)) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI void *tt_WinHttpConnectionOnlyConvert(void *req, DWORD_PTR ctx) { return tt_WinHttpProtocolCompleteUpgrade(req, ctx); }
static WINAPI DWORD tt_WinHttpConnectionOnlySend(void *s, void *buf, DWORD len, void *a4, void *a5)
{ (void)a4; (void)a5; return tt_WinHttpProtocolSend(s, 0, buf, len); }
static WINAPI DWORD tt_WinHttpConnectionOnlyReceive(void *s, void *buf, DWORD len, DWORD *got, void *a5, void *a6)
{ (void)a5; (void)a6; return tt_WinHttpProtocolReceive(s, 0, buf, len, got); }
static WINAPI DWORD tt_WinHttpGetTunnelSocket(void *req, uintptr_t *out_sock, BYTE **out_buf, DWORD *out_len)
{
    if ((out_sock && !tt_mem_writable(out_sock, sizeof *out_sock)) ||
        (out_buf && !tt_mem_writable(out_buf, sizeof *out_buf)) ||
        (out_len && !tt_mem_writable(out_len, sizeof *out_len)))
        return ERROR_INVALID_PARAMETER;
    if (out_sock && !tt_poke(out_sock, ~(uintptr_t)0)) return ERROR_INVALID_PARAMETER;
    if (out_buf && !tt_poke(out_buf, (BYTE *)nullptr)) return ERROR_INVALID_PARAMETER;
    if (out_len && !tt_poke(out_len, (DWORD)0)) return ERROR_INVALID_PARAMETER;
    href h = get(req, K_REQUEST);
    if (!h) return tt_get_last_error();
    return ERROR_WINHTTP_INCORRECT_HANDLE_STATE;
}

/* Connection-scoped proxy & policy management */
static void free_conn_proxy_info_snap(const WinHttpConnProxyInfo_ &s)
{
    wh_local_free(s.friendly_name);
    if (s.sw == 1u) {
        wh_local_free(s.script.script); wh_local_free(s.script.user); wh_local_free_wstr_secret(s.script.pass);
    } else if (s.sw == 0u) {
        wh_local_free(s.config.server); wh_local_free(s.config.user); wh_local_free_wstr_secret(s.config.pass);
        wh_local_free(s.config.excep); wh_local_free(s.config.extra);
    }
}
static WINAPI DWORD tt_WinHttpConnectionSetProxyInfo(const WCHAR *conn, DWORD type, const WinHttpConnProxyInfo_ *info)
{
    WinHttpConnProxyInfo_ iv{};
    if (!info || !tt_peek_copy(&iv, info, sizeof iv)) return ERROR_INVALID_PARAMETER;
    std::string key;
    if (!safe_wstr_u8(conn, key)) return ERROR_INVALID_PARAMETER;
    ConnProxyStore st;
    st.type = type; st.flags = iv.flags; st.sw = iv.sw;
    if (iv.friendly_name && !safe_wstr_u8(iv.friendly_name, st.friendly)) return ERROR_INVALID_PARAMETER;
    if (iv.sw == 1u) {
        if (iv.script.script && !safe_wstr_u8(iv.script.script, st.script)) return ERROR_INVALID_PARAMETER;
        if (iv.script.user && !safe_wstr_u8(iv.script.user, st.user)) return ERROR_INVALID_PARAMETER;
        if (iv.script.pass && !safe_wstr_u8(iv.script.pass, st.pass)) return ERROR_INVALID_PARAMETER;
    } else if (iv.sw == 0u) {
        st.port = iv.config.port;
        if (iv.config.server && !safe_wstr_u8(iv.config.server, st.server)) return ERROR_INVALID_PARAMETER;
        if (iv.config.user && !safe_wstr_u8(iv.config.user, st.user)) return ERROR_INVALID_PARAMETER;
        if (iv.config.pass && !safe_wstr_u8(iv.config.pass, st.pass)) return ERROR_INVALID_PARAMETER;
        if (iv.config.excep && !safe_wstr_u8(iv.config.excep, st.excep)) return ERROR_INVALID_PARAMETER;
        if (iv.config.extra && !safe_wstr_u8(iv.config.extra, st.extra)) return ERROR_INVALID_PARAMETER;
    }
    pthread_mutex_lock(&g_wh_ext_mu);
    if (!g_conn_proxies) g_conn_proxies = new (std::nothrow) std::unordered_map<std::string, ConnProxyStore>;
    if (!g_conn_proxies) { pthread_mutex_unlock(&g_wh_ext_mu); return ERROR_NOT_ENOUGH_MEMORY; }
    auto it = g_conn_proxies->find(key);
    if (it != g_conn_proxies->end()) {
        it->second = std::move(st);
    } else {
        if (!tt::try_hash_insert_probe(*g_conn_proxies)) { pthread_mutex_unlock(&g_wh_ext_mu); return ERROR_NOT_ENOUGH_MEMORY; }
        g_conn_proxies->emplace(std::move(key), std::move(st));
    }
    pthread_mutex_unlock(&g_wh_ext_mu);
    return 0;
}
static WINAPI DWORD tt_WinHttpConnectionGetProxyInfo(const WCHAR *conn, DWORD type, WinHttpConnProxyInfo_ *info)
{
    (void)type;
    if (!info || !tt_mem_writable(info, sizeof *info)) return ERROR_INVALID_PARAMETER;
    std::string key;
    if (!safe_wstr_u8(conn, key)) return ERROR_INVALID_PARAMETER;
    ConnProxyStore snap;
    bool found = false, oom = false;
    pthread_mutex_lock(&g_wh_ext_mu);
    if (g_conn_proxies) {
        auto it = g_conn_proxies->find(key);
        if (it != g_conn_proxies->end()) {
            const ConnProxyStore &src = it->second;
            snap.type = src.type;
            snap.flags = src.flags;
            snap.sw = src.sw;
            snap.port = src.port;
            if (!assign_str_safe(snap.friendly, src.friendly) ||
                !assign_str_safe(snap.server, src.server) ||
                !assign_str_safe(snap.user, src.user) ||
                !assign_str_safe(snap.pass, src.pass) ||
                !assign_str_safe(snap.excep, src.excep) ||
                !assign_str_safe(snap.extra, src.extra) ||
                !assign_str_safe(snap.script, src.script)) {
                oom = true;
            } else {
                found = true;
            }
        }
    }
    pthread_mutex_unlock(&g_wh_ext_mu);
    if (oom) return ERROR_NOT_ENOUGH_MEMORY;
    if (!found) return ERROR_FILE_NOT_FOUND;
    WinHttpConnProxyInfo_ out{};
    out.version = 1; out.flags = snap.flags; out.sw = snap.sw;
    auto dup_into = [&](const std::string &src, WCHAR *&dst) -> bool {
        if (src.empty()) return true;
        dst = wdup(src);
        return dst != nullptr;
    };
    bool ok = dup_into(snap.friendly, out.friendly_name);
    if (ok && snap.sw == 1u) {
        ok = dup_into(snap.script, out.script.script) &&
             dup_into(snap.user, out.script.user) &&
             dup_into(snap.pass, out.script.pass);
    } else if (ok && snap.sw == 0u) {
        out.config.port = snap.port;
        ok = dup_into(snap.server, out.config.server) &&
             dup_into(snap.user, out.config.user) &&
             dup_into(snap.pass, out.config.pass) &&
             dup_into(snap.excep, out.config.excep) &&
             dup_into(snap.extra, out.config.extra);
    }
    if (!ok) { free_conn_proxy_info_snap(out); return ERROR_NOT_ENOUGH_MEMORY; }
    if (!tt_poke_copy(info, &out, sizeof out)) { free_conn_proxy_info_snap(out); return ERROR_INVALID_PARAMETER; }
    return 0;
}
static WINAPI DWORD tt_WinHttpConnectionDeleteProxyInfo(const WCHAR *conn, DWORD type)
{
    (void)type;
    std::string key;
    if (!safe_wstr_u8(conn, key)) return ERROR_INVALID_PARAMETER;
    pthread_mutex_lock(&g_wh_ext_mu);
    bool erased = g_conn_proxies && g_conn_proxies->erase(key) > 0;
    pthread_mutex_unlock(&g_wh_ext_mu);
    return erased ? 0 : ERROR_FILE_NOT_FOUND;
}
static WINAPI void tt_WinHttpConnectionFreeProxyInfo(WinHttpConnProxyInfo_ *info)
{
    WinHttpConnProxyInfo_ snap{};
    if (!info || !tt_peek_copy(&snap, info, sizeof snap) || !tt_poke_zero(info, sizeof *info)) return;
    free_conn_proxy_info_snap(snap);
}
static WINAPI DWORD tt_WinHttpConnectionGetNameList(WinHttpConnNameList_ *list)
{
    if (!list || !tt_mem_writable(list, sizeof *list)) return ERROR_INVALID_PARAMETER;
    std::vector<std::string> keys;
    bool oom = false;
    pthread_mutex_lock(&g_wh_ext_mu);
    if (g_conn_proxies) {
        if (!tt::try_vec_grow(keys, g_conn_proxies->size())) {
            oom = true;
        } else {
            for (const auto &kv : *g_conn_proxies) {
                if (!kv.first.empty()) {
                    std::string k;
                    if (!tt::try_str_reserve(k, kv.first.size())) { oom = true; break; }
                    k.assign(kv.first);
                    keys.push_back(std::move(k));
                }
            }
        }
    }
    pthread_mutex_unlock(&g_wh_ext_mu);
    if (oom) return ERROR_NOT_ENOUGH_MEMORY;
    WinHttpConnNameList_ out{};
    if (keys.empty()) return tt_poke_copy(list, &out, sizeof out) ? 0u : (DWORD)ERROR_INVALID_PARAMETER;
    size_t arr_bytes = 0;
    if (!tt::checked_mul(keys.size(), sizeof(WinHttpConnName_), &arr_bytes)) return ERROR_NOT_ENOUGH_MEMORY;
    auto *arr = (WinHttpConnName_ *)tt_local_alloc(arr_bytes, true);
    if (!arr) return ERROR_NOT_ENOUGH_MEMORY;
    for (size_t i = 0; i < keys.size(); i++) {
        tt::U16 w(keys[i].c_str());
        if (!w.c_str()) { wh_local_free(arr); return ERROR_NOT_ENOUGH_MEMORY; }
        size_t n = std::min<size_t>(tt_wcslen(w.c_str()), 64);
        memcpy(arr[i].wszName, w.c_str(), n * sizeof(WCHAR));
        arr[i].wszName[n] = 0;
    }
    out.count = (DWORD)keys.size();
    out.names = arr;
    if (!tt_poke_copy(list, &out, sizeof out)) {
        wh_local_free(arr);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI TT_NOSP void tt_WinHttpConnectionFreeNameList(WinHttpConnNameList_ *list)
{
    WinHttpConnNameList_ snap{};
    if (!list || !tt_peek_copy(&snap, list, sizeof snap) || !tt_poke_zero(list, sizeof *list)) return;
    wh_local_free(snap.names);
}
static WINAPI DWORD tt_WinHttpConnectionGetProxyList(const WCHAR *conn, WinHttpConnProxyList_ *list)
{
    if (!list || !tt_mem_writable(list, sizeof *list)) return ERROR_INVALID_PARAMETER;
    WinHttpConnProxyList_ out{};
    WinHttpConnProxyInfo_ single = {};
    DWORD err = tt_WinHttpConnectionGetProxyInfo(conn, 0, &single);
    if (err) {
        if (err == ERROR_FILE_NOT_FOUND)
            return tt_poke_copy(list, &out, sizeof out) ? 0u : (DWORD)ERROR_INVALID_PARAMETER;
        return err;
    }
    auto *arr = (WinHttpConnProxyElement_ *)tt_local_alloc(sizeof(WinHttpConnProxyElement_), true);
    if (!arr) { free_conn_proxy_info_snap(single); return ERROR_NOT_ENOUGH_MEMORY; }
    arr->type = 0; arr->info = single;
    out.count = 1; out.proxies = arr;
    if (!tt_poke_copy(list, &out, sizeof out)) {
        free_conn_proxy_info_snap(single);
        wh_local_free(arr);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI void tt_WinHttpConnectionFreeProxyList(WinHttpConnProxyList_ *list)
{
    WinHttpConnProxyList_ snap{};
    if (!list || !tt_peek_copy(&snap, list, sizeof snap) || !tt_poke_zero(list, sizeof *list)) return;
    if (snap.proxies) {
        size_t bytes = 0;
        if (snap.count &&
            !__builtin_mul_overflow((size_t)snap.count, sizeof(WinHttpConnProxyElement_), &bytes) &&
            tt_mem_readable(snap.proxies, bytes)) {
            for (DWORD i = 0; i < snap.count; i++) {
                WinHttpConnProxyInfo_ elem{};
                if (!tt_peek_copy(&elem, &snap.proxies[i].info, sizeof elem)) break;
                (void)tt_poke_zero(&snap.proxies[i].info, sizeof elem);
                free_conn_proxy_info_snap(elem);
            }
        }
        wh_local_free(snap.proxies);
    }
}
static WINAPI DWORD tt_WinHttpConnectionSetPolicyEntries(const WCHAR *conn, DWORD count, const void *entries)
{
    std::string key;
    if (!safe_wstr_u8(conn, key)) return ERROR_INVALID_PARAMETER;
    if (count && (!entries || !tt_mem_readable(entries, sizeof(void *)))) return ERROR_INVALID_PARAMETER;
    pthread_mutex_lock(&g_wh_ext_mu);
    if (!g_conn_policies) g_conn_policies = new (std::nothrow) std::unordered_map<std::string, ConnPolicyStore>;
    if (!g_conn_policies) { pthread_mutex_unlock(&g_wh_ext_mu); return ERROR_NOT_ENOUGH_MEMORY; }
    auto it = g_conn_policies->find(key);
    if (it != g_conn_policies->end()) {
        it->second = ConnPolicyStore{};
    } else {
        if (!tt::try_hash_insert_probe(*g_conn_policies)) { pthread_mutex_unlock(&g_wh_ext_mu); return ERROR_NOT_ENOUGH_MEMORY; }
        g_conn_policies->emplace(std::move(key), ConnPolicyStore{});
    }
    pthread_mutex_unlock(&g_wh_ext_mu);
    return 0;
}
static WINAPI DWORD tt_WinHttpConnectionDeletePolicyEntries(DWORD tag, const WCHAR *conn)
{
    (void)tag;
    std::string key;
    if (conn && !safe_wstr_u8(conn, key)) return ERROR_INVALID_PARAMETER;
    pthread_mutex_lock(&g_wh_ext_mu);
    if (g_conn_policies) g_conn_policies->erase(key);
    pthread_mutex_unlock(&g_wh_ext_mu);
    return 0;
}
static WINAPI DWORD tt_WinHttpConnectionUpdateIfIndexTable(void *a, void *b) { (void)a; (void)b; return 0; }

/* Extended proxy settings, change notifications, resolvers, and service entry points */
static WINAPI DWORD tt_WinHttpGetProxySettingsEx(void *resolver, DWORD type, const void *param, DWORD_PTR ctx)
{
    (void)type; (void)param; (void)ctx;
    href w = get(resolver);
    if (!w) return ERROR_INVALID_HANDLE;
    if (w->kind != K_RESOLVER) return ERROR_WINHTTP_INCORRECT_HANDLE_TYPE;
    return 0;
}
static WINAPI DWORD tt_WinHttpGetProxySettingsResultEx(void *resolver, WinHttpProxySettingsEx_ *out)
{
    href w = get(resolver);
    if (!w) return ERROR_INVALID_HANDLE;
    if (w->kind != K_RESOLVER) return ERROR_WINHTTP_INCORRECT_HANDLE_TYPE;
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERROR_INVALID_PARAMETER;
    PROXY_SETTINGS base = {};
    if (w->parent) tt_WinHttpReadProxySettings(w->parent->self, nullptr, FALSE, FALSE, nullptr, nullptr, &base);
    WinHttpProxySettingsEx_ tmp{};
    tmp.generation_id = base.dwCurrentSettingsVersion ? base.dwCurrentSettingsVersion : 1u;
    tmp.flags = base.dwFlags ? base.dwFlags : 1u;
    tmp.pac_url = base.pwszAutoconfigUrl; base.pwszAutoconfigUrl = nullptr;
    tmp.proxy = base.pwszProxy; base.pwszProxy = nullptr;
    tmp.conn_name = base.pwszConnectionName; base.pwszConnectionName = nullptr;
    free_proxy_settings_snap(base);
    if (!tt_poke_copy(out, &tmp, sizeof tmp)) {
        wh_local_free(tmp.pac_url);
        wh_local_free(tmp.proxy);
        wh_local_free(tmp.conn_name);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI TT_NOSP DWORD tt_WinHttpFreeProxySettingsEx(DWORD type, WinHttpProxySettingsEx_ *out)
{
    (void)type;
    WinHttpProxySettingsEx_ tmp{};
    if (!out || !tt_peek_copy(&tmp, out, sizeof tmp) || !tt_poke_zero(out, sizeof *out))
        return ERROR_INVALID_PARAMETER;
    wh_local_free(tmp.pac_url); wh_local_free(tmp.proxy); wh_local_free(tmp.secure_proxy);
    wh_local_free(tmp.conn_name);
    if (tmp.bypasses) {
        size_t bytes = 0;
        if (tmp.bypass_count && !__builtin_mul_overflow((size_t)tmp.bypass_count, sizeof(WCHAR *), &bytes) &&
            tt_mem_readable(tmp.bypasses, bytes)) {
            for (DWORD i = 0; i < tmp.bypass_count; i++) {
                void *bp = nullptr;
                if (!tt_peek_ptr(&tmp.bypasses[i], &bp)) break;
                if (bp) {
                    WCHAR *nil = nullptr;
                    (void)tt_poke(&tmp.bypasses[i], nil);
                    wh_local_free(bp);
                }
            }
        }
        wh_local_free(tmp.bypasses);
    }
    return 0;
}
static WINAPI DWORD tt_WinHttpUnregisterProxyChangeNotification(void *reg_handle);
static WINAPI DWORD tt_WinHttpRegisterProxyChangeNotification(uint64_t flags, void (WINAPI *cb)(uint64_t, void *), void *ctx, void **reg_handle)
{
    if (!cb || !tt_code_callable((const void *)cb) || !reg_handle || !tt_mem_writable(reg_handle, sizeof *reg_handle))
        return ERROR_INVALID_PARAMETER;
    if (!tt_poke(reg_handle, (void *)nullptr)) return ERROR_INVALID_PARAMETER;
    pthread_mutex_lock(&g_wh_ext_mu);
    if (!g_proxy_change_regs) g_proxy_change_regs = new (std::nothrow) std::vector<ProxyChangeReg>;
    if (!g_proxy_change_regs || !tt::try_vec_grow(*g_proxy_change_regs, g_proxy_change_regs->size() + 1u)) {
        pthread_mutex_unlock(&g_wh_ext_mu);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    uint64_t id = g_proxy_change_next++;
    g_proxy_change_regs->push_back({ id, flags, ctx, cb });
    pthread_mutex_unlock(&g_wh_ext_mu);
    if (!tt_poke(reg_handle, (void *)(uintptr_t)id)) {
        tt_WinHttpUnregisterProxyChangeNotification((void *)(uintptr_t)id);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_WinHttpUnregisterProxyChangeNotification(void *reg_handle)
{
    uint64_t id = (uint64_t)(uintptr_t)reg_handle;
    if (!id) return ERROR_INVALID_PARAMETER;
    pthread_mutex_lock(&g_wh_ext_mu);
    bool removed = false;
    if (g_proxy_change_regs) {
        for (size_t i = 0; i < g_proxy_change_regs->size(); i++) {
            if ((*g_proxy_change_regs)[i].id == id) {
                g_proxy_change_regs->erase(g_proxy_change_regs->begin() + (long)i);
                removed = true;
                break;
            }
        }
    }
    pthread_mutex_unlock(&g_wh_ext_mu);
    return removed ? 0 : ERROR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_WinHttpRefreshProxySettings(void *session, BOOL force, void *a3, void *a4)
{
    (void)force; (void)a3; (void)a4;
    if (session && !get(session, K_SESSION)) return tt_get_last_error();
    pthread_mutex_lock(&g_proxy_settings_mu);
    g_proxy_settings_version++;
    pthread_mutex_unlock(&g_proxy_settings_mu);
    notify_proxy_change(1u);
    return 0;
}
static WINAPI DWORD tt_WinHttpSetProxySettingsPerUser(BOOL per_user)
{
    g_proxy_per_user.store(per_user ? 1 : 0, std::memory_order_release);
    return 0;
}
static WINAPI DWORD tt_WinHttpCreateProxyManager(const void *iid, void **out, void *a3, void *a4)
{
    (void)a3; (void)a4;
    if (!out || !tt_poke(out, (void *)nullptr)) return (DWORD)0x80004003u; /* E_POINTER */
    if (!iid || !tt_mem_readable(iid, 16)) return (DWORD)0x80070057u; /* E_INVALIDARG */
    return (DWORD)0x80004002u; /* E_NOINTERFACE */
}
static WINAPI DWORD tt_WinHttpCreateProxyList(const void *iid, void **out, void *a3, void *a4, void *a5)
{ (void)a5; return tt_WinHttpCreateProxyManager(iid, out, a3, a4); }
static WINAPI DWORD tt_WinHttpCreateProxyResult(const void *iid, void **out, void *a3, void *a4, void *a5, void *a6)
{ (void)a5; (void)a6; return tt_WinHttpCreateProxyManager(iid, out, a3, a4); }
static WINAPI DWORD tt_WinHttpResolverGetProxyForUrl(void *resolver, const WCHAR *url, AUTOPROXY_OPTIONS *opts, DWORD_PTR ctx,
                                                     void *a5, void *a6, void *a7)
{
    (void)a5; (void)a6; (void)a7;
    return tt_WinHttpGetProxyForUrlEx(resolver, url, opts, ctx);
}
static WINAPI DWORD tt_WinHttpCreateUiCompatibleProxyString(const PROXY_SETTINGS *settings, WCHAR **out)
{
    WCHAR *nil = nullptr;
    if (!out || !tt_poke(out, nil)) return ERROR_INVALID_PARAMETER;
    PROXY_SETTINGS sv{};
    if (!settings || !tt_peek_copy(&sv, settings, sizeof sv)) return ERROR_INVALID_PARAMETER;
    std::string p;
    if (sv.pwszProxy && !safe_wstr_u8(sv.pwszProxy, p)) return ERROR_INVALID_PARAMETER;
    WCHAR *w = wdup(p);
    if (!w) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_poke(out, w)) { wh_local_free(w); return ERROR_INVALID_PARAMETER; }
    return 0;
}
static WINAPI DWORD tt_WinHttpGetProxyForUrlHvsi(void *session, const WCHAR *url, AUTOPROXY_OPTIONS *opts, void *info,
                                                 DWORD a5, DWORD a6, DWORD a7, DWORD a8, DWORD a9)
{
    (void)a5; (void)a6; (void)a7; (void)a8; (void)a9;
    return tt_WinHttpGetProxyForUrl(session, url, opts, (PROXY_INFO *)info) ? 0 : tt_get_last_error();
}
static WINAPI DWORD tt_WinHttpReadProxySettingsHvsi(void *session, const WCHAR *conn, BOOL use_def, BOOL set_ad,
                                                    DWORD *ver, BOOL *def_ret, PROXY_SETTINGS *settings, DWORD a8)
{
    (void)a8;
    return tt_WinHttpReadProxySettings(session, conn, use_def, set_ad, ver, def_ret, settings);
}
static WINAPI DWORD tt_WinHttpSaveProxyCredentials(DWORD target_type, const WCHAR *target, const WCHAR *user, const WCHAR *pass)
{
    (void)target_type;
    std::string t, u, p;
    tt_wipe_on_exit wipe_p{ p };
    if (!target || !safe_wstr_u8(target, t) || t.empty()) return ERROR_INVALID_PARAMETER;
    if (user && !safe_wstr_u8(user, u)) return ERROR_INVALID_PARAMETER;
    if (pass && !safe_wstr_u8(pass, p)) return ERROR_INVALID_PARAMETER;
    pthread_mutex_lock(&g_wh_ext_mu);
    if (!g_proxy_creds) g_proxy_creds = new (std::nothrow) std::unordered_map<std::string, std::pair<std::string, std::string>>;
    if (!g_proxy_creds) { pthread_mutex_unlock(&g_wh_ext_mu); return ERROR_NOT_ENOUGH_MEMORY; }
    auto it = g_proxy_creds->find(t);
    if (it != g_proxy_creds->end()) {
        it->second.first.swap(u);
        it->second.second.swap(p);
    } else {
        if (!tt::try_hash_insert_probe(*g_proxy_creds)) { pthread_mutex_unlock(&g_wh_ext_mu); return ERROR_NOT_ENOUGH_MEMORY; }
        g_proxy_creds->emplace(std::move(t), std::make_pair(std::move(u), std::move(p)));
    }
    pthread_mutex_unlock(&g_wh_ext_mu);   /* old password wiped outside lock by wipe_p */
    return 0;
}
static WINAPI DWORD tt_WinHttpQueryConnectionGroup(void *req, const void *guid, uint64_t flags, WinHttpQueryConnGroupResult_ **out)
{
    (void)guid; (void)flags;
    WinHttpQueryConnGroupResult_ *nil = nullptr;
    if (!out || !tt_poke(out, nil)) return ERROR_INVALID_PARAMETER;
    href h = get(req);
    if (!h) return tt_get_last_error();
    auto *res = (WinHttpQueryConnGroupResult_ *)tt_local_alloc(sizeof(WinHttpQueryConnGroupResult_), true);
    if (!res) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_poke(out, res)) { wh_local_free(res); return ERROR_INVALID_PARAMETER; }
    return 0;
}
static WINAPI void tt_WinHttpFreeQueryConnectionGroupResult(WinHttpQueryConnGroupResult_ *res) { wh_local_free(res); }
static WINAPI DWORD tt_WinHttpProbeConnectivity(void *session, DWORD flags, const WCHAR *url, DWORD *result, void *a5, void *a6)
{
    (void)flags; (void)a5; (void)a6;
    if (session && !get(session, K_SESSION)) return tt_get_last_error();
    if (url) { std::string u; if (!safe_wstr_u8(url, u)) return ERROR_INVALID_PARAMETER; }
    if (result && !tt_poke(result, (DWORD)1)) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI DWORD tt_WinHttpSetSecureLegacyServersAppCompat(DWORD flags) { (void)flags; return 0; }
static WINAPI void tt_SvchostPushServiceGlobals(void *g) { __atomic_store_n(&g_wh_svchost_globals, g, __ATOMIC_RELEASE); }
static WINAPI void tt_WinHttpAutoProxySvcMain(DWORD argc, WCHAR **argv) { (void)argc; (void)argv; }
static WINAPI DWORD tt_WinHttpPacJsWorkerMain(void *p1, void *p2) { (void)p1; (void)p2; return 0; }
static WINAPI DWORD tt_Private1(void *a1, void *a2, void *a3, void *a4, void *a5)
{ (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; return 0; }

TT_EXPORTS("winhttp", winhttp,
    TT_X(WinHttpGetIEProxyConfigForCurrentUser), TT_X(WinHttpGetDefaultProxyConfiguration), TT_X(WinHttpSetDefaultProxyConfiguration),
    TT_X(WinHttpDetectAutoProxyConfigUrl), TT_X(WinHttpOpen), TT_X(WinHttpCloseHandle), TT_X(WinHttpSetTimeouts),
    TT_X(WinHttpSetStatusCallback), TT_X(WinHttpGetProxyForUrl), TT_X(WinHttpCreateProxyResolver), TT_X(WinHttpGetProxyForUrlEx),
    TT_X(WinHttpGetProxyForUrlEx2), TT_X(WinHttpGetProxyResult), TT_X(WinHttpGetProxyResultEx),
    TT_X(WinHttpFreeProxyResult), TT_X(WinHttpFreeProxyResultEx), TT_X(WinHttpFreeProxySettings),
    TT_X(WinHttpGetProxySettingsVersion), TT_X(WinHttpReadProxySettings), TT_X(WinHttpWriteProxySettings),
    TT_X(WinHttpResetAutoProxy), TT_X(WinHttpCheckPlatform), TT_X(WinHttpConnect),
    TT_X(WinHttpOpenRequest), TT_X(WinHttpAddRequestHeaders), TT_X(WinHttpSendRequest), TT_X(WinHttpWriteData),
    TT_X(WinHttpReceiveResponse), TT_X(WinHttpQueryDataAvailable), TT_X(WinHttpReadData), TT_X(WinHttpQueryHeaders),
    TT_X(WinHttpQueryAuthSchemes), TT_X(WinHttpSetCredentials), TT_X(WinHttpQueryOption), TT_X(WinHttpSetOption),
    TT_X(WinHttpCrackUrl), TT_X(WinHttpCreateUrl), TT_X(WinHttpTimeFromSystemTime), TT_X(WinHttpTimeToSystemTime),
    TT_X(WinHttpWebSocketCompleteUpgrade), TT_X(WinHttpWebSocketSend), TT_X(WinHttpWebSocketReceive), TT_X(WinHttpWebSocketShutdown),
    TT_X(WinHttpWebSocketClose), TT_X(WinHttpWebSocketQueryCloseStatus),
    TT_X(Private1), TT_X(SvchostPushServiceGlobals), TT_X(WinHttpAddRequestHeadersEx), TT_X(WinHttpAutoProxySvcMain),
    TT_X(WinHttpConnectionDeletePolicyEntries), TT_X(WinHttpConnectionDeleteProxyInfo), TT_X(WinHttpConnectionFreeNameList),
    TT_X(WinHttpConnectionFreeProxyInfo), TT_X(WinHttpConnectionFreeProxyList), TT_X(WinHttpConnectionGetNameList),
    TT_X(WinHttpConnectionGetProxyInfo), TT_X(WinHttpConnectionGetProxyList), TT_X(WinHttpConnectionOnlyConvert),
    TT_X(WinHttpConnectionOnlyReceive), TT_X(WinHttpConnectionOnlySend), TT_X(WinHttpConnectionSetPolicyEntries),
    TT_X(WinHttpConnectionSetProxyInfo), TT_X(WinHttpConnectionUpdateIfIndexTable), TT_X(WinHttpCreateProxyList),
    TT_X(WinHttpCreateProxyManager), TT_X(WinHttpCreateProxyResult), TT_X(WinHttpCreateUiCompatibleProxyString),
    TT_X(WinHttpFreeProxySettingsEx), TT_X(WinHttpFreeQueryConnectionGroupResult), TT_X(WinHttpGetProxyForUrlHvsi),
    TT_X(WinHttpGetProxySettingsEx), TT_X(WinHttpGetProxySettingsResultEx), TT_X(WinHttpGetTunnelSocket),
    TT_X(WinHttpPacJsWorkerMain), TT_X(WinHttpProbeConnectivity), TT_X(WinHttpProtocolCompleteUpgrade),
    TT_X(WinHttpProtocolReceive), TT_X(WinHttpProtocolSend), TT_X(WinHttpQueryConnectionGroup),
    TT_X(WinHttpQueryHeadersEx), TT_X(WinHttpReadDataEx), TT_X(WinHttpReadProxySettingsHvsi),
    TT_X(WinHttpRefreshProxySettings), TT_X(WinHttpRegisterProxyChangeNotification), TT_X(WinHttpResolverGetProxyForUrl),
    TT_X(WinHttpSaveProxyCredentials), TT_X(WinHttpSetProxySettingsPerUser), TT_X(WinHttpSetSecureLegacyServersAppCompat),
    TT_X(WinHttpUnregisterProxyChangeNotification))
