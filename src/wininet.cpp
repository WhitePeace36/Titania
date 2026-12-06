/*
 * WinINet: HTTP and HTTPS on the engine in http.cpp (libcurl), plus connectivity queries, URL
 * cracking and cookies.
 *   InternetOpen -> session, InternetConnect -> server, HttpOpenRequest -> request;
 *   HttpSendRequest(Ex)/InternetWriteFile/HttpEndRequest, HttpQueryInfo, InternetReadFile(Ex),
 *   InternetQueryDataAvailable; InternetOpenUrl does all of that for a URL.
 * Async sessions (INTERNET_FLAG_ASYNC): operations that would wait return ERROR_IO_PENDING and
 * finish with INTERNET_STATUS_REQUEST_COMPLETE on the request's worker thread, as on Windows.
 * Status callbacks go only to handles with a non-zero context (like IE5+ WinINet).
 * FTP and Gopher are not implemented. Cookies live for the process (not persisted).
 */
#include "http.h"
#include <algorithm>
#include <atomic>
#include <fcntl.h>
#include <map>
#include <sys/stat.h>
#include <type_traits>
#include <unistd.h>
#include <unordered_map>

#define INTERNET_CONNECTION_LAN        0x02
#define INTERNET_CONNECTION_OFFLINE    0x20
#define INTERNET_CONNECTION_CONFIGURED 0x40
#define ERR(n) (12000 + (n))
#define ERROR_INTERNET_INTERNAL_ERROR  ERR(4)
#define ERROR_INTERNET_CANNOT_CONNECT  ERR(29)
#define ERROR_INTERNET_INVALID_OPTION  ERR(9)
#define ERROR_INTERNET_INCORRECT_HANDLE_TYPE ERR(18)
#define ERROR_INTERNET_INCORRECT_HANDLE_STATE ERR(19)
#define ERROR_INTERNET_UNRECOGNIZED_SCHEME ERR(6)
#define ERROR_INTERNET_INVALID_URL ERR(5)
#define ERROR_HTTP_HEADER_NOT_FOUND ERR(150)
#define ERROR_HTTP_INVALID_QUERY_REQUEST ERR(154)
#define ERROR_HTTP_HEADER_ALREADY_EXISTS ERR(155)
#define ERROR_IO_PENDING 997
#define ERROR_INSUFFICIENT_BUFFER 122
#define ERROR_NO_MORE_ITEMS 259

/* ---- connectivity ---- */
/* a default route (IPv4 destination 0, or IPv6 ::/0) in the host's routing tables */
static bool host_online(void)
{
    char line[256];
    if (FILE *f = fopen("/proc/net/route", "r")) {
        bool ok = false;
        while (fgets(line, sizeof line, f)) {
            char ifc[64]; unsigned dst, gw, flags;
            if (sscanf(line, "%63s %x %x %x", ifc, &dst, &gw, &flags) == 4 && dst == 0 && (flags & 1 /* RTF_UP */) && strcmp(ifc, "lo")) { ok = true; break; }
        }
        fclose(f);
        if (ok) return true;
    }
    if (FILE *f = fopen("/proc/net/ipv6_route", "r")) {
        bool ok = false;
        while (fgets(line, sizeof line, f)) {
            char dst[40], ifc[64]; unsigned plen;
            if (sscanf(line, "%32s %x %*s %*s %*s %*s %*s %*s %*s %63s", dst, &plen, ifc) == 3 && plen == 0 && strcmp(ifc, "lo")) { ok = true; break; }
        }
        fclose(f);
        return ok;
    }
    return false;
}
static WINAPI BOOL tt_InternetGetConnectedState(DWORD *flags, DWORD reserved)
{
    (void)reserved;
    bool on = host_online();
    if (flags) *flags = INTERNET_CONNECTION_CONFIGURED | (on ? INTERNET_CONNECTION_LAN : INTERNET_CONNECTION_OFFLINE);
    if (!on) tt_set_last_error(ERROR_INTERNET_CANNOT_CONNECT);
    return on;
}
static WINAPI BOOL tt_InternetGetConnectedStateExW(DWORD *flags, WCHAR *name, DWORD n, DWORD reserved)
{
    if (name && n) { const char *s = "LAN Connection"; DWORD i = 0; for (; s[i] && i + 1 < n; i++) name[i] = (WCHAR)s[i]; name[i] = 0; }
    return tt_InternetGetConnectedState(flags, reserved);
}
static WINAPI BOOL tt_InternetGetConnectedStateExA(DWORD *flags, char *name, DWORD n, DWORD reserved)
{
    if (name && n) snprintf(name, n, "LAN Connection");
    return tt_InternetGetConnectedState(flags, reserved);
}
static WINAPI DWORD tt_InternetAttemptConnect(DWORD reserved) { (void)reserved; return host_online() ? 0 : ERROR_INTERNET_CANNOT_CONNECT; }
static WINAPI BOOL tt_InternetCheckConnectionW(const WCHAR *url, DWORD flags, DWORD reserved) { (void)url; (void)flags; return tt_InternetGetConnectedState(nullptr, reserved); }
static WINAPI BOOL tt_InternetCheckConnectionA(const char *url, DWORD flags, DWORD reserved) { (void)url; (void)flags; return tt_InternetGetConnectedState(nullptr, reserved); }

/* ---- handles ---- */
namespace {
typedef void (WINAPI *status_cb)(void *h, DWORD_PTR ctx, DWORD status, void *info, DWORD len);
struct async_result { DWORD_PTR dwResult; DWORD dwError; };
constexpr uint32_t MAGIC = 0x494E4554;
enum { K_SESSION = 1, K_CONNECT = 2, K_REQUEST = 3 };

struct inet;
void unref(inet *h);
struct inet {
    uint32_t magic = MAGIC; int kind = 0;
    void *self = nullptr;
    std::atomic<int> refs{ 1 };
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    inet *parent = nullptr;
    bool async = false, closed = false, closing_worker = false;
    status_cb cb = nullptr; DWORD_PTR ctx = 0; DWORD flags = 0;
    long connect_ms = 60000, recv_ms = 0; DWORD sec_flags = 0; bool decoding = false;
    std::string agent, proxy, bypass; DWORD access = 0;            /* session */
    std::string host, user, pass; WORD port = 0; DWORD service = 3; /* connect */
    std::string verb, url; bool secure = false;                     /* request */
    std::vector<std::pair<std::string, std::string>> headers;
    tt_http_req *req = nullptr;
    tt_http_worker *worker = nullptr;
    std::atomic<int> busy{0};
    ~inet() {
        if (req) delete req;
        if (worker) delete worker;
        if (parent) unref(parent);
        pthread_mutex_destroy(&mu);
    }
};
pthread_mutex_t hmap_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, inet *> *hmap;
uintptr_t hnext = 0x20000;

inet *ref(inet *h) { if (h) h->refs.fetch_add(1, std::memory_order_relaxed); return h; }
void unref(inet *h) { if (h && h->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) { tt::kill_magic(h->magic); delete h; } }
struct href {
    inet *p = nullptr;
    href() = default;
    explicit href(inet *h) : p(h) {}
    href(const href &) = delete;
    href &operator=(const href &) = delete;
    href(href &&o) noexcept : p(o.p) { o.p = nullptr; }
    href &operator=(href &&o) noexcept { if (this != &o) { unref(p); p = o.p; o.p = nullptr; } return *this; }
    ~href() { unref(p); }
    explicit operator bool() const { return p != nullptr; }
    inet *operator->() const { return p; }
    inet *get() const { return p; }
};
href get(void *hh, int kind = 0)
{
    inet *i = nullptr;
    pthread_mutex_lock(&hmap_mu);
    if (hmap) {
        auto it = hmap->find((uintptr_t)hh);
        if (it != hmap->end() && !__atomic_load_n(&it->second->closed, __ATOMIC_ACQUIRE)) {
            i = it->second;
            if (!kind || i->kind == kind) ref(i);
            else { pthread_mutex_unlock(&hmap_mu); tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return {}; }
        }
    }
    pthread_mutex_unlock(&hmap_mu);
    if (!i) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return {}; }
    return href(i);
}
inet *detach(void *hh)
{
    inet *i = nullptr;
    pthread_mutex_lock(&hmap_mu);
    if (hmap) {
        auto it = hmap->find((uintptr_t)hh);
        if (it != hmap->end()) {
            i = it->second;
            hmap->erase(it);
            __atomic_store_n(&i->closed, true, __ATOMIC_SEQ_CST);
        }
    }
    pthread_mutex_unlock(&hmap_mu);
    if (!i) tt_set_last_error(6 /* ERROR_INVALID_HANDLE */);
    return i;
}
void notify(inet *h, DWORD status, void *info, DWORD len) { if (h->cb && h->ctx) h->cb(h->self, h->ctx, status, info, len); }
void complete(inet *h, DWORD_PTR result, DWORD error)
{
    if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) return;
    async_result r{ result, error };
    notify(h, 100 /* INTERNET_STATUS_REQUEST_COMPLETE */, &r, sizeof r);
}
DWORD map_err(tt_http_err e)
{
    switch (e) {
    case TT_HTTP_OK: return 0;
    case TT_HTTP_URL: return ERROR_INTERNET_INVALID_URL;
    case TT_HTTP_SCHEME: return ERROR_INTERNET_UNRECOGNIZED_SCHEME;
    case TT_HTTP_RESOLVE: return ERR(7);
    case TT_HTTP_CONNECT: return ERR(29);
    case TT_HTTP_TIMEOUT: return ERR(2);
    case TT_HTTP_TLS: return ERR(157);   /* SECURITY_CHANNEL_ERROR */
    case TT_HTTP_CERT: return ERR(45);   /* INVALID_CA */
    case TT_HTTP_RESET: return ERR(31);
    case TT_HTTP_PROTOCOL: return ERR(152);   /* HTTP_INVALID_SERVER_RESPONSE */
    case TT_HTTP_REDIRECT: return ERR(156);
    case TT_HTTP_CANCELLED: return ERR(17);
    default: return ERROR_INTERNET_INTERNAL_ERROR;
    }
}
std::string u8(const WCHAR *w, int n = -1) { if (!w) return ""; char *s = tt_w2u(w, n); std::string r = s ? s : ""; free(s); return r; }
/* an A string (the ANSI code page) as UTF-8 (bug: the bytes were taken as UTF-8, a 1252 or Shift-JIS
 * URL, user name or cookie reached the server garbled); n < 0: NUL-terminated */
std::string a8(const char *s, int n = -1)
{
    if (!s) return std::string();
    std::string b = n < 0 ? std::string(s) : std::string(s, (size_t)n);
    tt::AU u(b.c_str());
    return u.c_str();
}
/* UTF-8 as an A string */
std::string ua8(const std::string &s) { tt::UA a(s.c_str()); return a.c_str(); }
/* header blocks go on the wire as the caller's bytes (Windows sends A headers unconverted) */
std::string araw(const char *s, int n = -1) { return s ? (n < 0 ? std::string(s) : std::string(s, (size_t)n)) : std::string(); }
inet *create_internal(int kind, inet *parent, DWORD_PTR ctx)
{
    inet *h = new inet;   /* refs = 1 */
    h->kind = kind; h->parent = ref(parent); h->ctx = ctx;
    if (kind == K_REQUEST) h->req = new tt_http_req;
    if (parent) {
        h->async = parent->async; h->cb = parent->cb; h->connect_ms = parent->connect_ms; h->recv_ms = parent->recv_ms;
        h->sec_flags = parent->sec_flags; h->decoding = parent->decoding;
    }
    return h;
}
href create(int kind, inet *parent, DWORD_PTR ctx)
{
    return href(ref(create_internal(kind, parent, ctx)));
}
void *publish(inet *h)
{
    pthread_mutex_lock(&hmap_mu);
    if (!hmap) hmap = new std::unordered_map<uintptr_t, inet *>();
    uintptr_t id = ++hnext;
    h->self = (void *)id;
    (*hmap)[id] = h;
    pthread_mutex_unlock(&hmap_mu);
    return h->self;
}
void created(inet *h)
{
    if (!h->async) return;
    async_result r{ (DWORD_PTR)h->self, 0 };
    notify(h, 60 /* INTERNET_STATUS_HANDLE_CREATED */, &r, sizeof r);
}
inet *session_of(inet *h) { while (h && h->kind != K_SESSION) h = h->parent; return h; }

/* the request's transfer from its settings; false with the error set */
bool start(inet *h, const std::string &extra_headers, const void *body, DWORD body_len, DWORD total)
{
    if (__atomic_load_n(&h->closed, __ATOMIC_SEQ_CST)) { tt_set_last_error(ERR(17) /* OPERATION_CANCELLED */); return false; }
    if (!extra_headers.empty()) tt_http_add_headers(h->headers, extra_headers, 0xA0000000u /* ADD | REPLACE */);
    tt_http_req *r = h->req;
    tt_http_stop(r);
    inet *s = session_of(h);
    r->method = h->verb; r->url = h->url; r->headers = h->headers;
    r->agent = s ? s->agent : "";
    r->proxy = !s ? "" : s->access == 1 /* DIRECT */ ? "-" : s->access == 3 /* PROXY */ ? s->proxy : "";
    r->noproxy = s && s->access == 3 ? s->bypass : "";
    if (h->parent && h->parent->kind == K_CONNECT) { r->user = h->parent->user; r->pass = h->parent->pass; }
    r->follow = !(h->flags & 0x00200000 /* NO_AUTO_REDIRECT */);
    r->cookies = !(h->flags & 0x00080000 /* NO_COOKIES */);
    tt_http_apply_sec_flags(r, h->sec_flags | (h->flags & 0x00003000u));
    r->decompress = h->decoding;
    r->connect_ms = h->connect_ms; r->recv_ms = h->recv_ms;
    r->share = tt_http_share_global();
    r->upload_total = total;
    r->up.assign(body ? (const char *)body : "", body ? body_len : 0);
    r->up_pos = 0;
    if (!tt_http_start(r)) { tt_log("WinINet: %s %s: %s\n", h->verb.c_str(), h->url.c_str(), r->errtext.c_str()); tt_set_last_error(ERROR_INTERNET_INTERNAL_ERROR); return false; }
    if (__atomic_load_n(&h->closed, __ATOMIC_SEQ_CST)) { tt_http_cancel(r); tt_set_last_error(ERR(17) /* OPERATION_CANCELLED */); return false; }
    return true;
}
/* sending: progress callbacks, then the response headers; returns the error (0: ok) */
DWORD finish_send(inet *h)
{
    notify(h, 30 /* SENDING_REQUEST */, nullptr, 0);
    bool sent = tt_http_wait_sent(h->req, h->req->upload_total);
    if (sent) { DWORD n = (DWORD)tt_http_up_sent(h->req); notify(h, 31 /* REQUEST_SENT */, &n, sizeof n); notify(h, 40 /* RECEIVING_RESPONSE */, nullptr, 0); }
    if (!tt_http_wait_headers(h->req)) return map_err(tt_http_get_err(h->req));
    DWORD n = (DWORD)tt_http_raw_size(h->req);
    notify(h, 41 /* RESPONSE_RECEIVED */, &n, sizeof n);
    return 0;
}
bool post_job(inet *h, std::function<void()> f)
{
    pthread_mutex_lock(&h->mu);
    if (h->closing_worker) { pthread_mutex_unlock(&h->mu); return false; }
    if (!h->worker) h->worker = new tt_http_worker;
    ref(h);
    bool ok = h->worker->post([h, fn = std::move(f)]() mutable { fn(); unref(h); });
    pthread_mutex_unlock(&h->mu);
    if (!ok) unref(h);
    return ok;
}
/* run `op` (returns the Windows error, 0 = ok) now, or on the worker with REQUEST_COMPLETE */
BOOL run(inet *h, std::function<DWORD()> op, std::function<DWORD_PTR()> result = nullptr)
{
    if (!h->async) {
        DWORD e = op();
        if (e) { tt_set_last_error(e); return FALSE; }
        return TRUE;
    }
    h->busy++;
    if (!post_job(h, [h, op, result] {
        DWORD e = op();
        complete(h, e ? 0 : result ? result() : 1, e);
        h->busy--;
    })) {
        h->busy--;
        tt_set_last_error(6 /* ERROR_INVALID_HANDLE */);
        return FALSE;
    }
    tt_set_last_error(ERROR_IO_PENDING);
    return FALSE;
}
} // namespace

static void *open_session(const std::string &agent, DWORD access, const std::string &proxy, const std::string &bypass, DWORD flags)
{
    href h = create(K_SESSION, nullptr, 0);
    h->agent = agent; h->access = access; h->proxy = proxy; h->bypass = bypass; h->flags = flags;
    h->async = flags & 0x10000000;   /* INTERNET_FLAG_ASYNC */
    for (char &c : h->bypass) if (c == ';' || c == ' ') c = ',';
    if (!tt_http_available()) TT_FIXME("WinINet: no libcurl; requests will fail\n");
    return publish(h.get());
}
static WINAPI HANDLE tt_InternetOpenW(const WCHAR *a, DWORD t, const WCHAR *p, const WCHAR *b, DWORD f) { return open_session(u8(a), t, u8(p), u8(b), f); }
static WINAPI HANDLE tt_InternetOpenA(const char *a, DWORD t, const char *p, const char *b, DWORD f) { return open_session(a8(a), t, a8(p), a8(b), f); }

static void *inet_connect(void *s, const std::string &host, WORD port, const std::string &user, const std::string &pass, DWORD service, DWORD flags, DWORD_PTR ctx)
{
    href sh = get(s, K_SESSION);
    if (!sh) return nullptr;
    if (service != 3 /* INTERNET_SERVICE_HTTP */) { TT_FIXME("InternetConnect: service %u (FTP/Gopher) not implemented\n", service); tt_set_last_error(ERROR_INTERNET_INVALID_OPTION); return nullptr; }
    if (host.empty()) { tt_set_last_error(ERROR_INTERNET_INVALID_URL); return nullptr; }
    href h = create(K_CONNECT, sh.get(), ctx);
    h->host = host; h->port = port; h->user = user; h->pass = pass; h->service = service; h->flags = flags;
    void *ret = publish(h.get());
    created(h.get());
    return ret;
}
static WINAPI HANDLE tt_InternetConnectW(HANDLE s, const WCHAR *h, WORD p, const WCHAR *u, const WCHAR *pw, DWORD sv, DWORD f, DWORD_PTR c) { return inet_connect(s, u8(h), p, u8(u), u8(pw), sv, f, c); }
static WINAPI HANDLE tt_InternetConnectA(HANDLE s, const char *h, WORD p, const char *u, const char *pw, DWORD sv, DWORD f, DWORD_PTR c) { return inet_connect(s, a8(h), p, a8(u), a8(pw), sv, f, c); }

static href open_request_from(inet *ch, const std::string &verb, const std::string &object, const std::string &referrer, const std::string &accept, DWORD flags, DWORD_PTR ctx)
{
    href h = create(K_REQUEST, ch, ctx);
    h->verb = verb.empty() ? "GET" : verb;
    h->flags = flags;
    h->secure = flags & 0x00800000;   /* INTERNET_FLAG_SECURE */
    WORD port = ch->port ? ch->port : h->secure ? 443 : 80;
    std::string host = ch->host.find(':') != std::string::npos && ch->host[0] != '[' ? "[" + ch->host + "]" : ch->host;
    std::string path = object.empty() ? "/" : object[0] == '/' ? object : "/" + object;
    bool def = port == (h->secure ? 443 : 80);
    h->url = std::string(h->secure ? "https://" : "http://") + host + (def ? "" : ":" + std::to_string(port)) + tt_http_escape_path(path);
    if (!referrer.empty()) h->headers.emplace_back("Referer", referrer);
    if (!accept.empty()) h->headers.emplace_back("Accept", accept);
    if (flags & 0x80000000 /* RELOAD */) { h->headers.emplace_back("Cache-Control", "no-cache"); h->headers.emplace_back("Pragma", "no-cache"); }
    publish(h.get());
    created(h.get());
    TT_TRACE("WinINet: %s %s\n", h->verb.c_str(), h->url.c_str());
    return h;
}
static void *open_request(void *c, const std::string &verb, const std::string &object, const std::string &referrer, const std::string &accept, DWORD flags, DWORD_PTR ctx)
{
    href ch = get(c, K_CONNECT);
    if (!ch) return nullptr;
    href h = open_request_from(ch.get(), verb, object, referrer, accept, flags, ctx);
    return h ? h->self : nullptr;
}
template <class C> static std::string accept_list(const C *const *types)
{
    std::string r;
    for (int i = 0; types && types[i]; i++) { std::string t = sizeof(C) == 1 ? a8((const char *)types[i]) : u8((const WCHAR *)types[i]); if (!t.empty()) r += (r.empty() ? "" : ", ") + t; }
    return r;
}
static WINAPI HANDLE tt_HttpOpenRequestW(HANDLE c, const WCHAR *verb, const WCHAR *obj, const WCHAR *ver, const WCHAR *ref, const WCHAR **acc, DWORD f, DWORD_PTR ctx)
{ (void)ver; return open_request(c, u8(verb), u8(obj), u8(ref), accept_list(acc), f, ctx); }
static WINAPI HANDLE tt_HttpOpenRequestA(HANDLE c, const char *verb, const char *obj, const char *ver, const char *ref, const char **acc, DWORD f, DWORD_PTR ctx)
{ (void)ver; return open_request(c, a8(verb), a8(obj), a8(ref), accept_list(acc), f, ctx); }

static BOOL add_headers(void *r, const std::string &text, DWORD mod)
{
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    if (!tt_http_add_headers(h->headers, text, mod)) { tt_set_last_error(mod & 0x10000000 ? ERROR_HTTP_HEADER_ALREADY_EXISTS : ERR(153)); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_HttpAddRequestHeadersW(HANDLE r, const WCHAR *hd, DWORD n, DWORD mod) { return add_headers(r, u8(hd, n == (DWORD)-1 ? -1 : (int)n), mod); }
static WINAPI BOOL tt_HttpAddRequestHeadersA(HANDLE r, const char *hd, DWORD n, DWORD mod) { return add_headers(r, araw(hd, n == (DWORD)-1 ? -1 : (int)n), mod); }

static BOOL send_request(void *r, const std::string &hdrs, const void *opt, DWORD optlen)
{
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    if (!start(h.get(), hdrs, opt, optlen, optlen)) return FALSE;
    inet *hp = h.get();
    return run(hp, [hp] { return finish_send(hp); });
}
static WINAPI BOOL tt_HttpSendRequestW(HANDLE r, const WCHAR *hd, DWORD n, void *opt, DWORD optlen) { return send_request(r, u8(hd, n == (DWORD)-1 || !hd ? -1 : (int)n), opt, optlen); }
static WINAPI BOOL tt_HttpSendRequestA(HANDLE r, const char *hd, DWORD n, void *opt, DWORD optlen) { return send_request(r, araw(hd, n == (DWORD)-1 || !hd ? -1 : (int)n), opt, optlen); }

/* HttpSendRequestEx / InternetWriteFile / HttpEndRequest: a body written in pieces */
template <class C> struct inet_buffers { DWORD dwStructSize; inet_buffers *Next; const C *lpcszHeader; DWORD dwHeadersLength, dwHeadersTotal; void *lpvBuffer; DWORD dwBufferLength, dwBufferTotal, dwOffsetLow, dwOffsetHigh; };
template <class C> static BOOL send_ex(void *r, inet_buffers<C> *in)
{
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    std::string hd;
    if (in && in->lpcszHeader) hd = sizeof(C) == 1 ? araw((const char *)in->lpcszHeader, in->dwHeadersLength ? (int)in->dwHeadersLength : -1) : u8((const WCHAR *)in->lpcszHeader, in->dwHeadersLength ? (int)in->dwHeadersLength : -1);
    DWORD total = in ? in->dwBufferTotal : 0, first = in && in->lpvBuffer ? in->dwBufferLength : 0;
    if (total < first) total = first;
    if (!start(h.get(), hd, in ? in->lpvBuffer : nullptr, first, total)) return FALSE;
    inet *hp = h.get();
    return run(hp, [hp] { notify(hp, 30, nullptr, 0); return (DWORD)0; });
}
static WINAPI BOOL tt_HttpSendRequestExW(HANDLE r, inet_buffers<WCHAR> *in, void *out, DWORD f, DWORD_PTR c) { (void)out; (void)f; (void)c; return send_ex(r, in); }
static WINAPI BOOL tt_HttpSendRequestExA(HANDLE r, inet_buffers<char> *in, void *out, DWORD f, DWORD_PTR c) { (void)out; (void)f; (void)c; return send_ex(r, in); }
static WINAPI BOOL tt_InternetWriteFile(HANDLE r, const void *buf, DWORD n, DWORD *written)
{
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    if (!h->req || !h->req->started) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_STATE); return FALSE; }
    tt_http_write(h->req, buf, n);
    if (written) *written = n;
    return TRUE;
}
static BOOL end_request(void *r)
{
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    if (!h->req || !h->req->started) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_STATE); return FALSE; }
    inet *hp = h.get();
    return run(hp, [hp] { return finish_send(hp); });
}
static WINAPI BOOL tt_HttpEndRequestW(HANDLE r, void *out, DWORD f, DWORD_PTR c) { (void)out; (void)f; (void)c; return end_request(r); }
static WINAPI BOOL tt_HttpEndRequestA(HANDLE r, void *out, DWORD f, DWORD_PTR c) { (void)out; (void)f; (void)c; return end_request(r); }

/* ---- reading ---- */
static bool ready(inet *h) { if (!h->req || !h->req->started) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_STATE); return false; } return true; }
static WINAPI BOOL tt_InternetReadFile(HANDLE r, void *buf, DWORD n, DWORD *got)
{
    href h = get(r, K_REQUEST);
    if (!h || !ready(h.get())) return FALSE;
    if (!got) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *got = 0;
    if (h->async && n && tt_http_avail(h->req, false)) { long k = tt_http_read(h->req, buf, n, false); *got = k > 0 ? (DWORD)k : 0; return TRUE; }
    inet *hp = h.get();
    return run(hp, [hp, buf, n, got] {
        long k = tt_http_read(hp->req, buf, n, !hp->async);
        if (k < 0) return map_err(tt_http_get_err(hp->req));
        *got = (DWORD)k;
        return (DWORD)0;
    });
}
static BOOL read_ex(void *r, inet_buffers<char> *b, DWORD flags)
{
    href h = get(r, K_REQUEST);
    if (!h || !ready(h.get())) return FALSE;
    if (!b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD n = b->dwBufferLength;
    if ((flags & 8 /* IRF_NO_WAIT */) || (h->async && tt_http_avail(h->req, false))) {
        size_t k = tt_http_avail(h->req, false);
        long got = k ? tt_http_read(h->req, b->lpvBuffer, n, false) : 0;
        b->dwBufferLength = got > 0 ? (DWORD)got : 0;
        return TRUE;
    }
    inet *hp = h.get();
    return run(hp, [hp, b, n] {
        long k = tt_http_read(hp->req, b->lpvBuffer, n, !hp->async);
        if (k < 0) return map_err(tt_http_get_err(hp->req));
        b->dwBufferLength = (DWORD)k;
        return (DWORD)0;
    });
}
static WINAPI BOOL tt_InternetReadFileExA(HANDLE r, inet_buffers<char> *b, DWORD f, DWORD_PTR c) { (void)c; return read_ex(r, b, f); }
static WINAPI BOOL tt_InternetReadFileExW(HANDLE r, inet_buffers<char> *b, DWORD f, DWORD_PTR c) { (void)c; return read_ex(r, b, f); }
static WINAPI BOOL tt_InternetQueryDataAvailable(HANDLE r, DWORD *avail, DWORD flags, DWORD_PTR ctx)
{
    (void)flags; (void)ctx;
    href h = get(r, K_REQUEST);
    if (!h || !ready(h.get())) return FALSE;
    size_t k = tt_http_avail(h->req, false);
    if (k || tt_http_is_done(h->req)) { if (avail) *avail = (DWORD)(k > 0xFFFFFFFFu ? 0xFFFFFFFFu : k); return TRUE; }
    if (!h->async) { k = tt_http_avail(h->req, true); if (avail) *avail = (DWORD)k; return TRUE; }
    inet *hp = h.get();
    hp->busy++;
    if (!post_job(hp, [hp, avail] {
        size_t a = tt_http_avail(hp->req, true);
        if (avail) *avail = (DWORD)a;
        complete(hp, 1, (DWORD)a);   /* WinINet reports the byte count in dwError */
        hp->busy--;
    })) {
        hp->busy--;
        tt_set_last_error(6 /* ERROR_INVALID_HANDLE */);
        return FALSE;
    }
    tt_set_last_error(ERROR_IO_PENDING);
    return FALSE;
}
/* Windows moves within the cache entry of a response; responses are streamed, never cached here, which is
 * Windows' answer for a request made with INTERNET_FLAG_NO_CACHE_WRITE: ERROR_INTERNET_INVALID_OPERATION.
 * shortcut: no seeking at all; upgrade (keep the body) when a program needs to re-read a response */
static WINAPI DWORD tt_InternetSetFilePointer(HANDLE r, LONG dist, LONG *high, DWORD method, DWORD_PTR ctx)
{
    (void)dist; (void)high; (void)ctx;
    if (!get(r, K_REQUEST)) return (DWORD)-1;
    if (method > 2 /* FILE_END */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (DWORD)-1; }
    tt_set_last_error(ERR(16) /* ERROR_INTERNET_INVALID_OPERATION */);
    return (DWORD)-1;
}

/* ---- headers ---- */
static std::vector<WCHAR> utf8_to_w(const std::string &s)
{
    std::vector<WCHAR> out;
    size_t pos = 0;
    while (pos < s.size()) {
        size_t nul = s.find('\0', pos);
        size_t end = nul == std::string::npos ? s.size() : nul;
        if (end > pos) {
            tt::U16 w(s.data() + pos, (int)(end - pos));
            if (w.c_str()) {
                size_t wl = tt_wcslen(w.c_str());
                out.insert(out.end(), w.c_str(), w.c_str() + wl);
            }
        }
        if (nul == std::string::npos) break;
        out.push_back(0);
        pos = nul + 1;
    }
    return out;
}
template <class C> static BOOL put_string(const std::string &s, void *buf, DWORD *len)
{
    if (!len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if constexpr (sizeof(C) == 1) {
        size_t chars = s.size(), need = chars + 1;
        if (!buf || *len < need) { *len = (DWORD)need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        char *o = (char *)buf;
        if (chars) memcpy(o, s.data(), chars);
        o[chars] = 0;
        *len = (DWORD)chars;
        return TRUE;
    } else {
        std::vector<WCHAR> w = utf8_to_w(s);
        size_t chars = w.size(), need = (chars + 1) * sizeof(WCHAR);
        if (!buf || *len < need) { *len = (DWORD)need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        WCHAR *o = (WCHAR *)buf;
        if (chars) memcpy(o, w.data(), chars * sizeof(WCHAR));
        o[chars] = 0;
        *len = (DWORD)(chars * sizeof(WCHAR));
        return TRUE;
    }
}
template <class C> static BOOL query_info(void *r, DWORD level, void *buf, DWORD *len, DWORD *index)
{
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    bool reqh = level & 0x80000000u;
    if (!reqh && (!h->req || !h->req->started || !tt_http_headers_done(h->req))) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_STATE); return FALSE; }
    std::string custom;
    if ((level & 0xFFFF) == 0xFFFF && buf) custom = sizeof(C) == 1 ? araw((const char *)buf) : u8((const WCHAR *)buf);
    tt_http_req tmp;
    tt_http_req *q = h->req;
    if (reqh && (!q || !q->started)) { tmp.method = h->verb; tmp.url = h->url; tmp.headers = h->headers; q = &tmp; }
    else if (reqh) { pthread_mutex_lock(&q->mu); q->headers = h->headers; pthread_mutex_unlock(&q->mu); }
    DWORD idx = index ? *index : 0;
    std::string v;
    int rc = tt_http_query(q, level, custom.c_str(), &idx, v);
    if (rc) { tt_set_last_error(rc == 2 ? ERROR_HTTP_INVALID_QUERY_REQUEST : ERROR_HTTP_HEADER_NOT_FOUND); return FALSE; }
    BOOL ok;
    if (level & 0x20000000u) {   /* FLAG_NUMBER */
        if (!buf || !len || *len < 4) { if (len) *len = 4; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        *(DWORD *)buf = (DWORD)strtoul(v.c_str(), nullptr, 10); *len = 4; ok = TRUE;
    } else if (level & 0x08000000u) {   /* FLAG_NUMBER64 */
        if (!buf || !len || *len < 8) { if (len) *len = 8; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        uint64_t n = strtoull(v.c_str(), nullptr, 10); memcpy(buf, &n, 8); *len = 8; ok = TRUE;
    } else if (level & 0x40000000u) {   /* FLAG_SYSTEMTIME */
        if (!buf || !len || *len < sizeof(tt_systemtime)) { if (len) *len = sizeof(tt_systemtime); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_http_parse_date(v.c_str(), (tt_systemtime *)buf)) { tt_set_last_error(ERROR_HTTP_INVALID_QUERY_REQUEST); return FALSE; }
        *len = sizeof(tt_systemtime); ok = TRUE;
    } else ok = put_string<C>(v, buf, len);
    if (ok && index) *index = idx;
    return ok;
}
static WINAPI BOOL tt_HttpQueryInfoW(HANDLE r, DWORD level, void *buf, DWORD *len, DWORD *index) { return query_info<WCHAR>(r, level, buf, len, index); }
static WINAPI BOOL tt_HttpQueryInfoA(HANDLE r, DWORD level, void *buf, DWORD *len, DWORD *index) { return query_info<char>(r, level, buf, len, index); }

/* ---- options ---- */
template <class C> static BOOL query_option(void *hh, DWORD opt, void *buf, DWORD *len)
{
    if (!len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto dword = [&](DWORD v) -> BOOL {
        if (!buf || *len < 4) { *len = 4; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        *(DWORD *)buf = v; *len = 4; return TRUE;
    };
    if (opt == 50 /* CONNECTED_STATE */) {
        if (!buf || *len < 8) { *len = 8; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        ((DWORD *)buf)[0] = host_online() ? 1 : 2; ((DWORD *)buf)[1] = 0; *len = 8; return TRUE;
    }
    if (opt == 40 /* VERSION */ || opt == 59 /* HTTP_VERSION */) {
        if (!buf || *len < 8) { *len = 8; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        ((DWORD *)buf)[0] = 1; ((DWORD *)buf)[1] = opt == 40 ? 2 : 1; *len = 8; return TRUE;
    }
    if (opt == 73 || opt == 74) return dword(opt == 73 ? 2 : 4);   /* MAX_CONNS_PER_(1_0_)SERVER */
    if (!hh) { tt_set_last_error(ERROR_INTERNET_INVALID_OPTION); return FALSE; }
    href h = get(hh);
    if (!h) return FALSE;
    switch (opt) {
    case 9: return dword(h->kind == K_SESSION ? 1 : h->kind == K_CONNECT ? 4 : 13);   /* HANDLE_TYPE: INTERNET, CONNECT_HTTP, HTTP_REQUEST */
    case 2: return dword((DWORD)h->connect_ms);
    case 5: case 6: return dword((DWORD)h->recv_ms);
    case 23: return dword(0);   /* REQUEST_FLAGS */
    case 31: return dword((h->secure ? 1 /* SECURE */ | 0x20000000 /* STRENGTH_STRONG */ : 0) | h->sec_flags);
    case 45: if (!buf || *len < sizeof(DWORD_PTR)) { *len = sizeof(DWORD_PTR); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
             *(DWORD_PTR *)buf = h->ctx; *len = sizeof(DWORD_PTR); return TRUE;
    case 34: { std::string u = h->kind == K_REQUEST ? (h->req && h->req->started ? tt_http_effective_url(h->req) : h->url) : ""; return put_string<C>(sizeof(C) == 1 ? ua8(u) : u, buf, len); }
    case 41: { inet *s = session_of(h.get()); std::string a = s ? s->agent : ""; return put_string<C>(sizeof(C) == 1 ? ua8(a) : a, buf, len); }
    case 65: return dword(h->decoding);
    }
    tt_set_last_error(ERROR_INTERNET_INVALID_OPTION);
    return FALSE;
}
static WINAPI BOOL tt_InternetQueryOptionW(HANDLE h, DWORD opt, void *buf, DWORD *len) { return query_option<WCHAR>(h, opt, buf, len); }
static WINAPI BOOL tt_InternetQueryOptionA(HANDLE h, DWORD opt, void *buf, DWORD *len) { return query_option<char>(h, opt, buf, len); }
template <class C> static BOOL set_option(void *hh, DWORD opt, void *buf, DWORD len)
{
    href h = hh ? get(hh) : href{};
    if (hh && !h) return FALSE;
    DWORD v = buf && len >= 4 ? *(DWORD *)buf : 0;
    if (!h) return TRUE;   /* process-wide settings (proxy refresh, connection limits...) */
    switch (opt) {
    case 2: h->connect_ms = v; break;
    case 6: h->recv_ms = v; break;
    case 31: h->sec_flags = v; break;
    case 45: if (buf && len >= sizeof(DWORD_PTR)) h->ctx = *(DWORD_PTR *)buf; else if (buf) h->ctx = v; break;
    case 65: h->decoding = v != 0; break;
    case 41: if (inet *s = session_of(h.get())) s->agent = sizeof(C) == 1 ? a8((const char *)buf) : u8((const WCHAR *)buf); break;
    }
    return TRUE;
}
static WINAPI BOOL tt_InternetSetOptionW(HANDLE h, DWORD opt, void *buf, DWORD len) { return set_option<WCHAR>(h, opt, buf, len); }
static WINAPI BOOL tt_InternetSetOptionA(HANDLE h, DWORD opt, void *buf, DWORD len) { return set_option<char>(h, opt, buf, len); }
static WINAPI BOOL tt_InternetSetOptionExW(HANDLE h, DWORD opt, void *buf, DWORD len, DWORD f) { (void)f; return set_option<WCHAR>(h, opt, buf, len); }
static WINAPI BOOL tt_InternetSetOptionExA(HANDLE h, DWORD opt, void *buf, DWORD len, DWORD f) { (void)f; return set_option<char>(h, opt, buf, len); }

static void *set_callback(void *hh, void *cb)
{
    href h = get(hh);
    if (!h) return (void *)(LONG_PTR)-1;   /* INTERNET_INVALID_STATUS_CALLBACK */
    void *old = (void *)h->cb;
    h->cb = (status_cb)cb;
    return old;
}
static WINAPI void *tt_InternetSetStatusCallbackW(HANDLE h, void *cb) { return set_callback(h, cb); }
static WINAPI void *tt_InternetSetStatusCallbackA(HANDLE h, void *cb) { return set_callback(h, cb); }
static WINAPI void *tt_InternetSetStatusCallback(HANDLE h, void *cb) { return set_callback(h, cb); }

static WINAPI BOOL tt_InternetCloseHandle(HANDLE hh)
{
    inet *h = detach(hh);
    if (!h) return FALSE;
    if (h->req) tt_http_cancel(h->req);
    pthread_mutex_lock(&h->mu);
    h->closing_worker = true;
    tt_http_worker *w = h->worker;
    h->worker = nullptr;
    pthread_mutex_unlock(&h->mu);
    auto release = [h, w] {
        void *self = h->self;
        notify(h, 70 /* HANDLE_CLOSING */, &self, sizeof self);
        delete w;
        unref(h);
    };
    if (w) w->finish(release); else release();
    return TRUE;
}

/* ---- InternetOpenUrl ---- */
static void *open_url(void *s, const std::string &url, const std::string &hdrs, DWORD flags, DWORD_PTR ctx)
{
    href sh = get(s, K_SESSION);
    if (!sh) return nullptr;
    tt_url_parts p;
    if (!tt_url_split(url.c_str(), url.size(), p)) { tt_set_last_error(ERROR_INTERNET_INVALID_URL); return nullptr; }
    std::string scheme = url.substr(0, p.scheme[1]);
    for (char &c : scheme) c = (char)tolower((unsigned char)c);
    if (scheme != "http" && scheme != "https") { TT_FIXME("InternetOpenUrl: %s not implemented\n", scheme.c_str()); tt_set_last_error(ERROR_INTERNET_UNRECOGNIZED_SCHEME); return nullptr; }
    inet *c = create_internal(K_CONNECT, sh.get(), ctx);
    c->host = url.substr(p.host[0], p.host[1] - p.host[0]);
    if (c->host.size() > 1 && c->host[0] == '[') c->host = c->host.substr(1, c->host.size() - 2);
    c->port = p.port[1] > p.port[0] ? (WORD)atoi(url.c_str() + p.port[0]) : 0;
    c->user = url.substr(p.user[0], p.user[1] - p.user[0]); c->pass = url.substr(p.pass[0], p.pass[1] - p.pass[0]);
    std::string obj = url.substr(p.path[0], p.extra[0] - p.path[0]) + url.substr(p.extra[0], url.find('#', p.extra[0]) - p.extra[0]);
    href h = open_request_from(c, "GET", obj, "", "", flags | (scheme == "https" ? 0x00800000 : 0), ctx);
    unref(c);   /* h owns the only ref to internal K_CONNECT now (freed on h's close or failure) */
    if (!h) return nullptr;
    if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) { tt_set_last_error(ERR(17) /* OPERATION_CANCELLED */); return nullptr; }
    if (!start(h.get(), hdrs, nullptr, 0, 0)) {
        DWORD err = tt_get_last_error();
        tt_InternetCloseHandle(h->self);
        tt_set_last_error(err);
        return nullptr;
    }
    if (!h->async) {
        DWORD e = finish_send(h.get());
        if (e) { tt_InternetCloseHandle(h->self); tt_set_last_error(e); return nullptr; }
        return h->self;
    }
    inet *hp = h.get();
    void *ret = hp->self;
    hp->busy++;
    if (!post_job(hp, [hp, ret] { DWORD e = finish_send(hp); complete(hp, e ? 0 : (DWORD_PTR)ret, e); hp->busy--; })) {
        hp->busy--;
        tt_InternetCloseHandle(ret);
        tt_set_last_error(ERROR_INTERNET_INTERNAL_ERROR);
        return nullptr;
    }
    tt_set_last_error(ERROR_IO_PENDING);
    return nullptr;
}
static WINAPI HANDLE tt_InternetOpenUrlW(HANDLE s, const WCHAR *u, const WCHAR *h, DWORD n, DWORD f, DWORD_PTR c) { return open_url(s, u8(u), u8(h, n == (DWORD)-1 || !h ? -1 : (int)n), f, c); }
static WINAPI HANDLE tt_InternetOpenUrlA(HANDLE s, const char *u, const char *h, DWORD n, DWORD f, DWORD_PTR c) { return open_url(s, a8(u), araw(h, n == (DWORD)-1 || !h ? -1 : (int)n), f, c); }

/* ---- URL cracking ---- */
template <class C> using url_components = tt_url_components<C>;
template <class C> static size_t clen(const C *s) { size_t n = 0; while (s[n]) n++; return n; }
static int scheme_id(const std::string &s, bool winhttp)
{
    if (winhttp) return s == "http" ? 1 : s == "https" ? 2 : s == "ftp" ? 3 : s == "socks" ? 4 : 0;
    static const char *const names[] = { "", "ftp", "gopher", "http", "https", "file", "news", "mailto", "socks", "javascript", "vbscript", "res" };
    for (int i = 1; i < 12; i++) if (s == names[i]) return i;
    return -1;   /* INTERNET_SCHEME_UNKNOWN */
}
/* shared with winhttp.cpp: 0 ok, else a Windows error */
template <class C> DWORD tt_crack_url(const C *url, DWORD n, DWORD flags, tt_url_components<C> *uc, bool winhttp)
{
    if (!url || !uc || uc->dwStructSize != sizeof *uc) return ERROR_INVALID_PARAMETER;
    if (!n) n = (DWORD)clen(url);
    tt_url_parts p;
    if (!tt_url_split(url, n, p)) return winhttp ? 12006 : ERROR_INTERNET_UNRECOGNIZED_SCHEME;
    std::string scheme; for (size_t i = p.scheme[0]; i < p.scheme[1]; i++) scheme += (char)tolower((int)(unsigned)url[i]);
    uc->nScheme = scheme_id(scheme, winhttp);
    if (winhttp && !uc->nScheme) return 12006;   /* ERROR_WINHTTP_UNRECOGNIZED_SCHEME */
    bool decode = flags & (0x10000000 | 0x80000000);   /* ICU_DECODE, ICU_ESCAPE */
    bool shortbuf = false;
    auto put = [&](C *&ptr, DWORD &len, const size_t *c, bool may_decode) {
        if (!ptr && !len) return;
        size_t k = c[1] - c[0];
        if (!ptr) { ptr = (C *)(url + c[0]); len = (DWORD)k; return; }
        std::vector<C> v(url + c[0], url + c[1]);
        if (decode && may_decode) {
            std::vector<C> d;
            for (size_t i = 0; i < v.size(); i++) {
                if (v[i] == '%' && i + 2 < v.size() + 0 && isxdigit((int)(unsigned)v[i + 1]) && isxdigit((int)(unsigned)v[i + 2])) {
                    char hx[3] = { (char)v[i + 1], (char)v[i + 2], 0 }; d.push_back((C)strtol(hx, nullptr, 16)); i += 2;
                } else d.push_back(v[i]);
            }
            v.swap(d);
        }
        if (len < v.size() + 1) { len = (DWORD)v.size() + 1; shortbuf = true; return; }
        for (size_t i = 0; i < v.size(); i++) ptr[i] = v[i];
        ptr[v.size()] = 0; len = (DWORD)v.size();
    };
    put(uc->lpszScheme, uc->dwSchemeLength, p.scheme, false);
    put(uc->lpszHostName, uc->dwHostNameLength, p.host, false);
    put(uc->lpszUserName, uc->dwUserNameLength, p.user, true);
    put(uc->lpszPassword, uc->dwPasswordLength, p.pass, true);
    /* WinHTTP: without the extra info asked for, the path carries it (EdgeUpdate cracks its URLs into host and path
     * only and lost "?action=batchupdates": HTTP 400 from Microsoft's update service) */
    size_t path_extra[2] = { p.path[0], p.extra[1] > p.extra[0] ? p.extra[1] : p.path[1] };
    bool merge = winhttp && !uc->lpszExtraInfo && !uc->dwExtraInfoLength;
    put(uc->lpszUrlPath, uc->dwUrlPathLength, merge ? path_extra : p.path, true);
    put(uc->lpszExtraInfo, uc->dwExtraInfoLength, p.extra, true);
    if (p.port[1] > p.port[0]) { unsigned v = 0; for (size_t i = p.port[0]; i < p.port[1]; i++) v = v * 10 + (unsigned)(url[i] - '0'); uc->nPort = (WORD)v; }
    else uc->nPort = scheme == "https" ? 443 : scheme == "http" ? 80 : scheme == "ftp" ? 21 : scheme == "gopher" ? 70 : 0;
    if (shortbuf) return ERROR_INSUFFICIENT_BUFFER;
    return 0;
}
template DWORD tt_crack_url<WCHAR>(const WCHAR *, DWORD, DWORD, tt_url_components<WCHAR> *, bool);
template DWORD tt_crack_url<char>(const char *, DWORD, DWORD, tt_url_components<char> *, bool);
static WINAPI BOOL tt_InternetCrackUrlW(const WCHAR *url, DWORD n, DWORD flags, url_components<WCHAR> *uc)
{ DWORD e = tt_crack_url(url, n, flags, uc, false); if (e) { tt_set_last_error(e); return FALSE; } return TRUE; }
static WINAPI BOOL tt_InternetCrackUrlA(const char *url, DWORD n, DWORD flags, url_components<char> *uc)
{ DWORD e = tt_crack_url(url, n, flags, uc, false); if (e) { tt_set_last_error(e); return FALSE; } return TRUE; }
/* InternetCreateUrl: components back into a URL */
template <class C> static std::string comp(const C *s, DWORD n) { if (!s) return ""; if (!n) n = (DWORD)clen(s); return sizeof(C) == 1 ? a8((const char *)s, (int)n) : u8((const WCHAR *)s, (int)n); }
template <class C> static BOOL create_url(url_components<C> *uc, DWORD flags, C *out, DWORD *len)
{
    (void)flags;
    if (!uc || !len || uc->dwStructSize != sizeof *uc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string scheme = comp(uc->lpszScheme, uc->dwSchemeLength);
    if (scheme.empty()) scheme = uc->nScheme == 4 ? "https" : uc->nScheme == 1 ? "ftp" : "http";
    std::string u = scheme + "://", user = comp(uc->lpszUserName, uc->dwUserNameLength), pass = comp(uc->lpszPassword, uc->dwPasswordLength);
    if (!user.empty()) u += user + (pass.empty() ? "" : ":" + pass) + "@";
    u += comp(uc->lpszHostName, uc->dwHostNameLength);
    int def = scheme == "https" ? 443 : scheme == "http" ? 80 : scheme == "ftp" ? 21 : 0;
    if (uc->nPort && uc->nPort != def) u += ":" + std::to_string(uc->nPort);
    std::string path = comp(uc->lpszUrlPath, uc->dwUrlPathLength);
    if (!path.empty() && path[0] != '/') u += "/";
    u += path + comp(uc->lpszExtraInfo, uc->dwExtraInfoLength);
    std::vector<C> w;
    if (sizeof(C) == 1) { std::string a = ua8(u); w.assign(a.begin(), a.end()); }
    else { tt::U16 x(u.c_str()); for (const WCHAR *q = x.c_str(); q && *q; q++) w.push_back((C)*q); }
    /* *len counts characters on input and on success (without the NUL), but the size it asks for is in
     * bytes, NUL included: InternetCreateUrlW wants twice the characters (MSDN; Windows' own A version
     * halves it) */
    if (!out || *len < w.size() + 1) { *len = (DWORD)((w.size() + 1) * sizeof(C)); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    for (size_t i = 0; i < w.size(); i++) out[i] = w[i];
    out[w.size()] = 0; *len = (DWORD)w.size();
    return TRUE;
}
static WINAPI BOOL tt_InternetCreateUrlW(url_components<WCHAR> *uc, DWORD f, WCHAR *out, DWORD *len) { return create_url(uc, f, out, len); }
static WINAPI BOOL tt_InternetCreateUrlA(url_components<char> *uc, DWORD f, char *out, DWORD *len) { return create_url(uc, f, out, len); }

/* ---- cookies ---- */
static BOOL set_cookie(const std::string &url, const std::string &name, const std::string &data)
{
    if (url.empty() || data.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_http_set_cookie(tt_http_share_global(), url.c_str(), (name.empty() ? data : name + "=" + data).c_str());
    return TRUE;
}
static WINAPI BOOL tt_InternetSetCookieW(const WCHAR *u, const WCHAR *n, const WCHAR *d) { return set_cookie(u8(u), u8(n), u8(d)); }
static WINAPI BOOL tt_InternetSetCookieA(const char *u, const char *n, const char *d) { return set_cookie(a8(u), a8(n), a8(d)); }
static WINAPI DWORD tt_InternetSetCookieExW(const WCHAR *u, const WCHAR *n, const WCHAR *d, DWORD f, DWORD_PTR r) { (void)f; (void)r; return set_cookie(u8(u), u8(n), u8(d)) ? 1 /* COOKIE_STATE_ACCEPT */ : 0; }
static WINAPI DWORD tt_InternetSetCookieExA(const char *u, const char *n, const char *d, DWORD f, DWORD_PTR r) { (void)f; (void)r; return set_cookie(a8(u), a8(n), a8(d)) ? 1 : 0; }
template <class C> static BOOL get_cookie(const std::string &url, const std::string &name, C *out, DWORD *len)
{
    if (url.empty() || !len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string all = tt_http_get_cookies(tt_http_share_global(), url.c_str()), v;
    if (!name.empty()) {   /* only that cookie */
        size_t a = 0;
        while (a < all.size()) { size_t e = all.find("; ", a); std::string kv = all.substr(a, e == std::string::npos ? std::string::npos : e - a); if (!kv.compare(0, name.size() + 1, name + "=")) { v = kv; break; } if (e == std::string::npos) break; a = e + 2; }
    } else v = all;
    if (v.empty()) { tt_set_last_error(ERROR_NO_MORE_ITEMS); return FALSE; }
    std::vector<C> w;
    if (sizeof(C) == 1) { std::string a = ua8(v); w.assign(a.begin(), a.end()); } else { tt::U16 x(v.c_str()); for (const WCHAR *q = x.c_str(); q && *q; q++) w.push_back((C)*q); }
    /* like InternetCreateUrl: the size asked for is in bytes (NUL included), the size returned with the
     * cookie in characters, here NUL included (Windows: "A=B" gives 4, from W 8 for a NULL buffer) */
    if (!out) { *len = (DWORD)((w.size() + 1) * sizeof(C)); return TRUE; }
    if (*len < w.size() + 1) { *len = (DWORD)((w.size() + 1) * sizeof(C)); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    for (size_t i = 0; i < w.size(); i++) out[i] = w[i];
    out[w.size()] = 0; *len = (DWORD)(w.size() + 1);
    return TRUE;
}
static WINAPI BOOL tt_InternetGetCookieW(const WCHAR *u, const WCHAR *n, WCHAR *d, DWORD *len) { return get_cookie(u8(u), u8(n), d, len); }
static WINAPI BOOL tt_InternetGetCookieA(const char *u, const char *n, char *d, DWORD *len) { return get_cookie(a8(u), a8(n), d, len); }
static WINAPI BOOL tt_InternetGetCookieExW(const WCHAR *u, const WCHAR *n, WCHAR *d, DWORD *len, DWORD f, void *r) { (void)f; (void)r; return get_cookie(u8(u), u8(n), d, len); }
static WINAPI BOOL tt_InternetGetCookieExA(const char *u, const char *n, char *d, DWORD *len, DWORD f, void *r) { (void)f; (void)r; return get_cookie(a8(u), a8(n), d, len); }

/* ---- small things ---- */
static WINAPI BOOL tt_InternetGetLastResponseInfoW(DWORD *err, WCHAR *buf, DWORD *len) { if (err) *err = 0; if (buf && len && *len) buf[0] = 0; if (len) *len = 0; return TRUE; }
static WINAPI BOOL tt_InternetGetLastResponseInfoA(DWORD *err, char *buf, DWORD *len) { if (err) *err = 0; if (buf && len && *len) buf[0] = 0; if (len) *len = 0; return TRUE; }
/* InternetErrorDlg: the dialog for an error of a request. Certificate errors and the redirect/POST security
 * warnings ask the user (a message box); a "yes" with FLAGS_ERROR_UI_FLAGS_CHANGE_OPTIONS lets the request ignore
 * that certificate problem when it is resent. FLAGS_ERROR_UI_FLAGS_NO_UI answers without asking, as Windows does.
 * shortcut: no credentials dialog, so 401/407 end as "cancelled" (ERROR_CANCELLED); upgrade with a CredUI prompt. */
static WINAPI DWORD tt_InternetErrorDlg(HANDLE w, HANDLE r, DWORD e, DWORD f, void **d)
{
    (void)d;
    enum : DWORD { FILTER_FOR_ERRORS = 0x1, CHANGE_OPTIONS = 0x2, NO_UI = 0x8, CANCELLED = 1223 };
    if (!w && !(f & NO_UI)) return 6;   /* ERROR_INVALID_HANDLE: a dialog needs an owner */
    href h;
    if (r) {
        h = get(r);
        if (!h) return 6;
        if (h->kind != K_REQUEST) return 0;   /* Windows (Wine's tests, run on Windows) */
    }
    typedef int (WINAPI *mbox_t)(HANDLE, const WCHAR *, const WCHAR *, UINT);
    auto ask = [w](const char16_t *text, UINT type) {
        mbox_t mb = (mbox_t)tt_builtin_lookup("user32", "MessageBoxW");
        int a = mb ? mb(w, (const WCHAR *)text, (const WCHAR *)u"Security Alert", type | 0x30 /* MB_ICONWARNING */) : 2;
        return a == 1 /* IDOK */ || a == 6 /* IDYES */;
    };
    switch (e) {
    case 0: case ERR(14):   /* ERROR_INTERNET_INCORRECT_PASSWORD */
        if (!e && !(f & FILTER_FOR_ERRORS)) return 0;
        if (!h) return ERROR_INVALID_PARAMETER;
        if (h->req && h->req->started) {
            long st = tt_http_status(h->req);
            if (st == 401 || st == 407) {
                TT_TRACE("InternetErrorDlg: no credentials dialog, cancelled\n");
                return CANCELLED;
            }
        }
        return 0;
    case ERR(37): case ERR(38): case ERR(45): case ERR(55): case ERR(57): case ERR(169): case ERR(170): {
        /* CERT_DATE_INVALID, CERT_CN_INVALID, INVALID_CA, SEC_CERT_ERRORS, SEC_CERT_REV_FAILED, SEC_INVALID_CERT, SEC_CERT_REVOKED */
        if (f & NO_UI) return CANCELLED;
        if (!h) return 6;
        if (!ask(u"There is a problem with this site's security certificate.\n\nDo you want to proceed?", 0x4 /* MB_YESNO */)) return CANCELLED;
        if (f & CHANGE_OPTIONS) h->sec_flags |= 0x3380;   /* SECURITY_FLAG_IGNORE_REVOCATION/UNKNOWN_CA/WRONG_USAGE/CN_INVALID/DATE_INVALID */
        return 0;
    }
    case ERR(39): case ERR(40): case ERR(42): case ERR(43):
        /* HTTP_TO_HTTPS_ON_REDIR, HTTPS_TO_HTTP_ON_REDIR, CHG_POST_IS_NON_SECURE, POST_IS_NON_SECURE: a warning to
         * confirm; without UI it passes */
        if (f & NO_UI) return 0;
        return ask(u"The connection changes between secure and unsecure.\n\nDo you want to continue?", 0x1 /* MB_OKCANCEL */) ? 0u : (DWORD)CANCELLED;
    case ERR(41): case ERR(52): case ERR(168):
        /* MIXED_SECURITY, HTTPS_HTTP_SUBMIT_REDIR, REDIRECT_NEEDS_CONFIRMATION: without UI the answer is no */
        if (f & NO_UI) return CANCELLED;
        return ask(u"The connection changes between secure and unsecure.\n\nDo you want to continue?", 0x1 /* MB_OKCANCEL */) ? 0u : (DWORD)CANCELLED;
    case ERR(161):   /* HTTP_COOKIE_NEEDS_CONFIRMATION; shortcut: no cookie dialog, always declined */
        return ERR(162);
    case ERR(44): case ERR(53):   /* CLIENT_AUTH_CERT_NEEDED, INSERT_CDROM: about a request; no dialog for them */
        return h ? (DWORD)CANCELLED : (DWORD)ERROR_INVALID_PARAMETER;
    default:   /* no dialog for that error (Windows 10, Wine's tests): cancelled, or passed when filtering */
        return (f & FILTER_FOR_ERRORS) ? 0u : (DWORD)CANCELLED;
    }
}
static WINAPI BOOL tt_InternetTimeFromSystemTimeA(const tt_systemtime *st, DWORD rfc, char *out, DWORD n)
{ (void)rfc; char b[64]; if (!st || !out || n < 30) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } tt_http_format_date(st, b); snprintf(out, n, "%s", b); return TRUE; }
static WINAPI BOOL tt_InternetTimeFromSystemTimeW(const tt_systemtime *st, DWORD rfc, WCHAR *out, DWORD n)
{ (void)rfc; char b[64]; if (!st || !out || n < 60) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } tt_http_format_date(st, b); size_t i = 0; for (; b[i] && (i + 1) * 2 < n; i++) out[i] = (WCHAR)b[i]; out[i] = 0; return TRUE; }
static WINAPI BOOL tt_InternetTimeToSystemTimeA(const char *s, tt_systemtime *st, DWORD r) { (void)r; if (!s || !st || !tt_http_parse_date(s, st)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } return TRUE; }
static WINAPI BOOL tt_InternetTimeToSystemTimeW(const WCHAR *s, tt_systemtime *st, DWORD r) { (void)r; return tt_InternetTimeToSystemTimeA(u8(s).c_str(), st, 0); }
static WINAPI BOOL tt_InternetCanonicalizeUrlA(const char *in, char *out, DWORD *len, DWORD f)
{
    if (!in || !len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string s = (f & 0x20000000u /* ICU_NO_ENCODE */) ? std::string(in) : tt_http_escape_path(in);
    if (!out || *len < s.size() + 1) { *len = (DWORD)s.size() + 1; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(out, s.c_str(), s.size() + 1); *len = (DWORD)s.size();
    return TRUE;
}
static WINAPI BOOL tt_InternetCanonicalizeUrlW(const WCHAR *in, WCHAR *out, DWORD *len, DWORD f)
{
    if (!in || !len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string s = (f & 0x20000000u /* ICU_NO_ENCODE */) ? u8(in) : tt_http_escape_path(u8(in));
    tt::U16 w(s.c_str());
    size_t wl = w.c_str() ? tt_wcslen(w.c_str()) : 0;
    if (!out || *len < wl + 1) { *len = (DWORD)(wl + 1); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (wl) memcpy(out, w.c_str(), wl * sizeof(WCHAR));
    out[wl] = 0;
    *len = (DWORD)wl;
    return TRUE;
}
/* ---- disk-backed URL cache (%LOCALAPPDATA%\Microsoft\Windows\INetCache) ---- */
namespace {

constexpr DWORD UC_NORMAL_ENTRY      = 0x00000001u;
constexpr DWORD UC_COOKIE_ENTRY      = 0x00100000u;
constexpr DWORD UC_URLHISTORY_ENTRY  = 0x00200000u;

constexpr DWORD UC_FC_ATTRIBUTE      = 0x00000004u;
constexpr DWORD UC_FC_HITRATE        = 0x00000010u;
constexpr DWORD UC_FC_MODTIME        = 0x00000040u;
constexpr DWORD UC_FC_EXPTIME        = 0x00000080u;
constexpr DWORD UC_FC_ACCTIME        = 0x00000100u;
constexpr DWORD UC_FC_SYNCTIME       = 0x00000200u;
constexpr DWORD UC_FC_HEADERINFO     = 0x00000400u;
constexpr DWORD UC_FC_EXEMPT_DELTA   = 0x00000800u;

struct CacheFT {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};
static_assert(sizeof(CacheFT) == 8 && alignof(CacheFT) == 4, "CacheFT");

template <class C> struct CacheEntryInfo {
    DWORD dwStructSize;
    C *lpszSourceUrlName;
    C *lpszLocalFileName;
    DWORD CacheEntryType;
    DWORD dwUseCount;
    DWORD dwHitRate;
    DWORD dwSizeLow;
    DWORD dwSizeHigh;
    CacheFT LastModifiedTime;
    CacheFT ExpireTime;
    CacheFT LastAccessTime;
    CacheFT LastSyncTime;
    C *lpHeaderInfo;
    DWORD dwHeaderInfoSize;
    C *lpszFileExtension;
    union {
        DWORD dwReserved;
        DWORD dwExemptDelta;
    };
};
static_assert(sizeof(CacheEntryInfo<char>) == (TT_64 ? 112 : 80), "INTERNET_CACHE_ENTRY_INFOA");
static_assert(sizeof(CacheEntryInfo<WCHAR>) == (TT_64 ? 112 : 80), "INTERNET_CACHE_ENTRY_INFOW");
static_assert(offsetof(CacheEntryInfo<char>, LastModifiedTime) == (TT_64 ? 44 : 32), "LastModifiedTime");
static_assert(offsetof(CacheEntryInfo<char>, lpHeaderInfo) == (TT_64 ? 80 : 64), "lpHeaderInfo");
static_assert(offsetof(CacheEntryInfo<char>, lpszFileExtension) == (TT_64 ? 96 : 72), "lpszFileExtension");
static_assert(offsetof(CacheEntryInfo<char>, dwReserved) == (TT_64 ? 104 : 76), "dwReserved");

ULONGLONG ft_to_u64(CacheFT ft) { return ((ULONGLONG)ft.dwHighDateTime << 32) | (ULONGLONG)ft.dwLowDateTime; }
CacheFT u64_to_ft(ULONGLONG v) { return { (DWORD)(v & 0xFFFFFFFFu), (DWORD)(v >> 32) }; }

struct CacheEntry {
    ULONGLONG id = 0;
    ULONGLONG file_size = 0;
    ULONGLONG last_modified = 0;
    ULONGLONG expire_time = 0;
    ULONGLONG last_access = 0;
    ULONGLONG last_sync = 0;
    std::string url;
    std::string local_file_win;
    std::string local_file_unix;
    std::string ext;
    std::string headers;
    std::string original_url;
    DWORD entry_type = UC_NORMAL_ENTRY;
    DWORD hit_rate = 0;
    DWORD exempt_delta = 0;
    DWORD lock_count = 0;
    bool owned_file = false;
};

struct CacheStream {
    ULONGLONG entry_id = 0;
    std::string url;
    int fd = -1;
};

struct CacheEnum {
    std::vector<std::string> urls;
    size_t pos = 0;
};

pthread_mutex_t g_cache_mu = PTHREAD_MUTEX_INITIALIZER;
bool g_cache_loaded = false;
std::string g_cache_dir_win;
std::string g_cache_dir_unix;
std::map<std::string, CacheEntry> *g_cache_entries = nullptr;
std::vector<CacheEntry> *g_cache_retired = nullptr;
std::unordered_map<uintptr_t, CacheStream *> *g_cache_streams = nullptr;
std::unordered_map<uintptr_t, CacheEnum *> *g_cache_enums = nullptr;
ULONGLONG g_cache_entry_seq = 1;
uintptr_t g_cache_stream_next = 0x30000;
uintptr_t g_cache_enum_next = 0x40000;
DWORD g_cache_file_seq = 0;

bool ensure_dir_p(const std::string &path)
{
    if (path.empty()) return false;
    std::string cur;
    size_t i = 0;
    if (path[0] == '/') { cur = "/"; i = 1; }
    while (i <= path.size()) {
        size_t sl = path.find('/', i);
        size_t end = (sl == std::string::npos) ? path.size() : sl;
        if (end > i) {
            if (!cur.empty() && cur.back() != '/') cur += '/';
            cur.append(path.data() + i, end - i);
            struct stat st;
            if (stat(cur.c_str(), &st) != 0) {
                if (mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST) return false;
            } else if (!S_ISDIR(st.st_mode)) {
                return false;
            }
        }
        if (sl == std::string::npos) break;
        i = sl + 1;
    }
    return true;
}

std::string resolve_cache_dir_win()
{
    char *local = tt_env_get("LOCALAPPDATA");
    std::string base;
    if (local && *local) {
        base = local;
    } else {
        const char *user = tt_user_name();
        base = std::string("C:\\users\\") + ((user && *user) ? user : "Public") + "\\AppData\\Local";
    }
    free(local);
    while (!base.empty() && (base.back() == '\\' || base.back() == '/')) base.pop_back();
    return base + "\\Microsoft\\Windows\\INetCache";
}

bool is_inside_dir(const std::string &path, const std::string &dir)
{
    if (dir.empty() || path.empty()) return false;
    struct stat lst;
    if (lstat(path.c_str(), &lst) != 0 || !S_ISREG(lst.st_mode)) return false;
    char *dir_real = realpath(dir.c_str(), nullptr);
    char *path_real = realpath(path.c_str(), nullptr);
    if (!dir_real || !path_real) {
        free(dir_real);
        free(path_real);
        return false;
    }
    std::string dr = dir_real, pr = path_real;
    free(dir_real);
    free(path_real);
    while (dr.size() > 1 && dr.back() == '/') dr.pop_back();
    if (pr.size() <= dr.size()) return false;
    if (pr.compare(0, dr.size(), dr) != 0) return false;
    return pr[dr.size()] == '/';
}

void safe_unlink_cache_file(const std::string &path)
{
    if (!path.empty() && is_inside_dir(path, g_cache_dir_unix))
        unlink(path.c_str());
}

bool same_unix_file(const std::string &a, const std::string &b)
{
    if (a.empty() || b.empty()) return false;
    if (a == b) return true;
    struct stat sa, sb;
    if (stat(a.c_str(), &sa) == 0 && stat(b.c_str(), &sb) == 0)
        return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
    return false;
}

uint64_t fnv1a_64(const std::string &s)
{
    uint64_t h = 14695981039346656037ull;
    for (unsigned char c : s) { h ^= c; h *= 1099511628211ull; }
    return h;
}

std::string sanitize_token(const std::string &in, size_t max_len)
{
    std::string out;
    out.reserve(std::min(in.size(), max_len));
    for (unsigned char c : in) {
        if (out.size() >= max_len) break;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')
            out.push_back((char)c);
    }
    return out;
}

std::string extract_url_stem(const std::string &url)
{
    size_t q = url.find_first_of("?#");
    std::string path = (q == std::string::npos) ? url : url.substr(0, q);
    while (!path.empty() && (path.back() == '/' || path.back() == '\\')) path.pop_back();
    size_t sl = path.find_last_of("/\\");
    std::string base = (sl == std::string::npos) ? path : path.substr(sl + 1);
    size_t dot = base.rfind('.');
    if (dot != std::string::npos && dot > 0) base.resize(dot);
    std::string clean = sanitize_token(base, 24);
    if (clean.empty()) clean = "item";
    return clean;
}

std::string sanitize_ext(const std::string &ext)
{
    size_t start = 0;
    while (start < ext.size() && ext[start] == '.') start++;
    return sanitize_token(ext.substr(start), 16);
}

std::string extract_ext_from_path(const std::string &path)
{
    size_t sl = path.find_last_of("/\\");
    std::string base = (sl == std::string::npos) ? path : path.substr(sl + 1);
    size_t dot = base.rfind('.');
    if (dot == std::string::npos || dot + 1 >= base.size()) return {};
    return sanitize_ext(base.substr(dot + 1));
}

bool read_all_fd(int fd, std::vector<BYTE> &out)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > 64 * 1024 * 1024) return false;
    out.resize((size_t)st.st_size);
    size_t off = 0;
    while (off < out.size()) {
        ssize_t r = read(fd, out.data() + off, out.size() - off);
        if (r < 0) { if (errno == EINTR) continue; return false; }
        if (r == 0) break;
        off += (size_t)r;
    }
    out.resize(off);
    return true;
}

void append_u32(std::vector<BYTE> &b, uint32_t v)
{
    size_t pos = b.size();
    b.resize(pos + 4);
    memcpy(b.data() + pos, &v, 4);
}
void append_u64(std::vector<BYTE> &b, uint64_t v)
{
    size_t pos = b.size();
    b.resize(pos + 8);
    memcpy(b.data() + pos, &v, 8);
}
void append_str(std::vector<BYTE> &b, const std::string &s)
{
    append_u32(b, (uint32_t)s.size());
    if (!s.empty()) {
        size_t pos = b.size();
        b.resize(pos + s.size());
        memcpy(b.data() + pos, s.data(), s.size());
    }
}
bool read_u32(const std::vector<BYTE> &b, size_t &off, uint32_t &v)
{
    if (off + 4 > b.size()) return false;
    memcpy(&v, b.data() + off, 4);
    off += 4;
    return true;
}
bool read_u64(const std::vector<BYTE> &b, size_t &off, uint64_t &v)
{
    if (off + 8 > b.size()) return false;
    memcpy(&v, b.data() + off, 8);
    off += 8;
    return true;
}
bool read_str(const std::vector<BYTE> &b, size_t &off, std::string &s)
{
    uint32_t n = 0;
    if (!read_u32(b, off, n) || n > b.size() - off) return false;
    if (n) s.assign((const char *)(b.data() + off), n);
    else s.clear();
    off += n;
    return true;
}

void save_index_locked()
{
    if (g_cache_dir_unix.empty() || !g_cache_entries) return;
    ensure_dir_p(g_cache_dir_unix);

    std::vector<BYTE> buf;
    buf.reserve(4096);
    const char magic[4] = { 'T', 'T', 'I', 'C' };
    buf.insert(buf.end(), magic, magic + 4);
    append_u32(buf, 1u);
    append_u32(buf, (uint32_t)g_cache_entries->size());
    for (const auto &kv : *g_cache_entries) {
        const CacheEntry &e = kv.second;
        append_str(buf, e.url);
        append_str(buf, e.local_file_win);
        append_str(buf, e.ext);
        append_str(buf, e.headers);
        append_str(buf, e.original_url);
        append_u32(buf, e.entry_type);
        append_u32(buf, e.hit_rate);
        append_u32(buf, e.exempt_delta);
        append_u32(buf, e.owned_file ? 1u : 0u);
        append_u64(buf, e.file_size);
        append_u64(buf, e.last_modified);
        append_u64(buf, e.expire_time);
        append_u64(buf, e.last_access);
        append_u64(buf, e.last_sync);
    }

    std::string idx = g_cache_dir_unix + "/index.dat";
    tt_write_file_atomic(idx.c_str(), buf.data(), buf.size(), 0644, true);
}

void ensure_cache_init_locked()
{
    if (!g_cache_entries) g_cache_entries = new std::map<std::string, CacheEntry>();
    if (!g_cache_retired) g_cache_retired = new std::vector<CacheEntry>();
    if (!g_cache_streams) g_cache_streams = new std::unordered_map<uintptr_t, CacheStream *>();
    if (!g_cache_enums) g_cache_enums = new std::unordered_map<uintptr_t, CacheEnum *>();

    if (g_cache_loaded) return;
    g_cache_loaded = true;

    g_cache_dir_win = resolve_cache_dir_win();
    char *u = tt_win_to_unix(g_cache_dir_win.c_str());
    if (u) {
        g_cache_dir_unix = u;
        free(u);
        while (g_cache_dir_unix.size() > 1 && g_cache_dir_unix.back() == '/') g_cache_dir_unix.pop_back();
    }
    if (g_cache_dir_unix.empty()) return;

    std::string idx = g_cache_dir_unix + "/index.dat";
    int fd = open(idx.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return;
    std::vector<BYTE> raw;
    bool ok = read_all_fd(fd, raw);
    close(fd);
    if (!ok || raw.size() < 12 || memcmp(raw.data(), "TTIC", 4) != 0) return;
    size_t off = 4;
    uint32_t ver = 0, count = 0;
    if (!read_u32(raw, off, ver) || ver != 1u || !read_u32(raw, off, count)) return;
    for (uint32_t i = 0; i < count; i++) {
        CacheEntry e;
        uint32_t owned = 0;
        uint64_t fsz = 0, lm = 0, ex = 0, la = 0, ls = 0;
        if (!read_str(raw, off, e.url) ||
            !read_str(raw, off, e.local_file_win) ||
            !read_str(raw, off, e.ext) ||
            !read_str(raw, off, e.headers) ||
            !read_str(raw, off, e.original_url) ||
            !read_u32(raw, off, e.entry_type) ||
            !read_u32(raw, off, e.hit_rate) ||
            !read_u32(raw, off, e.exempt_delta) ||
            !read_u32(raw, off, owned) ||
            !read_u64(raw, off, fsz) ||
            !read_u64(raw, off, lm) ||
            !read_u64(raw, off, ex) ||
            !read_u64(raw, off, la) ||
            !read_u64(raw, off, ls))
            break;
        e.id = g_cache_entry_seq++;
        e.file_size = fsz;
        e.last_modified = lm;
        e.expire_time = ex;
        e.last_access = la;
        e.last_sync = ls;
        e.owned_file = false;
        if (!e.local_file_win.empty()) {
            char *lu = tt_win_to_unix(e.local_file_win.c_str());
            if (lu) { e.local_file_unix = lu; free(lu); }
            struct stat st;
            if (e.local_file_unix.empty() || lstat(e.local_file_unix.c_str(), &st) != 0 || !S_ISREG(st.st_mode))
                continue;
            e.file_size = (ULONGLONG)st.st_size;
            e.owned_file = (owned != 0) && is_inside_dir(e.local_file_unix, g_cache_dir_unix);
        }
        if (!e.url.empty()) (*g_cache_entries)[e.url] = std::move(e);
    }
}

template <class C> std::vector<C> encode_str(const std::string &utf8)
{
    std::vector<C> out;
    if constexpr (std::is_same_v<C, char>) {
        std::string a = ua8(utf8);
        out.assign(a.begin(), a.end());
    } else {
        out = utf8_to_w(utf8);
    }
    return out;
}

template <class C> size_t calc_entry_bytes(const CacheEntry &e,
                                           std::vector<C> &v_url,
                                           std::vector<C> &v_file,
                                           std::vector<C> &v_hdr,
                                           std::vector<C> &v_ext)
{
    v_url = encode_str<C>(e.url);
    if (!e.local_file_win.empty()) v_file = encode_str<C>(e.local_file_win);
    if (!e.headers.empty()) v_hdr = encode_str<C>(e.headers);
    if (!e.ext.empty()) v_ext = encode_str<C>(e.ext);

    size_t need = sizeof(CacheEntryInfo<C>);
    need += (v_url.size() + 1) * sizeof(C);
    if (!e.local_file_win.empty()) need += (v_file.size() + 1) * sizeof(C);
    if (!e.headers.empty()) need += (v_hdr.size() + 1) * sizeof(C);
    if (!e.ext.empty()) need += (v_ext.size() + 1) * sizeof(C);
    return need;
}

template <class C> BOOL pack_entry_info(const CacheEntry &e, void *buf, DWORD *cb)
{
    if (!cb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::vector<C> v_url, v_file, v_hdr, v_ext;
    size_t need = calc_entry_bytes<C>(e, v_url, v_file, v_hdr, v_ext);
    if (!buf || *cb < need) {
        *cb = (DWORD)need;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }

    BYTE *base = (BYTE *)buf;
    memset(base, 0, sizeof(CacheEntryInfo<C>));
    auto *info = (CacheEntryInfo<C> *)base;
    info->dwStructSize = (DWORD)sizeof(CacheEntryInfo<C>);
    info->CacheEntryType = e.entry_type;
    info->dwUseCount = e.lock_count;
    info->dwHitRate = e.hit_rate;
    info->dwSizeLow = (DWORD)(e.file_size & 0xFFFFFFFFu);
    info->dwSizeHigh = (DWORD)(e.file_size >> 32);
    info->LastModifiedTime = u64_to_ft(e.last_modified);
    info->ExpireTime = u64_to_ft(e.expire_time);
    info->LastAccessTime = u64_to_ft(e.last_access);
    info->LastSyncTime = u64_to_ft(e.last_sync);
    info->dwExemptDelta = e.exempt_delta;

    size_t off = sizeof(CacheEntryInfo<C>);
    auto put = [&](const std::vector<C> &v) -> C * {
        C *dst = (C *)(base + off);
        if (!v.empty()) memcpy(dst, v.data(), v.size() * sizeof(C));
        dst[v.size()] = 0;
        off += (v.size() + 1) * sizeof(C);
        return dst;
    };

    info->lpszSourceUrlName = put(v_url);
    if (!e.local_file_win.empty()) info->lpszLocalFileName = put(v_file);
    if (!e.headers.empty()) {
        info->lpHeaderInfo = put(v_hdr);
        info->dwHeaderInfoSize = (DWORD)v_hdr.size();
    }
    if (!e.ext.empty()) info->lpszFileExtension = put(v_ext);

    *cb = (DWORD)need;
    return TRUE;
}

template <class C> BOOL cache_create_entry(const std::string &url, DWORD expected_size,
                                           const std::string &ext_in, C *out_file, DWORD reserved)
{
    (void)expected_size;
    if (url.empty() || !out_file || reserved != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    pthread_mutex_lock(&g_cache_mu);
    ensure_cache_init_locked();
    if (g_cache_dir_unix.empty()) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return FALSE;
    }

    std::string content_unix = g_cache_dir_unix + "/Content";
    std::string content_win = g_cache_dir_win + "\\Content";
    if (!ensure_dir_p(content_unix)) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return FALSE;
    }

    std::string safe_ext = sanitize_ext(ext_in);
    std::string stem = extract_url_stem(url);
    uint64_t h = fnv1a_64(url);

    /* Guarantee full Windows path fits within MAX_PATH (260 chars including NUL) */
    size_t suffix_len = 1 + 8 + 1 + 4 + 1 + 8 + (safe_ext.empty() ? 0 : 1 + safe_ext.size());
    size_t avail = (content_win.size() + 1 + suffix_len + 1 < MAX_PATH)
                       ? (MAX_PATH - 1 - content_win.size() - 1 - suffix_len)
                       : 0;
    if (avail == 0) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return FALSE;
    }
    if (stem.size() > avail) stem.resize(avail);

    std::string win_path;
    std::string created_unix;
    unsigned pid_mix = ((unsigned)getpid() ^ (unsigned)(tt_qpc_100ns() & 0xFFFFu)) & 0xFFFFu;
    int fd = -1;
    for (int tries = 0; tries < 64; tries++) {
        DWORD seq = ++g_cache_file_seq;
        char fname[128];
        if (!safe_ext.empty())
            snprintf(fname, sizeof fname, "%s_%08x_%04x_%x.%s", stem.c_str(), (unsigned)(h & 0xFFFFFFFFu), pid_mix, seq, safe_ext.c_str());
        else
            snprintf(fname, sizeof fname, "%s_%08x_%04x_%x", stem.c_str(), (unsigned)(h & 0xFFFFFFFFu), pid_mix, seq);
        std::string u_path = content_unix + "/" + fname;
        fd = open(u_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (fd >= 0) {
            close(fd);
            created_unix = std::move(u_path);
            win_path = content_win + "\\" + fname;
            break;
        }
        if (errno != EEXIST) break;
    }
    pthread_mutex_unlock(&g_cache_mu);

    if (fd < 0 || win_path.empty()) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }

    std::vector<C> enc = encode_str<C>(win_path);
    if (enc.size() >= MAX_PATH) {
        if (!created_unix.empty()) unlink(created_unix.c_str());
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!enc.empty()) memcpy(out_file, enc.data(), enc.size() * sizeof(C));
    out_file[enc.size()] = 0;
    return TRUE;
}

BOOL cache_commit_entry(const std::string &url, const std::string &local_file_win,
                        CacheFT expire_ft, CacheFT mod_ft, DWORD entry_type,
                        const std::string &headers, const std::string &ext_in,
                        const std::string &orig_url)
{
    if (url.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }

    std::string local_unix;
    ULONGLONG fsz = 0;
    if (!local_file_win.empty()) {
        char *u = tt_win_to_unix(local_file_win.c_str());
        if (!u) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
        local_unix = u;
        free(u);
        struct stat st;
        if (stat(local_unix.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        fsz = (ULONGLONG)st.st_size;
    }

    pthread_mutex_lock(&g_cache_mu);
    ensure_cache_init_locked();

    /* Retire or clean up any previous entry with the same URL */
    auto it = g_cache_entries->find(url);
    if (it != g_cache_entries->end()) {
        CacheEntry old = std::move(it->second);
        g_cache_entries->erase(it);
        if (old.lock_count > 0) {
            if (same_unix_file(old.local_file_unix, local_unix)) old.owned_file = false;
            g_cache_retired->push_back(std::move(old));
        } else if (old.owned_file && !old.local_file_unix.empty() && !same_unix_file(old.local_file_unix, local_unix)) {
            safe_unlink_cache_file(old.local_file_unix);
        }
    }
    /* Ensure any retired locked entry referencing the same backing file will not unlink it on unlock */
    if (!local_unix.empty()) {
        for (auto &ret : *g_cache_retired) {
            if (ret.owned_file && same_unix_file(ret.local_file_unix, local_unix))
                ret.owned_file = false;
        }
    }

    ULONGLONG now = tt_kuser_system_time();
    CacheEntry e;
    e.id = g_cache_entry_seq++;
    e.url = url;
    e.local_file_win = local_file_win;
    e.local_file_unix = local_unix;
    e.file_size = fsz;
    e.entry_type = entry_type ? entry_type : UC_NORMAL_ENTRY;
    e.hit_rate = 1;
    e.last_modified = ft_to_u64(mod_ft);
    e.expire_time = ft_to_u64(expire_ft);
    e.last_access = now;
    e.last_sync = now;
    e.headers = headers;
    e.ext = !ext_in.empty() ? sanitize_ext(ext_in) : extract_ext_from_path(local_file_win);
    e.original_url = orig_url;
    e.owned_file = !local_unix.empty() && is_inside_dir(local_unix, g_cache_dir_unix);

    (*g_cache_entries)[url] = std::move(e);
    save_index_locked();
    pthread_mutex_unlock(&g_cache_mu);
    return TRUE;
}

template <class C> BOOL cache_get_info(const std::string &url, void *info, DWORD *cb)
{
    if (url.empty() || !cb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    pthread_mutex_lock(&g_cache_mu);
    ensure_cache_init_locked();
    auto it = g_cache_entries->find(url);
    if (it == g_cache_entries->end()) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    BOOL ok = pack_entry_info<C>(it->second, info, cb);
    pthread_mutex_unlock(&g_cache_mu);
    return ok;
}

template <class C> BOOL cache_set_info(const std::string &url, const CacheEntryInfo<C> *info, DWORD fc)
{
    if (url.empty() || !info) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    pthread_mutex_lock(&g_cache_mu);
    ensure_cache_init_locked();
    auto it = g_cache_entries->find(url);
    if (it == g_cache_entries->end()) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    CacheEntry &e = it->second;
    if (fc & UC_FC_ATTRIBUTE) e.entry_type = info->CacheEntryType;
    if (fc & UC_FC_HITRATE) e.hit_rate = info->dwHitRate;
    if (fc & UC_FC_MODTIME) e.last_modified = ft_to_u64(info->LastModifiedTime);
    if (fc & UC_FC_EXPTIME) e.expire_time = ft_to_u64(info->ExpireTime);
    if (fc & UC_FC_ACCTIME) e.last_access = ft_to_u64(info->LastAccessTime);
    if (fc & UC_FC_SYNCTIME) e.last_sync = ft_to_u64(info->LastSyncTime);
    if (fc & UC_FC_EXEMPT_DELTA) e.exempt_delta = info->dwExemptDelta;
    if (fc & UC_FC_HEADERINFO) {
        if (!info->lpHeaderInfo) {
            e.headers.clear();
        } else if constexpr (std::is_same_v<C, char>) {
            e.headers = info->dwHeaderInfoSize ? a8(info->lpHeaderInfo, (int)info->dwHeaderInfoSize) : a8(info->lpHeaderInfo);
            while (!e.headers.empty() && e.headers.back() == '\0') e.headers.pop_back();
        } else {
            e.headers = info->dwHeaderInfoSize ? u8(info->lpHeaderInfo, (int)info->dwHeaderInfoSize) : u8(info->lpHeaderInfo);
            while (!e.headers.empty() && e.headers.back() == '\0') e.headers.pop_back();
        }
    }
    save_index_locked();
    pthread_mutex_unlock(&g_cache_mu);
    return TRUE;
}

template <class C> BOOL cache_retrieve_file(const std::string &url, void *info, DWORD *cb, DWORD reserved)
{
    if (url.empty() || !cb || reserved != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    pthread_mutex_lock(&g_cache_mu);
    ensure_cache_init_locked();
    auto it = g_cache_entries->find(url);
    if (it == g_cache_entries->end()) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    CacheEntry &e = it->second;
    struct stat fst;
    if (e.local_file_unix.empty() ||
        (e.owned_file ? lstat(e.local_file_unix.c_str(), &fst) : stat(e.local_file_unix.c_str(), &fst)) != 0 ||
        !S_ISREG(fst.st_mode)) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    /* Check buffer size BEFORE mutating lock_count / hit_rate */
    std::vector<C> v_url, v_file, v_hdr, v_ext;
    size_t need = calc_entry_bytes<C>(e, v_url, v_file, v_hdr, v_ext);
    if (!info || *cb < need) {
        *cb = (DWORD)need;
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    e.lock_count++;
    e.hit_rate++;
    e.last_access = tt_kuser_system_time();
    BOOL ok = pack_entry_info<C>(e, info, cb);
    pthread_mutex_unlock(&g_cache_mu);
    return ok;
}

BOOL cache_unlock_file(const std::string &url, DWORD reserved)
{
    if (url.empty() || reserved != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    pthread_mutex_lock(&g_cache_mu);
    ensure_cache_init_locked();

    auto it = g_cache_entries->find(url);
    if (it != g_cache_entries->end() && it->second.lock_count > 0) {
        it->second.lock_count--;
        pthread_mutex_unlock(&g_cache_mu);
        return TRUE;
    }
    for (auto rit = g_cache_retired->begin(); rit != g_cache_retired->end(); ++rit) {
        if (rit->url == url && rit->lock_count > 0) {
            rit->lock_count--;
            if (rit->lock_count == 0) {
                if (rit->owned_file) safe_unlink_cache_file(rit->local_file_unix);
                g_cache_retired->erase(rit);
            }
            pthread_mutex_unlock(&g_cache_mu);
            return TRUE;
        }
    }
    pthread_mutex_unlock(&g_cache_mu);
    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return FALSE;
}

template <class C> HANDLE cache_retrieve_stream(const std::string &url, void *info, DWORD *cb,
                                                BOOL random_read, DWORD reserved)
{
    (void)random_read;
    if (url.empty() || !cb || reserved != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    pthread_mutex_lock(&g_cache_mu);
    ensure_cache_init_locked();
    auto it = g_cache_entries->find(url);
    if (it == g_cache_entries->end()) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    CacheEntry &e = it->second;
    std::vector<C> v_url, v_file, v_hdr, v_ext;
    size_t need = calc_entry_bytes<C>(e, v_url, v_file, v_hdr, v_ext);
    if (!info || *cb < need) {
        *cb = (DWORD)need;
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return nullptr;
    }
    if (e.local_file_unix.empty()) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    int open_flags = O_RDONLY | O_NONBLOCK | O_CLOEXEC | (e.owned_file ? O_NOFOLLOW : 0);
    int fd = open(e.local_file_unix.c_str(), open_flags);
    if (fd < 0) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode)) {
        close(fd);
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK)) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    e.lock_count++;
    e.hit_rate++;
    e.last_access = tt_kuser_system_time();
    pack_entry_info<C>(e, info, cb);

    auto *st = new CacheStream;
    st->entry_id = e.id;
    st->url = e.url;
    st->fd = fd;
    uintptr_t hid = ++g_cache_stream_next;
    (*g_cache_streams)[hid] = st;
    pthread_mutex_unlock(&g_cache_mu);
    return (HANDLE)hid;
}

BOOL cache_delete_entry(const std::string &url)
{
    if (url.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    pthread_mutex_lock(&g_cache_mu);
    ensure_cache_init_locked();
    auto it = g_cache_entries->find(url);
    if (it == g_cache_entries->end()) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    CacheEntry e = std::move(it->second);
    g_cache_entries->erase(it);
    if (e.lock_count > 0) {
        /* Mark delete-on-unlock: keep file on disk until last Retrieve/Stream lock releases */
        g_cache_retired->push_back(std::move(e));
    } else if (e.owned_file) {
        safe_unlink_cache_file(e.local_file_unix);
    }
    save_index_locked();
    pthread_mutex_unlock(&g_cache_mu);
    return TRUE;
}

bool match_search_pattern(const CacheEntry &e, const std::string &pat)
{
    if (pat.empty()) return true;
    auto istarts = [](const std::string &s, const std::string &pre) {
        if (s.size() < pre.size()) return false;
        for (size_t i = 0; i < pre.size(); i++)
            if (tolower((unsigned char)s[i]) != tolower((unsigned char)pre[i])) return false;
        return true;
    };
    if (!strcasecmp(pat.c_str(), "cookie:"))
        return (e.entry_type & UC_COOKIE_ENTRY) != 0 || istarts(e.url, "cookie:");
    if (!strcasecmp(pat.c_str(), "visited:"))
        return (e.entry_type & UC_URLHISTORY_ENTRY) != 0 || istarts(e.url, "visited:");
    return istarts(e.url, pat);
}

template <class C> HANDLE cache_find_first(const std::string &pattern, void *info, DWORD *cb)
{
    if (!cb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    pthread_mutex_lock(&g_cache_mu);
    ensure_cache_init_locked();
    std::vector<std::string> matched;
    for (const auto &kv : *g_cache_entries) {
        if (match_search_pattern(kv.second, pattern)) matched.push_back(kv.first);
    }
    if (matched.empty()) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_NO_MORE_ITEMS);
        return nullptr;
    }
    auto it = g_cache_entries->find(matched[0]);
    if (it == g_cache_entries->end()) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_NO_MORE_ITEMS);
        return nullptr;
    }
    if (!pack_entry_info<C>(it->second, info, cb)) {
        pthread_mutex_unlock(&g_cache_mu);
        return nullptr;
    }
    auto *en = new CacheEnum;
    en->urls = std::move(matched);
    en->pos = 1;
    uintptr_t hid = ++g_cache_enum_next;
    (*g_cache_enums)[hid] = en;
    pthread_mutex_unlock(&g_cache_mu);
    return (HANDLE)hid;
}

template <class C> BOOL cache_find_next(HANDLE h, void *info, DWORD *cb)
{
    if (!cb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    pthread_mutex_lock(&g_cache_mu);
    ensure_cache_init_locked();
    auto eit = g_cache_enums->find((uintptr_t)h);
    if (eit == g_cache_enums->end()) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    CacheEnum *en = eit->second;
    while (en->pos < en->urls.size()) {
        auto it = g_cache_entries->find(en->urls[en->pos]);
        if (it == g_cache_entries->end()) { en->pos++; continue; }
        if (!pack_entry_info<C>(it->second, info, cb)) {
            pthread_mutex_unlock(&g_cache_mu);
            return FALSE;
        }
        en->pos++;
        pthread_mutex_unlock(&g_cache_mu);
        return TRUE;
    }
    pthread_mutex_unlock(&g_cache_mu);
    tt_set_last_error(ERROR_NO_MORE_ITEMS);
    return FALSE;
}

} // namespace

static WINAPI BOOL tt_CreateUrlCacheEntryW(const WCHAR *url, DWORD expected_size, const WCHAR *ext, WCHAR *file_name, DWORD reserved)
{
    return cache_create_entry<WCHAR>(u8(url), expected_size, u8(ext), file_name, reserved);
}
static WINAPI BOOL tt_CreateUrlCacheEntryA(const char *url, DWORD expected_size, const char *ext, char *file_name, DWORD reserved)
{
    return cache_create_entry<char>(a8(url), expected_size, a8(ext), file_name, reserved);
}
static WINAPI BOOL tt_CommitUrlCacheEntryW(const WCHAR *url, const WCHAR *local_file,
                                           CacheFT expire_ft, CacheFT mod_ft, DWORD entry_type,
                                           const WCHAR *hdrs, DWORD hdr_chars,
                                           const WCHAR *ext, const WCHAR *orig_url)
{
    std::string h;
    if (hdrs) {
        h = hdr_chars ? u8(hdrs, (int)hdr_chars) : u8(hdrs);
        while (!h.empty() && h.back() == '\0') h.pop_back();
    }
    return cache_commit_entry(u8(url), u8(local_file), expire_ft, mod_ft, entry_type, h, u8(ext), u8(orig_url));
}
static WINAPI BOOL tt_CommitUrlCacheEntryA(const char *url, const char *local_file,
                                           CacheFT expire_ft, CacheFT mod_ft, DWORD entry_type,
                                           const BYTE *hdrs, DWORD hdr_bytes,
                                           const char *ext, const char *orig_url)
{
    std::string h;
    if (hdrs) {
        h = hdr_bytes ? a8((const char *)hdrs, (int)hdr_bytes) : a8((const char *)hdrs);
        while (!h.empty() && h.back() == '\0') h.pop_back();
    }
    return cache_commit_entry(a8(url), a8(local_file), expire_ft, mod_ft, entry_type, h, a8(ext), a8(orig_url));
}
static WINAPI BOOL tt_GetUrlCacheEntryInfoExW(const WCHAR *url, void *info, DWORD *cb, WCHAR *redir, DWORD *cb_redir, void *reserved, DWORD flags)
{
    (void)flags;
    if (!url || !*url || redir || cb_redir || reserved) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return cache_get_info<WCHAR>(u8(url), info, cb);
}
static WINAPI BOOL tt_GetUrlCacheEntryInfoExA(const char *url, void *info, DWORD *cb, char *redir, DWORD *cb_redir, void *reserved, DWORD flags)
{
    (void)flags;
    if (!url || !*url || redir || cb_redir || reserved) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return cache_get_info<char>(a8(url), info, cb);
}
static WINAPI BOOL tt_GetUrlCacheEntryInfoW(const WCHAR *url, void *info, DWORD *cb)
{
    return tt_GetUrlCacheEntryInfoExW(url, info, cb, nullptr, nullptr, nullptr, 0);
}
static WINAPI BOOL tt_GetUrlCacheEntryInfoA(const char *url, void *info, DWORD *cb)
{
    return tt_GetUrlCacheEntryInfoExA(url, info, cb, nullptr, nullptr, nullptr, 0);
}
static WINAPI BOOL tt_SetUrlCacheEntryInfoW(const WCHAR *url, const CacheEntryInfo<WCHAR> *info, DWORD fc)
{
    return cache_set_info<WCHAR>(u8(url), info, fc);
}
static WINAPI BOOL tt_SetUrlCacheEntryInfoA(const char *url, const CacheEntryInfo<char> *info, DWORD fc)
{
    return cache_set_info<char>(a8(url), info, fc);
}
static WINAPI BOOL tt_RetrieveUrlCacheEntryFileW(const WCHAR *url, void *info, DWORD *cb, DWORD reserved)
{
    return cache_retrieve_file<WCHAR>(u8(url), info, cb, reserved);
}
static WINAPI BOOL tt_RetrieveUrlCacheEntryFileA(const char *url, void *info, DWORD *cb, DWORD reserved)
{
    return cache_retrieve_file<char>(a8(url), info, cb, reserved);
}
static WINAPI BOOL tt_UnlockUrlCacheEntryFileW(const WCHAR *url, DWORD reserved)
{
    return cache_unlock_file(u8(url), reserved);
}
static WINAPI BOOL tt_UnlockUrlCacheEntryFileA(const char *url, DWORD reserved)
{
    return cache_unlock_file(a8(url), reserved);
}
static WINAPI BOOL tt_UnlockUrlCacheEntryFile(const char *url, DWORD reserved)
{
    return tt_UnlockUrlCacheEntryFileA(url, reserved);
}
static WINAPI HANDLE tt_RetrieveUrlCacheEntryStreamW(const WCHAR *url, void *info, DWORD *cb, BOOL random_read, DWORD reserved)
{
    return cache_retrieve_stream<WCHAR>(u8(url), info, cb, random_read, reserved);
}
static WINAPI HANDLE tt_RetrieveUrlCacheEntryStreamA(const char *url, void *info, DWORD *cb, BOOL random_read, DWORD reserved)
{
    return cache_retrieve_stream<char>(a8(url), info, cb, random_read, reserved);
}
static WINAPI BOOL tt_ReadUrlCacheEntryStream(HANDLE h, DWORD loc, void *buf, DWORD *len, DWORD reserved)
{
    if (reserved != 0 || !len || (*len > 0 && !buf)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    pthread_mutex_lock(&g_cache_mu);
    ensure_cache_init_locked();
    auto it = g_cache_streams->find((uintptr_t)h);
    if (it == g_cache_streams->end()) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    int fd = it->second->fd;
    DWORD want = *len;
    DWORD got = 0;
    while (got < want) {
        ssize_t r = pread(fd, (BYTE *)buf + got, want - got, (off_t)loc + (off_t)got);
        if (r < 0) {
            if (errno == EINTR) continue;
            pthread_mutex_unlock(&g_cache_mu);
            tt_set_last_error(ERROR_INVALID_DATA);
            return FALSE;
        }
        if (r == 0) break;
        got += (DWORD)r;
    }
    *len = got;
    pthread_mutex_unlock(&g_cache_mu);
    return TRUE;
}
static WINAPI BOOL tt_UnlockUrlCacheEntryStream(HANDLE h, DWORD reserved)
{
    if (reserved != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    pthread_mutex_lock(&g_cache_mu);
    ensure_cache_init_locked();
    auto it = g_cache_streams->find((uintptr_t)h);
    if (it == g_cache_streams->end()) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    CacheStream *st = it->second;
    g_cache_streams->erase(it);
    if (st->fd >= 0) close(st->fd);

    bool found = false;
    auto eit = g_cache_entries->find(st->url);
    if (eit != g_cache_entries->end() && eit->second.id == st->entry_id && eit->second.lock_count > 0) {
        eit->second.lock_count--;
        found = true;
    }
    if (!found) {
        for (auto rit = g_cache_retired->begin(); rit != g_cache_retired->end(); ++rit) {
            if (rit->id == st->entry_id && rit->lock_count > 0) {
                rit->lock_count--;
                if (rit->lock_count == 0) {
                    if (rit->owned_file) safe_unlink_cache_file(rit->local_file_unix);
                    g_cache_retired->erase(rit);
                }
                break;
            }
        }
    }
    delete st;
    pthread_mutex_unlock(&g_cache_mu);
    return TRUE;
}
static WINAPI BOOL tt_DeleteUrlCacheEntryW(const WCHAR *url)
{
    return cache_delete_entry(u8(url));
}
static WINAPI BOOL tt_DeleteUrlCacheEntryA(const char *url)
{
    return cache_delete_entry(a8(url));
}
static WINAPI BOOL tt_DeleteUrlCacheEntry(const char *url) { return tt_DeleteUrlCacheEntryA(url); }
static WINAPI HANDLE tt_FindFirstUrlCacheEntryW(const WCHAR *pattern, void *info, DWORD *cb)
{
    return cache_find_first<WCHAR>(u8(pattern), info, cb);
}
static WINAPI HANDLE tt_FindFirstUrlCacheEntryA(const char *pattern, void *info, DWORD *cb)
{
    return cache_find_first<char>(a8(pattern), info, cb);
}
static WINAPI BOOL tt_FindNextUrlCacheEntryW(HANDLE h, void *info, DWORD *cb)
{
    return cache_find_next<WCHAR>(h, info, cb);
}
static WINAPI BOOL tt_FindNextUrlCacheEntryA(HANDLE h, void *info, DWORD *cb)
{
    return cache_find_next<char>(h, info, cb);
}
static WINAPI BOOL tt_FindCloseUrlCache(HANDLE h)
{
    pthread_mutex_lock(&g_cache_mu);
    ensure_cache_init_locked();
    auto it = g_cache_enums->find((uintptr_t)h);
    if (it == g_cache_enums->end()) {
        pthread_mutex_unlock(&g_cache_mu);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    CacheEnum *en = it->second;
    g_cache_enums->erase(it);
    delete en;
    pthread_mutex_unlock(&g_cache_mu);
    return TRUE;
}

TT_EXPORTS("wininet", wininet,
    TT_X(InternetGetConnectedState), TT_X(InternetGetConnectedStateExW), TT_X(InternetGetConnectedStateExA), TT_X(InternetAttemptConnect),
    TT_X(InternetCheckConnectionW), TT_X(InternetCheckConnectionA), TT_X(InternetQueryOptionW), TT_X(InternetQueryOptionA),
    TT_X(InternetSetOptionW), TT_X(InternetSetOptionA), TT_X(InternetSetOptionExW), TT_X(InternetSetOptionExA),
    TT_X(InternetOpenW), TT_X(InternetOpenA), TT_X(InternetOpenUrlW), TT_X(InternetOpenUrlA), TT_X(InternetConnectW), TT_X(InternetConnectA),
    TT_X(HttpOpenRequestW), TT_X(HttpOpenRequestA), TT_X(HttpAddRequestHeadersW), TT_X(HttpAddRequestHeadersA),
    TT_X(HttpSendRequestW), TT_X(HttpSendRequestA), TT_X(HttpSendRequestExW), TT_X(HttpSendRequestExA),
    TT_X(HttpEndRequestW), TT_X(HttpEndRequestA), TT_X(InternetWriteFile), TT_X(HttpQueryInfoW), TT_X(HttpQueryInfoA),
    TT_X(InternetReadFile), TT_X(InternetReadFileExA), TT_X(InternetReadFileExW), TT_X(InternetQueryDataAvailable),
    TT_X(InternetSetFilePointer), TT_X(InternetSetStatusCallbackW), TT_X(InternetSetStatusCallbackA), TT_X(InternetSetStatusCallback),
    TT_X(InternetCloseHandle), TT_X(InternetCrackUrlW), TT_X(InternetCrackUrlA), TT_X(InternetCreateUrlW), TT_X(InternetCreateUrlA),
    TT_X(InternetSetCookieW), TT_X(InternetSetCookieA), TT_X(InternetSetCookieExW), TT_X(InternetSetCookieExA),
    TT_X(InternetGetCookieW), TT_X(InternetGetCookieA), TT_X(InternetGetCookieExW), TT_X(InternetGetCookieExA),
    TT_X(InternetGetLastResponseInfoW), TT_X(InternetGetLastResponseInfoA), TT_X(InternetErrorDlg),
    TT_X(InternetTimeFromSystemTimeA), TT_X(InternetTimeFromSystemTimeW), TT_X(InternetTimeToSystemTimeA), TT_X(InternetTimeToSystemTimeW),
    TT_X(InternetCanonicalizeUrlA), TT_X(InternetCanonicalizeUrlW),
    TT_X(CreateUrlCacheEntryW), TT_X(CreateUrlCacheEntryA),
    TT_X(CommitUrlCacheEntryW), TT_X(CommitUrlCacheEntryA),
    TT_X(GetUrlCacheEntryInfoExW), TT_X(GetUrlCacheEntryInfoExA), TT_X(GetUrlCacheEntryInfoW), TT_X(GetUrlCacheEntryInfoA),
    TT_X(SetUrlCacheEntryInfoW), TT_X(SetUrlCacheEntryInfoA),
    TT_X(RetrieveUrlCacheEntryFileW), TT_X(RetrieveUrlCacheEntryFileA),
    TT_X(UnlockUrlCacheEntryFileW), TT_X(UnlockUrlCacheEntryFileA), TT_X(UnlockUrlCacheEntryFile),
    TT_X(RetrieveUrlCacheEntryStreamW), TT_X(RetrieveUrlCacheEntryStreamA),
    TT_X(ReadUrlCacheEntryStream), TT_X(UnlockUrlCacheEntryStream),
    TT_X(DeleteUrlCacheEntryW), TT_X(DeleteUrlCacheEntryA), TT_X(DeleteUrlCacheEntry),
    TT_X(FindFirstUrlCacheEntryW), TT_X(FindFirstUrlCacheEntryA),
    TT_X(FindNextUrlCacheEntryW), TT_X(FindNextUrlCacheEntryA),
    TT_X(FindCloseUrlCache))
