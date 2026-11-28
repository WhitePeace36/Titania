/*
 * WinHTTP on the engine in http.cpp (libcurl): sessions, connections, requests (sync and async),
 * header queries, options, credentials, URL helpers; and the proxy configuration side. Proxy
 * settings come from the usual Linux environment variables (https_proxy, http_proxy, no_proxy);
 * there is no WPAD, so automatic discovery fails the way it does on a network without a PAC script.
 *
 * Async sessions (WINHTTP_FLAG_ASYNC): calls return at once and complete with the documented
 * callbacks (SENDREQUEST_COMPLETE, HEADERS_AVAILABLE, DATA_AVAILABLE, READ_COMPLETE, WRITE_COMPLETE,
 * REQUEST_ERROR) on the request's worker thread, in order; a callback may issue the next call.
 * HANDLE_CLOSING is the last callback a handle gets. WebSockets are not implemented.
 */
#include "http.h"
#include <atomic>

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
    size_t n = (tt_wcslen(w.c_str()) + 1) * 2;
    WCHAR *r = (WCHAR *)tt_local_alloc(n, false);
    memcpy(r, w.c_str(), n);
    return r;
}
std::string u8(const WCHAR *w, int n = -1) { if (!w) return ""; char *s = tt_w2u(w, n); std::string r = s ? s : ""; free(s); return r; }

typedef void (WINAPI *status_cb)(void *h, DWORD_PTR ctx, DWORD status, void *info, DWORD len);
struct async_result { DWORD_PTR dwResult; DWORD dwError; };
constexpr uint32_t MAGIC = 0x57485454;
enum { K_SESSION = 1, K_CONNECT = 2, K_REQUEST = 3, K_RESOLVER = 4 };

struct whandle {
    uint32_t magic = MAGIC; int kind;
    whandle *parent = nullptr;
    bool async = false, closed = false;
    status_cb cb = nullptr; DWORD mask = 0; DWORD_PTR ctx = 0;
    long connect_ms = 60000, recv_ms = 30000; DWORD sec_flags = 0, decompress = 0, redirect_policy = 1, disabled = 0;
    std::string agent, proxy, bypass; DWORD access = 0;   /* session */
    tt_http_share *share = nullptr;
    std::string host; WORD port = 0;                      /* connect */
    std::string verb, url; bool secure = false;           /* request */
    std::string user, pass;
    std::vector<std::pair<std::string, std::string>> headers;
    tt_http_req *req = nullptr;
    tt_http_worker *worker = nullptr;
};
whandle *get(void *h, int kind = 0)
{
    whandle *w = (whandle *)h;
    if (!w || w->magic != MAGIC || w->closed) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return nullptr; }
    if (kind && w->kind != kind) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return nullptr; }
    return w;
}
whandle *create(int kind, whandle *parent)
{
    whandle *h = new whandle;
    h->kind = kind; h->parent = parent;
    if (parent) {
        h->async = parent->async; h->cb = parent->cb; h->mask = parent->mask; h->ctx = parent->ctx;
        h->connect_ms = parent->connect_ms; h->recv_ms = parent->recv_ms; h->sec_flags = parent->sec_flags;
        h->decompress = parent->decompress; h->redirect_policy = parent->redirect_policy; h->disabled = parent->disabled;
    }
    return h;
}
whandle *session_of(whandle *h) { while (h && h->kind != K_SESSION) h = h->parent; return h; }
void notify(whandle *h, DWORD status, void *info, DWORD len) { if (h->cb && (h->mask & status)) h->cb(h, h->ctx, status, info, len); }
void created(whandle *h) { void *self = h; notify(h, 0x400 /* HANDLE_CREATED */, &self, sizeof self); }
DWORD map_err(tt_http_err e)
{
    switch (e) {
    case TT_HTTP_OK: return 0;
    case TT_HTTP_URL: return ERROR_WINHTTP(5);
    case TT_HTTP_SCHEME: return ERROR_WINHTTP(6);
    case TT_HTTP_RESOLVE: return ERROR_WINHTTP(7);
    case TT_HTTP_CONNECT: return ERROR_WINHTTP(29);
    case TT_HTTP_TIMEOUT: return ERROR_WINHTTP(2);
    case TT_HTTP_TLS: case TT_HTTP_CERT: return ERROR_WINHTTP(175);   /* SECURE_FAILURE */
    case TT_HTTP_RESET: return ERROR_WINHTTP(30);   /* CONNECTION_ERROR */
    case TT_HTTP_PROTOCOL: return ERROR_WINHTTP(152);
    case TT_HTTP_REDIRECT: return ERROR_WINHTTP(156);
    case TT_HTTP_CANCELLED: return ERROR_WINHTTP(17);
    default: return ERROR_WINHTTP(4);
    }
}
tt_http_worker *worker(whandle *h) { if (!h->worker) h->worker = new tt_http_worker; return h->worker; }
void fail_async(whandle *h, DWORD api, DWORD err)
{
    if (h->closed) return;
    if (err == ERROR_WINHTTP(175)) {
        DWORD f = h->req && h->req->err == TT_HTTP_CERT ? 0x8 /* INVALID_CA */ : 0x80000000u /* SECURITY_CHANNEL_ERROR */;
        notify(h, 0x10000 /* SECURE_FAILURE */, &f, sizeof f);
    }
    async_result r{ api, err };
    notify(h, 0x200000 /* REQUEST_ERROR */, &r, sizeof r);
}
/* proxy for a request: "" = environment, "-" = none */
std::string proxy_for(whandle *s, bool secure)
{
    if (!s) return "";
    if (s->access == 1 /* NO_PROXY */) return "-";
    if (s->access != 3 /* NAMED_PROXY */ || s->proxy.empty()) return "";
    std::string list = s->proxy, pick;
    size_t a = 0;
    while (a <= list.size()) {   /* "host:port" or "http=host:port;https=host:port" */
        size_t e = list.find_first_of("; ", a); if (e == std::string::npos) e = list.size();
        std::string item = list.substr(a, e - a);
        size_t eq = item.find('=');
        if (!item.empty()) {
            if (eq == std::string::npos) { if (pick.empty()) pick = item; }
            else if (item.compare(0, eq, secure ? "https" : "http") == 0) pick = item.substr(eq + 1);
        }
        a = e + 1;
    }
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
    if (!c) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memset(c, 0, sizeof *c);
    std::string list = env_proxy_list(), b = env_bypass();
    if (!list.empty()) c->lpszProxy = wdup(list);
    if (!b.empty()) c->lpszProxyBypass = wdup(b);
    return TRUE;
}
struct PROXY_INFO { DWORD dwAccessType; WCHAR *lpszProxy, *lpszProxyBypass; };
static WINAPI BOOL tt_WinHttpGetDefaultProxyConfiguration(PROXY_INFO *p)
{
    if (!p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string list = env_proxy_list(), b = env_bypass();
    p->dwAccessType = list.empty() ? 1 /* NO_PROXY */ : 3 /* NAMED_PROXY */;
    p->lpszProxy = list.empty() ? nullptr : wdup(list);
    p->lpszProxyBypass = list.empty() || b.empty() ? nullptr : wdup(b);
    return TRUE;
}
static WINAPI BOOL tt_WinHttpSetDefaultProxyConfiguration(PROXY_INFO *p) { (void)p; return TRUE; }
static WINAPI BOOL tt_WinHttpDetectAutoProxyConfigUrl(DWORD flags, WCHAR **url) { (void)flags; if (url) *url = nullptr; tt_set_last_error(ERROR_WINHTTP_AUTODETECTION_FAILED); return FALSE; }
static WINAPI BOOL tt_WinHttpGetProxyForUrl(void *h, const WCHAR *url, void *opts, void *info)
{
    (void)url; (void)opts; (void)info;
    if (!get(h)) return FALSE;
    tt_set_last_error(ERROR_WINHTTP_AUTODETECTION_FAILED);
    return FALSE;
}
static WINAPI DWORD tt_WinHttpCreateProxyResolver(void *session, void **out)
{
    whandle *s = get(session, K_SESSION);
    if (!s || !out) return ERROR_INVALID_PARAMETER;
    *out = create(K_RESOLVER, s);
    return 0;
}
static WINAPI DWORD tt_WinHttpGetProxyForUrlEx(void *resolver, const WCHAR *url, void *opts, DWORD_PTR ctx)
{
    (void)url; (void)opts; (void)ctx;
    whandle *w = (whandle *)resolver;
    if (!w || w->magic != MAGIC || w->kind != K_RESOLVER) return ERROR_WINHTTP_INCORRECT_HANDLE_TYPE;
    return ERROR_WINHTTP_AUTODETECTION_FAILED;   /* synchronously: no PAC script to evaluate */
}
static WINAPI DWORD tt_WinHttpGetProxyResult(void *resolver, void *result) { (void)resolver; (void)result; return ERROR_WINHTTP_INCORRECT_HANDLE_STATE; }
static WINAPI void tt_WinHttpFreeProxyResult(void *result) { (void)result; }
static WINAPI BOOL tt_WinHttpCheckPlatform(void) { return TRUE; }

/* ---- sessions, connections, requests ---- */
static WINAPI void *tt_WinHttpOpen(const WCHAR *agent, DWORD access, const WCHAR *proxy, const WCHAR *bypass, DWORD flags)
{
    whandle *h = create(K_SESSION, nullptr);
    h->agent = u8(agent); h->access = access; h->proxy = u8(proxy); h->bypass = u8(bypass);
    for (char &c : h->bypass) if (c == ';' || c == ' ') c = ',';
    h->async = flags & 0x10000000;   /* WINHTTP_FLAG_ASYNC */
    h->share = tt_http_share_new();  /* cookies and connections per session, as on Windows */
    if (!tt_http_available()) TT_FIXME("WinHTTP: no libcurl; requests will fail\n");
    return h;
}
static WINAPI void *tt_WinHttpConnect(void *s, const WCHAR *server, WORD port, DWORD reserved)
{
    (void)reserved;
    whandle *sh = get(s, K_SESSION);
    if (!sh) return nullptr;
    if (!server || !*server) { tt_set_last_error(ERROR_WINHTTP(5)); return nullptr; }
    whandle *h = create(K_CONNECT, sh);
    h->host = u8(server); h->port = port;
    if (h->host.size() > 1 && h->host[0] == '[') h->host = h->host.substr(1, h->host.size() - 2);
    created(h);
    return h;
}
static WINAPI void *tt_WinHttpOpenRequest(void *c, const WCHAR *verb, const WCHAR *object, const WCHAR *version, const WCHAR *referrer, const WCHAR **accept, DWORD flags)
{
    (void)version;
    whandle *ch = get(c, K_CONNECT);
    if (!ch) return nullptr;
    whandle *h = create(K_REQUEST, ch);
    h->verb = verb && *verb ? u8(verb) : "GET";
    h->secure = flags & 0x00800000;   /* WINHTTP_FLAG_SECURE */
    WORD port = ch->port ? ch->port : h->secure ? 443 : 80;
    std::string host = ch->host.find(':') != std::string::npos ? "[" + ch->host + "]" : ch->host;
    std::string obj = object && *object ? u8(object) : "/";
    if (obj[0] != '/' && obj[0] != '*') obj = "/" + obj;
    bool def = port == (h->secure ? 443 : 80);
    h->url = std::string(h->secure ? "https://" : "http://") + host + (def ? "" : ":" + std::to_string(port)) + ((flags & 0x40) ? obj : tt_http_escape_path(obj));
    if (referrer && *referrer) h->headers.emplace_back("Referer", u8(referrer));
    std::string acc;
    for (int i = 0; accept && accept[i]; i++) { std::string t = u8(accept[i]); if (!t.empty()) acc += (acc.empty() ? "" : ", ") + t; }
    if (!acc.empty()) h->headers.emplace_back("Accept", acc);
    if (flags & 0x100 /* REFRESH */) { h->headers.emplace_back("Pragma", "no-cache"); h->headers.emplace_back("Cache-Control", "no-cache"); }
    created(h);
    TT_TRACE("WinHTTP: %s %s\n", h->verb.c_str(), h->url.c_str());
    return h;
}
static WINAPI BOOL tt_WinHttpAddRequestHeaders(void *r, const WCHAR *hd, DWORD n, DWORD mod)
{
    whandle *h = get(r, K_REQUEST);
    if (!h) return FALSE;
    if (!hd) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_http_add_headers(h->headers, u8(hd, n == (DWORD)-1 ? -1 : (int)n), mod)) { tt_set_last_error(mod & 0x10000000 ? ERROR_WINHTTP(155) : ERROR_WINHTTP(153)); return FALSE; }
    return TRUE;
}

static bool start(whandle *h, const void *opt, DWORD optlen, DWORD total)
{
    if (!h->req) h->req = new tt_http_req;
    tt_http_req *r = h->req;
    tt_http_stop(r);
    whandle *s = session_of(h);
    r->method = h->verb; r->url = h->url; r->headers = h->headers;
    r->agent = s ? s->agent : "";
    r->proxy = proxy_for(s, h->secure);
    r->noproxy = s && s->access == 3 ? s->bypass : "";
    r->user = h->user; r->pass = h->pass;
    r->follow = h->redirect_policy != 0 && !(h->disabled & 2);
    r->https_to_http = h->redirect_policy == 2;
    r->cookies = !(h->disabled & 1);
    r->verify = !(h->sec_flags & 0x3300);   /* SECURITY_FLAG_IGNORE_UNKNOWN_CA, _WRONG_USAGE, _CERT_CN_INVALID, _CERT_DATE_INVALID */
    r->decompress = h->decompress != 0;
    r->connect_ms = h->connect_ms; r->recv_ms = h->recv_ms > 0 ? h->recv_ms : 0;
    r->share = s ? s->share : nullptr;
    r->upload_total = total < optlen ? optlen : total;
    r->up.assign(opt ? (const char *)opt : "", opt ? optlen : 0);
    r->up_pos = 0;
    if (!tt_http_start(r)) { tt_log("WinHTTP: %s %s: %s\n", h->verb.c_str(), h->url.c_str(), r->errtext.c_str()); tt_set_last_error(ERROR_WINHTTP(4)); return false; }
    return true;
}
static WINAPI BOOL tt_WinHttpSendRequest(void *r, const WCHAR *hd, DWORD hlen, void *opt, DWORD optlen, DWORD total, DWORD_PTR ctx)
{
    whandle *h = get(r, K_REQUEST);
    if (!h) return FALSE;
    if (hd && hlen) tt_http_add_headers(h->headers, u8(hd, hlen == (DWORD)-1 ? -1 : (int)hlen), 0xA0000000u);
    h->ctx = ctx;
    if (!start(h, opt, optlen, total)) return FALSE;
    uint64_t first = opt ? optlen : 0;   /* the rest comes through WinHttpWriteData */
    if (!h->async) {
        if (!tt_http_wait_sent(h->req, first)) { tt_set_last_error(map_err(h->req->err)); return FALSE; }
        return TRUE;
    }
    worker(h)->post([h, first] {
        notify(h, 0x10 /* SENDING_REQUEST */, nullptr, 0);
        if (!tt_http_wait_sent(h->req, first)) { fail_async(h, 5 /* API_SEND_REQUEST */, map_err(h->req->err)); return; }
        DWORD n = (DWORD)h->req->up_sent;
        notify(h, 0x20 /* REQUEST_SENT */, &n, sizeof n);
        if (!h->closed) notify(h, 0x400000 /* SENDREQUEST_COMPLETE */, nullptr, 0);
    });
    return TRUE;
}
static WINAPI BOOL tt_WinHttpWriteData(void *r, const void *buf, DWORD n, DWORD *written)
{
    whandle *h = get(r, K_REQUEST);
    if (!h) return FALSE;
    if (!h->req || !h->req->started) { tt_set_last_error(ERROR_WINHTTP_CANNOT_CALL_BEFORE_SEND); return FALSE; }
    tt_http_write(h->req, buf, n);
    if (!h->async) { if (written) *written = n; return TRUE; }
    worker(h)->post([h, n] { DWORD w = n; if (!h->closed) notify(h, 0x100000 /* WRITE_COMPLETE */, &w, sizeof w); });
    return TRUE;
}
static WINAPI BOOL tt_WinHttpReceiveResponse(void *r, void *reserved)
{
    (void)reserved;
    whandle *h = get(r, K_REQUEST);
    if (!h) return FALSE;
    if (!h->req || !h->req->started) { tt_set_last_error(ERROR_WINHTTP_CANNOT_CALL_BEFORE_SEND); return FALSE; }
    if (!h->async) {
        if (!tt_http_wait_headers(h->req)) { tt_set_last_error(map_err(h->req->err)); return FALSE; }
        return TRUE;
    }
    worker(h)->post([h] {
        notify(h, 0x40 /* RECEIVING_RESPONSE */, nullptr, 0);
        if (!tt_http_wait_headers(h->req)) { fail_async(h, 1 /* API_RECEIVE_RESPONSE */, map_err(h->req->err)); return; }
        DWORD n = (DWORD)h->req->raw.size();
        notify(h, 0x80 /* RESPONSE_RECEIVED */, &n, sizeof n);
        if (!h->closed) notify(h, 0x20000 /* HEADERS_AVAILABLE */, nullptr, 0);
    });
    return TRUE;
}
static bool have_response(whandle *h)
{
    if (!h->req || !h->req->started || !h->req->headers_done) { tt_set_last_error(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); return false; }
    return true;
}
static WINAPI BOOL tt_WinHttpQueryDataAvailable(void *r, DWORD *avail)
{
    whandle *h = get(r, K_REQUEST);
    if (!h || !have_response(h)) return FALSE;
    if (!h->async) {
        size_t k = tt_http_avail(h->req, true);
        if (!k && h->req->err != TT_HTTP_OK && h->req->err != TT_HTTP_CANCELLED) { tt_set_last_error(map_err(h->req->err)); return FALSE; }
        if (avail) *avail = (DWORD)k;
        return TRUE;
    }
    worker(h)->post([h, avail] {
        size_t k = tt_http_avail(h->req, true);
        if (!k && h->req->err != TT_HTTP_OK) { fail_async(h, 2 /* API_QUERY_DATA_AVAILABLE */, map_err(h->req->err)); return; }
        DWORD n = (DWORD)k;
        if (avail) *avail = n;
        if (!h->closed) notify(h, 0x40000 /* DATA_AVAILABLE */, &n, sizeof n);
    });
    return TRUE;
}
static WINAPI BOOL tt_WinHttpReadData(void *r, void *buf, DWORD n, DWORD *got)
{
    whandle *h = get(r, K_REQUEST);
    if (!h || !have_response(h)) return FALSE;
    if (!h->async) {
        long k = tt_http_read(h->req, buf, n, false);
        if (k < 0) { tt_set_last_error(map_err(h->req->err)); return FALSE; }
        if (got) *got = (DWORD)k;
        return TRUE;
    }
    if (got) *got = 0;
    worker(h)->post([h, buf, n] {
        long k = tt_http_read(h->req, buf, n, false);
        if (k < 0) { fail_async(h, 3 /* API_READ_DATA */, map_err(h->req->err)); return; }
        if (!h->closed) notify(h, 0x80000 /* READ_COMPLETE */, buf, (DWORD)k);
    });
    return TRUE;
}

/* ---- headers ---- */
static BOOL put_wstring(const std::string &s, void *buf, DWORD *len)
{
    std::vector<WCHAR> w;
    if (s.find('\0') != std::string::npos) for (unsigned char c : s) w.push_back(c);   /* RAW_HEADERS: NUL-separated */
    else { tt::U16 x(s.c_str()); for (const WCHAR *q = x.c_str(); q && *q; q++) w.push_back(*q); }
    size_t need = (w.size() + 1) * 2;
    if (!len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!buf || *len < need) { *len = (DWORD)need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, w.data(), w.size() * 2);
    ((WCHAR *)buf)[w.size()] = 0;
    *len = (DWORD)(w.size() * 2);
    return TRUE;
}
static WINAPI BOOL tt_WinHttpQueryHeaders(void *r, DWORD level, const WCHAR *name, void *buf, DWORD *len, DWORD *index)
{
    whandle *h = get(r, K_REQUEST);
    if (!h) return FALSE;
    bool reqh = level & 0x80000000u;
    if (!reqh && !have_response(h)) return FALSE;
    tt_http_req tmp, *q = h->req;
    if (reqh) { tmp.method = h->verb; tmp.url = h->url; tmp.headers = h->headers; q = &tmp; }
    std::string custom = (level & 0xFFFF) == 0xFFFF ? u8(name) : "";
    DWORD idx = index ? *index : 0;
    std::string v;
    int rc = tt_http_query(q, level, custom.c_str(), &idx, v);
    if (rc) { tt_set_last_error(rc == 2 ? ERROR_WINHTTP_INVALID_QUERY_REQUEST : ERROR_WINHTTP_HEADER_NOT_FOUND); return FALSE; }
    BOOL ok;
    if (level & 0x20000000u) {   /* FLAG_NUMBER */
        if (!buf || !len || *len < 4) { if (len) *len = 4; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        *(DWORD *)buf = (DWORD)strtoul(v.c_str(), nullptr, 10); *len = 4; ok = TRUE;
    } else if (level & 0x08000000u) {   /* FLAG_NUMBER64 */
        if (!buf || !len || *len < 8) { if (len) *len = 8; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        uint64_t n = strtoull(v.c_str(), nullptr, 10); memcpy(buf, &n, 8); *len = 8; ok = TRUE;
    } else if (level & 0x40000000u) {   /* FLAG_SYSTEMTIME */
        if (!buf || !len || *len < sizeof(tt_systemtime)) { if (len) *len = sizeof(tt_systemtime); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_http_parse_date(v.c_str(), (tt_systemtime *)buf)) { tt_set_last_error(ERROR_WINHTTP_HEADER_NOT_FOUND); return FALSE; }
        *len = sizeof(tt_systemtime); ok = TRUE;
    } else ok = put_wstring(v, buf, len);
    if (ok && index) *index = idx;
    return ok;
}
static WINAPI BOOL tt_WinHttpQueryAuthSchemes(void *r, DWORD *supported, DWORD *first, DWORD *target)
{
    whandle *h = get(r, K_REQUEST);
    if (!h || !have_response(h)) return FALSE;
    bool proxy = h->req->status == 407;
    DWORD level = proxy ? 41 : 40, idx = 0, sup = 0, fst = 0;
    std::string v;
    while (!tt_http_query(h->req, level, "", &idx, v)) {
        std::string s = v.substr(0, v.find(' '));
        DWORD b = !strcasecmp(s.c_str(), "Basic") ? 1 : !strcasecmp(s.c_str(), "NTLM") ? 2 : !strcasecmp(s.c_str(), "Passport1.4") ? 4 :
                  !strcasecmp(s.c_str(), "Digest") ? 8 : !strcasecmp(s.c_str(), "Negotiate") ? 16 : 0;
        if (b && !fst) fst = b;
        sup |= b;
    }
    if (!sup) { tt_set_last_error(ERROR_WINHTTP(4)); return FALSE; }
    if (supported) *supported = sup;
    if (first) *first = fst;
    if (target) *target = proxy ? 1 : 0;
    return TRUE;
}
static WINAPI BOOL tt_WinHttpSetCredentials(void *r, DWORD target, DWORD scheme, const WCHAR *user, const WCHAR *pass, void *params)
{
    (void)target; (void)scheme; (void)params;
    whandle *h = get(r, K_REQUEST);
    if (!h) return FALSE;
    h->user = u8(user); h->pass = u8(pass);
    return TRUE;
}

/* ---- options ---- */
static WINAPI BOOL tt_WinHttpSetTimeouts(void *hh, int resolve, int connect, int send, int receive)
{
    (void)resolve; (void)send;
    whandle *h = get(hh);
    if (!h) return FALSE;
    if (connect < -1 || receive < -1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    h->connect_ms = connect <= 0 ? 0 : connect;
    h->recv_ms = receive <= 0 ? 0 : receive;
    return TRUE;
}
static WINAPI BOOL tt_WinHttpQueryOption(void *hh, DWORD opt, void *buf, DWORD *len)
{
    if (!len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    whandle *h = get(hh);
    if (!h) return FALSE;
    auto dword = [&](DWORD v) -> BOOL {
        if (!buf || *len < 4) { *len = 4; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        *(DWORD *)buf = v; *len = 4; return TRUE;
    };
    switch (opt) {
    case 9: return dword(h->kind == K_SESSION ? 1 : h->kind == K_CONNECT ? 2 : 3);   /* HANDLE_TYPE */
    case 3: return dword((DWORD)h->connect_ms);
    case 6: case 7: return dword((DWORD)h->recv_ms);
    case 2: case 5: return dword(0);
    case 31: return dword((h->secure ? 1 | 0x20000000 : 0) | h->sec_flags);   /* SECURITY_FLAGS: SECURE | STRENGTH_STRONG */
    case 45: if (!buf || *len < sizeof(DWORD_PTR)) { *len = sizeof(DWORD_PTR); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
             *(DWORD_PTR *)buf = h->ctx; *len = sizeof(DWORD_PTR); return TRUE;
    case 34: return put_wstring(h->kind == K_REQUEST ? (h->req && h->req->started ? h->req->effective_url : h->url) : "", buf, len);
    case 41: { whandle *s = session_of(h); return put_wstring(s ? s->agent : "", buf, len); }
    case 88: return dword(h->redirect_policy);
    case 118: return dword(h->decompress);
    case 73: return dword(16);   /* MAX_CONNS_PER_SERVER */
    case 134: return dword(0);   /* HTTP_PROTOCOL_USED: HTTP/1.1 */
    case 0x1000: return put_wstring(h->user, buf, len);   /* USERNAME */
    }
    tt_set_last_error(ERROR_WINHTTP_INVALID_OPTION);
    return FALSE;
}
static WINAPI BOOL tt_WinHttpSetOption(void *hh, DWORD opt, void *buf, DWORD len)
{
    whandle *h = get(hh);
    if (!h) return FALSE;
    DWORD v = buf && len >= 4 ? *(DWORD *)buf : 0;
    switch (opt) {
    case 3: h->connect_ms = v; break;
    case 6: case 7: h->recv_ms = v; break;
    case 31: h->sec_flags = v; break;
    case 45: if (buf && len >= sizeof(DWORD_PTR)) h->ctx = *(DWORD_PTR *)buf; else if (buf) h->ctx = v; break;
    case 88: h->redirect_policy = v; break;
    case 118: h->decompress = v; break;
    case 63: h->disabled |= v; break;    /* DISABLE_FEATURE */
    case 79: h->disabled &= ~v; break;   /* ENABLE_FEATURE */
    case 41: if (whandle *s = session_of(h)) s->agent = u8((const WCHAR *)buf, len ? (int)len : -1); break;
    case 0x1000: h->user = u8((const WCHAR *)buf, len ? (int)len : -1); break;
    case 0x1001: h->pass = u8((const WCHAR *)buf, len ? (int)len : -1); break;
    case 38: if (buf) { PROXY_INFO *p = (PROXY_INFO *)buf; whandle *s = session_of(h); if (s) { s->access = p->dwAccessType; s->proxy = u8(p->lpszProxy); s->bypass = u8(p->lpszProxyBypass); } } break;
    default: break;   /* protocol versions, connection limits, TLS protocols, ...: libcurl's defaults */
    }
    return TRUE;
}
static WINAPI void *tt_WinHttpSetStatusCallback(void *hh, void *cb, DWORD flags, DWORD_PTR reserved)
{
    (void)reserved;
    whandle *h = get(hh);
    if (!h) return (void *)(LONG_PTR)-1;   /* WINHTTP_INVALID_STATUS_CALLBACK */
    void *old = (void *)h->cb;
    h->cb = (status_cb)cb; h->mask = flags;
    return old;
}
static WINAPI BOOL tt_WinHttpCloseHandle(void *hh)
{
    whandle *h = get(hh);
    if (!h) return FALSE;
    h->closed = true;
    if (h->req) tt_http_cancel(h->req);
    auto release = [h] {
        void *self = h;
        notify(h, 0x800 /* HANDLE_CLOSING */, &self, sizeof self);   /* the handle's last callback */
        if (h->req) { delete h->req; h->req = nullptr; }
        if (h->kind == K_SESSION) { tt_http_share_free(h->share); h->share = nullptr; }
        h->magic = 0;   /* the small handle struct stays: stale handles fail */
    };
    if (h->worker) h->worker->finish(release); else release();
    return TRUE;
}

/* ---- URL and time helpers ---- */
static WINAPI BOOL tt_WinHttpCrackUrl(const WCHAR *url, DWORD n, DWORD flags, tt_url_components<WCHAR> *uc)
{
    DWORD e = tt_crack_url(url, n, flags, uc, true);
    if (e) { tt_set_last_error(e); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_WinHttpCreateUrl(tt_url_components<WCHAR> *uc, DWORD flags, WCHAR *out, DWORD *len)
{
    (void)flags;
    if (!uc || !len || uc->dwStructSize != sizeof *uc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto comp = [](const WCHAR *s, DWORD n) { return s ? u8(s, n ? (int)n : -1) : std::string(); };
    std::string scheme = comp(uc->lpszScheme, uc->dwSchemeLength);
    if (scheme.empty()) scheme = uc->nScheme == 2 ? "https" : "http";
    std::string u = scheme + "://", user = comp(uc->lpszUserName, uc->dwUserNameLength), pass = comp(uc->lpszPassword, uc->dwPasswordLength);
    if (!user.empty()) u += user + (pass.empty() ? "" : ":" + pass) + "@";
    u += comp(uc->lpszHostName, uc->dwHostNameLength);
    int def = scheme == "https" ? 443 : 80;
    if (uc->nPort && uc->nPort != def) u += ":" + std::to_string(uc->nPort);
    std::string path = comp(uc->lpszUrlPath, uc->dwUrlPathLength);
    if (!path.empty() && path[0] != '/') u += "/";
    u += path + comp(uc->lpszExtraInfo, uc->dwExtraInfoLength);
    tt::U16 w(u.c_str());
    size_t wl = tt_wcslen(w.c_str());
    if (!out || *len < wl + 1) { *len = (DWORD)(wl + 1); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(out, w.c_str(), (wl + 1) * 2);
    *len = (DWORD)wl;
    return TRUE;
}
static WINAPI BOOL tt_WinHttpTimeFromSystemTime(const tt_systemtime *st, WCHAR *out)
{
    if (!st || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    char b[64]; tt_http_format_date(st, b);
    size_t i = 0; for (; b[i] && i < 61; i++) out[i] = (WCHAR)b[i];
    out[i] = 0;
    return TRUE;
}
static WINAPI BOOL tt_WinHttpTimeToSystemTime(const WCHAR *s, tt_systemtime *st)
{
    if (!s || !st || !tt_http_parse_date(u8(s).c_str(), st)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

TT_EXPORTS("winhttp", winhttp,
    TT_X(WinHttpGetIEProxyConfigForCurrentUser), TT_X(WinHttpGetDefaultProxyConfiguration), TT_X(WinHttpSetDefaultProxyConfiguration),
    TT_X(WinHttpDetectAutoProxyConfigUrl), TT_X(WinHttpOpen), TT_X(WinHttpCloseHandle), TT_X(WinHttpSetTimeouts),
    TT_X(WinHttpSetStatusCallback), TT_X(WinHttpGetProxyForUrl), TT_X(WinHttpCreateProxyResolver), TT_X(WinHttpGetProxyForUrlEx),
    TT_X(WinHttpGetProxyResult), TT_X(WinHttpFreeProxyResult), TT_X(WinHttpCheckPlatform), TT_X(WinHttpConnect),
    TT_X(WinHttpOpenRequest), TT_X(WinHttpAddRequestHeaders), TT_X(WinHttpSendRequest), TT_X(WinHttpWriteData),
    TT_X(WinHttpReceiveResponse), TT_X(WinHttpQueryDataAvailable), TT_X(WinHttpReadData), TT_X(WinHttpQueryHeaders),
    TT_X(WinHttpQueryAuthSchemes), TT_X(WinHttpSetCredentials), TT_X(WinHttpQueryOption), TT_X(WinHttpSetOption),
    TT_X(WinHttpCrackUrl), TT_X(WinHttpCreateUrl), TT_X(WinHttpTimeFromSystemTime), TT_X(WinHttpTimeToSystemTime))
