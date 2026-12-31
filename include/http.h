/*
 * HTTP(S) engine for WinINet and WinHTTP (src/http.cpp): the host's libcurl, loaded at run time.
 * One request = one transfer on a host thread; the API side reads the response body as it arrives
 * (bounded buffer, the transfer pauses while it is full) and feeds the request body as the program
 * writes it. Also: the shared async worker (a Windows thread per request that runs completions
 * and status callbacks in order), header queries and URL cracking used by both APIs.
 */
#pragma once
#include "titania.h"
#include "../src/util/try_alloc.h"
#include <pthread.h>
#include <deque>
#include <functional>
#include <string>
#include <vector>

struct tt_systemtime { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; };
struct tt_http_share;   /* cookie jar + connection cache (WinINet: one per process, WinHTTP: per session) */
struct tt_http_share_box;   /* refcounted CURLSH + cookie jar handle (rotates on TLS trust changes) */
tt_http_share *tt_http_share_global(void);
tt_http_share *tt_http_share_new(void);
void tt_http_share_free(tt_http_share *s);
/* "name=value; path=/; ..." under WinINet's rules (see http.cpp); 0 or a Win32 error */
DWORD tt_http_set_cookie(tt_http_share *s, const char *url, const char *cookie, bool httponly_ok, bool from_server = false);
void tt_http_end_session_cookies(tt_http_share *s);   /* INTERNET_OPTION_END_BROWSER_SESSION */
/* "a=1; b=2"; name: only the cookies of that name ("" names a cookie without one) */
std::string tt_http_get_cookies(tt_http_share *s, const char *url, bool httponly_ok = false, const char *name = nullptr);
std::string tt_http_cookies_netscape(tt_http_share *s);   /* persistent cookies as cookies.txt lines (ExportCookieFile) */
bool tt_http_cookie_import_line(tt_http_share *s, const char *line);   /* one cookies.txt line (ImportCookieFile) */

/* why a transfer failed; each API maps these to its own error numbers */
enum tt_http_err { TT_HTTP_OK, TT_HTTP_NOLIB, TT_HTTP_URL, TT_HTTP_SCHEME, TT_HTTP_RESOLVE, TT_HTTP_CONNECT, TT_HTTP_TIMEOUT,
                   TT_HTTP_TLS, TT_HTTP_CERT, TT_HTTP_RESET, TT_HTTP_PROTOCOL, TT_HTTP_REDIRECT, TT_HTTP_HTTPS_TO_HTTP, TT_HTTP_CANCELLED, TT_HTTP_OTHER,
                   TT_HTTP_CERT_REVOKED, TT_HTTP_CERT_REV_UNKNOWN };

/* single certificate checks a request may skip (ServerXMLHTTP's SXH_SERVER_CERT_IGNORE_*, WinHTTP's
 * SECURITY_FLAG_IGNORE_*); CA, date and usage need libcurl on OpenSSL, else they stay checked */
enum { TT_CERT_IGNORE_UNKNOWN_CA = 1, TT_CERT_IGNORE_DATE = 2, TT_CERT_IGNORE_WRONG_USAGE = 4, TT_CERT_IGNORE_CN = 8 };

/* the TLS peer a request went out to: set when the handshake is done (new or reused connection), before
 * the request is sent; empty on plain http. OpenSSL builds of libcurl only. */
struct tt_http_tls {
    std::vector<std::string> certs;   /* DER, the server's own first, then the chain it sent */
    unsigned version = 0, suite = 0, bits = 0;   /* wire version (0x0303: TLS 1.2), IANA cipher suite, cipher key bits */
    std::string suite_name;           /* IANA name, "TLS_AES_256_GCM_SHA384" */
};

/* local and remote TCP endpoint of the request's active/last connection (captured in libcurl's prereq callback) */
struct tt_http_conn_info {
    std::string local_ip, remote_ip;
    int local_port = 0, remote_port = 0;
};

constexpr size_t TT_HTTP_UPLOAD_WAIT = 4u << 20;             /* so much of a body in pieces may lie here unsent, then the writer waits */

enum { TT_HTTP_DECOMP_GZIP = 1u, TT_HTTP_DECOMP_DEFLATE = 2u };

struct tt_http_req {
    /* request: set before tt_http_start */
    std::string method = "GET", url, agent, proxy, noproxy;   /* proxy "": environment, "-": none */
    std::vector<std::pair<std::string, std::string>> headers;
    std::string user, pass, proxy_user, proxy_pass;
    unsigned auth = 0, proxy_auth = 0;                        /* WINHTTP_AUTH_SCHEME_* the credentials answer; 0: any (WinINet) */
    tt_http_share *share = nullptr;
    bool follow = true, verify = true, cookies = true, decompress = false, https_to_http = false;
    unsigned decompress_mask = 0;                             /* TT_HTTP_DECOMP_* bitmask (0: fallback to decompress ? GZIP|DEFLATE : 0) */
    bool decompress_inject_ae = true;                         /* true (WinHTTP/XHR): inject/append Accept-Encoding; false (WinINet): never inject */
    bool refused_is_answer = false;                           /* !https_to_http: the refused redirect is the answer, else TT_HTTP_HTTPS_TO_HTTP */
    unsigned ignore_cert = 0;                                 /* with verify: TT_CERT_IGNORE_* checks skipped */
    long connect_ms = 60000, recv_ms = 0;                     /* 0: no limit */
    long resolve_ms = 0, send_ms = 0, data_send_ms = 0, data_recv_ms = 0;
    DWORD max_conns = 0;                                      /* 0: unlimited; per-origin active transfer limit */
    long total_ms = 0;                                        /* the whole transfer, redirects included; 0: no limit */
    uint64_t upload_total = 0;                                /* request body size (tt_http_write) */
    bool chunked_upload = false;                              /* streaming upload without known Content-Length (Transfer-Encoding: chunked) */
    long max_redirects = 30;                                  /* CURLOPT_MAXREDIRS */
    DWORD secure_protocols = 0;                               /* WINHTTP_FLAG_SECURE_PROTOCOL_* (0: default) */
    size_t max_resp_hdr = 0;                                  /* 0: unlimited; cap on raw response header bytes when non-zero */
    bool want_tls = false;                                    /* capture the TLS peer (tt_http_tls_peer); off: no cost */
    bool check_revocation = false;                            /* no request to an https server whose certificates may be revoked */
    bool revocation_offline_ok = false;                       /* ... but a list that cannot be fetched is no reason */
    bool hold_send = false;                                   /* connected: wait for tt_http_send_go before sending */
    std::string client_cert_der, client_key_der;              /* optional mTLS client cert + private key (DER; key wiped on clear/dtor) */
    std::vector<std::string> client_cert_chain_der;           /* optional mTLS intermediate CA certs (DER) */

    /* transfer state, under mu */
    pthread_mutex_t start_mu;                                 /* serializes concurrent start() mutations on a handle */
    pthread_mutex_t mu; pthread_cond_t cv;
    bool started = false, joined = false;
    unsigned trust_gen = 0;                                   /* crypt32 trust generation captured at tt_http_start */
    bool sent = false, send_go = false, headers_done = false, done = false, cancel = false, paused = false, timed_out = false;
    bool upload_eof = false;                                  /* chunked_upload: WinHttpReceiveResponse signaled end of request body */
    bool cut_short = false;                                   /* this answer is the last although libcurl would go on: it is stopped */
    bool auth_wait = false;                                   /* a 401/407 libcurl may still answer: published at body or end */
    bool decompressed = false;                                /* final response matched active decompression */
    void *multi = nullptr;   /* the transfer's CURLM while it runs: a cancel wakes its poll at once (bug: closing an
                                in-flight request blocked up to 1 s) */
    tt_http_err err = TT_HTTP_OK; std::string errtext;
    long status = 0; std::string status_text, version = "HTTP/1.1", raw;   /* raw: final response's header block, CRLF lines */
    std::vector<std::pair<std::string, std::string>> resp;
    std::string effective_url;
    tt_http_tls tls;
    tt_http_conn_info conn_info;
    std::string body; size_t body_pos = 0; uint64_t received = 0;
    tt::TryBuf up; size_t up_pos = 0; uint64_t up_base = 0, up_sent = 0;
    uint64_t last_data_ms = 0;
    uint64_t up_moved = 0; bool up_ask = false;                /* a writer that waits: the server took something then; asks the transfer to look */
    bool websocket = false;                                   /* WinHTTP upgrade: ws/wss handshake, the connection is kept */
    void *ws_curl = nullptr; void *ws_hdrs = nullptr; void *ws_multi = nullptr;  /* after a 101: libcurl handles (tt_ws_take moves them out) */
    tt_http_share *xfer_share = nullptr;                       /* pinned ref for the active transfer thread */
    tt_http_share *ws_share = nullptr;                         /* pinned ref for ws_curl until tt_ws_take / cleanup */
    tt_http_share_box *ws_box = nullptr;                       /* pinned CURLSH box for ws_curl until tt_ws_take / cleanup */
    tt_http_req();
    ~tt_http_req();
};

void tt_http_apply_sec_flags(tt_http_req *r, DWORD flags);     /* SECURITY_FLAG_IGNORE_* / SXH_SERVER_CERT_IGNORE_* -> verify + ignore_cert */
inline tt_http_err tt_http_get_err(tt_http_req *r) { pthread_mutex_lock(&r->mu); tt_http_err e = r->err; pthread_mutex_unlock(&r->mu); return e; }
inline std::string tt_http_effective_url(tt_http_req *r) { pthread_mutex_lock(&r->mu); std::string u = r->effective_url; pthread_mutex_unlock(&r->mu); return u; }
inline size_t tt_http_raw_size(tt_http_req *r) { pthread_mutex_lock(&r->mu); size_t n = r->raw.size(); pthread_mutex_unlock(&r->mu); return n; }
inline uint64_t tt_http_up_sent(tt_http_req *r) { pthread_mutex_lock(&r->mu); uint64_t n = r->up_sent; pthread_mutex_unlock(&r->mu); return n; }
inline bool tt_http_headers_done(tt_http_req *r) { pthread_mutex_lock(&r->mu); bool d = r->headers_done; pthread_mutex_unlock(&r->mu); return d; }
inline bool tt_http_is_done(tt_http_req *r) { pthread_mutex_lock(&r->mu); bool d = r->done; pthread_mutex_unlock(&r->mu); return d; }
inline bool tt_http_is_started(tt_http_req *r) { pthread_mutex_lock(&r->mu); bool s = r->started; pthread_mutex_unlock(&r->mu); return s; }
inline long tt_http_status(tt_http_req *r) { pthread_mutex_lock(&r->mu); long s = r->status; pthread_mutex_unlock(&r->mu); return s; }
inline void tt_http_set_upload_size(tt_http_req *r, uint64_t total, bool chunked = false)
{
    if (!r) return;
    r->upload_total = chunked ? 0 : total;
    r->chunked_upload = chunked;
}
inline void tt_http_end_upload(tt_http_req *r) { pthread_mutex_lock(&r->mu); r->upload_eof = true; pthread_cond_broadcast(&r->cv); pthread_mutex_unlock(&r->mu); }
/* Attach (or clear when cert_len == 0 && key_len == 0) DER-encoded client cert + private key + optional intermediates for mTLS. */
bool tt_http_set_client_cert(tt_http_req *r, const uint8_t *cert_der, size_t cert_len,
                             const uint8_t *key_der, size_t key_len,
                             const std::vector<std::string> *chain_ders = nullptr);

bool tt_http_available(void);                          /* libcurl could be loaded */
bool tt_http_start(tt_http_req *r);                    /* false: TT_HTTP_NOLIB (r->err set) */
/* A piece of the body. send_ms < 0: never waits (buffered until OOM). Else the call waits for the network, at most
 * send_ms while the server takes nothing (0: no limit). Once the server has answered with 300 or more the call does not
 * wait, buffering until the transfer ends and dropping the rest afterwards: true, as if it were sent.
 * false: *why, TT_HTTP_OK for no memory or a buffer that cannot be read */
bool tt_http_write(tt_http_req *r, const void *p, size_t n, long send_ms = -1, tt_http_err *why = nullptr);
bool tt_http_write_waits(tt_http_req *r, size_t n);    /* a write of n bytes would have to wait now */
bool tt_http_wait_sent(tt_http_req *r, uint64_t bytes);   /* connected and `bytes` of the body sent; false: failed (r->err) */
bool tt_http_wait_headers(tt_http_req *r);             /* final response headers here; false: failed (r->err) */
size_t tt_http_avail(tt_http_req *r, bool wait);       /* bytes ready (wait: until > 0 or the end) */
bool tt_http_try_avail(tt_http_req *r, size_t *out, tt_http_err *err);   /* non-blocking: true if buffered bytes or done */
long tt_http_read(tt_http_req *r, void *p, size_t n, bool fill);   /* bytes, 0 at the end, -1 on a transfer error */
long tt_http_try_read(tt_http_req *r, void *p, size_t n);          /* non-blocking: bytes, 0 at end, -1 error, -2 would block */
void tt_http_stop(tt_http_req *r);                     /* cancel and join the transfer (r stays valid) */
void tt_http_cancel(tt_http_req *r);                   /* ask the transfer to stop; waiters return */
uint64_t tt_http_content_length(tt_http_req *r);       /* ~0ull: unknown */
void tt_http_send_go(tt_http_req *r);                  /* hold_send: the request may go out now */
bool tt_http_tls_peer(tt_http_req *r, tt_http_tls &out);   /* copy of r->tls; false: no TLS peer (yet) */
bool tt_http_conn_peer(tt_http_req *r, tt_http_conn_info &out);   /* copy of r->conn_info; false: not connected (yet) */
unsigned tt_http_ae_mask(const std::vector<std::pair<std::string, std::string>> &headers);
bool tt_http_decompressed(tt_http_req *r);

/* WebSocket connection after a 101 upgrade (WinHTTP): raw bytes through libcurl (TLS included); the
 * framing is the caller's. Sends and receives may run at the same time on two threads. */
struct tt_ws_conn;
tt_ws_conn *tt_ws_take(tt_http_req *r);                       /* null: no upgraded connection (no 101, or libcurl < 7.86) */
bool tt_ws_send_all(tt_ws_conn *c, const void *p, size_t n);  /* false: connection error or cancelled */
long tt_ws_recv_some(tt_ws_conn *c, void *p, size_t n);       /* bytes, 0 when the peer closed, -1 error or cancelled */
void tt_ws_cancel(tt_ws_conn *c);                             /* blocked and later calls fail */
void tt_ws_free(tt_ws_conn *c);

/* response/request header lookup by WinINet/WinHTTP query level. 0 ok, 1 not found, 2 bad level */
int tt_http_query(tt_http_req *r, DWORD level, const char *custom, DWORD *index, std::string &out);
bool tt_http_parse_date(const char *s, tt_systemtime *st);
void tt_http_parse_time_api(const char *s, tt_systemtime *st);   /* never fails; see http.cpp */
bool tt_http_lone_word(const char *s, size_t *len = nullptr);   /* "garbage", " Fri, ": one word of letters */
void tt_http_format_date(const tt_systemtime *st, char out[64]);
/* add/replace request headers from "Name: value\r\n..." with HTTP_ADDREQ_FLAG_* semantics; 0: ok, 1: syntax, 2: ADD_IF_NEW exists, 3: REPLACE missing */
/* keep_trailing: WinHTTP sends a value's trailing blanks as given (WinINet drops them, Win11 26100) */
int tt_http_add_headers(std::vector<std::pair<std::string, std::string>> &h, const std::string &text, DWORD flags, bool keep_trailing = false);
std::string tt_http_escape_path(const std::string &path);   /* spaces and non-ASCII percent-encoded */

/* URL cracking (InternetCrackUrl / WinHttpCrackUrl) on UTF-16 or ANSI */
struct tt_url_parts { size_t scheme[2], user[2], pass[2], host[2], port[2], path[2], extra[2]; bool authority; };
template <class C> bool tt_url_split(const C *u, size_t n, tt_url_parts &p);
/* URL_COMPONENTS(A/W); WinHTTP's is URL_COMPONENTSW */
template <class C> struct tt_url_components {
    DWORD dwStructSize; C *lpszScheme; DWORD dwSchemeLength; int nScheme; C *lpszHostName; DWORD dwHostNameLength; WORD nPort;
    C *lpszUserName; DWORD dwUserNameLength; C *lpszPassword; DWORD dwPasswordLength; C *lpszUrlPath; DWORD dwUrlPathLength;
    C *lpszExtraInfo; DWORD dwExtraInfoLength;
};
/* InternetCrackUrl / WinHttpCrackUrl (wininet.cpp): 0 or a Windows error */
template <class C> DWORD tt_crack_url(const C *url, DWORD n, DWORD flags, tt_url_components<C> *uc, bool winhttp);

namespace tt { class UnwindUndo; }
/* async completions: a Windows thread per request runs queued jobs (callbacks) in order */
struct tt_http_worker {
    pthread_mutex_t mu; pthread_cond_t cv;
    std::deque<std::function<void()>> q;
    bool quit = false, running = false, active = false;
    uint64_t active_fid = 0;
    std::function<void()> on_exit;   /* runs on the worker after the last job (frees the owner) */
    tt_http_worker();
    ~tt_http_worker();
    int try_enter_inline();               /* 0=busy/quit, 1=already active on this thread, 2=claimed idle strand (must leave_inline) */
    void leave_inline();                  /* release a claim from try_enter_inline()==2; schedules queued jobs or quit on_exit */
    void leave_inline_guarded(tt::UnwindUndo *outer_u, void *st);
    static void *inline_state_alloc();
    static void inline_state_bind(void *st, tt_http_worker *w);
    static void inline_state_free(void *st);
    static void inline_undo(void *arg);
    static void drain_rescued();
    bool post(std::function<void()> f, tt::UnwindUndo *disarm_on_push = nullptr);   /* starts the thread on first use; false if thread creation failed */
    void finish(std::function<void()> last);   /* run `last` after the queued jobs, then exit; runs inline when idle */
};
