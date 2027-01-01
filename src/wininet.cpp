/*
 * WinINet: HTTP and HTTPS on the engine in http.cpp (libcurl), plus connectivity queries, URL
 * cracking and cookies.
 *   InternetOpen -> session, InternetConnect -> server, HttpOpenRequest -> request;
 *   HttpSendRequest(Ex)/InternetWriteFile/HttpEndRequest, HttpQueryInfo, InternetReadFile(Ex),
 *   InternetQueryDataAvailable; InternetOpenUrl does all of that for a URL.
 * Async sessions (INTERNET_FLAG_ASYNC): operations that would wait return ERROR_IO_PENDING and
 * finish with INTERNET_STATUS_REQUEST_COMPLETE on the request's worker thread, as on Windows.
 * Status callbacks go only to handles with a non-zero context (like IE5+ WinINet).
 * Also implements RFC 959 FTP, RFC 1436 Gopher, and disk-backed URL cache groups/containers/config.
 * Cookies live for the process (not persisted).
 */
#include "http.h"
#include "util/vm_probe.h"
#include "util/guest_probe.h"
void tt_http_set_upload_size(tt_http_req *r, uint64_t optlen, DWORD total, bool allow_ignore_ff);   /* src/http.cpp */
DWORD tt_ws_send_sync(tt_ws_conn *c, DWORD type, const void *snap, DWORD len);                      /* src/http.cpp */
DWORD tt_ws_recv_try_begin(tt_ws_conn *c);                                                          /* src/http.cpp */
void tt_ws_recv_end(tt_ws_conn *c);                                                                 /* src/http.cpp */
DWORD tt_ws_recv_frame(tt_ws_conn *c, void *buf, DWORD len, DWORD *got, DWORD *type, bool guest);   /* src/http.cpp */
DWORD tt_ws_shutdown_try_begin(tt_ws_conn *c);                                                      /* src/http.cpp */
DWORD tt_ws_send_close(tt_ws_conn *c, USHORT status, const void *reason, DWORD len);                /* src/http.cpp */
DWORD tt_ws_close_sync(tt_ws_conn *c, USHORT status, const void *reason, DWORD len);                /* src/http.cpp */
DWORD tt_ws_query_close(tt_ws_conn *c, USHORT *status, std::string &reason);                        /* src/http.cpp */
int tt_http_add_headers_sv(std::vector<std::pair<std::string, std::string>> &h, const char *data, size_t len, DWORD flags, bool keep_trailing = false); /* src/http.cpp */
DWORD tt_http_set_client_cert_ctx(tt_http_req *r, const void *buf, DWORD len); /* src/winhttp.cpp */
bool tt_winhttp_eval_pac_url(const std::string &pac_url, const std::string &target_url, bool &is_direct, std::string &proxy_out); /* src/winhttp.cpp */
#include "crypt_int.h"
#include "nls.h"
#include "util/stdcall_takes.h"
#include "util/ascii.h"
#include "util/base64.h"
#include "util/code_ptr.h"
#include "util/fd_io.h"
#include "util/file_save.h"
#include "util/flock_ns.h"
#include "util/fnv1a.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/readlink_str.h"
#include "util/http_url.h"
#include "util/call_refs.h"
#include "util/unwind_undo.h"
#include "util/unwind_lock.h"
#include "util/http_verb.h"
#include "util/io_threads.h"
#include "util/k32_alloc.h"
#include "util/keep_errno.h"
#include "util/mb_tail.h"
#include "util/open_eintr.h"
#include "util/poll_eintr.h"
#include "util/proxy_list.h"
#include "util/random.h"
#include "util/rwlock.h"
#include "util/save_beside.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/url_pct.h"
#include "util/wipe.h"
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <deque>
#include <fcntl.h>
#include <ifaddrs.h>
#include <map>
#include <net/if.h>
#include <netdb.h>
#include <poll.h>
#include <set>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unordered_set>
#include <time.h>
#include <type_traits>
#include <unistd.h>
#include <unordered_map>
#include <string_view>
#include <new>
#include <optional>

#define TT_CACHED_BUILTIN(dll, name) \
    ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

#define INTERNET_CONNECTION_LAN        0x02
#define INTERNET_CONNECTION_OFFLINE    0x20
#define INTERNET_CONNECTION_CONFIGURED 0x40
#define ERR(n) (12000 + (n))
#define ERROR_INTERNET_OUT_OF_HANDLES  ERR(1)
#define ERROR_INTERNET_TIMEOUT         ERR(2)
#define ERROR_INTERNET_EXTENDED_ERROR  ERR(3)
#define ERROR_INTERNET_INTERNAL_ERROR  ERR(4)
#define ERROR_INTERNET_INVALID_URL     ERR(5)
#define ERROR_INTERNET_UNRECOGNIZED_SCHEME ERR(6)
#define ERROR_INTERNET_NAME_NOT_RESOLVED ERR(7)
#define ERROR_INTERNET_INVALID_OPTION  ERR(9)
#define ERROR_INTERNET_BAD_OPTION_LENGTH ERR(10)
#define ERROR_INTERNET_INCORRECT_HANDLE_TYPE ERR(18)
#define ERROR_INTERNET_INCORRECT_HANDLE_STATE ERR(19)
#define ERROR_INTERNET_CANNOT_CONNECT  ERR(29)
#define ERROR_INTERNET_LOGIN_FAILURE   ERR(15)
#define ERROR_INTERNET_INVALID_OPERATION ERR(16)
#define ERROR_WRITE_FAULT              29
#define ERROR_READ_FAULT               30
#define ERROR_FTP_TRANSFER_IN_PROGRESS ERR(110)
#define ERROR_FTP_DROPPED              ERR(111)
#define ERROR_GOPHER_PROTOCOL_ERROR    ERR(130)
#define ERROR_GOPHER_NOT_FILE          ERR(131)
#define ERROR_GOPHER_DATA_ERROR        ERR(132)
#define ERROR_GOPHER_END_OF_DATA       ERR(133)
#define ERROR_GOPHER_INVALID_LOCATOR   ERR(134)
#define ERROR_GOPHER_INCORRECT_LOCATOR_TYPE ERR(135)
#define ERROR_GOPHER_NOT_GOPHER_PLUS   ERR(136)
#define ERROR_GOPHER_ATTRIBUTE_NOT_FOUND ERR(137)
#define ERROR_GOPHER_UNKNOWN_LOCATOR   ERR(138)
#define ERROR_HTTP_HEADER_NOT_FOUND    ERR(150)
#define ERROR_HTTP_INVALID_QUERY_REQUEST ERR(154)
#define ERROR_HTTP_HEADER_ALREADY_EXISTS ERR(155)
#define ERROR_IO_PENDING 997
#define ERROR_INSUFFICIENT_BUFFER 122
#define ERROR_NO_MORE_ITEMS 259
#define ERROR_ALREADY_EXISTS 183
#define ERROR_NOT_CONNECTED 2250
#ifndef ERROR_NEGATIVE_SEEK
#define ERROR_NEGATIVE_SEEK 131
#endif
#ifndef ERROR_ARITHMETIC_OVERFLOW
#define ERROR_ARITHMETIC_OVERFLOW 534
#endif
#ifndef INVALID_SET_FILE_POINTER
#define INVALID_SET_FILE_POINTER ((DWORD)-1)
#endif

/* ---- connectivity ---- */
/* Check real network interface reachability: non-loopback IFF_UP interface with an IP address
 * (getifaddrs) or a default route (IPv4 0.0.0.0/0 or IPv6 ::/0) in the host's routing tables. */
static bool host_has_live_interface(void)
{
    tt::KeepErrno ke;
    struct ifaddrs *ifas = nullptr;
    if (getifaddrs(&ifas) != 0 || !ifas) return false;
    bool ok = false;
    for (struct ifaddrs *ifa = ifas; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;
        if (!(ifa->ifa_flags & IFF_UP)) continue;
        if (ifa->ifa_flags & IFF_LOOPBACK) continue;
        int fam = ifa->ifa_addr->sa_family;
        if (fam == AF_INET) {
            const auto *sin = (const struct sockaddr_in *)ifa->ifa_addr;
            if (sin->sin_addr.s_addr != 0 && (ntohl(sin->sin_addr.s_addr) >> 24) != 127) { ok = true; break; }
        } else if (fam == AF_INET6) {
            const auto *sin6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
            if (!IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr) && !IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr) &&
                !IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr)) { ok = true; break; }
        }
    }
    freeifaddrs(ifas);
    return ok;
}
static bool host_online(void)
{
    tt::KeepErrno ke;
    static std::atomic<uint64_t> cache{0};
    struct timespec ts;
    int64_t now_ms = clock_gettime(CLOCK_MONOTONIC, &ts) == 0
        ? (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000
        : 0;
    uint64_t c = cache.load(std::memory_order_acquire);
    if (c && now_ms > 0 && (uint64_t)now_ms >= (c >> 1) && (uint64_t)now_ms - (c >> 1) < 1500u)
        return (c & 1u) != 0;

    bool res = false;
    std::string line;
    if (FILE *f = fopen("/proc/net/route", "re")) {
        while (tt_getline_str(f, line)) {
            char ifc[64]; unsigned dst, gw, flags;
            if (sscanf(line.c_str(), "%63s %x %x %x", ifc, &dst, &gw, &flags) == 4 && dst == 0 && (flags & 1 /* RTF_UP */) && strcmp(ifc, "lo")) { res = true; break; }
        }
        fclose(f);
    }
    if (!res) {
        if (FILE *f = fopen("/proc/net/ipv6_route", "re")) {
            while (tt_getline_str(f, line)) {
                char dst[40], ifc[64]; unsigned plen;
                if (sscanf(line.c_str(), "%32s %x %*s %*s %*s %*s %*s %*s %*s %63s", dst, &plen, ifc) == 3 && plen == 0 && strcmp(ifc, "lo")) { res = true; break; }
            }
            fclose(f);
        }
    }
    if (!res)
        res = host_has_live_interface();

    if (now_ms > 0)
        cache.store(((uint64_t)now_ms << 1) | (res ? 1u : 0u), std::memory_order_release);
    return res;
}
static WINAPI BOOL tt_InternetGetConnectedState(DWORD *flags, DWORD reserved)
{
    if (reserved != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    bool on = host_online();
    if (flags) {
        if (!tt_mem_writable(flags, sizeof *flags)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        *flags = on ? (0x10u /* INTERNET_RAS_INSTALLED */ | INTERNET_CONNECTION_LAN)
                    : (0x10u /* INTERNET_RAS_INSTALLED */ | INTERNET_CONNECTION_CONFIGURED | INTERNET_CONNECTION_OFFLINE);
    }
    tt_set_last_error(0);
    return on;
}
static WINAPI BOOL tt_InternetGetConnectedStateExW(DWORD *flags, WCHAR *name, DWORD n, DWORD reserved)
{
    if (reserved != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (name && n) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes) || !tt_mem_writable(name, bytes)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    BOOL on = tt_InternetGetConnectedState(flags, reserved);
    if (name && n) {
        if (!on) {
            name[0] = 0;
        } else {
            const char *s = "LAN Connection"; DWORD i = 0;
            for (; s[i] && i + 1 < n; i++) name[i] = (WCHAR)s[i];
            name[i] = 0;
        }
    }
    return on;
}
static WINAPI BOOL tt_InternetGetConnectedStateExA(DWORD *flags, char *name, DWORD n, DWORD reserved)
{
    if (reserved != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (name && n) {
        if (!tt_mem_writable(name, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    BOOL on = tt_InternetGetConnectedState(flags, reserved);
    if (name && n) {
        if (!on) name[0] = 0;
        else snprintf(name, n, "LAN Connection");
    }
    return on;
}
static WINAPI BOOL tt_InternetGetConnectedStateEx(DWORD *flags, char *name, DWORD n, DWORD reserved)
{
    return tt_InternetGetConnectedStateExA(flags, name, n, reserved);
}
static WINAPI DWORD tt_InternetAttemptConnect(DWORD reserved)
{
    if (reserved != 0) return ERROR_INVALID_PARAMETER;
    return host_online() ? 0 : ERROR_INTERNET_CANNOT_CONNECT;
}
template <typename C> static bool url_has_scheme(const C *u, size_t n)
{
    for (size_t i = 1; i + 2 < n; i++)
        if (u[i] == ':' && u[i + 1] == '/' && u[i + 2] == '/') return true;
    return false;
}
static WINAPI BOOL tt_InternetCheckConnectionW(const WCHAR *url, DWORD flags, DWORD reserved)
{
    if (reserved != 0 || (flags & ~1u /* FLAG_ICC_FORCE_CONNECTION */)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (url) {
        size_t n = 0;
        if (!tt_peek_len(url, &n) || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!url_has_scheme(url, n)) { tt_set_last_error(ERROR_INTERNET_UNRECOGNIZED_SCHEME); return FALSE; }
    }
    return tt_InternetGetConnectedState(nullptr, 0);
}
static WINAPI BOOL tt_InternetCheckConnectionA(const char *url, DWORD flags, DWORD reserved)
{
    if (reserved != 0 || (flags & ~1u /* FLAG_ICC_FORCE_CONNECTION */)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (url) {
        size_t n = 0;
        if (!tt_peek_len(url, &n) || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!url_has_scheme(url, n)) { tt_set_last_error(ERROR_INTERNET_UNRECOGNIZED_SCHEME); return FALSE; }
    }
    return tt_InternetGetConnectedState(nullptr, 0);
}

/* ---- handles ---- */
namespace {
typedef void (WINAPI *status_cb)(void *h, DWORD_PTR ctx, DWORD status, void *info, DWORD len);
struct async_result { DWORD_PTR dwResult; DWORD dwError; };
constexpr uint32_t MAGIC = 0x494E4554;
enum { K_SESSION = 1, K_CONNECT = 2, K_REQUEST = 3, K_FTP_FILE = 4, K_FTP_FIND = 5, K_GOPHER_FILE = 6, K_GOPHER_FIND = 7 };

struct WinFT { DWORD dwLowDateTime, dwHighDateTime; };
struct FtpFindItem {
    DWORD attrs = 0x80; /* FILE_ATTRIBUTE_NORMAL */
    uint64_t size = 0;
    WinFT mtime = { 0, 0 };
    std::string name;
};
struct GopherFindItem {
    std::string display;
    DWORD gopher_type = 0;
    uint64_t size = 0;
    WinFT mtime = { 0, 0 };
    std::string locator;
};

struct LastRespState {
    DWORD err = 0;
    std::string text;
};
static thread_local LastRespState g_last_resp;
void set_last_resp(DWORD err, const std::string &text)
{
    g_last_resp.err = err;
    if (!tt::try_str_reset_resize(g_last_resp.text, text.size())) {
        g_last_resp.text.clear();
        return;
    }
    if (!text.empty()) memcpy(g_last_resp.text.data(), text.data(), text.size());
}
LastRespState get_last_resp()
{
    return g_last_resp;
}

struct inet;
void unref(inet *h);
int ftp_close_data_unlocked(inet *file_h, bool forced_abort);
int tcp_timeout_ms(long v, long fallback = 15000);
bool ensure_request_datafile(inet *h, std::string *win_path_out, std::string *url_out, uint64_t *entry_id_out, bool pin);
void cache_update_entry_size(const std::string &url, uint64_t entry_id, uint64_t new_size);
void cache_unpin_request_lock(const std::string &url, uint64_t entry_id);
bool compute_cert_sec_flags(const std::vector<std::string> &certs, const std::string &host, DWORD &out_flags);
inline bool has_crlf(const std::string &s)
{
    return s.find('\r') != std::string::npos || s.find('\n') != std::string::npos;
}
inline bool has_gopher_bad(const std::string &s)
{
    return has_crlf(s) || s.find('\t') != std::string::npos;
}
int spool_open_tmpfd()
{
    tt::KeepErrno ke;
    const char *dir = getenv("TMPDIR");
    if (!dir || !dir[0]) dir = "/tmp";
    int fd = -1;
#ifdef O_TMPFILE
    do { fd = open(dir, O_TMPFILE | O_RDWR | O_CLOEXEC, 0600); } while (fd < 0 && errno == EINTR);
    if (fd >= 0) return fd;
    if (strcmp(dir, "/tmp") != 0) {
        do { fd = open("/tmp", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600); } while (fd < 0 && errno == EINTR);
        if (fd >= 0) return fd;
    }
#endif
    static const char suffix[] = "/titania-inet-XXXXXX";
    size_t dlen = strlen(dir);
    char *p = (char *)malloc(dlen + sizeof(suffix));
    if (p) {
        memcpy(p, dir, dlen);
        memcpy(p + dlen, suffix, sizeof(suffix));
        fd = mkostemp(p, O_CLOEXEC);
        if (fd >= 0) unlink(p);
        free(p);
        if (fd >= 0) return fd;
    }
    if (strcmp(dir, "/tmp") != 0) {
        char fb[] = "/tmp/titania-inet-XXXXXX";
        fd = mkostemp(fb, O_CLOEXEC);
        if (fd >= 0) { unlink(fb); return fd; }
    }
    return -1;
}

/* Per-request seekable spool: <= 1 MiB in RAM, spilling to an unlinked temp fd for arbitrarily large responses. */
struct InetSpool {
    static constexpr size_t kMemLimit = 1u << 20;
    uint64_t seek_pos = 0;
    uint64_t len = 0;
    bool eof = false;
    bool failed = false;
    tt::TryBuf mem;
    int fd = -1;
    int cache_fd = -1;

    void reset()
    {
        tt::KeepErrno ke;
        seek_pos = 0;
        len = 0;
        eof = false;
        failed = false;
        mem = tt::TryBuf();
        if (fd >= 0) { close(fd); fd = -1; }
        if (cache_fd >= 0) { close(cache_fd); cache_fd = -1; }
    }
    bool append(const void *data, size_t n)
    {
        tt::KeepErrno ke;
        if (!n) return true;
        if (failed) return false;
        uint64_t prev_len = len;
        if (fd < 0) {
            if (n <= kMemLimit && len <= kMemLimit - n && mem.append(data, n)) {
                len += n;
            } else {
                int tfd = spool_open_tmpfd();
                if (tfd < 0) { failed = true; return false; }
                if (mem.size() && !tt_pwrite_all(tfd, mem.data(), mem.size(), 0)) {
                    close(tfd); failed = true; return false;
                }
                if (!tt_pwrite_all(tfd, data, n, len)) {
                    close(tfd); failed = true; return false;
                }
                fd = tfd;
                mem = tt::TryBuf();
                len += n;
            }
        } else {
            if (!tt_pwrite_all(fd, data, n, len)) { failed = true; return false; }
            len += n;
        }
        if (cache_fd >= 0 && !tt_pwrite_all(cache_fd, data, n, prev_len)) {
            close(cache_fd);
            cache_fd = -1;
        }
        return true;
    }
    ssize_t read_at(uint64_t off, void *dst, size_t n) const
    {
        if (off >= len || !n) return 0;
        size_t take = (size_t)std::min<uint64_t>((uint64_t)n, len - off);
        if (fd < 0) {
            memcpy(dst, mem.data() + (size_t)off, take);
            return (ssize_t)take;
        }
        tt::KeepErrno ke;
        return tt_pread_some(fd, dst, take, off);
    }
    ~InetSpool() { reset(); }
};

struct inet {
    uint32_t magic = MAGIC; int kind = 0;
    void *self = nullptr;
    std::atomic<int> refs{ 1 };
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    inet *parent = nullptr;
    bool async = false, closed = false, closing_worker = false, cb_wide = false;
    status_cb cb = nullptr; DWORD_PTR ctx = 0; DWORD flags = 0;
    long connect_ms = 60000, recv_ms = 0, send_ms = 0, data_send_ms = 0, data_recv_ms = 0;   /* INTERNET_OPTION_*_TIMEOUT */
    std::atomic<DWORD> sec_flags{0};
    DWORD error_mask = 0; bool decoding = false;
    std::string agent, proxy, bypass; DWORD access = 0;            /* session; the proxy may be changed later (mu) */
    std::string open_proxy, open_bypass; DWORD open_access = 0;    /* session: as InternetOpen got them */
    DWORD per_conn_flags = 1 /* PROXY_TYPE_DIRECT */;
    DWORD autodiscovery_flags = 0, autoconfig_reload_mins = 0;
    std::string autoconfig_url, autoconfig_secondary_url, autoconfig_last_detect_url;
    struct { DWORD lo = 0, hi = 0; } autoconfig_last_detect_time;
    std::string host; WORD port = 0; DWORD service = 3;            /* connect */
    std::string user, pass, proxy_user, proxy_pass;                /* connect, request (its own win); mu */
    std::string verb, url; bool secure = false;                     /* request */
    bool ws_upgrade = false;                                        /* request: INTERNET_OPTION_UPGRADE_TO_WEB_SOCKET (126) */
    std::atomic<bool> send_ex_failed{false};
    std::atomic<int> writes{0};          /* InternetWriteFile calls whose job waits for the network: a later one goes behind them */
    std::atomic<bool> received{false};   /* request: HttpSendRequest / HttpEndRequest got the headers; cleared by the next send */
    std::vector<std::pair<std::string, std::string>> headers;
    tt_http_req *req = nullptr;
    tt_http_worker *worker = nullptr;
    std::atomic<int> busy{0};
    pthread_mutex_t spool_mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t spool_cv = PTHREAD_COND_INITIALIZER;
    pid_t spool_reader = 0;
    uint64_t spool_gen = 0;
    InetSpool spool;
    std::string cache_url, cache_file_win, cache_file_unix;
    uint64_t cache_entry_id = 0;
    /* FTP / Gopher state */
    pthread_cond_t io_cv = PTHREAD_COND_INITIALIZER;
    tt_io_threads io;   /* the threads inside a transfer: a close waits for them */
    bool io_closing = false;
    bool data_closing = false;
    pid_t ftp_busy = 0;   /* the thread (also in io) that uses the control connection */
    int ftp_list_fd = -1;
    int ftp_ctrl = -1;
    int wake_fd = -1;
    std::string ftp_buf;
    size_t ftp_buf_pos = 0;
    std::string ftp_cwd = "/";
    bool ftp_transfer_active = false;
    int ftp_close_code = 0;
    int data_fd = -1;
    bool data_write = false;
    bool data_eof = false;
    uint64_t ftp_file_size = 0;
    bool ftp_size_known = false;
    std::vector<FtpFindItem> ftp_items;
    std::vector<GopherFindItem> gopher_items;
    size_t find_pos = 0;
    std::atomic<int> req_locks{0};
    /* mu held */
    void io_leave()
    {
        io.leave(tt_current()->tid);
        if (io.idle() && (io_closing || data_closing)) pthread_cond_broadcast(&io_cv);
    }
    ~inet() {
        if (req) {
            tt_http_stop(req);
            tt_wipe(req->pass); tt_wipe(req->proxy_pass);
        }
        tt_wipe(pass); tt_wipe(proxy_pass);
        if (data_fd >= 0) { close(data_fd); data_fd = -1; }
        if (ftp_ctrl >= 0) { close(ftp_ctrl); ftp_ctrl = -1; }
        if (wake_fd >= 0) { close(wake_fd); wake_fd = -1; }
        if (req) delete req;
        if (worker) delete worker;
        if (parent) unref(parent);
        spool.reset();
        pthread_cond_destroy(&spool_cv);
        pthread_mutex_destroy(&spool_mu);
        pthread_cond_destroy(&io_cv);
        pthread_mutex_destroy(&mu);
    }
};
pthread_rwlock_t hmap_mu = PTHREAD_RWLOCK_INITIALIZER;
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
    inet *release() { inet *r = p; p = nullptr; return r; }
};
href get(void *hh, int kind = 0)
{
    inet *i = nullptr;
    {
        tt::ScopedRdLock l(hmap_mu);
        if (hmap) {
            auto it = hmap->find((uintptr_t)hh);
            if (it != hmap->end() && !__atomic_load_n(&it->second->closed, __ATOMIC_ACQUIRE)) {
                i = it->second;
                if (!kind || i->kind == kind) ref(i);
                else { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return {}; }
            }
        }
    }
    if (!i) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return {}; }
    return href(i);
}
inet *detach(void *hh)
{
    inet *i = nullptr;
    {
        tt::ScopedWrLock l(hmap_mu);
        if (hmap) {
            auto it = hmap->find((uintptr_t)hh);
            if (it != hmap->end()) {
                i = it->second;
                hmap->erase(it);
                __atomic_store_n(&i->closed, true, __ATOMIC_SEQ_CST);
            }
        }
    }
    if (!i) tt_set_last_error(6 /* ERROR_INVALID_HANDLE */);
    return i;
}
void notify(inet *h, DWORD status, void *info, DWORD len)
{
    status_cb cb;
    DWORD_PTR ctx;
    {
        tt::ScopedLock lk(h->mu);
        cb = h->cb;
        ctx = h->ctx;
    }
    if (cb && ctx && tt_code_callable((const void *)cb)) { tt::AppCall app; cb(h->self, ctx, status, info, len); }
}
void notify_str(inet *h, DWORD status, const std::string &s)
{
    status_cb cb;
    bool wide;
    DWORD_PTR ctx;
    {
        tt::ScopedLock lk(h->mu);
        cb = h->cb;
        wide = h->cb_wide;
        ctx = h->ctx;
    }
    if (!cb || !ctx || !tt_code_callable((const void *)cb)) return;
    void *buf = nullptr;
    DWORD len = 0;
    if (wide) {
        int need = tt_utf8_to_utf16(s.c_str(), -1, nullptr, 0);
        if (need <= 0) need = 1;
        WCHAR *wb = (WCHAR *)tt_heap_alloc((size_t)need * sizeof(WCHAR), false);
        if (!wb) return;
        if (tt_utf8_to_utf16(s.c_str(), -1, wb, need) <= 0) { wb[0] = 0; need = 1; }
        buf = wb;
        len = (DWORD)need;
    } else {
        tt::UA a(s.c_str());
        const char *as = a.c_str();
        if (!as) return;
        size_t need = strlen(as) + 1;
        char *ab = (char *)tt_heap_alloc(need, false);
        if (!ab) return;
        memcpy(ab, as, need);
        buf = ab;
        len = (DWORD)need;
    }
    tt::UnwindUndo free_buf(buf, [](void *p) { if (p) tt_heap_free(p); });
    { tt::AppCall app; cb(h->self, ctx, status, buf, len); }
    free_buf.end();
    tt_heap_free(buf);
}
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
    case TT_HTTP_HTTPS_TO_HTTP: return ERR(40);   /* ERROR_INTERNET_HTTPS_TO_HTTP_ON_REDIR */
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
    size_t len = n < 0 ? strlen(s) : (size_t)n;
    std::string b;
    if (!tt::try_str_reserve(b, len)) return std::string();
    b.assign(s, len);
    tt::AU u(b.c_str());
    if (!u.c_str()) return std::string();
    size_t ulen = strlen(u.c_str());
    std::string out;
    if (!tt::try_str_reserve(out, ulen)) return std::string();
    out.assign(u.c_str(), ulen);
    return out;
}
bool try_alloc_probe(size_t bytes)
{
    return tt::try_alloc_probe(bytes);
}
template <class M>
static bool map_insert_oom_ok(const M &, size_t extra = 0) noexcept
{
    size_t need = 0;
    return tt::checked_add(sizeof(typename M::value_type) + 64u, extra, &need) &&
           tt::try_alloc_probe(need);
}
bool try_buf_to_str(const tt::TryBuf &tb, std::string &out, bool *oom = nullptr)
{
    out.clear();
    if (!tb.size()) return true;
    if (tb.size() > 15) {
        size_t need = 0;
        if (!tt::checked_add(tb.size(), (size_t)1, &need) || !try_alloc_probe(need)) {
            if (oom) *oom = true;
            return false;
        }
    }
    std::string(tb.data(), tb.size()).swap(out);
    return true;
}
struct WipeBuf {
    char *p = nullptr;
    size_t len = 0, cap = 0;
    bool append(const char *s, size_t n)
    {
        if (!n) return true;
        size_t need = 0;
        if (!tt::checked_add(len, n, &need)) return false;
        if (need > cap) {
            size_t ncap = cap ? cap : 64;
            while (ncap < need) {
                if (ncap > SIZE_MAX / 2) { ncap = need; break; }
                ncap *= 2;
            }
            char *np = (char *)malloc(ncap);
            if (!np && ncap != need) { ncap = need; np = (char *)malloc(ncap); }
            if (!np) return false;
            if (len) { memcpy(np, p, len); explicit_bzero(p, len); }
            free(p);
            p = np;
            cap = ncap;
        }
        memcpy(p + len, s, n);
        len += n;
        return true;
    }
    ~WipeBuf()
    {
        if (p) {
            if (len) explicit_bzero(p, len);
            free(p);
        }
    }
};
bool w_to_u8_buf(const WCHAR *w, size_t n, tt::TryBuf &out, bool *oom = nullptr, WipeBuf *wout = nullptr)
{
    if (oom) *oom = false;
    tt::TryBuf tb;
    if (!w || !n) { if (!wout) out.swap(tb); return true; }
    constexpr size_t HEAP_CHUNK = 65536;
    WCHAR *heap = (WCHAR *)malloc((HEAP_CHUNK + 1) * sizeof(WCHAR));
    WCHAR stk[1025];
    WCHAR *tmp = heap ? heap : stk;
    size_t chunk = heap ? HEAP_CHUNK : 1024;
    auto cleanup = [&] {
        if (wout) explicit_bzero(tmp, (chunk + 1) * sizeof(WCHAR));
        free(heap);
    };
    size_t off = 0;
    while (off < n) {
        size_t take = (n - off) < chunk ? (n - off) : chunk;
        if (!tt_peek_copy(tmp, w + off, take * sizeof(WCHAR))) { cleanup(); return false; }
        size_t eff = take;
        for (size_t k = 0; k < take; k++) { if (tmp[k] == 0) { eff = k; break; } }
        if (eff == take && off + take < n && tmp[take - 1] >= 0xD800 && tmp[take - 1] <= 0xDBFF) {
            if (!tt_peek_copy(tmp + take, w + off + take, sizeof(WCHAR))) { cleanup(); return false; }
            if (tmp[take] != 0) eff = take + 1;
        }
        if (eff) {
            char *s = tt_w2u(tmp, (int)eff);
            if (!s) { cleanup(); if (oom) *oom = true; return false; }
            size_t slen = strlen(s);
            bool ok = wout ? wout->append(s, slen) : tb.append(s, slen);
            if (wout) explicit_bzero(s, slen);
            free(s);
            if (!ok) { cleanup(); if (oom) *oom = true; return false; }
        }
        if (eff < take) break;
        off += eff;
    }
    cleanup();
    if (!wout) out.swap(tb);
    return true;
}
bool a_to_a8_buf(const char *s, size_t n, tt::TryBuf &out, bool *oom = nullptr, WipeBuf *wout = nullptr)
{
    if (oom) *oom = false;
    tt::TryBuf tb;
    if (!s || !n) { if (!wout) out.swap(tb); return true; }
    constexpr size_t HEAP_CHUNK = 65536;
    char *heap = (char *)malloc(HEAP_CHUNK);
    char stk[2048];
    char *tmp = heap ? heap : stk;
    size_t chunk = heap ? HEAP_CHUNK : sizeof stk;
    auto cleanup = [&] {
        if (wout) explicit_bzero(tmp, chunk);
        free(heap);
    };
    size_t off = 0;
    while (off < n) {
        size_t take = (n - off) < chunk ? (n - off) : chunk;
        if (!tt_peek_copy(tmp, s + off, take)) { cleanup(); return false; }
        const void *z = memchr(tmp, 0, take);
        size_t eff = z ? (size_t)((const char *)z - tmp) : take;
        if (!z && off + take < n) {
            size_t tail = tt_mb_tail(tt_acp, tmp, eff);
            if (tail && tail < eff) eff -= tail;
        }
        if (eff) {
            bool ascii_only = false;
            if (wout) {
                ascii_only = true;
                for (size_t k = 0; k < eff; k++) if ((unsigned char)tmp[k] >= 0x80) { ascii_only = false; break; }
            }
            if (ascii_only) {
                if (!wout->append(tmp, eff)) { cleanup(); if (oom) *oom = true; return false; }
            } else {
                char *u = tt_a2u(tmp, (int)eff, tt_acp);
                if (!u) { cleanup(); if (oom) *oom = true; return false; }
                size_t ulen = strlen(u);
                bool ok = wout ? wout->append(u, ulen) : tb.append(u, ulen);
                if (wout) explicit_bzero(u, ulen);
                free(u);
                if (!ok) { cleanup(); if (oom) *oom = true; return false; }
            }
        }
        if (z) break;
        off += eff;
    }
    cleanup();
    if (!wout) out.swap(tb);
    return true;
}
bool a_raw_buf(const char *s, size_t n, tt::TryBuf &out, bool *oom = nullptr)
{
    if (oom) *oom = false;
    tt::TryBuf tb;
    if (!s || !n) { out.swap(tb); return true; }
    constexpr size_t HEAP_CHUNK = 65536;
    char *heap = (char *)malloc(HEAP_CHUNK);
    char stk[2048];
    char *tmp = heap ? heap : stk;
    size_t chunk = heap ? HEAP_CHUNK : sizeof stk;
    size_t off = 0;
    while (off < n) {
        size_t take = (n - off) < chunk ? (n - off) : chunk;
        if (!tt_peek_copy(tmp, s + off, take)) { free(heap); return false; }
        if (!tb.append(tmp, take)) { free(heap); if (oom) *oom = true; return false; }
        off += take;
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
bool a_to_a8_fallible(const char *s, size_t n, std::string &out, bool *oom = nullptr)
{
    tt::TryBuf tb;
    if (!a_to_a8_buf(s, n, tb, oom)) { out.clear(); return false; }
    return try_buf_to_str(tb, out, oom);
}
bool safe_raw_a(const char *s, std::string &out, size_t /*max_len*/ = 0)
{
    if (!s) { out.clear(); return true; }
    size_t n = 0;
    if (!tt_peek_len(s, &n)) return false;
    tt::TryBuf tb;
    if (!a_raw_buf(s, n, tb)) { out.clear(); return false; }
    return try_buf_to_str(tb, out);
}
bool safe_a8(const char *s, std::string &out, size_t /*max_len*/ = 0)
{
    if (!s) { out.clear(); return true; }
    size_t n = 0;
    if (!tt_peek_len(s, &n)) return false;
    return a_to_a8_fallible(s, n, out);
}
bool safe_u8(const WCHAR *w, std::string &out, size_t /*max_len*/ = 0)
{
    if (!w) { out.clear(); return true; }
    size_t n = 0;
    if (!tt_peek_len(w, &n)) return false;
    return w_to_u8_fallible(w, n, out);
}
/* a user name or password for a tt_wipe'd string: as safe_a8 and safe_u8, and no copy stays behind */
template <class C> bool safe_secret(const C *p, std::string &out)
{
    tt_wipe(out);
    if (!p) return true;
    size_t n = 0;
    if (!tt_peek_len(p, &n)) return false;
    if (!n) return true;
    tt::TryBuf unused;
    WipeBuf wb;
    bool ok = false;
    if constexpr (sizeof(C) == 1) ok = a_to_a8_buf(p, n, unused, nullptr, &wb);
    else ok = w_to_u8_buf(p, n, unused, nullptr, &wb);
    if (!ok) return false;
    if (!tt::try_str_reset_resize(out, wb.len)) return false;
    if (wb.len) memcpy(out.data(), wb.p, wb.len);
    return true;
}
/* UTF-8 as an A string */
std::string ua8(const std::string &s)
{
    tt::UA a(s.c_str());
    if (!a.c_str()) return std::string();
    size_t alen = strlen(a.c_str());
    std::string out;
    if (!tt::try_str_reserve(out, alen)) return std::string();
    out.assign(a.c_str(), alen);
    return out;
}
/* process-wide INTERNET_OPTION_*_TIMEOUT and connection limits (InternetSetOption with a NULL handle); a new session
 * starts from these timeouts, a child handle from its parent's */
static pthread_mutex_t g_opt_mu = PTHREAD_MUTEX_INITIALIZER;
static long g_tmo[5] = { 60000, 0, 0, 0, 0 };   /* connect, send, receive, data send, data receive */
static DWORD g_max_conns[2] = { 2, 4 };          /* MAX_CONNS_PER_SERVER, MAX_CONNS_PER_1_0_SERVER */
static int tmo_index(DWORD opt) { return opt == 2 ? 0 : opt >= 5 && opt <= 8 ? (int)opt - 4 : -1; }
static long *tmo_slot(inet *h, int i)
{
    long *f[5] = { &h->connect_ms, &h->send_ms, &h->recv_ms, &h->data_send_ms, &h->data_recv_ms };
    return f[i];
}
inet *create_internal(int kind, inet *parent, DWORD_PTR ctx)
{
    inet *h = new (std::nothrow) inet;   /* refs = 1 */
    if (!h) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    h->kind = kind; h->parent = ref(parent); h->ctx = ctx;
    if (kind == K_REQUEST) {
        h->req = new (std::nothrow) tt_http_req;
        if (!h->req) { unref(h); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    }
    if (parent) {
        {
            tt::ScopedLock lk(parent->mu);
            h->cb = parent->cb;
            h->cb_wide = parent->cb_wide;
        }
        h->async = parent->async;
        for (int i = 0; i < 5; i++) *tmo_slot(h, i) = *tmo_slot(parent, i);
        h->sec_flags.store(parent->sec_flags.load(std::memory_order_acquire), std::memory_order_relaxed); h->decoding = parent->decoding;
    } else {
        tt::ScopedLock lk(g_opt_mu);
        for (int i = 0; i < 5; i++) *tmo_slot(h, i) = g_tmo[i];
    }
    return h;
}
href create(int kind, inet *parent, DWORD_PTR ctx)
{
    return href(create_internal(kind, parent, ctx));
}
void *publish(inet *h)
{
    {
        tt::ScopedWrLock l(hmap_mu);
        if (!hmap) hmap = new (std::nothrow) std::unordered_map<uintptr_t, inet *>();
        if (hmap && tt::try_hash_insert_probe(*hmap)) {
            uintptr_t id = ++hnext;
            h->self = (void *)id;
            (*hmap)[id] = ref(h);
            return h->self;
        }
    }
    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return nullptr;
}
void created(inet *h)
{
    status_cb cb;
    DWORD_PTR ctx;
    {
        tt::ScopedLock lk(h->mu);
        cb = h->cb;
        ctx = h->ctx;
    }
    if (cb && ctx && tt_code_callable((const void *)cb)) {
        /* Win11 delivers INTERNET_STATUS_HANDLE_CREATED on both sync and async sessions,
         * passing the parent handle as hInternet and the newly created handle in lpvStatusInformation. */
        void *parent_h = h->parent ? h->parent->self : h->self;
        async_result r{ (DWORD_PTR)h->self, 0 };
        tt::AppCall app;
        cb(parent_h, ctx, 60 /* INTERNET_STATUS_HANDLE_CREATED */, &r, (DWORD)sizeof(void *));
    }
}
void *finish_created(inet *h)
{
    if (!h) return nullptr;
    void *ret = h->self;
    tt::CallRefs refs;
    refs.hold(h, [](void *p) { unref(static_cast<inet *>(p)); });
    created(h);
    return ret;
}
inet *session_of(inet *h) { while (h && h->kind != K_SESSION) h = h->parent; return h; }

struct PerConnFileTime_ { DWORD dwLowDateTime, dwHighDateTime; };
struct PerConn_ {
    DWORD flags = 1 /* PROXY_TYPE_DIRECT */;
    DWORD autodiscovery_flags = 0, reload_mins = 0;
    std::string proxy, bypass, autoconfig_url, secondary_url, last_detect_url;
    PerConnFileTime_ last_detect_time = { 0, 0 };
};
/* the per-connection options of the process (a NULL handle) */
struct GlobalPerConn_ : PerConn_ {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    bool set = false;   /* the program chose flags: they come before the host's proxy settings */
    std::map<std::string, PerConn_> *named = nullptr;   /* those of a dial-up or VPN connection, by its name: only given back */
};
static GlobalPerConn_ g_per_conn;
constexpr DWORD ACCESS_AS_OPENED = ~0u;   /* inet::access: what InternetOpen got */

/* the proxy of a session for a transfer: r->proxy "": the host's settings, "-": none */
void pick_proxy(inet *s, tt_http_req *r, bool secure)
{
    std::string list, bypass, pac_url;
    DWORD acc;
    {
        tt::ScopedLock lk(s->mu);
        acc = s->access;
        if (acc == 3 /* PROXY */) { list = s->proxy; bypass = s->bypass; }
        if ((s->per_conn_flags & 4u /* PROXY_TYPE_AUTO_PROXY_URL */) && !s->autoconfig_url.empty())
            pac_url = s->autoconfig_url;
    }
    if (acc == 3 && tt_proxy_pick(list, secure).empty()) acc = ACCESS_AS_OPENED;   /* nothing for this scheme */
    if (acc == ACCESS_AS_OPENED) { acc = s->open_access; list = s->open_proxy; bypass = s->open_bypass; }
    if (acc != 1 && acc != 3 && __atomic_load_n(&g_per_conn.set, __ATOMIC_ACQUIRE)) {   /* PRECONFIG */
        tt::ScopedLock l(g_per_conn.mu);
        if (pac_url.empty() && (g_per_conn.flags & 4u /* PROXY_TYPE_AUTO_PROXY_URL */) && !g_per_conn.autoconfig_url.empty())
            pac_url = g_per_conn.autoconfig_url;
        if ((g_per_conn.flags & 2 /* PROXY_TYPE_PROXY */) && !tt_proxy_pick(g_per_conn.proxy, secure).empty()) { acc = 3; list = g_per_conn.proxy; bypass = g_per_conn.bypass; }
        else if (g_per_conn.flags == 1 /* PROXY_TYPE_DIRECT */) acc = 1;
    }
    if (!pac_url.empty()) {
        bool pac_direct = false;
        std::string pac_proxy;
        if (tt_winhttp_eval_pac_url(pac_url, r->url, pac_direct, pac_proxy)) {
            r->noproxy.clear();
            r->proxy = pac_direct ? "-" : std::move(pac_proxy);
            return;
        }
    }
    r->noproxy.clear();
    if (acc != 3) { r->proxy = acc == 1 /* DIRECT */ ? "-" : ""; return; }
    r->proxy = tt_proxy_pick(list, secure);
    if (r->proxy.empty()) r->proxy = list;   /* only another scheme: fails in libcurl. Going out directly would pass the proxy by */
    /* libcurl knows neither <local> nor "*" inside a name: this host is decided here. It asks the list again for a redirect */
    for (char &c : bypass) if (c == ';' || c == ' ') c = ',';
    size_t a = r->url.find("://"), e;
    a = a == std::string::npos ? 0 : a + 3;
    if (a < r->url.size() && r->url[a] == '[') e = r->url.find(']', ++a);
    else e = r->url.find_first_of(":/?#", a);
    std::string host = r->url.substr(a, e == std::string::npos ? e : e - a);
    r->noproxy = bypass;
    if (bypass == "*") return;   /* (libcurl takes it only as the whole list) */
    if (!strcasestr(bypass.c_str(), "<-loopback>")) r->noproxy += ",localhost,loopback,127.0.0.1,::1";
    if (tt_proxy_bypassed(host, bypass, true)) r->noproxy += "," + host;
}
/* name and password for server and proxy: the request's own, else the connection's */
void pick_credentials(inet *h, tt_http_req *r)
{
    static constexpr struct { std::string inet::*from; std::string tt_http_req::*to; } f[] = {
        { &inet::user, &tt_http_req::user }, { &inet::pass, &tt_http_req::pass }, { &inet::proxy_user, &tt_http_req::proxy_user }, { &inet::proxy_pass, &tt_http_req::proxy_pass } };
    for (auto &x : f) { tt_wipe(r->*x.to); (r->*x.to).clear(); }
    for (inet *i = h; i && i->kind != K_SESSION; i = i->parent) {
        tt::ScopedLock l(i->mu);
        for (auto &x : f) if ((r->*x.to).empty()) r->*x.to = i->*x.from;
    }
}

/* the request's transfer from its settings; false with the error set */
bool start(inet *h, std::string_view extra_headers, const void *body, DWORD body_len, DWORD total, bool streamed = false)
{
    if (__atomic_load_n(&h->closed, __ATOMIC_SEQ_CST)) { tt_set_last_error(ERR(17) /* OPERATION_CANCELLED */); return false; }
    tt::TryBuf up_copy;
    if (body_len) {
        if (!body) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
        if (!tt_mem_readable(body, body_len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
        if (!up_copy.append(body, body_len)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    }
    tt_http_req *r = h->req;
    bool ok = false;
    {
        tt::ScopedLock rl(r->start_mu);
        if (__atomic_load_n(&h->closed, __ATOMIC_SEQ_CST)) { rl.unlock(); tt_set_last_error(ERR(17) /* OPERATION_CANCELLED */); return false; }
        bool ws_up = false;
        {
            tt::ScopedLock hl(h->mu);
            if (!extra_headers.empty() && tt_http_add_headers_sv(h->headers, extra_headers.data(), extra_headers.size(), 0xA0000000u /* ADD | REPLACE */) == -1) {
                hl.unlock();
                rl.unlock();
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return false;
            }
            ws_up = h->ws_upgrade;
            if (!ws_up) {
                for (auto &kv : h->headers)
                    if (!tt_ascii_strcasecmp(kv.first.c_str(), "Upgrade") && !tt_ascii_strcasecmp(kv.second.c_str(), "websocket")) { ws_up = true; break; }
            }
            if ((h->flags & 0x00400000 /* KEEP_CONNECTION */) && !ws_up) {   /* Win11 asks for it only then, unless the app set its own (ADD_IF_NEW) */
                bool have = false;
                for (auto &kv : h->headers) have = have || !tt_ascii_strcasecmp(kv.first.c_str(), "Connection");
                if (!have && tt::try_vec_grow(h->headers, h->headers.size() + 1)) h->headers.emplace_back("Connection", "Keep-Alive");
            }
            if (h->ws_upgrade) {
                uint8_t nonce[16] = {};
                tt_getrandom_full(nonce, sizeof nonce);
                std::string key = tt_base64_encode(nonce, sizeof nonce);
                tt_http_add_headers(h->headers, "Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n", 0xA0000000u, true);
            }
        }
        tt_http_stop(r);
        h->received.store(false, std::memory_order_release);
        {
            tt::ScopedLock sl(h->spool_mu);
            h->spool_gen++;
            h->spool.reset();
            h->cache_url.clear();
            h->cache_file_win.clear();
            h->cache_file_unix.clear();
            h->cache_entry_id = 0;
            pthread_cond_broadcast(&h->spool_cv);
        }
        inet *s = session_of(h);
        r->method = h->verb; r->url = h->url;
        {
            tt::ScopedLock hl(h->mu);
            r->headers = h->headers;
        }
        if (s) {
            {
                tt::ScopedLock sl(s->mu);
                r->agent = s->agent;
            }
            pick_proxy(s, r, h->secure);
        } else {
            r->agent.clear();
            r->proxy.clear();
            r->noproxy.clear();
        }
        pick_credentials(h, r);
        r->follow = !(h->flags & 0x00200000 /* NO_AUTO_REDIRECT */);
        r->cookies = !(h->flags & 0x00080000 /* NO_COOKIES */);
        DWORD sec_f = h->sec_flags.load(std::memory_order_acquire);
        r->https_to_http = true;   /* Windows 11 follows it also without INTERNET_FLAG_IGNORE_REDIRECT_TO_HTTP (q1440.wininet.*.https_to_http.*) */
        tt_http_apply_sec_flags(r, sec_f | (h->flags & 0x00003000u));
        r->decompress = false;
        r->decompress_mask = h->decoding ? tt_http_ae_mask(r->headers) : 0u;
        r->decompress_inject_ae = false;
        r->connect_ms = h->connect_ms; r->recv_ms = h->recv_ms;
        r->send_ms = h->send_ms; r->data_send_ms = h->data_send_ms; r->data_recv_ms = h->data_recv_ms;
        { tt::ScopedLock ol(g_opt_mu); r->max_conns = g_max_conns[0]; }
        r->share = tt_http_share_global();
        r->websocket = ws_up;
        r->want_tls = true;   /* the secure-server cache records every https response, also after an http -> https redirect */
        if (streamed) tt_http_set_upload_size(r, body_len, total, false);
        else { r->chunked_upload = false; r->upload_total = total < body_len ? body_len : total; }
        r->up = std::move(up_copy);
        r->up_pos = 0;
        ok = tt_http_start(r);
    }
    if (!ok) { TT_TRACE("WinINet: %s %s: %s\n", h->verb.c_str(), h->url.c_str(), r->errtext.c_str()); tt_set_last_error(ERROR_INTERNET_INTERNAL_ERROR); return false; }
    if (__atomic_load_n(&h->closed, __ATOMIC_SEQ_CST)) { tt_http_cancel(r); tt_set_last_error(ERR(17) /* OPERATION_CANCELLED */); return false; }
    return true;
}
/* The secure-server cache behind InternetGetSecurityInfoByURL / InternetShowSecurityInfoByURL: the certificates
 * (DER, the server's own first) and handshake-time verification flags of the last TLS handshake with each host:port,
 * per process as WinINet keeps it (unbounded, OOM-safe). */
struct SecEntry {
    std::vector<std::string> certs;
    DWORD sec_flags = 0;
    bool has_flags = false;
};
pthread_mutex_t g_sec_mu = PTHREAD_MUTEX_INITIALIZER;
std::map<std::string, SecEntry> *g_sec_cache = nullptr;

/* the host of an https:// URL, lower case without user info or brackets, and its port (443 if none);
 * "" for any other scheme */
std::string https_host(const std::string &u, std::string *port = nullptr)
{
    if (u.size() < 9 || tt_ascii_strncasecmp(u.c_str(), "https://", 8)) return {};
    size_t e = u.find_first_of("/?#", 8);
    std::string a = u.substr(8, e == std::string::npos ? std::string::npos : e - 8);
    size_t at = a.rfind('@');
    if (at != std::string::npos) a.erase(0, at + 1);
    size_t c = a.empty() || a[0] != '[' ? a.find(':') : a.find(']');
    std::string p = "443";
    if (c != std::string::npos && a[0] == '[') { if (c + 1 < a.size() && a[c + 1] == ':' && c + 2 < a.size()) p = a.substr(c + 2); a = a.substr(1, c - 1); }
    else if (c != std::string::npos) { if (c + 1 < a.size()) p = a.substr(c + 1); a.erase(c); }
    for (char &ch : a) ch = (char)tt_ascii_tolower((unsigned char)ch);
    if (port) *port = p.find_first_not_of('0') == std::string::npos ? p : p.substr(p.find_first_not_of('0'));
    return a;
}
std::string sec_cache_key(const std::string &url)
{
    std::string port, host = https_host(url, &port);
    return host.empty() ? host : host + " " + port;
}
void sec_cache_record(tt_http_req *r)
{
    std::string eff = tt_http_effective_url(r);
    std::string port, host = https_host(eff, &port);
    if (host.empty()) return;
    std::string key = host + " " + port;
    tt_http_tls t;
    if (!tt_http_tls_peer(r, t) || t.certs.empty()) return;
    DWORD flags = 0;
    bool has_flags = compute_cert_sec_flags(t.certs, host, flags);
    tt::ScopedLock lk(g_sec_mu);
    if (!g_sec_cache) g_sec_cache = new (std::nothrow) std::map<std::string, SecEntry>;
    if (g_sec_cache) {
        auto it = g_sec_cache->find(key);
        if (it != g_sec_cache->end()) {
            it->second = SecEntry{ std::move(t.certs), flags, has_flags };
        } else {
            size_t node_est = sizeof(std::pair<const std::string, SecEntry>) + key.size() + 64;
            if (try_alloc_probe(node_est))
                (*g_sec_cache)[key] = SecEntry{ std::move(t.certs), flags, has_flags };
        }
    }
}
bool sec_cache_find(const std::string &url, SecEntry &out)
{
    std::string key = sec_cache_key(url);
    if (key.empty()) return false;
    bool found = false;
    tt::ScopedLock lk(g_sec_mu);
    if (g_sec_cache) {
        auto it = g_sec_cache->find(key);
        if ((found = it != g_sec_cache->end())) out = it->second;
    }
    return found;
}

/* process-wide DNS resolution cache for RESOLVING_NAME/NAME_RESOLVED parity across sessions */
pthread_mutex_t g_resolved_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<std::string> *g_resolved_hosts = nullptr;
void clear_resolved_hosts()
{
    tt::ScopedLock lk(g_resolved_mu);
    if (g_resolved_hosts) g_resolved_hosts->clear();
}

/* sending: progress callbacks, then the response headers; returns the error (0: ok) */
DWORD finish_send(inet *h)
{
    auto is_closed = [h] { return __atomic_load_n(&h->closed, __ATOMIC_ACQUIRE); };
    bool first_resolve = false;
    std::string host;
    if (h->parent && !h->parent->host.empty()) {
        host = h->parent->host;
        {
            tt::ScopedLock lk(g_resolved_mu);
            first_resolve = !g_resolved_hosts || g_resolved_hosts->find(host) == g_resolved_hosts->end();
        }
        if (first_resolve) {
            notify_str(h, 10 /* RESOLVING_NAME */, host);
            if (is_closed()) return (DWORD)ERR(17);
        }
    }
    bool connected = tt_http_wait_sent(h->req, 0);
    if (is_closed()) return (DWORD)ERR(17);
    if (connected) {
        if (!host.empty()) {
            tt_http_conn_info ci;
            std::string ip = tt_http_conn_peer(h->req, ci) && !ci.remote_ip.empty() ? ci.remote_ip : host;
            if (first_resolve) {
                {
                    tt::ScopedLock lk(g_resolved_mu);
                    if (!g_resolved_hosts) g_resolved_hosts = new (std::nothrow) std::unordered_set<std::string>();
                    if (g_resolved_hosts && g_resolved_hosts->find(host) == g_resolved_hosts->end()) {
                        if (tt::try_hash_insert_probe(*g_resolved_hosts, host.size()))
                            g_resolved_hosts->insert(host);
                    }
                }
                notify_str(h, 11 /* NAME_RESOLVED */, ip);
                if (is_closed()) return (DWORD)ERR(17);
            }
            notify_str(h, 20 /* CONNECTING_TO_SERVER */, ip);
            if (is_closed()) return (DWORD)ERR(17);
            notify_str(h, 21 /* CONNECTED_TO_SERVER */, ip);
            if (is_closed()) return (DWORD)ERR(17);
        }
        notify(h, 30 /* SENDING_REQUEST */, nullptr, 0);
        if (is_closed()) return (DWORD)ERR(17);
        bool sent = tt_http_wait_sent(h->req, h->req->upload_total);
        if (is_closed()) return (DWORD)ERR(17);
        if (sent) {
            DWORD n = (DWORD)tt_http_up_sent(h->req);
            notify(h, 31 /* REQUEST_SENT */, &n, sizeof n);
            if (is_closed()) return (DWORD)ERR(17);
            notify(h, 40 /* RECEIVING_RESPONSE */, nullptr, 0);
            if (is_closed()) return (DWORD)ERR(17);
        }
    }
    if (!tt_http_wait_headers(h->req)) return map_err(tt_http_get_err(h->req));
    if (is_closed()) return (DWORD)ERR(17);
    h->received.store(true, std::memory_order_release);
    sec_cache_record(h->req);
    DWORD n = (DWORD)tt_http_raw_size(h->req);
    std::string eff = tt_http_effective_url(h->req);
    if (h->req->follow && !eff.empty() && tt_canonical_http_url(eff) != tt_canonical_http_url(h->url)) {
        notify(h, 41 /* RESPONSE_RECEIVED */, &n, sizeof n);
        if (is_closed()) return (DWORD)ERR(17);
        notify_str(h, 110 /* INTERNET_STATUS_REDIRECT */, eff);
        if (is_closed()) return (DWORD)ERR(17);
        notify(h, 30 /* SENDING_REQUEST */, nullptr, 0);
        if (is_closed()) return (DWORD)ERR(17);
        DWORD sent_n = (DWORD)tt_http_up_sent(h->req);
        notify(h, 31 /* REQUEST_SENT */, &sent_n, sizeof sent_n);
        if (is_closed()) return (DWORD)ERR(17);
        notify(h, 40 /* RECEIVING_RESPONSE */, nullptr, 0);
        if (is_closed()) return (DWORD)ERR(17);
    }
    notify(h, 41 /* RESPONSE_RECEIVED */, &n, sizeof n);
    return is_closed() ? (DWORD)ERR(17) : 0;
}
bool post_job(inet *h, std::function<void()> f)
{
    bool ok = false;
    {
        tt::ScopedLock lk(h->mu);
        if (h->closing_worker) return false;
        if (!h->worker) {
            constexpr size_t hw_probe = sizeof(tt_http_worker) + (sizeof(std::function<void()>) > 512u ? sizeof(std::function<void()>) : 512u) + 32u * sizeof(void *);
            h->worker = tt::try_alloc_probe(hw_probe) ? new (std::nothrow) tt_http_worker : nullptr;
        }
        if (!h->worker) return false;
        ref(h);
        ok = h->worker->post([h, fn = std::move(f)]() mutable { fn(); unref(h); });
    }
    if (!ok) unref(h);
    return ok;
}
/* run `op` (returns the Windows error, 0 = ok) now, or on the worker with REQUEST_COMPLETE */
BOOL run(inet *h, std::function<DWORD()> op, std::function<DWORD_PTR()> result = nullptr)
{
    if (!h->async) {
        DWORD e = op();
        tt_set_last_error(e);   /* Win11: a synchronous success leaves ERROR_SUCCESS (HttpSendRequest(Ex), InternetReadFile) */
        return !e;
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

/* ---- POSIX TCP + RFC 959 FTP / RFC 1436 Gopher engine ---- */
int inet_wake_fd(inet *ch)
{
    if (!ch) return -1;
    tt::KeepErrno ke;
    tt::ScopedLock lk(ch->mu);
    if (ch->io_closing) return -2;
    if (ch->wake_fd < 0)
        ch->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    return ch->wake_fd;
}
bool inet_is_closing(inet *ch)
{
    if (!ch) return false;
    tt::ScopedLock lk(ch->mu);
    return ch->io_closing;
}
int tcp_connect_host(const std::string &host, WORD port, long connect_ms, long recv_ms = 0, inet *ch = nullptr)
{
    tt::KeepErrno ke;
    if (host.empty() || port == 0) return -1;
    int wfd = inet_wake_fd(ch);
    if (wfd == -2) {
        tt_set_last_error(ERR(17) /* ERROR_INTERNET_OPERATION_CANCELLED */);
        return -1;
    }
    struct addrinfo hints = {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char portbuf[16];
    snprintf(portbuf, sizeof portbuf, "%u", (unsigned)port);
    struct addrinfo *res = nullptr;
    if (getaddrinfo(host.c_str(), portbuf, &hints, &res) != 0 || !res) {
        tt_set_last_error(ERROR_INTERNET_NAME_NOT_RESOLVED);
        return -1;
    }
    int ms = tcp_timeout_ms(connect_ms, 15000);
    (void)recv_ms;
    int fd = -1;
    bool aborted = false;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        if (inet_is_closing(ch)) { aborted = true; break; }
        int s = socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, ai->ai_protocol);
        if (s < 0) continue;
        int rc = connect(s, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) {
            if (inet_is_closing(ch)) { close(s); aborted = true; break; }
            fd = s;
            break;
        }
        if (errno == EINPROGRESS || errno == EINTR) {
            struct pollfd pfds[2] = { { s, POLLOUT, 0 }, { wfd, POLLIN, 0 } };
            nfds_t nfds = (wfd >= 0) ? 2 : 1;
            int pr = tt_poll_eintr(pfds, nfds, ms);
            if (inet_is_closing(ch) ||
                (pr > 0 && nfds == 2 && (pfds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)))) {
                aborted = true;
            }
            if (aborted) {
                close(s);
                break;
            }
            int so_err = 0;
            socklen_t slen = sizeof so_err;
            if (pr > 0 && getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                fd = s;
                break;
            }
        }
        close(s);
    }
    freeaddrinfo(res);
    if (fd < 0) {
        tt_set_last_error(aborted ? (DWORD)ERR(17) /* ERROR_INTERNET_OPERATION_CANCELLED */ : (DWORD)ERROR_INTERNET_CANNOT_CONNECT);
        return -1;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK)) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    return fd;
}

uint64_t tcp_mono_ns()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

int tcp_timeout_ms(long v, long fallback)
{
    uint32_t u = (uint32_t)v;
    if (u == 0xFFFFFFFFu) return -1;
    if (u > 0) return u > (uint32_t)INT_MAX ? INT_MAX : (int)u;
    uint32_t fb = (uint32_t)fallback;
    if (fb == 0xFFFFFFFFu) return -1;
    return fb > 0 ? (fb > (uint32_t)INT_MAX ? INT_MAX : (int)fb) : 15000;
}

int inet_send_timeout_ms(const inet *h)
{
    if (!h) return 15000;
    long v = h->send_ms != 0 ? h->send_ms : h->connect_ms;
    return tcp_timeout_ms(v, 15000);
}

int inet_recv_timeout_ms(const inet *h)
{
    if (!h) return 15000;
    long v = h->recv_ms != 0 ? h->recv_ms : h->connect_ms;
    return tcp_timeout_ms(v, 15000);
}

bool tcp_send_all(int fd, const void *data, size_t len, int timeout_ms = 15000)
{
    tt::KeepErrno ke;
    const char *p = (const char *)data;
    size_t sent = 0;
    uint64_t dl = 0;
    while (sent < len) {
        ssize_t w = send(fd, p + sent, len - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w > 0) {
            sent += (size_t)w;
            dl = 0;
            continue;
        }
        if (w == 0) return false;
        if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) return false;
        if (timeout_ms < 0) {
            if (tt_poll_fd_eintr(fd, POLLOUT, -1) <= 0) return false;
            continue;
        }
        uint64_t now = tcp_mono_ns();
        if (!dl) dl = now + (uint64_t)(timeout_ms > 0 ? timeout_ms : 15000) * 1000000ull;
        if (now >= dl) { errno = ETIMEDOUT; return false; }
        uint64_t left = (dl - now + 999999ull) / 1000000ull;
        int rem = left > (uint64_t)INT_MAX ? INT_MAX : (int)left;
        if (tt_poll_fd_eintr(fd, POLLOUT, rem) <= 0) { errno = ETIMEDOUT; return false; }
    }
    return true;
}

ssize_t tcp_recv_some(int fd, void *buf, size_t len, int flags, int timeout_ms)
{
    tt::KeepErrno ke;
    uint64_t dl = 0;
    for (;;) {
        ssize_t r = recv(fd, buf, len, flags | MSG_DONTWAIT);
        if (r >= 0) return r;
        if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) return -1;
        if (timeout_ms < 0) {
            if (tt_poll_fd_eintr(fd, POLLIN, -1) <= 0) return -1;
            continue;
        }
        uint64_t now = tcp_mono_ns();
        if (!dl) dl = now + (uint64_t)(timeout_ms > 0 ? timeout_ms : 15000) * 1000000ull;
        if (now >= dl) { errno = ETIMEDOUT; return -1; }
        uint64_t left = (dl - now + 999999ull) / 1000000ull;
        int rem = left > (uint64_t)INT_MAX ? INT_MAX : (int)left;
        if (tt_poll_fd_eintr(fd, POLLIN, rem) <= 0) { errno = ETIMEDOUT; return -1; }
    }
}

/* Geometric fallible reserve so incremental FTP line/reply reads stay O(N) instead of O(N^2). */
static bool try_str_grow(std::string &s, size_t need)
{
    if (need <= s.capacity()) return true;
    size_t cap = s.capacity();
    size_t target = (cap <= s.max_size() / 2) ? std::max(need, cap * 2) : need;
    return tt::try_str_reserve(s, target) || (target != need && tt::try_str_reserve(s, need));
}

static inline void ftp_buf_compact(inet *ch)
{
    if (ch->ftp_buf_pos == 0) return;
    if (ch->ftp_buf_pos >= ch->ftp_buf.size()) {
        ch->ftp_buf.clear();
        ch->ftp_buf_pos = 0;
    } else if (ch->ftp_buf_pos >= 4096 && ch->ftp_buf_pos * 2 >= ch->ftp_buf.size()) {
        ch->ftp_buf.erase(0, ch->ftp_buf_pos);
        ch->ftp_buf_pos = 0;
    }
}

bool ftp_read_line(inet *ch, std::string &line)
{
    line.clear();
    if (ch->ftp_ctrl < 0) return false;
    int rcv_ms = inet_recv_timeout_ms(ch);
    size_t scan = ch->ftp_buf_pos;
    for (;;) {
        size_t nl = ch->ftp_buf.find('\n', scan);
        if (nl != std::string::npos) {
            size_t len = nl + 1 - ch->ftp_buf_pos;
            if (!tt::try_str_reset_resize(line, len)) return false;
            memcpy(line.data(), ch->ftp_buf.data() + ch->ftp_buf_pos, len);
            ch->ftp_buf_pos = nl + 1;
            ftp_buf_compact(ch);
            return true;
        }
        ftp_buf_compact(ch);
        scan = ch->ftp_buf.size();
        char tmp[1024];
        ssize_t r = tcp_recv_some(ch->ftp_ctrl, tmp, sizeof tmp, 0, rcv_ms);
        if (r <= 0) return false;
        size_t need = 0;
        if (!tt::checked_add(ch->ftp_buf.size(), (size_t)r, &need) || !try_str_grow(ch->ftp_buf, need))
            return false;
        ch->ftp_buf.append(tmp, (size_t)r);
    }
}

/* Read a complete (possibly multiline) RFC 959 FTP response. Returns 3-digit code or -1. */
int ftp_read_reply(inet *ch, std::string &full)
{
    full.clear();
    std::string line;
    if (!ftp_read_line(ch, line)) return -1;
    if (!try_str_grow(full, line.size())) return -1;
    full += line;
    if (line.size() < 3 || !isdigit((unsigned char)line[0]) || !isdigit((unsigned char)line[1]) || !isdigit((unsigned char)line[2]))
        return -1;
    int code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
    if (line.size() >= 4 && line[3] == '-') {
        char prefix[5];
        snprintf(prefix, sizeof prefix, "%03d ", code);
        bool finished = false;
        while (ftp_read_line(ch, line)) {
            size_t need = 0;
            if (!tt::checked_add(full.size(), line.size(), &need) || !try_str_grow(full, need)) return -1;
            full += line;
            if (line.size() >= 4 && !memcmp(line.data(), prefix, 4)) { finished = true; break; }
        }
        if (!finished) return -1;
    }
    set_last_resp(0, full);
    return code;
}

int ftp_send_cmd(inet *ch, const std::string &cmd, std::string &reply)
{
    reply.clear();
    if (has_crlf(cmd)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
    if (ch->ftp_ctrl < 0) { tt_set_last_error(ERROR_FTP_DROPPED); return -1; }
    std::string wire;
    wire.reserve(cmd.size() + 2);
    wire.append(cmd);
    wire.append("\r\n", 2);
    tt_wipe_on_exit scrub_wire{ wire };
    if (!tcp_send_all(ch->ftp_ctrl, wire.data(), wire.size(), inet_send_timeout_ms(ch))) {
        tt_set_last_error(ERROR_FTP_DROPPED);
        return -1;
    }
    int code = ftp_read_reply(ch, reply);
    if (code < 0) tt_set_last_error(ERROR_FTP_DROPPED);
    return code;
}

std::string ftp_ctrl_peer_host(inet *ch)
{
    tt::KeepErrno ke;
    struct sockaddr_storage ss = {};
    socklen_t slen = sizeof ss;
    if (ch->ftp_ctrl >= 0 && getpeername(ch->ftp_ctrl, (struct sockaddr *)&ss, &slen) == 0) {
        char buf[INET6_ADDRSTRLEN] = {};
        if (ss.ss_family == AF_INET) {
            if (inet_ntop(AF_INET, &((const struct sockaddr_in *)&ss)->sin_addr, buf, sizeof buf))
                return buf;
        } else if (ss.ss_family == AF_INET6) {
            if (inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)&ss)->sin6_addr, buf, sizeof buf))
                return buf;
        }
    }
    return ch->host;
}

int ftp_open_pasv(inet *ch)
{
    tt::KeepErrno ke;
    std::string reply;
    /* Always connect data channel to the control peer (never trust server-supplied PASV IPv4) */
    std::string dhost = ftp_ctrl_peer_host(ch);
    int code = ftp_send_cmd(ch, "PASV", reply);
    if (code == 227) {
        size_t lp = reply.find('(');
        size_t rp = (lp != std::string::npos) ? reply.find(')', lp + 1) : std::string::npos;
        if (lp != std::string::npos && rp != std::string::npos) {
            unsigned h1 = 0, h2 = 0, h3 = 0, h4 = 0, p1 = 0, p2 = 0;
            if (sscanf(reply.c_str() + lp + 1, "%u,%u,%u,%u,%u,%u", &h1, &h2, &h3, &h4, &p1, &p2) == 6 &&
                h1 <= 255 && h2 <= 255 && h3 <= 255 && h4 <= 255 && p1 <= 255 && p2 <= 255) {
                WORD dport = (WORD)((p1 << 8) | p2);
                if (dport > 0)
                    return tcp_connect_host(dhost, dport, ch->connect_ms, ch->recv_ms, ch);
            }
        }
    }
    /* Fallback: EPSV */
    code = ftp_send_cmd(ch, "EPSV", reply);
    if (code == 229) {
        size_t lp = reply.find("|||");
        if (lp != std::string::npos) {
            unsigned dport = (unsigned)strtoul(reply.c_str() + lp + 3, nullptr, 10);
            if (dport > 0 && dport <= 65535)
                return tcp_connect_host(dhost, (WORD)dport, ch->connect_ms, ch->recv_ms, ch);
        }
    }
    set_last_resp(ERROR_INTERNET_EXTENDED_ERROR, reply);
    tt_set_last_error(ERROR_INTERNET_EXTENDED_ERROR);
    return -1;
}

struct FtpCtrlLease {
    inet *ch = nullptr;
    bool acquired = false;
    bool acquire(inet *c, bool allow_during_transfer = false) {
        tt::ScopedLock lk(c->mu);
        while (c->ftp_busy && !tt_process_is_terminating() && !tt_process_only_exiter()) {
            /* a thread ended in the middle of a command: nobody knows which answer comes next */
            c->io.drop_ended([c](pid_t t) { if (t == c->ftp_busy) { c->ftp_busy = 0; (void)shutdown(c->ftp_ctrl, SHUT_RDWR); } });
            if (!c->ftp_busy || !allow_during_transfer || c->io_closing) break;
            tt_cond_wait_look(&c->io_cv, &c->mu);
        }
        if (c->io_closing || c->ftp_ctrl < 0 || tt_process_is_terminating() || tt_process_only_exiter()) {
            lk.unlock();
            tt_set_last_error(ERROR_FTP_DROPPED);
            return false;
        }
        if (!allow_during_transfer && (c->ftp_transfer_active || c->ftp_busy)) {
            lk.unlock();
            tt_set_last_error(ERROR_FTP_TRANSFER_IN_PROGRESS);
            return false;
        }
        c->ftp_busy = tt_current()->tid;
        c->io.enter();
        ch = c;
        acquired = true;
        return true;
    }
    void release(bool set_transfer = false, bool clear_transfer = false) {
        if (!acquired) return;
        {
            tt::ScopedLock lk(ch->mu);
            if (set_transfer) ch->ftp_transfer_active = true;
            if (clear_transfer) ch->ftp_transfer_active = false;
            ch->ftp_busy = 0;
            ch->io.leave(tt_current()->tid);
            pthread_cond_broadcast(&ch->io_cv);
        }
        acquired = false;
    }
    ~FtpCtrlLease() { release(); }
};

int ftp_close_data_unlocked(inet *file_h, bool forced_abort)
{
    tt::KeepErrno ke;
    if (!file_h) return 0;
    int dfd = -1;
    bool was_write = false;
    int prev_code = 0;
    {
        tt::ScopedLock lk(file_h->mu);
        file_h->data_closing = true;
        if (forced_abort && file_h->data_fd >= 0)
            (void)shutdown(file_h->data_fd, SHUT_RDWR);
        file_h->io.wait_out(&file_h->io_cv, &file_h->mu);
        dfd = file_h->data_fd;
        file_h->data_fd = -1;
        was_write = file_h->data_write;
        prev_code = file_h->ftp_close_code;
    }
    if (dfd < 0) return prev_code;
    close(dfd);
    int code = 0;
    if (file_h->kind == K_FTP_FILE && file_h->parent && file_h->parent->kind == K_CONNECT) {
        inet *par = file_h->parent;
        FtpCtrlLease lease;
        if (lease.acquire(par, true)) {
            std::string rep;
            if (!forced_abort || was_write || par->ftp_buf.find('\n', par->ftp_buf_pos) != std::string::npos) {
                code = ftp_read_reply(par, rep);
            } else {
                /* Forced close mid-download: bound the control reply wait so close never hangs 300s. */
                struct pollfd pfd = { par->ftp_ctrl, POLLIN, 0 };
                int pr = tt_poll_eintr(&pfd, 1, 50);
                code = (pr > 0) ? ftp_read_reply(par, rep) : -1;
            }
            lease.release(false, true);
        } else {
            { tt::ScopedLock lk(par->mu); par->ftp_transfer_active = false; }
            code = -1;
        }
        { tt::ScopedLock lk(file_h->mu); file_h->ftp_close_code = code; }
    }
    return code;
}

void ftp_parse_list_line(const std::string &raw, std::vector<FtpFindItem> &out)
{
    tt::KeepErrno ke;
    std::string line = raw;
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
    if (line.empty()) return;
    if (line.rfind("total ", 0) == 0) return;
    FtpFindItem item;
    /* Unix ls -l format: drwxr-xr-x 1 user group 1234 Jan 01 12:00 name */
    if (line.size() >= 10 && (line[0] == '-' || line[0] == 'd' || line[0] == 'l') &&
        (line[1] == 'r' || line[1] == '-')) {
        item.attrs = (line[0] == 'd') ? 0x10u /* FILE_ATTRIBUTE_DIRECTORY */ : 0x80u /* FILE_ATTRIBUTE_NORMAL */;
        size_t pos = 0;
        std::vector<std::string> tok;
        while (pos < line.size() && tok.size() < 8) {
            while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) pos++;
            if (pos >= line.size()) break;
            size_t e = pos;
            while (e < line.size() && line[e] != ' ' && line[e] != '\t') e++;
            tok.push_back(line.substr(pos, e - pos));
            pos = e;
        }
        while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) pos++;
        if (tok.size() == 8 && pos < line.size()) {
            item.size = strtoull(tok[4].c_str(), nullptr, 10);
            item.name = line.substr(pos);
            if (line[0] == 'l') {
                size_t ar = item.name.find(" -> ");
                if (ar != std::string::npos) item.name.resize(ar);
            }
            if (!item.name.empty() && item.name != "." && item.name != "..") out.push_back(std::move(item));
            return;
        }
    }
    /* DOS format: MM-DD-YY HH:MMAM <DIR>|size name */
    {
        size_t pos = 0;
        std::vector<std::string> tok;
        while (pos < line.size() && tok.size() < 3) {
            while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) pos++;
            if (pos >= line.size()) break;
            size_t e = pos;
            while (e < line.size() && line[e] != ' ' && line[e] != '\t') e++;
            tok.push_back(line.substr(pos, e - pos));
            pos = e;
        }
        while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) pos++;
        if (tok.size() == 3 && pos < line.size() && tok[0].find('-') != std::string::npos) {
            if (!tt_ascii_strcasecmp(tok[2].c_str(), "<DIR>")) item.attrs = 0x10u;
            else { item.attrs = 0x80u; item.size = strtoull(tok[2].c_str(), nullptr, 10); }
            item.name = line.substr(pos);
            if (!item.name.empty() && item.name != "." && item.name != "..") out.push_back(std::move(item));
            return;
        }
    }
    /* Fallback: plain filename line (e.g. NLST) */
    item.name = line;
    if (!item.name.empty() && item.name != "." && item.name != "..") out.push_back(std::move(item));
}
} // namespace

static std::atomic<bool> g_inet_inited{ false };

[[gnu::noinline]] static void ensure_wsa(void)
{
    static int started = 0;
    if (__builtin_expect(__atomic_load_n(&started, __ATOMIC_ACQUIRE), 1)) return;
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    tt::ScopedLock lk(mu);
    if (__atomic_load_n(&started, __ATOMIC_RELAXED)) return;
    if (auto fn = (int (WINAPI *)(WORD, void *))TT_CACHED_BUILTIN("ws2_32", "WSAStartup")) {
        alignas(8) uint8_t wd[512];
        if (fn(0x0202, wd) == 0) __atomic_store_n(&started, 1, __ATOMIC_RELEASE);
    }
}

static void *open_session(const std::string &agent, DWORD access, const std::string &proxy, const std::string &bypass, DWORD flags)
{
    g_inet_inited.store(true, std::memory_order_release);
    if ((access != 0 && access != 1 && access != 3 && access != 4) ||
        (access == 3 /* INTERNET_OPEN_TYPE_PROXY */ && proxy.empty())) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    href h = create(K_SESSION, nullptr, 0);
    if (!h) return nullptr;
    h->agent = agent; h->access = access; h->proxy = proxy; h->bypass = bypass; h->flags = flags;
    h->open_access = access; h->open_proxy = proxy; h->open_bypass = bypass;
    h->per_conn_flags = (access == 3 /* INTERNET_OPEN_TYPE_PROXY */ && !proxy.empty()) ? 2u /* PROXY_TYPE_PROXY */ : 1u /* PROXY_TYPE_DIRECT */;
    h->async = flags & 0x10000000;   /* INTERNET_FLAG_ASYNC */
    for (char &c : h->bypass) if (c == ';' || c == ' ') c = ',';
    if (!tt_http_available()) TT_FIXME("WinINet: no libcurl; requests will fail\n");
    void *ret = publish(h.get());
    if (ret) { ensure_wsa(); tt_set_last_error(0); }
    return ret;
}
static WINAPI HANDLE tt_InternetOpenW(const WCHAR *a, DWORD t, const WCHAR *p, const WCHAR *b, DWORD f)
{
    if (f & ~0x15000000u /* ASYNC | FROM_CACHE/OFFLINE | NO_CACHE_WRITE */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::string sa, sp, sb;
    if (!safe_u8(a, sa) || !safe_u8(p, sp) || !safe_u8(b, sb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return open_session(sa, t, sp, sb, f);
}
static WINAPI HANDLE tt_InternetOpenA(const char *a, DWORD t, const char *p, const char *b, DWORD f)
{
    if (f & ~0x15000000u /* ASYNC | FROM_CACHE/OFFLINE | NO_CACHE_WRITE */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::string sa, sp, sb;
    if (!safe_a8(a, sa) || !safe_a8(p, sp) || !safe_a8(b, sb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return open_session(sa, t, sp, sb, f);
}

static inet *inet_connect(void *s, const std::string &host, WORD port, const std::string &user, const std::string &pass, DWORD service, DWORD flags, DWORD_PTR ctx)
{
    g_inet_inited.store(true, std::memory_order_release);   /* Win11 26100: GlobalDataInitialize() runs before handle lookup */
    href sh = get(s, K_SESSION);
    if (!sh) return nullptr;
    if (service != 1 /* FTP */ && service != 2 /* GOPHER */ && service != 3 /* HTTP */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (host.empty()) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return nullptr; }
    href h = create(K_CONNECT, sh.get(), ctx);
    if (!h) return nullptr;
    h->host = host; h->port = port; h->user = user; h->pass = pass; h->service = service; h->flags = flags;
    if (service == 1 /* INTERNET_SERVICE_FTP */) {
        if (has_crlf(host) || has_crlf(user) || has_crlf(pass)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        WORD p = port ? port : 21;
        h->port = p;
        int fd = tcp_connect_host(host, p, h->connect_ms, h->recv_ms, sh.get());
        if (fd < 0) return nullptr;
        h->ftp_ctrl = fd;
        std::string rep;
        int code = ftp_read_reply(h.get(), rep);
        if (code < 200 || code >= 300) {
            set_last_resp(ERROR_INTERNET_EXTENDED_ERROR, rep);
            tt_set_last_error(ERROR_INTERNET_CANNOT_CONNECT);
            return nullptr;
        }
        std::string u = user.empty() ? "anonymous" : user;
        std::string pw = pass.empty() ? "anonymous@" : pass;
        tt_wipe_on_exit scrub_pw{ pw };
        code = ftp_send_cmd(h.get(), "USER " + u, rep);
        if (code == 331 || code == 332) {
            std::string pass_cmd = "PASS " + pw;
            tt_wipe_on_exit scrub_pass_cmd{ pass_cmd };
            code = ftp_send_cmd(h.get(), pass_cmd, rep);
        }
        if (code < 200 || code >= 300) {
            set_last_resp(ERROR_INTERNET_LOGIN_FAILURE, rep);
            tt_set_last_error(ERROR_INTERNET_LOGIN_FAILURE);
            return nullptr;
        }
        /* Query initial PWD (best effort) */
        if (ftp_send_cmd(h.get(), "PWD", rep) == 257) {
            size_t q1 = rep.find('"');
            size_t q2 = (q1 != std::string::npos) ? rep.find('"', q1 + 1) : std::string::npos;
            if (q1 != std::string::npos && q2 != std::string::npos && q2 > q1)
                h->ftp_cwd = rep.substr(q1 + 1, q2 - q1 - 1);
        }
    } else if (service == 2 /* INTERNET_SERVICE_GOPHER */) {
        if (has_gopher_bad(host)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        if (!h->port) h->port = 70;
    }
    void *ret = publish(h.get());
    if (!ret) return nullptr;
    return h.release();
}
static WINAPI HANDLE tt_InternetConnectW(HANDLE s, const WCHAR *h, WORD p, const WCHAR *u, const WCHAR *pw, DWORD sv, DWORD f, DWORD_PTR c)
{
    inet *created_h = nullptr;
    {
        std::string hs, us;
        if (!h || !safe_u8(h, hs)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        if (hs.empty()) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return nullptr; }
        if (hs.find('\\') != std::string::npos) { tt_set_last_error(ERROR_INTERNET_INVALID_URL); return nullptr; }
        if (u && !safe_u8(u, us)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        std::string pws; tt_wipe_on_exit wipe{ pws };
        if (!safe_secret(pw, pws)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        created_h = inet_connect(s, hs, p, us, pws, sv, f, c);
    }
    if (!created_h) return nullptr;
    void *ret = finish_created(created_h);
    tt_set_last_error(0);
    return ret;
}
static WINAPI HANDLE tt_InternetConnectA(HANDLE s, const char *h, WORD p, const char *u, const char *pw, DWORD sv, DWORD f, DWORD_PTR c)
{
    inet *created_h = nullptr;
    {
        std::string hs, us;
        if (!h || !safe_a8(h, hs) || hs.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        if (u && !safe_a8(u, us)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        std::string pws; tt_wipe_on_exit wipe{ pws };
        if (!safe_secret(pw, pws)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        created_h = inet_connect(s, hs, p, us, pws, sv, f, c);
    }
    if (!created_h) return nullptr;
    void *ret = finish_created(created_h);
    tt_set_last_error(0);
    return ret;
}

static href open_request_from(inet *ch, const std::string &verb, const std::string &object, const std::string &referrer, const std::string &accept, DWORD flags, DWORD_PTR ctx)
{
    std::string v = verb;
    if (!tt_http_verb(v, false)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return {}; }
    href h = create(K_REQUEST, ch, ctx);
    if (!h) return {};
    h->verb = std::move(v);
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
    if (!publish(h.get())) return {};
    TT_TRACE("WinINet: %s %s\n", h->verb.c_str(), h->url.c_str());
    return h;
}
template <class C> static bool safe_accept_list(const C *const *types, std::string &r)
{
    r.clear();
    if (!types) return true;
    for (int i = 0; i < 1024; i++) {
        if (!tt_mem_readable(&types[i], sizeof(types[i]))) return false;
        const C *entry = types[i];
        if (!entry) break;
        std::string t;
        bool ok = sizeof(C) == 1 ? safe_a8((const char *)entry, t) : safe_u8((const WCHAR *)entry, t);
        if (!ok) return false;
        if (!t.empty()) r += (r.empty() ? "" : ", ") + t;
    }
    return true;
}
static WINAPI HANDLE tt_HttpOpenRequestW(HANDLE c, const WCHAR *verb, const WCHAR *obj, const WCHAR *ver, const WCHAR *ref, const WCHAR **acc, DWORD f, DWORD_PTR ctx)
{
    (void)ver;
    inet *req_h = nullptr;
    {
        href ch = get(c, K_CONNECT);
        if (!ch) return nullptr;
        std::string sv, so, sr, sa;
        if (!safe_u8(verb, sv) || !safe_u8(obj, so) || !safe_u8(ref, sr) || !safe_accept_list(acc, sa)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
        }
        href h = open_request_from(ch.get(), sv, so, sr, sa, f, ctx);
        req_h = h.release();
    }
    return finish_created(req_h);
}
static WINAPI HANDLE tt_HttpOpenRequestA(HANDLE c, const char *verb, const char *obj, const char *ver, const char *ref, const char **acc, DWORD f, DWORD_PTR ctx)
{
    (void)ver;
    inet *req_h = nullptr;
    {
        href ch = get(c, K_CONNECT);
        if (!ch) return nullptr;
        std::string sv, so, sr, sa;
        if (!safe_a8(verb, sv) || !safe_a8(obj, so) || !safe_a8(ref, sr) || !safe_accept_list(acc, sa)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
        }
        href h = open_request_from(ch.get(), sv, so, sr, sa, f, ctx);
        req_h = h.release();
    }
    return finish_created(req_h);
}

static BOOL add_headers(void *r, std::string_view text, DWORD mod)
{
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    if (!(mod & 0x80000000u /* HTTP_ADDREQ_FLAG_REPLACE */)) {
        size_t pos = 0;
        while (pos < text.size()) {
            while (pos < text.size() && (text[pos] == '\r' || text[pos] == '\n')) pos++;
            if (pos >= text.size()) break;
            size_t end = text.find_first_of("\r\n", pos);
            if (end == std::string_view::npos) end = text.size();
            size_t col = text.find(':', pos);
            if (col != std::string_view::npos && col < end) {
                size_t vs = col + 1;
                while (vs < end && (text[vs] == ' ' || text[vs] == '\t')) vs++;
                if (vs >= end) {
                    tt_set_last_error(ERROR_INVALID_PARAMETER);
                    return FALSE;
                }
            }
            pos = end;
        }
    }
    /* Win11 26100: WinINet REPLACE-only with non-empty value inserts when missing (unlike WinHTTP) */
    DWORD eff_mod = ((mod & 0x80000000u) && !(mod & 0x30000000u)) ? (mod | 0x20000000u) : mod;
    int rerr;
    {
        tt::ScopedLock lk(h->mu);
        rerr = tt_http_add_headers_sv(h->headers, text.data(), text.size(), eff_mod);
    }
    if (rerr) {
        DWORD err = rerr == -1 ? ERROR_NOT_ENOUGH_MEMORY
                  : rerr == 2 ? ERROR_HTTP_HEADER_ALREADY_EXISTS
                  : rerr == 3 ? ERR(150)
                  : ERR(153);
        tt_set_last_error(err);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_HttpAddRequestHeadersW(HANDLE r, const WCHAR *hd, DWORD n, DWORD mod)
{
    if (!hd || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t slen = 0;
    if (n == (DWORD)-1) {
        if (!tt_peek_len(hd, &slen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    } else {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes) || !tt_mem_readable(hd, bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        slen = n;
    }
    if (!slen || !*hd) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::TryBuf htext;
    bool oom = false;
    if (!w_to_u8_buf(hd, slen, htext, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE;
    }
    return add_headers(r, std::string_view(htext.data() ? htext.data() : "", htext.size()), mod);
}
static WINAPI BOOL tt_HttpAddRequestHeadersA(HANDLE r, const char *hd, DWORD n, DWORD mod)
{
    if (!get(r, K_REQUEST)) return FALSE;
    size_t slen = 0;
    if (hd) {
        if (n == (DWORD)-1) {
            if (!tt_peek_len(hd, &slen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        } else {
            if (n && !tt_mem_readable(hd, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            slen = n;
        }
    }
    tt::TryBuf htext;
    bool oom = false;
    if (hd && slen && !a_raw_buf(hd, slen, htext, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE;
    }
    return add_headers(r, std::string_view(htext.data() ? htext.data() : "", htext.size()), mod);
}

static BOOL send_request(void *r, std::string_view hdrs, const void *opt, DWORD optlen)
{
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    if (!start(h.get(), hdrs, opt, optlen, optlen)) return FALSE;
    inet *hp = h.get();
    return run(hp, [hp] { return finish_send(hp); });
}
static WINAPI BOOL tt_HttpSendRequestW(HANDLE r, const WCHAR *hd, DWORD n, void *opt, DWORD optlen)
{
    if (!get(r, K_REQUEST)) return FALSE;
    size_t slen = 0;
    if (hd) {
        if (n == (DWORD)-1) {
            if (!tt_peek_len(hd, &slen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        } else {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes) || (bytes && !tt_mem_readable(hd, bytes))) {
                tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
            }
            slen = n;
        }
    }
    if (optlen) {
        if (!opt) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!tt_mem_readable(opt, optlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    tt::TryBuf htext;
    bool oom = false;
    if (hd && slen && !w_to_u8_buf(hd, slen, htext, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE;
    }
    return send_request(r, std::string_view(htext.data() ? htext.data() : "", htext.size()), opt, optlen);
}
static WINAPI BOOL tt_HttpSendRequestA(HANDLE r, const char *hd, DWORD n, void *opt, DWORD optlen)
{
    if (!get(r, K_REQUEST)) return FALSE;
    size_t slen = 0;
    if (hd) {
        if (n == (DWORD)-1) {
            if (!tt_peek_len(hd, &slen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        } else {
            if (n && !tt_mem_readable(hd, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            slen = n;
        }
    }
    if (optlen) {
        if (!opt) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!tt_mem_readable(opt, optlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    tt::TryBuf htext;
    bool oom = false;
    if (hd && slen && !a_raw_buf(hd, slen, htext, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE;
    }
    return send_request(r, std::string_view(htext.data() ? htext.data() : "", htext.size()), opt, optlen);
}

/* HttpSendRequestEx / InternetWriteFile / HttpEndRequest: a body written in pieces */
template <class C> struct inet_buffers { DWORD dwStructSize; inet_buffers *Next; const C *lpcszHeader; DWORD dwHeadersLength, dwHeadersTotal; void *lpvBuffer; DWORD dwBufferLength, dwBufferTotal, dwOffsetLow, dwOffsetHigh; };
template <class C> static BOOL send_ex(void *r, inet_buffers<C> *in)
{
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    tt::TryBuf hd;
    const void *buf = nullptr;
    DWORD total = 0, first = 0;
    if (in) {
        if (!tt_mem_readable(in, sizeof *in)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        inet_buffers<C> in_copy = *in;
        if (in_copy.lpcszHeader) {
            DWORD hlen = in_copy.dwHeadersLength;
            size_t slen = 0;
            if (hlen == 0 || hlen == (DWORD)-1) {
                if (!tt_peek_len(in_copy.lpcszHeader, &slen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            } else {
                size_t bytes = 0;
                if (!tt::checked_mul((size_t)hlen, sizeof(C), &bytes) || !tt_mem_readable(in_copy.lpcszHeader, bytes)) {
                    tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
                }
                slen = hlen;
            }
            bool oom = false;
            bool ok = true;
            if constexpr (sizeof(C) == 1) ok = a_raw_buf((const char *)in_copy.lpcszHeader, slen, hd, &oom);
            else ok = w_to_u8_buf((const WCHAR *)in_copy.lpcszHeader, slen, hd, &oom);
            if (!ok) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
        }
        if (in_copy.dwBufferLength) {
            if (!in_copy.lpvBuffer) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (!tt_mem_readable(in_copy.lpvBuffer, in_copy.dwBufferLength)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            buf = in_copy.lpvBuffer;
            first = in_copy.dwBufferLength;
        }
        total = in_copy.dwBufferTotal;
    }
    if (!start(h.get(), std::string_view(hd.data() ? hd.data() : "", hd.size()), buf, first, total, true)) return FALSE;
    h->send_ex_failed.store(false, std::memory_order_release);
    inet *hp = h.get();
    return run(hp, [hp] {
        if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) { hp->send_ex_failed.store(true, std::memory_order_release); return (DWORD)ERR(17); }
        if (hp->parent && !hp->parent->host.empty()) {
            notify_str(hp, 10 /* RESOLVING_NAME */, hp->parent->host);
            if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) { hp->send_ex_failed.store(true, std::memory_order_release); return (DWORD)ERR(17); }
        }
        if (!tt_http_wait_sent(hp->req, 0)) {
            hp->send_ex_failed.store(true, std::memory_order_release);
            return map_err(tt_http_get_err(hp->req));
        }
        if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) { hp->send_ex_failed.store(true, std::memory_order_release); return (DWORD)ERR(17); }
        notify(hp, 20 /* CONNECTING_TO_SERVER */, nullptr, 0);
        if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) { hp->send_ex_failed.store(true, std::memory_order_release); return (DWORD)ERR(17); }
        notify(hp, 21 /* CONNECTED_TO_SERVER */, nullptr, 0);
        if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) { hp->send_ex_failed.store(true, std::memory_order_release); return (DWORD)ERR(17); }
        notify(hp, 30 /* SENDING_REQUEST */, nullptr, 0);
        if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) { hp->send_ex_failed.store(true, std::memory_order_release); return (DWORD)ERR(17); }
        DWORD n = (DWORD)tt_http_up_sent(hp->req);
        notify(hp, 31 /* REQUEST_SENT */, &n, sizeof n);
        return __atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE) ? (DWORD)ERR(17) : (DWORD)0;
    });
}
static WINAPI BOOL tt_HttpSendRequestExW(HANDLE r, inet_buffers<WCHAR> *in, void *out, DWORD f, DWORD_PTR c)
{
    if (out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    (void)f; (void)c; return send_ex(r, in);
}
static WINAPI BOOL tt_HttpSendRequestExA(HANDLE r, inet_buffers<char> *in, void *out, DWORD f, DWORD_PTR c)
{
    if (out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    (void)f; (void)c; return send_ex(r, in);
}
/* a piece of the request's body; waits for the network */
static DWORD write_piece(inet *h, const void *buf, DWORD n, DWORD *written)
{
    notify(h, 30 /* SENDING_REQUEST */, nullptr, 0);
    bool closing;
    {
        tt::ScopedLock lk(h->mu);
        closing = h->io_closing || __atomic_load_n(&h->closed, __ATOMIC_ACQUIRE);
        if (!closing) h->io.enter();   /* a close waits until the program's memory is no longer used, as in InternetReadFile */
    }
    if (closing) return ERR(17);
    tt_http_err why;
    long sm = (h->send_ms > 0 && h->data_send_ms > 0) ? std::min(h->send_ms, h->data_send_ms)
            : (h->data_send_ms > 0 ? h->data_send_ms : (h->send_ms > 0 ? h->send_ms : 0));
    const bool ok = tt_http_write(h->req, buf, n, sm, &why);
    const bool poke_ok = !ok || tt_poke(written, n);
    { tt::ScopedLock lk(h->mu); h->io_leave(); }
    if (!ok) return why == TT_HTTP_OK ? (DWORD)ERROR_NOT_ENOUGH_MEMORY : map_err(why);
    if (!poke_ok) return (DWORD)ERROR_INVALID_PARAMETER;
    DWORD sent = n;
    notify(h, 31 /* REQUEST_SENT */, &sent, sizeof sent);
    return 0;
}
static WINAPI BOOL tt_InternetWriteFile(HANDLE r, const void *buf, DWORD n, DWORD *written)
{
    href h = get(r);
    if (!h) return FALSE;
    if (!written || !tt_mem_writable(written, sizeof *written)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (n && !buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (n && !tt_mem_readable(buf, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_poke(written, (DWORD)0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (h->kind == K_FTP_FILE) {
        int dfd = -1;
        int sm = 0;
        {
            tt::ScopedLock lk(h->mu);
            if (h->io_closing || h->data_closing || h->data_fd < 0 || !h->data_write) {
                lk.unlock();
                tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_STATE);
                return FALSE;
            }
            dfd = h->data_fd;
            sm = inet_send_timeout_ms(h.get());
            h->io.enter();
        }
        bool ok = !n || tcp_send_all(dfd, buf, n, sm);
        { tt::ScopedLock lk(h->mu); h->io_leave(); }
        if (!ok) { tt_set_last_error(ERROR_FTP_DROPPED); return FALSE; }
        if (!tt_poke(written, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    if (h->kind != K_REQUEST) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return FALSE; }
    if (!h->req || !tt_http_is_started(h->req)) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_STATE); return FALSE; }
    inet *hp = h.get();
    if (hp->async && (hp->writes.load(std::memory_order_acquire) || tt_http_write_waits(hp->req, n))) {
        hp->writes++;
        BOOL ok = run(hp, [hp, buf, n, written] { DWORD e = write_piece(hp, buf, n, written); hp->writes--; return e; });
        if (!ok && tt_get_last_error() != ERROR_IO_PENDING) hp->writes--;
        return ok;
    }
    DWORD e = write_piece(hp, buf, n, written);
    if (e) tt_set_last_error(e);
    return !e;
}
static BOOL end_request(void *r)
{
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    if (!h->req || !tt_http_is_started(h->req)) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_STATE); return FALSE; }
    inet *hp = h.get();
    return run(hp, [hp] {
        if (hp->send_ex_failed.load(std::memory_order_acquire)) return (DWORD)ERR(17) /* ERROR_INTERNET_OPERATION_CANCELLED */;
        tt_http_end_upload(hp->req);
        if (!tt_http_wait_sent(hp->req, hp->req->upload_total)) return map_err(tt_http_get_err(hp->req));
        notify(hp, 40 /* RECEIVING_RESPONSE */, nullptr, 0);
        if (!tt_http_wait_headers(hp->req)) return map_err(tt_http_get_err(hp->req));
        hp->received.store(true, std::memory_order_release);
        sec_cache_record(hp->req);
        DWORD n = (DWORD)tt_http_raw_size(hp->req);
        notify(hp, 41 /* RESPONSE_RECEIVED */, &n, sizeof n);
        return (DWORD)0;
    });
}
static WINAPI BOOL tt_HttpEndRequestW(HANDLE r, void *out, DWORD f, DWORD_PTR c)
{
    if (out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    (void)f; (void)c; return end_request(r);
}
static WINAPI BOOL tt_HttpEndRequestA(HANDLE r, void *out, DWORD f, DWORD_PTR c)
{
    if (out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    (void)f; (void)c; return end_request(r);
}

/* ---- reading & seeking ---- */
static inline bool spool_active(const inet *h)
{
    return (h->kind == K_REQUEST || (h->kind == K_FTP_FILE && !h->data_write)) &&
           !(h->flags & 0x04000000u /* INTERNET_FLAG_NO_CACHE_WRITE */);
}
static void ftp_close_if_eof(inet *h)
{
    if (!h || h->kind != K_FTP_FILE) return;
    bool need = false;
    { tt::ScopedLock lk(h->mu); need = h->data_eof && h->data_fd >= 0 && !h->io_closing; }
    if (need) ftp_close_data_unlocked(h, false);
}
static void spool_sync_cache_size(inet *h)
{
    std::string url;
    uint64_t eid = 0, sz = 0;
    {
        tt::ScopedLock lk(h->spool_mu);
        if (h->cache_entry_id) {
            url = h->cache_url;
            eid = h->cache_entry_id;
            sz = h->spool.len;
        }
    }
    if (eid) cache_update_entry_size(url, eid, sz);
}
/* RAII h->io bracket so InternetCloseHandle waits out any in-flight read/drain/poke. */
struct InetIoGuard {
    inet *h = nullptr;
    bool enter(inet *p)
    {
        tt::ScopedLock lk(p->mu);
        if (p->io_closing || (p->data_closing && !p->data_eof) || __atomic_load_n(&p->closed, __ATOMIC_ACQUIRE))
            return false;
        p->io.enter();
        h = p;
        return true;
    }
    void leave()
    {
        if (!h) return;
        { tt::ScopedLock lk(h->mu); h->io_leave(); }
        h = nullptr;
    }
    ~InetIoGuard() { leave(); }
};
/* Acquire exclusive upstream-reader lease under spool_mu without holding spool_mu across blocking I/O
 * (holding a region mutex across tt_http_read/tt_http_avail/tcp_recv_some blocks SuspendThread/TerminateThread). */
static bool spool_lease_acquire_locked(inet *h, uint64_t *gen_out, DWORD *out_err)
{
    const DWORD closed_err = h->kind == K_FTP_FILE ? (DWORD)ERROR_FTP_DROPPED : (DWORD)ERR(17);
    while (h->spool_reader) {
        if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) { *out_err = closed_err; return false; }
        if (tt_thread_tid_stopped(h->spool_reader, false)) { h->spool_reader = 0; break; }
        tt_cond_wait_look(&h->spool_cv, &h->spool_mu);
    }
    if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) { *out_err = closed_err; return false; }
    h->spool_reader = tt_current()->tid;
    *gen_out = h->spool_gen;
    return true;
}
static void spool_lease_release_locked(inet *h)
{
    if (h->spool_reader == tt_current()->tid) h->spool_reader = 0;
    pthread_cond_broadcast(&h->spool_cv);
}
/* Off-lock upstream read for both K_REQUEST and K_FTP_FILE (caller holds spool_lease & h->io, NOT spool_mu). */
static void spool_upstream_read(inet *h, void *tmp, size_t want, bool fill, long &out_k, DWORD &out_err)
{
    out_k = 0;
    out_err = 0;
    if (h->kind == K_FTP_FILE) {
        bool closing, deof;
        int dfd, rm;
        {
            tt::ScopedLock lk(h->mu);
            closing = h->io_closing || h->data_closing;
            deof = h->data_eof;
            dfd = h->data_fd;
            rm = inet_recv_timeout_ms(h);
        }
        if (closing && !deof) { out_err = ERROR_FTP_DROPPED; return; }
        if (deof || dfd < 0) { out_k = 0; return; }
        ssize_t r = tcp_recv_some(dfd, tmp, want, 0, rm);
        {
            tt::ScopedLock lk(h->mu);
            closing = h->io_closing || h->data_closing;
            if (r == 0 && !closing) h->data_eof = true;
        }
        if (r < 0 || (r == 0 && closing)) { out_err = ERROR_FTP_DROPPED; return; }
        out_k = (long)r;
        return;
    }
    long k = tt_http_read(h->req, tmp, want, fill);
    tt_http_err herr = tt_http_get_err(h->req);
    if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE) || herr == TT_HTTP_CANCELLED) {
        out_err = ERR(17);
        return;
    }
    if (k < 0) {
        DWORD e = map_err(herr);
        out_err = e ? e : ERROR_INVALID_PARAMETER;
        return;
    }
    out_k = k;
}
/* Pull upstream bytes into spool off-lock until spool.len >= target (or EOF when to_eof).
 * Caller holds h->spool_mu on entry and exit; caller entered h->io. */
static bool spool_drain_locked(inet *h, std::optional<tt::ScopedLock> &sl, uint64_t target, bool to_eof, DWORD *out_err)
{
    constexpr size_t kChunk = 65536;
    char stk[2048];
    char *heap = (char *)malloc(kChunk);
    char *tmp = heap ? heap : stk;
    size_t chunk = heap ? kChunk : sizeof stk;
    uint64_t gen = 0;
    if (!spool_lease_acquire_locked(h, &gen, out_err)) { free(heap); return false; }
    *out_err = 0;
    while (!h->spool.eof && (to_eof || h->spool.len < target)) {
        if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE) || h->spool_gen != gen) {
            *out_err = h->kind == K_FTP_FILE ? (DWORD)ERROR_FTP_DROPPED : (DWORD)ERR(17);
            break;
        }
        size_t want = chunk;
        if (!to_eof && target - h->spool.len < want) want = (size_t)(target - h->spool.len);
        sl.reset();
        long k = 0;
        DWORD uerr = 0;
        spool_upstream_read(h, tmp, want, true, k, uerr);
        sl.emplace(h->spool_mu);
        if (uerr) {
            *out_err = uerr;
            break;
        }
        if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE) || h->spool_gen != gen) {
            *out_err = h->kind == K_FTP_FILE ? (DWORD)ERROR_FTP_DROPPED : (DWORD)ERR(17);
            break;
        }
        if (k == 0) {
            h->spool.eof = true;
            if (h->spool.cache_fd >= 0) { tt::KeepErrno ke; close(h->spool.cache_fd); h->spool.cache_fd = -1; }
            break;
        }
        if (!h->spool.append(tmp, (size_t)k)) {
            *out_err = ERROR_NOT_ENOUGH_MEMORY;
            break;
        }
    }
    spool_lease_release_locked(h);
    free(heap);
    return *out_err == 0;
}
static bool spool_read_to_guest(inet *h, void *buf, DWORD n, bool fill, DWORD *out_got, DWORD *out_err)
{
    *out_got = 0;
    *out_err = 0;
    if (!n) return true;
    constexpr size_t kChunk = 65536;
    size_t cap = n < kChunk ? (size_t)n : kChunk;
    char stk[2048];
    char *heap = cap > sizeof stk ? (char *)malloc(cap) : nullptr;
    char *tmp = heap ? heap : stk;
    size_t chunk = heap ? cap : sizeof stk;
    DWORD total = 0;
    bool hit_eof = false;
    while (total < n) {
        size_t copied = 0;
        bool stop = false;
        {
            std::optional<tt::ScopedLock> sl(std::in_place, h->spool_mu);
            if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) {
                *out_err = h->kind == K_FTP_FILE ? (DWORD)ERROR_FTP_DROPPED : (DWORD)ERR(17);
                break;
            }
            if (h->spool.seek_pos < h->spool.len) {
                size_t avail = (size_t)std::min<uint64_t>((uint64_t)(n - total), h->spool.len - h->spool.seek_pos);
                ssize_t r = h->spool.read_at(h->spool.seek_pos, tmp, std::min(avail, chunk));
                if (r <= 0) { *out_err = ERROR_READ_FAULT; break; }
                h->spool.seek_pos += (uint64_t)r;
                copied = (size_t)r;
                stop = !fill || (h->spool.eof && h->spool.seek_pos >= h->spool.len);
            } else if (h->spool.seek_pos > h->spool.len) {
                if (h->spool.eof) break;
                if (!spool_drain_locked(h, sl, h->spool.seek_pos, false, out_err)) break;
                if (h->spool.eof) hit_eof = true;
                continue;
            } else {
                if (h->spool.eof) break;
                uint64_t gen = 0;
                if (!spool_lease_acquire_locked(h, &gen, out_err)) break;
                /* Re-check spool state after waiting for the upstream-reader lease. */
                if (h->spool.seek_pos != h->spool.len || h->spool.eof) {
                    spool_lease_release_locked(h);
                    continue;
                }
                size_t want = std::min<size_t>((size_t)(n - total), chunk);
                sl.reset();
                long k = 0;
                DWORD uerr = 0;
                spool_upstream_read(h, tmp, want, fill, k, uerr);
                sl.emplace(h->spool_mu);
                if (uerr) {
                    spool_lease_release_locked(h);
                    *out_err = uerr;
                    break;
                }
                if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE) || h->spool_gen != gen) {
                    spool_lease_release_locked(h);
                    *out_err = h->kind == K_FTP_FILE ? (DWORD)ERROR_FTP_DROPPED : (DWORD)ERR(17);
                    break;
                }
                if (k == 0) {
                    h->spool.eof = true;
                    if (h->spool.cache_fd >= 0) { tt::KeepErrno ke; close(h->spool.cache_fd); h->spool.cache_fd = -1; }
                    hit_eof = true;
                    spool_lease_release_locked(h);
                    break;
                }
                if (!h->spool.append(tmp, (size_t)k)) {
                    spool_lease_release_locked(h);
                    *out_err = ERROR_NOT_ENOUGH_MEMORY;
                    break;
                }
                h->spool.seek_pos += (uint64_t)k;
                spool_lease_release_locked(h);
                copied = (size_t)k;
                stop = !fill;
            }
        }
        if (copied) {
            if (!tt_poke_copy((char *)buf + total, tmp, copied)) { *out_err = ERROR_INVALID_PARAMETER; break; }
            total += (DWORD)copied;
        }
        if (stop) break;
    }
    free(heap);
    if (hit_eof || total) spool_sync_cache_size(h);
    if (*out_err) return false;
    *out_got = total;
    return true;
}
static bool spool_query_avail(inet *h, bool wait, uint64_t *out_avail, bool *out_done, DWORD *out_err)
{
    *out_avail = 0;
    *out_done = false;
    *out_err = 0;
    std::optional<tt::ScopedLock> sl(std::in_place, h->spool_mu);
    for (;;) {
        if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) {
            *out_err = h->kind == K_FTP_FILE ? (DWORD)ERROR_FTP_DROPPED : (DWORD)ERR(17);
            return false;
        }
        if (h->spool.seek_pos < h->spool.len) {
            uint64_t extra = 0;
            if (h->kind == K_REQUEST && !h->spool.eof) extra = (uint64_t)tt_http_avail(h->req, false);
            *out_avail = (h->spool.len - h->spool.seek_pos) + extra;
            *out_done = h->spool.eof || (h->kind == K_REQUEST && tt_http_is_done(h->req));
            return true;
        }
        if (h->spool.seek_pos > h->spool.len) {
            if (h->spool.eof) { *out_done = true; return true; }
            if (!wait && h->kind == K_REQUEST) {
                uint64_t hav = (uint64_t)tt_http_avail(h->req, false);
                uint64_t gap = h->spool.seek_pos - h->spool.len;
                if (hav > gap) *out_avail = hav - gap;
                *out_done = tt_http_is_done(h->req);
                return true;
            }
            if (!spool_drain_locked(h, sl, h->spool.seek_pos, false, out_err)) return false;
            continue;
        }
        if (h->spool.eof) { *out_done = true; return true; }
        if (!wait && h->kind == K_REQUEST) {
            *out_avail = tt_http_avail(h->req, false);
            *out_done = tt_http_is_done(h->req);
            return true;
        }
        uint64_t gen = 0;
        if (!spool_lease_acquire_locked(h, &gen, out_err)) return false;
        if (h->spool.seek_pos != h->spool.len || h->spool.eof) {
            spool_lease_release_locked(h);
            continue;
        }
        if (h->kind == K_FTP_FILE) {
            sl.reset();
            bool closing, deof;
            int dfd, rm;
            {
                tt::ScopedLock lk(h->mu);
                closing = h->io_closing || h->data_closing;
                deof = h->data_eof;
                dfd = h->data_fd;
                rm = inet_recv_timeout_ms(h);
            }
            ssize_t k = 0;
            if (closing && !deof) {
                k = -1;
            } else if (!deof && dfd >= 0) {
                char peek[1024];
                k = tcp_recv_some(dfd, peek, sizeof peek, MSG_PEEK, rm);
                tt::ScopedLock lk(h->mu);
                closing = h->io_closing || h->data_closing;
                if (k == 0 && !closing) h->data_eof = true;
            }
            sl.emplace(h->spool_mu);
            if (k == 0 && !closing) {
                h->spool.eof = true;
                if (h->spool.cache_fd >= 0) { tt::KeepErrno ke; close(h->spool.cache_fd); h->spool.cache_fd = -1; }
            }
            spool_lease_release_locked(h);
            if (k < 0 || closing) { *out_err = ERROR_FTP_DROPPED; return false; }
            *out_avail = (uint64_t)k;
            *out_done = (k == 0);
            return true;
        }
        sl.reset();
        size_t av = tt_http_avail(h->req, true);
        bool done = tt_http_is_done(h->req);
        tt_http_err herr = tt_http_get_err(h->req);
        sl.emplace(h->spool_mu);
        spool_lease_release_locked(h);
        if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE) || herr == TT_HTTP_CANCELLED || h->spool_gen != gen) {
            *out_err = ERR(17);
            return false;
        }
        *out_avail = av;
        *out_done = done;
        return true;
    }
}
static bool ready(inet *h) { if (!h->req || !tt_http_is_started(h->req)) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_STATE); return false; } return true; }
static WINAPI BOOL tt_InternetReadFile(HANDLE r, void *buf, DWORD n, DWORD *got)
{
    href h = get(r);
    if (!h) return FALSE;
    if (!got || !tt_mem_writable(got, sizeof *got)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_poke(got, (DWORD)0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!buf || (n && !tt_vm_buf_writable(buf, n))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (h->kind == K_FTP_FILE || h->kind == K_GOPHER_FILE) {
        if (h->kind == K_FTP_FILE && !h->data_write && spool_active(h.get())) {
            if (n == 0) return TRUE;
            InetIoGuard iog;
            if (!iog.enter(h.get())) { tt_set_last_error(ERROR_FTP_DROPPED); return FALSE; }
            DWORD dk = 0, err = 0;
            bool ok = spool_read_to_guest(h.get(), buf, n, true, &dk, &err);
            bool poke_ok = ok && tt_poke(got, dk);
            iog.leave();
            ftp_close_if_eof(h.get());
            if (!ok) { tt_set_last_error(err ? err : ERROR_FTP_DROPPED); return FALSE; }
            if (!poke_ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            return TRUE;
        }
        int dfd = -1;
        int rm = 0;
        {
            tt::ScopedLock lk(h->mu);
            if (h->data_write) {
                lk.unlock();
                tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_STATE);
                return FALSE;
            }
            if ((h->io_closing || h->data_closing) && !h->data_eof) {
                lk.unlock();
                tt_set_last_error(h->kind == K_FTP_FILE ? ERROR_FTP_DROPPED : ERROR_GOPHER_DATA_ERROR);
                return FALSE;
            }
            if (h->data_eof || h->data_fd < 0 || n == 0)
                return TRUE;
            dfd = h->data_fd;
            rm = inet_recv_timeout_ms(h.get());
            h->io.enter();
        }
        if (!tt_vm_buf_writable(buf, n, /*host_syscall=*/true)) {
            { tt::ScopedLock lk(h->mu); h->io_leave(); }
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        ssize_t k = tcp_recv_some(dfd, buf, n, 0, rm);
        bool closing = false;
        {
            tt::ScopedLock lk(h->mu);
            closing = h->io_closing || h->data_closing;
            if (k == 0 && !closing) h->data_eof = true;
            h->io_leave();
        }
        if (k < 0 || (k == 0 && closing)) {
            tt_set_last_error(h->kind == K_FTP_FILE ? ERROR_FTP_DROPPED : ERROR_GOPHER_DATA_ERROR);
            return FALSE;
        }
        if (k == 0) {
            ftp_close_data_unlocked(h.get(), false);
        } else if (!tt_poke(got, (DWORD)k)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return TRUE;
    }
    if (h->kind != K_REQUEST) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return FALSE; }
    /* Win11 26100: InternetReadFile on an unsent HTTP request succeeds with 0 bytes and GLE=0. */
    if (!h->req || !tt_http_is_started(h->req)) { tt_set_last_error(0); return TRUE; }
    const bool spooled = spool_active(h.get());
    if (h->async) {
        bool can_sync = !n;
        if (!can_sync) {
            if (spooled) {
                uint64_t av = 0; bool done = false; DWORD err = 0;
                spool_query_avail(h.get(), false, &av, &done, &err);
                can_sync = (av >= n || done);
            } else {
                can_sync = (tt_http_avail(h->req, false) >= n || tt_http_is_done(h->req));
            }
        }
        if (can_sync) {
            if (spooled) {
                InetIoGuard iog;
                if (!iog.enter(h.get())) { tt_set_last_error(ERR(17)); return FALSE; }
                DWORD dk = 0, err = 0;
                bool ok = spool_read_to_guest(h.get(), buf, n, true, &dk, &err);
                bool poke_ok = ok && tt_poke(got, dk);
                iog.leave();
                if (!ok) { tt_set_last_error(err ? err : ERROR_INVALID_PARAMETER); return FALSE; }
                if (!poke_ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
                return TRUE;
            }
            long k = tt_http_read(h->req, buf, n, false);
            if (k < 0) {
                DWORD err = map_err(tt_http_get_err(h->req));
                tt_set_last_error(err ? err : ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            *got = (DWORD)k;
            return TRUE;
        }
    }
    inet *hp = h.get();
    if (hp->async) {
        notify(hp, 40 /* RECEIVING_RESPONSE */, nullptr, 0);
        if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) {
            tt_set_last_error(ERR(17));
            return FALSE;
        }
    }
    return run(hp, [hp, buf, n, got, spooled] {
        {
            tt::ScopedLock lk(hp->mu);
            if (hp->io_closing || __atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE))
                return (DWORD)ERR(17);
            hp->io.enter();
        }

        DWORD dk = 0, err = 0;
        bool poke_ok = true;
        if (spooled) {
            if (spool_read_to_guest(hp, buf, n, true, &dk, &err))
                poke_ok = tt_poke(got, dk);
        } else {
            long k = tt_http_read(hp->req, buf, n, true);
            tt_http_err herr = tt_http_get_err(hp->req);
            bool cancelled = __atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE) || herr == TT_HTTP_CANCELLED;
            if (cancelled) err = ERR(17);
            else if (k < 0) { err = map_err(herr); if (!err) err = ERROR_INVALID_PARAMETER; }
            else { dk = (DWORD)k; poke_ok = tt_poke(got, dk); }
        }

        { tt::ScopedLock lk(hp->mu); hp->io_leave(); }

        if (err) return err;
        if (!poke_ok) return (DWORD)ERROR_INVALID_PARAMETER;
        if (hp->async && !__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE))
            notify(hp, 41 /* RESPONSE_RECEIVED */, &dk, sizeof dk);
        return (DWORD)0;
    });
}
static BOOL read_ex(void *r, inet_buffers<char> *b, DWORD flags)
{
    href h = get(r);
    if (!h) return FALSE;
    if (!b || !tt_mem_writable(b, sizeof *b) || b->dwStructSize != sizeof *b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD n = b->dwBufferLength;
    void *buf = b->lpvBuffer;
    if (n && (!buf || !tt_vm_buf_writable(buf, n))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (h->kind == K_FTP_FILE || h->kind == K_GOPHER_FILE) {
        DWORD got = 0;
        BOOL ok = tt_InternetReadFile(r, buf, n, &got);
        if (ok && !tt_poke(&b->dwBufferLength, got)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return ok;
    }
    if (h->kind != K_REQUEST) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return FALSE; }
    if (!ready(h.get())) return FALSE;
    const bool spooled = spool_active(h.get());
    bool no_wait = (flags & 8 /* IRF_NO_WAIT */) != 0;
    uint64_t av = 0;
    bool done = false;
    if (spooled) {
        DWORD qerr = 0;
        spool_query_avail(h.get(), false, &av, &done, &qerr);
    } else {
        av = tt_http_avail(h->req, false);
        done = tt_http_is_done(h->req);
    }
    if ((no_wait && (!n || av > 0 || done)) ||
        (!no_wait && h->async && (!n || av >= n || done))) {
        if (!av && done) {
            tt_http_err e = tt_http_get_err(h->req);
            if (e != TT_HTTP_OK) {
                DWORD err = map_err(e);
                tt_set_last_error(err ? err : ERROR_INVALID_PARAMETER);
                return FALSE;
            }
        }
        if (spooled) {
            InetIoGuard iog;
            if (!iog.enter(h.get())) { tt_set_last_error(ERR(17)); return FALSE; }
            DWORD got = 0, err = 0;
            bool ok = !(av > 0 || (done && n)) || spool_read_to_guest(h.get(), buf, n, !no_wait, &got, &err);
            bool poke_ok = ok && tt_poke(&b->dwBufferLength, got);
            iog.leave();
            if (!ok) { tt_set_last_error(err ? err : ERROR_INVALID_PARAMETER); return FALSE; }
            if (!poke_ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            return TRUE;
        }
        long got = (av > 0 || (done && n)) ? tt_http_read(h->req, buf, n, false) : 0;
        if (got < 0) {
            DWORD err = map_err(tt_http_get_err(h->req));
            tt_set_last_error(err ? err : ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        b->dwBufferLength = (DWORD)got;
        return TRUE;
    }
    inet *hp = h.get();
    if (hp->async) {
        notify(hp, 40 /* RECEIVING_RESPONSE */, nullptr, 0);
        if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) {
            tt_set_last_error(ERR(17));
            return FALSE;
        }
    }
    if (no_wait && hp->async) {
        return run(hp, [hp, spooled] {
            {
                tt::ScopedLock lk(hp->mu);
                if (hp->io_closing || __atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE))
                    return (DWORD)ERR(17);
                hp->io.enter();
            }

            uint64_t k = 0;
            DWORD qerr = 0;
            bool ok = true;
            if (spooled) {
                bool qdone = false;
                ok = spool_query_avail(hp, true, &k, &qdone, &qerr);
            } else {
                k = tt_http_avail(hp->req, true);
            }
            tt_http_err e = tt_http_get_err(hp->req);
            bool cancelled = __atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE) || e == TT_HTTP_CANCELLED || qerr == ERR(17);

            { tt::ScopedLock lk(hp->mu); hp->io_leave(); }

            if (cancelled) return (DWORD)ERR(17);
            if (!ok) return qerr ? qerr : (DWORD)ERROR_INVALID_PARAMETER;
            if (!k && e != TT_HTTP_OK) return map_err(e);
            DWORD dk = (DWORD)(k > 0xFFFFFFFFull ? 0xFFFFFFFFu : k);
            if (!__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE))
                notify(hp, 41 /* RESPONSE_RECEIVED */, &dk, sizeof dk);
            return (DWORD)0;
        });
    }
    bool fill = !no_wait;
    return run(hp, [hp, b, buf, n, fill, spooled] {
        {
            tt::ScopedLock lk(hp->mu);
            if (hp->io_closing || __atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE))
                return (DWORD)ERR(17);
            hp->io.enter();
        }

        DWORD dk = 0, err = 0;
        bool poke_ok = true;
        if (spooled) {
            if (spool_read_to_guest(hp, buf, n, fill, &dk, &err))
                poke_ok = tt_poke(&b->dwBufferLength, dk);
        } else {
            long k = tt_http_read(hp->req, buf, n, fill);
            tt_http_err herr = tt_http_get_err(hp->req);
            bool cancelled = __atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE) || herr == TT_HTTP_CANCELLED;
            if (cancelled) err = ERR(17);
            else if (k < 0) { err = map_err(herr); if (!err) err = ERROR_INVALID_PARAMETER; }
            else { dk = (DWORD)k; poke_ok = tt_poke(&b->dwBufferLength, dk); }
        }

        { tt::ScopedLock lk(hp->mu); hp->io_leave(); }

        if (err) return err;
        if (!poke_ok) return (DWORD)ERROR_INVALID_PARAMETER;
        if (hp->async && !__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE))
            notify(hp, 41 /* RESPONSE_RECEIVED */, &dk, sizeof dk);
        return (DWORD)0;
    });
}
static WINAPI BOOL tt_InternetReadFileExA(HANDLE r, inet_buffers<char> *b, DWORD f, DWORD_PTR c) { (void)c; return read_ex(r, b, f); }
static WINAPI BOOL tt_InternetReadFileExW(HANDLE r, inet_buffers<char> *b, DWORD f, DWORD_PTR c) { (void)c; return read_ex(r, b, f); }
static WINAPI BOOL tt_InternetQueryDataAvailable(HANDLE r, DWORD *avail, DWORD flags, DWORD_PTR ctx)
{
    (void)flags; (void)ctx;
    href h = get(r);
    if (!h) return FALSE;
    if (avail && !tt_mem_writable(avail, sizeof *avail)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (h->kind == K_FTP_FILE || h->kind == K_GOPHER_FILE) {
        if (h->kind == K_FTP_FILE && !h->data_write && spool_active(h.get())) {
            InetIoGuard iog;
            if (!iog.enter(h.get())) {
                if (avail) tt_poke(avail, (DWORD)0);
                tt_set_last_error(ERROR_FTP_DROPPED);
                return FALSE;
            }
            uint64_t av = 0;
            bool done = false;
            DWORD qerr = 0;
            bool ok = spool_query_avail(h.get(), true, &av, &done, &qerr);
            iog.leave();
            ftp_close_if_eof(h.get());
            if (done) spool_sync_cache_size(h.get());
            if (!ok) {
                if (avail) tt_poke(avail, (DWORD)0);
                tt_set_last_error(qerr ? qerr : ERROR_FTP_DROPPED);
                return FALSE;
            }
            DWORD dav = (DWORD)(av > 0xFFFFFFFFull ? 0xFFFFFFFFu : av);
            if (avail && !tt_poke(avail, dav)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            return TRUE;
        }
        int dfd = -1;
        int rm = 0;
        {
            tt::ScopedLock lk(h->mu);
            if (h->data_write) {
                lk.unlock();
                tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_STATE);
                return FALSE;
            }
            if ((h->io_closing || h->data_closing) && !h->data_eof) {
                lk.unlock();
                if (avail) tt_poke(avail, (DWORD)0);
                tt_set_last_error(h->kind == K_FTP_FILE ? ERROR_FTP_DROPPED : ERROR_GOPHER_DATA_ERROR);
                return FALSE;
            }
            if (h->data_eof || h->data_fd < 0) {
                lk.unlock();
                if (avail && !tt_poke(avail, (DWORD)0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
                return TRUE;
            }
            dfd = h->data_fd;
            rm = inet_recv_timeout_ms(h.get());
            h->io.enter();
        }
        char peek[1024];
        ssize_t k = tcp_recv_some(dfd, peek, sizeof peek, MSG_PEEK, rm);
        bool closing = false;
        {
            tt::ScopedLock lk(h->mu);
            closing = h->io_closing || h->data_closing;
            if (k == 0 && !closing) h->data_eof = true;
            h->io_leave();
        }
        if (k <= 0) {
            if (k == 0 && !closing) ftp_close_data_unlocked(h.get(), false);
            if (k < 0 || closing) {
                if (avail) tt_poke(avail, (DWORD)0);
                tt_set_last_error(h->kind == K_FTP_FILE ? ERROR_FTP_DROPPED : ERROR_GOPHER_DATA_ERROR);
                return FALSE;
            }
            if (avail && !tt_poke(avail, (DWORD)0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            return TRUE;
        }
        if (avail && !tt_poke(avail, (DWORD)k)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    if (h->kind != K_REQUEST) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return FALSE; }
    if (!ready(h.get())) return FALSE;
    const bool spooled = spool_active(h.get());
    uint64_t k = 0;
    bool done = false;
    if (spooled) {
        DWORD qerr = 0;
        spool_query_avail(h.get(), false, &k, &done, &qerr);
    } else {
        k = tt_http_avail(h->req, false);
        done = tt_http_is_done(h->req);
    }
    if (k || done) {
        DWORD dk = (DWORD)(k > 0xFFFFFFFFull ? 0xFFFFFFFFu : k);
        if (avail && !tt_poke(avail, dk)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    if (!h->async) {
        if (spooled) {
            {
                tt::ScopedLock lk(h->mu);
                if (h->io_closing || __atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) {
                    lk.unlock();
                    tt_set_last_error(ERR(17));
                    return FALSE;
                }
                h->io.enter();
            }
            DWORD qerr = 0;
            bool ok = spool_query_avail(h.get(), true, &k, &done, &qerr);
            { tt::ScopedLock lk(h->mu); h->io_leave(); }
            if (!ok) { tt_set_last_error(qerr ? qerr : ERROR_INVALID_PARAMETER); return FALSE; }
        } else {
            k = tt_http_avail(h->req, true);
        }
        DWORD dk = (DWORD)(k > 0xFFFFFFFFull ? 0xFFFFFFFFu : k);
        if (avail && !tt_poke(avail, dk)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    inet *hp = h.get();
    hp->busy++;
    if (!post_job(hp, [hp, avail, spooled] {
        {
            tt::ScopedLock lk(hp->mu);
            if (hp->io_closing || __atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) {
                lk.unlock();
                hp->busy--;
                return;
            }
            hp->io.enter();
        }

        uint64_t a = 0;
        DWORD qerr = 0;
        bool ok = true;
        if (spooled) {
            bool qdone = false;
            ok = spool_query_avail(hp, true, &a, &qdone, &qerr);
        } else {
            a = tt_http_avail(hp->req, true);
        }
        DWORD da = (DWORD)(a > 0xFFFFFFFFull ? 0xFFFFFFFFu : a);
        bool cancelled = __atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE) || tt_http_get_err(hp->req) == TT_HTTP_CANCELLED || qerr == ERR(17);
        bool poke_ok = true;
        if (!cancelled && ok && avail) poke_ok = tt_poke(avail, da);

        { tt::ScopedLock lk(hp->mu); hp->io_leave(); }

        if (!cancelled) {
            if (!ok) complete(hp, 0, qerr ? qerr : (DWORD)ERROR_INVALID_PARAMETER);
            else complete(hp, poke_ok ? 1 : 0, poke_ok ? da : (DWORD)ERROR_INVALID_PARAMETER);   /* WinINet reports the byte count in dwError */
        }
        hp->busy--;
    })) {
        hp->busy--;
        tt_set_last_error(6 /* ERROR_INVALID_HANDLE */);
        return FALSE;
    }
    tt_set_last_error(ERROR_IO_PENDING);
    return FALSE;
}
static WINAPI DWORD tt_InternetSetFilePointer(HANDLE r, LONG dist, LONG *high, DWORD method, DWORD_PTR ctx)
{
    (void)ctx;
    href h = get(r);
    if (!h) return INVALID_SET_FILE_POINTER;
    if (h->kind != K_REQUEST && h->kind != K_FTP_FILE) {
        tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE);
        return INVALID_SET_FILE_POINTER;
    }
    if (method > 2 /* FILE_END */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_SET_FILE_POINTER;
    }
    LONG hi_val = 0;
    if (high) {
        if (!tt_peek_copy(&hi_val, high, sizeof hi_val) || !tt_mem_writable(high, sizeof *high)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_SET_FILE_POINTER;
        }
    }
    if (!spool_active(h.get()) ||
        (h->kind == K_REQUEST && (!h->req || !h->received.load(std::memory_order_acquire)))) {
        tt_set_last_error(ERROR_INTERNET_INVALID_OPERATION);
        return INVALID_SET_FILE_POINTER;
    }
    int64_t off = high
        ? (int64_t)(((uint64_t)(uint32_t)hi_val << 32) | (uint32_t)dist)
        : (int64_t)dist;

    InetIoGuard iog;
    if (method == 2 /* FILE_END */) {
        if (!iog.enter(h.get())) {
            tt_set_last_error(h->kind == K_FTP_FILE ? (DWORD)ERROR_FTP_DROPPED : (DWORD)ERR(17));
            return INVALID_SET_FILE_POINTER;
        }
    }

    uint64_t target = 0;
    DWORD err = 0;
    bool drained_eof = false;
    {
        std::optional<tt::ScopedLock> sl(std::in_place, h->spool_mu);
        if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE)) {
            err = h->kind == K_FTP_FILE ? (DWORD)ERROR_FTP_DROPPED : (DWORD)ERR(17);
        } else {
            uint64_t base = 0;
            if (method == 0 /* FILE_BEGIN */) {
                base = 0;
            } else if (method == 1 /* FILE_CURRENT */) {
                base = h->spool.seek_pos;
            } else {
                if (h->spool.eof) {
                    base = h->spool.len;
                } else if (h->kind == K_FTP_FILE) {
                    if (h->ftp_size_known && h->spool.len <= h->ftp_file_size) {
                        base = h->ftp_file_size;
                    } else {
                        if (spool_drain_locked(h.get(), sl, 0, true, &err)) {
                            base = h->spool.len;
                            drained_eof = h->spool.eof;
                        }
                    }
                } else {
                    long st = tt_http_status(h->req);
                    uint64_t clen = tt_http_content_length(h->req);
                    bool no_body = !tt_ascii_strcasecmp(h->verb.c_str(), "HEAD") || st == 204 || st == 304;
                    if (no_body) {
                        base = 0;
                    } else if (clen != ~0ull && !tt_http_decompressed(h->req) && h->spool.len <= clen) {
                        base = clen;
                    } else {
                        if (spool_drain_locked(h.get(), sl, 0, true, &err)) {
                            base = h->spool.len;
                            drained_eof = h->spool.eof;
                        }
                    }
                }
            }
            if (!err) {
                if (off >= 0) {
                    if (base > (uint64_t)INT64_MAX || (uint64_t)off > (uint64_t)INT64_MAX - base)
                        err = ERROR_NEGATIVE_SEEK;
                    else
                        target = base + (uint64_t)off;
                } else {
                    uint64_t mag = 0ull - (uint64_t)off;
                    if (mag > base)
                        err = ERROR_NEGATIVE_SEEK;
                    else
                        target = base - mag;
                }
                if (!err && !high && target > 0xFFFFFFFFull)
                    err = ERROR_ARITHMETIC_OVERFLOW;
                if (!err)
                    h->spool.seek_pos = target;
            }
        }
    }

    iog.leave();
    if (drained_eof) {
        ftp_close_if_eof(h.get());
        spool_sync_cache_size(h.get());
    }
    if (err) {
        tt_set_last_error(err);
        return INVALID_SET_FILE_POINTER;
    }
    if (high && !tt_poke(high, (LONG)(target >> 32))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_SET_FILE_POINTER;
    }
    tt_set_last_error(0);
    return (DWORD)(target & 0xFFFFFFFFu);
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
    if (!len || !tt_mem_writable(len, sizeof *len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if constexpr (sizeof(C) == 1) {
        size_t chars = s.size(), need = chars + 1;
        if (!buf || *len < need) { *len = (DWORD)need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(buf, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        char *o = (char *)buf;
        if (chars) memcpy(o, s.data(), chars);
        o[chars] = 0;
        *len = (DWORD)chars;
        return TRUE;
    } else {
        std::vector<WCHAR> w = utf8_to_w(s);
        size_t chars = w.size(), need = (chars + 1) * sizeof(WCHAR);
        if (!buf || *len < need) { *len = (DWORD)need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(buf, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        WCHAR *o = (WCHAR *)buf;
        if (chars) memcpy(o, w.data(), chars * sizeof(WCHAR));
        o[chars] = 0;
        *len = (DWORD)(chars * sizeof(WCHAR));
        return TRUE;
    }
}
template <class C> static BOOL query_info(void *r, DWORD level, void *buf, DWORD *len, DWORD *index)
{
    if (!g_inet_inited.load(std::memory_order_acquire)) {
        tt_set_last_error(ERR(172) /* ERROR_INTERNET_NOT_INITIALIZED */);
        return FALSE;
    }
    href h = get(r, K_REQUEST);
    if (!h) return FALSE;
    DWORD qid = level & 0xFFFFu;
    if ((qid == 21 /* HTTP_QUERY_RAW_HEADERS */ || qid == 22 /* HTTP_QUERY_RAW_HEADERS_CRLF */) &&
        (level & 0x68000000u /* FLAG_NUMBER | FLAG_NUMBER64 | FLAG_SYSTEMTIME */)) {
        tt_set_last_error(ERROR_HTTP_INVALID_QUERY_REQUEST);
        return FALSE;
    }
    bool reqh = level & 0x80000000u;
    bool received = h->req && h->received.load(std::memory_order_acquire);   /* not just arrived on the wire */
    if (!reqh && (level & 0xFFFF) == 19 /* HTTP_QUERY_STATUS_CODE */ && !received) {
        if ((len && !tt_mem_writable(len, sizeof *len)) || (index && !tt_mem_writable(index, sizeof *index))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        if (index && *index > 0) { tt_set_last_error(ERROR_HTTP_HEADER_NOT_FOUND); return FALSE; }
        BOOL ok = FALSE;
        if (level & 0x20000000u) {
            if (!buf || !len || *len < 4) { if (len) *len = 4; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
            if (!tt_mem_writable(buf, 4)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            *(DWORD *)buf = 0; *len = 4; ok = TRUE;
        } else if (level & 0x08000000u) {
            if (!buf || !len || *len < 8) { if (len) *len = 8; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
            if (!tt_mem_writable(buf, 8)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            uint64_t z = 0; memcpy(buf, &z, 8); *len = 8; ok = TRUE;
        } else {
            ok = put_string<C>("0", buf, len);
        }
        if (ok) tt_set_last_error(0);
        return ok;
    }
    if (!reqh && !received && (!h->req || !tt_http_is_started(h->req)) &&
        ((level & 0xFFFF) == 21 /* HTTP_QUERY_RAW_HEADERS */ || (level & 0xFFFF) == 22 /* HTTP_QUERY_RAW_HEADERS_CRLF */) &&
        !(level & 0x68000000u)) {
        if ((len && !tt_mem_writable(len, sizeof *len)) || (index && !tt_mem_writable(index, sizeof *index))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        BOOL ok = put_string<C>((level & 0xFFFF) == 22 ? "\r\n\r\n" : "", buf, len);
        if (ok) tt_set_last_error(0);
        return ok;
    }
    if (!reqh && !received) {
        tt_set_last_error(h->send_ex_failed.load(std::memory_order_acquire) ? ERROR_HTTP_HEADER_NOT_FOUND : ERROR_INTERNET_INCORRECT_HANDLE_STATE);
        return FALSE;
    }
    if ((len && !tt_mem_writable(len, sizeof *len)) || (index && !tt_mem_writable(index, sizeof *index))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    std::string custom;
    if (qid == 0xFFFFu && buf) {
        bool ok_s = sizeof(C) == 1 ? safe_raw_a((const char *)buf, custom)
                                   : safe_u8((const WCHAR *)buf, custom);
        if (!ok_s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    bool decomp = !reqh && tt_http_decompressed(h->req);
    if (decomp && (qid == 5 /* HTTP_QUERY_CONTENT_LENGTH */ || qid == 29 /* HTTP_QUERY_CONTENT_ENCODING */ ||
                   (qid == 0xFFFFu && (!tt_ascii_strcasecmp(custom.c_str(), "Content-Length") ||
                                       !tt_ascii_strcasecmp(custom.c_str(), "Content-Encoding"))))) {
        tt_set_last_error(ERROR_HTTP_HEADER_NOT_FOUND);
        return FALSE;
    }
    tt_http_req tmp;
    tt_http_req *q = h->req;
    if (reqh) {
        tmp.method = h->verb; tmp.url = h->url;
        bool oom = false;
        {
            tt::ScopedLock lk(h->mu);
            if (!tt::try_vec_grow(tmp.headers, h->headers.size())) {
                oom = true;
            } else {
                for (const auto &kv : h->headers) {
                    std::string k, val;
                    if (!tt::try_str_reserve(k, kv.first.size()) || !tt::try_str_reserve(val, kv.second.size())) {
                        oom = true;
                        break;
                    }
                    k.assign(kv.first);
                    val.assign(kv.second);
                    tmp.headers.emplace_back(std::move(k), std::move(val));
                }
            }
        }
        if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        q = &tmp;
    }
    DWORD idx = index ? *index : 0;
    std::string v;
    int rc = tt_http_query(q, level, custom.c_str(), &idx, v);
    if (rc) { tt_set_last_error(rc == 2 ? ERROR_HTTP_INVALID_QUERY_REQUEST : ERROR_HTTP_HEADER_NOT_FOUND); return FALSE; }
    if (decomp && (qid == 21 /* HTTP_QUERY_RAW_HEADERS */ || qid == 22 /* HTTP_QUERY_RAW_HEADERS_CRLF */)) {
        bool nul_sep = (qid == 21);
        std::string out;
        out.reserve(v.size());
        size_t a = 0;
        bool first = true;
        while (a < v.size()) {
            size_t e = nul_sep ? v.find('\0', a) : v.find("\r\n", a);
            if (e == std::string::npos) e = v.size();
            if (e > a) {
                size_t col = v.find(':', a);
                bool strip = !first && col != std::string::npos && col < e &&
                             ((col - a == 14 && !tt_ascii_strncasecmp(v.data() + a, "Content-Length", 14)) ||
                              (col - a == 16 && !tt_ascii_strncasecmp(v.data() + a, "Content-Encoding", 16)));
                if (!strip) {
                    out.append(v, a, e - a);
                    out += nul_sep ? std::string_view("\0", 1) : std::string_view("\r\n", 2);
                }
                first = false;
            }
            a = e + (nul_sep ? 1 : 2);
        }
        if (!nul_sep) out += "\r\n";
        v.swap(out);
    }
    BOOL ok;
    if (level & 0x20000000u) {   /* FLAG_NUMBER */
        if (!buf || !len || *len < 4) { if (len) *len = 4; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(buf, 4)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        DWORD nv;
        { tt::KeepErrno ke; nv = (DWORD)strtoul(v.c_str(), nullptr, 10); }
        *(DWORD *)buf = nv; *len = 4; ok = TRUE;
    } else if (level & 0x08000000u) {   /* FLAG_NUMBER64 */
        if (!buf || !len || *len < 8) { if (len) *len = 8; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(buf, 8)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        uint64_t n;
        { tt::KeepErrno ke; n = strtoull(v.c_str(), nullptr, 10); }
        memcpy(buf, &n, 8); *len = 8; ok = TRUE;
    } else if (level & 0x40000000u) {   /* FLAG_SYSTEMTIME */
        if (!buf || !len || *len < sizeof(tt_systemtime)) { if (len) *len = sizeof(tt_systemtime); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(buf, sizeof(tt_systemtime))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt_systemtime st{};
        if (!tt_http_parse_date(v.c_str(), &st)) { tt_set_last_error(ERROR_HTTP_INVALID_QUERY_REQUEST); return FALSE; }
        memcpy(buf, &st, sizeof st);
        *len = sizeof(tt_systemtime); ok = TRUE;
    } else ok = put_string<C>(v, buf, len);
    if (ok) { if (index) *index = idx; tt_set_last_error(0); }
    return ok;
}
static WINAPI BOOL tt_HttpQueryInfoW(HANDLE r, DWORD level, void *buf, DWORD *len, DWORD *index)
{
    if (!len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return query_info<WCHAR>(r, level, buf, len, index);
}
static WINAPI BOOL tt_HttpQueryInfoA(HANDLE r, DWORD level, void *buf, DWORD *len, DWORD *index) { return query_info<char>(r, level, buf, len, index); }

/* ---- options ---- */
struct PerConnOption_ {
    DWORD dwOption;
    union {
        DWORD dwValue;
        void *pszValue;
        PerConnFileTime_ ftValue;
    } Value;
};
struct PerConnOptionList_ {
    DWORD dwSize;
    void *pszConnection;
    DWORD dwOptionCount;
    DWORD dwOptionError;
    PerConnOption_ *pOptions;
};
#if TT_64
static_assert(sizeof(PerConnOption_) == 16 && offsetof(PerConnOption_, Value) == 8);
static_assert(sizeof(PerConnOptionList_) == 32 && offsetof(PerConnOptionList_, pOptions) == 24);
#else
static_assert(sizeof(PerConnOption_) == 12 && offsetof(PerConnOption_, Value) == 4);
static_assert(sizeof(PerConnOptionList_) == 20 && offsetof(PerConnOptionList_, pOptions) == 16);
#endif

template <class C> static void *alloc_per_conn_str(const std::string &s)
{
    if (s.empty()) return nullptr;
    if constexpr (sizeof(C) == 1) {
        std::string a = ua8(s);
        char *p = (char *)tt_heap_alloc(a.size() + 1, false);
        if (!p) return nullptr;
        memcpy(p, a.data(), a.size());
        p[a.size()] = 0;
        return p;
    } else {
        std::vector<WCHAR> w = utf8_to_w(s);
        WCHAR *p = (WCHAR *)tt_heap_alloc((w.size() + 1) * sizeof(WCHAR), false);
        if (!p) return nullptr;
        if (!w.empty()) memcpy(p, w.data(), w.size() * sizeof(WCHAR));
        p[w.size()] = 0;
        return p;
    }
}

static bool valid_per_conn_option(DWORD opt)
{
    return opt >= 1 && opt <= 10;
}

/* the connection that a list is for; "": the network without a name */
template <class C> static std::string per_conn_name(const PerConnOptionList_ &list)
{
    std::string n;
    if constexpr (sizeof(C) == 1) (void)safe_a8((const char *)list.pszConnection, n);
    else (void)safe_u8((const WCHAR *)list.pszConnection, n);
    return n;
}

static bool is_per_conn_str_opt(DWORD opt) { return opt == 2 || opt == 3 || opt == 4 || opt == 6 || opt == 9; }

template <class C> static BOOL query_per_conn_option(inet *s, void *buf, DWORD *len)
{
    if (!buf) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (*len < sizeof(PerConnOptionList_)) {
        tt_set_last_error(ERROR_INTERNET_BAD_OPTION_LENGTH);
        return FALSE;
    }
    if (!tt_mem_writable(buf, sizeof(PerConnOptionList_))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    PerConnOptionList_ list = {};
    if (!tt_peek_copy(&list, buf, sizeof list)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!list.dwOptionCount && (!list.dwSize || list.dwSize == sizeof(PerConnOptionList_))) {
        if (list.dwOptionError) { list.dwOptionError = 0; (void)tt_poke_copy(buf, &list, sizeof list); }
        *len = (DWORD)sizeof(PerConnOptionList_);
        tt_set_last_error(0);
        return TRUE;
    }
    if (list.dwSize != sizeof(PerConnOptionList_) || (list.dwOptionCount && !list.pOptions)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t arr_bytes = 0;
    if (!tt::checked_mul((size_t)list.dwOptionCount, sizeof(PerConnOption_), &arr_bytes) ||
        (arr_bytes && !tt_mem_writable(list.pOptions, arr_bytes))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Validate all option codes before allocating any output strings (no leak on partial failure). */
    tt::guest_array<PerConnOption_, 16> opts(list.dwOptionCount);
    if (!opts.p) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (list.dwOptionCount && !opts.read(list.pOptions, list.dwOptionCount)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    for (DWORD i = 0; i < list.dwOptionCount; i++) {
        if (!valid_per_conn_option(opts.p[i].dwOption)) {
            list.dwOptionError = i;
            (void)tt_poke_copy(buf, &list, sizeof list);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    DWORD flags = 1, autodisc = 0, reload = 0;
    std::string proxy, bypass, auto_url, sec_url, detect_url;
    PerConnFileTime_ detect_ft = { 0, 0 };
    std::string name = per_conn_name<C>(list);
    PerConn_ g;
    bool named = false;
    {
        tt::ScopedLock lk(g_per_conn.mu);
        named = !name.empty() && g_per_conn.named && g_per_conn.named->count(name);
        if (named) g = (*g_per_conn.named)[name];
        else if (!s) g = g_per_conn;
    }
    if (s && !named) {
        tt::ScopedLock lk(s->mu);
        flags = s->per_conn_flags; autodisc = s->autodiscovery_flags; reload = s->autoconfig_reload_mins;
        proxy = s->proxy; bypass = s->bypass; auto_url = s->autoconfig_url;
        sec_url = s->autoconfig_secondary_url; detect_url = s->autoconfig_last_detect_url;
        detect_ft = { s->autoconfig_last_detect_time.lo, s->autoconfig_last_detect_time.hi };
    } else {
        flags = g.flags; autodisc = g.autodiscovery_flags; reload = g.reload_mins;
        proxy = g.proxy; bypass = g.bypass; auto_url = g.autoconfig_url;
        sec_url = g.secondary_url; detect_url = g.last_detect_url;
        detect_ft = g.last_detect_time;
    }
    auto free_allocs = [&](DWORD count) {
        for (DWORD j = 0; j < count; j++)
            if (is_per_conn_str_opt(opts.p[j].dwOption) && opts.p[j].Value.pszValue)
                tt_heap_free(opts.p[j].Value.pszValue);
    };
    auto put_str = [&](PerConnOption_ &o, const std::string &src) -> bool {
        void *p = alloc_per_conn_str<C>(src);
        if (!src.empty() && !p) return false;
        o.Value.pszValue = p;
        return true;
    };
    for (DWORD i = 0; i < list.dwOptionCount; i++) {
        PerConnOption_ &o = opts.p[i];
        bool ok = true;
        switch (o.dwOption) {
        case 1: /* INTERNET_PER_CONN_FLAGS */
        case 10: /* INTERNET_PER_CONN_FLAGS_UI */
            o.Value.dwValue = flags; break;
        case 2: /* INTERNET_PER_CONN_PROXY_SERVER */
            ok = put_str(o, proxy); break;
        case 3: /* INTERNET_PER_CONN_PROXY_BYPASS */
            ok = put_str(o, bypass); break;
        case 4: /* INTERNET_PER_CONN_AUTOCONFIG_URL */
            ok = put_str(o, auto_url); break;
        case 5: /* INTERNET_PER_CONN_AUTODISCOVERY_FLAGS */
            o.Value.dwValue = autodisc; break;
        case 6: /* INTERNET_PER_CONN_AUTOCONFIG_SECONDARY_URL */
            ok = put_str(o, sec_url); break;
        case 7: /* INTERNET_PER_CONN_AUTOCONFIG_RELOAD_DELAY_MINS */
            o.Value.dwValue = reload; break;
        case 8: /* INTERNET_PER_CONN_AUTOCONFIG_LAST_DETECT_TIME */
            o.Value.ftValue = detect_ft; break;
        case 9: /* INTERNET_PER_CONN_AUTOCONFIG_LAST_DETECT_URL */
            ok = put_str(o, detect_url); break;
        default:
            ok = false; break;
        }
        if (!ok) {
            free_allocs(i);
            list.dwOptionError = i;
            (void)tt_poke_copy(buf, &list, sizeof list);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }
    if (list.dwOptionCount && !opts.write(list.pOptions, list.dwOptionCount)) {
        free_allocs(list.dwOptionCount);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    list.dwOptionError = 0;
    if (!tt_poke_copy(buf, &list, sizeof list)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *len = (DWORD)sizeof(PerConnOptionList_);
    tt_set_last_error(0);
    return TRUE;
}

template <class C> static BOOL set_per_conn_option(inet *s, void *buf, DWORD len)
{
    if (!buf || len < sizeof(PerConnOptionList_) || !tt_mem_writable(buf, sizeof(PerConnOptionList_))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    PerConnOptionList_ list = {};
    if (!tt_peek_copy(&list, buf, sizeof list)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (list.dwSize != sizeof(PerConnOptionList_) || (list.dwOptionCount && !list.pOptions)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t arr_bytes = 0;
    if (!tt::checked_mul((size_t)list.dwOptionCount, sizeof(PerConnOption_), &arr_bytes) ||
        (arr_bytes && !tt_mem_readable(list.pOptions, arr_bytes))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Probe/decode all strings and validate all options BEFORE acquiring any mutex or mutating state. */
    tt::guest_array<PerConnOption_, 16> raw_opts(list.dwOptionCount);
    std::unique_ptr<std::string[]> strs(list.dwOptionCount ? new (std::nothrow) std::string[list.dwOptionCount] : nullptr);
    if (!raw_opts.p || (list.dwOptionCount && !strs)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (list.dwOptionCount && !raw_opts.read(list.pOptions, list.dwOptionCount)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    for (DWORD i = 0; i < list.dwOptionCount; i++) {
        DWORD opt = raw_opts.p[i].dwOption;
        if (!valid_per_conn_option(opt)) {
            list.dwOptionError = i;
            (void)tt_poke_copy(buf, &list, sizeof list);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (is_per_conn_str_opt(opt)) {
            const void *p = raw_opts.p[i].Value.pszValue;
            bool ok = (sizeof(C) == 1)
                ? safe_a8((const char *)p, strs[i])
                : safe_u8((const WCHAR *)p, strs[i]);
            if (!ok) {
                list.dwOptionError = i;
                (void)tt_poke_copy(buf, &list, sizeof list);
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
        }
    }
    std::string name = per_conn_name<C>(list);
    if (name.empty() && s && s->kind != K_SESSION) {   /* documented for a handle of InternetOpen */
        TT_TRACE("InternetSetOption(%p, PER_CONNECTION_OPTION): not a session, no effect\n", s->self);
        list.dwOptionError = 0;
        (void)tt_poke_copy(buf, &list, sizeof list);
        return TRUE;
    }
    if (!name.empty()) s = nullptr;
    {
        tt::ScopedLock lk(s ? s->mu : g_per_conn.mu);
        if (!name.empty() && !g_per_conn.named) {
            g_per_conn.named = new (std::nothrow) std::map<std::string, PerConn_>;
            if (!g_per_conn.named) {
                lk.unlock();
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
        }
        if (!name.empty() && g_per_conn.named->find(name) == g_per_conn.named->end() &&
            !map_insert_oom_ok(*g_per_conn.named, name.size() + 32u)) {
            lk.unlock();
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        PerConn_ &g = name.empty() ? g_per_conn : (*g_per_conn.named)[name];
        bool has_flags = false;
        DWORD req_flags = 0;
        for (DWORD i = 0; i < list.dwOptionCount; i++) {
            const PerConnOption_ &o = raw_opts.p[i];
            switch (o.dwOption) {
            case 1: case 10:
                if (s) {
                    has_flags = true;
                    req_flags = o.Value.dwValue;
                } else {
                    g.flags = o.Value.dwValue;
                    if (name.empty()) __atomic_store_n(&g_per_conn.set, true, __ATOMIC_RELEASE);
                }
                break;
            case 2:
                if (s) s->proxy = std::move(strs[i]); else g.proxy = std::move(strs[i]);
                break;
            case 3:
                if (s) s->bypass = std::move(strs[i]); else g.bypass = std::move(strs[i]);
                break;
            case 4:
                if (s) s->autoconfig_url = std::move(strs[i]); else g.autoconfig_url = std::move(strs[i]);
                break;
            case 5:
                if (s) s->autodiscovery_flags = o.Value.dwValue; else g.autodiscovery_flags = o.Value.dwValue;
                break;
            case 6:
                if (s) s->autoconfig_secondary_url = std::move(strs[i]); else g.secondary_url = std::move(strs[i]);
                break;
            case 7:
                if (s) s->autoconfig_reload_mins = o.Value.dwValue; else g.reload_mins = o.Value.dwValue;
                break;
            case 8:
                if (s) s->autoconfig_last_detect_time = { o.Value.ftValue.dwLowDateTime, o.Value.ftValue.dwHighDateTime };
                else g.last_detect_time = o.Value.ftValue;
                break;
            case 9:
                if (s) s->autoconfig_last_detect_url = std::move(strs[i]); else g.last_detect_url = std::move(strs[i]);
                break;
            default:
                break;
            }
        }
        if (s && has_flags) {
            if (req_flags == 1u /* PROXY_TYPE_DIRECT */) {
                s->proxy.clear();
                s->per_conn_flags = 1u;
            } else if ((req_flags & 3u) == 3u && s->proxy.empty()) {
                s->per_conn_flags = req_flags & ~2u;
            } else {
                s->per_conn_flags = req_flags;
            }
        }
        if (s && (s->per_conn_flags & 2u) && !s->proxy.empty()) s->access = 3 /* PROXY */;
        else if (has_flags) s->access = s->per_conn_flags == 1u ? 1 /* DIRECT */ : ACCESS_AS_OPENED;
    }
    list.dwOptionError = 0;
    if (!tt_poke_copy(buf, &list, sizeof list)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

template <class C> struct INTERNET_PROXY_INFO_ { DWORD access; const C *proxy, *bypass; };
/* INTERNET_OPTION_PROXY for a session or (NULL) the process; false: not usable, nothing changed */
template <class C> static bool set_proxy_info(inet *s, const void *buf, DWORD len)
{
    INTERNET_PROXY_INFO_<C> pi;
    std::string px, bp;
    if (!buf || len < sizeof pi || !tt_mem_readable(buf, sizeof pi)) return false;
    memcpy(&pi, buf, sizeof pi);
    if (pi.access == 3 /* PROXY */) {
        if (sizeof(C) == 1 ? !safe_a8((const char *)pi.proxy, px) || !safe_a8((const char *)pi.bypass, bp)
                           : !safe_u8((const WCHAR *)pi.proxy, px) || !safe_u8((const WCHAR *)pi.bypass, bp)) return false;
        if (px.empty()) return false;
    } else if (pi.access != 0 && pi.access != 1 && pi.access != 4) return false;
    DWORD flags = pi.access == 3 ? 2u /* PROXY_TYPE_PROXY */ : 1u /* PROXY_TYPE_DIRECT */;
    tt::ScopedLock l(s ? s->mu : g_per_conn.mu);
    if (s) { s->access = pi.access; s->proxy.swap(px); s->bypass.swap(bp); s->per_conn_flags = flags; }
    else {
        g_per_conn.proxy.swap(px); g_per_conn.bypass.swap(bp); g_per_conn.flags = flags;
        __atomic_store_n(&g_per_conn.set, pi.access == 1 || pi.access == 3, __ATOMIC_RELEASE);   /* PRECONFIG: the host's settings again */
    }
    return true;
}

/* INTERNET_OPTION_PROXY: INTERNET_PROXY_INFO with its strings right after it in the caller's buffer */
template <class C> static BOOL query_proxy_info(inet *s, void *buf, DWORD *len)
{
    using ProxyInfo = INTERNET_PROXY_INFO_<C>;
    DWORD cur_len = 0;
    if (!len || !tt_peek_copy(&cur_len, len, sizeof cur_len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto set_len = [&](DWORD v) -> bool { return tt_poke_copy(len, &v, sizeof v); };
    std::string px, bp;
    {
        tt::ScopedLock lk(s ? s->mu : g_per_conn.mu);
        const std::string *src_px = s ? &s->proxy : ((g_per_conn.flags & 2 /* PROXY_TYPE_PROXY */) ? &g_per_conn.proxy : nullptr);
        const std::string *src_bp = s ? &s->bypass : ((g_per_conn.flags & 2 /* PROXY_TYPE_PROXY */) ? &g_per_conn.bypass : nullptr);
        if (src_px && !src_px->empty()) {
            if (!tt::try_str_reset_resize(px, src_px->size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            memcpy(px.data(), src_px->data(), src_px->size());
        }
        if (src_bp && !src_bp->empty()) {
            if (!tt::try_str_reset_resize(bp, src_bp->size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            memcpy(bp.data(), src_bp->data(), src_bp->size());
        }
    }
    std::vector<C> pw, bw;
    auto conv = [](const std::string &u, std::vector<C> &out) -> bool {
        if (u.empty()) return true;
        std::u16string tmpw;
        if (!tt_utf8_to_u16(u, tmpw)) return false;
        if constexpr (sizeof(C) == 1) {
            std::string a;
            if (!tt_u16_to_acp(tmpw, a)) return false;
            if (!tt::try_vec_grow(out, a.size() + 1u)) return false;
            out.assign(a.begin(), a.end());
        } else {
            if (!tt::try_vec_grow(out, tmpw.size() + 1u)) return false;
            out.assign(tmpw.begin(), tmpw.end());
        }
        out.push_back(0);
        return true;
    };
    if (!conv(px, pw) || !conv(bp, bw)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    size_t str_chars = 0, str_bytes = 0, need_sz = 0;
    if (!tt::checked_add(pw.size(), bw.size(), &str_chars) ||
        !tt::checked_mul(str_chars, sizeof(C), &str_bytes) ||
        !tt::checked_add(sizeof(ProxyInfo), str_bytes, &need_sz) ||
        need_sz > UINT32_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    DWORD need = (DWORD)need_sz;
    if (!buf || cur_len < need) {
        if (buf && cur_len && tt_mem_writable(buf, cur_len)) (void)tt_poke_zero(buf, cur_len);
        (void)set_len(need);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(buf, need)) { (void)set_len(0); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    C *str = (C *)((char *)buf + sizeof(ProxyInfo));
    ProxyInfo pi = { pw.empty() ? 1u /* INTERNET_OPEN_TYPE_DIRECT */ : 3u /* INTERNET_OPEN_TYPE_PROXY */, nullptr, nullptr };
    if (!pw.empty()) {
        if (!tt_poke_copy(str, pw.data(), pw.size() * sizeof(C))) { (void)set_len(0); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        pi.proxy = str; str += pw.size();
    }
    if (!bw.empty()) {
        if (!tt_poke_copy(str, bw.data(), bw.size() * sizeof(C))) { (void)set_len(0); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        pi.bypass = str;
    }
    if (!tt_poke_copy(buf, &pi, sizeof pi)) { (void)set_len(0); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!set_len(need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}
enum IqOpt : uint8_t {
    IQ_H_INVAL = 0, IQ_ZERO, IQ_G_DWORD, IQ_G_VER, IQ_G_PROXY, IQ_G_PERCONN, IQ_G_AUTODIAL,
    IQ_G_ONLY_4, IQ_G_ONLY_0, IQ_G_NOSUP, IQ_G_NOIMPL, IQ_G_INVAL,
    IQ_H_DWORD, IQ_H_PTR, IQ_H_UA, IQ_H_OPT61, IQ_H_OPT157, IQ_H_NOSUP, IQ_H_NOIMPL,
    IQ_REQ_0, IQ_REQ_STR, IQ_REQ_4, IQ_REQ_PTR, IQ_REQ_8, IQ_REQ_BIG,
    IQ_REQ_LEN4, IQ_REQ_LENPTR, IQ_REQ_LENBIG
};
struct IqOptTab { uint8_t v[161]; };
static constexpr IqOptTab k_iq_opt = [] {
    IqOptTab t{};
    t.v[0] = IQ_ZERO;
    for (int o : { 2, 3, 4, 5, 6, 7, 8, 24, 50, 51, 52, 63, 64, 82 }) t.v[o] = IQ_G_DWORD;
    for (int o : { 40, 59 }) t.v[o] = IQ_G_VER;
    t.v[38] = IQ_G_PROXY;
    t.v[75] = IQ_G_PERCONN;
    t.v[83] = IQ_G_AUTODIAL;
    for (int o : { 73, 103 }) t.v[o] = IQ_G_ONLY_4;
    t.v[74] = IQ_G_ONLY_0;
    t.v[70] = IQ_G_NOSUP;
    for (int o : { 15, 78 }) t.v[o] = IQ_G_NOIMPL;
    for (int o : { 37, 39, 42, 49, 60, 76, 79, 80, 81, 91, 92, 93, 95, 106, 107,
                   113, 114, 121, 123, 125, 133, 135, 138, 141, 142, 154, 158, 160 }) t.v[o] = IQ_G_INVAL;
    for (int o : { 9, 65, 68, 100, 101, 102, 155 }) t.v[o] = IQ_H_DWORD;
    for (int o : { 1, 10, 21, 45 }) t.v[o] = IQ_H_PTR;
    t.v[41] = IQ_H_UA;
    t.v[61] = IQ_H_OPT61;
    t.v[157] = IQ_H_OPT157;
    for (int o : { 54, 55, 56, 57 }) t.v[o] = IQ_H_NOSUP;
    for (int o : { 16, 26, 30 }) t.v[o] = IQ_H_NOIMPL;
    for (int o : { 12, 13, 22, 31, 32, 35, 36, 58, 66, 67, 69, 71, 86, 97, 98, 139, 143, 144 }) t.v[o] = IQ_REQ_0;
    for (int o : { 28, 29, 33, 34, 43, 44, 53 }) t.v[o] = IQ_REQ_STR;
    t.v[23] = IQ_REQ_4;
    for (int o : { 27, 105 }) t.v[o] = IQ_REQ_PTR;
    t.v[147] = IQ_REQ_8;
    t.v[109] = IQ_REQ_BIG;
    for (int o : { 94, 110, 117, 129, 149, 151 }) t.v[o] = IQ_REQ_LEN4;
    t.v[153] = IQ_REQ_LENPTR;
    for (int o : { 120, 156 }) t.v[o] = IQ_REQ_LENBIG;
    return t;
}();

struct INET_CERT_INFO_ {
    cr::FT ftExpiry, ftStart;
    char *lpszSubjectInfo, *lpszIssuerInfo, *lpszProtocolName, *lpszSignatureAlgName, *lpszEncryptionAlgName;
    DWORD dwKeySize;
};
static_assert(sizeof(INET_CERT_INFO_) == (TT_64 ? 64 : 40), "INTERNET_CERTIFICATE_INFO ABI");

static char *local_astr(const std::string &s)   /* LocalAlloc'd, NUL-terminated */
{
    char *p = (char *)tt_local_alloc(s.size() + 1, false);
    if (p) { if (!s.empty()) memcpy(p, s.data(), s.size()); p[s.size()] = 0; }
    return p;
}

static const void *build_cert_chain(const std::vector<std::string> &certs, const cr::CERT_CONTEXT **leaf_out = nullptr)
{
    if (certs.empty()) return nullptr;
    using get_chain_t = BOOL (WINAPI *)(void *, const cr::CERT_CONTEXT *, const void *, void *, const void *, DWORD, void *, const void **);
    const get_chain_t get_chain = (get_chain_t)TT_CACHED_BUILTIN("crypt32", "CertGetCertificateChain");
    const cr::CERT_CONTEXT *leaf = cr::cert_create((const BYTE *)certs[0].data(), certs[0].size());
    void *others = leaf ? cr::store_new_memory() : nullptr;
    const void *chain = nullptr;
    if (others && get_chain) {
        for (size_t i = 1; i < certs.size(); i++) cr::store_add_der(others, (const BYTE *)certs[i].data(), certs[i].size());
        struct { DWORD cbSize; struct { DWORD dwType; struct { DWORD c; char **rg; } usage; } match; } para{};
        para.cbSize = sizeof para;
        if (!get_chain(nullptr, leaf, nullptr, others, &para, 0, nullptr, &chain)) chain = nullptr;
    }
    if (others) cr::store_close(others);
    if (leaf_out) *leaf_out = leaf;
    else if (leaf) cr::cert_free(leaf);
    return chain;
}

namespace {
bool compute_cert_sec_flags(const std::vector<std::string> &certs, const std::string &host, DWORD &out_flags)
{
    out_flags = 0;
    using free_chain_t = void (WINAPI *)(const void *);
    const free_chain_t free_chain = (free_chain_t)TT_CACHED_BUILTIN("crypt32", "CertFreeCertificateChain");
    if (!free_chain || certs.empty()) return false;
    const cr::CERT_CONTEXT *leaf = nullptr;
    const void *chain = build_cert_chain(certs, &leaf);
    bool cn_bad = leaf && !cr::ssl_name_matches(leaf, host);
    if (leaf) cr::cert_free(leaf);
    if (!chain) return false;
    DWORD err = 0;   /* CERT_CHAIN_CONTEXT.TrustStatus.dwErrorStatus */
    memcpy(&err, (const BYTE *)chain + 4, sizeof err);
    free_chain(chain);
    out_flags = (err & 0x1 /* NOT_TIME_VALID */ ? 0x04000000u /* _CERT_INVALID_DATE */ : 0) |
                (err & 0x10020 /* UNTRUSTED_ROOT, PARTIAL_CHAIN */ ? 0x01000000u /* _CERT_INVALID_CA */ : 0) |
                (err & 0x4 /* REVOKED */ ? 0x00800000u /* _CERT_REV_FAILED */ : 0) |
                (cn_bad ? 0x02000000u /* _CERT_INVALID_CN */ : 0);
    return true;
}
} // namespace

static BOOL query_tls_opt(inet *h, DWORD opt, void *buf, DWORD *len)
{
    tt_http_tls t;
    bool tls = h->req && tt_http_is_started(h->req) && tt_http_tls_peer(h->req, t) && !t.certs.empty();
    if (!tls) {
        *len = (opt == 105) ? (DWORD)sizeof(void *) : 0u;
        tt_set_last_error(ERROR_INTERNET_INVALID_OPTION);
        return FALSE;
    }
    if (opt == 36 /* INTERNET_OPTION_SECURITY_KEY_BITNESS */) {
        if (!buf || *len < 4) { *len = 4; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(buf, 4)) { *len = 0; tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        DWORD bits = t.bits;
        memcpy(buf, &bits, 4); *len = 4; tt_set_last_error(0); return TRUE;
    }
    if (opt == 105 /* INTERNET_OPTION_SERVER_CERT_CHAIN_CONTEXT */) {
        const DWORD need = (DWORD)sizeof(void *);
        if (!buf || *len < need) { *len = need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(buf, need)) { *len = 0; tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        const void *chain = build_cert_chain(t.certs);
        if (!chain) { *len = 0; tt_set_last_error(ERROR_INTERNET_INTERNAL_ERROR); return FALSE; }
        memcpy(buf, &chain, need); *len = need; tt_set_last_error(0); return TRUE;
    }
    const cr::CERT_CONTEXT *leaf = cr::cert_create((const BYTE *)t.certs[0].data(), t.certs[0].size());
    if (!leaf) { *len = 0; tt_set_last_error(ERROR_INTERNET_INTERNAL_ERROR); return FALSE; }
    std::vector<WCHAR> subw = cr::name_to_str(leaf->pCertInfo->Subject, 1 | 0x08000000 /* SIMPLE_NAME_STR | CRLF */);
    std::vector<WCHAR> issw = cr::name_to_str(leaf->pCertInfo->Issuer, 1 | 0x08000000);
    std::string suba = ua8(u8(subw.data(), (int)subw.size()));
    std::string issa = ua8(u8(issw.data(), (int)issw.size()));
    cr::FT ft_exp = leaf->pCertInfo->NotAfter, ft_start = leaf->pCertInfo->NotBefore;
    cr::cert_free(leaf);
    if (opt == 32 /* INTERNET_OPTION_SECURITY_CERTIFICATE_STRUCT */) {
        const DWORD need = (DWORD)sizeof(INET_CERT_INFO_);
        if (!buf || *len < need) { *len = need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(buf, need)) { *len = 0; tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        INET_CERT_INFO_ ci{};
        ci.ftExpiry = ft_exp; ci.ftStart = ft_start;
        ci.lpszSubjectInfo = local_astr(suba);
        ci.lpszIssuerInfo = local_astr(issa);
        ci.dwKeySize = t.bits;
        if (!ci.lpszSubjectInfo || !ci.lpszIssuerInfo) {
            tt_LocalFree(ci.lpszSubjectInfo);
            tt_LocalFree(ci.lpszIssuerInfo);
            *len = 0; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
        }
        memcpy(buf, &ci, need); *len = need; tt_set_last_error(0); return TRUE;
    }
    /* opt == 35: INTERNET_OPTION_SECURITY_CERTIFICATE (always narrow ANSI on Win11, even for W) */
    auto fmt_ft = [](const cr::FT &ft, char d[32], char tm[32]) {
        d[0] = tm[0] = 0;
        using ft2st_t = BOOL (WINAPI *)(const cr::FT *, tt_systemtime *);
        using fmt_t = int (WINAPI *)(DWORD, DWORD, const tt_systemtime *, const char *, char *, int);
        const ft2st_t p_ft2st = (ft2st_t)TT_CACHED_BUILTIN("kernel32", "FileTimeToSystemTime");
        const fmt_t p_date = (fmt_t)TT_CACHED_BUILTIN("kernel32", "GetDateFormatA");
        const fmt_t p_time = (fmt_t)TT_CACHED_BUILTIN("kernel32", "GetTimeFormatA");
        tt_systemtime st{};
        if (p_ft2st && p_ft2st(&ft, &st)) {
            if (!p_date || !p_date(0x0400 /* LOCALE_USER_DEFAULT */, 0, &st, nullptr, d, 32))
                snprintf(d, 32, "%u/%u/%u", st.wMonth, st.wDay, st.wYear);
            if (!p_time || !p_time(0x0400 /* LOCALE_USER_DEFAULT */, 0, &st, nullptr, tm, 32))
                snprintf(tm, 32, "%02u:%02u:%02u", st.wHour, st.wMinute, st.wSecond);
        }
    };
    char sd[32], st_s[32], ed[32], et_s[32];
    fmt_ft(ft_start, sd, st_s);
    fmt_ft(ft_exp, ed, et_s);
    char tail[256];
    snprintf(tail, sizeof tail,
             "Effective Date:\t%s %s\r\n"
             "Expiration Date:\t%s %s\r\n"
             "Security Protocol:\t(null)\r\n"
             "Signature Type:\t(null)\r\n"
             "Encryption Type:\t(null)\r\n"
             "Privacy Strength:\t%s (%u bits)",
             sd, st_s, ed, et_s, t.bits >= 128 ? "High" : "Low", t.bits);
    std::string text = "Subject:\r\n" + suba + "\r\nIssuer:\r\n" + issa + "\r\n" + tail;
    BOOL r = put_string<char>(text, buf, len);
    if (r) tt_set_last_error(0);
    return r;
}

template <class C> static BOOL query_option(void *hh, DWORD opt, void *buf, DWORD *len)
{
    if (!len || !tt_mem_writable(len, sizeof *len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto fail0 = [&](DWORD err) -> BOOL { *len = 0; tt_set_last_error(err); return FALSE; };
    auto put_bytes = [&](const void *src, DWORD n) -> BOOL {
        if (!buf || *len < n) { *len = n; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(buf, n)) { *len = 0; tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        memcpy(buf, src, n); *len = n; tt_set_last_error(0); return TRUE;
    };
    auto dword = [&](DWORD v) -> BOOL { return put_bytes(&v, 4); };
    auto ptrval = [&](uintptr_t v) -> BOOL { return put_bytes(&v, (DWORD)sizeof(void *)); };

    if (opt > 160) {
        if (hh) { href h = get(hh); if (!h) return FALSE; }
        return fail0(hh ? ERROR_INVALID_PARAMETER : ERROR_INTERNET_INVALID_OPTION);
    }
    uint8_t cls = k_iq_opt.v[opt];
    href h;
    if (hh) {
        h = get(hh);
        if (!h) return FALSE;
    }
    switch (cls) {
    case IQ_ZERO: return fail0(h ? ERROR_INVALID_PARAMETER : ERROR_INTERNET_INVALID_OPTION);
    case IQ_G_DWORD: {
        int ti = tmo_index(opt);
        if (ti >= 0) {
            if (h) return dword((DWORD)*tmo_slot(h.get(), ti));
            long v;
            { tt::ScopedLock lk(g_opt_mu); v = g_tmo[ti]; }
            return dword((DWORD)v);
        }
        DWORD v = opt == 3 ? 5u : opt == 4 ? 1000u : opt == 50 ? (host_online() ? 1u : 0x10u) : opt == 63 ? 5000u : 0u;
        return dword(v);
    }
    case IQ_G_VER: { DWORD ver[2] = { 1u, opt == 40 ? 2u : 1u }; return put_bytes(ver, 8); }
    case IQ_G_PROXY:
        if (h && h->kind != K_SESSION) return fail0(ERROR_INTERNET_INCORRECT_HANDLE_TYPE);
        return query_proxy_info<C>(h ? h.get() : nullptr, buf, len);
    case IQ_G_PERCONN: return query_per_conn_option<C>(h ? session_of(h.get()) : nullptr, buf, len);
    case IQ_G_AUTODIAL: { BOOL r = put_string<C>("", buf, len); if (r) tt_set_last_error(0); return r; }
    case IQ_G_ONLY_4:
        if (h) { *len = 4; tt_set_last_error(ERROR_INTERNET_INVALID_OPERATION); return FALSE; }
        if (opt == 73) { DWORD v; { tt::ScopedLock lk(g_opt_mu); v = g_max_conns[0]; } return dword(v); }
        return dword(2);
    case IQ_G_ONLY_0:
        if (h) return fail0(ERROR_INTERNET_INVALID_OPERATION);
        { DWORD v; { tt::ScopedLock lk(g_opt_mu); v = g_max_conns[1]; } return dword(v); }
    case IQ_G_NOSUP: return fail0(50 /* ERROR_NOT_SUPPORTED */);
    case IQ_G_NOIMPL: return fail0(ERROR_CALL_NOT_IMPLEMENTED);
    case IQ_G_INVAL: return fail0(ERROR_INVALID_PARAMETER);
    case IQ_H_UA:
        if (!h) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return FALSE; }
        if (h->kind != K_SESSION) return fail0(ERROR_INTERNET_INCORRECT_HANDLE_TYPE);
        {
            std::string ag;
            bool oom = false;
            {
                tt::ScopedLock lk(h->mu);
                if (!tt::try_str_reserve(ag, h->agent.size())) oom = true;
                else ag.assign(h->agent);
            }
            if (oom) return fail0(ERROR_NOT_ENOUGH_MEMORY);
            BOOL r = put_string<C>(sizeof(C) == 1 ? ua8(ag) : ag, buf, len);
            if (r) tt_set_last_error(0);
            return r;
        }
    case IQ_REQ_STR:
        if (!h || (h->kind != K_REQUEST && !((opt == 33 || opt == 34) && h->kind == K_FTP_FILE) &&
                   !(opt == 34 && h->kind == K_GOPHER_FILE))) {
            tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE);
            return FALSE;
        }
        if (opt == 33 /* INTERNET_OPTION_DATAFILE_NAME */) {
            std::string df;
            if (!ensure_request_datafile(h.get(), &df, nullptr, nullptr, false) || df.empty())
                return fail0(12028 /* ERROR_INTERNET_ITEM_NOT_FOUND */);
            BOOL r = put_string<C>(sizeof(C) == 1 ? ua8(df) : df, buf, len);
            if (r) tt_set_last_error(0);
            return r;
        }
        if (opt == 34) {
            std::string u = h->req && tt_http_is_started(h->req) ? tt_http_effective_url(h->req) : h->url;
            BOOL r = put_string<C>(sizeof(C) == 1 ? ua8(u) : u, buf, len);
            if (r) tt_set_last_error(0);
            return r;
        }
        {
            /* (28, 43: the names set on this request; a password is not handed out, not recorded) */
            std::string v;
            if (opt == 28 || opt == 43) { tt::ScopedLock l(h->mu); v = opt == 28 ? h->user : h->proxy_user; }
            BOOL r = put_string<C>(sizeof(C) == 1 ? ua8(v) : v, buf, len);
            if (r) tt_set_last_error(0);
            return r;
        }
    default:
        break;
    }

    if (!h) return fail0(ERROR_INTERNET_INCORRECT_HANDLE_TYPE);
    switch (cls) {
    case IQ_H_DWORD:
        if (opt == 9) {
            DWORD ht = 13;
            if (h->kind == K_SESSION) ht = 1;
            else if (h->kind == K_CONNECT) ht = (h->service == 1) ? 2 : (h->service == 2) ? 3 : 4;
            else if (h->kind == K_FTP_FIND) ht = 5;
            else if (h->kind == K_FTP_FILE) ht = 7;
            else if (h->kind == K_GOPHER_FIND) ht = 9;
            else if (h->kind == K_GOPHER_FILE) ht = 11;
            return dword(ht);
        }
        if (opt == 65) return dword(h->decoding);
        return dword(opt == 68 || opt == 100 || opt == 101 ? 65001u : 0u);
    case IQ_H_PTR:
        if (opt == 1) { status_cb cb; { tt::ScopedLock lk(h->mu); cb = h->cb; } return ptrval((uintptr_t)cb); }
        if (opt == 21) return ptrval((uintptr_t)(h->parent ? h->parent->self : nullptr));
        if (opt == 45) { DWORD_PTR cv; { tt::ScopedLock lk(h->mu); cv = h->ctx; } return ptrval((uintptr_t)cv); }
        return ptrval(0);
    case IQ_H_OPT61:
        if (!buf || !*len) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        *len = 0; tt_set_last_error(0); return TRUE;
    case IQ_H_OPT157: {
        DWORD old = *len; *len = 4;
        if (!buf || old < 4) { tt_set_last_error(ERROR_INTERNET_BAD_OPTION_LENGTH); return FALSE; }
        DWORD z = 0;
        if (!tt_probe_poke_copy(buf, &z, 4)) return fail0(ERROR_INVALID_PARAMETER);
        tt_set_last_error(0); return TRUE;
    }
    case IQ_H_NOSUP: return fail0(50 /* ERROR_NOT_SUPPORTED */);
    case IQ_H_NOIMPL: return fail0(ERROR_CALL_NOT_IMPLEMENTED);
    case IQ_H_INVAL: return fail0(ERROR_INVALID_PARAMETER);
    case IQ_REQ_0:
        if (h->kind != K_REQUEST) return fail0(ERROR_INTERNET_INCORRECT_HANDLE_TYPE);
        if (opt == 31 || opt == 98) {
            DWORD base = (h->secure && h->received.load(std::memory_order_acquire)) ? (1u | 0x20000000u) : 0u;
            return dword(base | h->sec_flags.load(std::memory_order_acquire));
        }
        if (opt == 32 || opt == 35 || opt == 36) return query_tls_opt(h.get(), opt, buf, len);
        return fail0(ERROR_INTERNET_INVALID_OPTION);
    case IQ_REQ_4:
        if (h->kind != K_REQUEST) { *len = 4; tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return FALSE; }
        return dword((!h->req || !tt_http_raw_size(h->req)) ? 8u /* INTERNET_REQFLAG_NO_HEADERS */ : 0u);
    case IQ_REQ_PTR:
        if (opt == 105 && h->kind == K_REQUEST) return query_tls_opt(h.get(), opt, buf, len);
        *len = (DWORD)sizeof(void *);
        tt_set_last_error(h->kind != K_REQUEST ? ERROR_INTERNET_INCORRECT_HANDLE_TYPE : ERROR_INTERNET_INVALID_OPTION);
        return FALSE;
    case IQ_REQ_8:
        *len = 8;
        tt_set_last_error(h->kind != K_REQUEST ? ERROR_INTERNET_INCORRECT_HANDLE_TYPE : ERROR_INTERNET_INVALID_OPTION);
        return FALSE;
    case IQ_REQ_BIG:
        *len = 32;
        tt_set_last_error(h->kind != K_REQUEST ? ERROR_INTERNET_INCORRECT_HANDLE_TYPE : ERROR_INTERNET_INVALID_OPTION);
        return FALSE;
    case IQ_REQ_LEN4: case IQ_REQ_LENPTR: case IQ_REQ_LENBIG: {
        DWORD need = cls == IQ_REQ_LEN4 ? 4u : cls == IQ_REQ_LENPTR ? (DWORD)sizeof(void *) : 128u;
        DWORD old = *len; *len = need;
        if (!buf || old < need) { tt_set_last_error(ERROR_INTERNET_BAD_OPTION_LENGTH); return FALSE; }
        tt_set_last_error(h->kind != K_REQUEST ? ERROR_INTERNET_INCORRECT_HANDLE_TYPE : ERROR_INTERNET_INVALID_OPTION);
        return FALSE;
    }
    default:
        return fail0(ERROR_INVALID_PARAMETER);
    }
}
static WINAPI BOOL tt_InternetQueryOptionW(HANDLE h, DWORD opt, void *buf, DWORD *len) { return query_option<WCHAR>(h, opt, buf, len); }
static WINAPI BOOL tt_InternetQueryOptionA(HANDLE h, DWORD opt, void *buf, DWORD *len) { return query_option<char>(h, opt, buf, len); }
template <class C> static BOOL set_option(void *hh, DWORD opt, void *buf, DWORD len)
{
    if (!opt) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (opt == 1 /* INTERNET_OPTION_CALLBACK */) {
        if (!hh) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return FALSE; }
        href h = get(hh);
        if (!h) return FALSE;
        tt_set_last_error(12011 /* ERROR_INTERNET_OPTION_NOT_SETTABLE */);
        return FALSE;
    }
    href h = hh ? get(hh) : href{};
    if (hh && !h) return FALSE;
    if (opt >= 256) { tt_set_last_error(ERROR_INTERNET_INVALID_OPTION); return FALSE; }
    if (opt == 75 /* INTERNET_OPTION_PER_CONNECTION_OPTION */)
        return set_per_conn_option<C>(h.get(), buf, len);
    if (opt == 48 /* POLICY */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto dword_arg = [&](DWORD &v) -> bool {
        if (!buf || len != sizeof(DWORD)) { tt_set_last_error(ERROR_INTERNET_BAD_OPTION_LENGTH); return false; }
        if (!tt_mem_readable(buf, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
        memcpy(&v, buf, sizeof v);
        return true;
    };
    DWORD v = 0;
    if (opt == 73 || opt == 74) {   /* MAX_CONNS_PER_(1_0_)SERVER: process-wide only, at least one */
        if (h) { tt_set_last_error(ERROR_INTERNET_INVALID_OPERATION); return FALSE; }
        if (!dword_arg(v)) return FALSE;
        if (!v) { tt_set_last_error(160 /* ERROR_BAD_ARGUMENTS */); return FALSE; }
        { tt::ScopedLock lk(g_opt_mu); g_max_conns[opt - 73] = v; }
        tt_set_last_error(0);
        return TRUE;
    }
    if (opt == 62 /* ERROR_MASK */) {
        if (!h) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return FALSE; }
        if (!dword_arg(v)) return FALSE;
        if (v & ~0xBu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* INSERT_CDROM | COMBINED_SEC_CERT | LOGIN_FAILURE_DISPLAY_ENTITY_BODY */
        h->error_mask = v;
        tt_set_last_error(0);
        return TRUE;
    }
    if (opt == 37 /* REFRESH */ && h && h->kind != K_SESSION) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return FALSE; }
    int ti = tmo_index(opt);
    if (ti >= 0) {
        if (!buf || !len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (len < sizeof(DWORD)) { tt_set_last_error(ERROR_INTERNET_BAD_OPTION_LENGTH); return FALSE; }
        if (!tt_mem_readable(buf, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        memcpy(&v, buf, sizeof v);
        if (h) *tmo_slot(h.get(), ti) = v;
        else { tt::ScopedLock lk(g_opt_mu); g_tmo[ti] = v; }
        tt_set_last_error(0);
        return TRUE;
    }
    if (opt == 38 /* PROXY */) {
        if ((h && h->kind != K_SESSION) || !set_proxy_info<C>(h.get(), buf, len)) TT_TRACE("InternetSetOption(%p, PROXY): not a session or not usable, no effect\n", hh);
        tt_set_last_error(0);
        return TRUE;
    }
    if (opt == 84 /* INTERNET_OPTION_CLIENT_CERT_CONTEXT */ && !h) {
        tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE);
        return FALSE;
    }
    if (!h) {   /* other process-wide settings (proxy refresh, settings changed, ...): accepted; unknown numbers are not */
        if (opt == 39 /* SETTINGS_CHANGED */ || opt == 42 /* END_BROWSER_SESSION */) clear_resolved_hosts();
        if (opt == 42 /* END_BROWSER_SESSION */) tt_http_end_session_cookies(tt_http_share_global());
        tt_set_last_error(0);
        return TRUE;
    }
    if (buf && len >= 4 && tt_mem_readable(buf, sizeof v)) memcpy(&v, buf, sizeof v);
    switch (opt) {
    case 31:
        if (!dword_arg(v)) return FALSE;
        h->sec_flags.fetch_or(v & 0x0001F380u, std::memory_order_acq_rel);
        break;
    case 99:
        if (h->kind != K_REQUEST) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return FALSE; }
        if (!dword_arg(v)) return FALSE;
        if (v & ~0x0001F380u) { tt_set_last_error(12011 /* ERROR_INTERNET_OPTION_NOT_SETTABLE */); return FALSE; }
        h->sec_flags.fetch_or(v, std::memory_order_acq_rel);
        break;
    case 45: if (buf) {
        DWORD_PTR nc = v;
        if (len >= sizeof(DWORD_PTR)) {
            if (!tt_mem_readable(buf, sizeof(DWORD_PTR))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            memcpy(&nc, buf, sizeof nc);
        } else if (len >= sizeof(DWORD) && !tt_mem_readable(buf, sizeof(DWORD))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        { tt::ScopedLock lk(h->mu); h->ctx = nc; }
    } break;
    case 65:
        if (!dword_arg(v)) return FALSE;
        h->decoding = v != 0;
        break;
    case 126: /* INTERNET_OPTION_UPGRADE_TO_WEB_SOCKET */
        if (h->kind != K_REQUEST) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return FALSE; }
        h->ws_upgrade = true;
        break;
    case 28: case 29: case 43: case 44: {   /* USERNAME, PASSWORD, PROXY_USERNAME, PROXY_PASSWORD: for the next send. NUL-terminated as 41 */
        std::string t; tt_wipe_on_exit wipe{ t };   /* (then the old one) */
        if (!safe_secret((const C *)buf, t)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt::ScopedLock l(h->mu);
        (opt == 28 ? h->user : opt == 29 ? h->pass : opt == 43 ? h->proxy_user : h->proxy_pass).swap(t);
    } break;
    case 84: /* INTERNET_OPTION_CLIENT_CERT_CONTEXT */
        if (h->kind != K_REQUEST) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return FALSE; }
        if (!h->req) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_STATE); return FALSE; }
        if (DWORD ce = tt_http_set_client_cert_ctx(h->req, buf, len)) { tt_set_last_error(ce); return FALSE; }
        break;
    default: TT_TRACE("InternetSetOption(%p, %u, %u bytes): no effect\n", hh, opt, len); break;
    case 41: {
        if (h->kind != K_SESSION) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return FALSE; }
        if (!buf || !len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        /* Win11 26100 reads the NUL-terminated string even when len < strlen (wininet:http:3275 passes len=1). */
        std::string ag;
        bool ok = sizeof(C) == 1 ? safe_a8((const char *)buf, ag) : safe_u8((const WCHAR *)buf, ag);
        if (!ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        { tt::ScopedLock lk(h->mu); h->agent = std::move(ag); }
        break;
    }
    }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_InternetSetOptionW(HANDLE h, DWORD opt, void *buf, DWORD len) { return set_option<WCHAR>(h, opt, buf, len); }
static WINAPI BOOL tt_InternetSetOptionA(HANDLE h, DWORD opt, void *buf, DWORD len) { return set_option<char>(h, opt, buf, len); }
static WINAPI BOOL tt_InternetSetOptionExW(HANDLE h, DWORD opt, void *buf, DWORD len, DWORD f)
{
    if (f) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return set_option<WCHAR>(h, opt, buf, len);
}
static WINAPI BOOL tt_InternetSetOptionExA(HANDLE h, DWORD opt, void *buf, DWORD len, DWORD f)
{
    if (f) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return set_option<char>(h, opt, buf, len);
}

static WINAPI TT_NOSP void *set_callback(void *hh, void *cb, bool wide)
{
    if (!hh) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return (void *)(LONG_PTR)-1; }
    if (cb && !tt_code_callable(cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (void *)(LONG_PTR)-1; }
    href h = get(hh);
    if (!h) return (void *)(LONG_PTR)-1;   /* INTERNET_INVALID_STATUS_CALLBACK */
    tt::ScopedLock lk(h->mu);
    void *old = (void *)h->cb;
    h->cb = (status_cb)cb;
    h->cb_wide = wide;
    return old;
}
static WINAPI void *tt_InternetSetStatusCallbackW(HANDLE h, void *cb) { return set_callback(h, cb, true); }
static WINAPI void *tt_InternetSetStatusCallbackA(HANDLE h, void *cb) { return set_callback(h, cb, false); }
static WINAPI void *tt_InternetSetStatusCallback(HANDLE h, void *cb) { return set_callback(h, cb, false); }

static bool inet_close_ws_handle(HANDLE hh);

static WINAPI BOOL tt_InternetCloseHandle(HANDLE hh)
{
    if (hh) g_inet_inited.store(true, std::memory_order_release);   /* run9/sweep131 q1440.httpquery.*.after_InternetCloseHandle */
    if (inet_close_ws_handle(hh)) { tt_set_last_error(0); return TRUE; }
    inet *h = detach(hh);
    if (!h) return FALSE;
    tt::CallRefs refs;
    refs.hold(h, [](void *p) { unref(static_cast<inet *>(p)); });
    /* Recursively close child handles first (Windows WinINet closes request/connect children when a parent closes). */
    DWORD saved_err = tt_get_last_error();
    bool closed_any = false;
    for (;;) {
        void *batch[32];
        size_t bn = 0;
        {
            tt::ScopedRdLock l(hmap_mu);
            if (hmap) {
                for (const auto &kv : *hmap) {
                    if (kv.second && kv.second->self && (kv.second->parent == h ||
                        (kv.second->parent && !kv.second->parent->self && kv.second->parent->parent == h))) {
                        batch[bn++] = kv.second->self;
                        if (bn == std::size(batch)) break;
                    }
                }
            }
        }
        if (!bn) break;
        closed_any = true;
        for (size_t i = 0; i < bn; i++) tt_InternetCloseHandle(batch[i]);
    }
    if (closed_any) tt_set_last_error(saved_err);
    if (h->req) tt_http_cancel(h->req);
    {
        tt::ScopedLock sl(h->spool_mu);
        pthread_cond_broadcast(&h->spool_cv);
    }
    bool has_data = false;
    tt_http_worker *w = nullptr;
    {
        tt::KeepErrno ke;
        tt::ScopedLock lk(h->mu);
        h->io_closing = true;
        if (h->wake_fd >= 0) {
            uint64_t one = 1;
            ssize_t wr;
            do { wr = write(h->wake_fd, &one, sizeof one); } while (wr < 0 && errno == EINTR);
            (void)wr;
        }
        has_data = h->data_fd >= 0;
        if (h->data_fd >= 0) (void)shutdown(h->data_fd, SHUT_RDWR);
        if (h->ftp_list_fd >= 0) (void)shutdown(h->ftp_list_fd, SHUT_RDWR);
        if (h->ftp_ctrl >= 0) {
            const char q[] = "QUIT\r\n";
            (void)send(h->ftp_ctrl, q, sizeof q - 1, MSG_NOSIGNAL | MSG_DONTWAIT);
            (void)shutdown(h->ftp_ctrl, SHUT_RDWR);
        }
        pthread_cond_broadcast(&h->io_cv);
        if (!has_data) {
            h->io.wait_out(&h->io_cv, &h->mu);
            if (h->ftp_ctrl >= 0) {
                close(h->ftp_ctrl);
                h->ftp_ctrl = -1;
            }
        }
        h->closing_worker = true;
        w = h->worker;
        h->worker = nullptr;
    }
    if (w) refs.hold(w, [](void *p) { delete static_cast<tt_http_worker *>(p); });
    if (has_data) {
        ftp_close_data_unlocked(h, true);
        tt::KeepErrno ke;
        tt::ScopedLock lk(h->mu);
        h->io.wait_out(&h->io_cv, &h->mu);
        if (h->ftp_ctrl >= 0) {
            close(h->ftp_ctrl);
            h->ftp_ctrl = -1;
        }
    }
    auto release = [h, w] {
        tt::CallRefs r;
        r.hold(h, [](void *p) { unref(static_cast<inet *>(p)); });
        if (w) r.hold(w, [](void *p) { delete static_cast<tt_http_worker *>(p); });
        void *self = h->self;
        notify(h, 70 /* HANDLE_CLOSING */, &self, sizeof self);
    };
    if (w) refs.give(w);
    refs.give(h);
    if (w) w->finish(release); else release();
    tt_set_last_error(0);
    return TRUE;
}

/* ---- InternetOpenUrl ---- */
/* a URL for the cookie calls and InternetOpenUrl: a scheme with a host ("about:blank", "http://": ERROR_INVALID_PARAMETER), no scheme at all
 * ("server"): ERROR_INTERNET_UNRECOGNIZED_SCHEME */
static DWORD url_scheme_error(const std::string &url)
{
    size_t c = url.find(':');
    if (!c || c == std::string::npos || url.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-.") < c)
        return ERROR_INTERNET_UNRECOGNIZED_SCHEME;
    if (url.compare(c, 3, "://") || c + 3 >= url.size() || strchr("/?#", url[c + 3])) return ERROR_INVALID_PARAMETER;
    return 0;
}
static void *open_url(void *s, const std::string &url, std::string_view hdrs, DWORD flags, DWORD_PTR ctx, const char *verb = "GET")
{
    g_inet_inited.store(true, std::memory_order_release);
    inet *hp = nullptr;
    {
        href sh = get(s, K_SESSION);
        if (!sh) return nullptr;
        tt_url_parts p;
        if (!tt_url_split(url.c_str(), url.size(), p)) {   /* no "scheme:" at all: not a URL scheme Windows knows */
            tt_set_last_error(url_scheme_error(url) == ERROR_INTERNET_UNRECOGNIZED_SCHEME ? ERROR_INTERNET_UNRECOGNIZED_SCHEME : ERROR_INTERNET_INVALID_URL);
            return nullptr;
        }
        std::string scheme = url.substr(0, p.scheme[1]);
        for (char &c : scheme) c = (char)tt_ascii_tolower((unsigned char)c);
        if (scheme != "http" && scheme != "https") { TT_FIXME("InternetOpenUrl: %s not implemented\n", scheme.c_str()); tt_set_last_error(ERROR_INTERNET_UNRECOGNIZED_SCHEME); return nullptr; }
        inet *c = create_internal(K_CONNECT, sh.get(), ctx);
        if (!c) return nullptr;
        c->host = url.substr(p.host[0], p.host[1] - p.host[0]);
        if (c->host.size() > 1 && c->host[0] == '[') c->host = c->host.substr(1, c->host.size() - 2);
        c->port = p.port[1] > p.port[0] ? (WORD)atoi(url.c_str() + p.port[0]) : 0;
        c->user = url.substr(p.user[0], p.user[1] - p.user[0]); c->pass = url.substr(p.pass[0], p.pass[1] - p.pass[0]);
        std::string obj = url.substr(p.path[0], p.extra[0] - p.path[0]) + url.substr(p.extra[0], url.find('#', p.extra[0]) - p.extra[0]);
        href h = open_request_from(c, verb, obj, "", "", flags | (scheme == "https" ? 0x00800000 : 0), ctx);
        unref(c);   /* h owns the only ref to internal K_CONNECT now (freed on h's close or failure) */
        if (!h) return nullptr;
        hp = h.release();
    }
    tt::CallRefs refs;
    refs.hold(hp, [](void *p) { unref(static_cast<inet *>(p)); });
    created(hp);
    if (__atomic_load_n(&hp->closed, __ATOMIC_ACQUIRE)) { tt_set_last_error(ERR(17) /* OPERATION_CANCELLED */); return nullptr; }
    if (!start(hp, hdrs, nullptr, 0, 0)) {
        DWORD err = tt_get_last_error();
        tt_InternetCloseHandle(hp->self);
        tt_set_last_error(err);
        return nullptr;
    }
    if (!hp->async) {
        DWORD e = finish_send(hp);
        if (e) { tt_InternetCloseHandle(hp->self); tt_set_last_error(e); return nullptr; }
        return hp->self;
    }
    void *ret = hp->self;
    hp->busy++;
    if (!post_job(hp, [hp, ret] { DWORD e = finish_send(hp); complete(hp, e ? 0 : (DWORD_PTR)ret, e); hp->busy--; if (e) tt_InternetCloseHandle(ret); })) {
        hp->busy--;
        tt_InternetCloseHandle(ret);
        tt_set_last_error(ERROR_INTERNET_INTERNAL_ERROR);
        return nullptr;
    }
    tt_set_last_error(ERROR_IO_PENDING);
    return nullptr;
}
struct OpenUrlBuf {
    std::string su;
    tt::TryBuf sh;
};
static WINAPI HANDLE tt_InternetOpenUrlW(HANDLE s, const WCHAR *u, const WCHAR *h, DWORD n, DWORD f, DWORD_PTR c)
{
    size_t ulen = 0, hlen = 0;
    if (u && !tt_peek_len(u, &ulen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (h) {
        if (n == (DWORD)-1) {
            if (!tt_peek_len(h, &hlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        } else {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes) || (bytes && !tt_mem_readable(h, bytes))) {
                tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
            }
            hlen = n;
        }
    }
    auto *ub = new (std::nothrow) OpenUrlBuf();
    if (!ub) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    tt::CallRefs refs;
    refs.hold(ub, [](void *p) { delete static_cast<OpenUrlBuf *>(p); });
    bool oom = false;
    if ((u && ulen && !w_to_u8_fallible(u, ulen, ub->su, &oom)) ||
        (h && hlen && !w_to_u8_buf(h, hlen, ub->sh, &oom))) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return nullptr;
    }
    return open_url(s, ub->su, std::string_view(ub->sh.data() ? ub->sh.data() : "", ub->sh.size()), f, c);
}
static WINAPI HANDLE tt_InternetOpenUrlA(HANDLE s, const char *u, const char *h, DWORD n, DWORD f, DWORD_PTR c)
{
    size_t ulen = 0, hlen = 0;
    if (u && !tt_peek_len(u, &ulen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (h) {
        if (n == (DWORD)-1) {
            if (!tt_peek_len(h, &hlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        } else {
            if (n && !tt_mem_readable(h, (size_t)n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
            hlen = n;
        }
    }
    auto *ub = new (std::nothrow) OpenUrlBuf();
    if (!ub) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    tt::CallRefs refs;
    refs.hold(ub, [](void *p) { delete static_cast<OpenUrlBuf *>(p); });
    bool oom = false;
    if ((u && ulen && !a_to_a8_fallible(u, ulen, ub->su, &oom)) ||
        (h && hlen && !a_raw_buf(h, hlen, ub->sh, &oom))) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return nullptr;
    }
    return open_url(s, ub->su, std::string_view(ub->sh.data() ? ub->sh.data() : "", ub->sh.size()), f, c);
}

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
template <class C> static int url_cmp_ascii(const C *a, const char *b) { for (; *b; a++, b++) if ((unsigned)*a != (unsigned char)*b) return 1; return 0; }
/* shared with winhttp.cpp: 0 ok, else a Windows error */
template <class C> static WINAPI DWORD crack_url_impl(const C *url, DWORD n, DWORD flags, tt_url_components<C> *uc, bool winhttp, DWORD *soft_gle)
{
    if (!url || !uc || !tt_mem_writable(uc, sizeof *uc) || ((winhttp || sizeof(C) == 1) && uc->dwStructSize != sizeof *uc))
        return ERROR_INVALID_PARAMETER;
    size_t ulen = 0;
    if (!n) {
        if (!tt_peek_len(url, &ulen)) return ERROR_INVALID_PARAMETER;
        n = (DWORD)ulen;
    } else {
        if (!tt_safe_strnlen(url, sizeof(C), n, &ulen)) return ERROR_INVALID_PARAMETER;
        n = (DWORD)ulen;
    }
    if ((flags & 0x10000000 /* ICU_DECODE */) &&
        ((!uc->lpszScheme && !uc->lpszHostName && !uc->lpszUserName &&
          !uc->lpszPassword && !uc->lpszUrlPath && !uc->lpszExtraInfo) ||
         (!winhttp && !uc->dwSchemeLength && !uc->dwHostNameLength && !uc->dwUserNameLength &&
          !uc->dwPasswordLength && !uc->dwUrlPathLength && !uc->dwExtraInfoLength)))
        return ERROR_INVALID_PARAMETER;
    tt_url_parts p;
    if (!tt_url_split(url, n, p)) {
        if (winhttp) return 12006;
        /* Win11 26100: InternetCrackUrl accepts non-ASCII characters in the scheme as INTERNET_SCHEME_UNKNOWN */
        size_t i = 0;
        while (i < n) {
            uint32_t ch = (uint32_t)(typename std::make_unsigned<C>::type)url[i];
            if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
                ch == '+' || ch == '-' || ch == '.' || ch >= 0x80u) i++;
            else break;
        }
        if (!i || i >= n || url[i] != ':') return ERROR_INTERNET_UNRECOGNIZED_SCHEME;
        std::vector<C> tmp;
        tmp.reserve(n - i + 1);
        tmp.push_back((C)'x');
        tmp.insert(tmp.end(), url + i, url + n);
        if (!tt_url_split(tmp.data(), tmp.size(), p)) return ERROR_INTERNET_UNRECOGNIZED_SCHEME;
        const size_t shift = i - 1;
        p.scheme[0] = 0; p.scheme[1] = i;
        for (size_t *f : { p.user, p.pass, p.host, p.port, p.path, p.extra }) { f[0] += shift; f[1] += shift; }
    }
    std::string scheme;
    for (size_t i = p.scheme[0]; i < p.scheme[1]; i++) {
        uint32_t uc = (uint32_t)(typename std::make_unsigned<C>::type)url[i];
        scheme += uc < 128u ? (char)tt_ascii_tolower(uc) : '\xFF';
    }
    int sid = scheme_id(scheme, winhttp);
    if (winhttp && !sid) return 12006;   /* ERROR_WINHTTP_UNRECOGNIZED_SCHEME */
    /* a scheme that names a server, without one: bare "http://" -> UNRECOGNIZED_SCHEME (12006),
     * empty host with trailing path/port/extra ("http:///path") -> INVALID_URL (12005) (Win11 26100) */
    bool needs_host = scheme == "http" || scheme == "https" || scheme == "ftp" || scheme == "gopher";
    if ((winhttp || needs_host) && (!p.authority || p.host[1] == p.host[0])) {
        bool has_tail = p.authority && (p.path[1] > p.path[0] || p.extra[1] > p.extra[0] || p.port[1] > p.port[0]);
        return (winhttp || has_tail) ? 12005 /* ERROR_INTERNET_INVALID_URL */ : ERROR_INTERNET_UNRECOGNIZED_SCHEME;
    }
    /* WinHTTP ICU_REJECT_USERPWD: a user name or password in the URL is invalid, before any buffer check (Win11 26100) */
    if (winhttp && (flags & 0x4000u) && (p.user[1] > p.user[0] || p.pass[1] > p.pass[0])) return 12005;
    /* WinINet "file://...": no host; the path is all after "file://" (pointers), or a DOS/UNC path in a buffer */
    size_t fstart = p.scheme[1] + 3, fdrive = fstart + (fstart < n && url[fstart] == '/');
    bool is_file_sl = !winhttp && scheme == "file" && fstart <= n && !url_cmp_ascii(url + p.scheme[1], "://");
    uint32_t fdrive_c = (is_file_sl && fdrive + 1 < n) ? (uint32_t)(typename std::make_unsigned<C>::type)url[fdrive] : 0u;
    bool file_drive = is_file_sl && fdrive + 1 < n &&
                      ((fdrive_c >= 'A' && fdrive_c <= 'Z') || (fdrive_c >= 'a' && fdrive_c <= 'z')) &&
                      (url[fdrive + 1] == ':' || url[fdrive + 1] == '|');
    unsigned port_val = 0;
    bool has_port = !is_file_sl && p.port[1] > p.port[0];
    if (has_port) {
        for (size_t i = p.port[0]; i < p.port[1]; i++) {
            if (url[i] < '0' || url[i] > '9') return 12005;   /* ERROR_INTERNET_INVALID_URL / ERROR_WINHTTP_INVALID_URL */
            port_val = port_val * 10u + (unsigned)(url[i] - '0');
            if (port_val > 65535u) return 12005;
        }
    }
    size_t path_extra[2] = { p.path[0], p.extra[1] > p.extra[0] ? p.extra[1] : p.path[1] };
    bool merge = !uc->lpszExtraInfo && !uc->dwExtraInfoLength;
    const size_t none[2] = { fstart, fstart };
    const size_t fpath[2] = { fstart, p.path[1] };
    std::vector<C> file_buf;
    if (is_file_sl && uc->lpszUrlPath) {
        if (file_drive) {
            bool dec = url[fstart] == '/';
            for (size_t i = fdrive; i < p.path[1]; i++) {
                uint8_t dec_b = 0;
                if (dec && tt_pct_decode_byte(url, p.path[1], i, &dec_b)) {
                    file_buf.push_back((C)dec_b); i += 2;
                } else file_buf.push_back(url[i] == '/' ? (C)'\\' : url[i]);
            }
            size_t k = file_buf.size();   /* a final "." or ".." segment names a directory: "C:\a\..\" */
            if ((k >= 2 && file_buf[k - 1] == '.' && file_buf[k - 2] == '\\') ||
                (k >= 3 && file_buf[k - 1] == '.' && file_buf[k - 2] == '.' && file_buf[k - 3] == '\\'))
                file_buf.push_back((C)'\\');
        } else {
            if (fstart < p.path[1] && url[fstart] != '/') { file_buf.push_back((C)'\\'); file_buf.push_back((C)'\\'); }
            for (size_t i = fstart; i < p.path[1]; i++) file_buf.push_back(url[i] == '/' ? (C)'\\' : url[i]);
        }
    }
    /* WinINet without ICU_ESCAPE or ICU_DECODE validates all caller buffers before mutating any buffer or length; with
     * either it copies in order, and a short buffer still leaves nScheme and nPort set (Win11 26100) */
    bool is_inet_esc = !winhttp && (flags & 0x90000000u /* ICU_ESCAPE | ICU_DECODE */) != 0;
    if (!winhttp && !is_inet_esc) {
        auto too_short = [](const C *ptr, DWORD len, size_t need) { return ptr && len < need; };
        const size_t *hc = is_file_sl ? none : p.host;
        const size_t *pc = is_file_sl ? fpath : (merge ? path_extra : p.path);
        size_t pneed = (is_file_sl && uc->lpszUrlPath) ? file_buf.size() + 1 : (pc[1] - pc[0]) + 1;
        if (too_short(uc->lpszScheme, uc->dwSchemeLength, (p.scheme[1] - p.scheme[0]) + 1) ||
            too_short(uc->lpszHostName, uc->dwHostNameLength, (hc[1] - hc[0]) + 1) ||
            too_short(uc->lpszUserName, uc->dwUserNameLength, (p.user[1] - p.user[0]) + 1) ||
            too_short(uc->lpszPassword, uc->dwPasswordLength, (p.pass[1] - p.pass[0]) + 1) ||
            too_short(uc->lpszUrlPath, uc->dwUrlPathLength, pneed) ||
            too_short(uc->lpszExtraInfo, uc->dwExtraInfoLength, (p.extra[1] - p.extra[0]) + 1))
            return ERROR_INSUFFICIENT_BUFFER;
    }
    auto probe_out_buf = [](C *p, DWORD len) -> bool {
        if (!p || !len) return true;
        size_t bytes = 0;
        return tt::checked_mul((size_t)len, sizeof(C), &bytes) && tt_mem_writable(p, bytes);
    };
    if (!probe_out_buf(uc->lpszScheme, uc->dwSchemeLength) ||
        !probe_out_buf(uc->lpszHostName, uc->dwHostNameLength) ||
        !probe_out_buf(uc->lpszUserName, uc->dwUserNameLength) ||
        !probe_out_buf(uc->lpszPassword, uc->dwPasswordLength) ||
        !probe_out_buf(uc->lpszUrlPath, uc->dwUrlPathLength) ||
        !probe_out_buf(uc->lpszExtraInfo, uc->dwExtraInfoLength))
        return ERROR_INVALID_PARAMETER;
    uc->nScheme = sid;
    bool decode = flags & (0x10000000 | 0x80000000);   /* ICU_DECODE, ICU_ESCAPE */
    bool shortbuf = false;
    auto put = [&](C *&ptr, DWORD &len, const size_t *c, bool may_decode, bool null_when_empty = false) {
        if (is_inet_esc && shortbuf) return;
        if (!ptr && !len) return;
        size_t k = c[1] - c[0];
        if (!ptr) {
            if (null_when_empty && k == 0) { ptr = nullptr; len = 0; return; }
            ptr = (C *)(url + c[0]); len = (DWORD)k; return;
        }
        std::vector<C> v(url + c[0], url + c[1]);
        bool utf8_ok = false;
        if (decode && may_decode) {
            std::vector<C> d;
            bool pct_nonascii = false;
            for (size_t i = 0; i < v.size(); i++) {
                uint8_t b = 0;
                if (tt_pct_decode_byte(v.data(), v.size(), i, &b)) {
                    if (b >= 0x80u) pct_nonascii = true;
                    d.push_back((C)b);
                    i += 2;
                } else d.push_back(v[i]);
            }
            if constexpr (sizeof(C) == 2) {
                if (!winhttp && (flags & 0x10000000u /* ICU_DECODE */) && pct_nonascii) {
                    /* Win11 wininet!InternetCrackUrlW converts percent-decoded bytes via MB2WC(CP_UTF8, MB_ERR_INVALID_CHARS);
                     * on invalid UTF-8 it keeps raw decoded bytes in buffer, preserves pre-decode dw*Length, and sets GLE=0x459. */
                    bool all_bytes = true;
                    std::string raw;
                    raw.reserve(d.size());
                    for (C ch : d) { if ((uint16_t)ch > 0xFFu) { all_bytes = false; break; } raw.push_back((char)(uint8_t)ch); }
                    if (all_bytes) {
                        auto mb2wc = (int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int))
                            TT_CACHED_BUILTIN("kernel32", "MultiByteToWideChar");
                        if (mb2wc) {
                            int wn = mb2wc(65001 /* CP_UTF8 */, 8 /* MB_ERR_INVALID_CHARS */, raw.data(), (int)raw.size(), nullptr, 0);
                            if (wn > 0) {
                                std::vector<C> w((size_t)wn);
                                mb2wc(65001, 8, raw.data(), (int)raw.size(), (WCHAR *)w.data(), wn);
                                d.swap(w);
                                utf8_ok = true;
                            } else {
                                if (soft_gle) *soft_gle = 1113u; /* ERROR_NO_UNICODE_TRANSLATION */
                            }
                        }
                    }
                }
            }
            v.swap(d);
        }
        size_t need = (winhttp && (flags & 0x10000000u) && may_decode) ? k + 1 : v.size() + 1;
        if (len < need) {
            if (len > 0) ptr[0] = 0;
            if (winhttp) len = (DWORD)need;
            shortbuf = true;
            return;
        }
        for (size_t i = 0; i < v.size(); i++) ptr[i] = v[i];
        ptr[v.size()] = 0;
        if constexpr (sizeof(C) == 2) {
            if (!winhttp && (flags & 0x10000000u) && may_decode) {
                len = utf8_ok ? (DWORD)v.size() : (DWORD)k;
                return;
            }
        }
        len = (DWORD)v.size();
    };
    put(uc->lpszScheme, uc->dwSchemeLength, p.scheme, false);
    if (is_file_sl) {
        put(uc->lpszHostName, uc->dwHostNameLength, none, false, true);
    } else put(uc->lpszHostName, uc->dwHostNameLength, p.host, winhttp, !winhttp && !p.authority);   /* "C:\\x": no host; WinHTTP ICU_DECODE decodes it too */
    put(uc->lpszUserName, uc->dwUserNameLength, p.user, true, true);   /* no user or password: NULL pointers */
    put(uc->lpszPassword, uc->dwPasswordLength, p.pass, true, true);
    /* WinHTTP: without the extra info asked for, the path carries it (EdgeUpdate cracks its URLs into host and path
     * only and lost "?action=batchupdates": HTTP 400 from Microsoft's update service) */
    if (is_file_sl && uc->lpszUrlPath) {
        if (!(is_inet_esc && shortbuf)) {
            if (uc->dwUrlPathLength < file_buf.size() + 1) {
                if (uc->dwUrlPathLength > 0) uc->lpszUrlPath[0] = 0;
                shortbuf = true;
            } else { std::copy(file_buf.begin(), file_buf.end(), uc->lpszUrlPath); uc->lpszUrlPath[file_buf.size()] = 0; uc->dwUrlPathLength = (DWORD)file_buf.size(); }
        }
    } else if (is_file_sl) {
        put(uc->lpszUrlPath, uc->dwUrlPathLength, fpath, true);
    } else put(uc->lpszUrlPath, uc->dwUrlPathLength, merge ? path_extra : p.path, true);
    put(uc->lpszExtraInfo, uc->dwExtraInfoLength, p.extra, true, !winhttp);   /* WinINet: no extra info, NULL */
    if (has_port) uc->nPort = (WORD)port_val;
    else if (winhttp) uc->nPort = scheme == "https" ? 443 : scheme == "http" ? 80 : 0;   /* WinHTTP: no FTP/gopher default */
    else uc->nPort = scheme == "https" ? 443 : scheme == "http" ? 80 : scheme == "ftp" ? 21 : 0;   /* gopher: 0, as Windows */
    if (shortbuf) return ERROR_INSUFFICIENT_BUFFER;
    return 0;
}
template <class C> DWORD tt_crack_url(const C *url, DWORD n, DWORD flags, tt_url_components<C> *uc, bool winhttp)
{
    return crack_url_impl(url, n, flags, uc, winhttp, nullptr);
}
template DWORD tt_crack_url<WCHAR>(const WCHAR *, DWORD, DWORD, tt_url_components<WCHAR> *, bool);
template DWORD tt_crack_url<char>(const char *, DWORD, DWORD, tt_url_components<char> *, bool);
template <class C> static BOOL internet_crack_url(const C *url, DWORD n, DWORD flags, url_components<C> *uc)
{
    if (flags & ~0x90000000u /* ICU_DECODE | ICU_ESCAPE */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD soft_gle = 0;
    DWORD e = crack_url_impl(url, n, flags, uc, false, &soft_gle);
    if (e) { tt_set_last_error(e); return FALSE; }
    tt_set_last_error(soft_gle);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_InternetCrackUrlW(const WCHAR *url, DWORD n, DWORD flags, url_components<WCHAR> *uc)
{ return internet_crack_url(url, n, flags, uc); }
static WINAPI TT_NOSP BOOL tt_InternetCrackUrlA(const char *url, DWORD n, DWORD flags, url_components<char> *uc)
{ return internet_crack_url(url, n, flags, uc); }
/* InternetCreateUrl: components back into a URL (fallible TryBuf storage, zero throwing STL) */
template <class C> static bool comp_raw(const C *s, DWORD n, tt::TryBuf &r, bool *oom = nullptr)
{
    tt::TryBuf tb;
    if (!s) { r.swap(tb); return true; }
    size_t l = 0;
    if (n) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(C), &bytes) || !tt_mem_readable(s, bytes)) return false;
        if (!tt_safe_strnlen(s, sizeof(C), n, &l)) return false;
    } else {
        if (!tt_peek_len(s, &l)) return false;
    }
    if (l) {
        constexpr size_t HEAP_CHUNK = 65536;
        C *heap = (C *)malloc(HEAP_CHUNK * sizeof(C));
        C stk[2048 / sizeof(C)];
        C *tmp = heap ? heap : stk;
        size_t chunk = heap ? HEAP_CHUNK : (sizeof stk / sizeof(C));
        size_t off = 0;
        while (off < l) {
            size_t take = (l - off) < chunk ? (l - off) : chunk;
            if (!tt_peek_copy(tmp, s + off, take * sizeof(C))) { free(heap); return false; }
            if (!tb.append(tmp, take * sizeof(C))) { free(heap); if (oom) *oom = true; return false; }
            off += take;
        }
        free(heap);
    }
    r.swap(tb);
    return true;
}
template <class C> static bool append_unit(tt::TryBuf &dst, C ch) { return dst.append(&ch, sizeof(C)); }
template <class C> static bool append_ascii(tt::TryBuf &dst, const std::string &s)
{
    for (unsigned char c : s) { C u = (C)c; if (!dst.append(&u, sizeof(C))) return false; }
    return true;
}
template <class C> static BOOL create_url(url_components<C> *uc, DWORD flags, C *out, DWORD *len)
{
    if (!uc || !len || !tt_mem_readable(uc, sizeof *uc) || !tt_mem_writable(len, sizeof *len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    url_components<C> ucv{};
    DWORD cap = 0;
    if (!tt_peek_copy(&ucv, uc, sizeof ucv) || !tt_peek_copy(&cap, len, sizeof cap) || ucv.dwStructSize != sizeof ucv) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (ucv.lpszPassword && !ucv.lpszUserName) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    static const char *const s_names[] = { "", "ftp", "gopher", "http", "https", "file", "news", "mailto", "socks", "javascript", "vbscript", "res" };
    bool oom = false;
    tt::TryBuf v_scheme, v_host, v_path, v_extra;
    if (!comp_raw(ucv.lpszScheme, ucv.dwSchemeLength, v_scheme, &oom) ||
        !comp_raw(ucv.lpszHostName, ucv.dwHostNameLength, v_host, &oom) ||
        !comp_raw(ucv.lpszUrlPath, ucv.dwUrlPathLength, v_path, &oom) ||
        !comp_raw(ucv.lpszExtraInfo, ucv.dwExtraInfoLength, v_extra, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE;
    }
    auto cnt = [](const tt::TryBuf &b) -> size_t { return b.size() / sizeof(C); };
    auto ptr = [](const tt::TryBuf &b) -> const C * { return (const C *)b.data(); };
    std::string scheme;
    if (!cnt(v_scheme)) {
        if (ucv.nScheme < 1 || ucv.nScheme >= 12) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        scheme = s_names[ucv.nScheme];
    } else if (cnt(v_scheme) <= 16) {
        scheme = (sizeof(C) == 1) ? a8((const char *)ptr(v_scheme), (int)cnt(v_scheme))
                                  : u8((const WCHAR *)ptr(v_scheme), (int)cnt(v_scheme));
    }
    std::string lscheme = scheme;
    for (char &ch : lscheme) ch = (char)tt_ascii_tolower((unsigned char)ch);
    if (!cnt(v_scheme) && !append_ascii<C>(v_scheme, scheme)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    bool hier = cnt(v_host) != 0 || lscheme == "http" || lscheme == "https" || lscheme == "ftp" || lscheme == "gopher" || lscheme == "file";
    tt::TryBuf w;
    if (!w.append(v_scheme.data(), v_scheme.size()) || !append_unit<C>(w, (C)':')) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
    }
    if (hier) {
        if (!append_unit<C>(w, (C)'/') || !append_unit<C>(w, (C)'/')) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (ucv.lpszUserName) {
            tt::TryBuf v_user;
            if (!comp_raw(ucv.lpszUserName, ucv.dwUserNameLength, v_user, &oom)) {
                tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE;
            }
            if (!w.append(v_user.data(), v_user.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            if (ucv.lpszPassword) {
                tt::TryBuf v_pass;
                if (!comp_raw(ucv.lpszPassword, ucv.dwPasswordLength, v_pass, &oom)) {
                    tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE;
                }
                if (!append_unit<C>(w, (C)':') || !w.append(v_pass.data(), v_pass.size())) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
                }
            }
            if (!append_unit<C>(w, (C)'@')) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        }
        if (!w.append(v_host.data(), v_host.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        int def = lscheme == "https" ? 443 : lscheme == "http" ? 80 : lscheme == "ftp" ? 21 : 0;
        if (ucv.nPort != def) {   /* port 0 of http/https/ftp too: "ftp://h:0/" (Win11 26100) */
            if (!append_unit<C>(w, (C)':') || !append_ascii<C>(w, std::to_string(ucv.nPort))) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
            }
        }
        if (cnt(v_path) && ptr(v_path)[0] != (C)'/' && !append_unit<C>(w, (C)'/')) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
        }
    }
    /* ICU_ESCAPE: percent-encode unsafe ASCII and non-ASCII bytes/code points as %XX (Win11 26100: "/sp ace#f" is
     * "/sp%20ace%23f"; '?', '=', '&' and '/' stay). */
    auto put_part = [&](const tt::TryBuf &part) -> bool {
        if (!part.size()) return true;
        if (!(flags & 0x80000000u)) return w.append(part.data(), part.size());
        static constexpr char hex[] = "0123456789ABCDEF";
        auto emit_pct = [&](uint8_t b) -> bool {
            C enc[3] = { (C)'%', (C)hex[(b >> 4) & 0xFu], (C)hex[b & 0xFu] };
            return w.append(enc, sizeof enc);
        };
        const C *p = ptr(part);
        size_t pn = cnt(part);
        for (size_t i = 0; i < pn; i++) {
            C ch = p[i];
            unsigned c = (unsigned)ch & (sizeof(C) == 1 ? 0xFFu : 0xFFFFu);
            if (c <= 0x20 || c == 0x7F || (c < 0x80 && strchr("\"#<>\\^`{|}", (int)c) != nullptr)) {
                if (!emit_pct((uint8_t)c)) return false;
            } else if (c >= 0x80) {
                if constexpr (sizeof(C) == 1) {
                    if (!emit_pct((uint8_t)c)) return false;
                } else {
                    uint32_t cp = c;
                    if (c >= 0xD800u && c <= 0xDBFFu && i + 1 < pn) {
                        unsigned lo = (unsigned)p[i + 1] & 0xFFFFu;
                        if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                            cp = 0x10000u + (((c - 0xD800u) << 10) | (lo - 0xDC00u));
                            i++;
                        } else {
                            cp = 0xFFFDu;
                        }
                    } else if (c >= 0xD800u && c <= 0xDFFFu) {
                        cp = 0xFFFDu;
                    }
                    if (cp < 0x800u) {
                        if (!emit_pct((uint8_t)(0xC0u | (cp >> 6))) || !emit_pct((uint8_t)(0x80u | (cp & 0x3Fu))))
                            return false;
                    } else if (cp < 0x10000u) {
                        if (!emit_pct((uint8_t)(0xE0u | (cp >> 12))) || !emit_pct((uint8_t)(0x80u | ((cp >> 6) & 0x3Fu))) ||
                            !emit_pct((uint8_t)(0x80u | (cp & 0x3Fu))))
                            return false;
                    } else {
                        if (!emit_pct((uint8_t)(0xF0u | (cp >> 18))) || !emit_pct((uint8_t)(0x80u | ((cp >> 12) & 0x3Fu))) ||
                            !emit_pct((uint8_t)(0x80u | ((cp >> 6) & 0x3Fu))) || !emit_pct((uint8_t)(0x80u | (cp & 0x3Fu))))
                            return false;
                    }
                }
            } else if (!append_unit<C>(w, ch)) {
                return false;
            }
        }
        return true;
    };
    if (!put_part(v_path) || !put_part(v_extra)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    /* *len counts characters on input and on success (without the NUL), but the size it asks for is in
     * bytes, NUL included: InternetCreateUrlW wants twice the characters (MSDN; Windows' own A version
     * halves it) */
    size_t wlen = cnt(w);
    size_t req_bytes = 0;
    if (!tt::checked_mul(wlen + 1, sizeof(C), &req_bytes) || req_bytes > UINT32_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
    }
    if (!out || cap < wlen + 1) { *len = (DWORD)req_bytes; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(out, req_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (wlen) memcpy(out, w.data(), wlen * sizeof(C));
    out[wlen] = 0; *len = (DWORD)wlen;
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_InternetCreateUrlW(url_components<WCHAR> *uc, DWORD f, WCHAR *out, DWORD *len) { return create_url(uc, f, out, len); }
static WINAPI BOOL tt_InternetCreateUrlA(url_components<char> *uc, DWORD f, char *out, DWORD *len) { return create_url(uc, f, out, len); }

/* cookies are for http and https URLs only (Win11: ftp:// is ERROR_INVALID_PARAMETER for set and get) */
static DWORD cookie_url_error(const std::string &url)
{
    DWORD e = url_scheme_error(url);
    return e || !tt_ascii_strncasecmp(url.c_str(), "http://", 7) || !tt_ascii_strncasecmp(url.c_str(), "https://", 8) ? e : (DWORD)ERROR_INVALID_PARAMETER;
}
/* ---- cookies ---- */
static DWORD set_cookie(bool url_null, const std::string &url, const std::string &name, const void *data_ptr, const std::string &data, DWORD flags)
{
    DWORD e = url_null || !data_ptr ? (DWORD)ERROR_INVALID_PARAMETER : cookie_url_error(url);
    if (!e) e = tt_http_set_cookie(tt_http_share_global(), url.c_str(), (name.empty() ? data : name + "=" + data).c_str(),
                                   flags & 0x2000 /* INTERNET_COOKIE_HTTPONLY */);
    tt_set_last_error(e);
    return e;
}
static WINAPI BOOL tt_InternetSetCookieW(const WCHAR *u, const WCHAR *n, const WCHAR *d) { return !set_cookie(!u, u8(u), u8(n), d, u8(d), 0); }
static WINAPI BOOL tt_InternetSetCookieA(const char *u, const char *n, const char *d) { return !set_cookie(!u, a8(u), a8(n), d, a8(d), 0); }
/* COOKIE_STATE_ACCEPT (1), COOKIE_STATE_REJECT (5), or COOKIE_STATE_UNKNOWN (0) on failure */
static WINAPI DWORD tt_InternetSetCookieExW(const WCHAR *u, const WCHAR *n, const WCHAR *d, DWORD f, DWORD_PTR r)
{ (void)r; DWORD e = set_cookie(!u, u8(u), u8(n), d, u8(d), f); return !e ? 1 : e == 4317 ? 5 : 0; }
static WINAPI DWORD tt_InternetSetCookieExA(const char *u, const char *n, const char *d, DWORD f, DWORD_PTR r)
{ (void)r; DWORD e = set_cookie(!u, a8(u), a8(n), d, a8(d), f); return !e ? 1 : e == 4317 ? 5 : 0; }
/* a name picks the cookies of that name (Win11 26100, though documented "not implemented"); any failure but a short
 * buffer leaves *len 0 */
template <class C> static BOOL get_cookie(bool url_null, const std::string &url, const std::string *name, C *out, DWORD *len, DWORD flags)
{
    if (url_null || !len || !tt_mem_writable(len, sizeof *len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD zero = 0;
    if (DWORD e = cookie_url_error(url)) { (void)tt_poke_copy(len, &zero, sizeof zero); tt_set_last_error(e); return FALSE; }
    std::string v = tt_http_get_cookies(tt_http_share_global(), url.c_str(), flags & 0x2000 /* INTERNET_COOKIE_HTTPONLY */,
                                        name ? name->c_str() : nullptr);
    if (v.empty()) { (void)tt_poke_copy(len, &zero, sizeof zero); tt_set_last_error(ERROR_NO_MORE_ITEMS); return FALSE; }
    using Conv = std::conditional_t<sizeof(C) == 1, tt::UA, tt::U16>;
    Conv conv(v.c_str());
    const C *src = reinterpret_cast<const C *>(conv.c_str());
    if (!src) { (void)tt_poke_copy(len, &zero, sizeof zero); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t slen = 0;
    if constexpr (sizeof(C) == 1) slen = strlen(conv.c_str());
    else slen = tt_wcslen(conv.c_str());
    size_t nchars = 0, nbytes = 0;
    if (__builtin_add_overflow(slen, (size_t)1, &nchars) ||
        !tt::checked_mul(nchars, sizeof(C), &nbytes) || nbytes > UINT32_MAX) {
        (void)tt_poke_copy(len, &zero, sizeof zero);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    /* like InternetCreateUrl: the size asked for is in bytes (NUL included), the size returned with the
     * cookie in characters, here NUL included (Windows: "A=B" gives 4, from W 8 for a NULL buffer) */
    if (!out) {
        DWORD need_b = (DWORD)nbytes;
        if (!tt_poke_copy(len, &need_b, sizeof need_b)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt_set_last_error(0);
        return TRUE;
    }
    DWORD cap = 0;
    if (!tt_peek_copy(&cap, len, sizeof cap)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (cap < nchars) {
        DWORD need_b = (DWORD)nbytes;
        if (!tt_poke_copy(len, &need_b, sizeof need_b)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(out, nbytes) || !tt_poke_copy(out, src, nbytes)) {
        (void)tt_poke_copy(len, &zero, sizeof zero);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD out_c = (DWORD)nchars;
    if (!tt_poke_copy(len, &out_c, sizeof out_c)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_InternetGetCookieExW(const WCHAR *u, const WCHAR *n, WCHAR *d, DWORD *len, DWORD f, void *r)
{
    (void)r;
    std::string su, sn;
    if (!u || !safe_u8(u, su) || (n && !safe_u8(n, sn))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return get_cookie(false, su, n ? &sn : nullptr, d, len, f);
}
static WINAPI BOOL tt_InternetGetCookieExA(const char *u, const char *n, char *d, DWORD *len, DWORD f, void *r)
{
    (void)r;
    std::string su, sn;
    if (!u || !safe_a8(u, su) || (n && !safe_a8(n, sn))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return get_cookie(false, su, n ? &sn : nullptr, d, len, f);
}
/* Win11 26100: InternetGetCookieExA/W and InternetGetCookieW filter by lpszCookieName; InternetGetCookieA ignores it. */
static WINAPI BOOL tt_InternetGetCookieW(const WCHAR *u, const WCHAR *n, WCHAR *d, DWORD *len)
{ return tt_InternetGetCookieExW(u, n, d, len, 0, nullptr); }
static WINAPI BOOL tt_InternetGetCookieA(const char *u, const char *n, char *d, DWORD *len)
{ (void)n; return tt_InternetGetCookieExA(u, nullptr, d, len, 0, nullptr); }

/* ---- small things ---- */
template <class C> static BOOL get_last_resp_impl(DWORD *err, C *buf, DWORD *len)
{
    if (!len || !tt_mem_writable(len, sizeof *len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (err && !tt_mem_writable(err, sizeof *err)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    LastRespState r = get_last_resp();
    if (err) *err = r.err;
    if (r.text.empty()) {
        if (buf && *len > 0 && tt_mem_writable(buf, sizeof(C))) buf[0] = 0;
        *len = 0;
        tt_set_last_error(0);
        return TRUE;
    }
    if constexpr (std::is_same_v<C, char>) {
        std::string a = ua8(r.text);
        size_t need = a.size() + 1;
        if (!buf || *len < need) { *len = (DWORD)need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(buf, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!a.empty()) memcpy(buf, a.data(), a.size());
        buf[a.size()] = 0;
        *len = (DWORD)a.size();
        tt_set_last_error(0);
        return TRUE;
    } else {
        std::vector<WCHAR> w = utf8_to_w(r.text);
        size_t need = w.size() + 1;
        if (!buf || *len < need) { *len = (DWORD)need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(buf, need * sizeof(WCHAR))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!w.empty()) memcpy(buf, w.data(), w.size() * sizeof(WCHAR));
        buf[w.size()] = 0;
        *len = (DWORD)w.size();
        tt_set_last_error(0);
        return TRUE;
    }
}
static WINAPI BOOL tt_InternetGetLastResponseInfoW(DWORD *err, WCHAR *buf, DWORD *len) { return get_last_resp_impl<WCHAR>(err, buf, len); }
static WINAPI BOOL tt_InternetGetLastResponseInfoA(DWORD *err, char *buf, DWORD *len) { return get_last_resp_impl<char>(err, buf, len); }
/* InternetErrorDlg: the dialog for an error of a request. Certificate errors, cookie confirmation, and
 * redirect/POST security warnings ask the user via MessageBoxW; 401/407 prompt via CredUIPromptForCredentialsW.
 * FLAGS_ERROR_UI_FLAGS_NO_UI answers without asking, as Windows does. */
static WINAPI DWORD tt_InternetErrorDlg(HANDLE w, HANDLE r, DWORD e, DWORD f, void **d)
{
    (void)d;
    enum : DWORD { FILTER_FOR_ERRORS = 0x1, CHANGE_OPTIONS = 0x2, NO_UI = 0x8, CANCELLED = 1223 };
    auto ret = [](DWORD rc) { tt_set_last_error(0); return rc; };   /* Win11 26100: clears LastError (sweep162) */
    if (!w && !(f & NO_UI)) return ret(6);   /* ERROR_INVALID_HANDLE: a dialog needs an owner */
    href h;
    if (r) {
        h = get(r);
        if (!h) return ret(6);
        if (h->kind != K_REQUEST) return ret(0);   /* Windows (Wine's tests, run on Windows) */
    }
    if (w && !(f & NO_UI)) {
        using is_win_t = BOOL (WINAPI *)(HANDLE);
        auto is_win = (is_win_t)TT_CACHED_BUILTIN("user32", "IsWindow");
        if (is_win && !is_win(w)) return ret(6);
    }
    typedef int (WINAPI *mbox_t)(HANDLE, const WCHAR *, const WCHAR *, UINT);
    auto ask = [w](const char16_t *text, UINT type) {
        mbox_t mb = (mbox_t)TT_CACHED_BUILTIN("user32", "MessageBoxW");
        int a = mb ? mb(w, (const WCHAR *)text, (const WCHAR *)u"Security Alert", type | 0x30 /* MB_ICONWARNING */) : 2;
        return a == 1 /* IDOK */ || a == 6 /* IDYES */;
    };
    switch (e) {
    case 0: case ERR(14):   /* ERROR_INTERNET_INCORRECT_PASSWORD */
        if (!e && !(f & FILTER_FOR_ERRORS)) return ret((f & NO_UI) ? (DWORD)CANCELLED : 0u);   /* (Win11 26100, sweep162) */
        if (!h) return ret(ERROR_INVALID_PARAMETER);
        if (!(f & NO_UI) && h->req && tt_http_is_started(h->req)) {   /* without UI 200/401/407 all return 0 (Win11 26100, sweep162) */
            long st = tt_http_status(h->req);
            if (st == 401 || st == 407) {
                struct CredUiInfoW_ {
                    DWORD cbSize;
                    HANDLE hwndParent;
                    const WCHAR *pszMessageText;
                    const WCHAR *pszCaptionText;
                    HANDLE hbmBanner;
                };
                using cred_prompt_t = DWORD (WINAPI *)(CredUiInfoW_ *, const WCHAR *, void *, DWORD,
                                                       WCHAR *, ULONG, WCHAR *, ULONG, BOOL *, DWORD);
                auto prompt = (cred_prompt_t)TT_CACHED_BUILTIN("credui", "CredUIPromptForCredentialsW");
                if (!prompt) return ret(CANCELLED);
                constexpr ULONG kUserCap = 514, kPassCap = 257;
                std::unique_ptr<WCHAR[]> user_buf(new (std::nothrow) WCHAR[kUserCap]);
                std::unique_ptr<WCHAR[]> pass_buf(new (std::nothrow) WCHAR[kPassCap]);
                if (!user_buf || !pass_buf) return ret(CANCELLED);
                memset(user_buf.get(), 0, kUserCap * sizeof(WCHAR));
                memset(pass_buf.get(), 0, kPassCap * sizeof(WCHAR));
                std::string cur_user, target_s;
                {
                    tt::ScopedLock l(h->mu);
                    cur_user = (st == 407) ? h->proxy_user : h->user;
                }
                if (h->parent && !h->parent->host.empty()) target_s = h->parent->host;
                else if (!h->url.empty()) target_s = h->url;
                else target_s = "Internet";
                std::vector<WCHAR> target_w = utf8_to_w(target_s);
                target_w.push_back(0);
                if (!cur_user.empty()) {
                    std::vector<WCHAR> uw = utf8_to_w(cur_user);
                    size_t n = std::min(uw.size(), (size_t)(kUserCap - 1));
                    if (n) memcpy(user_buf.get(), uw.data(), n * sizeof(WCHAR));
                }
                CredUiInfoW_ ui{};
                ui.cbSize = sizeof ui;
                ui.hwndParent = w;
                ui.pszCaptionText = (const WCHAR *)u"Windows Security";
                ui.pszMessageText = (const WCHAR *)(st == 407 ? u"Enter proxy credentials" : u"Enter network credentials");
                BOOL save = FALSE;
                DWORD cr = prompt(&ui, target_w.data(), nullptr, 0, user_buf.get(), kUserCap,
                                  pass_buf.get(), kPassCap, &save,
                                  0x40000u /* GENERIC_CREDENTIALS */ | 0x80u /* ALWAYS_SHOW_UI */ | 0x200u /* DO_NOT_PERSIST */);
                if (cr == 0 /* ERROR_SUCCESS */) {
                    user_buf[kUserCap - 1] = 0;
                    pass_buf[kPassCap - 1] = 0;
                    std::string nu, np;
                    tt_wipe_on_exit wipe_np{ np };
                    bool ok_u = safe_u8(user_buf.get(), nu);
                    bool ok_p = safe_secret(pass_buf.get(), np);
                    explicit_bzero(pass_buf.get(), kPassCap * sizeof(WCHAR));
                    if (ok_u && ok_p) {
                        tt::ScopedLock l(h->mu);
                        if (st == 407) { h->proxy_user = std::move(nu); h->proxy_pass.swap(np); }
                        else { h->user = std::move(nu); h->pass.swap(np); }
                        return ret(ERR(32) /* ERROR_INTERNET_FORCE_RETRY */);
                    }
                    return ret(CANCELLED);
                }
                explicit_bzero(pass_buf.get(), kPassCap * sizeof(WCHAR));
                return ret(CANCELLED);
            }
        }
        return ret(0);
    case ERR(37): case ERR(38): case ERR(45): case ERR(55): case ERR(57): case ERR(62): case ERR(170): {
        /* CERT_DATE_INVALID, CERT_CN_INVALID, INVALID_CA, SEC_CERT_ERRORS, SEC_CERT_REV_FAILED, SEC_CERT_WEAK_SIGNATURE, SEC_CERT_REVOKED */
        if (f & NO_UI) return ret(CANCELLED);
        if (!h) return ret(6);
        if (!ask(u"There is a problem with this site's security certificate.\n\nDo you want to proceed?", 0x4 /* MB_YESNO */)) return ret(CANCELLED);
        if (f & CHANGE_OPTIONS) h->sec_flags |= 0x3380;   /* SECURITY_FLAG_IGNORE_REVOCATION/UNKNOWN_CA/WRONG_USAGE/CN_INVALID/DATE_INVALID */
        return ret(0);
    }
    case ERR(39): case ERR(40): case ERR(42): case ERR(43):
        /* HTTP_TO_HTTPS_ON_REDIR, HTTPS_TO_HTTP_ON_REDIR, CHG_POST_IS_NON_SECURE, POST_IS_NON_SECURE: a warning to
         * confirm; without UI it passes */
        if (f & NO_UI) return ret(0);
        return ret(ask(u"The connection changes between secure and unsecure.\n\nDo you want to continue?", 0x1 /* MB_OKCANCEL */) ? 0u : (DWORD)CANCELLED);
    case ERR(41): case ERR(52): case ERR(166): case ERR(167): case ERR(168):
        /* MIXED_SECURITY, HTTPS_HTTP_SUBMIT_REDIR, BAD_AUTO_PROXY_SCRIPT, UNABLE_TO_DOWNLOAD_SCRIPT, REDIRECT_NEEDS_CONFIRMATION: without UI the answer is no */
        if (f & NO_UI) return ret(CANCELLED);
        return ret(ask(u"The connection changes between secure and unsecure.\n\nDo you want to continue?", 0x1 /* MB_OKCANCEL */) ? 0u : (DWORD)CANCELLED);
    case ERR(161):   /* HTTP_COOKIE_NEEDS_CONFIRMATION */
        if (f & NO_UI) return ret(ERR(162) /* ERROR_HTTP_COOKIE_DECLINED */);
        return ret(ask(u"This site wants to store a cookie on your computer.\n\nDo you want to allow it?", 0x4 /* MB_YESNO */)
                       ? 0u : (DWORD)ERR(162));
    case ERR(44): case ERR(53):   /* CLIENT_AUTH_CERT_NEEDED, INSERT_CDROM: about a request; no dialog for them */
        return ret(h ? (DWORD)CANCELLED : (DWORD)ERROR_INVALID_PARAMETER);
    default:   /* no dialog for that error (Windows 10, Wine's tests): cancelled, or passed when filtering */
        return ret((f & FILTER_FOR_ERRORS) ? 0u : (DWORD)CANCELLED);
    }
}
/* a time the RFC 1123 formatter takes (Win11 26100: month 13 or hour 25 is ERROR_INVALID_PARAMETER) */
static bool http_time_ok(const tt_systemtime *st)
{
    return st->wYear >= 1601 && st->wMonth >= 1 && st->wMonth <= 12 && st->wDay >= 1 && st->wDay <= 31 &&
           st->wHour <= 23 && st->wMinute <= 59 && st->wSecond <= 59 && st->wDayOfWeek <= 6;
}
static WINAPI BOOL tt_InternetTimeFromSystemTimeA(const tt_systemtime *st, DWORD rfc, char *out, DWORD n)
{
    char b[64];
    if (n < 30 /* INTERNET_RFC1123_BUFSIZE */) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    tt_systemtime stv{};
    if (!st || !out || rfc != 0 /* INTERNET_RFC1123_FORMAT */ || !tt_peek_copy(&stv, st, sizeof stv) || !http_time_ok(&stv)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    tt_http_format_date(&stv, b);
    size_t len = strnlen(b, sizeof b - 1);
    if (len + 1 > n) len = n - 1;
    b[len] = 0;
    if (!tt_poke_copy(out, b, len + 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_InternetTimeFromSystemTime(const tt_systemtime *st, DWORD rfc, char *out, DWORD n) { return tt_InternetTimeFromSystemTimeA(st, rfc, out, n); }
static WINAPI BOOL tt_InternetTimeFromSystemTimeW(const tt_systemtime *st, DWORD rfc, WCHAR *out, DWORD n)
{
    char b[64];
    WCHAR wb[64];
    /* Win11 26100: 60 bytes (INTERNET_RFC1123_BUFSIZE characters) is still too small, as WinHttp's 62-byte minimum */
    /* shortcut: 62 is the smallest probed size that works (61 never probed), re-probe 61 in a Win11 sweep to pin it */
    if (n < 31 * sizeof(WCHAR)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    tt_systemtime stv{};
    if (!st || !out || rfc != 0 /* INTERNET_RFC1123_FORMAT */ || !tt_peek_copy(&stv, st, sizeof stv) || !http_time_ok(&stv)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    tt_http_format_date(&stv, b);
    size_t i = 0;
    for (; b[i] && i + 1 < sizeof(wb) / sizeof(wb[0]) && (i + 1) * sizeof(WCHAR) < n; i++) wb[i] = (WCHAR)b[i];
    wb[i] = 0;
    if (!tt_poke_copy(out, wb, (i + 1) * sizeof(WCHAR))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_InternetTimeToSystemTimeA(const char *s, tt_systemtime *st, DWORD r)
{
    size_t slen = 0;
    if (r != 0 || !s || !st || !tt_mem_writable(st, sizeof *st) || !tt_peek_len(s, &slen) || !slen) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    std::string snap;
    if (!tt::try_str_reset_resize(snap, slen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt_peek_copy(&snap[0], s, slen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_systemtime stv{};
    if (tt_http_parse_date(snap.c_str(), &stv)) {
        if (!tt_poke_copy(st, &stv, sizeof stv)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    /* Win11: a lone weekday prefix ("Fr") succeeds with the current UTC time and that weekday */
    size_t wl = 0;
    if (tt_http_lone_word(snap.c_str(), &wl) && wl <= 9) {
        const char *w = snap.c_str();
        while (*w == ' ' || *w == '\t') w++;
        static const char *const wd[] = { "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday" };
        for (int i = 0; i < 7; i++) {
            if (!tt_ascii_strncasecmp(w, wd[i], wl)) {
                tt_http_parse_time_api(snap.c_str(), &stv);
                stv.wDayOfWeek = (WORD)i;
                if (!tt_poke_copy(st, &stv, sizeof stv)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
                return TRUE;
            }
        }
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}
static WINAPI BOOL tt_InternetTimeToSystemTime(const char *s, tt_systemtime *st, DWORD r) { return tt_InternetTimeToSystemTimeA(s, st, r); }
static WINAPI BOOL tt_InternetTimeToSystemTimeW(const WCHAR *s, tt_systemtime *st, DWORD r)
{
    size_t slen = 0;
    if (r != 0 || !s || !st || !tt_mem_writable(st, sizeof *st) || !tt_peek_len(s, &slen) || !slen) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    std::string a;
    bool oom = false;
    if (!w_to_u8_fallible(s, slen, a, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE;
    }
    /* Win11 26100: unlike the A form, the W form takes any lone word ("garbage") as the current time */
    if (tt_InternetTimeToSystemTimeA(a.c_str(), st, 0)) return TRUE;
    if (!tt_http_lone_word(a.c_str())) return FALSE;
    tt_systemtime stv{};
    tt_http_parse_time_api("", &stv);
    if (!tt_poke_copy(st, &stv, sizeof stv)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}
/* the path of an absolute URL without its "." and ".." segments (RFC 3986), as Windows' InternetCanonicalizeUrl
 * unless ICU_NO_META: "http://h/a/../b" is "http://h/b" */
static std::string drop_dot_segments(const std::string &u)
{
    size_t p = u.find("://");
    size_t ps = p == std::string::npos ? p : u.find_first_of("/?#", p + 3);
    if (ps == std::string::npos || u[ps] != '/') return u;   /* no path: a '/' in the query or fragment is not one */
    size_t pe = u.find_first_of("?#", ps);
    if (pe == std::string::npos) pe = u.size();
    std::vector<std::string> segs;
    for (size_t a = ps + 1;;) {
        size_t e = u.find('/', a);
        bool last = e == std::string::npos || e >= pe;
        if (last) e = pe;
        std::string seg = u.substr(a, e - a);
        if (seg == "..") { if (!segs.empty()) segs.pop_back(); }
        else if (seg != ".") segs.push_back(seg);
        if (last) { if (seg == ".." || seg == ".") segs.push_back(""); break; }   /* "/a/.." is "/" */
        a = e + 1;
    }
    std::string path;
    for (const std::string &seg : segs) path += "/" + seg;
    return u.substr(0, ps) + (path.empty() ? "/" : path) + u.substr(pe);
}
/* http, https and ftp: scheme and host in lower case, the scheme's default port dropped ("HTTP://HOST.TEST:80/" is
 * "http://host.test/", Win11 26100) */
static std::string canonical_authority(std::string s)
{
    size_t p = s.find("://");
    if (p == std::string::npos) return s;
    std::string scheme = s.substr(0, p);
    for (char &c : scheme) c = (char)tt_ascii_tolower((unsigned char)c);
    const char *def = scheme == "http" ? "80" : scheme == "https" ? "443" : scheme == "ftp" ? "21" : nullptr;
    if (!def) return s;
    size_t a = p + 3, e = s.find_first_of("/?#", a);
    if (e == std::string::npos) e = s.size();
    size_t at = s.rfind('@', e), h = at != std::string::npos && at >= a ? at + 1 : a;
    size_t colon = s.find(':', s[h] == '[' ? s.find(']', h) : h);   /* an IPv6 literal's colons are not the port's */
    if (colon < e && !s.compare(colon + 1, e - colon - 1, def)) { s.erase(colon, e - colon); e = colon; }
    for (size_t i = h; i < e; i++) s[i] = (char)tt_ascii_tolower((unsigned char)s[i]);
    for (size_t i = 0; i < p; i++) s[i] = (char)tt_ascii_tolower((unsigned char)s[i]);
    return s;
}
/* a wide URL's U+0080..U+00FF as one byte each, which the escaping writes as one %XX ("\x00fc" is "%FC", Win11 26100).
 * shortcut: higher code points stay UTF-8 (two or more %XX); use the code page's bytes when a program needs that */
static std::string latin1_bytes(const std::string &u)
{
    std::string r;
    r.reserve(u.size());
    for (size_t i = 0; i < u.size(); i++) {
        unsigned char c = (unsigned char)u[i];
        if ((c == 0xC2 || c == 0xC3) && i + 1 < u.size() && ((unsigned char)u[i + 1] & 0xC0) == 0x80) {
            r += (char)(((c & 0x1F) << 6) | ((unsigned char)u[i + 1] & 0x3F));
            i++;
        } else r += (char)c;
    }
    return r;
}
static std::string canonical_url(const std::string &in, DWORD f, bool wide = false)
{
    tt::KeepErrno ke;
    std::string s = in;
    /* fold before ICU_DECODE so its bytes stay bytes ("%C3%A9" decodes and re-escapes as "%C3%A9", like the A version);
     * the fragment is not escaped and keeps UTF-8 */
    if (wide && !(f & (0x20000000u /* ICU_NO_ENCODE */ | 0x04000000u /* ICU_ENCODE_SPACES_ONLY */))) {
        size_t h = s.find('#');
        s = latin1_bytes(s.substr(0, h)) + (h == std::string::npos ? std::string() : s.substr(h));
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) s.pop_back();
    s = canonical_authority(s);
    if (!(f & 0x08000000u /* ICU_NO_META */)) s = drop_dot_segments(s);
    if (f & 0x10000000u /* ICU_DECODE */) {
        std::string d;
        d.reserve(s.size());
        for (size_t i = 0; i < s.size(); i++) {
            if (s[i] == '%' && i + 2 < s.size() && isxdigit((unsigned char)s[i + 1]) && isxdigit((unsigned char)s[i + 2])) {
                char hx[3] = { s[i + 1], s[i + 2], 0 };
                d.push_back((char)strtol(hx, nullptr, 16));
                i += 2;
            } else {
                d.push_back(s[i]);
            }
        }
        s.swap(d);
        if (s.size() > 10 && !tt_ascii_strncasecmp(s.c_str(), "file:///", 8) && ((s[8] >= 'A' && s[8] <= 'Z') || (s[8] >= 'a' && s[8] <= 'z')) && s[9] == ':') {
            std::string fp = "file://" + s.substr(8);
            for (size_t i = 7; i < fp.size(); i++) if (fp[i] == '/') fp[i] = '\\';
            s.swap(fp);
        }
    }
    if (f & 0x20000000u /* ICU_NO_ENCODE */) return s;
    size_t hash = s.find('#');
    std::string head = hash == std::string::npos ? s : s.substr(0, hash);
    std::string frag = hash == std::string::npos ? std::string() : s.substr(hash);
    if (f & 0x00001000u /* ICU_ENCODE_PERCENT */) {
        std::string t;
        t.reserve(head.size());
        for (char c : head) { if (c == '%') t += "%25"; else t += c; }
        head.swap(t);
    }
    if (f & 0x04000000u /* ICU_ENCODE_SPACES_ONLY */) {   /* the fragment's spaces too (Win11 26100) */
        std::string t;
        for (char c : head + frag) { if (c == ' ') t += "%20"; else t += c; }
        return t;
    }
    if (!tt_ascii_strncasecmp(head.c_str(), "file:", 5)) {   /* a file URL keeps its backslashes ("file://C:\\dir\\f.txt", Win11 26100) */
        std::string t;
        for (size_t a = 0;;) {
            size_t b = head.find('\\', a);
            t += tt_http_escape_path(head.substr(a, b == std::string::npos ? std::string::npos : b - a));
            if (b == std::string::npos) break;
            t += '\\';
            a = b + 1;
        }
        head.swap(t);
    } else head = tt_http_escape_path(head);
    return head + frag;
}
static WINAPI BOOL tt_InternetCanonicalizeUrlA(const char *in, char *out, DWORD *len, DWORD f)
{
    DWORD cap = 0;
    if (!in || !out || !len || !tt_mem_writable(len, sizeof *len) || !tt_peek_copy(&cap, len, sizeof cap) || cap == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    size_t inlen = 0;
    if (!tt_peek_len(in, &inlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!inlen && (f & 3u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string in_snap;
    if (!tt::try_str_reset_resize(in_snap, inlen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (inlen && !tt_peek_copy(&in_snap[0], in, inlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string s = canonical_url(in_snap, f);
    if (cap < s.size() + 1) {
        DWORD need = (DWORD)(s.size() + 1);
        (void)tt_poke_copy(len, &need, sizeof need);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(out, s.size() + 1) || !tt_mem_writable(len, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (!tt_poke_copy(out, s.c_str(), s.size() + 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD written = (DWORD)s.size();
    if (!tt_poke_copy(len, &written, sizeof written)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_InternetCanonicalizeUrlW(const WCHAR *in, WCHAR *out, DWORD *len, DWORD f)
{
    DWORD cap = 0;
    if (!in || !out || !len || !tt_mem_writable(len, sizeof *len) || !tt_peek_copy(&cap, len, sizeof cap) || cap == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    size_t inlen = 0;
    if (!tt_peek_len(in, &inlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string in_u8;
    bool oom = false;
    if (inlen && !w_to_u8_fallible(in, inlen, in_u8, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE;
    }
    std::string s = canonical_url(in_u8, f, true);
    tt::U16 w(s.c_str());
    size_t wl = w.c_str() ? tt_wcslen(w.c_str()) : 0;
    if (cap < wl + 1) {
        DWORD need = (DWORD)(wl + 1);
        (void)tt_poke_copy(len, &need, sizeof need);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    size_t copy_bytes = 0;
    WCHAR nul = 0;
    const void *src = w.c_str() ? (const void *)w.c_str() : (const void *)&nul;
    if (!tt::checked_mul(wl + 1, sizeof(WCHAR), &copy_bytes) ||
        !tt_mem_writable(out, copy_bytes) || !tt_mem_writable(len, sizeof(DWORD)) ||
        !tt_poke_copy(out, src, copy_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    DWORD written = (DWORD)wl;
    if (!tt_poke_copy(len, &written, sizeof written)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

/* ---- Auth, URL combine, Per-Site Cookies, Dial, Privacy & Request Locks ---- */
/* the Passport helper: FALSE, buffer and last error untouched (Win11 26100, wininet:1019/1022) */
static WINAPI BOOL tt_CreateMD5SSOHash(WCHAR *, WCHAR *, WCHAR *, BYTE *) { return FALSE; }

static std::string win_or_host_env(const char *name)
{
    if (char *v = tt_env_get(name)) {
        std::string r = v;
        free(v);
        if (!r.empty()) return r;
    }
    const char *e = getenv(name);
    return (e && *e) ? std::string(e) : std::string();
}

static WINAPI BOOL tt_DetectAutoProxyUrl(char *url_out, DWORD url_len, DWORD detect_flags)
{
    if (url_len == 0) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!url_out || (detect_flags & ~3u) || !tt_mem_writable(url_out, url_len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string env = win_or_host_env("TITANIA_WPAD_URL");
    if (env.empty()) env = win_or_host_env("WPAD_URL");
    if (env.empty()) env = win_or_host_env("AUTO_PROXY_URL");
    if (env.empty()) {
        tt_set_last_error(12180 /* ERROR_WINHTTP_AUTODETECTION_FAILED */);
        return FALSE;
    }
    size_t n = env.size();
    if (n + 1 > url_len) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    memcpy(url_out, env.c_str(), n + 1);
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_InternetInitializeAutoProxyDll(DWORD reserved)
{
    (void)reserved;
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_InternetCombineUrlW(const WCHAR *base, const WCHAR *rel, WCHAR *out, DWORD *len, DWORD flags)
{
    size_t n1 = 0, n2 = 0;
    if (!base || !rel || !len || !tt_mem_writable(len, sizeof *len) ||
        !tt_peek_len(base, &n1) || !tt_peek_len(rel, &n2)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (out && *len > 0) {
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)*len, sizeof(WCHAR), &bytes) || !tt_mem_writable(out, bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    typedef LONG (WINAPI *url_combine_w_t)(const WCHAR *, const WCHAR *, WCHAR *, DWORD *, DWORD);
    auto fn = (url_combine_w_t)TT_CACHED_BUILTIN("shlwapi", "UrlCombineW");
    if (!fn) { tt_set_last_error(ERROR_INTERNET_INTERNAL_ERROR); return FALSE; }
    LONG hr = fn(base, rel, out, len, flags ^ 0x20000000u /* ICU_NO_ENCODE */);
    if (hr == (LONG)0x80004003u /* E_POINTER */) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (hr != 0) { tt_set_last_error(ERROR_INTERNET_INVALID_URL); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_InternetCombineUrlA(const char *base, const char *rel, char *out, DWORD *len, DWORD flags)
{
    size_t n1 = 0, n2 = 0;
    if (!base || !rel || !len || !tt_mem_writable(len, sizeof *len) ||
        !tt_peek_len(base, &n1) || !tt_peek_len(rel, &n2)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (out && *len > 0 && !tt_mem_writable(out, *len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    typedef LONG (WINAPI *url_combine_a_t)(const char *, const char *, char *, DWORD *, DWORD);
    auto fn = (url_combine_a_t)TT_CACHED_BUILTIN("shlwapi", "UrlCombineA");
    if (!fn) { tt_set_last_error(ERROR_INTERNET_INTERNAL_ERROR); return FALSE; }
    LONG hr = fn(base, rel, out, len, flags ^ 0x20000000u /* ICU_NO_ENCODE */);
    if (hr == (LONG)0x80004003u /* E_POINTER */) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (hr != 0) { tt_set_last_error(ERROR_INTERNET_INVALID_URL); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

namespace {
pthread_mutex_t g_persite_mu = PTHREAD_MUTEX_INITIALIZER;
std::map<std::string, DWORD> *g_persite_cookies = nullptr;
uint64_t g_persite_gen = 1;
uint64_t g_persite_cur_gen = 0;
ULONG g_persite_cur_idx = 0;
std::map<std::string, DWORD>::const_iterator g_persite_cur_it;

std::string norm_site_host(const std::string &in)
{
    size_t b = 0, e = in.size();
    while (b < e && isspace((unsigned char)in[b])) b++;
    while (e > b && isspace((unsigned char)in[e - 1])) e--;
    std::string s = in.substr(b, e - b);
    for (char &c : s) c = (char)tt_ascii_tolower((unsigned char)c);
    return s;
}

pthread_mutex_t g_dial_mu = PTHREAD_MUTEX_INITIALIZER;
std::map<std::string, DWORD> *g_dial_states = nullptr;
std::set<DWORD_PTR> *g_dial_conns = nullptr;
DWORD_PTR g_dial_next = 0x100;

struct ReqLockRec {
    inet *h = nullptr;
    std::string cache_url;
    uint64_t cache_entry_id = 0;
};
pthread_mutex_t g_reqlock_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, ReqLockRec> *g_req_locks = nullptr;
uintptr_t g_reqlock_next = 0x50000;

pthread_mutex_t g_priv_mu = PTHREAD_MUTEX_INITIALIZER;
struct PrivacyPref { DWORD tmpl = 0; std::string custom; };
std::map<uint64_t, PrivacyPref> *g_priv_prefs = nullptr;
} // namespace

static WINAPI BOOL tt_InternetClearAllPerSiteCookieDecisions(void)
{
    tt::ScopedLock lk(g_persite_mu);
    if (g_persite_cookies) { g_persite_cookies->clear(); ++g_persite_gen; }
    return TRUE;
}

static BOOL set_persite_decision(const std::string &host, DWORD decision)
{
    std::string k = norm_site_host(host);
    if (k.empty() || decision > 5u /* COOKIE_STATE_MAX */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_persite_mu);
    if (!g_persite_cookies) {
        if (decision == 0 /* COOKIE_STATE_UNKNOWN */) return TRUE;
        g_persite_cookies = new (std::nothrow) std::map<std::string, DWORD>();
        if (!g_persite_cookies) { lk.unlock(); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    if (decision == 0 /* COOKIE_STATE_UNKNOWN */) {
        if (g_persite_cookies->erase(k)) ++g_persite_gen;
    } else {
        auto it = g_persite_cookies->find(k);
        if (it == g_persite_cookies->end()) {
            if (!map_insert_oom_ok(*g_persite_cookies, k.size() + 32u)) {
                lk.unlock();
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            (*g_persite_cookies)[k] = decision;
            ++g_persite_gen;
        } else {
            it->second = decision;
        }
    }
    return TRUE;
}
static WINAPI BOOL tt_InternetSetPerSiteCookieDecisionA(const char *host, DWORD decision)
{
    std::string h;
    if (!host || !safe_a8(host, h)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return set_persite_decision(h, decision);
}
static WINAPI BOOL tt_InternetSetPerSiteCookieDecisionW(const WCHAR *host, DWORD decision)
{
    std::string h;
    if (!host || !safe_u8(host, h)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return set_persite_decision(h, decision);
}

static BOOL get_persite_decision(const std::string &host, ULONG *res)
{
    std::string k = norm_site_host(host);
    if (k.empty() || !res || !tt_mem_writable(res, sizeof *res)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD val = 0 /* COOKIE_STATE_UNKNOWN */;
    bool found = false;
    {
        tt::ScopedLock lk(g_persite_mu);
        if (g_persite_cookies) {
            auto it = g_persite_cookies->find(k);
            if (it != g_persite_cookies->end()) { val = it->second; found = true; }
        }
    }
    *res = val;
    if (!found) { tt_set_last_error(ERROR_NO_MORE_ITEMS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_InternetGetPerSiteCookieDecisionA(const char *host, ULONG *res)
{
    std::string h;
    if (!host || !safe_a8(host, h)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return get_persite_decision(h, res);
}
static WINAPI BOOL tt_InternetGetPerSiteCookieDecisionW(const WCHAR *host, ULONG *res)
{
    std::string h;
    if (!host || !safe_u8(host, h)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return get_persite_decision(h, res);
}

template <class C> static BOOL enum_persite_decision(C *site_out, ULONG *size_inout, ULONG *decision_out, ULONG idx)
{
    if (!size_inout || !tt_mem_writable(size_inout, sizeof *size_inout) ||
        !decision_out || !tt_mem_writable(decision_out, sizeof *decision_out)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string name;
    DWORD dec = 0;
    bool found = false;
    {
        tt::ScopedLock lk(g_persite_mu);
        if (g_persite_cookies && idx < g_persite_cookies->size()) {
            std::map<std::string, DWORD>::const_iterator it;
            if (g_persite_cur_gen == g_persite_gen && g_persite_cur_idx == idx) {
                it = g_persite_cur_it;
            } else if (g_persite_cur_gen == g_persite_gen && idx == g_persite_cur_idx + 1u) {
                it = std::next(g_persite_cur_it);
            } else if (g_persite_cur_gen == g_persite_gen && g_persite_cur_idx > 0 && idx == g_persite_cur_idx - 1u) {
                it = std::prev(g_persite_cur_it);
            } else {
                it = g_persite_cookies->begin();
                std::advance(it, idx);
            }
            g_persite_cur_gen = g_persite_gen;
            g_persite_cur_idx = idx;
            g_persite_cur_it = it;
            if (!tt::try_str_reserve(name, it->first.size())) {
                lk.unlock();
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            name.assign(it->first);
            dec = it->second;
            found = true;
        }
    }
    if (!found) { tt_set_last_error(ERROR_NO_MORE_ITEMS); return FALSE; }
    *decision_out = dec;
    if constexpr (std::is_same_v<C, char>) {
        std::string a = ua8(name);
        size_t need = a.size() + 1;
        if (!site_out || *size_inout < need) { *size_inout = (ULONG)need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(site_out, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        memcpy(site_out, a.c_str(), need);
        *size_inout = (ULONG)need;
        return TRUE;
    } else {
        std::vector<WCHAR> w = utf8_to_w(name);
        size_t need = w.size() + 1;
        if (!site_out || *size_inout < need) { *size_inout = (ULONG)need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(site_out, need * sizeof(WCHAR))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!w.empty()) memcpy(site_out, w.data(), w.size() * sizeof(WCHAR));
        site_out[w.size()] = 0;
        *size_inout = (ULONG)need;
        return TRUE;
    }
}
static WINAPI BOOL tt_InternetEnumPerSiteCookieDecisionA(char *site, ULONG *sz, ULONG *dec, ULONG idx) { return enum_persite_decision<char>(site, sz, dec, idx); }
static WINAPI BOOL tt_InternetEnumPerSiteCookieDecisionW(WCHAR *site, ULONG *sz, ULONG *dec, ULONG idx) { return enum_persite_decision<WCHAR>(site, sz, dec, idx); }

static WINAPI DWORD tt_InternetConfirmZoneCrossingA(HANDLE hwnd, char *prev, char *next, BOOL post)
{
    (void)hwnd; (void)post;
    size_t n1 = 0, n2 = 0;
    if ((prev && !tt_peek_len(prev, &n1)) || (next && !tt_peek_len(next, &n2))) return ERROR_INVALID_PARAMETER;
    return 0; /* ERROR_SUCCESS */
}
static WINAPI DWORD tt_InternetConfirmZoneCrossing(HANDLE hwnd, char *prev, char *next, BOOL post) { return tt_InternetConfirmZoneCrossingA(hwnd, prev, next, post); }
static WINAPI DWORD tt_InternetConfirmZoneCrossingW(HANDLE hwnd, WCHAR *prev, WCHAR *next, BOOL post)
{
    (void)hwnd; (void)post;
    size_t n1 = 0, n2 = 0;
    if ((prev && !tt_peek_len(prev, &n1)) || (next && !tt_peek_len(next, &n2))) return ERROR_INVALID_PARAMETER;
    return 0; /* ERROR_SUCCESS */
}

static WINAPI BOOL tt_InternetAutodial(DWORD flags, HANDLE hwnd)
{
    (void)hwnd;
    if (flags & ~0xFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (host_online()) { tt_set_last_error(0); return TRUE; }
    tt_set_last_error(ERROR_INTERNET_CANNOT_CONNECT);
    return FALSE;
}
static WINAPI BOOL tt_InternetAutodialHangup(DWORD reserved)
{
    if (reserved != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}
static DWORD internet_dial_impl(HANDLE hwnd, const std::string &conn, DWORD flags, DWORD_PTR *out_conn, DWORD reserved)
{
    (void)hwnd; (void)conn; (void)flags;
    if (reserved != 0 || !out_conn || !tt_mem_writable(out_conn, sizeof *out_conn)) return ERROR_INVALID_PARAMETER;
    if (!host_online()) { *out_conn = 0; return ERROR_INTERNET_CANNOT_CONNECT; }
    DWORD_PTR id = 0;
    {
        tt::ScopedLock lk(g_dial_mu);
        if (!g_dial_conns) g_dial_conns = new (std::nothrow) std::set<DWORD_PTR>();
        if (!g_dial_conns || !map_insert_oom_ok(*g_dial_conns)) {
            lk.unlock();
            *out_conn = 0;
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        id = ++g_dial_next;
        g_dial_conns->insert(id);
    }
    *out_conn = id;
    return 0;
}
static WINAPI DWORD tt_InternetDialA(HANDLE hwnd, char *conn, DWORD flags, DWORD_PTR *out_conn, DWORD reserved)
{
    std::string cs;
    if (!safe_a8(conn, cs, 512)) return ERROR_INVALID_PARAMETER;
    return internet_dial_impl(hwnd, cs, flags, out_conn, reserved);
}
static WINAPI DWORD tt_InternetDial(HANDLE hwnd, char *conn, DWORD flags, DWORD_PTR *out_conn, DWORD reserved)
{
    return tt_InternetDialA(hwnd, conn, flags, out_conn, reserved);
}
static WINAPI DWORD tt_InternetDialW(HANDLE hwnd, WCHAR *conn, DWORD flags, DWORD_PTR *out_conn, DWORD reserved)
{
    std::string cs;
    if (!safe_u8(conn, cs, 512)) return ERROR_INVALID_PARAMETER;
    return internet_dial_impl(hwnd, cs, flags, out_conn, reserved);
}
static WINAPI DWORD tt_InternetHangUp(DWORD_PTR conn, DWORD reserved)
{
    if (reserved != 0 || conn == 0) return ERROR_INVALID_PARAMETER;
    tt::ScopedLock lk(g_dial_mu);
    bool had = g_dial_conns && g_dial_conns->erase(conn) > 0;
    return had ? 0u : (DWORD)ERROR_INVALID_PARAMETER;
}
static BOOL set_dial_state_impl(const std::string &name, DWORD state, DWORD reserved)
{
    if (name.empty() || reserved != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::ScopedLock lk(g_dial_mu);
    if (!g_dial_states) g_dial_states = new (std::nothrow) std::map<std::string, DWORD>();
    if (!g_dial_states || (g_dial_states->find(name) == g_dial_states->end() &&
                           !map_insert_oom_ok(*g_dial_states, name.size() + 32u))) {
        lk.unlock();
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    (*g_dial_states)[name] = state;
    return TRUE;
}
static WINAPI BOOL tt_InternetSetDialStateA(const char *conn, DWORD state, DWORD reserved)
{
    std::string c;
    if (!conn || !safe_a8(conn, c)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return set_dial_state_impl(c, state, reserved);
}
static WINAPI BOOL tt_InternetSetDialState(const char *conn, DWORD state, DWORD reserved) { return tt_InternetSetDialStateA(conn, state, reserved); }
static WINAPI BOOL tt_InternetSetDialStateW(const WCHAR *conn, DWORD state, DWORD reserved)
{
    std::string c;
    if (!conn || !safe_u8(conn, c)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return set_dial_state_impl(c, state, reserved);
}
static WINAPI BOOL tt_InternetGoOnlineA(char *url, HANDLE hwnd, DWORD flags)
{
    (void)url; (void)hwnd;
    if (flags & ~3u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (host_online()) { tt_set_last_error(0); return TRUE; }
    tt_set_last_error(ERROR_INTERNET_CANNOT_CONNECT);
    return FALSE;
}
static WINAPI BOOL tt_InternetGoOnline(char *url, HANDLE hwnd, DWORD flags) { return tt_InternetGoOnlineA(url, hwnd, flags); }
static WINAPI BOOL tt_InternetGoOnlineW(WCHAR *url, HANDLE hwnd, DWORD flags) { (void)url; return tt_InternetGoOnlineA(nullptr, hwnd, flags); }

static WINAPI BOOL tt_InternetLockRequestFile(HANDLE hreq, HANDLE *out_lock)
{
    href h = get(hreq);
    if (!h) return FALSE;
    if (!out_lock || !tt_mem_writable(out_lock, sizeof *out_lock)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (h->kind != K_REQUEST && h->kind != K_FTP_FILE && h->kind != K_GOPHER_FILE) {
        tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE);
        return FALSE;
    }
    std::string cache_url;
    uint64_t cache_eid = 0;
    if (spool_active(h.get()) &&
        (h->kind != K_REQUEST || h->received.load(std::memory_order_acquire))) {
        ensure_request_datafile(h.get(), nullptr, &cache_url, &cache_eid, true);
    }
    uintptr_t lid = 0;
    {
        tt::ScopedLock lk(g_reqlock_mu);
        if (!g_req_locks) {
            g_req_locks = new (std::nothrow) std::unordered_map<uintptr_t, ReqLockRec>();
        }
        if (!g_req_locks || !tt::try_hash_insert_probe(*g_req_locks)) {
            lk.unlock();
            if (cache_eid) cache_unpin_request_lock(cache_url, cache_eid);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        h->req_locks.fetch_add(1, std::memory_order_relaxed);
        ref(h.get());
        lid = ++g_reqlock_next;
        (*g_req_locks)[lid] = ReqLockRec{ h.get(), std::move(cache_url), cache_eid };
    }
    *out_lock = (HANDLE)lid;
    return TRUE;
}
static WINAPI BOOL tt_InternetUnlockRequestFile(HANDLE lock_h)
{
    ReqLockRec rec;
    {
        tt::ScopedLock lk(g_reqlock_mu);
        if (g_req_locks) {
            auto it = g_req_locks->find((uintptr_t)lock_h);
            if (it != g_req_locks->end()) {
                rec = std::move(it->second);
                g_req_locks->erase(it);
            }
        }
    }
    if (!rec.h) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (rec.cache_entry_id) cache_unpin_request_lock(rec.cache_url, rec.cache_entry_id);
    rec.h->req_locks.fetch_sub(1, std::memory_order_relaxed);
    unref(rec.h);
    return TRUE;
}

/* InternetGetSecurityInfoByURL: the chain of the server's last TLS handshake in this process, built over the
 * certificates it sent (the caller frees it with CertFreeCertificateChain), and the handshake-time certificate
 * verification flags as Windows' undocumented _SECURITY_FLAG_CERT_* bits (set even when the request ignored them). */
static BOOL get_sec_info_by_url(const std::string &url, void **cert_chain, DWORD *sec_flags)
{
    if (!cert_chain && !sec_flags) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (cert_chain && !tt_mem_writable(cert_chain, sizeof *cert_chain)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (sec_flags && !tt_mem_writable(sec_flags, sizeof *sec_flags)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    SecEntry e;
    if (!sec_cache_find(url, e) || e.certs.empty()) { tt_set_last_error(12028 /* ERROR_INTERNET_ITEM_NOT_FOUND */); return FALSE; }
    if (!cert_chain && e.has_flags) {
        if (sec_flags) *sec_flags = e.sec_flags;
        tt_set_last_error(0);
        return TRUE;
    }
    using free_chain_t = void (WINAPI *)(const void *);
    const free_chain_t free_chain = (free_chain_t)TT_CACHED_BUILTIN("crypt32", "CertFreeCertificateChain");
    const cr::CERT_CONTEXT *leaf = nullptr;
    const void *chain = free_chain ? build_cert_chain(e.certs, &leaf) : nullptr;
    bool cn_bad = !e.has_flags && leaf && !cr::ssl_name_matches(leaf, https_host(url));
    if (leaf) cr::cert_free(leaf);
    if (!chain) { tt_set_last_error(ERROR_INTERNET_INTERNAL_ERROR); return FALSE; }
    if (sec_flags) {
        if (e.has_flags) {
            *sec_flags = e.sec_flags;
        } else {
            DWORD err;   /* CERT_CHAIN_CONTEXT.TrustStatus.dwErrorStatus */
            memcpy(&err, (const BYTE *)chain + 4, sizeof err);
            *sec_flags = (err & 0x1 /* NOT_TIME_VALID */ ? 0x04000000u /* _CERT_INVALID_DATE */ : 0) |
                         (err & 0x10020 /* UNTRUSTED_ROOT, PARTIAL_CHAIN */ ? 0x01000000u /* _CERT_INVALID_CA */ : 0) |
                         (err & 0x4 /* REVOKED */ ? 0x00800000u /* _CERT_REV_FAILED */ : 0) |
                         (cn_bad ? 0x02000000u /* _CERT_INVALID_CN */ : 0);
        }
    }
    if (cert_chain) *cert_chain = (void *)chain;
    else free_chain(chain);
    tt_set_last_error(0);
    return TRUE;
}
/* a DER certificate in cryptui's certificate dialog; false: not a certificate (CertCreateCertificateContext's
 * error is the last error). Closing the dialog is no failure. */
static bool view_cert_der(HANDLE hwnd, const void *der, size_t len)
{
    const cr::CERT_CONTEXT *c = cr::cert_create((const BYTE *)der, len);
    if (!c) return false;
    using view_t = BOOL (WINAPI *)(DWORD, const void *, HANDLE, const WCHAR *, DWORD, void *);
    if (auto view = (view_t)TT_CACHED_BUILTIN("cryptui", "CryptUIDlgViewContext")) view(1 /* CERT_STORE_CERTIFICATE_CONTEXT */, c, hwnd, nullptr, 0, nullptr);
    cr::cert_free(c);
    return true;
}
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

/* InternetShowSecurityInfoByURL: the certificate of the host's last TLS handshake in the certificate dialog */
static BOOL show_sec_info_by_url(const std::string &url, HANDLE hwnd)
{
    if (url.empty()) return FALSE; /* Win11 26100: empty URL returns FALSE without modifying LastError */
    SecEntry e;
    if (!sec_cache_find(url, e) || e.certs.empty()) { tt_set_last_error(12028 /* ERROR_INTERNET_ITEM_NOT_FOUND */); return FALSE; }
    if (!view_cert_der(hwnd, e.certs[0].data(), e.certs[0].size())) { tt_set_last_error(ERROR_INTERNET_INTERNAL_ERROR); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_InternetShowSecurityInfoByURLA(char *url, HANDLE hwnd)
{
    if (!url) { ULONG_PTR info[2] = { 0, 0 }; tt_RaiseException(0xC0000005u, 0, 2, info); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string su;
    if (!safe_a8(url, su)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return show_sec_info_by_url(su, hwnd);
}
static WINAPI BOOL tt_InternetShowSecurityInfoByURL(char *url, HANDLE hwnd) { return tt_InternetShowSecurityInfoByURLA(url, hwnd); }
static WINAPI BOOL tt_InternetShowSecurityInfoByURLW(WCHAR *url, HANDLE hwnd)
{
    if (!url) { ULONG_PTR info[2] = { 0, 0 }; tt_RaiseException(0xC0000005u, 0, 2, info); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string su;
    if (!safe_u8(url, su)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return show_sec_info_by_url(su, hwnd);
}
static WINAPI BOOL tt_InternetGetSecurityInfoByURLA(char *url, void **cert_chain, DWORD *sec_flags)
{
    std::string su;
    if (!url || !safe_a8(url, su)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return get_sec_info_by_url(su, cert_chain, sec_flags);
}
static WINAPI BOOL tt_InternetGetSecurityInfoByURL(char *url, void **cert_chain, DWORD *sec_flags) { return tt_InternetGetSecurityInfoByURLA(url, cert_chain, sec_flags); }
static WINAPI BOOL tt_InternetGetSecurityInfoByURLW(const WCHAR *url, void **cert_chain, DWORD *sec_flags)
{
    std::string su;
    if (!url || !safe_u8(url, su)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return get_sec_info_by_url(su, cert_chain, sec_flags);
}

static WINAPI BOOL tt_IsHostInProxyBypassList(int scheme, const char *host, DWORD host_len)
{
    if (scheme < 1 || scheme > 4) { tt_set_last_error(ERROR_INTERNET_UNRECOGNIZED_SCHEME); return FALSE; }
    if (!host) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t n = 0;
    if (host_len > 0) {
        n = (size_t)host_len;
    } else {
        if (!tt_peek_len(host, &n) || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    tt::TryBuf tb;
    std::string h;
    bool oom = false;
    if (!a_raw_buf(host, n, tb, &oom) || !try_buf_to_str(tb, h, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (host_len > 0 && memchr(h.data(), 0, h.size()) != nullptr) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (h.find('\\') != std::string::npos || h.find(':') != std::string::npos) {
        if (h != "::1" && h != "[::1]") { tt_set_last_error(ERROR_INTERNET_INVALID_URL); return FALSE; }
    }
    for (char &c : h) c = (char)tt_ascii_tolower((unsigned char)c);
    if (h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "[::1]") return TRUE;
    std::string np_s = win_or_host_env("no_proxy");
    if (np_s.empty()) np_s = win_or_host_env("NO_PROXY");
    return tt_proxy_bypassed(h, np_s, true, true) ? TRUE : FALSE;
}

static WINAPI DWORD tt_PrivacySetZonePreferenceW(DWORD zone, DWORD type, DWORD tmpl, const WCHAR *pref)
{
    uint64_t key = ((uint64_t)zone << 32) | (uint64_t)type;
    std::string custom;
    if (pref && !safe_u8(pref, custom)) return ERROR_INVALID_PARAMETER;
    tt::ScopedLock lk(g_priv_mu);
    if (!g_priv_prefs) {
        g_priv_prefs = new (std::nothrow) std::map<uint64_t, PrivacyPref>();
    }
    if (!g_priv_prefs || (g_priv_prefs->find(key) == g_priv_prefs->end() && !map_insert_oom_ok(*g_priv_prefs)))
        return ERROR_NOT_ENOUGH_MEMORY;
    (*g_priv_prefs)[key] = { tmpl, std::move(custom) };
    return 0;
}

static WINAPI DWORD tt_PrivacyGetZonePreferenceW(DWORD zone, DWORD type, DWORD *tmpl, WCHAR *buf, DWORD *buflen)
{
    if (tmpl && !tt_mem_writable(tmpl, sizeof *tmpl)) return ERROR_INVALID_PARAMETER;
    if (buflen && !tt_mem_writable(buflen, sizeof *buflen)) return ERROR_INVALID_PARAMETER;
    uint64_t key = ((uint64_t)zone << 32) | (uint64_t)type;
    PrivacyPref p;
    p.tmpl = 3 /* PRIVACY_TEMPLATE_MEDIUM */;
    {
        tt::ScopedLock lk(g_priv_mu);
        if (g_priv_prefs) {
            auto it = g_priv_prefs->find(key);
            if (it != g_priv_prefs->end()) p = it->second;
        }
    }
    if (tmpl) *tmpl = p.tmpl;
    if (buflen) {
        std::vector<WCHAR> w = utf8_to_w(p.custom);
        size_t need = w.size() + 1;
        if (!buf || *buflen < need) { *buflen = (DWORD)need; return ERROR_MORE_DATA; }
        if (!tt_mem_writable(buf, need * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
        if (!w.empty()) memcpy(buf, w.data(), w.size() * sizeof(WCHAR));
        buf[w.size()] = 0;
        *buflen = (DWORD)need;
    }
    return 0;
}

static WINAPI BOOL tt_ResumeSuspendedDownload(HANDLE hreq, DWORD err)
{
    (void)err;
    href h = get(hreq, K_REQUEST);
    if (!h) return FALSE;
    return TRUE;
}
/* InternetQueryFortezzaStatus: Win11 26100 legacy stub fails with ERROR_CALL_NOT_IMPLEMENTED without touching *status */
static WINAPI BOOL tt_InternetQueryFortezzaStatus(DWORD *status, DWORD_PTR reserved)
{
    (void)status; (void)reserved;
    tt_set_last_error(120 /* ERROR_CALL_NOT_IMPLEMENTED */);
    return FALSE;
}
static WINAPI DWORD tt_ShowClientAuthCerts(HANDLE parent)
{
    if (parent) {
        using is_win_t = BOOL (WINAPI *)(HANDLE);
        auto is_win = (is_win_t)TT_CACHED_BUILTIN("user32", "IsWindow");
        if (is_win && !is_win(parent)) {
            tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
            return 1400;
        }
    }
    using open_store_t = void *(WINAPI *)(ULONG_PTR, const WCHAR *);
    using enum_cert_t = const void *(WINAPI *)(void *, const void *);
    using close_store_t = BOOL (WINAPI *)(void *, DWORD);
    auto open_store = (open_store_t)TT_CACHED_BUILTIN("crypt32", "CertOpenSystemStoreW");
    auto enum_cert = (enum_cert_t)TT_CACHED_BUILTIN("crypt32", "CertEnumCertificatesInStore");
    auto close_store = (close_store_t)TT_CACHED_BUILTIN("crypt32", "CertCloseStore");
    if (open_store && enum_cert && close_store) {
        static const char16_t my_store[] = u"MY";
        if (void *store = open_store(0, (const WCHAR *)my_store)) {
            const void *cert = nullptr;
            while ((cert = enum_cert(store, cert)) != nullptr) {
                /* Enumerate client-auth candidates in MY store; headless runtime selects default. */
            }
            close_store(store, 0);
        }
    }
    tt_set_last_error(0);
    return 0;
}
/* ShowX509EncodedCertificate: returns an error code (0: shown), not a BOOL */
static WINAPI DWORD tt_ShowX509EncodedCertificate(HANDLE parent, const BYTE *cert, DWORD len)
{
    if (!cert || !len || !tt_mem_readable(cert, len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return ERROR_INVALID_PARAMETER; }
    return view_cert_der(parent, cert, len) ? 0 : tt_get_last_error();
}
/* ParseX509EncodedCertificateForListBoxEntry: Win11 26100 legacy stub returns ERROR_CALL_NOT_IMPLEMENTED (120) */
static WINAPI DWORD tt_ParseX509EncodedCertificateForListBoxEntry(const BYTE *cert, DWORD len, char *out, DWORD *out_len)
{
    (void)cert; (void)len; (void)out; (void)out_len;
    tt_set_last_error(120 /* ERROR_CALL_NOT_IMPLEMENTED */);
    return 120 /* ERROR_CALL_NOT_IMPLEMENTED */;
}

/* ---- FTP APIs (RFC 959 over POSIX TCP sockets) ---- */
namespace {
struct Win32FindDataA {
    DWORD dwFileAttributes;
    WinFT ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    char cFileName[MAX_PATH];
    char cAlternateFileName[14];
};
struct Win32FindDataW {
    DWORD dwFileAttributes;
    WinFT ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    WCHAR cFileName[MAX_PATH];
    WCHAR cAlternateFileName[14];
};
static_assert(sizeof(Win32FindDataA) == 320, "WIN32_FIND_DATAA");
static_assert(sizeof(Win32FindDataW) == 592, "WIN32_FIND_DATAW");

constexpr size_t GOPHER_DISP_MAX = 128;
constexpr size_t GOPHER_LOC_MAX  = 653;
struct GopherFindDataA {
    char DisplayString[GOPHER_DISP_MAX + 1];
    DWORD GopherType;
    DWORD SizeLow;
    DWORD SizeHigh;
    WinFT LastModificationTime;
    char Locator[GOPHER_LOC_MAX + 1];
};
struct GopherFindDataW {
    WCHAR DisplayString[GOPHER_DISP_MAX + 1];
    DWORD GopherType;
    DWORD SizeLow;
    DWORD SizeHigh;
    WinFT LastModificationTime;
    WCHAR Locator[GOPHER_LOC_MAX + 1];
};

template <class C> bool fill_ftp_find(const FtpFindItem &it, void *dst)
{
    if constexpr (std::is_same_v<C, char>) {
        Win32FindDataA fd{};
        fd.dwFileAttributes = it.attrs;
        fd.ftLastWriteTime = it.mtime;
        fd.nFileSizeLow = (DWORD)(it.size & 0xFFFFFFFFu);
        fd.nFileSizeHigh = (DWORD)(it.size >> 32);
        std::string a = ua8(it.name);
        size_t n = std::min(a.size(), (size_t)MAX_PATH - 1);
        if (n) memcpy(fd.cFileName, a.data(), n);
        fd.cFileName[n] = 0;
        return tt_poke_copy(dst, &fd, sizeof fd);
    } else {
        Win32FindDataW fd{};
        fd.dwFileAttributes = it.attrs;
        fd.ftLastWriteTime = it.mtime;
        fd.nFileSizeLow = (DWORD)(it.size & 0xFFFFFFFFu);
        fd.nFileSizeHigh = (DWORD)(it.size >> 32);
        std::vector<WCHAR> w = utf8_to_w(it.name);
        size_t n = std::min(w.size(), (size_t)MAX_PATH - 1);
        if (n) memcpy(fd.cFileName, w.data(), n * sizeof(WCHAR));
        fd.cFileName[n] = 0;
        return tt_poke_copy(dst, &fd, sizeof fd);
    }
}

template <class C> bool fill_gopher_find(const GopherFindItem &it, void *dst)
{
    if constexpr (std::is_same_v<C, char>) {
        GopherFindDataA gd{};
        std::string d = ua8(it.display), l = ua8(it.locator);
        size_t dn = std::min(d.size(), GOPHER_DISP_MAX);
        if (dn) memcpy(gd.DisplayString, d.data(), dn);
        gd.GopherType = it.gopher_type;
        gd.SizeLow = (DWORD)(it.size & 0xFFFFFFFFu);
        gd.SizeHigh = (DWORD)(it.size >> 32);
        gd.LastModificationTime = it.mtime;
        size_t ln = std::min(l.size(), GOPHER_LOC_MAX);
        if (ln) memcpy(gd.Locator, l.data(), ln);
        return tt_poke_copy(dst, &gd, sizeof gd);
    } else {
        GopherFindDataW gd{};
        std::vector<WCHAR> dw = utf8_to_w(it.display), lw = utf8_to_w(it.locator);
        size_t dn = std::min(dw.size(), GOPHER_DISP_MAX);
        if (dn) memcpy(gd.DisplayString, dw.data(), dn * sizeof(WCHAR));
        gd.GopherType = it.gopher_type;
        gd.SizeLow = (DWORD)(it.size & 0xFFFFFFFFu);
        gd.SizeHigh = (DWORD)(it.size >> 32);
        gd.LastModificationTime = it.mtime;
        size_t ln = std::min(lw.size(), GOPHER_LOC_MAX);
        if (ln) memcpy(gd.Locator, lw.data(), ln * sizeof(WCHAR));
        return tt_poke_copy(dst, &gd, sizeof gd);
    }
}

href get_ftp_connect(HANDLE c)
{
    href ch = get(c, K_CONNECT);
    if (!ch) return {};
    if (ch->service != 1 /* INTERNET_SERVICE_FTP */) {
        tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE);
        return {};
    }
    return ch;
}

bool ftp_set_type(inet *ch, DWORD flags)
{
    bool ascii = (flags & 0x3u) == 1u; /* FTP_TRANSFER_TYPE_ASCII = 1, BINARY = 2 */
    std::string rep;
    int code = ftp_send_cmd(ch, ascii ? "TYPE A" : "TYPE I", rep);
    return code >= 200 && code < 300;
}

BOOL ftp_simple_cmd(HANDLE c, const std::string &cmd)
{
    if (cmd.empty() || has_crlf(cmd)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    href ch = get_ftp_connect(c);
    if (!ch) return FALSE;
    FtpCtrlLease lease;
    if (!lease.acquire(ch.get())) return FALSE;
    std::string rep;
    int code = ftp_send_cmd(ch.get(), cmd, rep);
    lease.release();
    if (code >= 200 && code < 300) return TRUE;
    if (code >= 0) { set_last_resp(ERROR_INTERNET_EXTENDED_ERROR, rep); tt_set_last_error(ERROR_INTERNET_EXTENDED_ERROR); }
    return FALSE;
}

BOOL ftp_command_impl(HANDLE c, BOOL expect_resp, DWORD flags, const std::string &cmd, DWORD_PTR ctx, HANDLE *out_h, inet **created_out)
{
    *created_out = nullptr;
    href ch = get_ftp_connect(c);
    if (!ch) return FALSE;
    if (cmd.empty() || has_crlf(cmd)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (out_h) {
        HANDLE null_h = nullptr;
        if (!tt_probe_poke_copy(out_h, &null_h, sizeof null_h)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    FtpCtrlLease lease;
    if (!lease.acquire(ch.get())) return FALSE;
    int data_fd = -1;
    if (expect_resp) {
        ftp_set_type(ch.get(), flags);
        data_fd = ftp_open_pasv(ch.get());
        if (data_fd < 0) return FALSE;
    }
    std::string rep;
    int code = ftp_send_cmd(ch.get(), cmd, rep);
    bool active = expect_resp && code >= 100 && code < 300;
    if (expect_resp) {
        if (active) {
            href fh = create(K_FTP_FILE, ch.get(), ctx);
            if (!fh) { close(data_fd); lease.release(false, false); return FALSE; }
            fh->flags = flags;
            fh->data_fd = data_fd;
            fh->data_write = false;
            void *ret = publish(fh.get());
            if (!ret) { lease.release(false, false); return FALSE; }
            lease.release(true, false);
            *created_out = fh.release();
            return TRUE;
        }
        lease.release(false, false);
        close(data_fd);
        if (code >= 0) { set_last_resp(ERROR_INTERNET_EXTENDED_ERROR, rep); tt_set_last_error(ERROR_INTERNET_EXTENDED_ERROR); }
        return FALSE;
    }
    lease.release(false, false);
    if (code >= 200 && code < 300) return TRUE;
    if (code >= 0) { set_last_resp(ERROR_INTERNET_EXTENDED_ERROR, rep); tt_set_last_error(ERROR_INTERNET_EXTENDED_ERROR); }
    return FALSE;
}

template <class C> BOOL ftp_get_cwd_impl(HANDLE c, C *buf, DWORD *len)
{
    href ch = get_ftp_connect(c);
    if (!ch) return FALSE;
    DWORD cap = 0;
    if (!len || !tt_mem_writable(len, sizeof *len) || !tt_peek_copy(&cap, len, sizeof cap)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    FtpCtrlLease lease;
    if (!lease.acquire(ch.get())) return FALSE;
    std::string rep;
    int code = ftp_send_cmd(ch.get(), "PWD", rep);
    std::string cwd;
    {
        tt::ScopedLock lk(ch->mu);
        cwd = ch->ftp_cwd;
        if (code == 257) {
            size_t q1 = rep.find('"');
            size_t q2 = (q1 != std::string::npos) ? rep.find('"', q1 + 1) : std::string::npos;
            if (q1 != std::string::npos && q2 != std::string::npos && q2 > q1) {
                cwd = rep.substr(q1 + 1, q2 - q1 - 1);
                ch->ftp_cwd = cwd;
            }
        }
    }
    lease.release();
    if (code != 257) {
        if (code >= 0) { set_last_resp(ERROR_INTERNET_EXTENDED_ERROR, rep); tt_set_last_error(ERROR_INTERNET_EXTENDED_ERROR); }
        return FALSE;
    }
    if constexpr (std::is_same_v<C, char>) {
        std::string a = ua8(cwd);
        size_t need = a.size() + 1;
        if (!buf || cap < need) {
            tt_set_last_error(tt_poke(len, (DWORD)need) ? ERROR_INSUFFICIENT_BUFFER : ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_mem_writable(buf, need) || !tt_mem_writable(len, sizeof *len) ||
            !tt_poke_copy(buf, a.c_str(), need) || !tt_poke(len, (DWORD)a.size())) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return TRUE;
    } else {
        std::vector<WCHAR> w = utf8_to_w(cwd);
        size_t need = w.size() + 1;
        /* Per MSDN for FtpGetCurrentDirectoryW, input/success length is in TCHARs,
         * while on ERROR_INSUFFICIENT_BUFFER the required size is reported in bytes. */
        if (!buf || cap < need) {
            tt_set_last_error(tt_poke(len, (DWORD)(need * sizeof(WCHAR))) ? ERROR_INSUFFICIENT_BUFFER : ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        size_t copy_bytes = 0;
        if (!tt::checked_mul(need, sizeof(WCHAR), &copy_bytes) ||
            !tt_mem_writable(buf, copy_bytes) || !tt_mem_writable(len, sizeof *len)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        w.push_back(0);
        if (!tt_poke_copy(buf, w.data(), copy_bytes) || !tt_poke(len, (DWORD)(need - 1))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return TRUE;
    }
}

static bool ftp_parse_150_size(const std::string &rep, uint64_t &out)
{
    bool found = false;
    uint64_t best = 0;
    size_t pos = 0;
    while (pos < rep.size()) {
        size_t lp = rep.find('(', pos);
        if (lp == std::string::npos) break;
        pos = lp + 1;
        size_t i = pos;
        while (i < rep.size() && rep[i] == ' ') i++;
        if (i >= rep.size() || !isdigit((unsigned char)rep[i])) continue;
        uint64_t val = 0;
        bool ovf = false;
        while (i < rep.size() && isdigit((unsigned char)rep[i])) {
            unsigned d = (unsigned)(rep[i] - '0');
            if (val > (UINT64_MAX - d) / 10ull) { ovf = true; break; }
            val = val * 10ull + d;
            i++;
        }
        if (ovf) continue;
        size_t sp = i;
        while (i < rep.size() && rep[i] == ' ') i++;
        if (i == sp || i + 4 > rep.size() || tt_ascii_strncasecmp(rep.c_str() + i, "byte", 4) != 0) continue;
        i += 4;
        if (i < rep.size() && (rep[i] == 's' || rep[i] == 'S')) i++;
        while (i < rep.size() && rep[i] == ' ') i++;
        if (i < rep.size() && rep[i] == ')') {
            best = val;
            found = true;
        }
    }
    if (found) out = best;
    return found;
}

inet *ftp_open_file_impl(HANDLE c, const std::string &remote, DWORD access, DWORD flags, DWORD_PTR ctx)
{
    href ch = get_ftp_connect(c);
    if (!ch) return nullptr;
    if (remote.empty() || has_crlf(remote)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    bool is_read = (access & 0x80000000u /* GENERIC_READ */) != 0;
    bool is_write = (access & 0x40000000u /* GENERIC_WRITE */) != 0;
    if (is_read == is_write) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    FtpCtrlLease lease;
    if (!lease.acquire(ch.get())) return nullptr;
    ftp_set_type(ch.get(), flags);
    uint64_t fsz = 0;
    bool has_sz = false;
    std::string rep;
    if (is_read) {
        if (ftp_send_cmd(ch.get(), "SIZE " + remote, rep) == 213 && rep.size() > 4) {
            { tt::KeepErrno ke; fsz = strtoull(rep.c_str() + 4, nullptr, 10); }
            has_sz = true;
        }
    }
    int dfd = ftp_open_pasv(ch.get());
    if (dfd < 0) return nullptr;
    int code = ftp_send_cmd(ch.get(), (is_read ? "RETR " : "STOR ") + remote, rep);
    bool ok = code >= 100 && code < 300;
    if (!ok) {
        lease.release(false, false);
        close(dfd);
        if (code >= 0) { set_last_resp(ERROR_INTERNET_EXTENDED_ERROR, rep); tt_set_last_error(ERROR_INTERNET_EXTENDED_ERROR); }
        return nullptr;
    }
    if (is_read && !has_sz && code == 150 && ftp_parse_150_size(rep, fsz))
        has_sz = true;
    href fh = create(K_FTP_FILE, ch.get(), ctx);
    if (!fh) { lease.release(false, false); close(dfd); return nullptr; }
    fh->flags = flags;
    {
        WORD port = ch->port ? ch->port : 21;
        std::string host = ch->host.find(':') != std::string::npos && ch->host[0] != '[' ? "[" + ch->host + "]" : ch->host;
        std::string path = remote[0] == '/' ? remote : "/" + remote;
        fh->url = std::string("ftp://") + host + (port == 21 ? "" : ":" + std::to_string(port)) + path;
    }
    fh->data_fd = dfd;
    fh->data_write = is_write;
    fh->ftp_file_size = fsz;
    fh->ftp_size_known = has_sz;
    void *ret = publish(fh.get());
    if (!ret) { lease.release(false, false); return nullptr; }
    lease.release(true, false);
    return fh.release();
}

template <class C> inet *ftp_find_first_impl(HANDLE c, const std::string &search, void *find_data, DWORD flags, DWORD_PTR ctx)
{
    (void)flags;
    href ch = get_ftp_connect(c);
    if (!ch) return nullptr;
    if (has_crlf(search)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    size_t fdsz = std::is_same_v<C, char> ? sizeof(Win32FindDataA) : sizeof(Win32FindDataW);
    if (!find_data || !tt_mem_writable(find_data, fdsz)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    FtpCtrlLease lease;
    if (!lease.acquire(ch.get())) return nullptr;
    ftp_set_type(ch.get(), 1 /* ASCII */);
    int dfd = ftp_open_pasv(ch.get());
    if (dfd < 0) return nullptr;
    std::string cmd = search.empty() ? "LIST" : ("LIST " + search);
    std::string rep;
    int code = ftp_send_cmd(ch.get(), cmd, rep);
    if (code < 100 || code >= 300) {
        close(dfd);
        lease.release();
        if (code >= 0) { set_last_resp(ERROR_INTERNET_EXTENDED_ERROR, rep); tt_set_last_error(ERROR_INTERNET_EXTENDED_ERROR); }
        return nullptr;
    }
    bool closing = false;
    {
        tt::ScopedLock lk(ch->mu);
        ch->ftp_list_fd = dfd;
        closing = ch->io_closing;
    }
    tt::TryBuf listing;
    bool list_oom = false;
    if (!closing) {
        std::unique_ptr<char[]> heap(new (std::nothrow) char[65536]);
        char stk[2048];
        char *tmp = heap ? heap.get() : stk;
        size_t tsz = heap ? 65536 : sizeof stk;
        int rm = inet_recv_timeout_ms(ch.get());
        for (;;) {
            ssize_t r = tcp_recv_some(dfd, tmp, tsz, 0, rm);
            if (r <= 0) break;
            if (!listing.append(tmp, (size_t)r)) { list_oom = true; break; }
        }
    }
    {
        tt::ScopedLock lk(ch->mu);
        ch->ftp_list_fd = -1;
        closing = closing || ch->io_closing;
    }
    { tt::KeepErrno ke; close(dfd); }
    if (closing) {
        lease.release();
        tt_set_last_error(ERROR_FTP_DROPPED);
        return nullptr;
    }
    ftp_read_reply(ch.get(), rep);
    lease.release();
    if (list_oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }

    std::vector<FtpFindItem> items;
    const char *ldata = listing.data();
    size_t lsz = listing.size(), pos = 0;
    while (pos < lsz) {
        const char *nl = (const char *)memchr(ldata + pos, '\n', lsz - pos);
        size_t end = nl ? (size_t)(nl - ldata) : lsz;
        ftp_parse_list_line(std::string(ldata + pos, end - pos), items);
        if (!nl) break;
        pos = end + 1;
    }
    if (items.empty()) {
        tt_set_last_error(ERROR_NO_MORE_ITEMS);
        return nullptr;
    }
    if (!fill_ftp_find<C>(items[0], find_data)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    href fh = create(K_FTP_FIND, ch.get(), ctx);
    if (!fh) return nullptr;
    fh->ftp_items = std::move(items);
    fh->find_pos = 1;
    void *ret = publish(fh.get());
    if (!ret) return nullptr;
    return fh.release();
}

struct FtpXferCtx {
    std::string local_unix, beside;
    int lfd = -1;
    char *heap = nullptr;
    inet *fref = nullptr;
    ~FtpXferCtx()
    {
        if (lfd >= 0) close(lfd);
        delete[] heap;
        unref(fref);
    }
};
BOOL ftp_get_file_impl(HANDLE c, const std::string &remote, const std::string &local_win, BOOL fail_if_exists, DWORD flags, DWORD_PTR ctx)
{
    if (!get_ftp_connect(c)) return FALSE;
    if (remote.empty() || local_win.empty() || has_crlf(remote)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto *gx = new (std::nothrow) FtpXferCtx();
    if (!gx) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::CallRefs refs;
    refs.hold(gx, [](void *p) { delete static_cast<FtpXferCtx *>(p); });
    char *u = tt_win_to_unix(local_win.c_str());
    if (!u) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    gx->local_unix = u;
    free(u);

    if (fail_if_exists) {
        tt::KeepErrno ke;
        struct stat st;
        if (lstat(gx->local_unix.c_str(), &st) == 0) {
            tt_set_last_error(ERROR_FILE_EXISTS);
            return FALSE;
        }
    }

    /* Open remote FTP file BEFORE opening/truncating the local file so remote failures
     * (e.g., 550 Not Found) never clobber an existing local file. */
    HANDLE fh = finish_created(ftp_open_file_impl(c, remote, 0x80000000u /* GENERIC_READ */, flags, ctx));
    if (!fh) return FALSE;
    gx->fref = get(fh, K_FTP_FILE).release();

    int open_errno = 0;
    bool ok_file = false;
    {
        tt::KeepErrno ke;
        int oflags = O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | (fail_if_exists ? O_EXCL : 0);
        gx->lfd = fail_if_exists ? -1 : tt_save_beside(gx->local_unix, gx->beside);
        if (gx->lfd < 0) do { gx->lfd = open(gx->local_unix.c_str(), oflags, 0644); } while (gx->lfd < 0 && errno == EINTR);
        if (gx->lfd < 0) {
            open_errno = errno;
        } else {
            struct stat lst;
            ok_file = (fstat(gx->lfd, &lst) == 0 && S_ISREG(lst.st_mode));
            if (ok_file && !fail_if_exists) {
                if (tt_ftruncate_eintr(gx->lfd, 0) != 0) ok_file = false;
            }
            if (!ok_file) {
                close(gx->lfd); gx->lfd = -1;
            } else {
                int lfl = fcntl(gx->lfd, F_GETFL, 0);
                if (lfl >= 0 && (lfl & O_NONBLOCK)) (void)fcntl(gx->lfd, F_SETFL, lfl & ~O_NONBLOCK);
            }
        }
    }
    if (gx->lfd < 0) {
        tt_InternetCloseHandle(fh);
        tt_set_last_error(open_errno == EEXIST ? ERROR_FILE_EXISTS : ERROR_ACCESS_DENIED);
        return FALSE;
    }

    gx->heap = new (std::nothrow) char[65536];
    char stk[2048];
    char *buf = gx->heap ? gx->heap : stk;
    DWORD bsz = gx->heap ? 65536u : (DWORD)sizeof stk;
    bool ok = true;
    DWORD fail_err = 0;
    for (;;) {
        DWORD got = 0;
        if (!tt_InternetReadFile(fh, buf, bsz, &got)) {
            fail_err = tt_get_last_error();
            ok = false;
            break;
        }
        if (got == 0) break;
        {
            tt::KeepErrno ke;
            size_t off = 0;
            while (off < got) {
                ssize_t w = write(gx->lfd, buf + off, got - off);
                if (w < 0) {
                    if (errno == EINTR) continue;
                    fail_err = ERROR_WRITE_FAULT;
                    ok = false;
                    break;
                }
                if (w == 0) {
                    fail_err = ERROR_WRITE_FAULT;
                    ok = false;
                    break;
                }
                off += (size_t)w;
            }
        }
        if (!ok) break;
    }
    tt_InternetCloseHandle(fh);
    {
        tt::KeepErrno ke;
        int cfd = gx->lfd; gx->lfd = -1;
        if (close(cfd) && ok) { ok = false; fail_err = ERROR_WRITE_FAULT; }
        if (ok && gx->fref && gx->fref->ftp_close_code != 0 && (gx->fref->ftp_close_code < 200 || gx->fref->ftp_close_code >= 300)) {
            ok = false;
            fail_err = (gx->fref->ftp_close_code < 0) ? ERROR_FTP_DROPPED : ERROR_INTERNET_EXTENDED_ERROR;
        }
        if (ok && !gx->beside.empty() && rename(gx->beside.c_str(), gx->local_unix.c_str())) { ok = false; fail_err = ERROR_WRITE_FAULT; }
        if (!ok)
            unlink(gx->beside.empty() ? gx->local_unix.c_str() : gx->beside.c_str());
    }
    if (!ok) {
        tt_set_last_error(fail_err ? fail_err : ERROR_FTP_DROPPED);
        return FALSE;
    }
    return TRUE;
}

BOOL ftp_put_file_impl(HANDLE c, const std::string &local_win, const std::string &remote, DWORD flags, DWORD_PTR ctx)
{
    if (!get_ftp_connect(c)) return FALSE;
    if (remote.empty() || local_win.empty() || has_crlf(remote)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto *px = new (std::nothrow) FtpXferCtx();
    if (!px) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::CallRefs refs;
    refs.hold(px, [](void *p) { delete static_cast<FtpXferCtx *>(p); });
    char *u = tt_win_to_unix(local_win.c_str());
    if (!u) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    px->local_unix = u;
    free(u);

    {
        tt::KeepErrno ke;
        do { px->lfd = open(px->local_unix.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC); } while (px->lfd < 0 && errno == EINTR);
        if (px->lfd < 0) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
        struct stat st;
        if (fstat(px->lfd, &st) != 0 || !S_ISREG(st.st_mode)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        int fl = fcntl(px->lfd, F_GETFL, 0);
        if (fl >= 0 && (fl & O_NONBLOCK)) fcntl(px->lfd, F_SETFL, fl & ~O_NONBLOCK);
    }

    HANDLE fh = finish_created(ftp_open_file_impl(c, remote, 0x40000000u /* GENERIC_WRITE */, flags, ctx));
    if (!fh) {
        DWORD err = tt_get_last_error();
        tt_set_last_error(err);
        return FALSE;
    }
    px->fref = get(fh, K_FTP_FILE).release();
    px->heap = new (std::nothrow) char[65536];
    char stk[2048];
    char *buf = px->heap ? px->heap : stk;
    size_t bsz = px->heap ? 65536 : sizeof stk;
    bool ok = true;
    DWORD fail_err = 0;
    for (;;) {
        ssize_t r;
        { tt::KeepErrno ke; do { r = read(px->lfd, buf, bsz); } while (r < 0 && errno == EINTR); }
        if (r < 0) { fail_err = ERROR_INVALID_DATA; ok = false; break; }
        if (r == 0) break;
        DWORD wr = 0;
        if (!tt_InternetWriteFile(fh, buf, (DWORD)r, &wr) || wr != (DWORD)r) {
            fail_err = tt_get_last_error();
            ok = false;
            break;
        }
    }
    { tt::KeepErrno ke; close(px->lfd); px->lfd = -1; }
    tt_InternetCloseHandle(fh);
    if (ok && px->fref && px->fref->ftp_close_code != 0 && (px->fref->ftp_close_code < 200 || px->fref->ftp_close_code >= 300)) {
        ok = false;
        fail_err = (px->fref->ftp_close_code < 0) ? ERROR_FTP_DROPPED : ERROR_INTERNET_EXTENDED_ERROR;
    }
    if (!ok) {
        tt_set_last_error(fail_err ? fail_err : ERROR_FTP_DROPPED);
        return FALSE;
    }
    return TRUE;
}
} // namespace

static WINAPI BOOL tt_FtpCommandA(HANDLE c, BOOL expect_resp, DWORD flags, const char *cmd, DWORD_PTR ctx, HANDLE *out_h)
{
    inet *created_h = nullptr;
    BOOL ok = FALSE;
    {
        if (!get_ftp_connect(c)) return FALSE;
        std::string s;
        if (!cmd || !safe_a8(cmd, s)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        ok = ftp_command_impl(c, expect_resp, flags, s, ctx, out_h, &created_h);
    }
    if (created_h) {
        void *ret = finish_created(created_h);
        if (!out_h || !tt_probe_poke_copy(out_h, &ret, sizeof ret)) {
            tt_InternetCloseHandle(ret);
            if (out_h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        }
    }
    return ok;
}
static WINAPI BOOL tt_FtpCommandW(HANDLE c, BOOL expect_resp, DWORD flags, const WCHAR *cmd, DWORD_PTR ctx, HANDLE *out_h)
{
    inet *created_h = nullptr;
    BOOL ok = FALSE;
    {
        if (!get_ftp_connect(c)) return FALSE;
        std::string s;
        if (!cmd || !safe_u8(cmd, s)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        ok = ftp_command_impl(c, expect_resp, flags, s, ctx, out_h, &created_h);
    }
    if (created_h) {
        void *ret = finish_created(created_h);
        if (!out_h || !tt_probe_poke_copy(out_h, &ret, sizeof ret)) {
            tt_InternetCloseHandle(ret);
            if (out_h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        }
    }
    return ok;
}
static WINAPI BOOL tt_FtpCreateDirectoryA(HANDLE c, const char *dir)
{
    if (!get_ftp_connect(c)) return FALSE;
    std::string s;
    if (!dir || !safe_a8(dir, s) || s.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return ftp_simple_cmd(c, "MKD " + s);
}
static WINAPI BOOL tt_FtpCreateDirectoryW(HANDLE c, const WCHAR *dir)
{
    if (!get_ftp_connect(c)) return FALSE;
    std::string s;
    if (!dir || !safe_u8(dir, s) || s.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return ftp_simple_cmd(c, "MKD " + s);
}
static WINAPI BOOL tt_FtpRemoveDirectoryA(HANDLE c, const char *dir)
{
    if (!get_ftp_connect(c)) return FALSE;
    std::string s;
    if (!dir || !safe_a8(dir, s) || s.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return ftp_simple_cmd(c, "RMD " + s);
}
static WINAPI BOOL tt_FtpRemoveDirectoryW(HANDLE c, const WCHAR *dir)
{
    if (!get_ftp_connect(c)) return FALSE;
    std::string s;
    if (!dir || !safe_u8(dir, s) || s.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return ftp_simple_cmd(c, "RMD " + s);
}
static WINAPI BOOL tt_FtpDeleteFileA(HANDLE c, const char *file)
{
    if (!get_ftp_connect(c)) return FALSE;
    std::string s;
    if (!file || !safe_a8(file, s) || s.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return ftp_simple_cmd(c, "DELE " + s);
}
static WINAPI BOOL tt_FtpDeleteFileW(HANDLE c, const WCHAR *file)
{
    if (!get_ftp_connect(c)) return FALSE;
    std::string s;
    if (!file || !safe_u8(file, s) || s.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return ftp_simple_cmd(c, "DELE " + s);
}
static WINAPI BOOL tt_FtpSetCurrentDirectoryA(HANDLE c, const char *dir)
{
    if (!get_ftp_connect(c)) return FALSE;
    std::string d;
    if (!dir || !safe_a8(dir, d) || d.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!ftp_simple_cmd(c, "CWD " + d)) return FALSE;
    href ch = get_ftp_connect(c);
    if (ch) { tt::ScopedLock lk(ch->mu); ch->ftp_cwd = d; }
    return TRUE;
}
static WINAPI BOOL tt_FtpSetCurrentDirectoryW(HANDLE c, const WCHAR *dir)
{
    if (!get_ftp_connect(c)) return FALSE;
    std::string d;
    if (!dir || !safe_u8(dir, d) || d.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!ftp_simple_cmd(c, "CWD " + d)) return FALSE;
    href ch = get_ftp_connect(c);
    if (ch) { tt::ScopedLock lk(ch->mu); ch->ftp_cwd = d; }
    return TRUE;
}
static WINAPI BOOL tt_FtpGetCurrentDirectoryA(HANDLE c, char *buf, DWORD *len) { return ftp_get_cwd_impl<char>(c, buf, len); }
static WINAPI BOOL tt_FtpGetCurrentDirectoryW(HANDLE c, WCHAR *buf, DWORD *len) { return ftp_get_cwd_impl<WCHAR>(c, buf, len); }
static BOOL ftp_rename_impl(HANDLE c, const std::string &oldn, const std::string &newn)
{
    href ch = get_ftp_connect(c);
    if (!ch) return FALSE;
    if (oldn.empty() || newn.empty() || has_crlf(oldn) || has_crlf(newn)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    FtpCtrlLease lease;
    if (!lease.acquire(ch.get())) return FALSE;
    std::string rep;
    int code = ftp_send_cmd(ch.get(), "RNFR " + oldn, rep);
    if (code >= 300 && code < 400) code = ftp_send_cmd(ch.get(), "RNTO " + newn, rep);
    else if (code >= 0) code = -2;
    lease.release();
    if (code >= 200 && code < 300) return TRUE;
    if (code != -1) { set_last_resp(ERROR_INTERNET_EXTENDED_ERROR, rep); tt_set_last_error(ERROR_INTERNET_EXTENDED_ERROR); }
    return FALSE;
}
static WINAPI BOOL tt_FtpRenameFileA(HANDLE c, const char *oldn, const char *newn)
{
    if (!get_ftp_connect(c)) return FALSE;
    std::string s1, s2;
    if (!oldn || !newn || !safe_a8(oldn, s1) || !safe_a8(newn, s2)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return ftp_rename_impl(c, s1, s2);
}
static WINAPI BOOL tt_FtpRenameFileW(HANDLE c, const WCHAR *oldn, const WCHAR *newn)
{
    if (!get_ftp_connect(c)) return FALSE;
    std::string s1, s2;
    if (!oldn || !newn || !safe_u8(oldn, s1) || !safe_u8(newn, s2)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return ftp_rename_impl(c, s1, s2);
}
static WINAPI HANDLE tt_FtpOpenFileA(HANDLE c, const char *file, DWORD access, DWORD flags, DWORD_PTR ctx)
{
    inet *created_h = nullptr;
    {
        if (!get_ftp_connect(c)) return nullptr;
        std::string s;
        if (!file || !safe_a8(file, s)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        created_h = ftp_open_file_impl(c, s, access, flags, ctx);
    }
    return finish_created(created_h);
}
static WINAPI HANDLE tt_FtpOpenFileW(HANDLE c, const WCHAR *file, DWORD access, DWORD flags, DWORD_PTR ctx)
{
    inet *created_h = nullptr;
    {
        if (!get_ftp_connect(c)) return nullptr;
        std::string s;
        if (!file || !safe_u8(file, s)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        created_h = ftp_open_file_impl(c, s, access, flags, ctx);
    }
    return finish_created(created_h);
}
static WINAPI DWORD tt_FtpGetFileSize(HANDLE fh, DWORD *high)
{
    href h = get(fh, K_FTP_FILE);
    if (!h) return (DWORD)-1;
    if (high && !tt_mem_writable(high, sizeof *high)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (DWORD)-1; }
    if (!h->ftp_size_known) { tt_set_last_error(ERROR_INTERNET_INVALID_OPERATION); return (DWORD)-1; }
    if (high) *high = (DWORD)(h->ftp_file_size >> 32);
    return (DWORD)(h->ftp_file_size & 0xFFFFFFFFu);
}
static WINAPI HANDLE tt_FtpFindFirstFileA(HANDLE c, const char *search, void *fd, DWORD flags, DWORD_PTR ctx)
{
    inet *created_h = nullptr;
    {
        if (!get_ftp_connect(c)) return nullptr;
        std::string s;
        if (search && !safe_a8(search, s)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        created_h = ftp_find_first_impl<char>(c, s, fd, flags, ctx);
    }
    return finish_created(created_h);
}
static WINAPI HANDLE tt_FtpFindFirstFileW(HANDLE c, const WCHAR *search, void *fd, DWORD flags, DWORD_PTR ctx)
{
    inet *created_h = nullptr;
    {
        if (!get_ftp_connect(c)) return nullptr;
        std::string s;
        if (search && !safe_u8(search, s)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        created_h = ftp_find_first_impl<WCHAR>(c, s, fd, flags, ctx);
    }
    return finish_created(created_h);
}
struct FtpStrPair { std::string s1, s2; };
static WINAPI BOOL tt_FtpGetFileA(HANDLE c, const char *remote, const char *local, BOOL fail_exist, DWORD attrs, DWORD flags, DWORD_PTR ctx)
{
    (void)attrs;
    if (!get_ftp_connect(c)) return FALSE;
    auto *sp = new (std::nothrow) FtpStrPair();
    if (!sp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::CallRefs refs;
    refs.hold(sp, [](void *p) { delete static_cast<FtpStrPair *>(p); });
    if (!remote || !local || !safe_a8(remote, sp->s1) || !safe_a8(local, sp->s2)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return ftp_get_file_impl(c, sp->s1, sp->s2, fail_exist, flags, ctx);
}
static WINAPI BOOL tt_FtpGetFileW(HANDLE c, const WCHAR *remote, const WCHAR *local, BOOL fail_exist, DWORD attrs, DWORD flags, DWORD_PTR ctx)
{
    (void)attrs;
    if (!get_ftp_connect(c)) return FALSE;
    auto *sp = new (std::nothrow) FtpStrPair();
    if (!sp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::CallRefs refs;
    refs.hold(sp, [](void *p) { delete static_cast<FtpStrPair *>(p); });
    if (!remote || !local || !safe_u8(remote, sp->s1) || !safe_u8(local, sp->s2)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return ftp_get_file_impl(c, sp->s1, sp->s2, fail_exist, flags, ctx);
}
static WINAPI BOOL tt_FtpPutFileA(HANDLE c, const char *local, const char *remote, DWORD flags, DWORD_PTR ctx)
{
    if (!get_ftp_connect(c)) return FALSE;
    auto *sp = new (std::nothrow) FtpStrPair();
    if (!sp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::CallRefs refs;
    refs.hold(sp, [](void *p) { delete static_cast<FtpStrPair *>(p); });
    if (!local || !remote || !safe_a8(local, sp->s1) || !safe_a8(remote, sp->s2)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return ftp_put_file_impl(c, sp->s1, sp->s2, flags, ctx);
}
static WINAPI BOOL tt_FtpPutFileW(HANDLE c, const WCHAR *local, const WCHAR *remote, DWORD flags, DWORD_PTR ctx)
{
    if (!get_ftp_connect(c)) return FALSE;
    auto *sp = new (std::nothrow) FtpStrPair();
    if (!sp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::CallRefs refs;
    refs.hold(sp, [](void *p) { delete static_cast<FtpStrPair *>(p); });
    if (!local || !remote || !safe_u8(local, sp->s1) || !safe_u8(remote, sp->s2)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return ftp_put_file_impl(c, sp->s1, sp->s2, flags, ctx);
}

template <class C> static BOOL internet_find_next_impl(HANDLE hfind, void *find_data)
{
    href h = get(hfind);
    if (!h) return FALSE;
    if (h->kind == K_FTP_FIND) {
        size_t sz = std::is_same_v<C, char> ? sizeof(Win32FindDataA) : sizeof(Win32FindDataW);
        if (!find_data || !tt_mem_writable(find_data, sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        FtpFindItem item;
        {
            tt::ScopedLock lk(h->mu);
            if (h->find_pos >= h->ftp_items.size()) {
                lk.unlock();
                tt_set_last_error(ERROR_NO_MORE_ITEMS);
                return FALSE;
            }
            item = h->ftp_items[h->find_pos++];
        }
        if (!fill_ftp_find<C>(item, find_data)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    if (h->kind == K_GOPHER_FIND) {
        size_t sz = std::is_same_v<C, char> ? sizeof(GopherFindDataA) : sizeof(GopherFindDataW);
        if (!find_data || !tt_mem_writable(find_data, sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        GopherFindItem item;
        {
            tt::ScopedLock lk(h->mu);
            if (h->find_pos >= h->gopher_items.size()) {
                lk.unlock();
                tt_set_last_error(ERROR_NO_MORE_ITEMS);
                return FALSE;
            }
            item = h->gopher_items[h->find_pos++];
        }
        if (!fill_gopher_find<C>(item, find_data)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE);
    return FALSE;
}
static WINAPI BOOL tt_InternetFindNextFileA(HANDLE h, void *fd) { return internet_find_next_impl<char>(h, fd); }
static WINAPI BOOL tt_InternetFindNextFileW(HANDLE h, void *fd) { return internet_find_next_impl<WCHAR>(h, fd); }

/* ---- Gopher APIs (RFC 1436 locator builder/parser + TCP client) ---- */
namespace {
struct GopherTypeMap { DWORD flag; char ch; };
const GopherTypeMap kGopherMap[] = {
    { 0x00000001u, '0' }, /* TEXT_FILE */
    { 0x00000002u, '1' }, /* DIRECTORY */
    { 0x00000004u, '2' }, /* CSO */
    { 0x00000008u, '3' }, /* ERROR */
    { 0x00000010u, '4' }, /* MAC_BINHEX */
    { 0x00000020u, '5' }, /* DOS_ARCHIVE */
    { 0x00000040u, '6' }, /* UNIX_UUENCODED */
    { 0x00000080u, '7' }, /* INDEX_SERVER */
    { 0x00000100u, '8' }, /* TELNET */
    { 0x00000200u, '9' }, /* BINARY */
    { 0x00000400u, '+' }, /* REDUNDANT */
    { 0x00000800u, 'T' }, /* TN3270 */
    { 0x00001000u, 'g' }, /* GIF */
    { 0x00002000u, 'I' }, /* IMAGE */
    { 0x00004000u, ':' }, /* BITMAP */
    { 0x00008000u, ';' }, /* MOVIE */
    { 0x00010000u, '<' }, /* SOUND */
    { 0x00020000u, 'h' }, /* HTML */
    { 0x00040000u, 'P' }, /* PDF */
    { 0x00080000u, 'c' }, /* CALENDAR */
    { 0x00100000u, 'i' }, /* INLINE */
};

char gopher_flag_to_char(DWORD gtype)
{
    for (const auto &m : kGopherMap) if (gtype & m.flag) return m.ch;
    return '0';
}

DWORD gopher_char_to_flag(char ch)
{
    if (ch == 's') return 0x00010000u; /* SOUND alias */
    for (const auto &m : kGopherMap) if (m.ch == ch) return m.flag;
    return 0x20000000u; /* GOPHER_TYPE_UNKNOWN */
}

bool parse_gopher_locator(const std::string &loc, char &type_ch, std::string &disp, std::string &sel, std::string &host, WORD &port, DWORD &flags)
{
    tt::KeepErrno ke;
    if (loc.size() < 4) return false;
    type_ch = loc[0];
    size_t t1 = loc.find('\t', 1);
    if (t1 == std::string::npos) return false;
    size_t t2 = loc.find('\t', t1 + 1);
    if (t2 == std::string::npos) return false;
    size_t t3 = loc.find('\t', t2 + 1);
    if (t3 == std::string::npos) return false;
    size_t t4 = loc.find('\t', t3 + 1);
    disp = loc.substr(1, t1 - 1);
    sel = loc.substr(t1 + 1, t2 - t1 - 1);
    host = loc.substr(t2 + 1, t3 - t2 - 1);
    if (has_gopher_bad(disp) || has_gopher_bad(sel) || has_gopher_bad(host)) return false;
    std::string port_s = (t4 == std::string::npos) ? loc.substr(t3 + 1) : loc.substr(t3 + 1, t4 - t3 - 1);
    while (!port_s.empty() && (port_s.back() == '\r' || port_s.back() == '\n')) port_s.pop_back();
    if (host.empty() || port_s.empty()) return false;
    char *ep = nullptr;
    unsigned long pv = strtoul(port_s.c_str(), &ep, 10);
    if (!ep || *ep != 0 || pv > 65535) return false;
    port = (WORD)(pv ? pv : 70);
    flags = gopher_char_to_flag(type_ch);
    if (t4 != std::string::npos && t4 + 1 < loc.size()) {
        if (loc[t4 + 1] == '+') flags |= 0x80000000u; /* GOPHER_TYPE_GOPHER_PLUS */
        else if (loc[t4 + 1] == '?') flags |= 0xC0000000u; /* GOPHER_TYPE_ASK | GOPHER_PLUS */
    }
    return true;
}

template <class C> BOOL gopher_create_locator_impl(const std::string &host, WORD port, const std::string &disp,
                                                  const std::string &sel, DWORD gtype, C *out, DWORD *buflen)
{
    if (host.empty() || has_gopher_bad(host) || has_gopher_bad(disp) || has_gopher_bad(sel) ||
        !buflen || !tt_mem_writable(buflen, sizeof *buflen)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WORD p = port ? port : 70;
    char tc = gopher_flag_to_char(gtype);
    std::string loc;
    loc.push_back(tc);
    loc += disp;
    loc.push_back('\t');
    loc += sel;
    loc.push_back('\t');
    loc += host;
    loc.push_back('\t');
    loc += std::to_string(p);
    if (gtype & 0x40000000u /* ASK */) loc += "\t?";
    else if (gtype & 0x80000000u /* GOPHER_PLUS */) loc += "\t+";

    if constexpr (std::is_same_v<C, char>) {
        std::string a = ua8(loc);
        size_t need = a.size() + 1;
        if (!out || *buflen < need) { *buflen = (DWORD)need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(out, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        memcpy(out, a.c_str(), need);
        *buflen = (DWORD)a.size();
        return TRUE;
    } else {
        std::vector<WCHAR> w = utf8_to_w(loc);
        size_t need = w.size() + 1;
        if (!out || *buflen < need) { *buflen = (DWORD)need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(out, need * sizeof(WCHAR))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!w.empty()) memcpy(out, w.data(), w.size() * sizeof(WCHAR));
        out[w.size()] = 0;
        *buflen = (DWORD)w.size();
        return TRUE;
    }
}

BOOL gopher_get_locator_type_impl(const std::string &loc, DWORD *out_type)
{
    if (loc.empty() || !out_type || !tt_mem_writable(out_type, sizeof *out_type)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    char tc = 0; std::string disp, sel, host; WORD port = 0; DWORD flags = 0;
    if (!parse_gopher_locator(loc, tc, disp, sel, host, port, flags)) {
        tt_set_last_error(ERROR_GOPHER_INVALID_LOCATOR);
        return FALSE;
    }
    *out_type = flags;
    return TRUE;
}

template <class C> inet *gopher_find_first_impl(HANDLE c, const std::string &locator, const std::string &search, void *find_data, DWORD flags, DWORD_PTR ctx)
{
    (void)flags;
    if (has_gopher_bad(search)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    size_t sz = std::is_same_v<C, char> ? sizeof(GopherFindDataA) : sizeof(GopherFindDataW);
    if (!find_data || !tt_mem_writable(find_data, sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    href ch = get(c, K_CONNECT);
    if (!ch) return nullptr;
    if (ch->service != 2 /* INTERNET_SERVICE_GOPHER */) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return nullptr; }
    std::string host = ch->host, sel;
    WORD port = ch->port ? ch->port : 70;
    if (!locator.empty()) {
        char tc = 0; std::string disp, lh; WORD lp = 0; DWORD lf = 0;
        if (!parse_gopher_locator(locator, tc, disp, sel, lh, lp, lf)) {
            tt_set_last_error(ERROR_GOPHER_INVALID_LOCATOR);
            return nullptr;
        }
        host = lh; port = lp;
    }
    if (has_gopher_bad(host) || has_gopher_bad(sel)) { tt_set_last_error(ERROR_GOPHER_INVALID_LOCATOR); return nullptr; }
    int fd = tcp_connect_host(host, port, ch->connect_ms, ch->recv_ms, ch.get());
    if (fd < 0) return nullptr;
    std::string req = sel;
    if (!search.empty()) { req.push_back('\t'); req += search; }
    req += "\r\n";
    if (!tcp_send_all(fd, req.data(), req.size(), inet_send_timeout_ms(ch.get()))) { close(fd); tt_set_last_error(ERROR_GOPHER_PROTOCOL_ERROR); return nullptr; }
    tt::TryBuf resp;
    bool resp_oom = false;
    std::unique_ptr<char[]> heap(new (std::nothrow) char[65536]);
    char stk[2048];
    char *tmp = heap ? heap.get() : stk;
    size_t tsz = heap ? 65536 : sizeof stk;
    int rm = inet_recv_timeout_ms(ch.get());
    for (;;) {
        ssize_t r = tcp_recv_some(fd, tmp, tsz, 0, rm);
        if (r <= 0) break;
        if (!resp.append(tmp, (size_t)r)) { resp_oom = true; break; }
    }
    close(fd);
    if (resp_oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    std::vector<GopherFindItem> items;
    const char *rdata = resp.data();
    size_t rsz = resp.size(), pos = 0;
    while (pos < rsz) {
        const char *nl = (const char *)memchr(rdata + pos, '\n', rsz - pos);
        size_t end = nl ? (size_t)(nl - rdata) : rsz;
        std::string line(rdata + pos, end - pos);
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        if (line == ".") break;
        char tc = 0; std::string disp, lsel, lh; WORD lp = 0; DWORD lf = 0;
        if (parse_gopher_locator(line, tc, disp, lsel, lh, lp, lf)) {
            GopherFindItem it;
            it.display = disp;
            it.gopher_type = lf;
            it.locator = line;
            items.push_back(std::move(it));
        }
        if (!nl) break;
        pos = end + 1;
    }
    if (items.empty()) { tt_set_last_error(ERROR_NO_MORE_ITEMS); return nullptr; }
    if (!fill_gopher_find<C>(items[0], find_data)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    href fh = create(K_GOPHER_FIND, ch.get(), ctx);
    if (!fh) return nullptr;
    fh->gopher_items = std::move(items);
    fh->find_pos = 1;
    void *ret = publish(fh.get());
    if (!ret) return nullptr;
    return fh.release();
}

inet *gopher_open_file_impl(HANDLE c, const std::string &locator, const std::string &view, DWORD flags, DWORD_PTR ctx)
{
    (void)flags;
    if (locator.empty() || has_gopher_bad(view)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    href ch = get(c, K_CONNECT);
    if (!ch) return nullptr;
    if (ch->service != 2 /* INTERNET_SERVICE_GOPHER */) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return nullptr; }
    char tc = 0; std::string disp, sel, host; WORD port = 0; DWORD lf = 0;
    if (!parse_gopher_locator(locator, tc, disp, sel, host, port, lf)) {
        tt_set_last_error(ERROR_GOPHER_INVALID_LOCATOR);
        return nullptr;
    }
    int fd = tcp_connect_host(host, port, ch->connect_ms, ch->recv_ms, ch.get());
    if (fd < 0) return nullptr;
    std::string req = sel;
    if (!view.empty()) { req += "\t+"; req += view; }
    req += "\r\n";
    if (!tcp_send_all(fd, req.data(), req.size(), inet_send_timeout_ms(ch.get()))) { close(fd); tt_set_last_error(ERROR_GOPHER_PROTOCOL_ERROR); return nullptr; }
    href fh = create(K_GOPHER_FILE, ch.get(), ctx);
    if (!fh) { close(fd); return nullptr; }
    fh->data_fd = fd;
    fh->data_write = false;
    void *ret = publish(fh.get());
    if (!ret) return nullptr;
    return fh.release();
}

BOOL gopher_get_attr_impl(HANDLE c, const std::string &loc, const std::string &attr, BYTE *buf, DWORD buflen, DWORD *ret_chars, void *enumerator, DWORD_PTR ctx)
{
    (void)attr; (void)buf; (void)buflen; (void)enumerator; (void)ctx;
    if (ret_chars && !tt_mem_writable(ret_chars, sizeof *ret_chars)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    href ch = get(c, K_CONNECT);
    if (!ch) return FALSE;
    if (ch->service != 2) { tt_set_last_error(ERROR_INTERNET_INCORRECT_HANDLE_TYPE); return FALSE; }
    if (loc.empty()) { tt_set_last_error(ERROR_GOPHER_INVALID_LOCATOR); return FALSE; }
    DWORD lt = 0;
    if (!gopher_get_locator_type_impl(loc, &lt)) return FALSE;
    if (!(lt & 0x80000000u)) { tt_set_last_error(ERROR_GOPHER_NOT_GOPHER_PLUS); return FALSE; }
    if (ret_chars) *ret_chars = 0;
    tt_set_last_error(ERROR_GOPHER_ATTRIBUTE_NOT_FOUND);
    return FALSE;
}
} // namespace

static WINAPI BOOL tt_GopherCreateLocatorA(const char *host, WORD port, const char *disp, const char *sel, DWORD gtype, char *out, DWORD *buflen)
{
    std::string hs, ds, ss;
    if (!host || !safe_a8(host, hs, 2048) || !safe_a8(disp, ds, 4096) || !safe_a8(sel, ss, 4096)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return gopher_create_locator_impl<char>(hs, port, ds, ss, gtype, out, buflen);
}
static WINAPI BOOL tt_GopherCreateLocatorW(const WCHAR *host, WORD port, const WCHAR *disp, const WCHAR *sel, DWORD gtype, WCHAR *out, DWORD *buflen)
{
    std::string hs, ds, ss;
    if (!host || !safe_u8(host, hs, 2048) || !safe_u8(disp, ds, 4096) || !safe_u8(sel, ss, 4096)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return gopher_create_locator_impl<WCHAR>(hs, port, ds, ss, gtype, out, buflen);
}
static WINAPI BOOL tt_GopherGetLocatorTypeA(const char *loc, DWORD *out_type)
{
    std::string ls;
    if (!loc || !safe_a8(loc, ls, 4096)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return gopher_get_locator_type_impl(ls, out_type);
}
static WINAPI BOOL tt_GopherGetLocatorTypeW(const WCHAR *loc, DWORD *out_type)
{
    std::string ls;
    if (!loc || !safe_u8(loc, ls, 4096)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return gopher_get_locator_type_impl(ls, out_type);
}
static WINAPI HANDLE tt_GopherFindFirstFileA(HANDLE c, const char *loc, const char *search, void *fd, DWORD flags, DWORD_PTR ctx)
{
    inet *created_h = nullptr;
    {
        std::string ls, ss;
        if (!safe_a8(loc, ls, 4096) || !safe_a8(search, ss, 4096)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        created_h = gopher_find_first_impl<char>(c, ls, ss, fd, flags, ctx);
    }
    return finish_created(created_h);
}
static WINAPI HANDLE tt_GopherFindFirstFileW(HANDLE c, const WCHAR *loc, const WCHAR *search, void *fd, DWORD flags, DWORD_PTR ctx)
{
    inet *created_h = nullptr;
    {
        std::string ls, ss;
        if (!safe_u8(loc, ls, 4096) || !safe_u8(search, ss, 4096)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        created_h = gopher_find_first_impl<WCHAR>(c, ls, ss, fd, flags, ctx);
    }
    return finish_created(created_h);
}
static WINAPI HANDLE tt_GopherOpenFileA(HANDLE c, const char *loc, const char *view, DWORD flags, DWORD_PTR ctx)
{
    inet *created_h = nullptr;
    {
        std::string ls, vs;
        if (!safe_a8(loc, ls, 4096) || !safe_a8(view, vs, 4096)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        created_h = gopher_open_file_impl(c, ls, vs, flags, ctx);
    }
    return finish_created(created_h);
}
static WINAPI HANDLE tt_GopherOpenFileW(HANDLE c, const WCHAR *loc, const WCHAR *view, DWORD flags, DWORD_PTR ctx)
{
    inet *created_h = nullptr;
    {
        std::string ls, vs;
        if (!safe_u8(loc, ls, 4096) || !safe_u8(view, vs, 4096)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        created_h = gopher_open_file_impl(c, ls, vs, flags, ctx);
    }
    return finish_created(created_h);
}
static WINAPI BOOL tt_GopherGetAttributeA(HANDLE c, const char *loc, const char *attr, BYTE *buf, DWORD buflen, DWORD *ret_chars, void *enumerator, DWORD_PTR ctx)
{
    std::string ls, as;
    if (!safe_a8(loc, ls, 4096) || !safe_a8(attr, as, 4096)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return gopher_get_attr_impl(c, ls, as, buf, buflen, ret_chars, enumerator, ctx);
}
static WINAPI BOOL tt_GopherGetAttributeW(HANDLE c, const WCHAR *loc, const WCHAR *attr, BYTE *buf, DWORD buflen, DWORD *ret_chars, void *enumerator, DWORD_PTR ctx)
{
    std::string ls, as;
    if (!safe_u8(loc, ls, 4096) || !safe_u8(attr, as, 4096)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return gopher_get_attr_impl(c, ls, as, buf, buflen, ret_chars, enumerator, ctx);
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

typedef int64_t CacheGroupId;

template <class C> struct CacheGroupInfo {
    DWORD dwGroupSize;
    DWORD dwGroupFlags;
    DWORD dwGroupType;
    DWORD dwDiskUsage;
    DWORD dwDiskQuota;
    DWORD dwOwnerStorage[4];
    C szGroupName[120];
};
static_assert(sizeof(CacheGroupInfo<char>) == 156, "INTERNET_CACHE_GROUP_INFOA");
static_assert(sizeof(CacheGroupInfo<WCHAR>) == 276, "INTERNET_CACHE_GROUP_INFOW");

template <class C> struct CacheConfigInfo {
    DWORD dwStructSize;
    DWORD dwContainer;
    DWORD dwQuota;
    DWORD dwReserved4;
    BOOL fPerUser;
    DWORD dwSyncMode;
    DWORD dwNumCachePaths;
    C CachePath[MAX_PATH];
    DWORD dwCacheSize;
    DWORD dwNormalUsage;
    DWORD dwExemptUsage;
};
static_assert(sizeof(CacheConfigInfo<char>) == 300, "INTERNET_CACHE_CONFIG_INFOA");
static_assert(sizeof(CacheConfigInfo<WCHAR>) == 560, "INTERNET_CACHE_CONFIG_INFOW");

template <class C> struct CacheContainerInfo {
    DWORD dwCacheVersion;
    C *lpszName;
    C *lpszCachePrefix;
    C *lpszVolumeLabel;
    C *lpszVolumeTitle;
};

struct CacheGroup {
    CacheGroupId id = 0;
    DWORD flags = 0;
    DWORD type = 0;
    DWORD disk_quota = 0;
    DWORD owner_storage[4] = {};
    std::string name;
};

struct CacheContainer {
    std::string name;
    std::string prefix;
    std::string path_win;
    DWORD kb_limit = 256 * 1024;
    DWORD type = 0;
    DWORD options = 0;
};

struct CacheEntry {
    ULONGLONG id = 0;
    ULONGLONG file_size = 0;
    ULONGLONG last_modified = 0;
    ULONGLONG expire_time = 0;
    ULONGLONG last_access = 0;
    ULONGLONG last_sync = 0;
    std::string url;
    std::string url_w;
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
    std::set<CacheGroupId> groups;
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

struct CacheGroupEnum {
    std::vector<CacheGroupId> ids;
    size_t pos = 0;
};

struct CacheContainerEnum {
    std::vector<CacheContainer> items;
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
std::map<CacheGroupId, CacheGroup> *g_cache_groups = nullptr;
std::unordered_map<uintptr_t, CacheGroupEnum *> *g_cache_group_enums = nullptr;
std::map<std::string, CacheContainer> *g_cache_containers = nullptr;
std::unordered_map<uintptr_t, CacheContainerEnum *> *g_cache_container_enums = nullptr;
DWORD g_cache_quota_kb = 256 * 1024;
DWORD g_cache_sync_mode = 4; /* WININET_SYNC_MODE_AUTOMATIC */
DWORD g_cache_header_data[32] = {};
ULONGLONG g_cache_entry_seq = 1;
CacheGroupId g_cache_group_seq = 0x1000000000000001ll;
uintptr_t g_cache_stream_next = 0x30000;
uintptr_t g_cache_enum_next = 0x40000;
DWORD g_cache_file_seq = 0;

bool ensure_dir_p(const std::string &path)
{
    tt::KeepErrno ke;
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
                if (mkdir(cur.c_str(), 0755) != 0) {
                    if (errno != EEXIST || stat(cur.c_str(), &st) != 0 || !S_ISDIR(st.st_mode))
                        return false;
                }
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
    tt::KeepErrno ke;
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
    tt::KeepErrno ke;
    if (!path.empty() && is_inside_dir(path, g_cache_dir_unix))
        unlink(path.c_str());
}

void delete_cache_file_unlocked(const std::string &win_path, const std::string &unix_path)
{
    tt::KeepErrno ke;
    if (unix_path.empty() || !is_inside_dir(unix_path, g_cache_dir_unix)) return;
    if (!win_path.empty()) {
        auto del_w = (BOOL (WINAPI *)(const WCHAR *))TT_CACHED_BUILTIN("kernel32", "DeleteFileW");
        if (del_w) {
            tt::U16 wp(win_path.c_str());
            if (wp.c_str()) {
                DWORD saved_gle = tt_get_last_error();
                del_w(wp.c_str());
                tt_set_last_error(saved_gle);
                return;
            }
        }
    }
    safe_unlink_cache_file(unix_path);
}

bool cache_encode_url_w(const WCHAR *w, std::string &key, std::string &orig_utf8, DWORD *err_out)
{
    key.clear(); orig_utf8.clear();
    if (!w || !safe_u8(w, orig_utf8, 8192)) { if (err_out) *err_out = ERROR_INVALID_PARAMETER; return false; }
    size_t p = orig_utf8.find("://");
    if (p != std::string::npos && (p == 4 || p == 5) &&
        ((p == 4 && !tt_ascii_strncasecmp(orig_utf8.c_str(), "http", 4)) ||
         (p == 5 && !tt_ascii_strncasecmp(orig_utf8.c_str(), "https", 5)))) {
        size_t hstart = p + 3;
        size_t auth_end = orig_utf8.find_first_of("/?#", hstart);
        if (auth_end == std::string::npos) auth_end = orig_utf8.size();
        size_t at = (auth_end > hstart) ? orig_utf8.rfind('@', auth_end - 1) : std::string::npos;
        if (at != std::string::npos && at >= hstart) hstart = at + 1;
        size_t hend = auth_end;
        if (hstart < auth_end && orig_utf8[hstart] == '[') {
            size_t rb = orig_utf8.find(']', hstart);
            if (rb != std::string::npos && rb < auth_end) hend = rb + 1;
        } else {
            size_t colon = orig_utf8.find(':', hstart);
            if (colon != std::string::npos && colon < auth_end) hend = colon;
        }
        if (hend == hstart) {
            if (err_out) *err_out = ERROR_INTERNET_INVALID_URL;
            return false;
        }
        std::string host = orig_utf8.substr(hstart, hend - hstart);
        bool non_ascii = false;
        for (unsigned char c : host) if (c >= 0x80u) { non_ascii = true; break; }
        if (non_ascii) {
            auto idn = (int (WINAPI *)(DWORD, const WCHAR *, int, WCHAR *, int))TT_CACHED_BUILTIN("normaliz", "IdnToAscii");
            if (idn) {
                tt::U16 hw(host.c_str());
                WCHAR asc[256] = {};
                int an = hw.c_str() ? idn(0, hw.c_str(), -1, asc, 256) : 0;
                if (an > 0) {
                    std::string ahost = u8(asc, an - (asc[an - 1] == 0 ? 1 : 0));
                    key = orig_utf8.substr(0, hstart) + ahost + orig_utf8.substr(hend);
                    return true;
                }
            }
        }
    }
    key = orig_utf8;
    return true;
}

std::string clean_ext_display(const std::string &ext)
{
    size_t start = 0;
    while (start < ext.size() && ext[start] == '.') start++;
    std::string out;
    for (size_t i = start; i < ext.size() && out.size() < 64; i++) {
        unsigned char c = (unsigned char)ext[i];
        if (c < 0x20 || c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|')
            continue;
        out.push_back((char)c);
    }
    return out;
}

bool same_unix_file(const std::string &a, const std::string &b)
{
    tt::KeepErrno ke;
    if (a.empty() || b.empty()) return false;
    if (a == b) return true;
    struct stat sa, sb;
    if (stat(a.c_str(), &sa) == 0 && stat(b.c_str(), &sb) == 0)
        return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
    return false;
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

struct CacheBytes {
    const BYTE *p = nullptr;
    size_t n = 0;
    CacheBytes() = default;
    CacheBytes(const BYTE *dp, size_t dn) : p(dp), n(dn) {}
    CacheBytes(const tt::TryBuf &tb) : p((const BYTE *)tb.data()), n(tb.size()) {}
    CacheBytes(const std::vector<BYTE> &v) : p(v.data()), n(v.size()) {}
    const BYTE *data() const { return p; }
    size_t size() const { return n; }
};
bool read_all_fd(int fd, tt::TryBuf &out)
{
    tt::KeepErrno ke;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) return false;
    tt::TryBuf tb;
    std::unique_ptr<char[]> heap(new (std::nothrow) char[65536]);
    char stk[2048];
    char *chunk = heap ? heap.get() : stk;
    size_t csz = heap ? 65536 : sizeof stk;
    for (;;) {
        ssize_t r = tt_read_some_fd(fd, chunk, csz);
        if (r < 0) return false;
        if (r == 0) break;
        if (!tb.append(chunk, (size_t)r)) return false;
    }
    out.swap(tb);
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
bool read_u32(CacheBytes b, size_t &off, uint32_t &v)
{
    if (off + 4 > b.size()) return false;
    memcpy(&v, b.data() + off, 4);
    off += 4;
    return true;
}
bool read_u64(CacheBytes b, size_t &off, uint64_t &v)
{
    if (off + 8 > b.size()) return false;
    memcpy(&v, b.data() + off, 8);
    off += 8;
    return true;
}
bool read_str(CacheBytes b, size_t &off, std::string &s)
{
    uint32_t n = 0;
    if (!read_u32(b, off, n) || n > b.size() - off) return false;
    if (n) s.assign((const char *)(b.data() + off), n);
    else s.clear();
    off += n;
    return true;
}

/* The index file (<cache>/index.dat): a header with its records, then what every process of the prefix appended, each
 * under the flock of index.dat.lock: "TTID" + a record adds or replaces a URL's entry, "TTIX" + a URL removes it. A
 * process only adds what it changed itself, so none loses another's entries. When more than half is superseded, one
 * process writes the file anew from what it says (never from its own memory). */
pthread_mutex_t g_cache_io_mu = PTHREAD_MUTEX_INITIALIZER;
std::vector<BYTE> g_cache_pending;       /* to append, in order (g_cache_mu) */
std::unordered_map<std::string, uint64_t> *g_cache_saved = nullptr;   /* URL -> hash of the record read or queued last (g_cache_mu) */
uint64_t g_cache_compact_at = 0;         /* the file size that asks for a rewrite (atomic) */
bool g_cache_idx_valid = false;          /* last synced index.dat stat (g_cache_mu) */
uint64_t g_cache_idx_gen = 0;            /* bumped on every g_cache_idx_* update (g_cache_mu) */
uint64_t g_cache_idx_check_ns = 0;       /* CLOCK_MONOTONIC_COARSE ns of last stat(index.dat) (g_cache_mu) */
uint64_t g_cache_idx_check_gen = ~UINT64_C(0); /* g_cache_idx_gen at last check (g_cache_mu) */
dev_t g_cache_idx_dev = 0;
ino_t g_cache_idx_ino = 0;
off_t g_cache_idx_size = 0;
struct timespec g_cache_idx_mtim = {};
struct timespec g_cache_idx_ctim = {};
constexpr uint64_t CACHE_COMPACT_MIN = 64 * 1024;

struct CacheIndexSnap { bool changed = false; };

/* the hit count and access time alone are not worth a write (stable: left out for the hash) */
void append_cache_entry_rec(std::vector<BYTE> &buf, const CacheEntry &e, bool stable = false)
{
    append_str(buf, e.url);
    append_str(buf, e.local_file_win);
    append_str(buf, e.ext);
    append_str(buf, e.headers);
    append_str(buf, e.original_url);
    append_u32(buf, e.entry_type);
    append_u32(buf, stable ? 0u : e.hit_rate);
    append_u32(buf, e.exempt_delta);
    append_u32(buf, e.owned_file ? 1u : 0u);
    append_u64(buf, e.file_size);
    append_u64(buf, e.last_modified);
    append_u64(buf, e.expire_time);
    append_u64(buf, stable ? 0u : e.last_access);
    append_u64(buf, e.last_sync);
}
uint64_t cache_entry_hash(const CacheEntry &e)
{
    std::vector<BYTE> rec;
    append_cache_entry_rec(rec, e, true);
    return tt_fnv1a_64(rec.data(), rec.size());
}
size_t cache_entry_rec_bytes(const CacheEntry &e) noexcept
{
    return 4 + e.url.size() + 4 + e.local_file_win.size() + 4 + e.ext.size() +
           4 + e.headers.size() + 4 + e.original_url.size() + 4 * 4 + 5 * 8;
}
void append_index_magic(std::vector<BYTE> &buf, const char *magic) { buf.insert(buf.end(), magic, magic + 4); }

CacheIndexSnap snap_entry_locked(const CacheEntry &e)
{
    if (g_cache_dir_unix.empty() || !g_cache_saved) return {};
    size_t add = 0, need = 0;
    if (!tt::checked_add((size_t)4u, cache_entry_rec_bytes(e), &add) ||
        !tt::checked_add(g_cache_pending.size(), add, &need) ||
        !tt::try_vec_grow(g_cache_pending, need))
        return {};
    bool new_key = g_cache_saved->find(e.url) == g_cache_saved->end();
    if (new_key && !tt::try_hash_insert_probe(*g_cache_saved, e.url.size() + 32u))
        return {};
    uint64_t h = cache_entry_hash(e);
    append_index_magic(g_cache_pending, "TTID");
    append_cache_entry_rec(g_cache_pending, e);
    (*g_cache_saved)[e.url] = h;
    return { true };
}
/* the entry of url has been erased. One record: with snap_index_locked a delete among 4000 entries took 1.9 ms, now as long as among 40 */
CacheIndexSnap snap_gone_locked(const std::string &url)
{
    if (g_cache_dir_unix.empty() || !g_cache_saved || !g_cache_saved->erase(url)) return {};
    size_t add = 0, need = 0;
    if (!tt::checked_add((size_t)8u, url.size(), &add) ||
        !tt::checked_add(g_cache_pending.size(), add, &need) ||
        !tt::try_vec_grow(g_cache_pending, need))
        return {};
    append_index_magic(g_cache_pending, "TTIX");
    append_str(g_cache_pending, url);
    return { true };
}
/* everything this process changed since the last snapshot */
CacheIndexSnap snap_index_locked()
{
    if (g_cache_dir_unix.empty() || !g_cache_entries || !g_cache_saved) return {};
    CacheIndexSnap s;
    for (auto it = g_cache_saved->begin(); it != g_cache_saved->end();) {
        if (g_cache_entries->count(it->first)) { ++it; continue; }
        size_t add = 0, need = 0;
        if (tt::checked_add((size_t)8u, it->first.size(), &add) &&
            tt::checked_add(g_cache_pending.size(), add, &need) &&
            tt::try_vec_grow(g_cache_pending, need)) {
            append_index_magic(g_cache_pending, "TTIX");
            append_str(g_cache_pending, it->first);
            s.changed = true;
        }
        it = g_cache_saved->erase(it);
    }
    for (const auto &kv : *g_cache_entries) {
        auto it = g_cache_saved->find(kv.first);
        if (it == g_cache_saved->end() || it->second != cache_entry_hash(kv.second)) {
            if (snap_entry_locked(kv.second).changed) s.changed = true;
        }
    }
    return s;
}

bool read_cache_entry_rec(CacheBytes raw, size_t &off, CacheEntry &e)
{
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
        return false;
    e.file_size = fsz;
    e.last_modified = lm;
    e.expire_time = ex;
    e.last_access = la;
    e.last_sync = ls;
    e.owned_file = owned != 0;
    return true;
}
bool cache_header_ok(const BYTE *h)
{
    uint32_t ver;
    memcpy(&ver, h + 4, 4);
    return !memcmp(h, "TTIC", 4) && ver == 1u;
}
/* Replay TTID/TTIX delta records from raw[off..] into m. */
void apply_cache_deltas(CacheBytes raw, size_t off, std::unordered_map<std::string, CacheEntry> &m)
{
    auto magic_at = [&raw](size_t at, const char *magic) { return at + 4 <= raw.size() && !memcmp(raw.data() + at, magic, 4); };
    while (off + 4 <= raw.size()) {
        bool gone = magic_at(off, "TTIX");
        size_t end = off + 4;
        CacheEntry e;
        if ((!gone && !magic_at(off, "TTID")) || !(gone ? read_str(raw, end, e.url) : read_cache_entry_rec(raw, end, e)) ||
            (end != raw.size() && !magic_at(end, "TTID") && !magic_at(end, "TTIX"))) { off++; continue; }
        off = end;
        if (gone) m.erase(e.url);
        else if (!e.url.empty()) m[e.url] = std::move(e);
    }
}
/* what the index says: URL -> entry. A record cut short (its writer was killed) is skipped, not the ones behind it */
std::unordered_map<std::string, CacheEntry> parse_cache_index(CacheBytes raw)
{
    std::unordered_map<std::string, CacheEntry> m;
    if (raw.size() < 12 || !cache_header_ok(raw.data())) return m;
    size_t off = 8;
    uint32_t count = 0;
    read_u32(raw, off, count);
    for (uint32_t i = 0; i < count; i++) {
        CacheEntry e;
        if (!read_cache_entry_rec(raw, off, e)) break;
        if (!e.url.empty()) m[e.url] = std::move(e);
    }
    apply_cache_deltas(raw, off, m);
    return m;
}
/* the entry's file on this system; false: it is gone, and the entry with it */
bool resolve_cache_file(CacheEntry &e, const std::string &dir)
{
    tt::KeepErrno ke;
    if (e.local_file_win.empty()) { e.owned_file = false; return true; }
    char *lu = tt_win_to_unix(e.local_file_win.c_str());
    if (lu) { e.local_file_unix = lu; free(lu); }
    struct stat st;
    if (e.local_file_unix.empty() || lstat(e.local_file_unix.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return false;
    e.file_size = (ULONGLONG)st.st_size;
    e.owned_file = e.owned_file && is_inside_dir(e.local_file_unix, dir);
    return true;
}
bool read_cache_index(const std::string &idx, tt::TryBuf &raw)
{
    tt::KeepErrno ke;
    int fd = tt_open_regular_ro(idx.c_str(), nullptr, true);
    if (fd < 0) return false;
    bool ok = read_all_fd(fd, raw);
    close(fd);
    return ok;
}
/* the index anew, without what is superseded (its lock held) */
void compact_cache_index(const std::string &idx, const std::string &dir)
{
    tt::KeepErrno ke;
    tt::TryBuf raw;
    std::vector<BYTE> recs, out;
    uint32_t n = 0;
    if (!read_cache_index(idx, raw)) return;
    for (auto &kv : parse_cache_index(raw))
        if (resolve_cache_file(kv.second, dir)) { append_cache_entry_rec(recs, kv.second); n++; }
    append_index_magic(out, "TTIC");
    append_u32(out, 1u);
    append_u32(out, n);
    out.insert(out.end(), recs.begin(), recs.end());
    bool ok = tt_write_file_atomic(idx.c_str(), out.data(), out.size(), 0644, true);
    uint64_t next_at = CACHE_COMPACT_MIN + 2 * (uint64_t)(ok ? out.size() : raw.size());
    __atomic_store_n(&g_cache_compact_at, next_at, __ATOMIC_RELEASE);
}
struct CacheAppendStat {
    bool have_pre = false, created_fresh = false, have_post = false, compacted = false;
    struct stat pre = {}, post = {};
};

bool append_cache_index(const std::string &dir, const std::vector<BYTE> &buf, CacheAppendStat *out_st = nullptr)
{
    tt::KeepErrno ke;
    ensure_dir_p(dir);
    std::string idx = dir + "/index.dat";
    int lfd;
    do { lfd = open((idx + ".lock").c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644); } while (lfd < 0 && errno == EINTR);
    tt::ScopedFlockFd lk(lfd);
    struct stat lst;
    if (lk.fd() < 0 || fstat(lk.fd(), &lst) != 0 || !S_ISREG(lst.st_mode) || lk.lock_for(LOCK_EX, 1000) != 0) return false;
    int fd;
    do { fd = open(idx.c_str(), O_RDWR | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    struct stat st;
    BYTE h[12];
    bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode);
    bool fresh = false;
    if (ok && out_st) { out_st->have_pre = true; out_st->pre = st; }
    if (ok && !(st.st_size >= 12 && tt_pread_all(fd, h, 12, 0) && cache_header_ok(h))) {   /* new, or no index */
        static const BYTE empty[12] = { 'T', 'T', 'I', 'C', 1 };
        ok = !tt_ftruncate_eintr(fd, 0) && tt_write_all_fd(fd, empty, sizeof empty);
        st.st_size = ok ? 12 : 0;
        fresh = ok;
    }
    /* a full disk: no half record */
    if (ok && !tt_write_all_fd(fd, buf.data(), buf.size())) { ok = false; if (tt_ftruncate_eintr(fd, st.st_size) != 0) {} }
    if (ok && out_st) {
        out_st->created_fresh = fresh;
        out_st->have_post = (fstat(fd, &out_st->post) == 0 && S_ISREG(out_st->post.st_mode));
    }
    if (close(fd) != 0) ok = false;
    if (ok && (uint64_t)st.st_size + buf.size() > __atomic_load_n(&g_cache_compact_at, __ATOMIC_ACQUIRE)) {
        compact_cache_index(idx, dir);
        if (out_st) out_st->compacted = true;
    }
    return ok;
}

void flush_index_unlocked(const CacheIndexSnap &s)
{
    if (!s.changed) return;
    tt::ScopedLock io(g_cache_io_mu);
    std::vector<BYTE> buf;
    std::string dir;
    size_t n = 0;
    {
        tt::ScopedLock g(g_cache_mu);
        n = g_cache_pending.size();
        if (!n) return;
        if (!tt::try_vec_grow(buf, n)) return;
        buf = g_cache_pending;
        dir = g_cache_dir_unix;
    }
    CacheAppendStat ast;
    bool ok = append_cache_index(dir, buf, &ast);
    tt::ScopedLock g(g_cache_mu);
    if (ok) {
        if (n <= g_cache_pending.size())
            g_cache_pending.erase(g_cache_pending.begin(), g_cache_pending.begin() + (ptrdiff_t)n);
        else
            g_cache_pending.clear();
        /* Advance cached stat only when no other process wrote between our last sync and this append */
        if (g_cache_pending.empty() && !ast.compacted && ast.have_post) {
            bool contiguous = g_cache_idx_valid && ast.have_pre &&
                              ast.pre.st_dev == g_cache_idx_dev && ast.pre.st_ino == g_cache_idx_ino &&
                              ast.pre.st_size == g_cache_idx_size;
            if (contiguous || (!g_cache_idx_valid && ast.created_fresh)) {
                g_cache_idx_valid = true;
                g_cache_idx_gen++;
                g_cache_idx_dev = ast.post.st_dev;
                g_cache_idx_ino = ast.post.st_ino;
                g_cache_idx_size = ast.post.st_size;
                g_cache_idx_mtim = ast.post.st_mtim;
                g_cache_idx_ctim = ast.post.st_ctim;
            }
        }
    }
}

struct ResolvedDiskEntry {
    CacheEntry e;
    uint64_t raw_h = 0;
    bool resolved = false;
};

struct ParsedDeltaOp {
    bool gone = false;
    std::string url;
    ResolvedDiskEntry rec;
};

static inline bool cache_stat_eq(const struct stat &st, dev_t dev, ino_t ino, off_t sz,
                                 const struct timespec &mtim, const struct timespec &ctim)
{
    return st.st_dev == dev && st.st_ino == ino && st.st_size == sz &&
           st.st_mtim.tv_sec == mtim.tv_sec && st.st_mtim.tv_nsec == mtim.tv_nsec &&
           st.st_ctim.tv_sec == ctim.tv_sec && st.st_ctim.tv_nsec == ctim.tv_nsec;
}

ResolvedDiskEntry resolve_disk_entry_unlocked(CacheEntry &&e, const std::string &dir)
{
    ResolvedDiskEntry r;
    r.raw_h = cache_entry_hash(e);
    r.resolved = resolve_cache_file(e, dir);
    r.e = std::move(e);
    return r;
}

bool apply_resolved_disk_entry_locked(ResolvedDiskEntry &&r)
{
    CacheEntry &e = r.e;
    if (!r.resolved) {
        auto it = g_cache_entries->find(e.url);
        if (it != g_cache_entries->end()) {
            /* Keep an already-known in-memory entry when replaying the same record whose backing file was externally deleted */
            if (cache_entry_hash(it->second) == r.raw_h) {
                if (g_cache_saved->find(e.url) == g_cache_saved->end() &&
                    !tt::try_hash_insert_probe(*g_cache_saved, e.url.size() + 32u))
                    return false;
                (*g_cache_saved)[e.url] = r.raw_h;
                return true;
            }
            if (it->second.lock_count > 0) {
                if (!tt::try_vec_grow(*g_cache_retired, g_cache_retired->size() + 1)) return false;
                g_cache_retired->push_back(std::move(it->second));
            }
            g_cache_entries->erase(it);
        }
        g_cache_saved->erase(e.url);
        return true;
    }
    uint64_t h = cache_entry_hash(e);
    auto it = g_cache_entries->find(e.url);
    bool new_saved = g_cache_saved->find(e.url) == g_cache_saved->end();
    if (it != g_cache_entries->end()) {
        if (cache_entry_hash(it->second) == h) {
            if (new_saved && !tt::try_hash_insert_probe(*g_cache_saved, e.url.size() + 32u)) return false;
            (*g_cache_saved)[e.url] = h;
            return true;
        }
        if (it->second.lock_count > 0) {
            if (same_unix_file(it->second.local_file_unix, e.local_file_unix)) {
                if (e.url_w.empty() && !it->second.url_w.empty()) {
                    if (!tt::try_str_reserve(e.url_w, it->second.url_w.size())) return false;
                    e.url_w = it->second.url_w;
                }
                if (new_saved && !tt::try_hash_insert_probe(*g_cache_saved, e.url.size() + 32u)) return false;
                e.lock_count = it->second.lock_count;
                e.id = it->second.id;
            } else {
                if (!tt::try_vec_grow(*g_cache_retired, g_cache_retired->size() + 1)) return false;
                if (new_saved && !tt::try_hash_insert_probe(*g_cache_saved, e.url.size() + 32u)) return false;
                g_cache_retired->push_back(std::move(it->second));
                e.id = g_cache_entry_seq++;
            }
        } else {
            if (e.url_w.empty() && !it->second.url_w.empty()) {
                if (!tt::try_str_reserve(e.url_w, it->second.url_w.size())) return false;
                e.url_w = it->second.url_w;
            }
            if (new_saved && !tt::try_hash_insert_probe(*g_cache_saved, e.url.size() + 32u)) return false;
            e.id = g_cache_entry_seq++;
        }
        (*g_cache_saved)[e.url] = h;
        it->second = std::move(e);
        return true;
    }
    size_t url_extra = 0, ent_need = 0, total_need = 0;
    if (!tt::checked_add(e.url.size(), (size_t)32u, &url_extra) ||
        !tt::checked_add(sizeof(std::decay_t<decltype(*g_cache_entries)>::value_type) + 64u, url_extra, &ent_need))
        return false;
    if (new_saved) {
        size_t saved_need = 0;
        if (!tt::hash_insert_probe_bytes(*g_cache_saved, &saved_need, url_extra) ||
            !tt::checked_add(saved_need, ent_need, &total_need) ||
            !tt::try_alloc_probe(total_need))
            return false;
        (*g_cache_saved)[e.url] = h;
        if (!tt::try_alloc_probe(ent_need)) {
            g_cache_saved->erase(e.url);
            return false;
        }
    } else {
        if (!tt::try_alloc_probe(ent_need)) return false;
        auto sit = g_cache_saved->find(e.url);
        if (sit != g_cache_saved->end()) sit->second = h;
    }
    e.id = g_cache_entry_seq++;
    (*g_cache_entries)[e.url] = std::move(e);
    return true;
}

bool apply_disk_entry_locked(CacheEntry &&e)
{
    return apply_resolved_disk_entry_locked(resolve_disk_entry_unlocked(std::move(e), g_cache_dir_unix));
}

bool erase_disk_entry_locked(const std::string &url)
{
    auto it = g_cache_entries->find(url);
    if (it != g_cache_entries->end()) {
        if (it->second.lock_count > 0) {
            if (!tt::try_vec_grow(*g_cache_retired, g_cache_retired->size() + 1)) return false;
            g_cache_retired->push_back(std::move(it->second));
        }
        g_cache_entries->erase(it);
    }
    g_cache_saved->erase(url);
    return true;
}

bool apply_delta_stream_locked(CacheBytes raw, size_t off)
{
    bool ok = true;
    auto magic_at = [&raw](size_t at, const char *magic) { return at + 4 <= raw.size() && !memcmp(raw.data() + at, magic, 4); };
    while (off + 4 <= raw.size()) {
        bool gone = magic_at(off, "TTIX");
        size_t end = off + 4;
        CacheEntry e;
        if ((!gone && !magic_at(off, "TTID")) || !(gone ? read_str(raw, end, e.url) : read_cache_entry_rec(raw, end, e)) ||
            (end != raw.size() && !magic_at(end, "TTID") && !magic_at(end, "TTIX"))) { off++; continue; }
        off = end;
        if (gone) { if (!erase_disk_entry_locked(e.url)) ok = false; }
        else if (!e.url.empty()) { if (!apply_disk_entry_locked(std::move(e))) ok = false; }
    }
    return ok;
}

/* Slow path: runs all stat/open/flock/pread/read/parse/resolve I/O off g_cache_mu under g_cache_io_mu. */
void sync_cache_index_slow_unlocked(bool initial, const std::string &dir)
{
    tt::KeepErrno ke;
    tt::ScopedLock io(g_cache_io_mu);
    bool snap_valid = false;
    dev_t snap_dev = 0;
    ino_t snap_ino = 0;
    off_t snap_size = 0;
    struct timespec snap_mtim = {}, snap_ctim = {};
    {
        tt::ScopedLock g(g_cache_mu);
        snap_valid = g_cache_idx_valid;
        snap_dev = g_cache_idx_dev;
        snap_ino = g_cache_idx_ino;
        snap_size = g_cache_idx_size;
        snap_mtim = g_cache_idx_mtim;
        snap_ctim = g_cache_idx_ctim;
    }

    std::string idx = dir + "/index.dat";
    struct stat st;
    if (stat(idx.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
        tt::ScopedLock g(g_cache_mu);
        g_cache_idx_valid = false;
        g_cache_idx_gen++;
        if (initial) __atomic_store_n(&g_cache_compact_at, CACHE_COMPACT_MIN, __ATOMIC_RELEASE);
        return;
    }
    if (!initial && snap_valid && cache_stat_eq(st, snap_dev, snap_ino, snap_size, snap_mtim, snap_ctim))
        return;

    int lfd;
    do { lfd = open((idx + ".lock").c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC); } while (lfd < 0 && errno == EINTR);
    if (lfd < 0 && errno != ENOENT) return;
    tt::ScopedFlockFd lk(lfd);
    if (lk.fd() >= 0) {
        struct stat lst;
        if (fstat(lk.fd(), &lst) != 0 || !S_ISREG(lst.st_mode) || lk.lock_for(LOCK_SH, 1000) != 0) return;
    }
    int fd;
    do { fd = open(idx.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return;
    }
    bool same_file = !initial && snap_valid && snap_size >= 12 &&
                     st.st_dev == snap_dev && st.st_ino == snap_ino &&
                     st.st_size > snap_size;
    if (same_file) {
        uint64_t delta64 = (uint64_t)(st.st_size - snap_size);
        if (delta64 > (uint64_t)SIZE_MAX) { close(fd); return; }
        size_t delta = (size_t)delta64;
        tt::TryBuf tail;
        std::unique_ptr<char[]> heap(new (std::nothrow) char[65536]);
        char stk[2048];
        char *chunk = heap ? heap.get() : stk;
        size_t csz = heap ? 65536 : sizeof stk;
        size_t got = 0;
        while (got < delta) {
            size_t want = (delta - got) < csz ? (delta - got) : csz;
            ssize_t r = pread(fd, chunk, want, snap_size + (off_t)got);
            if (r < 0) { if (errno == EINTR) continue; close(fd); return; }
            if (r == 0) break;
            if (!tail.append(chunk, (size_t)r)) { close(fd); return; }
            got += (size_t)r;
        }
        close(fd);
        lk.unlock();

        std::vector<ParsedDeltaOp> ops;
        CacheBytes raw = tail;
        auto magic_at = [&raw](size_t at, const char *magic) { return at + 4 <= raw.size() && !memcmp(raw.data() + at, magic, 4); };
        size_t off = 0;
        while (off + 4 <= raw.size()) {
            bool gone = magic_at(off, "TTIX");
            size_t end = off + 4;
            CacheEntry e;
            if ((!gone && !magic_at(off, "TTID")) || !(gone ? read_str(raw, end, e.url) : read_cache_entry_rec(raw, end, e)) ||
                (end != raw.size() && !magic_at(end, "TTID") && !magic_at(end, "TTIX"))) { off++; continue; }
            off = end;
            if (!tt::try_vec_grow(ops, ops.size() + 1)) return;
            ParsedDeltaOp op;
            op.gone = gone;
            if (gone) op.url = std::move(e.url);
            else if (!e.url.empty()) op.rec = resolve_disk_entry_unlocked(std::move(e), dir);
            else continue;
            ops.push_back(std::move(op));
        }

        tt::ScopedLock g(g_cache_mu);
        bool all_ok = true;
        for (auto &op : ops) {
            if (op.gone) { if (!erase_disk_entry_locked(op.url)) all_ok = false; }
            else { if (!apply_resolved_disk_entry_locked(std::move(op.rec))) all_ok = false; }
        }
        if (!g_cache_pending.empty()) {
            if (!apply_delta_stream_locked(CacheBytes(g_cache_pending), 0)) all_ok = false;
        }
        if (all_ok && g_cache_pending.empty()) {
            g_cache_idx_size = st.st_size;
            g_cache_idx_mtim = st.st_mtim;
            g_cache_idx_ctim = st.st_ctim;
            g_cache_idx_gen++;
        } else if (!all_ok) {
            g_cache_idx_valid = false;
            g_cache_idx_gen++;
        }
        return;
    }

    tt::TryBuf raw;
    bool ok = read_all_fd(fd, raw);
    close(fd);
    lk.unlock();
    if (!ok) return;
    bool hdr_ok = raw.size() >= 12 && cache_header_ok((const BYTE *)raw.data());
    auto disk = parse_cache_index(raw);
    std::unordered_map<std::string, ResolvedDiskEntry> resolved_disk;
    uint64_t live = 0;
    bool all_ok = true;
    for (auto &kv : disk) {
        CacheEntry &e = kv.second;
        live += 100 + e.url.size() + e.local_file_win.size() + e.ext.size() + e.headers.size() + e.original_url.size();
        std::string key = kv.first;
        ResolvedDiskEntry rde = resolve_disk_entry_unlocked(std::move(e), dir);
        if (!tt::try_hash_insert_probe(resolved_disk, key.size() + 32u)) { all_ok = false; continue; }
        resolved_disk.emplace(std::move(key), std::move(rde));
    }

    tt::ScopedLock g(g_cache_mu);
    if (!g_cache_pending.empty()) {
        CacheBytes pb(g_cache_pending);
        auto magic_at = [&pb](size_t at, const char *magic) { return at + 4 <= pb.size() && !memcmp(pb.data() + at, magic, 4); };
        size_t off = 0;
        while (off + 4 <= pb.size()) {
            bool gone = magic_at(off, "TTIX");
            size_t end = off + 4;
            CacheEntry e;
            if ((!gone && !magic_at(off, "TTID")) || !(gone ? read_str(pb, end, e.url) : read_cache_entry_rec(pb, end, e)) ||
                (end != pb.size() && !magic_at(end, "TTID") && !magic_at(end, "TTIX"))) { off++; continue; }
            off = end;
            if (gone) resolved_disk.erase(e.url);
            else if (!e.url.empty()) {
                auto rit = resolved_disk.find(e.url);
                if (rit != resolved_disk.end()) {
                    rit->second = resolve_disk_entry_unlocked(std::move(e), g_cache_dir_unix);
                } else {
                    std::string k = e.url;
                    ResolvedDiskEntry rde = resolve_disk_entry_unlocked(std::move(e), g_cache_dir_unix);
                    if (tt::try_hash_insert_probe(resolved_disk, k.size() + 32u))
                        resolved_disk.emplace(std::move(k), std::move(rde));
                    else
                        all_ok = false;
                }
            }
        }
    }
    for (auto it = g_cache_entries->begin(); it != g_cache_entries->end();) {
        if (resolved_disk.count(it->first)) { ++it; continue; }
        if (it->second.lock_count > 0) {
            if (!tt::try_vec_grow(*g_cache_retired, g_cache_retired->size() + 1)) { all_ok = false; ++it; continue; }
            g_cache_retired->push_back(std::move(it->second));
        }
        g_cache_saved->erase(it->first);
        it = g_cache_entries->erase(it);
    }
    for (auto &kv : resolved_disk)
        if (!apply_resolved_disk_entry_locked(std::move(kv.second))) all_ok = false;
    if (!hdr_ok || !all_ok) {
        g_cache_idx_valid = false;
        g_cache_idx_gen++;
    } else if (g_cache_pending.empty()) {
        g_cache_idx_valid = true;
        g_cache_idx_gen++;
        g_cache_idx_dev = st.st_dev;
        g_cache_idx_ino = st.st_ino;
        g_cache_idx_size = st.st_size;
        g_cache_idx_mtim = st.st_mtim;
        g_cache_idx_ctim = st.st_ctim;
    }
    __atomic_store_n(&g_cache_compact_at, CACHE_COMPACT_MIN + 2 * live, __ATOMIC_RELEASE);
}

/* Called with g_cache_mu held via lk; drops g_cache_mu across filesystem I/O and re-acquires before returning. */
void sync_cache_index_locked(std::optional<tt::ScopedLock> &lk, bool initial)
{
    if (g_cache_dir_unix.empty()) return;
    auto mono_coarse_ns = []() -> uint64_t {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    };
    uint64_t now_ns = mono_coarse_ns();
    if (!initial && g_cache_idx_check_gen == g_cache_idx_gen &&
        g_cache_idx_check_ns && now_ns >= g_cache_idx_check_ns &&
        (now_ns - g_cache_idx_check_ns) < 100000000ULL)
        return;
    std::string dir = g_cache_dir_unix;
    bool have_snap = !initial && g_cache_idx_valid;
    dev_t s_dev = g_cache_idx_dev;
    ino_t s_ino = g_cache_idx_ino;
    off_t s_size = g_cache_idx_size;
    struct timespec s_mtim = g_cache_idx_mtim;
    struct timespec s_ctim = g_cache_idx_ctim;
    uint64_t s_gen = g_cache_idx_gen;
    lk.reset();

    {
        tt::KeepErrno keep_errno;
        std::string idx = dir + "/index.dat";
        struct stat st;
        if (stat(idx.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
            lk.emplace(g_cache_mu);
            if (g_cache_idx_gen == s_gen) g_cache_idx_valid = false;
            if (initial) __atomic_store_n(&g_cache_compact_at, CACHE_COMPACT_MIN, __ATOMIC_RELEASE);
            uint64_t t = mono_coarse_ns();
            g_cache_idx_check_ns = t ? t : 1ULL;
            g_cache_idx_check_gen = g_cache_idx_gen;
            return;
        }
        if (have_snap && cache_stat_eq(st, s_dev, s_ino, s_size, s_mtim, s_ctim)) {
            lk.emplace(g_cache_mu);
            uint64_t t = mono_coarse_ns();
            g_cache_idx_check_ns = t ? t : 1ULL;
            g_cache_idx_check_gen = g_cache_idx_gen;
            return;
        }
        sync_cache_index_slow_unlocked(initial, dir);
    }
    lk.emplace(g_cache_mu);
    uint64_t t = mono_coarse_ns();
    g_cache_idx_check_ns = t ? t : 1ULL;
    g_cache_idx_check_gen = g_cache_idx_gen;
}

WINAPI __attribute__((noinline, cold)) void ensure_cache_init_locked(std::optional<tt::ScopedLock> &lk)
{
    if (!g_cache_entries) {
        struct CacheTables {
            std::map<std::string, CacheEntry> entries;
            std::unordered_map<std::string, uint64_t> saved;
            std::vector<CacheEntry> retired;
            std::unordered_map<uintptr_t, CacheStream *> streams;
            std::unordered_map<uintptr_t, CacheEnum *> enums;
            std::map<CacheGroupId, CacheGroup> groups;
            std::unordered_map<uintptr_t, CacheGroupEnum *> group_enums;
            std::map<std::string, CacheContainer> containers;
            std::unordered_map<uintptr_t, CacheContainerEnum *> container_enums;
        };
        /* Immortal BSS-backed placement storage: zero throwing heap allocs and no exit-order dtor races. */
        alignas(CacheTables) static unsigned char storage[sizeof(CacheTables)];
        CacheTables *t = new (storage) CacheTables();
        g_cache_entries = &t->entries;
        g_cache_saved = &t->saved;
        g_cache_retired = &t->retired;
        g_cache_streams = &t->streams;
        g_cache_enums = &t->enums;
        g_cache_groups = &t->groups;
        g_cache_group_enums = &t->group_enums;
        g_cache_containers = &t->containers;
        g_cache_container_enums = &t->container_enums;
    }

    if (g_cache_loaded) {
        sync_cache_index_locked(lk, false);
        return;
    }
    g_cache_loaded = true;

    g_cache_dir_win = resolve_cache_dir_win();
    if (g_cache_containers->empty()) {
        size_t extra = 0;
        if (tt::checked_add(g_cache_dir_win.size(), (size_t)128u, &extra) &&
            map_insert_oom_ok(*g_cache_containers, extra)) {
            CacheContainer def;
            def.name = "Content";
            def.prefix = "";
            def.path_win = g_cache_dir_win + "\\Content";
            def.kb_limit = g_cache_quota_kb;
            (*g_cache_containers)["Content"] = std::move(def);
        }
    }
    char *u = tt_win_to_unix(g_cache_dir_win.c_str());
    if (u) {
        g_cache_dir_unix = u;
        free(u);
        while (g_cache_dir_unix.size() > 1 && g_cache_dir_unix.back() == '/') g_cache_dir_unix.pop_back();
    }
    sync_cache_index_locked(lk, true);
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
    if constexpr (std::is_same_v<C, char>) {
        v_url.assign(e.url.begin(), e.url.end());
    } else {
        v_url = utf8_to_w(!e.url_w.empty() ? e.url_w : e.url);
    }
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
    if (!cb || !tt_mem_writable(cb, sizeof *cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::vector<C> v_url, v_file, v_hdr, v_ext;
    size_t need = calc_entry_bytes<C>(e, v_url, v_file, v_hdr, v_ext);
    if (!buf || *cb < need) {
        *cb = (DWORD)need;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(buf, need)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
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

static bool cache_alloc_file(const std::string &url, const std::string &ext_in,
                             std::string &win_path, std::string &created_unix, int *fd_out, DWORD *err_out)
{
    tt::KeepErrno ke;
    win_path.clear();
    created_unix.clear();
    if (fd_out) *fd_out = -1;
    std::string content_unix, content_win;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        if (g_cache_dir_unix.empty()) {
            if (err_out) *err_out = ERROR_PATH_NOT_FOUND;
            return false;
        }
        content_unix = g_cache_dir_unix + "/Content";
        content_win = g_cache_dir_win + "\\Content";
    }
    if (!ensure_dir_p(content_unix)) {
        if (err_out) *err_out = ERROR_PATH_NOT_FOUND;
        return false;
    }

    std::string safe_ext = sanitize_ext(ext_in);
    std::string stem = extract_url_stem(url);
    uint64_t h = tt_fnv1a_64(url.data(), url.size());

    /* Guarantee full Windows path fits within MAX_PATH (260 chars including NUL) */
    size_t suffix_len = 1 + 8 + 1 + 4 + 1 + 8 + (safe_ext.empty() ? 0 : 1 + safe_ext.size());
    size_t avail = (content_win.size() + 1 + suffix_len + 1 < MAX_PATH)
                       ? (MAX_PATH - 1 - content_win.size() - 1 - suffix_len)
                       : 0;
    if (avail == 0) {
        if (err_out) *err_out = ERROR_PATH_NOT_FOUND;
        return false;
    }
    if (stem.size() > avail) stem.resize(avail);

    unsigned pid_mix = ((unsigned)getpid() ^ (unsigned)(tt_qpc_100ns() & 0xFFFFu)) & 0xFFFFu;
    int fd = -1;
    for (int tries = 0; tries < 64; tries++) {
        DWORD seq = __atomic_add_fetch(&g_cache_file_seq, 1u, __ATOMIC_RELAXED);
        char fname[128];
        if (!safe_ext.empty())
            snprintf(fname, sizeof fname, "%s_%08x_%04x_%x.%s", stem.c_str(), (unsigned)(h & 0xFFFFFFFFu), pid_mix, seq, safe_ext.c_str());
        else
            snprintf(fname, sizeof fname, "%s_%08x_%04x_%x", stem.c_str(), (unsigned)(h & 0xFFFFFFFFu), pid_mix, seq);
        std::string u_path = content_unix + "/" + fname;
        int ofl = (fd_out ? O_RDWR : O_WRONLY) | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC;
        do { fd = open(u_path.c_str(), ofl, 0644); } while (fd < 0 && errno == EINTR);
        if (fd >= 0) {
            if (fd_out) *fd_out = fd;
            else close(fd);
            created_unix = std::move(u_path);
            win_path = content_win + "\\" + fname;
            return true;
        }
        if (errno != EEXIST) break;
    }
    if (err_out) *err_out = ERROR_ACCESS_DENIED;
    return false;
}

template <class C> BOOL cache_create_entry(const std::string &url, DWORD expected_size,
                                           const std::string &ext_in, C *out_file, DWORD reserved)
{
    tt::KeepErrno ke;
    (void)expected_size;
    if (url.empty() || !out_file || reserved != 0 || !tt_mem_writable(out_file, sizeof(C))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string win_path, created_unix;
    DWORD err = 0;
    if (!cache_alloc_file(url, ext_in, win_path, created_unix, nullptr, &err)) {
        tt_set_last_error(err ? err : ERROR_ACCESS_DENIED);
        return FALSE;
    }

    std::vector<C> enc = encode_str<C>(win_path);
    if (enc.size() >= MAX_PATH) {
        if (!created_unix.empty()) unlink(created_unix.c_str());
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(out_file, (enc.size() + 1) * sizeof(C))) {
        if (!created_unix.empty()) unlink(created_unix.c_str());
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!enc.empty()) memcpy(out_file, enc.data(), enc.size() * sizeof(C));
    out_file[enc.size()] = 0;
    tt_set_last_error(0);
    return TRUE;
}

BOOL cache_commit_entry(const std::string &url, const std::string &local_file_win,
                        CacheFT expire_ft, CacheFT mod_ft, DWORD entry_type,
                        const std::string &headers, const std::string &ext_in,
                        const std::string &orig_url, const std::string &url_w = std::string(),
                        uint64_t *out_id = nullptr, bool pin = false)
{
    tt::KeepErrno ke;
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

    std::string old_unlink;
    uint64_t new_id = 0;
    CacheIndexSnap idx_snap;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);

        /* Retire or clean up any previous entry with the same URL */
        bool had_old = false;
        DWORD old_type = 0, old_hit = 0, old_exempt = 0;
        std::string old_url_w;
        auto it = g_cache_entries->find(url);
        if (it != g_cache_entries->end()) {
            if (it->second.lock_count > 0 && !tt::try_vec_grow(*g_cache_retired, g_cache_retired->size() + 1)) {
                lk.reset();
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
        } else {
            if (!map_insert_oom_ok(*g_cache_entries, url.size() + 32u)) {
                lk.reset();
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
        }
        if (it != g_cache_entries->end()) {
            had_old = true;
            CacheEntry old = std::move(it->second);
            old_type = old.entry_type & ~0x00400000u /* PENDING_DELETE_CACHE_ENTRY */;
            old_hit = old.hit_rate;
            old_exempt = old.exempt_delta;
            old_url_w = old.url_w;
            if (old.lock_count > 0) {
                if (same_unix_file(old.local_file_unix, local_unix)) old.owned_file = false;
                g_cache_retired->push_back(std::move(old));
            } else if (old.owned_file && !old.local_file_unix.empty() && !same_unix_file(old.local_file_unix, local_unix)) {
                old_unlink = std::move(old.local_file_unix);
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
        e.url_w = !url_w.empty() ? url_w : old_url_w;
        e.local_file_win = local_file_win;
        e.local_file_unix = local_unix;
        e.file_size = fsz;
        DWORD eff_type = entry_type ? entry_type : UC_NORMAL_ENTRY;
        if (local_file_win.empty() && !(eff_type & 0x00000004u /* STICKY_CACHE_ENTRY */))
            eff_type |= UC_URLHISTORY_ENTRY;
        e.entry_type = had_old ? (old_type | eff_type) : eff_type;
        e.hit_rate = had_old ? (old_hit + 1) : 1;
        if (e.entry_type & 0x00000004u /* STICKY_CACHE_ENTRY */)
            e.exempt_delta = (had_old && old_exempt) ? old_exempt : 86400u;
        e.last_modified = ft_to_u64(mod_ft);
        e.expire_time = ft_to_u64(expire_ft);
        e.last_access = now;
        e.last_sync = now;
        e.headers = headers;
        e.ext = !ext_in.empty() ? clean_ext_display(ext_in) : extract_ext_from_path(local_file_win);
        e.original_url = orig_url;
        e.owned_file = !local_unix.empty() && is_inside_dir(local_unix, g_cache_dir_unix);
        if (pin) e.lock_count = 1;
        new_id = e.id;

        if (had_old) {
            it->second = std::move(e);
            idx_snap = snap_entry_locked(it->second);
        } else {
            auto &slot = (*g_cache_entries)[url];
            slot = std::move(e);
            idx_snap = snap_entry_locked(slot);
        }
    }
    if (!old_unlink.empty()) safe_unlink_cache_file(old_unlink);
    flush_index_unlocked(idx_snap);
    if (out_id) *out_id = new_id;
    tt_set_last_error(0);
    return TRUE;
}

template <class C> BOOL cache_get_info(const std::string &url, void *info, DWORD *cb)
{
    if (cb && !tt_mem_writable(cb, sizeof *cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (info && (!cb || *cb == 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (url.empty()) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    CacheEntry snap;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto it = g_cache_entries->find(url);
        if (it == g_cache_entries->end()) {
            lk.reset();
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        if (!info && !cb) {
            lk.reset();
            tt_set_last_error(0);
            return TRUE;
        }
        snap = it->second;
    }
    BOOL ok = pack_entry_info<C>(snap, info, cb);
    if (ok) tt_set_last_error(0);
    return ok;
}

template <class C> BOOL cache_set_info(const std::string &url, const CacheEntryInfo<C> *info, DWORD fc)
{
    if (url.empty() || !info || !tt_mem_readable(info, sizeof *info)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    CacheEntryInfo<C> snap{};
    memcpy(&snap, info, sizeof snap);
    std::string new_headers;
    if ((fc & UC_FC_HEADERINFO) && snap.lpHeaderInfo) {
        size_t hlen = (size_t)snap.dwHeaderInfoSize;
        if (hlen > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (hlen > 0) {
            size_t bytes = 0;
            if (!tt::checked_mul(hlen, sizeof(C), &bytes) || !tt_mem_readable(snap.lpHeaderInfo, bytes)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
            }
        } else {
            if (!tt_peek_len(snap.lpHeaderInfo, &hlen)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
            }
        }
        bool oom = false;
        bool ok = true;
        if constexpr (std::is_same_v<C, char>) ok = a_to_a8_fallible(snap.lpHeaderInfo, hlen, new_headers, &oom);
        else ok = w_to_u8_fallible(snap.lpHeaderInfo, hlen, new_headers, &oom);
        if (!ok) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE;
        }
        while (!new_headers.empty() && new_headers.back() == '\0') new_headers.pop_back();
    }

    CacheIndexSnap idx_snap;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto it = g_cache_entries->find(url);
        if (it == g_cache_entries->end()) {
            lk.reset();
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        CacheEntry &e = it->second;
        if (fc & UC_FC_ATTRIBUTE) e.entry_type = snap.CacheEntryType;
        if (fc & UC_FC_HITRATE) e.hit_rate = snap.dwHitRate;
        if (fc & UC_FC_MODTIME) e.last_modified = ft_to_u64(snap.LastModifiedTime);
        if (fc & UC_FC_EXPTIME) e.expire_time = ft_to_u64(snap.ExpireTime);
        if (fc & UC_FC_ACCTIME) e.last_access = ft_to_u64(snap.LastAccessTime);
        if (fc & UC_FC_SYNCTIME) e.last_sync = ft_to_u64(snap.LastSyncTime);
        if (fc & UC_FC_EXEMPT_DELTA) e.exempt_delta = snap.dwExemptDelta;
        if (fc & UC_FC_HEADERINFO) e.headers = std::move(new_headers);
        idx_snap = snap_entry_locked(e);
    }
    flush_index_unlocked(idx_snap);
    return TRUE;
}

BOOL cache_unlock_file(const std::string &url, DWORD reserved);

template <class C> BOOL cache_retrieve_file(const std::string &url, void *info, DWORD *cb, DWORD reserved)
{
    tt::KeepErrno ke;
    if (url.empty() || !cb || reserved != 0 || !tt_mem_writable(cb, sizeof *cb)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    DWORD cb_in = *cb;
    CacheEntry snap;
    for (;;) {
        std::string local_unix;
        bool owned = false;
        {
            std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
            ensure_cache_init_locked(lk);
            auto it = g_cache_entries->find(url);
            if (it == g_cache_entries->end()) {
                lk.reset();
                tt_set_last_error(ERROR_FILE_NOT_FOUND);
                return FALSE;
            }
            if (it->second.local_file_unix.empty()) {
                lk.reset();
                tt_set_last_error(13 /* ERROR_INVALID_DATA */);
                return FALSE;
            }
            local_unix = it->second.local_file_unix;
            owned = it->second.owned_file;
        }

        /* Off-lock stat/lstat so disk I/O never stalls g_cache_mu */
        struct stat fst;
        if ((owned ? lstat(local_unix.c_str(), &fst) : stat(local_unix.c_str(), &fst)) != 0 ||
            !S_ISREG(fst.st_mode)) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }

        {
            tt::ScopedLock lk(g_cache_mu);
            auto it = g_cache_entries->find(url);
            if (it == g_cache_entries->end()) {
                lk.unlock();
                tt_set_last_error(ERROR_FILE_NOT_FOUND);
                return FALSE;
            }
            CacheEntry &e = it->second;
            if (e.local_file_unix != local_unix || e.owned_file != owned)
                continue;
            /* Check buffer size & writability BEFORE mutating lock_count / hit_rate */
            std::vector<C> v_url, v_file, v_hdr, v_ext;
            size_t need = calc_entry_bytes<C>(e, v_url, v_file, v_hdr, v_ext);
            if (!info || cb_in < need) {
                lk.unlock();
                *cb = (DWORD)need;
                tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
                return FALSE;
            }
            if (!tt_mem_writable(info, need)) {
                lk.unlock();
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            e.lock_count++;
            e.hit_rate++;
            e.last_access = tt_kuser_system_time();
            snap = e;
        }
        break;
    }
    DWORD cb_out = cb_in;
    if (!pack_entry_info<C>(snap, info, &cb_out)) {
        DWORD err = tt_get_last_error();
        cache_unlock_file(url, 0);
        tt_set_last_error(err);
        return FALSE;
    }
    *cb = cb_out;
    return TRUE;
}

BOOL cache_unlock_file(const std::string &url, DWORD reserved)
{
    if (url.empty() || reserved != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string del_win, del_unix;
    CacheIndexSnap idx_snap;
    bool known = false;
    bool matched = false;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);

        auto it = g_cache_entries->find(url);
        if (it != g_cache_entries->end() && it->second.lock_count > 0) {
            it->second.lock_count--;
            if (it->second.lock_count == 0 && (it->second.entry_type & 0x00400000u /* PENDING_DELETE_CACHE_ENTRY */)) {
                if (it->second.owned_file) {
                    del_win = it->second.local_file_win;
                    del_unix = it->second.local_file_unix;
                }
                g_cache_entries->erase(it);
                idx_snap = snap_gone_locked(url);
            }
            matched = true;
        } else {
            for (auto rit = g_cache_retired->begin(); rit != g_cache_retired->end(); ++rit) {
                if (rit->url == url && rit->lock_count > 0) {
                    rit->lock_count--;
                    if (rit->lock_count == 0) {
                        if (rit->owned_file) {
                            del_win = rit->local_file_win;
                            del_unix = rit->local_file_unix;
                        }
                        g_cache_retired->erase(rit);
                    }
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) known = it != g_cache_entries->end();   /* an entry nobody locks: nothing to do, no error (Win11 26100) */
    }
    if (matched) {
        flush_index_unlocked(idx_snap);
        if (!del_unix.empty()) delete_cache_file_unlocked(del_win, del_unix);
        return TRUE;
    }
    if (!known) tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return known;
}

BOOL cache_unlock_stream(HANDLE h, DWORD reserved)
{
    tt::KeepErrno ke;
    std::string del_win, del_unix;
    CacheIndexSnap idx_snap;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto it = g_cache_streams->find((uintptr_t)h);
        if (it == g_cache_streams->end()) {
            lk.reset();
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        if (reserved != 0) {
            lk.reset();
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        CacheStream *st = it->second;
        g_cache_streams->erase(it);
        if (st->fd >= 0) close(st->fd);

        bool found = false;
        auto eit = g_cache_entries->find(st->url);
        if (eit != g_cache_entries->end() && eit->second.id == st->entry_id && eit->second.lock_count > 0) {
            eit->second.lock_count--;
            if (eit->second.lock_count == 0 && (eit->second.entry_type & 0x00400000u /* PENDING_DELETE_CACHE_ENTRY */)) {
                if (eit->second.owned_file && !eit->second.local_file_unix.empty()) {
                    del_win = eit->second.local_file_win;
                    del_unix = eit->second.local_file_unix;
                }
                g_cache_entries->erase(eit);
                idx_snap = snap_gone_locked(st->url);
            }
            found = true;
        }
        if (!found) {
            for (auto rit = g_cache_retired->begin(); rit != g_cache_retired->end(); ++rit) {
                if (rit->id == st->entry_id && rit->lock_count > 0) {
                    rit->lock_count--;
                    if (rit->lock_count == 0) {
                        if (rit->owned_file && !rit->local_file_unix.empty()) {
                            del_win = rit->local_file_win;
                            del_unix = rit->local_file_unix;
                        }
                        g_cache_retired->erase(rit);
                    }
                    break;
                }
            }
        }
        delete st;
    }
    flush_index_unlocked(idx_snap);
    if (!del_unix.empty()) delete_cache_file_unlocked(del_win, del_unix);
    return TRUE;
}

/* Roll back a temporary lock_count pin acquired before off-lock open(). */
static void cache_unpin_entry_unlock(std::optional<tt::ScopedLock> &lk, const std::string &url, uint64_t entry_id)
{
    std::string del_win, del_unix;
    CacheIndexSnap idx_snap;
    bool found = false;
    auto eit = g_cache_entries->find(url);
    if (eit != g_cache_entries->end() && eit->second.id == entry_id && eit->second.lock_count > 0) {
        eit->second.lock_count--;
        if (eit->second.lock_count == 0 && (eit->second.entry_type & 0x00400000u /* PENDING_DELETE_CACHE_ENTRY */)) {
            if (eit->second.owned_file && !eit->second.local_file_unix.empty()) {
                del_win = eit->second.local_file_win;
                del_unix = eit->second.local_file_unix;
            }
            g_cache_entries->erase(eit);
            idx_snap = snap_gone_locked(url);
        }
        found = true;
    }
    if (!found) {
        for (auto rit = g_cache_retired->begin(); rit != g_cache_retired->end(); ++rit) {
            if (rit->id == entry_id && rit->lock_count > 0) {
                rit->lock_count--;
                if (rit->lock_count == 0) {
                    if (rit->owned_file && !rit->local_file_unix.empty()) {
                        del_win = rit->local_file_win;
                        del_unix = rit->local_file_unix;
                    }
                    g_cache_retired->erase(rit);
                }
                break;
            }
        }
    }
    lk.reset();
    flush_index_unlocked(idx_snap);
    if (!del_unix.empty()) delete_cache_file_unlocked(del_win, del_unix);
}

static void cache_unpin_entry(const std::string &url, uint64_t entry_id)
{
    std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
    cache_unpin_entry_unlock(lk, url, entry_id);
}

void cache_unpin_request_lock(const std::string &url, uint64_t entry_id)
{
    if (!entry_id) return;
    std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
    ensure_cache_init_locked(lk);
    cache_unpin_entry_unlock(lk, url, entry_id);
}

void cache_update_entry_size(const std::string &url, uint64_t entry_id, uint64_t new_size)
{
    if (!entry_id) return;
    CacheIndexSnap idx_snap;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto eit = g_cache_entries->find(url);
        if (eit != g_cache_entries->end() && eit->second.id == entry_id) {
            if (eit->second.file_size != new_size) {
                eit->second.file_size = new_size;
                idx_snap = snap_entry_locked(eit->second);
            }
        } else {
            for (auto &ret : *g_cache_retired) {
                if (ret.id == entry_id) { ret.file_size = new_size; break; }
            }
        }
    }
    flush_index_unlocked(idx_snap);
}

static std::string extract_url_ext_hint(const std::string &url)
{
    size_t end = url.find_first_of("?#");
    if (end == std::string::npos) end = url.size();
    size_t sl = url.rfind('/', end > 0 ? end - 1 : 0);
    if (sl == std::string::npos || sl + 1 >= end) return {};
    size_t dot = url.rfind('.', end - 1);
    if (dot == std::string::npos || dot <= sl || dot + 1 >= end) return {};
    return sanitize_ext(url.substr(dot + 1, end - dot - 1));
}

bool ensure_request_datafile(inet *h, std::string *win_path_out, std::string *url_out, uint64_t *entry_id_out, bool pin)
{
    tt::KeepErrno ke;
    if (!h || !spool_active(h)) return false;
    if (h->kind == K_REQUEST && (!h->req || !h->received.load(std::memory_order_acquire))) return false;
    for (int attempt = 0; attempt < 2; attempt++) {
        std::string win, url;
        uint64_t eid = 0, cur_len = 0;
        {
            tt::ScopedLock sl(h->spool_mu);
            if (h->cache_entry_id != 0 && !h->cache_file_win.empty()) {
                win = h->cache_file_win;
                url = h->cache_url;
                eid = h->cache_entry_id;
                cur_len = h->spool.len;
            }
        }
        if (eid != 0) {
            bool alive = false;
            {
                std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
                ensure_cache_init_locked(lk);
                auto eit = g_cache_entries->find(url);
                if (eit != g_cache_entries->end() && eit->second.id == eid) {
                    if (cur_len > eit->second.file_size) eit->second.file_size = cur_len;
                    if (pin) eit->second.lock_count++;
                    alive = true;
                } else {
                    for (auto &ret : *g_cache_retired) {
                        if (ret.id == eid) {
                            if (cur_len > ret.file_size) ret.file_size = cur_len;
                            if (pin) ret.lock_count++;
                            alive = true;
                            break;
                        }
                    }
                }
            }
            if (alive) {
                if (win_path_out) *win_path_out = std::move(win);
                if (url_out) *url_out = std::move(url);
                if (entry_id_out) *entry_id_out = eid;
                return true;
            }
            /* Entry was evicted while unlocked; clear stale reference and recreate from spool. */
            {
                tt::ScopedLock sl(h->spool_mu);
                if (h->cache_entry_id == eid) {
                    h->cache_entry_id = 0;
                    h->cache_file_win.clear();
                    h->cache_file_unix.clear();
                    if (h->spool.cache_fd >= 0) { close(h->spool.cache_fd); h->spool.cache_fd = -1; }
                }
            }
        }

        DWORD lerr = 0;
        uint64_t gen = 0;
        std::string req_url;
        bool retry_loop = false;
        {
            tt::ScopedLock sl(h->spool_mu);
            if (!spool_lease_acquire_locked(h, &gen, &lerr))
                return false;
            if (h->cache_entry_id != 0 && !h->cache_file_win.empty()) {
                spool_lease_release_locked(h);
                retry_loop = true;
            } else {
                req_url = (h->kind == K_REQUEST && h->req && tt_http_is_started(h->req))
                              ? tt_http_effective_url(h->req)
                              : h->url;
                if (req_url.empty()) {
                    spool_lease_release_locked(h);
                    return false;
                }
            }
        }
        if (retry_loop) continue;

        std::string ext = extract_url_ext_hint(req_url);
        std::string new_win, new_unix;
        int cfd = -1;
        DWORD aerr = 0;
        if (!cache_alloc_file(req_url, ext, new_win, new_unix, &cfd, &aerr)) {
            tt::ScopedLock sl(h->spool_mu);
            spool_lease_release_locked(h);
            return false;
        }

        bool copy_ok = true;
        int src_fd = -1;
        uint64_t copy_len = 0;
        bool aborted = false;
        {
            tt::ScopedLock sl(h->spool_mu);
            if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE) || h->spool_gen != gen) {
                spool_lease_release_locked(h);
                aborted = true;
            } else {
                copy_len = h->spool.len;
                if (copy_len > 0) {
                    if (h->spool.fd < 0) {
                        copy_ok = tt_pwrite_all(cfd, h->spool.mem.data(), (size_t)copy_len, 0);
                    } else {
                        src_fd = fcntl(h->spool.fd, F_DUPFD_CLOEXEC, 0);
                        if (src_fd < 0) copy_ok = false;
                    }
                }
            }
        }
        if (aborted) {
            close(cfd);
            unlink(new_unix.c_str());
            return false;
        }

        if (copy_ok && src_fd >= 0) {
            constexpr size_t kChunk = 65536;
            char stk[2048];
            char *heap = (char *)malloc(kChunk);
            char *buf = heap ? heap : stk;
            size_t chunk = heap ? kChunk : sizeof stk;
            uint64_t off = 0;
            while (off < copy_len) {
                size_t take = (size_t)std::min<uint64_t>((uint64_t)chunk, copy_len - off);
                if (!tt_pread_all(src_fd, buf, take, off) || !tt_pwrite_all(cfd, buf, take, off)) {
                    copy_ok = false;
                    break;
                }
                off += take;
            }
            free(heap);
            close(src_fd);
            src_fd = -1;
        }
        if (!copy_ok) {
            { tt::ScopedLock sl(h->spool_mu); spool_lease_release_locked(h); }
            close(cfd);
            unlink(new_unix.c_str());
            return false;
        }

        uint64_t new_eid = 0;
        CacheFT zft = { 0, 0 };
        BOOL committed = cache_commit_entry(req_url, new_win, zft, zft, UC_NORMAL_ENTRY,
                                            std::string(), ext, std::string(), std::string(),
                                            &new_eid, pin);
        if (!committed) {
            { tt::ScopedLock sl(h->spool_mu); spool_lease_release_locked(h); }
            close(cfd);
            unlink(new_unix.c_str());
            return false;
        }

        {
            tt::ScopedLock sl(h->spool_mu);
            if (__atomic_load_n(&h->closed, __ATOMIC_ACQUIRE) || h->spool_gen != gen) {
                spool_lease_release_locked(h);
                sl.unlock();
                close(cfd);
                if (pin && new_eid) cache_unpin_request_lock(req_url, new_eid);
                return false;
            }
            h->cache_url = req_url;
            h->cache_file_win = new_win;
            h->cache_file_unix = new_unix;
            h->cache_entry_id = new_eid;
            if (h->spool.cache_fd >= 0) close(h->spool.cache_fd);
            if (h->spool.eof) {
                close(cfd);
                h->spool.cache_fd = -1;
            } else {
                h->spool.cache_fd = cfd;
            }
            spool_lease_release_locked(h);
        }

        if (win_path_out) *win_path_out = std::move(new_win);
        if (url_out) *url_out = std::move(req_url);
        if (entry_id_out) *entry_id_out = new_eid;
        return true;
    }
    return false;
}

template <class C> HANDLE cache_retrieve_stream(const std::string &url, void *info, DWORD *cb,
                                                BOOL random_read, DWORD reserved)
{
    tt::KeepErrno ke;
    (void)random_read;
    if (url.empty() || !cb || reserved != 0 || !tt_mem_writable(cb, sizeof *cb)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    DWORD cb_in = *cb;
    std::string local_path;
    bool owned_file = false;
    uint64_t entry_id = 0;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto it = g_cache_entries->find(url);
        if (it == g_cache_entries->end()) {
            lk.reset();
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return nullptr;
        }
        CacheEntry &e = it->second;
        std::vector<C> v_url, v_file, v_hdr, v_ext;
        size_t need = calc_entry_bytes<C>(e, v_url, v_file, v_hdr, v_ext);
        if (!info || cb_in < need) {
            lk.reset();
            *cb = (DWORD)need;
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return nullptr;
        }
        if (!tt_mem_writable(info, need)) {
            lk.reset();
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        if (e.local_file_unix.empty()) {
            lk.reset();
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return nullptr;
        }
        /* Pin entry and copy path before dropping g_cache_mu so blocking disk I/O runs unlocked. */
        e.lock_count++;
        local_path = e.local_file_unix;
        owned_file = e.owned_file;
        entry_id = e.id;
    }

    int open_flags = O_RDONLY | O_NONBLOCK | O_CLOEXEC | (owned_file ? O_NOFOLLOW : 0);
    int fd;
    do { fd = open(local_path.c_str(), open_flags); } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        cache_unpin_entry(url, entry_id);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode)) {
        close(fd);
        cache_unpin_entry(url, entry_id);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK)) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    auto *st = new (std::nothrow) CacheStream;
    if (!st) {
        close(fd);
        cache_unpin_entry(url, entry_id);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }

    CacheEntry snap;
    uintptr_t hid = 0;
    {
        tt::ScopedLock lk(g_cache_mu);
        CacheEntry *ep = nullptr;
        auto eit = g_cache_entries->find(url);
        if (eit != g_cache_entries->end() && eit->second.id == entry_id) {
            ep = &eit->second;
        } else {
            for (auto &ret : *g_cache_retired) {
                if (ret.id == entry_id) { ep = &ret; break; }
            }
        }
        if (!ep) {
            lk.unlock();
            close(fd);
            delete st;
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return nullptr;
        }
        snap = *ep;
        st->entry_id = entry_id;
        st->url = ep->url;
        st->fd = fd;
        if (!tt::try_hash_insert_probe(*g_cache_streams)) {
            lk.unlock();
            close(fd);
            delete st;
            cache_unpin_entry(url, entry_id);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        ep->hit_rate++;
        ep->last_access = tt_kuser_system_time();
        snap.hit_rate = ep->hit_rate;
        snap.last_access = ep->last_access;
        hid = ++g_cache_stream_next;
        (*g_cache_streams)[hid] = st;
    }

    DWORD cb_out = cb_in;
    if (!pack_entry_info<C>(snap, info, &cb_out)) {
        DWORD err = tt_get_last_error();
        cache_unlock_stream((HANDLE)hid, 0);
        tt_set_last_error(err);
        return nullptr;
    }
    *cb = cb_out;
    return (HANDLE)hid;
}

BOOL cache_delete_entry(const std::string &url)
{
    if (url.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    CacheEntry e;
    CacheIndexSnap idx_snap;
    bool sharing = false;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto it = g_cache_entries->find(url);
        if (it == g_cache_entries->end()) {
            lk.reset();
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        if (it->second.lock_count > 0) {
            it->second.entry_type |= 0x00400000u /* PENDING_DELETE_CACHE_ENTRY */;
            idx_snap = snap_entry_locked(it->second);
            sharing = true;
        } else {
            e = std::move(it->second);
            g_cache_entries->erase(it);
            idx_snap = snap_gone_locked(url);
        }
    }
    flush_index_unlocked(idx_snap);
    if (sharing) {
        tt_set_last_error(32 /* ERROR_SHARING_VIOLATION */);
        return FALSE;
    }
    if (e.owned_file) delete_cache_file_unlocked(e.local_file_win, e.local_file_unix);
    return TRUE;
}

bool match_search_pattern(const CacheEntry &e, const std::string &pat)
{
    if (pat.empty()) return true;
    auto istarts = [](const std::string &s, const std::string &pre) {
        if (s.size() < pre.size()) return false;
        for (size_t i = 0; i < pre.size(); i++)
            if (tt_ascii_tolower((unsigned char)s[i]) != tt_ascii_tolower((unsigned char)pre[i])) return false;
        return true;
    };
    if (!tt_ascii_strcasecmp(pat.c_str(), "cookie:"))
        return (e.entry_type & UC_COOKIE_ENTRY) != 0 || istarts(e.url, "cookie:");
    if (!tt_ascii_strcasecmp(pat.c_str(), "visited:"))
        return (e.entry_type & UC_URLHISTORY_ENTRY) != 0 || istarts(e.url, "visited:");
    return istarts(e.url, pat);
}

template <class C> HANDLE cache_find_first(const std::string &pattern, void *info, DWORD *cb)
{
    if (!cb || !tt_mem_writable(cb, sizeof *cb) || (info && *cb == 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::vector<std::string> matched;
    CacheEntry first;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        for (const auto &kv : *g_cache_entries) {
            if (!match_search_pattern(kv.second, pattern)) continue;
            if (!tt::try_vec_grow(matched, matched.size() + 1) ||
                !tt::try_alloc_probe(kv.first.size() + 32u)) {
                lk.reset();
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return nullptr;
            }
            matched.push_back(kv.first);
        }
        if (matched.empty()) {
            lk.reset();
            tt_set_last_error(ERROR_NO_MORE_ITEMS);
            return nullptr;
        }
        auto it = g_cache_entries->find(matched[0]);
        if (it == g_cache_entries->end()) {
            lk.reset();
            tt_set_last_error(ERROR_NO_MORE_ITEMS);
            return nullptr;
        }
        first = it->second;
    }
    if (!pack_entry_info<C>(first, info, cb)) return nullptr;
    auto *en = new (std::nothrow) CacheEnum;
    if (!en) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    en->urls = std::move(matched);
    en->pos = 1;
    uintptr_t hid = 0;
    {
        tt::ScopedLock lk(g_cache_mu);
        if (!tt::try_hash_insert_probe(*g_cache_enums)) {
            lk.unlock();
            delete en;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        hid = ++g_cache_enum_next;
        (*g_cache_enums)[hid] = en;
    }
    return (HANDLE)hid;
}

template <class C> WINAPI BOOL cache_find_next(HANDLE h, void *info, DWORD *cb)
{
    if (!cb || !tt_mem_writable(cb, sizeof *cb) || (info && *cb == 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD cb_in = *cb;
    CacheEntry snap;
    bool found = false;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto eit = g_cache_enums->find((uintptr_t)h);
        if (eit == g_cache_enums->end()) {
            lk.reset();
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        CacheEnum *en = eit->second;
        while (en->pos < en->urls.size()) {
            auto it = g_cache_entries->find(en->urls[en->pos]);
            if (it == g_cache_entries->end()) { en->pos++; continue; }
            std::vector<C> v_url, v_file, v_hdr, v_ext;
            size_t need = calc_entry_bytes<C>(it->second, v_url, v_file, v_hdr, v_ext);
            if (!info || cb_in < need) {
                lk.reset();
                *cb = (DWORD)need;
                tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
                return FALSE;
            }
            if (!tt_mem_writable(info, need)) {
                lk.reset();
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            snap = it->second;
            en->pos++;
            found = true;
            break;
        }
    }
    if (!found) {
        tt_set_last_error(ERROR_NO_MORE_ITEMS);
        return FALSE;
    }
    DWORD cb_out = cb_in;
    if (!pack_entry_info<C>(snap, info, &cb_out)) return FALSE;
    *cb = cb_out;
    return TRUE;
}

} // namespace

static WINAPI BOOL tt_CreateUrlCacheEntryW(const WCHAR *url, DWORD expected_size, const WCHAR *ext, WCHAR *file_name, DWORD reserved)
{
    std::string su, ow, se; DWORD err = ERROR_INVALID_PARAMETER;
    if (!cache_encode_url_w(url, su, ow, &err) || !safe_u8(ext, se)) { tt_set_last_error(err); return FALSE; }
    return cache_create_entry<WCHAR>(su, expected_size, se, file_name, reserved);
}
static WINAPI BOOL tt_CreateUrlCacheEntryA(const char *url, DWORD expected_size, const char *ext, char *file_name, DWORD reserved)
{
    std::string su, se;
    if (!url || !safe_raw_a(url, su) || !safe_a8(ext, se)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return cache_create_entry<char>(su, expected_size, se, file_name, reserved);
}
static WINAPI BOOL tt_CommitUrlCacheEntryW(const WCHAR *url, const WCHAR *local_file,
                                           CacheFT expire_ft, CacheFT mod_ft, DWORD entry_type,
                                           const WCHAR *hdrs, DWORD hdr_chars,
                                           const WCHAR *ext, const WCHAR *orig_url)
{
    std::string su, ow, sf, se, so; DWORD err = ERROR_INVALID_PARAMETER;
    if (!cache_encode_url_w(url, su, ow, &err) || !safe_u8(local_file, sf) || !safe_u8(ext, se) || !safe_u8(orig_url, so)) {
        tt_set_last_error(err); return FALSE;
    }
    std::string h;
    if (hdrs) {
        size_t slen = 0;
        if (hdr_chars) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)hdr_chars, sizeof(WCHAR), &bytes) || !tt_mem_readable(hdrs, bytes)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
            }
            slen = hdr_chars;
        } else if (!tt_peek_len(hdrs, &slen)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        bool oom = false;
        if (!w_to_u8_fallible(hdrs, slen, h, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE;
        }
        while (!h.empty() && h.back() == '\0') h.pop_back();
    }
    return cache_commit_entry(su, sf, expire_ft, mod_ft, entry_type, h, se, so, ow);
}
static WINAPI BOOL tt_CommitUrlCacheEntryA(const char *url, const char *local_file,
                                           CacheFT expire_ft, CacheFT mod_ft, DWORD entry_type,
                                           const BYTE *hdrs, DWORD hdr_bytes,
                                           const char *ext, const char *orig_url)
{
    std::string su, sf, se, so;
    if (!url || !safe_raw_a(url, su) || !safe_a8(local_file, sf) || !safe_a8(ext, se) || !safe_a8(orig_url, so)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    std::string h;
    if (hdrs) {
        size_t slen = 0;
        if (hdr_bytes) {
            if (!tt_mem_readable(hdrs, hdr_bytes)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            slen = hdr_bytes;
        } else if (!tt_peek_len((const char *)hdrs, &slen)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        bool oom = false;
        if (!a_to_a8_fallible((const char *)hdrs, slen, h, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE;
        }
        while (!h.empty() && h.back() == '\0') h.pop_back();
    }
    return cache_commit_entry(su, sf, expire_ft, mod_ft, entry_type, h, se, so);
}
static WINAPI BOOL tt_GetUrlCacheEntryInfoExW(const WCHAR *url, void *info, DWORD *cb, WCHAR *redir, DWORD *cb_redir, void *reserved, DWORD flags)
{
    (void)flags;
    std::string su, ow; DWORD err = ERROR_INVALID_PARAMETER;
    if (!url || redir || cb_redir || reserved || !cache_encode_url_w(url, su, ow, &err)) { tt_set_last_error(err); return FALSE; }
    return cache_get_info<WCHAR>(su, info, cb);
}
static WINAPI BOOL tt_GetUrlCacheEntryInfoExA(const char *url, void *info, DWORD *cb, char *redir, DWORD *cb_redir, void *reserved, DWORD flags)
{
    (void)flags;
    std::string su;
    if (!url || redir || cb_redir || reserved || !safe_raw_a(url, su)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return cache_get_info<char>(su, info, cb);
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
    std::string su, ow; DWORD err = ERROR_INVALID_PARAMETER;
    if (!cache_encode_url_w(url, su, ow, &err) || su.empty()) { tt_set_last_error(err); return FALSE; }
    return cache_set_info<WCHAR>(su, info, fc);
}
static WINAPI BOOL tt_SetUrlCacheEntryInfoA(const char *url, const CacheEntryInfo<char> *info, DWORD fc)
{
    std::string su;
    if (!url || !safe_raw_a(url, su) || su.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return cache_set_info<char>(su, info, fc);
}
static WINAPI BOOL tt_RetrieveUrlCacheEntryFileW(const WCHAR *url, void *info, DWORD *cb, DWORD reserved)
{
    std::string su, ow; DWORD err = ERROR_INVALID_PARAMETER;
    if (!cache_encode_url_w(url, su, ow, &err) || su.empty()) { tt_set_last_error(err); return FALSE; }
    return cache_retrieve_file<WCHAR>(su, info, cb, reserved);
}
static WINAPI BOOL tt_RetrieveUrlCacheEntryFileA(const char *url, void *info, DWORD *cb, DWORD reserved)
{
    std::string su;
    if (!url || !safe_raw_a(url, su) || su.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return cache_retrieve_file<char>(su, info, cb, reserved);
}
static WINAPI BOOL tt_UnlockUrlCacheEntryFileW(const WCHAR *url, DWORD reserved)
{
    std::string su, ow; DWORD err = ERROR_INVALID_PARAMETER;
    if (!url || reserved != 0 || !cache_encode_url_w(url, su, ow, &err) || su.empty()) { tt_set_last_error(err); return FALSE; }
    return cache_unlock_file(su, reserved);
}
static WINAPI BOOL tt_UnlockUrlCacheEntryFileA(const char *url, DWORD reserved)
{
    std::string su;
    if (!url || reserved != 0 || !safe_raw_a(url, su) || su.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return cache_unlock_file(su, reserved);
}
static WINAPI BOOL tt_UnlockUrlCacheEntryFile(const char *url, DWORD reserved)
{
    return tt_UnlockUrlCacheEntryFileA(url, reserved);
}
static WINAPI HANDLE tt_RetrieveUrlCacheEntryStreamW(const WCHAR *url, void *info, DWORD *cb, BOOL random_read, DWORD reserved)
{
    std::string su, ow; DWORD err = ERROR_INVALID_PARAMETER;
    if (!cache_encode_url_w(url, su, ow, &err) || su.empty()) { tt_set_last_error(err); return nullptr; }
    return cache_retrieve_stream<WCHAR>(su, info, cb, random_read, reserved);
}
static WINAPI HANDLE tt_RetrieveUrlCacheEntryStreamA(const char *url, void *info, DWORD *cb, BOOL random_read, DWORD reserved)
{
    std::string su;
    if (!url || !safe_raw_a(url, su) || su.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return cache_retrieve_stream<char>(su, info, cb, random_read, reserved);
}
static WINAPI BOOL tt_ReadUrlCacheEntryStream(HANDLE h, DWORD loc, void *buf, DWORD *len, DWORD reserved)
{
    tt::KeepErrno ke;
    int fd = -1;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto it = g_cache_streams->find((uintptr_t)h);
        if (it == g_cache_streams->end()) {
            lk.reset();
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        fd = fcntl(it->second->fd, F_DUPFD_CLOEXEC, 0);
    }
    if (fd < 0) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (reserved != 0 || !len || !tt_mem_writable(len, sizeof *len) ||
        (*len > 0 && (!buf || !tt_mem_writable(buf, *len)))) {
        close(fd);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD want = *len;
    ssize_t got = want ? tt_pread_some(fd, buf, want, loc) : 0;
    close(fd);
    if (got < 0) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return FALSE;
    }
    *len = (DWORD)got;
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_UnlockUrlCacheEntryStream(HANDLE h, DWORD reserved)
{
    return cache_unlock_stream(h, reserved);
}
static WINAPI BOOL tt_DeleteUrlCacheEntryW(const WCHAR *url)
{
    std::string su, ow; DWORD err = ERROR_INVALID_PARAMETER;
    if (!cache_encode_url_w(url, su, ow, &err) || su.empty()) { tt_set_last_error(err); return FALSE; }
    return cache_delete_entry(su);
}
static WINAPI BOOL tt_DeleteUrlCacheEntryA(const char *url)
{
    std::string su;
    if (!url || !safe_raw_a(url, su) || su.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return cache_delete_entry(su);
}
static WINAPI BOOL tt_DeleteUrlCacheEntry(const char *url) { return tt_DeleteUrlCacheEntryA(url); }
static WINAPI HANDLE tt_FindFirstUrlCacheEntryW(const WCHAR *pattern, void *info, DWORD *cb)
{
    std::string ps;
    if (!safe_u8(pattern, ps, 8192)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return cache_find_first<WCHAR>(ps, info, cb);
}
static WINAPI HANDLE tt_FindFirstUrlCacheEntryA(const char *pattern, void *info, DWORD *cb)
{
    std::string ps;
    if (!safe_a8(pattern, ps, 8192)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return cache_find_first<char>(ps, info, cb);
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
    std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
    ensure_cache_init_locked(lk);
    auto it = g_cache_enums->find((uintptr_t)h);
    if (it != g_cache_enums->end()) {
        CacheEnum *en = it->second;
        g_cache_enums->erase(it);
        delete en;
        return TRUE;
    }
    auto git = g_cache_group_enums->find((uintptr_t)h);
    if (git != g_cache_group_enums->end()) {
        CacheGroupEnum *en = git->second;
        g_cache_group_enums->erase(git);
        delete en;
        return TRUE;
    }
    auto cit = g_cache_container_enums->find((uintptr_t)h);
    if (cit != g_cache_container_enums->end()) {
        CacheContainerEnum *en = cit->second;
        g_cache_container_enums->erase(cit);
        delete en;
        return TRUE;
    }
    lk.reset();
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}

/* ---- URL Cache Groups, Containers, Config & Ex Enum ---- */
static WINAPI CacheGroupId tt_CreateUrlCacheGroup(DWORD flags, void *reserved)
{
    if (reserved != nullptr) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    CacheGroupId gid = 0;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        if (!map_insert_oom_ok(*g_cache_groups)) {
            lk.reset();
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        constexpr DWORD CACHEGROUP_FLAG_GIDONLY = 0x00000004u;
        CacheGroup g;
        g.id = g_cache_group_seq++;
        g.flags = flags;
        g.type = (flags & CACHEGROUP_FLAG_GIDONLY) ? 0u : 0x1u;
        g.disk_quota = g_cache_quota_kb;
        gid = g.id;
        (*g_cache_groups)[g.id] = std::move(g);
    }
    tt_set_last_error(0);
    return gid;
}

static WINAPI BOOL tt_DeleteUrlCacheGroup(CacheGroupId gid, DWORD flags, void *reserved)
{
    if (reserved != nullptr) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (gid == 0) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    std::vector<std::string> to_unlink;
    CacheIndexSnap idx_snap;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto git = g_cache_groups->find(gid);
        if (git == g_cache_groups->end()) {
            lk.reset();
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        g_cache_groups->erase(git);
        bool flush_entries = (flags & 0x00000002u /* CACHEGROUP_FLAG_FLUSHURL_ONDELETE */) != 0;
        std::vector<std::string> to_delete;
        for (auto &kv : *g_cache_entries) {
            if (kv.second.groups.erase(gid) > 0 && flush_entries) {
                if (tt::try_vec_grow(to_delete, to_delete.size() + 1) && tt::try_alloc_probe(kv.first.size() + 32u))
                    to_delete.push_back(kv.first);
            }
        }
        for (const std::string &u : to_delete) {
            auto it = g_cache_entries->find(u);
            if (it != g_cache_entries->end()) {
                if (it->second.lock_count > 0 && !tt::try_vec_grow(*g_cache_retired, g_cache_retired->size() + 1)) continue;
                CacheEntry e = std::move(it->second);
                g_cache_entries->erase(it);
                if (e.lock_count > 0) g_cache_retired->push_back(std::move(e));
                else if (e.owned_file && !e.local_file_unix.empty() && tt::try_vec_grow(to_unlink, to_unlink.size() + 1))
                    to_unlink.push_back(std::move(e.local_file_unix));
            }
        }
        if (!to_delete.empty()) idx_snap = snap_index_locked();
    }
    for (const std::string &p : to_unlink) safe_unlink_cache_file(p);
    flush_index_unlocked(idx_snap);
    return TRUE;
}

static WINAPI HANDLE tt_FindFirstUrlCacheGroup(DWORD flags, DWORD filter, void *search_cond, DWORD search_cond_sz, CacheGroupId *out_gid, void *reserved)
{
    (void)flags; (void)filter; (void)search_cond; (void)search_cond_sz;
    if (!out_gid || reserved != nullptr || !tt_mem_writable(out_gid, sizeof *out_gid)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    CacheGroupId first_id = 0;
    uintptr_t hid = 0;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        if (g_cache_groups->empty()) {
            lk.reset();
            tt_set_last_error(ERROR_NO_MORE_ITEMS);
            return nullptr;
        }
        auto *en = new (std::nothrow) CacheGroupEnum;
        if (!en || !tt::try_vec_grow(en->ids, g_cache_groups->size()) || !tt::try_hash_insert_probe(*g_cache_group_enums)) {
            delete en;
            lk.reset();
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        for (const auto &kv : *g_cache_groups) en->ids.push_back(kv.first);
        first_id = en->ids[0];
        en->pos = 1;
        hid = ++g_cache_enum_next;
        (*g_cache_group_enums)[hid] = en;
    }
    *out_gid = first_id;
    return (HANDLE)hid;
}

static WINAPI BOOL tt_FindNextUrlCacheGroup(HANDLE h, CacheGroupId *out_gid, void *reserved)
{
    if (!out_gid || reserved != nullptr || !tt_mem_writable(out_gid, sizeof *out_gid)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
    ensure_cache_init_locked(lk);
    auto it = g_cache_group_enums->find((uintptr_t)h);
    if (it == g_cache_group_enums->end()) {
        lk.reset();
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    CacheGroupEnum *en = it->second;
    while (en->pos < en->ids.size()) {
        CacheGroupId id = en->ids[en->pos++];
        if (g_cache_groups->find(id) != g_cache_groups->end()) {
            lk.reset();
            *out_gid = id;
            return TRUE;
        }
    }
    lk.reset();
    tt_set_last_error(ERROR_NO_MORE_ITEMS);
    return FALSE;
}

template <class C> static BOOL get_group_attr_impl(CacheGroupId gid, DWORD flags, DWORD attrs, CacheGroupInfo<C> *info, DWORD *cb, void *reserved)
{
    (void)flags; (void)attrs;
    if (gid == 0 || !cb || reserved != nullptr || !tt_mem_writable(cb, sizeof *cb)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!info || *cb < sizeof(CacheGroupInfo<C>)) {
        *cb = (DWORD)sizeof(CacheGroupInfo<C>);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(info, sizeof(CacheGroupInfo<C>))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    CacheGroup g;
    ULONGLONG usage_bytes = 0;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto it = g_cache_groups->find(gid);
        if (it == g_cache_groups->end()) {
            lk.reset();
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        g = it->second;
        for (const auto &kv : *g_cache_entries) {
            if (kv.second.groups.count(gid)) usage_bytes += kv.second.file_size;
        }
    }
    memset(info, 0, sizeof *info);
    info->dwGroupSize = (DWORD)sizeof *info;
    info->dwGroupFlags = g.flags;
    info->dwGroupType = g.type;
    info->dwDiskUsage = (DWORD)((usage_bytes + 1023ull) / 1024ull);
    info->dwDiskQuota = g.disk_quota;
    memcpy(info->dwOwnerStorage, g.owner_storage, sizeof info->dwOwnerStorage);
    if constexpr (std::is_same_v<C, char>) {
        std::string a = ua8(g.name);
        size_t n = std::min(a.size(), (size_t)119);
        if (n) memcpy(info->szGroupName, a.data(), n);
        info->szGroupName[n] = 0;
    } else {
        std::vector<WCHAR> w = utf8_to_w(g.name);
        size_t n = std::min(w.size(), (size_t)119);
        if (n) memcpy(info->szGroupName, w.data(), n * sizeof(WCHAR));
        info->szGroupName[n] = 0;
    }
    *cb = (DWORD)sizeof *info;
    return TRUE;
}
static WINAPI BOOL tt_GetUrlCacheGroupAttributeA(CacheGroupId gid, DWORD f, DWORD a, CacheGroupInfo<char> *i, DWORD *cb, void *r) { return get_group_attr_impl<char>(gid, f, a, i, cb, r); }
static WINAPI BOOL tt_GetUrlCacheGroupAttributeW(CacheGroupId gid, DWORD f, DWORD a, CacheGroupInfo<WCHAR> *i, DWORD *cb, void *r) { return get_group_attr_impl<WCHAR>(gid, f, a, i, cb, r); }

template <class C> static BOOL set_group_attr_impl(CacheGroupId gid, DWORD flags, DWORD attrs, CacheGroupInfo<C> *info, void *reserved)
{
    (void)flags;
    if (gid == 0 || !info || reserved != nullptr || !tt_mem_readable(info, sizeof(CacheGroupInfo<C>))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    CacheGroupInfo<C> snap{};
    memcpy(&snap, info, sizeof snap);
    std::string new_name;
    if (attrs & 0x00000010u /* GROUPNAME */) {
        if constexpr (std::is_same_v<C, char>) {
            size_t n = strnlen(snap.szGroupName, 120);
            new_name = a8(snap.szGroupName, (int)n);
        } else {
            size_t n = 0;
            while (n < 120 && snap.szGroupName[n]) n++;
            new_name = u8(snap.szGroupName, (int)n);
        }
    }
    std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
    ensure_cache_init_locked(lk);
    auto it = g_cache_groups->find(gid);
    if (it == g_cache_groups->end()) {
        lk.reset();
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    CacheGroup &g = it->second;
    if (attrs & 0x00000002u /* FLAG */) g.flags = snap.dwGroupFlags;
    if (attrs & 0x00000004u /* TYPE */) g.type = snap.dwGroupType;
    if (attrs & 0x00000008u /* QUOTA */) g.disk_quota = snap.dwDiskQuota;
    if (attrs & 0x00000020u /* STORAGE */) memcpy(g.owner_storage, snap.dwOwnerStorage, sizeof g.owner_storage);
    if (attrs & 0x00000010u /* GROUPNAME */) g.name = std::move(new_name);
    return TRUE;
}
static WINAPI BOOL tt_SetUrlCacheGroupAttributeA(CacheGroupId gid, DWORD f, DWORD a, CacheGroupInfo<char> *i, void *r) { return set_group_attr_impl<char>(gid, f, a, i, r); }
static WINAPI BOOL tt_SetUrlCacheGroupAttributeW(CacheGroupId gid, DWORD f, DWORD a, CacheGroupInfo<WCHAR> *i, void *r) { return set_group_attr_impl<WCHAR>(gid, f, a, i, r); }

static BOOL set_entry_group_impl(const std::string &url, DWORD flags, CacheGroupId gid, void *reserved)
{
    if (url.empty() || gid == 0 || reserved != nullptr) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
    ensure_cache_init_locked(lk);
    auto eit = g_cache_entries->find(url);
    if (eit == g_cache_entries->end()) {
        lk.reset();
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    if (flags == 1u /* INTERNET_CACHE_GROUP_REMOVE */) {
        eit->second.groups.erase(gid);
    } else {
        if (g_cache_groups->find(gid) == g_cache_groups->end()) {
            lk.reset();
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        if (!eit->second.groups.count(gid) && !map_insert_oom_ok(eit->second.groups)) {
            lk.reset();
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        eit->second.groups.insert(gid);
    }
    return TRUE;
}
static WINAPI BOOL tt_SetUrlCacheEntryGroupA(const char *url, DWORD f, CacheGroupId gid, BYTE *ga, DWORD cga, void *r)
{
    (void)ga; (void)cga;
    std::string su;
    if (!url || !safe_a8(url, su)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return set_entry_group_impl(su, f, gid, r);
}
static WINAPI BOOL tt_SetUrlCacheEntryGroup(const char *url, DWORD f, CacheGroupId gid, BYTE *ga, DWORD cga, void *r)
{
    return tt_SetUrlCacheEntryGroupA(url, f, gid, ga, cga, r);
}
static WINAPI BOOL tt_SetUrlCacheEntryGroupW(const WCHAR *url, DWORD f, CacheGroupId gid, BYTE *ga, DWORD cga, void *r)
{
    (void)ga; (void)cga;
    std::string su;
    if (!url || !safe_u8(url, su)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return set_entry_group_impl(su, f, gid, r);
}

template <class C> static HANDLE cache_find_first_ex(const std::string &pattern, DWORD flags, DWORD filter, CacheGroupId gid,
                                                     void *info, DWORD *cb, void *ga, DWORD *cga, void *reserved)
{
    (void)flags;
    if (!cb || ga != nullptr || cga != nullptr || reserved != nullptr || !tt_mem_writable(cb, sizeof *cb)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::vector<std::string> matched;
    CacheEntry first;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        for (const auto &kv : *g_cache_entries) {
            const CacheEntry &e = kv.second;
            if (!match_search_pattern(e, pattern)) continue;
            if (filter && (e.entry_type & filter) == 0) continue;
            if (gid != 0 && !e.groups.count(gid)) continue;
            if (!tt::try_vec_grow(matched, matched.size() + 1) ||
                !tt::try_alloc_probe(kv.first.size() + 32u)) {
                lk.reset();
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return nullptr;
            }
            matched.push_back(kv.first);
        }
        if (matched.empty()) {
            lk.reset();
            tt_set_last_error(ERROR_NO_MORE_ITEMS);
            return nullptr;
        }
        auto it = g_cache_entries->find(matched[0]);
        if (it == g_cache_entries->end()) {
            lk.reset();
            tt_set_last_error(ERROR_NO_MORE_ITEMS);
            return nullptr;
        }
        first = it->second;
    }
    if (!pack_entry_info<C>(first, info, cb)) return nullptr;
    auto *en = new (std::nothrow) CacheEnum;
    if (!en) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    en->urls = std::move(matched);
    en->pos = 1;
    uintptr_t hid = 0;
    {
        tt::ScopedLock lk(g_cache_mu);
        if (!tt::try_hash_insert_probe(*g_cache_enums)) {
            lk.unlock();
            delete en;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        hid = ++g_cache_enum_next;
        (*g_cache_enums)[hid] = en;
    }
    return (HANDLE)hid;
}
static WINAPI HANDLE tt_FindFirstUrlCacheEntryExA(const char *pat, DWORD f, DWORD flt, CacheGroupId gid, void *info, DWORD *cb, void *ga, DWORD *cga, void *r)
{
    std::string ps;
    if (!safe_a8(pat, ps, 8192)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return cache_find_first_ex<char>(ps, f, flt, gid, info, cb, ga, cga, r);
}
static WINAPI HANDLE tt_FindFirstUrlCacheEntryExW(const WCHAR *pat, DWORD f, DWORD flt, CacheGroupId gid, void *info, DWORD *cb, void *ga, DWORD *cga, void *r)
{
    std::string ps;
    if (!safe_u8(pat, ps, 8192)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return cache_find_first_ex<WCHAR>(ps, f, flt, gid, info, cb, ga, cga, r);
}
static WINAPI BOOL tt_FindNextUrlCacheEntryExA(HANDLE h, void *info, DWORD *cb, void *ga, DWORD *cga, void *r)
{
    if (ga || cga || r) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return cache_find_next<char>(h, info, cb);
}
static WINAPI BOOL tt_FindNextUrlCacheEntryExW(HANDLE h, void *info, DWORD *cb, void *ga, DWORD *cga, void *r)
{
    if (ga || cga || r) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return cache_find_next<WCHAR>(h, info, cb);
}

static BOOL create_container_impl(const std::string &name, const std::string &prefix, const std::string &path_win, DWORD kb_limit, DWORD type, DWORD opts)
{
    if (name.empty() || prefix.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
    ensure_cache_init_locked(lk);
    if (g_cache_containers->find(name) != g_cache_containers->end()) {
        lk.reset();
        tt_set_last_error(ERROR_ALREADY_EXISTS);
        return FALSE;
    }
    if (!map_insert_oom_ok(*g_cache_containers, name.size() + 32u)) {
        lk.reset();
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    CacheContainer cc;
    cc.name = name;
    cc.prefix = prefix;
    cc.path_win = path_win.empty() ? (g_cache_dir_win + "\\" + sanitize_token(name, 32)) : path_win;
    cc.kb_limit = kb_limit ? kb_limit : g_cache_quota_kb;
    cc.type = type;
    cc.options = opts;
    if (char *u = tt_win_to_unix(cc.path_win.c_str())) {
        ensure_dir_p(u);
        free(u);
    }
    (*g_cache_containers)[name] = std::move(cc);
    return TRUE;
}
static WINAPI BOOL tt_CreateUrlCacheContainerA(const char *name, const char *prefix, const char *path, DWORD kb, DWORD type, DWORD opts, void *buf, DWORD *cb)
{
    (void)buf; (void)cb;
    std::string ns, prs, ps;
    if (!name || !prefix || !safe_a8(name, ns, 2048) || !safe_a8(prefix, prs, 2048) || !safe_a8(path, ps, 4096)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return create_container_impl(ns, prs, ps, kb, type, opts);
}
static WINAPI BOOL tt_CreateUrlCacheContainerW(const WCHAR *name, const WCHAR *prefix, const WCHAR *path, DWORD kb, DWORD type, DWORD opts, void *buf, DWORD *cb)
{
    (void)buf; (void)cb;
    std::string ns, prs, ps;
    if (!name || !prefix || !safe_u8(name, ns, 2048) || !safe_u8(prefix, prs, 2048) || !safe_u8(path, ps, 4096)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return create_container_impl(ns, prs, ps, kb, type, opts);
}

static BOOL delete_container_impl(const std::string &name, DWORD opts)
{
    (void)opts;
    if (name.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
    ensure_cache_init_locked(lk);
    auto it = g_cache_containers->find(name);
    if (it == g_cache_containers->end()) {
        lk.reset();
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    g_cache_containers->erase(it);
    return TRUE;
}
static WINAPI BOOL tt_DeleteUrlCacheContainerA(const char *name, DWORD opts)
{
    std::string ns;
    if (!name || !safe_a8(name, ns, 2048)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return delete_container_impl(ns, opts);
}
static WINAPI BOOL tt_DeleteUrlCacheContainerW(const WCHAR *name, DWORD opts)
{
    std::string ns;
    if (!name || !safe_u8(name, ns, 2048)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return delete_container_impl(ns, opts);
}

template <class C> static BOOL pack_container_info(const CacheContainer &cc, void *buf, DWORD *cb)
{
    if (!cb || !tt_mem_writable(cb, sizeof *cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::vector<C> v_name = encode_str<C>(cc.name);
    std::vector<C> v_pre = encode_str<C>(cc.prefix);
    size_t need = sizeof(CacheContainerInfo<C>) + (v_name.size() + 1) * sizeof(C) + (v_pre.size() + 1) * sizeof(C);
    if (!buf || *cb < need) { *cb = (DWORD)need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE *base = (BYTE *)buf;
    memset(base, 0, sizeof(CacheContainerInfo<C>));
    auto *info = (CacheContainerInfo<C> *)base;
    info->dwCacheVersion = 1;
    size_t off = sizeof(CacheContainerInfo<C>);
    auto put = [&](const std::vector<C> &v) -> C * {
        C *dst = (C *)(base + off);
        if (!v.empty()) memcpy(dst, v.data(), v.size() * sizeof(C));
        dst[v.size()] = 0;
        off += (v.size() + 1) * sizeof(C);
        return dst;
    };
    info->lpszName = put(v_name);
    info->lpszCachePrefix = put(v_pre);
    *cb = (DWORD)need;
    return TRUE;
}

template <class C> static HANDLE find_first_container_impl(DWORD *modified, void *info, DWORD *cb, DWORD opts)
{
    (void)opts;
    if (!cb || !tt_mem_writable(cb, sizeof *cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (modified) {
        if (!tt_mem_writable(modified, sizeof *modified)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        *modified = 0;
    }
    std::vector<CacheContainer> items;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        if (g_cache_containers->empty()) {
            lk.reset();
            tt_set_last_error(ERROR_NO_MORE_ITEMS);
            return nullptr;
        }
        if (!tt::try_vec_grow(items, g_cache_containers->size())) {
            lk.reset();
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        for (const auto &kv : *g_cache_containers) items.push_back(kv.second);
    }
    if (!pack_container_info<C>(items[0], info, cb)) return nullptr;
    auto *en = new (std::nothrow) CacheContainerEnum;
    if (!en) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    en->items = std::move(items);
    en->pos = 1;
    uintptr_t hid = 0;
    {
        tt::ScopedLock lk(g_cache_mu);
        if (!tt::try_hash_insert_probe(*g_cache_container_enums)) {
            lk.unlock();
            delete en;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        hid = ++g_cache_enum_next;
        (*g_cache_container_enums)[hid] = en;
    }
    return (HANDLE)hid;
}
template <class C> static BOOL find_next_container_impl(HANDLE h, void *info, DWORD *cb)
{
    if (!cb || !tt_mem_writable(cb, sizeof *cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD cb_in = *cb;
    CacheContainer item;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto it = g_cache_container_enums->find((uintptr_t)h);
        if (it == g_cache_container_enums->end()) {
            lk.reset();
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        CacheContainerEnum *en = it->second;
        if (en->pos >= en->items.size()) {
            lk.reset();
            tt_set_last_error(ERROR_NO_MORE_ITEMS);
            return FALSE;
        }
        item = en->items[en->pos];
        std::vector<C> v_name = encode_str<C>(item.name);
        std::vector<C> v_pre = encode_str<C>(item.prefix);
        size_t need = sizeof(CacheContainerInfo<C>) + (v_name.size() + 1) * sizeof(C) + (v_pre.size() + 1) * sizeof(C);
        if (!info || cb_in < need) {
            lk.reset();
            *cb = (DWORD)need;
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        if (!tt_mem_writable(info, need)) {
            lk.reset();
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        en->pos++;
    }
    DWORD cb_out = cb_in;
    if (!pack_container_info<C>(item, info, &cb_out)) return FALSE;
    *cb = cb_out;
    return TRUE;
}
static WINAPI HANDLE tt_FindFirstUrlCacheContainerA(DWORD *m, void *i, DWORD *cb, DWORD o) { return find_first_container_impl<char>(m, i, cb, o); }
static WINAPI HANDLE tt_FindFirstUrlCacheContainerW(DWORD *m, void *i, DWORD *cb, DWORD o) { return find_first_container_impl<WCHAR>(m, i, cb, o); }
static WINAPI BOOL tt_FindNextUrlCacheContainerA(HANDLE h, void *i, DWORD *cb) { return find_next_container_impl<char>(h, i, cb); }
static WINAPI BOOL tt_FindNextUrlCacheContainerW(HANDLE h, void *i, DWORD *cb) { return find_next_container_impl<WCHAR>(h, i, cb); }

template <class C> static BOOL get_config_info_impl(CacheConfigInfo<C> *info, DWORD *cb, DWORD fc)
{
    (void)fc;
    if (cb && !tt_mem_writable(cb, sizeof *cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (cb && (!info || *cb < sizeof *info)) {
        *cb = (DWORD)sizeof *info;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!info || !tt_mem_writable(info, sizeof *info)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD saved_sz = info->dwStructSize;
    ULONGLONG total_bytes = 0, exempt_bytes = 0;
    DWORD quota_kb = 0, sync_mode = 0;
    std::string cache_dir_win;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        for (const auto &kv : *g_cache_entries) {
            total_bytes += kv.second.file_size;
            if (kv.second.exempt_delta) exempt_bytes += kv.second.file_size;
        }
        quota_kb = g_cache_quota_kb;
        sync_mode = g_cache_sync_mode;
        cache_dir_win = g_cache_dir_win;
    }
    ULONGLONG normal_bytes = (total_bytes >= exempt_bytes) ? (total_bytes - exempt_bytes) : 0;
    memset(info, 0, sizeof *info);
    info->dwStructSize = saved_sz;
    info->dwContainer = 0;
    info->dwQuota = quota_kb;
    info->fPerUser = TRUE;
    info->dwSyncMode = sync_mode;
    info->dwNumCachePaths = 1;
    info->dwCacheSize = (DWORD)((total_bytes + 1023ull) / 1024ull);
    info->dwNormalUsage = (DWORD)((normal_bytes + 1023ull) / 1024ull);
    info->dwExemptUsage = (DWORD)((exempt_bytes + 1023ull) / 1024ull);
    std::string win_parent = cache_dir_win;
    size_t bsl = win_parent.rfind('\\');
    if (bsl != std::string::npos) win_parent.resize(bsl);
    std::string p;
    if (fc == 0x00000200u /* CACHE_CONFIG_COOKIES_PATHS_FC */) p = win_parent + "\\INetCookies\\";
    else if (fc == 0x00000400u /* CACHE_CONFIG_HISTORY_PATHS_FC */) p = win_parent + "\\History\\History.IE5\\";
    else p = cache_dir_win + "\\IE\\";
    if constexpr (std::is_same_v<C, char>) {
        std::string a = ua8(p);
        size_t n = std::min(a.size(), (size_t)MAX_PATH - 1);
        if (n) memcpy(info->CachePath, a.data(), n);
        info->CachePath[n] = 0;
    } else {
        std::vector<WCHAR> w = utf8_to_w(p);
        size_t n = std::min(w.size(), (size_t)MAX_PATH - 1);
        if (n) memcpy(info->CachePath, w.data(), n * sizeof(WCHAR));
        info->CachePath[n] = 0;
    }
    if (cb) *cb = (DWORD)sizeof *info;
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_GetUrlCacheConfigInfoA(CacheConfigInfo<char> *i, DWORD *cb, DWORD fc) { return get_config_info_impl<char>(i, cb, fc); }
static WINAPI BOOL tt_GetUrlCacheConfigInfoW(CacheConfigInfo<WCHAR> *i, DWORD *cb, DWORD fc) { return get_config_info_impl<WCHAR>(i, cb, fc); }
static WINAPI BOOL tt_GetDiskInfoA(const char *path, DWORD *cluster_size, ULONGLONG *free_bytes, ULONGLONG *total_bytes)
{
    std::string ps;
    if (!path || !safe_a8(path, ps) || ps.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((cluster_size && !tt_mem_writable(cluster_size, sizeof *cluster_size)) ||
        (free_bytes && !tt_mem_writable(free_bytes, sizeof *free_bytes)) ||
        (total_bytes && !tt_mem_writable(total_bytes, sizeof *total_bytes))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    tt::KeepErrno ke;
    auto gdfs_ex = (BOOL (WINAPI *)(const char *, ULONGLONG *, ULONGLONG *, ULONGLONG *))TT_CACHED_BUILTIN("kernel32", "GetDiskFreeSpaceExA");
    auto gdfs = (BOOL (WINAPI *)(const char *, DWORD *, DWORD *, DWORD *, DWORD *))TT_CACHED_BUILTIN("kernel32", "GetDiskFreeSpaceA");
    ULONGLONG avail = 0, total = 0, free_all = 0;
    if (!gdfs_ex || !gdfs_ex(path, &avail, &total, &free_all)) {
        if (tt_get_last_error() == 0) tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return FALSE;
    }
    DWORD spc = 8, bps = 512, fc_dummy = 0, tc_dummy = 0;
    if (gdfs) gdfs(path, &spc, &bps, &fc_dummy, &tc_dummy);
    if (cluster_size) *cluster_size = spc * bps;
    if (free_bytes) *free_bytes = avail;
    if (total_bytes) *total_bytes = total;
    tt_set_last_error(0);
    return TRUE;
}

template <class C> static BOOL set_config_info_impl(CacheConfigInfo<C> *info, DWORD fc)
{
    if (!info || !tt_mem_readable(info, sizeof *info) || (fc & ~0x0003FFFFu)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD quota = info->dwQuota;
    DWORD sync_mode = info->dwSyncMode;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        if (fc & 0x00000800u /* CACHE_CONFIG_QUOTA_FC */) g_cache_quota_kb = quota;
        if (fc & 0x00000080u /* CACHE_CONFIG_SYNC_MODE_FC */) g_cache_sync_mode = sync_mode;
    }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetUrlCacheConfigInfoA(CacheConfigInfo<char> *i, DWORD fc) { return set_config_info_impl<char>(i, fc); }
static WINAPI BOOL tt_SetUrlCacheConfigInfoW(CacheConfigInfo<WCHAR> *i, DWORD fc) { return set_config_info_impl<WCHAR>(i, fc); }

static std::string norm_win_dir_key(const std::string &p)
{
    std::string s = p;
    for (char &c : s) {
        if (c == '/') c = '\\';
        else c = (char)tt_ascii_tolower((unsigned char)c);
    }
    while (s.size() > 3 && s.back() == '\\') s.pop_back();
    return s;
}

static BOOL free_cache_space_impl(const std::string &path, bool has_path, bool is_wide, DWORD pct_or_kb, DWORD filter)
{
    tt::KeepErrno ke;
    if (pct_or_kb == 0 || pct_or_kb > 100u || filter != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string target_unix;
    if (has_path) {
        bool ok_dir = false;
        if (!path.empty()) {
            if (char *u = tt_win_to_unix(path.c_str())) {
                struct stat st;
                ok_dir = (stat(u, &st) == 0 && S_ISDIR(st.st_mode));
                if (ok_dir) target_unix = u;
                free(u);
            }
        }
        if (!ok_dir) {
            tt_set_last_error(is_wide ? ERROR_FILE_NOT_FOUND : ERROR_PATH_NOT_FOUND);
            return FALSE;
        }
    }
    std::vector<std::string> to_unlink;
    CacheIndexSnap idx_snap;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        /* When a cache path is given, match entries by registered container URL prefix (or directory). */
        std::string match_prefix;
        bool has_prefix = false;
        if (has_path) {
            std::string norm_p = norm_win_dir_key(path);
            for (const auto &ckv : *g_cache_containers) {
                if (norm_win_dir_key(ckv.second.path_win) == norm_p) {
                    match_prefix = ckv.second.prefix;
                    has_prefix = true;
                    break;
                }
            }
        }
        auto entry_matches = [&](const std::string &url, const CacheEntry &e) -> bool {
            if (!has_path) return true;
            if (has_prefix) {
                if (match_prefix.empty()) return true;
                return url.size() >= match_prefix.size() &&
                       tt_ascii_strncasecmp(url.c_str(), match_prefix.c_str(), match_prefix.size()) == 0;
            }
            if (!target_unix.empty() && !e.local_file_unix.empty() && is_inside_dir(e.local_file_unix, target_unix))
                return true;
            return !target_unix.empty() && norm_win_dir_key(path) == norm_win_dir_key(g_cache_dir_win);
        };
        if (pct_or_kb == 100u) {
            /* 100% = flush all matching unlocked entries */
            std::vector<std::string> del;
            for (const auto &kv : *g_cache_entries) {
                if (kv.second.lock_count == 0 && entry_matches(kv.first, kv.second) &&
                    tt::try_vec_grow(del, del.size() + 1) && tt::try_alloc_probe(kv.first.size() + 32u))
                    del.push_back(kv.first);
            }
            for (const std::string &u : del) {
                auto it = g_cache_entries->find(u);
                if (it != g_cache_entries->end()) {
                    if (it->second.owned_file && !it->second.local_file_unix.empty() &&
                        tt::try_vec_grow(to_unlink, to_unlink.size() + 1))
                        to_unlink.push_back(std::move(it->second.local_file_unix));
                    g_cache_entries->erase(it);
                }
            }
            if (!del.empty()) idx_snap = snap_index_locked();
        } else if (pct_or_kb > 0) {
            /* Evict oldest matching unlocked entries until pct_or_kb% (if <=100) of total size is freed */
            std::vector<std::pair<uint64_t, std::string>> order;
            ULONGLONG total = 0;
            for (const auto &kv : *g_cache_entries) {
                if (!entry_matches(kv.first, kv.second)) continue;
                total += kv.second.file_size;
                if (kv.second.lock_count == 0 &&
                    tt::try_vec_grow(order, order.size() + 1) && tt::try_alloc_probe(kv.first.size() + 32u))
                    order.push_back({ kv.second.last_access, kv.first });
            }
            std::sort(order.begin(), order.end());
            bool changed = false;
            if (total == 0) {
                size_t to_evict = (pct_or_kb <= 100u)
                                      ? ((order.size() * (size_t)pct_or_kb + 99u) / 100u)
                                      : order.size();
                for (size_t idx = 0; idx < to_evict && idx < order.size(); idx++) {
                    auto it = g_cache_entries->find(order[idx].second);
                    if (it != g_cache_entries->end()) {
                        if (it->second.owned_file && !it->second.local_file_unix.empty() &&
                            tt::try_vec_grow(to_unlink, to_unlink.size() + 1))
                            to_unlink.push_back(std::move(it->second.local_file_unix));
                        g_cache_entries->erase(it);
                        changed = true;
                    }
                }
            } else {
                ULONGLONG target = (pct_or_kb <= 100u)
                                       ? ((total / 100u) * (ULONGLONG)pct_or_kb + ((total % 100u) * (ULONGLONG)pct_or_kb) / 100u)
                                       : ((ULONGLONG)pct_or_kb * 1024ull);
                if (target == 0) target = 1;
                ULONGLONG freed = 0;
                for (const auto &p : order) {
                    if (freed >= target) break;
                    auto it = g_cache_entries->find(p.second);
                    if (it != g_cache_entries->end()) {
                        freed += it->second.file_size;
                        if (it->second.owned_file && !it->second.local_file_unix.empty() &&
                            tt::try_vec_grow(to_unlink, to_unlink.size() + 1))
                            to_unlink.push_back(std::move(it->second.local_file_unix));
                        g_cache_entries->erase(it);
                        changed = true;
                    }
                }
            }
            if (changed) idx_snap = snap_index_locked();
        }
    }
    for (const std::string &p : to_unlink) safe_unlink_cache_file(p);
    flush_index_unlocked(idx_snap);
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_FreeUrlCacheSpaceA(const char *path, DWORD sz, DWORD flt)
{
    std::string ps;
    if (!safe_a8(path, ps, 4096)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return free_cache_space_impl(ps, path != nullptr, false, sz, flt);
}
static WINAPI BOOL tt_FreeUrlCacheSpaceW(const WCHAR *path, DWORD sz, DWORD flt)
{
    std::string ps;
    if (!safe_u8(path, ps, 4096)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return free_cache_space_impl(ps, path != nullptr, true, sz, flt);
}

static BOOL is_entry_expired_impl(const std::string &url, DWORD flags, CacheFT *ft)
{
    (void)flags;
    if (url.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ft && !tt_mem_writable(ft, sizeof *ft)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    CacheFT lm{};
    ULONGLONG exp = 0, now = 0;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto it = g_cache_entries->find(url);
        if (it == g_cache_entries->end()) {
            lk.reset();
            if (ft) *ft = { 0, 0 };
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        lm = u64_to_ft(it->second.last_modified);
        exp = it->second.expire_time;
        now = tt_kuser_system_time();
    }
    if (ft) *ft = lm;
    return (exp != 0 && exp <= now) ? TRUE : FALSE;
}
static WINAPI BOOL tt_IsUrlCacheEntryExpiredA(const char *url, DWORD f, CacheFT *ft)
{
    std::string us;
    if (!safe_a8(url, us, 8192)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return is_entry_expired_impl(us, f, ft);
}
static WINAPI BOOL tt_IsUrlCacheEntryExpiredW(const WCHAR *url, DWORD f, CacheFT *ft)
{
    std::string us;
    if (!safe_u8(url, us, 8192)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return is_entry_expired_impl(us, f, ft);
}

static WINAPI BOOL tt_IncrementUrlCacheHeaderData(DWORD idx, DWORD *out)
{
    if (idx >= 32 || (out && !tt_mem_writable(out, sizeof *out))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD v;
    { tt::ScopedLock lk(g_cache_mu); v = ++g_cache_header_data[idx]; }
    if (out) *out = v;
    tt_set_last_error(0);
    return TRUE;
}
/* LoadUrlCacheContent: Win11 26100 legacy IE stub returns FALSE */
static WINAPI BOOL tt_LoadUrlCacheContent(void)
{
    return FALSE;
}
namespace {
struct UrlCacheNotif {
    HANDLE hwnd;
    UINT msg;
    DWORD gid;
    DWORD filter;
};
std::vector<UrlCacheNotif> *g_cache_notifs = nullptr;
std::atomic<DWORD> g_wpad_cache_gen{ 0 };

void notify_url_cache_listeners(DWORD event_mask, WPARAM wp = 0, LPARAM lp = 0)
{
    std::vector<std::pair<HANDLE, UINT>> targets;
    {
        tt::ScopedLock lk(g_cache_mu);
        if (g_cache_notifs) {
            for (const auto &n : *g_cache_notifs) {
                if (n.hwnd && (n.filter & event_mask) && tt::try_vec_grow(targets, targets.size() + 1))
                    targets.push_back({ n.hwnd, n.msg });
            }
        }
    }
    if (targets.empty()) return;
    using post_msg_t = BOOL (WINAPI *)(HANDLE, UINT, WPARAM, LPARAM);
    auto post_msg = (post_msg_t)TT_CACHED_BUILTIN("user32", "PostMessageW");
    if (!post_msg) return;
    for (const auto &t : targets) post_msg(t.first, t.second, wp, lp);
}
} // namespace

static WINAPI DWORD tt_RegisterUrlCacheNotification(HANDLE hwnd, UINT msg, DWORD gid, DWORD filter,
                                                    DWORD reserved, DWORD reserved2)
{
    if (reserved != 0 || reserved2 != 0) return ERROR_INVALID_PARAMETER;
    if (hwnd && !msg) return ERROR_INVALID_PARAMETER;
    if (hwnd) {
        using is_win_t = BOOL (WINAPI *)(HANDLE);
        auto is_win = (is_win_t)TT_CACHED_BUILTIN("user32", "IsWindow");
        if (is_win && !is_win(hwnd)) return 1400 /* ERROR_INVALID_WINDOW_HANDLE */;
    }
    tt::ScopedLock lk(g_cache_mu);
    if (!g_cache_notifs) {
        g_cache_notifs = new (std::nothrow) std::vector<UrlCacheNotif>();
        if (!g_cache_notifs) return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (!hwnd || !filter) {
        g_cache_notifs->erase(
            std::remove_if(g_cache_notifs->begin(), g_cache_notifs->end(),
                           [&](const UrlCacheNotif &n) { return !hwnd || (n.hwnd == hwnd && (!msg || n.msg == msg)); }),
            g_cache_notifs->end());
    } else {
        bool updated = false;
        for (auto &n : *g_cache_notifs) {
            if (n.hwnd == hwnd && n.msg == msg) { n.gid = gid; n.filter = filter; updated = true; break; }
        }
        if (!updated) {
            if (!tt::try_vec_grow(*g_cache_notifs, g_cache_notifs->size() + 1)) return ERROR_NOT_ENOUGH_MEMORY;
            g_cache_notifs->push_back({ hwnd, msg, gid, filter });
        }
    }
    return 0;
}

static WINAPI DWORD tt_DeleteIE3Cache(HANDLE hwnd, HANDLE hinst, char *cmd, int show)
{
    (void)hwnd; (void)hinst; (void)show;
    size_t clen = 0;
    if (cmd && !tt_peek_len(cmd, &clen)) return ERROR_INVALID_PARAMETER;
    std::vector<std::string> unlink_paths;
    bool removed_any = false;
    CacheIndexSnap idx_snap;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        if (g_cache_entries) {
            for (auto it = g_cache_entries->begin(); it != g_cache_entries->end(); ) {
                const CacheEntry &e = it->second;
                if (e.lock_count == 0 && (e.entry_type & UC_NORMAL_ENTRY) && !(e.entry_type & 0x00000004u /* STICKY_CACHE_ENTRY */)) {
                    if (e.owned_file && !e.local_file_unix.empty() &&
                        tt::try_vec_grow(unlink_paths, unlink_paths.size() + 1) &&
                        tt::try_alloc_probe(e.local_file_unix.size() + 32u))
                        unlink_paths.push_back(e.local_file_unix);
                    it = g_cache_entries->erase(it);
                    removed_any = true;
                } else {
                    ++it;
                }
            }
            if (removed_any) idx_snap = snap_index_locked();
        }
    }
    flush_index_unlocked(idx_snap);
    { tt::KeepErrno ke; for (const auto &p : unlink_paths) unlink(p.c_str()); }
    if (removed_any) notify_url_cache_listeners(0xFFFFFFFFu);
    return 0;
}

static WINAPI DWORD tt_RunOnceUrlCache(HANDLE hwnd, HANDLE hinst, char *cmd, int show)
{
    (void)hwnd; (void)hinst; (void)show;
    size_t clen = 0;
    if (cmd && !tt_peek_len(cmd, &clen)) return ERROR_INVALID_PARAMETER;
    std::vector<std::string> unlink_paths;
    CacheIndexSnap idx_snap;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        if (g_cache_retired) {
            for (auto it = g_cache_retired->begin(); it != g_cache_retired->end(); ) {
                if (it->lock_count == 0) {
                    if (it->owned_file && !it->local_file_unix.empty() &&
                        tt::try_vec_grow(unlink_paths, unlink_paths.size() + 1))
                        unlink_paths.push_back(std::move(it->local_file_unix));
                    it = g_cache_retired->erase(it);
                } else {
                    ++it;
                }
            }
        }
        idx_snap = snap_index_locked();
    }
    flush_index_unlocked(idx_snap);
    { tt::KeepErrno ke; for (const auto &p : unlink_paths) unlink(p.c_str()); }
    return 0;
}

static WINAPI BOOL tt_DeleteWpadCacheForNetworks(DWORD flags)
{
    /* Bit 0: current network (1), bit 1: all networks (2), both (3). Reject 0 or unknown bits. */
    if (!flags || (flags & ~0x3u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<std::string> unlink_paths;
    bool removed_any = false;
    CacheIndexSnap idx_snap;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        if (g_cache_entries) {
            for (auto it = g_cache_entries->begin(); it != g_cache_entries->end(); ) {
                std::string low = it->first;
                for (char &ch : low) if (ch >= 'A' && ch <= 'Z') ch += 32;
                if (it->second.lock_count == 0 && (low.find("wpad.dat") != std::string::npos || low.find("://wpad") != std::string::npos)) {
                    if (it->second.owned_file && !it->second.local_file_unix.empty() &&
                        tt::try_vec_grow(unlink_paths, unlink_paths.size() + 1))
                        unlink_paths.push_back(std::move(it->second.local_file_unix));
                    it = g_cache_entries->erase(it);
                    removed_any = true;
                } else {
                    ++it;
                }
            }
            if (removed_any) idx_snap = snap_index_locked();
        }
    }
    flush_index_unlocked(idx_snap);
    { tt::KeepErrno ke; for (const auto &p : unlink_paths) unlink(p.c_str()); }
    g_wpad_cache_gen.fetch_add(1, std::memory_order_relaxed);
    if (removed_any) notify_url_cache_listeners(0xFFFFFFFFu);
    tt_set_last_error(0);
    return TRUE;
}

/* ---- legacy and internal exports (winineti.h; none is documented on learn.microsoft.com) ---- */

/* FtpGetFileEx / FtpPutFileEx (wininet.h): the remote name as the server's bytes (ANSI), the local one wide */
static WINAPI BOOL tt_FtpGetFileEx(HANDLE c, const char *remote, const WCHAR *local, BOOL fail_exist, DWORD attrs, DWORD flags, DWORD_PTR ctx)
{
    (void)attrs;
    if (!get_ftp_connect(c)) return FALSE;
    std::string s1, s2;
    if (!remote || !local || !safe_a8(remote, s1) || !safe_u8(local, s2)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return ftp_get_file_impl(c, s1, s2, fail_exist, flags, ctx);
}
static WINAPI BOOL tt_FtpPutFileEx(HANDLE c, const WCHAR *local, const char *remote, DWORD flags, DWORD_PTR ctx)
{
    if (!get_ftp_connect(c)) return FALSE;
    std::string s1, s2;
    if (!local || !remote || !safe_u8(local, s1) || !safe_a8(remote, s2)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return ftp_put_file_impl(c, s1, s2, flags, ctx);
}

/* Get/SetUrlCacheHeaderData: the 32 DWORD slots of the cache index header (CACHE_HEADER_DATA_*), the ones
 * IncrementUrlCacheHeaderData counts in */
static WINAPI BOOL tt_GetUrlCacheHeaderData(DWORD idx, DWORD *out)
{
    if (idx >= 32 || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD v;
    { tt::ScopedLock lk(g_cache_mu); v = g_cache_header_data[idx]; }
    if (!tt_probe_poke_copy(out, &v, sizeof v)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetUrlCacheHeaderData(DWORD idx, DWORD value)
{
    if (idx >= 32) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::ScopedLock lk(g_cache_mu);
    g_cache_header_data[idx] = value;
    return TRUE;
}

/* InternetWriteFileExA/W: InternetWriteFile with the data in an INTERNET_BUFFERS (the counterpart of
 * InternetReadFileEx; like it, only the first buffer of a chain is used). A short write is a failure. */
template <class C> static BOOL write_ex(HANDLE r, inet_buffers<C> *b)
{
    inet_buffers<C> in{};
    if (!b || !tt_peek_copy(&in, b, sizeof in)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (in.dwStructSize != sizeof in) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD done = 0;
    if (!tt_InternetWriteFile(r, in.lpvBuffer, in.dwBufferLength, &done)) return FALSE;
    if (done != in.dwBufferLength) { tt_set_last_error(ERROR_INTERNET_INTERNAL_ERROR); return FALSE; }
    return TRUE;
}
/* Windows parity unverified (no SDK prototype/docs): whether Windows really writes the data here is not confirmed */
static WINAPI TT_NOSP BOOL tt_InternetWriteFileExA(HANDLE r, inet_buffers<char> *b, DWORD f, DWORD_PTR c) { (void)f; (void)c; return write_ex(r, b); }
static WINAPI BOOL tt_InternetWriteFileExW(HANDLE r, inet_buffers<WCHAR> *b, DWORD f, DWORD_PTR c) { (void)f; (void)c; return write_ex(r, b); }

/* InternetAlgIdToString / InternetSecurityProtocolToString: the display name of a CryptoAPI ALG_ID or of
 * an SP_PROT_* protocol (what the certificate dialogs show). *len is in characters: in, the buffer; out,
 * the length without the NUL, or with it when the buffer is too small (ERROR_INSUFFICIENT_BUFFER). */
template <class C> static BOOL name_out(const char *name, C *buf, DWORD *len, DWORD reserved)
{
    if (!name || reserved || !len || !tt_mem_writable(len, sizeof *len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD have, n = (DWORD)strlen(name);
    memcpy(&have, len, sizeof have);
    if (!buf || have <= n) {
        n++;
        memcpy(len, &n, sizeof n);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(buf, ((size_t)n + 1) * sizeof(C))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    for (DWORD i = 0; i <= n; i++) { C ch = (C)(unsigned char)name[i]; memcpy((BYTE *)buf + i * sizeof(C), &ch, sizeof ch); }   /* names are ASCII */
    memcpy(len, &n, sizeof n);
    return TRUE;
}
static const char *alg_id_name(DWORD alg)
{
    static const struct { DWORD id; const char *name; } t[] = {
        { 0x8001, "MD2" }, { 0x8002, "MD4" }, { 0x8003, "MD5" }, { 0x8004, "SHA" }, { 0x8005, "MAC" }, { 0x8009, "HMAC" },
        { 0x800C, "SHA256" }, { 0x800D, "SHA384" }, { 0x800E, "SHA512" },
        { 0x2400, "RSA" }, { 0xA400, "RSA" }, { 0x2200, "DSS" }, { 0x2203, "ECDSA" },
        { 0xAA01, "Diffie-Hellman" }, { 0xAA02, "Diffie-Hellman" }, { 0xAA04, "KEA" }, { 0xAA05, "ECDH" }, { 0xAE06, "ECDH" },
        { 0x6601, "DES" }, { 0x6602, "RC2" }, { 0x6603, "Triple DES" }, { 0x6609, "Triple DES" }, { 0x660A, "Skipjack" },
        { 0x660E, "AES" }, { 0x660F, "AES" }, { 0x6610, "AES" }, { 0x6611, "AES" }, { 0x6801, "RC4" }, { 0x6802, "SEAL" },
    };
    for (auto &e : t) if (e.id == alg) return e.name;
    return nullptr;
}
/* the client and server bits of one protocol version (schannel.h SP_PROT_*) name it; a mix names nothing */
static const char *sec_protocol_name(DWORD prot)
{
    static const struct { DWORD mask; const char *name; } t[] = {
        { 0x0003, "PCT 1.0" }, { 0x000C, "SSL 2.0" }, { 0x0030, "SSL 3.0" }, { 0x00C0, "TLS 1.0" },
        { 0x0300, "TLS 1.1" }, { 0x0C00, "TLS 1.2" }, { 0x3000, "TLS 1.3" },
    };
    for (auto &e : t) if (prot && !(prot & ~e.mask)) return e.name;
    return nullptr;
}
static WINAPI BOOL tt_InternetAlgIdToStringA(DWORD alg, char *buf, DWORD *len, DWORD reserved) { return name_out(alg_id_name(alg), buf, len, reserved); }
static WINAPI BOOL tt_InternetAlgIdToStringW(DWORD alg, WCHAR *buf, DWORD *len, DWORD reserved) { return name_out(alg_id_name(alg), buf, len, reserved); }
static WINAPI BOOL tt_InternetSecurityProtocolToStringA(DWORD prot, char *buf, DWORD *len, DWORD reserved) { return name_out(sec_protocol_name(prot), buf, len, reserved); }
static WINAPI BOOL tt_InternetSecurityProtocolToStringW(DWORD prot, WCHAR *buf, DWORD *len, DWORD reserved) { return name_out(sec_protocol_name(prot), buf, len, reserved); }

/* HttpCheckDavCompliance: asks the server with OPTIONS and looks for the compliance class (RFC 4918 "1",
 * "2", ...) in its DAV header. TRUE once the server answered; *found tells whether the class is listed.
 * 401/407 fail: Windows asks for credentials through hWnd, Titania shows no dialog (parity unverified). */
static bool dav_lists(const std::string &dav, const std::string &want)
{
    size_t i = 0;
    while (i <= dav.size()) {
        size_t e = dav.find(',', i);
        if (e == std::string::npos) e = dav.size();
        size_t a = i, b = e;
        while (a < b && (dav[a] == ' ' || dav[a] == '\t')) a++;
        while (b > a && (dav[b - 1] == ' ' || dav[b - 1] == '\t')) b--;
        if (b - a == want.size() && !tt_ascii_strncasecmp(dav.c_str() + a, want.c_str(), want.size())) return true;
        i = e + 1;
    }
    return false;
}
static WINAPI BOOL tt_HttpCheckDavCompliance(const char *url, const char *token, BOOL *found, HANDLE hwnd, void *reserved)
{
    (void)hwnd; (void)reserved;
    std::string su, st;
    if (!url || !token || !found || !tt_mem_writable(found, sizeof *found) || !safe_a8(url, su) || su.empty()
        || !safe_raw_a(token, st) || st.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BOOL no = FALSE;
    memcpy(found, &no, sizeof no);
    tt_url_parts up;
    /* Win11 26100: non-URL / unparseable URL reports ERROR_INTERNET_INVALID_OPERATION (12016) */
    if (!tt_url_split(su.c_str(), su.size(), up)) { tt_set_last_error(ERROR_INTERNET_INVALID_OPERATION); return FALSE; }
    HANDLE ses = tt_InternetOpenA("Microsoft-WebDAV-MiniRedir", 0 /* PRECONFIG */, nullptr, nullptr, 0);
    if (!ses) return FALSE;
    HANDLE req = open_url(ses, su, "", 0x84000000 /* RELOAD | NO_CACHE_WRITE */, 0, "OPTIONS");
    DWORD err = tt_get_last_error();
    BOOL ok = req != nullptr;
    if (req) {
        DWORD status = 0, slen = sizeof status;
        tt_HttpQueryInfoA(req, 19 | 0x20000000 /* STATUS_CODE | FLAG_NUMBER */, &status, &slen, nullptr);
        std::string dav(1024, '\0');
        DWORD len = (DWORD)dav.size();
        dav.replace(0, 3, "DAV");
        BOOL got = tt_HttpQueryInfoA(req, 0xFFFF /* HTTP_QUERY_CUSTOM */, dav.data(), &len, nullptr);
        if (!got && tt_get_last_error() == ERROR_INSUFFICIENT_BUFFER && len > dav.size()) {   /* long header: the size it asked for */
            dav.assign(len, '\0');
            dav.replace(0, 3, "DAV");
            got = tt_HttpQueryInfoA(req, 0xFFFF, dav.data(), &len, nullptr);
        }
        if (status == 401 || status == 407) {
            TT_TRACE("HttpCheckDavCompliance: HTTP %u, no credentials dialog\n", (unsigned)status);
            err = ERR(14);   /* ERROR_INTERNET_INCORRECT_PASSWORD */
            ok = FALSE;
        } else if (got && len <= dav.size() && dav_lists(dav.substr(0, len), st)) {
            BOOL yes = TRUE;
            memcpy(found, &yes, sizeof yes);
        }
        tt_InternetCloseHandle(req);
    }
    tt_InternetCloseHandle(ses);
    if (!ok) tt_set_last_error(err);
    return ok;
}

/* The certificate dialogs. Like ShowX509EncodedCertificate above, the arguments are checked and the call
 * returns as if the user had closed the dialog: it only informs, the program gets nothing back from it. */
static WINAPI DWORD tt_ShowSecurityInfo(HANDLE parent, void *info)
{
    (void)parent;
    struct { DWORD size; void *cert; } head;   /* INTERNET_SECURITY_INFO starts with dwSize, pCertificate */
    if (!info || !tt_mem_readable(info, sizeof head)) return ERROR_INVALID_PARAMETER;
    memcpy(&head, info, sizeof head);
    if (head.size < sizeof head || !head.cert) return ERROR_INVALID_PARAMETER;
    TT_FIXME("ShowSecurityInfo: dialog not shown\n");
    return 0;
}
static WINAPI BOOL tt_ShowCertificate(HANDLE parent, void *cert)
{
    (void)parent;
    if (!cert || !tt_mem_readable(cert, sizeof(void *))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    TT_FIXME("ShowCertificate: dialog not shown\n");
    return TRUE;
}
/* UrlZonesDetach: drops what the zone manager keeps per thread; Titania's keeps nothing there */
static WINAPI BOOL tt_UrlZonesDetach(void) { return TRUE; }

/* What Titania has no counterpart for, failing the way a system without the feature does: the Passport
 * nexus (service shut down), Fortezza cards, dial-up autodial callbacks, certificates by URL, and moving
 * the cache directory (its place follows the prefix). Arguments are still checked first. */
static BOOL legacy_unsupported(const char *what)
{
    TT_FIXME("wininet: %s is not supported\n", what);
    tt_set_last_error(120 /* ERROR_CALL_NOT_IMPLEMENTED */);
    return FALSE;
}
static WINAPI BOOL tt_ForceNexusLookup(void) { return legacy_unsupported("ForceNexusLookup"); }
static WINAPI BOOL tt_ForceNexusLookupExW(BOOL force, WCHAR *reg_url, DWORD *reg_len, WCHAR *realm, DWORD *realm_len)
{
    (void)force; (void)reg_url; (void)realm;
    if ((reg_len && !tt_mem_writable(reg_len, sizeof *reg_len)) || (realm_len && !tt_mem_writable(realm_len, sizeof *realm_len))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return legacy_unsupported("ForceNexusLookupExW");
}
static WINAPI BOOL tt_InternetAutodialCallback(DWORD op, const void *param)
{
    if (param && !tt_mem_readable(param, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (op > 4) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_InternetFortezzaCommand(DWORD cmd, HANDLE hwnd, DWORD_PTR reserved)
{
    (void)hwnd; (void)reserved;
    if (cmd < 1 || cmd > 3) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* FORTEZZA_CMD_LOGON, _LOGOFF, _CHANGE_PERSONALITY */
    return legacy_unsupported("InternetFortezzaCommand");
}
static WINAPI BOOL tt_InternetGetCertByURLA(const char *url, char *text, DWORD cb)
{
    size_t n = 0;
    if (!url || !tt_peek_len(url, &n) || !n || (cb && (!text || !tt_mem_writable(text, cb)))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return legacy_unsupported("InternetGetCertByURL");
}
static WINAPI BOOL tt_InternetGetCertByURL(const char *url, char *text, DWORD cb) { return tt_InternetGetCertByURLA(url, text, cb); }
static WINAPI BOOL tt_UpdateUrlCacheContentPath(const char *path)
{
    size_t n = 0;
    if (!path || !tt_peek_len(path, &n) || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return legacy_unsupported("UpdateUrlCacheContentPath");
}


/* ------------------------------------------------------------------ Win10/11 WinINet completion (72 exports) */

namespace {
void inet_heap_free(void *p) { if (p) tt_heap_free(p); }
WCHAR *inet_wdup(const std::string &s)
{
    std::vector<WCHAR> w = utf8_to_w(s);
    WCHAR *p = (WCHAR *)tt_heap_alloc((w.size() + 1) * sizeof(WCHAR), false);
    if (!p) return nullptr;
    if (!w.empty()) memcpy(p, w.data(), w.size() * sizeof(WCHAR));
    p[w.size()] = 0;
    return p;
}
WCHAR *inet_local_wdup(const std::string &s)
{
    std::vector<WCHAR> w = utf8_to_w(s);
    WCHAR *p = (WCHAR *)tt_local_alloc((w.size() + 1) * sizeof(WCHAR), false);
    if (!p) return nullptr;
    if (!w.empty()) memcpy(p, w.data(), w.size() * sizeof(WCHAR));
    p[w.size()] = 0;
    return p;
}
bool inet_safe_wstr(const WCHAR *s, std::string &out, size_t /*max_chars*/ = 0)
{
    return safe_u8(s, out);
}

/* ---- AppCache (in-memory refcounted store) ---- */
struct AppCacheGroupInfo_ {
    WCHAR *manifest_url;
    DWORD last_access_lo;
    DWORD last_access_hi;
    ULONGLONG size;
};
#if defined(__i386__)
static_assert(sizeof(AppCacheGroupInfo_) == 24 && offsetof(AppCacheGroupInfo_, last_access_lo) == 4 &&
              offsetof(AppCacheGroupInfo_, last_access_hi) == 8 && offsetof(AppCacheGroupInfo_, size) == 16,
              "i386 APP_CACHE_GROUP_INFO ABI");
#else
static_assert(sizeof(AppCacheGroupInfo_) == 24 && offsetof(AppCacheGroupInfo_, last_access_lo) == 8 &&
              offsetof(AppCacheGroupInfo_, last_access_hi) == 12 && offsetof(AppCacheGroupInfo_, size) == 16,
              "x64 APP_CACHE_GROUP_INFO ABI");
#endif
struct AppCacheGroupList_ { DWORD count; AppCacheGroupInfo_ *groups; };
struct AppCacheDownloadEntry_ { WCHAR *url; DWORD type; };
struct AppCacheDownloadList_ { DWORD count; AppCacheDownloadEntry_ *entries; };
struct AppCacheHandleObj {
    uint32_t magic = 0x43505041u;
    std::atomic<int> refs{ 1 };
    std::string manifest_url;
    uint64_t size = 0;
    uint64_t last_access = 0;
    std::map<std::string, std::string> files; /* url -> local file path */
};
pthread_mutex_t g_ac_mu = PTHREAD_MUTEX_INITIALIZER;
std::map<std::string, AppCacheHandleObj *> *g_ac_groups;
std::map<uintptr_t, AppCacheHandleObj *> *g_ac_handles;
uintptr_t g_ac_next = 0x50000;

AppCacheHandleObj *ac_get(void *h)
{
    if (!h) return nullptr;
    tt::ScopedLock lk(g_ac_mu);
    AppCacheHandleObj *obj = nullptr;
    if (g_ac_handles) {
        auto it = g_ac_handles->find((uintptr_t)h);
        if (it != g_ac_handles->end() && it->second->magic == 0x43505041u) {
            obj = it->second;
            obj->refs.fetch_add(1, std::memory_order_relaxed);
        }
    }
    return obj;
}
void ac_release(AppCacheHandleObj *obj)
{
    if (obj && obj->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        tt::kill_magic(obj->magic);
        delete obj;
    }
}
void *ac_alloc_handle_locked(AppCacheHandleObj *obj)
{
    if (!g_ac_handles) g_ac_handles = new (std::nothrow) std::map<uintptr_t, AppCacheHandleObj *>;
    if (!g_ac_handles || !map_insert_oom_ok(*g_ac_handles)) return nullptr;
    uintptr_t id = g_ac_next++;
    obj->refs.fetch_add(1, std::memory_order_relaxed);
    (*g_ac_handles)[id] = obj;
    return (void *)id;
}

/* ---- Modern UrlCache (URLCACHE_ENTRY_INFO + extra binary blobs) ---- */
struct UrlCacheEntryInfo_ {
    DWORD struct_size;
    WCHAR *source_url;
    WCHAR *local_file;
    DWORD entry_type;
    DWORD hit_rate;
    DWORD exempt_delta;
    DWORD reserved;
    CacheFT last_mod, expire, last_access, last_sync;
    BYTE *hdr_info;
    DWORD hdr_size;
    BYTE *extra_data;
    DWORD extra_size;
    DWORD file_size_lo, file_size_hi;
};
struct UrlCacheEntryHandleObj {
    std::string url;
    int fd = -1;
    int refs = 1;
    uint64_t entry_id = 0;
};
struct Uc2Blob {
    uint32_t refs;
    size_t size;
    BYTE *bytes() { return (BYTE *)(this + 1); }
};
static void uc2_blob_release(Uc2Blob *b)
{
    if (b && __atomic_fetch_sub(&b->refs, 1, __ATOMIC_ACQ_REL) == 1) free(b);
}
static Uc2Blob *uc2_blob_copy_guest(const BYTE *src, DWORD len, DWORD &err)
{
    err = 0;
    if (!len) return nullptr;
    if (!src) { err = ERROR_INVALID_PARAMETER; return nullptr; }
    if (!tt_mem_readable(src, len)) { err = ERROR_INVALID_PARAMETER; return nullptr; }
    size_t alloc_sz = 0;
    if (!tt::checked_add<size_t>(sizeof(Uc2Blob), (size_t)len, &alloc_sz)) { err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
    Uc2Blob *b = (Uc2Blob *)malloc(alloc_sz);
    if (!b) { err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
    b->refs = 1;
    b->size = len;
    if (!tt_peek_copy(b->bytes(), src, len)) {
        free(b);
        err = ERROR_INVALID_PARAMETER;
        return nullptr;
    }
    return b;
}
pthread_mutex_t g_uc2_mu = PTHREAD_MUTEX_INITIALIZER;
std::map<std::string, Uc2Blob *> *g_uc2_blobs;
std::map<uintptr_t, UrlCacheEntryHandleObj *> *g_uc2_handles;
uintptr_t g_uc2_next = 0x60000;
ULONGLONG g_uc2_limits[4] = { 256ull << 20, 64ull << 20, 64ull << 20, 64ull << 20 };

static bool uc2_blob_store(const std::string &u, Uc2Blob *nb)
{
    Uc2Blob *old = nullptr;
    bool ok = true;
    {
        tt::ScopedLock lk(g_uc2_mu);
        if (nb) {
            if (!g_uc2_blobs) g_uc2_blobs = new (std::nothrow) std::map<std::string, Uc2Blob *>;
            if (g_uc2_blobs) {
                auto it = g_uc2_blobs->find(u);
                if (it != g_uc2_blobs->end()) { old = it->second; it->second = nb; }
                else if (map_insert_oom_ok(*g_uc2_blobs, u.size() + 32u)) (*g_uc2_blobs)[u] = nb;
                else ok = false;
            } else {
                ok = false;
            }
        } else if (g_uc2_blobs) {
            auto it = g_uc2_blobs->find(u);
            if (it != g_uc2_blobs->end()) { old = it->second; g_uc2_blobs->erase(it); }
        }
    }
    if (!ok) uc2_blob_release(nb);
    uc2_blob_release(old);
    return ok;
}
static Uc2Blob *uc2_blob_get(const std::string &u)
{
    Uc2Blob *b = nullptr;
    tt::ScopedLock lk(g_uc2_mu);
    if (g_uc2_blobs) {
        auto bit = g_uc2_blobs->find(u);
        if (bit != g_uc2_blobs->end() && bit->second) {
            b = bit->second;
            __atomic_fetch_add(&b->refs, 1, __ATOMIC_RELAXED);
        }
    }
    return b;
}

void uc2_handle_release(UrlCacheEntryHandleObj *obj)
{
    if (!obj) return;
    bool destroy = false;
    {
        tt::ScopedLock lk(g_uc2_mu);
        if (--obj->refs <= 0) destroy = true;
    }
    if (destroy) {
        if (obj->fd >= 0) { tt::KeepErrno ke; close(obj->fd); }
        cache_unpin_entry(obj->url, obj->entry_id);
        delete obj;
    }
}

void uc2_local_free(void *p)
{
    if (p) tt_LocalFree(p);
}
void uc2_free_entry_info_local(const UrlCacheEntryInfo_ &local)
{
    uc2_local_free(local.source_url);
    uc2_local_free(local.local_file);
    uc2_local_free(local.hdr_info);
    uc2_local_free(local.extra_data);
}
DWORD uc2_build_entry_info(const CacheEntry &e, UrlCacheEntryInfo_ *out)
{
    memset(out, 0, sizeof *out);
    out->struct_size = sizeof *out;
    out->source_url = inet_local_wdup(e.url);
    if (!out->source_url) return ERROR_NOT_ENOUGH_MEMORY;
    if (!e.local_file_win.empty()) {
        out->local_file = inet_local_wdup(e.local_file_win);
        if (!out->local_file) { uc2_free_entry_info_local(*out); memset(out, 0, sizeof *out); return ERROR_NOT_ENOUGH_MEMORY; }
    }
    out->entry_type = e.entry_type;
    out->hit_rate = e.hit_rate;
    out->exempt_delta = e.exempt_delta;
    out->last_mod = u64_to_ft(e.last_modified);
    out->expire = u64_to_ft(e.expire_time);
    out->last_access = u64_to_ft(e.last_access);
    out->last_sync = u64_to_ft(e.last_sync);
    out->file_size_lo = (DWORD)(e.file_size & 0xFFFFFFFFu);
    out->file_size_hi = (DWORD)(e.file_size >> 32);
    if (!e.headers.empty()) {
        std::vector<WCHAR> wh = utf8_to_w(e.headers);
        size_t cb = (wh.size() + 1) * sizeof(WCHAR);
        BYTE *p = (BYTE *)tt_local_alloc(cb, false);
        if (!p) { uc2_free_entry_info_local(*out); memset(out, 0, sizeof *out); return ERROR_NOT_ENOUGH_MEMORY; }
        memcpy(p, wh.data(), wh.size() * sizeof(WCHAR));
        memset(p + wh.size() * sizeof(WCHAR), 0, sizeof(WCHAR));
        out->hdr_info = p;
        out->hdr_size = (DWORD)cb;
    }
    Uc2Blob *extra = uc2_blob_get(e.url);
    if (extra && extra->size) {
        BYTE *p = (BYTE *)tt_local_alloc(extra->size, false);
        if (!p) {
            uc2_blob_release(extra);
            uc2_free_entry_info_local(*out);
            memset(out, 0, sizeof *out);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        memcpy(p, extra->bytes(), extra->size);
        out->extra_data = p;
        out->extra_size = (DWORD)extra->size;
    }
    uc2_blob_release(extra);
    return 0;
}

/* ---- Cookies2, ProxyList, Dependency, Push, WebSocket ---- */
struct InetCookie2_ {
    WCHAR *name, *value, *domain, *path;
    DWORD flags;
    CacheFT expires;
    BOOL expires_set;
};
struct InetProxyEntry_ { DWORD access_type; WCHAR *proxy; WCHAR *bypass; };
struct InetProxyList_ { DWORD count; InetProxyEntry_ *entries; };

struct HttpDepObj {
    uint32_t magic = 0x50454448u;
    std::atomic<int> refs{ 1 };
};
struct HttpPushObj {
    uint32_t magic = 0x48535048u;
    bool closed = false;
};
struct InetWsObj {
    uint32_t magic = 0x53574E49u;
    tt_ws_conn *conn = nullptr;
    bool closed = false;
    int refs = 1;
};
pthread_mutex_t g_inet_ext_mu = PTHREAD_MUTEX_INITIALIZER;
std::map<uintptr_t, HttpDepObj *> *g_dep_handles;
std::map<uintptr_t, HttpPushObj *> *g_push_handles;
std::map<uintptr_t, InetWsObj *> *g_ws_handles;
uintptr_t g_inet_ext_next = 0x70000;

void ws_release(InetWsObj *ws)
{
    if (!ws) return;
    bool destroy = false;
    {
        tt::ScopedLock lk(g_inet_ext_mu);
        if (--ws->refs <= 0) destroy = true;
    }
    if (destroy) {
        if (ws->conn) tt_ws_free(ws->conn);
        tt::kill_magic(ws->magic);
        delete ws;
    }
}
} // namespace

static bool inet_close_ws_handle(HANDLE hh)
{
    InetWsObj *ws = nullptr;
    {
        tt::ScopedLock lk(g_inet_ext_mu);
        if (g_ws_handles) {
            auto it = g_ws_handles->find((uintptr_t)hh);
            if (it != g_ws_handles->end()) {
                ws = it->second;
                g_ws_handles->erase(it);
                __atomic_store_n(&ws->closed, true, __ATOMIC_RELEASE);
                if (ws->conn) tt_ws_cancel(ws->conn);
            }
        }
    }
    if (!ws) return false;
    ws_release(ws);
    return true;
}

/* ---- AppCache exports (18) ---- */
static WINAPI DWORD tt_AppCacheCheckManifest(const WCHAR *master_url, const WCHAR *manifest_url, const BYTE *data, DWORD data_len,
                                             const BYTE *hdrs, DWORD hdrs_len, DWORD *state, void **out_handle)
{
    (void)data; (void)data_len; (void)hdrs; (void)hdrs_len;
    if (state) { if (!tt_mem_writable(state, sizeof *state)) return ERROR_INVALID_PARAMETER; *state = 0; }
    if (out_handle) { if (!tt_mem_writable(out_handle, sizeof *out_handle)) return ERROR_INVALID_PARAMETER; *out_handle = nullptr; }
    std::string mu, man;
    if (!manifest_url || !inet_safe_wstr(manifest_url, man, 4096) || man.empty()) return ERROR_INVALID_PARAMETER;
    if (master_url && !inet_safe_wstr(master_url, mu, 4096)) return ERROR_INVALID_PARAMETER;
    if (state) *state = 2 /* APPCACHE_STATE_UPDATE_NEEDED */;
    if (!out_handle) return 0;
    auto *obj = new (std::nothrow) AppCacheHandleObj;
    if (!obj) return ERROR_NOT_ENOUGH_MEMORY;
    obj->manifest_url = man;
    obj->last_access = tt_kuser_system_time();
    void *h;
    { tt::ScopedLock lk(g_ac_mu); h = ac_alloc_handle_locked(obj); }
    ac_release(obj);
    if (!h) return ERROR_NOT_ENOUGH_MEMORY;
    *out_handle = h;
    return 0;
}
static WINAPI void tt_AppCacheCloseHandle(void *h)
{
    if (!h) return;
    AppCacheHandleObj *obj = nullptr;
    {
        tt::ScopedLock lk(g_ac_mu);
        if (g_ac_handles) {
            auto it = g_ac_handles->find((uintptr_t)h);
            if (it != g_ac_handles->end()) { obj = it->second; g_ac_handles->erase(it); }
        }
    }
    ac_release(obj);
}
static WINAPI DWORD tt_AppCacheDuplicateHandle(void *in_h, void **out_h)
{
    if (!out_h || !tt_mem_writable(out_h, sizeof *out_h)) return ERROR_INVALID_PARAMETER;
    *out_h = nullptr;
    AppCacheHandleObj *obj = ac_get(in_h);
    if (!obj) return ERROR_INVALID_HANDLE;
    void *nh;
    { tt::ScopedLock lk(g_ac_mu); nh = ac_alloc_handle_locked(obj); }
    ac_release(obj);
    if (!nh) return ERROR_NOT_ENOUGH_MEMORY;
    *out_h = nh;
    return 0;
}
static WINAPI DWORD tt_AppCacheCreateAndCommitFile(void *h, const WCHAR *src_file, const WCHAR *url,
                                                   const BYTE *hdrs, DWORD hdr_len)
{
    (void)hdrs; (void)hdr_len;
    AppCacheHandleObj *obj = ac_get(h);
    if (!obj) return ERROR_INVALID_HANDLE;
    std::string sf, u;
    if (!src_file || !inet_safe_wstr(src_file, sf, SIZE_MAX) || sf.empty() ||
        !url || !inet_safe_wstr(url, u, SIZE_MAX) || u.empty() ||
        (hdr_len && (!hdrs || !tt_mem_readable(hdrs, hdr_len)))) {
        ac_release(obj); return ERROR_INVALID_PARAMETER;
    }
    DWORD err = 0;
    {
        tt::ScopedLock lk(g_ac_mu);
        if (obj->files.find(u) == obj->files.end() && !map_insert_oom_ok(obj->files, u.size() + 32u))
            err = ERROR_NOT_ENOUGH_MEMORY;
        else
            obj->files[u] = std::move(sf);
    }
    ac_release(obj);
    return err;
}
static WINAPI DWORD tt_AppCacheFinalize(void *h, const BYTE *data, DWORD len, DWORD *state)
{
    (void)data; (void)len;
    if (state) { if (!tt_mem_writable(state, sizeof *state)) return ERROR_INVALID_PARAMETER; *state = 0; }
    AppCacheHandleObj *obj = ac_get(h);
    if (!obj) return ERROR_INVALID_HANDLE;
    DWORD err = 0;
    AppCacheHandleObj *old = nullptr;
    {
        tt::ScopedLock lk(g_ac_mu);
        if (!g_ac_groups) g_ac_groups = new (std::nothrow) std::map<std::string, AppCacheHandleObj *>;
        if (!g_ac_groups) {
            err = ERROR_NOT_ENOUGH_MEMORY;
        } else {
            auto it = g_ac_groups->find(obj->manifest_url);
            if (it != g_ac_groups->end()) {
                old = it->second;
                obj->refs.fetch_add(1, std::memory_order_relaxed);
                it->second = obj;
            } else if (map_insert_oom_ok(*g_ac_groups, obj->manifest_url.size() + 32u)) {
                obj->refs.fetch_add(1, std::memory_order_relaxed);
                (*g_ac_groups)[obj->manifest_url] = obj;
            } else {
                err = ERROR_NOT_ENOUGH_MEMORY;
            }
        }
    }
    ac_release(old);
    ac_release(obj);
    return err;
}
static WINAPI DWORD tt_AppCacheLookup(const WCHAR *url, DWORD flags, void **out_h)
{
    (void)flags;
    if (!out_h || !tt_mem_writable(out_h, sizeof *out_h)) return ERROR_INVALID_PARAMETER;
    *out_h = nullptr;
    std::string u;
    if (!url || !inet_safe_wstr(url, u, 4096) || u.empty()) return ERROR_INVALID_PARAMETER;
    void *found = nullptr;
    {
        tt::ScopedLock lk(g_ac_mu);
        if (g_ac_groups) {
            auto it = g_ac_groups->find(u);
            if (it != g_ac_groups->end()) found = ac_alloc_handle_locked(it->second);
            else {
                for (auto &kv : *g_ac_groups) {
                    if (kv.second->files.count(u)) { found = ac_alloc_handle_locked(kv.second); break; }
                }
            }
        }
    }
    if (!found) return ERROR_FILE_NOT_FOUND;
    *out_h = found;
    return 0;
}
static WINAPI DWORD tt_AppCacheGetDownloadList(void *h, AppCacheDownloadList_ *list)
{
    if (!list || !tt_mem_writable(list, sizeof *list)) return ERROR_INVALID_PARAMETER;
    AppCacheHandleObj *obj = ac_get(h);
    if (!obj) return ERROR_INVALID_HANDLE;
    list->count = 0; list->entries = nullptr;
    ac_release(obj);
    return 0;
}
static WINAPI TT_NOSP void tt_AppCacheFreeDownloadList(AppCacheDownloadList_ *list)
{
    AppCacheDownloadList_ snap{};
    if (!list || !tt_mem_writable(list, sizeof *list) || !tt_peek_copy(&snap, list, sizeof snap)) return;
    if (snap.entries) {
        size_t bytes = 0;
        if (snap.count && !__builtin_mul_overflow((size_t)snap.count, sizeof(AppCacheDownloadEntry_), &bytes) && tt_mem_readable(snap.entries, bytes)) {
            for (DWORD i = 0; i < snap.count; i++) {
                AppCacheDownloadEntry_ e{};
                if (!tt_peek_copy(&e, snap.entries + i, sizeof e)) break;
                inet_heap_free(e.url);
            }
        }
        inet_heap_free(snap.entries);
    }
    AppCacheDownloadList_ zero{};
    tt_poke_copy(list, &zero, sizeof zero);
}
static WINAPI DWORD tt_AppCacheGetInfo(void *h, AppCacheGroupInfo_ *info)
{
    if (!info || !tt_mem_writable(info, sizeof *info)) return ERROR_INVALID_PARAMETER;
    AppCacheHandleObj *obj = ac_get(h);
    if (!obj) return ERROR_INVALID_HANDLE;
    std::string man;
    AppCacheGroupInfo_ out{};
    bool man_ok = true;
    {
        tt::ScopedLock lk(g_ac_mu);
        if (!tt::try_str_reserve(man, obj->manifest_url.size())) {
            man_ok = false;
        } else {
            man.assign(obj->manifest_url);
            out.last_access_lo = (DWORD)(obj->last_access & 0xFFFFFFFFu);
            out.last_access_hi = (DWORD)(obj->last_access >> 32);
            out.size = obj->size;
        }
    }
    ac_release(obj);
    if (!man_ok) return ERROR_NOT_ENOUGH_MEMORY;
    out.manifest_url = inet_wdup(man);
    if (!out.manifest_url) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_poke_copy(info, &out, sizeof out)) {
        inet_heap_free(out.manifest_url);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_AppCacheGetManifestUrl(void *h, WCHAR **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERROR_INVALID_PARAMETER;
    AppCacheHandleObj *obj = ac_get(h);
    if (!obj) return ERROR_INVALID_HANDLE;
    *out = nullptr;
    std::string man;
    bool man_ok = true;
    {
        tt::ScopedLock lk(g_ac_mu);
        if (!tt::try_str_reserve(man, obj->manifest_url.size())) man_ok = false;
        else man.assign(obj->manifest_url);
    }
    if (!man_ok) { ac_release(obj); return ERROR_NOT_ENOUGH_MEMORY; }
    WCHAR *dup = inet_wdup(man);
    ac_release(obj);
    if (!dup) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_poke(out, dup)) { inet_heap_free(dup); return ERROR_INVALID_PARAMETER; }
    return 0;
}
static WINAPI DWORD tt_AppCacheGetFallbackUrl(void *h, const WCHAR *url, WCHAR **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERROR_INVALID_PARAMETER;
    AppCacheHandleObj *obj = ac_get(h);
    if (!obj) return ERROR_INVALID_HANDLE;
    std::string u;
    bool ok = url && inet_safe_wstr(url, u, 4096) && !u.empty();
    ac_release(obj);
    return ok ? ERROR_FILE_NOT_FOUND : ERROR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_AppCacheGetGroupList(AppCacheGroupList_ *list)
{
    if (!list || !tt_mem_writable(list, sizeof *list)) return ERROR_INVALID_PARAMETER;
    AppCacheGroupList_ zero = { 0, nullptr };
    if (!tt_poke_copy(list, &zero, sizeof zero)) return ERROR_INVALID_PARAMETER;
    std::vector<std::tuple<std::string, uint64_t, uint64_t>> snap;
    {
        tt::ScopedLock lk(g_ac_mu);
        if (g_ac_groups) {
            if (!tt::try_vec_grow(snap, g_ac_groups->size())) return ERROR_NOT_ENOUGH_MEMORY;
            for (auto &kv : *g_ac_groups) {
                std::string u;
                if (!tt::try_str_reserve(u, kv.second->manifest_url.size())) return ERROR_NOT_ENOUGH_MEMORY;
                u.assign(kv.second->manifest_url);
                snap.emplace_back(std::move(u), kv.second->last_access, kv.second->size);
            }
        }
    }
    if (snap.empty()) return 0;
    size_t arr_bytes = 0;
    if (!tt::checked_mul(snap.size(), sizeof(AppCacheGroupInfo_), &arr_bytes)) return ERROR_NOT_ENOUGH_MEMORY;
    auto *arr = (AppCacheGroupInfo_ *)tt_heap_alloc(arr_bytes, true);
    if (!arr) return ERROR_NOT_ENOUGH_MEMORY;
    for (size_t i = 0; i < snap.size(); i++) {
        WCHAR *u = inet_wdup(std::get<0>(snap[i]));
        if (!u) {
            for (size_t j = 0; j < i; j++) inet_heap_free(arr[j].manifest_url);
            inet_heap_free(arr);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        arr[i].manifest_url = u;
        uint64_t ft = std::get<1>(snap[i]);
        arr[i].last_access_lo = (DWORD)(ft & 0xFFFFFFFFu);
        arr[i].last_access_hi = (DWORD)(ft >> 32);
        arr[i].size = std::get<2>(snap[i]);
    }
    AppCacheGroupList_ out = { (DWORD)snap.size(), arr };
    if (!tt_poke_copy(list, &out, sizeof out)) {
        for (size_t i = 0; i < snap.size(); i++) inet_heap_free(arr[i].manifest_url);
        inet_heap_free(arr);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI TT_NOSP DWORD tt_AppCacheGetIEGroupList(AppCacheGroupList_ *list) { return tt_AppCacheGetGroupList(list); }
static WINAPI void tt_AppCacheFreeGroupList(AppCacheGroupList_ *list)
{
    AppCacheGroupList_ snap{};
    if (!list || !tt_mem_writable(list, sizeof *list) || !tt_peek_copy(&snap, list, sizeof snap)) return;
    if (snap.groups) {
        size_t bytes = 0;
        if (snap.count && !__builtin_mul_overflow((size_t)snap.count, sizeof(AppCacheGroupInfo_), &bytes) && tt_mem_readable(snap.groups, bytes)) {
            for (DWORD i = 0; i < snap.count; i++) {
                AppCacheGroupInfo_ e{};
                if (!tt_peek_copy(&e, snap.groups + i, sizeof e)) break;
                inet_heap_free(e.manifest_url);
            }
        }
        inet_heap_free(snap.groups);
    }
    AppCacheGroupList_ zero{};
    tt_poke_copy(list, &zero, sizeof zero);
}
static WINAPI DWORD tt_AppCacheDeleteGroup(const WCHAR *manifest_url)
{
    std::string man;
    if (!manifest_url || !inet_safe_wstr(manifest_url, man, 4096) || man.empty()) return ERROR_INVALID_PARAMETER;
    AppCacheHandleObj *old = nullptr;
    {
        tt::ScopedLock lk(g_ac_mu);
        if (g_ac_groups) {
            auto it = g_ac_groups->find(man);
            if (it != g_ac_groups->end()) { old = it->second; g_ac_groups->erase(it); }
        }
    }
    if (!old) return ERROR_FILE_NOT_FOUND;
    ac_release(old);
    return 0;
}
static WINAPI DWORD tt_AppCacheDeleteIEGroup(const WCHAR *manifest_url) { return tt_AppCacheDeleteGroup(manifest_url); }
static WINAPI DWORD tt_AppCacheFreeSpace(CacheFT cutoff)
{
    ULONGLONG cut = ft_to_u64(cutoff);
    std::vector<AppCacheHandleObj *> drop;
    {
        tt::ScopedLock lk(g_ac_mu);
        if (g_ac_groups) {
            for (auto it = g_ac_groups->begin(); it != g_ac_groups->end(); ) {
                if ((!cut || it->second->last_access <= cut) && tt::try_vec_grow(drop, drop.size() + 1)) {
                    drop.push_back(it->second);
                    it = g_ac_groups->erase(it);
                } else {
                    ++it;
                }
            }
        }
    }
    for (auto *o : drop) ac_release(o);
    return 0;
}
static WINAPI DWORD tt_AppCacheFreeIESpace(CacheFT cutoff) { return tt_AppCacheFreeSpace(cutoff); }

/* ---- Modern UrlCache & BinaryBlob exports (23) ---- */
static WINAPI BOOL tt_CreateUrlCacheEntryExW(const WCHAR *url, DWORD expected_size, const WCHAR *ext, WCHAR *file_name, DWORD reserved, BOOL use_app_dir)
{
    (void)use_app_dir;
    return tt_CreateUrlCacheEntryW(url, expected_size, ext, file_name, reserved);
}
static WINAPI BOOL tt_CommitUrlCacheEntryBinaryBlob(const WCHAR *url, DWORD type, CacheFT expire, CacheFT mod, const BYTE *blob, DWORD blob_len)
{
    std::string u;
    if (!url || !inet_safe_wstr(url, u, 8192) || u.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    DWORD err = 0;
    Uc2Blob *nb = uc2_blob_copy_guest(blob, blob_len, err);
    if (err) { tt_set_last_error(err); return FALSE; }
    if (!cache_commit_entry(u, "", expire, mod, type ? type : UC_NORMAL_ENTRY, "", "", "")) {
        uc2_blob_release(nb);
        return FALSE;
    }
    if (!uc2_blob_store(u, nb)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_GetUrlCacheEntryBinaryBlob(const WCHAR *url, DWORD *type, CacheFT *expire, CacheFT *mod, CacheFT *access, BYTE *blob, DWORD *blob_len)
{
    std::string u;
    if (!url || !inet_safe_wstr(url, u, 8192) || u.empty() || !blob_len || !tt_mem_writable(blob_len, sizeof *blob_len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    DWORD etype = 0;
    CacheFT eexp{}, emod{}, eacc{};
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto it = g_cache_entries->find(u);
        if (it == g_cache_entries->end()) { lk.reset(); tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
        etype = it->second.entry_type;
        eexp = u64_to_ft(it->second.expire_time);
        emod = u64_to_ft(it->second.last_modified);
        eacc = u64_to_ft(it->second.last_access);
    }
    if (type && tt_mem_writable(type, sizeof *type)) tt_poke(type, etype);
    if (expire && tt_mem_writable(expire, sizeof *expire)) tt_poke_copy(expire, &eexp, sizeof eexp);
    if (mod && tt_mem_writable(mod, sizeof *mod)) tt_poke_copy(mod, &emod, sizeof emod);
    if (access && tt_mem_writable(access, sizeof *access)) tt_poke_copy(access, &eacc, sizeof eacc);
    Uc2Blob *data = uc2_blob_get(u);
    size_t dsz = data ? data->size : 0;
    DWORD cur_len = 0;
    if (!tt_peek_copy(&cur_len, blob_len, sizeof cur_len)) {
        uc2_blob_release(data);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!blob || cur_len < dsz) {
        bool ok = tt_poke(blob_len, (DWORD)dsz);
        uc2_blob_release(data);
        tt_set_last_error(ok ? ERROR_INSUFFICIENT_BUFFER : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (dsz) {
        if (!tt_mem_writable(blob, dsz) || !tt_mem_writable(blob_len, sizeof *blob_len) || !tt_poke_copy(blob, data->bytes(), dsz)) {
            uc2_blob_release(data);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    uc2_blob_release(data);
    if (!tt_poke(blob_len, (DWORD)dsz)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_ReadUrlCacheEntryStreamEx(HANDLE h, ULONGLONG loc, void *buf, DWORD *len)
{
    tt::KeepErrno ke;
    DWORD want = 0;
    if (!len || !tt_peek_copy(&want, len, sizeof want) || !tt_mem_writable(len, sizeof *len) ||
        (want > 0 && (!buf || !tt_mem_writable(buf, want)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    int fd = -1;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto it = g_cache_streams->find((uintptr_t)h);
        if (it == g_cache_streams->end()) { lk.reset(); tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        fd = fcntl(it->second->fd, F_DUPFD_CLOEXEC, 0);
    }
    if (fd < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    ssize_t got = want ? tt_pread_some(fd, buf, want, loc) : 0;
    close(fd);
    if (got < 0) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    if (!tt_poke(len, (DWORD)got)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI DWORD tt_UrlCacheCheckEntriesExist(const WCHAR **urls, DWORD count, BOOL *exist)
{
    if (!count) return 0;
    size_t ub = 0, eb = 0;
    if (!urls || !exist || __builtin_mul_overflow((size_t)count, sizeof(WCHAR *), &ub) || !tt_mem_readable(urls, ub) ||
        __builtin_mul_overflow((size_t)count, sizeof(BOOL), &eb) || !tt_mem_writable(exist, eb))
        return ERROR_INVALID_PARAMETER;
    tt::guest_array<BOOL, 64> res(count);
    if (!res.p) return ERROR_NOT_ENOUGH_MEMORY;
    constexpr DWORD BATCH = 64;
    std::string parsed[BATCH];
    bool valid[BATCH];
    for (DWORD base = 0; base < count; base += BATCH) {
        DWORD n = (count - base) < BATCH ? (count - base) : BATCH;
        for (DWORD i = 0; i < n; i++) {
            const WCHAR *up = nullptr;
            parsed[i].clear();
            valid[i] = tt_peek_copy(&up, &urls[base + i], sizeof up) && up && safe_u8(up, parsed[i]);
        }
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        for (DWORD i = 0; i < n; i++)
            res.p[base + i] = (valid[i] && g_cache_entries->count(parsed[i])) ? TRUE : FALSE;
    }
    return tt_poke_copy(exist, res.p, eb) ? 0u : (DWORD)ERROR_INVALID_PARAMETER;
}
static WINAPI void tt_UrlCacheCloseEntryHandle(HANDLE h)
{
    if (!h) return;
    UrlCacheEntryHandleObj *obj = nullptr;
    {
        tt::ScopedLock lk(g_uc2_mu);
        if (g_uc2_handles) {
            auto it = g_uc2_handles->find((uintptr_t)h);
            if (it != g_uc2_handles->end()) { obj = it->second; g_uc2_handles->erase(it); }
        }
    }
    if (obj) { uc2_handle_release(obj); return; }
    tt::ScopedLock lk(g_cache_mu);
    if (g_cache_enums) {
        auto eit = g_cache_enums->find((uintptr_t)h);
        if (eit != g_cache_enums->end()) { delete eit->second; g_cache_enums->erase(eit); }
    }
}
static WINAPI TT_NOSP DWORD tt_UrlCacheFreeEntryInfo(UrlCacheEntryInfo_ *info)
{
    UrlCacheEntryInfo_ snap{}, zero{};
    if (!info || !tt_peek_copy(&snap, info, sizeof snap) || !tt_poke_copy(info, &zero, sizeof zero))
        return ERROR_INVALID_PARAMETER;
    uc2_free_entry_info_local(snap);
    return 0;
}
static WINAPI DWORD tt_UrlCacheGetEntryInfo(void *h_appcache, const WCHAR *url, UrlCacheEntryInfo_ *info)
{
    (void)h_appcache;
    std::string u;
    if (!url || !inet_safe_wstr(url, u, 8192) || u.empty() || (info && !tt_mem_writable(info, sizeof *info)))
        return ERROR_INVALID_PARAMETER;
    CacheEntry copy;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto it = g_cache_entries->find(u);
        if (it == g_cache_entries->end()) return ERROR_FILE_NOT_FOUND;
        copy = it->second;
    }
    if (info) {
        UrlCacheEntryInfo_ local{};
        if (DWORD e = uc2_build_entry_info(copy, &local)) return e;
        if (!tt_poke_copy(info, &local, sizeof local)) {
            uc2_free_entry_info_local(local);
            return ERROR_INVALID_PARAMETER;
        }
    }
    return 0;
}
static WINAPI DWORD tt_UrlCacheRetrieveEntryFile(void *h_appcache, const WCHAR *url, UrlCacheEntryInfo_ *info, HANDLE *out_h)
{
    (void)h_appcache;
    if (out_h && !tt_mem_writable(out_h, sizeof *out_h)) return ERROR_INVALID_PARAMETER;
    std::string u;
    if (!url || !inet_safe_wstr(url, u, 8192) || u.empty() || !info || !tt_mem_writable(info, sizeof *info))
        return ERROR_INVALID_PARAMETER;
    if (out_h && !tt_poke(out_h, (HANDLE)nullptr)) return ERROR_INVALID_PARAMETER;
    uint64_t entry_id = 0;
    CacheEntry copy;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto it = g_cache_entries->find(u);
        if (it == g_cache_entries->end()) return ERROR_FILE_NOT_FOUND;
        if (out_h) { it->second.lock_count++; entry_id = it->second.id; }
        copy = it->second;
    }
    UrlCacheEntryInfo_ local{};
    if (DWORD e = uc2_build_entry_info(copy, &local)) {
        if (out_h) cache_unpin_entry(u, entry_id);
        return e;
    }
    uintptr_t id = 0;
    if (out_h) {
        auto *obj = new (std::nothrow) UrlCacheEntryHandleObj{ u, -1, 1, entry_id };
        if (!obj) { cache_unpin_entry(u, entry_id); uc2_free_entry_info_local(local); return ERROR_NOT_ENOUGH_MEMORY; }
        {
            tt::ScopedLock lk(g_uc2_mu);
            if (!g_uc2_handles) g_uc2_handles = new (std::nothrow) std::map<uintptr_t, UrlCacheEntryHandleObj *>;
            if (!g_uc2_handles || !map_insert_oom_ok(*g_uc2_handles)) {
                lk.unlock();
                delete obj;
                cache_unpin_entry(u, entry_id);
                uc2_free_entry_info_local(local);
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            id = g_uc2_next++;
            (*g_uc2_handles)[id] = obj;
        }
    }
    if (!tt_mem_writable(info, sizeof *info) || (out_h && !tt_mem_writable(out_h, sizeof *out_h)) ||
        !tt_poke_copy(info, &local, sizeof local)) {
        if (id) tt_UrlCacheCloseEntryHandle((HANDLE)id);
        uc2_free_entry_info_local(local);
        return ERROR_INVALID_PARAMETER;
    }
    if (out_h && !tt_poke(out_h, (HANDLE)id)) {
        UrlCacheEntryInfo_ zero{};
        tt_poke_copy(info, &zero, sizeof zero);
        tt_UrlCacheCloseEntryHandle((HANDLE)id);
        uc2_free_entry_info_local(local);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_UrlCacheRetrieveEntryStream(void *h_appcache, const WCHAR *url, DWORD flags, UrlCacheEntryInfo_ *info, HANDLE *out_h)
{
    tt::KeepErrno ke;
    (void)h_appcache; (void)flags;
    if (!out_h || !tt_mem_writable(out_h, sizeof *out_h)) return ERROR_INVALID_PARAMETER;
    std::string u;
    if (!url || !inet_safe_wstr(url, u, 8192) || u.empty() || !info || !tt_mem_writable(info, sizeof *info))
        return ERROR_INVALID_PARAMETER;
    if (!tt_poke(out_h, (HANDLE)nullptr)) return ERROR_INVALID_PARAMETER;
    uint64_t entry_id = 0;
    std::string local_path;
    bool owned_file = false;
    CacheEntry copy;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto it = g_cache_entries->find(u);
        if (it == g_cache_entries->end() || it->second.local_file_unix.empty())
            return ERROR_FILE_NOT_FOUND;
        it->second.lock_count++;
        entry_id = it->second.id;
        local_path = it->second.local_file_unix;
        owned_file = it->second.owned_file;
        copy = it->second;
    }
    int open_flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | (owned_file ? O_NOFOLLOW : 0);
    int fd;
    do { fd = open(local_path.c_str(), open_flags); } while (fd < 0 && errno == EINTR);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        if (fd >= 0) close(fd);
        cache_unpin_entry(u, entry_id);
        return ERROR_FILE_NOT_FOUND;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    UrlCacheEntryInfo_ local{};
    if (DWORD e = uc2_build_entry_info(copy, &local)) {
        close(fd);
        cache_unpin_entry(u, entry_id);
        return e;
    }
    auto *obj = new (std::nothrow) UrlCacheEntryHandleObj{ u, fd, 1, entry_id };
    if (!obj) { close(fd); cache_unpin_entry(u, entry_id); uc2_free_entry_info_local(local); return ERROR_NOT_ENOUGH_MEMORY; }
    uintptr_t id = 0;
    {
        tt::ScopedLock lk(g_uc2_mu);
        if (!g_uc2_handles) g_uc2_handles = new (std::nothrow) std::map<uintptr_t, UrlCacheEntryHandleObj *>;
        if (!g_uc2_handles || !map_insert_oom_ok(*g_uc2_handles)) {
            lk.unlock();
            close(fd);
            delete obj;
            cache_unpin_entry(u, entry_id);
            uc2_free_entry_info_local(local);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        id = g_uc2_next++;
        (*g_uc2_handles)[id] = obj;
    }
    if (!tt_mem_writable(info, sizeof *info) || !tt_mem_writable(out_h, sizeof *out_h) ||
        !tt_poke_copy(info, &local, sizeof local)) {
        tt_UrlCacheCloseEntryHandle((HANDLE)id);
        uc2_free_entry_info_local(local);
        return ERROR_INVALID_PARAMETER;
    }
    if (!tt_poke(out_h, (HANDLE)id)) {
        UrlCacheEntryInfo_ zero{};
        tt_poke_copy(info, &zero, sizeof zero);
        tt_UrlCacheCloseEntryHandle((HANDLE)id);
        uc2_free_entry_info_local(local);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_UrlCacheReadEntryStream(HANDLE h, ULONGLONG loc, void *buf, DWORD len, DWORD *got_out)
{
    tt::KeepErrno ke;
    if (!got_out || !tt_mem_writable(got_out, sizeof *got_out) || (len && (!buf || !tt_mem_writable(buf, len))))
        return ERROR_INVALID_PARAMETER;
    if (!tt_poke(got_out, (DWORD)0)) return ERROR_INVALID_PARAMETER;
    UrlCacheEntryHandleObj *obj = nullptr;
    {
        tt::ScopedLock lk(g_uc2_mu);
        if (g_uc2_handles) {
            auto it = g_uc2_handles->find((uintptr_t)h);
            if (it != g_uc2_handles->end() && it->second->fd >= 0) {
                obj = it->second;
                obj->refs++;
            }
        }
    }
    if (!obj) return ERROR_INVALID_HANDLE;
    ssize_t got = len ? tt_pread_some(obj->fd, buf, len, loc) : 0;
    uc2_handle_release(obj);
    if (got < 0) return ERROR_INVALID_DATA;
    if (!tt_poke(got_out, (DWORD)got)) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI DWORD tt_UrlCacheFindFirstEntry(const WCHAR *prefix, DWORD flags, DWORD filter, CacheGroupId gid,
                                              UrlCacheEntryInfo_ *info, HANDLE *find_h)
{
    (void)flags; (void)filter; (void)gid;
    if (!info || !tt_mem_writable(info, sizeof *info) || !find_h || !tt_mem_writable(find_h, sizeof *find_h))
        return ERROR_INVALID_PARAMETER;
    if (!tt_poke(find_h, (HANDLE)nullptr)) return ERROR_INVALID_PARAMETER;
    std::string pfx;
    if (prefix && !inet_safe_wstr(prefix, pfx, 4096)) return ERROR_INVALID_PARAMETER;
    CacheEntry first;
    uintptr_t id = 0;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto *en = new (std::nothrow) CacheEnum;
        if (!en) return ERROR_NOT_ENOUGH_MEMORY;
        for (const auto &kv : *g_cache_entries) {
            if (pfx.empty() || kv.first.compare(0, pfx.size(), pfx) == 0) {
                if (!tt::try_vec_grow(en->urls, en->urls.size() + 1) ||
                    !tt::try_alloc_probe(kv.first.size() + 32u)) {
                    delete en;
                    return ERROR_NOT_ENOUGH_MEMORY;
                }
                en->urls.push_back(kv.first);
            }
        }
        if (en->urls.empty()) { delete en; return ERROR_NO_MORE_ITEMS; }
        first = (*g_cache_entries)[en->urls[0]];
        if (!tt::try_hash_insert_probe(*g_cache_enums)) { delete en; return ERROR_NOT_ENOUGH_MEMORY; }
        en->pos = 1;
        id = ++g_cache_enum_next;
        (*g_cache_enums)[id] = en;
    }
    UrlCacheEntryInfo_ local{};
    if (DWORD e = uc2_build_entry_info(first, &local)) {
        tt_UrlCacheCloseEntryHandle((HANDLE)id);
        return e;
    }
    if (!tt_mem_writable(info, sizeof *info) || !tt_mem_writable(find_h, sizeof *find_h) ||
        !tt_poke_copy(info, &local, sizeof local)) {
        tt_UrlCacheCloseEntryHandle((HANDLE)id);
        uc2_free_entry_info_local(local);
        return ERROR_INVALID_PARAMETER;
    }
    if (!tt_poke(find_h, (HANDLE)id)) {
        UrlCacheEntryInfo_ zero{};
        tt_poke_copy(info, &zero, sizeof zero);
        tt_UrlCacheCloseEntryHandle((HANDLE)id);
        uc2_free_entry_info_local(local);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_UrlCacheFindNextEntry(HANDLE find_h, UrlCacheEntryInfo_ *info)
{
    if (!info || !tt_mem_writable(info, sizeof *info)) return ERROR_INVALID_PARAMETER;
    CacheEntry copy;
    bool found = false;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        auto eit = g_cache_enums->find((uintptr_t)find_h);
        if (eit == g_cache_enums->end()) return ERROR_INVALID_HANDLE;
        CacheEnum *en = eit->second;
        while (en->pos < en->urls.size()) {
            auto it = g_cache_entries->find(en->urls[en->pos++]);
            if (it != g_cache_entries->end()) {
                copy = it->second;
                found = true;
                break;
            }
        }
    }
    if (!found) return ERROR_NO_MORE_ITEMS;
    UrlCacheEntryInfo_ local{};
    if (DWORD e = uc2_build_entry_info(copy, &local)) return e;
    if (!tt_poke_copy(info, &local, sizeof local)) {
        uc2_free_entry_info_local(local);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_UrlCacheCreateContainer(const WCHAR *name, const WCHAR *prefix, const WCHAR *dir, ULONGLONG limit, DWORD options)
{
    return tt_CreateUrlCacheContainerW(name, prefix, dir, (DWORD)(limit / 1024), 0, options, nullptr, nullptr) ? 0 : tt_get_last_error();
}
static WINAPI DWORD tt_UrlCacheContainerSetEntryMaximumAge(const WCHAR *prefix, DWORD max_age)
{
    (void)max_age;
    std::string p;
    if (!prefix || !inet_safe_wstr(prefix, p, 4096) || p.empty()) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI DWORD tt_UrlCacheUpdateEntryExtraData(void *h_appcache, const WCHAR *url, const BYTE *data, DWORD len)
{
    (void)h_appcache;
    std::string u;
    if (!url || !inet_safe_wstr(url, u, 8192) || u.empty() || (len && !data))
        return ERROR_INVALID_PARAMETER;
    if (len && !tt_mem_readable(data, len)) return ERROR_INVALID_PARAMETER;
    bool exists = false;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        exists = g_cache_entries->count(u) > 0;
    }
    if (!exists) return ERROR_FILE_NOT_FOUND;
    DWORD err = 0;
    Uc2Blob *nb = uc2_blob_copy_guest(data, len, err);
    if (err) return err;
    return uc2_blob_store(u, nb) ? 0u : (DWORD)ERROR_NOT_ENOUGH_MEMORY;
}
static WINAPI DWORD tt_UrlCacheGetGlobalCacheSize(DWORD filter, ULONGLONG *size_out, ULONGLONG *limit_out)
{
    (void)filter;
    if (size_out && !tt_mem_writable(size_out, sizeof *size_out)) return ERROR_INVALID_PARAMETER;
    if (limit_out && !tt_mem_writable(limit_out, sizeof *limit_out)) return ERROR_INVALID_PARAMETER;
    ULONGLONG total = 0;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        for (const auto &kv : *g_cache_entries) total += kv.second.file_size;
    }
    ULONGLONG lim = 0;
    if (limit_out) {
        tt::ScopedLock lk(g_uc2_mu);
        lim = g_uc2_limits[0];
    }
    if ((size_out && !tt_mem_writable(size_out, sizeof *size_out)) ||
        (limit_out && !tt_mem_writable(limit_out, sizeof *limit_out)))
        return ERROR_INVALID_PARAMETER;
    if (size_out && !tt_poke_copy(size_out, &total, sizeof total)) return ERROR_INVALID_PARAMETER;
    if (limit_out && !tt_poke_copy(limit_out, &lim, sizeof lim)) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI TT_NOSP DWORD tt_UrlCacheGetGlobalLimit(DWORD type, ULONGLONG *limit_out)
{
    if (!limit_out || !tt_mem_writable(limit_out, sizeof *limit_out) || type >= 4) return ERROR_INVALID_PARAMETER;
    ULONGLONG lim;
    { tt::ScopedLock lk(g_uc2_mu); lim = g_uc2_limits[type]; }
    if (!tt_poke_copy(limit_out, &lim, sizeof lim)) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI DWORD tt_UrlCacheSetGlobalLimit(DWORD type, ULONGLONG limit)
{
    if (type >= 4) return ERROR_INVALID_PARAMETER;
    tt::ScopedLock lk(g_uc2_mu);
    g_uc2_limits[type] = limit;
    return 0;
}
/* Evicts the least recently used unlocked entries until the cache holds at most `size` bytes,
 * honoring `filter` as an entry-type exclusion mask (e.g. STICKY_CACHE_ENTRY stays pinned). */
static WINAPI DWORD tt_UrlCacheFreeGlobalSpace(ULONGLONG size, DWORD filter)
{
    std::vector<std::string> to_unlink;
    CacheIndexSnap idx_snap;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        std::vector<std::pair<uint64_t, std::string>> order;   /* uint64_t: i386 ULONGLONG carries alignas(8) */
        ULONGLONG total = 0;
        for (const auto &kv : *g_cache_entries) {
            total += kv.second.file_size;
            if (kv.second.lock_count == 0 && !(kv.second.entry_type & filter) &&
                tt::try_vec_grow(order, order.size() + 1) && tt::try_alloc_probe(kv.first.size() + 32u))
                order.push_back({ kv.second.last_access, kv.first });
        }
        std::sort(order.begin(), order.end());
        bool changed = false;
        for (size_t i = 0; i < order.size() && total > size; i++) {
            auto it = g_cache_entries->find(order[i].second);
            if (it == g_cache_entries->end()) continue;
            total -= std::min(total, it->second.file_size);
            if (it->second.owned_file && !it->second.local_file_unix.empty() &&
                tt::try_vec_grow(to_unlink, to_unlink.size() + 1))
                to_unlink.push_back(std::move(it->second.local_file_unix));
            g_cache_entries->erase(it);
            changed = true;
        }
        if (changed) idx_snap = snap_index_locked();
    }
    for (const std::string &p : to_unlink) safe_unlink_cache_file(p);
    flush_index_unlocked(idx_snap);
    return 0;
}
static WINAPI DWORD tt_UrlCacheGetContentPaths(WCHAR ***paths, DWORD *count)
{
    if (!paths || !tt_mem_writable(paths, sizeof *paths) || !count || !tt_mem_writable(count, sizeof *count))
        return ERROR_INVALID_PARAMETER;
    if (!tt_poke(paths, (WCHAR **)nullptr) || !tt_poke(count, (DWORD)0)) return ERROR_INVALID_PARAMETER;
    std::string dir;
    {
        std::optional<tt::ScopedLock> lk(std::in_place, g_cache_mu);
        ensure_cache_init_locked(lk);
        dir = g_cache_dir_win + "\\Content";
    }
    WCHAR **arr = (WCHAR **)tt_local_alloc(sizeof(WCHAR *), true);
    if (!arr) return ERROR_NOT_ENOUGH_MEMORY;
    arr[0] = inet_local_wdup(dir);
    if (!arr[0]) { uc2_local_free(arr); return ERROR_NOT_ENOUGH_MEMORY; }
    if (!tt_mem_writable(paths, sizeof *paths) || !tt_mem_writable(count, sizeof *count) ||
        !tt_poke(paths, arr)) {
        uc2_local_free(arr[0]);
        uc2_local_free(arr);
        return ERROR_INVALID_PARAMETER;
    }
    if (!tt_poke(count, (DWORD)1)) {
        tt_poke(paths, (WCHAR **)nullptr);
        uc2_local_free(arr[0]);
        uc2_local_free(arr);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_UrlCacheReloadSettings(void) { return 0; }
static WINAPI DWORD tt_UrlCacheServer(void) { return 0; }

/* ---- HttpWebSocket (6), HttpDependency (4), HttpPush (3), HSTS / Creds / Tunnel (3) ---- */
static WINAPI void *tt_HttpWebSocketCompleteUpgrade(void *req, DWORD_PTR ctx)
{
    (void)ctx;
    href h = get(req);
    if (!h) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    if (!h->req) { tt_set_last_error(12018u /* ERROR_INTERNET_INCORRECT_HANDLE_TYPE */); return nullptr; }
    if (!h->received.load(std::memory_order_acquire) || tt_http_status(h->req) != 101) {
        tt_set_last_error(12019u /* ERROR_INTERNET_INCORRECT_HANDLE_STATE */); return nullptr;
    }
    tt_ws_conn *c = tt_ws_take(h->req);
    if (!c) { tt_set_last_error(12019u /* ERROR_INTERNET_INCORRECT_HANDLE_STATE */); return nullptr; }
    auto *ws = new (std::nothrow) InetWsObj;
    if (!ws) { tt_ws_free(c); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    ws->conn = c;
    uintptr_t id = 0;
    {
        tt::ScopedLock lk(g_inet_ext_mu);
        if (!g_ws_handles) g_ws_handles = new (std::nothrow) std::map<uintptr_t, InetWsObj *>;
        if (!g_ws_handles || !map_insert_oom_ok(*g_ws_handles)) {
            lk.unlock();
            tt_ws_free(c);
            delete ws;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        id = g_inet_ext_next++;
        (*g_ws_handles)[id] = ws;
    }
    return (void *)id;
}
static InetWsObj *ws_acquire(void *h)
{
    InetWsObj *ws = nullptr;
    tt::ScopedLock lk(g_inet_ext_mu);
    if (g_ws_handles) {
        auto it = g_ws_handles->find((uintptr_t)h);
        if (it != g_ws_handles->end() && !__atomic_load_n(&it->second->closed, __ATOMIC_ACQUIRE) && it->second->conn) {
            ws = it->second;
            ws->refs++;
        }
    }
    return ws;
}
static WINAPI DWORD tt_HttpWebSocketSend(void *h, DWORD type, void *buf, DWORD len)
{
    if (len && !buf) return ERROR_INVALID_PARAMETER;
    if (type > 3u /* UTF8_FRAGMENT */) return ERROR_INVALID_PARAMETER;
    if (len && !tt_mem_readable(buf, len)) return ERROR_INVALID_PARAMETER;
    InetWsObj *ws = ws_acquire(h);
    if (!ws) return ERROR_INVALID_HANDLE;
    DWORD e = tt_ws_send_sync(ws->conn, type, buf, len);
    ws_release(ws);
    return e;
}
static WINAPI DWORD tt_HttpWebSocketReceive(void *h, void *buf, DWORD len, DWORD *got, DWORD *type)
{
    if (!buf || !len || !tt_mem_writable(buf, len) || !got || !tt_mem_writable(got, sizeof *got) || !type || !tt_mem_writable(type, sizeof *type))
        return ERROR_INVALID_PARAMETER;
    if (!tt_poke(got, (DWORD)0) || !tt_poke(type, (DWORD)0)) return ERROR_INVALID_PARAMETER;
    InetWsObj *ws = ws_acquire(h);
    if (!ws) return ERROR_INVALID_HANDLE;
    tt::UnwindUndo rx_u(nullptr, [](void *p) { if (p) tt_ws_recv_end(static_cast<tt_ws_conn *>(p)); }, /*at_end=*/true);
    DWORD be = 0;
    {
        tt::NoStop ns;
        be = tt_ws_recv_try_begin(ws->conn);
        if (!be) rx_u.held(ws->conn);
    }
    if (be) { ws_release(ws); return be; }
    DWORD g = 0, t = 0;
    DWORD e = tt_ws_recv_frame(ws->conn, buf, len, &g, &t, true);
    {
        tt::NoStop ns;
        tt_ws_recv_end(ws->conn);
        rx_u.end();
    }
    if (e == 12030u && __atomic_load_n(&ws->closed, __ATOMIC_ACQUIRE)) e = 12017u /* ERROR_INTERNET_OPERATION_CANCELLED */;
    ws_release(ws);
    if (!e && (!tt_poke(got, g) || !tt_poke(type, t))) return ERROR_INVALID_PARAMETER;
    return e;
}
static WINAPI DWORD tt_HttpWebSocketShutdown(void *h, USHORT status, void *reason, DWORD len)
{
    if (len > 123 || (len && (!reason || !tt_mem_readable(reason, len)))) return ERROR_INVALID_PARAMETER;
    char reason_buf[123];
    if (len && !tt_peek_copy(reason_buf, reason, len)) return ERROR_INVALID_PARAMETER;
    InetWsObj *ws = ws_acquire(h);
    if (!ws) return ERROR_INVALID_HANDLE;
    DWORD e = tt_ws_shutdown_try_begin(ws->conn);
    if (!e) e = tt_ws_send_close(ws->conn, status, reason_buf, len);
    ws_release(ws);
    return e;
}
static WINAPI DWORD tt_HttpWebSocketClose(void *h, USHORT status, void *reason, DWORD len)
{
    if (len > 123 || (len && (!reason || !tt_mem_readable(reason, len)))) return ERROR_INVALID_PARAMETER;
    char reason_buf[123];
    if (len && !tt_peek_copy(reason_buf, reason, len)) return ERROR_INVALID_PARAMETER;
    InetWsObj *ws = ws_acquire(h);
    if (!ws) return ERROR_INVALID_HANDLE;
    DWORD e = tt_ws_close_sync(ws->conn, status, reason_buf, len);
    ws_release(ws);
    return e;
}
static WINAPI DWORD tt_HttpWebSocketQueryCloseStatus(void *h, USHORT *status, void *reason, DWORD len, DWORD *got)
{
    if (!status || !tt_mem_writable(status, sizeof *status) || !got || !tt_mem_writable(got, sizeof *got) ||
        (len && (!reason || !tt_mem_writable(reason, 1))))
        return ERROR_INVALID_PARAMETER;
    InetWsObj *ws = ws_acquire(h);
    if (!ws) return ERROR_INVALID_HANDLE;
    USHORT st = 0;
    std::string r;
    DWORD e = tt_ws_query_close(ws->conn, &st, r);
    ws_release(ws);
    if (e) return e;
    if (!tt_mem_writable(status, sizeof *status) || !tt_mem_writable(got, sizeof *got) ||
        (r.size() <= len && !r.empty() && !tt_mem_writable(reason, r.size())))
        return ERROR_INVALID_PARAMETER;
    if (r.size() <= len && !r.empty() && !tt_poke_copy(reason, r.data(), r.size()))
        return ERROR_INVALID_PARAMETER;
    if (!tt_poke_copy(status, &st, sizeof st) || !tt_poke(got, (DWORD)r.size()))
        return ERROR_INVALID_PARAMETER;
    if (r.size() > len) return ERROR_INSUFFICIENT_BUFFER;
    return 0;
}

static WINAPI void tt_HttpCloseDependencyHandle(void *h);
static WINAPI DWORD tt_HttpOpenDependencyHandle(void *req, BOOL background, void **out_h)
{
    (void)background;
    if (!out_h || !tt_mem_writable(out_h, sizeof *out_h) || !tt_poke(out_h, (void *)nullptr))
        return ERROR_INVALID_PARAMETER;
    if (!get(req)) return ERROR_INVALID_HANDLE;
    auto *obj = new (std::nothrow) HttpDepObj;
    if (!obj) return ERROR_NOT_ENOUGH_MEMORY;
    uintptr_t id = 0;
    {
        tt::ScopedLock lk(g_inet_ext_mu);
        if (!g_dep_handles) g_dep_handles = new (std::nothrow) std::map<uintptr_t, HttpDepObj *>;
        if (!g_dep_handles || !map_insert_oom_ok(*g_dep_handles)) {
            lk.unlock();
            delete obj;
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        id = g_inet_ext_next++;
        (*g_dep_handles)[id] = obj;
    }
    if (!tt_poke(out_h, (void *)id)) {
        tt_HttpCloseDependencyHandle((void *)id);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_HttpDuplicateDependencyHandle(void *in_h, void **out_h)
{
    if (!out_h || !tt_mem_writable(out_h, sizeof *out_h) || !tt_poke(out_h, (void *)nullptr))
        return ERROR_INVALID_PARAMETER;
    uintptr_t id = 0;
    HttpDepObj *obj = nullptr;
    {
        tt::ScopedLock lk(g_inet_ext_mu);
        obj = (g_dep_handles && g_dep_handles->count((uintptr_t)in_h)) ? (*g_dep_handles)[(uintptr_t)in_h] : nullptr;
        if (obj) {
            if (!map_insert_oom_ok(*g_dep_handles)) return ERROR_NOT_ENOUGH_MEMORY;
            obj->refs.fetch_add(1, std::memory_order_relaxed);
            id = g_inet_ext_next++;
            (*g_dep_handles)[id] = obj;
        }
    }
    if (!obj) return ERROR_INVALID_HANDLE;
    if (!tt_poke(out_h, (void *)id)) {
        tt_HttpCloseDependencyHandle((void *)id);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI void tt_HttpCloseDependencyHandle(void *h)
{
    HttpDepObj *obj = nullptr;
    {
        tt::ScopedLock lk(g_inet_ext_mu);
        if (g_dep_handles) {
            auto it = g_dep_handles->find((uintptr_t)h);
            if (it != g_dep_handles->end()) { obj = it->second; g_dep_handles->erase(it); }
        }
    }
    if (obj && obj->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) { tt::kill_magic(obj->magic); delete obj; }
}
static WINAPI BOOL tt_HttpIndicatePageLoadComplete(void *dep_h)
{
    bool ok = false;
    { tt::ScopedLock lk(g_inet_ext_mu); ok = g_dep_handles && g_dep_handles->count((uintptr_t)dep_h); }
    if (!ok) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}
static WINAPI void tt_HttpPushClose(void *push_h);
static WINAPI DWORD tt_HttpPushEnable(void *req, const void *transport, void **push_h)
{
    (void)transport;
    if (!push_h || !tt_mem_writable(push_h, sizeof *push_h) || !tt_poke(push_h, (void *)nullptr))
        return ERROR_INVALID_PARAMETER;
    if (!get(req)) return ERROR_INVALID_HANDLE;
    auto *obj = new (std::nothrow) HttpPushObj;
    if (!obj) return ERROR_NOT_ENOUGH_MEMORY;
    uintptr_t id = 0;
    {
        tt::ScopedLock lk(g_inet_ext_mu);
        if (!g_push_handles) g_push_handles = new (std::nothrow) std::map<uintptr_t, HttpPushObj *>;
        if (!g_push_handles || !map_insert_oom_ok(*g_push_handles)) {
            lk.unlock();
            delete obj;
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        id = g_inet_ext_next++;
        (*g_push_handles)[id] = obj;
    }
    if (!tt_poke(push_h, (void *)id)) {
        tt_HttpPushClose((void *)id);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_HttpPushWait(void *push_h, DWORD type, void *notif)
{
    (void)type; (void)notif;
    bool ok = false;
    { tt::ScopedLock lk(g_inet_ext_mu); ok = g_push_handles && g_push_handles->count((uintptr_t)push_h); }
    return ok ? ERROR_NO_MORE_ITEMS : ERROR_INVALID_HANDLE;
}
static WINAPI void tt_HttpPushClose(void *push_h)
{
    HttpPushObj *obj = nullptr;
    {
        tt::ScopedLock lk(g_inet_ext_mu);
        if (g_push_handles) {
            auto it = g_push_handles->find((uintptr_t)push_h);
            if (it != g_push_handles->end()) { obj = it->second; g_push_handles->erase(it); }
        }
    }
    if (obj) { tt::kill_magic(obj->magic); delete obj; }
}
static WINAPI DWORD tt_HttpIsHostHstsEnabled(const WCHAR *host, BOOL *enabled)
{
    if (!enabled || !tt_mem_writable(enabled, sizeof *enabled) || !tt_poke(enabled, (BOOL)FALSE))
        return ERROR_INVALID_PARAMETER;
    std::string h;
    if (!host || !inet_safe_wstr(host, h, 1024) || h.empty()) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI DWORD tt_HttpGetServerCredentials(const WCHAR *url, WCHAR **user, WCHAR **pass)
{
    if ((user && !tt_mem_writable(user, sizeof *user)) || (pass && !tt_mem_writable(pass, sizeof *pass)))
        return ERROR_INVALID_PARAMETER;
    if (user && !tt_poke(user, (WCHAR *)nullptr)) return ERROR_INVALID_PARAMETER;
    if (pass && !tt_poke(pass, (WCHAR *)nullptr)) return ERROR_INVALID_PARAMETER;
    std::string u;
    if (!url || !inet_safe_wstr(url, u, 4096) || u.empty()) return ERROR_INVALID_PARAMETER;
    return 1168u /* ERROR_NOT_FOUND */;
}
static WINAPI __attribute__((noinline)) bool has_inet_handle_ms(void *req) { return (bool)get(req); }
static WINAPI TT_NOSP DWORD tt_HttpGetTunnelSocket(void *req, uintptr_t *sock, BYTE **buf, DWORD *len)
{
    if ((sock && !tt_mem_writable(sock, sizeof *sock)) || (buf && !tt_mem_writable(buf, sizeof *buf)) ||
        (len && !tt_mem_writable(len, sizeof *len)))
        return ERROR_INVALID_PARAMETER;
    if (sock && !tt_poke(sock, ~(uintptr_t)0)) return ERROR_INVALID_PARAMETER;
    if (buf && !tt_poke(buf, (BYTE *)nullptr)) return ERROR_INVALID_PARAMETER;
    if (len && !tt_poke(len, (DWORD)0)) return ERROR_INVALID_PARAMETER;
    return has_inet_handle_ms(req) ? 4317u /* ERROR_INVALID_OPERATION */ : ERROR_INVALID_HANDLE;
}

/* ---- Internet Cookies2, ProxyList, WireUrl, AppCompat, COM/DLL (15) ---- */
static WINAPI void tt_InternetFreeCookies(InetCookie2_ *cookies, DWORD count);
static WINAPI DWORD tt_InternetGetCookieEx2(const WCHAR *url, const WCHAR *name, DWORD flags, InetCookie2_ **cookies, DWORD *count)
{
    if (!cookies || !tt_mem_writable(cookies, sizeof *cookies) || !count || !tt_mem_writable(count, sizeof *count))
        return ERROR_INVALID_PARAMETER;
    if (!tt_poke(cookies, (InetCookie2_ *)nullptr) || !tt_poke(count, (DWORD)0)) return ERROR_INVALID_PARAMETER;
    std::string u, n;
    if (!url || !inet_safe_wstr(url, u, 8192) || u.empty()) return ERROR_INVALID_PARAMETER;
    if (name && !inet_safe_wstr(name, n, 1024)) return ERROR_INVALID_PARAMETER;
    std::string all = tt_http_get_cookies(tt_http_share_global(), u.c_str(), flags & 0x2000 /* INTERNET_COOKIE_HTTPONLY */);
    if (all.empty()) return 0;
    std::vector<std::pair<std::string, std::string>> pairs;
    size_t a = 0;
    while (a < all.size()) {
        size_t e = all.find("; ", a);
        size_t kv_len = e == std::string::npos ? all.size() - a : e - a;
        size_t eq = all.find('=', a);
        bool has_eq = (eq != std::string::npos && eq < a + kv_len);
        size_t k_len = has_eq ? eq - a : kv_len;
        size_t v_len = has_eq ? (a + kv_len) - (eq + 1) : 0;
        if (n.empty() || (k_len == n.size() && memcmp(all.data() + a, n.data(), k_len) == 0)) {
            if (!tt::try_vec_grow(pairs, pairs.size() + 1) ||
                !tt::try_alloc_probe(k_len + v_len + 64u))
                return ERROR_NOT_ENOUGH_MEMORY;
            pairs.emplace_back(std::string(all.data() + a, k_len),
                               has_eq ? std::string(all.data() + eq + 1, v_len) : std::string());
        }
        if (e == std::string::npos) break;
        a = e + 2;
    }
    if (pairs.empty()) return 0;
    size_t arr_bytes = 0;
    if (!tt::checked_mul(pairs.size(), sizeof(InetCookie2_), &arr_bytes)) return ERROR_NOT_ENOUGH_MEMORY;
    auto *arr = (InetCookie2_ *)tt_heap_alloc(arr_bytes, true);
    if (!arr) return ERROR_NOT_ENOUGH_MEMORY;
    for (size_t i = 0; i < pairs.size(); i++) {
        arr[i].name = inet_wdup(pairs[i].first);
        arr[i].value = inet_wdup(pairs[i].second);
        if (!arr[i].name || !arr[i].value) {
            tt_InternetFreeCookies(arr, (DWORD)(i + 1));
            return ERROR_NOT_ENOUGH_MEMORY;
        }
    }
    if (!tt_mem_writable(cookies, sizeof *cookies) || !tt_mem_writable(count, sizeof *count) ||
        !tt_poke(cookies, arr)) {
        tt_InternetFreeCookies(arr, (DWORD)pairs.size());
        return ERROR_INVALID_PARAMETER;
    }
    if (!tt_poke(count, (DWORD)pairs.size())) {
        tt_poke(cookies, (InetCookie2_ *)nullptr);
        tt_InternetFreeCookies(arr, (DWORD)pairs.size());
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_InternetSetCookieEx2(const WCHAR *url, const InetCookie2_ *cookie, const WCHAR *p3p, DWORD flags, DWORD *state)
{
    (void)p3p;
    if (state && (!tt_mem_writable(state, sizeof *state) || !tt_poke(state, (DWORD)0)))
        return ERROR_INVALID_PARAMETER;
    std::string u, n, v;
    InetCookie2_ ck{};
    if (!url || !inet_safe_wstr(url, u, 8192) || u.empty() || !cookie || !tt_peek_copy(&ck, cookie, sizeof ck))
        return ERROR_INVALID_PARAMETER;
    if (ck.name && !inet_safe_wstr(ck.name, n, 1024)) return ERROR_INVALID_PARAMETER;
    if (ck.value && !inet_safe_wstr(ck.value, v, 8192)) return ERROR_INVALID_PARAMETER;
    if (n.empty() && v.empty()) return ERROR_INVALID_PARAMETER;
    if (DWORD e = set_cookie(false, u, n, &v, v, flags)) {
        if (state) tt_poke(state, (DWORD)5 /* COOKIE_STATE_REJECT */);
        return e;
    }
    if (state && !tt_poke(state, (DWORD)1 /* COOKIE_STATE_ACCEPT */)) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI TT_NOSP void tt_InternetFreeCookies(InetCookie2_ *cookies, DWORD count)
{
    if (!cookies) return;
    size_t bytes = 0;
    if (count && !__builtin_mul_overflow((size_t)count, sizeof(InetCookie2_), &bytes) && tt_mem_readable(cookies, bytes)) {
        for (DWORD i = 0; i < count; i++) {
            InetCookie2_ ck{};
            if (!tt_peek_copy(&ck, &cookies[i], sizeof ck)) break;
            inet_heap_free(ck.name); inet_heap_free(ck.value);
            inet_heap_free(ck.domain); inet_heap_free(ck.path);
        }
    }
    inet_heap_free(cookies);
}
static WINAPI DWORD tt_InternetGetProxyForUrl(void *h, const WCHAR *url, InetProxyList_ *list)
{
    (void)h;
    InetProxyList_ zero{};
    if (!list || !tt_poke_copy(list, &zero, sizeof zero)) return ERROR_INVALID_PARAMETER;
    std::string u;
    if (!url || !inet_safe_wstr(url, u, 8192) || u.empty()) return ERROR_INVALID_PARAMETER;
    auto *e = (InetProxyEntry_ *)tt_heap_alloc(sizeof(InetProxyEntry_), true);
    if (!e) return ERROR_NOT_ENOUGH_MEMORY;
    e->access_type = 1 /* INTERNET_OPEN_TYPE_DIRECT */;
    InetProxyList_ res{ 1, e };
    if (!tt_poke_copy(list, &res, sizeof res)) { inet_heap_free(e); return ERROR_INVALID_PARAMETER; }
    return 0;
}
static WINAPI TT_NOSP void tt_InternetFreeProxyInfoList(InetProxyList_ *list)
{
    InetProxyList_ snap{}, zero{};
    if (!list || !tt_peek_copy(&snap, list, sizeof snap) || !tt_poke_copy(list, &zero, sizeof zero)) return;
    if (snap.entries) {
        size_t bytes = 0;
        if (snap.count && !__builtin_mul_overflow((size_t)snap.count, sizeof(InetProxyEntry_), &bytes) && tt_mem_readable(snap.entries, bytes)) {
            for (DWORD i = 0; i < snap.count; i++) {
                InetProxyEntry_ ent{};
                if (!tt_peek_copy(&ent, &snap.entries[i], sizeof ent)) break;
                inet_heap_free(ent.proxy); inet_heap_free(ent.bypass);
            }
        }
        inet_heap_free(snap.entries);
    }
}
static WINAPI DWORD tt_InternetConvertUrlFromWireToWideChar(const char *wire, DWORD wire_len, const WCHAR *base,
                                                           DWORD cp_host, DWORD cp_path, BOOL enc_extra, DWORD cp_extra, WCHAR **out)
{
    (void)base; (void)cp_host; (void)cp_path; (void)enc_extra; (void)cp_extra;
    if (!out || !tt_mem_writable(out, sizeof *out) || !tt_poke(out, (WCHAR *)nullptr))
        return ERROR_INVALID_PARAMETER;
    if (!wire) return ERROR_INVALID_PARAMETER;
    size_t n = wire_len;
    if (!n) { if (!tt_peek_len(wire, &n)) return ERROR_INVALID_PARAMETER; }
    else if (!tt_mem_readable(wire, n)) return ERROR_INVALID_PARAMETER;
    std::string s;
    bool oom = false;
    {
        tt::TryBuf tb;
        if (!a_raw_buf(wire, n, tb, &oom) || !try_buf_to_str(tb, s, &oom))
            return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    }
    std::vector<WCHAR> w = utf8_to_w(s);
    WCHAR *p = (WCHAR *)tt_heap_alloc((w.size() + 1) * sizeof(WCHAR), false);
    if (!p) return ERROR_NOT_ENOUGH_MEMORY;
    if (!w.empty()) memcpy(p, w.data(), w.size() * sizeof(WCHAR));
    p[w.size()] = 0;
    if (!tt_poke(out, p)) { inet_heap_free(p); return ERROR_INVALID_PARAMETER; }
    return 0;
}
static WINAPI DWORD tt_InternetSetSecureLegacyServersAppCompat(DWORD flags) { (void)flags; return 0; }
static WINAPI LONG tt_DllCanUnloadNow(void) { return 1 /* S_FALSE */; }
static WINAPI LONG tt_DllGetClassObject(const void *clsid, const void *iid, void **out)
{
    if (!out || !tt_poke(out, (void *)nullptr)) return (LONG)0x80004003u /* E_POINTER */;
    if (!clsid || !iid || !tt_mem_readable(clsid, 16) || !tt_mem_readable(iid, 16)) return (LONG)0x80070057u;
    return (LONG)0x80040111u /* CLASS_E_CLASSNOTAVAILABLE */;
}
static WINAPI LONG tt_DllRegisterServer(void) { return 0; }
static WINAPI LONG tt_DllUnregisterServer(void) { return 0; }
static WINAPI LONG tt_DllInstall(BOOL install, const WCHAR *cmdline) { (void)install; (void)cmdline; return 0; }
static WINAPI void tt_GetProxyDllInfo(const void ***info, const void **clsid)
{
    if (info) tt_poke(info, (const void **)nullptr);
    if (clsid) tt_poke(clsid, (const void *)nullptr);
}
static WINAPI DWORD tt_DispatchAPICall(DWORD id, void *p2, void *p3, void *p4)
{
    (void)id; (void)p2; (void)p3; (void)p4;
    return 120 /* ERROR_CALL_NOT_IMPLEMENTED */;
}
static WINAPI const char *tt__GetFileExtensionFromUrl(const char *url, DWORD url_len, char *ext, DWORD *ext_len)
{
    DWORD cap = 0;
    if (!url || !ext_len || !tt_peek_copy(&cap, ext_len, sizeof cap) || !tt_mem_writable(ext_len, sizeof *ext_len))
        return nullptr;
    size_t n = url_len;
    if (!n) { if (!tt_peek_len(url, &n)) return nullptr; }
    else if (!tt_mem_readable(url, n)) return nullptr;
    tt::TryBuf tb;
    if (!a_raw_buf(url, n, tb)) return nullptr;
    const char *base = tb.data();
    const char *end = base + tb.size();
    for (const char *p = base; p < end; p++) if (*p == '?' || *p == '#') { end = p; break; }
    const char *slash = end;
    while (slash > base && slash[-1] != '/') slash--;
    const char *dot = nullptr;
    for (const char *p = end; p > slash; p--) if (p[-1] == '.') { dot = p; break; }
    if (!dot || dot >= end) { tt_poke(ext_len, (DWORD)0); return nullptr; }
    size_t el = (size_t)(end - dot);
    if (!ext || cap < el + 1 || !tt_mem_writable(ext, el + 1)) { tt_poke(ext_len, (DWORD)(el + 1)); return nullptr; }
    const char nul = 0;
    if (!tt_mem_writable(ext_len, sizeof *ext_len) || !tt_poke_copy(ext, dot, el) ||
        !tt_poke_copy(ext + el, &nul, 1) || !tt_poke(ext_len, (DWORD)el))
        return nullptr;
    return ext;
}

bool tt_http_public_suffix(std::string dom, bool wininet);   /* src/http.cpp */
/* IsDomainLegalCookieDomainW (-noname #117): may a page of host `full` set a cookie for `domain`? Both need a dot and
 * no leading dot (else ERROR_INVALID_NAME); domain must be full or a suffix of it at a label boundary, compared without
 * case (else ERROR_INVALID_PARAMETER); a too-long, dotless or public-suffix domain fails without an error code. */
static BOOL cookie_domain_legal(const WCHAR *domain, size_t dl, const WCHAR *full, size_t fl)
{
    if (!dl || domain[0] == u'.' || !fl || full[0] == u'.') { tt_set_last_error(ERROR_INVALID_NAME); return FALSE; }
    if (dl > fl || !std::count(domain, domain + dl, u'.') || !std::count(full, full + fl, u'.')) return FALSE;
    /* a public suffix ("co.uk") is no cookie domain, like a dotless one (Win11 26100) */
    std::u16string low;
    if (!tt::try_str_reset_resize(low, dl)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (size_t i = 0; i < dl; i++) low[i] = (char16_t)tt_downcase16_hot(domain[i]);
    if (tt_http_public_suffix(u8((const WCHAR *)low.c_str()), true)) return FALSE;
    const WCHAR *tail = full + fl - dl;
    for (size_t i = 0; i < dl; i++)
        if (tt_downcase16_hot(domain[i]) != tt_downcase16_hot(tail[i])) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (fl > dl && tail[-1] != u'.') { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_IsDomainLegalCookieDomainW(const WCHAR *domain, const WCHAR *full)
{
    size_t dl = 0, fl = 0;
    if (!domain || !full || !tt_safe_cwcsnlen(domain, 0x10000, &dl) || !tt_safe_cwcsnlen(full, 0x10000, &fl)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<WCHAR> wd, wf;
    if (!tt::try_vec_grow(wd, dl + 1) || !tt::try_vec_grow(wf, fl + 1)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    wd.resize(dl + 1, 0);
    wf.resize(fl + 1, 0);
    if ((dl && !tt_peek_copy(wd.data(), domain, dl * sizeof(WCHAR))) ||
        (fl && !tt_peek_copy(wf.data(), full, fl * sizeof(WCHAR)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return cookie_domain_legal(wd.data(), dl, wf.data(), fl);
}
/* #116 (noname; older wininet spelt it "IsDomainlegalCookieDomainA"): the ANSI form */
static WINAPI BOOL tt_IsDomainlegalCookieDomainA(const char *domain, const char *full)
{
    size_t dl = 0, fl = 0;
    if (!domain || !full || !tt_safe_cstrnlen(domain, 0x10000, &dl) || !tt_safe_cstrnlen(full, 0x10000, &fl)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string sd, sf;
    if (!tt::try_str_reset_resize(sd, dl) || !tt::try_str_reset_resize(sf, fl)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if ((dl && !tt_peek_copy(&sd[0], domain, dl)) || (fl && !tt_peek_copy(&sf[0], full, fl))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto m2w = TT_BUILTIN_FN("kernel32", MultiByteToWideChar, int, UINT, DWORD, const char *, int, WCHAR *, int);
    std::vector<WCHAR> wd, wf;
    if (!tt::try_vec_grow(wd, dl + 1) || !tt::try_vec_grow(wf, fl + 1)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    wd.resize(dl + 1, 0);
    wf.resize(fl + 1, 0);
    int nd = dl && m2w ? m2w(0 /* CP_ACP */, 0, sd.data(), (int)dl, wd.data(), (int)dl) : 0;
    int nf = fl && m2w ? m2w(0 /* CP_ACP */, 0, sf.data(), (int)fl, wf.data(), (int)fl) : 0;
    return cookie_domain_legal(wd.data(), (size_t)nd, wf.data(), (size_t)nf);
}

static WINAPI BOOL tt_wininet_ord_stub(void) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }

/* DoConnectoidsExist (-noname #101): does any dial-up (RAS phonebook) entry exist? */
static WINAPI TT_NOSP BOOL tt_DoConnectoidsExist(void)
{
    auto ras = TT_BUILTIN_FN("rasapi32", RasEnumEntriesW, DWORD, const WCHAR *, const WCHAR *, void *, DWORD *, DWORD *);
    DWORD cb = 0, n = 0;
    return ras && ras(nullptr, nullptr, nullptr, &cb, &n) != ERROR_INVALID_PARAMETER && n > 0;
}

/* HttpCheckDavComplianceA/W (-noname #104/#105): the named HttpCheckDavCompliance is the A form */
static WINAPI BOOL tt_HttpCheckDavComplianceW(const WCHAR *url, const WCHAR *token, BOOL *found, HANDLE hwnd, void *reserved)
{
    std::string u, t;
    if (!url || !token || !safe_u8(url, u) || !safe_u8(token, t)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return tt_HttpCheckDavCompliance(ua8(u).c_str(), ua8(t).c_str(), found, hwnd, reserved);
}

/* ImportCookieFile / ExportCookieFile (-noname #108-#111): the Netscape cookies.txt format; only persistent,
 * unexpired cookies go either way. A file error fails with CreateFile's / ReadFile's / WriteFile's error. */
static BOOL import_cookie_file(const WCHAR *path)
{
    auto cf = TT_BUILTIN_FN("kernel32", CreateFileW, HANDLE, const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    auto rf = TT_BUILTIN_FN("kernel32", ReadFile, BOOL, HANDLE, void *, DWORD, DWORD *, void *);
    auto ch = TT_BUILTIN_FN("kernel32", CloseHandle, BOOL, HANDLE);
    if (!cf || !rf || !ch) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    HANDLE h = cf(path, 0x80000000u /* GENERIC_READ */, 1 /* FILE_SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0x80, nullptr);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    constexpr size_t CHUNK = 64u << 10;
    char *buf = (char *)tt_heap_alloc(CHUNK, false);   /* < 2 GiB guest heap for non-LAA i386 clamped ReadFile probe */
    if (!buf) { ch(h); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo free_buf(buf, [](void *p) { if (p) tt_heap_free(p); });
    std::string line;
    DWORD got = 0, err = 0;
    BOOL ok;
    bool oom = false;
    auto flush_line = [&]() {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        err = line.find('\0') != std::string::npos || tt_http_cookie_import_line(tt_http_share_global(), line.c_str()) ? 0 : 123 /* ERROR_INVALID_NAME */;
        line.clear();
    };
    auto append_line = [&](const char *src, size_t n) -> bool {
        if (!n) return true;
        size_t want = 0;
        if (!tt::checked_add(line.size(), n, &want)) return false;
        if (want > line.capacity()) {
            size_t grow = std::max(line.capacity() <= line.max_size() / 2 ? line.capacity() * 2 : want, want);
            size_t bytes = 0;
            if (grow > line.max_size() || !tt::checked_add(grow, (size_t)1, &bytes) || !tt::try_alloc_probe(bytes))
                return false;
        }
        line.append(src, n);
        return true;
    };
    while ((ok = rf(h, buf, (DWORD)CHUNK, &got, nullptr)) && got) {
        size_t a = 0;
        while (a < got) {
            const char *nl = (const char *)memchr(buf + a, '\n', got - a);
            if (!nl) {
                if (!append_line(buf + a, got - a)) { oom = true; ok = FALSE; break; }
                break;
            }
            size_t e = (size_t)(nl - buf);
            if (!append_line(buf + a, e - a)) { oom = true; ok = FALSE; break; }
            flush_line();
            a = e + 1;
        }
        if (oom) break;
    }
    DWORD rerr = oom ? ERROR_NOT_ENOUGH_MEMORY : (ok ? 0 : tt_get_last_error());
    ch(h);
    free_buf.end();
    tt_heap_free(buf);
    if (!ok) { tt_set_last_error(rerr); return FALSE; }
    if (!line.empty()) flush_line();
    tt_set_last_error(err);
    return TRUE;
}
static BOOL export_cookie_file(const WCHAR *path, BOOL append)
{
    auto cf = TT_BUILTIN_FN("kernel32", CreateFileW, HANDLE, const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    auto wf = TT_BUILTIN_FN("kernel32", WriteFile, BOOL, HANDLE, const void *, DWORD, DWORD *, void *);
    auto ch = TT_BUILTIN_FN("kernel32", CloseHandle, BOOL, HANDLE);
    auto gft = TT_BUILTIN_FN("kernel32", GetFileType, DWORD, HANDLE);
    auto sfpe = TT_BUILTIN_FN("kernel32", SetFilePointerEx, BOOL, HANDLE, LONGLONG, LONGLONG *, DWORD);
    auto seof = TT_BUILTIN_FN("kernel32", SetEndOfFile, BOOL, HANDLE);
    if (!cf || !wf || !ch || !gft || !sfpe || !seof) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto write_staged = [&](HANDLE h, const std::string &data) -> DWORD {
        if (data.empty()) return 0;
        const size_t chunk_sz = std::min<size_t>(data.size(), 64u << 10);
        char *stage = (char *)tt_heap_alloc(chunk_sz, false);   /* < 2 GiB guest heap for non-LAA i386 clamped WriteFile probe */
        if (!stage) return ERROR_NOT_ENOUGH_MEMORY;
        tt::UnwindUndo free_stage(stage, [](void *p) { if (p) tt_heap_free(p); });
        DWORD err = 0;
        for (size_t off = 0; off < data.size();) {
            DWORD n = (DWORD)std::min<size_t>(data.size() - off, chunk_sz);
            memcpy(stage, data.data() + off, n);
            DWORD put = 0;
            if (!wf(h, stage, n, &put, nullptr) || !put) {
                err = tt_get_last_error();
                if (!err) err = ERROR_WRITE_FAULT;
                break;
            }
            off += put;
        }
        free_stage.end();
        tt_heap_free(stage);
        return err;
    };
    if (!append) {
        const std::string all = "# Netscape HTTP Cookie File\n" + tt_http_cookies_netscape(tt_http_share_global());
        HANDLE h = cf(path, 0x40000000u /* GENERIC_WRITE */, 1 /* FILE_SHARE_READ */, nullptr, 4 /* OPEN_ALWAYS */, 0x80, nullptr);
        if (h == INVALID_HANDLE_VALUE) return FALSE;
        DWORD attrs = 0, e = tt_file_anew(h, &attrs);
        const bool is_disk = gft(h) == 1 /* FILE_TYPE_DISK */;
        tt_save_lock lk;
        if (!e && is_disk) e = lk.lock(h);
        if (!e && is_disk && !sfpe(h, 0, nullptr, 0 /* FILE_BEGIN */)) e = tt_get_last_error();
        if (!e) e = write_staged(h, all);
        if (!e && is_disk) {
            e = tt_handle_close_error(h);
            if (!e && !seof(h)) e = tt_get_last_error();
        }
        lk.unlock();
        if (!e && attrs) tt_file_anew(h, &attrs);
        ch(h);
        tt_set_last_error(e);
        return !e;
    }
    /* appending: FILE_APPEND_DATA puts every write at the end of what is there */
    HANDLE h = cf(path, 0x0004u /* FILE_APPEND_DATA */, 1, nullptr, 4 /* OPEN_ALWAYS */, 0x80, nullptr);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    bool existed = tt_get_last_error() == 183 /* ERROR_ALREADY_EXISTS */;
    std::string out = (existed ? "" : "# Netscape HTTP Cookie File\n") + tt_http_cookies_netscape(tt_http_share_global());
    DWORD err = write_staged(h, out);
    ch(h);
    if (err) { tt_set_last_error(err); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}
static bool cookie_path_w(const WCHAR *p, std::u16string &out)
{
    if (!p) { tt_set_last_error(3u /* ERROR_PATH_NOT_FOUND */); return false; }
    bool oom = false;
    if (!tt_peek_guest_wstr(p, out, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return false; }
    if (out.empty()) { tt_set_last_error(3u /* ERROR_PATH_NOT_FOUND */); return false; }
    return true;
}
static bool cookie_path_a(const char *p, std::u16string &out)
{
    if (!p) { tt_set_last_error(3u /* ERROR_PATH_NOT_FOUND */); return false; }
    std::string snap;
    bool oom = false;
    if (!tt_peek_guest_astr(p, snap, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return false; }
    if (snap.empty()) { tt_set_last_error(3u /* ERROR_PATH_NOT_FOUND */); return false; }
    tt::A16 w(snap.c_str(), snap.size() <= (size_t)INT_MAX ? (int)snap.size() : -1);
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    std::u16string_view sv((const char16_t *)w.c_str());
    if (!tt::try_str_reset_resize(out, sv.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    if (!sv.empty()) memcpy(&out[0], sv.data(), sv.size() * sizeof(char16_t));
    return true;
}
static WINAPI BOOL tt_ImportCookieFileW(const WCHAR *path) { std::u16string p; return cookie_path_w(path, p) && import_cookie_file((const WCHAR *)p.c_str()); }
static WINAPI BOOL tt_ImportCookieFileA(const char *path) { std::u16string p; return cookie_path_a(path, p) && import_cookie_file((const WCHAR *)p.c_str()); }
static WINAPI BOOL tt_ExportCookieFileW(const WCHAR *path, BOOL append) { std::u16string p; return cookie_path_w(path, p) && export_cookie_file((const WCHAR *)p.c_str(), append); }
static WINAPI BOOL tt_ExportCookieFileA(const char *path, BOOL append) { std::u16string p; return cookie_path_a(path, p) && export_cookie_file((const WCHAR *)p.c_str(), append); }

TT_EXPORTS("wininet", wininet,
    TT_X(FtpGetFileEx), TT_X(FtpPutFileEx), TT_X(GetUrlCacheHeaderData), TT_X(SetUrlCacheHeaderData), TT_X(InternetWriteFileExA),
    TT_X(InternetWriteFileExW), TT_X(InternetAlgIdToStringA), TT_X(InternetAlgIdToStringW), TT_X(InternetSecurityProtocolToStringA), TT_X(InternetSecurityProtocolToStringW),
    TT_X(HttpCheckDavCompliance), TT_X(ShowSecurityInfo), TT_X(ShowCertificate), TT_X(UrlZonesDetach), TT_X(ForceNexusLookup),
    TT_X(ForceNexusLookupExW), TT_X(InternetAutodialCallback), TT_X(InternetFortezzaCommand), TT_X(InternetGetCertByURL), TT_X(InternetGetCertByURLA),
    TT_X(UpdateUrlCacheContentPath),
    TT_X(InternetGetConnectedState), TT_X(InternetGetConnectedStateEx), TT_X(InternetGetConnectedStateExW), TT_X(InternetGetConnectedStateExA),
    TT_X(InternetAttemptConnect), TT_X(InternetCheckConnectionW), TT_X(InternetCheckConnectionA),
    TT_X(InternetQueryOptionW), TT_X(InternetQueryOptionA),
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
    TT_X(InternetTimeFromSystemTime), TT_X(InternetTimeFromSystemTimeA), TT_X(InternetTimeFromSystemTimeW),
    TT_X(InternetTimeToSystemTime), TT_X(InternetTimeToSystemTimeA), TT_X(InternetTimeToSystemTimeW),
    TT_X(InternetCanonicalizeUrlA), TT_X(InternetCanonicalizeUrlW),
    TT_X(InternetCombineUrlA), TT_X(InternetCombineUrlW),
    TT_X(CreateMD5SSOHash), TT_X(DetectAutoProxyUrl), TT_X(InternetInitializeAutoProxyDll),
    TT_X(InternetClearAllPerSiteCookieDecisions),
    TT_X(InternetGetPerSiteCookieDecisionA), TT_X(InternetGetPerSiteCookieDecisionW),
    TT_X(InternetSetPerSiteCookieDecisionA), TT_X(InternetSetPerSiteCookieDecisionW),
    TT_X(InternetEnumPerSiteCookieDecisionA), TT_X(InternetEnumPerSiteCookieDecisionW),
    TT_X(InternetConfirmZoneCrossing), TT_X(InternetConfirmZoneCrossingA), TT_X(InternetConfirmZoneCrossingW),
    TT_X(InternetAutodial), TT_X(InternetAutodialHangup),
    TT_X(InternetDial), TT_X(InternetDialA), TT_X(InternetDialW), TT_X(InternetHangUp),
    TT_X(InternetSetDialState), TT_X(InternetSetDialStateA), TT_X(InternetSetDialStateW),
    TT_X(InternetGoOnline), TT_X(InternetGoOnlineA), TT_X(InternetGoOnlineW),
    TT_X(InternetLockRequestFile), TT_X(InternetUnlockRequestFile),
    TT_X(InternetShowSecurityInfoByURL), TT_X(InternetShowSecurityInfoByURLA), TT_X(InternetShowSecurityInfoByURLW),
    TT_X(InternetGetSecurityInfoByURL), TT_X(InternetGetSecurityInfoByURLA), TT_X(InternetGetSecurityInfoByURLW),
    TT_X(IsHostInProxyBypassList), TT_X(PrivacyGetZonePreferenceW), TT_X(PrivacySetZonePreferenceW),
    TT_X(ResumeSuspendedDownload), TT_X(InternetQueryFortezzaStatus),
    TT_X(ShowClientAuthCerts), TT_X(ShowX509EncodedCertificate), TT_X(ParseX509EncodedCertificateForListBoxEntry),
    TT_X(DeleteIE3Cache), TT_X(RunOnceUrlCache), TT_X(RegisterUrlCacheNotification),
    TT_X(FtpCommandA), TT_X(FtpCommandW),
    TT_X(FtpCreateDirectoryA), TT_X(FtpCreateDirectoryW),
    TT_X(FtpDeleteFileA), TT_X(FtpDeleteFileW),
    TT_X(FtpFindFirstFileA), TT_X(FtpFindFirstFileW),
    TT_X(FtpGetCurrentDirectoryA), TT_X(FtpGetCurrentDirectoryW),
    TT_X(FtpGetFileA), TT_X(FtpGetFileW), TT_X(FtpGetFileSize),
    TT_X(FtpOpenFileA), TT_X(FtpOpenFileW),
    TT_X(FtpPutFileA), TT_X(FtpPutFileW),
    TT_X(FtpRemoveDirectoryA), TT_X(FtpRemoveDirectoryW),
    TT_X(FtpRenameFileA), TT_X(FtpRenameFileW),
    TT_X(FtpSetCurrentDirectoryA), TT_X(FtpSetCurrentDirectoryW),
    TT_X(InternetFindNextFileA), TT_X(InternetFindNextFileW),
    TT_X(GopherCreateLocatorA), TT_X(GopherCreateLocatorW),
    TT_X(GopherGetLocatorTypeA), TT_X(GopherGetLocatorTypeW),
    TT_X(GopherFindFirstFileA), TT_X(GopherFindFirstFileW),
    TT_X(GopherOpenFileA), TT_X(GopherOpenFileW),
    TT_X(GopherGetAttributeA), TT_X(GopherGetAttributeW),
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
    TT_X(FindFirstUrlCacheEntryExW), TT_X(FindFirstUrlCacheEntryExA),
    TT_X(FindNextUrlCacheEntryExW), TT_X(FindNextUrlCacheEntryExA),
    TT_X(FindCloseUrlCache),
    TT_X(CreateUrlCacheGroup), TT_X(DeleteUrlCacheGroup),
    TT_X(FindFirstUrlCacheGroup), TT_X(FindNextUrlCacheGroup),
    TT_X(GetUrlCacheGroupAttributeW), TT_X(GetUrlCacheGroupAttributeA),
    TT_X(SetUrlCacheGroupAttributeW), TT_X(SetUrlCacheGroupAttributeA),
    TT_X(SetUrlCacheEntryGroup), TT_X(SetUrlCacheEntryGroupW), TT_X(SetUrlCacheEntryGroupA),
    TT_X(CreateUrlCacheContainerW), TT_X(CreateUrlCacheContainerA),
    TT_X(DeleteUrlCacheContainerW), TT_X(DeleteUrlCacheContainerA),
    TT_X(FindFirstUrlCacheContainerW), TT_X(FindFirstUrlCacheContainerA),
    TT_X(FindNextUrlCacheContainerW), TT_X(FindNextUrlCacheContainerA),
    TT_X(GetUrlCacheConfigInfoW), TT_X(GetUrlCacheConfigInfoA),
    { "#102", (void *)tt_GetDiskInfoA },   /* GetDiskInfoA: ordinal-only, like #116/#117 */
    TT_X(SetUrlCacheConfigInfoW), TT_X(SetUrlCacheConfigInfoA),
    TT_X(FreeUrlCacheSpaceW), TT_X(FreeUrlCacheSpaceA),
    TT_X(IsUrlCacheEntryExpiredW), TT_X(IsUrlCacheEntryExpiredA),
    TT_X(IncrementUrlCacheHeaderData), TT_X(LoadUrlCacheContent),
    TT_X(DeleteWpadCacheForNetworks),
    TT_X(AppCacheCheckManifest), TT_X(AppCacheCloseHandle), TT_X(AppCacheCreateAndCommitFile), TT_X(AppCacheDeleteGroup),
    TT_X(AppCacheDeleteIEGroup), TT_X(AppCacheDuplicateHandle), TT_X(AppCacheFinalize), TT_X(AppCacheFreeDownloadList),
    TT_X(AppCacheFreeGroupList), TT_X(AppCacheFreeIESpace), TT_X(AppCacheFreeSpace), TT_X(AppCacheGetDownloadList),
    TT_X(AppCacheGetFallbackUrl), TT_X(AppCacheGetGroupList), TT_X(AppCacheGetIEGroupList), TT_X(AppCacheGetInfo),
    TT_X(AppCacheGetManifestUrl), TT_X(AppCacheLookup),
    TT_X(CommitUrlCacheEntryBinaryBlob), TT_X(CreateUrlCacheEntryExW), TT_X(DispatchAPICall), TT_X(DllCanUnloadNow),
    TT_X(DllGetClassObject), TT_X(DllInstall), TT_X(DllRegisterServer), TT_X(DllUnregisterServer), TT_X(GetProxyDllInfo),
    TT_X(GetUrlCacheEntryBinaryBlob), TT_X(HttpCloseDependencyHandle), TT_X(HttpDuplicateDependencyHandle),
    TT_X(HttpGetServerCredentials), TT_X(HttpGetTunnelSocket), TT_X(HttpIndicatePageLoadComplete), TT_X(HttpIsHostHstsEnabled),
    TT_X(HttpOpenDependencyHandle), TT_X(HttpPushClose), TT_X(HttpPushEnable), TT_X(HttpPushWait),
    TT_X(HttpWebSocketClose), TT_X(HttpWebSocketCompleteUpgrade), TT_X(HttpWebSocketQueryCloseStatus),
    TT_X(HttpWebSocketReceive), TT_X(HttpWebSocketSend), TT_X(HttpWebSocketShutdown),
    TT_X(InternetConvertUrlFromWireToWideChar), TT_X(InternetFreeCookies), TT_X(InternetFreeProxyInfoList),
    TT_X(InternetGetCookieEx2), TT_X(InternetGetProxyForUrl), TT_X(InternetSetCookieEx2),
    TT_X(InternetSetSecureLegacyServersAppCompat), TT_X(ReadUrlCacheEntryStreamEx),
    TT_X(UrlCacheCheckEntriesExist), TT_X(UrlCacheCloseEntryHandle), TT_X(UrlCacheContainerSetEntryMaximumAge),
    TT_X(UrlCacheCreateContainer), TT_X(UrlCacheFindFirstEntry), TT_X(UrlCacheFindNextEntry), TT_X(UrlCacheFreeEntryInfo),
    TT_X(UrlCacheFreeGlobalSpace), TT_X(UrlCacheGetContentPaths), TT_X(UrlCacheGetEntryInfo), TT_X(UrlCacheGetGlobalCacheSize),
    TT_X(UrlCacheGetGlobalLimit), TT_X(UrlCacheReadEntryStream), TT_X(UrlCacheReloadSettings), TT_X(UrlCacheRetrieveEntryFile),
    TT_X(UrlCacheRetrieveEntryStream), TT_X(UrlCacheServer), TT_X(UrlCacheSetGlobalLimit), TT_X(UrlCacheUpdateEntryExtraData),
    TT_X(_GetFileExtensionFromUrl),
    { "#101", (void *)tt_DoConnectoidsExist }, { "#103", (void *)TT_TAKES(tt_wininet_ord_stub, 10) },
    { "#104", (void *)tt_HttpCheckDavCompliance }, { "#105", (void *)tt_HttpCheckDavComplianceW }, { "#108", (void *)tt_ImportCookieFileA },
    { "#109", (void *)tt_ExportCookieFileA }, { "#110", (void *)tt_ImportCookieFileW }, { "#111", (void *)tt_ExportCookieFileW },
    { "#112", (void *)tt_wininet_ord_stub }, { "#116", (void *)tt_IsDomainlegalCookieDomainA }, { "#117", (void *)tt_IsDomainLegalCookieDomainW },   /* ordinal-only on Win11 */
    { "#118", (void *)TT_TAKES(tt_wininet_ord_stub, 1) }, { "#120", (void *)TT_TAKES(tt_wininet_ord_stub, 4) }, { "#121", (void *)TT_TAKES(tt_wininet_ord_stub, 4) },
    { "#122", (void *)TT_TAKES(tt_wininet_ord_stub, 1) }, { "#123", (void *)TT_TAKES(tt_wininet_ord_stub, 1) },
    { "#346", (void *)TT_TAKES(tt_wininet_ord_stub, 3) },
    { "#401", (void *)TT_TAKES(tt_wininet_ord_stub, 6) }, { "#402", (void *)TT_TAKES(tt_wininet_ord_stub, 2) }, { "#403", (void *)TT_TAKES(tt_wininet_ord_stub, 3) },
    { "#410", (void *)TT_TAKES(tt_wininet_ord_stub, 1) }, { "#411", (void *)TT_TAKES(tt_wininet_ord_stub, 2) }, { "#413", (void *)tt_wininet_ord_stub },
    { "#420", (void *)TT_TAKES(tt_wininet_ord_stub, 1) }, { "#421", (void *)TT_TAKES(tt_wininet_ord_stub, 1) }, { "#422", (void *)TT_TAKES(tt_wininet_ord_stub, 3) },
    { "#423", (void *)TT_TAKES(tt_wininet_ord_stub, 1) })
