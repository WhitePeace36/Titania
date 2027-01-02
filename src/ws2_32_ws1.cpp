/* ws2_32_ws1.cpp: Winsock 1.1 leftovers, A variants, wsock32, catalogue administration (split from ws2_32.cpp) */
#include "ws2_32_internal.h"
#include "util/sysv_lock.h"
#define TT_BUILTIN_CACHED(dll, name) __extension__ ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#include "util/apc_hold.h"
#include "util/ascii.h"
#include "util/code_ptr.h"
#include "util/completing.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/io_threads.h"
#include "util/read_once.h"
#include "util/svc_main.h"
#include "util/nosuspend.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "nt_io.h"
#include <atomic>
#include <new>
#include "fingerprint.h"
#include "netlist.h"
#include <deque>

/* ------------------------------------------------------------------ Winsock 1.1 leftovers, A variants, wsock32 */

/* Blocking hooks exist for Winsock 1.1 callers only (WSAStartup agreed on 1.x); 2.x callers get
 * WSAEOPNOTSUPP. Titania's blocking calls wait in the kernel and never call the hook. */
static WINAPI BOOL tt_default_blocking_hook(void)
{
    struct MsgBuf { alignas(8) char b[64]; };   /* MSG */
    tt::GuestScratch<MsgBuf> m;
    if (!m) return FALSE;
    tt::UnwindUndo m_undo(m.heap ? m.get() : nullptr, tt_heap_free);
    auto peek = (BOOL (WINAPI *)(void *, HWND, UINT, UINT, UINT))TT_BUILTIN_CACHED("user32", "PeekMessageA");
    if (!peek(m.get(), nullptr, 0, 0, 1 /* PM_REMOVE */)) return FALSE;
    ((BOOL (WINAPI *)(const void *))TT_BUILTIN_CACHED("user32", "TranslateMessage"))(m.get());
    ((LRESULT (WINAPI *)(const void *))TT_BUILTIN_CACHED("user32", "DispatchMessageA"))(m.get());
    return TRUE;
}
static WINAPI FARPROC tt_WSASetBlockingHook(FARPROC f)
{
    if (not_started()) return nullptr;
    if (winsock2_caller()) { set_wsa(WSAEOPNOTSUPP); return nullptr; }
    if (!f || !tt_code_callable((const void *)f)) { set_wsa(WSAEFAULT); return nullptr; }
    FARPROC prev = blocking_hook ? blocking_hook : (FARPROC)tt_default_blocking_hook;
    blocking_hook = f;
    return prev;
}
static WINAPI int tt_WSAUnhookBlockingHook(void)
{
    if (not_started()) return SOCKET_ERROR;
    if (winsock2_caller()) { set_wsa(WSAEOPNOTSUPP); return SOCKET_ERROR; }
    blocking_hook = nullptr;
    return 0;
}
static WINAPI int tt_WSACancelBlockingCall(void)
{
    if (not_started()) return SOCKET_ERROR;
    if (winsock2_caller()) { set_wsa(WSAEOPNOTSUPP); return SOCKET_ERROR; }
    tt_undo_left();
    if (!in_blocking.get()) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }   /* no blocking call is running a hook */
    cancel_blocking.set(true);
    return 0;
}
static WINAPI BOOL tt_WSAIsBlocking(void)
{
    tt_undo_left();
    return in_blocking.get() ? TRUE : FALSE;
}
/* WSApSetPostRoutine: WOW's hook for the messages of WSAAsyncSelect and WSAAsyncGetXByY (Winsock's
 * WPUPostMessage). With a routine set they go to it instead of PostMessage, in order, from a Winsock
 * thread (the reactor and resolver threads run no Windows code); NULL goes back to PostMessage. */
typedef BOOL (WINAPI *ws_post_fn)(HWND, UINT, WPARAM, LPARAM);
namespace {
struct post_item { ws_post_fn fn; HWND h; UINT msg; WPARAM wp; LPARAM lp; };
ws_post_fn post_routine;   /* atomic */
pthread_mutex_t post_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t post_cv = PTHREAD_COND_INITIALIZER;
std::deque<post_item> post_queue;
bool post_thread_up;
}
static WINAPI DWORD post_thread_main(void *)
{
    for (;;) {
        post_item it;
        {
            tt::SysvScopedLock lk(post_lock);
            while (post_queue.empty() && !tt_process_is_terminating()) tt_cond_wait_look(&post_cv, &post_lock);
            if (post_queue.empty()) { post_thread_up = false; return 0; }
            it = post_queue.front();
            post_queue.pop_front();
        }
        if (tt_code_callable((const void *)it.fn)) { tt::AppCall app; it.fn(it.h, it.msg, it.wp, it.lp); }
    }
}
bool tt_ws2::post_msg(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    ws_post_fn fn = __atomic_load_n(&post_routine, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!fn, 1)) return tt_post_native(h, msg, wp, lp);
    tt::SysvScopedLock lk(post_lock);
    if (!tt::try_deque_push_ok(post_queue)) return false;
    post_queue.push_back({ fn, h, msg, wp, lp });
    pthread_cond_signal(&post_cv);
    return true;
}
static WINAPI int tt_WSApSetPostRoutine(void *routine)
{
    if (not_started()) return SOCKET_ERROR;
    if (routine && !tt_code_callable(routine)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (routine) {
        tt::ScopedLock lk(post_lock);
        if (!post_thread_up) {
            HANDLE t = ((HANDLE (WINAPI *)(void *, SIZE_T, void *, void *, DWORD, DWORD *))TT_BUILTIN_CACHED("kernel32", "CreateThread"))(nullptr, 64 << 10, (void *)post_thread_main, nullptr, 0, nullptr);
            if (!t) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
            ((BOOL (WINAPI *)(HANDLE))TT_BUILTIN_CACHED("kernel32", "CloseHandle"))(t);
            post_thread_up = true;
        }
    }
    __atomic_store_n(&post_routine, (ws_post_fn)routine, __ATOMIC_RELEASE);
    return 0;
}
static WINAPI int tt_WEP(void) { return 0; }

/* WSAHtonl & co. check the socket like Windows (its provider defines the byte order) */
WINAPI int tt_ws2::wsa_swap_check(SOCKET s, const void *out, size_t sz)
{
    sref r; if (!r.get(s)) return SOCKET_ERROR;
    if (!out || !user_writable((void *)out, sz)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    return 0;
}
static WINAPI int tt_WSAHtonl(SOCKET s, ULONG v, ULONG *o)
{
    if (wsa_swap_check(s, o, sizeof *o)) return SOCKET_ERROR;
    if (!tt_poke<false>(o, (ULONG)__builtin_bswap32(v))) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    return 0;
}
static WINAPI int tt_WSANtohl(SOCKET s, ULONG v, ULONG *o)
{
    if (wsa_swap_check(s, o, sizeof *o)) return SOCKET_ERROR;
    if (!tt_poke<false>(o, (ULONG)__builtin_bswap32(v))) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    return 0;
}

static WINAPI int tt_GetNameInfoW(const void *sa, int salen, WCHAR *host, DWORD hl, WCHAR *serv, DWORD sl, int flags)
{
    if (not_started()) return WSANOTINITIALISED;
    char h[NI_MAXHOST], sv[NI_MAXSERV];
    int r = tt_getnameinfo(sa, salen, host ? h : nullptr, host ? (DWORD)sizeof h : 0, serv ? sv : nullptr, serv ? (DWORD)sizeof sv : 0, flags);
    if (r) return r;
    int hneed = 0, sneed = 0;
    if (host) {   /* a short host buffer (incl. hl == 0): WSAEFAULT, untouched; a short service buffer: its first characters without a NUL (Win11 26100 sweep162 names) */
        hneed = tt_utf8_to_utf16(h, -1, nullptr, 0);
        if (hneed <= 0 || (DWORD)hneed > hl) { set_wsa(WSAEFAULT); return WSAEFAULT; }
    }
    if (serv && sl) {
        sneed = tt_utf8_to_utf16(sv, -1, nullptr, 0);
        if (sneed <= 0) { set_wsa(WSAEFAULT); return WSAEFAULT; }
    }
    if ((hneed && !user_writable(host, (size_t)hneed * sizeof(WCHAR))) ||
        (sneed && !user_writable(serv, std::min<size_t>((size_t)sneed, (size_t)sl) * sizeof(WCHAR)))) {
        set_wsa(WSAEFAULT); return WSAEFAULT;
    }
    if (hneed) {
        WCHAR hw[NI_MAXHOST];
        if (hneed > NI_MAXHOST || tt_utf8_to_utf16(h, -1, hw, hneed) <= 0 ||
            !tt_poke_copy(host, hw, (size_t)hneed * sizeof(WCHAR))) {
            set_wsa(WSAEFAULT); return WSAEFAULT;
        }
    }
    if (sneed) {
        WCHAR w[NI_MAXSERV];
        if (tt_utf8_to_utf16(sv, -1, w, NI_MAXSERV) <= 0 ||
            !tt_poke_copy(serv, w, std::min<size_t>(sneed, sl) * sizeof(WCHAR))) {
            set_wsa(WSAEFAULT); return WSAEFAULT;
        }
        if ((DWORD)sneed > sl) { set_wsa(ERROR_INSUFFICIENT_BUFFER); return ERROR_INSUFFICIENT_BUFFER; }
    }
    return 0;
}

/* WSAPROTOCOL_INFOA: the W layout with a char szProtocol[256] */
static const int WSAPROTOCOL_INFOA_SIZE = (int)offsetof(WSAPROTOCOL_INFOW_, szProtocol) + 256;
static void protocol_w_to_a(const WSAPROTOCOL_INFOW_ *w, char *a)
{
    memcpy(a, w, offsetof(WSAPROTOCOL_INFOW_, szProtocol));
    tt_utf16_to_utf8(w->szProtocol, -1, a + offsetof(WSAPROTOCOL_INFOW_, szProtocol), 256);
}
static WINAPI int tt_WSAEnumProtocolsA(int *protos, char *buf, DWORD *len)
{
    if (!len || !user_writable(len, sizeof *len)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (not_started()) return SOCKET_ERROR;
    WSAPROTOCOL_INFOW_ w[TT_WS2_PROTO_COUNT]; DWORD wl = sizeof w;
    int n = fill_protocols(protos, w, &wl);
    if (n < 0) return n;
    DWORD need = (DWORD)(n * WSAPROTOCOL_INFOA_SIZE);
    DWORD cap = 0;
    if (!tt_peek_copy(&cap, len, sizeof cap)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!buf || cap < need) { (void)tt_poke_copy(len, &need, sizeof need); set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
    if (need && !user_writable(buf, need)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    for (int i = 0; i < n; i++) {
        char tmp[WSAPROTOCOL_INFOA_SIZE] = {};
        protocol_w_to_a(&w[i], tmp);
        if (!tt_poke_copy(buf + i * WSAPROTOCOL_INFOA_SIZE, tmp, WSAPROTOCOL_INFOA_SIZE)) {
            set_wsa(WSAEFAULT); return SOCKET_ERROR;
        }
    }
    return n;
}
static WINAPI int tt_WSADuplicateSocketA(SOCKET h, DWORD pid, char *info)
{
    WSAPROTOCOL_INFOW_ w;
    if (!info || !user_writable(info, WSAPROTOCOL_INFOA_SIZE)) {
        sref r; if (!r.get(h)) return SOCKET_ERROR;
        if (!pid || (int)pid < 0) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        set_wsa(WSAEFAULT); return SOCKET_ERROR;
    }
    if (tt_WSADuplicateSocketW(h, pid, &w)) return SOCKET_ERROR;
    char tmp[WSAPROTOCOL_INFOA_SIZE] = {};
    protocol_w_to_a(&w, tmp);
    if (!tt_poke_copy(info, tmp, WSAPROTOCOL_INFOA_SIZE)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    return 0;
}

/* TCP and UDP carry no disconnect data: these forward to tt_shutdown() */
static WINAPI TT_NOSP int tt_WSASendDisconnect(SOCKET h, WSABUF *data)
{
    (void)data;
    static void *s_fn;
    auto fn = (int (WINAPI *)(SOCKET, int))tt_cached_builtin(&s_fn, "ws2_32", "shutdown");
    return fn ? fn(h, 1 /* SD_SEND */) : SOCKET_ERROR;
}
static WINAPI __attribute__((noinline, cold)) bool ws1_recv_disconn_buf_ok(WSABUF *data)
{
    if (!user_writable(data, sizeof *data)) { fault(); return false; }
    return true;
}
static WINAPI TT_NOSP int tt_WSARecvDisconnect(SOCKET h, WSABUF *data)
{
    if (data && !ws1_recv_disconn_buf_ok(data)) return SOCKET_ERROR;
    static void *s_fn;
    auto fn = (int (WINAPI *)(SOCKET, int))tt_cached_builtin(&s_fn, "ws2_32", "shutdown");
    if (!fn || fn(h, 0 /* SD_RECEIVE */)) return SOCKET_ERROR;
    if (data) data->len = 0;
    return 0;
}

/* WSAConnectByName: resolve, then try each address until one connects within the timeout */
static BOOL connect_by_name(SOCKET h, const char *node, const char *service, DWORD *llen, void *laddr, DWORD *rlen, void *raddr, const WS_TIMEVAL *tv)
{
    sref r; if (!r.get(h)) return FALSE;
    WS_TIMEVAL tv_snap = {};
    if (tv) {
        if (!user_readable(tv, sizeof *tv)) { set_wsa(WSAEFAULT); return FALSE; }
        memcpy(&tv_snap, tv, sizeof tv_snap);
        if (tv_snap.tv_sec < 0 || tv_snap.tv_usec < 0) { set_wsa(WSAEINVAL); return FALSE; }
    }
    if (r.s->type != SOCK_STREAM) { set_wsa(WSAEINVAL); return FALSE; }
    if (r.s->state == ST_CONNECTED) { set_wsa(WSAEISCONN); return FALSE; }
    DWORD min_al = r.s->family == AF_INET6 ? (DWORD)sizeof(sockaddr_in6) : (DWORD)sizeof(sockaddr_in);
    DWORD lcap = 0, rcap = 0;
    if (llen) { if (!user_writable(llen, sizeof *llen) || !tt_peek_copy(&lcap, llen, sizeof lcap)) { set_wsa(WSAEFAULT); return FALSE; } }
    if (rlen) { if (!user_writable(rlen, sizeof *rlen) || !tt_peek_copy(&rcap, rlen, sizeof rcap)) { set_wsa(WSAEFAULT); return FALSE; } }
    if ((laddr && llen && (lcap < min_al || !user_writable(laddr, min_al))) ||
        (raddr && rlen && (rcap < min_al || !user_writable(raddr, min_al)))) { set_wsa(WSAEFAULT); return FALSE; }
    addrinfo hints = {}, *res = nullptr;
    hints.ai_family = r.s->family; hints.ai_socktype = r.s->type;
    int g = host_getaddrinfo(node, service, &hints, &res);
    if (g) { set_wsa(eai_to_wsa(g)); return FALSE; }
    bool has_to = tv != nullptr;
    int64_t deadline = 0;
    if (has_to) {
        int64_t sec_ns = tv_snap.tv_sec > (INT64_MAX / 1000000000LL - 2) ? (INT64_MAX / 2) : (int64_t)tv_snap.tv_sec * 1000000000LL;
        int64_t usec_ns = tv_snap.tv_usec > (INT64_MAX / 1000LL - 2) ? (INT64_MAX / 2) : (int64_t)tv_snap.tv_usec * 1000LL;
        int64_t dur = (sec_ns > INT64_MAX - usec_ns) ? INT64_MAX : sec_ns + usec_ns;
        int64_t now = mono_ns();
        deadline = (dur > INT64_MAX - now) ? INT64_MAX : now + dur;
    }
    int err = WSAEHOSTUNREACH;
    bool ok = false;
    for (addrinfo *a = res; a && !ok; a = a->ai_next) {
        int rc;
        rc = host_connect(r.fd, a->ai_addr, a->ai_addrlen);
        if (rc && errno == EINPROGRESS) {
            int64_t rem = -1;
            if (has_to) {
                int64_t now = mono_ns();
                if (now >= deadline) { err = WSAETIMEDOUT; break; }
                rem = deadline - now;
            }
            if (!wait_fd_ns(r.s, r.fd, POLLOUT, rem)) {
                int we = errno;
                err = errno_to_wsa(we);
                if (we == ETIMEDOUT || we == EINTR || we == ECANCELED) break;
                continue;
            }
            int e = 0; socklen_t l = sizeof e;
            if (getsockopt(r.fd, SOL_SOCKET, SO_ERROR, &e, &l) < 0) { err = errno_to_wsa(errno); continue; }
            if (e) { err = errno_to_wsa(e); continue; }
            rc = 0;
        }
        if (rc) { err = errno_to_wsa(errno); continue; }
        ok = true;
        if (raddr && rlen) {
            sockaddr_storage ss = {}; memcpy(&ss, a->ai_addr, a->ai_addrlen);
            int n = (int)(rcap > (DWORD)sizeof(sockaddr_storage) ? (DWORD)sizeof(sockaddr_storage) : rcap);
            addr_out(&ss, a->ai_addrlen, raddr, &n);
            DWORD out_n = (DWORD)n; tt_poke_copy(rlen, &out_n, sizeof out_n);
        }
    }
    freeaddrinfo(res);
    if (!ok) { set_wsa(err); return FALSE; }
    set_connected(r.s);
    if (laddr && llen) {
        sockaddr_storage ss = {}; socklen_t sl = sizeof ss;
        if (!getsockname(r.fd, (sockaddr *)&ss, &sl)) {
            /* Windows reports only the local address: its port is 0 (Wine sock.c test_WSAConnectByName) */
            if (ss.ss_family == AF_INET) ((sockaddr_in *)&ss)->sin_port = 0;
            else if (ss.ss_family == AF_INET6) ((sockaddr_in6 *)&ss)->sin6_port = 0;
            int n = (int)(lcap > (DWORD)sizeof(sockaddr_storage) ? (DWORD)sizeof(sockaddr_storage) : lcap);
            addr_out(&ss, sl, laddr, &n);
            DWORD out_n = (DWORD)n; tt_poke_copy(llen, &out_n, sizeof out_n);
        }
    }
    return TRUE;
}
static WINAPI BOOL tt_WSAConnectByNameA(SOCKET h, const char *node, const char *service, DWORD *llen, void *laddr, DWORD *rlen, void *raddr, const WS_TIMEVAL *tv, void *reserved)
{
    if (not_started()) return FALSE;
    if (!node || !service || reserved) { set_wsa(WSAEINVAL); return FALSE; }
    std::string ns, ss;
    if (!tt_peek_guest_astr(node, ns) || !tt_peek_guest_astr(service, ss)) { set_wsa(WSAEFAULT); return FALSE; }
    return connect_by_name(h, ns.c_str(), ss.c_str(), llen, laddr, rlen, raddr, tv);
}
static WINAPI BOOL tt_WSAConnectByNameW(SOCKET h, const WCHAR *node, const WCHAR *service, DWORD *llen, void *laddr, DWORD *rlen, void *raddr, const WS_TIMEVAL *tv, void *reserved)
{
    if (not_started()) return FALSE;
    if (!node || !service || reserved) { set_wsa(WSAEINVAL); return FALSE; }
    std::u16string nw, sw;
    if (!tt_peek_guest_wstr(node, nw) || !tt_peek_guest_wstr(service, sw)) { set_wsa(WSAEFAULT); return FALSE; }
    tt::U8 n(reinterpret_cast<const WCHAR *>(nw.c_str())), s(reinterpret_cast<const WCHAR *>(sw.c_str()));
    if (!n.c_str() || !s.c_str()) { set_wsa(WSAENOBUFS); return FALSE; }
    return connect_by_name(h, n.c_str(), s.c_str(), llen, laddr, rlen, raddr, tv);
}

/* ---- wsock32 (Winsock 1.1): its own option numbers, BSD extras and the NT4 name-service API */

/* Winsock 1.1's IPPROTO_IP option numbers differ from Winsock 2's */
static int ws1_ip_option(int level, int opt)
{
    if (level != 0) return opt;
    static const int map[] = { -1, -1, 9, 10, 11, 12, 13, 4, 3, 14 };   /* 2 MULTICAST_IF ... 7 TTL, 8 TOS, 9 DONTFRAGMENT */
    return opt >= 2 && opt <= 9 ? map[opt] : opt;
}
static WINAPI int tt_ws1_setsockopt(SOCKET h, int level, int opt, const char *val, int len) { return tt_setsockopt(h, level, ws1_ip_option(level, opt), val, len); }
static WINAPI int tt_ws1_getsockopt(SOCKET h, int level, int opt, char *val, int *len) { return tt_getsockopt(h, level, ws1_ip_option(level, opt), val, len); }
static WINAPI ULONG tt_inet_network(const char *s)
{
    std::string tmp;
    if (!s || !tt_peek_guest_astr(s, tmp) || tmp.empty()) return 0xFFFFFFFFu;
    ULONG a = tt_inet_addr(tmp.c_str());
    return a == 0xFFFFFFFFu ? a : __builtin_bswap32(a);
}
static WINAPI void *tt_getnetbyname(const char *name)
{
    std::string tmp;
    if (!name || !tt_peek_guest_astr(name, tmp)) { set_wsa(WSAEFAULT); return nullptr; }
    set_wsa(WSANO_DATA);
    return nullptr;   /* Windows has no networks database */
}
static WINAPI void tt_s_perror(const char *msg, int iError)   /* Windows wsock32!s_perror@8 takes (LPCSTR, int) */
{
    int err = iError ? iError : wsa_error;
    std::string tmp;
    if (msg && tt_peek_guest_astr(msg, tmp)) {
        fprintf(stderr, "%s: Winsock error %d\n", tmp.c_str(), err);
    } else {
        fprintf(stderr, ": Winsock error %d\n", err);
    }
}
static WINAPI TT_NOSP SOCKET tt_rresvport(int *port)
{
    if (!port || !user_writable(port, sizeof *port)) { set_wsa(WSAEFAULT); return INVALID_SOCKET; }
    SOCKET s = tt_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return s;
    for (int p = *port > 0 && *port < 1024 ? *port : 1023; p >= 512; p--) {   /* a reserved port, from *port downwards */
        sockaddr_in a = {}; a.sin_family = AF_INET; a.sin_port = htons((uint16_t)p);
        if (!tt_bind(s, &a, sizeof a)) { *port = p; return s; }
        if (wsa_error != WSAEADDRINUSE) break;
    }
    int e = wsa_error;
    tt_closesocket(s);
    set_wsa(e == WSAEADDRINUSE ? WSAEADDRINUSE : WSAEACCES);
    return INVALID_SOCKET;
}
/* the r-commands need a reserved source port and rshd/rexecd on the peer: validate inputs, then report unsupported */
static WINAPI SOCKET tt_rcmd(char **host, USHORT port, const char *lu, const char *ru, const char *cmd, int *fd2)
{
    (void)port;
    std::string s1, s2, s3;
    if (!host || !user_readable(host, sizeof(*host)) ||
        !lu || !tt_peek_guest_astr(lu, s1) ||
        !ru || !tt_peek_guest_astr(ru, s2) ||
        !cmd || !tt_peek_guest_astr(cmd, s3)) {
        set_wsa(WSAEFAULT);
        return INVALID_SOCKET;
    }
    if (fd2 && !user_writable(fd2, sizeof(*fd2))) { set_wsa(WSAEFAULT); return INVALID_SOCKET; }
    if (fd2) *fd2 = -1;
    set_wsa(WSAEOPNOTSUPP);
    return INVALID_SOCKET;
}
static WINAPI SOCKET tt_rexec(char **host, int port, const char *user, const char *pw, const char *cmd, int *fd2)
{
    (void)port;
    std::string s1, s2, s3;
    if (!host || !user_readable(host, sizeof(*host)) ||
        (user && !tt_peek_guest_astr(user, s1)) ||
        (pw && !tt_peek_guest_astr(pw, s2)) ||
        !cmd || !tt_peek_guest_astr(cmd, s3)) {
        set_wsa(WSAEFAULT);
        return INVALID_SOCKET;
    }
    if (fd2 && !user_writable(fd2, sizeof(*fd2))) { set_wsa(WSAEFAULT); return INVALID_SOCKET; }
    if (fd2) *fd2 = -1;
    set_wsa(WSAEOPNOTSUPP);
    return INVALID_SOCKET;
}
static WINAPI int tt_sethostname(const char *name, int len)
{
    if (!name || len < 0 || (len > 0 && !user_readable(name, (size_t)len))) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    set_wsa(WSAEOPNOTSUPP);
    return SOCKET_ERROR;
}
static WINAPI int tt_dn_expand(const unsigned char *msg, const unsigned char *eom, const unsigned char *src, char *dst, int len)
{
    if (!msg || !eom || !src || !dst || eom < msg || src < msg || src >= eom || len <= 0 ||
        !user_readable(msg, (size_t)(eom - msg)) || !user_writable(dst, (size_t)len)) {
        set_wsa(WSAEFAULT);
        return -1;
    }
    return dn_expand(msg, eom, src, dst, len);
}

/* NT4 RNR API: service types are SVCID_TCP(port)/SVCID_UDP(port) GUIDs from the services database */
#define ERROR_INSUFFICIENT_BUFFER_ 122
#define ERROR_INVALID_PARAMETER_ 87
#define ERROR_SERVICE_DOES_NOT_EXIST_ 1060
#define ERROR_SERVICE_NOT_FOUND_ 1243
#define ERROR_NOT_SUPPORTED_ 50
static const uint8_t svcid_tail[8] = { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 };
static int svcid_kind(const WS_GUID *g)   /* 9 TCP, 10 UDP, 0x2a8 host names, else 0 */
{
    if (!g || g->Data2 || memcmp(g->Data4, svcid_tail, 8)) return 0;
    if ((g->Data1 >> 16) == 9 || (g->Data1 >> 16) == 10) return (int)(g->Data1 >> 16);
    if (g->Data1 == 0x0002a800 || g->Data1 == 0x0002a803) return 0x2a8;
    return 0;
}
static int type_by_name(const char *name, WS_GUID *g)
{
    std::string sname;
    if (!name || !g || !tt_peek_guest_astr(name, sname) || sname.empty() || !user_writable(g, sizeof *g)) {
        set_wsa(ERROR_SERVICE_DOES_NOT_EXIST_);
        return SOCKET_ERROR;
    }
    char tmp[1024];
    for (int kind : { 9, 10 }) {
        const char *proto = (kind == 9) ? "tcp" : "udp";
        struct servent se, *res = nullptr;
        int r = getservbyname_r(sname.c_str(), proto, &se, tmp, sizeof tmp, &res);
        if (r == 0 && res) {
            memset(g, 0, sizeof *g);
            g->Data1 = ((uint32_t)kind << 16) | ntohs((uint16_t)res->s_port);
            memcpy(g->Data4, svcid_tail, 8);
            return 0;
        }
        if (r == ERANGE) {
            for (size_t cap = 4096; r == ERANGE;) {
                char *hbuf = (char *)malloc(cap);
                if (!hbuf) { set_wsa(8 /* WSA_NOT_ENOUGH_MEMORY */); return SOCKET_ERROR; }
                res = nullptr;
                r = getservbyname_r(sname.c_str(), proto, &se, hbuf, cap, &res);
                if (r == 0 && res) {
                    memset(g, 0, sizeof *g);
                    g->Data1 = ((uint32_t)kind << 16) | ntohs((uint16_t)res->s_port);
                    memcpy(g->Data4, svcid_tail, 8);
                    free(hbuf);
                    return 0;
                }
                free(hbuf);
                if (r != ERANGE || !tt::checked_mul(cap, (size_t)2, &cap)) break;
            }
        }
    }
    set_wsa(ERROR_SERVICE_DOES_NOT_EXIST_);
    return SOCKET_ERROR;
}
static WINAPI int tt_GetTypeByNameA(const char *name, WS_GUID *g) { return type_by_name(name, g); }
static WINAPI int tt_GetTypeByNameW(const WCHAR *name, WS_GUID *g)
{
    std::u16string wname;
    bool oom = false;
    if (!name || !tt_peek_guest_wstr(name, wname, false, &oom)) {
        if (oom) { set_wsa(8 /* WSA_NOT_ENOUGH_MEMORY */); return SOCKET_ERROR; }
        return type_by_name(nullptr, g);
    }
    tt::U8 n(reinterpret_cast<const WCHAR *>(wname.c_str()));
    if (!n.c_str()) { set_wsa(8 /* WSA_NOT_ENOUGH_MEMORY */); return SOCKET_ERROR; }
    return type_by_name(n.c_str(), g);
}
static int name_by_type(const WS_GUID *g, std::string &out)
{
    if (!g || !user_readable(g, sizeof *g)) { set_wsa(ERROR_INVALID_PARAMETER_); return SOCKET_ERROR; }
    int k = svcid_kind(g);
    if (k != 9 && k != 10) { set_wsa(ERROR_SERVICE_DOES_NOT_EXIST_); return SOCKET_ERROR; }
    int port = htons((uint16_t)(g->Data1 & 0xFFFF));
    const char *proto = (k == 9) ? "tcp" : "udp";
    struct servent se, *res = nullptr;
    char tmp[1024];
    int r = getservbyport_r(port, proto, &se, tmp, sizeof tmp, &res);
    if (r == 0 && res) { out = res->s_name; return 0; }
    if (r == ERANGE) {
        for (size_t cap = 4096; r == ERANGE;) {
            char *hbuf = (char *)malloc(cap);
            if (!hbuf) { set_wsa(8 /* WSA_NOT_ENOUGH_MEMORY */); return SOCKET_ERROR; }
            res = nullptr;
            r = getservbyport_r(port, proto, &se, hbuf, cap, &res);
            if (r == 0 && res) {
                size_t n = strlen(res->s_name);
                if (!tt::try_alloc_probe(n + 1)) { free(hbuf); set_wsa(8 /* WSA_NOT_ENOUGH_MEMORY */); return SOCKET_ERROR; }
                out.assign(res->s_name, n);
                free(hbuf);
                return 0;
            }
            free(hbuf);
            if (r != ERANGE || !tt::checked_mul(cap, (size_t)2, &cap)) break;
        }
    }
    set_wsa(ERROR_SERVICE_DOES_NOT_EXIST_);
    return SOCKET_ERROR;
}
static WINAPI int tt_GetNameByTypeA(const WS_GUID *g, char *name, DWORD len)
{
    std::string s;
    if (!name || (len && !user_writable(name, len))) { set_wsa(ERROR_INVALID_PARAMETER_); return SOCKET_ERROR; }
    if (name_by_type(g, s)) return SOCKET_ERROR;
    if (s.size() + 1 > len) { set_wsa(ERROR_INSUFFICIENT_BUFFER_); return SOCKET_ERROR; }
    memcpy(name, s.c_str(), s.size() + 1);
    return 0;
}
static WINAPI int tt_GetNameByTypeW(const WS_GUID *g, WCHAR *name, DWORD len)   /* len in bytes, as for the A form */
{
    std::string s;
    if (!name || (len && !user_writable(name, len))) { set_wsa(ERROR_INVALID_PARAMETER_); return SOCKET_ERROR; }
    if (name_by_type(g, s)) return SOCKET_ERROR;
    if ((s.size() + 1) * 2 > len) { set_wsa(ERROR_INSUFFICIENT_BUFFER_); return SOCKET_ERROR; }
    tt_utf8_to_utf16(s.c_str(), -1, name, (int)(len / 2));
    return 0;
}
/* GetAddressByName: CSADDR_INFO entries (local: the family's any-address, remote: the resolved one)
 * followed by their sockaddrs, IPv4 and IPv6 (bug: IPv4 only); RES_SERVICE gives the local
 * addresses to bind instead */
typedef struct { void *lpSockaddr; INT iSockaddrLength; } WS_SOCKET_ADDRESS_;
typedef struct { WS_SOCKET_ADDRESS_ LocalAddr, RemoteAddr; INT iSocketType, iProtocol; } WS_CSADDR_INFO;
static int address_by_name(DWORD ns, const WS_GUID *type, const char *name, const int *protos, DWORD res_flags, void *async,
                           void *buf, DWORD *len, WCHAR *walias, char *alias, DWORD *alen)
{
    WS_GUID type_snap = {};
    if (!type || !len || async || !user_readable(type, sizeof *type) || !user_writable(len, sizeof *len) ||
        !tt_peek_copy(&type_snap, type, sizeof type_snap)) {
        set_wsa(ERROR_INVALID_PARAMETER_);
        return SOCKET_ERROR;
    }
    if (alen && !user_writable(alen, sizeof *alen)) { set_wsa(ERROR_INVALID_PARAMETER_); return SOCKET_ERROR; }
    if (ns != 0 && ns != 10 && ns != 11 && ns != 12) { set_wsa(ERROR_SERVICE_NOT_FOUND_); return SOCKET_ERROR; }   /* NS_DEFAULT, TCPIP_LOCAL/HOSTS, DNS */
    int kind = svcid_kind(&type_snap);
    if (!kind) { set_wsa(ERROR_SERVICE_NOT_FOUND_); return SOCKET_ERROR; }
    uint16_t port = kind == 0x2a8 ? 0 : (uint16_t)(type_snap.Data1 & 0xFFFF);
    std::vector<std::pair<int, int>> kinds;   /* socket type, protocol */
    bool tcp = kind != 10, udp = kind == 10;
    if (protos) {
        tcp = udp = false;
        for (size_t i = 0; ; i++) {
            int p = 0;
            if (!user_readable(protos + i, sizeof(int)) || !tt_peek_copy(&p, protos + i, sizeof p)) {
                set_wsa(WSAEFAULT);
                return SOCKET_ERROR;
            }
            if (!p) break;
            if (p == IPPROTO_TCP) tcp = true;
            if (p == IPPROTO_UDP) udp = true;
        }
    }
    if (tcp) kinds.push_back({ SOCK_STREAM, IPPROTO_TCP });
    if (udp) kinds.push_back({ SOCK_DGRAM, IPPROTO_UDP });
    std::vector<sockaddr_storage> addrs;   /* the remote addresses, port set */
    auto add = [&](const sockaddr *sa) {
        sockaddr_storage ss = {}; memcpy(&ss, sa, sa->sa_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in));
        if (ss.ss_family == AF_INET6) ((sockaddr_in6 *)&ss)->sin6_port = htons(port); else ((sockaddr_in *)&ss)->sin_port = htons(port);
        for (auto &x : addrs) if (!memcmp(&x, &ss, sizeof ss)) return;
        addrs.push_back(ss);
    };
    if (res_flags & 4 /* RES_SERVICE */) {
        sockaddr_in a4 = {}; a4.sin_family = AF_INET; add((sockaddr *)&a4);
        sockaddr_in6 a6 = {}; a6.sin6_family = AF_INET6; add((sockaddr *)&a6);
    } else {
        addrinfo h = {}, *res = nullptr;
        h.ai_family = AF_UNSPEC; h.ai_socktype = SOCK_STREAM;
        if (!host_getaddrinfo(name && *name ? name : "localhost", nullptr, &h, &res)) {
            for (int pass = 0; pass < 2; pass++)   /* IPv4 first, then IPv6 */
                for (addrinfo *a = res; a; a = a->ai_next) if ((a->ai_family == AF_INET) == !pass && (a->ai_family == AF_INET || a->ai_family == AF_INET6)) add(a->ai_addr);
            freeaddrinfo(res);
        }
    }
    auto salen = [](const sockaddr_storage &a) -> size_t { return a.ss_family == AF_INET6 ? 28 : 16; };
    size_t n = addrs.size() * kinds.size();
    DWORD need = 0;
    for (auto &a : addrs) need += (DWORD)(kinds.size() * (sizeof(WS_CSADDR_INFO) + 2 * salen(a)));
    if (alen) {   /* no aliases: an empty multi-string */
        DWORD w = walias ? 4 : 2;
        DWORD acap = 0;
        if (!tt_peek_copy(&acap, alen, sizeof acap)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        void *abuf = walias ? (void *)walias : (void *)alias;
        if (abuf && acap >= w) {
            if (!user_writable(abuf, w) || !tt_poke_zero(abuf, w)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        }
        if (!tt_poke_copy(alen, &w, sizeof w)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    }
    DWORD cap = 0;
    if (!tt_peek_copy(&cap, len, sizeof cap)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!buf || cap < need) { (void)tt_poke_copy(len, &need, sizeof need); set_wsa(ERROR_INSUFFICIENT_BUFFER_); return SOCKET_ERROR; }
    if (need && !user_writable(buf, need)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    WS_CSADDR_INFO *ci = (WS_CSADDR_INFO *)buf;
    char *sa = (char *)(ci + n);
    size_t i = 0;
    for (auto &a : addrs)
        for (auto &k : kinds) {
            int l = (int)salen(a);
            char *loc = sa, *rem = sa + l; sa += 2 * l;
            sockaddr_storage any = {}; any.ss_family = a.ss_family;
            if (res_flags & 4) { if (a.ss_family == AF_INET6) ((sockaddr_in6 *)&any)->sin6_port = htons(port); else ((sockaddr_in *)&any)->sin_port = htons(port); }
            char loc_buf[28] = {}, rem_buf[28] = {};
            int ll = l, rl = l;
            addr_out(&any, (socklen_t)l, loc_buf, &ll); addr_out(&a, (socklen_t)l, rem_buf, &rl);
            WS_CSADDR_INFO item = { { loc, l }, { rem, l }, k.first, k.second };
            if (!tt_poke_copy(loc, loc_buf, (size_t)l) || !tt_poke_copy(rem, rem_buf, (size_t)l) ||
                !tt_poke_copy(ci + i, &item, sizeof item)) {
                set_wsa(WSAEFAULT); return SOCKET_ERROR;
            }
            i++;
        }
    if (!tt_poke_copy(len, &need, sizeof need)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    return (int)n;
}
static WINAPI int tt_GetAddressByNameA(DWORD ns, WS_GUID *type, char *name, int *protos, DWORD res, void *async, void *buf, DWORD *len, char *alias, DWORD *alen)
{
    if (async) { set_wsa(ERROR_NOT_SUPPORTED_); return SOCKET_ERROR; }
    std::string sname;
    if (name && !tt_peek_guest_astr(name, sname)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    return address_by_name(ns, type, name ? sname.c_str() : nullptr, protos, res, async, buf, len, nullptr, alias, alen);
}
static WINAPI int tt_GetAddressByNameW(DWORD ns, WS_GUID *type, WCHAR *name, int *protos, DWORD res, void *async, void *buf, DWORD *len, WCHAR *alias, DWORD *alen)
{
    if (async) { set_wsa(ERROR_NOT_SUPPORTED_); return SOCKET_ERROR; }
    std::string sname;
    if (name) {
        std::u16string wname;
        if (!tt_peek_guest_wstr(name, wname)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        tt::U8 n(reinterpret_cast<const WCHAR *>(wname.c_str()));
        if (!n.c_str()) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
        sname = n.c_str();
    }
    return address_by_name(ns, type, name ? sname.c_str() : nullptr, protos, res, async, buf, len, alias ? alias : nullptr, nullptr, alen);
}
/* NT4 RNR service store for SetServiceA/W and GetServiceA/W (nspapi.h layouts) */
struct WS_BLOB_ { ULONG cbSize; uint8_t *pBlobData; };
struct WS_SERVICE_ADDRESS_ { DWORD dwAddressType, dwAddressFlags, dwAddressLength, dwPrincipalLength; uint8_t *lpAddress, *lpPrincipal; };
struct WS_SERVICE_ADDRESSES_ { DWORD dwAddressCount; WS_SERVICE_ADDRESS_ Addresses[1]; };
struct WS_SERVICE_INFO_ {
    WS_GUID *lpServiceType;
    void *lpServiceName;
    void *lpComment;
    void *lpLocale;
    DWORD dwDisplayHint, dwVersion, dwTime;
    void *lpMachineName;
    WS_SERVICE_ADDRESSES_ *lpServiceAddress;
    WS_BLOB_ ServiceSpecificInfo;
};
struct WS_NS_SERVICE_INFO_ { DWORD dwNameSpace; WS_SERVICE_INFO_ ServiceInfo; };
static_assert(offsetof(WS_SERVICE_ADDRESSES_, Addresses) == (sizeof(void *) == 8 ? 8 : 4), "SERVICE_ADDRESSES alignment");
static_assert(sizeof(WS_SERVICE_INFO_) == (sizeof(void *) == 8 ? 80 : 44), "SERVICE_INFO layout");

struct RnrSvcAddr {
    DWORD type = 0, flags = 0;
    std::vector<uint8_t> addr;
    std::vector<uint8_t> principal;
};
struct RnrSvcEntry {
    DWORD ns = 0;
    WS_GUID type = {};
    std::string name, comment, locale, machine; /* always UTF-8 */
    DWORD display_hint = 0, version = 0, time = 0;
    std::vector<RnrSvcAddr> addrs;
    std::vector<uint8_t> blob;
};
static pthread_mutex_t g_rnr_svc_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<RnrSvcEntry> g_rnr_svcs;

static bool read_rnr_str(const void *ptr, bool wide, std::string &out)
{
    out.clear();
    if (!ptr) return true;
    if (wide) {
        std::u16string w;
        if (!tt_peek_guest_wstr((const WCHAR *)ptr, w)) return false;
        if (!w.empty()) {
            tt::U8 u((const WCHAR *)w.c_str());
            if (!u.c_str()) return false;
            out = u.c_str();
        }
    } else {
        std::string acp;
        if (!tt_peek_guest_astr((const char *)ptr, acp)) return false;
        if (!acp.empty()) {
            WCHAR *w = tt_acp2w(acp.c_str(), -1);
            if (!w) return false;
            tt::U8 u(w);
            free(w);
            if (!u.c_str()) return false;
            out = u.c_str();
        }
    }
    return true;
}

static int set_service_impl(DWORD ns, DWORD op, DWORD flags, const void *info_p, void *async, DWORD *status, bool wide)
{
    (void)flags;
    if (status) {
        DWORD zero = 0;
        if (!user_writable(status, sizeof *status) || !tt_poke(status, zero)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    }
    WS_SERVICE_INFO_ si{};
    if (async || !info_p || !user_readable(info_p, sizeof(si)) || !tt_peek_copy(&si, info_p, sizeof(si))) {
        set_wsa(ERROR_INVALID_PARAMETER_);
        return SOCKET_ERROR;
    }
    if (op < 1 || op > 5) { set_wsa(ERROR_INVALID_PARAMETER_); return SOCKET_ERROR; }
    RnrSvcEntry rec;
    rec.ns = ns ? ns : 12 /* NS_DNS */;
    if (!si.lpServiceType || !user_readable(si.lpServiceType, sizeof(WS_GUID)) ||
        !tt_peek_copy(&rec.type, si.lpServiceType, sizeof(WS_GUID))) {
        set_wsa(ERROR_INVALID_PARAMETER_);
        return SOCKET_ERROR;
    }
    if (!read_rnr_str(si.lpServiceName, wide, rec.name) ||
        !read_rnr_str(si.lpComment, wide, rec.comment) ||
        !read_rnr_str(si.lpLocale, wide, rec.locale) ||
        !read_rnr_str(si.lpMachineName, wide, rec.machine)) {
        set_wsa(WSAEFAULT);
        return SOCKET_ERROR;
    }
    if ((op == 1 || op == 2) && rec.name.empty()) { set_wsa(ERROR_INVALID_PARAMETER_); return SOCKET_ERROR; }
    rec.display_hint = si.dwDisplayHint;
    rec.version = si.dwVersion;
    rec.time = si.dwTime;
    if (si.lpServiceAddress) {
        DWORD cnt = 0;
        if (!user_readable(si.lpServiceAddress, sizeof(DWORD)) || !tt_peek_copy(&cnt, si.lpServiceAddress, sizeof(cnt))) {
            set_wsa(WSAEFAULT);
            return SOCKET_ERROR;
        }
        if (cnt > 0) {
            size_t arr_bytes = 0, need = 0;
            if (!tt::checked_mul<size_t>(cnt, sizeof(WS_SERVICE_ADDRESS_), &arr_bytes) ||
                !tt::checked_add<size_t>(offsetof(WS_SERVICE_ADDRESSES_, Addresses), arr_bytes, &need) ||
                !user_readable(si.lpServiceAddress, need)) {
                set_wsa(WSAEFAULT);
                return SOCKET_ERROR;
            }
            std::vector<WS_SERVICE_ADDRESS_> sa_arr;
            if (!tt::try_vec_grow(sa_arr, cnt) || !tt::try_vec_grow(rec.addrs, cnt)) {
                set_wsa(WSAENOBUFS);
                return SOCKET_ERROR;
            }
            sa_arr.resize(cnt);
            if (!tt_peek_copy(sa_arr.data(), (const uint8_t *)si.lpServiceAddress + offsetof(WS_SERVICE_ADDRESSES_, Addresses), arr_bytes)) {
                set_wsa(WSAEFAULT);
                return SOCKET_ERROR;
            }
            for (const auto &sa : sa_arr) {
                RnrSvcAddr a;
                a.type = sa.dwAddressType;
                a.flags = sa.dwAddressFlags;
                if (sa.dwAddressLength) {
                    if (!sa.lpAddress || !user_readable(sa.lpAddress, sa.dwAddressLength)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
                    if (!tt::try_vec_grow(a.addr, sa.dwAddressLength)) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
                    a.addr.resize(sa.dwAddressLength);
                    if (!tt_peek_copy(a.addr.data(), sa.lpAddress, sa.dwAddressLength)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
                }
                if (sa.dwPrincipalLength) {
                    if (!sa.lpPrincipal || !user_readable(sa.lpPrincipal, sa.dwPrincipalLength)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
                    if (!tt::try_vec_grow(a.principal, sa.dwPrincipalLength)) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
                    a.principal.resize(sa.dwPrincipalLength);
                    if (!tt_peek_copy(a.principal.data(), sa.lpPrincipal, sa.dwPrincipalLength)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
                }
                rec.addrs.push_back(std::move(a));
            }
        }
    }
    if (si.ServiceSpecificInfo.cbSize) {
        if (!si.ServiceSpecificInfo.pBlobData || !user_readable(si.ServiceSpecificInfo.pBlobData, si.ServiceSpecificInfo.cbSize)) {
            set_wsa(WSAEFAULT);
            return SOCKET_ERROR;
        }
        if (!tt::try_vec_grow(rec.blob, si.ServiceSpecificInfo.cbSize)) {
            set_wsa(WSAENOBUFS);
            return SOCKET_ERROR;
        }
        rec.blob.resize(si.ServiceSpecificInfo.cbSize);
        if (!tt_peek_copy(rec.blob.data(), si.ServiceSpecificInfo.pBlobData, si.ServiceSpecificInfo.cbSize)) {
            set_wsa(WSAEFAULT);
            return SOCKET_ERROR;
        }
    }

    tt::SysvScopedLock lk(g_rnr_svc_lock);
    auto match_exact = [&](const RnrSvcEntry &e) {
        return e.ns == rec.ns && !memcmp(&e.type, &rec.type, sizeof(WS_GUID)) && !strcasecmp(e.name.c_str(), rec.name.c_str());
    };
    auto match_ns = [&](const RnrSvcEntry &e) {
        return (ns == 0 || e.ns == ns) && !memcmp(&e.type, &rec.type, sizeof(WS_GUID)) && !strcasecmp(e.name.c_str(), rec.name.c_str());
    };
    if (op == 1 /* SERVICE_REGISTER */) {
        for (auto &e : g_rnr_svcs) {
            if (match_exact(e)) { e = std::move(rec); return 0; }
        }
        if (!tt::try_vec_grow(g_rnr_svcs, g_rnr_svcs.size() + 1u)) {
            set_wsa(WSAENOBUFS);
            return SOCKET_ERROR;
        }
        g_rnr_svcs.push_back(std::move(rec));
        return 0;
    }
    if (op == 2 /* SERVICE_DEREGISTER */) {
        size_t before = g_rnr_svcs.size();
        g_rnr_svcs.erase(std::remove_if(g_rnr_svcs.begin(), g_rnr_svcs.end(), match_ns), g_rnr_svcs.end());
        if (g_rnr_svcs.size() == before) { set_wsa(ERROR_SERVICE_NOT_FOUND_); return SOCKET_ERROR; }
        return 0;
    }
    if (op == 3 /* SERVICE_FLUSH */) {
        g_rnr_svcs.erase(std::remove_if(g_rnr_svcs.begin(), g_rnr_svcs.end(), [&](const RnrSvcEntry &e) { return ns == 0 || e.ns == ns; }), g_rnr_svcs.end());
        return 0;
    }
    /* SERVICE_ADD_TYPE (4) / SERVICE_DELETE_TYPE (5) */
    return 0;
}

static int get_service_impl(DWORD ns, const WS_GUID *g, const void *name_p, DWORD props, void *buf, DWORD *len, void *async, bool wide)
{
    (void)props;
    if (async || !g || !len || !user_readable(g, sizeof *g) || !user_writable(len, sizeof *len)) {
        set_wsa(ERROR_INVALID_PARAMETER_);
        return SOCKET_ERROR;
    }
    std::string qname;
    if (!name_p || !read_rnr_str(name_p, wide, qname) || qname.empty()) {
        set_wsa(ERROR_INVALID_PARAMETER_);
        return SOCKET_ERROR;
    }
    std::vector<RnrSvcEntry> found;
    bool oom = false;
    {
        tt::SysvScopedLock lk(g_rnr_svc_lock);
        for (const auto &e : g_rnr_svcs) {
            if ((ns == 0 || e.ns == ns) && !memcmp(&e.type, g, sizeof(WS_GUID)) && !strcasecmp(e.name.c_str(), qname.c_str())) {
                RnrSvcEntry cp;
                cp.ns = e.ns;
                cp.type = e.type;
                cp.display_hint = e.display_hint;
                cp.version = e.version;
                cp.time = e.time;
                if ((e.name.size() && !tt::try_str_reserve(cp.name, e.name.size())) ||
                    (e.comment.size() && !tt::try_str_reserve(cp.comment, e.comment.size())) ||
                    (e.locale.size() && !tt::try_str_reserve(cp.locale, e.locale.size())) ||
                    (e.machine.size() && !tt::try_str_reserve(cp.machine, e.machine.size())) ||
                    (e.addrs.size() && !tt::try_vec_grow(cp.addrs, e.addrs.size())) ||
                    (e.blob.size() && !tt::try_vec_grow(cp.blob, e.blob.size())) ||
                    !tt::try_vec_grow(found, found.size() + 1u)) {
                    oom = true;
                    break;
                }
                for (const auto &ea : e.addrs) {
                    RnrSvcAddr ca;
                    ca.type = ea.type;
                    ca.flags = ea.flags;
                    if ((ea.addr.size() && !tt::try_vec_grow(ca.addr, ea.addr.size())) ||
                        (ea.principal.size() && !tt::try_vec_grow(ca.principal, ea.principal.size()))) {
                        oom = true;
                        break;
                    }
                    ca.addr = ea.addr;
                    ca.principal = ea.principal;
                    cp.addrs.push_back(std::move(ca));
                }
                if (oom) break;
                cp.name = e.name;
                cp.comment = e.comment;
                cp.locale = e.locale;
                cp.machine = e.machine;
                cp.blob = e.blob;
                found.push_back(std::move(cp));
            }
        }
    }
    if (oom) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
    if (found.empty()) { set_wsa(ERROR_SERVICE_NOT_FOUND_); return SOCKET_ERROR; }
    auto add_aligned8 = [](size_t &acc, size_t add) -> bool {
        size_t s = 0, a = 0;
        if (!tt::checked_add<size_t>(acc, add, &s)) return false;
        if (!tt::checked_add<size_t>(s, 7u, &a)) return false;
        acc = a & ~size_t(7u);
        return acc <= UINT32_MAX;
    };
    struct AnsiEntry { std::string name, comment, locale, machine; };
    std::vector<AnsiEntry> ansi_found;
    if (!wide) {
        if (!tt::try_vec_grow(ansi_found, found.size())) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
        auto to_ansi = [](const std::string &s, std::string &dst) -> bool {
            if (s.empty()) return true;
            tt::UA a(s.c_str());
            if (!a.c_str()) return false;
            dst = a.c_str();
            return true;
        };
        for (const auto &e : found) {
            AnsiEntry ae;
            if (!to_ansi(e.name, ae.name) || !to_ansi(e.comment, ae.comment) ||
                !to_ansi(e.locale, ae.locale) || !to_ansi(e.machine, ae.machine)) {
                set_wsa(WSAENOBUFS);
                return SOCKET_ERROR;
            }
            ansi_found.push_back(std::move(ae));
        }
    }
    auto str_bytes = [&](const std::string &s) -> size_t {
        if (s.empty()) return 0;
        if (!wide) return s.size() + 1;
        int n = tt_utf8_to_utf16(s.c_str(), -1, nullptr, 0);
        return n > 0 ? (size_t)n * 2 : 2;
    };
    size_t hdr_bytes = 0, need = 0;
    if (!tt::checked_mul<size_t>(found.size(), sizeof(WS_NS_SERVICE_INFO_), &hdr_bytes) || !add_aligned8(need, hdr_bytes)) {
        set_wsa(WSAENOBUFS);
        return SOCKET_ERROR;
    }
    for (size_t i = 0; i < found.size(); i++) {
        const auto &e = found[i];
        const std::string &nm = wide ? e.name : ansi_found[i].name;
        const std::string &cm = wide ? e.comment : ansi_found[i].comment;
        const std::string &lc = wide ? e.locale : ansi_found[i].locale;
        const std::string &mc = wide ? e.machine : ansi_found[i].machine;
        if (!add_aligned8(need, sizeof(WS_GUID)) ||
            !add_aligned8(need, str_bytes(nm)) ||
            !add_aligned8(need, str_bytes(cm)) ||
            !add_aligned8(need, str_bytes(lc)) ||
            !add_aligned8(need, str_bytes(mc))) {
            set_wsa(WSAENOBUFS);
            return SOCKET_ERROR;
        }
        if (!e.addrs.empty()) {
            size_t arr_b = 0, asz = 0;
            if (!tt::checked_mul<size_t>(e.addrs.size(), sizeof(WS_SERVICE_ADDRESS_), &arr_b) ||
                !tt::checked_add<size_t>(offsetof(WS_SERVICE_ADDRESSES_, Addresses), arr_b, &asz) ||
                !add_aligned8(need, asz)) {
                set_wsa(WSAENOBUFS);
                return SOCKET_ERROR;
            }
            for (const auto &a : e.addrs) {
                if (!add_aligned8(need, a.addr.size()) || !add_aligned8(need, a.principal.size())) {
                    set_wsa(WSAENOBUFS);
                    return SOCKET_ERROR;
                }
            }
        }
        if (!add_aligned8(need, e.blob.size())) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
    }
    if (!buf || *len < (DWORD)need) {
        *len = (DWORD)need;
        set_wsa(ERROR_INSUFFICIENT_BUFFER_);
        return SOCKET_ERROR;
    }
    if (!user_writable(buf, need)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    memset(buf, 0, need);
    auto *out = (WS_NS_SERVICE_INFO_ *)buf;
    size_t off = (hdr_bytes + 7u) & ~size_t(7u);
    auto alloc_in = [&](size_t sz) -> uint8_t * {
        if (!sz) return nullptr;
        uint8_t *p = (uint8_t *)buf + off;
        off = (off + sz + 7u) & ~size_t(7u);
        return p;
    };
    auto put_str = [&](const std::string &s) -> void * {
        if (s.empty()) return nullptr;
        if (wide) {
            size_t b = str_bytes(s);
            uint8_t *p = alloc_in(b);
            tt_utf8_to_utf16(s.c_str(), -1, (WCHAR *)p, (int)(b / 2));
            return p;
        } else {
            size_t b = s.size() + 1;
            uint8_t *p = alloc_in(b);
            memcpy(p, s.c_str(), b);
            return p;
        }
    };
    for (size_t i = 0; i < found.size(); i++) {
        const auto &e = found[i];
        out[i].dwNameSpace = e.ns;
        auto &si = out[i].ServiceInfo;
        auto *gp = (WS_GUID *)alloc_in(sizeof(WS_GUID));
        *gp = e.type;
        si.lpServiceType = gp;
        si.lpServiceName = put_str(wide ? e.name : ansi_found[i].name);
        si.lpComment = put_str(wide ? e.comment : ansi_found[i].comment);
        si.lpLocale = put_str(wide ? e.locale : ansi_found[i].locale);
        si.dwDisplayHint = e.display_hint;
        si.dwVersion = e.version;
        si.dwTime = e.time;
        si.lpMachineName = put_str(wide ? e.machine : ansi_found[i].machine);
        if (!e.addrs.empty()) {
            size_t asz = offsetof(WS_SERVICE_ADDRESSES_, Addresses) + e.addrs.size() * sizeof(WS_SERVICE_ADDRESS_);
            auto *sa = (WS_SERVICE_ADDRESSES_ *)alloc_in(asz);
            sa->dwAddressCount = (DWORD)e.addrs.size();
            for (size_t j = 0; j < e.addrs.size(); j++) {
                sa->Addresses[j].dwAddressType = e.addrs[j].type;
                sa->Addresses[j].dwAddressFlags = e.addrs[j].flags;
                sa->Addresses[j].dwAddressLength = (DWORD)e.addrs[j].addr.size();
                sa->Addresses[j].dwPrincipalLength = (DWORD)e.addrs[j].principal.size();
                if (!e.addrs[j].addr.empty()) {
                    uint8_t *ap = alloc_in(e.addrs[j].addr.size());
                    memcpy(ap, e.addrs[j].addr.data(), e.addrs[j].addr.size());
                    sa->Addresses[j].lpAddress = ap;
                }
                if (!e.addrs[j].principal.empty()) {
                    uint8_t *pp = alloc_in(e.addrs[j].principal.size());
                    memcpy(pp, e.addrs[j].principal.data(), e.addrs[j].principal.size());
                    sa->Addresses[j].lpPrincipal = pp;
                }
            }
            si.lpServiceAddress = sa;
        }
        if (!e.blob.empty()) {
            uint8_t *bp = alloc_in(e.blob.size());
            memcpy(bp, e.blob.data(), e.blob.size());
            si.ServiceSpecificInfo.cbSize = (ULONG)e.blob.size();
            si.ServiceSpecificInfo.pBlobData = bp;
        }
    }
    *len = (DWORD)need;
    return (int)found.size();
}

static WINAPI int tt_GetServiceA(DWORD ns, WS_GUID *g, char *name, DWORD props, void *buf, DWORD *len, void *async)
{ if (async) { set_wsa(ERROR_NOT_SUPPORTED_); return SOCKET_ERROR; } return get_service_impl(ns, g, name, props, buf, len, async, false); }
static WINAPI int tt_GetServiceW(DWORD ns, WS_GUID *g, WCHAR *name, DWORD props, void *buf, DWORD *len, void *async)
{ if (async) { set_wsa(ERROR_NOT_SUPPORTED_); return SOCKET_ERROR; } return get_service_impl(ns, g, name, props, buf, len, async, true); }
static WINAPI int tt_SetServiceA(DWORD ns, DWORD op, DWORD flags, void *info, void *async, DWORD *status)
{ return set_service_impl(ns, op, flags, info, async, status, false); }
static WINAPI int tt_SetServiceW(DWORD ns, DWORD op, DWORD flags, void *info, void *async, DWORD *status)
{ return set_service_impl(ns, op, flags, info, async, status, true); }
/* NPLoadNameSpaces: the NT4 name-space DLL entry (NS_ROUTINE tables for nspapi's loader). mswsock's own
 * GetAddressByName/GetService go through the RNR providers above, so it hands out no NS_ROUTINEs:
 * version 1 of the interface, zero name spaces, nothing written to the buffer. */
static WINAPI int tt_NPLoadNameSpaces(DWORD *ver, void *buf, DWORD *len)
{
    (void)buf;
    if (!ver || !len) { set_wsa(ERROR_INVALID_PARAMETER_); return SOCKET_ERROR; }
    DWORD v = 1;
    if (!tt_mem_writable(len, sizeof *len) || !tt_probe_poke_copy(ver, &v, sizeof v)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    return 0;
}
/* ------------------------------------------------------------------ name-space providers (RNR)
 *
 * Two providers, as on Windows: the DNS one ("Tcpip", NS_DNS) resolves host names
 * (SVCID_HOSTNAME, SVCID_INET_HOSTADDRBYNAME, SVCID_INET_HOSTADDRBYINETSTRING) and Network
 * Location Awareness (NS_NLA) lists the networks the machine is connected to, one per interface
 * with an address, with NLA_INTERFACE and NLA_CONNECTIVITY blobs. Results are WSAQUERYSETs
 * laid out in the caller's buffer. */
#define WSASERVICE_NOT_FOUND 10108
#define WSA_E_NO_MORE 10110
#define WSA_INVALID_HANDLE 6
#define NS_ALL 0
#define NS_DNS 12
#define NS_NLA 15
#define LUP_RETURN_NAME 0x0010
#define LUP_RETURN_TYPE 0x0020
#define LUP_RETURN_COMMENT 0x0080
#define LUP_RETURN_ADDR 0x0100
#define LUP_RETURN_BLOB 0x0200
#define LUP_FLUSHPREVIOUS 0x1000
static const WS_GUID svcid_hostname = { 0x0002a800, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const WS_GUID svcid_inet_hostaddrbyinetstring = { 0x0002a801, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const WS_GUID svcid_inet_hostaddrbyname = { 0x0002a803, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const WS_GUID nla_service_class = { 0x0037e515, 0xb5c9, 0x4a43, { 0xba, 0xda, 0x8b, 0x48, 0xa8, 0x7a, 0xd2, 0x39 } };
static const WS_GUID ns_dns_provider = { 0x22059d40, 0x7e9e, 0x11cf, { 0xae, 0x5a, 0x00, 0xaa, 0x00, 0xa7, 0x11, 0x2b } };
static const WS_GUID ns_nla_provider = { 0x6642243a, 0x3ba8, 0x4aa6, { 0xba, 0xa5, 0x2e, 0x0b, 0xd7, 0x1f, 0xdd, 0x83 } };

typedef struct { DWORD dwSize; void *lpszServiceInstanceName; WS_GUID *lpServiceClassId; void *lpVersion; void *lpszComment; DWORD dwNameSpace;
                 WS_GUID *lpNSProviderId; void *lpszContext; DWORD dwNumberOfProtocols; void *lpafpProtocols; void *lpszQueryString;
                 DWORD dwNumberOfCsAddrs; WS_CSADDR_INFO *lpcsaBuffer; DWORD dwOutputFlags; struct WS_BLOB *lpBlob; } WS_QUERYSET;
TT_ASSERT64(sizeof(WS_QUERYSET) == 120, "WSAQUERYSET layout");
struct WS_BLOB { ULONG cbSize; BYTE *pBlobData; };
namespace {
struct nsp_waiter {
    int type = 0; /* 1=HWND, 2=EVENT, 3=PORT, 4=APC */
    WSAOV *ov = nullptr;
    HWND hwnd = nullptr;
    UINT umsg = 0;
    WPARAM wctx = 0;
    tt::Ref port;
    ULONG_PTR key = 0;
    tt_thread *issuer = nullptr;
    uint64_t issuer_serial = 0;
    ws_cb apc = nullptr;
    bool counted = false;
    std::atomic<int> done{ 0 };
    std::atomic<int> refs{ 1 };
    ~nsp_waiter();
};
struct rnr_result { std::string name; WS_GUID cls; DWORD ns; std::vector<sockaddr_storage> addrs; std::vector<char> blob; };
struct rnr_lookup { uint32_t magic = 0x524e5221; DWORD flags = 0; std::vector<rnr_result> results; size_t next = 0; std::vector<nsp_waiter *> waiters; };
std::vector<rnr_lookup *> rnr_live;
pthread_mutex_t rnr_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t rnr_cv = PTHREAD_COND_INITIALIZER;
tt_completing g_nsp_completing;
uint32_t g_nsp_waiters_active = 0;
nsp_waiter::~nsp_waiter()
{
    if (counted) __atomic_sub_fetch(&g_nsp_waiters_active, 1u, __ATOMIC_RELEASE);
    if (issuer) { tt_thread_unref(issuer); issuer = nullptr; }
}

void nsp_waiter_release(nsp_waiter *w)
{
    if (w && w->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete w;
}
void nsp_waiter_complete(nsp_waiter *w, DWORD status, DWORD wsa_err)
{
    {
        tt::SysvScopedLock lk(rnr_lock);
        int expected = 0;
        if (!w->done.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) return;
        g_nsp_completing.begin();
    }
    if (w->type == 1 /* NSP_NOTIFY_HWND */) {
        if (status == 0 && w->hwnd) post_msg(w->hwnd, w->umsg, w->wctx, 0);
    } else if (w->type == 2 /* NSP_NOTIFY_EVENT */) {
        tt_overlapped_complete(nullptr, w->ov, status, 0, false);
    } else if (w->type == 3 /* NSP_NOTIFY_PORT */) {
        tt_poke(&w->ov->InternalHigh, (ULONG_PTR)0);
        tt_poke<true>(&w->ov->Internal, (ULONG_PTR)status);
        tt_ov_wake_if_needed(w->ov);
        /* Win11 26100: WSALookupServiceEnd cancels silently without posting ERROR_OPERATION_ABORTED to IOCP. */
        if (status == 0 && w->port) tt_iocp_post(w->port.get(), w->key, w->ov, status, 0);
    } else if (w->type == 4 /* NSP_NOTIFY_APC */) {
        if (status == 0 && w->apc && w->issuer) {
            tt_apc *a = tt_apc_hold(w->issuer, apc_tramp, apc_args{ w->apc, wsa_err, 0, w->ov });
            tt_poke(&w->ov->InternalHigh, (ULONG_PTR)0);
            tt_poke<true>(&w->ov->Internal, (ULONG_PTR)status);
            tt_ov_wake_if_needed(w->ov);
            tt_apc_let_go(w->issuer, a);
        } else {
            tt_poke(&w->ov->InternalHigh, (ULONG_PTR)0);
            tt_poke<true>(&w->ov->Internal, (ULONG_PTR)status);
            tt_ov_wake_if_needed(w->ov);
        }
    }
    {
        tt::SysvScopedLock lk(rnr_lock);
        g_nsp_completing.end(&rnr_cv);
    }
}
void nsp_addr_changed(void *ctx)
{
    nsp_waiter *w = (nsp_waiter *)ctx;
    tt_iphlp_off_addr_change(nsp_addr_changed, w);
    nsp_waiter_complete(w, 0, 0);
    nsp_waiter_release(w);
}
}
/* hostent with offsets from its start instead of pointers (what the DNS provider puts in lpBlob) */
static std::vector<char> hostent_blob(const std::string &name, const std::vector<sockaddr_storage> &addrs)
{
    std::vector<std::string> v4;
    for (auto &a : addrs) if (a.ss_family == AF_INET) v4.push_back(std::string((const char *)&((const sockaddr_in *)&a)->sin_addr, 4));
    size_t hdr = sizeof(ws_hostent), al = hdr, ad = al + sizeof(char *), data = ad + (v4.size() + 1) * sizeof(char *);
    std::vector<char> b(data + v4.size() * 4 + name.size() + 1, 0);
    ws_hostent *h = (ws_hostent *)b.data();
    h->h_addrtype = AF_INET; h->h_length = 4;
    h->h_aliases = (char **)al; h->h_addr_list = (char **)ad;
    for (size_t i = 0; i < v4.size(); i++) { ((uintptr_t *)(b.data() + ad))[i] = data + i * 4; memcpy(b.data() + data + i * 4, v4[i].data(), 4); }
    size_t no = data + v4.size() * 4;
    memcpy(b.data() + no, name.c_str(), name.size() + 1);
    h->h_name = (char *)no;
    return b;
}
static bool rnr_copy_wstr(const WCHAR *p, std::string &out)
{
    std::u16string tmp;
    if (!tt_peek_guest_wstr(p, tmp)) return false;
    tt::U8 u8((const WCHAR *)tmp.c_str());
    if (!u8.c_str()) return false;
    out = u8.c_str();
    return true;
}
static bool rnr_copy_astr(const char *p, std::string &out)
{
    return tt_peek_guest_astr(p, out);
}
static bool rnr_remove_and_free(HANDLE h);
static int rnr_begin(const WS_QUERYSET *q, const std::string &inst, DWORD flags, HANDLE *out)
{
    if (!q || !out || !user_readable(q, sizeof *q) || !user_writable(out, sizeof *out)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    WS_QUERYSET qs;
    memcpy(&qs, q, sizeof qs);
    if (qs.dwSize < sizeof(WS_QUERYSET)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    DWORD ns = qs.dwNameSpace;
    WS_GUID cls_buf = nla_service_class;   /* no class: the network list (Windows) */
    if (qs.lpServiceClassId) {
        if (!user_readable(qs.lpServiceClassId, sizeof(WS_GUID))) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        memcpy(&cls_buf, qs.lpServiceClassId, sizeof cls_buf);
    }
    const WS_GUID *cls = &cls_buf;
    rnr_lookup *l = new (std::nothrow) rnr_lookup();
    if (!l) { set_wsa(8 /* WSA_NOT_ENOUGH_MEMORY */); return SOCKET_ERROR; }
    l->flags = flags;
    if (tt_guid_eq(cls, &nla_service_class) && (ns == NS_ALL || ns == NS_NLA)) {
        /* the connected adapters with an address (bug: also those without a carrier), Internet as iphlpapi and the
         * Network List Manager report it (netlist.h; bug: always unknown) */
        for (const tt_netlist_if &i : tt_netlist_connected()) {
            if (!i.has_addr) continue;
            rnr_result r; r.name = i.name; r.cls = nla_service_class; r.ns = NS_NLA;
            /* NLA_BLOB: { header { type, dwSize, nextOffset }, data } -- NLA_INTERFACE then NLA_CONNECTIVITY */
            const std::string &an = i.name;
            size_t s1 = 12 + 8 + an.size() + 1; s1 = (s1 + 7) & ~(size_t)7;
            size_t s2 = 12 + 8;
            r.blob.assign(s1 + s2, 0);
            DWORD *h1 = (DWORD *)r.blob.data();
            h1[0] = 1 /* NLA_INTERFACE */; h1[1] = (DWORD)s1; h1[2] = (DWORD)s1;
            h1[3] = (DWORD)i.iftype; h1[4] = 1000000; /* dwSpeed, kbit */
            memcpy(r.blob.data() + 20, an.c_str(), an.size() + 1);
            DWORD *h2 = (DWORD *)(r.blob.data() + s1);
            h2[0] = 3 /* NLA_CONNECTIVITY (bug: 4, NLA_ICS) */; h2[1] = (DWORD)s2; h2[2] = 0;
            h2[3] = 2 /* NLA_NETWORK_UNMANAGED */; h2[4] = (i.connectivity & TT_NLM_INTERNET) ? 2 /* NLA_INTERNET_YES */ : 1 /* NLA_INTERNET_NO */;
            l->results.push_back(r);
        }
    } else if ((tt_guid_eq(cls, &svcid_hostname) || tt_guid_eq(cls, &svcid_inet_hostaddrbyname) || tt_guid_eq(cls, &svcid_inet_hostaddrbyinetstring)) && (ns == NS_ALL || ns == NS_DNS)) {
        std::string name = inst;
        const bool is_own = name.empty();
        if (is_own) name = tt_fp::dns_host_name();
        addrinfo h = {}, *res = nullptr;
        h.ai_family = AF_UNSPEC; h.ai_socktype = SOCK_STREAM; h.ai_flags = AI_CANONNAME;
        if (tt_guid_eq(cls, &svcid_inet_hostaddrbyinetstring)) h.ai_flags |= AI_NUMERICHOST;
        int g = host_getaddrinfo(name.c_str(), nullptr, &h, &res);
        if (g) { delete l; set_wsa(g == EAI_NONAME ? WSAHOST_NOT_FOUND : eai_to_wsa(g)); return SOCKET_ERROR; }
        rnr_result r; r.cls = *cls; r.ns = NS_DNS;
        r.name = (!is_own && res->ai_canonname) ? res->ai_canonname : name;
        for (int pass = 0; pass < 2; pass++)
            for (addrinfo *a = res; a; a = a->ai_next) {
                if ((a->ai_family == AF_INET) != !pass || (a->ai_family != AF_INET && a->ai_family != AF_INET6)) continue;
                sockaddr_storage ss = {}; memcpy(&ss, a->ai_addr, a->ai_addrlen);
                bool dup = false; for (auto &x : r.addrs) if (!memcmp(&x, &ss, sizeof ss)) dup = true;
                if (!dup) r.addrs.push_back(ss);
            }
        freeaddrinfo(res);
        r.blob = hostent_blob(r.name, r.addrs);
        l->results.push_back(r);
    } else { delete l; set_wsa(WSASERVICE_NOT_FOUND); return SOCKET_ERROR; }
    bool reg_ok = false;
    {
        tt::SysvScopedLock lk(rnr_lock);
        if (tt::try_vec_grow(rnr_live, rnr_live.size() + 1u)) {
            rnr_live.push_back(l);
            reg_ok = true;
        }
    }
    if (!reg_ok) { delete l; set_wsa(8 /* WSA_NOT_ENOUGH_MEMORY */); return SOCKET_ERROR; }
    if (!tt_poke(out, (HANDLE)l)) {
        rnr_remove_and_free((HANDLE)l);
        return fault();
    }
    return 0;
}
static rnr_lookup *rnr_get(HANDLE h)
{
    for (rnr_lookup *l : rnr_live) if ((HANDLE)l == h) return l;
    return nullptr;
}
/* lays one result out as WSAQUERYSETW (wide) or WSAQUERYSETA */
static size_t rnr_layout(const rnr_result &r, DWORD flags, char *buf, bool wide)
{
    size_t off = sizeof(WS_QUERYSET);
    auto take = [&](size_t n, size_t align) { off = (off + align - 1) & ~(align - 1); size_t at = off; off += n; return at; };
    WS_QUERYSET *q = (WS_QUERYSET *)buf;
    if (q) { memset(q, 0, sizeof *q); q->dwSize = sizeof *q; q->dwNameSpace = r.ns; }
    size_t g = take(sizeof(WS_GUID), 4);
    if (q) { memcpy(buf + g, &r.cls, sizeof r.cls); q->lpServiceClassId = (WS_GUID *)(buf + g); }
    size_t pg = take(sizeof(WS_GUID), 4);
    if (q) { memcpy(buf + pg, r.ns == NS_NLA ? &ns_nla_provider : &ns_dns_provider, sizeof(WS_GUID)); q->lpNSProviderId = (WS_GUID *)(buf + pg); }
    if (flags & LUP_RETURN_NAME) {
        size_t n = wide ? (r.name.size() + 1) * 2 : r.name.size() + 1;
        size_t at = take(n, 2);
        if (q) {
            if (wide) tt_utf8_to_utf16(r.name.c_str(), -1, (WCHAR *)(buf + at), (int)r.name.size() + 1); else memcpy(buf + at, r.name.c_str(), n);
            q->lpszServiceInstanceName = buf + at;
        }
    }
    if ((flags & LUP_RETURN_ADDR) && !r.addrs.empty()) {
        size_t ci = take(r.addrs.size() * sizeof(WS_CSADDR_INFO), sizeof(void *));
        if (q) { q->dwNumberOfCsAddrs = (DWORD)r.addrs.size(); q->lpcsaBuffer = (WS_CSADDR_INFO *)(buf + ci); }
        for (size_t i = 0; i < r.addrs.size(); i++) {
            int l = r.addrs[i].ss_family == AF_INET6 ? 28 : 16;
            size_t loc = take((size_t)l, 4), rem = take((size_t)l, 4);
            if (!q) continue;
            sockaddr_storage any = {}; any.ss_family = r.addrs[i].ss_family;
            int ll = l, rl = l;
            addr_out(&any, (socklen_t)l, buf + loc, &ll); addr_out(&r.addrs[i], (socklen_t)l, buf + rem, &rl);
            q->lpcsaBuffer[i] = { { buf + loc, l }, { buf + rem, l }, SOCK_STREAM, IPPROTO_TCP };
        }
    }
    if ((flags & LUP_RETURN_BLOB) && !r.blob.empty()) {
        size_t b = take(sizeof(WS_BLOB), sizeof(void *)), d = take(r.blob.size(), 8);
        if (q) { WS_BLOB *bl = (WS_BLOB *)(buf + b); bl->cbSize = (ULONG)r.blob.size(); bl->pBlobData = (BYTE *)(buf + d); memcpy(buf + d, r.blob.data(), r.blob.size()); q->lpBlob = bl; }
    }
    return off;
}
static int rnr_next(HANDLE h, DWORD flags, DWORD *len, void *res, bool wide)
{
    DWORD have = 0;
    const bool len_ok = len && user_readable(len, sizeof *len);   /* the program's memory: only without the lock */
    if (len_ok) tt_read_once(have, len);
    rnr_result r;
    DWORD f;
    size_t need;
    {
        tt::SysvScopedLock lk(rnr_lock);
        rnr_lookup *l = rnr_get(h);
        if (!l) { set_wsa(WSA_INVALID_HANDLE); return SOCKET_ERROR; }
        if (!len_ok) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        if (l->next >= l->results.size()) { set_wsa(WSA_E_NO_MORE); return SOCKET_ERROR; }
        f = flags ? flags : l->flags;
        need = rnr_layout(l->results[l->next], f, nullptr, wide);
        if (res && have >= need) {
            if (!user_writable(res, need)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
            r = l->results[l->next++];
        } else if (flags & LUP_FLUSHPREVIOUS) { l->next++; set_wsa(WSA_E_NO_MORE); return SOCKET_ERROR; }   /* the one that did not fit is skipped */
        else res = nullptr;
    }
    if (!res) {
        if (user_writable(len, sizeof *len)) *len = (DWORD)need;
        set_wsa(WSAEFAULT);
        return SOCKET_ERROR;
    }
    memset(res, 0, need);
    rnr_layout(r, f, (char *)res, wide);
    return 0;
}
static WINAPI int tt_WSALookupServiceBeginW(WS_QUERYSET *q, DWORD flags, HANDLE *h)
{
    if (not_started()) return SOCKET_ERROR;
    if (!q || !h || !user_readable(q, sizeof *q) || !user_writable(h, sizeof *h)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    *h = nullptr;
    WS_QUERYSET qs;
    memcpy(&qs, q, sizeof qs);
    std::string inst;
    if (qs.dwSize >= sizeof qs && qs.lpszServiceInstanceName && !rnr_copy_wstr((const WCHAR *)qs.lpszServiceInstanceName, inst))
        return fault();
    return rnr_begin(&qs, inst, flags, h);
}
static WINAPI int tt_WSALookupServiceBeginA(WS_QUERYSET *q, DWORD flags, HANDLE *h)
{
    if (!q || !user_readable(q, sizeof *q)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (not_started()) return SOCKET_ERROR;
    if (!h || !user_writable(h, sizeof *h)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    *h = nullptr;
    WS_QUERYSET qs;
    memcpy(&qs, q, sizeof qs);
    std::string inst;
    if (qs.dwSize >= sizeof qs && qs.lpszServiceInstanceName && !rnr_copy_astr((const char *)qs.lpszServiceInstanceName, inst))
        return fault();
    return rnr_begin(&qs, inst, flags, h);
}
static WINAPI int tt_WSALookupServiceNextW(HANDLE h, DWORD flags, DWORD *len, void *res)
{
    if (not_started()) return SOCKET_ERROR;
    return rnr_next(h, flags, len, res, true);
}
static WINAPI int tt_WSALookupServiceNextA(HANDLE h, DWORD flags, DWORD *len, void *res)
{
    if (!len || !user_writable(len, sizeof *len)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (not_started()) return SOCKET_ERROR;
    return rnr_next(h, flags, len, res, false);
}
static bool rnr_remove_and_free(HANDLE h)
{
    rnr_lookup *victim = nullptr;
    std::vector<nsp_waiter *> waiters;
    bool completing = false;
    {
        tt::SysvScopedLock lk(rnr_lock);
        for (size_t i = 0; i < rnr_live.size(); i++) {
            if ((HANDLE)rnr_live[i] == h) {
                victim = rnr_live[i];
                waiters = std::move(victim->waiters);
                rnr_live[i] = rnr_live.back();
                rnr_live.pop_back();
                if (!waiters.empty()) { g_nsp_completing.begin(); completing = true; }
                break;
            }
        }
    }
    if (!victim) return false;
    for (nsp_waiter *w : waiters) {
        if (tt_iphlp_off_addr_change(nsp_addr_changed, w)) nsp_waiter_release(w);
        nsp_waiter_complete(w, S_CANCELLED, WSA_OPERATION_ABORTED);
        nsp_waiter_release(w);
    }
    {
        tt::SysvScopedLock lk(rnr_lock);
        if (completing) g_nsp_completing.end(&rnr_cv);
        g_nsp_completing.wait(&rnr_cv, &rnr_lock);
    }
    delete victim;
    return true;
}
static WINAPI int tt_WSALookupServiceEnd(HANDLE h)
{
    if (not_started()) return SOCKET_ERROR;
    if (!rnr_remove_and_free(h)) {
        set_wsa(WSA_INVALID_HANDLE);
        return SOCKET_ERROR;
    }
    return 0;
}
/* H32-CIO-03: cancel and drain pending NSP_NOTIFY_EVENT / NSP_NOTIFY_PORT / NSP_NOTIFY_APC waiters issued by a dying
 * thread before its stack/OVERLAPPED can be freed (called from iocp.cpp tt_io_thread_exit). */
void tt_nsp_thread_gone(uint64_t serial)
{
    if (!serial || !__atomic_load_n(&g_nsp_waiters_active, __ATOMIC_SEQ_CST)) return;
    std::vector<nsp_waiter *> cancel;
    for (;;) {
        cancel.clear();
        nsp_waiter *one = nullptr;
        bool completing = false;
        bool more = false;
        {
            tt::SysvScopedLock lk(rnr_lock);
            for (rnr_lookup *l : rnr_live) {
                size_t wr = 0;
                for (size_t i = 0; i < l->waiters.size(); i++) {
                    nsp_waiter *w = l->waiters[i];
                    if ((w->type == 2 || w->type == 3 || w->type == 4) && w->issuer_serial == serial) {
                        if (tt::try_vec_grow(cancel, cancel.size() + 1u)) {
                            cancel.push_back(w);
                        } else if (cancel.empty() && !one) {
                            one = w;
                        } else {
                            l->waiters[wr++] = w;
                            more = true;
                        }
                    } else {
                        l->waiters[wr++] = w;
                    }
                }
                l->waiters.resize(wr);
            }
            if (!cancel.empty() || one) { g_nsp_completing.begin(); completing = true; }
        }
        auto drain_one = [](nsp_waiter *w) {
            if (tt_iphlp_off_addr_change(nsp_addr_changed, w)) nsp_waiter_release(w);
            nsp_waiter_complete(w, S_CANCELLED, WSA_OPERATION_ABORTED);
            nsp_waiter_release(w);
        };
        if (one) drain_one(one);
        for (nsp_waiter *w : cancel) drain_one(w);
        {
            tt::SysvScopedLock lk(rnr_lock);
            if (completing) g_nsp_completing.end(&rnr_cv);
            if (!more) g_nsp_completing.wait(&rnr_cv, &rnr_lock);
        }
        if (!more) break;
    }
}
/* WSANSPIoctl(SIO_NSP_NOTIFY_CHANGE): the lookup's results changed -- for NLA, an address change.
 * Exact winsock2.h WSACOMPLETION layout (WindowMessage has NO lpOverlapped). */
typedef struct {
    int Type;
    union {
        struct { HWND hWnd; UINT uMsg; WPARAM context; } WindowMessage;
        struct { WSAOV *lpOverlapped; } Event;
        struct { WSAOV *lpOverlapped; void *lpfnCompletionProc; } Apc;
        struct { WSAOV *lpOverlapped; HANDLE hPort; ULONG_PTR Key; } Port;
    } Parameters;
} WS_COMPLETION;
static WINAPI int tt_WSANSPIoctl(HANDLE h, DWORD code, void *in, DWORD inl, void *out, DWORD outl, DWORD *ret, WS_COMPLETION *c)
{
    (void)in; (void)inl; (void)out; (void)outl;
    if (not_started()) return SOCKET_ERROR;
    { tt::SysvScopedLock lk(rnr_lock); if (!rnr_get(h)) { set_wsa(WSA_INVALID_HANDLE); return SOCKET_ERROR; } }
    if (code != 0x88000019 /* SIO_NSP_NOTIFY_CHANGE */) { set_wsa(WSAEOPNOTSUPP); return SOCKET_ERROR; }
    if (ret && !user_writable(ret, sizeof *ret)) return fault();
    WS_COMPLETION comp = {};
    if (c) {
        if (!user_readable(c, sizeof *c)) return fault();
        memcpy(&comp, c, sizeof comp);
    }
    if (ret) *ret = 0;
    auto notify = (DWORD (WINAPI *)(HANDLE *, WSAOV *))TT_BUILTIN_CACHED("iphlpapi", "NotifyAddrChange");
    if (!c || comp.Type == 0 /* NSP_NOTIFY_IMMEDIATELY */) {   /* blocks until a change */
        DWORD r = notify(nullptr, nullptr);
        if (r) { set_wsa((int)r); return SOCKET_ERROR; }
        return 0;
    }
    if (comp.Type != 1 /* NSP_NOTIFY_HWND */ && comp.Type != 2 /* NSP_NOTIFY_EVENT */ &&
        comp.Type != 3 /* NSP_NOTIFY_PORT */ && comp.Type != 4 /* NSP_NOTIFY_APC */) {
        set_wsa(WSAEOPNOTSUPP);
        return SOCKET_ERROR;
    }
    nsp_waiter *w = new (std::nothrow) nsp_waiter();
    if (!w) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
    w->type = comp.Type;
    if (comp.Type == 1 /* NSP_NOTIFY_HWND */) {
        w->hwnd = comp.Parameters.WindowMessage.hWnd;
        w->umsg = comp.Parameters.WindowMessage.uMsg;
        w->wctx = comp.Parameters.WindowMessage.context;
    } else if (comp.Type == 2 /* NSP_NOTIFY_EVENT */) {
        WSAOV *ov = comp.Parameters.Event.lpOverlapped;
        if (!ov) { delete w; set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        if (!user_writable(ov, sizeof(WSAOV))) { delete w; return fault(); }
        tt_overlapped_start(ov);
        tt_ov_store(ov, S_PENDING, 0);
        w->ov = ov;
        w->issuer_serial = tt_issuer();
    } else if (comp.Type == 3 /* NSP_NOTIFY_PORT */) {
        WSAOV *ov = comp.Parameters.Port.lpOverlapped;
        if (!ov) { delete w; set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        if (!user_writable(ov, sizeof(WSAOV))) { delete w; return fault(); }
        tt_object *po = tt_handle_get(comp.Parameters.Port.hPort, TT_OBJ_IOCP);
        if (!po) { delete w; set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        tt_overlapped_start(ov);
        tt_ov_store(ov, S_PENDING, 0);
        w->ov = ov;
        w->port = tt::Ref(po);
        w->key = comp.Parameters.Port.Key;
        w->issuer_serial = tt_issuer();
    } else { /* NSP_NOTIFY_APC */
        WSAOV *ov = comp.Parameters.Apc.lpOverlapped;
        void *cb = comp.Parameters.Apc.lpfnCompletionProc;
        if (!ov || !cb) { delete w; set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        if (!user_writable(ov, sizeof(WSAOV)) || !tt_code_callable(cb)) { delete w; return fault(); }
        tt_thread *cur = tt_current();
        if (!cur) { delete w; set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        tt_thread_ref(cur);
        tt_overlapped_start(ov);
        tt_ov_store(ov, S_PENDING, 0);
        w->ov = ov;
        w->issuer = cur;
        w->issuer_serial = tt_issuer();
        w->apc = (ws_cb)cb;
    }
    /* Refs: (1) rnr_lookup::waiters, (2) iphlpapi addr-change hook, (3) local registration scope */
    w->refs.store(3, std::memory_order_relaxed);
    std::vector<nsp_waiter *> dead;
    bool attached = false;
    bool oom = false;
    {
        tt::NoSuspend ns;
        {
            tt::SysvScopedLock lk(rnr_lock);
            if (rnr_lookup *l = rnr_get(h)) {
                size_t wr = 0;
                for (size_t i = 0; i < l->waiters.size(); i++) {
                    if (l->waiters[i]->done.load(std::memory_order_acquire) != 0) {
                        if (tt::try_vec_grow(dead, dead.size() + 1))
                            dead.push_back(l->waiters[i]);
                        else
                            l->waiters[wr++] = l->waiters[i];
                    } else {
                        l->waiters[wr++] = l->waiters[i];
                    }
                }
                l->waiters.resize(wr);
                if (!tt::try_vec_grow(l->waiters, l->waiters.size() + 1)) {
                    oom = true;
                } else {
                    if (w->type == 2 || w->type == 3 || w->type == 4) {
                        w->counted = true;
                        __atomic_add_fetch(&g_nsp_waiters_active, 1u, __ATOMIC_SEQ_CST);
                    }
                    l->waiters.push_back(w);
                    attached = true;
                }
            }
        }
        if (attached) {
            tt_iphlp_on_addr_change(nsp_addr_changed, w);
            /* If WSALookupServiceEnd cancelled w before tt_iphlp_on_addr_change registered it, remove & drop hook ref */
            if (w->done.load(std::memory_order_acquire) != 0) {
                if (tt_iphlp_off_addr_change(nsp_addr_changed, w)) nsp_waiter_release(w);
            }
            nsp_waiter_release(w);
        }
    }
    for (nsp_waiter *p : dead) nsp_waiter_release(p);
    if (!attached) {
        w->refs.store(1, std::memory_order_relaxed);
        nsp_waiter_release(w);
        set_wsa(oom ? WSAENOBUFS : WSA_INVALID_HANDLE);
        return SOCKET_ERROR;
    }
    set_wsa(WSA_IO_PENDING);
    return SOCKET_ERROR;
}
/* WSANAMESPACE_INFO(W/A): the two providers */
typedef struct { WS_GUID NSProviderId; DWORD dwNameSpace; BOOL fActive; DWORD dwVersion; void *lpszIdentifier; } WS_NSINFO;
static int enum_ns(DWORD *len, void *buf, bool wide)
{
    if (!len || !user_writable(len, sizeof *len)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    static const struct { const WS_GUID *id; DWORD ns; const char *name; } p[2] = { { &ns_dns_provider, NS_DNS, "Tcpip" }, { &ns_nla_provider, NS_NLA, "Network Location Awareness Legacy" } };
    size_t need = 2 * sizeof(WS_NSINFO);
    for (auto &x : p) need += (strlen(x.name) + 1) * (wide ? 2 : 1);
    DWORD have = 0;
    tt_read_once(have, len);
    if (!buf || have < need) { *len = (DWORD)need; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!user_writable(buf, need)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    WS_NSINFO *n = (WS_NSINFO *)buf;
    char *s = (char *)(n + 2);
    for (int i = 0; i < 2; i++) {
        n[i].NSProviderId = *p[i].id; n[i].dwNameSpace = p[i].ns; n[i].fActive = TRUE; n[i].dwVersion = 0x00020000; n[i].lpszIdentifier = s;
        size_t l = strlen(p[i].name) + 1;
        if (wide) { tt_utf8_to_utf16(p[i].name, -1, (WCHAR *)s, (int)l); s += l * 2; } else { memcpy(s, p[i].name, l); s += l; }
    }
    return 2;
}
static WINAPI int tt_WSAEnumNameSpaceProvidersW(DWORD *len, void *buf) { if (not_started()) return SOCKET_ERROR; return enum_ns(len, buf, true); }
static WINAPI int tt_WSAEnumNameSpaceProvidersA(DWORD *len, void *buf) { if (not_started()) return SOCKET_ERROR; return enum_ns(len, buf, false); }
/* registering services needs a provider that stores registrations; neither built-in one does */
static WINAPI int tt_WSASetServiceW(void *q, int op, DWORD flags) { (void)op; (void)flags; if (!q) { set_wsa(WSAEFAULT); return SOCKET_ERROR; } if (not_started()) return SOCKET_ERROR; set_wsa(WSAEOPNOTSUPP); return SOCKET_ERROR; }
static WINAPI int tt_WSASetServiceA(void *q, int op, DWORD flags) { return tt_WSASetServiceW(q, op, flags); }

/* NSPStartup: mswsock is the DNS name-space provider ("Tcpip"); its NSP_ROUTINE (version 2.0) runs the
 * lookups above for NS_DNS, as ws2_32 does when it loads the provider. The calls need no WSAStartup. */
#define WSAEINVALIDPROVIDER 10105
#define WSAEPROVIDERFAILEDINIT 10106
static bool nsp_ours(const WS_GUID *prov)
{
    if (!prov || !user_readable(prov, sizeof *prov)) { set_wsa(WSAEFAULT); return false; }
    if (tt_guid_eq(prov, &ns_dns_provider)) return true;
    set_wsa(WSAEINVALIDPROVIDER);
    return false;
}
static WINAPI int nsp_cleanup(WS_GUID *prov) { return nsp_ours(prov) ? 0 : SOCKET_ERROR; }
static WINAPI int nsp_lookup_begin(WS_GUID *prov, WS_QUERYSET *q, void *cls, DWORD flags, HANDLE *h)
{
    (void)cls;
    if (!nsp_ours(prov)) return SOCKET_ERROR;
    if (!q || !h || !user_readable(q, sizeof *q) || !user_writable(h, sizeof *h)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    *h = nullptr;
    WS_QUERYSET dq;
    memcpy(&dq, q, sizeof dq);
    if (dq.dwSize < sizeof dq) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    dq.dwNameSpace = NS_DNS;
    std::string inst;
    if (dq.lpszServiceInstanceName && !rnr_copy_wstr((const WCHAR *)dq.lpszServiceInstanceName, inst)) return fault();
    return rnr_begin(&dq, inst, flags, h);
}
static WINAPI int nsp_lookup_next(HANDLE h, DWORD flags, DWORD *len, void *res) { return rnr_next(h, flags, len, res, true); }
static WINAPI int nsp_set_service(WS_GUID *prov, void *cls, void *q, int op, DWORD flags)
{ (void)cls; (void)op; (void)flags; if (!nsp_ours(prov)) return SOCKET_ERROR; set_wsa(q ? WSAEOPNOTSUPP : WSAEFAULT); return SOCKET_ERROR; }
static WINAPI int nsp_install_class(WS_GUID *prov, void *info)
{ if (!nsp_ours(prov)) return SOCKET_ERROR; set_wsa(info ? WSAEACCES : WSAEINVAL); return SOCKET_ERROR; }
static WINAPI int nsp_remove_class(WS_GUID *prov, WS_GUID *id)
{ if (!nsp_ours(prov)) return SOCKET_ERROR; set_wsa(id ? WSATYPE_NOT_FOUND : WSAEINVAL); return SOCKET_ERROR; }
static int class_info(WS_GUID *prov, WS_GUID *id, DWORD *len, void *buf, bool wide);
/* the class asked for comes in lpServiceClassInfo->lpServiceClassId; the answer replaces it */
static WINAPI int nsp_get_class_info(WS_GUID *prov, DWORD *len, void *info)
{
    if (!nsp_ours(prov)) return SOCKET_ERROR;
    if (!len || !info || !user_readable(info, sizeof(WS_GUID *))) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    WS_GUID *idp = nullptr;
    memcpy(&idp, info, sizeof idp);
    if (!idp || !user_readable(idp, sizeof(WS_GUID))) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    WS_GUID id;
    memcpy(&id, idp, sizeof id);
    return class_info(prov, &id, len, info, true);
}
static WINAPI int nsp_ioctl(HANDLE h, DWORD code, void *in, DWORD inl, void *out, DWORD outl, DWORD *ret, WS_COMPLETION *c, void *thread)
{ (void)thread; return tt_WSANSPIoctl(h, code, in, inl, out, outl, ret, c); }
typedef struct { DWORD cbSize, dwMajorVersion, dwMinorVersion; void *fn[9]; } WS_NSP_ROUTINE;
static WINAPI TT_NOSP int tt_NSPStartup(WS_GUID *prov, WS_NSP_ROUTINE *r)
{
    if (!prov || !r || !user_readable(prov, sizeof *prov) || !user_writable(r, sizeof *r)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!nsp_ours(prov)) return SOCKET_ERROR;
    r->cbSize = sizeof *r; r->dwMajorVersion = 2; r->dwMinorVersion = 0;
    void *fn[9] = { (void *)nsp_cleanup, (void *)nsp_lookup_begin, (void *)nsp_lookup_next, (void *)tt_WSALookupServiceEnd, (void *)nsp_set_service,
                    (void *)nsp_install_class, (void *)nsp_remove_class, (void *)nsp_get_class_info, (void *)nsp_ioctl };
    memcpy(r->fn, fn, sizeof fn);
    return 0;
}

/* WSPStartup: mswsock is the base (MSAFD) service provider. Its WSPPROC_TABLE works on the same
 * sockets as ws2_32 (they are file handles, as IFS providers' are), so a layered provider stacked on
 * it gets Winsock's own calls, with the error in *lpErrno. Startup holds a WSAStartup until WSPCleanup. */
#define WSP_FNS(X) X(WSAAccept) X(WSAAddressToStringW) X(WSAAsyncSelect) X(bind) X(WSACancelBlockingCall) X(WSACleanup) X(closesocket) \
    X(WSAConnect) X(WSADuplicateSocketW) X(WSAEnumNetworkEvents) X(WSAEventSelect) X(WSAGetOverlappedResult) X(getpeername) X(getsockname) \
    X(getsockopt) X(WSAGetQOSByName) X(WSAIoctl) X(WSAJoinLeaf) X(listen) X(WSARecv) X(WSARecvDisconnect) X(WSARecvFrom) X(select) X(WSASend) \
    X(WSASendDisconnect) X(WSASendTo) X(setsockopt) X(shutdown) X(WSASocketW) X(WSAStringToAddressW)
enum { WSP_N_FNS_START = -1,
#define X(n) WSPI_##n,
    WSP_FNS(X)
#undef X
    WSP_N_FNS };
static void *wsp_target[WSP_N_FNS];   /* the ws2_32 exports, looked up by WSPStartup (before any table entry can run) */
#define WSP_TO(n, ...) ((__VA_ARGS__)__atomic_load_n(&wsp_target[WSPI_##n], __ATOMIC_RELAXED))
static inline int wsp_ret(int r, int *err) { if (r == SOCKET_ERROR && err) *err = wsa_error; return r; }
static inline SOCKET wsp_sret(SOCKET r, int *err) { if (r == INVALID_SOCKET && err) *err = wsa_error; return r; }
static inline BOOL wsp_bret(BOOL r, int *err) { if (!r && err) *err = wsa_error; return r; }
static WINAPI SOCKET wsp_accept(SOCKET s, void *a, int *l, void *cond, DWORD_PTR data, int *err)
{ return wsp_sret(WSP_TO(WSAAccept, SOCKET (WINAPI *)(SOCKET, void *, int *, void *, DWORD_PTR))(s, a, l, cond, data), err); }
static WINAPI int wsp_address_to_string(void *a, DWORD l, void *pi, WCHAR *str, DWORD *sl, int *err)
{ return wsp_ret(WSP_TO(WSAAddressToStringW, int (WINAPI *)(void *, DWORD, void *, WCHAR *, DWORD *))(a, l, pi, str, sl), err); }
static WINAPI int wsp_async_select(SOCKET s, HWND w, UINT m, LONG ev, int *err)
{ return wsp_ret(WSP_TO(WSAAsyncSelect, int (WINAPI *)(SOCKET, HWND, UINT, LONG))(s, w, m, ev), err); }
static WINAPI int wsp_bind(SOCKET s, const void *a, int l, int *err) { return wsp_ret(WSP_TO(bind, int (WINAPI *)(SOCKET, const void *, int))(s, a, l), err); }
static WINAPI int wsp_cancel_blocking_call(int *err) { return wsp_ret(WSP_TO(WSACancelBlockingCall, int (WINAPI *)(void))(), err); }
static WINAPI int wsp_cleanup(int *err) { return wsp_ret(WSP_TO(WSACleanup, int (WINAPI *)(void))(), err); }
static WINAPI int wsp_closesocket(SOCKET s, int *err) { return wsp_ret(WSP_TO(closesocket, int (WINAPI *)(SOCKET))(s), err); }
static WINAPI int wsp_connect(SOCKET s, const void *a, int l, void *cd, void *ced, void *sq, void *gq, int *err)
{ return wsp_ret(WSP_TO(WSAConnect, int (WINAPI *)(SOCKET, const void *, int, void *, void *, void *, void *))(s, a, l, cd, ced, sq, gq), err); }
static WINAPI int wsp_duplicate_socket(SOCKET s, DWORD pid, void *pi, int *err)
{ return wsp_ret(WSP_TO(WSADuplicateSocketW, int (WINAPI *)(SOCKET, DWORD, void *))(s, pid, pi), err); }
static WINAPI int wsp_enum_network_events(SOCKET s, HANDLE e, void *ne, int *err)
{ return wsp_ret(WSP_TO(WSAEnumNetworkEvents, int (WINAPI *)(SOCKET, HANDLE, void *))(s, e, ne), err); }
static WINAPI int wsp_event_select(SOCKET s, HANDLE e, LONG ev, int *err)
{ return wsp_ret(WSP_TO(WSAEventSelect, int (WINAPI *)(SOCKET, HANDLE, LONG))(s, e, ev), err); }
static WINAPI BOOL wsp_get_overlapped_result(SOCKET s, WSAOV *ov, DWORD *n, BOOL wait, DWORD *flags, int *err)
{ return wsp_bret(WSP_TO(WSAGetOverlappedResult, BOOL (WINAPI *)(SOCKET, WSAOV *, DWORD *, BOOL, DWORD *))(s, ov, n, wait, flags), err); }
static WINAPI int wsp_getpeername(SOCKET s, void *a, int *l, int *err) { return wsp_ret(WSP_TO(getpeername, int (WINAPI *)(SOCKET, void *, int *))(s, a, l), err); }
static WINAPI int wsp_getsockname(SOCKET s, void *a, int *l, int *err) { return wsp_ret(WSP_TO(getsockname, int (WINAPI *)(SOCKET, void *, int *))(s, a, l), err); }
static WINAPI int wsp_getsockopt(SOCKET s, int lv, int o, char *v, int *l, int *err)
{ return wsp_ret(WSP_TO(getsockopt, int (WINAPI *)(SOCKET, int, int, char *, int *))(s, lv, o, v, l), err); }
static WINAPI BOOL wsp_get_qos_by_name(SOCKET s, void *name, void *qos, int *err)
{ return wsp_bret(WSP_TO(WSAGetQOSByName, BOOL (WINAPI *)(SOCKET, void *, void *))(s, name, qos), err); }
static WINAPI int wsp_ioctl(SOCKET s, DWORD code, void *in, DWORD inl, void *out, DWORD outl, DWORD *ret, WSAOV *ov, void *cb, void *thread, int *err)
{ (void)thread; return wsp_ret(WSP_TO(WSAIoctl, int (WINAPI *)(SOCKET, DWORD, void *, DWORD, void *, DWORD, DWORD *, WSAOV *, void *))(s, code, in, inl, out, outl, ret, ov, cb), err); }
static WINAPI SOCKET wsp_join_leaf(SOCKET s, const void *a, int l, void *cd, void *ced, void *sq, void *gq, DWORD flags, int *err)
{ return wsp_sret(WSP_TO(WSAJoinLeaf, SOCKET (WINAPI *)(SOCKET, const void *, int, void *, void *, void *, void *, DWORD))(s, a, l, cd, ced, sq, gq, flags), err); }
static WINAPI int wsp_listen(SOCKET s, int backlog, int *err) { return wsp_ret(WSP_TO(listen, int (WINAPI *)(SOCKET, int))(s, backlog), err); }
static WINAPI int wsp_recv(SOCKET s, WSABUF *b, DWORD n, DWORD *got, DWORD *flags, WSAOV *ov, void *cb, void *thread, int *err)
{ (void)thread; return wsp_ret(WSP_TO(WSARecv, int (WINAPI *)(SOCKET, WSABUF *, DWORD, DWORD *, DWORD *, WSAOV *, void *))(s, b, n, got, flags, ov, cb), err); }
static WINAPI int wsp_recv_disconnect(SOCKET s, WSABUF *data, int *err) { return wsp_ret(WSP_TO(WSARecvDisconnect, int (WINAPI *)(SOCKET, WSABUF *))(s, data), err); }
static WINAPI int wsp_recvfrom(SOCKET s, WSABUF *b, DWORD n, DWORD *got, DWORD *flags, void *from, int *fl, WSAOV *ov, void *cb, void *thread, int *err)
{ (void)thread; return wsp_ret(WSP_TO(WSARecvFrom, int (WINAPI *)(SOCKET, WSABUF *, DWORD, DWORD *, DWORD *, void *, int *, WSAOV *, void *))(s, b, n, got, flags, from, fl, ov, cb), err); }
static WINAPI int wsp_select(int nfds, void *r, void *w, void *e, const void *t, int *err)
{ return wsp_ret(WSP_TO(select, int (WINAPI *)(int, void *, void *, void *, const void *))(nfds, r, w, e, t), err); }
static WINAPI int wsp_send(SOCKET s, WSABUF *b, DWORD n, DWORD *sent, DWORD flags, WSAOV *ov, void *cb, void *thread, int *err)
{ (void)thread; return wsp_ret(WSP_TO(WSASend, int (WINAPI *)(SOCKET, WSABUF *, DWORD, DWORD *, DWORD, WSAOV *, void *))(s, b, n, sent, flags, ov, cb), err); }
static WINAPI int wsp_send_disconnect(SOCKET s, WSABUF *data, int *err) { return wsp_ret(WSP_TO(WSASendDisconnect, int (WINAPI *)(SOCKET, WSABUF *))(s, data), err); }
static WINAPI int wsp_sendto(SOCKET s, WSABUF *b, DWORD n, DWORD *sent, DWORD flags, const void *to, int tl, WSAOV *ov, void *cb, void *thread, int *err)
{ (void)thread; return wsp_ret(WSP_TO(WSASendTo, int (WINAPI *)(SOCKET, WSABUF *, DWORD, DWORD *, DWORD, const void *, int, WSAOV *, void *))(s, b, n, sent, flags, to, tl, ov, cb), err); }
static WINAPI int wsp_setsockopt(SOCKET s, int lv, int o, const char *v, int l, int *err)
{ return wsp_ret(WSP_TO(setsockopt, int (WINAPI *)(SOCKET, int, int, const char *, int))(s, lv, o, v, l), err); }
static WINAPI int wsp_shutdown(SOCKET s, int how, int *err) { return wsp_ret(WSP_TO(shutdown, int (WINAPI *)(SOCKET, int))(s, how), err); }
static WINAPI SOCKET wsp_socket(int af, int type, int proto, void *pi, unsigned g, DWORD flags, int *err)
{ return wsp_sret(WSP_TO(WSASocketW, SOCKET (WINAPI *)(int, int, int, void *, unsigned, DWORD))(af, type, proto, pi, g, flags), err); }
static WINAPI int wsp_string_to_address(WCHAR *str, int af, void *pi, void *a, int *l, int *err)
{ return wsp_ret(WSP_TO(WSAStringToAddressW, int (WINAPI *)(WCHAR *, int, void *, void *, int *))(str, af, pi, a, l), err); }
typedef struct { WORD wVersion, wHighVersion; WCHAR szDescription[256]; } WS_WSPDATA;
typedef struct { void *fn[15]; } WS_WSPUPCALLTABLE;   /* passed by value */
static WINAPI int tt_WSPStartup(WORD ver, WS_WSPDATA *data, WSAPROTOCOL_INFOW_ *pi, WS_WSPUPCALLTABLE upcalls, void **table)
{
    static const WS_GUID msafd = { 0xE70F1AA0, 0xAB8B, 0x11CF, { 0x8C, 0xA3, 0x00, 0x80, 0x5F, 0x48, 0xA1, 0x92 } };
    (void)upcalls;   /* the sockets are file handles: nothing to create or post through ws2_32 */
    if (!data || !pi || !table) return WSAEFAULT;
    if ((ver & 0xFF) < 2 || ((ver & 0xFF) == 2 && (ver >> 8) < 2)) return 10092;   /* WSAVERNOTSUPPORTED */
    WS_GUID pid{};
    if (!tt_probe_peek_copy(&pid, &pi->ProviderId, sizeof pid)) return WSAEFAULT;
    if (!tt_guid_eq(&pid, &msafd)) return WSAEPROVIDERFAILEDINIT;
    if (!tt_mem_writable(data, sizeof *data) || !tt_mem_writable(table, WSP_N_FNS * sizeof(void *))) return WSAEFAULT;
    static const char *const names[WSP_N_FNS] = {
#define X(n) #n,
        WSP_FNS(X)
#undef X
    };
    for (int i = 0; i < WSP_N_FNS; i++) {
        void *f = tt_builtin_lookup("ws2_32", names[i]);
        if (!f) return WSAEPROVIDERFAILEDINIT;
        __atomic_store_n(&wsp_target[i], f, __ATOMIC_RELAXED);
    }
    alignas(8) char wd[408];   /* WSADATA */
    int r = ((int (WINAPI *)(WORD, void *))TT_BUILTIN_CACHED("ws2_32", "WSAStartup"))(0x0202, wd);
    if (r) return r;
    WS_WSPDATA local_data{};
    local_data.wVersion = local_data.wHighVersion = 0x0202;
    tt_utf8_to_utf16("Microsoft Windows Sockets Version 2.", -1, local_data.szDescription, 256);
    void *fn[WSP_N_FNS] = { (void *)wsp_accept, (void *)wsp_address_to_string, (void *)wsp_async_select, (void *)wsp_bind, (void *)wsp_cancel_blocking_call,
        (void *)wsp_cleanup, (void *)wsp_closesocket, (void *)wsp_connect, (void *)wsp_duplicate_socket, (void *)wsp_enum_network_events,
        (void *)wsp_event_select, (void *)wsp_get_overlapped_result, (void *)wsp_getpeername, (void *)wsp_getsockname, (void *)wsp_getsockopt,
        (void *)wsp_get_qos_by_name, (void *)wsp_ioctl, (void *)wsp_join_leaf, (void *)wsp_listen, (void *)wsp_recv, (void *)wsp_recv_disconnect,
        (void *)wsp_recvfrom, (void *)wsp_select, (void *)wsp_send, (void *)wsp_send_disconnect, (void *)wsp_sendto, (void *)wsp_setsockopt,
        (void *)wsp_shutdown, (void *)wsp_socket, (void *)wsp_string_to_address };
    if (!tt_probe_poke_copy(data, &local_data, sizeof local_data) || !tt_probe_poke_copy(table, fn, sizeof fn)) {
        if (auto cleanup = (int (WINAPI *)(void))TT_BUILTIN_CACHED("ws2_32", "WSACleanup")) cleanup();
        return WSAEFAULT;
    }
    return 0;
}

/* ------------------------------------------------------------------ catalogue administration, service classes, the rest */

/* Installing or reordering providers and name spaces changes the machine's Winsock catalogue:
 * administrators only on Windows, and nothing a program can do here; Titania's catalogue is fixed. */
static int wsc_poke_err(int *err, int e) { if (err) (void)tt_probe_poke_copy(err, &e, sizeof e); return SOCKET_ERROR; }
static int wsc_denied(int *err) { set_wsa(WSAEACCES); return wsc_poke_err(err, WSAEACCES); }
static WINAPI int tt_WSCDeinstallProvider(WS_GUID *id, int *err) { if (!id) return wsc_poke_err(err, WSAEFAULT); return wsc_denied(err); }
static WINAPI int tt_WSCInstallProvider(WS_GUID *id, const WCHAR *path, void *info, DWORD n, int *err) { if (!id || !path || !info || !n) return wsc_poke_err(err, WSAEFAULT); return wsc_denied(err); }
static WINAPI int tt_WSCInstallProvider64_32(WS_GUID *id, const WCHAR *path, void *info, DWORD n, int *err) { return tt_WSCInstallProvider(id, path, info, n, err); }
static WINAPI int tt_WSCInstallNameSpace(WCHAR *ident, WCHAR *path, DWORD ns, DWORD ver, WS_GUID *id) { (void)ns; (void)ver; if (!ident || !path || !id) { set_wsa(WSAEFAULT); return SOCKET_ERROR; } return wsc_denied(nullptr); }
static WINAPI int tt_WSCUnInstallNameSpace(WS_GUID *id)
{
    if (!id || !user_readable(id, sizeof *id)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    set_wsa(WSAEINVAL);
    return SOCKET_ERROR;
}
static WINAPI int tt_WSCEnableNSProvider(WS_GUID *id, BOOL enable) { (void)enable; if (!id) { set_wsa(WSAEFAULT); return SOCKET_ERROR; } return wsc_denied(nullptr); }
static WINAPI int tt_WSCWriteProviderOrder(DWORD *entries, DWORD n) { if (!entries || !n) return WSAEINVAL; return WSAEACCES; }
static WINAPI int tt_WSCWriteNameSpaceOrder(WS_GUID *ids, DWORD n) { if (!ids || !n) return WSAEINVAL; return WSAEACCES; }
static WINAPI int tt_WSCUpdateProvider(WS_GUID *id, const WCHAR *path, void *info, DWORD n, int *err)
{ if (!id || !path || !info || !n) return wsc_poke_err(err, WSAEFAULT); return wsc_denied(err); }
static WINAPI int tt_WSCSetApplicationCategory(const WCHAR *path, DWORD pl, const WCHAR *extra, DWORD el, DWORD perm, DWORD *prev, int *err)
{
    (void)pl; (void)extra; (void)el; (void)perm;
    auto set_err = [&](int e) { if (err && user_writable(err, sizeof *err)) *err = e; };
    if (prev && user_writable(prev, sizeof *prev)) *prev = 0;
    if (!path || !user_readable(path, sizeof(WCHAR))) { set_err(WSAEINVAL); return SOCKET_ERROR; }
    set_err(WSAEACCES);
    return SOCKET_ERROR;
}
/* no application has an LSP category: every program sees the base providers */
static WINAPI int tt_WSCGetApplicationCategory(const WCHAR *path, DWORD pl, const WCHAR *extra, DWORD el, DWORD *cat, int *err)
{
    (void)extra; (void)el;
    auto set_err = [&](int e) { if (err && user_writable(err, sizeof *err)) *err = e; };
    if (!path || !pl || !cat || !user_readable(path, sizeof(WCHAR)) || !*path || !user_writable(cat, sizeof *cat)) {
        set_err(WSAEINVAL); return SOCKET_ERROR;
    }
    *cat = 0;
    return 0;
}
static WINAPI int tt_WSCEnumProtocols32(int *protos, WSAPROTOCOL_INFOW_ *buf, DWORD *len, int *err) { return tt_WSCEnumProtocols(protos, buf, len, err); }
/* WSCGetProviderInfo: ProviderInfoLspCategories (a DWORD, 0 for base providers) and ProviderInfoAudit */
static WINAPI int tt_WSCGetProviderInfo(WS_GUID *id, int type, BYTE *info, size_t *size, DWORD flags, int *err)
{
    static const WS_GUID msafd = { 0xE70F1AA0, 0xAB8B, 0x11CF, { 0x8C, 0xA3, 0x00, 0x80, 0x5F, 0x48, 0xA1, 0x92 } };
    auto set_err = [&](int e) { if (err && user_writable(err, sizeof *err)) *err = e; };
    if (!id) { tt_set_last_error(0); set_err(WSAEFAULT); return SOCKET_ERROR; }
    if (!user_readable(id, sizeof *id)) { set_err(WSAEFAULT); return SOCKET_ERROR; }
    tt_set_last_error(0);
    if (!tt_guid_eq(id, &msafd)) { set_err(WSANO_RECOVERY); return SOCKET_ERROR; }
    if (!size || !user_writable(size, sizeof *size) || flags) { set_err(WSAEINVAL); return SOCKET_ERROR; }
    size_t need = type == 0 ? sizeof(DWORD) : type == 1 ? 8 + sizeof(void *) : 0;
    if (!need) { set_err(WSAEINVAL); return SOCKET_ERROR; }
    if (!info || *size < need || !user_writable(info, need)) { *size = need; set_err(WSAEFAULT); return SOCKET_ERROR; }
    memset(info, 0, need);
    *size = need;
    return 0;
}

/* service classes: the SVCID_TCP/SVCID_UDP port classes come from the services database; installing
 * new classes needs the (administrator) registry */
static WINAPI int tt_WSAInstallServiceClassW(void *info) { if (not_started()) return SOCKET_ERROR; if (!info) { set_wsa(WSAEINVAL); return SOCKET_ERROR; } set_wsa(WSAEACCES); return SOCKET_ERROR; }
static WINAPI int tt_WSAInstallServiceClassA(void *info)
{
    if (!info || !user_readable(info, sizeof(void *) * 2)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    void *name_ptr = nullptr;
    memcpy(&name_ptr, (const char *)info + sizeof(void *), sizeof(void *));
    if (!name_ptr) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    return tt_WSAInstallServiceClassW(info);
}
static WINAPI int tt_WSARemoveServiceClass(WS_GUID *id) { if (not_started()) return SOCKET_ERROR; if (!id) { set_wsa(WSAEINVAL); return SOCKET_ERROR; } set_wsa(WSATYPE_NOT_FOUND); return SOCKET_ERROR; }
static int class_name(const WS_GUID *id, DWORD *len, void *name, bool wide)
{
    if (not_started()) return SOCKET_ERROR;
    if (!id || !len || !user_readable(id, sizeof *id) || !user_writable(len, sizeof *len)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    std::string s;
    if (tt_guid_eq(id, &svcid_hostname) || tt_guid_eq(id, &svcid_inet_hostaddrbyname)) s = "HostName";
    else if (tt_guid_eq(id, &nla_service_class)) s = "NLA";
    else { int k = svcid_kind(id); if ((k != 9 && k != 10) || name_by_type(id, s)) { set_wsa(WSAEHOSTUNREACH); return SOCKET_ERROR; } }
    DWORD need = (DWORD)((s.size() + 1) * (wide ? 2 : 1));
    DWORD have = 0;
    tt_read_once(have, len);
    if (!name || have < need) { *len = need; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!user_writable(name, need)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (wide) tt_utf8_to_utf16(s.c_str(), -1, (WCHAR *)name, (int)s.size() + 1); else memcpy(name, s.c_str(), s.size() + 1);
    *len = need;
    return 0;
}
static WINAPI int tt_WSAGetServiceClassNameByClassIdW(WS_GUID *id, WCHAR *name, DWORD *len) { return class_name(id, len, name, true); }
static WINAPI int tt_WSAGetServiceClassNameByClassIdA(WS_GUID *id, char *name, DWORD *len) { return class_name(id, len, name, false); }
/* WSASERVICECLASSINFO { GUID *lpServiceClassId; WCHAR *lpszServiceClassName; DWORD dwCount; WSANSCLASSINFO *lpClassInfos } */
static int class_info(WS_GUID *prov, WS_GUID *id, DWORD *len, void *buf, bool wide)
{
    if (!prov || !id || !len) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (not_started()) { if (!buf && wide) set_wsa(WSAEINVAL); return SOCKET_ERROR; }   /* (Win11 26100; the A form is not recorded) */
    if (!user_readable(prov, sizeof *prov) || !user_readable(id, sizeof *id) || !user_writable(len, sizeof *len)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (!tt_guid_eq(prov, &ns_dns_provider) && !tt_guid_eq(prov, &ns_nla_provider)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    DWORD nl = 0;
    if (class_name(id, &nl, nullptr, wide) && wsa_error != WSAEFAULT) return SOCKET_ERROR;
    DWORD need = (DWORD)(2 * sizeof(void *) + 2 * sizeof(void *) + sizeof(WS_GUID)) + nl;
    DWORD have = 0;
    tt_read_once(have, len);
    if (!buf || have < need) { *len = need; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!user_writable(buf, need)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    memset(buf, 0, need);
    struct { WS_GUID *cls; void *name; DWORD count; void *infos; } *ci = (decltype(ci))buf;
    WS_GUID *g = (WS_GUID *)((char *)buf + 4 * sizeof(void *));
    *g = *id;
    char *n = (char *)(g + 1);
    DWORD l = nl; class_name(id, &l, n, wide);
    ci->cls = g; ci->name = n; ci->count = 0; ci->infos = nullptr;
    *len = need;
    return 0;
}
static WINAPI int tt_WSAGetServiceClassInfoW(WS_GUID *prov, WS_GUID *id, DWORD *len, void *buf) { return class_info(prov, id, len, buf, true); }
static WINAPI int tt_WSAGetServiceClassInfoA(WS_GUID *prov, WS_GUID *id, DWORD *len, void *buf) { return class_info(prov, id, len, buf, false); }

namespace tt_ws2 { bool ov_init_pending_locked(WSAOV *ov, bool has_cb, bool zero_high); }
/* WSAProviderConfigChange: the catalogue never changes here; the first call makes the handle,
 * later ones wait (overlapped: stay pending in s->notes until CancelIo(Ex)/CloseHandle/thread exit) */
static WINAPI int tt_WSAProviderConfigChange(HANDLE *h, WSAOV *ov, void *cb)
{
    if (!h || !user_writable(h, sizeof *h)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (not_started()) return SOCKET_ERROR;
    HANDLE cur = nullptr;
    if (!tt_peek_ptr(h, &cur)) return fault();
    if (!cur) {
        int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (fd < 0) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
        tt_object *o = tt_object_new(TT_OBJ_FILE);
        if (!o) { close(fd); set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
        o->u.file.fd = fd;
        o->u.file.overlapped = true;
        o->nt_busy = 1;
        if (!sock_new(o, 0, 0, 0)) { o->u.file.fd = -1; close(fd); tt_object_release(o); set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
        tt::Ref hold(tt_object_try_ref(o) ? o : nullptr);
        HANDLE nh = tt_handle_alloc(o);
        if (!nh) { tt_object_release(o); set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
        if (!tt_poke(h, nh)) { tt_handle_close_if(nh, hold.get()); return fault(); }
        return 0;
    }
    tt::Ref o = tt::handle(cur, TT_OBJ_FILE);
    tt_sock *s = o ? __atomic_load_n(&o->u.file.sock, __ATOMIC_ACQUIRE) : nullptr;
    if (!o || !s) { set_wsa(WSA_INVALID_HANDLE); return SOCKET_ERROR; }
    if (ov) {
        if (!user_writable(ov, sizeof *ov)) return fault();
        if (cb && !tt_code_callable(cb)) return fault();
        sock_op *op = new_op(o.get(), ov, cb);
        if (!op) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
        pthread_mutex_lock(&s->m);
        if (s->closed) { pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSA_INVALID_HANDLE); return SOCKET_ERROR; }
        if (!s->notes.push_back(op)) {
            pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAENOBUFS); return SOCKET_ERROR;
        }
        if (!ov_init_pending_locked(ov, cb != nullptr, true)) {
            s->notes.pop_back();
            pthread_mutex_unlock(&s->m); discard(op); return fault();
        }
        op_mark_busy(op);
        pthread_mutex_unlock(&s->m);
        set_wsa(WSA_IO_PENDING); return SOCKET_ERROR;
    }
    ((DWORD (WINAPI *)(HANDLE, DWORD, BOOL))TT_BUILTIN_CACHED("kernel32", "WaitForSingleObjectEx"))(cur, 0xFFFFFFFF, TRUE);   /* alertable: an APC ends it */
    set_wsa(WSAEINTR);
    return SOCKET_ERROR;
}
/* WPUCompleteOverlappedRequest: a layered provider completes an overlapped operation on a socket */
static WINAPI int tt_WPUCompleteOverlappedRequest(SOCKET s, WSAOV *ov, DWORD err, DWORD bytes, int *perr)
{
    DWORD prev = tt_get_last_error();
    sref r;
    if (!r.get(s)) {
        tt_set_last_error(prev);
        if (perr && user_writable(perr, sizeof *perr)) *perr = WSAENOTSOCK;
        return SOCKET_ERROR;
    }
    if (!ov || !user_writable(ov, sizeof *ov)) {
        if (perr && user_writable(perr, sizeof *perr)) (void)tt_poke(perr, WSAEFAULT);
        return SOCKET_ERROR;
    }
    DWORD st = 0;
    switch (err) {
    case 0: st = 0; break;
    case WSA_OPERATION_ABORTED: st = S_CANCELLED; break;
    case WSAECONNRESET: st = 0xC000020D; break;
    case WSAECONNABORTED: st = 0xC0000241; break;
    case WSAEMSGSIZE: st = S_BUFFER_OVERFLOW; break;
    default: st = 0xC0000001; break;
    }
    tt_overlapped_complete(r.o.get(), ov, st, bytes, false);
    return 0;
}
/* QOS templates (WSAGetQOSByName) are gone from current Windows: none known */
static WINAPI BOOL tt_WSAGetQOSByName(SOCKET s, WSABUF *name, void *qos)
{
    sref r; if (!r.get(s)) return FALSE;
    if (!name || !qos) { set_wsa(WSAEFAULT); return FALSE; }
    set_wsa(WSAEINVAL);
    return FALSE;
}
/* WSAJoinLeaf: multipoint for UDP is IP multicast membership (MSAFD's XP1_SUPPORT_MULTIPOINT);
 * the socket itself is the leaf; senders address the group with sendto */
#define JL_SENDER_ONLY 1
#define JL_RECEIVER_ONLY 2
static WINAPI SOCKET tt_WSAJoinLeaf(SOCKET h, const void *name, int len, void *caller, void *callee, void *sqos, void *gqos, DWORD flags)
{
    (void)caller; (void)callee; (void)sqos; (void)gqos;
    sref r; if (!r.get(h)) return INVALID_SOCKET;
    if (!name || len < 2) { set_wsa(WSAEFAULT); return INVALID_SOCKET; }
    if (r.s->type != SOCK_DGRAM) { set_wsa(WSAEOPNOTSUPP); return INVALID_SOCKET; }
    sockaddr_storage ss; socklen_t n = addr_in(name, len, &ss);
    if (ss.ss_family == AF_INET) {
        sockaddr_in *a = (sockaddr_in *)&ss;
        if ((ntohl(a->sin_addr.s_addr) >> 28) != 0xE) { set_wsa(WSAEADDRNOTAVAIL); return INVALID_SOCKET; }
        if (!(flags & JL_SENDER_ONLY)) { ip_mreqn m = {}; m.imr_multiaddr = a->sin_addr; if (setsockopt(r.fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m) && errno != EADDRINUSE) { fail(); return INVALID_SOCKET; } }
    } else if (ss.ss_family == AF_INET6) {
        sockaddr_in6 *a = (sockaddr_in6 *)&ss;
        if (a->sin6_addr.s6_addr[0] != 0xFF) { set_wsa(WSAEADDRNOTAVAIL); return INVALID_SOCKET; }
        if (!(flags & JL_SENDER_ONLY)) { ipv6_mreq m = {}; m.ipv6mr_multiaddr = a->sin6_addr; m.ipv6mr_interface = a->sin6_scope_id; if (setsockopt(r.fd, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &m, sizeof m) && errno != EADDRINUSE) { fail(); return INVALID_SOCKET; } }
    } else { set_wsa(WSAEAFNOSUPPORT); return INVALID_SOCKET; }
    (void)n;
    return h;
}

/* WsControl: the Windows 9x TCP/IP query interface (WSCNTL_TCPIP_QUERY_INFO with a TDIObjectID):
 * the entity list, entity types, interface MIB rows, IP/TCP/UDP statistics and the address, route,
 * ARP and TCP connection tables, all from IP Helper (as winipcfg, route and arp of Windows 9x ask) */
#define ERROR_INVALID_ACCESS_ 12
#define ERROR_BAD_ENVIRONMENT_ 10
#define ERROR_LOCK_VIOLATION_ 33
#define ERROR_NOT_ENOUGH_MEMORY_ 8
namespace {
struct tdi_id { ULONG entity, instance, cls, type, id; };   /* TDIObjectID */
using ip_tbl_fn = DWORD (WINAPI *)(void *, ULONG *, BOOL);
/* an iphlpapi table getter's whole result (DWORD count first), or empty */
std::vector<char> ip_table(ip_tbl_fn get, bool order = false)
{
    if (!get) return {};
    std::vector<char> t;
    ULONG size = 0;
    for (int tries = 0; tries < 4; tries++) {
        DWORD r = get(t.empty() ? nullptr : t.data(), &size, order);
        if (r == 0 && !t.empty()) return t;
        if (r != ERROR_INSUFFICIENT_BUFFER_) break;
        if (!tt::try_vec_grow(t, size)) return {};
        t.assign(size, 0);
    }
    return {};
}
}
static WINAPI DWORD tt_WsControl(DWORD proto, DWORD action, void *req, DWORD *reqlen, void *resp, DWORD *resplen)
{
    if (proto != IPPROTO_TCP || !req) return ERROR_INVALID_PARAMETER_;
    if (!reqlen) return ERROR_INVALID_ACCESS_;
    DWORD rlen = 0;
    if (!tt_peek_copy(&rlen, reqlen, sizeof rlen)) return ERROR_NOACCESS;
    if (rlen < sizeof(tdi_id)) return ERROR_INVALID_ACCESS_;
    if (!resp) return ERROR_INVALID_PARAMETER_;
    tdi_id q_copy = {};
    if (!tt_peek_copy(&q_copy, req, sizeof q_copy)) return ERROR_NOACCESS;
    const tdi_id *q = &q_copy;
    if (q->type != 0x100 /* INFO_TYPE_PROVIDER */) return ERROR_INVALID_PARAMETER_;
    if (action != 0 /* WSCNTL_TCPIP_QUERY_INFO */) return ERROR_NOT_SUPPORTED_;
    if (q->cls != 0x100 && q->cls != 0x200) return ERROR_BAD_ENVIRONMENT_;   /* INFO_CLASS_GENERIC, INFO_CLASS_PROTOCOL */
    if (!resplen) return ERROR_BAD_ENVIRONMENT_;
    DWORD out_cap = 0;
    if (!tt_peek_copy(&out_cap, resplen, sizeof out_cap)) return ERROR_NOACCESS;
    bool generic = q->cls == 0x100;
    auto put = [&](const void *p, size_t n) -> DWORD {
        if (n > out_cap) return ERROR_LOCK_VIOLATION_;
        if (n && !tt_poke_copy(resp, p, n)) return ERROR_NOACCESS;
        DWORD dn = (DWORD)n;
        if (!tt_poke_copy(resplen, &dn, sizeof dn)) return ERROR_NOACCESS;
        return 0;
    };
    auto tbl_count = [](const std::vector<char> &t, size_t row_sz) -> DWORD {
        if (t.size() < 4u) return 0;
        DWORD n = 0;
        memcpy(&n, t.data(), 4u);
        size_t max_n = row_sz ? (t.size() - 4u) / row_sz : 0u;
        return (size_t)n > max_n ? (DWORD)max_n : n;
    };
    enum { CO_TL = 0x400, CL_TL = 0x401, AT = 0x280, CL_NL = 0x301, IF = 0x200, ER = 0x380 };
    switch (q->id) {
    case 0: {   /* ENTITY_LIST_ID: IF and CL_NL per interface; TCP, UDP, ARP and ICMP echo once */
        if (!generic) return ERROR_BAD_ENVIRONMENT_;
        std::vector<char> t = ip_table((ip_tbl_fn)TT_BUILTIN_CACHED("iphlpapi", "GetIfTable"));
        if (t.size() < 4u) return ERROR_NOT_ENOUGH_MEMORY_;
        DWORD n = tbl_count(t, 860u);
        std::vector<ULONG> e;
        size_t need_ulongs = 0;
        if (n) {
            if (!tt::checked_mul((size_t)n, 4u, &need_ulongs) || !tt::checked_add(need_ulongs, 8u, &need_ulongs) ||
                !tt::try_vec_grow(e, need_ulongs))
                return ERROR_NOT_ENOUGH_MEMORY_;
        }
        for (DWORD i = 0; i < n; i++) {
            DWORD idx; memcpy(&idx, t.data() + 4u + (size_t)i * 860u + 512u, 4u);   /* MIB_IFROW.dwIndex */
            if (!i) { for (ULONG k : { (ULONG)CO_TL, (ULONG)CL_TL, (ULONG)AT, (ULONG)ER }) { e.push_back(k); e.push_back(0); } }
            e.push_back(CL_NL); e.push_back(idx);
            e.push_back(IF); e.push_back(idx);
        }
        return put(e.data(), e.size() * sizeof(ULONG));
    }
    case 1:   /* ENTITY_TYPE_ID, or the entity's statistics */
        switch (q->entity) {
        case IF: {
            if (generic) { ULONG v = 0x202 /* IF_MIB */; return put(&v, 4); }
            char row[860] = {}; memcpy(row + 512, &q->instance, 4);
            if (((DWORD (WINAPI *)(void *))TT_BUILTIN_CACHED("iphlpapi", "GetIfEntry"))(row)) return ERROR_INVALID_PARAMETER_;
            DWORD dl = 0; memcpy(&dl, row + 600, 4);   /* the IFEntry: MIB_IFROW from dwIndex, with dwDescrLen bytes of description */
            if (dl > 256u) dl = 256u;
            return put(row + 512, 92u + (size_t)dl);
        }
        case AT: {
            if (generic) { ULONG v = 0x280 /* AT_ARP */; return put(&v, 4); }
            std::vector<char> t = ip_table((ip_tbl_fn)TT_BUILTIN_CACHED("iphlpapi", "GetIpNetTable"));
            DWORD cnt = 0;
            if (t.size() >= 4u) memcpy(&cnt, t.data(), 4u);
            ULONG v[2] = { cnt, 0 };
            if (cnt && t.size() >= 8u) memcpy(&v[1], t.data() + 4, 4);   /* the first entry's interface */
            return put(v, sizeof v);
        }
        case CL_NL: {
            if (generic) { ULONG v = 0x303 /* CL_NL_IP */; return put(&v, 4); }
            DWORD st[23];
            ((DWORD (WINAPI *)(void *))TT_BUILTIN_CACHED("iphlpapi", "GetIpStatistics"))(st);
            return put(st, sizeof st);
        }
        case CL_TL: {
            if (generic) { ULONG v = 0x403 /* CL_TL_UDP */; return put(&v, 4); }
            DWORD st[5];
            ((DWORD (WINAPI *)(void *))TT_BUILTIN_CACHED("iphlpapi", "GetUdpStatistics"))(st);
            return put(st, sizeof st);
        }
        case CO_TL: {
            if (generic) { ULONG v = 0x404 /* CO_TL_TCP */; return put(&v, 4); }
            DWORD st[15];
            ((DWORD (WINAPI *)(void *))TT_BUILTIN_CACHED("iphlpapi", "GetTcpStatistics"))(st);
            return put(st, sizeof st);
        }
        case ER: { if (generic) { ULONG v = 0x380 /* ER_ICMP */; return put(&v, 4); } return ERROR_BAD_ENVIRONMENT_; }
        }
        return ERROR_BAD_ENVIRONMENT_;
    case 0x101: {   /* IP_MIB_TABLE_ENTRY_ID: route table (IPRouteEntry), ARP table, TCP connections (host-order ports) */
        if (q->entity == CL_NL) {
            std::vector<char> t = ip_table((ip_tbl_fn)TT_BUILTIN_CACHED("iphlpapi", "GetIpForwardTable"));
            DWORD n = tbl_count(t, 56u);
            size_t out_n = 0;
            if (!tt::checked_mul((size_t)n, 12u, &out_n)) return ERROR_NOT_ENOUGH_MEMORY_;
            std::vector<ULONG> out;
            if (out_n && !tt::try_vec_grow(out, out_n)) return ERROR_NOT_ENOUGH_MEMORY_;
            out.assign(out_n, 0);
            for (DWORD i = 0; i < n; i++) {
                const DWORD *f = (const DWORD *)(t.data() + 4u) + (size_t)i * 14u;   /* MIB_IPFORWARDROW */
                ULONG *o = &out[(size_t)i * 12u];
                o[0] = f[0]; o[1] = f[4]; o[2] = f[9]; o[6] = f[3]; o[10] = f[1];   /* addr, index, metric, gateway, mask */
            }
            return put(out.data(), out.size() * sizeof(ULONG));
        }
        if (q->entity == AT) {
            std::vector<char> t = ip_table((ip_tbl_fn)TT_BUILTIN_CACHED("iphlpapi", "GetIpNetTable"));
            DWORD n = tbl_count(t, 24u);
            return put(n ? t.data() + 4u : "", (size_t)n * 24u);
        }
        if (q->entity == CO_TL) {
            std::vector<char> t = ip_table((ip_tbl_fn)TT_BUILTIN_CACHED("iphlpapi", "GetTcpTable"));
            DWORD n = tbl_count(t, 20u);
            DWORD *r = n ? (DWORD *)(t.data() + 4u) : nullptr;
            for (DWORD i = 0; i < n; i++) { r[(size_t)i * 5u + 2u] = ntohs((uint16_t)r[(size_t)i * 5u + 2u]); r[(size_t)i * 5u + 4u] = ntohs((uint16_t)r[(size_t)i * 5u + 4u]); }
            return put(r ? (void *)r : (void *)"", (size_t)n * 20u);
        }
        return ERROR_BAD_ENVIRONMENT_;
    }
    case 0x102: {   /* IP_MIB_ADDRTABLE_ENTRY_ID: the addresses (MIB_IPADDRROW) */
        std::vector<char> t = ip_table((ip_tbl_fn)TT_BUILTIN_CACHED("iphlpapi", "GetIpAddrTable"));
        DWORD n = tbl_count(t, 24u);
        if (out_cap < 24u) return ERROR_LOCK_VIOLATION_;
        if (out_cap / 24u < n) n = out_cap / 24u;   /* what fits */
        return put(n ? t.data() + 4u : "", (size_t)n * 24u);
    }
    }
    return ERROR_BAD_ENVIRONMENT_;
}
/* PROTOCOL_INFO (EnumProtocols): the catalogue entries with the XP_* flags */
typedef struct { DWORD dwServiceFlags; INT iAddressFamily, iMaxSockAddr, iMinSockAddr, iSocketType, iProtocol; DWORD dwMessageSize; void *lpProtocol; } WS_PROTOCOL_INFO;
static int enum_protocols(const int *protos, void *buf, DWORD *len, bool wide)
{
    if (!len || !user_writable(len, sizeof *len)) { set_wsa(ERROR_INVALID_PARAMETER_); return SOCKET_ERROR; }
    WSAPROTOCOL_INFOW_ w[TT_WS2_PROTO_COUNT]; DWORD wl = sizeof w;
    int n = fill_protocols(protos, w, &wl);
    if (n < 0) return n;
    DWORD ssize = wide ? 256 * 2 : 256;
    DWORD need = (DWORD)n * (DWORD)(sizeof(WS_PROTOCOL_INFO) + ssize);
    DWORD min_need = n ? need : (DWORD)(sizeof(WS_PROTOCOL_INFO) + ssize);
    if (!buf || *len < min_need) { *len = min_need; set_wsa(ERROR_INSUFFICIENT_BUFFER_); return SOCKET_ERROR; }
    if (need && !user_writable(buf, need)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    WS_PROTOCOL_INFO *pi = (WS_PROTOCOL_INFO *)buf;
    char *str = (char *)(pi + n);
    for (int i = 0; i < n; i++, str += ssize) {
        DWORD f = w[i].dwServiceFlags1;
        pi[i].dwServiceFlags = (f & 0x7FF) | ((f & 0x2000) ? 0x800 : 0) | ((f & 0x40000) ? 0x1000 : 0);   /* XP1_QOS_SUPPORTED, XP1_PARTIAL_MESSAGE */
        pi[i].iAddressFamily = w[i].iAddressFamily; pi[i].iMaxSockAddr = w[i].iMaxSockAddr; pi[i].iMinSockAddr = w[i].iMinSockAddr;
        pi[i].iSocketType = w[i].iSocketType; pi[i].iProtocol = w[i].iProtocol; pi[i].dwMessageSize = w[i].dwMessageSize;
        if (wide) memcpy(str, w[i].szProtocol, ssize); else tt_utf16_to_utf8(w[i].szProtocol, -1, str, 256);
        pi[i].lpProtocol = str;
    }
    *len = need;
    return n;
}
static WINAPI int tt_EnumProtocolsA(int *protos, void *buf, DWORD *len) { return enum_protocols(protos, buf, len, false); }
static WINAPI int tt_EnumProtocolsW(int *protos, void *buf, DWORD *len) { return enum_protocols(protos, buf, len, true); }

/* mswsock's service side: Winsock configuration migration and the Winsock Direct (SAN) svchost ServiceMain. */
static WINAPI DWORD tt_MigrateWinsockConfiguration(DWORD *context, DWORD reserved1, DWORD reserved2)
{
    if (context) {
        if (!tt_mem_writable(context, sizeof *context)) return ERROR_INVALID_PARAMETER;
        *context = 0;
    } else if (reserved1 != 0 || reserved2 != 0) {
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI TT_NOSP void tt_ServiceMain(DWORD argc, WCHAR **argv)
{
    static const char16_t def_name[] = u"WsdService";
    tt_svchost_service_main(def_name, argc, argv);
}
static WINAPI int tt_StartWsdpService(void) { return 0; }
static WINAPI void tt_StopWsdpService(void) {}
static void *svchost_globals;   /* SVCHOST_GLOBAL_DATA, kept for the service */
static WINAPI void tt_SvchostPushServiceGlobals(void *g) { __atomic_store_n(&svchost_globals, g, __ATOMIC_RELEASE); }

/* ------------------------------------------------------------------ Win10/11 ws2_32 & mswsock WSH completion */

static WINAPI int tt_SetAddrInfoExW(const WCHAR *name, const WCHAR *service, void *addrs, DWORD addrs_cnt,
                                    void *blob, DWORD flags, DWORD ns, WS_GUID *ns_id, void *tv,
                                    WSAOV *ov, void *cb, HANDLE *cancel)
{
    (void)service; (void)addrs; (void)addrs_cnt; (void)blob; (void)flags; (void)ns; (void)ns_id; (void)tv; (void)ov; (void)cb;
    if (not_started()) return WSANOTINITIALISED;
    if (cancel) {
        if (!user_writable(cancel, sizeof *cancel)) { set_wsa(WSAEFAULT); return WSAEFAULT; }
        *cancel = nullptr;
    }
    if (!name || !user_readable(name, sizeof(WCHAR))) { set_wsa(WSAEINVAL); return WSAEINVAL; }
    set_wsa(WSAEOPNOTSUPP);
    return WSAEOPNOTSUPP;
}
static WINAPI int tt_SetAddrInfoExA(const char *name, const char *service, void *addrs, DWORD addrs_cnt,
                                    void *blob, DWORD flags, DWORD ns, WS_GUID *ns_id, void *tv,
                                    WSAOV *ov, void *cb, HANDLE *cancel)
{
    (void)service; (void)addrs; (void)addrs_cnt; (void)blob; (void)flags; (void)ns; (void)ns_id; (void)tv; (void)ov; (void)cb;
    if (not_started()) return WSANOTINITIALISED;
    if (cancel) {
        if (!user_writable(cancel, sizeof *cancel)) { set_wsa(WSAEFAULT); return WSAEFAULT; }
        *cancel = nullptr;
    }
    if (!name || !user_readable(name, 1)) { set_wsa(WSAEINVAL); return WSAEINVAL; }
    set_wsa(WSAEOPNOTSUPP);
    return WSAEOPNOTSUPP;
}
typedef struct { void *lpSockaddr; INT iSockaddrLength; } WS_SOCKADDR_ITEM;
typedef struct { INT iAddressCount; WS_SOCKADDR_ITEM Address[1]; } WS_SOCKADDR_LIST;
static WINAPI TT_NOSP BOOL tt_WSAConnectByList(SOCKET s, WS_SOCKADDR_LIST *list, DWORD *llen, void *laddr,
                                       DWORD *rlen, void *raddr, const WS_TIMEVAL *tv, WSAOV *ov)
{
    (void)tv; (void)ov;
    if (not_started()) return FALSE;
    INT count = 0;
    if (!list || !user_readable(list, sizeof(INT)) || !tt_peek_copy(&count, &list->iAddressCount, sizeof count) || count <= 0) {
        set_wsa(WSAEINVAL); return FALSE;
    }
    typedef int (WINAPI *conn_t)(SOCKET, const void *, int);
    typedef int (WINAPI *name_t)(SOCKET, void *, int *);
    static void *c_slot, *gsn_slot, *gpn_slot;
    auto fn_conn = (conn_t)tt_cached_builtin(&c_slot, "ws2_32", "connect");
    auto fn_gsn = (name_t)tt_cached_builtin(&gsn_slot, "ws2_32", "getsockname");
    auto fn_gpn = (name_t)tt_cached_builtin(&gpn_slot, "ws2_32", "getpeername");
    if (!fn_conn) { set_wsa(WSAEOPNOTSUPP); return FALSE; }
    size_t items_bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(WS_SOCKADDR_ITEM), &items_bytes) ||
        items_bytes > SIZE_MAX - offsetof(WS_SOCKADDR_LIST, Address) ||
        !user_readable(list, offsetof(WS_SOCKADDR_LIST, Address) + items_bytes)) { set_wsa(WSAEFAULT); return FALSE; }
    int last_err = WSAECONNREFUSED;
    for (int i = 0; i < count; i++) {
        WS_SOCKADDR_ITEM item{};
        if (!tt_peek_copy(&item, &list->Address[i], sizeof item)) { set_wsa(WSAEFAULT); return FALSE; }
        const void *sa = item.lpSockaddr;
        int sl = item.iSockaddrLength;
        if (!sa || sl < 2 || !user_readable(sa, (size_t)sl)) continue;
        if (fn_conn(s, sa, sl) == 0) {
            DWORD lcap = 0;
            if (llen && laddr && user_writable(llen, sizeof *llen) && tt_peek_copy(&lcap, llen, sizeof lcap) &&
                lcap > 0 && user_writable(laddr, lcap) && fn_gsn) {
                int ln = (int)lcap;
                if (fn_gsn(s, laddr, &ln) == 0) {
                    DWORD out_ln = (DWORD)ln;
                    (void)tt_poke_copy(llen, &out_ln, sizeof out_ln);
                    uint16_t fam = 0;
                    if (ln >= 4 && tt_peek_copy(&fam, laddr, sizeof fam) && (fam == AF_INET || fam == WS_AF_INET6)) {
                        uint16_t zport = 0;
                        (void)tt_poke_copy((char *)laddr + 2, &zport, sizeof zport);   /* the local address only: port 0, as WSAConnectByName */
                    }
                }
            }
            DWORD rcap = 0;
            if (rlen && raddr && user_writable(rlen, sizeof *rlen) && tt_peek_copy(&rcap, rlen, sizeof rcap) &&
                rcap > 0 && user_writable(raddr, rcap) && fn_gpn) {
                int rn = (int)rcap;
                if (fn_gpn(s, raddr, &rn) == 0) {
                    DWORD out_rn = (DWORD)rn;
                    (void)tt_poke_copy(rlen, &out_rn, sizeof out_rn);
                }
            }
            return TRUE;
        }
        last_err = wsa_error ? wsa_error : WSAECONNREFUSED;
    }
    set_wsa(last_err);
    return FALSE;
}

typedef struct { WS_GUID NSProviderId; DWORD dwNameSpace; BOOL fActive; DWORD dwVersion; void *lpszIdentifier; WS_BLOB ProviderSpecific; } WS_NSINFOEX;
static int enum_ns_ex(DWORD *len, void *buf, bool wide)
{
    if (!len || !user_writable(len, sizeof *len)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    static const struct { const WS_GUID *id; DWORD ns; const char *name; } p[2] = {
        { &ns_dns_provider, NS_DNS, "Tcpip" }, { &ns_nla_provider, NS_NLA, "Network Location Awareness Legacy" }
    };
    size_t need = 2 * sizeof(WS_NSINFOEX);
    for (auto &x : p) need += (strlen(x.name) + 1) * (wide ? 2 : 1);
    if (!buf || *len < need || !user_writable(buf, need)) { *len = (DWORD)need; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    WS_NSINFOEX *n = (WS_NSINFOEX *)buf;
    char *s = (char *)(n + 2);
    for (int i = 0; i < 2; i++) {
        n[i].NSProviderId = *p[i].id; n[i].dwNameSpace = p[i].ns; n[i].fActive = TRUE;
        n[i].dwVersion = 0x00020000; n[i].lpszIdentifier = s;
        n[i].ProviderSpecific.cbSize = 0; n[i].ProviderSpecific.pBlobData = nullptr;
        size_t l = strlen(p[i].name) + 1;
        if (wide) { tt_utf8_to_utf16(p[i].name, -1, (WCHAR *)s, (int)l); s += l * 2; }
        else { memcpy(s, p[i].name, l); s += l; }
    }
    return 2;
}
static WINAPI int tt_WSAEnumNameSpaceProvidersExW(DWORD *len, void *buf) { if (not_started()) return SOCKET_ERROR; return enum_ns_ex(len, buf, true); }
static WINAPI int tt_WSAEnumNameSpaceProvidersExA(DWORD *len, void *buf) { if (not_started()) return SOCKET_ERROR; return enum_ns_ex(len, buf, false); }

static pthread_mutex_t g_nspv2_mu = PTHREAD_MUTEX_INITIALIZER;
struct AdvProvider { WS_GUID id; void *routine; };
static std::vector<AdvProvider> *g_nspv2_list;
static WINAPI int tt_WSAAdvertiseProvider(const WS_GUID *id, const void *routine)
{
    if (not_started()) return SOCKET_ERROR;
    if (!id || !routine || !user_readable(id, sizeof *id) || !user_readable(routine, sizeof(DWORD))) {
        set_wsa(WSAEINVAL); return SOCKET_ERROR;
    }
    WS_GUID gid = *id;
    pthread_mutex_lock(&g_nspv2_mu);
    if (!g_nspv2_list) g_nspv2_list = new (std::nothrow) std::vector<AdvProvider>;
    if (!g_nspv2_list) { pthread_mutex_unlock(&g_nspv2_mu); set_wsa(ERROR_NOT_ENOUGH_MEMORY); return SOCKET_ERROR; }
    for (const auto &e : *g_nspv2_list) {
        if (memcmp(&e.id, &gid, sizeof gid) == 0) { pthread_mutex_unlock(&g_nspv2_mu); set_wsa(WSAEALREADY); return SOCKET_ERROR; }
    }
    if (!tt::try_vec_grow(*g_nspv2_list, g_nspv2_list->size() + 1u)) {
        pthread_mutex_unlock(&g_nspv2_mu);
        set_wsa(ERROR_NOT_ENOUGH_MEMORY);
        return SOCKET_ERROR;
    }
    g_nspv2_list->push_back({ gid, (void *)routine });
    pthread_mutex_unlock(&g_nspv2_mu);
    return 0;
}
static WINAPI int tt_WSAUnadvertiseProvider(const WS_GUID *id)
{
    if (not_started()) return SOCKET_ERROR;
    if (!id || !user_readable(id, sizeof *id)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    WS_GUID gid = *id;
    pthread_mutex_lock(&g_nspv2_mu);
    bool removed = false;
    if (g_nspv2_list) {
        for (size_t i = 0; i < g_nspv2_list->size(); i++) {
            if (memcmp(&(*g_nspv2_list)[i].id, &gid, sizeof gid) == 0) {
                g_nspv2_list->erase(g_nspv2_list->begin() + (long)i);
                removed = true;
                break;
            }
        }
    }
    pthread_mutex_unlock(&g_nspv2_mu);
    if (!removed) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    return 0;
}
static WINAPI int tt_WSAProviderCompleteAsyncCall(HANDLE async_call, int ret_code)
{
    (void)ret_code;
    if (not_started()) return SOCKET_ERROR;
    if (!async_call) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    return 0;
}
static WINAPI int tt_WPUGetProviderPathEx(WS_GUID *id, WCHAR *path, int *len, int *err, DWORD flags)
{
    if (flags) { if (err && user_writable(err, sizeof *err)) *err = WSAEINVAL; return SOCKET_ERROR; }
    typedef int (WINAPI *gpp_t)(WS_GUID *, WCHAR *, int *, int *);
    static void *gpp_slot;
    auto fn = (gpp_t)tt_cached_builtin(&gpp_slot, "ws2_32", "WSCGetProviderPath");
    return fn ? fn(id, path, len, err) : SOCKET_ERROR;
}

/* Additional WSC* Ex & 32-bit catalog exports */
static WINAPI int tt_WSCDeinstallProviderEx(WS_GUID *id, int *err, DWORD flags)
{
    if (flags) { if (err && user_writable(err, sizeof *err)) *err = WSAEINVAL; return SOCKET_ERROR; }
    return tt_WSCDeinstallProvider(id, err);
}
static WINAPI int tt_WSCEnumProtocolsEx(int *protos, WSAPROTOCOL_INFOW_ *buf, DWORD *len, int *err, DWORD flags)
{
    if (flags) { if (err && user_writable(err, sizeof *err)) *err = WSAEINVAL; return SOCKET_ERROR; }
    return tt_WSCEnumProtocols(protos, buf, len, err);
}
static WINAPI int tt_WSCGetApplicationCategoryEx(const WCHAR *path, DWORD pl, const WCHAR *extra, DWORD el, DWORD *cat, int *err, DWORD flags)
{
    if (flags) { if (err && user_writable(err, sizeof *err)) *err = WSAEINVAL; return SOCKET_ERROR; }
    return tt_WSCGetApplicationCategory(path, pl, extra, el, cat, err);
}
static WINAPI int tt_WSCSetApplicationCategoryEx(const WCHAR *path, DWORD pl, const WCHAR *extra, DWORD el, DWORD perm, DWORD *prev, int *err, DWORD flags)
{
    if (flags) { if (err && user_writable(err, sizeof *err)) *err = WSAEINVAL; return SOCKET_ERROR; }
    return tt_WSCSetApplicationCategory(path, pl, extra, el, perm, prev, err);
}
static WINAPI int tt_WSCInstallNameSpaceEx(WCHAR *ident, WCHAR *path, DWORD ns, DWORD ver, WS_GUID *id, WS_BLOB *blob)
{
    (void)blob;
    return tt_WSCInstallNameSpace(ident, path, ns, ver, id);
}
static WINAPI int tt_WSCInstallNameSpaceEx2(WCHAR *ident, WCHAR *path, DWORD ns, DWORD ver, WS_GUID *id, WS_BLOB *blob, DWORD flags)
{
    (void)blob;
    if (flags) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    return tt_WSCInstallNameSpace(ident, path, ns, ver, id);
}
static WINAPI int tt_WSCUnInstallNameSpaceEx2(WS_GUID *id, DWORD flags)
{
    if (flags) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    return tt_WSCUnInstallNameSpace(id);
}
static WINAPI int tt_WSCInstallProviderEx(WS_GUID *id, const WCHAR *path, void *info, DWORD n, int *err, DWORD flags, void *reserved)
{
    (void)reserved;
    if (flags) { if (err && user_writable(err, sizeof *err)) *err = WSAEINVAL; return SOCKET_ERROR; }
    return tt_WSCInstallProvider(id, path, info, n, err);
}
static WINAPI int tt_WSCSetProviderInfo(WS_GUID *id, int type, BYTE *info, size_t size, DWORD flags, int *err)
{
    (void)type; (void)info; (void)size;
    auto set_err = [&](int e) { if (err && user_writable(err, sizeof *err)) *err = e; };
    if (!id || !user_readable(id, sizeof *id) || flags) { set_err(WSAEINVAL); return SOCKET_ERROR; }
    return wsc_denied(err);
}
static WINAPI int tt_WSCUpdateProviderEx(WS_GUID *id, const WCHAR *path, void *info, DWORD n, int *err, DWORD flags)
{
    if (flags) { if (err && user_writable(err, sizeof *err)) *err = WSAEINVAL; return SOCKET_ERROR; }
    return tt_WSCUpdateProvider(id, path, info, n, err);
}
static WINAPI int tt_WSCWriteProviderOrderEx(DWORD *entries, DWORD n, DWORD flags)
{
    if (flags) return WSAEINVAL;
    return tt_WSCWriteProviderOrder(entries, n);
}

#if TT_64
static WINAPI int tt_WSCDeinstallProvider32(WS_GUID *id, int *err) { return tt_WSCDeinstallProvider(id, err); }
static WINAPI int tt_WSCEnableNSProvider32(WS_GUID *id, BOOL enable) { return tt_WSCEnableNSProvider(id, enable); }
static WINAPI int tt_WSCEnumNameSpaceProviders32(DWORD *len, void *buf) { return enum_ns(len, buf, true); }
static WINAPI int tt_WSCEnumNameSpaceProvidersEx32(DWORD *len, void *buf) { return enum_ns_ex(len, buf, true); }
static WINAPI int tt_WSCGetProviderInfo32(WS_GUID *id, int type, BYTE *info, size_t *size, DWORD flags, int *err)
{ return tt_WSCGetProviderInfo(id, type, info, size, flags, err); }
static WINAPI int tt_WSCGetProviderPath32(WS_GUID *id, WCHAR *path, int *len, int *err)
{ return tt_WPUGetProviderPathEx(id, path, len, err, 0); }
static WINAPI int tt_WSCInstallNameSpace32(WCHAR *ident, WCHAR *path, DWORD ns, DWORD ver, WS_GUID *id)
{ return tt_WSCInstallNameSpace(ident, path, ns, ver, id); }
static WINAPI int tt_WSCInstallNameSpaceEx32(WCHAR *ident, WCHAR *path, DWORD ns, DWORD ver, WS_GUID *id, WS_BLOB *blob)
{ return tt_WSCInstallNameSpaceEx(ident, path, ns, ver, id, blob); }
static WINAPI int tt_WSCInstallProviderAndChains64_32(WS_GUID *id, const WCHAR *path, const WCHAR *path32, const WCHAR *lsp_name,
                                                      DWORD service_flags, void *info, DWORD n, DWORD *cat_id, int *err)
{
    (void)path32; (void)lsp_name; (void)service_flags;
    if (cat_id && user_writable(cat_id, sizeof *cat_id)) *cat_id = 0;
    return tt_WSCInstallProvider(id, path, info, n, err);
}
static WINAPI int tt_WSCSetProviderInfo32(WS_GUID *id, int type, BYTE *info, size_t size, DWORD flags, int *err)
{ return tt_WSCSetProviderInfo(id, type, info, size, flags, err); }
static WINAPI int tt_WSCUnInstallNameSpace32(WS_GUID *id) { return tt_WSCUnInstallNameSpace(id); }
static WINAPI int tt_WSCUpdateProvider32(WS_GUID *id, const WCHAR *path, void *info, DWORD n, int *err)
{ return tt_WSCUpdateProvider(id, path, info, n, err); }
static WINAPI int tt_WSCWriteNameSpaceOrder32(WS_GUID *ids, DWORD n) { return tt_WSCWriteNameSpaceOrder(ids, n); }
static WINAPI int tt_WSCWriteProviderOrder32(DWORD *entries, DWORD n) { return tt_WSCWriteProviderOrder(entries, n); }
#endif

/* mswsock GetSocketErrorMessageW, MigrateWinsockConfigurationEx, and Tcpip4/Tcpip6 Windows Sockets Helpers (WSH) */
static WINAPI WCHAR *tt_GetSocketErrorMessageW(DWORD err)
{
    typedef DWORD (WINAPI *fm_t)(DWORD, const void *, DWORD, DWORD, WCHAR *, DWORD, void *);
    static void *fm_slot;
    auto fm = (fm_t)tt_cached_builtin(&fm_slot, "kernel32", "FormatMessageW");
    if (fm) {
        WCHAR *msg = nullptr;
        if (fm(0x1100u /* ALLOCATE_BUFFER | FROM_SYSTEM */, nullptr, err, 0, (WCHAR *)&msg, 0, nullptr) && msg)
            return msg;
    }
    char buf[64];
    snprintf(buf, sizeof buf, "Winsock error %u", (unsigned)err);
    size_t n = strlen(buf);
    WCHAR *out = (WCHAR *)tt_local_alloc((n + 1) * sizeof(WCHAR), false);
    if (!out) return nullptr;
    for (size_t i = 0; i <= n; i++) out[i] = (WCHAR)(unsigned char)buf[i];
    return out;
}
static WINAPI DWORD tt_MigrateWinsockConfigurationEx(DWORD *ctx, DWORD r1, DWORD r2, DWORD r3, DWORD r4)
{
    (void)r4;
    if (!ctx && r3 != 0) return ERROR_INVALID_PARAMETER;
    return tt_MigrateWinsockConfiguration(ctx, r1, r2);
}

namespace {
struct WshMappingTriple { DWORD af, type, proto; };
struct WshMapping { DWORD Rows, Columns; WshMappingTriple Mapping[1]; };
struct WshSockaddrInfo { int AddressInfo, EndpointInfo; };
struct WshOpenCtx { uint32_t magic; int af, type, proto; };
struct WshUnicodeString { uint16_t Length, MaximumLength; WCHAR *Buffer; };
pthread_mutex_t g_wsh_ctx_mu = PTHREAD_MUTEX_INITIALIZER;
std::vector<WshOpenCtx *> *g_wsh_ctxs;

template <bool V6>
int wsh_addr_to_str(void *sa, DWORD salen, void *pi, WCHAR *out, DWORD *outlen)
{
    typedef int (WINAPI *fn_t)(void *, DWORD, void *, WCHAR *, DWORD *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "ws2_32", "WSAAddressToStringW");
    if (!fn) return WSAEOPNOTSUPP;
    return fn(sa, salen, pi, out, outlen) == 0 ? 0 : (wsa_error ? wsa_error : WSAEINVAL);
}
template <bool V6>
int wsh_str_to_addr(WCHAR *str, DWORD af, void *pi, void *sa, int *salen)
{
    typedef int (WINAPI *fn_t)(WCHAR *, int, void *, void *, int *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "ws2_32", "WSAStringToAddressW");
    if (!fn) return WSAEOPNOTSUPP;
    int use_af = af ? (int)af : (V6 ? WS_AF_INET6 : AF_INET);
    return fn(str, use_af, pi, sa, salen) == 0 ? 0 : (wsa_error ? wsa_error : WSAEINVAL);
}
template <bool V6>
int wsh_enum_protocols(const int *protos, void *key, void *buf, DWORD *len)
{
    (void)key;
    if (!len || !user_writable(len, sizeof *len)) { set_wsa(WSAEFAULT); return -1; }
    WSAPROTOCOL_INFOW_ all[TT_WS2_PROTO_COUNT]; DWORD al = sizeof all;
    int n_all = fill_protocols(protos, all, &al);
    if (n_all < 0) return 0;
    int want_af = V6 ? WS_AF_INET6 : AF_INET;
    std::vector<WSAPROTOCOL_INFOW_> kept;
    for (int i = 0; i < n_all; i++) if (all[i].iAddressFamily == want_af) kept.push_back(all[i]);
    DWORD ssize = 256 * 2;
    DWORD need = (DWORD)kept.size() * (DWORD)(sizeof(WS_PROTOCOL_INFO) + ssize);
    if (!buf || *len < need || !user_writable(buf, need)) { *len = need; set_wsa(buf ? WSAENOBUFS : WSAEFAULT); return -1; }
    WS_PROTOCOL_INFO *pi = (WS_PROTOCOL_INFO *)buf;
    char *str = (char *)(pi + kept.size());
    for (size_t i = 0; i < kept.size(); i++, str += ssize) {
        pi[i].dwServiceFlags = kept[i].dwServiceFlags1 & 0x7FFu;
        pi[i].iAddressFamily = kept[i].iAddressFamily;
        pi[i].iMaxSockAddr = kept[i].iMaxSockAddr; pi[i].iMinSockAddr = kept[i].iMinSockAddr;
        pi[i].iSocketType = kept[i].iSocketType; pi[i].iProtocol = kept[i].iProtocol;
        pi[i].dwMessageSize = kept[i].dwMessageSize;
        memcpy(str, kept[i].szProtocol, ssize);
        pi[i].lpProtocol = str;
    }
    *len = need;
    return (int)kept.size();
}
template <bool V6>
int wsh_get_wildcard(void *ctx, void *sa, int *len)
{
    (void)ctx;
    int need = V6 ? (int)sizeof(struct sockaddr_in6) : (int)sizeof(struct sockaddr_in);
    if (!len || !user_writable(len, sizeof *len)) return WSAEFAULT;
    if (!sa || *len < need || !user_writable(sa, (size_t)need)) { *len = need; return WSAENOBUFS; }
    memset(sa, 0, (size_t)need);
    uint16_t fam = V6 ? (uint16_t)WS_AF_INET6 : (uint16_t)AF_INET;
    memcpy(sa, &fam, 2);
    *len = need;
    return 0;
}
template <bool V6>
int wsh_get_provider_guid(const WCHAR *name, WS_GUID *out)
{
    static const WS_GUID g4 = { 0xE70F1AA0, 0xAB8B, 0x11CF, { 0x8C, 0xA3, 0x00, 0x80, 0x5F, 0x48, 0xA1, 0x92 } };
    static const WS_GUID g6 = { 0xF9EAB0C0, 0x26D4, 0x11D0, { 0xBB, 0xBF, 0x00, 0xAA, 0x00, 0x6C, 0x34, 0xE4 } };
    if (!out || !user_writable(out, sizeof *out)) return WSAEFAULT;
    if (!name) return WSAEINVAL;
    std::u16string wname;
    if (!tt_peek_guest_wstr(name, wname)) return WSAEFAULT;
    constexpr std::string_view want = V6 ? "Tcpip6" : "Tcpip";
    if (wname.size() != want.size() || !tt_u16_ascii_ieq(reinterpret_cast<const WCHAR *>(wname.data()), wname.size(), want))
        return WSAEINVAL;
    *out = V6 ? g6 : g4;
    return 0;
}
template <bool V6>
int wsh_get_sockaddr_type(const void *sa, DWORD len, WshSockaddrInfo *info)
{
    if (!sa || !info || !user_writable(info, sizeof *info)) return WSAEFAULT;
    DWORD need = V6 ? (DWORD)sizeof(struct sockaddr_in6) : (DWORD)sizeof(struct sockaddr_in);
    if (len < need || !user_readable(sa, need)) return WSAEFAULT;
    if constexpr (!V6) {
        struct sockaddr_in s4; memcpy(&s4, sa, sizeof s4);
        if (s4.sin_family != AF_INET) return WSAEAFNOSUPPORT;
        uint32_t ip = ntohl(s4.sin_addr.s_addr);
        info->AddressInfo = ip == 0 ? 1 /* Wildcard */ : ip == 0xFFFFFFFFu ? 2 /* Broadcast */ : (ip >> 24) == 127 ? 3 /* Loopback */ : 0;
        uint16_t port = ntohs(s4.sin_port);
        info->EndpointInfo = port == 0 ? 1 : port < 1024 ? 2 : 0;
    } else {
        struct sockaddr_in6 s6; memcpy(&s6, sa, sizeof s6);
        if (s6.sin6_family != WS_AF_INET6) return WSAEAFNOSUPPORT;
        bool all0 = true, lo = true;
        for (int i = 0; i < 16; i++) { if (s6.sin6_addr.s6_addr[i]) all0 = false; if (s6.sin6_addr.s6_addr[i] != (i == 15 ? 1 : 0)) lo = false; }
        info->AddressInfo = all0 ? 1 : lo ? 3 : 0;
        uint16_t port = ntohs(s6.sin6_port);
        info->EndpointInfo = port == 0 ? 1 : port < 1024 ? 2 : 0;
    }
    return 0;
}
template <bool V6>
DWORD wsh_get_mapping(WshMapping *buf, DWORD len)
{
    constexpr DWORD af = V6 ? WS_AF_INET6 : AF_INET;
    static const WshMappingTriple rows[4] = {
        { af, SOCK_STREAM, IPPROTO_TCP }, { af, SOCK_STREAM, 0 },
        { af, SOCK_DGRAM, IPPROTO_UDP }, { af, SOCK_DGRAM, 0 }
    };
    DWORD need = (DWORD)(offsetof(WshMapping, Mapping) + sizeof(rows));
    if (buf && len >= need && user_writable(buf, need)) {
        buf->Rows = 4; buf->Columns = 3;
        memcpy(buf->Mapping, rows, sizeof rows);
    }
    return need;
}
template <bool V6>
int wsh_get_wsa_protocol_info(const WCHAR *name, WSAPROTOCOL_INFOW_ **out, DWORD *cnt)
{
    (void)name;
    if (!out || !cnt || !user_writable(out, sizeof *out) || !user_writable(cnt, sizeof *cnt)) return WSAEFAULT;
    struct Holder {
        WSAPROTOCOL_INFOW_ info[2];
        Holder() {
            int af = V6 ? AF_INET6 : AF_INET;
            protocol_info(&info[0], af, SOCK_STREAM, IPPROTO_TCP);
            protocol_info(&info[1], af, SOCK_DGRAM, IPPROTO_UDP);
        }
    };
    static Holder h;
    *out = h.info;
    *cnt = 2;
    return 0;
}
template <bool V6>
int wsh_open_socket2(int *af, int *type, int *proto, DWORD group, DWORD flags, WshUnicodeString *dev, void **ctx, DWORD *events)
{
    (void)group; (void)flags;
    if (!af || !type || !proto || !dev || !ctx || !events) return WSAEFAULT;
    if (!user_writable(af, sizeof *af) || !user_writable(type, sizeof *type) || !user_writable(proto, sizeof *proto) ||
        !user_writable(dev, sizeof *dev) || !user_writable(ctx, sizeof *ctx) || !user_writable(events, sizeof *events))
        return WSAEFAULT;
    int want_af = V6 ? WS_AF_INET6 : AF_INET;
    if (*af != want_af) return WSAEAFNOSUPPORT;
    if (*type != SOCK_STREAM && *type != SOCK_DGRAM && *type != SOCK_RAW) return WSAESOCKTNOSUPPORT;
    if (*proto == 0) *proto = (*type == SOCK_DGRAM) ? IPPROTO_UDP : IPPROTO_TCP;
    auto *c = new (std::nothrow) WshOpenCtx{ 0x57534843u, *af, *type, *proto };
    if (!c) return WSAENOBUFS;
    pthread_mutex_lock(&g_wsh_ctx_mu);
    if (!g_wsh_ctxs) g_wsh_ctxs = new (std::nothrow) std::vector<WshOpenCtx *>;
    if (!g_wsh_ctxs) { pthread_mutex_unlock(&g_wsh_ctx_mu); delete c; return WSAENOBUFS; }
    if (!tt::try_vec_grow(*g_wsh_ctxs, g_wsh_ctxs->size() + 1u)) {
        pthread_mutex_unlock(&g_wsh_ctx_mu);
        delete c;
        return WSAENOBUFS;
    }
    g_wsh_ctxs->push_back(c);
    pthread_mutex_unlock(&g_wsh_ctx_mu);
    static const char16_t d_tcp4[] = u"\\Device\\Tcp", d_udp4[] = u"\\Device\\Udp";
    static const char16_t d_tcp6[] = u"\\Device\\Tcp6", d_udp6[] = u"\\Device\\Udp6";
    const char16_t *dn = V6 ? (*type == SOCK_DGRAM ? d_udp6 : d_tcp6) : (*type == SOCK_DGRAM ? d_udp4 : d_tcp4);
    size_t n = 0; while (dn[n]) n++;
    dev->Buffer = (WCHAR *)dn;
    dev->Length = (uint16_t)(n * 2);
    dev->MaximumLength = (uint16_t)((n + 1) * 2);
    *ctx = c;
    *events = 0;
    return 0;
}
template <bool V6>
int wsh_notify(void *ctx, SOCKET s, HANDLE tdi_addr, HANDLE tdi_conn, DWORD ev)
{
    (void)s; (void)tdi_addr; (void)tdi_conn;
    if (!ctx) return WSAEINVAL;
    if (ev == 0x80u /* WSH_NOTIFY_CLOSE */) {
        WshOpenCtx *found = nullptr;
        pthread_mutex_lock(&g_wsh_ctx_mu);
        if (g_wsh_ctxs) {
            for (size_t i = 0; i < g_wsh_ctxs->size(); i++) {
                if ((*g_wsh_ctxs)[i] == ctx) {
                    found = (*g_wsh_ctxs)[i];
                    g_wsh_ctxs->erase(g_wsh_ctxs->begin() + (long)i);
                    break;
                }
            }
        }
        pthread_mutex_unlock(&g_wsh_ctx_mu);
        if (found) { tt::kill_magic(found->magic); delete found; }
    }
    return 0;
}
template <bool V6>
int wsh_get_sock_info(void *ctx, SOCKET s, HANDLE a, HANDLE cn, int lv, int opt, char *v, int *l)
{
    (void)a; (void)cn;
    if (!ctx) return WSAEINVAL;
    if (!l || !user_writable(l, sizeof *l)) return WSAEFAULT;
    int cap = 0;
    tt_read_once(cap, l);
    if (cap < 0) return WSAEFAULT;
    if (cap > 0 && (!v || !user_writable(v, (size_t)cap))) return WSAEFAULT;
    if (lv == 0xFFFF /* SOL_SOCKET */ && opt == 0x700B /* SO_CONTEXT */) {
        if (cap < 12) { *l = 12; return WSAENOBUFS; }
        int triple[3] = { V6 ? WS_AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP };
        pthread_mutex_lock(&g_wsh_ctx_mu);
        if (g_wsh_ctxs) {
            for (WshOpenCtx *e : *g_wsh_ctxs) {
                if (e == ctx) { triple[0] = e->af; triple[1] = e->type; triple[2] = e->proto; break; }
            }
        }
        pthread_mutex_unlock(&g_wsh_ctx_mu);
        memcpy(v, triple, 12);
        *l = 12;
        return 0;
    }
    typedef int (WINAPI *fn_t)(SOCKET, int, int, char *, int *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "ws2_32", "getsockopt");
    if (!fn) return WSAENOPROTOOPT;
    int prev = wsa_error;
    int rc = fn(s, lv, opt, v, l);
    int err = rc == 0 ? 0 : (wsa_error ? wsa_error : WSAENOPROTOOPT);
    wsa_error = prev;
    return err;
}
template <bool V6>
int wsh_set_sock_info(void *ctx, SOCKET s, HANDLE a, HANDLE cn, int lv, int opt, char *v, int l)
{
    (void)a; (void)cn;
    if (!ctx) return WSAEINVAL;
    if (l < 0 || (l > 0 && (!v || !user_readable(v, (size_t)l)))) return WSAEFAULT;
    if (lv == 0xFFFF /* SOL_SOCKET */ && opt == 0x700B /* SO_CONTEXT */) {
        if (l < 12) return WSAEINVAL;
        int triple[3] = {};
        memcpy(triple, v, 12);
        pthread_mutex_lock(&g_wsh_ctx_mu);
        if (g_wsh_ctxs) {
            for (WshOpenCtx *e : *g_wsh_ctxs) {
                if (e == ctx) { e->af = triple[0]; e->type = triple[1]; e->proto = triple[2]; break; }
            }
        }
        pthread_mutex_unlock(&g_wsh_ctx_mu);
        return 0;
    }
    typedef int (WINAPI *fn_t)(SOCKET, int, int, const char *, int);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "ws2_32", "setsockopt");
    if (!fn) return WSAENOPROTOOPT;
    int prev = wsa_error;
    int rc = fn(s, lv, opt, v, l);
    int err = rc == 0 ? 0 : (wsa_error ? wsa_error : WSAENOPROTOOPT);
    wsa_error = prev;
    return err;
}
template <bool V6>
int wsh_ioctl(void *ctx, SOCKET s, HANDLE a, HANDLE cn, DWORD code, void *in, DWORD inl, void *out, DWORD outl, DWORD *ret, WSAOV *ov, void *cb, int *comp)
{
    (void)a; (void)cn;
    if (!ctx) return WSAEINVAL;
    if (comp && !user_writable(comp, sizeof *comp)) return WSAEFAULT;
    if (comp) *comp = 1;
    typedef int (WINAPI *fn_t)(SOCKET, DWORD, void *, DWORD, void *, DWORD, DWORD *, WSAOV *, void *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "ws2_32", "WSAIoctl");
    if (!fn) return WSAEOPNOTSUPP;
    int prev = wsa_error;
    int rc = fn(s, code, in, inl, out, outl, ret, ov, cb);
    int err = rc == 0 ? 0 : (wsa_error ? wsa_error : WSAEOPNOTSUPP);
    wsa_error = prev;
    if (err == WSA_IO_PENDING && comp) *comp = 0;
    return err;
}
template <bool V6>
int wsh_join_leaf(void *ctx, SOCKET s, HANDLE a, HANDLE cn, void *lc, SOCKET ls, void *sa, DWORD sl, void *cd, void *ced, void *sq, void *gq, DWORD fl)
{
    (void)a; (void)cn; (void)lc; (void)ls;
    if (!ctx) return WSAEINVAL;
    DWORD need = V6 ? (DWORD)sizeof(struct sockaddr_in6) : (DWORD)sizeof(struct sockaddr_in);
    if (!sa || sl < need || !user_readable(sa, need)) return WSAEFAULT;
    uint16_t fam = 0;
    memcpy(&fam, sa, sizeof fam);
    if (fam != (V6 ? (uint16_t)WS_AF_INET6 : (uint16_t)AF_INET)) return WSAEAFNOSUPPORT;
    int prev = wsa_error;
    SOCKET rc = tt_WSAJoinLeaf(s, sa, (int)sl, cd, ced, sq, gq, fl);
    int err = (rc != INVALID_SOCKET) ? 0 : (wsa_error ? wsa_error : WSAEOPNOTSUPP);
    wsa_error = prev;
    return err;
}
} // namespace

static WINAPI int tt_Tcpip4_WSHAddressToString(void *a, DWORD l, void *p, WCHAR *s, DWORD *sl) { return wsh_addr_to_str<false>(a, l, p, s, sl); }
static WINAPI int tt_Tcpip4_WSHEnumProtocols(const int *p, void *k, void *b, DWORD *l) { return wsh_enum_protocols<false>(p, k, b, l); }
static WINAPI int tt_Tcpip4_WSHGetBroadcastSockaddr(void *ctx, void *sa, int *len)
{
    (void)ctx;
    int need = (int)sizeof(struct sockaddr_in);
    if (!len || !user_writable(len, sizeof *len)) return WSAEFAULT;
    if (!sa || *len < need || !user_writable(sa, (size_t)need)) { *len = need; return WSAENOBUFS; }
    struct sockaddr_in s4 = {}; s4.sin_family = AF_INET; s4.sin_addr.s_addr = 0xFFFFFFFFu;
    memcpy(sa, &s4, sizeof s4);
    *len = need;
    return 0;
}
static WINAPI int tt_Tcpip4_WSHGetProviderGuid(const WCHAR *n, WS_GUID *g) { return wsh_get_provider_guid<false>(n, g); }
static WINAPI int tt_Tcpip4_WSHGetSockaddrType(const void *a, DWORD l, WshSockaddrInfo *i) { return wsh_get_sockaddr_type<false>(a, l, i); }
static WINAPI int tt_Tcpip4_WSHGetSocketInformation(void *c, SOCKET s, HANDLE a, HANDLE cn, int lv, int opt, char *v, int *l)
{ return wsh_get_sock_info<false>(c, s, a, cn, lv, opt, v, l); }
static WINAPI int tt_Tcpip4_WSHGetWSAProtocolInfo(const WCHAR *n, WSAPROTOCOL_INFOW_ **i, DWORD *c) { return wsh_get_wsa_protocol_info<false>(n, i, c); }
static WINAPI int tt_Tcpip4_WSHGetWildcardSockaddr(void *c, void *a, int *l) { return wsh_get_wildcard<false>(c, a, l); }
static WINAPI DWORD tt_Tcpip4_WSHGetWinsockMapping(WshMapping *b, DWORD l) { return wsh_get_mapping<false>(b, l); }
static WINAPI int tt_Tcpip4_WSHIoctl(void *c, SOCKET s, HANDLE a, HANDLE cn, DWORD code, void *in, DWORD inl, void *out, DWORD outl, DWORD *ret, WSAOV *ov, void *cb, int *comp)
{ return wsh_ioctl<false>(c, s, a, cn, code, in, inl, out, outl, ret, ov, cb, comp); }
static WINAPI int tt_Tcpip4_WSHJoinLeaf(void *c, SOCKET s, HANDLE a, HANDLE cn, void *lc, SOCKET ls, void *sa, DWORD sl, void *cd, void *ced, void *sq, void *gq, DWORD fl)
{ return wsh_join_leaf<false>(c, s, a, cn, lc, ls, sa, sl, cd, ced, sq, gq, fl); }
static WINAPI int tt_Tcpip4_WSHNotify(void *c, SOCKET s, HANDLE a, HANDLE cn, DWORD ev) { return wsh_notify<false>(c, s, a, cn, ev); }
static WINAPI int tt_Tcpip4_WSHOpenSocket(int *af, int *t, int *p, WshUnicodeString *d, void **c, DWORD *ev) { return wsh_open_socket2<false>(af, t, p, 0, 0, d, c, ev); }
static WINAPI int tt_Tcpip4_WSHOpenSocket2(int *af, int *t, int *p, DWORD g, DWORD f, WshUnicodeString *d, void **c, DWORD *ev) { return wsh_open_socket2<false>(af, t, p, g, f, d, c, ev); }
static WINAPI int tt_Tcpip4_WSHSetSocketInformation(void *c, SOCKET s, HANDLE a, HANDLE cn, int lv, int opt, char *v, int l)
{ return wsh_set_sock_info<false>(c, s, a, cn, lv, opt, v, l); }
static WINAPI int tt_Tcpip4_WSHStringToAddress(WCHAR *s, DWORD af, void *p, void *a, int *l) { return wsh_str_to_addr<false>(s, af, p, a, l); }

static WINAPI int tt_Tcpip6_WSHAddressToString(void *a, DWORD l, void *p, WCHAR *s, DWORD *sl) { return wsh_addr_to_str<true>(a, l, p, s, sl); }
static WINAPI int tt_Tcpip6_WSHEnumProtocols(const int *p, void *k, void *b, DWORD *l) { return wsh_enum_protocols<true>(p, k, b, l); }
static WINAPI int tt_Tcpip6_WSHGetProviderGuid(const WCHAR *n, WS_GUID *g) { return wsh_get_provider_guid<true>(n, g); }
static WINAPI TT_NOSP int tt_Tcpip6_WSHGetSockaddrType(const void *a, DWORD l, WshSockaddrInfo *i) { return wsh_get_sockaddr_type<true>(a, l, i); }
static WINAPI int tt_Tcpip6_WSHGetSocketInformation(void *c, SOCKET s, HANDLE a, HANDLE cn, int lv, int opt, char *v, int *l)
{ return wsh_get_sock_info<true>(c, s, a, cn, lv, opt, v, l); }
static WINAPI int tt_Tcpip6_WSHGetWSAProtocolInfo(const WCHAR *n, WSAPROTOCOL_INFOW_ **i, DWORD *c) { return wsh_get_wsa_protocol_info<true>(n, i, c); }
static WINAPI int tt_Tcpip6_WSHGetWildcardSockaddr(void *c, void *a, int *l) { return wsh_get_wildcard<true>(c, a, l); }
static WINAPI DWORD tt_Tcpip6_WSHGetWinsockMapping(WshMapping *b, DWORD l) { return wsh_get_mapping<true>(b, l); }
static WINAPI int tt_Tcpip6_WSHIoctl(void *c, SOCKET s, HANDLE a, HANDLE cn, DWORD code, void *in, DWORD inl, void *out, DWORD outl, DWORD *ret, WSAOV *ov, void *cb, int *comp)
{ return wsh_ioctl<true>(c, s, a, cn, code, in, inl, out, outl, ret, ov, cb, comp); }
static WINAPI int tt_Tcpip6_WSHJoinLeaf(void *c, SOCKET s, HANDLE a, HANDLE cn, void *lc, SOCKET ls, void *sa, DWORD sl, void *cd, void *ced, void *sq, void *gq, DWORD fl)
{ return wsh_join_leaf<true>(c, s, a, cn, lc, ls, sa, sl, cd, ced, sq, gq, fl); }
static WINAPI int tt_Tcpip6_WSHNotify(void *c, SOCKET s, HANDLE a, HANDLE cn, DWORD ev) { return wsh_notify<true>(c, s, a, cn, ev); }
static WINAPI int tt_Tcpip6_WSHOpenSocket(int *af, int *t, int *p, WshUnicodeString *d, void **c, DWORD *ev) { return wsh_open_socket2<true>(af, t, p, 0, 0, d, c, ev); }
static WINAPI int tt_Tcpip6_WSHOpenSocket2(int *af, int *t, int *p, DWORD g, DWORD f, WshUnicodeString *d, void **c, DWORD *ev) { return wsh_open_socket2<true>(af, t, p, g, f, d, c, ev); }
static WINAPI int tt_Tcpip6_WSHSetSocketInformation(void *c, SOCKET s, HANDLE a, HANDLE cn, int lv, int opt, char *v, int l)
{ return wsh_set_sock_info<true>(c, s, a, cn, lv, opt, v, l); }
static WINAPI int tt_Tcpip6_WSHStringToAddress(WCHAR *s, DWORD af, void *p, void *a, int *l) { return wsh_str_to_addr<true>(s, af, p, a, l); }

TT_EXPORTS("ws2_32", ws2_32_ws1, TT_X(WSALookupServiceBeginW), TT_X(WSALookupServiceNextW), TT_X(WSALookupServiceEnd),
    TT_X(WSAEnumNameSpaceProvidersW), TT_X(WSASetServiceW), TT_X(WSANSPIoctl), TT_X(WSASetBlockingHook), TT_X(WSAUnhookBlockingHook),
    TT_X(WSACancelBlockingCall), TT_X(WSAIsBlocking), TT_X(WSApSetPostRoutine), TT_X(WEP), TT_X(WSAHtonl), TT_X(WSANtohl), TT_X(GetNameInfoW),
    TT_X(WSAEnumProtocolsA), TT_X(WSADuplicateSocketA), TT_X(WSALookupServiceBeginA), TT_X(WSALookupServiceNextA), TT_X(WSAEnumNameSpaceProvidersA),
    TT_X(WSASetServiceA), TT_X(WSASendDisconnect), TT_X(WSARecvDisconnect), TT_X(WSAConnectByNameA), TT_X(WSAConnectByNameW),
    TT_X(WSCDeinstallProvider), TT_X(WSCInstallProvider), TT_X(WSCInstallProvider64_32), TT_X(WSCInstallNameSpace), TT_X(WSCUnInstallNameSpace),
    TT_X(WSCEnableNSProvider), TT_X(WSCWriteProviderOrder), TT_X(WSCWriteNameSpaceOrder), TT_X(WSCUpdateProvider), TT_X(WSCSetApplicationCategory), TT_X(WSCGetApplicationCategory),
    TT_X(WSCEnumProtocols32), TT_X(WSCGetProviderInfo), TT_X(WSAInstallServiceClassW), TT_X(WSAInstallServiceClassA), TT_X(WSARemoveServiceClass),
    TT_X(WSAGetServiceClassNameByClassIdW), TT_X(WSAGetServiceClassNameByClassIdA), TT_X(WSAGetServiceClassInfoW), TT_X(WSAGetServiceClassInfoA),
    TT_X(WSAProviderConfigChange), TT_X(WPUCompleteOverlappedRequest), TT_X(WSAGetQOSByName), TT_X(WSAJoinLeaf),
    TT_X(SetAddrInfoExA), TT_X(SetAddrInfoExW), TT_X(WPUGetProviderPathEx), TT_X(WSAAdvertiseProvider), TT_X(WSAConnectByList),
    TT_X(WSAEnumNameSpaceProvidersExA), TT_X(WSAEnumNameSpaceProvidersExW), TT_X(WSAProviderCompleteAsyncCall), TT_X(WSAUnadvertiseProvider),
    TT_X(WSCDeinstallProviderEx), TT_X(WSCEnumProtocolsEx), TT_X(WSCGetApplicationCategoryEx), TT_X(WSCInstallNameSpaceEx),
    TT_X(WSCInstallNameSpaceEx2), TT_X(WSCInstallProviderEx), TT_X(WSCSetApplicationCategoryEx), TT_X(WSCSetProviderInfo),
    TT_X(WSCUnInstallNameSpaceEx2), TT_X(WSCUpdateProviderEx), TT_X(WSCWriteProviderOrderEx))
#if TT_64
TT_EXPORTS("ws2_32", ws2_32_wsc32,
    TT_X(WSCDeinstallProvider32), TT_X(WSCEnableNSProvider32), TT_X(WSCEnumNameSpaceProviders32), TT_X(WSCEnumNameSpaceProvidersEx32),
    TT_X(WSCGetProviderInfo32), TT_X(WSCGetProviderPath32), TT_X(WSCInstallNameSpace32), TT_X(WSCInstallNameSpaceEx32),
    TT_X(WSCInstallProviderAndChains64_32), TT_X(WSCSetProviderInfo32), TT_X(WSCUnInstallNameSpace32), TT_X(WSCUpdateProvider32),
    TT_X(WSCWriteNameSpaceOrder32), TT_X(WSCWriteProviderOrder32))
#endif
TT_EXPORTS("mswsock", mswsock_ws1, TT_X(EnumProtocolsA), TT_X(EnumProtocolsW), TT_X(GetAddressByNameA), TT_X(GetAddressByNameW), TT_X(GetTypeByNameA),
    TT_X(GetTypeByNameW), TT_X(GetNameByTypeA), TT_X(GetNameByTypeW), TT_X(GetServiceA), TT_X(GetServiceW), TT_X(SetServiceA), TT_X(SetServiceW),
    TT_X(NPLoadNameSpaces), TT_X(dn_expand), TT_X(rcmd), TT_X(rexec), TT_X(rresvport), TT_X(s_perror), TT_X(sethostname), TT_X(getnetbyname),
    TT_X(inet_network), TT_X(NSPStartup), TT_X(WSPStartup), TT_X(MigrateWinsockConfiguration), TT_X(ServiceMain), TT_X(StartWsdpService),
    TT_X(StopWsdpService), TT_X(SvchostPushServiceGlobals),
    TT_X(GetSocketErrorMessageW), TT_X(MigrateWinsockConfigurationEx),
    TT_X(Tcpip4_WSHAddressToString), TT_X(Tcpip4_WSHEnumProtocols), TT_X(Tcpip4_WSHGetBroadcastSockaddr), TT_X(Tcpip4_WSHGetProviderGuid),
    TT_X(Tcpip4_WSHGetSockaddrType), TT_X(Tcpip4_WSHGetSocketInformation), TT_X(Tcpip4_WSHGetWSAProtocolInfo), TT_X(Tcpip4_WSHGetWildcardSockaddr),
    TT_X(Tcpip4_WSHGetWinsockMapping), TT_X(Tcpip4_WSHIoctl), TT_X(Tcpip4_WSHJoinLeaf), TT_X(Tcpip4_WSHNotify), TT_X(Tcpip4_WSHOpenSocket),
    TT_X(Tcpip4_WSHOpenSocket2), TT_X(Tcpip4_WSHSetSocketInformation), TT_X(Tcpip4_WSHStringToAddress),
    TT_X(Tcpip6_WSHAddressToString), TT_X(Tcpip6_WSHEnumProtocols), TT_X(Tcpip6_WSHGetProviderGuid), TT_X(Tcpip6_WSHGetSockaddrType),
    TT_X(Tcpip6_WSHGetSocketInformation), TT_X(Tcpip6_WSHGetWSAProtocolInfo), TT_X(Tcpip6_WSHGetWildcardSockaddr), TT_X(Tcpip6_WSHGetWinsockMapping),
    TT_X(Tcpip6_WSHIoctl), TT_X(Tcpip6_WSHJoinLeaf), TT_X(Tcpip6_WSHNotify), TT_X(Tcpip6_WSHOpenSocket), TT_X(Tcpip6_WSHOpenSocket2),
    TT_X(Tcpip6_WSHSetSocketInformation), TT_X(Tcpip6_WSHStringToAddress))
/* wshtcpip: WinSock Helper DLL for TCP/IP (S148-RP-17) */
TT_EXPORTS("wshtcpip", wshtcpip_wsh,
    { "WSHAddressToString", (void *)tt_Tcpip4_WSHAddressToString },
    { "WSHEnumProtocols", (void *)tt_Tcpip4_WSHEnumProtocols },
    { "WSHGetBroadcastSockaddr", (void *)tt_Tcpip4_WSHGetBroadcastSockaddr },
    { "WSHGetProviderGuid", (void *)tt_Tcpip4_WSHGetProviderGuid },
    { "WSHGetSockaddrType", (void *)tt_Tcpip4_WSHGetSockaddrType },
    { "WSHGetSocketInformation", (void *)tt_Tcpip4_WSHGetSocketInformation },
    { "WSHGetWSAProtocolInfo", (void *)tt_Tcpip4_WSHGetWSAProtocolInfo },
    { "WSHGetWildcardSockaddr", (void *)tt_Tcpip4_WSHGetWildcardSockaddr },
    { "WSHGetWinsockMapping", (void *)tt_Tcpip4_WSHGetWinsockMapping },
    { "WSHIoctl", (void *)tt_Tcpip4_WSHIoctl },
    { "WSHJoinLeaf", (void *)tt_Tcpip4_WSHJoinLeaf },
    { "WSHNotify", (void *)tt_Tcpip4_WSHNotify },
    { "WSHOpenSocket", (void *)tt_Tcpip4_WSHOpenSocket },
    { "WSHOpenSocket2", (void *)tt_Tcpip4_WSHOpenSocket2 },
    { "WSHSetSocketInformation", (void *)tt_Tcpip4_WSHSetSocketInformation },
    { "WSHStringToAddress", (void *)tt_Tcpip4_WSHStringToAddress })
/* wsock32: Winsock 1.1 overrides plus all wsock32 RNR/BSD exports (matching wsock32.spec & ordinals #1100-#1142) */
TT_EXPORTS("wsock32", wsock32_ws1,
    { "setsockopt", (void *)tt_ws1_setsockopt }, { "getsockopt", (void *)tt_ws1_getsockopt }, TT_X(WsControl),
    TT_X(EnumProtocolsA), TT_X(EnumProtocolsW), TT_X(GetAddressByNameA), TT_X(GetAddressByNameW),
    TT_X(GetTypeByNameA), TT_X(GetTypeByNameW), TT_X(GetNameByTypeA), TT_X(GetNameByTypeW),
    TT_X(GetServiceA), TT_X(GetServiceW), TT_X(SetServiceA), TT_X(SetServiceW),
    TT_X(NPLoadNameSpaces), TT_X(dn_expand), TT_X(rcmd), TT_X(rexec), TT_X(rresvport),
    TT_X(s_perror), TT_X(sethostname), TT_X(getnetbyname), TT_X(inet_network))
