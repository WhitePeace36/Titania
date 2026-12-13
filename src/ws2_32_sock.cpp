/* ws2_32_sock.cpp: the BSD-style API, setsockopt/getsockopt, select/poll, WSASend/WSARecv (split from ws2_32.cpp) */
#include "ws2_32_internal.h"
#include <sys/un.h>

/* ---- the BSD-style API */


/* What Windows makes of (family, type, protocol), in the order it checks them: 0 for the type takes the protocol's
 * (none either: TCP, the first protocol entry), an unspecified family with a protocol is IPv4. getaddrinfo without a
 * socket type hands out type 0, and socket(ai_family, ai_socktype, ai_protocol) must work with it (the host refuses
 * type 0). Other families than IPv4/IPv6 are left to the host. Returns 0 or the WSA error. */
static int socket_triple(int *af, int *type, int *proto)
{
    if (!*af && !*proto) return WSAEINVAL;
    if ((unsigned)*type > 5 /* SOCK_SEQPACKET */) return WSAESOCKTNOSUPPORT;
    if (!*af) *af = AF_INET;
    if (*af == 1 /* AF_UNIX */ && *proto != 0) return WSAEPROTONOSUPPORT;
    if (*af != AF_INET /* 2 on Windows too */ && *af != WS_AF_INET6) return 0;
    if ((unsigned)*proto > 255) return WSAEPROTONOSUPPORT;   /* (the host: EINVAL) */
    if (!*type) {
        if (*proto == IPPROTO_UDP) *type = SOCK_DGRAM;
        else if (!*proto || *proto == IPPROTO_TCP) *type = SOCK_STREAM;
        else return WSAEPROTONOSUPPORT;   /* no protocol entry to take the type from */
    }
    return 0;
}
static WINAPI SOCKET tt_WSASocketW(int af, int type, int proto, WSAPROTOCOL_INFOW_ *info, unsigned g, DWORD flags)
{
    if (not_started()) return INVALID_SOCKET;
    (void)g;
    if (info && !user_readable(info, offsetof(WSAPROTOCOL_INFOW_, szProtocol))) { set_wsa(WSAEFAULT); return INVALID_SOCKET; }
    if (info && info->dwProviderReserved) {
        /* WSADuplicateSocket already made the handle in this process (it goes with this
         * WSAPROTOCOL_INFO, which can be used once), whatever af/type/protocol say: FROM_PROTOCOL_INFO
         * or 0 (bug: only all -1 took it, WSASocket(0, 0, 0, &info) made nothing) */
        SOCKET h = (SOCKET)info->dwProviderReserved;
        sref r;
        if (!r.get(h)) { set_wsa(WSAEINVAL); return INVALID_SOCKET; }
        if (!(flags & WSA_FLAG_NO_HANDLE_INHERIT)) tt_handle_set_flags((HANDLE)h, 1, 1);
        info->dwProviderReserved = 0;
        return h;
    }
    if (info) { if (af == -1 || !af) af = info->iAddressFamily; if (type == -1 || !type) type = info->iSocketType; if (proto == -1 || !proto) proto = info->iProtocol; }
    if (info && (af == -1 || !af)) { set_wsa(WSAEAFNOSUPPORT); return INVALID_SOCKET; }   /* a WSAPROTOCOL_INFO that names no family either (observed) */
    if (int e = socket_triple(&af, &type, &proto)) { set_wsa(e); return INVALID_SOCKET; }
    int family = family_from_win(af);
    if (!wsa_started) TT_TRACE("socket() before WSAStartup\n");
    int fd = socket(family, type | SOCK_CLOEXEC | SOCK_NONBLOCK, proto);
    if (fd < 0) { fail(); return INVALID_SOCKET; }
    if (family == AF_INET6) { int on = 1; setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on); }   /* Windows sockets are v6-only by default */
    if (!proto) { socklen_t l = sizeof proto; getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &proto, &l); }
    if (type == SOCK_DGRAM && proto == IPPROTO_UDP && (family == AF_INET || family == AF_INET6)) udp_recverr(fd, family, true);   /* SIO_UDP_CONNRESET is on */
    if (type == SOCK_STREAM && proto == IPPROTO_TCP && (family == AF_INET || family == AF_INET6)) tcp_defaults(fd);
    SOCKET s = sock_handle(fd, family, type, proto, !(flags & WSA_FLAG_NO_HANDLE_INHERIT));
    TT_TRACE("socket(af %d, type %d, proto %d, flags %#x) -> %p fd %d\n", af, type, proto, (unsigned)flags, (void *)s, fd);
    if (s == INVALID_SOCKET) { close(fd); return s; }
    if (!(flags & WSA_FLAG_OVERLAPPED)) { sref r; if (r.get(s)) r.s->sync_io = true; }
    wsa_ok(0);
    return s;
}
static WINAPI SOCKET tt_WSASocketA(int af, int type, int proto, WSAPROTOCOL_INFOW_ *info, unsigned g, DWORD flags)
{
    /* the A layout differs only in szProtocol (at the end): the fields used here are shared */
    return tt_WSASocketW(af, type, proto, info, g, flags);
}
/* SO_OPENTYPE: of the thread, not of a socket (any value for one will do): what kind its socket() makes, 0: overlapped */
static __thread int open_type;
WINAPI SOCKET tt_ws2::tt_socket(int af, int type, int proto) { return tt_WSASocketW(af, type, proto, nullptr, 0, open_type ? 0 : WSA_FLAG_OVERLAPPED); }
static uint32_t emu_key(int level, int opt);
static int emu_get(tt_sock *s, int level, int opt);
struct excl_bind_ent { tt_sock *s; int type, family; bool v6only; uint16_t port; };
static pthread_mutex_t excl_bind_m = PTHREAD_MUTEX_INITIALIZER;
static std::vector<excl_bind_ent> excl_binds;
void tt_ws2::excl_bind_remove(tt_sock *s)
{
    tt::ScopedLock lk(excl_bind_m);
    for (auto it = excl_binds.begin(); it != excl_binds.end(); )
        if (it->s == s) it = excl_binds.erase(it); else ++it;
}
static void excl_bind_add(tt_sock *s, int fd, const sockaddr_storage &ss)
{
    uint16_t port = 0;
    bool wild = false, v6only = true;
    if (ss.ss_family == AF_INET) {
        const auto *a4 = (const sockaddr_in *)&ss;
        wild = (a4->sin_addr.s_addr == 0);
        port = a4->sin_port;
    } else if (ss.ss_family == AF_INET6) {
        const auto *a6 = (const sockaddr_in6 *)&ss;
        wild = IN6_IS_ADDR_UNSPECIFIED(&a6->sin6_addr);
        port = a6->sin6_port;
        int v = 1; socklen_t vl = sizeof v;
        if (!getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v, &vl)) v6only = v != 0;
    }
    if (!wild) return;
    if (!port) {
        sockaddr_storage got = {}; socklen_t gl = sizeof got;
        if (!getsockname(fd, (sockaddr *)&got, &gl)) {
            if (got.ss_family == AF_INET) port = ((sockaddr_in *)&got)->sin_port;
            else if (got.ss_family == AF_INET6) port = ((sockaddr_in6 *)&got)->sin6_port;
        }
    }
    if (!port) return;
    tt::ScopedLock lk(excl_bind_m);
    if (__atomic_load_n(&s->closed, __ATOMIC_SEQ_CST)) return;
    for (auto &e : excl_binds) if (e.s == s) { e = { s, s->type, ss.ss_family, v6only, port }; return; }
    excl_binds.push_back({ s, s->type, ss.ss_family, v6only, port });
}
static bool excl_bind_conflicts(int type, const sockaddr_storage &ss)
{
    uint16_t port = ss.ss_family == AF_INET ? ((const sockaddr_in *)&ss)->sin_port :
                    ss.ss_family == AF_INET6 ? ((const sockaddr_in6 *)&ss)->sin6_port : 0;
    if (!port) return false;
    tt::ScopedLock lk(excl_bind_m);
    for (const auto &e : excl_binds) {
        if (e.type != type || e.port != port) continue;
        if (e.family == ss.ss_family) return true;
        if (e.family == AF_INET6 && !e.v6only && ss.ss_family == AF_INET) return true;
    }
    return false;
}
/* the socket goes away: pending operations end cancelled, the reactor lets go, the fd closes */
static void sock_teardown(tt_object *o)
{
    tt_sock *s = o->u.file.sock;
    std::vector<sock_op *> c;
    pthread_mutex_lock(&s->m);
    if (s->closed) { pthread_mutex_unlock(&s->m); return; }
    int fd = o->u.file.fd;
    __atomic_store_n(&s->closed, true, __ATOMIC_SEQ_CST);
    __atomic_store_n(&o->u.file.fd, -1, __ATOMIC_SEQ_CST);
    abort_waiters_locked(s);   /* publish closed/fd=-1 before aborting waiters under wm */
    for (sock_op *op : s->rq) c.push_back(op);
    for (sock_op *op : s->wq) c.push_back(op);
    for (sock_op *op : s->notes) c.push_back(op);
    s->rq.clear(); s->wq.clear(); s->notes.clear();
    __atomic_store_n(&s->rq_len, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&s->wq_len, 0, __ATOMIC_RELEASE);
    bool fin = false;
    if (!c.empty()) { finishing_begin(); fin = true; }
    cancel_accepted_locked(s, nullptr, nullptr, c, fin);
    tt_object *acc_ls = s->accept_listener;
    s->accept_listener = nullptr;
    std::vector<afd_poll *> pc;
    if (s->afd_polls) afd_closed(s, pc);
    if (s->in_epoll) { epoll_event e = {}; epoll_ctl(ep_fd, EPOLL_CTL_DEL, fd, &e); s->in_epoll = false; s->armed = 0; defer_release(o); }
    tt_object *ev = ev_bind_set_locked(s, nullptr); __atomic_store_n(&s->mask, (LONG)0, __ATOMIC_RELAXED); s->hwnd = nullptr;
    sock_notify *nr = notify_take_locked(s, fd);
    /* nothing in flight (fd -1 is published): this thread owns the fd and closes it after unlocking,
     * the only close a linger may block (a blocking socket's closesocket, as on Windows) */
    bool own = !__atomic_load_n(&s->inflight, __ATOMIC_SEQ_CST), may_block = !s->nonblock;
    if (!own) retire_fd_locked(s, fd);
    pthread_mutex_unlock(&s->m);
    excl_bind_remove(s);
    /* a connection WSAAccept deferred goes with the listener, not with the last reference to it */
    if (int dfd = __atomic_exchange_n(&s->deferred_fd, -1, __ATOMIC_ACQ_REL); dfd >= 0) close(dfd);
    if (fin) {
        for (sock_op *op : c) finish(op, S_CANCELLED, false);
        finishing_end();
    }
    if (acc_ls) {
        if (tt_sock *ls = acc_ls->u.file.sock) {
            std::vector<sock_op *> ac;
            pthread_mutex_lock(&ls->m);
            for (auto it = ls->rq.begin(); it != ls->rq.end(); ) {
                if ((*it)->kind == OP_ACCEPT && (*it)->acc == o) { ac.push_back(*it); it = ls->rq.erase(it); }
                else ++it;
            }
            if (!ac.empty()) {
                __atomic_store_n(&ls->rq_len, (uint32_t)ls->rq.size(), __ATOMIC_RELEASE);
                finishing_begin();
                update_interest(ls);
            }
            pthread_mutex_unlock(&ls->m);
            if (!ac.empty()) {
                for (sock_op *op : ac) finish(op, S_CANCELLED, false);
                finishing_end();
            }
        }
        tt_object_release(acc_ls);
    }
    afd_finish(pc);
    if (nr) notify_removed(s, nr);   /* the closed socket's registration ends with SOCK_NOTIFY_EVENT_REMOVE */
    if (!s->type) afd_cancel(o, nullptr, nullptr);   /* \\Device\\Afd; polls issued on a socket outlive it, as on Windows */
    wait_reactor_finishing();
    if (own) close_sock_fd(fd, may_block);   /* (last: a linger wait delays no completion) */
    if (ev) tt_object_release(ev);
}
/* CloseHandle of the last handle of a socket (iocp.cpp): what closesocket does. Before, pending
 * operations and the reactor's registration kept the object, so its completions never came and
 * the connection stayed open. */
void tt_sock_last_close(tt_object *o) { if (o->u.file.sock) sock_teardown(o); }
/* closesocket frees this descriptor; the socket itself ends with its last handle (WSADuplicateSocket,
 * DuplicateHandle, inheritance), as on Windows (bug: it tore the shared socket down for all) */
WINAPI int tt_ws2::tt_closesocket(SOCKET h)
{
    int fd = -1;
    tt::Ref obj;
    {
        sref r;
        if (!r.get(h)) return SOCKET_ERROR;
        fd = r.fd;
        r.unpin();
        obj = std::move(r.o);
    }
    if (!obj) { set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
    if (tt_debug >= 2) TT_TRACE("closesocket(%p fd %d)\n", (void *)h, fd);
    if (!tt_handle_close_if((HANDLE)h, obj.get())) { set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
    return wsa_ok(0);
}
static WINAPI int tt_shutdown(SOCKET h, int how)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (how < 0 || how > 2) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (r.s->type == SOCK_STREAM) {
        if (r.s->state == ST_LISTENING) { set_wsa(WSAENOTCONN); return SOCKET_ERROR; }
        sockaddr_storage ss; socklen_t sl = sizeof ss;
        if (r.s->state != ST_CONNECTED && getpeername(r.fd, (sockaddr *)&ss, &sl)) { set_wsa(WSAENOTCONN); return SOCKET_ERROR; }
        /* On Windows, SD_RECEIVE only rejects new recv() calls with WSAESHUTDOWN while letting
         * already-queued overlapped WSARecv finish and keeping getpeername() valid. Calling Linux
         * shutdown(SHUT_RD) triggers false POLLHUP/FD_CLOSE and breaks getpeername() after SHUT_RDWR. */
        if (how != SHUT_RD && shutdown(r.fd, SHUT_WR) && errno != ENOTCONN) return fail();
    } else {
        if (shutdown(r.fd, how) && errno != ENOTCONN) return fail();
    }
    if (how != SHUT_WR) __atomic_store_n(&r.s->rd_shut, true, __ATOMIC_RELEASE);
    if (how != SHUT_RD) __atomic_store_n(&r.s->wr_shut, true, __ATOMIC_RELEASE);
    return wsa_ok(0);
}

WINAPI int tt_ws2::tt_bind(SOCKET h, const void *a, int len)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!a || len < 2 || !user_readable(a, (size_t)len)) return fault();
    uint16_t wf = 0; memcpy(&wf, a, sizeof wf);
    int hf = family_from_win(wf);
    if ((hf == AF_INET && len < (int)sizeof(sockaddr_in)) || (hf == AF_INET6 && len < (int)sizeof(sockaddr_in6))) return fault();
    sockaddr_storage ss; socklen_t n = addr_in(a, len, &ss);
    if (ss.ss_family == AF_INET6) {
        const auto *a6 = (const sockaddr_in6 *)&ss;
        if (a6->sin6_scope_id && !IN6_IS_ADDR_LINKLOCAL(&a6->sin6_addr) && a6->sin6_addr.s6_addr[0] != 0xFF) {
            set_wsa(WSAEADDRNOTAVAIL); return SOCKET_ERROR;
        }
    }
    if (bind(r.fd, (sockaddr *)&ss, n)) {
        int e = errno;
        if (e == EADDRINUSE) {
            int ru = 0; socklen_t rl = sizeof ru;
            if ((!getsockopt(r.fd, SOL_SOCKET, SO_REUSEADDR, &ru, &rl) && ru) || excl_bind_conflicts(r.s->type, ss)) {
                set_wsa(WSAEACCES); return SOCKET_ERROR;
            }
        }
        errno = e;
        return fail();
    }
    mark_bound(r.s, r.fd);
    if (emu_get(r.s, 0xFFFF, ~0x0004)) excl_bind_add(r.s, r.fd, ss);
    return wsa_ok(0);
}
static WINAPI int tt_listen(SOCKET h, int backlog)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    /* an unbound stream socket: WSAEINVAL (bug: Linux binds it to a random port and listens, so a
       later accept waited forever) */
    if (r.s->type == SOCK_STREAM && r.s->state != ST_LISTENING && (r.s->family == AF_INET || r.s->family == AF_INET6) && unbound(r.s, r.fd)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (listen(r.fd, backlog == 0x7FFFFFFF /* SOMAXCONN */ || backlog > SOMAXCONN ? SOMAXCONN : backlog)) return fail();
    set_state(r.s, ST_LISTENING);
    return 0;
}
/* WSAAccept's condition function on a connection the host already accepted (it cannot be looked at in the
 * listen queue): the caller's and the own address, no connect data or QoS. Returns CF_ACCEPT 0, CF_REJECT 1, CF_DEFER 2. */
typedef int (WINAPI *accept_cond_t)(WSABUF *caller_id, WSABUF *caller_data, void *sqos, void *gqos, WSABUF *callee_id, WSABUF *callee_data, unsigned *group, DWORD_PTR data);
static __attribute__((noinline)) int accept_condition(accept_cond_t cond, DWORD_PTR data, int fd, const sockaddr_storage *peer, socklen_t peer_len)
{
    sockaddr_storage own = {}; socklen_t own_len = sizeof own;
    char caller[32] = {}, callee[32] = {}; int caller_len = sizeof caller, callee_len = sizeof callee;
    addr_out(peer, peer_len, caller, &caller_len);
    if (!getsockname(fd, (sockaddr *)&own, &own_len)) addr_out(&own, own_len, callee, &callee_len); else callee_len = 0;
    WSABUF id = { (ULONG)caller_len, caller }, me = { (ULONG)callee_len, callee }, none = { 0, nullptr };
    unsigned group = 0;
    return cond(&id, &none, nullptr, nullptr, &me, &none, &group, data);
}
static WINAPI SOCKET accept_common(SOCKET h, void *a, int *len, accept_cond_t cond, DWORD_PTR data)
{
    sref r; if (!r.get(h)) return INVALID_SOCKET;
    if (a && len && !addr_buf_ok(a, len, r.s->family)) { fault(); return INVALID_SOCKET; }   /* checked before a connection is taken */
    sockaddr_storage ss; socklen_t n;
    int fd = -1;
    if (__builtin_expect(__atomic_load_n(&r.s->deferred_fd, __ATOMIC_RELAXED) >= 0, 0)) {   /* a deferred connection is still the first in line */
        fd = __atomic_exchange_n(&r.s->deferred_fd, -1, __ATOMIC_ACQ_REL);
        n = sizeof ss;
        if (fd >= 0 && getpeername(fd, (sockaddr *)&ss, &n)) { close(fd); fd = -1; }   /* it went away meanwhile: the next one */
    }
    while (fd < 0) {
        n = sizeof ss;
        fd = accept4(r.fd, (sockaddr *)&ss, &n, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (fd >= 0) break;
        if (errno == EINTR || errno == ECONNABORTED) continue;
        if (errno != EAGAIN || r.s->nonblock) break;
        if (!wait_fd(r.s, r.fd, POLLIN, 0)) break;
    }
    int e = errno;
    if (fd >= 0 || e == EAGAIN) reenable(r.s, WS_FD_ACCEPT, fd >= 0);
    if (fd < 0) { errno = e; fail(); return INVALID_SOCKET; }
    if (cond) {
        int verdict = accept_condition(cond, data, fd, &ss, n);
        if (verdict == 2 /* CF_DEFER */) {
            /* On Windows the connection stays in the listen queue; here it is parked in one slot that accept,
             * WSAAccept and AcceptEx take first, that makes the listener readable (select, WSAPoll) and that
             * FD_ACCEPT is reported for again.
             * shortcut: one slot, two threads deferring at once close the older connection (Windows keeps both);
             * a queue when a program defers more than one connection at a time */
            int old = __atomic_exchange_n(&r.s->deferred_fd, fd, __ATOMIC_ACQ_REL);
            if (old >= 0) close(old);
            pthread_mutex_lock(&r.s->m);
            post_events(r.s, WS_FD_ACCEPT);   /* (enabled again by the reenable above) */
            pthread_mutex_unlock(&r.s->m);
            set_wsa(WSATRY_AGAIN);
            return INVALID_SOCKET;
        }
        if (verdict != 0 /* CF_ACCEPT */) {   /* (any other value is a rejection, too) */
            struct linger reset = { 1, 0 };   /* CF_REJECT: the peer gets a reset */
            setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
            close(fd);
            set_wsa(WSAECONNREFUSED);
            return INVALID_SOCKET;
        }
    }
    tt_sock *ns = nullptr;
    SOCKET out = sock_handle(fd, r.s->family, r.s->type, r.s->proto, true, &ns);
    if (out == INVALID_SOCKET) { close(fd); return INVALID_SOCKET; }
    ns->state = ST_CONNECTED; ns->connected_at = time(nullptr);
    ns->peer = ss; ns->peer_len = n;
    ns->sync_io = r.s->sync_io;   /* the listening socket's attributes */
    ns->snd_ms = r.s->snd_ms; ns->rcv_ms = r.s->rcv_ms;
    pthread_mutex_lock(&r.s->m);   /* the accepted socket inherits WSAEventSelect / WSAAsyncSelect and options */
    const uint32_t k_sbuf = emu_key(0xFFFF, 0x1001), k_rbuf = emu_key(0xFFFF, 0x1002),
                   k_ling = emu_key(0xFFFF, 0x0080), k_dbg = emu_key(0xFFFF, 0x0001);
    for (const auto &e : r.s->emu)
        if (e.first == k_sbuf || e.first == k_rbuf || e.first == k_ling || e.first == k_dbg) ns->emu.push_back(e);
    if (r.s->ev) {
        ns->ev = r.s->ev; __atomic_add_fetch(&ns->ev->refs, 1, __ATOMIC_ACQ_REL);
        ev_bind_attach(ns->ev, ns);
        __atomic_store_n(&ns->mask, r.s->mask, __ATOMIC_RELAXED); __atomic_store_n(&ns->enabled, (LONG)0x3FF, __ATOMIC_RELAXED); ns->nonblock = true;
    } else if (r.s->hwnd) {
        ns->hwnd = r.s->hwnd; ns->wmsg = r.s->wmsg; ns->wparam = out;
        __atomic_store_n(&ns->mask, r.s->mask, __ATOMIC_RELAXED); __atomic_store_n(&ns->enabled, (LONG)0x3FF, __ATOMIC_RELAXED); ns->nonblock = true;
    }
    pthread_mutex_unlock(&r.s->m);
    if (selected(ns)) { pthread_mutex_lock(&ns->m); update_interest(ns); pthread_mutex_unlock(&ns->m); }
    addr_out(&ss, n, a, len);
    return out;
}
static WINAPI SOCKET tt_accept(SOCKET h, void *a, int *len) { return accept_common(h, a, len, nullptr, 0); }
static WINAPI SOCKET tt_WSAAccept(SOCKET h, void *a, int *len, void *cond, DWORD_PTR data) { return accept_common(h, a, len, (accept_cond_t)cond, data); }
/* (also ConnectEx's trace, ws2_32_ext.cpp) */
__attribute__((noinline)) void tt_ws_fmt_peer(const sockaddr_storage &ss, char *out, size_t cap)
{
    char ip[64] = "";
    if (ss.ss_family == AF_INET) {
        const auto *in = (const sockaddr_in *)&ss;
        inet_ntop(AF_INET, &in->sin_addr, ip, sizeof ip);
        snprintf(out, cap, "%s:%u", ip, (unsigned)ntohs(in->sin_port));
    } else if (ss.ss_family == AF_INET6) {
        const auto *in6 = (const sockaddr_in6 *)&ss;
        inet_ntop(AF_INET6, &in6->sin6_addr, ip, sizeof ip);
        snprintf(out, cap, "[%s]:%u", ip, (unsigned)ntohs(in6->sin6_port));
    } else {
        out[0] = 0;
    }
}
static WINAPI int tt_connect(SOCKET h, const void *a, int len)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!a || len < 2 || !user_readable(a, (size_t)len)) return fault();
    {
        uint16_t wf = 0; memcpy(&wf, a, sizeof wf);
        int hf = family_from_win(wf);
        if ((hf == AF_INET && len < (int)sizeof(sockaddr_in)) || (hf == AF_INET6 && len < 24)) return fault();
    }
    if (r.s->state == ST_LISTENING || __atomic_load_n(&r.s->accept_pending, __ATOMIC_ACQUIRE)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }   /* bug: Linux says EISCONN */
    if (r.s->type == SOCK_STREAM && r.s->state == ST_CONNECTED) { set_wsa(WSAEISCONN); return SOCKET_ERROR; }   /* Linux non-blocking connect returns 0 once after async completion */
    sockaddr_storage ss; socklen_t n = addr_in(a, len, &ss);
    if (r.s->state == ST_FRESH) {
        pthread_mutex_lock(&r.s->m);
        r.s->errs[4] = 0; r.s->connect_err = 0; r.s->peek_err = 0;
        pthread_mutex_unlock(&r.s->m);
    }
    if (ss.ss_family == AF_UNSPEC) __atomic_store_n(&r.s->bound_fd, -2, __ATOMIC_RELEASE);
    int rc = host_connect(r.fd, (sockaddr *)&ss, n);
    if (!rc) {
        if (ss.ss_family == AF_UNSPEC) set_state(r.s, ST_FRESH);
        else { reenable(r.s, WS_FD_CONNECT | WS_FD_WRITE, true); set_connected(r.s); }
        return 0;
    }
    if (errno != EINPROGRESS) {
        int e = errno;
        if (e == EISCONN) complete_connecting(r.s);
        else if (e != EALREADY && r.s->type == SOCK_STREAM && r.s->state == ST_FRESH) {
            pthread_mutex_lock(&r.s->m);
            r.s->connect_err = e;
            r.s->errs[4] = errno_to_wsa(e);
            r.s->afd_mute = 0;
            update_interest(r.s);
            pthread_mutex_unlock(&r.s->m);
        }
        if (tt_debug && (e != EALREADY || tt_debug >= 3)) {
            char b[80] = "";
            tt_ws_fmt_peer(ss, b, sizeof b);
            TT_TRACE("connect(family %d %s len %d) failed: %s\n", ss.ss_family, b, len, strerror(e));
        }
        errno = e;
        return fail();
    }
    reenable(r.s, WS_FD_CONNECT | WS_FD_WRITE, true);
    set_state(r.s, ST_CONNECTING);
    if (tt_debug) { char b[80] = ""; int e = errno; tt_ws_fmt_peer(ss, b, sizeof b); TT_TRACE("connect(%p fd %d family %d %s): in progress, event select mask %#x armed %#x\n", (void *)h, r.fd, ss.ss_family, b, (unsigned)r.s->mask, r.s->armed); errno = e; }
    if (r.s->nonblock) { set_wsa(WSAEWOULDBLOCK); return SOCKET_ERROR; }
    if (!wait_fd(r.s, r.fd, POLLOUT, 0)) { set_state(r.s, ST_FRESH); return fail(); }   /* WSACancelBlockingCall */
    pthread_mutex_lock(&r.s->m);
    int err = connect_result_locked(r.s);
    if (err) update_interest(r.s);
    pthread_mutex_unlock(&r.s->m);
    if (err) { set_wsa(errno_to_wsa(err)); return SOCKET_ERROR; }
    set_connected(r.s);
    return 0;
}
static WINAPI int tt_WSAConnect(SOCKET h, const void *a, int len, void *caller, void *callee, void *sqos, void *gqos)
{ (void)caller; (void)callee; (void)sqos; (void)gqos; return tt_connect(h, a, len); }
/* TITANIA_DEBUG=3: what goes over stream sockets, printable */
static void trace_data(const char *what, SOCKET h, const char *b, long n)
{
    if (tt_debug < 3 || n <= 0) return;
    char out[310]; int o = 0;
    for (long i = 0; i < n && o < 300; i++) { unsigned char c = (unsigned char)b[i]; out[o++] = c >= 32 && c < 127 ? (char)c : c == '\n' ? '|' : '.'; }
    out[o] = 0;
    TT_TRACE("%s(%p) %ld: %s\n", what, (void *)h, n, out);
}
static WINAPI int tt_send(SOCKET h, const char *b, int len, int flags)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (__atomic_load_n(&r.s->wr_shut, __ATOMIC_ACQUIRE)) { set_wsa(WSAESHUTDOWN); return SOCKET_ERROR; }
    iovec v = { (void *)b, (size_t)(len > 0 ? len : 0) };
    ssize_t k = do_sendmsg(r, &v, 1, nullptr, 0, flags);
    if (tt_debug >= 2) {
        int e = errno;
        TT_TRACE("send(%p fd %d, %d) -> %zd%s%s\n", (void *)h, r.fd, len, k, k < 0 ? " " : "", k < 0 ? strerror(e) : "");
        errno = e;
    }
    trace_data("send", h, b, (long)k);
    return k < 0 ? fail() : wsa_ok((int)k);
}
int tt_ws2::host_rflags(int f) { return (f & 3) | ((f & 8) ? MSG_WAITALL : 0); }   /* MSG_OOB, MSG_PEEK, MSG_WAITALL */
WINAPI int tt_ws2::tt_recv(SOCKET h, char *b, int len, int flags)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (len < 0) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }   /* bug: read 0 bytes and re-enabled FD_READ */
    if (__atomic_load_n(&r.s->rd_shut, __ATOMIC_ACQUIRE)) { set_wsa(WSAESHUTDOWN); return SOCKET_ERROR; }
    if (r.s->type == SOCK_DGRAM && r.s->state == ST_FRESH && unbound(r.s, r.fd)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    size_t got = 0, want = len > 0 ? (size_t)len : 0;
    for (;;) {   /* MSG_WAITALL on a blocking stream: until full, closed or failed */
        iovec v = { b + got, want - got };
        msghdr m = {}; m.msg_iov = &v; m.msg_iovlen = 1;
        ssize_t k = do_recvmsg(r, &m, host_rflags(flags) & ~MSG_WAITALL);
        if (tt_debug > 1 && (tt_debug >= 3 || k >= 0 || errno != EAGAIN)) TT_TRACE("recv(%p fd %d, %d) -> %zd%s\n", (void *)h, r.fd, len, k, k < 0 ? strerror(errno) : "");
        if (k < 0) { if (got) break; return fail(); }
        if ((m.msg_flags & MSG_TRUNC) && r.s->type != SOCK_STREAM) { set_wsa(WSAEMSGSIZE); return SOCKET_ERROR; }   /* bug: a truncated datagram was a success */
        trace_data("recv", h, b + got, (long)k);
        got += (size_t)k;
        if (!(flags & 8) || !k || got >= want || r.s->nonblock || r.s->type != SOCK_STREAM) break;
    }
    return wsa_ok((int)got);
}
static WINAPI int tt_sendto(SOCKET h, const char *b, int len, int flags, const void *a, int alen)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (__atomic_load_n(&r.s->wr_shut, __ATOMIC_ACQUIRE)) { set_wsa(WSAESHUTDOWN); return SOCKET_ERROR; }
    sockaddr_storage ss; socklen_t n = 0;
    if (a && alen) { n = addr_in(a, alen, &ss); if (!n) return fault(); }
    iovec v = { (void *)b, (size_t)(len > 0 ? len : 0) };
    ssize_t k = do_sendmsg(r, &v, 1, n ? (sockaddr *)&ss : nullptr, n, flags);
    return k < 0 ? fail() : wsa_ok((int)k);
}
static bool from_ok(const tt_sock *s, void *from, const int *fromlen);
static WINAPI int tt_recvfrom(SOCKET h, char *b, int len, int flags, void *a, int *alen)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!from_ok(r.s, a, alen)) return SOCKET_ERROR;
    if (__atomic_load_n(&r.s->rd_shut, __ATOMIC_ACQUIRE)) { set_wsa(WSAESHUTDOWN); return SOCKET_ERROR; }
    if (r.s->type == SOCK_DGRAM && r.s->state == ST_FRESH && unbound(r.s, r.fd)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (r.s->type == SOCK_STREAM) a = nullptr, alen = nullptr;   /* ignored, left untouched */
    sockaddr_storage ss; iovec v = { b, (size_t)(len > 0 ? len : 0) };
    msghdr m = {}; m.msg_iov = &v; m.msg_iovlen = 1; m.msg_name = &ss; m.msg_namelen = sizeof ss;
    ssize_t k = do_recvmsg(r, &m, host_rflags(flags) & ~MSG_WAITALL);
    if (k < 0) return fail();
    if (a && alen && m.msg_namelen) addr_out(&ss, m.msg_namelen, a, alen);
    if ((m.msg_flags & MSG_TRUNC) && r.s->type != SOCK_STREAM) { set_wsa(WSAEMSGSIZE); return SOCKET_ERROR; }
    return wsa_ok((int)k);
}
static bool unbound_addr(const sockaddr_storage *a)
{
    if (a->ss_family == AF_INET) return !((const sockaddr_in *)a)->sin_port;
    if (a->ss_family == AF_INET6) return !((const sockaddr_in6 *)a)->sin6_port;
    return true;
}
static WINAPI int tt_getsockname(SOCKET h, void *a, int *len)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    sockaddr_storage ss = {}; socklen_t n = sizeof ss;
    if (getsockname(r.fd, (sockaddr *)&ss, &n)) return fail();
    if (!addr_buf_ok(a, len, r.s->family)) return fault();
    /* not bound yet (a TCP or UDP port is never 0 once bound): WSAEINVAL, for datagram sockets too
       (bug: an unbound UDP socket said 0.0.0.0:0; Wine's sock.c test_UDP checks it on Windows) */
    if ((r.s->type == SOCK_STREAM || r.s->type == SOCK_DGRAM) &&
        ((ss.ss_family == AF_INET && n >= 4 && !((sockaddr_in *)&ss)->sin_port) || (ss.ss_family == AF_INET6 && n >= 4 && !((sockaddr_in6 *)&ss)->sin6_port))) {
        set_wsa(WSAEINVAL); return SOCKET_ERROR;
    }
    if (ss.ss_family == AF_UNIX && n <= (socklen_t)offsetof(sockaddr_un, sun_path)) n = sizeof(sockaddr_un);
    addr_out(&ss, n, a, len);
    return wsa_ok(0);
}
static WINAPI int tt_getpeername(SOCKET h, void *a, int *len)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    sockaddr_storage ss = {}; socklen_t n = sizeof ss;
    if (getpeername(r.fd, (sockaddr *)&ss, &n)) {
        int e = errno;
        if (e == ENOTCONN && r.s->type == SOCK_STREAM) {
            pthread_mutex_lock(&r.s->m);
            bool has = r.s->state == ST_CONNECTED && r.s->peer_len > 0;
            if (has) { ss = r.s->peer; n = r.s->peer_len; }
            pthread_mutex_unlock(&r.s->m);
            if (!has) { errno = e; return fail(); }
        } else { errno = e; return fail(); }
    }
    if (!addr_buf_ok(a, len, r.s->family)) return fault();
    if (ss.ss_family == AF_UNIX) n = sizeof(sockaddr_un);
    addr_out(&ss, n, a, len);
    return 0;
}

/* ------------------------------------------------------------------ options
 *
 * Windows (level, option) -> host. Kinds: K_INT an int, K_TIMEO Winsock's own poll timeouts,
 * K_LINGER, K_RAW same layout on both sides, K_EMU stored (Windows-only, nothing to do here),
 * K_SPECIAL handled by hand in setsockopt/getsockopt. Options Windows does not know fail with
 * WSAENOPROTOOPT, as there (bug: setsockopt claimed success for everything it did not map). */
enum { K_INT, K_TIMEO, K_LINGER, K_RAW, K_EMU, K_SPECIAL };
#define WS_UDP_SEND_MSG_SIZE 2
#define WS_UDP_RECV_MAX_COALESCED_SIZE 3
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#ifndef IP_UNICAST_IF
#define IP_UNICAST_IF 50
#endif
#ifndef IPV6_UNICAST_IF
#define IPV6_UNICAST_IF 76
#endif
#ifndef TCP_FASTOPEN_CONNECT
#define TCP_FASTOPEN_CONNECT 30
#endif
static bool map_option(int level, int opt, int *hl, int *ho, int *kind)
{
    *kind = K_INT; *ho = 0; *hl = level;
    if (level == 0xFFFF) {   /* SOL_SOCKET */
        *hl = SOL_SOCKET;
        switch (opt) {
        case 0x0001: *kind = K_EMU; return true;                   /* SO_DEBUG (needs CAP_NET_ADMIN on Linux) */
        case 0x0002: *ho = SO_ACCEPTCONN; return true;
        case 0x0004: *ho = SO_REUSEADDR; *kind = K_SPECIAL; return true;
        case 0x0008: *ho = SO_KEEPALIVE; return true;
        case 0x0010: *ho = SO_DONTROUTE; return true;
        case 0x0020: *ho = SO_BROADCAST; return true;
        case 0x0080: *ho = SO_LINGER; *kind = K_LINGER; return true;
        case ~0x0080: *ho = SO_LINGER; *kind = K_SPECIAL; return true;   /* SO_DONTLINGER */
        case 0x0100: *ho = SO_OOBINLINE; return true;
        case 0x1001: *ho = SO_SNDBUF; return true;
        case 0x1002: *ho = SO_RCVBUF; return true;
        case 0x1003: *ho = SO_SNDLOWAT; *kind = K_SPECIAL; return true;
        case 0x1004: *ho = SO_RCVLOWAT; *kind = K_SPECIAL; return true;
        case 0x1005: case 0x1006: *kind = K_TIMEO; return true;
        case 0x1007: *ho = SO_ERROR; return true;
        case 0x1008: *ho = SO_TYPE; return true;
        case 0x1009: *kind = K_SPECIAL; return true;                /* SO_BSP_STATE */
        case 0x2001: case 0x2002: *kind = K_EMU; return true;       /* SO_GROUP_ID, SO_GROUP_PRIORITY */
        case 0x2003: case 0x2004: case 0x2005: *kind = K_SPECIAL; return true;   /* SO_MAX_MSG_SIZE, SO_PROTOCOL_INFOA/W */
        case 0x3002: case 0x3003: case 0x3005: case 0x3006: case 0x3007: *kind = K_EMU; return true;   /* CONDITIONAL_ACCEPT, PAUSE_ACCEPT, RANDOMIZE_PORT, PORT_SCALABILITY, REUSE_UNICASTPORT */
        case 0x3008: *ho = SO_REUSEPORT; return true;               /* SO_REUSE_MULTICASTPORT */
        case ~0x0004: *kind = K_SPECIAL; return true;               /* SO_EXCLUSIVEADDRUSE */
        case 0x7009: case 0x700A: case 0x700B: case 0x700C: case 0x7010: *kind = K_SPECIAL; return true;   /* MAXDG, MAXPATHDG, UPDATE_ACCEPT_CONTEXT, CONNECT_TIME, UPDATE_CONNECT_CONTEXT */
        }
        return false;
    }
    if (level == IPPROTO_TCP) {
        switch (opt) {
        case 1: *ho = TCP_NODELAY; return true;
        case 3: *ho = TCP_KEEPIDLE; *kind = K_SPECIAL; return true;    /* TCP_KEEPALIVE: seconds */
        case 4: *ho = TCP_MAXSEG; return true;
        case 5: case 14: *ho = TCP_USER_TIMEOUT; *kind = K_SPECIAL; return true;   /* TCP_MAXRT (s), TCP_MAXRTMS */
        case 8: *kind = K_SPECIAL; return true;                        /* TCP_ATMARK */
        case 15: *ho = TCP_FASTOPEN_CONNECT; return true;
        case 16: *ho = TCP_KEEPCNT; return true;
        case 17: *ho = TCP_KEEPINTVL; *kind = K_SPECIAL; return true;
        case 2: case 6: case 7: case 9: case 10: case 11: case 12: case 13: case 18: case 0x7000:
            *kind = K_EMU; return true;   /* EXPEDITED_1122, STDURG, NOURG, NOSYNRETRIES, TIMESTAMPS, OFFLOAD_PREFERENCE, CONGESTION_ALGORITHM, DELAY_FIN_ACK, FAIL_CONNECT_ON_ICMP_ERROR, BSDURGENT */
        }
        return false;
    }
    if (level == IPPROTO_UDP) {
        switch (opt) {
        case 1: case 20: *kind = K_EMU; return true;               /* UDP_NOCHECKSUM, UDP_CHECKSUM_COVERAGE */
        case WS_UDP_SEND_MSG_SIZE: *ho = UDP_SEGMENT; *kind = K_SPECIAL; return true;
        case WS_UDP_RECV_MAX_COALESCED_SIZE: *ho = UDP_GRO; *kind = K_SPECIAL; return true;
        }
        return false;
    }
    if (level == 0) {   /* IPPROTO_IP */
        *hl = IPPROTO_IP;
        switch (opt) {
        case 1: *ho = IP_OPTIONS; *kind = K_RAW; return true;
        case 2: *ho = IP_HDRINCL; return true;
        case 3: *ho = IP_TOS; return true;
        case 4: *ho = IP_TTL; return true;
        case 9: *ho = IP_MULTICAST_IF; *kind = K_SPECIAL; return true;
        case 10: *ho = IP_MULTICAST_TTL; return true;
        case 11: *ho = IP_MULTICAST_LOOP; return true;
        case 12: *ho = IP_ADD_MEMBERSHIP; *kind = K_SPECIAL; return true;
        case 13: *ho = IP_DROP_MEMBERSHIP; *kind = K_SPECIAL; return true;
        case 14: *ho = IP_MTU_DISCOVER; *kind = K_SPECIAL; return true;   /* IP_DONTFRAGMENT */
        case 15: *ho = IP_ADD_SOURCE_MEMBERSHIP; *kind = K_SPECIAL; return true;
        case 16: *ho = IP_DROP_SOURCE_MEMBERSHIP; *kind = K_SPECIAL; return true;
        case 17: *ho = IP_BLOCK_SOURCE; *kind = K_SPECIAL; return true;
        case 18: *ho = IP_UNBLOCK_SOURCE; *kind = K_SPECIAL; return true;
        case 19: *ho = IP_PKTINFO; return true;
        case 21: *ho = IP_RECVTTL; return true;                         /* IP_RECVTTL / IP_HOPLIMIT */
        case 22: case 24: case 25: case 28: case 29: case 32: case 33: case 38: case 47:
        case 51: case 60: case 70: case 75: case 76: *kind = K_EMU; return true; /* IP_RECEIVE_BROADCAST..IP_USER_MTU */
        case 31: *ho = IP_UNICAST_IF; return true;                      /* an interface index in network order on both */
        case 40: case 50: *ho = IP_RECVTOS; *kind = K_SPECIAL; return true;   /* IP_RECVTOS, IP_RECVECN */
        case 71: *ho = IP_MTU_DISCOVER; *kind = K_SPECIAL; return true;
        case 73: *ho = IP_MTU; return true;
        }
        return false;
    }
    if (level == 41) {   /* IPPROTO_IPV6 */
        *hl = IPPROTO_IPV6;
        switch (opt) {
        case 1: case 24: case 25: case 28: case 29: case 32: case 33: case 38: case 47:
        case 51: case 60: case 70: case 75: case 76: *kind = K_EMU; return true; /* IPV6_HOPOPTS..IPV6_USER_MTU */
        case 2: *kind = K_EMU; return true;                             /* IPV6_HDRINCL (RAW only) */
        case 4: *ho = IPV6_UNICAST_HOPS; return true;
        case 9: *ho = IPV6_MULTICAST_IF; return true;
        case 10: *ho = IPV6_MULTICAST_HOPS; return true;
        case 11: *ho = IPV6_MULTICAST_LOOP; return true;
        case 12: *ho = IPV6_ADD_MEMBERSHIP; *kind = K_RAW; return true;   /* ipv6_mreq: same layout */
        case 13: *ho = IPV6_DROP_MEMBERSHIP; *kind = K_RAW; return true;
        case 14: *ho = IPV6_DONTFRAG; return true;
        case 19: *ho = IPV6_RECVPKTINFO; return true;
        case 21: *ho = IPV6_RECVHOPLIMIT; return true;
        case 23: *kind = K_EMU; return true;                            /* IPV6_PROTECTION_LEVEL */
        case 27: *ho = IPV6_V6ONLY; return true;
        case 31: *ho = IPV6_UNICAST_IF; return true;
        case 39: *ho = IPV6_TCLASS; return true;
        case 40: case 50: *ho = IPV6_RECVTCLASS; *kind = K_SPECIAL; return true;   /* IPV6_RECVTCLASS, IPV6_RECVECN */
        case 71: *ho = IPV6_MTU_DISCOVER; *kind = K_SPECIAL; return true;
        case 72: *ho = IPV6_MTU; return true;
        }
        return false;
    }
    return false;
}
static uint32_t emu_key(int level, int opt) { return ((uint32_t)level << 16) ^ (uint32_t)opt; }
static bool emu_find(tt_sock *s, int level, int opt, int *v)
{
    tt::ScopedLock l(s->m);
    for (auto &e : s->emu) if (e.first == emu_key(level, opt)) { *v = e.second; return true; }
    return false;
}
static int emu_get(tt_sock *s, int level, int opt) { int v = 0; emu_find(s, level, opt, &v); return v; }
static void emu_set(tt_sock *s, int level, int opt, int v)
{
    tt::ScopedLock l(s->m);
    for (auto &e : s->emu) if (e.first == emu_key(level, opt)) { e.second = v; return; }
    s->emu.push_back({ emu_key(level, opt), v });
}
/* PMTUD_STATE (Windows) <-> IP_PMTUDISC_* (Linux) */
static int pmtud_in(int w) { return w == 1 ? IP_PMTUDISC_DO : w == 2 ? IP_PMTUDISC_DONT : w == 3 ? IP_PMTUDISC_PROBE : IP_PMTUDISC_WANT; }
static int pmtud_out(int h) { return h == IP_PMTUDISC_DO ? 1 : h == IP_PMTUDISC_DONT ? 2 : h == IP_PMTUDISC_PROBE ? 3 : 0; }
/* an IPv4 interface given as an address, or (0.0.0.0/8) as an interface index in network order */
static void ip_iface(uint32_t a, ip_mreqn *m) { if (a && !(ntohl(a) >> 24)) m->imr_ifindex = (int)ntohl(a); else m->imr_address.s_addr = a; }

void tt_ws2::protocol_info(WSAPROTOCOL_INFOW_ *p, int family, int type, int proto)
{
    memset(p, 0, sizeof *p);
    bool v6 = family == AF_INET6, tcp = type == SOCK_STREAM;
    p->dwServiceFlags1 = tcp ? 0x20066 : 0x20609;   /* XP1_GUARANTEED_*|GRACEFUL_CLOSE|EXPEDITED|IFS_HANDLES ; CONNECTIONLESS|MESSAGE_ORIENTED|BROADCAST|MULTIPOINT|IFS_HANDLES */
    p->dwProviderFlags = 8;                         /* PFL_MATCHES_PROTOCOL_ZERO */
    p->ProviderId = { 0xE70F1AA0, 0xAB8B, 0x11CF, { 0x8C, 0xA3, 0x00, 0x80, 0x5F, 0x48, 0xA1, 0x92 } };   /* MSAFD Tcpip */
    p->dwCatalogEntryId = 1001 + (v6 ? 2 : 0) + (tcp ? 0 : 1);
    p->ProtocolChain.ChainLen = 1;
    p->iVersion = 2;
    p->iAddressFamily = family_to_win(family);
    p->iMaxSockAddr = p->iMinSockAddr = v6 ? 28 : 16;
    p->iSocketType = type;
    p->iProtocol = proto ? proto : tcp ? IPPROTO_TCP : IPPROTO_UDP;
    p->dwMessageSize = tcp ? 0 : 65467;
    char name[64];
    snprintf(name, sizeof name, "MSAFD Tcpip [%s/IP%s]", tcp ? "TCP" : "UDP", v6 ? "v6" : "");
    tt_utf8_to_utf16(name, -1, p->szProtocol, 256);
}

/* ------------------------------------------------------------------ setsockopt / getsockopt */

static bool sockopt_invalid_for_type(int type, int level, int opt)
{
    if (level != 0 && level != 41) return false;
    if (opt == 2) return type != SOCK_RAW; /* IP_HDRINCL / IPV6_HDRINCL */
    if (opt == 29 || opt == 33) return true; /* IP_ADD_IFLIST / IP_GET_IFLIST */
    if (opt == 75 && type != SOCK_DGRAM) return true; /* IP_RECVERR / IPV6_RECVERR */
    if (type == SOCK_STREAM) {
        switch (opt) {
        case 9: case 10: case 11: case 19: case 21: case 22: case 24: case 25:
        case 38: case 40: case 47: case 50: case 51: case 60: case 70: case 75:
            return true; /* multicast & datagram pktinfo/recv* options invalid on TCP */
        }
    }
    return false;
}

/* what an option map_option does not know is: an unknown level is another error than an unknown option */
static int no_option(int level)
{
    set_wsa(level == 0xFFFF || level == 0 || level == IPPROTO_TCP || level == IPPROTO_UDP || level == 41 ? WSAENOPROTOOPT : WSAEINVAL);
    return SOCKET_ERROR;
}
static int sso(int fd, int hl, int ho, const void *v, socklen_t n) { return setsockopt(fd, hl, ho, v, n) ? fail() : 0; }
static int setsockopt_impl(SOCKET h, int level, int opt, const char *val, int len)
{
    if (__builtin_expect(level == 0xFFFF && opt == 0x7008, 0)) {
        if (not_started()) return SOCKET_ERROR;
        if (!val) return fault();
        if (len < 0) return 0;
        if (len < (int)sizeof(int) || !user_readable(val, sizeof(int))) return fault();
        memcpy(&open_type, val, sizeof open_type);
        return 0;
    }
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    int s = r.fd;
    int hl, ho, kind;
    if (!map_option(level, opt, &hl, &ho, &kind)) {
        TT_TRACE("setsockopt: unknown level %d option %#x\n", level, opt);
        return no_option(level);
    }
    if (level == 0xFFFF && opt == 0x0020 /* SO_BROADCAST */ && r.s->type == SOCK_STREAM) { set_wsa(WSAENOPROTOOPT); return SOCKET_ERROR; }
    if (level == 0xFFFF && (opt == 0x0080 || opt == ~0x0080) && r.s->type == SOCK_DGRAM) { set_wsa(WSAENOPROTOOPT); return SOCKET_ERROR; }
    if (sockopt_invalid_for_type(r.s->type, level, opt)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (level == 0xFFFF && opt == 0x7010) return 0;   /* SO_UPDATE_CONNECT_CONTEXT */
    if (level == 41 && opt == 27 /* IPV6_V6ONLY */ && r.s->family == AF_INET) {
        if (!val || len <= 0 || !user_readable(val, (size_t)len)) return fault();
        if (!unbound(r.s, s)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        int bv = *(const unsigned char *)val != 0;
        emu_set(r.s, 41, 27, bv ? 2 : 1);   /* 1=false, 2=true (0=unset -> default true) */
        return 0;
    }
    bool sol_bool = (level == 0xFFFF && (opt == 0x0001 || opt == 0x0004 || opt == ~0x0004 ||
                                         opt == 0x0020 || opt == ~0x0080 || opt == 0x0100));
    bool byte_bool = ((level == 0xFFFF && (opt == 0x0008 || opt == 0x0010)) ||
                      (level == IPPROTO_TCP && opt == 1 /* TCP_NODELAY */) ||
                      (level == 41 /* IPPROTO_IPV6 */ && opt == 27 /* IPV6_V6ONLY */));
    bool dword_only = ((level == 0xFFFF && (opt == 0x1001 /* SO_SNDBUF */ || opt == 0x1002 /* SO_RCVBUF */ ||
                                            opt == 0x1005 /* SO_SNDTIMEO */ || opt == 0x1006 /* SO_RCVTIMEO */)) ||
                       (level == IPPROTO_TCP && (opt == 3 || opt == 16 || opt == 17)) ||
                       ((level == 0 || level == 41) && (opt == 19 || opt == 21 || opt == 40)));
    if (!val) return fault();
    int v = 0;
    if (len <= 0) {
        if (sol_bool || (kind == K_RAW && len == 0)) {
            v = 0;
        } else if (len < 0 && level == 0xFFFF && !byte_bool && (dword_only || opt == 0x0080 /* SO_LINGER */)) {
            return 0; /* Windows ignores negative optlen on SOL_SOCKET 4-byte options (sock.c:1596) */
        } else {
            if (len < 0) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
            return fault();
        }
    } else {
        if (dword_only && len < 4) return fault();
        if (!user_readable(val, (size_t)len)) return fault();   /* bug: (char *)1 crashed */
        if (byte_bool) v = *(const unsigned char *)val != 0;
        else if (len >= 4) memcpy(&v, val, 4);
        else if (len >= 2) { uint16_t u16 = 0; memcpy(&u16, val, 2); v = u16; }
        else v = *(const unsigned char *)val;   /* BOOL options may be 1 byte */
    }
    switch (kind) {
    case K_TIMEO:
        if (len < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        (opt == 0x1005 ? r.s->snd_ms : r.s->rcv_ms) = (DWORD)v;
        return 0;
    case K_LINGER: {   /* struct linger { u_short l_onoff, l_linger } */
        if (len < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        USHORT onoff = ((const USHORT *)val)[0], ltime = ((const USHORT *)val)[1];
        struct linger l = { onoff, ltime };
        if (sso(s, hl, ho, &l, sizeof l)) return SOCKET_ERROR;
        emu_set(r.s, 0xFFFF, 0x0080, (int)onoff);
        return 0;
    }
    case K_RAW: return sso(s, hl, ho, val, (socklen_t)len);
    case K_EMU: emu_set(r.s, level, opt, v); return 0;
    case K_INT:
        if (hl == SOL_SOCKET && ho == SO_TYPE) { set_wsa(r.s->type == SOCK_DGRAM ? WSAEINVAL : WSAENOPROTOOPT); return SOCKET_ERROR; }
        if (hl == SOL_SOCKET && ho == SO_ERROR) {
            if (len < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
            emu_set(r.s, 0xFFFF, 0x1007, v);
            return 0;
        }
        if (hl == IPPROTO_IP && ho == IP_TOS && (v < 0 || v > 255)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        if (hl == IPPROTO_IPV6 && ho == IPV6_MULTICAST_LOOP) v = v != 0;
        if (hl == SOL_SOCKET && (ho == SO_SNDBUF || ho == SO_RCVBUF)) {
            /* Windows reports the size as set; the host clamps and doubles it. On Windows a send or a datagram
             * larger than the size is still taken whole (SO_SNDBUF 0 only turns Winsock's copy of the data off);
             * a smaller host buffer would make non-blocking sends partial or fail with WSAEWOULDBLOCK and drop
             * datagrams, so the host buffer only ever grows. */
            int cur = 0; socklen_t cl = sizeof cur;
            bool keep = v >= 0 && !getsockopt(s, hl, ho, &cur, &cl) && v <= cur / 2;
            int rc = keep ? 0 : sso(s, hl, ho, &v, sizeof v);
            if (!rc) emu_set(r.s, level, opt, v);
            return rc;
        }
        return sso(s, hl, ho, &v, sizeof v);
    }
    /* K_SPECIAL */
    if (level == 0xFFFF) switch (opt) {
    case 0x0004: case ~0x0004: {   /* SO_REUSEADDR and SO_EXCLUSIVEADDRUSE exclude each other */
        int ru = 0; socklen_t n = sizeof ru; getsockopt(s, SOL_SOCKET, SO_REUSEADDR, &ru, &n);
        if (v && (opt == 0x0004 ? emu_get(r.s, 0xFFFF, ~0x0004) : ru)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        if (opt == 0x0004) return sso(s, SOL_SOCKET, SO_REUSEADDR, &v, sizeof v);
        emu_set(r.s, 0xFFFF, ~0x0004, v != 0);
        return 0;
    }
    case ~0x0080: {   /* SO_DONTLINGER: linger off (on with the kept timeout when FALSE) */
        struct linger l; socklen_t n = sizeof l;
        if (getsockopt(s, SOL_SOCKET, SO_LINGER, &l, &n)) return fail();
        l.l_onoff = !v;
        if (sso(s, SOL_SOCKET, SO_LINGER, &l, sizeof l)) return SOCKET_ERROR;
        emu_set(r.s, 0xFFFF, 0x0080, l.l_onoff);
        return 0;
    }
    case 0x1003: case 0x1004: case 0x1009: case 0x2003: case 0x2004: case 0x2005: case 0x7009: case 0x700A: case 0x700C:
        set_wsa(WSAENOPROTOOPT); return SOCKET_ERROR;   /* read-only (SO_RCVLOWAT/SO_SNDLOWAT: Windows does not set them) */
    case 0x700B: set_state(r.s, ST_CONNECTED); return 0;   /* SO_UPDATE_ACCEPT_CONTEXT */
    }
    if (level == IPPROTO_TCP) switch (opt) {
    case 3: case 17: { if (v <= 0) v = 1; return sso(s, IPPROTO_TCP, ho, &v, sizeof v); }
    case 5: case 14: {   /* TCP_MAXRT (s) / TCP_MAXRTMS (ms); -1 (and 0xFFFF for MAXRTMS): never time out */
        /* The value is a DWORD: values past INT_MAX ms clamp instead of wrapping negative
           (bug: v * 1000 overflowed for v > 2147483 s and Linux failed with EINVAL). */
        uint64_t ms = v == -1 || (opt == 14 && v == 0xFFFF) ? 0 : (uint64_t)(DWORD)v * (opt == 5 ? 1000 : 1);
        int hms = ms > INT_MAX ? INT_MAX : (int)ms;
        return sso(s, IPPROTO_TCP, TCP_USER_TIMEOUT, &hms, sizeof hms);
    }
    case 8: set_wsa(WSAENOPROTOOPT); return SOCKET_ERROR;
    }
    if (level == IPPROTO_UDP) {
        if (opt == WS_UDP_SEND_MSG_SIZE) { int sz = v; return sso(s, IPPROTO_UDP, UDP_SEGMENT, &sz, sizeof sz); }
        int on = v != 0;   /* UDP_RECV_MAX_COALESCED_SIZE: coalescing on; the size is the kernel's */
        if (sso(s, IPPROTO_UDP, UDP_GRO, &on, sizeof on)) return SOCKET_ERROR;
        emu_set(r.s, level, opt, v);
        return 0;
    }
    if (level == 0) switch (opt) {
    case 9: {   /* IP_MULTICAST_IF: an address or an index */
        if (len < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        ip_mreqn m = {}; ip_iface((uint32_t)v, &m);
        return sso(s, IPPROTO_IP, IP_MULTICAST_IF, &m, sizeof m);
    }
    case 12: case 13: {   /* ip_mreq { multiaddr, interface } */
        if (len < 8) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        ip_mreqn m = {}; memcpy(&m.imr_multiaddr, val, 4); uint32_t ifa; memcpy(&ifa, val + 4, 4); ip_iface(ifa, &m);
        return sso(s, IPPROTO_IP, ho, &m, sizeof m);
    }
    case 15: case 16: case 17: case 18: {   /* Windows' ip_mreq_source is { multiaddr, sourceaddr, interface }; Linux swaps the last two */
        if (len < 12) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        ip_mreq_source m; memcpy(&m.imr_multiaddr, val, 4); memcpy(&m.imr_sourceaddr, val + 4, 4); memcpy(&m.imr_interface, val + 8, 4);
        return sso(s, IPPROTO_IP, ho, &m, sizeof m);
    }
    case 14: {
        int p = v ? IP_PMTUDISC_DO : IP_PMTUDISC_DONT;
        if (sso(s, IPPROTO_IP, IP_MTU_DISCOVER, &p, sizeof p)) return SOCKET_ERROR;
        emu_set(r.s, 0, 71, v ? 1 : 2);
        return 0;
    }
    case 71: {
        if (v < 1 || v > 3) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        int p = pmtud_in(v);
        if (sso(s, IPPROTO_IP, IP_MTU_DISCOVER, &p, sizeof p)) return SOCKET_ERROR;
        emu_set(r.s, 0, 71, v);
        return 0;
    }
    }
    if (level == 41 && opt == 71) { if (v < 1 || v > 3) { set_wsa(WSAEINVAL); return SOCKET_ERROR; } int p = pmtud_in(v); return sso(s, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &p, sizeof p); }
    if ((level == 0 || level == 41) && (opt == 40 || opt == 50)) {   /* the TOS/traffic class arrives as one cmsg; which Windows ones to make */
        uint8_t bit = level == 0 ? (opt == 40 ? 1 : 2) : (opt == 40 ? 4 : 8), both = level == 0 ? 3 : 12;
        pthread_mutex_lock(&r.s->m);
        uint8_t o = v ? (uint8_t)(r.s->rcv_opts | bit) : (uint8_t)(r.s->rcv_opts & ~bit);
        pthread_mutex_unlock(&r.s->m);
        int on = (o & both) != 0;
        if (sso(s, hl, ho, &on, sizeof on)) return SOCKET_ERROR;
        tt::ScopedLock l(r.s->m); __atomic_store_n(&r.s->rcv_opts, o, __ATOMIC_RELAXED);
        return 0;
    }
    set_wsa(WSAENOPROTOOPT);
    return SOCKET_ERROR;
}

static int getsockopt_impl(SOCKET h, int level, int opt, char *val, int *len)
{
    if (__builtin_expect(level == 0xFFFF && opt == 0x7008, 0)) {
        if (not_started()) return SOCKET_ERROR;
        if (!val || !len || !user_writable(len, sizeof *len) || (*len >= 0 && *len < (int)sizeof(int)) || !user_writable(val, sizeof(int))) return fault();
        memcpy(val, &open_type, sizeof open_type);
        *len = sizeof(int);
        return 0;
    }
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    int hl, ho, kind;
    if (!map_option(level, opt, &hl, &ho, &kind)) return no_option(level);
    if (level == 41 && (opt == 12 || opt == 13)) { set_wsa(WSAENOPROTOOPT); return SOCKET_ERROR; }
    if (level == 0xFFFF && (opt == 0x0080 || opt == ~0x0080) && r.s->type == SOCK_DGRAM) { set_wsa(WSAENOPROTOOPT); return SOCKET_ERROR; }
    if (sockopt_invalid_for_type(r.s->type, level, opt)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (((level == 0 && opt == 73) || (level == 41 && opt == 72)) && r.s->state != ST_CONNECTED) {
        set_wsa(WSAENOTCONN); return SOCKET_ERROR;
    }
    if (!val || !len || !user_writable(len, sizeof *len) || *len < 0 || !user_writable(val, (size_t)*len)) return fault();
    if (level == 41 && opt == 27 /* IPV6_V6ONLY */ && r.s->family == AF_INET) {
        int ev = emu_get(r.s, 41, 27);
        int bv = ev ? (ev == 2) : 1;
        if (r.s->type != SOCK_STREAM) {
            if (*len < 1) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
            *val = (char)bv; *len = 1;
            return 0;
        }
        if (*len < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        *(DWORD *)val = (DWORD)bv; *len = 4;
        return 0;
    }
    int s = r.fd;
    auto put_dword = [&](DWORD v) { if (*len < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; } *(DWORD *)val = v; *len = 4; return 0; };
    auto put_dword_zlen = [&](DWORD v) { if (*len < 4) { *len = 0; set_wsa(WSAEFAULT); return SOCKET_ERROR; } *(DWORD *)val = v; *len = 4; return 0; };
    auto put_dword_zval = [&](DWORD v) { if (*len < 4) { memset(val, 0, (size_t)*len); set_wsa(WSAEFAULT); return SOCKET_ERROR; } *(DWORD *)val = v; *len = 4; return 0; };
    auto put_bool = [&](bool bv) {
        if (*len >= 4) { DWORD d = bv ? 1u : 0u; memcpy(val, &d, 4); *len = 4; return 0; }
        if (*len >= 2) { WORD w = bv ? 1u : 0u; memcpy(val, &w, 2); *len = 1; return 0; }
        if (*len >= 1) { *val = bv ? 1 : 0; *len = 1; return 0; }
        set_wsa(WSAEFAULT); return SOCKET_ERROR;
    };
    auto host_int = [&](int hl2, int ho2, int *v) { socklen_t n = sizeof *v; *v = 0; return getsockopt(s, hl2, ho2, v, &n) ? fail() : 0; };
    int v = 0;
    switch (kind) {
    case K_TIMEO: return put_dword(opt == 0x1005 ? r.s->snd_ms : r.s->rcv_ms);
    case K_EMU:
        if (level == 0xFFFF && opt == 0x0001) return put_bool(emu_get(r.s, level, opt) != 0);
        return put_dword((DWORD)emu_get(r.s, level, opt));
    case K_LINGER: {
        struct linger l; socklen_t n = sizeof l;
        if (getsockopt(s, hl, ho, &l, &n)) return fail();
        if (*len < 4) { memset(val, 0, (size_t)*len); set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        int eo = 0;
        USHORT onoff = (l.l_onoff && emu_find(r.s, 0xFFFF, 0x0080, &eo) && eo) ? (USHORT)eo : (USHORT)l.l_onoff;
        ((USHORT *)val)[0] = onoff; ((USHORT *)val)[1] = (USHORT)l.l_linger; *len = 4;
        return 0;
    }
    case K_RAW: { socklen_t n = (socklen_t)*len; if (getsockopt(s, hl, ho, val, &n)) return fail(); *len = (int)n; return 0; }
    case K_INT: {
        /* a UDP socket's ICMP errors are no socket error on Windows (a port unreachable is the next
           receive's reset): taken with the error queue (bug: the read left the queue, POLLERR for good) */
        if (ho == SO_ERROR && hl == SOL_SOCKET) {
            if (is_udp(r.s)) { udp_note(r.s, udp_errq_take(s, 0).cls); v = 0; }
            else if (r.s->type == SOCK_STREAM) {
                pthread_mutex_lock(&r.s->m);
                int he = 0; socklen_t n = sizeof he;
                if (getsockopt(s, hl, ho, &he, &n)) { int e = errno; pthread_mutex_unlock(&r.s->m); errno = e; return fail(); }
                v = he ? errno_to_wsa(he) : 0;
                if (v) {
                    if (r.s->state == ST_CONNECTING) {
                        r.s->connect_err = he;
                        r.s->errs[4] = v;
                        r.s->state = ST_FRESH;
                        r.s->afd_mute = 0;
                        update_interest(r.s);
                    }
                } else if (r.s->peek_err) {
                    v = errno_to_wsa(r.s->peek_err);
                    r.s->peek_err = 0;
                } else if (r.s->errs[4]) {
                    v = r.s->errs[4];
                }
                pthread_mutex_unlock(&r.s->m);
            } else {
                if (host_int(hl, ho, &v)) return SOCKET_ERROR;
                if (v) v = errno_to_wsa(v);
            }
            if (!v) {
                int ev = 0;
                if (emu_find(r.s, 0xFFFF, 0x1007, &ev) && ev) { v = ev; emu_set(r.s, 0xFFFF, 0x1007, 0); }
            }
        } else if (host_int(hl, ho, &v)) return SOCKET_ERROR;
        if (ho == SO_TYPE && hl == SOL_SOCKET) v = r.s->type;
        if (hl == SOL_SOCKET && (ho == SO_RCVBUF || ho == SO_SNDBUF) && !emu_find(r.s, level, opt, &v)) v = 65536;   /* as set, else Windows' default for both (the host's sizes differ per protocol and say nothing a program can use) */
        if (hl == SOL_SOCKET && (ho == SO_RCVBUF || ho == SO_SNDBUF)) return put_dword_zval((DWORD)v);
        if (hl == SOL_SOCKET && (ho == SO_ERROR || ho == SO_TYPE)) return put_dword((DWORD)v);
        if ((hl == IPPROTO_TCP && ho == TCP_KEEPCNT) ||
            (hl == IPPROTO_IP && (ho == IP_PKTINFO || ho == IP_RECVTTL)) ||
            (hl == IPPROTO_IPV6 && (ho == IPV6_RECVPKTINFO || ho == IPV6_RECVHOPLIMIT)))
            return put_dword_zlen((DWORD)v);
        if (hl == SOL_SOCKET && (ho == SO_BROADCAST || ho == SO_OOBINLINE))
            return put_bool(v != 0);
        if ((hl == SOL_SOCKET && (ho == SO_KEEPALIVE || ho == SO_DONTROUTE)) ||
            (hl == IPPROTO_TCP && ho == TCP_NODELAY) ||
            (hl == IPPROTO_IPV6 && ho == IPV6_V6ONLY && r.s->type != SOCK_STREAM /* (a TCP socket's is a DWORD) */)) {
            if (*len < 1) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
            *val = v ? 1 : 0; *len = 1;
            return 0;
        }
        if (*len >= 4) { *(int *)val = v; *len = 4; } else if (*len >= 1) { *val = (char)v; *len = 1; } else { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        return 0;
    }
    }
    /* K_SPECIAL */
    if (level == 0xFFFF) switch (opt) {
    case 0x0004: if (host_int(SOL_SOCKET, SO_REUSEADDR, &v)) return SOCKET_ERROR; return put_bool(v != 0);
    case ~0x0004: return put_bool(emu_get(r.s, 0xFFFF, ~0x0004) != 0);
    case ~0x0080: { struct linger l; socklen_t n = sizeof l; if (getsockopt(s, SOL_SOCKET, SO_LINGER, &l, &n)) return fail(); return put_bool(!l.l_onoff); }
    case 0x1003: case 0x1004: if (host_int(SOL_SOCKET, ho, &v)) return SOCKET_ERROR; return put_dword((DWORD)v);
    case 0x2003: return put_dword(r.s->type == SOCK_STREAM ? 0xFFFFFFFF : 65507);   /* SO_MAX_MSG_SIZE */
    case 0x7009: case 0x700A: return put_dword(r.s->type == SOCK_STREAM ? 0 : 65467);   /* SO_MAXDG, SO_MAXPATHDG */
    case 0x700C: return put_dword(r.s->type == SOCK_STREAM && r.s->state == ST_CONNECTED ? (DWORD)(time(nullptr) - r.s->connected_at) : 0xFFFFFFFF);   /* SO_CONNECT_TIME */
    case 0x700B: case 0x7010: set_wsa(WSAENOPROTOOPT); return SOCKET_ERROR;
    case 0x2004: case 0x2005: {   /* SO_PROTOCOL_INFOA / W */
        WSAPROTOCOL_INFOW_ p; protocol_info(&p, r.s->family, r.s->type, r.s->proto);
        if (opt == 0x2005) { if (*len < (int)sizeof p) { *len = sizeof p; set_wsa(WSAEFAULT); return SOCKET_ERROR; } memcpy(val, &p, sizeof p); return 0; }
        const int alen = 116 + 256;
        if (*len < alen) { *len = alen; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        memcpy(val, &p, 116);
        tt_utf16_to_utf8(p.szProtocol, -1, val + 116, 256);
        return 0;
    }
    case 0x1009: {   /* SO_BSP_STATE: CSADDR_INFO { local, remote, type, protocol } then the addresses */
        struct { WS_SOCKET_ADDRESS l, r; INT type, proto; } ci = {};
        size_t hdr = sizeof ci, alen = r.s->family == AF_INET6 ? 28 : 16;
        sockaddr_storage la, ra; socklen_t ll = sizeof la, rl = sizeof ra;
        bool hl_ = !getsockname(s, (sockaddr *)&la, &ll) && !unbound_addr(&la), hr = !getpeername(s, (sockaddr *)&ra, &rl);
        size_t need = hdr + 2 * alen;
        if ((size_t)*len < need) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        memset(val, 0, need);
        char *a1 = val + hdr, *a2 = a1 + alen;
        if (hl_) { int n = (int)alen; addr_out(&la, ll, a1, &n); ci.l.lpSockaddr = a1; ci.l.iSockaddrLength = (INT)alen; }
        if (hr) { int n = (int)alen; addr_out(&ra, rl, a2, &n); ci.r.lpSockaddr = a2; ci.r.iSockaddrLength = (INT)alen; }
        ci.type = r.s->type; ci.proto = r.s->proto;
        memcpy(val, &ci, hdr);
        return 0;
    }
    }
    if (level == IPPROTO_TCP) switch (opt) {
    case 3: case 17: if (host_int(IPPROTO_TCP, ho, &v)) return SOCKET_ERROR; return put_dword_zlen((DWORD)v);
    case 5: case 14: if (host_int(IPPROTO_TCP, TCP_USER_TIMEOUT, &v)) return SOCKET_ERROR; return put_dword(opt == 5 ? (v ? (DWORD)(v / 1000) : 0xFFFFFFFF) : (v ? (DWORD)v : 0xFFFF));
    case 8: { int m = 0; if (ioctl(s, SIOCATMARK, &m)) return fail(); return put_dword(m ? 1 : 0); }
    }
    if (level == IPPROTO_UDP) {
        if (opt == WS_UDP_SEND_MSG_SIZE) { if (host_int(IPPROTO_UDP, UDP_SEGMENT, &v)) return SOCKET_ERROR; return put_dword((DWORD)v); }
        return put_dword((DWORD)emu_get(r.s, level, opt));
    }
    if (level == 0) switch (opt) {
    case 9: { in_addr a = {}; socklen_t n = sizeof a; if (getsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &a, &n)) return fail(); return put_dword(a.s_addr); }
    case 14: if (host_int(IPPROTO_IP, IP_MTU_DISCOVER, &v)) return SOCKET_ERROR; return put_dword(r.s->type == SOCK_STREAM ? (v != IP_PMTUDISC_DONT) : (v == IP_PMTUDISC_DO || v == IP_PMTUDISC_PROBE));
    case 71: { int ev = 0; return put_dword(emu_find(r.s, 0, 71, &ev) ? (DWORD)ev : 0u); }
    case 12: case 13: case 15: case 16: case 17: case 18: set_wsa(WSAENOPROTOOPT); return SOCKET_ERROR;
    }
    if (level == 41 && opt == 71) { if (host_int(IPPROTO_IPV6, IPV6_MTU_DISCOVER, &v)) return SOCKET_ERROR; return put_dword((DWORD)pmtud_out(v)); }
    if ((level == 0 || level == 41) && (opt == 40 || opt == 50)) {
        uint8_t bit = level == 0 ? (opt == 40 ? 1 : 2) : (opt == 40 ? 4 : 8);
        return opt == 40 ? put_dword_zlen((r.s->rcv_opts & bit) != 0) : put_dword((r.s->rcv_opts & bit) != 0);
    }
    set_wsa(WSAENOPROTOOPT);
    return SOCKET_ERROR;
}

/* a successful call clears the error, as on Windows (Wine's test_so_debug and others check it) */
WINAPI int tt_ws2::tt_setsockopt(SOCKET h, int level, int opt, const char *val, int len)
{ int r = setsockopt_impl(h, level, opt, val, len); if (!r) set_wsa(0); return r; }
WINAPI int tt_ws2::tt_getsockopt(SOCKET h, int level, int opt, char *val, int *len)
{ int r = getsockopt_impl(h, level, opt, val, len); if (!r) set_wsa(0); return r; }
WINAPI int tt_ws2::tt_ioctlsocket(SOCKET h, LONG cmd, ULONG *arg)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!user_writable(arg, sizeof *arg)) return fault();   /* bug: (u_long *)1 crashed */
    switch ((ULONG)cmd) {
    case FIONBIO_W:
        if (!*arg && selected(r.s)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }   /* WSAEventSelect/WSAAsyncSelect sockets stay non-blocking */
        r.s->nonblock = *arg != 0;
        return 0;
    case FIONREAD_W: { int n = 0; if (ioctl(r.fd, FIONREAD, &n)) return fail(); *arg = (ULONG)n; return 0; }
    case SIOCATMARK_W: {   /* TRUE: no OOB data waiting (bug: it returned Linux's "at the mark", FALSE without any OOB data) */
        if (r.s->type != SOCK_STREAM) { *arg = 1; return 0; }
        __atomic_store_n(&r.s->oob_used, true, __ATOMIC_RELAXED);
        int inl = 0; socklen_t n = sizeof inl; getsockopt(r.fd, SOL_SOCKET, SO_OOBINLINE, &inl, &n);
        /* inline: FALSE while urgent data is anywhere ahead in the stream (bug: Linux's "at the mark" said
           TRUE before the mark); the kernel reports pending urgent data as POLLPRI until it is read past */
        if (inl) { pollfd p = { r.fd, POLLPRI, 0 }; if (poll(&p, 1, 0) < 0) return fail(); *arg = !(p.revents & POLLPRI); return 0; }
        char c; ssize_t k = recv(r.fd, &c, 1, MSG_OOB | MSG_PEEK | MSG_DONTWAIT);
        *arg = k == 1 ? 0 : 1;
        return 0;
    }
    }
    set_wsa(WSAEINVAL);
    return SOCKET_ERROR;
}

/* ------------------------------------------------------------------ select / poll */

typedef struct { UINT fd_count; SOCKET fd_array[1]; } WS_FD_SET;

/* a small array of srefs: on the stack up to 32 */
struct sref_array {
    sref small[32]; std::unique_ptr<sref[]> big; sref *p;
    explicit sref_array(size_t n) : p(small) { if (n > 32) { big.reset(new sref[n]); p = big.get(); for (size_t i = 0; i < n; i++) p[i].mark = (uintptr_t)this; } }
};
/* poll() for select/WSAPoll. The sockets stay pinned (their fds open, the numbers unused) and, while it
 * sleeps, registered as waiters: a closesocket from another thread or from an APC ends the wait, and
 * gone[i] reports that socket (bug: the pin dropped right after the fd was copied, so poll slept on a
 * dead descriptor or reported a reused one's readiness for the closed socket). A UDP error that is
 * nothing on Windows (udp_poll_err) is no readiness, and the wait goes on for the rest of the timeout
 * when nothing else is ready. */
static int poll_sockets(pollfd *p, sref *refs, size_t n, int64_t timeout_ns, bool *gone)
{
    auto sk = [&](size_t i) -> tt_sock * { return refs[i].s; };
    int64_t end = 0;
    if (timeout_ns > 0) {
        int64_t now0 = mono_ns();
        end = timeout_ns > INT64_MAX - now0 ? INT64_MAX : now0 + timeout_ns;
    }
    /* a reset found before (by a send, a wait) is readiness until a receive reports it (bug: select said
       not readable while recv failed) */
    /* likewise a connection a WSAAccept condition deferred: still in the listen queue on Windows */
    auto pending_in = [](tt_sock *s) { return (is_udp(s) && udp_readable_pending(s)) || __atomic_load_n(&s->deferred_fd, __ATOMIC_RELAXED) >= 0; };
    bool pend = false;
    for (size_t i = 0; i < n; i++) if (tt_sock *s = sk(i); s && (p[i].events & POLLIN) && pending_in(s)) { pend = true; break; }
    if (pend) timeout_ns = 0;
    /* alertable like wait_fd: APCs run while it waits and the wait goes on (Wine sock.c test_select:
       an APC queued before a select that times out runs, one before a select that is ready at once
       does not) */
    tt_thread *me = timeout_ns ? sock_thread() : nullptr;
    const sigset_t *open = nullptr;
    sock_waiter wsmall[32]; std::unique_ptr<sock_waiter[]> wbig; sock_waiter *w = wsmall;
    if (me) {
        open = sockwake_open_mask();
        if (n > 32) { wbig.reset(new sock_waiter[n]); w = wbig.get(); }
    }
    auto unregister = [&](size_t k) { for (size_t i = 0; i < k; i++) if (sk(i)) waiter_remove(sk(i), &w[i]); };
    auto rem_ts = [&](timespec &ts) -> timespec * {
        if (timeout_ns < 0) return nullptr;
        if (timeout_ns == 0) { ts = { 0, 0 }; return &ts; }
        int64_t sec = timeout_ns / 1000000000LL;
        long nsec = (long)(timeout_ns % 1000000000LL);
        if (sec > INT_MAX) { sec = INT_MAX; nsec = 0; }   /* never wrap 32-bit time_t negative on i386 */
        ts = { (time_t)sec, nsec };
        return &ts;
    };
    bool probed = false;
    for (;;) {
        int r;
        /* Fast probe when data is already ready: avoids waiter_add/waiter_remove locking on hot select() loops. */
        if (me && !probed) {
            probed = true;
            do r = poll(p, n, 0); while (r < 0 && errno == EINTR);
            if (r > 0) goto check_ready;
        }
        for (;;) {
            if (!me) {
                timespec ts;
                r = ppoll(p, n, rem_ts(ts), nullptr);
                if (r < 0 && errno == EINTR) {
                    if (timeout_ns > 0) { int64_t now = mono_ns(); if (now >= end) { r = 0; break; } timeout_ns = end - now; }
                    continue;
                }
                break;
            }
            size_t k = 0;
            for (; k < n; k++) if (tt_sock *s = sk(k)) { w[k] = { nullptr, sockwake_tid, false, s, nullptr, me }; if (waiter_add(s, &w[k], refs[k].fd) < 0) break; }
            if (k < n) { unregister(k); r = 0; break; }   /* closed meanwhile: gone below */
            timespec ts;
            timespec *tp = rem_ts(ts);
            __atomic_store_n(&me->sock_wait, 1, __ATOMIC_SEQ_CST);
            if (__atomic_load_n(&me->apcs, __ATOMIC_SEQ_CST)) { timespec z = {}; r = ppoll(p, n, &z, open); if (!r) { r = -1; errno = EINTR; } }   /* ready wins over APCs */
            else r = ppoll(p, n, tp, open);
            int e = errno;
            __atomic_store_n(&me->sock_wait, 0, __ATOMIC_RELAXED);
            unregister(n);   /* before APCs run: they may close a socket or end the thread */
            bool aborted = false;
            for (size_t i = 0; i < n; i++) if (sk(i) && __atomic_load_n(&w[i].aborted, __ATOMIC_ACQUIRE)) aborted = true;
            if (aborted) { r = 0; break; }
            if (r >= 0 || e != EINTR) { errno = e; break; }
            if (__atomic_load_n(&me->apcs, __ATOMIC_ACQUIRE)) run_user_apcs();
            if (timeout_ns > 0) { int64_t now = mono_ns(); if (now >= end) { r = 0; break; } timeout_ns = end - now; }
        }
    check_ready:
        if (r < 0) return r;
        /* a socket closed while it was polled (its fd retired, still ours: no foreign readiness) */
        bool any_gone = false;
        for (size_t i = 0; i < n; i++)
            if (tt_sock *s = sk(i); s && __atomic_load_n(&s->o->u.file.fd, __ATOMIC_ACQUIRE) != refs[i].fd) { gone[i] = true; any_gone = true; p[i].revents = 0; }
        if (any_gone) { int c = 0; for (size_t i = 0; i < n; i++) c += gone[i] || p[i].revents; return c; }
        if (pend)
            for (size_t i = 0; i < n; i++)
                if (tt_sock *s = sk(i); s && (p[i].events & POLLIN) && !(p[i].revents & POLLIN) && pending_in(s)) { if (!p[i].revents) r++; p[i].revents |= POLLIN; }
        if (r <= 0) return r;
        int dropped = 0;
        for (size_t i = 0; i < n; i++)
            if ((p[i].revents & POLLERR) && sk(i) && is_udp(sk(i))) {   /* with data too: no ICMP error is an except condition on Windows */
                p[i].revents &= ~POLLERR;
                if (udp_poll_err(sk(i), refs[i].fd) && (p[i].events & POLLIN)) p[i].revents |= POLLIN;
                if (!p[i].revents) dropped++;
            }
        if (dropped < r) return r - dropped;
        if (timeout_ns > 0) { int64_t now = mono_ns(); if (now >= end) return 0; timeout_ns = end - now; }
        else if (!timeout_ns) return 0;
    }
}
static WINAPI int tt_select(int nfds, WS_FD_SET *rs, WS_FD_SET *ws, WS_FD_SET *es, const WS_TIMEVAL *tv)
{
    if (not_started()) return SOCKET_ERROR;
    (void)nfds;
    WS_FD_SET *sets[3] = { rs, ws, es };
    UINT counts[3] = { 0, 0, 0 };
    size_t cap = 0;
    for (int i = 0; i < 3; i++) {   /* bug: bad set pointers crashed instead of WSAEFAULT; >64 sockets were silently dropped */
        WS_FD_SET *set = sets[i];
        if (!set) continue;
        if (!user_writable(set, sizeof set->fd_count)) return fault();
        UINT n = set->fd_count;
        if (n > (SIZE_MAX - offsetof(WS_FD_SET, fd_array)) / sizeof(SOCKET)) return fault();
        if (n && !user_writable(set, offsetof(WS_FD_SET, fd_array) + (size_t)n * sizeof(SOCKET), SIZE_MAX)) return fault();
        if (n > SIZE_MAX - cap) return fault();
        counts[i] = n;
        cap += n;
    }
    int64_t timeout_ns = -1;
    if (tv) {
        if (!user_readable(tv, sizeof *tv)) return fault();
        if (tv->tv_sec < 0 || tv->tv_usec < 0) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        constexpr int64_t MAX_SEC = (INT64_MAX / 1000000000LL) - 1;
        int64_t sec = tv->tv_sec, usec = tv->tv_usec;
        if (sec >= MAX_SEC) timeout_ns = INT64_MAX;
        else {
            int64_t ns = sec * 1000000000LL;
            int64_t uns = usec > (INT64_MAX - ns) / 1000LL ? (INT64_MAX - ns) : usec * 1000LL;
            timeout_ns = ns + uns;
        }
    }
    /* poll() avoids FD_SETSIZE limits; rebuild Windows' arrays afterwards */
    pollfd psmall[8]; std::vector<pollfd> pbig;
    SOCKET ssmall[8]; std::vector<SOCKET> sbig;
    int osmall[8]; std::vector<int> obig;
    bool gsmall[8] = {}; std::vector<char> gbig;
    pollfd *pfd = psmall; SOCKET *sock = ssmall; int *owner = osmall; bool *gone = gsmall;   /* owner: bitmask of which sets the socket came from */
    if (cap > 8) { pbig.resize(cap); sbig.resize(cap); obig.resize(cap); gbig.assign(cap, 0); pfd = pbig.data(); sock = sbig.data(); owner = obig.data(); gone = (bool *)gbig.data(); }
    std::vector<size_t> htab;
    size_t hmask = 0;
    unsigned hshift = 64 - 7;
    if (cap > 64) {
        size_t sz = 128;
        while (sz / 2 < cap && sz <= (SIZE_MAX >> 1)) { sz <<= 1; hshift--; }
        if (sz > cap) { htab.assign(sz, SIZE_MAX); hmask = sz - 1; }
    }
    sref_array refs(cap);
    size_t cnt = 0;
    bool bad = false;
    auto add = [&](WS_FD_SET *set, UINT n, int bit, short ev) {
        if (!set || !n) return;
        const SOCKET *arr = (const SOCKET *)((const char *)set + offsetof(WS_FD_SET, fd_array));
        for (UINT i = 0; i < n; i++) {
            SOCKET s = arr[i];
            size_t k = cnt, b = 0;
            if (!hmask) {
                for (size_t j = 0; j < cnt; j++) if (sock[j] == s) { k = j; break; }
            } else {
                b = (size_t)(((uint64_t)s * 11400714819323198485ull) >> hshift);
                while (htab[b] != SIZE_MAX) {
                    if (sock[htab[b]] == s) { k = htab[b]; break; }
                    b = (b + 1) & hmask;
                }
            }
            if (k == cnt) {
                if (!refs.p[k].get(s)) { bad = true; return; }
                pfd[k] = { refs.p[k].fd, 0, 0 }; sock[k] = s; owner[k] = 0;
                if (hmask) htab[b] = k;
                cnt++;
            }
            pfd[k].events |= ev; owner[k] |= bit;
        }
    };
    add(rs, counts[0], 1, POLLIN); add(ws, counts[1], 2, POLLOUT); add(es, counts[2], 4, POLLPRI);
    if (bad) { set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
    if (!cnt) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }   /* no sockets at all, also with a timeout (bug: it slept) */
    for (size_t i = 0; i < cnt; i++) {
        tt_sock *s = refs.p[i].s;
        /* Unconnected TCP sockets are neither readable nor writable on Windows (Linux reports POLLOUT|POLLHUP
         * immediately even with events==0). Pass fd=-1 to poll() so select() still waits for tv / other sockets
         * while poll_sockets() keeps waiter_add() on refs.p[i] so closesocket() still wakes it. */
        if (s->type == SOCK_STREAM && s->state == ST_FRESH) {
            pfd[i].fd = -1; pfd[i].events = 0;
            if (s->errs[4] && (owner[i] & 4)) timeout_ns = 0;
        }
    }
    if (poll_sockets(pfd, refs.p, cnt, timeout_ns, gone) < 0) return fail();
    /* a socket closed during the select: readable when it is in the read set, else the select fails
       with WSAENOTSOCK and clears the sets (Windows, Wine sock.c test_select) */
    for (size_t i = 0; i < cnt; i++)
        if (gone[i]) {
            if (owner[i] & 1) pfd[i].revents = POLLIN;
            else {
                if (rs) rs->fd_count = 0;
                if (ws) ws->fd_count = 0;
                if (es) es->fd_count = 0;
                set_wsa(WSAENOTSOCK);
                return SOCKET_ERROR;
            }
        }
    for (size_t i = 0; i < cnt; i++) {
        tt_sock *s = refs.p[i].s;
        if (!gone[i] && s->type == SOCK_STREAM && s->state == ST_FRESH) {
            pfd[i].revents = (s->errs[4] && (owner[i] & 4)) ? POLLERR : 0;
        } else if (!gone[i] && s->type == SOCK_STREAM && (pfd[i].revents & POLLPRI)) {
            int inl = 0; socklen_t il = sizeof inl;
            if (!getsockopt(pfd[i].fd, SOL_SOCKET, SO_OOBINLINE, &inl, &il) && inl) pfd[i].revents &= ~POLLPRI;
        }
    }
    int total = 0;
    auto rebuild_set = [&](WS_FD_SET *set) {
        if (!set) return;
        int want_bits = (set == rs ? 1 : 0) | (set == ws ? 2 : 0) | (set == es ? 4 : 0);
        SOCKET *arr = (SOCKET *)((char *)set + offsetof(WS_FD_SET, fd_array));
        UINT k = 0;
        for (size_t i = 0; i < cnt; i++) {
            short r = pfd[i].revents;
            bool hit = ((want_bits & 1) && (owner[i] & 1) && (r & (POLLIN | POLLHUP | POLLERR))) ||
                       ((want_bits & 2) && (owner[i] & 2) && (r & POLLOUT)) ||
                       ((want_bits & 4) && (owner[i] & 4) && (r & (POLLPRI | POLLERR)));
            if (hit) { arr[k++] = sock[i]; total++; }
        }
        set->fd_count = k;
    };
    rebuild_set(rs);
    if (ws != rs) rebuild_set(ws);
    if (es != rs && es != ws) rebuild_set(es);
    return total;
}
static WINAPI int tt___WSAFDIsSet(SOCKET s, WS_FD_SET *set)
{
    if (!set) return 0;
    const SOCKET *arr = (const SOCKET *)((const char *)set + offsetof(WS_FD_SET, fd_array));
    for (UINT i = 0; i < set->fd_count; i++) if (arr[i] == s) return 1;
    return 0;
}

#define WP_RDNORM 0x0100
#define WP_RDBAND 0x0200
#define WP_WRNORM 0x0010
#define WP_ERR 0x0001
#define WP_HUP 0x0002
#define WP_NVAL 0x0004
WINAPI int tt_ws2::tt_WSAPoll(WSAPOLLFD *fds, ULONG n, int timeout)
{
    if (not_started()) return SOCKET_ERROR;
    if (!n) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }   /* bug: an empty array slept for the timeout and succeeded */
    if ((size_t)n > SIZE_MAX / sizeof *fds || !user_writable(fds, n * sizeof *fds, SIZE_MAX)) return fault();
    pollfd psmall[32]; std::vector<pollfd> pbig;
    bool gsmall[32] = {}; std::vector<char> gbig;
    pollfd *p = psmall; bool *gone = gsmall;
    if (n > 32) { pbig.resize(n); gbig.assign(n, 0); p = pbig.data(); gone = (bool *)gbig.data(); }
    sref_array refs(n);
    ULONG valid_cnt = 0;
    bool bad_events = false;
    for (ULONG i = 0; i < n; i++) {
        sref &r = refs.p[i];
        /* what can be asked for; POLLPRI and POLLWRBAND are not, the rest only comes back */
        if (fds[i].fd != INVALID_SOCKET && (fds[i].events & ~(WP_RDNORM | WP_RDBAND | WP_WRNORM))) bad_events = true;
        p[i].fd = fds[i].fd != INVALID_SOCKET && r.get(fds[i].fd) ? r.fd : -1;
        if (p[i].fd >= 0) valid_cnt++;
        short ev = 0;
        if (fds[i].events & WP_RDNORM) ev |= POLLIN;
        if (fds[i].events & WP_RDBAND) ev |= POLLPRI;
        if (fds[i].events & WP_WRNORM) ev |= POLLOUT;
        if (p[i].fd >= 0 && r.s && r.s->type == SOCK_STREAM && r.s->state == ST_CONNECTED &&
            !__atomic_load_n(&r.s->rd_shut, __ATOMIC_ACQUIRE)) ev |= POLLRDHUP;
        p[i].events = ev;
        p[i].revents = 0;
    }
    if (!valid_cnt) {
        for (ULONG i = 0; i < n; i++) fds[i].revents = (fds[i].fd != INVALID_SOCKET || (fds[i].events & ~(WP_RDNORM | WP_RDBAND | WP_WRNORM))) ? WP_NVAL : 0;
        set_wsa(WSAENOTSOCK);
        return SOCKET_ERROR;
    }
    if (bad_events) {
        for (ULONG i = 0; i < n; i++) fds[i].revents = 0;
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    int64_t timeout_ns = timeout < 0 ? -1 : (int64_t)timeout * 1000000LL;
    int r = poll_sockets(p, refs.p, n, timeout_ns, gone);
    if (r < 0) return fail();
    r = 0;
    for (ULONG i = 0; i < n; i++) {
        short re = 0, h = p[i].revents;
        bool pre_invalid = (p[i].fd < 0);
        if (pre_invalid) {
            if (fds[i].fd != INVALID_SOCKET || (fds[i].events & ~(WP_RDNORM | WP_RDBAND | WP_WRNORM))) re |= WP_NVAL;
        } else if (gone[i]) {
            re |= WP_NVAL;   /* closed during the poll too (Wine sock.c test_poll) */
        } else {
            tt_sock *s = refs.p[i].s;
            bool hup = (h & (POLLHUP | POLLRDHUP)) != 0;
            if (h & POLLIN) {
                if (hup && s && s->type == SOCK_STREAM && s->state == ST_CONNECTED) {
                    char c;
                    ssize_t pk = recv(p[i].fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
                    if (pk > 0) re |= WP_RDNORM;
                    else if (pk < 0 && errno != EAGAIN && errno != EINTR) {
                        int e = errno;
                        note_stream_rst(s, e);
                        pthread_mutex_lock(&s->m);
                        if (!s->peek_err) s->peek_err = e;
                        pthread_mutex_unlock(&s->m);
                    }
                } else re |= WP_RDNORM;
            }
            if (h & POLLPRI) {
                if (s && s->type == SOCK_STREAM) __atomic_store_n(&s->oob_used, true, __ATOMIC_RELAXED);
                int inl = 0; socklen_t il = sizeof inl;
                if (!getsockopt(p[i].fd, SOL_SOCKET, SO_OOBINLINE, &inl, &il) && inl) {
                    if (fds[i].events & WP_RDNORM) re |= WP_RDNORM;
                } else re |= WP_RDBAND;
            }
            if (h & POLLOUT) re |= WP_WRNORM;
            if (h & POLLERR) re |= WP_ERR;
            if (hup) re |= WP_HUP;
            if (s && s->type == SOCK_STREAM && __atomic_load_n(&s->reset_err, __ATOMIC_ACQUIRE)) re |= WP_ERR | WP_HUP;
            if (h & POLLNVAL) re |= WP_NVAL;
        }
        fds[i].revents = re;
        if (re && !pre_invalid) r++;
    }
    return wsa_ok(r);
}

/* ------------------------------------------------------------------ WSASend/WSARecv */

/* a WSABUF array as host iovecs: up to 16 on the stack, so a send or receive allocates nothing
 * (bug: every WSASend/WSARecv(From) built a std::vector; a huge count aborted the process) */
struct iov_list {
    iovec small[16]; std::vector<iovec> big; iovec *p = small;
    bool set(const WSABUF *b, DWORD n)
    {
        if (n && !b) { set_wsa(WSAEFAULT); return false; }
        if (n > 16) {
            if (n > 1024) { set_wsa(WSAENOBUFS); return false; }   /* past the host's IOV_MAX */
            big.resize(n); p = big.data();
        }
        for (DWORD i = 0; i < n; i++) p[i] = { b[i].buf, b[i].len };
        return true;
    }
};
/* a source-address buffer smaller than an address of the family fails with WSAEFAULT before anything
 * is received (bug: a negative length copied the whole address over the caller's memory). Stream
 * sockets ignore from and fromlen, as on Windows (bug: a TCP recvfrom with fromlen 0 failed). */
static bool from_ok(const tt_sock *s, void *from, const int *fromlen)
{
    if (!from || s->type == SOCK_STREAM) return true;
    int need = s->family == AF_INET6 ? 28 : s->family == AF_INET ? 16 : 2;
    if (fromlen && user_readable(fromlen, sizeof *fromlen) && *fromlen >= need && user_writable(from, (size_t)*fromlen)) return true;
    set_wsa(WSAEFAULT);
    return false;
}
/* the overlapped forms check the WSABUF array as iov_list does */
static bool bufs_ok(const WSABUF *b, DWORD n)
{
    if (n && !b) { set_wsa(WSAEFAULT); return false; }
    if (n > 1024) { set_wsa(WSAENOBUFS); return false; }
    return true;
}

static __attribute__((noinline)) void trace_wsa_send(SOCKET h, int fd, DWORD n, size_t total, WSAOV *ov, int rc,
                                                     bool sent_known, DWORD sent_val, int wsa, const uint8_t *head, size_t head_n)
{
    int e = errno;
    char hex[32] = "";
    if (head_n) {
        int off = 0;
        for (size_t i = 0; i < head_n && off < (int)sizeof hex - 1; i++)
            off += snprintf(hex + off, sizeof hex - (size_t)off, "%s%02x", i ? " " : "", head[i]);
    }
    char sent_s[16];
    if (sent_known) snprintf(sent_s, sizeof sent_s, "%u", (unsigned)sent_val);
    else strcpy(sent_s, "?");
    TT_TRACE("WSASend(%p fd %d, %u bufs %zu bytes, ov=%p) -> rc=%d sent=%s wsa=%d%s%s\n",
             (void *)h, fd, (unsigned)n, total, (void *)ov, rc, sent_s, wsa,
             head_n ? " hex=" : "", hex);
    errno = e;
}

static WINAPI int tt_WSASendTo(SOCKET h, WSABUF *bufs, DWORD n, DWORD *sent, DWORD flags, const void *to, int tolen, WSAOV *ov, void *cb)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!ov && (!sent || !user_writable(sent, sizeof *sent))) return fault();
    if (ov && cb && r.o->port) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (__atomic_load_n(&r.s->wr_shut, __ATOMIC_ACQUIRE)) { set_wsa(WSAESHUTDOWN); return SOCKET_ERROR; }
    sockaddr_storage ss; socklen_t tl = 0;
    if (to && tolen) { tl = addr_in(to, tolen, &ss); if (!tl) return fault(); }
    /* Snapshot buffer totals and stream prefix before submit/send: overlapped buffers may be freed by another thread once submitted. */
    size_t dbg_total = 0;
    uint8_t dbg_head[8] = {};
    size_t dbg_head_n = 0;
    if (tt_debug >= 2 && bufs && n && n <= 1024) {
        size_t bufs_sz = (size_t)n * sizeof(WSABUF);
        if (user_readable(bufs, bufs_sz, bufs_sz)) {
            bool head_ok = (r.s->type == SOCK_STREAM);
            for (DWORD i = 0; i < n; i++) {
                dbg_total += bufs[i].len;
                if (head_ok && dbg_head_n < sizeof dbg_head && bufs[i].len) {
                    size_t take = sizeof dbg_head - dbg_head_n;
                    if (bufs[i].len < take) take = bufs[i].len;
                    if (bufs[i].buf && user_readable(bufs[i].buf, take)) {
                        memcpy(dbg_head + dbg_head_n, bufs[i].buf, take);
                        dbg_head_n += take;
                    } else {
                        head_ok = false;
                    }
                }
            }
        }
    }
    if (ov) {
        if (!bufs_ok(bufs, n)) {
            if (tt_debug >= 2) trace_wsa_send(h, r.fd, n, dbg_total, ov, SOCKET_ERROR, true, 0, wsa_error, dbg_head, dbg_head_n);
            return SOCKET_ERROR;
        }
        DWORD local_sent = 0;
        int rc = submit_send_ov(r.o.get(), r.s, bufs, n, (int)(flags & 1), tl ? &ss : nullptr, tl, nullptr, 0, ov, cb, sent ? sent : &local_sent);
        /* Never dereference caller's *sent after submit()/finish(): an IOCP worker may have freed it. */
        if (tt_debug >= 2) trace_wsa_send(h, r.fd, n, dbg_total, ov, rc, !(rc == 0 && sent), (rc == 0 && !sent) ? local_sent : 0, rc == 0 ? 0 : wsa_error, dbg_head, dbg_head_n);
        return wsa_ok(rc);
    }
    iov_list v;
    if (!v.set(bufs, n)) {
        if (tt_debug >= 2) trace_wsa_send(h, r.fd, n, dbg_total, nullptr, SOCKET_ERROR, true, 0, wsa_error, dbg_head, dbg_head_n);
        return SOCKET_ERROR;
    }
    ssize_t k = do_sendmsg(r, v.p, (int)n, tl ? (sockaddr *)&ss : nullptr, tl, (int)flags);
    if (k < 0) {
        int rc = fail();
        if (tt_debug >= 2) trace_wsa_send(h, r.fd, n, dbg_total, nullptr, rc, true, 0, wsa_error, dbg_head, dbg_head_n);
        return rc;
    }
    if (sent) *sent = (DWORD)k;
    if (tt_debug >= 2) trace_wsa_send(h, r.fd, n, dbg_total, nullptr, 0, true, (DWORD)k, 0, dbg_head, dbg_head_n);
    return wsa_ok(0);
}
static WINAPI int tt_WSASend(SOCKET h, WSABUF *bufs, DWORD n, DWORD *sent, DWORD flags, WSAOV *ov, void *cb)
{ return tt_WSASendTo(h, bufs, n, sent, flags, nullptr, 0, ov, cb); }
static WINAPI int tt_WSARecvFrom(SOCKET h, WSABUF *bufs, DWORD n, DWORD *recvd, DWORD *flags, void *from, int *fromlen, WSAOV *ov, void *cb)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!n) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (!ov && (!recvd || !user_writable(recvd, sizeof *recvd))) return fault();
    if (ov && cb && r.o->port) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    int hf = host_rflags(flags ? (int)*flags : 0) & ~MSG_WAITALL;
    if (!from_ok(r.s, from, fromlen)) return SOCKET_ERROR;
    if (__atomic_load_n(&r.s->rd_shut, __ATOMIC_ACQUIRE)) { set_wsa(WSAESHUTDOWN); return SOCKET_ERROR; }
    if (r.s->type == SOCK_DGRAM && r.s->state == ST_FRESH && unbound(r.s, r.fd)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (r.s->type == SOCK_STREAM) from = nullptr, fromlen = nullptr;   /* ignored, left untouched */
    if (ov && !r.s->sync_io) {
        if (!bufs_ok(bufs, n)) return SOCKET_ERROR;
        if (flags) *flags = 0;
        return wsa_ok(submit_recv_ov(r.o.get(), r.s, bufs, n, hf, from, fromlen, nullptr, ov, cb, recvd));
    }
    if (ov && !user_writable(ov, sizeof *ov)) return fault();
    iov_list v; if (!v.set(bufs, n)) return SOCKET_ERROR;
    sockaddr_storage ss;
    msghdr m = {}; m.msg_iov = v.p; m.msg_iovlen = n;
    if (from) { m.msg_name = &ss; m.msg_namelen = sizeof ss; }
    ssize_t k = do_recvmsg(r, &m, hf, true, ov != nullptr);
    if (tt_debug > 1 && (tt_debug >= 3 || k >= 0 || errno != EAGAIN)) { int e = errno; TT_TRACE("WSARecv/WSARecvFrom(%p fd %d, %u bufs) -> %zd%s%s\n", (void *)h, r.fd, (unsigned)n, k, k < 0 ? " " : "", k < 0 ? strerror(e) : ""); errno = e; }
    if (k < 0) return fail();
    if (from && fromlen && m.msg_namelen) addr_out(&ss, m.msg_namelen, from, fromlen);
    if (recvd) *recvd = (DWORD)k;
    if (flags) *flags = 0;
    bool trunc = (m.msg_flags & MSG_TRUNC) && r.s->type != SOCK_STREAM;
    if (ov) {
        DWORD st = trunc ? S_BUFFER_OVERFLOW : 0;
        if (!cb) tt_overlapped_complete(r.o.get(), ov, st, (DWORD)k, true);
        else {
            ov->InternalHigh = (DWORD)k;
            __atomic_store_n(&ov->Internal, (ULONG_PTR)st, __ATOMIC_SEQ_CST);
            tt_ov_wake_if_needed(ov);
            apc_args *a = (apc_args *)malloc(sizeof *a);
            if (a) { *a = { (ws_cb)cb, (DWORD)status_wsa(st), (DWORD)k, ov }; tt_queue_apc(tt_current(), apc_tramp, (ULONG_PTR)a); }
        }
    }
    if (trunc) { if (flags) *flags = 0x8000; /* MSG_PARTIAL */ set_wsa(WSAEMSGSIZE); return SOCKET_ERROR; }
    return wsa_ok(0);
}
static WINAPI int tt_WSARecv(SOCKET h, WSABUF *bufs, DWORD n, DWORD *recvd, DWORD *flags, WSAOV *ov, void *cb)
{ return tt_WSARecvFrom(h, bufs, n, recvd, flags, nullptr, nullptr, ov, cb); }

/* WSARecvMsg: the datagram, its source and the control messages the options asked for (IP_PKTINFO,
 * IP_RECVTOS/ECN, IP_RECVTTL, their IPv6 forms, UDP coalescing); MSG_CTRUNC/MSG_TRUNC/MSG_BCAST/
 * MSG_MCAST in dwFlags (bug: Control.len was always 0) */
WINAPI int tt_ws2::tt_WSARecvMsg(SOCKET h, WSAMSG_ *m, DWORD *recvd, WSAOV *ov, void *cb)
{
    if (!m || !user_writable(m, sizeof *m)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!ov && (!recvd || !user_writable(recvd, sizeof *recvd))) return fault();
    if (ov && cb && r.o->port) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (__atomic_load_n(&r.s->rd_shut, __ATOMIC_ACQUIRE)) { set_wsa(WSAESHUTDOWN); return SOCKET_ERROR; }
    if (r.s->type == SOCK_DGRAM && r.s->state == ST_FRESH && unbound(r.s, r.fd)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (m->name && (m->namelen < 0 || !from_ok(r.s, m->name, &m->namelen))) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (m->Control.len && (!m->Control.buf || !user_writable(m->Control.buf, m->Control.len))) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    void *name = r.s->type == SOCK_STREAM ? nullptr : m->name;   /* stream sockets ignore name, like WSARecvFrom */
    int *namelen = name ? &m->namelen : nullptr;
    int hf = host_rflags((int)m->dwFlags) & ~MSG_WAITALL;
    if (ov) {
        if (!bufs_ok(m->lpBuffers, m->dwBufferCount)) return SOCKET_ERROR;   /* bug: unchecked, unlike WSARecvFrom */
        return wsa_ok(submit_recv_ov(r.o.get(), r.s, m->lpBuffers, m->dwBufferCount, hf, name, namelen, m, ov, cb, recvd));
    }
    iov_list v; if (!v.set(m->lpBuffers, m->dwBufferCount)) return SOCKET_ERROR;
    sockaddr_storage ss; alignas(16) char cbuf[512];
    msghdr hm = {}; hm.msg_iov = v.p; hm.msg_iovlen = m->dwBufferCount;
    if (name) { hm.msg_name = &ss; hm.msg_namelen = sizeof ss; }
    hm.msg_control = cbuf; hm.msg_controllen = sizeof cbuf;
    ssize_t k = do_recvmsg(r, &hm, hf);
    if (k < 0) return fail();
    if (name && hm.msg_namelen) addr_out(&ss, hm.msg_namelen, name, namelen);
    bool trunc = (hm.msg_flags & MSG_TRUNC) && r.s->type != SOCK_STREAM;
    m->dwFlags = ctl_to_win(r.s, &hm, m) | (trunc ? WMSG_TRUNC : 0);
    if (recvd) *recvd = (DWORD)k;
    if (trunc || (m->dwFlags & WMSG_CTRUNC)) { set_wsa(WSAEMSGSIZE); return SOCKET_ERROR; }   /* Windows: also for control data that did not fit */
    return wsa_ok(0);
}
/* WSASendMsg: with control messages (IP_PKTINFO/IPV6_PKTINFO pick the source, IP_ECN/IP_TOS,
 * IPV6_TCLASS, UDP_SEND_MSG_SIZE segmentation) */
WINAPI int tt_ws2::tt_WSASendMsg(SOCKET h, WSAMSG_ *m, DWORD flags, DWORD *sent, WSAOV *ov, void *cb)
{
    if (not_started()) return SOCKET_ERROR;
    if (!m || !user_readable(m, sizeof *m)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (r.s->type == SOCK_STREAM) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (ov && cb && r.o->port) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (__atomic_load_n(&r.s->wr_shut, __ATOMIC_ACQUIRE)) { set_wsa(WSAESHUTDOWN); return SOCKET_ERROR; }
    if (!ov && (!sent || !user_writable(sent, sizeof *sent))) {
        /* Windows auto-binds an unbound datagram socket before validating lpNumberOfBytesSent. */
        if (r.s->type == SOCK_DGRAM && unbound(r.s, r.fd)) {
            sockaddr_storage any = {}; any.ss_family = (sa_family_t)r.s->family;
            if (!bind(r.fd, (sockaddr *)&any, r.s->family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in)))
                mark_bound(r.s, r.fd);
        }
        return fault();
    }
    alignas(16) char ctl_stk[256];
    std::vector<char> ctl_heap;
    const char *ctl_data = nullptr; size_t ctl_len = 0;
    if (m->Control.buf && m->Control.len && !ctl_from_win_buf(m, ctl_stk, sizeof ctl_stk, ctl_heap, &ctl_data, &ctl_len)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    sockaddr_storage ss; socklen_t tl = 0;
    if (m->name && m->namelen) { tl = addr_in(m->name, m->namelen, &ss); if (!tl) return fault(); }
    if (ov) {
        if (!bufs_ok(m->lpBuffers, m->dwBufferCount)) return SOCKET_ERROR;   /* bug: unchecked, unlike WSASendTo */
        return wsa_ok(submit_send_ov(r.o.get(), r.s, m->lpBuffers, m->dwBufferCount, (int)(flags & 1), tl ? &ss : nullptr, tl, ctl_data, ctl_len, ov, cb, sent));
    }
    iov_list v; if (!v.set(m->lpBuffers, m->dwBufferCount)) return SOCKET_ERROR;
    ssize_t k = do_sendmsg_raw(r, v.p, (int)m->dwBufferCount, tl ? (sockaddr *)&ss : nullptr, tl, (int)flags, ctl_data, ctl_len);
    if (k < 0) return fail();
    if (sent) *sent = (DWORD)k;
    return wsa_ok(0);
}
static WINAPI BOOL tt_WSAGetOverlappedResult(SOCKET h, WSAOV *ov, DWORD *bytes, BOOL wait, DWORD *flags)
{
    if (not_started()) return FALSE;
    /* bug: any handle value was accepted. Only the handle's kind is checked: adopting a file handle as a
       socket here would make Titania's pipes (Unix sockets) non-blocking */
    if (!tt::handle((HANDLE)h, TT_OBJ_FILE)) { set_wsa(WSAENOTSOCK); return FALSE; }
    if (!ov || !bytes || !user_readable(ov, sizeof *ov) || !user_writable(bytes, sizeof *bytes) ||
        (flags && !user_writable(flags, sizeof *flags))) { set_wsa(WSAEFAULT); return FALSE; }   /* only read here: the reactor may be storing the result */
    ULONG_PTR cur = __atomic_load_n(&ov->Internal, __ATOMIC_ACQUIRE);
    if (cur == S_PENDING) {
        if (!wait) { set_wsa(WSA_IO_INCOMPLETE); return FALSE; }
        if (!tt_ov_wait_event(ov)) tt_ov_wait_sync(ov);
        cur = __atomic_load_n(&ov->Internal, __ATOMIC_ACQUIRE);   /* still pending after the event: a success code, reported below */
    }
    *bytes = (DWORD)ov->InternalHigh;
    DWORD st = (DWORD)cur;
    if (!st) { if (flags) *flags = 0; return TRUE; }
    set_wsa(st == S_PENDING ? WSA_IO_PENDING : status_wsa(st));
    if ((LONG)st >= 0) { if (flags) *flags = 0; return TRUE; }   /* other success codes succeed, with their error set (Windows 10 1809+) */
    return FALSE;
}

TT_EXPORTS("ws2_32", ws2_32_sock, TT_X(socket), TT_X(WSASocketW), TT_X(WSASocketA), TT_X(closesocket), TT_X(shutdown), TT_X(bind), TT_X(listen),
    TT_X(accept), TT_X(WSAAccept), TT_X(connect), TT_X(WSAConnect), TT_X(send), TT_X(recv), TT_X(sendto), TT_X(recvfrom), TT_X(getsockname),
    TT_X(getpeername), TT_X(setsockopt), TT_X(getsockopt), TT_X(ioctlsocket), TT_X(select), TT_X(__WSAFDIsSet), TT_X(WSAPoll), TT_X(WSASend),
    TT_X(WSARecv), TT_X(WSASendTo), TT_X(WSARecvFrom), TT_X(WSASendMsg), TT_X(WSAGetOverlappedResult))
