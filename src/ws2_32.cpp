/*
 * Winsock 2 on BSD sockets.
 *
 * SOCKET values are host file descriptors. Everything that differs between Winsock and
 * Linux is translated at the boundary:
 *   - address family numbers (AF_INET6 is 23 on Windows, 10 on Linux) inside sockaddrs
 *   - SOL_SOCKET / IPPROTO_IP / IPPROTO_IPV6 option numbers and value formats
 *     (SO_RCVTIMEO is a DWORD of milliseconds, linger uses u_short fields)
 *   - struct addrinfo (field order differs), hostent (short fields), fd_set (an array of
 *     sockets, not a bitmask), timeval (32-bit longs), WSAPOLLFD (64-bit socket + different
 *     event bits)
 *   - errno -> WSA error codes, mirrored into GetLastError like Windows does
 * Overlapped I/O, IOCP and the Microsoft extension functions (AcceptEx/ConnectEx) are on
 * the roadmap; WSASend/WSARecv work synchronously.
 */
#include "titania.h"
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <vector>

typedef ULONG_PTR SOCKET;
#define INVALID_SOCKET (~(SOCKET)0)
#define SOCKET_ERROR (-1)

#define WS_AF_INET6 23
#define WSAEINTR 10004
#define WSAEBADF 10009
#define WSAEACCES 10013
#define WSAEFAULT 10014
#define WSAEINVAL 10022
#define WSAEMFILE 10024
#define WSAEWOULDBLOCK 10035
#define WSAEINPROGRESS 10036
#define WSAEALREADY 10037
#define WSAENOTSOCK 10038
#define WSAEMSGSIZE 10040
#define WSAENOPROTOOPT 10042
#define WSAEPROTONOSUPPORT 10043
#define WSAESOCKTNOSUPPORT 10044
#define WSAEOPNOTSUPP 10045
#define WSAEAFNOSUPPORT 10047
#define WSAEADDRINUSE 10048
#define WSAEADDRNOTAVAIL 10049
#define WSAENETDOWN 10050
#define WSAENETUNREACH 10051
#define WSAECONNABORTED 10053
#define WSAECONNRESET 10054
#define WSAENOBUFS 10055
#define WSAEISCONN 10056
#define WSAENOTCONN 10057
#define WSAESHUTDOWN 10058
#define WSAETIMEDOUT 10060
#define WSAECONNREFUSED 10061
#define WSAEHOSTUNREACH 10065
#define WSANOTINITIALISED 10093
#define WSATYPE_NOT_FOUND 10109
#define WSAHOST_NOT_FOUND 11001
#define WSATRY_AGAIN 11002
#define WSANO_RECOVERY 11003
#define WSANO_DATA 11004

static __thread int wsa_error;
static int wsa_started;

static void set_wsa(int e) { wsa_error = e; tt_set_last_error((DWORD)e); }

static int errno_to_wsa(int e)
{
    switch (e) {
    case EINTR: return WSAEINTR;
    case EBADF: return WSAENOTSOCK;
    case EACCES: case EPERM: return WSAEACCES;
    case EFAULT: return WSAEFAULT;
    case EINVAL: return WSAEINVAL;
    case EMFILE: case ENFILE: return WSAEMFILE;
    case EWOULDBLOCK: case EINPROGRESS: return WSAEWOULDBLOCK;   /* Windows reports non-blocking connect as WOULDBLOCK */
    case EALREADY: return WSAEALREADY;
    case ENOTSOCK: return WSAENOTSOCK;
    case EMSGSIZE: return WSAEMSGSIZE;
    case ENOPROTOOPT: return WSAENOPROTOOPT;
    case EPROTONOSUPPORT: return WSAEPROTONOSUPPORT;
    case ESOCKTNOSUPPORT: return WSAESOCKTNOSUPPORT;
    case EOPNOTSUPP: return WSAEOPNOTSUPP;
    case EAFNOSUPPORT: return WSAEAFNOSUPPORT;
    case EADDRINUSE: return WSAEADDRINUSE;
    case EADDRNOTAVAIL: return WSAEADDRNOTAVAIL;
    case ENETDOWN: return WSAENETDOWN;
    case ENETUNREACH: return WSAENETUNREACH;
    case ECONNABORTED: return WSAECONNABORTED;
    case ECONNRESET: case EPIPE: return WSAECONNRESET;
    case ENOBUFS: case ENOMEM: return WSAENOBUFS;
    case EISCONN: return WSAEISCONN;
    case ENOTCONN: return WSAENOTCONN;
    case ESHUTDOWN: return WSAESHUTDOWN;
    case ETIMEDOUT: return WSAETIMEDOUT;
    case ECONNREFUSED: return WSAECONNREFUSED;
    case EHOSTUNREACH: return WSAEHOSTUNREACH;
    default: return WSAEINVAL;
    }
}
static int fail() { set_wsa(errno_to_wsa(errno)); return SOCKET_ERROR; }

/* ------------------------------------------------------------------ address translation */

static int family_from_win(int f) { return f == WS_AF_INET6 ? AF_INET6 : f; }
static int family_to_win(int f) { return f == AF_INET6 ? WS_AF_INET6 : f; }

/* Windows sockaddr -> host sockaddr (family field differs for IPv6) */
static socklen_t addr_in(const void *wa, int len, sockaddr_storage *out)
{
    if (!wa || len <= 0) return 0;
    size_t n = (size_t)len < sizeof *out ? (size_t)len : sizeof *out;
    memcpy(out, wa, n);
    out->ss_family = (sa_family_t)family_from_win(((const uint16_t *)wa)[0]);
    if (out->ss_family == AF_INET6 && n < sizeof(sockaddr_in6)) n = sizeof(sockaddr_in6);   /* Windows' old 24-byte sockaddr_in6 */
    return (socklen_t)n;
}
static void addr_out(const sockaddr_storage *a, socklen_t alen, void *wa, int *wlen)
{
    if (!wa || !wlen) return;
    size_t n = alen < (socklen_t)*wlen ? alen : (size_t)*wlen;
    memcpy(wa, a, n);
    if (n >= 2) ((uint16_t *)wa)[0] = (uint16_t)family_to_win(a->ss_family);
    *wlen = (int)alen;
}

/* ------------------------------------------------------------------ startup */

typedef struct { WORD wVersion, wHighVersion; USHORT iMaxSockets, iMaxUdpDg; char *lpVendorInfo; char szDescription[257]; char szSystemStatus[129]; } WSADATA64;
static WINAPI int tt_WSAStartup(WORD ver, WSADATA64 *d)
{
    if (!d) return WSAEFAULT;
    memset(d, 0, sizeof *d);
    d->wVersion = (BYTE)ver >= 2 ? 0x0202 : ver; d->wHighVersion = 0x0202;
    snprintf(d->szDescription, sizeof d->szDescription, "Titania Winsock 2.2 (BSD sockets)");
    snprintf(d->szSystemStatus, sizeof d->szSystemStatus, "Running");
    __atomic_add_fetch(&wsa_started, 1, __ATOMIC_RELAXED);
    return 0;
}
static WINAPI int tt_WSACleanup(void) { if (wsa_started) __atomic_sub_fetch(&wsa_started, 1, __ATOMIC_RELAXED); return 0; }
static WINAPI int tt_WSAGetLastError(void) { return wsa_error; }
static WINAPI void tt_WSASetLastError(int e) { set_wsa(e); }

/* ------------------------------------------------------------------ sockets */

static WINAPI SOCKET tt_socket(int af, int type, int proto)
{
    int fd = socket(family_from_win(af), type | SOCK_CLOEXEC, proto);
    if (fd < 0) { fail(); return INVALID_SOCKET; }
    if (family_from_win(af) == AF_INET6) { int on = 1; setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on); }      /* Windows sockets are v6-only by default */
    return (SOCKET)fd;
}
static WINAPI SOCKET tt_WSASocketW(int af, int type, int proto, void *info, unsigned g, DWORD flags) { (void)info; (void)g; (void)flags; return tt_socket(af, type, proto); }
static WINAPI SOCKET tt_WSASocketA(int af, int type, int proto, void *info, unsigned g, DWORD flags) { (void)info; (void)g; (void)flags; return tt_socket(af, type, proto); }
static WINAPI int tt_closesocket(SOCKET s) { return close((int)s) ? fail() : 0; }
static WINAPI int tt_shutdown(SOCKET s, int how) { return shutdown((int)s, how) ? fail() : 0; }

static WINAPI int tt_bind(SOCKET s, const void *a, int len)
{
    sockaddr_storage ss; socklen_t n = addr_in(a, len, &ss);
    return bind((int)s, (sockaddr *)&ss, n) ? fail() : 0;
}
static WINAPI int tt_listen(SOCKET s, int backlog) { return listen((int)s, backlog == 0x7FFFFFFF /* SOMAXCONN */ ? SOMAXCONN : backlog) ? fail() : 0; }
static WINAPI SOCKET tt_accept(SOCKET s, void *a, int *len)
{
    sockaddr_storage ss; socklen_t n = sizeof ss;
    int fd;
    do fd = accept4((int)s, (sockaddr *)&ss, &n, SOCK_CLOEXEC); while (fd < 0 && errno == EINTR);
    if (fd < 0) { fail(); return INVALID_SOCKET; }
    addr_out(&ss, n, a, len);
    return (SOCKET)fd;
}
static WINAPI int tt_connect(SOCKET s, const void *a, int len)
{
    sockaddr_storage ss; socklen_t n = addr_in(a, len, &ss);
    int r;
    do r = connect((int)s, (sockaddr *)&ss, n); while (r < 0 && errno == EINTR);
    return r ? fail() : 0;
}
static WINAPI int tt_send(SOCKET s, const char *b, int len, int flags)
{
    ssize_t r = send((int)s, b, len, (flags & 0x7) | MSG_NOSIGNAL);   /* MSG_OOB/PEEK/DONTROUTE are equal */
    return r < 0 ? fail() : (int)r;
}
static WINAPI int tt_recv(SOCKET s, char *b, int len, int flags)
{
    ssize_t r;
    do r = recv((int)s, b, len, (flags & 0x7) | ((flags & 0x8) ? MSG_WAITALL : 0)); while (r < 0 && errno == EINTR);
    return r < 0 ? fail() : (int)r;
}
static WINAPI int tt_sendto(SOCKET s, const char *b, int len, int flags, const void *a, int alen)
{
    sockaddr_storage ss; socklen_t n = addr_in(a, alen, &ss);
    ssize_t r = sendto((int)s, b, len, (flags & 0x7) | MSG_NOSIGNAL, n ? (sockaddr *)&ss : nullptr, n);
    return r < 0 ? fail() : (int)r;
}
static WINAPI int tt_recvfrom(SOCKET s, char *b, int len, int flags, void *a, int *alen)
{
    sockaddr_storage ss; socklen_t n = sizeof ss;
    ssize_t r;
    do r = recvfrom((int)s, b, len, flags & 0x7, (sockaddr *)&ss, &n); while (r < 0 && errno == EINTR);
    if (r < 0) return fail();
    if (a && alen) addr_out(&ss, n, a, alen);
    return (int)r;
}
static WINAPI int tt_getsockname(SOCKET s, void *a, int *len)
{
    sockaddr_storage ss; socklen_t n = sizeof ss;
    if (getsockname((int)s, (sockaddr *)&ss, &n)) return fail();
    addr_out(&ss, n, a, len);
    return 0;
}
static WINAPI int tt_getpeername(SOCKET s, void *a, int *len)
{
    sockaddr_storage ss; socklen_t n = sizeof ss;
    if (getpeername((int)s, (sockaddr *)&ss, &n)) return fail();
    addr_out(&ss, n, a, len);
    return 0;
}

/* ------------------------------------------------------------------ options */

/* Windows (level, option) -> host; returns false if unsupported. kind: 0 int, 1 ms timeout, 2 linger */
static bool map_option(int level, int opt, int *hl, int *ho, int *kind)
{
    *kind = 0;
    if (level == 0xFFFF) {   /* SOL_SOCKET */
        *hl = SOL_SOCKET;
        switch (opt) {
        case 0x0004: *ho = SO_REUSEADDR; return true;
        case 0x0008: *ho = SO_KEEPALIVE; return true;
        case 0x0020: *ho = SO_BROADCAST; return true;
        case 0x0080: *ho = SO_LINGER; *kind = 2; return true;
        case 0x0100: *ho = SO_OOBINLINE; return true;
        case 0x1001: *ho = SO_SNDBUF; return true;
        case 0x1002: *ho = SO_RCVBUF; return true;
        case 0x1005: *ho = SO_SNDTIMEO; *kind = 1; return true;
        case 0x1006: *ho = SO_RCVTIMEO; *kind = 1; return true;
        case 0x1007: *ho = SO_ERROR; return true;
        case 0x1008: *ho = SO_TYPE; return true;
        case 0x0002: *ho = SO_ACCEPTCONN; return true;
        case ~0x0004: return false;   /* SO_EXCLUSIVEADDRUSE: nothing to do */
        }
        return false;
    }
    if (level == 6) { *hl = IPPROTO_TCP; if (opt == 1) { *ho = TCP_NODELAY; return true; } if (opt == 3) { *ho = TCP_KEEPIDLE; return true; } if (opt == 17) { *ho = TCP_KEEPINTVL; return true; } return false; }
    if (level == 0) {   /* IPPROTO_IP */
        *hl = IPPROTO_IP;
        switch (opt) {
        case 3: *ho = IP_TOS; return true;
        case 4: *ho = IP_TTL; return true;
        case 9: *ho = IP_MULTICAST_IF; return true;
        case 10: *ho = IP_MULTICAST_TTL; return true;
        case 11: *ho = IP_MULTICAST_LOOP; return true;
        case 12: *ho = IP_ADD_MEMBERSHIP; return true;
        case 13: *ho = IP_DROP_MEMBERSHIP; return true;
        case 14: *ho = IP_MTU_DISCOVER; return false;
        }
        return false;
    }
    if (level == 41) {   /* IPPROTO_IPV6 */
        *hl = IPPROTO_IPV6;
        switch (opt) {
        case 4: *ho = IPV6_UNICAST_HOPS; return true;
        case 9: *ho = IPV6_MULTICAST_IF; return true;
        case 10: *ho = IPV6_MULTICAST_HOPS; return true;
        case 11: *ho = IPV6_MULTICAST_LOOP; return true;
        case 12: *ho = IPV6_ADD_MEMBERSHIP; return true;
        case 13: *ho = IPV6_DROP_MEMBERSHIP; return true;
        case 27: *ho = IPV6_V6ONLY; return true;
        }
        return false;
    }
    return false;
}

static WINAPI int tt_setsockopt(SOCKET s, int level, int opt, const char *val, int len)
{
    int hl, ho, kind;
    if (!map_option(level, opt, &hl, &ho, &kind)) {
        if (level == 0xFFFF && opt == ~0x0004) return 0;
        TT_TRACE("setsockopt: unsupported level %d option %#x ignored\n", level, opt);
        return 0;   /* Windows apps rarely check; pretend success like many options are advisory */
    }
    if (kind == 1) {   /* DWORD milliseconds -> timeval */
        DWORD ms = len >= 4 ? *(const DWORD *)val : 0;
        struct timeval tv = { (time_t)(ms / 1000), (suseconds_t)((ms % 1000) * 1000) };
        return setsockopt((int)s, hl, ho, &tv, sizeof tv) ? fail() : 0;
    }
    if (kind == 2) {   /* struct linger { u_short l_onoff, l_linger } */
        struct linger l = { len >= 2 ? ((const USHORT *)val)[0] : 0, len >= 4 ? ((const USHORT *)val)[1] : 0 };
        return setsockopt((int)s, hl, ho, &l, sizeof l) ? fail() : 0;
    }
    int v = 0;
    if (len >= 4) v = *(const int *)val; else if (len >= 1) v = *(const unsigned char *)val;   /* BOOL options may be 1 byte */
    if (hl == IPPROTO_IP && (ho == IP_ADD_MEMBERSHIP || ho == IP_DROP_MEMBERSHIP)) return setsockopt((int)s, hl, ho, val, len) ? fail() : 0;
    if (hl == IPPROTO_IPV6 && (ho == IPV6_ADD_MEMBERSHIP || ho == IPV6_DROP_MEMBERSHIP)) return setsockopt((int)s, hl, ho, val, len) ? fail() : 0;
    return setsockopt((int)s, hl, ho, &v, sizeof v) ? fail() : 0;
}

static WINAPI int tt_getsockopt(SOCKET s, int level, int opt, char *val, int *len)
{
    int hl, ho, kind;
    if (!map_option(level, opt, &hl, &ho, &kind)) { set_wsa(WSAENOPROTOOPT); return SOCKET_ERROR; }
    if (kind == 1) {
        struct timeval tv; socklen_t n = sizeof tv;
        if (getsockopt((int)s, hl, ho, &tv, &n)) return fail();
        if (*len < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        *(DWORD *)val = (DWORD)(tv.tv_sec * 1000 + tv.tv_usec / 1000); *len = 4;
        return 0;
    }
    if (kind == 2) {
        struct linger l; socklen_t n = sizeof l;
        if (getsockopt((int)s, hl, ho, &l, &n)) return fail();
        if (*len < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        ((USHORT *)val)[0] = (USHORT)l.l_onoff; ((USHORT *)val)[1] = (USHORT)l.l_linger; *len = 4;
        return 0;
    }
    int v = 0; socklen_t n = sizeof v;
    if (getsockopt((int)s, hl, ho, &v, &n)) return fail();
    if (ho == SO_ERROR && hl == SOL_SOCKET && v) v = errno_to_wsa(v);
    if (ho == SO_RCVBUF || ho == SO_SNDBUF) v /= 2;   /* Linux reports doubled buffer sizes */
    if (*len >= 4) { *(int *)val = v; *len = 4; } else if (*len >= 1) { *val = (char)v; *len = 1; }
    return 0;
}

#define FIONBIO_W 0x8004667E
#define FIONREAD_W 0x4004667F
#define SIOCATMARK_W 0x40047307
static WINAPI int tt_ioctlsocket(SOCKET s, LONG cmd, ULONG *arg)
{
    switch ((ULONG)cmd) {
    case FIONBIO_W: {
        int fl = fcntl((int)s, F_GETFL);
        if (fl < 0) return fail();
        return fcntl((int)s, F_SETFL, *arg ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK)) ? fail() : 0;
    }
    case FIONREAD_W: { int n = 0; if (ioctl((int)s, FIONREAD, &n)) return fail(); *arg = (ULONG)n; return 0; }
    case SIOCATMARK_W: { int m = 0; if (ioctl((int)s, SIOCATMARK, &m)) return fail(); *arg = (ULONG)m; return 0; }
    }
    set_wsa(WSAEINVAL);
    return SOCKET_ERROR;
}

/* ------------------------------------------------------------------ select / poll */

typedef struct { UINT fd_count; SOCKET fd_array[64]; } WS_FD_SET;
typedef struct { LONG tv_sec, tv_usec; } WS_TIMEVAL;

static WINAPI int tt_select(int nfds, WS_FD_SET *r, WS_FD_SET *w, WS_FD_SET *e, const WS_TIMEVAL *tv)
{
    (void)nfds;
    /* poll() avoids FD_SETSIZE limits; rebuild Windows' arrays afterwards */
    std::vector<pollfd> pfd;
    std::vector<int> owner;   /* bitmask of which sets the fd came from */
    auto add = [&](WS_FD_SET *set, int bit, short ev) {
        if (!set) return;
        for (UINT i = 0; i < set->fd_count && i < 64; i++) {
            int fd = (int)set->fd_array[i];
            size_t k = 0;
            for (; k < pfd.size(); k++) if (pfd[k].fd == fd) break;
            if (k == pfd.size()) { pfd.push_back({ fd, 0, 0 }); owner.push_back(0); }
            pfd[k].events |= ev; owner[k] |= bit;
        }
    };
    add(r, 1, POLLIN); add(w, 2, POLLOUT); add(e, 4, POLLPRI);
    int ms = tv ? (int)(tv->tv_sec * 1000 + tv->tv_usec / 1000) : -1;
    int n;
    do n = poll(pfd.data(), pfd.size(), ms); while (n < 0 && errno == EINTR);
    if (n < 0) return fail();
    int total = 0;
    auto rebuild = [&](WS_FD_SET *set, int bit, short mask) {
        if (!set) return;
        UINT k = 0;
        for (size_t i = 0; i < pfd.size(); i++)
            if ((owner[i] & bit) && (pfd[i].revents & mask)) { set->fd_array[k++] = (SOCKET)pfd[i].fd; total++; }
        set->fd_count = k;
    };
    /* errors/hangups make a socket readable (recv returns 0/error), as in Winsock;
     * a failed non-blocking connect is reported in the except set */
    rebuild(r, 1, POLLIN | POLLHUP | POLLERR);
    rebuild(w, 2, POLLOUT);
    rebuild(e, 4, POLLPRI | POLLERR);
    return total;
}
static WINAPI int tt___WSAFDIsSet(SOCKET s, WS_FD_SET *set)
{
    for (UINT i = 0; i < set->fd_count && i < 64; i++) if (set->fd_array[i] == s) return 1;
    return 0;
}

typedef struct { SOCKET fd; SHORT events, revents; } WSAPOLLFD;
#define WP_RDNORM 0x0100
#define WP_RDBAND 0x0200
#define WP_PRI 0x0400
#define WP_WRNORM 0x0010
#define WP_WRBAND 0x0020
#define WP_ERR 0x0001
#define WP_HUP 0x0002
#define WP_NVAL 0x0004
static WINAPI int tt_WSAPoll(WSAPOLLFD *fds, ULONG n, int timeout)
{
    std::vector<pollfd> p(n);
    for (ULONG i = 0; i < n; i++) {
        p[i].fd = fds[i].fd == INVALID_SOCKET ? -1 : (int)fds[i].fd;
        short ev = 0;
        if (fds[i].events & WP_RDNORM) ev |= POLLIN;
        if (fds[i].events & WP_RDBAND) ev |= POLLRDBAND;
        if (fds[i].events & WP_PRI) ev |= POLLPRI;
        if (fds[i].events & WP_WRNORM) ev |= POLLOUT;
        if (fds[i].events & WP_WRBAND) ev |= POLLWRBAND;
        p[i].events = ev;
    }
    int r;
    do r = poll(p.data(), n, timeout); while (r < 0 && errno == EINTR);
    if (r < 0) return fail();
    for (ULONG i = 0; i < n; i++) {
        short re = 0, h = p[i].revents;
        if (h & POLLIN) re |= WP_RDNORM;
        if (h & POLLRDBAND) re |= WP_RDBAND;
        if (h & POLLPRI) re |= WP_PRI;
        if (h & POLLOUT) re |= WP_WRNORM;
        if (h & POLLWRBAND) re |= WP_WRBAND;
        if (h & POLLERR) re |= WP_ERR;
        if (h & POLLHUP) re |= WP_HUP;
        if (h & POLLNVAL) re |= WP_NVAL;
        fds[i].revents = re;
    }
    return r;
}

/* ------------------------------------------------------------------ WSASend/WSARecv (synchronous) */

typedef struct { ULONG len; char *buf; } WSABUF;
static WINAPI int tt_WSASend(SOCKET s, WSABUF *bufs, DWORD n, DWORD *sent, DWORD flags, void *ov, void *cb)
{
    if (ov || cb) TT_FIXME("overlapped WSASend is performed synchronously\n");
    DWORD total = 0;
    for (DWORD i = 0; i < n; i++) {
        int r = tt_send(s, bufs[i].buf, (int)bufs[i].len, (int)flags);
        if (r < 0) { if (!total) return SOCKET_ERROR; break; }
        total += (DWORD)r;
        if ((ULONG)r < bufs[i].len) break;
    }
    if (sent) *sent = total;
    return 0;
}
static WINAPI int tt_WSARecv(SOCKET s, WSABUF *bufs, DWORD n, DWORD *recvd, DWORD *flags, void *ov, void *cb)
{
    if (ov || cb) TT_FIXME("overlapped WSARecv is performed synchronously\n");
    int r = n ? tt_recv(s, bufs[0].buf, (int)bufs[0].len, flags ? (int)*flags : 0) : 0;
    if (r < 0) return SOCKET_ERROR;
    if (recvd) *recvd = (DWORD)r;
    if (flags) *flags = 0;
    return 0;
}
static WINAPI int tt_WSASendTo(SOCKET s, WSABUF *bufs, DWORD n, DWORD *sent, DWORD flags, const void *to, int tolen, void *ov, void *cb)
{
    (void)ov; (void)cb;
    if (!n) { if (sent) *sent = 0; return 0; }
    int r = tt_sendto(s, bufs[0].buf, (int)bufs[0].len, (int)flags, to, tolen);
    if (r < 0) return SOCKET_ERROR;
    if (sent) *sent = (DWORD)r;
    return 0;
}
static WINAPI int tt_WSARecvFrom(SOCKET s, WSABUF *bufs, DWORD n, DWORD *recvd, DWORD *flags, void *from, int *fromlen, void *ov, void *cb)
{
    (void)ov; (void)cb;
    int r = n ? tt_recvfrom(s, bufs[0].buf, (int)bufs[0].len, flags ? (int)*flags : 0, from, fromlen) : 0;
    if (r < 0) return SOCKET_ERROR;
    if (recvd) *recvd = (DWORD)r;
    if (flags) *flags = 0;
    return 0;
}
static WINAPI int tt_WSAIoctl(SOCKET s, DWORD code, void *in, DWORD inl, void *out, DWORD outl, DWORD *ret, void *ov, void *cb)
{
    (void)in; (void)inl; (void)ov; (void)cb;
    if (code == FIONBIO_W || code == FIONREAD_W) return tt_ioctlsocket(s, (LONG)code, (ULONG *)(code == FIONBIO_W ? in : out));
    (void)outl; if (ret) *ret = 0;
    TT_TRACE("WSAIoctl(%#x) unsupported (AcceptEx/ConnectEx are roadmap)\n", code);
    set_wsa(WSAEOPNOTSUPP);
    return SOCKET_ERROR;
}

/* ------------------------------------------------------------------ name resolution */

typedef struct ws_addrinfo {
    int ai_flags, ai_family, ai_socktype, ai_protocol;
    size_t ai_addrlen;
    char *ai_canonname;
    void *ai_addr;
    struct ws_addrinfo *ai_next;
} ws_addrinfo;
typedef struct ws_addrinfow {
    int ai_flags, ai_family, ai_socktype, ai_protocol;
    size_t ai_addrlen;
    WCHAR *ai_canonname;
    void *ai_addr;
    struct ws_addrinfow *ai_next;
} ws_addrinfow;

static int ai_flags_from_win(int f)
{
    int r = f & (AI_PASSIVE | AI_CANONNAME | AI_NUMERICHOST);
    if (f & 0x0008) r |= AI_NUMERICSERV;
    if (f & 0x0100) r |= AI_ALL;
    if (f & 0x0400) r |= AI_ADDRCONFIG;
    if (f & 0x0800) r |= AI_V4MAPPED;
    return r;
}
static int eai_to_wsa(int e)
{
    switch (e) {
    case EAI_AGAIN: return WSATRY_AGAIN;
    case EAI_BADFLAGS: return WSAEINVAL;
    case EAI_FAIL: return WSANO_RECOVERY;
    case EAI_FAMILY: return WSAEAFNOSUPPORT;
    case EAI_MEMORY: return 8;
    case EAI_NONAME: return WSAHOST_NOT_FOUND;
    case EAI_SERVICE: return WSATYPE_NOT_FOUND;
    case EAI_SOCKTYPE: return WSAESOCKTNOSUPPORT;
#ifdef EAI_NODATA
    case EAI_NODATA: return WSANO_DATA;
#endif
    default: return WSANO_RECOVERY;
    }
}

/* each result node is one malloc block: node + sockaddr + canonical name */
static ws_addrinfo *convert_ai(const addrinfo *res)
{
    ws_addrinfo *head = nullptr, **tail = &head;
    for (const addrinfo *a = res; a; a = a->ai_next) {
        size_t cn = a->ai_canonname ? strlen(a->ai_canonname) + 1 : 0;
        uint8_t *blk = (uint8_t *)calloc(1, sizeof(ws_addrinfo) + a->ai_addrlen + cn + 8);
        ws_addrinfo *w = (ws_addrinfo *)blk;
        w->ai_flags = a->ai_flags; w->ai_family = family_to_win(a->ai_family); w->ai_socktype = a->ai_socktype; w->ai_protocol = a->ai_protocol;
        w->ai_addrlen = a->ai_addrlen;
        w->ai_addr = blk + sizeof(ws_addrinfo);
        memcpy(w->ai_addr, a->ai_addr, a->ai_addrlen);
        ((uint16_t *)w->ai_addr)[0] = (uint16_t)family_to_win(a->ai_family);
        if (cn) { w->ai_canonname = (char *)blk + sizeof(ws_addrinfo) + a->ai_addrlen; memcpy(w->ai_canonname, a->ai_canonname, cn); }
        *tail = w; tail = &w->ai_next;
    }
    return head;
}

static WINAPI int tt_getaddrinfo(const char *node, const char *service, const ws_addrinfo *hints, ws_addrinfo **out)
{
    addrinfo h = {}, *res = nullptr;
    if (hints) { h.ai_flags = ai_flags_from_win(hints->ai_flags); h.ai_family = family_from_win(hints->ai_family); h.ai_socktype = hints->ai_socktype; h.ai_protocol = hints->ai_protocol; }
    *out = nullptr;
    int r = getaddrinfo(node, service, hints ? &h : nullptr, &res);
    if (r) { int e = eai_to_wsa(r); set_wsa(e); return e; }
    *out = convert_ai(res);
    freeaddrinfo(res);
    return 0;
}
static WINAPI void tt_freeaddrinfo(ws_addrinfo *a) { while (a) { ws_addrinfo *n = a->ai_next; free(a); a = n; } }

static WINAPI int tt_GetAddrInfoW(LPCWSTR node, LPCWSTR service, const ws_addrinfow *hints, ws_addrinfow **out)
{
    tt::U8 n(node), s(service);
    ws_addrinfo h = {}, *res = nullptr;
    if (hints) { h.ai_flags = hints->ai_flags; h.ai_family = hints->ai_family; h.ai_socktype = hints->ai_socktype; h.ai_protocol = hints->ai_protocol; }
    int r = tt_getaddrinfo(n.c_str(), s.c_str(), hints ? &h : nullptr, &res);
    *out = nullptr;
    if (r) return r;
    ws_addrinfow *head = nullptr, **tail = &head;
    for (ws_addrinfo *a = res; a; a = a->ai_next) {
        tt::U16 cn(a->ai_canonname);
        size_t cl = cn.c_str() ? (tt_wcslen(cn.c_str()) + 1) * 2 : 0;
        uint8_t *blk = (uint8_t *)calloc(1, sizeof(ws_addrinfow) + a->ai_addrlen + cl + 8);
        ws_addrinfow *w = (ws_addrinfow *)blk;
        w->ai_flags = a->ai_flags; w->ai_family = a->ai_family; w->ai_socktype = a->ai_socktype; w->ai_protocol = a->ai_protocol;
        w->ai_addrlen = a->ai_addrlen; w->ai_addr = blk + sizeof(ws_addrinfow);
        memcpy(w->ai_addr, a->ai_addr, a->ai_addrlen);
        if (cl) { w->ai_canonname = (WCHAR *)(blk + sizeof(ws_addrinfow) + a->ai_addrlen); memcpy(w->ai_canonname, cn.c_str(), cl); }
        *tail = w; tail = &w->ai_next;
    }
    tt_freeaddrinfo(res);
    *out = head;
    return 0;
}
static WINAPI void tt_FreeAddrInfoW(ws_addrinfow *a) { while (a) { ws_addrinfow *n = a->ai_next; free(a); a = n; } }

static WINAPI int tt_getnameinfo(const void *sa, int salen, char *host, DWORD hl, char *serv, DWORD sl, int flags)
{
    sockaddr_storage ss; socklen_t n = addr_in(sa, salen, &ss);
    int f = 0;
    if (flags & 0x01) f |= NI_NOFQDN; if (flags & 0x02) f |= NI_NUMERICHOST; if (flags & 0x04) f |= NI_NAMEREQD;
    if (flags & 0x08) f |= NI_NUMERICSERV; if (flags & 0x10) f |= NI_DGRAM;
    int r = getnameinfo((sockaddr *)&ss, n, host, hl, serv, sl, f);
    if (r) { int e = eai_to_wsa(r); set_wsa(e); return e; }
    return 0;
}

/* hostent with short fields (Windows layout), one per thread */
typedef struct { char *h_name; char **h_aliases; short h_addrtype, h_length; char **h_addr_list; } ws_hostent;
static __thread struct { ws_hostent he; char name[256]; char *aliases[1]; char *addrs[17]; uint8_t data[16 * 16]; } host_buf;

static WINAPI ws_hostent *tt_gethostbyname(const char *name)
{
    addrinfo h = {}, *res = nullptr;
    h.ai_family = AF_INET; h.ai_socktype = SOCK_STREAM; h.ai_flags = AI_CANONNAME;
    int r = getaddrinfo(name && *name ? name : "localhost", nullptr, &h, &res);
    if (r) { set_wsa(eai_to_wsa(r)); return nullptr; }
    auto &b = host_buf;
    memset(&b, 0, sizeof b);
    snprintf(b.name, sizeof b.name, "%s", res->ai_canonname ? res->ai_canonname : name);
    int k = 0;
    for (addrinfo *a = res; a && k < 16; a = a->ai_next) {
        memcpy(b.data + k * 4, &((sockaddr_in *)a->ai_addr)->sin_addr, 4);
        bool dup = false;
        for (int j = 0; j < k; j++) if (!memcmp(b.data + j * 4, b.data + k * 4, 4)) dup = true;
        if (!dup) { b.addrs[k] = (char *)b.data + k * 4; k++; }
    }
    freeaddrinfo(res);
    b.he.h_name = b.name; b.he.h_aliases = b.aliases; b.he.h_addrtype = AF_INET; b.he.h_length = 4; b.he.h_addr_list = b.addrs;
    return &b.he;
}
static WINAPI ws_hostent *tt_gethostbyaddr(const char *addr, int len, int type)
{
    if (type != AF_INET || len != 4) { set_wsa(WSAEAFNOSUPPORT); return nullptr; }
    char host[256]; sockaddr_in sin = {}; sin.sin_family = AF_INET; memcpy(&sin.sin_addr, addr, 4);
    if (getnameinfo((sockaddr *)&sin, sizeof sin, host, sizeof host, nullptr, 0, NI_NAMEREQD)) { set_wsa(WSAHOST_NOT_FOUND); return nullptr; }
    return tt_gethostbyname(host);
}
static WINAPI int tt_gethostname(char *n, int len) { return gethostname(n, (size_t)len) ? fail() : 0; }
static WINAPI int tt_GetHostNameW(LPWSTR n, int len) { char b[256]; if (gethostname(b, sizeof b)) return fail(); tt_utf8_to_utf16(b, -1, n, len); return 0; }

typedef struct { char *s_name; char **s_aliases; char *s_proto; short s_port; } ws_servent;   /* x64 layout: s_proto before s_port */
static __thread ws_servent serv_buf;
static WINAPI ws_servent *tt_getservbyname(const char *name, const char *proto)
{
    struct servent *s = getservbyname(name, proto);
    if (!s) { set_wsa(WSANO_DATA); return nullptr; }
    serv_buf.s_name = s->s_name; serv_buf.s_aliases = s->s_aliases; serv_buf.s_proto = s->s_proto; serv_buf.s_port = (short)s->s_port;
    return &serv_buf;
}

static WINAPI ULONG tt_inet_addr(const char *s) { struct in_addr a; return inet_aton(s, &a) ? a.s_addr : 0xFFFFFFFFu; }
static __thread char ntoa_buf[16];
static WINAPI char *tt_inet_ntoa(struct in_addr a) { snprintf(ntoa_buf, sizeof ntoa_buf, "%s", inet_ntoa(a)); return ntoa_buf; }
static WINAPI int tt_inet_pton(int af, const char *src, void *dst) { int r = inet_pton(family_from_win(af), src, dst); if (r < 0) set_wsa(WSAEAFNOSUPPORT); return r; }
static WINAPI const char *tt_inet_ntop(int af, const void *src, char *dst, size_t n) { const char *r = inet_ntop(family_from_win(af), src, dst, (socklen_t)n); if (!r) fail(); return r; }
static WINAPI int tt_InetPtonW(int af, LPCWSTR src, void *dst) { tt::U8 s(src); return tt_inet_pton(af, s.c_str(), dst); }
static WINAPI LPCWSTR tt_InetNtopW(int af, const void *src, LPWSTR dst, size_t n)
{ char b[64]; if (!tt_inet_ntop(af, src, b, sizeof b)) return nullptr; tt_utf8_to_utf16(b, -1, dst, (int)n); return dst; }
static WINAPI USHORT tt_htons(USHORT v) { return __builtin_bswap16(v); }
static WINAPI ULONG tt_htonl(ULONG v) { return __builtin_bswap32(v); }
static WINAPI int tt_WSAHtons(SOCKET s, USHORT v, USHORT *o) { (void)s; *o = __builtin_bswap16(v); return 0; }
static WINAPI int tt_WSANtohs(SOCKET s, USHORT v, USHORT *o) { (void)s; *o = __builtin_bswap16(v); return 0; }

/* event-object model: needs a socket->event monitor thread; not yet implemented */
static WINAPI int tt_WSAEventSelect(SOCKET s, HANDLE e, LONG mask) { (void)s; (void)e; (void)mask; TT_FIXME("WSAEventSelect not implemented\n"); set_wsa(WSAEOPNOTSUPP); return SOCKET_ERROR; }
static WINAPI HANDLE tt_WSACreateEvent(void) { HANDLE (WINAPI *ce)(void *, BOOL, BOOL, LPCSTR) = (HANDLE (WINAPI *)(void *, BOOL, BOOL, LPCSTR))tt_builtin_lookup("kernel32", "CreateEventA"); return ce(nullptr, TRUE, FALSE, nullptr); }
static WINAPI BOOL tt_WSACloseEvent(HANDLE h) { return tt_handle_close(h); }

TT_EXPORTS("ws2_32", ws2_32,
    TT_X(WSAStartup), TT_X(WSACleanup), TT_X(WSAGetLastError), TT_X(WSASetLastError), TT_X(socket), TT_X(WSASocketW), TT_X(WSASocketA),
    TT_X(closesocket), TT_X(shutdown), TT_X(bind), TT_X(listen), TT_X(accept), TT_X(connect), TT_X(send), TT_X(recv), TT_X(sendto),
    TT_X(recvfrom), TT_X(getsockname), TT_X(getpeername), TT_X(setsockopt), TT_X(getsockopt), TT_X(ioctlsocket), TT_X(select),
    TT_X(__WSAFDIsSet), TT_X(WSAPoll), TT_X(WSASend), TT_X(WSARecv), TT_X(WSASendTo), TT_X(WSARecvFrom), TT_X(WSAIoctl),
    TT_X(getaddrinfo), TT_X(freeaddrinfo), TT_X(GetAddrInfoW), TT_X(FreeAddrInfoW), TT_X(getnameinfo), TT_X(gethostbyname),
    TT_X(gethostbyaddr), TT_X(gethostname), TT_X(GetHostNameW), TT_X(getservbyname), TT_X(inet_addr), TT_X(inet_ntoa), TT_X(inet_pton),
    TT_X(inet_ntop), TT_X(InetPtonW), TT_X(InetNtopW), TT_X(htons), TT_X(htonl), { "ntohs", (void *)tt_htons }, { "ntohl", (void *)tt_htonl },
    TT_X(WSAHtons), TT_X(WSANtohs), TT_X(WSAEventSelect), TT_X(WSACreateEvent), TT_X(WSACloseEvent))
