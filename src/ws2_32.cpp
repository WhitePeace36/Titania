/*
 * Winsock 2 on BSD sockets.
 *
 * Everything that differs between Winsock and Linux is translated at the boundary:
 *   - address family numbers (AF_INET6 is 23 on Windows, 10 on Linux) inside sockaddrs
 *   - SOL_SOCKET / IPPROTO_IP / IPPROTO_IPV6 option numbers and value formats
 *     (SO_RCVTIMEO is a DWORD of milliseconds, linger uses u_short fields)
 *   - struct addrinfo (field order differs), hostent (short fields), fd_set (an array of
 *     sockets, not a bitmask), timeval (32-bit longs), WSAPOLLFD (64-bit socket + different
 *     event bits)
 *   - errno -> WSA error codes, mirrored into GetLastError like Windows does
 * SOCKETs are Titania handles (see "sockets" below): overlapped I/O with events, completion
 * routines and completion ports, WSAEventSelect, AcceptEx/ConnectEx/DisconnectEx.
 */
#include "titania.h"
#include "fingerprint.h"
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <resolv.h>
#include <stddef.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sendfile.h>
#include <sys/uio.h>
#include <linux/errqueue.h>
#include <linux/futex.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <limits.h>
#include <time.h>
#include <algorithm>
#include <deque>
#include <memory>
#include <string>
#include <vector>

typedef struct { uint32_t Data1; uint16_t Data2, Data3; uint8_t Data4[8]; } WS_GUID;
typedef ULONG_PTR SOCKET;
#define INVALID_SOCKET (~(SOCKET)0)
#define SOCKET_ERROR (-1)

#define WS_AF_INET6 23
#define WS_UDP_SEND_MSG_SIZE_ 2
#define UDP_SEGMENT_ 103   /* linux/udp.h */
#define UDP_GRO_ 104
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
static int fault() { set_wsa(WSAEFAULT); return SOCKET_ERROR; }

/* Caller memory that Windows' AFD probes in the kernel: a bad pointer fails with WSAEFAULT there
 * instead of crashing (bug: setsockopt((char *)1), ioctlsocket(FIONBIO, (u_long *)1) and friends
 * faulted inside ws2_32). One access per page that cannot fault: the fault handlers (seh.cpp,
 * seh32.cpp) resume a fault at an address listed in the tt_peek_table section at its fixup label,
 * so a good pointer costs one instruction per page and no syscall. The write probe is an atomic
 * no-op (`lock orb $0`): it faults on a read-only page but never stores old data over a concurrent
 * writer (bug: the probe read and wrote back the bytes, which lost a completion the reactor stored
 * into an OVERLAPPED that WSAGetOverlappedResult was probing; it also cost 4 syscalls a probe).
 * Only the first `cap` bytes are probed: enough for every option, address and ioctl structure. */
static inline __attribute__((always_inline)) bool peek_byte(uintptr_t a)
{
    __asm__ goto("1: cmpb $0, (%0)\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[bad] - .\n.popsection\n"
                 : : "r"(a) : "cc" : bad);
    return true;
bad:
    return false;
}
static inline __attribute__((always_inline)) bool poke_byte(uintptr_t a)
{
    __asm__ goto("1: lock orb $0, (%0)\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[bad] - .\n.popsection\n"
                 : : "r"(a) : "cc", "memory" : bad);
    return true;
bad:
    return false;
}
static inline bool user_probe(const void *p, size_t n, size_t cap, bool write)
{
    if (!n) return true;
    if (!p) return false;
    if (n > cap) n = cap;
    uintptr_t a = (uintptr_t)p, end = a + (n - 1);
    if (end < a) return false;   /* wraps around the address space */
    for (;;) {
        if (!(write ? poke_byte(a) : peek_byte(a))) return false;
        uintptr_t next = (a | 4095) + 1;   /* the next page */
        if (!next || next > end) return true;
        a = next;
    }
}
static bool user_readable(const void *p, size_t n, size_t cap = 1024) { return user_probe(p, n, cap, false); }
static bool user_writable(void *p, size_t n, size_t cap = 1024) { return user_probe(p, n, cap, true); }

/* ------------------------------------------------------------------ address translation */

static int family_from_win(int f) { return f == WS_AF_INET6 ? AF_INET6 : f; }
static int family_to_win(int f) { return f == AF_INET6 ? WS_AF_INET6 : f; }

/* Windows sockaddr -> host sockaddr (family field differs for IPv6) */
static socklen_t addr_in(const void *wa, int len, sockaddr_storage *out)
{
    memset(out, 0, sizeof *out);
    if (!wa || len <= 0) return 0;
    size_t n = (size_t)len < sizeof *out ? (size_t)len : sizeof *out;
    memcpy(out, wa, n);
    out->ss_family = (sa_family_t)family_from_win(((const uint16_t *)wa)[0]);
    if (out->ss_family == AF_INET6 && n < sizeof(sockaddr_in6)) n = sizeof(sockaddr_in6);   /* Windows' old 24-byte sockaddr_in6 */
    return (socklen_t)n;
}
/* a caller's address buffer: Windows fails with WSAEFAULT unless it holds a whole address of the
   socket's family (bug: a negative length copied the full host address over the caller's memory) */
static bool addr_buf_ok(void *wa, int *wlen, int family)
{
    int need = family == AF_INET6 ? 28 : family == AF_INET ? 16 : 2;
    return wa && wlen && user_writable(wlen, sizeof *wlen) && *wlen >= need && user_writable(wa, (size_t)*wlen);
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

#if TT_64
typedef struct { WORD wVersion, wHighVersion; USHORT iMaxSockets, iMaxUdpDg; char *lpVendorInfo; char szDescription[257]; char szSystemStatus[129]; } WS_WSADATA;
TT_ASSERT64(sizeof(WS_WSADATA) == 408, "WSADATA layout");
#else   /* 32-bit: the strings come first */
typedef struct { WORD wVersion, wHighVersion; char szDescription[257]; char szSystemStatus[129]; USHORT iMaxSockets, iMaxUdpDg; char *lpVendorInfo; } WS_WSADATA;
static_assert(sizeof(WS_WSADATA) == 400, "WSADATA layout");
#endif
#define WSAVERNOTSUPPORTED 10092
static WORD wsa_version = 0x0202;   /* the version the last WSAStartup agreed on */
/* Windows fills the data also for a version below 1.0 (which fails), and leaves lpVendorInfo alone;
 * 1.x is 1.0 or 1.1, 2.x up to 2.2, anything above 2.2 (or below 1.0) 2.2 (Wine's protocol.c
 * test_startup, checked on Windows) */
static WINAPI int tt_WSAStartup(WORD ver, WS_WSADATA *d)
{
    BYTE major = (BYTE)ver, minor = (BYTE)(ver >> 8);
    WORD agreed = major == 1 ? (minor ? 0x0101 : 0x0001) : major == 2 && minor <= 2 ? ver : 0x0202;
    if (d) {
        d->wVersion = agreed;
        d->wHighVersion = 0x0202;
        d->iMaxSockets = major == 1 ? 32767 : 0; d->iMaxUdpDg = major == 1 ? 65467 : 0;   /* Winsock 1.1 fields, 0 for 2.x callers */
        memset(d->szDescription, 0, sizeof d->szDescription); memset(d->szSystemStatus, 0, sizeof d->szSystemStatus);
        snprintf(d->szDescription, sizeof d->szDescription, "WinSock 2.0");
        snprintf(d->szSystemStatus, sizeof d->szSystemStatus, "Running");
    }
    if (!major) return WSAVERNOTSUPPORTED;   /* below 1.0 */
    if (!d) return WSAEFAULT;
    wsa_version = agreed;
    __atomic_add_fetch(&wsa_started, 1, __ATOMIC_RELAXED);
    return 0;
}
static void close_all_sockets();   /* below */
/* one WSACleanup per successful WSAStartup; another fails with WSANOTINITIALISED (bug: it succeeded) */
static WINAPI int tt_WSACleanup(void)
{
    int n = __atomic_load_n(&wsa_started, __ATOMIC_RELAXED);
    do if (n <= 0) { set_wsa(WSANOTINITIALISED); return SOCKET_ERROR; }
    while (!__atomic_compare_exchange_n(&wsa_started, &n, n - 1, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED));
    if (n == 1) close_all_sockets();
    set_wsa(0);
    return 0;
}
/* Winsock calls before WSAStartup or after the last WSACleanup fail with WSANOTINITIALISED, as on
 * Windows (bug: they worked, hiding app bugs that fail on Windows) */
static bool not_started() { if (__builtin_expect(__atomic_load_n(&wsa_started, __ATOMIC_RELAXED) > 0, 1)) return false; set_wsa(WSANOTINITIALISED); return true; }
static WINAPI int tt_WSAGetLastError(void) { return wsa_error; }
static WINAPI void tt_WSASetLastError(int e) { set_wsa(e); }

/* ------------------------------------------------------------------ sockets
 *
 * A SOCKET is a handle of a TT_OBJ_FILE object whose u.file.sock holds the Winsock state, so
 * sockets work with CloseHandle, ReadFile/WriteFile, completion ports and handle inheritance.
 * The host fd is always non-blocking; blocking sockets wait with poll() (SO_RCVTIMEO and
 * SO_SNDTIMEO are those waits' timeouts). One reactor thread (native, no TEB) watches sockets
 * with epoll for WSAEventSelect and for pending overlapped operations. */

#define WS_FD_READ 0x01
#define WS_FD_WRITE 0x02
#define WS_FD_OOB 0x04
#define WS_FD_ACCEPT 0x08
#define WS_FD_CONNECT 0x10
#define WS_FD_CLOSE 0x20
#define WSA_IO_PENDING 997
#define WSA_IO_INCOMPLETE 996
#define WSA_OPERATION_ABORTED 995
enum { ST_FRESH, ST_LISTENING, ST_CONNECTING, ST_CONNECTED };
constexpr DWORD S_PENDING = 0x103, S_CANCELLED = 0xC0000120, S_BUFFER_OVERFLOW = 0x80000005;

typedef struct { ULONG_PTR Internal, InternalHigh; union { struct { DWORD Offset, OffsetHigh; }; void *Pointer; }; HANDLE hEvent; } WSAOV;
typedef void (WINAPI *ws_cb)(DWORD err, DWORD bytes, WSAOV *ov, DWORD flags);
typedef struct { ULONG len; char *buf; } WSABUF;
typedef struct { void *name; INT namelen; WSABUF *lpBuffers; ULONG dwBufferCount; WSABUF Control; ULONG dwFlags; } WSAMSG_;

namespace {
enum op_kind { OP_RECV, OP_SEND, OP_ACCEPT, OP_CONNECT, OP_XMIT };
/* TransmitFile/TransmitPackets: memory or a file range (fd owned by the operation) */
struct xmit_seg { const char *buf = nullptr; int fd = -1; off_t off = 0; uint64_t len = 0; bool eop = false; };
struct sock_op {
    op_kind kind = OP_RECV;
    WSAOV *ov = nullptr;
    tt_object *owner = nullptr;                /* the socket whose event/port gets the completion (a reference) */
    ws_cb cb = nullptr; tt_object *thread = nullptr;   /* completion routine: an APC to the issuing thread */
    uint64_t issuer = 0;                      /* tt_issuer(): CancelIo cancels only the calling thread's operations */
    std::vector<iovec> iov; size_t total = 0, done = 0;
    int flags = 0;
    void *from = nullptr; int *fromlen = nullptr;      /* WSARecvFrom */
    sockaddr_storage to; socklen_t tolen = 0;          /* WSASendTo */
    tt_object *acc = nullptr; char *abuf = nullptr; DWORD rlen = 0, llen = 0, rmlen = 0; bool accepted = false;   /* AcceptEx */
    WSAMSG_ *msg = nullptr; std::vector<char> ctl;   /* WSARecvMsg: Windows control buffer out; WSASendMsg: host control data */
    std::vector<xmit_seg> segs; size_t seg = 0; uint64_t seg_done = 0; DWORD xflags = 0;   /* OP_XMIT */
    ~sock_op() { for (xmit_seg &x : segs) if (x.fd >= 0) close(x.fd); }
};
struct done_op { sock_op *op; DWORD status; };
}
struct tt_sock {
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    tt_object *o = nullptr;
    int family = 0, type = 0, proto = 0, state = ST_FRESH;
    bool nonblock = false;
    bool rd_eof = false;                       /* the peer's FIN was seen */
    bool dead = false;                         /* reset or error: no more readiness events */
    bool quiet = false;                        /* the last event changed nothing: wait for the app */
    bool closed = false;
    bool provider = false;                     /* made by Winsock (not adopted from a host fd): the last WSACleanup closes it */
    struct sock_waiter *waiters = nullptr;    /* threads blocked in wait_fd on this socket (m) */
    int inflight = 0;                          /* srefs using the fd now (atomic) */
    int nretired = 0; std::vector<int> retired;   /* fds replaced or closed while srefs were in flight: closed by the last one (m) */
    bool udp_connreset = true;                 /* SIO_UDP_CONNRESET */
    bool udp_reset_pending = false;            /* a send ate an ICMP port unreachable: the next receive reports it */
    bool wr_shut = false;                      /* shutdown(SD_SEND) or DisconnectEx: sends fail with WSAESHUTDOWN */
    uint8_t rcv_opts = 0;                      /* IP_RECVTOS 1, IP_RECVECN 2, IPV6_RECVTCLASS 4, IPV6_RECVECN 8: which control messages to make */
    std::vector<std::pair<uint32_t, int>> emu; /* options Windows has and the host does not: as set */
    uint32_t armed = 0;                        /* epoll mask; registered sockets hold an object reference */
    DWORD rcv_ms = 0, snd_ms = 0;
    /* network events as Windows' AFD keeps them, whether or not anything is selected: an event that
     * happened is recorded (pending until WSAEnumNetworkEvents returns it, if the mask has it) and
     * not reported again until the call that consumes it (recv, accept, a blocked send) re-enables
     * it. WSAEventSelect keeps both; WSAAsyncSelect starts over. */
    tt_object *ev = nullptr; LONG mask = 0, enabled = 0x3FF, recorded = 0; int errs[10] = {};
    HWND hwnd = nullptr; UINT wmsg = 0; ULONG_PTR wparam = 0;   /* WSAAsyncSelect: window, message, the SOCKET it names (then ev is null; mask/enabled/errs are shared) */
    std::deque<sock_op *> rq, wq;
    std::deque<sock_op *> notes; bool note_armed = false;   /* SIO_ADDRESS_LIST_CHANGE waiting for IP Helper's next address change */
    time_t connected_at = 0;
};

static DWORD errno_status(int e)
{
    switch (e) {
    case ECONNRESET: case EPIPE: return 0xC000020D;   /* CONNECTION_RESET */
    case ECONNREFUSED: return 0xC0000236;
    case ETIMEDOUT: return 0xC00000B5;               /* IO_TIMEOUT */
    case ENETUNREACH: case ENETDOWN: return 0xC000023C;
    case EHOSTUNREACH: return 0xC000023D;
    case ECONNABORTED: return 0xC0000241;
    case EMSGSIZE: return S_BUFFER_OVERFLOW;
    case ENOTCONN: return 0xC0000140;                /* INVALID_CONNECTION */
    case EADDRINUSE: return 0xC000020A;
    case ESHUTDOWN: return 0xC00000B0;               /* PIPE_DISCONNECTED: AFD's code for a send after shutdown */
    case EINVAL: return 0xC000000D;
    case ENOBUFS: case ENOMEM: return 0xC000009A;    /* INSUFFICIENT_RESOURCES */
    default: return 0xC0000001;
    }
}
/* NTSTATUS of an overlapped operation -> Winsock error, AFD's table (Wine's sock.c test_WSAGetOverlappedResult
 * checks it on Windows); other success codes map like RtlNtStatusToDosError, other failures are WSAEINVAL */
#define WSAEDISCON 10101
#define WSAEHOSTDOWN 10064
static int status_wsa(DWORD st)
{
    static const struct { DWORD st; int err; } map[] = {
        { 0x00000103, WSA_IO_INCOMPLETE },   /* PENDING */
        { 0x80000005, WSAEMSGSIZE },   /* BUFFER_OVERFLOW */
        { 0xC0000002, WSAEOPNOTSUPP },   /* NOT_IMPLEMENTED */
        { 0xC0000005, WSAEFAULT },   /* ACCESS_VIOLATION */
        { 0xC0000007, WSAENOBUFS },   /* PAGEFILE_QUOTA */
        { 0xC0000008, WSAENOTSOCK },   /* INVALID_HANDLE */
        { 0xC000000E, WSAENETDOWN },   /* NO_SUCH_DEVICE */
        { 0xC000000F, WSAENETDOWN },   /* NO_SUCH_FILE */
        { 0xC0000017, WSAENOBUFS },   /* NO_MEMORY */
        { 0xC0000018, WSAENOBUFS },   /* CONFLICTING_ADDRESSES */
        { 0xC0000022, WSAEACCES },   /* ACCESS_DENIED */
        { 0xC0000023, WSAEFAULT },   /* BUFFER_TOO_SMALL */
        { 0xC0000024, WSAENOTSOCK },   /* OBJECT_TYPE_MISMATCH */
        { 0xC0000034, WSAENETDOWN },   /* OBJECT_NAME_NOT_FOUND */
        { 0xC000003A, WSAENETDOWN },   /* OBJECT_PATH_NOT_FOUND */
        { 0xC0000043, WSAEADDRINUSE },   /* SHARING_VIOLATION */
        { 0xC0000044, WSAENOBUFS },   /* QUOTA_EXCEEDED */
        { 0xC0000097, WSAENOBUFS },   /* TOO_MANY_PAGING_FILES */
        { 0xC000009A, WSAENOBUFS },   /* INSUFFICIENT_RESOURCES */
        { 0xC00000A1, WSAENOBUFS },   /* WORKING_SET_QUOTA */
        { 0xC00000A3, WSAEWOULDBLOCK },   /* DEVICE_NOT_READY */
        { 0xC00000B0, WSAESHUTDOWN },   /* PIPE_DISCONNECTED */
        { 0xC00000B5, WSAETIMEDOUT },   /* IO_TIMEOUT */
        { 0xC00000BB, WSAEOPNOTSUPP },   /* NOT_SUPPORTED */
        { 0xC00000BC, WSAECONNREFUSED },   /* REMOTE_NOT_LISTENING */
        { 0xC00000BE, WSAENETUNREACH },   /* BAD_NETWORK_PATH */
        { 0xC00000BF, WSAENETDOWN },   /* NETWORK_BUSY */
        { 0xC00000C3, WSAENETDOWN },   /* INVALID_NETWORK_RESPONSE */
        { 0xC00000C4, WSAENETDOWN },   /* UNEXPECTED_NETWORK_ERROR */
        { 0xC00000D0, WSAEWOULDBLOCK },   /* REQUEST_NOT_ACCEPTED */
        { 0xC0000120, WSA_OPERATION_ABORTED },   /* CANCELLED */
        { 0xC000012D, WSAENOBUFS },   /* COMMITMENT_LIMIT */
        { 0xC000013B, WSAECONNABORTED },   /* LOCAL_DISCONNECT */
        { 0xC000013C, WSAECONNRESET },   /* REMOTE_DISCONNECT */
        { 0xC000013D, WSAENOBUFS },   /* REMOTE_RESOURCES */
        { 0xC000013E, WSAECONNRESET },   /* LINK_FAILED */
        { 0xC000013F, WSAETIMEDOUT },   /* LINK_TIMEOUT */
        { 0xC0000140, WSAENOTCONN },   /* INVALID_CONNECTION */
        { 0xC0000141, WSAEADDRNOTAVAIL },   /* INVALID_ADDRESS */
        { 0xC0000206, WSAEMSGSIZE },   /* INVALID_BUFFER_SIZE */
        { 0xC0000207, WSAEADDRNOTAVAIL },   /* INVALID_ADDRESS_COMPONENT */
        { 0xC0000209, WSAENOBUFS },   /* TOO_MANY_ADDRESSES */
        { 0xC000020A, WSAEADDRINUSE },   /* ADDRESS_ALREADY_EXISTS */
        { 0xC000020C, WSAECONNRESET },   /* CONNECTION_DISCONNECTED */
        { 0xC000020D, WSAECONNRESET },   /* CONNECTION_RESET */
        { 0xC000020F, WSAECONNABORTED },   /* TRANSACTION_ABORTED */
        { 0xC0000236, WSAECONNREFUSED },   /* CONNECTION_REFUSED */
        { 0xC0000237, WSAEDISCON },   /* GRACEFUL_DISCONNECT */
        { 0xC000023B, WSAEISCONN },   /* CONNECTION_ACTIVE */
        { 0xC000023C, WSAENETUNREACH },   /* NETWORK_UNREACHABLE */
        { 0xC000023D, WSAEHOSTUNREACH },   /* HOST_UNREACHABLE */
        { 0xC000023E, WSAENETUNREACH },   /* PROTOCOL_UNREACHABLE */
        { 0xC000023F, WSAECONNRESET },   /* PORT_UNREACHABLE */
        { 0xC0000240, WSAEINTR },   /* REQUEST_ABORTED */
        { 0xC0000241, WSAECONNABORTED },   /* CONNECTION_ABORTED */
        { 0xC00002C5, WSAEFAULT },   /* DATATYPE_MISALIGNMENT_ERROR */
        { 0xC0000350, WSAEHOSTDOWN },   /* HOST_DOWN */
        { 0x800703E4, WSA_IO_INCOMPLETE }, { 0xC00103E4, WSA_IO_INCOMPLETE }, { 0xC00703E4, WSA_IO_INCOMPLETE },
    };
    if (!st) return 0;
    for (const auto &m : map) if (m.st == st) return m.err;
    if ((LONG)st < 0) return WSAEINVAL;
    typedef DWORD (WINAPI *conv_t)(LONG);
    static conv_t conv;   /* racing first calls store the same pointer */
    if (!conv) conv = (conv_t)tt_builtin_lookup("ntdll", "RtlNtStatusToDosError");
    return conv ? (int)conv((LONG)st) : WSAEINVAL;
}

/* ---- the reactor */

static int ep_fd = -1, ep_wake = -1;
static pthread_once_t ep_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t rel_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<tt_object *> rel_list;   /* references dropped by the reactor after its current batch */

static void process(tt_sock *s, uint32_t e, std::vector<done_op> &out);
static void finish(sock_op *op, DWORD status, bool sync);
static void *reactor(void *)
{
    epoll_event evs[64];
    std::vector<done_op> done;
    for (;;) {
        int n = epoll_wait(ep_fd, evs, 64, -1);
        if (n < 0) { if (errno == EINTR) continue; break; }
        for (int i = 0; i < n; i++) {
            if (!evs[i].data.ptr) { uint64_t v; ssize_t r = read(ep_wake, &v, 8); (void)r; continue; }
            tt_sock *s = (tt_sock *)evs[i].data.ptr;   /* alive: its registration reference is released after this batch at the earliest */
            pthread_mutex_lock(&s->m);
            if (!s->closed && s->armed) process(s, evs[i].events, done);
            pthread_mutex_unlock(&s->m);
            for (done_op &d : done) finish(d.op, d.status, false);
            done.clear();
        }
        std::vector<tt_object *> rel;
        { tt::ScopedLock l(rel_lock); rel.swap(rel_list); }
        for (tt_object *o : rel) tt_object_release(o);
    }
    return nullptr;
}
static void reactor_start()
{
    ep_fd = epoll_create1(EPOLL_CLOEXEC);
    ep_wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    epoll_event e = {}; e.events = EPOLLIN; e.data.ptr = nullptr;
    epoll_ctl(ep_fd, EPOLL_CTL_ADD, ep_wake, &e);
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 256 << 10);
    pthread_create(&t, &a, reactor, nullptr);
    pthread_attr_destroy(&a);
}
static void defer_release(tt_object *o)
{
    { tt::ScopedLock l(rel_lock); rel_list.push_back(o); }
    uint64_t one = 1; ssize_t r = write(ep_wake, &one, 8); (void)r;
}
static void signal_event(tt_object *ev)
{
    tt_event_set(ev);
}
/* WSAEventSelect or WSAAsyncSelect is active (s->m held, or a racy hint) */
static bool selected(const tt_sock *s) { return s->ev || s->hwnd; }
/* s->m held: register the readiness this socket needs now */
static void update_interest(tt_sock *s)
{
    LONG act = selected(s) && !s->quiet ? (s->mask & s->enabled) : 0;
    uint32_t want = 0;
    if (s->state == ST_LISTENING) { if (act & WS_FD_ACCEPT) want |= EPOLLIN; }
    else if (s->state == ST_CONNECTING) { if (selected(s)) want |= EPOLLOUT; }   /* completion changes what is watched, whatever the mask */
    else if ((s->type != SOCK_STREAM || s->state == ST_CONNECTED) && !s->dead) {
        if (act & WS_FD_READ) want |= EPOLLIN;   /* also after the FIN: data may remain (an EOF alone quiets it) */
        if (!s->rd_eof) {
            if (act & WS_FD_OOB) want |= EPOLLPRI;
            if ((act & WS_FD_CLOSE) && s->type == SOCK_STREAM) want |= EPOLLRDHUP;
        }
        if (act & WS_FD_WRITE) want |= EPOLLOUT;
    }
    if (!s->rq.empty()) want |= EPOLLIN | EPOLLRDHUP;
    if (!s->wq.empty()) want |= EPOLLOUT;
    int fd = s->o->u.file.fd;
    if (s->closed || fd < 0) want = 0;
    if (want == s->armed) return;
    pthread_once(&ep_once, reactor_start);
    epoll_event e = {}; e.events = want; e.data.ptr = s;
    if (!want) { epoll_ctl(ep_fd, EPOLL_CTL_DEL, fd, &e); s->armed = 0; defer_release(s->o); return; }
    if (!s->armed) {
        if (epoll_ctl(ep_fd, EPOLL_CTL_ADD, fd, &e)) return;
        __atomic_add_fetch(&s->o->refs, 1, __ATOMIC_ACQ_REL);
    } else epoll_ctl(ep_fd, EPOLL_CTL_MOD, fd, &e);
    s->armed = want;
}

/* ---- overlapped operations */

static void put_addr_block(char *p, DWORD space, const sockaddr_storage *a, socklen_t l)
{
    if (space < 4) return;
    int wl = (int)space - 4;
    addr_out(a, l, p + 4, &wl);
    memcpy(p, &wl, 4);   /* GetAcceptExSockaddrs reads the length back */
}
/* ---- control messages (WSARecvMsg/WSASendMsg): Windows' WSACMSGHDR { SIZE_T len; INT level, type; }
 * with the data right after it, each header aligned to a pointer */
#define WMSG_TRUNC 0x0100
#define WMSG_CTRUNC 0x0200
#define WMSG_BCAST 0x0400
#define WMSG_MCAST 0x0800
static const size_t WCM_HDR = sizeof(SIZE_T) + 8;
static size_t wcm_align(size_t n) { return (n + sizeof(void *) - 1) & ~(sizeof(void *) - 1); }
/* host control messages -> w->Control (its len set); returns WMSG_CTRUNC when they did not fit,
 * WMSG_BCAST/WMSG_MCAST from the packet info */
static ULONG ctl_to_win(const tt_sock *s, msghdr *m, WSAMSG_ *w)
{
    char *out = w->Control.buf; size_t cap = out ? w->Control.len : 0, used = 0;
    ULONG flags = (m->msg_flags & MSG_CTRUNC) ? WMSG_CTRUNC : 0;
    auto put = [&](int level, int type, const void *d, size_t len) {
        if (used + WCM_HDR + len > cap) { flags |= WMSG_CTRUNC; return; }
        char *p = out + used;
        SIZE_T cl = WCM_HDR + len;
        memcpy(p, &cl, sizeof cl); memcpy(p + sizeof cl, &level, 4); memcpy(p + sizeof cl + 4, &type, 4);
        memcpy(p + WCM_HDR, d, len);
        used = wcm_align(used + WCM_HDR + len);
        if (used > cap) used = cap;
    };
    for (cmsghdr *c = m->msg_control ? CMSG_FIRSTHDR(m) : nullptr; c; c = CMSG_NXTHDR(m, c)) {
        const unsigned char *d = CMSG_DATA(c);
        if (c->cmsg_level == IPPROTO_IP) {
            if (c->cmsg_type == IP_PKTINFO) {
                in_pktinfo pi; memcpy(&pi, d, sizeof pi);
                struct { in_addr a; ULONG idx; } wp = { pi.ipi_addr, (ULONG)pi.ipi_ifindex };
                uint32_t a = ntohl(pi.ipi_addr.s_addr);
                if ((a >> 28) == 0xE) flags |= WMSG_MCAST;
                else if (a == 0xFFFFFFFF) flags |= WMSG_BCAST;
                put(0, 19, &wp, sizeof wp);
            } else if (c->cmsg_type == IP_TOS) {
                int tos = *d;
                if (s->rcv_opts & 1) put(0, 3, &tos, 4);
                if (s->rcv_opts & 2) { tos &= 3; put(0, 50, &tos, 4); }
            } else if (c->cmsg_type == IP_TTL) {
                int ttl; memcpy(&ttl, d, 4); put(0, 4, &ttl, 4);
            }
        } else if (c->cmsg_level == IPPROTO_IPV6) {
            if (c->cmsg_type == IPV6_PKTINFO) {
                in6_pktinfo pi; memcpy(&pi, d, sizeof pi);
                struct { in6_addr a; ULONG idx; } wp = { pi.ipi6_addr, (ULONG)pi.ipi6_ifindex };
                if (pi.ipi6_addr.s6_addr[0] == 0xFF) flags |= WMSG_MCAST;
                put(41, 19, &wp, sizeof wp);
            } else if (c->cmsg_type == IPV6_HOPLIMIT) {
                int h; memcpy(&h, d, 4); put(41, 21, &h, 4);
            } else if (c->cmsg_type == IPV6_TCLASS) {
                int t; memcpy(&t, d, 4);
                if (s->rcv_opts & 4) put(41, 39, &t, 4);
                if (s->rcv_opts & 8) { t &= 3; put(41, 50, &t, 4); }
            }
        } else if (c->cmsg_level == IPPROTO_UDP && c->cmsg_type == UDP_GRO_) {
            int seg; memcpy(&seg, d, 4); DWORD v = (DWORD)seg; put(IPPROTO_UDP, 3 /* UDP_COALESCED_INFO */, &v, 4);
        }
    }
    w->Control.len = (ULONG)used;
    return flags;
}
/* Windows control messages -> host ones; false for ones the stack does not take */
static bool ctl_from_win(const WSAMSG_ *w, std::vector<char> &out)
{
    const char *p = w->Control.buf, *end = p ? p + w->Control.len : p;
    auto add = [&](int level, int type, const void *d, size_t len) {
        size_t at = out.size();
        out.resize(at + CMSG_SPACE(len));
        cmsghdr *c = (cmsghdr *)(out.data() + at);
        c->cmsg_len = CMSG_LEN(len); c->cmsg_level = level; c->cmsg_type = type;
        memcpy(CMSG_DATA(c), d, len);
    };
    out.reserve(256);
    while (p && p + WCM_HDR <= end) {
        SIZE_T cl; INT level, type;
        memcpy(&cl, p, sizeof cl); memcpy(&level, p + sizeof cl, 4); memcpy(&type, p + sizeof cl + 4, 4);
        if (cl < WCM_HDR || cl > (SIZE_T)(end - p)) return false;
        const char *d = p + WCM_HDR; size_t dl = cl - WCM_HDR;
        int iv = 0; if (dl >= 4) memcpy(&iv, d, 4);
        if (level == 0 && type == 19 && dl >= 8) { in_pktinfo pi = {}; memcpy(&pi.ipi_spec_dst, d, 4); ULONG idx; memcpy(&idx, d + 4, 4); pi.ipi_ifindex = (int)idx; add(IPPROTO_IP, IP_PKTINFO, &pi, sizeof pi); }
        else if (level == 41 && type == 19 && dl >= 20) { in6_pktinfo pi; memcpy(&pi.ipi6_addr, d, 16); ULONG idx; memcpy(&idx, d + 16, 4); pi.ipi6_ifindex = idx; add(IPPROTO_IPV6, IPV6_PKTINFO, &pi, sizeof pi); }
        else if (level == 0 && (type == 3 || type == 50) && dl >= 4) add(IPPROTO_IP, IP_TOS, &iv, 4);   /* IP_TOS, IP_ECN */
        else if (level == 41 && (type == 39 || type == 50) && dl >= 4) add(IPPROTO_IPV6, IPV6_TCLASS, &iv, 4);
        else if (level == 0 && type == 4 && dl >= 4) add(IPPROTO_IP, IP_TTL, &iv, 4);
        else if (level == 41 && type == 21 && dl >= 4) add(IPPROTO_IPV6, IPV6_HOPLIMIT, &iv, 4);
        else if (level == IPPROTO_UDP && type == WS_UDP_SEND_MSG_SIZE_ && dl >= 4) { uint16_t g = (uint16_t)iv; add(IPPROTO_UDP, UDP_SEGMENT_, &g, 2); }
        else return false;
        p += wcm_align(cl);
    }
    return true;
}

/* s->m held: the socket stops using fd. A call in flight (an sref taken before) still uses that
 * number, so it is closed only when the last sref drops; closing it now let a new descriptor take the
 * number and the call act on a foreign file (topic 81 review follow-up). sref::get raises inflight
 * before it reads the fd and sref_drop lowers it before it looks at nretired; this side publishes
 * the replacement fd and nretired before it reads inflight (all seq_cst), so either the call sees
 * the new state or this side sees the call. */
static void close_retired_locked(tt_sock *s)
{
    for (int fd : s->retired) close(fd);
    s->retired.clear();
    __atomic_store_n(&s->nretired, 0, __ATOMIC_SEQ_CST);
}
static void retire_fd_locked(tt_sock *s, int fd)
{
    if (fd < 0) return;
    if (!__atomic_load_n(&s->inflight, __ATOMIC_SEQ_CST)) { close(fd); return; }
    s->retired.push_back(fd);
    __atomic_store_n(&s->nretired, (int)s->retired.size(), __ATOMIC_SEQ_CST);
    if (!__atomic_load_n(&s->inflight, __ATOMIC_SEQ_CST)) close_retired_locked(s);   /* the last sref dropped meanwhile */
}
/* TF_REUSE_SOCKET (s->m held): the socket starts over unconnected, for AcceptEx or ConnectEx */
static void abort_waiters_locked(tt_sock *s);
static bool reuse_locked(tt_sock *s)
{
    int nfd = socket(s->family, s->type | SOCK_CLOEXEC | SOCK_NONBLOCK, s->proto);
    if (nfd < 0) return false;
    if (s->family == AF_INET6) { int on = 1; setsockopt(nfd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on); }
    int old = s->o->u.file.fd;
    abort_waiters_locked(s);   /* their fd closes below */
    if (s->armed) { epoll_event e = {}; epoll_ctl(ep_fd, EPOLL_CTL_DEL, old, &e); s->armed = 0; defer_release(s->o); }
    __atomic_store_n(&s->o->u.file.fd, nfd, __ATOMIC_SEQ_CST);
    retire_fd_locked(s, old);
    s->state = ST_FRESH; s->rd_eof = s->dead = s->quiet = false; s->connected_at = 0;
    s->enabled = 0x3FF; s->recorded = 0; s->wr_shut = false;
    return true;
}
#define TF_DISCONNECT 0x01
#define TF_REUSE_SOCKET 0x02
/* TransmitFile/TransmitPackets: the segments in order, file ranges with sendfile; a datagram socket
 * sends each memory element as one datagram */
static int attempt_xmit(tt_sock *s, sock_op *op, DWORD *st)
{
    int fd = s->o->u.file.fd;
    while (op->seg < op->segs.size()) {
        xmit_seg &x = op->segs[op->seg];
        if (op->seg_done < x.len) {
            uint64_t left = x.len - op->seg_done;
            size_t n = left > (1u << 30) ? (1u << 30) : (size_t)left;
            ssize_t r;
            if (x.fd >= 0) { off_t o = x.off + (off_t)op->seg_done; do r = sendfile(fd, x.fd, &o, n); while (r < 0 && errno == EINTR); }
            else {
                int more = s->type == SOCK_STREAM && op->seg + 1 < op->segs.size() ? MSG_MORE : 0;
                do r = send(fd, x.buf + op->seg_done, n, MSG_NOSIGNAL | MSG_DONTWAIT | more); while (r < 0 && errno == EINTR);
            }
            if (r < 0 && errno == EAGAIN) return 0;
            if (r < 0) { *st = errno_status(errno); return 1; }
            if (r == 0 && x.fd >= 0) x.len = op->seg_done;   /* the file ended early */
            op->seg_done += (uint64_t)r; op->done += (size_t)r;
            if (op->seg_done < x.len && s->type == SOCK_STREAM) continue;
        }
        op->seg++; op->seg_done = 0;
    }
    if (op->xflags & (TF_DISCONNECT | TF_REUSE_SOCKET)) {
        shutdown(fd, SHUT_WR);
        if ((op->xflags & TF_REUSE_SOCKET) && !reuse_locked(s)) { *st = errno_status(errno); return 1; }
    }
    *st = 0;
    return 1;
}
/* UDP and ICMP errors. Linux fails the next send or receive with an ICMP error (connected sockets: the
 * hard ones; unconnected ones only with IP_RECVERR, which Titania sets while SIO_UDP_CONNRESET is on,
 * because Windows reports port unreachable for unconnected sockets too: bug: a server socket never saw
 * it). Windows never fails the send (the datagram goes out); the next receive fails once with
 * WSAECONNRESET for a port unreachable, or not at all after SIO_UDP_CONNRESET FALSE; every other ICMP
 * error (host/net unreachable, TTL exceeded, fragmentation needed) is no error of the socket (bug: with
 * IP_RECVERR the kernel sets them all as the socket error, so one host unreachable for peer A failed the
 * next sendto to peer B or the next recvfrom with WSAEHOSTUNREACH). IP_RECVERR also queues every error,
 * local ones (a too large datagram) too, on the error queue, and poll reports POLLERR while that is not
 * empty: whoever sees an error on a UDP socket drains it (bug: a failed sendto of 65530 bytes left the
 * socket in error for good: a blocking recv spun, select said readable and in error on every call). */
static bool is_udp(const tt_sock *s) { return s->type == SOCK_DGRAM && (s->family == AF_INET || s->family == AF_INET6); }
enum { UE_RESET = 1, UE_ICMP = 2, UE_LOCAL = 4 };
/* one error-queue entry: ICMP(v6) port unreachable is Windows' reset, any other ICMP error one Windows
 * ignores, anything else a local error (the copy of what the failed call returned itself) */
static int udp_ee_class(int origin, int type, int code)
{
    if (origin == SO_EE_ORIGIN_ICMP) return type == 3 && code == 3 ? UE_RESET : UE_ICMP;
    if (origin == SO_EE_ORIGIN_ICMP6) return type == 1 && code == 4 ? UE_RESET : UE_ICMP;
    return UE_LOCAL;
}
struct udp_errs { int cls; bool icmp_match, local_match; };
/* drains the error queue and the socket error; match: the errno a call failed with (which of them it was) */
static udp_errs udp_errq_take(int fd, int match)
{
    int e = errno;
    udp_errs r = {};
    for (int i = 0; i < 256; i++) {
        alignas(cmsghdr) char c[256]; char b[1]; iovec v = { b, sizeof b };
        msghdr m = {}; m.msg_iov = &v; m.msg_iovlen = 1; m.msg_control = c; m.msg_controllen = sizeof c;
        if (recvmsg(fd, &m, MSG_ERRQUEUE | MSG_DONTWAIT) < 0) break;
        for (cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
            if (!((h->cmsg_level == SOL_IP && h->cmsg_type == IP_RECVERR) || (h->cmsg_level == SOL_IPV6 && h->cmsg_type == IPV6_RECVERR))) continue;
            if (h->cmsg_len < CMSG_LEN(sizeof(sock_extended_err))) continue;
            sock_extended_err ee; memcpy(&ee, CMSG_DATA(h), sizeof ee);
            int k = udp_ee_class(ee.ee_origin, ee.ee_type, ee.ee_code);
            r.cls |= k;
            if (match && (int)ee.ee_errno == match) (k == UE_LOCAL ? r.local_match : r.icmp_match) = true;
        }
    }
    /* an ICMP error whose queue entry did not fit, or one without IP_RECVERR (SIO_UDP_CONNRESET off): by errno */
    int se = 0; socklen_t l = sizeof se;
    if (!getsockopt(fd, SOL_SOCKET, SO_ERROR, &se, &l) && se) { r.cls |= se == ECONNREFUSED ? UE_RESET : UE_ICMP; if (se == match) r.icmp_match = true; }
    errno = e;
    return r;
}
static void udp_note(tt_sock *s, int cls)
{
    if ((cls & UE_RESET) && __atomic_load_n(&s->udp_connreset, __ATOMIC_RELAXED)) __atomic_store_n(&s->udp_reset_pending, true, __ATOMIC_RELAXED);
}
static void udp_recverr(int fd, int family, bool on)
{
    int v = on;
    setsockopt(fd, IPPROTO_IP, IP_RECVERR, &v, sizeof v);   /* also IPv4-mapped traffic of an IPv6 socket */
    if (family == AF_INET6) setsockopt(fd, IPPROTO_IPV6, IPV6_RECVERR, &v, sizeof v);
    if (!on) udp_errq_take(fd, 0);
}
/* a send failed with err: true to send again (an ICMP error the call took, the datagram was not sent) */
static bool udp_icmp_send(tt_sock *s, int fd, int err)
{
    if (!is_udp(s) || err == EAGAIN || err == EINTR) return false;
    udp_errs u = udp_errq_take(fd, err);
    udp_note(s, u.cls);
    return err == ECONNREFUSED || (u.icmp_match && !u.local_match);
}
/* before a receive: true with errno ECONNRESET when a reset is to be reported now */
static bool udp_icmp_recv_pending(tt_sock *s)
{
    if (s->type != SOCK_DGRAM) return false;
    if (!__atomic_load_n(&s->udp_reset_pending, __ATOMIC_RELAXED)) return false;
    __atomic_store_n(&s->udp_reset_pending, false, __ATOMIC_RELAXED);
    if (!__atomic_load_n(&s->udp_connreset, __ATOMIC_RELAXED)) return false;
    errno = ECONNRESET;
    return true;
}
/* select, WSAPoll, a blocking wait or the reactor saw POLLERR without data on a UDP socket: drained;
 * true when a reset is to be reported (the socket is readable for it), false when it was nothing
 * (bug: with SIO_UDP_CONNRESET FALSE select said readable and the blocking recv that followed slept) */
static bool udp_poll_err(tt_sock *s, int fd)
{
    udp_note(s, udp_errq_take(fd, 0).cls);
    return __atomic_load_n(&s->udp_reset_pending, __ATOMIC_RELAXED) && __atomic_load_n(&s->udp_connreset, __ATOMIC_RELAXED);
}
static bool udp_readable_pending(const tt_sock *s)
{
    return __atomic_load_n(&s->udp_reset_pending, __ATOMIC_RELAXED) && __atomic_load_n(&s->udp_connreset, __ATOMIC_RELAXED);
}
/* a receive failed with err: 1 report ECONNRESET, 0 ignore it and receive again, -1 a real error */
static int udp_icmp_recv(tt_sock *s, int fd, int err)
{
    if (!is_udp(s) || err == EAGAIN || err == EINTR) return -1;
    udp_errs u = udp_errq_take(fd, err);   /* an ICMP error was taken (sk_err): its error-queue copy goes too */
    if (err == ECONNREFUSED || (u.cls & UE_RESET)) { __atomic_store_n(&s->udp_reset_pending, false, __ATOMIC_RELAXED); return __atomic_load_n(&s->udp_connreset, __ATOMIC_RELAXED) ? 1 : 0; }
    return u.icmp_match && !u.local_match ? 0 : -1;
}
/* one attempt: 0 not ready, 1 finished (*st set), 2 moved to another socket's queue */
static int attempt(tt_sock *s, sock_op *op, DWORD *st)
{
    int fd = s->o->u.file.fd;
    switch (op->kind) {
    case OP_RECV: {
        msghdr m = {}; sockaddr_storage ss; alignas(16) char cbuf[512];
        m.msg_iov = op->iov.data(); m.msg_iovlen = op->iov.size();
        if (op->from) { m.msg_name = &ss; m.msg_namelen = sizeof ss; }
        if (op->msg) { m.msg_control = cbuf; m.msg_controllen = sizeof cbuf; }
        ssize_t r;
        if (udp_icmp_recv_pending(s)) { *st = errno_status(errno); return 1; }
        for (;;) {
            do r = recvmsg(fd, &m, op->flags | MSG_DONTWAIT); while (r < 0 && errno == EINTR);
            if (r >= 0) break;
            int u = udp_icmp_recv(s, fd, errno);
            if (u == 1) errno = ECONNRESET;
            if (u) break;
        }
        if (r < 0 && errno == EAGAIN) return 0;
        if (r < 0) { *st = errno_status(errno); return 1; }
        op->done = (size_t)r;
        if (op->from && op->fromlen) addr_out(&ss, m.msg_namelen, op->from, op->fromlen);
        bool trunc = (m.msg_flags & MSG_TRUNC) && s->type != SOCK_STREAM;
        if (op->msg) op->msg->dwFlags = ctl_to_win(s, &m, op->msg) | (trunc ? WMSG_TRUNC : 0);
        *st = trunc ? S_BUFFER_OVERFLOW : 0;
        return 1;
    }
    case OP_XMIT: return attempt_xmit(s, op, st);
    case OP_CONNECT: {
        pollfd p = { fd, POLLOUT, 0 };
        if (poll(&p, 1, 0) <= 0) return 0;
        int err = 0; socklen_t l = sizeof err; getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &l);
        if (err) { s->state = ST_FRESH; *st = errno_status(err); return 1; }
        s->state = ST_CONNECTED; s->connected_at = time(nullptr);
        op->kind = OP_SEND;
        if (!op->total) { *st = 0; return 1; }
    }
    [[fallthrough]];
    case OP_SEND:
        for (;;) {
            iovec v[64]; int n = 0; size_t skip = op->done;
            for (const iovec &x : op->iov) {
                if (skip >= x.iov_len && x.iov_len) { skip -= x.iov_len; continue; }
                if (n == 64) break;
                v[n].iov_base = (char *)x.iov_base + skip; v[n].iov_len = x.iov_len - skip; skip = 0; n++;
            }
            msghdr m = {}; m.msg_iov = v; m.msg_iovlen = n;
            if (op->tolen) { m.msg_name = &op->to; m.msg_namelen = op->tolen; }
            if (!op->ctl.empty()) { m.msg_control = op->ctl.data(); m.msg_controllen = op->ctl.size(); }
            ssize_t r;
            do r = sendmsg(fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT | (op->flags & MSG_OOB)); while (r < 0 && (errno == EINTR || udp_icmp_send(s, fd, errno)));
            if (r < 0 && errno == EAGAIN) return 0;
            if (r < 0) { *st = errno_status(errno == EPIPE && s->wr_shut ? ESHUTDOWN : errno); return 1; }
            op->done += (size_t)r;
            if (op->done >= op->total || s->type != SOCK_STREAM) { *st = 0; return 1; }   /* stream sends complete when all is sent */
        }
    case OP_ACCEPT: {
        if (op->accepted) {   /* AcceptEx's first data, on the accepted socket */
            ssize_t r;
            do r = recv(fd, op->abuf, op->rlen, MSG_DONTWAIT); while (r < 0 && errno == EINTR);
            if (r < 0 && errno == EAGAIN) return 0;
            if (r < 0) { *st = errno_status(errno); return 1; }
            op->done = (size_t)r; *st = 0;
            return 1;
        }
        sockaddr_storage peer, local; socklen_t pl = sizeof peer, ll = sizeof local;
        int nfd;
        do nfd = accept4(fd, (sockaddr *)&peer, &pl, SOCK_CLOEXEC | SOCK_NONBLOCK); while (nfd < 0 && errno == EINTR);
        if (nfd < 0 && (errno == EAGAIN || errno == ECONNABORTED)) return 0;
        if (nfd < 0) { *st = errno_status(errno); return 1; }
        getsockname(nfd, (sockaddr *)&local, &ll);
        tt_sock *as = op->acc->u.file.sock;
        pthread_mutex_lock(&as->m);
        int old = op->acc->u.file.fd;
        __atomic_store_n(&op->acc->u.file.fd, nfd, __ATOMIC_SEQ_CST);   /* the accept socket was never connected: it takes over the new connection */
        retire_fd_locked(as, old);
        as->state = ST_CONNECTED; as->connected_at = time(nullptr);
        as->family = s->family; as->type = s->type; as->proto = s->proto;
        pthread_mutex_unlock(&as->m);
        put_addr_block(op->abuf + op->rlen, op->llen, &local, ll);
        put_addr_block(op->abuf + op->rlen + op->llen, op->rmlen, &peer, pl);
        op->accepted = true;
        if (!op->rlen) { *st = 0; return 1; }
        ssize_t r;
        do r = recv(nfd, op->abuf, op->rlen, MSG_DONTWAIT); while (r < 0 && errno == EINTR);
        if (r >= 0) { op->done = (size_t)r; *st = 0; return 1; }
        if (errno != EAGAIN) { *st = errno_status(errno); return 1; }
        pthread_mutex_lock(&as->m);
        as->rq.push_back(op);
        update_interest(as);
        pthread_mutex_unlock(&as->m);
        return 2;
    }
    }
    return 0;
}
static void run_queue(tt_sock *s, std::deque<sock_op *> &q, std::vector<done_op> &out)
{
    while (!q.empty()) {
        sock_op *op = q.front(); DWORD st = 0;
        int a = attempt(s, op, &st);
        if (a == 0) break;
        q.pop_front();
        if (a == 1) out.push_back({ op, st });
    }
}
bool tt_post_native(HWND h, UINT msg, WPARAM wp, LPARAM lp);   /* user32.cpp: safe on native threads */
extern uint32_t tt_hbroker_put(pid_t pid, HANDLE h, DWORD access, bool inherit, DWORD *err);   /* hbroker.cpp */
/* s->m held (so a later WSAAsyncSelect/closesocket sees no new messages): one message per network
 * event, in the order Windows posts them; a destroyed window just loses them, as PostMessage fails */
static void post_select_messages(tt_sock *s, LONG f)
{
    static const LONG order[] = { WS_FD_CONNECT, WS_FD_ACCEPT, WS_FD_OOB, WS_FD_READ, WS_FD_WRITE, WS_FD_CLOSE };
    for (LONG bit : order) {
        if (!(f & bit)) continue;
        int err = s->errs[__builtin_ctz((unsigned)bit)];
        tt_post_native(s->hwnd, s->wmsg, (WPARAM)s->wparam, (LPARAM)(ULONG)((bit & 0xFFFF) | ((ULONG)(err & 0xFFFF) << 16)));
    }
}
/* s->m held: network events happened. Returns the ones that were new (not reported yet). */
static LONG post_events(tt_sock *s, LONG fire)
{
    LONG f = fire & s->enabled;
    if (!f) return 0;
    s->enabled &= ~f;
    if (s->hwnd) { if (f & s->mask) post_select_messages(s, f & s->mask); }
    else {
        s->recorded |= f;
        if (s->ev && (f & s->mask)) signal_event(s->ev);
    }
    return f;
}
/* s->m held: the connection is up (FD_CONNECT and FD_WRITE, also for a socket nothing selects yet:
 * WSAEventSelect reports them later, as on Windows) */
static void post_connected(tt_sock *s)
{
    s->errs[4] = 0; s->errs[1] = 0;
    post_events(s, WS_FD_CONNECT | WS_FD_WRITE);
}
/* s->m held: readiness from epoll */
static void process(tt_sock *s, uint32_t e, std::vector<done_op> &out)
{
    int fd = s->o->u.file.fd;
    if ((e & EPOLLERR) && is_udp(s)) { e &= ~(uint32_t)EPOLLERR; if (udp_poll_err(s, fd)) e |= EPOLLIN; }   /* drained: a reset to report, or no event (and no reason to go quiet) */
    if (e & (EPOLLIN | EPOLLPRI | EPOLLRDHUP | EPOLLERR | EPOLLHUP)) run_queue(s, s->rq, out);
    if (e & (EPOLLOUT | EPOLLERR | EPOLLHUP)) run_queue(s, s->wq, out);
    LONG fire = 0;
    bool was_connecting = s->state == ST_CONNECTING;
    if (s->state == ST_CONNECTING) {
        if (e & (EPOLLOUT | EPOLLERR | EPOLLHUP)) {
            int err = 0; socklen_t l = sizeof err; getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &l);
            fire |= WS_FD_CONNECT; s->errs[4] = err ? errno_to_wsa(err) : 0;
            if (tt_debug) TT_TRACE("socket fd %d: connected (error %d), mask %#x enabled %#x ev %p\n", fd, err, (unsigned)s->mask, (unsigned)s->enabled, (void *)s->ev);
            if (err) s->state = ST_FRESH;
            else { s->state = ST_CONNECTED; s->connected_at = time(nullptr); fire |= WS_FD_WRITE; }
        }
    } else if (s->state == ST_LISTENING) {
        if (e & EPOLLIN) fire |= WS_FD_ACCEPT;
    } else if (s->type != SOCK_STREAM) {
        if (e & (EPOLLIN | EPOLLERR)) fire |= WS_FD_READ;   /* a pending ICMP error is read by recv */
        if (e & EPOLLOUT) fire |= WS_FD_WRITE;
    } else if (s->state == ST_CONNECTED) {
        if (e & EPOLLPRI) fire |= WS_FD_OOB;
        if (e & (EPOLLIN | EPOLLRDHUP | EPOLLERR | EPOLLHUP)) {
            char c; ssize_t r = recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
            int err = r < 0 ? errno : 0;
            if (r > 0) fire |= WS_FD_READ;
            /* A reset is FD_CLOSE with WSAECONNABORTED on Windows (not the WSAECONNRESET the
             * WSAAsyncSelect page suggests): Wine's test_close_events checks that against Windows. */
            if ((r < 0 && err != EAGAIN && err != EINTR) || (r > 0 && (e & EPOLLERR))) {
                if (!s->dead) { s->dead = true; fire |= WS_FD_CLOSE; s->errs[5] = !err || err == ECONNRESET || err == EPIPE ? WSAECONNABORTED : errno_to_wsa(err); }
            } else if (!s->rd_eof && (r == 0 || (e & (EPOLLRDHUP | EPOLLHUP)))) {
                /* the FIN: FD_CLOSE at once, also while data is still unread (FD_READ comes first) */
                s->rd_eof = true; fire |= WS_FD_CLOSE; s->errs[5] = 0;
            }
        }
        if ((e & EPOLLOUT) && !s->dead) fire |= WS_FD_WRITE;
    }
    if (fire & WS_FD_WRITE) s->errs[1] = 0;
    if (fire & WS_FD_READ) s->errs[0] = 0;
    if (selected(s)) {
        if (tt_debug > 1) TT_TRACE("socket fd %d: epoll %#x fire %#x mask %#x enabled %#x\n", fd, e, (unsigned)fire, (unsigned)s->mask, (unsigned)s->enabled);
        if (!post_events(s, fire) && !(was_connecting && s->state != ST_CONNECTING)) {   /* readiness the app has not consumed yet (unread data, a hangup): stop listening until it acts */
            uint32_t ops = (s->rq.empty() ? 0u : (uint32_t)(EPOLLIN | EPOLLRDHUP)) | (s->wq.empty() ? 0u : (uint32_t)EPOLLOUT);
            if (e & ((s->armed & ~ops) | EPOLLERR | EPOLLHUP)) s->quiet = true;
        }
    }
    update_interest(s);
}

struct apc_args { ws_cb cb; DWORD err, bytes; WSAOV *ov; };
static WINAPI void apc_tramp(ULONG_PTR p) { apc_args *a = (apc_args *)p; a->cb(a->err, a->bytes, a->ov, 0); free(a); }
static void discard(sock_op *op)
{
    if (op->thread) tt_object_release(op->thread);
    if (op->acc) tt_object_release(op->acc);
    tt_object_release(op->owner);
    delete op;
}
/* any thread (also the reactor): no TEB access */
static void finish(sock_op *op, DWORD status, bool sync)
{
    DWORD bytes = (DWORD)op->done;
    if (op->cb && op->thread) {
        op->ov->InternalHigh = bytes;
        __atomic_store_n(&op->ov->Internal, (ULONG_PTR)status, __ATOMIC_RELEASE);
        syscall(SYS_futex, (uint32_t *)&op->ov->Internal, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
        apc_args *a = (apc_args *)malloc(sizeof *a);
        *a = { op->cb, (DWORD)status_wsa(status), bytes, op->ov };
        tt_queue_apc(op->thread->u.thread.t, apc_tramp, (ULONG_PTR)a);
    } else tt_overlapped_complete(op->owner, op->ov, status, bytes, sync);
    discard(op);
}
static sock_op *new_op(tt_object *owner, WSAOV *ov, void *cb)
{
    sock_op *op = new sock_op();
    op->owner = owner; __atomic_add_fetch(&owner->refs, 1, __ATOMIC_ACQ_REL);
    op->ov = ov;
    op->issuer = tt_issuer();
    tt_object *th = tt_current()->handle_obj;
    if (cb && th) { op->cb = (ws_cb)cb; op->thread = th; __atomic_add_fetch(&th->refs, 1, __ATOMIC_ACQ_REL); }
    return op;
}
static void set_bufs(sock_op *op, const WSABUF *b, DWORD n)
{
    op->iov.resize(n);
    for (DWORD i = 0; i < n; i++) { op->iov[i].iov_base = b[i].buf; op->iov[i].iov_len = b[i].len; op->total += b[i].len; }
}
/* start an overlapped operation: 0 when it finished at once (completion still queued, as on
 * Windows), else SOCKET_ERROR with WSA_IO_PENDING or the error */
static int submit(tt_sock *s, sock_op *op, bool read_side, DWORD *bytes)
{
    WSAOV *ov = op->ov;
    ov->InternalHigh = 0;
    __atomic_store_n(&ov->Internal, (ULONG_PTR)S_PENDING, __ATOMIC_RELEASE);
    pthread_mutex_lock(&s->m);
    if (s->closed) { pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
    std::deque<sock_op *> &q = read_side ? s->rq : s->wq;
    if (q.empty()) {
        DWORD st = 0;
        int a = attempt(s, op, &st);
        if (a == 2) { pthread_mutex_unlock(&s->m); set_wsa(WSA_IO_PENDING); return SOCKET_ERROR; }
        if (a == 1) {
            pthread_mutex_unlock(&s->m);
            int e = status_wsa(st);
            if (st && st != S_BUFFER_OVERFLOW) {   /* failed at once: no completion */
                ov->Internal = st;
                discard(op);
                set_wsa(e);
                return SOCKET_ERROR;
            }
            if (bytes) *bytes = (DWORD)op->done;
            finish(op, st, true);
            if (e) { set_wsa(e); return SOCKET_ERROR; }
            return 0;
        }
    }
    q.push_back(op);
    update_interest(s);
    pthread_mutex_unlock(&s->m);
    set_wsa(WSA_IO_PENDING);
    return SOCKET_ERROR;
}
bool tt_sock_cancel(tt_object *o, void *ov, tt_thread *only)
{
    tt_sock *s = o->u.file.sock;
    if (!s) return false;
    std::vector<sock_op *> c;
    pthread_mutex_lock(&s->m);
    for (std::deque<sock_op *> *q : { &s->rq, &s->wq, &s->notes })
        for (auto it = q->begin(); it != q->end(); )
            if ((!ov || (*it)->ov == ov) && (!only || (*it)->issuer == only->serial)) { c.push_back(*it); it = q->erase(it); } else ++it;
    if (!c.empty()) update_interest(s);
    pthread_mutex_unlock(&s->m);
    for (sock_op *op : c) finish(op, S_CANCELLED, false);
    return !c.empty();
}
void tt_sock_destroy(tt_object *o)
{
    tt_sock *s = o->u.file.sock;
    o->u.file.sock = nullptr;
    if (s->ev) tt_object_release(s->ev);
    pthread_mutex_destroy(&s->m);
    delete s;
}

/* ---- socket lookup */

static __thread FARPROC blocking_hook;
static __thread bool in_blocking, cancel_blocking;
static bool winsock2_caller() { return (BYTE)wsa_version >= 2; }
static pthread_mutex_t adopt_lock = PTHREAD_MUTEX_INITIALIZER;
static tt_sock *sock_new(tt_object *o, int family, int type, int proto)
{
    tt_sock *s = new tt_sock();
    s->o = o; s->family = family; s->type = type; s->proto = proto;
    o->u.file.sock = s; o->u.file.overlapped = true;
    return s;
}
/* a file handle holding a host socket (inherited, _get_osfhandle): give it Winsock state */
static tt_sock *adopt(tt_object *o)
{
    tt::ScopedLock lk(adopt_lock);
    if (o->u.file.sock) return o->u.file.sock;
    int fd = o->u.file.fd;
    struct stat st;
    if (fd < 0 || fstat(fd, &st) || !S_ISSOCK(st.st_mode)) return nullptr;
    int type = 0, proto = 0, acc = 0; socklen_t l = sizeof type;
    getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &l); l = sizeof proto;
    getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &proto, &l); l = sizeof acc;
    getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &acc, &l);
    sockaddr_storage ss; socklen_t sl = sizeof ss;
    int family = getsockname(fd, (sockaddr *)&ss, &sl) ? AF_INET : ss.ss_family;
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    tt_sock *s = sock_new(o, family, type, proto);
    sl = sizeof ss;
    s->state = acc ? ST_LISTENING : !getpeername(fd, (sockaddr *)&ss, &sl) ? ST_CONNECTED : ST_FRESH;
    return s;
}
static tt_thread *tt_current_or_null() { return tt_thread_has_teb() ? tt_current() : nullptr; }
/* the calling thread's tt_thread, remembered per host thread (tt_thread_has_teb makes two system
 * calls: every sref paid them). Only a found one is kept: a native thread may be given a TEB later. */
static __thread tt_thread *sock_me;
static inline tt_thread *sock_thread()
{
    if (__builtin_expect(!sock_me, 0)) sock_me = tt_current_or_null();
    return sock_me;
}
namespace {
static __attribute__((noinline)) void sref_close_retired(tt_sock *s)
{
    tt::ScopedLock l(s->m);
    if (!__atomic_load_n(&s->inflight, __ATOMIC_SEQ_CST)) close_retired_locked(s);
}
static void pin_drop(tt_sock *pin)   /* (in a no-suspend region: count and close as one step for a TerminateThread) */
{
    if (!__atomic_sub_fetch(&pin->inflight, 1, __ATOMIC_SEQ_CST) && __atomic_load_n(&pin->nretired, __ATOMIC_SEQ_CST))
        sref_close_retired(pin);
}
/* The pins of a thread's calls in flight, in storage the thread owns (tt_thread.sock_pins), never in
 * their frames: a frame abandoned without its destructor (TerminateThread, ExitThread, an SEH/C++
 * unwind or longjmp over a Winsock call from an APC, completion routine or hook, a deleted fiber) leaves
 * a record that is still safe to read and drop. mark is the address of the frame data holding the sref:
 * a record marked below the current stack pointer belongs to a frame that is gone. */
struct pin_rec { tt_sock *pin; tt_object *o; uintptr_t mark; };
struct pin_table { uint32_t n, cap; uintptr_t low; pin_rec r[]; };
static __attribute__((noinline)) uintptr_t cur_sp() { return (uintptr_t)__builtin_frame_address(0); }
/* (in a no-suspend region) -1: not recorded (no memory) */
static int pins_add(tt_thread *t, tt_sock *s, tt_object *o, uintptr_t mark)
{
    pin_table *pt = (pin_table *)t->sock_pins;
    if (!pt || pt->n == pt->cap) {
        uint32_t cap = pt ? pt->cap * 2 : 16;
        pin_table *np = (pin_table *)realloc(pt, sizeof(pin_table) + cap * sizeof(pin_rec));
        if (!np) return -1;
        if (!pt) { np->n = 0; np->low = UINTPTR_MAX; }
        np->cap = cap; t->sock_pins = pt = np;
    }
    pt->r[pt->n] = { s, o, mark };
    if (mark < pt->low) pt->low = mark;
    return (int)pt->n++;
}
static void pins_trim(pin_table *pt) { while (pt->n && !pt->r[pt->n - 1].pin) pt->n--; if (!pt->n) pt->low = UINTPTR_MAX; }
/* drops t's records of frames below `below` on its current stack (all: every record) with their pins and
 * object references, as the destructors would have */
static void pins_drop_below(tt_thread *t, uintptr_t below, bool all)
{
    for (;;) {
        tt_object *rel[16]; int k = 0;
        bool more = false;
        tt_nosuspend_enter();
        pin_table *pt = (pin_table *)t->sock_pins;
        uintptr_t lo = (uintptr_t)t->stack_limit, hi = (uintptr_t)t->stack_base;
        if (pt) {
            uintptr_t low = UINTPTR_MAX;
            for (uint32_t i = 0; i < pt->n; i++) {
                pin_rec &r = pt->r[i];
                if (!r.pin) continue;
                if (all || (r.mark >= lo && r.mark < hi && r.mark < below)) {
                    if (k == 16) { more = true; low = 0; continue; }
                    pin_drop(r.pin); rel[k++] = r.o; r.pin = nullptr;
                } else if (r.mark < low) low = r.mark;
            }
            pt->low = low;
            pins_trim(pt);
        }
        tt_nosuspend_leave();
        for (int i = 0; i < k; i++) if (rel[i]) tt_object_release(rel[i]);
        if (!more) return;
    }
}
/* a socket in use by a call: the object, its Winsock state and the fd, which stays open (and its
 * number unused by anything else) until the sref drops, even when the socket is closed meanwhile.
 * The pin is also recorded for the thread (pin_table): a thread terminated or ended with ExitThread
 * inside the call, or unwound past it, never runs the destructor, and the record is dropped instead
 * (bug: the fd stayed open for good, so a closesocket after TerminateThread sent no FIN and a
 * listening port stayed bound). */
struct sref {
    tt::Ref o; tt_sock *s = nullptr; int fd = -1; tt_sock *pin = nullptr;
    tt_thread *owner = nullptr; int slot = -1; uintptr_t mark = 0;   /* mark: set by sref_array for heap srefs */
    sref() = default;
    sref(const sref &) = delete; sref &operator=(const sref &) = delete;
    ~sref() { if (pin) unpin(); }
    void unpin()
    {
        tt_nosuspend_enter();
        bool mine = true;
        if (owner && slot >= 0) {
            pin_table *pt = (pin_table *)owner->sock_pins;
            if (pt && (uint32_t)slot < pt->n && pt->r[slot].pin == pin && pt->r[slot].mark == mark) { pt->r[slot].pin = nullptr; pins_trim(pt); }
            else mine = false;   /* dropped with its reference already (never for a live frame): leak rather than drop twice */
        }
        if (mine) pin_drop(pin);
        tt_nosuspend_leave();
        if (!mine) o.release();
        pin = nullptr;
    }
    /* o and s set: take the fd */
    bool hold()
    {
        pin = s;
        owner = sock_thread();
        if (!mark) mark = (uintptr_t)this;
        if (owner) if (pin_table *pt = (pin_table *)owner->sock_pins; pt && pt->n && pt->low < cur_sp())
            pins_drop_below(owner, cur_sp(), false);   /* frames left behind by an unwind no hook saw */
        tt_nosuspend_enter();
        __atomic_add_fetch(&s->inflight, 1, __ATOMIC_SEQ_CST);
        if (owner) slot = pins_add(owner, s, o.get(), mark);
        tt_nosuspend_leave();
        fd = __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST);
        return fd >= 0;
    }
    bool get(SOCKET h)
    {
        if (not_started()) return false;
        if (in_blocking) { set_wsa(WSAEINPROGRESS); return false; }   /* a blocking hook called back into Winsock 1.1 */
        o = tt::handle((HANDLE)h, TT_OBJ_FILE);
        if (o) s = o->u.file.sock ? o->u.file.sock : adopt(o.get());
        if (!s || !hold()) { set_wsa(WSAENOTSOCK); return false; }
        return true;
    }
};
}
/* qwave.cpp: the IP traffic class of a socket's descriptor (IP_TOS / IPV6_TCLASS): *old gets the value it has, tclass >= 0
 * replaces it. 0, or the Winsock error (WSANOTINITIALISED, WSAENOTSOCK, WSAEAFNOSUPPORT for a socket that is not IP) */
int tt_sock_traffic_class(SOCKET h, int tclass, int *old)
{
    sref r;
    if (!r.get(h)) return wsa_error;
    int lvl, opt;
    if (r.s->family == AF_INET) { lvl = IPPROTO_IP; opt = IP_TOS; }
    else if (r.s->family == AF_INET6) { lvl = IPPROTO_IPV6; opt = IPV6_TCLASS; }
    else return WSAEAFNOSUPPORT;
    int cur = 0; socklen_t l = sizeof cur;
    if (getsockopt(r.fd, lvl, opt, &cur, &l)) return errno_to_wsa(errno);
    if (old) *old = cur;
    if (tclass >= 0 && setsockopt(r.fd, lvl, opt, &tclass, sizeof tclass)) return errno_to_wsa(errno);
    return 0;
}
static SOCKET sock_handle(int fd, int family, int type, int proto, bool inherit, tt_sock **out = nullptr)
{
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    o->u.file.fd = fd;
    tt_sock *s = sock_new(o, family, type, proto);
    s->provider = true;
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); set_wsa(WSAEMFILE); return INVALID_SOCKET; }
    if (inherit) tt_handle_set_flags(h, 1, 1);   /* sockets are inheritable unless WSA_FLAG_NO_HANDLE_INHERIT */
    if (out) *out = s;
    return (SOCKET)h;
}

/* the last WSACleanup destroys the process's sockets, every handle of them, as on Windows (Wine sock.c
 * test_WithWSAStartup: afterwards their calls fail with WSAENOTSOCK) */
static void close_all_sockets()
{
    enum { MAXH = 65536 };
    HANDLE *hs = (HANDLE *)malloc(MAXH * sizeof(HANDLE));
    if (!hs) return;
    int n = tt_handle_enum(hs, MAXH, false);
    for (int i = 0; i < n; i++) {
        tt_object *o = tt_handle_get(hs[i], TT_OBJ_FILE);
        if (!o) continue;
        tt_sock *s = o->u.file.sock;
        /* by object: a thread that closed this socket and opened a file meanwhile keeps its file (bug: closed by value) */
        if (s && s->provider) tt_handle_close_if(hs[i], o);
        tt_object_release(o);
    }
    free(hs);
}
/* WSAEventSelect: these calls re-enable the network events they consume */
static void reenable(tt_sock *s, LONG bits)
{
    if ((__atomic_load_n(&s->enabled, __ATOMIC_RELAXED) & bits) == bits && !__atomic_load_n(&s->mask, __ATOMIC_RELAXED)) return;
    pthread_mutex_lock(&s->m);
    s->enabled |= bits; s->recorded &= ~bits;   /* a recorded but unread event of these kinds is gone, too */
    if (selected(s)) { s->quiet = false; update_interest(s); }
    pthread_mutex_unlock(&s->m);
}
static void set_state(tt_sock *s, int state)
{
    pthread_mutex_lock(&s->m);
    s->state = state;
    if (state == ST_CONNECTED) s->connected_at = time(nullptr);
    update_interest(s);
    pthread_mutex_unlock(&s->m);
}
/* a connect finished: the state, then FD_CONNECT and FD_WRITE */
static void set_connected(tt_sock *s)
{
    pthread_mutex_lock(&s->m);
    s->state = ST_CONNECTED; s->connected_at = time(nullptr);
    post_connected(s);
    update_interest(s);
    pthread_mutex_unlock(&s->m);
}
/* Winsock 1.1 blocking hooks (WSASetBlockingHook): a blocking call on a thread with a hook runs it
 * in a loop, as the 1.1 specification describes, until the operation can complete or the hook
 * calls WSACancelBlockingCall (the call then fails with WSAEINTR). Other Winsock calls from inside
 * the hook fail with WSAEINPROGRESS. */
static uint64_t mono_ms() { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000; }
/* The last close of a socket (closesocket or CloseHandle of its last handle) ends blocking calls on
 * it in other threads with WSAEINTR, as on Windows (bug: a thread blocked in accept/recv slept on
 * forever: the waiter's reference kept the fd open). A waiter registers itself under s->m, which
 * fails once the socket is closed; sock_teardown marks the waiters aborted and kicks them with
 * SIG_SOCKWAKE under the same lock before it closes the fd, so no thread can start waiting on a
 * closed (or reused) descriptor. Every thread that waits keeps the signal blocked except inside the
 * ppoll below, so it never interrupts anything else. A closesocket of one of several handles leaves
 * the socket and its waiters alone. */
struct sock_waiter { sock_waiter *next; pid_t tid; bool aborted; tt_sock *s; sock_waiter *tnext; tt_thread *t; };
/* runs the calling thread's queued user APCs (an alertable zero wait), outside the ms_abi callers' hot path */
static __attribute__((noinline)) void run_user_apcs() { tt_wait_single((HANDLE)(LONG_PTR)-1, 0, true); }
#define SIG_SOCKWAKE (SIGRTMIN + 7)
static void sockwake_handler(int) {}
static int sockwake_ready;
static __thread pid_t sockwake_tid;
static void sockwake_prepare()
{
    if (!__atomic_load_n(&sockwake_ready, __ATOMIC_ACQUIRE)) {   /* idempotent: a racing second sigaction installs the same */
        struct sigaction sa = {}; sa.sa_handler = sockwake_handler; sigemptyset(&sa.sa_mask); sa.sa_flags = SA_ONSTACK;
        sigaction(SIG_SOCKWAKE, &sa, nullptr);
        __atomic_store_n(&sockwake_ready, 1, __ATOMIC_RELEASE);
    }
    if (!sockwake_tid) sockwake_tid = (pid_t)syscall(SYS_gettid);
}
/* s->m held: the fd the waiters sleep on goes away */
static void abort_waiters_locked(tt_sock *s)
{
    for (sock_waiter *w = s->waiters; w; w = w->next) { __atomic_store_n(&w->aborted, true, __ATOMIC_RELEASE); syscall(SYS_tgkill, getpid(), w->tid, SIG_SOCKWAKE); }
}
/* registers w to sleep on fd, the caller's (an sref's) descriptor; -1 (errno EINTR) when the socket
 * was closed or moved to another descriptor (TF_REUSE_SOCKET) since: the caller's I/O would go to the
 * old one (bug: it polled the new fd and then received on the old) */
static int waiter_add(tt_sock *s, sock_waiter *w, int fd)
{
    tt::ScopedLock l(s->m);
    if (s->closed || s->o->u.file.fd != fd || fd < 0) { errno = EINTR; return -1; }
    w->next = s->waiters; s->waiters = w;
    w->s = s;
    if (w->t) { w->tnext = (sock_waiter *)w->t->sock_waiters; w->t->sock_waiters = w; }   /* (under s->m: a region, never half done when the thread is stopped) */
    return fd;
}
static void waiter_remove(tt_sock *s, sock_waiter *w)
{
    tt::ScopedLock l(s->m);
    for (sock_waiter **pp = &s->waiters; *pp; pp = &(*pp)->next) if (*pp == w) { *pp = w->next; break; }
    if (w->t) for (sock_waiter **pp = (sock_waiter **)&w->t->sock_waiters; *pp; pp = &(*pp)->tnext) if (*pp == w) { *pp = w->tnext; break; }
}
/* t was stopped for good by TerminateThread, calls ExitThread (from an APC or a hook inside a Winsock
 * call) or ends: its waits are unregistered and its calls' pins and object references dropped, as their
 * destructors would have. (Waiter nodes are on its stack, linked only around a ppoll, where no program
 * code runs: intact for a terminated thread, and ExitThread runs above the frames it abandons.) */
void tt_sock_thread_gone(tt_thread *t)
{
    while (sock_waiter *w = (sock_waiter *)t->sock_waiters) waiter_remove(w->s, w);
    pins_drop_below(t, 0, true);
    tt_nosuspend_enter();
    void *pt = t->sock_pins; t->sock_pins = nullptr;
    tt_nosuspend_leave();
    free(pt);
}
/* an SEH/C++ unwind or a longjmp to the frame at sp (seh.cpp, seh32.cpp, msvcrt_eh32.cpp): the Winsock
 * calls below it are abandoned without their destructors */
void tt_sock_unwound(tt_thread *t, uintptr_t sp)
{
    if (pin_table *pt = (pin_table *)t->sock_pins; pt && pt->n && pt->low < sp) pins_drop_below(t, sp, false);
}
/* false with errno ETIMEDOUT (ms elapsed; 0 waits forever) or EINTR (WSACancelBlockingCall, the socket
 * was closed). The caller's fd is polled only while it is still the socket's (checked at registration). The
 * waiter node lives on this stack only while no Windows code runs (the blocking hook is called
 * unregistered), so an ExitThread or unwind from the hook cannot leave it linked (bug: closesocket
 * then wrote through a dead stack pointer). */
/* POLLERR without the awaited readiness on a UDP socket: drained; true when that was all and the wait goes on */
static bool udp_err_nothing(tt_sock *s, const pollfd &p, short ev)
{
    return (p.revents & POLLERR) && !(p.revents & ev) && is_udp(s) && !udp_poll_err(s, p.fd);
}
/* alertable: a Winsock call (Windows runs APCs in them); ReadFile/WriteFile on a socket are not */
static bool wait_fd(tt_sock *s, int cfd, short ev, DWORD ms, bool alertable = true)
{
    int r;
    sockwake_prepare();
    /* blocked on every wait, not once per thread: the mask may have been restored behind our back
       (bug: a wake sent before the ppoll was delivered at once and lost) */
    sigset_t open, m; sigemptyset(&m); sigaddset(&m, SIG_SOCKWAKE);
    pthread_sigmask(SIG_BLOCK, &m, &open); sigdelset(&open, SIG_SOCKWAKE);
    sock_waiter w = { nullptr, sockwake_tid, false, s, nullptr, sock_thread() };
    if (blocking_hook && !winsock2_caller() && !in_blocking) {
        uint64_t end = ms ? mono_ms() + ms : 0;
        in_blocking = true; cancel_blocking = false;
        bool ok = false;
        for (;;) {
            while (((BOOL (WINAPI *)(void))blocking_hook)()) if (cancel_blocking) break;
            if (cancel_blocking) { errno = EINTR; break; }
            int fd = waiter_add(s, &w, cfd);
            if (fd < 0) break;
            pollfd p = { fd, ev, 0 };
            timespec one = { 0, 1000000 };
            r = ppoll(&p, 1, &one, &open);
            waiter_remove(s, &w);
            if (__atomic_load_n(&w.aborted, __ATOMIC_ACQUIRE)) { errno = EINTR; break; }
            if (r > 0 && !udp_err_nothing(s, p, ev)) { ok = true; break; }
            if (end && mono_ms() >= end) { errno = ETIMEDOUT; break; }
        }
        in_blocking = cancel_blocking = false;
        return ok;
    }
    /* alertable, as Windows' blocking calls are: queued user APCs run (unregistered: they may close
       the socket or end the thread) and the wait goes on for the rest of its time (bug: APCs waited
       until the call returned, so an accept that an APC was to satisfy hung) */
    tt_thread *me = alertable ? w.t : nullptr;
    uint64_t end = ms ? mono_ms() + ms : 0;
    for (;;) {
        int fd = waiter_add(s, &w, cfd);
        if (fd < 0) return false;
        pollfd p = { fd, ev, 0 };
        timespec ts, *tp = nullptr;
        if (end) { uint64_t now = mono_ms(), left = now < end ? end - now : 0; ts = { (time_t)(left / 1000), (long)(left % 1000) * 1000000 }; tp = &ts; }
        if (me) __atomic_store_n(&me->sock_wait, 1, __ATOMIC_SEQ_CST);
        if (me && __atomic_load_n(&me->apcs, __ATOMIC_SEQ_CST)) { timespec z = {}; r = ppoll(&p, 1, &z, &open); if (!r) { r = -1; errno = EINTR; } }   /* ready wins over APCs */
        else r = ppoll(&p, 1, tp, &open);
        int e = errno;
        if (me) __atomic_store_n(&me->sock_wait, 0, __ATOMIC_RELAXED);
        waiter_remove(s, &w);
        if (__atomic_load_n(&w.aborted, __ATOMIC_ACQUIRE)) { errno = EINTR; return false; }
        if (r > 0) { if (!udp_err_nothing(s, p, ev)) return true; }
        else if (r == 0 || e != EINTR) { errno = ETIMEDOUT; return false; }
        else if (me && __atomic_load_n(&me->apcs, __ATOMIC_ACQUIRE)) run_user_apcs();
        if (end && mono_ms() >= end) { errno = ETIMEDOUT; return false; }
    }
}
/* the kick for a thread in a Winsock wait that got a user APC (sync.cpp tt_queue_apc) */
void tt_sock_apc_kick(tt_thread *t)
{
    pid_t tid = __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE);
    if (tid) syscall(SYS_tgkill, getpid(), tid, SIG_SOCKWAKE);
}
/* blocking or non-blocking receive into an iovec list */
static ssize_t do_recvmsg(sref &r, msghdr *m, int flags, bool alertable = true)
{
    ssize_t n;
    if (udp_icmp_recv_pending(r.s)) { int e = errno; reenable(r.s, WS_FD_READ | WS_FD_OOB); errno = e; return -1; }
    for (;;) {
        n = recvmsg(r.fd, m, flags | MSG_DONTWAIT);
        if (n >= 0) break;
        if (errno == EINTR) continue;
        if (int u = udp_icmp_recv(r.s, r.fd, errno); u >= 0) { if (u) { errno = ECONNRESET; break; } continue; }
        if (errno != EAGAIN || udp_icmp_recv_pending(r.s) || r.s->nonblock) break;   /* a reset a wait or poll found */
        if (!wait_fd(r.s, r.fd, (flags & MSG_OOB) ? POLLPRI : POLLIN, r.s->rcv_ms, alertable)) break;
    }
    int e = errno;
    if (n >= 0 && r.s->state == ST_CONNECTING) set_state(r.s, ST_CONNECTED);
    reenable(r.s, WS_FD_READ | WS_FD_OOB);
    errno = e;
    return n;
}
/* blocking stream sends return once everything is buffered */
static ssize_t do_sendmsg(sref &r, const iovec *iov, int niov, const sockaddr *to, socklen_t tl, int flags, const std::vector<char> *ctl = nullptr, bool alertable = true)
{
    size_t total = 0, sent = 0;
    for (int i = 0; i < niov; i++) total += iov[i].iov_len;
    for (;;) {
        iovec v[64]; int n = 0; size_t skip = sent;
        for (int i = 0; i < niov && n < 64; i++) {
            if (skip >= iov[i].iov_len && iov[i].iov_len) { skip -= iov[i].iov_len; continue; }
            v[n].iov_base = (char *)iov[i].iov_base + skip; v[n].iov_len = iov[i].iov_len - skip; skip = 0; n++;
        }
        msghdr m = {}; m.msg_iov = v; m.msg_iovlen = n; m.msg_name = (void *)to; m.msg_namelen = tl;
        if (ctl && !ctl->empty()) { m.msg_control = (void *)ctl->data(); m.msg_controllen = ctl->size(); }
        ssize_t k = sendmsg(r.fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT | (flags & MSG_OOB));
        if (k >= 0) {
            sent += (size_t)k;
            if (sent >= total || r.s->type != SOCK_STREAM || r.s->nonblock) break;
            continue;
        }
        if (errno == EINTR || udp_icmp_send(r.s, r.fd, errno)) continue;
        if (errno == EAGAIN) {
            if (r.s->nonblock) { if (sent) break; reenable(r.s, WS_FD_WRITE); errno = EAGAIN; return -1; }
            if (!wait_fd(r.s, r.fd, POLLOUT, r.s->snd_ms, alertable)) { if (sent) break; return -1; }
            continue;
        }
        if (sent) break;
        if (errno == EPIPE && r.s->wr_shut) errno = ESHUTDOWN;
        return -1;
    }
    return (ssize_t)sent;
}

/* ReadFile/WriteFile on a socket handle */
int tt_sock_file_io(tt_object *o, void *buf, DWORD n, DWORD *done, void *ovp, bool write)
{
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    sref r; r.o = tt::Ref(o); r.s = o->u.file.sock;
    if (!r.hold()) { set_wsa(WSAENOTSOCK); return 0; }
    if (done) *done = 0;
    if (ovp) {
        sock_op *op = new_op(o, (WSAOV *)ovp, nullptr);
        op->kind = write ? OP_SEND : OP_RECV;
        op->iov.push_back({ buf, n }); op->total = n;
        int rc = submit(r.s, op, !write, done);
        if (rc == 0) return 1;
        return wsa_error == WSA_IO_PENDING ? -1 : 0;
    }
    iovec v = { buf, n };
    ssize_t k;
    /* a synchronous ReadFile/WriteFile is not alertable on Windows: APCs wait */
    if (write) k = do_sendmsg(r, &v, 1, nullptr, 0, 0, nullptr, false);
    else { msghdr m = {}; m.msg_iov = &v; m.msg_iovlen = 1; k = do_recvmsg(r, &m, 0, false); }
    if (k < 0) { fail(); return 0; }
    if (done) *done = (DWORD)k;
    return 1;
}

/* ---- the BSD-style API */

#define WSA_FLAG_OVERLAPPED 0x01
#define WSA_FLAG_NO_HANDLE_INHERIT 0x80
typedef struct {
    DWORD dwServiceFlags1, dwServiceFlags2, dwServiceFlags3, dwServiceFlags4, dwProviderFlags;
    WS_GUID ProviderId;
    DWORD dwCatalogEntryId;
    struct { int ChainLen; DWORD ChainEntries[7]; } ProtocolChain;
    int iVersion, iAddressFamily, iMaxSockAddr, iMinSockAddr, iSocketType, iProtocol, iProtocolMaxOffset, iNetworkByteOrder, iSecurityScheme;
    DWORD dwMessageSize, dwProviderReserved;
    WCHAR szProtocol[256];
} WSAPROTOCOL_INFOW_;
static_assert(sizeof(WSAPROTOCOL_INFOW_) == 628, "WSAPROTOCOL_INFOW layout");

static WINAPI SOCKET tt_WSASocketW(int af, int type, int proto, WSAPROTOCOL_INFOW_ *info, unsigned g, DWORD flags)
{
    if (not_started()) return INVALID_SOCKET;
    (void)g;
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
    int family = family_from_win(af);
    if (!wsa_started) TT_TRACE("socket() before WSAStartup\n");
    int fd = socket(family, type | SOCK_CLOEXEC | SOCK_NONBLOCK, proto);
    if (fd < 0) { fail(); return INVALID_SOCKET; }
    if (family == AF_INET6) { int on = 1; setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on); }   /* Windows sockets are v6-only by default */
    if (!proto) { socklen_t l = sizeof proto; getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &proto, &l); }
    if (type == SOCK_DGRAM && proto == IPPROTO_UDP && (family == AF_INET || family == AF_INET6)) udp_recverr(fd, family, true);   /* SIO_UDP_CONNRESET is on */
    SOCKET s = sock_handle(fd, family, type, proto, !(flags & WSA_FLAG_NO_HANDLE_INHERIT));
    if (s == INVALID_SOCKET) close(fd);
    return s;
}
static WINAPI SOCKET tt_WSASocketA(int af, int type, int proto, WSAPROTOCOL_INFOW_ *info, unsigned g, DWORD flags)
{
    /* the A layout differs only in szProtocol (at the end): the fields used here are shared */
    return tt_WSASocketW(af, type, proto, info, g, flags);
}
static WINAPI SOCKET tt_socket(int af, int type, int proto) { return tt_WSASocketW(af, type, proto, nullptr, 0, WSA_FLAG_OVERLAPPED); }
/* the socket goes away: pending operations end cancelled, the reactor lets go, the fd closes */
static void sock_teardown(tt_object *o)
{
    tt_sock *s = o->u.file.sock;
    std::vector<sock_op *> c;
    pthread_mutex_lock(&s->m);
    if (s->closed) { pthread_mutex_unlock(&s->m); return; }
    s->closed = true;
    abort_waiters_locked(s);   /* before the fd closes: a blocked call must not sleep on, or read from, its reuse */
    for (sock_op *op : s->rq) c.push_back(op);
    for (sock_op *op : s->wq) c.push_back(op);
    for (sock_op *op : s->notes) c.push_back(op);
    s->rq.clear(); s->wq.clear(); s->notes.clear();
    int fd = o->u.file.fd;
    if (s->armed) { epoll_event e = {}; epoll_ctl(ep_fd, EPOLL_CTL_DEL, fd, &e); s->armed = 0; defer_release(o); }
    tt_object *ev = s->ev; s->ev = nullptr; s->mask = 0; s->hwnd = nullptr;
    __atomic_store_n(&o->u.file.fd, -1, __ATOMIC_SEQ_CST);
    retire_fd_locked(s, fd);
    pthread_mutex_unlock(&s->m);
    for (sock_op *op : c) finish(op, S_CANCELLED, false);
    if (ev) tt_object_release(ev);
}
/* CloseHandle of the last handle of a socket (iocp.cpp): what closesocket does. Before, pending
 * operations and the reactor's registration kept the object, so its completions never came and
 * the connection stayed open. */
void tt_sock_last_close(tt_object *o) { if (o->u.file.sock) sock_teardown(o); }
/* closesocket frees this descriptor; the socket itself ends with its last handle (WSADuplicateSocket,
 * DuplicateHandle, inheritance), as on Windows (bug: it tore the shared socket down for all) */
static WINAPI int tt_closesocket(SOCKET h)
{
    { sref r; if (!r.get(h)) return SOCKET_ERROR; }
    if (!tt_handle_close((HANDLE)h)) { set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
    return 0;
}
static WINAPI int tt_shutdown(SOCKET h, int how)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (shutdown(r.fd, how)) return fail();
    if (how != SHUT_RD) r.s->wr_shut = true;
    return 0;
}

static WINAPI int tt_bind(SOCKET h, const void *a, int len)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!a || len < 2 || !user_readable(a, (size_t)len)) return fault();
    sockaddr_storage ss; socklen_t n = addr_in(a, len, &ss);
    return bind(r.fd, (sockaddr *)&ss, n) ? fail() : 0;
}
static bool unbound(int fd);
static WINAPI int tt_listen(SOCKET h, int backlog)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    /* an unbound stream socket: WSAEINVAL (bug: Linux binds it to a random port and listens, so a
       later accept waited forever) */
    if (r.s->type == SOCK_STREAM && r.s->state != ST_LISTENING && (r.s->family == AF_INET || r.s->family == AF_INET6) && unbound(r.fd)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (listen(r.fd, backlog == 0x7FFFFFFF /* SOMAXCONN */ || backlog > SOMAXCONN ? SOMAXCONN : backlog)) return fail();
    set_state(r.s, ST_LISTENING);
    return 0;
}
static WINAPI SOCKET tt_accept(SOCKET h, void *a, int *len)
{
    sref r; if (!r.get(h)) return INVALID_SOCKET;
    if (a && !addr_buf_ok(a, len, r.s->family)) { fault(); return INVALID_SOCKET; }   /* checked before a connection is taken */
    sockaddr_storage ss; socklen_t n;
    int fd;
    for (;;) {
        n = sizeof ss;
        fd = accept4(r.fd, (sockaddr *)&ss, &n, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (fd >= 0) break;
        if (errno == EINTR || errno == ECONNABORTED) continue;
        if (errno != EAGAIN || r.s->nonblock) break;
        if (!wait_fd(r.s, r.fd, POLLIN, 0)) break;
    }
    int e = errno;
    reenable(r.s, WS_FD_ACCEPT);
    if (fd < 0) { errno = e; fail(); return INVALID_SOCKET; }
    tt_sock *ns = nullptr;
    SOCKET out = sock_handle(fd, r.s->family, r.s->type, r.s->proto, true, &ns);
    if (out == INVALID_SOCKET) { close(fd); return INVALID_SOCKET; }
    ns->state = ST_CONNECTED; ns->connected_at = time(nullptr);
    pthread_mutex_lock(&r.s->m);   /* the accepted socket inherits WSAEventSelect / WSAAsyncSelect */
    if (r.s->ev) {
        ns->ev = r.s->ev; __atomic_add_fetch(&ns->ev->refs, 1, __ATOMIC_ACQ_REL);
        ns->mask = r.s->mask; ns->enabled = 0x3FF; ns->nonblock = true;
    } else if (r.s->hwnd) {
        ns->hwnd = r.s->hwnd; ns->wmsg = r.s->wmsg; ns->wparam = out;
        ns->mask = r.s->mask; ns->enabled = 0x3FF; ns->nonblock = true;
    }
    pthread_mutex_unlock(&r.s->m);
    if (selected(ns)) { pthread_mutex_lock(&ns->m); update_interest(ns); pthread_mutex_unlock(&ns->m); }
    addr_out(&ss, n, a, len);
    return out;
}
static WINAPI SOCKET tt_WSAAccept(SOCKET h, void *a, int *len, void *cond, DWORD_PTR data) { (void)cond; (void)data; return tt_accept(h, a, len); }
static WINAPI int tt_connect(SOCKET h, const void *a, int len)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!a || len < 2 || !user_readable(a, (size_t)len)) return fault();
    if (r.s->state == ST_LISTENING) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }   /* bug: Linux says EISCONN */
    sockaddr_storage ss; socklen_t n = addr_in(a, len, &ss);
    int rc;
    do rc = connect(r.fd, (sockaddr *)&ss, n); while (rc < 0 && errno == EINTR);
    if (!rc) { reenable(r.s, WS_FD_CONNECT | WS_FD_WRITE); set_connected(r.s); return 0; }
    if (errno != EINPROGRESS) {
        if (tt_debug) { char b[64] = ""; int e = errno; if (ss.ss_family == AF_INET) inet_ntop(AF_INET, &((sockaddr_in *)&ss)->sin_addr, b, sizeof b); else if (ss.ss_family == AF_INET6) inet_ntop(AF_INET6, &((sockaddr_in6 *)&ss)->sin6_addr, b, sizeof b); TT_TRACE("connect(family %d %s len %d) failed: %s\n", ss.ss_family, b, len, strerror(e)); errno = e; }
        return fail();
    }
    set_state(r.s, ST_CONNECTING);
    reenable(r.s, WS_FD_CONNECT | WS_FD_WRITE);
    if (tt_debug) TT_TRACE("connect(%p fd %d family %d): in progress, event select mask %#x armed %#x\n", (void *)h, r.fd, ss.ss_family, (unsigned)r.s->mask, r.s->armed);
    if (r.s->nonblock) { set_wsa(WSAEWOULDBLOCK); return SOCKET_ERROR; }
    if (!wait_fd(r.s, r.fd, POLLOUT, 0)) { set_state(r.s, ST_FRESH); return fail(); }   /* WSACancelBlockingCall */
    int err = 0; socklen_t l = sizeof err; getsockopt(r.fd, SOL_SOCKET, SO_ERROR, &err, &l);
    if (err) { set_state(r.s, ST_FRESH); set_wsa(errno_to_wsa(err)); return SOCKET_ERROR; }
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
    iovec v = { (void *)b, (size_t)(len > 0 ? len : 0) };
    ssize_t k = do_sendmsg(r, &v, 1, nullptr, 0, flags);
    trace_data("send", h, b, (long)k);
    return k < 0 ? fail() : (int)k;
}
static int host_rflags(int f) { return (f & 3) | ((f & 8) ? MSG_WAITALL : 0); }   /* MSG_OOB, MSG_PEEK, MSG_WAITALL */
static WINAPI int tt_recv(SOCKET h, char *b, int len, int flags)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (len < 0) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }   /* bug: read 0 bytes and re-enabled FD_READ */
    size_t got = 0, want = len > 0 ? (size_t)len : 0;
    for (;;) {   /* MSG_WAITALL on a blocking stream: until full, closed or failed */
        iovec v = { b + got, want - got };
        msghdr m = {}; m.msg_iov = &v; m.msg_iovlen = 1;
        ssize_t k = do_recvmsg(r, &m, host_rflags(flags) & ~MSG_WAITALL);
        if (tt_debug > 1) TT_TRACE("recv(%p fd %d, %d) -> %zd%s\n", (void *)h, r.fd, len, k, k < 0 ? strerror(errno) : "");
        if (k < 0) { if (got) break; return fail(); }
        if ((m.msg_flags & MSG_TRUNC) && r.s->type != SOCK_STREAM) { set_wsa(WSAEMSGSIZE); return SOCKET_ERROR; }   /* bug: a truncated datagram was a success */
        trace_data("recv", h, b + got, (long)k);
        got += (size_t)k;
        if (!(flags & 8) || !k || got >= want || r.s->nonblock || r.s->type != SOCK_STREAM) break;
    }
    return (int)got;
}
static WINAPI int tt_sendto(SOCKET h, const char *b, int len, int flags, const void *a, int alen)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    sockaddr_storage ss; socklen_t n = a ? addr_in(a, alen, &ss) : 0;
    iovec v = { (void *)b, (size_t)(len > 0 ? len : 0) };
    ssize_t k = do_sendmsg(r, &v, 1, n ? (sockaddr *)&ss : nullptr, n, flags);
    return k < 0 ? fail() : (int)k;
}
static bool from_ok(const tt_sock *s, void *from, const int *fromlen);
static WINAPI int tt_recvfrom(SOCKET h, char *b, int len, int flags, void *a, int *alen)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!from_ok(r.s, a, alen)) return SOCKET_ERROR;
    if (r.s->type == SOCK_STREAM) a = nullptr, alen = nullptr;   /* ignored, left untouched */
    sockaddr_storage ss; iovec v = { b, (size_t)(len > 0 ? len : 0) };
    msghdr m = {}; m.msg_iov = &v; m.msg_iovlen = 1; m.msg_name = &ss; m.msg_namelen = sizeof ss;
    ssize_t k = do_recvmsg(r, &m, host_rflags(flags) & ~MSG_WAITALL);
    if (k < 0) return fail();
    if (a && alen && m.msg_namelen) addr_out(&ss, m.msg_namelen, a, alen);
    if ((m.msg_flags & MSG_TRUNC) && r.s->type != SOCK_STREAM) { set_wsa(WSAEMSGSIZE); return SOCKET_ERROR; }
    return (int)k;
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
    sockaddr_storage ss; socklen_t n = sizeof ss;
    if (getsockname(r.fd, (sockaddr *)&ss, &n)) return fail();
    if (!addr_buf_ok(a, len, r.s->family)) return fault();
    /* not bound yet (a TCP or UDP port is never 0 once bound): WSAEINVAL, for datagram sockets too
       (bug: an unbound UDP socket said 0.0.0.0:0; Wine's sock.c test_UDP checks it on Windows) */
    if ((r.s->type == SOCK_STREAM || r.s->type == SOCK_DGRAM) &&
        ((ss.ss_family == AF_INET && n >= 4 && !((sockaddr_in *)&ss)->sin_port) || (ss.ss_family == AF_INET6 && n >= 4 && !((sockaddr_in6 *)&ss)->sin6_port))) {
        set_wsa(WSAEINVAL); return SOCKET_ERROR;
    }
    addr_out(&ss, n, a, len);
    return 0;
}
static WINAPI int tt_getpeername(SOCKET h, void *a, int *len)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    sockaddr_storage ss; socklen_t n = sizeof ss;
    if (getpeername(r.fd, (sockaddr *)&ss, &n)) return fail();
    if (!addr_buf_ok(a, len, r.s->family)) return fault();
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
static int emu_get(tt_sock *s, int level, int opt)
{
    tt::ScopedLock l(s->m);
    for (auto &e : s->emu) if (e.first == emu_key(level, opt)) return e.second;
    return 0;
}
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

static void protocol_info(WSAPROTOCOL_INFOW_ *p, int family, int type, int proto)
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

static int sso(int fd, int hl, int ho, const void *v, socklen_t n) { return setsockopt(fd, hl, ho, v, n) ? fail() : 0; }
static int setsockopt_impl(SOCKET h, int level, int opt, const char *val, int len)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    int s = r.fd;
    int hl, ho, kind;
    if (!map_option(level, opt, &hl, &ho, &kind)) {
        TT_TRACE("setsockopt: unknown level %d option %#x\n", level, opt);
        set_wsa(WSAENOPROTOOPT); return SOCKET_ERROR;
    }
    if (level == 0xFFFF && opt == 0x7010) return 0;   /* SO_UPDATE_CONNECT_CONTEXT */
    if (!val || len <= 0 || !user_readable(val, (size_t)len)) return fault();   /* bug: (char *)1 crashed */
    int v = 0;
    if (len >= 4) v = *(const int *)val; else v = *(const unsigned char *)val;   /* BOOL options may be 1 byte */
    switch (kind) {
    case K_TIMEO:
        if (len < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        (opt == 0x1005 ? r.s->snd_ms : r.s->rcv_ms) = (DWORD)v;
        return 0;
    case K_LINGER: {   /* struct linger { u_short l_onoff, l_linger } */
        if (len < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        struct linger l = { ((const USHORT *)val)[0], ((const USHORT *)val)[1] };
        return sso(s, hl, ho, &l, sizeof l);
    }
    case K_RAW: return sso(s, hl, ho, val, (socklen_t)len);
    case K_EMU: emu_set(r.s, level, opt, v); return 0;
    case K_INT: return sso(s, hl, ho, &v, sizeof v);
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
        return sso(s, SOL_SOCKET, SO_LINGER, &l, sizeof l);
    }
    case 0x1003: case 0x1004: case 0x1009: case 0x2003: case 0x2004: case 0x2005: case 0x7009: case 0x700A: case 0x700C:
        set_wsa(WSAENOPROTOOPT); return SOCKET_ERROR;   /* read-only (SO_RCVLOWAT/SO_SNDLOWAT: Windows does not set them) */
    case 0x700B: set_state(r.s, ST_CONNECTED); return 0;   /* SO_UPDATE_ACCEPT_CONTEXT */
    }
    if (level == IPPROTO_TCP) switch (opt) {
    case 3: case 17: { if (v <= 0) v = 1; return sso(s, IPPROTO_TCP, ho, &v, sizeof v); }
    case 5: { int ms = v == -1 ? 0 : v * 1000; return sso(s, IPPROTO_TCP, TCP_USER_TIMEOUT, &ms, sizeof ms); }   /* -1: never time out */
    case 14: { int ms = v == 0xFFFF || v == -1 ? 0 : v; return sso(s, IPPROTO_TCP, TCP_USER_TIMEOUT, &ms, sizeof ms); }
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
    case 14: { int p = v ? IP_PMTUDISC_DO : IP_PMTUDISC_WANT; return sso(s, IPPROTO_IP, IP_MTU_DISCOVER, &p, sizeof p); }
    case 71: { if (v < 0 || v > 3) { set_wsa(WSAEINVAL); return SOCKET_ERROR; } int p = pmtud_in(v); return sso(s, IPPROTO_IP, IP_MTU_DISCOVER, &p, sizeof p); }
    }
    if (level == 41 && opt == 71) { if (v < 0 || v > 3) { set_wsa(WSAEINVAL); return SOCKET_ERROR; } int p = pmtud_in(v); return sso(s, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &p, sizeof p); }
    if ((level == 0 || level == 41) && (opt == 40 || opt == 50)) {   /* the TOS/traffic class arrives as one cmsg; which Windows ones to make */
        uint8_t bit = level == 0 ? (opt == 40 ? 1 : 2) : (opt == 40 ? 4 : 8), both = level == 0 ? 3 : 12;
        pthread_mutex_lock(&r.s->m);
        uint8_t o = v ? (uint8_t)(r.s->rcv_opts | bit) : (uint8_t)(r.s->rcv_opts & ~bit);
        pthread_mutex_unlock(&r.s->m);
        int on = (o & both) != 0;
        if (sso(s, hl, ho, &on, sizeof on)) return SOCKET_ERROR;
        tt::ScopedLock l(r.s->m); r.s->rcv_opts = o;
        return 0;
    }
    set_wsa(WSAENOPROTOOPT);
    return SOCKET_ERROR;
}

typedef struct { void *lpSockaddr; INT iSockaddrLength; } WS_SOCKET_ADDRESS;
static int getsockopt_impl(SOCKET h, int level, int opt, char *val, int *len)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    int hl, ho, kind;
    if (!map_option(level, opt, &hl, &ho, &kind)) { set_wsa(WSAENOPROTOOPT); return SOCKET_ERROR; }
    if (!val || !len || !user_writable(len, sizeof *len) || *len < 0 || !user_writable(val, (size_t)*len)) return fault();
    int s = r.fd;
    auto put_dword = [&](DWORD v) { if (*len < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; } *(DWORD *)val = v; *len = 4; return 0; };
    auto host_int = [&](int hl2, int ho2, int *v) { socklen_t n = sizeof *v; *v = 0; return getsockopt(s, hl2, ho2, v, &n) ? fail() : 0; };
    int v = 0;
    switch (kind) {
    case K_TIMEO: return put_dword(opt == 0x1005 ? r.s->snd_ms : r.s->rcv_ms);
    case K_EMU: return put_dword((DWORD)emu_get(r.s, level, opt));
    case K_LINGER: {
        struct linger l; socklen_t n = sizeof l;
        if (getsockopt(s, hl, ho, &l, &n)) return fail();
        if (*len < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        ((USHORT *)val)[0] = (USHORT)l.l_onoff; ((USHORT *)val)[1] = (USHORT)l.l_linger; *len = 4;
        return 0;
    }
    case K_RAW: { socklen_t n = (socklen_t)*len; if (getsockopt(s, hl, ho, val, &n)) return fail(); *len = (int)n; return 0; }
    case K_INT: {
        /* a UDP socket's ICMP errors are no socket error on Windows (a port unreachable is the next
           receive's reset): taken with the error queue (bug: the read left the queue, POLLERR for good) */
        if (ho == SO_ERROR && hl == SOL_SOCKET && is_udp(r.s)) { udp_note(r.s, udp_errq_take(s, 0).cls); v = 0; }
        else if (host_int(hl, ho, &v)) return SOCKET_ERROR;
        if (ho == SO_ERROR && hl == SOL_SOCKET && v) v = errno_to_wsa(v);
        if (ho == SO_TYPE && hl == SOL_SOCKET) v = r.s->type;
        if (hl == SOL_SOCKET && (ho == SO_RCVBUF || ho == SO_SNDBUF)) v /= 2;   /* Linux reports doubled buffer sizes */
        if (*len >= 4) { *(int *)val = v; *len = 4; } else if (*len >= 1) { *val = (char)v; *len = 1; } else { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        return 0;
    }
    }
    /* K_SPECIAL */
    if (level == 0xFFFF) switch (opt) {
    case 0x0004: if (host_int(SOL_SOCKET, SO_REUSEADDR, &v)) return SOCKET_ERROR; return put_dword(v != 0);
    case ~0x0004: return put_dword((DWORD)emu_get(r.s, 0xFFFF, ~0x0004));
    case ~0x0080: { struct linger l; socklen_t n = sizeof l; if (getsockopt(s, SOL_SOCKET, SO_LINGER, &l, &n)) return fail(); return put_dword(!l.l_onoff); }
    case 0x1003: case 0x1004: if (host_int(SOL_SOCKET, ho, &v)) return SOCKET_ERROR; return put_dword((DWORD)v);
    case 0x2003: return put_dword(r.s->type == SOCK_STREAM ? 0xFFFFFFFF : 65507);   /* SO_MAX_MSG_SIZE */
    case 0x7009: case 0x700A: return put_dword(r.s->type == SOCK_STREAM ? 0 : 65467);   /* SO_MAXDG, SO_MAXPATHDG */
    case 0x700C: return put_dword(r.s->state == ST_CONNECTED ? (DWORD)(time(nullptr) - r.s->connected_at) : 0xFFFFFFFF);   /* SO_CONNECT_TIME */
    case 0x700B: case 0x7010: set_wsa(WSAENOPROTOOPT); return SOCKET_ERROR;
    case 0x2004: case 0x2005: {   /* SO_PROTOCOL_INFOA / W */
        WSAPROTOCOL_INFOW_ p; protocol_info(&p, r.s->family, r.s->type, r.s->proto);
        if (opt == 0x2005) { if (*len < (int)sizeof p) { *len = sizeof p; set_wsa(WSAEFAULT); return SOCKET_ERROR; } memcpy(val, &p, sizeof p); *len = sizeof p; return 0; }
        const int alen = 116 + 256;
        if (*len < alen) { *len = alen; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        memcpy(val, &p, 116);
        tt_utf16_to_utf8(p.szProtocol, -1, val + 116, 256);
        *len = alen;
        return 0;
    }
    case 0x1009: {   /* SO_BSP_STATE: CSADDR_INFO { local, remote, type, protocol } then the addresses */
        struct { WS_SOCKET_ADDRESS l, r; INT type, proto; } ci = {};
        size_t hdr = sizeof ci, alen = r.s->family == AF_INET6 ? 28 : 16;
        sockaddr_storage la, ra; socklen_t ll = sizeof la, rl = sizeof ra;
        bool hl_ = !getsockname(s, (sockaddr *)&la, &ll) && !unbound_addr(&la), hr = !getpeername(s, (sockaddr *)&ra, &rl);
        size_t need = hdr + 2 * alen;
        if ((size_t)*len < need) { *len = (int)need; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        memset(val, 0, need);
        char *a1 = val + hdr, *a2 = a1 + alen;
        if (hl_) { int n = (int)alen; addr_out(&la, ll, a1, &n); ci.l.lpSockaddr = a1; ci.l.iSockaddrLength = (INT)alen; }
        if (hr) { int n = (int)alen; addr_out(&ra, rl, a2, &n); ci.r.lpSockaddr = a2; ci.r.iSockaddrLength = (INT)alen; }
        ci.type = r.s->type; ci.proto = r.s->proto;
        memcpy(val, &ci, hdr);
        *len = (int)need;
        return 0;
    }
    }
    if (level == IPPROTO_TCP) switch (opt) {
    case 3: case 17: if (host_int(IPPROTO_TCP, ho, &v)) return SOCKET_ERROR; return put_dword((DWORD)v);
    case 5: case 14: if (host_int(IPPROTO_TCP, TCP_USER_TIMEOUT, &v)) return SOCKET_ERROR; return put_dword(opt == 5 ? (v ? (DWORD)(v / 1000) : 0xFFFFFFFF) : (v ? (DWORD)v : 0xFFFF));
    case 8: { int m = 0; if (ioctl(s, SIOCATMARK, &m)) return fail(); return put_dword(m ? 1 : 0); }
    }
    if (level == IPPROTO_UDP) {
        if (opt == WS_UDP_SEND_MSG_SIZE) { if (host_int(IPPROTO_UDP, UDP_SEGMENT, &v)) return SOCKET_ERROR; return put_dword((DWORD)v); }
        return put_dword((DWORD)emu_get(r.s, level, opt));
    }
    if (level == 0) switch (opt) {
    case 9: { in_addr a = {}; socklen_t n = sizeof a; if (getsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &a, &n)) return fail(); return put_dword(a.s_addr); }
    case 14: if (host_int(IPPROTO_IP, IP_MTU_DISCOVER, &v)) return SOCKET_ERROR; return put_dword(v == IP_PMTUDISC_DO || v == IP_PMTUDISC_PROBE);
    case 71: if (host_int(IPPROTO_IP, IP_MTU_DISCOVER, &v)) return SOCKET_ERROR; return put_dword((DWORD)pmtud_out(v));
    case 12: case 13: case 15: case 16: case 17: case 18: set_wsa(WSAENOPROTOOPT); return SOCKET_ERROR;
    }
    if (level == 41 && opt == 71) { if (host_int(IPPROTO_IPV6, IPV6_MTU_DISCOVER, &v)) return SOCKET_ERROR; return put_dword((DWORD)pmtud_out(v)); }
    if ((level == 0 || level == 41) && (opt == 40 || opt == 50)) {
        uint8_t bit = level == 0 ? (opt == 40 ? 1 : 2) : (opt == 40 ? 4 : 8);
        return put_dword((r.s->rcv_opts & bit) != 0);
    }
    set_wsa(WSAENOPROTOOPT);
    return SOCKET_ERROR;
}

/* a successful call clears the error, as on Windows (Wine's test_so_debug and others check it) */
static WINAPI int tt_setsockopt(SOCKET h, int level, int opt, const char *val, int len)
{ int r = setsockopt_impl(h, level, opt, val, len); if (!r) set_wsa(0); return r; }
static WINAPI int tt_getsockopt(SOCKET h, int level, int opt, char *val, int *len)
{ int r = getsockopt_impl(h, level, opt, val, len); if (!r) set_wsa(0); return r; }
#define FIONBIO_W 0x8004667E
#define FIONREAD_W 0x4004667F
#define SIOCATMARK_W 0x40047307
static WINAPI int tt_ioctlsocket(SOCKET h, LONG cmd, ULONG *arg)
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

typedef struct { UINT fd_count; SOCKET fd_array[64]; } WS_FD_SET;
typedef struct { LONG tv_sec, tv_usec; } WS_TIMEVAL;

/* a small array of srefs: on the stack up to 8 */
struct sref_array {
    sref small[8]; std::unique_ptr<sref[]> big; sref *p;
    explicit sref_array(size_t n) : p(small) { if (n > 8) { big.reset(new sref[n]); p = big.get(); for (size_t i = 0; i < n; i++) p[i].mark = (uintptr_t)this; } }
};
/* poll() for select/WSAPoll. The sockets stay pinned (their fds open, the numbers unused) and, while it
 * sleeps, registered as waiters: a closesocket from another thread or from an APC ends the wait, and
 * gone[i] reports that socket (bug: the pin dropped right after the fd was copied, so poll slept on a
 * dead descriptor or reported a reused one's readiness for the closed socket). A UDP error that is
 * nothing on Windows (udp_poll_err) is no readiness, and the wait goes on for the rest of the timeout
 * when nothing else is ready. */
static int poll_sockets(pollfd *p, sref *refs, size_t n, int ms, bool *gone)
{
    auto sk = [&](size_t i) -> tt_sock * { return p[i].fd >= 0 ? refs[i].s : nullptr; };
    uint64_t end = ms > 0 ? mono_ms() + (uint64_t)ms : 0;
    /* a reset found before (by a send, a wait) is readiness until a receive reports it (bug: select said
       not readable while recv failed) */
    bool pend = false;
    for (size_t i = 0; i < n; i++) if (tt_sock *s = sk(i); s && (p[i].events & POLLIN) && is_udp(s) && udp_readable_pending(s)) { pend = true; break; }
    if (pend) ms = 0;
    /* alertable like wait_fd: APCs run while it waits and the wait goes on (Wine sock.c test_select:
       an APC queued before a select that times out runs, one before a select that is ready at once
       does not) */
    tt_thread *me = ms ? sock_thread() : nullptr;
    sigset_t open, m;
    sock_waiter wsmall[8]; std::unique_ptr<sock_waiter[]> wbig; sock_waiter *w = wsmall;
    if (me) {
        sockwake_prepare(); sigemptyset(&m); sigaddset(&m, SIG_SOCKWAKE); pthread_sigmask(SIG_BLOCK, &m, &open); sigdelset(&open, SIG_SOCKWAKE);
        if (n > 8) { wbig.reset(new sock_waiter[n]); w = wbig.get(); }
    }
    auto unregister = [&](size_t k) { for (size_t i = 0; i < k; i++) if (sk(i)) waiter_remove(sk(i), &w[i]); };
    for (;;) {
        int r;
        for (;;) {
            if (!me) { r = poll(p, n, ms); if (r < 0 && errno == EINTR) continue; break; }
            size_t k = 0;
            for (; k < n; k++) if (tt_sock *s = sk(k)) { w[k] = { nullptr, sockwake_tid, false, s, nullptr, me }; if (waiter_add(s, &w[k], p[k].fd) < 0) break; }
            if (k < n) { unregister(k); r = 0; break; }   /* closed meanwhile: gone below */
            timespec ts, *tp = nullptr;
            if (ms >= 0) { ts = { ms / 1000, (long)(ms % 1000) * 1000000 }; tp = &ts; }
            __atomic_store_n(&me->sock_wait, 1, __ATOMIC_SEQ_CST);
            if (__atomic_load_n(&me->apcs, __ATOMIC_SEQ_CST)) { timespec z = {}; r = ppoll(p, n, &z, &open); if (!r) { r = -1; errno = EINTR; } }   /* ready wins over APCs */
            else r = ppoll(p, n, tp, &open);
            int e = errno;
            __atomic_store_n(&me->sock_wait, 0, __ATOMIC_RELAXED);
            unregister(n);   /* before APCs run: they may close a socket or end the thread */
            bool aborted = false;
            for (size_t i = 0; i < n; i++) if (sk(i) && __atomic_load_n(&w[i].aborted, __ATOMIC_ACQUIRE)) aborted = true;
            if (aborted) { r = 0; break; }
            if (r >= 0 || e != EINTR) { errno = e; break; }
            if (__atomic_load_n(&me->apcs, __ATOMIC_ACQUIRE)) run_user_apcs();
            if (ms > 0) { uint64_t now = mono_ms(); if (now >= end) { r = 0; break; } ms = (int)(end - now); }
        }
        if (r < 0) return r;
        /* a socket closed while it was polled (its fd retired, still ours: no foreign readiness) */
        bool any_gone = false;
        for (size_t i = 0; i < n; i++)
            if (tt_sock *s = sk(i); s && __atomic_load_n(&s->o->u.file.fd, __ATOMIC_ACQUIRE) != p[i].fd) { gone[i] = true; any_gone = true; p[i].revents = 0; }
        if (any_gone) { int c = 0; for (size_t i = 0; i < n; i++) c += gone[i] || p[i].revents; return c; }
        if (pend)
            for (size_t i = 0; i < n; i++)
                if (tt_sock *s = sk(i); s && is_udp(s) && udp_readable_pending(s) && (p[i].events & POLLIN) && !(p[i].revents & POLLIN)) { if (!p[i].revents) r++; p[i].revents |= POLLIN; }
        if (r <= 0) return r;
        int dropped = 0;
        for (size_t i = 0; i < n; i++)
            if ((p[i].revents & POLLERR) && sk(i) && is_udp(sk(i))) {   /* with data too: no ICMP error is an except condition on Windows */
                p[i].revents &= ~POLLERR;
                if (udp_poll_err(sk(i), p[i].fd) && (p[i].events & POLLIN)) p[i].revents |= POLLIN;
                if (!p[i].revents) dropped++;
            }
        if (dropped < r) return r - dropped;
        if (ms > 0) { uint64_t now = mono_ms(); if (now >= end) return 0; ms = (int)(end - now); }
        else if (!ms) return 0;
    }
}
static WINAPI int tt_select(int nfds, WS_FD_SET *rs, WS_FD_SET *ws, WS_FD_SET *es, const WS_TIMEVAL *tv)
{
    if (not_started()) return SOCKET_ERROR;
    (void)nfds;
    for (WS_FD_SET *set : { rs, ws, es })   /* bug: bad set pointers crashed instead of WSAEFAULT */
        if (set && (!user_writable(set, sizeof set->fd_count) || !user_writable(set, sizeof set->fd_count + std::min<UINT>(set->fd_count, 64) * sizeof(SOCKET)))) return fault();
    if (tv && !user_readable(tv, sizeof *tv)) return fault();
    /* poll() avoids FD_SETSIZE limits; rebuild Windows' arrays afterwards */
    size_t cap = 0;
    for (WS_FD_SET *set : { rs, ws, es }) if (set) cap += std::min<UINT>(set->fd_count, 64);
    pollfd psmall[8]; std::vector<pollfd> pbig;
    SOCKET ssmall[8]; std::vector<SOCKET> sbig;
    int osmall[8]; std::vector<int> obig;
    bool gsmall[8] = {}; std::vector<char> gbig;
    pollfd *pfd = psmall; SOCKET *sock = ssmall; int *owner = osmall; bool *gone = gsmall;   /* owner: bitmask of which sets the socket came from */
    if (cap > 8) { pbig.resize(cap); sbig.resize(cap); obig.resize(cap); gbig.assign(cap, 0); pfd = pbig.data(); sock = sbig.data(); owner = obig.data(); gone = (bool *)gbig.data(); }
    sref_array refs(cap);
    size_t cnt = 0;
    bool bad = false;
    auto add = [&](WS_FD_SET *set, int bit, short ev) {
        if (!set) return;
        for (UINT i = 0; i < set->fd_count && i < 64; i++) {
            SOCKET s = set->fd_array[i];
            size_t k = 0;
            for (; k < cnt; k++) if (sock[k] == s) break;
            if (k == cnt) {
                if (!refs.p[k].get(s)) { bad = true; return; }
                pfd[k] = { refs.p[k].fd, 0, 0 }; sock[k] = s; owner[k] = 0; cnt++;
            }
            pfd[k].events |= ev; owner[k] |= bit;
        }
    };
    add(rs, 1, POLLIN); add(ws, 2, POLLOUT); add(es, 4, POLLPRI);
    if (bad) { set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
    if (!cnt) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }   /* no sockets at all, also with a timeout (bug: it slept) */
    int ms = tv ? (int)(tv->tv_sec * 1000 + (tv->tv_usec + 999) / 1000) : -1;
    if (poll_sockets(pfd, refs.p, cnt, ms, gone) < 0) return fail();
    /* a socket closed during the select: readable when it is in the read set, else the select fails
       with WSAENOTSOCK (Windows, Wine sock.c test_select "close the socket currently being selected") */
    for (size_t i = 0; i < cnt; i++)
        if (gone[i]) { if (owner[i] & 1) pfd[i].revents = POLLIN; else { set_wsa(WSAENOTSOCK); return SOCKET_ERROR; } }
    int total = 0;
    auto rebuild = [&](WS_FD_SET *set, int bit, short mask) {
        if (!set) return;
        UINT k = 0;
        for (size_t i = 0; i < cnt; i++)
            if ((owner[i] & bit) && (pfd[i].revents & mask)) { set->fd_array[k++] = sock[i]; total++; }
        set->fd_count = k;
    };
    /* errors/hangups make a socket readable (recv returns 0/error), as in Winsock;
     * a failed non-blocking connect is reported in the except set */
    rebuild(rs, 1, POLLIN | POLLHUP | POLLERR);
    rebuild(ws, 2, POLLOUT);
    rebuild(es, 4, POLLPRI | POLLERR);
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
    if (not_started()) return SOCKET_ERROR;
    if (!n) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }   /* bug: an empty array slept for the timeout and succeeded */
    if ((size_t)n > SIZE_MAX / sizeof *fds || !user_writable(fds, n * sizeof *fds, SIZE_MAX)) return fault();
    std::vector<pollfd> p(n);
    std::vector<char> gone(n);
    sref_array refs(n);
    for (ULONG i = 0; i < n; i++) {
        sref &r = refs.p[i];
        p[i].fd = fds[i].fd != INVALID_SOCKET && r.get(fds[i].fd) ? r.fd : -1;
        short ev = 0;
        if (fds[i].events & WP_RDNORM) ev |= POLLIN;
        if (fds[i].events & WP_RDBAND) ev |= POLLRDBAND;
        if (fds[i].events & WP_PRI) ev |= POLLPRI;
        if (fds[i].events & WP_WRNORM) ev |= POLLOUT;
        if (fds[i].events & WP_WRBAND) ev |= POLLWRBAND;
        p[i].events = ev;
    }
    int r = poll_sockets(p.data(), refs.p, n, timeout, (bool *)gone.data());
    if (r < 0) return fail();
    r = 0;
    for (ULONG i = 0; i < n; i++) {
        short re = 0, h = p[i].revents;
        if (fds[i].fd != INVALID_SOCKET && (p[i].fd < 0 || gone[i])) re |= WP_NVAL;   /* closed during the poll too (Wine sock.c test_poll) */
        if (h & POLLIN) re |= WP_RDNORM;
        if (h & POLLRDBAND) re |= WP_RDBAND;
        if (h & POLLPRI) re |= WP_PRI;
        if (h & POLLOUT) re |= WP_WRNORM;
        if (h & POLLWRBAND) re |= WP_WRBAND;
        if (h & POLLERR) re |= WP_ERR;
        if (h & POLLHUP) re |= WP_HUP;
        if (h & POLLNVAL) re |= WP_NVAL;
        fds[i].revents = re;
        if (re) r++;
    }
    return r;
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

static WINAPI int tt_WSASendTo(SOCKET h, WSABUF *bufs, DWORD n, DWORD *sent, DWORD flags, const void *to, int tolen, WSAOV *ov, void *cb)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    sockaddr_storage ss; socklen_t tl = to ? addr_in(to, tolen, &ss) : 0;
    if (ov) {
        if (!bufs_ok(bufs, n)) return SOCKET_ERROR;
        sock_op *op = new_op(r.o.get(), ov, cb);
        op->kind = OP_SEND; op->flags = (int)(flags & 1);
        set_bufs(op, bufs, n);
        if (tl) { op->to = ss; op->tolen = tl; }
        return submit(r.s, op, false, sent);
    }
    iov_list v; if (!v.set(bufs, n)) return SOCKET_ERROR;
    ssize_t k = do_sendmsg(r, v.p, (int)n, tl ? (sockaddr *)&ss : nullptr, tl, (int)flags);
    if (k < 0) return fail();
    if (sent) *sent = (DWORD)k;
    return 0;
}
static WINAPI int tt_WSASend(SOCKET h, WSABUF *bufs, DWORD n, DWORD *sent, DWORD flags, WSAOV *ov, void *cb)
{ return tt_WSASendTo(h, bufs, n, sent, flags, nullptr, 0, ov, cb); }
static WINAPI int tt_WSARecvFrom(SOCKET h, WSABUF *bufs, DWORD n, DWORD *recvd, DWORD *flags, void *from, int *fromlen, WSAOV *ov, void *cb)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    int hf = host_rflags(flags ? (int)*flags : 0) & ~MSG_WAITALL;
    if (!from_ok(r.s, from, fromlen)) return SOCKET_ERROR;
    if (r.s->type == SOCK_STREAM) from = nullptr, fromlen = nullptr;   /* ignored, left untouched */
    if (ov) {
        if (!bufs_ok(bufs, n)) return SOCKET_ERROR;
        sock_op *op = new_op(r.o.get(), ov, cb);
        op->kind = OP_RECV; op->flags = hf;
        set_bufs(op, bufs, n);
        op->from = from; op->fromlen = fromlen;
        if (flags) *flags = 0;
        return submit(r.s, op, true, recvd);
    }
    iov_list v; if (!v.set(bufs, n)) return SOCKET_ERROR;
    sockaddr_storage ss;
    msghdr m = {}; m.msg_iov = v.p; m.msg_iovlen = n;
    if (from) { m.msg_name = &ss; m.msg_namelen = sizeof ss; }
    ssize_t k = do_recvmsg(r, &m, hf);
    if (k < 0) return fail();
    if (from && fromlen && m.msg_namelen) addr_out(&ss, m.msg_namelen, from, fromlen);
    if (recvd) *recvd = (DWORD)k;
    if (flags) *flags = 0;
    if ((m.msg_flags & MSG_TRUNC) && r.s->type != SOCK_STREAM) { if (flags) *flags = 0x8000; /* MSG_PARTIAL */ set_wsa(WSAEMSGSIZE); return SOCKET_ERROR; }
    return 0;
}
static WINAPI int tt_WSARecv(SOCKET h, WSABUF *bufs, DWORD n, DWORD *recvd, DWORD *flags, WSAOV *ov, void *cb)
{ return tt_WSARecvFrom(h, bufs, n, recvd, flags, nullptr, nullptr, ov, cb); }

/* WSARecvMsg: the datagram, its source and the control messages the options asked for (IP_PKTINFO,
 * IP_RECVTOS/ECN, IP_RECVTTL, their IPv6 forms, UDP coalescing); MSG_CTRUNC/MSG_TRUNC/MSG_BCAST/
 * MSG_MCAST in dwFlags (bug: Control.len was always 0) */
static WINAPI int tt_WSARecvMsg(SOCKET h, WSAMSG_ *m, DWORD *recvd, WSAOV *ov, void *cb)
{
    if (!m) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    int hf = host_rflags((int)m->dwFlags) & ~MSG_WAITALL;
    if (ov) {
        if (!bufs_ok(m->lpBuffers, m->dwBufferCount)) return SOCKET_ERROR;   /* bug: unchecked, unlike WSARecvFrom */
        sock_op *op = new_op(r.o.get(), ov, cb);
        op->kind = OP_RECV; op->flags = hf;
        set_bufs(op, m->lpBuffers, m->dwBufferCount);
        op->from = m->name; op->fromlen = m->name ? &m->namelen : nullptr;
        op->msg = m;
        return submit(r.s, op, true, recvd);
    }
    iov_list v; if (!v.set(m->lpBuffers, m->dwBufferCount)) return SOCKET_ERROR;
    sockaddr_storage ss; alignas(16) char cbuf[512];
    msghdr hm = {}; hm.msg_iov = v.p; hm.msg_iovlen = m->dwBufferCount;
    if (m->name) { hm.msg_name = &ss; hm.msg_namelen = sizeof ss; }
    hm.msg_control = cbuf; hm.msg_controllen = sizeof cbuf;
    ssize_t k = do_recvmsg(r, &hm, hf);
    if (k < 0) return fail();
    if (m->name && hm.msg_namelen) addr_out(&ss, hm.msg_namelen, m->name, &m->namelen);
    bool trunc = (hm.msg_flags & MSG_TRUNC) && r.s->type != SOCK_STREAM;
    m->dwFlags = ctl_to_win(r.s, &hm, m) | (trunc ? WMSG_TRUNC : 0);
    if (recvd) *recvd = (DWORD)k;
    if (trunc || (m->dwFlags & WMSG_CTRUNC)) { set_wsa(WSAEMSGSIZE); return SOCKET_ERROR; }   /* Windows: also for control data that did not fit */
    return 0;
}
/* WSASendMsg: with control messages (IP_PKTINFO/IPV6_PKTINFO pick the source, IP_ECN/IP_TOS,
 * IPV6_TCLASS, UDP_SEND_MSG_SIZE segmentation) */
static WINAPI int tt_WSASendMsg(SOCKET h, WSAMSG_ *m, DWORD flags, DWORD *sent, WSAOV *ov, void *cb)
{
    if (!m) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    std::vector<char> ctl;
    if (m->Control.buf && m->Control.len && !ctl_from_win(m, ctl)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    sockaddr_storage ss; socklen_t tl = m->name ? addr_in(m->name, m->namelen, &ss) : 0;
    if (ov) {
        if (!bufs_ok(m->lpBuffers, m->dwBufferCount)) return SOCKET_ERROR;   /* bug: unchecked, unlike WSASendTo */
        sock_op *op = new_op(r.o.get(), ov, cb);
        op->kind = OP_SEND; op->flags = (int)(flags & 1);
        set_bufs(op, m->lpBuffers, m->dwBufferCount);
        if (tl) { op->to = ss; op->tolen = tl; }
        op->ctl = std::move(ctl);
        return submit(r.s, op, false, sent);
    }
    iov_list v; if (!v.set(m->lpBuffers, m->dwBufferCount)) return SOCKET_ERROR;
    ssize_t k = do_sendmsg(r, v.p, (int)m->dwBufferCount, tl ? (sockaddr *)&ss : nullptr, tl, (int)flags, &ctl);
    if (k < 0) return fail();
    if (sent) *sent = (DWORD)k;
    return 0;
}
static WINAPI BOOL tt_WSAGetOverlappedResult(SOCKET h, WSAOV *ov, DWORD *bytes, BOOL wait, DWORD *flags)
{
    /* bug: any handle value was accepted. Only the handle's kind is checked: adopting a file handle as a
       socket here would make Titania's pipes (Unix sockets) non-blocking */
    if (!tt::handle((HANDLE)h, TT_OBJ_FILE)) { set_wsa(WSAENOTSOCK); return FALSE; }
    if (!ov || !bytes || !user_readable(ov, sizeof *ov) || !user_writable(bytes, sizeof *bytes)) { set_wsa(WSAEFAULT); return FALSE; }   /* only read here: the reactor may be storing the result */
    while (__atomic_load_n(&ov->Internal, __ATOMIC_ACQUIRE) == S_PENDING) {
        if (!wait) { set_wsa(WSA_IO_INCOMPLETE); return FALSE; }
        syscall(SYS_futex, (uint32_t *)&ov->Internal, FUTEX_WAIT_PRIVATE, S_PENDING, NULL, NULL, 0);
    }
    *bytes = (DWORD)ov->InternalHigh;
    if (flags) *flags = 0;
    DWORD st = (DWORD)ov->Internal;
    if (!st) return TRUE;
    set_wsa(status_wsa(st));
    if ((LONG)st >= 0) return TRUE;   /* other success codes succeed, with their error set (Windows 10 1809+) */
    if (st == S_BUFFER_OVERFLOW && flags) *flags = 0x8000;
    return FALSE;
}

/* ------------------------------------------------------------------ extension functions */

static bool unbound(int fd)
{
    sockaddr_storage ss; socklen_t l = sizeof ss;
    if (getsockname(fd, (sockaddr *)&ss, &l)) return true;
    if (ss.ss_family == AF_INET) return !((sockaddr_in *)&ss)->sin_port;
    if (ss.ss_family == AF_INET6) return !((sockaddr_in6 *)&ss)->sin6_port;
    return false;
}
static WINAPI BOOL tt_AcceptEx(SOCKET ls, SOCKET as, void *buf, DWORD rlen, DWORD llen, DWORD rmlen, DWORD *bytes, WSAOV *ov)
{
    sref l, a;
    if (!l.get(ls) || !a.get(as)) return FALSE;
    if (!ov || !buf) { set_wsa(WSAEFAULT); return FALSE; }
    if (l.s->state != ST_LISTENING || a.s->state != ST_FRESH || llen < 16 + 4 || rmlen < 16 + 4) { set_wsa(WSAEINVAL); return FALSE; }
    sock_op *op = new_op(l.o.get(), ov, nullptr);
    op->kind = OP_ACCEPT;
    op->acc = a.o.release(); op->abuf = (char *)buf; op->rlen = rlen; op->llen = llen; op->rmlen = rmlen;
    return submit(l.s, op, true, bytes) == 0;
}
static WINAPI void tt_GetAcceptExSockaddrs(void *buf, DWORD rlen, DWORD llen, DWORD rmlen, void **local, int *local_len, void **remote, int *remote_len)
{
    char *p = (char *)buf + rlen;
    int n = 0;
    memcpy(&n, p, 4); if (local) *local = p + 4; if (local_len) *local_len = n;
    p += llen;
    memcpy(&n, p, 4); if (remote) *remote = p + 4; if (remote_len) *remote_len = n;
    (void)rmlen;
}
static WINAPI BOOL tt_ConnectEx(SOCKET h, const void *name, int namelen, void *sendbuf, DWORD sendlen, DWORD *sent, WSAOV *ov)
{
    sref r; if (!r.get(h)) return FALSE;
    if (!name || namelen < 2 || !user_readable(name, (size_t)namelen)) { set_wsa(WSAEFAULT); return FALSE; }
    if (r.s->state == ST_LISTENING) { set_wsa(WSAEINVAL); return FALSE; }
    if (unbound(r.fd)) { set_wsa(WSAEINVAL); return FALSE; }   /* ConnectEx needs a bound socket */
    if (!ov) { set_wsa(ERROR_INVALID_PARAMETER); return FALSE; }   /* bug: WSAEFAULT */
    if (r.s->state == ST_CONNECTED) { set_wsa(WSAEISCONN); return FALSE; }
    sockaddr_storage ss; socklen_t n = addr_in(name, namelen, &ss);
    int rc;
    do rc = connect(r.fd, (sockaddr *)&ss, n); while (rc < 0 && errno == EINTR);
    if (rc && errno != EINPROGRESS) { fail(); return FALSE; }
    set_state(r.s, ST_CONNECTING);
    sock_op *op = new_op(r.o.get(), ov, nullptr);
    op->kind = OP_CONNECT;
    if (sendbuf && sendlen) { op->iov.push_back({ sendbuf, sendlen }); op->total = sendlen; }
    return submit(r.s, op, false, sent) == 0;
}
/* queue an operation that completes later even when it could finish now (TransmitFile, TransmitPackets
 * report ERROR_IO_PENDING on Windows) */
static int submit_pending(tt_sock *s, sock_op *op)
{
    WSAOV *ov = op->ov;
    ov->InternalHigh = 0;
    __atomic_store_n(&ov->Internal, (ULONG_PTR)S_PENDING, __ATOMIC_RELEASE);
    pthread_mutex_lock(&s->m);
    if (s->closed) { pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
    s->wq.push_back(op);
    update_interest(s);
    pthread_mutex_unlock(&s->m);
    set_wsa(WSA_IO_PENDING);
    return SOCKET_ERROR;
}
/* without an OVERLAPPED: run the transmission on this thread, waiting for room */
static BOOL xmit_sync(sref &r, sock_op *op)
{
    for (;;) {
        DWORD st = 0;
        pthread_mutex_lock(&r.s->m);
        int a = attempt_xmit(r.s, op, &st);
        pthread_mutex_unlock(&r.s->m);
        if (a) {
            delete op;
            if (st) { set_wsa(status_wsa(st)); return FALSE; }
            set_wsa(0);
            return TRUE;
        }
        if (!wait_fd(r.s, r.fd, POLLOUT, r.s->snd_ms)) { delete op; fail(); return FALSE; }
    }
}
static bool xmit_connected(sref &r)
{
    sockaddr_storage ss; socklen_t l = sizeof ss;
    if (r.s->state == ST_CONNECTED || !getpeername(r.fd, (sockaddr *)&ss, &l)) return true;
    set_wsa(WSAENOTCONN);
    return false;
}
/* a file handle's own fd for the operation, from offset `off` (-1: the file pointer); len 0: to the end */
static bool xmit_file_seg(HANDLE file, int64_t off, uint64_t len, xmit_seg *x)
{
    tt::Ref f = tt::handle(file, TT_OBJ_FILE);
    if (!f || f->u.file.fd < 0) { set_wsa(WSAEINVAL); return false; }
    int fd = f->u.file.fd;
    if (off < 0) off = lseek(fd, 0, SEEK_CUR);
    struct stat st;
    if (off < 0 || fstat(fd, &st)) { set_wsa(WSAEINVAL); return false; }
    uint64_t avail = (uint64_t)st.st_size > (uint64_t)off ? (uint64_t)st.st_size - (uint64_t)off : 0;
    x->fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (x->fd < 0) { set_wsa(WSAENOBUFS); return false; }
    x->off = (off_t)off; x->len = len && len < avail ? len : avail;
    return true;
}
typedef struct { void *Head; DWORD HeadLength; void *Tail; DWORD TailLength; } WS_TRANSMIT_FILE_BUFFERS;
/* TransmitFile: head buffer, the file (from the OVERLAPPED's offset, else the file pointer, which
 * then moves past what was sent), tail buffer; TF_DISCONNECT/TF_REUSE_SOCKET end the connection
 * (bug: it was not implemented) */
static WINAPI BOOL tt_TransmitFile(SOCKET h, HANDLE file, DWORD n, DWORD per_send, WSAOV *ov, void *buffers, DWORD flags)
{
    (void)per_send;
    sref r; if (!r.get(h)) return FALSE;
    if ((flags & TF_REUSE_SOCKET) && !(flags & TF_DISCONNECT)) { set_wsa(WSAEINVAL); return FALSE; }
    if (!xmit_connected(r)) return FALSE;
    const WS_TRANSMIT_FILE_BUFFERS *b = (const WS_TRANSMIT_FILE_BUFFERS *)buffers;
    sock_op *op = ov ? new_op(r.o.get(), ov, nullptr) : new sock_op();
    op->kind = OP_XMIT; op->xflags = flags;
    if (b && b->Head && b->HeadLength) { xmit_seg x; x.buf = (const char *)b->Head; x.len = b->HeadLength; op->segs.push_back(x); }
    bool move_ptr = false; int file_fd = -1;
    if (file) {
        xmit_seg x;
        int64_t off = ov ? (int64_t)(((uint64_t)ov->OffsetHigh << 32) | ov->Offset) : -1;
        if (!xmit_file_seg(file, off, n, &x)) { if (ov) discard(op); else delete op; return FALSE; }
        if (!ov) { move_ptr = true; tt::Ref f = tt::handle(file, TT_OBJ_FILE); file_fd = f ? f->u.file.fd : -1; }
        op->segs.push_back(x);
    }
    if (b && b->Tail && b->TailLength) { xmit_seg x; x.buf = (const char *)b->Tail; x.len = b->TailLength; op->segs.push_back(x); }
    if (ov) return submit_pending(r.s, op) == 0;
    off_t start = 0; uint64_t flen = 0;
    for (xmit_seg &x : op->segs) if (x.fd >= 0) { start = x.off; flen = x.len; }
    BOOL ok = xmit_sync(r, op);
    if (ok && move_ptr && file_fd >= 0) lseek(file_fd, start + (off_t)flen, SEEK_SET);
    return ok;
}
/* TransmitPackets: memory and file elements in order (a datagram socket sends each as one datagram) */
typedef struct { ULONG dwElFlags; ULONG cLength; union { struct { alignas(8) int64_t nFileOffset; HANDLE hFile; }; void *pBuffer; }; } WS_TP_ELEMENT;
static_assert(sizeof(WS_TP_ELEMENT) == 24, "TRANSMIT_PACKETS_ELEMENT layout");
#define TP_ELEMENT_MEMORY 1
#define TP_ELEMENT_FILE 2
#define TP_ELEMENT_EOP 4
static WINAPI BOOL tt_TransmitPackets(SOCKET h, WS_TP_ELEMENT *els, DWORD count, DWORD per_send, WSAOV *ov, DWORD flags)
{
    (void)per_send;
    sref r; if (!r.get(h)) return FALSE;
    if ((flags & TF_REUSE_SOCKET) && !(flags & TF_DISCONNECT)) { set_wsa(WSAEINVAL); return FALSE; }
    if (count && !els) { set_wsa(WSAEFAULT); return FALSE; }
    if (!xmit_connected(r)) return FALSE;
    sock_op *op = ov ? new_op(r.o.get(), ov, nullptr) : new sock_op();
    op->kind = OP_XMIT; op->xflags = flags;
    for (DWORD i = 0; i < count; i++) {
        const WS_TP_ELEMENT &e = els[i];
        bool mem = e.dwElFlags & TP_ELEMENT_MEMORY, file = e.dwElFlags & TP_ELEMENT_FILE;
        if (mem == file) { if (ov) discard(op); else delete op; set_wsa(WSAEINVAL); return FALSE; }
        xmit_seg x;
        if (mem) { x.buf = (const char *)e.pBuffer; x.len = e.cLength; if (e.cLength && !e.pBuffer) { if (ov) discard(op); else delete op; set_wsa(WSAEFAULT); return FALSE; } }
        else if (!xmit_file_seg(e.hFile, e.nFileOffset, e.cLength, &x)) { if (ov) discard(op); else delete op; return FALSE; }
        x.eop = e.dwElFlags & TP_ELEMENT_EOP;
        op->segs.push_back(x);
    }
    if (ov) return submit_pending(r.s, op) == 0;
    return xmit_sync(r, op);
}
/* DisconnectEx: the graceful close of the sending side; TF_REUSE_SOCKET makes the socket ready for
 * AcceptEx/ConnectEx again. With an OVERLAPPED it reports ERROR_IO_PENDING, as on Windows. */
static WINAPI BOOL tt_DisconnectEx(SOCKET h, WSAOV *ov, DWORD flags, DWORD reserved)
{
    sref r; if (!r.get(h)) return FALSE;
    if (reserved || (flags & ~(DWORD)TF_REUSE_SOCKET)) { set_wsa(WSAEINVAL); return FALSE; }
    sockaddr_storage ss; socklen_t l = sizeof ss;
    if (r.s->state != ST_CONNECTED && getpeername(r.fd, (sockaddr *)&ss, &l)) { set_wsa(WSAENOTCONN); return FALSE; }   /* bug: succeeded */
    if (shutdown(r.fd, SHUT_WR) && errno != ENOTCONN) { fail(); return FALSE; }
    r.s->wr_shut = true;
    if (flags & TF_REUSE_SOCKET) {
        tt::ScopedLock lk(r.s->m);
        if (!reuse_locked(r.s)) { fail(); return FALSE; }
    }
    if (ov) {
        ov->InternalHigh = 0;
        __atomic_store_n(&ov->Internal, (ULONG_PTR)S_PENDING, __ATOMIC_RELEASE);
        tt_overlapped_complete(r.o.get(), ov, 0, 0, false);
        set_wsa(WSA_IO_PENDING);
        return FALSE;
    }
    set_wsa(0);
    return TRUE;
}
/* recv that reports a datagram cut short as MSG_PARTIAL with the bytes received, not WSAEMSGSIZE */
static WINAPI int tt_WSARecvEx(SOCKET h, char *b, int len, int *flags)
{
    if (!flags) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (r.s->type == SOCK_STREAM) { int n = tt_recv(h, b, len, *flags); if (n >= 0) *flags = 0; return n; }
    iovec v = { b, (size_t)(len > 0 ? len : 0) };
    msghdr m = {}; m.msg_iov = &v; m.msg_iovlen = 1;
    ssize_t k = do_recvmsg(r, &m, host_rflags(*flags) & ~MSG_WAITALL);
    if (k < 0) return fail();
    *flags = (m.msg_flags & MSG_TRUNC) ? 0x8000 /* MSG_PARTIAL */ : 0;
    return (int)k;
}

static const struct { WS_GUID g; void *fn; } ext_fns[] = {
    { { 0xb5367df1, 0xcbac, 0x11cf, { 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48, 0xa1, 0x92 } }, (void *)tt_AcceptEx },
    { { 0xb5367df2, 0xcbac, 0x11cf, { 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48, 0xa1, 0x92 } }, (void *)tt_GetAcceptExSockaddrs },
    { { 0xb5367df0, 0xcbac, 0x11cf, { 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48, 0xa1, 0x92 } }, (void *)tt_TransmitFile },
    { { 0x25a207b9, 0xddf3, 0x4660, { 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e } }, (void *)tt_ConnectEx },
    { { 0x7fda2e11, 0x8630, 0x436f, { 0xa0, 0x31, 0xf5, 0x36, 0xa6, 0xee, 0xc1, 0x57 } }, (void *)tt_DisconnectEx },
    { { 0xf689d7c8, 0x6f1f, 0x436b, { 0x8a, 0x53, 0xe5, 0x4f, 0xe3, 0x51, 0xc3, 0x22 } }, (void *)tt_WSARecvMsg },
    { { 0xa441e712, 0x754f, 0x43ca, { 0x84, 0xa7, 0x0d, 0xee, 0x44, 0xcf, 0x60, 0x6d } }, (void *)tt_WSASendMsg },
    { { 0xd9689da0, 0x1f90, 0x11d3, { 0x99, 0x71, 0x00, 0xc0, 0x4f, 0x68, 0xc8, 0x76 } }, (void *)tt_TransmitPackets },
    { { 0x18c76f85, 0xdc66, 0x4964, { 0x97, 0x2e, 0x23, 0xc2, 0x72, 0x38, 0x31, 0x2b } }, (void *)tt_WSAPoll },
};

void tt_iphlp_on_addr_change(void (*fn)(void *), void *ctx);   /* iphlpapi.cpp: once, at the next change */
/* IP Helper saw an address change: the socket's SIO_ADDRESS_LIST_CHANGE requests complete */
static void addr_changed(void *p)
{
    tt_object *o = (tt_object *)p;
    std::vector<sock_op *> c;
    if (tt_sock *s = o->u.file.sock) {
        pthread_mutex_lock(&s->m);
        c.assign(s->notes.begin(), s->notes.end()); s->notes.clear(); s->note_armed = false;
        pthread_mutex_unlock(&s->m);
    }
    for (sock_op *op : c) finish(op, 0, false);
    tt_object_release(o);
}
static WINAPI int tt_WSAIoctl(SOCKET h, DWORD code, void *in, DWORD inl, void *out, DWORD outl, DWORD *ret, WSAOV *ov, void *cb)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    /* the kernel probes what the code says it reads (IOC_IN) and writes (IOC_OUT); a synchronous call
       needs the byte count (bug: these crashed or succeeded) */
    if (!ret || !user_writable(ret, sizeof *ret) || (ov && !user_writable(ov, sizeof *ov))) return fault();   /* the count is needed with an OVERLAPPED, too */
    if ((code & 0x80000000) && in && !user_readable(in, inl)) return fault();
    if ((code & 0x40000000) && out && !user_writable(out, outl)) return fault();
    *ret = 0;
    /* finished at once: the error cleared as on Windows; with an OVERLAPPED the completion still goes out,
       to the completion routine as an APC when there is one (bug: it was never called) */
    auto done = [&](DWORD n) {
        *ret = n; set_wsa(0);
        if (ov && cb) {
            ov->InternalHigh = n; __atomic_store_n(&ov->Internal, (ULONG_PTR)0, __ATOMIC_RELEASE);
            apc_args *a = (apc_args *)malloc(sizeof *a);
            if (a) { *a = { (ws_cb)cb, 0, n, ov }; tt_queue_apc(tt_current(), apc_tramp, (ULONG_PTR)a); }
        } else if (ov) tt_overlapped_complete(r.o.get(), ov, 0, n, true);
        return 0;
    };
    switch (code) {
    case FIONBIO_W: case FIONREAD_W: case SIOCATMARK_W: {
        if (code == FIONBIO_W && (!in || inl < 4)) return fault();
        ULONG v = in && inl >= 4 ? *(ULONG *)in : 0;
        if (tt_ioctlsocket(h, (LONG)code, &v)) return SOCKET_ERROR;
        if (code != FIONBIO_W) { if (!out || outl < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; } *(ULONG *)out = v; return done(4); }
        return done(0);
    }
    case 0xC8000006: {   /* SIO_GET_EXTENSION_FUNCTION_POINTER */
        if (!in || inl < sizeof(WS_GUID) || !out || outl < sizeof(void *)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        for (auto &e : ext_fns) if (!memcmp(&e.g, in, sizeof(WS_GUID))) { *(void **)out = e.fn; return done(sizeof(void *)); }
        set_wsa(WSAEINVAL); return SOCKET_ERROR;
    }
    case 0x48000022: case 0x4800001B: case 0x4800001C: case 0x4800001D:   /* SIO_BASE_HANDLE, SIO_BSP_HANDLE(_SELECT/_POLL) */
        if (!out || outl < sizeof(SOCKET)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        *(SOCKET *)out = h; return done(sizeof(SOCKET));
    case 0x98000004: {   /* SIO_KEEPALIVE_VALS: { onoff, keepalivetime ms, keepaliveinterval ms } */
        if (!in || inl < 12) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        const ULONG *k = (const ULONG *)in;
        int on = k[0] != 0, idle = (int)(k[1] / 1000), intvl = (int)(k[2] / 1000);
        setsockopt(r.fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on);
        if (on) { if (idle < 1) idle = 1; if (intvl < 1) intvl = 1; setsockopt(r.fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle); setsockopt(r.fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof intvl); }
        return done(0);
    }
    case 0x9800000C:   /* SIO_UDP_CONNRESET: whether ICMP port unreachable fails the next receive */
        if (!in || inl < sizeof(BOOL)) return fault();
        if (r.s->type == SOCK_DGRAM) { bool on = *(const BOOL *)in != 0; __atomic_store_n(&r.s->udp_connreset, on, __ATOMIC_RELAXED); if (r.s->family == AF_INET || r.s->family == AF_INET6) udp_recverr(r.fd, r.s->family, on); }
        return done(0);
    case 0x9800000F: case 0x98000010: case 0x98000011: case 0x98000018:   /* UDP_NETRESET, LOOPBACK_FAST_PATH, TCP_INITIAL_RTO, SET_PRIORITY_HINT */
        return done(0);
    case 0x48000005: {   /* SIO_GET_BROADCAST_ADDRESS: the limited broadcast address */
        if (r.s->type != SOCK_DGRAM || r.s->family != AF_INET) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        sockaddr_storage b = {}; sockaddr_in *a = (sockaddr_in *)&b; a->sin_family = AF_INET; a->sin_addr.s_addr = INADDR_BROADCAST;
        if (!out || outl < 16) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        int ol = 16; addr_out(&b, sizeof(sockaddr_in), out, &ol);
        return done(16);
    }
    case 0x4004747F: {   /* SIO_GET_INTERFACE_LIST: INTERFACE_INFO { flags, address, broadcast, netmask } per IPv4 address */
        ifaddrs *ifs = nullptr;
        if (getifaddrs(&ifs)) return fail();
        std::vector<char> rows;
        for (ifaddrs *i = ifs; i; i = i->ifa_next) {
            if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue;
            char row[76] = {};
            ULONG f = ((i->ifa_flags & IFF_UP) ? 1 : 0) | ((i->ifa_flags & IFF_BROADCAST) ? 2 : 0) | ((i->ifa_flags & IFF_LOOPBACK) ? 4 : 0) |
                      ((i->ifa_flags & IFF_POINTOPOINT) ? 8 : 0) | ((i->ifa_flags & IFF_MULTICAST) ? 16 : 0);
            memcpy(row, &f, 4);
            memcpy(row + 4, i->ifa_addr, sizeof(sockaddr_in));
            if (i->ifa_netmask) memcpy(row + 52, i->ifa_netmask, sizeof(sockaddr_in));
            ((sockaddr_in *)(row + 52))->sin_family = AF_INET;
            sockaddr_in bc = {}; bc.sin_family = AF_INET;   /* Windows reports the limited broadcast address */
            bc.sin_addr.s_addr = (i->ifa_flags & IFF_BROADCAST) ? INADDR_BROADCAST : 0;
            memcpy(row + 28, &bc, sizeof bc);
            rows.insert(rows.end(), row, row + sizeof row);
        }
        freeifaddrs(ifs);
        if (!out || outl < rows.size()) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        if (!rows.empty()) memcpy(out, rows.data(), rows.size());
        return done((DWORD)rows.size());
    }
    case 0xC8000019: {   /* SIO_ADDRESS_LIST_SORT: reachable destinations first, otherwise in the given order */
        if (!in || inl < sizeof(INT) || !out) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        INT n = *(const INT *)in;
        size_t need = sizeof(void *) + (size_t)n * sizeof(WS_SOCKET_ADDRESS);
        if (n < 0 || inl < need || outl < need) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        const WS_SOCKET_ADDRESS *src = (const WS_SOCKET_ADDRESS *)((const char *)in + sizeof(void *));
        std::vector<std::pair<int, WS_SOCKET_ADDRESS>> v;
        for (INT i = 0; i < n; i++) {
            sockaddr_storage d; socklen_t dl = addr_in(src[i].lpSockaddr, src[i].iSockaddrLength, &d);
            if (d.ss_family == AF_INET && !((sockaddr_in *)&d)->sin_port) ((sockaddr_in *)&d)->sin_port = htons(9);
            if (d.ss_family == AF_INET6 && !((sockaddr_in6 *)&d)->sin6_port) ((sockaddr_in6 *)&d)->sin6_port = htons(9);
            int u = socket(d.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            bool ok = u >= 0 && !connect(u, (sockaddr *)&d, dl);
            if (u >= 0) close(u);
            v.push_back({ ok ? 0 : 1, src[i] });
        }
        std::stable_sort(v.begin(), v.end(), [](const std::pair<int, WS_SOCKET_ADDRESS> &a, const std::pair<int, WS_SOCKET_ADDRESS> &b) { return a.first < b.first; });
        *(INT *)out = n;
        WS_SOCKET_ADDRESS *dst = (WS_SOCKET_ADDRESS *)((char *)out + sizeof(void *));
        for (INT i = 0; i < n; i++) dst[i] = v[(size_t)i].second;
        return done((DWORD)need);
    }
    case 0xD8000027: {   /* SIO_TCP_INFO: TCP_INFO_v0 from the kernel's tcp_info */
        if (!in || inl < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        if (*(const DWORD *)in != 0) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        if (r.s->type != SOCK_STREAM) { set_wsa(WSAEOPNOTSUPP); return SOCKET_ERROR; }
        struct WS_TCP_INFO_v0 {
            int State; ULONG Mss; alignas(8) uint64_t ConnectionTimeMs; BYTE TimestampsEnabled; ULONG RttUs, MinRttUs, BytesInFlight, Cwnd, SndWnd, RcvWnd, RcvBuf;
            alignas(8) uint64_t BytesOut, BytesIn; ULONG BytesReordered, BytesRetrans, FastRetrans, DupAcksIn, TimeoutEpisodes; BYTE SynRetrans;
        };
        static_assert(sizeof(WS_TCP_INFO_v0) == 88, "TCP_INFO_v0 layout");
        if (!out || outl < sizeof(WS_TCP_INFO_v0)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        /* The kernel's struct tcp_info (<linux/tcp.h>, append-only UAPI) up to tcpi_snd_wnd. glibc's
           copy in <netinet/tcp.h> lags behind (2.39 lacks tcpi_min_rtt and newer) and the two
           headers cannot be included together. Older kernels fill a shorter prefix; the rest stays
           zero. */
        struct kernel_tcp_info {
            uint8_t tcpi_state, tcpi_ca_state, tcpi_retransmits, tcpi_probes, tcpi_backoff, tcpi_options, tcpi_wscale, tcpi_flags;
            uint32_t tcpi_rto, tcpi_ato, tcpi_snd_mss, tcpi_rcv_mss;
            uint32_t tcpi_unacked, tcpi_sacked, tcpi_lost, tcpi_retrans, tcpi_fackets;
            uint32_t tcpi_last_data_sent, tcpi_last_ack_sent, tcpi_last_data_recv, tcpi_last_ack_recv;
            uint32_t tcpi_pmtu, tcpi_rcv_ssthresh, tcpi_rtt, tcpi_rttvar, tcpi_snd_ssthresh, tcpi_snd_cwnd, tcpi_advmss, tcpi_reordering;
            uint32_t tcpi_rcv_rtt, tcpi_rcv_space, tcpi_total_retrans;
            uint64_t tcpi_pacing_rate, tcpi_max_pacing_rate, tcpi_bytes_acked, tcpi_bytes_received;
            uint32_t tcpi_segs_out, tcpi_segs_in, tcpi_notsent_bytes, tcpi_min_rtt, tcpi_data_segs_in, tcpi_data_segs_out;
            uint64_t tcpi_delivery_rate, tcpi_busy_time, tcpi_rwnd_limited, tcpi_sndbuf_limited;
            uint32_t tcpi_delivered, tcpi_delivered_ce;
            uint64_t tcpi_bytes_sent, tcpi_bytes_retrans;
            uint32_t tcpi_dsack_dups, tcpi_reord_seen, tcpi_rcv_ooopack, tcpi_snd_wnd;
        };
        static_assert(offsetof(kernel_tcp_info, tcpi_min_rtt) == 148 && offsetof(kernel_tcp_info, tcpi_reord_seen) == 220
                      && offsetof(kernel_tcp_info, tcpi_snd_wnd) == 228, "linux/tcp.h struct tcp_info layout");
        kernel_tcp_info ti = {}; socklen_t tl = sizeof ti;
        if (getsockopt(r.fd, IPPROTO_TCP, TCP_INFO, &ti, &tl)) return fail();
        static const int states[] = { 0, 4, 2, 3, 5, 6, 10, 0, 7, 9, 1, 8 };   /* Linux TCP_* -> TCPSTATE */
        WS_TCP_INFO_v0 w = {};
        w.State = ti.tcpi_state < 12 ? states[ti.tcpi_state] : 0;
        w.Mss = ti.tcpi_snd_mss;
        w.ConnectionTimeMs = r.s->connected_at ? (uint64_t)(time(nullptr) - r.s->connected_at) * 1000 : 0;
        w.TimestampsEnabled = (ti.tcpi_options & TCPI_OPT_TIMESTAMPS) != 0;
        w.RttUs = ti.tcpi_rtt; w.MinRttUs = ti.tcpi_min_rtt ? ti.tcpi_min_rtt : ti.tcpi_rtt;
        w.BytesInFlight = ti.tcpi_unacked * ti.tcpi_snd_mss;
        w.Cwnd = ti.tcpi_snd_cwnd * ti.tcpi_snd_mss;
        w.SndWnd = ti.tcpi_snd_wnd; w.RcvWnd = ti.tcpi_rcv_space;
        int rb = 0; socklen_t rbl = sizeof rb; getsockopt(r.fd, SOL_SOCKET, SO_RCVBUF, &rb, &rbl); w.RcvBuf = (ULONG)rb / 2;
        w.BytesOut = ti.tcpi_bytes_acked; w.BytesIn = ti.tcpi_bytes_received;
        w.BytesReordered = ti.tcpi_reord_seen; w.BytesRetrans = ti.tcpi_total_retrans * ti.tcpi_snd_mss;
        w.FastRetrans = ti.tcpi_total_retrans; w.DupAcksIn = 0; w.TimeoutEpisodes = ti.tcpi_backoff;
        w.SynRetrans = ti.tcpi_state == 2 ? ti.tcpi_retransmits : 0;
        memcpy(out, &w, sizeof w);
        return done(sizeof w);
    }
    case 0x88000009: case 0x8800000A: {   /* SIO_MULTIPOINT_LOOPBACK, SIO_MULTICAST_SCOPE */
        if (!in || inl < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        int v = *(const int *)in;
        bool v6 = r.s->family == AF_INET6;
        int opt = code == 0x88000009 ? (v6 ? IPV6_MULTICAST_LOOP : IP_MULTICAST_LOOP) : (v6 ? IPV6_MULTICAST_HOPS : IP_MULTICAST_TTL);
        if (setsockopt(r.fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP, opt, &v, sizeof v)) return fail();
        return done(0);
    }
    case 0x2000747A:   /* SIO_IDEAL_SEND_BACKLOG_CHANGE: the backlog value never changes here */
        if (ov) { ov->InternalHigh = 0; __atomic_store_n(&ov->Internal, (ULONG_PTR)S_PENDING, __ATOMIC_RELEASE); set_wsa(WSA_IO_PENDING); return SOCKET_ERROR; }
        set_wsa(WSAEWOULDBLOCK); return SOCKET_ERROR;
    case 0x4004747B:   /* SIO_IDEAL_SEND_BACKLOG_QUERY */
        if (!out || outl < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        *(ULONG *)out = 65536; return done(4);
    case 0x28000017: {   /* SIO_ADDRESS_LIST_CHANGE: completes at the next address change (bug: never) */
        if (ov) {
            sock_op *op = new_op(r.o.get(), ov, cb);
            ov->InternalHigh = 0;
            __atomic_store_n(&ov->Internal, (ULONG_PTR)S_PENDING, __ATOMIC_RELEASE);
            pthread_mutex_lock(&r.s->m);
            if (r.s->closed) { pthread_mutex_unlock(&r.s->m); discard(op); set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
            r.s->notes.push_back(op);
            bool arm = !r.s->note_armed; r.s->note_armed = true;
            pthread_mutex_unlock(&r.s->m);
            if (arm) { __atomic_add_fetch(&r.o->refs, 1, __ATOMIC_ACQ_REL); tt_iphlp_on_addr_change(addr_changed, r.o.get()); }
            set_wsa(WSA_IO_PENDING); return SOCKET_ERROR;
        }
        if (r.s->nonblock) { set_wsa(WSAEWOULDBLOCK); return SOCKET_ERROR; }
        ((DWORD (WINAPI *)(HANDLE *, void *))tt_builtin_lookup("iphlpapi", "NotifyAddrChange"))(nullptr, nullptr);   /* blocks until a change */
        return done(0);
    }
    case 0x48000016: {   /* SIO_ADDRESS_LIST_QUERY: SOCKET_ADDRESS_LIST of this family's local addresses */
        ifaddrs *ifs = nullptr;
        if (getifaddrs(&ifs)) return fail();
        std::vector<sockaddr_storage> addrs;
        for (ifaddrs *i = ifs; i; i = i->ifa_next)
            if (i->ifa_addr && i->ifa_addr->sa_family == r.s->family && (i->ifa_flags & IFF_UP) && !(i->ifa_flags & IFF_LOOPBACK)) {
                sockaddr_storage ss = {}; memcpy(&ss, i->ifa_addr, r.s->family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in)); addrs.push_back(ss);
            }
        freeifaddrs(ifs);
        int alen = r.s->family == AF_INET6 ? 28 : 16;
        DWORD need = (DWORD)(8 + addrs.size() * (sizeof(WS_SOCKET_ADDRESS) + alen));
        *ret = need;
        if (!out || outl < need) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        *(INT *)out = (INT)addrs.size();
        WS_SOCKET_ADDRESS *sa = (WS_SOCKET_ADDRESS *)((char *)out + 8);
        char *data = (char *)(sa + addrs.size());
        for (size_t i = 0; i < addrs.size(); i++) {
            int l = alen; addr_out(&addrs[i], (socklen_t)alen, data, &l);
            sa[i].lpSockaddr = data; sa[i].iSockaddrLength = alen; data += alen;
        }
        return done(need);
    }
    case 0xC8000014: {   /* SIO_ROUTING_INTERFACE_QUERY: the local address a datagram to *in would use */
        sockaddr_storage dst; socklen_t dl = addr_in(in, (int)inl, &dst);
        if (!dl || !out) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        int u = socket(dst.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        sockaddr_storage loc; socklen_t ll = sizeof loc;
        bool ok = u >= 0 && !connect(u, (sockaddr *)&dst, dl) && !getsockname(u, (sockaddr *)&loc, &ll);
        int e = errno;
        if (u >= 0) close(u);
        if (!ok) { errno = e; return fail(); }
        int ol = (int)outl; addr_out(&loc, ll, out, &ol);
        if (ol > (int)outl) { *ret = (DWORD)ol; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        return done((DWORD)ol);
    }
    }
    TT_TRACE("WSAIoctl(%#x) unsupported\n", code);
    set_wsa(WSAEOPNOTSUPP);
    return SOCKET_ERROR;
}

/* ------------------------------------------------------------------ WSAEventSelect */

typedef struct { LONG lNetworkEvents; int iErrorCode[10]; } WSANETWORKEVENTS_;
template <class F> static F k32(const char *n) { return (F)tt_builtin_lookup("kernel32", n); }

static WINAPI int tt_WSAEventSelect(SOCKET h, HANDLE ev, LONG mask)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    tt_object *e = nullptr;
    if (mask) {
        e = tt_handle_get(ev, TT_OBJ_EVENT);
        if (!e) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    }
    tt_sock *s = r.s;
    pthread_mutex_lock(&s->m);
    tt_object *old = s->ev;
    /* Reported events stay reported and recorded ones stay recorded (also across WSAEventSelect(s, 0, 0)):
     * the event is set again for those the new mask has, the rest come when the app re-enables them */
    s->ev = e; s->mask = mask; s->quiet = false;
    s->hwnd = nullptr; s->wmsg = 0;   /* cancels WSAAsyncSelect */
    if (tt_debug > 1) TT_TRACE("WSAEventSelect(%p fd %d, mask %#x) state %d rd_eof %d armed %#x\n", (void *)h, r.fd, (unsigned)mask, s->state, (int)s->rd_eof, s->armed);
    s->nonblock = true;   /* WSAEventSelect makes the socket non-blocking, also after cancelling */
    if (e && (s->recorded & mask)) signal_event(e);
    update_interest(s);
    pthread_mutex_unlock(&s->m);
    if (old) tt_object_release(old);
    return 0;
}
/* WSAAsyncSelect: the WSAEventSelect machinery with messages instead of an event. A new selection
 * (also of the other kind) replaces the old one and starts over: whatever is ready now (data, a
 * writable connected socket, a pending connection, a hang-up) is posted again, FD_CONNECT only on
 * the transition. lEvent 0 cancels; the socket stays non-blocking either way. */
#define WS_FD_ALL_EVENTS 0x3FF   /* FD_READ ... FD_ADDRESS_LIST_CHANGE */
static WINAPI int tt_WSAAsyncSelect(SOCKET h, HWND hwnd, UINT msg, LONG mask)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (mask && !((BOOL (WINAPI *)(HWND))tt_builtin_lookup("user32", "IsWindow"))(hwnd)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    tt_sock *s = r.s;
    pthread_mutex_lock(&s->m);
    tt_object *old = s->ev;
    s->ev = nullptr;   /* cancels WSAEventSelect */
    s->hwnd = mask ? hwnd : nullptr; s->wmsg = msg; s->wparam = h;
    s->mask = mask; s->enabled = WS_FD_ALL_EVENTS; s->recorded = 0; s->quiet = false;
    s->nonblock = true;
    if (tt_debug > 1) TT_TRACE("WSAAsyncSelect(%p fd %d, hwnd %p, msg %#x, mask %#x) state %d\n", (void *)h, r.fd, (void *)hwnd, msg, (unsigned)mask, s->state);
    if (s->hwnd && s->type == SOCK_STREAM && s->state == ST_CONNECTED && (s->rd_eof || s->dead)) {
        /* the connection ended before: FD_CLOSE again (after FD_READ for data still unread); epoll
         * no longer reports the hang-up */
        char c; LONG f = WS_FD_CLOSE;
        if (recv(r.fd, &c, 1, MSG_PEEK | MSG_DONTWAIT) > 0) { f |= WS_FD_READ; s->errs[0] = 0; }
        post_events(s, f);
    } else memset(s->errs, 0, sizeof s->errs);
    update_interest(s);
    pthread_mutex_unlock(&s->m);
    if (old) tt_object_release(old);
    return 0;
}
static WINAPI int tt_WSAEnumNetworkEvents(SOCKET h, HANDLE ev, WSANETWORKEVENTS_ *ne)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!ne) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    pthread_mutex_lock(&r.s->m);
    LONG got = r.s->ev ? r.s->recorded & r.s->mask : 0;   /* recorded events outside the mask stay for a later selection */
    ne->lNetworkEvents = got;
    if (tt_debug > 1 && got) TT_TRACE("WSAEnumNetworkEvents(%p) -> %#x\n", (void *)h, (unsigned)got);
    for (int i = 0; i < 10; i++) ne->iErrorCode[i] = (got >> i) & 1 ? r.s->errs[i] : 0;
    r.s->recorded &= ~got;
    if (ev) k32<BOOL (WINAPI *)(HANDLE)>("ResetEvent")(ev);   /* under the lock: a new event cannot slip between */
    pthread_mutex_unlock(&r.s->m);
    return 0;
}
static WINAPI HANDLE tt_WSACreateEvent(void) { return k32<HANDLE (WINAPI *)(void *, BOOL, BOOL, LPCSTR)>("CreateEventA")(nullptr, TRUE, FALSE, nullptr); }
static WINAPI BOOL tt_WSACloseEvent(HANDLE h) { return tt_handle_close(h); }
static WINAPI BOOL tt_WSASetEvent(HANDLE h) { return k32<BOOL (WINAPI *)(HANDLE)>("SetEvent")(h); }
static WINAPI BOOL tt_WSAResetEvent(HANDLE h) { return k32<BOOL (WINAPI *)(HANDLE)>("ResetEvent")(h); }
static WINAPI DWORD tt_WSAWaitForMultipleEvents(DWORD n, const HANDLE *evs, BOOL all, DWORD ms, BOOL alertable)
{ return k32<DWORD (WINAPI *)(DWORD, const HANDLE *, BOOL, DWORD, BOOL)>("WaitForMultipleObjectsEx")(n, evs, all, ms, alertable); }

/* ------------------------------------------------------------------ catalog */

static int fill_protocols(const int *want, WSAPROTOCOL_INFOW_ *buf, DWORD *len)
{
    static const int list[4][3] = { { AF_INET, SOCK_STREAM, IPPROTO_TCP }, { AF_INET, SOCK_DGRAM, IPPROTO_UDP },
                                    { AF_INET6, SOCK_STREAM, IPPROTO_TCP }, { AF_INET6, SOCK_DGRAM, IPPROTO_UDP } };
    int n = 0; WSAPROTOCOL_INFOW_ tmp[4];
    for (auto &l : list) {
        bool ok = !want;
        for (const int *p = want; p && *p; p++) if (*p == l[2]) ok = true;
        if (ok) protocol_info(&tmp[n++], l[0], l[1], l[2]);
    }
    DWORD need = (DWORD)(n * sizeof(WSAPROTOCOL_INFOW_));
    if (!len) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!buf || *len < need) { *len = need; set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
    memcpy(buf, tmp, need);
    return n;
}
static WINAPI int tt_WSAEnumProtocolsW(int *protos, WSAPROTOCOL_INFOW_ *buf, DWORD *len) { if (not_started()) return SOCKET_ERROR; return fill_protocols(protos, buf, len); }
static WINAPI int tt_WSCEnumProtocols(int *protos, WSAPROTOCOL_INFOW_ *buf, DWORD *len, int *err)
{
    int r = fill_protocols(protos, buf, len);
    if (r < 0 && err) *err = wsa_error;
    return r;
}
static WINAPI int tt_WSCGetProviderPath(WS_GUID *id, WCHAR *path, int *len, int *err)
{
    (void)id;
    static const char p[] = "%SystemRoot%\\system32\\mswsock.dll";
    if (!path || !len || *len < (int)sizeof p) { if (len) *len = sizeof p; if (err) *err = WSAEFAULT; return SOCKET_ERROR; }
    tt_utf8_to_utf16(p, -1, path, *len);
    *len = sizeof p;
    return 0;
}
static WINAPI int tt_WSADuplicateSocketW(SOCKET h, DWORD pid, WSAPROTOCOL_INFOW_ *info)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!info) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    /* a new handle of the same socket in the target process (the handle broker for another one);
     * WSASocket(FROM_PROTOCOL_INFO) there takes it over. The socket lives until its last handle closes. */
    uint32_t v = 0;
    if (pid == (DWORD)getpid()) {
        __atomic_add_fetch(&r.o->refs, 1, __ATOMIC_ACQ_REL);
        HANDLE d = tt_handle_alloc(r.o.get());
        if (!d) { tt_object_release(r.o.get()); set_wsa(WSAEMFILE); return SOCKET_ERROR; }
        v = (uint32_t)(uintptr_t)d;
    } else {
        DWORD err = 0;
        v = tt_hbroker_put((pid_t)pid, (HANDLE)h, 0, false, &err);
        if (!v) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }   /* no such (Titania) process */
    }
    protocol_info(info, r.s->family, r.s->type, r.s->proto);
    info->dwProviderReserved = v;
    return 0;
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

/* The computer's own names (the prefix's persisted DNS host name and NetBIOS name, src/fingerprint.cpp) resolve
 * as the host itself, as Windows resolves its own name locally: they need not be the Linux host's current name.
 * When the host's name does not resolve either (no nss-myhostname, no hosts entry), the adapters' addresses, as
 * Windows answers for its own name: the up, non-loopback ones (link-local IPv6 with its scope), loopback only on
 * a machine without any (bug: "localhost", so a LAN game host advertised 127.0.0.1 to its peers). */
static int own_addresses(const char *service, const addrinfo *hints, addrinfo **res)
{
    int fam = hints ? hints->ai_family : AF_UNSPEC;
    struct ifaddrs *ifs = nullptr;
    addrinfo *head = nullptr, **tail = &head;
    int last = EAI_NONAME;
    if (!getifaddrs(&ifs)) {
        for (int pass6 = 1; pass6 >= 0; pass6--)   /* IPv6 first, as Windows orders its own addresses */
            for (struct ifaddrs *i = ifs; i; i = i->ifa_next) {
                if (!i->ifa_addr || !(i->ifa_flags & IFF_UP) || (i->ifa_flags & IFF_LOOPBACK)) continue;
                int f = i->ifa_addr->sa_family;
                if ((f != AF_INET && f != AF_INET6) || (f == AF_INET6) != (bool)pass6 || (fam != AF_UNSPEC && fam != f)) continue;
                char a[INET6_ADDRSTRLEN + IF_NAMESIZE + 2] = "";
                if (f == AF_INET) inet_ntop(AF_INET, &((sockaddr_in *)i->ifa_addr)->sin_addr, a, sizeof a);
                else {
                    const sockaddr_in6 *s6 = (const sockaddr_in6 *)i->ifa_addr;
                    inet_ntop(AF_INET6, &s6->sin6_addr, a, sizeof a);
                    if (s6->sin6_scope_id && i->ifa_name) { strncat(a, "%", sizeof a - strlen(a) - 1); strncat(a, i->ifa_name, sizeof a - strlen(a) - 1); }
                }
                addrinfo h = hints ? *hints : addrinfo{};
                h.ai_flags = (h.ai_flags | AI_NUMERICHOST) & ~(AI_CANONNAME | AI_ADDRCONFIG);
                h.ai_family = f; h.ai_addrlen = 0; h.ai_addr = nullptr; h.ai_canonname = nullptr; h.ai_next = nullptr;
                addrinfo *r = nullptr;
                last = getaddrinfo(a, service, &h, &r);
                if (last || !r) continue;
                *tail = r;   /* one chain: glibc's freeaddrinfo frees node by node */
                while (*tail) tail = &(*tail)->ai_next;
            }
        freeifaddrs(ifs);
    }
    if (head) { *res = head; return 0; }
    return getaddrinfo("localhost", service, hints, res);   /* no adapter with an address */
}
static int host_getaddrinfo(const char *node, const char *service, const addrinfo *hints, addrinfo **res)
{
    if (node && *node && (!strcasecmp(node, tt_fp::dns_host_name().c_str()) || !strcasecmp(node, tt_fp::computer_name().c_str()))) {
        std::string host = tt_fp::host_name_live();
        if (!host.empty() && !getaddrinfo(host.c_str(), service, hints, res)) return 0;
        return own_addresses(service, hints, res);
    }
    return getaddrinfo(node, service, hints, res);
}
static WINAPI int tt_getaddrinfo(const char *node, const char *service, const ws_addrinfo *hints, ws_addrinfo **out)
{
    if (not_started()) return WSANOTINITIALISED;
    addrinfo h = {}, *res = nullptr;
    if (hints) { h.ai_flags = ai_flags_from_win(hints->ai_flags); h.ai_family = family_from_win(hints->ai_family); h.ai_socktype = hints->ai_socktype; h.ai_protocol = hints->ai_protocol; }
    *out = nullptr;
    int r = host_getaddrinfo(node, service, hints ? &h : nullptr, &res);
    if (r) { int e = eai_to_wsa(r); set_wsa(e); return e; }
    *out = convert_ai(res);
    freeaddrinfo(res);
    return 0;
}
static WINAPI void tt_freeaddrinfo(ws_addrinfo *a) { while (a) { ws_addrinfo *n = a->ai_next; free(a); a = n; } }

static WINAPI int tt_GetAddrInfoW(LPCWSTR node, LPCWSTR service, const ws_addrinfow *hints, ws_addrinfow **out)
{
    if (not_started()) return WSANOTINITIALISED;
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
    if (not_started()) return WSANOTINITIALISED;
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
    if (not_started()) return nullptr;
    addrinfo h = {}, *res = nullptr;
    h.ai_family = AF_INET; h.ai_socktype = SOCK_STREAM; h.ai_flags = AI_CANONNAME;
    int r = host_getaddrinfo(name && *name ? name : "localhost", nullptr, &h, &res);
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
    if (not_started()) return nullptr;
    if (type != AF_INET || len != 4) { set_wsa(WSAEAFNOSUPPORT); return nullptr; }
    char host[256]; sockaddr_in sin = {}; sin.sin_family = AF_INET; memcpy(&sin.sin_addr, addr, 4);
    if (getnameinfo((sockaddr *)&sin, sizeof sin, host, sizeof host, nullptr, 0, NI_NAMEREQD)) { set_wsa(WSAHOST_NOT_FOUND); return nullptr; }
    return tt_gethostbyname(host);
}
/* the whole name and its NUL, or WSAEFAULT with the buffer untouched (bug: NULL crashed, a short
   buffer got a truncated name or ENAMETOOLONG -> WSAEINVAL) */
/* the computer's DNS host name (GetComputerNameEx's; was the live Linux host name) */
static WINAPI int tt_gethostname(char *n, int len)
{
    if (not_started()) return SOCKET_ERROR;
    char b[256];
    snprintf(b, sizeof b, "%s", tt_fp::dns_host_name().c_str());
    size_t l = strlen(b) + 1;
    if (!n || len < 0 || (size_t)len < l || !user_writable(n, l)) return fault();
    memcpy(n, b, l);
    return 0;
}
static WINAPI int tt_GetHostNameW(LPWSTR n, int len)
{
    if (not_started()) return SOCKET_ERROR;
    char b[256];
    snprintf(b, sizeof b, "%s", tt_fp::dns_host_name().c_str());
    int l = tt_utf8_to_utf16(b, -1, nullptr, 0);
    if (!n || len < l || !user_writable(n, (size_t)l * sizeof(WCHAR))) return fault();
    tt_utf8_to_utf16(b, -1, n, len);
    return 0;
}

#if TT_64
typedef struct { char *s_name; char **s_aliases; char *s_proto; short s_port; } ws_servent;   /* x64 layout: s_proto before s_port */
#else
typedef struct { char *s_name; char **s_aliases; short s_port; char *s_proto; } ws_servent;
#endif
static __thread ws_servent serv_buf;
static WINAPI ws_servent *tt_getservbyname(const char *name, const char *proto)
{
    if (not_started()) return nullptr;
    struct servent *s = getservbyname(name, proto);
    if (!s) { set_wsa(WSANO_DATA); return nullptr; }
    serv_buf.s_name = s->s_name; serv_buf.s_aliases = s->s_aliases; serv_buf.s_proto = s->s_proto; serv_buf.s_port = (short)s->s_port;
    return &serv_buf;
}
static WINAPI ws_servent *tt_getservbyport(int port, const char *proto)
{
    if (not_started()) return nullptr;
    struct servent *s = getservbyport(port, proto);   /* port in network byte order on both sides */
    if (!s) { set_wsa(WSANO_DATA); return nullptr; }
    serv_buf.s_name = s->s_name; serv_buf.s_aliases = s->s_aliases; serv_buf.s_proto = s->s_proto; serv_buf.s_port = (short)s->s_port;
    return &serv_buf;
}

/* RtlIpv4StringToAddressA (not strict) up to a NUL or white space: "1.2.3 .4" is 1.2.0.3, " 1.2.3.4" and
   "1.2.3.4x" are INADDR_NONE (bug: inet_aton allowed leading blanks and NULL crashed) */
NTSTATUS tt_ipv4_parse_a(const char *s, bool strict, const char **term, uint32_t *addr);   /* rtl.cpp */
static WINAPI ULONG tt_inet_addr(const char *s)
{
    if (!s) { set_wsa(WSAEFAULT); return 0xFFFFFFFFu; }
    if (s[0] == ' ' && !s[1]) return 0;   /* Windows: a lone space is 0.0.0.0 */
    const char *t; uint32_t a;
    if (tt_ipv4_parse_a(s, false, &t, &a) || (*t && !(*t == ' ' || (*t >= '\t' && *t <= '\r')))) return 0xFFFFFFFFu;
    return a;
}
static __thread char ntoa_buf[16];
static WINAPI char *tt_inet_ntoa(struct in_addr a) { snprintf(ntoa_buf, sizeof ntoa_buf, "%s", inet_ntoa(a)); return ntoa_buf; }
NTSTATUS tt_ipv6_parse_a(const char *s, const char **term, void *addr);   /* rtl.cpp */
NTSTATUS tt_ipv4_parse_ex_a(const char *s, void *addr, USHORT *port);
NTSTATUS tt_ipv6_parse_ex_a(const char *s, void *addr, ULONG *scope, USHORT *port);
int tt_ipv6_format(const void *addr, ULONG scope, USHORT port, char *out);
/* RtlIpv4StringToAddressA (strict) or RtlIpv6StringToAddressA up to the end of the string, as on
 * Windows: the address is written as far as it parses, also when the call returns 0 ("1.1.1.0a"
 * writes 1.1.1.0). NULL strings fail with WSAEFAULT, unknown families with WSAEAFNOSUPPORT
 * (bugs: glibc's inet_pton wrote nothing and differed on many IPv6 forms; NULL crashed) */
static WINAPI int tt_inet_pton(int af, const char *src, void *dst)
{
    if (!src || !dst) { set_wsa(WSAEFAULT); return -1; }
    const char *t = nullptr;
    NTSTATUS st;
    if (af == AF_INET) st = tt_ipv4_parse_a(src, true, &t, (uint32_t *)dst);
    else if (af == WS_AF_INET6) st = tt_ipv6_parse_a(src, &t, dst);
    else { set_wsa(WSAEAFNOSUPPORT); return -1; }
    return !st && t && !*t;
}
#define WS_STATUS_INVALID_PARAMETER 0xC000000D   /* what Windows 8+ leaves in WSAGetLastError for these */
/* Windows' text (RtlIpv4/6AddressToStringEx): IPv6 with ISATAP and IPv4-compatible/mapped tails as
 * Windows writes them (bug: glibc's forms, e.g. ::5efe:102:304 for ISATAP). NULL or too small output:
 * NULL with STATUS_INVALID_PARAMETER and nothing written. */
static int ntop_text(int af, const void *src, char *b /* 64 */)
{
    if (af != AF_INET && af != WS_AF_INET6) { set_wsa(WSAEAFNOSUPPORT); return -1; }
    if (!src) { set_wsa(WS_STATUS_INVALID_PARAMETER); return -1; }
    if (af == AF_INET) { const BYTE *a = (const BYTE *)src; return snprintf(b, 64, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]); }
    return tt_ipv6_format(src, 0, 0, b);
}
static WINAPI const char *tt_inet_ntop(int af, const void *src, char *dst, size_t n)
{
    char b[64];
    int l = ntop_text(af, src, b);
    if (l < 0) return nullptr;
    if (!dst || n < (size_t)l + 1) { set_wsa(WS_STATUS_INVALID_PARAMETER); return nullptr; }
    memcpy(dst, b, (size_t)l + 1);
    return dst;
}
static WINAPI int tt_InetPtonW(int af, LPCWSTR src, void *dst)
{
    if (!src || !dst) { set_wsa(WSAEFAULT); return -1; }
    tt::U8 s(src);
    int r = tt_inet_pton(af, s.c_str(), dst);
    if (!r) set_wsa(WSAEINVAL);   /* the W form says why, inet_pton does not */
    return r;
}
static WINAPI LPCWSTR tt_InetNtopW(int af, const void *src, LPWSTR dst, size_t n)
{
    char b[64];
    int l = ntop_text(af, src, b);
    if (l < 0) return nullptr;
    if (!dst || n < (size_t)l + 1) { set_wsa(WS_STATUS_INVALID_PARAMETER); return nullptr; }
    for (int i = 0; i <= l; i++) dst[i] = (WCHAR)(unsigned char)b[i];
    return dst;
}
static WINAPI USHORT tt_htons(USHORT v) { return __builtin_bswap16(v); }
static WINAPI ULONG tt_htonl(ULONG v) { return __builtin_bswap32(v); }
static int wsa_swap_check(SOCKET s, const void *out);
static WINAPI int tt_WSAHtons(SOCKET s, USHORT v, USHORT *o) { if (wsa_swap_check(s, o)) return SOCKET_ERROR; *o = __builtin_bswap16(v); return 0; }   /* bug: no socket or pointer check */
static WINAPI int tt_WSANtohs(SOCKET s, USHORT v, USHORT *o) { if (wsa_swap_check(s, o)) return SOCKET_ERROR; *o = __builtin_bswap16(v); return 0; }


/* ------------------------------------------------------------------ protocols, WSAAsyncGetXByY */

/* Windows' %SystemRoot%\system32\drivers\etc\protocol (getprotobyname does not read the host's) */
static const struct { const char *name; int num; const char *alias; } win_protocols[] = {
    { "ip", 0, "IP" }, { "icmp", 1, "ICMP" }, { "ggp", 3, "GGP" }, { "tcp", 6, "TCP" }, { "egp", 8, "EGP" },
    { "pup", 12, "PUP" }, { "udp", 17, "UDP" }, { "hmp", 20, "HMP" }, { "xns-idp", 22, "XNS-IDP" }, { "rdp", 27, "RDP" },
    { "ipv6", 41, "IPv6" }, { "ipv6-route", 43, "IPv6-Route" }, { "ipv6-frag", 44, "IPv6-Frag" }, { "esp", 50, "ESP" },
    { "ah", 51, "AH" }, { "ipv6-icmp", 58, "IPv6-ICMP" }, { "ipv6-nonxt", 59, "IPv6-NoNxt" }, { "ipv6-opts", 60, "IPv6-Opts" },
    { "rvd", 66, "RVD" },
};
static int proto_find(const char *name, int num)
{
    for (size_t i = 0; i < sizeof win_protocols / sizeof *win_protocols; i++)
        if (name ? !strcasecmp(name, win_protocols[i].name) || !strcasecmp(name, win_protocols[i].alias) : num == win_protocols[i].num) return (int)i;
    return -1;
}
typedef struct { char *p_name; char **p_aliases; short p_proto; } ws_protoent;
static __thread struct { ws_protoent pe; char name[16]; char alias[16]; char *aliases[2]; } proto_buf;
static ws_protoent *proto_result(int i)
{
    if (i < 0) { set_wsa(WSANO_DATA); return nullptr; }
    auto &b = proto_buf;
    snprintf(b.name, sizeof b.name, "%s", win_protocols[i].name); snprintf(b.alias, sizeof b.alias, "%s", win_protocols[i].alias);
    b.aliases[0] = b.alias; b.aliases[1] = nullptr;
    b.pe.p_name = b.name; b.pe.p_aliases = b.aliases; b.pe.p_proto = (short)win_protocols[i].num;
    return &b.pe;
}
static WINAPI ws_protoent *tt_getprotobyname(const char *name)
{
    if (not_started()) return nullptr;
    if (!name) { set_wsa(WSAEFAULT); return nullptr; }
    return proto_result(proto_find(name, 0));
}
static WINAPI ws_protoent *tt_getprotobynumber(int num) { if (not_started()) return nullptr; return proto_result(proto_find(nullptr, num)); }

/* A database entry in neutral form; laid out in the caller's buffer as Windows' hostent/servent/
 * protoent (pointers into the same buffer): the structure, the pointer arrays, the addresses, the
 * strings. Runs on native threads: no TEB access. */
namespace {
struct db_entry {
    int err = 0;
    std::string name, proto;          /* proto: servent's s_proto */
    std::vector<std::string> aliases;
    int addrtype = 0, addrlen = 0; std::vector<std::string> addrs;   /* hostent */
    int number = 0;                   /* servent port (network order), protoent number */
};
enum db_kind { DB_HOST, DB_SERV, DB_PROTO };
}
static int host_by_name(const char *name, db_entry *e)
{
    addrinfo h = {}, *res = nullptr;
    h.ai_family = AF_INET; h.ai_socktype = SOCK_STREAM; h.ai_flags = AI_CANONNAME;
    int r = host_getaddrinfo(name && *name ? name : "localhost", nullptr, &h, &res);
    if (r) return eai_to_wsa(r);
    e->name = res->ai_canonname ? res->ai_canonname : name;
    e->addrtype = AF_INET; e->addrlen = 4;
    for (addrinfo *a = res; a; a = a->ai_next) {
        std::string ad((const char *)&((sockaddr_in *)a->ai_addr)->sin_addr, 4);
        bool dup = false;
        for (auto &x : e->addrs) if (x == ad) dup = true;
        if (!dup && e->addrs.size() < 35) e->addrs.push_back(ad);
    }
    freeaddrinfo(res);
    return 0;
}
static int host_by_addr(const char *addr, int len, int type, db_entry *e)
{
    sockaddr_storage ss = {}; socklen_t sl;
    if (type == AF_INET && len == 4) { sockaddr_in *s = (sockaddr_in *)&ss; s->sin_family = AF_INET; memcpy(&s->sin_addr, addr, 4); sl = sizeof *s; }
    else if (type == WS_AF_INET6 && len == 16) { sockaddr_in6 *s = (sockaddr_in6 *)&ss; s->sin6_family = AF_INET6; memcpy(&s->sin6_addr, addr, 16); sl = sizeof *s; }
    else return type == AF_INET || type == WS_AF_INET6 ? WSAEFAULT : WSAEAFNOSUPPORT;
    char host[NI_MAXHOST];
    if (getnameinfo((sockaddr *)&ss, sl, host, sizeof host, nullptr, 0, NI_NAMEREQD)) return WSANO_DATA;
    e->name = host; e->addrtype = type; e->addrlen = len;
    e->addrs.push_back(std::string(addr, (size_t)len));   /* the address asked about, as on Windows */
    return 0;
}
static int serv_lookup(const char *name, int port, const char *proto, db_entry *e)
{
    struct servent se, *res = nullptr; char tmp[4096];
    if (name) getservbyname_r(name, proto, &se, tmp, sizeof tmp, &res);
    else getservbyport_r(port, proto, &se, tmp, sizeof tmp, &res);
    if (!res) return WSANO_DATA;
    e->name = res->s_name; e->proto = res->s_proto; e->number = res->s_port;
    for (char **a = res->s_aliases; a && *a; a++) e->aliases.push_back(*a);
    return 0;
}
static int proto_lookup(const char *name, int num, db_entry *e)
{
    int i = proto_find(name, num);
    if (i < 0) return WSANO_DATA;
    e->name = win_protocols[i].name; e->aliases.push_back(win_protocols[i].alias); e->number = win_protocols[i].num;
    return 0;
}
static size_t db_hdr(db_kind k) { return k == DB_HOST ? sizeof(ws_hostent) : k == DB_SERV ? sizeof(ws_servent) : sizeof(ws_protoent); }
static size_t db_size(db_kind k, const db_entry &e)
{
    size_t n = db_hdr(k) + (e.aliases.size() + 1) * sizeof(char *) + e.name.size() + 1;
    for (auto &a : e.aliases) n += a.size() + 1;
    if (k == DB_HOST) n += (e.addrs.size() + 1) * sizeof(char *) + e.addrs.size() * (size_t)e.addrlen;
    if (k == DB_SERV) n += e.proto.size() + 1;
    return n;
}
static void db_write(db_kind k, const db_entry &e, char *buf)
{
    size_t hdr = db_hdr(k);
    memset(buf, 0, hdr);
    char **al = (char **)(buf + hdr);
    char **ad = al + e.aliases.size() + 1;
    char *p = (char *)(k == DB_HOST ? ad + e.addrs.size() + 1 : ad);
    if (k == DB_HOST) {
        for (size_t i = 0; i < e.addrs.size(); i++) { ad[i] = p; memcpy(p, e.addrs[i].data(), (size_t)e.addrlen); p += e.addrlen; }
        ad[e.addrs.size()] = nullptr;
    }
    auto put = [&](const std::string &s) { char *r = p; memcpy(p, s.c_str(), s.size() + 1); p += s.size() + 1; return r; };
    char *name = put(e.name);
    for (size_t i = 0; i < e.aliases.size(); i++) al[i] = put(e.aliases[i]);
    al[e.aliases.size()] = nullptr;
    if (k == DB_HOST) { ws_hostent *h = (ws_hostent *)buf; h->h_name = name; h->h_aliases = al; h->h_addrtype = (short)e.addrtype; h->h_length = (short)e.addrlen; h->h_addr_list = ad; }
    else if (k == DB_SERV) { ws_servent *s = (ws_servent *)buf; s->s_name = name; s->s_aliases = al; s->s_proto = put(e.proto); s->s_port = (short)e.number; }
    else { ws_protoent *pe = (ws_protoent *)buf; pe->p_name = name; pe->p_aliases = al; pe->p_proto = (short)e.number; }
}

/* WSAAsyncGetXByY: the lookup runs on a native thread; the result is copied into the caller's
 * buffer and wMsg posted with wParam = the task handle, lParam = WSAMAKEASYNCREPLY(size, error)
 * (WSAENOBUFS: the size needed, nothing copied). After a successful WSACancelAsyncRequest neither
 * happens. */
namespace {
struct async_req {
    uintptr_t handle = 0; HWND hwnd = nullptr; UINT msg = 0; char *buf = nullptr; int buflen = 0;
    db_kind kind = DB_HOST; int op = 0;   /* op: 0 by name, 1 by address/port/number */
    std::string a, b; bool has_b = false; int num = 0, alen = 0, atype = 0;
    bool cancelled = false;
};
pthread_mutex_t async_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<async_req *> async_pending;
uintptr_t async_done[32]; unsigned async_done_n;   /* recently finished handles: WSAEALREADY */
uintptr_t async_next;
}
static void async_unlist(async_req *q)
{
    for (size_t i = 0; i < async_pending.size(); i++) if (async_pending[i] == q) { async_pending.erase(async_pending.begin() + (long)i); break; }
}
static void *async_worker(void *p)
{
    async_req *q = (async_req *)p;
    db_entry e;
    switch (q->kind) {
    case DB_HOST: e.err = q->op ? host_by_addr(q->a.data(), q->alen, q->atype, &e) : host_by_name(q->a.c_str(), &e); break;
    case DB_SERV: e.err = serv_lookup(q->op ? nullptr : q->a.c_str(), q->num, q->has_b ? q->b.c_str() : nullptr, &e); break;
    case DB_PROTO: e.err = proto_lookup(q->op ? nullptr : q->a.c_str(), q->num, &e); break;
    }
    pthread_mutex_lock(&async_lock);   /* held while copying: after a successful cancel the buffer is never touched */
    async_unlist(q);
    async_done[async_done_n++ % 32] = q->handle;
    if (!q->cancelled) {
        ULONG lp;
        if (e.err) lp = (ULONG)e.err << 16;
        else {
            size_t need = db_size(q->kind, e);
            if (!q->buf || q->buflen < 0 || need > (size_t)q->buflen) lp = (ULONG)(need & 0xFFFF) | ((ULONG)WSAENOBUFS << 16);
            else { db_write(q->kind, e, q->buf); lp = (ULONG)(need & 0xFFFF); }
        }
        tt_post_native(q->hwnd, q->msg, (WPARAM)q->handle, (LPARAM)lp);
    }
    pthread_mutex_unlock(&async_lock);
    delete q;
    return nullptr;
}
static HANDLE async_start(async_req *q)
{
    pthread_mutex_lock(&async_lock);
    do q->handle = ++async_next & 0xFFFFFFFF; while (!q->handle);
    async_pending.push_back(q);
    pthread_mutex_unlock(&async_lock);
    uintptr_t h = q->handle;
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 256 << 10);
    int r = pthread_create(&t, &at, async_worker, q);
    pthread_attr_destroy(&at);
    if (r) {
        { tt::ScopedLock l(async_lock); async_unlist(q); }
        delete q;
        set_wsa(WSAENOBUFS);
        return nullptr;
    }
    return (HANDLE)h;
}
static async_req *async_new(HWND hwnd, UINT msg, char *buf, int buflen, db_kind k, int op)
{
    async_req *q = new async_req();
    q->hwnd = hwnd; q->msg = msg; q->buf = buf; q->buflen = buflen; q->kind = k; q->op = op;
    return q;
}
static WINAPI HANDLE tt_WSAAsyncGetHostByName(HWND hwnd, UINT msg, const char *name, char *buf, int buflen)
{
    if (not_started()) return nullptr;
    if (!name) { set_wsa(WSAEFAULT); return nullptr; }
    async_req *q = async_new(hwnd, msg, buf, buflen, DB_HOST, 0); q->a = name;
    return async_start(q);
}
static WINAPI HANDLE tt_WSAAsyncGetHostByAddr(HWND hwnd, UINT msg, const char *addr, int len, int type, char *buf, int buflen)
{
    if (not_started()) return nullptr;
    if (!addr || len <= 0 || len > 16) { set_wsa(WSAEFAULT); return nullptr; }
    async_req *q = async_new(hwnd, msg, buf, buflen, DB_HOST, 1); q->a.assign(addr, (size_t)len); q->alen = len; q->atype = type;
    return async_start(q);
}
static WINAPI HANDLE tt_WSAAsyncGetServByName(HWND hwnd, UINT msg, const char *name, const char *proto, char *buf, int buflen)
{
    if (not_started()) return nullptr;
    if (!name) { set_wsa(WSAEFAULT); return nullptr; }
    async_req *q = async_new(hwnd, msg, buf, buflen, DB_SERV, 0); q->a = name;
    if (proto) { q->b = proto; q->has_b = true; }
    return async_start(q);
}
static WINAPI HANDLE tt_WSAAsyncGetServByPort(HWND hwnd, UINT msg, int port, const char *proto, char *buf, int buflen)
{
    if (not_started()) return nullptr;
    async_req *q = async_new(hwnd, msg, buf, buflen, DB_SERV, 1); q->num = port;   /* network byte order, as getservbyport */
    if (proto) { q->b = proto; q->has_b = true; }
    return async_start(q);
}
static WINAPI HANDLE tt_WSAAsyncGetProtoByName(HWND hwnd, UINT msg, const char *name, char *buf, int buflen)
{
    if (not_started()) return nullptr;
    if (!name) { set_wsa(WSAEFAULT); return nullptr; }
    async_req *q = async_new(hwnd, msg, buf, buflen, DB_PROTO, 0); q->a = name;
    return async_start(q);
}
static WINAPI HANDLE tt_WSAAsyncGetProtoByNumber(HWND hwnd, UINT msg, int num, char *buf, int buflen)
{
    if (not_started()) return nullptr;
    async_req *q = async_new(hwnd, msg, buf, buflen, DB_PROTO, 1); q->num = num;
    return async_start(q);
}
static WINAPI int tt_WSACancelAsyncRequest(HANDLE h)
{
    tt::ScopedLock l(async_lock);
    for (async_req *q : async_pending)
        if (q->handle == (uintptr_t)h && !q->cancelled) { q->cancelled = true; return 0; }
    for (unsigned i = 0; h && i < 32 && i < async_done_n; i++)
        if (async_done[i] == (uintptr_t)h) { set_wsa(WSAEALREADY); return SOCKET_ERROR; }
    set_wsa(WSAEINVAL);
    return SOCKET_ERROR;
}

/* ------------------------------------------------------------------ GetAddrInfoExW */

typedef struct ws_addrinfoexw {
    int ai_flags, ai_family, ai_socktype, ai_protocol;
    size_t ai_addrlen;
    WCHAR *ai_canonname;
    void *ai_addr;
    void *ai_blob; size_t ai_bloblen; WS_GUID *ai_provider;
    struct ws_addrinfoexw *ai_next;
} ws_addrinfoexw;
TT_ASSERT64(sizeof(ws_addrinfoexw) == 72, "ADDRINFOEXW layout");

static WINAPI void tt_FreeAddrInfoExW(ws_addrinfoexw *a) { while (a) { ws_addrinfoexw *n = a->ai_next; free(a); a = n; } }
static int gai_ex(const WCHAR *name, const WCHAR *service, const ws_addrinfoexw *hints, ws_addrinfoexw **out)
{
    ws_addrinfow h = {}, *res = nullptr;
    if (hints) { h.ai_flags = hints->ai_flags; h.ai_family = hints->ai_family; h.ai_socktype = hints->ai_socktype; h.ai_protocol = hints->ai_protocol; }
    *out = nullptr;
    int r = tt_GetAddrInfoW(name, service, hints ? &h : nullptr, &res);
    if (r) return r;
    ws_addrinfoexw *head = nullptr, **tail = &head;
    for (ws_addrinfow *a = res; a; a = a->ai_next) {
        size_t cl = a->ai_canonname ? (tt_wcslen(a->ai_canonname) + 1) * 2 : 0;
        uint8_t *blk = (uint8_t *)calloc(1, sizeof(ws_addrinfoexw) + a->ai_addrlen + cl + 8);
        ws_addrinfoexw *w = (ws_addrinfoexw *)blk;
        w->ai_flags = a->ai_flags; w->ai_family = a->ai_family; w->ai_socktype = a->ai_socktype; w->ai_protocol = a->ai_protocol;
        w->ai_addrlen = a->ai_addrlen; w->ai_addr = blk + sizeof(ws_addrinfoexw);
        memcpy(w->ai_addr, a->ai_addr, a->ai_addrlen);
        if (cl) { w->ai_canonname = (WCHAR *)(blk + sizeof(ws_addrinfoexw) + a->ai_addrlen); memcpy(w->ai_canonname, a->ai_canonname, cl); }
        *tail = w; tail = &w->ai_next;
    }
    tt_FreeAddrInfoW(res);
    *out = head;
    return 0;
}
namespace {
typedef void (WINAPI *gai_cb)(DWORD err, DWORD bytes, WSAOV *ov);
/* An asynchronous GetAddrInfoExW: the lookup runs on a native thread (getaddrinfo cannot be
 * interrupted); a Windows thread waits for it, the timeout or GetAddrInfoExCancel, whichever
 * comes first, and completes the request. A lookup that lost the race frees its own result. */
struct gai_req {
    std::u16string name, service; bool has_name, has_service, has_hints;
    ws_addrinfoexw hints; ws_addrinfoexw **result; WSAOV *ov; gai_cb cb; uintptr_t id;
    int64_t timeout_ms;                       /* -1: none */
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER; pthread_cond_t c = PTHREAD_COND_INITIALIZER;
    bool looked_up = false, cancelled = false, abandoned = false;
    int err = 0; ws_addrinfoexw *res = nullptr;
    int refs = 2;                             /* the lookup thread and the waiter */
};
pthread_mutex_t gai_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<gai_req *> gai_pending;
uintptr_t gai_next = 1;
void gai_unref(gai_req *q) { if (!__atomic_sub_fetch(&q->refs, 1, __ATOMIC_ACQ_REL)) delete q; }
}
static void *gai_lookup(void *p)   /* native thread: no TEB */
{
    gai_req *q = (gai_req *)p;
    ws_addrinfoexw *res = nullptr;
    /* the test hook (TITANIA_TEST_HOOKS=1): "slow.titania.invalid" takes 3 s to look up, so a
     * timeout can be seen firing */
    static const char16_t slow[] = u"slow.titania.invalid";
    if (q->has_name && q->name == slow) { const char *e = getenv("TITANIA_TEST_HOOKS"); if (e && *e == '1') usleep(3000000); }
    int r = gai_ex(q->has_name ? (const WCHAR *)q->name.c_str() : nullptr, q->has_service ? (const WCHAR *)q->service.c_str() : nullptr,
                   q->has_hints ? &q->hints : nullptr, &res);
    pthread_mutex_lock(&q->m);
    if (q->abandoned) { pthread_mutex_unlock(&q->m); tt_FreeAddrInfoExW(res); gai_unref(q); return nullptr; }
    q->looked_up = true; q->err = r; q->res = res;
    pthread_cond_broadcast(&q->c);
    pthread_mutex_unlock(&q->m);
    gai_unref(q);
    return nullptr;
}
/* a Windows thread: the completion routine is PE code */
static WINAPI DWORD gai_thread(void *p)
{
    gai_req *q = (gai_req *)p;
    timespec end; clock_gettime(CLOCK_MONOTONIC, &end);
    if (q->timeout_ms >= 0) { end.tv_sec += q->timeout_ms / 1000; end.tv_nsec += (q->timeout_ms % 1000) * 1000000; if (end.tv_nsec >= 1000000000) { end.tv_sec++; end.tv_nsec -= 1000000000; } }
    pthread_mutex_lock(&q->m);
    int r = 0; ws_addrinfoexw *res = nullptr;
    for (;;) {
        if (q->looked_up) { r = q->err; res = q->res; break; }
        if (q->cancelled) { r = 10111; /* WSA_E_CANCELLED */ q->abandoned = true; break; }
        if (q->timeout_ms >= 0) {
            /* the deadline is CLOCK_MONOTONIC: so must the wait be (bug: pthread_cond_timedwait on a
             * default condition variable took it as CLOCK_REALTIME, a moment in 1970, so every timeout
             * expired at once and a lookup that had not finished by then failed with WSAETIMEDOUT) */
            if (pthread_cond_clockwait(&q->c, &q->m, CLOCK_MONOTONIC, &end) == ETIMEDOUT && !q->looked_up && !q->cancelled) { r = WSAETIMEDOUT; q->abandoned = true; break; }
        } else pthread_cond_wait(&q->c, &q->m);
    }
    pthread_mutex_unlock(&q->m);
    { tt::ScopedLock l(gai_lock); for (size_t i = 0; i < gai_pending.size(); i++) if (gai_pending[i] == q) { gai_pending.erase(gai_pending.begin() + (long)i); break; } }
    *q->result = res;
    __atomic_store_n(&q->ov->Internal, (ULONG_PTR)r, __ATOMIC_RELEASE);
    if (q->ov->hEvent) tt_WSASetEvent(q->ov->hEvent);
    if (q->cb) q->cb((DWORD)r, 0, q->ov);
    gai_unref(q);
    return 0;
}
typedef struct { LONG tv_sec, tv_usec; } WS_GAI_TIMEVAL;
static WINAPI int tt_GetAddrInfoExW(const WCHAR *name, const WCHAR *service, DWORD ns, WS_GUID *nsid, const ws_addrinfoexw *hints,
                                    ws_addrinfoexw **result, WS_GAI_TIMEVAL *timeout, WSAOV *ov, gai_cb cb, HANDLE *cancel)
{
    if (not_started()) return WSANOTINITIALISED;
    (void)ns; (void)nsid;
    if (!result) { set_wsa(WSAEINVAL); return WSAEINVAL; }
    if (!ov) {
        int r = gai_ex(name, service, hints, result);
        if (r) set_wsa(r);
        return r;
    }
    gai_req *q = new gai_req();
    q->has_name = name; q->has_service = service; q->has_hints = hints;
    if (name) q->name = (const char16_t *)name;
    if (service) q->service = (const char16_t *)service;
    if (hints) q->hints = *hints;
    q->result = result; q->ov = ov; q->cb = cb;
    q->timeout_ms = timeout ? (int64_t)timeout->tv_sec * 1000 + timeout->tv_usec / 1000 : -1;
    *result = nullptr;
    __atomic_store_n(&ov->Internal, (ULONG_PTR)WSAEINPROGRESS, __ATOMIC_RELEASE);
    { tt::ScopedLock l(gai_lock); q->id = gai_next++; gai_pending.push_back(q); }
    if (cancel) *cancel = (HANDLE)q->id;
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    int pr = pthread_create(&t, &a, gai_lookup, q);
    pthread_attr_destroy(&a);
    HANDLE th = pr ? nullptr : k32<HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)>("CreateThread")(nullptr, 0, gai_thread, q, 0, nullptr);
    if (!th) {
        { tt::ScopedLock l(gai_lock); for (size_t i = 0; i < gai_pending.size(); i++) if (gai_pending[i] == q) { gai_pending.erase(gai_pending.begin() + (long)i); break; } }
        if (pr) delete q;
        else { pthread_mutex_lock(&q->m); q->abandoned = true; pthread_mutex_unlock(&q->m); gai_unref(q); }
        set_wsa(WSAENOBUFS);
        return WSAENOBUFS;
    }
    tt_handle_close(th);
    set_wsa(WSA_IO_PENDING);
    return WSA_IO_PENDING;
}
static WINAPI int tt_GetAddrInfoExCancel(HANDLE *h)
{
    if (!h) return 6 /* WSA_INVALID_HANDLE */;
    tt::ScopedLock l(gai_lock);
    for (gai_req *q : gai_pending)
        if (q->id == (uintptr_t)*h) { pthread_mutex_lock(&q->m); q->cancelled = true; pthread_cond_broadcast(&q->c); pthread_mutex_unlock(&q->m); return 0; }
    return 6 /* WSA_INVALID_HANDLE */;   /* already finished */
}
/* GetAddrInfoExA: synchronous only, as on Windows; ADDRINFOEXA has the same layout with char names */
static WINAPI int tt_GetAddrInfoExA(const char *name, const char *service, DWORD ns, WS_GUID *nsid, const ws_addrinfoexw *hints,
                                    ws_addrinfoexw **result, WS_GAI_TIMEVAL *timeout, WSAOV *ov, void *cb, HANDLE *cancel)
{
    if (not_started()) return WSANOTINITIALISED;
    (void)ns; (void)nsid;
    if (!result) { set_wsa(WSAEINVAL); return WSAEINVAL; }
    *result = nullptr;
    if (ov || timeout || cb || cancel) { set_wsa(WSAEINVAL); return WSAEINVAL; }
    tt::A16 n(name), s(service);
    ws_addrinfoexw *w = nullptr;
    int r = gai_ex(name ? n.c_str() : nullptr, service ? s.c_str() : nullptr, hints, &w);
    if (r) { set_wsa(r); return r; }
    for (ws_addrinfoexw *a = w; a; a = a->ai_next)   /* each node owns its name: rewrite it in place as UTF-8 */
        if (a->ai_canonname) { tt::A8 u(a->ai_canonname); snprintf((char *)a->ai_canonname, (tt_wcslen(a->ai_canonname) + 1) * 2, "%s", u.c_str()); }
    *result = w;
    return 0;
}
static WINAPI int tt_GetAddrInfoExOverlappedResult(WSAOV *ov) { return ov ? (int)__atomic_load_n(&ov->Internal, __ATOMIC_ACQUIRE) : WSAEINVAL; }

/* ------------------------------------------------------------------ address strings */

#define WS_AF_BTH 32
/* the text of a Windows sockaddr: 0, or the Winsock error. IPv4 a.b.c.d[:port], IPv6 as RtlIpv6AddressToStringEx
 * with %scope and [..]:port, Bluetooth (AA:BB:CC:DD:EE:FF)[:port] (Windows 10 1809+) */
static int address_text(const void *sa, DWORD len, char *buf /* 64 */)
{
    if (len < 2 || !user_readable(sa, len < 32 ? len : 32)) return WSAEFAULT;
    const BYTE *p = (const BYTE *)sa;
    USHORT fam; memcpy(&fam, p, 2);
    if (fam == AF_INET) {
        if (len < 16) return WSAEFAULT;
        USHORT port; memcpy(&port, p + 2, 2);
        int n = snprintf(buf, 64, "%u.%u.%u.%u", p[4], p[5], p[6], p[7]);
        if (port) snprintf(buf + n, 64 - (size_t)n, ":%u", __builtin_bswap16(port));
    } else if (fam == WS_AF_INET6) {
        if (len < 28) return WSAEFAULT;
        USHORT port; ULONG scope; memcpy(&port, p + 2, 2); memcpy(&scope, p + 24, 4);
        tt_ipv6_format(p + 8, scope, port, buf);
    } else if (fam == WS_AF_BTH) {
        if (len < 30) return WSAEFAULT;   /* SOCKADDR_BTH, packed: family, btAddr, serviceClassId, port */
        uint64_t bt; ULONG port; memcpy(&bt, p + 2, 8); memcpy(&port, p + 26, 4);
        int n = snprintf(buf, 64, "(%02X:%02X:%02X:%02X:%02X:%02X)", (unsigned)(bt >> 40) & 0xFF, (unsigned)(bt >> 32) & 0xFF,
                         (unsigned)(bt >> 24) & 0xFF, (unsigned)(bt >> 16) & 0xFF, (unsigned)(bt >> 8) & 0xFF, (unsigned)bt & 0xFF);
        if (port) snprintf(buf + n, 64 - (size_t)n, ":%u", (unsigned)port);
    } else return WSAEINVAL;
    return 0;
}
/* a short output buffer: WSAEFAULT with the length needed (in characters, with the NUL) */
static WINAPI int tt_WSAAddressToStringW(const void *sa, DWORD len, void *info, WCHAR *out, DWORD *outlen)
{
    if (not_started()) return SOCKET_ERROR;
    (void)info;
    if (!sa || !outlen) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    char buf[64];
    if (int e = address_text(sa, len, buf)) { set_wsa(e); return SOCKET_ERROR; }
    DWORD need = (DWORD)strlen(buf) + 1;
    if (!out || *outlen < need) { *outlen = need; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    for (DWORD i = 0; i < need; i++) out[i] = (WCHAR)(unsigned char)buf[i];
    *outlen = need;
    return 0;
}
static WINAPI int tt_WSAAddressToStringA(const void *sa, DWORD len, void *info, char *out, DWORD *outlen)
{
    if (not_started()) return SOCKET_ERROR;
    (void)info;
    if (!sa || !outlen) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    char buf[64];
    if (int e = address_text(sa, len, buf)) { set_wsa(e); return SOCKET_ERROR; }
    DWORD need = (DWORD)strlen(buf) + 1;
    if (!out || *outlen < need) { *outlen = need; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    memcpy(out, buf, need);
    *outlen = need;
    return 0;
}
/* RtlIpv4StringToAddressExA (not strict) / RtlIpv6StringToAddressExA, as on Windows: the sockaddr is
 * zeroed first and keeps what was parsed when the text fails ("1.1.1.008" leaves 1.1.1.0, family 0);
 * ports are never 0 and may be hex or octal; "[v6%scope]:port" (bugs: atoi ports took 0 and 65537
 * wrapped, glibc rules, the sockaddr was left untouched on failure) */
static WINAPI int tt_WSAStringToAddressA(const char *str, int af, void *info, void *out, int *len)
{
    if (not_started()) return SOCKET_ERROR;
    (void)info;
    if (!out || !len) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!str) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (af == AF_INET) {
        if (*len < 16) { *len = 16; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        BYTE *a = (BYTE *)out; memset(a, 0, 16);
        USHORT port = 0;
        if (tt_ipv4_parse_ex_a(str, a + 4, &port)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        USHORT fam = AF_INET; memcpy(a, &fam, 2); memcpy(a + 2, &port, 2);
        *len = 16;
    } else if (af == WS_AF_INET6) {
        if (*len < 28) { *len = 28; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        BYTE *a = (BYTE *)out; memset(a, 0, 28);
        USHORT port = 0; ULONG scope = 0;
        if (tt_ipv6_parse_ex_a(str, a + 8, &scope, &port)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        USHORT fam = WS_AF_INET6; memcpy(a, &fam, 2); memcpy(a + 2, &port, 2); memcpy(a + 24, &scope, 4);
        *len = 28;
    } else { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    set_wsa(0);
    return 0;
}
static WINAPI int tt_WSAStringToAddressW(const WCHAR *str, int af, void *info, void *out, int *len)
{
    if (not_started()) return SOCKET_ERROR;
    if (!out || !len) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!str) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    tt::A8 s(str);   /* Windows converts with the ANSI code page */
    return tt_WSAStringToAddressA(s.c_str(), af, info, out, len);
}

/* ------------------------------------------------------------------ Winsock 1.1 leftovers, A variants, wsock32 */

/* Blocking hooks exist for Winsock 1.1 callers only (WSAStartup agreed on 1.x); 2.x callers get
 * WSAEOPNOTSUPP. Titania's blocking calls wait in the kernel and never call the hook. */
static WINAPI BOOL tt_default_blocking_hook(void)
{
    alignas(8) char m[64];   /* MSG */
    auto peek = (BOOL (WINAPI *)(void *, HWND, UINT, UINT, UINT))tt_builtin_lookup("user32", "PeekMessageA");
    if (!peek(m, nullptr, 0, 0, 1 /* PM_REMOVE */)) return FALSE;
    ((BOOL (WINAPI *)(const void *))tt_builtin_lookup("user32", "TranslateMessage"))(m);
    ((LRESULT (WINAPI *)(const void *))tt_builtin_lookup("user32", "DispatchMessageA"))(m);
    return TRUE;
}
static WINAPI FARPROC tt_WSASetBlockingHook(FARPROC f)
{
    if (not_started()) return nullptr;
    if (winsock2_caller()) { set_wsa(WSAEOPNOTSUPP); return nullptr; }
    if (!f) { set_wsa(WSAEFAULT); return nullptr; }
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
    if (!in_blocking) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }   /* no blocking call is running a hook */
    cancel_blocking = true;
    return 0;
}
static WINAPI BOOL tt_WSAIsBlocking(void) { return in_blocking; }
static WINAPI int tt_WSApSetPostRoutine(void *routine) { (void)routine; return 0; }   /* WOW's message post hook: messages go to PostMessage */
static WINAPI int tt_WEP(void) { return 0; }

/* WSAHtonl & co. check the socket like Windows (its provider defines the byte order) */
static int wsa_swap_check(SOCKET s, const void *out)
{
    sref r; if (!r.get(s)) return SOCKET_ERROR;
    if (!out) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    return 0;
}
static WINAPI int tt_WSAHtonl(SOCKET s, ULONG v, ULONG *o) { if (wsa_swap_check(s, o)) return SOCKET_ERROR; *o = __builtin_bswap32(v); return 0; }
static WINAPI int tt_WSANtohl(SOCKET s, ULONG v, ULONG *o) { if (wsa_swap_check(s, o)) return SOCKET_ERROR; *o = __builtin_bswap32(v); return 0; }

static WINAPI int tt_GetNameInfoW(const void *sa, int salen, WCHAR *host, DWORD hl, WCHAR *serv, DWORD sl, int flags)
{
    if (not_started()) return WSANOTINITIALISED;
    char h[NI_MAXHOST], sv[NI_MAXSERV];
    int r = tt_getnameinfo(sa, salen, host ? h : nullptr, host ? (DWORD)sizeof h : 0, serv ? sv : nullptr, serv ? (DWORD)sizeof sv : 0, flags);
    if (r) return r;
    if (host && tt_utf8_to_utf16(h, -1, host, (int)hl) <= 0 && hl) { set_wsa(WSAEFAULT); return WSAEFAULT; }
    if (serv && tt_utf8_to_utf16(sv, -1, serv, (int)sl) <= 0 && sl) { set_wsa(WSAEFAULT); return WSAEFAULT; }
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
    if (not_started()) return SOCKET_ERROR;
    WSAPROTOCOL_INFOW_ w[4]; DWORD wl = sizeof w;
    int n = fill_protocols(protos, w, &wl);
    if (n < 0) return n;
    if (!len) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    DWORD need = (DWORD)(n * WSAPROTOCOL_INFOA_SIZE);
    if (!buf || *len < need) { *len = need; set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
    for (int i = 0; i < n; i++) protocol_w_to_a(&w[i], buf + i * WSAPROTOCOL_INFOA_SIZE);
    return n;
}
static WINAPI int tt_WSADuplicateSocketA(SOCKET h, DWORD pid, char *info)
{
    WSAPROTOCOL_INFOW_ w;
    if (!info) { sref r; if (!r.get(h)) return SOCKET_ERROR; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (tt_WSADuplicateSocketW(h, pid, &w)) return SOCKET_ERROR;
    protocol_w_to_a(&w, info);
    return 0;
}

/* TCP and UDP carry no disconnect data: these are shutdown() */
static WINAPI int tt_WSASendDisconnect(SOCKET h, WSABUF *data) { (void)data; sref r; if (!r.get(h)) return SOCKET_ERROR; return shutdown(r.fd, SHUT_WR) ? fail() : 0; }
static WINAPI int tt_WSARecvDisconnect(SOCKET h, WSABUF *data)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (shutdown(r.fd, SHUT_RD)) return fail();
    if (data) data->len = 0;
    return 0;
}

/* WSAConnectByName: resolve, then try each address until one connects within the timeout */
static BOOL connect_by_name(SOCKET h, const char *node, const char *service, DWORD *llen, void *laddr, DWORD *rlen, void *raddr, const WS_TIMEVAL *tv, void *reserved)
{
    sref r; if (!r.get(h)) return FALSE;
    if (!node || !service || reserved) { set_wsa(WSAEINVAL); return FALSE; }
    if (r.s->state == ST_CONNECTED) { set_wsa(WSAEISCONN); return FALSE; }
    addrinfo hints = {}, *res = nullptr;
    hints.ai_family = r.s->family; hints.ai_socktype = r.s->type;
    int g = host_getaddrinfo(node, service, &hints, &res);
    if (g) { set_wsa(eai_to_wsa(g)); return FALSE; }
    int ms = tv ? (int)(tv->tv_sec * 1000 + tv->tv_usec / 1000) : -1;
    int err = WSAEHOSTUNREACH;
    bool ok = false;
    for (addrinfo *a = res; a && !ok; a = a->ai_next) {
        int rc;
        do rc = connect(r.fd, a->ai_addr, a->ai_addrlen); while (rc < 0 && errno == EINTR);
        if (rc && errno == EINPROGRESS) {
            pollfd p = { r.fd, POLLOUT, 0 };
            do rc = poll(&p, 1, ms); while (rc < 0 && errno == EINTR);
            if (rc == 0) { err = WSAETIMEDOUT; break; }
            int e = 0; socklen_t l = sizeof e; getsockopt(r.fd, SOL_SOCKET, SO_ERROR, &e, &l);
            if (e) { err = errno_to_wsa(e); continue; }
            rc = 0;
        }
        if (rc) { err = errno_to_wsa(errno); continue; }
        ok = true;
        if (raddr && rlen) { sockaddr_storage ss = {}; memcpy(&ss, a->ai_addr, a->ai_addrlen); int n = (int)*rlen; addr_out(&ss, a->ai_addrlen, raddr, &n); *rlen = (DWORD)n; }
    }
    freeaddrinfo(res);
    if (!ok) { set_wsa(err); return FALSE; }
    set_connected(r.s);
    if (laddr && llen) { sockaddr_storage ss; socklen_t sl = sizeof ss; getsockname(r.fd, (sockaddr *)&ss, &sl); int n = (int)*llen; addr_out(&ss, sl, laddr, &n); *llen = (DWORD)n; }
    return TRUE;
}
static WINAPI BOOL tt_WSAConnectByNameA(SOCKET h, const char *node, const char *service, DWORD *llen, void *laddr, DWORD *rlen, void *raddr, const WS_TIMEVAL *tv, void *reserved)
{ return connect_by_name(h, node, service, llen, laddr, rlen, raddr, tv, reserved); }
static WINAPI BOOL tt_WSAConnectByNameW(SOCKET h, const WCHAR *node, const WCHAR *service, DWORD *llen, void *laddr, DWORD *rlen, void *raddr, const WS_TIMEVAL *tv, void *reserved)
{
    if (!node || !service) return connect_by_name(h, nullptr, nullptr, llen, laddr, rlen, raddr, tv, reserved);
    tt::U8 n(node), s(service);
    return connect_by_name(h, n.c_str(), s.c_str(), llen, laddr, rlen, raddr, tv, reserved);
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
static WINAPI ULONG tt_inet_network(const char *s) { ULONG a = s ? tt_inet_addr(s) : 0xFFFFFFFFu; return a == 0xFFFFFFFFu ? a : __builtin_bswap32(a); }
static WINAPI void *tt_getnetbyname(const char *name) { set_wsa(name ? WSANO_DATA : WSAEFAULT); return nullptr; }   /* Windows has no networks database */
static WINAPI void tt_s_perror(const char *msg, void *unused)
{
    (void)unused;
    fprintf(stderr, "%s: Winsock error %d\n", msg ? msg : "", wsa_error);
}
static WINAPI SOCKET tt_rresvport(int *port)
{
    if (!port) { set_wsa(WSAEFAULT); return INVALID_SOCKET; }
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
/* the r-commands need a reserved source port and rshd/rexecd on the peer: not offered */
static WINAPI SOCKET tt_rcmd(char **host, USHORT port, const char *lu, const char *ru, const char *cmd, int *fd2) { (void)host; (void)port; (void)lu; (void)ru; (void)cmd; (void)fd2; set_wsa(WSAEOPNOTSUPP); return INVALID_SOCKET; }
static WINAPI SOCKET tt_rexec(char **host, int port, const char *user, const char *pw, const char *cmd, int *fd2) { (void)host; (void)port; (void)user; (void)pw; (void)cmd; (void)fd2; set_wsa(WSAEOPNOTSUPP); return INVALID_SOCKET; }
static WINAPI int tt_sethostname(const char *name, int len) { (void)name; (void)len; set_wsa(WSAEOPNOTSUPP); return SOCKET_ERROR; }
static WINAPI int tt_dn_expand(const unsigned char *msg, const unsigned char *eom, const unsigned char *src, char *dst, int len)
{
    if (!msg || !eom || !src || !dst) { set_wsa(WSAEFAULT); return -1; }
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
    if (!name || !g) { set_wsa(ERROR_INVALID_PARAMETER_); return SOCKET_ERROR; }
    struct servent se, *res = nullptr; char tmp[4096];
    int kind = 9;
    getservbyname_r(name, "tcp", &se, tmp, sizeof tmp, &res);
    if (!res) { kind = 10; getservbyname_r(name, "udp", &se, tmp, sizeof tmp, &res); }
    if (!res) { set_wsa(ERROR_SERVICE_DOES_NOT_EXIST_); return SOCKET_ERROR; }
    memset(g, 0, sizeof *g);
    g->Data1 = ((uint32_t)kind << 16) | ntohs((uint16_t)res->s_port);
    memcpy(g->Data4, svcid_tail, 8);
    return 0;
}
static WINAPI int tt_GetTypeByNameA(const char *name, WS_GUID *g) { return type_by_name(name, g); }
static WINAPI int tt_GetTypeByNameW(const WCHAR *name, WS_GUID *g) { if (!name) return type_by_name(nullptr, g); tt::U8 n(name); return type_by_name(n.c_str(), g); }
static int name_by_type(const WS_GUID *g, std::string &out)
{
    int k = svcid_kind(g);
    if (k != 9 && k != 10) { set_wsa(ERROR_SERVICE_DOES_NOT_EXIST_); return SOCKET_ERROR; }
    struct servent se, *res = nullptr; char tmp[4096];
    getservbyport_r(htons((uint16_t)(g->Data1 & 0xFFFF)), k == 9 ? "tcp" : "udp", &se, tmp, sizeof tmp, &res);
    if (!res) { set_wsa(ERROR_SERVICE_DOES_NOT_EXIST_); return SOCKET_ERROR; }
    out = res->s_name;
    return 0;
}
static WINAPI int tt_GetNameByTypeA(const WS_GUID *g, char *name, DWORD len)
{
    std::string s;
    if (!name) { set_wsa(ERROR_INVALID_PARAMETER_); return SOCKET_ERROR; }
    if (name_by_type(g, s)) return SOCKET_ERROR;
    if (s.size() + 1 > len) { set_wsa(ERROR_INSUFFICIENT_BUFFER_); return SOCKET_ERROR; }
    memcpy(name, s.c_str(), s.size() + 1);
    return 0;
}
static WINAPI int tt_GetNameByTypeW(const WS_GUID *g, WCHAR *name, DWORD len)   /* len in bytes, as for the A form */
{
    std::string s;
    if (!name) { set_wsa(ERROR_INVALID_PARAMETER_); return SOCKET_ERROR; }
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
    if (!type || !len || async) { set_wsa(ERROR_INVALID_PARAMETER_); return SOCKET_ERROR; }
    if (ns != 0 && ns != 10 && ns != 11 && ns != 12) { set_wsa(ERROR_SERVICE_NOT_FOUND_); return SOCKET_ERROR; }   /* NS_DEFAULT, TCPIP_LOCAL/HOSTS, DNS */
    int kind = svcid_kind(type);
    if (!kind) { set_wsa(ERROR_SERVICE_NOT_FOUND_); return SOCKET_ERROR; }
    uint16_t port = kind == 0x2a8 ? 0 : (uint16_t)(type->Data1 & 0xFFFF);
    std::vector<std::pair<int, int>> kinds;   /* socket type, protocol */
    bool tcp = kind != 10, udp = kind == 10;
    if (protos) { tcp = udp = false; for (const int *p = protos; *p; p++) { if (*p == IPPROTO_TCP) tcp = true; if (*p == IPPROTO_UDP) udp = true; } }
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
        if (*alen >= w && (walias || alias)) memset(walias ? (void *)walias : (void *)alias, 0, w);
        *alen = w;
    }
    if (!buf || *len < need) { *len = need; set_wsa(ERROR_INSUFFICIENT_BUFFER_); return SOCKET_ERROR; }
    WS_CSADDR_INFO *ci = (WS_CSADDR_INFO *)buf;
    char *sa = (char *)(ci + n);
    size_t i = 0;
    for (auto &a : addrs)
        for (auto &k : kinds) {
            int l = (int)salen(a);
            char *loc = sa, *rem = sa + l; sa += 2 * l;
            sockaddr_storage any = {}; any.ss_family = a.ss_family;
            if (res_flags & 4) { if (a.ss_family == AF_INET6) ((sockaddr_in6 *)&any)->sin6_port = htons(port); else ((sockaddr_in *)&any)->sin_port = htons(port); }
            int ll = l, rl = l;
            addr_out(&any, (socklen_t)l, loc, &ll); addr_out(&a, (socklen_t)l, rem, &rl);
            ci[i] = { { loc, l }, { rem, l }, k.first, k.second };
            i++;
        }
    *len = need;
    return (int)n;
}
static WINAPI int tt_GetAddressByNameA(DWORD ns, WS_GUID *type, char *name, int *protos, DWORD res, void *async, void *buf, DWORD *len, char *alias, DWORD *alen)
{ return address_by_name(ns, type, name, protos, res, async, buf, len, nullptr, alias, alen); }
static WINAPI int tt_GetAddressByNameW(DWORD ns, WS_GUID *type, WCHAR *name, int *protos, DWORD res, void *async, void *buf, DWORD *len, WCHAR *alias, DWORD *alen)
{
    tt::U8 n(name ? name : (const WCHAR *)u"");
    return address_by_name(ns, type, name ? n.c_str() : nullptr, protos, res, async, buf, len, alias ? alias : nullptr, nullptr, alen);
}
/* no services are registered (WSASetService has nowhere to store them) */
static WINAPI int tt_GetServiceA(DWORD ns, WS_GUID *g, char *name, DWORD props, void *buf, DWORD *len, void *async)
{ (void)ns; (void)g; (void)name; (void)props; (void)buf; (void)len; (void)async; set_wsa(ERROR_SERVICE_NOT_FOUND_); return SOCKET_ERROR; }
static WINAPI int tt_GetServiceW(DWORD ns, WS_GUID *g, WCHAR *name, DWORD props, void *buf, DWORD *len, void *async)
{ (void)ns; (void)g; (void)name; (void)props; (void)buf; (void)len; (void)async; set_wsa(ERROR_SERVICE_NOT_FOUND_); return SOCKET_ERROR; }
static WINAPI int tt_SetServiceA(DWORD ns, DWORD op, DWORD flags, void *info, void *async, DWORD *status)
{ (void)ns; (void)op; (void)flags; (void)info; (void)async; if (status) *status = 0; set_wsa(ERROR_NOT_SUPPORTED_); return SOCKET_ERROR; }
static WINAPI int tt_SetServiceW(DWORD ns, DWORD op, DWORD flags, void *info, void *async, DWORD *status)
{ (void)ns; (void)op; (void)flags; (void)info; (void)async; if (status) *status = 0; set_wsa(ERROR_NOT_SUPPORTED_); return SOCKET_ERROR; }
static WINAPI int tt_NPLoadNameSpaces(DWORD *ver, LONG *buf, DWORD *len) { (void)ver; (void)buf; (void)len; return 0; }   /* no name spaces */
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
static bool guid_eq(const WS_GUID *a, const WS_GUID &b) { return a && !memcmp(a, &b, sizeof b); }

typedef struct { DWORD dwSize; void *lpszServiceInstanceName; WS_GUID *lpServiceClassId; void *lpVersion; void *lpszComment; DWORD dwNameSpace;
                 WS_GUID *lpNSProviderId; void *lpszContext; DWORD dwNumberOfProtocols; void *lpafpProtocols; void *lpszQueryString;
                 DWORD dwNumberOfCsAddrs; WS_CSADDR_INFO *lpcsaBuffer; DWORD dwOutputFlags; struct WS_BLOB *lpBlob; } WS_QUERYSET;
TT_ASSERT64(sizeof(WS_QUERYSET) == 120, "WSAQUERYSET layout");
struct WS_BLOB { ULONG cbSize; BYTE *pBlobData; };
namespace {
struct rnr_result { std::string name; WS_GUID cls; DWORD ns; std::vector<sockaddr_storage> addrs; std::vector<char> blob; };
struct rnr_lookup { uint32_t magic = 0x524e5221; DWORD flags = 0; std::vector<rnr_result> results; size_t next = 0; };
std::vector<rnr_lookup *> rnr_live;
pthread_mutex_t rnr_lock = PTHREAD_MUTEX_INITIALIZER;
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
static int rnr_begin(const WS_QUERYSET *q, const std::string &inst, DWORD flags, HANDLE *out)
{
    if (!q || !out) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (q->dwSize < sizeof(WS_QUERYSET)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    DWORD ns = q->dwNameSpace;
    rnr_lookup *l = new rnr_lookup();
    l->flags = flags;
    const WS_GUID *cls = q->lpServiceClassId ? q->lpServiceClassId : &nla_service_class;   /* no class: the network list (Windows) */
    if (guid_eq(cls, nla_service_class) && (ns == NS_ALL || ns == NS_NLA)) {
        ifaddrs *ifs = nullptr;
        if (!getifaddrs(&ifs)) {
            std::vector<std::string> seen;
            for (ifaddrs *i = ifs; i; i = i->ifa_next) {
                if (!i->ifa_addr || (i->ifa_flags & IFF_LOOPBACK) || !(i->ifa_flags & IFF_UP) || (i->ifa_addr->sa_family != AF_INET && i->ifa_addr->sa_family != AF_INET6)) continue;
                bool dup = false; for (auto &s : seen) if (s == i->ifa_name) dup = true;
                if (dup) continue;
                seen.push_back(i->ifa_name);
                rnr_result r; r.name = i->ifa_name; r.cls = nla_service_class; r.ns = NS_NLA;
                /* NLA_BLOB: { header { type, dwSize, nextOffset }, data } -- NLA_INTERFACE then NLA_CONNECTIVITY */
                std::string an = i->ifa_name;
                size_t s1 = 12 + 8 + an.size() + 1; s1 = (s1 + 7) & ~(size_t)7;
                size_t s2 = 12 + 8;
                r.blob.assign(s1 + s2, 0);
                DWORD *h1 = (DWORD *)r.blob.data();
                h1[0] = 1 /* NLA_INTERFACE */; h1[1] = (DWORD)s1; h1[2] = (DWORD)s1;
                h1[3] = 6 /* dwType: ethernet */; h1[4] = 1000000; /* dwSpeed, kbit */
                memcpy(r.blob.data() + 20, an.c_str(), an.size() + 1);
                DWORD *h2 = (DWORD *)(r.blob.data() + s1);
                h2[0] = 4 /* NLA_CONNECTIVITY */; h2[1] = (DWORD)s2; h2[2] = 0;
                h2[3] = 2 /* NLA_NETWORK_UNMANAGED */; h2[4] = 0 /* NLA_INTERNET_UNKNOWN */;
                l->results.push_back(r);
            }
            freeifaddrs(ifs);
        }
    } else if ((guid_eq(cls, svcid_hostname) || guid_eq(cls, svcid_inet_hostaddrbyname) || guid_eq(cls, svcid_inet_hostaddrbyinetstring)) && (ns == NS_ALL || ns == NS_DNS)) {
        char host[256] = "";
        std::string name = inst;
        if (name.empty()) { gethostname(host, sizeof host); name = host; }
        addrinfo h = {}, *res = nullptr;
        h.ai_family = AF_UNSPEC; h.ai_socktype = SOCK_STREAM; h.ai_flags = AI_CANONNAME;
        if (guid_eq(cls, svcid_inet_hostaddrbyinetstring)) h.ai_flags |= AI_NUMERICHOST;
        int g = host_getaddrinfo(name.c_str(), nullptr, &h, &res);
        if (g) { delete l; set_wsa(g == EAI_NONAME ? WSAHOST_NOT_FOUND : eai_to_wsa(g)); return SOCKET_ERROR; }
        rnr_result r; r.cls = *cls; r.ns = NS_DNS;
        r.name = res->ai_canonname ? res->ai_canonname : name;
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
    { tt::ScopedLock lk(rnr_lock); rnr_live.push_back(l); }
    *out = (HANDLE)l;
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
    tt::ScopedLock lk(rnr_lock);
    rnr_lookup *l = rnr_get(h);
    if (!l) { set_wsa(WSA_INVALID_HANDLE); return SOCKET_ERROR; }
    if (!len) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (l->next >= l->results.size()) { set_wsa(WSA_E_NO_MORE); return SOCKET_ERROR; }
    DWORD f = flags ? flags : l->flags;
    const rnr_result &r = l->results[l->next];
    size_t need = rnr_layout(r, f, nullptr, wide);
    if (!res || *len < need) {
        if (flags & LUP_FLUSHPREVIOUS) { l->next++; set_wsa(WSA_E_NO_MORE); return SOCKET_ERROR; }   /* the one that did not fit is skipped */
        *len = (DWORD)need; set_wsa(WSAEFAULT); return SOCKET_ERROR;
    }
    memset(res, 0, need);
    rnr_layout(r, f, (char *)res, wide);
    l->next++;
    return 0;
}
static WINAPI int tt_WSALookupServiceBeginW(WS_QUERYSET *q, DWORD flags, HANDLE *h)
{
    if (not_started()) return SOCKET_ERROR;
    if (h) *h = nullptr;
    std::string inst;
    if (q && q->dwSize >= sizeof *q && q->lpszServiceInstanceName) { tt::U8 n((const WCHAR *)q->lpszServiceInstanceName); inst = n.c_str(); }
    return rnr_begin(q, inst, flags, h);
}
static WINAPI int tt_WSALookupServiceBeginA(WS_QUERYSET *q, DWORD flags, HANDLE *h)
{
    if (not_started()) return SOCKET_ERROR;
    if (h) *h = nullptr;
    std::string inst;
    if (q && q->dwSize >= sizeof *q && q->lpszServiceInstanceName) inst = (const char *)q->lpszServiceInstanceName;
    return rnr_begin(q, inst, flags, h);
}
static WINAPI int tt_WSALookupServiceNextW(HANDLE h, DWORD flags, DWORD *len, void *res) { return rnr_next(h, flags, len, res, true); }
static WINAPI int tt_WSALookupServiceNextA(HANDLE h, DWORD flags, DWORD *len, void *res) { return rnr_next(h, flags, len, res, false); }
static WINAPI int tt_WSALookupServiceEnd(HANDLE h)
{
    tt::ScopedLock lk(rnr_lock);
    for (size_t i = 0; i < rnr_live.size(); i++)
        if ((HANDLE)rnr_live[i] == h) { delete rnr_live[i]; rnr_live.erase(rnr_live.begin() + (long)i); return 0; }
    set_wsa(WSA_INVALID_HANDLE);
    return SOCKET_ERROR;
}
/* WSANSPIoctl(SIO_NSP_NOTIFY_CHANGE): the lookup's results changed -- for NLA, an address change */
typedef struct { int Type; union { struct { WSAOV *lpOverlapped; } Event; struct { WSAOV *lpOverlapped; void *lpfnCompletionProc; } Apc;
                                  struct { WSAOV *lpOverlapped; HWND hWnd; UINT uMsg; WPARAM context; } WindowMessage; struct { WSAOV *lpOverlapped; HANDLE hPort; ULONG_PTR Key; } Port; } Parameters; } WS_COMPLETION;
static WINAPI int tt_WSANSPIoctl(HANDLE h, DWORD code, void *in, DWORD inl, void *out, DWORD outl, DWORD *ret, WS_COMPLETION *c)
{
    (void)in; (void)inl; (void)out; (void)outl;
    { tt::ScopedLock lk(rnr_lock); if (!rnr_get(h)) { set_wsa(WSA_INVALID_HANDLE); return SOCKET_ERROR; } }
    if (code != 0x88000019 /* SIO_NSP_NOTIFY_CHANGE */) { set_wsa(WSAEOPNOTSUPP); return SOCKET_ERROR; }
    if (ret) *ret = 0;
    auto notify = (DWORD (WINAPI *)(HANDLE *, WSAOV *))tt_builtin_lookup("iphlpapi", "NotifyAddrChange");
    if (!c || c->Type == 0 /* NSP_NOTIFY_IMMEDIATELY */) {   /* blocks until a change */
        DWORD r = notify(nullptr, nullptr);
        if (r) { set_wsa((int)r); return SOCKET_ERROR; }
        return 0;
    }
    if (c->Type != 2 /* NSP_NOTIFY_EVENT */ || !c->Parameters.Event.lpOverlapped) { set_wsa(WSAEOPNOTSUPP); return SOCKET_ERROR; }
    HANDLE hh = nullptr;
    DWORD r = notify(&hh, c->Parameters.Event.lpOverlapped);
    if (r != WSA_IO_PENDING) { set_wsa((int)r); return SOCKET_ERROR; }
    set_wsa(WSA_IO_PENDING);
    return SOCKET_ERROR;
}
/* WSANAMESPACE_INFO(W/A): the two providers */
typedef struct { WS_GUID NSProviderId; DWORD dwNameSpace; BOOL fActive; DWORD dwVersion; void *lpszIdentifier; } WS_NSINFO;
static int enum_ns(DWORD *len, void *buf, bool wide)
{
    if (!len) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    static const struct { const WS_GUID *id; DWORD ns; const char *name; } p[2] = { { &ns_dns_provider, NS_DNS, "Tcpip" }, { &ns_nla_provider, NS_NLA, "Network Location Awareness Legacy" } };
    size_t need = 2 * sizeof(WS_NSINFO);
    for (auto &x : p) need += (strlen(x.name) + 1) * (wide ? 2 : 1);
    if (!buf || *len < need) { *len = (DWORD)need; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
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
static WINAPI int tt_WSASetServiceW(void *q, int op, DWORD flags) { (void)op; (void)flags; set_wsa(q ? WSAEOPNOTSUPP : WSAEFAULT); return SOCKET_ERROR; }
static WINAPI int tt_WSASetServiceA(void *q, int op, DWORD flags) { return tt_WSASetServiceW(q, op, flags); }

/* ------------------------------------------------------------------ catalogue administration, service classes, the rest */

/* Installing or reordering providers and name spaces changes the machine's Winsock catalogue:
 * administrators only on Windows, and nothing a program can do here; Titania's catalogue is fixed. */
static int wsc_denied(int *err) { if (err) *err = WSAEACCES; set_wsa(WSAEACCES); return SOCKET_ERROR; }
static WINAPI int tt_WSCDeinstallProvider(WS_GUID *id, int *err) { if (!id) { if (err) *err = WSAEFAULT; return SOCKET_ERROR; } return wsc_denied(err); }
static WINAPI int tt_WSCInstallProvider(WS_GUID *id, const WCHAR *path, void *info, DWORD n, int *err) { if (!id || !path || !info || !n) { if (err) *err = WSAEFAULT; return SOCKET_ERROR; } return wsc_denied(err); }
static WINAPI int tt_WSCInstallProvider64_32(WS_GUID *id, const WCHAR *path, void *info, DWORD n, int *err) { return tt_WSCInstallProvider(id, path, info, n, err); }
static WINAPI int tt_WSCInstallNameSpace(WCHAR *ident, WCHAR *path, DWORD ns, DWORD ver, WS_GUID *id) { (void)ns; (void)ver; if (!ident || !path || !id) { set_wsa(WSAEFAULT); return SOCKET_ERROR; } return wsc_denied(nullptr); }
static WINAPI int tt_WSCUnInstallNameSpace(WS_GUID *id) { if (!id) { set_wsa(WSAEFAULT); return SOCKET_ERROR; } return wsc_denied(nullptr); }
static WINAPI int tt_WSCEnableNSProvider(WS_GUID *id, BOOL enable) { (void)enable; if (!id) { set_wsa(WSAEFAULT); return SOCKET_ERROR; } return wsc_denied(nullptr); }
static WINAPI int tt_WSCWriteProviderOrder(DWORD *entries, DWORD n) { if (!entries || !n) return WSAEINVAL; return WSAEACCES; }
static WINAPI int tt_WSCSetApplicationCategory(const WCHAR *path, DWORD pl, const WCHAR *extra, DWORD el, DWORD perm, DWORD *prev, int *err)
{ (void)pl; (void)extra; (void)el; (void)perm; if (prev) *prev = 0; if (!path) { if (err) *err = WSAEINVAL; return SOCKET_ERROR; } return wsc_denied(err); }
/* no application has an LSP category: every program sees the base providers */
static WINAPI int tt_WSCGetApplicationCategory(const WCHAR *path, DWORD pl, const WCHAR *extra, DWORD el, DWORD *cat, int *err)
{
    (void)pl; (void)extra; (void)el;
    if (!path || !cat) { if (err) *err = WSAEINVAL; set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    *cat = 0;
    return 0;
}
static WINAPI int tt_WSCEnumProtocols32(int *protos, WSAPROTOCOL_INFOW_ *buf, DWORD *len, int *err) { return tt_WSCEnumProtocols(protos, buf, len, err); }
/* WSCGetProviderInfo: ProviderInfoLspCategories (a DWORD, 0 for base providers) and ProviderInfoAudit */
static WINAPI int tt_WSCGetProviderInfo(WS_GUID *id, int type, BYTE *info, size_t *size, DWORD flags, int *err)
{
    static const WS_GUID msafd = { 0xE70F1AA0, 0xAB8B, 0x11CF, { 0x8C, 0xA3, 0x00, 0x80, 0x5F, 0x48, 0xA1, 0x92 } };
    if (!id || !size || flags) { if (err) *err = WSAEINVAL; return SOCKET_ERROR; }
    if (!guid_eq(id, msafd)) { if (err) *err = WSAEINVAL; return SOCKET_ERROR; }
    size_t need = type == 0 ? sizeof(DWORD) : type == 1 ? 8 + sizeof(void *) : 0;
    if (!need) { if (err) *err = WSAEINVAL; return SOCKET_ERROR; }
    if (!info || *size < need) { *size = need; if (err) *err = WSAEFAULT; return SOCKET_ERROR; }
    memset(info, 0, need);
    *size = need;
    return 0;
}

/* service classes: the SVCID_TCP/SVCID_UDP port classes come from the services database; installing
 * new classes needs the (administrator) registry */
static WINAPI int tt_WSAInstallServiceClassW(void *info) { if (!info) { set_wsa(WSAEINVAL); return SOCKET_ERROR; } set_wsa(WSAEACCES); return SOCKET_ERROR; }
static WINAPI int tt_WSAInstallServiceClassA(void *info) { return tt_WSAInstallServiceClassW(info); }
static WINAPI int tt_WSARemoveServiceClass(WS_GUID *id) { if (!id) { set_wsa(WSAEINVAL); return SOCKET_ERROR; } set_wsa(WSATYPE_NOT_FOUND); return SOCKET_ERROR; }
static int class_name(const WS_GUID *id, DWORD *len, void *name, bool wide)
{
    if (!id || !len) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    std::string s;
    if (guid_eq(id, svcid_hostname) || guid_eq(id, svcid_inet_hostaddrbyname)) s = "HostName";
    else if (guid_eq(id, nla_service_class)) s = "NLA";
    else { int k = svcid_kind(id); if ((k != 9 && k != 10) || name_by_type(id, s)) { set_wsa(WSATYPE_NOT_FOUND); return SOCKET_ERROR; } }
    DWORD need = (DWORD)((s.size() + 1) * (wide ? 2 : 1));
    if (!name || *len < need) { *len = need; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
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
    if (!guid_eq(prov, ns_dns_provider) && !guid_eq(prov, ns_nla_provider)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    DWORD nl = 0;
    if (class_name(id, &nl, nullptr, wide) && wsa_error != WSAEFAULT) return SOCKET_ERROR;
    DWORD need = (DWORD)(2 * sizeof(void *) + 2 * sizeof(void *) + sizeof(WS_GUID)) + nl;
    if (!buf || *len < need) { *len = need; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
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

/* WSAProviderConfigChange: the catalogue never changes here; the first call makes the handle,
 * later ones wait (overlapped: stay pending) for a change that does not come */
static WINAPI int tt_WSAProviderConfigChange(HANDLE *h, WSAOV *ov, void *cb)
{
    (void)cb;
    if (!h) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!*h) { *h = tt_WSACreateEvent(); return *h ? 0 : (set_wsa(WSAENOBUFS), SOCKET_ERROR); }
    if (ov) { ov->InternalHigh = 0; __atomic_store_n(&ov->Internal, (ULONG_PTR)S_PENDING, __ATOMIC_RELEASE); set_wsa(WSA_IO_PENDING); return SOCKET_ERROR; }
    k32<DWORD (WINAPI *)(HANDLE, DWORD, BOOL)>("WaitForSingleObjectEx")(*h, 0xFFFFFFFF, TRUE);   /* alertable: an APC ends it */
    set_wsa(WSAEINTR);
    return SOCKET_ERROR;
}
/* WPUCompleteOverlappedRequest: a layered provider completes an overlapped operation on a socket */
static WINAPI int tt_WPUCompleteOverlappedRequest(SOCKET s, WSAOV *ov, DWORD err, DWORD bytes, int *perr)
{
    sref r;
    if (!r.get(s)) { if (perr) *perr = WSAENOTSOCK; return SOCKET_ERROR; }
    if (!ov) { if (perr) *perr = WSAEFAULT; return SOCKET_ERROR; }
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
template <class F> F iphlp(const char *n) { return (F)tt_builtin_lookup("iphlpapi", n); }
/* an iphlpapi table getter's whole result (DWORD count first), or empty */
std::vector<char> ip_table(const char *fn, bool order = false)
{
    auto get = iphlp<DWORD (WINAPI *)(void *, ULONG *, BOOL)>(fn);
    std::vector<char> t;
    ULONG size = 0;
    for (int tries = 0; tries < 4; tries++) {
        DWORD r = get(t.empty() ? nullptr : t.data(), &size, order);
        if (r == 0 && !t.empty()) return t;
        if (r != ERROR_INSUFFICIENT_BUFFER_) break;
        t.assign(size, 0);
    }
    return {};
}
}
static WINAPI DWORD tt_WsControl(DWORD proto, DWORD action, void *req, DWORD *reqlen, void *resp, DWORD *resplen)
{
    if (proto != IPPROTO_TCP || !req) return ERROR_INVALID_PARAMETER_;
    if (!reqlen || *reqlen < sizeof(tdi_id)) return ERROR_INVALID_ACCESS_;
    if (!resp) return ERROR_INVALID_PARAMETER_;
    const tdi_id *q = (const tdi_id *)req;
    if (q->type != 0x100 /* INFO_TYPE_PROVIDER */) return ERROR_INVALID_PARAMETER_;
    if (action != 0 /* WSCNTL_TCPIP_QUERY_INFO */) return ERROR_NOT_SUPPORTED_;
    if (q->cls != 0x100 && q->cls != 0x200) return ERROR_BAD_ENVIRONMENT_;   /* INFO_CLASS_GENERIC, INFO_CLASS_PROTOCOL */
    if (!resplen) return ERROR_BAD_ENVIRONMENT_;
    bool generic = q->cls == 0x100;
    auto put = [&](const void *p, size_t n) -> DWORD {
        if (*resplen < n) return ERROR_LOCK_VIOLATION_;
        memcpy(resp, p, n); *resplen = (DWORD)n;
        return 0;
    };
    enum { CO_TL = 0x400, CL_TL = 0x401, AT = 0x280, CL_NL = 0x301, IF = 0x200, ER = 0x380 };
    switch (q->id) {
    case 0: {   /* ENTITY_LIST_ID: IF and CL_NL per interface; TCP, UDP, ARP and ICMP echo once */
        if (!generic) return ERROR_BAD_ENVIRONMENT_;
        std::vector<char> t = ip_table("GetIfTable");
        if (t.empty()) return ERROR_NOT_ENOUGH_MEMORY_;
        DWORD n = *(DWORD *)t.data();
        std::vector<ULONG> e;
        for (DWORD i = 0; i < n; i++) {
            DWORD idx; memcpy(&idx, t.data() + 4 + i * 860 + 512, 4);   /* MIB_IFROW.dwIndex */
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
            if (iphlp<DWORD (WINAPI *)(void *)>("GetIfEntry")(row)) return ERROR_INVALID_PARAMETER_;
            DWORD dl; memcpy(&dl, row + 600, 4);   /* the IFEntry: MIB_IFROW from dwIndex, with dwDescrLen bytes of description */
            return put(row + 512, 92 + dl);
        }
        case AT: {
            if (generic) { ULONG v = 0x280 /* AT_ARP */; return put(&v, 4); }
            std::vector<char> t = ip_table("GetIpNetTable");
            ULONG v[2] = { t.empty() ? 0 : *(ULONG *)t.data(), 0 };
            if (!t.empty() && v[0]) memcpy(&v[1], t.data() + 4, 4);   /* the first entry's interface */
            return put(v, sizeof v);
        }
        case CL_NL: {
            if (generic) { ULONG v = 0x303 /* CL_NL_IP */; return put(&v, 4); }
            DWORD st[23];
            iphlp<DWORD (WINAPI *)(void *)>("GetIpStatistics")(st);
            return put(st, sizeof st);
        }
        case CL_TL: {
            if (generic) { ULONG v = 0x403 /* CL_TL_UDP */; return put(&v, 4); }
            DWORD st[5];
            iphlp<DWORD (WINAPI *)(void *)>("GetUdpStatistics")(st);
            return put(st, sizeof st);
        }
        case CO_TL: {
            if (generic) { ULONG v = 0x404 /* CO_TL_TCP */; return put(&v, 4); }
            DWORD st[15];
            iphlp<DWORD (WINAPI *)(void *)>("GetTcpStatistics")(st);
            return put(st, sizeof st);
        }
        case ER: { if (generic) { ULONG v = 0x380 /* ER_ICMP */; return put(&v, 4); } return ERROR_BAD_ENVIRONMENT_; }
        }
        return ERROR_BAD_ENVIRONMENT_;
    case 0x101: {   /* IP_MIB_TABLE_ENTRY_ID: route table (IPRouteEntry), ARP table, TCP connections (host-order ports) */
        if (q->entity == CL_NL) {
            std::vector<char> t = ip_table("GetIpForwardTable");
            DWORD n = t.empty() ? 0 : *(DWORD *)t.data();
            std::vector<ULONG> out(n * 12, 0);
            for (DWORD i = 0; i < n; i++) {
                const DWORD *f = (const DWORD *)(t.data() + 4) + i * 14;   /* MIB_IPFORWARDROW */
                ULONG *o = &out[i * 12];
                o[0] = f[0]; o[1] = f[4]; o[2] = f[9]; o[6] = f[3]; o[10] = f[1];   /* addr, index, metric, gateway, mask */
            }
            return put(out.data(), out.size() * sizeof(ULONG));
        }
        if (q->entity == AT) {
            std::vector<char> t = ip_table("GetIpNetTable");
            DWORD n = t.empty() ? 0 : *(DWORD *)t.data();
            return put(t.empty() ? "" : t.data() + 4, n * 24);
        }
        if (q->entity == CO_TL) {
            std::vector<char> t = ip_table("GetTcpTable");
            DWORD n = t.empty() ? 0 : *(DWORD *)t.data();
            DWORD *r = t.empty() ? nullptr : (DWORD *)(t.data() + 4);
            for (DWORD i = 0; i < n; i++) { r[i * 5 + 2] = ntohs((uint16_t)r[i * 5 + 2]); r[i * 5 + 4] = ntohs((uint16_t)r[i * 5 + 4]); }
            return put(r ? (void *)r : (void *)"", n * 20);
        }
        return ERROR_BAD_ENVIRONMENT_;
    }
    case 0x102: {   /* IP_MIB_ADDRTABLE_ENTRY_ID: the addresses (MIB_IPADDRROW) */
        std::vector<char> t = ip_table("GetIpAddrTable");
        DWORD n = t.empty() ? 0 : *(DWORD *)t.data();
        if (*resplen < 24) return ERROR_LOCK_VIOLATION_;
        if (*resplen < n * 24) n = *resplen / 24;   /* what fits */
        return put(t.empty() ? "" : t.data() + 4, n * 24);
    }
    }
    return ERROR_BAD_ENVIRONMENT_;
}
/* PROTOCOL_INFO (EnumProtocols): the catalogue entries with the XP_* flags */
typedef struct { DWORD dwServiceFlags; INT iAddressFamily, iMaxSockAddr, iMinSockAddr, iSocketType, iProtocol; DWORD dwMessageSize; void *lpProtocol; } WS_PROTOCOL_INFO;
static int enum_protocols(const int *protos, void *buf, DWORD *len, bool wide)
{
    if (!len) { set_wsa(ERROR_INVALID_PARAMETER_); return SOCKET_ERROR; }
    WSAPROTOCOL_INFOW_ w[4]; DWORD wl = sizeof w;
    int n = fill_protocols(protos, w, &wl);
    if (n < 0) return n;
    DWORD ssize = wide ? 256 * 2 : 256;
    DWORD need = (DWORD)n * (DWORD)(sizeof(WS_PROTOCOL_INFO) + ssize);
    if (!buf || *len < need) { *len = need; set_wsa(ERROR_INSUFFICIENT_BUFFER_); return SOCKET_ERROR; }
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

TT_EXPORTS("ws2_32", ws2_32,
    TT_X(WSAStartup), TT_X(WSACleanup), TT_X(WSAGetLastError), TT_X(WSASetLastError), TT_X(socket), TT_X(WSASocketW), TT_X(WSASocketA),
    TT_X(closesocket), TT_X(shutdown), TT_X(bind), TT_X(listen), TT_X(accept), TT_X(WSAAccept), TT_X(connect), TT_X(WSAConnect), TT_X(send), TT_X(recv), TT_X(sendto),
    TT_X(recvfrom), TT_X(getsockname), TT_X(getpeername), TT_X(setsockopt), TT_X(getsockopt), TT_X(ioctlsocket), TT_X(select),
    TT_X(__WSAFDIsSet), TT_X(WSAPoll), TT_X(WSASend), TT_X(WSARecv), TT_X(WSASendTo), TT_X(WSARecvFrom), TT_X(WSASendMsg), TT_X(WSAIoctl),
    TT_X(WSAGetOverlappedResult), TT_X(WSAEventSelect), TT_X(WSAAsyncSelect), TT_X(WSAEnumNetworkEvents), TT_X(WSACreateEvent), TT_X(WSACloseEvent),
    TT_X(WSASetEvent), TT_X(WSAResetEvent), TT_X(WSAWaitForMultipleEvents),
    TT_X(getaddrinfo), TT_X(freeaddrinfo), TT_X(GetAddrInfoW), TT_X(FreeAddrInfoW), TT_X(GetAddrInfoExW), TT_X(FreeAddrInfoExW),
    { "FreeAddrInfoEx", (void *)tt_FreeAddrInfoExW }, TT_X(GetAddrInfoExCancel), TT_X(GetAddrInfoExOverlappedResult), TT_X(GetAddrInfoExA),
    TT_X(getnameinfo), TT_X(gethostbyname), TT_X(gethostbyaddr), TT_X(gethostname), TT_X(GetHostNameW), TT_X(getservbyname), TT_X(getservbyport), TT_X(getprotobyname), TT_X(getprotobynumber),
    TT_X(WSAAsyncGetHostByName), TT_X(WSAAsyncGetHostByAddr), TT_X(WSAAsyncGetServByName), TT_X(WSAAsyncGetServByPort),
    TT_X(WSAAsyncGetProtoByName), TT_X(WSAAsyncGetProtoByNumber), TT_X(WSACancelAsyncRequest),
    TT_X(inet_addr), TT_X(inet_ntoa), TT_X(inet_pton), TT_X(inet_ntop), TT_X(InetPtonW), TT_X(InetNtopW), TT_X(htons), TT_X(htonl),
    { "ntohs", (void *)tt_htons }, { "ntohl", (void *)tt_htonl }, TT_X(WSAHtons), TT_X(WSANtohs),
    TT_X(WSAAddressToStringW), TT_X(WSAAddressToStringA), TT_X(WSAStringToAddressW), TT_X(WSAStringToAddressA),
    TT_X(WSAEnumProtocolsW), TT_X(WSCEnumProtocols), TT_X(WSCGetProviderPath),
    TT_X(WSADuplicateSocketW), TT_X(WSALookupServiceBeginW), TT_X(WSALookupServiceNextW), TT_X(WSALookupServiceEnd),
    TT_X(WSAEnumNameSpaceProvidersW), TT_X(WSASetServiceW), TT_X(WSANSPIoctl),
    TT_X(WSASetBlockingHook), TT_X(WSAUnhookBlockingHook), TT_X(WSACancelBlockingCall), TT_X(WSAIsBlocking), TT_X(WSApSetPostRoutine), TT_X(WEP),
    TT_X(WSAHtonl), TT_X(WSANtohl), TT_X(GetNameInfoW), TT_X(WSAEnumProtocolsA), TT_X(WSADuplicateSocketA),
    TT_X(WSALookupServiceBeginA), TT_X(WSALookupServiceNextA), TT_X(WSAEnumNameSpaceProvidersA), TT_X(WSASetServiceA),
    TT_X(WSASendDisconnect), TT_X(WSARecvDisconnect), TT_X(WSAConnectByNameA), TT_X(WSAConnectByNameW),
    TT_X(WSCDeinstallProvider), TT_X(WSCInstallProvider), TT_X(WSCInstallProvider64_32), TT_X(WSCInstallNameSpace), TT_X(WSCUnInstallNameSpace), TT_X(WSCEnableNSProvider), TT_X(WSCWriteProviderOrder), TT_X(WSCSetApplicationCategory), TT_X(WSCGetApplicationCategory), TT_X(WSCEnumProtocols32), TT_X(WSCGetProviderInfo), TT_X(WSAInstallServiceClassW), TT_X(WSAInstallServiceClassA), TT_X(WSARemoveServiceClass), TT_X(WSAGetServiceClassNameByClassIdW), TT_X(WSAGetServiceClassNameByClassIdA), TT_X(WSAGetServiceClassInfoW), TT_X(WSAGetServiceClassInfoA), TT_X(WSAProviderConfigChange), TT_X(WPUCompleteOverlappedRequest), TT_X(WSAGetQOSByName), TT_X(WSAJoinLeaf))
TT_EXPORTS("mswsock", mswsock, TT_X(AcceptEx), TT_X(GetAcceptExSockaddrs), TT_X(TransmitFile), TT_X(WSARecvEx),
    TT_X(EnumProtocolsA), TT_X(EnumProtocolsW), TT_X(GetAddressByNameA), TT_X(GetAddressByNameW), TT_X(GetTypeByNameA), TT_X(GetTypeByNameW),
    TT_X(GetNameByTypeA), TT_X(GetNameByTypeW), TT_X(GetServiceA), TT_X(GetServiceW), TT_X(SetServiceA), TT_X(SetServiceW), TT_X(NPLoadNameSpaces),
    TT_X(dn_expand), TT_X(rcmd), TT_X(rexec), TT_X(rresvport), TT_X(s_perror), TT_X(sethostname), TT_X(getnetbyname), TT_X(inet_network))
/* wsock32: everything else resolves through the group (ws2_32, mswsock); these differ from ws2_32's */
TT_EXPORTS("wsock32", wsock32, { "setsockopt", (void *)tt_ws1_setsockopt }, { "getsockopt", (void *)tt_ws1_getsockopt }, TT_X(WsControl))
