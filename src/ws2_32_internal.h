/* ws2_32_internal.h: declarations shared by the ws2_32*.cpp files (Winsock 2, see ws2_32.cpp) */
#pragma once

#include "titania.h"
bool tt_trace_budget(unsigned *n, const char *what);   /* process.cpp */
#include "nt_io.h"
#include "fingerprint.h"
#include "util/try_alloc.h"
#include "util/fiber_tls.h"
#include "util/unwind_undo.h"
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
#include <sys/un.h>
#include <linux/errqueue.h>
#include <linux/futex.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <limits.h>
#include <time.h>
#include <algorithm>
#include <deque>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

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

extern void tt_handle_set_internal_flags(HANDLE h, uint8_t mask, uint8_t value);
extern uint8_t tt_handle_get_internal_flags(HANDLE h);
namespace tt_ws2 {
template <class T>
struct LazyDeque {
    std::unique_ptr<std::deque<T>> p;
    using iterator = typename std::deque<T>::iterator;
    using const_iterator = typename std::deque<T>::const_iterator;
    bool empty() const { return !p || p->empty(); }
    size_t size() const { return p ? p->size() : 0; }
    T &front() { return p->front(); }
    const T &front() const { return p->front(); }
    T &back() { return p->back(); }
    const T &back() const { return p->back(); }
    bool push_back(const T &v)
    {
        if (!p) {
            if (!tt::try_alloc_probe(sizeof(std::deque<T>) + 1024u)) return false;
            p.reset(new (std::nothrow) std::deque<T>());
            if (!p) return false;
        } else if (!tt::try_deque_push_ok(*p)) {
            return false;
        }
        p->push_back(v);
        return true;
    }
    void pop_front() { p->pop_front(); }
    void pop_back() { p->pop_back(); }
    void clear() { if (p) p->clear(); }
    iterator begin() { return p ? p->begin() : iterator{}; }
    iterator end() { return p ? p->end() : iterator{}; }
    const_iterator begin() const { return p ? p->begin() : const_iterator{}; }
    const_iterator end() const { return p ? p->end() : const_iterator{}; }
    iterator erase(iterator it) { return p->erase(it); }
};
enum op_kind { OP_RECV, OP_SEND, OP_ACCEPT, OP_CONNECT, OP_XMIT };
/* TransmitFile/TransmitPackets: memory or a file range (fd owned by the operation) */
struct xmit_seg { const char *buf = nullptr; int fd = -1; off_t off = 0; uint64_t len = 0; bool eop = false; };
struct sock_op {
    sock_op *free_next = nullptr;              /* intrusive freelist link (ws2_32.cpp) */
    op_kind kind = OP_RECV;
    WSAOV *ov = nullptr;
    tt_object *owner = nullptr;                /* the socket whose event/port gets the completion (a reference) */
    ws_cb cb = nullptr; tt_object *thread = nullptr;   /* completion routine: an APC to the issuing thread */
    bool cb_ex = false;                        /* ReadFileEx/WriteFileEx 3-arg completion routine */
    uint64_t issuer = 0;                      /* tt_issuer(): CancelIo cancels only the calling thread's operations */
    iovec iov_inline[4] = {}; size_t iov_n = 0;
    iovec *iov_heap = nullptr; size_t iov_heap_n = 0; size_t total = 0, done = 0;
    iovec *iov_data() { return iov_heap ? iov_heap : iov_inline; }
    size_t iov_size() const { return iov_heap ? iov_heap_n : iov_n; }
    bool iov_push(iovec v)
    {
        if (!iov_heap && iov_n < 4) { iov_inline[iov_n++] = v; return true; }
        size_t cur = iov_heap ? iov_heap_n : iov_n;
        if (cur >= SIZE_MAX / sizeof(iovec)) return false;
        iovec *p = (iovec *)realloc(iov_heap, (cur + 1) * sizeof(iovec));
        if (!p) return false;
        if (!iov_heap) memcpy(p, iov_inline, iov_n * sizeof(iovec));
        p[cur] = v;
        iov_heap = p; iov_heap_n = cur + 1; iov_n = 0;
        return true;
    }
    int flags = 0;
    void *from = nullptr; int *fromlen = nullptr;      /* WSARecvFrom */
    sockaddr_storage to; socklen_t tolen = 0;          /* WSASendTo */
    tt_object *acc = nullptr; char *abuf = nullptr; DWORD rlen = 0, llen = 0, rmlen = 0; bool accepted = false, tracked = false;   /* AcceptEx */
    bool late = false;   /* completes through the OVERLAPPED even when it is done at once (AcceptEx taking a deferred connection) */
    bool busy_owner = false;   /* incremented owner->nt_busy for event-less overlapped I/O */
    bool connect_retry = false;   /* ConnectEx deferred EADDRNOTAVAIL retry after TF_REUSE_SOCKET (PH1-ION-13) */
    uint64_t connect_retry_gen = 0;
    int64_t connect_retry_next_ns = 0, connect_retry_deadline_ns = 0;
    WSAMSG_ *msg = nullptr; char *ctl_buf = nullptr; size_t ctl_len = 0; char *send_buf = nullptr;   /* WSARecvMsg/WSASendMsg control data; ConnectEx initial payload */
    bool set_ctl(const char *ctl, size_t len)
    {
        free(ctl_buf); ctl_buf = nullptr; ctl_len = 0;
        if (!len) return true;
        char *p = (char *)malloc(len);
        if (!p) return false;
        memcpy(p, ctl, len);
        ctl_buf = p; ctl_len = len;
        return true;
    }
    xmit_seg *segs_buf = nullptr; size_t segs_n = 0, segs_cap = 0; size_t seg = 0; uint64_t seg_done = 0; DWORD xflags = 0;   /* OP_XMIT */
    bool segs_reserve(size_t n)
    {
        if (n <= segs_cap) return true;
        if (n > SIZE_MAX / sizeof(xmit_seg)) return false;
        xmit_seg *p = (xmit_seg *)realloc(segs_buf, n * sizeof(xmit_seg));
        if (!p) return false;
        segs_buf = p; segs_cap = n;
        return true;
    }
    bool segs_push(const xmit_seg &x)
    {
        if (segs_n == segs_cap && !segs_reserve(segs_cap ? segs_cap * 2 : 4)) return false;
        segs_buf[segs_n++] = x;
        return true;
    }
    void release_heap()
    {
        if (iov_heap) { free(iov_heap); iov_heap = nullptr; iov_heap_n = 0; }
        if (ctl_buf) { free(ctl_buf); ctl_buf = nullptr; ctl_len = 0; }
        if (send_buf) { free(send_buf); send_buf = nullptr; }
        if (segs_n) {
            for (size_t i = 0; i < segs_n; i++) if (segs_buf[i].fd >= 0) close(segs_buf[i].fd);
            segs_n = 0;
        }
        if (segs_buf) { free(segs_buf); segs_buf = nullptr; segs_cap = 0; }
    }
    ~sock_op() { release_heap(); }
};
struct done_op { sock_op *op; DWORD status; };
struct afd_ent; struct afd_poll;
/* ProcessSocketNotifications: the socket's registration (one port), in nt_fd while enabled */
struct sock_notify { tt_object *port; ULONG_PTR key; uint16_t filter; uint8_t trigger; bool enabled; bool in_nt_epoll; };
}
using namespace tt_ws2;
struct alignas(64) tt_sock {
    /* Cache line 0: read-mostly identity and socket options */
    tt_object *o = nullptr;
    int family = 0, type = 0, proto = 0;
    bool nonblock = false;
    bool sync_io = false;                      /* WSASocket without WSA_FLAG_OVERLAPPED: a synchronous file object, whose blocking
                                                * calls CancelSynchronousIo ends (WSA_OPERATION_ABORTED); socket() makes overlapped ones */
    bool provider = false;                     /* made by Winsock (not adopted from a host fd): the last WSACleanup closes it */
    bool udp_connreset = true;                 /* SIO_UDP_CONNRESET */
    bool so_broadcast = false;                 /* SO_BROADCAST as the program set it (written under m, read atomically) */
    bool connected_bcast = false;              /* connected to a peer only SO_BROADCAST reaches: the host option stays on (sock_connect) */
    DWORD rcv_ms = 0, snd_ms = 0;
    uint64_t serial = 0;                       /* never the same for two sockets (qwave: a reused SOCKET value is another socket) */
    int bound_fd = -1;                         /* atomic: fd once bound/autobound; -1 fresh/reused; -2 sticky after AF_UNSPEC */
    bool in_excl_binds = false;                /* atomic: present in ws2_32_sock.cpp excl_binds table */
    uint8_t udp_peek_tracked = 0;              /* atomic: SO_PEEK_OFF=0 active on this UDP socket (NETST-1, LPF-3) */

    /* Isolated cache line for atomic sref fd pinning (contended across concurrent TX/RX threads) */
    alignas(64) int inflight = 0;              /* srefs using the fd now (atomic) */
    uint32_t snd_fast = 0;                     /* bit 0: ws2_stream_send_fast active; bits 1..31: slow-path/shutdown barrier */

    /* Reactor / event-select / overlapped queue lock and state */
    alignas(64) pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    int state = ST_FRESH;
    bool rd_eof = false;                       /* the peer's FIN was seen */
    bool eof_empty = false;                    /* ... and read to the end: no data can follow, EPOLLIN would fire for good */
    bool oob_used = false;                     /* atomic: MSG_OOB or SIOCATMARK seen: receives keep the urgent byte */
    bool oob_inline = false;                   /* atomic: SO_OOBINLINE enabled */
    bool oob_consumed = false;                 /* atomic: MSG_OOB read completed while !SO_OOBINLINE (drain Linux ghost byte on enable) */
    bool oob_urg_in_skb = false;               /* Linux still holds an already-drained MSG_OOB ghost byte in skb (m) */
    int oob_urg_pos = 0;                       /* unread normal bytes ahead of the latest drained urgent byte (m) */
    LazyDeque<size_t> oob_ghost_offsets;       /* offsets of overwritten prior OOB ghost bytes in normal skb stream (m) */
    uint32_t oob_q_len = 0;                    /* atomic mirror of oob_q.size() */
    LazyDeque<uint8_t> oob_q;                  /* FIFO OOB bytes drained from kernel urgent slot (m) */
    uint8_t *snd_buf = nullptr;                /* AFD non-blocking TCP send tail buffer (m, malloc-owned, capped) */
    size_t snd_len = 0, snd_off = 0;           /* length & read cursor in snd_buf (m) */
    size_t snd_buf_len = 0;                    /* atomic mirror of (snd_len - snd_off) for lock-free empty check */
    bool snd_shut_pending = false;             /* deferred shutdown(SHUT_WR) once snd_buf drains (m) */
    linger snd_linger = {};                    /* while there is a snd_buf: SO_LINGER as the program set it, the host socket has {1, 0} (m) */
    bool dup_other_proc = false;               /* atomic: duplicated into another process (suppress local AFD_POLL_LOCAL_CLOSE) */
    int closing_by_closesocket = 0;            /* atomic: active closesocket() close count (suppress FD_CLOSE on closesocket) */
    bool dead = false;                         /* reset or error: no more readiness events */
    bool quiet = false;                        /* the last event changed nothing: wait for the app */
    bool closed = false;
    bool in_epoll = false;                     /* registered in ep_fd (holds an object reference until DEL on teardown/reuse) */
    bool rx_busy = false;                      /* a reactor thread is inside process/finish for this socket (m) */
    uint32_t rx_pending = 0;                   /* epoll events deferred while rx_busy was set, preserving per-socket FIFO (m) */
    bool in_ev_et = false;                     /* registered in et_fd (EPOLLET) for WSAEventSelect FD_ACCEPT/FD_READ re-fire */
    uint32_t ev_last_in = 0;                   /* last observed listen backlog / FIONREAD for et_fd growth check (m) */
    bool fd_swapped = false;                   /* fd replaced while in epoll: discard any stale event from the old fd (m) */
    bool udp_reset_pending = false;            /* a send ate an ICMP port unreachable: the next receive reports it */
    bool udp_peek_dirty = false;               /* SO_PEEK_OFF needs reset to 0 before next FIONREAD recvmmsg (m) */
    bool udp_peek_maybe_empty = false;         /* a 0-byte UDP datagram may wait in skb queue (m) */
    size_t udp_peek_single_len = 0;            /* single-pkt FIONREAD length for 1-pkt recv sync (m) */
    bool wr_shut = false;                      /* shutdown(SD_SEND) or DisconnectEx: sends fail with WSAESHUTDOWN */
    bool rd_shut = false;                      /* shutdown(SD_RECEIVE) */
    bool ctx_stale = false;                    /* atomic: AcceptEx/ConnectEx connected it and SO_UPDATE_*_CONTEXT was not set yet:
                                                * getpeername and shutdown fail with WSAENOTCONN (Win11 26100) */
    bool ex_connector = false;                 /* ConnectEx connected it: TF_REUSE_SOCKET keeps it bound to its address (m) */
    bool accept_pending = false;               /* atomic: targeted as accept socket by an in-flight AcceptEx */
    tt_object *accept_listener = nullptr;      /* listener holding an in-flight AcceptEx targeting this socket (m; holds ref) */
    int reset_err = 0;                         /* atomic: TCP RST seen (persists past Linux SO_ERROR/EOF clear) */
    sockaddr_storage peer = {}; socklen_t peer_len = 0;   /* saved connected peer address (m; persists after peer closes) */
    std::string un_name, un_peer;              /* AF_UNIX: the Windows path bound / connected to (ws2_32.cpp un_lock) */
    uint8_t rcv_opts = 0;                      /* IP_RECVTOS 1, IP_RECVECN 2, IPV6_RECVTCLASS 4, IPV6_RECVECN 8: which control messages to make */
    uint32_t armed = 0;                        /* active epoll mask (0 when disarmed by EPOLLONESHOT/MOD) */
    uint32_t afd_want = 0;                     /* atomic: the epoll events AFD polls need, 0: none */
    uint32_t afd_mute = 0;                     /* AFD epoll bits that completed no poll: masked in update_interest (m) */
    int peek_err = 0;                          /* host errno consumed by an internal MSG_PEEK, returned once by recv/SO_ERROR (m) */
    int connect_err = 0;                       /* host errno from last connect attempt, preserved across repeated connect_result_locked (m) */
    bool err_told = false;                     /* ConnectEx, a blocking connect() or one of AF_UNIX gave errs[4] to its caller: SO_ERROR stays 0 (Win11 26100) (m) */
    uint32_t rq_len = 0, wq_len = 0;           /* atomic mirrors of rq.size()/wq.size() for lock-free UDP fast path */
    uint32_t rq_waiting = 0, wq_waiting = 0;   /* 1: somebody may sleep until rq_len/wq_len is 0 or rd_shut/wr_shut is set (Dekker-paired, wait_queue, qlen_wake) */
    /* network events as Windows' AFD keeps them, whether or not anything is selected: an event that
     * happened is recorded (pending until WSAEnumNetworkEvents returns it, if the mask has it) and
     * not reported again until the call that consumes it (recv, accept, a blocked send) re-enables
     * it. WSAEventSelect keeps both; WSAAsyncSelect starts over. */
    tt_object *ev = nullptr; LONG mask = 0, enabled = 0x3FF, recorded = 0, deferred_reenable = 0; bool ev_bind_oom = false; int errs[10] = {};
    HWND hwnd = nullptr; UINT wmsg = 0; ULONG_PTR wparam = 0;   /* WSAAsyncSelect: window, message, the SOCKET it names (then ev is null; mask/enabled/errs are shared) */
    int nretired = 0; std::vector<int> retired;   /* fds replaced or closed while srefs were in flight: closed by the last one (m) */
    std::vector<std::pair<uint32_t, int>> emu; /* options Windows has and the host does not: as set */
    LazyDeque<sock_op *> rq, wq;
    std::vector<sock_op *> accepted_ops;       /* AcceptEx ops moved to as->rq: kept cancellable via CancelIo/closesocket(ls) */
    LazyDeque<sock_op *> notes; bool note_armed = false;    /* SIO_ADDRESS_LIST_CHANGE waiting for IP Helper's next address change */
    bool syn_limit = false;                    /* the host's TCP_USER_TIMEOUT is ours, for a connect under way (m; syn_limit_locked) */
    uint64_t connected_at_ms = 0;              /* atomic: 0 = not connected, else mono_ms() + 1 */
    struct tt_ws2::sock_notify *notify = nullptr;   /* ProcessSocketNotifications registration (m; holds a reference to o) */
    struct tt_ws2::afd_ent *afd_polls = nullptr; struct tt_ws2::afd_poll *afd_main = nullptr;   /* IOCTL_AFD_POLL requests watching it (ws2_32_afd.cpp, afd_lock) */
    int deferred_fd = -1;                      /* atomic: the connection a WSAAccept condition deferred (CF_DEFER), for the next accept */

    /* Isolated cache line for blocking-waiter list leaf lock (order: m -> wm) */
    alignas(64) pthread_mutex_t wm = PTHREAD_MUTEX_INITIALIZER;
    struct sock_waiter *waiters = nullptr;    /* threads blocked in wait_fd/poll_sockets on this socket (wm) */
};
#define WSAEDISCON 10101
#define WSAEHOSTDOWN 10064
#define WMSG_TRUNC 0x0100
#define WMSG_CTRUNC 0x0200
#define WMSG_BCAST 0x0400
#define WMSG_MCAST 0x0800
static const size_t WCM_HDR = sizeof(SIZE_T) + 8;
#define TF_DISCONNECT 0x01
#define TF_REUSE_SOCKET 0x02
enum { UE_RESET = 1, UE_ICMP = 2, UE_LOCAL = 4 };
struct sock_waiter { sock_waiter *next; pid_t tid; bool aborted; tt_sock *s; sock_waiter *tnext; tt_thread *t; const uint32_t *queue; };   /* queue: the *_waiting flag it sleeps for (wait_queue) */
#define SIG_SOCKWAKE SIG_IOWAKE
#define FIONBIO_W 0x8004667E
#define FIONREAD_W 0x4004667F
#define SIOCATMARK_W 0x40047307
bool tt_post_native(HWND h, UINT msg, WPARAM wp, LPARAM lp);   /* user32.cpp: safe on native threads */
extern uint32_t tt_hbroker_put(pid_t pid, HANDLE h, DWORD access, bool inherit, DWORD *err);   /* hbroker.cpp */
extern void tt_ov_wait_sync(void *ovp);        /* iocp.cpp: ov_wait_buckets Dekker protocol */
extern bool tt_ov_wait_event(void *ovp);       /* iocp.cpp: wait for the OVERLAPPED's event, if it has one */
extern void tt_ov_wake_if_needed(void *ovp);   /* iocp.cpp: wake waiters only when bucket count > 0 */
struct apc_args { ws_cb cb; DWORD err, bytes; WSAOV *ov; bool file_ex = false; };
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
typedef struct { void *lpSockaddr; INT iSockaddrLength; } WS_SOCKET_ADDRESS;
typedef struct { LONG tv_sec, tv_usec; } WS_TIMEVAL;
typedef struct { char *h_name; char **h_aliases; short h_addrtype, h_length; char **h_addr_list; } ws_hostent;
namespace tt_ws2 {
struct k32_lit_ {
    const char *p;
    template <size_t N> consteval k32_lit_(const char (&s)[N]) : p(s) {}
};
struct k32_slot_ { void *fn; const char *name; uint8_t state; };
inline WINAPI __attribute__((noinline, cold)) void *k32_slot_slow_(k32_slot_ *s, const char *name)
{
    void *tmp = nullptr;
    void *f = tt_builtin_lookup_slot(&tmp, "kernel32", name);
    if (f && __atomic_load_n(&s->state, __ATOMIC_RELAXED) == 0) {
        uint8_t exp = 0;
        if (__atomic_compare_exchange_n(&s->state, &exp, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            s->name = name; s->fn = f;
            __atomic_store_n(&s->state, 2, __ATOMIC_RELEASE);
        }
    }
    return f;
}
}
template <class F, class Tag = decltype([] {})>
__attribute__((always_inline)) static inline F k32(tt_ws2::k32_lit_ n)
{
    static tt_ws2::k32_slot_ slot_ = {};
    if (__builtin_expect(__atomic_load_n(&slot_.state, __ATOMIC_ACQUIRE) == 2 && slot_.name == n.p, 1))
        return (F)slot_.fn;
    return (F)tt_ws2::k32_slot_slow_(&slot_, n.p);
}
struct udp_errs { int cls; bool icmp_match, local_match; };
typedef struct { SOCKET fd; SHORT events, revents; } WSAPOLLFD;
/* defined in one ws2_32*.cpp file and used by the others */
namespace tt_ws2 {
struct sref; struct pin_table;
extern tt::FiberVal<bool> in_blocking, cancel_blocking;
extern int ep_fd, ep_wake, nt_fd;
void notify_drain();
int notify_arm_locked(tt_sock *s, int fd);
void notify_refd_locked(tt_sock *s, int old_fd, int new_fd);
sock_notify *notify_take_locked(tt_sock *s, int fd);
void notify_removed(tt_sock *s, sock_notify *n);
void run_user_apcs();
uintptr_t cur_sp();
bool reactor_ensure();
bool connect_retry_register_locked(tt_sock *s, sock_op *op);
void connect_retry_wake();
void set_state_connecting_locked(tt_sock *s);
void finishing_begin();
void finishing_end();
void wait_reactor_finishing();
tt_sock *sock_new(tt_object *o, int family, int type, int proto);
extern uint64_t afd_next;
void afd_ready(tt_sock *s, uint32_t ev, std::vector<afd_poll *> &out);
void afd_ready(tt_sock *s, uint32_t ev, afd_poll *&out);
void afd_closed(tt_sock *s, afd_poll *&out);
void afd_close_shared(tt_sock *s, tt_object *owner, afd_poll *&out);
void afd_failed(tt_sock *s, DWORD status, afd_poll *&out);
void arm_failed_locked(tt_sock *s, int err, std::vector<done_op> &out, afd_poll *&pout);
void arm_unlock(tt_sock *s);
int queued_unlock(tt_sock *s);
void afd_finish(std::vector<afd_poll *> &v);
void afd_finish_list(afd_poll *head);
int64_t afd_timeouts_ns(std::vector<afd_poll *> &out);
bool afd_cancel(tt_object *o, void *ov, tt_thread *only);
void abort_waiters_locked(tt_sock *s);
bool addr_buf_ok(void *wa, int *wlen, int family);
socklen_t addr_in(const void *wa, int len, sockaddr_storage *out);
/* un_own: an AF_UNIX socket's own name record (tt_sock un_name/un_peer); un_whole: report the whole sockaddr_un */
void addr_out(const sockaddr_storage *a, socklen_t alen, void *wa, int *wlen, const std::string *un_own = nullptr, bool un_whole = false);
/* AF_UNIX: un_path_in turns the Windows path in ss's sun_path into its host path, in place (h->dirfd: held open
 * while bind/connect resolve /proc/self/fd/<dirfd>/<name>); 0 or a WSA error. un_path_set records the bound name
 * (peer: the connect target) on s. a and len are set only for a named path (no zeroing on IP binds and connects) */
struct un_host { sockaddr_un a; socklen_t len; int dirfd = -1; char win[sizeof a.sun_path]; un_host() { win[0] = 0; } ~un_host() { if (dirfd >= 0) close(dirfd); } };
int un_path_in(sockaddr_storage &ss, socklen_t &n, un_host *h);
void un_path_set(tt_sock *s, const un_host &h, bool peer);
void un_name_inherit(tt_sock *to, const tt_sock *from);
uint32_t link_local_zone(const in6_addr &a, uint32_t want);   /* 0: no interface (with zone want) has it */
int host_connect(int fd, const sockaddr *a, socklen_t n);
int sock_connect(tt_sock *s, int fd, const sockaddr *a, socklen_t n);
tt_sock *adopt(tt_object *o);
inline void udp_peek_before_msgpeek_locked(tt_sock *s, int fd)
{
    if (!__atomic_load_n(&s->udp_peek_tracked, __ATOMIC_RELAXED)) return;
    s->udp_peek_dirty = true;
    s->udp_peek_maybe_empty = true;
    s->udp_peek_single_len = 0;
    if (fd >= 0) {
        int off = -1;
        setsockopt(fd, SOL_SOCKET, SO_PEEK_OFF, &off, sizeof off);
    }
}
inline void udp_peek_after_recv_locked(tt_sock *s, ssize_t n, bool trunc)
{
    if (!__atomic_load_n(&s->udp_peek_tracked, __ATOMIC_RELAXED)) return;
    if (s->udp_peek_dirty && !trunc && n > 0 && s->udp_peek_single_len == (size_t)n) {
        s->udp_peek_dirty = false;
        s->udp_peek_single_len = 0;
    } else if (s->udp_peek_dirty) {
        s->udp_peek_single_len = 0;
    }
}
inline void udp_peek_drop_locked(tt_sock *s, int fd, bool reset_opt)
{
    if (!__atomic_load_n(&s->udp_peek_tracked, __ATOMIC_RELAXED)) return;
    __atomic_store_n(&s->udp_peek_tracked, (uint8_t)0, __ATOMIC_RELEASE);
    s->udp_peek_dirty = false;
    s->udp_peek_maybe_empty = false;
    s->udp_peek_single_len = 0;
    if (reset_opt && fd >= 0) {
        int off = -1;
        setsockopt(fd, SOL_SOCKET, SO_PEEK_OFF, &off, sizeof off);
    }
}
WINAPI TT_NOSP void apc_tramp(ULONG_PTR p);
void queue_apc_args(tt_thread *t, const apc_args &args);
void complete_sync_ov(tt_object *o, WSAOV *ov, void *cb, DWORD st, DWORD bytes, bool file_ex = false);
int attempt_xmit(tt_sock *s, sock_op *op, DWORD *st);
extern __thread FARPROC blocking_hook;
void close_retired_locked(tt_sock *s);
void close_sock_fd(int fd, bool may_block);
int sock_linger(tt_sock *s, int fd, linger *l, bool set);
void op_mark_busy(sock_op *op);
void op_clear_busy(sock_op *op);
void cancel_accepted_locked(tt_sock *ls, void *ov, tt_thread *only, std::vector<sock_op *> &out, bool &fin);
bool ctl_from_win(const WSAMSG_ *w, std::vector<char> &out);
bool ctl_from_win_buf(const WSAMSG_ *w, char *stk, size_t stk_cap, std::vector<char> &heap, const char **data_out, size_t *len_out);
ULONG ctl_to_win(const tt_sock *s, msghdr *m, WSAMSG_ *w);
void defer_release(tt_object *o);
void ev_et_remove_locked(tt_sock *s, int fd);
void addr_note_disarm(tt_object *o);   /* ws2_32_ext.cpp: SIO_ADDRESS_LIST_CHANGE's IP Helper hook of a closed socket */
void discard(sock_op *op);
ssize_t do_recvmsg(sref &r, msghdr *m, int flags, bool alertable = true, bool force_block = false);
ssize_t do_sendmsg(sref &r, const iovec *iov, int niov, const sockaddr *to, socklen_t tl, int flags, const std::vector<char> *ctl = nullptr, bool alertable = true, bool force_block = false);
ssize_t do_sendmsg_raw(sref &r, const iovec *iov, int niov, const sockaddr *to, socklen_t tl, int flags, const char *ctl, size_t ctl_len, bool alertable = true, bool force_block = false);
int eai_to_wsa(int e);
int errno_to_wsa(int e);
int fail();
int family_from_win(int f);
int family_to_win(int f);
int fault();
static constexpr int TT_WS2_PROTO_COUNT = 5;
int fill_protocols(const int *want, WSAPROTOCOL_INFOW_ *buf, DWORD *len);
void finish(sock_op *op, DWORD status, bool sync);
int host_getaddrinfo(const char *node, const char *service, const addrinfo *hints, addrinfo **res);
int host_rflags(int f);
bool is_udp(const tt_sock *s);
uint64_t mono_ms();
int64_t mono_ns();
void syn_limit_locked(tt_sock *s, bool on);
inline void mark_connected_at(tt_sock *s)
{
    if (__builtin_expect(s->syn_limit, 0)) syn_limit_locked(s, false);
    __atomic_store_n(&s->connected_at_ms, mono_ms() + 1u, __ATOMIC_RELEASE);
}
inline void clear_connected_at(tt_sock *s)
{
    __atomic_store_n(&s->connected_at_ms, (uint64_t)0, __ATOMIC_RELEASE);
}
inline uint64_t connected_elapsed_ms(const tt_sock *s)
{
    uint64_t v = __atomic_load_n(&s->connected_at_ms, __ATOMIC_ACQUIRE);
    if (!v) return 0;
    uint64_t start = v - 1u, now = mono_ms();
    return now >= start ? (now - start) : 0;
}
sock_op *alloc_op();
void free_op(sock_op *op);
sock_op *new_op(tt_object *owner, WSAOV *ov, void *cb, bool cb_ex = false);
WINAPI bool not_started();
bool post_msg(HWND h, UINT msg, WPARAM wp, LPARAM lp);   /* the async notifications: PostMessage or WSApSetPostRoutine's routine */
void pins_drop_below(tt_thread *t, uintptr_t below, bool all);
void pin_drop(tt_sock *pin)   /* (in a no-suspend region: count and close as one step for a TerminateThread) */;
WINAPI void sref_close_retired_ms(tt_sock *s);
int pins_add(tt_thread *t, tt_sock *s, tt_object *o, uintptr_t mark);
void pins_trim(pin_table *pt);
LONG post_events(tt_sock *s, LONG fire);
void protocol_info(WSAPROTOCOL_INFOW_ *p, int family, int type, int proto);
void reenable(tt_sock *s, LONG bits, bool consumed = true);
tt_object *ev_bind_set_locked(tt_sock *s, tt_object *new_ev);
void ev_bind_attach(tt_object *ev, tt_sock *s);
void flush_deferred_locked(tt_sock *s);
void retire_fd_locked(tt_sock *s, int fd);
bool reuse_locked(tt_sock *s);
void tcp_defaults(int fd);
void ttl_default(int fd, int family);
bool selected(const tt_sock *s);
bool set_bufs(sock_op *op, const WSABUF *b, DWORD n);
void set_connected(tt_sock *s);
int connect_result_locked(tt_sock *s);
int finish_connecting(tt_sock *s, uint32_t revents);
bool connectex_pending(tt_sock *s);
void settle_connect(tt_sock *s, int fd);
void complete_connecting(tt_sock *s);
void set_state(tt_sock *s, int state);
WINAPI void set_wsa(int e);
void signal_event(tt_object *ev);
tt_object *sock_create(int fd, int family, int type, int proto);
SOCKET sock_publish(tt_object *o, bool inherit, tt::Ref *keep = nullptr);
extern __thread tt_thread *sock_me;
void sockwake_prepare();
const sigset_t *sockwake_open_mask();
extern __thread pid_t sockwake_tid;
int status_wsa(DWORD st);
DWORD errno_status(int e);   /* the NTSTATUS an overlapped operation completes with */
void abort_conn_locked(tt_sock *s, int fd);
int submit(tt_sock *s, sock_op *op, bool read_side, DWORD *bytes);
int submit_send_ov(tt_object *owner, tt_sock *s, const WSABUF *bufs, DWORD n, int flags,
                   const sockaddr_storage *to, socklen_t tolen, const char *ctl, size_t ctl_len,
                   WSAOV *ov, void *cb, DWORD *bytes, bool cb_ex = false);
int submit_recv_ov(tt_object *owner, tt_sock *s, const WSABUF *bufs, DWORD n, int flags,
                   void *from, int *fromlen, WSAMSG_ *msg, WSAOV *ov, void *cb, DWORD *bytes, DWORD *out_flags = nullptr, bool cb_ex = false);
udp_errs udp_errq_take(int fd, int match);
WINAPI bool udp_icmp_send_ms(tt_sock *s, int fd, int err);
WINAPI int udp_icmp_recv_ms(tt_sock *s, int fd, int err);
void snd_fast_wait_slow(uint32_t *p);
void udp_note(tt_sock *s, int cls);
bool udp_poll_err(tt_sock *s, int fd);
bool udp_readable_pending(const tt_sock *s);
void udp_recverr(int fd, int family, bool on);
int update_interest(tt_sock *s);   /* 0, or the host error arming failed with (arm_failed_locked) */
WINAPI bool user_readable(const void *p, size_t n);
WINAPI bool user_writable(void *p, size_t n);
WINAPI bool user_writable_noww(const void *p, size_t n);
bool bufs_ok(const WSABUF *b, DWORD n, const tt_sock *s);
bool send_connected(tt_sock *s, int fd, socklen_t tolen);
/* Linux takes IOV_MAX (1024) iovecs per call, Windows any number: a stream transfer offers the first 1024 and goes on
 * with the rest as after any short transfer (bug: WSASend with 1025 buffers failed with WSAENOBUFS; Go's net.Buffers) */
constexpr size_t TT_IOV_MAX = 1024;
static inline size_t iov_cap(size_t n) { return n < TT_IOV_MAX ? n : TT_IOV_MAX; }
int waiter_add(tt_sock *s, sock_waiter *w, int fd);
void waiter_remove(tt_sock *s, sock_waiter *w);
struct queue_wait { const uint32_t *len; uint32_t *waiting; const bool *shut; };   /* a wait for a queue of the socket instead of its fd */
bool wait_fd(sref &r, short ev, DWORD ms, bool alertable = true, const queue_wait *q = nullptr);
[[gnu::noinline]] bool wait_fd_ns(tt_sock *s, int cfd, short ev, int64_t timeout_ns, bool alertable = true, const queue_wait *q = nullptr);
int wait_queue(sref &r, bool read, DWORD ms, bool alertable = true, bool mind_shut = true);
bool winsock2_caller();
extern __thread int wsa_error;
/* a call that worked: Windows leaves 0 in WSAGetLastError for these (observed for socket, bind, shutdown, getsockname,
 * WSAPoll and the send/recv family; a "recv() > 0 || error == WSAEWOULDBLOCK" loop ends at the peer's close, with the
 * stale WSAEWOULDBLOCK of an earlier call it spun for ever). Two stores, no trace: cheap enough for send/recv. */
inline int wsa_ok(int rc) { if (rc != SOCKET_ERROR) { wsa_error = 0; tt_set_last_error(0); } return rc; }
extern int wsa_started;
WINAPI int wsa_swap_check(SOCKET s, const void *out, size_t sz = sizeof(USHORT));
WINAPI int tt_bind(SOCKET h, const void *a, int len);
WINAPI int tt_closesocket(SOCKET h);
tt_thread *tt_current_or_null();
WINAPI int tt_getnameinfo(const void *sa, int salen, char *host, DWORD hl, char *serv, DWORD sl, int flags);
WINAPI int tt_getsockopt(SOCKET h, int level, int opt, char *val, int *len);
WINAPI ULONG tt_inet_addr(const char *s);
WINAPI int tt_ioctlsocket(SOCKET h, LONG cmd, ULONG *arg);
WINAPI int tt_recv(SOCKET h, char *b, int len, int flags);
WINAPI int tt_setsockopt(SOCKET h, int level, int opt, const char *val, int len);
WINAPI SOCKET tt_socket(int af, int type, int proto);
WINAPI HANDLE tt_WSACreateEvent(void);
WINAPI int tt_WSADuplicateSocketW(SOCKET h, DWORD pid, WSAPROTOCOL_INFOW_ *info);
WINAPI int tt_WSAPoll(WSAPOLLFD *fds, ULONG n, int timeout);
WINAPI int tt_WSARecvMsg(SOCKET h, WSAMSG_ *m, DWORD *recvd, WSAOV *ov, void *cb);
WINAPI int tt_WSASendMsg(SOCKET h, WSAMSG_ *m, DWORD flags, DWORD *sent, WSAOV *ov, void *cb);
WINAPI BOOL tt_WSASetEvent(HANDLE h);
WINAPI int tt_WSCEnumProtocols(int *protos, WSAPROTOCOL_INFOW_ *buf, DWORD *len, int *err);
bool unbound_slow(tt_sock *s, int fd);
inline void mark_bound(tt_sock *s, int fd)
{
    if (fd < 0) return;
    int cur = __atomic_load_n(&s->bound_fd, __ATOMIC_RELAXED);
    while (cur != fd && cur != -2)
        if (__atomic_compare_exchange_n(&s->bound_fd, &cur, fd, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) break;
}
inline bool unbound(tt_sock *s, int fd)
{
    return (fd >= 0 && __atomic_load_n(&s->bound_fd, __ATOMIC_ACQUIRE) == fd) ? false : unbound_slow(s, fd);
}
bool oob_drain_kernel_locked(tt_sock *s, int fd);
void excl_bind_remove(tt_sock *s, uint16_t *out_port = nullptr);
void excl_bind_promote_port(uint16_t port);
inline void wsa_handle_register(SOCKET h) { ::tt_handle_set_internal_flags((HANDLE)h, 4u, 4u); }
inline bool wsa_handle_known(SOCKET h) { return (::tt_handle_get_internal_flags((HANDLE)h) & 4u) != 0; }
inline void dup_unbound_mark(SOCKET h) { ::tt_handle_set_internal_flags((HANDLE)h, 8u, 8u); }
inline void dup_unbound_clear(SOCKET h) { ::tt_handle_set_internal_flags((HANDLE)h, 8u, 0u); }
inline bool dup_unbound_check(SOCKET h) { return (::tt_handle_get_internal_flags((HANDLE)h) & 8u) != 0; }
/* Why a receive on the socket (h: its handle, 0 when the caller has none) cannot start: 0 or the Winsock error. Win11 26100: a
 * datagram socket without an address says so also after SD_RECEIVE, and SD_RECEIVE over data that waited ended the connection
 * (sweep117 and sweep118 sockread.*, x64 and x86) */
inline int recv_refused(tt_sock *s, int fd, SOCKET h)
{
    if (s->type == SOCK_DGRAM && ((h && dup_unbound_check(h)) || (s->state == ST_FRESH && unbound(s, fd)))) return WSAEINVAL;
    if (!__atomic_load_n(&s->rd_shut, __ATOMIC_ACQUIRE)) return 0;
    return __atomic_load_n(&s->reset_err, __ATOMIC_ACQUIRE) == ECONNABORTED ? WSAECONNABORTED : WSAESHUTDOWN;
}
/* the queue length was set to 0, or the direction was shut down (seq_cst both). A flag that the waker takes, not a count: a
 * thread ended in its sleep leaves one useless look behind, not one for every operation to come. */
void queue_kick(tt_sock *s, const uint32_t *waiting);
inline void qlen_wake(tt_sock *s, uint32_t *waiting)
{
    if (__builtin_expect(__atomic_load_n(waiting, __ATOMIC_SEQ_CST), 0) && __atomic_exchange_n(waiting, 0u, __ATOMIC_SEQ_CST)) queue_kick(s, waiting);
}
inline void note_stream_rst(tt_sock *s, int e)
{
    if (s->type != SOCK_STREAM) return;
    if (e == ECONNRESET || e == ETIMEDOUT || e == ECONNABORTED || e == EHOSTUNREACH || e == ENETUNREACH) {
        int zero = 0;
        __atomic_compare_exchange_n(&s->reset_err, &zero, e, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    }
}
}
static inline tt_thread *sock_thread()
{
    if (__builtin_expect(!sock_me, 0)) sock_me = tt_current_or_null();
    return sock_me;
}
namespace tt_ws2 {
/* The pins of a thread's calls in flight, in storage the thread owns (tt_thread.sock_pins), never in
 * their frames: a frame abandoned without its destructor (TerminateThread, ExitThread, an SEH/C++
 * unwind or longjmp over a Winsock call from an APC, completion routine or hook, a deleted fiber) leaves
 * a record that is still safe to read and drop. mark is the address of the frame data holding the sref:
 * a record marked below the current stack pointer belongs to a frame that is gone. */
struct pin_rec { tt_sock *pin; tt_object *o; uintptr_t mark; };
struct pin_table { uint32_t n, cap; uintptr_t low; pin_rec r[]; };
/* a socket in use by a call: the object, its Winsock state and the fd, which stays open (and its
 * number unused by anything else) until the sref drops, even when the socket is closed meanwhile.
 * The pin is also recorded for the thread (pin_table): a thread terminated or ended with ExitThread
 * inside the call, or unwound past it, never runs the destructor, and the record is dropped instead
 * (bug: the fd stayed open for good, so a closesocket after TerminateThread sent no FIN and a
 * listening port stayed bound). */
struct SndSlowGuard {
    uint32_t *p = nullptr;
    explicit SndSlowGuard(tt_sock *s)
    {
        if (s && s->type == SOCK_STREAM) {
            p = &s->snd_fast;
            if (__builtin_expect((__atomic_fetch_add(p, 2u, __ATOMIC_ACQ_REL) & 1u) != 0, 0))
                snd_fast_wait_slow(p);
        }
    }
    void release()
    {
        if (p) { __atomic_fetch_sub(p, 2u, __ATOMIC_RELEASE); p = nullptr; }
    }
    ~SndSlowGuard() { release(); }
    SndSlowGuard(const SndSlowGuard &) = delete;
    SndSlowGuard &operator=(const SndSlowGuard &) = delete;
};
struct sref {
    tt::Ref o; tt_sock *s = nullptr; int fd = -1; tt_sock *pin = nullptr;
    tt_thread *owner = nullptr; int slot = -1; uintptr_t mark = 0;   /* mark: set by sref_array for heap srefs */
    int64_t until = 0;   /* when this call's SO_RCVTIMEO or SO_SNDTIMEO runs out: call_end (INT64_MAX: never) */
    sref() = default;
    sref(const sref &) = delete; sref &operator=(const sref &) = delete;
    ~sref() { if (pin) unpin(true); }
    void unpin(bool drop_o = false)
    {
        tt_nosuspend_enter();
        bool mine = true;
        if (owner && slot >= 0) {
            pin_table *pt = (pin_table *)owner->sock_pins;
            if (pt && (uint32_t)slot < pt->n && pt->r[slot].pin == pin && pt->r[slot].mark == mark) { pt->r[slot].pin = nullptr; pins_trim(pt); }
            else mine = false;   /* dropped with its reference already (never for a live frame): leak rather than drop twice */
        }
        if (mine) pin_drop(pin);
        tt_object *drop = nullptr;
        if (!mine) o.release();
        else if (drop_o) drop = o.release();
        pin = nullptr;
        if (drop) tt_object_release(drop);
        tt_nosuspend_leave();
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
        fd = __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST);
        tt_nosuspend_leave();
        return fd >= 0;
    }
    bool get(SOCKET h)
    {
        if (not_started()) return false;
        if (__builtin_expect(in_blocking.get(), 0)) {
            tt_undo_left();
            if (in_blocking.get()) { set_wsa(WSAEINPROGRESS); return false; }   /* a blocking hook called back into Winsock 1.1 */
        }
        owner = sock_thread();
        if (!mark) mark = (uintptr_t)this;
        if (owner) if (pin_table *pt = (pin_table *)owner->sock_pins; pt && pt->n && pt->low < cur_sp())
            pins_drop_below(owner, cur_sp(), false);   /* frames left behind by an unwind no hook saw */
        tt_nosuspend_enter();
        o = tt::handle((HANDLE)h, TT_OBJ_FILE);
        if (o) {
            if (tt_sock *ex = __atomic_load_n(&o->u.file.sock, __ATOMIC_ACQUIRE)) s = ex;
            else if ((s = adopt(o.get())) != nullptr) wsa_handle_register(h);
        }
        if (!s) {
            o = tt::Ref();
            tt_nosuspend_leave();
            set_wsa(WSAENOTSOCK);
            return false;
        }
        pin = s;
        __atomic_add_fetch(&s->inflight, 1, __ATOMIC_SEQ_CST);
        if (owner) slot = pins_add(owner, s, o.get(), mark);
        fd = __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST);
        tt_nosuspend_leave();
        if (fd < 0) {
            unpin(true);
            set_wsa(WSAENOTSOCK);
            return false;
        }
        return true;
    }
};
}
