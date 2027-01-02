/* ws2_32_ext.cpp: extension functions (AcceptEx & co, WSAIoctl), WSAEventSelect, the catalog (split from ws2_32.cpp) */
#include "ws2_32_internal.h"
#define TT_CACHED_FN(dll, name) ({ static void *slot_ = nullptr; tt_cached_builtin(&slot_, "" dll, "" name); })
#include "util/code_ptr.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/handle_rights.h"
#include "util/keep_errno.h"
#include "util/poll_eintr.h"
#include "util/apc_hold.h"
#include "util/completing.h"
#include "util/io_closed.h"
#include "util/named_object.h"
#include "util/rwlock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/win_id.h"
#include "netlist.h"
#include "util/sysv_lock.h"
extern bool tt_hbroker_close(pid_t pid, uint32_t handle, DWORD *err);   /* hbroker.cpp */
#include <new>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <unordered_map>
#include <unordered_set>

extern void tt_sock_mark_shared(tt_object *o);   /* ws2_32_sock.cpp */

/* ------------------------------------------------------------------ extension functions */

bool tt_ws2::unbound_slow(tt_sock *s, int fd)
{
    tt::KeepErrno keep_errno;
    if (s->type == SOCK_RAW) return true;   /* Linux stores raw protocol in inet_num (sin_port != 0) even when unbound */
    sockaddr_storage ss; socklen_t l = sizeof ss;
    if (getsockname(fd, (sockaddr *)&ss, &l)) return true;
    bool u = ss.ss_family == AF_INET ? !((sockaddr_in *)&ss)->sin_port
           : ss.ss_family == AF_INET6 ? !((sockaddr_in6 *)&ss)->sin6_port
           : ss.ss_family == AF_UNIX ? l <= (socklen_t)offsetof(sockaddr_un, sun_path)
           : false;
    if (!u) mark_bound(s, fd);
    return u;
}
static WINAPI BOOL tt_AcceptEx(SOCKET ls, SOCKET as, void *buf, DWORD rlen, DWORD llen, DWORD rmlen, DWORD *bytes, WSAOV *ov)
{
    if (not_started()) return FALSE;
    if (!ov) { set_wsa(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!user_writable(ov, sizeof *ov)) { set_wsa(WSAEFAULT); return FALSE; }
    sref l, a;
    if (!l.get(ls) || !a.get(as)) return FALSE;
    if (!buf) { set_wsa(WSAEFAULT); return FALSE; }
    if (bytes && !user_writable(bytes, sizeof *bytes)) { set_wsa(WSAEFAULT); return FALSE; }
    if (l.s->state != ST_LISTENING || a.s->type != SOCK_STREAM || a.s->state != ST_FRESH || !unbound(a.s, a.fd)) { set_wsa(WSAEINVAL); return FALSE; }
    if (!rmlen) { set_wsa(WSAEFAULT); return FALSE; }   /* Windows takes any local size and any remote size but 0; an address that does not fit is cut */
    uint64_t total = (uint64_t)rlen + (uint64_t)llen + (uint64_t)rmlen;
    if (total > UINT32_MAX || total > (uint64_t)SIZE_MAX || (uintptr_t)buf + (size_t)total < (uintptr_t)buf ||
        (rlen && !user_writable_noww(buf, rlen)) ||
        (llen && !user_writable_noww((char *)buf + rlen, llen)) ||
        !user_writable_noww((char *)buf + rlen + llen, rmlen)) {
        set_wsa(WSAEFAULT); return FALSE;
    }
    sock_op *op = new_op(l.o.get(), ov, nullptr);
    if (!op) { set_wsa(WSAENOBUFS); return FALSE; }
    pthread_mutex_lock(&a.s->m);
    bool a_closed = a.s->closed;
    if (a_closed || a.s->state != ST_FRESH || __atomic_exchange_n(&a.s->accept_pending, true, __ATOMIC_ACQ_REL)) {
        pthread_mutex_unlock(&a.s->m);
        discard(op);
        set_wsa(a_closed ? WSAENOTSOCK : WSAEINVAL);
        return FALSE;
    }
    pthread_mutex_unlock(&a.s->m);
    op->kind = OP_ACCEPT;
    op->acc = a.o.release(); op->abuf = (char *)buf; op->rlen = rlen; op->llen = llen; op->rmlen = rmlen;
    return submit(l.s, op, true, bytes) == 0;
}
/* An address block is { int length; sockaddr } (put_addr_block). A block too small to hold one leaves its outputs
 * untouched, as Windows (bug: both were zeroed first and a zero local size dropped the remote address too). */
static WINAPI void accept_addr_block(char *p, DWORD space, void **addr, int *addr_len)
{
    int n = 0;
    if (space < 4 + 2 || !user_readable(p, 4) || !tt_peek_copy(&n, p, 4)) return;
    if (n < 0 || (DWORD)n > space - 4) n = (int)(space - 4);
    if (addr && user_writable(addr, sizeof *addr)) (void)tt_poke<false>(addr, (void *)(p + 4));
    if (addr_len && user_writable(addr_len, sizeof *addr_len)) (void)tt_poke<false>(addr_len, n);
}
static WINAPI void tt_GetAcceptExSockaddrs(void *buf, DWORD rlen, DWORD llen, DWORD rmlen, void **local, int *local_len, void **remote, int *remote_len)
{
    uint64_t end = (uint64_t)rlen + (uint64_t)llen + (uint64_t)rmlen;
    if (!buf || end > UINT32_MAX || end > (uint64_t)SIZE_MAX || (uintptr_t)buf + (size_t)end < (uintptr_t)buf) {   /* no buffer to point into: nothing */
        if (local && user_writable(local, sizeof *local)) (void)tt_poke<false>(local, (void *)nullptr);
        if (local_len && user_writable(local_len, sizeof *local_len)) (void)tt_poke<false>(local_len, 0);
        if (remote && user_writable(remote, sizeof *remote)) (void)tt_poke<false>(remote, (void *)nullptr);
        if (remote_len && user_writable(remote_len, sizeof *remote_len)) (void)tt_poke<false>(remote_len, 0);
        return;
    }
    accept_addr_block((char *)buf + rlen, llen, local, local_len);
    accept_addr_block((char *)buf + rlen + llen, rmlen, remote, remote_len);
}
extern int tt_ws2_un_err_map(const sockaddr_storage &ss, int e, bool is_bind);   /* ws2_32.cpp */

static int submit_pending(tt_sock *s, sock_op *op);
static WINAPI BOOL tt_ConnectEx(SOCKET h, const void *name, int namelen, void *sendbuf, DWORD sendlen, DWORD *sent, WSAOV *ov)
{
    tt::KeepErrno keep_errno;
    sref r; if (!r.get(h)) return FALSE;
    if (!name || namelen < 2 || !user_readable(name, (size_t)namelen)) { set_wsa(WSAEFAULT); return FALSE; }
    if (!ov) { set_wsa(ERROR_INVALID_PARAMETER); return FALSE; }   /* bug: WSAEFAULT */
    if (!user_writable(ov, sizeof *ov) || !tt_poke<true>(&ov->Internal, (ULONG_PTR)S_PENDING)) { set_wsa(WSAEFAULT); return FALSE; }
    if (r.s->state == ST_LISTENING || __atomic_load_n(&r.s->accept_pending, __ATOMIC_ACQUIRE)) { set_wsa(WSAEINVAL); return FALSE; }
    settle_connect(r.s, r.fd);   /* a connect() that ended unwatched is not under way any more */
    if (r.s->state == ST_CONNECTED) { set_wsa(WSAEISCONN); return FALSE; }
    /* ConnectEx needs a bound socket and no connect() or ConnectEx under way (bug: WSAEALREADY) */
    if (r.s->state == ST_CONNECTING || unbound(r.s, r.fd)) { set_wsa(WSAEINVAL); return FALSE; }
    if (sendlen && (!sendbuf || !user_readable(sendbuf, sendlen))) { set_wsa(WSAEFAULT); return FALSE; }
    char *sbuf = nullptr;
    if (sendbuf && sendlen) {
        if (!(sbuf = (char *)malloc(sendlen))) { set_wsa(WSAENOBUFS); return FALSE; }
        if (!tt_peek_copy(sbuf, sendbuf, sendlen)) { free(sbuf); set_wsa(WSAEFAULT); return FALSE; }
    }
    sockaddr_storage ss; socklen_t n = addr_in(name, namelen, &ss);
    /* an IPv6 address for an IPv4 socket: the transport refuses the address (Win11: WSAEADDRNOTAVAIL, the host's EAFNOSUPPORT) */
    if (r.s->family == AF_INET && ss.ss_family == AF_INET6) { free(sbuf); set_wsa(WSAEADDRNOTAVAIL); return FALSE; }
    un_host uh;
    if (ss.ss_family == AF_UNIX) {
        const auto *ua = (const sockaddr_un *)&ss;
        if (n <= (socklen_t)offsetof(sockaddr_un, sun_path) || (!ua->sun_path[0] && (n <= (socklen_t)offsetof(sockaddr_un, sun_path) + 1 || !ua->sun_path[1]))) {
            free(sbuf); set_wsa(WSAEINVAL); return FALSE;
        }
        if (int e = un_path_in(ss, n, &uh)) { free(sbuf); set_wsa(e); return FALSE; }
    }
    if (__atomic_load_n(&r.s->state, __ATOMIC_ACQUIRE) == ST_FRESH) {
        pthread_mutex_lock(&r.s->m);
        __atomic_store_n(&r.s->errs[4], 0, __ATOMIC_RELEASE); r.s->connect_err = 0; r.s->peek_err = 0; r.s->err_told = true;
        pthread_mutex_unlock(&r.s->m);
    }
    int rc = sock_connect(r.s, r.fd, (sockaddr *)&ss, n);
    /* NETST-14 / PH1-ION-13: after DisconnectEx(TF_REUSE_SOCKET) rebind_connector binds the new fd to the old
     * local port; Linux briefly refuses connect to the same peer with EADDRNOTAVAIL while the old 4-tuple settles.
     * Offload retries asynchronously to the Winsock reactor timer instead of blocking the calling thread. */
    bool defer_retry = false;
    if (rc < 0 && errno == EADDRNOTAVAIL && r.s->ex_connector && r.s->type == SOCK_STREAM && (ss.ss_family == AF_INET || ss.ss_family == AF_INET6)) {
        bool is_bad_dest = (ss.ss_family == AF_INET && (!((const sockaddr_in *)&ss)->sin_addr.s_addr || !((const sockaddr_in *)&ss)->sin_port)) ||
                           (ss.ss_family == AF_INET6 && (IN6_IS_ADDR_UNSPECIFIED(&((const sockaddr_in6 *)&ss)->sin6_addr) || !((const sockaddr_in6 *)&ss)->sin6_port));
        if (!is_bad_dest) defer_retry = true;
    }
    if (__builtin_expect(tt_debug, 0)) {   /* the peer: the only place an overlapped connect names it */
        static unsigned conn_ex_n;
        extern bool tt_trace_budget(unsigned *n, const char *what);
        if (tt_trace_budget(&conn_ex_n, "ConnectEx")) {
            extern void tt_ws_fmt_peer(const sockaddr_storage &ss, char *out, size_t cap);   /* ws2_32_sock.cpp */
            char b[80] = ""; int e = errno;
            tt_ws_fmt_peer(ss, b, sizeof b);
            TT_TRACE("ConnectEx(%p fd %d family %d %s, ov %p) -> %s\n", (void *)h, r.fd, (int)ss.ss_family, b, (void *)ov, defer_retry ? "deferred-retry" : (rc ? strerror(e) : "connected"));
            errno = e;
        }
    }
    if (!defer_retry && rc && errno != EINPROGRESS) {
        int e = errno;
        free(sbuf);
        if (ss.ss_family == AF_UNIX) {
            errno = tt_ws2_un_err_map(ss, e, false);
            fail();
            return FALSE;   /* Win11 sweep114: AF_UNIX ConnectEx fails synchronously, Internal stays 0x103 */
        }
        if (e == ECONNREFUSED || e == ENETUNREACH || e == EHOSTUNREACH || e == ETIMEDOUT || e == ECONNRESET) {
            /* the host knows the outcome at once (no route): on Windows a connection that cannot be made is still
             * pending first and completes with the error (event, port, Internal), exactly once */
            pthread_mutex_lock(&r.s->m);
            r.s->connect_err = e;
            __atomic_store_n(&r.s->errs[4], errno_to_wsa(e), __ATOMIC_RELEASE);
            r.s->afd_mute = 0;
            update_interest(r.s);
            pthread_mutex_unlock(&r.s->m);
            sock_op *op = new_op(r.o.get(), ov, nullptr);
            if (!op) { set_wsa(WSAENOBUFS); return FALSE; }
            op->kind = OP_CONNECT;
            tt_overlapped_start(ov);
            (void)tt_poke<false>(&ov->InternalHigh, (ULONG_PTR)0);
            (void)tt_poke<true>(&ov->Internal, (ULONG_PTR)S_PENDING);
            finish(op, errno_status(e), false);
            set_wsa(WSA_IO_PENDING);
            return FALSE;
        }
        if (e == EISCONN) complete_connecting(r.s);
        errno = e; fail(); return FALSE;   /* a wrong argument or state: no completion */
    }
    if (ss.ss_family == AF_UNIX) un_path_set(r.s, uh, true);
    sock_op *op = new_op(r.o.get(), ov, nullptr);
    if (!op) { free(sbuf); set_wsa(WSAENOBUFS); return FALSE; }
    if (!defer_retry) set_state(r.s, ST_CONNECTING);
    op->kind = OP_CONNECT;
    if (defer_retry) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        int64_t now = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
        op->connect_retry = true;
        op->to = ss;
        op->tolen = n;
        op->connect_retry_next_ns = now + 1000000LL;
        op->connect_retry_deadline_ns = now + 80000000LL;
    }
    if (sbuf) {
        op->send_buf = sbuf;
        op->iov_push({ op->send_buf, sendlen });
        op->total = sendlen;
    }
    (void)sent;   /* only for a ConnectEx that finishes at once, and it never does on Windows */
    return submit_pending(r.s, op) == 0;   /* also a refusal the host knows already arrives as the completion (bug: FALSE with WSAECONNREFUSED, no completion) */
}
namespace tt_ws2 { bool ov_init_pending_locked(WSAOV *ov, bool has_cb, bool zero_high); }
/* queue an operation that completes later even when it could finish now (TransmitFile, TransmitPackets
 * report ERROR_IO_PENDING on Windows) */
static int submit_pending(tt_sock *s, sock_op *op)
{
    WSAOV *ov = op->ov;
    if (!user_writable(ov, sizeof *ov)) { discard(op); set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (op->connect_retry && !reactor_ensure()) { discard(op); set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
    SndSlowGuard sg(s);
    pthread_mutex_lock(&s->m);
    if (s->closed) { pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
    if (op->connect_retry && (s->state != ST_FRESH || !s->wq.empty())) {
        pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAEINVAL); return SOCKET_ERROR;
    }
    if (!s->wq.push_back(op)) { pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
    if (!ov_init_pending_locked(ov, op->cb != nullptr, true)) {
        s->wq.pop_back();
        pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAEFAULT); return SOCKET_ERROR;
    }
    if (op->connect_retry && !connect_retry_register_locked(s, op)) {
        s->wq.pop_back();
        pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAENOBUFS); return SOCKET_ERROR;
    }
    bool wake_retry = op->connect_retry;
    if (wake_retry) set_state_connecting_locked(s);
    op_mark_busy(op);
    __atomic_store_n(&s->wq_len, (uint32_t)s->wq.size(), __ATOMIC_RELEASE);
    int r = queued_unlock(s);
    if (wake_retry) connect_retry_wake();
    return r;
}
/* without an OVERLAPPED: run the transmission on this thread, waiting for room. SO_SNDTIMEO does not count (sweep217
 * sendlimit.TransmitFile.*; TransmitPackets is not recorded) */
static BOOL xmit_sync(sref &r, sock_op *op)
{
    for (;;) {
        DWORD st = 0;
        bool wq_busy = false;
        int a = 0;
        {
            SndSlowGuard sg(r.s);
            pthread_mutex_lock(&r.s->m);
            if (r.s->closed) { pthread_mutex_unlock(&r.s->m); free_op(op); set_wsa(WSAENOTSOCK); return FALSE; }
            wq_busy = !r.s->wq.empty();
            if (!wq_busy) {
                tt::KeepErrno keep_errno;
                a = attempt_xmit(r.s, op, &st);
            }
            pthread_mutex_unlock(&r.s->m);
        }
        if (a) {
            free_op(op);
            if (st) { set_wsa(status_wsa(st)); return FALSE; }
            set_wsa(0);
            return TRUE;
        }
        if (wq_busy) {
            if (int e = wait_queue(r, false, 0, true, false); e && !__atomic_load_n(&r.s->closed, __ATOMIC_ACQUIRE)) {
                free_op(op);
                { tt::KeepErrno keep_errno; errno = e; fail(); }
                return FALSE;
            }
            continue;
        }
        if (!wait_fd(r, POLLOUT, 0)) { free_op(op); fail(); return FALSE; }
    }
}
static bool xmit_connected(sref &r)
{
    sockaddr_storage ss; socklen_t l = sizeof ss;
    if (r.s->state == ST_CONNECTED || !getpeername(r.fd, (sockaddr *)&ss, &l)) return true;
    set_wsa(WSAENOTCONN);
    return false;
}
/* a file handle's own fd for the operation, from offset `off` (-1: the file pointer; with zero_is_pointer, 0 on a
 * synchronous file handle too, as AFD's TransmitFile does); len 0: to the end */
static bool xmit_file_seg(HANDLE file, int64_t off, uint64_t len, xmit_seg *x, bool zero_is_pointer = false)
{
    tt::Ref f = tt::handle(file, TT_OBJ_FILE);
    if (!f || f->u.file.fd < 0 || f->u.file.sock || f->u.file.pipe || f->u.file.is_dir) { set_wsa(WSAEINVAL); return false; }
    int fd = f->u.file.fd;
    if (off < 0 || (!off && zero_is_pointer && !f->u.file.overlapped)) off = lseek(fd, 0, SEEK_CUR);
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
 * stays where it is (Win11 26100); offset 0 of a synchronous file handle is its file pointer), tail buffer;
 * TF_DISCONNECT/TF_REUSE_SOCKET end the connection (bug: it was not implemented). A byte count past the end
 * of the file fails with WSAEINVAL and sends nothing (Win11 26100: an overlapped call pends and completes so) */
static WINAPI BOOL tt_TransmitFile(SOCKET h, HANDLE file, DWORD n, DWORD per_send, WSAOV *ov, void *buffers, DWORD flags)
{
    (void)per_send;
    sref r;
    sock_op *op = nullptr;
    {
        tt::KeepErrno keep_errno;
        if (!r.get(h)) return FALSE;
        if (!xmit_connected(r)) return FALSE;
        if ((flags & TF_REUSE_SOCKET) && !(flags & TF_DISCONNECT)) { set_wsa(WSAEINVAL); return FALSE; }
        if (ov && !user_writable(ov, sizeof *ov)) { set_wsa(WSAEFAULT); return FALSE; }
        WS_TRANSMIT_FILE_BUFFERS bsnap{};
        bool has_b = false;
        if (buffers) {
            if (!user_readable(buffers, sizeof bsnap)) { set_wsa(WSAEFAULT); return FALSE; }
            memcpy(&bsnap, buffers, sizeof bsnap);
            if (bsnap.Head && bsnap.HeadLength && !user_readable(bsnap.Head, bsnap.HeadLength)) { set_wsa(WSAEFAULT); return FALSE; }
            if (bsnap.Tail && bsnap.TailLength && !user_readable(bsnap.Tail, bsnap.TailLength)) { set_wsa(WSAEFAULT); return FALSE; }
            has_b = true;
        }
        op = ov ? new_op(r.o.get(), ov, nullptr) : alloc_op();
        if (!op) { set_wsa(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        op->kind = OP_XMIT; op->xflags = flags;
        if (has_b && bsnap.Head && bsnap.HeadLength) {
            xmit_seg x; x.buf = (const char *)bsnap.Head; x.len = bsnap.HeadLength;
            if (!op->segs_push(x)) { if (ov) discard(op); else free_op(op); set_wsa(WSAENOBUFS); return FALSE; }
        }
        if (file) {
            xmit_seg x;
            int64_t off = ov ? (int64_t)(((uint64_t)ov->OffsetHigh << 32) | ov->Offset) : -1;
            if (!xmit_file_seg(file, off, n, &x, true)) { if (ov) discard(op); else free_op(op); return FALSE; }
            if (n && x.len < n) {
                close(x.fd);
                if (!ov) { free_op(op); set_wsa(WSAEINVAL); return FALSE; }
                tt_overlapped_start(ov);
                ov->InternalHigh = 0;
                __atomic_store_n(&ov->Internal, (ULONG_PTR)S_PENDING, __ATOMIC_RELEASE);
                finish(op, 0xC000000D /* STATUS_INVALID_PARAMETER */, false);
                set_wsa(WSA_IO_PENDING);
                return FALSE;
            }
            if (!op->segs_push(x)) { close(x.fd); if (ov) discard(op); else free_op(op); set_wsa(WSAENOBUFS); return FALSE; }
        }
        if (has_b && bsnap.Tail && bsnap.TailLength) {
            xmit_seg x; x.buf = (const char *)bsnap.Tail; x.len = bsnap.TailLength;
            if (!op->segs_push(x)) { if (ov) discard(op); else free_op(op); set_wsa(WSAENOBUFS); return FALSE; }
        }
        if (ov) return submit_pending(r.s, op) == 0;
    }
    return xmit_sync(r, op);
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
    sref r;
    sock_op *op = nullptr;
    {
        tt::KeepErrno keep_errno;
        if (!r.get(h)) return FALSE;
        if (count) {
            size_t bytes = 0;
            if (!els || __builtin_mul_overflow((size_t)count, sizeof *els, &bytes)) { set_wsa(WSAEFAULT); return FALSE; }
            if (!user_readable(els, bytes)) { set_wsa(WSAEFAULT); return FALSE; }
        }
        if (!xmit_connected(r)) return FALSE;
        if ((flags & TF_REUSE_SOCKET) && !(flags & TF_DISCONNECT)) { set_wsa(WSAEINVAL); return FALSE; }
        if (ov && !user_writable(ov, sizeof *ov)) { set_wsa(WSAEFAULT); return FALSE; }
        op = ov ? new_op(r.o.get(), ov, nullptr) : alloc_op();
        if (!op) { set_wsa(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (count && !op->segs_reserve(count)) { if (ov) discard(op); else free_op(op); set_wsa(WSAENOBUFS); return FALSE; }
        op->kind = OP_XMIT; op->xflags = flags;
        for (DWORD i = 0; i < count; i++) {
            WS_TP_ELEMENT e;
            memcpy(&e, &els[i], sizeof e);
            bool mem = e.dwElFlags & TP_ELEMENT_MEMORY, file = e.dwElFlags & TP_ELEMENT_FILE;
            if (mem == file) { if (ov) discard(op); else free_op(op); set_wsa(WSAEINVAL); return FALSE; }
            xmit_seg x;
            if (mem) {
                x.buf = (const char *)e.pBuffer; x.len = e.cLength;
                if (e.cLength && (!e.pBuffer || !user_readable(e.pBuffer, e.cLength))) { if (ov) discard(op); else free_op(op); set_wsa(WSAEFAULT); return FALSE; }
            }
            else if (!xmit_file_seg(e.hFile, e.nFileOffset, e.cLength, &x)) { if (ov) discard(op); else free_op(op); return FALSE; }
            x.eop = e.dwElFlags & TP_ELEMENT_EOP;
            op->segs_push(x);
        }
        if (ov) return submit_pending(r.s, op) == 0;
    }
    return xmit_sync(r, op);
}
/* DisconnectEx: the graceful close of the sending side; TF_REUSE_SOCKET makes the socket ready for
 * AcceptEx/ConnectEx again. With an OVERLAPPED it reports ERROR_IO_PENDING, as on Windows. */
static WINAPI BOOL tt_DisconnectEx(SOCKET h, WSAOV *ov, DWORD flags, DWORD reserved)
{
    sref r;
    sock_op *sop = nullptr;
    {
        tt::KeepErrno keep_errno;
        if (!r.get(h)) return FALSE;
        if (reserved || (flags & ~(DWORD)TF_REUSE_SOCKET)) { set_wsa(WSAEINVAL); return FALSE; }
        if (ov && !user_writable(ov, sizeof *ov)) { set_wsa(WSAEFAULT); return FALSE; }
        sockaddr_storage ss; socklen_t l = sizeof ss;
        if (r.s->state != ST_CONNECTED && getpeername(r.fd, (sockaddr *)&ss, &l)) { set_wsa(WSAENOTCONN); return FALSE; }   /* bug: succeeded */
        sock_op *op = ov ? new_op(r.o.get(), ov, nullptr) : nullptr;
        if (ov && !op) { set_wsa(WSAENOBUFS); return FALSE; }
        SndSlowGuard sg(r.s);
        pthread_mutex_lock(&r.s->m);
        if (r.s->closed) { pthread_mutex_unlock(&r.s->m); if (op) discard(op); set_wsa(WSAENOTSOCK); return FALSE; }
        if (r.s->snd_buf || !r.s->wq.empty()) {
            if (ov) {
                op->kind = OP_XMIT;
                op->xflags = TF_DISCONNECT | (flags & TF_REUSE_SOCKET);
                if (!r.s->wq.push_back(op)) { pthread_mutex_unlock(&r.s->m); discard(op); set_wsa(WSAENOBUFS); return FALSE; }
                if (!ov_init_pending_locked(ov, false, true)) {
                    r.s->wq.pop_back();
                    pthread_mutex_unlock(&r.s->m); discard(op); set_wsa(WSAEFAULT); return FALSE;
                }
                __atomic_store_n(&r.s->wr_shut, true, __ATOMIC_SEQ_CST);
                qlen_wake(r.s, &r.s->wq_waiting);
                op_mark_busy(op);
                __atomic_store_n(&r.s->wq_len, (uint32_t)r.s->wq.size(), __ATOMIC_RELEASE);
                return queued_unlock(r.s) == 0;
            }
            __atomic_store_n(&r.s->wr_shut, true, __ATOMIC_SEQ_CST);
            qlen_wake(r.s, &r.s->wq_waiting);
            pthread_mutex_unlock(&r.s->m);
            sop = alloc_op();
            if (!sop) { set_wsa(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            sop->kind = OP_XMIT;
            sop->xflags = TF_DISCONNECT | (flags & TF_REUSE_SOCKET);
        } else {
            if (shutdown(r.fd, SHUT_WR) && errno != ENOTCONN) { pthread_mutex_unlock(&r.s->m); if (op) discard(op); fail(); return FALSE; }
            __atomic_store_n(&r.s->wr_shut, true, __ATOMIC_RELAXED);
            if (flags & TF_REUSE_SOCKET) {
                if (!reuse_locked(r.s)) { pthread_mutex_unlock(&r.s->m); if (op) discard(op); fail(); return FALSE; }
            }
            pthread_mutex_unlock(&r.s->m);
            if (op) discard(op);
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
    }
    return xmit_sync(r, sop);
}
/* recv that reports a datagram cut short as MSG_PARTIAL with the bytes received, not WSAEMSGSIZE */
static WINAPI int tt_WSARecvEx(SOCKET h, char *b, int len, int *flags)
{
    if (!flags || !user_writable(flags, sizeof *flags)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (r.s->type == SOCK_STREAM) { int n = tt_recv(h, b, len, *flags); if (n >= 0) *flags = 0; return n; }
    if (len < 0) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    int ref_e = 0;
    { tt::KeepErrno keep_errno; ref_e = recv_refused(r.s, r.fd, h); }
    if (ref_e) { set_wsa(ref_e); return SOCKET_ERROR; }
    iovec v = { b, (size_t)(len > 0 ? len : 0) };
    msghdr m = {}; m.msg_iov = &v; m.msg_iovlen = 1;
    ssize_t k = do_recvmsg(r, &m, host_rflags(*flags));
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

/* IP Helper saw an address change: the socket's SIO_ADDRESS_LIST_CHANGE requests complete */
static void addr_changed(void *p)
{
    tt_object *o = (tt_object *)p;
    std::vector<sock_op *> c;
    if (tt_sock *s = o->u.file.sock) {
        pthread_mutex_lock(&s->m);
        for (auto it = s->notes.begin(); it != s->notes.end(); ) {
            if ((*it)->xflags == 0x2000747A /* SIO_IDEAL_SEND_BACKLOG_CHANGE */) { ++it; continue; }
            if (!tt::try_vec_grow(c, c.size() + 1u)) break;
            c.push_back(*it); it = s->notes.erase(it);
        }
        s->note_armed = false;
        if (!c.empty()) finishing_begin();
        pthread_mutex_unlock(&s->m);
    }
    if (!c.empty()) {
        for (sock_op *op : c) finish(op, 0, false);
        finishing_end();
    }
    tt_object_release(o);
}
/* the socket goes away (sock_teardown, which cleared note_armed): IP Helper's hook and its reference go too
 * (bug: kept until the next address change, days on a stable network) */
void tt_ws2::addr_note_disarm(tt_object *o)
{
    if (tt_iphlp_off_addr_change(addr_changed, o)) tt_object_release(o);
}
extern WINAPI tt_object *tt_handle_get_ms(HANDLE h, int type, DWORD *access_out);
extern WINAPI void tt_object_destroy_ms(tt_object *o);

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

#if TT_64
extern "C" {
WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall3_ms(long nr, long a1, long a2, long a3);
}
static WINAPI __attribute__((noinline, cold)) void ext_nosuspend_leave_slow(void) { tt_nosuspend_leave_slow(); }
static inline __attribute__((always_inline)) void ext_nosuspend_leave(void)
{
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(--tt_nosuspend == 0, 1)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) ext_nosuspend_leave_slow();
    }
}
static inline __attribute__((always_inline)) void ext_obj_release(tt_object *o)
{
    if (__builtin_expect(__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0, 0))
        tt_object_destroy_ms(o);
}
struct ext_sref_fast {
    tt_sock *s = nullptr;
    tt_object *o;
    int fd;
    tt_thread *owner;
    int slot;
    uintptr_t mark;
    __attribute__((always_inline)) bool acquire(SOCKET h)
    {
        if (__builtin_expect(__atomic_load_n(&wsa_started, __ATOMIC_RELAXED) <= 0 || in_blocking.get(), 0))
            return false;
        tt_object *obj = tt_handle_get_ms((HANDLE)h, TT_OBJ_FILE, nullptr);
        if (__builtin_expect(!obj, 0)) return false;
        tt_sock *sk = __atomic_load_n(&obj->u.file.sock, __ATOMIC_ACQUIRE);
        tt_thread *me = sock_me;
        if (__builtin_expect(!sk || !me, 0)) {
            ext_obj_release(obj);
            return false;
        }
        pin_table *pt = (pin_table *)me->sock_pins;
        uintptr_t mk = (uintptr_t)this;
        if (__builtin_expect(!pt || pt->n >= pt->cap || (pt->n && pt->low < mk), 0)) {
            ext_obj_release(obj);
            return false;
        }
        tt_nosuspend_enter();
        __atomic_add_fetch(&sk->inflight, 1, __ATOMIC_SEQ_CST);
        int sl = (int)pt->n++;
        pt->r[sl] = { sk, obj, mk };
        if (mk < pt->low) pt->low = mk;
        ext_nosuspend_leave();
        int f = __atomic_load_n(&obj->u.file.fd, __ATOMIC_SEQ_CST);
        o = obj; s = sk; fd = f; owner = me; slot = sl; mark = mk;
        if (__builtin_expect(f < 0, 0)) { release(); return false; }
        return true;
    }
    __attribute__((always_inline)) void release()
    {
        if (!s) return;
        tt_nosuspend_enter();
        bool mine = true;
        pin_table *pt = (pin_table *)owner->sock_pins;
        if (__builtin_expect(pt && (uint32_t)slot < pt->n && pt->r[slot].pin == s && pt->r[slot].mark == mark, 1)) {
            pt->r[slot].pin = nullptr;
            while (pt->n && !pt->r[pt->n - 1].pin) pt->n--;
            if (!pt->n) pt->low = UINTPTR_MAX;
        } else {
            mine = false;
        }
        if (__builtin_expect(mine, 1)) {
            if (__builtin_expect(__atomic_sub_fetch(&s->inflight, 1, __ATOMIC_SEQ_CST) == 0 &&
                                 __atomic_load_n(&s->nretired, __ATOMIC_SEQ_CST) != 0, 0))
                sref_close_retired_ms(s);
        }
        ext_nosuspend_leave();
        if (__builtin_expect(mine, 1)) ext_obj_release(o);
        s = nullptr;
    }
    void transfer_to(sref &dst)
    {
        dst.o = tt::Ref(o);
        dst.s = s;
        dst.fd = fd;
        dst.pin = s;
        dst.owner = owner;
        dst.slot = slot;
        dst.mark = mark;
        s = nullptr;
    }
    __attribute__((always_inline)) ~ext_sref_fast() { release(); }
};
#else
struct ext_sref_fast {
    tt_sock *s = nullptr;
    void transfer_to(sref &) {}
};
#endif

static inline bool ext_sref_take(sref &r, SOCKET h, ext_sref_fast *rf)
{
    if (rf && rf->s) { rf->transfer_to(r); return true; }
    return r.get(h);
}

static inline bool wsa_guid_eq(const WS_GUID &a, const WS_GUID &b)
{
    if (a.Data1 != b.Data1 || a.Data2 != b.Data2 || a.Data3 != b.Data3) return false;
    uint64_t x, y;
    memcpy(&x, a.Data4, 8);
    memcpy(&y, b.Data4, 8);
    return x == y;
}

static WINAPI __attribute__((noinline)) int wsa_ioctl_slow(SOCKET h, DWORD code, void *in, DWORD inl, void *out, DWORD outl, DWORD *ret, WSAOV *ov, void *cb)
{
    tt::KeepErrno keep_errno;
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    /* the kernel probes what the code says it reads (IOC_IN) and writes (IOC_OUT); a synchronous call
       needs the byte count (bug: these crashed or succeeded) */
    if (!ret || !user_writable(ret, sizeof *ret) || (ov && !user_writable(ov, sizeof *ov))) return fault();   /* the count is needed with an OVERLAPPED, too */
    if ((code & 0x80000000) && in && !user_readable(in, inl)) return fault();
    if ((code & 0x40000000) && out && !user_writable(out, outl)) return fault();
    /* the count: 0 on most failures; the checks ws2_32 makes before the driver leave it as it was */
    const DWORD ret_in = *ret;
    auto keep_fail = [&](int e) { *ret = ret_in; set_wsa(e); return SOCKET_ERROR; };
    *ret = 0;
    /* finished at once: the error cleared as on Windows; with an OVERLAPPED the completion still goes out,
       with 0 bytes transferred in OVERLAPPED/IOCP/APC while *ret carries the synchronous byte count */
    auto done = [&](DWORD n, bool keep_ret = false) {
        *ret = keep_ret ? ret_in : n; set_wsa(0);
        if (ov && cb) {
            ov->InternalHigh = 0; __atomic_store_n(&ov->Internal, (ULONG_PTR)0, __ATOMIC_SEQ_CST);
            tt_ov_wake_if_needed(ov);
            queue_apc_args(tt_current(), { (ws_cb)cb, 0, 0, ov, false });
        } else if (ov) tt_overlapped_complete(r.o.get(), ov, 0, 0, true);
        return 0;
    };
    switch (code) {
    case FIONBIO_W: case FIONREAD_W: case SIOCATMARK_W: {
        if (code == FIONBIO_W && (!in || inl < 4)) return keep_fail(WSAEFAULT);
        if (code != FIONBIO_W && (!out || outl < 4)) return keep_fail(WSAEFAULT);   /* the count as it was */
        ULONG v = code == FIONBIO_W ? *(ULONG *)in : 0;
        if (tt_ioctlsocket(h, (LONG)code, &v)) return SOCKET_ERROR;
        if (code != FIONBIO_W) { *(ULONG *)out = v; return done(4); }
        return done(0);
    }
    case 0xC8000006: {   /* SIO_GET_EXTENSION_FUNCTION_POINTER */
        if (!in || inl < sizeof(WS_GUID) || !out || outl < sizeof(void *)) return keep_fail(WSAEFAULT);
        for (auto &e : ext_fns) if (!memcmp(&e.g, in, sizeof(WS_GUID))) { *(void **)out = e.fn; return done(sizeof(void *)); }
        return keep_fail(WSAEINVAL);   /* an unknown GUID: the count and the OVERLAPPED untouched */
    }
    case 0x48000022: case 0x4800001B: case 0x4800001C: case 0x4800001D:   /* SIO_BASE_HANDLE, SIO_BSP_HANDLE(_SELECT/_POLL) */
        if (code == 0x48000022 && ov) break;
        if (!out || outl < sizeof(SOCKET)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        *(SOCKET *)out = h; return done(sizeof(SOCKET));
    case 0x98000004: {   /* SIO_KEEPALIVE_VALS: { onoff, keepalivetime ms, keepaliveinterval ms } */
        if (r.s->type != SOCK_STREAM) { set_wsa(WSAEOPNOTSUPP); return SOCKET_ERROR; }
        if (!in || !inl) return ov ? keep_fail(WSAEFAULT) : (set_wsa(WSAEFAULT), SOCKET_ERROR);
        if (ov) __atomic_store_n(&ov->Internal, (ULONG_PTR)S_PENDING, __ATOMIC_RELEASE);
        if (inl < 12) return ov ? keep_fail(WSAEFAULT) : (set_wsa(WSAEFAULT), SOCKET_ERROR);
        const ULONG *k = (const ULONG *)in;
        int on = k[0] != 0, idle = (int)(k[1] / 1000), intvl = (int)(k[2] / 1000);
        setsockopt(r.fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on);
        if (on) { if (idle < 1) idle = 1; if (intvl < 1) intvl = 1; setsockopt(r.fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle); setsockopt(r.fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof intvl); }
        return done(0, ov && !cb);
    }
    case 0x9800000C: {   /* SIO_UDP_CONNRESET: whether ICMP port unreachable fails the next receive */
        /* the flag is a BOOLEAN to the driver: one byte is enough (bug: WSAEFAULT for less than a BOOL; .NET programs
           pass "new byte[] { Convert.ToByte(false) }", BattleBit Remastered's UDPSocket threw "Bad address"); a BOOL
           is on when any of its bytes is */
        if (!in || !inl) return keep_fail(WSAEFAULT);
        if (r.s->type != SOCK_DGRAM) return keep_fail(WSAEINVAL);
        bool on = false;
        for (DWORD i = 0; i < inl && i < sizeof(BOOL); i++) on |= ((const BYTE *)in)[i] != 0;
        if (!on) udp_note(r.s, udp_errq_take(r.fd, 0).cls);   /* a reset that already came is still the next receive's (Win11 26100) */
        __atomic_store_n(&r.s->udp_connreset, on, __ATOMIC_RELAXED);
        if (r.s->family == AF_INET || r.s->family == AF_INET6) udp_recverr(r.fd, r.s->family, on);
        return done(0, true);
    }
    case 0x98000010:   /* SIO_LOOPBACK_FAST_PATH: TCP only, takes a 4-byte int/BOOL */
        if (r.s->type != SOCK_STREAM) return keep_fail(WSAEOPNOTSUPP);
        if (!in || inl < sizeof(int) || !user_readable(in, sizeof(int))) return keep_fail(WSAEFAULT);
        return done(0);
    case 0x9800000F: case 0x98000011: case 0x98000018:   /* UDP_NETRESET, TCP_INITIAL_RTO, SET_PRIORITY_HINT */
    case 0x28000002:   /* SIO_ENABLE_CIRCULAR_QUEUEING */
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
            sockaddr_in bc = {}; bc.sin_family = (i->ifa_flags & IFF_BROADCAST) ? AF_INET : 0;   /* Windows reports limited broadcast or zero family */
            bc.sin_addr.s_addr = (i->ifa_flags & IFF_BROADCAST) ? INADDR_BROADCAST : 0;
            memcpy(row + 28, &bc, sizeof bc);
            rows.insert(rows.end(), row, row + sizeof row);
        }
        freeifaddrs(ifs);
        if (!out) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        auto complete_async = [&](DWORD st, DWORD wsa_err, DWORD n) {
            *ret = ret_in;
            if (cb) {
                ov->InternalHigh = n; __atomic_store_n(&ov->Internal, (ULONG_PTR)st, __ATOMIC_SEQ_CST);
                tt_ov_wake_if_needed(ov);
                queue_apc_args(tt_current(), { (ws_cb)cb, wsa_err, n, ov, false });
            } else tt_overlapped_complete(r.o.get(), ov, st, n, false);
            set_wsa(WSA_IO_PENDING);
            return SOCKET_ERROR;
        };
        if (outl < rows.size()) {
            if (ov) return complete_async(0xC0000023u /* STATUS_BUFFER_TOO_SMALL */, WSAEFAULT, 0);
            set_wsa(WSAEFAULT); return SOCKET_ERROR;
        }
        if (!rows.empty()) memcpy(out, rows.data(), rows.size());
        if (ov) return complete_async(0, 0, (DWORD)rows.size());
        return done((DWORD)rows.size());
    }
    case 0xC8000019: {   /* SIO_ADDRESS_LIST_SORT: reachable destinations first, otherwise in the given order */
        if (!in || !out || inl < sizeof(void *) || outl < sizeof(void *) ||
            !user_readable(in, sizeof(void *))) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        INT n = 0; memcpy(&n, in, sizeof n);
        if (n < 0 || (size_t)n > (inl - sizeof(void *)) / sizeof(WS_SOCKET_ADDRESS) ||
            (size_t)n > (outl - sizeof(void *)) / sizeof(WS_SOCKET_ADDRESS)) {
            set_wsa(WSAEFAULT); return SOCKET_ERROR;
        }
        size_t need = sizeof(void *) + (size_t)n * sizeof(WS_SOCKET_ADDRESS);
        if (!user_readable(in, need) || !user_writable(out, need)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        const WS_SOCKET_ADDRESS *src = (const WS_SOCKET_ADDRESS *)((const char *)in + sizeof(void *));
        std::vector<std::pair<int, WS_SOCKET_ADDRESS>> v;
        for (INT i = 0; i < n; i++) {
            WS_SOCKET_ADDRESS sa; memcpy(&sa, &src[i], sizeof sa);
            sockaddr_storage d; socklen_t dl = addr_in(sa.lpSockaddr, sa.iSockaddrLength, &d);
            bool ok = false;
            if (dl) {
                if (d.ss_family == AF_INET && !((sockaddr_in *)&d)->sin_port) ((sockaddr_in *)&d)->sin_port = htons(9);
                if (d.ss_family == AF_INET6 && !((sockaddr_in6 *)&d)->sin6_port) ((sockaddr_in6 *)&d)->sin6_port = htons(9);
                int u = socket(d.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
                if (u >= 0) {
                    int rc;
                    do { rc = connect(u, (sockaddr *)&d, dl); } while (rc < 0 && errno == EINTR);
                    ok = rc == 0;
                    close(u);
                }
            }
            v.push_back({ ok ? 0 : 1, sa });
        }
        std::stable_sort(v.begin(), v.end(), [](const std::pair<int, WS_SOCKET_ADDRESS> &a, const std::pair<int, WS_SOCKET_ADDRESS> &b) { return a.first < b.first; });
        memcpy(out, &n, sizeof n);
        WS_SOCKET_ADDRESS *dst = (WS_SOCKET_ADDRESS *)((char *)out + sizeof(void *));
        for (INT i = 0; i < n; i++) memcpy(&dst[i], &v[(size_t)i].second, sizeof(WS_SOCKET_ADDRESS));
        return done((DWORD)need);
    }
    case 0xD8000027: {   /* SIO_TCP_INFO: TCP_INFO_v0/v1 from the kernel's tcp_info */
        if (!in || inl < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        /* Version 1 (Windows 10 1809+) adds the send-limit tail (bug: v1 failed with WSAEINVAL;
           netcode queries v1 first and reads that as "no TCP info"). */
        DWORD ver = *(const DWORD *)in;
        if (ver > 1) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        if (r.s->type != SOCK_STREAM) { set_wsa(WSAEOPNOTSUPP); return SOCKET_ERROR; }
        struct WS_TCP_INFO_v0 {
            int State; ULONG Mss; alignas(8) uint64_t ConnectionTimeMs; BYTE TimestampsEnabled; ULONG RttUs, MinRttUs, BytesInFlight, Cwnd, SndWnd, RcvWnd, RcvBuf;
            alignas(8) uint64_t BytesOut, BytesIn; ULONG BytesReordered, BytesRetrans, FastRetrans, DupAcksIn, TimeoutEpisodes; BYTE SynRetrans;
        };
        struct WS_TCP_INFO_v1 {
            WS_TCP_INFO_v0 v0;
            ULONG SndLimTransRwin, SndLimTimeRwin; alignas(8) uint64_t SndLimBytesRwin;
            ULONG SndLimTransCwnd, SndLimTimeCwnd; alignas(8) uint64_t SndLimBytesCwnd;
            ULONG SndLimTransSnd, SndLimTimeSnd; alignas(8) uint64_t SndLimBytesSnd;
        };
        static_assert(sizeof(WS_TCP_INFO_v0) == 88, "TCP_INFO_v0 layout");
        static_assert(sizeof(WS_TCP_INFO_v1) == 136 && offsetof(WS_TCP_INFO_v1, SndLimTransRwin) == 88, "TCP_INFO_v1 layout");
        DWORD size = ver ? sizeof(WS_TCP_INFO_v1) : sizeof(WS_TCP_INFO_v0);
        if (!out || outl < size) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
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
        WS_TCP_INFO_v1 w1 = {};
        WS_TCP_INFO_v0 &w = w1.v0;
        w.State = ti.tcpi_state < 12 ? states[ti.tcpi_state] : 0;
        w.Mss = ti.tcpi_snd_mss;
        w.ConnectionTimeMs = connected_elapsed_ms(r.s);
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
        /* v1: Linux keeps the time (us) the sender was limited by the receive window and by the
           send buffer, and the total busy time; the rest of the busy time was congestion-window
           limited. Linux has no transition or byte counts per state: those stay 0. */
        w1.SndLimTimeRwin = (ULONG)(ti.tcpi_rwnd_limited / 1000);
        w1.SndLimTimeSnd = (ULONG)(ti.tcpi_sndbuf_limited / 1000);
        uint64_t lim = ti.tcpi_rwnd_limited + ti.tcpi_sndbuf_limited;
        w1.SndLimTimeCwnd = (ULONG)(ti.tcpi_busy_time > lim ? (ti.tcpi_busy_time - lim) / 1000 : 0);
        memcpy(out, &w1, size);
        return done(size);
    }
    case 0x88000009: case 0x8800000A: {   /* SIO_MULTIPOINT_LOOPBACK, SIO_MULTICAST_SCOPE */
        if (!in || inl < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        int v = *(const int *)in;
        bool v6 = r.s->family == AF_INET6;
        int opt = code == 0x88000009 ? (v6 ? IPV6_MULTICAST_LOOP : IP_MULTICAST_LOOP) : (v6 ? IPV6_MULTICAST_HOPS : IP_MULTICAST_TTL);
        if (setsockopt(r.fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP, opt, &v, sizeof v)) return fail();
        return done(0);
    }
    case 0x2000747A:   /* SIO_IDEAL_SEND_BACKLOG_CHANGE: stays pending until cancelled or closed (bug: un-queued, un-cancellable) */
        if (ov) {
            sock_op *op = new_op(r.o.get(), ov, cb);
            if (!op) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
            op->xflags = 0x2000747A;
            pthread_mutex_lock(&r.s->m);
            if (r.s->closed) { pthread_mutex_unlock(&r.s->m); discard(op); set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
            if (!r.s->notes.push_back(op)) { pthread_mutex_unlock(&r.s->m); discard(op); set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
            if (!ov_init_pending_locked(ov, cb != nullptr, true)) {
                r.s->notes.pop_back();
                pthread_mutex_unlock(&r.s->m); discard(op); set_wsa(WSAEFAULT); return SOCKET_ERROR;
            }
            op_mark_busy(op);
            pthread_mutex_unlock(&r.s->m);
            set_wsa(WSA_IO_PENDING); return SOCKET_ERROR;
        }
        set_wsa(WSAEWOULDBLOCK); return SOCKET_ERROR;
    case 0x4004747B:   /* SIO_IDEAL_SEND_BACKLOG_QUERY: connected stream sockets only (bug: any socket had one) */
        if (r.s->type != SOCK_STREAM) { set_wsa(WSAEOPNOTSUPP); return SOCKET_ERROR; }
        { sockaddr_storage pa; socklen_t pl = sizeof pa; if (getpeername(r.fd, (sockaddr *)&pa, &pl)) { set_wsa(WSAENOTCONN); return SOCKET_ERROR; } }
        if (!out || outl < 4) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        *(ULONG *)out = 65536; return done(4);
    case 0x28000017: {   /* SIO_ADDRESS_LIST_CHANGE: completes at the next address change (bug: never) */
        if (ov) {
            sock_op *op = new_op(r.o.get(), ov, cb);
            if (!op) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
            pthread_mutex_lock(&r.s->m);
            if (r.s->closed) { pthread_mutex_unlock(&r.s->m); discard(op); set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
            if (!r.s->notes.push_back(op)) { pthread_mutex_unlock(&r.s->m); discard(op); set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
            if (!ov_init_pending_locked(ov, cb != nullptr, true)) {
                r.s->notes.pop_back();
                pthread_mutex_unlock(&r.s->m); discard(op); set_wsa(WSAEFAULT); return SOCKET_ERROR;
            }
            op_mark_busy(op);
            bool arm = !r.s->note_armed; r.s->note_armed = true;
            pthread_mutex_unlock(&r.s->m);
            if (arm) {
                __atomic_add_fetch(&r.o->refs, 1, __ATOMIC_ACQ_REL);
                tt_iphlp_on_addr_change(addr_changed, r.o.get());
                /* closed meanwhile: sock_teardown's disarm may have come before the hook was there */
                if (__atomic_load_n(&r.s->closed, __ATOMIC_SEQ_CST)) tt_ws2::addr_note_disarm(r.o.get());
            }
            set_wsa(WSA_IO_PENDING); return SOCKET_ERROR;
        }
        if (r.s->nonblock) { set_wsa(WSAEWOULDBLOCK); return SOCKET_ERROR; }
        static void *s_notify;
        auto notify = (DWORD (WINAPI *)(HANDLE *, void *))tt_cached_builtin(&s_notify, "iphlpapi", "NotifyAddrChange");
        if (notify) notify(nullptr, nullptr);   /* blocks until a change */
        return done(0);
    }
    case 0x48000016: {   /* SIO_ADDRESS_LIST_QUERY: SOCKET_ADDRESS_LIST of this family's local addresses */
        /* Win11 26100 (x64 & WOW64 x86): IOC_OUT-only; non-zero input buffer returns WSAEINVAL with *ret = 0. */
        if (inl) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        ifaddrs *ifs = nullptr;
        if (getifaddrs(&ifs)) return fail();
        std::vector<sockaddr_storage> addrs;
        for (ifaddrs *i = ifs; i; i = i->ifa_next)
            /* connected adapters only: up with a carrier (bug: an up adapter without one, a docker0 or an unplugged
             * port, was listed; Windows reports a disconnected adapter's addresses nowhere, netlist.h) */
            if (i->ifa_addr && i->ifa_addr->sa_family == r.s->family && (i->ifa_flags & IFF_UP) && (i->ifa_flags & IFF_RUNNING) && !(i->ifa_flags & IFF_LOOPBACK)) {
                sockaddr_storage ss = {}; memcpy(&ss, i->ifa_addr, r.s->family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in)); addrs.push_back(ss);
            }
        freeifaddrs(ifs);
        int alen = r.s->family == AF_INET6 ? 28 : 16;
        /* SOCKET_ADDRESS_LIST: iAddressCount then Address[] at pointer alignment (4 on i386, 8 on x64).
         * Win11 26100: 0 < outl < sizeof(void *) returns WSAEINVAL with *ret = 0; else WSAEFAULT with need. */
        DWORD need = (DWORD)(sizeof(void *) + addrs.size() * (sizeof(WS_SOCKET_ADDRESS) + alen));
        if (outl && outl < sizeof(void *)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        *ret = need;
        if (!out || outl < need) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        if (addrs.empty()) memset(out, 0, sizeof(void *));
        *(INT *)out = (INT)addrs.size();
        WS_SOCKET_ADDRESS *sa = (WS_SOCKET_ADDRESS *)((char *)out + sizeof(void *));
        char *data = (char *)(sa + addrs.size());
        for (size_t i = 0; i < addrs.size(); i++) {
            int l = alen; addr_out(&addrs[i], (socklen_t)alen, data, &l);
            sa[i].lpSockaddr = data; sa[i].iSockaddrLength = alen; data += alen;
        }
        return done(need);
    }
    case 0xC8000014: {   /* SIO_ROUTING_INTERFACE_QUERY: the local address a datagram to *in would use */
        /* no or a short address: WSAEINVAL, an unknown family WSAEAFNOSUPPORT, no output WSAEFAULT, the count
         * untouched; the unspecified address has no route: WSAEINVAL (bug: WSAEFAULT, and 0.0.0.0 gave the
         * loopback address) */
        if (!in || inl < 16 /* sockaddr_in */) return keep_fail(WSAEINVAL);
        USHORT fam = *(const USHORT *)in;
        if (fam != 2 && fam != 23) return keep_fail(WSAEAFNOSUPPORT);
        if (fam == 23 && inl < 28) return keep_fail(WSAEINVAL);
        if (!out) return keep_fail(WSAEFAULT);
        sockaddr_storage dst; socklen_t dl = addr_in(in, (int)inl, &dst);
        if (!dl) return keep_fail(WSAEINVAL);
        static const uint8_t any6[16] = {};
        if (dst.ss_family == AF_INET ? !((sockaddr_in *)&dst)->sin_addr.s_addr : !memcmp(&((sockaddr_in6 *)&dst)->sin6_addr, any6, 16))
            return keep_fail(WSAEINVAL);
        int u = socket(dst.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        sockaddr_storage loc; socklen_t ll = sizeof loc;
        bool ok = false;
        if (u >= 0) {
            int rc;
            do { rc = connect(u, (sockaddr *)&dst, dl); } while (rc < 0 && errno == EINTR);
            ok = rc == 0 && !getsockname(u, (sockaddr *)&loc, &ll);
        }
        int e = errno;
        if (u >= 0) close(u);
        if (!ok) { errno = e; return fail(); }
        int ol = outl > (DWORD)INT_MAX ? INT_MAX : (int)outl; addr_out(&loc, ll, out, &ol);
        if ((DWORD)ol > outl) { *ret = (DWORD)ol; set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        return done((DWORD)ol);
    }
    }
    if (__builtin_expect(tt_debug, 0)) {
        static unsigned wsaioctl_unsup_n;
        extern bool tt_trace_budget(unsigned *n, const char *what);
        if (tt_trace_budget(&wsaioctl_unsup_n, "WSAIoctl unsupported"))
            TT_TRACE("WSAIoctl(%#x) unsupported\n", code);
    }
    /* with an OVERLAPPED the driver fails it: pending, then STATUS_NOT_SUPPORTED to the port or event, or
     * WSAEOPNOTSUPP to the completion routine; the count untouched (bug: failed at once, without the completion
     * Windows posts) */
    if (ov) {
        *ret = ret_in;
        if (cb) {
            ov->InternalHigh = 0; __atomic_store_n(&ov->Internal, (ULONG_PTR)0xC00000BB, __ATOMIC_SEQ_CST);
            tt_ov_wake_if_needed(ov);
            queue_apc_args(tt_current(), { (ws_cb)cb, WSAEOPNOTSUPP, 0, ov, false });
        } else tt_overlapped_complete(r.o.get(), ov, 0xC00000BB /* STATUS_NOT_SUPPORTED */, 0, false);
        set_wsa(WSA_IO_PENDING);
        return SOCKET_ERROR;
    }
    set_wsa(WSAEOPNOTSUPP);
    return SOCKET_ERROR;
}

/* ------------------------------------------------------------------ WSAEventSelect */

static WINAPI TT_NOSP int tt_WSAIoctl(SOCKET h, DWORD code, void *in, DWORD inl, void *out, DWORD outl, DWORD *ret, WSAOV *ov, void *cb)
{
#if TT_64
    if (__builtin_expect(!ov, 1)) {
        const bool is_fionbio = (code == FIONBIO_W);
        const bool is_fion_out = (code == FIONREAD_W || code == SIOCATMARK_W);
        const bool is_ext_fn = (code == 0xC8000006u);
        const bool is_base = (code == 0x48000022u || code == 0x4800001Bu || code == 0x4800001Cu || code == 0x4800001Du);
        if (__builtin_expect(is_fionbio || is_fion_out || is_ext_fn || is_base, 1)) {
            ext_sref_fast r;
            if (__builtin_expect(r.acquire(h), 1)) {
                if (__builtin_expect(!ret || !user_writable(ret, sizeof *ret), 0)) {
                    r.release(); set_wsa(WSAEFAULT); return SOCKET_ERROR;
                }
                if (__builtin_expect((code & 0x80000000u) && in && !user_readable(in, inl), 0)) {
                    r.release(); set_wsa(WSAEFAULT); return SOCKET_ERROR;
                }
                if (__builtin_expect((code & 0x40000000u) && out && !user_writable(out, outl), 0)) {
                    r.release(); set_wsa(WSAEFAULT); return SOCKET_ERROR;
                }
                if (is_fionbio) {
                    if (__builtin_expect(!in || inl < 4, 0)) { r.release(); set_wsa(WSAEFAULT); return SOCKET_ERROR; }
                    ULONG v = 0;
                    if (__builtin_expect(!tt_peek_copy(&v, in, sizeof v), 0)) { r.release(); set_wsa(WSAEFAULT); return SOCKET_ERROR; }
                    r.release();
                    DWORD z = 0;
                    if (__builtin_expect(!tt_poke_copy(ret, &z, sizeof z), 0)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
                    if (tt_ioctlsocket(h, (LONG)code, &v)) return SOCKET_ERROR;
                    return 0;
                }
                if (is_fion_out) {
                    if (__builtin_expect(!out || outl < 4, 0)) { r.release(); set_wsa(WSAEFAULT); return SOCKET_ERROR; }
                    r.release();
                    DWORD z = 0;
                    if (__builtin_expect(!tt_poke_copy(ret, &z, sizeof z), 0)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
                    ULONG v = 0;
                    if (tt_ioctlsocket(h, (LONG)code, &v)) return SOCKET_ERROR;
                    if (__builtin_expect(!tt_poke_copy(out, &v, sizeof v), 0)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
                    DWORD four = 4;
                    if (__builtin_expect(!tt_poke_copy(ret, &four, sizeof four), 0)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
                    return 0;
                }
                if (is_ext_fn) {
                    if (__builtin_expect(!in || inl < sizeof(WS_GUID) || !out || outl < sizeof(void *), 0)) {
                        r.release(); set_wsa(WSAEFAULT); return SOCKET_ERROR;
                    }
                    WS_GUID g;
                    if (__builtin_expect(!tt_peek_copy(&g, in, sizeof g), 0)) {
                        r.release(); set_wsa(WSAEFAULT); return SOCKET_ERROR;
                    }
                    r.release();
                    for (const auto &e : ext_fns) {
                        if (wsa_guid_eq(e.g, g)) {
                            void *fn = e.fn;
                            if (__builtin_expect(!tt_poke_copy(out, &fn, sizeof fn), 0)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
                            DWORD n = (DWORD)sizeof(void *);
                            if (__builtin_expect(!tt_poke_copy(ret, &n, sizeof n), 0)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
                            wsa_error = 0; tt_set_last_error(0);
                            return 0;
                        }
                    }
                    set_wsa(WSAEINVAL);
                    return SOCKET_ERROR;
                }
                r.release();
                if (__builtin_expect(!out || outl < sizeof(SOCKET), 0)) {
                    DWORD z = 0; (void)tt_poke_copy(ret, &z, sizeof z);
                    set_wsa(WSAEFAULT);
                    return SOCKET_ERROR;
                }
                if (__builtin_expect(!tt_poke_copy(out, &h, sizeof h), 0)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
                DWORD n = (DWORD)sizeof(SOCKET);
                if (__builtin_expect(!tt_poke_copy(ret, &n, sizeof n), 0)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
                wsa_error = 0; tt_set_last_error(0);
                return 0;
            }
        }
    }
#endif
    return wsa_ioctl_slow(h, code, in, inl, out, outl, ret, ov, cb);
}

typedef struct { LONG lNetworkEvents; int iErrorCode[10]; } WSANETWORKEVENTS_;

static HANDLE (WINAPI *g_wsa_create_event)(void *, BOOL, BOOL, LPCSTR);
static BOOL (WINAPI *g_wsa_set_event)(HANDLE);
static BOOL (WINAPI *g_wsa_reset_event)(HANDLE);
static DWORD (WINAPI *g_wsa_wfmoex)(DWORD, const HANDLE *, BOOL, DWORD, BOOL);
static BOOL (WINAPI *g_wsa_is_window)(HWND);

static WINAPI __attribute__((noinline, cold)) int wsa_event_select_slow(SOCKET h, HANDLE ev, LONG mask, ext_sref_fast *rf, tt_object *ev_obj)
{
    tt::KeepErrno keep_errno;
    sref r;
    if (!ext_sref_take(r, h, rf)) {
        if (ev_obj) tt_object_release(ev_obj);
        return SOCKET_ERROR;
    }
    tt_object *e = ev_obj;
    if (mask && !e) {
        e = tt_handle_get(ev, TT_OBJ_EVENT);
        if (!e) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    }
    tt_sock *s = r.s;
    pthread_mutex_lock(&s->m);
    /* Reported events stay reported and recorded ones stay recorded (also across WSAEventSelect(s, 0, 0)):
     * the event is set again for those the new mask has, the rest come when the app re-enables them */
    tt_object *old = ev_bind_set_locked(s, e);
    __atomic_store_n(&s->mask, mask, __ATOMIC_RELAXED); __atomic_store_n(&s->quiet, false, __ATOMIC_RELAXED);
    __atomic_store_n(&s->hwnd, (HWND)nullptr, __ATOMIC_RELEASE); s->wmsg = 0;   /* cancels WSAAsyncSelect */
    if (__builtin_expect(tt_debug > (s->state == ST_CONNECTING ? 2 : 1), 0)) {
        static unsigned ev_sel_n;
        if (tt_trace_budget(&ev_sel_n, "WSAEventSelect"))
            TT_TRACE("WSAEventSelect(%p fd %d, mask %#x) state %d rd_eof %d armed %#x\n", (void *)h, r.fd, (unsigned)mask, s->state, (int)s->rd_eof, s->armed);
    }
    __atomic_store_n(&s->nonblock, true, __ATOMIC_RELEASE);   /* WSAEventSelect makes the socket non-blocking, also after cancelling */
    if (e) {
        const bool want_rd = (mask & WS_FD_READ) && !(s->recorded & WS_FD_READ) && (s->enabled & WS_FD_READ);
        const bool want_rd_stream = want_rd && s->type == SOCK_STREAM && s->state == ST_CONNECTED;
        const bool want_rd_dgram  = want_rd && s->type != SOCK_STREAM && s->state != ST_LISTENING && s->state != ST_CONNECTING;
        const bool want_wr = !s->dead && (mask & WS_FD_WRITE) && !(s->recorded & WS_FD_WRITE) && (s->enabled & WS_FD_WRITE) &&
            (s->state == ST_CONNECTED ||
             (s->type != SOCK_STREAM && s->state != ST_LISTENING && s->state != ST_CONNECTING && __atomic_load_n(&s->bound_fd, __ATOMIC_ACQUIRE) >= 0));
        short pev = 0;
        if (want_rd_stream) pev |= (short)(POLLIN | POLLRDHUP | POLLHUP | POLLERR);
        else if (want_rd_dgram) pev |= POLLIN;
        if (want_wr) pev |= POLLOUT;
        if (pev) {
            pollfd pf = { r.fd, pev, 0 };
            if (tt_poll_eintr(&pf, 1, 0) > 0) {
                LONG fire = 0;
                if (want_rd_stream && (pf.revents & (POLLIN | POLLRDHUP | POLLHUP)) && !(pf.revents & POLLERR)) {
                    char c;
                    ssize_t k;
                    do { k = recv(r.fd, &c, 1, MSG_PEEK | MSG_DONTWAIT); } while (k < 0 && errno == EINTR);
                    if (k > 0) {
                        fire |= WS_FD_READ;
                        s->errs[0] = 0;
                        if (!s->rd_eof && !s->dead && (pf.revents & (POLLRDHUP | POLLHUP))) {
                            s->rd_eof = true;
                            fire |= WS_FD_CLOSE;
                            s->errs[5] = 0;
                        }
                    } else if (k < 0 && errno != EAGAIN) {
                        int pe = errno;
                        note_stream_rst(s, pe);
                        if (!s->peek_err) s->peek_err = pe;
                    }
                } else if (want_rd_dgram && (pf.revents & POLLIN)) {
                    fire |= WS_FD_READ;
                    s->errs[0] = 0;
                }
                if (want_wr && !s->dead && (pf.revents & POLLOUT) && !(pf.revents & POLLERR)) {
                    s->errs[1] = 0;
                    fire |= WS_FD_WRITE;
                }
                if (fire) post_events(s, fire);
            }
        }
    }
    if (e && (s->recorded & mask)) signal_event(e);
    update_interest(s);
    pthread_mutex_unlock(&s->m);
    if (old) tt_object_release(old);
    return wsa_ok(0);
}
static WINAPI TT_NOSP int tt_WSAEventSelect(SOCKET h, HANDLE ev, LONG mask)
{
#if TT_64
    if (__builtin_expect(tt_debug <= 1, 1)) {
        ext_sref_fast r;
        if (__builtin_expect(r.acquire(h), 1)) {
            tt_object *e = nullptr;
            if (mask) {
                e = tt_handle_get_ms(ev, TT_OBJ_EVENT, nullptr);
                if (__builtin_expect(!e, 0)) {
                    r.release();
                    set_wsa(WSAEINVAL);
                    return SOCKET_ERROR;
                }
            }
            tt_sock *s = r.s;
            if (!__atomic_load_n(&s->deferred_reenable, __ATOMIC_ACQUIRE) &&
                __atomic_load_n(&s->ev, __ATOMIC_ACQUIRE) == e &&
                __atomic_load_n(&s->hwnd, __ATOMIC_ACQUIRE) == nullptr &&
                __atomic_load_n(&s->mask, __ATOMIC_ACQUIRE) == mask &&
                __atomic_load_n(&s->nonblock, __ATOMIC_ACQUIRE) &&
                !__atomic_load_n(&s->quiet, __ATOMIC_ACQUIRE)) {
                if (!e) {
                    r.release();
                    return wsa_ok(0);
                }
                LONG rec = __atomic_load_n(&s->recorded, __ATOMIC_ACQUIRE);
                if (!(rec & mask)) {
                    LONG ena = __atomic_load_n(&s->enabled, __ATOMIC_ACQUIRE);
                    int st = __atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
                    bool dead = __atomic_load_n(&s->dead, __ATOMIC_ACQUIRE);
                    const bool want_rd = (mask & WS_FD_READ) && !(rec & WS_FD_READ) && (ena & WS_FD_READ);
                    const bool want_rd_stream = want_rd && s->type == SOCK_STREAM && st == ST_CONNECTED;
                    const bool want_rd_dgram = want_rd && s->type != SOCK_STREAM && st != ST_LISTENING && st != ST_CONNECTING;
                    const bool want_wr = !dead && (mask & WS_FD_WRITE) && !(rec & WS_FD_WRITE) && (ena & WS_FD_WRITE) &&
                        (st == ST_CONNECTED ||
                         (s->type != SOCK_STREAM && st != ST_LISTENING && st != ST_CONNECTING && __atomic_load_n(&s->bound_fd, __ATOMIC_ACQUIRE) >= 0));
                    short pev = 0;
                    if (want_rd_stream) pev |= (short)(POLLIN | POLLRDHUP | POLLHUP | POLLERR);
                    else if (want_rd_dgram) pev |= POLLIN;
                    if (want_wr) pev |= POLLOUT;
                    if (!pev) {
                        ext_obj_release(e);
                        r.release();
                        return wsa_ok(0);
                    }
                    pollfd pf = { r.fd, pev, 0 };
                    if (tt_host_syscall3_ms(SYS_poll, (long)&pf, 1, 0) == 0) {
                        ext_obj_release(e);
                        r.release();
                        return wsa_ok(0);
                    }
                }
            }
            return wsa_event_select_slow(h, ev, mask, &r, e);
        }
    }
#endif
    return wsa_event_select_slow(h, ev, mask, nullptr, nullptr);
}
/* WSAAsyncSelect: the WSAEventSelect machinery with messages instead of an event. A new selection
 * (also of the other kind) replaces the old one and starts over: whatever is ready now (data, a
 * writable connected socket, a pending connection, a hang-up) is posted again, FD_CONNECT only on
 * the transition. lEvent 0 cancels; the socket stays non-blocking either way. */
#define WS_FD_ALL_EVENTS 0x3FF   /* FD_READ ... FD_ADDRESS_LIST_CHANGE */
static WINAPI __attribute__((noinline, cold)) int wsa_async_select_slow(SOCKET h, HWND hwnd, UINT msg, LONG mask, ext_sref_fast *rf, bool hwnd_ok)
{
    tt::KeepErrno keep_errno;
    sref r; if (!ext_sref_take(r, h, rf)) return SOCKET_ERROR;
    if (mask && !hwnd_ok) {
        auto is_win = __atomic_load_n(&g_wsa_is_window, __ATOMIC_ACQUIRE);
        if (!is_win) {
            is_win = (BOOL (WINAPI *)(HWND))TT_CACHED_FN("user32", "IsWindow");
            if (is_win) __atomic_store_n(&g_wsa_is_window, is_win, __ATOMIC_RELEASE);
        }
        if (!is_win || !is_win(hwnd)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    }
    tt_sock *s = r.s;
    pthread_mutex_lock(&s->m);
    tt_object *old = ev_bind_set_locked(s, nullptr);   /* cancels WSAEventSelect */
    __atomic_store_n(&s->hwnd, mask ? hwnd : (HWND)nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&s->wmsg, msg, __ATOMIC_RELAXED);
    __atomic_store_n(&s->wparam, h, __ATOMIC_RELAXED);
    __atomic_store_n(&s->mask, mask, __ATOMIC_RELAXED); __atomic_store_n(&s->enabled, (LONG)WS_FD_ALL_EVENTS, __ATOMIC_RELAXED);
    __atomic_store_n(&s->recorded, (LONG)0, __ATOMIC_RELAXED); __atomic_store_n(&s->quiet, false, __ATOMIC_RELAXED);
    __atomic_store_n(&s->nonblock, true, __ATOMIC_RELEASE);
    if (__builtin_expect(tt_debug > 1, 0)) {
        static unsigned async_sel_n;
        if (tt_trace_budget(&async_sel_n, "WSAAsyncSelect"))
            TT_TRACE("WSAAsyncSelect(%p fd %d, hwnd %p, msg %#x, mask %#x) state %d\n", (void *)h, r.fd, (void *)hwnd, msg, (unsigned)mask, s->state);
    }
    if (s->hwnd && s->type == SOCK_STREAM && s->state == ST_CONNECTED && (s->rd_eof || s->dead)) {
        /* the connection ended before: FD_CLOSE again (after FD_READ for data still unread); epoll
         * no longer reports the hang-up */
        char c; LONG f = WS_FD_CLOSE;
        ssize_t k;
        do { k = recv(r.fd, &c, 1, MSG_PEEK | MSG_DONTWAIT); } while (k < 0 && errno == EINTR);
        if (k > 0) { f |= WS_FD_READ; s->errs[0] = 0; }
        else if (k < 0 && errno != EAGAIN) { int pe = errno; note_stream_rst(s, pe); if (!s->peek_err) s->peek_err = pe; }
        post_events(s, f);
    } else {
        int ce = (s->rd_eof || s->dead) ? s->errs[5] : 0; memset(s->errs, 0, sizeof s->errs); s->errs[5] = ce;
        if (s->hwnd && s->type == SOCK_STREAM && s->state == ST_CONNECTED && !s->oob_q.empty() && !s->oob_inline && (mask & WS_FD_OOB))
            post_events(s, WS_FD_OOB);
    }
    update_interest(s);
    pthread_mutex_unlock(&s->m);
    if (old) tt_object_release(old);
    return wsa_ok(0);
}
static WINAPI TT_NOSP int tt_WSAAsyncSelect(SOCKET h, HWND hwnd, UINT msg, LONG mask)
{
#if TT_64
    if (__builtin_expect(tt_debug <= 1, 1)) {
        ext_sref_fast r;
        if (__builtin_expect(r.acquire(h), 1)) {
            bool hwnd_ok = false;
            if (mask) {
                auto is_win = __atomic_load_n(&g_wsa_is_window, __ATOMIC_ACQUIRE);
                if (__builtin_expect(is_win != nullptr, 1)) {
                    if (__builtin_expect(!is_win(hwnd), 0)) {
                        r.release();
                        set_wsa(WSAEINVAL);
                        return SOCKET_ERROR;
                    }
                    hwnd_ok = true;
                }
            } else {
                tt_sock *s = r.s;
                if (!__atomic_load_n(&s->errs[4], __ATOMIC_ACQUIRE) &&
                    !__atomic_load_n(&s->deferred_reenable, __ATOMIC_ACQUIRE) &&
                    !__atomic_load_n(&s->ev, __ATOMIC_ACQUIRE) &&
                    !__atomic_load_n(&s->hwnd, __ATOMIC_ACQUIRE) &&
                    __atomic_load_n(&s->mask, __ATOMIC_ACQUIRE) == 0 &&
                    __atomic_load_n(&s->enabled, __ATOMIC_ACQUIRE) == (LONG)WS_FD_ALL_EVENTS &&
                    __atomic_load_n(&s->recorded, __ATOMIC_ACQUIRE) == 0 &&
                    !__atomic_load_n(&s->quiet, __ATOMIC_ACQUIRE) &&
                    __atomic_load_n(&s->nonblock, __ATOMIC_ACQUIRE) &&
                    __atomic_load_n(&s->wmsg, __ATOMIC_RELAXED) == msg &&
                    __atomic_load_n(&s->wparam, __ATOMIC_RELAXED) == h &&
                    !__atomic_load_n(&s->rd_eof, __ATOMIC_ACQUIRE) &&
                    !__atomic_load_n(&s->dead, __ATOMIC_ACQUIRE) &&
                    __atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == ST_FRESH) {
                    r.release();
                    return wsa_ok(0);
                }
            }
            return wsa_async_select_slow(h, hwnd, msg, mask, &r, hwnd_ok);
        }
    }
#endif
    return wsa_async_select_slow(h, hwnd, msg, mask, nullptr, false);
}
static WINAPI __attribute__((noinline, cold)) int wsa_enum_network_events_slow(SOCKET h, HANDLE ev, WSANETWORKEVENTS_ *ne, ext_sref_fast *rf)
{
    sref r; if (!ext_sref_take(r, h, rf)) return SOCKET_ERROR;
    if (!ne) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (!user_writable(ne, sizeof *ne)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    auto reset_ev = __atomic_load_n(&g_wsa_reset_event, __ATOMIC_ACQUIRE);
    if (!reset_ev) { reset_ev = (BOOL (WINAPI *)(HANDLE))TT_CACHED_FN("kernel32", "ResetEvent"); __atomic_store_n(&g_wsa_reset_event, reset_ev, __ATOMIC_RELEASE); }
    int errs[10] = {};
    pthread_mutex_lock(&r.s->m);
    if (ev && (!reset_ev || !reset_ev(ev))) {   /* validate/reset before mutating recorded events (H16F-9) */
        pthread_mutex_unlock(&r.s->m);
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    bool flushed = r.s->deferred_reenable != 0;
    if (flushed) flush_deferred_locked(r.s);
    LONG got = r.s->ev ? r.s->recorded & r.s->mask : 0;   /* recorded events outside the mask stay for a later selection */
    if (__builtin_expect(tt_debug > 1, 0) && got) {
        static unsigned enum_ne_n;
        if (tt_trace_budget(&enum_ne_n, "WSAEnumNetworkEvents"))
            TT_TRACE("WSAEnumNetworkEvents(%p) -> %#x\n", (void *)h, (unsigned)got);
    }
    for (int i = 0; i < 10; i++) if ((got >> i) & 1) errs[i] = r.s->errs[i];
    __atomic_store_n(&r.s->recorded, r.s->recorded & ~got, __ATOMIC_RELAXED);
    if (flushed && ev) reset_ev(ev);   /* flush_deferred_locked may have re-signaled ev for events just consumed above */
    pthread_mutex_unlock(&r.s->m);
    if (!tt_poke_copy(&ne->lNetworkEvents, &got, sizeof got)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    for (int i = 0; i < 10; i++)
        if (((got >> i) & 1) && !tt_poke_copy(&ne->iErrorCode[i], &errs[i], sizeof errs[i])) {   /* the codes of events not reported stay as the caller left them (Windows) */
            set_wsa(WSAEFAULT);
            return SOCKET_ERROR;
        }
    return 0;
}
static WINAPI TT_NOSP int tt_WSAEnumNetworkEvents(SOCKET h, HANDLE ev, WSANETWORKEVENTS_ *ne)
{
#if TT_64
    if (__builtin_expect(tt_debug <= 1, 1)) {
        ext_sref_fast r;
        if (__builtin_expect(r.acquire(h), 1)) {
            if (__builtin_expect(!ne, 0)) {
                r.release();
                set_wsa(WSAEINVAL);
                return SOCKET_ERROR;
            }
            if (__builtin_expect(!user_writable(ne, sizeof *ne), 0)) {
                r.release();
                set_wsa(WSAEFAULT);
                return SOCKET_ERROR;
            }
            tt_sock *s = r.s;
            auto empty_now = [&]() __attribute__((always_inline)) -> bool {
                if (__atomic_load_n(&s->deferred_reenable, __ATOMIC_ACQUIRE) != 0) return false;
                if (!__atomic_load_n(&s->ev, __ATOMIC_ACQUIRE)) return true;
                return (__atomic_load_n(&s->recorded, __ATOMIC_ACQUIRE) & __atomic_load_n(&s->mask, __ATOMIC_ACQUIRE)) == 0;
            };
            if (!ev) {
                if (empty_now()) {
                    if (!tt_poke<false>(&ne->lNetworkEvents, (LONG)0)) {
                        r.release();
                        set_wsa(WSAEFAULT);
                        return SOCKET_ERROR;
                    }
                    r.release();
                    return 0;
                }
            } else {
                auto reset_ev = __atomic_load_n(&g_wsa_reset_event, __ATOMIC_ACQUIRE);
                if (reset_ev && empty_now()) {
                    if (__builtin_expect(!reset_ev(ev), 0)) {
                        r.release();
                        set_wsa(WSAEINVAL);
                        return SOCKET_ERROR;
                    }
                    __atomic_thread_fence(__ATOMIC_SEQ_CST);
                    if (__builtin_expect(empty_now(), 1)) {
                        if (!tt_poke<false>(&ne->lNetworkEvents, (LONG)0)) {
                            r.release();
                            set_wsa(WSAEFAULT);
                            return SOCKET_ERROR;
                        }
                        r.release();
                        return 0;
                    }
                }
            }
            return wsa_enum_network_events_slow(h, ev, ne, &r);
        }
    }
#endif
    return wsa_enum_network_events_slow(h, ev, ne, nullptr);
}
static WINAPI __attribute__((noinline, cold)) HANDLE wsa_create_event_slow(void)
{
    auto fn = (HANDLE (WINAPI *)(void *, BOOL, BOOL, LPCSTR))TT_CACHED_FN("kernel32", "CreateEventA");
    __atomic_store_n(&g_wsa_create_event, fn, __ATOMIC_RELEASE);
    return fn(nullptr, TRUE, FALSE, nullptr);
}
static WINAPI __attribute__((noinline, cold)) BOOL wsa_set_event_slow(HANDLE h)
{
    auto fn = (BOOL (WINAPI *)(HANDLE))TT_CACHED_FN("kernel32", "SetEvent");
    __atomic_store_n(&g_wsa_set_event, fn, __ATOMIC_RELEASE);
    return fn(h);
}
static WINAPI __attribute__((noinline, cold)) BOOL wsa_reset_event_slow(HANDLE h)
{
    auto fn = (BOOL (WINAPI *)(HANDLE))TT_CACHED_FN("kernel32", "ResetEvent");
    __atomic_store_n(&g_wsa_reset_event, fn, __ATOMIC_RELEASE);
    return fn(h);
}
static WINAPI __attribute__((noinline, cold)) DWORD wsa_wfmoex_slow(DWORD n, const HANDLE *evs, BOOL all, DWORD ms, BOOL alertable)
{
    auto fn = (DWORD (WINAPI *)(DWORD, const HANDLE *, BOOL, DWORD, BOOL))TT_CACHED_FN("kernel32", "WaitForMultipleObjectsEx");
    __atomic_store_n(&g_wsa_wfmoex, fn, __ATOMIC_RELEASE);
    return fn(n, evs, all, ms, alertable);
}
WINAPI TT_NOSP HANDLE tt_ws2::tt_WSACreateEvent(void)
{
    auto fn = __atomic_load_n(&g_wsa_create_event, __ATOMIC_ACQUIRE);
    if (__builtin_expect(fn != nullptr, 1)) return fn(nullptr, TRUE, FALSE, nullptr);
    return wsa_create_event_slow();
}
extern "C" WINAPI NTSTATUS tt_handle_close_nt_ms(HANDLE h);
static WINAPI __attribute__((noinline, cold)) BOOL wsa_close_event_invalid(void)
{
    set_wsa(ERROR_INVALID_HANDLE);
    return FALSE;
}
static WINAPI TT_NOSP BOOL tt_WSACloseEvent(HANDLE h)
{
    if (__builtin_expect((ULONG_PTR)h >= (ULONG_PTR)-6, 0)) return TRUE;
    if (__builtin_expect(tt_handle_close_nt_ms(h) != 0, 0)) return wsa_close_event_invalid();
    return TRUE;
}
WINAPI TT_NOSP BOOL tt_ws2::tt_WSASetEvent(HANDLE h)
{
    auto fn = __atomic_load_n(&g_wsa_set_event, __ATOMIC_ACQUIRE);
    if (__builtin_expect(fn != nullptr, 1)) return fn(h);
    return wsa_set_event_slow(h);
}
static WINAPI TT_NOSP BOOL tt_WSAResetEvent(HANDLE h)
{
    auto fn = __atomic_load_n(&g_wsa_reset_event, __ATOMIC_ACQUIRE);
    if (__builtin_expect(fn != nullptr, 1)) return fn(h);
    return wsa_reset_event_slow(h);
}
static WINAPI TT_NOSP DWORD tt_WSAWaitForMultipleEvents(DWORD n, const HANDLE *evs, BOOL all, DWORD ms, BOOL alertable)
{
    auto fn = __atomic_load_n(&g_wsa_wfmoex, __ATOMIC_ACQUIRE);
    if (__builtin_expect(fn != nullptr, 1)) return fn(n, evs, all, ms, alertable);
    return wsa_wfmoex_slow(n, evs, all, ms, alertable);
}

/* ------------------------------------------------------------------ catalog */

int tt_ws2::fill_protocols(const int *want, WSAPROTOCOL_INFOW_ *buf, DWORD *len)
{
    static_assert(TT_WS2_PROTO_COUNT < 32);
    static const int list[TT_WS2_PROTO_COUNT][3] = { { AF_INET, SOCK_STREAM, IPPROTO_TCP }, { AF_INET, SOCK_DGRAM, IPPROTO_UDP },
                                                     { AF_INET6, SOCK_STREAM, IPPROTO_TCP }, { AF_INET6, SOCK_DGRAM, IPPROTO_UDP },
                                                     { AF_UNIX, SOCK_STREAM, 0 } };
    if (!len || !user_writable(len, sizeof *len)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    unsigned match_mask = want ? 0u : ((1u << TT_WS2_PROTO_COUNT) - 1u);
    if (want) {
        const size_t max_i = (UINTPTR_MAX - (uintptr_t)want) / sizeof(int);
        for (size_t i = 0; ; i++) {
            int v = 0;
            if (i > max_i || !user_readable(want + i, sizeof(int)) || !tt_peek_copy(&v, want + i, sizeof v)) {
                set_wsa(WSAEFAULT); return SOCKET_ERROR;
            }
            if (!v) break;
            for (size_t j = 0; j < TT_WS2_PROTO_COUNT; j++)
                if (list[j][2] == v) match_mask |= (1u << j);
        }
    }
    int n = 0; WSAPROTOCOL_INFOW_ tmp[TT_WS2_PROTO_COUNT];
    for (size_t j = 0; j < TT_WS2_PROTO_COUNT; j++)
        if (match_mask & (1u << j)) protocol_info(&tmp[n++], list[j][0], list[j][1], list[j][2]);
    DWORD need = (DWORD)(n * sizeof(WSAPROTOCOL_INFOW_));
    DWORD cur = 0;
    if (!tt_peek_copy(&cur, len, sizeof cur)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!buf || cur < need) {
        if (!tt_poke(len, need)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        set_wsa(WSAENOBUFS);
        return SOCKET_ERROR;
    }
    if (need && (!user_writable(buf, need) || !tt_poke_copy(buf, tmp, need))) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    return n;
}
static WINAPI int tt_WSAEnumProtocolsW(int *protos, WSAPROTOCOL_INFOW_ *buf, DWORD *len) { if (not_started()) return SOCKET_ERROR; return fill_protocols(protos, buf, len); }
WINAPI int tt_ws2::tt_WSCEnumProtocols(int *protos, WSAPROTOCOL_INFOW_ *buf, DWORD *len, int *err)
{
    int r = fill_protocols(protos, buf, len);
    if (r < 0 && err && user_writable(err, sizeof *err)) (void)tt_poke(err, (int)wsa_error);
    tt_set_last_error(0);
    return r;
}
static WINAPI int tt_WSCGetProviderPath(WS_GUID *id, WCHAR *path, int *len, int *err)
{
    tt_set_last_error(0);
    static const WS_GUID msafd = { 0xE70F1AA0, 0xAB8B, 0x11CF, { 0x8C, 0xA3, 0x00, 0x80, 0x5F, 0x48, 0xA1, 0x92 } };
    static const char p[] = "%SystemRoot%\\system32\\mswsock.dll";
    auto set_err = [&](int e) { if (err && user_writable(err, sizeof *err)) (void)tt_poke(err, e); };
    WS_GUID id_snap{};
    int cap = 0;
    if (!id || !user_readable(id, sizeof *id) || !tt_peek_copy(&id_snap, id, sizeof id_snap) ||
        !len || !user_writable(len, sizeof *len) || !tt_peek_copy(&cap, len, sizeof cap)) {
        set_err(WSAEFAULT); return SOCKET_ERROR;
    }
    if (memcmp(&id_snap, &msafd, sizeof msafd) != 0) { set_err(WSAEINVAL); return SOCKET_ERROR; }
    int need = (int)sizeof p;
    if (!path || cap < need || !user_writable(path, (size_t)cap * sizeof(WCHAR))) {
        (void)tt_poke(len, need);
        set_err(WSAEFAULT);
        return SOCKET_ERROR;
    }
    WCHAR wp[sizeof p];
    tt_utf8_to_utf16(p, -1, wp, need);
    if (!tt_poke_copy(path, wp, (size_t)need * sizeof(WCHAR)) || !tt_poke(len, need)) {
        set_err(WSAEFAULT);
        return SOCKET_ERROR;
    }
    return 0;
}
WINAPI int tt_ws2::tt_WSADuplicateSocketW(SOCKET h, DWORD pid, WSAPROTOCOL_INFOW_ *info)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!pid || (int)pid < 0) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (!info || !user_writable(info, sizeof *info)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    /* a new handle of the same socket in the target process (the handle broker for another one);
     * WSASocket(FROM_PROTOCOL_INFO) there takes it over. The socket lives until its last handle closes. */
    uint32_t v = 0;
    HANDLE same_proc_h = NULL;
    if (tt_linux_id(pid) == getpid()) {
        if (!tt_object_handle_pin(r.o.get())) { set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
        HANDLE d = tt_handle_alloc_counted(r.o.get(), 0, false, /*counted=*/true);
        if (!d) { tt_object_release(r.o.get()); set_wsa(WSAEMFILE); return SOCKET_ERROR; }
        same_proc_h = d;
        v = (uint32_t)(uintptr_t)d;
    } else {
        ::tt_sock_mark_shared(r.o.get());
        DWORD err = 0;
        v = tt_hbroker_put(tt_linux_id(pid), (HANDLE)h, 0, false, &err);
        if (!v) {
            if (err == 4 /* ERROR_TOO_MANY_OPEN_FILES */) set_wsa(WSAEMFILE);
            else if (err == 8 /* ERROR_NOT_ENOUGH_MEMORY */) set_wsa(WSAENOBUFS);
            else set_wsa(WSAEINVAL);   /* no such / terminating (Titania) process */
            return SOCKET_ERROR;
        }
    }
    uint32_t raw_v = v;
    WSAPROTOCOL_INFOW_ tmp = {};
    protocol_info(&tmp, r.s->family, r.s->type, r.s->proto);
    if (v < 0x01000000u) {
        DWORD pf = (1u << 28) |
                   (r.s->nonblock ? (1u << 24) : 0u) |
                   (__atomic_load_n(&r.s->rd_shut, __ATOMIC_ACQUIRE) ? (1u << 25) : 0u) |
                   (__atomic_load_n(&r.s->wr_shut, __ATOMIC_ACQUIRE) ? (1u << 26) : 0u) |
                   (r.s->sync_io ? (1u << 27) : 0u);
        v |= pf;
    }
    tmp.dwProviderReserved = v;
    if (!tt_poke_copy(info, &tmp, sizeof tmp)) {
        if (same_proc_h) tt_handle_close_if(same_proc_h, r.o.get());
        else {
            DWORD cerr = 0;
            ::tt_hbroker_close(tt_linux_id(pid), raw_v, &cerr);
        }
        set_wsa(WSAEFAULT);
        return SOCKET_ERROR;
    }
    set_wsa(0);
    return 0;
}

/* ------------------------------------------------------------------ ProcessSocketNotifications (Windows 11 / Server 2025) */

extern void tt_iocp_set_psn_counts(tt_object *o, uint32_t dirty, uint32_t queued);
struct tt_psn_deq_entry { ULONG_PTR key; void *ov; DWORD bytes; };

namespace {
struct SockNotifyReg_ {
    SOCKET socket;
    void *completion_key;
    uint16_t event_filter;
    uint8_t operation;
    uint8_t trigger_flags;
    DWORD registration_result;
};
struct OverlappedEntry_ {
    ULONG_PTR completion_key;
    WSAOV *overlapped;
    ULONG_PTR internal;
    DWORD bytes_transferred;
};
constexpr uint32_t SN_IN = 0x01, SN_OUT = 0x02, SN_HANGUP = 0x04, SN_ERR = 0x40, SN_REMOVE = 0x80;
constexpr uint8_t SN_ONESHOT = 0x01, SN_PERSISTENT = 0x02, SN_LEVEL = 0x04, SN_EDGE = 0x08;

struct sock_notify_ext : sock_notify {
    bool edge_in_high = false;
    bool edge_out_high = false;
    bool edge_hup_sent = false;
    bool err_sent = false;
    bool level_queued = false;
    bool level_dirty = false;
    uint32_t queued_ev = 0;
    ULONG_PTR queued_key = 0;
};
inline sock_notify_ext *psn_ext(sock_notify *n) { return static_cast<sock_notify_ext *>(n); }

struct PsnQueuedEntry {
    tt_sock *s;
    uint32_t ev;
};
struct PsnPortState {
    std::unordered_map<ULONG_PTR, std::vector<PsnQueuedEntry>> queued_by_key;
    size_t queued_total = 0;
    std::vector<tt_sock *> dirty;
};

/* Lock order: strictly s->m -> g_psn_mu (never acquire s->m while holding g_psn_mu).
 * Every mutation to PsnPortState happens under BOTH s->m and g_psn_mu, keeping
 * ex->level_queued / ex->level_dirty in exact 1-to-1 sync with queued_by_key / dirty. */
pthread_mutex_t g_psn_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<tt_object *, PsnPortState> g_psn_ports;

void psn_sync_port_locked(tt_object *port, std::unordered_map<tt_object *, PsnPortState>::iterator it)
{
    if (it == g_psn_ports.end()) {
        tt_iocp_set_psn_counts(port, 0, 0);
        return;
    }
    uint32_t d = (uint32_t)it->second.dirty.size();
    uint32_t q = (uint32_t)it->second.queued_total;
    if (!d && !q) g_psn_ports.erase(it);
    tt_iocp_set_psn_counts(port, d, q);
}
void psn_erase_dirty_locked(PsnPortState &ps, tt_sock *s)
{
    for (size_t i = 0; i < ps.dirty.size(); i++) {
        if (ps.dirty[i] == s) {
            ps.dirty[i] = ps.dirty.back();
            ps.dirty.pop_back();
            return;
        }
    }
}
void psn_erase_queued_locked(PsnPortState &ps, ULONG_PTR key, tt_sock *s)
{
    auto it = ps.queued_by_key.find(key);
    if (it == ps.queued_by_key.end()) return;
    auto &v = it->second;
    for (size_t i = 0; i < v.size(); i++) {
        if (v[i].s == s) {
            v[i] = v.back();
            v.pop_back();
            if (ps.queued_total) ps.queued_total--;
            if (v.empty()) ps.queued_by_key.erase(it);
            return;
        }
    }
}
bool psn_insert_queued_locked(PsnPortState &ps, ULONG_PTR key, tt_sock *s, uint32_t ev)
{
    auto it = ps.queued_by_key.find(key);
    if (it == ps.queued_by_key.end()) {
        if (!tt::try_hash_insert_probe(ps.queued_by_key)) return false;
        it = ps.queued_by_key.emplace(key, std::vector<PsnQueuedEntry>{}).first;
    }
    auto &v = it->second;
    if (!tt::try_vec_grow(v, v.size() + 1)) {
        if (v.empty()) ps.queued_by_key.erase(it);
        return false;
    }
    v.push_back({ s, ev });
    ps.queued_total++;
    return true;
}
std::unordered_map<tt_object *, PsnPortState>::iterator psn_ensure_port_locked(tt_object *port)
{
    auto it = g_psn_ports.find(port);
    if (it != g_psn_ports.end()) return it;
    if (!tt::try_hash_insert_probe(g_psn_ports)) return g_psn_ports.end();
    return g_psn_ports.emplace(port, PsnPortState{}).first;
}
/* s->m held */
void psn_level_del_locked(tt_object *port, tt_sock *s, sock_notify_ext *ex)
{
    if (!port || (!ex->level_queued && !ex->level_dirty)) return;
    tt::SysvScopedLock pl(g_psn_mu);
    auto it = g_psn_ports.find(port);
    if (it != g_psn_ports.end()) {
        if (ex->level_queued) psn_erase_queued_locked(it->second, ex->queued_key, s);
        if (ex->level_dirty) psn_erase_dirty_locked(it->second, s);
        psn_sync_port_locked(port, it);
    }
    ex->level_queued = false;
    ex->level_dirty = false;
    ex->queued_ev = 0;
    ex->queued_key = 0;
}
/* s->m held */
void psn_mark_queued_locked(tt_object *port, tt_sock *s, sock_notify_ext *ex, ULONG_PTR key, uint32_t ev)
{
    tt::SysvScopedLock pl(g_psn_mu);
    auto it = psn_ensure_port_locked(port);
    if (it == g_psn_ports.end()) return;
    if (ex->level_dirty) { psn_erase_dirty_locked(it->second, s); ex->level_dirty = false; }
    if (ex->level_queued) { psn_erase_queued_locked(it->second, ex->queued_key, s); ex->level_queued = false; ex->queued_ev = 0; }
    if (psn_insert_queued_locked(it->second, key, s, ev)) {
        ex->level_queued = true;
        ex->queued_ev = ev;
        ex->queued_key = key;
    }
    psn_sync_port_locked(port, it);
}
/* s->m held */
void psn_move_queued_to_dirty_locked(tt_object *port, tt_sock *s, sock_notify_ext *ex)
{
    tt::SysvScopedLock pl(g_psn_mu);
    auto it = g_psn_ports.find(port);
    if (it != g_psn_ports.end()) {
        if (ex->level_queued) psn_erase_queued_locked(it->second, ex->queued_key, s);
        if (!ex->level_dirty && tt::try_vec_grow(it->second.dirty, it->second.dirty.size() + 1)) {
            it->second.dirty.push_back(s);
            ex->level_dirty = true;
        }
        psn_sync_port_locked(port, it);
    }
    ex->level_queued = false;
    ex->queued_ev = 0;
    ex->queued_key = 0;
}
/* s->m held */
void psn_clear_dirty_and_maybe_queue_locked(tt_object *port, tt_sock *s, sock_notify_ext *ex, ULONG_PTR key, uint32_t ev)
{
    tt::SysvScopedLock pl(g_psn_mu);
    auto it = g_psn_ports.find(port);
    if (it == g_psn_ports.end()) {
        ex->level_dirty = false;
        if (!ev) return;
        it = psn_ensure_port_locked(port);
        if (it == g_psn_ports.end()) return;
    }
    if (ex->level_dirty) { psn_erase_dirty_locked(it->second, s); ex->level_dirty = false; }
    if (ev && !ex->level_queued && psn_insert_queued_locked(it->second, key, s, ev)) {
        ex->level_queued = true;
        ex->queued_ev = ev;
        ex->queued_key = key;
    }
    psn_sync_port_locked(port, it);
}
void psn_disarm_locked(sock_notify *n, int fd)
{
    if (n->in_nt_epoll && fd >= 0) {
        epoll_event e = {};
        epoll_ctl(nt_fd, EPOLL_CTL_DEL, fd, &e);
        n->in_nt_epoll = false;
    }
}
} // namespace

/* Registrations are packets the reactor posts to the port (nt_fd: one epoll entry per registered socket),
 * so the wait is the port's: PostQueuedCompletionStatus wakes it. All enabled registrations stay armed with
 * plain EPOLLET (never EPOLLONESHOT, so non-delivering wakeups never permanently disarm the fd and concurrent
 * waiters/GQCS are never starved); ONESHOT disarms explicitly on fire. Persistent level registrations also
 * re-evaluate on ProcessSocketNotifications entry if unread bytes remain (Win11 26100 sweep373, sweep382). */
static uint32_t notify_events(const sock_notify *n)
{
    return (n->filter & SN_IN ? (uint32_t)EPOLLIN : 0u) | (n->filter & SN_OUT ? (uint32_t)EPOLLOUT : 0u) |
           (n->filter & SN_HANGUP ? (uint32_t)EPOLLRDHUP : 0u) | (uint32_t)EPOLLET;
}
/* s->m held: evaluate Win11 ProcessSocketNotifications event mask from live kernel state + epoll bits */
static uint32_t notify_eval_locked(tt_sock *s, int fd, sock_notify *n, uint32_t ep_ev, bool from_epoll)
{
    tt::KeepErrno keep_errno;
    if (!n || !n->enabled || s->closed || fd < 0) return 0;
    /* failed connect reports SN_ERR alone; unconnected stream socket reports nothing */
    bool failed = s->type == SOCK_STREAM && ((s->state == ST_FRESH && s->errs[4]) || (s->state == ST_CONNECTING && (ep_ev & EPOLLERR)));
    if (failed) return SN_ERR;
    if (s->type == SOCK_STREAM && s->state == ST_FRESH) return 0;

    short pe = 0;
    if (from_epoll) {
        if (ep_ev & EPOLLIN) pe |= POLLIN;
        if (ep_ev & EPOLLOUT) pe |= POLLOUT;
        if (ep_ev & (EPOLLRDHUP | EPOLLHUP)) pe |= POLLRDHUP;
        if (ep_ev & EPOLLERR) pe |= POLLERR;
    }
    pollfd pf = { fd, (short)(POLLIN | POLLOUT | POLLRDHUP), 0 };
    if (tt_poll_eintr(&pf, 1, 0) > 0) pe |= pf.revents;

    sock_notify_ext *ex = psn_ext(n);
    bool is_err = (pe & POLLERR) != 0 || __atomic_load_n(&s->reset_err, __ATOMIC_ACQUIRE) != 0;
    if (is_err) {
        if (n->trigger & SN_EDGE) {
            if (ex->err_sent) return 0;
            ex->err_sent = true;
        }
        return SN_ERR;   /* Win11 sweep382: reset reports 0x40 alone */
    }
    bool peer_hup = (pe & (POLLRDHUP | POLLHUP)) != 0;
    int st = __atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
    bool has_data = false;
    if (s->type == SOCK_STREAM && st == ST_LISTENING) {
        has_data = (pe & POLLIN) != 0 || __atomic_load_n(&s->deferred_fd, __ATOMIC_ACQUIRE) >= 0;
    } else if (pe & POLLIN) {
        if (s->type == SOCK_STREAM) {
            int avail = 0;
            has_data = (!ioctl(fd, FIONREAD, &avail) && avail > 0);
        } else {
            has_data = true;
        }
    }
    bool writable = (pe & POLLOUT) != 0 && !__atomic_load_n(&s->wr_shut, __ATOMIC_ACQUIRE);

    uint32_t ev = 0;
    if (n->trigger & SN_LEVEL) {
        /* Win11 26100 (p52_sweep382:61,63): EVENT_IN requires unread bytes (peer FIN alone is HANGUP, not IN) */
        if ((n->filter & SN_IN) && has_data) ev |= SN_IN;
        if ((n->filter & SN_OUT) && writable) ev |= SN_OUT;
        if ((n->filter & SN_HANGUP) && peer_hup) ev |= SN_HANGUP;
        return ev;
    }
    /* EDGE: only on transition from empty/unready (sweep373/382) */
    if (n->filter & SN_IN) {
        if (has_data && !ex->edge_in_high) { ev |= SN_IN; ex->edge_in_high = true; }
        else if (!has_data) ex->edge_in_high = false;
    }
    if (n->filter & SN_OUT) {
        if (writable && !ex->edge_out_high) { ev |= SN_OUT; ex->edge_out_high = true; }
        else if (!writable) ex->edge_out_high = false;
    }
    if ((n->filter & SN_HANGUP) && peer_hup && !ex->edge_hup_sent) { ev |= SN_HANGUP; ex->edge_hup_sent = true; }
    return ev;
}
void tt_ws2_notify_on_recv(tt_sock *s, int fd, bool locked)
{
    tt::KeepErrno keep_errno;
    int avail = 0;
    if (fd < 0 || ioctl(fd, FIONREAD, &avail) || avail > 0) return;
    if (!locked) pthread_mutex_lock(&s->m);
    sock_notify *n = s->notify;
    if (n && (n->trigger & SN_EDGE)) psn_ext(n)->edge_in_high = false;
    if (!locked) pthread_mutex_unlock(&s->m);
}
void tt_ws2_notify_on_accept(tt_sock *s, int fd)
{
    tt::KeepErrno keep_errno;
    if (fd < 0 || __atomic_load_n(&s->deferred_fd, __ATOMIC_ACQUIRE) >= 0) return;
    pollfd pf = { fd, POLLIN, 0 };
    if (tt_poll_eintr(&pf, 1, 0) > 0 && (pf.revents & POLLIN)) return;
    pthread_mutex_lock(&s->m);
    sock_notify *n = s->notify;
    if (n && (n->trigger & SN_EDGE) && __atomic_load_n(&s->deferred_fd, __ATOMIC_ACQUIRE) < 0)
        psn_ext(n)->edge_in_high = false;
    pthread_mutex_unlock(&s->m);
}
void tt_ws2_notify_on_eagain_send(tt_sock *s, bool locked)
{
    if (!locked) pthread_mutex_lock(&s->m);
    sock_notify *n = s->notify;
    if (n && (n->trigger & SN_EDGE)) psn_ext(n)->edge_out_high = false;
    if (!locked) pthread_mutex_unlock(&s->m);
}
/* s->m held: put the enabled registration on fd in nt_fd; 0 or the host error */
int tt_ws2::notify_arm_locked(tt_sock *s, int fd)
{
    sock_notify *n = s->notify;
    epoll_event e = {}; e.data.ptr = s; e.events = notify_events(n);
    bool ok = n->in_nt_epoll
        ? !epoll_ctl(nt_fd, EPOLL_CTL_MOD, fd, &e) || (errno == ENOENT && !epoll_ctl(nt_fd, EPOLL_CTL_ADD, fd, &e))
        : !epoll_ctl(nt_fd, EPOLL_CTL_ADD, fd, &e) || (errno == EEXIST && !epoll_ctl(nt_fd, EPOLL_CTL_MOD, fd, &e));
    if (!ok) return errno;
    n->in_nt_epoll = true;
    return 0;
}
/* s->m held: the socket changed its fd (TF_REUSE_SOCKET, AcceptEx) */
void tt_ws2::notify_refd_locked(tt_sock *s, int old_fd, int new_fd)
{
    psn_disarm_locked(s->notify, old_fd);
    if (s->notify->enabled) notify_arm_locked(s, new_fd);
}
/* s->m held: the registration leaves the socket; notify_removed or tt_ws2_notify_closed after unlocking */
sock_notify *tt_ws2::notify_take_locked(tt_sock *s, int fd)
{
    sock_notify *n = s->notify;
    if (!n) return nullptr;
    psn_disarm_locked(n, fd);
    if (n->port) psn_level_del_locked(n->port, s, psn_ext(n));
    s->notify = nullptr;
    return n;
}
/* no lock: closesocket cleanup — queues nothing and wakes nobody (Win11 26100 sweep382) */
void tt_ws2_notify_closed(tt_sock *s, sock_notify *n)
{
    if (n->port) tt_object_release(n->port);
    delete psn_ext(n);
    defer_release(s->o);
}
/* no lock: explicit REMOVE's last notification, then its references go */
void tt_ws2::notify_removed(tt_sock *s, sock_notify *n)
{
    tt_iocp_post(n->port, n->key, nullptr, 0, SN_REMOVE);
    tt_ws2_notify_closed(s, n);
}
/* the reactor: nt_fd is readable */
void tt_ws2::notify_drain()
{
    epoll_event evs[64];
    int k;
    do { k = epoll_wait(nt_fd, evs, 64, 0); } while (k < 0 && errno == EINTR);
    for (int i = 0; i < k; i++) {
        tt_sock *s = (tt_sock *)evs[i].data.ptr;   /* alive: a removed registration's reference goes after this batch */
        uint32_t e = evs[i].events, ev = 0;
        tt_object *port = nullptr; ULONG_PTR key = 0;
        pthread_mutex_lock(&s->m);
        if (sock_notify *n = s->notify; n && n->enabled && !s->closed) {
            sock_notify_ext *ex = psn_ext(n);
            int fd = s->o->u.file.fd;
            if (!((n->trigger & SN_LEVEL) && (n->trigger & SN_PERSISTENT) && ex->level_queued)) {
                ev = notify_eval_locked(s, fd, n, e, true);
                if (ev) {
                    port = n->port; key = n->key;
                    __atomic_add_fetch(&port->refs, 1, __ATOMIC_ACQ_REL);
                    if (n->trigger & SN_ONESHOT) {
                        n->enabled = false;
                        psn_disarm_locked(n, fd);
                    } else if (n->trigger & SN_LEVEL) {
                        psn_mark_queued_locked(port, s, ex, key, ev);
                    }
                }
            }
        }
        pthread_mutex_unlock(&s->m);
        if (port) { tt_iocp_post(port, key, nullptr, 0, ev); tt_object_release(port); }
    }
}
static DWORD notify_register(tt_object *port, const SockNotifyReg_ &r)
{
    tt::KeepErrno keep_errno;
    if (r.operation != 0x01u /* ENABLE */ && r.operation != 0x02u /* DISABLE */ && r.operation != 0x04u /* REMOVE */) return WSAEINVAL;
    if (r.operation == 0x01u) {
#if !TT_64
        return WSAEINVAL;   /* Win11 26100 WoW64 (sweep373/382): every ENABLE returns WSAEINVAL (10022) */
#else
        uint8_t tm = r.trigger_flags & 0x03u, tk = r.trigger_flags & 0x0Cu;
        if ((r.trigger_flags & ~0x0Fu) || (tm != SN_ONESHOT && tm != SN_PERSISTENT) || (tk != SN_LEVEL && tk != SN_EDGE) ||
            !r.event_filter || (r.event_filter & ~0x07u)) return WSAEINVAL;
#endif
    }
    sref sr;
    if (!sr.get(r.socket)) return WSAENOTSOCK;
    if (!reactor_ensure()) return WSAENOBUFS;
    tt_sock *s = sr.s;
    sock_notify *gone = nullptr;
    tt_object *old_port = nullptr;
    tt_object *imm_port = nullptr;
    ULONG_PTR imm_key = 0;
    uint32_t imm_ev = 0;
    DWORD res = 0;
    pthread_mutex_lock(&s->m);
    int fd = s->o->u.file.fd;
    sock_notify *n = s->notify;
    if (s->closed || fd < 0) res = WSAENOTSOCK;
    else if (r.operation == 0x01u) {
        if (!n && (n = new (std::nothrow) sock_notify_ext{}) != nullptr) { __atomic_add_fetch(&s->o->refs, 1, __ATOMIC_ACQ_REL); s->notify = n; }
        if (!n) res = ERROR_NOT_ENOUGH_MEMORY;
        else {
            sock_notify_ext *ex = psn_ext(n);
            if (n->port) psn_level_del_locked(n->port, s, ex);
            if (n->port != port) {
                old_port = n->port;
                n->port = port;
                __atomic_add_fetch(&port->refs, 1, __ATOMIC_ACQ_REL);
            }
            n->key = (ULONG_PTR)r.completion_key; n->filter = r.event_filter; n->trigger = r.trigger_flags; n->enabled = true;
            ex->edge_in_high = ex->edge_out_high = ex->edge_hup_sent = ex->err_sent = ex->level_queued = ex->level_dirty = false;
            ex->queued_ev = 0; ex->queued_key = 0;
            if (n->trigger & SN_EDGE) {
                /* Edge never reports state that is already present at ENABLE time (sweep373/382) */
                pollfd pf = { fd, (short)(POLLIN | POLLOUT | POLLRDHUP), 0 };
                short pe = (tt_poll_eintr(&pf, 1, 0) > 0) ? pf.revents : 0;
                int st = __atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
                if (s->type == SOCK_STREAM && st == ST_LISTENING) {
                    ex->edge_in_high = (pe & POLLIN) != 0 || __atomic_load_n(&s->deferred_fd, __ATOMIC_ACQUIRE) >= 0;
                } else {
                    int avail = 0;
                    ex->edge_in_high = (pe & POLLIN) && (s->type != SOCK_STREAM || (!ioctl(fd, FIONREAD, &avail) && avail > 0));
                }
                ex->edge_out_high = (pe & POLLOUT) != 0 && !__atomic_load_n(&s->wr_shut, __ATOMIC_ACQUIRE);
                ex->edge_hup_sent = (pe & (POLLRDHUP | POLLHUP)) != 0;
            }
            if (n->trigger & SN_LEVEL) {
                imm_ev = notify_eval_locked(s, fd, n, 0, false);
                if (imm_ev) {
                    imm_port = port; imm_key = n->key;
                    __atomic_add_fetch(&imm_port->refs, 1, __ATOMIC_ACQ_REL);
                    if (n->trigger & SN_ONESHOT) {
                        n->enabled = false;
                        psn_disarm_locked(n, fd);
                    } else {
                        psn_mark_queued_locked(port, s, ex, imm_key, imm_ev);
                        notify_arm_locked(s, fd);   /* keep armed in nt_fd so concurrent waiters / GQCS wake on future edges */
                    }
                } else if (int err = notify_arm_locked(s, fd)) {
                    n->enabled = false;
                    res = (DWORD)errno_to_wsa(err);
                }
            } else if (int err = notify_arm_locked(s, fd)) {
                n->enabled = false; res = (DWORD)errno_to_wsa(err);
            }
        }
    } else if (r.operation == 0x04u) {
        if (n && n->port == port) gone = notify_take_locked(s, fd);
        else {
            /* Win11 26100 (sweep373/382): REMOVE still queues {0x80} with the registration's key even if not enabled */
            imm_port = port; imm_key = (ULONG_PTR)r.completion_key; imm_ev = SN_REMOVE;
            __atomic_add_fetch(&imm_port->refs, 1, __ATOMIC_ACQ_REL);
        }
    } else if (n && n->port == port) {
        if (n->enabled) {
            n->enabled = false;
            psn_level_del_locked(port, s, psn_ext(n));
            psn_disarm_locked(n, fd);
        }
    }
    pthread_mutex_unlock(&s->m);
    if (old_port) tt_object_release(old_port);
    if (gone) notify_removed(s, gone);
    if (imm_port) { tt_iocp_post(imm_port, imm_key, nullptr, 0, imm_ev); tt_object_release(imm_port); }
    return res;
}
static void psn_level_pump(tt_object *port)
{
    tt_sock *stk[64];
    std::vector<tt_sock *> heap;
    tt_sock **socks = stk;
    size_t n_socks = 0;
    {
        tt::SysvScopedLock pl(g_psn_mu);
        auto it = g_psn_ports.find(port);
        if (it == g_psn_ports.end() || it->second.dirty.empty()) return;
        const auto &dirty = it->second.dirty;
        n_socks = dirty.size();
        if (n_socks > 64) {
            if (tt::try_vec_grow(heap, n_socks)) {
                heap.resize(n_socks);
                socks = heap.data();
            } else {
                n_socks = 64;
            }
        }
        for (size_t i = 0; i < n_socks; i++) {
            socks[i] = dirty[i];
            __atomic_add_fetch(&socks[i]->o->refs, 1, __ATOMIC_ACQ_REL);
        }
    }
    for (size_t i = 0; i < n_socks; i++) {
        tt_sock *s = socks[i];
        uint32_t ev = 0; ULONG_PTR key = 0;
        pthread_mutex_lock(&s->m);
        sock_notify *n = s->notify;
        if (n && n->port == port) {
            sock_notify_ext *ex = psn_ext(n);
            if (ex->level_dirty) {
                if (n->enabled && !s->closed && (n->trigger & SN_LEVEL) && (n->trigger & SN_PERSISTENT) && !ex->level_queued) {
                    int fd = s->o->u.file.fd;
                    ev = notify_eval_locked(s, fd, n, 0, false);
                    key = n->key;
                    psn_clear_dirty_and_maybe_queue_locked(port, s, ex, key, ev);
                } else {
                    psn_clear_dirty_and_maybe_queue_locked(port, s, ex, 0, 0);
                }
            }
        }
        pthread_mutex_unlock(&s->m);
        if (ev) tt_iocp_post(port, key, nullptr, 0, ev);
        tt_object_release(s->o);
    }
}
void tt_ws2_psn_pre_dequeue(tt_object *port) { psn_level_pump(port); }

void tt_ws2_psn_on_dequeue(tt_object *port, const tt_psn_deq_entry *entries, size_t removed)
{
    if (!removed || !entries) return;
    struct Cand { tt_sock *s; size_t hint; };
    Cand stk[64];
    std::vector<Cand> heap;
    Cand *cands = stk;
    size_t n_cands = 0;
    auto push_cand = [&](tt_sock *s, size_t hint) -> bool {
        if (cands == stk) {
            if (n_cands < 64) {
                stk[n_cands++] = { s, hint };
                return true;
            }
            if (!tt::try_vec_grow(heap, 128)) return false;
            heap.assign(stk, stk + n_cands);
            cands = heap.data();
        }
        if (!tt::try_vec_grow(heap, n_cands + 1)) return false;
        heap.push_back({ s, hint });
        cands = heap.data();
        n_cands = heap.size();
        return true;
    };
    /* For large batches (> 64), pre-sort entry indices by key off-lock so duplicate keys are visited once in O(R log R). */
    std::vector<size_t> order;
    if (removed > 64 && tt::try_vec_grow(order, removed)) {
        order.resize(removed);
        for (size_t i = 0; i < removed; i++) order[i] = i;
        std::sort(order.begin(), order.end(), [&](size_t a, size_t b) { return entries[a].key < entries[b].key; });
    }
    {
        tt::SysvScopedLock pl(g_psn_mu);
        auto it = g_psn_ports.find(port);
        if (it == g_psn_ports.end() || !it->second.queued_total) return;
        const auto &qmap = it->second.queued_by_key;
        if (!order.empty()) {
            for (size_t oi = 0; oi < removed;) {
                ULONG_PTR key = entries[order[oi]].key;
                size_t oj = oi + 1;
                while (oj < removed && entries[order[oj]].key == key) oj++;
                auto it_k = qmap.find(key);
                if (it_k != qmap.end()) {
                    for (const PsnQueuedEntry &qe : it_k->second) {
                        for (size_t p = oi; p < oj; p++) {
                            size_t idx = order[p];
                            if (entries[idx].ov == nullptr && entries[idx].bytes == qe.ev) {
                                if (push_cand(qe.s, idx))
                                    __atomic_add_fetch(&qe.s->o->refs, 1, __ATOMIC_ACQ_REL);
                                break;
                            }
                        }
                    }
                }
                oi = oj;
            }
        } else {
            for (size_t i = 0; i < removed; i++) {
                if (entries[i].ov != nullptr) continue;
                ULONG_PTR key = entries[i].key;
                bool dup = false;
                for (size_t p = 0; p < i; p++) {
                    if (entries[p].ov == nullptr && entries[p].key == key) { dup = true; break; }
                }
                if (dup) continue;
                auto it_k = qmap.find(key);
                if (it_k == qmap.end()) continue;
                for (const PsnQueuedEntry &qe : it_k->second) {
                    for (size_t j = i; j < removed; j++) {
                        if (entries[j].ov == nullptr && entries[j].key == key && entries[j].bytes == qe.ev) {
                            if (push_cand(qe.s, j))
                                __atomic_add_fetch(&qe.s->o->refs, 1, __ATOMIC_ACQ_REL);
                            break;
                        }
                    }
                }
            }
        }
    }
    if (!n_cands) return;
    uint8_t used_stk[256] = {};
    std::unique_ptr<uint8_t[]> used_heap;
    uint8_t *used = used_stk;
    if (removed > sizeof used_stk) {
        used_heap.reset(new (std::nothrow) uint8_t[removed]());
        used = used_heap.get();
    }
    for (size_t ci = 0; ci < n_cands; ci++) {
        tt_sock *s = cands[ci].s;
        size_t hint = cands[ci].hint;
        pthread_mutex_lock(&s->m);
        sock_notify *n = s->notify;
        if (n && n->enabled && n->port == port && !s->closed) {
            sock_notify_ext *ex = psn_ext(n);
            if (ex->level_queued) {
                size_t match = removed;
                if ((!used || !used[hint]) && entries[hint].ov == nullptr &&
                    entries[hint].key == ex->queued_key && entries[hint].bytes == ex->queued_ev) {
                    match = hint;
                } else {
                    for (size_t i = 0; i < removed; i++) {
                        if (used && used[i]) continue;
                        if (entries[i].ov == nullptr && entries[i].key == ex->queued_key &&
                            entries[i].bytes == ex->queued_ev) {
                            match = i;
                            break;
                        }
                    }
                }
                if (match < removed) {
                    if (used) used[match] = 1;
                    psn_move_queued_to_dirty_locked(port, s, ex);
                }
            }
        }
        pthread_mutex_unlock(&s->m);
        tt_object_release(s->o);
    }
}
static WINAPI DWORD tt_ProcessSocketNotifications(HANDLE iocp, uint32_t reg_cnt, SockNotifyReg_ *regs,
                                                  uint32_t timeout_ms, ULONG comp_cnt, OverlappedEntry_ *entries,
                                                  uint32_t *got_cnt)
{
    tt::KeepErrno keep_errno;
    if (reg_cnt == 0 && comp_cnt == 0) return ERROR_INVALID_PARAMETER;   /* Win11 sweep373: nothing to do -> 87 */
    if (comp_cnt == 0 && (timeout_ms != 0 || got_cnt != nullptr)) return WSAEINVAL;
    if (comp_cnt > 0 && !got_cnt) return WSAEINVAL;
    if (comp_cnt > 0 && !entries) return ERROR_INVALID_PARAMETER;
    if (got_cnt && !user_writable(got_cnt, sizeof *got_cnt)) return ERROR_INVALID_PARAMETER;
    DWORD iocp_rights = 0;
    tt::Ref port = iocp ? tt_ref_rights(iocp, TT_OBJ_IOCP, &iocp_rights) : tt::Ref();
    if (!port) return ERROR_INVALID_HANDLE;
    if (!tt_rights_all(iocp_rights, 0x0002u /* IO_COMPLETION_MODIFY_STATE */))
        return ERROR_ACCESS_DENIED;
    if (reg_cnt > 0) {
        size_t bytes = 0;
        if (!regs || __builtin_mul_overflow((size_t)reg_cnt, sizeof(SockNotifyReg_), &bytes) || !user_writable(regs, bytes))
            return ERROR_INVALID_PARAMETER;
    }
    tt::guest_array<SockNotifyReg_, 32> snap(reg_cnt);
    if (reg_cnt > 0) {
        if (!snap.p) return ERROR_NOT_ENOUGH_MEMORY;
        if (!snap.read(regs, reg_cnt)) return ERROR_INVALID_PARAMETER;
        for (uint32_t i = 0; i < reg_cnt; i++) {
            sref sr;
            if (!sr.get(snap.p[i].socket) || __atomic_load_n(&sr.s->closed, __ATOMIC_ACQUIRE) || sr.fd < 0) return WSAENOTSOCK;
        }
    }
    if (comp_cnt > 0) {
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)comp_cnt, sizeof(OverlappedEntry_), &bytes) || !user_writable(entries, bytes))
            return ERROR_INVALID_PARAMETER;
        if (!tt_poke(got_cnt, (uint32_t)0)) return ERROR_INVALID_PARAMETER;
    }
    for (uint32_t i = 0; i < reg_cnt; i++) {
        DWORD res = notify_register(port.get(), snap.p[i]);
        if (!tt_poke(&regs[i].registration_result, res)) return ERROR_INVALID_PARAMETER;
    }
    if (comp_cnt == 0) return 0;
    typedef BOOL (WINAPI *gqcse_t)(HANDLE, OverlappedEntry_ *, ULONG, ULONG *, DWORD, BOOL);
    static void *gqcse_slot;
    auto gqcse = (gqcse_t)tt_cached_builtin(&gqcse_slot, "kernel32", "GetQueuedCompletionStatusEx");
    if (!gqcse) return ERROR_PROC_NOT_FOUND;
    tt::GuestScratch<ULONG> removed;
    if (!removed) return ERROR_NOT_ENOUGH_MEMORY;
    *removed.get() = 0;
    if (gqcse(iocp, entries, comp_cnt, removed.get(), timeout_ms, FALSE)) {
        uint32_t out_n = (uint32_t)*removed.get();
        if (!tt_poke_copy(got_cnt, &out_n, sizeof out_n)) return ERROR_INVALID_PARAMETER;
        return 0;
    }
    DWORD le = tt_get_last_error();
    return le ? le : 258 /* WAIT_TIMEOUT */;
}

/* ------------------------------------------------------------------ Winsock Async Helpers (Wah*) */

namespace {
struct WahHandleContext_ {
    HANDLE Handle;
    LONG RefCount;
};
struct WahThreadId_ {
    HANDLE ThreadHandle;
    DWORD_PTR Reserved;
};
constexpr uint32_t WAH_TABLE_MAGIC = 0x54484157u;
constexpr uint32_t WAH_HELPER_MAGIC = 0x48484157u;
struct WahContextTable {
    uint32_t magic = WAH_TABLE_MAGIC;
    std::atomic<int> refs{ 1 };
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<HANDLE, WahHandleContext_ *> entries;
    ~WahContextTable() { pthread_mutex_destroy(&mu); }
};
struct WahHelperObj {
    uint32_t magic = WAH_HELPER_MAGIC;
    uint32_t kind = 0; /* 1=APC, 2=Handle, 3=Notification */
};
/* Lock order: always g_wah_mu -> g_wah_notify_mu (never reverse). */
pthread_rwlock_t g_wah_mu = PTHREAD_RWLOCK_INITIALIZER;
pthread_mutex_t g_wah_notify_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<void *> *g_wah_tables;
std::unordered_map<uintptr_t, uint32_t> *g_wah_helpers;
uintptr_t g_wah_next_id = 0x41002u;
pthread_cond_t g_wah_cv = PTHREAD_COND_INITIALIZER;
tt_completing g_wah_notify_completing;
struct WahNotifyWaiter {
    tt::Ref o;
    WSAOV *ov = nullptr;
    HANDLE helper = nullptr;
    tt_thread *issuer = nullptr;
    ws_cb apc = nullptr;
    WahNotifyWaiter *next = nullptr;
};
WahNotifyWaiter *g_wah_notify_head;
WahNotifyWaiter *g_wah_notify_tail;
std::atomic<int> g_wah_nonifs_refs{ 0 };
std::atomic<uint64_t> g_wah_notify_epoch{ 1 };

void wah_complete_waiter(WahNotifyWaiter &w, DWORD status, DWORD wsa_err)
{
    if (w.apc && w.issuer) {
        tt_apc *a = tt_apc_hold(w.issuer, apc_tramp, apc_args{ w.apc, wsa_err, 0, w.ov });
        tt_poke(&w.ov->InternalHigh, (ULONG_PTR)0);
        tt_poke<true>(&w.ov->Internal, (ULONG_PTR)status);
        tt_ov_wake_if_needed(w.ov);
        tt_apc_let_go(w.issuer, a);
    } else {
        tt_overlapped_complete(w.o.get(), w.ov, status, 0, false);
    }
    if (w.issuer) {
        tt_thread_unref(w.issuer);
        w.issuer = nullptr;
    }
    w.o = {};
}

WahContextTable *wah_table_get(void *t)
{
    if (!t) return nullptr;
    WahContextTable *wt = nullptr;
    tt::SysvScopedRdLock l(g_wah_mu);
    if (g_wah_tables && g_wah_tables->count(t)) {
        auto *cand = (WahContextTable *)t;
        if (cand->magic == WAH_TABLE_MAGIC) {
            cand->refs.fetch_add(1, std::memory_order_relaxed);
            wt = cand;
        }
    }
    return wt;
}
void wah_table_release(WahContextTable *wt)
{
    if (!wt) return;
    if (wt->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        tt::kill_magic(wt->magic);
        delete wt;
    }
}
bool wah_helper_valid(HANDLE h, uint32_t kind)
{
    if (!h) return false;
    tt::SysvScopedRdLock l(g_wah_mu);
    if (g_wah_helpers) {
        auto it = g_wah_helpers->find((uintptr_t)h);
        if (it != g_wah_helpers->end() && (!kind || it->second == kind)) return true;
    }
    return false;
}
DWORD wah_open_helper(HANDLE *out, uint32_t kind)
{
    if (!out || !user_writable(out, sizeof *out)) return ERROR_INVALID_PARAMETER;
    uintptr_t id = 0;
    {
        tt::SysvScopedWrLock l(g_wah_mu);
        if (!g_wah_helpers) g_wah_helpers = new (std::nothrow) std::unordered_map<uintptr_t, uint32_t>;
        if (!g_wah_helpers) return ERROR_NOT_ENOUGH_MEMORY;
        id = g_wah_next_id;
        g_wah_next_id += 4u;
        (*g_wah_helpers)[id] = kind;
    }
    if (!tt_poke(out, (HANDLE)id)) {
        tt::SysvScopedWrLock l(g_wah_mu);
        if (g_wah_helpers) g_wah_helpers->erase(id);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
DWORD wah_close_helper(HANDLE h, uint32_t kind)
{
    if (!h) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedWrLock l(g_wah_mu);
    if (g_wah_helpers) {
        auto it = g_wah_helpers->find((uintptr_t)h);
        if (it != g_wah_helpers->end() && (!kind || it->second == kind)) {
            g_wah_helpers->erase(it);
            return 0;
        }
    }
    return ERROR_INVALID_PARAMETER;
}
} // namespace

static WINAPI DWORD tt_WahCreateHandleContextTable(void **table)
{
    if (!table || !user_writable(table, sizeof *table)) return WSAEINVAL;
    auto *wt = new (std::nothrow) WahContextTable;
    if (!wt) return ERROR_NOT_ENOUGH_MEMORY;
    {
        tt::SysvScopedWrLock l(g_wah_mu);
        if (!g_wah_tables) g_wah_tables = new (std::nothrow) std::unordered_set<void *>;
        if (!g_wah_tables || !tt::try_hash_insert_probe(*g_wah_tables)) { delete wt; return ERROR_NOT_ENOUGH_MEMORY; }
        g_wah_tables->insert(wt);
    }
    if (!tt_poke(table, (void *)wt)) {
        bool erased = false;
        {
            tt::SysvScopedWrLock l(g_wah_mu);
            if (g_wah_tables) erased = g_wah_tables->erase(wt) > 0;
        }
        if (erased) wah_table_release(wt);
        return WSAEINVAL;
    }
    return 0;
}
static WINAPI DWORD tt_WahDestroyHandleContextTable(void *table)
{
    if (!table) return WSAEINVAL;
    WahContextTable *wt = nullptr;
    {
        tt::SysvScopedWrLock l(g_wah_mu);
        if (g_wah_tables && g_wah_tables->count(table)) {
            auto *cand = (WahContextTable *)table;
            if (cand->magic == WAH_TABLE_MAGIC) { g_wah_tables->erase(table); wt = cand; }
        }
    }
    if (!wt) return WSAEINVAL;
    wah_table_release(wt);
    return 0;
}
static WINAPI WahHandleContext_ *tt_WahInsertHandleContext(void *table, WahHandleContext_ *ctx)
{
    HANDLE key = nullptr;
    if (!ctx || !user_readable(ctx, sizeof *ctx) || !tt_peek_copy(&key, &ctx->Handle, sizeof key)) return nullptr;
    WahContextTable *wt = wah_table_get(table);
    if (!wt) return nullptr;
    WahHandleContext_ *prev = nullptr;
    {
        tt::SysvScopedLock l(wt->mu);
        auto it = wt->entries.find(key);
        if (it != wt->entries.end()) { prev = it->second; it->second = ctx; }
        else if (tt::try_hash_insert_probe(wt->entries)) { wt->entries.emplace(key, ctx); prev = ctx; }
    }
    wah_table_release(wt);
    return prev;
}
/* Fault-safe atomic increment on guest memory under wt->mu (tt_peek_table prevents fatal lock fault). */
static inline __attribute__((always_inline)) bool wah_atomic_inc_guest(LONG *p)
{
    static_assert(sizeof(LONG) == 4);
    __asm__ goto("1: lock incl (%0)\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : : "r"(p) : "memory", "cc" : fault);
    return true;
fault:
    return false;
}
static WINAPI WahHandleContext_ *tt_WahReferenceContextByHandle(void *table, HANDLE h)
{
    WahContextTable *wt = wah_table_get(table);
    if (!wt) return nullptr;
    pthread_mutex_lock(&wt->mu);
    auto it = wt->entries.find(h);
    WahHandleContext_ *ctx = (it != wt->entries.end()) ? it->second : nullptr;
    if (ctx && !wah_atomic_inc_guest(&ctx->RefCount))
        ctx = nullptr;
    pthread_mutex_unlock(&wt->mu);
    wah_table_release(wt);
    return ctx;
}
static WINAPI DWORD tt_WahRemoveHandleContext(void *table, WahHandleContext_ *ctx)
{
    HANDLE key = nullptr;
    if (!ctx || !user_readable(ctx, sizeof *ctx) || !tt_peek_copy(&key, &ctx->Handle, sizeof key)) return WSAEINVAL;
    WahContextTable *wt = wah_table_get(table);
    if (!wt) return WSAEINVAL;
    pthread_mutex_lock(&wt->mu);
    auto it = wt->entries.find(key);
    bool removed = (it != wt->entries.end() && it->second == ctx);
    if (removed) wt->entries.erase(it);
    pthread_mutex_unlock(&wt->mu);
    wah_table_release(wt);
    return removed ? 0 : WSAEINVAL;
}
static WINAPI BOOL tt_WahEnumerateHandleContexts(void *table, BOOL (WINAPI *proc)(void *, WahHandleContext_ *), void *arg)
{
    if (!proc || !tt_code_callable((const void *)proc)) return FALSE;
    WahContextTable *wt = wah_table_get(table);
    if (!wt) return FALSE;
    WahHandleContext_ *stk[16];
    WahHandleContext_ **snap = stk;
    size_t n = 0;
    pthread_mutex_lock(&wt->mu);
    n = wt->entries.size();
    if (n > 16) snap = (WahHandleContext_ **)malloc(n * sizeof(*snap));
    if (snap) {
        size_t i = 0;
        for (auto &kv : wt->entries) snap[i++] = kv.second;
    }
    pthread_mutex_unlock(&wt->mu);
    wah_table_release(wt);
    if (!snap) return FALSE;
    BOOL ret = TRUE;
    {
        tt::UnwindUndo free_snap(snap == stk ? nullptr : (void *)snap, [](void *p) { free(p); });
        for (size_t i = 0; i < n; i++) {
            BOOL keep;
            { tt::AppCall app; keep = proc(arg, snap[i]); }
            if (!keep) { ret = FALSE; break; }
        }
    }
    if (snap != stk) free(snap);
    return ret;
}
static WINAPI DWORD tt_WahOpenApcHelper(HANDLE *out) { return wah_open_helper(out, 1); }
static WINAPI DWORD tt_WahCloseApcHelper(HANDLE h) { return wah_close_helper(h, 1); }
static WINAPI DWORD tt_WahOpenCurrentThread(HANDLE helper, WahThreadId_ *tid)
{
    extern bool tt_duplicate_handle_ref(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD, tt::Ref *);
    if (!wah_helper_valid(helper, 1) || !tid || !user_writable(tid, sizeof *tid)) return ERROR_INVALID_PARAMETER;
    HANDLE out = nullptr;
    tt::Ref out_hold;
    if (!tt_duplicate_handle_ref((HANDLE)(LONG_PTR)-1, (HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-1, &out, 0, FALSE, 2 /* DUPLICATE_SAME_ACCESS */, &out_hold))
        return tt_get_last_error() ? tt_get_last_error() : ERROR_INVALID_HANDLE;
    tt_thread *cur = tt_current_or_null();
    uint32_t self_tid = (cur && cur->tid) ? cur->tid : (uint32_t)syscall(SYS_gettid);
    WahThreadId_ res = { out, tt_win_id(self_tid) };
    if (!tt_poke_copy(tid, &res, sizeof res)) {
        if (out_hold) tt_handle_close_if(out, out_hold.get());
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_WahCloseThread(HANDLE helper, WahThreadId_ *tid)
{
    if (!wah_helper_valid(helper, 1) || !tid || !user_writable(tid, sizeof *tid)) return ERROR_INVALID_PARAMETER;
    WahThreadId_ cur{};
    if (!tt_peek_copy(&cur, tid, sizeof cur)) return ERROR_INVALID_PARAMETER;
    WahThreadId_ zero{};
    if (!tt_poke_copy(tid, &zero, sizeof zero)) return ERROR_INVALID_PARAMETER;
    if (cur.ThreadHandle) tt_handle_close(cur.ThreadHandle);
    return 0;
}
static WINAPI DWORD tt_WahQueueUserApc(HANDLE helper, WahThreadId_ *tid, void (WINAPI *apc)(ULONG_PTR), ULONG_PTR arg)
{
    if (!wah_helper_valid(helper, 1) || !tid || !user_readable(tid, sizeof *tid) || !apc) return ERROR_INVALID_PARAMETER;
    WahThreadId_ cur{};
    if (!tt_peek_copy(&cur, tid, sizeof cur)) return ERROR_INVALID_PARAMETER;
    typedef DWORD (WINAPI *quapc_t)(void (WINAPI *)(ULONG_PTR), HANDLE, ULONG_PTR);
    static void *qu_slot;
    auto qu = (quapc_t)tt_cached_builtin(&qu_slot, "kernel32", "QueueUserAPC");
    if (!qu || !qu(apc, cur.ThreadHandle, arg)) return tt_get_last_error() ? tt_get_last_error() : ERROR_INVALID_HANDLE;
    return 0;
}
static WINAPI DWORD tt_WahOpenHandleHelper(HANDLE *out) { return wah_open_helper(out, 2); }
static WINAPI DWORD tt_WahCloseHandleHelper(HANDLE h) { return wah_close_helper(h, 2); }
static WINAPI DWORD tt_WahCreateSocketHandle(HANDLE helper, SOCKET *out)
{
    if (!wah_helper_valid(helper, 2) || !out || !tt_poke(out, INVALID_SOCKET)) return ERROR_INVALID_PARAMETER;
    int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd < 0) return ERROR_NOT_ENOUGH_MEMORY;
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) { close(efd); return ERROR_NOT_ENOUGH_MEMORY; }
    o->u.file.fd = efd;
    o->u.file.overlapped = true;
    tt::Ref hold(tt_object_try_ref(o) ? o : nullptr);
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); return ERROR_NOT_ENOUGH_MEMORY; }
    if (!tt_poke(out, (SOCKET)h)) { tt_handle_close_if(h, hold.get()); return ERROR_INVALID_PARAMETER; }
    return 0;
}
static WINAPI DWORD tt_WahCloseSocketHandle(HANDLE helper, SOCKET s)
{
    if (!wah_helper_valid(helper, 2) || !s || s == INVALID_SOCKET) return ERROR_INVALID_PARAMETER;
    return tt_handle_close((HANDLE)s) ? 0 : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_WahCompleteRequest(HANDLE helper, SOCKET s, WSAOV *ov, DWORD status, DWORD bytes)
{
    if (!wah_helper_valid(helper, 2) || !ov || !user_writable(ov, sizeof *ov)) return ERROR_INVALID_PARAMETER;
    tt::Ref o = tt::handle((HANDLE)s, TT_OBJ_FILE);
    if (!o) return ERROR_INVALID_HANDLE;
    DWORD st = 0;
    switch (status) {
    case 0: st = 0; break;
    case WSA_OPERATION_ABORTED: st = S_CANCELLED; break;
    case WSAECONNRESET: st = 0xC000020Du; break;
    case WSAECONNABORTED: st = 0xC0000241u; break;
    case WSAEMSGSIZE: st = S_BUFFER_OVERFLOW; break;
    default: st = 0xC0000001u; break;
    }
    tt_overlapped_complete(o.get(), ov, st, bytes, false);
    return 0;
}
uint32_t tt_wah_notify_waiter_count = 0;

bool tt_wah_notify_cancel(tt_object *o, void *ov, tt_thread *only)
{
    WahNotifyWaiter *cancel_head = nullptr, **cancel_tail = &cancel_head;
    uint32_t n = 0;
    pthread_mutex_lock(&g_wah_notify_mu);
    WahNotifyWaiter **pp = &g_wah_notify_head, *prev = nullptr;
    while (WahNotifyWaiter *w = *pp) {
        if ((!o || w->o.get() == o) && (!ov || w->ov == ov) && (!only || w->issuer == only)) {
            *pp = w->next;
            if (w == g_wah_notify_tail) g_wah_notify_tail = prev;
            w->next = nullptr;
            *cancel_tail = w;
            cancel_tail = &w->next;
            n++;
        } else {
            prev = w;
            pp = &w->next;
        }
    }
    if (n) {
        g_wah_notify_completing.begin();
        pthread_mutex_unlock(&g_wah_notify_mu);
        for (WahNotifyWaiter *w = cancel_head; w; ) {
            WahNotifyWaiter *nx = w->next;
            wah_complete_waiter(*w, S_CANCELLED, WSA_OPERATION_ABORTED);
            delete w;
            w = nx;
        }
        pthread_mutex_lock(&g_wah_notify_mu);
        g_wah_notify_completing.end(&g_wah_cv);
        __atomic_sub_fetch(&tt_wah_notify_waiter_count, n, __ATOMIC_SEQ_CST);
    }
    g_wah_notify_completing.wait(&g_wah_cv, &g_wah_notify_mu);
    pthread_mutex_unlock(&g_wah_notify_mu);
    return n > 0;
}

static WINAPI DWORD tt_WahOpenNotificationHandleHelper(HANDLE *out) { return wah_open_helper(out, 3); }
static WINAPI DWORD tt_WahCloseNotificationHandleHelper(HANDLE h)
{
    if (!h) return ERROR_INVALID_PARAMETER;
    bool ok = false;
    WahNotifyWaiter *cancel_head = nullptr, **cancel_tail = &cancel_head;
    uint32_t n = 0;
    {
        tt::SysvScopedWrLock wl(g_wah_mu);
        if (g_wah_helpers) {
            auto it = g_wah_helpers->find((uintptr_t)h);
            if (it != g_wah_helpers->end() && it->second == 3) {
                g_wah_helpers->erase(it);
                ok = true;
            }
        }
        if (ok) {
            pthread_mutex_lock(&g_wah_notify_mu);
            WahNotifyWaiter **pp = &g_wah_notify_head, *prev = nullptr;
            while (WahNotifyWaiter *w = *pp) {
                if (w->helper == h) {
                    *pp = w->next;
                    if (w == g_wah_notify_tail) g_wah_notify_tail = prev;
                    w->next = nullptr;
                    *cancel_tail = w;
                    cancel_tail = &w->next;
                    n++;
                } else {
                    prev = w;
                    pp = &w->next;
                }
            }
            if (n) g_wah_notify_completing.begin();
            pthread_mutex_unlock(&g_wah_notify_mu);
        }
    }
    if (n) {
        for (WahNotifyWaiter *w = cancel_head; w; ) {
            WahNotifyWaiter *nx = w->next;
            wah_complete_waiter(*w, S_CANCELLED, WSA_OPERATION_ABORTED);
            delete w;
            w = nx;
        }
        pthread_mutex_lock(&g_wah_notify_mu);
        g_wah_notify_completing.end(&g_wah_cv);
        __atomic_sub_fetch(&tt_wah_notify_waiter_count, n, __ATOMIC_SEQ_CST);
        g_wah_notify_completing.wait(&g_wah_cv, &g_wah_notify_mu);
        pthread_mutex_unlock(&g_wah_notify_mu);
    } else if (ok) {
        pthread_mutex_lock(&g_wah_notify_mu);
        g_wah_notify_completing.wait(&g_wah_cv, &g_wah_notify_mu);
        pthread_mutex_unlock(&g_wah_notify_mu);
    }
    return ok ? 0 : ERROR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_WahCreateNotificationHandle(HANDLE helper, HANDLE *out)
{
    if (!wah_helper_valid(helper, 3) || !out || !user_writable(out, sizeof *out)) return ERROR_INVALID_PARAMETER;
    int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd < 0) return ERROR_NOT_ENOUGH_MEMORY;
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) { close(efd); return ERROR_NOT_ENOUGH_MEMORY; }
    o->u.file.fd = efd;
    o->u.file.overlapped = true;
    o->nt_busy = 1;
    tt::Ref hold(tt_object_try_ref(o) ? o : nullptr);
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); return ERROR_NOT_ENOUGH_MEMORY; }
    if (!tt_poke(out, h)) { tt_handle_close_if(h, hold.get()); return ERROR_INVALID_PARAMETER; }
    return 0;
}
static WINAPI DWORD tt_WahWaitForNotification(HANDLE helper, HANDLE h, WSAOV *ov, void *apc)
{
    if (!wah_helper_valid(helper, 3) || !h) return ERROR_INVALID_PARAMETER;
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    if (!o) return ERROR_INVALID_PARAMETER;
    if (ov) {
        if (!user_writable(ov, sizeof *ov)) return ERROR_INVALID_PARAMETER;
        if (apc && !tt_code_callable(apc)) return ERROR_INVALID_PARAMETER;
        tt_thread *issuer = tt_thread_has_teb() ? tt_current() : nullptr;
        if (apc && !issuer) return ERROR_INVALID_PARAMETER;
        WahNotifyWaiter *node = new (std::nothrow) WahNotifyWaiter();
        if (!node) return ERROR_NOT_ENOUGH_MEMORY;
        if (!apc) tt_overlapped_start(ov);
        if (issuer) tt_thread_ref(issuer);
        /* Dekker-paired with TT_PORT_IO_CLOSED in tt_io_last_close and tt_io_thread_exit. */
        __atomic_add_fetch(&tt_wah_notify_waiter_count, 1u, __ATOMIC_SEQ_CST);
        bool closed_fast = false;
        DWORD err = 0;
        {
            tt::SysvScopedRdLock rl(g_wah_mu);
            bool helper_ok = false;
            if (g_wah_helpers) {
                auto hit = g_wah_helpers->find((uintptr_t)helper);
                if (hit != g_wah_helpers->end() && hit->second == 3) helper_ok = true;
            }
            if (!helper_ok) {
                __atomic_sub_fetch(&tt_wah_notify_waiter_count, 1u, __ATOMIC_SEQ_CST);
                err = ERROR_INVALID_PARAMETER;
            } else {
                pthread_mutex_lock(&g_wah_notify_mu);
                if (tt_io_closed(o.get()) || __atomic_load_n(&o->handles, __ATOMIC_ACQUIRE) == 0) {
                    g_wah_notify_completing.begin();
                    closed_fast = true;
                } else if (!tt_poke<true>(&ov->Internal, (ULONG_PTR)0x103u /* STATUS_PENDING */)) {
                    __atomic_sub_fetch(&tt_wah_notify_waiter_count, 1u, __ATOMIC_SEQ_CST);
                    err = ERROR_INVALID_PARAMETER;
                } else {
                    node->o = std::move(o);
                    node->ov = ov;
                    node->helper = helper;
                    node->issuer = issuer;
                    node->apc = (ws_cb)apc;
                    node->next = nullptr;
                    if (g_wah_notify_tail) g_wah_notify_tail->next = node;
                    else g_wah_notify_head = node;
                    g_wah_notify_tail = node;
                    node = nullptr;
                }
                pthread_mutex_unlock(&g_wah_notify_mu);
            }
        }
        delete node;
        if (err) {
            if (issuer) tt_thread_unref(issuer);
            return err;
        }
        if (closed_fast) {
            WahNotifyWaiter w{ std::move(o), ov, helper, issuer, (ws_cb)apc, nullptr };
            wah_complete_waiter(w, S_CANCELLED, WSA_OPERATION_ABORTED);
            pthread_mutex_lock(&g_wah_notify_mu);
            g_wah_notify_completing.end(&g_wah_cv);
            __atomic_sub_fetch(&tt_wah_notify_waiter_count, 1u, __ATOMIC_SEQ_CST);
            pthread_mutex_unlock(&g_wah_notify_mu);
            return WSA_IO_PENDING;
        }
        return WSA_IO_PENDING;
    }
    return 0;
}
static WINAPI DWORD tt_WahNotifyAllProcesses(HANDLE helper)
{
    if (!wah_helper_valid(helper, 3)) return ERROR_INVALID_PARAMETER;
    g_wah_notify_epoch.fetch_add(1, std::memory_order_acq_rel);
    WahNotifyWaiter *ready = nullptr;
    pthread_mutex_lock(&g_wah_notify_mu);
    if (g_wah_notify_head) {
        ready = g_wah_notify_head;
        g_wah_notify_head = g_wah_notify_tail = nullptr;
        g_wah_notify_completing.begin();
    }
    pthread_mutex_unlock(&g_wah_notify_mu);
    if (ready) {
        uint32_t n = 0;
        for (WahNotifyWaiter *w = ready; w; ) {
            WahNotifyWaiter *nx = w->next;
            if (tt_io_closed(w->o.get()) || __atomic_load_n(&w->o->handles, __ATOMIC_ACQUIRE) == 0)
                wah_complete_waiter(*w, S_CANCELLED, WSA_OPERATION_ABORTED);
            else
                wah_complete_waiter(*w, 0, 0);
            delete w;
            w = nx;
            n++;
        }
        pthread_mutex_lock(&g_wah_notify_mu);
        g_wah_notify_completing.end(&g_wah_cv);
        __atomic_sub_fetch(&tt_wah_notify_waiter_count, n, __ATOMIC_SEQ_CST);
        pthread_mutex_unlock(&g_wah_notify_mu);
    }
    return 0;
}
static WINAPI DWORD tt_WahEnableNonIFSHandleSupport(void) { g_wah_nonifs_refs.fetch_add(1, std::memory_order_acq_rel); return 0; }
static WINAPI DWORD tt_WahDisableNonIFSHandleSupport(void)
{
    int cur = g_wah_nonifs_refs.load(std::memory_order_acquire);
    while (cur > 0 && !g_wah_nonifs_refs.compare_exchange_weak(cur, cur - 1, std::memory_order_acq_rel)) {}
    return 0;
}
static WINAPI DWORD tt_WahWriteLSPEvent(void *ev, DWORD cat)
{
    (void)cat;
    if (ev && !user_readable(ev, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return 0;
}

TT_EXPORTS("ws2_32", ws2_32_ext, TT_X(WSAIoctl), TT_X(WSAEventSelect), TT_X(WSAAsyncSelect), TT_X(WSAEnumNetworkEvents), TT_X(WSACreateEvent),
    TT_X(WSACloseEvent), TT_X(WSASetEvent), TT_X(WSAResetEvent), TT_X(WSAWaitForMultipleEvents), TT_X(WSAEnumProtocolsW), TT_X(WSCEnumProtocols),
    TT_X(WSCGetProviderPath), TT_X(WSADuplicateSocketW), TT_X(ProcessSocketNotifications),
    TT_X(WahCloseApcHelper), TT_X(WahCloseHandleHelper), TT_X(WahCloseNotificationHandleHelper), TT_X(WahCloseSocketHandle),
    TT_X(WahCloseThread), TT_X(WahCompleteRequest), TT_X(WahCreateHandleContextTable), TT_X(WahCreateNotificationHandle),
    TT_X(WahCreateSocketHandle), TT_X(WahDestroyHandleContextTable), TT_X(WahDisableNonIFSHandleSupport), TT_X(WahEnableNonIFSHandleSupport),
    TT_X(WahEnumerateHandleContexts), TT_X(WahInsertHandleContext), TT_X(WahNotifyAllProcesses), TT_X(WahOpenApcHelper),
    TT_X(WahOpenCurrentThread), TT_X(WahOpenHandleHelper), TT_X(WahOpenNotificationHandleHelper), TT_X(WahQueueUserApc),
    TT_X(WahReferenceContextByHandle), TT_X(WahRemoveHandleContext), TT_X(WahWaitForNotification), TT_X(WahWriteLSPEvent))
TT_EXPORTS("mswsock", mswsock_ext, TT_X(AcceptEx), TT_X(GetAcceptExSockaddrs), TT_X(TransmitFile), TT_X(WSARecvEx), TT_X(ProcessSocketNotifications))
TT_EXPORTS("wsock32", wsock32_ext, TT_X(AcceptEx), TT_X(GetAcceptExSockaddrs), TT_X(TransmitFile), TT_X(WSARecvEx))
