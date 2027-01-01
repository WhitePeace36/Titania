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
#include "ws2_32_internal.h"
#include "util/sysv_lock.h"
#include "util/nested_suspend.h"
#include "util/code_ptr.h"
#include "util/leaf.h"
#include "util/guest_copy.h"
#include "util/open_eintr.h"
#include "util/poll_eintr.h"
#include "util/vm_known.h"
#include "nt_io.h"
#include "iocp_post.h"
#include "util/known_wait.h"
#include "util/apc_hold.h"
#include "util/apc_due.h"
#include "util/try_alloc.h"
#include <limits.h>
#include <unordered_map>
bool tt_trace_budget(unsigned *n, const char *what);   /* process.cpp */
extern "C" { int tt_vm_program_prot(const void *addr); } /* kernel32_vm.cpp */
extern size_t tt_write_watch_count;                    /* writewatch.cpp */
extern uintptr_t tt_write_watch_min, tt_write_watch_max;
extern bool tt_write_watch_overlaps_iov(const struct iovec *iov, size_t n);
extern bool tt_write_watch_copy_no_trigger(void *dst, const void *src, size_t len);

static inline bool ww_may_overlap(const void *p, size_t len)
{
    if (__builtin_expect(__atomic_load_n(&tt_write_watch_count, __ATOMIC_ACQUIRE) == 0, 1)) return false;
    if (!len) return false;
    uintptr_t lo = (uintptr_t)p, hi = lo + len;
    if (__builtin_expect(hi < lo, 0)) return true;
    uintptr_t wmin = __atomic_load_n(&tt_write_watch_min, __ATOMIC_ACQUIRE);
    uintptr_t wmax = __atomic_load_n(&tt_write_watch_max, __ATOMIC_ACQUIRE);
    return hi > wmin && lo < wmax;
}

/* Verify writability page-by-page without touching MEM_WRITE_WATCH pages so we never consume
 * queued socket bytes into a bounce buffer before discovering a PAGE_READONLY/unmapped guest page. */
static WINAPI __attribute__((noinline, cold)) bool ww_range_writable(const void *p, size_t len)
{
    if (!len) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, end = a + (len - 1);
    if (end < a) return false;
    for (;;) {
        int prot = tt_vm_program_prot((const void *)a);
        if (prot >= 0) {
            if (!(prot & 0xCC) || (prot & 0x100)) return false;
        } else {
            if (!tt_ws2::user_writable((void *)a, 1)) return false;
        }
        uintptr_t next = (a | 4095) + 1;
        if (!next || next > end) return true;
        a = next;
    }
}
WINAPI TT_NOSP bool tt_ws2::user_writable_noww(const void *p, size_t n)
{
    if (__builtin_expect(!ww_may_overlap(p, n), 1))
        return user_writable((void *)p, n);
    return ww_range_writable(p, n);
}

extern bool tt_vm_cow_materialize(void *addr, size_t len);        /* src/kernel32_vm.cpp */
extern bool tt_vm_ws_materialize(const void *addr, size_t len);   /* src/kernel32_vm.cpp */

/* The host's calls return EFAULT for pages that a touch by the program would have made ready (PAGE_WRITECOPY, VirtualProtect
 * since the last touch, a view committed through another one), where the program would see no error. */
static __attribute__((noinline, cold)) bool materialize_iov(const msghdr *m, bool write)
{
    if (!m || !m->msg_iov) return false;
    bool any = false;
    for (size_t i = 0; i < m->msg_iovlen; i++) {
        void *p = m->msg_iov[i].iov_base; size_t n = m->msg_iov[i].iov_len;
        if (!p || !n) continue;
        if (write && tt_vm_cow_materialize(p, n)) any = true;
        if (tt_vm_ws_materialize(p, n)) any = true;
    }
    return any;
}
/* pre: the pages first, because a datagram the host could not write is gone */
static inline ssize_t recvmsg_eintr(int fd, msghdr *m, int flags, bool pre = false)
{
    if (pre) materialize_iov(m, true);
    ssize_t r;
    do r = recvmsg(fd, m, flags); while (r < 0 && errno == EINTR);
    if (!pre && __builtin_expect(r < 0 && errno == EFAULT, 0) && materialize_iov(m, true)) {
        do r = recvmsg(fd, m, flags); while (r < 0 && errno == EINTR);
    }
    return r;
}
/* sendmsg from the program's memory */
static inline ssize_t sendmsg_user(int fd, const msghdr *m, int flags)
{
    ssize_t r;
    do r = sendmsg(fd, m, flags); while (r < 0 && errno == EINTR);
    if (__builtin_expect(r < 0 && errno == EFAULT, 0)) {
        materialize_iov(m, false);   /* again also when nothing was left to do there: another thread was faster */
        do r = sendmsg(fd, m, flags); while (r < 0 && errno == EINTR);
    }
    return r;
}

/* GetWriteWatch and socket receives (Win11 26100): what the call finds waiting is copied for the calling thread, and the pages
 * count as written, like ReadFile's (sweep202 buffer.write_watch.recv). What arrives while a call waits or is pending does not
 * mark them (Wine's sock.c test_write_watch, recorded; sweep216 watch.*). at_once: the first kind. MSG_WAITALL is not recorded and stays with
 * the second (tests/test_hunt6_ws2_ntio_gdi_1438.c). */
static __attribute__((noinline)) ssize_t recvmsg_no_ww_slow(int fd, msghdr *m, int flags, bool pre, bool at_once)
{
    if (!m || !m->msg_iov || !m->msg_iovlen || !tt_write_watch_overlaps_iov(m->msg_iov, m->msg_iovlen)) {
        return recvmsg_eintr(fd, m, flags, pre);
    }
    if (at_once && !pre) return recvmsg_eintr(fd, m, flags);   /* the host writes only what waits, and leaves it when it cannot */
    materialize_iov(m, true);
    size_t total = 0;
    constexpr size_t MAX_BOUNCE = 4u << 20;
    for (size_t i = 0; i < m->msg_iovlen; i++) {
        if (m->msg_iov[i].iov_len >= MAX_BOUNCE - total) { total = MAX_BOUNCE; break; }
        total += m->msg_iov[i].iov_len;
    }
    if (!total) {
        ssize_t r;
        do r = recvmsg(fd, m, flags); while (r < 0 && errno == EINTR);
        return r;
    }
    auto fits = [m](size_t rem) {
        for (size_t i = 0; i < m->msg_iovlen && rem > 0; i++) {
            size_t chunk = std::min(rem, m->msg_iov[i].iov_len);
            if (chunk && !ww_range_writable(m->msg_iov[i].iov_base, chunk)) return false;
            rem -= chunk;
        }
        return true;
    };
    if (!fits(total)) {   /* only what waits has to fit */
        int n = 0;
        if (ioctl(fd, FIONREAD, &n) || n <= 0) return recvmsg_eintr(fd, m, flags);
        total = std::min(total, (size_t)n);
        if (!fits(total)) { errno = EFAULT; return -1; }
    }
    if (at_once) return recvmsg_eintr(fd, m, flags);
    char stk[2048];
    if (total > sizeof stk && (flags & MSG_DONTWAIT)) {
        pollfd pf = { fd, (short)(POLLIN | ((flags & MSG_OOB) ? POLLPRI : 0)), 0 };
        int pr;
        do pr = poll(&pf, 1, 0); while (pr < 0 && errno == EINTR);
        if (pr == 0) { errno = EAGAIN; return -1; }
    }
    tt::Malloc<char> heap_buf(total > sizeof stk ? (char *)malloc(total) : nullptr);
    if (total > sizeof stk && !heap_buf) { errno = ENOMEM; return -1; }
    char *buf = heap_buf ? heap_buf.get() : stk;
    msghdr bm = *m;
    iovec biov = { buf, total };
    bm.msg_iov = &biov;
    bm.msg_iovlen = 1;
    ssize_t r;
    do r = recvmsg(fd, &bm, flags); while (r < 0 && errno == EINTR);
    int e = errno;
    m->msg_namelen = bm.msg_namelen;
    m->msg_controllen = bm.msg_controllen;
    m->msg_flags = bm.msg_flags;
    if (r <= 0) { errno = e; return r; }
    size_t off = 0, rem = std::min<size_t>((size_t)r, total);
    for (size_t i = 0; i < m->msg_iovlen && rem > 0; i++) {
        size_t chunk = std::min(rem, m->msg_iov[i].iov_len);
        if (!chunk) continue;
        if (!tt_write_watch_copy_no_trigger(m->msg_iov[i].iov_base, buf + off, chunk)) {
            if (!errno) errno = EFAULT;
            return -1;
        }
        off += chunk;
        rem -= chunk;
    }
    return r;
}
static inline ssize_t recvmsg_no_ww(int fd, msghdr *m, int flags, bool pre = false, bool at_once = false)
{
    if (__builtin_expect(__atomic_load_n(&tt_write_watch_count, __ATOMIC_ACQUIRE) != 0, 0) &&
        m->msg_iovlen && !(m->msg_iovlen == 1 && !ww_may_overlap(m->msg_iov[0].iov_base, m->msg_iov[0].iov_len)))
        return recvmsg_no_ww_slow(fd, m, flags, pre, at_once);
    return recvmsg_eintr(fd, m, flags, pre);
}
static __attribute__((noinline)) bool buf_good_slow(void *p, size_t n, int level)
{
    uint64_t gen = __atomic_load_n(&vm_region_gen, __ATOMIC_ACQUIRE);
    if (!p) return false;
    int w = tt_vm_range_writable(p, n);
    if (tt_vm_known_as(p, n, level)) return true;
    if (level == TT_MEM_READY) {
        tt_vm_cow_materialize(p, n);
        if (tt_vm_ws_materialize(p, n)) w = tt_vm_range_writable(p, n);   /* committed through another view of the section */
    }
    if (!w || level == TT_MEM_HOST) return w;
    if (w < 0 && !tt_ws2::user_writable(p, n)) return false;
    if ((w < 0 || level == TT_MEM_READY) && !(gen & 1)) tt_vm_last = { gen, (uintptr_t)p, (uintptr_t)p + n, TT_MEM_READY };   /* (a gen that moved meanwhile matches no more) */
    return true;
}
static inline __attribute__((always_inline)) bool bufs_good(const msghdr *m, int level)
{
    for (size_t i = 0; i < m->msg_iovlen; i++) {
        void *p = m->msg_iov[i].iov_base; size_t n = m->msg_iov[i].iov_len;
        if (n && !tt_vm_known_as(p, n, level) && !buf_good_slow(p, n, level)) return false;
    }
    return true;
}
static constexpr uintptr_t ALL_GOOD = ~(uintptr_t)0;
/* The first page of the first n bytes that cannot be written. A guard page loses its guard here, as on Windows, and counts as bad,
 * unless lift. Pages that are fine are not touched (GetWriteWatch would show it). */
static uintptr_t first_bad(const msghdr *m, size_t n, bool lift)
{
    for (size_t i = 0; i < m->msg_iovlen && n; i++) {
        size_t len = std::min(n, m->msg_iov[i].iov_len);
        uintptr_t a = (uintptr_t)m->msg_iov[i].iov_base, end = a + len;
        if (end < a) return a;
        for (; a < end; a = (a | 4095) + 1)
            if (tt_vm_range_writable((void *)a, 1) <= 0 && !tt_touch_write_byte((void *)a) && !(lift && tt_touch_write_byte((void *)a))) return a;
        n -= len;
    }
    return ALL_GOOD;
}
static size_t iov_total(const msghdr *m)
{
    size_t n = 0;
    for (size_t i = 0; i < m->msg_iovlen; i++) n += m->msg_iov[i].iov_len;
    return n;
}
/* Below the used part of the thread's own stack Windows moves the guard and writes the data (sweep202 buffer.stack_guard_page.recv).
 * The touch in first_bad does so on x64; elsewhere the receive fails only when data is there, and the data stays. */
static __attribute__((noinline, cold)) bool on_own_stack(uintptr_t a)
{
    tt_thread *me = tt_current_or_null();
    if (!me) return false;
    uintptr_t lo = 0, hi = 0;
    uint8_t *teb = __atomic_load_n(&me->teb, __ATOMIC_ACQUIRE);
    if (teb) {
        void *v = nullptr;
        if (tt_peek_ptr(teb + TEB_DeallocationStack, &v) && v) lo = (uintptr_t)v;
        if (!lo && tt_peek_ptr(teb + TEB_StackLimit, &v)) lo = (uintptr_t)v;
        if (tt_peek_ptr(teb + TEB_StackBase, &v)) hi = (uintptr_t)v;
    }
    return lo && hi && a >= lo && a < hi;
}
/* Before a receive waits its whole buffer has to be writable, whatever comes later: else it fails with 10014 at once and the
 * connection goes on (sweep216 badpage_*.nothing_waiting, partial.*.nothing_waiting_*). */
static inline bool may_wait(const msghdr *m)
{
    if (bufs_good(m, TT_MEM_WRITABLE)) return true;
    uintptr_t bad = first_bad(m, iov_total(m), false);
    return bad == ALL_GOOD || on_own_stack(bad);
}
/* A receive into a buffer that cannot be written everywhere (Win11 26100 x64 and x86: sweep216 badpage_*, partial.*, for TCP, AF_UNIX
 * and UDP). MSG_PEEK wants the whole buffer: 10014. Else only the pages that the waiting bytes need count, and nothing is written
 * when one is bad: 10014 for a datagram, which stays (a guard page takes it), and the end of a stream, 10053 here and in every
 * later call, a reset for the peer. That is for the start of a call (at_once): a receive that waited or was queued, and whose page went
 * away meanwhile, ends alone with 10014, the data stays; so does one with MSG_WAITALL (not recorded). EAGAIN: nothing waits (may_wait). */
extern void tt_ws2_notify_on_recv(tt_sock *s, int fd, bool locked);   /* ws2_32_ext.cpp */
extern void tt_ws2_notify_on_eagain_send(tt_sock *s, bool locked);    /* ws2_32_ext.cpp */

static __attribute__((noinline, cold)) ssize_t recv_bad_buffer(tt_sock *s, int fd, msghdr *m, int flags, bool at_once, bool locked)
{
    bool stream = s->type == SOCK_STREAM, look = flags & MSG_PEEK;
    size_t total = iov_total(m);
    if (look && first_bad(m, total, false) != ALL_GOOD) { errno = EFAULT; return -1; }
    for (ssize_t seen = -1; ; ) {
        if (!look && !(flags & MSG_OOB)) {
            if (!stream && __atomic_load_n(&s->udp_peek_tracked, __ATOMIC_ACQUIRE)) {
                if (!locked) pthread_mutex_lock(&s->m);
                udp_peek_before_msgpeek_locked(s, fd);
                if (!locked) pthread_mutex_unlock(&s->m);
            }
            ssize_t k; char c; int n;   /* k: how many bytes wait (a stream: at least 1, a datagram: its length) */
            bool local = s->family == AF_UNIX;   /* (MSG_TRUNC on a stream leaves the bytes out with TCP only) */
            do k = recv(fd, local ? &c : nullptr, stream ? local ? 1 : total : 0, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT); while (k < 0 && errno == EINTR);
            if (k < 0 || (!k && stream)) return k;
            if (stream && local && !ioctl(fd, FIONREAD, &n) && n > k) k = n;
            if (k <= seen) { errno = EFAULT; return -1; }   /* they were writable, and still the host cannot: no endless loop */
            seen = k;
            if (uintptr_t bad = first_bad(m, std::min((size_t)k, total), !stream); bad != ALL_GOOD) {
                if (!stream || !at_once || on_own_stack(bad)) { errno = EFAULT; return -1; }
                if (!locked) pthread_mutex_lock(&s->m);
                tt_ws2::abort_conn_locked(s, fd);
                if (!locked) pthread_mutex_unlock(&s->m);
                errno = ECONNABORTED;
                return -1;
            }
        }
        ssize_t r = recvmsg_no_ww(fd, m, flags, !stream && !look, at_once);
        if (r >= 0 || errno != EFAULT || look || (flags & MSG_OOB)) return r;   /* EFAULT: more came meanwhile, for more pages */
    }
}
/* every receive into the program's buffers. locked: the caller holds s->m. The buffer comes first, because the kernel writes into the
 * good part before it finds a bad page, and a datagram is gone then. Heap and stacks of the host are left to it for a stream. */
static inline __attribute__((always_inline)) ssize_t recv_user_raw(tt_sock *s, int fd, msghdr *m, int flags, bool at_once, bool locked)
{
    int level = s->type == SOCK_STREAM ? TT_MEM_HOST : TT_MEM_READY;
    if (flags & MSG_PEEK) { level = TT_MEM_WRITABLE; at_once = false; }   /* marks no page as written (sweep216 watch.*.recv.MSG_PEEK) */
    if (__builtin_expect(bufs_good(m, level), 1)) {
        ssize_t r;
        if (__builtin_expect(__atomic_load_n(&tt_write_watch_count, __ATOMIC_ACQUIRE) != 0, 0)) r = recvmsg_no_ww(fd, m, flags, level == TT_MEM_READY, at_once);
        else do r = recvmsg(fd, m, flags); while (r < 0 && errno == EINTR);
        if (__builtin_expect(r >= 0 || errno != EFAULT, 1)) return r;
        tt_vm_last.gen = 0;   /* host memory goes without a new vm_region_gen */
    }
    return recv_bad_buffer(s, fd, m, flags, at_once, locked);
}
static __attribute__((noinline, cold)) ssize_t recv_user_udp_peek(tt_sock *s, int fd, msghdr *m, int flags, bool at_once, bool locked)
{
    if (!locked) pthread_mutex_lock(&s->m);
    bool tracked = __atomic_load_n(&s->udp_peek_tracked, __ATOMIC_RELAXED) != 0;
    if (tracked && (flags & MSG_PEEK)) udp_peek_before_msgpeek_locked(s, fd);
    ssize_t r = recv_user_raw(s, fd, m, flags, at_once, true);
    int e = errno;
    if (tracked && r >= 0 && !(flags & MSG_PEEK)) udp_peek_after_recv_locked(s, r, (m->msg_flags & MSG_TRUNC) != 0);
    if (!locked) pthread_mutex_unlock(&s->m);
    errno = e;
    return r;
}
static inline __attribute__((always_inline)) ssize_t recv_user(tt_sock *s, int fd, msghdr *m, int flags, bool at_once, bool locked)
{
    if (__builtin_expect(__atomic_load_n(&s->udp_peek_tracked, __ATOMIC_ACQUIRE) != 0, 0))
        return recv_user_udp_peek(s, fd, m, flags, at_once, locked);
    return recv_user_raw(s, fd, m, flags, at_once, locked);
}
/* A queued receive whose pages lost their rights or were freed meanwhile. Windows locked them when the call began: the data comes with
 * success and stands there when the program gives the rights back (run20 sweep321 q1440.recv.waiting.*). What cannot be put there
 * stays in the socket (EFAULT). */
static __attribute__((noinline, cold)) ssize_t recv_lost_pages(tt_sock *s, int fd, msghdr *m, int flags)
{
    int waits = 0;
    size_t total = iov_total(m);
    if (ioctl(fd, FIONREAD, &waits) || waits < 0) waits = 65536;
    total = std::min(total, std::max((size_t)waits, (size_t)1));
    std::unique_ptr<char, void (*)(void *)> own((char *)malloc(total), free);
    if (!own) { errno = EFAULT; return -1; }
    bool udp_pk = __atomic_load_n(&s->udp_peek_tracked, __ATOMIC_RELAXED) != 0;
    if (udp_pk) udp_peek_before_msgpeek_locked(s, fd);
    iovec v = { own.get(), total };
    msghdr peek = {};
    peek.msg_iov = &v; peek.msg_iovlen = 1;
    ssize_t n;
    do n = recvmsg(fd, &peek, flags | MSG_PEEK); while (n < 0 && errno == EINTR);
    if (n < 0) return n;
    int mem = -1;
    bool ok = true;
    size_t off = 0;
    for (size_t i = 0; i < m->msg_iovlen; i++)
        for (size_t at = 0, k; at < m->msg_iov[i].iov_len && off < (size_t)n && ok; at += k, off += k) {
            char *to = (char *)m->msg_iov[i].iov_base + at;
            k = std::min({ (size_t)n - off, m->msg_iov[i].iov_len - at, (size_t)(4096 - ((uintptr_t)to & 4095)) });
            if (tt_poke_copy(to, own.get() + off, k)) continue;
            struct { void *base, *alloc; ULONG_PTR alloc_prot; SIZE_T size; DWORD state, protect, type; } mbi{};
            DWORD err = 0;
            if (!tt_virtual_query(to, &mbi, sizeof mbi, &err) || mbi.state != 0x1000u /* MEM_COMMIT */) continue;   /* freed: nobody can see it */
            if (mem < 0) mem = tt_open_eintr("/proc/self/mem", O_WRONLY | O_CLOEXEC);
            ssize_t w;
            do w = pwrite64(mem, own.get() + off, k, (off64_t)(uintptr_t)to); while (w < 0 && errno == EINTR);
            ok = w == (ssize_t)k;
        }
    if (mem >= 0) close(mem);
    if (!ok) { errno = EFAULT; return -1; }
    msghdr take = *m;   /* the same bytes once more, now out of the socket */
    v = { own.get(), (size_t)std::max(n, (ssize_t)1) };
    take.msg_iov = &v; take.msg_iovlen = 1;
    do n = recvmsg(fd, &take, flags); while (n < 0 && errno == EINTR);
    if (udp_pk && n >= 0) udp_peek_after_recv_locked(s, n, (take.msg_flags & MSG_TRUNC) != 0);
    m->msg_namelen = take.msg_namelen; m->msg_controllen = take.msg_controllen; m->msg_flags = take.msg_flags;
    return n;
}
__thread int tt_ws2::wsa_error;
int tt_ws2::wsa_started;

static WINAPI __attribute__((noinline, cold)) void wsa_trace_err(int e)
{
    static unsigned wsa_err_n[64];
    if (tt_trace_budget(&wsa_err_n[(unsigned)e % 64], "winsock WSAGetLastError"))
        tt_log("winsock: WSAGetLastError = %d\n", e);
}

WINAPI void tt_ws2::set_wsa(int e)
{
    wsa_error = e; tt_set_last_error((DWORD)e);
    /* TITANIA_DEBUG=2: the errors a program sees (3: also "would block", "pending", and "already", the normal non-blocking answers) */
    if (__builtin_expect(tt_debug >= 2, 0) && e && (tt_debug >= 3 || (e != WSAEWOULDBLOCK && e != WSA_IO_PENDING && e != WSAEALREADY)))
        wsa_trace_err(e);
}

int tt_ws2::errno_to_wsa(int e)
{
    switch (e) {
    case EINTR: return WSAEINTR;
    case ECANCELED: return 995;   /* WSA_OPERATION_ABORTED: CancelSynchronousIo on a synchronous socket (wait_fd) */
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
    case ENOTCONN: case EDESTADDRREQ: return WSAENOTCONN;
    case ESHUTDOWN: return WSAESHUTDOWN;
    case ETIMEDOUT: return WSAETIMEDOUT;
    case ECONNREFUSED: return WSAECONNREFUSED;
    case EHOSTUNREACH: return WSAEHOSTUNREACH;
    default: return WSAEINVAL;
    }
}
int tt_ws2::fail() { set_wsa(errno_to_wsa(errno)); return SOCKET_ERROR; }
int tt_ws2::fault() { set_wsa(WSAEFAULT); return SOCKET_ERROR; }

/* Caller memory that Windows' AFD probes in the kernel: a bad pointer fails with WSAEFAULT there
 * instead of crashing (bug: setsockopt((char *)1), ioctlsocket(FIONBIO, (u_long *)1) and friends
 * faulted inside ws2_32). One access per page that cannot fault: the fault handlers (seh.cpp,
 * seh32.cpp) resume a fault at an address listed in the tt_peek_table section at its fixup label,
 * so a good pointer costs one instruction per page and no syscall. The write probe is an atomic
 * no-op (`lock orb $0`): it faults on a read-only page but never stores old data over a concurrent
 * writer (bug: the probe read and wrote back the bytes, which lost a completion the reactor stored
 * into an OVERLAPPED that WSAGetOverlappedResult was probing; it also cost 4 syscalls a probe). */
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
static inline bool user_probe(const void *p, size_t n, bool write)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, end = a + (n - 1);
    if (end < a) return false;   /* wraps around the address space */
    for (;;) {
        if (!(write ? poke_byte(a) : peek_byte(a))) return false;
        uintptr_t next = (a | 4095) + 1;   /* the next page */
        if (!next || next > end) return true;
        a = next;
    }
}
WINAPI TT_NOSP bool tt_ws2::user_readable(const void *p, size_t n) { return user_probe(p, n, false); }
WINAPI TT_NOSP bool tt_ws2::user_writable(void *p, size_t n) { return user_probe(p, n, true); }
static inline bool is_loopback_bcast(const sockaddr *to, socklen_t tl);
static __attribute__((noinline, cold)) ssize_t sendmsg_loopback_bcast(tt_sock *s, int fd, msghdr *m, int flags, bool locked);
/* Coalesce > IOV_MAX datagram scatter/gather arrays into a single OOM-safe heap buffer so
 * WSASend/WSASendTo/WSASendMsg and WSARecv/WSARecvFrom/WSARecvMsg never fail on IOV_MAX. */
static __attribute__((noinline, cold)) ssize_t sendmsg_dgram_coalesce(int fd, const iovec *iov, size_t niov, const msghdr *tpl, int flags, tt_sock *s, bool locked)
{
    size_t total = 0;
    for (size_t i = 0; i < niov; i++) {
        if (__builtin_add_overflow(total, iov[i].iov_len, &total)) { errno = ENOBUFS; return -1; }
    }
    if (total && !tt::can_alloc_hw(total)) { errno = ENOBUFS; return -1; }
    char *buf = total ? (char *)malloc(total) : nullptr;
    if (total && !buf) { errno = ENOBUFS; return -1; }
    size_t off = 0;
    for (size_t i = 0; i < niov; i++) {
        if (!iov[i].iov_len) continue;
        if (!iov[i].iov_base || !tt_peek_copy(buf + off, iov[i].iov_base, iov[i].iov_len)) {
            free(buf);
            errno = EFAULT;
            return -1;
        }
        off += iov[i].iov_len;
    }
    msghdr cm = *tpl;
    iovec one = { buf, total };
    cm.msg_iov = total ? &one : nullptr;
    cm.msg_iovlen = total ? 1 : 0;
    ssize_t r;
    do r = sendmsg(fd, &cm, flags); while (r < 0 && errno == EINTR);
    if (r < 0 && errno == EACCES && s && is_udp(s) && is_loopback_bcast((const sockaddr *)cm.msg_name, cm.msg_namelen))
        r = sendmsg_loopback_bcast(s, fd, &cm, flags, locked);
    int e = errno;
    free(buf);
    errno = e;
    return r;
}
static __attribute__((noinline, cold)) ssize_t recv_dgram_coalesce(tt_sock *s, int fd, msghdr *m, int flags, bool at_once, bool locked)
{
    size_t total = 0;
    for (size_t i = 0; i < m->msg_iovlen; i++) {
        if (__builtin_add_overflow(total, m->msg_iov[i].iov_len, &total)) { errno = ENOBUFS; return -1; }
    }
    auto check_bufs = [&](size_t need) -> bool {
        size_t rem = need;
        for (size_t i = 0; i < m->msg_iovlen && rem; i++) {
            size_t take = std::min(m->msg_iov[i].iov_len, rem);
            if (take) {
                bool ok = ww_may_overlap(m->msg_iov[i].iov_base, take)
                    ? ww_range_writable(m->msg_iov[i].iov_base, take)
                    : tt_ws2::user_writable(m->msg_iov[i].iov_base, take);
                if (!ok) return false;
                rem -= take;
            }
        }
        return true;
    };
    /* On MSG_PEEK, validate all guest buffers upfront so an empty non-blocking socket with bad
     * buffer returns WSAEFAULT instead of WSAEWOULDBLOCK (matching recv_bad_buffer). */
    if ((flags & MSG_PEEK) && !check_bufs(total)) { errno = EFAULT; return -1; }
    if (!locked) pthread_mutex_lock(&s->m);
    bool tracked = __atomic_load_n(&s->udp_peek_tracked, __ATOMIC_ACQUIRE) != 0;
    if (tracked && (flags & MSG_PEEK)) udp_peek_before_msgpeek_locked(s, fd);
    ssize_t peek_n;
    do peek_n = recv(fd, nullptr, 0, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT); while (peek_n < 0 && errno == EINTR);
    if (peek_n < 0) {
        int e = errno;
        if (!locked) pthread_mutex_unlock(&s->m);
        errno = e;
        return -1;
    }
    /* Verify guest buffers are writable BEFORE dequeuing so EFAULT never drops a datagram. */
    if (!(flags & MSG_PEEK) && !check_bufs(std::min((size_t)peek_n, total))) {
        if (!locked) pthread_mutex_unlock(&s->m);
        errno = EFAULT;
        return -1;
    }
    size_t alloc_sz = std::min((size_t)peek_n, total);
    if (alloc_sz && !tt::can_alloc_hw(alloc_sz)) {
        if (!locked) pthread_mutex_unlock(&s->m);
        errno = ENOBUFS;
        return -1;
    }
    char *buf = alloc_sz ? (char *)malloc(alloc_sz) : nullptr;
    if (alloc_sz && !buf) {
        if (!locked) pthread_mutex_unlock(&s->m);
        errno = ENOBUFS;
        return -1;
    }
    msghdr cm = *m;
    iovec one = { buf, alloc_sz };
    cm.msg_iov = alloc_sz ? &one : nullptr;
    cm.msg_iovlen = alloc_sz ? 1 : 0;
    ssize_t r;
    do r = recvmsg(fd, &cm, flags); while (r < 0 && errno == EINTR);
    int e = errno;
    if (tracked && r >= 0 && !(flags & MSG_PEEK)) udp_peek_after_recv_locked(s, r, (cm.msg_flags & MSG_TRUNC) != 0);
    if (!locked) pthread_mutex_unlock(&s->m);
    if (r >= 0) {
        m->msg_namelen = cm.msg_namelen;
        m->msg_controllen = cm.msg_controllen;
        m->msg_flags = cm.msg_flags;
    }
    if (r > 0 && alloc_sz) {
        size_t left = std::min((size_t)r, alloc_sz), off = 0;
        for (size_t i = 0; i < m->msg_iovlen && left; i++) {
            size_t take = std::min(m->msg_iov[i].iov_len, left);
            if (take) {
                bool ok = (!at_once && ww_may_overlap(m->msg_iov[i].iov_base, take))
                    ? tt_write_watch_copy_no_trigger(m->msg_iov[i].iov_base, buf + off, take)
                    : tt_poke_copy(m->msg_iov[i].iov_base, buf + off, take);
                if (!ok) {
                    free(buf);
                    errno = EFAULT;
                    return -1;
                }
            }
            off += take;
            left -= take;
        }
    }
    free(buf);
    errno = e;
    return r;
}
/* validate a WSABUF array before any element is read */
bool tt_ws2::bufs_ok(const WSABUF *b, DWORD n, const tt_sock *s)
{
    (void)s;
    if (n > UINT32_MAX / sizeof(WSABUF)) { set_wsa(WSAEINVAL); return false; }   /* the array's size does not fit a ULONG (Win11 26100) */
    if (n && !b) { set_wsa(WSAEFAULT); return false; }
    if (n) {
        size_t sz = (size_t)n * sizeof(WSABUF);
        if (!user_readable(b, sz)) { set_wsa(WSAEFAULT); return false; }
    }
    return true;
}

/* ------------------------------------------------------------------ address translation */

int tt_ws2::family_from_win(int f) { return f == WS_AF_INET6 ? AF_INET6 : f; }
int tt_ws2::family_to_win(int f) { return f == AF_INET6 ? WS_AF_INET6 : f; }

/* Windows sockaddr -> host sockaddr (family field differs for IPv6) */
socklen_t tt_ws2::addr_in(const void *wa, int len, sockaddr_storage *out)
{
    memset(out, 0, sizeof *out);
    if (!wa || len < 2 || !user_readable(wa, (size_t)len)) return 0;
    size_t n = (size_t)len < sizeof *out ? (size_t)len : sizeof *out;
    memcpy(out, wa, n);
    uint16_t fam = 0;
    memcpy(&fam, wa, sizeof fam);
    out->ss_family = (sa_family_t)family_from_win(fam);
    if (out->ss_family == AF_INET6 && n < sizeof(sockaddr_in6)) n = sizeof(sockaddr_in6);   /* Windows' old 24-byte sockaddr_in6 */
    return (socklen_t)n;
}
/* a caller's address buffer: Windows fails with WSAEFAULT unless it holds a whole address of the
   socket's family (bug: a negative length copied the full host address over the caller's memory) */
bool tt_ws2::addr_buf_ok(void *wa, int *wlen, int family)
{
    int need = family == AF_INET6 ? 28 : family == AF_INET ? 16 : 2;
    return wa && wlen && user_writable(wlen, sizeof *wlen) && *wlen >= need && user_writable(wa, (size_t)*wlen);
}
/* the zone of a link-local address: want when that interface has it, the first interface that has it when want is
 * 0, else 0. Checked before the host's bind: Linux binds the socket to the zone's device even when the bind then
 * fails (a later bind elsewhere fails too); Windows changes nothing. Zone 0 is the interface that has it there. */
uint32_t tt_ws2::link_local_zone(const in6_addr &a, uint32_t want)
{
    ifaddrs *ifs = nullptr;
    if (getifaddrs(&ifs)) return 0;
    uint32_t zone = 0;
    for (ifaddrs *i = ifs; i && !zone; i = i->ifa_next) {
        const auto *a6 = (const sockaddr_in6 *)i->ifa_addr;
        if (a6 && a6->sin6_family == AF_INET6 && !memcmp(&a6->sin6_addr, &a, sizeof a) && (!want || a6->sin6_scope_id == want)) zone = a6->sin6_scope_id;
    }
    freeifaddrs(ifs);
    return zone;
}
/* AF_UNIX: Windows puts a Windows path into sun_path (relative to the current directory, "C:\...", "\??\C:\...");
 * bind and connect use its host path (bug: the string itself, a file named "C:\users\..." in the host's current
 * directory), through /proc/self/fd/<dir>/<name> when that does not fit sun_path. The names getsockname, getpeername
 * and accept report go back to the Windows path: the socket's own record (bound name, inherited by accepted sockets;
 * connect target) first, else the one this process bound to that host path. /proc/self/fd paths stay out of that
 * map (bug: a reused descriptor number gave another directory's socket the same host name). un_lock is a leaf lock:
 * the reactor, a thread without a TEB, reports AcceptEx addresses under the socket lock.
 * shortcut: a name another process bound, or a peer's /proc/self/fd one, comes back as its host path; tt_unix_to_win when a program needs it */
static pthread_mutex_t un_lock = PTHREAD_MUTEX_INITIALIZER;
struct UnBound { std::string host, win; };
using UnFdMap = std::unordered_map<int, UnBound>;
using UnHostMap = std::unordered_map<std::string, std::string>;
alignas(UnFdMap) static unsigned char g_un_fd_storage[sizeof(UnFdMap)];
alignas(UnHostMap) static unsigned char g_un_host_storage[sizeof(UnHostMap)];
static UnFdMap *g_un_fd_map = nullptr;
static UnHostMap *g_un_host_map = nullptr;
static pthread_once_t g_un_maps_once = PTHREAD_ONCE_INIT;
static void un_maps_init(void)
{
    UnFdMap *fm = new (g_un_fd_storage) UnFdMap();
    UnHostMap *hm = new (g_un_host_storage) UnHostMap();
    __atomic_store_n(&g_un_host_map, hm, __ATOMIC_RELEASE);
    __atomic_store_n(&g_un_fd_map, fm, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static void un_maps_init_slow(void)
{
    pthread_once(&g_un_maps_once, un_maps_init);
}
static inline UnFdMap &un_fd_names()
{
    UnFdMap *m = __atomic_load_n(&g_un_fd_map, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!m, 0)) { un_maps_init_slow(); m = g_un_fd_map; }
    return *m;
}   /* (un_lock) */
static inline UnHostMap &un_host_names()
{
    UnHostMap *m = __atomic_load_n(&g_un_host_map, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!m, 0)) { un_maps_init_slow(); m = g_un_host_map; }
    return *m;
}   /* (un_lock) */
static uint32_t g_un_fd_count = 0;
static void un_fd_clear(int fd)
{
    if (fd < 0 || !__atomic_load_n(&g_un_fd_count, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock l(un_lock);
    auto &fm = un_fd_names();
    auto it = fm.find(fd);
    if (it == fm.end()) return;
    std::string host = std::move(it->second.host);
    fm.erase(it);
    __atomic_store_n(&g_un_fd_count, (uint32_t)fm.size(), __ATOMIC_RELEASE);
    bool still_used = false;
    for (const auto &kv : fm) if (kv.second.host == host) { still_used = true; break; }
    if (!still_used) un_host_names().erase(host);
}
int tt_ws2::un_path_in(sockaddr_storage &ss, socklen_t &n, un_host *h)
{
    const auto *w = (const sockaddr_un *)&ss;
    const size_t off = offsetof(sockaddr_un, sun_path);
    size_t plen = n > off ? strnlen(w->sun_path, std::min((size_t)n - off, sizeof w->sun_path - 1)) : 0;
    if (!plen) return 0;   /* unnamed (autobind) or abstract: as given */
    memcpy(h->win, w->sun_path, plen);
    h->win[plen] = 0;
    memset(&h->a, 0, sizeof h->a);
    char *u = tt_win_to_unix(h->win);
    if (!u) return WSAEINVAL;
    size_t ul = strlen(u);
    h->a.sun_family = AF_UNIX;
    if (ul < sizeof h->a.sun_path) memcpy(h->a.sun_path, u, ul + 1);
    else {   /* longer than sun_path: through a descriptor of its directory */
        char *slash = strrchr(u, '/');
        if (slash) *slash = 0;
        h->dirfd = tt_open_eintr(!slash ? "." : *u ? u : "/", O_PATH | O_DIRECTORY | O_CLOEXEC);
        int e = errno, k = h->dirfd < 0 ? -1 : snprintf(h->a.sun_path, sizeof h->a.sun_path, "/proc/self/fd/%d/%s", h->dirfd, slash ? slash + 1 : u);
        if (h->dirfd < 0) { free(u); return e == ENOENT ? WSAENETDOWN : errno_to_wsa(e); }
        if (k < 0 || (size_t)k >= sizeof h->a.sun_path) { free(u); return 10063; }   /* WSAENAMETOOLONG */
        ul = (size_t)k;
    }
    free(u);
    h->len = (socklen_t)(off + ul + 1);
    memset(&ss, 0, sizeof ss);
    memcpy(&ss, &h->a, h->len);
    n = h->len;
    return 0;
}
void tt_ws2::un_path_set(tt_sock *s, const un_host &h, bool peer)
{
    tt::SysvScopedLock l(un_lock);
    (peer ? s->un_peer : s->un_name) = h.win;
    if (peer || !h.win[0] || h.dirfd >= 0) return;
    int fd = __atomic_load_n(&s->bound_fd, __ATOMIC_ACQUIRE);
    if (fd < 0 && s->o) fd = __atomic_load_n(&s->o->u.file.fd, __ATOMIC_ACQUIRE);
    if (fd >= 0) {
        auto &fm = un_fd_names();
        auto prev = fm.find(fd);
        if (prev != fm.end() && prev->second.host != h.a.sun_path) {
            std::string old_host = std::move(prev->second.host);
            fm.erase(prev);
            bool used = false;
            for (const auto &kv : fm) if (kv.second.host == old_host) { used = true; break; }
            if (!used) un_host_names().erase(old_host);
        }
        fm[fd] = { h.a.sun_path, h.win };
        __atomic_store_n(&g_un_fd_count, (uint32_t)fm.size(), __ATOMIC_RELEASE);
    }
    un_host_names()[h.a.sun_path] = h.win;
}
void tt_ws2::un_name_inherit(tt_sock *to, const tt_sock *from)
{
    tt::SysvScopedLock l(un_lock);
    to->un_name = from->un_name;
}
static __attribute__((noinline)) bool un_path_out(const sockaddr_storage *a, socklen_t *alen, sockaddr_storage *out, const std::string *own, bool whole)
{
    const auto *h = (const sockaddr_un *)a;
    const size_t off = offsetof(sockaddr_un, sun_path);
    std::string host(h->sun_path, strnlen(h->sun_path, std::min((size_t)*alen - off, sizeof h->sun_path)));
    std::string win;
    {
        tt::SysvScopedLock l(un_lock);
        if (own) win = *own;
        if (win.empty()) {
            const auto &hm = un_host_names();
            auto it = hm.find(host);
            if (it != hm.end()) win = it->second;
        }
    }
    if (win.empty() || win.size() >= sizeof h->sun_path) return false;
    memset(out, 0, sizeof *out);
    auto *o = (sockaddr_un *)out;
    o->sun_family = AF_UNIX;
    memcpy(o->sun_path, win.c_str(), win.size() + 1);
    *alen = (socklen_t)(whole ? sizeof(sockaddr_un) : off + win.size() + 1);   /* (getpeername: the whole structure) */
    return true;
}
void tt_ws2::addr_out(const sockaddr_storage *a, socklen_t alen, void *wa, int *wlen, const std::string *un_own, bool un_whole)
{
    if (!wa || !wlen) return;
    sockaddr_storage un;
    if (__builtin_expect(a->ss_family == AF_UNIX, 0) && alen > (socklen_t)offsetof(sockaddr_un, sun_path) &&
        ((const sockaddr_un *)a)->sun_path[0] && un_path_out(a, &alen, &un, un_own, un_whole)) a = &un;
    int cur = 0;
    if (!tt_peek_copy(&cur, wlen, sizeof cur) || cur < 0) return;
    size_t n = alen < (socklen_t)cur ? (size_t)alen : (size_t)cur;
    if (n > sizeof *a) n = sizeof *a;
    sockaddr_storage tmp;
    memcpy(&tmp, a, n);
    if (n >= 2) { uint16_t fam = (uint16_t)family_to_win(a->ss_family); memcpy(&tmp, &fam, sizeof fam); }
    if (!tt_poke_copy(wa, &tmp, n)) return;
    int out_len = (int)alen;
    tt_poke(wlen, out_len);
}
/* Windows refuses the unspecified address (INADDR_ANY, in6addr_any) as a peer with WSAEADDRNOTAVAIL, connect with TCP and UDP
 * (libuv udp_connect, udp_connect6) and a datagram to it (sweep111 bcast.sendto.*.0.0.0.0) alike; Linux takes it for the local host */
static bool any_addr(const sockaddr *a, socklen_t n)
{
    return (a->sa_family == AF_INET && n >= (socklen_t)sizeof(sockaddr_in) && !((const sockaddr_in *)a)->sin_addr.s_addr) ||
        (a->sa_family == AF_INET6 && n >= (socklen_t)sizeof(sockaddr_in6) && IN6_IS_ADDR_UNSPECIFIED(&((const sockaddr_in6 *)a)->sin6_addr));
}
/* Win11 26100 (sweep120 S120-NSC-01..04): TCP connect/ConnectEx to port 0 fails synchronously with WSAEADDRNOTAVAIL; UDP succeeds */
static bool zero_port(const sockaddr *a, socklen_t n)
{
    return (a->sa_family == AF_INET && n >= (socklen_t)sizeof(sockaddr_in) && !((const sockaddr_in *)a)->sin_port) ||
        (a->sa_family == AF_INET6 && n >= (socklen_t)sizeof(sockaddr_in6) && !((const sockaddr_in6 *)a)->sin6_port);
}
static void swap_fd_locked(tt_sock *s, int nfd);
/* (s->m held) the connection ends here, as Windows does it: a reset for the peer, WSAECONNABORTED for every later call */
void tt_ws2::abort_conn_locked(tt_sock *s, int fd)
{
    __atomic_store_n(&s->reset_err, ECONNABORTED, __ATOMIC_RELEASE);
    int dead[2];
    if (s->family == AF_UNIX && !socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, dead)) {
        /* here the host resets the peer only when a socket is closed with unread data: one whose peer is gone takes its place */
        close(dead[1]);
        swap_fd_locked(s, dead[0]);
        update_interest(s);
        return;
    }
    sockaddr none = {}; none.sa_family = AF_UNSPEC;
    (void)!connect(fd, &none, sizeof none);   /* sends the reset and drops the data */
    int e; socklen_t el = sizeof e;
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &el);
    shutdown(fd, SHUT_RDWR);   /* from now on 0 and EPIPE, as after any end: reset_err says which */
}
/* connect(2), restarted when interrupted. After a failed attempt Linux answers the next connect() on the socket
 * once with that attempt's error if nobody read it yet (SO_ERROR), else with ECONNABORTED; that call only drops
 * the old attempt. Windows just connects again, so a connect result is retried once: the second call is the real
 * attempt (a refusal the host really reports at once, like no route, simply comes twice). */
int tt_ws2::host_connect(int fd, const sockaddr *a, socklen_t n)
{
    if (any_addr(a, n)) { errno = EADDRNOTAVAIL; return -1; }
    auto stale = [](int e) { return e == ECONNABORTED || e == ECONNREFUSED || e == ETIMEDOUT || e == ECONNRESET || e == ENETUNREACH || e == EHOSTUNREACH; };
    int rc, dropped = 0;
    do rc = connect(fd, a, n); while (rc < 0 && (errno == EINTR || (stale(errno) && !dropped++)));
    return rc;
}
/* Windows connects a UDP socket to a broadcast peer also without SO_BROADCAST and sends to it; Linux wants
 * SO_BROADCAST for both. The connect runs with the host option off to learn whether this peer needs it
 * (connected_bcast), which then keeps the host option on; SO_BROADCAST still reads back as the program set it
 * and an explicit broadcast destination still needs it (bcast_denied; Wine sock.c test_broadcast). */
int tt_ws2::sock_connect(tt_sock *s, int fd, const sockaddr *a, socklen_t n)
{
    if (s->type == SOCK_STREAM && zero_port(a, n)) { errno = EADDRNOTAVAIL; return -1; }
    if (s->family != AF_INET || s->type != SOCK_DGRAM) {
        int rc = host_connect(fd, a, n);
        /* a full AF_UNIX backlog fails at once, blocking or not (Win11 26100 sweep115: WSAENOBUFS). EAGAIN would tell the
         * program WSAEWOULDBLOCK, a connect under way, although nothing is (TCP: the host ran out of something) */
        if (rc < 0 && errno == EAGAIN && s->type == SOCK_STREAM) errno = ENOBUFS;
        return rc;
    }
    tt::SysvScopedLock l(s->m);
    auto host_bc = [fd](int on) { setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof on); };
    if (s->so_broadcast || s->connected_bcast) host_bc(0);
    bool bc = false;
    int rc = host_connect(fd, a, n);
    if (rc < 0 && errno == EACCES) { host_bc(1); bc = true; rc = host_connect(fd, a, n); }
    int e = errno;
    if (!rc) __atomic_store_n(&s->connected_bcast, bc, __ATOMIC_RELAXED);   /* a failed connect keeps the old peer */
    bool on = s->so_broadcast || s->connected_bcast;
    if (on != bc) host_bc(on);   /* the host option is bc now */
    errno = e;
    return rc;
}
/* Win11 26100 (sweep114): AF_UNIX bind/connect error codes for missing folder (10050), missing path (10061), directory (10022) */
int tt_ws2_un_err_map(const sockaddr_storage &ss, int e, bool is_bind)
{
    const char *path = ((const sockaddr_un *)&ss)->sun_path;
    if (!path[0]) return e;
    if (e == ENOENT) {
        const char *slash = strrchr(path, '/');
        if (slash) {
            std::string dir(path, slash == path ? 1 : (size_t)(slash - path));
            struct stat st;
            if (stat(dir.c_str(), &st) || !S_ISDIR(st.st_mode)) return ENETDOWN;
        }
        return is_bind ? ENETDOWN : ECONNREFUSED;
    }
    if ((e == EADDRINUSE && is_bind) || (e == ECONNREFUSED && !is_bind)) {
        struct stat st;
        if (!stat(path, &st) && S_ISDIR(st.st_mode)) return EINVAL;
    }
    if (e == EISDIR) return EINVAL;
    if (e == ENOTDIR) return is_bind ? ENETDOWN : EINVAL;
    return e;
}
/* Win11 26100 (sweep111 bcast.*.127.255.255.255): 127.255.255.255 needs no SO_BROADCAST; Linux requires it */
static inline bool is_loopback_bcast(const sockaddr *to, socklen_t tl)
{
    return to && tl >= (socklen_t)sizeof(sockaddr_in) && to->sa_family == AF_INET &&
           ((const sockaddr_in *)to)->sin_addr.s_addr == htonl(0x7FFFFFFFu);
}
static __attribute__((noinline, cold)) ssize_t sendmsg_loopback_bcast(tt_sock *s, int fd, msghdr *m, int flags, bool locked)
{
    if (!locked) pthread_mutex_lock(&s->m);
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof on);
    ssize_t r = sendmsg_user(fd, m, flags);
    int e = errno;
    int restore = (s->so_broadcast || s->connected_bcast) ? 1 : 0;
    if (!restore) setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &restore, sizeof restore);
    if (!locked) pthread_mutex_unlock(&s->m);
    errno = e;
    return r;
}
/* an explicit broadcast destination while the host option is on only for the connected peer: the host's
 * route lookup (a scratch socket's connect) also knows subnet broadcasts */
__attribute__((noinline)) static bool bcast_dest(const sockaddr *to, socklen_t tl)
{
    sockaddr_in a;
    if (tl < (socklen_t)sizeof a || to->sa_family != AF_INET) return false;
    memcpy(&a, to, sizeof a);
    if (a.sin_addr.s_addr == htonl(0x7FFFFFFFu)) return false;   /* 127.255.255.255 needs no SO_BROADCAST on Win11 */
    if (a.sin_addr.s_addr == INADDR_BROADCAST) return true;
    int e = errno, fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    bool b = fd >= 0 && connect(fd, (const sockaddr *)&a, sizeof a) < 0 && errno == EACCES;
    if (fd >= 0) close(fd);
    errno = e;
    return b;
}
static inline bool bcast_denied(tt_sock *s, const sockaddr *to, socklen_t tl)
{
    return to && tl && __atomic_load_n(&s->connected_bcast, __ATOMIC_RELAXED) && !__atomic_load_n(&s->so_broadcast, __ATOMIC_RELAXED) && bcast_dest(to, tl);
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
static WORD wsa_version = 0x0202;   /* the lowest version a WSAStartup agreed on since Winsock was started */
/* Windows fills the data also for a version below 1.0 (which fails), and leaves lpVendorInfo alone;
 * 1.x is 1.0 or 1.1, 2.x up to 2.2, anything above 2.2 (or below 1.0) 2.2 (Wine's protocol.c
 * test_startup, checked on Windows) */
static WINAPI int tt_WSAStartup(WORD ver, WS_WSADATA *d)
{
    BYTE major = (BYTE)ver, minor = (BYTE)(ver >> 8);
    WORD agreed = major == 1 ? (minor ? 0x0101 : 0x0001) : major == 2 && minor <= 2 ? ver : 0x0202;
    if (d) {
        if (!tt_mem_writable(d, sizeof *d)) return WSAEFAULT;
        const WORD vers[2] = { agreed, 0x0202 };
        const USHORT lims[2] = { (USHORT)(major == 1 ? 32767 : 0), (USHORT)(major == 1 ? 65467 : 0) };   /* Winsock 1.1 fields, 0 for 2.x callers */
        if (!tt_poke_copy(&d->wVersion, vers, sizeof vers) ||
            !tt_poke_copy(&d->iMaxSockets, lims, sizeof lims) ||
            !tt_poke_copy(d->szDescription, "WinSock 2.0", sizeof "WinSock 2.0") ||   /* the rest of both stays as it was (Win11) */
            !tt_poke_copy(d->szSystemStatus, "Running", sizeof "Running"))
            return WSAEFAULT;
    }
    if (!major) return WSAVERNOTSUPPORTED;   /* below 1.0 */
    if (!d) return WSAEFAULT;
    /* the legacy (1.x) functions work while any WSAStartup asked for 1.x: 1.1 then 2.2 keeps them (Win11) */
    auto rank = [](WORD v) { return (v & 0xFF) << 8 | v >> 8; };
    WORD v = __atomic_load_n(&wsa_version, __ATOMIC_RELAXED);   /* 2.2 (the top) until a start agrees on less */
    while (rank(agreed) < rank(v) && !__atomic_compare_exchange_n(&wsa_version, &v, agreed, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    __atomic_fetch_add(&wsa_started, 1, __ATOMIC_RELAXED);
    set_wsa(0);
    return 0;
}
static void close_all_sockets();   /* below */
/* one WSACleanup per successful WSAStartup; another fails with WSANOTINITIALISED (bug: it succeeded) */
static WINAPI int tt_WSACleanup(void)
{
    int n = __atomic_load_n(&wsa_started, __ATOMIC_RELAXED);
    do if (n <= 0) { set_wsa(WSANOTINITIALISED); return SOCKET_ERROR; }
    while (!__atomic_compare_exchange_n(&wsa_started, &n, n - 1, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED));
    if (n == 1) { __atomic_store_n(&wsa_version, (WORD)0x0202, __ATOMIC_RELAXED); close_all_sockets(); }
    set_wsa(0);
    return 0;
}
/* Winsock calls before WSAStartup or after the last WSACleanup fail with WSANOTINITIALISED, as on
 * Windows (bug: they worked, hiding app bugs that fail on Windows) */
WINAPI bool tt_ws2::not_started() { if (__builtin_expect(__atomic_load_n(&wsa_started, __ATOMIC_RELAXED) > 0, 1)) return false; set_wsa(WSANOTINITIALISED); return true; }
static WINAPI int tt_WSAGetLastError(void) { TT_LEAF(); return (int)tt_get_last_error(); }
static WINAPI void tt_WSASetLastError(int e) { set_wsa(e); }


DWORD tt_ws2::errno_status(int e)
{
    switch (e) {
    case ECONNRESET: case EPIPE: return 0xC000020D;   /* CONNECTION_RESET */
    case ECONNREFUSED: return 0xC0000236;
    case ETIMEDOUT: return 0xC00000B5;               /* IO_TIMEOUT */
    case ENETUNREACH: case ENETDOWN: return 0xC000023C;
    case EHOSTUNREACH: return 0xC000023D;
    case ECONNABORTED: return 0xC0000241;
    case EMSGSIZE: return S_BUFFER_OVERFLOW;
    case ENOTCONN: case EDESTADDRREQ: return 0xC0000140;                /* INVALID_CONNECTION */
    case EADDRINUSE: return 0xC000020A;
    case ESHUTDOWN: return 0xC00000B0;               /* PIPE_DISCONNECTED: AFD's code for a send after shutdown */
    case EFAULT: return 0xC0000005;                  /* ACCESS_VIOLATION */
    case EINVAL: return 0xC000000D;
    case EACCES: case EPERM: return 0xC0000022;
    case EADDRNOTAVAIL: return 0xC0000141;           /* INVALID_ADDRESS */
    case EINTR: return 0xC0000240;                   /* REQUEST_ABORTED */
    case ECANCELED: return S_CANCELLED;
    case ENOBUFS: case ENOMEM: return 0xC000009A;    /* INSUFFICIENT_RESOURCES */
    default: return 0xC0000001;
    }
}
/* NTSTATUS of an overlapped operation -> Winsock error, AFD's table (Wine's sock.c test_WSAGetOverlappedResult
 * checks it on Windows); other success codes map like RtlNtStatusToDosError, other failures are WSAEINVAL */
int tt_ws2::status_wsa(DWORD st)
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
    return (int)tt_ntstatus_to_dos_error((NTSTATUS)st);
}

/* ---- the reactor */

int tt_ws2::ep_fd = -1, tt_ws2::ep_wake = -1, tt_ws2::nt_fd = -1;
static int et_fd = -1;
static void ev_et_drain();
static constexpr int REACTOR_THREADS = 4;
static __thread uint8_t reactor_slot;          /* 0: app thread, 1..REACTOR_THREADS: reactor thread (1 + id) */
static inline bool is_reactor_thread() { return reactor_slot != 0; }
struct alignas(64) rel_hot_state {
    uint32_t rel_pending;                /* atomic gate: 1 while rel_incoming or rel_active is non-empty */
    uint32_t rel_epoch;                  /* bumped whenever a new release epoch activates */
    uint32_t reactor_active_mask;        /* bitmask of started reactor threads (bit id) */
    uint32_t armed_total;                /* atomic count of sockets ever armed; extra reactors start lazily at >= 2 */
};
static rel_hot_state rel_ro = { 0u, 0u, 1u, 0u };
alignas(64) static pthread_mutex_t rel_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<tt_object *> rel_incoming, rel_active;   /* 2-epoch quiescent deferred releases across shared ep_fd reactors */
static uint32_t rel_seen;
struct alignas(64) reactor_state {
    uint32_t sleeping;   /* 1 while this reactor is sleeping in epoll_pwait */
    uint32_t kicked;     /* 1 while a SIG_SOCKWAKE kick for this reactor is unconsumed */
    pid_t tid;           /* kernel TID of this reactor thread (published before sleeping) */
};
static reactor_state reactors[REACTOR_THREADS];

static void process(tt_sock *s, uint32_t e, std::vector<done_op> &out, std::vector<afd_poll *> &pout, afd_poll *&pfailed);
/* operations taken off their queues (reactor ops, AFD polls, IP Helper address-change notes) and not
 * finished yet: cancelling and closing wait for them, as Windows has an I/O's completion before
 * CancelIoEx/closesocket of it returns (bug: the OVERLAPPED was written after closesocket had returned
 * and the program had freed it). Sharded per reactor slot to avoid cross-core cache-line bouncing. */
struct alignas(64) finish_count { uint32_t n; };
static finish_count finishing[1 + REACTOR_THREADS];
/* bit 31: somebody sleeps. The finisher that finds it takes it away and wakes all, and who still has to wait sets it again
 * (bug: a count beside the word. A thread ended in its sleep never took itself off, and every finisher in the process made
 * a system call from then on). */
static constexpr uint32_t FINISHING_WAIT = 0x80000000u;
static __thread uint32_t finishing_self;
/* begin and end run on the same thread; the span between is a no-suspend region: a finisher suspended
 * or terminated in it held every closesocket/CancelIo in the process (wait_finishing) */
/* Thread-local OOM overflow list for cancel_accepted_locked (sock_teardown runs on one thread,
 * draining right before finishing_end() decrements finishing; zero global atomics, zero cross-thread steal). */
static __thread sock_op *tls_oom_cancel_head = nullptr;
void tt_ws2::finishing_begin() { tt_nosuspend_enter(); finishing_self++; __atomic_add_fetch(&finishing[reactor_slot].n, 1, __ATOMIC_SEQ_CST); }
void tt_ws2::finishing_end()
{
    if (__builtin_expect(tls_oom_cancel_head != nullptr, 0)) {
        sock_op *ovf = tls_oom_cancel_head;
        tls_oom_cancel_head = nullptr;
        while (ovf) {
            sock_op *nx = ovf->free_next;
            ovf->free_next = nullptr;
            finish(ovf, S_CANCELLED, false);
            ovf = nx;
        }
    }
    finishing_self--;
    uint32_t *n = &finishing[reactor_slot].n;
    if (__builtin_expect(__atomic_sub_fetch(n, 1, __ATOMIC_SEQ_CST) & FINISHING_WAIT, 0)) {
        __atomic_and_fetch(n, ~FINISHING_WAIT, __ATOMIC_SEQ_CST);
        syscall(SYS_futex, n, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
    }
    tt_nosuspend_leave();
}
static void wait_finish_slot(uint32_t *n, uint32_t self)
{
    uint32_t v = __atomic_load_n(n, __ATOMIC_SEQ_CST);
    if ((v & ~FINISHING_WAIT) <= self) return;
    tt_nosuspend_enter();
    while (((v = __atomic_load_n(n, __ATOMIC_SEQ_CST)) & ~FINISHING_WAIT) > self) {
        if (!(v & FINISHING_WAIT) && !__atomic_compare_exchange_n(n, &v, v | FINISHING_WAIT, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) continue;
        tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
            tt_ns_blocked--;
            tt_nosuspend_leave(); tt_nosuspend_enter();
            continue;
        }
        tt_promote_nested_suspend();
        syscall(SYS_futex, n, FUTEX_WAIT_PRIVATE, v | FINISHING_WAIT, nullptr, nullptr, 0);
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
    }
    tt_nosuspend_leave();
}
static void wait_finishing()
{
    if (is_reactor_thread()) return;
    uint32_t self = finishing_self;
    for (int i = 0; i < 1 + REACTOR_THREADS; i++)
        wait_finish_slot(&finishing[i].n, i == 0 ? self : 0);
}
void tt_ws2::wait_reactor_finishing() { wait_finishing(); }

/* Deferred async ConnectEx retry on transient EADDRNOTAVAIL after DisconnectEx(TF_REUSE_SOCKET) (PH1-ION-13).
 * Lock order: s->m -> g_connect_retry_lock (g_connect_retry_lock never acquires s->m). */
struct connect_retry_entry { tt_object *o; sock_op *op; int64_t next_ns; uint64_t gen; };
static pthread_mutex_t g_connect_retry_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<connect_retry_entry> g_connect_retries;
static uint32_t g_connect_retry_count = 0;
static uint64_t g_connect_retry_next_gen = 0;

static inline bool connect_retrying_locked(const tt_sock *s)
{
    return !s->wq.empty() && s->wq.front()->connect_retry;
}
static inline int64_t ws2_mono_ns()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}
bool tt_ws2::connect_retry_register_locked(tt_sock *s, sock_op *op)
{
    tt::SysvScopedLock l(g_connect_retry_lock);
    if (!tt::try_vec_grow(g_connect_retries, g_connect_retries.size() + 1u)) return false;
    uint64_t gen = ++g_connect_retry_next_gen;
    if (!gen) gen = ++g_connect_retry_next_gen;
    op->connect_retry_gen = gen;
    __atomic_add_fetch(&s->o->refs, 1, __ATOMIC_ACQ_REL);
    g_connect_retries.push_back({ s->o, op, op->connect_retry_next_ns, gen });
    __atomic_store_n(&g_connect_retry_count, (uint32_t)g_connect_retries.size(), __ATOMIC_RELEASE);
    return true;
}
void tt_ws2::connect_retry_wake()
{
    int w = ep_wake;
    if (w >= 0) {
        uint64_t one = 1;
        ssize_t r;
        do { r = write(w, &one, sizeof one); } while (r < 0 && errno == EINTR);
    }
}
static inline void qlen_store_wake(tt_sock *s, uint32_t *qlen, uint32_t *waiting, uint32_t v);
static void run_queue(tt_sock *s, LazyDeque<sock_op *> &q, uint32_t *qlen, uint32_t *waiters, std::vector<done_op> &out);
static int64_t connect_retry_timeouts_ns(std::vector<done_op> &done, std::vector<afd_poll *> &pdone)
{
    if (__builtin_expect(__atomic_load_n(&g_connect_retry_count, __ATOMIC_ACQUIRE) == 0, 1)) return -1;
    int64_t now = ws2_mono_ns();
    int64_t min_wait = -1;
    std::vector<connect_retry_entry> due;
    {
        tt::SysvScopedLock l(g_connect_retry_lock);
        size_t out_n = 0;
        for (size_t i = 0; i < g_connect_retries.size(); i++) {
            const connect_retry_entry &e = g_connect_retries[i];
            if (e.next_ns <= now && tt::try_vec_grow(due, due.size() + 1u)) {
                due.push_back(e);
            } else {
                int64_t rem = e.next_ns > now ? e.next_ns - now : 1000000LL;
                if (min_wait < 0 || rem < min_wait) min_wait = rem;
                g_connect_retries[out_n++] = e;
            }
        }
        g_connect_retries.resize(out_n);
        __atomic_store_n(&g_connect_retry_count, (uint32_t)out_n, __ATOMIC_RELEASE);
    }
    for (const connect_retry_entry &e : due) {
        tt_sock *s = e.o->u.file.sock;
        bool requeued = false;
        bool has_done = false;
        sock_op *fail_op = nullptr;
        DWORD fail_st = 0;
        pthread_mutex_lock(&s->m);
        afd_poll *pfailed = nullptr;
        if (!s->closed && !s->wq.empty() && s->wq.front() == e.op && e.op->connect_retry && e.op->connect_retry_gen == e.gen) {
            int rc = sock_connect(s, e.o->u.file.fd, (const sockaddr *)&e.op->to, e.op->tolen);
            int err = rc < 0 ? errno : 0;
            if (rc == 0 || err == EINPROGRESS) {
                e.op->connect_retry = false;
                e.op->connect_retry_gen = 0;
                e.op->tolen = 0;
                run_queue(s, s->wq, &s->wq_len, &s->wq_waiting, done);
                if (s->afd_polls) afd_ready(s, 0, pdone);
                if (int aerr = update_interest(s)) arm_failed_locked(s, aerr, done, pfailed);
                has_done = !done.empty();
                if (has_done) finishing_begin();
            } else if (err == EADDRNOTAVAIL && now < e.op->connect_retry_deadline_ns) {
                int64_t next = now + 1000000LL;   /* 1 ms retry cadence up to 80 ms deadline */
                if (next > e.op->connect_retry_deadline_ns) next = e.op->connect_retry_deadline_ns;
                e.op->connect_retry_next_ns = next;
                {
                    tt::SysvScopedLock rl(g_connect_retry_lock);
                    if (tt::try_vec_grow(g_connect_retries, g_connect_retries.size() + 1u)) {
                        g_connect_retries.push_back({ e.o, e.op, next, e.gen });
                        __atomic_store_n(&g_connect_retry_count, (uint32_t)g_connect_retries.size(), __ATOMIC_RELEASE);
                        requeued = true;
                        int64_t rem = next > now ? next - now : 0;
                        if (min_wait < 0 || rem < min_wait) min_wait = rem;
                    }
                }
            }
            if (!requeued && e.op->connect_retry) {
                e.op->connect_retry = false;
                e.op->connect_retry_gen = 0;
                e.op->tolen = 0;
                s->wq.pop_front();
                qlen_store_wake(s, &s->wq_len, &s->wq_waiting, (uint32_t)s->wq.size());
                s->connect_err = err;
                __atomic_store_n(&s->errs[4], errno_to_wsa(err), __ATOMIC_RELEASE);
                s->err_told = true;
                if (s->state == ST_CONNECTING) __atomic_store_n(&s->state, ST_FRESH, __ATOMIC_RELEASE);
                s->afd_mute = 0;
                if (s->afd_polls) afd_ready(s, 0, pdone);
                if (int aerr = update_interest(s)) arm_failed_locked(s, aerr, done, pfailed);
                fail_op = e.op;
                fail_st = errno_status(err);
                has_done = true;
                finishing_begin();
            }
        }
        pthread_mutex_unlock(&s->m);
        if (has_done) {
            if (fail_op) finish(fail_op, fail_st, false);
            for (done_op &d : done) finish(d.op, d.status, false);
            done.clear();
            finishing_end();
        }
        if (!pdone.empty()) afd_finish(pdone);
        if (pfailed) afd_finish_list(pfailed);
        if (!requeued) tt_object_release(e.o);
    }
    return min_wait;
}

static uint32_t ws2_test_delay_used;
static pthread_once_t ws2_test_delay_once = PTHREAD_ONCE_INIT;
static int ws2_test_delay_val = 0;
static bool ws2_test_delay_ready = false;
static void ws2_test_delay_init(void)
{
    const char *h = getenv("TITANIA_TEST_HOOKS"), *d = getenv("TT_TEST_WS2_DELAY_FIRST_MS");
    ws2_test_delay_val = h && !strcmp(h, "1") && d ? atoi(d) : 0;
    __atomic_store_n(&ws2_test_delay_ready, true, __ATOMIC_RELEASE);
}
static __attribute__((noinline, cold)) int ws2_test_delay_slow(void)
{
    pthread_once(&ws2_test_delay_once, ws2_test_delay_init);
    return ws2_test_delay_val;
}
static inline int ws2_test_delay_ms(void)
{
    return __builtin_expect(__atomic_load_n(&ws2_test_delay_ready, __ATOMIC_ACQUIRE), 1)
           ? ws2_test_delay_val : ws2_test_delay_slow();
}
static inline void run_sock_event(tt_sock *s, uint32_t ev, std::vector<done_op> &done, std::vector<afd_poll *> &pdone, int delay_ms)
{
    pthread_mutex_lock(&s->m);
    if (s->closed || !s->armed) { pthread_mutex_unlock(&s->m); return; }
    if (s->rx_busy) {
        /* Another reactor thread is finishing an earlier op on this socket; defer to preserve strict per-socket FIFO order */
        s->rx_pending |= ev;
        pthread_mutex_unlock(&s->m);
        return;
    }
    s->rx_busy = true;
    for (;;) {
        afd_poll *pfailed = nullptr;
        if (!s->closed && s->armed) process(s, ev, done, pdone, pfailed);
        bool has_done = !done.empty();
        if (has_done) finishing_begin();   /* (under s->m: whoever finds the queue empty sees it) */
        if (!has_done && pdone.empty() && !pfailed && !s->rx_pending) { s->rx_busy = false; pthread_mutex_unlock(&s->m); break; }
        pthread_mutex_unlock(&s->m);
        if (has_done) {
            if (__builtin_expect(delay_ms > 0, 0) && !__atomic_exchange_n(&ws2_test_delay_used, 1u, __ATOMIC_ACQ_REL)) {
                struct timespec ts = { delay_ms / 1000, (long)(delay_ms % 1000) * 1000000L };
                nanosleep(&ts, nullptr);
            }
            for (done_op &d : done) finish(d.op, d.status, false);
            done.clear();
            finishing_end();
        }
        afd_finish(pdone);
        if (pfailed) afd_finish_list(pfailed);
        pthread_mutex_lock(&s->m);
        if (!s->rx_pending) { s->rx_busy = false; pthread_mutex_unlock(&s->m); break; }
        ev = s->rx_pending;
        s->rx_pending = 0;
    }
}
static inline uint32_t rel_next_epoch()
{
    uint32_t ep = __atomic_load_n(&rel_ro.rel_epoch, __ATOMIC_RELAXED) + 1u;
    if (!ep) ep = 1u;
    __atomic_store_n(&rel_ro.rel_epoch, ep, __ATOMIC_SEQ_CST);
    return ep;
}
static inline uint32_t sleeping_reactors_mask(uint32_t mask)
{
    uint32_t wake = 0;
    for (int j = 0; j < REACTOR_THREADS; j++) {
        if ((mask & (1u << j)) && __atomic_load_n(&reactors[j].sleeping, __ATOMIC_SEQ_CST))
            wake |= 1u << j;
    }
    return wake;
}
/* SIB-SIGQ-4: clear kicked only when SIG_SOCKWAKE is actually delivered to this reactor thread. */
void tt_ws2_iowake_on_reactor(void)
{
    uint8_t slot = reactor_slot;
    if (slot) __atomic_store_n(&reactors[slot - 1u].kicked, 0u, __ATOMIC_SEQ_CST);
}
static void wake_sleeping_reactors(uint32_t wake_mask)
{
    pid_t pid = getpid();
    for (int j = 0; j < REACTOR_THREADS; j++) {
        if (!(wake_mask & (1u << j))) continue;
        if (__atomic_exchange_n(&reactors[j].kicked, 1u, __ATOMIC_SEQ_CST) != 0u) continue;
        pid_t tid = __atomic_load_n(&reactors[j].tid, __ATOMIC_ACQUIRE);
        bool sent = false;
        if (tid) {
            for (int tries = 0; tries < 8; tries++) {
                if (syscall(SYS_tgkill, pid, tid, SIG_SOCKWAKE) == 0) { sent = true; break; }
                if (errno != EAGAIN) break;
                syscall(SYS_sched_yield);
            }
        }
        if (!sent) __atomic_store_n(&reactors[j].kicked, 0u, __ATOMIC_RELEASE);
    }
}
static void rel_quiescent(int id, uint32_t *my_ep)
{
    std::vector<tt_object *> to_free, to_free2;
    uint32_t wake_mask = 0;
    {
        tt::SysvScopedLock l(rel_lock);
        uint32_t mask = __atomic_load_n(&rel_ro.reactor_active_mask, __ATOMIC_ACQUIRE);
        if (!rel_active.empty()) {
            uint32_t ep = __atomic_load_n(&rel_ro.rel_epoch, __ATOMIC_RELAXED);
            uint32_t bit = 1u << id;
            *my_ep = ep;
            rel_seen |= bit;
            if ((rel_seen & mask) == mask) {
                to_free.swap(rel_active);
                if (!rel_incoming.empty()) {
                    if (mask == bit) {
                        to_free2.swap(rel_incoming);
                        __atomic_store_n(&rel_ro.rel_pending, 0u, __ATOMIC_RELEASE);
                    } else {
                        rel_active.swap(rel_incoming);
                        rel_seen = bit;
                        *my_ep = rel_next_epoch();
                        wake_mask = sleeping_reactors_mask(mask & ~bit);
                    }
                } else {
                    __atomic_store_n(&rel_ro.rel_pending, 0u, __ATOMIC_RELEASE);
                }
            }
        } else {
            __atomic_store_n(&rel_ro.rel_pending, 0u, __ATOMIC_RELEASE);
        }
    }
    for (tt_object *o : to_free) tt_object_release(o);
    for (tt_object *o : to_free2) tt_object_release(o);
    if (wake_mask) wake_sleeping_reactors(wake_mask);
}
static void *reactor(void *arg);
static void extra_reactors_start(int from, int to)
{
    pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 256 << 10);
    for (int i = from; i < to; i++) {
        pthread_t t;
        if (pthread_create(&t, &a, reactor, (void *)(intptr_t)i) == 0) {
            tt::SysvScopedLock l(rel_lock);
            __atomic_or_fetch(&rel_ro.reactor_active_mask, 1u << i, __ATOMIC_RELEASE);
        }
    }
    pthread_attr_destroy(&a);
}
static bool reactor_no_pwait2;
static void *reactor(void *arg)
{
    int id = (int)(intptr_t)arg;
    reactor_slot = (uint8_t)(1 + id);
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, nullptr);   /* faster system calls: process.cpp, thread_trampoline */
    char nm[16];
    if (id == 0) snprintf(nm, sizeof nm, "tt-sockets");
    else snprintf(nm, sizeof nm, "tt-sockets-%d", id);
    pthread_setname_np(pthread_self(), nm);   /* (scheduler rules such as ananicy's can find it, as tt-io_uring) */
    const sigset_t *open_mask = sockwake_open_mask();
    __atomic_store_n(&reactors[id].tid, sockwake_tid, __ATOMIC_RELEASE);
    epoll_event evs[16];
    std::vector<done_op> done;
    std::vector<afd_poll *> pdone;
    uint32_t my_rel_epoch = 0;
    int extras_stage = (id == 0) ? 0 : 2;   /* 0: 1 reactor, 1: 2 reactors (>=2 sockets), 2: 4 reactors (>=6 sockets) */
    const int delay_ms = ws2_test_delay_ms();
    for (;;) {
        int64_t wait_ns = afd_timeouts_ns(pdone);
        afd_finish(pdone);   /* (the ones whose time is over, before this thread sleeps) */
        int64_t cr_wait = connect_retry_timeouts_ns(done, pdone);
        if (cr_wait >= 0 && (wait_ns < 0 || cr_wait < wait_ns)) wait_ns = cr_wait;
        __atomic_store_n(&reactors[id].sleeping, 1u, __ATOMIC_SEQ_CST);
        if (__builtin_expect(__atomic_load_n(&rel_ro.rel_pending, __ATOMIC_SEQ_CST) &&
                             my_rel_epoch != __atomic_load_n(&rel_ro.rel_epoch, __ATOMIC_SEQ_CST), 0)) {
            __atomic_store_n(&reactors[id].sleeping, 0u, __ATOMIC_RELEASE);
            rel_quiescent(id, &my_rel_epoch);
            continue;
        }
        int n = -1;
        bool use_pwait2 = __builtin_expect(!__atomic_load_n(&reactor_no_pwait2, __ATOMIC_RELAXED), 1);
        if (use_pwait2) {
            struct timespec ts, *pts = nullptr;
            if (wait_ns >= 0) {
                uint64_t cap = (uint64_t)wait_ns > 86400000000000ull ? 86400000000000ull : (uint64_t)wait_ns;
                ts.tv_sec = (time_t)(cap / 1000000000ull);
                ts.tv_nsec = (long)(cap % 1000000000ull);
                pts = &ts;
            }
            n = epoll_pwait2(ep_fd, evs, 16, pts, open_mask);
            if (n < 0 && errno == ENOSYS) {
                __atomic_store_n(&reactor_no_pwait2, true, __ATOMIC_RELAXED);
                use_pwait2 = false;
            }
        }
        if (!use_pwait2) {
            int wait_ms = wait_ns < 0 ? -1 : (((uint64_t)wait_ns + 999999ull) / 1000000ull > 0x7FFFFFFFull ? 0x7FFFFFFF : (int)(((uint64_t)wait_ns + 999999ull) / 1000000ull));
            n = epoll_pwait(ep_fd, evs, 16, wait_ms, open_mask);
        }
        __atomic_store_n(&reactors[id].sleeping, 0u, __ATOMIC_RELEASE);
        if (n < 0) {   /* keep serving: a dead reactor left every queued OVERLAPPED pending for good */
            if (errno != EINTR) {
                TT_TRACE("winsock reactor: epoll_wait failed: errno %d\n", errno);
                poll(nullptr, 0, 10);
            }
            if (__builtin_expect(__atomic_load_n(&rel_ro.rel_pending, __ATOMIC_ACQUIRE) &&
                                 my_rel_epoch != __atomic_load_n(&rel_ro.rel_epoch, __ATOMIC_ACQUIRE), 0))
                rel_quiescent(id, &my_rel_epoch);
            continue;
        }
        if (extras_stage < 2) {
            uint32_t armed = __atomic_load_n(&rel_ro.armed_total, __ATOMIC_ACQUIRE);
            if (extras_stage == 0 && armed >= 2u) { extras_stage = 1; extra_reactors_start(1, 2); }
            if (extras_stage == 1 && armed >= 6u) { extras_stage = 2; extra_reactors_start(2, REACTOR_THREADS); }
        }
        for (int i = 0; i < n; i++) {
            if (!evs[i].data.ptr) {
                uint64_t v; ssize_t r = read(ep_wake, &v, 8); (void)r;
                epoll_event re = {}; re.events = EPOLLIN | EPOLLONESHOT; re.data.ptr = nullptr;
                epoll_ctl(ep_fd, EPOLL_CTL_MOD, ep_wake, &re);
                continue;
            }
            if (evs[i].data.ptr == &nt_fd) {
                notify_drain();
                epoll_event re = {}; re.events = EPOLLIN | EPOLLONESHOT; re.data.ptr = &nt_fd;
                epoll_ctl(ep_fd, EPOLL_CTL_MOD, nt_fd, &re);
                continue;
            }
            if (evs[i].data.ptr == &et_fd) {
                ev_et_drain();
                epoll_event re = {}; re.events = EPOLLIN | EPOLLONESHOT; re.data.ptr = &et_fd;
                epoll_ctl(ep_fd, EPOLL_CTL_MOD, et_fd, &re);
                continue;
            }
            tt_sock *s = (tt_sock *)evs[i].data.ptr;   /* alive: its registration reference is released after this batch at the earliest */
            run_sock_event(s, evs[i].events, done, pdone, delay_ms);
        }
        if (__builtin_expect(__atomic_load_n(&rel_ro.rel_pending, __ATOMIC_ACQUIRE) &&
                             my_rel_epoch != __atomic_load_n(&rel_ro.rel_epoch, __ATOMIC_ACQUIRE), 0))
            rel_quiescent(id, &my_rel_epoch);
    }
    return nullptr;
}
static bool reactor_start()
{
    int efd = epoll_create1(EPOLL_CLOEXEC), wfd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK), nfd = epoll_create1(EPOLL_CLOEXEC), tfd = epoll_create1(EPOLL_CLOEXEC), err = 0;
    epoll_event e = {}, n = {}, te = {};
    e.events = EPOLLIN | EPOLLONESHOT;
    n.events = te.events = EPOLLIN | EPOLLONESHOT;   /* ONESHOT wakes one reactor per fd without thundering herd */
    e.data.ptr = nullptr; n.data.ptr = &nt_fd; te.data.ptr = &et_fd;
    if (efd < 0 || wfd < 0 || nfd < 0 || tfd < 0 || epoll_ctl(efd, EPOLL_CTL_ADD, wfd, &e) || epoll_ctl(efd, EPOLL_CTL_ADD, nfd, &n) || epoll_ctl(efd, EPOLL_CTL_ADD, tfd, &te)) err = errno;
    if (!err) {
        ep_fd = efd; ep_wake = wfd; nt_fd = nfd; et_fd = tfd;
        pthread_t t; pthread_attr_t a; pthread_attr_init(&a);
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 256 << 10);
        err = pthread_create(&t, &a, reactor, nullptr);
        pthread_attr_destroy(&a);
        if (err) ep_fd = ep_wake = nt_fd = et_fd = -1;
    }
    if (!err) return true;
    TT_TRACE("winsock reactor: start failed: errno %d (retried at the next arm)\n", err);
    if (efd >= 0) close(efd);
    if (wfd >= 0) close(wfd);
    if (nfd >= 0) close(nfd);
    if (tfd >= 0) close(tfd);
    return false;
}
/* the reactor runs, or starting it failed now (out of fds: the next call tries again) */
bool tt_ws2::reactor_ensure()
{
    static bool ready;
    static pthread_mutex_t start_lock = PTHREAD_MUTEX_INITIALIZER;
    if (__builtin_expect(__atomic_load_n(&ready, __ATOMIC_ACQUIRE), 1)) return true;
    tt::SysvScopedLock l(start_lock);
    if (!ready && reactor_start()) __atomic_store_n(&ready, true, __ATOMIC_RELEASE);
    return ready;
}
void tt_ws2::defer_release(tt_object *o)
{
    uint32_t wake_mask = 0;
    bool release_now = false;
    {
        tt::SysvScopedLock l(rel_lock);
        if (rel_active.empty()) {
            if (!tt::try_vec_grow(rel_active, rel_active.size() + 1)) {
                release_now = __atomic_load_n(&rel_ro.reactor_active_mask, __ATOMIC_ACQUIRE) == 0u;
                if (!release_now) TT_TRACE("winsock: defer_release OOM\n");
            } else {
                rel_active.push_back(o);
                rel_seen = 0;
                rel_next_epoch();
                __atomic_store_n(&rel_ro.rel_pending, 1u, __ATOMIC_SEQ_CST);
                uint32_t mask = __atomic_load_n(&rel_ro.reactor_active_mask, __ATOMIC_ACQUIRE);
                wake_mask = sleeping_reactors_mask(mask);
            }
        } else {
            if (!tt::try_vec_grow(rel_incoming, rel_incoming.size() + 1)) {
                release_now = __atomic_load_n(&rel_ro.reactor_active_mask, __ATOMIC_ACQUIRE) == 0u;
                if (!release_now) TT_TRACE("winsock: defer_release OOM\n");
            } else {
                rel_incoming.push_back(o);
            }
        }
    }
    if (release_now) tt_object_release(o);
    if (wake_mask) wake_sleeping_reactors(wake_mask);
}
void tt_ws2::signal_event(tt_object *ev)
{
    tt_event_set(ev);
}
/* WSAEventSelect or WSAAsyncSelect is active (s->m held, or a racy hint) */
bool tt_ws2::selected(const tt_sock *s) { return s->ev || s->hwnd; }
/* s->m held: arming failed, so what waits for readiness would wait for good: it ends with the error.
 * The caller finishes out (in a finishing span) and pout after unlocking. */
static inline void qlen_store_wake(tt_sock *s, uint32_t *qlen, uint32_t *waiting, uint32_t v)
{
    if (v == 0u) {
        __atomic_store_n(qlen, 0u, __ATOMIC_SEQ_CST);
        qlen_wake(s, waiting);
    } else {
        __atomic_store_n(qlen, v, __ATOMIC_RELEASE);
    }
}
void tt_ws2::arm_failed_locked(tt_sock *s, int err, std::vector<done_op> &out, afd_poll *&pout)
{
    DWORD st = errno_status(err);
    for (LazyDeque<sock_op *> *q : { &s->rq, &s->wq }) {
        while (!q->empty() && tt::try_vec_grow(out, out.size() + 1u)) {
            out.push_back({ q->front(), st });
            q->pop_front();
        }
    }
    qlen_store_wake(s, &s->rq_len, &s->rq_waiting, (uint32_t)s->rq.size());
    qlen_store_wake(s, &s->wq_len, &s->wq_waiting, (uint32_t)s->wq.size());
    if (s->afd_polls) afd_failed(s, st, pout);
}
/* s->m held: arm, unlock, and end what arming failed for */
void tt_ws2::arm_unlock(tt_sock *s)
{
    std::vector<done_op> failed;
    afd_poll *pfailed = nullptr;
    if (int err = update_interest(s)) arm_failed_locked(s, err, failed, pfailed);
    bool fin = !failed.empty();
    if (fin) finishing_begin();   /* (under s->m, as the reactor does) */
    pthread_mutex_unlock(&s->m);
    if (fin) {
        for (done_op &d : failed) finish(d.op, d.status, false);
        finishing_end();
    }
    if (pfailed) afd_finish_list(pfailed);
}
/* s->m held, an operation just queued: arm, unlock, report it pending */
int tt_ws2::queued_unlock(tt_sock *s)
{
    arm_unlock(s);
    set_wsa(WSA_IO_PENDING);
    return SOCKET_ERROR;
}
static uint32_t selected_want_locked(const tt_sock *s)
{
    LONG act = selected(s) && !s->quiet ? (s->mask & s->enabled) : 0;
    uint32_t want = 0;
    if (s->state == ST_LISTENING) { if (act & WS_FD_ACCEPT) want |= EPOLLIN; }
    else if (s->state == ST_CONNECTING) { if (selected(s) && !connect_retrying_locked(s)) want |= EPOLLOUT; }   /* completion changes what is watched, whatever the mask */
    else if ((s->type != SOCK_STREAM || s->state == ST_CONNECTED) && !s->dead) {
        if ((act & WS_FD_READ) && !s->eof_empty) want |= EPOLLIN;   /* also after the FIN while data remains */
        if (!s->rd_eof) {
            /* Keep watching EPOLLPRI for WSAEventSelect sockets even after first FD_OOB: draining each
             * urgent byte into oob_q clears Linux POLLPRI, so a 2nd arriving MSG_OOB wakes cleanly. */
            if ((act & WS_FD_OOB) || (!s->quiet && s->type == SOCK_STREAM && s->ev && !s->hwnd && (s->mask & WS_FD_OOB) && !s->oob_inline))
                want |= EPOLLPRI;
            if ((act & WS_FD_CLOSE) && s->type == SOCK_STREAM) want |= EPOLLRDHUP;
        }
        if ((act & WS_FD_WRITE) && (s->type == SOCK_STREAM || s->hwnd || s->state == ST_CONNECTED || __atomic_load_n(&s->bound_fd, __ATOMIC_ACQUIRE) >= 0)) want |= EPOLLOUT;
    }
    return want;
}
static uint32_t ev_in_level(const tt_sock *s, int fd)
{
    if (fd < 0 || s->type != SOCK_STREAM) return 0;
    if (s->state == ST_LISTENING && (s->family == AF_INET || s->family == AF_INET6)) {
        tcp_info ti = {}; socklen_t tl = sizeof ti;
        if (!getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &tl) && tl >= offsetof(tcp_info, tcpi_unacked) + sizeof ti.tcpi_unacked)
            return ti.tcpi_unacked;
        return 0;
    }
    if (s->state == ST_CONNECTED) {
        int n = 0;
        return (!ioctl(fd, FIONREAD, &n) && n > 0) ? (uint32_t)n : 0u;
    }
    return 0;
}
void tt_ws2::ev_et_remove_locked(tt_sock *s, int fd)
{
    if (!s->in_ev_et) return;
    if (fd >= 0 && et_fd >= 0) { epoll_event e = {}; epoll_ctl(et_fd, EPOLL_CTL_DEL, fd, &e); }
    s->in_ev_et = false;
    defer_release(s->o);
}
static void ev_et_sync_locked(tt_sock *s, int fd)
{
    bool want_et = !s->closed && fd >= 0 && s->type == SOCK_STREAM && s->ev && !s->hwnd && !s->dead &&
                   ((s->state == ST_LISTENING && (s->family == AF_INET || s->family == AF_INET6) &&
                     (s->mask & WS_FD_ACCEPT) && !(s->enabled & WS_FD_ACCEPT)) ||
                    (s->state == ST_CONNECTED && !s->eof_empty &&
                     (s->mask & WS_FD_READ) && !(s->enabled & WS_FD_READ)));
    if (!want_et) { ev_et_remove_locked(s, fd); return; }
    if (s->in_ev_et) return;
    if (!reactor_ensure()) return;
    s->ev_last_in = ev_in_level(s, fd);
    epoll_event e = {}; e.data.ptr = s; e.events = EPOLLIN | EPOLLET;
    if (!epoll_ctl(et_fd, EPOLL_CTL_ADD, fd, &e)) {
        __atomic_add_fetch(&s->o->refs, 1, __ATOMIC_ACQ_REL);
        s->in_ev_et = true;
    }
}
static void ev_et_drain()
{
    epoll_event evs[64];
    int k;
    do { k = epoll_wait(et_fd, evs, 64, 0); } while (k < 0 && errno == EINTR);
    for (int i = 0; i < k; i++) {
        tt_sock *s = (tt_sock *)evs[i].data.ptr;
        pthread_mutex_lock(&s->m);
        int fd = s->o->u.file.fd;
        if (!s->closed && fd >= 0 && s->in_ev_et && s->ev && !s->hwnd && !s->dead && s->type == SOCK_STREAM) {
            LONG bit = 0;
            if (s->state == ST_LISTENING && (s->family == AF_INET || s->family == AF_INET6) &&
                (s->mask & WS_FD_ACCEPT) && !(s->enabled & WS_FD_ACCEPT))
                bit = WS_FD_ACCEPT;
            else if (s->state == ST_CONNECTED && !s->eof_empty &&
                     (s->mask & WS_FD_READ) && !(s->enabled & WS_FD_READ) && !(s->deferred_reenable & WS_FD_READ))
                bit = WS_FD_READ;
            if (bit) {
                uint32_t cur = ev_in_level(s, fd);
                if (cur > s->ev_last_in) {
                    s->ev_last_in = cur;
                    if (bit == WS_FD_READ) s->errs[0] = 0;
                    __atomic_store_n(&s->enabled, s->enabled | bit, __ATOMIC_RELAXED);
                    post_events(s, bit);
                }
            }
        }
        pthread_mutex_unlock(&s->m);
    }
}
/* s->m held: register the readiness this socket needs now.
 * Uses EPOLLONESHOT and keeps the fd in ep_fd across idle intervals (only EPOLL_CTL_DEL +
 * defer_release on sock_teardown / reuse_locked / AcceptEx fd swap), eliminating per-packet
 * EPOLL_CTL_ADD/DEL, refcount churn, and reactor self-wakeups on UDP bursts / IOCP drains. */
int tt_ws2::update_interest(tt_sock *s)
{
    uint32_t want = selected_want_locked(s);
    if (!s->rq.empty()) want |= EPOLLIN | EPOLLRDHUP;
    bool wq_retry = connect_retrying_locked(s);
    if ((!s->wq.empty() && !wq_retry) || s->snd_buf) want |= EPOLLOUT;
    /* (a stream socket not connected yet would report a hangup all the time) */
    if (uint32_t w = __atomic_load_n(&s->afd_want, __ATOMIC_ACQUIRE); __builtin_expect(w, 0) && (s->type != SOCK_STREAM || s->state != ST_FRESH || s->errs[4])) {
        uint32_t aw = s->state == ST_CONNECTING ? (wq_retry ? 0u : EPOLLOUT) : s->state == ST_LISTENING ? (w & EPOLLIN) : w;
        want |= aw & ~s->afd_mute;
    }
    int fd = s->o->u.file.fd;
    ev_et_sync_locked(s, fd);
    if (s->closed || fd < 0) want = 0;
    if (want == s->armed) return 0;
    epoll_event e = {}; e.data.ptr = s;
    if (!want) {
        if (s->in_epoll) {
            e.events = EPOLLONESHOT;
            epoll_ctl(ep_fd, EPOLL_CTL_MOD, fd, &e);
        }
        s->armed = 0;
        return 0;
    }
    if (!reactor_ensure()) return ENOBUFS;
    e.events = want | EPOLLONESHOT;
    /* (ENOENT/EEXIST: the registration is not what in_epoll says: the other operation fixes that) */
    bool ok = s->in_epoll ? !epoll_ctl(ep_fd, EPOLL_CTL_MOD, fd, &e) || (errno == ENOENT && !epoll_ctl(ep_fd, EPOLL_CTL_ADD, fd, &e))
                          : !epoll_ctl(ep_fd, EPOLL_CTL_ADD, fd, &e) || (errno == EEXIST && !epoll_ctl(ep_fd, EPOLL_CTL_MOD, fd, &e));
    if (!ok) {
        int err = errno;
        if (__builtin_expect(tt_debug, 0)) {
            static unsigned ep_arm_n[64];
            if (tt_trace_budget(&ep_arm_n[(unsigned)err % 64u], "winsock epoll arm failures"))
                TT_TRACE("socket fd %d: arming epoll %#x failed: errno %d\n", fd, want, err);
        }
        s->armed = 0;
        return err;
    }
    if (!s->in_epoll) {
        __atomic_add_fetch(&s->o->refs, 1, __ATOMIC_ACQ_REL);
        s->in_epoll = true;
        if (__atomic_load_n(&rel_ro.armed_total, __ATOMIC_RELAXED) < 6u)
            __atomic_add_fetch(&rel_ro.armed_total, 1u, __ATOMIC_RELEASE);
    }
    s->armed = want;
    return 0;
}

/* ---- overlapped operations */

static void put_addr_block(char *p, DWORD space, const sockaddr_storage *a, socklen_t l, const std::string *un_own = nullptr)
{
    if (space < 4) return;
    if (__builtin_expect(ww_may_overlap(p, space), 0)) {
        int cap = (int)std::min<DWORD>(space - 4, (DWORD)sizeof(sockaddr_storage));
        char tmp[4 + sizeof(sockaddr_storage)];
        int wl = cap;
        addr_out(a, l, tmp + 4, &wl, un_own);
        memcpy(tmp, &wl, 4);
        size_t written = (wl > 0) ? (size_t)std::min(wl, cap) : 0;
        tt_write_watch_copy_no_trigger(p, tmp, 4 + written);
        return;
    }
    int wl = (int)space - 4;
    addr_out(a, l, p + 4, &wl, un_own);
    tt_poke_copy(p, &wl, 4);   /* GetAcceptExSockaddrs reads the length back */
}
/* ---- control messages (WSARecvMsg/WSASendMsg): Windows' WSACMSGHDR { SIZE_T len; INT level, type; }
 * with the data right after it, each header aligned to a pointer */
static size_t wcm_align(size_t n) { return (n + sizeof(void *) - 1) & ~(sizeof(void *) - 1); }
/* host control messages -> w->Control; returns WMSG_CTRUNC when they did not fit, WMSG_BCAST/WMSG_MCAST from the
 * packet info. Win11 26100 on truncation: Control.len is the length all of them need (also with no buffer), and the
 * buffer gets the stream's first Control.len bytes (x64) or the headers that fit whole, with their data cut (WOW64) */
ULONG tt_ws2::ctl_to_win(const tt_sock *s, msghdr *m, WSAMSG_ *w)
{
    WSABUF ctrl = {};
    if (!tt_peek_copy(&ctrl, &w->Control, sizeof ctrl)) return 0;
    char *out = ctrl.buf; size_t cap = out ? ctrl.len : 0, used = 0;
    ULONG flags = (m->msg_flags & MSG_CTRUNC) ? WMSG_CTRUNC : 0;
    auto copy = [&](size_t at, const void *d, size_t n) {   /* the part of [at, at + n) inside the buffer */
        if (at >= cap) return;
        if (!tt_poke_copy(out + at, d, n < cap - at ? n : cap - at)) flags |= WMSG_CTRUNC;
    };
    auto put = [&](int level, int type, const void *d, size_t len) {
        char hdr[WCM_HDR];
        SIZE_T cl = WCM_HDR + len;
        memcpy(hdr, &cl, sizeof cl); memcpy(hdr + sizeof cl, &level, 4); memcpy(hdr + sizeof cl + 4, &type, 4);
        size_t end = used + WCM_HDR + len;
        if (end > cap) flags |= WMSG_CTRUNC;
        if (sizeof(void *) == 8 || used + WCM_HDR <= cap) { copy(used, hdr, WCM_HDR); copy(used + WCM_HDR, d, len); }
        used = wcm_align(end);
    };
    uint8_t rcv_opts = __atomic_load_n(&s->rcv_opts, __ATOMIC_RELAXED);
    for (cmsghdr *c = m->msg_control ? CMSG_FIRSTHDR(m) : nullptr; c; c = CMSG_NXTHDR(m, c)) {
        const unsigned char *d = CMSG_DATA(c);
        if (c->cmsg_level == IPPROTO_IP) {
            if (c->cmsg_type == IP_PKTINFO && c->cmsg_len >= CMSG_LEN(sizeof(in_pktinfo))) {
                in_pktinfo pi; memcpy(&pi, d, sizeof pi);
                struct { in_addr a; ULONG idx; } wp = { pi.ipi_addr, (ULONG)pi.ipi_ifindex };
                uint32_t a = ntohl(pi.ipi_addr.s_addr);
                if ((a >> 28) == 0xE) flags |= WMSG_MCAST;
                else if (a == 0xFFFFFFFF) flags |= WMSG_BCAST;
                put(0, 19, &wp, sizeof wp);
            } else if (c->cmsg_type == IP_TOS && c->cmsg_len >= CMSG_LEN(1)) {
                int tos = *d;
                if (rcv_opts & 1) put(0, 3, &tos, 4);
                if (rcv_opts & 2) { tos &= 3; put(0, 50, &tos, 4); }
            } else if (c->cmsg_type == IP_TTL && c->cmsg_len >= CMSG_LEN(4)) {
                int ttl; memcpy(&ttl, d, 4); put(0, 4, &ttl, 4);
            }
        } else if (c->cmsg_level == IPPROTO_IPV6) {
            if (c->cmsg_type == IPV6_PKTINFO && c->cmsg_len >= CMSG_LEN(sizeof(in6_pktinfo))) {
                in6_pktinfo pi; memcpy(&pi, d, sizeof pi);
                struct { in6_addr a; ULONG idx; } wp = { pi.ipi6_addr, (ULONG)pi.ipi6_ifindex };
                if (pi.ipi6_addr.s6_addr[0] == 0xFF) flags |= WMSG_MCAST;
                put(41, 19, &wp, sizeof wp);
            } else if (c->cmsg_type == IPV6_HOPLIMIT && c->cmsg_len >= CMSG_LEN(4)) {
                int h; memcpy(&h, d, 4); put(41, 21, &h, 4);
            } else if (c->cmsg_type == IPV6_TCLASS && c->cmsg_len >= CMSG_LEN(4)) {
                int t; memcpy(&t, d, 4);
                if (rcv_opts & 4) put(41, 39, &t, 4);
                if (rcv_opts & 8) { t &= 3; put(41, 50, &t, 4); }
            }
        } else if (c->cmsg_level == IPPROTO_UDP && c->cmsg_type == UDP_GRO_) {
            /* Linux emits SOL_UDP / UDP_GRO as uint16_t (CMSG_LEN(2)); zero-extend cleanly to DWORD. */
            if (c->cmsg_len >= CMSG_LEN(4)) {
                uint32_t seg32 = 0; memcpy(&seg32, d, 4); DWORD v = seg32;
                put(IPPROTO_UDP, 3 /* UDP_COALESCED_INFO */, &v, 4);
            } else if (c->cmsg_len >= CMSG_LEN(2)) {
                uint16_t seg16 = 0; memcpy(&seg16, d, 2); DWORD v = seg16;
                put(IPPROTO_UDP, 3 /* UDP_COALESCED_INFO */, &v, 4);
            }
        }
    }
    ULONG ulen = (ULONG)(!(flags & WMSG_CTRUNC) && used > cap ? cap : used);   /* (fits but for the last padding) */
    tt_poke(&w->Control.len, ulen);
    return flags;
}
/* Windows control messages -> host ones into a stack buffer (overflowing to heap only if > stk_cap);
 * false for ones the stack does not take */
bool tt_ws2::ctl_from_win_buf(const WSAMSG_ *w, char *stk, size_t stk_cap, std::vector<char> &heap, const char **data_out, size_t *len_out)
{
    const char *p = w->Control.buf;
    size_t rem = p ? (size_t)w->Control.len : 0;
    if (rem && (uintptr_t)p + rem < (uintptr_t)p) return false;
    const char *end = p ? p + rem : p;
    size_t used = 0;
    bool on_heap = false;
    bool oom = false;
    auto add = [&](int level, int type, const void *d, size_t len) {
        size_t need = CMSG_SPACE(len);
        size_t cur = on_heap ? heap.size() : used;
        size_t next = 0;
        if (__builtin_add_overflow(cur, need, &next)) { oom = true; return; }
        char *dst;
        if (!on_heap && next <= stk_cap) {
            dst = stk + used;
            memset(dst, 0, need);
            used = next;
        } else {
            if (!tt::try_vec_grow(heap, next)) { oom = true; return; }
            if (!on_heap) { heap.assign(stk, stk + used); on_heap = true; }
            size_t at = heap.size();
            heap.resize(next, 0);
            dst = heap.data() + at;
        }
        cmsghdr *c = (cmsghdr *)dst;
        c->cmsg_len = CMSG_LEN(len); c->cmsg_level = level; c->cmsg_type = type;
        memcpy(CMSG_DATA(c), d, len);
    };
    while (p && (size_t)(end - p) >= WCM_HDR) {
        static_assert(WCM_HDR <= 16, "WCM_HDR");
        char hdr[16];
        if (!tt_peek_copy(hdr, p, WCM_HDR)) return false;
        SIZE_T cl; INT level, type;
        memcpy(&cl, hdr, sizeof cl); memcpy(&level, hdr + sizeof cl, 4); memcpy(&type, hdr + sizeof cl + 4, 4);
        if (cl < WCM_HDR || cl > (SIZE_T)(end - p)) return false;
        const char *d = p + WCM_HDR; size_t dl = cl - WCM_HDR;
        char dbuf[20] = {};
        size_t dtake = dl < sizeof(dbuf) ? dl : sizeof(dbuf);
        if (dtake && !tt_peek_copy(dbuf, d, dtake)) return false;
        int iv = 0; if (dl >= 4) memcpy(&iv, dbuf, 4);
        if (level == 0 && type == 19 && dl >= 8) { in_pktinfo pi = {}; memcpy(&pi.ipi_spec_dst, dbuf, 4); ULONG idx; memcpy(&idx, dbuf + 4, 4); pi.ipi_ifindex = (int)idx; add(IPPROTO_IP, IP_PKTINFO, &pi, sizeof pi); }
        else if (level == 41 && type == 19 && dl >= 20) { in6_pktinfo pi; memcpy(&pi.ipi6_addr, dbuf, 16); ULONG idx; memcpy(&idx, dbuf + 16, 4); pi.ipi6_ifindex = idx; add(IPPROTO_IPV6, IPV6_PKTINFO, &pi, sizeof pi); }
        else if (level == 0 && (type == 3 || type == 50) && dl >= 4) add(IPPROTO_IP, IP_TOS, &iv, 4);   /* IP_TOS, IP_ECN */
        else if (level == 41 && (type == 39 || type == 50) && dl >= 4) add(IPPROTO_IPV6, IPV6_TCLASS, &iv, 4);
        else if (level == 0 && type == 4 && dl >= 4) add(IPPROTO_IP, IP_TTL, &iv, 4);
        else if (level == 41 && type == 21 && dl >= 4) add(IPPROTO_IPV6, IPV6_HOPLIMIT, &iv, 4);
        else if (level == IPPROTO_UDP && type == WS_UDP_SEND_MSG_SIZE_ && dl >= 4) { uint16_t g = (uint16_t)iv; add(IPPROTO_UDP, UDP_SEGMENT_, &g, 2); }
        else return false;
        if (oom) return false;
        size_t step = wcm_align(cl);
        if (step < cl || step > (size_t)(end - p)) break;
        p += step;
    }
    *data_out = on_heap ? heap.data() : stk;
    *len_out = on_heap ? heap.size() : used;
    return true;
}
/* Windows control messages -> host ones; false for ones the stack does not take */
bool tt_ws2::ctl_from_win(const WSAMSG_ *w, std::vector<char> &out)
{
    alignas(16) char stk[256];
    const char *data = nullptr; size_t len = 0;
    if (!ctl_from_win_buf(w, stk, sizeof stk, out, &data, &len)) return false;
    if (len && data == stk) {
        if (!tt::try_vec_grow(out, len)) return false;
        out.assign(stk, stk + len);
    }
    return true;
}

/* close() of a socket fd. Linux waits out SO_LINGER {1,N>0} in close() even for a non-blocking fd;
 * Windows blocks only a blocking closesocket's own thread. Anywhere else (under s->m, on the reactor,
 * a non-blocking socket, TF_REUSE_SOCKET) linger goes off first and the kernel finishes the graceful
 * close in the background (bug: a lingering close under s->m stalled every thread and the reactor). */
void tt_ws2::close_sock_fd(int fd, bool may_block)
{
    if (fd < 0) return;
    /* Windows never blocks a new bind() without SO_REUSEADDR on a prior connection's TIME_WAIT.
     * Linux copies sk_reuse into tw_reuse at close(), so mark ONLY connected non-listening IPv4/IPv6
     * TCP sockets reusable here (never mutating listening, unbound, or UDP sockets shared across processes). */
    int stype = 0, dom = 0, listening = 0; socklen_t sl = sizeof stype;
    sockaddr_storage peer; socklen_t pl = sizeof peer;
    if (!getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &sl) && stype == SOCK_STREAM &&
        !getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &dom, &sl) && (dom == AF_INET || dom == AF_INET6) &&
        !getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &sl) && !listening &&
        !getpeername(fd, (sockaddr *)&peer, &pl)) {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    }
    if (!may_block || is_reactor_thread()) {
        linger lg = {}; socklen_t l = sizeof lg;
        if (!getsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, &l) && lg.l_onoff && lg.l_linger) {
            lg = {};
            setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
        }
    }
    un_fd_clear(fd);
    close(fd);
}
/* s->m held: the socket stops using fd. A call in flight (an sref taken before) still uses that
 * number, so it is closed only when the last sref drops; closing it now let a new descriptor take the
 * number and the call act on a foreign file (topic 81 review follow-up). sref::get raises inflight
 * before it reads the fd and sref_drop lowers it before it looks at nretired; this side publishes
 * the replacement fd and nretired before it reads inflight (all seq_cst), so either the call sees
 * the new state or this side sees the call. */
void tt_ws2::close_retired_locked(tt_sock *s)
{
    for (int fd : s->retired) close_sock_fd(fd, false);
    s->retired.clear();
    __atomic_store_n(&s->nretired, 0, __ATOMIC_SEQ_CST);
}
void tt_ws2::retire_fd_locked(tt_sock *s, int fd)
{
    if (fd < 0) return;
    if (!__atomic_load_n(&s->inflight, __ATOMIC_SEQ_CST)) { close_sock_fd(fd, false); return; }
    if (!tt::try_vec_grow(s->retired, s->retired.size() + 1u)) { close_sock_fd(fd, false); return; }
    s->retired.push_back(fd);
    __atomic_store_n(&s->nretired, (int)s->retired.size(), __ATOMIC_SEQ_CST);
    if (!__atomic_load_n(&s->inflight, __ATOMIC_SEQ_CST)) close_retired_locked(s);   /* the last sref dropped meanwhile */
}
/* a connect gives up after a time (syn_limit_locked), not after a count of SYN retries, of which the host's
 * tcp_syn_linear_timeouts makes another time (bug: 35 s, and TCP_MAXRT could not make it longer). No default TCP_USER_TIMEOUT: on Linux it also aborts a live peer's zero
 * window and overrides the keepalive probe count, where Windows keeps such connections. */
void tt_ws2::tcp_defaults(int fd)
{
    int syn = 20;
    setsockopt(fd, IPPROTO_TCP, TCP_SYNCNT, &syn, sizeof syn);
}
static int g_syn_limit = 21000;
static pthread_once_t g_syn_limit_once = PTHREAD_ONCE_INIT;
static void syn_limit_init(void)
{
    const char *h = getenv("TITANIA_TEST_HOOKS"), *t = getenv("TITANIA_TEST_CONNECT_LIMIT");
    g_syn_limit = h && *h == '1' && t ? atoi(t) : 21000;
}
/* a TCP connect under way ends after 21 s, or TCP_MAXRT when the program set it (run 24 q1440.dead.connect); connected: no limit */
void tt_ws2::syn_limit_locked(tt_sock *s, bool on)
{
    pthread_once(&g_syn_limit_once, syn_limit_init);
    const int limit = g_syn_limit;
    int v = 0; socklen_t n = sizeof v; const int fd = s->o->u.file.fd;
    if (on && (s->type != SOCK_STREAM || s->family == AF_UNIX || s->syn_limit || getsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &v, &n) || v)) return;
    v = on ? limit : 0;
    if (!setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &v, sizeof v)) s->syn_limit = on;
}
/* Windows: a ConnectEx socket reused by TF_REUSE_SOCKET stays bound, ConnectEx works on it again (an accepted one
 * stays unbound for AcceptEx). The old fd still holds the port, so both take SO_REUSEADDR for the bind; the new fd
 * gets the old fd's setting back. Best effort: when the address cannot be had the socket is unbound as before. */
static void rebind_connector(const tt_sock *s, int old, int nfd)
{
    sockaddr_storage la; socklen_t ll = sizeof la;
    int ra = 0, on = 1; socklen_t rl = sizeof ra;
    if (!s->ex_connector || (s->family != AF_INET && s->family != AF_INET6) || getsockname(old, (sockaddr *)&la, &ll) || getsockopt(old, SOL_SOCKET, SO_REUSEADDR, &ra, &rl)) return;
    setsockopt(old, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    setsockopt(nfd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    bind(nfd, (sockaddr *)&la, ll);
    setsockopt(nfd, SOL_SOCKET, SO_REUSEADDR, &ra, sizeof ra);
}
/* packets leave with Windows' DefaultTTL / hop limit 128 (Linux: 64): a peer sees what a Windows sender gives */
void tt_ws2::ttl_default(int fd, int family)
{
    int ttl = 128;
    if (family == AF_INET) setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl);
    else if (family == AF_INET6) setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl, sizeof ttl);
}
/* s->m held: the socket goes on with nfd; calls in flight keep the old one until they end */
static void swap_fd_locked(tt_sock *s, int nfd)
{
    int old = s->o->u.file.fd;
    if (s->in_epoll) { epoll_event e = {}; epoll_ctl(ep_fd, EPOLL_CTL_DEL, old, &e); s->in_epoll = false; s->armed = 0; s->fd_swapped = true; defer_release(s->o); }
    ev_et_remove_locked(s, old);
    udp_peek_drop_locked(s, old, false);
    __atomic_store_n(&s->bound_fd, -1, __ATOMIC_RELEASE);
    __atomic_store_n(&s->o->u.file.fd, nfd, __ATOMIC_SEQ_CST);
    if (s->notify) notify_refd_locked(s, old, nfd);
    abort_waiters_locked(s);   /* publish new fd before aborting waiters under wm */
    retire_fd_locked(s, old);
}
/* TF_REUSE_SOCKET (s->m held): the socket starts over unconnected, for AcceptEx or ConnectEx */
bool tt_ws2::reuse_locked(tt_sock *s)
{
    int nfd = socket(s->family, s->type | SOCK_CLOEXEC | SOCK_NONBLOCK, s->proto);
    if (nfd < 0) return false;
    int old = s->o->u.file.fd;
    if (s->family == AF_INET6) {
        int v6o = 1; socklen_t vl = sizeof v6o;
        if (old >= 0) (void)getsockopt(old, IPPROTO_IPV6, IPV6_V6ONLY, &v6o, &vl);
        setsockopt(nfd, IPPROTO_IPV6, IPV6_V6ONLY, &v6o, sizeof v6o);
    }
    if (s->type == SOCK_STREAM && s->proto == IPPROTO_TCP) tcp_defaults(nfd);
    ttl_default(nfd, s->family);
    rebind_connector(s, old, nfd);
    swap_fd_locked(s, nfd);
    s->rd_eof = s->eof_empty = s->dead = false; clear_connected_at(s);
    s->afd_mute = 0; s->peek_err = 0; s->connect_err = 0;
    __atomic_store_n(&s->so_broadcast, false, __ATOMIC_RELAXED); __atomic_store_n(&s->connected_bcast, false, __ATOMIC_RELAXED);   /* the new fd has it off */
    __atomic_store_n(&s->errs[4], 0, __ATOMIC_RELEASE);
    __atomic_store_n(&s->state, ST_FRESH, __ATOMIC_RELEASE);
    s->peer_len = 0;
    __atomic_store_n(&s->reset_err, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&s->ctx_stale, false, __ATOMIC_RELAXED);
    excl_bind_remove(s);
    if (s->accept_listener) { tt_object_release(s->accept_listener); s->accept_listener = nullptr; }
    if (s->deferred_reenable) {
        __atomic_store_n(&s->deferred_reenable, (LONG)0, __ATOMIC_RELEASE);
        if (s->ev) __atomic_sub_fetch(&s->ev->sock_ev_dirty, 1, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&s->quiet, false, __ATOMIC_RELAXED);
    __atomic_store_n(&s->enabled, (LONG)0x3FF, __ATOMIC_RELAXED);
    __atomic_store_n(&s->recorded, (LONG)0, __ATOMIC_RELAXED);
    __atomic_store_n(&s->wr_shut, false, __ATOMIC_RELAXED);
    __atomic_store_n(&s->rd_shut, false, __ATOMIC_RELAXED);
    s->oob_q.clear(); __atomic_store_n(&s->oob_q_len, 0u, __ATOMIC_RELEASE);
    s->oob_urg_in_skb = false; s->oob_urg_pos = 0; s->oob_ghost_offsets.clear();
    __atomic_store_n(&s->oob_inline, false, __ATOMIC_RELAXED);
    free(s->snd_buf); s->snd_buf = nullptr; s->snd_len = s->snd_off = 0;
    __atomic_store_n(&s->snd_buf_len, (size_t)0, __ATOMIC_RELEASE);
    s->snd_shut_pending = false;
    return true;
}
static int send_epipe_errno(tt_sock *s, int fd, int e);
static bool drain_snd_buf_locked(tt_sock *s, int fd);
/* TransmitFile/TransmitPackets: the segments in order, file ranges with sendfile; a datagram socket
 * sends each memory element as one datagram */
int tt_ws2::attempt_xmit(tt_sock *s, sock_op *op, DWORD *st)
{
    int fd = s->o->u.file.fd;
    if (s->snd_buf && !drain_snd_buf_locked(s, fd)) return 0;
    const size_t max_sf = is_reactor_thread() ? (64u << 10) : (1u << 20);
    size_t sf_sent = 0;
    while (op->seg < op->segs_n) {
        xmit_seg &x = op->segs_buf[op->seg];
        if (op->seg_done < x.len) {
            uint64_t left = x.len - op->seg_done;
            size_t cap = x.fd >= 0 ? (max_sf - sf_sent) : (1u << 30);
            size_t n = left > cap ? cap : (size_t)left;
            ssize_t r;
            if (x.fd >= 0) { off_t o = x.off + (off_t)op->seg_done; do r = sendfile(fd, x.fd, &o, n); while (r < 0 && errno == EINTR); }
            else {
                int more = s->type == SOCK_STREAM && op->seg + 1 < op->segs_n ? MSG_MORE : 0;
                iovec v = { (void *)(x.buf + op->seg_done), n };
                msghdr m = {}; m.msg_iov = &v; m.msg_iovlen = 1;
                r = sendmsg_user(fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT | more);
            }
            if (r < 0 && errno == EAGAIN) return 0;
            if (r < 0) { int e = send_epipe_errno(s, fd, errno); note_stream_rst(s, e); *st = errno_status(e); return 1; }
            if (r == 0 && x.fd >= 0) x.len = op->seg_done;   /* the file ended early */
            op->seg_done += (uint64_t)r; op->done += (size_t)r;
            if (x.fd >= 0) {
                sf_sent += (size_t)r;
                if (sf_sent >= max_sf && (op->seg_done < x.len || op->seg + 1 < op->segs_n)) {
                    if (op->seg_done >= x.len) { op->seg++; op->seg_done = 0; }
                    return 0;   /* yield reactor / s->m after sendfile slice */
                }
            }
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
bool tt_ws2::is_udp(const tt_sock *s) { return s->type == SOCK_DGRAM && (s->family == AF_INET || s->family == AF_INET6); }
/* one error-queue entry: ICMP(v6) port unreachable is Windows' reset, any other ICMP error one Windows
 * ignores, anything else a local error (the copy of what the failed call returned itself) */
static int udp_ee_class(int origin, int type, int code)
{
    if (origin == SO_EE_ORIGIN_ICMP) return type == 3 && code == 3 ? UE_RESET : UE_ICMP;
    if (origin == SO_EE_ORIGIN_ICMP6) return type == 1 && code == 4 ? UE_RESET : UE_ICMP;
    return UE_LOCAL;
}
/* drains the error queue and the socket error; match: the errno a call failed with (which of them it was) */
udp_errs tt_ws2::udp_errq_take(int fd, int match)
{
    int e = errno;
    udp_errs r = {};
    for (int i = 0; i < 256; i++) {
        alignas(cmsghdr) char c[256]; char b[1]; iovec v = { b, sizeof b };
        msghdr m = {}; m.msg_iov = &v; m.msg_iovlen = 1; m.msg_control = c; m.msg_controllen = sizeof c;
        ssize_t got;
        do got = recvmsg(fd, &m, MSG_ERRQUEUE | MSG_DONTWAIT); while (got < 0 && errno == EINTR);
        if (got < 0) break;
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
void tt_ws2::udp_note(tt_sock *s, int cls)
{
    if ((cls & UE_RESET) && __atomic_load_n(&s->udp_connreset, __ATOMIC_RELAXED)) __atomic_store_n(&s->udp_reset_pending, true, __ATOMIC_RELAXED);
}
void tt_ws2::udp_recverr(int fd, int family, bool on)
{
    int v = on;
    setsockopt(fd, IPPROTO_IP, IP_RECVERR, &v, sizeof v);   /* also IPv4-mapped traffic of an IPv6 socket */
    if (family == AF_INET6) setsockopt(fd, IPPROTO_IPV6, IPV6_RECVERR, &v, sizeof v);
    if (!on) udp_errq_take(fd, 0);
}
extern bool tt_iowake_kick(tt_thread *t);
extern void tt_iowake_drain(tt_thread *t);
static void wake_waiter(const sock_waiter *w)
{
    if (w->t) { tt_iowake_kick(w->t); return; }
    pid_t pid = getpid();
    for (int tries = 0; tries < 8; tries++) {
        if (syscall(SYS_tgkill, pid, w->tid, SIG_SOCKWAKE) == 0 || errno != EAGAIN) break;
        syscall(SYS_sched_yield);
    }
}
/* a send took the reset that receives wait for: the kernel wakes nobody for it any more. locked: s->m held */
static __attribute__((noinline, cold)) void udp_reset_wake(tt_sock *s, bool locked)
{
    const int err = errno;
    { tt::SysvScopedLock l(s->wm); for (sock_waiter *w = s->waiters; w; w = w->next) wake_waiter(w); }
    if (!locked) pthread_mutex_lock(&s->m);
    if (!s->closed && s->in_epoll && (s->armed & EPOLLIN)) {   /* the reactor looks after the queue: a datagram socket is writable (process) */
        epoll_event e = {}; e.data.ptr = s; e.events = s->armed | EPOLLOUT | EPOLLONESHOT;
        epoll_ctl(ep_fd, EPOLL_CTL_MOD, s->o->u.file.fd, &e);
    }
    if (!locked) pthread_mutex_unlock(&s->m);
    errno = err;
}
/* a send failed with err: true to send again (an ICMP error the call took, the datagram was not sent) */
static bool udp_icmp_send(tt_sock *s, int fd, int err, bool locked)
{
    if (!is_udp(s) || err == EAGAIN || err == EINTR) return false;
    udp_errs u = udp_errq_take(fd, err);
    const bool known = udp_readable_pending(s);
    udp_note(s, u.cls);
    if (!known && udp_readable_pending(s)) udp_reset_wake(s, locked);
    return err == ECONNREFUSED || (u.icmp_match && !u.local_match);
}
WINAPI __attribute__((noinline, cold)) bool tt_ws2::udp_icmp_send_ms(tt_sock *s, int fd, int err)
{
    return udp_icmp_send(s, fd, err, false);
}
/* before a receive: true with errno ECONNRESET when a reset is to be reported now */
static bool udp_icmp_recv_pending(tt_sock *s)
{
    if (s->type != SOCK_DGRAM) return false;
    if (!__atomic_load_n(&s->udp_reset_pending, __ATOMIC_RELAXED)) return false;
    if (!__atomic_exchange_n(&s->udp_reset_pending, false, __ATOMIC_ACQ_REL)) return false;
    errno = ECONNRESET;
    return true;
}
/* select, WSAPoll, a blocking wait or the reactor saw POLLERR without data on a UDP socket: drained;
 * true when a reset is to be reported (the socket is readable for it), false when it was nothing
 * (bug: with SIO_UDP_CONNRESET FALSE select said readable and the blocking recv that followed slept) */
bool tt_ws2::udp_poll_err(tt_sock *s, int fd)
{
    udp_note(s, udp_errq_take(fd, 0).cls);
    return __atomic_load_n(&s->udp_reset_pending, __ATOMIC_RELAXED);
}
bool tt_ws2::udp_readable_pending(const tt_sock *s)
{
    return __atomic_load_n(&s->udp_reset_pending, __ATOMIC_RELAXED);
}
/* a receive failed with err: 1 report ECONNRESET, 0 ignore it and receive again, -1 a real error */
static int udp_icmp_recv(tt_sock *s, int fd, int err)
{
    if (!is_udp(s) || err == EAGAIN || err == EINTR) return -1;
    udp_errs u = udp_errq_take(fd, err);   /* an ICMP error was taken (sk_err): its error-queue copy goes too */
    if (err == ECONNREFUSED || (u.cls & UE_RESET)) return __atomic_exchange_n(&s->udp_reset_pending, false, __ATOMIC_RELAXED) || __atomic_load_n(&s->udp_connreset, __ATOMIC_RELAXED);
    return u.icmp_match && !u.local_match ? 0 : -1;
}
WINAPI __attribute__((noinline, cold)) int tt_ws2::udp_icmp_recv_ms(tt_sock *s, int fd, int err)
{
    return udp_icmp_recv(s, fd, err);
}
void tt_ws2::snd_fast_wait_slow(uint32_t *p)
{
    int saved_e = errno;
    for (int i = 0; i < 32; i++) {
        if ((__atomic_load_n(p, __ATOMIC_ACQUIRE) & 1u) == 0) return;
        __builtin_ia32_pause();
    }
    for (;;) {
        uint32_t v = __atomic_load_n(p, __ATOMIC_ACQUIRE);
        if ((v & 1u) == 0) { errno = saved_e; return; }
        syscall(SYS_futex, p, FUTEX_WAIT_PRIVATE, v, nullptr, nullptr, 0);
    }
}
/* NTSTATUS a failed receive completes with: Windows ends a UDP receive the ICMP port unreachable reset with
 * STATUS_PORT_UNREACHABLE (Win32 1234, CPython's proactor checks it), WSAECONNRESET through status_wsa */
static DWORD recv_status(const tt_sock *s, int e) { return e == ECONNRESET && s->type == SOCK_DGRAM ? 0xC000023F : errno_status(e); }
/* Prepare msg_iov from [iov, iov + niov) skipping the first `skip` bytes.
 * Fast path (skip == 0): uses caller's iov directly with zero copying and no 64-entry truncation
 * (up to IOV_MAX = 1024). When skip > 0, skips fully-sent and leading 0-len entries without
 * underflowing iov_len - skip, falling back to heap only if > stk_cap entries remain. */
static void slice_iov(const iovec *iov, size_t niov, size_t skip, iovec *stk, size_t stk_cap,
                      std::vector<iovec> &heap, iovec **out_iov, size_t *out_n)
{
    if (!skip) {
        *out_iov = const_cast<iovec *>(iov);
        *out_n = niov;
        return;
    }
    size_t i = 0;
    while (i < niov && skip > 0 && skip >= iov[i].iov_len) {
        skip -= iov[i].iov_len;
        i++;
    }
    size_t rem = niov - i;
    iovec *dst = stk;
    if (rem > stk_cap) {
        heap.resize(rem);
        dst = heap.data();
    }
    size_t n = 0;
    for (; i < niov; i++) {
        dst[n].iov_base = (char *)iov[i].iov_base + skip;
        dst[n].iov_len = iov[i].iov_len - skip;
        skip = 0;
        n++;
    }
    *out_iov = dst;
    *out_n = n;
}
static inline int take_peek_err_locked(tt_sock *s)
{
    int pe = s->peek_err;
    if (pe) { s->peek_err = 0; note_stream_rst(s, pe); }
    return pe;
}
static inline int take_peek_err(tt_sock *s)
{
    if (!__builtin_expect(__atomic_load_n(&s->peek_err, __ATOMIC_RELAXED), 0)) return 0;
    pthread_mutex_lock(&s->m);
    int pe = s->peek_err;
    if (pe) { s->peek_err = 0; note_stream_rst(s, pe); }
    pthread_mutex_unlock(&s->m);
    return pe;
}
static void reenable_locked(tt_sock *s, LONG bits, bool consumed, bool call_update);
static void save_peer_locked(tt_sock *s);
static void post_connected(tt_sock *s);
static bool complete_connecting_locked(tt_sock *s, std::vector<afd_poll *> *afd_done = nullptr)
{
    if (s->type != SOCK_STREAM || s->state != ST_CONNECTING) return false;
    mark_connected_at(s);
    __atomic_store_n(&s->state, ST_CONNECTED, __ATOMIC_RELEASE);
    save_peer_locked(s);
    s->afd_mute = 0;
    post_connected(s);
    if (afd_done) {
        if (s->afd_polls) afd_ready(s, 0, *afd_done);
        update_interest(s);
    }
    return true;
}

static int send_epipe_errno(tt_sock *s, int fd, int e)
{
    if (e != EPIPE) return e;
    if (__atomic_load_n(&s->wr_shut, __ATOMIC_RELAXED)) return ESHUTDOWN;
    if (s->type == SOCK_STREAM && __atomic_load_n(&s->reset_err, __ATOMIC_ACQUIRE) == ECONNABORTED) return ECONNABORTED;   /* abort_conn_locked (sweep216 badpage_*: own_send) */
    if (s->type == SOCK_STREAM && __atomic_load_n(&s->state, __ATOMIC_RELAXED) != ST_CONNECTED) {
        sockaddr_storage ss; socklen_t sl = sizeof ss;
        if (getpeername(fd, (sockaddr *)&ss, &sl)) return ENOTCONN;
    }
    return EPIPE;
}
bool tt_ws2::oob_drain_kernel_locked(tt_sock *s, int fd)
{
    if (s->type != SOCK_STREAM || __atomic_load_n(&s->oob_inline, __ATOMIC_ACQUIRE) || fd < 0) return false;
    bool got_any = false;
    for (int lim = 0; lim < 16; lim++) {
        pollfd pf = { fd, POLLPRI, 0 };
        if (poll(&pf, 1, 0) <= 0 || !(pf.revents & POLLPRI)) break;
        bool need_ghost = (s->oob_urg_in_skb && s->oob_urg_pos > 0);
        if (!s->oob_q.p) {
            if (!tt::try_alloc_probe(sizeof(std::deque<uint8_t>) + 1024u)) break;
            s->oob_q.p.reset(new (std::nothrow) std::deque<uint8_t>());
            if (!s->oob_q.p) break;
        }
        if (need_ghost && !s->oob_ghost_offsets.p) {
            if (!tt::try_alloc_probe(sizeof(std::deque<size_t>) + 1024u)) break;
            s->oob_ghost_offsets.p.reset(new (std::nothrow) std::deque<size_t>());
            if (!s->oob_ghost_offsets.p) break;
        }
        size_t need_q = 0, need_g = 0, need_total = 0;
        if (!tt::deque_push_probe_bytes(*s->oob_q.p, 1u, &need_q) ||
            (need_ghost && !tt::deque_push_probe_bytes(*s->oob_ghost_offsets.p, 1u, &need_g)) ||
            !tt::checked_add(need_q, need_g, &need_total) ||
            !tt::try_alloc_probe(need_total))
            break;
        char ob = 0;
        ssize_t rr;
        do { rr = recv(fd, &ob, 1, MSG_OOB | MSG_DONTWAIT); } while (rr < 0 && errno == EINTR);
        if (rr != 1) break;
        if (need_ghost) {
            /* Linux overwrote its single urg_seq slot while unread normal bytes preceded the prior
             * drained urgent byte, turning it into a ghost normal byte at offset oob_urg_pos;
             * record it so FIONREAD and normal recv skip it. (When oob_urg_pos == 0 Linux already
             * advanced copied_seq past it.) */
            s->oob_ghost_offsets.p->push_back((size_t)s->oob_urg_pos);
        }
        int av = 0;
        if (ioctl(fd, FIONREAD, &av) < 0 || av < 0) av = 0;
        size_t ng = s->oob_ghost_offsets.size();
        s->oob_urg_pos = (av > (int)ng) ? (av - (int)ng) : 0;
        s->oob_urg_in_skb = true;
        __atomic_store_n(&s->oob_consumed, true, __ATOMIC_RELEASE);
        s->oob_q.p->push_back((uint8_t)ob);
        __atomic_store_n(&s->oob_q_len, (uint32_t)s->oob_q.size(), __ATOMIC_RELEASE);
        got_any = true;
    }
    return got_any;
}
static void stash_oob_locked(tt_sock *s, int fd)
{
    /* only on a socket that deals with urgent data at all: an extra poll per TCP receive otherwise */
    if (s->type != SOCK_STREAM || (!__atomic_load_n(&s->oob_used, __ATOMIC_RELAXED) && !(s->mask & WS_FD_OOB))) return;
    oob_drain_kernel_locked(s, fd);
}
static ssize_t take_oob_locked(tt_sock *s, const iovec *iov, size_t niov, bool peek)
{
    if (s->oob_q.empty()) return -1;
    unsigned char ob = s->oob_q.front();
    ssize_t n = 0;
    for (size_t i = 0; i < niov; i++) {
        if (iov[i].iov_len > 0) {
            if (!iov[i].iov_base || !tt_poke_copy(iov[i].iov_base, &ob, 1)) return -2;
            n = 1;
            break;
        }
    }
    if (!peek && n > 0) {
        s->oob_q.pop_front();
        __atomic_store_n(&s->oob_q_len, (uint32_t)s->oob_q.size(), __ATOMIC_RELEASE);
    }
    return n;
}
/* s->m held: skip ghost urgent bytes at offset 0 and return next ghost offset cap (0 = none) */
static size_t oob_skip_leading_ghosts_locked(tt_sock *s, int fd)
{
    while (!s->oob_ghost_offsets.empty() && s->oob_ghost_offsets.front() == 0) {
        char skip_b;
        ssize_t rr;
        do { rr = recv(fd, &skip_b, 1, MSG_DONTWAIT); } while (rr < 0 && errno == EINTR);
        if (rr != 1) break;
        s->oob_ghost_offsets.pop_front();
    }
    return s->oob_ghost_offsets.empty() ? 0 : s->oob_ghost_offsets.front();
}
/* s->m held: advance ghost offsets and urgent position after consuming n normal bytes */
static void oob_advance_after_recv_locked(tt_sock *s, int fd, size_t n)
{
    for (size_t &goff : s->oob_ghost_offsets) goff = (goff > n) ? (goff - n) : 0;
    oob_skip_leading_ghosts_locked(s, fd);
    if (s->oob_urg_in_skb) {
        if ((int64_t)n >= s->oob_urg_pos) { s->oob_urg_pos = 0; s->oob_urg_in_skb = false; }
        else s->oob_urg_pos -= (int)n;
    }
}
static bool cap_iov_for_ghost(iovec *iov, size_t &niov, size_t ghost_cap, size_t &saved_idx, size_t &saved_len, size_t &saved_niov)
{
    if (!ghost_cap) return false;
    size_t acc = 0;
    for (size_t i = 0; i < niov; i++) {
        if (acc + iov[i].iov_len > ghost_cap) {
            saved_idx = i; saved_len = iov[i].iov_len; saved_niov = niov;
            iov[i].iov_len = ghost_cap - acc;
            niov = i + 1;
            return true;
        }
        acc += iov[i].iov_len;
    }
    return false;
}
/* s->m held: drain non-blocking TCP send tail buffer; returns true when buffer is completely empty.
 * Cap at 64 MiB (Win11 AFD buffers a single 50 MiB send() in Wine sock.c:14701). */
static constexpr size_t SND_BUF_MAX = 64u << 20;
static bool drain_snd_buf_locked(tt_sock *s, int fd)
{
    auto over = [&] {
        if (!__atomic_load_n(&s->dup_other_proc, __ATOMIC_ACQUIRE)) setsockopt(fd, SOL_SOCKET, SO_LINGER, &s->snd_linger, sizeof s->snd_linger);
        free(s->snd_buf); s->snd_buf = nullptr; s->snd_len = s->snd_off = 0;
        __atomic_store_n(&s->snd_buf_len, (size_t)0, __ATOMIC_RELEASE);
    };
    while (s->snd_off < s->snd_len) {
        size_t rem = s->snd_len - s->snd_off;
        ssize_t k = send(fd, s->snd_buf + s->snd_off, rem, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (k > 0) {
            s->snd_off += (size_t)k;
            __atomic_store_n(&s->snd_buf_len, s->snd_len - s->snd_off, __ATOMIC_RELEASE);
            continue;
        }
        if (k < 0 && errno == EINTR) continue;
        if (k < 0 && errno == EAGAIN) return false;
        /* Fatal peer error/reset: discard tail buffer and note error */
        if (k < 0) note_stream_rst(s, send_epipe_errno(s, fd, errno));
        over();
        s->snd_shut_pending = false;
        return true;
    }
    over();
    if (s->snd_shut_pending && s->wq.empty()) {
        s->snd_shut_pending = false;
        shutdown(fd, SHUT_WR);
    }
    return true;
}
/* one attempt: 0 not ready, 1 finished (*st set), 2 moved to another socket's queue */
static int stream_eof_err_locked(tt_sock *s, ssize_t r, int e)
{
    if (r == 0 || (r < 0 && e == ENOTCONN)) {
        if (int pe = take_peek_err_locked(s)) return pe;
        if (r == 0 && s->type == SOCK_STREAM)
            if (int re = __atomic_load_n(&s->reset_err, __ATOMIC_ACQUIRE)) return re;
    }
    return 0;
}
/* at_once: the call itself, not a receive that was queued before */
static int attempt(tt_sock *s, sock_op *op, DWORD *st, bool at_once = false)
{
    int fd = s->o->u.file.fd;
    switch (op->kind) {
    case OP_RECV: {
        if (s->type == SOCK_STREAM && op->total == 0) {
            /* Windows 0-byte overlapped TCP WSARecv (Chromium/Node.js/libuv readiness wait): Linux
             * recvmsg() with 0 total bytes returns 0 immediately even on an idle connected socket.
             * Probe readability/EOF/error with MSG_PEEK | MSG_DONTWAIT without consuming data. */
            char peek;
            ssize_t r;
            do r = recv(fd, &peek, 1, (op->flags & MSG_OOB) | MSG_PEEK | MSG_DONTWAIT); while (r < 0 && errno == EINTR);
            if (int pe = stream_eof_err_locked(s, r, errno)) { *st = errno_status(pe); return 1; }
            if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                reenable_locked(s, WS_FD_READ | WS_FD_OOB, false, false);
                return 0;
            }
            if (r < 0) { int e = errno; note_stream_rst(s, e); *st = errno_status(e); return 1; }
            reenable_locked(s, WS_FD_READ | WS_FD_OOB, false, false);
            complete_connecting_locked(s);
            op->done = 0;
            if (op->msg) tt_poke(&op->msg->dwFlags, (ULONG)0);
            *st = 0;
            return 1;
        }
        if ((op->flags & MSG_OOB) && s->type == SOCK_STREAM) {
            __atomic_store_n(&s->oob_used, true, __ATOMIC_RELAXED);
            ssize_t ob = take_oob_locked(s, op->iov_data(), op->iov_size(), (op->flags & MSG_PEEK) != 0);
            if (ob == -2) { *st = 0xC0000005u; return 1; }
            if (ob >= 0) {
                if (s->notify && !(op->flags & MSG_PEEK) && s->type == SOCK_STREAM) tt_ws2_notify_on_recv(s, fd, true);
        reenable_locked(s, WS_FD_READ | WS_FD_OOB, !(op->flags & MSG_PEEK), false);
                op->done = (size_t)ob;
                if (op->msg) tt_poke(&op->msg->dwFlags, (ULONG)0);
                *st = 0;
                return 1;
            }
        } else if (s->type == SOCK_STREAM && __atomic_load_n(&s->oob_inline, __ATOMIC_ACQUIRE) && !s->oob_q.empty()) {
            ssize_t ob = take_oob_locked(s, op->iov_data(), op->iov_size(), (op->flags & MSG_PEEK) != 0);
            if (ob == -2) { *st = 0xC0000005u; return 1; }
            if (ob >= 0) {
                if (s->notify && !(op->flags & MSG_PEEK) && s->type == SOCK_STREAM) tt_ws2_notify_on_recv(s, fd, true);
        reenable_locked(s, WS_FD_READ | WS_FD_OOB, !(op->flags & MSG_PEEK), false);
                op->done = (size_t)ob;
                if (op->msg) tt_poke(&op->msg->dwFlags, (ULONG)0);
                *st = 0;
                return 1;
            }
        }
        if (s->type == SOCK_STREAM && (op->flags & MSG_WAITALL) && !(op->flags & (MSG_PEEK | MSG_OOB)) && op->total > 0) {
            stash_oob_locked(s, fd);
            bool oob_track = __atomic_load_n(&s->oob_used, __ATOMIC_RELAXED) || !s->oob_ghost_offsets.empty() || s->oob_urg_in_skb;
            for (;;) {
                size_t ghost_cap = oob_track ? oob_skip_leading_ghosts_locked(s, fd) : 0;
                iovec v[64]; std::vector<iovec> vheap; iovec *vp = nullptr; size_t vn = 0;
                slice_iov(op->iov_data(), op->iov_size(), op->done, v, 64, vheap, &vp, &vn);
                size_t si = 0, sl = 0, sn = vn;
                bool restore_iov = cap_iov_for_ghost(vp, vn, ghost_cap, si, sl, sn);
                msghdr m = {}; m.msg_iov = vp; m.msg_iovlen = iov_cap(vn);
                ssize_t r;
                r = recv_user(s, fd, &m, (op->flags & ~MSG_WAITALL) | MSG_DONTWAIT, false, true);
                if (restore_iov) vp[si].iov_len = sl;
                if (r > 0) {
                    if (oob_track) oob_advance_after_recv_locked(s, fd, (size_t)r);
                    complete_connecting_locked(s);
                    op->done += (size_t)r;
                    if (op->done >= op->total) {
                        if (s->notify) tt_ws2_notify_on_recv(s, fd, true);
                        reenable_locked(s, WS_FD_READ | WS_FD_OOB, true, false);
                        *st = 0;
                        return 1;
                    }
                    continue;
                }
                if (r == 0) {
                    if (!op->done) { if (int pe = stream_eof_err_locked(s, 0, 0)) { *st = errno_status(pe); return 1; } }
                    reenable_locked(s, WS_FD_READ | WS_FD_OOB, true, false);
                    *st = 0;
                    return 1;
                }
                if (errno == EAGAIN) {
                    reenable_locked(s, WS_FD_READ | WS_FD_OOB, false, false);
                    return 0;
                }
                int e = errno; note_stream_rst(s, e);
                if (op->done) {
                    reenable_locked(s, WS_FD_READ | WS_FD_OOB, true, false);
                    *st = 0;
                    return 1;
                }
                *st = errno_status(e);
                return 1;
            }
        }
        if (s->type == SOCK_STREAM && !(op->flags & (MSG_OOB | MSG_PEEK))) stash_oob_locked(s, fd);
        bool oob_track = s->type == SOCK_STREAM && !(op->flags & (MSG_OOB | MSG_PEEK)) &&
                         (__atomic_load_n(&s->oob_used, __ATOMIC_RELAXED) || !s->oob_ghost_offsets.empty() || s->oob_urg_in_skb);
        size_t ghost_cap = oob_track ? oob_skip_leading_ghosts_locked(s, fd) : 0;
        msghdr m = {}; sockaddr_storage ss; alignas(16) char cbuf[512];
        size_t vn = op->iov_size(), si = 0, sl = 0, sn = vn;
        bool restore_iov = cap_iov_for_ghost(op->iov_data(), vn, ghost_cap, si, sl, sn);
        m.msg_iov = op->iov_data();
        m.msg_iovlen = (s->type == SOCK_STREAM) ? iov_cap(vn) : vn;
        if (op->from) { m.msg_name = &ss; m.msg_namelen = sizeof ss; }
        if (op->msg) { m.msg_control = cbuf; m.msg_controllen = sizeof cbuf; }
        ssize_t r;
        if (udp_icmp_recv_pending(s)) {
            if (restore_iov) op->iov_data()[si].iov_len = sl;
            int pe = errno;
            reenable_locked(s, WS_FD_READ | WS_FD_OOB, true, false);
            *st = recv_status(s, pe);
            return 1;
        }
        for (;;) {
            if (s->type != SOCK_STREAM && m.msg_iovlen > TT_IOV_MAX)
                r = recv_dgram_coalesce(s, fd, &m, (op->flags & ~MSG_WAITALL) | MSG_DONTWAIT, at_once && !(op->flags & MSG_WAITALL), true);
            else
                r = recv_user(s, fd, &m, (op->flags & ~MSG_WAITALL) | MSG_DONTWAIT, at_once && !(op->flags & MSG_WAITALL), true);
            if (__builtin_expect(r < 0 && errno == EFAULT, 0) && !at_once && !(op->flags & (MSG_PEEK | MSG_WAITALL | MSG_OOB)))
                r = recv_lost_pages(s, fd, &m, op->flags | MSG_DONTWAIT);
            if (r >= 0) break;
            int u = udp_icmp_recv(s, fd, errno);
            if (u == 1) errno = ECONNRESET;
            if (u) break;
        }
        if (restore_iov) op->iov_data()[si].iov_len = sl;
        if (r > 0 && oob_track) oob_advance_after_recv_locked(s, fd, (size_t)r);
        if (int pe = stream_eof_err_locked(s, r, errno)) { *st = errno_status(pe); return 1; }
        if (r < 0 && errno == EAGAIN) {
            reenable_locked(s, WS_FD_READ | WS_FD_OOB, false, false);
            return 0;
        }
        if (r < 0) {
            int e = errno;
            note_stream_rst(s, e);
            if (e == ECONNRESET && is_udp(s)) reenable_locked(s, WS_FD_READ | WS_FD_OOB, true, false);
            *st = recv_status(s, e);
            return 1;
        }
        if (s->notify && !(op->flags & MSG_PEEK) && s->type == SOCK_STREAM) tt_ws2_notify_on_recv(s, fd, true);
        reenable_locked(s, WS_FD_READ | WS_FD_OOB, !(op->flags & MSG_PEEK), false);
        complete_connecting_locked(s);
        op->done = (size_t)r;
        if (op->from && op->fromlen) addr_out(&ss, m.msg_namelen, op->from, op->fromlen);
        bool trunc = (m.msg_flags & MSG_TRUNC) && s->type != SOCK_STREAM;
        bool ctrunc = false;
        if (op->msg) {
            ULONG wf = ctl_to_win(s, &m, op->msg) | (trunc ? WMSG_TRUNC : 0);
            tt_poke(&op->msg->dwFlags, wf);
            ctrunc = (wf & WMSG_CTRUNC) != 0;
        }
        *st = (trunc || ctrunc) ? S_BUFFER_OVERFLOW : 0;
        if (trunc && !op->total) op->late = true;   /* Win11 26100 sweep162 arrays_overlapped: 0-byte UDP truncation pends via submit() */
        return 1;
    }
    case OP_XMIT: return attempt_xmit(s, op, st);
    case OP_CONNECT: {
        if (op->connect_retry) return 0;
        if (s->state == ST_CONNECTING) {
            pollfd p = { fd, POLLOUT, 0 };
            if (poll(&p, 1, 0) <= 0) return 0;
        }
        int err = connect_result_locked(s);
        if (err) { *st = errno_status(err); return 1; }
        __atomic_store_n(&s->ctx_stale, true, __ATOMIC_RELAXED); s->ex_connector = true;
        op->kind = OP_SEND;
        if (!op->total) { *st = 0; return 1; }
    }
    [[fallthrough]];
    case OP_SEND:
        if (s->snd_buf && !drain_snd_buf_locked(s, fd)) return 0;
        for (;;) {
            iovec v[64]; std::vector<iovec> vheap; iovec *vp = nullptr; size_t vn = 0;
            slice_iov(op->iov_data(), op->iov_size(), op->done, v, 64, vheap, &vp, &vn);
            msghdr m = {}; m.msg_iov = vp; m.msg_iovlen = (s->type == SOCK_STREAM) ? iov_cap(vn) : vn;
            if (op->tolen) { m.msg_name = &op->to; m.msg_namelen = op->tolen; }
            if (op->ctl_len) { m.msg_control = op->ctl_buf; m.msg_controllen = op->ctl_len; }
            ssize_t r;
            do {
                if (s->type != SOCK_STREAM && vn > TT_IOV_MAX)
                    r = sendmsg_dgram_coalesce(fd, vp, vn, &m, MSG_NOSIGNAL | MSG_DONTWAIT | (op->flags & MSG_OOB), s, true);
                else
                    r = sendmsg_user(fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT | (op->flags & MSG_OOB));
            } while (r < 0 && udp_icmp_send(s, fd, errno, true));
            if (r < 0 && errno == EAGAIN) { reenable_locked(s, WS_FD_WRITE, true, false); return 0; }
            if (r < 0) {   /* a datagram too big: STATUS_INVALID_BUFFER_SIZE, not the receive side's BUFFER_OVERFLOW warning */
                int e = send_epipe_errno(s, fd, errno); note_stream_rst(s, e);
                *st = e == EMSGSIZE ? 0xC0000206 : errno_status(e);
                return 1;
            }
            if (s->type == SOCK_DGRAM) mark_bound(s, fd);
            else complete_connecting_locked(s);
            op->done += (size_t)r;
            if (op->done >= op->total || s->type != SOCK_STREAM) { *st = 0; return 1; }   /* stream sends complete when all is sent */
        }
    case OP_ACCEPT: {
        iovec first = { op->abuf, op->rlen };
        msghdr fm = {}; fm.msg_iov = &first; fm.msg_iovlen = 1;
        if (op->accepted) {   /* AcceptEx's first data, on the accepted socket */
            ssize_t r = recvmsg_no_ww(fd, &fm, MSG_DONTWAIT);
            if (r < 0 && errno == EAGAIN) return 0;
            if (r < 0) { int e = send_epipe_errno(s, fd, errno); note_stream_rst(s, e); *st = errno_status(e); return 1; }
            op->done = (size_t)r; *st = 0;
            return 1;
        }
        sockaddr_storage peer = {}, local = {}; socklen_t pl = sizeof peer, ll = sizeof local;
        int nfd = -1;
        DWORD need_addr = s->family == AF_INET6 ? 28u : 16u;
        bool bad_llen = op->llen && op->llen < need_addr + 16;
        if (bad_llen) {
            bool ready = __atomic_load_n(&s->deferred_fd, __ATOMIC_ACQUIRE) >= 0;
            if (!ready) { pollfd pf = { fd, POLLIN, 0 }; ready = poll(&pf, 1, 0) > 0 && (pf.revents & POLLIN); }
            if (!ready) return 0;
            *st = 0xC0000023u;   /* STATUS_BUFFER_TOO_SMALL: leave connection queued for accept() */
            return 1;
        }
        if (__builtin_expect(__atomic_load_n(&s->deferred_fd, __ATOMIC_RELAXED) >= 0, 0)) {   /* a connection WSAAccept deferred is the first in line */
            nfd = __atomic_exchange_n(&s->deferred_fd, -1, __ATOMIC_ACQ_REL);
            if (nfd >= 0 && getpeername(nfd, (sockaddr *)&peer, &pl)) { close(nfd); nfd = -1; pl = sizeof peer; }   /* it went away meanwhile */
            op->late = nfd >= 0;   /* Windows: this AcceptEx is pending first and completes then (observed) */
        }
        if (nfd < 0) do nfd = accept4(fd, (sockaddr *)&peer, &pl, SOCK_CLOEXEC | SOCK_NONBLOCK); while (nfd < 0 && errno == EINTR);
        if (nfd < 0 && (errno == EAGAIN || errno == ECONNABORTED)) return 0;
        if (nfd < 0) { *st = errno_status(errno); return 1; }
        getsockname(nfd, (sockaddr *)&local, &ll);
        tt_sock *as = op->acc->u.file.sock;
        pthread_mutex_lock(&as->m);
        if (as->closed || as->state != ST_FRESH) {
            DWORD err = as->closed ? S_CANCELLED : 0xC000000Du;   /* WSA_OPERATION_ABORTED / WSAEINVAL */
            pthread_mutex_unlock(&as->m);
            close(nfd);
            *st = err;
            return 1;
        }
        int old = op->acc->u.file.fd;
        if (as->in_epoll) { epoll_event e = {}; epoll_ctl(ep_fd, EPOLL_CTL_DEL, old, &e); as->in_epoll = false; as->armed = 0; as->fd_swapped = true; defer_release(as->o); }
        ev_et_remove_locked(as, old);
        __atomic_store_n(&as->bound_fd, nfd, __ATOMIC_RELEASE);
        __atomic_store_n(&op->acc->u.file.fd, nfd, __ATOMIC_SEQ_CST);   /* the accept socket was never connected: it takes over the new connection */
        if (as->notify) notify_refd_locked(as, old, nfd);
        abort_waiters_locked(as);
        retire_fd_locked(as, old);
        mark_connected_at(as); __atomic_store_n(&as->state, ST_CONNECTED, __ATOMIC_RELEASE);
        as->peer = peer; as->peer_len = pl;
        __atomic_store_n(&as->ctx_stale, true, __ATOMIC_RELAXED); as->ex_connector = false;
        as->afd_mute = 0;
        as->family = s->family; as->type = s->type; as->proto = s->proto;
        if (s->family == AF_UNIX) {
            un_name_inherit(as, s);   /* its local name: the listener's */
            if (pl <= (socklen_t)offsetof(sockaddr_un, sun_path)) { peer.ss_family = AF_UNIX; pl = (socklen_t)offsetof(sockaddr_un, sun_path) + 2; }
        }
        put_addr_block(op->abuf + op->rlen, op->llen, &local, ll, &s->un_name);
        put_addr_block(op->abuf + op->rlen + op->llen, op->rmlen, &peer, pl);
        op->accepted = true;
        reenable_locked(s, WS_FD_ACCEPT, true, true);
        if (!op->rlen) { update_interest(as); pthread_mutex_unlock(&as->m); *st = 0; return 1; }
        ssize_t r = recvmsg_no_ww(nfd, &fm, MSG_DONTWAIT);
        if (r >= 0) { update_interest(as); pthread_mutex_unlock(&as->m); op->done = (size_t)r; *st = 0; return 1; }
        if (errno != EAGAIN) { int e = errno; update_interest(as); pthread_mutex_unlock(&as->m); *st = errno_status(e); return 1; }
        if (!tt::try_vec_grow(s->accepted_ops, s->accepted_ops.size() + 1)) {
            pthread_mutex_unlock(&as->m);
            *st = errno_status(ENOBUFS);
            return 1;
        }
        op->tracked = true;
        s->accepted_ops.push_back(op);
        if (!as->rq.push_back(op)) {
            s->accepted_ops.pop_back(); op->tracked = false;
            pthread_mutex_unlock(&as->m);
            *st = errno_status(ENOBUFS);
            return 1;
        }
        __atomic_store_n(&as->rq_len, (uint32_t)as->rq.size(), __ATOMIC_RELEASE);
        if (int err = update_interest(as)) {   /* nothing would wake the receive: complete with the error */
            as->rq.pop_back(); s->accepted_ops.pop_back(); op->tracked = false;
            qlen_store_wake(as, &as->rq_len, &as->rq_waiting, (uint32_t)as->rq.size());
            pthread_mutex_unlock(&as->m);
            *st = errno_status(err);
            return 1;
        }
        pthread_mutex_unlock(&as->m);
        return 2;
    }
    }
    return 0;
}
static void run_queue(tt_sock *s, LazyDeque<sock_op *> &q, uint32_t *qlen, uint32_t *waiters, std::vector<done_op> &out)
{
    while (!q.empty()) {
        sock_op *op = q.front(); DWORD st = 0;
        int a = attempt(s, op, &st);
        if (a == 0) break;
        q.pop_front();
        qlen_store_wake(s, qlen, waiters, (uint32_t)q.size());
        if (a == 1) out.push_back({ op, st });
    }
}
/* s->m held (so a later WSAAsyncSelect/closesocket sees no new messages): one message per network
 * event, in the order Windows posts them; a destroyed window just loses them, as PostMessage fails */
static void post_select_messages(tt_sock *s, LONG f)
{
    static const LONG order[] = { WS_FD_CONNECT, WS_FD_ACCEPT, WS_FD_OOB, WS_FD_READ, WS_FD_WRITE, WS_FD_CLOSE };
    for (LONG bit : order) {
        if (!(f & bit)) continue;
        int err = s->errs[__builtin_ctz((unsigned)bit)];
        post_msg(s->hwnd, s->wmsg, (WPARAM)s->wparam, (LPARAM)(ULONG)((bit & 0xFFFF) | ((ULONG)(err & 0xFFFF) << 16)));
    }
}
/* s->m held: network events happened. Returns the ones that were new (not reported yet). */
LONG tt_ws2::post_events(tt_sock *s, LONG fire)
{
    LONG f = fire & s->enabled;
    if (!f) return 0;
    __atomic_store_n(&s->enabled, s->enabled & ~f, __ATOMIC_RELAXED);
    if (s->hwnd) { if (f & s->mask) post_select_messages(s, f & s->mask); }
    else {
        __atomic_store_n(&s->recorded, s->recorded | f, __ATOMIC_RELAXED);
        if (s->in_ev_et && (f & (WS_FD_READ | WS_FD_ACCEPT))) s->ev_last_in = ev_in_level(s, s->o->u.file.fd);
        if (s->ev && (f & s->mask)) signal_event(s->ev);
    }
    return f;
}
/* s->m held: the connection is up (FD_CONNECT and FD_WRITE, also for a socket nothing selects yet:
 * WSAEventSelect reports them later, as on Windows) */
static void post_connected(tt_sock *s)
{
    __atomic_store_n(&s->errs[4], 0, __ATOMIC_RELEASE); s->connect_err = 0; s->errs[1] = 0;
    post_events(s, (s->type == SOCK_DGRAM && s->hwnd) ? WS_FD_WRITE : (WS_FD_CONNECT | WS_FD_WRITE));
}
namespace tt_ws2 { void afd_ready_ex(tt_sock *s, uint32_t ev, bool rq_ran, std::vector<afd_poll *> &out); }
/* s->m held: readiness from epoll */
static void process(tt_sock *s, uint32_t e, std::vector<done_op> &out, std::vector<afd_poll *> &pout, afd_poll *&pfailed)
{
    if (s->fd_swapped) {
        s->fd_swapped = false;
        s->armed = 0;
        if (int err = update_interest(s)) arm_failed_locked(s, err, out, pfailed);
        return;
    }
    int fd = s->o->u.file.fd;
    if ((e & EPOLLERR) && is_udp(s)) { e &= ~(uint32_t)EPOLLERR; if (udp_poll_err(s, fd)) e |= EPOLLIN; }   /* drained: a reset to report, or no event (and no reason to go quiet) */
    if ((e & EPOLLOUT) && s->type == SOCK_DGRAM) { if (udp_readable_pending(s)) e |= EPOLLIN; e &= s->armed | ~(uint32_t)EPOLLOUT; }   /* (udp_reset_wake) */
    bool was_connecting = s->state == ST_CONNECTING;
    bool had_accept_op = (s->state == ST_LISTENING && !s->rq.empty());
    bool rq_ran = (e & (EPOLLIN | EPOLLPRI | EPOLLRDHUP | EPOLLERR | EPOLLHUP)) && !s->rq.empty();
    if (rq_ran) run_queue(s, s->rq, &s->rq_len, &s->rq_waiting, out);
    bool snd_drained = true;
    if ((e & EPOLLOUT) && s->snd_buf) snd_drained = drain_snd_buf_locked(s, fd);
    if ((e & (EPOLLOUT | EPOLLERR | EPOLLHUP)) && (snd_drained || (e & (EPOLLERR | EPOLLHUP)))) {
        run_queue(s, s->wq, &s->wq_len, &s->wq_waiting, out);
        if (s->snd_shut_pending && !s->snd_buf && s->wq.empty()) {
            s->snd_shut_pending = false;
            shutdown(fd, SHUT_WR);
        }
    }
    const bool sel = selected(s);
    LONG fire = 0;
    bool peek_eagain = false;
    if (s->state == ST_CONNECTING && !connect_retrying_locked(s)) {
        if (e & (EPOLLOUT | EPOLLERR | EPOLLHUP)) {
            pollfd pf = { fd, POLLOUT | POLLERR | POLLHUP, 0 };
            if (poll(&pf, 1, 0) > 0 && (pf.revents & (POLLOUT | POLLERR | POLLHUP))) {
                int err = connect_result_locked(s);
                fire |= WS_FD_CONNECT;
                if (__builtin_expect(tt_debug, 0)) {
                    static unsigned conn_done_n[64];
                    if (tt_trace_budget(&conn_done_n[(unsigned)err % 64u], "winsock connected"))
                        TT_TRACE("socket fd %d: connected (error %d), mask %#x enabled %#x ev %p\n", fd, err, (unsigned)s->mask, (unsigned)s->enabled, (void *)s->ev);
                }
                if (!err) fire |= WS_FD_WRITE;
            }
        }
    } else if (s->state == ST_LISTENING) {
        if (sel && (e & EPOLLIN)) {
            if (!had_accept_op) fire |= WS_FD_ACCEPT;
            else {
                pollfd pf = { fd, POLLIN, 0 };
                if (__atomic_load_n(&s->deferred_fd, __ATOMIC_ACQUIRE) >= 0 || (poll(&pf, 1, 0) > 0 && (pf.revents & POLLIN)))
                    fire |= WS_FD_ACCEPT;
                else
                    peek_eagain = true;
            }
        }
    } else if (s->type != SOCK_STREAM) {
        if (sel) {
            if (e & (EPOLLIN | EPOLLERR)) fire |= WS_FD_READ;   /* a pending ICMP error is read by recv */
            if (e & EPOLLOUT) fire |= WS_FD_WRITE;
        }
    } else if (s->state == ST_CONNECTED) {
        if (e & EPOLLPRI) {
            __atomic_store_n(&s->oob_used, true, __ATOMIC_RELAXED);
            bool drained = oob_drain_kernel_locked(s, fd);
            if (drained && s->ev && !s->hwnd && (s->mask & WS_FD_OOB))
                __atomic_store_n(&s->enabled, s->enabled | WS_FD_OOB, __ATOMIC_RELAXED);
            fire |= WS_FD_OOB;
        }
        if (sel) {
            if (e & (EPOLLIN | EPOLLRDHUP | EPOLLERR | EPOLLHUP)) {
                char c; ssize_t r = recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
                int err = r < 0 ? errno : 0;
                if (r < 0 && err != EAGAIN && err != EINTR && !s->peek_err) s->peek_err = err;
                if (r > 0) fire |= WS_FD_READ;
                if (!r) s->eof_empty = true;
                /* A reset is FD_CLOSE with WSAECONNABORTED on Windows (not the WSAECONNRESET the
                 * WSAAsyncSelect page suggests): Wine's test_close_events checks that against Windows. */
                int re_rst = __atomic_load_n(&s->reset_err, __ATOMIC_ACQUIRE);
                if ((r < 0 && err != EAGAIN && err != EINTR) || (r > 0 && (e & EPOLLERR)) || (!r && ((e & EPOLLERR) || s->peek_err || re_rst))) {
                    int ce = err ? err : s->peek_err ? s->peek_err : re_rst;
                    note_stream_rst(s, ce ? ce : (!r ? ECONNRESET : 0));
                    if (!s->dead) { s->dead = true; fire |= WS_FD_CLOSE; s->errs[5] = !ce || ce == ECONNRESET || ce == EPIPE ? WSAECONNABORTED : errno_to_wsa(ce); }
                } else if (!s->rd_eof && (r == 0 || (e & (EPOLLRDHUP | EPOLLHUP)))) {
                    /* the FIN: FD_CLOSE at once, also while data is still unread (FD_READ comes first) */
                    s->rd_eof = true; fire |= WS_FD_CLOSE; s->errs[5] = 0;
                } else if (r < 0 && err == EAGAIN) {
                    peek_eagain = true;
                }
            }
            if (e & EPOLLOUT) {
                if (!s->snd_buf && !s->dead) fire |= WS_FD_WRITE;
            }
        }
    }
    if (fire & WS_FD_WRITE) s->errs[1] = 0;
    if (fire & WS_FD_READ) s->errs[0] = 0;
    if (sel) {
        if (__builtin_expect(tt_debug > 1, 0)) {
            static unsigned epoll_n;
            if (tt_trace_budget(&epoll_n, "winsock epoll"))
                TT_TRACE("socket fd %d: epoll %#x fire %#x mask %#x enabled %#x\n", fd, e, (unsigned)fire, (unsigned)s->mask, (unsigned)s->enabled);
        }
        if (!post_events(s, fire) && !was_connecting && !s->dead && s->o->u.file.fd == fd) {   /* readiness the app has not consumed yet (unread data, a hangup): stop listening until it acts */
            uint32_t sel_want = selected_want_locked(s);
            uint32_t qe = (s->eof_empty || peek_eagain) ? e & ~(uint32_t)(EPOLLIN | EPOLLRDHUP) : e;   /* (an EOF read to the end or drained peek is no longer watched) */
            if (sel_want && (qe & (sel_want | EPOLLERR | EPOLLHUP))) __atomic_store_n(&s->quiet, true, __ATOMIC_RELAXED);
        }
    }
    if (__builtin_expect(__atomic_load_n(&s->afd_want, __ATOMIC_ACQUIRE), 0))
        tt_ws2::afd_ready_ex(s, e, rq_ran, pout);
    s->armed = 0;   /* EPOLLONESHOT disarmed this fd on event delivery */
    if (int err = update_interest(s)) arm_failed_locked(s, err, out, pfailed);
}

static constexpr uint32_t WS2_APC_ARGS_POOL_CAP = 64;
static pthread_mutex_t g_apc_args_lock = PTHREAD_MUTEX_INITIALIZER;
static void *g_apc_args_head = nullptr;
static uint32_t g_apc_args_cnt = 0;
static_assert(sizeof(apc_args) >= sizeof(void *) && alignof(apc_args) >= alignof(void *), "apc_args freelist");

static apc_args *alloc_apc_args()
{
    void *p = nullptr;
    {
        tt::SysvScopedLock l(g_apc_args_lock);
        if (g_apc_args_head) {
            p = g_apc_args_head;
            memcpy(&g_apc_args_head, p, sizeof g_apc_args_head);
            g_apc_args_cnt--;
        }
    }
    return p ? (apc_args *)p : (apc_args *)malloc(sizeof(apc_args));
}
static WINAPI __attribute__((noinline, cold)) void free_apc_args_cold_ms(void *p) { free(p); }
static WINAPI __attribute__((noinline)) TT_NOSP void free_apc_args_ms(apc_args *a)
{
    if (!a) return;
    bool pooled = false;
    {
        tt::ScopedLock l(g_apc_args_lock);
        if (g_apc_args_cnt < WS2_APC_ARGS_POOL_CAP) {
            memcpy((void *)a, &g_apc_args_head, sizeof g_apc_args_head);
            g_apc_args_head = a;
            g_apc_args_cnt++;
            pooled = true;
        }
    }
    if (__builtin_expect(!pooled, 0)) free_apc_args_cold_ms(a);
}
static void apc_args_drop(ULONG_PTR p) { free_apc_args_ms((apc_args *)p); }
static void drain_apc_args_pool()
{
    void *head = nullptr;
    {
        tt::SysvScopedLock l(g_apc_args_lock);
        head = g_apc_args_head;
        g_apc_args_head = nullptr;
        g_apc_args_cnt = 0;
    }
    while (head) {
        void *next = nullptr;
        memcpy(&next, head, sizeof next);
        free(head);
        head = next;
    }
}
void tt_ws2::queue_apc_args(tt_thread *t, const apc_args &args)
{
    if (!t || tt_apc_closed(t)) return;
    apc_args *a = alloc_apc_args();
    if (!a) return;
    *a = args;
    tt_queue_apc(t, apc_tramp, (ULONG_PTR)a, apc_args_drop);
}

static constexpr uint32_t WS2_SOCK_OP_POOL_CAP = 128;
static pthread_mutex_t g_sock_op_lock = PTHREAD_MUTEX_INITIALIZER;
static sock_op *g_sock_op_head = nullptr;
static uint32_t g_sock_op_cnt = 0;

sock_op *tt_ws2::alloc_op()
{
    sock_op *op = nullptr;
    {
        tt::SysvScopedLock l(g_sock_op_lock);
        if (g_sock_op_head) {
            op = g_sock_op_head;
            g_sock_op_head = op->free_next;
            g_sock_op_cnt--;
        }
    }
    if (op) {
        op->~sock_op();
        return new (op) sock_op();
    }
    return new (std::nothrow) sock_op();
}
void tt_ws2::free_op(sock_op *op)
{
    if (!op) return;
    op->release_heap();
    {
        tt::SysvScopedLock l(g_sock_op_lock);
        if (g_sock_op_cnt < WS2_SOCK_OP_POOL_CAP) {
            op->free_next = g_sock_op_head;
            g_sock_op_head = op;
            g_sock_op_cnt++;
            return;
        }
    }
    delete op;
}
static void drain_sock_op_pool()
{
    sock_op *head = nullptr;
    {
        tt::SysvScopedLock l(g_sock_op_lock);
        head = g_sock_op_head;
        g_sock_op_head = nullptr;
        g_sock_op_cnt = 0;
    }
    while (head) {
        sock_op *next = head->free_next;
        delete head;
        head = next;
    }
}

/* the error a completion routine gets: ReadFileEx's a code of the file calls (bug: a Winsock code), WSARecv's Winsock's */
static DWORD routine_err(DWORD st, bool file_ex) { return file_ex ? tt_ntstatus_to_dos_error((NTSTATUS)st) : (DWORD)status_wsa(st); }
WINAPI TT_NOSP void tt_ws2::apc_tramp(ULONG_PTR p)
{
    apc_args *a = (apc_args *)p;
    apc_args c = *a;
    free_apc_args_ms(a);
    if (!c.cb || !tt_code_callable((const void *)c.cb)) return;
    if (c.file_ex) ((void (WINAPI *)(DWORD, DWORD, WSAOV *))(void *)c.cb)(c.err, c.bytes, c.ov);
    else c.cb(c.err, c.bytes, c.ov, 0);
}
void tt_ws2::complete_sync_ov(tt_object *o, WSAOV *ov, void *cb, DWORD st, DWORD bytes, bool file_ex)
{
    if (!cb) tt_overlapped_complete(o, ov, st, bytes, true);
    else {
        if (tt_poke(&ov->InternalHigh, (ULONG_PTR)bytes) && tt_poke<true>(&ov->Internal, (ULONG_PTR)st))
            tt_ov_wake_if_needed(ov);
        queue_apc_args(tt_current(), { (ws_cb)cb, routine_err(st, file_ex), bytes, ov, file_ex });
    }
}
namespace tt_ws2 {
bool ov_init_pending_locked(WSAOV *ov, bool has_cb, bool zero_high)
{
    void *hevp = nullptr;
    if (!has_cb && !tt_peek_ptr(&ov->hEvent, &hevp)) return false;
    if (zero_high && !tt_poke(&ov->InternalHigh, (ULONG_PTR)0)) return false;
    if (!tt_poke(&ov->Internal, (ULONG_PTR)S_PENDING)) return false;
    if (!has_cb) {
        HANDLE ev = (HANDLE)((uintptr_t)hevp & ~(uintptr_t)1);
        if (ev) {
            tt::Ref e = tt::handle(ev, TT_OBJ_EVENT);
            if (e) tt_event_reset(e.get());
        }
    }
    return true;
}
}
void tt_ws2::op_mark_busy(sock_op *op)
{
    void *hevp = nullptr;
    if (!op->cb && op->ov && !tt_is_nt_req(op->ov) &&
        tt_peek_ptr(&op->ov->hEvent, &hevp) &&
        !((uintptr_t)hevp & ~(uintptr_t)1) &&
        !(__atomic_load_n(&op->owner->port_flags, __ATOMIC_ACQUIRE) & 2)) {
        op->busy_owner = true;
        __atomic_add_fetch(&op->owner->nt_busy, 1, __ATOMIC_RELEASE);
    }
}
void tt_ws2::op_clear_busy(sock_op *op)
{
    if (!op->busy_owner) return;
    op->busy_owner = false;
    tt_object *f = op->owner;
    tt_obj_lock(f);
    if (__atomic_sub_fetch(&f->nt_busy, 1, __ATOMIC_ACQ_REL) == 0) tt_obj_wake_locked(f);
    tt_obj_unlock(f);
}
static void release_op_acc(sock_op *op)
{
    if (!op->acc) return;
    tt_object *acc = op->acc;
    op->acc = nullptr;
    tt_object *lo = nullptr;
    if (tt_sock *as = acc->u.file.sock) {
        pthread_mutex_lock(&as->m);
        __atomic_store_n(&as->accept_pending, false, __ATOMIC_RELEASE);
        lo = as->accept_listener;
        as->accept_listener = nullptr;
        pthread_mutex_unlock(&as->m);
    }
    if (lo) tt_object_release(lo);
    tt_object_release(acc);
}
static constexpr uint64_t ISSUER_UNTRACKED = 1ULL << 63;
struct issuer_key {
    uint64_t issuer;
    tt_object *owner;
    bool operator==(const issuer_key &o) const noexcept { return issuer == o.issuer && owner == o.owner; }
};
struct issuer_key_hash {
    size_t operator()(const issuer_key &k) const noexcept {
        uint64_t x = k.issuer ^ ((uint64_t)(uintptr_t)k.owner * 0x9E3779B97F4A7C15ULL);
        x ^= x >> 33; x *= 0xFF51AFD7ED558CCDULL; x ^= x >> 33;
        return (size_t)x;
    }
};
struct issuer_entry { uint64_t issuer; tt_object *owner; uint32_t count; bool cancelling; };
struct alignas(64) issuer_shard {
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    std::vector<issuer_entry> entries;
    std::unordered_map<issuer_key, size_t, issuer_key_hash> index;
    uint32_t total = 0;
};
static issuer_shard g_issuer_shards[64];
static bool sock_issuer_inc(uint64_t issuer, tt_object *owner)
{
    if (!issuer || !owner) return true;
    issuer_shard &sh = g_issuer_shards[issuer & 63u];
    tt::SysvScopedLock l(sh.m);
    issuer_key k{ issuer, owner };
    auto it = sh.index.find(k);
    if (it != sh.index.end()) {
        sh.entries[it->second].count++;
        __atomic_add_fetch(&sh.total, 1u, __ATOMIC_RELEASE);
        return true;
    }
    if (!tt::try_vec_grow(sh.entries, sh.entries.size() + 1) || !tt::try_hash_insert_probe(sh.index)) return false;
    size_t idx = sh.entries.size();
    sh.entries.push_back({ issuer, owner, 1u, false });
    sh.index.emplace(k, idx);
    __atomic_add_fetch(&sh.total, 1u, __ATOMIC_RELEASE);
    return true;
}
static void sock_issuer_dec(uint64_t issuer, tt_object *owner)
{
    if (!issuer || !owner) return;
    issuer_shard &sh = g_issuer_shards[issuer & 63u];
    tt::SysvScopedLock l(sh.m);
    issuer_key k{ issuer, owner };
    auto it = sh.index.find(k);
    if (it != sh.index.end()) {
        size_t i = it->second;
        if (--sh.entries[i].count == 0) {
            sh.index.erase(it);
            size_t last = sh.entries.size() - 1;
            if (i != last) {
                sh.entries[i] = sh.entries[last];
                sh.index[{ sh.entries[i].issuer, sh.entries[i].owner }] = i;
            }
            sh.entries.pop_back();
        }
    }
    __atomic_sub_fetch(&sh.total, 1u, __ATOMIC_RELEASE);
}
void tt_ws2::discard(sock_op *op)
{
    op_clear_busy(op);
    if (op->thread) tt_object_release(op->thread);
    release_op_acc(op);
    if (!(op->issuer & ISSUER_UNTRACKED)) sock_issuer_dec(op->issuer, op->owner);   /* remove while op still owns a ref to op->owner */
    tt_object_release(op->owner);
    free_op(op);
}
/* any thread (also the reactor): no TEB access */
void tt_ws2::finish(sock_op *op, DWORD status, bool sync)
{
    if (op->tracked && op->owner && op->owner->u.file.sock) {
        tt_sock *ls = op->owner->u.file.sock;
        pthread_mutex_lock(&ls->m);
        for (auto it = ls->accepted_ops.begin(); it != ls->accepted_ops.end(); ++it)
            if (*it == op) { ls->accepted_ops.erase(it); break; }
        pthread_mutex_unlock(&ls->m);
        op->tracked = false;
    }
    /* Clear accept_pending / accept_listener before waking caller so immediate reuse cannot race. */
    release_op_acc(op);
    DWORD bytes = (DWORD)op->done;
    if (__builtin_expect(tt_debug >= 2, 0) && op->kind == OP_RECV) {
        static unsigned recv_done_n[64];
        if (tt_trace_budget(&recv_done_n[(unsigned)status % 64], "WSARecv completion"))
            tt_log("WSARecv(fd %d, ov %p) completed: status %#x, %u bytes\n", op->owner ? op->owner->u.file.fd : -1, (void *)op->ov, (unsigned)status, (unsigned)bytes);
    }
    if (op->cb && op->thread) {
        tt_thread *t = op->thread->u.thread.t;
        struct tt_apc *a = tt_apc_hold(t, apc_tramp, apc_args{ op->cb, routine_err(status, op->cb_ex), bytes, op->ov, op->cb_ex });
        tt_ov_store(op->ov, status, bytes);
        tt_ov_wake_if_needed(op->ov);
        tt_apc_let_go(t, a);
    } else if (op->busy_owner && op->ov && !tt_is_nt_req(op->ov)) {
        void *hevp = nullptr;
        tt_peek_ptr(&op->ov->hEvent, &hevp);
        uintptr_t hev = (uintptr_t)hevp;
        bool no_port = (hev & 1) != 0;
        HANDLE ev = (HANDLE)(hev & ~(uintptr_t)1);
        tt::Ref e;
        if (ev) e = tt::handle(ev, TT_OBJ_EVENT);
        tt_object *o = op->owner;
        tt_object *port = nullptr;
        ULONG_PTR key = 0;
        if (o && !no_port && !(sync && (__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & 1)))
            tt_iocp_load_binding(o, &port, &key);
        tt_iocp_announce(port);
        tt_ov_store(op->ov, status, bytes);
        op_clear_busy(op);
        tt_ov_wake_if_needed(op->ov);
        if (e) tt_event_set(e.get());
        if (port) tt_iocp_post_announced(port, key, op->ov, status, bytes);
    } else tt_overlapped_complete(op->owner, op->ov, status, bytes, sync);
    discard(op);
}
sock_op *tt_ws2::new_op(tt_object *owner, WSAOV *ov, void *cb, bool cb_ex)
{
    sock_op *op = alloc_op();
    if (!op) return nullptr;
    op->owner = owner; __atomic_add_fetch(&owner->refs, 1, __ATOMIC_ACQ_REL);
    op->ov = ov;
    uint64_t iss = tt_issuer();
    if (__atomic_load_n(&owner->port, __ATOMIC_ACQUIRE) != nullptr) {
        /* Win11 Vista+: IOCP-bound socket I/O survives thread exit, so skip g_issuer_shards tracking. */
        op->issuer = iss | ISSUER_UNTRACKED;
    } else {
        op->issuer = iss;
        if (!sock_issuer_inc(iss, owner)) {
            tt_object_release(owner);
            free_op(op);
            return nullptr;
        }
    }
    tt_object *th = tt_current()->handle_obj;
    if (cb && th) { op->cb = (ws_cb)cb; op->cb_ex = cb_ex; op->thread = th; __atomic_add_fetch(&th->refs, 1, __ATOMIC_ACQ_REL); }
    return op;
}
static bool set_iov(sock_op *op, const iovec *v, DWORD n, size_t total)
{
    free(op->iov_heap); op->iov_heap = nullptr; op->iov_heap_n = 0;
    op->total = total;
    if (n <= 4) {
        op->iov_n = n;
        for (DWORD i = 0; i < n; i++) op->iov_inline[i] = v[i];
        return true;
    }
    if (n > SIZE_MAX / sizeof(iovec) || !tt::can_alloc_hw((size_t)n * sizeof(iovec))) return false;
    iovec *p = (iovec *)malloc((size_t)n * sizeof(iovec));
    if (!p) return false;
    memcpy(p, v, (size_t)n * sizeof(iovec));
    op->iov_heap = p; op->iov_heap_n = n; op->iov_n = 0;
    return true;
}
bool tt_ws2::set_bufs(sock_op *op, const WSABUF *b, DWORD n)
{
    free(op->iov_heap); op->iov_heap = nullptr; op->iov_heap_n = 0;
    op->total = 0;
    if (n <= 4) {
        op->iov_n = n;
        for (DWORD i = 0; i < n; i++) { op->iov_inline[i].iov_base = b[i].buf; op->iov_inline[i].iov_len = b[i].len; op->total += b[i].len; }
        return true;
    }
    if (n > SIZE_MAX / sizeof(iovec) || !tt::can_alloc_hw((size_t)n * sizeof(iovec))) return false;
    iovec *p = (iovec *)malloc((size_t)n * sizeof(iovec));
    if (!p) return false;
    op->iov_heap = p; op->iov_heap_n = n; op->iov_n = 0;
    for (DWORD i = 0; i < n; i++) { p[i].iov_base = b[i].buf; p[i].iov_len = b[i].len; op->total += b[i].len; }
    return true;
}
static void finish_inline(tt_object *owner, WSAOV *ov, ws_cb cb, DWORD status, DWORD bytes, bool cb_ex = false, bool sync_success = true)
{
    if (__builtin_expect(tt_debug >= 2, 0)) {   /* (a WSASend or WSARecv that did not have to wait) */
        static unsigned inline_io_n[64];
        if (tt_trace_budget(&inline_io_n[(unsigned)status % 64], "winsock inline I/O"))
            tt_log("winsock: overlapped I/O (ov %p) completed at once: status %#x, %u bytes\n", (void *)ov, (unsigned)status, (unsigned)bytes);
    }
    if (cb) {
        tt_object *th = tt_current()->handle_obj;
        if (th) {
            ov->InternalHigh = bytes;
            __atomic_store_n(&ov->Internal, (ULONG_PTR)status, __ATOMIC_SEQ_CST);
            tt_ov_wake_if_needed(ov);
            queue_apc_args(th->u.thread.t, { cb, routine_err(status, cb_ex), bytes, ov, cb_ex });
            return;
        }
    }
    tt_overlapped_complete(owner, ov, status, bytes, sync_success);
}
static int complete_send_emsgsize(tt_object *owner, WSAOV *ov, void *cb, bool cb_ex, bool started)
{
    /* a datagram too big for the protocol: Windows takes the overlapped send (WSA_IO_PENDING) and completes
     * it with STATUS_INVALID_BUFFER_SIZE (WSAEMSGSIZE), packet included; only a blocking send fails at the call
     * (libuv udp_dgram_too_big) */
    if (!started && !cb) tt_overlapped_start(ov);
    if (cb) finish_inline(owner, ov, (ws_cb)cb, 0xC0000206, 0, cb_ex);
    else tt_overlapped_complete(owner, ov, 0xC0000206, 0, false);
    set_wsa(WSA_IO_PENDING);
    return SOCKET_ERROR;
}
/* Settle an in-progress non-blocking TCP connect before any stream send/recv so host sendmsg/recvmsg
 * cannot consume sk_err (SO_ERROR) or report 0-byte success while TCP_SYN_SENT (curl multi_wait). */
static bool stream_require_connected(tt_sock *s, int fd)
{
    if (s->type != SOCK_STREAM) return true;
    int st = __atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
    if (st == ST_CONNECTING) {
        settle_connect(s, fd);
        st = __atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
    }
    return st == ST_CONNECTED;
}
/* a send with tolen bytes of address has somewhere to go */
bool tt_ws2::send_connected(tt_sock *s, int fd, socklen_t tolen)
{
    return s->type == SOCK_STREAM ? stream_require_connected(s, fd) : tolen || __atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == ST_CONNECTED;
}
/* Fast zero-allocation overlapped send: attempts an inline non-blocking sendmsg on stack iovecs when
 * s->wq is empty and n <= 16, allocating sock_op only on EAGAIN or when s->wq is non-empty.
 * For SOCK_DGRAM with empty wq, sends outside s->m (caller's sref pins fd) so concurrent UDP
 * sends/recvs/errqueue drains never contend on s->m. */
int tt_ws2::submit_send_ov(tt_object *owner, tt_sock *s, const WSABUF *bufs, DWORD n, int flags,
                           const sockaddr_storage *to, socklen_t tolen, const char *ctl, size_t ctl_len,
                           WSAOV *ov, void *cb, DWORD *bytes, bool cb_ex)
{
    if (!bufs_ok(bufs, n, s)) {
        if (!send_connected(s, s->o->u.file.fd, tolen)) set_wsa(WSAENOTCONN);   /* checked before the array (Win11 26100) */
        return SOCKET_ERROR;
    }
    if (s->type == SOCK_DGRAM && !tolen && s->state != ST_CONNECTED) { set_wsa(WSAENOTCONN); return SOCKET_ERROR; }
    if (!user_writable(ov, sizeof *ov)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (bytes && !user_writable(bytes, sizeof *bytes)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (s->type == SOCK_STREAM) {
        int sfd = __atomic_load_n(&s->o->u.file.fd, __ATOMIC_ACQUIRE);
        if (sfd < 0) { set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
        if (!stream_require_connected(s, sfd)) { set_wsa(WSAENOTCONN); return SOCKET_ERROR; }
    }
    if (bcast_denied(s, (const sockaddr *)to, tolen)) { set_wsa(WSAEACCES); return SOCKET_ERROR; }
    if (tolen && s->type == SOCK_DGRAM && any_addr((const sockaddr *)to, tolen)) { set_wsa(WSAEADDRNOTAVAIL); return SOCKET_ERROR; }
    if (n > 16) {
        sock_op *op = new_op(owner, ov, cb, cb_ex);
        if (!op || !set_bufs(op, bufs, n) || !op->set_ctl(ctl, ctl_len)) {
            if (op) discard(op);
            set_wsa(WSAENOBUFS);
            return SOCKET_ERROR;
        }
        op->kind = OP_SEND; op->flags = flags;
        if (tolen) { op->to = *to; op->tolen = tolen; }
        return submit(s, op, false, bytes);
    }
    iovec iov_stk[16];
    size_t total = 0;
    for (DWORD i = 0; i < n; i++) { iov_stk[i] = { bufs[i].buf, bufs[i].len }; total += bufs[i].len; }
    if (s->type == SOCK_DGRAM && !__atomic_load_n(&s->wq_len, __ATOMIC_ACQUIRE)) {
        int fd = __atomic_load_n(&s->o->u.file.fd, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&s->closed, __ATOMIC_ACQUIRE) || fd < 0) { set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
        /* Defer tt_overlapped_start / S_PENDING until confirmed queued under s->m (or completed
         * inline by finish_inline) so EAGAIN + concurrent closesocket never leaves ov->Internal
         * stuck at S_PENDING. */
        msghdr m = {}; m.msg_iov = iov_stk; m.msg_iovlen = n;
        if (tolen) { m.msg_name = (void *)to; m.msg_namelen = tolen; }
        if (ctl_len) { m.msg_control = (void *)ctl; m.msg_controllen = ctl_len; }
        ssize_t r;
        do {
            r = sendmsg_user(fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT | (flags & MSG_OOB));
            if (r < 0 && errno == EACCES && is_udp(s) && is_loopback_bcast((const sockaddr *)to, tolen))
                r = sendmsg_loopback_bcast(s, fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT | (flags & MSG_OOB), false);
        } while (r < 0 && udp_icmp_send(s, fd, errno, false));
        if (r >= 0) {
            mark_bound(s, fd);
            if (bytes) *bytes = (DWORD)r;
            finish_inline(owner, ov, (ws_cb)cb, 0, (DWORD)r, cb_ex);
            return 0;
        }
        if (errno == EMSGSIZE)
            return complete_send_emsgsize(owner, ov, cb, cb_ex, false);
        if (errno != EAGAIN) {
            DWORD st = errno_status(send_epipe_errno(s, fd, errno));
            ov->InternalHigh = 0;
            __atomic_store_n(&ov->Internal, (ULONG_PTR)st, __ATOMIC_SEQ_CST);
            tt_ov_wake_if_needed(ov);
            set_wsa(status_wsa(st));
            return SOCKET_ERROR;
        }
        sock_op *op = new_op(owner, ov, cb, cb_ex);
        if (!op || !set_iov(op, iov_stk, n, total) || !op->set_ctl(ctl, ctl_len)) {
            if (op) discard(op);
            set_wsa(WSAENOBUFS);
            return SOCKET_ERROR;
        }
        op->kind = OP_SEND; op->flags = flags;
        if (tolen) { op->to = *to; op->tolen = tolen; }
        pthread_mutex_lock(&s->m);
        if (s->closed) { pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
        if (!ov_init_pending_locked(ov, cb != nullptr, false)) {
            pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAEFAULT); return SOCKET_ERROR;
        }
        if (!s->wq.push_back(op)) { pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
        op_mark_busy(op);
        __atomic_store_n(&s->wq_len, (uint32_t)s->wq.size(), __ATOMIC_RELEASE);
        if (__builtin_expect(s->notify != nullptr, 0)) tt_ws2_notify_on_eagain_send(s, true);
    reenable_locked(s, WS_FD_WRITE, true, false);
        return queued_unlock(s);
    }
    SndSlowGuard sg(s);
    pthread_mutex_lock(&s->m);
    if (s->closed) { pthread_mutex_unlock(&s->m); set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
    size_t done = 0;
    std::vector<afd_poll *> afd_done;
    if (s->wq.empty() && (!s->snd_buf || drain_snd_buf_locked(s, s->o->u.file.fd))) {
        int fd = s->o->u.file.fd;
        for (;;) {
            iovec v[16]; std::vector<iovec> vheap; iovec *vp = nullptr; size_t vn = 0;
            slice_iov(iov_stk, n, done, v, 16, vheap, &vp, &vn);
            msghdr m = {}; m.msg_iov = vp; m.msg_iovlen = vn;
            if (tolen) { m.msg_name = (void *)to; m.msg_namelen = tolen; }
            if (ctl_len) { m.msg_control = (void *)ctl; m.msg_controllen = ctl_len; }
            ssize_t r;
            do {
                r = sendmsg_user(fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT | (flags & MSG_OOB));
                if (r < 0 && errno == EACCES && is_udp(s) && is_loopback_bcast((const sockaddr *)to, tolen))
                    r = sendmsg_loopback_bcast(s, fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT | (flags & MSG_OOB), true);
            } while (r < 0 && udp_icmp_send(s, fd, errno, true));
            if (r < 0 && errno == EAGAIN) break;
            if (r < 0) {
                if (errno == EMSGSIZE && s->type == SOCK_DGRAM) {
                    pthread_mutex_unlock(&s->m);
                    if (!afd_done.empty()) afd_finish(afd_done);
                    return complete_send_emsgsize(owner, ov, cb, cb_ex, false);
                }
                int e = send_epipe_errno(s, fd, errno);
                note_stream_rst(s, e);
                DWORD st = errno_status(e);
                pthread_mutex_unlock(&s->m);
                if (!afd_done.empty()) afd_finish(afd_done);
                __atomic_store_n(&ov->Internal, (ULONG_PTR)st, __ATOMIC_SEQ_CST);
                tt_ov_wake_if_needed(ov);
                set_wsa(status_wsa(st));
                return SOCKET_ERROR;
            }
            if (s->type == SOCK_DGRAM) mark_bound(s, fd);
            else complete_connecting_locked(s, &afd_done);
            done += (size_t)r;
            if (done >= total || s->type != SOCK_STREAM) {
                pthread_mutex_unlock(&s->m);
                if (!afd_done.empty()) afd_finish(afd_done);
                if (bytes) *bytes = (DWORD)done;
                finish_inline(owner, ov, (ws_cb)cb, 0, (DWORD)done, cb_ex);
                return 0;
            }
        }
    }
    sock_op *op = new_op(owner, ov, cb, cb_ex);
    if (!op || !set_iov(op, iov_stk, n, total) || !op->set_ctl(ctl, ctl_len)) {
        pthread_mutex_unlock(&s->m);
        if (op) discard(op);
        if (!afd_done.empty()) afd_finish(afd_done);
        set_wsa(WSAENOBUFS);
        return SOCKET_ERROR;
    }
    op->kind = OP_SEND; op->flags = flags; op->done = done;
    if (tolen) { op->to = *to; op->tolen = tolen; }
    if (!ov_init_pending_locked(ov, cb != nullptr, false)) {
        pthread_mutex_unlock(&s->m); discard(op);
        if (!afd_done.empty()) afd_finish(afd_done);
        set_wsa(WSAEFAULT); return SOCKET_ERROR;
    }
    if (!s->wq.push_back(op)) {
        pthread_mutex_unlock(&s->m); discard(op);
        if (!afd_done.empty()) afd_finish(afd_done);
        set_wsa(WSAENOBUFS); return SOCKET_ERROR;
    }
    op_mark_busy(op);
    __atomic_store_n(&s->wq_len, (uint32_t)s->wq.size(), __ATOMIC_RELEASE);
    if (__builtin_expect(s->notify != nullptr, 0)) tt_ws2_notify_on_eagain_send(s, true);
    reenable_locked(s, WS_FD_WRITE, true, false);
    int qrc = queued_unlock(s);
    if (!afd_done.empty()) afd_finish(afd_done);
    return qrc;
}
/* Fast zero-allocation overlapped recv: attempts an inline non-blocking recvmsg/peek on stack iovecs when
 * s->rq is empty and n <= 16, allocating sock_op only on EAGAIN or when s->rq is non-empty.
 * For SOCK_DGRAM with empty rq, receives outside s->m (caller's sref pins fd) to avoid lock contention. */
int tt_ws2::submit_recv_ov(tt_object *owner, tt_sock *s, const WSABUF *bufs, DWORD n, int flags,
                           void *from, int *fromlen, WSAMSG_ *msg, WSAOV *ov, void *cb, DWORD *bytes, DWORD *out_flags, bool cb_ex)
{
    if (!bufs_ok(bufs, n, s)) return SOCKET_ERROR;
    if (!user_writable(ov, sizeof *ov)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (bytes && !user_writable(bytes, sizeof *bytes)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (s->type == SOCK_STREAM) {
        int sfd = __atomic_load_n(&s->o->u.file.fd, __ATOMIC_ACQUIRE);
        if (sfd < 0) { set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
        if (!stream_require_connected(s, sfd)) { set_wsa(WSAENOTCONN); return SOCKET_ERROR; }
    }
    if (out_flags) *out_flags = 0;   /* clear before queuing/completing so IOCP workers can free caller's context */
    if (n > 16) {
        sock_op *op = new_op(owner, ov, cb, cb_ex);
        if (!op || !set_bufs(op, bufs, n)) {
            if (op) discard(op);
            set_wsa(WSAENOBUFS);
            return SOCKET_ERROR;
        }
        op->kind = OP_RECV; op->flags = flags;
        op->from = from; op->fromlen = fromlen; op->msg = msg;
        return submit(s, op, true, bytes);
    }
    iovec iov_stk[16];
    size_t total = 0;
    for (DWORD i = 0; i < n; i++) { iov_stk[i] = { bufs[i].buf, bufs[i].len }; total += bufs[i].len; }
    if (s->type == SOCK_DGRAM && !__atomic_load_n(&s->rq_len, __ATOMIC_ACQUIRE)) {
        int fd = __atomic_load_n(&s->o->u.file.fd, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&s->closed, __ATOMIC_ACQUIRE) || fd < 0) { set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
        /* Defer tt_overlapped_start / S_PENDING until confirmed queued under s->m (or completed
         * inline by finish_inline) so EAGAIN + concurrent closesocket never leaves ov->Internal
         * stuck at S_PENDING. */
        if (udp_icmp_recv_pending(s)) {
            DWORD st = recv_status(s, errno);
            reenable(s, WS_FD_READ | WS_FD_OOB, true);
            ov->InternalHigh = 0;
            __atomic_store_n(&ov->Internal, (ULONG_PTR)st, __ATOMIC_SEQ_CST);
            tt_ov_wake_if_needed(ov);
            set_wsa(status_wsa(st));
            return SOCKET_ERROR;
        }
        msghdr m = {}; sockaddr_storage ss; alignas(16) char cbuf[512];
        m.msg_iov = n ? iov_stk : nullptr; m.msg_iovlen = n;
        if (from) { m.msg_name = &ss; m.msg_namelen = sizeof ss; }
        if (msg) { m.msg_control = cbuf; m.msg_controllen = sizeof cbuf; }
        ssize_t r;
        for (;;) {
            r = recv_user(s, fd, &m, (flags & ~MSG_WAITALL) | MSG_DONTWAIT, !(flags & MSG_WAITALL), false);
            if (r >= 0) break;
            int u = udp_icmp_recv(s, fd, errno);
            if (u == 1) errno = ECONNRESET;
            if (u) break;
        }
        if (r < 0 && errno == EAGAIN && !may_wait(&m)) errno = EFAULT;
        if (r >= 0) {
            if (from && fromlen) addr_out(&ss, m.msg_namelen, from, fromlen);
            bool trunc = (m.msg_flags & MSG_TRUNC) != 0;
            bool ctrunc = false;
            if (msg) {
                ULONG wf = ctl_to_win(s, &m, msg) | (trunc ? WMSG_TRUNC : 0);
                tt_poke(&msg->dwFlags, wf);
                ctrunc = (wf & WMSG_CTRUNC) != 0;
            }
            DWORD st = (trunc || ctrunc) ? S_BUFFER_OVERFLOW : 0;
            bool pend_trunc = trunc && !total;   /* Win11 26100 sweep162 arrays_overlapped: 0-byte UDP truncation pends with bytes untouched */
            reenable(s, WS_FD_READ | WS_FD_OOB, !(flags & MSG_PEEK));
            if (bytes && !pend_trunc) *bytes = (DWORD)r;
            finish_inline(owner, ov, (ws_cb)cb, st, (DWORD)r, cb_ex, !pend_trunc);
            int e = status_wsa(st);
            if (e) { set_wsa((pend_trunc || (cb && st == S_BUFFER_OVERFLOW)) ? WSA_IO_PENDING : e); return SOCKET_ERROR; }
            return 0;
        }
        if (errno != EAGAIN) {
            int e = errno;
            DWORD st = recv_status(s, e);
            if (e == ECONNRESET) reenable(s, WS_FD_READ | WS_FD_OOB, true);
            ov->InternalHigh = 0;
            __atomic_store_n(&ov->Internal, (ULONG_PTR)st, __ATOMIC_SEQ_CST);
            tt_ov_wake_if_needed(ov);
            set_wsa(status_wsa(st));
            return SOCKET_ERROR;
        }
        sock_op *op = new_op(owner, ov, cb, cb_ex);
        if (!op || !set_iov(op, iov_stk, n, total)) {
            if (op) discard(op);
            set_wsa(WSAENOBUFS);
            return SOCKET_ERROR;
        }
        op->kind = OP_RECV; op->flags = flags;
        op->from = from; op->fromlen = fromlen; op->msg = msg;
        pthread_mutex_lock(&s->m);
        if (s->closed) { pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
        /* Re-check udp_reset_pending under s->m: a concurrent sendmsg may have drained MSG_ERRQUEUE
         * and recorded a port-unreachable reset while our lock-free recvmsg returned EAGAIN. */
        if (s->rq.empty() && udp_icmp_recv_pending(s)) {
            DWORD st = recv_status(s, errno);
            reenable_locked(s, WS_FD_READ | WS_FD_OOB, true, true);
            pthread_mutex_unlock(&s->m);
            discard(op);
            ov->InternalHigh = 0;
            __atomic_store_n(&ov->Internal, (ULONG_PTR)st, __ATOMIC_SEQ_CST);
            tt_ov_wake_if_needed(ov);
            set_wsa(status_wsa(st));
            return SOCKET_ERROR;
        }
        if (!ov_init_pending_locked(ov, cb != nullptr, false)) {
            pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAEFAULT); return SOCKET_ERROR;
        }
        if (!s->rq.push_back(op)) { pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
        op_mark_busy(op);
        __atomic_store_n(&s->rq_len, (uint32_t)s->rq.size(), __ATOMIC_RELEASE);
        reenable_locked(s, WS_FD_READ | WS_FD_OOB, false, false);
        return queued_unlock(s);
    }
    SndSlowGuard sg(s);
    pthread_mutex_lock(&s->m);
    if (s->closed) { pthread_mutex_unlock(&s->m); set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
    if (s->rq.empty()) {
        int fd = s->o->u.file.fd;
        if (s->type == SOCK_STREAM && total == 0) {
            char peek;
            ssize_t r;
            do r = recv(fd, &peek, 1, (flags & MSG_OOB) | MSG_PEEK | MSG_DONTWAIT); while (r < 0 && errno == EINTR);
            if (int pe = stream_eof_err_locked(s, r, errno)) { r = -1; errno = pe; }
            if (r >= 0) {
                std::vector<afd_poll *> afd_done;
                complete_connecting_locked(s, &afd_done);
                if (msg) tt_poke(&msg->dwFlags, (ULONG)0);
                reenable_locked(s, WS_FD_READ | WS_FD_OOB, false, true);
                pthread_mutex_unlock(&s->m);
                if (!afd_done.empty()) afd_finish(afd_done);
                if (bytes) *bytes = 0;
                finish_inline(owner, ov, (ws_cb)cb, 0, 0, cb_ex);
                return 0;
            }
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                int e = errno; note_stream_rst(s, e);
                DWORD st = errno_status(e);
                pthread_mutex_unlock(&s->m);
                __atomic_store_n(&ov->Internal, (ULONG_PTR)st, __ATOMIC_SEQ_CST);
                tt_ov_wake_if_needed(ov);
                set_wsa(status_wsa(st));
                return SOCKET_ERROR;
            }
        } else {
            bool want_oob = (flags & MSG_OOB) && s->type == SOCK_STREAM;
            bool want_inline_oob = !want_oob && s->type == SOCK_STREAM && __atomic_load_n(&s->oob_inline, __ATOMIC_ACQUIRE) && !s->oob_q.empty();
            if (want_oob || want_inline_oob) {
                if (want_oob) __atomic_store_n(&s->oob_used, true, __ATOMIC_RELAXED);
                ssize_t ob = take_oob_locked(s, iov_stk, n, (flags & MSG_PEEK) != 0);
                if (ob == -2) {
                    DWORD st = 0xC0000005u;
                    pthread_mutex_unlock(&s->m);
                    __atomic_store_n(&ov->Internal, (ULONG_PTR)st, __ATOMIC_SEQ_CST);
                    tt_ov_wake_if_needed(ov);
                    set_wsa(WSAEFAULT);
                    return SOCKET_ERROR;
                }
                if (ob >= 0) {
                    if (__builtin_expect(s->notify != nullptr, 0) && !(flags & MSG_PEEK)) tt_ws2_notify_on_recv(s, fd, true);
                    if (msg) tt_poke(&msg->dwFlags, (ULONG)0);
                    reenable_locked(s, WS_FD_READ | WS_FD_OOB, !(flags & MSG_PEEK), true);
                    pthread_mutex_unlock(&s->m);
                    if (bytes) *bytes = (DWORD)ob;
                    finish_inline(owner, ov, (ws_cb)cb, 0, (DWORD)ob, cb_ex);
                    return 0;
                }
            }
            if (s->type == SOCK_STREAM && (flags & MSG_WAITALL) && !(flags & (MSG_PEEK | MSG_OOB)) && total > 0) {
                stash_oob_locked(s, fd);
                bool oob_track = __atomic_load_n(&s->oob_used, __ATOMIC_RELAXED) || !s->oob_ghost_offsets.empty() || s->oob_urg_in_skb;
                size_t got = 0;
                ssize_t r = 0;
                std::vector<afd_poll *> afd_done;
                for (;;) {
                    size_t ghost_cap = oob_track ? oob_skip_leading_ghosts_locked(s, fd) : 0;
                    iovec v[16]; std::vector<iovec> vheap; iovec *vp = nullptr; size_t vn = 0;
                    slice_iov(iov_stk, n, got, v, 16, vheap, &vp, &vn);
                    size_t si = 0, sl = 0, sn = vn;
                    bool restore_iov = cap_iov_for_ghost(vp, vn, ghost_cap, si, sl, sn);
                    msghdr m = {}; m.msg_iov = vp; m.msg_iovlen = vn;
                    r = recv_user(s, fd, &m, (flags & ~MSG_WAITALL) | MSG_DONTWAIT, false, true);
                    if (restore_iov) { vp[si].iov_len = sl; m.msg_iovlen = sn; }
                    if (r > 0) {
                        if (oob_track) oob_advance_after_recv_locked(s, fd, (size_t)r);
                        complete_connecting_locked(s, &afd_done);
                        got += (size_t)r;
                        if (got >= total) break;
                        continue;
                    }
                    if (r < 0 && errno == EAGAIN && !got && !may_wait(&m)) errno = EFAULT;
                    break;
                }
                if (got >= total || r == 0 || (r < 0 && errno != EAGAIN && got > 0)) {
                    if (r < 0 && errno != EAGAIN) note_stream_rst(s, errno);
                    if (!got && r == 0) {
                        if (int pe = stream_eof_err_locked(s, 0, 0)) {
                            DWORD st = errno_status(pe);
                            pthread_mutex_unlock(&s->m);
                            if (!afd_done.empty()) afd_finish(afd_done);
                            __atomic_store_n(&ov->Internal, (ULONG_PTR)st, __ATOMIC_SEQ_CST);
                            tt_ov_wake_if_needed(ov);
                            set_wsa(status_wsa(st));
                            return SOCKET_ERROR;
                        }
                    }
                    if (__builtin_expect(s->notify != nullptr, 0)) tt_ws2_notify_on_recv(s, fd, true);
                    reenable_locked(s, WS_FD_READ | WS_FD_OOB, true, true);
                    pthread_mutex_unlock(&s->m);
                    if (!afd_done.empty()) afd_finish(afd_done);
                    if (bytes) *bytes = (DWORD)got;
                    finish_inline(owner, ov, (ws_cb)cb, 0, (DWORD)got, cb_ex);
                    return 0;
                }
                if (r < 0 && errno != EAGAIN) {
                    int e = errno; note_stream_rst(s, e);
                    DWORD st = errno_status(e);
                    pthread_mutex_unlock(&s->m);
                    if (!afd_done.empty()) afd_finish(afd_done);
                    __atomic_store_n(&ov->Internal, (ULONG_PTR)st, __ATOMIC_SEQ_CST);
                    tt_ov_wake_if_needed(ov);
                    set_wsa(status_wsa(st));
                    return SOCKET_ERROR;
                }
                sock_op *op = new_op(owner, ov, cb, cb_ex);
                if (!op || !set_iov(op, iov_stk, n, total)) {
                    pthread_mutex_unlock(&s->m);
                    if (op) discard(op);
                    if (!afd_done.empty()) afd_finish(afd_done);
                    set_wsa(WSAENOBUFS);
                    return SOCKET_ERROR;
                }
                op->kind = OP_RECV; op->flags = flags;
                op->done = got;
                op->from = from; op->fromlen = fromlen; op->msg = msg;
                if (!ov_init_pending_locked(ov, cb != nullptr, false)) {
                    pthread_mutex_unlock(&s->m); discard(op);
                    if (!afd_done.empty()) afd_finish(afd_done);
                    set_wsa(WSAEFAULT); return SOCKET_ERROR;
                }
                if (!s->rq.push_back(op)) {
                    pthread_mutex_unlock(&s->m); discard(op);
                    if (!afd_done.empty()) afd_finish(afd_done);
                    set_wsa(WSAENOBUFS); return SOCKET_ERROR;
                }
                op_mark_busy(op);
                __atomic_store_n(&s->rq_len, (uint32_t)s->rq.size(), __ATOMIC_RELEASE);
                reenable_locked(s, WS_FD_READ | WS_FD_OOB, false, false);
                int qrc = queued_unlock(s);
                if (!afd_done.empty()) afd_finish(afd_done);
                return qrc;
            }
            if (s->type == SOCK_STREAM && !(flags & (MSG_OOB | MSG_PEEK))) stash_oob_locked(s, fd);
            bool oob_track = s->type == SOCK_STREAM && !(flags & (MSG_OOB | MSG_PEEK)) &&
                             (__atomic_load_n(&s->oob_used, __ATOMIC_RELAXED) || !s->oob_ghost_offsets.empty() || s->oob_urg_in_skb);
            size_t ghost_cap = oob_track ? oob_skip_leading_ghosts_locked(s, fd) : 0;
            if (udp_icmp_recv_pending(s)) {
                DWORD st = recv_status(s, errno);
                reenable_locked(s, WS_FD_READ | WS_FD_OOB, true, true);
                pthread_mutex_unlock(&s->m);
                __atomic_store_n(&ov->Internal, (ULONG_PTR)st, __ATOMIC_SEQ_CST);
                tt_ov_wake_if_needed(ov);
                set_wsa(status_wsa(st));
                return SOCKET_ERROR;
            }
            msghdr m = {}; sockaddr_storage ss; alignas(16) char cbuf[512];
            size_t vn = n, si = 0, sl = 0, sn = vn;
            bool restore_iov = cap_iov_for_ghost(iov_stk, vn, ghost_cap, si, sl, sn);
            m.msg_iov = vn ? iov_stk : nullptr; m.msg_iovlen = vn;
            if (from) { m.msg_name = &ss; m.msg_namelen = sizeof ss; }
            if (msg) { m.msg_control = cbuf; m.msg_controllen = sizeof cbuf; }
            ssize_t r;
            for (;;) {
                r = recv_user(s, fd, &m, (flags & ~MSG_WAITALL) | MSG_DONTWAIT, !(flags & MSG_WAITALL), true);
                if (r >= 0) break;
                int u = udp_icmp_recv(s, fd, errno);
                if (u == 1) errno = ECONNRESET;
                if (u) break;
            }
            if (restore_iov) { iov_stk[si].iov_len = sl; m.msg_iovlen = sn; }
            if (r > 0 && oob_track) oob_advance_after_recv_locked(s, fd, (size_t)r);
            if (r < 0 && errno == EAGAIN && !may_wait(&m)) errno = EFAULT;
            if (int pe = stream_eof_err_locked(s, r, errno)) { r = -1; errno = pe; }
            if (r >= 0) {
                std::vector<afd_poll *> afd_done;
                complete_connecting_locked(s, &afd_done);
                if (from && fromlen) addr_out(&ss, m.msg_namelen, from, fromlen);
                bool trunc = (m.msg_flags & MSG_TRUNC) && s->type != SOCK_STREAM;
                bool ctrunc = false;
                if (msg) {
                    ULONG wf = ctl_to_win(s, &m, msg) | (trunc ? WMSG_TRUNC : 0);
                    tt_poke(&msg->dwFlags, wf);
                    ctrunc = (wf & WMSG_CTRUNC) != 0;
                }
                DWORD st = (trunc || ctrunc) ? S_BUFFER_OVERFLOW : 0;
                bool pend_trunc = trunc && !total;   /* Win11 26100 sweep162 arrays_overlapped */
                if (__builtin_expect(s->notify != nullptr, 0) && !(flags & MSG_PEEK) && s->type == SOCK_STREAM)
                    tt_ws2_notify_on_recv(s, fd, true);
                reenable_locked(s, WS_FD_READ | WS_FD_OOB, !(flags & MSG_PEEK), true);
                pthread_mutex_unlock(&s->m);
                if (!afd_done.empty()) afd_finish(afd_done);
                if (bytes && !pend_trunc) *bytes = (DWORD)r;
                finish_inline(owner, ov, (ws_cb)cb, st, (DWORD)r, cb_ex, !pend_trunc);
                int e = status_wsa(st);
                if (e) { set_wsa((pend_trunc || (cb && st == S_BUFFER_OVERFLOW)) ? WSA_IO_PENDING : e); return SOCKET_ERROR; }
                return 0;
            }
            if (errno != EAGAIN) {
                int e = errno;
                note_stream_rst(s, e);
                DWORD st = recv_status(s, e);
                if (e == ECONNRESET && is_udp(s)) reenable_locked(s, WS_FD_READ | WS_FD_OOB, true, true);
                pthread_mutex_unlock(&s->m);
                __atomic_store_n(&ov->Internal, (ULONG_PTR)st, __ATOMIC_SEQ_CST);
                tt_ov_wake_if_needed(ov);
                set_wsa(status_wsa(st));
                return SOCKET_ERROR;
            }
        }
    } else if (msghdr m = {}; m.msg_iov = iov_stk, m.msg_iovlen = n, !may_wait(&m)) {   /* behind another receive */
        pthread_mutex_unlock(&s->m);
        __atomic_store_n(&ov->Internal, (ULONG_PTR)0xC0000005u, __ATOMIC_SEQ_CST);
        tt_ov_wake_if_needed(ov);
        set_wsa(WSAEFAULT);
        return SOCKET_ERROR;
    }
    sock_op *op = new_op(owner, ov, cb, cb_ex);
    if (!op || !set_iov(op, iov_stk, n, total)) {
        pthread_mutex_unlock(&s->m);
        if (op) discard(op);
        set_wsa(WSAENOBUFS);
        return SOCKET_ERROR;
    }
    op->kind = OP_RECV; op->flags = flags;
    op->from = from; op->fromlen = fromlen; op->msg = msg;
    if (!ov_init_pending_locked(ov, cb != nullptr, false)) {
        pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAEFAULT); return SOCKET_ERROR;
    }
    if (!s->rq.push_back(op)) { pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
    op_mark_busy(op);
    __atomic_store_n(&s->rq_len, (uint32_t)s->rq.size(), __ATOMIC_RELEASE);
    reenable_locked(s, WS_FD_READ | WS_FD_OOB, false, false);
    return queued_unlock(s);
}
/* start an overlapped operation: 0 when it finished at once (completion still queued, as on
 * Windows), else SOCKET_ERROR with WSA_IO_PENDING or the error */
int tt_ws2::submit(tt_sock *s, sock_op *op, bool read_side, DWORD *bytes)
{
    WSAOV *ov = op->ov;
    if (!user_writable(ov, sizeof *ov)) { discard(op); set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    struct ObjRelGuard { tt_object *o = nullptr; ~ObjRelGuard() { if (o) tt_object_release(o); } } old_ls;
    SndSlowGuard sg(read_side ? nullptr : s);
    pthread_mutex_lock(&s->m);
    if (s->closed) { pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
    if (op->kind == OP_ACCEPT && op->acc && op->acc->u.file.sock) {
        tt_sock *as = op->acc->u.file.sock;
        pthread_mutex_lock(&as->m);
        bool dead_acc = as->closed;
        if (!dead_acc) {
            old_ls.o = as->accept_listener;
            as->accept_listener = op->owner;
            __atomic_add_fetch(&op->owner->refs, 1, __ATOMIC_ACQ_REL);
        }
        pthread_mutex_unlock(&as->m);
        if (dead_acc) { pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
    }
    /* Windows resets ov->hEvent before starting an overlapped operation (with a completion routine,
     * hEvent is caller context and left untouched). */
    if (!ov_init_pending_locked(ov, op->cb != nullptr, true)) {
        pthread_mutex_unlock(&s->m); discard(op); set_wsa(WSAEFAULT); return SOCKET_ERROR;
    }
    op_mark_busy(op);
    LazyDeque<sock_op *> &q = read_side ? s->rq : s->wq;
    std::vector<afd_poll *> afd_done;
    if (q.empty()) {
        DWORD st = 0;
        bool was_conn = (s->state == ST_CONNECTING);
        int a = attempt(s, op, &st, true);
        if (was_conn && s->state != ST_CONNECTING) {
            if (s->afd_polls) afd_ready(s, 0, afd_done);
            update_interest(s);
        }
        if (!a && op->kind == OP_RECV) {
            msghdr m = {}; m.msg_iov = op->iov_data(); m.msg_iovlen = op->iov_size();
            if (!may_wait(&m)) { st = 0xC0000005u; a = 1; }
        }
        if (a == 2) { pthread_mutex_unlock(&s->m); if (!afd_done.empty()) afd_finish(afd_done); set_wsa(WSA_IO_PENDING); return SOCKET_ERROR; }
        if (a == 1) {
            if (selected(s) && !s->deferred_reenable) update_interest(s);
            pthread_mutex_unlock(&s->m);
            if (!afd_done.empty()) afd_finish(afd_done);
            int e = status_wsa(st);
            if (st == 0xC0000206 && op->kind == OP_SEND) {   /* oversized UDP datagram: pending completion with WSAEMSGSIZE */
                finish(op, st, false);
                set_wsa(WSA_IO_PENDING);
                return SOCKET_ERROR;
            }
            if (st && st != S_BUFFER_OVERFLOW) {   /* failed at once: no completion */
                __atomic_store_n(&ov->Internal, (ULONG_PTR)st, __ATOMIC_SEQ_CST);
                tt_ov_wake_if_needed(ov);
                discard(op);
                set_wsa(e);
                return SOCKET_ERROR;
            }
            if (op->late) { finish(op, st, false); set_wsa(WSA_IO_PENDING); return SOCKET_ERROR; }
            if (bytes) *bytes = (DWORD)op->done;
            bool has_cb = op->cb != nullptr;
            finish(op, st, true);
            if (e) { set_wsa(has_cb && st == S_BUFFER_OVERFLOW ? WSA_IO_PENDING : e); return SOCKET_ERROR; }
            return 0;
        }
    }
    if (!q.push_back(op)) {
        pthread_mutex_unlock(&s->m);
        if (!afd_done.empty()) afd_finish(afd_done);
        discard(op);
        set_wsa(WSAENOBUFS);
        return SOCKET_ERROR;
    }
    __atomic_store_n(read_side ? &s->rq_len : &s->wq_len, (uint32_t)q.size(), __ATOMIC_RELEASE);
    int qrc = queued_unlock(s);
    if (!afd_done.empty()) afd_finish(afd_done);
    return qrc;
}
/* ls->m held: cancel AcceptEx ops that moved onto their accept socket's rq (lock order: ls->m -> as->m) */
template <class Push>
static void cancel_accepted_impl(tt_sock *ls, void *ov, tt_thread *only, bool &fin, Push &&push)
{
    for (auto it = ls->accepted_ops.begin(); it != ls->accepted_ops.end(); ) {
        sock_op *op = *it;
        if ((ov && op->ov != ov) || (only && (op->issuer & ~ISSUER_UNTRACKED) != only->serial)) { ++it; continue; }
        tt_sock *as = op->acc ? op->acc->u.file.sock : nullptr;
        bool found = false;
        if (as) {
            pthread_mutex_lock(&as->m);
            for (auto ait = as->rq.begin(); ait != as->rq.end(); ++ait) {
                if (*ait == op) {
                    as->rq.erase(ait);
                    qlen_store_wake(as, &as->rq_len, &as->rq_waiting, (uint32_t)as->rq.size());
                    update_interest(as);
                    found = true;
                    if (!fin) { finishing_begin(); fin = true; }
                    break;
                }
            }
            pthread_mutex_unlock(&as->m);
        }
        if (found) {
            op->tracked = false;
            push(op);
        }
        it = ls->accepted_ops.erase(it);
    }
}
void tt_ws2::cancel_accepted_locked(tt_sock *ls, void *ov, tt_thread *only, std::vector<sock_op *> &out, bool &fin)
{
    cancel_accepted_impl(ls, ov, only, fin, [&](sock_op *op) {
        if (tt::try_vec_grow(out, out.size() + 1)) out.push_back(op);
        else { op->free_next = tls_oom_cancel_head; tls_oom_cancel_head = op; }
    });
}
bool tt_sock_cancel(tt_object *o, void *ov, tt_thread *only)
{
    tt_sock *s = o->u.file.sock;
    if (!s) return false;
    sock_op *c_head = nullptr, *c_tail = nullptr;
    bool fin = false;
    pthread_mutex_lock(&s->m);
    for (LazyDeque<sock_op *> *q : { &s->rq, &s->wq, &s->notes })
        for (auto it = q->begin(); it != q->end(); )
            if ((!ov || (*it)->ov == ov) && (!only || ((*it)->issuer & ~ISSUER_UNTRACKED) == only->serial)) {
                sock_op *op = *it;
                if (op->connect_retry) {
                    op->connect_retry = false;
                    op->connect_retry_gen = 0;
                    if (s->state == ST_CONNECTING) __atomic_store_n(&s->state, ST_FRESH, __ATOMIC_RELEASE);
                }
                op->free_next = nullptr;
                if (c_tail) c_tail->free_next = op;
                else c_head = op;
                c_tail = op;
                it = q->erase(it);
            } else ++it;
    qlen_store_wake(s, &s->rq_len, &s->rq_waiting, (uint32_t)s->rq.size());
    qlen_store_wake(s, &s->wq_len, &s->wq_waiting, (uint32_t)s->wq.size());
    if (s->wq.empty()) {
        if (s->snd_shut_pending && !s->snd_buf && o->u.file.fd >= 0) {
            s->snd_shut_pending = false;
            shutdown(o->u.file.fd, SHUT_WR);
        }
    }
    if (c_head) { finishing_begin(); fin = true; }
    cancel_accepted_impl(s, ov, only, fin, [&](sock_op *op) {
        op->free_next = nullptr;
        if (c_tail) c_tail->free_next = op;
        else c_head = op;
        c_tail = op;
    });
    if (c_head) update_interest(s);
    pthread_mutex_unlock(&s->m);
    bool any = c_head != nullptr;
    if (fin) {
        for (sock_op *op = c_head; op; ) {
            sock_op *nx = op->free_next;
            op->free_next = nullptr;
            finish(op, S_CANCELLED, false);
            op = nx;
        }
        finishing_end();
    }
    bool polled = afd_cancel(o, ov, only);
    wait_finishing();   /* always: the reactor may still be finishing another op or poll it took off this handle */
    return any || polled;
}
bool tt_sock_synchronous(tt_object *o) { return o->u.file.sock->sync_io; }
void tt_sock_cancel_thread(tt_thread *t)
{
    if (!t || !t->serial) return;
    issuer_shard &sh = g_issuer_shards[t->serial & 63u];
    if (!__atomic_load_n(&sh.total, __ATOMIC_ACQUIRE)) return;
    for (;;) {
        tt_object *batch[32];
        size_t bn = 0;
        {
            tt::SysvScopedLock l(sh.m);
            for (issuer_entry &e : sh.entries) {
                if (e.issuer == t->serial && !e.cancelling) {
                    e.cancelling = true;
                    if (!__atomic_load_n(&e.owner->port, __ATOMIC_ACQUIRE) && tt_object_try_ref(e.owner))
                        batch[bn++] = e.owner;
                    if (bn == 32) break;
                }
            }
        }
        if (!bn) break;
        for (size_t i = 0; i < bn; i++) {
            /* Win11 (Vista+): overlapped I/O on an IOCP-bound socket survives thread exit (only non-IOCP I/O cancels). */
            if (batch[i]->u.file.sock && !__atomic_load_n(&batch[i]->port, __ATOMIC_ACQUIRE))
                tt_sock_cancel(batch[i], nullptr, t);
            tt_object_release(batch[i]);
        }
    }
}
void tt_sock_destroy(tt_object *o)
{
    tt_sock *s = o->u.file.sock;
    o->u.file.sock = nullptr;
    excl_bind_remove(s);
    if (s->accept_listener) { tt_object_release(s->accept_listener); s->accept_listener = nullptr; }
    if (s->ev) {
        tt_object *old = ev_bind_set_locked(s, nullptr);
        if (old) tt_object_release(old);
    }
    if (s->deferred_fd >= 0) close(s->deferred_fd);
    free(s->snd_buf); s->snd_buf = nullptr;
    pthread_mutex_destroy(&s->wm);
    pthread_mutex_destroy(&s->m);
    delete s;
}

/* ---- socket lookup */

__thread FARPROC tt_ws2::blocking_hook;
tt::FiberVal<bool> tt_ws2::in_blocking, tt_ws2::cancel_blocking;
bool tt_ws2::winsock2_caller() { return (BYTE)__atomic_load_n(&wsa_version, __ATOMIC_RELAXED) >= 2; }
struct alignas(64) adopt_stripe { pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER; };
static adopt_stripe adopt_locks[16];
static pthread_mutex_t &adopt_lock_of(const tt_object *o) { return adopt_locks[((uintptr_t)o >> 6) & 15].m; }
extern void tt_sock_last_close(tt_object *o);
static uint64_t next_sock_serial()
{
    static uint64_t serials;
    return __atomic_add_fetch(&serials, 1, __ATOMIC_RELAXED);
}
tt_sock *tt_ws2::sock_new(tt_object *o, int family, int type, int proto)
{
    tt_sock *s = new (std::nothrow) tt_sock();
    if (!s) return nullptr;
    s->o = o; s->family = family; s->type = type; s->proto = proto;
    s->serial = next_sock_serial();
    o->u.file.sock = s; o->u.file.overlapped = true;
    return s;
}
/* a file handle holding a host socket (inherited, _get_osfhandle): give it Winsock state */
tt_sock *tt_ws2::adopt(tt_object *o)
{
    if (tt_sock *ex = __atomic_load_n(&o->u.file.sock, __ATOMIC_ACQUIRE)) return ex;
    tt_sock *s = nullptr;
    {
        tt::SysvScopedLock lk(adopt_lock_of(o));
        if (o->u.file.sock) return o->u.file.sock;
        int fd = __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE);
        struct stat st;
        if (fd < 0 || fstat(fd, &st) || !S_ISSOCK(st.st_mode)) return nullptr;
        int type = 0, proto = 0, acc = 0; socklen_t l = sizeof type;
        getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &l); l = sizeof proto;
        getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &proto, &l); l = sizeof acc;
        getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &acc, &l);
        sockaddr_storage ss{}; socklen_t sl = sizeof ss;
        bool got_local = getsockname(fd, (sockaddr *)&ss, &sl) == 0;
        int family = got_local ? ss.ss_family : AF_INET;
        bool is_bound = false;
        if (got_local) {
            if (type == SOCK_RAW) {
                /* Linux sets sin_port/sin6_port = htons(proto) on unbound SOCK_RAW sockets. */
                if (family == AF_INET && sl >= sizeof(sockaddr_in)) is_bound = ((const sockaddr_in *)&ss)->sin_addr.s_addr != 0;
                else if (family == AF_INET6 && sl >= sizeof(sockaddr_in6)) is_bound = !IN6_IS_ADDR_UNSPECIFIED(&((const sockaddr_in6 *)&ss)->sin6_addr);
            } else if (family == AF_INET && sl >= sizeof(sockaddr_in)) is_bound = ((const sockaddr_in *)&ss)->sin_port != 0 || ((const sockaddr_in *)&ss)->sin_addr.s_addr != 0;
            else if (family == AF_INET6 && sl >= sizeof(sockaddr_in6)) is_bound = ((const sockaddr_in6 *)&ss)->sin6_port != 0;
            else if (family == AF_UNIX && sl > sizeof(sa_family_t)) is_bound = true;
        }
        int fl = fcntl(fd, F_GETFL);
        if (fl >= 0 && !(fl & O_NONBLOCK)) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        /* Build and populate tt_sock completely before publishing under per-object stripe lock so
         * readers never observe a half-initialized tt_sock and concurrent closes cannot race FD reuse. */
        s = new (std::nothrow) tt_sock();
        if (!s) return nullptr;
        s->o = o; s->family = family; s->type = type; s->proto = proto;
        s->serial = next_sock_serial();
        s->sync_io = !o->u.file.overlapped;
        __atomic_store_n(&s->dup_other_proc, true, __ATOMIC_RELAXED);
        if (is_bound) __atomic_store_n(&s->bound_fd, fd, __ATOMIC_RELAXED);
        struct timeval tv{}; l = sizeof tv;
        if (!getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, &l) && (tv.tv_sec > 0 || tv.tv_usec > 0))
            s->rcv_ms = (DWORD)((uint64_t)tv.tv_sec * 1000u + (uint64_t)tv.tv_usec / 1000u);
        tv = {}; l = sizeof tv;
        if (!getsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, &l) && (tv.tv_sec > 0 || tv.tv_usec > 0))
            s->snd_ms = (DWORD)((uint64_t)tv.tv_sec * 1000u + (uint64_t)tv.tv_usec / 1000u);
        int optv = 0; l = sizeof optv;
        if (!getsockopt(fd, SOL_SOCKET, SO_BROADCAST, &optv, &l) && optv)
            __atomic_store_n(&s->so_broadcast, true, __ATOMIC_RELAXED);
        optv = 0; l = sizeof optv;
        if (!getsockopt(fd, SOL_SOCKET, SO_OOBINLINE, &optv, &l) && optv)
            __atomic_store_n(&s->oob_inline, true, __ATOMIC_RELAXED);
        struct linger lg{}; l = sizeof lg;
        if (!getsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, &l) && lg.l_onoff) {
            if (!tt::try_vec_grow(s->emu, s->emu.size() + 1u)) { delete s; return nullptr; }
            s->emu.push_back({ ((uint32_t)0xFFFFu << 16) ^ 0x0080u, (int)lg.l_onoff });
        }
        if (family == AF_INET) {
            optv = 0; l = sizeof optv;
            if (!getsockopt(fd, IPPROTO_IP, IP_RECVTOS, &optv, &l) && optv) s->rcv_opts |= 1;
            if (type == SOCK_DGRAM) {
                optv = 0; l = sizeof optv;
                if (!getsockopt(fd, IPPROTO_IP, IP_RECVERR, &optv, &l)) s->udp_connreset = optv != 0;
            }
        } else if (family == AF_INET6) {
            optv = 0; l = sizeof optv;
            if (!getsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, &optv, &l) && optv) s->rcv_opts |= 4;
            if (type == SOCK_DGRAM) {
                optv = 0; l = sizeof optv;
                if (!getsockopt(fd, IPPROTO_IPV6, IPV6_RECVERR, &optv, &l)) s->udp_connreset = optv != 0;
            }
        }
        sl = sizeof ss;
        if (acc) s->state = ST_LISTENING;
        else if (!getpeername(fd, (sockaddr *)&ss, &sl)) {
            s->state = ST_CONNECTED; s->peer = ss; s->peer_len = sl;
            if (type == SOCK_STREAM) {
                struct pollfd pfd = { fd, 0, 0 };
                if (poll(&pfd, 1, 0) >= 0 && !(pfd.revents & POLLERR) && send(fd, "", 0, MSG_NOSIGNAL) < 0 && errno == EPIPE)
                    __atomic_store_n(&s->wr_shut, true, __ATOMIC_RELAXED);
            }
        } else s->state = ST_FRESH;
        __atomic_store_n(&o->u.file.sock, s, __ATOMIC_SEQ_CST);
    }
    /* Dekker pair with tt_io_last_close: if the last handle closed while sock was still null, tear down now. */
    if (__atomic_load_n(&o->handles, __ATOMIC_SEQ_CST) <= 0) tt_sock_last_close(o);
    return s;
}
/* Cross-process handle inheritance / DuplicateHandle socket state export/import (NH-01). */
uint32_t tt_sock_export_state(tt_object *o)
{
    tt_sock *s = __atomic_load_n(&o->u.file.sock, __ATOMIC_ACQUIRE);
    if (!s) return 0;
    extern void tt_sock_mark_shared(tt_object *o);
    tt_sock_mark_shared(o);
    return 1u |
           (s->nonblock ? 2u : 0u) |
           (__atomic_load_n(&s->rd_shut, __ATOMIC_ACQUIRE) ? 4u : 0u) |
           (__atomic_load_n(&s->wr_shut, __ATOMIC_ACQUIRE) ? 8u : 0u) |
           (s->sync_io ? 16u : 0u);
}
void tt_sock_import_state(tt_object *o, uint32_t state)
{
    /* o is brand-new in tt_object_import (handles == 0 before tt_handle_install); keep handles > 0 across adopt()
     * so adopt()'s Dekker last-close check does not prematurely close o->u.file.fd. */
    __atomic_add_fetch(&o->handles, 1, __ATOMIC_ACQ_REL);
    tt_sock *s = tt_ws2::adopt(o);
    __atomic_sub_fetch(&o->handles, 1, __ATOMIC_ACQ_REL);
    if (!s) return;
    if (state & 2u) s->nonblock = true;
    if (state & 4u) __atomic_store_n(&s->rd_shut, true, __ATOMIC_RELEASE);
    if (state & 8u) __atomic_store_n(&s->wr_shut, true, __ATOMIC_RELEASE);
    if (state & 16u) { s->sync_io = true; o->u.file.overlapped = false; }
}
tt_thread *tt_ws2::tt_current_or_null() { return tt_thread_has_teb() ? tt_current() : nullptr; }
/* the calling thread's tt_thread, remembered per host thread (tt_thread_has_teb makes two system
 * calls: every sref paid them). Only a found one is kept: a native thread may be given a TEB later. */
__thread tt_thread *tt_ws2::sock_me;
static __attribute__((noinline)) void sref_close_retired(tt_sock *s)
{
    tt::SysvScopedLock l(s->m);
    if (!__atomic_load_n(&s->inflight, __ATOMIC_SEQ_CST)) close_retired_locked(s);
}
void tt_ws2::pin_drop(tt_sock *pin)   /* (in a no-suspend region: count and close as one step for a TerminateThread) */
{
    if (!__atomic_sub_fetch(&pin->inflight, 1, __ATOMIC_SEQ_CST) && __atomic_load_n(&pin->nretired, __ATOMIC_SEQ_CST))
        sref_close_retired(pin);
}
WINAPI __attribute__((noinline, cold)) void tt_ws2::sref_close_retired_ms(tt_sock *s) { sref_close_retired(s); }
__attribute__((noinline)) uintptr_t tt_ws2::cur_sp() { return (uintptr_t)__builtin_frame_address(0); }
/* (in a no-suspend region) -1: not recorded (no memory) */
int tt_ws2::pins_add(tt_thread *t, tt_sock *s, tt_object *o, uintptr_t mark)
{
    pin_table *pt = (pin_table *)t->sock_pins;
    if (!pt || pt->n == pt->cap) {
        if (pt && pt->cap > (uint32_t)(INT_MAX / 2)) return -1;
        uint32_t cap = pt ? pt->cap * 2u : 16u;
        size_t rec_bytes = 0, total_bytes = 0;
        if (!tt::checked_mul((size_t)cap, sizeof(pin_rec), &rec_bytes) ||
            !tt::checked_add(sizeof(pin_table), rec_bytes, &total_bytes))
            return -1;
        pin_table *np = (pin_table *)realloc(pt, total_bytes);
        if (!np) return -1;
        if (!pt) { np->n = 0; np->low = UINTPTR_MAX; }
        np->cap = cap; t->sock_pins = pt = np;
    }
    pt->r[pt->n] = { s, o, mark };
    if (mark < pt->low) pt->low = mark;
    return (int)pt->n++;
}
void tt_ws2::pins_trim(pin_table *pt) { while (pt->n && !pt->r[pt->n - 1].pin) pt->n--; if (!pt->n) pt->low = UINTPTR_MAX; }
static inline void ws2_live_stack(const tt_thread *t, uintptr_t *lo_out, uintptr_t *hi_out)
{
    uintptr_t lo = 0, hi = 0;
    uint8_t *teb = t ? __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE) : nullptr;
    if (teb) {
        void *v = nullptr;
        if (lo_out && tt_peek_ptr(teb + TEB_StackLimit, &v)) lo = (uintptr_t)v;
        if (hi_out && tt_peek_ptr(teb + TEB_StackBase, &v)) hi = (uintptr_t)v;
    }
    if (lo_out) *lo_out = lo ? lo : (t ? (uintptr_t)__atomic_load_n(&t->stack_limit, __ATOMIC_ACQUIRE) : 0);
    if (hi_out) *hi_out = hi ? hi : (t ? (uintptr_t)__atomic_load_n(&t->stack_base, __ATOMIC_ACQUIRE) : 0);
}
/* drops t's records of frames below `below` on its current stack (all: every record) with their pins and
 * object references, as the destructors would have */
void tt_ws2::pins_drop_below(tt_thread *t, uintptr_t below, bool all)
{
    for (;;) {
        tt_object *rel[16]; int k = 0;
        bool more = false;
        tt_nosuspend_enter();
        pin_table *pt = (pin_table *)t->sock_pins;
        uintptr_t lo = 0, hi = 0;
        ws2_live_stack(t, &lo, &hi);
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
/* qwave.cpp: the IP traffic class of a socket's descriptor (IP_TOS / IPV6_TCLASS): *old gets the value it has, tclass >= 0
 * replaces it. serial: the socket's (tt_sock::serial); want != 0: only that socket, another one under the SOCKET value is
 * WSAENOTSOCK (review 117 L8). 0, or the Winsock error (WSANOTINITIALISED, WSAENOTSOCK, WSAEAFNOSUPPORT for a socket
 * that is not IP). An IPv6 socket gets IP_TOS too: its IPv4-mapped packets of a dual-stack socket use that (L12) */
int tt_sock_traffic_class(SOCKET h, int tclass, int *old, uint64_t want, uint64_t *serial)
{
    sref r;
    if (!r.get(h)) return wsa_error;
    if (want && r.s->serial != want) return WSAENOTSOCK;
    if (serial) *serial = r.s->serial;
    int lvl, opt;
    if (r.s->family == AF_INET) { lvl = IPPROTO_IP; opt = IP_TOS; }
    else if (r.s->family == AF_INET6) { lvl = IPPROTO_IPV6; opt = IPV6_TCLASS; }
    else return WSAEAFNOSUPPORT;
    int cur = 0; socklen_t l = sizeof cur;
    if (getsockopt(r.fd, lvl, opt, &cur, &l)) return errno_to_wsa(errno);
    if (old) *old = cur;
    if (tclass >= 0 && setsockopt(r.fd, lvl, opt, &tclass, sizeof tclass)) return errno_to_wsa(errno);
    if (tclass >= 0 && r.s->family == AF_INET6) setsockopt(r.fd, IPPROTO_IP, IP_TOS, &tclass, sizeof tclass);   /* (v6-only: refused, fine) */
    return 0;
}
tt_object *tt_ws2::sock_create(int fd, int family, int type, int proto)
{
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) return NULL;   /* out of memory: fd stays the caller's */
    o->u.file.fd = fd;
    tt_sock *s = sock_new(o, family, type, proto);
    if (!s) { o->u.file.fd = -1; tt_object_release(o); return NULL; }
    s->provider = true;
    return o;
}
extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
SOCKET tt_ws2::sock_publish(tt_object *o, bool inherit, tt::Ref *keep)
{
    if (keep) {
        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
        *keep = tt::Ref(o);
    }
    /* SIB-H17HR-9: install OBJ_INHERIT (bit 0) and WSA socket tag (bit 2 = 4u) atomically before publication. */
    HANDLE h = tt_handle_alloc_flags_access(o, (uint8_t)((inherit ? 1u : 0u) | 4u),
                                            0x0016019Fu /* FILE_GENERIC_READ | FILE_GENERIC_WRITE | WRITE_DAC */);
    if (!h) {
        o->u.file.fd = -1;   /* caller closes fd on INVALID_SOCKET */
        if (keep) *keep = tt::Ref();
        tt_object_release(o);
        set_wsa(WSAEMFILE);
        return INVALID_SOCKET;
    }
    return (SOCKET)h;
}

/* the last WSACleanup destroys the process's sockets, every handle of them, as on Windows (Wine sock.c
 * test_WithWSAStartup: afterwards their calls fail with WSAENOTSOCK) */
static void close_all_sockets()
{
    std::vector<HANDLE> hs((size_t)tt_handle_enum(NULL, 0, false) + 64);
    int n = tt_handle_enum(hs.data(), (int)hs.size(), false);
    for (int i = 0; i < n; i++) {
        tt_object *o = tt_handle_get(hs[i], TT_OBJ_FILE);
        if (!o) continue;
        tt_sock *s = o->u.file.sock;
        /* by object: a thread that closed this socket and opened a file meanwhile keeps its file (bug: closed by value) */
        if (s && s->provider) {
            __atomic_add_fetch(&s->closing_by_closesocket, 1, __ATOMIC_ACQ_REL);
            tt_handle_close_if(hs[i], o);
            __atomic_sub_fetch(&s->closing_by_closesocket, 1, __ATOMIC_RELEASE);
        }
        tt_object_release(o);
    }
    drain_sock_op_pool();
    drain_apc_args_pool();
}
/* Leaf lock mapping a WSAEventSelect event object -> bound tt_sock* list so waits/queries on the
 * event can flush deferred FD_READ/FD_OOB re-arms synchronously without per-packet epoll_ctl(MOD).
 * Lock order: s->m -> ev_bind_lock (tt_sock_ev_flush never takes s->m under ev_bind_lock). */
static pthread_mutex_t ev_bind_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<tt_object *, std::vector<tt_sock *>> ev_binds;

static bool ev_bind_insert_locked(tt_object *ev, tt_sock *s)
{
    auto it = ev_binds.find(ev);
    if (it == ev_binds.end()) {
        if (!tt::try_hash_insert_probe(ev_binds)) return false;
        it = ev_binds.emplace(ev, std::vector<tt_sock *>()).first;
    }
    auto &v = it->second;
    if (std::find(v.begin(), v.end(), s) == v.end()) {
        if (!tt::try_vec_grow(v, v.size() + 1)) {
            if (v.empty()) ev_binds.erase(it);
            return false;
        }
        v.push_back(s);
    }
    return true;
}

void tt_ws2::ev_bind_attach(tt_object *ev, tt_sock *s)
{
    if (!ev) return;
    tt::SysvScopedLock l(ev_bind_lock);
    s->ev_bind_oom = !ev_bind_insert_locked(ev, s);
}
tt_object *tt_ws2::ev_bind_set_locked(tt_sock *s, tt_object *new_ev)
{
    tt_object *old = s->ev;
    if (s->deferred_reenable) {
        LONG def = s->deferred_reenable;
        __atomic_store_n(&s->deferred_reenable, (LONG)0, __ATOMIC_RELEASE);
        if (old) __atomic_sub_fetch(&old->sock_ev_dirty, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&s->enabled, s->enabled | def, __ATOMIC_RELAXED);
        __atomic_store_n(&s->quiet, false, __ATOMIC_RELAXED);
    }
    s->ev = new_ev;
    if (old != new_ev) {
        tt::SysvScopedLock l(ev_bind_lock);
        if (old) {
            auto it = ev_binds.find(old);
            if (it != ev_binds.end()) {
                auto &v = it->second;
                for (size_t i = 0; i < v.size(); ) {
                    if (v[i] == s) { v[i] = v.back(); v.pop_back(); }
                    else i++;
                }
                if (v.empty()) ev_binds.erase(it);
            }
        }
        s->ev_bind_oom = new_ev ? !ev_bind_insert_locked(new_ev, s) : false;
    }
    return old;
}
/* s->m held: materialize deferred FD_READ/FD_OOB re-arm. Runs a single non-blocking poll(0) so
 * partial-read-then-wait/enum preserves exact Win32 semantics synchronously, then re-arms epoll. */
void tt_ws2::flush_deferred_locked(tt_sock *s)
{
    LONG def = s->deferred_reenable;
    if (!def) return;
    __atomic_store_n(&s->deferred_reenable, (LONG)0, __ATOMIC_RELEASE);
    if (s->ev) __atomic_sub_fetch(&s->ev->sock_ev_dirty, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&s->enabled, s->enabled | def, __ATOMIC_RELAXED);
    __atomic_store_n(&s->quiet, false, __ATOMIC_RELAXED);
    if (s->closed || !selected(s)) return;
    int fd = s->o->u.file.fd;
    if (fd < 0) return;
    LONG act = s->mask & s->enabled;
    bool check_close = (s->type == SOCK_STREAM && !s->rd_eof && (act & WS_FD_CLOSE));
    if ((s->type != SOCK_STREAM || s->state == ST_CONNECTED) && !s->dead &&
        ((act & (WS_FD_READ | WS_FD_OOB)) || check_close)) {
        short pev = 0;
        if (act & WS_FD_READ) pev |= POLLIN;
        if (!s->rd_eof && (act & WS_FD_OOB)) pev |= POLLPRI;
        if (check_close) pev |= POLLRDHUP;
        LONG fire = 0;
        if (is_udp(s) && (act & WS_FD_READ) && udp_readable_pending(s)) fire |= WS_FD_READ;
        if (s->type == SOCK_STREAM && !s->oob_q.empty() && !s->oob_inline && (act & WS_FD_OOB)) fire |= WS_FD_OOB;
        if (pev) {
            pollfd p = { fd, pev, 0 };
            int pr = poll(&p, 1, 0);
            if (pr > 0) {
                short re = p.revents;
                if ((re & POLLERR) && is_udp(s)) {
                    re &= ~(short)POLLERR;
                    if (udp_poll_err(s, fd)) re |= POLLIN;
                }
                if (s->type != SOCK_STREAM) {
                    if ((re & (POLLIN | POLLERR)) && (act & WS_FD_READ)) fire |= WS_FD_READ;
                    if ((re & POLLPRI) && (act & WS_FD_OOB)) fire |= WS_FD_OOB;
                } else {
                    if ((re & POLLPRI) && !s->rd_eof && (act & WS_FD_OOB)) fire |= WS_FD_OOB;
                    if (re & (POLLIN | POLLRDHUP | POLLERR | POLLHUP)) {
                        char c;
                        ssize_t r = recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
                        int err = r < 0 ? errno : 0;
                        if (r < 0 && err != EAGAIN && err != EINTR && !s->peek_err) s->peek_err = err;
                        if (r > 0 && (act & WS_FD_READ)) fire |= WS_FD_READ;
                        if (!r) s->eof_empty = true;
                        int re_rst = __atomic_load_n(&s->reset_err, __ATOMIC_ACQUIRE);
                        if ((r < 0 && err != EAGAIN && err != EINTR) || (r > 0 && (re & POLLERR)) || (!r && ((re & POLLERR) || s->peek_err || re_rst))) {
                            int ce = err ? err : s->peek_err ? s->peek_err : re_rst;
                            note_stream_rst(s, ce ? ce : (!r ? ECONNRESET : 0));
                            if (!s->dead) {
                                s->dead = true;
                                fire |= WS_FD_CLOSE;
                                s->errs[5] = (!ce || ce == ECONNRESET || ce == EPIPE) ? WSAECONNABORTED : errno_to_wsa(ce);
                            }
                        } else if (!s->rd_eof && (r == 0 || (re & (POLLRDHUP | POLLHUP)))) {
                            s->rd_eof = true;
                            fire |= WS_FD_CLOSE;
                            s->errs[5] = 0;
                        }
                    }
                }
            }
        }
        if (fire & WS_FD_READ) s->errs[0] = 0;
        if (fire) post_events(s, fire);
    }
    update_interest(s);
}
void tt_sock_ev_flush(tt_object *ev)
{
    if (!ev || !__atomic_load_n(&ev->sock_ev_dirty, __ATOMIC_ACQUIRE)) return;
    tt_object *stk[16];
    std::vector<tt_object *> heap;
    for (;;) {
        size_t n = 0;
        bool more = false;
        pthread_mutex_lock(&ev_bind_lock);
        auto it = ev_binds.find(ev);
        if (it != ev_binds.end()) {
            for (tt_sock *s : it->second) {
                if (!__atomic_load_n(&s->deferred_reenable, __ATOMIC_ACQUIRE)) continue;
                if (n >= 16 && !tt::try_vec_grow(heap, heap.size() + 1)) { more = true; break; }
                tt_object *o = s->o;
                int refs = __atomic_load_n(&o->refs, __ATOMIC_RELAXED);
                while (refs > 0 && !__atomic_compare_exchange_n(&o->refs, &refs, refs + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {}
                if (refs <= 0) continue;
                if (n < 16) stk[n++] = o;
                else heap.push_back(o);
            }
        }
        pthread_mutex_unlock(&ev_bind_lock);
        for (size_t i = 0; i < n; i++) {
            tt_sock *s = stk[i]->u.file.sock;
            if (s) {
                pthread_mutex_lock(&s->m);
                flush_deferred_locked(s);
                pthread_mutex_unlock(&s->m);
            }
            tt_object_release(stk[i]);
        }
        for (tt_object *o : heap) {
            tt_sock *s = o->u.file.sock;
            if (s) {
                pthread_mutex_lock(&s->m);
                flush_deferred_locked(s);
                pthread_mutex_unlock(&s->m);
            }
            tt_object_release(o);
        }
        heap.clear();
        if (!more || !n) break;
    }
}
/* WSAEventSelect: these calls re-enable the network events they consume.
 * consumed == true: data/event was actually consumed (clear s->recorded and re-enable bits).
 *   For WSAEventSelect sockets (s->ev && !s->hwnd), FD_READ/FD_OOB re-arm is deferred until EAGAIN
 *   (consumed == false) or a wait/enum on s->ev (flush_deferred_locked), turning an N-packet UDP
 *   burst from N epoll_ctl(MOD) + N reactor wakeups into 1.
 * consumed == false (e.g. EAGAIN): NEVER wipe s->recorded for an event the reactor just recorded
 *   after our syscall returned EAGAIN, and flush any deferred re-arm into epoll now. */
static void reenable_locked(tt_sock *s, LONG bits, bool consumed, bool call_update)
{
    if (consumed) {
        __atomic_store_n(&s->recorded, s->recorded & ~bits, __ATOMIC_RELAXED);   /* a recorded but unread event of these kinds is gone, too */
        bool oob_more = (bits & WS_FD_OOB) && s->type == SOCK_STREAM && !s->oob_q.empty() && !s->oob_inline && selected(s) && (s->mask & WS_FD_OOB);
        if (s->ev && !s->ev->sh && !s->hwnd && !s->ev_bind_oom && (bits & ~(WS_FD_READ | WS_FD_OOB)) == 0 && !oob_more) {
            if ((s->enabled & bits) != bits || s->quiet) {
                LONG prev = s->deferred_reenable;
                LONG next = prev | bits;
                if (next != prev) {
                    /* Publish deferred_reenable BEFORE sock_ev_dirty (C1), then Dekker-check
                     * wait_head with SEQ_CST so an already-sleeping waiter is never stranded (C2). */
                    __atomic_store_n(&s->deferred_reenable, next, __ATOMIC_RELEASE);
                    if (!prev) __atomic_add_fetch(&s->ev->sock_ev_dirty, 1, __ATOMIC_SEQ_CST);
                    else __atomic_thread_fence(__ATOMIC_SEQ_CST);
                } else {
                    __atomic_thread_fence(__ATOMIC_SEQ_CST);
                }
                if (__atomic_load_n(&s->ev->wait_head, __ATOMIC_SEQ_CST) != nullptr)
                    flush_deferred_locked(s);
            }
            return;
        }
        __atomic_store_n(&s->enabled, s->enabled | bits, __ATOMIC_RELAXED);
        if (oob_more) post_events(s, WS_FD_OOB);
    } else {
        LONG def = s->deferred_reenable;
        if (def) {
            __atomic_store_n(&s->deferred_reenable, (LONG)0, __ATOMIC_RELEASE);
            if (s->ev) __atomic_sub_fetch(&s->ev->sock_ev_dirty, 1, __ATOMIC_RELEASE);
        }
        LONG en = (bits | def) & ~s->recorded;
        if (!def && (s->enabled & en) == en && !s->quiet) return;
        __atomic_store_n(&s->enabled, s->enabled | en, __ATOMIC_RELAXED);
    }
    if (selected(s)) {
        __atomic_store_n(&s->quiet, false, __ATOMIC_RELAXED);
        if (call_update) update_interest(s);
    }
}
void tt_ws2::reenable(tt_sock *s, LONG bits, bool consumed)
{
    if (!consumed) {
        if (!__atomic_load_n(&s->deferred_reenable, __ATOMIC_ACQUIRE) &&
            (__atomic_load_n(&s->enabled, __ATOMIC_RELAXED) & bits) == bits &&
            !__atomic_load_n(&s->quiet, __ATOMIC_RELAXED))
            return;
    } else {
        if ((bits & ~(WS_FD_READ | WS_FD_OOB)) == 0 &&
            (__atomic_load_n(&s->deferred_reenable, __ATOMIC_ACQUIRE) & bits) == bits &&
            !(__atomic_load_n(&s->recorded, __ATOMIC_RELAXED) & bits) &&
            !__atomic_load_n(&s->hwnd, __ATOMIC_RELAXED))
            return;
        if ((__atomic_load_n(&s->enabled, __ATOMIC_RELAXED) & bits) == bits &&
            !__atomic_load_n(&s->mask, __ATOMIC_RELAXED) &&
            !(__atomic_load_n(&s->recorded, __ATOMIC_RELAXED) & bits))
            return;
    }
    pthread_mutex_lock(&s->m);
    reenable_locked(s, bits, consumed, true);
    pthread_mutex_unlock(&s->m);
}
static void save_peer_locked(tt_sock *s)
{
    if (s->type != SOCK_STREAM) return;
    sockaddr_storage ss = {}; socklen_t l = sizeof ss;
    if (!getpeername(s->o->u.file.fd, (sockaddr *)&ss, &l)) { s->peer = ss; s->peer_len = l; }
}
int tt_ws2::connect_result_locked(tt_sock *s)
{
    if (s->state != ST_CONNECTING)
        return s->state == ST_CONNECTED ? 0 : s->connect_err;
    int fd = s->o->u.file.fd;
    int err = 0; socklen_t l = sizeof err;
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &l);
    s->connect_err = err;
    __atomic_store_n(&s->errs[4], err ? errno_to_wsa(err) : 0, __ATOMIC_RELEASE);
    s->afd_mute = 0;
    if (err) { __atomic_store_n(&s->state, ST_FRESH, __ATOMIC_RELEASE); s->peer_len = 0; }   /* (connect() kept the target for getpeername) */
    else { mark_connected_at(s); __atomic_store_n(&s->state, ST_CONNECTED, __ATOMIC_RELEASE); save_peer_locked(s); }
    return err;
}
int tt_ws2::finish_connecting(tt_sock *s, uint32_t revents)
{
    std::vector<afd_poll *> afd_done;
    pthread_mutex_lock(&s->m);
    if (s->state == ST_CONNECTING) {
        int cerr = connect_result_locked(s);
        if (!cerr) s->errs[1] = 0;
        post_events(s, cerr ? WS_FD_CONNECT : WS_FD_CONNECT | WS_FD_WRITE);
        if (s->afd_polls) afd_ready(s, revents, afd_done);
        update_interest(s);
    }
    int res = s->state == ST_CONNECTED ? 0 : s->connect_err;
    pthread_mutex_unlock(&s->m);
    if (!afd_done.empty()) afd_finish(afd_done);
    return res;
}
/* s->m held, s connects or listens: notify_drain drops an unconnected stream socket's readiness, so an
 * edge that raced this change is lost; re-arming the edge-triggered registration reports it again */
static void notify_leave_fresh_locked(tt_sock *s)
{
    if (s->state == ST_FRESH && s->notify && s->notify->enabled) notify_arm_locked(s, s->o->u.file.fd);
}
void tt_ws2::set_state_connecting_locked(tt_sock *s)
{
    notify_leave_fresh_locked(s);
    syn_limit_locked(s, true);
    __atomic_store_n(&s->state, ST_CONNECTING, __ATOMIC_RELEASE);
    s->afd_mute = 0;
}
void tt_ws2::set_state(tt_sock *s, int state)
{
    pthread_mutex_lock(&s->m);
    if (state != ST_FRESH) notify_leave_fresh_locked(s);
    if (state == ST_CONNECTED) mark_connected_at(s);
    else if (state == ST_CONNECTING) syn_limit_locked(s, true);
    else if (state == ST_FRESH) { clear_connected_at(s); s->peer_len = 0; }   /* (a connect() given up or disconnected: no target for getpeername) */
    __atomic_store_n(&s->state, state, __ATOMIC_RELEASE);
    s->afd_mute = 0;
    update_interest(s);
    pthread_mutex_unlock(&s->m);
}
/* a connect finished: the state, then FD_CONNECT and FD_WRITE */
void tt_ws2::set_connected(tt_sock *s)
{
    std::vector<afd_poll *> afd_done;
    pthread_mutex_lock(&s->m);
    notify_leave_fresh_locked(s);
    mark_connected_at(s); __atomic_store_n(&s->state, ST_CONNECTED, __ATOMIC_RELEASE);
    save_peer_locked(s);
    s->afd_mute = 0;
    post_connected(s);
    if (s->afd_polls) afd_ready(s, 0, afd_done);
    update_interest(s);
    pthread_mutex_unlock(&s->m);
    if (!afd_done.empty()) afd_finish(afd_done);
}
void tt_ws2::complete_connecting(tt_sock *s)
{
    std::vector<afd_poll *> afd_done;
    pthread_mutex_lock(&s->m);
    if (s->state == ST_CONNECTING) {
        mark_connected_at(s); __atomic_store_n(&s->state, ST_CONNECTED, __ATOMIC_RELEASE);
        save_peer_locked(s);
        s->afd_mute = 0;
        post_connected(s);
        if (s->afd_polls) afd_ready(s, 0, afd_done);
        update_interest(s);
    }
    pthread_mutex_unlock(&s->m);
    if (!afd_done.empty()) afd_finish(afd_done);
}
/* Winsock 1.1 blocking hooks (WSASetBlockingHook): a blocking call on a thread with a hook runs it
 * in a loop, as the 1.1 specification describes, until the operation can complete or the hook
 * calls WSACancelBlockingCall (the call then fails with WSAEINTR). Other Winsock calls from inside
 * the hook fail with WSAEINPROGRESS. */
uint64_t tt_ws2::mono_ms() { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000u + (uint32_t)t.tv_nsec / 1000000u; }
int64_t tt_ws2::mono_ns() { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (int64_t)t.tv_sec * 1000000000LL + (int64_t)t.tv_nsec; }
/* The last close of a socket (closesocket or CloseHandle of its last handle) ends blocking calls on
 * it in other threads with WSAEINTR, as on Windows (bug: a thread blocked in accept/recv slept on
 * forever: the waiter's reference kept the fd open). A waiter registers itself under s->m, which
 * fails once the socket is closed; sock_teardown marks the waiters aborted and kicks them with
 * SIG_SOCKWAKE under the same lock before it closes the fd, so no thread can start waiting on a
 * closed (or reused) descriptor. Every thread that waits keeps the signal blocked except inside the
 * ppoll below, so it never interrupts anything else. A closesocket of one of several handles leaves
 * the socket and its waiters alone. */
/* runs the calling thread's queued user APCs without touching user_alerted, outside the ms_abi callers' hot path */
__attribute__((noinline)) void tt_ws2::run_user_apcs() { tt_run_apcs(); }
__thread pid_t tt_ws2::sockwake_tid;
static __thread sigset_t sockwake_open;
/* Block SIG_SOCKWAKE on the main thread before main() so every child thread inherits it blocked
 * (including across sigsetjmp/siglongjmp), eliminating per-call rt_sigprocmask syscalls in wait_fd/poll_sockets. */
__attribute__((constructor)) static void ws2_block_sockwake_init()
{
    sigset_t m; sigemptyset(&m); sigaddset(&m, SIG_SOCKWAKE);
    pthread_sigmask(SIG_BLOCK, &m, nullptr);
}
void tt_ws2::sockwake_prepare()
{
    tt_iowake_prepare();   /* (shared with synchronous I/O, iocp.cpp) */
    if (!sockwake_tid) {
        sockwake_tid = (pid_t)syscall(SYS_gettid);
        sigset_t m; sigemptyset(&m); sigaddset(&m, SIG_SOCKWAKE);
        pthread_sigmask(SIG_BLOCK, &m, &sockwake_open);
        sigdelset(&sockwake_open, SIG_SOCKWAKE);
    }
}
const sigset_t *tt_ws2::sockwake_open_mask()
{
    sockwake_prepare();
    return &sockwake_open;
}
/* s->m held (and closed / new fd already published seq_cst): the fd the waiters sleep on goes away */
void tt_ws2::abort_waiters_locked(tt_sock *s)
{
    tt::SysvScopedLock l(s->wm);
    for (sock_waiter *w = s->waiters; w; w = w->next)
        if (!__atomic_exchange_n(&w->aborted, true, __ATOMIC_ACQ_REL)) wake_waiter(w);
}
/* the waiters for the queue behind this flag look again */
__attribute__((noinline, cold)) void tt_ws2::queue_kick(tt_sock *s, const uint32_t *waiting)
{
    tt::SysvScopedLock l(s->wm);
    for (sock_waiter *w = s->waiters; w; w = w->next) if (w->queue == waiting) wake_waiter(w);
}
/* registers w to sleep on fd, the caller's (an sref's) descriptor; -1 (errno EINTR) when the socket
 * was closed or moved to another descriptor (TF_REUSE_SOCKET) since: the caller's I/O would go to the
 * old one (bug: it polled the new fd and then received on the old). Uses leaf lock s->wm so select/
 * poll_sockets/wait_fd never contend with reactor/overlapped I/O on s->m. */
int tt_ws2::waiter_add(tt_sock *s, sock_waiter *w, int fd)
{
    tt::SysvScopedLock l(s->wm);
    if (__atomic_load_n(&s->closed, __ATOMIC_ACQUIRE) || __atomic_load_n(&s->o->u.file.fd, __ATOMIC_ACQUIRE) != fd || fd < 0) { errno = EINTR; return -1; }
    w->next = s->waiters; s->waiters = w;
    w->s = s;
    if (w->t) { w->tnext = (sock_waiter *)w->t->sock_waiters; w->t->sock_waiters = w; }   /* (under s->wm: a region, never half done when the thread is stopped) */
    return fd;
}
void tt_ws2::waiter_remove(tt_sock *s, sock_waiter *w)
{
    tt::SysvScopedLock l(s->wm);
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
 * calls below it are abandoned without their destructors (callers: when t->sock_pins or a SyncIo mark is set) */
void tt_sock_unwound(tt_thread *t, uintptr_t sp)
{
    if (pin_table *pt = (pin_table *)t->sock_pins; pt && pt->n && pt->low < sp) pins_drop_below(t, sp, false);
    uintptr_t live_sb = 0;
    ws2_live_stack(t, nullptr, &live_sb);
    if ((t->sio & 3) && (uintptr_t)t->sio_stack == live_sb && (uintptr_t)t->sio_frame < sp) tt_sio_drop(t);   /* a synchronous socket wait's mark (tt::SyncIo) */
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
/* SIB-H16W-8: wait_q hook (iocp.cpp) so SetThreadContext / SEH / TerminateThread unlink stack sock_waiter. */
struct alignas(8) tt_wait_q_hook { void *tag; void *outer; void (*cancel)(void *); void *ctx; };
extern void tt_wait_q_push(tt_wait_q_hook *h, void (*cancel)(void *), void *ctx);
extern void tt_wait_q_pop(tt_wait_q_hook *h);
extern __thread bool tt_unwind_ending;
namespace {
struct SockWaitCancelCtx {
    tt_sock *s;
    sock_waiter *w;
    tt_thread *me;
    bool has_sio;
    bool clear_blocking;
    uint64_t fiber_id;
};
void sock_wait_q_cancel(void *p)
{
    auto *c = (SockWaitCancelCtx *)p;
    if (c->me) __atomic_and_fetch(&c->me->sock_wait, ~1u, __ATOMIC_RELEASE);
    tt_ws2::waiter_remove(c->s, c->w);
    if (c->has_sio && c->w->t) tt_sio_drop(c->w->t);
    if (c->clear_blocking && tt_cur_fiber_tls && tt_cur_fiber_tls->id == c->fiber_id) {
        tt_ws2::in_blocking.set(false);
        tt_ws2::cancel_blocking.set(false);
    }
}
void blocking_hook_undo(void *p)
{
    if (p && !tt_unwind_ending) {
        tt_ws2::in_blocking.set(false);
        tt_ws2::cancel_blocking.set(false);
    }
}
struct SockWaitQGuard {
    tt_wait_q_hook hook;
    SockWaitCancelCtx ctx;
    SockWaitQGuard(tt_sock *s, sock_waiter *w, tt_thread *me, bool has_sio, bool clr_blk = false, uint64_t fid = 0)
        : ctx{ s, w, me, has_sio, clr_blk, fid } { tt_wait_q_push(&hook, sock_wait_q_cancel, &ctx); }
    ~SockWaitQGuard() { tt_wait_q_pop(&hook); }
};
} // namespace
/* alertable: a Winsock call (Windows runs APCs in them); ReadFile/WriteFile on a socket are not */
[[gnu::noinline]] bool tt_ws2::wait_fd_ns(tt_sock *s, int cfd, short ev, int64_t timeout_ns, bool alertable, const queue_wait *q)
{
    int r;
    const sigset_t *open = sockwake_open_mask();
    sock_waiter w = { nullptr, sockwake_tid, false, s, nullptr, sock_thread(), q ? q->waiting : nullptr };
    /* registered: does the wait for the queue still have a reason (the flag before the look: qlen_wake) */
    auto queue_over = [&] {
        if (!q) {   /* a reset that a send took meanwhile (udp_reset_wake) */
            if (!(ev & POLLIN) || !udp_readable_pending(s)) return false;
            waiter_remove(s, &w);
            return true;
        }
        __atomic_store_n(q->waiting, 1u, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(q->len, __ATOMIC_SEQ_CST) && !(q->shut && __atomic_load_n(q->shut, __ATOMIC_SEQ_CST))) return false;
        waiter_remove(s, &w);
        return true;
    };
    if (blocking_hook && !winsock2_caller()) {
        if (__builtin_expect(in_blocking.get(), 0)) tt_undo_left();
    }
    if (blocking_hook && !winsock2_caller() && !in_blocking.get()) {
        int64_t now0 = timeout_ns >= 0 ? mono_ns() : 0;
        int64_t end = timeout_ns >= 0 ? (timeout_ns > INT64_MAX - now0 ? INT64_MAX : now0 + timeout_ns) : 0;
        tt::UnwindUndo blk_undo((void *)1, blocking_hook_undo);
        in_blocking.set(true);
        cancel_blocking.set(false);
        uint64_t fid = tt_fiber_id();
        bool ok = false;
        for (;;) {
            for (;;) {
                FARPROC hook = blocking_hook;
                if (!hook || !tt_code_callable((const void *)hook)) break;
                BOOL more;
                { tt::AppCall app; more = ((BOOL (WINAPI *)(void))hook)(); }
                if (!more || cancel_blocking.get()) break;
            }
            if (cancel_blocking.get()) { errno = EINTR; break; }
            pollfd p = { -1, ev, 0 };
            open = sockwake_open_mask();
            w.tid = sockwake_tid;
            w.t = sock_thread();
            {
                SockWaitQGuard wg(s, &w, nullptr, false, true, fid);
                int fd = waiter_add(s, &w, cfd);
                if (fd < 0) break;
                if (queue_over()) { ok = true; break; }
                p.fd = q ? -1 : fd;
                timespec one = { 0, timeout_ns == 0 ? 0 : 1000000 };
                r = ppoll(&p, 1, &one, open);
                waiter_remove(s, &w);
                if (w.t && (__atomic_load_n(&w.t->sock_wait, __ATOMIC_ACQUIRE) & 2u)) tt_iowake_drain(w.t);
            }
            if (__atomic_load_n(&w.aborted, __ATOMIC_ACQUIRE)) { errno = EINTR; break; }
            if (r > 0 && !udp_err_nothing(s, p, ev)) { ok = true; break; }
            if (timeout_ns >= 0 && mono_ns() >= end) { errno = ETIMEDOUT; break; }
        }
        blk_undo.back();
        blk_undo.end();
        in_blocking.set(false);
        cancel_blocking.set(false);
        return ok;
    }
    /* alertable, as Windows' blocking calls are: queued user APCs run (unregistered: they may close
       the socket or end the thread) and the wait goes on for the rest of its time (bug: APCs waited
       until the call returned, so an accept that an APC was to satisfy hung) */
    tt_thread *me = alertable ? w.t : nullptr;
    int64_t now0 = timeout_ns > 0 ? mono_ns() : 0;
    int64_t end = timeout_ns > 0 ? (timeout_ns > INT64_MAX - now0 ? INT64_MAX : now0 + timeout_ns) : 0;
    /* a synchronous socket's wait is synchronous I/O: CancelSynchronousIo ends it (errno ECANCELED). Windows' socket()
       sockets are overlapped: their blocking calls wait in user mode, which it does not reach (ERROR_NOT_FOUND). */
    tt::SyncIo sio(s->sync_io);
    if (s->sync_io) sio.begin();
    for (;;) {
        if (sio.cancelled()) { errno = ECANCELED; return false; }
        pollfd p = { -1, ev, 0 };   /* (none for a queue: its operations take the readiness) */
        int e = 0;
        {
            SockWaitQGuard wg(s, &w, me, s->sync_io != 0);
            int fd = waiter_add(s, &w, cfd);
            if (fd < 0) return false;
            if (queue_over()) return true;
            p.fd = q ? -1 : fd;
            timespec ts, *tp = nullptr;
            if (timeout_ns == 0) {
                ts = { 0, 0 };
                tp = &ts;
            } else if (timeout_ns > 0) {
                int64_t now = mono_ns(), left = now < end ? end - now : 0;
                int64_t sec = left / 1000000000LL;
                if (sec > INT_MAX) sec = INT_MAX;
                ts = { (time_t)sec, (long)(left % 1000000000LL) };
                tp = &ts;
            }
            if (me) __atomic_or_fetch(&me->sock_wait, 1u, __ATOMIC_SEQ_CST);
            if (me && tt_apc_due(me)) { timespec z = {}; r = ppoll(&p, 1, &z, open); if (!r) { r = -1; errno = EINTR; } }   /* ready wins over APCs */
            else { tt_known_wait known; r = ppoll(&p, 1, tp, open); }
            e = errno;
            if (me) __atomic_and_fetch(&me->sock_wait, ~1u, __ATOMIC_RELEASE);
            waiter_remove(s, &w);
            if (w.t && (__atomic_load_n(&w.t->sock_wait, __ATOMIC_ACQUIRE) & 2u)) tt_iowake_drain(w.t);
        }
        if (__atomic_load_n(&w.aborted, __ATOMIC_ACQUIRE)) { errno = EINTR; return false; }
        if (r > 0) { if (!udp_err_nothing(s, p, ev)) return true; }
        else if (r < 0 && e == EINTR && sio.cancelled()) { errno = ECANCELED; return false; }
        else if (r == 0) { errno = ETIMEDOUT; return false; }
        else if (e != EINTR) { errno = e; return false; }
        else if (me && tt_apc_due(me)) run_user_apcs();
        if (timeout_ns == 0 || (timeout_ns > 0 && mono_ns() >= end)) { errno = ETIMEDOUT; return false; }
    }
}
/* the end of a call with a time limit of ms (0: none), counted from its first wait: a wake-up that brought the call nothing, or
 * not all, does not start it again */
static int64_t call_end(sref &r, DWORD ms)
{
    if (ms && !r.until) r.until = mono_ns() + (int64_t)ms * 1000000LL;
    return ms && r.until != INT64_MAX ? r.until : 0;
}
bool tt_ws2::wait_fd(sref &r, short ev, DWORD ms, bool alertable, const queue_wait *q)
{
    int64_t left = -1;
    if (int64_t end = call_end(r, ms); end && (left = end - mono_ns()) <= 0) { errno = ETIMEDOUT; return false; }
    return wait_fd_ns(r.s, r.fd, ev, left, alertable, q);
}
/* the last close ends a stream receive with WSAECONNABORTED (Win11 26100 sweep162 closesocket_during.recv, _PEEK, _WAITALL, WSARecv,
 * recvfrom, the AF_UNIX ones), a datagram receive and accept with WSAEINTR */
static bool last_close(const tt_sock *s) { return s->type == SOCK_STREAM && __atomic_load_n(&s->closed, __ATOMIC_ACQUIRE); }
/* sleeps until the operations queued before this call are done. 0, or the errno the call ends with */
int tt_ws2::wait_queue(sref &r, bool read, DWORD ms, bool alertable, bool mind_shut)
{
    tt_sock *s = r.s;
    const queue_wait q = { read ? &s->rq_len : &s->wq_len, read ? &s->rq_waiting : &s->wq_waiting, !mind_shut ? nullptr : read ? &s->rd_shut : &s->wr_shut };
    int e = 0;
    while (!e && __atomic_load_n(q.len, __ATOMIC_ACQUIRE)) {
        if (q.shut && __atomic_load_n(q.shut, __ATOMIC_ACQUIRE)) return ESHUTDOWN;
        if (!wait_fd(r, 0, ms, alertable, &q)) e = errno;
    }
    /* (a closed socket has no queue, and the descriptor is still open for this call: nothing goes to it any more) */
    if (__atomic_load_n(&s->closed, __ATOMIC_ACQUIRE)) return (read && s->type == SOCK_STREAM) ? ECONNABORTED : EINTR;
    return e;
}
/* the kick for a thread in a Winsock wait that got a user APC (sync.cpp tt_queue_apc) */
void tt_sock_apc_kick(tt_thread *t)
{
    if (!(__atomic_load_n(&t->sock_wait, __ATOMIC_ACQUIRE) & 1u)) return;
    tt_iowake_kick(t);
}
/* blocking or non-blocking receive into an iovec list. MSG_WAITALL: what comes first, as without it; the caller goes on */
ssize_t tt_ws2::do_recvmsg(sref &r, msghdr *m, int flags, bool alertable, bool force_block)
{
    bool at_once = !(flags & MSG_WAITALL);   /* (recvmsg_no_ww_slow) */
    flags &= ~MSG_WAITALL;
    if (!stream_require_connected(r.s, r.fd)) { errno = ENOTCONN; return -1; }
    if (r.s->type == SOCK_STREAM) {
        if (flags & MSG_OOB) {
            __atomic_store_n(&r.s->oob_used, true, __ATOMIC_RELAXED);
            pthread_mutex_lock(&r.s->m);
            oob_drain_kernel_locked(r.s, r.fd);
            ssize_t ob = take_oob_locked(r.s, m->msg_iov, m->msg_iovlen, (flags & MSG_PEEK) != 0);
            if (ob >= 0) {
                reenable_locked(r.s, WS_FD_OOB, !(flags & MSG_PEEK), true);
                pthread_mutex_unlock(&r.s->m);
                return ob;
            }
            pthread_mutex_unlock(&r.s->m);
            if (ob == -2) { errno = EFAULT; return -1; }
        } else if (__atomic_load_n(&r.s->oob_inline, __ATOMIC_ACQUIRE) && __atomic_load_n(&r.s->oob_q_len, __ATOMIC_ACQUIRE) > 0) {
            /* Pre-SO_OOBINLINE urgent byte captured in oob_q: deliver inline via normal recv */
            pthread_mutex_lock(&r.s->m);
            ssize_t ob = take_oob_locked(r.s, m->msg_iov, m->msg_iovlen, (flags & MSG_PEEK) != 0);
            if (ob >= 0) {
                reenable_locked(r.s, WS_FD_READ | WS_FD_OOB, !(flags & MSG_PEEK), true);
                pthread_mutex_unlock(&r.s->m);
                return ob;
            }
            pthread_mutex_unlock(&r.s->m);
            if (ob == -2) { errno = EFAULT; return -1; }
        } else if (!(flags & MSG_PEEK) && (__atomic_load_n(&r.s->oob_used, __ATOMIC_RELAXED) || (__atomic_load_n(&r.s->mask, __ATOMIC_RELAXED) & WS_FD_OOB))) {
            pthread_mutex_lock(&r.s->m);
            oob_drain_kernel_locked(r.s, r.fd);
            pthread_mutex_unlock(&r.s->m);
        }
    }
    ssize_t n;
    size_t ghost_cap = 0;
    bool restore_iov = false;
    size_t saved_iov_idx = 0, saved_iov_len = 0, saved_iovlen = m->msg_iovlen;
    if (r.s->type == SOCK_STREAM && !(flags & (MSG_OOB | MSG_PEEK)) && __atomic_load_n(&r.s->oob_used, __ATOMIC_RELAXED)) {
        pthread_mutex_lock(&r.s->m);
        ghost_cap = oob_skip_leading_ghosts_locked(r.s, r.fd);
        pthread_mutex_unlock(&r.s->m);
        size_t niov = m->msg_iovlen;
        restore_iov = cap_iov_for_ghost(m->msg_iov, niov, ghost_cap, saved_iov_idx, saved_iov_len, saved_iovlen);
        m->msg_iovlen = niov;
    }
    if (udp_icmp_recv_pending(r.s)) { if (restore_iov) { m->msg_iov[saved_iov_idx].iov_len = saved_iov_len; m->msg_iovlen = saved_iovlen; } int e = errno; reenable(r.s, WS_FD_READ | WS_FD_OOB); errno = e; return -1; }
    if (r.s->type == SOCK_STREAM) m->msg_iovlen = iov_cap(m->msg_iovlen);   /* (a stream: a short receive) */
    /* Serialize sync TCP recv behind pending overlapped WSARecv ops so we never steal their stream bytes. */
    if (r.s->type == SOCK_STREAM && !(flags & (MSG_OOB | MSG_PEEK)) && __atomic_load_n(&r.s->rq_len, __ATOMIC_ACQUIRE)) {
        int e = EAGAIN;
        if (force_block || !r.s->nonblock) { at_once = false; e = may_wait(m) ? wait_queue(r, true, r.s->rcv_ms, alertable) : EFAULT; }
        if (e) {
            if (restore_iov) { m->msg_iov[saved_iov_idx].iov_len = saved_iov_len; m->msg_iovlen = saved_iovlen; }
            errno = e;
            return -1;
        }
    }
    bool gave_up = false;
    for (;;) {
        if (r.s->type != SOCK_STREAM && m->msg_iovlen > TT_IOV_MAX)
            n = recv_dgram_coalesce(r.s, r.fd, m, flags | MSG_DONTWAIT, at_once, false);
        else
            n = recv_user(r.s, r.fd, m, flags | MSG_DONTWAIT, at_once, false);
        if (n >= 0) break;
        if (int u = udp_icmp_recv(r.s, r.fd, errno); u >= 0) { if (u) { errno = ECONNRESET; break; } continue; }
        if (errno != EAGAIN || udp_icmp_recv_pending(r.s) || (!force_block && r.s->nonblock)) break;   /* a reset a wait or poll found */
        if (!may_wait(m)) { errno = EFAULT; break; }
        if (!wait_fd(r, (flags & MSG_OOB) ? POLLPRI : POLLIN, r.s->rcv_ms, alertable)) { gave_up = true; if (last_close(r.s)) errno = ECONNABORTED; break; }
        at_once = false;
    }
    if (restore_iov) { m->msg_iov[saved_iov_idx].iov_len = saved_iov_len; m->msg_iovlen = saved_iovlen; }
    int e = errno;
    if (n > 0 && r.s->type == SOCK_STREAM && !(flags & (MSG_OOB | MSG_PEEK)) && __atomic_load_n(&r.s->oob_used, __ATOMIC_RELAXED)) {
        pthread_mutex_lock(&r.s->m);
        oob_advance_after_recv_locked(r.s, r.fd, (size_t)n);
        pthread_mutex_unlock(&r.s->m);
    }
    if (n < 0 && !gave_up) note_stream_rst(r.s, e);   /* the end of our own wait (SO_RCVTIMEO: ETIMEDOUT too) says nothing about the connection */
    if (n == 0 || (n < 0 && e == ENOTCONN)) {
        if (int pe = take_peek_err(r.s)) { n = -1; e = pe; }
        else if (n == 0 && r.s->type == SOCK_STREAM) {
            if (int re = __atomic_load_n(&r.s->reset_err, __ATOMIC_ACQUIRE)) { n = -1; e = re; }
            else {
                /* Linux tcp_recvmsg returns 0 (FIN) before checking sk_err when peer closed after
                 * shutdown(SD_SEND) and a subsequent local send triggered a RST. Win11 reports WSAECONNABORTED. */
                int so_err = 0; socklen_t sl = sizeof so_err;
                if (!getsockopt(r.fd, SOL_SOCKET, SO_ERROR, &so_err, &sl) &&
                    (so_err == ECONNRESET || so_err == ECONNABORTED || so_err == EPIPE)) {
                    n = -1; e = ECONNABORTED;
                    __atomic_store_n(&r.s->reset_err, ECONNABORTED, __ATOMIC_RELEASE);
                }
            }
        }
    }
    if (n >= 0 && __atomic_load_n(&r.s->state, __ATOMIC_ACQUIRE) == ST_CONNECTING) complete_connecting(r.s);
    if (n > 0 && r.s->type == SOCK_STREAM && !(flags & MSG_PEEK))
        __atomic_store_n(&r.s->oob_consumed, (flags & MSG_OOB) != 0, __ATOMIC_RELEASE);
    bool consumed = (n >= 0 && !(flags & MSG_PEEK)) || (e == ECONNRESET && is_udp(r.s));
    if (__builtin_expect(r.s->notify != nullptr, 0) && consumed && r.s->type == SOCK_STREAM) tt_ws2_notify_on_recv(r.s, r.fd, false);
    if (n >= 0 || e == EAGAIN || (e == ECONNRESET && is_udp(r.s))) reenable(r.s, WS_FD_READ | WS_FD_OOB, consumed);
    errno = e;
    return n;
}
/* blocking stream sends return once everything is buffered */
ssize_t tt_ws2::do_sendmsg_raw(sref &r, const iovec *iov, int niov, const sockaddr *to, socklen_t tl, int flags, const char *ctl, size_t ctl_len, bool alertable, bool force_block)
{
    if (!stream_require_connected(r.s, r.fd)) { errno = ENOTCONN; return -1; }
    /* Avoid Linux udp_sendmsg() silently auto-binding an unbound unconnected UDP socket before failing EDESTADDRREQ. */
    if (r.s->type == SOCK_DGRAM && !tl && r.s->state != ST_CONNECTED) { errno = ENOTCONN; return -1; }
    if (bcast_denied(r.s, to, tl)) { errno = EACCES; return -1; }
    size_t total = 0, sent = 0;
    for (int i = 0; i < niov; i++) total += iov[i].iov_len;
    /* Windows succeeds on UDP sendto to port 0 (auto-binding if unbound); Linux returns EINVAL. */
    if (r.s->type == SOCK_DGRAM && to && tl && to->sa_family == r.s->family &&
        ((to->sa_family == AF_INET && tl >= (socklen_t)sizeof(sockaddr_in) && !((const sockaddr_in *)to)->sin_port) ||
         (to->sa_family == AF_INET6 && tl >= (socklen_t)sizeof(sockaddr_in6) && !((const sockaddr_in6 *)to)->sin6_port))) {
        for (int i = 0; i < niov; i++)
            if (iov[i].iov_len && (!iov[i].iov_base || !user_readable(iov[i].iov_base, iov[i].iov_len))) { errno = EFAULT; return -1; }
        if (to->sa_family == AF_INET && ((const sockaddr_in *)to)->sin_addr.s_addr == INADDR_BROADCAST &&
            !__atomic_load_n(&r.s->so_broadcast, __ATOMIC_RELAXED)) { errno = EACCES; return -1; }
        if (total > 65507) { errno = EMSGSIZE; return -1; }
        if (unbound(r.s, r.fd)) {
            sockaddr_storage lb = {};
            lb.ss_family = (sa_family_t)r.s->family;
            socklen_t lbl = r.s->family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
            if (!bind(r.fd, (const sockaddr *)&lb, lbl)) mark_bound(r.s, r.fd);
        }
        return (ssize_t)total;
    }
    if (to && tl && r.s->type == SOCK_DGRAM && any_addr(to, tl)) { errno = EADDRNOTAVAIL; return -1; }
    bool tcp_buf = (r.s->type == SOCK_STREAM && !force_block && !(flags & MSG_OOB) && !ctl_len &&
                    !__atomic_load_n(&r.s->dup_other_proc, __ATOMIC_ACQUIRE));
    if (tcp_buf) {
        /* Win11 26100 (sweep217 sendlimit.*, sweep279 SOCK-Q2): when no earlier send tail waits in snd_buf/wq,
         * both blocking and non-blocking stream sends take up to SND_BUF_MAX whole into AFD; the next send waits
         * for SO_SNDTIMEO (blocking) or returns WSAEWOULDBLOCK (non-blocking). */
        for (;;) {
            if (!r.s->nonblock && (__atomic_load_n(&r.s->snd_buf_len, __ATOMIC_ACQUIRE) || __atomic_load_n(&r.s->wq_len, __ATOMIC_ACQUIRE))) {
                for (;;) {
                    if (__atomic_load_n(&r.s->snd_buf_len, __ATOMIC_ACQUIRE)) {
                        pthread_mutex_lock(&r.s->m);
                        bool drained = !r.s->snd_buf || drain_snd_buf_locked(r.s, r.fd);
                        pthread_mutex_unlock(&r.s->m);
                        if (!drained) {
                            if (!wait_fd(r, POLLOUT, r.s->snd_ms, alertable)) return -1;
                            continue;
                        }
                    }
                    if (!__atomic_load_n(&r.s->wq_len, __ATOMIC_ACQUIRE)) break;
                    if (int e = wait_queue(r, false, r.s->snd_ms, alertable)) { errno = e; return -1; }
                }
            }
            SndSlowGuard sg(r.s);
            pthread_mutex_lock(&r.s->m);
            if ((r.s->snd_buf && !drain_snd_buf_locked(r.s, r.fd)) || !r.s->wq.empty()) {
                if (r.s->nonblock) {
                    reenable_locked(r.s, WS_FD_WRITE, true, true);
                    pthread_mutex_unlock(&r.s->m);
                    sg.release();
                    if (__builtin_expect(r.s->notify != nullptr, 0)) tt_ws2_notify_on_eagain_send(r.s, false);
                    errno = EAGAIN;
                    return -1;
                }
                pthread_mutex_unlock(&r.s->m);
                continue;
            }
            iovec v[64]; std::vector<iovec> vheap; iovec *vp = nullptr; size_t vn = 0;
            slice_iov(iov, (size_t)niov, sent, v, 64, vheap, &vp, &vn);
            msghdr m = {}; m.msg_iov = vp; m.msg_iovlen = iov_cap(vn); m.msg_name = (void *)to; m.msg_namelen = tl;
            ssize_t k = sendmsg_user(r.fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (k < 0) {
                int e = errno;
                if (e == EAGAIN) {
                    if (r.s->nonblock) {
                        reenable_locked(r.s, WS_FD_WRITE, true, true);
                        pthread_mutex_unlock(&r.s->m);
                        sg.release();
                        if (__builtin_expect(r.s->notify != nullptr, 0)) tt_ws2_notify_on_eagain_send(r.s, false);
                        errno = EAGAIN;
                        return -1;
                    }
                    pthread_mutex_unlock(&r.s->m);
                    sg.release();
                    if (__builtin_expect(r.s->notify != nullptr, 0)) tt_ws2_notify_on_eagain_send(r.s, false);
                    if (!wait_fd(r, POLLOUT, r.s->snd_ms, alertable)) { if (sent) return (ssize_t)sent; return -1; }
                    continue;
                }
                e = send_epipe_errno(r.s, r.fd, e);
                note_stream_rst(r.s, e);
                pthread_mutex_unlock(&r.s->m);
                if (sent) return (ssize_t)sent;
                errno = e;
                return -1;
            }
            std::vector<afd_poll *> afd_done;
            if (__atomic_load_n(&r.s->state, __ATOMIC_ACQUIRE) == ST_CONNECTING) complete_connecting_locked(r.s, &afd_done);
            sent += (size_t)k;
            if (sent < total && !r.s->closed && !__atomic_load_n(&r.s->dup_other_proc, __ATOMIC_ACQUIRE)) {
                size_t rem = total - sent;
                if (rem <= SND_BUF_MAX) {
                    uint8_t *tail = (uint8_t *)malloc(rem);
                    if (tail) {
                        size_t dst_off = 0, skip = sent;
                        bool copy_ok = true;
                        for (int i = 0; i < niov && dst_off < rem; i++) {
                            if (skip >= iov[i].iov_len) { skip -= iov[i].iov_len; continue; }
                            size_t take = std::min(iov[i].iov_len - skip, rem - dst_off);
                            if (!tt_peek_copy(tail + dst_off, (const uint8_t *)iov[i].iov_base + skip, take)) { copy_ok = false; break; }
                            dst_off += take;
                            skip = 0;
                        }
                        if (copy_ok) {
                            r.s->snd_buf = tail;
                            r.s->snd_len = rem;
                            r.s->snd_off = 0;
                            __atomic_store_n(&r.s->snd_buf_len, rem, __ATOMIC_RELEASE);
                            /* a process that ends with this unsent, in whatever way: the connection is reset, as on Windows (run 24
                             * q1440.rest.*_alone; bug: the peer got a part and a clean end) */
                            const linger reset = { 1, 0 }; socklen_t ll = sizeof r.s->snd_linger;
                            if (getsockopt(r.fd, SOL_SOCKET, SO_LINGER, &r.s->snd_linger, &ll)) r.s->snd_linger = {};
                            setsockopt(r.fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
                            update_interest(r.s);
                            sent = total;
                        } else {
                            free(tail);
                            if (!sent) {
                                pthread_mutex_unlock(&r.s->m);
                                sg.release();
                                if (!afd_done.empty()) afd_finish(afd_done);
                                errno = EFAULT;
                                return -1;
                            }
                        }
                    }
                }
            }
            pthread_mutex_unlock(&r.s->m);
            sg.release();
            if (!afd_done.empty()) afd_finish(afd_done);
            if (sent >= total || r.s->nonblock) return (ssize_t)sent;
            if (r.until != INT64_MAX) r.until = 0;
            break;   /* > SND_BUF_MAX on blocking socket: finish remainder in streaming loop */
        }
    }
    if (r.s->type == SOCK_STREAM && !(flags & MSG_OOB) && !ctl_len &&
        (__atomic_load_n(&r.s->snd_buf_len, __ATOMIC_ACQUIRE) || __atomic_load_n(&r.s->wq_len, __ATOMIC_ACQUIRE))) {
        for (;;) {
            if (__atomic_load_n(&r.s->snd_buf_len, __ATOMIC_ACQUIRE)) {
                pthread_mutex_lock(&r.s->m);
                bool drained = !r.s->snd_buf || drain_snd_buf_locked(r.s, r.fd);
                pthread_mutex_unlock(&r.s->m);
                if (!drained) {
                    if (!force_block && r.s->nonblock) { errno = EAGAIN; return -1; }
                    if (!wait_fd(r, POLLOUT, r.s->snd_ms, alertable)) return -1;
                    continue;
                }
            }
            if (!__atomic_load_n(&r.s->wq_len, __ATOMIC_ACQUIRE)) break;
            if (!force_block && r.s->nonblock) { errno = EAGAIN; return -1; }
            if (int e = wait_queue(r, false, r.s->snd_ms, alertable)) { errno = e; return -1; }
        }
    }
    for (;;) {
        iovec v[64]; std::vector<iovec> vheap; iovec *vp = nullptr; size_t vn = 0;
        slice_iov(iov, (size_t)niov, sent, v, 64, vheap, &vp, &vn);
        msghdr m = {}; m.msg_iov = vp; m.msg_iovlen = (r.s->type == SOCK_STREAM) ? iov_cap(vn) : vn; m.msg_name = (void *)to; m.msg_namelen = tl;
        if (ctl && ctl_len) { m.msg_control = (void *)ctl; m.msg_controllen = ctl_len; }
        ssize_t k;
        if (r.s->type != SOCK_STREAM && vn > TT_IOV_MAX) {
            k = sendmsg_dgram_coalesce(r.fd, vp, vn, &m, MSG_NOSIGNAL | MSG_DONTWAIT | (flags & MSG_OOB), r.s, false);
        } else {
            SndSlowGuard sg(r.s);
            k = sendmsg_user(r.fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT | (flags & MSG_OOB));
            if (k < 0 && errno == EACCES && is_udp(r.s) && is_loopback_bcast(to, tl))
                k = sendmsg_loopback_bcast(r.s, r.fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT | (flags & MSG_OOB), false);
        }
        if (k >= 0) {
            if (r.s->type == SOCK_DGRAM) mark_bound(r.s, r.fd);
            else if (r.s->type == SOCK_STREAM && __atomic_load_n(&r.s->state, __ATOMIC_ACQUIRE) == ST_CONNECTING) complete_connecting(r.s);
            sent += (size_t)k;
            if (sent >= total || r.s->type != SOCK_STREAM) break;
            if (r.until != INT64_MAX) r.until = 0;   /* SO_SNDTIMEO counts from the last progress: a slow reader must not cut a send short without an error */
            if (!force_block && r.s->nonblock && vn <= TT_IOV_MAX) break;
            continue;
        }
        if (udp_icmp_send(r.s, r.fd, errno, false)) continue;
        if (errno == EAGAIN) {
            if (!force_block && r.s->nonblock) { if (sent) break; reenable(r.s, WS_FD_WRITE, true); errno = EAGAIN; return -1; }
            if (!wait_fd(r, POLLOUT, r.s->snd_ms, alertable)) { if (sent) break; return -1; }
            continue;
        }
        if (sent) break;
        int e = send_epipe_errno(r.s, r.fd, errno);
        note_stream_rst(r.s, e);
        errno = e;
        return -1;
    }
    return (ssize_t)sent;
}
ssize_t tt_ws2::do_sendmsg(sref &r, const iovec *iov, int niov, const sockaddr *to, socklen_t tl, int flags, const std::vector<char> *ctl, bool alertable, bool force_block)
{
    return do_sendmsg_raw(r, iov, niov, to, tl, flags, ctl && !ctl->empty() ? ctl->data() : nullptr, ctl ? ctl->size() : 0, alertable, force_block);
}

void tt_sock_mark_shared(tt_object *o)
{
    if (!o || !o->u.file.sock) return;
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    sref r; r.o = tt::Ref(o); r.s = o->u.file.sock;
    bool held = r.hold();
    bool has_tail = false;
    {
        SndSlowGuard sg(r.s);
        pthread_mutex_lock(&r.s->m);
        __atomic_store_n(&r.s->dup_other_proc, true, __ATOMIC_RELEASE);
        udp_peek_drop_locked(r.s, r.fd, true);
        has_tail = (held && r.fd >= 0 && !r.s->closed && r.s->snd_buf != nullptr);
        if (has_tail) setsockopt(r.fd, SOL_SOCKET, SO_LINGER, &r.s->snd_linger, sizeof r.s->snd_linger);   /* the other process reads and closes with the program's own */
        if (has_tail && drain_snd_buf_locked(r.s, r.fd)) has_tail = false;
        pthread_mutex_unlock(&r.s->m);
    }
    if (has_tail) {
        int64_t end = mono_ns() + 2000LL * 1000000LL;
        for (;;) {
            int64_t left_ms = (end - mono_ns() + 999999LL) / 1000000LL;
            if (left_ms <= 0) break;
            int pr = tt_poll_fd_eintr(r.fd, POLLOUT, (int)left_ms);
            if (pr <= 0) break;
            pthread_mutex_lock(&r.s->m);
            bool done = r.s->closed || !r.s->snd_buf || drain_snd_buf_locked(r.s, r.fd);
            pthread_mutex_unlock(&r.s->m);
            if (done) break;
        }
    }
}

/* ReadFile/WriteFile/ReadFileEx/WriteFileEx on a socket handle. They fail with the codes of the file calls, not Winsock's
 * (Win11 26100 x64 and x86: sweep117 and sweep118 sockread.*, every state below). */
int tt_sock_file_io(tt_object *o, void *buf, DWORD n, DWORD *done, void *ovp, bool write, void *cb)
{
    auto no = [](DWORD st) { tt_set_last_nt_error((NTSTATUS)st); return 0; };
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    sref r; r.o = tt::Ref(o); r.s = o->u.file.sock;
    if (!r.hold()) return no(0xC0000008);
    if (done && !tt_poke(done, (DWORD)0)) return no(0xC0000005);
    if (ovp && cb && __atomic_load_n(&o->port, __ATOMIC_ACQUIRE)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    /* a file object made for overlapped I/O (socket(), WSA_FLAG_OVERLAPPED); an AF_UNIX one waits (sweep162 closesocket_during.ReadFile_unix) */
    if (!ovp && !r.s->sync_io && r.s->family != AF_UNIX) return no(0xC000000D);
    WSAOV *ov = (WSAOV *)ovp;
    if (ov && !user_writable(ov, sizeof *ov)) return no(0xC0000005);
    if (ov && !cb) {
        if (!tt_poke(&ov->InternalHigh, (ULONG_PTR)0) ||
            !tt_poke<true>(&ov->Internal, (ULONG_PTR)S_PENDING)) return no(0xC0000005);   /* ReadFile itself: it stays when the call fails */
    }
    bool stream = r.s->type == SOCK_STREAM;
    if (!write && !stream && r.s->type == SOCK_DGRAM && r.s->state == ST_FRESH && unbound(r.s, r.fd)) return no(0xC000000D);
    if (stream && __atomic_load_n(&r.s->reset_err, __ATOMIC_ACQUIRE) == ECONNABORTED) return no(0xC000013B);   /* LOCAL_DISCONNECT */
    if (stream ? !stream_require_connected(r.s, r.fd) : write && r.s->type == SOCK_DGRAM && r.s->state != ST_CONNECTED) return no(0xC0000140);
    if (__atomic_load_n(write ? &r.s->wr_shut : &r.s->rd_shut, __ATOMIC_ACQUIRE)) return no(0xC00000B0);
    if (ov && !r.s->sync_io) {
        WSABUF wb = { n, (char *)buf };
        int rc = write
            ? submit_send_ov(o, r.s, &wb, 1, 0, nullptr, 0, nullptr, 0, ov, cb, done, cb != nullptr)
            : submit_recv_ov(o, r.s, &wb, 1, 0, nullptr, nullptr, nullptr, ov, cb, done, nullptr, cb != nullptr);
        if (rc == 0) return 1;
        if (wsa_error == WSA_IO_PENDING) return -1;
        if (wsa_error == WSAEMSGSIZE) return no(S_BUFFER_OVERFLOW);   /* it has completed: the OVERLAPPED may be gone */
        DWORD st = (DWORD)ov->Internal;
        return no(status_wsa(st) == wsa_error ? st : wsa_error == WSAEFAULT ? 0xC0000005 : 0xC0000008);
    }
    iovec v = { buf, n };
    msghdr m = {}; m.msg_iov = &v; m.msg_iovlen = 1;
    /* a synchronous ReadFile/WriteFile is not alertable on Windows and always blocks even on non-blocking sockets */
    r.until = INT64_MAX;   /* the limits are Winsock's own (sweep216 filesock.*.ReadFile.plain_socket*, sweep217 sendlimit.WriteFile.nobody_reads) */
    ssize_t k = write ? do_sendmsg(r, &v, 1, nullptr, 0, 0, nullptr, false, true) : do_recvmsg(r, &m, 0, false, true);
    if (k < 0) return no(!write ? recv_status(r.s, errno) : errno == EMSGSIZE ? 0xC0000206 : errno_status(errno));
    DWORD st = (m.msg_flags & MSG_TRUNC) && !stream ? S_BUFFER_OVERFLOW : 0;   /* the rest of the datagram is gone */
    DWORD got = (DWORD)k;
    if (done && !tt_poke_copy(done, &got, sizeof got)) return no(0xC0000005);
    if (ov) complete_sync_ov(o, ov, cb, st, got, cb != nullptr);
    return st ? no(st) : 1;
}

TT_EXPORTS("ws2_32", ws2_32, TT_X(WSAStartup), TT_X(WSACleanup), TT_X(WSAGetLastError), TT_X(WSASetLastError))
