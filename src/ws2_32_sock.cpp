/* ws2_32_sock.cpp: the BSD-style API, setsockopt/getsockopt, select/poll, WSASend/WSARecv (split from ws2_32.cpp) */
#include "ws2_32_internal.h"
#include "util/sysv_lock.h"
#include "util/nested_suspend.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/keep_errno.h"
#include "util/read_once.h"
#include "util/poll_eintr.h"
#include "util/known_wait.h"
#include "util/fd_io.h"
#include "util/fd_pass.h"
#include "util/runtime_exe.h"
#include "util/vm_known.h"
#include <linux/icmp.h>
#include <linux/sockios.h>
#include <netinet/tcp.h>
#include <spawn.h>
#include <sys/mman.h>
#include <netinet/icmp6.h>
#include <atomic>
#include <deque>
#include <memory>
#include <new>
#include <sys/un.h>
#include <tuple>
#include <unordered_map>

#ifndef SO_MAX_PACING_RATE
#define SO_MAX_PACING_RATE 47
#endif

extern WINAPI tt_object *tt_handle_get_ms(HANDLE h, int type, DWORD *access_out);
extern WINAPI void tt_object_destroy_ms(tt_object *o);
extern WINAPI uint8_t tt_handle_get_internal_flags_ms(HANDLE h);   /* sync.cpp */
extern size_t tt_write_watch_count;

#if TT_64
extern "C" {
WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall3_ms(long nr, long a1, long a2, long a3);
WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall6_ms(long nr, long a1, long a2, long a3, long a4, long a5, long a6);
}
/* Zero-XMM-spill, zero-SIGSYS host Linux syscall & ms_abi socket pin for hot Winsock fast paths. */
static inline __attribute__((always_inline)) long ws2_sys6(long nr, long a1, long a2, long a3, long a4, long a5, long a6)
{
    if (__builtin_constant_p(a4) && __builtin_constant_p(a5) && __builtin_constant_p(a6) && a4 == 0 && a5 == 0 && a6 == 0)
        return tt_host_syscall3_ms(nr, a1, a2, a3);
    return tt_host_syscall6_ms(nr, a1, a2, a3, a4, a5, a6);
}
static inline __attribute__((always_inline)) bool ws2_poke_u16(void *p, uint16_t v)
{
    __asm__ goto("1: movw %1, (%0)\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : : "r"(p), "r"(v) : "memory" : fault);
    return true;
fault:
    return false;
}
static inline __attribute__((always_inline)) bool ws2_write_ok(void *p, size_t n)
{
    uintptr_t a = (uintptr_t)p, last = a + n - 1u;
    if (__builtin_expect(!a || last < a || !tt_touch_write_byte((void *)a), 0)) return false;
    if (__builtin_expect(((a ^ last) & ~(uintptr_t)4095u) != 0, 0))
        if (!tt_touch_write_byte((void *)last)) return false;
    return true;
}
static WINAPI __attribute__((noinline, cold)) void ws2_nosuspend_leave_slow(void) { tt_nosuspend_leave_slow(); }
static inline __attribute__((always_inline)) void ws2_nosuspend_leave(void)
{
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(--tt_nosuspend == 0, 1)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) ws2_nosuspend_leave_slow();
    }
}
struct sref_fast {
    tt_object *o;
    tt_sock *s = nullptr;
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
            if (__atomic_sub_fetch(&obj->refs, 1, __ATOMIC_ACQ_REL) == 0) tt_object_destroy_ms(obj);
            return false;
        }
        pin_table *pt = (pin_table *)me->sock_pins;
        uintptr_t mk = (uintptr_t)this;
        if (__builtin_expect(!pt || pt->n >= pt->cap || (pt->n && pt->low < mk), 0)) {
            if (__atomic_sub_fetch(&obj->refs, 1, __ATOMIC_ACQ_REL) == 0) tt_object_destroy_ms(obj);
            return false;
        }
        tt_nosuspend_enter();
        __atomic_add_fetch(&sk->inflight, 1, __ATOMIC_SEQ_CST);
        int sl = (int)pt->n++;
        pt->r[sl] = { sk, obj, mk };
        if (mk < pt->low) pt->low = mk;
        ws2_nosuspend_leave();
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
        ws2_nosuspend_leave();
        if (__builtin_expect(mine, 1)) {
            if (__builtin_expect(__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0, 0))
                tt_object_destroy_ms(o);
        }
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
        o = nullptr; s = nullptr; fd = -1; owner = nullptr; slot = -1; mark = 0;
    }
    __attribute__((always_inline)) ~sref_fast() { release(); }
};
static inline bool sref_take(sref &r, SOCKET h, sref_fast *rf)
{
    if (rf && rf->s) { rf->transfer_to(r); return true; }
    return r.get(h);
}
static WINAPI __attribute__((noinline, cold)) void ws2_reenable_read_ms(tt_sock *s)
{
    reenable(s, WS_FD_READ | WS_FD_OOB, true);
}
static inline __attribute__((always_inline)) void ws2_fast_reenable_read(tt_sock *s)
{
    if (__builtin_expect((__atomic_load_n(&s->enabled, __ATOMIC_RELAXED) & (WS_FD_READ | WS_FD_OOB)) == (WS_FD_READ | WS_FD_OOB) &&
                         !__atomic_load_n(&s->mask, __ATOMIC_RELAXED) &&
                         !(__atomic_load_n(&s->recorded, __ATOMIC_RELAXED) & (WS_FD_READ | WS_FD_OOB)), 1))
        return;
    if (__builtin_expect((__atomic_load_n(&s->deferred_reenable, __ATOMIC_ACQUIRE) & (WS_FD_READ | WS_FD_OOB)) == (WS_FD_READ | WS_FD_OOB) &&
                         !(__atomic_load_n(&s->recorded, __ATOMIC_RELAXED) & (WS_FD_READ | WS_FD_OOB)) &&
                         !__atomic_load_n(&s->hwnd, __ATOMIC_RELAXED), 1))
        return;
    ws2_reenable_read_ms(s);
}
static WINAPI TT_NOSP __attribute__((noinline, cold)) void ws2_snd_fast_wake_ms(uint32_t *p)
{
#ifdef __x86_64__
    tt_host_syscall6_ms(SYS_futex, (long)(uintptr_t)p, FUTEX_WAKE_PRIVATE, INT_MAX, 0, 0, 0);
#else
    tt::KeepErrno keep;
    syscall(SYS_futex, p, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
#endif
}
static inline __attribute__((always_inline)) void ws2_snd_fast_release(tt_sock *s)
{
    if (__builtin_expect(__atomic_fetch_and(&s->snd_fast, ~1u, __ATOMIC_RELEASE) > 1u, 0))
        ws2_snd_fast_wake_ms(&s->snd_fast);
    ws2_nosuspend_leave();
}
static WINAPI __attribute__((noinline, cold)) int stream_recv_err_slow(tt_sock *s, int e)
{
    note_stream_rst(s, e);
    errno = e;
    return fail();
}
static WINAPI __attribute__((noinline, cold)) int stream_send_err_slow(tt_sock *s, int fd, int e)
{
    if (e == EPIPE) {
        if (__atomic_load_n(&s->wr_shut, __ATOMIC_RELAXED)) e = ESHUTDOWN;
        else if (__atomic_load_n(&s->reset_err, __ATOMIC_ACQUIRE) == ECONNABORTED) e = ECONNABORTED;
        else if (__atomic_load_n(&s->state, __ATOMIC_RELAXED) != ST_CONNECTED) {
            sockaddr_storage ss; socklen_t sl = sizeof ss;
            if (getpeername(fd, (sockaddr *)&ss, &sl)) e = ENOTCONN;
        }
    }
    note_stream_rst(s, e);
    errno = e;
    return fail();
}
static WINAPI __attribute__((noinline, cold)) int stream_send_partial_slow(sref_fast *rf, const char *b, size_t len, size_t sent, DWORD *out_sent)
{
    static constexpr size_t SND_BUF_MAX = 64u << 20;
    sref r;
    rf->transfer_to(r);
    size_t rem = len - sent;
    bool buffered = false;
    if (rem <= SND_BUF_MAX && !__atomic_load_n(&r.s->dup_other_proc, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&r.s->m);
        if (!r.s->closed && !r.s->snd_buf && r.s->wq.empty() && !__atomic_load_n(&r.s->dup_other_proc, __ATOMIC_ACQUIRE)) {
            uint8_t *tail = (uint8_t *)malloc(rem);
            if (tail) {
                if (tt_peek_copy(tail, b + sent, rem)) {
                    r.s->snd_buf = tail;
                    r.s->snd_len = rem;
                    r.s->snd_off = 0;
                    __atomic_store_n(&r.s->snd_buf_len, rem, __ATOMIC_RELEASE);
                    const linger reset = { 1, 0 }; socklen_t ll = sizeof r.s->snd_linger;
                    if (getsockopt(r.fd, SOL_SOCKET, SO_LINGER, &r.s->snd_linger, &ll)) r.s->snd_linger = {};
                    setsockopt(r.fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
                    update_interest(r.s);
                    sent = len;
                    buffered = true;
                } else {
                    free(tail);
                }
            }
        }
        pthread_mutex_unlock(&r.s->m);
    }
    ws2_snd_fast_release(r.s);
    if (!buffered && !r.s->nonblock && sent < len) {
        iovec v = { (void *)(b + sent), len - sent };
        ssize_t extra = do_sendmsg(r, &v, 1, nullptr, 0, 0);
        if (extra > 0) sent += (size_t)extra;
    }
    if (out_sent) {
        DWORD d = (DWORD)sent;
        if (!tt_poke_copy(out_sent, &d, sizeof d)) return fault();
        return wsa_ok(0);
    }
    return wsa_ok((int)sent);
}
static WINAPI __attribute__((noinline, cold)) int udp_send_fail_slow(int e)
{
    errno = e;
    return fail();
}
static WINAPI __attribute__((noinline, cold)) int udp_recv_err_slow(tt_sock *s, int fd, int e)
{
    int u = udp_icmp_recv_ms(s, fd, e);
    if (u == 0) return 0;   /* ignored ICMP error: fall through to slow path to retry receive */
    if (u > 0) {
        reenable(s, WS_FD_READ | WS_FD_OOB, true);
        errno = ECONNRESET;
        return fail();
    }
    errno = e;
    return fail();
}
static WINAPI __attribute__((noinline, cold)) int udp_trunc_slow(void)
{
    set_wsa(WSAEMSGSIZE);
    return SOCKET_ERROR;
}
static WINAPI __attribute__((noinline, cold)) void ws2_addr_out_cold(const sockaddr_storage *ss, socklen_t sslen, void *from, int *fromlen)
{
    addr_out(ss, sslen, from, fromlen);
}
static inline __attribute__((always_inline)) long ws2_stream_recv_fast(tt_sock *s, int fd, char *b, size_t len, int *err_out)
{
    if (__builtin_expect(s->type != SOCK_STREAM || !len ||
                         __atomic_load_n(&s->state, __ATOMIC_ACQUIRE) != ST_CONNECTED ||
                         __atomic_load_n(&s->rd_shut, __ATOMIC_ACQUIRE) ||
                         __atomic_load_n(&s->oob_used, __ATOMIC_RELAXED) ||
                         __atomic_load_n(&s->oob_q_len, __ATOMIC_ACQUIRE) ||
                         (__atomic_load_n(&s->mask, __ATOMIC_RELAXED) & WS_FD_OOB) ||
                         __atomic_load_n(&s->rq_len, __ATOMIC_ACQUIRE) ||
                         __atomic_load_n(&s->notify, __ATOMIC_ACQUIRE) != nullptr ||
                         __atomic_load_n(&tt_write_watch_count, __ATOMIC_ACQUIRE) != 0 ||
                         !tt_vm_known_as(b, len, TT_MEM_HOST), 0))
        return -1;
    long k;
    do k = ws2_sys6(SYS_recvfrom, fd, (long)b, (long)len, MSG_DONTWAIT, 0, 0);
    while (__builtin_expect(k == -EINTR, 0));
    if (__builtin_expect(k > 0, 1)) {
        if (__builtin_expect(__atomic_load_n(&s->oob_consumed, __ATOMIC_RELAXED), 0))
            __atomic_store_n(&s->oob_consumed, false, __ATOMIC_RELEASE);
        ws2_fast_reenable_read(s);
        return k;
    }
    if (k == -EFAULT) { tt_vm_last.gen = 0; return -1; }
    if (k < 0 && k != -EAGAIN && k != -ENOTCONN) {
        *err_out = (int)(-k);
        return -2;
    }
    return -1;
}
static inline __attribute__((always_inline)) long ws2_stream_send_fast(tt_sock *s, int fd, const char *b, size_t len, int *err_out)
{
    if (__builtin_expect(s->type != SOCK_STREAM || !len, 0)) return -1;
    tt_nosuspend_enter();
    uint32_t expected = 0;
    if (__builtin_expect(!__atomic_compare_exchange_n(&s->snd_fast, &expected, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED), 0)) {
        ws2_nosuspend_leave();
        return -1;
    }
    if (__builtin_expect(__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) != ST_CONNECTED ||
                         __atomic_load_n(&s->wr_shut, __ATOMIC_ACQUIRE) ||
                         __atomic_load_n(&s->snd_buf_len, __ATOMIC_ACQUIRE) != 0 ||
                         __atomic_load_n(&s->wq_len, __ATOMIC_ACQUIRE) != 0, 0)) {
        ws2_snd_fast_release(s);
        return -1;
    }
    long k;
    do k = ws2_sys6(SYS_sendto, fd, (long)b, (long)len, MSG_NOSIGNAL | MSG_DONTWAIT, 0, 0);
    while (__builtin_expect(k == -EINTR, 0));
    if (__builtin_expect(k == (long)len, 1)) {
        ws2_snd_fast_release(s);
        return k;
    }
    if (__builtin_expect(k > 0, 0)) return k;   /* partial: stream_send_partial_slow owns snd_fast + nosuspend until s->m unlocks */
    ws2_snd_fast_release(s);
    if (k < 0 && k != -EAGAIN && k != -EFAULT) {
        *err_out = (int)(-k);
        return -2;
    }
    return -1;
}
static inline __attribute__((always_inline)) long ws2_udp_send_fast(tt_sock *s, int fd, const char *b, size_t len, const void *a, int alen, int *err_out)
{
    if (__builtin_expect(s->type != SOCK_DGRAM || !len ||
                         __atomic_load_n(&s->wr_shut, __ATOMIC_ACQUIRE) ||
                         __atomic_load_n(&s->connected_bcast, __ATOMIC_RELAXED), 0))
        return -1;
    long k;
    if (!a || !alen) {
        if (__builtin_expect(__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) != ST_CONNECTED, 0)) return -1;
        do k = ws2_sys6(SYS_sendto, fd, (long)b, (long)len, MSG_NOSIGNAL | MSG_DONTWAIT, 0, 0);
        while (__builtin_expect(k == -EINTR, 0));
    } else if (s->family == AF_INET) {
        if (__builtin_expect(alen != (int)sizeof(sockaddr_in), 0)) return -1;
        int64_t w0 = 0, w1 = 0;
        if (__builtin_expect(!tt_peek_i64(a, &w0) || !tt_peek_i64((const char *)a + 8, &w1), 0)) return -1;
        sockaddr_in sin;
        memcpy(&sin, &w0, 8);
        memcpy((char *)&sin + 8, &w1, 8);
        if (__builtin_expect(sin.sin_family != AF_INET || sin.sin_port == 0 ||
                             sin.sin_addr.s_addr == 0 || sin.sin_addr.s_addr == htonl(0x7FFFFFFFu), 0))
            return -1;
        do k = ws2_sys6(SYS_sendto, fd, (long)b, (long)len, MSG_NOSIGNAL | MSG_DONTWAIT, (long)&sin, (long)sizeof(sin));
        while (__builtin_expect(k == -EINTR, 0));
    } else if (s->family == AF_INET6) {
        if (__builtin_expect(alen != (int)sizeof(sockaddr_in6), 0)) return -1;
        int64_t w0 = 0, w1 = 0, w2 = 0;
        uint32_t w3 = 0;
        if (__builtin_expect(!tt_peek_i64(a, &w0) || !tt_peek_i64((const char *)a + 8, &w1) ||
                             !tt_peek_i64((const char *)a + 16, &w2) || !tt_peek_u32((const char *)a + 24, &w3), 0))
            return -1;
        sockaddr_in6 sin6;
        memcpy(&sin6, &w0, 8);
        memcpy((char *)&sin6 + 8, &w1, 8);
        memcpy((char *)&sin6 + 16, &w2, 8);
        memcpy((char *)&sin6 + 24, &w3, 4);
        if (__builtin_expect(sin6.sin6_family != WS_AF_INET6 || sin6.sin6_port == 0 ||
                             IN6_IS_ADDR_UNSPECIFIED(&sin6.sin6_addr), 0))
            return -1;
        sin6.sin6_family = AF_INET6;
        do k = ws2_sys6(SYS_sendto, fd, (long)b, (long)len, MSG_NOSIGNAL | MSG_DONTWAIT, (long)&sin6, (long)sizeof(sin6));
        while (__builtin_expect(k == -EINTR, 0));
    } else {
        return -1;
    }
    if (__builtin_expect(k >= 0, 1)) { mark_bound(s, fd); return k; }
    if (k < 0 && k != -EAGAIN && k != -EFAULT) {
        int e = (int)(-k);
        if (!udp_icmp_send_ms(s, fd, e)) {
            *err_out = e;
            return -2;
        }
    }
    return -1;
}
static inline __attribute__((always_inline)) long ws2_udp_recv_fast(
    SOCKET h, tt_sock *s, int fd, char *b, size_t len, void *from, int *fromlen, bool *trunc_out, int *err_out)
{
    if (__builtin_expect(s->type != SOCK_DGRAM || !len ||
                         __atomic_load_n(&s->rd_shut, __ATOMIC_ACQUIRE) ||
                         __atomic_load_n(&s->bound_fd, __ATOMIC_ACQUIRE) != fd ||
                         __atomic_load_n(&s->udp_peek_tracked, __ATOMIC_ACQUIRE) != 0 ||
                         __atomic_load_n(&s->udp_reset_pending, __ATOMIC_RELAXED) ||
                         __atomic_load_n(&tt_write_watch_count, __ATOMIC_ACQUIRE) != 0 ||
                         !tt_vm_known_as(b, len, TT_MEM_READY), 0))
        return -1;
    if (__builtin_expect((tt_handle_get_internal_flags_ms((HANDLE)h) & 8u) != 0, 0))
        return -1;
    int flen = 0;
    if (from) {
        int need = s->family == AF_INET6 ? (int)sizeof(sockaddr_in6)
                 : s->family == AF_INET ? (int)sizeof(sockaddr_in) : -1;
        uint32_t fu = 0;
        if (__builtin_expect(need < 0 || !fromlen || !tt_peek_u32(fromlen, &fu), 0)) return -1;
        flen = (int)fu;
        if (__builtin_expect(flen < need || flen > 4096 ||
                             !ws2_write_ok(fromlen, sizeof(int)) || !ws2_write_ok(from, (size_t)flen), 0))
            return -1;
    }
    sockaddr_storage ss;
    socklen_t sslen = sizeof(ss);
    long k;
    do k = ws2_sys6(SYS_recvfrom, fd, (long)b, (long)len, MSG_DONTWAIT | MSG_TRUNC,
                    from ? (long)&ss : 0, from ? (long)&sslen : 0);
    while (__builtin_expect(k == -EINTR, 0));
    if (__builtin_expect(k >= 0, 1)) {
        if (from && sslen >= 2) {
            if (ss.ss_family == AF_INET && sslen == sizeof(sockaddr_in)) {
                int64_t w0, w1;
                memcpy(&w0, &ss, 8); memcpy(&w1, (const char *)&ss + 8, 8);
                if (__builtin_expect(tt_poke((int64_t *)from, w0) && tt_poke((int64_t *)((char *)from + 8), w1), 1))
                    tt_poke(fromlen, (int)sizeof(sockaddr_in));
            } else if (ss.ss_family == AF_INET6 && sslen == sizeof(sockaddr_in6)) {
                ss.ss_family = WS_AF_INET6;
                int64_t w0, w1, w2; uint32_t w3;
                memcpy(&w0, &ss, 8); memcpy(&w1, (const char *)&ss + 8, 8);
                memcpy(&w2, (const char *)&ss + 16, 8); memcpy(&w3, (const char *)&ss + 24, 4);
                if (__builtin_expect(tt_poke((int64_t *)from, w0) && tt_poke((int64_t *)((char *)from + 8), w1) &&
                                     tt_poke((int64_t *)((char *)from + 16), w2) && tt_poke((uint32_t *)((char *)from + 24), w3), 1))
                    tt_poke(fromlen, (int)sizeof(sockaddr_in6));
            } else {
                ws2_addr_out_cold(&ss, sslen, from, fromlen);
            }
        }
        ws2_fast_reenable_read(s);
        if (__builtin_expect((size_t)k > len, 0)) {
            *trunc_out = true;
            return (long)len;
        }
        *trunc_out = false;
        return k;
    }
    if (k == -EFAULT) { tt_vm_last.gen = 0; return -1; }
    if (k < 0 && k != -EAGAIN) {
        *err_out = (int)(-k);
        return -2;
    }
    return -1;
}
#else
struct sref_fast {};
static inline bool sref_take(sref &r, SOCKET h, sref_fast *) { return r.get(h); }
#endif

/* Dynamic per-listening-socket overflow queue for WSAAccept CF_DEFER connections.
 * tt_sock::deferred_fd keeps the FIFO head so ws2_32.cpp / ws2_32_afd.cpp / ws2_32_ext.cpp
 * continue observing s->deferred_fd >= 0 without header/TU changes; additional concurrent
 * deferred connections queue here keyed by tt_sock::serial (no artificial cap, ABA-free). */
namespace {
pthread_mutex_t g_deferred_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uint64_t, std::deque<int>> g_deferred_q;
std::atomic<size_t> g_deferred_overflow{ 0 };

bool deferred_push(tt_sock *s, int fd)
{
    tt::SysvScopedLock lk(g_deferred_mu);
    int expected = -1;
    if (__atomic_compare_exchange_n(&s->deferred_fd, &expected, fd, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return true;
    auto it = g_deferred_q.find(s->serial);
    if (it == g_deferred_q.end()) {
        if (!tt::try_hash_insert_probe(g_deferred_q, 1024u))
            return false;
        it = g_deferred_q.emplace(std::piecewise_construct, std::forward_as_tuple(s->serial), std::tuple<>()).first;
    } else if (!tt::try_deque_push_ok(it->second)) {
        return false;
    }
    it->second.push_back(fd);
    g_deferred_overflow.fetch_add(1, std::memory_order_release);
    return true;
}

int deferred_pop(tt_sock *s)
{
    if (__builtin_expect(__atomic_load_n(&s->deferred_fd, __ATOMIC_ACQUIRE) < 0 &&
                         g_deferred_overflow.load(std::memory_order_acquire) == 0, 1))
        return -1;
    tt::SysvScopedLock lk(g_deferred_mu);
    int fd = __atomic_exchange_n(&s->deferred_fd, -1, __ATOMIC_ACQ_REL);
    auto it = g_deferred_q.find(s->serial);
    if (it != g_deferred_q.end()) {
        std::deque<int> &dq = it->second;
        if (fd < 0 && !dq.empty()) {
            fd = dq.front();
            dq.pop_front();
            g_deferred_overflow.fetch_sub(1, std::memory_order_release);
        }
        if (!dq.empty()) {
            int next = dq.front();
            int expected = -1;
            if (__atomic_compare_exchange_n(&s->deferred_fd, &expected, next, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                dq.pop_front();
                g_deferred_overflow.fetch_sub(1, std::memory_order_release);
            }
        }
        if (dq.empty()) g_deferred_q.erase(it);
    }
    return fd;
}

bool deferred_has_any(tt_sock *s)
{
    if (__atomic_load_n(&s->deferred_fd, __ATOMIC_ACQUIRE) >= 0) return true;
    if (__builtin_expect(g_deferred_overflow.load(std::memory_order_acquire) == 0, 1)) return false;
    tt::SysvScopedLock lk(g_deferred_mu);
    auto it = g_deferred_q.find(s->serial);
    return it != g_deferred_q.end() && !it->second.empty();
}

void deferred_close_all(tt_sock *s)
{
    int head_fd = -1;
    std::vector<int> victim;
    {
        tt::SysvScopedLock lk(g_deferred_mu);
        head_fd = __atomic_exchange_n(&s->deferred_fd, -1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(g_deferred_overflow.load(std::memory_order_acquire) != 0, 0)) {
            auto it = g_deferred_q.find(s->serial);
            if (it != g_deferred_q.end()) {
                size_t n = it->second.size();
                if (tt::try_vec_grow(victim, n)) {
                    victim.assign(it->second.begin(), it->second.end());
                } else {
                    for (int fd : it->second) if (fd >= 0) close(fd);
                }
                g_deferred_overflow.fetch_sub(n, std::memory_order_release);
                g_deferred_q.erase(it);
            }
        }
    }
    if (head_fd >= 0) close(head_fd);
    for (int fd : victim) if (fd >= 0) close(fd);
}
} // namespace

/* qwave.cpp helper: set/restore SO_MAX_PACING_RATE and query TCP_INFO RTT & pacing rate */
int tt_sock_qos_info(SOCKET h, uint64_t want, uint64_t *pacing_bps, bool set_pacing,
                     uint32_t *rtt_us, uint64_t *tcp_pacing_bps)
{
    sref r;
    if (!r.get(h)) return wsa_error;
    if (want && r.s->serial != want) return WSAENOTSOCK;
    if (set_pacing && pacing_bps) {
        uint64_t bps = *pacing_bps;
        uint32_t rate_bytes = ~0u; /* Linux unlimited */
        if (bps > 0) {
            uint64_t bytes_s = (bps + 7u) / 8u;
            if (bytes_s == 0) bytes_s = 1;
            rate_bytes = bytes_s >= (uint64_t)(~0u - 1u) ? (~0u - 1u) : (uint32_t)bytes_s;
        }
        (void)setsockopt(r.fd, SOL_SOCKET, SO_MAX_PACING_RATE, &rate_bytes, sizeof rate_bytes);
    }
    if (rtt_us) *rtt_us = 0;
    if (tcp_pacing_bps) *tcp_pacing_bps = 0;
    if ((rtt_us || tcp_pacing_bps) && r.s->type == SOCK_STREAM) {
        struct tcp_info ti = {};
        socklen_t tl = sizeof ti;
        if (getsockopt(r.fd, IPPROTO_TCP, TCP_INFO, &ti, &tl) == 0 && tl >= offsetof(struct tcp_info, tcpi_rtt) + sizeof(ti.tcpi_rtt)) {
            if (rtt_us) *rtt_us = ti.tcpi_rtt;
#if defined(__linux__)
            if (tcp_pacing_bps && tl >= offsetof(struct tcp_info, tcpi_pacing_rate) + sizeof(ti.tcpi_pacing_rate)) {
                uint64_t pr = ti.tcpi_pacing_rate;
                if (pr && pr != ~0ull) *tcp_pacing_bps = pr > (~0ull / 8u) ? ~0ull : pr * 8u;
            }
#endif
        }
    }
    return 0;
}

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
    if (*af == 1 /* AF_UNIX */) {
        if (*proto != 0) return WSAEPROTONOSUPPORT;
        if (!*type) *type = SOCK_STREAM;
        else if (*type != SOCK_STREAM) return WSAEAFNOSUPPORT;   /* Win11 afunix.sys supports SOCK_STREAM only (S148-RP-15) */
    }
    if (*af != AF_INET /* 2 on Windows too */ && *af != WS_AF_INET6) return 0;
    if ((unsigned)*proto > 255) return WSAEPROTONOSUPPORT;   /* (the host: EINVAL) */
    if (!*type) {
        if (*proto == IPPROTO_UDP) *type = SOCK_DGRAM;
        else if (!*proto || *proto == IPPROTO_TCP) *type = SOCK_STREAM;
        else if (*proto == IPPROTO_RAW) *type = SOCK_RAW;
        else return WSAEPROTONOSUPPORT;   /* no protocol entry to take the type from */
    }
    return 0;
}
/* Windows loads the provider with the first socket (RUN18 CQ 11); it stays */
static bool provider_loaded;
static __attribute__((noinline, cold)) void provider_load(void)
{
    /* by its path, not under the program's search rules (SetDefaultDllDirectories) */
    if (tt_thread_has_teb() && !__atomic_exchange_n(&provider_loaded, true, __ATOMIC_ACQ_REL)) tt_load_library("C:\\windows\\system32\\mswsock.dll", nullptr);
}
/* Windows' SO_RCVBUF counts the bytes of the waiting datagrams (run 24 q1440.udp.*: 1311 of 100 bytes in 131072), Linux about 800 more
 * for each and allows twice the value: five times as much holds datagrams of 100 bytes. The host's net.core.rmem_max cuts it. Never less than now. */
static int udp_rcvbuf(int fd, int v)
{
    int cur = 0, want = v > INT_MAX / 10 ? INT_MAX / 2 : v * 5; socklen_t n = sizeof cur;
    if (!getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &cur, &n) && want <= cur / 2) return 0;
    int rc = setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &want, sizeof want);
    if (__builtin_expect(tt_debug, 0) && !rc && !getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &cur, &n) && cur / 2 < want)
        TT_TRACE("SO_RCVBUF %d: the host's net.core.rmem_max allows %d of %d bytes, many small datagrams may be lost\n", v, cur / 2, want);
    return rc;
}
static WINAPI SOCKET tt_WSASocketW(int af, int type, int proto, WSAPROTOCOL_INFOW_ *info, unsigned g, DWORD flags)
{
    if (not_started()) return INVALID_SOCKET;
    (void)g;
    if (info && !user_readable(info, offsetof(WSAPROTOCOL_INFOW_, szProtocol))) { set_wsa(WSAEFAULT); return INVALID_SOCKET; }
    DWORD raw = 0;
    if (info && !tt_peek_u32(&info->dwProviderReserved, &raw)) { set_wsa(WSAEFAULT); return INVALID_SOCKET; }
    if (info && raw) {
        /* WSADuplicateSocket already made the handle in this process (it goes with this
         * WSAPROTOCOL_INFO, which can be used once), whatever af/type/protocol say: FROM_PROTOCOL_INFO
         * or 0 (bug: only all -1 took it, WSASocket(0, 0, 0, &info) made nothing) */
        bool has_pf = (raw & (1u << 28)) != 0;
        SOCKET h = (SOCKET)(has_pf ? (raw & 0x00FFFFFFu) : raw);
        sref r;
        if (!r.get(h)) { set_wsa(WSAEINVAL); return INVALID_SOCKET; }
        if (has_pf) {
            if (raw & (1u << 24)) r.s->nonblock = true;
            if (raw & (1u << 25)) __atomic_store_n(&r.s->rd_shut, true, __ATOMIC_RELEASE);
            if (raw & (1u << 26)) __atomic_store_n(&r.s->wr_shut, true, __ATOMIC_RELEASE);
            if (raw & (1u << 27)) { r.s->sync_io = true; r.o->u.file.overlapped = false; }
        }
        bool want_ov = (flags & WSA_FLAG_OVERLAPPED) != 0;
        if (r.o->u.file.overlapped != want_ov) {
            if (__atomic_load_n(&r.o->handles, __ATOMIC_ACQUIRE) <= 1) {
                r.s->sync_io = !want_ov;
                r.o->u.file.overlapped = want_ov;
            } else {
                /* Same-process duplicate with different overlapped flag: give this handle its own tt_object over a dup'd fd. */
                int dfd = fcntl(r.fd, F_DUPFD_CLOEXEC, 0);
                if (dfd >= 0) {
                    tt_object *no = tt_object_new(TT_OBJ_FILE);
                    if (no) {
                        no->u.file.fd = dfd;
                        no->u.file.access = r.o->u.file.access;
                        no->u.file.overlapped = want_ov;
                        /* Keep handles > 0 across adopt() so adopt()'s Dekker last-close check does not tear down no. */
                        __atomic_add_fetch(&no->handles, 1, __ATOMIC_ACQ_REL);
                        tt_sock *ns = adopt(no);
                        __atomic_sub_fetch(&no->handles, 1, __ATOMIC_ACQ_REL);
                        if (ns) {
                            ns->nonblock = r.s->nonblock;
                            if (__atomic_load_n(&r.s->rd_shut, __ATOMIC_ACQUIRE)) __atomic_store_n(&ns->rd_shut, true, __ATOMIC_RELEASE);
                            if (__atomic_load_n(&r.s->wr_shut, __ATOMIC_ACQUIRE)) __atomic_store_n(&ns->wr_shut, true, __ATOMIC_RELEASE);
                            ns->sync_io = !want_ov;
                            __atomic_store_n(&r.s->dup_other_proc, true, __ATOMIC_RELAXED);
                            HANDLE nh = tt_handle_alloc(no);
                            if (nh) {
                                tt_handle_close_if((HANDLE)h, r.o.get());
                                h = (SOCKET)nh;
                            } else tt_object_release(no);
                        } else tt_object_release(no);
                    } else close(dfd);
                }
            }
        }
        if (!(flags & WSA_FLAG_NO_HANDLE_INHERIT)) tt_handle_set_flags((HANDLE)h, 1, 1);
        if (user_writable(&info->dwProviderReserved, sizeof info->dwProviderReserved))
            (void)tt_poke(&info->dwProviderReserved, (DWORD)0);
        wsa_handle_register(h);
        if (r.s->type == SOCK_DGRAM && unbound(r.s, r.fd)) dup_unbound_mark(h);
        wsa_ok(0);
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
    ttl_default(fd, family);
    if (!proto) { socklen_t l = sizeof proto; getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &proto, &l); }
    if (type == SOCK_DGRAM && proto == IPPROTO_UDP && (family == AF_INET || family == AF_INET6)) {
        udp_recverr(fd, family, true);   /* SIO_UDP_CONNRESET is on */
        /* no "don't fragment" (IP_DONTFRAGMENT reads 0), also for what an IPv6 socket sends over IPv4. Bug: the host's default sets it
         * on every datagram, and where a router's path is smaller and its answer is filtered the large ones never arrive */
        const int p = IP_PMTUDISC_DONT;
        setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &p, sizeof p);
        udp_rcvbuf(fd, 0x20000);   /* Windows' default (tt_getsockopt) */
    }
    if (type == SOCK_STREAM && proto == IPPROTO_TCP && (family == AF_INET || family == AF_INET6)) tcp_defaults(fd);
    if (type == SOCK_RAW && family == AF_INET && proto == IPPROTO_ICMP) {
        /* Windows raw ICMP sockets do not receive outgoing loopback Echo Requests; Linux delivers both request and reply. */
        struct icmp_filter f = { 1u << ICMP_ECHO };
        setsockopt(fd, SOL_RAW, ICMP_FILTER, &f, sizeof f);
    } else if (type == SOCK_RAW && family == AF_INET6 && proto == IPPROTO_ICMPV6) {
        struct icmp6_filter f6;
        ICMP6_FILTER_SETPASSALL(&f6);
        ICMP6_FILTER_SETBLOCK(ICMP6_ECHO_REQUEST, &f6);
        setsockopt(fd, IPPROTO_ICMPV6, ICMP6_FILTER, &f6, sizeof f6);
    }
    tt_object *o = sock_create(fd, family, type, proto);
    if (!o) { close(fd); set_wsa(WSAENOBUFS); return INVALID_SOCKET; }   /* out of memory (Windows: WSAENOBUFS) */
    if (!(flags & WSA_FLAG_OVERLAPPED)) { o->u.file.sock->sync_io = true; o->u.file.overlapped = false; }
    SOCKET s = sock_publish(o, !(flags & WSA_FLAG_NO_HANDLE_INHERIT));
    if (__builtin_expect(tt_debug, 0)) {
        static unsigned sock_n;
        if (::tt_trace_budget(&sock_n, "winsock socket"))
            TT_TRACE("socket(af %d, type %d, proto %d, flags %#x) -> %p fd %d\n", af, type, proto, (unsigned)flags, (void *)s, fd);
    }
    if (s == INVALID_SOCKET) { close(fd); return s; }
    if (__builtin_expect(!__atomic_load_n(&provider_loaded, __ATOMIC_RELAXED), 0)) provider_load();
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

/* n srefs: on the stack up to 32, and only those n are constructed (select() mostly has one socket) */
struct sref_array {
    union { sref small[32]; }; size_t n; std::unique_ptr<sref[]> big; sref *p;
    explicit sref_array(size_t c) : n(c > 32 ? 0 : c), p(small)
    {
        for (size_t i = 0; i < n; i++) new (&small[i]) sref;
        if (c > 32) {
            big.reset(c <= SIZE_MAX / sizeof(sref) ? new (std::nothrow) sref[c] : nullptr);
            p = big.get();
            if (p) for (size_t i = 0; i < c; i++) p[i].mark = (uintptr_t)this;
        }
    }
    bool ok() const { return p != nullptr; }
    ~sref_array() { for (size_t i = n; i-- > 0;) small[i].~sref(); }
};

/* Windows TCP/IPv4/IPv6 bind & listen sharing table: implements exact Win11 SO_REUSEADDR,
 * SO_EXCLUSIVEADDRUSE, wildcard+specific simultaneous bind/listen, and FIFO standby listener
 * handoff when multiple SO_REUSEADDR sockets listen on the same exact IP:port. */
struct tcp_bind_ent {
    tt_sock *s;
    tt_object *o;       /* non-owning; always cleared before sock_teardown finishes */
    int type, family;
    bool v6only, wild, v4mapped;
    uint32_t v4_addr;
    uint8_t v6_addr[16];
    uint16_t port;
    bool reuse, excl;
    bool listening, active_listener, deferred_bind;
    int backlog;
    sockaddr_storage ss;
    socklen_t ss_len;
};
static pthread_mutex_t excl_bind_m = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t bind_reuse_retry_m = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<uint32_t, std::vector<tcp_bind_ent>> excl_binds_by_key;
static std::unordered_map<tt_sock *, uint32_t> excl_bind_sock_key;
static inline uint32_t excl_bind_key(int type, uint16_t port)
{
    return ((uint32_t)(uint16_t)type << 16) | (uint32_t)port;
}
static tcp_bind_ent *excl_bind_find_locked(tt_sock *s, std::vector<tcp_bind_ent> **bucket_out = nullptr)
{
    auto kit = excl_bind_sock_key.find(s);
    if (kit == excl_bind_sock_key.end()) return nullptr;
    auto bit = excl_binds_by_key.find(kit->second);
    if (bit == excl_binds_by_key.end()) return nullptr;
    for (auto &e : bit->second) {
        if (e.s == s) {
            if (bucket_out) *bucket_out = &bit->second;
            return &e;
        }
    }
    return nullptr;
}

static tcp_bind_ent make_bind_ent(tt_sock *s, int fd, const sockaddr_storage &ss, socklen_t ss_len, bool reuse, bool excl)
{
    tcp_bind_ent e = {};
    e.s = s; e.o = s->o; e.type = s->type; e.family = ss.ss_family;
    e.reuse = reuse; e.excl = excl; e.ss = ss; e.ss_len = ss_len;
    if (ss.ss_family == AF_INET) {
        const auto *a4 = (const sockaddr_in *)&ss;
        e.v4_addr = a4->sin_addr.s_addr;
        e.wild = (e.v4_addr == 0);
        e.port = a4->sin_port;
    } else if (ss.ss_family == AF_INET6) {
        const auto *a6 = (const sockaddr_in6 *)&ss;
        memcpy(e.v6_addr, &a6->sin6_addr, 16);
        e.wild = IN6_IS_ADDR_UNSPECIFIED(&a6->sin6_addr);
        e.v4mapped = IN6_IS_ADDR_V4MAPPED(&a6->sin6_addr);
        if (e.v4mapped) memcpy(&e.v4_addr, e.v6_addr + 12, 4);
        e.port = a6->sin6_port;
        int v = 1; socklen_t vl = sizeof v;
        e.v6only = getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v, &vl) || v != 0;
    }
    return e;
}
/* Classify address overlap between existing e and incoming b (same type & port):
 * 0 = disjoint, 1 = same specificity/exact match, 2 = e strictly broader than b, 3 = b strictly broader than e */
static int bind_overlap(const tcp_bind_ent &e, const tcp_bind_ent &b)
{
    auto kind = [](const tcp_bind_ent &x) -> int {
        /* 0: AF_INET specific, 1: AF_INET wild (or ::ffff:0.0.0.0), 2: AF_INET6 specific (non-v4m),
         * 3: AF_INET6 v6only wild, 4: AF_INET6 dual-stack wild */
        if (x.family == AF_INET) return x.wild ? 1 : 0;
        if (x.v4mapped) return (x.v4_addr == 0) ? 1 : 0;
        if (x.wild) return x.v6only ? 3 : 4;
        return 2;
    };
    int ke = kind(e), kb = kind(b);
    if (ke == 0 && kb == 0) return e.v4_addr == b.v4_addr ? 1 : 0;
    if (ke == 2 && kb == 2) return !memcmp(e.v6_addr, b.v6_addr, 16) ? 1 : 0;
    if (ke == 1 && kb == 1) return 1;
    if ((ke == 3 || ke == 4) && (kb == 3 || kb == 4)) return 1;
    /* Disjoint IPv4 vs pure IPv6 */
    if ((ke == 0 || ke == 1) && (kb == 2 || kb == 3)) return 0;
    if ((kb == 0 || kb == 1) && (ke == 2 || ke == 3)) return 0;
    /* Strict containment */
    if (ke == 4) return 2;                                      /* dual-stack :: covers v4 wild/spec & v6 spec */
    if (kb == 4) return 3;
    if (ke == 1 && kb == 0) return 2;                           /* 0.0.0.0 covers specific v4 */
    if (kb == 1 && ke == 0) return 3;
    if (ke == 3 && kb == 2) return 2;                           /* v6only :: covers specific v6 */
    if (kb == 3 && ke == 2) return 3;
    return 0;
}
extern "C" bool tt_ws2_tcp_ep_in_use(int family, uint32_t addr4, const uint8_t addr6[16], uint16_t port_host)
{
    tcp_bind_ent q = {};
    q.type = SOCK_STREAM;
    q.family = family;
    q.port = htons(port_host);
    if (family == AF_INET) {
        q.v4_addr = addr4;
        q.wild = (addr4 == 0);
    } else if (family == AF_INET6) {
        memcpy(q.v6_addr, addr6, 16);
        in6_addr a6;
        memcpy(&a6, addr6, 16);
        q.wild = IN6_IS_ADDR_UNSPECIFIED(&a6);
        q.v4mapped = IN6_IS_ADDR_V4MAPPED(&a6);
        if (q.v4mapped) memcpy(&q.v4_addr, q.v6_addr + 12, 4);
        q.v6only = true;
    } else {
        return false;
    }
    tt::SysvScopedLock lk(excl_bind_m);
    auto bit = excl_binds_by_key.find(excl_bind_key(SOCK_STREAM, q.port));
    if (bit == excl_binds_by_key.end()) return false;
    for (const auto &e : bit->second) {
        if (bind_overlap(e, q) != 0) return true;
    }
    return false;
}
/* Atomically check bind conflicts (and duplicate bind on the same socket) and reserve an entry
 * under excl_bind_m to prevent TOCTOU races between concurrent bind() calls. Returns 0 on success. */
static int tcp_bind_reserve(const tcp_bind_ent &b)
{
    tt::SysvScopedLock lk(excl_bind_m);
    if (excl_bind_sock_key.count(b.s)) return WSAEINVAL;   /* already bound (including deferred bind) */
    /* Dekker with closesocket: publish in_excl_binds before reading closed so excl_bind_remove cannot skip us */
    __atomic_store_n(&b.s->in_excl_binds, true, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&b.s->closed, __ATOMIC_SEQ_CST)) {
        __atomic_store_n(&b.s->in_excl_binds, false, __ATOMIC_RELEASE);
        return WSAENOTSOCK;
    }
    uint32_t key = excl_bind_key(b.type, b.port);
    int err = 0;
    if (b.port) {
        auto bit = excl_binds_by_key.find(key);
        if (bit != excl_binds_by_key.end()) {
            for (const auto &e : bit->second) {
                int ov = bind_overlap(e, b);
                if (ov == 0) continue;
                if (ov == 1) {
                    if (b.reuse) {
                        if (!e.reuse || e.excl) { err = WSAEACCES; break; }
                    } else {
                        err = WSAEADDRINUSE;
                    }
                } else if (ov == 2) {   /* e strictly broader than b */
                    if (e.excl) { err = WSAEACCES; break; }
                } else if (ov == 3) {   /* b strictly broader than e */
                    if (b.excl) err = WSAEADDRINUSE;
                    else if (e.excl && b.reuse) { err = WSAEACCES; break; }
                }
            }
        }
    }
    if (err) {
        __atomic_store_n(&b.s->in_excl_binds, false, __ATOMIC_RELEASE);
        return err;
    }
    auto bit = excl_binds_by_key.find(key);
    size_t need = 0;   /* one probe for both maps: a second one after the first is freed may fail */
    bool key_ok = (bit != excl_binds_by_key.end())
        ? tt::try_vec_grow(bit->second, bit->second.size() + 1)
        : tt::hash_insert_probe_bytes(excl_binds_by_key, &need, sizeof(tcp_bind_ent));
    if (!key_ok || !tt::hash_insert_probe_bytes(excl_bind_sock_key, &need, need) || !tt::try_alloc_probe(need)) {
        __atomic_store_n(&b.s->in_excl_binds, false, __ATOMIC_RELEASE);
        return WSAENOBUFS;
    }
    if (bit != excl_binds_by_key.end()) bit->second.push_back(b);
    else excl_binds_by_key[key].push_back(b);
    excl_bind_sock_key[b.s] = key;
    return 0;
}
static void tcp_bind_update(const tcp_bind_ent &b)
{
    tt::SysvScopedLock lk(excl_bind_m);
    if (__atomic_load_n(&b.s->closed, __ATOMIC_SEQ_CST)) return;
    auto kit = excl_bind_sock_key.find(b.s);
    if (kit == excl_bind_sock_key.end()) return;
    uint32_t old_key = kit->second;
    uint32_t new_key = excl_bind_key(b.type, b.port);
    auto bit = excl_binds_by_key.find(old_key);
    if (bit == excl_binds_by_key.end()) return;
    auto &vec = bit->second;
    for (auto it = vec.begin(); it != vec.end(); ++it) {
        if (it->s != b.s) continue;
        if (new_key == old_key) { *it = b; return; }
        auto nbit = excl_binds_by_key.find(new_key);
        bool ok = (nbit != excl_binds_by_key.end())
            ? tt::try_vec_grow(nbit->second, nbit->second.size() + 1)
            : tt::try_hash_insert_probe(excl_binds_by_key, sizeof(tcp_bind_ent));
        if (!ok) return;
        vec.erase(it);
        if (vec.empty()) excl_binds_by_key.erase(bit);
        excl_binds_by_key[new_key].push_back(b);
        kit->second = new_key;
        return;
    }
}
static bool tcp_bind_get_deferred(tt_sock *s, sockaddr_storage *ss, socklen_t *len)
{
    if (!s || !__atomic_load_n(&s->in_excl_binds, __ATOMIC_ACQUIRE)) return false;
    tt::SysvScopedLock lk(excl_bind_m);
    tcp_bind_ent *e = excl_bind_find_locked(s);
    if (e && e->deferred_bind) { *ss = e->ss; *len = e->ss_len; return true; }
    return false;
}
void tt_ws2::excl_bind_remove(tt_sock *s, uint16_t *out_port)
{
    if (!s || !__atomic_load_n(&s->in_excl_binds, __ATOMIC_SEQ_CST)) return;
    tt::SysvScopedLock lk(excl_bind_m);
    auto kit = excl_bind_sock_key.find(s);
    if (kit == excl_bind_sock_key.end()) {
        __atomic_store_n(&s->in_excl_binds, false, __ATOMIC_RELEASE);
        return;
    }
    auto bit = excl_binds_by_key.find(kit->second);
    if (bit != excl_binds_by_key.end()) {
        auto &vec = bit->second;
        for (auto it = vec.begin(); it != vec.end(); ) {
            if (it->s == s) {
                if (out_port) *out_port = it->port;
                it = vec.erase(it);
            } else ++it;
        }
        if (vec.empty()) excl_binds_by_key.erase(bit);
    }
    excl_bind_sock_key.erase(kit);
    __atomic_store_n(&s->in_excl_binds, false, __ATOMIC_RELEASE);
}
/* Windows allows bind()/listen() over a prior connection's TIME_WAIT without SO_REUSEADDR;
 * retry briefly with SO_REUSEADDR=1 (keeping SO_REUSEPORT=0) then clear it back to 0. */
static int tcp_bind_retry_tw(int fd, const sockaddr *sa, socklen_t len)
{
    int one = 1, zero = 0;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    int rc = bind(fd, sa, len);
    int e = rc ? errno : 0;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &zero, sizeof zero);
    errno = e;
    return rc;
}
static int tcp_listen_retry_tw(int fd, int backlog)
{
    int old_ra = 0; socklen_t sl = sizeof old_ra;
    if (!getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &old_ra, &sl) && old_ra) {
        errno = EADDRINUSE;
        return -1;
    }
    int one = 1, zero = 0;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    int rc = listen(fd, backlog);
    int e = rc ? errno : 0;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &zero, sizeof zero);
    errno = e;
    return rc;
}
void tt_ws2::excl_bind_promote_port(uint16_t port)
{
    if (!port) return;
    struct cand { tt::Ref o; tt_sock *s; bool do_bind, do_listen, reuse, excl; int backlog; sockaddr_storage ss; socklen_t ss_len; };
    std::vector<cand> todo;
    {
        tt::SysvScopedLock lk(excl_bind_m);
        for (int tp : { SOCK_STREAM, SOCK_DGRAM }) {
            auto bit = excl_binds_by_key.find(excl_bind_key(tp, port));
            if (bit == excl_binds_by_key.end()) continue;
            auto &bucket = bit->second;
            for (auto &e : bucket) {
                if (!e.o || __atomic_load_n(&e.s->closed, __ATOMIC_SEQ_CST)) continue;
                bool need_bind = e.deferred_bind;
                bool need_listen = e.listening && !e.active_listener;
                if (!need_bind && !need_listen) continue;
                /* Only promote standby listener if no other socket is currently active_listener on exact same addr */
                if (need_listen) {
                    bool other_active = false;
                    for (const auto &o2 : bucket)
                        if (o2.s != e.s && o2.active_listener && bind_overlap(o2, e) == 1) { other_active = true; break; }
                    if (other_active) need_listen = false;
                }
                if (!need_bind && !need_listen) continue;
                if (!tt::try_vec_grow(todo, todo.size() + 1)) break;
                int refs = __atomic_load_n(&e.o->refs, __ATOMIC_RELAXED);
                while (refs > 0 && !__atomic_compare_exchange_n(&e.o->refs, &refs, refs + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {}
                if (refs <= 0) continue;
                todo.push_back({ tt::Ref(e.o), e.s, need_bind, need_listen, e.reuse, e.excl, e.backlog, e.ss, e.ss_len });
            }
        }
    }
    for (auto &c : todo) {
        pthread_mutex_lock(&c.s->m);
        if (c.s->closed) { pthread_mutex_unlock(&c.s->m); continue; }
        int fd = c.o->u.file.fd;
        if (fd < 0) { pthread_mutex_unlock(&c.s->m); continue; }
        bool bound_ok = !c.do_bind;
        if (c.do_bind) {
            int opt = (c.reuse && !c.excl) ? 1 : 0;
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof opt);
            setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof opt);
            int brc = bind(fd, (const sockaddr *)&c.ss, c.ss_len);
            if (brc && errno == EADDRINUSE && c.s->type == SOCK_STREAM && !c.reuse && !c.excl)
                brc = tcp_bind_retry_tw(fd, (const sockaddr *)&c.ss, c.ss_len);
            if (!brc) {
                bound_ok = true;
                mark_bound(c.s, fd);
                tt::SysvScopedLock lk(excl_bind_m);
                if (tcp_bind_ent *e = excl_bind_find_locked(c.s)) e->deferred_bind = false;
            }
        }
        if (bound_ok && c.do_listen) {
            /* Re-check nobody else became active_listener concurrently */
            bool can_listen = false;
            {
                tt::SysvScopedLock lk(excl_bind_m);
                std::vector<tcp_bind_ent> *bucket = nullptr;
                if (tcp_bind_ent *e = excl_bind_find_locked(c.s, &bucket)) {
                    bool other = false;
                    for (const auto &o2 : *bucket)
                        if (o2.s != e->s && o2.active_listener && bind_overlap(o2, *e) == 1) { other = true; break; }
                    if (!other && e->listening && !e->active_listener) { e->active_listener = true; can_listen = true; }
                }
            }
            if (can_listen) {
                if (c.reuse && !c.excl) {
                    int one = 1;
                    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
                }
                int lrc = listen(fd, c.backlog);
                if (lrc && errno == EADDRINUSE && !c.reuse && !c.excl)
                    lrc = tcp_listen_retry_tw(fd, c.backlog);
                if (lrc) {
                    tt::SysvScopedLock lk(excl_bind_m);
                    if (tcp_bind_ent *e = excl_bind_find_locked(c.s)) e->active_listener = false;
                }
            }
        }
        pthread_mutex_unlock(&c.s->m);
    }
}
/* SO_LINGER of the program: while a rest of a send is kept the host socket has {1, 0} */
int tt_ws2::sock_linger(tt_sock *s, int fd, linger *l, bool set)
{
    tt::SysvScopedLock lk(s->m);
    socklen_t n = sizeof *l;
    if (s->snd_buf) {
        if (!set) *l = s->snd_linger; else s->snd_linger = *l;
        if (!set || !__atomic_load_n(&s->dup_other_proc, __ATOMIC_ACQUIRE)) return 0;
    }
    return set ? setsockopt(fd, SOL_SOCKET, SO_LINGER, l, n) : getsockopt(fd, SOL_SOCKET, SO_LINGER, l, &n);
}
/* What a non-blocking send accepted above the kernel's buffer, after closesocket. Windows keeps it in the kernel: it arrives also
 * when the process is terminated right after (run 24 q1440.rest.*). Here the first such rest starts `titania --send-rest`, one for
 * the process, which gets each rest over a channel (socket, memfd, struct snd_rest_msg) and ends when the process and its rests have. */
struct snd_rest { int fd; uint8_t *buf; size_t len, off; linger lg; int64_t until; int unsent; bool mapped; };
struct snd_rest_msg { uint64_t len; int32_t onoff, seconds; };
static int64_t snd_mono_ms()
{
    timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + (int64_t)((uint32_t)ts.tv_nsec / 1000000u);
}
/* one rest from the channel; false: the process has ended */
static bool snd_rest_take(int chan, std::vector<snd_rest> &v, int64_t until)
{
    snd_rest_msg d; iovec io = { &d, sizeof d };
    int fd[2] = { -1, -1 }, n = 0;
    const ssize_t r = tt_recv_fds(chan, &io, 1, fd, 2, &n, MSG_DONTWAIT | MSG_TRUNC);
    if (r <= 0) return r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EMFILE);
    void *p = r == (ssize_t)sizeof d && n == 2 && d.len <= SIZE_MAX ? mmap(nullptr, (size_t)d.len, PROT_READ, MAP_PRIVATE, fd[1], 0) : MAP_FAILED;
    if (fd[1] >= 0) close(fd[1]);
    if (p != MAP_FAILED) v.push_back({ fd[0], (uint8_t *)p, (size_t)d.len, 0, { d.onoff, d.seconds }, until, INT_MAX, true });
    else if (fd[0] >= 0) close(fd[0]);   /* (still {1, 0}: a reset) */
    return true;
}
/* milliseconds from the environment with TITANIA_TEST_HOOKS=1 (tests/test_sockets2_1440.c), else otherwise */
static int snd_rest_hook(const char *name, int otherwise)
{
    const char *h = getenv("TITANIA_TEST_HOOKS"), *t = getenv(name);
    return h && *h == '1' && t ? atoi(t) : otherwise;
}
/* sends the rests in v and those that come over chan (-1: none). There is no limit in all; one that got nowhere for 30 s is given up
 * with a reset, so that the peer does not take a part for the whole */
static void snd_rest_run(int chan, std::vector<snd_rest> v)
{
    const int64_t stall = snd_rest_hook("TITANIA_TEST_SEND_STALL", 30000);
    std::vector<pollfd> p;
    for (snd_rest &r : v) { r.until = snd_mono_ms() + stall; r.unsent = INT_MAX; }
    while (chan >= 0 || !v.empty()) {
        int64_t first = INT64_MAX;
        p.assign(1, { chan, POLLIN, 0 });
        for (snd_rest &r : v) { p.push_back({ r.fd, POLLOUT, 0 }); first = std::min(first, r.until); }
        if (poll(p.data(), p.size(), v.empty() ? -1 : (int)std::clamp<int64_t>(first - snd_mono_ms(), 0, stall)) < 0) { if (errno == EINTR) continue; break; }
        const int64_t now = snd_mono_ms();
        for (size_t i = v.size(); i--; ) {
            snd_rest &r = v[i]; const short e = p[i + 1].revents;
            bool over = e & (POLLERR | POLLHUP | POLLNVAL);
            if (!over && (e & POLLOUT)) {
                ssize_t k = send(r.fd, r.buf + r.off, std::min<size_t>(r.len - r.off, 1u << 20), MSG_NOSIGNAL | MSG_DONTWAIT);
                if (k > 0) { r.off += (size_t)k; r.until = now + stall; if (ioctl(r.fd, SIOCOUTQ, &r.unsent)) r.unsent = 0; }
                else if (k < 0 && errno != EINTR && errno != EAGAIN) over = true;
            } else if (!over && now >= r.until) {   /* a slow peer may take less than what makes the socket writable */
                int q = 0;
                if (ioctl(r.fd, SIOCOUTQ, &q) || q >= r.unsent) over = true;
                r.unsent = q; r.until = now + stall;
            }
            if (!over && r.off < r.len) continue;
            const linger reset = { 1, 0 };
            setsockopt(r.fd, SOL_SOCKET, SO_LINGER, r.off < r.len ? &reset : &r.lg, sizeof reset);
            close_sock_fd(r.fd, false);
            if (r.mapped) munmap(r.buf, r.len); else free(r.buf);
            if (i + 1 < v.size()) v[i] = std::move(v.back());
            v.pop_back();
        }
        if (p[0].revents && !snd_rest_take(chan, v, now + stall)) { close(chan); chan = -1; }
    }
}
[[noreturn]] void tt_send_rest_main() { usleep((useconds_t)snd_rest_hook("TITANIA_TEST_SEND_LATE", 0) * 1000); snd_rest_run(3, {}); _exit(0); }   /* titania --send-rest (process.cpp) */
/* starts it; the process's end of the channel or -1. It holds nothing else of the process: no descriptor, no directory, no terminal */
static int snd_rest_helper()
{
    std::unique_ptr<char[]> self(new (std::nothrow) char[PATH_MAX]);
    if (!self) return -1;
    int c[2]; pid_t pid;
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, c)) return -1;
    if (const int small = 1; snd_rest_hook("TITANIA_TEST_SEND_LATE", 0)) setsockopt(c[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
    const char *argv[] = { "titania", "--send-rest", nullptr };
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, c[1], 3);
    posix_spawn_file_actions_addclosefrom_np(&fa, 4);
    for (int i = 0; i < 3; i++) posix_spawn_file_actions_addopen(&fa, i, "/dev/null", O_RDWR, 0);
    posix_spawn_file_actions_addchdir_np(&fa, "/");
    posix_spawnattr_t at; posix_spawnattr_init(&at);
    sigset_t none, all; sigemptyset(&none); sigfillset(&all);
    posix_spawnattr_setsigmask(&at, &none); posix_spawnattr_setsigdefault(&at, &all);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
    const int r = posix_spawn(&pid, tt_runtime_exec(self.get()), &fa, &at, (char *const *)argv, environ);
    posix_spawn_file_actions_destroy(&fa); posix_spawnattr_destroy(&at);
    close(c[1]);
    TT_TRACE("the rest of a send after closesocket: titania --send-rest: %s\n", r ? strerror(r) : "started");
    if (r) { close(c[0]); return -1; }
    return c[0];
}
static bool snd_rest_give(const snd_rest &r)
{
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER; static int chan = -1;
    int fd[2] = { r.fd, memfd_create("titania-send-rest", MFD_CLOEXEC) };
    bool ok = fd[1] >= 0 && tt_write_all_fd(fd[1], r.buf + r.off, r.len - r.off);
    if (ok) {
        snd_rest_msg d = { r.len - r.off, r.lg.l_onoff, r.lg.l_linger }; iovec io = { &d, sizeof d };
        ok = false;
        const int64_t until = snd_mono_ms() + 2000;
        for (int ended = 0; !ok && ended < 2; ) {   /* (once more when somebody ended it) */
            pollfd full = { -1, POLLOUT, 0 };
            {
                tt::SysvScopedLock l(lock);
                if (chan < 0 && (chan = snd_rest_helper()) < 0) break;
                const ssize_t k = tt_send_fds(chan, &io, 1, fd, 2, MSG_NOSIGNAL | MSG_DONTWAIT);
                ok = k == (ssize_t)sizeof d;
                if (ok) break;
                if (errno == EPIPE || errno == ECONNRESET) { close(chan); chan = -1; ended++; continue; }
                if (errno != EAGAIN || (full.fd = fcntl(chan, F_DUPFD_CLOEXEC, 0)) < 0) break;
            }
            /* full: the helper still starts (bug: the rest was lost with the process). Waits without the lock, on a descriptor of its own */
            const int64_t left = until - snd_mono_ms();
            if (left > 0) tt_poll_eintr(&full, 1, (int)left);
            close(full.fd);
            if (left <= 0) break;
        }
    }
    if (fd[1] >= 0) close(fd[1]);
    return ok;
}
/* takes over r.fd and r.buf. Without the helper a thread sends, and what is left at the end of the process is a reset */
static void snd_rest_start(const snd_rest &r)
{
    if (!snd_rest_give(r)) {
        auto *v = new (std::nothrow) std::vector<snd_rest>(1, r);
        pthread_t th; pthread_attr_t at; pthread_attr_init(&at);
        pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 256 << 10);
        const int e = !v ? ENOMEM : pthread_create(&th, &at, [](void *a) -> void * {
            auto *j = (std::vector<snd_rest> *)a; snd_rest_run(-1, std::move(*j)); delete j; return nullptr; }, v);
        pthread_attr_destroy(&at);
        if (!e) return;
        delete v;
    }
    free(r.buf); close(r.fd);
}
extern int tt_ws2_un_err_map(const sockaddr_storage &ss, int e, bool is_bind);   /* ws2_32.cpp */
extern void tt_ws2_notify_closed(tt_sock *s, sock_notify *n);   /* ws2_32_ext.cpp */
extern void tt_ws2_notify_on_accept(tt_sock *s, int fd);        /* ws2_32_ext.cpp */

/* the socket goes away: pending operations end cancelled, the reactor lets go, the fd closes */
static void sock_teardown(tt_object *o)
{
    tt::KeepErrno keep_errno;
    tt_sock *s = o->u.file.sock;
    LazyDeque<sock_op *> rq, wq, notes;
    std::vector<sock_op *> c;
    uint8_t *tail_buf = nullptr; size_t tail_len = 0, tail_off = 0; int tail_fd = -1; linger tail_linger = {};
    HWND close_hwnd = nullptr; UINT close_msg = 0; ULONG_PTR close_wp = 0;
    pthread_mutex_lock(&s->m);
    if (s->closed) { pthread_mutex_unlock(&s->m); return; }
    int fd = o->u.file.fd;
    __atomic_store_n(&s->closed, true, __ATOMIC_SEQ_CST);
    __atomic_store_n(&o->u.file.fd, -1, __ATOMIC_SEQ_CST);
    abort_waiters_locked(s);   /* publish closed/fd=-1 before aborting waiters under wm */
    bool connected_stream = (s->type == SOCK_STREAM && s->state == ST_CONNECTED);
    std::swap(rq.p, s->rq.p);
    std::swap(wq.p, s->wq.p);
    std::swap(notes.p, s->notes.p);
    bool note_armed = s->note_armed; s->note_armed = false;
    __atomic_store_n(&s->rq_len, 0u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&s->wq_len, 0u, __ATOMIC_SEQ_CST);
    qlen_wake(s, &s->rq_waiting);
    qlen_wake(s, &s->wq_waiting);
    bool fin = false;
    if (!rq.empty() || !wq.empty() || !notes.empty()) { finishing_begin(); fin = true; }
    cancel_accepted_locked(s, nullptr, nullptr, c, fin);
    tt_object *acc_ls = s->accept_listener;
    s->accept_listener = nullptr;
    afd_poll *pc = nullptr;
    if (s->afd_polls) {
        if (__atomic_load_n(&s->dup_other_proc, __ATOMIC_ACQUIRE)) afd_close_shared(s, o, pc);
        else afd_closed(s, pc);
    }
    if (s->in_epoll) { epoll_event e = {}; epoll_ctl(ep_fd, EPOLL_CTL_DEL, fd, &e); s->in_epoll = false; s->armed = 0; defer_release(o); }
    ev_et_remove_locked(s, fd);
    /* CloseHandle/NtClose (unlike closesocket) does not cancel WSAAsyncSelect: deliver FD_CLOSE (Win11) */
    if (!__atomic_load_n(&s->closing_by_closesocket, __ATOMIC_ACQUIRE) && s->hwnd && (s->mask & WS_FD_CLOSE)) {
        close_hwnd = s->hwnd; close_msg = s->wmsg; close_wp = s->wparam;
    }
    tt_object *ev = ev_bind_set_locked(s, nullptr); __atomic_store_n(&s->mask, (LONG)0, __ATOMIC_RELAXED); s->hwnd = nullptr;
    sock_notify *nr = notify_take_locked(s, fd);
    udp_peek_drop_locked(s, fd, false);
    /* nothing in flight (fd -1 is published): this thread owns the fd and closes it after unlocking,
     * the only close a linger may block (a blocking socket's closesocket, as on Windows) */
    bool own = !__atomic_load_n(&s->inflight, __ATOMIC_SEQ_CST), may_block = !s->nonblock;
    if (s->snd_buf) {
        tail_buf = s->snd_buf;
        tail_len = s->snd_len;
        tail_off = s->snd_off;
        s->snd_buf = nullptr;
        s->snd_len = s->snd_off = 0;
        __atomic_store_n(&s->snd_buf_len, (size_t)0, __ATOMIC_RELEASE);
        s->snd_shut_pending = false;
        tail_linger = s->snd_linger;
        /* linger 0 throws it away: the host socket has {1, 0} */
        if (!tail_linger.l_onoff || tail_linger.l_linger) tail_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    }
    if (!own) retire_fd_locked(s, fd);
    pthread_mutex_unlock(&s->m);
    if (tail_fd >= 0) snd_rest_start({ tail_fd, tail_buf, tail_len, tail_off, tail_linger, 0, 0, false });
    else free(tail_buf);
    if (close_hwnd) post_msg(close_hwnd, close_msg, (WPARAM)close_wp, (LPARAM)WS_FD_CLOSE);
    /* connections WSAAccept deferred go with the listener, not with the last reference to it */
    deferred_close_all(s);
    if (fin) {
        /* Win11 afd.sys aborts pending connected-TCP recv/send/xmit on closesocket with
         * STATUS_CONNECTION_ABORTED (0xC0000241 -> ERROR_CONNECTION_ABORTED 1236), while
         * AcceptEx/ConnectEx/unconnected/notes complete with STATUS_CANCELLED (0xC0000120 -> 995). */
        auto fin_op = [&](sock_op *op, bool is_rw) {
            DWORD st = (is_rw && connected_stream &&
                        (op->kind == OP_RECV || op->kind == OP_SEND || op->kind == OP_XMIT))
                       ? 0xC0000241u : S_CANCELLED;
            finish(op, st, false);
        };
        for (sock_op *op : rq) fin_op(op, true);
        for (sock_op *op : wq) fin_op(op, true);
        for (sock_op *op : notes) fin_op(op, false);
        for (sock_op *op : c) fin_op(op, false);
        finishing_end();
    }
    if (acc_ls) {
        if (tt_sock *ls = acc_ls->u.file.sock) {
            for (;;) {
                sock_op *ac[64];
                size_t nac = 0;
                bool more = false;
                pthread_mutex_lock(&ls->m);
                for (auto it = ls->rq.begin(); it != ls->rq.end(); ) {
                    if ((*it)->kind == OP_ACCEPT && (*it)->acc == o) {
                        if (nac == 64) { more = true; break; }
                        ac[nac++] = *it;
                        it = ls->rq.erase(it);
                    } else ++it;
                }
                if (nac) {
                    uint32_t nsz = (uint32_t)ls->rq.size();
                    if (nsz == 0u) {
                        __atomic_store_n(&ls->rq_len, 0u, __ATOMIC_SEQ_CST);
                        qlen_wake(ls, &ls->rq_waiting);
                    } else {
                        __atomic_store_n(&ls->rq_len, nsz, __ATOMIC_RELEASE);
                    }
                    finishing_begin();
                    update_interest(ls);
                }
                pthread_mutex_unlock(&ls->m);
                if (!nac) break;
                for (size_t i = 0; i < nac; i++) finish(ac[i], S_CANCELLED, false);
                finishing_end();
                if (!more) break;
            }
        }
        tt_object_release(acc_ls);
    }
    if (pc) afd_finish_list(pc);
    if (nr) tt_ws2_notify_closed(s, nr);   /* Win11 26100 (sweep382): closesocket queues nothing and wakes nobody */
    if (!s->type) afd_cancel(o, nullptr, nullptr);   /* \\Device\\Afd; polls issued on a socket outlive it, as on Windows */
    /* Hold outer tt_nosuspend across wait_reactor_finishing() + teardown cleanup so TerminateThread/SetThreadContext
     * sees tt_nosuspend >= 2 during wait_finish_slot and never aborts before fd close / port release / unpin.
     * Bracket blocking SO_LINGER close_sock_fd with nested tt_nosuspend + tt_ns_blocked so SuspendThread /
     * TerminateThread / ExitProcess see susp_in=4 and never stall for the linger timeout. */
    tt_nosuspend_enter();
    wait_reactor_finishing();
    if (own) {
        if (may_block) { tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_promote_nested_suspend(); }
        close_sock_fd(fd, may_block);   /* (last: a linger wait delays no completion) */
        if (may_block) { __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave(); }
    }
    uint16_t freed_port = 0;
    excl_bind_remove(s, &freed_port);
    if (freed_port) excl_bind_promote_port(freed_port);
    if (ev) tt_object_release(ev);
    if (note_armed) addr_note_disarm(o);   /* (the caller still holds o) */
    tt_nosuspend_leave();
}
/* CloseHandle of the last handle of a socket (iocp.cpp): what closesocket does. Before, pending
 * operations and the reactor's registration kept the object, so its completions never came and
 * the connection stayed open. */
void tt_sock_last_close(tt_object *o) { if (o->u.file.sock) sock_teardown(o); }
/* closesocket frees this descriptor; the socket itself ends with its last handle (WSADuplicateSocket,
 * DuplicateHandle, inheritance), as on Windows (bug: it tore the shared socket down for all) */
static WINAPI __attribute__((noinline, cold)) int closesocket_slow(SOCKET h)
{
    tt::KeepErrno keep_errno;
    if (h == INVALID_SOCKET) { set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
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
    if (__builtin_expect(tt_debug >= 2, 0)) TT_TRACE("closesocket(%p fd %d)\n", (void *)h, fd);
    tt_sock *cs = obj->u.file.sock;
    if (cs && cs->nonblock && __atomic_load_n(&cs->snd_buf_len, __ATOMIC_ACQUIRE)) {   /* it would have to wait: the handle stays, whatever other handles there are (run 25 q1440.linger.*) */
        tt::SysvScopedLock l(cs->m);
        if (cs->snd_buf && cs->snd_linger.l_onoff && cs->snd_linger.l_linger) { set_wsa(WSAEWOULDBLOCK); return SOCKET_ERROR; }
    }
    if (cs) __atomic_add_fetch(&cs->closing_by_closesocket, 1, __ATOMIC_ACQ_REL);
    bool ok = tt_handle_close_if((HANDLE)h, obj.get());
    if (cs) __atomic_sub_fetch(&cs->closing_by_closesocket, 1, __ATOMIC_RELEASE);
    if (!ok) { set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
    return wsa_ok(0);
}
WINAPI TT_NOSP int tt_ws2::tt_closesocket(SOCKET h)
{
    if (__builtin_expect(h == INVALID_SOCKET, 0)) { set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
#if TT_64
    if (__builtin_expect(tt_debug < 2 && __atomic_load_n(&wsa_started, __ATOMIC_RELAXED) > 0 && !in_blocking.get(), 1)) {
        tt_thread *me = sock_me;
        pin_table *pt = me ? (pin_table *)me->sock_pins : nullptr;
        if (__builtin_expect(!pt || !pt->n || pt->low >= (uintptr_t)&me, 1)) {
            tt_object *o = tt_handle_get_ms((HANDLE)h, TT_OBJ_FILE, nullptr);
            if (__builtin_expect(!o, 0)) { set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
            tt_sock *cs = __atomic_load_n(&o->u.file.sock, __ATOMIC_ACQUIRE);
            int fd = __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST);
            if (__builtin_expect(cs != nullptr && fd >= 0 &&
                                 (!cs->nonblock || !__atomic_load_n(&cs->snd_buf_len, __ATOMIC_ACQUIRE)), 1)) {
                __atomic_add_fetch(&cs->closing_by_closesocket, 1, __ATOMIC_ACQ_REL);
                bool ok = tt_handle_close_if_ms((HANDLE)h, o);
                __atomic_sub_fetch(&cs->closing_by_closesocket, 1, __ATOMIC_RELEASE);
                if (__builtin_expect(__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0, 0))
                    tt_object_destroy_ms(o);
                if (__builtin_expect(!ok, 0)) { set_wsa(WSAENOTSOCK); return SOCKET_ERROR; }
                return wsa_ok(0);
            }
            if (__builtin_expect(__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0, 0))
                tt_object_destroy_ms(o);
            return closesocket_slow(h);
        }
    }
#endif
    return closesocket_slow(h);
}
static WINAPI int tt_shutdown(SOCKET h, int how)
{
    tt::KeepErrno keep_errno;
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (__atomic_load_n(&r.s->ctx_stale, __ATOMIC_RELAXED)) { set_wsa(WSAENOTCONN); return SOCKET_ERROR; }   /* before SO_UPDATE_*_CONTEXT, even before how */
    if (r.s->type == SOCK_STREAM) {   /* the connection before how (Win11 26100) */
        if (r.s->state == ST_LISTENING) { set_wsa(WSAENOTCONN); return SOCKET_ERROR; }
        sockaddr_storage ss; socklen_t sl = sizeof ss;
        if (r.s->state != ST_CONNECTED && getpeername(r.fd, (sockaddr *)&ss, &sl)) { set_wsa(WSAENOTCONN); return SOCKET_ERROR; }
    }
    if (how < 0 || how > 2) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (r.s->type == SOCK_STREAM) {
        /* On Windows, SD_RECEIVE only rejects new recv() calls with WSAESHUTDOWN while letting
         * already-queued overlapped WSARecv finish and keeping getpeername() valid. Calling Linux
         * shutdown(SHUT_RD) triggers false POLLHUP/FD_CLOSE and breaks getpeername() after SHUT_RDWR. */
        if (how != SHUT_RD) {
            SndSlowGuard sg(r.s);
            bool defer_shut = false;
            {
                tt::SysvScopedLock l(r.s->m);
                if (r.s->snd_buf || !r.s->wq.empty()) { r.s->snd_shut_pending = true; defer_shut = true; }
            }
            if (!defer_shut && shutdown(r.fd, SHUT_WR) && errno != ENOTCONN) return fail();
            __atomic_store_n(&r.s->wr_shut, true, __ATOMIC_SEQ_CST);
            qlen_wake(r.s, &r.s->wq_waiting);
        } else if (r.s->family != AF_UNIX) {
            tt::SysvScopedLock l(r.s->m);
            int n = 0;   /* data nobody will read any more: Windows ends the connection (sweep117 sockread.*.after_SD_RECEIVE_data) */
            if (!r.s->closed && r.s->rq.empty() && !ioctl(r.fd, FIONREAD, &n) && n > 0) abort_conn_locked(r.s, r.fd);
        }
    } else {
        if (shutdown(r.fd, how) && errno != ENOTCONN) return fail();
    }
    if (how != SHUT_WR) { __atomic_store_n(&r.s->rd_shut, true, __ATOMIC_SEQ_CST); qlen_wake(r.s, &r.s->rq_waiting); }
    if (how != SHUT_RD) { __atomic_store_n(&r.s->wr_shut, true, __ATOMIC_SEQ_CST); qlen_wake(r.s, &r.s->wq_waiting); }
    return wsa_ok(0);
}

WINAPI int tt_ws2::tt_bind(SOCKET h, const void *a, int len)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!a || len < 2 || !user_readable(a, (size_t)len)) return fault();
    uint16_t wf = 0; memcpy(&wf, a, sizeof wf);
    int hf = family_from_win(wf);
    int min_len = r.s->family == AF_INET ? (int)sizeof(sockaddr_in) : r.s->family == AF_INET6 ? (int)sizeof(sockaddr_in6) : 2;
    if (len < min_len) return fault();
    if (wf && hf != r.s->family) { set_wsa(WSAEAFNOSUPPORT); return SOCKET_ERROR; }
    sockaddr_storage ss; socklen_t n = addr_in(a, len, &ss);
    un_host uh;
    if (ss.ss_family == AF_UNIX) if (int e = un_path_in(ss, n, &uh)) { set_wsa(e); return SOCKET_ERROR; }
    /* 255.255.255.255, 127.255.255.255 and multicast (224.0.0.0/4) are no local addresses (Win11 26100 sweep114); a bound socket: WSAEINVAL first */
    if (ss.ss_family == AF_INET && unbound(r.s, r.fd)) {
        uint32_t ha = ntohl(((sockaddr_in *)&ss)->sin_addr.s_addr);
        if (ha == 0xFFFFFFFFu || ha == 0x7FFFFFFFu || IN_MULTICAST(ha)) { set_wsa(WSAEADDRNOTAVAIL); return SOCKET_ERROR; }
    }
    if (ss.ss_family == AF_INET6) {
        auto *a6 = (sockaddr_in6 *)&ss;
        if (a6->sin6_scope_id && !IN6_IS_ADDR_LINKLOCAL(&a6->sin6_addr) && a6->sin6_addr.s6_addr[0] != 0xFF) {
            set_wsa(WSAEADDRNOTAVAIL); return SOCKET_ERROR;
        }
        if (IN6_IS_ADDR_LINKLOCAL(&a6->sin6_addr) && unbound(r.s, r.fd)) {   /* (a bound socket: the host's WSAEINVAL) */
            if (!(a6->sin6_scope_id = link_local_zone(a6->sin6_addr, a6->sin6_scope_id))) { set_wsa(WSAEADDRNOTAVAIL); return SOCKET_ERROR; }
        }
    }
    bool is_tcp_ip = r.s->type == SOCK_STREAM && (ss.ss_family == AF_INET || ss.ss_family == AF_INET6);
    bool is_udp_ip = r.s->type == SOCK_DGRAM && (ss.ss_family == AF_INET || ss.ss_family == AF_INET6);
    bool is_ip_bind = is_tcp_ip || is_udp_ip;
    bool win_reuse = emu_get(r.s, 0xFFFF, 0x0004) != 0;
    bool win_excl = emu_get(r.s, 0xFFFF, ~0x0004) != 0;
    tcp_bind_ent bent = {};
    bool deferred = false;
    if (is_ip_bind) {
        bent = make_bind_ent(r.s, r.fd, ss, n, win_reuse, win_excl);
        if (int cerr = tcp_bind_reserve(bent)) { set_wsa(cerr); return SOCKET_ERROR; }
        /* Apply Win11 reuse semantics on the kernel socket: only enable kernel SO_REUSEADDR +
         * SO_REUSEPORT when SO_REUSEADDR is explicitly set without SO_EXCLUSIVEADDRUSE, preserving
         * cross-process bind()/listen() exclusivity and SO_EXCLUSIVEADDRUSE enforcement. */
        int opt = (win_reuse && !win_excl) ? 1 : 0;
        setsockopt(r.fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof opt);
        setsockopt(r.fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof opt);
    }
    if (bind(r.fd, (sockaddr *)&ss, n)) {
        int e = errno;
        if (e == EADDRINUSE && is_ip_bind && (!win_excl || is_udp_ip)) {
            /* In-process wildcard + specific bind (e.g. 0.0.0.0:P + 127.0.0.1:P) already passed
             * Windows conflict rules in tcp_bind_reserve above; enable SO_REUSEADDR (+ SO_REUSEPORT
             * for TCP, where Linux requires it alongside a listening wildcard socket) on both sockets
             * so Linux allows both to bind/listen and routes specific-IP traffic to the specific socket.
             * For UDP, restore kernel SO_REUSEADDR unconditionally after bind() so SO_EXCLUSIVEADDRUSE
             * and default cross-process exclusivity are never weakened. */
            std::vector<tt::Ref> peers;
            {
                tt::SysvScopedLock lk(excl_bind_m);
                auto bit = excl_binds_by_key.find(excl_bind_key(r.s->type, bent.port));
                if (bit != excl_binds_by_key.end()) {
                    for (const auto &ex : bit->second) {
                        if (ex.s == r.s || !ex.o) continue;
                        int ov = bind_overlap(ex, bent);
                        if (ov != 2 && ov != 3) continue;
                        if (ex.excl && !(is_udp_ip && ov == 3)) continue;
                        if (!tt::try_vec_grow(peers, peers.size() + 1)) break;
                        int refs = __atomic_load_n(&ex.o->refs, __ATOMIC_RELAXED);
                        while (refs > 0 && !__atomic_compare_exchange_n(&ex.o->refs, &refs, refs + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {}
                        if (refs > 0) peers.push_back(tt::Ref(ex.o));
                    }
                }
            }
            if (!peers.empty()) {
                sref_array peer_refs(peers.size());
                size_t npinned = 0;
                if (peer_refs.ok()) for (size_t i = 0; i < peers.size(); i++) {
                    if (!peers[i]->u.file.sock) continue;
                    peer_refs.p[i].o = std::move(peers[i]);
                    peer_refs.p[i].s = peer_refs.p[i].o->u.file.sock;
                    if (peer_refs.p[i].hold()) npinned++;
                }
                if (npinned) {
                    struct saved_peer { int fd, ra, rp; bool has_ra, has_rp; };
                    std::vector<saved_peer> saved;
                    if (tt::try_vec_grow(saved, npinned)) {
                        int one = 1;
                        tt::SysvScopedLock retry_lk(bind_reuse_retry_m);
                        for (size_t i = 0; i < peers.size(); i++) {
                            int pfd = peer_refs.p[i].fd;
                            if (pfd < 0) continue;
                            saved_peer sp = { pfd, 0, 0, false, false };
                            socklen_t sl = sizeof(int);
                            sp.has_ra = !getsockopt(pfd, SOL_SOCKET, SO_REUSEADDR, &sp.ra, &sl);
                            sl = sizeof(int);
                            if (is_tcp_ip) sp.has_rp = !getsockopt(pfd, SOL_SOCKET, SO_REUSEPORT, &sp.rp, &sl);
                            saved.push_back(sp);
                            setsockopt(pfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
                            if (is_tcp_ip) setsockopt(pfd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
                        }
                        if (!saved.empty()) {
                            setsockopt(r.fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
                            if (is_tcp_ip) setsockopt(r.fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
                            if (!bind(r.fd, (sockaddr *)&ss, n)) e = 0;
                            else e = errno;
                            if (e || is_udp_ip) {
                                /* Restore peer and r.fd reuse options on failed retry (and always for UDP, where Linux
                                 * does not re-check SO_REUSEADDR after bind) so cross-process exclusivity is preserved. */
                                for (const auto &sp : saved) {
                                    if (sp.has_ra) setsockopt(sp.fd, SOL_SOCKET, SO_REUSEADDR, &sp.ra, sizeof sp.ra);
                                    if (is_tcp_ip && sp.has_rp) setsockopt(sp.fd, SOL_SOCKET, SO_REUSEPORT, &sp.rp, sizeof sp.rp);
                                }
                                int opt = (win_reuse && !win_excl) ? 1 : 0;
                                setsockopt(r.fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof opt);
                                if (is_tcp_ip) setsockopt(r.fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof opt);
                            }
                        }
                    }
                }
            }
        }
        if (e == EADDRINUSE && is_tcp_ip) {
            /* If no Windows conflict exists (checked above), Linux EADDRINUSE happens only when
             * another socket in this process overlaps this address/port (e.g. SO_REUSEADDR same-addr
             * bind while active listener runs, or dual-stack [::] + 0.0.0.0). Defer kernel bind
             * until that listener closes. */
            bool has_overlap = false;
            {
                tt::SysvScopedLock lk(excl_bind_m);
                auto bit = excl_binds_by_key.find(excl_bind_key(r.s->type, bent.port));
                if (bit != excl_binds_by_key.end()) {
                    for (const auto &ex : bit->second)
                        if (ex.s != r.s && bind_overlap(ex, bent) != 0) { has_overlap = true; break; }
                }
            }
            if (has_overlap) {
                deferred = true;
                bent.deferred_bind = true;
                tcp_bind_update(bent);
                e = 0;
            } else if (!win_reuse && !win_excl) {
                if (!tcp_bind_retry_tw(r.fd, (sockaddr *)&ss, n)) e = 0;
                else e = errno;
            }
        }
        if (e == EADDRINUSE) {
            if (is_ip_bind && win_reuse) {
                excl_bind_remove(r.s);
                set_wsa(WSAEACCES); return SOCKET_ERROR;
            }
            if (!is_ip_bind) {
                int ru = 0; socklen_t rl = sizeof ru;
                if (!getsockopt(r.fd, SOL_SOCKET, SO_REUSEADDR, &ru, &rl) && ru) {
                    set_wsa(WSAEACCES); return SOCKET_ERROR;
                }
            }
        }
        if (e) {
            if (is_ip_bind) excl_bind_remove(r.s);
            if (ss.ss_family == AF_UNIX) e = tt_ws2_un_err_map(ss, e, true);
            errno = e;
            return fail();
        }
    }
    if (!deferred) mark_bound(r.s, r.fd);
    dup_unbound_clear(h);
    if (is_ip_bind && !bent.port && !deferred) {
        sockaddr_storage got = {}; socklen_t gl = sizeof got;
        if (!getsockname(r.fd, (sockaddr *)&got, &gl)) {
            bent = make_bind_ent(r.s, r.fd, got, gl, win_reuse, win_excl);
            tcp_bind_update(bent);
        }
    }
    if (ss.ss_family == AF_UNIX) un_path_set(r.s, uh, false);
    return wsa_ok(0);
}
static WINAPI int tt_listen(SOCKET h, int backlog)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    /* an unbound stream socket: WSAEINVAL (bug: Linux binds it to a random port and listens, so a
       later accept waited forever) */
    sockaddr_storage def_ss = {}; socklen_t def_len = 0;
    bool is_deferred = tcp_bind_get_deferred(r.s, &def_ss, &def_len);
    if (r.s->type == SOCK_STREAM && r.s->state != ST_LISTENING && (r.s->family == AF_INET || r.s->family == AF_INET6) && !is_deferred && unbound(r.s, r.fd)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    int bl = backlog == 0x7FFFFFFF /* SOMAXCONN */ || backlog > SOMAXCONN ? SOMAXCONN : backlog;
    /* AF_UNIX: 5 waiting connections for each of the backlog, 0 counts as 1 (Win11 26100 sweep115: 0, 1 -> 5, 5 -> 25); the host takes one more than asked */
    if (r.s->family == AF_UNIX && bl >= 0) bl = std::max(bl, 1) * 5 - 1;
    bool standby = false;
    if (r.s->type == SOCK_STREAM && (r.s->family == AF_INET || r.s->family == AF_INET6) && __atomic_load_n(&r.s->in_excl_binds, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock lk(excl_bind_m);
        std::vector<tcp_bind_ent> *bucket = nullptr;
        if (tcp_bind_ent *e = excl_bind_find_locked(r.s, &bucket)) {
            bool same_active = false;
            for (const auto &o2 : *bucket)
                if (o2.s != e->s && o2.active_listener && bind_overlap(o2, *e) == 1) { same_active = true; break; }
            if (is_deferred || same_active) {
                e->listening = true;
                e->active_listener = false;
                e->backlog = bl;
                standby = true;
            } else {
                e->listening = true;
                e->active_listener = true;
                e->backlog = bl;
            }
        }
    }
    if (standby) {
        set_state(r.s, ST_LISTENING);
        return wsa_ok(0);
    }
    if (listen(r.fd, bl)) {
        int e = errno;
        bool is_tcp_ip = r.s->type == SOCK_STREAM && (r.s->family == AF_INET || r.s->family == AF_INET6);
        /* Linux inet_csk_listen_start re-checks SO_REUSEADDR against TIME_WAIT sockets; match tt_bind's retry. */
        if (e == EADDRINUSE && is_tcp_ip && !emu_get(r.s, 0xFFFF, 0x0004) && !emu_get(r.s, 0xFFFF, ~0x0004)) {
            if (!tcp_listen_retry_tw(r.fd, bl)) e = 0;
            else e = errno;
        }
        if (e) {
            if (is_tcp_ip && __atomic_load_n(&r.s->in_excl_binds, __ATOMIC_ACQUIRE)) {
                tt::SysvScopedLock lk(excl_bind_m);
                if (tcp_bind_ent *ent = excl_bind_find_locked(r.s)) { ent->listening = false; ent->active_listener = false; }
            }
            errno = e; return fail();
        }
    }
    set_state(r.s, ST_LISTENING);
    return wsa_ok(0);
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
    { tt::AppCall app; return cond(&id, &none, nullptr, nullptr, &me, &none, &group, data); }
}
static WINAPI SOCKET accept_common(SOCKET h, void *a, int *len, accept_cond_t cond, DWORD_PTR data)
{
    sref r; if (!r.get(h)) return INVALID_SOCKET;
    if (a && len && !addr_buf_ok(a, len, r.s->family)) { fault(); return INVALID_SOCKET; }   /* checked before a connection is taken */
    if (cond && !tt_code_callable((const void *)cond)) { set_wsa(WSAEFAULT); return INVALID_SOCKET; }
    sockaddr_storage ss; socklen_t n;
    int fd = -1, e = 0;
    tt::UnwindUndo fd_undo((void *)nullptr, [](void *p) {
        if (!p) return;
        int se = errno;
        int ufd = (int)(intptr_t)p - 1;
        struct linger reset = { 1, 0 };
        setsockopt(ufd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
        close(ufd);
        errno = se;
    }, true);
    while (fd < 0) {   /* deferred connections stay first in FIFO order */
        tt_nosuspend_enter();
        fd = deferred_pop(r.s);
        if (fd >= 0) fd_undo.held((void *)(intptr_t)(fd + 1));
        tt_nosuspend_leave();
        if (fd < 0) break;
        n = sizeof ss;
        if (!getpeername(fd, (sockaddr *)&ss, &n)) break;
        tt_nosuspend_enter();
        fd_undo.held(nullptr);
        close(fd);
        fd = -1;   /* it went away meanwhile: try the next deferred one */
        tt_nosuspend_leave();
    }
    while (fd < 0) {
        n = sizeof ss;
        tt_nosuspend_enter();
        fd = accept4(r.fd, (sockaddr *)&ss, &n, SOCK_CLOEXEC | SOCK_NONBLOCK);
        e = errno;
        if (fd >= 0) fd_undo.held((void *)(intptr_t)(fd + 1));
        tt_nosuspend_leave();
        if (fd >= 0) break;
        if (e == EINTR || e == ECONNABORTED) continue;
        if (e != EAGAIN || r.s->nonblock) break;
        if (!wait_fd(r, POLLIN, 0)) { e = errno; break; }
    }
    if (fd >= 0 || e == EAGAIN) reenable(r.s, WS_FD_ACCEPT, fd >= 0);
    if (fd < 0) {
        if (e == EAGAIN && __builtin_expect(r.s->notify != nullptr, 0)) tt_ws2_notify_on_accept(r.s, r.fd);
        errno = e; fail(); return INVALID_SOCKET;
    }
    if (cond) {
        if (!tt_code_callable((const void *)cond)) {
            tt_nosuspend_enter();
            fd_undo.end();
            close(fd);
            tt_nosuspend_leave();
            set_wsa(WSAEFAULT);
            return INVALID_SOCKET;
        }
        int verdict = accept_condition(cond, data, fd, &ss, n);
        if (verdict == 2 /* CF_DEFER */) {
            /* On Windows the connection stays in the listen queue; park it in the listener's
             * deferred queue (head in deferred_fd, overflow in g_deferred_q) so concurrent
             * deferred accepts are never dropped and select/WSAPoll/FD_ACCEPT stay readable. */
            tt_nosuspend_enter();
            fd_undo.end();
            bool pushed = deferred_push(r.s, fd);
            if (!pushed) {
                struct linger reset = { 1, 0 };
                setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
                close(fd);
            }
            tt_nosuspend_leave();
            if (!pushed) { set_wsa(WSAENOBUFS); return INVALID_SOCKET; }
            bool closed_now = false;
            pthread_mutex_lock(&r.s->m);
            closed_now = r.s->closed;
            if (!closed_now) post_events(r.s, WS_FD_ACCEPT);   /* (enabled again by the reenable above) */
            pthread_mutex_unlock(&r.s->m);
            if (closed_now) deferred_close_all(r.s);
            set_wsa(WSATRY_AGAIN);
            return INVALID_SOCKET;
        }
        if (verdict != 0 /* CF_ACCEPT */) {   /* (any other value is a rejection, too) */
            tt_nosuspend_enter();
            fd_undo.end();
            struct linger reset = { 1, 0 };   /* CF_REJECT: the peer gets a reset */
            setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
            close(fd);
            tt_nosuspend_leave();
            if (__builtin_expect(r.s->notify != nullptr, 0)) tt_ws2_notify_on_accept(r.s, r.fd);
            set_wsa(WSAECONNREFUSED);
            return INVALID_SOCKET;
        }
    }
    if (__builtin_expect(r.s->notify != nullptr, 0)) tt_ws2_notify_on_accept(r.s, r.fd);
    tt_nosuspend_enter();
    tt_object *o = sock_create(fd, r.s->family, r.s->type, r.s->proto);
    if (!o) {
        fd_undo.end();
        close(fd);
        tt_nosuspend_leave();
        set_wsa(WSAENOBUFS);
        return INVALID_SOCKET;
    }   /* out of memory (Windows: WSAENOBUFS) */
    tt_sock *ns = o->u.file.sock;
    mark_connected_at(ns); ns->state = ST_CONNECTED;
    ns->peer = ss; ns->peer_len = n;
    if (r.s->family == AF_UNIX) un_name_inherit(ns, r.s);   /* its local name: the listener's */
    ns->sync_io = r.s->sync_io;   /* the listening socket's attributes */
    o->u.file.overlapped = !ns->sync_io;
    ns->snd_ms = r.s->snd_ms; ns->rcv_ms = r.s->rcv_ms;
    /* FIONBIO too (bug: an accepted socket was blocking, so mio/tokio's first read on it, which must fail with
     * WSAEWOULDBLOCK, hung) */
    ns->nonblock = r.s->nonblock;
    pthread_mutex_lock(&r.s->m);   /* the accepted socket inherits WSAEventSelect / WSAAsyncSelect and options */
    const uint32_t k_sbuf = emu_key(0xFFFF, 0x1001), k_rbuf = emu_key(0xFFFF, 0x1002),
                   k_ling = emu_key(0xFFFF, 0x0080), k_dbg = emu_key(0xFFFF, 0x0001),
                   k_reuse = emu_key(0xFFFF, 0x0004), k_excl = emu_key(0xFFFF, ~0x0004);
    size_t n_emu = 0;
    for (const auto &e : r.s->emu)
        if (e.first == k_sbuf || e.first == k_rbuf || e.first == k_ling || e.first == k_dbg ||
            e.first == k_reuse || e.first == k_excl) n_emu++;
    if (n_emu && tt::try_vec_grow(ns->emu, ns->emu.size() + n_emu)) {
        for (const auto &e : r.s->emu)
            if (e.first == k_sbuf || e.first == k_rbuf || e.first == k_ling || e.first == k_dbg ||
                e.first == k_reuse || e.first == k_excl) ns->emu.push_back(e);
    }
    if (r.s->ev) {
        ns->ev = r.s->ev; __atomic_add_fetch(&ns->ev->refs, 1, __ATOMIC_ACQ_REL);
        ev_bind_attach(ns->ev, ns);
        __atomic_store_n(&ns->mask, r.s->mask, __ATOMIC_RELAXED); __atomic_store_n(&ns->enabled, (LONG)0x3FF, __ATOMIC_RELAXED); ns->nonblock = true;
    } else if (r.s->hwnd) {
        ns->hwnd = r.s->hwnd; ns->wmsg = r.s->wmsg;
        __atomic_store_n(&ns->mask, r.s->mask, __ATOMIC_RELAXED); __atomic_store_n(&ns->enabled, (LONG)0x3FF, __ATOMIC_RELAXED); ns->nonblock = true;
    }
    pthread_mutex_unlock(&r.s->m);
    tt::Ref keep;
    SOCKET out = sock_publish(o, true, &keep);
    fd_undo.end();
    if (out == INVALID_SOCKET) {
        close(fd);
        tt_nosuspend_leave();
        return INVALID_SOCKET;
    }
    tt_nosuspend_leave();
    if (selected(ns)) {
        pthread_mutex_lock(&ns->m);
        if (!ns->closed) {
            if (ns->hwnd && !ns->wparam) ns->wparam = out;
            update_interest(ns);
        }
        pthread_mutex_unlock(&ns->m);
    }
    addr_out(&ss, n, a, len);
    set_wsa(0);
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
/* a ConnectEx under way: connect() fails with WSAEINVAL then (Wine sock.c test_connecting_socket) */
bool tt_ws2::connectex_pending(tt_sock *s)
{
    tt::SysvScopedLock l(s->m);
    for (const sock_op *op : s->wq) if (op->kind == OP_CONNECT) return true;
    return false;
}
/* a connect() nobody waited for (no select, event or poll): take its outcome now if the host has it, so getpeername
 * and ConnectEx do not see a connecting state that ended (bug: the old target, ConnectEx WSAEINVAL). A ConnectEx's own
 * completion is left to the reactor. */
void tt_ws2::settle_connect(tt_sock *s, int fd)
{
    if (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) != ST_CONNECTING || connectex_pending(s)) return;
    pollfd pf = { fd, POLLOUT, 0 };
    if (poll(&pf, 1, 0) > 0) finish_connecting(s, (uint32_t)pf.revents);
}
static bool v6_only(tt_sock *s, int fd);
/* takes a UDP socket's peer back. The host forgets the port with it when the port was its own choice (bind to port 0, or
 * no bind at all); on Windows the socket stays bound to it (Win11 26100 sweep86 fuzz.ws2_udp_ov.134) */
static int udp_disconnect(sref &r, const sockaddr_storage *none, socklen_t n)
{
    sockaddr_storage was = {}, now = {}; socklen_t wl = sizeof was, nl = sizeof now;
    bool bound = !getsockname(r.fd, (sockaddr *)&was, &wl) && (was.ss_family == AF_INET || was.ss_family == AF_INET6);
    int rc = sock_connect(r.s, r.fd, (const sockaddr *)none, n);
    if (rc || !bound || getsockname(r.fd, (sockaddr *)&now, &nl)) return rc;
    static_assert(offsetof(sockaddr_in, sin_port) == offsetof(sockaddr_in6, sin6_port));
    in_port_t &port = ((sockaddr_in *)&now)->sin_port;
    if (!port && (port = ((sockaddr_in *)&was)->sin_port)) (void)!bind(r.fd, (sockaddr *)&now, nl);
    return 0;
}
static WINAPI int tt_connect(SOCKET h, const void *a, int len)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!a || len < 2 || !user_readable(a, (size_t)len)) return fault();
    {
        uint16_t wf = 0; memcpy(&wf, a, sizeof wf);
        int hf = family_from_win(wf);
        int min_len = r.s->family == AF_INET ? (int)sizeof(sockaddr_in) : r.s->family == AF_INET6 ? 24 : 2;
        if (len < min_len) return fault();
        if (wf == 0) {
            /* All zeroes take a UDP socket's peer back, and a TCP connection answers as for any address (WSAEISCONN, below).
             * With no peer, or with anything behind the family, the family is wrong (Win11 26100 sweep86 fuzz.ws2_udp_ov). */
            bool conn = __atomic_load_n(&r.s->state, __ATOMIC_ACQUIRE) == ST_CONNECTED;
            bool ok = false;
            if (r.s->type == SOCK_DGRAM) {
                sockaddr_storage ps; socklen_t pl = sizeof ps;
                ok = conn || !getpeername(r.fd, (sockaddr *)&ps, &pl);   /* (connected by another process) */
            } else if (r.s->type == SOCK_STREAM && r.s->family != AF_UNIX) ok = conn && !__atomic_load_n(&r.s->ctx_stale, __ATOMIC_RELAXED);
            size_t chk = (size_t)std::min(len, r.s->family == AF_INET ? (int)sizeof(sockaddr_in) : (int)sizeof(sockaddr_in6));
            for (size_t i = 0; ok && i < chk; i++) if (((const unsigned char *)a)[i]) ok = false;
            if (!ok) { set_wsa(WSAEAFNOSUPPORT); return SOCKET_ERROR; }
        } else if (hf != r.s->family) {
            set_wsa(WSAEAFNOSUPPORT); return SOCKET_ERROR;
        }
    }
    if (r.s->state == ST_LISTENING || __atomic_load_n(&r.s->accept_pending, __ATOMIC_ACQUIRE)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }   /* bug: Linux says EISCONN */
    if (r.s->type == SOCK_STREAM && r.s->state == ST_CONNECTED) {
        set_wsa((__atomic_load_n(&r.s->ctx_stale, __ATOMIC_RELAXED) && r.s->ex_connector) ? WSAEINVAL : WSAEISCONN);
        return SOCKET_ERROR;
    }   /* Linux non-blocking connect returns 0 once after async completion */
    if (__atomic_load_n(&r.s->state, __ATOMIC_ACQUIRE) == ST_CONNECTING && connectex_pending(r.s)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }   /* (a second connect() is WSAEALREADY) */
    sockaddr_storage ss; socklen_t n = addr_in(a, len, &ss);
    un_host uh;
    if (ss.ss_family == AF_UNIX) {
        const auto *ua = (const sockaddr_un *)&ss;
        if (n <= (socklen_t)offsetof(sockaddr_un, sun_path) || (!ua->sun_path[0] && (n <= (socklen_t)offsetof(sockaddr_un, sun_path) + 1 || !ua->sun_path[1]))) {
            set_wsa(WSAEINVAL); return SOCKET_ERROR;
        }
        if (int e = un_path_in(ss, n, &uh)) { set_wsa(e); return SOCKET_ERROR; }
    }
    if (__atomic_load_n(&r.s->state, __ATOMIC_ACQUIRE) == ST_FRESH) {
        pthread_mutex_lock(&r.s->m);
        __atomic_store_n(&r.s->errs[4], 0, __ATOMIC_RELEASE); r.s->connect_err = 0; r.s->peek_err = 0; r.s->err_told = ss.ss_family == AF_UNIX || !r.s->nonblock;   /* (Win11 26100 sweep162 connect.refused, sweep279 soerror.blocking_connect.*: also with an AFD poll waiting) */
        pthread_mutex_unlock(&r.s->m);
    }
    /* an IPv4 address on a UDP socket for IPv6 only (the host says ENETUNREACH). TCP is not recorded. */
    if (r.s->type == SOCK_DGRAM && ss.ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&((sockaddr_in6 *)&ss)->sin6_addr) && v6_only(r.s, r.fd)) { set_wsa(WSAEADDRNOTAVAIL); return SOCKET_ERROR; }
    if (ss.ss_family == AF_UNSPEC) __atomic_store_n(&r.s->bound_fd, -2, __ATOMIC_RELEASE);
    int rc = ss.ss_family == AF_UNSPEC ? udp_disconnect(r, &ss, n) : sock_connect(r.s, r.fd, (sockaddr *)&ss, n);
    if (!rc) {
        if (r.s->type == SOCK_DGRAM && ss.ss_family != AF_UNSPEC) { tt::SysvScopedLock l(r.s->m); r.s->peer = ss; r.s->peer_len = n; }   /* the host has no peer to name when its port is 0 */
        if (ss.ss_family == AF_UNSPEC) set_state(r.s, ST_FRESH);
        else { if (ss.ss_family == AF_UNIX) un_path_set(r.s, uh, true); mark_bound(r.s, r.fd); dup_unbound_clear(h); reenable(r.s, WS_FD_CONNECT | WS_FD_WRITE, true); set_connected(r.s); }
        return wsa_ok(0);
    }
    if (errno != EINPROGRESS) {
        int e = errno;
        if (ss.ss_family == AF_UNIX) e = tt_ws2_un_err_map(ss, e, false);
        if (e == EISCONN) complete_connecting(r.s);
        else if (e != EALREADY && e != EADDRNOTAVAIL && r.s->type == SOCK_STREAM && __atomic_load_n(&r.s->state, __ATOMIC_ACQUIRE) == ST_FRESH) {
            pthread_mutex_lock(&r.s->m);
            r.s->connect_err = e;
            __atomic_store_n(&r.s->errs[4], errno_to_wsa(e), __ATOMIC_RELEASE);
            r.s->afd_mute = 0;
            update_interest(r.s);
            pthread_mutex_unlock(&r.s->m);
        }
        if (__builtin_expect(tt_debug && (e != EALREADY || tt_debug >= 3), 0)) {
            static unsigned conn_fail_n[64];
            if (::tt_trace_budget(&conn_fail_n[(unsigned)e % 64u], "winsock connect failures")) {
                char b[80] = "";
                tt_ws_fmt_peer(ss, b, sizeof b);
                TT_TRACE("connect(family %d %s len %d) failed: %s\n", ss.ss_family, b, len, strerror(e));
            }
        }
        errno = e;
        return fail();
    }
    if (ss.ss_family == AF_UNIX) un_path_set(r.s, uh, true);
    reenable(r.s, WS_FD_CONNECT | WS_FD_WRITE, true);
    /* getpeername names the target while connecting (not for ConnectEx); saved first: the reactor may end the attempt at once */
    if (r.s->type == SOCK_STREAM) { tt::SysvScopedLock l(r.s->m); r.s->peer = ss; r.s->peer_len = n; }
    set_state(r.s, ST_CONNECTING);
    if (__builtin_expect(tt_debug, 0)) {
        static unsigned conn_prog_n;
        int e = errno;
        if (::tt_trace_budget(&conn_prog_n, "winsock connect")) {
            char b[80] = "";
            tt_ws_fmt_peer(ss, b, sizeof b);
            TT_TRACE("connect(%p fd %d family %d %s): in progress, event select mask %#x armed %#x\n", (void *)h, r.fd, ss.ss_family, b, (unsigned)r.s->mask, r.s->armed);
        }
        errno = e;
    }
    if (r.s->nonblock) { set_wsa(WSAEWOULDBLOCK); return SOCKET_ERROR; }
    if (!wait_fd(r, POLLOUT, 0)) { set_state(r.s, ST_FRESH); return fail(); }   /* WSACancelBlockingCall */
    pthread_mutex_lock(&r.s->m);
    int err = connect_result_locked(r.s);
    if (err) update_interest(r.s);
    pthread_mutex_unlock(&r.s->m);
    if (err) { set_wsa(errno_to_wsa(err)); return SOCKET_ERROR; }
    set_connected(r.s);
    return wsa_ok(0);
}
static WINAPI int tt_WSAConnect(SOCKET h, const void *a, int len, void *caller, void *callee, void *sqos, void *gqos)
{ (void)caller; (void)callee; (void)sqos; (void)gqos; return tt_connect(h, a, len); }
/* TITANIA_DEBUG=3: what goes over stream sockets, printable */
static __attribute__((noinline, cold)) void trace_data(const char *what, SOCKET h, const char *b, long n)
{
    if (__builtin_expect(tt_debug < 3, 1) || n <= 0) return;
    static unsigned data_n;
    if (!::tt_trace_budget(&data_n, "winsock data")) return;
    char out[310]; int o = 0;
    for (long i = 0; i < n && o < 300; i++) { unsigned char c = (unsigned char)b[i]; out[o++] = c >= 32 && c < 127 ? (char)c : c == '\n' ? '|' : '.'; }
    out[o] = 0;
    TT_TRACE("%s(%p) %ld: %s\n", what, (void *)h, n, out);
}
/* send, recv and WSASendTo: `traced` is a constant, so the way without logging keeps nothing for the lines (the test comes first) */
static inline __attribute__((always_inline)) int send_work(SOCKET h, const char *b, int len, int flags, const bool traced, sref_fast *rf)
{
    sref r; if (!sref_take(r, h, rf)) return SOCKET_ERROR;
    if (len < 0) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (__atomic_load_n(&r.s->wr_shut, __ATOMIC_ACQUIRE)) { set_wsa(WSAESHUTDOWN); return SOCKET_ERROR; }
    iovec v = { (void *)b, (size_t)len };
    ssize_t k = do_sendmsg(r, &v, 1, nullptr, 0, flags);
    if (traced) {
        static unsigned send_n[64];
        int e = errno;
        if (::tt_trace_budget(&send_n[k < 0 ? (unsigned)e % 64 : 0], "winsock send"))
            TT_TRACE("send(%p fd %d, %d) -> %zd%s%s\n", (void *)h, r.fd, len, k, k < 0 ? " " : "", k < 0 ? strerror(e) : "");
        trace_data("send", h, b, (long)k);
        errno = e;
    }
    return k < 0 ? fail() : wsa_ok((int)k);
}
static TT_COLD_FN int traced_send(SOCKET h, const char *b, int len, int flags, sref_fast *rf) { return send_work(h, b, len, flags, true, rf); }
static WINAPI __attribute__((noinline, cold)) int send_slow(SOCKET h, const char *b, int len, int flags, sref_fast *rf)
{ return __builtin_expect(tt_debug >= 2, 0) ? traced_send(h, b, len, flags, rf) : send_work(h, b, len, flags, false, rf); }
static WINAPI TT_NOSP int tt_send(SOCKET h, const char *b, int len, int flags)
{
#if TT_64
    if (__builtin_expect(tt_debug < 2 && len > 0 && flags == 0, 1)) {
        sref_fast r;
        if (__builtin_expect(r.acquire(h), 1)) {
            int err = 0;
            if (r.s->type == SOCK_STREAM) {
                long k = ws2_stream_send_fast(r.s, r.fd, b, (size_t)len, &err);
                if (__builtin_expect(k == (long)len, 1)) return wsa_ok((int)k);
                if (__builtin_expect(k > 0, 0)) return stream_send_partial_slow(&r, b, (size_t)len, (size_t)k, nullptr);
                if (__builtin_expect(k == -2, 0)) return stream_send_err_slow(r.s, r.fd, err);
            } else if (r.s->type == SOCK_DGRAM) {
                long k = ws2_udp_send_fast(r.s, r.fd, b, (size_t)len, nullptr, 0, &err);
                if (__builtin_expect(k >= 0, 1)) return wsa_ok((int)k);
                if (__builtin_expect(k == -2, 0)) return udp_send_fail_slow(err);
            }
            return send_slow(h, b, len, flags, &r);
        }
    }
#endif
    return send_slow(h, b, len, flags, nullptr);
}
int tt_ws2::host_rflags(int f) { return (f & 3) | ((f & 8) ? MSG_WAITALL : 0); }   /* MSG_OOB, MSG_PEEK, MSG_WAITALL */
/* The count of a receive with MSG_WAITALL that ends before the buffer is full. When SO_RCVTIMEO ended it, bytes that were already
 * there when it began to wait count only if more came afterwards (late); they are gone in any case (Win11 26100 x64 and x86:
 * sweep216 waitall.*). */
static size_t waitall_count(const sref &r, size_t got, bool late) { return errno == ETIMEDOUT && r.until && !late ? 0 : got; }
static inline __attribute__((always_inline)) int recv_work(SOCKET h, char *b, int len, int flags, const bool traced, sref_fast *rf)
{
    sref r; if (!sref_take(r, h, rf)) return SOCKET_ERROR;
    if (len < 0) {
        pthread_mutex_lock(&r.s->m);
        bool async_sel = r.s->hwnd != nullptr;
        pthread_mutex_unlock(&r.s->m);
        if (async_sel) reenable(r.s, WS_FD_READ, true);   /* Win11: WSAAsyncSelect still re-enables FD_READ on len < 0 */
        set_wsa(WSAEFAULT);
        return SOCKET_ERROR;
    }
    if (int e = recv_refused(r.s, r.fd, h)) { set_wsa(e); return SOCKET_ERROR; }
    size_t got = 0, want = len > 0 ? (size_t)len : 0;
    bool late = false;   /* (waitall_count) */
    for (;;) {   /* MSG_WAITALL on a blocking stream: until full, closed or failed */
        iovec v = { b + got, want - got };
        msghdr m = {}; m.msg_iov = &v; m.msg_iovlen = 1;
        ssize_t k = do_recvmsg(r, &m, host_rflags(flags));
        if (traced && (tt_debug >= 3 || k >= 0 || errno != EAGAIN)) {
            static unsigned recv_n[64];
            int e = errno;
            if (::tt_trace_budget(&recv_n[k < 0 ? (unsigned)e % 64 : 0], "winsock recv"))
                TT_TRACE("recv(%p fd %d, %d) -> %zd%s\n", (void *)h, r.fd, len, k, k < 0 ? strerror(e) : "");
            errno = e;
        }
        if (k < 0) { if (!got) return fail(); got = waitall_count(r, got, late); break; }
        if ((m.msg_flags & MSG_TRUNC) && r.s->type != SOCK_STREAM) { set_wsa(WSAEMSGSIZE); return SOCKET_ERROR; }   /* bug: a truncated datagram was a success */
        if (traced) trace_data("recv", h, b + got, (long)k);
        got += (size_t)k;
        if (!(flags & 8) || (flags & 3) || !k || got >= want || r.s->nonblock || r.s->type != SOCK_STREAM) break;
        late = r.until != 0;
    }
    return wsa_ok((int)got);
}
static TT_COLD_FN int traced_recv(SOCKET h, char *b, int len, int flags, sref_fast *rf) { return recv_work(h, b, len, flags, true, rf); }
static WINAPI __attribute__((noinline, cold)) int recv_slow(SOCKET h, char *b, int len, int flags, sref_fast *rf)
{ return __builtin_expect(tt_debug >= 2, 0) ? traced_recv(h, b, len, flags, rf) : recv_work(h, b, len, flags, false, rf); }
WINAPI TT_NOSP int tt_ws2::tt_recv(SOCKET h, char *b, int len, int flags)
{
#if TT_64
    if (__builtin_expect(tt_debug < 2 && len > 0 && flags == 0, 1)) {
        sref_fast r;
        if (__builtin_expect(r.acquire(h), 1)) {
            int err = 0;
            if (r.s->type == SOCK_STREAM) {
                long k = ws2_stream_recv_fast(r.s, r.fd, b, (size_t)len, &err);
                if (__builtin_expect(k > 0, 1)) return wsa_ok((int)k);
                if (__builtin_expect(k == -2, 0)) return stream_recv_err_slow(r.s, err);
            } else if (r.s->type == SOCK_DGRAM) {
                bool trunc = false;
                long k = ws2_udp_recv_fast(h, r.s, r.fd, b, (size_t)len, nullptr, nullptr, &trunc, &err);
                if (__builtin_expect(k >= 0, 1)) return __builtin_expect(trunc, 0) ? udp_trunc_slow() : wsa_ok((int)k);
                if (__builtin_expect(k == -2, 0)) {
                    int rc = udp_recv_err_slow(r.s, r.fd, err);
                    if (rc == SOCKET_ERROR) return SOCKET_ERROR;
                }
            }
            return recv_slow(h, b, len, flags, &r);
        }
    }
#endif
    return recv_slow(h, b, len, flags, nullptr);
}
static WINAPI __attribute__((noinline, cold)) int sendto_slow(SOCKET h, const char *b, int len, int flags, const void *a, int alen, sref_fast *rf)
{
    sref r; if (!sref_take(r, h, rf)) return SOCKET_ERROR;
    if (len < 0) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (__atomic_load_n(&r.s->wr_shut, __ATOMIC_ACQUIRE)) { set_wsa(WSAESHUTDOWN); return SOCKET_ERROR; }
    sockaddr_storage ss; socklen_t n = 0;
    if (a && alen) { n = addr_in(a, alen, &ss); if (!n) return fault(); }
    iovec v = { (void *)b, (size_t)len };
    ssize_t k = do_sendmsg(r, &v, 1, n ? (sockaddr *)&ss : nullptr, n, flags);
    return k < 0 ? fail() : wsa_ok((int)k);
}
static WINAPI TT_NOSP int tt_sendto(SOCKET h, const char *b, int len, int flags, const void *a, int alen)
{
#if TT_64
    if (__builtin_expect(len > 0 && flags == 0, 1)) {
        sref_fast r;
        if (__builtin_expect(r.acquire(h), 1)) {
            int err = 0;
            if (r.s->type == SOCK_DGRAM) {
                long k = ws2_udp_send_fast(r.s, r.fd, b, (size_t)len, a, alen, &err);
                if (__builtin_expect(k >= 0, 1)) return wsa_ok((int)k);
                if (__builtin_expect(k == -2, 0)) return udp_send_fail_slow(err);
            } else if (r.s->type == SOCK_STREAM && (!a || !alen)) {
                long k = ws2_stream_send_fast(r.s, r.fd, b, (size_t)len, &err);
                if (__builtin_expect(k == (long)len, 1)) return wsa_ok((int)k);
                if (__builtin_expect(k > 0, 0)) return stream_send_partial_slow(&r, b, (size_t)len, (size_t)k, nullptr);
                if (__builtin_expect(k == -2, 0)) return stream_send_err_slow(r.s, r.fd, err);
            }
            return sendto_slow(h, b, len, flags, a, alen, &r);
        }
    }
#endif
    return sendto_slow(h, b, len, flags, a, alen, nullptr);
}
static bool from_ok(const tt_sock *s, void *from, int *fromlen);
static WINAPI __attribute__((noinline, cold)) int recvfrom_slow(SOCKET h, char *b, int len, int flags, void *a, int *alen, sref_fast *rf)
{
    sref r; if (!sref_take(r, h, rf)) return SOCKET_ERROR;
    if (!from_ok(r.s, a, alen)) return SOCKET_ERROR;
    if (len < 0) {
        pthread_mutex_lock(&r.s->m);
        bool async_sel = r.s->hwnd != nullptr;
        pthread_mutex_unlock(&r.s->m);
        if (async_sel) reenable(r.s, WS_FD_READ, true);
        set_wsa(WSAEFAULT);
        return SOCKET_ERROR;
    }
    if (int e = recv_refused(r.s, r.fd, h)) { set_wsa(e); return SOCKET_ERROR; }
    if (r.s->type == SOCK_STREAM) a = nullptr, alen = nullptr;   /* ignored, left untouched */
    size_t got = 0, want = (size_t)len;
    sockaddr_storage ss;
    msghdr m = {};
    bool late = false;
    for (;;) {
        iovec v = { b + got, want - got };
        memset(&m, 0, sizeof m);
        m.msg_iov = &v; m.msg_iovlen = 1; m.msg_name = &ss; m.msg_namelen = sizeof ss;
        ssize_t k = do_recvmsg(r, &m, host_rflags(flags));
        if (k < 0) { if (!got) return fail(); got = waitall_count(r, got, late); break; }
        if (a && alen && m.msg_namelen) addr_out(&ss, m.msg_namelen, a, alen);
        if ((m.msg_flags & MSG_TRUNC) && r.s->type != SOCK_STREAM) { set_wsa(WSAEMSGSIZE); return SOCKET_ERROR; }
        got += (size_t)k;
        if (!(flags & 8) || (flags & 3) || !k || got >= want || r.s->nonblock || r.s->type != SOCK_STREAM) break;
        late = r.until != 0;
    }
    return wsa_ok((int)got);
}
static WINAPI TT_NOSP int tt_recvfrom(SOCKET h, char *b, int len, int flags, void *a, int *alen)
{
#if TT_64
    if (__builtin_expect(len > 0 && flags == 0, 1)) {
        sref_fast r;
        if (__builtin_expect(r.acquire(h), 1)) {
            int err = 0;
            if (r.s->type == SOCK_DGRAM) {
                bool trunc = false;
                long k = ws2_udp_recv_fast(h, r.s, r.fd, b, (size_t)len, a, alen, &trunc, &err);
                if (__builtin_expect(k >= 0, 1)) return __builtin_expect(trunc, 0) ? udp_trunc_slow() : wsa_ok((int)k);
                if (__builtin_expect(k == -2, 0)) {
                    int rc = udp_recv_err_slow(r.s, r.fd, err);
                    if (rc == SOCKET_ERROR) return SOCKET_ERROR;
                }
            } else if (r.s->type == SOCK_STREAM) {
                long k = ws2_stream_recv_fast(r.s, r.fd, b, (size_t)len, &err);
                if (__builtin_expect(k > 0, 1)) return wsa_ok((int)k);
                if (__builtin_expect(k == -2, 0)) return stream_recv_err_slow(r.s, err);
            }
            return recvfrom_slow(h, b, len, flags, a, alen, &r);
        }
    }
#endif
    return recvfrom_slow(h, b, len, flags, a, alen, nullptr);
}
static bool unbound_addr(const sockaddr_storage *a)
{
    if (a->ss_family == AF_INET) return !((const sockaddr_in *)a)->sin_port;
    if (a->ss_family == AF_INET6) return !((const sockaddr_in6 *)a)->sin6_port;
    return true;
}
static WINAPI __attribute__((noinline, cold)) int getsockname_slow(SOCKET h, void *a, int *len, sref_fast *rf)
{
    sref r; if (!sref_take(r, h, rf)) return SOCKET_ERROR;
    sockaddr_storage ss = {}; socklen_t n = sizeof ss;
    if (!tcp_bind_get_deferred(r.s, &ss, &n)) {
        if (getsockname(r.fd, (sockaddr *)&ss, &n)) return fail();
    }
    if (!addr_buf_ok(a, len, r.s->family)) return fault();
    /* not bound yet (a TCP or UDP port is never 0 once bound): WSAEINVAL, for datagram sockets too
       (bug: an unbound UDP socket said 0.0.0.0:0; Wine's sock.c test_UDP checks it on Windows) */
    if ((r.s->type == SOCK_STREAM || r.s->type == SOCK_DGRAM) &&
        ((ss.ss_family == AF_INET && n >= 4 && !((sockaddr_in *)&ss)->sin_port) || (ss.ss_family == AF_INET6 && n >= 4 && !((sockaddr_in6 *)&ss)->sin6_port))) {
        set_wsa(WSAEINVAL); return SOCKET_ERROR;
    }
    if (ss.ss_family == AF_UNIX && n <= (socklen_t)offsetof(sockaddr_un, sun_path)) {
        if (__atomic_load_n(&r.s->state, __ATOMIC_ACQUIRE) == ST_FRESH &&
            __atomic_load_n(&r.s->bound_fd, __ATOMIC_ACQUIRE) != r.fd) {
            set_wsa(WSAEINVAL); return SOCKET_ERROR;
        }
        n = sizeof(sockaddr_un);
    }
    addr_out(&ss, n, a, len, &r.s->un_name);
    return wsa_ok(0);
}
static WINAPI TT_NOSP int tt_getsockname(SOCKET h, void *a, int *len)
{
#if TT_64
    sref_fast r;
    if (__builtin_expect(r.acquire(h), 1)) {
        if (__builtin_expect(!__atomic_load_n(&r.s->in_excl_binds, __ATOMIC_ACQUIRE) &&
                             (r.s->family == AF_INET || r.s->family == AF_INET6), 1)) {
            sockaddr_storage ss;
            socklen_t n = sizeof ss;
            if (__builtin_expect(ws2_sys6(SYS_getsockname, r.fd, (long)&ss, (long)&n, 0, 0, 0) == 0, 1)) {
                const int need = r.s->family == AF_INET6 ? (int)sizeof(sockaddr_in6) : (int)sizeof(sockaddr_in);
                const bool ip4 = ss.ss_family == AF_INET && n == sizeof(sockaddr_in) &&
                                 ((const sockaddr_in *)&ss)->sin_port != 0;
                const bool ip6 = ss.ss_family == AF_INET6 && n == sizeof(sockaddr_in6) &&
                                 ((const sockaddr_in6 *)&ss)->sin6_port != 0;
                if (__builtin_expect(ip4 || ip6, 1)) {
                    uint32_t lu = 0;
                    if (__builtin_expect(!a || !len || !tt_peek_u32(len, &lu) || (int)lu < need, 0)) {
                        wsa_error = WSAEFAULT;
                        tt_set_last_error(WSAEFAULT);
                        return SOCKET_ERROR;
                    }
                    if (__builtin_expect((int)lu <= 4096, 1)) {
                        if (__builtin_expect(!ws2_write_ok(len, sizeof(int)) || !ws2_write_ok(a, (size_t)lu), 0)) {
                            wsa_error = WSAEFAULT;
                            tt_set_last_error(WSAEFAULT);
                            return SOCKET_ERROR;
                        }
                        if (ip4) {
                            int64_t w0, w1;
                            memcpy(&w0, &ss, 8); memcpy(&w1, (const char *)&ss + 8, 8);
                            if (__builtin_expect(tt_poke((int64_t *)a, w0) && tt_poke((int64_t *)((char *)a + 8), w1) &&
                                                 tt_poke(len, (int)sizeof(sockaddr_in)), 1)) {
                                wsa_error = 0;
                                tt_set_last_error(0);
                                return 0;
                            }
                        } else {
                            ss.ss_family = WS_AF_INET6;
                            int64_t w0, w1, w2; uint32_t w3;
                            memcpy(&w0, &ss, 8); memcpy(&w1, (const char *)&ss + 8, 8);
                            memcpy(&w2, (const char *)&ss + 16, 8); memcpy(&w3, (const char *)&ss + 24, 4);
                            if (__builtin_expect(tt_poke((int64_t *)a, w0) && tt_poke((int64_t *)((char *)a + 8), w1) &&
                                                 tt_poke((int64_t *)((char *)a + 16), w2) && tt_poke((uint32_t *)((char *)a + 24), w3) &&
                                                 tt_poke(len, (int)sizeof(sockaddr_in6)), 1)) {
                                wsa_error = 0;
                                tt_set_last_error(0);
                                return 0;
                            }
                        }
                        wsa_error = WSAEFAULT;
                        tt_set_last_error(WSAEFAULT);
                        return SOCKET_ERROR;
                    }
                }
            }
        }
        return getsockname_slow(h, a, len, &r);
    }
#endif
    return getsockname_slow(h, a, len, nullptr);
}
static WINAPI __attribute__((noinline, cold)) int getpeername_slow(SOCKET h, void *a, int *len, sref_fast *rf)
{
    sref r; if (!sref_take(r, h, rf)) return SOCKET_ERROR;
    if (__atomic_load_n(&r.s->ctx_stale, __ATOMIC_RELAXED)) { set_wsa(WSAENOTCONN); return SOCKET_ERROR; }   /* AcceptEx/ConnectEx before SO_UPDATE_*_CONTEXT */
    sockaddr_storage ss = {}; socklen_t n = sizeof ss;
    if (getpeername(r.fd, (sockaddr *)&ss, &n)) {
        int e = errno;
        if (e == ENOTCONN) {
            settle_connect(r.s, r.fd);   /* a failed connect() nobody waited for: WSAENOTCONN, not its target */
            pthread_mutex_lock(&r.s->m);
            bool has = (r.s->state == ST_CONNECTED || r.s->state == ST_CONNECTING) && r.s->peer_len > 0;
            if (has) { ss = r.s->peer; n = r.s->peer_len; }
            pthread_mutex_unlock(&r.s->m);
            if (!has) { errno = e; return fail(); }
        } else { errno = e; return fail(); }
    }
    if (!addr_buf_ok(a, len, r.s->family)) return fault();
    if (ss.ss_family == AF_UNIX) n = sizeof(sockaddr_un);   /* Windows reports the whole structure */
    addr_out(&ss, n, a, len, &r.s->un_peer, true);
    return wsa_ok(0);
}
static WINAPI TT_NOSP int tt_getpeername(SOCKET h, void *a, int *len)
{
#if TT_64
    sref_fast r;
    if (__builtin_expect(r.acquire(h), 1)) {
        if (__builtin_expect(!__atomic_load_n(&r.s->ctx_stale, __ATOMIC_RELAXED) &&
                             (r.s->family == AF_INET || r.s->family == AF_INET6), 1)) {
            sockaddr_storage ss;
            socklen_t n = sizeof ss;
            if (__builtin_expect(ws2_sys6(SYS_getpeername, r.fd, (long)&ss, (long)&n, 0, 0, 0) == 0, 1)) {
                const int need = r.s->family == AF_INET6 ? (int)sizeof(sockaddr_in6) : (int)sizeof(sockaddr_in);
                const bool ip4 = ss.ss_family == AF_INET && n == sizeof(sockaddr_in);
                const bool ip6 = ss.ss_family == AF_INET6 && n == sizeof(sockaddr_in6);
                if (__builtin_expect(ip4 || ip6, 1)) {
                    uint32_t lu = 0;
                    if (__builtin_expect(!a || !len || !tt_peek_u32(len, &lu) || (int)lu < need, 0)) {
                        wsa_error = WSAEFAULT;
                        tt_set_last_error(WSAEFAULT);
                        return SOCKET_ERROR;
                    }
                    if (__builtin_expect((int)lu <= 4096, 1)) {
                        if (__builtin_expect(!ws2_write_ok(len, sizeof(int)) || !ws2_write_ok(a, (size_t)lu), 0)) {
                            wsa_error = WSAEFAULT;
                            tt_set_last_error(WSAEFAULT);
                            return SOCKET_ERROR;
                        }
                        if (ip4) {
                            int64_t w0, w1;
                            memcpy(&w0, &ss, 8); memcpy(&w1, (const char *)&ss + 8, 8);
                            if (__builtin_expect(tt_poke((int64_t *)a, w0) && tt_poke((int64_t *)((char *)a + 8), w1) &&
                                                 tt_poke(len, (int)sizeof(sockaddr_in)), 1)) {
                                wsa_error = 0;
                                tt_set_last_error(0);
                                return 0;
                            }
                        } else {
                            ss.ss_family = WS_AF_INET6;
                            int64_t w0, w1, w2; uint32_t w3;
                            memcpy(&w0, &ss, 8); memcpy(&w1, (const char *)&ss + 8, 8);
                            memcpy(&w2, (const char *)&ss + 16, 8); memcpy(&w3, (const char *)&ss + 24, 4);
                            if (__builtin_expect(tt_poke((int64_t *)a, w0) && tt_poke((int64_t *)((char *)a + 8), w1) &&
                                                 tt_poke((int64_t *)((char *)a + 16), w2) && tt_poke((uint32_t *)((char *)a + 24), w3) &&
                                                 tt_poke(len, (int)sizeof(sockaddr_in6)), 1)) {
                                wsa_error = 0;
                                tt_set_last_error(0);
                                return 0;
                            }
                        }
                        wsa_error = WSAEFAULT;
                        tt_set_last_error(WSAEFAULT);
                        return SOCKET_ERROR;
                    }
                }
            }
        }
        return getpeername_slow(h, a, len, &r);
    }
#endif
    return getpeername_slow(h, a, len, nullptr);
}

/* ------------------------------------------------------------------ options
 *
 * Windows (level, option) -> host. Kinds: K_INT an int, K_TIMEO Winsock's own poll timeouts,
 * K_LINGER, K_RAW same layout on both sides, K_EMU stored (Windows-only, nothing to do here),
 * K_SPECIAL handled by hand in setsockopt/getsockopt. Options Windows does not know fail with
 * WSAENOPROTOOPT, as there (bug: setsockopt claimed success for everything it did not map). */
enum { K_INT, K_TIMEO, K_LINGER, K_RAW, K_EMU, K_SPECIAL };
enum : uint32_t {
    OF_USER          = 0x00001, /* mswsock-handled: getsockopt failure leaves *len unchanged */
    OF_TYPE_PREPROBE = 0x00002, /* setsockopt: type mismatch fails before unmapped optval probe */
    OF_RO_PREPROBE   = 0x00004, /* setsockopt: read-only fails before unmapped optval probe */
    OF_TCP_ONLY      = 0x00008, /* valid only on SOCK_STREAM */
    OF_UDP_ONLY      = 0x00010, /* valid only on SOCK_DGRAM */
    OF_RAW_ONLY      = 0x00020, /* valid only on SOCK_RAW */
    OF_TYPE_NOP      = 0x00040, /* wrong socket type returns WSAENOPROTOOPT instead of WSAEINVAL */
    OF_RO            = 0x00080, /* read-only: setsockopt fails (SOL_SOCKET UDP->INVAL else NOPROTO) */
    OF_RO_NOP        = 0x00100, /* read-only always returns WSAENOPROTOOPT even on UDP */
    OF_WO            = 0x00200, /* write-only: getsockopt fails (SOL_SOCKET UDP->INVAL else NOPROTO) */
    OF_GET_BYTE      = 0x00400, /* get writes 1 byte (*len=1); set accepts >=1 byte */
    OF_GET_BOOL      = 0x00800, /* get put_bool (1->1, 2->1, >=4->4); set accepts >=1 byte */
    OF_GET_DWORD     = 0x01000, /* get requires >=4 (*len=4); set requires >=4 */
    OF_GET_FLEX      = 0x02000, /* get writes 4 if *len>=4 else 1; set accepts >=1 byte */
    OF_GET_ZERO      = 0x04000, /* get succeeds with *len=0 */
    OF_GET_INVAL     = 0x08000, /* get returns WSAEINVAL */
    OF_SET_INVAL     = 0x10000, /* set rejects len<4 (or unsupported) with WSAEINVAL */
    OF_SOL_BOOL      = 0x20000, /* SOL_SOCKET bool allowing non-NULL len==0 in setsockopt (Wine sock.c) */
    OF_TCP4_UDP1     = 0x40000, /* TCP: DWORD (4 bytes); UDP: 1-byte bool */
    OF_SET_TCP       = 0x80000, /* setsockopt valid only on SOCK_STREAM (get allowed on both) */
    OF_DGRAM_RAW     = 0x100000, /* valid on SOCK_DGRAM and SOCK_RAW (not SOCK_STREAM) */
};
struct sockopt_desc {
    int opt;
    int ho;
    uint8_t kind;
    uint32_t flags;
};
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

static const sockopt_desc k_sol_opts[] = {
    { 0x0001,  0,             K_EMU,     OF_USER | OF_GET_BOOL | OF_SOL_BOOL },                                          /* SO_DEBUG */
    { 0x0002,  SO_ACCEPTCONN, K_INT,     OF_USER | OF_TYPE_PREPROBE | OF_TCP_ONLY | OF_TYPE_NOP | OF_RO | OF_RO_NOP | OF_GET_BOOL }, /* SO_ACCEPTCONN */
    { 0x0004,  SO_REUSEADDR,  K_SPECIAL, OF_USER | OF_GET_BOOL | OF_SOL_BOOL },                                          /* SO_REUSEADDR */
    { ~0x0004, 0,             K_SPECIAL, OF_USER | OF_GET_BOOL | OF_SOL_BOOL },                                          /* SO_EXCLUSIVEADDRUSE */
    { 0x0008,  SO_KEEPALIVE,  K_INT,     OF_USER | OF_TYPE_PREPROBE | OF_TCP_ONLY | OF_TYPE_NOP | OF_GET_BYTE },         /* SO_KEEPALIVE */
    { 0x0010,  SO_DONTROUTE,  K_INT,     OF_USER | OF_GET_BYTE },                                                        /* SO_DONTROUTE */
    { 0x0020,  SO_BROADCAST,  K_INT,     OF_USER | OF_TYPE_PREPROBE | OF_UDP_ONLY | OF_TYPE_NOP | OF_GET_BOOL | OF_SOL_BOOL }, /* SO_BROADCAST */
    { 0x0080,  SO_LINGER,     K_LINGER,  OF_USER | OF_TCP_ONLY | OF_TYPE_NOP | OF_GET_DWORD },                           /* SO_LINGER */
    { ~0x0080, SO_LINGER,     K_SPECIAL, OF_USER | OF_TCP_ONLY | OF_TYPE_NOP | OF_GET_BOOL | OF_SOL_BOOL },              /* SO_DONTLINGER */
    { 0x0100,  SO_OOBINLINE,  K_INT,     OF_USER | OF_TCP_ONLY | OF_TYPE_NOP | OF_GET_BOOL | OF_SOL_BOOL },             /* SO_OOBINLINE: no urgent data on UDP */
    { 0x1001,  SO_SNDBUF,     K_INT,     OF_USER | OF_GET_DWORD },                                                       /* SO_SNDBUF */
    { 0x1002,  SO_RCVBUF,     K_INT,     OF_USER | OF_GET_DWORD },                                                       /* SO_RCVBUF */
    { 0x1005,  0,             K_TIMEO,   OF_USER | OF_GET_DWORD },                                                       /* SO_SNDTIMEO */
    { 0x1006,  0,             K_TIMEO,   OF_USER | OF_GET_DWORD },                                                       /* SO_RCVTIMEO */
    { 0x1007,  SO_ERROR,      K_INT,     OF_USER | OF_GET_DWORD },                                                       /* SO_ERROR */
    { 0x1008,  SO_TYPE,       K_INT,     OF_USER | OF_RO | OF_GET_DWORD },                                               /* SO_TYPE */
    { 0x1009,  0,             K_SPECIAL, OF_USER | OF_RO },                                                              /* SO_BSP_STATE */
    { 0x2001,  0,             K_EMU,     OF_USER | OF_RO | OF_GET_DWORD },                                               /* SO_GROUP_ID */
    { 0x2002,  0,             K_EMU,     OF_USER | OF_GET_DWORD },                                                       /* SO_GROUP_PRIORITY */
    { 0x2003,  0,             K_SPECIAL, OF_USER | OF_RO | OF_GET_DWORD },                                               /* SO_MAX_MSG_SIZE */
    { 0x2004,  0,             K_SPECIAL, OF_USER | OF_RO | OF_RO_NOP | OF_RO_PREPROBE },                                 /* SO_PROTOCOL_INFOA */
    { 0x2005,  0,             K_SPECIAL, OF_USER | OF_RO },                                                              /* SO_PROTOCOL_INFOW */
    { 0x3002,  0,             K_EMU,     OF_USER | OF_GET_BOOL },                                                        /* SO_CONDITIONAL_ACCEPT */
    { 0x3003,  0,             K_EMU,     OF_TCP_ONLY | OF_GET_BYTE },                                                    /* SO_PAUSE_ACCEPT */
    { 0x3004,  0,             K_EMU,     OF_GET_DWORD | OF_SET_INVAL },                                                  /* SO_COMPARTMENT_ID */
    { 0x3005,  0,             K_EMU,     OF_TCP4_UDP1 },                                                                 /* SO_RANDOMIZE_PORT */
    { 0x3006,  0,             K_EMU,     OF_TCP_ONLY | OF_GET_BYTE },                                                    /* SO_PORT_SCALABILITY */
    { 0x3007,  0,             K_EMU,     OF_TCP_ONLY | OF_GET_BYTE },                                                    /* SO_REUSE_UNICASTPORT */
    { 0x3008,  SO_REUSEPORT,  K_INT,     OF_WO | OF_UDP_ONLY | OF_TYPE_NOP | OF_GET_BYTE },                              /* SO_REUSE_MULTICASTPORT */
    { 0x7000,  0,             K_EMU,     OF_GET_ZERO | OF_SET_TCP },                                                     /* SO_CONNDATA */
    { 0x7001,  0,             K_EMU,     OF_GET_ZERO | OF_SET_TCP },                                                     /* SO_CONNOPT */
    { 0x7002,  0,             K_EMU,     OF_GET_ZERO | OF_SET_TCP },                                                     /* SO_DISCDATA */
    { 0x7003,  0,             K_EMU,     OF_GET_ZERO | OF_SET_TCP },                                                     /* SO_DISCOPT */
    { 0x7004,  0,             K_EMU,     OF_WO | OF_GET_DWORD },                                                         /* SO_CONNDATALEN */
    { 0x7005,  0,             K_EMU,     OF_WO | OF_GET_DWORD },                                                         /* SO_CONNOPTLEN */
    { 0x7006,  0,             K_EMU,     OF_WO | OF_GET_DWORD },                                                         /* SO_DISCDATALEN */
    { 0x7007,  0,             K_EMU,     OF_WO | OF_GET_DWORD },                                                         /* SO_DISCOPTLEN */
    { 0x7009,  0,             K_SPECIAL, OF_USER | OF_RO | OF_GET_DWORD },                                               /* SO_MAXDG */
    { 0x700A,  0,             K_SPECIAL, OF_USER | OF_RO | OF_GET_DWORD },                                               /* SO_MAXPATHDG */
    { 0x700B,  0,             K_SPECIAL, OF_WO },                                                                        /* SO_UPDATE_ACCEPT_CONTEXT */
    { 0x700C,  0,             K_SPECIAL, OF_USER | OF_RO | OF_GET_DWORD },                                               /* SO_CONNECT_TIME */
    { 0x7010,  0,             K_SPECIAL, OF_WO },                                                                        /* SO_UPDATE_CONNECT_CONTEXT */
};
static const sockopt_desc k_tcp_opts[] = {
    { 1,      TCP_NODELAY,          K_INT,     OF_GET_BYTE },                 /* TCP_NODELAY */
    { 2,      0,                    K_EMU,     OF_GET_BYTE },                 /* TCP_EXPEDITED_1122 */
    { 3,      TCP_KEEPIDLE,         K_SPECIAL, OF_GET_DWORD },                /* TCP_KEEPALIVE */
    { 5,      TCP_USER_TIMEOUT,     K_SPECIAL, OF_GET_DWORD },                /* TCP_MAXRT */
    { 6,      0,                    K_EMU,     OF_GET_BYTE },                 /* TCP_STDURG */
    { 7,      0,                    K_EMU,     OF_GET_BYTE },                 /* TCP_NOURG */
    { 8,      0,                    K_SPECIAL, OF_RO | OF_RO_NOP | OF_GET_BYTE }, /* TCP_ATMARK */
    { 9,      0,                    K_EMU,     OF_GET_BYTE },                 /* TCP_NOSYNRETRIES */
    { 10,     0,                    K_EMU,     OF_GET_BYTE },                 /* TCP_TIMESTAMPS */
    { 12,     0,                    K_EMU,     OF_GET_DWORD },                /* TCP_CONGESTION_ALGORITHM */
    { 13,     0,                    K_EMU,     OF_GET_BYTE },                 /* TCP_DELAY_FIN_ACK */
    { 14,     TCP_USER_TIMEOUT,     K_SPECIAL, OF_GET_DWORD },                /* TCP_MAXRTMS */
    { 15,     TCP_FASTOPEN_CONNECT, K_INT,     OF_GET_BYTE },                 /* TCP_FASTOPEN */
    { 16,     TCP_KEEPCNT,          K_INT,     OF_GET_DWORD },                /* TCP_KEEPCNT */
    { 17,     TCP_KEEPINTVL,        K_SPECIAL, OF_GET_DWORD },                /* TCP_KEEPINTVL */
    { 18,     0,                    K_EMU,     OF_GET_BYTE },                 /* TCP_FAIL_CONNECT_ON_ICMP_ERROR */
    { 19,     0,                    K_SPECIAL, OF_RO | OF_RO_NOP | OF_GET_DWORD }, /* TCP_ICMP_ERROR_INFO */
    { 0x7000, 0,                    K_EMU,     OF_GET_BYTE },                 /* TCP_BSDURGENT */
};
static const sockopt_desc k_udp_opts[] = {
    { 1,                              0,           K_EMU,     OF_GET_BYTE },  /* UDP_NOCHECKSUM */
    { WS_UDP_SEND_MSG_SIZE,           UDP_SEGMENT, K_SPECIAL, OF_GET_DWORD }, /* UDP_SEND_MSG_SIZE */
    { WS_UDP_RECV_MAX_COALESCED_SIZE, UDP_GRO,     K_SPECIAL, OF_GET_DWORD }, /* UDP_RECV_MAX_COALESCED_SIZE */
    { 20,                             0,           K_EMU,     OF_GET_DWORD }, /* UDP_CHECKSUM_COVERAGE */
};
static const sockopt_desc k_ip_opts[] = {
    { 1,  IP_OPTIONS,               K_RAW,     OF_SET_INVAL },                /* IP_OPTIONS */
    { 2,  IP_HDRINCL,               K_INT,     OF_RAW_ONLY | OF_GET_DWORD },  /* IP_HDRINCL */
    { 3,  IP_TOS,                   K_INT,     OF_GET_FLEX },                 /* IP_TOS */
    { 4,  IP_TTL,                   K_INT,     OF_GET_FLEX },                 /* IP_TTL */
    { 9,  IP_MULTICAST_IF,          K_SPECIAL, OF_DGRAM_RAW | OF_GET_DWORD }, /* IP_MULTICAST_IF */
    { 10, IP_MULTICAST_TTL,         K_INT,     OF_DGRAM_RAW | OF_GET_FLEX },  /* IP_MULTICAST_TTL */
    { 11, IP_MULTICAST_LOOP,        K_INT,     OF_DGRAM_RAW | OF_GET_FLEX },  /* IP_MULTICAST_LOOP */
    { 12, IP_ADD_MEMBERSHIP,        K_SPECIAL, OF_WO | OF_DGRAM_RAW },        /* IP_ADD_MEMBERSHIP */
    { 13, IP_DROP_MEMBERSHIP,       K_SPECIAL, OF_WO | OF_DGRAM_RAW },        /* IP_DROP_MEMBERSHIP */
    { 14, IP_MTU_DISCOVER,          K_SPECIAL, OF_GET_FLEX },                 /* IP_DONTFRAGMENT */
    { 15, IP_ADD_SOURCE_MEMBERSHIP, K_SPECIAL, OF_WO | OF_DGRAM_RAW },        /* IP_ADD_SOURCE_MEMBERSHIP */
    { 16, IP_DROP_SOURCE_MEMBERSHIP,K_SPECIAL, OF_WO | OF_DGRAM_RAW },        /* IP_DROP_SOURCE_MEMBERSHIP */
    { 17, IP_BLOCK_SOURCE,          K_SPECIAL, OF_WO | OF_DGRAM_RAW },        /* IP_BLOCK_SOURCE */
    { 18, IP_UNBLOCK_SOURCE,        K_SPECIAL, OF_WO | OF_DGRAM_RAW },        /* IP_UNBLOCK_SOURCE */
    { 19, IP_PKTINFO,               K_INT,     OF_DGRAM_RAW | OF_GET_DWORD }, /* IP_PKTINFO */
    { 21, IP_RECVTTL,               K_INT,     OF_DGRAM_RAW | OF_GET_DWORD }, /* IP_RECVTTL */
    { 22, 0,                        K_EMU,     OF_DGRAM_RAW | OF_GET_DWORD }, /* IP_RECEIVE_BROADCAST */
    { 23, 0,                        K_EMU,     OF_GET_DWORD | OF_SET_INVAL }, /* IP_PROTECTION_LEVEL */
    { 24, 0,                        K_EMU,     OF_DGRAM_RAW | OF_GET_DWORD }, /* IP_RECVIF */
    { 25, 0,                        K_EMU,     OF_DGRAM_RAW | OF_GET_DWORD }, /* IP_RECVDSTADDR */
    { 28, 0,                        K_EMU,     OF_GET_DWORD },                /* IP_ORIGINAL_ARRIVAL_IF */
    { 29, 0,                        K_EMU,     OF_WO | OF_SET_INVAL },        /* IP_ADD_IFLIST */
    { 30, 0,                        K_EMU,     OF_WO | OF_SET_INVAL },        /* IP_DEL_IFLIST */
    { 31, IP_UNICAST_IF,            K_INT,     OF_GET_DWORD },                /* IP_UNICAST_IF */
    { 32, 0,                        K_EMU,     OF_GET_ZERO | OF_SET_INVAL },  /* IP_IFLIST */
    { 33, 0,                        K_EMU,     OF_GET_INVAL | OF_RO | OF_RO_NOP }, /* IP_GET_IFLIST */
    { 38, 0,                        K_EMU,     OF_DGRAM_RAW | OF_GET_DWORD }, /* IP_RECVRTHDR */
    { 40, IP_RECVTOS,               K_SPECIAL, OF_DGRAM_RAW | OF_GET_DWORD }, /* IP_RECVTOS */
    { 47, 0,                        K_EMU,     OF_DGRAM_RAW | OF_GET_DWORD }, /* IP_WFP_REDIRECT_CONTEXT */
    { 50, IP_RECVTOS,               K_SPECIAL, OF_DGRAM_RAW | OF_GET_DWORD }, /* IP_RECVECN */
    { 51, 0,                        K_EMU,     OF_DGRAM_RAW | OF_GET_DWORD },
    { 60, 0,                        K_EMU,     OF_DGRAM_RAW | OF_GET_DWORD },
    { 70, 0,                        K_EMU,     OF_DGRAM_RAW | OF_GET_DWORD },
    { 71, IP_MTU_DISCOVER,          K_SPECIAL, OF_GET_DWORD },                /* IP_MTU_DISCOVER */
    { 73, IP_MTU,                   K_INT,     OF_GET_DWORD },                /* IP_MTU */
    { 75, 0,                        K_EMU,     OF_UDP_ONLY | OF_GET_DWORD },  /* IP_RECVERR */
    { 76, 0,                        K_EMU,     OF_GET_DWORD },                /* IP_USER_MTU */
};
static const sockopt_desc k_ipv6_opts[] = {
    { 1,  0,                    K_EMU,     OF_GET_ZERO | OF_SET_INVAL },      /* IPV6_HOPOPTS */
    { 2,  0,                    K_EMU,     OF_RAW_ONLY | OF_GET_DWORD },      /* IPV6_HDRINCL */
    { 3,  IPV6_TCLASS,          K_INT,     OF_GET_FLEX },                     /* IPV6_TOS */
    { 4,  IPV6_UNICAST_HOPS,    K_INT,     OF_GET_FLEX },                     /* IPV6_UNICAST_HOPS */
    { 9,  IPV6_MULTICAST_IF,    K_INT,     OF_DGRAM_RAW | OF_GET_DWORD },     /* IPV6_MULTICAST_IF */
    { 10, IPV6_MULTICAST_HOPS,  K_INT,     OF_DGRAM_RAW | OF_GET_FLEX },      /* IPV6_MULTICAST_HOPS */
    { 11, IPV6_MULTICAST_LOOP,  K_INT,     OF_DGRAM_RAW | OF_GET_FLEX },      /* IPV6_MULTICAST_LOOP */
    { 12, IPV6_ADD_MEMBERSHIP,  K_RAW,     OF_WO | OF_DGRAM_RAW },            /* IPV6_ADD_MEMBERSHIP */
    { 13, IPV6_DROP_MEMBERSHIP, K_RAW,     OF_WO | OF_DGRAM_RAW },            /* IPV6_DROP_MEMBERSHIP */
    { 14, IPV6_DONTFRAG,        K_SPECIAL, OF_GET_FLEX },                     /* IPV6_DONTFRAG */
    { 15, 0,                    K_EMU,     OF_WO | OF_SET_INVAL },            /* (IPv4-only source filter) */
    { 16, 0,                    K_EMU,     OF_WO | OF_SET_INVAL },
    { 17, 0,                    K_EMU,     OF_WO | OF_SET_INVAL },
    { 18, 0,                    K_EMU,     OF_WO | OF_SET_INVAL },
    { 19, IPV6_RECVPKTINFO,     K_INT,     OF_DGRAM_RAW | OF_GET_DWORD },     /* IPV6_PKTINFO */
    { 21, IPV6_RECVHOPLIMIT,    K_INT,     OF_DGRAM_RAW | OF_GET_DWORD },     /* IPV6_HOPLIMIT */
    { 22, 0,                    K_EMU,     OF_DGRAM_RAW | OF_GET_DWORD },
    { 23, 0,                    K_EMU,     OF_GET_DWORD | OF_SET_INVAL },     /* IPV6_PROTECTION_LEVEL */
    { 24, 0,                    K_EMU,     OF_DGRAM_RAW | OF_GET_DWORD },     /* IPV6_RECVIF */
    { 25, 0,                    K_EMU,     OF_DGRAM_RAW | OF_GET_DWORD },     /* IPV6_RECVDSTADDR */
    { 27, IPV6_V6ONLY,          K_SPECIAL, OF_TCP4_UDP1 },                    /* IPV6_V6ONLY */
    { 28, 0,                    K_EMU,     OF_GET_DWORD },
    { 29, 0,                    K_EMU,     OF_WO | OF_SET_INVAL },
    { 30, 0,                    K_EMU,     OF_WO | OF_SET_INVAL },
    { 31, IPV6_UNICAST_IF,      K_INT,     OF_GET_DWORD },                    /* IPV6_UNICAST_IF */
    { 32, 0,                    K_EMU,     OF_GET_ZERO | OF_SET_INVAL },
    { 33, 0,                    K_EMU,     OF_GET_INVAL | OF_RO | OF_RO_NOP },
    { 38, 0,                    K_EMU,     OF_DGRAM_RAW | OF_GET_DWORD },
    { 39, IPV6_TCLASS,          K_INT,     OF_GET_DWORD },                    /* IPV6_TCLASS (AF_INET6 only) */
    { 40, IPV6_RECVTCLASS,      K_SPECIAL, OF_DGRAM_RAW | OF_GET_DWORD },     /* IPV6_RECVTCLASS */
    { 47, 0,                    K_EMU,     OF_DGRAM_RAW | OF_GET_DWORD },
    { 50, IPV6_RECVTCLASS,      K_SPECIAL, OF_DGRAM_RAW | OF_GET_DWORD },     /* IPV6_RECVECN */
    { 51, 0,                    K_EMU,     OF_DGRAM_RAW | OF_GET_DWORD },
    { 60, 0,                    K_EMU,     OF_DGRAM_RAW | OF_GET_DWORD },
    { 70, 0,                    K_EMU,     OF_DGRAM_RAW | OF_GET_DWORD },
    { 71, IPV6_MTU_DISCOVER,    K_SPECIAL, OF_GET_DWORD },                    /* IPV6_MTU_DISCOVER */
    { 72, IPV6_MTU,             K_INT,     OF_GET_DWORD },                    /* IPV6_MTU */
    { 75, 0,                    K_EMU,     OF_UDP_ONLY | OF_GET_DWORD },      /* IPV6_RECVERR */
    { 76, 0,                    K_EMU,     OF_GET_DWORD },                    /* IPV6_USER_MTU */
};
static const sockopt_desc *find_option(int level, int opt, int family, int *hl)
{
    const sockopt_desc *tbl = nullptr; size_t n = 0;
    if (level == 0xFFFF)           { *hl = SOL_SOCKET;   tbl = k_sol_opts;  n = sizeof k_sol_opts / sizeof *k_sol_opts; }
    else if (level == IPPROTO_TCP) { *hl = IPPROTO_TCP;  tbl = k_tcp_opts;  n = sizeof k_tcp_opts / sizeof *k_tcp_opts; }
    else if (level == IPPROTO_UDP) { *hl = IPPROTO_UDP;  tbl = k_udp_opts;  n = sizeof k_udp_opts / sizeof *k_udp_opts; }
    else if (level == 0)           { *hl = IPPROTO_IP;   tbl = k_ip_opts;   n = sizeof k_ip_opts / sizeof *k_ip_opts; }
    else if (level == 41) {
        if (opt == 39 && family != AF_INET6) return nullptr;
        *hl = IPPROTO_IPV6; tbl = k_ipv6_opts; n = sizeof k_ipv6_opts / sizeof *k_ipv6_opts;
    } else return nullptr;
    for (size_t i = 0; i < n; i++) if (tbl[i].opt == opt) return &tbl[i];
    return nullptr;
}
static bool sockopt_type_mismatch(const sockopt_desc *d, int type)
{
    if ((d->flags & OF_TCP_ONLY) && type != SOCK_STREAM) return true;
    if ((d->flags & OF_UDP_ONLY) && type != SOCK_DGRAM) return true;
    if ((d->flags & OF_RAW_ONLY) && type != SOCK_RAW) return true;
    if ((d->flags & OF_DGRAM_RAW) && type != SOCK_DGRAM && type != SOCK_RAW) return true;
    return false;
}
static uint32_t emu_key(int level, int opt) { return ((uint32_t)level << 16) ^ (uint32_t)opt; }
/* an IPv6 socket without dual-stack (Windows' default): it has no IPv4 TTL */
static bool v6_only(tt_sock *s, int fd)
{
    if (s->family != AF_INET6) return false;
    if (s->type == SOCK_RAW) { int ev = emu_get(s, 41, 27); return ev ? (ev == 2) : true; }
    int on = 1; socklen_t n = sizeof on;
    return getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, &n) || on;
}
static bool is_ttl_opt(int level, int opt) { return (level == 0 || level == 41) && opt == 4; }   /* IP_TTL, IPV6_UNICAST_HOPS */
static bool emu_find(tt_sock *s, int level, int opt, int *v)
{
    tt::SysvScopedLock l(s->m);
    for (auto &e : s->emu) if (e.first == emu_key(level, opt)) { *v = e.second; return true; }
    return false;
}
static int emu_get(tt_sock *s, int level, int opt) { int v = 0; emu_find(s, level, opt, &v); return v; }
/* IP_TOS / IPV6_TCLASS on a stream socket: kept as set (the host masks the ECN bits) */
static bool stream_tos(const tt_sock *s, int hl, int ho)
{
    return s->type == SOCK_STREAM && ((hl == IPPROTO_IP && ho == IP_TOS) || (hl == IPPROTO_IPV6 && ho == IPV6_TCLASS));
}
static void emu_set(tt_sock *s, int level, int opt, int v)
{
    tt::SysvScopedLock l(s->m);
    for (auto &e : s->emu) if (e.first == emu_key(level, opt)) { e.second = v; return; }
    if (tt::try_vec_grow(s->emu, s->emu.size() + 1))
        s->emu.push_back({ emu_key(level, opt), v });
}
/* PMTUD_STATE (Windows) <-> IP_PMTUDISC_* (Linux) */
static int pmtud_in(int w) { return w == 1 ? IP_PMTUDISC_DO : w == 2 ? IP_PMTUDISC_DONT : w == 3 ? IP_PMTUDISC_PROBE : IP_PMTUDISC_WANT; }
/* an IPv4 interface given as an address, or (0.0.0.0/8) as an interface index in network order */
static void ip_iface(uint32_t a, ip_mreqn *m) { if (a && !(ntohl(a) >> 24)) m->imr_ifindex = (int)ntohl(a); else m->imr_address.s_addr = a; }

void tt_ws2::protocol_info(WSAPROTOCOL_INFOW_ *p, int family, int type, int proto)
{
    memset(p, 0, sizeof *p);
    if (family == AF_UNIX) {
        p->dwServiceFlags1 = 0x20026;               /* XP1_GUARANTEED_DELIVERY | GUARANTEED_ORDER | GRACEFUL_CLOSE | IFS_HANDLES */
        p->dwProviderFlags = 8;                     /* PFL_MATCHES_PROTOCOL_ZERO */
        p->ProviderId = { 0xE70F1AA0, 0xAB8B, 0x11CF, { 0x8C, 0xA3, 0x00, 0x80, 0x5F, 0x48, 0xA1, 0x92 } };
        p->dwCatalogEntryId = 1005;
        p->ProtocolChain.ChainLen = 1;
        p->iVersion = 2;
        p->iAddressFamily = 1 /* AF_UNIX */;
        p->iMaxSockAddr = 110;                      /* sizeof(SOCKADDR_UN) on Windows */
        p->iMinSockAddr = 2;
        p->iSocketType = type ? type : SOCK_STREAM;
        p->iProtocol = 0;
        p->dwMessageSize = 0;
        tt_utf8_to_utf16("AF_UNIX", -1, p->szProtocol, 256);
        return;
    }
    bool v6 = family == AF_INET6, tcp = type == SOCK_STREAM, raw = type == SOCK_RAW;
    p->dwServiceFlags1 = tcp ? 0x20066 : 0x20609;   /* XP1_GUARANTEED_*|GRACEFUL_CLOSE|EXPEDITED|IFS_HANDLES ; CONNECTIONLESS|MESSAGE_ORIENTED|BROADCAST|MULTIPOINT|IFS_HANDLES */
    p->dwProviderFlags = raw ? (8 | 0x04) : 8;      /* PFL_MATCHES_PROTOCOL_ZERO | (raw: PFL_HIDDEN) */
    p->ProviderId = { 0xE70F1AA0, 0xAB8B, 0x11CF, { 0x8C, 0xA3, 0x00, 0x80, 0x5F, 0x48, 0xA1, 0x92 } };   /* MSAFD Tcpip */
    p->dwCatalogEntryId = raw ? (v6 ? 1007 : 1006) : (1001 + (v6 ? 2 : 0) + (tcp ? 0 : 1));
    p->ProtocolChain.ChainLen = 1;
    p->iVersion = 2;
    p->iAddressFamily = family_to_win(family);
    p->iMaxSockAddr = p->iMinSockAddr = v6 ? 28 : 16;
    p->iSocketType = type;
    p->iProtocol = raw ? 0 : (proto ? proto : tcp ? IPPROTO_TCP : IPPROTO_UDP);
    p->iProtocolMaxOffset = raw ? 255 : 0;
    p->dwMessageSize = tcp ? 0 : 65467;
    char name[64];
    snprintf(name, sizeof name, "MSAFD Tcpip [%s/IP%s]", tcp ? "TCP" : raw ? "RAW" : "UDP", v6 ? "v6" : "");
    tt_utf8_to_utf16(name, -1, p->szProtocol, 256);
}

/* ------------------------------------------------------------------ setsockopt / getsockopt */

/* Unknown option error per Windows 11 26100 (SOL_SOCKET UDP & IPPROTO_UDP & unknown levels -> WSAEINVAL). */
static int no_option(int level, int type)
{
    int err = WSAEINVAL;
    if (level == 0xFFFF) err = type == SOCK_DGRAM ? WSAEINVAL : WSAENOPROTOOPT;
    else if (level == 0 || level == 41 || level == IPPROTO_TCP) err = WSAENOPROTOOPT;
    set_wsa(err);
    return SOCKET_ERROR;
}
static int sso(int fd, int hl, int ho, const void *v, socklen_t n) { return setsockopt(fd, hl, ho, v, n) ? fail() : 0; }
static WINAPI int setsockopt_impl(SOCKET h, int level, int opt, const char *val, int len)
{
    tt::KeepErrno keep_errno;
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
    if (level == 0xFFFF && opt == 0x7010) {   /* SO_UPDATE_CONNECT_CONTEXT */
        if (val && len > 0 && !user_readable(val, (size_t)len)) return fault();
        if (r.s->state != ST_CONNECTED) { set_wsa(WSAENOTCONN); return SOCKET_ERROR; }
        __atomic_store_n(&r.s->ctx_stale, false, __ATOMIC_RELAXED);
        return 0;
    }
    int hl = level;
    const sockopt_desc *d = find_option(level, opt, r.s->family, &hl);
    if (!val) return fault();
    /* mswsock rejects these type-mismatched / read-only options before probing a non-NULL optval. */
    if (d && (d->flags & OF_RO_PREPROBE)) {
        if (len == 0) return fault();
        set_wsa(WSAENOPROTOOPT); return SOCKET_ERROR;
    }
    if (d && (d->flags & OF_TYPE_PREPROBE) && sockopt_type_mismatch(d, r.s->type)) {
        if (len == 0) return fault();
        set_wsa(WSAENOPROTOOPT); return SOCKET_ERROR;
    }
    if (len > 0 && !user_readable(val, (size_t)len)) return fault();   /* bug: (char *)1 crashed */
    if (level == IPPROTO_TCP && r.s->type != SOCK_STREAM) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (level == IPPROTO_UDP && r.s->type != SOCK_DGRAM) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (!d) {
        if (__builtin_expect(tt_debug, 0)) {
            static unsigned sso_unk_n;
            extern bool tt_trace_budget(unsigned *n, const char *what);
            if (tt_trace_budget(&sso_unk_n, "setsockopt unknown option"))
                TT_TRACE("setsockopt: unknown level %d option %#x\n", level, opt);
        }
        return no_option(level, r.s->type);
    }
    if (sockopt_type_mismatch(d, r.s->type)) {
        set_wsa((d->flags & OF_TYPE_NOP) ? WSAENOPROTOOPT : WSAEINVAL);
        return SOCKET_ERROR;
    }
    if ((d->flags & OF_SET_TCP) && r.s->type != SOCK_STREAM) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (d->flags & OF_RO) {
        set_wsa((d->flags & OF_RO_NOP) || (level == 0xFFFF && r.s->type != SOCK_DGRAM) ? WSAENOPROTOOPT : WSAEINVAL);
        return SOCKET_ERROR;
    }
    if (d->flags & OF_SET_INVAL) {
        if (len > 0 && len < 4) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        if (len >= 4 && (level == 0 || level == 41) && (opt == 29 || opt == 30 || opt == 32 || (level == 41 && opt >= 15 && opt <= 18))) {
            set_wsa(WSAEINVAL); return SOCKET_ERROR;
        }
    }
    /* Win11: IP_TTL on an IPv6-only socket is WSAEINVAL (getsockopt reads back the hop limit) */
    if (level == 0 && opt == 4 && r.s->type != SOCK_RAW && v6_only(r.s, s)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    int ho = d->ho, kind = d->kind;
    bool v6_emu = (level == 41 && r.s->family == AF_INET);
    bool sol_bool = (d->flags & OF_SOL_BOOL) != 0;
    bool byte_bool = ((d->flags & OF_GET_BYTE) != 0) || ((d->flags & OF_TCP4_UDP1) && r.s->type != SOCK_STREAM);
    bool dword_only = ((d->flags & OF_GET_DWORD) != 0) || ((d->flags & OF_TCP4_UDP1) && r.s->type == SOCK_STREAM);
    int v = 0;
    if (len <= 0) {
        if (sol_bool || (len == 0 && (kind == K_RAW || (d->flags & OF_GET_ZERO)))) {   /* OF_GET_ZERO: the empty value getsockopt reads back */
            /* Win11 still takes a BOOL's first byte when optlen is 0 */
            v = sol_bool && !len && user_readable(val, 1) ? *(const unsigned char *)val != 0 : 0;
        } else if (len < 0 && level == 0xFFFF && !byte_bool && (dword_only || opt == 0x0080 /* SO_LINGER */)) {
            return 0; /* Windows ignores negative optlen on SOL_SOCKET 4-byte options (sock.c:1596) */
        } else {
            if (len < 0) { set_wsa(TT_64 ? WSAENOBUFS : WSAEFAULT); return SOCKET_ERROR; }
            return fault();
        }
    } else {
        if (dword_only && len < 4) return fault();
        if (byte_bool) v = *(const unsigned char *)val != 0;
        else if (len >= 4) memcpy(&v, val, 4);
        else if (len >= 2) { uint16_t u16 = 0; memcpy(&u16, val, 2); v = u16; }
        else v = *(const unsigned char *)val;   /* BOOL options may be 1 byte */
    }
    if (level == 41 && opt == 27 /* IPV6_V6ONLY */) {
        if (v6_emu || r.s->type == SOCK_RAW) {   /* Linux rejects IPV6_V6ONLY on AF_INET6 SOCK_RAW (inet_num == proto != 0) */
            if (!unbound(r.s, s)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
            emu_set(r.s, 41, 27, v ? 2 : 1);   /* 1=false, 2=true (0=unset -> default true) */
            return 0;
        }
        int bv = v != 0;
        return sso(s, IPPROTO_IPV6, IPV6_V6ONLY, &bv, sizeof bv);
    }
    if (level == 0 && opt == 4 && r.s->type == SOCK_RAW && v6_only(r.s, s)) {   /* a raw socket takes it also when IPv6-only (Win11 26100); the host has no IPv4 TTL there */
        if (v < -1 || v > 255) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        emu_set(r.s, 0, 4, (v == -1 ? 255 : v) + 1);
        return 0;
    }
    if (v6_emu) {
        if (opt == 12 || opt == 13) {   /* IPV6_ADD/DROP_MEMBERSHIP */
            if (len < 20) return fault();
            set_wsa(WSAEINVAL); return SOCKET_ERROR;
        }
        if (opt == 4) {
            if (v < -1 || v > 255) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
            emu_set(r.s, 41, 4, (v == -1 ? 255 : v) + 1);
            return 0;
        }
        if (opt == 14) {
            if (emu_get(r.s, 41, 71)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
            emu_set(r.s, 41, 14, v ? 2 : 1);
            return 0;
        }
        if (opt == 71) {
            if (v < 0 || v > 3 || emu_get(r.s, 41, 14)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
            emu_set(r.s, 41, 71, v);
            return 0;
        }
        emu_set(r.s, level, opt, v);
        return 0;
    }
    switch (kind) {
    case K_TIMEO: {
        DWORD ms = (DWORD)v;
        (opt == 0x1005 ? r.s->snd_ms : r.s->rcv_ms) = ms;
        struct timeval tv;
        tv.tv_sec = (time_t)(ms / 1000u);
        tv.tv_usec = (suseconds_t)((ms % 1000u) * 1000u);
        (void)setsockopt(s, SOL_SOCKET, opt == 0x1005 ? SO_SNDTIMEO : SO_RCVTIMEO, &tv, sizeof tv);
        return 0;
    }
    case K_LINGER: {   /* struct linger { u_short l_onoff, l_linger } */
        USHORT onoff = ((const USHORT *)val)[0], ltime = ((const USHORT *)val)[1];
        struct linger l = { onoff, ltime };
        if (sock_linger(r.s, s, &l, true)) return fail();
        emu_set(r.s, 0xFFFF, 0x0080, (int)onoff);
        return 0;
    }
    case K_RAW:
        if (level == 41 && (opt == 12 || opt == 13) && len < 20) return fault();
        return sso(s, hl, ho, val, (socklen_t)len);
    case K_EMU: emu_set(r.s, level, opt, v); return 0;
    case K_INT:
        if (hl == SOL_SOCKET && ho == SO_ERROR) { emu_set(r.s, 0xFFFF, 0x1007, v); return 0; }
        if (hl == IPPROTO_IP && ho == IP_TOS && (v < 0 || v > 255)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        if (is_ttl_opt(level, opt)) {
            /* Win11 26100 sweep162 options.ttl: -1 stores/reads 255, 0 stores/reads 0, 1..255 as-is, <-1 or >255 WSAEINVAL */
            if (v < -1 || v > 255) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
            int rep = v == -1 ? 255 : v;
            int kv = rep == 0 ? 128 : rep;   /* Linux rejects IP_TTL 0 with EINVAL and resets -1 to kernel default 64 */
            if (sso(s, hl, ho, &kv, sizeof kv)) return SOCKET_ERROR;
            emu_set(r.s, level, opt, rep + 1);   /* 0=unset (default 128), 1..256 -> reported 0..255 */
            return 0;
        }
        if (hl == IPPROTO_IPV6 && ho == IPV6_MULTICAST_LOOP) v = v != 0;
        if (hl == SOL_SOCKET && (ho == SO_SNDBUF || ho == SO_RCVBUF)) {
            if (r.s->type == SOCK_STREAM && v >= 0) {
                /* Disable Linux TCP auto-tuning when a program shrinks buffers (sendfile backpressure),
                 * keeping a 16 KiB floor so non-blocking sends with SO_SNDBUF=0 still fit whole. */
                int hv = v < 16384 ? 16384 : v;
                int rc = sso(s, hl, ho, &hv, sizeof hv);
                if (!rc) emu_set(r.s, level, opt, v);
                return rc;
            }
            if (ho == SO_RCVBUF && v >= 0 && is_udp(r.s)) {
                if (udp_rcvbuf(s, v)) return fail();
                emu_set(r.s, level, opt, v);
                return 0;
            }
            int cur = 0; socklen_t cl = sizeof cur;
            bool keep = v >= 0 && !getsockopt(s, hl, ho, &cur, &cl) && v <= cur / 2;
            int rc = keep ? 0 : sso(s, hl, ho, &v, sizeof v);
            if (!rc) emu_set(r.s, level, opt, v);
            return rc;
        }
        if (hl == SOL_SOCKET && ho == SO_BROADCAST) {   /* also on while a broadcast peer is connected (sock_connect) */
            tt::SysvScopedLock l(r.s->m);
            int on = v || r.s->connected_bcast;
            if (sso(s, hl, ho, &on, sizeof on)) return SOCKET_ERROR;
            __atomic_store_n(&r.s->so_broadcast, v != 0, __ATOMIC_RELAXED);
            return 0;
        }
        if (stream_tos(r.s, hl, ho)) {   /* Linux keeps a TCP socket's ECN bits to itself: Windows reads back what was set */
            if (sso(s, hl, ho, &v, sizeof v)) return SOCKET_ERROR;
            emu_set(r.s, level, opt, v);
            return 0;
        }
        if (hl == SOL_SOCKET && ho == SO_OOBINLINE && r.s->type == SOCK_STREAM) {
            bool drain_ghost = false;
            if (v) {
                /* Drain any pre-existing OOB byte into oob_q BEFORE turning on SO_OOBINLINE so SIOCATMARK
                 * stays FALSE until that byte is read, while subsequent OOB bytes arrive inline with SIOCATMARK=TRUE. */
                int cur_inl = 0; socklen_t il = sizeof cur_inl;
                bool was_off = !getsockopt(s, SOL_SOCKET, SO_OOBINLINE, &cur_inl, &il) && !cur_inl;
                tt::SysvScopedLock lk(r.s->m);
                oob_drain_kernel_locked(r.s, s);
                if (was_off && (r.s->oob_urg_in_skb && r.s->oob_urg_pos == 0)) {
                    drain_ghost = true;
                    r.s->oob_urg_in_skb = false;
                } else if (was_off && __atomic_exchange_n(&r.s->oob_consumed, false, __ATOMIC_ACQ_REL)) {
                    int avail = 0, at = 0;
                    if (!ioctl(s, FIONREAD, &avail) && avail == 0 && !ioctl(s, SIOCATMARK, &at) && at == 1)
                        drain_ghost = true;
                }
            }
            if (sso(s, hl, ho, &v, sizeof v)) return SOCKET_ERROR;
            if (drain_ghost) {
                /* Linux leaves an already-read MSG_OOB byte in the skb and exposes it again once
                 * SO_OOBINLINE is enabled; discard that 1 ghost byte now. */
                char d;
                (void)recv(s, &d, 1, MSG_DONTWAIT);
                __atomic_store_n(&r.s->oob_consumed, false, __ATOMIC_RELEASE);
            }
            __atomic_store_n(&r.s->oob_inline, v != 0, __ATOMIC_RELEASE);
            return 0;
        }
        return sso(s, hl, ho, &v, sizeof v);
    }
    /* K_SPECIAL */
    if (level == 0xFFFF) switch (opt) {
    case 0x0004: case ~0x0004: {   /* SO_REUSEADDR and SO_EXCLUSIVEADDRUSE exclude each other */
        bool is_ip = (r.s->type == SOCK_STREAM || r.s->type == SOCK_DGRAM) && (r.s->family == AF_INET || r.s->family == AF_INET6);
        int ru = 0;
        if (is_ip) ru = emu_get(r.s, 0xFFFF, 0x0004);
        else { socklen_t n = sizeof ru; getsockopt(s, SOL_SOCKET, SO_REUSEADDR, &ru, &n); }
        if (v && (opt == 0x0004 ? emu_get(r.s, 0xFFFF, ~0x0004) : ru)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        if (opt == 0x0004) {
            emu_set(r.s, 0xFFFF, 0x0004, v != 0);
            if (!is_ip) return sso(s, SOL_SOCKET, SO_REUSEADDR, &v, sizeof v);
            return 0;
        }
        emu_set(r.s, 0xFFFF, ~0x0004, v != 0);
        return 0;
    }
    case ~0x0080: {   /* SO_DONTLINGER: linger off (on with the kept timeout when FALSE) */
        struct linger l;
        if (sock_linger(r.s, s, &l, false)) return fail();
        l.l_onoff = !v;
        if (sock_linger(r.s, s, &l, true)) return fail();
        emu_set(r.s, 0xFFFF, 0x0080, l.l_onoff);
        return 0;
    }
    case 0x700B:   /* SO_UPDATE_ACCEPT_CONTEXT: AcceptEx's completion already made the socket connected. libevent sets it
                    * on the fresh socket before AcceptEx too: Windows fails it with WSAENOTCONN and AcceptEx still takes
                    * the socket (bug: it was marked connected here and every AcceptEx then failed with WSAEINVAL) */
        if (len < (int)sizeof(SOCKET)) return fault();
        if (r.s->state != ST_CONNECTED) { set_wsa(WSAENOTCONN); return SOCKET_ERROR; }
        __atomic_store_n(&r.s->ctx_stale, false, __ATOMIC_RELAXED);
        return 0;
    }
    if (level == IPPROTO_TCP) switch (opt) {
    case 3: case 17: { if (v <= 0) v = 1; return sso(s, IPPROTO_TCP, ho, &v, sizeof v); }
    case 5: case 14: {   /* TCP_MAXRT (s) / TCP_MAXRTMS (ms); -1 (and 0xFFFF for MAXRTMS): never time out */
        uint64_t ms = v == -1 || (opt == 14 && v == 0xFFFF) ? 0 : (uint64_t)(DWORD)v * (opt == 5 ? 1000 : 1);
        int hms = ms > INT_MAX ? INT_MAX : (int)ms;
        tt::SysvScopedLock l(r.s->m);
        r.s->syn_limit = false;
        return sso(s, IPPROTO_TCP, TCP_USER_TIMEOUT, &hms, sizeof hms);
    }
    }
    if (level == IPPROTO_UDP) {
        if (opt == WS_UDP_SEND_MSG_SIZE) { int sz = v; return sso(s, IPPROTO_UDP, UDP_SEGMENT, &sz, sizeof sz); }
        int on = v != 0;   /* UDP_RECV_MAX_COALESCED_SIZE */
        if (sso(s, IPPROTO_UDP, UDP_GRO, &on, sizeof on)) return SOCKET_ERROR;
        emu_set(r.s, level, opt, v);
        return 0;
    }
    if (level == 0) switch (opt) {
    case 9: {   /* IP_MULTICAST_IF: an address or an index */
        ip_mreqn m = {}; ip_iface((uint32_t)v, &m);
        return sso(s, IPPROTO_IP, IP_MULTICAST_IF, &m, sizeof m);
    }
    case 12: case 13: {   /* ip_mreq { multiaddr, interface } (Win11 26100 sweep114) */
        if (len < 8) return fault();
        ip_mreqn m = {}; memcpy(&m.imr_multiaddr, val, 4); uint32_t ifa; memcpy(&ifa, val + 4, 4);
        if (!IN_MULTICAST(ntohl(m.imr_multiaddr.s_addr))) { set_wsa(WSAEADDRNOTAVAIL); return SOCKET_ERROR; }
        if (ifa == INADDR_BROADCAST) ifa = 0;   /* Win11: 255.255.255.255 selects default interface */
        ip_iface(ifa, &m);
        if (setsockopt(s, IPPROTO_IP, ho, &m, sizeof m)) {
            int e = errno;
            if (e == ENODEV || e == EINVAL) { set_wsa(WSAEADDRNOTAVAIL); return SOCKET_ERROR; }
            if (opt == 12 && e == EADDRINUSE) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
            errno = e; return fail();
        }
        return 0;
    }
    case 15: case 16: case 17: case 18: {   /* Windows' ip_mreq_source is { multiaddr, sourceaddr, interface }; Linux swaps the last two */
        if (len < 12) return fault();
        ip_mreq_source m; memcpy(&m.imr_multiaddr, val, 4); memcpy(&m.imr_sourceaddr, val + 4, 4); memcpy(&m.imr_interface, val + 8, 4);
        return sso(s, IPPROTO_IP, ho, &m, sizeof m);
    }
    }
    if ((level == 0 || level == 41) && (opt == 14 || opt == 71)) {
        /* Win11 26100 sweep162 options.fragment: DONTFRAGMENT and MTU_DISCOVER are mutually exclusive
         * until MTU_DISCOVER is set back to 0 (IP_PMTUDISC_NOT_SET). */
        if (opt == 14) {
            if (emu_get(r.s, level, 71)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
            if (level == 0) {
                int p = v ? IP_PMTUDISC_DO : IP_PMTUDISC_DONT;
                if (sso(s, IPPROTO_IP, IP_MTU_DISCOVER, &p, sizeof p)) return SOCKET_ERROR;
            } else {
                int dv = v != 0;
                if (sso(s, IPPROTO_IPV6, IPV6_DONTFRAG, &dv, sizeof dv)) return SOCKET_ERROR;
            }
            emu_set(r.s, level, 14, v ? 2 : 1);
            return 0;
        }
        if (v < 0 || v > 3 || emu_get(r.s, level, 14)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        int p = v ? pmtud_in(v) : (r.s->type == SOCK_STREAM ? IP_PMTUDISC_WANT : IP_PMTUDISC_DONT);
        if (sso(s, hl, level == 0 ? IP_MTU_DISCOVER : IPV6_MTU_DISCOVER, &p, sizeof p)) return SOCKET_ERROR;
        emu_set(r.s, level, 71, v);
        return 0;
    }
    if ((level == 0 || level == 41) && (opt == 40 || opt == 50)) {   /* the TOS/traffic class arrives as one cmsg; which Windows ones to make */
        uint8_t bit = level == 0 ? (opt == 40 ? 1 : 2) : (opt == 40 ? 4 : 8), both = level == 0 ? 3 : 12;
        tt::SysvScopedLock l(r.s->m);
        uint8_t o = v ? (uint8_t)(r.s->rcv_opts | bit) : (uint8_t)(r.s->rcv_opts & ~bit);
        int on = (o & both) != 0;
        if (sso(s, hl, ho, &on, sizeof on)) return SOCKET_ERROR;
        __atomic_store_n(&r.s->rcv_opts, o, __ATOMIC_RELAXED);
        return 0;
    }
    set_wsa(WSAENOPROTOOPT);
    return SOCKET_ERROR;
}

static WINAPI int getsockopt_impl(SOCKET h, int level, int opt, char *val, int *len)
{
    tt::KeepErrno keep_errno;
    if (__builtin_expect(level == 0xFFFF && opt == 0x7008, 0)) {
        if (not_started()) return SOCKET_ERROR;
        if (!val || !len || !user_writable(len, sizeof *len)) return fault();
        int cur_len = *len;
        if ((cur_len >= 0 && cur_len < (int)sizeof(int)) || !user_writable(val, sizeof(int))) return fault();
        memcpy(val, &open_type, sizeof open_type);
        *len = sizeof(int);
        return 0;
    }
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!len || !user_writable(len, sizeof *len)) return fault();
    int in_len = *len;   /* snapshot guest in-out *len once to prevent TOCTOU */
    if (level == 0xFFFF && opt == 0x2004) {   /* SO_PROTOCOL_INFOA writes required size even when val==NULL */
        const int alen = 116 + 256;
        if (!val || in_len < alen) { *len = alen; return fault(); }
        if (!user_writable(val, (size_t)alen)) return fault();
        WSAPROTOCOL_INFOW_ p; protocol_info(&p, r.s->family, r.s->type, r.s->proto);
        memcpy(val, &p, 116);
        tt_utf16_to_utf8(p.szProtocol, -1, val + 116, 256);
        return 0;
    }
    if (!val || in_len <= 0 || !user_writable(val, (size_t)in_len)) return fault();
    auto kfail = [&](int e) { *len = 0; set_wsa(e); return SOCKET_ERROR; };
    auto ufail = [&](int e) { set_wsa(e); return SOCKET_ERROR; };
    if (level == IPPROTO_TCP && r.s->type != SOCK_STREAM) return kfail(WSAEINVAL);
    if (level == IPPROTO_UDP && r.s->type != SOCK_DGRAM) return kfail(WSAEINVAL);
    int hl = level;
    const sockopt_desc *d = find_option(level, opt, r.s->family, &hl);
    if (!d) { *len = 0; return no_option(level, r.s->type); }
    auto ofail = [&](int e) { return (d->flags & OF_USER) ? ufail(e) : kfail(e); };
    if (d->flags & OF_WO) return ofail(level == 0xFFFF && r.s->type == SOCK_DGRAM ? WSAEINVAL : WSAENOPROTOOPT);
    if (sockopt_type_mismatch(d, r.s->type)) return ofail((d->flags & OF_TYPE_NOP) ? WSAENOPROTOOPT : WSAEINVAL);
    if (d->flags & OF_GET_INVAL) return ofail(WSAEINVAL);
    if (d->flags & OF_GET_ZERO) { *len = 0; return 0; }
    if (((level == 0 && opt == 73) || (level == 41 && opt == 72)) && r.s->state != ST_CONNECTED) return kfail(WSAENOTCONN);
    int s = r.fd, ho = d->ho, kind = d->kind;
    bool v6_emu = (level == 41 && r.s->family == AF_INET);
    auto put_dword = [&](DWORD v) { if (in_len < 4) return ofail(WSAEFAULT); *(DWORD *)val = v; *len = 4; return 0; };
    auto put_dword_zval = [&](DWORD v) { if (in_len < 4) { memset(val, 0, (size_t)in_len); return ofail(WSAEFAULT); } *(DWORD *)val = v; *len = 4; return 0; };
    auto put_bool = [&](bool bv) {
        if (in_len >= 4) { DWORD d_ = bv ? 1u : 0u; memcpy(val, &d_, 4); *len = 4; return 0; }
        if (in_len >= 2) { WORD w = bv ? 1u : 0u; memcpy(val, &w, 2); *len = 1; return 0; }
        *val = bv ? 1 : 0; *len = 1; return 0;
    };
    auto put_val = [&](int v) -> int {
        if ((d->flags & OF_GET_BYTE) || ((d->flags & OF_TCP4_UDP1) && r.s->type != SOCK_STREAM)) {
            *val = v ? 1 : 0; *len = 1; return 0;
        }
        if (d->flags & OF_GET_BOOL) return put_bool(v != 0);
        if ((d->flags & OF_GET_DWORD) || ((d->flags & OF_TCP4_UDP1) && r.s->type == SOCK_STREAM)) {
            if (level == 0xFFFF && (opt == 0x1001 || opt == 0x1002)) return put_dword_zval((DWORD)v);
            return put_dword((DWORD)v);
        }
        if (in_len >= 4) { *(DWORD *)val = (DWORD)v; *len = 4; }
        else { *val = (char)v; *len = 1; }
        return 0;
    };
    auto host_int = [&](int hl2, int ho2, int *v) { socklen_t n = sizeof *v; *v = 0; return getsockopt(s, hl2, ho2, v, &n) ? fail() : 0; };
    if (level == 41 && opt == 27 /* IPV6_V6ONLY */) {
        int bv = 1;
        if (v6_emu || r.s->type == SOCK_RAW) { int ev = emu_get(r.s, 41, 27); bv = ev ? (ev == 2) : 1; }
        else { if (host_int(IPPROTO_IPV6, IPV6_V6ONLY, &bv)) return SOCKET_ERROR; bv = bv != 0; }
        return put_val(bv);
    }
    if (v6_emu) {
        if (opt == 4) { int sv = 0; return put_val(emu_find(r.s, 41, 4, &sv) && sv > 0 ? sv - 1 : 128); }
        if (opt == 14) {
            int md = emu_get(r.s, 41, 71);
            if (md) return put_val(md != 2);
            int df = emu_get(r.s, 41, 14);
            return put_val(df ? (df == 2) : (r.s->type == SOCK_STREAM ? 1 : 0));
        }
        if (opt == 71) return put_val(emu_get(r.s, 41, 71));
        int ev = 0;
        if (!emu_find(r.s, level, opt, &ev) && opt == 23) ev = 10;
        return put_val(ev);
    }
    if (int ttl; level == 0 && opt == 4 && r.s->type == SOCK_RAW && v6_only(r.s, s) && emu_find(r.s, 0, 4, &ttl) && ttl > 0) return put_val(ttl - 1);
    if (level == 0 && opt == 4 && v6_only(r.s, s)) { level = 41; hl = IPPROTO_IPV6; ho = IPV6_UNICAST_HOPS; }   /* IP_TTL: the hop limit */
    int v = 0;
    switch (kind) {
    case K_TIMEO: return put_val((int)(opt == 0x1005 ? r.s->snd_ms : r.s->rcv_ms));
    case K_EMU: {
        int ev = 0;
        if (!emu_find(r.s, level, opt, &ev)) {
            if (level == 0xFFFF && opt == 0x3004) ev = 1;
            else if ((level == 0 || level == 41) && opt == 23) ev = 10;
        }
        return put_val(ev);
    }
    case K_LINGER: {
        struct linger l;
        if (sock_linger(r.s, s, &l, false)) return fail();
        if (in_len < 4) { memset(val, 0, (size_t)in_len); return ofail(WSAEFAULT); }
        int eo = 0;
        USHORT onoff = (l.l_onoff && emu_find(r.s, 0xFFFF, 0x0080, &eo) && eo) ? (USHORT)eo : (USHORT)l.l_onoff;
        ((USHORT *)val)[0] = onoff; ((USHORT *)val)[1] = (USHORT)l.l_linger; *len = 4;
        return 0;
    }
    case K_RAW: { socklen_t n = (socklen_t)in_len; if (getsockopt(s, hl, ho, val, &n)) return fail(); *len = (int)n; return 0; }
    case K_INT: {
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
                        __atomic_store_n(&r.s->errs[4], v, __ATOMIC_RELEASE);
                        __atomic_store_n(&r.s->state, ST_FRESH, __ATOMIC_RELEASE);
                        r.s->peer_len = 0;   /* (connect() kept the target for getpeername) */
                        r.s->afd_mute = 0;
                        update_interest(r.s);
                        if (r.s->err_told) v = 0;
                    }
                } else if (r.s->peek_err) {
                    v = errno_to_wsa(r.s->peek_err);
                    r.s->peek_err = 0;
                } else if (!r.s->err_told) {
                    v = r.s->errs[4];
                }
                pthread_mutex_unlock(&r.s->m);
            } else {
                if (host_int(hl, ho, &v)) return SOCKET_ERROR;
                if (v) v = errno_to_wsa(v);
            }
            if (!v) {
                (void)emu_find(r.s, 0xFFFF, 0x1007, &v);   /* a value setsockopt stored stays, reading does not clear it (Win11 26100) */
            }
        } else if (hl == SOL_SOCKET && ho == SO_BROADCAST) v = __atomic_load_n(&r.s->so_broadcast, __ATOMIC_RELAXED);   /* not the host option (sock_connect) */
        else if (host_int(hl, ho, &v)) return SOCKET_ERROR;
        if (ho == SO_TYPE && hl == SOL_SOCKET) v = r.s->type;
        if (hl == SOL_SOCKET && (ho == SO_RCVBUF || ho == SO_SNDBUF) && !emu_find(r.s, level, opt, &v))
            v = (is_udp(r.s) || r.s->type == SOCK_STREAM) ? 0x20000 : 65536;   /* Windows' defaults (Win11 26100: TCP & UDP send/recv 128 KiB) */
        if (stream_tos(r.s, hl, ho)) emu_find(r.s, level, opt, &v);
        if (is_ttl_opt(level, opt)) {
            int sv = 0;
            v = (emu_find(r.s, level, opt, &sv) && sv > 0) ? (sv - 1) : 128;   /* Windows' DefaultTTL, Linux's is 64 */
        }
        return put_val(v);
    }
    }
    /* K_SPECIAL */
    if (level == 0xFFFF) switch (opt) {
    case 0x0004:
        if ((r.s->type == SOCK_STREAM || r.s->type == SOCK_DGRAM) && (r.s->family == AF_INET || r.s->family == AF_INET6))
            return put_val(emu_get(r.s, 0xFFFF, 0x0004) != 0);
        if (host_int(SOL_SOCKET, SO_REUSEADDR, &v)) return SOCKET_ERROR;
        return put_val(v != 0);
    case ~0x0004: return put_val(emu_get(r.s, 0xFFFF, ~0x0004) != 0);
    case ~0x0080: { struct linger l; if (sock_linger(r.s, s, &l, false)) return fail(); return put_val(!l.l_onoff); }
    case 0x2003: return put_val(r.s->type == SOCK_STREAM ? -1 : r.s->family == AF_INET6 ? 65527 : 65507);   /* SO_MAX_MSG_SIZE: 65535 - UDP (- IPv4) header */
    case 0x7009: case 0x700A: return put_val(r.s->type == SOCK_STREAM ? 0 : 65467);   /* SO_MAXDG, SO_MAXPATHDG */
    case 0x700C: {   /* SO_CONNECT_TIME */
        if (r.s->type != SOCK_STREAM || __atomic_load_n(&r.s->state, __ATOMIC_ACQUIRE) != ST_CONNECTED) return put_val(-1);
        uint64_t sec = connected_elapsed_ms(r.s) / 1000u;
        return put_val(sec > (uint64_t)INT_MAX ? INT_MAX : (int)sec);
    }
    case 0x2005: {   /* SO_PROTOCOL_INFOW: does not overwrite *len on short buffer */
        WSAPROTOCOL_INFOW_ p; protocol_info(&p, r.s->family, r.s->type, r.s->proto);
        if (in_len < (int)sizeof p) return ufail(WSAEFAULT);
        memcpy(val, &p, sizeof p);
        return 0;
    }
    case 0x1009: {   /* SO_BSP_STATE */
        struct { WS_SOCKET_ADDRESS l, r; INT type, proto; } ci = {};
        size_t hdr = sizeof ci, alen = r.s->family == AF_INET6 ? 28 : 16;
        sockaddr_storage la, ra; socklen_t ll = sizeof la, rl = sizeof ra;
        bool hl_ = !getsockname(s, (sockaddr *)&la, &ll) && !unbound_addr(&la), hr = !getpeername(s, (sockaddr *)&ra, &rl);
        size_t need = hdr + 2 * alen;
        if ((size_t)in_len < need) return ufail(WSAEFAULT);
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
    case 3: case 17: if (host_int(IPPROTO_TCP, ho, &v)) return SOCKET_ERROR; return put_val(v);
    case 5: case 14: { tt::SysvScopedLock l(r.s->m); if (r.s->syn_limit) v = 0; else if (host_int(IPPROTO_TCP, TCP_USER_TIMEOUT, &v)) return SOCKET_ERROR; } return put_val(opt == 5 ? (v ? (v / 1000) : -1) : (v ? v : 0xFFFF));
    case 8: { int m = 0; if (ioctl(s, SIOCATMARK, &m)) return fail(); return put_val(m ? 1 : 0); }
    case 19: return in_len < 4 ? kfail(WSAEFAULT) : kfail(WSAEINVAL);   /* TCP_ICMP_ERROR_INFO: no ICMP error */
    }
    if (level == IPPROTO_UDP) {
        if (opt == WS_UDP_SEND_MSG_SIZE) { if (host_int(IPPROTO_UDP, UDP_SEGMENT, &v)) return SOCKET_ERROR; return put_val(v); }
        return put_val(emu_get(r.s, level, opt));
    }
    if (level == 0 && opt == 9) { in_addr a = {}; socklen_t n = sizeof a; if (getsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &a, &n)) return fail(); return put_val((int)a.s_addr); }
    if ((level == 0 || level == 41) && (opt == 14 || opt == 71)) {
        int md = emu_get(r.s, level, 71);
        if (opt == 71) return put_val(md);
        if (md) return put_val(md != 2);
        int df = emu_get(r.s, level, 14);
        return put_val(df ? (df == 2) : (r.s->type == SOCK_STREAM ? 1 : 0));
    }
    if ((level == 0 || level == 41) && (opt == 40 || opt == 50)) {
        uint8_t bit = level == 0 ? (opt == 40 ? 1 : 2) : (opt == 40 ? 4 : 8);
        return put_val((r.s->rcv_opts & bit) != 0);
    }
    return ofail(WSAENOPROTOOPT);
}

/* a successful call clears the error, as on Windows (Wine's test_so_debug and others check it) */
WINAPI int tt_ws2::tt_setsockopt(SOCKET h, int level, int opt, const char *val, int len)
{ int r = setsockopt_impl(h, level, opt, val, len); if (!r) set_wsa(0); return r; }
WINAPI int tt_ws2::tt_getsockopt(SOCKET h, int level, int opt, char *val, int *len)
{ int r = getsockopt_impl(h, level, opt, val, len); if (!r) set_wsa(0); return r; }
static WINAPI __attribute__((noinline, cold)) int ioctlsocket_slow(SOCKET h, LONG cmd, ULONG *arg)
{
    tt::KeepErrno keep_errno;
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (!user_writable(arg, sizeof *arg)) return fault();   /* bug: (u_long *)1 crashed */
    switch ((ULONG)cmd) {
    case FIONBIO_W:
        if (!*arg && selected(r.s)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }   /* WSAEventSelect/WSAAsyncSelect sockets stay non-blocking */
        r.s->nonblock = *arg != 0;
        set_wsa(0);
        return 0;
    case FIONREAD_W: {
        if (r.s->type == SOCK_STREAM && __atomic_load_n(&r.s->state, __ATOMIC_ACQUIRE) == ST_LISTENING) {
            *arg = 0; set_wsa(0); return 0;
        }
        int n = 0, rb = 0, extra = 0, ghosts = 0;
        bool urg_at_zero = false;
        if (r.s->type == SOCK_STREAM && (__atomic_load_n(&r.s->oob_used, __ATOMIC_RELAXED) || __atomic_load_n(&r.s->oob_q_len, __ATOMIC_ACQUIRE))) {
            tt::SysvScopedLock lk(r.s->m);
            oob_drain_kernel_locked(r.s, r.fd);
            if (__atomic_load_n(&r.s->oob_inline, __ATOMIC_ACQUIRE)) extra = (int)r.s->oob_q.size();
            ghosts = (int)r.s->oob_ghost_offsets.size();
            urg_at_zero = r.s->oob_urg_in_skb && r.s->oob_urg_pos == 0;
        }
        if (r.s->type == SOCK_DGRAM) {   /* one call also when nothing waits: games ask every frame */
            tt::SysvScopedLock lk(r.s->m);
            if (!is_udp(r.s) || __atomic_load_n(&r.s->dup_other_proc, __ATOMIC_ACQUIRE)) {
                ssize_t k;
                while ((k = recv(r.fd, nullptr, 0, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT)) < 0 && errno != EAGAIN) {
                    if (errno == EINTR) continue;
                    if (!is_udp(r.s)) return fail();
                    int e = errno;
                    udp_note(r.s, udp_errq_take(r.fd, e).cls | (e == ECONNREFUSED ? UE_RESET : 0));
                }
                n = k < 0 ? 0 : k ? (int)k : 1;
            } else {
                bool tracked = __atomic_load_n(&r.s->udp_peek_tracked, __ATOMIC_RELAXED) != 0;
                bool dirty = tracked ? r.s->udp_peek_dirty : false;
                bool maybe_empty = tracked ? r.s->udp_peek_maybe_empty : false;
                bool saw_empty = false;
                if (!tracked) {
                    ssize_t k;
                    while ((k = recv(r.fd, nullptr, 0, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT)) < 0 && errno != EAGAIN) {
                        if (errno == EINTR) continue;
                        int e = errno;   /* looking took the socket's error: a reset waits for the next receive */
                        udp_note(r.s, udp_errq_take(r.fd, e).cls | (e == ECONNREFUSED ? UE_RESET : 0));
                    }
                    if (k < 0) {
                        n = 0;
                    } else {
                        saw_empty = (k == 0);
                        /* Publish udp_peek_tracked before setsockopt(SO_PEEK_OFF, 0) so concurrent recv(MSG_PEEK)
                         * cannot observe SO_PEEK_OFF=0 while udp_peek_tracked is still 0. */
                        r.s->udp_peek_dirty = false;
                        r.s->udp_peek_maybe_empty = saw_empty;
                        r.s->udp_peek_single_len = 0;
                        __atomic_store_n(&r.s->udp_peek_tracked, (uint8_t)1, __ATOMIC_RELEASE);
                        int zero = 0;
                        if (!setsockopt(r.fd, SOL_SOCKET, SO_PEEK_OFF, &zero, sizeof zero)) {
                            tracked = true;
                            dirty = false;
                            maybe_empty = saw_empty;
                        } else {
                            __atomic_store_n(&r.s->udp_peek_tracked, (uint8_t)0, __ATOMIC_RELEASE);
                            n = k ? (int)k : 1;
                        }
                    }
                }
                if (tracked) {
                    if (dirty) {
                        int zero = 0;
                        setsockopt(r.fd, SOL_SOCKET, SO_PEEK_OFF, &zero, sizeof zero);
                    }
                    mmsghdr v[16];
                    int sum = 0, pkts = 0;
                    for (int round = 0; round < 256; round++) {
                        memset(v, 0, sizeof v);
                        int got;
                        while ((got = recvmmsg(r.fd, v, 16, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT, nullptr)) < 0 && errno != EAGAIN) {
                            if (errno == EINTR) continue;
                            int e = errno;
                            udp_note(r.s, udp_errq_take(r.fd, e).cls | (e == ECONNREFUSED ? UE_RESET : 0));
                        }
                        if (got <= 0) break;
                        pkts += got;
                        for (int i = 0; i < got; i++) {
                            if (v[i].msg_len == 0) saw_empty = true;
                            if (sum > INT_MAX - (int)v[i].msg_len) { sum = INT_MAX; break; }
                            sum += (int)v[i].msg_len;
                        }
                        if (got < 16 || sum == INT_MAX) break;
                    }
                    bool next_dirty = (pkts > 1) || (pkts == 1 && sum > 0);
                    bool next_maybe_empty = maybe_empty || saw_empty;
                    if (pkts > 0) {
                        n = sum ? sum : 1;
                    } else if (saw_empty) {
                        /* Linux SO_PEEK_OFF=0 skips an already-peeked 0-byte skb (skb->peeked);
                         * !tracked recv(MSG_PEEK) above already confirmed a 0-byte datagram waits. */
                        n = 1;
                    } else if (maybe_empty) {
                        int off = -1;
                        setsockopt(r.fd, SOL_SOCKET, SO_PEEK_OFF, &off, sizeof off);
                        ssize_t k;
                        while ((k = recv(r.fd, nullptr, 0, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT)) < 0 && errno != EAGAIN) {
                            if (errno == EINTR) continue;
                            int e = errno;
                            udp_note(r.s, udp_errq_take(r.fd, e).cls | (e == ECONNREFUSED ? UE_RESET : 0));
                        }
                        next_dirty = true;
                        next_maybe_empty = (k == 0);
                        n = k < 0 ? 0 : (k ? (int)k : 1);
                    } else {
                        n = 0;
                    }
                    r.s->udp_peek_dirty = next_dirty;
                    r.s->udp_peek_maybe_empty = next_maybe_empty;
                    r.s->udp_peek_single_len = (pkts == 1 && sum > 0 && !next_maybe_empty) ? (size_t)sum : 0;
                }
            }
        } else if (ioctl(r.fd, FIONREAD, &n)) {
            int e = errno, acc = 0; socklen_t al = sizeof acc;
            if (e == EINVAL && r.s->type == SOCK_STREAM && !getsockopt(r.fd, SOL_SOCKET, SO_ACCEPTCONN, &acc, &al) && acc) n = 0;
            else { errno = e; return fail(); }
        }
        if (n == 0 && urg_at_zero) {
            /* Linux SIOCINQ returns urg_seq - copied_seq (= 0) while TCP_URG_READ sits at offset 0
             * even when normal bytes follow it; peek to report those readable normal bytes. */
            std::unique_ptr<char[]> pb(new (std::nothrow) char[4096]);
            ssize_t pk = -1;
            if (pb) do { pk = recv(r.fd, pb.get(), 4096, MSG_PEEK | MSG_DONTWAIT); } while (pk < 0 && errno == EINTR);
            if (pk > 0) n = (int)pk;
        }
        n = (n > ghosts) ? (n - ghosts) : 0;
        n += extra;
        /* a datagram socket reports no more than the SO_RCVBUF the program set (Win11: 1 for a 155-byte datagram
         * with SO_RCVBUF 1) */
        if (r.s->type == SOCK_DGRAM && n > 0 && emu_find(r.s, 0xFFFF, 0x1002, &rb) && rb > 0 && n > rb) n = rb;
        *arg = (ULONG)n; set_wsa(0); return 0;
    }
    case SIOCATMARK_W: {   /* TRUE: no OOB data waiting (bug: it returned Linux's "at the mark", FALSE without any OOB data) */
        ULONG val = 1;
        if (r.s->type == SOCK_STREAM) {
            __atomic_store_n(&r.s->oob_used, true, __ATOMIC_RELAXED);
            tt::SysvScopedLock lk(r.s->m);
            if (!__atomic_load_n(&r.s->oob_inline, __ATOMIC_ACQUIRE)) {
                oob_drain_kernel_locked(r.s, r.fd);
                val = r.s->oob_q.empty() ? 1 : 0;
            } else if (!r.s->oob_q.empty()) {
                val = 0;
            } else {
                pollfd pf = { r.fd, POLLPRI, 0 };
                if (poll(&pf, 1, 0) > 0 && (pf.revents & POLLPRI)) {
                    int at = 1;
                    if (ioctl(r.fd, SIOCATMARK, &at) < 0) at = 1;
                    val = at ? 1 : 0;
                }
            }
        }
        if (!tt_poke_copy(arg, &val, sizeof val)) return fault();
        set_wsa(0);
        return 0;
    }
    }
    set_wsa(WSAEOPNOTSUPP);
    return SOCKET_ERROR;
}
WINAPI TT_NOSP int tt_ws2::tt_ioctlsocket(SOCKET h, LONG cmd, ULONG *arg)
{
#if TT_64
    if (__builtin_expect(((ULONG)cmd == FIONBIO_W || (ULONG)cmd == FIONREAD_W) && arg != nullptr, 1)) {
        sref_fast r;
        if (__builtin_expect(r.acquire(h), 1)) {
            if ((ULONG)cmd == FIONBIO_W) {
                uint32_t v = 0;
                if (__builtin_expect(tt_peek_u32(arg, &v) && ws2_write_ok(arg, sizeof *arg), 1)) {
                    if (v || (!__atomic_load_n(&r.s->ev, __ATOMIC_ACQUIRE) && !__atomic_load_n(&r.s->hwnd, __ATOMIC_ACQUIRE))) {
                        r.s->nonblock = (v != 0);
                        wsa_error = 0;
                        tt_set_last_error(0);
                        return 0;
                    }
                }
            } else if (r.s->type == SOCK_STREAM &&
                       !__atomic_load_n(&r.s->oob_used, __ATOMIC_RELAXED) &&
                       !__atomic_load_n(&r.s->oob_q_len, __ATOMIC_ACQUIRE)) {
                if (__builtin_expect(ws2_write_ok(arg, sizeof *arg), 1)) {
                    if (__atomic_load_n(&r.s->state, __ATOMIC_ACQUIRE) == ST_LISTENING) {
                        if (tt_poke(arg, (ULONG)0)) { wsa_error = 0; tt_set_last_error(0); return 0; }
                    } else {
                        int n = 0;
                        if (ws2_sys6(SYS_ioctl, r.fd, FIONREAD, (long)&n, 0, 0, 0) == 0 && tt_poke(arg, (ULONG)n)) {
                            wsa_error = 0;
                            tt_set_last_error(0);
                            return 0;
                        }
                    }
                }
            }
        }
    }
#endif
    return ioctlsocket_slow(h, cmd, arg);
}

/* ------------------------------------------------------------------ select / poll */

typedef struct { UINT fd_count; SOCKET fd_array[1]; } WS_FD_SET;

/* poll() for select/WSAPoll. The sockets stay pinned (their fds open, the numbers unused) and, while it
 * sleeps, registered as waiters: a closesocket from another thread or from an APC ends the wait, and
 * gone[i] reports that socket (bug: the pin dropped right after the fd was copied, so poll slept on a
 * dead descriptor or reported a reused one's readiness for the closed socket). A UDP error that is
 * nothing on Windows (udp_poll_err) is no readiness, and the wait goes on for the rest of the timeout
 * when nothing else is ready. end: 0, or when a wait that goes on is over (set here) */
static int poll_sockets(pollfd *p, sref *refs, size_t n, int64_t timeout_ns, bool *gone, int64_t &end, int *saved_errno = nullptr)
{
    auto sk = [&](size_t i) -> tt_sock * { return refs[i].s; };
    if (timeout_ns > 0 && !end) {
        int64_t now0 = mono_ns();
        end = timeout_ns > INT64_MAX - now0 ? INT64_MAX : now0 + timeout_ns;
    }
    /* a reset found before (by a send, a wait) is readiness until a receive reports it (bug: select said
       not readable while recv failed) */
    /* likewise a connection a WSAAccept condition deferred: still in the listen queue on Windows */
    auto pending_in = [](tt_sock *s) {
        return (is_udp(s) && udp_readable_pending(s)) || deferred_has_any(s) ||
               (s->type == SOCK_STREAM && __atomic_load_n(&s->oob_inline, __ATOMIC_ACQUIRE) && __atomic_load_n(&s->oob_q_len, __ATOMIC_ACQUIRE) > 0);
    };
    auto pending_pri = [](tt_sock *s) {
        return s->type == SOCK_STREAM && !__atomic_load_n(&s->oob_inline, __ATOMIC_ACQUIRE) && __atomic_load_n(&s->oob_q_len, __ATOMIC_ACQUIRE) > 0;
    };
    bool pend = false;
    for (size_t i = 0; i < n; i++)
        if (tt_sock *s = sk(i); s && (((p[i].events & POLLIN) && pending_in(s)) || ((p[i].events & POLLPRI) && pending_pri(s)))) { pend = true; break; }
    if (pend) timeout_ns = 0;
    /* alertable like wait_fd: APCs run while it waits and the wait goes on (Wine sock.c test_select:
       an APC queued before a select that times out runs, one before a select that is ready at once
       does not) */
    tt_thread *me = timeout_ns ? sock_thread() : nullptr;
    const sigset_t *open = nullptr;
    sock_waiter wsmall[32]; std::unique_ptr<sock_waiter[]> wbig; sock_waiter *w = wsmall;
    if (me) {
        open = sockwake_open_mask();
        if (n > 32) {
            wbig.reset(new (std::nothrow) sock_waiter[n]);
            if (!wbig) { errno = ENOBUFS; return -1; }
            w = wbig.get();
        }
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
                { tt_known_wait known; r = ppoll(p, n, rem_ts(ts), nullptr); }
                if (r < 0 && errno == EINTR) {
                    if (timeout_ns > 0) { int64_t now = mono_ns(); if (now >= end) { r = 0; break; } timeout_ns = end - now; }
                    continue;
                }
                break;
            }
            size_t k = 0;
            for (; k < n; k++)
                if (tt_sock *s = sk(k)) {
                    w[k] = { nullptr, sockwake_tid, false, s, nullptr, me };
                    if (waiter_add(s, &w[k], refs[k].fd) < 0) break;
                    if ((p[k].events & POLLIN) && udp_readable_pending(s)) pend = true;   /* a send took a reset meanwhile (udp_reset_wake) */
                }
            if (k < n) { unregister(k); r = 0; break; }   /* closed meanwhile: gone below */
            if (pend) { unregister(n); r = 0; break; }
            timespec ts;
            timespec *tp = rem_ts(ts);
            extern void tt_iowake_drain(tt_thread *t);
            __atomic_or_fetch(&me->sock_wait, 1u, __ATOMIC_SEQ_CST);
            if (__atomic_load_n(&me->apcs, __ATOMIC_SEQ_CST)) { timespec z = {}; r = ppoll(p, n, &z, open); if (!r) { r = -1; errno = EINTR; } }   /* ready wins over APCs */
            else { tt_known_wait known; r = ppoll(p, n, tp, open); }
            int e = errno;
            __atomic_and_fetch(&me->sock_wait, ~1u, __ATOMIC_RELEASE);
            unregister(n);   /* before APCs run: they may close a socket or end the thread */
            if (__atomic_load_n(&me->sock_wait, __ATOMIC_ACQUIRE) & 2u) tt_iowake_drain(me);
            bool aborted = false;
            for (size_t i = 0; i < n; i++) if (sk(i) && __atomic_load_n(&w[i].aborted, __ATOMIC_ACQUIRE)) aborted = true;
            if (aborted) { r = 0; break; }
            if (r >= 0 || e != EINTR) { errno = e; break; }
            if (__atomic_load_n(&me->apcs, __ATOMIC_ACQUIRE)) {
                if (saved_errno) errno = *saved_errno;
                run_user_apcs();
                if (saved_errno) *saved_errno = errno;
            }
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
            for (size_t i = 0; i < n; i++) {
                tt_sock *s = sk(i);
                if (!s) continue;
                if ((p[i].events & POLLIN) && !(p[i].revents & POLLIN) && pending_in(s)) { if (!p[i].revents) r++; p[i].revents |= POLLIN; }
                if ((p[i].events & POLLPRI) && !(p[i].revents & POLLPRI) && pending_pri(s)) { if (!p[i].revents) r++; p[i].revents |= POLLPRI; }
            }
        /* When POLLPRI arrives on a !SO_OOBINLINE TCP socket, drain the urgent byte into oob_q immediately
         * so a subsequent MSG_OOB byte from the peer cannot overwrite Linux's single urgent slot. */
        for (size_t i = 0; i < n; i++) {
            tt_sock *s = sk(i);
            if (s && s->type == SOCK_STREAM && (p[i].revents & POLLPRI) && !__atomic_load_n(&s->oob_inline, __ATOMIC_ACQUIRE)) {
                __atomic_store_n(&s->oob_used, true, __ATOMIC_RELAXED);
                tt::SysvScopedLock lk(s->m);
                oob_drain_kernel_locked(s, refs[i].fd);
            }
        }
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
static WINAPI __attribute__((noinline, cold)) int select_slow(int nfds, WS_FD_SET *rs, WS_FD_SET *ws, WS_FD_SET *es, const WS_TIMEVAL *tv)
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
        UINT n = 0;
        tt_read_once(n, &set->fd_count);
        if (n > (SIZE_MAX - offsetof(WS_FD_SET, fd_array)) / sizeof(SOCKET)) return fault();
        if (n && !user_writable(set, offsetof(WS_FD_SET, fd_array) + sizeof(SOCKET))) return fault();
        counts[i] = n;
        if (n > SIZE_MAX - cap) return fault();
        cap += n;
    }
    for (int i = 0; i < 3; i++) {
        if (counts[i] && !user_writable(sets[i], offsetof(WS_FD_SET, fd_array) + (size_t)counts[i] * sizeof(SOCKET))) return fault();
    }
    int64_t timeout_ns = -1;
    if (tv) {
        if (!user_readable(tv, sizeof *tv)) return fault();
        /* the sum counts; none or less is over at once, no error (Win11 26100 sweep162 select). Two LONGs do not overflow this. */
        timeout_ns = std::max<int64_t>(tv->tv_sec * 1000000000LL + tv->tv_usec * 1000LL, 0);
    }
    /* poll() avoids FD_SETSIZE limits; rebuild Windows' arrays afterwards */
    pollfd psmall[8]; std::unique_ptr<pollfd[]> pbig;
    SOCKET ssmall[8]; std::unique_ptr<SOCKET[]> sbig;
    int osmall[8]; std::unique_ptr<int[]> obig;
    bool gsmall[8] = {}; std::unique_ptr<bool[]> gbig;
    pollfd *pfd = psmall; SOCKET *sock = ssmall; int *owner = osmall; bool *gone = gsmall;   /* owner: bitmask of which sets the socket came from */
    if (cap > 8) {
        size_t tmp_bytes = 0;
        if (!tt::checked_mul(cap, sizeof(pollfd), &tmp_bytes) ||
            !tt::checked_mul(cap, sizeof(SOCKET), &tmp_bytes) ||
            !tt::checked_mul(cap, sizeof(int), &tmp_bytes)) {
            set_wsa(WSAENOBUFS); return SOCKET_ERROR;
        }
        pbig.reset(new (std::nothrow) pollfd[cap]);
        sbig.reset(new (std::nothrow) SOCKET[cap]);
        obig.reset(new (std::nothrow) int[cap]);
        gbig.reset(new (std::nothrow) bool[cap]());
        if (!pbig || !sbig || !obig || !gbig) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
        pfd = pbig.get(); sock = sbig.get(); owner = obig.get(); gone = gbig.get();
    }
    std::unique_ptr<size_t[]> htab;
    size_t hmask = 0;
    unsigned hshift = 64 - 7;
    if (cap > 64) {
        size_t sz = 128;
        while (sz / 2 < cap && sz <= (SIZE_MAX >> 1)) { sz <<= 1; hshift--; }
        size_t hbytes = 0;
        if (sz > cap && tt::checked_mul(sz, sizeof(size_t), &hbytes)) {
            htab.reset(new (std::nothrow) size_t[sz]);
            if (!htab) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
            std::fill_n(htab.get(), sz, SIZE_MAX);
            hmask = sz - 1;
        }
    }
    sref_array refs(cap);
    if (!refs.ok()) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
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
        if (s->type == SOCK_STREAM && __atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == ST_FRESH) {
            pfd[i].fd = -1; pfd[i].events = 0;
            if (__atomic_load_n(&s->errs[4], __ATOMIC_ACQUIRE) && (owner[i] & 4)) timeout_ns = 0;
        }
    }
    int64_t end = 0;
again:
    int woke = poll_sockets(pfd, refs.p, cnt, timeout_ns, gone, end);
    if (woke < 0) return fail();
    /* a socket closed during the select: readable when it is in the read set, else the select fails
       with WSAENOTSOCK and clears the sets (Windows, Wine sock.c test_select) */
    for (size_t i = 0; i < cnt; i++)
        if (gone[i]) {
            if (owner[i] & 1) pfd[i].revents = POLLIN;
            else {
                UINT zero = 0;
                bool poke_ok = true;
                if (rs && !tt_poke_copy(&rs->fd_count, &zero, sizeof zero)) poke_ok = false;
                if (ws && !tt_poke_copy(&ws->fd_count, &zero, sizeof zero)) poke_ok = false;
                if (es && !tt_poke_copy(&es->fd_count, &zero, sizeof zero)) poke_ok = false;
                set_wsa(poke_ok ? WSAENOTSOCK : WSAEFAULT);
                return SOCKET_ERROR;
            }
        }
    for (size_t i = 0; i < cnt; i++) {
        tt_sock *s = refs.p[i].s;
        if (gone[i] || s->type != SOCK_STREAM) continue;
        int st = __atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
        if (st == ST_CONNECTING && (pfd[i].revents & (POLLOUT | POLLERR | POLLHUP))) {
            if (finish_connecting(s, (uint32_t)pfd[i].revents)) {
                owner[i] &= 4;
                pfd[i].fd = -1; pfd[i].events = 0;
                pfd[i].revents = (owner[i] & 4) ? POLLPRI : 0;
                continue;
            }
            st = __atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
        }
        if (st == ST_FRESH) {
            owner[i] &= 4;
            pfd[i].fd = -1; pfd[i].events = 0;
            pfd[i].revents = (__atomic_load_n(&s->errs[4], __ATOMIC_ACQUIRE) && (owner[i] & 4)) ? POLLPRI : 0;
            continue;
        }
        /* a reset: readable and writable, no except condition (run 24 q1440.select.reset_by_the_peer.*) */
        if ((pfd[i].revents & POLLERR) && s->family != AF_UNIX) pfd[i].revents = (short)((pfd[i].revents & ~POLLERR) | POLLIN);
        if (pfd[i].revents & POLLPRI) {
            int inl = 0; socklen_t il = sizeof inl;
            if (!getsockopt(pfd[i].fd, SOL_SOCKET, SO_OOBINLINE, &inl, &il) && inl) { pfd[i].revents &= ~POLLPRI; pfd[i].events &= ~POLLPRI; }
        }
    }
    int total = 0;
    auto rebuild_set = [&](WS_FD_SET *set) -> bool {
        if (!set) return true;
        int want_bits = (set == rs ? 1 : 0) | (set == ws ? 2 : 0) | (set == es ? 4 : 0);
        SOCKET *arr = (SOCKET *)((char *)set + offsetof(WS_FD_SET, fd_array));
        UINT k = 0;
        for (size_t i = 0; i < cnt; i++) {
            short r = pfd[i].revents;
            bool hit = ((want_bits & 1) && (owner[i] & 1) && (r & (POLLIN | POLLHUP | POLLERR))) ||
                       ((want_bits & 2) && (owner[i] & 2) && (r & POLLOUT)) ||
                       ((want_bits & 4) && (owner[i] & 4) && (r & (POLLPRI | POLLERR)));
            if (hit) {
                if (!tt_poke_copy(&arr[k], &sock[i], sizeof(SOCKET))) return false;
                k++; total++;
            }
        }
        return tt_poke_copy(&set->fd_count, &k, sizeof k);
    };
    if (!rebuild_set(rs) || (ws != rs && !rebuild_set(ws)) || (es != rs && es != ws && !rebuild_set(es)))
        return fault();
    if (!total && woke > 0 && timeout_ns) {
        /* woken by something that is in none of the sets asked for (a hangup, a refused connect): such a socket is left out, and the
         * wait goes on for the rest of its time (bug: 0 at once, a loop around select ran without a pause) */
        for (size_t i = 0; i < cnt; i++) if (pfd[i].revents) { pfd[i].fd = -1; pfd[i].events = pfd[i].revents = 0; }
        if (timeout_ns > 0) timeout_ns = std::max<int64_t>(end - mono_ns(), 0);
        goto again;
    }
    return wsa_ok(total);
}
static WINAPI TT_NOSP int tt_select(int nfds, WS_FD_SET *rs, WS_FD_SET *ws, WS_FD_SET *es, const WS_TIMEVAL *tv)
{
#if TT_64
    if (__builtin_expect(__atomic_load_n(&wsa_started, __ATOMIC_RELAXED) > 0 && !in_blocking.get() &&
                         tv != nullptr && es == nullptr && ((rs != nullptr) ^ (ws != nullptr)), 1)) {
        uint32_t sec = 1, usec = 1;
        if (tt_peek_u32(&tv->tv_sec, &sec) && tt_peek_u32(&tv->tv_usec, &usec) && sec == 0 && usec == 0) {
            WS_FD_SET *set = rs ? rs : ws;
            uint32_t cnt = 0;
            void *sp = nullptr;
            if (tt_peek_u32(&set->fd_count, &cnt) && cnt == 1 &&
                tt_peek_ptr((const char *)set + offsetof(WS_FD_SET, fd_array), &sp)) {
                sref_fast r;
                if (r.acquire((SOCKET)sp) &&
                    ws2_write_ok(set, offsetof(WS_FD_SET, fd_array) + sizeof(SOCKET)) &&
                    r.s->type == SOCK_STREAM &&
                    __atomic_load_n(&r.s->state, __ATOMIC_ACQUIRE) == ST_CONNECTED &&
                    !__atomic_load_n(&r.s->oob_q_len, __ATOMIC_ACQUIRE) &&
                    __atomic_load_n(&r.s->deferred_fd, __ATOMIC_ACQUIRE) < 0 &&
                    g_deferred_overflow.load(std::memory_order_acquire) == 0) {
                    pollfd pf = { r.fd, (short)(rs ? POLLIN : POLLOUT), 0 };
                    long rc;
                    do rc = ws2_sys6(SYS_poll, (long)&pf, 1, 0, 0, 0, 0);
                    while (__builtin_expect(rc == -EINTR, 0));
                    if (rc >= 0 && __atomic_load_n(&r.o->u.file.fd, __ATOMIC_ACQUIRE) == r.fd) {
                        if (rc == 0) {
                            if (tt_poke(&set->fd_count, (UINT)0)) return wsa_ok(0);
                        } else if (!(pf.revents & (POLLERR | POLLPRI | POLLNVAL))) {
                            bool hit = rs ? ((pf.revents & (POLLIN | POLLHUP)) != 0) : ((pf.revents & POLLOUT) != 0);
                            if (hit && tt_poke(&set->fd_count, (UINT)1)) return wsa_ok(1);
                            if (!hit && tt_poke(&set->fd_count, (UINT)0)) return wsa_ok(0);
                        }
                    }
                }
            }
        }
    }
#endif
    return select_slow(nfds, rs, ws, es, tv);
}
static WINAPI int tt___WSAFDIsSet(SOCKET s, WS_FD_SET *set)
{
    if (!set || !user_readable(set, sizeof set->fd_count)) return 0;
    UINT n = 0;
    tt_read_once(n, &set->fd_count);
    if (!n || n > (SIZE_MAX - offsetof(WS_FD_SET, fd_array)) / sizeof(SOCKET)) return 0;
    const SOCKET *arr = (const SOCKET *)((const char *)set + offsetof(WS_FD_SET, fd_array));
    if (!user_readable(arr, (size_t)n * sizeof(SOCKET))) return 0;
    for (UINT i = 0; i < n; i++) if (arr[i] == s) return 1;
    return 0;
}

#define WP_RDNORM 0x0100
#define WP_RDBAND 0x0200
#define WP_WRNORM 0x0010
#define WP_ERR 0x0001
#define WP_HUP 0x0002
#define WP_NVAL 0x0004
static WINAPI __attribute__((noinline, cold)) int wsapoll_slow(WSAPOLLFD *fds, ULONG n, int timeout)
{
    tt::KeepErrno keep_errno;
    if (not_started()) return SOCKET_ERROR;
    if (!n) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }   /* bug: an empty array slept for the timeout and succeeded */
    if (!fds || (size_t)n > SIZE_MAX / sizeof *fds || !user_writable(fds, sizeof *fds)) return fault();
    if (!user_writable(fds, (size_t)n * sizeof *fds)) return fault();
    pollfd psmall[32]; std::unique_ptr<pollfd[]> pbig;
    bool gsmall[32] = {}; std::unique_ptr<bool[]> gbig;
    uint8_t fsmall[32] = {}; std::unique_ptr<uint8_t[]> fbig; /* bit 1: fresh_idle, bit 2: WP_RDNORM, bit 4: WP_WRNORM */
    pollfd *p = psmall; bool *gone = gsmall; uint8_t *fl = fsmall;
    if (n > 32) {
        size_t tmp_bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(pollfd), &tmp_bytes)) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
        pbig.reset(new (std::nothrow) pollfd[n]);
        gbig.reset(new (std::nothrow) bool[n]());
        fbig.reset(new (std::nothrow) uint8_t[n]());
        if (!pbig || !gbig || !fbig) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
        p = pbig.get(); gone = gbig.get(); fl = fbig.get();
    }
    sref_array refs(n);
    if (!refs.ok()) { set_wsa(WSAENOBUFS); return SOCKET_ERROR; }
    ULONG valid_cnt = 0;
    bool bad_events = false;
    for (ULONG i = 0; i < n; i++) {
        sref &r = refs.p[i];
        short in_ev = fds[i].events;
        /* what can be asked for; POLLPRI and POLLWRBAND are not, the rest only comes back */
        if (fds[i].fd != INVALID_SOCKET && (in_ev & ~(WP_RDNORM | WP_RDBAND | WP_WRNORM))) bad_events = true;
        bool got = fds[i].fd != INVALID_SOCKET && r.get(fds[i].fd);
        p[i].fd = got ? r.fd : -1;
        if (got) valid_cnt++;
        short ev = 0;
        if (in_ev & WP_RDNORM) { ev |= POLLIN; fl[i] |= 2; }
        if (in_ev & WP_RDBAND) ev |= POLLPRI;
        if (in_ev & WP_WRNORM) { ev |= POLLOUT; fl[i] |= 4; }
        if (got && r.s && r.s->type == SOCK_STREAM) {
            int st = __atomic_load_n(&r.s->state, __ATOMIC_ACQUIRE);
            if (st == ST_FRESH) {
                /* Match tt_select: fresh unconnected TCP sockets report no events on Win11 (Linux poll gives immediate POLLHUP|POLLOUT). */
                if (!__atomic_load_n(&r.s->errs[4], __ATOMIC_ACQUIRE)) {
                    fl[i] |= 1;
                    p[i].fd = -1;
                    ev = 0;
                }
            } else if ((st == ST_CONNECTED || st == ST_CONNECTING) && !__atomic_load_n(&r.s->rd_shut, __ATOMIC_ACQUIRE)) {
                ev |= POLLRDHUP;
            }
        }
        p[i].events = ev;
        p[i].revents = 0;
    }
    if (!valid_cnt) {
        for (ULONG i = 0; i < n; i++) fds[i].revents = WP_NVAL;   /* INVALID_SOCKET too (Win11 26100) */
        set_wsa(WSAENOTSOCK);
        return SOCKET_ERROR;
    }
    if (bad_events) {
        for (ULONG i = 0; i < n; i++) fds[i].revents = 0;
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    int64_t timeout_ns = timeout < 0 ? -1 : (int64_t)timeout * 1000000LL;
    int64_t end = 0;
    int r = poll_sockets(p, refs.p, n, timeout_ns, gone, end, &keep_errno.e);
    if (r < 0) return fail();
    r = 0;
    for (ULONG i = 0; i < n; i++) {
        short re = 0, h = p[i].revents;
        bool pre_invalid = (p[i].fd < 0 && !(fl[i] & 1));
        if (pre_invalid) {
            re |= WP_NVAL;   /* also INVALID_SOCKET in a mixed set, not counted (Win11 26100) */
        } else if (gone[i]) {
            re |= WP_NVAL;   /* closed during the poll too (Wine sock.c test_poll) */
        } else {
            tt_sock *s = refs.p[i].s;
            if (s && s->type == SOCK_STREAM) {
                int st = __atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
                if (st == ST_CONNECTING && (h & (POLLOUT | POLLERR | POLLHUP))) {
                    if (finish_connecting(s, (uint32_t)h)) {
                        short err_re = (short)(WP_ERR | WP_HUP | ((fl[i] & 4) ? WP_WRNORM : 0));
                        if (!tt_poke_copy(&fds[i].revents, &err_re, sizeof err_re)) return fault();
                        r++;
                        continue;
                    }
                } else if (st == ST_FRESH && __atomic_load_n(&s->errs[4], __ATOMIC_ACQUIRE)) {
                    short err_re = (short)(WP_ERR | WP_HUP | ((fl[i] & 4) ? WP_WRNORM : 0));
                    if (!tt_poke_copy(&fds[i].revents, &err_re, sizeof err_re)) return fault();
                    r++;
                    continue;
                }
            }
            bool hup = (h & (POLLHUP | POLLRDHUP)) != 0;
            if (h & POLLIN) {
                if (hup && s && s->type == SOCK_STREAM && __atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == ST_CONNECTED) {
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
                    /* Linux keeps POLLPRI set after an inlined OOB byte is read; only report POLLRDNORM if data is queued. */
                    int avail = 0;
                    if ((fl[i] & 2) && !(re & WP_RDNORM) && !ioctl(p[i].fd, FIONREAD, &avail) && avail > 0) re |= WP_RDNORM;
                } else re |= WP_RDBAND;
            }
            if (h & POLLOUT) re |= WP_WRNORM;
            if (h & POLLERR) re |= WP_ERR;
            if (hup) re |= WP_HUP;
            if (s && s->type == SOCK_STREAM && __atomic_load_n(&s->reset_err, __ATOMIC_ACQUIRE)) re |= WP_ERR | WP_HUP;
            if (h & POLLNVAL) re |= WP_NVAL;
        }
        if (!tt_poke_copy(&fds[i].revents, &re, sizeof re)) return fault();
        if (re && !pre_invalid) r++;
    }
    return wsa_ok(r);
}
WINAPI TT_NOSP int tt_ws2::tt_WSAPoll(WSAPOLLFD *fds, ULONG n, int timeout)
{
#if TT_64
    if (__builtin_expect(__atomic_load_n(&wsa_started, __ATOMIC_RELAXED) > 0 && !in_blocking.get() &&
                         n == 1 && timeout == 0 && fds != nullptr, 1)) {
        void *sp = nullptr;
        uint16_t in_ev_u = 0;
        if (__builtin_expect(tt_peek_ptr(&fds[0].fd, &sp) && tt_peek_u16(&fds[0].events, &in_ev_u), 1)) {
            SOCKET sh = (SOCKET)sp;
            short in_ev = (short)in_ev_u;
            if (__builtin_expect(sh != INVALID_SOCKET && (in_ev & ~(WP_RDNORM | WP_RDBAND | WP_WRNORM)) == 0, 1)) {
                sref_fast r;
                if (r.acquire(sh) && ws2_write_ok(fds, sizeof *fds) &&
                    r.s->type == SOCK_STREAM &&
                    __atomic_load_n(&r.s->state, __ATOMIC_ACQUIRE) == ST_CONNECTED &&
                    !__atomic_load_n(&r.s->rd_shut, __ATOMIC_ACQUIRE) &&
                    !__atomic_load_n(&r.s->oob_q_len, __ATOMIC_ACQUIRE) &&
                    !__atomic_load_n(&r.s->reset_err, __ATOMIC_ACQUIRE) &&
                    __atomic_load_n(&r.s->deferred_fd, __ATOMIC_ACQUIRE) < 0 &&
                    g_deferred_overflow.load(std::memory_order_acquire) == 0) {
                    short ev = POLLRDHUP;
                    if (in_ev & WP_RDNORM) ev |= POLLIN;
                    if (in_ev & WP_RDBAND) ev |= POLLPRI;
                    if (in_ev & WP_WRNORM) ev |= POLLOUT;
                    pollfd pf = { r.fd, ev, 0 };
                    long rc;
                    do rc = ws2_sys6(SYS_poll, (long)&pf, 1, 0, 0, 0, 0);
                    while (__builtin_expect(rc == -EINTR, 0));
                    if (rc >= 0 && __atomic_load_n(&r.o->u.file.fd, __ATOMIC_ACQUIRE) == r.fd) {
                        if (rc == 0) {
                            if (ws2_poke_u16(&fds[0].revents, 0)) return wsa_ok(0);
                        } else if (!(pf.revents & (POLLHUP | POLLRDHUP | POLLERR | POLLPRI | POLLNVAL))) {
                            uint16_t re = 0;
                            if (pf.revents & POLLIN) re |= WP_RDNORM;
                            if (pf.revents & POLLOUT) re |= WP_WRNORM;
                            if (ws2_poke_u16(&fds[0].revents, re)) return wsa_ok(re ? 1 : 0);
                        }
                    }
                }
            }
        }
    }
#endif
    return wsapoll_slow(fds, n, timeout);
}

/* ------------------------------------------------------------------ WSASend/WSARecv */

/* a WSABUF array as host iovecs: up to 16 on the stack, so a send or receive allocates nothing
 * (bug: every WSASend/WSARecv(From) built a std::vector; a huge count aborted the process) */
struct iov_list {
    iovec small[16]; std::unique_ptr<iovec[]> big; iovec *p = small; DWORD n = 0;   /* n: the entries filled (use it, not the caller's count again) */
    bool set(const tt_sock *s, const WSABUF *b, DWORD count)
    {
        if (!bufs_ok(b, count, s)) return false;
        if (count > 16) {
            big.reset(new (std::nothrow) iovec[count]);
            if (!big) { set_wsa(WSAENOBUFS); return false; }
            p = big.get();
        }
        for (DWORD i = 0; i < count; i++) p[i] = { b[i].buf, b[i].len };
        n = count;
        return true;
    }
};
/* a source-address buffer smaller than an address of the family fails with WSAEFAULT before anything
 * is received (bug: a negative length copied the whole address over the caller's memory). Stream
 * sockets ignore from and fromlen, as on Windows (bug: a TCP recvfrom with fromlen 0 failed). */
static bool from_ok(const tt_sock *s, void *from, int *fromlen)
{
    if (!from || s->type == SOCK_STREAM) return true;
    int need = s->family == AF_INET6 ? 28 : s->family == AF_INET ? 16 : 2;
    if (fromlen && user_writable(fromlen, sizeof *fromlen) && *fromlen >= need && user_writable(from, (size_t)*fromlen)) return true;
    set_wsa(WSAEFAULT);
    return false;
}

static __thread unsigned wsa_send_trace_n;
static __attribute__((noinline, cold)) void trace_wsa_send(SOCKET h, int fd, DWORD n, size_t total, WSAOV *ov, int rc,
                                                     bool sent_known, DWORD sent_val, int wsa, const uint8_t *head, size_t head_n)
{
    int e = errno;
    if (!::tt_trace_budget(&wsa_send_trace_n, "WSASend")) { errno = e; return; }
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

static inline __attribute__((always_inline)) int wsa_send_to(SOCKET h, WSABUF *bufs, DWORD n, DWORD *sent, DWORD flags, const void *to, int tolen, WSAOV *ov, void *cb, const bool dbg_send, sref_fast *rf)
{
    sref r; if (!sref_take(r, h, rf)) return SOCKET_ERROR;
    if ((!ov && !sent) || (sent && !user_writable(sent, sizeof *sent))) return fault();
    if (ov && cb && r.o->port) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (__atomic_load_n(&r.s->wr_shut, __ATOMIC_ACQUIRE)) { set_wsa(WSAESHUTDOWN); return SOCKET_ERROR; }
    sockaddr_storage ss; socklen_t tl = 0;
    if (to && tolen) { tl = addr_in(to, tolen, &ss); if (!tl) return fault(); }
    /* Snapshot buffer totals and stream prefix before submit/send: overlapped buffers may be freed by another thread once submitted. */
    size_t dbg_total = 0;
    uint8_t dbg_head[8] = {};
    size_t dbg_head_n = 0;
    if (dbg_send && bufs && n && n <= 1024) {
        size_t bufs_sz = (size_t)n * sizeof(WSABUF);
        if (user_readable(bufs, bufs_sz)) {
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
    if (__builtin_expect(!n || !bufs, 0)) { set_wsa(send_connected(r.s, r.fd, tl) ? WSAEINVAL : WSAENOTCONN); return SOCKET_ERROR; }   /* (Win11 26100 sweep162 arrays) */
    if (ov && !r.s->sync_io) {
        DWORD local_sent = 0;
        int rc = submit_send_ov(r.o.get(), r.s, bufs, n, (int)(flags & 1), tl ? &ss : nullptr, tl, nullptr, 0, ov, cb, sent ? sent : &local_sent);
        /* Never dereference caller's *sent after submit()/finish(): an IOCP worker may have freed it. */
        if (dbg_send) trace_wsa_send(h, r.fd, n, dbg_total, ov, rc, !(rc == 0 && sent), (rc == 0 && !sent) ? local_sent : 0, rc == 0 ? 0 : wsa_error, dbg_head, dbg_head_n);
        return wsa_ok(rc);
    }
    if (ov && !user_writable(ov, sizeof *ov)) return fault();
    iov_list v;
    if (!v.set(r.s, bufs, n)) {
        if (!send_connected(r.s, r.fd, tl)) set_wsa(WSAENOTCONN);   /* the connection is checked before the array (Win11 26100) */
        if (dbg_send) trace_wsa_send(h, r.fd, n, dbg_total, ov, SOCKET_ERROR, true, 0, wsa_error, dbg_head, dbg_head_n);
        return SOCKET_ERROR;
    }
    ssize_t k = do_sendmsg(r, v.p, (int)n, tl ? (sockaddr *)&ss : nullptr, tl, (int)flags, nullptr, true, ov != nullptr);
    if (k < 0) {
        int rc = fail();
        if (dbg_send) trace_wsa_send(h, r.fd, n, dbg_total, ov, rc, true, 0, wsa_error, dbg_head, dbg_head_n);
        return rc;
    }
    if (sent) {
        DWORD d = (DWORD)k;
        if (!tt_poke_copy(sent, &d, sizeof d)) {
            if (dbg_send) trace_wsa_send(h, r.fd, n, dbg_total, ov, SOCKET_ERROR, true, d, WSAEFAULT, dbg_head, dbg_head_n);
            return fault();
        }
    }
    if (ov) complete_sync_ov(r.o.get(), ov, cb, 0, (DWORD)k);
    if (dbg_send) trace_wsa_send(h, r.fd, n, dbg_total, ov, 0, true, (DWORD)k, 0, dbg_head, dbg_head_n);
    return wsa_ok(0);
}
static __thread unsigned wsa_send_refill_probe;
/* Once USED_UP (0x80000000) is set, avoid per-call clock_gettime; check the 10 s refill every 1024 sends. */
static bool wsa_send_trace_due(bool already_tripped)
{
    const unsigned n = __atomic_load_n(&wsa_send_trace_n, __ATOMIC_RELAXED);
    if (!(n & 0x80000000u)) return n <= 200;
    if (!already_tripped && (++wsa_send_refill_probe & 1023u) != 0) return false;
    timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
    return ((((unsigned)ts.tv_sec - n) & ~0x80000000u) >= 10);
}
static TT_COLD_FN int traced_WSASendTo(SOCKET h, WSABUF *bufs, DWORD n, DWORD *sent, DWORD flags, const void *to, int tolen, WSAOV *ov, void *cb, sref_fast *rf, bool refill_due)
{ return wsa_send_to(h, bufs, n, sent, flags, to, tolen, ov, cb, wsa_send_trace_due(refill_due), rf); }
static WINAPI __attribute__((noinline, cold)) int wsa_sendto_slow(SOCKET h, WSABUF *bufs, DWORD n, DWORD *sent, DWORD flags, const void *to, int tolen, WSAOV *ov, void *cb, sref_fast *rf, bool refill_due = false)
{ return __builtin_expect(tt_debug >= 2, 0) ? traced_WSASendTo(h, bufs, n, sent, flags, to, tolen, ov, cb, rf, refill_due) : wsa_send_to(h, bufs, n, sent, flags, to, tolen, ov, cb, false, rf); }
static WINAPI TT_NOSP int tt_WSASendTo(SOCKET h, WSABUF *bufs, DWORD n, DWORD *sent, DWORD flags, const void *to, int tolen, WSAOV *ov, void *cb)
{
#if TT_64
    bool refill_due = false;
    if (__builtin_expect(ov == nullptr && n == 1 && bufs != nullptr && sent != nullptr && flags == 0 &&
                         (tt_debug < 2 || ((__atomic_load_n(&wsa_send_trace_n, __ATOMIC_RELAXED) & 0x80000000u) != 0 &&
                                           !(refill_due = ((++wsa_send_refill_probe & 1023u) == 0)))), 1)) {
        sref_fast r;
        if (__builtin_expect(r.acquire(h), 1)) {
            uint32_t blen = 0;
            void *bptr = nullptr;
            if (__builtin_expect(tt_peek_u32(&bufs[0].len, &blen) && tt_peek_ptr(&bufs[0].buf, &bptr) &&
                                 blen > 0 && ws2_write_ok(sent, sizeof *sent), 1)) {
                int err = 0;
                if (r.s->type == SOCK_STREAM && (!to || !tolen)) {
                    long k = ws2_stream_send_fast(r.s, r.fd, (const char *)bptr, (size_t)blen, &err);
                    if (__builtin_expect(k == (long)blen, 1)) {
                        if (__builtin_expect(tt_poke(sent, (DWORD)k), 1)) return wsa_ok(0);
                        wsa_error = WSAEFAULT; tt_set_last_error(WSAEFAULT); return SOCKET_ERROR;
                    }
                    if (__builtin_expect(k > 0, 0))
                        return stream_send_partial_slow(&r, (const char *)bptr, (size_t)blen, (size_t)k, sent);
                    if (__builtin_expect(k == -2, 0)) return stream_send_err_slow(r.s, r.fd, err);
                } else if (r.s->type == SOCK_DGRAM) {
                    long k = ws2_udp_send_fast(r.s, r.fd, (const char *)bptr, (size_t)blen, to, tolen, &err);
                    if (__builtin_expect(k >= 0, 1)) {
                        if (__builtin_expect(tt_poke(sent, (DWORD)k), 1)) return wsa_ok(0);
                        wsa_error = WSAEFAULT; tt_set_last_error(WSAEFAULT); return SOCKET_ERROR;
                    }
                    if (__builtin_expect(k == -2, 0)) return udp_send_fail_slow(err);
                }
            }
            return wsa_sendto_slow(h, bufs, n, sent, flags, to, tolen, ov, cb, &r);
        }
    }
    return wsa_sendto_slow(h, bufs, n, sent, flags, to, tolen, ov, cb, nullptr, refill_due);
#else
    return wsa_sendto_slow(h, bufs, n, sent, flags, to, tolen, ov, cb, nullptr, false);
#endif
}
static WINAPI TT_NOSP int tt_WSASend(SOCKET h, WSABUF *bufs, DWORD n, DWORD *sent, DWORD flags, WSAOV *ov, void *cb)
{ return tt_WSASendTo(h, bufs, n, sent, flags, nullptr, 0, ov, cb); }
static TT_COLD_FN void trace_wsa_recv(SOCKET h, int fd, DWORD n, ssize_t k)
{
    static unsigned wsa_recv_n[64];
    int e = errno;
    if ((tt_debug >= 3 || k >= 0 || e != EAGAIN) &&
        ::tt_trace_budget(&wsa_recv_n[k < 0 ? (unsigned)e % 64 : 0], "WSARecv"))
        TT_TRACE("WSARecv/WSARecvFrom(%p fd %d, %u bufs) -> %zd%s%s\n", (void *)h, fd, (unsigned)n, k, k < 0 ? " " : "", k < 0 ? strerror(e) : "");
    errno = e;
}
static int wsa_recv_from_impl(SOCKET h, WSABUF *bufs, DWORD n, DWORD *recvd, DWORD *flags, void *from, int *fromlen, WSAOV *ov, void *cb, bool is_from, sref_fast *rf)
{
    sref r; if (!sref_take(r, h, rf)) return SOCKET_ERROR;
    if ((!ov && !recvd) || (recvd && !user_writable(recvd, sizeof *recvd))) return fault();
    if (!flags || !user_writable(flags, sizeof *flags)) return fault();
    if (ov && cb && r.o->port) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    int hf = host_rflags((int)*flags);
    if (!from_ok(r.s, from, fromlen)) return SOCKET_ERROR;
    int refused = recv_refused(r.s, r.fd, h);
    bool unconn_stream = (r.s->type == SOCK_STREAM && !send_connected(r.s, r.fd, 0));
    /* the OVERLAPPED of a call that fails for the socket's state stays at STATUS_PENDING (sweep117, sweep118 sockread.*.WSARecv.overlapped) */
    if (__builtin_expect(ov && (refused || unconn_stream), 0))
        tt_poke(&ov->Internal, (ULONG_PTR)S_PENDING);
    if (refused) { set_wsa(refused); return SOCKET_ERROR; }
    /* Win11 26100 sweep162 arrays: unconnected stream fails before buffer-array checks (WSARecv: WSAENOTCONN, WSARecvFrom: WSAEINVAL) */
    if (unconn_stream) { set_wsa(is_from ? WSAEINVAL : WSAENOTCONN); return SOCKET_ERROR; }
    if (n > UINT32_MAX / sizeof(WSABUF)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (!n || !bufs) {
        if (!(is_from && r.s->type == SOCK_DGRAM)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
        bufs = nullptr; n = 0;   /* Win11 26100 sweep162: WSARecvFrom on bound UDP treats NULL/0 as 0-byte receive */
    }
    if (r.s->type == SOCK_STREAM) from = nullptr, fromlen = nullptr;   /* ignored, left untouched */
    if (ov && !r.s->sync_io)
        return wsa_ok(submit_recv_ov(r.o.get(), r.s, bufs, n, hf, from, fromlen, nullptr, ov, cb, recvd, flags));
    if (ov && !user_writable(ov, sizeof *ov)) return fault();
    iov_list v; if (!v.set(r.s, bufs, n)) return SOCKET_ERROR;
    sockaddr_storage ss;
    msghdr m = {};
    bool waitall = ((*flags & 8u) != 0) && !(*flags & 3u) && r.s->type == SOCK_STREAM && (!r.s->nonblock || ov != nullptr);
    size_t want = 0;
    for (DWORD i = 0; i < n; i++) want += v.p[i].iov_len;
    size_t got = 0, idx = 0, off = 0;
    ssize_t k = 0;
    bool late = false;
    for (;;) {
        iovec head_saved{};
        bool patched = false;
        if (off) {
            head_saved = v.p[idx];
            v.p[idx].iov_base = (char *)v.p[idx].iov_base + off;
            v.p[idx].iov_len -= off;
            patched = true;
        }
        memset(&m, 0, sizeof m);
        m.msg_iov = n ? v.p + idx : nullptr; m.msg_iovlen = n ? (size_t)n - idx : 0;
        if (from) { m.msg_name = &ss; m.msg_namelen = sizeof ss; }
        k = do_recvmsg(r, &m, hf, true, ov != nullptr);
        if (patched) v.p[idx] = head_saved;
        if (k < 0) { if (got) k = (ssize_t)waitall_count(r, got, late); break; }
        got += (size_t)k;
        if (!waitall || !k || got >= want) { k = (ssize_t)got; break; }
        late = r.until != 0;
        size_t adv = (size_t)k;
        while (idx < n && adv >= v.p[idx].iov_len - off) {
            adv -= v.p[idx].iov_len - off;
            off = 0;
            idx++;
        }
        off += adv;
    }
    if (__builtin_expect(tt_debug > 1, 0)) trace_wsa_recv(h, r.fd, n, k);
    if (k < 0) {
        int e = errno;
        if (e == ETIMEDOUT && r.until) {
            DWORD z = 0;
            if (!tt_poke_copy(flags, &z, sizeof z)) return fault();   /* (sweep216 waitall.WSARecv.MSG_WAITALL.nothing) */
        }
        errno = e;
        return fail();
    }
    if (from && fromlen && m.msg_namelen) addr_out(&ss, m.msg_namelen, from, fromlen);
    if (recvd) {
        DWORD d = (DWORD)k;
        if (!tt_poke_copy(recvd, &d, sizeof d)) return fault();
    }
    bool trunc = (m.msg_flags & MSG_TRUNC) && r.s->type != SOCK_STREAM;
    if (flags) {
        DWORD wf = trunc ? 0x8000u : 0u; /* MSG_PARTIAL */
        if (!tt_poke_copy(flags, &wf, sizeof wf)) return fault();
    }
    if (ov) complete_sync_ov(r.o.get(), ov, cb, trunc ? S_BUFFER_OVERFLOW : 0, (DWORD)k);
    if (trunc) { set_wsa(WSAEMSGSIZE); return SOCKET_ERROR; }
    return wsa_ok(0);
}
static WINAPI __attribute__((noinline, cold)) int wsa_recv_from_slow(SOCKET h, WSABUF *bufs, DWORD n, DWORD *recvd, DWORD *flags, void *from, int *fromlen, WSAOV *ov, void *cb, bool is_from, sref_fast *rf)
{ return wsa_recv_from_impl(h, bufs, n, recvd, flags, from, fromlen, ov, cb, is_from, rf); }
template <bool IS_FROM>
static inline __attribute__((always_inline)) int wsa_recv_fast_entry(SOCKET h, WSABUF *bufs, DWORD n, DWORD *recvd, DWORD *flags, void *from, int *fromlen, WSAOV *ov, void *cb)
{
#if TT_64
    if (__builtin_expect(tt_debug <= 1 && ov == nullptr && n == 1 && bufs != nullptr && recvd != nullptr && flags != nullptr, 1)) {
        sref_fast r;
        if (__builtin_expect(r.acquire(h), 1)) {
            uint32_t in_f = 1, blen = 0;
            void *bptr = nullptr;
            if (__builtin_expect(tt_peek_u32(flags, &in_f) && in_f == 0 &&
                                 tt_peek_u32(&bufs[0].len, &blen) && tt_peek_ptr(&bufs[0].buf, &bptr) &&
                                 blen > 0 && ws2_write_ok(recvd, sizeof *recvd) && ws2_write_ok(flags, sizeof *flags), 1)) {
                int err = 0;
                if (r.s->type == SOCK_STREAM) {
                    long k = ws2_stream_recv_fast(r.s, r.fd, (char *)bptr, (size_t)blen, &err);
                    if (__builtin_expect(k > 0, 1)) {
                        if (__builtin_expect(tt_poke(recvd, (DWORD)k) && tt_poke(flags, (DWORD)0), 1)) return wsa_ok(0);
                        wsa_error = WSAEFAULT; tt_set_last_error(WSAEFAULT); return SOCKET_ERROR;
                    }
                    if (__builtin_expect(k == -2, 0)) return stream_recv_err_slow(r.s, err);
                } else if (r.s->type == SOCK_DGRAM) {
                    bool trunc = false;
                    long k = ws2_udp_recv_fast(h, r.s, r.fd, (char *)bptr, (size_t)blen,
                                               IS_FROM ? from : nullptr, IS_FROM ? fromlen : nullptr, &trunc, &err);
                    if (__builtin_expect(k >= 0, 1)) {
                        DWORD out_f = trunc ? 0x8000u : 0u;
                        if (__builtin_expect(!tt_poke(recvd, (DWORD)k) || !tt_poke(flags, out_f), 0)) {
                            wsa_error = WSAEFAULT; tt_set_last_error(WSAEFAULT); return SOCKET_ERROR;
                        }
                        return __builtin_expect(trunc, 0) ? udp_trunc_slow() : wsa_ok(0);
                    }
                    if (__builtin_expect(k == -2, 0)) {
                        int rc = udp_recv_err_slow(r.s, r.fd, err);
                        if (rc == SOCKET_ERROR) return SOCKET_ERROR;
                    }
                }
            }
            return wsa_recv_from_slow(h, bufs, n, recvd, flags, IS_FROM ? from : nullptr, IS_FROM ? fromlen : nullptr, ov, cb, IS_FROM, &r);
        }
    }
#endif
    return wsa_recv_from_slow(h, bufs, n, recvd, flags, IS_FROM ? from : nullptr, IS_FROM ? fromlen : nullptr, ov, cb, IS_FROM, nullptr);
}
static WINAPI TT_NOSP int tt_WSARecvFrom(SOCKET h, WSABUF *bufs, DWORD n, DWORD *recvd, DWORD *flags, void *from, int *fromlen, WSAOV *ov, void *cb)
{ return wsa_recv_fast_entry<true>(h, bufs, n, recvd, flags, from, fromlen, ov, cb); }
static WINAPI TT_NOSP int tt_WSARecv(SOCKET h, WSABUF *bufs, DWORD n, DWORD *recvd, DWORD *flags, WSAOV *ov, void *cb)
{ return wsa_recv_fast_entry<false>(h, bufs, n, recvd, flags, nullptr, nullptr, ov, cb); }

static inline __attribute__((always_inline)) bool wsa_ov_readable_fast(const void *p, size_t n)
{
    if (__builtin_expect(!p, 0)) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (__builtin_expect(last < a, 0)) return false;
    uint8_t b;
    if (__builtin_expect(!tt_peek_u8((const void *)a, &b), 0)) return false;
    uintptr_t next = (a | 4095u) + 1u;
    if (__builtin_expect(next <= last && next > a, 0))
        if (!tt_peek_u8((const void *)next, &b)) return false;
    return true;
}
static inline __attribute__((always_inline)) bool wsa_ov_writable_fast(void *p, size_t n)
{
    if (__builtin_expect(!p, 0)) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (__builtin_expect(last < a, 0)) return false;
    if (__builtin_expect(!tt_touch_write_byte((void *)a), 0)) return false;
    uintptr_t next = (a | 4095u) + 1u;
    if (__builtin_expect(next <= last && next > a, 0))
        if (!tt_touch_write_byte((void *)next)) return false;
    return true;
}
static WINAPI __attribute__((noinline, cold)) int wsa_msg_err_cold(int e)
{
    set_wsa(e);
    return SOCKET_ERROR;
}
/* WSARecvMsg: the datagram, its source and the control messages the options asked for (IP_PKTINFO,
 * IP_RECVTOS/ECN, IP_RECVTTL, their IPv6 forms, UDP coalescing); MSG_CTRUNC/MSG_TRUNC/MSG_BCAST/
 * MSG_MCAST in dwFlags (bug: Control.len was always 0) */
static __attribute__((noinline)) int wsa_recvmsg_sync(sref &r, WSAMSG_ *m, WSAMSG_ &ms, int hf, void *name, DWORD *recvd, WSAOV *ov, void *cb)
{
    if (ov && !user_writable(ov, sizeof *ov)) return fault();
    /* (the WSAMSG is program memory another thread may change: snapshotted once by caller into ms) */
    iov_list v; if (!v.set(r.s, ms.lpBuffers, ms.dwBufferCount)) return SOCKET_ERROR;
    sockaddr_storage ss; alignas(16) char cbuf[512];
    msghdr hm = {}; hm.msg_iov = v.n ? v.p : nullptr; hm.msg_iovlen = v.n;
    if (name) { hm.msg_name = &ss; hm.msg_namelen = sizeof ss; }
    hm.msg_control = cbuf; hm.msg_controllen = sizeof cbuf;
    ssize_t k = do_recvmsg(r, &hm, hf, true, ov != nullptr);
    if (k < 0) return fail();
    if (name && hm.msg_namelen) {
        int nl = ms.namelen;
        addr_out(&ss, hm.msg_namelen, name, &nl);
        if (!tt_poke_copy(&m->namelen, &nl, sizeof nl)) return fault();
    }
    bool trunc = (hm.msg_flags & MSG_TRUNC) && r.s->type != SOCK_STREAM;
    ULONG wf = ctl_to_win(r.s, &hm, &ms) | (trunc ? WMSG_TRUNC : 0);
    if (!tt_poke_copy(&m->Control.len, &ms.Control.len, sizeof ms.Control.len)) return fault();
    if (!tt_poke_copy(&m->dwFlags, &wf, sizeof wf)) return fault();
    if (recvd) {
        DWORD d = (DWORD)k;
        if (!tt_poke_copy(recvd, &d, sizeof d)) return fault();
    }
    bool ctrunc = (wf & WMSG_CTRUNC) != 0;
    if (ov) complete_sync_ov(r.o.get(), ov, cb, (trunc || ctrunc) ? S_BUFFER_OVERFLOW : 0, (DWORD)k);
    if (trunc || ctrunc) { set_wsa(WSAEMSGSIZE); return SOCKET_ERROR; }   /* Windows: also for control data that did not fit */
    return wsa_ok(0);
}
static WINAPI __attribute__((noinline)) int wsa_recvmsg_body(SOCKET h, WSAMSG_ *m, DWORD *recvd, WSAOV *ov, void *cb)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (r.s->type == SOCK_STREAM) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }   /* datagram and raw sockets only (Win11 26100) */
    if ((!ov && !recvd) || (recvd && !user_writable(recvd, sizeof *recvd))) return fault();
    if (ov && cb && r.o->port) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (int e = recv_refused(r.s, r.fd, h)) { set_wsa(e); return SOCKET_ERROR; }
    WSAMSG_ ms;
    if (!tt_peek_copy(&ms, m, sizeof ms)) return fault();
    if (ms.name && (ms.namelen < 0 || !from_ok(r.s, ms.name, &ms.namelen))) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (ms.Control.len && (!ms.Control.buf || !user_writable(ms.Control.buf, ms.Control.len))) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    void *name = r.s->type == SOCK_STREAM ? nullptr : ms.name;   /* stream sockets ignore name, like WSARecvFrom */
    int *namelen = name ? &m->namelen : nullptr;
    int hf = host_rflags((int)ms.dwFlags);
    if (ms.dwBufferCount > UINT32_MAX / sizeof(WSABUF)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (!ms.dwBufferCount || !ms.lpBuffers) { ms.lpBuffers = nullptr; ms.dwBufferCount = 0; }   /* Win11 26100 sweep162: 0-byte datagram receive */
    if (ov && !r.s->sync_io)
        return wsa_ok(submit_recv_ov(r.o.get(), r.s, ms.lpBuffers, ms.dwBufferCount, hf, name, namelen, m, ov, cb, recvd));
    return wsa_recvmsg_sync(r, m, ms, hf, name, recvd, ov, cb);
}
WINAPI TT_NOSP int tt_ws2::tt_WSARecvMsg(SOCKET h, WSAMSG_ *m, DWORD *recvd, WSAOV *ov, void *cb)
{
    if (__builtin_expect(!m || !wsa_ov_writable_fast(m, sizeof *m), 0)) return wsa_msg_err_cold(WSAEFAULT);
    return wsa_recvmsg_body(h, m, recvd, ov, cb);
}
/* WSASendMsg: with control messages (IP_PKTINFO/IPV6_PKTINFO pick the source, IP_ECN/IP_TOS,
 * IPV6_TCLASS, UDP_SEND_MSG_SIZE segmentation) */
static __attribute__((noinline, cold)) int wsa_sendmsg_autobind_fault(sref &r)
{
    /* Windows auto-binds an unbound datagram socket before validating lpNumberOfBytesSent. */
    if (r.s->type == SOCK_DGRAM && unbound(r.s, r.fd)) {
        sockaddr_storage any = {}; any.ss_family = (sa_family_t)r.s->family;
        if (!bind(r.fd, (sockaddr *)&any, r.s->family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in)))
            mark_bound(r.s, r.fd);
    }
    return fault();
}
static __attribute__((noinline)) int wsa_sendmsg_sync(sref &r, const WSAMSG_ &ms, DWORD flags, DWORD *sent, WSAOV *ov, void *cb,
                                                      const sockaddr_storage *ss, socklen_t tl, const char *ctl_data, size_t ctl_len)
{
    if (ov && !user_writable(ov, sizeof *ov)) return fault();
    iov_list v; if (!v.set(r.s, ms.lpBuffers, ms.dwBufferCount)) return SOCKET_ERROR;
    ssize_t k = do_sendmsg_raw(r, v.p, (int)v.n, tl ? (const sockaddr *)ss : nullptr, tl, (int)flags, ctl_data, ctl_len, true, ov != nullptr);
    if (k < 0) return fail();
    if (sent) {
        DWORD d = (DWORD)k;
        if (!tt_poke_copy(sent, &d, sizeof d)) return fault();
    }
    if (ov) complete_sync_ov(r.o.get(), ov, cb, 0, (DWORD)k);
    return wsa_ok(0);
}
static __attribute__((noinline)) int wsa_sendmsg_ctl(sref &r, WSAMSG_ &ms, DWORD flags, DWORD *sent, WSAOV *ov, void *cb)
{
    alignas(16) char ctl_stk[256];
    std::vector<char> ctl_heap;
    const char *ctl_data = nullptr; size_t ctl_len = 0;
    if (!ms.Control.buf || !user_readable(ms.Control.buf, ms.Control.len)) return fault();
    if (!ctl_from_win_buf(&ms, ctl_stk, sizeof ctl_stk, ctl_heap, &ctl_data, &ctl_len)) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    sockaddr_storage ss; socklen_t tl = 0;
    if (ms.name && ms.namelen) { tl = addr_in(ms.name, ms.namelen, &ss); if (!tl) return fault(); }
    if (!ms.dwBufferCount || !ms.lpBuffers) { set_wsa(send_connected(r.s, r.fd, tl) ? WSAEINVAL : WSAENOTCONN); return SOCKET_ERROR; }   /* Win11 26100 sweep162 arrays */
    if (ov && !r.s->sync_io)
        return wsa_ok(submit_send_ov(r.o.get(), r.s, ms.lpBuffers, ms.dwBufferCount, (int)(flags & 1), tl ? &ss : nullptr, tl, ctl_data, ctl_len, ov, cb, sent));
    return wsa_sendmsg_sync(r, ms, flags, sent, ov, cb, &ss, tl, ctl_data, ctl_len);
}
static WINAPI __attribute__((noinline)) int wsa_sendmsg_body(SOCKET h, WSAMSG_ *m, DWORD flags, DWORD *sent, WSAOV *ov, void *cb)
{
    sref r; if (!r.get(h)) return SOCKET_ERROR;
    if (r.s->type == SOCK_STREAM) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (ov && cb && r.o->port) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (__atomic_load_n(&r.s->wr_shut, __ATOMIC_ACQUIRE)) { set_wsa(WSAESHUTDOWN); return SOCKET_ERROR; }
    flags &= ~1u;   /* MSG_OOB means nothing without a stream: Windows sends the datagram (the host fails it) */
    if (!ov && (!sent || !user_writable(sent, sizeof *sent))) return wsa_sendmsg_autobind_fault(r);
    if (sent && !user_writable(sent, sizeof *sent)) return fault();
    WSAMSG_ ms;
    if (!tt_peek_copy(&ms, m, sizeof ms)) return fault();
    if (ms.Control.len) return wsa_sendmsg_ctl(r, ms, flags, sent, ov, cb);
    sockaddr_storage ss; socklen_t tl = 0;
    if (ms.name && ms.namelen) { tl = addr_in(ms.name, ms.namelen, &ss); if (!tl) return fault(); }
    if (!ms.dwBufferCount || !ms.lpBuffers) { set_wsa(send_connected(r.s, r.fd, tl) ? WSAEINVAL : WSAENOTCONN); return SOCKET_ERROR; }   /* Win11 26100 sweep162 arrays */
    if (ov && !r.s->sync_io)
        return wsa_ok(submit_send_ov(r.o.get(), r.s, ms.lpBuffers, ms.dwBufferCount, (int)(flags & 1), tl ? &ss : nullptr, tl, nullptr, 0, ov, cb, sent));
    return wsa_sendmsg_sync(r, ms, flags, sent, ov, cb, &ss, tl, nullptr, 0);
}
WINAPI TT_NOSP int tt_ws2::tt_WSASendMsg(SOCKET h, WSAMSG_ *m, DWORD flags, DWORD *sent, WSAOV *ov, void *cb)
{
    if (__builtin_expect(__atomic_load_n(&wsa_started, __ATOMIC_RELAXED) <= 0, 0)) return wsa_msg_err_cold(WSANOTINITIALISED);
    if (__builtin_expect(!m || !wsa_ov_readable_fast(m, sizeof *m), 0)) return wsa_msg_err_cold(WSAEFAULT);
    return wsa_sendmsg_body(h, m, flags, sent, ov, cb);
}
static WINAPI __attribute__((noinline, cold)) BOOL wsa_ov_err_cold(int e)
{
    set_wsa(e);
    return FALSE;
}
static WINAPI __attribute__((noinline, cold)) BOOL wsa_ov_status_cold(DWORD st, DWORD *flags)
{
    if ((LONG)st >= 0) {
        DWORD z = 0;
        if (flags && !tt_poke_copy(flags, &z, sizeof z)) { set_wsa(WSAEFAULT); return FALSE; }
        set_wsa(st == S_PENDING ? WSA_IO_PENDING : status_wsa(st));
        return TRUE;
    }   /* other success codes succeed, with their error set (Windows 10 1809+) */
    set_wsa(st == S_PENDING ? WSA_IO_PENDING : status_wsa(st));
    return FALSE;
}
static WINAPI __attribute__((noinline, cold)) BOOL wsa_ov_wait_cold(WSAOV *ov, DWORD *bytes, DWORD *flags)
{
    if (!tt_ov_wait_event(ov)) tt_ov_wait_sync(ov);
    uint32_t st = 0, b = 0;
    if (!tt_peek_u32(&ov->Internal, &st)) return wsa_ov_err_cold(WSAEFAULT);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);   /* still pending after the event: a success code, reported below */
    if (!tt_peek_u32(&ov->InternalHigh, &b)) return wsa_ov_err_cold(WSAEFAULT);
    if (!tt_poke_copy(bytes, &b, sizeof b)) return wsa_ov_err_cold(WSAEFAULT);
    if (!st) {
        DWORD z = 0;
        if (flags && !tt_poke_copy(flags, &z, sizeof z)) return wsa_ov_err_cold(WSAEFAULT);
        return TRUE;
    }
    return wsa_ov_status_cold(st, flags);
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_WSAGetOverlappedResult(SOCKET h, WSAOV *ov, DWORD *bytes, BOOL wait, DWORD *flags)
{
    if (__builtin_expect(__atomic_load_n(&wsa_started, __ATOMIC_RELAXED) <= 0, 0)) return wsa_ov_err_cold(WSANOTINITIALISED);
    /* bug: any handle value was accepted. Only handles registered in Winsock's handle table are valid
     * (raw DuplicateHandle duplicates are NOT registered -> WSAENOTSOCK on Win11). Bit 4 is set exclusively
     * on live Winsock TT_OBJ_FILE handles and cleared on CloseHandle (zero o->refs RMW on poll). */
    if (__builtin_expect((tt_handle_get_internal_flags_ms((HANDLE)h) & 4u) == 0, 0)) return wsa_ov_err_cold(WSAENOTSOCK);
    if (__builtin_expect(!wsa_ov_readable_fast(ov, sizeof *ov) || !wsa_ov_writable_fast(bytes, sizeof *bytes) ||
                         (flags && !wsa_ov_writable_fast(flags, sizeof *flags)), 0)) return wsa_ov_err_cold(WSAEFAULT);   /* only read here: the reactor may be storing the result */
    ULONG_PTR cur = __atomic_load_n(&ov->Internal, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur == S_PENDING, 0)) {
        if (!wait) return wsa_ov_err_cold(WSA_IO_INCOMPLETE);
        return wsa_ov_wait_cold(ov, bytes, flags);
    }
    *bytes = (DWORD)ov->InternalHigh;
    DWORD st = (DWORD)cur;
    if (__builtin_expect(!st, 1)) { if (flags) *flags = 0; return TRUE; }
    return wsa_ov_status_cold(st, flags);
}

TT_EXPORTS("ws2_32", ws2_32_sock, TT_X(socket), TT_X(WSASocketW), TT_X(WSASocketA), TT_X(closesocket), TT_X(shutdown), TT_X(bind), TT_X(listen),
    TT_X(accept), TT_X(WSAAccept), TT_X(connect), TT_X(WSAConnect), TT_X(send), TT_X(recv), TT_X(sendto), TT_X(recvfrom), TT_X(getsockname),
    TT_X(getpeername), TT_X(setsockopt), TT_X(getsockopt), TT_X(ioctlsocket), TT_X(select), TT_X(__WSAFDIsSet), TT_X(WSAPoll), TT_X(WSASend),
    TT_X(WSARecv), TT_X(WSASendTo), TT_X(WSARecvFrom), TT_X(WSASendMsg), TT_X(WSAGetOverlappedResult))
